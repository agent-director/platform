"""Deterministic export of the definitions and, on request, the records, and the
deterministic tarball.

One ``REPEATABLE READ READ ONLY`` transaction reads every table and the schema
revision, so a bundle is one consistent snapshot. Definition rows are written
sorted by natural key, with every file present (an empty kind is ``[]``), so the
same data always gives the same bytes. With ``include_records`` every record kind
is then streamed to numbered files (``records.py``), and with ``project`` the
bundle holds one project and what it needs (``closure.py``). Export never signs
and never runs ``ssh-keygen``: signing is a separate operator step over
``manifest.yaml``, and ``pack`` makes the signed tarball.
"""

import gzip
import io
import os
import stat
import tarfile
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from sqlalchemy import Engine

from agent_director_db import migrate
from agent_director_db.locks import (
    acquire_migration_shared_lock,
    release_migration_shared_lock,
)
from agent_director_db.yamlio.closure import (
    ProjectRef,
    RecordSelection,
    compute_closure,
    record_references,
    resolve_project,
    restrict,
)
from agent_director_db.yamlio.emit import Fields, dump_documents, tree_stats
from agent_director_db.yamlio.errors import (
    OUTPUT_EXISTS_MESSAGE,
    ExportRefused,
    ImportRejectCode,
    ImportRejected,
)
from agent_director_db.yamlio.guards import principal_problem, read_revision
from agent_director_db.yamlio.load import (
    DEFINITIONS_CAPS,
    MANIFEST_NAME,
    RECORDS_CAPS,
    SIGNATURE_MAX_BYTES,
    SIGNATURE_NAME,
    Caps,
    open_bundle,
    read_members,
    sha256_hex,
)
from agent_director_db.yamlio.manifest import (
    FORMAT_VERSION,
    Manifest,
    check_kind_options,
    emit_manifest,
    member_order,
    parse_manifest,
    record_files,
)
from agent_director_db.yamlio.records import (
    PG_DUMP,
    ArchiveLineage,
    archive_stream_size,
    export_records,
)
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    DEFINITIONS_SCOPE,
    RECORDS_SCOPE,
    Scope,
)
from agent_director_db.yamlio.snapshot import Snapshot, read_snapshot, render_kind

__all__ = ["LOCK_TIMEOUT_S", "export_definitions", "pack_bundle"]

_USER_KINDS: Final = ("users", "user_identities")
_NEW_FILE: Final = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY

LOCK_TIMEOUT_S: float = 120.0
"""How long an export waits for the migration lock before ``LockTimeout``."""


@contextmanager
def _shared_migration_lock(engine: Engine, timeout_s: float) -> Generator[None]:
    """Hold the migration lock in shared mode on a connection of its own.

    The lock is taken before the export's snapshot transaction begins, so the
    snapshot never straddles a migration. The connection is dropped, not pooled,
    if the lock cannot be released, so no session lock outlives the export.
    """
    connection = engine.connect().execution_options(isolation_level="AUTOCOMMIT")
    try:
        acquire_migration_shared_lock(connection, timeout_s=timeout_s)
        try:
            yield
        finally:
            try:
                release_migration_shared_lock(connection)
            except Exception:  # noqa: BLE001 - the session ends with the connection
                connection.invalidate()
    finally:
        connection.close()


def _check_options(
    references_only_users: bool, kinds: Sequence[str] | None, include_records: bool
) -> tuple[str, ...] | None:
    try:
        chosen = check_kind_options(kinds, references_only_users)
    except ValueError as error:
        raise ExportRefused(str(error)) from None
    if include_records and (references_only_users or chosen is not None):
        raise ExportRefused(
            "--include-records cannot be combined with --references-only-users or "
            "--kinds: a records bundle is whole"
        )
    return chosen


def _check_empty_directory(path: Path) -> bool:
    """Return whether ``path`` exists; refuse anything but absent or an empty, private directory."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode):
        raise ExportRefused("the output path exists and is not a directory")
    if info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ExportRefused(
            "the output directory must be owned by the invoking user and not "
            "writable by group or others"
        )
    if any(path.iterdir()):
        raise ExportRefused("the output directory is not empty")
    return True


def _check_new_file(path: Path) -> None:
    if os.path.lexists(path):
        raise ExportRefused(OUTPUT_EXISTS_MESSAGE)


def _render_files(
    snapshot: Snapshot,
    chosen: tuple[str, ...] | None,
    references_only_users: bool,
    caps: Caps,
    scope: Scope,
) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for kind in DEFINITION_KINDS:
        skipped = (chosen is not None and kind.name not in chosen) or (
            references_only_users and kind.name in _USER_KINDS
        )
        records: list[Fields] = (
            []
            if skipped
            else [row.fields for row in render_kind(kind, snapshot, scope)]
        )
        data = dump_documents(records)
        stats = tree_stats(records)
        if (
            len(data) > caps.max_file_bytes
            or stats.nodes > caps.max_nodes
            or stats.depth > caps.max_depth
        ):
            raise ExportRefused(
                f"{kind.name} is larger than one bundle file can hold; use pg_dump "
                "to copy a database of this size"
            )
        files[kind.file] = data
    return files


class _Directory:
    """The output directory: created ``0700``, files created exclusively ``0600``.

    A file is created with ``O_EXCL | O_NOFOLLOW`` relative to the directory's own
    descriptor, so a pre-planted symlink can never redirect a write. ``discard``
    removes what this export created, so a refused export leaves nothing behind.
    ``size`` is the number of bytes written.
    """

    def __init__(self, path: Path, existed: bool) -> None:
        self.size = 0
        self._path = path
        self._made = not existed
        if self._made:
            os.mkdir(path, 0o700)
        self._fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self._created: list[str] = []

    def write(self, name: str, data: bytes) -> None:
        try:
            fd = os.open(name, _NEW_FILE, 0o600, dir_fd=self._fd)
        except OSError:
            raise ExportRefused(f"{name} could not be created exclusively") from None
        self._created.append(name)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        self.size += len(data)

    def close(self) -> None:
        os.close(self._fd)

    def discard(self) -> None:
        for name in self._created:
            try:
                os.unlink(name, dir_fd=self._fd)
            except OSError:
                pass
        os.close(self._fd)
        if self._made:
            try:
                os.rmdir(self._path)
            except OSError:
                pass


def export_definitions(
    engine: Engine,
    out_dir: Path,
    *,
    project: str | None = None,
    references_only_users: bool = False,
    kinds: Sequence[str] | None = None,
    include_records: bool = False,
    lock_timeout_s: float = LOCK_TIMEOUT_S,
) -> str:
    """Write the bundle to ``out_dir`` and return the manifest's SHA-256.

    The export holds the migration lock in shared mode for its whole run, so a
    migration or an import cannot change the schema or the rows under it. If the
    lock stays held by another session for ``lock_timeout_s`` seconds this raises
    ``locks.LockTimeout`` before anything is read or written.

    ``out_dir`` must not exist or must be an empty directory the invoking user
    owns. The connecting role must be an application role: export refuses a
    superuser, a role that bypasses row security, the database owner and a member
    of the owner role before it reads anything. ``references_only_users`` writes
    ``users.yaml`` and ``user_identities.yaml`` empty (login references stay), and
    ``kinds`` writes only the named kinds, the rest empty. ``project`` is a slug
    or ``<owner login>/<slug>`` and limits the bundle to that project and what it
    needs, without platform roles, linked accounts and decisions of no project
    (``closure.py``); the manifest records the qualified form. ``include_records``
    adds the record kinds (and so ids, which a records bundle preserves) and cannot
    be combined with the two narrowing options. Byte identity holds for an export
    made with the same options.

    A records bundle holds personal data, audit rows and anything that leaked
    into a run event's payload; the command line asks for an explicit
    acknowledgement before it calls this.
    """
    chosen = _check_options(references_only_users, kinds, include_records)
    existed = _check_empty_directory(out_dir)
    scope: Scope = RECORDS_SCOPE if include_records else DEFINITIONS_SCOPE
    caps = RECORDS_CAPS if include_records else DEFINITIONS_CAPS
    with _shared_migration_lock(engine, lock_timeout_s), engine.connect() as raw:
        connection = raw.execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        problem = principal_problem(connection)
        if problem is not None:
            raise ExportRefused(f"principal: {problem}")
        revision = read_revision(connection)
        if revision is None or revision != migrate.schema_head():
            raise ExportRefused("the database is not at the schema head")
        snapshot = read_snapshot(connection, exact_numbers=True)
        selection = RecordSelection()
        named: ProjectRef | None = None
        if project is not None:
            named = resolve_project(snapshot, project)
            extra: Mapping[str, set[str]] = {}
            if include_records:
                selection, extra = record_references(connection, named)
            snapshot = restrict(snapshot, compute_closure(snapshot, named.id, extra))
        files = _render_files(
            snapshot, chosen, references_only_users, DEFINITIONS_CAPS, scope
        )
        directory = _Directory(out_dir, existed)
        try:
            for name, data in files.items():
                directory.write(name, data)
            hashes = {name: sha256_hex(data) for name, data in files.items()}
            if include_records:
                hashes.update(
                    export_records(
                        connection,
                        snapshot,
                        selection,
                        directory,
                        caps,
                        written_members=len(files),
                        written_bytes=sum(len(data) for data in files.values()),
                    )
                )
            manifest = emit_manifest(
                Manifest(
                    FORMAT_VERSION,
                    revision,
                    scope,
                    None if named is None else named.qualified,
                    references_only_users,
                    chosen,
                    hashes,
                )
            )
            directory.write(MANIFEST_NAME, manifest)
            # An importer counts the manifest and the signature too. The signature
            # is made later, so the most a reader accepts is set aside for it.
            if directory.size + SIGNATURE_MAX_BYTES > caps.max_total_bytes:
                raise ExportRefused(
                    f"the export is larger than one bundle can hold; {PG_DUMP}"
                )
        except BaseException:
            directory.discard()
            raise
        directory.close()
        connection.rollback()
    return sha256_hex(manifest)


# --- The tarball ---------------------------------------------------------------------


def _read_head(directory: Path) -> tuple[bytes, bytes | None, Manifest]:
    reader = open_bundle(directory)
    try:
        manifest_bytes, signature = reader.head()
    finally:
        reader.close()
    return manifest_bytes, signature, parse_manifest(manifest_bytes)


def _check_listed(directory: Path, manifest: Manifest) -> None:
    """Refuse any entry of ``directory`` that the manifest does not list."""
    if not directory.is_dir():
        raise ImportRejected("pack: the source is not a directory")
    known = {MANIFEST_NAME, SIGNATURE_NAME, *manifest.files}
    for entry in sorted(os.listdir(directory)):
        if entry not in known:
            raise ImportRejected("pack: a file is not listed in the manifest")


def _write_tar(
    directory: Path,
    target: Path,
    manifest: Manifest,
    manifest_bytes: bytes,
    signature: bytes | None,
    caps: Caps,
) -> None:
    order = member_order(manifest)
    manifest_sha = sha256_hex(manifest_bytes)
    # First read every listed file once to check its hash and learn its size: a
    # tar header needs the size before the body.
    sizes: dict[str, int] = {}
    lineage = (
        ArchiveLineage(record_files(manifest), caps)
        if manifest.scope == RECORDS_SCOPE
        else None
    )
    for name, data in read_members(
        directory, caps, order, manifest_sha256=manifest_sha
    ):
        if sha256_hex(data) != manifest.files[name]:
            raise ImportRejected(
                f"sha256 mismatch: {name}", ImportRejectCode.HASH_MISMATCH
            )
        sizes[name] = len(data)
        if lineage is not None:
            lineage.add(name, data)
    # What an importer counts: every member with its header and padding, and the end
    # of the archive.
    head = [len(manifest_bytes), *([] if signature is None else [len(signature)])]
    stream = archive_stream_size([*head, *sizes.values()])
    if stream > caps.max_total_bytes:
        raise ExportRefused(
            f"the archive would hold more than {caps.max_total_bytes} bytes "
            "uncompressed, which an import refuses; import the directory instead, or "
            f"{PG_DUMP}"
        )
    if lineage is not None:
        # An importer re-reads an archive from its start for each extra read of
        # tasks or runs, so refuse here the lineage it would refuse there.
        lineage.check(stream)
    try:
        descriptor = os.open(target, _NEW_FILE, 0o600)
    except OSError:
        raise ExportRefused(
            "the output file could not be created exclusively"
        ) from None
    try:
        with (
            os.fdopen(descriptor, "wb") as raw,
            gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed,
            tarfile.open(
                fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT
            ) as archive,
        ):

            def add(name: str, data: bytes) -> None:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mtime = 0
                # As private as an export's own files once it is unpacked.
                info.mode = 0o600
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                archive.addfile(info, io.BytesIO(data))

            add(MANIFEST_NAME, manifest_bytes)
            if signature is not None:
                add(SIGNATURE_NAME, signature)
            # The second read re-checks each hash, so a file that changed since
            # the first read is refused rather than packed.
            for name, data in read_members(
                directory, caps, order, manifest_sha256=manifest_sha
            ):
                if sha256_hex(data) != manifest.files[name] or len(data) != sizes[name]:
                    raise ImportRejected(
                        f"sha256 mismatch: {name}", ImportRejectCode.HASH_MISMATCH
                    )
                add(name, data)
    except BaseException:
        os.unlink(target)
        raise


def pack_bundle(directory: Path, tar_path: Path) -> str:
    """Write ``directory`` as a deterministic ``.tar.gz`` and return the manifest's SHA-256.

    Only ``manifest.yaml``, ``manifest.yaml.sig`` and the manifest's listed files
    are read, through the same safe directory reader the importer uses, and each
    hash is checked; any other entry is refused. The manifest is first in the
    archive and the signature, when present, second; the files follow with the
    definition kinds sorted by name and then each record kind's files in load
    order. Files are read one at a time, so a records bundle is packed without
    holding it in memory. The output must not exist.

    Size caps follow the manifest's scope alone (the records caps for a records
    bundle), not a signature: ``pack`` is an operator-local tool that reads the
    operator's own directory, whereas an importer grants the larger caps only to
    a bundle whose signature verified.

    Every refusal (the source is not a directory, an unlisted file, a hash that
    does not match, an output that exists, an archive or a lineage an importer
    would refuse) is an ``ExportRefused``; ``ImportRejected`` is reserved for a bundle offered to
    an import.
    """
    _check_new_file(tar_path)
    try:
        manifest_bytes, signature, manifest = _read_head(directory)
        _check_listed(directory, manifest)
        caps = RECORDS_CAPS if manifest.scope == RECORDS_SCOPE else DEFINITIONS_CAPS
        _write_tar(directory, tar_path, manifest, manifest_bytes, signature, caps)
    except ImportRejected as error:
        # The shared readers refuse with the importer's type; for a pack the
        # operator's own directory is what was refused.
        raise ExportRefused(str(error)) from None
    return sha256_hex(manifest_bytes)

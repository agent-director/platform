"""Deterministic export of the definitions, and the deterministic tarball.

One ``REPEATABLE READ READ ONLY`` transaction reads every table and the schema
revision, so a bundle is one consistent snapshot. Rows are written sorted by
natural key, with every file present (an empty kind is ``[]``), so the same data
always gives the same bytes. Export never signs and never runs ``ssh-keygen``:
signing is a separate operator step over ``manifest.yaml``, and ``pack`` makes the
signed tarball.
"""

import gzip
import io
import os
import stat
import tarfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Final

from sqlalchemy import Engine

from agent_director_db import migrate
from agent_director_db.yamlio.emit import Fields, dump_documents, tree_stats
from agent_director_db.yamlio.errors import ExportRefused, ImportRejected
from agent_director_db.yamlio.guards import principal_problem, read_revision
from agent_director_db.yamlio.load import (
    DEFINITIONS_CAPS,
    MANIFEST_NAME,
    SIGNATURE_NAME,
    Caps,
    open_bundle,
    sha256_hex,
)
from agent_director_db.yamlio.manifest import (
    FORMAT_VERSION,
    Manifest,
    check_kind_options,
    emit_manifest,
    parse_manifest,
)
from agent_director_db.yamlio.registry import DEFINITION_KINDS, DEFINITIONS_SCOPE
from agent_director_db.yamlio.snapshot import Snapshot, read_snapshot, render_kind

__all__ = ["export_definitions", "pack_bundle"]

_USER_KINDS: Final = ("users", "user_identities")
_NEW_FILE: Final = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY


def _check_options(
    project: str | None, references_only_users: bool, kinds: Sequence[str] | None
) -> tuple[str, ...] | None:
    if project is not None:
        raise ExportRefused("a project closure export is not available")
    try:
        return check_kind_options(kinds, references_only_users)
    except ValueError as error:
        raise ExportRefused(str(error)) from None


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
        raise ExportRefused("the output file already exists")


def _read_snapshot(engine: Engine) -> tuple[Snapshot, str]:
    """Read every table in one consistent, read-only snapshot."""
    with engine.connect() as connection:
        connection = connection.execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        problem = principal_problem(connection)
        if problem is not None:
            raise ExportRefused(f"principal: {problem}")
        revision = read_revision(connection)
        if revision is None or revision != migrate.schema_head():
            raise ExportRefused("the database is not at the schema head")
        snapshot = read_snapshot(connection)
        connection.rollback()
    return snapshot, revision


def _render_files(
    snapshot: Snapshot,
    chosen: tuple[str, ...] | None,
    references_only_users: bool,
    caps: Caps,
) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    for kind in DEFINITION_KINDS:
        skipped = (chosen is not None and kind.name not in chosen) or (
            references_only_users and kind.name in _USER_KINDS
        )
        records: list[Fields] = (
            [] if skipped else [row.fields for row in render_kind(kind, snapshot)]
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


def _write_directory(path: Path, existed: bool, files: Mapping[str, bytes]) -> None:
    """Create ``path`` (0700) and write each file with ``O_EXCL | O_NOFOLLOW`` (0600)."""
    if not existed:
        os.mkdir(path, 0o700)
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name, data in files.items():
            try:
                fd = os.open(name, _NEW_FILE, 0o600, dir_fd=descriptor)
            except OSError:
                raise ExportRefused(
                    f"{name} could not be created exclusively"
                ) from None
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
    finally:
        os.close(descriptor)


def export_definitions(
    engine: Engine,
    out_dir: Path,
    *,
    project: str | None = None,
    references_only_users: bool = False,
    kinds: Sequence[str] | None = None,
) -> str:
    """Write the definitions bundle to ``out_dir`` and return the manifest's SHA-256.

    ``out_dir`` must not exist or must be an empty directory the invoking user
    owns. The connecting role must be an application role: export refuses a
    superuser, a role that bypasses row security, the database owner and a member
    of the owner role before it reads anything. ``references_only_users`` writes
    ``users.yaml`` and ``user_identities.yaml`` empty (login references stay), and
    ``kinds`` writes only the named kinds, the rest empty. Byte identity holds for
    an export without either option.
    """
    chosen = _check_options(project, references_only_users, kinds)
    existed = _check_empty_directory(out_dir)
    snapshot, revision = _read_snapshot(engine)
    files = _render_files(snapshot, chosen, references_only_users, DEFINITIONS_CAPS)
    manifest = emit_manifest(
        Manifest(
            FORMAT_VERSION,
            revision,
            DEFINITIONS_SCOPE,
            None,
            references_only_users,
            chosen,
            {name: sha256_hex(data) for name, data in files.items()},
        )
    )
    _write_directory(out_dir, existed, {**files, MANIFEST_NAME: manifest})
    return sha256_hex(manifest)


# --- The tarball ---------------------------------------------------------------------


def _read_listed(directory: Path) -> tuple[Mapping[str, bytes], str]:
    """Read the manifest, the signature if any, and every listed file, verifying hashes."""
    reader = open_bundle(directory)
    try:
        manifest_bytes, signature = reader.head()
        manifest = parse_manifest(manifest_bytes)
        members: dict[str, bytes] = {MANIFEST_NAME: manifest_bytes}
        if signature is not None:
            members[SIGNATURE_NAME] = signature
        for name, data in reader.members():
            if name not in manifest.files:
                raise ImportRejected("pack: a file is not listed in the manifest")
            if sha256_hex(data) != manifest.files[name]:
                raise ImportRejected(f"sha256 mismatch: {name}")
            members[name] = data
        missing = sorted(set(manifest.files) - set(members))
        if missing:
            raise ImportRejected(f"pack: {missing[0]} is listed but absent")
    finally:
        reader.close()
    return members, sha256_hex(manifest_bytes)


def _tar_order(names: Sequence[str]) -> list[str]:
    head = [name for name in (MANIFEST_NAME, SIGNATURE_NAME) if name in names]
    return [*head, *sorted(name for name in names if name not in head)]


def _write_tar(target: Path, members: Mapping[str, bytes]) -> None:
    try:
        descriptor = os.open(target, _NEW_FILE, 0o600)
    except OSError:
        raise ExportRefused(
            "the output file could not be created exclusively"
        ) from None
    with (
        os.fdopen(descriptor, "wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed,
        tarfile.open(
            fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT
        ) as archive,
    ):
        for name in _tar_order(list(members)):
            info = tarfile.TarInfo(name)
            info.size = len(members[name])
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            archive.addfile(info, io.BytesIO(members[name]))


def pack_bundle(directory: Path, tar_path: Path) -> str:
    """Write ``directory`` as a deterministic ``.tar.gz`` and return the manifest's SHA-256.

    Only ``manifest.yaml``, ``manifest.yaml.sig`` and the manifest's listed files
    are read, through the same safe directory reader the importer uses, and each
    hash is checked; any other entry is refused. The manifest is first in the
    archive and the signature, when present, second. The output must not exist.
    """
    _check_new_file(tar_path)
    members, manifest_sha = _read_listed(directory)
    _write_tar(tar_path, members)
    return manifest_sha

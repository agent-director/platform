"""A backup set: both databases dumped, counted, hashed, and encrypted together.

``dump_set`` holds the database logins and writes plain dumps and ``facts.json`` into
a private work folder. ``seal_set`` needs no login: it encrypts everything for the
public recipients and writes ``set.json.age``, which describes the set, and
``upload.json``, the only readable file, which tells the uploader what to send. The
two steps can run in separate containers that share the work folder.

Imported lazily by the CLI, because it needs the ``ops`` extra.
"""

import contextlib
import errno
import fcntl
import logging
import os
import re
import secrets
import stat
from collections.abc import Callable, Generator, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Final, Literal, Self, TypeVar, get_args

from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    ValidationError,
    model_validator,
)
from sqlalchemy import Connection, Engine, create_engine

from agent_director_db import backup, backup_crypto, migrate, vikunja
from agent_director_db.backup_types import (
    DEFAULT_DUMP_TIMEOUT_S,
    DEFAULT_VIKUNJA_DATABASE,
    BackupConfigError,
    BackupPreflightError,
    BackupSetError,
    BackupVerificationError,
)
from agent_director_db.digests import DatabaseDigests, StrictModel, snapshot_digests
from agent_director_db.engine import database_url
from agent_director_db.locks import (
    LockTimeout,
    acquire_migration_shared_lock,
    release_migration_shared_lock,
)
from agent_director_db.termination import hold_signals

RELEASE_VARIABLE = "PLATFORM_RELEASE"
MIN_RECIPIENTS = 2

FACTS_FILE = "facts.json"
SET_FILE = "set.json"
SEALED_SET_FILE = "set.json.age"
UPLOAD_FILE = "upload.json"

DatabaseName = Literal["platform", "vikunja"]
SealedName = Literal["platform.dump.age", "vikunja.dump.age", "set.json.age"]
DATABASE_NAMES: Final[tuple[DatabaseName, ...]] = get_args(DatabaseName)

_PRIVATE_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_MAX_CREDENTIAL_BYTES = 1024
_MAX_FACTS_BYTES = 16 * 1024**2
_TCP_USER_TIMEOUT_MS = 80_000
_IDLE_LIMIT = "60s"
# For ``upload.json``, for what ``set.json`` adds to ``facts.json``, and for the
# rounding of every file to whole blocks.
_SMALL_FILES_BYTES = 64 * 1024
_SPACE_HINT = (
    "give the volume of the backup more space, and raise "
    f"{backup.SCRATCH_LIMIT_VARIABLE} if it is set"
)
_INSTALLATION_NAME = r"[a-z0-9-]{1,40}"
_INSTALLATION = rf"^{_INSTALLATION_NAME}$"
_RELEASE = r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$"

_logger = logging.getLogger("agent_director_db.backup_set")


_ModelT = TypeVar("_ModelT", bound=BaseModel)
_Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class DatabaseFacts(DatabaseDigests):
    """One database at the moment of its snapshot.

    ``revision`` is the schema revision of the platform database, or Vikunja's newest
    migration. ``database_bytes`` is not from the snapshot: it is the size of the whole
    database, read just after the digests.
    """

    revision: str = Field(min_length=1)
    database_bytes: int = Field(ge=0)


class SealedDatabase(DatabaseFacts):
    plain_bytes: int = Field(ge=0)
    plain_sha256: _Sha256
    cipher_bytes: int = Field(ge=0)
    cipher_sha256: _Sha256


class _Header(StrictModel):
    version: Literal[1]
    installation: str = Field(pattern=_INSTALLATION)
    system_identifier: str = Field(pattern=r"^[0-9]{1,20}$")
    taken_at: AwareDatetime
    platform_release: str = Field(pattern=_RELEASE)
    postgresql_version_num: int


def _require_platform(databases: Mapping[DatabaseName, object]) -> None:
    if "platform" not in databases:
        raise ValueError("the platform database is missing")


class SetFacts(_Header):
    """``facts.json``: what ``dump_set`` saw, and what ``seal_set`` describes."""

    databases: dict[DatabaseName, DatabaseFacts]

    @model_validator(mode="after")
    def _has_platform(self) -> Self:
        _require_platform(self.databases)
        return self


class BackupSet(_Header):
    """``set.json``: the whole description of a set. It leaves the work folder only encrypted."""

    databases: dict[DatabaseName, SealedDatabase]

    @model_validator(mode="after")
    def _has_platform(self) -> Self:
        _require_platform(self.databases)
        return self


class UploadFile(StrictModel):
    name: SealedName
    sha256: _Sha256
    md5: str = Field(pattern=r"^[A-Za-z0-9+/]{22}==$")


class UploadManifest(StrictModel):
    """``upload.json``: what the uploader sends, in this order, and under which prefix.

    It is not encrypted, so it holds no table name, count or size.
    """

    version: Literal[1]
    prefix: str = Field(
        pattern=rf"^{_INSTALLATION_NAME}"
        r"/[0-9]{1,20}/[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}/$"
    )
    taken_at: AwareDatetime
    files: tuple[UploadFile, ...] = Field(min_length=2, max_length=3)

    @model_validator(mode="after")
    def _set_comes_last(self) -> Self:
        names = [file.name for file in self.files]
        if len(set(names)) != len(names) or names[-1] != SEALED_SET_FILE:
            raise ValueError("every file is named once and the set comes last")
        if "platform.dump.age" not in names:
            raise ValueError("the platform database is missing")
        return self


def _location(parts: tuple[int | str, ...]) -> str:
    """Where a document is wrong, without the name of a table or a sequence."""
    shown = [
        "<name>" if before in ("tables", "sequences") else str(part)
        for before, part in zip((None, *parts), parts, strict=False)
    ]
    return ".".join(shown) or "the file"


def _read_model(model: type[_ModelT], raw: bytes, name: str) -> _ModelT:
    try:
        return model.model_validate_json(raw)
    except ValidationError as exc:
        first = exc.errors(include_url=False, include_input=False)[0]
        raise BackupSetError(
            f"{name} is not valid: {_location(first['loc'])}: {first['msg']}"
        ) from None


def parse_facts(raw: bytes) -> SetFacts:
    return _read_model(SetFacts, raw, FACTS_FILE)


def parse_set(raw: bytes) -> BackupSet:
    return _read_model(BackupSet, raw, SET_FILE)


def parse_upload(raw: bytes) -> UploadManifest:
    return _read_model(UploadManifest, raw, UPLOAD_FILE)


def _dump_name(name: DatabaseName) -> str:
    return f"{name}.dump"


_PLAIN_FILES: Final = (*map(_dump_name, DATABASE_NAMES), FACTS_FILE, SET_FILE)
# ``upload.json`` goes first, so that it never names a file that is gone.
_SEALED_FILES: Final = (UPLOAD_FILE, *get_args(SealedName))


def _open_own_directory(path: Path) -> int:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR, errno.ELOOP):
            raise BackupSetError(f"{path} is not a directory") from None
        raise BackupSetError(f"cannot use {path}: {exc.strerror}") from None
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid():
            raise BackupSetError(
                f"{path} belongs to another user; use a folder of your own, such as "
                "one below it"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _require_apart(work: Path, out: Path) -> None:
    work_real, out_real = work.resolve(), out.resolve()
    if work_real.is_relative_to(out_real):
        raise BackupSetError("the output folder must not hold the work folder")
    if out_real.is_relative_to(work_real):
        raise BackupSetError("the work folder must not hold the output folder")


def _open_private_directory(path: Path, *, for_plain_data: bool = False) -> int:
    """Create ``path`` with mode ``0700``, or make an own directory private, and return its fd.

    Some mounts ignore or refuse a change of the mode. With ``for_plain_data`` a
    directory that stays open to others is refused.
    """
    try:
        with contextlib.suppress(FileExistsError):
            path.mkdir(mode=0o700)
    except OSError as exc:
        raise BackupSetError(f"cannot use {path}: {exc.strerror}") from None
    fd = _open_own_directory(path)
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o700:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o700)
        if for_plain_data and os.fstat(fd).st_mode & 0o077:
            raise BackupSetError(
                f"{path} cannot be made private; use a folder on a file system "
                "that keeps permissions"
            )
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, OSError):
            raise BackupSetError(f"cannot use {path}: {exc.strerror}") from None
        raise
    return fd


def _private_directory(path: Path, *, for_plain_data: bool = False) -> None:
    os.close(_open_private_directory(path, for_plain_data=for_plain_data))


class Folder:
    """A folder of a backup command, which one run at a time can hold.

    ``discard`` removes only the files that this run has claimed. A run claims files
    only in a folder that it holds, so it never deletes those of another run. Files are
    removed through the held folder and not through its path, which can name another
    folder by then; ``require`` checks that before something is written. The folder is
    free again when the ``with`` block or the process ends.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self._descriptor: int | None = None
        self._claimed: tuple[str, ...] = ()

    def __enter__(self) -> Self:
        return self

    @property
    def fd(self) -> int:
        assert self._descriptor is not None
        return self._descriptor

    def __exit__(self, *_: object) -> None:
        if self._descriptor is not None:
            os.close(self._descriptor)
            self._descriptor = None

    def hold(
        self,
        names: tuple[str, ...] = (),
        *,
        opener: Callable[[Path], int] | None = None,
    ) -> None:
        """Lock the folder and claim ``names``, without a signal in between.

        ``LockTimeout`` says that another run holds it. Nothing is claimed then.
        """
        with hold_signals():
            try:
                if opener is not None:
                    self._descriptor = opener(self.path)
                else:
                    self._descriptor = os.open(
                        self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                    )
                fcntl.flock(self._descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise LockTimeout(
                    f"another run of 'director-db backup' is using {self.path}; "
                    "try again when it has ended"
                ) from None
            except OSError as exc:
                raise BackupSetError(
                    f"cannot use {self.path}: {exc.strerror}"
                ) from None
            self.require()
            self._claimed = names

    def require(self) -> None:
        """Raise when the path no longer names the folder that this run holds."""
        assert self._descriptor is not None
        try:
            same = os.path.samestat(os.fstat(self._descriptor), self.path.lstat())
        except OSError:
            same = False
        if not same:
            raise BackupSetError(
                f"{self.path} was moved, deleted or replaced while it was in use"
            )

    def claim(self, names: tuple[str, ...]) -> None:
        assert self._descriptor is not None
        self._claimed = names

    def sync(self, name: str) -> None:
        """Return when ``name`` is on the disk, so that what it replaces can go."""
        assert self._descriptor is not None
        try:
            file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self._descriptor)
            try:
                os.fsync(file)
            finally:
                os.close(file)
            os.fsync(self._descriptor)
        except OSError as exc:
            raise BackupSetError(
                f"cannot write {name} to {self.path}: {exc.strerror}"
            ) from None

    def remove(self, names: Iterable[str]) -> None:
        """Remove what is there, and try every name before the first error is raised."""
        assert self._descriptor is not None
        failure: OSError | None = None
        for name in names:
            try:
                os.unlink(name, dir_fd=self._descriptor)
            except FileNotFoundError:
                continue
            except OSError as exc:
                failure = failure or exc
        if failure is not None:
            raise BackupSetError(
                f"cannot remove a file from {self.path}: {failure.strerror}"
            ) from None

    def clear(self) -> None:
        self.remove(self._claimed)

    def discard(self) -> None:
        """``clear`` after an error or a signal: a failure is logged."""
        if not self._claimed:
            return
        try:
            self.clear()
        except BackupSetError as exc:
            _logger.error("cleaning up after an error failed: %s", exc)


def _write_private(path: Path, model: BaseModel, *, dir_fd: int | None = None) -> None:
    target: Path | str = path.name if dir_fd is not None else path
    with os.fdopen(
        os.open(target, _PRIVATE_FILE, 0o600, dir_fd=dir_fd), "wb"
    ) as handle:
        handle.write(model.model_dump_json(indent=2).encode() + b"\n")


def _credential(directory: Path, name: str) -> str:
    """One line from a mounted Secret's file. Errors name the file, never its content."""
    path = directory / name
    try:
        # Kubernetes Secret mounts are symlinks into ..data, so omit O_NOFOLLOW.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise BackupConfigError(f"cannot read {path}: not a regular file")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(_MAX_CREDENTIAL_BYTES + 1)
        finally:
            if fd != -1:
                os.close(fd)
    except OSError as exc:
        raise BackupConfigError(f"cannot read {path}: {exc.strerror}") from None
    try:
        value = data.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        value = ""
    if not value or not value.isprintable() or len(data) > _MAX_CREDENTIAL_BYTES:
        raise BackupConfigError(f"{path} must hold one line of printable text")
    return value


def _require_match(value: str, pattern: str, message: str) -> str:
    if re.fullmatch(pattern, value) is None:
        raise BackupConfigError(message)
    return value


@dataclass(frozen=True)
class _Source:
    name: DatabaseName
    environ: Mapping[str, str] = field(repr=False)  # holds the password
    version_table: str
    revision: Callable[[Connection], str | None]
    takes_migration_lock: bool


@dataclass(frozen=True)
class _ServerFacts:
    system_identifier: str
    version_num: int


@dataclass(frozen=True)
class _Dumped:
    facts: DatabaseFacts
    server: _ServerFacts
    taken_at: datetime


def _platform_revision(connection: Connection) -> str | None:
    """The schema revision, which must be one of this image.

    ``PLATFORM_RELEASE`` names the release of this image, and a restore needs a release
    that knows the revision. An older revision is fine: that release migrates it.
    """
    revision = migrate.current_revision(connection)
    if revision:
        try:
            migrate.require_known_revision(revision)
        except migrate.SchemaAheadError:
            raise BackupPreflightError(
                f"the platform database is at {revision}, which this image does not "
                "know; run the backup from the image of the release that migrated it"
            ) from None
    return revision


def _vikunja_revision(connection: Connection) -> str | None:
    state = vikunja.read_state(connection)
    return state.head if state is not None else None


@contextlib.contextmanager
def _shared_migration_lock(connection: Connection, timeout_s: float) -> Generator[None]:
    acquire_migration_shared_lock(connection, timeout_s=timeout_s)
    try:
        yield
    finally:
        try:
            release_migration_shared_lock(connection)
        except Exception:  # noqa: BLE001 - the lock ends with the session
            connection.invalidate()


def _limit_idle_session(connection: Connection) -> None:
    """Let the server end the session, and with it the migration lock, when we freeze.

    ``snapshot_digests`` has a limit of its own, but only inside its transaction and
    only until one of its statements fails. These apply before, between and after.
    """
    for name, value in (
        ("idle_session_timeout", _IDLE_LIMIT),
        ("idle_in_transaction_session_timeout", _IDLE_LIMIT),
        # Shorter values of the database or role would end these statements early.
        ("transaction_timeout", "0"),
        ("statement_timeout", "0"),
    ):
        connection.exec_driver_sql(f"SET {name} = '{value}'")


def _create_engine(environ: Mapping[str, str]) -> Engine:
    """An engine whose connections notice within about 80 seconds that the server is gone.

    The server's own timeouts do not reach a client whose network path is dead.
    """
    return create_engine(
        database_url(environ),
        hide_parameters=True,
        connect_args={**migrate.KEEPALIVES, "tcp_user_timeout": _TCP_USER_TIMEOUT_MS},
    )


class _Dumper:
    """Dumps one source after the other into ``folder``, all within one budget."""

    def __init__(
        self,
        folder: Folder,
        *,
        lock_timeout_s: float,
        dump_timeout_s: float,
        clock: Callable[[], datetime],
    ) -> None:
        self._folder = folder
        self._lock_timeout_s = lock_timeout_s
        self._dump_timeout_s = dump_timeout_s
        self._clock = clock
        self._used_bytes = 0
        self._budget: backup.Budget | None = None

    def dump(self, source: _Source) -> _Dumped:
        # Check local tools before connecting or taking the migration lock.
        path = source.environ.get("PATH")
        pg_dump = backup.resolve_tool("pg_dump", path)
        pg_restore = backup.resolve_tool("pg_restore", path)
        client = backup.client_major(
            pg_dump,
            source.environ,
            self._budget or backup.Budget(self._dump_timeout_s),
        )
        engine = _create_engine(source.environ)
        try:
            with engine.connect() as raw:
                connection = raw.execution_options(isolation_level="AUTOCOMMIT")
                _limit_idle_session(connection)
                lock = (
                    _shared_migration_lock(connection, self._lock_timeout_s)
                    if source.takes_migration_lock
                    else contextlib.nullcontext()
                )
                with lock:
                    if self._budget is None:
                        # Not earlier, so that waiting for a migration does not count.
                        self._budget = backup.Budget(self._dump_timeout_s)
                    budget = self._budget
                    dumped = self._dump_locked(
                        source, connection, pg_dump, client, budget
                    )
        finally:
            engine.dispose()
        # Not earlier, so that a waiting migration can go on.
        backup.verify_archive(
            pg_restore,
            self._folder.path / _dump_name(source.name),
            source.version_table,
            source.environ,
            budget,
        )
        return dumped

    def _dump_locked(
        self,
        source: _Source,
        connection: Connection,
        pg_dump: str,
        client: int,
        budget: backup.Budget,
    ) -> _Dumped:
        target = self._folder.path / _dump_name(source.name)
        taken_at: datetime | None = None
        revision: str | None = None

        def dump_at(snapshot: str) -> None:
            nonlocal taken_at, revision
            taken_at = self._clock()
            revision = source.revision(connection)
            if not revision:
                raise BackupPreflightError(
                    f"the {source.name} database holds no finished schema to back up"
                )
            # In this transaction, so that its lock and statement timeouts apply.
            backup.check_server(
                connection,
                client,
                source.environ,
                self._folder.path,
                used_bytes=self._used_bytes,
                space_hint=_SPACE_HINT,
            )
            self._folder.require()
            try:
                backup.dump_database(
                    pg_dump, target, source.environ, budget, snapshot=snapshot
                )
            except BackupVerificationError:
                # When the server is gone, this raises the error that a retry clears.
                connection.exec_driver_sql("SELECT 1")
                raise

        digests = snapshot_digests(
            connection,
            lock_timeout_s=self._lock_timeout_s,
            during=dump_at,
            remaining=budget.remaining,
        )
        self._folder.require()
        self._used_bytes += target.stat().st_size
        row = connection.exec_driver_sql(
            "SELECT pg_database_size(current_database()), "
            "(SELECT system_identifier::text FROM pg_control_system()), "
            "current_setting('server_version_num')::int"
        ).one()
        assert revision is not None and taken_at is not None
        facts = DatabaseFacts(
            tables=digests.tables,
            sequences=digests.sequences,
            revision=revision,
            database_bytes=row[0],
        )
        return _Dumped(facts, _ServerFacts(row[1], row[2]), taken_at)


def _vikunja_environment(
    environ: Mapping[str, str], credentials: Path, database: str
) -> dict[str, str]:
    """The platform's server and TLS settings with Vikunja's database and login."""
    return {
        **environ,
        "PGDATABASE": database,
        "PGUSER": _credential(credentials, "username"),
        "PGPASSWORD": _credential(credentials, "password"),
    }


def dump_set(
    environ: Mapping[str, str],
    folder: Folder,
    *,
    installation: str,
    vikunja_credentials: Path | None,
    vikunja_database: str = DEFAULT_VIKUNJA_DATABASE,
    lock_timeout_s: float,
    dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> SetFacts:
    """Dump the platform database, and Vikunja's unless it has no credentials.

    ``environ`` holds the platform's ``PG*`` variables and ``PLATFORM_RELEASE``.
    The platform database is read under the shared migration lock, so no migration
    runs meanwhile. ``dump_timeout_s`` is one budget for all databases, counted from
    the moment that lock is held. After an error no plain file is left in ``folder``,
    unless the folder was refused, another run holds it, or a file cannot be
    removed, which is logged or ends the run. The caller calls ``folder.discard``
    when a signal ends this function.
    """
    work = folder.path
    folder.hold(
        _PLAIN_FILES,
        opener=lambda path: _open_private_directory(path, for_plain_data=True),
    )
    # First of all: a run that was killed leaves its plain files behind, and they
    # must not stay when this run is refused.
    folder.clear()
    _require_match(
        installation,
        _INSTALLATION,
        "the installation name must be 1 to 40 lowercase letters, digits or '-'",
    )
    release = _require_match(
        environ.get(RELEASE_VARIABLE, ""),
        _RELEASE,
        f"{RELEASE_VARIABLE} must hold the platform release of this image",
    )
    sources = [
        _Source(
            "platform",
            environ,
            "alembic_version",
            _platform_revision,
            takes_migration_lock=True,
        )
    ]
    if vikunja_credentials is not None:
        sources.append(
            _Source(
                "vikunja",
                _vikunja_environment(environ, vikunja_credentials, vikunja_database),
                "migration",
                _vikunja_revision,
                takes_migration_lock=False,
            )
        )
    dumper = _Dumper(
        folder,
        lock_timeout_s=lock_timeout_s,
        dump_timeout_s=dump_timeout_s,
        clock=clock,
    )
    try:
        results = {source.name: dumper.dump(source) for source in sources}
        server = results["platform"].server
        # The version may differ: the server can get a minor update between the dumps.
        if any(
            dumped.server.system_identifier != server.system_identifier
            for dumped in results.values()
        ):
            raise BackupSetError("the databases are not on the same server")
        facts = SetFacts(
            version=1,
            installation=installation,
            system_identifier=server.system_identifier,
            taken_at=results["platform"].taken_at,
            platform_release=release,
            postgresql_version_num=server.version_num,
            databases={name: dumped.facts for name, dumped in results.items()},
        )
        folder.require()
        _write_private(work / FACTS_FILE, facts, dir_fd=folder.fd)
    except BaseException:
        folder.discard()
        raise
    return facts


def _recipients(environ: Mapping[str, str]) -> tuple[str, ...]:
    recipients = backup_crypto.parse_recipients(
        environ.get(backup_crypto.RECIPIENTS_VARIABLE, "")
    )
    if len(recipients) < MIN_RECIPIENTS:
        raise BackupConfigError(
            f"{backup_crypto.RECIPIENTS_VARIABLE} must name at least "
            f"{MIN_RECIPIENTS} different recipients; with a single one, a lost key "
            "makes every backup worthless"
        )
    # A set does not show for whom it is encrypted.
    _logger.info(
        "recipients=%s",
        ",".join(backup_crypto.recipient_fingerprint(r) for r in recipients),
    )
    return recipients


def _read_facts(work_folder: Folder) -> tuple[SetFacts, int]:
    try:
        fd = os.open(
            FACTS_FILE,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=work_folder.fd,
        )
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise BackupSetError(f"cannot read {FACTS_FILE}: not a regular file")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(_MAX_FACTS_BYTES + 1)
        finally:
            if fd != -1:
                os.close(fd)
    except OSError as exc:
        raise BackupSetError(f"cannot read {FACTS_FILE}: {exc.strerror}") from None
    if len(raw) > _MAX_FACTS_BYTES:
        raise BackupSetError(f"{FACTS_FILE} is larger than {_MAX_FACTS_BYTES} bytes")
    return parse_facts(raw), len(raw)


def _regular_size(folder: Folder, name: str) -> int:
    try:
        info = os.stat(name, dir_fd=folder.fd, follow_symlinks=False)
    except FileNotFoundError:
        raise BackupSetError(f"{name} is missing from {folder.path}") from None
    except OSError as exc:
        raise BackupSetError(
            f"cannot use {name} in {folder.path}: {exc.strerror}"
        ) from None
    if not stat.S_ISREG(info.st_mode):
        raise BackupSetError(f"{name} in {folder.path} is not a regular file")
    return info.st_size


def _check_space(
    environ: Mapping[str, str],
    out_folder: Folder,
    facts_bytes: int,
    plain_sizes: Iterable[int],
    recipients: tuple[str, ...],
) -> None:
    dumps = sum(
        backup_crypto.max_cipher_bytes(size, recipients) for size in plain_sizes
    )
    # ``set.json`` is about as large as ``facts.json``. Both folders may be on one
    # volume, which then holds it in plain text and encrypted.
    needed = dumps + 2 * facts_bytes + _SMALL_FILES_BYTES
    limit = backup.scratch_limit(environ, out_folder.path)
    if not environ.get(backup.SCRATCH_LIMIT_VARIABLE):
        # An earlier set goes before the new one is written.
        for name in _SEALED_FILES:
            with contextlib.suppress(OSError):
                limit += os.stat(
                    name, dir_fd=out_folder.fd, follow_symlinks=False
                ).st_size
    if needed > limit:
        raise BackupPreflightError(
            f"the encrypted set needs {needed} bytes, above the {limit} byte limit "
            f"of {out_folder.path}; {_SPACE_HINT}"
        )


@dataclass(frozen=True)
class _Input:
    """What a set is made of, checked before anything is written or replaced."""

    recipients: tuple[str, ...]
    facts: SetFacts
    plain: Mapping[DatabaseName, Path]


def _read_input(
    environ: Mapping[str, str], work_folder: Folder, out_folder: Folder
) -> _Input:
    recipients = _recipients(environ)
    facts, facts_bytes = _read_facts(work_folder)
    plain = {name: work_folder.path / _dump_name(name) for name in facts.databases}
    plain_sizes = [_regular_size(work_folder, path.name) for path in plain.values()]
    _check_space(environ, out_folder, facts_bytes, plain_sizes, recipients)
    return _Input(recipients, facts, plain)


def _seal(
    given: _Input, work_folder: Folder, out_folder: Folder, *, keep_plain: bool
) -> UploadManifest:
    recipients, facts, plain = given.recipients, given.facts, given.plain
    work, out = work_folder.path, out_folder.path

    def encrypt(source: Path) -> tuple[backup_crypto.EncryptedFile, UploadFile]:
        """The encryption metadata of ``source``, and its entry in ``upload.json``."""
        work_folder.require()
        out_folder.require()
        cipher = out / f"{source.name}.age"
        encrypted = backup_crypto.encrypt_file(
            source,
            cipher,
            recipients,
            plain_dir_fd=work_folder.fd,
            cipher_dir_fd=out_folder.fd,
        )
        out_folder.sync(cipher.name)
        file = {
            "name": cipher.name,
            "sha256": encrypted.cipher.sha256_hex,
            "md5": encrypted.cipher.md5_b64,
        }
        return encrypted, UploadFile.model_validate(file)

    dumps: list[UploadFile] = []
    databases: dict[DatabaseName, SealedDatabase] = {}
    for name, path in plain.items():
        encrypted, sealed = encrypt(path)
        dumps.append(sealed)
        databases[name] = SealedDatabase(
            **dict(facts.databases[name]),
            plain_bytes=encrypted.plain_bytes,
            plain_sha256=encrypted.plain_sha256,
            cipher_bytes=encrypted.cipher_bytes,
            cipher_sha256=sealed.sha256,
        )
        if not keep_plain:
            work_folder.remove((path.name,))
    header = {name: getattr(facts, name) for name in _Header.model_fields}
    # In the work folder, so that nothing readable is ever in the output folder.
    description = work / SET_FILE
    work_folder.require()
    _write_private(
        description, BackupSet(**header, databases=databases), dir_fd=work_folder.fd
    )
    _, sealed_description = encrypt(description)
    stamp = facts.taken_at.astimezone(UTC).strftime(backup.STAMP_FORMAT)
    manifest = UploadManifest(
        version=1,
        prefix=(
            f"{facts.installation}/{facts.system_identifier}/"
            f"{stamp}-{secrets.token_hex(4)}/"
        ),
        taken_at=facts.taken_at,
        files=(*dumps, sealed_description),
    )
    work_folder.require()
    out_folder.require()
    _write_private(out / UPLOAD_FILE, manifest, dir_fd=out_folder.fd)
    out_folder.sync(UPLOAD_FILE)
    return manifest


def seal_set(
    environ: Mapping[str, str],
    work_folder: Folder,
    out_folder: Folder,
    *,
    keep_plain: bool = False,
) -> UploadManifest:
    """Encrypt what ``dump_set`` wrote for every recipient, without a database login.

    The plain files are deleted, also after an error; one that cannot be removed is
    logged or ends the run. Only ``keep_plain`` leaves the dumps and ``facts.json``
    after success, for the check that restores them.

    An earlier set in the output folder stays until everything that the new one needs
    has been checked. After a later error the folder holds none of the set's files.
    When another run uses one of the folders, or the work folder is refused, nothing is
    deleted. The caller calls ``discard`` of both folders when a signal ends this
    function.
    """
    work, out = work_folder.path, out_folder.path
    work_folder.hold(_PLAIN_FILES, opener=_open_own_directory)
    try:
        _require_apart(work, out)
        out_folder.hold(opener=_open_private_directory)
        given = _read_input(environ, work_folder, out_folder)
        out_folder.claim(_SEALED_FILES)
        out_folder.clear()
        work_folder.remove((SET_FILE,))
        manifest = _seal(given, work_folder, out_folder, keep_plain=keep_plain)
        work_folder.remove((SET_FILE,) if keep_plain else _PLAIN_FILES)
    except LockTimeout:
        # Only the output folder is in use, so this run can be repeated.
        raise
    except BaseException:
        out_folder.discard()
        work_folder.discard()
        raise
    return manifest

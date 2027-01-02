"""Load a custom-format PostgreSQL archive and verify a backup set in a scratch database.

The daily restore check, restore drill and real restores share an archive filter.
``load`` refuses a superuser login and any target database that already holds
objects outside extensions.

``check_set`` restores the plain dumps of ``director-db backup dump`` (kept by
``backup seal --keep-plain``) into a dedicated scratch database (``restore_check``),
compares every table and sequence against ``facts.json``, rolls back the transaction
and removes the plain files after success, non-retryable failure and interruption
(preserving them on retryable lock timeouts and transient database errors).

Imported lazily by the CLI, because it uses ``backup`` and ``backup_set`` (the ``ops``
extra).
"""

import contextlib
import json
import os
import re
import select
import subprocess
import tempfile
import time
import uuid
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Final

from psycopg import sql
from sqlalchemy import Connection

from agent_director_db import backup, backup_set, digests, migrate
from agent_director_db.backup_types import (
    DEFAULT_BACKUP_LOCK_TIMEOUT_S,
    DEFAULT_CHECK_MAX_BYTES,
    DEFAULT_CHECK_TIMEOUT_S,
    BackupSetError,
    BackupTimeoutError,
    RestoreLoadError,
    RestorePreflightError,
    RestoreVerificationError,
)
from agent_director_db.engine import database_url
from agent_director_db.locks import (
    DEFAULT_POLL_INTERVAL_S,
    RESTORE_CHECK_LOCK_KEY,
    DatabaseUnavailable,
    LockTimeout,
    retryable_sqlstate,
)
from agent_director_db.termination import hold_signals, write_termination_message

SCRATCH_DATABASE: Final = "restore_check"
SCRATCH_NAME_PATTERN: Final = re.compile(r"^restore_check(?:_[a-z0-9_]+)?$")
CHECK_RECORD_PREFIX: Final = "agent-director restore-check v1 "
ARCHIVE_ENTRIES_TO_SKIP: Final = re.compile(
    r"^\d+;\s+\d+\s+\d+\s+(?:"
    r"SCHEMA - public(?: |$)"
    r"|COMMENT - SCHEMA public(?: |$)"
    r"|ACL - SCHEMA public(?: |$)"
    r"|EXTENSION - "
    r"|COMMENT - EXTENSION "
    r")"
)

_ALLOWED_PG_VARS: Final = frozenset(
    {
        "PGHOST",
        "PGPORT",
        "PGUSER",
        "PGPASSWORD",
        "PGDATABASE",
        "PGSSLMODE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGSSLCRL",
        "PGSSLCRLDIR",
        "PGSSLMINPROTOCOLVERSION",
        "PGSSLMAXPROTOCOLVERSION",
        "PGCHANNELBINDING",
        "PGCONNECT_TIMEOUT",
    }
)
_FORBIDDEN_PG_VARS: Final = frozenset(
    {
        "PGHOSTADDR",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGOPTIONS",
        "PGPASSFILE",
    }
)
_CONNINFO_PREFIXES: Final = ("postgresql://", "postgres://")

_RESTORE_LIST_FILE: Final = "restore.list"
CHECK_PLAIN_FILES: Final = (*backup_set.PLAIN_FILES, _RESTORE_LIST_FILE)
_PRIVATE_FILE: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW


def _pg_restore_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """Build a sanitized ``PG*`` environment matching ``engine.database_url``."""
    forbidden = sorted(name for name in _FORBIDDEN_PG_VARS if environ.get(name))
    if forbidden:
        raise RestorePreflightError(
            f"refusing to run pg_restore with unsupported libpq variable(s): "
            f"{', '.join(forbidden)}"
        )
    filtered = {
        name: value
        for name, value in environ.items()
        if name == "PATH" or name in _ALLOWED_PG_VARS
    }
    return backup.child_environment(filtered)


def _validate_target_database_name(database: str) -> None:
    if (
        not database
        or "=" in database
        or any(ch.isspace() for ch in database)
        or database.startswith(_CONNINFO_PREFIXES)
    ):
        raise RestorePreflightError(
            "refusing target database name: looks like a libpq conninfo string"
        )


def _pg_restore_major(
    pg_restore: str, environ: Mapping[str, str], budget: backup.Budget
) -> int:
    version = backup.run_tool(
        [pg_restore, "--version"], "pg_restore --version", environ, budget
    )
    if version.returncode != 0:
        raise RestorePreflightError("pg_restore --version failed")
    return backup.parse_major(version.stdout, "pg_restore")


def filter_archive_listing(listing: str) -> list[str]:
    """Remove schema and extension entries that collide with the target database."""
    return [
        line
        for line in listing.splitlines()
        if not ARCHIVE_ENTRIES_TO_SKIP.search(line)
    ]


def _write_list_file(
    lines: list[str],
    archive: Path,
    folder: backup_set.Folder | None,
) -> Path:
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    if folder is not None:
        folder.require()
        folder.remove((_RESTORE_LIST_FILE,))
        path = folder.path / _RESTORE_LIST_FILE
        fd = os.open(_RESTORE_LIST_FILE, _PRIVATE_FILE, 0o600, dir_fd=folder.fd)
    else:
        path = archive.with_name(f".restore-{uuid.uuid4().hex}.list")
        fd = os.open(path, _PRIVATE_FILE, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except BaseException:
        if folder is not None:
            with contextlib.suppress(Exception):
                folder.remove((_RESTORE_LIST_FILE,))
        else:
            path.unlink(missing_ok=True)
        raise
    return path


def load(
    archive: Path,
    connection: Connection,
    *,
    environ: Mapping[str, str],
    privileges: bool,
    budget: backup.Budget | None = None,
    folder: backup_set.Folder | None = None,
) -> None:
    """Load ``archive`` into the empty, non-superuser database behind ``connection``.

    ``environ`` provides the ``PG*`` variables and ``PATH`` for ``pg_restore``; its
    ``PGHOST``, ``PGPORT``, ``PGDATABASE`` and ``PGUSER`` must match ``connection``,
    and libpq redirect variables (such as ``PGHOSTADDR`` or ``PGSERVICE``) are refused. With
    ``privileges=False``, ``pg_restore`` receives ``--no-privileges`` so another role
    (such as ``restore_check``) can load a dump that sets default privileges for
    ``platform``. ``--create``, ``--clean`` and ``--role`` are never passed.
    """
    if not archive.is_file():
        raise RestorePreflightError(
            f"archive {archive} does not exist or is not a file"
        )

    restore_env = _pg_restore_environment(environ)

    row = connection.exec_driver_sql(
        "SELECT current_setting('is_superuser') = 'on' "
        "OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname = session_user AND rolsuper), "
        "current_database(), session_user, current_setting('server_version_num')::int"
    ).one()
    is_superuser, current_db, session_user, server_num = (
        bool(row[0]),
        str(row[1]),
        str(row[2]),
        int(row[3]),
    )
    if is_superuser:
        raise RestorePreflightError(
            "refusing to restore as a superuser; connect as an ordinary database owner"
        )
    try:
        env_url = database_url(restore_env)
    except ValueError as exc:
        raise RestorePreflightError(str(exc)) from None
    conn_url = connection.engine.url
    if (
        conn_url.host != env_url.host
        or (conn_url.port or 5432) != (env_url.port or 5432)
        or conn_url.database != env_url.database
        or conn_url.username != env_url.username
        or restore_env.get("PGDATABASE") != current_db
        or restore_env.get("PGUSER") != session_user
    ):
        raise RestorePreflightError(
            "PGHOST, PGPORT, PGDATABASE and PGUSER must match the target database connection"
        )
    _validate_target_database_name(current_db)

    existing = migrate.foreign_objects(connection, ignore=())
    if existing:
        sample = ", ".join(f"{kind} {name}" for kind, name in existing[:5])
        suffix = f" (and {len(existing) - 5} more)" if len(existing) > 5 else ""
        raise RestorePreflightError(
            f"target database {current_db!r} is not empty: found {sample}{suffix}"
        )

    effective_budget = budget or backup.Budget(DEFAULT_CHECK_TIMEOUT_S)
    with _restore_command(
        archive,
        restore_env,
        server_num,
        effective_budget,
        folder,
        privileges=privileges,
        checking=False,
    ) as argv:
        result = backup.run_tool(
            [*argv, "-d", current_db, str(archive)],
            "pg_restore",
            restore_env,
            effective_budget,
        )
        if result.returncode != 0:
            raise RestoreLoadError(
                f"pg_restore exited {result.returncode}: "
                f"{backup.first_line(result.stderr)}"
            )


@contextlib.contextmanager
def _restore_command(
    archive: Path,
    restore_env: Mapping[str, str],
    server_num: int,
    budget: backup.Budget,
    folder: backup_set.Folder | None,
    *,
    privileges: bool,
    checking: bool,
) -> Generator[list[str]]:
    pg_restore = backup.resolve_tool("pg_restore", restore_env.get("PATH"))
    client_major = _pg_restore_major(pg_restore, restore_env, budget)
    server_major = server_num // 10000
    if client_major < server_major:
        raise RestorePreflightError(
            f"pg_restore {client_major} is older than server {server_major}; "
            "it cannot load this dump"
        )

    listing = backup.run_tool(
        [pg_restore, "-l", str(archive)],
        "pg_restore --list",
        restore_env,
        budget,
    )
    if listing.returncode != 0:
        raise RestoreLoadError(
            f"pg_restore --list exited {listing.returncode}: "
            f"{backup.first_line(listing.stderr)}"
        )

    kept = filter_archive_listing(listing.stdout)
    entries = [
        line for line in kept if line.strip() and not line.lstrip().startswith(";")
    ]
    if not entries:
        raise RestoreLoadError(f"archive {archive.name} contains no restorable entries")

    # pg_restore emits its own BEGIN and COMMIT around large object data.
    # backup dump uses --schema=public, which never includes these entries.
    if checking and any(
        re.match(r"^\d+;\s+\d+\s+\d+\s+BLOBS?\b", line) for line in entries
    ):
        raise RestoreLoadError("restore check cannot load archives with large objects")

    list_path = _write_list_file(kept, archive, folder)
    try:
        argv = [
            pg_restore,
            "-L",
            str(list_path),
            "--no-owner",
            "--exit-on-error",
        ]
        if not privileges:
            argv.append("--no-privileges")
        yield argv
    finally:
        if folder is not None:
            with contextlib.suppress(Exception):
                folder.remove((_RESTORE_LIST_FILE,))
        else:
            list_path.unlink(missing_ok=True)


def _validate_scratch_env(environ: Mapping[str, str]) -> tuple[str, str]:
    database = environ.get("PGDATABASE", "")
    user = environ.get("PGUSER", "")
    if not SCRATCH_NAME_PATTERN.fullmatch(database):
        raise RestorePreflightError(
            f"refusing to run restore check against PGDATABASE={database!r}; "
            f"only the dedicated scratch database ({SCRATCH_DATABASE}) is allowed"
        )
    if not SCRATCH_NAME_PATTERN.fullmatch(user):
        raise RestorePreflightError(
            f"refusing to run restore check as PGUSER={user!r}; "
            f"only the dedicated scratch role ({SCRATCH_DATABASE}) is allowed"
        )
    return database, user


@dataclass(frozen=True)
class RestoreCheckRecord:
    """Summary for the termination log."""

    checked_at: datetime
    taken_at: datetime
    databases: tuple[str, ...]


def _format_utc(moment: datetime) -> str:
    if moment.tzinfo is None:
        raise ValueError("restore-check timestamps must be timezone-aware")
    utc = moment.astimezone(UTC).replace(tzinfo=None)
    return f"{utc.isoformat(timespec='microseconds')}Z"


def render_check_record(record: RestoreCheckRecord) -> str:
    databases = ",".join(sorted(record.databases))
    return (
        f"{CHECK_RECORD_PREFIX}status=ok "
        f"checked_at={_format_utc(record.checked_at)} "
        f"taken_at={_format_utc(record.taken_at)} "
        f"databases={databases}"
    )


@dataclass
class _ScratchSession:
    """One non-interactive psql connection for COPY, catalog reads and comparison."""

    client: subprocess.Popen[bytes]
    budget: backup.Budget
    errors: BinaryIO

    def finish(self) -> None:
        """Drain psql on EOF, producer failure, a broken pipe or final rollback."""
        self.client.communicate(timeout=self.budget.remaining("psql"))
        status = self.client.returncode
        if not status:
            return
        # Never log the server's message, which can include a row or SQL text.
        self.errors.seek(0)
        state = ""
        for line in self.errors:
            match = re.search(rb"(?:ERROR|FATAL|PANIC):\s+([0-9A-Z]{5})\s*$", line)
            if match:
                state = match[1].decode("ascii")
        detail = f"PostgreSQL SQLSTATE {state}" if state else f"psql exit {status}"
        if state == "53200":
            detail += (
                " (out of memory. Check max_locks_per_transaction and shared memory)"
            )
        if status == 2 or status < 0 or retryable_sqlstate(state):
            raise DatabaseUnavailable(
                f"{detail}. Check the server and retry the backup check"
            )
        raise RestoreLoadError(f"scratch restore failed ({detail})")

    def send(self, command: str) -> None:
        assert self.client.stdin is not None
        self.client.stdin.write((command + "\n").encode())
        self.client.stdin.flush()

    def query(self, statement: sql.Composable) -> list[dict[str, Any]]:
        # Only our queries produce output. One JSON line preserves arbitrary
        # quoted identifiers, nulls and booleans without a delimiter protocol.
        self.send(
            sql.SQL("SELECT coalesce(jsonb_agg(q), '[]') FROM ({}) q;")
            .format(statement)
            .as_string()
        )
        assert self.client.stdout is not None
        line = bytearray()
        while not line.endswith(b"\n"):
            ready, _, _ = select.select(
                [self.client.stdout], (), (), self.budget.remaining("scratch query")
            )
            if not ready:
                raise BackupTimeoutError("scratch query timed out")
            chunk = os.read(self.client.stdout.fileno(), 65536)
            if not chunk:
                self.finish()
                raise RestoreLoadError("scratch psql session failed")
            line.extend(chunk)
        return json.loads(line)

    def restore(
        self,
        archive: Path,
        env: Mapping[str, str],
        server_num: int,
        folder: backup_set.Folder,
    ) -> None:
        with _restore_command(
            archive,
            env,
            server_num,
            self.budget,
            folder,
            privileges=False,
            checking=True,
        ) as argv:
            # Stream COPY data directly. Suppress pg_restore's setval output.
            self.send(r"\o /dev/null")
            result = subprocess.run(
                [*argv, "--file=-", str(archive)],
                env=env,
                stdout=self.client.stdin,
                stderr=subprocess.DEVNULL,
                timeout=self.budget.remaining("pg_restore"),
                check=False,
            )
            if result.returncode:
                self.finish()
                raise RestoreLoadError(f"pg_restore failed for {archive.name}")
            self.send(r"\o")

    def restored_digests(self) -> digests.DatabaseDigests:
        for name, value in digests.TEXT_SETTINGS.items():
            self.send(
                sql.SQL("SET LOCAL {} = {};")
                .format(sql.Identifier(name), sql.Literal(value))
                .as_string()
            )

        def relations(kind: str) -> list[str]:
            rows = self.query(digests.RELATIONS.format(kind=sql.Literal(kind)))
            return [row["relname"] for row in rows]

        return digests.DatabaseDigests(
            tables={
                name: digests.TableDigest.model_validate(
                    self.query(digests.table_digest_query(name))[0]
                )
                for name in relations("r")
            },
            sequences={
                name: digests.SequenceState.model_validate(
                    self.query(digests.sequence_state_query(name))[0]
                )
                for name in relations("S")
            },
        )


@contextlib.contextmanager
def _scratch_session(
    env: Mapping[str, str], lock_timeout_s: float, timeout_s: float
) -> Generator[_ScratchSession]:
    psql = backup.resolve_tool("psql", env.get("PATH"))
    with contextlib.ExitStack() as stack:
        errors = stack.enter_context(tempfile.TemporaryFile())
        with hold_signals():
            client = stack.enter_context(
                subprocess.Popen(
                    [
                        psql,
                        "-XqAtw",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-v",
                        "VERBOSITY=sqlstate",
                        "-f",
                        "-",
                    ],
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=errors,
                )
            )
            # On failure or interruption disconnect without committing.
            stack.callback(client.kill)
        session = _ScratchSession(client, backup.Budget(lock_timeout_s), errors)
        try:
            lock = sql.SQL("SELECT pg_try_advisory_lock({}) AS acquired").format(
                sql.Literal(RESTORE_CHECK_LOCK_KEY)
            )
            try:
                while not session.query(lock)[0]["acquired"]:
                    time.sleep(
                        min(
                            DEFAULT_POLL_INTERVAL_S,
                            session.budget.remaining("restore-check lock"),
                        )
                    )
            except BackupTimeoutError:
                raise LockTimeout("timed out waiting for restore-check lock") from None
            session.budget = backup.Budget(timeout_s)
            session.send(
                "BEGIN ISOLATION LEVEL REPEATABLE READ; SET LOCAL search_path = pg_catalog;"
            )
            yield session
            session.send("ROLLBACK;")
            session.finish()
        except subprocess.TimeoutExpired:
            raise BackupTimeoutError("scratch restore timed out") from None
        except BrokenPipeError:
            session.finish()
            raise DatabaseUnavailable(
                "scratch connection lost. Retry the backup check"
            ) from None


def _verify_scratch_database(session: _ScratchSession, env: Mapping[str, str]) -> int:
    database, user = _validate_scratch_env(env)
    row = session.query(
        sql.SQL(
            "SELECT current_database() AS db, session_user AS login, current_user AS role, "
            "current_setting('is_superuser') = 'on' OR r.rolsuper OR r.rolcreaterole OR r.rolcreatedb AS privileged, "
            "pg_get_userbyid(d.datdba) AS owner, shobj_description(d.oid, 'pg_database') AS comment, "
            "current_setting('server_version_num')::int AS version "
            "FROM pg_roles r JOIN pg_database d ON d.datname = current_database() "
            "WHERE r.rolname = current_user"
        )
    )[0]
    if row["db"] != database or row["login"] != user or row["role"] != user:
        raise RestorePreflightError(
            "connected database or role differs from scratch settings"
        )
    if row["privileged"]:
        raise RestorePreflightError(
            f"scratch role {user!r} must not hold superuser, CREATEROLE or CREATEDB privileges"
        )
    if row["owner"] != user:
        raise RestorePreflightError(
            f"scratch role {user!r} must own scratch database {database!r}"
        )
    if row["comment"] is not None:
        raise RestorePreflightError(
            f"database {database!r} carries a database mark or foreign comment. "
            "Preserve it and select a new scratch database created from template0."
        )

    # PostgreSQL allocates user objects from FirstNormalObjectId (16384).
    # Check every local object catalog, even for objects with no dependencies
    # or owned by a pinned role. Large objects can have caller-chosen OIDs.
    catalogs = session.query(
        sql.SQL(
            "SELECT c.relname FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid "
            "WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind = 'r' "
            "AND NOT c.relisshared AND a.attname = 'oid' "
            # The private pg_user_mapping catalog requires a foreign server,
            # which is itself covered by pg_foreign_server.
            "AND c.relname NOT IN ('pg_user_mapping', 'pg_largeobject_metadata')"
        )
    )
    checks: list[sql.Composable] = [
        sql.SQL("SELECT 1 FROM pg_catalog.{} WHERE oid >= 16384").format(
            sql.Identifier(catalog["relname"])
        )
        for catalog in catalogs
    ]
    checks.append(sql.SQL("SELECT 1 FROM pg_catalog.pg_largeobject_metadata"))
    # Subscriptions belong to a database but live in a shared catalog.
    checks.append(
        sql.SQL(
            "SELECT 1 FROM pg_catalog.pg_subscription WHERE subdbid = "
            "(SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())"
        )
    )
    query = sql.SQL("SELECT EXISTS ({}) AS present").format(
        sql.SQL(" UNION ALL ").join(checks)
    )
    if session.query(query)[0]["present"]:
        raise RestorePreflightError(
            f"refusing scratch database {database!r}: it is not empty. "
            "Inspect and preserve any data, then provision an empty scratch database from template0."
        )
    return int(row["version"])


def check_set(
    environ: Mapping[str, str],
    folder: backup_set.Folder,
    *,
    max_bytes: int = DEFAULT_CHECK_MAX_BYTES,
    lock_timeout_s: float = DEFAULT_BACKUP_LOCK_TIMEOUT_S,
    timeout_s: float = DEFAULT_CHECK_TIMEOUT_S,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[backup_set.DatabaseName, digests.DatabaseDigests]:
    """Restore every dump in ``folder`` into the scratch database and verify its digests.

    Requires an empty database and rolls back every load. Removes the plain files
    from ``folder`` on success and non-retryable failure. Retryable errors preserve
    the plain files so a retry after exit 75 can succeed. When another process holds
    ``folder``, nothing is deleted and ``LockTimeout`` is raised.
    """
    if max_bytes <= 0:
        raise RestorePreflightError("--max-bytes must be a positive integer")

    folder.hold(CHECK_PLAIN_FILES, opener=backup_set.open_own_directory)
    try:
        _validate_scratch_env(environ)
        env = _pg_restore_environment(environ)
        facts, _ = backup_set.read_facts(folder)
        for name, db_facts in facts.databases.items():
            dump_size = backup_set.regular_size(folder, backup_set.dump_name(name))
            largest = max(db_facts.database_bytes, dump_size)
            if largest > max_bytes:
                raise RestorePreflightError(
                    f"the {name} database ({largest} bytes) exceeds --max-bytes "
                    f"({max_bytes}); raise --max-bytes if the volume has room"
                )

        checked: dict[backup_set.DatabaseName, digests.DatabaseDigests] = {}
        with _scratch_session(env, lock_timeout_s, timeout_s) as session:
            server_num = _verify_scratch_database(session, env)
            for name, expected in facts.databases.items():
                try:
                    backup_set.verify_plain_dump(
                        folder, backup_set.dump_name(name), expected, session.budget
                    )
                except BackupSetError as exc:
                    raise RestoreLoadError(str(exc)) from None
            for name, expected in facts.databases.items():
                archive = folder.path / backup_set.dump_name(name)
                session.send("SAVEPOINT archive;")
                session.restore(archive, env, server_num, folder)
                actual = session.restored_digests()
                differences = digests.compare(expected, actual)
                if differences:
                    raise RestoreVerificationError(
                        f"{name} backup failed restore check: " + "; ".join(differences)
                    )
                checked[name] = actual
                session.send("ROLLBACK TO archive; RELEASE archive;")
        folder.clear()
        record = RestoreCheckRecord(clock(), facts.taken_at, tuple(sorted(checked)))
        write_termination_message(render_check_record(record))
        return checked
    except BaseException as exc:
        with hold_signals():
            if isinstance(exc, LockTimeout):
                with contextlib.suppress(Exception):
                    folder.remove((_RESTORE_LIST_FILE,))
            else:
                folder.discard()
        raise

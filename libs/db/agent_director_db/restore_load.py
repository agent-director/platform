"""Load a custom-format PostgreSQL archive and verify a backup set in a scratch database.

``load`` holds the single archive filter used by the daily restore check, the restore
drill and real restores. It refuses a superuser login and any target database that
already holds objects outside extensions.

``check_set`` restores the plain dumps of ``director-db backup dump`` (kept by
``backup seal --keep-plain``) into a dedicated scratch database (``restore_check``),
compares every table and sequence against ``facts.json``, empties the scratch database
and removes the plain files after success, non-retryable failure and interruption
(preserving them on retryable lock timeouts and transient database errors).

Imported lazily by the CLI, because it uses ``backup`` and ``backup_set`` (the ``ops``
extra).
"""

import contextlib
import logging
import os
import re
import select
import subprocess
import time
import uuid
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from psycopg import sql
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from agent_director_db import backup, backup_set, digests, migrate
from agent_director_db.backup_types import (
    DEFAULT_BACKUP_LOCK_TIMEOUT_S,
    DEFAULT_CHECK_MAX_BYTES,
    DEFAULT_CHECK_TIMEOUT_S,
    RestoreLoadError,
    RestorePreflightError,
    RestoreVerificationError,
)
from agent_director_db.engine import database_url
from agent_director_db.locks import (
    RESTORE_CHECK_LOCK_KEY,
    LockTimeout,
    acquire_restore_check_lock,
    transient_error,
)
from agent_director_db.termination import hold_signals, write_termination_message

SCRATCH_DATABASE: Final = "restore_check"
SCRATCH_NAME_PATTERN: Final = re.compile(r"^restore_check(?:_[a-z0-9_]+)?$")
CHECK_RECORD_PREFIX: Final = "agent-director restore-check v1 "
SCRATCH_MARKER: Final = CHECK_RECORD_PREFIX + "scratch"
_CHECK_RECORD_PATTERN: Final = re.compile(
    r"^agent-director restore-check v1 "
    r"status=ok "
    r"checked_at=(?P<checked_at>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z) "
    r"taken_at=(?P<taken_at>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z) "
    r"databases=(?P<databases>[a-z0-9_]+(?:,[a-z0-9_]+)*)$"
)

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
_CLEANUP_CONNECT_TIMEOUT: Final = "5"
_CLEANUP_LOCK_TIMEOUT: Final = "10s"
_CLEANUP_STATEMENT_TIMEOUT: Final = "30s"

_logger = logging.getLogger("agent_director_db.restore_load")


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
    client: subprocess.Popen[bytes] | None = None,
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
    pg_restore = backup.resolve_tool("pg_restore", restore_env.get("PATH"))
    client_major = _pg_restore_major(pg_restore, restore_env, effective_budget)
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
        effective_budget,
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
        if client is not None:
            # New connections are disabled. Stream to an existing session
            # without buffering the dump in memory.
            assert client.stdin is not None
            try:
                result_sql = subprocess.run(
                    [*argv, "--file=-", str(archive)],
                    env=restore_env,
                    stdout=client.stdin,
                    stderr=subprocess.DEVNULL,
                    timeout=effective_budget.remaining("pg_restore"),
                    check=False,
                )
                client.stdin.close()
                status = client.wait(timeout=effective_budget.remaining("psql"))
            except subprocess.TimeoutExpired:
                raise RestoreLoadError("scratch restore timed out") from None
            finally:
                with hold_signals():
                    client.kill()
                    client.wait()
            if result_sql.returncode or status:
                raise RestoreLoadError(f"pg_restore or psql failed for {archive.name}")
            return
        argv += ["-d", current_db, str(archive)]
        result = backup.run_tool(argv, "pg_restore", restore_env, effective_budget)
        if result.returncode != 0:
            raise RestoreLoadError(
                f"pg_restore exited {result.returncode}: "
                f"{backup.first_line(result.stderr)}"
            )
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
    """The last successful scratch-database restore check recorded on the database."""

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


def parse_check_record(comment: str | None) -> RestoreCheckRecord | None:
    """Parse a ``restore-check v1`` database comment, or ``None`` if absent/invalid."""
    if not comment:
        return None
    match = _CHECK_RECORD_PATTERN.fullmatch(comment)
    if match is None:
        return None
    databases = tuple(match.group("databases").split(","))
    if (
        len(set(databases)) != len(databases)
        or any(name not in backup_set.DATABASE_NAMES for name in databases)
        or list(databases) != sorted(databases)
    ):
        return None
    try:
        record = RestoreCheckRecord(
            checked_at=datetime.fromisoformat(match.group("checked_at")).astimezone(
                UTC
            ),
            taken_at=datetime.fromisoformat(match.group("taken_at")).astimezone(UTC),
            databases=databases,
        )
        return record if render_check_record(record) == comment else None
    except (ValueError, OverflowError):
        return None


def read_last_check(
    connection: Connection, *, database: str = SCRATCH_DATABASE
) -> RestoreCheckRecord | None:
    """Read the last successful restore check from ``pg_shdescription``.

    Works from any database and any role on the same PostgreSQL server without
    connecting to ``restore_check``.
    """
    comment = digests.run_sql(
        connection,
        sql.SQL(
            "SELECT shobj_description(oid, 'pg_database') "
            "FROM pg_database WHERE datname = {}"
        ).format(sql.Literal(database)),
    ).scalar_one_or_none()
    return parse_check_record(str(comment) if comment is not None else None)


def _set_database_comment(
    connection: Connection, database: str, comment: str | None
) -> None:
    value = sql.SQL("NULL") if comment is None else sql.Literal(comment)
    digests.run_sql(
        connection,
        sql.SQL("COMMENT ON DATABASE {} IS {}").format(sql.Identifier(database), value),
    )


def _record_check_success(
    connection: Connection,
    database: str,
    record: RestoreCheckRecord,
) -> str:
    rendered = render_check_record(record)
    _set_database_comment(connection, database, rendered)
    return rendered


def _verify_scratch_database(
    connection: Connection,
    environ: Mapping[str, str],
) -> tuple[str, str, str | None]:
    expected_db, expected_user = _validate_scratch_env(environ)
    row = connection.exec_driver_sql(
        "SELECT current_database(), session_user, current_user, "
        "current_setting('is_superuser') = 'on', "
        "r.rolsuper, r.rolcreaterole, r.rolcreatedb, "
        "pg_get_userbyid(d.datdba), "
        "shobj_description(d.oid, 'pg_database') "
        "FROM pg_roles AS r "
        "JOIN pg_database AS d ON d.datname = current_database() "
        "WHERE r.rolname = current_user"
    ).one()
    (
        current_db,
        session_user,
        current_user,
        is_super,
        rolsuper,
        rolcreaterole,
        rolcreatedb,
        owner,
        comment,
    ) = (
        str(row[0]),
        str(row[1]),
        str(row[2]),
        bool(row[3]),
        bool(row[4]),
        bool(row[5]),
        bool(row[6]),
        str(row[7]),
        None if row[8] is None else str(row[8]),
    )
    if current_db != expected_db or not SCRATCH_NAME_PATTERN.fullmatch(current_db):
        raise RestorePreflightError(
            f"connected database {current_db!r} is not the scratch database"
        )
    if (
        session_user != expected_user
        or current_user != expected_user
        or not SCRATCH_NAME_PATTERN.fullmatch(current_user)
    ):
        raise RestorePreflightError(
            f"connected role {current_user!r} is not the scratch role"
        )
    if is_super or rolsuper or rolcreaterole or rolcreatedb:
        raise RestorePreflightError(
            f"scratch role {current_user!r} must not hold superuser, "
            "CREATEROLE or CREATEDB privileges"
        )
    if owner != current_user:
        raise RestorePreflightError(
            f"scratch role {current_user!r} must own scratch database {current_db!r}"
        )
    if comment not in (None, SCRATCH_MARKER) and parse_check_record(comment) is None:
        raise RestorePreflightError(
            f"refusing to touch database {current_db!r}: it carries a database mark "
            "or foreign comment"
        )
    return current_db, current_user, comment


def _claim_scratch_database(
    connection: Connection, environ: Mapping[str, str]
) -> tuple[str, str, str]:
    """Recheck under the restore lock and mark an empty database before any cleanup."""
    database, role, comment = _verify_scratch_database(connection, environ)

    # PostgreSQL allocates user objects from FirstNormalObjectId (16384).
    # Check every local object catalog, even for objects with no dependencies
    # or owned by a pinned role. Large objects can have caller-chosen OIDs.
    catalogs = connection.exec_driver_sql(
        "SELECT c.relname FROM pg_catalog.pg_class c "
        "JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid "
        "WHERE c.relnamespace = 'pg_catalog'::regnamespace AND c.relkind = 'r' "
        "AND NOT c.relisshared AND a.attname = 'oid' "
        # The private pg_user_mapping catalog requires a foreign server,
        # which is itself covered by pg_foreign_server.
        "AND c.relname NOT IN ('pg_user_mapping', 'pg_largeobject_metadata')"
    )
    checks: list[sql.Composable] = [
        sql.SQL("SELECT 1 FROM pg_catalog.{} WHERE oid >= 16384").format(
            sql.Identifier(name)
        )
        for (name,) in catalogs
    ]
    checks.append(sql.SQL("SELECT 1 FROM pg_catalog.pg_largeobject_metadata"))
    # Subscriptions belong to a database but live in a shared catalog.
    checks.append(
        sql.SQL(
            "SELECT 1 FROM pg_catalog.pg_subscription WHERE subdbid = "
            "(SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())"
        )
    )
    query = sql.SQL("SELECT EXISTS ({})").format(sql.SQL(" UNION ALL ").join(checks))
    if digests.run_sql(connection, query).scalar_one():
        raise RestorePreflightError(
            f"refusing scratch database {database!r}: it is not empty. "
            "Inspect and preserve any data, then provision an empty scratch database."
        )
    if comment is not None:
        return database, role, comment
    _set_database_comment(connection, database, SCRATCH_MARKER)
    return database, role, SCRATCH_MARKER


def _empty_scratch(connection: Connection, role: str) -> None:
    if connection.exec_driver_sql(
        "SELECT datallowconn FROM pg_database WHERE datname = current_database()"
    ).scalar_one():
        raise RestorePreflightError(
            "scratch database reopened during restore. Inspect its contents "
            "and provision an empty scratch database before retrying."
        )
    digests.run_sql(
        connection,
        sql.SQL("DROP OWNED BY {} CASCADE").format(sql.Identifier(role)),
    )


def _revoke_public_access(connection: Connection, database: str) -> None:
    digests.run_sql(
        connection,
        sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(
            sql.Identifier(database)
        ),
    )


def _try_acquire_restore_check_lock(connection: Connection) -> bool:
    return bool(
        connection.execute(
            text("SELECT pg_try_advisory_lock(:key)"),
            {"key": RESTORE_CHECK_LOCK_KEY},
        ).scalar_one()
    )


def _set_ddl_timeouts(connection: Connection) -> None:
    connection.exec_driver_sql(f"SET lock_timeout = '{_CLEANUP_LOCK_TIMEOUT}'")
    connection.exec_driver_sql(
        f"SET statement_timeout = '{_CLEANUP_STATEMENT_TIMEOUT}'"
    )


def _reset_session_timeouts(connection: Connection) -> None:
    connection.exec_driver_sql("SET lock_timeout = '0'")
    backup_set.limit_idle_session(connection)


@contextlib.contextmanager
def _exclusive_scratch(
    conn: Connection, environ: Mapping[str, str], count: int, budget: backup.Budget
) -> Generator[list[subprocess.Popen[bytes]]]:
    """Block new sessions, including superusers, before checking for objects."""
    database = environ["PGDATABASE"]
    env = _pg_restore_environment(environ)
    psql = backup.resolve_tool("psql", env.get("PATH"))
    control = backup_set.create_keepalive_engine({**environ, "PGDATABASE": "postgres"})
    with contextlib.ExitStack() as stack:
        stack.callback(control.dispose)
        admin = stack.enter_context(control.connect()).execution_options(
            isolation_level="AUTOCOMMIT"
        )
        _set_ddl_timeouts(admin)
        clients: list[subprocess.Popen[bytes]] = []
        pids = {conn.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()}
        for _ in range(count):
            client = stack.enter_context(
                subprocess.Popen(
                    [
                        psql,
                        "-XqAtw",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-c",
                        "SELECT pg_backend_pid()",
                        "-c",
                        r"\o /dev/null",
                        "-f",
                        "-",
                    ],
                    env=env,
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            )
            stack.callback(client.kill)
            clients.append(client)
            assert client.stdout is not None
            ready, _, _ = select.select(
                [client.stdout], (), (), budget.remaining("psql startup")
            )
            pid = client.stdout.readline().strip() if ready else b""
            if not pid.isdigit():
                raise RestorePreflightError("cannot establish scratch psql session")
            pids.add(int(pid))

        # PostgreSQL disallows changing ALLOW_CONNECTIONS to false from the
        # target itself. The same non-superuser owner can do it from postgres.
        alter = sql.SQL("ALTER DATABASE {} ALLOW_CONNECTIONS ").format(
            sql.Identifier(database)
        )
        try:
            with hold_signals():
                digests.run_sql(admin, alter + sql.SQL("false"))
                stack.callback(digests.run_sql, admin, alter + sql.SQL("true"))
            # A disconnected client can still have a backend finishing its exit.
            # Keep admission closed and inspect the catalog only after it has gone.
            deadline = time.monotonic() + min(1.0, budget.remaining("session drain"))
            while True:
                closed = conn.exec_driver_sql(
                    "SELECT NOT datallowconn AND pg_stat_get_db_numbackends(oid) = %s "
                    "AND NOT EXISTS (SELECT FROM pg_prepared_xacts WHERE database = current_database()) "
                    "FROM pg_database WHERE datname = current_database()",
                    (len(pids),),
                ).scalar_one()
                active = set(
                    conn.exec_driver_sql(
                        "SELECT pid FROM pg_stat_activity WHERE datname = current_database()"
                    ).scalars()
                )
                if closed and active == pids:
                    break
                if time.monotonic() >= deadline:
                    raise RestorePreflightError(
                        f"cannot isolate {database!r}: close other sessions and resolve prepared transactions before retrying"
                    )
                time.sleep(0.05)
            yield clients
        finally:
            with hold_signals():
                stack.close()


def cleanup_scratch(environ: Mapping[str, str]) -> bool:
    """After losing the original session, never infer object provenance from a comment."""
    try:
        _validate_scratch_env(environ)
        cleanup_env = {
            **environ,
            "PGCONNECT_TIMEOUT": environ.get(
                "PGCONNECT_TIMEOUT", _CLEANUP_CONNECT_TIMEOUT
            ),
        }
        engine = backup_set.create_keepalive_engine(cleanup_env)
        try:
            with engine.connect() as raw:
                conn = raw.execution_options(isolation_level="AUTOCOMMIT")
                _set_ddl_timeouts(conn)
                _verify_scratch_database(conn, cleanup_env)
                if not _try_acquire_restore_check_lock(conn):
                    _logger.warning(
                        "skipping scratch cleanup: another restore check holds the lock"
                    )
                    return False
                with _exclusive_scratch(conn, cleanup_env, 0, backup.Budget(30)):
                    _claim_scratch_database(conn, cleanup_env)
                return True
        finally:
            engine.dispose()
    except Exception as exc:  # noqa: BLE001 - cleanup must not mask a signal or error
        _logger.error("cleaning up the scratch database failed: %s", exc)
        return False


def check_set(
    environ: Mapping[str, str],
    folder: backup_set.Folder,
    *,
    max_bytes: int = DEFAULT_CHECK_MAX_BYTES,
    lock_timeout_s: float = DEFAULT_BACKUP_LOCK_TIMEOUT_S,
    timeout_s: float = DEFAULT_CHECK_TIMEOUT_S,
    on_scratch_locked: Callable[[], None] | None = None,
    on_scratch_cleaned: Callable[[], None] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[backup_set.DatabaseName, digests.DatabaseDigests]:
    """Restore every dump in ``folder`` into the scratch database and verify its digests.

    Requires an empty database and cleans up each load under exclusive access,
    and removes the plain files from ``folder`` on both success and non-retryable
    failure. Retryable errors (``LockTimeout`` and transient database errors) preserve
    the plain files so a retry after exit 75 can succeed. When another process holds
    ``folder``, nothing is deleted and ``LockTimeout`` is raised.
    """
    if max_bytes <= 0:
        raise RestorePreflightError("--max-bytes must be a positive integer")

    folder.hold(CHECK_PLAIN_FILES, opener=backup_set.open_own_directory)
    scratch_dirty = False
    engine = None
    previous_comment: str | None = None
    try:
        _validate_scratch_env(environ)
        _pg_restore_environment(environ)
        backup.resolve_tool("pg_restore", environ.get("PATH"))
        facts, _ = backup_set.read_facts(folder)
        for name, db_facts in facts.databases.items():
            dump_size = backup_set.regular_size(folder, backup_set.dump_name(name))
            largest = max(db_facts.database_bytes, dump_size)
            if largest > max_bytes:
                raise RestorePreflightError(
                    f"the {name} database ({largest} bytes) exceeds --max-bytes "
                    f"({max_bytes}); raise --max-bytes if the volume has room"
                )

        engine = backup_set.create_keepalive_engine(environ)
        checked: dict[backup_set.DatabaseName, digests.DatabaseDigests] = {}
        with engine.connect() as raw, contextlib.ExitStack() as sessions:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            _reset_session_timeouts(conn)
            _verify_scratch_database(conn, environ)
            acquire_restore_check_lock(conn, timeout_s=lock_timeout_s)
            budget = backup.Budget(timeout_s)
            clients = sessions.enter_context(
                _exclusive_scratch(conn, environ, len(facts.databases), budget)
            )
            # Re-verify under the lock so ``previous_comment`` reflects any check
            # that completed while we waited and refuses any foreign comment added.
            current_db, current_user, previous_comment = _claim_scratch_database(
                conn, environ
            )
            if on_scratch_locked is not None:
                on_scratch_locked()
            try:
                _set_ddl_timeouts(conn)
                _revoke_public_access(conn, current_db)
                for name, expected in facts.databases.items():
                    _reset_session_timeouts(conn)
                    archive = folder.path / backup_set.dump_name(name)
                    scratch_dirty = True
                    # Keep the control session alive while the restore client runs.
                    conn.exec_driver_sql("SET idle_session_timeout = '0'")
                    load(
                        archive,
                        conn,
                        environ=environ,
                        privileges=False,
                        budget=budget,
                        folder=folder,
                        client=clients.pop(),
                    )
                    _reset_session_timeouts(conn)
                    actual = digests.snapshot_digests(
                        conn,
                        lock_timeout_s=lock_timeout_s,
                        remaining=budget.remaining,
                    )
                    differences = digests.compare(expected, actual)
                    _set_ddl_timeouts(conn)
                    _empty_scratch(conn, current_user)
                    _revoke_public_access(conn, current_db)
                    _set_database_comment(conn, current_db, previous_comment)
                    scratch_dirty = False
                    if differences:
                        raise RestoreVerificationError(
                            f"{name} backup failed restore check: "
                            + "; ".join(differences)
                        )
                    checked[name] = actual
                # Remove plain files BEFORE recording status=ok so a failed cleanup
                # never publishes a passing check record.
                folder.clear()
                record = RestoreCheckRecord(
                    checked_at=clock(),
                    taken_at=facts.taken_at,
                    databases=tuple(sorted(checked)),
                )
                try:
                    _set_ddl_timeouts(conn)
                    rendered = _record_check_success(conn, current_db, record)
                except DBAPIError as exc:
                    raise RestoreLoadError(
                        "recording restore check failed after plain files were removed"
                    ) from exc
                write_termination_message(rendered)
                if on_scratch_cleaned is not None:
                    on_scratch_cleaned()
            except BaseException:
                # Clean up while ``conn`` is still open and still holds the advisory lock.
                with hold_signals():
                    if scratch_dirty and not conn.closed and not conn.invalidated:
                        try:
                            _set_ddl_timeouts(conn)
                            _empty_scratch(conn, current_user)
                            _revoke_public_access(conn, current_db)
                            _set_database_comment(conn, current_db, previous_comment)
                            scratch_dirty = False
                        except Exception as exc:  # noqa: BLE001 - fall back to fresh connection
                            _logger.warning(
                                "in-session scratch cleanup failed; falling back: %s",
                                exc,
                            )
                raise
        engine.dispose()
        engine = None
        return checked
    except BaseException as exc:
        retryable = isinstance(exc, LockTimeout) or (
            isinstance(exc, DBAPIError)
            and transient_error(exc, "backup check") is not None
        )
        with hold_signals():
            if engine is not None:
                with contextlib.suppress(Exception):
                    engine.dispose()
                engine = None
            if scratch_dirty and cleanup_scratch(environ):
                scratch_dirty = False
            if not scratch_dirty and on_scratch_cleaned is not None:
                on_scratch_cleaned()
            if retryable:
                with contextlib.suppress(Exception):
                    folder.remove((_RESTORE_LIST_FILE,))
            else:
                folder.discard()
        raise

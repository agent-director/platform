"""Load a custom-format PostgreSQL archive and verify a backup set in a scratch database.

``load`` holds the single archive filter used by the daily restore check, the restore
drill and real restores. It refuses a superuser login and any target database that
already holds objects outside extensions.

``check_set`` restores the plain dumps of ``director-db backup dump`` (kept by
``backup seal --keep-plain``) into a dedicated scratch database (``restore_check``),
compares every table and sequence against ``facts.json``, empties the scratch database
and removes the plain files after success, error and interruption.

Imported lazily by the CLI, because it uses ``backup`` and ``backup_set`` (the ``ops``
extra).
"""

import contextlib
import logging
import os
import re
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from psycopg import sql
from sqlalchemy import Connection

from agent_director_db import backup, backup_set, digests, migrate
from agent_director_db.backup_types import (
    DEFAULT_CHECK_MAX_BYTES,
    DEFAULT_CHECK_TIMEOUT_S,
    RestoreLoadError,
    RestorePreflightError,
    RestoreVerificationError,
)
from agent_director_db.locks import acquire_restore_check_lock
from agent_director_db.termination import write_termination_message

SCRATCH_DATABASE: Final = "restore_check"
SCRATCH_NAME_PATTERN: Final = re.compile(r"^restore_check(?:_[a-z0-9_]+)?$")
CHECK_RECORD_PREFIX: Final = "agent-director restore-check v1 "
_CHECK_RECORD_PATTERN: Final = re.compile(
    r"^agent-director restore-check v1 "
    r"status=ok "
    r"checked_at=(?P<checked_at>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z) "
    r"taken_at=(?P<taken_at>[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z) "
    r"databases=(?P<databases>[a-z0-9_,]+)$"
)

ARCHIVE_ENTRIES_TO_SKIP: Final = re.compile(
    r" SCHEMA - public| COMMENT - SCHEMA public| ACL - SCHEMA public"
    r"| EXTENSION - | COMMENT - EXTENSION "
)

_RESTORE_LIST_FILE: Final = "restore.list"
CHECK_PLAIN_FILES: Final = (*backup_set.PLAIN_FILES, _RESTORE_LIST_FILE)
_PRIVATE_FILE: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
_CLEANUP_CONNECT_TIMEOUT: Final = "5"

_logger = logging.getLogger("agent_director_db.restore_load")


def _pg_restore_major(
    pg_restore: str, environ: Mapping[str, str], budget: backup.Budget
) -> int:
    version = backup._run_tool(
        [pg_restore, "--version"], "pg_restore --version", environ, budget
    )
    if version.returncode != 0:
        raise RestorePreflightError("pg_restore --version failed")
    return backup._major(version.stdout, "pg_restore")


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
    with os.fdopen(fd, "wb") as handle:
        handle.write(payload)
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
    ``PGDATABASE`` and ``PGUSER`` must match ``connection``. With ``privileges=False``,
    ``pg_restore`` receives ``--no-privileges`` so another role (such as
    ``restore_check``) can load a dump that sets default privileges for ``platform``.
    ``--create``, ``--clean`` and ``--role`` are never passed.
    """
    if not archive.is_file():
        raise RestorePreflightError(
            f"archive {archive} does not exist or is not a file"
        )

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
    if environ.get("PGDATABASE") != current_db or environ.get("PGUSER") != session_user:
        raise RestorePreflightError(
            "PGDATABASE and PGUSER must match the target database connection"
        )

    existing = migrate.foreign_objects(connection, ignore=())
    if existing:
        sample = ", ".join(f"{kind} {name}" for kind, name in existing[:5])
        suffix = f" (and {len(existing) - 5} more)" if len(existing) > 5 else ""
        raise RestorePreflightError(
            f"target database {current_db!r} is not empty: found {sample}{suffix}"
        )

    effective_budget = budget or backup.Budget(DEFAULT_CHECK_TIMEOUT_S)
    pg_restore = backup.resolve_tool("pg_restore", environ.get("PATH"))
    client_major = _pg_restore_major(pg_restore, environ, effective_budget)
    server_major = server_num // 10000
    if client_major < server_major:
        raise RestorePreflightError(
            f"pg_restore {client_major} is older than server {server_major}; "
            "it cannot load this dump"
        )

    listing = backup._run_tool(
        [pg_restore, "-l", str(archive)],
        "pg_restore --list",
        environ,
        effective_budget,
    )
    if listing.returncode != 0:
        raise RestoreLoadError(
            f"pg_restore --list exited {listing.returncode}: "
            f"{backup._first_line(listing.stderr)}"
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
        argv += ["-d", current_db, str(archive)]
        result = backup._run_tool(argv, "pg_restore", environ, effective_budget)
        if result.returncode != 0:
            raise RestoreLoadError(
                f"pg_restore exited {result.returncode}: "
                f"{backup._first_line(result.stderr)}"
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
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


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
    return RestoreCheckRecord(
        checked_at=datetime.fromisoformat(match.group("checked_at")),
        taken_at=datetime.fromisoformat(match.group("taken_at")),
        databases=tuple(match.group("databases").split(",")),
    )


def read_last_check(
    connection: Connection, *, database: str = SCRATCH_DATABASE
) -> RestoreCheckRecord | None:
    """Read the last successful restore check from ``pg_shdescription``.

    Works from any database and any role on the same PostgreSQL server without
    connecting to ``restore_check``.
    """
    comment = digests._run(
        connection,
        sql.SQL(
            "SELECT shobj_description(oid, 'pg_database') "
            "FROM pg_database WHERE datname = {}"
        ).format(sql.Literal(database)),
    ).scalar_one_or_none()
    return parse_check_record(str(comment) if comment is not None else None)


def _record_check_success(
    connection: Connection,
    database: str,
    record: RestoreCheckRecord,
) -> str:
    rendered = render_check_record(record)
    digests._run(
        connection,
        sql.SQL("COMMENT ON DATABASE {} IS {}").format(
            sql.Identifier(database), sql.Literal(rendered)
        ),
    )
    return rendered


def _verify_scratch_database(
    connection: Connection,
    environ: Mapping[str, str],
    facts: backup_set.SetFacts | None = None,
) -> tuple[str, str]:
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
    if facts is not None and current_db in facts.databases:
        raise RestorePreflightError(
            f"target database {current_db!r} is one of the backed-up databases"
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
    if comment is not None and parse_check_record(comment) is None:
        raise RestorePreflightError(
            f"refusing to touch database {current_db!r}: it carries a database mark "
            "or foreign comment"
        )
    return current_db, current_user


def _empty_scratch(connection: Connection, role: str) -> None:
    digests._run(
        connection,
        sql.SQL("DROP OWNED BY {} CASCADE").format(sql.Identifier(role)),
    )


def _revoke_public_access(connection: Connection, database: str) -> None:
    digests._run(
        connection,
        sql.SQL("REVOKE ALL ON DATABASE {} FROM PUBLIC").format(
            sql.Identifier(database)
        ),
    )


def cleanup_scratch(environ: Mapping[str, str]) -> None:
    """Best-effort ``DROP OWNED BY <scratch_role> CASCADE`` after an interruption.

    Re-verifies every scratch invariant before issuing ``DROP OWNED``, so it can
    never touch a live database. Failures are logged and never mask the caller's exit.
    """
    try:
        _validate_scratch_env(environ)
        cleanup_env = {
            **environ,
            "PGCONNECT_TIMEOUT": environ.get(
                "PGCONNECT_TIMEOUT", _CLEANUP_CONNECT_TIMEOUT
            ),
        }
        engine = backup_set._create_engine(cleanup_env)
        try:
            with engine.connect() as raw:
                conn = raw.execution_options(isolation_level="AUTOCOMMIT")
                _, current_user = _verify_scratch_database(conn, cleanup_env)
                _empty_scratch(conn, current_user)
        finally:
            engine.dispose()
    except Exception as exc:  # noqa: BLE001 - cleanup must not mask a signal or error
        _logger.error("cleaning up the scratch database failed: %s", exc)


def check_set(
    environ: Mapping[str, str],
    folder: backup_set.Folder,
    *,
    max_bytes: int = DEFAULT_CHECK_MAX_BYTES,
    lock_timeout_s: float = 300.0,
    timeout_s: float = DEFAULT_CHECK_TIMEOUT_S,
    on_scratch_locked: Callable[[], None] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> dict[backup_set.DatabaseName, digests.DatabaseDigests]:
    """Restore every dump in ``folder`` into the scratch database and verify its digests.

    Empties the scratch database before each load and after each check (and on error),
    and removes the plain files from ``folder`` on both success and failure. When
    another process holds ``folder``, nothing is deleted and ``LockTimeout`` is raised.
    """
    if max_bytes <= 0:
        raise RestorePreflightError("--max-bytes must be a positive integer")

    folder.hold(CHECK_PLAIN_FILES, opener=backup_set._open_own_directory)
    scratch_locked = False
    engine = None
    active_conn: Connection | None = None
    scratch_user: str | None = None
    try:
        _validate_scratch_env(environ)
        backup.resolve_tool("pg_restore", environ.get("PATH"))
        facts, _ = backup_set._read_facts(folder)
        for name, db_facts in facts.databases.items():
            dump_size = backup_set._regular_size(folder, backup_set._dump_name(name))
            largest = max(db_facts.database_bytes, dump_size)
            if largest > max_bytes:
                raise RestorePreflightError(
                    f"the {name} database ({largest} bytes) exceeds --max-bytes "
                    f"({max_bytes}); raise --max-bytes if the volume has room"
                )

        engine = backup_set._create_engine(environ)
        checked: dict[backup_set.DatabaseName, digests.DatabaseDigests] = {}
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            active_conn = conn
            backup_set._limit_idle_session(conn)
            current_db, current_user = _verify_scratch_database(conn, environ, facts)
            scratch_user = current_user
            acquire_restore_check_lock(conn, timeout_s=lock_timeout_s)
            scratch_locked = True
            if on_scratch_locked is not None:
                on_scratch_locked()
            budget = backup.Budget(timeout_s)
            _revoke_public_access(conn, current_db)
            for name, expected in facts.databases.items():
                _empty_scratch(conn, current_user)
                archive = folder.path / backup_set._dump_name(name)
                load(
                    archive,
                    conn,
                    environ=environ,
                    privileges=False,
                    budget=budget,
                    folder=folder,
                )
                actual = digests.snapshot_digests(
                    conn,
                    lock_timeout_s=lock_timeout_s,
                    remaining=budget.remaining,
                )
                differences = digests.compare(expected, actual)
                _empty_scratch(conn, current_user)
                if differences:
                    raise RestoreVerificationError(
                        f"{name} backup failed restore check: " + "; ".join(differences)
                    )
                checked[name] = actual
            record = RestoreCheckRecord(
                checked_at=clock(),
                taken_at=facts.taken_at,
                databases=tuple(sorted(checked)),
            )
            rendered = _record_check_success(conn, current_db, record)
            write_termination_message(rendered)
            active_conn = None
        engine.dispose()
        engine = None
        folder.clear()
        return checked
    except BaseException:
        if scratch_locked and scratch_user is not None:
            cleaned = False
            if active_conn is not None and not active_conn.invalidated:
                try:
                    _empty_scratch(active_conn, scratch_user)
                    cleaned = True
                except Exception:  # noqa: BLE001 - fall back to fresh connection
                    cleaned = False
            if not cleaned:
                cleanup_scratch(environ)
        if engine is not None:
            with contextlib.suppress(Exception):
                engine.dispose()
        folder.discard()
        raise

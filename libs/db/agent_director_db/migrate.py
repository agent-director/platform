"""The advisory-lock migration runner.

``upgrade`` waits for the database and every runtime and probe role, then opens
one migration connection and takes the session-level migration lock on it. That
same connection refuses a schema that is ahead of the image and a database whose
mark forbids a migration (``database_mark``), re-asserts the baseline grants,
refuses a runtime role that does not hold the privileges the baseline gives it
(``runtime_grants``), decides between a fresh install, an up-to-date schema and
a pending upgrade, runs the backup hook before touching a managed schema,
applies Alembic, verifies the stored revision, re-asserts the grants again and
checks the runtime roles once more. An empty database is marked before its first
revision, and a schema without a mark once it is at head.

Alembic checks the roles inside each applied revision's transaction
(``migrations/env.py``; deferred to head when a later revision introduces a new
runtime role), so a refusal rolls that revision back. Because the lock and the
DDL share a session, losing the session rolls the DDL back together with the
lock.
"""

import contextlib
import logging
import os
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import alembic.command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, create_engine, text
from sqlalchemy.exc import DBAPIError, OperationalError

from agent_director_db import database_mark, runtime_grants
from agent_director_db.backup_types import BackupHook, BackupReceipt
from agent_director_db.engine import create_sync, database_url
from agent_director_db.locks import (
    MIGRATION_LOCK_KEY,
    LockTimeout,
    acquire_migration_lock,
    lock_held_by_session,
)
from agent_director_db.migrations import helpers

PACKAGE_DIR = Path(__file__).resolve().parent
ALEMBIC_INI = PACKAGE_DIR / "alembic.ini"
VERSIONS_DIR = PACKAGE_DIR / "migrations" / "versions"
SCHEMA_HEAD_FILE = PACKAGE_DIR / "SCHEMA_HEAD"

# Extra revision directories applied after the packaged one; tests append here.
EXTRA_VERSION_LOCATIONS: list[str] = []

MIGRATION_OPTIONS = (
    "-c lock_timeout=10s -c statement_timeout=0 "
    "-c client_connection_check_interval=10s -c search_path=public"
)
KEEPALIVES: dict[str, str | int] = {
    "keepalives": 1,
    "keepalives_idle": 30,
    "keepalives_interval": 10,
    "keepalives_count": 5,
}
_READINESS_POLL_S = 2.0

_logger = logging.getLogger("agent_director_db.migrate")


class UpgradeOutcome(StrEnum):
    FRESH_INSTALL = "FRESH_INSTALL"
    UP_TO_DATE = "UP_TO_DATE"
    UPGRADED = "UPGRADED"


@dataclass(frozen=True)
class UpgradeResult:
    outcome: UpgradeOutcome
    from_rev: str | None
    to_rev: str
    backup: BackupReceipt | None = None


class UnmanagedSchemaError(Exception):
    """``public`` holds objects that no Alembic revision created."""


class SchemaAheadError(Exception):
    """The database holds a revision that this image does not know."""


class ReadinessTimeout(LockTimeout):
    """The database or one of the required roles did not become available in time."""


def create_migration_engine(environ: Mapping[str, str]) -> Engine:
    """An engine whose connections fail fast on lock waits but never time out DDL.

    Its connections resolve unqualified names in ``public`` only. While a statement
    runs, the server checks every ``client_connection_check_interval`` whether the
    client has closed the connection. That does not notice a node that is gone
    without closing it, and nothing is checked while the session is idle, as it is
    during the backup: the server's keepalive probes, set when the migration lock
    is taken (``locks.SERVER_KEEPALIVES``), cover both. The client's own
    keepalives below tell this process that the server is gone.
    """
    return create_engine(
        database_url(environ),
        hide_parameters=True,
        connect_args={"options": MIGRATION_OPTIONS, **KEEPALIVES},
    )


def alembic_config(version_locations: Sequence[str] | None = None) -> Config:
    """The packaged Alembic config with the revision directories applied.

    ``version_locations`` must be set before any ``ScriptDirectory`` is built:
    Alembic reads the revision graph from the main option, not from ``env.py``.
    """
    extra = EXTRA_VERSION_LOCATIONS if version_locations is None else version_locations
    config = Config(str(ALEMBIC_INI))
    joined = os.pathsep.join([str(VERSIONS_DIR), *extra])
    config.set_main_option("version_locations", joined.replace("%", "%%"))
    return config


def schema_head(config: Config | None = None) -> str:
    head = ScriptDirectory.from_config(config or alembic_config()).get_current_head()
    if head is None:
        raise RuntimeError("the revision chain has no head")
    return head


def wait_for_readiness(
    environ: Mapping[str, str], roles: Sequence[str], deadline: float
) -> Engine:
    """Return an engine whose database answers and in which every role exists."""
    engine = create_sync(environ)
    reported: str | None = None
    while True:
        problem: str | None
        try:
            with engine.connect() as probe:
                missing = [
                    role
                    for role in roles
                    if probe.execute(
                        text("SELECT 1 FROM pg_roles WHERE rolname = :name"),
                        {"name": role},
                    ).first()
                    is None
                ]
            problem = (
                f"waiting for operator to create role {missing[0]}" if missing else None
            )
        except OperationalError:
            # The driver message can carry connection details; keep it out of logs.
            problem = "database not reachable"
        if problem is None:
            return engine
        if problem != reported:
            _logger.warning("%s", problem)
            reported = problem
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            engine.dispose()
            raise ReadinessTimeout(problem) from None
        time.sleep(min(_READINESS_POLL_S, remaining))


_FOREIGN_OBJECTS_SQL = text(
    """
    SELECT 'relation' AS kind, c.relname AS name
    FROM pg_class AS c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')
      AND NOT (c.relname = ANY(:ignore))
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend AS d
        WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
    UNION ALL
    SELECT 'function', p.proname
    FROM pg_proc AS p
    WHERE p.pronamespace = 'public'::regnamespace
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend AS d
        WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
    UNION ALL
    SELECT 'type', t.typname
    FROM pg_type AS t
    WHERE t.typnamespace = 'public'::regnamespace
      AND t.typtype <> 'm'
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend AS d
        WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid AND d.deptype = 'e')
      AND NOT EXISTS (
        SELECT 1 FROM pg_class AS c
        WHERE c.oid = t.typrelid AND t.typrelid <> 0 AND c.relkind <> 'c')
      AND NOT EXISTS (
        SELECT 1 FROM pg_type AS e WHERE e.oid = t.typelem AND e.typarray = t.oid)
    ORDER BY 1, 2
    """
)


def foreign_objects(
    conn: Connection, *, ignore: Sequence[str] = ("alembic_version",)
) -> list[tuple[str, str]]:
    """Objects in ``public`` that are neither in ``ignore`` nor extension members.

    Relation row types and implicit array types follow their relation or element
    type, so they are skipped here and reported through it.
    """
    rows = conn.execute(_FOREIGN_OBJECTS_SQL, {"ignore": list(ignore)}).all()
    return [(row[0], row[1]) for row in rows]


def _version_table_exists(conn: Connection) -> bool:
    return (
        conn.execute(text("SELECT to_regclass('public.alembic_version')")).scalar_one()
        is not None
    )


def current_revision(conn: Connection) -> str | None:
    if not _version_table_exists(conn):
        return None
    heads = MigrationContext.configure(conn).get_current_heads()
    if not heads:
        return None
    if len(heads) > 1:
        listed = ", ".join(sorted(heads))
        raise SchemaAheadError(
            f"public.alembic_version holds {len(heads)} revisions ({listed}); "
            "only a single linear revision is supported"
        )
    return heads[0]


def _pending_count(script: ScriptDirectory, current: str | None, head: str) -> int:
    if current == head:
        return 0
    return len(list(script.iterate_revisions(head, current or "base")))


def applied_revisions(script: ScriptDirectory, current: str) -> frozenset[str]:
    """``current`` and every revision before it."""
    return frozenset(
        revision.revision for revision in script.iterate_revisions(current, "base")
    )


def stored_revisions(conn: Connection) -> frozenset[str] | None:
    """The revisions the database holds, or ``None`` before the first one.

    Raises ``SchemaAheadError`` when this image does not know the stored one.
    """
    current = current_revision(conn)
    if current is None:
        return None
    script = ScriptDirectory.from_config(alembic_config())
    require_known_revision(current, script)
    return applied_revisions(script, current)


def reassert_baseline_grants(conn: Connection) -> None:
    """Re-issue the database, schema and ``alembic_version`` grants and the revokes.

    A filtered restore loses these. The revokes are ``TEMPORARY`` and ``CREATE``
    from ``PUBLIC``, and ``TEMPORARY`` on the database and ``CREATE`` on
    ``public`` from every runtime role and the probe role by name. The table,
    sequence, column and function privileges and the default privileges of a
    runtime role that was dropped and created again are not re-issued here:
    ``runtime_grants`` refuses that role instead.

    Every role of this image is named, also one that a pending revision
    introduces: these privileges give no access to a table but
    ``alembic_version``, and the revision grants the rest.
    """
    owner = conn.execute(text("SELECT current_user")).scalar_one()
    runtime_roles = helpers.runtime_roles()
    probe = helpers.probe_role()
    statements = [
        *helpers.baseline_grant_statements(
            owner,
            runtime_roles,
            probe,
            alembic_version_exists=_version_table_exists(conn),
        ),
        *helpers.runtime_revoke_statements([*runtime_roles, probe]),
    ]
    for statement in statements:
        conn.execute(text(statement))


def _set_isolation(conn: Connection, level: str) -> None:
    """Change the isolation of a connection that has no transaction open."""
    if conn.in_transaction():
        conn.commit()
    conn.execution_options(isolation_level=level)


def _apply_revisions(
    conn: Connection,
    config: Config,
    before_migrate: Callable[[Connection], None] | None,
) -> None:
    """Run Alembic on ``conn``, which must be idle and at its default isolation."""
    # Handed over untouched: any statement run here first would leave the
    # connection in a transaction, and Alembic would then commit nothing.
    if before_migrate is not None:
        before_migrate(conn)
    config.attributes["connection"] = conn
    try:
        alembic.command.upgrade(config, "head")
    finally:
        config.attributes.pop("connection", None)
    if conn.in_transaction():
        conn.commit()


def require_known_revision(
    current: str,
    script: ScriptDirectory | None = None,
    head: str | None = None,
) -> None:
    """Raise ``SchemaAheadError`` when ``current`` is not a revision of this image.

    ``script`` and ``head`` default to the packaged revision chain.
    """
    if script is None:
        script = ScriptDirectory.from_config(alembic_config())
    if head is None:
        head = schema_head()
    known = {revision.revision for revision in script.walk_revisions()}
    if current not in known:
        raise SchemaAheadError(
            f"the database is at {current}, which this image does not know "
            f"(its head is {head}): the image is older than the schema; "
            f"roll forward to the release that wrote {current}, or restore"
        )


def upgrade(
    environ: Mapping[str, str],
    *,
    lock_timeout_s: float,
    backup: BackupHook,
    version_locations: Sequence[str] | None = None,
    before_migrate: Callable[[Connection], None] | None = None,
) -> UpgradeResult:
    """Bring the database to head under the migration lock.

    ``before_migrate`` is a test seam that receives the migration connection
    before Alembic runs.
    """
    deadline = time.monotonic() + lock_timeout_s
    config = alembic_config(version_locations)
    script = ScriptDirectory.from_config(config)
    head = schema_head(config)

    wait_for_readiness(
        environ, (*helpers.runtime_roles(), helpers.probe_role()), deadline
    ).dispose()
    engine = create_migration_engine(environ)
    try:
        with engine.connect() as conn:
            _set_isolation(conn, "AUTOCOMMIT")
            acquire_migration_lock(conn, timeout_s=lock_timeout_s, deadline=deadline)
            try:
                return _locked_upgrade(
                    config, script, head, conn, backup, before_migrate
                )
            finally:
                # Closing the session releases the lock too, so a dead
                # connection must not mask the original error.
                with contextlib.suppress(DBAPIError):
                    if conn.in_transaction():
                        conn.rollback()
                    conn.execution_options(isolation_level="AUTOCOMMIT")
                    conn.execute(
                        text("SELECT pg_advisory_unlock(:key)"),
                        {"key": MIGRATION_LOCK_KEY},
                    )
    finally:
        engine.dispose()


def _mark_if_missing(conn: Connection) -> None:
    """Mark a database that has a schema at head and no mark.

    The mark is read again here, because a comment that somebody made during the
    backup or the DDL must not be overwritten.
    """
    if isinstance(database_mark.read(conn), database_mark.Missing):
        database_mark.write(conn, database_mark.Open())
        _logger.info("the database had a schema and no mark; marked it as open")


def _locked_upgrade(
    config: Config,
    script: ScriptDirectory,
    head: str,
    conn: Connection,
    backup: BackupHook,
    before_migrate: Callable[[Connection], None] | None,
) -> UpgradeResult:
    """Everything that runs under the lock, on the session that holds it.

    ``conn`` is autocommit while the lock is polled and the pre-DDL statements
    run, and returns to the engine's isolation level for Alembic.
    """
    # Re-read under the lock: another pod may have finished while this one waited.
    current = current_revision(conn)
    if current is not None:
        require_known_revision(current, script, head)
    mark = database_mark.require_migratable(conn)
    # Before the DDL: a restored database has lost its default privileges, and
    # every function a revision creates would otherwise be born executable.
    reassert_baseline_grants(conn)
    if current is not None:
        # Refused before any backup or DDL: a revision applied over a role
        # without its default privileges would leave its new tables ungranted.
        # Before pending revisions run, the database is judged by the revisions
        # it holds; at head every entry applies, matching the post-DDL check.
        is_head = _pending_count(script, current, head) == 0
        runtime_grants.verify_runtime_role_grants(
            conn, None if is_head else applied_revisions(script, current)
        )
        if is_head:
            _mark_if_missing(conn)
            return UpgradeResult(UpgradeOutcome.UP_TO_DATE, current, head)

    receipt: BackupReceipt | None = None
    if current is not None:
        receipt = backup.before_upgrade(current, head)
        outcome = UpgradeOutcome.UPGRADED
    else:
        leftovers = foreign_objects(conn)
        if leftovers:
            kind, name = leftovers[0]
            raise UnmanagedSchemaError(
                f"public holds {len(leftovers)} object(s) that no revision created "
                f"(first: {kind} {name!r}) and alembic_version is empty or missing; "
                "refusing to migrate without a backup"
            )
        outcome = UpgradeOutcome.FRESH_INSTALL
        if isinstance(mark, database_mark.Missing):
            # Before the first revision: an install that dies half-way must not
            # look like a schema that was filled from a dump.
            database_mark.write(conn, database_mark.Open())

    # The backup hook above ran while this session sat idle holding the lock.
    _set_isolation(conn, "READ COMMITTED")
    _apply_revisions(conn, config, before_migrate)
    _set_isolation(conn, "AUTOCOMMIT")

    if not lock_held_by_session(conn):
        raise RuntimeError("the migration lock was lost while migrating")
    stored = current_revision(conn)
    if stored != head:
        raise RuntimeError(f"expected revision {head} after upgrade, found {stored}")
    reassert_baseline_grants(conn)
    runtime_grants.verify_runtime_role_grants(conn)
    _mark_if_missing(conn)
    return UpgradeResult(outcome, current, head, receipt)

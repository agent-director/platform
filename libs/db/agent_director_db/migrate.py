"""The advisory-lock migration runner.

``upgrade`` waits for the database and every runtime and probe role, takes the
session-level migration lock on a dedicated autocommit connection, decides
between a fresh install, an up-to-date schema and a pending upgrade, runs the
backup hook before touching a managed schema, applies Alembic on a second
connection, verifies the stored revision on the lock connection, and
re-asserts the baseline grants.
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

MIGRATION_OPTIONS = "-c lock_timeout=10s -c statement_timeout=0"
_KEEPALIVES: dict[str, str | int] = {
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


class ReadinessTimeout(LockTimeout):
    """The database or one of the required roles did not become available in time."""


def create_migration_engine(environ: Mapping[str, str]) -> Engine:
    """An engine whose connections fail fast on lock waits but never time out DDL."""
    return create_engine(
        database_url(environ),
        hide_parameters=True,
        connect_args={"options": MIGRATION_OPTIONS, **_KEEPALIVES},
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


def _wait_for_readiness(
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
      AND c.relname <> 'alembic_version'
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


def foreign_objects(conn: Connection) -> list[tuple[str, str]]:
    """Objects in ``public`` that are neither ``alembic_version`` nor extension members.

    Relation row types and implicit array types follow their relation or element
    type, so they are skipped here and reported through it.
    """
    return [(row[0], row[1]) for row in conn.execute(_FOREIGN_OBJECTS_SQL).all()]


def _version_table_exists(conn: Connection) -> bool:
    return (
        conn.execute(text("SELECT to_regclass('public.alembic_version')")).scalar_one()
        is not None
    )


def current_revision(conn: Connection) -> str | None:
    if not _version_table_exists(conn):
        return None
    return MigrationContext.configure(conn).get_current_revision()


def _pending_count(script: ScriptDirectory, current: str | None, head: str) -> int:
    if current == head:
        return 0
    return len(list(script.iterate_revisions(head, current or "base")))


def reassert_baseline_grants(conn: Connection) -> None:
    """Re-issue the grants a filtered restore or a recreated role would have lost."""
    owner = conn.execute(text("SELECT current_user")).scalar_one()
    for statement in helpers.baseline_grant_statements(
        owner,
        helpers.runtime_roles(),
        helpers.probe_role(),
        alembic_version_exists=_version_table_exists(conn),
    ):
        conn.execute(text(statement))


def _upgrade_on_second_connection(
    environ: Mapping[str, str],
    config: Config,
    before_migrate: Callable[[Connection], None] | None,
) -> None:
    engine = create_migration_engine(environ)
    try:
        with engine.connect() as migration:
            # Handed over untouched: any statement run here first would leave the
            # connection in a transaction, and Alembic would then commit nothing.
            if before_migrate is not None:
                before_migrate(migration)
            config.attributes["connection"] = migration
            alembic.command.upgrade(config, "head")
            if migration.in_transaction():
                migration.commit()
    finally:
        config.attributes.pop("connection", None)
        engine.dispose()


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

    engine = _wait_for_readiness(
        environ, (*helpers.runtime_roles(), helpers.probe_role()), deadline
    )
    try:
        with engine.connect() as lock_conn:
            lock_conn = lock_conn.execution_options(isolation_level="AUTOCOMMIT")
            acquire_migration_lock(
                lock_conn, timeout_s=lock_timeout_s, deadline=deadline
            )
            try:
                return _locked_upgrade(
                    environ, config, script, head, lock_conn, backup, before_migrate
                )
            finally:
                # Closing the session releases the lock too, so a dead
                # connection must not mask the original error.
                with contextlib.suppress(DBAPIError):
                    lock_conn.execute(
                        text("SELECT pg_advisory_unlock(:key)"),
                        {"key": MIGRATION_LOCK_KEY},
                    )
    finally:
        engine.dispose()


def _locked_upgrade(
    environ: Mapping[str, str],
    config: Config,
    script: ScriptDirectory,
    head: str,
    lock_conn: Connection,
    backup: BackupHook,
    before_migrate: Callable[[Connection], None] | None,
) -> UpgradeResult:
    # Re-read under the lock: another pod may have finished while this one waited.
    current = current_revision(lock_conn)
    if current is not None and _pending_count(script, current, head) == 0:
        reassert_baseline_grants(lock_conn)
        return UpgradeResult(UpgradeOutcome.UP_TO_DATE, current, head)

    receipt: BackupReceipt | None = None
    if current is not None:
        receipt = backup.before_upgrade(current, head)
        outcome = UpgradeOutcome.UPGRADED
    else:
        leftovers = foreign_objects(lock_conn)
        if leftovers:
            kind, name = leftovers[0]
            raise UnmanagedSchemaError(
                f"public holds {len(leftovers)} object(s) that no revision created "
                f"(first: {kind} {name!r}) and alembic_version is empty or missing; "
                "refusing to migrate without a backup"
            )
        outcome = UpgradeOutcome.FRESH_INSTALL

    _upgrade_on_second_connection(environ, config, before_migrate)

    if not lock_held_by_session(lock_conn):
        raise RuntimeError("the migration lock was lost while migrating")
    stored = current_revision(lock_conn)
    if stored != head:
        raise RuntimeError(f"expected revision {head} after upgrade, found {stored}")
    reassert_baseline_grants(lock_conn)
    return UpgradeResult(outcome, current, head, receipt)

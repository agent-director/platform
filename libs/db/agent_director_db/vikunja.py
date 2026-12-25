"""Pre-migration inspection and backup coordination for the Vikunja database.

``prepare`` waits for PostgreSQL, reads ``public.migration`` and classifies the
database relative to the image's expected migration head and count. It refuses
an unmanaged database and a database that is ahead of the image, skips backup on
a fresh or current database, and invokes the backup hook before pending
migrations. It never repairs or deletes data and never imports ``contracts`` or
the ``[ops]`` extra.
"""

import logging
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import Connection, text

from agent_director_db import migrate
from agent_director_db.backup_types import BackupHook, BackupReceipt
from agent_director_db.engine import create_sync

MIGRATION_ID_PATTERN = re.compile(r"[0-9]{14}")

_logger = logging.getLogger("agent_director_db.vikunja")


@dataclass(frozen=True)
class VikunjaState:
    head: str
    count: int
    has_schema_init: bool = False


class MigrationStatus(StrEnum):
    FRESH = "FRESH"
    UNMANAGED = "UNMANAGED"
    CURRENT = "CURRENT"
    AHEAD = "AHEAD"
    BEHIND = "BEHIND"


@dataclass(frozen=True)
class PrepareResult:
    status: MigrationStatus
    db_head: str
    db_count: int
    expected_head: str
    expected_count: int
    backup: BackupReceipt | None = None


class VikunjaSchemaAheadError(Exception):
    """The Vikunja database holds migrations newer than this image expects."""


def read_state(conn: Connection) -> VikunjaState | None:
    """Return the recorded Vikunja migration state, or ``None`` if absent."""
    exists = conn.execute(text("SELECT to_regclass('public.migration')")).scalar_one()
    if exists is None:
        return None
    ids = [
        str(row[0])
        for row in conn.execute(text("SELECT id FROM public.migration")).all()
    ]
    numeric = [row_id for row_id in ids if MIGRATION_ID_PATTERN.fullmatch(row_id)]
    return VikunjaState(
        head=max(numeric, default=""),
        count=len(numeric),
        has_schema_init="SCHEMA_INIT" in ids,
    )


def classify(
    state: VikunjaState | None,
    has_other_objects: bool,
    expected_head: str,
    expected_count: int,
) -> MigrationStatus:
    """Classify the Vikunja database relative to the image's expected state."""
    if state is None and not has_other_objects:
        return MigrationStatus.FRESH
    if state is None and has_other_objects:
        return MigrationStatus.UNMANAGED
    assert state is not None
    if state.head == expected_head and state.count == expected_count:
        return MigrationStatus.CURRENT
    if state.head > expected_head or (
        state.head == expected_head and state.count > expected_count
    ):
        return MigrationStatus.AHEAD
    return MigrationStatus.BEHIND


def _users_missing_or_empty(conn: Connection) -> bool:
    if conn.execute(text("SELECT to_regclass('public.users')")).scalar_one() is None:
        return True
    return conn.execute(text("SELECT 1 FROM public.users LIMIT 1")).first() is None


def prepare(
    environ: Mapping[str, str],
    *,
    expected_head: str,
    expected_count: int,
    lock_timeout_s: float,
    backup: BackupHook,
) -> PrepareResult:
    """Inspect the Vikunja database and take a backup when migrations are pending."""
    if (
        not isinstance(expected_head, str)
        or MIGRATION_ID_PATTERN.fullmatch(expected_head) is None
    ):
        raise ValueError("expected_head must be exactly 14 digits")
    if (
        not isinstance(expected_count, int)
        or isinstance(expected_count, bool)
        or expected_count <= 0
    ):
        raise ValueError("expected_count must be a positive integer")
    if not math.isfinite(lock_timeout_s) or lock_timeout_s <= 0:
        raise ValueError("lock_timeout_s must be a positive finite number")

    migrate.wait_for_readiness(
        environ, roles=(), deadline=time.monotonic() + lock_timeout_s
    ).dispose()

    interrupted_install = False
    engine = create_sync(environ)
    try:
        with engine.connect() as conn:
            state = read_state(conn)
            other_objects = (
                migrate.foreign_objects(conn, ignore=()) if state is None else []
            )
            status = classify(state, bool(other_objects), expected_head, expected_count)
            db_head = "" if state is None else state.head
            db_count = 0 if state is None else state.count
            if (
                status == MigrationStatus.BEHIND
                and state is not None
                and state.has_schema_init
            ):
                interrupted_install = _users_missing_or_empty(conn)
    finally:
        engine.dispose()

    _logger.info(
        "vikunja schema state: db_head=%s db_count=%d expected_head=%s expected_count=%d status=%s",
        db_head or "none",
        db_count,
        expected_head,
        expected_count,
        status,
    )

    if status == MigrationStatus.UNMANAGED:
        names = ", ".join(f"{kind} {name}" for kind, name in other_objects)
        raise migrate.UnmanagedSchemaError(
            "public holds unmanaged object(s) and public.migration is missing: "
            f"{names}; refusing to continue without a backup"
        )
    if status in (MigrationStatus.FRESH, MigrationStatus.CURRENT):
        return PrepareResult(
            status=status,
            db_head=db_head,
            db_count=db_count,
            expected_head=expected_head,
            expected_count=expected_count,
        )
    if status == MigrationStatus.AHEAD:
        raise VikunjaSchemaAheadError(
            f"the Vikunja database is at head={db_head or 'none'} count={db_count}, "
            f"which is ahead of this image (head={expected_head} count={expected_count}): "
            "the image is older than the database; deploy the newer chart to fix this, "
            "and going back requires the restore procedure in the chart README"
        )

    if interrupted_install:
        _logger.warning(
            "SCHEMA_INIT is present in public.migration and public.users is missing or "
            "empty: the first installation was probably interrupted, the database holds "
            "no data, and recreating it is the fix"
        )
    receipt = backup.before_upgrade(db_head or "none", expected_head)
    return PrepareResult(
        status=status,
        db_head=db_head,
        db_count=db_count,
        expected_head=expected_head,
        expected_count=expected_count,
        backup=receipt,
    )

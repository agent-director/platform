"""The schema-migration advisory lock shared by the runner and the importer.

The lock is a session-level ``pg_try_advisory_lock`` polled on an autocommit
connection, so it is held across every transaction the holder opens and is
released when the session ends. This module imports neither Alembic nor any
operational dependency.
"""

import logging
import time
from dataclasses import dataclass

from sqlalchemy import Connection, text

# int.from_bytes(sha256(b"agent-director:schema-migrations")[:8], "big", signed=True)
MIGRATION_LOCK_KEY = -5596775485050641786

DEFAULT_POLL_INTERVAL_S = 2.0

_logger = logging.getLogger("agent_director_db.locks")


class LockTimeout(Exception):
    """The migration lock stayed held by another session for the whole wait."""


class LockConflict(LockTimeout):
    """A row lock timed out or a deadlock was detected; the work was rolled back.

    It is retryable and maps to the same exit code as the lock timeout.
    """


def lock_halves(key: int = MIGRATION_LOCK_KEY) -> tuple[int, int]:
    """Return the ``(classid, objid)`` that ``pg_locks`` shows for a 64-bit key.

    ``pg_locks`` exposes both halves as unsigned ``oid`` values, so the signed
    key is first mapped to its unsigned 64-bit representation.
    """
    unsigned = key & 0xFFFFFFFFFFFFFFFF
    return unsigned >> 32, unsigned & 0xFFFFFFFF


@dataclass(frozen=True)
class LockHolder:
    pid: int
    usename: str | None
    application_name: str | None
    client_addr: str | None

    def describe(self) -> str:
        return (
            f"pid {self.pid} (usename={self.usename or 'unknown'}, "
            f"application_name={self.application_name or 'unknown'}, "
            f"client_addr={self.client_addr or 'local'})"
        )


_HOLDER_SQL = text(
    """
    SELECT l.pid, a.usename, a.application_name, host(a.client_addr)
    FROM pg_locks AS l
    LEFT JOIN pg_stat_activity AS a ON a.pid = l.pid
    WHERE l.locktype = 'advisory'
      AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
      AND l.classid::bigint = :classid
      AND l.objid::bigint = :objid
      AND l.objsubid = 1
      AND l.granted
    ORDER BY l.pid
    """
)


def lock_holders(conn: Connection, key: int = MIGRATION_LOCK_KEY) -> list[LockHolder]:
    classid, objid = lock_halves(key)
    rows = conn.execute(_HOLDER_SQL, {"classid": classid, "objid": objid}).all()
    return [LockHolder(row[0], row[1], row[2], row[3]) for row in rows]


def lock_held_by_session(conn: Connection, key: int = MIGRATION_LOCK_KEY) -> bool:
    """Whether the session behind ``conn`` currently holds the advisory lock."""
    classid, objid = lock_halves(key)
    row = conn.execute(
        text(
            """
            SELECT 1 FROM pg_locks
            WHERE locktype = 'advisory'
              AND pid = pg_backend_pid()
              AND database = (SELECT oid FROM pg_database
                              WHERE datname = current_database())
              AND classid::bigint = :classid
              AND objid::bigint = :objid
              AND objsubid = 1
              AND granted
            """
        ),
        {"classid": classid, "objid": objid},
    ).first()
    return row is not None


def acquire_migration_lock(
    conn: Connection,
    *,
    timeout_s: float,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    deadline: float | None = None,
) -> None:
    """Take the session-level migration lock, polling until it is free.

    ``conn`` must be an autocommit connection that the caller keeps open for as
    long as the lock must be held. While waiting, the holder's pid, user name,
    application name and client address are logged whenever the holder changes.
    Raises :class:`LockTimeout` once ``timeout_s`` seconds (or the monotonic
    ``deadline``, when given) have passed.
    """
    if deadline is None:
        deadline = time.monotonic() + timeout_s
    last_logged: tuple[LockHolder, ...] | None = None
    while True:
        acquired = conn.execute(
            text("SELECT pg_try_advisory_lock(:key)"), {"key": MIGRATION_LOCK_KEY}
        ).scalar_one()
        if acquired:
            return
        holders = tuple(lock_holders(conn))
        if holders != last_logged:
            described = ", ".join(holder.describe() for holder in holders)
            _logger.warning(
                "waiting for migration lock held by %s",
                described or "an unknown session",
            )
            last_logged = holders
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LockTimeout("timed out waiting for the migration lock")
        time.sleep(min(poll_interval_s, remaining))

"""The schema-migration advisory lock shared by the runner and the importer.

The runner holds a session-level ``pg_try_advisory_lock`` on the connection that
runs its DDL, so the lock spans every transaction it opens and ends with the
session. The importer holds a transaction-level ``pg_try_advisory_xact_lock``
inside its apply transaction. An export and ``director-db backup dump`` hold it in
shared mode: readers run side by side and exclude the runner and the importer. All
use one key. Every session that takes the lock through this module asks the server to
probe its client, so the lock of a node that is gone ends with the probes
(``SERVER_KEEPALIVES``). The purge functions take the lock in SQL and set no probes.

The module also holds the retryable errors and ``transient_error``, which says
whether a database error is one of them. It imports neither Alembic nor any
operational dependency.
"""

import logging
import time
from dataclasses import dataclass
from typing import Final

import psycopg
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

# int.from_bytes(sha256(b"agent-director:schema-migrations")[:8], "big", signed=True)
MIGRATION_LOCK_KEY = -5596775485050641786

# int.from_bytes(sha256(b"agent-director:vikunja-provision")[:8], "big", signed=True)
VIKUNJA_PROVISION_LOCK_KEY = -3090582583330774909

# int.from_bytes(sha256(b"agent-director:restore-check")[:8], "big", signed=True)
RESTORE_CHECK_LOCK_KEY = -1319024734187102123

DEFAULT_POLL_INTERVAL_S = 2.0

SERVER_KEEPALIVES: Final = {
    "tcp_keepalives_idle": "30",
    "tcp_keepalives_interval": "10",
    "tcp_keepalives_count": "5",
}
"""The server's own probes of a client that holds the lock.

A node that loses power or its network sends nothing, and the operating system's
default lets the server keep the session, and the lock, for about two hours. With
these the server ends it after about 80 seconds, unless it was sending data: then
the operating system decides, usually after about 15 minutes. A Unix-socket connection
ignores them."""

_LOCK_STATES: Final = frozenset({"55P03", "40P01"})
_TRANSIENT_CLASSES: Final = frozenset({"08", "40", "53", "57", "58"})

_logger = logging.getLogger("agent_director_db.locks")


class LockTimeout(Exception):
    """Something else kept the work from starting, and a retry can help.

    An advisory lock stayed held for the whole wait (the migration lock, or that of
    ``vikunja provision``), or another session kept changing the tables that a
    backup reads. A folder that another backup command uses is refused at once.
    Subclasses cover other waits, such as that for the database itself.
    """


class LockConflict(LockTimeout):
    """A row or table lock timed out or a deadlock was detected; the work was rolled back.

    It is retryable and maps to the same exit code as the lock timeout.
    """


class DatabaseUnavailable(LockTimeout):
    """The database could not be reached, dropped the connection, shut down, ran
    out of a resource or timed the statement out; the work was rolled back or
    never started.

    It is retryable and maps to the same exit code as the lock timeout. A
    connection error during ``COMMIT`` is ambiguous: the work may have committed,
    so a caller checks with a dry run before it retries.
    """


def transient_error(error: DBAPIError, action: str) -> LockTimeout | None:
    """The retryable error that ``error`` stands for, or ``None`` when it is not one.

    ``action`` completes the message "retry the ...". A lock timeout or a deadlock
    is a ``LockConflict``. SQLSTATE classes 08, 40, 53, 57 and 58 are
    ``DatabaseUnavailable``, and so is an ``OperationalError`` without a SQLSTATE:
    the driver raises that when a connection is refused, cannot be opened or
    breaks, a wrong password included, so its message carries the driver's first
    line, which names the cause and never a password. Any other error, a
    programming error above all, is not retryable.
    """
    state = getattr(error.orig, "sqlstate", None)
    if state in _LOCK_STATES:
        return LockConflict(
            "a lock timed out or a deadlock was detected, and the open transaction "
            f"was rolled back; retry the {action}"
        )
    if isinstance(state, str) and state[:2] in _TRANSIENT_CLASSES:
        return DatabaseUnavailable(
            "the database was unavailable or interrupted the work (SQLSTATE class "
            f"{state[:2]}); retry the {action}"
        )
    if state is None and isinstance(error.orig, psycopg.OperationalError):
        lines = str(error.orig).strip().splitlines()
        cause = lines[0] if lines else "no reason given"
        return DatabaseUnavailable(
            "the database could not be reached, refused the connection or dropped "
            f"it: {cause}; retry the {action}"
        )
    return None


def lock_halves(key: int = MIGRATION_LOCK_KEY) -> tuple[int, int]:
    """Return the ``(classid, objid)`` that ``pg_locks`` shows for a 64-bit key.

    ``pg_locks`` exposes both halves as unsigned ``oid`` values, so the signed
    key is first mapped to its unsigned 64-bit representation.
    """
    unsigned = key & 0xFFFFFFFFFFFFFFFF
    return unsigned >> 32, unsigned & 0xFFFFFFFF


@dataclass(frozen=True)
class LockHolder:
    """A session that holds the lock, as the connected role may see it.

    ``client_addr`` is an address, ``local`` for a Unix-socket session, or
    ``hidden`` when PostgreSQL does not show this role the address of another
    role's session (``unknown`` when the session ended meanwhile).
    """

    pid: int
    usename: str | None
    application_name: str | None
    client_addr: str

    def describe(self) -> str:
        return (
            f"pid {self.pid} (usename={self.usename or 'unknown'}, "
            f"application_name={self.application_name or 'unknown'}, "
            f"client_addr={self.client_addr})"
        )


# A Unix-socket session has the port -1. A null port means the role may not see it.
_HOLDER_SQL = text(
    """
    SELECT l.pid, a.usename, a.application_name,
           CASE WHEN a.pid IS NULL THEN 'unknown'
                WHEN a.client_port IS NULL THEN 'hidden'
                ELSE coalesce(host(a.client_addr), 'local') END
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
    _poll_for_lock(
        conn,
        "SELECT pg_try_advisory_lock(:key)",
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
        deadline=deadline,
    )


def acquire_migration_xact_lock(
    conn: Connection,
    *,
    timeout_s: float,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    deadline: float | None = None,
    key: int = MIGRATION_LOCK_KEY,
    label: str = "migration lock",
) -> None:
    """Take a transaction-level advisory lock, polling until it is free.

    By default the lock shares its key with :func:`acquire_migration_lock`, so a
    session holder and a transaction holder exclude each other. ``COMMIT`` and
    ``ROLLBACK`` release it, so it never outlives or underlives the work done in
    the same transaction. ``conn`` must not be in autocommit mode. Waiting,
    logging and the timeout behave as for the session lock.
    """
    _poll_for_lock(
        conn,
        "SELECT pg_try_advisory_xact_lock(:key)",
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
        deadline=deadline,
        transaction=True,
        key=key,
        label=label,
    )


def acquire_migration_shared_lock(
    conn: Connection,
    *,
    timeout_s: float,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    deadline: float | None = None,
) -> None:
    """Take the migration lock in shared mode for the session, polling until free.

    Any number of readers hold it together, and it excludes the runner's session
    lock and the importer's transaction lock, which both take the same key
    exclusively. ``conn`` must be an autocommit connection that the caller keeps
    open for as long as the lock must be held, and the caller releases it with
    :func:`release_migration_shared_lock`. Waiting, logging and the timeout behave
    as for the exclusive lock.
    """
    _poll_for_lock(
        conn,
        "SELECT pg_try_advisory_lock_shared(:key)",
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
        deadline=deadline,
    )


def release_migration_shared_lock(conn: Connection) -> None:
    """Release the shared session lock that ``conn`` took."""
    conn.execute(
        text("SELECT pg_advisory_unlock_shared(:key)"), {"key": MIGRATION_LOCK_KEY}
    )


def acquire_restore_check_lock(
    conn: Connection,
    *,
    timeout_s: float,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    deadline: float | None = None,
) -> None:
    """Take the session-level restore-check lock on the scratch database."""
    _poll_for_lock(
        conn,
        "SELECT pg_try_advisory_lock(:key)",
        timeout_s=timeout_s,
        poll_interval_s=poll_interval_s,
        deadline=deadline,
        key=RESTORE_CHECK_LOCK_KEY,
        label="restore-check lock",
    )


def _poll_for_lock(
    conn: Connection,
    statement: str,
    *,
    timeout_s: float,
    poll_interval_s: float,
    deadline: float | None,
    transaction: bool = False,
    key: int = MIGRATION_LOCK_KEY,
    label: str = "migration lock",
) -> None:
    if deadline is None:
        deadline = time.monotonic() + timeout_s
    # For the transaction that will hold the lock, or for the session when it will.
    for name, value in SERVER_KEEPALIVES.items():
        conn.execute(
            text("SELECT set_config(:name, :value, :local)"),
            {"name": name, "value": value, "local": transaction},
        )
    last_logged: tuple[LockHolder, ...] | None = None
    while True:
        acquired = conn.execute(text(statement), {"key": key}).scalar_one()
        if acquired:
            return
        holders = tuple(lock_holders(conn, key))
        if holders != last_logged:
            described = ", ".join(holder.describe() for holder in holders)
            _logger.warning(
                "waiting for %s held by %s",
                label,
                described or "an unknown session",
            )
            last_logged = holders
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LockTimeout(f"timed out waiting for the {label}")
        time.sleep(min(poll_interval_s, remaining))

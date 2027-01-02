"""Row counts and content hashes of every table, read from one exported snapshot.

A dump taken with ``pg_dump --snapshot`` and the digests of ``snapshot_digests``
describe exactly the same rows, so a database restored from that dump gives the
same digests, and ``compare`` names what differs. A digest is the sum of a hash of
each row's text. It finds loss and damage; it is no protection against somebody who
wants two different tables to have the same digest.

Only ordinary tables and sequences of ``public`` that belong to no extension are
read, which is what a dump restores. Needs no ``ops`` package.
"""

import contextlib
import logging
import math
from collections.abc import Callable, Mapping
from typing import Any, Final

import psycopg
from psycopg import sql
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Connection, CursorResult
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from agent_director_db.backup_types import BackupTimeoutError, DumpBlockedError
from agent_director_db.locks import (
    SERVER_KEEPALIVES,
    DatabaseUnavailable,
    LockConflict,
    LockTimeout,
)

SNAPSHOT_ATTEMPTS = 5
_FROZEN_MARGIN_S = 60.0

_logger = logging.getLogger("agent_director_db.digests")

RELATIONS: Final = sql.SQL(
    """
    SELECT c.relname
    FROM pg_catalog.pg_class AS c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relkind = {kind}
      AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_depend AS d
        WHERE d.classid = 'pg_catalog.pg_class'::regclass
          AND d.objid = c.oid AND d.deptype = 'e')
    ORDER BY c.relname
    """
)

_CLIENT_CHECKS: Final = {
    "client_connection_check_interval": "10s",
    **SERVER_KEEPALIVES,
}

# Everything that changes the text of a row, so that the client, the server's
# configuration and the role's settings have no influence on a digest.
TEXT_SETTINGS: Final = {
    "TimeZone": "UTC",
    "DateStyle": "ISO, YMD",
    "IntervalStyle": "postgres",
    "extra_float_digits": "1",
    "bytea_output": "hex",
    "lc_monetary": "C",
    "quote_all_identifiers": "off",
    "search_path": "pg_catalog",
}


class StrictModel(BaseModel):
    """Refuses unknown fields and converted types, and never repeats a bad value."""

    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class TableDigest(StrictModel):
    rows: int = Field(ge=0)
    digest: str = Field(pattern=r"^-?[0-9]+$")


class SequenceState(StrictModel):
    last_value: int
    is_called: bool


class DatabaseDigests(StrictModel):
    tables: dict[str, TableDigest]
    sequences: dict[str, SequenceState]


class _SnapshotLost(Exception):
    """The set of tables changed before they were all locked."""


def _run(
    connection: Connection, statement: sql.Composable
) -> CursorResult[*tuple[Any, ...]]:
    """Run a statement whose names and values the driver quoted.

    Without ``no_parameters`` the driver would read a ``%`` in a name as a
    placeholder.
    """
    raw = connection.connection.driver_connection
    assert isinstance(raw, psycopg.Connection)
    return connection.exec_driver_sql(
        statement.as_string(raw), execution_options={"no_parameters": True}
    )


def run_sql(
    connection: Connection, statement: sql.Composable
) -> CursorResult[*tuple[Any, ...]]:
    """Run a driver-quoted SQL statement with parameter parsing disabled."""
    return _run(connection, statement)


def _relations(connection: Connection, kind: str) -> list[str]:
    rows = _run(connection, RELATIONS.format(kind=sql.Literal(kind))).all()
    return [row[0] for row in rows]


def _set_local(connection: Connection, name: str, value: str) -> None:
    # SET, not set_config(): a function call would take the snapshot.
    _run(
        connection,
        sql.SQL("SET LOCAL {} = {}").format(sql.Identifier(name), sql.Literal(value)),
    )


def _milliseconds(seconds: float) -> str:
    # The settings are 32-bit integers, and 0 would switch the timeout off.
    return str(max(1, int(min(2**31 - 1, seconds * 1000))))


def _limit_statement(connection: Connection, seconds: float) -> None:
    _set_local(
        connection,
        "statement_timeout",
        _milliseconds(seconds) if math.isfinite(seconds) else "0",
    )


def _lock_tables(connection: Connection, names: list[str]) -> None:
    if not names:
        return
    targets = sql.SQL(", ").join(sql.Identifier("public", name) for name in names)
    _run(connection, sql.SQL("LOCK TABLE {} IN ACCESS SHARE MODE").format(targets))


def table_digest_query(name: str) -> sql.Composed:
    # "t.*" is always the whole row; a plain "t" would be a column of that name.
    return sql.SQL(
        "SELECT count(*) AS rows, "
        "coalesce(sum(hashtextextended((t.*)::text, 0)), 0)::text AS digest "
        "FROM ONLY {} AS t"
    ).format(sql.Identifier("public", name))


def sequence_state_query(name: str) -> sql.Composed:
    return sql.SQL("SELECT last_value, is_called FROM {}").format(
        sql.Identifier("public", name)
    )


def _table_digest(connection: Connection, name: str) -> TableDigest:
    row = _run(connection, table_digest_query(name)).one()
    return TableDigest(rows=row[0], digest=row[1])


def _sequence_state(connection: Connection, name: str) -> SequenceState:
    row = _run(connection, sequence_state_query(name)).one()
    return SequenceState(last_value=row[0], is_called=row[1])


def _open_snapshot(
    connection: Connection, lock_timeout_s: float, remaining: Callable[[str], float]
) -> tuple[str, list[str], dict[str, SequenceState]]:
    """Lock every table, then take and export the snapshot of this transaction.

    In the transaction, nothing before ``pg_export_snapshot`` may be a query. A table
    that is rewritten after the snapshot was taken and before it was locked would look
    empty in it.
    """
    tables = _relations(connection, "r")
    _run(connection, sql.SQL("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
    left = remaining("locking the tables")
    _limit_statement(connection, left)
    _set_local(connection, "lock_timeout", _milliseconds(lock_timeout_s))
    # The locks must not outlive a client that was killed, or whose node is gone.
    # The first setting makes the server look for that while a statement runs.
    for name, value in _CLIENT_CHECKS.items():
        _set_local(connection, name, value)
    # A value that the database sets has started a timer, which only 0 stops.
    _set_local(connection, "transaction_timeout", "0")
    if math.isfinite(left):
        # The budget runs on our clock. This also ends the session, and with it the
        # locks, when this process is frozen.
        _set_local(
            connection, "transaction_timeout", _milliseconds(left + _FROZEN_MARGIN_S)
        )
    # The session is idle while pg_dump runs.
    _set_local(connection, "idle_in_transaction_session_timeout", "0")
    # An error is better than a digest of the rows a policy lets through.
    _set_local(connection, "row_security", "off")
    try:
        _lock_tables(connection, tables)
        snapshot = str(
            _run(connection, sql.SQL("SELECT pg_export_snapshot()")).scalar_one()
        )
        # A locked table keeps its name, so equal names are the locked tables.
        if _relations(connection, "r") != tables:
            raise _SnapshotLost
        sequences = {
            name: _sequence_state(connection, name)
            for name in _relations(connection, "S")
        }
    except DBAPIError as exc:
        if isinstance(exc.orig, psycopg.errors.UndefinedTable):
            raise _SnapshotLost from None
        raise
    return snapshot, tables, sequences


def _attempt(
    connection: Connection,
    lock_timeout_s: float,
    during: Callable[[str], None] | None,
    remaining: Callable[[str], float],
) -> DatabaseDigests:
    try:
        snapshot, tables, sequences = _open_snapshot(
            connection, lock_timeout_s, remaining
        )
        if during is not None:
            _limit_statement(connection, remaining("the dump"))
            during(snapshot)
        for name, value in TEXT_SETTINGS.items():
            _set_local(connection, name, value)
        digests: dict[str, TableDigest] = {}
        for table in tables:
            _limit_statement(connection, remaining("the table digests"))
            digests[table] = _table_digest(connection, table)
        return DatabaseDigests(tables=digests, sequences=sequences)
    except DBAPIError as exc:
        if isinstance(exc.orig, psycopg.errors.TransactionTimeout) or (
            isinstance(exc.orig, psycopg.errors.QueryCanceled)
            # Otherwise somebody cancelled the statement. The server's clock may
            # end it a moment before ours.
            and remaining("reading the tables") < 1
        ):
            raise BackupTimeoutError(
                "locking or reading the tables exceeded the time budget"
            ) from None
        if isinstance(exc.orig, psycopg.errors.IdleInTransactionSessionTimeout):
            raise DatabaseUnavailable(
                "the server ended the session of a backup that stood still; retry it"
            ) from None
        if isinstance(
            exc.orig,
            (psycopg.errors.LockNotAvailable, psycopg.errors.DeadlockDetected),
        ):
            raise LockConflict(
                "another session is changing the structure of a table; retry the backup"
            ) from None
        raise
    except (KeyboardInterrupt, SystemExit):
        # Ends the transaction as well. What is stopped must not wait for an answer.
        connection.invalidate()
        raise
    finally:
        # Ends the transaction and with it the locks. SQLAlchemy drops a connection
        # that broke or was interrupted, and that must not hide the first error.
        if not connection.invalidated:
            with contextlib.suppress(SQLAlchemyError):
                _run(connection, sql.SQL("ROLLBACK"))


def snapshot_digests(
    connection: Connection,
    *,
    lock_timeout_s: float,
    during: Callable[[str], None] | None = None,
    remaining: Callable[[str], float] = lambda _step: math.inf,
) -> DatabaseDigests:
    """Count and hash every table in one snapshot, and call ``during`` with its name.

    ``connection`` must be in autocommit mode. It stays usable afterwards, unless it was
    lost or a stop signal ended the call. While ``during`` runs, the transaction is open,
    so ``pg_dump --snapshot`` can use the name, and queries on ``connection`` see the same
    rows. ``remaining`` returns the seconds left for the step it is given and raises when
    there are none.

    The tables stay locked against changes of their structure for the whole call,
    not against writes. When the set of tables changed before all were locked, or
    ``during`` raises ``DumpBlockedError``, everything is released and starts again
    with a new snapshot. It ends with ``LockTimeout`` after ``SNAPSHOT_ATTEMPTS`` attempts,
    and with its subclass ``LockConflict`` when a lock is held for longer than
    ``lock_timeout_s`` seconds.

    Sequences do not follow a snapshot. They are read before ``during`` runs, so a
    dump taken by it holds the same or a higher value.
    """
    for attempt in range(1, SNAPSHOT_ATTEMPTS + 1):
        found = None
        try:
            found = _attempt(connection, lock_timeout_s, during, remaining)
        except (_SnapshotLost, DumpBlockedError) as exc:
            _logger.warning(
                "snapshot attempt %d of %d failed: %s",
                attempt,
                SNAPSHOT_ATTEMPTS,
                str(exc) or "the set of tables changed",
            )
        # Also when only the ROLLBACK found out.
        if connection.invalidated:
            raise DatabaseUnavailable(
                "the connection was lost while the tables were read; retry the backup"
            )
        if found is not None:
            return found
    raise LockTimeout(
        "the structure of the database kept changing while its tables were read"
    )


def _compare_names(
    kind: str, expected: Mapping[str, object], actual: Mapping[str, object]
) -> list[str]:
    return [
        *(f"{kind} {name}: missing" for name in sorted(expected.keys() - actual)),
        *(f"{kind} {name}: not expected" for name in sorted(actual.keys() - expected)),
    ]


def compare(expected: DatabaseDigests, actual: DatabaseDigests) -> list[str]:
    """Readable differences, empty when ``actual`` holds what ``expected`` says.

    A difference names a table or a sequence and row counts, never a stored value.
    A sequence may be further on than expected (see ``snapshot_digests``).
    """
    differences = _compare_names("table", expected.tables, actual.tables)
    for name in sorted(expected.tables.keys() & actual.tables):
        wanted, found = expected.tables[name], actual.tables[name]
        if wanted.rows != found.rows:
            differences.append(
                f"table {name}: {found.rows} rows, expected {wanted.rows}"
            )
        elif wanted.digest != found.digest:
            differences.append(f"table {name}: content differs")
    differences += _compare_names("sequence", expected.sequences, actual.sequences)
    for name in sorted(expected.sequences.keys() & actual.sequences):
        before, after = expected.sequences[name], actual.sequences[name]
        if (after.last_value, after.is_called) < (before.last_value, before.is_called):
            differences.append(f"sequence {name}: behind the expected value")
    return differences

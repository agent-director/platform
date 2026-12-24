"""Database-side checks shared by export and import: the connecting role, the
schema revision, and how a database error becomes a typed refusal.

Nothing here echoes a row: a database error carries the offending values in its
``DETAIL``, so only the SQLSTATE and the constraint and table names are used.
"""

import re
from typing import Final

from sqlalchemy import Connection, exists, select, text
from sqlalchemy.exc import DBAPIError

from agent_director_db import models  # noqa: F401  # registers every table on Base.metadata
from agent_director_db.base import Base
from agent_director_db.locks import DatabaseUnavailable, LockConflict
from agent_director_db.yamlio.errors import ImportRejectCode, ImportRejected

__all__ = [
    "DEADLOCK",
    "FUTURE_TIME_MESSAGE",
    "LOCK_NOT_AVAILABLE",
    "non_empty_tables",
    "principal_problem",
    "read_revision",
    "records_import_manifests",
    "translate_database_error",
]

LOCK_NOT_AVAILABLE: Final = "55P03"
DEADLOCK: Final = "40P01"
_UNIQUE_VIOLATION: Final = "23505"
_RAISE_EXCEPTION: Final = "P0001"
_TRANSIENT_CLASSES: Final = frozenset({"08", "40", "53", "57", "58"})
_INVALID_CLASSES: Final = frozenset({"22", "23"})
FUTURE_TIME_MESSAGE: Final = "a record time is later than this database's clock"
# The not-in-future triggers raise this with the table's name and no value.
_FUTURE_TIME = re.compile(r"a time recorded in ([a-z0-9_]+) cannot be in the future")

_PRINCIPAL = text(
    """
    SELECT r.rolsuper, r.rolbypassrls,
           pg_has_role(current_user, d.datdba, 'MEMBER') AS owner_or_member
    FROM pg_roles AS r, pg_database AS d
    WHERE r.rolname = current_user AND d.datname = current_database()
    """
)


def principal_problem(connection: Connection) -> str | None:
    """Return why the connected role may not export or import, or ``None``.

    The role must be an application role: not a superuser, not able to bypass
    row security, not the database owner and not a member of the owner role
    (``MEMBER`` is true whether or not the membership inherits). Then the
    append-only privileges, the triggers and the owner-only purge exception apply
    to the work as they do to the API.
    """
    row = connection.execute(_PRINCIPAL).one_or_none()
    if row is None:
        return "the connected role cannot be identified"
    if row.rolsuper or row.rolbypassrls:
        return "the connected role is a superuser or bypasses row security"
    if row.owner_or_member:
        return "the connected role owns the database or is a member of the owner role"
    return None


def non_empty_tables(connection: Connection) -> list[str]:
    """The name of every platform table that holds a row, sorted.

    The set of tables is the ORM metadata's, so a table added by a later
    revision is checked without anyone listing it. It lives here, and not with
    the import, so that deciding a database is not empty loads no operational
    dependency.
    """
    return sorted(
        table.name
        for table in Base.metadata.tables.values()
        if connection.execute(select(exists().select_from(table))).scalar_one()
    )


def records_import_manifests(connection: Connection) -> list[str | None]:
    """The manifest digest of every records import this database was filled from.

    One entry per distinct value in the ``db.import`` audit rows of a records
    import; ``None`` stands for a row that holds no digest. An empty list means
    no records import wrote a row, so the database was filled by something else.
    The rows are the marker that a database was filled from a bundle: any role
    that may insert audit rows can write one, so this tells an operator's
    mistake from a restore; it does not stop a writer who forges a row.
    """
    rows = connection.execute(
        text(
            "SELECT DISTINCT details ->> 'manifest_sha256' FROM audit_events "
            "WHERE event_type = 'db.import' "
            "AND details ->> 'scope' = 'definitions+records'"
        )
    ).all()
    return sorted((row[0] for row in rows), key=lambda value: value or "")


def read_revision(connection: Connection) -> str | None:
    """The stored schema revision, or ``None`` when the table holds none."""
    rows = connection.execute(text("SELECT version_num FROM alembic_version")).all()
    if len(rows) != 1:
        return None
    return str(rows[0][0])


def translate_database_error(error: DBAPIError) -> Exception:
    """Map a database error to a typed outcome, naming only the schema objects.

    A lock timeout or a deadlock is retryable and becomes ``LockConflict``. A
    connection error, a transaction rollback other than a deadlock, a resource
    shortage, an operator intervention or a system error (SQLSTATE classes 08,
    40, 53, 57 and 58) is retryable too and becomes ``DatabaseUnavailable``. A
    unique violation is a ``conflict``; a data or integrity error (classes 22
    and 23) and a trigger's ``RAISE EXCEPTION`` are ``invalid``. Anything else
    is returned unchanged, so a caller sees the driver's own error rather than a
    verdict about the bundle. The caller raises the result after the transaction
    has been rolled back.
    """
    state = getattr(error.orig, "sqlstate", None)
    if state in (LOCK_NOT_AVAILABLE, DEADLOCK):
        return LockConflict(
            "a row lock timed out or a deadlock was detected; nothing was written, "
            "retry the import"
        )
    if isinstance(state, str) and state[:2] in _TRANSIENT_CLASSES:
        return DatabaseUnavailable(
            f"the database was unavailable or interrupted the work (SQLSTATE class "
            f"{state[:2]}); retry the import"
        )
    if not isinstance(state, str) or not (
        state in (_UNIQUE_VIOLATION, _RAISE_EXCEPTION) or state[:2] in _INVALID_CLASSES
    ):
        return error
    diag = getattr(error.orig, "diag", None)
    constraint = getattr(diag, "constraint_name", None)
    table = getattr(diag, "table_name", None)
    place = " ".join(
        part
        for part in (
            f"table {table}" if table else "",
            f"constraint {constraint}" if constraint else "",
        )
        if part
    )
    detail = f" ({place})" if place else ""
    if state == _UNIQUE_VIOLATION:
        return ImportRejected(
            f"conflict: the database refused a duplicate key{detail}",
            ImportRejectCode.CONFLICT,
        )
    if state == _RAISE_EXCEPTION:
        future = _FUTURE_TIME.fullmatch(getattr(diag, "message_primary", None) or "")
        if future is not None:
            return ImportRejected(
                f"{FUTURE_TIME_MESSAGE} (table {future.group(1)})",
            )
    return ImportRejected(
        f"the database refused the data with SQLSTATE {state or 'unknown'}{detail}"
    )

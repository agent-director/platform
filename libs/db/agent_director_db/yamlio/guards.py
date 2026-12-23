"""Database-side checks shared by export and import: the connecting role, the
schema revision, and how a database error becomes a typed refusal.

Nothing here echoes a row: a database error carries the offending values in its
``DETAIL``, so only the SQLSTATE and the constraint and table names are used.
"""

import re
from typing import Final

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from agent_director_db.locks import LockConflict
from agent_director_db.yamlio.errors import ImportRejectCode, ImportRejected

__all__ = [
    "DEADLOCK",
    "FUTURE_TIME_MESSAGE",
    "LOCK_NOT_AVAILABLE",
    "principal_problem",
    "read_revision",
    "translate_database_error",
]

LOCK_NOT_AVAILABLE: Final = "55P03"
DEADLOCK: Final = "40P01"
_UNIQUE_VIOLATION: Final = "23505"
_RAISE_EXCEPTION: Final = "P0001"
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


def read_revision(connection: Connection) -> str | None:
    """The stored schema revision, or ``None`` when the table holds none."""
    rows = connection.execute(text("SELECT version_num FROM alembic_version")).all()
    if len(rows) != 1:
        return None
    return str(rows[0][0])


def translate_database_error(error: DBAPIError) -> Exception:
    """Map a database error to a typed refusal, naming only the schema objects.

    A lock timeout or a deadlock is retryable and becomes ``LockConflict``; a
    unique violation is a ``conflict``; every other integrity, data, trigger or
    privilege error is ``invalid``. The caller raises the result after the
    transaction has been rolled back.
    """
    state = getattr(error.orig, "sqlstate", None)
    if state in (LOCK_NOT_AVAILABLE, DEADLOCK):
        return LockConflict(
            "a row lock timed out or a deadlock was detected; nothing was written, "
            "retry the import"
        )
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

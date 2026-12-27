"""The mark that tells a restored platform database from the original.

The mark is the comment of the database. A dump that is loaded into a newly created
database does not set that comment, so the restored database has none, whatever the
age of the dump. A dump that creates the database itself (``pg_restore --create``)
does set it, so a platform dump is never restored that way. Renaming the database
keeps the mark. Every role can read it, and only the owner or a superuser can
change it.

``read`` and ``write`` use the connection's current transaction. This module
imports neither Alembic nor any operational dependency.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from sqlalchemy import Connection, text

_PREFIX: Final = "agent-director v1"
_UNKNOWN: Final = "unknown"
_CAUSE: Final = re.compile(r"[a-z][a-z0-9_]{0,31}")
_MARK: Final = re.compile(
    rf"{_PREFIX} state=(?:"
    r"(?P<open>open)(?: restored=(?P<restored>[0-9TZ:.-]+))?"
    r"|(?P<loading>loading)"
    rf"|locked since=(?P<since>[0-9TZ:.-]+) cause=(?P<cause>{_CAUSE.pattern})"
    rf" backup=(?P<backup>{_UNKNOWN}|[0-9TZ:.-]+)"
    r")"
)


def _require_aware(value: datetime, what: str) -> None:
    if value.utcoffset() is None:
        raise ValueError(f"{what} needs a time zone")


@dataclass(frozen=True)
class Open:
    """The database is in use.

    ``restored`` is the time of a restore that has been confirmed. Without it, the
    data may still come from a restore.
    """

    restored: datetime | None = None

    def __post_init__(self) -> None:
        if self.restored is not None:
            _require_aware(self.restored, "restored")


@dataclass(frozen=True)
class Loading:
    """A restore is filling the database and has not finished."""


@dataclass(frozen=True)
class Locked:
    """The data came from a restore that nobody has confirmed yet.

    ``backup`` is the time the backup was taken, or ``None`` if it is unknown.
    """

    since: datetime
    cause: str
    backup: datetime | None = None

    def __post_init__(self) -> None:
        _require_aware(self.since, "since")
        if self.backup is not None:
            _require_aware(self.backup, "backup")
        if _CAUSE.fullmatch(self.cause) is None:
            raise ValueError(f"cause must match {_CAUSE.pattern}")


@dataclass(frozen=True)
class Missing:
    """The database has no comment."""


@dataclass(frozen=True)
class Unreadable:
    """The database has a comment that this release did not write."""


Mark = Open | Loading | Locked


class DatabaseMarkError(Exception):
    """The mark forbids what was about to happen to the database."""


def _format_time(value: datetime) -> str:
    # Microseconds are kept: a run is compared with the time of the restore.
    moment = value.astimezone(UTC).replace(tzinfo=None)
    return f"{moment.isoformat(timespec='microseconds')}Z"


def _parse_time(value: str) -> datetime:
    return datetime.fromisoformat(value).astimezone(UTC)


def render(mark: Mark) -> str:
    """The comment that stands for ``mark``."""
    if isinstance(mark, Loading):
        return f"{_PREFIX} state=loading"
    if isinstance(mark, Locked):
        backup = _UNKNOWN if mark.backup is None else _format_time(mark.backup)
        return (
            f"{_PREFIX} state=locked since={_format_time(mark.since)} "
            f"cause={mark.cause} backup={backup}"
        )
    if mark.restored is None:
        return f"{_PREFIX} state=open"
    return f"{_PREFIX} state=open restored={_format_time(mark.restored)}"


def _parse_fields(match: re.Match[str]) -> Mark:
    if match["open"]:
        restored = match["restored"]
        return Open(None if restored is None else _parse_time(restored))
    if match["loading"]:
        return Loading()
    backup = match["backup"]
    return Locked(
        since=_parse_time(match["since"]),
        cause=match["cause"],
        backup=None if backup == _UNKNOWN else _parse_time(backup),
    )


def parse(comment: str | None) -> Mark | Missing | Unreadable:
    """The mark that ``comment`` stands for, only if ``render`` writes it that way."""
    if comment is None:
        return Missing()
    match = _MARK.fullmatch(comment)
    if match is None:
        return Unreadable()
    try:
        mark = _parse_fields(match)
        return mark if render(mark) == comment else Unreadable()
    except (ValueError, OverflowError):
        return Unreadable()


def read(connection: Connection) -> Mark | Missing | Unreadable:
    """The mark of the current database, as any role can read it."""
    comment = connection.execute(
        text(
            "SELECT shobj_description(oid, 'pg_database') FROM pg_database "
            "WHERE datname = current_database()"
        )
    ).scalar_one()
    return parse(comment)


def write(connection: Connection, mark: Mark) -> None:
    """Replace the mark of the current database, as its owner."""
    # COMMENT takes no parameters, so the server quotes both parts.
    statement = connection.execute(
        text(
            "SELECT format('COMMENT ON DATABASE %I IS %L', "
            "current_database(), CAST(:mark AS text))"
        ),
        {"mark": render(mark)},
    ).scalar_one()
    # The driver reads a percent sign as the start of a parameter.
    connection.exec_driver_sql(statement.replace("%", "%%"))


def require_migratable(connection: Connection) -> Mark | Missing:
    """The mark of a database that the migrator may change.

    Raises ``DatabaseMarkError`` when a restore has not finished, and when the
    comment is not a mark that this release can read.
    """
    mark = read(connection)
    if isinstance(mark, Loading):
        raise DatabaseMarkError(
            "a restore into this database has not finished, so its data is "
            "incomplete; restore the backup into a new database"
        )
    if isinstance(mark, Unreadable):
        raise DatabaseMarkError(
            "this database has a comment that this release cannot read, and the "
            "platform keeps its own mark there. Show it with: SELECT "
            "shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = "
            "current_database(). If it starts with 'agent-director', a newer release "
            "may have written it: deploy that release. Otherwise save the text "
            "elsewhere, remove it with COMMENT ON DATABASE <name> IS NULL, and run "
            "the upgrade again"
        )
    return mark

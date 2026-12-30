"""Engine factories built from libpq ``PG*`` environment variables only.

The password travels as a URL field, which SQLAlchemy masks in ``repr`` and
``str``; engines hide statement parameters. ``DATABASE_URL`` is refused so a
password-bearing DSN can never be reintroduced.
"""

import ipaddress
from collections.abc import Mapping

import psycopg.errors
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

__all__ = [
    "AsyncEngine",
    "at_head",
    "create_async",
    "create_sync",
    "database_url",
    "effective_sslmode",
    "require_head",
    "schema_versions",
]

_DRIVER = "postgresql+psycopg"


def _required(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name, "")
    if not value:
        raise ValueError(f"{name} is required")
    return value


def _is_local_entry(entry: str) -> bool:
    if entry.startswith("/") or entry == "localhost":
        return True
    try:
        return ipaddress.ip_address(entry).is_loopback
    except ValueError:
        return False


def _is_local(host: str) -> bool:
    """Whether every comma-separated PGHOST entry is a socket directory or loopback."""
    return all(_is_local_entry(entry.strip()) for entry in host.split(","))


def effective_sslmode(environ: Mapping[str, str]) -> str:
    """The explicit ``PGSSLMODE``, else ``verify-full`` for any non-local host.

    An empty result means libpq's own default applies, which is only the case for
    a socket directory or a loopback host.
    """
    explicit = environ.get("PGSSLMODE", "")
    if explicit:
        return explicit
    if not _is_local(environ.get("PGHOST", "")):
        return "verify-full"
    return ""


def database_url(environ: Mapping[str, str]) -> URL:
    """Build the connection URL from ``PG*`` variables, failing closed on TLS."""
    if "DATABASE_URL" in environ:
        raise ValueError(
            "DATABASE_URL is not supported; configure the connection with "
            "PGHOST, PGPORT, PGUSER, PGPASSWORD, PGDATABASE, PGSSLMODE and "
            "PGSSLROOTCERT"
        )
    host = _required(environ, "PGHOST")
    username = _required(environ, "PGUSER")
    database = _required(environ, "PGDATABASE")

    raw_port = environ.get("PGPORT", "")
    try:
        port = int(raw_port) if raw_port else 5432
    except ValueError:
        raise ValueError("PGPORT must be an integer") from None
    if not 0 < port < 65536:
        raise ValueError("PGPORT must be between 1 and 65535")

    query: dict[str, str] = {}
    sslmode = effective_sslmode(environ)
    if sslmode:
        query["sslmode"] = sslmode
    if environ.get("PGSSLROOTCERT"):
        query["sslrootcert"] = environ["PGSSLROOTCERT"]
    query["connect_timeout"] = environ.get("PGCONNECT_TIMEOUT") or "10"

    return URL.create(
        _DRIVER,
        username=username,
        password=environ.get("PGPASSWORD") or None,
        host=host,
        port=port,
        database=database,
        query=query,
    )


def create_async(environ: Mapping[str, str], *, pool_size: int = 5) -> AsyncEngine:
    return create_async_engine(
        database_url(environ),
        pool_size=pool_size,
        pool_pre_ping=True,
        hide_parameters=True,
    )


def create_sync(environ: Mapping[str, str]) -> Engine:
    return create_engine(
        database_url(environ), pool_pre_ping=True, hide_parameters=True
    )


def require_head(engine: Engine, expected_rev: str) -> bool:
    """Return whether ``alembic_version`` holds exactly ``expected_rev``.

    A missing ``alembic_version`` table means the schema is not migrated, so it
    reports False; any other error, including a privilege failure or a
    connection error, propagates to the caller.
    """
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).all()
    except ProgrammingError as exc:
        if isinstance(exc.orig, psycopg.errors.UndefinedTable):
            return False
        raise
    return [row[0] for row in rows] == [expected_rev]


async def schema_versions(engine: AsyncEngine) -> list[str]:
    """Return every ``version_num`` stored in ``alembic_version``.

    A missing ``alembic_version`` table means the schema is not migrated, so it
    returns an empty list; any other error, including a privilege failure or a
    connection error, propagates to the caller.
    """
    try:
        async with engine.connect() as connection:
            rows = (
                await connection.execute(
                    text("SELECT version_num FROM alembic_version")
                )
            ).all()
    except ProgrammingError as exc:
        if isinstance(exc.orig, psycopg.errors.UndefinedTable):
            return []
        raise
    return [row[0] for row in rows]


async def at_head(engine: AsyncEngine, expected_rev: str) -> bool:
    """Return whether ``alembic_version`` holds exactly ``expected_rev``.

    Async counterpart to ``require_head``. A missing ``alembic_version`` table
    means the schema is not migrated, so it reports False; any other error,
    including a privilege failure or a connection error, propagates to the caller.
    """
    return await schema_versions(engine) == [expected_rev]

"""Worker-side check that the database schema is at the head this release ships.

This is an interim, psycopg-only duplicate of ``agent_director_db.engine.require_head``.
``apps/core`` does not depend on ``libs/db`` (SQLAlchemy and Alembic stay out of the
worker image); once core takes that dependency, this module is replaced by
``require_head``.

The connection is built from libpq ``PG*`` variables as keyword arguments, never a DSN
string, and runs as the probe role, which can only read ``alembic_version``. Every
failure reports ``False`` (fail closed) and is logged without connection parameters. A
revision other than the expected one is logged once for each change.
"""

import asyncio
import ipaddress
import logging
import math
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import psycopg

logger = logging.getLogger(__name__)

CONNECT_TIMEOUT_SECONDS = 3.0
TRUE_CACHE_SECONDS = 10.0
HEAD_FILE_ENV = "DB_SCHEMA_HEAD_FILE"

_true_until = 0.0
_reported_mismatch: tuple[str, str] | None = None


def clear_cache() -> None:
    global _true_until, _reported_mismatch
    _true_until = 0.0
    _reported_mismatch = None


def _report_mismatch(versions: list[str], expected: str) -> None:
    """Log the stored and the expected revision, once until either of them changes."""
    global _reported_mismatch
    mismatch = (", ".join(sorted(versions)) or "none", expected)
    if mismatch != _reported_mismatch:
        logger.warning(
            "schema revision mismatch: the database is at %s, expected %s", *mismatch
        )
        _reported_mismatch = mismatch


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

    A socket directory or loopback host gets libpq's own default, ``prefer``.
    """
    explicit = environ.get("PGSSLMODE", "")
    if explicit:
        return explicit
    if _is_local(environ.get("PGHOST", "")):
        return "prefer"
    return "verify-full"


def _connection_arguments(environ: Mapping[str, str]) -> dict[str, Any]:
    host = environ.get("PGHOST", "")
    user = environ.get("PGUSER", "")
    database = environ.get("PGDATABASE", "")
    if not (host and user and database):
        raise ValueError("PGHOST, PGUSER and PGDATABASE are required")
    arguments: dict[str, Any] = {
        "host": host,
        "dbname": database,
        "user": user,
        "sslmode": effective_sslmode(environ),
        "connect_timeout": max(1, math.ceil(CONNECT_TIMEOUT_SECONDS)),
    }
    if environ.get("PGPORT"):
        arguments["port"] = int(environ["PGPORT"])
    if environ.get("PGPASSWORD"):
        arguments["password"] = environ["PGPASSWORD"]
    if environ.get("PGSSLROOTCERT"):
        arguments["sslrootcert"] = environ["PGSSLROOTCERT"]
    return arguments


async def _read_version(environ: Mapping[str, str]) -> list[str]:
    connection = await psycopg.AsyncConnection.connect(
        **_connection_arguments(environ), autocommit=True
    )
    async with connection:
        cursor = await connection.execute("SELECT version_num FROM alembic_version")
        return [row[0] for row in await cursor.fetchall()]


async def schema_at_head(
    environ: Mapping[str, str], *, head_file: Path | None = None
) -> bool:
    """Whether ``alembic_version`` holds exactly the head recorded in the head file.

    The head file is ``head_file``, else the path in ``DB_SCHEMA_HEAD_FILE``. A
    ``True`` result is cached for ``TRUE_CACHE_SECONDS`` so readiness probes do not
    open a connection each time.
    """
    global _true_until, _reported_mismatch
    if time.monotonic() < _true_until:
        return True
    try:
        path = head_file if head_file is not None else Path(environ[HEAD_FILE_ENV])
        expected = path.read_text(encoding="ascii").strip()
        if not expected:
            return False
        async with asyncio.timeout(CONNECT_TIMEOUT_SECONDS):
            versions = await _read_version(environ)
    except Exception as exc:  # noqa: BLE001 -- the gate must fail closed on any error
        logger.warning("schema head check failed: %s", type(exc).__name__)
        return False
    if versions != [expected]:
        _report_mismatch(versions, expected)
        return False
    _reported_mismatch = None
    _true_until = time.monotonic() + TRUE_CACHE_SECONDS
    return True

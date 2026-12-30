"""Shared helpers for the migration, runner, privilege, and CLI tests."""

import importlib
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any, LiteralString, Protocol, cast

import psycopg
from psycopg import sql
from sqlalchemy import Connection

from agent_director_db import database_mark, migrate
from agent_director_db.backup_types import BackupReceipt
from agent_director_db.engine import create_sync
from agent_director_db.migrations import versions


class DbEnv(Protocol):
    """The shape of the ``DbEnv`` that the conftest fixtures yield."""

    @property
    def database(self) -> str: ...

    @property
    def owner(self) -> Mapping[str, str]: ...

    @property
    def app(self) -> Mapping[str, str]: ...

    @property
    def worker(self) -> Mapping[str, str]: ...

    @property
    def probe(self) -> Mapping[str, str]: ...

    @property
    def superuser(self) -> Mapping[str, str]: ...


class PgServer(Protocol):
    """The shape of the ``PgServer`` that the ``pg_server`` fixture yields."""

    @property
    def host(self) -> str: ...

    @property
    def port(self) -> int: ...

    @property
    def bin_dir(self) -> Path: ...

    @property
    def client_addr(self) -> str: ...

    def admin_connection(self) -> "psycopg.Connection[Any]": ...


TEST_REVISION_TEMPLATE = '''\
"""test revision {rev_id}"""

import sqlalchemy as sa
from alembic import op

revision = {rev_id!r}
down_revision = {down_revision!r}
branch_labels = None
depends_on = None


def upgrade() -> None:
{body}


def downgrade() -> None:
    raise RuntimeError("forward-only")
'''


class RecordingOp:
    """An ``op`` that records the SQL text of everything the helpers emit."""

    def __init__(self, owner: str = "platform") -> None:
        self.statements: list[str] = []
        self.owner = owner

    def execute(self, sqltext: Any, /) -> None:
        self.statements.append(str(getattr(sqltext, "text", sqltext)))

    def get_bind(self) -> "_FakeBind":
        return _FakeBind(self.owner)


class _FakeBind:
    def __init__(self, owner: str) -> None:
        self._owner = owner

    def execute(self, _statement: Any) -> "_FakeResult":
        return _FakeResult(self._owner)


class _FakeResult:
    def __init__(self, value: str) -> None:
        self._value = value

    def scalar_one(self) -> str:
        return self._value


class ConnectionOp:
    """An ``op`` that runs the helpers' SQL on a SQLAlchemy connection."""

    def __init__(self, connection: Connection) -> None:
        self.connection = connection

    def execute(self, sqltext: Any, /) -> None:
        self.connection.execute(sqltext)

    def get_bind(self) -> Connection:
        return self.connection


class RecordingHook:
    """A backup hook that records its calls and optionally raises."""

    def __init__(
        self,
        *,
        raises: Exception | None = None,
        observe: "Any | None" = None,
    ) -> None:
        self.calls: list[tuple[str, str]] = []
        self.observed: list[object] = []
        self._raises = raises
        self._observe = observe

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None:
        self.calls.append((from_rev, to_rev))
        if self._observe is not None:
            self.observed.append(self._observe())
        if self._raises is not None:
            raise self._raises
        return None


class NoopHook:
    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None:
        return None


def write_test_revision(
    directory: Path,
    rev_id: str,
    down_revision: str,
    statements: Sequence[str] = (),
    *,
    raise_after: bool = False,
) -> Path:
    """Write a revision whose ``down_revision`` is the head at test time."""
    lines = [f"    op.execute(sa.text({statement!r}))" for statement in statements]
    if raise_after:
        lines.append('    raise RuntimeError("test revision failure")')
    if not lines:
        lines.append("    pass")
    body = "\n".join(lines)
    path = directory / f"{rev_id}.py"
    path.write_text(
        TEST_REVISION_TEMPLATE.format(
            rev_id=rev_id, down_revision=down_revision, body=body
        ),
        encoding="utf-8",
    )
    return path


# Everything the ``platform`` role owns outside ``public``: relations (tables,
# sequences, views), functions, types and schemas, apart from extension members.
# ``pg_dump --schema=public`` skips all of it, so a head that leaves anything
# here produces a dump that cannot restore it.
OUTSIDE_PUBLIC_SQL = """
SELECT kind, name FROM (
  SELECT 'relation' AS kind, n.nspname || '.' || c.relname AS name, c.oid AS oid,
         'pg_class' AS cat
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relowner = 'platform'::regrole
  UNION ALL
  SELECT 'function', n.nspname || '.' || p.proname, p.oid, 'pg_proc'
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE p.proowner = 'platform'::regrole
  UNION ALL
  SELECT 'type', n.nspname || '.' || t.typname, t.oid, 'pg_type'
  FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
  WHERE t.typowner = 'platform'::regrole
) AS owned
WHERE split_part(name, '.', 1) <> 'public'
  AND left(split_part(name, '.', 1), 3) <> 'pg_'
  AND split_part(name, '.', 1) <> 'information_schema'
  AND NOT EXISTS (
    SELECT 1 FROM pg_depend d
    WHERE d.classid = owned.cat::regclass AND d.objid = owned.oid AND d.deptype = 'e')
UNION ALL
SELECT 'schema', nspname FROM pg_namespace
WHERE nspowner = 'platform'::regrole AND nspname <> 'public'
  AND left(nspname, 3) <> 'pg_' AND nspname <> 'information_schema'
ORDER BY 1, 2
"""


def outside_public(env: Mapping[str, str]) -> list[tuple[str, str]]:
    """The ``(kind, name)`` of every platform-owned object outside ``public``."""
    with connect(env) as connection:
        return [
            (row[0], row[1])
            for row in run_sql(connection, OUTSIDE_PUBLIC_SQL).fetchall()
        ]


def packaged_head() -> str:
    return migrate.schema_head(migrate.alembic_config([]))


def last_revision_with(attribute: str) -> ModuleType:
    """The last packaged revision module, in file order, that defines ``attribute``."""
    modules = [
        importlib.import_module(f"{versions.__name__}.{path.stem}")
        for path in sorted(migrate.VERSIONS_DIR.glob("[0-9]*.py"))
    ]
    matching = [module for module in modules if hasattr(module, attribute)]
    if not matching:
        raise LookupError(f"no packaged revision defines {attribute}")
    return matching[-1]


@contextmanager
def connect(
    env: Mapping[str, str], *, user: str | None = None, autocommit: bool = True
) -> Iterator["psycopg.Connection[Any]"]:
    connection = psycopg.connect(
        host=env["PGHOST"],
        port=int(env["PGPORT"]),
        dbname=env["PGDATABASE"],
        user=user or env["PGUSER"],
        sslmode="disable",
        autocommit=autocommit,
        connect_timeout=60,
    )
    try:
        yield connection
    finally:
        connection.close()


def run_sql(
    connection: "psycopg.Connection[Any]",
    query: str,
    params: Sequence[object] | Mapping[str, object] | None = None,
) -> "psycopg.Cursor[Any]":
    """Execute a test-authored statement; the tests never build SQL from input."""
    return connection.execute(cast("LiteralString", query), params)


def scalar(env: Mapping[str, str], query: str, *, user: str | None = None) -> Any:
    with connect(env, user=user) as connection:
        row = run_sql(connection, query).fetchone()
    return None if row is None else row[0]


def set_comment(env: Mapping[str, str], comment: str | None) -> None:
    """Set the comment of the database, or remove it."""
    with connect(env) as connection:
        connection.execute(
            sql.SQL("COMMENT ON DATABASE {} IS {}").format(
                sql.Identifier(env["PGDATABASE"]), sql.Literal(comment)
            )
        )


def read_mark(
    env: Mapping[str, str],
) -> database_mark.Mark | database_mark.Missing | database_mark.Unreadable:
    engine = create_sync(env)
    try:
        with engine.connect() as connection:
            return database_mark.read(connection)
    finally:
        engine.dispose()

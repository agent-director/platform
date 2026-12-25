import asyncio
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Self

import psycopg
import pytest

from orchestrator import schema_gate
from orchestrator.schema_gate import effective_sslmode, schema_at_head

HEAD = "0001_initial"
SENTINEL = "SENTINEL"
ENVIRON = {
    "PGHOST": "db.platform.svc",
    "PGPORT": "5432",
    "PGDATABASE": "platform",
    "PGUSER": "platform_probe",
    "PG" + "PASSWORD": SENTINEL,
    "PGSSLROOTCERT": "/etc/db-trust/ca.crt",
}


class FakeCursor:
    def __init__(self, rows: list[tuple[str]]) -> None:
        self.rows = rows

    async def fetchall(self) -> list[tuple[str]]:
        return self.rows


class FakeConnection:
    def __init__(self, rows: list[tuple[str]]) -> None:
        self.rows = rows
        self.statements: list[str] = []

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        return None

    async def execute(self, statement: str) -> FakeCursor:
        self.statements.append(statement)
        return FakeCursor(self.rows)


class FakeConnect:
    def __init__(self, rows: list[tuple[str]] | BaseException) -> None:
        self.rows = rows
        self.calls: list[dict[str, Any]] = []

    async def __call__(self, *args: object, **kwargs: Any) -> FakeConnection:
        assert not args
        self.calls.append(kwargs)
        if isinstance(self.rows, BaseException):
            raise self.rows
        return FakeConnection(self.rows)


@pytest.fixture(autouse=True)
def fresh_cache() -> Iterator[None]:
    schema_gate.clear_cache()
    yield
    schema_gate.clear_cache()


@pytest.fixture
def head_file(tmp_path: Path) -> Path:
    path = tmp_path / "db_schema_head"
    path.write_text(f"{HEAD}\n", encoding="ascii")
    return path


def install(
    monkeypatch: pytest.MonkeyPatch, rows: list[tuple[str]] | BaseException
) -> FakeConnect:
    connect = FakeConnect(rows)
    monkeypatch.setattr(psycopg.AsyncConnection, "connect", connect)
    return connect


@pytest.mark.asyncio
async def test_matching_head_is_true(
    monkeypatch: pytest.MonkeyPatch, head_file: Path
) -> None:
    connect = install(monkeypatch, [(HEAD,)])
    assert await schema_at_head(ENVIRON, head_file=head_file) is True
    assert len(connect.calls) == 1


@pytest.mark.asyncio
async def test_head_file_path_comes_from_environment(
    monkeypatch: pytest.MonkeyPatch, head_file: Path
) -> None:
    install(monkeypatch, [(HEAD,)])
    environ = {**ENVIRON, "DB_SCHEMA_HEAD_FILE": str(head_file)}
    assert await schema_at_head(environ) is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rows", [[("0000_old",)], [], [(HEAD,), ("0000_old",)]], ids=["old", "none", "two"]
)
async def test_mismatch_is_false(
    monkeypatch: pytest.MonkeyPatch, head_file: Path, rows: list[tuple[str]]
) -> None:
    install(monkeypatch, rows)
    assert await schema_at_head(ENVIRON, head_file=head_file) is False


@pytest.mark.asyncio
async def test_a_mismatch_is_logged_once_per_change(
    monkeypatch: pytest.MonkeyPatch,
    head_file: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def poll(rows: list[tuple[str]], times: int = 2) -> list[str]:
        caplog.clear()
        install(monkeypatch, rows)
        for _ in range(times):
            await schema_at_head(ENVIRON, head_file=head_file)
        return [record.getMessage() for record in caplog.records]

    behind = f"schema revision mismatch: the database is at 0000_old, expected {HEAD}"
    assert await poll([("0000_old",)]) == [behind]
    assert await poll([("0000_old",)]) == []
    assert await poll([]) == [
        f"schema revision mismatch: the database is at none, expected {HEAD}"
    ]
    # A match ends it, so the same mismatch later is a change again.
    assert await poll([(HEAD,)]) == []
    schema_gate.clear_cache()
    assert await poll([("0000_old",)]) == [behind]


@pytest.mark.asyncio
async def test_connect_error_is_false_and_logs_no_parameters(
    monkeypatch: pytest.MonkeyPatch,
    head_file: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    install(monkeypatch, psycopg.OperationalError("db.platform.svc SENTINEL"))
    assert await schema_at_head(ENVIRON, head_file=head_file) is False
    assert "OperationalError" in caplog.text
    assert "SENTINEL" not in caplog.text
    assert "db.platform.svc" not in caplog.text


@pytest.mark.asyncio
async def test_timeout_is_false(
    monkeypatch: pytest.MonkeyPatch, head_file: Path
) -> None:
    async def hang(*args: object, **kwargs: object) -> FakeConnection:
        await asyncio.Event().wait()
        raise AssertionError

    monkeypatch.setattr(psycopg.AsyncConnection, "connect", hang)
    monkeypatch.setattr(schema_gate, "CONNECT_TIMEOUT_SECONDS", 0.01)
    assert await schema_at_head(ENVIRON, head_file=head_file) is False


@pytest.mark.asyncio
async def test_missing_or_empty_head_file_and_missing_env_are_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    connect = install(monkeypatch, [(HEAD,)])
    assert await schema_at_head(ENVIRON, head_file=tmp_path / "absent") is False
    empty = tmp_path / "empty"
    empty.write_text("\n", encoding="ascii")
    assert await schema_at_head(ENVIRON, head_file=empty) is False
    assert await schema_at_head(ENVIRON) is False
    assert connect.calls == []


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", ["PGHOST", "PGUSER", "PGDATABASE"])
async def test_missing_connection_variable_is_false(
    monkeypatch: pytest.MonkeyPatch, head_file: Path, missing: str
) -> None:
    connect = install(monkeypatch, [(HEAD,)])
    environ = {key: value for key, value in ENVIRON.items() if key != missing}
    assert await schema_at_head(environ, head_file=head_file) is False
    assert connect.calls == []


@pytest.mark.asyncio
async def test_true_is_cached_and_false_is_not(
    monkeypatch: pytest.MonkeyPatch, head_file: Path
) -> None:
    now = [100.0]
    monkeypatch.setattr(schema_gate.time, "monotonic", lambda: now[0])
    connect = install(monkeypatch, [(HEAD,)])
    assert await schema_at_head(ENVIRON, head_file=head_file) is True
    now[0] += schema_gate.TRUE_CACHE_SECONDS - 1
    assert await schema_at_head(ENVIRON, head_file=head_file) is True
    assert len(connect.calls) == 1
    now[0] += 2
    assert await schema_at_head(ENVIRON, head_file=head_file) is True
    assert len(connect.calls) == 2

    schema_gate.clear_cache()
    failing = install(monkeypatch, [("0000_old",)])
    assert await schema_at_head(ENVIRON, head_file=head_file) is False
    assert await schema_at_head(ENVIRON, head_file=head_file) is False
    assert len(failing.calls) == 2


@pytest.mark.asyncio
async def test_connection_uses_keywords_probe_role_and_verify_full(
    monkeypatch: pytest.MonkeyPatch, head_file: Path
) -> None:
    connect = install(monkeypatch, [(HEAD,)])
    await schema_at_head(ENVIRON, head_file=head_file)
    (call,) = connect.calls
    assert call == {
        "host": "db.platform.svc",
        "port": 5432,
        "dbname": "platform",
        "user": "platform_probe",
        "pass" + "word": SENTINEL,
        "sslmode": "verify-full",
        "sslrootcert": "/etc/db-trust/ca.crt",
        "connect_timeout": 3,
        "autocommit": True,
    }


@pytest.mark.parametrize(
    "environ,expected",
    [
        ({"PGHOST": "db.example"}, "verify-full"),
        ({"PGHOST": "10.0.0.5"}, "verify-full"),
        ({"PGHOST": "db.example,localhost"}, "verify-full"),
        ({"PGHOST": ""}, "verify-full"),
        ({}, "verify-full"),
        ({"PGHOST": "localhost"}, "prefer"),
        ({"PGHOST": "127.0.0.1"}, "prefer"),
        ({"PGHOST": "::1"}, "prefer"),
        ({"PGHOST": "/var/run/postgresql"}, "prefer"),
        ({"PGHOST": "db.example", "PGSSLMODE": "require"}, "require"),
    ],
)
def test_effective_sslmode(environ: dict[str, str], expected: str) -> None:
    assert effective_sslmode(environ) == expected

"""Connections that break: a typed retryable outcome, exit 75, and a released lock."""

import os
import socket
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psycopg
import pytest
from _import_support import Signer, app_engine, export_signed, owner_engine
from _migration_support import (
    DbEnv,
    PgServer,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from fixtures.seed_definitions import seed_definitions
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from agent_director_db import cli, locks, migrate
from agent_director_db.engine import create_sync
from agent_director_db.locks import DatabaseUnavailable
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio.guards import translate_database_error
from agent_director_db.yamlio.import_ import import_bundle

SENTINEL = "s3cr3t" + "@:/%pw"
UNREACHABLE = (
    "the database could not be reached, refused the connection or dropped it: "
)


def _cut(connection: Connection) -> None:
    """Break the client's socket, as a lost network does."""
    driver: Any = connection.connection.dbapi_connection
    with socket.socket(fileno=os.dup(driver.fileno())) as raw:
        raw.shutdown(socket.SHUT_RDWR)


def _database_error(call: Callable[[], object]) -> DBAPIError:
    with pytest.raises(DBAPIError) as error:
        call()
    assert getattr(error.value.orig, "sqlstate", None) is None
    return error.value


def test_a_refused_connection_is_database_unavailable(migrated_db: DbEnv) -> None:
    engine = create_sync({**migrated_db.app, "PGPORT": "1", "PGPASSWORD": SENTINEL})
    result = translate_database_error(_database_error(engine.connect))
    assert type(result) is DatabaseUnavailable
    assert str(result).startswith(UNREACHABLE)
    assert "retry the import" in str(result)
    assert SENTINEL not in str(result)


def test_a_connection_that_breaks_during_a_statement_is_database_unavailable(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.app)
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
        _cut(connection)
        error = _database_error(lambda: connection.execute(text("SELECT 1")))
    assert type(translate_database_error(error)) is DatabaseUnavailable


def test_a_driver_error_without_a_sqlstate_that_is_not_the_connection_is_unchanged() -> (
    None
):
    error = DBAPIError("SELECT 1", {}, psycopg.ProgrammingError("cannot adapt type"))
    assert translate_database_error(error) is error
    assert locks.transient_error(error, "upgrade") is None


def test_a_connection_lost_during_an_apply_is_retryable_and_writes_nothing(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    bundle = export_signed(app_engine(source), signer, tmp_path / "b")
    real = importer._insert_plan

    def insert_then_lose(connection: Connection, plan: Any, provenance: Any) -> None:
        real(connection, plan, provenance)
        assert connection.execute(text("SELECT count(*) FROM users")).scalar_one() > 0
        _cut(connection)
        connection.execute(text("SELECT 1"))

    monkeypatch.setattr(importer, "_insert_plan", insert_then_lose)
    with pytest.raises(DatabaseUnavailable, match="retry the import"):
        import_bundle(
            app_engine(target),
            bundle,
            apply=True,
            allow_role_grants=True,
            actor="tests@host",
            trusted_keys=signer.trusted,
        )
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


@pytest.mark.parametrize("command", ["export", "current", "check"])
def test_a_command_that_cannot_connect_exits_75(
    command: str,
    migrated_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for name, value in {**migrated_db.app, "PGPORT": "1"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("PGPASSWORD", SENTINEL)
    arguments = ["--out", str(tmp_path / "out")] if command == "export" else []
    assert cli.main([command, *arguments]) == cli.EXIT_TEMPFAIL == 75
    err = capsys.readouterr().err
    assert UNREACHABLE in err
    assert f"retry the {command}" in err
    assert SENTINEL not in err


def _upgrade_with(
    fresh_db: DbEnv, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, statement: str
) -> int:
    """Run ``director-db upgrade`` on a chain whose last revision runs ``statement``."""
    write_test_revision(tmp_path, "9001_last", packaged_head(), [statement])
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(tmp_path)])
    monkeypatch.setattr(
        migrate,
        "MIGRATION_OPTIONS",
        migrate.MIGRATION_OPTIONS.replace("lock_timeout=10s", "lock_timeout=300ms"),
    )
    for name, value in fresh_db.owner.items():
        monkeypatch.setenv(name, value)
    return cli.main(["upgrade", "--lock-timeout", "30"])


def test_a_lock_timeout_inside_a_revision_exits_75(
    fresh_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with connect(fresh_db.owner) as holder:
        run_sql(holder, "SELECT pg_advisory_lock(42)")
        code = _upgrade_with(
            fresh_db, tmp_path, monkeypatch, "SELECT pg_advisory_xact_lock(42)"
        )
    assert code == cli.EXIT_TEMPFAIL
    assert (
        "a lock timed out or a deadlock was detected, and the open transaction was "
        "rolled back; retry the upgrade" in capsys.readouterr().err
    )
    # The revisions before it stay applied, and a retry goes on from there.
    assert scalar(fresh_db.owner, "SELECT version_num FROM alembic_version") == (
        packaged_head()
    )


def test_a_programming_error_in_a_revision_exits_1(
    fresh_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _upgrade_with(
        fresh_db, tmp_path, monkeypatch, "SELECT no_such_column FROM users"
    )
    assert code == cli.EXIT_ERROR
    assert "no_such_column" in capsys.readouterr().err


# --- The server ends the session of a node that is gone ----------------------------------

KEEPALIVES = {
    "tcp_keepalives_idle": "30",
    "tcp_keepalives_interval": "10",
    "tcp_keepalives_count": "5",
}


def _keepalives(connection: Connection) -> dict[str, str]:
    return {
        name: str(connection.execute(text(f"SHOW {name}")).scalar_one())
        for name in KEEPALIVES
    }


@pytest.mark.parametrize(
    ("acquire", "autocommit"),
    [
        (locks.acquire_migration_lock, True),
        (locks.acquire_migration_shared_lock, True),
        (locks.acquire_migration_xact_lock, False),
    ],
)
def test_the_server_probes_the_client_of_every_session_that_holds_the_lock(
    acquire: Any, autocommit: bool, migrated_db: DbEnv
) -> None:
    engine = create_sync(migrated_db.app)
    with engine.connect() as raw:
        connection = (
            raw.execution_options(isolation_level="AUTOCOMMIT") if autocommit else raw
        )
        acquire(connection, timeout_s=5)
        assert _keepalives(connection) == KEEPALIVES
        if not autocommit:
            connection.rollback()
            assert _keepalives(connection) != KEEPALIVES


def test_a_migration_session_keeps_the_probes_while_revisions_run(
    fresh_db: DbEnv,
) -> None:
    seen: list[dict[str, str]] = []

    class NoBackup:
        def before_upgrade(self, from_rev: str, to_rev: str) -> None:
            raise AssertionError("a fresh install takes no backup")

    def inspect(connection: Connection) -> None:
        seen.append(_keepalives(connection))
        connection.rollback()

    migrate.upgrade(
        fresh_db.owner, lock_timeout_s=30, backup=NoBackup(), before_migrate=inspect
    )
    assert seen == [KEEPALIVES]


# --- Who holds the lock -------------------------------------------------------------------


def test_the_address_of_another_roles_session_is_named_as_hidden(
    pg_server: PgServer,
    migrated_db: DbEnv,
) -> None:
    with connect(migrated_db.app) as holder:
        run_sql(holder, "SELECT pg_advisory_lock(%s)", (locks.MIGRATION_LOCK_KEY,))
        described = {}
        for role in ("owner", "app"):
            with create_sync(getattr(migrated_db, role)).connect() as connection:
                (found,) = locks.lock_holders(connection)
                described[role] = found.describe()
    assert "client_addr=hidden" in described["owner"]
    assert "usename=platform_app" in described["owner"]
    assert f"client_addr={pg_server.client_addr}" in described["app"]

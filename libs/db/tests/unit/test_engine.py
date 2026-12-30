"""Engine factories: PG* contract, credential redaction, and fixture wiring."""

from collections.abc import Mapping
from typing import Any, cast

import psycopg.errors
import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError, ProgrammingError

from agent_director_db.engine import (
    at_head,
    create_async,
    create_sync,
    database_url,
    require_head,
    schema_versions,
)

SENTINEL = "s3cr3t@:/%pw"
BASE_ENV = {"PGHOST": "db.internal", "PGUSER": "platform", "PGDATABASE": "director"}


def _all_renderings(*objects: object) -> list[str]:
    return [render(obj) for obj in objects for render in (repr, str)]


def test_sentinel_password_is_absent_from_url_and_engine_renderings() -> None:
    environ = {**BASE_ENV, "PGPASSWORD": SENTINEL}
    url = database_url(environ)
    sync_engine = create_sync(environ)
    async_engine = create_async(environ)

    renderings = _all_renderings(
        url, sync_engine, sync_engine.url, async_engine, async_engine.url
    )
    assert all(SENTINEL not in rendering for rendering in renderings)
    assert url.password == SENTINEL


def test_sentinel_password_is_absent_from_connection_error() -> None:
    environ = {
        "PGHOST": "127.0.0.1",
        "PGPORT": "1",
        "PGUSER": "platform",
        "PGDATABASE": "director",
        "PGPASSWORD": SENTINEL,
        "PGSSLMODE": "disable",
        "PGCONNECT_TIMEOUT": "2",
    }
    engine = create_sync(environ)
    with pytest.raises(OperationalError) as excinfo, engine.connect():
        pass
    assert SENTINEL not in str(excinfo.value)
    assert SENTINEL not in repr(excinfo.value)
    assert SENTINEL not in "".join(excinfo.value.args)


@pytest.mark.parametrize("missing", ["PGHOST", "PGUSER", "PGDATABASE"])
def test_missing_required_variable_is_named_without_echoing_values(
    missing: str,
) -> None:
    environ = {**BASE_ENV, "PGPASSWORD": SENTINEL}
    del environ[missing]
    with pytest.raises(ValueError, match=missing) as excinfo:
        database_url(environ)
    assert SENTINEL not in str(excinfo.value)


def test_empty_required_variable_is_rejected() -> None:
    with pytest.raises(ValueError, match="PGUSER"):
        database_url({**BASE_ENV, "PGUSER": ""})


def test_database_url_is_refused_with_pg_contract_message() -> None:
    environ = {**BASE_ENV, "DATABASE_URL": f"postgresql://u:{SENTINEL}@h/d"}
    with pytest.raises(ValueError, match="PGHOST") as excinfo:
        database_url(environ)
    assert SENTINEL not in str(excinfo.value)
    for factory in (create_sync, create_async):
        with pytest.raises(ValueError, match="DATABASE_URL"):
            factory(environ)


@pytest.mark.parametrize("port", ["abc", "0", "70000", "-5"])
def test_invalid_port_is_rejected(port: str) -> None:
    with pytest.raises(ValueError, match="PGPORT"):
        database_url({**BASE_ENV, "PGPORT": port})


def test_defaults_port_and_connect_timeout() -> None:
    url = database_url({**BASE_ENV, "PGSSLMODE": "require"})
    assert url.port == 5432
    assert url.drivername == "postgresql+psycopg"
    assert url.query["connect_timeout"] == "10"
    assert "sslrootcert" not in url.query


@pytest.mark.parametrize(
    "host",
    [
        "db.internal",
        "127.db.example",
        "127.0.0.1.nip.io",
        "/run/pg,db.internal",
        "127.0.0.1,db.remote",
        "::ffff:10.0.0.1",
        "10.0.0.5",
    ],
)
def test_non_local_hosts_default_to_verify_full(host: str) -> None:
    assert database_url({**BASE_ENV, "PGHOST": host}).query["sslmode"] == "verify-full"


@pytest.mark.parametrize(
    "host",
    ["/var/run/postgresql", "127.0.0.1", "::1", "localhost", "/run/pg,127.0.0.1"],
)
def test_socket_and_loopback_hosts_do_not_force_tls(host: str) -> None:
    url = database_url({**BASE_ENV, "PGHOST": host})
    assert "sslmode" not in url.query


@pytest.mark.parametrize("mode", ["disable", "require", "verify-ca"])
def test_explicit_sslmode_is_never_overridden(mode: str) -> None:
    assert database_url({**BASE_ENV, "PGSSLMODE": mode}).query["sslmode"] == mode


def test_optional_variables_are_passed_through() -> None:
    url = database_url(
        {
            **BASE_ENV,
            "PGPORT": "6543",
            "PGSSLROOTCERT": "/etc/ca.pem",
            "PGCONNECT_TIMEOUT": "3",
        }
    )
    assert url.port == 6543
    assert url.query["sslrootcert"] == "/etc/ca.pem"
    assert url.query["connect_timeout"] == "3"


def test_engines_ping_and_hide_parameters() -> None:
    engine = create_sync(BASE_ENV)
    assert cast(Any, engine.pool)._pre_ping is True
    assert engine.hide_parameters is True
    async_engine = create_async(BASE_ENV)
    assert async_engine.sync_engine.hide_parameters is True
    assert cast(Any, async_engine.sync_engine.pool).size() == 5
    custom = create_async(BASE_ENV, pool_size=3)
    assert cast(Any, custom.sync_engine.pool).size() == 3


def test_fixture_server_runs_postgresql_18(db_env: Any, pg_server: Any) -> None:
    assert pg_server.host == "127.0.0.1"
    engine = create_sync(db_env.owner)
    with engine.connect() as connection:
        version = connection.execute(text("SHOW server_version_num")).scalar_one()
        assert int(version) >= 180000
        assert (
            connection.execute(text("SELECT current_user")).scalar_one() == "platform"
        )
        assert (
            connection.execute(text("SELECT current_database()")).scalar_one()
            == db_env.database
        )
    engine.dispose()


@pytest.mark.parametrize("role", ["app", "worker", "probe"])
def test_fixture_roles_are_unprivileged(db_env: Any, role: str) -> None:
    env: Mapping[str, str] = getattr(db_env, role)
    engine = create_sync(env)
    with engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT rolsuper, rolcreatedb, rolcreaterole FROM pg_roles "
                "WHERE rolname = current_user"
            )
        ).one()
    assert tuple(row) == (False, False, False)
    engine.dispose()


def test_fixture_owner_role_is_not_superuser(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    with engine.connect() as connection:
        assert (
            connection.execute(
                text("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            ).scalar_one()
            is False
        )
    engine.dispose()


def test_require_head_reports_missing_table_match_and_mismatch(
    db_env: Any,
) -> None:
    engine = create_sync(db_env.owner)
    try:
        assert require_head(engine, "abc123") is False
        with engine.begin() as connection:
            connection.execute(
                text("CREATE TABLE alembic_version (version_num varchar(32) NOT NULL)")
            )
        try:
            assert require_head(engine, "abc123") is False
            with engine.begin() as connection:
                connection.execute(
                    text("INSERT INTO alembic_version VALUES ('abc123')")
                )
            assert require_head(engine, "abc123") is True
            assert require_head(engine, "other") is False
        finally:
            with engine.begin() as connection:
                connection.execute(text("DROP TABLE alembic_version"))
    finally:
        engine.dispose()


def test_require_head_propagates_privilege_errors(db_env: Any) -> None:
    owner = create_sync(db_env.owner)
    app = create_sync(db_env.app)
    try:
        with owner.begin() as connection:
            connection.execute(
                text("CREATE TABLE alembic_version (version_num varchar(32) NOT NULL)")
            )
        try:
            with pytest.raises(ProgrammingError) as excinfo:
                require_head(app, "abc123")
            assert not isinstance(excinfo.value.orig, psycopg.errors.UndefinedTable)
        finally:
            with owner.begin() as connection:
                connection.execute(text("DROP TABLE alembic_version"))
    finally:
        owner.dispose()
        app.dispose()


def test_require_head_propagates_connection_errors() -> None:
    engine = create_sync(
        {
            "PGHOST": "127.0.0.1",
            "PGPORT": "1",
            "PGUSER": "u",
            "PGDATABASE": "d",
            "PGSSLMODE": "disable",
            "PGCONNECT_TIMEOUT": "2",
        }
    )
    with pytest.raises(OperationalError):
        require_head(engine, "abc123")


@pytest.mark.asyncio
async def test_at_head_reports_missing_table_match_mismatch_and_multiple_rows(
    db_env: Any,
) -> None:
    owner = create_sync(db_env.owner)
    async_engine = create_async(db_env.owner)
    try:
        assert await schema_versions(async_engine) == []
        assert await at_head(async_engine, "abc123") is False
        with owner.begin() as connection:
            connection.execute(
                text("CREATE TABLE alembic_version (version_num varchar(32) NOT NULL)")
            )
        try:
            assert await schema_versions(async_engine) == []
            assert await at_head(async_engine, "abc123") is False
            with owner.begin() as connection:
                connection.execute(
                    text("INSERT INTO alembic_version VALUES ('abc123')")
                )
            assert await schema_versions(async_engine) == ["abc123"]
            assert await at_head(async_engine, "abc123") is True
            assert await at_head(async_engine, "other") is False
            with owner.begin() as connection:
                connection.execute(text("INSERT INTO alembic_version VALUES ('other')"))
            assert sorted(await schema_versions(async_engine)) == ["abc123", "other"]
            assert await at_head(async_engine, "abc123") is False
        finally:
            with owner.begin() as connection:
                connection.execute(text("DROP TABLE alembic_version"))
    finally:
        await async_engine.dispose()
        owner.dispose()


@pytest.mark.asyncio
async def test_at_head_propagates_privilege_errors(db_env: Any) -> None:
    owner = create_sync(db_env.owner)
    worker = create_async(db_env.worker)
    try:
        with owner.begin() as connection:
            connection.execute(
                text("CREATE TABLE alembic_version (version_num varchar(32) NOT NULL)")
            )
        try:
            with pytest.raises(ProgrammingError) as excinfo:
                await at_head(worker, "abc123")
            assert not isinstance(excinfo.value.orig, psycopg.errors.UndefinedTable)
        finally:
            with owner.begin() as connection:
                connection.execute(text("DROP TABLE alembic_version"))
    finally:
        await worker.dispose()
        owner.dispose()


@pytest.mark.asyncio
async def test_at_head_propagates_connection_errors() -> None:
    engine = create_async(
        {
            "PGHOST": "127.0.0.1",
            "PGPORT": "1",
            "PGUSER": "u",
            "PGDATABASE": "d",
            "PGSSLMODE": "disable",
            "PGCONNECT_TIMEOUT": "2",
        }
    )
    try:
        with pytest.raises(OperationalError):
            await at_head(engine, "abc123")
    finally:
        await engine.dispose()


@pytest.mark.parametrize("name", ["PGHOST", "PGUSER", "PGDATABASE"])
def test_each_required_variable_is_rejected_when_empty(name: str) -> None:
    with pytest.raises(ValueError, match=f"{name} is required") as excinfo:
        database_url({**BASE_ENV, "PGPASSWORD": SENTINEL, name: ""})
    assert SENTINEL not in str(excinfo.value)


def test_optional_variables_are_absent_from_the_url_when_unset() -> None:
    url = database_url({**BASE_ENV, "PGSSLMODE": "disable"})
    assert url.password is None
    assert dict(url.query) == {"sslmode": "disable", "connect_timeout": "10"}


@pytest.mark.parametrize("name", ["PGSSLMODE", "PGSSLROOTCERT", "PGCONNECT_TIMEOUT"])
def test_empty_optional_variables_behave_as_unset(name: str) -> None:
    url = database_url({**BASE_ENV, "PGHOST": "127.0.0.1", name: ""})
    assert dict(url.query) == {"connect_timeout": "10"}


def test_empty_password_is_treated_as_no_password() -> None:
    assert database_url({**BASE_ENV, "PGPASSWORD": ""}).password is None


@pytest.mark.parametrize("port", ["1", "65535"])
def test_port_bounds_are_inclusive(port: str) -> None:
    assert database_url({**BASE_ENV, "PGPORT": port}).port == int(port)


def test_url_carries_host_user_and_database() -> None:
    url = database_url({**BASE_ENV, "PGPASSWORD": SENTINEL})
    assert (url.host, url.username, url.database) == (
        "db.internal",
        "platform",
        "director",
    )

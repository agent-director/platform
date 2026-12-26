"""PostgreSQL 18 test server and per-worker databases.

The controlling pytest process (the xdist controller, or the only process under
``-n 0``) starts one server on a loopback ephemeral port from the mise-managed
PostgreSQL binaries and stops it on exit. xdist workers read the address from
``workerinput`` and never own the server.
"""

import os
import shutil
import signal
import socket
import subprocess
import time
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, LiteralString, cast

import psycopg
import pytest
from psycopg import sql

_TOOL = "github:theseus-rs/postgresql-binaries"
_INSTALL_HINT = f"mise install '{_TOOL}'"
_ROLES = ("platform", "platform_app", "platform_worker", "platform_probe")
_STALE_AGE_SECONDS = 600
_START_ATTEMPTS = 5
_READY_TIMEOUT_SECONDS = 60.0
_BIND_FAILURE_MARKERS = ("Address already in use", "could not bind")

_SERVER_STASH = pytest.StashKey[dict[str, str]]()


@dataclass
class _Run:
    bin_dir: Path
    run_dir: Path
    data_dir: Path
    process: "subprocess.Popen[bytes] | None" = None


_RUN_STASH = pytest.StashKey[_Run]()


@dataclass(frozen=True)
class PgServer:
    host: str
    port: int
    bin_dir: Path


@dataclass(frozen=True)
class DbEnv:
    """``PG*`` environment mappings for one database, one per role."""

    database: str
    owner: Mapping[str, str]
    app: Mapping[str, str]
    worker: Mapping[str, str]
    probe: Mapping[str, str]
    superuser: Mapping[str, str]


def _includes_db_tests(config: pytest.Config) -> bool:
    db_tests = (config.rootpath / "libs" / "db" / "tests").resolve()
    for arg in config.args or [str(config.rootpath)]:
        path = Path(arg.split("::", 1)[0])
        if not path.is_absolute():
            path = config.invocation_params.dir / path
        path = path.resolve()
        if (
            path == db_tests
            or path.is_relative_to(db_tests)
            or db_tests.is_relative_to(path)
        ):
            return True
    return False


def _resolve_bin_dir(root: Path) -> Path:
    try:
        result = subprocess.run(
            ["mise", "where", _TOOL],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        raise RuntimeError(
            f"mise is not on PATH; install it, then run {_INSTALL_HINT}"
        ) from None
    install = result.stdout.strip()
    bin_dir = Path(install) / "bin"
    if result.returncode != 0 or not (bin_dir / "initdb").is_file():
        raise RuntimeError(
            f"PostgreSQL binaries are not installed; run {_INSTALL_HINT}"
        )
    return bin_dir


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _remove_stale_runs(base: Path) -> None:
    if not base.is_dir():
        return
    now = time.time()
    for run_dir in base.iterdir():
        if not run_dir.is_dir():
            continue
        pid_file = run_dir / "data" / "postmaster.pid"
        if pid_file.is_file():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").splitlines()[0])
            except (OSError, ValueError, IndexError):
                try:
                    age = now - pid_file.stat().st_mtime
                except OSError:
                    continue
                if age > _STALE_AGE_SECONDS:
                    shutil.rmtree(run_dir, ignore_errors=True)
                continue
            if not _pid_alive(pid):
                shutil.rmtree(run_dir, ignore_errors=True)
        elif now - run_dir.stat().st_mtime > _STALE_AGE_SECONDS:
            shutil.rmtree(run_dir, ignore_errors=True)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _admin_connection(port: int, dbname: str = "postgres") -> "psycopg.Connection[Any]":
    return psycopg.connect(
        host="127.0.0.1",
        port=port,
        user="postgres",
        dbname=dbname,
        sslmode="disable",
        autocommit=True,
        connect_timeout=10,
    )


def _start_server(run: _Run) -> int:
    subprocess.run(
        [
            str(run.bin_dir / "initdb"),
            "--auth=trust",
            "--username=postgres",
            "--encoding=UTF8",
            "--locale=C",
            "--no-sync",
            "-D",
            str(run.data_dir),
        ],
        check=True,
        capture_output=True,
    )
    log_path = run.run_dir / "postgres.log"
    for _ in range(_START_ATTEMPTS):
        port = _free_port()
        with log_path.open("wb") as log:
            run.process = subprocess.Popen(
                [
                    str(run.bin_dir / "postgres"),
                    "-D",
                    str(run.data_dir),
                    "-c",
                    "listen_addresses=127.0.0.1",
                    "-c",
                    f"port={port}",
                    "-c",
                    "unix_socket_directories=",
                    "-c",
                    "fsync=off",
                    "-c",
                    "max_connections=200",
                ],
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        deadline = time.monotonic() + _READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if run.process.poll() is not None:
                break
            ready = subprocess.run(
                [str(run.bin_dir / "pg_isready"), "-h", "127.0.0.1", "-p", str(port)],
                capture_output=True,
                check=False,
            )
            if ready.returncode == 0:
                return port
            time.sleep(0.1)
        else:
            raise RuntimeError(f"PostgreSQL did not become ready; see {log_path}")
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        if not any(marker in log_text for marker in _BIND_FAILURE_MARKERS):
            raise RuntimeError(f"PostgreSQL exited during startup:\n{log_text}")
    raise RuntimeError(
        f"PostgreSQL could not bind a port after {_START_ATTEMPTS} attempts"
    )


def _stop_server(run: _Run) -> None:
    process = run.process
    if process is not None and process.poll() is None:
        subprocess.run(
            [
                str(run.bin_dir / "pg_ctl"),
                "stop",
                "-m",
                "fast",
                "-D",
                str(run.data_dir),
            ],
            capture_output=True,
            check=False,
        )
        try:
            process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.send_signal(signal.SIGKILL)
            process.wait()
    shutil.rmtree(run.run_dir, ignore_errors=True)


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--update-revision-fingerprints",
        action="store_true",
        default=False,
        help=(
            "rewrite the fingerprint line of every revision that is not in "
            "RELEASED_REVISIONS (test_revision_fingerprints.py)"
        ),
    )


def pytest_configure(config: pytest.Config) -> None:
    if hasattr(config, "workerinput") or not _includes_db_tests(config):
        return
    server: dict[str, str] = {}
    config.stash[_SERVER_STASH] = server
    try:
        bin_dir = _resolve_bin_dir(config.rootpath)
        base = config.rootpath / ".cache" / "pytest" / "pg18"
        base.mkdir(parents=True, exist_ok=True)
        _remove_stale_runs(base)
        run_dir = base / uuid.uuid4().hex
        run = _Run(bin_dir=bin_dir, run_dir=run_dir, data_dir=run_dir / "data")
        run_dir.mkdir()
        config.stash[_RUN_STASH] = run
        port = _start_server(run)
        with _admin_connection(port) as connection:
            for role in _ROLES:
                connection.execute(
                    sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(role))
                )
    except Exception as exc:  # noqa: BLE001 - reported by the session fixture as an error
        server["error"] = f"{type(exc).__name__}: {exc}"
        run = config.stash.get(_RUN_STASH, None)
        if run is not None:
            _stop_server(run)
        return
    server["host"] = "127.0.0.1"
    server["port"] = str(port)
    server["bin_dir"] = str(bin_dir)


def pytest_unconfigure(config: pytest.Config) -> None:
    run = config.stash.get(_RUN_STASH, None)
    if run is not None and not hasattr(config, "workerinput"):
        _stop_server(run)


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node: Any) -> None:
    node.workerinput["pg_server"] = node.config.stash.get(_SERVER_STASH, {})


@pytest.fixture(scope="session")
def pg_server(request: pytest.FixtureRequest) -> PgServer:
    config = request.config
    workerinput: dict[str, Any] | None = getattr(config, "workerinput", None)
    if workerinput is not None:
        info: dict[str, str] = workerinput.get("pg_server", {})
    else:
        info = config.stash.get(_SERVER_STASH, {})
    if "error" in info:
        raise RuntimeError(f"PostgreSQL test server failed to start: {info['error']}")
    if "port" not in info:
        raise RuntimeError(
            "PostgreSQL test server was not started; run pytest with libs/db/tests "
            f"in its arguments after `{_INSTALL_HINT}`"
        )
    server = PgServer(
        host=info["host"], port=int(info["port"]), bin_dir=Path(info["bin_dir"])
    )
    with _admin_connection(server.port) as connection:
        row = connection.execute("SHOW server_version_num").fetchone()
        assert row is not None
        assert int(row[0]) >= 180000, f"PostgreSQL 18 required, got {row[0]}"
    return server


def pg_env(server: PgServer, database: str, user: str) -> dict[str, str]:
    return {
        "PGHOST": server.host,
        "PGPORT": str(server.port),
        "PGDATABASE": database,
        "PGUSER": user,
        "PGSSLMODE": "disable",
    }


def create_database(server: PgServer, name: str, owner: str = "platform") -> None:
    with _admin_connection(server.port) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(owner)
            )
        )


def drop_database(server: PgServer, name: str) -> None:
    with _admin_connection(server.port) as connection:
        connection.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                sql.Identifier(name)
            )
        )


def _db_env(server: PgServer, database: str) -> DbEnv:
    return DbEnv(
        database=database,
        owner=pg_env(server, database, "platform"),
        app=pg_env(server, database, "platform_app"),
        worker=pg_env(server, database, "platform_worker"),
        probe=pg_env(server, database, "platform_probe"),
        superuser=pg_env(server, database, "postgres"),
    )


@pytest.fixture
def fresh_db(pg_server: PgServer) -> Iterator[DbEnv]:
    """A uniquely named, empty ``platform``-owned database for one test."""
    database = f"fresh_{uuid.uuid4().hex[:16]}"
    create_database(pg_server, database)
    try:
        yield _db_env(pg_server, database)
    finally:
        drop_database(pg_server, database)


@pytest.fixture
def scratch_db(pg_server: PgServer) -> Iterator[DbEnv]:
    """A second empty database, for tests that build the models beside a migrated one."""
    database = f"scratch_{uuid.uuid4().hex[:16]}"
    create_database(pg_server, database)
    try:
        yield _db_env(pg_server, database)
    finally:
        drop_database(pg_server, database)


@dataclass(frozen=True)
class FrozenRegistries:
    """What the migration helpers registered while the head template was built."""

    append_only_tables: frozenset[str]
    triggers: frozenset[tuple[str, str]]
    views: frozenset[str]
    check_functions: Mapping[str, str]
    purge_functions: frozenset[str]


def _snapshot_registries() -> FrozenRegistries:
    from agent_director_db.migrations import helpers

    return FrozenRegistries(
        frozenset(helpers.REGISTERED_APPEND_ONLY_TABLES),
        frozenset(helpers.REGISTERED_TRIGGERS),
        frozenset(helpers.REGISTERED_VIEWS),
        dict(helpers.REGISTERED_CHECK_FUNCTIONS),
        frozenset(helpers.REGISTERED_PURGE_FUNCTIONS),
    )


@pytest.fixture(autouse=True)
def _isolated_registries() -> Iterator[None]:
    """Undo whatever a test registers through the helpers on throwaway tables."""
    from agent_director_db.migrations import helpers

    before = _snapshot_registries()
    yield
    helpers.REGISTERED_APPEND_ONLY_TABLES.clear()
    helpers.REGISTERED_APPEND_ONLY_TABLES.update(before.append_only_tables)
    helpers.REGISTERED_TRIGGERS.clear()
    helpers.REGISTERED_TRIGGERS.update(before.triggers)
    helpers.REGISTERED_VIEWS.clear()
    helpers.REGISTERED_VIEWS.update(before.views)
    helpers.REGISTERED_CHECK_FUNCTIONS.clear()
    helpers.REGISTERED_CHECK_FUNCTIONS.update(before.check_functions)
    helpers.REGISTERED_PURGE_FUNCTIONS.clear()
    helpers.REGISTERED_PURGE_FUNCTIONS.update(before.purge_functions)


@dataclass(frozen=True)
class _Template:
    name: str
    registries: FrozenRegistries


@pytest.fixture(scope="session")
def _migrated_template(pg_server: PgServer) -> Iterator[_Template]:
    """A head-migrated database that ``migrated_db`` clones; one per xdist worker."""
    from agent_director_db import migrate
    from agent_director_db.backup_types import NoBackupConfigured
    from agent_director_db.migrations import helpers

    worker = os.environ.get("PYTEST_XDIST_WORKER", "master")
    template = f"template_{worker}_{uuid.uuid4().hex[:8]}"
    create_database(pg_server, template)
    try:
        # Start from empty registries so the frozen copy holds exactly what the
        # revisions registered, whatever earlier tests left behind.
        saved = _snapshot_registries()
        for registry in (
            helpers.REGISTERED_APPEND_ONLY_TABLES,
            helpers.REGISTERED_TRIGGERS,
            helpers.REGISTERED_VIEWS,
            helpers.REGISTERED_CHECK_FUNCTIONS,
            helpers.REGISTERED_PURGE_FUNCTIONS,
        ):
            registry.clear()
        migrate.upgrade(
            pg_env(pg_server, template, "platform"),
            lock_timeout_s=60,
            backup=NoBackupConfigured(),
        )
        frozen = _snapshot_registries()
        helpers.REGISTERED_APPEND_ONLY_TABLES.update(saved.append_only_tables)
        helpers.REGISTERED_TRIGGERS.update(saved.triggers)
        helpers.REGISTERED_VIEWS.update(saved.views)
        helpers.REGISTERED_CHECK_FUNCTIONS.update(saved.check_functions)
        helpers.REGISTERED_PURGE_FUNCTIONS.update(saved.purge_functions)
        yield _Template(template, frozen)
    finally:
        drop_database(pg_server, template)


@pytest.fixture(scope="session")
def frozen_registries(_migrated_template: _Template) -> FrozenRegistries:
    """The helper registries as they stood when the head template was migrated."""
    return _migrated_template.registries


def _clone_migrated(server: PgServer, template: str, database: str) -> None:
    """Clone ``template`` and give the clone the database privileges of a migrated one.

    ``CREATE DATABASE ... TEMPLATE`` does not copy database-level privileges, so
    the clone starts with ``CONNECT`` and ``TEMPORARY`` for ``PUBLIC``. The
    owner re-issues the baseline grants, as the runner does on every run.
    """
    from agent_director_db.migrations import helpers

    with _admin_connection(server.port) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER {}").format(
                sql.Identifier(database),
                sql.Identifier(template),
                sql.Identifier("platform"),
            )
        )
    statements = helpers.baseline_grant_statements(
        "platform",
        helpers.runtime_roles(),
        helpers.probe_role(),
        alembic_version_exists=True,
    )
    with psycopg.connect(
        host=server.host,
        port=server.port,
        user="platform",
        dbname=database,
        sslmode="disable",
        autocommit=True,
        connect_timeout=10,
    ) as owner:
        for statement in statements:
            owner.execute(cast("LiteralString", statement))


@pytest.fixture
def migrated_db(pg_server: PgServer, _migrated_template: _Template) -> Iterator[DbEnv]:
    """A function-scoped clone of a database migrated to head."""
    database = f"clone_{uuid.uuid4().hex[:16]}"
    _clone_migrated(pg_server, _migrated_template.name, database)
    try:
        yield _db_env(pg_server, database)
    finally:
        drop_database(pg_server, database)


@pytest.fixture
def pair(
    pg_server: PgServer, _migrated_template: _Template, migrated_db: DbEnv
) -> Iterator[tuple[DbEnv, DbEnv]]:
    """Two head-migrated databases: the source (``migrated_db``) and a second one."""
    database = f"clone_{uuid.uuid4().hex[:16]}"
    _clone_migrated(pg_server, _migrated_template.name, database)
    try:
        yield migrated_db, _db_env(pg_server, database)
    finally:
        drop_database(pg_server, database)


@pytest.fixture(scope="session")
def db_env(pg_server: PgServer) -> Iterator[DbEnv]:
    worker = os.environ.get("PYTEST_XDIST_WORKER", "master")
    database = f"test_{worker}"
    drop_database(pg_server, database)
    create_database(pg_server, database)
    yield DbEnv(
        database=database,
        owner=pg_env(pg_server, database, "platform"),
        app=pg_env(pg_server, database, "platform_app"),
        worker=pg_env(pg_server, database, "platform_worker"),
        probe=pg_env(pg_server, database, "platform_probe"),
        superuser=pg_env(pg_server, database, "postgres"),
    )
    drop_database(pg_server, database)

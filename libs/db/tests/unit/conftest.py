"""PostgreSQL 18 test server and per-worker databases.

The controlling pytest process (the xdist controller, or the only process under
``-n 0``) starts one server on a loopback ephemeral port and stops it on exit.
xdist workers read the address from ``workerinput`` and never own the server.

On macOS the server runs in a Docker container with its data on a tmpfs. A run
creates and deletes several hundred thousand files, and on the host every one of
them goes through endpoint security and file-sync software. Everywhere else, and
on macOS when Docker cannot run the container, the server is the mise-managed
PostgreSQL with its data under ``.cache/pytest/pg18``. The client tools
(``bin_dir``) always come from mise.
"""

import contextlib
import os
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, LiteralString, cast

import psycopg
import pytest
from psycopg import pq, sql

_TOOL = "github:theseus-rs/postgresql-binaries"
_INSTALL_HINT = f"mise install '{_TOOL}'"
_ROLES = ("platform", "platform_app", "platform_worker", "platform_probe")
_STALE_AGE_SECONDS = 600
_START_ATTEMPTS = 5
_READY_TIMEOUT_SECONDS = 60.0
_PROBE_TIMEOUT_SECONDS = 10.0
_BIND_FAILURE_MARKERS = (
    "Address already in use",
    "address already in use",
    "could not bind",
    "port is already allocated",
)
_SERVER_OPTIONS = ("-c", "fsync=off", "-c", "max_connections=200")

# Outside tests/, because Renovate ignores that directory.
_CONTAINER_IMAGE = (
    (Path(__file__).resolve().parents[2] / "postgres-test-image.txt")
    .read_text(encoding="utf-8")
    .strip()
)
_CONTAINER_PREFIX = "agent-director-test-pg-"
_CONTAINER_LABEL = "agent-director.test-pg"
_FALLBACK = "on this host, because the container was not usable: "
_DOCKER_TIMEOUT_SECONDS = 20
_PULL_TIMEOUT_SECONDS = 300
# Tests write times from this process's clock that the server compares with its
# own, with margins of 1 second or more. Docker's VM keeps a separate clock.
_MAX_CLOCK_SKEW_SECONDS = 0.5
# The container lives as long as its standard input, which only the controlling
# pytest process holds open. The kernel closes it however that process ends, so a
# killed run leaves no container behind. The signal is repeated because PID 1
# ignores it until PostgreSQL has installed its handlers. Connections through the
# published port arrive from the bridge's gateway, so other containers are refused.
_CONTAINER_SCRIPT = """\
initdb --auth=trust --username=postgres --encoding=UTF8 --locale=C --no-sync -D "$PGDATA"
gateway=$(ip route | awk '$1 == "default" { print $3 }')
echo "host all all $gateway/32 trust" >> "$PGDATA/pg_hba.conf"
exec 3<&0
(cat <&3 >/dev/null; while kill -QUIT 1; do sleep 1; done) &
exec postgres "$@" 3<&-
"""

_SERVER_STASH = pytest.StashKey[dict[str, str]]()


@dataclass
class _Run:
    bin_dir: Path
    run_dir: Path
    data_dir: Path
    name: str = ""
    process: "subprocess.Popen[bytes] | None" = None
    container: str | None = None


_RUN_STASH = pytest.StashKey[_Run]()


@dataclass(frozen=True)
class PgServer:
    host: str
    port: int
    bin_dir: Path
    name: str
    client_addr: str
    """The address the server sees for this process's connections."""

    def admin_connection(self) -> "psycopg.Connection[Any]":
        """A superuser connection to this server, not to another one on its port."""
        return _admin_connection(self.port, self.name)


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


def _is_stale(path: Path) -> bool:
    """Whether ``path`` is old; one that vanished belongs to a run that cleans up."""
    try:
        return time.time() - path.stat().st_mtime > _STALE_AGE_SECONDS
    except OSError:
        return False


def _remove_stale_runs(base: Path) -> None:
    if not base.is_dir():
        return
    for run_dir in base.iterdir():
        if not run_dir.is_dir():
            continue
        pid_file = run_dir / "data" / "postmaster.pid"
        if pid_file.is_file():
            try:
                pid = int(pid_file.read_text(encoding="utf-8").splitlines()[0])
            except (OSError, ValueError, IndexError):
                stale = _is_stale(pid_file)
            else:
                stale = not _pid_alive(pid)
        else:
            stale = _is_stale(run_dir)
        if stale:
            shutil.rmtree(run_dir, ignore_errors=True)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _admin_connection(port: int, name: str) -> "psycopg.Connection[Any]":
    """Connect as superuser to the server called ``name``.

    When a server ends, another run's server can take its port. The check is on the
    returned connection, so no statement reaches a server that is not this run's.
    """
    connection = psycopg.connect(
        host="127.0.0.1",
        port=port,
        user="postgres",
        dbname="postgres",
        sslmode="disable",
        autocommit=True,
        connect_timeout=10,
    )
    try:
        found = connection.execute("SHOW cluster_name").fetchone()
        if found != (name,):
            raise RuntimeError(
                f"port {port} belongs to another PostgreSQL server: {found}"
            )
    except BaseException:
        connection.close()
        raise
    return connection


def _host_command(run: _Run, name: str, port: int) -> list[str]:
    return [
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
        f"cluster_name={name}",
        *_SERVER_OPTIONS,
    ]


def _container_command(name: str, port: int) -> list[str]:
    return [
        "docker",
        "run",
        "--rm",
        "--interactive",
        "--pull=never",
        "--log-driver=none",
        f"--name={name}",
        f"--label={_CONTAINER_LABEL}",
        f"--publish=127.0.0.1:{port}:5432",
        "--user=postgres",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--memory=1536m",
        "--memory-swap=1536m",
        "--shm-size=256m",
        # uid 70 is postgres in the Alpine image.
        "--tmpfs=/var/lib/postgresql:rw,size=1g,mode=0700,uid=70,gid=70",
        "--entrypoint=sh",
        _CONTAINER_IMAGE,
        "-ec",
        _CONTAINER_SCRIPT,
        "sh",
        "-c",
        "listen_addresses=*",
        "-c",
        "unix_socket_directories=",
        "-c",
        f"cluster_name={name}",
        # Keeps the write-ahead log well inside the tmpfs.
        "-c",
        "max_wal_size=256MB",
        *_SERVER_OPTIONS,
    ]


def _wait_for_socket(pgconn: pq.PGconn, event: int, deadline: float) -> None:
    with selectors.DefaultSelector() as selector:
        selector.register(pgconn.socket, event)
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not selector.select(remaining):
            raise psycopg.OperationalError("the server did not answer in time")


def _is_ready(name: str, port: int, timeout: float) -> bool:
    """Whether the server called ``name`` answers on the port within ``timeout`` seconds.

    ``psycopg.connect`` waits at least 2 seconds and does not limit a query, so this
    drives libpq itself, with one deadline for the connection and the answer.
    """
    deadline = time.monotonic() + timeout
    pgconn = pq.PGconn.connect_start(
        f"host=127.0.0.1 port={port} user=postgres dbname=postgres"
        " sslmode=disable gssencmode=disable".encode()
    )
    try:
        while (status := pgconn.connect_poll()) != pq.PollingStatus.OK:
            if status == pq.PollingStatus.FAILED:
                return False
            reading = status == pq.PollingStatus.READING
            event = selectors.EVENT_READ if reading else selectors.EVENT_WRITE
            _wait_for_socket(pgconn, event, deadline)
        pgconn.send_query(b"SHOW cluster_name")
        while pgconn.is_busy():
            _wait_for_socket(pgconn, selectors.EVENT_READ, deadline)
            pgconn.consume_input()
        result = pgconn.get_result()
        return (
            result is not None
            and result.status == pq.ExecStatus.TUPLES_OK
            and result.get_value(0, 0) == name.encode()
        )
    except psycopg.OperationalError:
        return False
    finally:
        pgconn.finish()


def _launch(run: _Run) -> int:
    """Start the server process on a free port and wait until it takes connections."""
    log_path = run.run_dir / "postgres.log"
    for _ in range(_START_ATTEMPTS):
        port = _free_port()
        name = run.name = f"{_CONTAINER_PREFIX}{uuid.uuid4().hex}"
        if run.container is None:
            command = _host_command(run, name, port)
        else:
            run.container = name
            command = _container_command(name, port)
        with log_path.open("wb") as log:
            run.process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL if run.container is None else subprocess.PIPE,
                stdout=log,
                stderr=subprocess.STDOUT,
                # A signal to the whole group must not stop the Docker client between
                # creating and starting the container. It ends with its standard input.
                start_new_session=run.container is not None,
            )
        deadline = time.monotonic() + _READY_TIMEOUT_SECONDS
        while (remaining := deadline - time.monotonic()) > 0:
            if run.process.poll() is not None:
                break
            if _is_ready(name, port, min(remaining, _PROBE_TIMEOUT_SECONDS)):
                return port
            time.sleep(0.1)
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        if run.process.poll() is None:
            raise RuntimeError(f"PostgreSQL did not become ready:\n{log_text}")
        _stop_process(run)
        if not any(marker in log_text for marker in _BIND_FAILURE_MARKERS):
            raise RuntimeError(f"PostgreSQL exited during startup:\n{log_text}")
    raise RuntimeError(
        f"PostgreSQL could not bind a port after {_START_ATTEMPTS} attempts"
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
    return _launch(run)


def _ensure_image() -> None:
    """Raise unless Docker is running and has the image, pulling it once if needed."""
    present = subprocess.run(
        ["docker", "image", "inspect", "--format={{.Id}}", _CONTAINER_IMAGE],
        capture_output=True,
        check=False,
        timeout=_DOCKER_TIMEOUT_SECONDS,
    )
    if present.returncode != 0:
        pulled = subprocess.run(
            ["docker", "pull", "--quiet", _CONTAINER_IMAGE],
            capture_output=True,
            text=True,
            check=False,
            timeout=_PULL_TIMEOUT_SECONDS,
        )
        if pulled.returncode != 0:
            raise RuntimeError(pulled.stderr.strip() or "docker pull failed")


def _remove_unstarted_containers() -> None:
    """Remove containers whose Docker client was killed before it started them."""
    subprocess.run(
        [
            "docker",
            "container",
            "prune",
            "--force",
            f"--filter=label={_CONTAINER_LABEL}",
            f"--filter=until={_STALE_AGE_SECONDS}s",
        ],
        capture_output=True,
        check=False,
        timeout=_DOCKER_TIMEOUT_SECONDS,
    )


def _start_container(run: _Run) -> int:
    _ensure_image()
    _remove_unstarted_containers()
    run.container = _CONTAINER_PREFIX
    port = _launch(run)
    with _admin_connection(port, run.name) as connection:
        row = connection.execute(
            "SELECT extract(epoch FROM clock_timestamp())::float8"
        ).fetchone()
    assert row is not None
    skew = row[0] - time.time()
    if abs(skew) > _MAX_CLOCK_SKEW_SECONDS:
        raise RuntimeError(f"its clock is {skew:+.2f} s off")
    return port


def _start(run: _Run) -> tuple[int, str]:
    """Start the server; return its port and a line that says where it runs."""
    where = "on this host"
    if sys.platform == "darwin":
        try:
            return _start_container(run), "in a container, data on tmpfs"
        except (
            OSError,
            RuntimeError,
            psycopg.Error,
            subprocess.SubprocessError,
        ) as exc:
            _stop_process(run)
            run.container = None
            lines = [line for line in str(exc).splitlines() if line.strip()]
            reason = " | ".join([*lines[:1], *lines[1:][-3:]]) or type(exc).__name__
            where = f"{_FALLBACK}{reason}"
    try:
        return _start_server(run), where
    except Exception as exc:
        raise RuntimeError(f"{exc}\nPostgreSQL test server: {where}") from exc


def _remove_container(name: str) -> None:
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run(
            ["docker", "rm", "--force", name],
            capture_output=True,
            check=False,
            timeout=_DOCKER_TIMEOUT_SECONDS,
        )


def _stop_process(run: _Run) -> None:
    process = run.process
    if process is None:
        return
    if process.stdin is not None:
        process.stdin.close()
    if process.poll() is not None:
        # A Docker client that fails between creating and starting the container
        # leaves it behind, and nothing else would stop or remove it.
        if run.container is not None:
            _remove_container(run.container)
        return
    if run.container is None:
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
        if run.container is not None:
            _remove_container(run.container)
            raise RuntimeError(
                f"{run.container} did not stop when its standard input closed"
            ) from None


def _stop_server(run: _Run) -> None:
    _stop_process(run)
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
        port, server["where"] = _start(run)
        with _admin_connection(port, run.name) as connection:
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
    server["name"] = run.name
    server["bin_dir"] = str(bin_dir)


def pytest_report_header(config: pytest.Config) -> str | None:
    server: dict[str, str] = config.stash.get(_SERVER_STASH, {})
    where = server.get("where")
    return f"PostgreSQL test server: {where}" if where else None


def _server_problem(config: pytest.Config) -> str | None:
    """What to report about a server that fell back to the host or did not start."""
    server: dict[str, str] = config.stash.get(_SERVER_STASH, {})
    if "error" in server:
        return f"PostgreSQL test server failed to start: {server['error']}"
    where = server.get("where", "")
    return f"PostgreSQL test server: {where}" if where.startswith(_FALLBACK) else None


def pytest_terminal_summary(
    terminalreporter: pytest.TerminalReporter, config: pytest.Config
) -> None:
    """Report a problem at the end too, because ``-q`` hides the header."""
    if problem := _server_problem(config):
        terminalreporter.write_line(problem, yellow=True)


def pytest_unconfigure(config: pytest.Config) -> None:
    problem = _server_problem(config)
    if problem and not config.pluginmanager.hasplugin("terminalreporter"):
        sys.stderr.write(f"{problem}\n")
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
    port, name = int(info["port"]), info["name"]
    with _admin_connection(port, name) as connection:
        row = connection.execute(
            "SELECT current_setting('server_version_num')::int, host(inet_client_addr())"
        ).fetchone()
        assert row is not None
        version, client_addr = row
        assert version >= 180000, f"PostgreSQL 18 required, got {version}"
    return PgServer(
        host=info["host"],
        port=port,
        bin_dir=Path(info["bin_dir"]),
        name=name,
        client_addr=client_addr,
    )


def pg_env(server: PgServer, database: str, user: str) -> dict[str, str]:
    return {
        "PGHOST": server.host,
        "PGPORT": str(server.port),
        "PGDATABASE": database,
        "PGUSER": user,
        "PGSSLMODE": "disable",
    }


def create_database(server: PgServer, name: str, owner: str = "platform") -> None:
    with server.admin_connection() as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(owner)
            )
        )


def drop_database(server: PgServer, name: str) -> None:
    with server.admin_connection() as connection:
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

    with server.admin_connection() as connection:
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
    database = f"test_{worker}_{uuid.uuid4().hex[:16]}"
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

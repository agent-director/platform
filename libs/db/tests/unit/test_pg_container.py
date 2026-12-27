"""Where the PostgreSQL test server runs, and that its container is confined."""

import contextlib
import dataclasses
import os
import re
import resource
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import psycopg
import pytest
from _migration_support import DbEnv
from test_stale_runs import fixtures

ROOT = Path(__file__).resolve().parents[4]


def _run(tmp_path: Path) -> Any:
    return fixtures._Run(
        bin_dir=tmp_path / "bin", run_dir=tmp_path, data_dir=tmp_path / "data"
    )


def _forbidden(*_args: object, **_kwargs: object) -> int:
    raise AssertionError("must not be called")


def _returns(port: int) -> Callable[[Any], int]:
    def start(_run: Any) -> int:
        return port

    return start


def _command(script: str) -> Callable[[str, int], list[str]]:
    def command(_name: str, _port: int) -> list[str]:
        return ["sh", "-c", script]

    return command


@pytest.fixture
def docker_calls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put a ``docker`` that only records its arguments first on ``PATH``."""
    calls = tmp_path / "docker-calls"
    calls.touch()
    stub = tmp_path / "stub" / "docker"
    stub.parent.mkdir()
    stub.write_text(f"#!/bin/sh\necho \"$@\" >> '{calls}'\n", encoding="utf-8")
    stub.chmod(0o755)
    monkeypatch.setenv("PATH", f"{stub.parent}{os.pathsep}{os.environ['PATH']}")
    return calls


@pytest.fixture
def host_server(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fixtures, "_start_server", _returns(5001))


@pytest.mark.usefixtures("host_server")
def test_linux_never_calls_docker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fixtures.sys, "platform", "linux")
    monkeypatch.setattr(fixtures, "_start_container", _forbidden)

    assert fixtures._start(_run(tmp_path)) == (5001, "on this host")


def test_macos_uses_the_container(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(fixtures.sys, "platform", "darwin")
    monkeypatch.setattr(fixtures, "_start_container", _returns(5002))
    monkeypatch.setattr(fixtures, "_start_server", _forbidden)

    port, where = fixtures._start(_run(tmp_path))

    assert port == 5002
    assert where == "in a container, data on tmpfs"


@pytest.mark.usefixtures("host_server")
@pytest.mark.parametrize(
    "failure",
    [
        FileNotFoundError("docker"),
        RuntimeError("Cannot connect to the Docker daemon"),
        psycopg.OperationalError("server closed the connection"),
        subprocess.TimeoutExpired("docker", 20),
    ],
)
def test_macos_without_docker_uses_the_host_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: Exception
) -> None:
    def fail(run: Any) -> int:
        run.container = "started"
        raise failure

    monkeypatch.setattr(fixtures.sys, "platform", "darwin")
    monkeypatch.setattr(fixtures, "_start_container", fail)
    run = _run(tmp_path)

    port, where = fixtures._start(run)

    assert port == 5001
    assert run.container is None
    assert where.startswith(fixtures._FALLBACK)
    assert str(failure) in where


@pytest.mark.usefixtures("host_server")
def test_a_container_that_exits_is_removed_and_reports_its_last_log_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, docker_calls: Path
) -> None:
    script = "echo starting; echo 'FATAL: out of space'; exit 1"
    monkeypatch.setattr(fixtures.sys, "platform", "darwin")
    monkeypatch.setattr(fixtures, "_container_command", _command(script))
    run = _run(tmp_path)

    _, where = fixtures._start(run)

    assert "PostgreSQL exited during startup" in where
    assert "FATAL: out of space" in where
    assert run.process.stdin.closed
    assert f"rm --force {run.name}" in docker_calls.read_text().splitlines()


def test_a_failed_host_start_still_names_the_container_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(message: str) -> Callable[[Any], int]:
        def start(_run: Any) -> int:
            raise RuntimeError(message)

        return start

    monkeypatch.setattr(fixtures.sys, "platform", "darwin")
    monkeypatch.setattr(fixtures, "_start_container", fail("no daemon"))
    monkeypatch.setattr(fixtures, "_start_server", fail("no space"))

    with pytest.raises(RuntimeError, match=r"no space\n.*no daemon"):
        fixtures._start(_run(tmp_path))


def test_the_container_is_confined_and_keeps_the_server_options() -> None:
    command = fixtures._container_command("name", 5003)

    assert "--publish=127.0.0.1:5003:5432" in command
    assert {
        "--rm",
        "--interactive",
        "--cap-drop=ALL",
        "--user=postgres",
        "--security-opt=no-new-privileges",
        "--memory-swap=1536m",
    } <= {*command}
    assert "--memory=1536m" in command
    assert not any(
        part.startswith(("-v", "--volume", "--mount", "--privileged", "--network"))
        for part in command
    )
    options = list(fixtures._SERVER_OPTIONS)
    assert command[-len(options) :] == options
    host = fixtures._host_command(_run(Path("/run")), "name", 5003)
    assert host[-len(options) :] == options


_AUTHENTICATED = b"R\x00\x00\x00\x08\x00\x00\x00\x00Z\x00\x00\x00\x05I"


@contextlib.contextmanager
def _stub_server(*replies: tuple[float, bytes]) -> Iterator[int]:
    """Answer each message of one client with the next (delay, bytes), then stay silent."""
    done = threading.Event()

    def serve(listener: socket.socket) -> None:
        # A client that gives up during the handshake can leave ``accept()`` waiting,
        # so it wakes up to see whether the test is over.
        listener.settimeout(0.1)
        while True:
            try:
                client, _ = listener.accept()
                break
            except OSError:
                if done.is_set():
                    return
        with client, contextlib.suppress(OSError):
            for delay, reply in replies:
                client.recv(1024)
                done.wait(delay)
                client.sendall(reply)
            done.wait(30)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=serve, args=(listener,))
        thread.start()
        try:
            yield listener.getsockname()[1]
        finally:
            done.set()
            thread.join()


def _message(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack("!i", len(body) + 4) + body


def _cluster_name_reply(name: bytes) -> bytes:
    column = b"cluster_name\x00" + struct.pack("!ihihih", 0, 0, 25, -1, -1, 0)
    return (
        _message(b"T", struct.pack("!h", 1) + column)
        + _message(b"D", struct.pack("!hi", 1, len(name)) + name)
        + _message(b"C", b"SHOW\x00")
        + _message(b"Z", b"I")
    )


def test_a_server_that_answers_in_time_is_ready(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The caller's own PostgreSQL settings must not redirect or break the probe.
    monkeypatch.setenv("PGHOST", "one.invalid,two.invalid")
    with _stub_server((0, _AUTHENTICATED), (0, _cluster_name_reply(b"name"))) as port:
        assert fixtures._is_ready("name", port, 10)


@pytest.mark.parametrize(
    "replies",
    [
        pytest.param([], id="silent-before-the-handshake"),
        pytest.param([(0, _AUTHENTICATED)], id="silent-after-the-handshake"),
        pytest.param(
            [(0.3, _AUTHENTICATED), (0.3, _cluster_name_reply(b"name"))],
            id="each-answer-in-time-but-not-both",
        ),
    ],
)
def test_one_deadline_covers_the_connection_and_the_answer(
    replies: list[tuple[float, bytes]],
) -> None:
    with _stub_server(*replies) as port:
        started = time.monotonic()
        ready = fixtures._is_ready("name", port, 0.4)
        elapsed = time.monotonic() - started

    assert not ready
    # ``psycopg.connect`` would not give up before 2 seconds.
    assert elapsed < 1.9


def test_a_probe_without_time_left_ends_at_once() -> None:
    with _stub_server() as port:
        assert not fixtures._is_ready("name", port, 0)


def test_a_failed_identity_query_keeps_its_own_error() -> None:
    fields = b"SERROR\x00VERROR\x00C57014\x00Mcanceling statement\x00\x00"
    failure = _message(b"E", fields) + _message(b"Z", b"I")
    with (
        _stub_server((0, _AUTHENTICATED), (0, failure)) as port,
        pytest.raises(psycopg.errors.QueryCanceled, match="canceling statement"),
    ):
        fixtures._admin_connection(port, "name")


@pytest.fixture
def many_open_files() -> Iterator[None]:
    """Take every descriptor that ``select()`` supports, so new ones are above 1024."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 2048 if hard == resource.RLIM_INFINITY else min(2048, hard)
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, wanted), hard))
    opened = [os.open(os.devnull, os.O_RDONLY)]
    try:
        while opened[-1] <= 1024:
            opened.append(os.open(os.devnull, os.O_RDONLY))
        yield
    finally:
        for descriptor in opened:
            os.close(descriptor)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


@pytest.mark.usefixtures("many_open_files")
def test_the_identity_checks_work_with_many_open_files(pg_server: Any) -> None:
    assert fixtures._is_ready(pg_server.name, pg_server.port, 10)
    assert not fixtures._is_ready("another-run", pg_server.port, 10)
    fixtures._admin_connection(pg_server.port, pg_server.name).close()


def test_no_statement_reaches_another_runs_server(pg_server: Any) -> None:
    """The port may belong to another run's server by the time a worker connects."""
    stranger = dataclasses.replace(pg_server, name="another-run")
    database = f"kept_{uuid.uuid4().hex[:16]}"
    fixtures.create_database(pg_server, database)
    try:
        for change in (fixtures.drop_database, fixtures.create_database):
            with pytest.raises(RuntimeError, match="another PostgreSQL server"):
                change(stranger, database)
        with pg_server.admin_connection() as connection:
            row = connection.execute(
                "SELECT count(*) FROM pg_database WHERE datname = %s", (database,)
            ).fetchone()
        assert row == (1,)
    finally:
        fixtures.drop_database(pg_server, database)


def test_the_worker_database_has_a_name_no_other_run_uses(db_env: DbEnv) -> None:
    assert re.fullmatch(r"test_[a-z0-9]+_[0-9a-f]{16}", db_env.database)


# ``-q`` hides the pytest header; ``no:terminal`` has no terminal reporter at all.
@pytest.mark.parametrize("reporter", [["-q"], ["-p", "no:terminal"]])
def test_a_server_that_cannot_start_is_reported_without_a_test_that_needs_it(
    tmp_path: Path, reporter: list[str]
) -> None:
    selected = "libs/db/tests/unit/test_stale_runs.py"
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-n", "0", *reporter]
        + [selected, f"--basetemp={tmp_path / 'nested'}", "-p", "no:cacheprovider"],
        cwd=ROOT,
        # Without mise on PATH, neither server can start.
        env={
            "PATH": "/usr/bin:/bin",
            "HOME": os.environ["HOME"],
            "PYTHONDONTWRITEBYTECODE": "1",
        },
        capture_output=True,
        text=True,
        check=False,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "PostgreSQL test server failed to start: " in output
    assert "mise is not on PATH" in output

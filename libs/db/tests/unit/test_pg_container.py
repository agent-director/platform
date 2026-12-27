"""Where the PostgreSQL test server runs, and that its container is confined."""

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import psycopg
import pytest
from test_stale_runs import fixtures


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
def test_a_container_that_exits_reports_its_last_log_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = "echo starting; echo 'FATAL: out of space'; exit 1"
    monkeypatch.setattr(fixtures.sys, "platform", "darwin")
    monkeypatch.setattr(fixtures, "_ensure_image", lambda: None)
    monkeypatch.setattr(fixtures, "_container_command", _command(script))
    run = _run(tmp_path)

    _, where = fixtures._start(run)

    assert "PostgreSQL exited during startup" in where
    assert "FATAL: out of space" in where
    assert run.process.stdin.closed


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

"""Tests for the client that lists a server's tools, against a small fake server."""

import json
import math
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Generator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from contracts import discover
from contracts.discover import DiscoveryError, list_tools

SERVER = Path(__file__).parent / "fixtures" / "mcp_server.py"
TOOLS = [{"name": "echo", "inputSchema": {"type": "object"}}, {"name": "b"}]
# Long enough for a busy machine. A test that waits for the limit sets a short one.
TIMEOUT = 60


def is_running(pid: int) -> bool:
    """Return whether a process runs. One that only waits to be reaped does not."""
    state = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(pid)],
        check=False,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return state != "" and not state.startswith("Z")


def wait_until(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 60
    while not condition():
        assert time.monotonic() < deadline, "the condition did not become true"
        time.sleep(0.02)


class Launcher:
    """Starts the fake server and records what happens to each attempt."""

    def __init__(self, directory: Path, mode: str) -> None:
        self.log = directory / "log.jsonl"
        self.events: list[str] = []
        tools = directory / "tools.json"
        tools.write_text(json.dumps(TOOLS))
        self.argv: Sequence[str] = [sys.executable, str(SERVER), mode, str(tools)]
        self.env = {"MCP_TEST_LOG": str(self.log)}

    @contextmanager
    def __call__(self) -> Generator[tuple[Sequence[str], dict[str, str]]]:
        number = 1 + sum(event.startswith("start") for event in self.events)
        self.events.append(f"start {number}")
        try:
            yield self.argv, self.env
        finally:
            self.events.append(f"cleanup {number}")

    def entries(self) -> list[dict[str, Any]]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def messages(self) -> list[dict[str, Any]]:
        return [entry for entry in self.entries() if "pids" not in entry]

    def assert_ended(self, attempts: int) -> None:
        """Every attempt was cleaned up in turn, and none of its processes is left."""
        assert self.events == [
            f"{event} {number}"
            for number in range(1, attempts + 1)
            for event in ("start", "cleanup")
        ]
        pids = [pid for entry in self.entries() for pid in entry.get("pids", [])]
        wait_until(lambda: not any(map(is_running, pids)))


def test_a_modern_server_answers_one_request_without_a_handshake(
    tmp_path: Path,
) -> None:
    launch = Launcher(tmp_path, "modern")
    assert list_tools(launch, timeout=TIMEOUT) == TOOLS
    launch.assert_ended(1)
    [request] = launch.messages()
    assert request["method"] == "tools/list"
    meta = request["params"]["_meta"]
    assert set(meta) == {
        "io.modelcontextprotocol/protocolVersion",
        "io.modelcontextprotocol/clientInfo",
        "io.modelcontextprotocol/clientCapabilities",
    }
    assert meta["io.modelcontextprotocol/protocolVersion"] == "2026-07-28"


@pytest.mark.parametrize("mode", ["older", "older-exits", "older-parse-error"])
def test_an_older_server_is_started_again_with_a_handshake(
    tmp_path: Path, mode: str
) -> None:
    launch = Launcher(tmp_path, mode)
    assert list_tools(launch, timeout=TIMEOUT) == TOOLS
    launch.assert_ended(2)
    first, *second = launch.messages()
    assert first["method"] == "tools/list"
    assert [message["method"] for message in second] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
    ]
    assert second[0]["params"]["protocolVersion"] == "2025-11-25"
    assert "id" not in second[1]
    assert "_meta" not in second[2]["params"]


def test_pages_are_joined(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "paged")
    names = [tool["name"] for tool in list_tools(launch, timeout=TIMEOUT)]
    assert names == ["t0", "t1", "t2"]
    launch.assert_ended(1)


def test_the_last_allowed_page_is_accepted(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "last-page")
    assert len(list_tools(launch, timeout=TIMEOUT)) == discover.MAX_PAGES


def test_the_longest_allowed_cursor_is_accepted(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "longest-cursor")
    assert list_tools(launch, timeout=discover.MAX_TIMEOUT) == TOOLS


def test_an_answer_after_a_line_that_came_in_parts_is_found(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "split-line")
    assert list_tools(launch, timeout=TIMEOUT) == TOOLS


def test_the_output_limits_are_the_documented_ones() -> None:
    assert (discover.MAX_LINE_BYTES, discover.MAX_OUTPUT_BYTES) == (2 << 20, 4 << 20)


@pytest.mark.parametrize(
    ("line_limit", "output_limit", "message"),
    [
        (3000, 3001, None),
        (2999, 3001, "a line that is too long"),
        (3000, 3000, "more than 4 MiB"),
    ],
)
def test_the_output_limits_are_inclusive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    line_limit: int,
    output_limit: int,
    message: str | None,
) -> None:
    launch = Launcher(tmp_path, "exact-line")
    launch.env["MCP_TEST_SIZE"] = "3000"  # and one byte for the line break
    monkeypatch.setattr(discover, "MAX_LINE_BYTES", line_limit)
    monkeypatch.setattr(discover, "MAX_OUTPUT_BYTES", output_limit)
    if message is None:
        assert list_tools(launch, timeout=TIMEOUT) == TOOLS
    else:
        with pytest.raises(DiscoveryError, match=message):
            list_tools(launch, timeout=TIMEOUT)


def test_other_messages_and_a_flood_on_stderr_are_ignored(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    launch = Launcher(tmp_path, "chatty")
    assert list_tools(launch, timeout=TIMEOUT) == TOOLS
    assert "SERVER TEXT" not in "".join(capfd.readouterr())
    launch.assert_ended(1)


@pytest.mark.parametrize(
    ("mode", "message", "attempts"),
    [
        ("endless-pages", "more than 32 pages", 1),
        ("one-page-too-many", "more than 32 pages", 1),
        ("repeated-cursor", "same page twice", 1),
        ("long-cursor", "not a valid list of tools", 1),
        ("number-cursor", "not a valid list of tools", 1),
        ("not-json", "not a JSON-RPC message", 1),
        ("not-an-object", "not a JSON-RPC message", 1),
        ("not-utf8", "not a JSON-RPC message", 1),
        ("nan", "not a JSON-RPC message", 1),
        ("repeated-key", "not a JSON-RPC message", 1),
        ("deep", "not a JSON-RPC message", 1),
        ("long-line", "a line that is too long", 1),
        ("endless-line", "a line that is too long", 1),
        ("flood", "more than 4 MiB", 1),
        ("no-tools", "not a valid list of tools", 1),
        ("odd-tools", "not a valid list of tools", 1),
        ("no-result", "not a valid list of tools", 1),
        ("refused", "refused to list its tools", 2),
        ("refused-later", "refused to list its tools", 2),
        ("early-exit", "ended without an answer", 2),
        ("half-line", "ended without an answer", 2),
    ],
)
def test_a_failure_has_a_fixed_text_and_leaves_nothing_behind(
    tmp_path: Path, mode: str, message: str, attempts: int
) -> None:
    launch = Launcher(tmp_path, mode)
    with pytest.raises(DiscoveryError, match=message) as caught:
        list_tools(launch, timeout=TIMEOUT)
    assert "SERVER TEXT" not in str(caught.value)
    launch.assert_ended(attempts)


@pytest.mark.parametrize("mode", ["silent", "wrong-id"])
def test_a_server_without_an_answer_is_ended_at_the_time_limit(
    tmp_path: Path, mode: str
) -> None:
    launch = Launcher(tmp_path, mode)
    started = time.monotonic()
    with pytest.raises(DiscoveryError, match="did not answer in time"):
        list_tools(launch, timeout=3)
    assert time.monotonic() - started < 30
    launch.assert_ended(1)


def test_a_server_that_does_not_read_cannot_block_a_long_message(
    tmp_path: Path,
) -> None:
    launch = Launcher(tmp_path, "deaf")
    limit = time.monotonic() + 3
    with (
        pytest.raises(DiscoveryError, match="did not answer in time"),
        discover._session(launch, limit) as session,
    ):
        session.send({"method": "x" * (1 << 20)})
    launch.assert_ended(1)


def test_a_server_that_ended_is_reported_while_a_message_is_sent(
    tmp_path: Path,
) -> None:
    launch = Launcher(tmp_path, "modern")
    launch.argv = [sys.executable, "-c", "pass"]
    with (
        pytest.raises(DiscoveryError, match="ended without an answer"),
        discover._session(launch, time.monotonic() + TIMEOUT) as session,
    ):
        session.send({"method": "x" * (1 << 20)})


@pytest.mark.parametrize(
    "timeout", [0, -1, math.nan, math.inf, discover.MAX_TIMEOUT + 1]
)
def test_a_time_limit_out_of_range_starts_nothing(
    tmp_path: Path, timeout: float
) -> None:
    launch = Launcher(tmp_path, "modern")
    with pytest.raises(ValueError, match="timeout"):
        list_tools(launch, timeout=timeout)
    assert launch.events == []


def test_the_time_limit_covers_both_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch = Launcher(tmp_path, "older")
    # The clock stands still until the second attempt starts.
    clock = SimpleNamespace(monotonic=lambda: 30.0 * (len(launch.events) - 1))
    monkeypatch.setattr(discover, "time", clock)
    with pytest.raises(DiscoveryError, match="did not answer in time"):
        list_tools(launch, timeout=TIMEOUT)
    launch.assert_ended(2)


def test_an_interrupt_ends_the_server_and_runs_the_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch = Launcher(tmp_path, "silent")

    def interrupt(*_: object) -> None:
        wait_until(lambda: bool(launch.messages()))
        raise KeyboardInterrupt

    monkeypatch.setattr(discover._Session, "_line", interrupt)
    with pytest.raises(KeyboardInterrupt):
        list_tools(launch, timeout=TIMEOUT)
    launch.assert_ended(1)


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_during_the_start_ends_the_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, number: signal.Signals
) -> None:
    launch = Launcher(tmp_path, "silent")
    start = subprocess.Popen

    def interrupted_start(*args: Any, **options: Any) -> Any:
        process = start(*args, **options)
        monkeypatch.undo()
        wait_until(lambda: bool(launch.entries()))
        signal.raise_signal(number)
        return process

    monkeypatch.setattr(subprocess, "Popen", interrupted_start)
    previous = signal.signal(number, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            list_tools(launch, timeout=TIMEOUT)
        assert signal.getsignal(number) is signal.default_int_handler
    finally:
        signal.signal(number, previous)
    launch.assert_ended(1)


def test_tools_can_be_listed_outside_the_main_thread(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "modern")
    with ThreadPoolExecutor(1) as pool:
        assert pool.submit(list_tools, launch, timeout=TIMEOUT).result() == TOOLS
    launch.assert_ended(1)


@pytest.mark.parametrize("argv", [["/nonexistent/server"], ["\0"], []])
def test_a_command_that_cannot_start_is_reported_once(
    tmp_path: Path, argv: list[str]
) -> None:
    launch = Launcher(tmp_path, "modern")
    launch.argv = argv
    with pytest.raises(DiscoveryError, match="could not be started"):
        list_tools(launch, timeout=TIMEOUT)
    launch.assert_ended(1)


def test_the_command_does_not_pass_through_a_shell(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "modern")
    launch.argv = [f"touch {tmp_path}/made"]
    with pytest.raises(DiscoveryError, match="could not be started"):
        list_tools(launch, timeout=TIMEOUT)
    assert not (tmp_path / "made").exists()


def test_the_server_gets_only_the_given_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOST_ONLY", "x")
    seen = tmp_path / "env.json"
    launch = Launcher(tmp_path, "modern")
    script = (
        "import json, os, pathlib;"
        f"pathlib.Path({str(seen)!r}).write_text(json.dumps(dict(os.environ)))"
    )
    launch.argv = [sys.executable, "-c", script]
    launch.env = {"GIVEN": "1"}
    with pytest.raises(DiscoveryError):
        list_tools(launch, timeout=TIMEOUT)
    environment = json.loads(seen.read_text())
    assert environment["GIVEN"] == "1"
    assert "HOST_ONLY" not in environment


@contextmanager
def command_with(
    launch: Launcher, tmp_path: Path, number: signal.Signals, handler: signal.Handlers
) -> Generator[subprocess.Popen[bytes]]:
    """Run the command on a silent server; it inherits ``handler`` for the signal."""
    command = ["-P", "-m", "contracts.tool_list", "write", str(tmp_path / "f"), "--"]
    previous = signal.signal(number, handler)
    try:
        process = subprocess.Popen(
            [sys.executable, *command, *launch.argv],
            env={**os.environ, **launch.env},
            stderr=subprocess.DEVNULL,
        )
    finally:
        signal.signal(number, previous)
    try:
        wait_until(lambda: bool(launch.messages()))
        yield process
    finally:
        process.kill()
        process.wait()


@pytest.mark.parametrize("repeat", [1, 5])
@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_a_signal_to_the_command_ends_the_server_too(
    tmp_path: Path, number: signal.Signals, repeat: int
) -> None:
    launch = Launcher(tmp_path, "silent")
    with command_with(launch, tmp_path, number, signal.SIG_DFL) as process:
        for _ in range(repeat):
            process.send_signal(number)
        assert process.wait(60) == 128 + number
    launch.assert_ended(0)


def test_a_signal_that_the_caller_ignores_stays_ignored(tmp_path: Path) -> None:
    launch = Launcher(tmp_path, "silent")
    with command_with(launch, tmp_path, signal.SIGHUP, signal.SIG_IGN) as process:
        process.send_signal(signal.SIGHUP)
        process.send_signal(signal.SIGTERM)
        assert process.wait(60) == 128 + signal.SIGTERM
    launch.assert_ended(0)


def test_an_interrupt_while_the_server_is_ended_waits_for_the_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    launch = Launcher(tmp_path, "modern")
    kill = os.killpg

    def interrupted_kill(group: int, number: int) -> None:
        signal.raise_signal(signal.SIGINT)
        kill(group, number)

    monkeypatch.setattr(os, "killpg", interrupted_kill)
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with pytest.raises(KeyboardInterrupt):
            list_tools(launch, timeout=TIMEOUT)
    finally:
        signal.signal(signal.SIGINT, previous)
    launch.assert_ended(1)

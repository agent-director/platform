"""List the tools of an MCP server over stdio.

This is a client for one question, so it needs no MCP library. The server is
untrusted: its output is limited in size and time, and no text of it appears in an
error. What it writes to stderr is discarded.

The result is what the server said, unchecked. ``contracts.tools.tools_from_mcp``
turns it into tools.
"""

import json
import os
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, suppress
from typing import Any

from contracts.tools import parse_json

MAX_PAGES = 32
MAX_CURSOR = 1024
MAX_LINE_BYTES = 2 << 20
MAX_OUTPUT_BYTES = 4 << 20
MAX_TIMEOUT = 3600

_CLIENT = {"name": "agent-director-contracts", "version": "1"}
# MCP 2026-07-28 has no handshake: each request says who asks.
_MODERN_META: dict[str, Any] = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": _CLIENT,
    "io.modelcontextprotocol/clientCapabilities": {},
}
_OLDER_VERSION = "2025-11-25"

Launch = Callable[[], AbstractContextManager[tuple[Sequence[str], Mapping[str, str]]]]
"""Prepares one attempt: yields a command and its whole environment, then cleans up."""


class DiscoveryError(Exception):
    """The tools could not be listed. The text is fixed and holds no server output."""


class _NoAnswerError(DiscoveryError):
    """The server refused the request or ended, as an older one does at first."""


def _parse(line: bytes) -> dict[str, Any]:
    try:
        message = parse_json(line)
    except ValueError:
        message = None
    if not isinstance(message, dict):
        raise DiscoveryError(
            "the server wrote something that is not a JSON-RPC message"
        )
    return message


class _Session:
    """One conversation with a running server."""

    def __init__(self, process: subprocess.Popen[bytes], deadline: float) -> None:
        assert process.stdin is not None and process.stdout is not None
        self._stdin = process.stdin.fileno()
        self._stdout = process.stdout.fileno()
        # Neither side may block the other: a server that never reads would stop a
        # blocking write past the time limit.
        os.set_blocking(self._stdin, False)
        os.set_blocking(self._stdout, False)
        self._deadline = deadline
        self._buffer = bytearray()
        self._searched = 0
        self._received = 0
        self._last_id = 0

    def _wait(self, descriptor: int, event: int) -> None:
        remaining = self._deadline - time.monotonic()
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, event)
            if remaining <= 0 or not selector.select(remaining):
                raise DiscoveryError("the server did not answer in time")

    def send(self, message: dict[str, Any]) -> None:
        data = json.dumps({"jsonrpc": "2.0", **message}).encode() + b"\n"
        while data:
            self._wait(self._stdin, selectors.EVENT_WRITE)
            try:
                data = data[os.write(self._stdin, data) :]
            except BlockingIOError:
                continue
            except BrokenPipeError:
                raise _NoAnswerError("the server ended without an answer") from None

    def _line(self) -> bytes:
        while True:
            end = self._buffer.find(b"\n", self._searched)
            size = len(self._buffer) if end < 0 else end
            if size > MAX_LINE_BYTES:
                raise DiscoveryError("the server wrote a line that is too long")
            if end >= 0:
                line = bytes(self._buffer[:end])
                del self._buffer[: end + 1]
                self._searched = 0
                return line
            self._searched = size
            self._wait(self._stdout, selectors.EVENT_READ)
            try:
                chunk = os.read(self._stdout, 65536)
            except BlockingIOError:
                continue
            if not chunk:
                raise _NoAnswerError("the server ended without an answer")
            self._received += len(chunk)
            if self._received > MAX_OUTPUT_BYTES:
                raise DiscoveryError("the server wrote more than 4 MiB")
            self._buffer += chunk

    def request(self, method: str, params: dict[str, Any]) -> object:
        self._last_id += 1
        self.send({"id": self._last_id, "method": method, "params": params})
        while True:
            message = _parse(self._line())
            if "method" in message:
                continue  # a notification, or a request of the server's own
            # A server that could not read the request answers with a null id.
            refused = message.get("error") is not None
            if refused and message.get("id") in (self._last_id, None):
                raise _NoAnswerError("the server refused to list its tools")
            if message.get("id") == self._last_id:
                return message.get("result")

    def tools(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        """Ask for every page of the list."""
        tools: list[dict[str, Any]] = []
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            result = self.request("tools/list", params)
            page = result.get("tools") if isinstance(result, dict) else None
            cursor = result.get("nextCursor") if isinstance(result, dict) else None
            if (
                not isinstance(page, list)
                or not all(isinstance(tool, dict) for tool in page)
                or not isinstance(cursor, str | None)
                or len(cursor or "") > MAX_CURSOR
            ):
                raise DiscoveryError("the server's answer is not a valid list of tools")
            tools += page
            if cursor is None:
                return tools
            if cursor in seen:
                raise DiscoveryError("the server lists the same page twice")
            seen.add(cursor)
            params = {**params, "cursor": cursor}
        raise DiscoveryError(f"the server lists more than {MAX_PAGES} pages")


@contextmanager
def _interrupt_held() -> Generator[None]:
    """Hold back Ctrl-C, and other signals that have a handler, during the block.

    An exception inside ``Popen`` would lose the process it has just started, and one
    while the process is ended could leave it running.
    """
    if threading.current_thread() is not threading.main_thread():
        yield  # Python runs no signal handler here
        return
    held: list[int] = []
    handlers = {
        number: signal.getsignal(number)
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    }
    handlers = {number: old for number, old in handlers.items() if callable(old)}
    for number in handlers:
        signal.signal(number, lambda number, _: held.append(number))
    try:
        yield
    finally:
        for number, old in handlers.items():
            signal.signal(number, old)
        if held:
            signal.raise_signal(held[0])


def _end(process: subprocess.Popen[bytes]) -> None:
    # The process is not reaped before the signal, so its id cannot belong to
    # another group. macOS answers EPERM for a group with only a finished process.
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    process.kill()
    process.wait()
    for stream in (process.stdin, process.stdout):
        if stream is not None:
            stream.close()


@contextmanager
def _session(launch: Launch, deadline: float) -> Generator[_Session]:
    with launch() as (argv, env):
        process: subprocess.Popen[bytes] | None = None
        try:
            try:
                with _interrupt_held():
                    # Its own session, so that ending it also ends what it started.
                    process = subprocess.Popen(
                        list(argv),
                        env=dict(env),
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        bufsize=0,
                        start_new_session=True,
                    )
            except (OSError, ValueError, IndexError):
                raise DiscoveryError("the server could not be started") from None
            yield _Session(process, deadline)
        finally:
            if process is not None:
                with _interrupt_held():
                    _end(process)


def list_tools(launch: Launch, *, timeout: float) -> list[dict[str, Any]]:
    """Start a server and return its list of tools as it sent it.

    The first attempt is one MCP 2026-07-28 request without a handshake. If the
    server refuses it or ends, a second attempt starts the server again and uses the
    older handshake. Each attempt calls ``launch`` once, and the first one is cleaned
    up before the second one starts. ``timeout`` is in seconds, covers both and is at
    most ``MAX_TIMEOUT``. It does not interrupt ``launch`` or its cleanup, so commands
    in them need a limit of their own. A server that neither answers nor refuses the
    first request uses all of it, so there is no second attempt.

    Raises DiscoveryError. The server's process group is killed and the cleanup runs
    however the call ends, Ctrl-C included. Two things can outlive it: a process that
    left the group on purpose, and everything when a signal ends Python itself. That
    is what SIGTERM and SIGHUP do unless the program has a handler that raises. Such a
    handler has to ignore further signals, because a second one can cut the clean-up
    short.
    """
    if not 0 < timeout <= MAX_TIMEOUT:
        raise ValueError(f"timeout must be above 0 and at most {MAX_TIMEOUT} seconds")
    deadline = time.monotonic() + timeout
    try:
        with _session(launch, deadline) as session:
            return session.tools({"_meta": _MODERN_META})
    except _NoAnswerError:
        pass
    with _session(launch, deadline) as session:
        handshake: dict[str, Any] = {
            "protocolVersion": _OLDER_VERSION,
            "capabilities": {},
            "clientInfo": _CLIENT,
        }
        session.request("initialize", handshake)
        session.send({"method": "notifications/initialized"})
        return session.tools({})

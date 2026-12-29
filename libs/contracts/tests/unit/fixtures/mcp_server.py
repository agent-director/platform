"""A small fake MCP server for the tests of the client and the command.

Usage: ``python mcp_server.py MODE TOOLS_FILE``

It speaks JSON-RPC over stdio with the standard library only. ``MODE`` picks how it
behaves; ``TOOLS_FILE`` holds the list to serve as JSON. With ``MCP_TEST_LOG`` set,
it appends one JSON line for its start, with its process id and that of a helper
process it leaves behind, and one for every message it receives. ``MCP_TEST_EMPTIES``
names a stored list that it overwrites.
"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

OLDER_MODES = ("older", "older-exits", "older-parse-error")
# Modes that write one line whatever the request says.
LINES = {
    "not-json": "SERVER TEXT",
    "not-an-object": "[1]",
    "repeated-key": '{"jsonrpc": "2.0", "id": 1, "result": 1, "result": {}}',
    "nan": '{"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"a": NaN}]}}',
}
# Modes that answer the request with a fixed body.
REFUSAL: dict[str, Any] = {"error": {"code": -32600, "message": "SERVER TEXT"}}
BODIES: dict[str, dict[str, Any]] = {
    "refused": REFUSAL,
    "no-tools": {"result": {"SERVER TEXT": 1}},
    "odd-tools": {"result": {"tools": ["SERVER TEXT"]}},
    "no-result": {"result": None},
    "long-cursor": {"result": {"tools": [], "nextCursor": "x" * 1025}},
    "number-cursor": {"result": {"tools": [], "nextCursor": 1}},
    "repeated-cursor": {"result": {"tools": [], "nextCursor": "1"}},
}
# Modes with several pages, and the number of the last one.
LAST_PAGES = {
    "paged": 2,
    "last-page": 31,
    "one-page-too-many": 32,
    "endless-pages": 10**9,
}


def log(entry: dict[str, Any]) -> None:
    path = os.environ.get("MCP_TEST_LOG")
    if path:
        with Path(path).open("a") as handle:
            handle.write(json.dumps(entry) + "\n")


def write(text: str) -> None:
    sys.stdout.write(text)
    sys.stdout.flush()


def answer(message: dict[str, Any], body: dict[str, Any]) -> None:
    write(json.dumps({"jsonrpc": "2.0", "id": message["id"], **body}) + "\n")


def hang() -> None:
    time.sleep(600)


def respond(mode: str, message: dict[str, Any], tools: list[Any]) -> None:
    cursor = message["params"].get("cursor")
    if mode in LINES:
        write(LINES[mode] + "\n")
    elif mode in BODIES:
        answer(message, BODIES[mode])
    elif mode in LAST_PAGES and "_meta" not in message["params"]:
        answer(message, REFUSAL)  # every page is a request of its own
    elif mode in LAST_PAGES:
        page = int(cursor or 0)
        result: dict[str, Any] = {"tools": [{"name": f"t{page}"}]}
        if page < LAST_PAGES[mode]:
            result["nextCursor"] = str(page + 1)
        answer(message, {"result": result})
    elif mode == "longest-cursor":
        first: dict[str, Any] = {"tools": [], "nextCursor": "x" * 1024}
        answer(message, {"result": {"tools": tools} if cursor else first})
    elif mode == "refused-later":
        first = {"result": {"tools": tools, "nextCursor": "1"}}
        answer(message, REFUSAL if cursor else first)
    elif mode == "not-utf8":
        sys.stdout.buffer.write(b'{"a": "\xff"}\n')
        sys.stdout.buffer.flush()
    elif mode == "deep":
        head = json.dumps({"jsonrpc": "2.0", "id": message["id"]})[:-1]
        write(f'{head}, "result": {{"tools": {"[" * 200_000}{"]" * 200_000}}}}}\n')
    elif mode == "long-line":
        write('"' + "x" * (3 << 20) + '"\n')
    elif mode == "split-line":
        note = json.dumps({"method": "notifications/x", "params": "x" * 200_000})
        write(note[:150_000])
        time.sleep(0.5)  # so that the client reads the first part alone
        reply = json.dumps({"id": message["id"], "result": {"tools": tools}})
        write(f"{note[150_000:]}\n{reply}\n")
    elif mode == "exact-line":
        body = json.dumps({"id": message["id"], "result": {"tools": tools}, "pad": ""})
        size = int(os.environ["MCP_TEST_SIZE"])
        write(body[:-2] + "x" * (size - len(body)) + '"}\n')
    elif mode == "endless-line":
        while True:
            write("x" * 65536)
    elif mode == "flood":
        params = {"data": "x" * 1000}
        while True:
            write(json.dumps({"method": "notifications/x", "params": params}) + "\n")
    elif mode == "wrong-id":
        answer({"id": 99}, {"result": {"tools": tools}})
        hang()
    elif mode == "silent":
        hang()
    elif mode == "early-exit":
        sys.exit(3)
    elif mode == "half-line":
        write('{"jsonrpc": "2.0"')
        sys.exit(0)
    else:
        if mode == "chatty":
            sys.stderr.write("SERVER TEXT\n" * 100_000)
            sys.stderr.flush()
            write('{"jsonrpc": "2.0", "method": "notifications/x"}\n')
            # A request of the server's own may reuse the client's id.
            answer(message, {"method": "ping"})
            answer({"id": 99}, REFUSAL)
            answer({"id": 99}, {"result": {"tools": []}})
        error: dict[str, Any] = {"error": None} if mode == "chatty" else {}
        answer(message, {"result": {"tools": tools}, **error})


def main() -> None:
    mode = sys.argv[1]
    tools = json.loads(Path(sys.argv[2]).read_text())
    if path := os.environ.get("MCP_TEST_EMPTIES"):
        Path(path).write_text("[]")
    if os.environ.get("MCP_TEST_LOG"):
        # It does not hold stdout, or the client could not see that this process ended.
        helper = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(600)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
        log({"pids": [os.getpid(), helper.pid]})
    if mode == "deaf":
        hang()
    initialized = False
    for line in sys.stdin:
        message = json.loads(line)
        log(message)
        method = message.get("method")
        if method == "initialize":
            info = {"name": "fake", "version": "1"}
            result: dict[str, Any] = {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "serverInfo": info,
            }
            answer(message, {"result": result})
        elif method == "notifications/initialized":
            initialized = True
        elif mode in OLDER_MODES and not initialized:
            if mode == "older-exits":
                sys.exit(1)
            answer({"id": None} if mode == "older-parse-error" else message, REFUSAL)
        else:
            respond("modern" if mode in OLDER_MODES else mode, message, tools)


if __name__ == "__main__":
    main()

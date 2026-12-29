"""Write and check the list of tools that a toolkit's MCP server offers.

Usage:

``python -P -m contracts.tool_list write FILE -- COMMAND...``
``python -P -m contracts.tool_list check FILE [--baseline OLD]...
[--beside OTHER]... [--later NEW]... [--later-note NEW]... -- COMMAND...``

Run it with ``-P``, for the reason that ``contracts.validate`` gives. ``COMMAND``
starts the server, which speaks MCP over stdio. It runs without a shell and gets
this program's environment.

``write`` stores the list in ``FILE``, sorted by name. ``check`` starts the server
and compares it with ``FILE``, and each tool with the lists of other releases.
``conformance_problems`` is the same check for Python code, and describes the groups:
``--baseline`` adds a release to ``earlier``, ``--beside`` to ``beside`` and ``--later``
to ``later``. ``--later-note`` compares like ``--later``, but gives only a note when the
release does not fit or cannot be read. A release is named after its file.

All output is redacted, shortened and escaped like that of ``contracts.validate``. A
note names each tool whose text holds characters that a reader cannot see.

The exit status is 0 when all is well, 1 when there is a problem, with one line for
each, 2 for a usage error, and 128 plus the number of a signal that ends the command.
"""

import argparse
import os
import signal
import sys
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import nullcontext
from pathlib import Path

from contracts.discover import DiscoveryError, list_tools
from contracts.tools import (
    MAX_LIST_BYTES,
    Change,
    DiscoveredTool,
    Releases,
    ToolListError,
    compare,
    format_tool_list,
    has_hidden_characters,
    later_problems,
    read_tool_list,
    tools_from_mcp,
    version_problems,
)
from contracts.validate import _sanitize

TIMEOUT = 120.0
"""Seconds for the server to start and answer, which may include installing it."""


def _print(text: str) -> None:
    sys.stdout.write(_sanitize(text) + "\n")


def _from_server(command: Sequence[str]) -> list[DiscoveredTool]:
    raw = list_tools(lambda: nullcontext((command, os.environ)), timeout=TIMEOUT)
    tools, left_out = tools_from_mcp(raw)
    for name, fields in left_out.items():
        _print(f"note: {name}: not kept: {', '.join(fields)}")
    for tool in tools:
        if has_hidden_characters(tool):
            _print(f"note: {tool.name}: its text holds invisible or format characters")
    return sorted(tools, key=lambda tool: tool.name)


def _from_file(path: str) -> dict[str, DiscoveredTool]:
    try:
        with Path(path).open("rb") as handle:
            content = handle.read(MAX_LIST_BYTES + 1)
    except OSError:
        raise ToolListError([f"{path}: cannot read"]) from None
    try:
        return read_tool_list(content)
    except ToolListError as error:
        raise ToolListError([f"{path}: {line}" for line in error.problems]) from None


def _releases(paths: Iterable[str]) -> Releases:
    return ((Path(path).stem, _from_file(path)) for path in paths)


def _read_for_notes(
    paths: Iterable[str],
) -> tuple[list[tuple[str, Mapping[str, DiscoveredTool]]], list[str]]:
    """Return the releases that can be read, and the reasons why others cannot."""
    releases: list[tuple[str, Mapping[str, DiscoveredTool]]] = []
    unreadable: list[str] = []
    for path in paths:
        try:
            releases.extend(_releases([path]))
        except ToolListError as error:
            unreadable.extend(error.problems)
    return releases, unreadable


def _note_later(what: str, lines: Sequence[str]) -> None:
    if lines:
        # On a line of its own, because a long line is shortened at its start.
        _print(
            f"note: releases that are built on this commit {what}. If one of them is "
            "published, do not publish this commit:"
        )
    for line in lines:
        _print(line)


def _write(path: str, tools: Sequence[DiscoveredTool]) -> None:
    content = format_tool_list(tools).encode()
    if len(content) > MAX_LIST_BYTES:
        raise ToolListError([f"{path}: would be larger than a stored list may be"])
    try:
        Path(path).write_bytes(content)
    except OSError:
        raise ToolListError([f"{path}: cannot write"]) from None


def _differences(
    tools: Sequence[DiscoveredTool], stored: Mapping[str, DiscoveredTool], file: str
) -> Iterator[str]:
    for tool in tools:
        old = stored.get(tool.name)
        if old is None:
            yield f"{tool.name}: missing from {file}; write the list again"
        elif (change := compare(old, tool)) is not Change.identical:
            yield f"{tool.name}: {change.value} since {file} was written; write it again"
        elif old.version != tool.version:
            yield (
                f"{tool.name}: is {tool.version}, but {file} says {old.version}; "
                "write it again"
            )
    for name in sorted(stored.keys() - {tool.name for tool in tools}):
        yield f"{name}: in {file}, but the server does not list it; write it again"


def conformance_problems(
    tools: Sequence[DiscoveredTool],
    stored: Mapping[str, DiscoveredTool],
    earlier: Releases,
    beside: Releases,
    later: Releases,
    *,
    file: str = "tools.json",
) -> list[str]:
    """Return one line for each way in which a server's tools break the rules.

    ``tools`` is what the server offers, and ``stored`` the list committed with it. The
    other releases of the toolkit belong to one of three groups, by their place in the
    Git history: ``earlier`` are in the history of the checked commit, ``later`` are
    built on it, and ``beside`` are the others. See ``version_problems`` and
    ``later_problems``. Read the lists with ``contracts.tools.read_tool_list``.

    The result depends on the arguments alone. Anyone who has a toolkit's image and
    its Git history can repeat the check that the toolkit's CI runs, and need not
    trust that it ran. The section "Tool versions" of this package's README says which
    releases to pass, in a CI run and with a record of accepted releases.

    A line holds the name of a tool, of a release or ``file``. Escape it before
    printing.
    """
    return [
        *_differences(tools, stored, file),
        *version_problems(tools, earlier, beside),
        *later_problems(tools, later),
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -P -m contracts.tool_list",
        usage=(
            "%(prog)s {write,check} FILE [--baseline OLD]... [--beside OTHER]... "
            "[--later NEW]... [--later-note NEW]... -- COMMAND..."
        ),
        description="Write or check the list of tools that an MCP server offers.",
    )
    actions = parser.add_subparsers(dest="action", required=True)
    writing = actions.add_parser("write", help="store the server's list in FILE")
    checking = actions.add_parser("check", help="compare the server with FILE")
    for action in (writing, checking):
        action.add_argument("file", metavar="FILE")
    for option, metavar, what in (
        ("--baseline", "OLD", "in the history of the commit"),
        ("--beside", "OTHER", "neither in the history nor built on the commit"),
        ("--later", "NEW", "that is built on the commit"),
        ("--later-note", "NEW", "that is built on the commit and gives only a note"),
    ):
        checking.add_argument(
            option,
            action="append",
            default=[],
            metavar=metavar,
            help=f"the list of a release {what}; repeat it for every one",
        )
    arguments = list(sys.argv[1:] if argv is None else argv)
    split = arguments.index("--") if "--" in arguments else len(arguments)
    args = parser.parse_args(arguments[:split])
    command = arguments[split + 1 :]
    if not command:
        parser.error("name the command that starts the server after --")

    tools: list[DiscoveredTool] = []
    problems: list[str] = []
    try:
        if args.action == "write":
            tools = _from_server(command)
            _write(args.file, tools)
        else:
            # Read before the server runs, because it could change the files.
            stored = _from_file(args.file)
            earlier = tuple(_releases(args.baseline))
            beside = tuple(_releases(args.beside))
            later = tuple(_releases(args.later))
            noted, unreadable = _read_for_notes(args.later_note)
            tools = _from_server(command)
            problems = conformance_problems(
                tools, stored, earlier, beside, later, file=args.file
            )
            _note_later("do not fit", later_problems(tools, noted))
            _note_later("cannot be compared", unreadable)
    except ToolListError as error:
        problems = list(error.problems)
    except DiscoveryError as error:
        problems = [f"{error}; run the command by hand to see its messages"]
    for problem in problems:
        _print(problem)
    if problems:
        return 1
    if args.action == "write":
        _print(f"{len(tools)} tool(s) written")
    else:
        # Zero is right before the first release, and otherwise a sign that the
        # releases were not found.
        compared = len(args.baseline) + len(args.beside) + len(args.later)
        _print(f"{len(tools)} tool(s) valid, compared with {compared} release(s)")
    return 0


def _stop(number: int, _: object) -> None:
    # A second signal must not cut the clean-up short.
    for other in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(other, signal.SIG_IGN)
    raise SystemExit(128 + number)


if __name__ == "__main__":
    # Without a handler SIGTERM and SIGHUP end Python at once, and the server would
    # stay. A signal that the caller ignores stays ignored.
    for _number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(_number) in (signal.SIG_DFL, signal.default_int_handler):
            signal.signal(_number, _stop)
    raise SystemExit(main())

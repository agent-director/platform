"""Tests for the ``contracts.tool_list`` command, against a small fake server."""

import copy
import json
import signal
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from contracts import tool_list
from contracts.tool_list import conformance_problems, main
from contracts.tools import MAX_LIST_BYTES, read_tool_list, tools_from_mcp

SERVER = Path(__file__).parent / "fixtures" / "mcp_server.py"


def _github_token() -> str:
    return "gh" + "p_" + "x" * 36


def _tool(name: str = "echo", version: str = "1.0.0", **overrides: Any) -> Any:
    return {
        "name": name,
        "description": "Return the text.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
        "_meta": {"fastmcp": {"version": version}},
        **overrides,
    }


def _with_input(tool: Any, name: str, *, required: bool) -> Any:
    changed = copy.deepcopy(tool)
    changed["inputSchema"]["properties"][name] = {"type": "string"}
    if required:
        changed["inputSchema"]["required"].append(name)
    return changed


class Toolkit:
    """A directory with a server whose list the test changes."""

    def __init__(self, directory: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.directory = directory
        self.capsys = capsys
        self.file = directory / "tools.json"
        self.mode = "modern"

    def serve(self, *tools: Any) -> None:
        (self.directory / "served.json").write_text(json.dumps(tools))

    def run(self, action: str, *options: str) -> tuple[int, list[str]]:
        served = str(self.directory / "served.json")
        command = [sys.executable, str(SERVER), self.mode, served]
        code = main([action, str(self.file), *options, "--", *command])
        output = self.capsys.readouterr().out
        assert output.isascii()
        return code, output.splitlines()

    def release(self, tag: str, *tools: Any) -> str:
        """Store the list of ``tools`` as that of a release."""
        self.serve(*tools)
        assert self.run("write")[0] == 0
        return str(self.file.rename(self.directory / f"{tag}.json"))

    def check(self, *earlier: str, beside: Sequence[str] = ()) -> tuple[int, list[str]]:
        """Write the served list, then check it against other releases."""
        assert self.run("write")[0] == 0
        options = [part for path in earlier for part in ("--baseline", path)]
        options += [part for path in beside for part in ("--beside", path)]
        return self.run("check", *options)


@pytest.fixture
def toolkit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Toolkit:
    return Toolkit(tmp_path, capsys)


def test_write_stores_a_sorted_list_that_check_accepts(toolkit: Toolkit) -> None:
    toolkit.serve(_tool("b"), _tool("a", description="Größe"))
    assert toolkit.run("write") == (0, ["2 tool(s) written"])
    text = toolkit.file.read_text(encoding="utf-8")
    stored = json.loads(text)
    assert [tool["name"] for tool in stored] == ["a", "b"]
    assert [tool["version"] for tool in stored] == ["1.0.0", "1.0.0"]
    assert (
        text == json.dumps(stored, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    )
    assert "Größe" in text
    assert toolkit.run("check") == (
        0,
        ["2 tool(s) valid, compared with 0 release(s)"],
    )
    toolkit.serve(_tool("a", description="Größe"), _tool("b"))
    assert toolkit.run("write")[0] == 0
    assert toolkit.file.read_text(encoding="utf-8") == text


def test_check_names_every_difference_from_the_file(toolkit: Toolkit) -> None:
    toolkit.serve(_tool("same"), _tool("gone"), _tool("text"), _tool("bump"))
    toolkit.run("write")
    toolkit.serve(
        _tool("same"),
        _tool("new"),
        _tool("text", description="Other."),
        _tool("bump", "1.0.1"),
    )
    code, lines = toolkit.run("check")
    assert code == 1
    assert [line.partition(":")[0] for line in lines] == ["bump", "new", "text", "gone"]
    assert "is 1.0.1" in lines[0] and "says 1.0.0" in lines[0]
    assert "missing" in lines[1]
    assert "text since" in lines[2]
    assert "does not list it" in lines[3]


@pytest.mark.parametrize(
    ("changed", "smallest"),
    [
        (_with_input(_tool(), "more", required=True), "2.0.0"),
        (_with_input(_tool(), "more", required=False), "1.1.0"),
        (_tool(description="Other."), "1.0.1"),
    ],
)
def test_check_holds_a_changed_tool_to_the_smallest_version(
    toolkit: Toolkit, changed: Any, smallest: str
) -> None:
    old = toolkit.release("v1.0.0", _tool())
    toolkit.serve(changed)
    code, lines = toolkit.check(old)
    assert code == 1
    assert len(lines) == 1
    assert lines[0].startswith("echo: ")
    assert f"must be {smallest} or higher" in lines[0]
    changed["_meta"]["fastmcp"]["version"] = smallest
    toolkit.serve(changed)
    assert toolkit.check(old) == (
        0,
        ["1 tool(s) valid, compared with 1 release(s)"],
    )


def test_a_returning_tool_is_held_to_its_last_version(toolkit: Toolkit) -> None:
    first = toolkit.release("v1.0.0", _tool("echo", "3.0.0"), _tool("other"))
    second = toolkit.release("v2.0.0", _tool("echo", "4.0.0", description="Two."))
    third = toolkit.release("v3.0.0", _tool("other"))
    releases = [third, first, second]
    for order in (releases, releases[::-1]):
        toolkit.serve(_tool("echo", "3.0.0"), _tool("other"))
        code, lines = toolkit.check(*order)
        assert code == 1
        assert len(lines) == 1
        assert "text since 4.0.0 in v2.0.0" in lines[0]
        toolkit.serve(_tool("echo", "4.0.1"), _tool("other"))
        assert toolkit.check(*order)[0] == 0


def test_a_refused_release_does_not_hide_its_change_from_the_next(
    toolkit: Toolkit,
) -> None:
    good = toolkit.release("v1.0.0", _tool())
    broken = _with_input(_tool(), "more", required=True)
    toolkit.serve(broken)
    assert toolkit.check(good)[0] == 1
    refused = toolkit.release("v2.0.0", broken)
    for order in ((good, refused), (refused, good)):
        code, lines = toolkit.check(*order)
        assert code == 1
        assert len(lines) == 1
        assert "must be 2.0.0 or higher" in lines[0]
    broken["_meta"]["fastmcp"]["version"] = "2.0.0"
    toolkit.serve(broken)
    assert toolkit.check(good, refused)[0] == 0


def test_the_highest_needed_version_is_named(toolkit: Toolkit) -> None:
    ninth = toolkit.release("v1.0.0", _tool("echo", "9.0.0", description="A"))
    tenth = toolkit.release("v2.0.0", _tool("echo", "10.0.0", description="B"))
    toolkit.serve(_tool("echo", "1.0.0", description="C"))
    for order in ((ninth, tenth), (tenth, ninth)):
        _, lines = toolkit.check(*order)
        assert len(lines) == 1
        assert "must be 10.0.1 or higher" in lines[0]


def test_a_fix_of_an_old_release_passes_beside_a_newer_one(toolkit: Toolkit) -> None:
    first = toolkit.release("v1.0.0", _tool())
    second = toolkit.release(
        "v2.0.0", _with_input(_tool("echo", "2.0.0"), "a", required=True)
    )
    toolkit.serve(_tool("echo", "1.0.1", description="Fixed."))
    assert toolkit.check(first, beside=[second]) == (
        0,
        ["1 tool(s) valid, compared with 2 release(s)"],
    )
    assert toolkit.check(first, second)[0] == 1
    # The old release itself still passes when its check is repeated.
    toolkit.serve(_tool())
    assert toolkit.check(beside=[second])[0] == 0
    assert toolkit.check(second)[0] == 1


def test_releases_of_two_branches_must_fit_each_other(toolkit: Toolkit) -> None:
    first = toolkit.release("v1.0.0", _tool())
    theirs = _with_input(_tool("echo", "1.1.0"), "theirs", required=False)
    other = toolkit.release("v1.2.0", theirs)
    for version, passes in {
        "1.1.0": False,  # one version with two contents
        "1.1.5": False,  # after 1.1.0, but without its input
        "1.2.0": False,
        "2.0.0": True,
    }.items():
        toolkit.serve(_with_input(_tool("echo", version), "ours", required=False))
        code, lines = toolkit.check(first, beside=[other])
        assert code == (0 if passes else 1), version
        assert passes or "must be 2.0.0 or higher" in lines[0]
    toolkit.serve(theirs)
    assert toolkit.check(first, beside=[other])[0] == 0


def test_a_later_release_that_does_not_fit_gives_only_a_note(toolkit: Toolkit) -> None:
    fits = toolkit.release("v1.1.0", _tool("echo", "1.0.1", description="B"))
    clashes = toolkit.release("v2.0.0", _tool(description="C"))
    toolkit.serve(_tool())
    assert toolkit.run("write")[0] == 0
    options = ["--later", fits, "--later-note", fits, "--later-note", clashes]
    code, lines = toolkit.run("check", *options)
    assert code == 0
    [note, reason, result] = lines
    assert note.startswith("note: releases that are built on this commit do not fit.")
    assert reason.startswith("echo: v2.0.0 is built on this commit")
    assert result == "1 tool(s) valid, compared with 1 release(s)"
    assert toolkit.run("check", "--later", clashes) == (1, [reason])


def test_a_later_release_that_cannot_be_read_gives_only_a_note(
    toolkit: Toolkit,
) -> None:
    broken = toolkit.directory / "v1.0.1.json"
    # So long that the line is shortened.
    broken.write_text(json.dumps([{"name": "echo", "x" * 600: 1}]))
    toolkit.serve(_tool())
    assert toolkit.run("write")[0] == 0
    code, [note, _, result] = toolkit.run("check", "--later-note", str(broken))
    assert code == 0
    assert "built on this commit cannot be compared" in note
    assert "valid" in result


@pytest.mark.parametrize(
    ("option", "status"),
    [("--baseline", 1), ("--beside", 1), ("--later", 1), ("--later-note", 0)],
)
def test_the_server_cannot_change_what_it_is_compared_with(
    toolkit: Toolkit, monkeypatch: pytest.MonkeyPatch, option: str, status: int
) -> None:
    first = toolkit.release("v1.0.0", _tool())
    toolkit.serve(_with_input(_tool(), "more", required=True))
    assert toolkit.run("write")[0] == 0
    expected = toolkit.run("check", option, first)
    monkeypatch.setenv("MCP_TEST_EMPTIES", first)
    assert toolkit.run("check", option, first) == expected
    assert Path(first).read_text() == "[]"
    assert expected[0] == status
    assert "v1.0.0" in "".join(expected[1])


def test_the_server_cannot_change_the_stored_list_before_it_is_read(
    toolkit: Toolkit, monkeypatch: pytest.MonkeyPatch
) -> None:
    toolkit.serve(_tool())
    assert toolkit.run("write")[0] == 0
    monkeypatch.setenv("MCP_TEST_EMPTIES", str(toolkit.file))
    assert toolkit.run("check")[0] == 0
    assert toolkit.file.read_text() == "[]"


def test_the_function_gives_the_verdict_of_the_command(toolkit: Toolkit) -> None:
    changed = _with_input(_tool(), "more", required=True)
    first = toolkit.release("v1.0.0", _tool())
    toolkit.serve(changed)
    code, lines = toolkit.check(first)
    assert code == 1
    tools, _ = tools_from_mcp([changed])
    stored = read_tool_list(toolkit.file.read_bytes())
    listed = read_tool_list(Path(first).read_bytes())
    release = ("v1.0.0", listed)
    assert conformance_problems(tools, stored, [release], [], []) == lines
    assert conformance_problems(tools, stored, [], [release], []) == lines
    later = conformance_problems(tools, stored, [], [], [release])
    assert (1, later) == toolkit.run("check", "--later", first)
    assert conformance_problems(tools, stored, [], [], []) == []
    stale = conformance_problems(tools, listed, [], [], [], file="list.json")
    assert stale == ["echo: breaking since list.json was written; write it again"]


@pytest.mark.parametrize("action", ["write", "check"])
def test_a_refused_list_names_each_tool_and_changes_no_file(
    toolkit: Toolkit, action: str
) -> None:
    toolkit.serve(_tool())
    toolkit.run("write")
    before = toolkit.file.read_bytes()
    toolkit.serve(_tool("a", _meta={}), _tool("b", secret_field=1))
    code, lines = toolkit.run(action)
    assert code == 1
    assert lines[0].startswith("a: add a version to this tool")
    assert lines[1] == "b: unknown field secret_field"
    assert toolkit.file.read_bytes() == before


def test_a_server_that_fails_gives_one_line_and_changes_no_file(
    toolkit: Toolkit,
) -> None:
    toolkit.mode = "early-exit"
    toolkit.serve(_tool())
    code, lines = toolkit.run("write")
    assert code == 1
    assert len(lines) == 1
    assert "ended without an answer" in lines[0]
    assert not toolkit.file.exists()


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (None, "cannot read"),
        ("{", "not valid JSON"),
        ("[" * 200_000, "not valid JSON"),
        ('[{"name": "a", "name": "b"}]', "not valid JSON"),
        ("[" + " " * MAX_LIST_BYTES + "]", "larger than 16 MiB"),
        ("{}", "must hold a list of tools"),
        ('[{"name": "echo"}]', "echo: input_schema: Field required"),
        ("[1]", "tool 1: "),
    ],
)
@pytest.mark.parametrize("which", ["file", "baseline", "beside", "later"])
def test_a_list_that_cannot_be_read_fails_the_check(
    toolkit: Toolkit, content: str | None, message: str, which: str
) -> None:
    toolkit.serve(_tool())
    toolkit.run("write")
    broken = toolkit.directory / "broken.json"
    if content is not None:
        broken.write_text(content)
    if which == "file":
        toolkit.file = broken
        code, lines = toolkit.run("check")
    else:
        code, lines = toolkit.run("check", f"--{which}", str(broken))
    assert code == 1
    assert len(lines) == 1
    assert f"broken.json: {message}" in lines[0]


def test_a_list_that_check_would_refuse_is_not_written(
    toolkit: Toolkit, monkeypatch: pytest.MonkeyPatch
) -> None:
    toolkit.serve(_tool())
    assert toolkit.run("write")[0] == 0
    size = toolkit.file.stat().st_size
    monkeypatch.setattr(tool_list, "MAX_LIST_BYTES", size)
    assert toolkit.run("write")[0] == 0
    toolkit.serve(_tool(description="Return the text!!"))
    before = toolkit.file.read_bytes()
    code, lines = toolkit.run("write")
    assert code == 1
    assert "larger than a stored list may be" in lines[0]
    assert toolkit.file.read_bytes() == before


def test_a_file_that_cannot_be_written_is_a_problem(toolkit: Toolkit) -> None:
    toolkit.serve(_tool())
    toolkit.file = toolkit.directory / "missing" / "tools.json"
    code, lines = toolkit.run("write")
    assert code == 1
    assert lines[0].endswith("cannot write")


def test_notes_name_what_was_left_out_and_hidden_characters(toolkit: Toolkit) -> None:
    toolkit.serve(_tool("a", icons=[1]), _tool("b", description="x\u202ey"), _tool("c"))
    code, lines = toolkit.run("write")
    assert code == 0
    assert lines == [
        "note: a: not kept: icons",
        "note: b: its text holds invisible or format characters",
        "3 tool(s) written",
    ]


def test_output_is_escaped_and_redacted(toolkit: Toolkit) -> None:
    field = f"\u202e\x1b[31m {_github_token()} "
    toolkit.serve({**_tool("a"), field: 1})
    code, lines = toolkit.run("write")
    assert code == 1
    assert lines == ["a: unknown field \\u202e\\x1b[31m <redacted> "]


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["write"],
        ["write", "f"],
        ["write", "f", "--"],
        ["write", "f", "--baseline", "g", "--", "x"],
        ["other", "f", "--", "x"],
    ],
)
def test_a_usage_error_exits_with_2(
    arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as caught:
        main(arguments)
    assert caught.value.code == 2
    assert capsys.readouterr().err


def test_the_module_runs_as_a_command(toolkit: Toolkit) -> None:
    toolkit.serve(_tool())
    served = str(toolkit.directory / "served.json")
    command = ["-P", "-m", "contracts.tool_list", "write", str(toolkit.file), "--"]
    result = subprocess.run(
        [sys.executable, *command, sys.executable, str(SERVER), "older", served],
        check=False,
        capture_output=True,
        text=True,
    )
    assert (result.returncode, result.stdout) == (0, "1 tool(s) written\n")
    assert result.stderr == ""
    assert json.loads(toolkit.file.read_text())[0]["name"] == "echo"


def test_a_second_signal_cannot_cut_the_clean_up_short() -> None:
    numbers = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    previous = {number: signal.getsignal(number) for number in numbers}
    try:
        with pytest.raises(SystemExit) as caught:
            tool_list._stop(signal.SIGTERM, None)
        assert caught.value.code == 128 + signal.SIGTERM
        assert {signal.getsignal(number) for number in numbers} == {signal.SIG_IGN}
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)

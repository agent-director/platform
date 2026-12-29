"""Tests for the ``contracts.validate`` command.

Hostile files are written to ``tmp_path`` at run time. Secret-shaped strings are
assembled at run time so that no credential-like literal appears in the source.
"""

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

import contracts
import contracts.validate
from contracts.validate import (
    MAX_KEY_CHARS,
    MAX_NESTING,
    MAX_NODES,
    MAX_SCALAR_CHARS,
    _load_yaml,
    _LoadError,
    _sanitize,
    load_tree,
    main,
)

FIXTURES = Path(__file__).parent / "fixtures" / "definitions"
SUCCESS = re.compile(r"(\d+) file\(s\) valid")


def _github_token() -> str:
    return "gh" + "p_" + "x" * 36


def _aws_key_id() -> str:
    return "AK" + "IA" + "A" * 16


def _slack_token() -> str:
    return "xo" + "xb-" + "1" * 10


SECRETS: dict[str, Callable[[], str]] = {
    "github": _github_token,
    "aws": _aws_key_id,
    "slack": _slack_token,
}


def _variant(slug: str = "v", /, **extra: Any) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": slug,
            "name": slug.upper(),
            "prompt_prefix": "p",
            **extra,
        }
    )


def _write(root: Path, files: Mapping[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, str):
            path.write_text(content, encoding="utf-8")
        else:
            path.write_bytes(content)
    return root


def _run(
    capsys: pytest.CaptureFixture[str], root: Path, *flags: str
) -> tuple[int, list[str]]:
    code = main([str(root), *flags])
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Traceback" not in captured.out
    return code, captured.out.splitlines()


def _assert_safe_lines(lines: list[str]) -> None:
    for line in lines:
        assert line.isascii()
        assert line.isprintable()


# Committed fixture trees


@pytest.mark.parametrize(("name", "count"), [("good", 10), ("good-external", 2)])
def test_good_trees_exit_zero_with_a_success_line(
    capsys: pytest.CaptureFixture[str], name: str, count: int
) -> None:
    code, lines = _run(capsys, FIXTURES / name)
    assert code == 0
    assert len(lines) == 1
    match = SUCCESS.fullmatch(lines[0])
    assert match is not None
    assert int(match.group(1)) == count


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (
            "bad-unknown-kind",
            "{d}/widgets: unexpected file or directory",
        ),
        (
            "bad-duplicate-slug",
            (
                "{d}/variants/b.yaml: duplicate slug concise; "
                "first defined in {d}/variants/a.yaml"
            ),
        ),
        (
            "bad-dangling-slug",
            "{d}/agents/helper.yaml: undeclared reference to logical_models/missing-model",
        ),
        (
            "bad-declared-and-defined",
            "{d}/requires.yaml: declared external but defined locally: variants/concise",
        ),
        (
            "bad-secret-key",
            "{d}/variants/concise.yaml: forbidden secret-like key at api_key",
        ),
        (
            "bad-provider-id",
            "{d}/integrations/sheets.yaml: provider: slug must not be an id",
        ),
        (
            "bad-sandbox-provider",
            "{d}/integrations/sheets.yaml: only a platform_mcp integration sets provider",
        ),
    ],
)
def test_bad_trees_exit_one_with_the_expected_message(
    capsys: pytest.CaptureFixture[str], name: str, expected: str
) -> None:
    directory = FIXTURES / name
    code, lines = _run(capsys, directory)
    assert code == 1
    assert lines == [expected.format(d=directory)]


def test_json_format_reports_valid_and_errors(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, lines = _run(capsys, FIXTURES / "good", "--format", "json")
    assert (code, json.loads(lines[0])) == (0, {"valid": True, "errors": []})
    assert len(lines) == 1

    directory = FIXTURES / "bad-secret-key"
    code, lines = _run(capsys, directory, "--format", "json")
    assert code == 1
    assert len(lines) == 1
    assert json.loads(lines[0]) == {
        "valid": False,
        "errors": [
            {
                "path": f"{directory}/variants/concise.yaml",
                "message": "forbidden secret-like key at api_key",
            }
        ],
    }


def test_usage_error_exits_two() -> None:
    with pytest.raises(SystemExit) as info:
        main([])
    assert info.value.code == 2


def test_an_empty_directory_argument_is_a_usage_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as info:
        main([""])
    assert info.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "DIR must not be empty" in captured.err


# Hostile file contents


# Plain scalars that YAML 1.1 and 1.2 read differently: (id, text, tag family).
PLAIN_SCALARS = [
    ("yes", "yes", "bool"),
    ("On", "On", "bool"),
    ("octal-0777", "0777", "number"),
    ("octal-010", "010", "number"),
    ("underscore", "1_000", "number"),
    ("hex", "0x1f", "number"),
    ("base-60", "1:30", "number"),
    ("inf", ".inf", "number"),
    ("nan", ".nan", "number"),
    # PyYAML reads these as text; a YAML 1.2 reader reads them as numbers.
    ("exponent-no-point", "1e5", "number"),
    ("exponent-negative-no-point", "1e-3", "number"),
    ("exponent-unsigned", "1.0e5", "number"),
    ("signed-leading-point", "-.5", "number"),
    ("octal-prefix", "0o17", "number"),
    ("leading-zero-digit-8", "08", "number"),
    ("exponent-capital", "1E5", "number"),
    ("positive-leading-point", "+.5", "number"),
    ("exponent-after-point", "5.e3", "number"),
    ("single-letter-y", "y", "bool"),
    ("single-letter-capital-y", "Y", "bool"),
    ("single-letter-n", "n", "bool"),
    ("single-letter-capital-n", "N", "bool"),
]


def _hostile_cases() -> list[tuple[str, bytes, str]]:
    nesting = b"a: " + b"[" * 65 + b"]" * 65 + b"\n"
    return [
        ("alias", b"a: &x [1]\nb: *x\n", r"line 2: aliases are not allowed"),
        ("duplicate-key", b"slug: a\nslug: b\n", r"line 2: duplicate key"),
        ("nesting-65", nesting, r"line 1: nesting is too deep"),
        ("nesting-3000", b"[" * 3000, r"line 1: nesting is too deep"),
        ("merge-key", b"<<: {slug: a}\n", r"line 1: keys must be strings"),
        ("integer-key", b"1: a\n", r"line 1: keys must be strings"),
        ("explicit-tag", b"slug: !!str a\n", r"line 1: explicit tags are not allowed"),
        ("empty-int-tag", b'a: !!int ""\n', r"line 1: explicit tags are not allowed"),
        (
            "base-60-integer",
            b"a: 1" + b":00" * 30 + b"\n",
            r"line 1: non-string scalar is too long",
        ),
        (
            "long-integer",
            b"a: 1" + b"0" * 100 + b"\n",
            r"line 1: non-string scalar is too long",
        ),
        ("impossible-date", b"a: 2026-99-99\n", r"line 1: dates must be quoted"),
        ("plain-date", b"a: 2026-01-01\n", r"line 1: dates must be quoted"),
        (
            "long-key",
            b"k" * 257 + b": 1\n",
            r"line 1: mapping key is too long",
        ),
        ("invalid-utf8", b"slug: \xc3\x28\n", r"invalid YAML"),
        (
            "bad-binary-int",
            b"a: 0b_\n",
            r"line 1: use a plain decimal number, or quote the value",
        ),
        (
            "surrogate-value",
            b'slug: "\\ud800"\n',
            r"line 1: text contains an invalid character",
        ),
        (
            "surrogate-key",
            b'"\\udfff": 1\n',
            r"line 1: text contains an invalid character",
        ),
        *[
            (
                f"unquoted-{name}",
                f"a: {value}\n".encode(),
                r"line 1: use true or false, or quote the value"
                if kind == "bool"
                else r"line 1: use a plain decimal number, or quote the value",
            )
            for name, value, kind in PLAIN_SCALARS
        ],
        (
            "nul-value",
            b'slug: "a\\0b"\n',
            r"line 1: text contains an invalid character",
        ),
        (
            "nul-key",
            b'"\\x00": 1\n',
            r"line 1: text contains an invalid character",
        ),
        (
            "float-overflow",
            b"a: 1.0e+999\n",
            r"line 1: number is too large, or quote the value",
        ),
        (
            "negative-float-overflow",
            b"a: -1.0e+999\n",
            r"line 1: number is too large, or quote the value",
        ),
        # PyYAML raises ValueError, not YAMLError, for these.
        ("unicode-escape-out-of-range", b'slug: "\\UFFFFFFFF"\n', r"invalid YAML"),
        (
            "yaml-directive-with-huge-version",
            b"%YAML 1." + b"9" * 5000 + b"\n---\na: 1\n",
            r"invalid YAML",
        ),
        ("unclosed-flow", b"a: [\n", r"invalid YAML at line 2"),
        ("two-documents", b"a: 1\n---\nb: 2\n", r"invalid YAML at line 2"),
        ("empty-file", b"", r"top level must be a mapping"),
        ("scalar-document", b"hello\n", r"top level must be a mapping"),
        ("list-document", b"- a\n", r"top level must be a mapping"),
        (
            "oversize",
            b"a: " + b"x" * (1 << 20) + b"\n",
            r"file is larger than 1 MiB",
        ),
    ]


@pytest.mark.parametrize(
    ("content", "message"),
    [pytest.param(c, m, id=i) for i, c, m in _hostile_cases()],
)
@pytest.mark.parametrize("output", ["text", "json"])
def test_hostile_file_contents_give_one_clean_error(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    content: bytes,
    message: str,
    output: str,
) -> None:
    _write(tmp_path, {"variants/v.yaml": content})
    code, lines = _run(capsys, tmp_path, "--format", output)
    assert code == 1
    assert len(lines) == 1
    _assert_safe_lines(lines)
    shown = f"{tmp_path}/variants/v.yaml"
    if output == "json":
        report = json.loads(lines[0])
        assert report["valid"] is False
        assert [e["path"] for e in report["errors"]] == [shown]
        assert re.fullmatch(message, report["errors"][0]["message"])
    else:
        assert re.fullmatch(re.escape(shown) + ": " + message, lines[0])


def test_exactly_one_mebibyte_is_accepted_by_the_size_check(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    padding = "#" * ((1 << 20) - len(_variant()) - 1)
    _write(tmp_path, {"variants/v.yaml": _variant() + "\n" + padding})
    assert (tmp_path / "variants/v.yaml").stat().st_size == 1 << 20
    code, lines = _run(capsys, tmp_path)
    assert code == 0
    assert SUCCESS.fullmatch(lines[0])


def test_lone_surrogate_in_a_key_is_rejected_and_never_printed_raw(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    model = (
        '{"schema_version": 1, "slug": "m", "name": "M", "deployments": '
        '[{"provider": "p", "upstream_model": "u", '
        '"extra_body": {"\\ud800": {"api_key": 1}}}]}'
    )
    _write(tmp_path, {"logical_models/m.yaml": model})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        f"{tmp_path}/logical_models/m.yaml: line 1: text contains an invalid character"
    ]
    _assert_safe_lines(lines)


# Escaped surrogate pairs. Escapes are built at run time from code points.

ROCKET = chr(0x1F680)
HIGH, LOW = chr(0xD83D), chr(0xDE80)


def _escaped(text: str) -> bytes:
    """Return ``text`` as JSON writes it, with each surrogate escaped."""
    written = json.dumps(text)
    assert written.isascii()
    return written.encode()


def test_a_json_document_with_an_emoji_passes(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    definition = {
        "schema_version": 1,
        "slug": "m",
        "name": f"Launch {ROCKET}",
        "deployments": [
            {
                "provider": "p",
                "upstream_model": "u",
                "extra_body": {ROCKET: [ROCKET, {"note": f"a{ROCKET}{ROCKET}b"}]},
            }
        ],
    }
    content = json.dumps(definition)
    assert content.isascii()
    _write(tmp_path, {"logical_models/m.yaml": content})
    code, lines = _run(capsys, tmp_path)
    assert (code, len(lines)) == (0, 1), lines
    assert _load_yaml(content.encode()) == definition


def test_an_escaped_and_a_raw_emoji_are_the_same_key() -> None:
    content = b"{" + _escaped(ROCKET) + b": 1, " + ROCKET.encode() + b": 2}"
    with pytest.raises(_LoadError, match="duplicate key"):
        _load_yaml(content)


def test_the_key_limit_counts_an_escaped_emoji_as_one_character() -> None:
    # YAML allows a key at most 1,024 written characters, so only a part of it is
    # escaped.
    longest = ROCKET * 60 + "a" * (MAX_KEY_CHARS - 60)
    assert _load_yaml(b"{" + _escaped(longest) + b": 1}") == {longest: 1}
    with pytest.raises(_LoadError, match="mapping key is too long"):
        _load_yaml(b"{" + _escaped(longest + ROCKET) + b": 1}")


@pytest.mark.parametrize(
    "text",
    [HIGH, LOW, LOW + HIGH, HIGH + "a" + LOW, HIGH + ROCKET, ROCKET + LOW],
    ids=["high", "low", "reversed", "split", "high-then-pair", "pair-then-low"],
)
def test_a_surrogate_without_its_partner_is_refused(text: str) -> None:
    for content in (b"a: " + _escaped(text), b"{" + _escaped(text) + b": 1}"):
        with pytest.raises(_LoadError, match="invalid character"):
            _load_yaml(content)


# Loader limits, at the limit and one past it


def test_nesting_is_accepted_at_the_limit_and_refused_one_level_deeper() -> None:
    # The top-level mapping is the first level.
    lists = MAX_NESTING - 1
    assert MAX_NESTING == 64
    assert _load_yaml(b"a: " + b"[" * lists + b"]" * lists)
    with pytest.raises(_LoadError, match="nesting is too deep"):
        _load_yaml(b"a: " + b"[" * (lists + 1) + b"]" * (lists + 1))


def test_a_number_is_accepted_at_the_scalar_limit_and_refused_one_digit_longer() -> (
    None
):
    digits = "1" * MAX_SCALAR_CHARS
    assert MAX_SCALAR_CHARS == 64
    assert _load_yaml(f"a: {digits}".encode()) == {"a": int(digits)}
    with pytest.raises(_LoadError, match="non-string scalar is too long"):
        _load_yaml(f"a: {digits}1".encode())


def test_an_unquoted_date_in_query_params_must_be_quoted(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    good = (FIXTURES / "good/logical_models/azure.yaml").read_text(encoding="utf-8")
    assert 'api-version: "2026-01-01"' in good
    content = good.replace('"2026-01-01"', "2026-01-01")
    _write(tmp_path, {"logical_models/azure.yaml": content})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        f"{tmp_path}/logical_models/azure.yaml: line 9: dates must be quoted"
    ]


def test_a_tilde_in_a_file_name_is_printed_as_written(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path, {"variants/a~b.yaml": b""})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/variants/a~b.yaml: top level must be a mapping"]


def test_escaping_covers_exactly_the_characters_outside_printable_ascii() -> None:
    assert _sanitize(" ~") == " ~"
    assert _sanitize("\x1f\x7f\x80") == "\\x1f\\x7f\\x80"


def test_file_name_with_newline_and_escape_is_neutralised(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    name = "a\nb\x1b[31mc.yaml"
    _write(tmp_path, {f"variants/{name}": b""})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert len(lines) == 1
    _assert_safe_lines(lines)
    assert "a\\nb\\x1b[31mc.yaml: top level must be a mapping" in lines[0]


def test_pydantic_errors_are_one_line_each_without_the_value(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path, {"variants/v.yaml": '{"schema_version": 1, "slug": "BAD VALUE"}'})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    shown = f"{tmp_path}/variants/v.yaml"
    assert lines[0].startswith(f"{shown}: slug: String should match pattern")
    assert "BAD VALUE" not in "\n".join(lines)
    assert f"{shown}: name: Field required" in lines
    assert f"{shown}: prompt_prefix: Field required" in lines
    assert len(lines) == 3


# Layout rules


@pytest.mark.parametrize(
    ("files", "bad_path"),
    [
        ({"README.md": "x"}, "README.md"),
        ({".hidden": "x"}, ".hidden"),
        ({"widgets/x.yaml": "a: 1"}, "widgets"),
        ({"variants": "a file where a kind directory belongs"}, "variants"),
        ({"requires.yaml/inner.yaml": "a: 1"}, "requires.yaml"),
        ({"variants/a.yml": _variant()}, "variants/a.yml"),
        ({"variants/A.YAML": _variant()}, "variants/A.YAML"),
        ({"variants/.gitkeep": ""}, "variants/.gitkeep"),
        ({"variants/.yaml": _variant()}, "variants/.yaml"),
        ({"variants/nested/a.yaml": _variant()}, "variants/nested"),
        ({"variants/a.yaml.bak": _variant()}, "variants/a.yaml.bak"),
    ],
)
def test_unexpected_files_and_directories_are_errors(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    files: dict[str, str | bytes],
    bad_path: str,
) -> None:
    _write(tmp_path, files)
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/{bad_path}: unexpected file or directory"]


def test_empty_directory_and_empty_kind_directory_are_valid(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "variants").mkdir()
    code, lines = _run(capsys, tmp_path)
    assert code == 0
    match = SUCCESS.fullmatch(lines[0])
    assert match is not None
    assert match.group(1) == "0"


def test_missing_directory_and_plain_file_are_errors(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    missing = tmp_path / "nope"
    code, lines = _run(capsys, missing)
    assert (code, lines) == (1, [f"{missing}: not a directory"])

    plain = tmp_path / "file.txt"
    plain.write_text("x")
    code, lines = _run(capsys, plain)
    assert (code, lines) == (1, [f"{plain}: not a directory"])


# Symbolic links and special files


def test_symlinked_file_is_refused_without_reading_its_target(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    secret = _github_token()
    outside = tmp_path / "outside" / "target.yaml"
    _write(tmp_path / "outside", {"target.yaml": _variant(prompt_prefix=secret)})
    root = tmp_path / "tree"
    (root / "variants").mkdir(parents=True)
    (root / "variants" / "link.yaml").symlink_to(outside)
    code, lines = _run(capsys, root)
    assert code == 1
    assert lines == [f"{root}/variants/link.yaml: symbolic links are not allowed"]


def test_symlinked_kind_directory_and_requires_file_are_refused(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path / "outside", {"a.yaml": _variant(), "requires.yaml": ""})
    root = tmp_path / "tree"
    root.mkdir()
    (root / "variants").symlink_to(tmp_path / "outside", target_is_directory=True)
    (root / "requires.yaml").symlink_to(tmp_path / "outside" / "requires.yaml")
    code, lines = _run(capsys, root)
    assert code == 1
    assert lines == [
        f"{root}/requires.yaml: symbolic links are not allowed",
        f"{root}/variants: symbolic links are not allowed",
    ]


def test_dangling_symlink_is_refused(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "variants").mkdir()
    (tmp_path / "variants" / "gone.yaml").symlink_to(tmp_path / "does-not-exist")
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/variants/gone.yaml: symbolic links are not allowed"]


def test_the_directory_argument_itself_may_be_a_symlink(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path / "real", {"variants/v.yaml": _variant()})
    (tmp_path / "alias").symlink_to(tmp_path / "real", target_is_directory=True)
    code, lines = _run(capsys, tmp_path / "alias")
    assert code == 0
    assert SUCCESS.fullmatch(lines[0])


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
@pytest.mark.timeout(30)
def test_fifo_is_refused_without_blocking(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "variants").mkdir()
    os.mkfifo(tmp_path / "variants" / "pipe.yaml")
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/variants/pipe.yaml: unexpected file or directory"]


# Cross-file rules


def _agent(**overrides: Any) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": "a",
            "name": "A",
            "logical_model": "m",
            "default_tool_scope": {"tools": []},
            **overrides,
        }
    )


def _block(**overrides: Any) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": "b",
            "name": "B",
            "block_kind": "decision",
            "contract": {"inputs": {}, "outputs": {}},
            **overrides,
        }
    )


def _workflow(node: dict[str, Any]) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": "w",
            "name": "W",
            "nodes": [{"key": "n", **node}],
        }
    )


# One case per reference field: (file, content, referenced kind).
REFERENCE_CASES: dict[str, tuple[str, str, str]] = {
    "agent.logical_model": (
        "agents/a.yaml",
        _agent(logical_model="missing"),
        "logical_models",
    ),
    "agent.instruction_profiles": (
        "agents/a.yaml",
        _agent(instruction_profiles=[{"profile": "missing", "priority": 1}]),
        "instruction_profiles",
    ),
    "agent.variants": ("agents/a.yaml", _agent(variants=["missing"]), "variants"),
    "agent.default_tool_scope.tools": (
        "agents/a.yaml",
        _agent(default_tool_scope={"tools": ["missing/read@1"]}),
        "integrations",
    ),
    "block.agent": (
        "blocks/b.yaml",
        _block(block_kind="llm", agent="missing"),
        "agents",
    ),
    "block.override_logical_model": (
        "blocks/b.yaml",
        _block(override_logical_model="missing"),
        "logical_models",
    ),
    "block.integrations": (
        "blocks/b.yaml",
        _block(integrations=["missing"]),
        "integrations",
    ),
    "block.integrations[].integration": (
        "blocks/b.yaml",
        _block(integrations=[{"name": "work", "integration": "missing"}]),
        "integrations",
    ),
    "node.block": (
        "workflows/w.yaml",
        _workflow({"kind": "block", "block": "missing"}),
        "blocks",
    ),
    "node.workflow": (
        "workflows/w.yaml",
        _workflow({"kind": "workflow", "workflow": "missing"}),
        "workflows",
    ),
}


def _requires(**kinds: list[str]) -> str:
    return json.dumps({"schema_version": 1, "requires": kinds})


@pytest.mark.parametrize("field", sorted(REFERENCE_CASES))
def test_dangling_reference_is_reported_for_every_reference_field(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, field: str
) -> None:
    name, content, kind = REFERENCE_CASES[field]
    files = {name: content}
    if field.startswith("agent.") and field != "agent.logical_model":
        files["requires.yaml"] = _requires(logical_models=["m"])
    _write(tmp_path, files)
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/{name}: undeclared reference to {kind}/missing"]


@pytest.mark.parametrize("field", sorted(REFERENCE_CASES))
def test_declared_external_reference_resolves_for_every_reference_field(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, field: str
) -> None:
    name, content, kind = REFERENCE_CASES[field]
    declared: dict[str, list[str]] = {"logical_models": ["m"]}
    declared.setdefault(kind, []).append("missing")
    _write(tmp_path, {name: content, "requires.yaml": _requires(**declared)})
    code, lines = _run(capsys, tmp_path)
    assert code == 0, lines
    assert SUCCESS.fullmatch(lines[0])


def test_local_definition_resolves_a_reference(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    model = json.dumps(
        {
            "schema_version": 1,
            "slug": "m",
            "name": "M",
            "deployments": [{"provider": "p", "upstream_model": "u"}],
        }
    )
    _write(tmp_path, {"agents/a.yaml": _agent(), "logical_models/m.yaml": model})
    code, _ = _run(capsys, tmp_path)
    assert code == 0


def test_load_tree_returns_the_models_of_a_valid_tree(tmp_path: Path) -> None:
    files = {
        "integrations/fs.yaml": _integration("fs"),
        "requires.yaml": _requires(logical_models=["m"]),
    }
    _write(tmp_path, files)
    loaded, errors = load_tree(tmp_path)
    assert errors == []
    assert {(item.kind, item.path) for item in loaded} == {
        ("integrations", f"{tmp_path}/integrations/fs.yaml"),
        ("requires", f"{tmp_path}/requires.yaml"),
    }
    [definition] = [item.model for item in loaded if item.kind == "integrations"]
    assert isinstance(definition, contracts.AuthoredIntegration)
    assert definition.slug == "fs"


@pytest.mark.parametrize("name", ["agents/a.yaml", "agents/b.txt"])
def test_load_tree_returns_no_model_beside_an_error(tmp_path: Path, name: str) -> None:
    _write(tmp_path, {"integrations/fs.yaml": _integration("fs"), name: _agent()})
    loaded, errors = load_tree(tmp_path)
    assert loaded == []
    assert [path for path, _ in errors] == [f"{tmp_path}/{name}"]


def test_load_tree_reports_a_missing_directory(tmp_path: Path) -> None:
    root = tmp_path / "missing"
    assert load_tree(root) == ([], [(str(root), "not a directory")])


def _tool_agent(*tools: str) -> str:
    return _agent(default_tool_scope={"tools": list(tools)})


def _integration(slug: str) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": slug,
            "name": slug.upper(),
            "kind": "sandbox_mcp",
            "transport": {"kind": "stdio", "command": ["srv"]},
        }
    )


def test_a_tool_reference_to_an_undeclared_integration_is_reported_once_per_file(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    files = {
        "agents/a.yaml": _tool_agent(
            "gone/a@1", "gone/b@1", "gone/a@2", "other/c@1", "platform-x/a@1"
        ),
        "requires.yaml": _requires(logical_models=["m"]),
    }
    _write(tmp_path, files)
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        f"{tmp_path}/agents/a.yaml: undeclared reference to integrations/gone",
        f"{tmp_path}/agents/a.yaml: undeclared reference to integrations/other",
        f"{tmp_path}/agents/a.yaml: undeclared reference to integrations/platform-x",
    ]


@pytest.mark.parametrize("where", ["declared", "defined"])
def test_a_tool_reference_resolves_to_a_declared_or_a_defined_integration(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, where: str
) -> None:
    files = {"agents/a.yaml": _tool_agent("toolkit-fs/read@1")}
    if where == "declared":
        files["requires.yaml"] = _requires(
            logical_models=["m"], integrations=["toolkit-fs"]
        )
    else:
        files["requires.yaml"] = _requires(logical_models=["m"])
        files["integrations/toolkit-fs.yaml"] = _integration("toolkit-fs")
    _write(tmp_path, files)
    code, lines = _run(capsys, tmp_path)
    assert code == 0, lines
    assert SUCCESS.fullmatch(lines[0])


def test_a_platform_tool_reference_needs_no_declaration(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    files = {
        "agents/a.yaml": _tool_agent("platform/run_bash@1"),
        "requires.yaml": _requires(logical_models=["m"]),
    }
    _write(tmp_path, files)
    code, lines = _run(capsys, tmp_path)
    assert code == 0, lines


def test_a_block_cannot_name_platform_as_an_integration(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    requirement = {"name": "tools", "integration": "platform"}
    _write(tmp_path, {"blocks/b.yaml": _block(integrations=[requirement])})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        (
            f"{tmp_path}/blocks/b.yaml: integrations.0.integration: platform is "
            "reserved for tools the platform provides"
        )
    ]


def test_requires_cannot_declare_platform_as_an_integration(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path, {"requires.yaml": _requires(integrations=["a", "platform"])})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        (
            f"{tmp_path}/requires.yaml: requires: integrations/platform is reserved "
            "for tools the platform provides and needs no declaration"
        )
    ]


def test_an_integration_file_cannot_use_the_slug_platform(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path, {"integrations/p.yaml": _integration("platform")})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert len(lines) == 1
    assert lines[0].startswith(f"{tmp_path}/integrations/p.yaml: slug: ")
    assert "reserved" in lines[0]


def test_a_bare_tool_name_is_an_error_that_does_not_show_the_value(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path, {"agents/a.yaml": _tool_agent("zq9marker")})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        (
            f"{tmp_path}/agents/a.yaml: default_tool_scope.tools.0: must be "
            "<integration>/<tool>@<major version>, for example github/read_file@1"
        )
    ]


def test_references_are_not_checked_when_a_file_is_invalid(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {
            "agents/a.yaml": _agent(logical_model="missing"),
            "variants/bad.yaml": b"",
        },
    )
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/variants/bad.yaml: top level must be a mapping"]


def test_references_are_not_checked_when_a_slug_is_repeated(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    files = {"agents/a.yaml": _agent(logical_model="missing")}
    _write(tmp_path, files)
    _, lines = _run(capsys, tmp_path)
    assert lines == [
        f"{tmp_path}/agents/a.yaml: undeclared reference to logical_models/missing"
    ]
    _write(
        tmp_path,
        {"variants/x.yaml": _variant("same"), "variants/y.yaml": _variant("same")},
    )
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        (
            f"{tmp_path}/variants/y.yaml: duplicate slug same; "
            f"first defined in {tmp_path}/variants/x.yaml"
        )
    ]


def test_duplicate_slugs_are_per_kind(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    profile = json.dumps(
        {
            "schema_version": 1,
            "slug": "same",
            "name": "P",
            "category": "identity",
            "body": "b",
        }
    )
    _write(
        tmp_path,
        {"variants/x.yaml": _variant("same"), "instruction_profiles/x.yaml": profile},
    )
    code, _ = _run(capsys, tmp_path)
    assert code == 0


# Secrets never reach the output


@pytest.mark.parametrize("output", ["text", "json"])
@pytest.mark.parametrize("secret_name", sorted(SECRETS))
@pytest.mark.parametrize("where", ["value", "key", "slug", "file-name", "directory"])
def test_secret_shaped_input_never_appears_in_the_output(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    secret_name: str,
    where: str,
    output: str,
) -> None:
    secret = SECRETS[secret_name]()
    root = tmp_path
    files: dict[str, str | bytes]
    if where == "value":
        files = {"variants/v.yaml": _variant(prompt_prefix=secret)}
    elif where == "key":
        files = {"variants/v.yaml": _variant(**{secret: 1})}
    elif where == "slug":
        files = {"variants/v.yaml": _variant(secret)}
    elif where == "file-name":
        files = {f"variants/{secret}.yaml": b""}
    else:
        root = tmp_path / secret
        files = {"variants/v.yaml": b""}
    _write(root, files)
    code = main([str(root), "--format", output])
    out = capsys.readouterr().out
    assert code == 1
    assert out
    assert secret not in out
    assert secret[:10] not in out
    if output == "json":
        assert json.loads(out)["valid"] is False


@pytest.mark.parametrize("pad", range(145, 180, 5))
def test_redaction_runs_before_truncation(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, pad: int
) -> None:
    """A token near the start of a long location is cut by shortening, so it must
    already have been redacted when the location is shortened."""
    secret = _github_token()
    model = {
        "schema_version": 1,
        "slug": "m",
        "name": "M",
        "deployments": [
            {
                "provider": "p",
                "upstream_model": "u",
                "extra_body": {
                    "a" * 100 + "-" + secret: {"b" * 250: {"c" * pad: {"api_key": 1}}}
                },
            }
        ],
    }
    _write(tmp_path, {"logical_models/m.yaml": json.dumps(model)})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert len(lines) == 1
    prefix = f"{tmp_path}/logical_models/m.yaml: "
    message = lines[0].removeprefix(prefix)
    assert "forbidden secret-like key" in message
    assert "xxxx" not in message


# Running as a module


def test_module_entry_point_runs_as_a_subprocess(tmp_path: Path) -> None:
    package_root = str(Path(contracts.__file__).resolve().parent.parent)
    env = {**os.environ, "PYTHONPATH": package_root}

    def run(directory: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "contracts.validate", str(directory)],
            capture_output=True,
            text=True,
            check=False,
            cwd=tmp_path,
            env=env,
            timeout=60,
        )

    good = run(FIXTURES / "good")
    assert good.returncode == 0
    assert good.stderr == ""
    assert SUCCESS.fullmatch(good.stdout.strip())

    bad = run(FIXTURES / "bad-secret-key")
    assert bad.returncode == 1
    assert bad.stderr == ""
    assert bad.stdout.endswith("forbidden secret-like key at api_key\n")
    assert "Traceback" not in bad.stdout


def test_the_documented_command_ignores_modules_planted_in_the_working_directory(
    tmp_path: Path,
) -> None:
    package_root = str(Path(contracts.__file__).resolve().parent.parent)
    env = {**os.environ, "PYTHONPATH": package_root}
    workdir = tmp_path / "checkout"
    workdir.mkdir()
    (workdir / "yaml.py").write_text("raise SystemExit('planted yaml.py ran')\n")

    def run(*flags: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                *flags,
                "-m",
                "contracts.validate",
                str(FIXTURES / "good"),
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=workdir,
            env=env,
            timeout=60,
        )

    safe = run("-P")
    assert (safe.returncode, safe.stderr) == (0, "")
    assert SUCCESS.fullmatch(safe.stdout.strip())
    # Without -P the planted module is imported first, which is why the command
    # is documented with it.
    unsafe = run()
    assert unsafe.returncode != 0
    assert "planted yaml.py ran" in unsafe.stderr


def test_the_command_is_documented_with_the_flag_that_protects_the_import_path(
    capsys: pytest.CaptureFixture[str],
) -> None:
    readme = Path(contracts.__file__).resolve().parents[1] / "README.md"
    command = "python -P -m contracts.validate"
    assert command in readme.read_text(encoding="utf-8")
    assert contracts.validate.__doc__ is not None
    assert command in contracts.validate.__doc__
    assert "python -m contracts.validate" not in readme.read_text(encoding="utf-8")
    with pytest.raises(SystemExit):
        main(["--help"])
    assert command in capsys.readouterr().out


def _workflow_with_edge(edge: dict[str, str]) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": "w",
            "name": "W",
            "nodes": [{"key": "a", "kind": "block", "block": "b"}],
            "edges": [edge],
        }
    )


def test_an_edge_is_written_from_and_never_from_underscore(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    files: dict[str, str | bytes] = {"requires.yaml": _requires(blocks=["b"])}
    _write(
        tmp_path,
        {**files, "workflows/w.yaml": _workflow_with_edge({"from": "a", "to": "a"})},
    )
    code, lines = _run(capsys, tmp_path)
    assert (code, len(lines)) == (0, 1)

    _write(
        tmp_path,
        {"workflows/w.yaml": _workflow_with_edge({"from_": "a", "to": "a"})},
    )
    code, lines = _run(capsys, tmp_path)
    shown = f"{tmp_path}/workflows/w.yaml"
    assert code == 1
    assert sorted(lines) == [
        f"{shown}: edges.0.from: Field required",
        f"{shown}: edges.0.from_: Extra inputs are not permitted",
    ]


# Plain scalars, long locations and the node limit

_MODEL_TEXT = (
    "schema_version: 1\nslug: m\nname: M\ndeployments:\n"
    "  - provider: p\n    upstream_model: u\n    extra_body:\n      x: {value}\n"
)


def _model_file(value: str) -> str:
    return _MODEL_TEXT.format(value=value)


@pytest.mark.parametrize(
    "value",
    [
        *[f'"{text}"' for _, text, _ in PLAIN_SCALARS],
        *[f"'{text}'" for _, text, _ in PLAIN_SCALARS],
        "1.2.3",
        "3m-tool",
        "v1.0",
        "e5",
        "1e",
        "0x",
        "0xZZ",
        "0o8",
        "1.2.3.4",
        "10.0.0.1",
        "'2026-01-01'",
        '"2026-01-01"',
        "true",
        "false",
        "True",
        "TRUE",
        "False",
        "FALSE",
        "-2.5e+3",
        "1.7e+308",
        "-1.7e+308",
        '"1.0e+999"',
        ".5",
        "0",
        "7",
        "-3",
        "null",
        "[1, 2.5, '0777']",
    ],
)
def test_quoted_and_plain_decimal_scalars_are_accepted(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, value: str
) -> None:
    _write(tmp_path, {"logical_models/m.yaml": _model_file(value)})
    code, lines = _run(capsys, tmp_path)
    assert (code, len(lines)) == (0, 1)
    assert SUCCESS.fullmatch(lines[0])


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (text, "use true or false, or quote the value")
        if kind == "bool"
        else (text, "use a plain decimal number, or quote the value")
        for _, text, kind in PLAIN_SCALARS
    ],
)
def test_unquoted_ambiguous_scalars_are_rejected_inside_a_definition(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, value: str, message: str
) -> None:
    _write(tmp_path, {"logical_models/m.yaml": _model_file(value)})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/logical_models/m.yaml: line 8: {message}"]


def test_scalar_rejection_applies_to_keys_and_flow_collections(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(
        tmp_path, {"variants/a.yaml": "{yes: 1}\n", "variants/b.yaml": "a: [0777]\n"}
    )
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        f"{tmp_path}/variants/a.yaml: line 1: use true or false, or quote the value",
        (
            f"{tmp_path}/variants/b.yaml: line 1: use a plain decimal number, "
            "or quote the value"
        ),
    ]


@pytest.mark.parametrize("text", ["1e5", "1e-3", "0o17", "08", "-.5"])
def test_plain_strings_that_yaml_1_2_reads_as_numbers_are_rejected_as_keys(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, text: str
) -> None:
    _write(tmp_path, {"variants/a.yaml": f"{{{text}: 1}}\n"})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        (
            f"{tmp_path}/variants/a.yaml: line 1: use a plain decimal number, "
            "or quote the value"
        )
    ]


@pytest.mark.parametrize("text", ["1e5", "08", "0o17", "-.5"])
def test_quoted_number_like_strings_are_kept_as_text_and_as_keys(text: str) -> None:
    assert _load_yaml(f"a: '{text}'\n".encode()) == {"a": text}
    assert _load_yaml(f'"{text}": 1\n'.encode()) == {text: 1}


@pytest.mark.parametrize("text", ["1e5", "08", "yes", "2026-01-01", "y", "0o17", "-.5"])
def test_a_definition_with_every_string_double_quoted_passes(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, text: str
) -> None:
    # JSON writes every string, key included, in double quotes, and is YAML.
    definition = {
        "schema_version": 1,
        "slug": "m",
        "name": text,
        "description": text,
        "deployments": [
            {
                "provider": text,
                "upstream_model": text,
                "extra_body": {text: [text, {"nested": text}]},
            }
        ],
    }
    _write(tmp_path, {"logical_models/m.yaml": json.dumps(definition, indent=2)})
    code, lines = _run(capsys, tmp_path)
    assert (code, len(lines)) == (0, 1)
    assert SUCCESS.fullmatch(lines[0])
    loaded = _load_yaml(json.dumps(definition).encode())
    assert loaded == definition


def _flow_list(count: int) -> str:
    return "[" + ",".join(["0"] * count) + "]"


# The file holds 18 nodes before the list, so the list may hold this many items.
NODES_BEFORE_LIST = 18


def test_a_file_just_under_the_node_limit_is_accepted(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    items = MAX_NODES - NODES_BEFORE_LIST
    _write(tmp_path, {"logical_models/m.yaml": _model_file(_flow_list(items))})
    code, lines = _run(capsys, tmp_path)
    assert (code, len(lines)) == (0, 1)


@pytest.mark.parametrize("extra", [1, 1000])
def test_a_document_over_the_node_limit_is_rejected(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, extra: int
) -> None:
    items = MAX_NODES - NODES_BEFORE_LIST + extra
    _write(tmp_path, {"logical_models/m.yaml": _model_file(_flow_list(items))})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [f"{tmp_path}/logical_models/m.yaml: line 8: too many values"]


def test_node_limit_is_fifty_thousand() -> None:
    assert MAX_NODES == 50_000


def _deep_key_model(first: str, second: str) -> str:
    model = {
        "schema_version": 1,
        "slug": "m",
        "name": "M",
        "deployments": [
            {
                "provider": "p",
                "upstream_model": "u",
                "extra_body": {first: {second: {"api_key": 1}}},
            }
        ],
    }
    return json.dumps(model)


def test_long_guard_location_keeps_the_last_key_and_the_reason(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(tmp_path, {"logical_models/m.yaml": _deep_key_model("a" * 250, "b" * 250)})
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert len(lines) == 1
    prefix = f"{tmp_path}/logical_models/m.yaml: "
    message = lines[0].removeprefix(prefix)
    assert len(message) <= 500
    assert message.startswith(
        "deployments.0.extra_body: forbidden secret-like key at ..."
    )
    assert message.endswith("b" * 20 + ".api_key")


def test_secret_shaped_key_inside_a_long_location_stays_redacted(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    secret = _github_token()
    _write(
        tmp_path,
        {"logical_models/m.yaml": _deep_key_model("a" * 250, "b" * 100 + "-" + secret)},
    )
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert secret[:8] not in lines[0]
    assert "<redacted>.api_key" in lines[0]


@pytest.mark.parametrize("output", ["text", "json"])
def test_long_secret_location_is_redacted_in_both_formats(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, output: str
) -> None:
    secret = _aws_key_id()
    _write(
        tmp_path,
        {"logical_models/m.yaml": _deep_key_model("a" * 250, "c" * 200 + "-" + secret)},
    )
    code = main([str(tmp_path), "--format", output])
    out = capsys.readouterr().out
    assert code == 1
    assert secret[:8] not in out
    assert out.rstrip("\n").count("\n") == 0


def test_long_location_then_reason_is_shortened_from_the_front() -> None:
    location = ".".join(f"key{i}" for i in range(200))
    shortened = _sanitize(f"{location}: Field required")
    assert len(shortened) <= 500
    assert shortened.startswith("...")
    assert shortened.endswith("key198.key199: Field required")


@pytest.mark.parametrize(
    "reason",
    ["Field required", "forbidden secret-like key at api_key", "r" * 200],
)
def test_a_long_location_never_costs_the_reason(reason: str) -> None:
    location = ".".join(f"key{i}" for i in range(200))
    shortened = _sanitize(f"{location}: {reason}")
    assert len(shortened) == 500
    assert shortened.startswith("...")
    assert shortened.endswith(f"key199: {reason}")


def test_a_long_location_with_spaces_never_costs_the_reason() -> None:
    location = ".".join(f"a key {i}" for i in range(200))
    shortened = _sanitize(f"extra_body: forbidden secret-like key at {location}")
    assert len(shortened) == 500
    assert shortened.startswith("extra_body: forbidden secret-like key at ...")
    assert shortened.endswith("a key 199")


@pytest.mark.parametrize("tail", range(440, 480, 4))
def test_long_location_is_redacted_before_it_is_shortened(tail: int) -> None:
    """Shortening from the front must not cut into a token it has not redacted."""
    secret = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    location = "a" * 100 + "-" + secret + "." + "b" * tail
    shortened = _sanitize(f"{location}: Field required")
    assert secret[-12:] not in shortened
    assert secret[:8] not in shortened
    assert shortened.endswith("b: Field required")


def test_unstructured_long_text_keeps_its_end() -> None:
    shortened = _sanitize("x" * 900 + " END")
    assert len(shortened) == 500
    assert shortened.startswith("...")
    assert shortened.endswith(" END")


def test_short_messages_are_unchanged() -> None:
    assert _sanitize("a.b: Field required") == "a.b: Field required"


# Error cap across error types


def _workflow_referencing(slugs: list[str]) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "slug": "w",
            "name": "W",
            "nodes": [
                {"key": f"n{i}", "kind": "block", "block": slug}
                for i, slug in enumerate(slugs)
            ],
        }
    )


def test_reference_errors_are_capped_at_fifty_plus_one_summary_line(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    slugs = [f"missing-{i}" for i in range(60)] + ["missing-0", "missing-1"]
    _write(tmp_path, {"workflows/w.yaml": _workflow_referencing(slugs)})
    code, lines = _run(capsys, tmp_path)
    shown = f"{tmp_path}/workflows/w.yaml"
    assert code == 1
    assert len(lines) == 51
    assert lines[:50] == [
        f"{shown}: undeclared reference to blocks/missing-{i}" for i in range(50)
    ]
    assert lines[50] == f"{shown}: and 10 more errors"


def test_each_missing_slug_is_reported_once_per_file(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {
            "workflows/w.yaml": _workflow_referencing(["gone", "gone", "gone"]),
            "workflows/x.yaml": _workflow_referencing(["gone", "gone"]).replace(
                '"slug": "w"', '"slug": "x"'
            ),
            "agents/a.yaml": json.dumps(
                {
                    "schema_version": 1,
                    "slug": "a",
                    "name": "A",
                    "logical_model": "m",
                    "default_tool_scope": {"tools": []},
                    "variants": ["v"],
                }
            ),
            "requires.yaml": _requires(logical_models=["m"]),
        },
    )
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert lines == [
        f"{tmp_path}/agents/a.yaml: undeclared reference to variants/v",
        f"{tmp_path}/workflows/w.yaml: undeclared reference to blocks/gone",
        f"{tmp_path}/workflows/x.yaml: undeclared reference to blocks/gone",
    ]


@pytest.mark.parametrize("output", ["text", "json"])
def test_pydantic_errors_are_capped_at_fifty_plus_one_summary_line(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, output: str
) -> None:
    extras = {f"extra{i}": 1 for i in range(75)}
    _write(tmp_path, {"variants/v.yaml": _variant(**extras)})
    code = main([str(tmp_path), "--format", output])
    out = capsys.readouterr().out
    assert code == 1
    shown = f"{tmp_path}/variants/v.yaml"
    if output == "json":
        errors = json.loads(out)["errors"]
        assert len(errors) == 51
        assert errors[-1] == {"path": shown, "message": "and 25 more errors"}
    else:
        lines = out.splitlines()
        assert len(lines) == 51
        assert lines[-1] == f"{shown}: and 25 more errors"
        assert len(set(lines)) == 51


def test_the_cap_is_per_file(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    extras = {f"extra{i}": 1 for i in range(60)}
    _write(
        tmp_path,
        {
            "variants/a.yaml": _variant("a", **extras),
            "variants/b.yaml": _variant("b", **extras),
        },
    )
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert len(lines) == 102
    assert lines.count(f"{tmp_path}/variants/a.yaml: and 10 more errors") == 1
    assert lines.count(f"{tmp_path}/variants/b.yaml: and 10 more errors") == 1


def test_unexpected_entries_are_reported_one_line_per_path_and_not_capped_together(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """The cap is per file, and each stray entry is a path of its own."""
    files: dict[str, str | bytes] = {f"stray{i}.txt": "x" for i in range(60)}
    _write(tmp_path, files)
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    assert len(lines) == 60


# Unreadable files and directories

needs_permissions = pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="permission bits do not restrict root",
)


@needs_permissions
def test_unreadable_file_is_reported_and_the_rest_is_still_checked(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {"variants/locked.yaml": _variant("locked"), "variants/empty.yaml": b""},
    )
    locked = tmp_path / "variants" / "locked.yaml"
    locked.chmod(0)
    try:
        code, lines = _run(capsys, tmp_path)
    finally:
        locked.chmod(0o600)
    assert code == 1
    assert lines == [
        f"{tmp_path}/variants/empty.yaml: top level must be a mapping",
        f"{tmp_path}/variants/locked.yaml: cannot read",
    ]


@needs_permissions
def test_unreadable_kind_directory_is_reported_and_the_rest_is_still_checked(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    _write(
        tmp_path,
        {"variants/a.yaml": _variant("a"), "agents/bad.yaml": b"", "README.md": "x"},
    )
    locked = tmp_path / "variants"
    locked.chmod(0)
    try:
        code, lines = _run(capsys, tmp_path)
    finally:
        locked.chmod(0o700)
    assert code == 1
    assert lines == [
        f"{tmp_path}/README.md: unexpected file or directory",
        f"{tmp_path}/agents/bad.yaml: top level must be a mapping",
        f"{tmp_path}/variants: cannot read",
    ]


@needs_permissions
def test_unreadable_root_directory_is_reported(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    root = tmp_path / "tree"
    root.mkdir()
    root.chmod(0)
    try:
        code, lines = _run(capsys, root)
    finally:
        root.chmod(0o700)
    assert (code, lines) == (1, [f"{root}: cannot read"])


@pytest.mark.parametrize("method", ["is_symlink", "is_file", "is_dir"])
def test_oserror_from_an_entry_check_becomes_cannot_read(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
) -> None:
    """Python 3.11 raises where 3.14 returns False, so force the exception."""
    _write(
        tmp_path,
        {
            "variants/bad.yaml": _variant("bad"),
            "variants/other.yaml": b"",
            "agents/a.yaml": b"",
        },
    )
    victims = {"is_symlink": "bad.yaml", "is_file": "bad.yaml", "is_dir": "agents"}
    original = getattr(Path, method)
    target = victims[method]

    def flaky(self: Path, *args: Any, **kwargs: Any) -> bool:
        if self.name == target:
            raise PermissionError(13, "denied")
        return bool(original(self, *args, **kwargs))

    monkeypatch.setattr(Path, method, flaky)
    code, lines = _run(capsys, tmp_path)
    assert code == 1
    other = f"{tmp_path}/variants/other.yaml: top level must be a mapping"
    if method == "is_dir":
        assert lines == [f"{tmp_path}/agents: cannot read", other]
    else:
        assert lines == [
            f"{tmp_path}/agents/a.yaml: top level must be a mapping",
            f"{tmp_path}/variants/bad.yaml: cannot read",
            other,
        ]


def test_oserror_from_the_root_check_becomes_cannot_read(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = Path.is_dir

    def flaky(self: Path, *args: Any, **kwargs: Any) -> bool:
        if self == tmp_path:
            raise PermissionError(13, "denied")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "is_dir", flaky)
    code, lines = _run(capsys, tmp_path)
    assert (code, lines) == (1, [f"{tmp_path}: cannot read"])

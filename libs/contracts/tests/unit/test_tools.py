"""Tests for discovered tools, their canonical form, the version rules and the lock.

Every secret-shaped string is assembled at runtime so that no credential-like
literal appears in the source.
"""

import copy
import hashlib
import json
import math
import tracemalloc
from collections.abc import Callable
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from pydantic import ValidationError

import contracts
from contracts import AuthoredIntegration
from contracts import tools as tools_module
from contracts.tools import (
    MAX_DESCRIPTION,
    MAX_LIST_BYTES,
    MAX_SCHEMA_BYTES,
    MAX_SCHEMA_DEPTH,
    MAX_TITLE,
    MAX_TOOLS,
    Change,
    DiscoveredTool,
    LockedContent,
    ToolkitLock,
    ToolListError,
    canonical_json,
    check_version,
    compare,
    fingerprint,
    format_tool_list,
    has_hidden_characters,
    later_problems,
    read_tool_list,
    same_content,
    smallest_version,
    tools_from_mcp,
    version_problems,
)


def _github_token() -> str:
    return "gh" + "p_" + "x" * 36


# Canonical form


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (1.0, "1"),
        (-0.0, "0"),
        (1e2, "100"),
        (1e23, "1" + "0" * 23),
        (1e30, "1" + "0" * 30),
        (1.7976931348623157e308, "17976931348623157" + "0" * 292),
        (0.1, "0.1"),
        (1e-7, "1e-07"),
        (True, "true"),
        (None, "null"),
        ({"b": 1, "a": [1.0, "é"]}, '{"a":[1,"é"],"b":1}'),
    ],
)
def test_canonical_json_writes_one_form(value: Any, expected: str) -> None:
    assert canonical_json(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        math.nan,
        math.inf,
        -math.inf,
        "a\x00",
        "\ud800",
        {"\udfff": 1},
        {"a\x00": 1},
        {1: 1},
        [object()],
    ],
)
def test_canonical_json_refuses_what_json_cannot_hold(value: Any) -> None:
    with pytest.raises(ValueError, match="cannot be written as canonical JSON"):
        canonical_json(value)


def test_canonical_json_refuses_very_deep_nesting_with_the_same_error() -> None:
    value: list[Any] = []
    inner = value
    for _ in range(200_000):
        inner.append([])
        inner = inner[0]
    with pytest.raises(ValueError, match="cannot be written as canonical JSON"):
        canonical_json(value)


_TEXT = st.text(
    st.characters(exclude_categories=["Cs"], exclude_characters="\x00"), max_size=6
)
_JSON = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | _TEXT,
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(_TEXT, inner, max_size=4)
    ),
    max_leaves=12,
)


def _reversed_keys(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reversed_keys(value[key]) for key in reversed(value)}
    if isinstance(value, list):
        return [_reversed_keys(item) for item in value]
    return value


@settings(deadline=None)
@given(_JSON)
def test_canonical_json_survives_a_round_trip_and_ignores_key_order(value: Any) -> None:
    expected = canonical_json(value)
    assert canonical_json(json.loads(json.dumps(value))) == expected
    assert canonical_json(json.loads(expected)) == expected
    assert canonical_json(_reversed_keys(value)) == expected


# Tools


def _schema(**overrides: Any) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"],
        "additionalProperties": False,
        **overrides,
    }


def _raw(**overrides: Any) -> dict[str, Any]:
    return {
        "name": "echo",
        "description": "Return the text.",
        "inputSchema": _schema(),
        "_meta": {"fastmcp": {"version": "1.2.3", "tags": []}},
        **overrides,
    }


def _tool(**overrides: Any) -> DiscoveredTool:
    return DiscoveredTool.model_validate(
        {
            "name": "echo",
            "title": "Echo",
            "description": "Return the text.",
            "input_schema": _schema(),
            "output_schema": {"type": "object"},
            "annotations": {"readOnlyHint": True},
            "version": "1.2.3",
            **overrides,
        }
    )


def test_from_mcp_reads_every_kept_field() -> None:
    raw = _raw(
        title="Echo",
        outputSchema={"type": "object"},
        annotations={"readOnlyHint": True},
    )
    assert DiscoveredTool.from_mcp(raw) == (_tool(), [])


def test_from_mcp_names_the_known_fields_it_leaves_out() -> None:
    raw = _raw(
        icons=[{"src": "https://example.com/i.png"}],
        execution={"taskSupport": "optional"},
        _meta={"fastmcp": {"version": "1.2.3", "tags": ["a"]}, "example.com/x": 1},
    )
    _, left_out = DiscoveredTool.from_mcp(raw)
    assert left_out == [
        "_meta.example.com/x",
        "_meta.fastmcp.tags",
        "execution",
        "icons",
    ]


@pytest.mark.parametrize(
    "meta",
    [
        None,
        {},
        {"fastmcp": None},
        {"fastmcp": {}},
        {"fastmcp": {"version": None}},
        {"_fastmcp": {"version": "1.0.0"}},
    ],
)
def test_a_tool_without_a_version_is_refused(meta: Any) -> None:
    with pytest.raises(ValueError, match="add a version to this tool"):
        DiscoveredTool.from_mcp(_raw(_meta=meta))


@pytest.mark.parametrize("version", ["1.0.0", "999999.999999.999999", "1.0.10"])
def test_a_plain_version_is_accepted(version: str) -> None:
    tool, _ = DiscoveredTool.from_mcp(_raw(_meta={"fastmcp": {"version": version}}))
    assert tool.version == version


@pytest.mark.parametrize(
    "version",
    [
        "1",
        "1.0",
        "0.1.0",
        "01.0.0",
        "1.00.0",
        "1.0.01",
        "1000000.0.0",
        "1.1000000.0",
        "1.0.1000000",
        "v1.0.0",
        "1.0.0-rc1",
        "1.0.0\n",
        "\u0661.0.0",
        1,
        1.0,
        ["1.0.0"],
    ],
)
def test_another_form_of_version_is_refused(version: Any) -> None:
    meta = {"fastmcp": {"version": version, "versions": [version]}}
    with pytest.raises(ValidationError, match="MAJOR.MINOR.PATCH"):
        DiscoveredTool.from_mcp(_raw(_meta=meta))


@pytest.mark.parametrize("versions", [["1.2.3"], None])
def test_a_list_of_the_one_version_is_accepted(versions: Any) -> None:
    meta = {"fastmcp": {"version": "1.2.3", "versions": versions}}
    assert DiscoveredTool.from_mcp(_raw(_meta=meta))[1] == []


@pytest.mark.parametrize(
    "versions", [["1.2.3", "1.0.0"], ["1.2.3", "1.2.3"], ["2.0.0"], [], "1.2.3", {}]
)
def test_a_tool_with_another_version_behind_it_is_refused(versions: Any) -> None:
    meta = {"fastmcp": {"version": "1.2.3", "versions": versions}}
    with pytest.raises(ValueError, match="only one version"):
        DiscoveredTool.from_mcp(_raw(_meta=meta))


@pytest.mark.parametrize("raw", [None, [], "echo"])
def test_a_tool_that_is_not_an_object_is_refused(raw: Any) -> None:
    with pytest.raises(ValueError, match="must be an object"):
        DiscoveredTool.from_mcp(raw)


@pytest.mark.parametrize("meta", [[], {"fastmcp": "1.0.0"}])
def test_metadata_that_is_not_an_object_is_refused(meta: Any) -> None:
    with pytest.raises(ValueError, match="_meta must be an object"):
        DiscoveredTool.from_mcp(_raw(_meta=meta))


def test_an_unknown_field_is_refused() -> None:
    with pytest.raises(ValueError, match="unknown field handler"):
        DiscoveredTool.from_mcp(_raw(handler="x"))


@pytest.mark.parametrize("field", ["input_schema", "output_schema"])
def test_a_schema_property_may_be_called_token(field: str) -> None:
    schema = {"type": "object", "properties": {"token": {"type": "string"}}}
    assert _tool(**{field: schema})


def test_an_annotation_may_not_be_called_token() -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        _tool(annotations={"token": "x"})


@pytest.mark.parametrize(
    "overrides",
    [
        {"title": _github_token()},
        {"description": f"use {_github_token()}"},
        {"input_schema": {"properties": {"a": {"default": _github_token()}}}},
        {"output_schema": {"examples": [_github_token()]}},
        {"annotations": {"title": _github_token()}},
        {"name": _github_token()},
    ],
)
def test_a_credential_shaped_value_is_refused_anywhere(
    overrides: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError, match="secret-shaped value") as caught:
        _tool(**overrides)
    assert _github_token() not in str(caught.value)


@pytest.mark.parametrize("name", ["", "a b", "a/b", "é", "a\n", "x" * 129])
def test_a_tool_name_has_the_form_of_a_reference(name: str) -> None:
    with pytest.raises(ValidationError, match="name"):
        _tool(name=name)


def _nested(levels: int) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for _ in range(levels - 1):
        value = {"a": value}
    return value


def _sized(size: int) -> dict[str, Any]:
    return {"a": "x" * (size - len('{"a":""}'))}


def test_the_limits_are_inclusive() -> None:
    assert (MAX_TITLE, MAX_DESCRIPTION) == (256, 16_384)
    _tool(name="x" * 128, title="t" * MAX_TITLE, description="d" * MAX_DESCRIPTION)
    for field in ("input_schema", "output_schema", "annotations"):
        _tool(**{field: _nested(MAX_SCHEMA_DEPTH)})
        _tool(**{field: _sized(MAX_SCHEMA_BYTES)})


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"title": "t" * (MAX_TITLE + 1)}, "title"),
        ({"description": "d" * (MAX_DESCRIPTION + 1)}, "description"),
        *[
            ({field: value}, message)
            for field in ("input_schema", "output_schema", "annotations")
            for value, message in (
                (_nested(MAX_SCHEMA_DEPTH + 1), "48 levels"),
                (_nested(5_000), "48 levels"),
                (_sized(MAX_SCHEMA_BYTES + 1), "65536 bytes"),
                ({"a": "é" * (MAX_SCHEMA_BYTES // 2)}, "65536 bytes"),
                ({"a": math.inf}, "non-finite"),
            )
        ],
        ({"input_schema": None}, "input_schema"),
        ({"input_schema": []}, "input_schema"),
    ],
)
def test_a_value_over_a_limit_is_refused(
    overrides: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        _tool(**overrides)


def test_too_many_values_are_refused_before_they_are_written_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(tools_module, "canonical_json")
    with pytest.raises(ValidationError, match="65536 bytes"):
        DiscoveredTool(
            name="a", version="1.0.0", input_schema={"a": [1e308] * MAX_SCHEMA_BYTES}
        )


def test_a_deeply_nested_version_is_refused_like_any_other() -> None:
    def deep() -> list[Any]:
        value: list[Any] = []
        for _ in range(100_000):
            value = [value]
        return value

    meta = {"fastmcp": {"version": deep(), "versions": [deep()]}}
    with pytest.raises(ToolListError, match="MAJOR.MINOR.PATCH"):
        tools_from_mcp([_raw(_meta=meta)])


def test_a_list_reports_every_tool_that_is_refused() -> None:
    raw = [
        _raw(),
        _raw(name="old", _meta=None),
        _raw(name="a b"),
        _raw(name=_github_token()),
        "x",
        _raw(),
    ]
    with pytest.raises(ToolListError) as caught:
        tools_from_mcp(raw)
    problems = caught.value.problems
    assert [problem.partition(": ")[0] for problem in problems] == [
        "old",
        "tool 3",
        "tool 4",
        "tool 5",
        "echo",
    ]
    assert problems[0].startswith("old: add a version to this tool")
    assert problems[-1] == "echo: another tool has the same name"


def test_a_list_holds_a_limited_number_of_tools() -> None:
    raw = [_raw(name=f"t{index}") for index in range(MAX_TOOLS)]
    tools, left_out = tools_from_mcp(raw)
    assert (len(tools), left_out) == (MAX_TOOLS, {})
    with pytest.raises(ToolListError, match="more than 256 tools"):
        tools_from_mcp([*raw, _raw(name="last")])


def test_a_list_says_which_tool_lost_which_field() -> None:
    _, left_out = tools_from_mcp([_raw(), _raw(name="b", icons=[1])])
    assert left_out == {"b": ["icons"]}


# Stored lists


def test_a_stored_list_is_read_back() -> None:
    tools = [_tool(name="b"), _tool(name="a", description="Größe")]
    text = format_tool_list(tools)
    assert read_tool_list(text) == read_tool_list(text.encode())
    assert list(read_tool_list(text).values()) == [tools[1], tools[0]]
    assert "Größe" in text


def test_the_size_of_a_stored_list_is_limited() -> None:
    padding = MAX_LIST_BYTES - 2
    assert read_tool_list("[" + " " * padding + "]") == {}
    with pytest.raises(ToolListError, match="larger than 16 MiB"):
        read_tool_list("[" + " " * (padding + 1) + "]")
    assert read_tool_list(b"[" + b" " * padding + b"]") == {}
    with pytest.raises(ToolListError, match="larger than 16 MiB"):
        read_tool_list(b"[" + b" " * (padding + 1) + b"]")
    # 4-byte UTF-8 characters whose character count is under MAX_LIST_BYTES
    # but whose UTF-8 byte length exceeds MAX_LIST_BYTES must also be refused.
    over_utf8 = '["' + "\U0001f600" * (MAX_LIST_BYTES // 4) + '"]'
    assert len(over_utf8) < MAX_LIST_BYTES
    assert len(over_utf8.encode("utf-8")) > MAX_LIST_BYTES
    with pytest.raises(ToolListError, match="larger than 16 MiB"):
        read_tool_list(over_utf8)
    # Non-ASCII str at exact MAX_LIST_BYTES vs MAX_LIST_BYTES + 1 bytes.
    exact_non_ascii = "[" + " " * (MAX_LIST_BYTES - 4) + "\u00a0]"
    assert len(exact_non_ascii.encode("utf-8")) == MAX_LIST_BYTES
    with pytest.raises(ToolListError, match="not valid JSON"):
        read_tool_list(exact_non_ascii)
    with pytest.raises(ToolListError, match="larger than 16 MiB"):
        read_tool_list(exact_non_ascii + " ")
    with pytest.raises(ToolListError, match="not valid JSON"):
        read_tool_list('"\ud800"')


def test_check_shape_rejects_huge_flat_container_without_memory_blowup() -> None:
    huge = [0] * 400_000
    tracemalloc.start()
    try:
        before, _ = tracemalloc.get_traced_memory()
        with pytest.raises(ValueError, match="larger than"):
            tools_module._check_shape({"a": huge})
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    # Pushing 400k (child, level) tuples onto stack would allocate >20 MiB.
    assert peak - before < 2 * 1024 * 1024


def test_canonical_json_and_parse_json_are_not_top_level_contracts_exports() -> None:
    assert "canonical_json" not in contracts.__all__
    assert "parse_json" not in contracts.__all__
    assert not hasattr(contracts, "canonical_json")
    assert not hasattr(contracts, "parse_json")
    assert "canonical_jcs" in contracts.__all__
    assert "parse_jcs_json" in contracts.__all__
    assert tools_module.canonical_json({"b": 1.0, "a": 2}) == '{"a":2,"b":1}'
    assert tools_module.parse_json('{"a": 1}') == {"a": 1}


def test_a_stored_list_shows_hidden_characters_as_escapes() -> None:
    hidden = "\x7f\x9b\u202e\u200b\ufe0f\U000e0041"
    tool = _tool(
        description=f"a{hidden}\n\tb", input_schema={"properties": {hidden: {}}}
    )
    text = format_tool_list([tool])
    assert not any(character in text for character in hidden)
    assert "a\\u007f\\u009b\\u202e\\u200b\\ufe0f\\udb40\\udc41\\n\\tb" in text
    assert read_tool_list(text) == {"echo": tool}


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"\xff", "not valid JSON"),
        ("[NaN]", "not valid JSON"),
        ("[1e400]", "not valid JSON"),
        ("[-1e400]", "not valid JSON"),
        ('{"a": {"b": 1, "b": 1}}', "not valid JSON"),
        ("{}", "must hold a list of tools"),
        (format_tool_list([_tool(), _tool()]), "same name"),
    ],
)
def test_a_malformed_list_is_refused(content: bytes | str, message: str) -> None:
    with pytest.raises(ToolListError, match=message):
        read_tool_list(content)


# Fingerprint


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": "echo2"},
        {"title": None},
        {"description": "Return it."},
        {"input_schema": _schema(required=[])},
        {"output_schema": None},
        {"annotations": {"readOnlyHint": False}},
        {"annotations": {"readOnlyHint": 1}},
    ],
)
def test_the_fingerprint_covers_every_field_but_the_version(
    overrides: dict[str, Any],
) -> None:
    assert fingerprint(_tool(**overrides)) != fingerprint(_tool())


def test_the_fingerprint_cases_name_every_field() -> None:
    assert set(DiscoveredTool.model_fields) == {
        "name",
        "title",
        "description",
        "input_schema",
        "output_schema",
        "annotations",
        "version",
    }


def test_the_fingerprint_ignores_the_version_and_the_key_order() -> None:
    reordered = _tool(input_schema=_reversed_keys(_schema()), version="9.0.0")
    assert fingerprint(reordered) == fingerprint(_tool())


def test_the_form_behind_a_fingerprint_never_changes() -> None:
    """Stored fingerprints are compared with new ones, so the form is fixed."""
    form = (
        '{"annotations":{"readOnlyHint":true},"description":"Return the text.",'
        '"input_schema":{"additionalProperties":false,"properties":{"text":'
        '{"type":"string"}},"required":["text"],"type":"object"},"name":"echo",'
        '"output_schema":{"type":"object"},"title":"Echo"}'
    )
    assert fingerprint(_tool()) == hashlib.sha256(form.encode()).hexdigest()


# Change rules


def _input(change: Callable[[dict[str, Any]], object]) -> dict[str, Any]:
    schema = _schema()
    change(schema)
    return {"input_schema": schema}


def _with(**properties: Any) -> dict[str, Any]:
    return _input(lambda schema: schema["properties"].update(properties))


@pytest.mark.parametrize(
    "overrides",
    [
        {"title": "Repeat"},
        {"description": None},
        {"annotations": {"readOnlyHint": False}},
        _input(lambda schema: schema.update(description="d", title="t")),
        _input(lambda schema: schema.update({"examples": [1], "$comment": "c"})),
        _with(text={"type": "string", "description": "The text."}),
        {"output_schema": {"type": "object", "title": "Out"}},
    ],
)
def test_a_descriptive_difference_is_a_text_change(overrides: dict[str, Any]) -> None:
    assert compare(_tool(), _tool(**overrides)) is Change.text
    assert compare(_tool(**overrides), _tool()) is Change.text


def test_the_same_content_is_identical_whatever_the_version() -> None:
    assert compare(_tool(), _tool(version="4.0.0")) is Change.identical


_PLACES: list[Callable[[Any], dict[str, Any]]] = [
    lambda inner: {"properties": {"p": inner}},
    lambda inner: {"patternProperties": {"p": inner}},
    lambda inner: {"$defs": {"p": inner}},
    lambda inner: {"definitions": {"p": inner}},
    lambda inner: {"dependentSchemas": {"p": inner}},
    lambda inner: {"anyOf": [inner]},
    lambda inner: {"allOf": [inner]},
    lambda inner: {"oneOf": [inner]},
    lambda inner: {"prefixItems": [inner]},
    lambda inner: {"items": inner},
    lambda inner: {"additionalProperties": inner},
    lambda inner: {"contains": inner},
    lambda inner: {"propertyNames": inner},
    lambda inner: {"not": inner},
    lambda inner: {"if": inner},
    lambda inner: {"then": inner},
    lambda inner: {"else": inner},
]


@pytest.mark.parametrize("place", _PLACES)
def test_descriptive_keywords_are_ignored_where_a_schema_stands(
    place: Callable[[Any], dict[str, Any]],
) -> None:
    old = _tool(input_schema=place({"type": "string", "description": "a"}))
    new = _tool(input_schema=place({"type": "string", "description": "b"}))
    other = _tool(input_schema=place({"type": "integer", "description": "a"}))
    assert compare(old, new) is Change.text
    assert compare(old, other) is Change.breaking


@pytest.mark.parametrize(
    "schema",
    [
        {"const": {"description": "X"}},
        {"enum": [{"title": "X"}]},
        {"default": {"title": "X"}},
        {"items": [{"title": "X"}]},
        {"unknown": {"description": "X"}},
        {"properties": {"description": {"type": "X"}}},
        {"properties": {"title": {"const": "X"}}},
        {"properties": "X"},
        {"properties": "X", "additionalProperties": False},
        {"anyOf": "X"},
    ],
)
def test_data_and_properties_with_a_descriptive_name_still_count(
    schema: dict[str, Any],
) -> None:
    text = json.dumps(schema)
    old = _tool(input_schema=json.loads(text.replace('"X"', '"string"')))
    new = _tool(input_schema=json.loads(text.replace('"X"', '"number"')))
    assert compare(old, new) is Change.breaking


def test_new_optional_properties_are_compatible() -> None:
    new = _tool(**_with(a={"type": "string"}, b={}), description="Changed too.")
    assert compare(_tool(), new) is Change.compatible


def test_the_first_optional_property_of_a_closed_schema_is_compatible() -> None:
    closed: dict[str, Any] = {"type": "object", "additionalProperties": False}
    opened: dict[str, Any] = {**closed, "properties": {"a": {}}}
    empty: dict[str, Any] = {**closed, "properties": {}}
    assert compare(_tool(input_schema=closed), _tool(input_schema=opened)) is (
        Change.compatible
    )
    assert compare(_tool(input_schema=empty), _tool(input_schema=opened)) is (
        Change.compatible
    )
    assert compare(_tool(input_schema=closed), _tool(input_schema=empty)) is (
        Change.breaking
    )


def _added(old: dict[str, Any], prop: Any = None) -> Change:
    """Compare a tool with input schema ``old`` with one that adds a property."""
    new = copy.deepcopy(old)
    new.setdefault("properties", {})["added"] = {} if prop is None else prop
    return compare(_tool(input_schema=old), _tool(input_schema=new))


def test_a_new_required_property_is_breaking() -> None:
    new = _with(added={})
    new["input_schema"]["required"] = ["text", "added"]
    assert compare(_tool(), _tool(**new)) is Change.breaking
    # A property that was required but not declared becomes one a caller can send.
    assert _added(_schema(required=["text", "added"])) is Change.breaking
    # Draft 3 marks the property itself.
    assert _added(_schema(), {"type": "string", "required": True}) is Change.breaking


@pytest.mark.parametrize("value", [True, {}, 0, None, "absent"])
def test_a_new_property_of_a_schema_that_was_open_is_breaking(value: Any) -> None:
    schema = _schema(additionalProperties=value)
    if value == "absent":
        del schema["additionalProperties"]
    assert _added(schema) is Change.breaking


def test_a_new_property_beside_pattern_properties_is_breaking() -> None:
    assert _added(_schema(patternProperties={"^a": {"type": "string"}})) is (
        Change.breaking
    )


@pytest.mark.parametrize(
    "keyword",
    [
        "$id",
        "$anchor",
        "$dynamicAnchor",
        "$recursiveAnchor",
        "$ref",
        "$dynamicRef",
        "$recursiveRef",
    ],
)
@pytest.mark.parametrize("nested", [False, True])
def test_a_new_property_with_a_reference_keyword_is_breaking(
    keyword: str, nested: bool
) -> None:
    prop: dict[str, Any] = {keyword: "#/$defs/a"}
    if nested:
        prop = {"type": "array", "items": {"anyOf": [{"const": [prop]}]}}
    assert _added(_schema(**{"$defs": {"a": {}}}), prop) is Change.breaking


@pytest.mark.parametrize(
    "overrides",
    [
        {"name": "other"},
        _input(lambda schema: schema["properties"].clear()),
        _with(text={"type": "integer"}),
        _with(text={"type": "string", "default": "x"}),
        _input(lambda schema: schema.update(required=[])),
        _input(lambda schema: schema.update(additionalProperties=True)),
        _input(lambda schema: schema.update(additionalProperties=0)),
        _input(lambda schema: schema.update(minProperties=1)),
        {"output_schema": None},
        {"output_schema": {"type": "object", "properties": {"a": {}}}},
    ],
)
def test_anything_else_is_breaking(overrides: dict[str, Any]) -> None:
    assert compare(_tool(), _tool(**overrides)) is Change.breaking


def test_a_new_output_property_is_breaking() -> None:
    closed = _schema()
    wider = _schema(properties={"text": {"type": "string"}, "more": {}})
    old, new = _tool(output_schema=closed), _tool(output_schema=wider)
    assert compare(old, new) is Change.breaking


_USUAL = ["#/$defs/a", "#/definitions/a", "#/$defs/title", "#/$defs/a~1b"]
_UNUSUAL = [
    "#",
    "#/properties/text",
    "#/examples/0",
    "#/$defs/a/examples/0",
    "#/$defs/a%2Fexamples%2F0",
    "#name",
    "https://example.com/schema",
    "",
    {"type": "string"},
]


@pytest.mark.parametrize("ref", _USUAL)
def test_a_reference_to_a_definition_keeps_the_rules(ref: str) -> None:
    schema = _schema(
        **{"$defs": {"a": {}, "title": {}, "a/b": {}}, "anyOf": [{"$ref": ref}]}
    )
    text = {**schema, "description": "d"}
    assert compare(_tool(input_schema=schema), _tool(input_schema=text)) is Change.text
    assert _added(schema) is Change.compatible


@pytest.mark.parametrize("ref", _UNUSUAL)
@pytest.mark.parametrize("field", ["input_schema", "output_schema"])
def test_an_unusual_reference_makes_every_change_breaking(field: str, ref: Any) -> None:
    schema = _schema(not_known={"$ref": ref})
    plain = _tool(**{field: schema})
    text = _tool(**{field: {**schema, "description": "d"}})
    assert compare(plain, plain.model_copy()) is Change.identical
    assert compare(plain, text) is Change.breaking
    assert compare(plain, _tool(**{field: schema}, title="T")) is Change.breaking


@pytest.mark.parametrize("keyword", ["$dynamicRef", "$recursiveRef"])
def test_a_dynamic_reference_makes_every_change_breaking(keyword: str) -> None:
    schema = _schema(anyOf=[{keyword: "#"}])
    old, new = _tool(input_schema=schema), _tool(input_schema=schema, title="T")
    assert compare(old, new) is Change.breaking


def test_a_reference_into_examples_does_not_hide_a_changed_example() -> None:
    def tool(kind: str) -> DiscoveredTool:
        return _tool(
            input_schema=_schema(
                properties={"text": {"$ref": "#/examples/0"}}, examples=[{"type": kind}]
            )
        )

    assert compare(tool("string"), tool("integer")) is Change.breaking


def test_a_new_property_beside_a_reference_at_the_top_level_is_breaking() -> None:
    schema = _schema(**{"$defs": {"a": {}}, "$ref": "#/$defs/a"})
    assert _added(schema) is Change.breaking


def test_a_reference_to_the_root_does_not_hide_a_new_property() -> None:
    assert _added(_schema(**{"not": {"$ref": "#"}})) is Change.breaking


# Versions


@pytest.mark.parametrize(
    ("overrides", "smallest"),
    [
        ({}, "1.2.3"),
        ({"title": "T"}, "1.2.4"),
        (_with(added={}), "1.3.0"),
        ({"output_schema": None}, "2.0.0"),
    ],
)
def test_the_smallest_version_follows_the_change(
    overrides: dict[str, Any], smallest: str
) -> None:
    baseline = _tool()
    change = compare(baseline, _tool(**overrides))
    assert smallest_version(baseline, change) == smallest
    major, minor, patch = map(int, smallest.split("."))
    for version in (smallest, f"{major}.{minor}.{patch + 7}", "2.0.0", "10.0.0"):
        assert check_version(baseline, _tool(**overrides, version=version)) is change
    lower = {
        "1.2.3": ["1.2.2", "1.1.9"],
        "1.2.4": ["1.2.3", "1.1.10"],
        "1.3.0": ["1.2.4", "1.2.99"],
        "2.0.0": ["1.2.3", "1.99.0"],
    }[smallest]
    for version in lower:
        with pytest.raises(ValueError, match="echo") as caught:
            check_version(baseline, _tool(**overrides, version=version))
        assert change.value in str(caught.value)
        assert smallest in str(caught.value)


def test_versions_are_compared_as_numbers() -> None:
    baseline = _tool(version="1.9.0")
    assert check_version(baseline, _tool(version="1.10.0")) is Change.identical


_EXAMPLE = st.sampled_from([1, {"$ref": "#"}, {"$ref": "#/$defs/x"}, {"$id": "y"}])
_PROPERTY = st.fixed_dictionaries(
    {},
    optional={
        "type": st.sampled_from(["string", "integer"]),
        "description": st.sampled_from(["a", "b"]),
        "examples": st.lists(_EXAMPLE, max_size=1),
        "$ref": st.sampled_from(["#/$defs/x", "#/examples/0"]),
    },
)
_INPUT = st.fixed_dictionaries(
    {"properties": st.dictionaries(st.sampled_from("abc"), _PROPERTY, max_size=3)},
    optional={
        "additionalProperties": st.sampled_from([False, False, False, True]),
        "required": st.lists(st.sampled_from("abc"), max_size=1),
        "examples": st.lists(_EXAMPLE, max_size=1),
        "$defs": st.just({"x": {"type": "string"}}),
        "not": st.just({"$ref": "#"}),
    },
)


@st.composite
def _chain(draw: st.DrawFn) -> list[DiscoveredTool]:
    """Tools in which each one has the smallest version its change allows."""
    tools = [_tool(input_schema=draw(_INPUT), version="1.0.0")]
    for _ in range(draw(st.integers(1, 4))):
        last = tools[-1]
        # Mostly small steps: unrelated schemas would almost always be breaking.
        schema: dict[str, Any] = copy.deepcopy(last.input_schema)
        step = draw(st.sampled_from(["add", "add", "example", "root example", "any"]))
        names = [name for name in "abcde" if name not in schema["properties"]]
        if step == "add" and names:
            schema["properties"][names[0]] = draw(_PROPERTY)
        elif step == "example" and schema["properties"]:
            name = draw(st.sampled_from(sorted(schema["properties"])))
            schema["properties"][name]["examples"] = [draw(_EXAMPLE)]
        elif step == "root example":
            schema["examples"] = [draw(_EXAMPLE)]
        else:
            schema = draw(_INPUT)
        new = _tool(input_schema=schema)
        version = smallest_version(last, compare(last, new))
        new = _tool(input_schema=schema, version=version)
        check_version(last, new)
        tools.append(new)
    return tools


@settings(deadline=None)
@given(_chain())
def test_versions_that_pass_step_by_step_also_pass_across_releases(
    tools: list[DiscoveredTool],
) -> None:
    check_version(tools[0], tools[-1])


def test_an_example_added_to_a_new_property_passes_across_both_releases() -> None:
    first = _tool(version="1.0.0")
    second = _tool(**_with(added={"type": "string"}), version="1.1.0")
    example = {"type": "string", "examples": [{"$ref": "#"}]}
    third = _tool(**_with(added=example), version="1.1.1")
    assert check_version(first, second) is Change.compatible
    assert check_version(second, third) is Change.text
    assert check_version(first, third) is Change.compatible


def test_large_lists_are_compared_without_repeating_work(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def counted(old: DiscoveredTool, new: DiscoveredTool) -> Change:
        calls.append(new.name)
        return compare(old, new)

    monkeypatch.setattr(tools_module, "compare", counted)
    releases = [(f"v1.0.{patch}", {"echo": _tool()}) for patch in range(50)]
    assert version_problems([_tool()], releases, releases) == []
    assert len(calls) == 1


def _release(version: str, title: str = "A") -> dict[str, DiscoveredTool]:
    return {"echo": _tool(version=version, title=title)}


def _verdict(
    release: dict[str, DiscoveredTool],
    earlier: list[dict[str, DiscoveredTool]],
    beside: list[dict[str, DiscoveredTool]],
) -> bool:
    before, others = (
        [("v0.1.0", item) for item in earlier],
        [("v0.2.0", item) for item in beside],
    )
    return version_problems(list(release.values()), before, others) == []


def test_a_fix_of_an_old_release_does_not_count_against_a_newer_one() -> None:
    first = _release("1.0.0")
    major = _release("1.0.0")  # a new major release for another reason
    fix = _release("1.0.1", "B")
    assert _verdict(major, [first], [])
    assert _verdict(fix, [first], [major])
    # The published release still passes after the fix exists.
    assert _verdict(major, [first], [fix])


def test_a_release_in_the_history_is_held_to_the_stricter_rule() -> None:
    old, new = _release("1.0.0"), _release("1.0.1", "B")
    assert _verdict(old, [], [new])
    assert not _verdict(old, [new], [])
    # The same list in both groups counts as one in the history.
    assert not _verdict(old, [new], [new])


def test_a_later_release_must_be_allowed_after_this_one() -> None:
    changed = _release("1.0.1", "B")
    [tool] = changed.values()
    # The change was taken back together with its version.
    back = ("v1.1.0", _release("1.0.0"))
    [problem] = later_problems([tool], [back, ("v1.2.0", back[1])])
    assert problem == (
        "echo: v1.1.0 is built on this commit, but its version 1.0.0 is not allowed "
        "after 1.0.1 (change: text)"
    )
    assert later_problems([tool], [("v1.1.0", _release("1.0.2"))]) == []
    assert later_problems([tool], [("v1.1.0", {})]) == []


@settings(deadline=None)
@given(_chain(), _chain())
def test_the_verdict_on_a_release_and_a_later_one_is_the_same_from_both_sides(
    first: list[DiscoveredTool], second: list[DiscoveredTool]
) -> None:
    for old, new in ((first[-1], second[-1]), (first[0], first[-1])):
        fits = later_problems([old], [("v2.0.0", {"echo": new})]) == []
        assert fits == _verdict({"echo": new}, [{"echo": old}], [])


def test_every_distinct_tool_of_the_other_releases_is_compared() -> None:
    names = ("echo", "more")
    ours = [_tool(name=name, version="1.0.1") for name in names]

    def release(**overrides: Any) -> dict[str, DiscoveredTool]:
        return {name: _tool(name=name, **overrides) for name in names}

    later = [
        ("v1.1.0", release(version="1.0.1")),
        ("v1.2.0", release(version="1.0.1", title="B")),
        ("v1.3.0", release(version="1.0.0")),
    ]
    lines = later_problems(ours, later)
    assert [line.partition(" is built")[0] for line in lines] == [
        "echo: v1.2.0",
        "more: v1.2.0",
        "echo: v1.3.0",
        "more: v1.3.0",
    ]
    lines = version_problems(ours, later, [])
    assert [line.partition(" ")[0] for line in lines] == ["echo:", "more:"]


def test_every_version_that_had_the_same_content_counts() -> None:
    first, second = _release("1.0.0"), _release("2.0.0")
    for order in ([first, second], [second, first]):
        assert not _verdict(_release("1.0.0"), order, [])


def test_the_version_that_is_named_fits_every_release() -> None:
    major = ("v2.0.0", {"echo": _tool(version="2.0.0", output_schema=None)})
    minor = ("v1.1.0", {"echo": _tool(**_with(theirs={}), version="1.1.0")})
    first = ("v1.0.0", {"echo": _tool(version="1.0.0")})
    ours = _tool(**_with(ours={}), version="1.1.0")
    [problem] = version_problems([ours], [first], [major, minor])
    assert problem == (
        "echo: breaking since 1.1.0 in v1.1.0, so the version must be 3.0.0 or higher, "
        "not 1.1.0"
    )
    fixed = ours.model_copy(update={"version": "3.0.0"})
    assert version_problems([fixed], [first], [major, minor]) == []


@settings(deadline=None)
@given(_chain(), st.lists(_chain(), max_size=3), st.lists(_chain(), max_size=3))
def test_the_named_version_always_passes(
    tools: list[DiscoveredTool],
    earlier: list[list[DiscoveredTool]],
    beside: list[list[DiscoveredTool]],
) -> None:
    before = [("e", {"echo": chain[-1]}) for chain in earlier]
    others = [("b", {"echo": chain[-1]}) for chain in beside]
    tool = tools[-1]
    for line in version_problems([tool], before, others):
        version = line.partition("must be ")[2].partition(" ")[0]
        raised = tool.model_copy(update={"version": version})
        assert version_problems([raised], before, others) == []


@settings(deadline=None)
@given(_chain(), _chain())
def test_the_verdict_on_two_branches_is_the_same_from_both_sides(
    ours: list[DiscoveredTool], theirs: list[DiscoveredTool]
) -> None:
    a, b = {"echo": ours[-1]}, {"echo": theirs[-1]}
    assert _verdict(a, [], [b]) == _verdict(b, [], [a])


@settings(deadline=None)
@given(_chain())
def test_releases_that_follow_each_other_also_fit_beside_each_other(
    tools: list[DiscoveredTool],
) -> None:
    first, last = {"echo": tools[0]}, {"echo": tools[-1]}
    assert _verdict(first, [], [last])
    assert _verdict(last, [], [first])


def test_many_releases_beside_a_tool_are_compared_once_each(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def counted(old: DiscoveredTool, new: DiscoveredTool) -> Change:
        calls.append(new.name)
        return compare(old, new)

    monkeypatch.setattr(tools_module, "compare", counted)
    # Each version that satisfies one release clashes with the next one.
    beside = [
        (
            f"v{major}.0.0",
            {"echo": _tool(version=f"{major}.0.0", output_schema={"const": major})},
        )
        for major in range(1, 21)
    ]
    [problem] = version_problems([_tool(version="1.0.0")], [], beside)
    assert "must be 21.0.0 or higher" in problem
    assert len(calls) <= 2 * len(beside)


# Hidden characters


@pytest.mark.parametrize(
    "character",
    [
        "\u202e",  # right-to-left override
        "\u200f",  # right-to-left mark
        "\u200b",  # zero-width space
        "\U000e0041",  # tag character
        "\ufe0f",  # variation selector
        "\U000e0100",  # supplementary variation selector
        "\u3164",  # Hangul filler
        "\u115f",  # Hangul choseong filler
        "\u00ad",  # soft hyphen
        "\u034f",  # combining grapheme joiner
        "\u1160",  # Hangul jungseong filler
        "\uffa0",  # half-width Hangul filler
        "\u17b4",  # Khmer inherent vowel
        "\u17b5",  # Khmer inherent vowel
        "\u180b",  # Mongolian variation selector
        "\u180d",  # Mongolian variation selector
        "\u180f",  # Mongolian variation selector
        "\u2028",  # line separator
        "\u2800",  # blank braille pattern
        "\u00a0",  # no-break space
        "\r",
        "\x1b",
        "\x7f",
        "\ue000",  # private use
    ],
)
def test_a_hidden_character_is_found_in_every_text(character: str) -> None:
    for overrides in (
        {"title": f"a{character}"},
        {"description": f"a{character}"},
        {"input_schema": {"properties": {f"a{character}": True}}},
        {"output_schema": {"enum": [[f"a{character}"]]}},
        {"annotations": {"title": f"a{character}"}},
    ):
        assert has_hidden_characters(_tool(**overrides))


def test_ordinary_text_holds_no_hidden_character() -> None:
    assert not has_hidden_characters(
        _tool(description="Größe 日本語 한글 \U0001f600\n\tx")
    )


# Lock


COMMIT = "a" * 40
PLATFORM_COMMIT = "d" * 40
DIGEST = "sha256:" + "b" * 64
IMAGE = "ghcr.io/example/fs-mcp"


def _dump(tool: DiscoveredTool) -> dict[str, Any]:
    return tool.model_dump(mode="json")


def _publisher(**overrides: Any) -> dict[str, Any]:
    return {
        "status": "verified",
        "signer_workflow": "example/fs/.github/workflows/ci.yml",
        "source_ref": "refs/tags/v1.2.3",
        **overrides,
    }


UNSIGNED = {"status": "exception", "reason": "The project signs nothing."}


def _locked(slug: str = "fs", **overrides: Any) -> dict[str, Any]:
    return {
        "definition": {
            "slug": slug,
            "name": "Files",
            "kind": "sandbox_mcp",
            "transport": {"kind": "stdio", "command": ["srv"], "image": IMAGE},
        },
        "image": {"repository": IMAGE, "digest": DIGEST},
        "tools": [_dump(_tool())],
        "scanned_at": "2026-12-28T10:00:00Z",
        "publisher": _publisher(),
        **overrides,
    }


def _lock(*integrations: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "source": {"repository": "example/fs", "release": "v1.2.3", "commit": COMMIT},
        "platform": "linux/amd64",
        "platform_commit": PLATFORM_COMMIT,
        "created_at": "2026-12-28T10:05:00Z",
        "integrations": list(integrations) or [_locked()],
        **overrides,
    }


def test_a_lock_survives_a_round_trip_with_a_token_property() -> None:
    schema = {"type": "object", "properties": {"token": {"type": "string"}}}
    tool = _dump(_tool(input_schema=schema, output_schema=schema))
    lock = ToolkitLock.model_validate(_lock(_locked(tools=[tool])))
    again = ToolkitLock.model_validate_json(lock.model_dump_json())
    assert again == lock
    assert again.integrations[0].tools[0].input_schema == schema


def test_a_lock_may_hold_a_signed_and_an_unsigned_image() -> None:
    lock = ToolkitLock.model_validate(
        _lock(_locked(), _locked("web", publisher=UNSIGNED))
    )
    assert [item.publisher.status for item in lock.integrations] == [
        "verified",
        "exception",
    ]


@pytest.mark.parametrize("release", ["1.2.3", "v1.2.3", "v0.1.0", "20261228.0.1"])
def test_a_release_is_a_version_with_or_without_v(release: str) -> None:
    lock = _lock(_locked(publisher=_publisher(source_ref=f"refs/tags/{release}")))
    lock["source"]["release"] = release
    assert ToolkitLock.model_validate(lock).source.release == release


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("repository", "example"),
        ("repository", "example/fs/x"),
        ("repository", "example/.."),
        ("repository", "-x/fs"),
        ("repository", "https://github.com/example/fs"),
        ("repository", "example/fs\n"),
        ("release", "v1.2"),
        ("release", "V1.2.3"),
        ("release", "v01.2.3"),
        ("release", "v1.2.3-rc1"),
        ("release", "main"),
        ("commit", "a" * 39),
        ("commit", "A" * 40),
        ("commit", "a" * 41),
    ],
)
def test_a_malformed_source_is_refused(field: str, value: str) -> None:
    lock = _lock()
    lock["source"][field] = value
    with pytest.raises(ValidationError, match=field):
        ToolkitLock.model_validate(lock)


def test_a_commit_may_have_64_digits() -> None:
    lock = _lock(platform_commit="d" * 64)
    lock["source"]["commit"] = "a" * 64
    validated = ToolkitLock.model_validate(lock)
    assert validated.platform_commit == "d" * 64


def test_a_lock_requires_a_valid_platform_commit() -> None:
    without_commit = _lock()
    del without_commit["platform_commit"]
    with pytest.raises(ValidationError, match="platform_commit"):
        ToolkitLock.model_validate(without_commit)
    for bad in ("a" * 39, "A" * 40, "a" * 41, "a" * 63, "a" * 65, ""):
        with pytest.raises(ValidationError, match="platform_commit"):
            ToolkitLock.model_validate(_lock(platform_commit=bad))


_OTHER_IMAGE = {"repository": "ghcr.io/example/other", "digest": DIGEST}


@pytest.mark.parametrize(
    ("integration", "message"),
    [
        ({"publisher": _publisher(reason="x")}, "reason"),
        ({"publisher": {"status": "exception"}}, "reason"),
        ({"publisher": {**UNSIGNED, "reason": " "}}, "reason"),
        ({"publisher": {**UNSIGNED, "reason": "\u200b"}}, "visible"),
        ({"publisher": {**UNSIGNED, "reason": "\u2800\ufeff\u202e"}}, "visible"),
        ({"publisher": {**UNSIGNED, "reason": "\u00a0\t\n"}}, "visible"),
        (
            {
                "publisher": _publisher(
                    signer_workflow="attacker/evil/.github/workflows/ci.yml"
                )
            },
            "source.repository",
        ),
        (
            {
                "publisher": _publisher(
                    signer_workflow="example/fs-evil/.github/workflows/ci.yml"
                )
            },
            "source.repository",
        ),
        (
            {
                "publisher": _publisher(
                    signer_workflow="Example/fs/.github/workflows/ci.yml"
                )
            },
            "source.repository",
        ),
        ({"publisher": {**UNSIGNED, "source_ref": "refs/tags/v1.2.3"}}, "exception"),
        (
            {
                "publisher": {
                    **UNSIGNED,
                    "signer_workflow": "a/b/.github/workflows/c.yml",
                }
            },
            "exception",
        ),
        ({"publisher": _publisher(source_ref=None)}, "verified"),
        ({"publisher": _publisher(signer_workflow=None)}, "verified"),
        ({"publisher": _publisher(signer_workflow="ci.yml")}, "signer_workflow"),
        ({"publisher": _publisher(source_ref="refs/tags/v1.2.4")}, "refs/tags/"),
        ({"publisher": _publisher(source_ref="refs/heads/v1.2.3")}, "refs/tags/"),
        ({"publisher": _publisher(source_ref="v1.2.3")}, "refs/tags/"),
        ({"publisher": _publisher(status="unknown")}, "status"),
        (
            {
                "publisher": _publisher(
                    signer_workflow=f"a/b/.github/workflows/{'c' * 512}.yml"
                )
            },
            "at most 512",
        ),
        ({"publisher": {**UNSIGNED, "reason": "x" * 2049}}, "at most 2048"),
        ({"image": _OTHER_IMAGE}, "transport.image"),
        ({"image": {"repository": IMAGE, "digest": "sha256:1"}}, "digest"),
        ({"image": {"repository": IMAGE, "digest": DIGEST.upper()}}, "digest"),
        ({"scanned_at": "2026-12-28T10:00:00"}, "scanned_at"),
        ({"tools": [_dump(_tool()), _dump(_tool(version="2.0.0"))]}, "same name"),
        ({"tools": [{**_dump(_tool()), "fingerprint": "x"}]}, "fingerprint"),
        ({"fingerprint": "x"}, "fingerprint"),
        ({"approved": True}, "approved"),
    ],
)
def test_a_locked_integration_that_contradicts_itself_is_refused(
    integration: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        ToolkitLock.model_validate(_lock(_locked(**integration)))


@pytest.mark.parametrize(
    "transport",
    [
        {"kind": "stdio", "command": ["srv"]},
        {"kind": "http", "url": "https://mcp.example.com"},
    ],
)
def test_a_locked_definition_must_name_its_image(transport: dict[str, Any]) -> None:
    locked = _locked()
    locked["definition"]["transport"] = transport
    with pytest.raises(ValidationError, match="transport.image"):
        ToolkitLock.model_validate(_lock(locked))


def test_a_lock_limits_the_number_of_tools() -> None:
    tools = [_dump(_tool(name=f"t{index}")) for index in range(MAX_TOOLS + 1)]
    ToolkitLock.model_validate(_lock(_locked(tools=tools[:-1])))
    with pytest.raises(ValidationError, match="more than 256 tools"):
        ToolkitLock.model_validate(_lock(_locked(tools=tools)))


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"schema_version": 2}, "schema_version"),
        ({"schema_version": True}, "schema_version"),
        ({"platform": "linux/arm64"}, "platform"),
        ({"integrations": []}, "integrations"),
        ({"integrations": [_locked(), _locked()]}, "same slug"),
        (
            {
                "integrations": [
                    _locked(slug="first"),
                    _locked(
                        slug="second",
                        publisher=_publisher(
                            signer_workflow="attacker/evil/.github/workflows/ci.yml"
                        ),
                    ),
                ]
            },
            "source.repository",
        ),
        ({"created_at": "yesterday"}, "created_at"),
        ({"created_at": "2026-12-28T10:00:00"}, "created_at"),
        ({"extra": 1}, "extra"),
    ],
)
def test_a_malformed_lock_is_refused(overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        ToolkitLock.model_validate(_lock(**overrides))


def _content(commit: str = COMMIT, **overrides: Any) -> LockedContent:
    lock = ToolkitLock.model_validate(_lock(_locked(**overrides)))
    lock.source.commit = commit
    return lock.contents()["fs"]


def test_the_same_content_ignores_times_publisher_order_and_file_wrapper() -> None:
    first, second = _dump(_tool()), _dump(_tool(name="other"))
    base = _content(tools=[first, second])
    later = _content(
        tools=[second, first], scanned_at="2027-01-01T00:00:00Z", publisher=UNSIGNED
    )
    assert same_content(base, later)
    other_platform_lock = ToolkitLock.model_validate(
        _lock(_locked(tools=[first, second]), platform_commit="e" * 40)
    )
    assert same_content(base, other_platform_lock.contents()["fs"])
    authored = AuthoredIntegration.model_validate(
        {"schema_version": 1, **_locked()["definition"]}
    )
    assert same_content(base, base._replace(definition=authored))


def test_the_same_content_compares_everything_else() -> None:
    base = _content()
    renamed = _locked()["definition"] | {"name": "Other"}
    for other in (
        _content(commit="c" * 40),
        _content(definition=renamed),
        _content(image={"repository": IMAGE, "digest": "sha256:" + "c" * 64}),
        _content(tools=[]),
        _content(tools=[_dump(_tool(version="1.2.4"))]),
        _content(tools=[_dump(_tool(title="T"))]),
    ):
        assert not same_content(base, other)
        assert not same_content(other, base)

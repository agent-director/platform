"""``config_schemas``: the guard, canonical JSONB, error hygiene and nesting."""

from collections import deque
from collections.abc import Iterator
from types import MappingProxyType
from typing import Any

import pytest
from hypothesis import given, reject, settings
from hypothesis import strategies as st
from pydantic import ConfigDict, Field, TypeAdapter
from schema_asserts import jsonb_column_problems
from sqlalchemy import Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

import agent_director_db.models  # noqa: F401
from agent_director_db.base import Base
from agent_director_db.models import config_schemas
from agent_director_db.models.config_schemas import (
    MAX_JSON_DEPTH,
    GuardedModel,
    RowValidationError,
    ValidationCommand,
    ValidationPipeline,
    clone_url_is_valid,
    guard_keys_and_urls,
    is_forbidden_key,
    json_depth_exceeds,
    register_config_schema,
    register_row_schema,
    register_text_guard,
    register_text_list_guard,
    register_text_rule,
    register_value_rule,
    registered_json_columns,
    validate_row,
)
from contracts import definitions, remotes
from contracts.definitions import JsonPassthrough
from contracts.remotes import RemoteAddressError, parse_remote

SENTINEL = "SENTINEL-leak-7f3a"

JSONB_EXCEPTIONS = frozenset({("blocks", "command")})
"""The only JSONB column that carries no registered validator."""


class _Scratch(DeclarativeBase):
    pass


class Settings(GuardedModel):
    name: str
    tags: list[str] = Field(default_factory=list)


class Scratch(_Scratch):
    __tablename__ = "scratch"

    id: Mapped[int] = mapped_column(primary_key=True)
    label: Mapped[str] = mapped_column(Text)
    settings: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    items: Mapped[list[Any] | None] = mapped_column(JSONB(none_as_null=True))
    free: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    left: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    right: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))


class Pair(GuardedModel):
    left: dict[str, int] = Field(default_factory=dict)
    right: dict[str, int] = Field(default_factory=dict)


_HIDE = ConfigDict(hide_input_in_errors=True)


@pytest.fixture(autouse=True)
def _restore_registries() -> Iterator[None]:
    """Undo what a test registers on the throwaway model."""
    json_columns = {k: dict(v) for k, v in config_schemas._JSON_COLUMNS.items()}
    row_schemas = {k: list(v) for k, v in config_schemas._ROW_SCHEMAS.items()}
    text_rules = {
        k: {c: list(r) for c, r in v.items()}
        for k, v in config_schemas._TEXT_RULES.items()
    }
    yield
    pairs: list[tuple[dict[Any, Any], dict[Any, Any]]] = [
        (config_schemas._JSON_COLUMNS, json_columns),
        (config_schemas._ROW_SCHEMAS, row_schemas),
        (config_schemas._TEXT_RULES, text_rules),
    ]
    for registry, saved in pairs:
        registry.clear()
        registry.update(saved)


def _register_scratch() -> None:
    register_config_schema(Scratch, "settings", Settings)
    register_config_schema(Scratch, "items", TypeAdapter(list[Settings], config=_HIDE))
    register_config_schema(Scratch, "free", TypeAdapter(JsonPassthrough, config=_HIDE))
    register_row_schema(Scratch, ("left", "right"), Pair)


def _nested_dicts(depth: int) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for _ in range(depth - 1):
        value = {"k": value}
    return value


def _nested_lists(depth: int) -> list[Any]:
    value: list[Any] = []
    for _ in range(depth - 1):
        value = [value]
    return value


# --- The guard is the contracts guard ---------------------------------------


def test_the_guard_is_imported_from_contracts_and_not_redefined() -> None:
    assert guard_keys_and_urls is definitions.guard_keys_and_urls
    assert is_forbidden_key is definitions.is_forbidden_key
    assert GuardedModel is definitions.GuardedModel


@pytest.mark.parametrize(
    "key",
    [
        "api_key",
        "Authorization",
        "github_token",
        "accessToken",
        "access-token",
        "credentials",
        "headers",
    ],
)
def test_the_guard_rejects_secret_like_keys(key: str) -> None:
    with pytest.raises(ValueError, match="forbidden secret-like key"):
        guard_keys_and_urls({key: "x"})
    with pytest.raises(ValueError, match="forbidden secret-like key"):
        ValidationPipeline.validate_python([{"command": "make", key: "x"}])


def test_the_guard_rejects_url_userinfo() -> None:
    url = "https://" + "u:p@h"
    with pytest.raises(ValueError, match="userinfo"):
        guard_keys_and_urls({"endpoint": url})
    with pytest.raises(ValueError, match="userinfo"):
        ValidationPipeline.validate_python([{"command": url}])


@pytest.mark.parametrize(
    "key",
    ["node_key", "payload_object_key", "seed_key", "credential_id", "credential_ref"],
)
def test_the_guard_accepts_ordinary_keys(key: str) -> None:
    assert guard_keys_and_urls({key: "x"}) == {key: "x"}


def test_validation_pipeline_rejects_extra_keys_and_non_lists() -> None:
    assert ValidationPipeline.validate_python([{"command": "make test"}]) == [
        ValidationCommand(command="make test")
    ]
    with pytest.raises(ValueError):
        ValidationPipeline.validate_python([{"command": "make", "shell": "sh"}])
    with pytest.raises(ValueError):
        ValidationPipeline.validate_python({"command": "make"})


# --- Registration ------------------------------------------------------------


def test_register_config_schema_accepts_a_model_and_a_type_adapter() -> None:
    _register_scratch()
    row = validate_row(
        Scratch,
        {
            "settings": {"name": "a"},
            "items": [{"name": "b"}],
            "free": {"a": 1},
            "left": {"x": 1},
            "right": None,
        },
    )
    assert row["settings"] == {"name": "a", "tags": []}
    assert row["items"] == [{"name": "b", "tags": []}]
    assert row["free"] == {"a": 1}
    assert row["left"] == {"x": 1}
    assert row["right"] is None


def test_registration_checks_the_column_and_refuses_duplicates() -> None:
    with pytest.raises(ValueError, match="no column"):
        register_config_schema(Scratch, "missing", Settings)
    with pytest.raises(TypeError, match="not a JSONB column"):
        register_config_schema(Scratch, "label", Settings)
    with pytest.raises(TypeError, match="not a mapped model"):
        registered = type("Plain", (), {})
        register_config_schema(registered, "settings", Settings)
    register_config_schema(Scratch, "settings", Settings)
    with pytest.raises(ValueError, match="already registered"):
        register_config_schema(Scratch, "settings", Settings)
    with pytest.raises(ValueError, match="already registered"):
        register_row_schema(Scratch, ("settings", "left"), Pair)
    with pytest.raises(ValueError, match="at least one column"):
        register_row_schema(Scratch, (), Pair)


def test_a_value_saved_without_an_optional_field_is_stored_with_its_default() -> None:
    register_config_schema(Scratch, "settings", Settings)
    original = {"name": "a"}
    row = validate_row(Scratch, {"settings": original, "label": "kept"})
    assert row == {"settings": {"name": "a", "tags": []}, "label": "kept"}
    assert original == {"name": "a"}


def test_null_values_and_unregistered_columns_pass_through() -> None:
    register_config_schema(Scratch, "settings", Settings)
    row = validate_row(Scratch, {"settings": None, "label": "x", "free": {"a": 1}})
    assert row == {"settings": None, "label": "x", "free": {"a": 1}}


def test_a_rejected_value_is_reported_by_column() -> None:
    register_config_schema(Scratch, "settings", Settings)
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"settings": {"tags": []}})
    assert caught.value.column == "settings"
    assert caught.value.location == "name"
    assert "missing" in caught.value.message
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"settings": ["not", "an", "object"]})
    assert caught.value.column == "settings"


def test_text_rules_name_only_the_column() -> None:
    register_text_rule(Scratch, "label", "short", lambda value: len(value) < 4)
    assert validate_row(Scratch, {"label": "abc"}) == {"label": "abc"}
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"label": SENTINEL})
    assert caught.value.column == "label"
    assert SENTINEL not in str(caught.value)
    assert SENTINEL not in repr(caught.value)
    with pytest.raises(RowValidationError, match="must be text"):
        validate_row(Scratch, {"label": 5})


# --- Errors never echo input ---------------------------------------------------


def _assert_clean(error: RowValidationError) -> None:
    for text in (str(error), repr(error), repr(error.args)):
        assert SENTINEL not in text
    assert error.__cause__ is None
    assert error.__context__ is None
    assert error.__suppress_context__ is False


def _hostile_values() -> list[tuple[str, object]]:
    """Rejected inputs that carry the sentinel as a value, as a key, or both."""
    return [
        ("value under a forbidden key", {"api_key": SENTINEL, "name": "n"}),
        ("sentinel as an unknown key", {"name": "n", SENTINEL: 1}),
        ("sentinel as a forbidden key", {"name": "n", f"{SENTINEL}_token": 1}),
        ("wrong type holding it", {"name": [SENTINEL]}),
        ("nested under a forbidden key", {"name": "n", "x": {f"{SENTINEL}_secret": 1}}),
        ("url userinfo", {"name": "https://" + SENTINEL + ":p@h"}),
        ("a bare sentinel", SENTINEL),
        ("a list of sentinels", [SENTINEL, {SENTINEL: SENTINEL}]),
    ]


def _rejection(
    model_cls: type, column: str, payload: object
) -> RowValidationError | None:
    """Return the error ``validate_row`` raises for ``payload``, or None if accepted."""
    failure: RowValidationError | None = None
    try:
        validate_row(model_cls, {column: payload})
    except RowValidationError as error:
        failure = error
    return failure


def test_errors_never_echo_input_for_every_registered_validator() -> None:
    _register_scratch()
    for column in ("settings", "items", "free"):
        rejected = 0
        for label, hostile in _hostile_values():
            payload: object = [hostile] if column == "items" else hostile
            failure = _rejection(Scratch, column, payload)
            if failure is None:
                continue
            rejected += 1
            _assert_clean(failure)
            assert failure.column == column, label
        assert rejected >= 4, column


def test_errors_never_echo_input_for_the_pipeline_and_row_schemas() -> None:
    _register_scratch()
    # ``validation_pipeline`` is registered by the identity module.
    from agent_director_db.models.identity import Project

    for label, hostile in _hostile_values():
        failure = _rejection(Project, "validation_pipeline", [hostile])
        assert failure is not None, label
        _assert_clean(failure)
        assert failure.column == "validation_pipeline", label
        row_failure = _rejection(Scratch, "left", {SENTINEL: hostile})
        assert row_failure is not None, label
        _assert_clean(row_failure)


def test_an_unknown_key_is_reported_as_a_wildcard_not_by_name() -> None:
    register_config_schema(Scratch, "settings", Settings)
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"settings": {"name": "n", SENTINEL: 1}})
    assert caught.value.location == "*"
    assert "unknown field" in caught.value.message
    _assert_clean(caught.value)


def test_errors_never_echo_input_for_every_catalogue_registration() -> None:
    """Every validator and rule that the catalogue models register is leak-free."""
    from agent_director_db.models import bindings, catalogue

    modules = {catalogue.__name__, bindings.__name__}
    url = "https://" + SENTINEL + ":p@h/"
    checked = 0
    for model_cls, columns in config_schemas._JSON_COLUMNS.items():
        if model_cls.__module__ not in modules:
            continue
        for column in columns:
            rejected = 0
            for label, hostile in _hostile_values():
                failure = _rejection(model_cls, column, hostile)
                if failure is None:
                    continue
                rejected += 1
                _assert_clean(failure)
                assert failure.column == column, (model_cls.__name__, label)
            assert rejected >= 3, (model_cls.__name__, column)
            checked += 1
    for model_cls, groups in config_schemas._ROW_SCHEMAS.items():
        if model_cls.__module__ not in modules:
            continue
        for columns, registration in groups:
            valid_inputs: dict[str, object] = {
                "provider": "p",
                "upstream_model": "m",
                "api_base": "https://h/",
                "cache_enabled": None,
            }
            assert set(registration.inputs) <= set(valid_inputs), registration.inputs
            context = {name: valid_inputs[name] for name in registration.inputs}
            for column in columns:
                # The baseline must be accepted, or every rejection below could be
                # about the context and not about the hostile value.
                assert validate_row(model_cls, {**context, column: {}})
                rejected = 0
                for label, hostile in _hostile_values():
                    row = {**context, column: hostile}
                    failure: RowValidationError | None = None
                    try:
                        validate_row(model_cls, row)
                    except RowValidationError as error:
                        failure = error
                    if failure is None:
                        continue
                    rejected += 1
                    _assert_clean(failure)
                assert rejected >= 3, (model_cls.__name__, column)
                checked += 1
    for model_cls, rules in config_schemas._TEXT_RULES.items():
        if model_cls.__module__ not in modules:
            continue
        for column, column_rules in rules.items():
            rejected = 0
            for value in (url, [url, SENTINEL], SENTINEL.upper() + "!"):
                failure = _rejection(model_cls, column, value)
                if failure is None:
                    continue
                rejected += 1
                _assert_clean(failure)
                assert failure.column == column
            # The URL, and the value of the wrong type.
            assert rejected >= 2, (model_cls.__name__, column)
            checked += len(column_rules)
    assert checked > 40


def test_a_row_schema_can_read_input_columns_it_does_not_register() -> None:
    class Labelled(GuardedModel):
        left: dict[str, int] = Field(default_factory=dict)
        label: str

    register_row_schema(Scratch, ("left",), Labelled, inputs=("label",))
    row = validate_row(Scratch, {"left": {"x": 1}, "label": "tag"})
    assert row == {"left": {"x": 1}, "label": "tag"}
    assert ("scratch", "left") in registered_json_columns()
    assert ("scratch", "label") not in registered_json_columns()
    # An absent input is the schema's own "missing" error, naming only the field.
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"left": {"x": 1}})
    assert caught.value.column == "left"
    assert caught.value.location == "label"
    # No JSON column in the row: nothing to validate.
    assert validate_row(Scratch, {"label": "tag"}) == {"label": "tag"}
    # A wrong input fails the schema without echoing it.
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"left": {"x": 1}, "label": [SENTINEL]})
    _assert_clean(caught.value)


def test_row_schema_inputs_are_checked_at_registration() -> None:
    with pytest.raises(ValueError, match="no column"):
        register_row_schema(Scratch, ("left",), Pair, inputs=("missing",))
    with pytest.raises(ValueError, match="already a column"):
        register_row_schema(Scratch, ("left", "right"), Pair, inputs=("left",))
    with pytest.raises(TypeError, match="not a JSONB column"):
        register_row_schema(Scratch, ("label",), Pair)


def test_a_value_rule_applies_to_any_type_and_is_not_a_json_registration() -> None:
    register_value_rule(
        Scratch, "items", "even length", lambda value: len(value) % 2 == 0
    )
    assert validate_row(Scratch, {"items": [1, 2]}) == {"items": [1, 2]}
    assert validate_row(Scratch, {"items": None}) == {"items": None}
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"items": [SENTINEL]})
    assert caught.value.column == "items"
    assert "even length" in caught.value.message
    _assert_clean(caught.value)
    assert ("scratch", "items") not in registered_json_columns()
    with pytest.raises(ValueError, match="no column"):
        register_value_rule(Scratch, "missing", "x", lambda _value: True)


def test_the_text_guards_refuse_a_whole_url_with_userinfo_only() -> None:
    register_text_guard(Scratch, "label")
    register_text_list_guard(Scratch, "items")
    hostile = "ssh://" + "git@github.com/o/r.git"
    assert validate_row(Scratch, {"label": "git@github.com:o/r.git"})
    assert validate_row(Scratch, {"label": f"clone {hostile} now"})
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"label": hostile})
    assert caught.value.column == "label"
    assert hostile not in str(caught.value)
    assert validate_row(Scratch, {"items": ["git", f"x {hostile}"]})
    unstorable = ([f"a{chr(0)}"], [f"a{chr(0xD800)}"])
    for bad in (["git", hostile], "git", ["a", 1], [["a"]], {"a": "b"}, *unstorable):
        with pytest.raises(RowValidationError):
            validate_row(Scratch, {"items": bad})


def test_the_error_is_not_raised_inside_a_handler() -> None:
    register_config_schema(Scratch, "settings", Settings)
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {"settings": {"name": SENTINEL, "tags": SENTINEL}})
    assert caught.value.__context__ is None
    assert caught.value.__cause__ is None


# --- Values JSON cannot carry ------------------------------------------------------


def test_a_free_form_column_refuses_what_json_cannot_carry() -> None:
    """Pydantic converts such a value, after the guard has looked at it."""
    nan, url = float("nan"), "https://" + SENTINEL + ":p@h/"
    refused = (
        *(nan, float("inf"), {nan}, deque([nan]), object()),
        *(
            b"\xff",
            b"text",
            url.encode(),
            bytearray(url.encode()),
            {url},
            deque([url]),
            MappingProxyType({"a": 1}),
            {("api_key",): 1},
            {b"api_key": 1},
            {1: 1},
            {None: 1},
            {1.5: 1},
            f"{SENTINEL}{chr(0xD800)}",
            {f"{SENTINEL}{chr(0xD800)}": 1},
            f"a{chr(0)}",
        ),
    )
    checked: set[tuple[str, str]] = set()
    for model_cls, columns in config_schemas._JSON_COLUMNS.items():
        for column, registration in columns.items():
            for value in refused:
                for payload in (
                    {"stage0": {"x": value}},
                    {"settings": {"x": [1, value]}},
                    {"fan_in": {"x": value}},
                    {"x": value},
                ):
                    try:
                        registration.adapter.validate_python(payload)
                    except ValueError:
                        continue
                    failure = _rejection(model_cls, column, payload)
                    assert failure is not None, (model_cls.__name__, column, value)
                    _assert_clean(failure)
                    assert failure.column == column
                    checked.add((model_cls.__name__, column))
    assert checked >= {
        ("AuditEvent", "details"),
        ("PrRiskEvaluation", "stage_facts"),
        ("ProjectRiskProfile", "error_budget_policy"),
        ("ProjectRiskProfile", "prescan_facts"),
        ("RunEvent", "payload"),
        ("StratumCalibrationState", "e_process_state"),
    }


# --- Nesting -------------------------------------------------------------------


@pytest.mark.parametrize("build", [_nested_dicts, _nested_lists])
def test_forty_eight_levels_are_accepted_and_forty_nine_rejected(
    build: Any,
) -> None:
    register_config_schema(Scratch, "free", TypeAdapter(JsonPassthrough, config=_HIDE))
    register_config_schema(Scratch, "items", TypeAdapter(list[Any], config=_HIDE))
    column = "free" if build is _nested_dicts else "items"
    assert MAX_JSON_DEPTH == 48
    assert validate_row(Scratch, {column: build(48)})[column] == build(48)
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {column: build(49)})
    assert "nested deeper than 48" in caught.value.message
    assert not json_depth_exceeds(build(48))
    assert json_depth_exceeds(build(49))


def test_the_columns_of_a_row_schema_have_the_same_limit() -> None:
    class Free(GuardedModel):
        left: JsonPassthrough = Field(default_factory=dict)
        right: JsonPassthrough = Field(default_factory=dict)

    register_row_schema(Scratch, ("left", "right"), Free)
    row: dict[str, object] = {"left": {}, "right": _nested_dicts(48)}
    assert validate_row(Scratch, row) == row
    with pytest.raises(RowValidationError) as caught:
        validate_row(Scratch, {**row, "right": _nested_dicts(49)})
    assert caught.value.column == "right"


def test_a_hundred_thousand_levels_is_rejected_without_recursion() -> None:
    register_config_schema(Scratch, "free", TypeAdapter(JsonPassthrough, config=_HIDE))
    register_config_schema(Scratch, "items", TypeAdapter(list[Any], config=_HIDE))
    for column, build in (("free", _nested_dicts), ("items", _nested_lists)):
        deep = build(100_000)
        raised: RowValidationError | None = None
        try:
            validate_row(Scratch, {column: deep})
        except RowValidationError as error:
            raised = error
        assert raised is not None
        assert raised.column == column


def test_a_self_referencing_value_is_rejected() -> None:
    loop: list[Any] = []
    loop.append(loop)
    loop.append(loop)
    assert json_depth_exceeds(loop)


def test_a_flat_value_is_not_deep() -> None:
    assert not json_depth_exceeds({"a": [1, 2, {"b": None}], "c": "text"})
    assert not json_depth_exceeds("text")
    assert not json_depth_exceeds([])


# --- JSONB conventions -----------------------------------------------------------


def test_every_jsonb_column_is_registered() -> None:
    assert (
        jsonb_column_problems(
            Base.metadata, registered_json_columns(), JSONB_EXCEPTIONS
        )
        == []
    )
    assert ("projects", "validation_pipeline") in registered_json_columns()


def test_the_jsonb_self_test_catches_each_kind_of_problem() -> None:
    from sqlalchemy import CheckConstraint, Column, Integer, MetaData, Table

    metadata = MetaData()
    Table(
        "bad",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("plain", JSONB()),
        Column("unregistered", JSONB(none_as_null=True)),
        Column("exempt", JSONB(none_as_null=True)),
        CheckConstraint("jsonb_typeof(unregistered) = 'object'", name="u"),
        CheckConstraint("jsonb_typeof(exempt) = 'object'", name="e"),
    )
    problems = jsonb_column_problems(
        metadata, registered={("bad", "plain")}, exceptions={("bad", "exempt")}
    )
    assert sorted(problems) == [
        "bad.plain has no jsonb_typeof CHECK",
        "bad.plain is not JSONB(none_as_null=True)",
        "bad.unregistered has no registered validator",
    ]
    assert jsonb_column_problems(metadata, registered=set(), exceptions=set()) != []


def test_the_identity_json_column_is_registered_and_canonical() -> None:
    from agent_director_db.models.identity import Project

    pipeline = [{"command": "make test"}, {"command": "make lint"}]
    row = validate_row(Project, {"validation_pipeline": pipeline})
    assert row["validation_pipeline"] == pipeline


@pytest.mark.parametrize(
    "address",
    [
        "https://github.com/agent-director/platform",
        "https://GitHub.com:443/agent-director/platform.git/",
        "https://git.example.com:8443/a/b",
        "https://git.example.com/~user/a+b,c=d:e@f",
        "ssh://git@github.com/agent-director/platform.git",
        "ssh://git@git.example.com:2222/a",
        "ssh://git.example.com/a:b@c",
    ],
)
def test_the_stored_form_of_a_parsed_remote_is_a_valid_clone_url(address: str) -> None:
    assert clone_url_is_valid(str(parse_remote(address)))


@settings(max_examples=300, deadline=None)
@given(st.from_regex(remotes._REMOTE, fullmatch=True))
def test_every_address_the_parser_accepts_is_a_valid_clone_url(address: str) -> None:
    try:
        stored = str(parse_remote(address))
    except RemoteAddressError:
        reject()
    assert clone_url_is_valid(stored)

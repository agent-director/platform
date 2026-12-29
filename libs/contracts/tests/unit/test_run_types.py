"""Tests for `RunRequest`."""

import json

import pytest
from pydantic import ValidationError

from contracts.run_types import MAX_INPUT_DEPTH, RunRequest

_ID_BODY = "a" + "1" * 23
_MARKER = "zz-marker-" + "7391"


def _id(prefix: str) -> str:
    return prefix + "-" + _ID_BODY


def _assign(target: object, name: str, value: object) -> None:
    setattr(target, name, value)


def _request(**change: object) -> RunRequest:
    values: dict[str, object] = {
        "run_id": _id("run"),
        "owner_id": _id("user"),
        "project_id": _id("project"),
        "workflow_id": _id("workflow"),
        "workflow_version": 4,
    }
    return RunRequest.model_validate(values | change)


def test_a_request_has_optional_references_and_an_empty_input_by_default() -> None:
    request = _request()
    assert (request.task_id, request.parent_run_id, request.input) == (None, None, {})
    assert request.workflow_version == 4
    full = _request(task_id=_id("task"), parent_run_id=_id("run"), input={"a": 1})
    assert (full.task_id, full.parent_run_id) == (_id("task"), _id("run"))
    assert full.input == {"a": 1}


def test_a_request_input_may_use_any_key_even_one_that_names_a_credential() -> None:
    deep: dict[str, object] = {"deep": None}
    value = {"token": "x", "a": [{"api" + "_key": 1, "password": deep}]}
    assert _request(input=value).input == value


@pytest.mark.parametrize(
    "bad",
    [float("nan"), float("inf"), float("-inf")],
    ids=["nan", "inf", "-inf"],
)
def test_a_request_input_refuses_numbers_that_are_not_finite(bad: float) -> None:
    with pytest.raises(ValidationError):
        _request(input={"a": [{"b": bad}]})
    with pytest.raises(ValidationError):
        _request(input={"a": bad})


def test_a_request_decoded_from_json_refuses_numbers_that_are_not_finite() -> None:
    payload = _request().model_dump_json()
    refused = payload.replace('"input":{}', '"input":{"a":NaN}')
    assert refused != payload
    with pytest.raises(ValidationError):
        RunRequest.model_validate_json(refused)


@pytest.mark.parametrize("bad", [[1], "x", 1, None])
def test_a_request_input_must_be_an_object(bad: object) -> None:
    with pytest.raises(ValidationError):
        _request(input=bad)


def _nested(depth: int, inner: str = "1") -> dict[str, object]:
    lists = depth - 1
    return json.loads('{"k": ' + "[" * lists + inner + "]" * lists + "}")


@pytest.mark.parametrize("value", [2**64 - 1, -(2**64 - 1), True])
def test_a_request_input_keeps_a_64_bit_integer_and_a_boolean(value: int) -> None:
    decoded = RunRequest.model_validate_json(
        _request(input={"k": value}).model_dump_json()
    )
    assert decoded.input == {"k": value}
    assert type(decoded.input["k"]) is type(value)


@pytest.mark.parametrize(
    "bad",
    [
        {_MARKER: float("nan")},
        {_MARKER: "a\x00"},
        {_MARKER + "\x00": 1},
        {_MARKER: object()},
        {_MARKER: {_MARKER: {1}}},
        {_MARKER: 2**64},
        [_MARKER],
    ],
    ids=["nan", "nul", "nul-key", "object", "nested-set", "integer", "list"],
)
def test_the_text_and_place_of_a_request_error_do_not_name_a_key_of_the_input(
    bad: object,
) -> None:
    with pytest.raises(ValidationError) as caught:
        _request(input=bad)
    assert _MARKER not in str(caught.value)
    assert all(error["loc"] == ("input",) for error in caught.value.errors())


def test_the_nesting_limit_is_64() -> None:
    assert MAX_INPUT_DEPTH == 64


def test_a_request_input_may_be_nested_to_the_limit_and_survives_json() -> None:
    request = _request(input=_nested(MAX_INPUT_DEPTH))
    assert RunRequest.model_validate_json(request.model_dump_json()) == request


@pytest.mark.parametrize(
    "bad",
    [
        _nested(MAX_INPUT_DEPTH + 1),
        _nested(MAX_INPUT_DEPTH, "[]"),
        _nested(MAX_INPUT_DEPTH, "{}"),
        {"k": "a\ud800"},
        {"k": [{"a\udfff": 1}]},
        {"k": -(10**5000)},
    ],
    ids=[
        "too-deep",
        "too-deep-with-an-empty-list",
        "too-deep-with-an-empty-object",
        "surrogate-value",
        "surrogate-key",
        "too-long-for-a-decoder",
    ],
)
def test_a_request_input_outside_its_limits_is_refused(
    bad: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        _request(input=bad)


def test_a_request_prints_without_its_input() -> None:
    request = _request(input={_MARKER: _MARKER})
    assert _MARKER not in repr(request)
    assert _MARKER not in str(request)
    assert request.input == {_MARKER: _MARKER}
    assert "run_id=" in repr(request)


def test_the_text_of_a_request_error_does_not_hold_the_rejected_value() -> None:
    for change in (
        {"workflow_version": _MARKER},
        {"run_id": _MARKER},
        {"task_id": _MARKER},
        {"input": {"a": float("nan"), "b": _MARKER}},
    ):
        with pytest.raises(ValidationError) as info:
            _request(**change)
        assert _MARKER not in str(info.value)


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": _id("project")},
        {"owner_id": _id("run")},
        {"project_id": _id("user")},
        {"workflow_id": _id("run")},
        {"task_id": _id("run")},
        {"parent_run_id": _id("task")},
        {"run_id": _id("run") + "x"},
        {"run_id": None},
        {"workflow_version": 0},
        {"workflow_version": 2**31},
        {"workflow_version": True},
        {"workflow_version": "1"},
        {"workflow_version": 1.0},
        {"extra": 1},
    ],
    ids=repr,
)
def test_a_malformed_request_is_refused(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        _request(**change)


def test_a_request_is_frozen_and_survives_json() -> None:
    request = _request(task_id=_id("task"), input={"token": [1, 2.5, None, "x"]})
    with pytest.raises(ValidationError):
        _assign(request, "workflow_version", 5)
    assert RunRequest.model_validate_json(request.model_dump_json()) == request

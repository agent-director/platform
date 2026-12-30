"""Types that the run engine passes between the API, the database and workers.

They are shared so that every one of those parties reads a run the same way.
"""

import math
import re
from typing import Annotated, Final

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    ValidatorFunctionWrapHandler,
    WrapValidator,
)
from pydantic.dataclasses import dataclass

from contracts.definitions import _INVALID_CHARACTER
from contracts.uids import ProjectId, RunId, TaskId, UserId, WorkflowId

MAX_COUNT: Final = 2**53 - 1
"""The integer up to which JavaScript holds every integer exactly."""

Count = Annotated[int, Field(strict=True, ge=0, le=MAX_COUNT)]
"""A count or an index: not negative, and exact in JavaScript too."""

DefinitionVersion = Annotated[int, Field(strict=True, ge=1, le=2**31 - 1)]
"""The version of a stored definition: a positive integer that fits a 32-bit column."""

MAX_INPUT_DEPTH: Final = 64
"""The deepest nesting of a value in a run's input."""

MAX_OBJECT_KEY_LENGTH: Final = 1024
"""The maximum length of an `ObjectRef.key`, matching S3's 1024-byte key limit."""

_OBJECT_KEY: Final = re.compile(r"[A-Za-z0-9/_.-]+")
_OBJECT_MAC: Final = re.compile(r"[A-Za-z0-9._-]{1,64}:[0-9a-f]{64}")

DECODING: Final = ConfigDict(extra="forbid", hide_input_in_errors=True)
"""How Pydantic decodes a dataclass that uses this: an unknown field is refused.

Rejected input values are omitted from the text of a `ValidationError` when the
dataclass uses `@pydantic.dataclasses.dataclass(config=DECODING)` (or when validated
via `TypeAdapter(..., config=DECODING)`). Standard-library `@dataclass` types that
only set `__pydantic_config__ = DECODING` do not apply `hide_input_in_errors` on
`TypeAdapter`, and `errors()`/`json()` can still hold rejected values. Do not log or
send raw validation errors.
"""


def _validate_object_key(value: str) -> str:
    if (
        not 1 <= len(value) <= MAX_OBJECT_KEY_LENGTH
        or ".." in value
        or _OBJECT_KEY.fullmatch(value) is None
        or any(segment in ("", ".") for segment in value.split("/"))
    ):
        raise ValueError(
            f"object key must be 1 to {MAX_OBJECT_KEY_LENGTH} safe path characters "
            "with no '..' and no empty or '.' segments"
        )
    return value


def _validate_object_mac(value: str) -> str:
    if _OBJECT_MAC.fullmatch(value) is None:
        raise ValueError("object mac must be <key_id>:<64 lowercase hex digits>")
    return value


ObjectKey = Annotated[str, Field(strict=True), AfterValidator(_validate_object_key)]
ObjectMac = Annotated[str, Field(strict=True), AfterValidator(_validate_object_mac)]


def _check_input(value: object, handler: ValidatorFunctionWrapHandler) -> object:
    """Refuse an input outside the limits that `RunRequest` lists.

    No message names a key, because an input's keys are as private as its values.
    """
    try:
        checked = handler(value)
    except ValidationError:
        raise ValueError(
            f"input must be a JSON object of at most {MAX_INPUT_DEPTH} levels"
        ) from None
    level: list[object] = [checked]
    for depth in range(1, MAX_INPUT_DEPTH + 2):
        if depth > MAX_INPUT_DEPTH and any(
            isinstance(item, (dict, list)) for item in level
        ):
            raise ValueError(f"input is nested deeper than {MAX_INPUT_DEPTH} levels")
        below: list[object] = []
        for item in level:
            if isinstance(item, dict):
                below.extend(item)
                below.extend(item.values())
            elif isinstance(item, list):
                below.extend(item)
            elif isinstance(item, str):
                if _INVALID_CHARACTER.search(item):
                    raise ValueError("input holds a NUL or a lone surrogate")
            elif isinstance(item, float):
                if not math.isfinite(item):
                    raise ValueError("input holds a number that is not finite")
            elif isinstance(item, int) and item.bit_length() > 64:
                raise ValueError("input holds an integer of more than 64 bits")
        level = below
    return checked


@dataclass(frozen=True, config=DECODING)
class ObjectRef:
    """Where a stored object is, the fingerprint that proves it, and its size."""

    key: ObjectKey
    mac: ObjectMac
    size: Count


class RunRequest(BaseModel):
    """A request to start a run of one version of a workflow.

    `input` is a JSON object that belongs to the caller. It may hold any key, even
    one that names a credential. It is refused when it holds a number that is not
    finite, an integer of more than 64 bits, a NUL or a lone surrogate, or when it
    is nested deeper than `MAX_INPUT_DEPTH`. An integer above `MAX_COUNT` is kept,
    but JavaScript can round it. The input is left out of `repr` so that a logged
    request does not print it, and it must not be written to the database or to an
    event. Temporal stores the arguments of a workflow as they are, so passing a
    request to one needs a data converter that encrypts it.

    The text of a validation error does not show the input either, but `errors()`
    and `json()` can hold it, and so can the text of the error when code assigns to
    a field, or when the request is a part of another type, such as a list, a
    dataclass or `RunRequest | None`.

    Whether the workflow, task and parent run exist and may be used in the project
    is not checked here.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    run_id: RunId
    owner_id: UserId
    project_id: ProjectId
    workflow_id: WorkflowId
    workflow_version: DefinitionVersion
    task_id: TaskId | None = None
    parent_run_id: RunId | None = None
    input: Annotated[dict[str, JsonValue], WrapValidator(_check_input)] = Field(
        default_factory=dict, repr=False
    )

"""Write-time validation of JSONB values and text columns.

A JSONB column that holds configuration is registered with the schema it must
satisfy, and a text column with a rule it must obey. ``validate_row`` applies
every registration of a model to a row and returns the row with each JSONB value
in canonical form. It is the one entry point: a mapper listener calls it for ORM
writes, and any Core or bulk writer, and the definitions import, must call it
before the first statement.

Errors never carry input. A rejected value, a rejected key and the text of a
Pydantic message can all hold a credential, so a ``RowValidationError`` is built
from the column name, a location made of indices and declared field names, and a
fixed message per error type.
"""

import math
import re
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import Annotated, Any, ClassVar, Final, Self, cast

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)
from sqlalchemy import event, inspect
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import InstanceState, Mapper

from agent_director_db.base import Base
from contracts import uids
from contracts.definitions import (
    GuardedModel,
    ModelDeployment,
    guard_keys_and_urls,
    is_forbidden_key,
    scan_secret_values,
)
from contracts.run_events import (
    RunEventType,
    is_run_object_key,
    validate_event_payload,
)
from contracts.run_types import ObjectRef

__all__ = [
    "MAX_JSON_DEPTH",
    "AuditDetails",
    "DeploymentRow",
    "EProcessState",
    "EmptyBindingConfig",
    "ErrorBudgetPolicy",
    "FanInSummary",
    "GuardedModel",
    "IntegrationBindingConfig",
    "PrescanFacts",
    "RowValidationError",
    "RunEventRow",
    "StageFacts",
    "StageObject",
    "ValidationCommand",
    "ValidationPipeline",
    "clone_url_is_valid",
    "guard_keys_and_urls",
    "is_forbidden_key",
    "is_login",
    "is_not_an_id",
    "is_run_event_type",
    "json_depth_exceeds",
    "register_config_schema",
    "register_login",
    "register_row_schema",
    "register_slug",
    "register_text_guard",
    "register_text_list_guard",
    "register_text_rule",
    "register_value_rule",
    "registered_json_columns",
    "validate_row",
]

_FACT_TEXT_MAX: Final = 256

MAX_JSON_DEPTH: Final = 48
"""The deepest nesting a saved JSONB value may have, so a saved row always fits
under the export's 64-level cap. There is no database counterpart: PostgreSQL
accepts deeper values, so a writer that skips ``validate_row`` can store one."""


class RowValidationError(ValueError):
    """A row value failed validation.

    ``column`` is the column name, ``location`` a path of indices and declared
    field names (``*`` stands for a key the schema does not declare), and
    ``message`` a fixed text. None of them holds input.
    """

    def __init__(self, column: str, location: str, message: str) -> None:
        where = f" at {location}" if location else ""
        super().__init__(f"{column}{where}: {message}")
        self.column = column
        self.location = location
        self.message = message


class ValidationCommand(GuardedModel):
    """One command of a project's validation pipeline."""

    command: str


ValidationPipeline: TypeAdapter[list[ValidationCommand]] = TypeAdapter(
    list[ValidationCommand], config=ConfigDict(hide_input_in_errors=True)
)
"""The array order is the execution order."""


class IntegrationBindingConfig(GuardedModel):
    """Per-project settings of a bound integration.

    The settings are free-form but guarded: a key that names a credential and a
    URL with userinfo are rejected at every depth.
    """

    settings: dict[str, str | int | bool | list[str]] = Field(default_factory=dict)


class EmptyBindingConfig(GuardedModel):
    """The config of a binding that has none: only ``{}`` is accepted."""


_RUN_EVENT_TYPE_VALUES: Final = frozenset(member.value for member in RunEventType)


def is_run_event_type(value: str) -> bool:
    """Return whether ``value`` is a registered ``RunEventType``."""
    return value in _RUN_EVENT_TYPE_VALUES


class RunEventRow(GuardedModel):
    """A ``run_events`` row, validated against ``RUN_EVENT_PAYLOADS[event_type]``.

    The payload is re-validated from its plain JSON form against the strict model
    for ``event_type`` and stored in canonical form (``exclude_none=True``), so
    no free-text field or unvalidated instance can be written. When ``run_id`` is
    present, ``payload_object_key`` and every ``ObjectRef`` of the payload must
    belong to that run.
    """

    event_type: RunEventType
    payload: dict[str, Any] = Field(default_factory=dict)
    run_id: str | None = None
    payload_object_key: str | None = None

    @model_validator(mode="after")
    def _validate_event(self) -> Self:
        validated = validate_event_payload(self.event_type, self.payload)
        object.__setattr__(
            self, "payload", validated.model_dump(mode="json", exclude_none=True)
        )
        if self.payload_object_key is not None and not is_run_object_key(
            self.payload_object_key, self.run_id
        ):
            raise ValueError("payload_object_key does not belong to this run")
        for _, value in validated:
            if isinstance(value, ObjectRef) and not is_run_object_key(
                value.key, self.run_id
            ):
                raise ValueError("an object of the payload does not belong to this run")
        return self


class AuditDetails(GuardedModel):
    """The details of an audit event: free-form, but guarded the same way."""

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)


ShortText = Annotated[str, StringConstraints(min_length=1, max_length=256)]


class FanInSummary(GuardedModel):
    """The fan-in summary of a pre-scan; the pre-scan owns its fields."""

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)


class PrescanFacts(GuardedModel):
    """Facts a pre-scan derived from a repository.

    Only the top-level facts are declared and none has a default, so an absent
    fact is ``None`` and never an invented value. The maturity fields are text
    the pre-scan owns.
    """

    detected_surfaces: list[ShortText] | None = Field(default=None, max_length=64)
    fan_in: FanInSummary | None = None
    ci_maturity: ShortText | None = None
    flag_maturity: ShortText | None = None
    otel_maturity: ShortText | None = None


class ErrorBudgetPolicy(GuardedModel):
    """A project's error budget policy; the profile owner defines its fields."""

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)


class StageObject(GuardedModel):
    """The facts one funnel stage derived.

    The stage vocabulary belongs to the evaluator, so any field is accepted, but
    each value is a boolean, a number, a short string or a list of those: a
    stage records facts, never prose or nested documents.
    """

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)

    @model_validator(mode="after")
    def _facts_only(self) -> Self:
        for value in (self.model_extra or {}).values():
            items = value if isinstance(value, list) else [value]
            for item in items:
                if isinstance(item, (bool, int, float)):
                    continue
                if isinstance(item, str) and 0 < len(item) <= _FACT_TEXT_MAX:
                    continue
                raise ValueError(
                    "a stage fact must be a boolean, a number, a short string "
                    "or a list of them"
                )
        return self


class StageFacts(GuardedModel):
    """The facts of each funnel stage of one evaluation; a stage that did not run is empty."""

    stage0: StageObject
    stage1: StageObject | None = None
    stage1_5: StageObject | None = None
    stage2: StageObject | None = None


class EProcessState(GuardedModel):
    """The calibration engine's running state; the engine owns the fields."""

    model_config = ConfigDict(extra="allow", hide_input_in_errors=True)


class DeploymentRow(ModelDeployment):
    """A ``model_deployments`` row, validated as the contracts deployment.

    The contracts value scan is off, because ``extra_body`` is a passthrough. The
    ``query_params`` values are scanned for credential-shaped tokens, on write and
    on import alike.
    """

    __value_scan__: ClassVar[bool] = False

    @model_validator(mode="after")
    def _scan_query_param_values(self) -> Self:
        scan_secret_values(list(self.query_params.values()))
        return self


# --- Text rules -----------------------------------------------------------

_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_CLONE_URL_SCHEME = re.compile(r"(?:https|ssh)://")
_CLONE_URL_HTTPS_USERINFO = re.compile(r"https://[^/?#]*@")
_CLONE_URL_SSH_PASSWORD = re.compile(r"ssh://[^/?#]*:[^/?#]*@")
# Query, fragment, backslash, whitespace and control characters: the characters
# that the ``clone_url`` CHECK lists.
_CLONE_URL_FORBIDDEN = re.compile(r"[?#\\\s\x00-\x1f\x7f-\x9f]")


def is_not_an_id(value: str) -> bool:
    """Return whether ``value`` is not shaped like a registered id.

    This mirrors ``ids.not_an_id_sql``: the same registry, so a slug or login can
    never be mistaken for an id.
    """
    return not uids.is_registered_id(value)


def is_slug(value: str) -> bool:
    """Return whether ``value`` has the slug shape (the id rule is separate)."""
    return _SLUG.fullmatch(value) is not None


def is_login(value: str) -> bool:
    """Return whether ``value`` has the login shape (case and the id rule are separate).

    A login is not empty, has no whitespace at either end and holds no ``/``,
    because ``<owner login>/<slug>`` names a project.
    """
    return value != "" and value == value.strip() and "/" not in value


def clone_url_is_valid(value: str) -> bool:
    """Return whether ``value`` satisfies every ``repo_bindings.clone_url`` CHECK.

    It is the scheme allow-list, no credentials in the userinfo (an ``https``
    userinfo at all, an ``ssh`` userinfo with a password), and no query string,
    fragment, backslash, whitespace or control character.
    """
    return (
        _CLONE_URL_SCHEME.match(value) is not None
        and _CLONE_URL_HTTPS_USERINFO.match(value) is None
        and _CLONE_URL_SSH_PASSWORD.match(value) is None
        and _CLONE_URL_FORBIDDEN.search(value) is None
    )


def _is_lowercase(value: str) -> bool:
    return value == value.lower()


@dataclass(frozen=True)
class _TextRule:
    name: str
    accepts: Callable[[Any], bool]
    text_only: bool = True


@dataclass(frozen=True)
class _Registration:
    adapter: TypeAdapter[Any]
    known_names: frozenset[str]
    inputs: tuple[str, ...] = ()
    validate_on_inputs: bool = False


_JSON_COLUMNS: dict[type, dict[str, _Registration]] = {}
_ROW_SCHEMAS: dict[type, list[tuple[tuple[str, ...], _Registration]]] = {}
_TEXT_RULES: dict[type, dict[str, list[_TextRule]]] = {}


def _table_name(model_cls: type) -> str:
    table = getattr(model_cls, "__table__", None)
    if table is None:
        raise TypeError(f"{model_cls.__name__} is not a mapped model")
    return str(table.name)


def _require_jsonb(model_cls: type, column: str) -> None:
    table = getattr(model_cls, "__table__", None)
    if table is None:
        raise TypeError(f"{model_cls.__name__} is not a mapped model")
    if column not in table.c:
        raise ValueError(f"{model_cls.__name__} has no column {column!r}")
    if not isinstance(table.c[column].type, JSONB):
        raise TypeError(f"{model_cls.__name__}.{column} is not a JSONB column")


def _declared_names(adapter: TypeAdapter[Any]) -> frozenset[str]:
    """Return every property name the schema declares, by name and by alias."""
    names: set[str] = set()
    for by_alias in (True, False):
        document: object = None
        # A schema with no JSON form declares no names.
        with suppress(Exception):
            document = adapter.json_schema(by_alias=by_alias)
        stack: list[object] = [document]
        while stack:
            node = stack.pop()
            if isinstance(node, dict):
                properties = node.get("properties")
                if isinstance(properties, dict):
                    names.update(key for key in properties if isinstance(key, str))
                stack.extend(node.values())
            elif isinstance(node, list):
                stack.extend(node)
    return frozenset(names)


def _adapter_for(schema: type[BaseModel] | TypeAdapter[Any]) -> TypeAdapter[Any]:
    if isinstance(schema, TypeAdapter):
        return schema
    # A model carries its own ``hide_input_in_errors`` setting; Pydantic refuses
    # a ``config`` argument for it.
    return TypeAdapter(schema)


def register_config_schema(
    model_cls: type, column: str, schema: type[BaseModel] | TypeAdapter[Any]
) -> None:
    """Validate ``model_cls.column`` with ``schema`` on every write.

    ``schema`` is a model, or a ``TypeAdapter`` for a list column or an
    ``Annotated`` alias. A ``TypeAdapter`` over a non-model type must be built
    with ``ConfigDict(hide_input_in_errors=True)``.
    """
    _require_jsonb(model_cls, column)
    adapter = _adapter_for(schema)
    registrations = _JSON_COLUMNS.setdefault(model_cls, {})
    if column in registrations:
        raise ValueError(f"{model_cls.__name__}.{column} is already registered")
    registrations[column] = _Registration(adapter, _declared_names(adapter))


def register_row_schema(
    model_cls: type,
    columns: Iterable[str],
    schema: type[BaseModel] | TypeAdapter[Any],
    *,
    inputs: Iterable[str] = (),
    validate_on_inputs: bool = False,
) -> None:
    """Validate several JSONB columns of one row together with ``schema``.

    The schema's fields (or aliases) are the column names. Every column counts as
    registered. ``inputs`` names further columns of any type that the schema needs
    to see, for a rule that spans the row (a deployment's ``query_params`` need its
    ``api_base``). They are validated by the schema but are not registered JSONB
    columns and are never written back. A column missing from the row is not sent,
    so the schema's own "missing" error applies if it requires it.
    """
    names = tuple(columns)
    if not names:
        raise ValueError("a row schema needs at least one column")
    for column in names:
        _require_jsonb(model_cls, column)
    context = tuple(inputs)
    table = getattr(model_cls, "__table__", None)
    for column in context:
        if table is None or column not in table.c:
            raise ValueError(f"{model_cls.__name__} has no column {column!r}")
        if column in names:
            raise ValueError(f"{model_cls.__name__}.{column} is already a column")
    adapter = _adapter_for(schema)
    groups = _ROW_SCHEMAS.setdefault(model_cls, [])
    taken = {column for group, _ in groups for column in group}
    taken.update(_JSON_COLUMNS.get(model_cls, {}))
    clash = taken.intersection(names)
    if clash:
        raise ValueError(
            f"{model_cls.__name__}: columns already registered: {sorted(clash)}"
        )
    groups.append(
        (
            names,
            _Registration(
                adapter,
                _declared_names(adapter),
                context,
                validate_on_inputs=validate_on_inputs,
            ),
        )
    )


def register_text_rule(
    model_cls: type, column: str, name: str, accepts: Callable[[str], bool]
) -> None:
    """Reject a text value for which ``accepts`` is false, naming only ``column``."""
    _add_rule(model_cls, column, _TextRule(name, accepts))


def register_value_rule(
    model_cls: type, column: str, name: str, accepts: Callable[[Any], bool]
) -> None:
    """Reject a value of any type for which ``accepts`` is false.

    For a non-text column held to a write-time predicate, such as a positive
    integer sequence or a JSONB list of strings. The column is not a registered
    JSONB validator, so it does not count towards ``registered_json_columns``.
    """
    _add_rule(model_cls, column, _TextRule(name, accepts, text_only=False))


def _add_rule(model_cls: type, column: str, rule: _TextRule) -> None:
    table = getattr(model_cls, "__table__", None)
    if table is None or column not in table.c:
        raise ValueError(f"{model_cls.__name__} has no column {column!r}")
    _TEXT_RULES.setdefault(model_cls, {}).setdefault(column, []).append(rule)


def _passes_guard(value: object) -> bool:
    try:
        guard_keys_and_urls(value)
    except ValueError:
        return False
    return True


def _is_text_list(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(item, str) and _is_storable_text(item) for item in value
    )


def register_text_guard(model_cls: type, *columns: str) -> None:
    """Reject, on write, a text value that is wholly a URL with userinfo.

    A secret-like key cannot occur in a string, so the contracts guard reduces to
    its URL rule. A URL inside longer text is accepted.
    """
    for column in columns:
        register_text_rule(model_cls, column, "URL userinfo", _passes_guard)


def register_text_list_guard(model_cls: type, column: str) -> None:
    """Hold a JSONB list of strings to the same rule, element by element."""
    register_value_rule(model_cls, column, "text list", _is_text_list)
    register_value_rule(model_cls, column, "URL userinfo", _passes_guard)


def register_slug(model_cls: type, column: str) -> None:
    """Apply the slug shape and the not-an-id rule to ``column``."""
    register_text_rule(model_cls, column, "slug shape", is_slug)
    register_text_rule(model_cls, column, "not an id", is_not_an_id)


def register_login(model_cls: type, column: str) -> None:
    """Apply the login shape, the lowercase rule and the not-an-id rule to ``column``."""
    register_text_rule(model_cls, column, "login shape", is_login)
    register_text_rule(model_cls, column, "lowercase", _is_lowercase)
    register_text_rule(model_cls, column, "not an id", is_not_an_id)


def registered_json_columns() -> frozenset[tuple[str, str]]:
    """Return ``(table, column)`` for every JSONB column with a registered validator."""
    found: set[tuple[str, str]] = set()
    for model_cls, columns in _JSON_COLUMNS.items():
        table = _table_name(model_cls)
        found.update((table, column) for column in columns)
    for model_cls, groups in _ROW_SCHEMAS.items():
        table = _table_name(model_cls)
        for columns, _ in groups:
            found.update((table, column) for column in columns)
    return frozenset(found)


# --- Validation -----------------------------------------------------------


def json_depth_exceeds(value: object, limit: int = MAX_JSON_DEPTH) -> bool:
    """Return whether ``value`` nests containers deeper than ``limit`` levels.

    A scalar has depth 0 and a dict or list holding only scalars depth 1. The walk
    is iterative, so a hostile value cannot exhaust the interpreter's stack, and it
    stops as soon as it passes the limit, so a self-referencing value ends too.
    """
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, Mapping):
            children: Iterable[object] = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        if depth + 1 > limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _is_storable_text(value: str) -> bool:
    """Return whether PostgreSQL can store ``value``: no NUL and no lone surrogate."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return chr(0) not in value


def _is_json_data(value: object) -> bool:
    """Return whether ``value`` is made only of what JSON can carry.

    A free-form field accepts any object, and Pydantic then converts it: ``nan``
    becomes ``null``, bytes and a key that is a tuple become text and a set or a
    deque a list. The guard of the schema sees the object and not the text, so a
    secret-like key or a URL with userinfo could pass it. The value must not be
    nested too deep (``json_depth_exceeds``).
    """
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if not all(isinstance(key, str) for key in item):
                return False
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, str):
            if not _is_storable_text(item):
                return False
        elif isinstance(item, float):
            if not math.isfinite(item):
                return False
        elif item is not None and not isinstance(item, int):
            return False
    return True


_MESSAGES: Final[Mapping[str, str]] = {
    "extra_forbidden": "an unknown field is not allowed",
    "missing": "a required field is missing",
    "value_error": "the value was rejected by a validation rule",
    "string_pattern_mismatch": "a string does not match the required pattern",
    "string_too_long": "a string is too long",
    "string_too_short": "a string is too short",
}


def _describe(
    column: str, known: frozenset[str], error: ValidationError
) -> RowValidationError:
    details = error.errors(
        include_url=False, include_context=False, include_input=False
    )
    if not details:
        return RowValidationError(column, "", "the value was rejected")
    first = details[0]
    parts: list[str] = []
    for item in first["loc"]:
        if isinstance(item, int):
            parts.append(f"[{item}]")
        elif item in known:
            parts.append(f".{item}")
        else:
            parts.append(".*")
    kind = first["type"]
    message = _MESSAGES.get(kind, "the value was rejected")
    return RowValidationError(column, "".join(parts).lstrip("."), f"{message} ({kind})")


def _validate_group(
    columns: tuple[str, ...],
    registration: _Registration,
    values: Mapping[str, object],
    result: dict[str, object],
) -> None:
    present = {
        column: values[column] for column in columns if values.get(column) is not None
    }
    inputs_present = (
        any(values.get(name) is not None for name in registration.inputs)
        if registration.validate_on_inputs
        else False
    )
    if not present and not inputs_present:
        return
    grouped = len(columns) > 1 or bool(registration.inputs)
    payload: object
    if grouped:
        row = dict(present)
        row.update(
            {name: values[name] for name in registration.inputs if name in values}
        )
        payload = row
    else:
        payload = present[columns[0]]
    for column, value in present.items():
        if json_depth_exceeds(value):
            raise RowValidationError(
                column, "", f"the value is nested deeper than {MAX_JSON_DEPTH} levels"
            )
    label = ", ".join(columns)
    if not _is_json_data(list(present.values())):
        raise RowValidationError(label, "", "the value is not JSON data")
    failure: RowValidationError | None = None
    canonical: object = None
    try:
        validated = registration.adapter.validate_python(payload)
        canonical = registration.adapter.dump_python(
            validated, mode="json", by_alias=True
        )
    except ValidationError as error:
        failure = _describe(label, registration.known_names, error)
    except ValueError:
        # Pydantic's serialisation errors can hold the input too.
        failure = RowValidationError(label, "", "the value is not JSON data")
    # Raised after the handler ends, so neither ``__cause__`` nor ``__context__``
    # keeps the original error, which still holds the input.
    if failure is not None:
        raise failure
    if grouped:
        document = cast("Mapping[str, object]", canonical)
        for column, original in present.items():
            result[column] = document.get(column, original)
    else:
        result[columns[0]] = canonical


def validate_row(model_cls: type, values: Mapping[str, object]) -> dict[str, object]:
    """Validate ``values`` against every registration of ``model_cls``.

    Returns a copy of ``values`` in which each non-null registered JSONB value is in
    canonical form (``TypeAdapter.dump_python(value, mode="json", by_alias=True)``),
    so a value saved and exported again is byte-identical. A value nested deeper
    than ``MAX_JSON_DEPTH`` is refused before Pydantic sees it. Raises
    ``RowValidationError``; the error never holds input.
    """
    result = dict(values)
    for column, registration in _JSON_COLUMNS.get(model_cls, {}).items():
        _validate_group((column,), registration, values, result)
    for columns, registration in _ROW_SCHEMAS.get(model_cls, []):
        _validate_group(columns, registration, values, result)
    for column, rules in _TEXT_RULES.get(model_cls, {}).items():
        value = values.get(column)
        if value is None:
            continue
        for rule in rules:
            if rule.text_only and not isinstance(value, str):
                raise RowValidationError(column, "", "the value must be text")
            if not rule.accepts(value):
                raise RowValidationError(
                    column, "", f"the value fails the {rule.name} rule"
                )
    return result


def _registered_attributes(model_cls: type) -> set[str]:
    names: set[str] = set(_JSON_COLUMNS.get(model_cls, {}))
    for columns, registration in _ROW_SCHEMAS.get(model_cls, []):
        names.update(columns)
        names.update(registration.inputs)
    names.update(_TEXT_RULES.get(model_cls, {}))
    return names


def _validate_on_write(
    _mapper: Mapper[Any], _connection: object, target: object
) -> None:
    model_cls = type(target)
    names = _registered_attributes(model_cls)
    if not names:
        return
    state = cast("InstanceState[Any]", inspect(target))
    values = {name: state.dict[name] for name in names if name in state.dict}
    # A row schema judges its columns together, so a write that touches one of them
    # needs them all; an expired one is loaded here.
    for columns, registration in _ROW_SCHEMAS.get(model_cls, []):
        group = (*columns, *registration.inputs)
        if any(name in values for name in group):
            for name in group:
                if name not in values:
                    values[name] = getattr(target, name)
    checked = validate_row(model_cls, values)
    json_names = set(_JSON_COLUMNS.get(model_cls, {}))
    for columns, _ in _ROW_SCHEMAS.get(model_cls, []):
        json_names.update(columns)
    for name, value in checked.items():
        # ``repr`` and not ``==``: the canonical form of 3.0 can be 3, and they are equal.
        if name in json_names and repr(value) != repr(values[name]):
            setattr(target, name, value)


event.listen(Base, "before_insert", _validate_on_write, propagate=True)
event.listen(Base, "before_update", _validate_on_write, propagate=True)

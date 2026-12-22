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

import re
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Final, cast

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError
from sqlalchemy import event, inspect
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import InstanceState, Mapper

from agent_director_db.base import Base
from contracts import uids
from contracts.definitions import (
    GuardedModel,
    guard_keys_and_urls,
    is_forbidden_key,
)

__all__ = [
    "MAX_JSON_DEPTH",
    "GuardedModel",
    "RowValidationError",
    "ValidationCommand",
    "ValidationPipeline",
    "clone_url_is_valid",
    "guard_keys_and_urls",
    "is_forbidden_key",
    "is_not_an_id",
    "json_depth_exceeds",
    "register_config_schema",
    "register_login",
    "register_row_schema",
    "register_slug",
    "register_text_rule",
    "registered_json_columns",
    "validate_row",
]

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


# --- Text rules -----------------------------------------------------------

_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_CLONE_URL_SCHEME = re.compile(r"(?:https|ssh)://")
_CLONE_URL_HTTPS_USERINFO = re.compile(r"https://[^/?#]*@")
_CLONE_URL_SSH_PASSWORD = re.compile(r"ssh://[^/?#]*:[^/?#]*@")
# Query, fragment, backslash, whitespace and control characters. Python's
# classes are a superset of PostgreSQL's POSIX classes, so every value the
# database refuses is refused here too.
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
    accepts: Callable[[str], bool]


@dataclass(frozen=True)
class _Registration:
    adapter: TypeAdapter[Any]
    known_names: frozenset[str]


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
) -> None:
    """Validate several JSONB columns of one row together with ``schema``.

    The schema's fields (or aliases) are the column names. Every column counts as
    registered.
    """
    names = tuple(columns)
    if not names:
        raise ValueError("a row schema needs at least one column")
    for column in names:
        _require_jsonb(model_cls, column)
    adapter = _adapter_for(schema)
    groups = _ROW_SCHEMAS.setdefault(model_cls, [])
    taken = {column for group, _ in groups for column in group}
    taken.update(_JSON_COLUMNS.get(model_cls, {}))
    clash = taken.intersection(names)
    if clash:
        raise ValueError(
            f"{model_cls.__name__}: columns already registered: {sorted(clash)}"
        )
    groups.append((names, _Registration(adapter, _declared_names(adapter))))


def register_text_rule(
    model_cls: type, column: str, name: str, accepts: Callable[[str], bool]
) -> None:
    """Reject a text value for which ``accepts`` is false, naming only ``column``."""
    table = getattr(model_cls, "__table__", None)
    if table is None or column not in table.c:
        raise ValueError(f"{model_cls.__name__} has no column {column!r}")
    _TEXT_RULES.setdefault(model_cls, {}).setdefault(column, []).append(
        _TextRule(name, accepts)
    )


def register_slug(model_cls: type, column: str) -> None:
    """Apply the slug shape and the not-an-id rule to ``column``."""
    register_text_rule(model_cls, column, "slug shape", is_slug)
    register_text_rule(model_cls, column, "not an id", is_not_an_id)


def register_login(model_cls: type, column: str) -> None:
    """Apply the lowercase rule and the not-an-id rule to ``column``."""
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
    if not present:
        return
    payload: object = present if len(columns) > 1 else present[columns[0]]
    if json_depth_exceeds(payload):
        raise RowValidationError(
            ", ".join(present),
            "",
            f"the value is nested deeper than {MAX_JSON_DEPTH} levels",
        )
    label = ", ".join(columns)
    failure: RowValidationError | None = None
    canonical: object = None
    try:
        validated = registration.adapter.validate_python(payload)
        canonical = registration.adapter.dump_python(
            validated, mode="json", by_alias=True
        )
    except ValidationError as error:
        failure = _describe(label, registration.known_names, error)
    # Raised after the handler ends, so neither ``__cause__`` nor ``__context__``
    # keeps the original error, which still holds the input.
    if failure is not None:
        raise failure
    if len(columns) > 1:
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
        if not isinstance(value, str):
            raise RowValidationError(column, "", "the value must be text")
        for rule in rules:
            if not rule.accepts(value):
                raise RowValidationError(
                    column, "", f"the value fails the {rule.name} rule"
                )
    return result


def _registered_attributes(model_cls: type) -> set[str]:
    names: set[str] = set(_JSON_COLUMNS.get(model_cls, {}))
    for columns, _ in _ROW_SCHEMAS.get(model_cls, []):
        names.update(columns)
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
    checked = validate_row(model_cls, values)
    json_names = set(_JSON_COLUMNS.get(model_cls, {}))
    for columns, _ in _ROW_SCHEMAS.get(model_cls, []):
        json_names.update(columns)
    for name, value in checked.items():
        if name in json_names and value != values[name]:
            setattr(target, name, value)


event.listen(Base, "before_insert", _validate_on_write, propagate=True)
event.listen(Base, "before_update", _validate_on_write, propagate=True)

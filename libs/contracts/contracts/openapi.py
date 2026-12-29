"""Assembles the OpenAPI 3.1 document from the route manifest.

The document is built from the manifest alone, never from the FastAPI app.
Request, path and query models are read in validation mode and response models
in serialization mode. Path and query models are expanded into parameters, so
only the models that a request body or a response refers to, and what they
refer to, become components.
"""

import re
from collections.abc import Callable, Iterable, Sequence
from typing import Any

from pydantic import BaseModel
from pydantic.json_schema import JsonSchemaMode, models_json_schema

from contracts.conventions import CONTRACT_VERSION, CSRF_HEADER, CSRF_VALUE
from contracts.manifest import ROUTES, Binary, Route, is_unsafe

SCHEMA_REF_PREFIX = "#/components/schemas/"

_COMPONENT_NAME = re.compile(r"[A-Za-z][A-Za-z0-9]*")
_PLACEHOLDER = re.compile(r"\{([^{}]+)\}")
_VARIANT_FILE = re.compile(
    r"(?P<stem>[^/.]+/[^/.]+\.[0-9]{3})\.(?P<variant>[a-z][a-z0-9_]*)\.json"
)

_DESCRIPTION = """\
The API behind the Agent Director web interface.

Identity is ambient. The platform's ingress authenticates the caller before a \
request reaches the API, so a client never sends a credential. An operation \
without a `security` entry is not necessarily public: `x-auth` is authoritative \
and is either `public` or `human`.

`x-permissions` lists the permissions that grant access to an operation, and \
holding any one of them is enough. `x-constraints` adds conditions on top. On \
an operation with `x-status: planned` they describe intent, not behaviour.

The server enforces every rule. This document grants nothing.

A response can gain optional fields within a major version, so a client ignores \
fields that it does not know. `additionalProperties: false` on a response \
describes this version only."""

_NEXT_CURSOR_DESCRIPTION = (
    "Pass it as `cursor`, with the same filters, to read the next page. Null on the "
    "last page."
)

RESPONSE_DESCRIPTIONS = {
    200: "The request succeeded.",
    201: "The resource was created.",
    202: "The request was accepted for processing.",
    204: "The request succeeded and there is no response body.",
    400: "The request is malformed, or its body cannot be decoded.",
    401: "The caller is not authenticated.",
    403: (
        "The caller lacks a required permission, is not a registered user, "
        "or failed the CSRF check."
    ),
    404: "The resource does not exist or is not visible to the caller.",
    409: "The request conflicts with the current state of the resource.",
    410: "The resource is no longer available.",
    413: "The request body is too large.",
    415: "The media type of the request body is not supported.",
    422: "The request failed validation.",
    429: "Too many requests.",
    501: "The operation is not implemented.",
    503: "The service is temporarily unavailable.",
}


class ContractError(Exception):
    """Raised when the manifest and its examples do not form a valid contract."""


def map_references(node: Any, change: Callable[[str], str]) -> Any:
    """Return a copy of a JSON value with every schema reference passed to `change`.

    References are the values of `$ref` and of `discriminator.mapping`.
    """
    if isinstance(node, list):
        return [map_references(item, change) for item in node]
    if not isinstance(node, dict):
        return node
    mapped: dict[str, Any] = {}
    for key, value in node.items():
        if key == "$ref" and isinstance(value, str):
            mapped[key] = change(value)
        elif (
            key == "discriminator"
            and isinstance(value, dict)
            and isinstance(value.get("mapping"), dict)
        ):
            mapping = {tag: change(ref) for tag, ref in value["mapping"].items()}
            mapped[key] = {**value, "mapping": mapping}
        else:
            mapped[key] = map_references(value, change)
    return mapped


def schema_names(node: Any) -> set[str]:
    """Return the names of the components that a JSON value refers to."""
    found: set[str] = set()

    def collect(ref: str) -> str:
        if ref.startswith(SCHEMA_REF_PREFIX):
            found.add(ref.removeprefix(SCHEMA_REF_PREFIX))
        return ref

    map_references(node, collect)
    return found


def schema_closure(names: set[str], components: dict[str, Any]) -> set[str]:
    """Return `names` and every component that they refer to, directly or not."""
    seen: set[str] = set()
    pending = set(names)
    while pending:
        name = pending.pop()
        if name not in seen:
            seen.add(name)
            pending |= schema_names(components[name])
    return seen


def _response_model(
    response: type[BaseModel] | type[Binary] | None,
) -> type[BaseModel] | None:
    if response is None or not issubclass(response, BaseModel):
        return None
    return response


def _models(routes: Sequence[Route]) -> list[tuple[type[BaseModel], JsonSchemaMode]]:
    models: list[tuple[type[BaseModel], JsonSchemaMode]] = []
    for route in routes:
        for model in (route.path_params, route.query, route.request):
            if model is not None and (model, "validation") not in models:
                models.append((model, "validation"))
        for response in route.responses.values():
            model = _response_model(response)
            if model is not None and (model, "serialization") not in models:
                models.append((model, "serialization"))
    return models


def _check_names(schemas: dict[str, Any]) -> None:
    for name in sorted(schemas):
        if _COMPONENT_NAME.fullmatch(name) is None:
            raise ContractError(
                f"component name {name!r} is not a plain identifier. A name ending "
                "in -Input or -Output means a model used as a request and as a "
                "response has different schemas or refers to itself. A name with a double underscore means "
                "two classes share a name. Any other underscore comes from a "
                "generic model."
            )


class _Schemas:
    """The generated components, found by the model they came from."""

    def __init__(self, routes: Sequence[Route]) -> None:
        keys, generated = models_json_schema(
            _models(routes), ref_template=SCHEMA_REF_PREFIX + "{model}"
        )
        self.refs = {pair: ref["$ref"] for pair, ref in keys.items()}
        self.components: dict[str, Any] = generated.get("$defs", {})

    def ref(self, model: type[BaseModel], mode: JsonSchemaMode) -> str:
        return self.refs[(model, mode)]

    def schema(self, model: type[BaseModel], mode: JsonSchemaMode) -> dict[str, Any]:
        schema: dict[str, Any] = self.components[
            self.ref(model, mode).removeprefix(SCHEMA_REF_PREFIX)
        ]
        return schema

    def properties(
        self, model: type[BaseModel], mode: JsonSchemaMode
    ) -> dict[str, Any]:
        properties: dict[str, Any] = self.schema(model, mode).get("properties", {})
        return properties


def _parameter(
    location: str, name: str, schema: dict[str, Any], required: bool
) -> dict[str, Any]:
    """Turn a model field into a parameter.

    A parameter cannot be null, so the null branch of an optional field goes
    away and a default of null is dropped.
    """
    schema = {key: value for key, value in schema.items() if key != "title"}
    branches = schema.pop("anyOf", None)
    if branches is not None:
        kept = [branch for branch in branches if branch != {"type": "null"}]
        if len(kept) == 1:
            schema = {**kept[0], **schema}
        else:
            schema["anyOf"] = kept
    if "default" in schema and schema["default"] is None:
        del schema["default"]
    description = schema.pop("description", None)
    parameter: dict[str, Any] = {
        "name": name,
        "in": location,
        "required": required,
        "schema": schema,
    }
    if description is not None:
        parameter["description"] = description
    if schema.get("type") == "array":
        parameter["style"] = "form"
        parameter["explode"] = True
    return parameter


def _parameters(route: Route, schemas: _Schemas) -> list[dict[str, Any]]:
    parameters: list[dict[str, Any]] = []
    if route.path_params is not None:
        properties = schemas.properties(route.path_params, "validation")
        parameters += [
            _parameter("path", name, properties[name], True)
            for name in _PLACEHOLDER.findall(route.path)
        ]
    if route.query is not None:
        required = schemas.schema(route.query, "validation").get("required", [])
        parameters += [
            _parameter("query", name, schema, name in required)
            for name, schema in schemas.properties(route.query, "validation").items()
        ]
    if is_unsafe(route):
        parameters.append(
            {
                "name": CSRF_HEADER,
                "in": "header",
                "required": True,
                "description": f"Must be `{CSRF_VALUE}`.",
                "schema": {"type": "string", "const": CSRF_VALUE},
            }
        )
    return parameters


def _responses(route: Route, schemas: _Schemas) -> dict[str, Any]:
    responses: dict[str, Any] = {}
    for status, response in route.responses.items():
        entry: dict[str, Any] = {"description": RESPONSE_DESCRIPTIONS[status]}
        model = _response_model(response)
        if model is not None:
            entry["content"] = {
                "application/json": {
                    "schema": {"$ref": schemas.ref(model, "serialization")}
                }
            }
        elif response is Binary:
            entry["content"] = {
                "application/octet-stream": {
                    "schema": {
                        "type": "string",
                        "contentMediaType": "application/octet-stream",
                    }
                }
            }
        responses[str(status)] = entry
    return responses


def _constraints(route: Route, schemas: _Schemas) -> list[str]:
    constraints = list(route.constraints)
    for model in (route.path_params, route.query, route.request):
        if model is not None:
            constraints += schemas.schema(model, "validation").get("x-constraints", [])
    return list(dict.fromkeys(constraints))


def _check_cursor(route: Route, schemas: _Schemas) -> None:
    takes_cursor = route.query is not None and "cursor" in schemas.properties(
        route.query, "validation"
    )
    returns_cursor = False
    for status, response in route.responses.items():
        model = _response_model(response)
        if 200 <= status < 300 and model is not None:
            returns_cursor |= "next_cursor" in schemas.properties(
                model, "serialization"
            )
    if takes_cursor != returns_cursor:
        raise ContractError(
            f"{route.operation_id}: the query model has a cursor field if and only "
            "if the success response has a next_cursor field"
        )


def _operation(route: Route, schemas: _Schemas) -> dict[str, Any]:
    _check_cursor(route, schemas)
    operation: dict[str, Any] = {
        "operationId": route.operation_id,
        "summary": route.summary,
        "tags": [route.domain],
    }
    parameters = _parameters(route, schemas)
    if parameters:
        operation["parameters"] = parameters
    if route.request is not None:
        operation["requestBody"] = {
            "required": True,
            "content": {
                route.request_media_type: {
                    "schema": {"$ref": schemas.ref(route.request, "validation")}
                }
            },
        }
    operation["responses"] = _responses(route, schemas)
    operation["x-auth"] = route.auth
    operation["x-permissions"] = list(route.permissions)
    operation["x-constraints"] = _constraints(route, schemas)
    operation["x-status"] = route.status
    operation["x-roadmap-entry"] = route.roadmap_entry
    return operation


def _reachable(paths: dict[str, Any], components: dict[str, Any]) -> dict[str, Any]:
    reached = schema_closure(schema_names(paths), components)
    return {name: components[name] for name in sorted(reached)}


def build_openapi(routes: Sequence[Route] = ROUTES) -> dict[str, Any]:
    """Assemble the OpenAPI 3.1 document for `routes`.

    Raises `ContractError` when a component name is not a plain identifier, or
    when a route takes a `cursor` query field but returns no `next_cursor`, or
    the other way round.
    """
    schemas = _Schemas(routes)
    _check_names(schemas.components)
    for schema in schemas.components.values():
        cursor = schema.get("properties", {}).get("next_cursor")
        if cursor is not None:
            cursor["x-cursor"] = True
            cursor["description"] = _NEXT_CURSOR_DESCRIPTION
    paths: dict[str, Any] = {}
    for route in routes:
        paths.setdefault(route.path, {})[route.method.lower()] = _operation(
            route, schemas
        )
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Agent Director API",
            "version": CONTRACT_VERSION,
            "description": _DESCRIPTION,
        },
        "paths": paths,
        "components": {"schemas": _reachable(paths, schemas.components)},
    }


def example_is_exempt(response: type[BaseModel] | type[Binary] | None) -> bool:
    """Return True when a response has no JSON body, so it needs no example."""
    return response is None or response is Binary


def _shared_error(route: Route, status: int) -> str:
    if status == 403 and is_unsafe(route):
        return "_errors/403.csrf_failed.json"
    return f"_errors/{status}.json"


def resolve_examples(
    routes: Sequence[Route], files: Iterable[str]
) -> dict[str, dict[str, str]]:
    """Return the example files of every operation, by operation id and scenario.

    `files` are paths relative to `openapi/examples`; the returned paths are
    relative to `openapi`. A scenario is `<status>` for the primary example of a
    status and `<status>.<variant>` for a further one. The primary example is
    `<domain>/<operationId>.<status>.json`. An error status without that file
    uses the shared `_errors/<status>.json`, or `_errors/403.csrf_failed.json`
    for the 403 of an unsafe route.

    The primary 422 of a route with a path parameter shows an invalid path. When such a
    route also has a query or a body, the shared 422 is its variant `body`,
    unless the route has a file of its own for that variant.

    Raises `ContractError` naming every status with a JSON body that has no
    example, and every file that no route uses.
    """
    available = set(files)
    variants: dict[str, dict[str, str]] = {}
    for name in sorted(available):
        match = _VARIANT_FILE.fullmatch(name)
        if match is not None:
            variants.setdefault(match["stem"], {})[match["variant"]] = name

    index: dict[str, dict[str, str]] = {}
    used: set[str] = set()
    problems: list[str] = []
    for route in routes:
        found: dict[str, str] = {}
        for status, response in route.responses.items():
            if example_is_exempt(response):
                continue
            stem = f"{route.domain}/{route.operation_id}.{status}"
            primary = f"{stem}.json"
            if primary not in available and not 200 <= status < 300:
                primary = _shared_error(route, status)
            if primary in available:
                found[str(status)] = primary
            else:
                problems.append(f"missing example: {route.operation_id} {status}")
            has_input = route.query is not None or route.request is not None
            if status == 422 and route.path_params is not None and has_input:
                shared = _shared_error(route, status)
                if shared in available:
                    found["422.body"] = shared
                elif "body" not in variants.get(stem, {}):
                    problems.append(f"missing example: {route.operation_id} 422.body")
            for variant, name in variants.get(stem, {}).items():
                found[f"{status}.{variant}"] = name
        used.update(found.values())
        index[route.operation_id] = {
            scenario: f"examples/{name}" for scenario, name in found.items()
        }
    problems += [f"orphan example: {name}" for name in available - used]
    if problems:
        raise ContractError("\n".join(sorted(problems)))
    return index

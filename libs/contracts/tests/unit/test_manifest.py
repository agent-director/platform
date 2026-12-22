"""Tests for the API conventions and the route manifest."""

import dataclasses
import importlib
import inspect
import pkgutil
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from enum import Enum
from typing import Annotated, Any, Literal, cast
from uuid import UUID

import pytest
from pydantic import (
    BaseModel,
    ByteSize,
    ConfigDict,
    Field,
    ImportString,
    TypeAdapter,
    ValidationError,
    create_model,
)

import contracts
import contracts.definitions
from contracts.conventions import (
    CONTRACT_VERSION,
    CSRF_HEADER,
    CSRF_VALUE,
    ERROR_STATUS,
    STATUS_FALLBACK_CODE,
    ApiHealthResponse,
    ErrorCode,
    ErrorResponse,
    PageQuery,
    format_validation_detail,
)
from contracts.definitions import (
    DefinitionModel,
    IntegrationTransport,
    JsonPassthrough,
)
from contracts.manifest import (
    LEGACY_UNMANIFESTED,
    ROUTES,
    Binary,
    Route,
    is_unsafe,
    routes_by_domain,
)
from contracts.openapi import RESPONSE_DESCRIPTIONS

PLACEHOLDER = re.compile(r"\{([^{}]+)\}")
RESERVED_NAMES = ("path", "query", "header", "body")


# Route invariants


def published_names(model: type[BaseModel]) -> list[str]:
    """Return the field names a client uses, which are the aliases where set."""
    schema = model.model_json_schema(mode="validation")
    if "$ref" in schema:
        schema = schema["$defs"][schema["$ref"].rsplit("/", 1)[1]]
    return list(schema.get("properties", {}))


def violations(route: Route, others: Sequence[Route] = ()) -> list[str]:
    """Return what is wrong with `route`, given the other routes of the manifest."""
    found: list[str] = []
    for other in others:
        if (other.method, other.path) == (route.method, route.path):
            found.append("duplicate method and path")
        if other.operation_id == route.operation_id:
            found.append("duplicate operation id")

    placeholders = PLACEHOLDER.findall(route.path)
    required: list[tuple[int, str]] = []
    if is_unsafe(route):
        required.append((403, "unsafe route"))
    if route.auth == "human":
        required += [(status, "human route") for status in (401, 403, 429)]
    if placeholders or route.path_params is not None:
        required.append((404, "route with path parameters"))
    if any(m is not None for m in (route.path_params, route.query, route.request)):
        required.append((422, "route with an input model"))
    if route.request_media_type == "multipart/form-data":
        required += [(413, "multipart route"), (415, "multipart route")]
    found += [
        f"{reason} must document {status}"
        for status, reason in required
        if status not in route.responses
    ]

    for status, response in route.responses.items():
        if status not in RESPONSE_DESCRIPTIONS:
            found.append(f"status {status} has no response description")
        if 200 <= status < 300:
            if response is None:
                if status != 204:
                    found.append("a response without a body must be 204")
            elif response is not Binary and not (
                isinstance(response, type) and issubclass(response, BaseModel)
            ):
                found.append("a success response must be a model, Binary or None")
        elif response is not ErrorResponse:
            found.append("an error response must be ErrorResponse")

    fields: list[str] = []
    if route.path_params is not None:
        fields = published_names(route.path_params)
    if set(placeholders) != set(fields):
        found.append("path placeholders must equal the path_params fields")

    if route.auth == "human" and not route.permissions:
        found.append("a human route names a permission")
    if route.auth == "public" and route.permissions:
        found.append("a public route names no permission")

    for slot, model in (
        ("path_params", route.path_params),
        ("query", route.query),
        ("request", route.request),
    ):
        if model is None:
            continue
        found += [
            f"{slot} model has the reserved field {name}"
            for name in published_names(model)
            if name in RESERVED_NAMES
        ]
    return found


class ItemPath(BaseModel):
    item_id: UUID


class ItemQuery(BaseModel):
    limit: int = 10


class ItemBody(BaseModel):
    name: str


class ItemOut(BaseModel):
    name: str


def make_route(**overrides: Any) -> Route:
    values: dict[str, Any] = {
        "method": "GET",
        "path": "/ping",
        "operation_id": "ping",
        "domain": "health",
        "summary": "Ping",
        "auth": "public",
        "responses": {200: ItemOut},
        "status": "planned",
        "roadmap_entry": "9.9",
    }
    values.update(overrides)
    return Route(**values)


def errors(*statuses: int) -> dict[int, type[ErrorResponse]]:
    return dict.fromkeys(statuses, ErrorResponse)


def one_field(name: str) -> type[BaseModel]:
    model: type[BaseModel] = cast(Any, create_model)("Throwaway", **{name: (str, ...)})
    return model


@pytest.mark.parametrize("route", ROUTES, ids=lambda route: route.operation_id)
def test_manifest_routes_satisfy_every_invariant(route: Route) -> None:
    others = [other for other in ROUTES if other is not route]
    assert violations(route, others) == []


def test_manifest_lists_the_health_route() -> None:
    health = [route for route in ROUTES if route.operation_id == "getHealth"]
    assert len(health) == 1
    route = health[0]
    assert (route.method, route.path, route.domain) == ("GET", "/health", "health")
    assert (route.auth, route.permissions) == ("public", ())
    assert (route.status, route.roadmap_entry) == ("implemented", "0.x")
    assert dict(route.responses) == {200: ApiHealthResponse}


VALID_THROWAWAY_ROUTES = {
    "human-write": make_route(
        method="PATCH",
        path="/items/{item_id}",
        auth="human",
        permissions=("items.write",),
        path_params=ItemPath,
        query=ItemQuery,
        request=ItemBody,
        responses={200: ItemOut, **errors(401, 403, 404, 422, 429)},
    ),
    "no-content": make_route(method="DELETE", responses={204: None, **errors(403)}),
    "binary": make_route(responses={200: Binary}),
    "multipart": make_route(
        method="POST",
        request=ItemBody,
        request_media_type="multipart/form-data",
        responses={201: ItemOut, **errors(403, 413, 415, 422)},
    ),
}


@pytest.mark.parametrize(
    "route", VALID_THROWAWAY_ROUTES.values(), ids=list(VALID_THROWAWAY_ROUTES)
)
def test_valid_throwaway_routes_have_no_violations(route: Route) -> None:
    assert violations(route) == []


HUMAN = {"auth": "human", "permissions": ("items.read",)}
MULTIPART = {
    "method": "POST",
    "request": ItemBody,
    "request_media_type": "multipart/form-data",
}
BROKEN_ROUTES = [
    pytest.param(
        make_route(operation_id="b"),
        [make_route(operation_id="a")],
        "duplicate method and path",
        id="duplicate-method-and-path",
    ),
    pytest.param(
        make_route(path="/other", operation_id="a"),
        [make_route(operation_id="a")],
        "duplicate operation id",
        id="duplicate-operation-id",
    ),
    pytest.param(
        make_route(method="POST", responses={204: None}),
        [],
        "unsafe route must document 403",
        id="unsafe-without-403",
    ),
    *[
        pytest.param(
            make_route(
                **HUMAN,
                responses={200: ItemOut, **errors(*({401, 403, 429} - {missing}))},
            ),
            [],
            f"human route must document {missing}",
            id=f"human-without-{missing}",
        )
        for missing in (401, 403, 429)
    ],
    pytest.param(
        make_route(
            path="/items/{item_id}",
            path_params=ItemPath,
            responses={200: ItemOut, **errors(422)},
        ),
        [],
        "route with path parameters must document 404",
        id="path-parameters-without-404",
    ),
    pytest.param(
        make_route(
            path="/items/{item_id}",
            path_params=ItemPath,
            responses={200: ItemOut, **errors(404)},
        ),
        [],
        "route with an input model must document 422",
        id="path-model-without-422",
    ),
    pytest.param(
        make_route(query=ItemQuery),
        [],
        "route with an input model must document 422",
        id="query-model-without-422",
    ),
    pytest.param(
        make_route(
            method="POST", request=ItemBody, responses={201: ItemOut, **errors(403)}
        ),
        [],
        "route with an input model must document 422",
        id="request-model-without-422",
    ),
    pytest.param(
        make_route(responses={200: ItemOut, **errors(500)}),
        [],
        "status 500 has no response description",
        id="status-without-description",
    ),
    pytest.param(
        make_route(responses={200: ItemOut, 409: ItemOut}),
        [],
        "an error response must be ErrorResponse",
        id="error-with-another-model",
    ),
    pytest.param(
        make_route(responses={200: ItemOut, 409: None}),
        [],
        "an error response must be ErrorResponse",
        id="error-without-body",
    ),
    pytest.param(
        make_route(responses={200: cast(Any, str)}),
        [],
        "a success response must be a model, Binary or None",
        id="success-with-a-plain-type",
    ),
    pytest.param(
        make_route(responses={201: None}),
        [],
        "a response without a body must be 204",
        id="no-body-on-201",
    ),
    pytest.param(
        make_route(**MULTIPART, responses={201: ItemOut, **errors(403, 415, 422)}),
        [],
        "multipart route must document 413",
        id="multipart-without-413",
    ),
    pytest.param(
        make_route(**MULTIPART, responses={201: ItemOut, **errors(403, 413, 422)}),
        [],
        "multipart route must document 415",
        id="multipart-without-415",
    ),
    pytest.param(
        make_route(
            path="/items/{item_id}",
            path_params=one_field("other"),
            responses={200: ItemOut, **errors(404, 422)},
        ),
        [],
        "path placeholders must equal the path_params fields",
        id="placeholder-not-a-field",
    ),
    pytest.param(
        make_route(path="/items/{item_id}", responses={200: ItemOut, **errors(404)}),
        [],
        "path placeholders must equal the path_params fields",
        id="placeholder-without-path-params",
    ),
    pytest.param(
        make_route(path_params=ItemPath, responses={200: ItemOut, **errors(404, 422)}),
        [],
        "path placeholders must equal the path_params fields",
        id="path-params-without-placeholder",
    ),
    pytest.param(
        make_route(auth="human", responses={200: ItemOut, **errors(401, 403, 429)}),
        [],
        "a human route names a permission",
        id="human-without-permission",
    ),
    pytest.param(
        make_route(permissions=("items.read",)),
        [],
        "a public route names no permission",
        id="public-with-permission",
    ),
]


@pytest.mark.parametrize(("route", "others", "expected"), BROKEN_ROUTES)
def test_each_invariant_is_detected_on_its_own(
    route: Route, others: list[Route], expected: str
) -> None:
    assert violations(route, others) == [expected]


@pytest.mark.parametrize("name", RESERVED_NAMES)
@pytest.mark.parametrize("slot", ["path_params", "query", "request"])
def test_reserved_top_level_names_are_detected(slot: str, name: str) -> None:
    model = one_field(name)
    if slot == "path_params":
        route = make_route(
            path=f"/items/{{{name}}}",
            path_params=model,
            responses={200: ItemOut, **errors(404, 422)},
        )
    elif slot == "query":
        route = make_route(query=model, responses={200: ItemOut, **errors(422)})
    else:
        route = make_route(
            method="POST", request=model, responses={201: ItemOut, **errors(403, 422)}
        )
    assert violations(route) == [f"{slot} model has the reserved field {name}"]


@pytest.mark.parametrize("alias", ["alias", "validation_alias"])
def test_a_reserved_name_published_as_an_alias_is_detected(alias: str) -> None:
    field = cast(Any, Field)(**{alias: "body"})
    model = create_model("Aliased", renamed=(str, field))
    route = make_route(query=model, responses={200: ItemOut, **errors(422)})
    assert violations(route) == ["query model has the reserved field body"]


def test_a_path_field_is_matched_by_its_alias() -> None:
    model = create_model("AliasedPath", item_id=(str, Field(alias="itemId")))
    responses = {200: ItemOut, **errors(404, 422)}
    assert violations(
        make_route(path="/items/{item_id}", path_params=model, responses=responses)
    ) == ["path placeholders must equal the path_params fields"]
    assert not violations(
        make_route(path="/items/{itemId}", path_params=model, responses=responses)
    )


@pytest.mark.parametrize("status", [200, 201, 202, 204])
def test_none_response_only_for_204(status: int) -> None:
    route = make_route(responses={status: None})
    expected: list[str] = (
        [] if status == 204 else ["a response without a body must be 204"]
    )
    assert violations(route) == expected


def test_legacy_routes_are_the_six_exact_pairs() -> None:
    assert LEGACY_UNMANIFESTED == {
        ("GET", "/api/config"),
        ("POST", "/api/config"),
        ("POST", "/v1/chat/completions"),
        ("POST", "/api/workflows"),
        ("GET", "/api/workflows/{workflow_id}/state"),
        ("POST", "/api/workflows/{workflow_id}/signal"),
    }


def test_legacy_routes_are_disjoint_from_the_manifest() -> None:
    assert not LEGACY_UNMANIFESTED & {(r.method, r.path) for r in ROUTES}


def test_route_is_frozen_and_keyword_only() -> None:
    route = make_route()
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(route, "path", "/other")  # noqa: B010
    with pytest.raises(TypeError):
        Route(*("GET", "/ping"))  # pyrefly: ignore


@pytest.mark.parametrize(
    ("method", "unsafe"),
    [("GET", False), ("POST", True), ("PUT", True), ("PATCH", True), ("DELETE", True)],
)
def test_is_unsafe(method: str, unsafe: bool) -> None:
    assert is_unsafe(make_route(method=method)) is unsafe


def test_routes_by_domain_groups_in_order() -> None:
    first = make_route(operation_id="a", domain="identity")
    second = make_route(operation_id="b", domain="usage")
    third = make_route(operation_id="c", domain="identity")
    assert routes_by_domain([first, second, third]) == {
        "identity": (first, third),
        "usage": (second,),
    }
    assert routes_by_domain([]) == {}


# Names


def _defined_models_and_enums() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for info in pkgutil.walk_packages(contracts.__path__, prefix="contracts."):
        module = importlib.import_module(info.name)
        for name, member in vars(module).items():
            if (
                inspect.isclass(member)
                and issubclass(member, (BaseModel, Enum))
                and member.__module__ == module.__name__
            ):
                found.append((module.__name__, name))
    return found


def test_model_names_are_unique_across_the_package_ignoring_case() -> None:
    models = _defined_models_and_enums()
    assert ("contracts.conventions", "ErrorCode") in models
    assert ("contracts.conventions", "ErrorResponse") in models
    assert ("contracts.definitions", "LogicalModelDefinition") in models
    counts = Counter(name.lower() for _, name in models)
    clashes = sorted(
        f"{module}.{name}" for module, name in models if counts[name.lower()] > 1
    )
    assert clashes == []


# Conventions


def test_error_response_rejects_unknown_code() -> None:
    with pytest.raises(ValidationError):
        ErrorResponse.model_validate({"detail": "x", "code": "teapot"})
    assert ErrorResponse(detail="x", code=ErrorCode.gone).code is ErrorCode.gone
    assert ErrorResponse.model_validate({"detail": "x", "code": "gone"}).code == "gone"


def test_error_response_limits_the_detail_and_forbids_extra_fields() -> None:
    ErrorResponse(detail="x" * 500, code=ErrorCode.gone)
    with pytest.raises(ValidationError):
        ErrorResponse(detail="x" * 501, code=ErrorCode.gone)
    with pytest.raises(ValidationError):
        ErrorResponse.model_validate({"detail": "x", "code": "gone", "extra": 1})
    with pytest.raises(ValidationError):
        ErrorResponse.model_validate({"detail": "x"})


def test_error_status_mapping_total() -> None:
    assert set(ERROR_STATUS) == set(ErrorCode)
    assert dict(ERROR_STATUS) == {
        "bad_request": 400,
        "unauthenticated": 401,
        "identity_not_registered": 403,
        "forbidden": 403,
        "csrf_failed": 403,
        "not_found": 404,
        "conflict": 409,
        "gone": 410,
        "payload_too_large": 413,
        "unsupported_media_type": 415,
        "validation_failed": 422,
        "rate_limited": 429,
        "not_implemented": 501,
        "unavailable": 503,
    }


def test_status_fallback_inverse() -> None:
    assert set(STATUS_FALLBACK_CODE) == set(ERROR_STATUS.values())
    for status, code in STATUS_FALLBACK_CODE.items():
        assert ERROR_STATUS[code] == status
    assert STATUS_FALLBACK_CODE[403] is ErrorCode.forbidden
    assert STATUS_FALLBACK_CODE[400] is ErrorCode.bad_request


def test_status_mappings_are_read_only() -> None:
    with pytest.raises(TypeError):
        cast(Any, ERROR_STATUS)[ErrorCode.gone] = 500
    with pytest.raises(TypeError):
        cast(Any, STATUS_FALLBACK_CODE)[500] = ErrorCode.gone


def test_constants() -> None:
    assert (CSRF_HEADER, CSRF_VALUE) == ("X-Platform-CSRF", "1")
    assert re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", CONTRACT_VERSION)


@pytest.mark.parametrize("model", [ErrorResponse, PageQuery, ApiHealthResponse])
def test_convention_models_are_frozen_and_forbid_extra_fields(
    model: type[BaseModel],
) -> None:
    assert model.model_config.get("frozen") is True
    assert model.model_config.get("extra") == "forbid"


def test_page_query_defaults_and_limits() -> None:
    assert PageQuery().model_dump() == {"cursor": None, "limit": 50}
    assert PageQuery(cursor="abc", limit=200).limit == 200
    assert PageQuery(limit=1).limit == 1
    for limit in (0, 201):
        with pytest.raises(ValidationError):
            PageQuery.model_validate({"limit": limit})


def test_api_health_response_status_is_required_and_only_ok() -> None:
    assert ApiHealthResponse(status="ok").status == "ok"
    with pytest.raises(ValidationError):
        ApiHealthResponse.model_validate({})
    with pytest.raises(ValidationError):
        ApiHealthResponse.model_validate({"status": "down"})


# format_validation_detail

SENTINEL = "SENTINEL-7f3a"


def accepted(detail: str) -> str:
    return ErrorResponse(detail=detail, code=ErrorCode.validation_failed).detail


def error(
    type_: str, loc: Sequence[int | str], msg: str, **extra: Any
) -> dict[str, Any]:
    return {"type": type_, "loc": tuple(loc), "msg": msg, **extra}


def served(item: Mapping[str, Any], part: str = "body") -> dict[str, Any]:
    return {**item, "loc": (part, *item["loc"])}


@pytest.mark.parametrize(
    ("fastapi_loc", "bare_loc", "type_", "msg", "expected"),
    [
        (
            ("path", "item_id"),
            ("item_id",),
            "uuid_parsing",
            "Input should be a valid UUID, invalid character: found `x` at 1",
            "item_id: Input should be a valid UUID",
        ),
        (
            ("query", "limit"),
            ("limit",),
            "greater_than_equal",
            "Input should be greater than or equal to 1",
            "limit: Input should be greater than or equal to 1",
        ),
        (
            ("body", "name"),
            ("name",),
            "string_too_short",
            "String should have at least 1 character",
            "name: String should have at least 1 character",
        ),
        (
            ("body", "items", 3, "name"),
            ("items", 3, "name"),
            "missing",
            "Field required",
            "items.3.name: Field required",
        ),
        (
            ("header", "x_trace"),
            ("x_trace",),
            "missing",
            "Field required",
            "x_trace: Field required",
        ),
        (
            ("query",),
            (),
            "value_error",
            "Value error, from must not be after to",
            "Value error, from must not be after to",
        ),
    ],
)
def test_served_and_bare_errors_give_equal_text(
    fastapi_loc: tuple[int | str, ...],
    bare_loc: tuple[int | str, ...],
    type_: str,
    msg: str,
    expected: str,
) -> None:
    assert format_validation_detail([error(type_, fastapi_loc, msg)]) == expected
    assert format_validation_detail([error(type_, bare_loc, msg)]) == expected


@pytest.mark.parametrize(
    ("loc", "expected"),
    [
        (("query", "header"), "header: Field required"),
        (("query", "query"), "query: Field required"),
    ],
)
def test_only_the_first_transport_element_is_dropped(
    loc: tuple[str, ...], expected: str
) -> None:
    assert format_validation_detail([error("missing", loc, "Field required")]) == (
        expected
    )


@pytest.mark.parametrize(
    ("loc", "expected"),
    [
        (("body", "a b"), "<field>: m"),
        (("body", "1a"), "<field>: m"),
        (("body", "a.b"), "<field>: m"),
        (("body", "\N{LATIN SMALL LETTER E WITH ACUTE}"), "<field>: m"),
        (("body", "a" * 64), "a" * 64 + ": m"),
        (("body", "a" * 65), "<field>: m"),
        (("body", "_ok1"), "_ok1: m"),
        (("body", "pets", 0, "bad name", 2), "pets.0.<field>.2: m"),
    ],
)
def test_location_segments_that_are_not_identifiers_become_placeholders(
    loc: tuple[int | str, ...], expected: str
) -> None:
    assert format_validation_detail([error("value_error", loc, "m")]) == expected


@pytest.mark.parametrize(
    ("type_", "loc", "msg", "expected"),
    [
        (
            "extra_forbidden",
            ("body", "pet", "bogus"),
            "Extra inputs are not permitted",
            "pet.<unknown field>: Extra inputs are not permitted",
        ),
        (
            "literal_error",
            ("body", "keyed", "bogus", "[key]"),
            "Input should be 'a'",
            "keyed.<key>: Input should be 'a'",
        ),
        (
            "int_parsing",
            ("body", "counts", "has space"),
            "Input should be a valid integer",
            "counts.<field>: Input should be a valid integer",
        ),
    ],
)
def test_unknown_fields_and_mapping_keys_never_appear(
    type_: str, loc: tuple[str, ...], msg: str, expected: str
) -> None:
    assert format_validation_detail([error(type_, loc, msg)]) == expected


def test_a_json_syntax_error_shows_no_character_offset() -> None:
    item = error("json_invalid", ("body", 12), "JSON decode error")
    assert format_validation_detail([item]) == "JSON decode error"
    field = error("json_invalid", ("body", "config"), "Invalid JSON")
    assert format_validation_detail([field]) == "config: Invalid JSON"


@pytest.mark.parametrize("type_", [ByteSize, ImportString])
def test_messages_that_quote_the_input_are_replaced(type_: Any) -> None:
    with pytest.raises(ValidationError) as caught:
        TypeAdapter(type_).validate_python("12hunter")
    items = caught.value.errors()
    assert "hunter" in items[0]["msg"]
    assert "hunter" not in accepted(format_validation_detail(items))


def test_fixed_messages_replace_text_that_echoes_the_input() -> None:
    items = [
        error(
            "uuid_parsing",
            ("path", "item_id"),
            f"Input should be a valid UUID, invalid character: found `{SENTINEL}`",
            input=SENTINEL,
            ctx={"error": SENTINEL},
        ),
        error(
            "union_tag_invalid",
            ("body", "pet"),
            f"Input tag '{SENTINEL}' found using 'kind' does not match any of the "
            "expected tags: 'cat', 'dog'",
            input={"kind": SENTINEL},
            ctx={"discriminator": "'kind'", "tag": SENTINEL, "expected_tags": "'cat'"},
        ),
    ]
    assert format_validation_detail(items) == (
        "item_id: Input should be a valid UUID; "
        "pet: Input tag does not match any of the expected tags"
    )


def test_model_errors_read_the_same_whether_served_or_bare() -> None:
    bare = error(
        "model_type", ("pet",), "Input should be a valid dictionary or instance of Cat"
    )
    served_by_fastapi = error(
        "model_attributes_type",
        ("body", "pet"),
        "Input should be a valid dictionary or object to extract fields from",
    )
    expected = "pet: Input should be an object"
    assert format_validation_detail([bare]) == expected
    assert format_validation_detail([served_by_fastapi]) == expected


def test_at_most_five_errors_are_formatted() -> None:
    items = [error("missing", ("body", "field"), f"error {i}") for i in range(7)]
    expected = "; ".join(f"field: error {i}" for i in range(5))
    assert format_validation_detail(items) == expected
    assert format_validation_detail(items[:2]) == "field: error 0; field: error 1"


def test_a_long_message_is_cut_to_the_detail_limit() -> None:
    detail = format_validation_detail(
        [error("value_error", ("body", "field"), "x" * 10_000)]
    )
    assert detail == "field: " + "x" * 490 + "..."
    accepted(detail)


def test_the_joined_detail_is_cut_to_the_detail_limit() -> None:
    items = [error("value_error", ("body", "field"), "y" * 480) for _ in range(5)]
    detail = format_validation_detail(items)
    assert len(detail) == 500
    assert detail.startswith("field: " + "y" * 480 + "; field: ")
    assert detail.endswith("y...")
    accepted(detail)


def test_a_detail_of_exactly_the_limit_is_not_cut() -> None:
    detail = format_validation_detail(
        [error("value_error", ("body", "field"), "z" * 493)]
    )
    assert detail == "field: " + "z" * 493
    assert len(detail) == 500


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("a\x1b[31mb", "f: a [31mb"),
        ("a\x00b", "f: a b"),
        ("a\r\nb", "f: a b"),
        ("a\tb", "f: a b"),
        ("a\N{RIGHT-TO-LEFT OVERRIDE}b", "f: a b"),
        ("a\N{LINE SEPARATOR}b", "f: a b"),
        ("a\N{ZERO WIDTH SPACE}b", "f: a b"),
        ("a   b", "f: a b"),
        (
            "caf\N{LATIN SMALL LETTER E WITH ACUTE}",
            "f: caf\N{LATIN SMALL LETTER E WITH ACUTE}",
        ),
    ],
)
def test_control_and_bidirectional_characters_become_single_spaces(
    message: str, expected: str
) -> None:
    detail = format_validation_detail([error("value_error", ("f",), message)])
    assert detail == expected
    accepted(detail)


@pytest.mark.parametrize(
    "message",
    [
        "Value error, a stdio transport sets command and not url",
        "Value error, a workflow needs at least one deployment",
        "Value error, query_params needs api_base",
        "Value error, item 2 repeats an earlier item",
        "String should have at least 1 character",
    ],
)
def test_messages_that_are_not_guards_are_not_cut(message: str) -> None:
    assert format_validation_detail([error("value_error", ("f",), message)]) == (
        f"f: {message}"
    )


def test_a_guard_message_is_cut_at_its_location_across_newlines() -> None:
    items = [
        error(
            "assertion_error",
            ("f",),
            f"Assertion failed, forbidden secret-like key at {SENTINEL}\nsecond line",
        ),
        error(
            "value_error",
            (),
            f"Value error, secret-shaped value at {SENTINEL}\n{SENTINEL}",
        ),
    ]
    assert format_validation_detail(items) == (
        "f: Assertion failed, forbidden secret-like key; "
        "Value error, secret-shaped value"
    )


# The guards of contracts.definitions append caller-supplied keys after " at ".


class Wrapper(BaseModel):
    data: JsonPassthrough


class Holder(DefinitionModel):
    note: str = ""
    meta: JsonPassthrough = Field(default_factory=dict)


def _transport(extra: dict[str, Any]) -> object:
    return IntegrationTransport.model_validate(
        {"kind": "http", "url": "https://a.example", **extra}
    )


def _wrapped(data: dict[str, Any]) -> object:
    return Wrapper.model_validate({"data": data})


def _held(meta: dict[str, Any]) -> object:
    return Holder.model_validate({"meta": meta})


GUARD_KEY = "forbidden secret-like key"
GUARD_CASES: list[tuple[str, Callable[[], object], str, str, bool]] = [
    (
        "passthrough-key",
        lambda: _wrapped({f"{SENTINEL}_token": 1}),
        "data",
        GUARD_KEY,
        True,
    ),
    (
        "passthrough-nested-key",
        lambda: _wrapped({"a": [{f"{SENTINEL}_secret": 1}]}),
        "data",
        GUARD_KEY,
        True,
    ),
    (
        "passthrough-key-with-newline",
        lambda: _wrapped({f"{SENTINEL}\n_token": 1}),
        "data",
        GUARD_KEY,
        True,
    ),
    (
        "passthrough-userinfo",
        lambda: _wrapped({SENTINEL: "https://u:p@h.example/"}),
        "data",
        "URL userinfo is not allowed",
        True,
    ),
    (
        "passthrough-non-finite",
        lambda: _wrapped({SENTINEL: float("inf")}),
        "data",
        "non-finite number",
        True,
    ),
    (
        "transport-query-param",
        lambda: _transport({"query_params": {f"{SENTINEL}_sig": "x"}}),
        "query_params",
        GUARD_KEY,
        True,
    ),
    (
        "transport-unknown-key",
        lambda: _transport({f"{SENTINEL}_token": 1}),
        "",
        GUARD_KEY,
        True,
    ),
    (
        "definition-secret-value",
        lambda: _held({SENTINEL: "ghp_" + "a" * 40}),
        "",
        "secret-shaped value",
        True,
    ),
    (
        "definition-invalid-value",
        lambda: _held({SENTINEL: "a\x00"}),
        "",
        "invalid character",
        True,
    ),
    (
        "definition-invalid-key",
        lambda: _held({f"{SENTINEL}\x00": 1}),
        "",
        "invalid character in a key",
        False,
    ),
]


def _raised(build: Callable[[], object]) -> list[dict[str, Any]]:
    with pytest.raises(ValidationError) as caught:
        build()
    return [dict(item) for item in caught.value.errors()]


@pytest.mark.parametrize(
    ("build", "location", "phrase", "echoes"),
    [case[1:] for case in GUARD_CASES],
    ids=[case[0] for case in GUARD_CASES],
)
def test_guard_messages_of_the_definition_types_never_show_the_key(
    build: Callable[[], object], location: str, phrase: str, echoes: bool
) -> None:
    raised = _raised(build)
    assert len(raised) == 1
    assert raised[0]["msg"].startswith(f"Value error, {phrase} at ")
    assert (SENTINEL in raised[0]["msg"]) is echoes
    expected = (
        f"{location}: Value error, {phrase}" if location else (f"Value error, {phrase}")
    )
    assert format_validation_detail(raised) == expected
    assert format_validation_detail([served(raised[0])]) == (
        f"{location}: Value error, {phrase}" if location else f"Value error, {phrase}"
    )
    accepted(expected)


def test_every_guard_phrase_in_the_definitions_module_is_covered() -> None:
    source = inspect.getsource(contracts.definitions)
    in_source = set(re.findall(r'raise ValueError\(f"([^"{]+) at \{', source))
    assert in_source == {case[3] for case in GUARD_CASES}


# Real Pydantic errors


class Cat(BaseModel):
    kind: Literal["cat"]


class Dog(BaseModel):
    kind: Literal["dog"]


class Pets(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_id: UUID | None = None
    pet: Annotated[Cat | Dog, Field(discriminator="kind")] | None = None
    keyed: dict[Literal["a", "b"], int] = {}


SENTINELS = ["SENTINEL_7f3a", "SENTINEL-7f3a with spaces"]


def _uuid(s: str) -> dict[str, Any]:
    return {"item_id": s}


def _unknown_field(s: str) -> dict[str, Any]:
    return {s: 1}


def _union_tag(s: str) -> dict[str, Any]:
    return {"pet": {"kind": s}}


def _mapping_key(s: str) -> dict[str, Any]:
    return {"keyed": {s: 1}}


ECHOING_PAYLOADS = [
    pytest.param(_uuid, "item_id: Input should be a valid UUID", id="uuid"),
    pytest.param(
        _unknown_field,
        "<unknown field>: Extra inputs are not permitted",
        id="unknown-field",
    ),
    pytest.param(
        _union_tag,
        "pet: Input tag does not match any of the expected tags",
        id="union-tag",
    ),
    pytest.param(
        _mapping_key, "keyed.<key>: Input should be 'a' or 'b'", id="mapping-key"
    ),
]


@pytest.mark.parametrize("sentinel", SENTINELS)
@pytest.mark.parametrize(("payload", "expected"), ECHOING_PAYLOADS)
def test_real_pydantic_errors_never_carry_the_submitted_text(
    payload: Callable[[str], dict[str, Any]], expected: str, sentinel: str
) -> None:
    raised = _raised(lambda: Pets.model_validate(payload(sentinel)))
    assert sentinel in repr(raised)
    assert format_validation_detail(raised) == expected
    assert format_validation_detail([served(item) for item in raised]) == expected
    accepted(expected)


class Owner(BaseModel):
    pet: Cat


@pytest.mark.parametrize(
    ("from_attributes", "type_"),
    [(False, "model_type"), (True, "model_attributes_type")],
)
def test_a_value_that_is_not_an_object_never_names_the_model_class(
    from_attributes: bool, type_: str
) -> None:
    raised = _raised(
        lambda: Owner.model_validate({"pet": "x"}, from_attributes=from_attributes)
    )
    assert [item["type"] for item in raised] == [type_]
    assert format_validation_detail(raised) == "pet: Input should be an object"
    assert format_validation_detail([served(item) for item in raised]) == (
        "pet: Input should be an object"
    )

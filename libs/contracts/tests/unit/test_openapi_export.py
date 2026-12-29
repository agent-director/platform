"""Tests for the OpenAPI assembler, the exporter and the committed snapshots."""

import json
from collections.abc import Iterator, Mapping
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Generic, Literal, TypeVar
from uuid import UUID

import pytest
from jsonschema import Draft202012Validator
from openapi_spec_validator import validate
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    TypeAdapter,
    create_model,
)

from contracts import export_api
from contracts.conventions import (
    CONTRACT_VERSION,
    ApiHealthResponse,
    ErrorResponse,
    PageQuery,
)
from contracts.definitions import LogicalModelDefinition, Slug
from contracts.export_api import (
    DOCUMENT_NAME,
    EXAMPLES_INDEX_NAME,
    OPENAPI_DIR,
    SCHEMA_DIALECT,
    example_files,
    main,
    path_error_examples,
    render,
)
from contracts.manifest import ROUTES, Binary, Route
from contracts.openapi import (
    SCHEMA_REF_PREFIX,
    ContractError,
    build_openapi,
    example_is_exempt,
    map_references,
    resolve_examples,
    schema_names,
)
from contracts.uids import (
    CUID2_BODY_PATTERN,
    FIRST_PARTY_PREFIXES,
    ProjectId,
    UserId,
    id_pattern,
)

# Throwaway models and routes

NO_ITEMS: list[Any] = []


class Colour(StrEnum):
    red = "red"
    blue = "blue"


class Item(BaseModel):
    item_id: UUID
    colour: Colour


class ItemPage(BaseModel):
    items: list[Item]
    next_cursor: str | None


class ItemPath(BaseModel):
    item_id: UUID
    group_id: UUID


class ItemPathWithRule(ItemPath):
    model_config = ConfigDict(json_schema_extra={"x-constraints": ["path rule"]})


class ThingPath(BaseModel):
    item_id: UUID


class ItemQuery(PageQuery):
    model_config = ConfigDict(
        json_schema_extra={"x-constraints": ["query rule", "shared rule"]}
    )

    owner: UUID | None = None
    colour: Colour | None = None
    tags: list[str] = Field(default=NO_ITEMS)


class ItemBody(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={"x-constraints": ["body rule", "shared rule"]}
    )

    name: str


class Cat(BaseModel):
    kind: Literal["cat"]


class Dog(BaseModel):
    kind: Literal["dog"]


class Node(BaseModel):
    label: str
    children: list["Node"] = []


class Tree(BaseModel):
    root: Node
    pet: Annotated[Cat | Dog, Field(discriminator="kind")]
    by_colour: dict[Colour, int]
    payload: JsonValue
    colour: Colour


class Upload(BaseModel):
    name: str
    note: str | None = None


class Created(BaseModel):
    upload_id: UUID


class DefinitionRequest(BaseModel):
    definition: LogicalModelDefinition


def errors(*statuses: int) -> dict[int, type[ErrorResponse]]:
    return dict.fromkeys(statuses, ErrorResponse)


def route(**overrides: Any) -> Route:
    values: dict[str, Any] = {
        "method": "GET",
        "path": "/things",
        "operation_id": "listThings",
        "domain": "catalog",
        "summary": "List things",
        "auth": "human",
        "permissions": ("things.read",),
        "responses": {200: Created, **errors(401, 403, 429)},
        "status": "planned",
        "roadmap_entry": "1.2",
    }
    values.update(overrides)
    return Route(**values)


PAGED = route(
    constraints=("route rule", "shared rule"),
    path="/groups/{group_id}/items/{item_id}/things",
    path_params=ItemPathWithRule,
    query=ItemQuery,
    responses={200: ItemPage, **errors(401, 403, 404, 422, 429)},
)
THROWAWAY_ROUTES = [
    PAGED,
    route(
        method="POST",
        path="/trees",
        operation_id="createTree",
        request=ItemBody,
        responses={201: Tree, **errors(401, 403, 422, 429)},
    ),
    route(
        method="POST",
        path="/uploads",
        operation_id="createUpload",
        request=Upload,
        request_media_type="multipart/form-data",
        responses={201: Created, **errors(401, 403, 413, 415, 422, 429)},
    ),
    route(
        path="/downloads",
        operation_id="download",
        responses={200: Binary, **errors(401, 403, 429)},
    ),
    route(
        method="DELETE",
        path="/things/{item_id}",
        operation_id="deleteThing",
        path_params=ThingPath,
        responses={204: None, **errors(401, 403, 404, 422, 429)},
        status="implemented",
        roadmap_entry="1.3",
    ),
    route(
        method="PUT",
        path="/models",
        operation_id="putModel",
        domain="usage",
        permissions=("models.write", "models.admin"),
        constraints=("only an admin may set the cache flag",),
        request=DefinitionRequest,
        responses={200: Created, **errors(401, 403, 422, 429)},
    ),
    route(
        path="/health",
        operation_id="getHealth",
        domain="health",
        auth="public",
        permissions=(),
        responses={200: ApiHealthResponse},
        status="implemented",
        roadmap_entry="0.x",
    ),
]


@pytest.fixture(scope="module")
def throwaway() -> dict[str, Any]:
    return build_openapi(THROWAWAY_ROUTES)


@pytest.fixture(params=["manifest", "throwaway", "empty"])
def document(
    request: pytest.FixtureRequest, throwaway: dict[str, Any]
) -> dict[str, Any]:
    if request.param == "manifest":
        return build_openapi()
    if request.param == "empty":
        return build_openapi([])
    return throwaway


def operations(doc: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    for path, item in doc["paths"].items():
        for method, found in item.items():
            yield path, method, found


def operation(doc: dict[str, Any], operation_id: str) -> dict[str, Any]:
    (found,) = [op for _, _, op in operations(doc) if op["operationId"] == operation_id]
    return found


def references(node: object) -> list[str]:
    found: list[str] = []

    def collect(ref: str) -> str:
        found.append(ref)
        return ref

    map_references(node, collect)
    return found


def parameter(op: dict[str, Any], name: str) -> dict[str, Any]:
    (found,) = [p for p in op["parameters"] if p["name"] == name]
    return found


def allows_null(node: object) -> bool:
    if isinstance(node, dict):
        kind = node.get("type")
        if kind == "null" or (isinstance(kind, list) and "null" in kind):
            return True
        return any(allows_null(value) for value in node.values())
    if isinstance(node, list):
        return any(allows_null(value) for value in node)
    return False


# The document


def test_document_validates(document: dict[str, Any]) -> None:
    assert all(ref.startswith("#/") for ref in references(document))
    validate(document)


def test_no_input_output_suffix(document: dict[str, Any]) -> None:
    names = document["components"]["schemas"]
    assert not [name for name in names if name.endswith(("-Input", "-Output"))]


def test_every_component_is_reachable_and_every_reference_resolves(
    document: dict[str, Any],
) -> None:
    components = document["components"]["schemas"]
    reached: set[str] = set()
    pending = schema_names(document["paths"])
    while pending:
        name = pending.pop()
        assert name in components, name
        if name not in reached:
            reached.add(name)
            pending |= schema_names(components[name])
    assert reached == set(components)


def test_the_manifest_document_describes_health() -> None:
    doc = build_openapi()
    assert doc["openapi"] == "3.1.0"
    assert doc["info"]["version"] == CONTRACT_VERSION
    health = doc["paths"]["/health"]["get"]
    assert health["operationId"] == "getHealth"
    assert health["tags"] == ["health"]
    assert health["x-auth"] == "public"
    assert "parameters" not in health
    assert "ApiHealthResponse" in doc["components"]["schemas"]


def _formats(node: object) -> set[str]:
    if isinstance(node, dict):
        own = {node["format"]} if isinstance(node.get("format"), str) else set()
        return own.union(*(_formats(value) for value in node.values()))
    if isinstance(node, list):
        return set().union(*(_formats(value) for value in node))
    return set()


def test_no_uuid_in_manifest_document(throwaway: dict[str, Any]) -> None:
    # Ids are prefixed text. The throwaway document proves that a UUID is found.
    assert "uuid" in _formats(throwaway)
    assert "uuid" not in _formats(build_openapi())


def _patterns(node: object) -> set[str]:
    if isinstance(node, dict):
        own = {node["pattern"]} if isinstance(node.get("pattern"), str) else set()
        return own.union(*(_patterns(value) for value in node.values()))
    if isinstance(node, list):
        return set().union(*(_patterns(value) for value in node))
    return set()


def test_an_id_is_recognised_by_the_end_of_its_pattern() -> None:
    # apps/ui/scripts/merge-pacts.mjs tells an id, which verifies by its shape, from
    # a slug, which must be equal, by this ending. test_module_boundaries.py compares
    # the script's copy of it.
    ending = f"-{CUID2_BODY_PATTERN}$"
    found = _patterns(build_openapi())
    ids = found & {id_pattern(prefix) for prefix in FIRST_PARTY_PREFIXES.values()}
    assert id_pattern("project") in ids
    assert {pattern for pattern in found if pattern.endswith(ending)} == ids
    slug = TypeAdapter(Slug).json_schema()["pattern"]
    assert slug in found
    assert not slug.endswith(ending)


def test_one_path_holds_every_method_of_its_routes() -> None:
    doc = build_openapi(
        [
            route(),
            route(
                method="POST",
                operation_id="createThing",
                request=ItemBody,
                responses={201: Created, **errors(401, 403, 422, 429)},
            ),
        ]
    )
    assert list(doc["paths"]) == ["/things"]
    assert {
        method: found["operationId"]
        for method, found in doc["paths"]["/things"].items()
    } == {"get": "listThings", "post": "createThing"}
    validate(doc)


def test_there_is_no_security_or_server_entry(throwaway: dict[str, Any]) -> None:
    assert "security" not in throwaway
    assert "servers" not in throwaway
    assert "securitySchemes" not in throwaway["components"]
    assert not any("security" in op for _, _, op in operations(throwaway))


def test_the_description_says_that_responses_can_grow() -> None:
    text = build_openapi([])["info"]["description"]
    assert text.endswith(
        "A response can gain optional fields within a major version, so a client "
        "ignores fields that it does not know. `additionalProperties: false` on a "
        "response describes this version only."
    )


def test_the_description_states_the_ingress_model(throwaway: dict[str, Any]) -> None:
    text = throwaway["info"]["description"]
    for phrase in ("x-auth", "x-permissions", "x-constraints", "planned", "credential"):
        assert phrase in text
    for internal in (
        "Tailscale",
        "Caddy",
        "mTLS",
        "localhost",
        "127.0.0.1",
        "X-Forwarded",
    ):
        assert internal not in text


# Operations


def test_operation_extensions_come_from_the_route(throwaway: dict[str, Any]) -> None:
    paged = operation(throwaway, "listThings")
    assert paged["tags"] == ["catalog"]
    assert paged["summary"] == "List things"
    assert (paged["x-auth"], paged["x-status"]) == ("human", "planned")
    assert (paged["x-permissions"], paged["x-roadmap-entry"]) == (
        ["things.read"],
        "1.2",
    )

    health = operation(throwaway, "getHealth")
    assert health["tags"] == ["health"]
    assert (health["x-auth"], health["x-permissions"], health["x-constraints"]) == (
        "public",
        [],
        [],
    )
    assert (health["x-status"], health["x-roadmap-entry"]) == ("implemented", "0.x")

    model = operation(throwaway, "putModel")
    assert model["x-permissions"] == ["models.write", "models.admin"]
    assert model["x-constraints"] == ["only an admin may set the cache flag"]


def test_response_descriptions_are_fixed_text(throwaway: dict[str, Any]) -> None:
    responses = operation(throwaway, "listThings")["responses"]
    assert responses["404"]["description"] == (
        "The resource does not exist or is not visible to the caller."
    )
    forbidden = responses["403"]["description"]
    for phrase in ("permission", "registered", "CSRF"):
        assert phrase in forbidden
    for _, _, found in operations(throwaway):
        for response in found["responses"].values():
            assert response["description"].strip()


def test_error_responses_use_the_error_envelope(throwaway: dict[str, Any]) -> None:
    for _, _, found in operations(throwaway):
        for status, response in found["responses"].items():
            if status[0] != "2":
                assert response["content"] == {
                    "application/json": {
                        "schema": {"$ref": f"{SCHEMA_REF_PREFIX}ErrorResponse"}
                    }
                }


def test_a_response_without_a_body_has_no_content(throwaway: dict[str, Any]) -> None:
    response = operation(throwaway, "deleteThing")["responses"]["204"]
    assert "content" not in response


def test_a_binary_response_is_an_octet_stream(throwaway: dict[str, Any]) -> None:
    response = operation(throwaway, "download")["responses"]["200"]
    assert response["content"] == {
        "application/octet-stream": {
            "schema": {"type": "string", "contentMediaType": "application/octet-stream"}
        }
    }


def test_request_bodies_use_the_declared_media_type(throwaway: dict[str, Any]) -> None:
    assert operation(throwaway, "createUpload")["requestBody"] == {
        "required": True,
        "content": {
            "multipart/form-data": {"schema": {"$ref": f"{SCHEMA_REF_PREFIX}Upload"}}
        },
    }
    assert operation(throwaway, "createTree")["requestBody"] == {
        "required": True,
        "content": {
            "application/json": {"schema": {"$ref": f"{SCHEMA_REF_PREFIX}ItemBody"}}
        },
    }
    assert "requestBody" not in operation(throwaway, "listThings")


def test_the_shapes_of_later_routes_become_components(
    throwaway: dict[str, Any],
) -> None:
    components = throwaway["components"]["schemas"]
    assert {
        "Cat",
        "Dog",
        "Node",
        "JsonValue",
        "Colour",
        "LogicalModelDefinition",
        "ModelDeployment",
        "ErrorCode",
        "ErrorResponse",
    } <= set(components)
    pet = components["Tree"]["properties"]["pet"]
    assert pet["discriminator"]["mapping"] == {
        "cat": f"{SCHEMA_REF_PREFIX}Cat",
        "dog": f"{SCHEMA_REF_PREFIX}Dog",
    }
    assert components["Tree"]["properties"]["by_colour"]["propertyNames"] == {
        "$ref": f"{SCHEMA_REF_PREFIX}Colour"
    }


# Parameters


def test_path_and_query_models_become_parameters_not_components(
    throwaway: dict[str, Any],
) -> None:
    components = set(throwaway["components"]["schemas"])
    assert not components & {"ItemQuery", "ItemPath", "ItemPathWithRule", "PageQuery"}
    assert not components & {"ThingPath"}
    assert "Colour" in components
    assert parameter(operation(throwaway, "listThings"), "colour")["schema"] == {
        "$ref": f"{SCHEMA_REF_PREFIX}Colour"
    }


def test_parameters_follow_the_path_then_the_query_fields(
    throwaway: dict[str, Any],
) -> None:
    paged = operation(throwaway, "listThings")
    assert [(p["in"], p["name"]) for p in paged["parameters"]] == [
        ("path", "group_id"),
        ("path", "item_id"),
        ("query", "cursor"),
        ("query", "limit"),
        ("query", "owner"),
        ("query", "colour"),
        ("query", "tags"),
    ]
    assert all(p["required"] for p in paged["parameters"] if p["in"] == "path")
    assert not any(p["required"] for p in paged["parameters"] if p["in"] == "query")


def test_parameter_schemas(throwaway: dict[str, Any]) -> None:
    paged = operation(throwaway, "listThings")
    expected = {
        "group_id": {"type": "string", "format": "uuid"},
        "item_id": {"type": "string", "format": "uuid"},
        "cursor": {"type": "string"},
        "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
        "owner": {"type": "string", "format": "uuid"},
        "colour": {"$ref": f"{SCHEMA_REF_PREFIX}Colour"},
        "tags": {"type": "array", "items": {"type": "string"}, "default": NO_ITEMS},
    }
    assert {p["name"]: p["schema"] for p in paged["parameters"]} == expected
    assert parameter(paged, "cursor")["description"] == (
        PageQuery.model_fields["cursor"].description
    )
    assert parameter(paged, "limit")["description"] == (
        PageQuery.model_fields["limit"].description
    )
    assert "description" not in parameter(paged, "owner")
    assert "description" not in parameter(paged, "owner")["schema"]


def test_list_parameters_repeat_the_key(throwaway: dict[str, Any]) -> None:
    paged = operation(throwaway, "listThings")
    tags = parameter(paged, "tags")
    assert (tags["style"], tags["explode"]) == ("form", True)
    for other in paged["parameters"]:
        if other["name"] != "tags":
            assert "style" not in other
            assert "explode" not in other


def test_no_parameter_allows_null(throwaway: dict[str, Any]) -> None:
    seen = 0
    for _, _, found in operations(throwaway):
        for item in found.get("parameters", []):
            seen += 1
            assert not allows_null(item["schema"])
            assert "title" not in item["schema"]
    assert seen > 10


ALIASED = Annotated[str, Field(description="ALIAS")]


class Search(BaseModel):
    q: str
    a: ALIASED | None = Field(None, description="FIELD")


def test_an_optional_query_field_keeps_its_own_description() -> None:
    doc = build_openapi(
        [route(query=Search, responses={200: Created, **errors(401, 403, 422, 429)})]
    )
    found = operation(doc, "listThings")
    assert parameter(found, "q")["required"] is True
    optional = parameter(found, "a")
    assert optional["required"] is False
    assert optional["description"] == "FIELD"
    assert optional["schema"] == {"type": "string"}
    assert "anyOf" not in optional["schema"]
    assert "default" not in optional["schema"]
    assert not allows_null(optional["schema"])


class Several(BaseModel):
    value: int | str | None = None


def test_an_optional_query_field_of_several_types_has_no_null_branch() -> None:
    doc = build_openapi(
        [route(query=Several, responses={200: Created, **errors(401, 403, 422, 429)})]
    )
    optional = parameter(operation(doc, "listThings"), "value")
    assert optional["required"] is False
    assert optional["schema"] == {"anyOf": [{"type": "integer"}, {"type": "string"}]}
    assert not allows_null(optional["schema"])


# CSRF header


@pytest.mark.parametrize("method", ["get", "post", "put", "patch", "delete"])
def test_the_csrf_header_is_required_on_unsafe_methods_only(method: str) -> None:
    overrides: dict[str, Any] = {"method": method.upper()}
    if method != "get":
        overrides["responses"] = {200: Created, **errors(401, 403, 429)}
    doc = build_openapi([route(**overrides)])
    found = doc["paths"]["/things"][method]
    headers = [p for p in found.get("parameters", []) if p["in"] == "header"]
    if method == "get":
        assert headers == []
        return
    assert len(headers) == 1
    assert headers[0]["name"] == "X-Platform-CSRF"
    assert headers[0]["required"] is True
    assert headers[0]["schema"] == {"type": "string", "const": "1"}
    assert found["parameters"][-1] is headers[0]


def test_the_csrf_header_follows_the_other_parameters() -> None:
    doc = build_openapi(
        [
            route(
                method="PATCH",
                path="/things/{item_id}",
                path_params=ThingPath,
                query=Search,
                request=ItemBody,
                responses={200: Created, **errors(401, 403, 404, 422, 429)},
            )
        ]
    )
    found = operation(doc, "listThings")
    assert [(p["in"], p["name"]) for p in found["parameters"]] == [
        ("path", "item_id"),
        ("query", "q"),
        ("query", "a"),
        ("header", "X-Platform-CSRF"),
    ]


def test_the_csrf_header_appears_once_on_every_unsafe_operation(
    throwaway: dict[str, Any],
) -> None:
    for _, method, found in operations(throwaway):
        names = [p["name"] for p in found.get("parameters", [])]
        assert (names.count("X-Platform-CSRF") == 1) is (method != "get")


# Constraints


class PathRules(BaseModel):
    model_config = ConfigDict(json_schema_extra={"x-constraints": ["p", "dup"]})

    item_id: UUID


class QueryRules(BaseModel):
    model_config = ConfigDict(json_schema_extra={"x-constraints": ["q"]})

    n: int = 1


class BodyRules(BaseModel):
    model_config = ConfigDict(json_schema_extra={"x-constraints": ["b", "dup"]})

    name: str


def test_route_and_model_constraints_merge_in_order_without_repeats() -> None:
    doc = build_openapi(
        [
            route(
                method="PATCH",
                path="/things/{item_id}",
                constraints=("r", "dup"),
                path_params=PathRules,
                query=QueryRules,
                request=BodyRules,
                responses={200: Created, **errors(401, 403, 404, 422, 429)},
            )
        ]
    )
    assert operation(doc, "listThings")["x-constraints"] == ["r", "dup", "p", "q", "b"]


# Cursor


def test_next_cursor_is_marked_and_nothing_else_is(throwaway: dict[str, Any]) -> None:
    marked = [
        (name, prop)
        for name, schema in throwaway["components"]["schemas"].items()
        for prop, value in schema.get("properties", {}).items()
        if "x-cursor" in value
    ]
    assert marked == [("ItemPage", "next_cursor")]
    cursor = throwaway["components"]["schemas"]["ItemPage"]["properties"]["next_cursor"]
    assert cursor["x-cursor"] is True
    assert cursor["description"] == (
        "Pass it as `cursor`, with the same filters, to read the next page. Null on "
        "the last page."
    )
    assert "next_cursor" in throwaway["components"]["schemas"]["ItemPage"]["required"]


def test_a_cursor_query_without_next_cursor_raises() -> None:
    broken = route(
        query=PageQuery, responses={200: Created, **errors(401, 403, 422, 429)}
    )
    with pytest.raises(ContractError, match="listThings"):
        build_openapi([broken])


def test_next_cursor_without_a_cursor_query_raises() -> None:
    broken = route(responses={200: ItemPage, **errors(401, 403, 429)})
    with pytest.raises(ContractError, match="listThings"):
        build_openapi([broken])


def test_a_paged_success_response_among_unpaged_ones_is_accepted() -> None:
    paged = route(
        query=PageQuery,
        responses={200: ItemPage, 201: Created, **errors(401, 403, 422, 429)},
    )
    assert "ItemPage" in build_openapi([paged])["components"]["schemas"]


def test_next_cursor_on_an_error_model_does_not_count() -> None:
    unpaged = route(responses={200: Created, 409: ItemPage})
    assert "ItemPage" in build_openapi([unpaged])["components"]["schemas"]
    broken = route(
        query=PageQuery,
        responses={200: Created, 409: ItemPage, **errors(401, 403, 422, 429)},
    )
    with pytest.raises(ContractError, match="listThings"):
        build_openapi([broken])


# Names


class Split(BaseModel):
    model_config = ConfigDict(json_schema_serialization_defaults_required=True)

    n: int = 0


def test_mode_split_raises() -> None:
    both = route(
        method="POST",
        request=Split,
        responses={201: Split, **errors(401, 403, 422, 429)},
    )
    with pytest.raises(ContractError, match="Split-Input"):
        build_openapi([both])


def test_a_recursive_model_used_in_both_modes_raises() -> None:
    both = route(
        method="POST",
        request=Node,
        responses={201: Node, **errors(401, 403, 422, 429)},
    )
    with pytest.raises(ContractError, match="refers to itself"):
        build_openapi([both])


def test_a_model_with_the_same_schema_in_both_modes_is_accepted() -> None:
    both = route(
        method="POST",
        request=Upload,
        responses={201: Upload, **errors(401, 403, 422, 429)},
    )
    assert "Upload" in build_openapi([both])["components"]["schemas"]


def test_two_classes_with_one_name_raise() -> None:
    first = create_model("Clash", a=(int, ...), __module__="alpha")
    second = create_model("Clash", b=(int, ...), __module__="beta")
    clash = route(responses={200: first, 201: second})
    with pytest.raises(ContractError, match="alpha__Clash"):
        build_openapi([clash])


def test_a_generic_model_raises() -> None:
    kind = TypeVar("kind")

    class Box(BaseModel, Generic[kind]):
        value: kind

    with pytest.raises(ContractError, match="Box_int_"):
        build_openapi([route(responses={200: Box[int]})])


# map_references and schema_names


def test_map_references_changes_refs_and_discriminator_mappings_on_a_copy() -> None:
    node = {
        "a": [{"$ref": "#/components/schemas/A"}],
        "b": {
            "discriminator": {
                "propertyName": "kind",
                "mapping": {"x": "#/components/schemas/X"},
            },
            "properties": {"$ref": {"type": "string"}},
        },
        "$ref": 3,
    }
    before = json.dumps(node)
    mapped = map_references(node, lambda ref: ref.upper())
    assert mapped == {
        "a": [{"$ref": "#/COMPONENTS/SCHEMAS/A"}],
        "b": {
            "discriminator": {
                "propertyName": "kind",
                "mapping": {"x": "#/COMPONENTS/SCHEMAS/X"},
            },
            "properties": {"$ref": {"type": "string"}},
        },
        "$ref": 3,
    }
    assert json.dumps(node) == before


def test_schema_names_lists_the_components_a_value_refers_to() -> None:
    node = {
        "x": {"$ref": "#/components/schemas/A"},
        "y": [
            {"discriminator": {"mapping": {"k": "#/components/schemas/B"}}},
            {"$ref": "#/$defs/Local"},
        ],
    }
    assert schema_names(node) == {"A", "B"}
    assert schema_names({"a": 1}) == set()


# The example resolver


RESOLVED_ROUTES = [
    route(responses={200: Created, **errors(403, 404)}),
    route(
        method="POST",
        operation_id="createThing",
        domain="usage",
        responses={201: Created, **errors(403)},
    ),
    route(
        method="DELETE",
        operation_id="deleteThing",
        responses={204: None, **errors(403)},
    ),
    route(operation_id="download", responses={200: Binary}),
]
RESOLVED_FILES = [
    "_errors/403.csrf_failed.json",
    "_errors/403.json",
    "_errors/404.json",
    "catalog/listThings.200.json",
    "usage/createThing.201.json",
]
RESOLVED: Mapping[str, Mapping[str, str]] = {
    "listThings": {
        "200": "examples/catalog/listThings.200.json",
        "403": "examples/_errors/403.json",
        "404": "examples/_errors/404.json",
    },
    "createThing": {
        "201": "examples/usage/createThing.201.json",
        "403": "examples/_errors/403.csrf_failed.json",
    },
    "deleteThing": {"403": "examples/_errors/403.csrf_failed.json"},
    "download": {},
}


@pytest.mark.parametrize("reverse", [False, True])
def test_examples_resolve_to_route_files_and_shared_errors(reverse: bool) -> None:
    files = sorted(RESOLVED_FILES, reverse=reverse)
    assert resolve_examples(RESOLVED_ROUTES, iter(files)) == RESOLVED


def test_a_route_file_replaces_the_shared_error() -> None:
    index = resolve_examples(
        [
            route(responses={200: Created, **errors(403, 404)}),
            route(operation_id="getThing", responses={200: Created, **errors(404)}),
        ],
        [
            "_errors/403.json",
            "_errors/404.json",
            "catalog/getThing.200.json",
            "catalog/listThings.200.json",
            "catalog/listThings.404.json",
        ],
    )
    assert index["listThings"]["404"] == "examples/catalog/listThings.404.json"
    assert index["getThing"]["404"] == "examples/_errors/404.json"


def test_variants_are_listed_next_to_the_primary_example() -> None:
    index = resolve_examples(
        [route(responses={200: Created, **errors(404)})],
        [
            "_errors/404.json",
            "catalog/listThings.200.json",
            "catalog/listThings.200.paged_2.json",
            "catalog/listThings.404.archived.json",
        ],
    )
    assert index == {
        "listThings": {
            "200": "examples/catalog/listThings.200.json",
            "200.paged_2": "examples/catalog/listThings.200.paged_2.json",
            "404": "examples/_errors/404.json",
            "404.archived": "examples/catalog/listThings.404.archived.json",
        }
    }


def test_a_route_with_a_path_and_other_input_has_two_validation_errors() -> None:
    responses = {200: Created, **errors(422)}
    path = {"path": "/things/{item_id}", "path_params": ThingPath}
    routes = [
        route(operation_id="queried", query=ItemQuery, responses=responses, **path),
        route(operation_id="sent", request=ItemBody, responses=responses, **path),
        route(operation_id="pathOnly", responses=responses, **path),
        route(operation_id="queryOnly", query=ItemQuery, responses=responses),
    ]
    files = [f"catalog/{item.operation_id}.200.json" for item in routes]
    files += ["_errors/422.json", "catalog/sent.422.json"]
    index = resolve_examples(routes, files)
    shared = "examples/_errors/422.json"
    assert index["sent"]["422"] == "examples/catalog/sent.422.json"
    assert index["sent"]["422.body"] == index["queried"]["422.body"] == shared
    assert "422.body" not in index["pathOnly"].keys() | index["queryOnly"].keys()

    own = resolve_examples(routes, [*files, "catalog/sent.422.body.json"])
    assert own["sent"]["422.body"] == "examples/catalog/sent.422.body.json"
    alone = [f"catalog/sent.{key}.json" for key in ("200", "422", "422.body")]
    assert resolve_examples(routes[1:2], alone)["sent"] == own["sent"]

    with pytest.raises(ContractError, match=r"missing example: sent 422\.body"):
        resolve_examples(routes, [name for name in files if "_errors" not in name])


def test_responses_without_a_json_body_are_exempt() -> None:
    assert example_is_exempt(None)
    assert example_is_exempt(Binary)
    assert not example_is_exempt(Created)
    assert not example_is_exempt(ErrorResponse)


@pytest.mark.parametrize(
    ("missing", "expected"),
    [
        ("catalog/listThings.200.json", ["listThings 200"]),
        ("_errors/404.json", ["listThings 404"]),
        ("_errors/403.json", ["listThings 403"]),
        ("_errors/403.csrf_failed.json", ["createThing 403", "deleteThing 403"]),
    ],
)
def test_a_missing_example_names_the_operation_and_status(
    missing: str, expected: list[str]
) -> None:
    files = [name for name in RESOLVED_FILES if name != missing]
    with pytest.raises(ContractError) as caught:
        resolve_examples(RESOLVED_ROUTES, files)
    assert str(caught.value).splitlines() == [
        f"missing example: {pair}" for pair in expected
    ]


def test_a_success_status_never_uses_a_shared_file() -> None:
    with pytest.raises(ContractError) as caught:
        resolve_examples([route(responses={200: Created})], ["_errors/200.json"])
    assert str(caught.value).splitlines() == [
        "missing example: listThings 200",
        "orphan example: _errors/200.json",
    ]


@pytest.mark.parametrize(
    "stray",
    [
        pytest.param("catalog/getThings.200.json", id="unknown-operation"),
        pytest.param("usage/listThings.200.json", id="wrong-domain"),
        pytest.param("catalog/listThings.409.json", id="undocumented-status"),
        pytest.param("catalog/listThings.409.x.json", id="undocumented-variant"),
        pytest.param("catalog/deleteThing.204.json", id="exempt-no-body"),
        pytest.param("catalog/download.200.json", id="exempt-binary"),
        pytest.param("catalog/download.200.part.json", id="exempt-binary-variant"),
        pytest.param("catalog/listThings.json", id="no-status"),
        pytest.param("catalog/listThings.200.Paged.json", id="variant-not-lowercase"),
        pytest.param("catalog/listThings.200.a.b.json", id="two-variants"),
        pytest.param("catalog/old/listThings.200.json", id="nested"),
        pytest.param("listThings.200.json", id="no-domain"),
        pytest.param("_errors/409.json", id="unused-shared-error"),
        pytest.param("_errors/404.other.json", id="shared-variant"),
    ],
)
def test_a_file_no_route_uses_is_an_orphan(stray: str) -> None:
    with pytest.raises(ContractError) as caught:
        resolve_examples(RESOLVED_ROUTES, [*RESOLVED_FILES, stray])
    assert str(caught.value) == f"orphan example: {stray}"


def test_every_example_problem_is_reported_in_order() -> None:
    files = [*RESOLVED_FILES, "b/stray.json", "a/stray.json"]
    files.remove("usage/createThing.201.json")
    files.remove("catalog/listThings.200.json")
    with pytest.raises(ContractError) as caught:
        resolve_examples(RESOLVED_ROUTES, files)
    assert str(caught.value).splitlines() == [
        "missing example: createThing 201",
        "missing example: listThings 200",
        "orphan example: a/stray.json",
        "orphan example: b/stray.json",
    ]


# The 422 examples of path parameters


class ProjectModel(BaseModel):
    project_id: ProjectId
    slug: Slug


class UserAndSlug(BaseModel):
    user_id: UserId
    slug: Slug


class Unchecked(BaseModel):
    project_id: Annotated[
        str, Field(json_schema_extra={"pattern": id_pattern("project")})
    ]


@pytest.mark.parametrize(
    ("path", "model", "detail"),
    [
        (
            "/projects/{project_id}/models/{slug}",
            ProjectModel,
            "project_id: String should match pattern '^project-[a-z][a-z0-9]{23}$'",
        ),
        (
            # The order of the path counts, not the order of the fields.
            "/models/{slug}/users/{user_id}",
            UserAndSlug,
            "slug: String should match pattern '^[a-z0-9][a-z0-9-]{0,62}$'",
        ),
    ],
)
def test_a_path_example_reports_only_the_first_parameter(
    path: str, model: type[BaseModel], detail: str
) -> None:
    found = path_error_examples(
        [route(path=path, path_params=model, responses={200: Created, **errors(422)})]
    )
    assert found == {
        "catalog/listThings.422.json": {"detail": detail, "code": "validation_failed"}
    }


def test_only_a_route_with_path_parameters_gets_a_path_example() -> None:
    query_only = route(query=ItemQuery, responses={200: Created, **errors(422)})
    assert path_error_examples([route(), query_only]) == {}


def test_a_path_parameter_of_an_unknown_kind_stops_the_export() -> None:
    unknown = route(
        path="/things/{item_id}",
        path_params=ThingPath,
        responses={200: Created, **errors(422)},
    )
    with pytest.raises(ContractError, match=r"listThings: .*\{item_id\}"):
        path_error_examples([unknown])


def test_a_path_model_that_accepts_the_invalid_value_stops_the_export() -> None:
    lax = route(
        path="/projects/{project_id}",
        path_params=Unchecked,
        responses={200: Created, **errors(422)},
    )
    with pytest.raises(ContractError, match="listThings: accepts"):
        path_error_examples([lax])


def test_the_index_names_a_path_example_before_its_file_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    name = "catalog/getModel.422.json"
    files = [file for file in example_files() if file != name]
    monkeypatch.setattr(export_api, "example_files", lambda: files)
    index = json.loads(render()[EXAMPLES_INDEX_NAME])
    assert index["getModel"]["422"] == f"examples/{name}"


# The exporter


def _listing(directory: Path) -> dict[str, bytes]:
    return {
        path.relative_to(directory).as_posix(): path.read_bytes()
        for path in sorted(directory.rglob("*"))
        if path.is_file()
    }


def _committed() -> dict[str, bytes]:
    files = {
        name: (OPENAPI_DIR / name).read_bytes()
        for name in (DOCUMENT_NAME, EXAMPLES_INDEX_NAME)
    }
    for path in (OPENAPI_DIR / "schemas").glob("*.schema.json"):
        files[f"schemas/{path.name}"] = path.read_bytes()
    for listed in ROUTES:
        if listed.path_params is not None:
            name = f"examples/{listed.domain}/{listed.operation_id}.422.json"
            files[name] = (OPENAPI_DIR / name).read_bytes()
    return files


@pytest.fixture
def exporting_throwaway(
    monkeypatch: pytest.MonkeyPatch, throwaway: dict[str, Any]
) -> None:
    monkeypatch.setattr(export_api, "build_openapi", lambda: throwaway)


def test_committed_snapshot_is_current() -> None:
    expected = render()
    committed = _committed()
    assert sorted(committed) == sorted(expected)
    for name, content in expected.items():
        assert committed[name] == content, name


def test_the_health_example_matches_its_response_model() -> None:
    example = OPENAPI_DIR / "examples" / "health" / "getHealth.200.json"
    assert json.loads(example.read_text(encoding="utf-8")) == {"status": "ok"}
    ApiHealthResponse.model_validate_json(example.read_bytes())


def test_render_is_deterministic_and_canonical() -> None:
    first = render()
    assert first == render()
    for name, content in first.items():
        text = content.decode("utf-8")
        assert text.endswith("}\n")
        assert not text.endswith("\n\n")
        assert "\r" not in text
        assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"
        assert name in (DOCUMENT_NAME, EXAMPLES_INDEX_NAME) or name.startswith(
            ("schemas/", "examples/")
        )


def test_check_mode_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--check"], out_dir=tmp_path) == 1
    assert _listing(tmp_path) == {}
    assert DOCUMENT_NAME in capsys.readouterr().out

    assert main([], out_dir=tmp_path) == 0
    capsys.readouterr()
    assert main(["--check"], out_dir=tmp_path) == 0
    assert capsys.readouterr().out == ""

    stale = tmp_path / "schemas" / "Bogus.schema.json"
    stale.write_text("{}\n")
    assert main(["--check"], out_dir=tmp_path) == 1
    lines = [line for line in capsys.readouterr().out.splitlines() if "Bogus" in line]
    assert len(lines) == 1
    assert stale.exists()


def test_check_mode_reports_a_changed_file_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main([], out_dir=tmp_path)
    capsys.readouterr()
    document = tmp_path / DOCUMENT_NAME
    document.write_bytes(document.read_bytes().replace(b"3.1.0", b"3.0.0"))
    before = _listing(tmp_path)
    assert main(["--check"], out_dir=tmp_path) == 1
    out = capsys.readouterr().out
    assert DOCUMENT_NAME in out
    assert any(line.startswith("-") and "3.0.0" in line for line in out.splitlines())
    assert any(line.startswith("+") and "3.1.0" in line for line in out.splitlines())
    assert _listing(tmp_path) == before


def test_check_mode_reports_a_changed_example_index(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main([], out_dir=tmp_path)
    capsys.readouterr()
    index = tmp_path / EXAMPLES_INDEX_NAME
    index.write_bytes(index.read_bytes().replace(b"getHealth.200", b"getHealth.201"))
    assert main(["--check"], out_dir=tmp_path) == 1
    out = capsys.readouterr().out
    assert f"b/{EXAMPLES_INDEX_NAME}" in out
    assert DOCUMENT_NAME not in out


def test_every_file_below_the_examples_is_listed_except_hidden_ones(
    tmp_path: Path,
) -> None:
    listed = ["a.yaml", "identity/a.json", "identity/a.json.bak", "identity/b.JSON"]
    for name in [*listed, ".DS_Store", "identity/.a.json.swp"]:
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("{}\n")
    assert example_files(tmp_path) == listed


@pytest.mark.parametrize("suffix", [".yaml", ".JSON", ".json.bak"])
def test_a_misnamed_example_is_an_orphan(suffix: str) -> None:
    stray = f"catalog/listThings.200.old{suffix}"
    with pytest.raises(ContractError) as caught:
        resolve_examples(RESOLVED_ROUTES, [*RESOLVED_FILES, stray])
    assert str(caught.value) == f"orphan example: {stray}"


def test_an_example_problem_stops_the_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(export_api, "example_files", lambda: ["health/stray.json"])
    with pytest.raises(ContractError, match="orphan example: health/stray.json"):
        main([], out_dir=tmp_path)
    assert _listing(tmp_path) == {}


def test_a_non_finite_number_is_not_exported(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    document = build_openapi()
    document["x-limit"] = float("inf")
    monkeypatch.setattr(export_api, "build_openapi", lambda: document)
    with pytest.raises(ValueError, match="JSON compliant"):
        main([], out_dir=tmp_path)
    assert _listing(tmp_path) == {}


def test_writing_replaces_changed_files(tmp_path: Path) -> None:
    main([], out_dir=tmp_path)
    document = tmp_path / DOCUMENT_NAME
    document.write_text("{}\n")
    assert main([], out_dir=tmp_path) == 0
    assert _listing(tmp_path) == render()


def test_stale_schema_removed(tmp_path: Path) -> None:
    kept = {
        "notes.txt": b"outside",
        "examples/health/getHealth.200.json": b'{"status": "ok"}\n',
        "schemas/keep.txt": b"not a schema file",
        "schemas/nested/Old.schema.json": b"{}\n",
    }
    for name, content in kept.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(content)
    (tmp_path / "schemas" / "Bogus.schema.json").write_text("{}\n")
    (tmp_path / "Outside.schema.json").write_text("{}\n")

    assert main([], out_dir=tmp_path) == 0

    assert not (tmp_path / "schemas" / "Bogus.schema.json").exists()
    assert (tmp_path / "Outside.schema.json").exists()
    listing = _listing(tmp_path)
    for name, content in kept.items():
        assert listing[name] == content
    assert render().items() <= listing.items()


def test_a_failed_render_leaves_the_directory_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    main([], out_dir=tmp_path)
    (tmp_path / "schemas" / "Bogus.schema.json").write_text("{}\n")
    before = _listing(tmp_path)

    def fail() -> dict[str, Any]:
        raise ContractError("broken manifest")

    monkeypatch.setattr(export_api, "build_openapi", fail)
    with pytest.raises(ContractError):
        main([], out_dir=tmp_path)
    assert _listing(tmp_path) == before


@pytest.fixture(params=["committed", "throwaway"])
def schema_files(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> dict[str, dict[str, Any]]:
    if request.param == "committed":
        raw = _committed()
    else:
        throwaway: dict[str, Any] = request.getfixturevalue("throwaway")
        monkeypatch.setattr(export_api, "build_openapi", lambda: throwaway)
        raw = render()
    return {
        name: json.loads(content)
        for name, content in raw.items()
        if name.startswith("schemas/")
    }


def _local(ref: str) -> str:
    return ref.replace(SCHEMA_REF_PREFIX, "#/$defs/")


def test_schema_files_self_contained(schema_files: dict[str, dict[str, Any]]) -> None:
    assert schema_files
    for name, schema in schema_files.items():
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        assert schema["$schema"] == SCHEMA_DIALECT
        Draft202012Validator.check_schema(schema)

        defs = schema.get("$defs", {})
        root = {
            key: value
            for key, value in schema.items()
            if key not in ("$defs", "$schema")
        }
        wanted: set[str] = set()
        pending = {ref.removeprefix("#/$defs/") for ref in references(root)}
        while pending:
            target = pending.pop()
            if target not in wanted:
                wanted.add(target)
                pending |= {
                    ref.removeprefix("#/$defs/") for ref in references(defs[target])
                }
        for ref in references(schema):
            assert ref.startswith("#/$defs/"), (name, ref)
            assert ref.removeprefix("#/$defs/") in defs, (name, ref)
        assert set(defs) == wanted, name


def test_schema_files_hold_the_components_they_name(
    schema_files: dict[str, dict[str, Any]], throwaway: dict[str, Any]
) -> None:
    is_throwaway = "schemas/Tree.schema.json" in schema_files
    components = (throwaway if is_throwaway else build_openapi())["components"][
        "schemas"
    ]
    names = {
        name.removeprefix("schemas/").removesuffix(".schema.json")
        for name in schema_files
    }
    assert names == set(components)
    for name, schema in schema_files.items():
        component = name.removeprefix("schemas/").removesuffix(".schema.json")
        body = {k: v for k, v in schema.items() if k not in ("$defs", "$schema")}
        assert body == map_references(components[component], _local)


@pytest.mark.usefixtures("exporting_throwaway")
def test_throwaway_schema_files_validate_instances() -> None:
    files = {
        name: json.loads(content)
        for name, content in render().items()
        if name.startswith("schemas/")
    }
    assert "Node" in files["schemas/Node.schema.json"]["$defs"]
    tree = Draft202012Validator(files["schemas/Tree.schema.json"])
    good = {
        "root": {"label": "a", "children": [{"label": "b", "children": NO_ITEMS}]},
        "pet": {"kind": "cat"},
        "by_colour": {"red": 1},
        "payload": {"x": [1, None, {"y": True}]},
        "colour": "blue",
    }
    assert list(tree.iter_errors(good)) == []
    for bad in (
        {**good, "pet": {"kind": "fish"}},
        {**good, "root": {"label": "a", "children": [{"children": NO_ITEMS}]}},
        {**good, "colour": "green"},
        {**good, "by_colour": {"green": 1}},
    ):
        assert list(tree.iter_errors(bad)), bad

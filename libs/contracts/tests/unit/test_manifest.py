"""Tests for the API conventions and the route manifest."""

import dataclasses
import importlib
import inspect
import pkgutil
import re
import typing
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from enum import Enum
from typing import Annotated, Any, Literal, NewType, TypeVar, cast
from uuid import UUID

import pytest
from pydantic import (
    AfterValidator,
    BaseModel,
    ByteSize,
    ConfigDict,
    Field,
    ImportString,
    JsonValue,
    RootModel,
    TypeAdapter,
    ValidationError,
    create_model,
)
from typing_extensions import TypeAliasType, TypedDict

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
    Slug,
)
from contracts.identity import Permission
from contracts.manifest import (
    LEGACY_UNMANIFESTED,
    NON_MEMBER_CONSTRAINT,
    ROUTES,
    SLUG_CONSTRAINT,
    Binary,
    Route,
    fastapi_responses,
    is_unsafe,
    routes_by_domain,
)
from contracts.openapi import (
    RESPONSE_DESCRIPTIONS,
    build_openapi,
    schema_closure,
    schema_names,
)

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
    if route.request is not None:
        required.append((400, "route with a request body"))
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
    if placeholders != fields:
        found.append("path placeholders must be the path_params fields in order")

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
        responses={200: ItemOut, **errors(400, 401, 403, 404, 422, 429)},
    ),
    "no-content": make_route(method="DELETE", responses={204: None, **errors(403)}),
    "binary": make_route(responses={200: Binary}),
    "multipart": make_route(
        method="POST",
        request=ItemBody,
        request_media_type="multipart/form-data",
        responses={201: ItemOut, **errors(400, 403, 413, 415, 422)},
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
            method="POST",
            request=ItemBody,
            responses={201: ItemOut, **errors(400, 403)},
        ),
        [],
        "route with an input model must document 422",
        id="request-model-without-422",
    ),
    pytest.param(
        make_route(
            method="POST",
            request=ItemBody,
            responses={201: ItemOut, **errors(403, 422)},
        ),
        [],
        "route with a request body must document 400",
        id="request-model-without-400",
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
        make_route(**MULTIPART, responses={201: ItemOut, **errors(400, 403, 415, 422)}),
        [],
        "multipart route must document 413",
        id="multipart-without-413",
    ),
    pytest.param(
        make_route(**MULTIPART, responses={201: ItemOut, **errors(400, 403, 413, 422)}),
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
        "path placeholders must be the path_params fields in order",
        id="placeholder-not-a-field",
    ),
    pytest.param(
        make_route(path="/items/{item_id}", responses={200: ItemOut, **errors(404)}),
        [],
        "path placeholders must be the path_params fields in order",
        id="placeholder-without-path-params",
    ),
    pytest.param(
        make_route(path_params=ItemPath, responses={200: ItemOut, **errors(404, 422)}),
        [],
        "path placeholders must be the path_params fields in order",
        id="path-params-without-placeholder",
    ),
    pytest.param(
        make_route(
            path="/items/{b}/parts/{a}",
            path_params=create_model("PartPath", a=(UUID, ...), b=(UUID, ...)),
            responses={200: ItemOut, **errors(404, 422)},
        ),
        [],
        "path placeholders must be the path_params fields in order",
        id="path-params-in-another-order",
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
            method="POST",
            request=model,
            responses={201: ItemOut, **errors(400, 403, 422)},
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
    ) == ["path placeholders must be the path_params fields in order"]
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


# Permissions and constraints


def test_permissions_are_known() -> None:
    known = set(Permission)
    unknown = [
        (route.operation_id, permission)
        for route in ROUTES
        for permission in route.permissions
        if permission not in known
    ]
    assert unknown == []


# Operation id: method, path, permissions, statuses besides 401, 403 and 429, and
# the roadmap entry.
IDENTITY = "/api/users/{user_id}/identities"
MEMBERS = "/api/projects/{project_id}/members"
USERS_VIEW = ("platform.users.view",)
USERS_MANAGE = ("platform.users.manage",)
MEMBERS_MANAGE = ("project.members.manage", "platform.memberships.manage")
IDENTITY_ROUTES: dict[str, tuple[str, str, tuple[str, ...], set[int], str]] = {
    "getMe": ("GET", "/api/me", ("session.view",), {200}, "1.2"),
    "listUsers": ("GET", "/api/users", USERS_VIEW, {200, 422}, "1.2"),
    "createUser": ("POST", "/api/users", USERS_MANAGE, {201, 400, 409, 422}, "1.2"),
    "updateUser": (
        "PATCH",
        "/api/users/{user_id}",
        USERS_MANAGE,
        {200, 400, 404, 409, 422},
        "1.2",
    ),
    "listUserIdentities": ("GET", IDENTITY, USERS_VIEW, {200, 404, 422}, "1.2"),
    "linkUserIdentity": (
        "POST",
        IDENTITY,
        USERS_MANAGE,
        {201, 400, 404, 409, 422},
        "1.2",
    ),
    "verifyUserIdentity": (
        "POST",
        IDENTITY + "/{identity_id}/verify",
        USERS_MANAGE,
        {200, 404, 409, 422},
        "1.2",
    ),
    "deleteUserIdentity": (
        "DELETE",
        IDENTITY + "/{identity_id}",
        USERS_MANAGE,
        {204, 404, 409, 422},
        "1.2",
    ),
    "listProjects": ("GET", "/api/projects", ("session.view",), {200, 422}, "1.2"),
    "getProject": (
        "GET",
        "/api/projects/{project_id}",
        ("project.view", "platform.projects.list_all"),
        {200, 404, 422},
        "1.2",
    ),
    "createProject": (
        "POST",
        "/api/projects",
        ("platform.projects.create",),
        {201, 400, 409, 422},
        "1.1b",
    ),
    "updateProject": (
        "PATCH",
        "/api/projects/{project_id}",
        ("project.manage",),
        {200, 400, 404, 409, 422},
        "1.1b",
    ),
    "archiveProject": (
        "POST",
        "/api/projects/{project_id}/archive",
        ("project.manage",),
        {200, 404, 422},
        "1.1b",
    ),
    "listMembers": (
        "GET",
        MEMBERS,
        ("project.view", "platform.memberships.manage"),
        {200, 404, 422},
        "1.2",
    ),
    "putMember": (
        "PUT",
        MEMBERS + "/{user_id}",
        MEMBERS_MANAGE,
        {200, 400, 404, 409, 422},
        "1.2",
    ),
    "deleteMember": (
        "DELETE",
        MEMBERS + "/{user_id}",
        MEMBERS_MANAGE,
        {204, 404, 409, 422},
        "1.2",
    ),
    "inviteMember": (
        "POST",
        "/api/projects/{project_id}/invitations",
        MEMBERS_MANAGE,
        {204, 400, 404, 409, 422},
        "1.2",
    ),
    "withdrawInvitation": (
        "POST",
        "/api/projects/{project_id}/invitations/withdraw",
        MEMBERS_MANAGE,
        {204, 400, 404, 422},
        "1.2",
    ),
    "listMyInvitations": (
        "GET",
        "/api/me/invitations",
        ("session.view",),
        {200, 422},
        "1.2",
    ),
    "acceptInvitation": (
        "POST",
        "/api/me/invitations/{project_id}/accept",
        ("session.view",),
        {200, 404, 409, 422},
        "1.2",
    ),
    "declineInvitation": (
        "POST",
        "/api/me/invitations/{project_id}/decline",
        ("session.view",),
        {204, 404, 422},
        "1.2",
    ),
}


def test_the_identity_and_project_routes_are_exactly_these() -> None:
    assert {
        route.operation_id: (
            route.method,
            route.path,
            route.permissions,
            set(route.responses) - {401, 403, 429},
            route.roadmap_entry,
        )
        for route in ROUTES
        if route.domain in ("identity", "projects")
    } == IDENTITY_ROUTES


ARCHIVED_PROJECT = "the members of an archived project cannot be changed"
BREAK_GLASS_USER = (
    "the break-glass user cannot be changed, linked or added to a project"
)
LAST_PROJECT_ADMIN = (
    "the last admin of a project cannot be removed or given another role"
)
HIDDEN_LOGIN = (
    "neither the response time nor rate limiting (429) depends on whether the login "
    "belongs to a user"
)
INVITATION_CLOSES = (
    "an invitation closes for good when the person becomes a member or is "
    "deactivated, or when the inviter is deactivated or has no stored role left that "
    "allows inviting to the project"
)
VERIFIED_ONLY = "an unverified identity cannot accept or decline an invitation (403)"
STATED_RULES = {
    "createUser": (
        "login must not have the form of a platform id",
        "tailnet must be the tailnet this server is configured for",
        "the login must not be in use (409)",
        "the login of the break-glass user counts as taken (409)",
    ),
    "updateUser": (
        "the last active admin cannot be demoted or deactivated",
        "a caller cannot change their own platform_role or is_active",
        BREAK_GLASS_USER,
    ),
    "linkUserIdentity": (
        "a user has at most 50 identities",
        "the account must not be linked to any user yet (409)",
        BREAK_GLASS_USER,
    ),
    "verifyUserIdentity": (BREAK_GLASS_USER,),
    "deleteUserIdentity": ("a tailscale identity cannot be deleted", BREAK_GLASS_USER),
    "listProjects": (
        (
            "with platform.projects.list_all, every project is returned, with my_role "
            "and goals null where the caller is not a member"
        ),
    ),
    "getProject": (
        (
            "with platform.projects.list_all, a caller who is not a member gets the "
            "project with my_role and goals null"
        ),
    ),
    "createProject": (
        "the slug must not be in use by another project of the same owner (409)",
        (
            "a new project has no members, so my_role and goals are null; a caller with "
            "platform.memberships.manage adds the first member"
        ),
    ),
    "updateProject": ("an archived project cannot be changed (409)",),
    "archiveProject": ("archiving an archived project returns it unchanged (200)",),
    "putMember": (
        LAST_PROJECT_ADMIN,
        "an inactive user cannot be added or given another role",
        (
            "a caller who does not know the user_id uses an invitation; looking one up "
            "needs platform.users.view"
        ),
        ARCHIVED_PROJECT,
        BREAK_GLASS_USER,
    ),
    "deleteMember": (LAST_PROJECT_ADMIN, ARCHIVED_PROJECT),
    # None of these may let the inviter find out who has an account.
    "inviteMember": (
        (
            "the response is the same (204) whether or not the login belongs to a "
            "user, and also for an inactive user, the break-glass user, an existing "
            "member and a login with the form of a platform id"
        ),
        HIDDEN_LOGIN,
        (
            "an invitation of anyone but an active user who is not yet "
            "a member and is not the break-glass user is discarded and has no effect later"
        ),
        INVITATION_CLOSES,
        (
            "a new invitation of the same user to the same project replaces the "
            "earlier one"
        ),
        "nobody can be invited to an archived project (409)",
    ),
    "withdrawInvitation": (
        (
            "the response is the same (204) whether or not the login belongs to a "
            "user or has an open invitation"
        ),
        HIDDEN_LOGIN,
        (
            "an open invitation is withdrawn whoever sent it; a membership that was "
            "already accepted stays"
        ),
        "the invited person is not told",
        "an invitation to an archived project can be withdrawn too",
    ),
    "acceptInvitation": (
        VERIFIED_ONLY,
        "a project without an open invitation of the caller is a 404",
        INVITATION_CLOSES,
        "an invitation to an archived project cannot be accepted (409)",
    ),
    "declineInvitation": (
        VERIFIED_ONLY,
        "a project without an open invitation of the caller is a 404",
    ),
}


def test_the_identity_and_project_routes_state_their_rules() -> None:
    shared = {NON_MEMBER_CONSTRAINT, SLUG_CONSTRAINT}
    stated = {
        route.operation_id: tuple(c for c in route.constraints if c not in shared)
        for route in ROUTES
        if route.domain in ("identity", "projects")
    }
    assert {name: rules for name, rules in stated.items() if rules} == STATED_RULES


def test_a_project_never_shows_the_platform_role_of_its_members() -> None:
    document = build_openapi()
    components = document["components"]["schemas"]
    shown = {
        operation["operationId"]: schema_closure(
            schema_names(operation["responses"]), components
        )
        for path, item in document["paths"].items()
        if path.startswith("/api/projects/{project_id}")
        for operation in item.values()
    }
    assert "ProjectMemberUser" in shown["listMembers"]
    assert [name for name, reached in shown.items() if "PlatformRole" in reached] == []


@pytest.mark.parametrize("operation_id", ["inviteMember", "withdrawInvitation"])
def test_a_route_that_takes_a_login_does_not_show_who_has_an_account(
    operation_id: str,
) -> None:
    (route,) = [route for route in ROUTES if route.operation_id == operation_id]
    assert [s for s in route.responses if s < 300] == [204]
    assert route.responses[204] is None
    # A login in the URL would reach access logs.
    assert route.method == "POST"
    assert route.query is None
    assert PLACEHOLDER.findall(route.path) == ["project_id"]
    assert route.request is not None
    assert "login" in route.request.model_fields


# Every admin job route, reading included, is for platform admins: a job result
# shows project names, memberships, the configuration of integrations, and outside
# accounts with the people they represent.
ONE_JOB = "a user has at most one pending or running job"
ADMIN_JOB_ROUTES: dict[str, tuple[str, str, set[int], tuple[str, ...]]] = {
    "createExport": (
        "POST",
        "/api/admin/exports",
        {202, 400, 409, 422, 503},
        (
            SLUG_CONSTRAINT,
            (
                "project_slug, together with project_owner when it is given, must name "
                "an existing project (422)"
            ),
            (
                "a project_slug that projects of several owners share needs "
                "project_owner; without it the request is refused, and the detail "
                "names owners to choose from, as many as fit (409)"
            ),
            ONE_JOB,
        ),
    ),
    "uploadImportBundle": (
        "POST",
        "/api/admin/import-bundles",
        {201, 400, 409, 413, 415, 422},
        (
            "a user has at most 2 unexpired uploads",
            "the bundle is at most 67108864 bytes",
        ),
    ),
    "createImport": (
        "POST",
        "/api/admin/imports",
        {202, 400, 404, 409, 410, 422, 503},
        (
            "allow_role_grants=true additionally requires platform.users.manage",
            (
                "applying a credential or account grant additionally requires "
                "platform.catalog.manage"
            ),
            ONE_JOB,
            "a bundle that is unknown, or that the caller may not use, is a 404",
            "expected_sha256 must equal the sha256 of the bundle (409)",
            (
                "expected_role_grants_sha256 must equal the role_grants_sha256 of a "
                "succeeded dry run of the same bundle (409)"
            ),
            "an expired bundle is a 410",
        ),
    ),
    "listAdminJobs": ("GET", "/api/admin/jobs", {200, 422}, ()),
    "getAdminJob": ("GET", "/api/admin/jobs/{job_id}", {200, 404, 422}, ()),
    "cancelAdminJob": (
        "POST",
        "/api/admin/jobs/{job_id}/cancel",
        {200, 404, 409, 422},
        ("only a pending job can be cancelled",),
    ),
    "downloadExport": (
        "GET",
        "/api/admin/jobs/{job_id}/download",
        {200, 404, 409, 410, 422},
        (
            "a job that is not an export is a 404",
            "an export that is pending, running, failed or cancelled is a 409",
            "an expired export is a 410",
        ),
    ),
}


def test_the_admin_job_routes_are_exactly_these() -> None:
    routes = [route for route in ROUTES if route.domain == "admin_jobs"]
    assert {
        route.operation_id: (
            route.method,
            route.path,
            set(route.responses) - {401, 403, 429},
            route.constraints,
        )
        for route in routes
    } == ADMIN_JOB_ROUTES
    assert {route.permissions for route in routes} == {("platform.admin_jobs.manage",)}
    assert {route.roadmap_entry for route in routes} == {"1.2"}


def test_the_upload_is_multipart_and_the_download_is_binary() -> None:
    routes = {route.operation_id: route for route in ROUTES}
    assert routes["uploadImportBundle"].request_media_type == "multipart/form-data"
    download = routes["downloadExport"]
    assert download.responses[200] is Binary
    for header in (
        'Content-Disposition: attachment; filename="export-<id>.tar.age"',
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
    ):
        assert f"`{header}`" in download.summary


# A viewer sees the model catalog but not what it costs, so the budget and quota
# routes need more than `platform.catalog.view`.
USAGE_VIEW = ("platform.usage.view",)
NO_WORKLOADS = (
    "the costs of a project leave out requests of workloads, such as agent runs"
)
USAGE_ROUTES: dict[str, tuple[str, tuple[str, ...], set[int], tuple[str, ...], str]] = {
    "getUsageCosts": (
        "/api/usage/costs",
        USAGE_VIEW,
        {200, 422},
        (SLUG_CONSTRAINT, NO_WORKLOADS),
        "1.5",
    ),
    "getProjectUsageCosts": (
        "/api/projects/{project_id}/usage/costs",
        ("project.usage.view",),
        {200, 404, 422},
        (SLUG_CONSTRAINT, NO_WORKLOADS, NON_MEMBER_CONSTRAINT),
        "1.5",
    ),
    "listBudgets": ("/api/budgets", USAGE_VIEW, {200, 422}, (), "1.4"),
    "getModelBudget": (
        "/api/catalog/models/{slug}/budget",
        USAGE_VIEW,
        {200, 404, 422},
        (SLUG_CONSTRAINT,),
        "1.4",
    ),
    "getModelQuota": (
        "/api/catalog/models/{slug}/quota",
        USAGE_VIEW,
        {200, 404, 422},
        (SLUG_CONSTRAINT,),
        "1.4",
    ),
}


def test_the_usage_routes_are_exactly_these() -> None:
    routes = [route for route in ROUTES if route.domain == "usage"]
    assert {
        route.operation_id: (
            route.path,
            route.permissions,
            set(route.responses) - {401, 403, 429},
            route.constraints,
            route.roadmap_entry,
        )
        for route in routes
    } == USAGE_ROUTES
    assert {route.method for route in routes} == {"GET"}


# Everyone sees the catalog; only admins and operators change it.
CATALOG_VIEW = ("platform.catalog.view",)
CATALOG_MANAGE = ("platform.catalog.manage",)
CATALOG_OWNER = (
    "the catalog and the credential list hold what belongs to the owner of the "
    "installation; a record of another owner counts as missing"
)
MODEL_CONTENT = (
    (
        "each deployment credential must name an existing global credential; one that "
        "belongs to an outside account, as every one made for an integration does, "
        "counts as missing, and the answer does not say so (422)"
    ),
    (
        "the host of each deployment must be one that the configuration of the "
        "platform allows for its provider and its credential (422)"
    ),
    (
        "a deployment without api_base uses the default host of its provider, and "
        "needs api_base when the provider has none (422)"
    ),
    (
        "extra_body with lora needs cache_prompt false in extra_body and "
        "cache_enabled false (422)"
    ),
    "extra_body nests at most 48 levels (422)",
    "a deployment of the provider gemini or bedrock cannot have query_params (422)",
)
MODEL = "/api/catalog/models/{slug}"
PROJECT_MODELS = "/api/projects/{project_id}/models"
CATALOG_ROUTES: dict[
    str, tuple[str, str, tuple[str, ...], set[int], tuple[str, ...]]
] = {
    "listModels": (
        "GET",
        "/api/catalog/models",
        CATALOG_VIEW,
        {200, 422},
        (CATALOG_OWNER,),
    ),
    "createModel": (
        "POST",
        "/api/catalog/models",
        CATALOG_MANAGE,
        {201, 400, 409, 422},
        (
            SLUG_CONSTRAINT,
            CATALOG_OWNER,
            "the slug must not be in use by another logical model (409)",
            *MODEL_CONTENT,
        ),
    ),
    "getModel": (
        "GET",
        MODEL,
        CATALOG_VIEW,
        {200, 404, 422},
        (SLUG_CONSTRAINT, CATALOG_OWNER),
    ),
    "updateModel": (
        "PUT",
        MODEL,
        CATALOG_MANAGE,
        {200, 400, 404, 409, 422},
        (
            SLUG_CONSTRAINT,
            CATALOG_OWNER,
            "a slug never changes: definition.slug must equal the one in the path (422)",
            "expected_version must be the current version of the model (409)",
            (
                "the name of a model that overrides another model, or that another "
                "model overrides, cannot be changed (409)"
            ),
            *MODEL_CONTENT,
        ),
    ),
    "deleteModel": (
        "DELETE",
        MODEL,
        CATALOG_MANAGE,
        {204, 404, 409, 422},
        (
            SLUG_CONSTRAINT,
            CATALOG_OWNER,
            (
                "a model cannot be deleted while an agent or a block uses it, another "
                "model overrides it or a project is bound to it (409)"
            ),
        ),
    ),
    "getModelStatus": (
        "GET",
        MODEL + "/status",
        CATALOG_VIEW,
        {200, 404, 422},
        (SLUG_CONSTRAINT, CATALOG_OWNER),
    ),
    "reconcileModels": ("POST", "/api/catalog/reconcile", CATALOG_MANAGE, {202}, ()),
    "listCredentials": (
        "GET",
        "/api/credentials",
        CATALOG_VIEW,
        {200, 422},
        (
            CATALOG_OWNER,
            (
                "a credential that belongs to an outside account, as every one made "
                "for an integration does, is left out"
            ),
        ),
    ),
    "listProjectModels": (
        "GET",
        PROJECT_MODELS,
        ("project.view", "platform.catalog.manage"),
        {200, 404, 422},
        (
            (
                "the models belong to the owner of the project, which an import can "
                "make another than the owner of the installation"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
    ),
    "bindProjectModel": (
        "PUT",
        PROJECT_MODELS + "/{slug}",
        CATALOG_MANAGE,
        {200, 404, 409, 422},
        (
            SLUG_CONSTRAINT,
            "a binding that exists already is returned unchanged (200)",
            "a model cannot be bound to an archived project (409)",
            (
                "the project must belong to the owner of the installation, as every "
                "model of the catalog does (409)"
            ),
            (
                "a project cannot be bound to two models that override the same global "
                "model (409)"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
    ),
    "unbindProjectModel": (
        "DELETE",
        PROJECT_MODELS + "/{slug}",
        CATALOG_MANAGE,
        {204, 404, 422},
        (
            SLUG_CONSTRAINT,
            "a model that the project is not bound to is a 404",
            (
                "a model can be unbound from an archived project too, because a "
                "binding keeps the model from being deleted"
            ),
            NON_MEMBER_CONSTRAINT,
        ),
    ),
}


def test_the_catalog_routes_are_exactly_these() -> None:
    routes = [route for route in ROUTES if route.domain == "catalog"]
    assert {
        route.operation_id: (
            route.method,
            route.path,
            route.permissions,
            set(route.responses) - {401, 403, 429},
            route.constraints,
        )
        for route in routes
    } == CATALOG_ROUTES
    assert {(route.status, route.roadmap_entry) for route in routes} == {
        ("planned", "1.3")
    }


def test_project_routes_state_the_non_member_rule() -> None:
    assert NON_MEMBER_CONSTRAINT == (
        "a caller who is not a member and holds none of the platform permissions of "
        "this route gets 404, as for an unknown project"
    )
    # The caller's own invitations are named by a project, but are not below it.
    prefix = "/api/projects/{project_id}"
    below_a_project = {r.operation_id for r in ROUTES if r.path.startswith(prefix)}
    assert {"getProject", "inviteMember"} <= below_a_project
    stating = {r.operation_id for r in ROUTES if NON_MEMBER_CONSTRAINT in r.constraints}
    assert stating == below_a_project


# The validator of `Slug`. Pydantic keeps it in the core schema of every type that
# can hold a slug, whatever way the type is built.
SLUG_CHECK = next(
    item.func
    for item in cast(Any, Slug).__metadata__
    if isinstance(item, AfterValidator)
)


def uses_slug(schema: object) -> bool:
    """Return whether a part of a Pydantic core schema holds the check of a slug."""
    if isinstance(schema, dict):
        return any(uses_slug(value) for value in schema.values())
    if isinstance(schema, (list, tuple)):
        return any(uses_slug(item) for item in schema)
    return schema is SLUG_CHECK


def takes_slug(route: Route) -> bool:
    models = (route.path_params, route.query, route.request)
    return any(uses_slug(TypeAdapter(m).core_schema) for m in models if m is not None)


def test_slug_routes_state_the_id_rule() -> None:
    assert SLUG_CONSTRAINT == "a slug must not have the form of a platform id"
    taking = {route.operation_id for route in ROUTES if takes_slug(route)}
    assert "createProject" in taking
    stating = {r.operation_id for r in ROUTES if SLUG_CONSTRAINT in r.constraints}
    assert stating == taking


class DirectSlug(BaseModel):
    slug: Slug


class InheritedSlug(DirectSlug):
    other: int


class DescribedSlug(BaseModel):
    slug: Annotated[Slug, Field(description="x")]


class DefaultedSlug(BaseModel):
    slug: Slug = Field(default="a", description="x")


class OptionalSlug(BaseModel):
    slug: Slug | None = None


class SlugItems(BaseModel):
    slugs: list[Slug]


class SlugKeys(BaseModel):
    counts: dict[Slug, int]


class NestedSlug(BaseModel):
    items: list[DirectSlug]


class RecursiveSlug(BaseModel):
    children: list["RecursiveSlug"]
    slug: Slug


class RootSlug(RootModel[Slug]):
    pass


class SlugDict(TypedDict):
    slug: Slug


class TypedDictSlug(BaseModel):
    item: SlugDict


@dataclasses.dataclass
class SlugData:
    slug: Slug


class DataclassSlug(BaseModel):
    item: SlugData


NewSlug = NewType("NewSlug", Slug)


class NewTypeSlug(BaseModel):
    slug: NewSlug


Item = TypeVar("Item")
BySlug = TypeAliasType("BySlug", dict[Slug, Item], type_params=(Item,))


class AliasSlug(BaseModel):
    counts: BySlug[int]


class NoSlug(BaseModel):
    limits: typing.ClassVar[Slug] = "a"

    children: list["NoSlug"]
    payload: JsonValue
    kind: Literal["slug"]
    name: str


@pytest.mark.parametrize(
    "model",
    [
        DirectSlug,
        InheritedSlug,
        DescribedSlug,
        DefaultedSlug,
        OptionalSlug,
        SlugItems,
        SlugKeys,
        NestedSlug,
        RecursiveSlug,
        RootSlug,
        TypedDictSlug,
        DataclassSlug,
        NewTypeSlug,
        AliasSlug,
    ],
)
@pytest.mark.parametrize("slot", ["path_params", "query", "request"])
def test_every_way_of_taking_a_slug_is_found(slot: str, model: type[BaseModel]) -> None:
    assert takes_slug(make_route(**{slot: model}))


def test_a_route_that_takes_no_slug_is_not_reported() -> None:
    assert not takes_slug(make_route(request=NoSlug))
    assert not takes_slug(make_route(responses={200: DirectSlug}))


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
        "login_reserved": 422,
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
    assert STATUS_FALLBACK_CODE[422] is ErrorCode.validation_failed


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


def test_fastapi_responses_returns_documented_non_2xx_models() -> None:
    assert fastapi_responses("getHealth") == {}
    assert fastapi_responses("getMe") == {
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    }
    assert fastapi_responses("listUsers") == {
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    }
    assert contracts.fastapi_responses is fastapi_responses
    with pytest.raises(KeyError, match="noSuchOperation"):
        fastapi_responses("noSuchOperation")

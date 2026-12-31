"""FastAPI-to-manifest conformance tests for the Unified API."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import pytest
from apps.core.tests.unit.conftest import TEST_PUBLIC_ORIGIN, make_test_app
from fastapi import APIRouter, FastAPI, Response
from fastapi.dependencies.models import Dependant
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute, iter_route_contexts
from fastapi.testclient import TestClient
from pydantic import BaseModel
from starlette.routing import BaseRoute, Mount

from contracts.conventions import CSRF_HEADER, CSRF_VALUE, ErrorCode, ErrorResponse
from contracts.manifest import (
    LEGACY_UNMANIFESTED,
    ROUTES,
    Binary,
    Route,
    fastapi_responses,
)
from contracts.uids import CUID2_BODY_PATTERN
from unified_api.main import get_current_user, verify_admin

BUILTIN_DOC_PATHS: frozenset[str] = frozenset(
    {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}
)
LEGACY_AUTH_DEPENDENCIES: frozenset[object] = frozenset(
    {get_current_user, verify_admin}
)
ID_PATTERN_SUFFIX = f"-{CUID2_BODY_PATTERN}$"
FOREIGN_ID_EXAMPLE = "proj-aexample0000000000000099"
FOREIGN_USER_ID_EXAMPLE = "user-aexample0000000000000099"
ID_SHAPED_SLUG_EXAMPLE = "user-aexample0000000000000001"


@dataclass(frozen=True)
class IdSlugConformanceCase:
    """Caller inputs for one implemented route with an id or slug path parameter."""

    valid_path_params: Mapping[str, str]
    headers: Mapping[str, str] = field(default_factory=dict)
    json_body: Mapping[str, Any] | None = None


# Every implemented route whose path_params model has an id or slug field must
# have an entry here so wrong-kind ids and id-shaped slugs are verified live.
ID_SLUG_CONFORMANCE_CASES: dict[str, IdSlugConformanceCase] = {}


def _collect_api_routes(
    routes: Sequence[BaseRoute], prefix: str = ""
) -> list[tuple[str, str, APIRoute]]:
    collected: list[tuple[str, str, APIRoute]] = []
    for ctx in iter_route_contexts(routes):
        route = ctx.route
        full_path = f"{prefix}{ctx.path}" if ctx.path is not None else prefix
        if isinstance(route, Mount):
            if route.routes:
                collected.extend(_collect_api_routes(route.routes, prefix=full_path))
            continue
        if isinstance(route, APIRoute) and ctx.path is not None and route.methods:
            for method in sorted(route.methods):
                collected.append((method, full_path, route))
    return collected


def _collect_dependency_callables(dependant: Dependant) -> set[object]:
    found: set[object] = set()
    stack = list(dependant.dependencies)
    while stack:
        dep = stack.pop()
        if dep.call is not None:
            found.add(dep.call)
        stack.extend(dep.dependencies)
    return found


def _published_field_names(model: type[BaseModel]) -> set[str]:
    return {
        field.alias if field.alias is not None else name
        for name, field in model.model_fields.items()
    }


def _route_2xx(route: Route) -> tuple[int, type[BaseModel] | type[Binary] | None]:
    success = [
        (status, model)
        for status, model in route.responses.items()
        if 200 <= status < 300
    ]
    assert len(success) == 1, f"{route.operation_id} must declare one 2xx response"
    return success[0]


def _path_param_kinds(route: Route) -> dict[str, str]:
    """Classify each id or slug path parameter of ``route`` as ``'id'`` or ``'slug'``."""
    if route.path_params is None:
        return {}
    schema = route.path_params.model_json_schema(mode="validation")
    props: dict[str, Any] = schema.get("properties", {})
    kinds: dict[str, str] = {}
    for name, prop in props.items():
        pattern = prop.get("pattern")
        if isinstance(pattern, str) and pattern.endswith(ID_PATTERN_SUFFIX):
            kinds[name] = "id"
        elif name == "slug" or name.endswith("_slug"):
            kinds[name] = "slug"
    return kinds


def _assert_route_conforms(route: Route, api_route: APIRoute) -> None:
    expected_status, expected_model = _route_2xx(route)
    actual_status = 200 if api_route.status_code is None else api_route.status_code
    assert actual_status == expected_status, (
        f"{route.operation_id}: status_code={actual_status}, expected {expected_status}"
    )

    if expected_model is Binary:
        assert api_route.response_model is None, (
            f"{route.operation_id}: binary route must not declare response_model"
        )
        response_class = api_route.response_class
        assert (
            isinstance(response_class, type)
            and issubclass(response_class, Response)
            and not issubclass(response_class, JSONResponse)
        ), f"{route.operation_id}: binary route must use a non-JSON Response class"
    elif expected_model is None:
        assert api_route.response_model is None, (
            f"{route.operation_id}: 204 route must not declare response_model"
        )
    else:
        assert api_route.response_model is expected_model, (
            f"{route.operation_id}: response_model={api_route.response_model!r}, "
            f"expected {expected_model!r}"
        )

    body_params = api_route.dependant.body_params
    if route.request_media_type == "multipart/form-data":
        assert not body_params, (
            f"{route.operation_id}: multipart route must parse its stream directly"
        )
    elif route.request is not None:
        assert len(body_params) == 1, (
            f"{route.operation_id}: expected 1 body param, got {len(body_params)}"
        )
        assert body_params[0].field_info.annotation is route.request, (
            f"{route.operation_id}: body param annotation "
            f"{body_params[0].field_info.annotation!r} is not {route.request!r}"
        )
    else:
        assert not body_params, (
            f"{route.operation_id}: unexpected body params {body_params!r}"
        )

    actual_query = {param.alias for param in api_route.dependant.query_params}
    if route.query is not None:
        assert actual_query == _published_field_names(route.query), (
            f"{route.operation_id}: query params {actual_query!r} != "
            f"{_published_field_names(route.query)!r}"
        )
    else:
        assert not actual_query, (
            f"{route.operation_id}: unexpected query params {actual_query!r}"
        )

    actual_path = {param.alias for param in api_route.dependant.path_params}
    if route.path_params is not None:
        assert actual_path == _published_field_names(route.path_params), (
            f"{route.operation_id}: path params {actual_path!r} != "
            f"{_published_field_names(route.path_params)!r}"
        )
    else:
        assert not actual_path, (
            f"{route.operation_id}: unexpected path params {actual_path!r}"
        )

    expected_errors = {
        status: model
        for status, model in route.responses.items()
        if not (200 <= status < 300)
    }
    declared_responses = {int(code): spec for code, spec in api_route.responses.items()}
    assert set(declared_responses) == set(expected_errors), (
        f"{route.operation_id}: declared error statuses {sorted(declared_responses)} "
        f"!= manifest {sorted(expected_errors)}"
    )
    for status, expected_err_model in expected_errors.items():
        assert declared_responses[status].get("model") is expected_err_model, (
            f"{route.operation_id} status {status}: declared model "
            f"{declared_responses[status].get('model')!r} is not {expected_err_model!r}"
        )


def _assert_422_uses_error_response_in_openapi(
    app: FastAPI, implemented: Sequence[Route]
) -> None:
    openapi = app.openapi()
    paths = openapi["paths"]
    for route in implemented:
        if 422 not in route.responses:
            continue
        op = paths[route.path][route.method.lower()]
        resp_422 = op["responses"]["422"]
        schema_ref = resp_422["content"]["application/json"]["schema"]["$ref"]
        assert schema_ref == "#/components/schemas/ErrorResponse", (
            f"{route.operation_id}: 422 schema in FastAPI OpenAPI is {schema_ref!r}, "
            "expected ErrorResponse (not HTTPValidationError)"
        )


def _assert_reverse_conformance(app: FastAPI) -> None:
    api_routes = _collect_api_routes(app.routes)
    assert api_routes, "Route traversal returned no APIRoute instances"

    implemented_keys = {
        (route.method, route.path) for route in ROUTES if route.status == "implemented"
    }
    planned_keys = {
        (route.method, route.path) for route in ROUTES if route.status == "planned"
    }
    allowed = implemented_keys | LEGACY_UNMANIFESTED

    served_by_key: dict[tuple[str, str], APIRoute] = {}
    for method, path, api_route in api_routes:
        if path in BUILTIN_DOC_PATHS:
            continue
        key = (method, path)
        assert key in allowed, (
            f"Unmanifested route in human app: {method} {path}. "
            "Add it to contracts.manifest.ROUTES or LEGACY_UNMANIFESTED."
        )
        assert key not in planned_keys, (
            f"Planned route {method} {path} is mounted on the app; "
            "flip its manifest status to 'implemented'."
        )
        served_by_key[key] = api_route

    for legacy_key in sorted(LEGACY_UNMANIFESTED):
        assert legacy_key in served_by_key, (
            f"LEGACY_UNMANIFESTED route missing from app: {legacy_key}"
        )
        deps = _collect_dependency_callables(served_by_key[legacy_key].dependant)
        assert deps & LEGACY_AUTH_DEPENDENCIES, (
            f"LEGACY_UNMANIFESTED route {legacy_key} has no authentication dependency"
        )


def test_implemented_routes_conform_to_manifest() -> None:
    app = make_test_app()
    api_routes = _collect_api_routes(app.routes)
    assert api_routes, "Route traversal returned no APIRoute instances"
    served = {(method, path): route for method, path, route in api_routes}

    implemented = [route for route in ROUTES if route.status == "implemented"]
    assert implemented, "Manifest must contain at least one implemented route"

    for route in implemented:
        key = (route.method, route.path)
        assert key in served, f"Implemented manifest route missing from app: {key}"
        _assert_route_conforms(route, served[key])

    _assert_422_uses_error_response_in_openapi(app, implemented)


def test_fastapi_responses_overrides_422_in_openapi() -> None:
    """Prove fastapi_responses replaces FastAPI's HTTPValidationError with ErrorResponse."""
    sample = FastAPI()
    sample_router = APIRouter()

    @sample_router.get(
        "/api/users",
        responses=fastapi_responses("listUsers"),
    )
    async def _list_users(limit: int = 20) -> dict[str, int]:
        return {"limit": limit}

    sample.include_router(sample_router)
    list_users_route = next(r for r in ROUTES if r.operation_id == "listUsers")
    _assert_422_uses_error_response_in_openapi(sample, [list_users_route])


def test_reverse_conformance_and_planned_routes_absent() -> None:
    app = make_test_app()
    _assert_reverse_conformance(app)

    # Negative control: adding an unmanifested route must fail the reverse check.
    extra = APIRouter()

    @extra.get("/api/x")
    async def _unmanifested() -> dict[str, bool]:
        return {"ok": True}

    app.include_router(extra)
    with pytest.raises(AssertionError, match="Unmanifested route"):
        _assert_reverse_conformance(app)


def test_path_param_kind_detection_covers_id_and_slug_routes() -> None:
    by_id = {route.operation_id: route for route in ROUTES}
    assert _path_param_kinds(by_id["getHealth"]) == {}
    assert _path_param_kinds(by_id["updateUser"]) == {"user_id": "id"}
    assert _path_param_kinds(by_id["getModelBudget"]) == {"slug": "slug"}
    assert _path_param_kinds(by_id["deleteMember"]) == {
        "project_id": "id",
        "user_id": "id",
    }


def test_implemented_id_and_slug_path_params_reject_wrong_shapes() -> None:
    implemented_with_params = [
        (route, kinds)
        for route in ROUTES
        if route.status == "implemented" and (kinds := _path_param_kinds(route))
    ]
    missing = [
        route.operation_id
        for route, _ in implemented_with_params
        if route.operation_id not in ID_SLUG_CONFORMANCE_CASES
    ]
    assert not missing, (
        "Add ID_SLUG_CONFORMANCE_CASES entries for implemented routes with "
        f"id/slug path parameters: {missing}"
    )

    if not implemented_with_params:
        return

    app = make_test_app()
    with TestClient(app) as client:
        for route, kinds in implemented_with_params:
            case = ID_SLUG_CONFORMANCE_CASES[route.operation_id]
            base_headers = dict(case.headers)
            if route.method != "GET":
                base_headers.setdefault(CSRF_HEADER, CSRF_VALUE)
                base_headers.setdefault("Origin", TEST_PUBLIC_ORIGIN)

            for param_name, kind in kinds.items():
                params = dict(case.valid_path_params)
                if kind == "id":
                    current = params[param_name]
                    params[param_name] = (
                        FOREIGN_USER_ID_EXAMPLE
                        if current.startswith("proj-")
                        else FOREIGN_ID_EXAMPLE
                    )
                else:
                    params[param_name] = ID_SHAPED_SLUG_EXAMPLE

                url = route.path.format(**params)
                response = client.request(
                    route.method, url, headers=base_headers, json=case.json_body
                )
                assert response.status_code == 422, (
                    f"{route.operation_id} ({param_name}={params[param_name]!r}): "
                    f"expected 422, got {response.status_code}"
                )
                body = ErrorResponse.model_validate(response.json())
                assert body.code is ErrorCode.validation_failed

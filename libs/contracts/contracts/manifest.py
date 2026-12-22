"""The route manifest: every route of the browser-facing API.

The OpenAPI document and the JSON Schemas are assembled from `ROUTES`. A route
that is not listed here, or in `LEGACY_UNMANIFESTED`, is not part of the
contract.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

from contracts.conventions import ApiHealthResponse


class Binary:
    """Marks a response whose body is raw bytes (`application/octet-stream`).

    Use the class itself as the response type; it is never instantiated.
    """


@dataclass(frozen=True, kw_only=True)
class Route:
    """One operation of the API.

    `permissions` lists the permission values of which the caller needs any
    one; it is empty exactly when `auth` is `public`. `constraints` states
    conditions the handler enforces beyond the permissions. `path_params`,
    `query` and `request` are models whose fields become the path parameters,
    the query parameters and the request body. A response of `None` means no
    body and is allowed only for 204. `roadmap_entry` names the roadmap entry
    that builds the backend, or `0.x` for a route that already exists.
    """

    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str
    operation_id: str
    domain: Literal["health", "identity", "projects", "catalog", "admin_jobs", "usage"]
    summary: str
    auth: Literal["public", "human"]
    permissions: tuple[str, ...] = ()
    constraints: tuple[str, ...] = ()
    path_params: type[BaseModel] | None = None
    query: type[BaseModel] | None = None
    request: type[BaseModel] | None = None
    request_media_type: Literal["application/json", "multipart/form-data"] = (
        "application/json"
    )
    responses: Mapping[int, type[BaseModel] | type[Binary] | None]
    status: Literal["planned", "implemented"]
    roadmap_entry: str


ROUTES: tuple[Route, ...] = (
    Route(
        method="GET",
        path="/health",
        operation_id="getHealth",
        domain="health",
        summary="Check that the API is running",
        auth="public",
        responses={200: ApiHealthResponse},
        status="implemented",
        roadmap_entry="0.x",
    ),
)

# Routes that exist but are deliberately not described by the manifest, as exact
# (method, path) pairs.
LEGACY_UNMANIFESTED: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/config"),
        ("POST", "/api/config"),
        # Streams its response, which an OpenAPI response model cannot describe.
        ("POST", "/v1/chat/completions"),
        # The orchestrator's workflow routes have no contract.
        ("POST", "/api/workflows"),
        ("GET", "/api/workflows/{workflow_id}/state"),
        ("POST", "/api/workflows/{workflow_id}/signal"),
    }
)


def routes_by_domain(
    routes: Sequence[Route] = ROUTES,
) -> dict[str, tuple[Route, ...]]:
    """Group routes by domain, keeping their order."""
    grouped: dict[str, list[Route]] = {}
    for route in routes:
        grouped.setdefault(route.domain, []).append(route)
    return {domain: tuple(items) for domain, items in grouped.items()}


def is_unsafe(route: Route) -> bool:
    """Return True when the route changes state, so it needs the CSRF header."""
    return route.method != "GET"

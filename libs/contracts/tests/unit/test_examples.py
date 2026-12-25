"""Tests for the committed example payloads."""

import json
from collections.abc import Iterator
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from contracts.conventions import (
    ERROR_STATUS,
    ErrorCode,
    ErrorResponse,
    format_validation_detail,
)
from contracts.export_api import OPENAPI_DIR
from contracts.identity import MeResponse, UserCreate, effective_permissions
from contracts.manifest import ROUTES, Route, is_unsafe
from contracts.openapi import ContractError, resolve_examples
from contracts.uids import is_registered_id

EXAMPLES = OPENAPI_DIR / "examples"
FILES = sorted(p.relative_to(EXAMPLES).as_posix() for p in EXAMPLES.rglob("*.json"))
INDEX = resolve_examples(ROUTES, FILES)
SCENARIOS = [
    pytest.param(route, scenario, name, id=f"{route.operation_id}-{scenario}")
    for route in ROUTES
    for scenario, name in INDEX[route.operation_id].items()
]
# The code of the primary example of each error status.
PRIMARY_CODES = {
    401: "unauthenticated",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    410: "gone",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_failed",
    429: "rate_limited",
    503: "unavailable",
}


def load(name: str) -> Any:
    return json.loads((OPENAPI_DIR / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(("route", "scenario", "name"), SCENARIOS)
def test_an_example_matches_its_response_model(
    route: Route, scenario: str, name: str
) -> None:
    status = int(scenario.split(".")[0])
    model = route.responses[status]
    assert isinstance(model, type) and issubclass(model, BaseModel)
    parsed = model.model_validate_json((OPENAPI_DIR / name).read_bytes(), strict=True)
    if isinstance(parsed, ErrorResponse):
        assert ERROR_STATUS[parsed.code] == status
        if scenario == str(status):
            expected = PRIMARY_CODES[status]
            if status == 403 and is_unsafe(route):
                expected = "csrf_failed"
            assert parsed.code == expected


def test_a_cursor_appears_only_in_a_paged_variant() -> None:
    cursors = {
        (scenario.partition(".")[2], load(name)["next_cursor"] is not None)
        for scenarios in INDEX.values()
        for scenario, name in scenarios.items()
        if "next_cursor" in load(name)
    }
    assert ("", False) in cursors
    assert ("paged", True) in cursors
    assert all(has_cursor is (variant == "paged") for variant, has_cursor in cursors)


# The files


def test_the_required_scenarios_exist() -> None:
    assert {
        "200",
        "200.observer",
        "200.ceiling",
        "200.break_glass",
        "403.identity_not_registered",
    } <= set(INDEX["getMe"])
    assert "422.login_reserved" in INDEX["createUser"]
    assert "403.forbidden" in INDEX["createUser"]
    assert "200.paged" in INDEX["listUsers"]
    assert "200.admin_all" in INDEX["listProjects"]
    assert INDEX["updateUser"]["409"] == "examples/identity/updateUser.409.json"


def test_a_removed_example_is_reported() -> None:
    files = [name for name in FILES if name != "identity/listUsers.200.json"]
    with pytest.raises(ContractError) as caught:
        resolve_examples(ROUTES, files)
    assert str(caught.value) == "missing example: listUsers 200"


def test_a_stray_example_is_reported() -> None:
    with pytest.raises(ContractError) as caught:
        resolve_examples(ROUTES, [*FILES, "identity/getUser.200.json"])
    assert str(caught.value) == "orphan example: identity/getUser.200.json"


# The contents


def _strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def test_every_id_is_a_recognisable_example_id() -> None:
    ids = {
        text
        for name in FILES
        for text in _strings(load(f"examples/{name}"))
        if is_registered_id(text)
    }
    assert ids
    assert all(text.partition("-")[2].startswith("aexample") for text in ids)


ME_EXAMPLES = [
    name for key, name in sorted(INDEX["getMe"].items()) if key.startswith("200")
]


@pytest.mark.parametrize("name", ME_EXAMPLES)
def test_the_permissions_of_a_caller_follow_from_the_roles(name: str) -> None:
    me = MeResponse.model_validate(load(name))

    def permissions(project_role: Any) -> frozenset[str]:
        return effective_permissions(
            platform_role=me.user.platform_role,
            project_role=project_role,
            surface=me.identity.surface,
            verified=me.identity.verified,
            ceiling=me.identity.capability_ceiling,
        )

    outside = permissions(None)
    assert me.permissions == sorted(outside)
    assert me.project_permissions == {
        item.project_id: sorted(permissions(item.role) - outside)
        for item in me.memberships
    }


def test_the_callers_show_what_their_names_say() -> None:
    observer = load(INDEX["getMe"]["200.observer"])
    assert [item["role"] for item in observer["memberships"]] == ["observer"]

    capped = load(INDEX["getMe"]["200.ceiling"])
    assert capped["user"]["platform_role"] == "admin"
    assert capped["identity"]["capability_ceiling"]["max_platform_role"] == "operator"
    assert "platform.users.manage" not in capped["permissions"]

    emergency = load(INDEX["getMe"]["200.break_glass"])
    assert emergency["user"]["login"] == "break-glass@local"
    assert emergency["user"]["platform_role"] == "admin"
    assert emergency["identity"] == {
        "surface": "break_glass",
        "tailnet": None,
        "external_id": "local",
        "verified": True,
        "capability_ceiling": None,
    }
    assert emergency["session"]["break_glass"] is True
    assert emergency["session"]["expires_at"] is not None


def test_an_admin_sees_other_projects_without_role_and_goals() -> None:
    items = load(INDEX["listProjects"]["200.admin_all"])["items"]
    foreign = [item for item in items if item["my_role"] is None]
    assert foreign
    assert all(item["goals"] is None for item in foreign)
    assert len(foreign) < len(items)


def test_the_shared_validation_error_is_what_the_formatter_writes() -> None:
    with pytest.raises(ValidationError) as caught:
        UserCreate.model_validate({"login": "bob", "extra": 1})
    detail = format_validation_detail(caught.value.errors())
    assert load("examples/_errors/422.json")["detail"] == detail


def test_the_reserved_login_error_has_fixed_text() -> None:
    assert load(INDEX["createUser"]["422.login_reserved"]) == {
        "detail": "login must not have the form of a platform id",
        "code": ErrorCode.login_reserved,
    }

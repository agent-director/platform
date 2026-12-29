"""Tests for the committed example payloads."""

import hashlib
import json
from collections.abc import Iterator
from datetime import timedelta
from decimal import Decimal
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from contracts.admin_jobs import (
    BUNDLE_TTL,
    EXPORT_TTL,
    AdminJob,
    AdminJobKind,
    ExportRequestCreate,
    ImportBundleUploaded,
    shared_slug_detail,
)
from contracts.catalog import LogicalModelUpdate
from contracts.conventions import (
    ERROR_STATUS,
    ErrorCode,
    ErrorResponse,
    format_validation_detail,
)
from contracts.export_api import OPENAPI_DIR, example_files
from contracts.identity import (
    INVITATION_TTL,
    MeResponse,
    ProjectInvitationList,
    UserCreate,
    effective_permissions,
)
from contracts.manifest import ROUTES, Route, is_unsafe
from contracts.openapi import ContractError, resolve_examples
from contracts.uids import is_registered_id
from contracts.usage import UsageQuery, UsageResponse

FILES = example_files()
INDEX = resolve_examples(ROUTES, FILES)
ROUTES_BY_ID = {route.operation_id: route for route in ROUTES}
SCENARIOS = [
    pytest.param(route, scenario, name, id=f"{route.operation_id}-{scenario}")
    for route in ROUTES
    for scenario, name in INDEX[route.operation_id].items()
]
# The code of the primary example of each error status.
PRIMARY_CODES = {
    400: "bad_request",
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


IMPORT_RESULTS = [
    pytest.param(payload["result"], id=f"{operation}-{scenario}")
    for operation, scenarios in INDEX.items()
    for scenario, name in scenarios.items()
    if ((payload := load(name)).get("result") or {}).get("kind") == "import"
]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


@pytest.mark.parametrize("result", IMPORT_RESULTS)
def test_an_import_result_is_what_the_importer_reports(result: dict[str, Any]) -> None:
    grants = result["role_grants"]
    assert grants == sorted(grants, key=_canonical)
    digest = hashlib.sha256(_canonical(grants).encode("utf-8")).hexdigest()
    assert result["role_grants_sha256"] == digest
    kinds = [item["kind"] for item in result["counts"]]
    assert kinds == sorted(kinds)
    assert result["conflicts_total"] == len(result["conflicts"])


def test_the_job_examples_cover_every_outcome() -> None:
    jobs = {key: load(name) for key, name in INDEX["getAdminJob"].items()}
    assert jobs["200.failed_signature_invalid"]["error"]["code"] == "signature_invalid"
    assert jobs["200.failed_bundle_invalid"]["error"] == {
        "code": "bundle_invalid",
        "message": "the importer refused the bundle; see the Job log",
    }
    assert jobs["200.cancelled"]["state"] == "cancelled"
    assert (jobs["200.expired"]["state"], jobs["200.expired"]["result"]) == (
        "expired",
        None,
    )
    exported = jobs["200"]
    assert exported["result"]["download_path"] == (
        f"/api/admin/jobs/{exported['id']}/download"
    )
    assert load(INDEX["createExport"]["202"])["state"] == "pending"


JOB_OPERATIONS = ("createExport", "createImport", "getAdminJob", "cancelAdminJob")


def test_the_times_of_the_job_examples_follow_the_lifetimes() -> None:
    payloads = [
        load(name)
        for operation in JOB_OPERATIONS
        for scenario, name in INDEX[operation].items()
        if scenario.startswith("2")
    ]
    payloads += load(INDEX["listAdminJobs"]["200"])["items"]
    jobs = [AdminJob.model_validate(payload) for payload in payloads]
    assert {job.kind for job in jobs} == set(AdminJobKind)
    for job in jobs:
        expected = job.created_at + EXPORT_TTL if job.kind == "export" else None
        assert job.expires_at == expected


def test_the_import_example_starts_while_its_bundle_exists() -> None:
    uploaded = ImportBundleUploaded.model_validate(
        load(INDEX["uploadImportBundle"]["201"])
    )
    started = AdminJob.model_validate(load(INDEX["createImport"]["202"])).created_at
    assert uploaded.expires_at - BUNDLE_TTL < started < uploaded.expires_at


def test_the_grant_example_shows_every_scope_and_a_model_binding() -> None:
    result = load(INDEX["getAdminJob"]["200.import_role_grants"])["result"]
    assert result["applied"] is False
    grants = result["role_grants"]
    assert {item["scope"] for item in grants} == {
        "platform",
        "project",
        "identity",
        "credential",
        "account",
    }
    uses = [item["used_by"] for item in grants if item["used_by"] is not None]
    assert uses == [
        "model_deployments:alice@example.com/platform-default/0",
        "project_logical_model_bindings:alice@example.com/payments/platform-default/0",
        "project_integration_bindings:alice@example.com/payments/tracker",
    ]


def test_the_conflict_example_shows_every_format_of_the_importer() -> None:
    result = load(INDEX["getAdminJob"]["200.import_conflicts"])["result"]
    assert result["conflicts"] == [
        "credentials: alice@example.com/-/gateway",
        "credentials: id=cred-aexample0000000000000001",
        "credentials: target not empty",
        "repo_bindings: alice@example.com/payments#position=0",
        "repo_bindings: target not empty",
        "users: target not empty",
        "project_risk_profiles: a record time is later than this database's clock",
    ]
    # The bundle has two credentials. The one whose name is free is still a grant.
    assert [item["credential_ref"] for item in result["role_grants"]] == [
        "alice@example.com/gateway-2"
    ]


def test_the_invitation_examples_belong_together() -> None:
    listed = load(INDEX["listMyInvitations"]["200"])
    (invitation,) = ProjectInvitationList.model_validate(listed).items
    assert invitation.expires_at - invitation.invited_at == INVITATION_TTL
    fields = ("project_id", "project_slug", "project_name", "role")
    accepted = load(INDEX["acceptInvitation"]["200"])
    assert accepted == {field: listed["items"][0][field] for field in fields}


def test_a_shared_slug_names_owners_that_a_request_can_send() -> None:
    error = load(INDEX["createExport"]["409.shared_slug"])
    assert error["code"] == "conflict"
    owners = json.loads(f"[{error['detail'].rpartition(': ')[2]}]")
    assert len(owners) == 2
    assert error["detail"] == shared_slug_detail(owners)
    recipient = "age1grhnukav5mpa5u3r8jzlka2d727fuzuq44xjy9q725yzchx9pspqvw7mn0"
    for owner in owners:
        request = ExportRequestCreate(
            project_slug="payments", project_owner=owner, recipient=recipient
        )
        assert request.project_owner == owner


def test_a_new_project_has_no_members() -> None:
    project = load(INDEX["createProject"]["201"])
    assert (project["my_role"], project["goals"]) == (None, None)


def test_the_user_list_holds_every_member_of_the_example_project() -> None:
    users = [item["id"] for item in load(INDEX["listUsers"]["200"])["items"]]
    members = load(INDEX["listMembers"]["200"])["items"]
    assert users == [item["user"]["id"] for item in members]


def test_the_cost_example_covers_30_days_for_each_group() -> None:
    usage = UsageResponse.model_validate(load(INDEX["getUsageCosts"]["200"]))
    assert usage.query.group_by == ["project", "logical_model"]
    assert usage.query.range_end - usage.query.range_start == timedelta(days=30)
    days = [usage.query.range_start + timedelta(days=day) for day in range(30)]
    assert len(usage.series) == 2
    for series in usage.series:
        assert list(series.group) == usage.query.group_by
        assert [point.bucket_start for point in series.points] == days


def test_the_cost_examples_name_the_project_they_are_limited_to() -> None:
    platform = load(INDEX["getUsageCosts"]["200"])
    project = load(INDEX["getProjectUsageCosts"]["200"])
    assert platform["query"]["project_id"] is None
    assert project["query"]["project_id"] == load(INDEX["getProject"]["200"])["id"]


def test_a_range_that_is_too_long_gives_the_documented_error() -> None:
    payload = {
        "range_start": "2026-01-01T00:00:00Z",
        "range_end": "2027-05-16T00:00:00Z",
        "granularity": "day",
    }
    with pytest.raises(ValidationError) as caught:
        UsageQuery.model_validate(payload)
    assert load(INDEX["getUsageCosts"]["422.range_too_long"]) == {
        "detail": format_validation_detail(caught.value.errors()),
        "code": ErrorCode.validation_failed,
    }


def test_the_budget_examples_show_every_state() -> None:
    reached = {None: "ok", "deprioritize": "pressure"}
    reached |= {"divert": "diverting", "hard_stop": "stopped"}
    states = {}
    for scenario, name in INDEX["getModelBudget"].items():
        if not scenario.startswith("200"):
            continue
        budget = load(name)
        states[scenario] = budget["state"]
        if budget["limit"] is None:
            continue
        share = Decimal(budget["spent"]) / Decimal(budget["limit"]) * 100
        crossed = [None]
        for threshold in budget["thresholds"]:
            assert (threshold["crossed_at"] is not None) is (
                share >= threshold["percent"]
            )
            if threshold["crossed_at"] is not None:
                crossed.append(threshold["action"])
        assert budget["state"] == reached[crossed[-1]]
    assert states == {
        "200": "ok",
        "200.unbudgeted": "unbudgeted",
        "200.pressure": "pressure",
        "200.diverting": "diverting",
        "200.stopped": "stopped",
    }


def test_the_quota_example_shows_a_provider_that_reports_nothing() -> None:
    items = load(INDEX["getModelQuota"]["200"])["items"]
    unknown = [item for item in items if item["source"] == "unknown"]
    assert [
        (item["remaining_requests"], item["remaining_tokens"], item["resets_at"])
        for item in unknown
    ] == [(None, None, None)]
    assert len(items) == 2


MODEL_EXAMPLES = [
    pytest.param(model, id=f"{operation}-{scenario}-{model['definition']['slug']}")
    for operation, scenarios in INDEX.items()
    for scenario, name in scenarios.items()
    if ROUTES_BY_ID[operation].domain == "catalog" and scenario.startswith("2")
    for model in load(name).get("items", [load(name)])
    if "definition" in model
]


@pytest.mark.parametrize("model", MODEL_EXAMPLES)
def test_a_client_can_send_back_the_model_of_an_example(model: dict[str, Any]) -> None:
    content = {key: model[key] for key in ("definition", "deployment_credentials")}
    LogicalModelUpdate.model_validate({**content, "expected_version": model["version"]})
    assert model["reconcile"]["desired_version"] == model["version"]
    known = {item["slug"] for item in load(INDEX["listCredentials"]["200"])["items"]}
    assert set(model["deployment_credentials"]) - {None} <= known


def test_the_catalog_examples_show_the_required_models() -> None:
    chain = load(INDEX["getModel"]["200"])["definition"]["deployments"]
    assert len(chain) == 2
    in_cluster = load(INDEX["getModel"]["200.in_cluster"])["definition"]
    (deployment,) = in_cluster["deployments"]
    assert in_cluster["cache_enabled"] is False
    assert deployment["api_base"] == "https://llama-server.models.svc:8443"
    assert deployment["extra_body"] == {
        "cache_prompt": False,
        "lora": [{"id": 0, "scale": 0.5}],
    }
    assert load(INDEX["createModel"]["201"])["is_global"] is False
    listed = load(INDEX["listModels"]["200"])["items"]
    slugs = [item["definition"]["slug"] for item in listed]
    assert slugs == sorted(slugs)
    assert load(INDEX["reconcileModels"]["202"])["desired_models"] == len(listed)


def test_the_status_examples_show_what_their_names_say() -> None:
    states = {
        scenario: load(name)["state"]
        for scenario, name in INDEX["getModelStatus"].items()
        if scenario.startswith("200")
    }
    assert states == {
        "200": "applied",
        "200.drifted": "drifted",
        "200.failed": "failed",
    }


def test_the_catalog_errors_have_fixed_text() -> None:
    assert load(INDEX["updateModel"]["409"])["detail"] == (
        "the model has changed since the version in expected_version"
    )
    assert load(INDEX["updateModel"]["422.slug_mismatch"]) == {
        "detail": "definition.slug must equal the slug in the path",
        "code": ErrorCode.validation_failed,
    }
    assert load(INDEX["bindProjectModel"]["409"])["detail"] == (
        "a model cannot be bound to an archived project"
    )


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

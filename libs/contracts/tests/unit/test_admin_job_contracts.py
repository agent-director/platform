"""Tests for the admin export and import job contracts."""

import hashlib
import json
from datetime import timedelta
from typing import Any

import pytest
from jsonschema import Draft202012Validator
from pydantic import BaseModel, TypeAdapter, ValidationError

import contracts
from contracts import admin_jobs
from contracts.admin_jobs import (
    ADMIN_JOB_TRANSITIONS,
    BUNDLE_TTL,
    EXPORT_TTL,
    FINISHED_JOB_STATES,
    MAX_BUNDLE_BYTES,
    PENDING_TIMEOUT,
    AdminJob,
    AdminJobError,
    AdminJobErrorCode,
    AdminJobKind,
    AdminJobQuery,
    AdminJobState,
    AgeRecipient,
    ExportRequestCreate,
    ExportResult,
    ImportBundleUpload,
    ImportBundleUploaded,
    ImportCount,
    ImportRequestCreate,
    ImportResult,
    RoleGrant,
    bech32_checksum_is_valid,
    shared_slug_detail,
)
from contracts.conventions import (
    ErrorCode,
    ErrorResponse,
    format_validation_detail,
)

JOB = "job-aexample0000000000000001"
BUNDLE = "bundle-aexample0000000000000001"
CREDENTIAL = "cred-aexample0000000000000001"
ACCOUNT = "acct-aexample0000000000000001"
TIME = "2026-01-20T10:00:00Z"
SHA = "a" * 64
EMPTY_GRANTS_SHA = hashlib.sha256(b"[]").hexdigest()


def refused(model: type[BaseModel], payload: dict[str, Any]) -> str:
    """Return the validation detail of a payload that `model` refuses."""
    with pytest.raises(ValidationError) as caught:
        model.model_validate(payload)
    return format_validation_detail(caught.value.errors())


# Constants and states


def test_limits_and_lifetimes() -> None:
    assert MAX_BUNDLE_BYTES == 64 * 1024 * 1024
    assert (BUNDLE_TTL, EXPORT_TTL, PENDING_TIMEOUT) == (
        timedelta(hours=1),
        timedelta(hours=24),
        timedelta(minutes=15),
    )


def test_enum_values() -> None:
    assert [*AdminJobKind] == ["export", "import"]
    assert [*AdminJobErrorCode] == [
        "signature_invalid",
        "signature_absent",
        "revision_mismatch",
        "role_grants_refused",
        "role_grants_changed",
        "conflict",
        "bundle_missing",
        "bundle_invalid",
        "bundle_hash_mismatch",
        "bundle_too_large",
        "timeout",
        "internal",
    ]


def test_the_transitions_cover_every_state() -> None:
    assert dict(ADMIN_JOB_TRANSITIONS) == {
        "pending": {"running", "cancelled", "failed"},
        "running": {"succeeded", "failed"},
        "succeeded": {"expired"},
        "failed": set(),
        "cancelled": set(),
        "expired": set(),
    }
    assert set(ADMIN_JOB_TRANSITIONS) == set(AdminJobState)
    assert FINISHED_JOB_STATES == {"succeeded", "failed", "cancelled", "expired"}


def test_the_transitions_are_read_only() -> None:
    table: Any = ADMIN_JOB_TRANSITIONS
    with pytest.raises(TypeError):
        table["failed"] = frozenset({"running"})


# The recipient

# A public key whose private key was never stored.
RECIPIENT = "age1grhnukav5mpa5u3r8jzlka2d727fuzuq44xjy9q725yzchx9pspqvw7mn0"
NOT_A_KEY = "must be an age X25519 public key, which starts with age1"


@pytest.mark.parametrize(
    ("text", "valid"),
    [
        ("A12UEL5L", True),
        ("a12uel5l", True),
        ("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", True),
        ("split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", True),
        (RECIPIENT, True),
        ("a12uel5m", False),
        ("a12UEL5L", False),
        ("", False),
        ("pzry9x0s0muk", False),
        ("1pzry9x0s0muk", False),
        ("x1b4n0q5v", False),
        ("li1dgmt3", False),
        # The checksum of Bech32m, a later variant.
        ("a1lqfn3a", False),
        ("a12uel5\N{LATIN SMALL LETTER L WITH STROKE}", False),
    ],
)
def test_the_bech32_checksum(text: str, valid: bool) -> None:
    assert bech32_checksum_is_valid(text) is valid


@pytest.mark.parametrize(
    "value",
    [
        RECIPIENT,
        # `age1pq` can start an X25519 key; only `age1pq1` is another key type.
        "age1pqhnukav5mpa5u3r8jzlka2d727fuzuq44xjy9q725yzchx9pspq4k7053",
    ],
)
def test_a_public_key_is_a_recipient(value: str) -> None:
    assert ExportRequestCreate(recipient=value).recipient == value


# Built from two parts, so that a secret scan of this file finds no private key.
PRIVATE_KEY = "AGE-SECRET-" + "KEY-1" + RECIPIENT[4:].upper()
BAD_RECIPIENTS: dict[str, tuple[str, str]] = {
    "too-short": (RECIPIENT[:-1], NOT_A_KEY),
    "too-long": (RECIPIENT + "q", NOT_A_KEY),
    "character-1": (RECIPIENT[:20] + "1" + RECIPIENT[21:], NOT_A_KEY),
    "character-b": (RECIPIENT[:20] + "b" + RECIPIENT[21:], NOT_A_KEY),
    "character-i": (RECIPIENT[:20] + "i" + RECIPIENT[21:], NOT_A_KEY),
    "character-o": (RECIPIENT[:20] + "o" + RECIPIENT[21:], NOT_A_KEY),
    "uppercase": (RECIPIENT.upper(), NOT_A_KEY),
    "trailing-newline": (RECIPIENT + "\n", NOT_A_KEY),
    "leading-space": (" " + RECIPIENT, NOT_A_KEY),
    "checksum": (RECIPIENT[:-1] + "q", NOT_A_KEY),
    # A correct checksum over 32 bytes whose padding bits are not zero.
    "padding": (
        "age1grhnukav5mpa5u3r8jzlka2d727fuzuq44xjy9q725yzchx9pspp3c2wwa",
        NOT_A_KEY,
    ),
    "private-key": (PRIVATE_KEY, NOT_A_KEY),
    "post-quantum": (
        "age1pq1" + RECIPIENT[4:],
        "post-quantum recipients are not supported; use `age-keygen -pq=false`",
    ),
}


@pytest.mark.parametrize(
    ("value", "message"), BAD_RECIPIENTS.values(), ids=list(BAD_RECIPIENTS)
)
def test_a_refused_recipient_never_appears_in_the_error(
    value: str, message: str
) -> None:
    with pytest.raises(ValidationError) as caught:
        ExportRequestCreate(recipient=value)
    errors = caught.value.errors()
    assert [error["msg"] for error in errors] == [f"Value error, {message}"]
    assert format_validation_detail(errors) == f"recipient: Value error, {message}"
    text = str(caught.value)
    assert "input_value" not in text
    assert value[8:20] not in text


@pytest.mark.parametrize("value", [[PRIVATE_KEY], {"key": PRIVATE_KEY}, 734_512, None])
def test_a_recipient_that_is_no_text_never_appears_in_the_error(value: object) -> None:
    with pytest.raises(ValidationError) as caught:
        ExportRequestCreate.model_validate({"recipient": value})
    errors = caught.value.errors()
    assert [error["msg"] for error in errors] == ["Input should be a valid string"]
    assert format_validation_detail(errors) == (
        "recipient: Input should be a valid string"
    )
    text = str(caught.value)
    assert "input_value" not in text
    assert "734512" not in text
    assert PRIVATE_KEY[8:20] not in text


def test_the_schema_of_a_recipient_shows_its_pattern() -> None:
    assert TypeAdapter(AgeRecipient).json_schema() == {
        "type": "string",
        "pattern": "^age1[02-9ac-hj-np-z]{58}$",
    }


# Requests


def test_export_request() -> None:
    assert ExportRequestCreate(recipient=RECIPIENT).model_dump() == {
        "scope": "definitions",
        "project_slug": None,
        "project_owner": None,
        "recipient": RECIPIENT,
    }
    assert refused(
        ExportRequestCreate, {"recipient": RECIPIENT, "scope": "records"}
    ) == ("scope: Input should be 'definitions'")
    assert refused(
        ExportRequestCreate, {"recipient": RECIPIENT, "project_slug": JOB}
    ) == ("project_slug: Value error, slug must not be an id")


def export_of(owner: str) -> dict[str, Any]:
    return {"recipient": RECIPIENT, "project_slug": "a", "project_owner": owner}


@pytest.mark.parametrize(
    ("owner", "expected"),
    [
        ("alice@example.com", "alice@example.com"),
        (" Alice@Example.com ", "alice@example.com"),
        ("\talice\n", "alice"),
        # The API never creates such a login, but an import can store it.
        ("a b", "a b"),
        ("a" * 320, "a" * 320),
        ("", None),
        ("a/b", None),
        ("a\nb", None),
        ("a\x00", None),
        ("a\x7fb", None),
        ("a" * 321, None),
    ],
)
def test_the_owner_of_a_project(owner: str, expected: str | None) -> None:
    schema = Draft202012Validator(ExportRequestCreate.model_json_schema())
    assert schema.is_valid(export_of(owner)) is (expected is not None)
    if expected is None:
        detail = refused(ExportRequestCreate, export_of(owner))
        assert detail.startswith("project_owner: String should ")
    else:
        request = ExportRequestCreate.model_validate(export_of(owner))
        assert request.project_owner == expected


@pytest.mark.parametrize("slug", [{}, {"project_slug": None}])
def test_an_owner_needs_a_slug(slug: dict[str, None]) -> None:
    payload = {"recipient": RECIPIENT, "project_owner": "alice", **slug}
    assert refused(ExportRequestCreate, payload) == (
        "Value error, project_owner needs project_slug"
    )
    assert ExportRequestCreate.model_json_schema()["x-constraints"] == [
        "project_owner needs project_slug"
    ]


def import_request(**changes: Any) -> dict[str, Any]:
    return {"bundle_id": BUNDLE, "expected_sha256": SHA, "merge": True, **changes}


def test_an_import_is_a_dry_run_without_grants_by_default() -> None:
    assert ImportRequestCreate.model_validate(import_request()).model_dump() == {
        "bundle_id": BUNDLE,
        "expected_sha256": SHA,
        "apply": False,
        "merge": True,
        "allow_role_grants": False,
        "expected_role_grants_sha256": None,
    }


def test_merge_has_no_default() -> None:
    payload = import_request()
    del payload["merge"]
    assert refused(ImportRequestCreate, payload) == "merge: Field required"


@pytest.mark.parametrize("field", ["apply", "merge", "allow_role_grants"])
@pytest.mark.parametrize("value", ["off", "yes", "true", 1, 0.0], ids=repr)
def test_an_import_flag_is_a_json_boolean(field: str, value: object) -> None:
    assert refused(ImportRequestCreate, import_request(**{field: value})) == (
        f"{field}: Input should be a valid boolean"
    )
    schema = ImportRequestCreate.model_json_schema()["properties"][field]
    assert schema["type"] == "boolean"


def test_the_texts_say_what_counts_as_a_grant() -> None:
    grants = ImportResult.model_fields["role_grants"].description
    flag = ImportRequestCreate.model_fields["allow_role_grants"].description
    assert grants is not None
    assert flag is not None
    for kind in (
        "break-glass",
        "project admin",
        "identity",
        "credential",
        "outside account",
        "area",
    ):
        assert kind in grants
    for text in (grants, flag):
        assert "New viewers and project members who are not admins" in text


GRANTS_HASH_RULE = (
    "expected_role_grants_sha256 is required when apply and allow_role_grants are "
    "both true"
)


@pytest.mark.parametrize("apply", [True, False])
@pytest.mark.parametrize("allow", [True, False])
@pytest.mark.parametrize("sha256", [SHA, None])
def test_applying_grants_needs_the_hash_of_the_reviewed_grants(
    apply: bool, allow: bool, sha256: str | None
) -> None:
    payload = import_request(
        apply=apply, allow_role_grants=allow, expected_role_grants_sha256=sha256
    )
    if apply and allow and sha256 is None:
        assert refused(ImportRequestCreate, payload) == (
            f"Value error, {GRANTS_HASH_RULE}"
        )
    else:
        ImportRequestCreate.model_validate(payload)


def test_the_schema_states_the_rule_for_grants() -> None:
    assert ImportRequestCreate.model_json_schema()["x-constraints"] == [
        GRANTS_HASH_RULE
    ]


@pytest.mark.parametrize(
    "value", ["3f2504e0-4f89-41d3-9a0c-0305e82c3301", JOB, BUNDLE + "\n"]
)
def test_a_bundle_id_is_only_a_bundle_id(value: str) -> None:
    detail = refused(ImportRequestCreate, import_request(bundle_id=value))
    assert detail.startswith("bundle_id: String should match pattern")


@pytest.mark.parametrize("value", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, SHA + "\n"])
@pytest.mark.parametrize("field", ["expected_sha256", "expected_role_grants_sha256"])
def test_a_sha256_is_64_lowercase_digits(field: str, value: str) -> None:
    detail = refused(ImportRequestCreate, import_request(**{field: value}))
    assert detail.startswith(f"{field}: String should match pattern")


def test_an_upload_is_one_binary_part() -> None:
    schema = ImportBundleUpload.model_json_schema()
    assert schema["required"] == ["bundle"]
    assert schema["properties"]["bundle"]["type"] == "string"
    assert schema["properties"]["bundle"]["format"] == "binary"


@pytest.mark.parametrize(
    ("size", "valid"),
    [(0, False), (1, True), (MAX_BUNDLE_BYTES, True), (MAX_BUNDLE_BYTES + 1, False)],
)
def test_the_size_of_a_bundle(size: int, valid: bool) -> None:
    uploaded = {
        "bundle_id": BUNDLE,
        "sha256": SHA,
        "size_bytes": size,
        "expires_at": TIME,
    }
    payloads: list[tuple[type[BaseModel], dict[str, Any]]] = [
        (ImportBundleUploaded, uploaded),
        (ExportResult, {**EXPORTED, "size_bytes": size}),
    ]
    for model, payload in payloads:
        if valid:
            model.model_validate(payload)
        else:
            assert refused(model, payload).startswith("size_bytes: Input should be")


def test_job_query() -> None:
    query = AdminJobQuery.model_validate({"kind": "import", "state": "failed"})
    assert (query.kind, query.state) == ("import", "failed")
    assert AdminJobQuery().model_dump() == {
        "cursor": None,
        "limit": 50,
        "kind": None,
        "state": None,
    }


# Role grants

GRANT_KEYS = [
    "scope",
    "login",
    "role",
    "project_owner",
    "project_slug",
    "identity",
    "tailnet",
    "verified",
    "memberships",
    "break_glass",
    "credential_ref",
    "credential_id",
    "used_by",
    "target",
]


def grant(scope: str, **values: Any) -> dict[str, Any]:
    entry: dict[str, Any] = dict.fromkeys(GRANT_KEYS)
    return {**entry, "scope": scope, "break_glass": False, **values}


OWNER = "alice@example.com"
GRANTS = [
    grant("platform", login="dave@example.com", role="admin"),
    grant("platform", login="break-glass@local", role="admin", break_glass=True),
    grant(
        "project",
        login="dave@example.com",
        role="admin",
        project_owner=OWNER,
        project_slug="payments",
    ),
    grant(
        "identity",
        login="bob@example.com",
        role="operator",
        identity="tailscale:bob@example.com",
        tailnet="example.com",
        verified=True,
        memberships=[f"{OWNER}/payments:member"],
    ),
    grant(
        "credential",
        credential_ref=f"{OWNER}/payments/gateway",
        credential_id=CREDENTIAL,
    ),
    grant(
        "credential",
        credential_ref=f"{OWNER}/gateway",
        credential_id=CREDENTIAL,
        used_by=f"project_logical_model_bindings:{OWNER}/payments/default/0",
        target={
            "provider": "openai",
            "upstream_model": "example-large",
            "api_base": None,
            "query_params": {"region": "Z\N{LATIN SMALL LETTER U WITH DIAERESIS}rich"},
            "extra_body": {"temperature": 0.1, "top_k": 1, "limits": {"n": [1.0, 2]}},
        },
    ),
    grant(
        "account",
        login="bob@example.com",
        used_by=f"project_integration_bindings:{OWNER}/payments/tracker",
        target={
            "integration": "tracker",
            "transport": {"kind": "http", "url": "https://mcp.example.com/t"},
            "config": {"settings": {}},
            "access": "read",
            "account": {
                "id": ACCOUNT,
                "slug": "bob-tracker",
                "provider": "tracker",
                "kind": "person",
                "represents": "bob@example.com",
                "area": "work",
            },
        },
    ),
    grant(
        "account",
        project_owner=OWNER,
        project_slug="payments",
        target={"areas": ["personal", "work"]},
    ),
]


def dumps(value: object) -> str:
    # The importer hashes this text.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def grants_sha256(entries: list[dict[str, Any]]) -> str:
    text = dumps(sorted(entries, key=dumps))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_a_grant_list_keeps_its_hash() -> None:
    assert {entry["scope"] for entry in GRANTS} == {
        "platform",
        "project",
        "identity",
        "credential",
        "account",
    }
    read = [RoleGrant.model_validate(entry).model_dump() for entry in GRANTS]
    assert dumps(read) == dumps(GRANTS)
    assert grants_sha256(read) == grants_sha256(GRANTS)
    sent = [
        RoleGrant.model_validate_json(json.dumps(entry), strict=True).model_dump_json()
        for entry in GRANTS
    ]
    assert grants_sha256([json.loads(text) for text in sent]) == grants_sha256(GRANTS)


def test_every_key_of_a_grant_is_always_present() -> None:
    assert list(RoleGrant.model_fields) == GRANT_KEYS
    for key in GRANT_KEYS:
        payload = {k: v for k, v in GRANTS[0].items() if k != key}
        assert refused(RoleGrant, payload) == f"{key}: Field required"


@pytest.mark.parametrize(
    ("changes", "location"),
    [
        ({"scope": "run"}, "scope"),
        ({"role": "member"}, "role"),
        ({"break_glass": None}, "break_glass"),
        ({"credential_id": JOB}, "credential_id"),
        ({"project_slug": JOB}, "project_slug"),
        ({"other": 1}, "<unknown field>"),
    ],
)
def test_a_grant_refuses(changes: dict[str, Any], location: str) -> None:
    detail = refused(RoleGrant, {**GRANTS[0], **changes})
    assert detail.startswith(f"{location}: ")


# Jobs

EXPORTED: dict[str, Any] = {
    "kind": "export",
    "sha256": SHA,
    "size_bytes": 1,
    "download_path": f"/api/admin/jobs/{JOB}/download",
}
IMPORTED: dict[str, Any] = {
    "kind": "import",
    "signature": "valid",
    "applied": True,
    "counts": [{"kind": "users", "count": 0}],
    "conflicts": [],
    "conflicts_total": 0,
    "role_grants": [],
    "role_grants_sha256": EMPTY_GRANTS_SHA,
}
FAILURE = {"code": "timeout", "message": "the job took too long"}


def job(kind: str, state: str, **changes: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": JOB,
        "kind": kind,
        "state": state,
        "requested_by": {
            "id": "user-aexample0000000000000001",
            "login": OWNER,
            "display_name": "Alice",
            "platform_role": "admin",
        },
        "created_at": TIME,
        "started_at": None,
        "finished_at": None if state in ("pending", "running") else TIME,
        "expires_at": "2026-01-21T10:00:00Z" if kind == "export" else None,
        "error": FAILURE if state == "failed" else None,
        "result": None,
    }
    if state == "succeeded":
        payload["result"] = EXPORTED if kind == "export" else IMPORTED
    return {**payload, **changes}


KINDS_AND_STATES = [
    (kind, state)
    for kind in AdminJobKind
    for state in AdminJobState
    if (kind, state) != ("import", "expired")
]


@pytest.mark.parametrize(("kind", "state"), KINDS_AND_STATES)
def test_a_job_in_every_state(kind: str, state: str) -> None:
    parsed = AdminJob.model_validate(job(kind, state))
    assert parsed.model_dump(mode="json") == job(kind, state)
    if state == "succeeded":
        expected = ExportResult if kind == "export" else ImportResult
        assert type(parsed.result) is expected


@pytest.mark.parametrize("state", AdminJobState)
def test_the_fields_of_a_job_follow_its_state(state: str) -> None:
    given = job("export", state)
    rules: dict[str, tuple[str, Any]] = {
        "result": ("result is set exactly when the state is succeeded", EXPORTED),
        "error": ("error is set exactly when the state is failed", FAILURE),
        "finished_at": ("finished_at is set exactly when the job is finished", TIME),
    }
    for field, (message, value) in rules.items():
        flipped = value if given[field] is None else None
        assert refused(AdminJob, {**given, field: flipped}) == f"Value error, {message}"


def test_only_an_export_expires() -> None:
    AdminJob.model_validate(job("export", "expired"))
    assert refused(AdminJob, job("import", "expired")) == (
        "Value error, only an export expires"
    )


def test_a_download_path_names_its_own_job() -> None:
    other = "/api/admin/jobs/job-aexample0000000000000002/download"
    result = {**EXPORTED, "download_path": other}
    assert refused(AdminJob, job("export", "succeeded", result=result)) == (
        "Value error, download_path must name the job that holds it"
    )


@pytest.mark.parametrize("signature", ["valid", "absent", "invalid"])
@pytest.mark.parametrize("applied", [True, False])
def test_only_a_valid_bundle_is_applied(signature: str, applied: bool) -> None:
    result = {**IMPORTED, "signature": signature, "applied": applied}
    if applied and signature != "valid":
        assert refused(ImportResult, result) == (
            "Value error, only a bundle with a valid signature can be applied"
        )
    else:
        ImportResult.model_validate(result)


def test_the_text_of_merge_says_what_is_refused() -> None:
    description = ImportRequestCreate.model_fields["merge"].description
    assert description is not None
    assert "a table that it writes to holds any row" in description


def test_a_result_belongs_to_the_kind_of_its_job() -> None:
    message = "Value error, result and job must have the same kind"
    assert refused(AdminJob, job("export", "succeeded", result=IMPORTED)) == message
    assert refused(AdminJob, job("import", "succeeded", result=EXPORTED)) == message
    mixed = {**EXPORTED, "kind": "import"}
    detail = refused(AdminJob, job("import", "succeeded", result=mixed))
    assert "result.import.signature: Field required" in detail


@pytest.mark.parametrize(
    "path",
    [
        f"https://attacker.example/api/admin/jobs/{JOB}/download",
        f"//attacker.example/api/admin/jobs/{JOB}/download",
        f"/api/admin/jobs/{BUNDLE}/download",
        f"/api/admin/jobs/{JOB}/cancel",
        f"/api/admin/jobs/{JOB}/download?x=1",
        "/api/users",
    ],
)
def test_a_download_path_is_the_download_route(path: str) -> None:
    detail = refused(ExportResult, {**EXPORTED, "download_path": path})
    assert detail.startswith("download_path: String should match pattern")


def test_the_limits_of_a_result() -> None:
    listed = {**IMPORTED, "conflicts": ["x"] * 200, "conflicts_total": 5000}
    assert ImportResult.model_validate(listed).conflicts_total == 5000
    too_many = refused(ImportResult, {**listed, "conflicts": ["x"] * 201})
    assert too_many.startswith("conflicts: List should have at most 200 items")
    negative = refused(ImportResult, {**listed, "conflicts_total": -1})
    assert negative.startswith("conflicts_total: Input should be greater than")
    assert refused(ImportCount, {"kind": "users", "count": -1}).startswith("count: ")


def test_the_limit_of_an_error_message() -> None:
    AdminJobError(code=AdminJobErrorCode.internal, message="x" * 500)
    detail = refused(AdminJobError, {"code": "internal", "message": "x" * 501})
    assert detail.startswith("message: String should have at most 500")


def test_the_description_of_finished_at_covers_an_expired_export() -> None:
    description = AdminJob.model_fields["finished_at"].description
    assert description is not None
    assert "An expired export keeps it." in description


# Every model

REQUESTS = {"ExportRequestCreate", "ImportRequestCreate", "AdminJobQuery"}
MODELS = [
    member
    for member in vars(admin_jobs).values()
    if isinstance(member, type)
    and issubclass(member, BaseModel)
    and member.__module__ == admin_jobs.__name__
]


@pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
def test_models_are_frozen_and_only_requests_have_defaults(
    model: type[BaseModel],
) -> None:
    assert model.model_config.get("frozen") is True
    assert model.model_config.get("extra") == "forbid"
    if model.__name__ not in REQUESTS:
        assert all(field.is_required() for field in model.model_fields.values())


def test_the_checksum_helper_is_not_part_of_the_package_interface() -> None:
    assert "bech32_checksum_is_valid" not in contracts.__all__


# The refusal of a shared slug


@pytest.mark.parametrize(
    ("owners", "expected"),
    [
        (["bob", "a b"], 'one of: "a b", "bob"'),
        (["a, b", "c"], 'one of: "a, b", "c"'),
        (["a", "b, c"], 'one of: "a", "b, c"'),
        (['a", "b', "c\\"], r'one of: "a\", \"b", "c\\"'),
        (["é"], 'one of: "é"'),
        (["x" * 320, "y" * 320], 'one of: "' + "x" * 320 + '"'),
        (["x" * 320, "y" * 320, "zoe"], 'one of: "' + "x" * 320 + '", "zoe"'),
        (["a\tb", "x" * 321, "bob"], 'one of: "bob"'),
        (["a\tb", "x" * 321], "the login of one of them"),
    ],
    ids=[
        "sorted",
        "comma-in-the-first",
        "comma-in-the-second",
        "quote-and-backslash",
        "not-ascii",
        "too-long",
        "skips-one",
        "not-sendable",
        "none",
    ],
)
def test_the_shared_slug_detail_names_owners_that_fit(
    owners: list[str], expected: str
) -> None:
    detail = shared_slug_detail(owners)
    assert detail == (
        "projects of several owners have this slug; set project_owner to " + expected
    )
    ErrorResponse(detail=detail, code=ErrorCode.conflict)


def test_an_owner_is_measured_again_once_lowercased() -> None:
    grows = "\u0130"
    assert len(grows.lower()) == 2
    fits = {"recipient": RECIPIENT, "project_slug": "a"}
    accepted = ExportRequestCreate(**fits, project_owner="x" * 318 + grows)
    assert accepted.project_owner is not None
    assert len(accepted.project_owner) == 320
    ExportRequestCreate.model_validate(accepted.model_dump())
    detail = refused(ExportRequestCreate, {**fits, "project_owner": "x" * 319 + grows})
    assert detail == (
        "project_owner: Value error, must be at most 320 characters once lowercased"
    )


def test_merge_says_that_records_are_never_imported() -> None:
    text = ImportRequestCreate.model_fields["merge"].description
    assert text is not None
    assert text.endswith(
        "refused with either value: this API imports definitions only."
    )

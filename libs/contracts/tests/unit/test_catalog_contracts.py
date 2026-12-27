"""Tests for the model catalog contracts."""

from typing import Any, get_type_hints

import pytest
from pydantic import BaseModel, ValidationError

from contracts import catalog
from contracts.catalog import (
    REDACTED,
    REDACTED_SLUG,
    CredentialSummary,
    CredentialType,
    LogicalModelCreate,
    LogicalModelList,
    LogicalModelResource,
    LogicalModelUpdate,
    LogicalModelWriteBase,
    ProjectModelBinding,
    ReconcileState,
    ReconcileStatus,
)
from contracts.conventions import format_validation_detail
from contracts.definitions import (
    ENDPOINT_IP_HOST_PATTERN,
    ENDPOINT_URL_PATTERN,
    AuthoredLogicalModel,
    DefinitionModel,
    LogicalModelDefinition,
    ModelDeployment,
    Slug,
)
from contracts.identity import ProjectSummary
from contracts.manifest import ROUTES
from contracts.openapi import build_openapi, schema_closure, schema_names

MODEL = "model-aexample0000000000000001"
PROJECT = "project-aexample0000000000000001"
CREDENTIAL = "cred-aexample0000000000000001"
TIME = "2026-01-20T10:00:00Z"
FAKE_KEY = "sk-" + "a" * 48


def deployment(**changes: Any) -> dict[str, Any]:
    return {"provider": "openai", "upstream_model": "example-large", **changes}


def create(*deployments: dict[str, Any], **definition: Any) -> dict[str, Any]:
    chain = list(deployments) or [deployment()]
    return {
        "definition": {
            "slug": "a",
            "name": "A",
            "deployments": chain,
            **definition,
        },
        "deployment_credentials": [None] * len(chain),
    }


STATUS: dict[str, Any] = {
    "state": "pending",
    "gateway": "bifrost",
    "desired_version": 1,
    "applied_version": None,
    "last_attempt_at": None,
    "last_error": None,
}


def resource(*deployments: dict[str, Any], **definition: Any) -> dict[str, Any]:
    return {
        "id": MODEL,
        "version": 1,
        "is_global": True,
        "created_at": TIME,
        "updated_at": TIME,
        "reconcile": STATUS,
        **create(*deployments, **definition),
    }


def refused(model: type[BaseModel], payload: dict[str, Any]) -> str:
    """Return the validation detail of a payload that `model` refuses."""
    with pytest.raises(ValidationError) as caught:
        model.model_validate(payload)
    return format_validation_detail(caught.value.errors())


# The shared definitions


def _shape(model: type[BaseModel]) -> list[tuple[str, bool, Any, dict[str, Any]]]:
    properties = model.model_json_schema()["properties"]
    kept = ("type", "$ref", "anyOf", "items", "additionalProperties")
    return [
        (
            name,
            field.is_required(),
            None if field.is_required() else field.get_default(),
            {key: properties[name][key] for key in kept if key in properties[name]},
        )
        for name, field in sorted(model.model_fields.items())
    ]


def test_definition_fields_pinned() -> None:
    """A change to a shared definition changes the API, so it must show here."""
    text = {"type": "string"}
    null = {"type": "null"}
    endpoint = {
        "type": "string",
        "pattern": f"^{ENDPOINT_URL_PATTERN}$",
        "not": {"pattern": f"^{ENDPOINT_IP_HOST_PATTERN}"},
    }
    assert _shape(LogicalModelDefinition) == [
        ("cache_enabled", False, True, {"type": "boolean"}),
        (
            "deployments",
            True,
            None,
            {"type": "array", "items": {"$ref": "#/$defs/ModelDeployment"}},
        ),
        (
            "description",
            False,
            None,
            {"anyOf": [{"type": "string", "maxLength": 2048}, null]},
        ),
        ("name", True, None, text),
        ("slug", True, None, text),
    ]
    assert _shape(ModelDeployment) == [
        ("api_base", False, None, {"anyOf": [endpoint, null]}),
        ("cache_enabled", False, None, {"anyOf": [{"type": "boolean"}, null]}),
        (
            "extra_body",
            False,
            {},
            {"type": "object", "additionalProperties": {"$ref": "#/$defs/JsonValue"}},
        ),
        ("provider", True, None, text),
        (
            "query_params",
            False,
            {},
            {
                "type": "object",
                "additionalProperties": {"type": "string", "maxLength": 2048},
            },
        ),
        ("upstream_model", True, None, text),
    ]
    assert issubclass(LogicalModelDefinition, DefinitionModel)
    assert issubclass(ModelDeployment, DefinitionModel)
    assert get_type_hints(ProjectSummary, include_extras=True)["slug"] is Slug
    assert catalog.CredentialRef is Slug


# Requests


def test_a_model_to_create() -> None:
    payload = create(
        deployment(api_base="https://llama-server.models.svc:8443"),
        deployment(provider="anthropic"),
    )
    payload["deployment_credentials"] = ["gateway", None]
    model = LogicalModelCreate.model_validate(payload)
    assert [item.provider for item in model.definition.deployments] == [
        "openai",
        "anthropic",
    ]
    assert model.deployment_credentials == ["gateway", None]
    assert LogicalModelCreate.model_validate_json(model.model_dump_json()) == model


@pytest.mark.parametrize("credentials", [[], [None, None], ["gateway", "other"]])
def test_every_deployment_has_one_credential_entry(credentials: list[Any]) -> None:
    rule = (
        "Value error, deployment_credentials holds one entry for each deployment, in "
        "the same order"
    )
    payload = {**create(), "deployment_credentials": credentials}
    assert refused(LogicalModelCreate, payload) == rule
    assert refused(LogicalModelUpdate, {**payload, "expected_version": 1}) == rule
    stored = {**resource(), "deployment_credentials": credentials}
    assert refused(LogicalModelResource, stored) == rule


def test_a_new_model_is_global_only_when_the_request_says_so() -> None:
    assert LogicalModelCreate.model_validate(create()).is_global is False
    chosen = LogicalModelCreate.model_validate({**create(), "is_global": True})
    assert chosen.is_global is True
    for value in ("true", 1, None):
        detail = refused(LogicalModelCreate, {**create(), "is_global": value})
        assert detail.startswith("is_global: ")
    update = {**create(), "expected_version": 1, "is_global": True}
    assert refused(LogicalModelUpdate, update) == (
        "<unknown field>: Extra inputs are not permitted"
    )


def test_the_credentials_have_no_default() -> None:
    payload = create()
    del payload["deployment_credentials"]
    assert refused(LogicalModelCreate, payload) == (
        "deployment_credentials: Field required"
    )


@pytest.mark.parametrize("version", [None, "1", True, 1.5])
def test_the_expected_version_is_an_integer(version: object) -> None:
    payload = {**create(), "expected_version": version}
    assert refused(LogicalModelUpdate, payload).startswith("expected_version: ")


def test_an_update_needs_the_expected_version() -> None:
    assert refused(LogicalModelUpdate, create()) == "expected_version: Field required"
    update = LogicalModelUpdate.model_validate({**create(), "expected_version": 3})
    assert update.expected_version == 3


LORA = {"cache_prompt": False, "lora": [{"id": 0, "scale": 0.5}]}


@pytest.mark.parametrize(
    ("first", "second", "definition"),
    [
        ({}, {}, {}),
        ({"extra_body": LORA}, {"extra_body": dict(reversed(LORA.items()))}, {}),
        ({"cache_enabled": None}, {"cache_enabled": True}, {}),
        ({"cache_enabled": False}, {}, {"cache_enabled": False}),
        ({"cache_enabled": False}, {"cache_enabled": False}, {}),
    ],
    ids=["defaults", "key-order", "inherited-true", "inherited-false", "both-set"],
)
def test_a_chain_with_the_same_settings(
    first: dict[str, Any], second: dict[str, Any], definition: dict[str, Any]
) -> None:
    payload = create(deployment(**first), deployment(**second), **definition)
    LogicalModelCreate.model_validate(payload)


@pytest.mark.parametrize(
    ("last", "definition", "field"),
    [
        ({"extra_body": {"seed": 7}}, {}, "extra_body"),
        ({"extra_body": {"temperature": 1.0}}, {}, "extra_body"),
        ({"extra_body": {"temperature": True}}, {}, "extra_body"),
        ({"extra_body": {}}, {}, "extra_body"),
        ({"cache_enabled": False}, {}, "cache_enabled"),
        ({"cache_enabled": True}, {"cache_enabled": False}, "cache_enabled"),
    ],
)
def test_a_chain_with_different_settings_is_refused(
    last: dict[str, Any], definition: dict[str, Any], field: str
) -> None:
    same = {"extra_body": {"temperature": 1}}
    payload = create(
        deployment(**same),
        deployment(**same),
        deployment(**{**same, **last}),
        **definition,
    )
    expected = (
        f"definition: Value error, deployment 2 and deployment 0 must have the same "
        f"{field}"
    )
    assert refused(LogicalModelCreate, payload) == expected
    assert refused(LogicalModelUpdate, {**payload, "expected_version": 1}) == expected


@pytest.mark.parametrize(
    "key",
    ["model", "messages", "fallbacks", "stream", "stream_options", "store", "user"],
)
def test_the_extra_body_cannot_set_what_the_platform_sets(key: str) -> None:
    payload = create(deployment(extra_body={key: "SENTINEL"}))
    assert refused(LogicalModelCreate, payload) == (
        f"definition: Value error, extra_body of deployment 0 must not set {key}"
    )
    assert catalog.RESERVED_EXTRA_BODY_KEYS >= {key}
    for spelling in (key.upper(), key.replace("s", "\u017f")):
        payload = create(deployment(), deployment(extra_body={spelling: 1}))
        assert refused(LogicalModelCreate, payload).endswith(
            f"extra_body of deployment 1 must not set {key}"
        )
    # Only the top level becomes part of the request.
    LogicalModelCreate.model_validate(create(deployment(extra_body={"x": {key: 1}})))


@pytest.mark.parametrize(
    "url", ["https://llama-server.models.svc:8443", "https://api.openai.com/v1"]
)
def test_an_endpoint_is_an_https_url(url: str) -> None:
    LogicalModelCreate.model_validate(create(deployment(api_base=url)))


@pytest.mark.parametrize(
    "url",
    [
        "http://llama-server.models.svc:8080",
        "http://localhost:8080",
        "https://10.0.0.5",
        "https://0x7f000001",
        "https://u:p@h",
        "ftp://x",
    ],
)
def test_other_endpoints_are_refused(url: str) -> None:
    detail = refused(LogicalModelCreate, create(deployment(api_base=url)))
    assert detail.startswith("definition.deployments.0.api_base: ")


GUARDED = {
    "secret-key": create(deployment(extra_body={"api_key": "SENTINEL"})),
    "header-key": create(deployment(extra_body={"Authorization": "SENTINEL"})),
    "nested-key": create(deployment(extra_body={"a": [{"clientSecret": "SENTINEL"}]})),
    "secret-value": create(deployment(extra_body={"note": FAKE_KEY})),
    "secret-text": create(description=FAKE_KEY),
    "pem": create(description="-----BEGIN PRIVATE " + "KEY-----"),
    "long-description": create(description="SENTINEL" * 257),
    "params-without-a-url": create(deployment(query_params={"v": "SENTINEL"})),
    "id-as-slug": create(slug=MODEL),
    "id-as-credential": {**create(), "deployment_credentials": [CREDENTIAL]},
    "unknown-field": {**create(), "api_key": "SENTINEL"},
}


@pytest.mark.parametrize("payload", GUARDED.values(), ids=list(GUARDED))
def test_the_checks_of_a_definition_apply_and_show_no_input(
    payload: dict[str, Any],
) -> None:
    detail = refused(LogicalModelCreate, payload)
    refused(LogicalModelUpdate, {**payload, "expected_version": 1})
    with pytest.raises(ValidationError) as caught:
        LogicalModelCreate.model_validate(payload)
    for shown in (detail, str(caught.value)):
        for value in ("SENTINEL", FAKE_KEY, "PRIVATE", MODEL, CREDENTIAL):
            assert value not in shown


# Responses


def test_a_resource_round_trip() -> None:
    model = LogicalModelResource.model_validate(
        resource(deployment(api_base="https://example.com", query_params={"v": "1"}))
    )
    assert LogicalModelResource.model_validate_json(model.model_dump_json()) == model
    # What a client reads, it can send back.
    dumped = model.model_dump()
    LogicalModelUpdate.model_validate(
        {
            "expected_version": dumped["version"],
            "definition": dumped["definition"],
            "deployment_credentials": dumped["deployment_credentials"],
        }
    )


@pytest.mark.parametrize(
    "stored",
    [
        resource(deployment(extra_body={"seed": 1}), deployment()),
        resource(deployment(extra_body={"stream": True})),
    ],
    ids=["mixed-chain", "reserved-key"],
)
def test_a_model_that_only_an_import_can_store_is_readable(
    stored: dict[str, Any],
) -> None:
    refused(
        LogicalModelCreate,
        {key: stored[key] for key in ("definition", "deployment_credentials")},
    )
    model = LogicalModelResource.model_validate(stored)
    assert isinstance(model.definition, LogicalModelDefinition)
    expected = LogicalModelDefinition.model_validate(stored["definition"])
    assert model.definition.model_dump() == expected.model_dump()
    assert LogicalModelResource.model_validate_json(model.model_dump_json()) == model


def test_a_model_with_any_stored_version_can_be_read_and_changed() -> None:
    status = {**STATUS, "desired_version": 0, "applied_version": 0}
    stored = {**resource(), "version": 0, "reconcile": status}
    model = LogicalModelResource.model_validate(stored)
    LogicalModelUpdate.model_validate({**create(), "expected_version": model.version})


def test_a_response_shows_no_stored_text_in_an_error() -> None:
    broken: dict[str, Any] = {
        **resource(description=FAKE_KEY),
        "deployment_credentials": [],
    }
    for model, payload in (
        (LogicalModelResource, broken),
        (LogicalModelList, {"items": [broken], "next_cursor": None}),
    ):
        with pytest.raises(ValidationError) as caught:
            model.model_validate(payload)
        assert FAKE_KEY not in str(caught.value)


SECRET_RULE = (
    "neither the definition nor deployment_credentials holds text that looks like a "
    "credential; a slug or host name made of words, such as "
    "sk-platform-inference-gateway, is accepted"
)
SLUG_RULE = (
    "no slug is redacted-slug, which a response shows in place of a slug that looks "
    "like a credential"
)
PLACEHOLDER_RULE = (
    "no value, key or URL path of the definition is [redacted] or a numbered form such "
    "as [redacted 2], which a response shows in place of a credential: write the value "
    "again"
)
SECRET_TEXT = {
    "description": resource(description=FAKE_KEY),
    "name": resource(name=f"A {FAKE_KEY}"),
    "provider": resource(deployment(provider=FAKE_KEY)),
    "upstream-model": resource(deployment(upstream_model=FAKE_KEY)),
    "url-path": resource(deployment(api_base=f"https://example.com:8443/a/{FAKE_KEY}")),
    "query-value": resource(
        deployment(api_base="https://example.com", query_params={"v": FAKE_KEY})
    ),
    "body-value": resource(deployment(extra_body={"a": [{"note": FAKE_KEY}]})),
    "body-key": resource(deployment(extra_body={"a": {FAKE_KEY: 1}})),
}


@pytest.mark.parametrize("stored", SECRET_TEXT.values(), ids=list(SECRET_TEXT))
def test_stored_text_that_looks_like_a_credential_never_reaches_a_client(
    stored: dict[str, Any],
) -> None:
    model = LogicalModelResource.model_validate(stored)
    shown = LogicalModelList(items=[model], next_cursor=None).model_dump_json()
    assert FAKE_KEY not in shown
    assert shown.count(REDACTED) == 1
    assert LogicalModelResource.model_validate_json(model.model_dump_json()) == model
    # Sending the placeholder back would overwrite the stored value with it.
    content = model.model_dump(include={"definition", "deployment_credentials"})
    assert refused(LogicalModelUpdate, {**content, "expected_version": 1}) == (
        "definition: Value error, " + PLACEHOLDER_RULE
    )
    # A request may not hold what a response would replace.
    content = {key: stored[key] for key in ("definition", "deployment_credentials")}
    assert refused(LogicalModelCreate, content) == (
        "definition: Value error, " + SECRET_RULE
    )


def test_a_secret_key_of_a_query_parameter_is_refused_and_not_shown() -> None:
    params = {"query_params": {FAKE_KEY: "1", FAKE_KEY + "b": "2"}}
    stored = resource(deployment(api_base="https://example.com", **params))
    model = LogicalModelResource.model_validate(stored)
    (item,) = model.definition.deployments
    # No entry disappears.
    assert item.query_params == {"[redacted]": "1", "[redacted 2]": "2"}
    for shown, rule in (
        (params, SECRET_RULE),
        ({"query_params": {"[redacted 2]": "2"}}, PLACEHOLDER_RULE),
    ):
        payload = create(deployment(api_base="https://example.com", **shown))
        assert refused(LogicalModelCreate, payload).endswith(rule)


def test_a_stored_placeholder_does_not_hide_a_redacted_key() -> None:
    body = {FAKE_KEY: 1, "[redacted]": 2, "[redacted 2]": 3}
    model = LogicalModelResource.model_validate(resource(deployment(extra_body=body)))
    assert model.definition.deployments[0].extra_body == {
        "[redacted 3]": 1,
        "[redacted]": 2,
        "[redacted 2]": 3,
    }


def test_a_text_may_mention_the_placeholder() -> None:
    LogicalModelCreate.model_validate(create(description="Shows names as [redacted]."))


def test_a_definition_object_of_a_file_is_read_without_its_envelope() -> None:
    authored = AuthoredLogicalModel.model_validate(
        {"schema_version": 1, **create()["definition"]}
    )
    model = LogicalModelResource.model_validate({**resource(), "definition": authored})
    assert model.definition.slug == "a"


def test_a_redacted_url_keeps_its_host() -> None:
    host = "https://sk-platform-inference-gateway.models.svc"
    for url, shown in (
        (host, host),
        (f"{host}/v1", f"{host}/v1"),
        (f"{host}/{FAKE_KEY}", f"{host}/[redacted]"),
    ):
        model = LogicalModelResource.model_validate(resource(deployment(api_base=url)))
        assert model.definition.deployments[0].api_base == shown
        if shown == url:
            LogicalModelUpdate.model_validate(
                {**create(deployment(api_base=url)), "expected_version": 1}
            )


def test_a_slug_that_looks_like_a_key_still_names_its_model_and_credential() -> None:
    slug = "sk-platform-inference-gateway"
    credential = CredentialSummary.model_validate({**CREDENTIAL_SUMMARY, "slug": slug})
    stored = {**resource(), "deployment_credentials": [credential.slug]}
    model = LogicalModelResource.model_validate(stored)
    content = model.model_dump(include={"definition", "deployment_credentials"})
    update = LogicalModelUpdate.model_validate({**content, "expected_version": 1})
    assert update.deployment_credentials == [slug]
    named = LogicalModelResource.model_validate(resource(slug=slug))
    assert named.definition.slug == slug
    content = named.model_dump(include={"definition", "deployment_credentials"})
    LogicalModelUpdate.model_validate({**content, "expected_version": 1})


# Made up, in forms that fit the pattern of a slug.
PASTED_KEYS = {
    "hex": "sk-" + "0a1b2c3d" * 4,
    "uuid": "sk-" + "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9",
    "letters": "sk-" + "abcdefghijklmnopqrst",
    "slack": "xoxb-" + "123456789012-abcdef",
}


@pytest.mark.parametrize("key", PASTED_KEYS.values(), ids=list(PASTED_KEYS))
def test_a_key_pasted_as_a_slug_or_host_is_refused_and_never_shown(key: str) -> None:
    binding = {"project_id": PROJECT, "auto_created": False, "created_at": TIME}
    host = f"https://{key}.example.com:8443/v1"
    model = LogicalModelResource.model_validate(
        {
            **resource(deployment(api_base=host), slug=key),
            "deployment_credentials": [key],
        }
    )
    assert model.definition.slug == REDACTED_SLUG
    assert model.deployment_credentials == [REDACTED_SLUG]
    (item,) = model.definition.deployments
    assert item.api_base == "https://redacted.invalid/[redacted]"
    for shown in (
        model,
        CredentialSummary.model_validate({**CREDENTIAL_SUMMARY, "slug": key}),
        ProjectModelBinding.model_validate({**binding, "slug": key}),
    ):
        assert key not in shown.model_dump_json()
        assert type(shown).model_validate_json(shown.model_dump_json()) == shown

    in_definition = "definition: Value error, " + SECRET_RULE
    for payload, detail in (
        (create(slug=key), in_definition),
        (create(deployment(api_base=host)), in_definition),
        (
            {**create(), "deployment_credentials": [key]},
            "deployment_credentials.0: Value error, the slug looks like a credential",
        ),
        (create(slug=REDACTED_SLUG), "definition: Value error, " + SLUG_RULE),
        (
            {**create(), "deployment_credentials": [REDACTED_SLUG]},
            "deployment_credentials.0: Value error, " + SLUG_RULE,
        ),
    ):
        assert refused(LogicalModelCreate, payload) == detail
        assert refused(LogicalModelUpdate, {**payload, "expected_version": 1}) == detail


@pytest.mark.parametrize(
    "name",
    ["gateway", "sk-platform-inference-gateway-2", "sk-models-production-2026-12-27"],
)
def test_a_name_made_of_words_is_no_key(name: str) -> None:
    host = f"https://{name}.0a1b2c3d4e5f60718293a4b5c6d7e8f9.example.com"
    payload = create(deployment(api_base=host), slug=name)
    payload["deployment_credentials"] = [name]
    LogicalModelCreate.model_validate(payload)
    stored = {**resource(), **payload}
    model = LogicalModelResource.model_validate(stored)
    assert model.definition.slug == name
    assert model.deployment_credentials == [name]
    assert model.definition.deployments[0].api_base == host


def test_a_resource_checks_a_definition_that_is_already_an_object() -> None:
    definition = LogicalModelDefinition.model_validate(create()["definition"])
    model = LogicalModelResource.model_validate(
        {**resource(), "definition": definition}
    )
    assert model.definition.model_dump() == definition.model_dump()
    (item,) = definition.deployments
    item.api_base = "http://h"
    for changed in (definition, {**create()["definition"], "deployments": [item]}):
        detail = refused(LogicalModelResource, {**resource(), "definition": changed})
        assert detail.startswith("definition.deployments.0.api_base: ")


def test_a_resource_still_refuses_what_no_definition_holds() -> None:
    assert refused(
        LogicalModelResource, resource(deployment(extra_body={"api_key": "x"}))
    ) == ("definition.deployments.0.extra_body: Value error, forbidden secret-like key")
    assert refused(LogicalModelResource, resource(deployments=[])).startswith(
        "definition.deployments: "
    )


def test_the_states_of_a_model() -> None:
    assert list(ReconcileState) == ["pending", "applied", "failed", "drifted"]
    for state in ReconcileState:
        error = {"code": "internal", "deployment": None} if state == "failed" else None
        status = ReconcileStatus.model_validate(
            {**STATUS, "state": state, "applied_version": 1, "last_error": error}
        )
        assert ReconcileStatus.model_validate_json(status.model_dump_json()) == status


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"gateway": "litellm"}, "gateway"),
        ({"last_error": "the gateway answered 401"}, "last_error"),
        ({"last_error": {"code": "401", "deployment": None}}, "last_error.code"),
        ({"last_error": {"code": "internal", "deployment": -1}}, "last_error.deploy"),
        ({"last_error": {"code": "internal", "message": "x"}}, "last_error.deploy"),
        ({"last_attempt_at": "2026-01-20T10:00:00"}, "last_attempt_at"),
    ],
)
def test_a_status_refuses(changes: dict[str, Any], field: str) -> None:
    detail = refused(ReconcileStatus, {**STATUS, **changes})
    assert detail.startswith(field)


NOT_APPLIED = "Value error, an applied model has its desired version applied"
ERROR_RULE = "Value error, last_error is set exactly when the state is failed"
INTERNAL = {"code": "internal", "deployment": 0}


@pytest.mark.parametrize(
    ("changes", "detail"),
    [
        ({"state": "applied"}, NOT_APPLIED),
        ({"state": "applied", "desired_version": 2, "applied_version": 1}, NOT_APPLIED),
        ({"state": "failed"}, ERROR_RULE),
        ({"state": "pending", "last_error": INTERNAL}, ERROR_RULE),
        ({"state": "drifted", "last_error": INTERNAL}, ERROR_RULE),
    ],
)
def test_the_fields_of_a_status_follow_its_state(
    changes: dict[str, Any], detail: str
) -> None:
    assert refused(ReconcileStatus, {**STATUS, **changes}) == detail


CREDENTIAL_SUMMARY: dict[str, Any] = {
    "slug": "gateway",
    "credential_type": "api_token",
    "scope": "global",
    "rotated_at": None,
    "revoked_at": TIME,
}


def test_a_credential_shows_no_secret() -> None:
    assert list(CredentialType) == [
        "github_app",
        "api_token",
        "ssh_key",
        "oauth_client",
        "generic",
    ]
    summary = CredentialSummary.model_validate(CREDENTIAL_SUMMARY)
    assert CredentialSummary.model_validate_json(summary.model_dump_json()) == summary
    assert set(CredentialSummary.model_fields) == set(CREDENTIAL_SUMMARY)
    assert refused(
        CredentialSummary, {**CREDENTIAL_SUMMARY, "scope": "project"}
    ).startswith("scope: ")


def test_a_binding_names_a_project_and_a_slug() -> None:
    payload = {
        "project_id": PROJECT,
        "slug": "platform-default",
        "auto_created": False,
        "created_at": TIME,
    }
    binding = ProjectModelBinding.model_validate(payload)
    assert ProjectModelBinding.model_validate_json(binding.model_dump_json()) == binding
    for changes in ({"project_id": MODEL}, {"slug": MODEL}):
        refused(ProjectModelBinding, {**payload, **changes})


# The document


def test_catalog_routes_build() -> None:
    routes = [route for route in ROUTES if route.domain == "catalog"]
    document = build_openapi(routes)
    components = document["components"]["schemas"]
    # One component serves the requests and the responses.
    for name in ("LogicalModelCreate", "LogicalModelUpdate", "LogicalModelResource"):
        assert "LogicalModelDefinition" in schema_names(components[name])
        assert "ModelDeployment" in schema_closure({name}, components)
    assert not [name for name in components if "Stored" in name or "Base" in name]


def test_the_operations_state_the_rules_of_a_model() -> None:
    paths = build_openapi()["paths"]
    for operation in (
        paths["/api/catalog/models"]["post"],
        paths["/api/catalog/models/{slug}"]["put"],
    ):
        assert operation["x-constraints"][-6:] == [
            (
                "deployment_credentials holds one entry for each deployment, in the "
                "same order"
            ),
            (
                "every deployment has the same extra_body and the same cache_enabled, "
                "where a deployment without cache_enabled takes that of the model"
            ),
            (
                "extra_body must not set fallbacks, messages, model, store, stream, "
                "stream_options, user, in any mix of case"
            ),
            SECRET_RULE,
            PLACEHOLDER_RULE,
            SLUG_RULE,
        ]


# Every model

MODELS = [
    member
    for member in vars(catalog).values()
    if isinstance(member, type)
    and issubclass(member, BaseModel)
    and member.__module__ == catalog.__name__
    and not issubclass(member, DefinitionModel)
]


@pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
def test_models_are_frozen_and_only_a_new_model_has_a_default(
    model: type[BaseModel],
) -> None:
    assert model.model_config.get("frozen") is True
    assert model.model_config.get("extra") == "forbid"
    optional = [n for n, field in model.model_fields.items() if not field.is_required()]
    assert optional == (["is_global"] if model is LogicalModelCreate else [])
    if issubclass(model, LogicalModelWriteBase):
        assert model.model_config.get("hide_input_in_errors") is True

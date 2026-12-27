"""Tests for the model catalog contracts."""

from typing import Any, get_type_hints

import pytest
from pydantic import BaseModel, ValidationError

from contracts import catalog
from contracts.catalog import (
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
    "key-as-credential": {**create(), "deployment_credentials": [FAKE_KEY]},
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
        resource(description=FAKE_KEY),
        resource(deployment(extra_body={"note": FAKE_KEY})),
        resource(deployment(extra_body={"seed": 1}), deployment()),
        resource(deployment(extra_body={"stream": True})),
    ],
    ids=["description", "extra-body", "mixed-chain", "reserved-key"],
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
    dumped = model.model_dump(mode="json", exclude_unset=True)
    assert dumped["definition"] == stored["definition"]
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


def test_a_resource_takes_a_definition_object() -> None:
    definition = LogicalModelDefinition.model_validate(create()["definition"])
    model = LogicalModelResource.model_validate(
        {**resource(), "definition": definition}
    )
    assert model.definition is definition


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
        status = ReconcileStatus.model_validate({**STATUS, "state": state})
        assert ReconcileStatus.model_validate_json(status.model_dump_json()) == status


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"gateway": "litellm"}, "gateway"),
        ({"last_error": "x" * 501}, "last_error"),
        ({"last_attempt_at": "2026-01-20T10:00:00"}, "last_attempt_at"),
    ],
)
def test_a_status_refuses(changes: dict[str, Any], field: str) -> None:
    detail = refused(ReconcileStatus, {**STATUS, **changes})
    assert detail.startswith(f"{field}: ")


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
        assert operation["x-constraints"][-3:] == [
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
def test_models_are_frozen_and_have_no_defaults(model: type[BaseModel]) -> None:
    assert model.model_config.get("frozen") is True
    assert model.model_config.get("extra") == "forbid"
    assert all(field.is_required() for field in model.model_fields.values())
    if issubclass(model, LogicalModelWriteBase):
        assert model.model_config.get("hide_input_in_errors") is True

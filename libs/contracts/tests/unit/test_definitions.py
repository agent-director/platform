"""Tests for the toolkit definition models, the secret guard and the enums.

Every secret-shaped string is assembled at runtime so that no credential-like
literal appears in the source.
"""

import json
import math
import re
import time
import traceback
import tracemalloc
from collections.abc import Callable
from typing import Any, Literal, Self, cast

import pytest
from pydantic import (
    BaseModel,
    ConfigDict,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

import contracts
import contracts.definitions
import contracts.uids
import contracts.validate as validate_module
from contracts import (
    DEFINITION_KINDS,
    ENDPOINT_IP_HOST_PATTERN,
    ENDPOINT_URL_PATTERN,
    AuthoredAgent,
    AuthoredBlock,
    AuthoredInstructionProfile,
    AuthoredIntegration,
    AuthoredLogicalModel,
    AuthoredVariant,
    AuthoredWorkflow,
    AuthoringEnvelope,
    BlockContract,
    BlockDefinition,
    BlockKind,
    DefinitionBase,
    DefinitionModel,
    EndpointUrlStr,
    GuardedModel,
    InstructionCategory,
    IntegrationAccess,
    IntegrationDefinition,
    IntegrationKind,
    IntegrationRequirement,
    IntegrationTransport,
    JsonPassthrough,
    LogicalModelDefinition,
    ModelDeployment,
    RequiresManifest,
    ToolRefParts,
    TransportKind,
    VariantDefinition,
    WorkflowDefinition,
    WorkflowEdge,
    WorkflowNodeKind,
    is_forbidden_key,
    parse_tool_ref,
    scan_secret_values,
)
from contracts.definitions import (
    BUILTIN_TOOL_SOURCE,
    TOOL_REF_PATTERN,
    ToolRef,
)

# Secret-shaped strings, built at runtime


def _github_token() -> str:
    return "gh" + "p_" + "x" * 36


def _aws_key_id() -> str:
    return "AK" + "IA" + "A" * 16


def _pem_header() -> str:
    return "-----BEGIN " + "RSA PRIVATE KEY-----"


def _fine_grained_token() -> str:
    return "github" + "_pat_" + "A" * 22


def _api_secret() -> str:
    return "s" + "k-" + "a" * 20


def _slack_token() -> str:
    return "xo" + "xb-" + "1" * 10


def _github_variant(letter: str) -> Callable[[], str]:
    return lambda: "gh" + letter + "_" + "x" * 36


def _slack_variant(letter: str) -> Callable[[], str]:
    return lambda: "xo" + "x" + letter + "-" + "1" * 10


SECRET_FACTORIES: dict[str, Callable[[], str]] = {
    "github": _github_token,
    "aws": _aws_key_id,
    "pem": _pem_header,
    "fine-grained": _fine_grained_token,
    "api-secret": _api_secret,
    "slack": _slack_token,
    **{f"github-{c}": _github_variant(c) for c in "ousr"},
    **{f"slack-{c}": _slack_variant(c) for c in "aprs"},
}

# Valid samples, one per kind

SAMPLES: dict[str, Callable[[], dict[str, Any]]] = {
    "integrations": lambda: {
        "schema_version": 1,
        "slug": "github",
        "name": "GitHub",
        "kind": "platform_mcp",
        "transport": {"kind": "http", "url": "https://api.example.com/mcp"},
    },
    "logical_models": lambda: {
        "schema_version": 1,
        "slug": "default-model",
        "name": "Default model",
        "deployments": [
            {
                "provider": "openai",
                "upstream_model": "m1",
                "api_base": "https://llama.models.svc.cluster.local:8443/v1",
                "extra_body": {"seed_key": 1},
            }
        ],
    },
    "instruction_profiles": lambda: {
        "schema_version": 1,
        "slug": "identity-core",
        "name": "Identity",
        "category": "identity",
        "body": "You are careful.",
    },
    "variants": lambda: {
        "schema_version": 1,
        "slug": "terse",
        "name": "Terse",
        "prompt_prefix": "Be brief.",
    },
    "agents": lambda: {
        "schema_version": 1,
        "slug": "reviewer",
        "name": "Reviewer",
        "logical_model": "default-model",
        "default_tool_scope": {"tools": ["toolkit-fs/read@1"]},
        "instruction_profiles": [{"profile": "identity-core", "priority": 1}],
        "variants": ["terse"],
    },
    "blocks": lambda: {
        "schema_version": 1,
        "slug": "review-code",
        "name": "Review code",
        "block_kind": "llm",
        "agent": "reviewer",
        "contract": {
            "inputs": {"properties": {"token": {"type": "string"}}},
            "outputs": {},
            "required_inputs": ["token"],
        },
    },
    "workflows": lambda: {
        "schema_version": 1,
        "slug": "main-flow",
        "name": "Main flow",
        "nodes": [
            {"key": "a", "kind": "block", "block": "review-code"},
            {"key": "b", "kind": "workflow", "workflow": "other-flow"},
        ],
        "edges": [{"from": "a", "to": "b"}],
    },
}

KIND_NAMES = sorted(SAMPLES)

_CHAR = "é"
"""One character that takes two bytes in UTF-8."""


def _strict(cls: type[BaseModel]) -> type[BaseModel]:
    return cast(
        "type[BaseModel]",
        type(
            f"Strict{cls.__name__}", (cls,), {"model_config": ConfigDict(strict=True)}
        ),
    )


def _block(**overrides: Any) -> dict[str, Any]:
    return {**SAMPLES["blocks"](), **overrides}


def _deployment(**overrides: Any) -> dict[str, Any]:
    return {"provider": "p", "upstream_model": "m", **overrides}


def _model_with(**deployment: Any) -> dict[str, Any]:
    return {**SAMPLES["logical_models"](), "deployments": [_deployment(**deployment)]}


def _deterministic(command: list[str]) -> dict[str, Any]:
    return _block(block_kind="deterministic", agent=None, command=command)


# Enums


@pytest.mark.parametrize(
    ("enum", "expected"),
    [
        (IntegrationKind, {"platform_mcp", "sandbox_mcp"}),
        (TransportKind, {"stdio", "http"}),
        (
            InstructionCategory,
            {"identity", "domain", "imperatives", "behaviors", "tools"},
        ),
        (BlockKind, {"llm", "deterministic", "decision"}),
        (IntegrationAccess, {"read", "change"}),
        (WorkflowNodeKind, {"block", "workflow"}),
    ],
)
def test_enum_values(enum: type, expected: set[str]) -> None:
    assert {member.value for member in enum} == expected
    assert {member.name for member in enum} == expected


# Key rule


@pytest.mark.parametrize(
    "key",
    [
        "api_key",
        "Authorization",
        "github_token",
        "headers",
        "client_secret_key",
        "db_credentials",
        "API-KEY",
        "Password",
        # Each whole-key name, which must match on its own.
        "token",
        "secret",
        "passwd",
        "auth",
        "cookie",
        "header",
        "private_key",
        "secret_key",
        "access_key",
        "private-key",
        "secret-key",
        "access-key",
        "apikey",
        # Each suffix, with a prefix that no whole-key name could match.
        "x_token",
        "x_secret",
        "x_password",
        "x_passwd",
        "x_api_key",
        "x_apikey",
        "x_private_key",
        "x_secret_key",
        "x_access_key",
        "x_credentials",
        "X_SECRET",
    ],
)
def test_forbidden_keys_are_rejected(key: str) -> None:
    assert is_forbidden_key(key)
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        ModelDeployment.model_validate(_deployment(extra_body={key: "v"}))


@pytest.mark.parametrize(
    "key",
    [
        "node_key",
        "seed_key",
        "payload_object_key",
        "state_object_key",
        "idempotency_key",
        "tokens_used",
    ],
)
def test_ordinary_keys_are_accepted(key: str) -> None:
    assert not is_forbidden_key(key)
    deployment = ModelDeployment.model_validate(_deployment(extra_body={key: "v"}))
    assert deployment.extra_body == {key: "v"}


# Credential names in the spellings that settings use, and ordinary settings that
# resemble them.
CREDENTIAL_SPELLINGS = [
    "x-api-key",
    "X-Api-Key",
    "x-auth-token",
    "access-token",
    "refresh-token",
    "client-secret",
    "accessToken",
    "clientSecret",
    "refreshToken",
    "sessionToken",
    "privateKey",
    "awsSecretAccessKey",
    "githubToken",
    "dbPassword",
    "DB_PASSWORD",
    "openaiApiKey",
    "APIKey",
    "credentials",
    "credential",
    "passphrase",
    "bearer",
    "Credentials",
    "BEARER",
    "PassPhrase",
    "db-credentials",
    "DBPassword",
    "HFToken",
    "myAPIToken",
    "OPENAIApiKey",
    "oauth2Token",
    "S3Secret",
    "user_credential",
    "awsCredential",
    "ssl_key_passphrase",
    "keyPassphrase",
    "dbCredentials",
]
ORDINARY_SPELLINGS = [
    "temperature",
    "top_p",
    "max_tokens",
    "maxTokens",
    "max-tokens",
    "max_completion_tokens",
    "stop",
    "stop_sequences",
    "cache_prompt",
    "cacheKey",
    "prompt_cache_key",
    "seed",
    "seed_key",
    "node_key",
    "credential_id",
    "credential_ref",
    "idempotency_key",
    "idempotencyKey",
    "partitionKey",
    "primaryKey",
    "foreign_key",
    "sort-key",
    "key",
    "keys",
    "tokenizer",
    "token_count",
    "tokenCount",
    "num_tokens",
    "response_format",
    "reasoning_effort",
    "api-version",
    "apiVersion",
    "lora",
    "adapters",
    "author",
    "authors",
    "authored",
    "header_rows",
    "cookies_enabled",
    "user",
    "metadata",
    "service_tier",
    "logit_bias",
    "parallel_tool_calls",
    "secretariat",
    "payload_object_key",
    "state_object_key",
    "password_policy",
    "x-request-id",
    "extra_headers",
    "top_logprobs",
]


@pytest.mark.parametrize("key", CREDENTIAL_SPELLINGS)
def test_credential_names_are_rejected_in_any_spelling(key: str) -> None:
    assert is_forbidden_key(key)
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        ModelDeployment.model_validate(_deployment(extra_body={"a": [{key: "v"}]}))


@pytest.mark.parametrize("key", ORDINARY_SPELLINGS)
def test_ordinary_settings_are_accepted_in_any_spelling(key: str) -> None:
    assert not is_forbidden_key(key)
    assert ModelDeployment.model_validate(_deployment(extra_body={key: "v"}))


@pytest.mark.parametrize("key", ["PassWord", "toKen", "APIkey", "db_passWord"])
def test_a_name_that_only_matches_as_written_is_still_rejected(key: str) -> None:
    # Splitting these at the case changes gives words that match nothing.
    assert is_forbidden_key(key)


@pytest.mark.parametrize("unit", ["aB", "A", "a", "-", "ABc", "a-B_"])
def test_the_key_rule_runs_in_linear_time(unit: str) -> None:
    key = unit * 300_000
    start = time.perf_counter()
    assert not is_forbidden_key(key)
    assert is_forbidden_key(key + "-token")
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    "extra_body",
    [
        {"outer": {"api_key": "v"}},
        {"outer": [{"inner": {"Authorization": "v"}}]},
        {"outer": [[{"github_token": "v"}]]},
    ],
)
def test_forbidden_keys_are_rejected_at_any_depth(extra_body: dict[str, Any]) -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        ModelDeployment.model_validate(_deployment(extra_body=extra_body))


def test_forbidden_top_level_key_gets_the_guard_message_not_extra() -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key at api_key"):
        IntegrationTransport.model_validate(
            {"kind": "http", "url": "https://h", "api_key": "v"}
        )


def test_guarded_model_forbids_extra_and_is_mutable() -> None:
    class Plain(GuardedModel):
        name: str

    with pytest.raises(ValidationError, match="Extra inputs"):
        Plain.model_validate({"name": "n", "other": 1})
    plain = Plain(name="n")
    plain.name = "m"
    assert plain.name == "m"


# Exemption for JSON Schema property names


def _inputs_with_token_property() -> dict[str, Any]:
    return {"properties": {"token": {"type": "string"}, "api_key": {}}}


def test_token_input_property_is_accepted_in_block_contract() -> None:
    contract = BlockContract.model_validate(
        {"inputs": _inputs_with_token_property(), "outputs": {"password": {}}}
    )
    assert contract.inputs["properties"] == _inputs_with_token_property()["properties"]


@pytest.mark.parametrize("model", [BlockDefinition, AuthoredBlock])
def test_token_input_property_is_accepted_through_the_outer_validator(
    model: type[BaseModel],
) -> None:
    data = _block(contract={"inputs": _inputs_with_token_property(), "outputs": {}})
    if model is BlockDefinition:
        data = _bare(data)
    assert model.model_validate(data)


def test_token_input_property_is_accepted_in_a_container_holding_blocks() -> None:
    class Container(GuardedModel):
        blocks: list[BlockDefinition]

    block = _block(contract={"inputs": _inputs_with_token_property(), "outputs": {}})
    del block["schema_version"]
    assert Container.model_validate({"blocks": [block, block]}).blocks


def test_exemption_does_not_cover_other_fields_of_the_contract() -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        BlockContract.model_validate({"inputs": {}, "outputs": {}, "headers": {}})
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        AuthoredBlock.model_validate(
            _block(contract={"inputs": {}, "outputs": {}, "headers": {}})
        )


@pytest.mark.parametrize(
    "extra_body",
    [
        {"contract": {"inputs": {"api_key": "v"}}},
        {"inputs": {"api_key": "v"}},
        {"outputs": [{"api_key": "v"}]},
    ],
)
def test_exemption_is_anchored_to_the_block_contract_not_to_a_path(
    extra_body: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        ModelDeployment.model_validate(_deployment(extra_body=extra_body))


def test_exemption_does_not_cover_a_plain_mapping_named_inputs() -> None:
    class Holder(GuardedModel):
        inputs: dict[str, Any]

    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        Holder.model_validate({"inputs": {"api_key": "v"}})


class _SchemaHolder(GuardedModel):
    __free_key_fields__ = frozenset({"spec"})

    spec: dict[str, Any]
    other: dict[str, Any] | None = None


class _SchemaHolders(GuardedModel):
    holders: list[_SchemaHolder]
    spec: dict[str, Any] | None = None


def test_a_model_can_name_a_field_with_free_keys() -> None:
    holder = {"spec": _inputs_with_token_property()}
    assert _SchemaHolder.model_validate(holder)
    assert _SchemaHolders.model_validate({"holders": [holder]})


def test_free_keys_are_free_only_below_the_named_field() -> None:
    free = _inputs_with_token_property()
    with pytest.raises(ValidationError, match="secret-like key at other"):
        _SchemaHolder.model_validate({"spec": {}, "other": free})
    with pytest.raises(ValidationError, match="secret-like key at spec"):
        _SchemaHolders.model_validate({"holders": [], "spec": free})
    with pytest.raises(ValidationError, match="URL userinfo is not allowed"):
        _SchemaHolder.model_validate({"spec": {"token": "https://u:p@h"}})


def test_values_inside_contract_inputs_are_still_screened() -> None:
    userinfo = "https://u:p@h"
    with pytest.raises(ValidationError, match="URL userinfo is not allowed"):
        AuthoredBlock.model_validate(
            _block(contract={"inputs": {"properties": {"x": userinfo}}, "outputs": {}})
        )
    with pytest.raises(ValidationError, match="secret-shaped value"):
        AuthoredBlock.model_validate(
            _block(
                contract={
                    "inputs": {"properties": {"x": {"default": _github_token()}}},
                    "outputs": {},
                }
            )
        )


# Value scan


def test_guarded_model_accepts_a_token_shaped_value_but_definition_rejects() -> None:
    class KeyOnly(GuardedModel):
        note: str

    class Scanned(DefinitionModel):
        note: str

    token = _github_token()
    assert KeyOnly(note=token).note == token
    with pytest.raises(ValidationError, match="secret-shaped value at note"):
        Scanned(note=token)


@pytest.mark.parametrize(
    "value", ["task-runner", "risk-tier", "disk-cache", "sk-short"]
)
def test_value_scan_has_no_substring_false_positives(value: str) -> None:
    scan_secret_values(value)
    scan_secret_values({"a": [value]})
    assert AuthoredBlock.model_validate(_deterministic(["echo", value]))


@pytest.mark.parametrize("name", sorted(SECRET_FACTORIES))
def test_scan_secret_values_rejects_each_pattern_with_path(name: str) -> None:
    secret = SECRET_FACTORIES[name]()
    with pytest.raises(ValueError, match=r"secret-shaped value at a\[1\]\.b") as info:
        scan_secret_values({"a": ["ok", {"b": f"prefix {secret} suffix"}]})
    assert secret not in str(info.value)


@pytest.mark.parametrize("name", sorted(SECRET_FACTORIES))
def test_value_scan_rejects_secrets_in_command_and_inline_script(name: str) -> None:
    secret = SECRET_FACTORIES[name]()
    with pytest.raises(ValidationError, match=r"secret-shaped value at command\[1\]"):
        AuthoredBlock.model_validate(_deterministic(["run", secret]))
    with pytest.raises(ValidationError, match="secret-shaped value at inline_script"):
        AuthoredBlock.model_validate(
            _deterministic(["run"]) | {"inline_script": secret}
        )
    with pytest.raises(ValidationError, match="secret-shaped value at transport"):
        AuthoredIntegration.model_validate(
            SAMPLES["integrations"]()
            | {"transport": {"kind": "stdio", "command": ["srv", secret]}}
        )


# The provider of an integration


def _integration(**changes: Any) -> dict[str, Any]:
    return SAMPLES["integrations"]() | {
        "kind": "platform_mcp",
        "transport": {"kind": "stdio", "command": ["server"]},
        **changes,
    }


def test_an_integration_names_no_provider_unless_it_signs_in() -> None:
    assert AuthoredIntegration.model_validate(_integration()).provider is None


@pytest.mark.parametrize(
    "transport",
    [
        {"kind": "stdio", "command": ["server"]},
        {"kind": "http", "url": "https://mcp.example.com/"},
    ],
)
def test_a_platform_integration_may_name_a_provider(transport: dict[str, Any]) -> None:
    model = AuthoredIntegration.model_validate(
        _integration(provider="slack", transport=transport)
    )
    assert model.provider == "slack"


def test_a_sandbox_integration_cannot_name_a_provider() -> None:
    with pytest.raises(
        ValidationError, match="only a platform_mcp integration sets provider"
    ):
        AuthoredIntegration.model_validate(
            _integration(kind="sandbox_mcp", provider="slack")
        )
    AuthoredIntegration.model_validate(_integration(kind="sandbox_mcp", provider=None))


@pytest.mark.parametrize("provider", ["Slack", "", "a b", "acct-" + "a" * 24, 1])
def test_a_provider_has_the_shape_of_a_slug(provider: object) -> None:
    with pytest.raises(ValidationError, match="provider"):
        AuthoredIntegration.model_validate(_integration(provider=provider))


# Scan opt-out for an outer subclass


class _ImportLogicalModel(LogicalModelDefinition):
    __value_scan__ = False


class _ImportIntegration(IntegrationDefinition):
    __value_scan__ = False


class _PlainWrapper(BaseModel):
    deployment: ModelDeployment


def _token_payload() -> dict[str, Any]:
    return {
        "slug": "m",
        "name": "M",
        "deployments": [
            _deployment(provider=_github_token(), extra_body={"note": _github_token()})
        ],
    }


def test_scan_off_outer_subclass_accepts_tokens_in_nested_unchanged_types() -> None:
    token = _github_token()
    model = _ImportLogicalModel.model_validate(_token_payload())
    assert model.deployments[0].extra_body == {"note": token}
    integration = _ImportIntegration.model_validate(
        {
            "slug": "i",
            "name": "I",
            "kind": "platform_mcp",
            "transport": {"kind": "stdio", "command": ["srv", token]},
        }
    )
    assert integration.transport.command == ["srv", token]


def test_scan_off_outer_subclass_still_applies_key_url_and_caps() -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        _ImportLogicalModel.model_validate(
            {**_token_payload(), "deployments": [_deployment(extra_body={"token": 1})]}
        )
    with pytest.raises(ValidationError, match="URL userinfo is not allowed"):
        _ImportLogicalModel.model_validate(
            {**_token_payload(), "deployments": [_deployment(provider="https://u:p@h")]}
        )
    with pytest.raises(ValidationError, match="at most 2048"):
        _ImportLogicalModel.model_validate(
            {**_token_payload(), "description": "x" * 2049}
        )
    with pytest.raises(ValidationError, match="https URL"):
        _ImportLogicalModel.model_validate(
            {**_token_payload(), "deployments": [_deployment(api_base="http://h")]}
        )


def test_same_payload_is_rejected_by_the_normal_class() -> None:
    with pytest.raises(ValidationError, match="secret-shaped value"):
        LogicalModelDefinition.model_validate(_token_payload())


def test_nested_deployment_inside_a_plain_wrapper_is_its_own_outermost() -> None:
    with pytest.raises(ValidationError, match="secret-shaped value"):
        _PlainWrapper.model_validate({"deployment": _token_payload()["deployments"][0]})


def test_failed_validation_does_not_leave_the_scan_suppressed() -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        LogicalModelDefinition.model_validate(
            {**_token_payload(), "deployments": [_deployment(extra_body={"token": 1})]}
        )
    with pytest.raises(ValidationError, match="secret-shaped value"):
        ModelDeployment.model_validate(_deployment(provider=_github_token()))
    with pytest.raises(ValidationError, match="secret-shaped value"):
        _PlainWrapper.model_validate(
            {"deployment": _deployment(provider=_aws_key_id())}
        )


# Limits of the value scan, as the DefinitionModel docstring states them


def test_text_added_by_a_subclass_after_validator_is_not_scanned() -> None:
    class Late(DefinitionModel):
        note: str = ""

        @model_validator(mode="after")
        def _fill(self) -> Self:
            self.note = _github_token()
            return self

    assert Late().note == _github_token()
    assert DefinitionModel.__doc__ is not None
    assert 'before any ``mode="after"`` validator' in " ".join(
        DefinitionModel.__doc__.split()
    )


def test_a_definition_validated_separately_inside_a_validator_is_not_scanned() -> None:
    class Outer(DefinitionModel):
        note: str

        @field_validator("note", mode="before")
        @classmethod
        def _check_elsewhere(cls, value: str) -> str:
            ModelDeployment(provider=_github_token(), upstream_model="m")
            return value

    assert Outer(note="fine").note == "fine"
    with pytest.raises(ValidationError, match="secret-shaped value"):
        ModelDeployment(provider=_github_token(), upstream_model="m")
    assert DefinitionModel.__doc__ is not None
    assert "validates separately" in " ".join(DefinitionModel.__doc__.split())


# Security regressions


def test_userinfo_check_runs_in_linear_time() -> None:
    # Prose after a space is not a URL, so the value is accepted, but only after
    # the check has scanned every "@".
    value = "x://" + "@" * 100_000 + " y"
    start = time.perf_counter()
    deployment = ModelDeployment.model_validate(_deployment(extra_body={"x": value}))
    elapsed = time.perf_counter() - start
    assert deployment.extra_body == {"x": value}
    # The quadratic form needs tens of seconds here; the linear one needs
    # milliseconds.
    assert elapsed < 5


def test_walker_memory_is_bounded_for_a_long_key_over_a_wide_list() -> None:
    long_key = "k" * 40_000
    payload = _deployment(extra_body={long_key: list(range(20_000))})
    tracemalloc.start()
    try:
        deployment = ModelDeployment.model_validate(payload)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert cast("list[Any]", deployment.extra_body[long_key]) == list(range(20_000))
    # Eager path strings would need about 800 MB.
    assert peak < 100 * 1024 * 1024


def _first(data: dict[str, Any], **fields: Any) -> dict[str, Any]:
    """Return ``data`` with ``fields`` first, so a long repr still shows them."""
    return {**fields, **{k: v for k, v in data.items() if k not in fields}}


def _rejections(secret: str) -> dict[str, dict[str, Any]]:
    base = SAMPLES["logical_models"]()
    return {
        "forbidden-key": {
            **base,
            "deployments": [_deployment(extra_body={"api_key": secret})],
        },
        "value-scan": _first(base, name=secret),
        "userinfo": _first(base, name=f"x://u:{secret}@h"),
    }


def _bare(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if k != "schema_version"}


def _assert_no_secret(exc: ValidationError, secret: str) -> None:
    # Pydantic shortens long inputs, so a fragment is checked as well as the
    # whole value.
    for text in (str(exc), repr(exc)):
        assert secret not in text
        assert secret[:8] not in text


@pytest.mark.parametrize("rejection", ["forbidden-key", "value-scan", "userinfo"])
@pytest.mark.parametrize("variant", ["authored", "strict-subclass"])
def test_rejection_messages_never_contain_the_secret(
    rejection: str, variant: str
) -> None:
    secret = _github_token()
    data = _rejections(secret)[rejection]
    model: type[BaseModel] = (
        AuthoredLogicalModel
        if variant == "authored"
        else _strict(LogicalModelDefinition)
    )
    if variant != "authored":
        data = _bare(data)
    with pytest.raises(ValidationError) as info:
        model.model_validate(data)
    _assert_no_secret(info.value, secret)


@pytest.mark.parametrize("rejection", ["forbidden-key", "value-scan", "userinfo"])
def test_rejection_messages_omit_the_secret_for_a_top_level_model(
    rejection: str,
) -> None:
    secret = _github_token()
    top = {
        "forbidden-key": {"api_key": secret, "provider": "p", "upstream_model": "m"},
        "value-scan": {"provider": secret, "upstream_model": "m"},
        "userinfo": {"provider": f"x://u:{secret}@h", "upstream_model": "m"},
    }[rejection]
    with pytest.raises(ValidationError) as info:
        ModelDeployment.model_validate(top)
    _assert_no_secret(info.value, secret)


def test_guarded_model_hides_input_in_errors() -> None:
    assert GuardedModel.model_config["hide_input_in_errors"] is True
    assert GuardedModel.__doc__ is not None
    assert "plain" in GuardedModel.__doc__


@pytest.mark.parametrize(
    "value",
    [
        "https://u:p@h",
        "https://u:p@h\n",
        " https://u:p@h",
        "\thttps://u:p@h \n",
        "\n\nhttps://u:p@h/path?q=1\r\n",
    ],
)
def test_whitespace_around_url_userinfo_does_not_bypass_the_check(value: str) -> None:
    with pytest.raises(
        ValidationError, match="URL userinfo is not allowed at provider"
    ):
        ModelDeployment.model_validate(_deployment(provider=value))


@pytest.mark.parametrize(
    "value",
    [
        " https://example.com/docs ",
        "see https://example.com or mail a@b.com",
        "--dsn=postgres://u:p@h/db",
        "user@example.com",
        "https://example.com/a@b",
    ],
)
def test_prose_and_plain_urls_are_accepted_and_kept_unchanged(value: str) -> None:
    assert ModelDeployment.model_validate(_deployment(provider=value)).provider == value


def test_userinfo_is_rejected_in_a_schema_less_string_anywhere() -> None:
    with pytest.raises(ValidationError, match="URL userinfo is not allowed"):
        ModelDeployment.model_validate(
            _deployment(extra_body={"a": [{"b": "postgres://u:p@h/db"}]})
        )


# Endpoint URLs

_ENDPOINT = TypeAdapter(EndpointUrlStr)


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "http://localhost:4000",
        "http://llama.models.svc:8080/v1",
        "https://10.0.0.1",
        "https://10.0.0.1:8443/v1",
        "https://[::1]",
        "file:///etc/passwd",
        "https://u:p@h",
        "https://h\\@x",
        "gopher://h",
        "https://h\n",
        " https://h",
        "https://h:123456",
        "https://-h.example",
        "https://",
        "https://h/ path",
        "https://h/p?api-version=1",
        "https://h/p?",
        "https://h?a=b",
        "https://h/p#part",
        "https://h/#",
        "https://h#part",
    ],
)
def test_endpoint_url_rejects(url: str) -> None:
    with pytest.raises(ValidationError, match="https URL with a DNS host name"):
        _ENDPOINT.validate_python(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://h",
        "https://llama.models.svc.cluster.local:8443/v1",
        "https://api.example.com/v1",
        "https://h/",
        "https://example.com/a;b=c&d/@e",
    ],
)
def test_endpoint_url_accepts_and_keeps_the_string_byte_identical(url: str) -> None:
    assert _ENDPOINT.validate_python(url) == url


# Host labels that resolve as IPv4 addresses, and names that merely look similar.
IP_HOSTS = [
    "10.0.0.1",
    "127.1",
    "2130706433",
    "0x7f000001",
    "0x7f.1",
    "0x7f.0.0.1",
    "0177.0.0.0x1",
    "0xa9fea9fe",
    "0XA9FEA9FE",
    "0x",
    "1.2.3.0x4",
]
DNS_HOSTS = [
    "h",
    "api.example.com",
    "llama.models.svc.cluster.local",
    "1password.com",
    "0x.org",
    "0x7f.example.com",
    "a1",
    "x0",
    "3m.com",
    "host-1",
    "0xcafe-host",
    "0xzz",
    "deadbeef",
    "s3.eu-west-1.amazonaws.com",
]
HOST_TAILS = ["", ":8443/v1", "/v1"]


@pytest.mark.parametrize("tail", HOST_TAILS)
@pytest.mark.parametrize("host", IP_HOSTS)
def test_endpoint_url_rejects_hosts_that_resolve_as_ip_addresses(
    host: str, tail: str
) -> None:
    url = f"https://{host}{tail}"
    assert re.fullmatch(ENDPOINT_URL_PATTERN, url)
    assert re.match(ENDPOINT_IP_HOST_PATTERN, url)
    with pytest.raises(ValidationError, match="https URL with a DNS host name"):
        _ENDPOINT.validate_python(url)


@pytest.mark.parametrize("tail", HOST_TAILS)
@pytest.mark.parametrize("host", DNS_HOSTS)
def test_endpoint_url_accepts_dns_names_that_resemble_numbers(
    host: str, tail: str
) -> None:
    url = f"https://{host}{tail}"
    assert re.match(ENDPOINT_IP_HOST_PATTERN, url) is None
    assert _ENDPOINT.validate_python(url) == url


@pytest.mark.parametrize("port", ["1", "80", "443", "8443", "9999", "10000", "65535"])
def test_endpoint_url_accepts_ports_up_to_65535(port: str) -> None:
    url = f"https://h:{port}/v1"
    assert _ENDPOINT.validate_python(url) == url
    assert _ENDPOINT.validate_python(f"https://h:{port}") == f"https://h:{port}"


@pytest.mark.parametrize(
    "port", ["0", "00", "0443", "00080", "65536", "70000", "99999", "100000", ""]
)
def test_endpoint_url_rejects_ports_outside_1_to_65535(port: str) -> None:
    with pytest.raises(ValidationError, match="https URL with a DNS host name"):
        _ENDPOINT.validate_python(f"https://h:{port}")
    with pytest.raises(ValidationError, match="https URL with a DNS host name"):
        _ENDPOINT.validate_python(f"https://h:{port}/v1")


def test_endpoint_url_port_pattern_accepts_exactly_1_to_65535() -> None:
    accepted = {
        n
        for n in range(100_000)
        if re.fullmatch(ENDPOINT_URL_PATTERN, f"https://h:{n}")
    }
    assert accepted == set(range(1, 65536))


def test_exported_schema_pattern_enforces_the_port_range_and_ip_rule() -> None:
    schema = _ENDPOINT.json_schema()
    shape = schema["pattern"]
    ip = schema["not"]["pattern"]
    assert re.search(shape, "https://h:65535")
    assert not re.search(shape, "https://h:65536")
    assert not re.search(shape, "https://h:0443")
    assert re.search(ip, "https://0x7f000001/v1")
    assert re.search(ip, "https://127.1:8443")
    assert not re.search(ip, "https://0x.org")


@pytest.mark.parametrize("tail", HOST_TAILS)
@pytest.mark.parametrize("host", IP_HOSTS)
def test_exported_schema_rejects_every_ip_host(host: str, tail: str) -> None:
    schema = _ENDPOINT.json_schema()
    url = f"https://{host}{tail}"
    assert re.search(schema["pattern"], url)
    assert re.search(schema["not"]["pattern"], url)


@pytest.mark.parametrize("tail", HOST_TAILS)
@pytest.mark.parametrize("host", DNS_HOSTS)
def test_exported_schema_accepts_every_dns_host(host: str, tail: str) -> None:
    schema = _ENDPOINT.json_schema()
    url = f"https://{host}{tail}"
    assert re.search(schema["pattern"], url)
    assert re.search(schema["not"]["pattern"], url) is None


def test_ip_host_pattern_is_exported_with_its_recorded_value() -> None:
    assert contracts.ENDPOINT_IP_HOST_PATTERN == ENDPOINT_IP_HOST_PATTERN
    assert "ENDPOINT_IP_HOST_PATTERN" in contracts.__all__
    assert ENDPOINT_IP_HOST_PATTERN == (
        r"https://(?:[^/:]*\.)?(?:[0-9]+|0[xX][0-9A-Fa-f]*)(?::|/|$)"
    )


NOT_IN_PATH = "\\?#"


# Printable ASCII except those three; every other character is rejected, so
# regular expression engines that disagree about "whitespace" cannot disagree
# about a URL.
@pytest.mark.parametrize(
    "char",
    [
        "\u00a0",
        "\u001f",
        "\u001c",
        "\u0085",
        "\u2028",
        "\u3000",
        "\u200b",
        "\u00e9",
        "\u4e2d",
        "\U0001f600",
        "\\",
        " ",
        "\t",
        "\x00",
        "\x01",
        "\x7f",
    ],
)
def test_endpoint_url_path_rejects_characters_outside_printable_ascii(
    char: str,
) -> None:
    with pytest.raises(ValidationError, match="https URL with a DNS host name"):
        _ENDPOINT.validate_python(f"https://h/a{char}b")
    with pytest.raises(ValidationError, match="https URL with a DNS host name"):
        _ENDPOINT.validate_python(f"https://h/{char}")


@pytest.mark.parametrize(
    "path",
    [
        "/!",
        "/~",
        "/[",
        "/]",
        "/[]",
        "/a%20b",
        "/caf%C3%A9",
        "/%E4%B8%AD",
        "/a%3Fb=c&d=%5C%23e",
        "/" + "".join(chr(c) for c in range(0x21, 0x7F) if chr(c) not in NOT_IN_PATH),
    ],
)
def test_endpoint_url_path_accepts_printable_ascii_and_percent_encoding(
    path: str,
) -> None:
    url = f"https://h{path}"
    assert _ENDPOINT.validate_python(url) == url


def test_endpoint_url_path_class_is_exactly_the_documented_characters() -> None:
    accepted = {
        c
        for c in [*range(0x3200), 0x10000, 0x1F600, 0x10FFFF]
        if not 0xD800 <= c <= 0xDFFF
        and re.fullmatch(ENDPOINT_URL_PATTERN, f"https://h/a{chr(c)}b")
    }
    assert accepted == {c for c in range(0x21, 0x7F) if chr(c) not in NOT_IN_PATH}


def test_the_endpoint_url_message_names_every_rule_and_not_the_url() -> None:
    with pytest.raises(ValidationError) as info:
        _ENDPOINT.validate_python("https://h/p?a=hidden")
    (error,) = info.value.errors(include_input=False)
    message = error["msg"]
    for rule in ("https", "DNS host", "port", "path", "query string", "fragment"):
        assert rule in message
    assert "hidden" not in message
    # The validator keeps a reason of up to 200 characters whole.
    assert len(message) <= 200


def test_endpoint_url_is_used_by_api_base_and_http_transport() -> None:
    with pytest.raises(ValidationError, match="https URL"):
        ModelDeployment.model_validate(_deployment(api_base="http://h"))
    with pytest.raises(ValidationError, match="https URL"):
        IntegrationTransport.model_validate({"kind": "http", "url": "http://h"})
    assert (
        ModelDeployment.model_validate(_deployment(api_base="https://h")).api_base
        == "https://h"
    )


def test_endpoint_url_pattern_is_unanchored_and_exported_schema_pattern_is_anchored() -> (
    None
):
    assert not ENDPOINT_URL_PATTERN.startswith("^")
    assert not ENDPOINT_URL_PATTERN.endswith("$")
    pattern = _ENDPOINT.json_schema()["pattern"]
    assert pattern == f"^{ENDPOINT_URL_PATTERN}$"
    assert contracts.ENDPOINT_URL_PATTERN == ENDPOINT_URL_PATTERN


# Query parameters


def _params_deployment(params: object, **overrides: Any) -> dict[str, Any]:
    return _deployment(api_base="https://h/v1", query_params=params) | overrides


def _params_transport(params: object) -> dict[str, Any]:
    return {"kind": "http", "url": "https://h/mcp", "query_params": params}


QUERY_OWNERS: list[Any] = [
    pytest.param(ModelDeployment, _params_deployment, id="deployment"),
    pytest.param(IntegrationTransport, _params_transport, id="transport"),
]


def _messages(model: type[BaseModel], data: dict[str, Any]) -> list[str]:
    with pytest.raises(ValidationError) as info:
        model.model_validate(data)
    return [e["msg"] for e in info.value.errors(include_input=False)]


@pytest.mark.parametrize(("model", "build"), QUERY_OWNERS)
@pytest.mark.parametrize(
    "params",
    [
        {},
        {"api-version": "2026-01-01"},
        {"apiVersion": "1", "deployment": "a b&c=d", "empty": ""},
        # Names that contain, but are not, one of the refused names.
        {"cache_key": "a", "keys": "b", "signatures": "c", "sort-key": "d"},
        {_CHAR * 256: _CHAR * 2048},
        {f"p{i}": "v" for i in range(64)},
    ],
    ids=["empty", "version", "unencoded", "similar", "longest", "most"],
)
def test_query_params_are_accepted_and_kept_unencoded(
    model: type[BaseModel],
    build: Callable[[object], dict[str, Any]],
    params: dict[str, str],
) -> None:
    dumped = model.model_validate(build(params)).model_dump()
    assert dumped["query_params"] == params


def test_query_params_default_to_empty_and_are_not_shared() -> None:
    first = ModelDeployment.model_validate(_deployment(api_base="https://h"))
    second = ModelDeployment.model_validate(_deployment(api_base="https://h"))
    first.query_params["a"] = "b"
    assert second.query_params == {}


@pytest.mark.parametrize(("model", "build"), QUERY_OWNERS)
@pytest.mark.parametrize(
    ("params", "message"),
    [
        ({f"p{i}": "v" for i in range(65)}, "at most 64 items"),
        ({_CHAR * 257: "v"}, "at most 256 characters"),
        ({"a": _CHAR * 2049}, "at most 2048 characters"),
        ({"": "v"}, "should match pattern"),
        ({" \t\r\n": "v"}, "should match pattern"),
        ({"a": 1}, "valid string"),
        ({"a": None}, "valid string"),
        ({"a": ["b"]}, "valid string"),
        (None, "valid dictionary"),
        ([["a", "b"]], "valid dictionary"),
    ],
)
def test_query_params_outside_the_limits_are_rejected(
    model: type[BaseModel],
    build: Callable[[object], dict[str, Any]],
    params: object,
    message: str,
) -> None:
    (found,) = _messages(model, build(params))
    assert message in found


REFUSED_PARAMS = [
    "key",
    "Key",
    "KEY",
    "sig",
    "SIG",
    "Sig",
    "signature",
    "Signature",
    "SIGNATURE",
    "subscription_key",
    "subscription-key",
    "Subscription-Key",
    "subscriptionKey",
    "SubscriptionKey",
    "SUBSCRIPTION_KEY",
    "subscriptionkey",
    "X-Amz-Signature",
    "X-Goog-Signature",
    "url_sig",
    "code",
    "Code",
    "Ocp-Apim-Subscription-Key",
    "x-subscription-key",
]


@pytest.mark.parametrize(("model", "build"), QUERY_OWNERS)
@pytest.mark.parametrize(
    "name", [*REFUSED_PARAMS, "api_key", "api-key", "accessToken", "code_secret"]
)
def test_credential_query_params_are_rejected_by_name_without_the_value(
    model: type[BaseModel], build: Callable[[object], dict[str, Any]], name: str
) -> None:
    value = "do-not-print-this"
    data = build({"a": "b", name: value})
    assert _messages(model, data) == [
        f"Value error, forbidden secret-like key at {name}"
    ]
    with pytest.raises(ValidationError) as info:
        model.model_validate(data)
    assert value not in str(info.value)


@pytest.mark.parametrize("name", REFUSED_PARAMS)
def test_the_extra_refused_names_apply_to_query_params_only(name: str) -> None:
    assert not is_forbidden_key(name)
    body = {name: "v", "nested": {name: "v"}}
    assert ModelDeployment.model_validate(_deployment(extra_body=body))


@pytest.mark.parametrize(("model", "build"), QUERY_OWNERS)
def test_query_param_values_are_screened_like_any_other_text(
    model: type[BaseModel], build: Callable[[object], dict[str, Any]]
) -> None:
    secret = _github_token()
    cases = {
        secret: "Value error, secret-shaped value at query_params.a",
        f"x://u:{secret}@h": (
            "Value error, URL userinfo is not allowed at query_params.a"
        ),
        "b\x00": "Value error, invalid character at query_params.a",
    }
    for value, message in cases.items():
        assert _messages(model, build({"a": value})) == [message]
    assert _messages(model, build({"a\x00": "b"})) == [
        "Value error, invalid character in a key at query_params"
    ]


def test_a_stdio_transport_has_no_query_params() -> None:
    stdio = {"kind": "stdio", "command": ["server"]}
    assert IntegrationTransport.model_validate({**stdio, "query_params": {}})
    assert _messages(
        IntegrationTransport, {**stdio, "query_params": {"a": "hidden"}}
    ) == ["Value error, a stdio transport does not set query_params"]


@pytest.mark.parametrize("base", [{}, {"api_base": None}])
def test_deployment_query_params_need_an_api_base(base: dict[str, Any]) -> None:
    assert ModelDeployment.model_validate(_deployment(query_params={}, **base))
    assert _messages(
        ModelDeployment, _deployment(query_params={"a": "hidden"}, **base)
    ) == ["Value error, query_params needs api_base"]


# Per-kind models


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_valid_sample_passes_for_every_kind(kind: str) -> None:
    model = DEFINITION_KINDS[kind].model_validate(SAMPLES[kind]())
    assert model.schema_version == 1
    assert cast("DefinitionBase", model).slug == SAMPLES[kind]()["slug"]


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_unknown_key_is_rejected_for_every_kind(kind: str) -> None:
    with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
        DEFINITION_KINDS[kind].model_validate({**SAMPLES[kind](), "surprise": 1})


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_authored_file_requires_schema_version_one(kind: str) -> None:
    missing = {k: v for k, v in SAMPLES[kind]().items() if k != "schema_version"}
    with pytest.raises(ValidationError, match="schema_version"):
        DEFINITION_KINDS[kind].model_validate(missing)
    with pytest.raises(ValidationError, match="schema_version"):
        DEFINITION_KINDS[kind].model_validate({**SAMPLES[kind](), "schema_version": 2})


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_unauthored_definition_has_no_schema_version(kind: str) -> None:
    authored = DEFINITION_KINDS[kind]
    base = next(b for b in authored.__mro__[1:] if issubclass(b, DefinitionBase))
    assert "schema_version" not in base.model_fields
    assert "schema_version" in authored.model_fields
    assert "schema_version" not in BlockDefinition.model_fields
    with pytest.raises(ValidationError, match="schema_version"):
        base.model_validate(SAMPLES[kind]())


def test_definition_kinds_maps_directory_names_to_authored_models() -> None:
    assert dict(DEFINITION_KINDS) == {
        "integrations": AuthoredIntegration,
        "logical_models": AuthoredLogicalModel,
        "instruction_profiles": AuthoredInstructionProfile,
        "variants": AuthoredVariant,
        "agents": AuthoredAgent,
        "blocks": AuthoredBlock,
        "workflows": AuthoredWorkflow,
    }
    assert all(issubclass(m, AuthoringEnvelope) for m in DEFINITION_KINDS.values())
    assert set(DEFINITION_KINDS) == set(SAMPLES)


@pytest.mark.parametrize(
    ("kind", "mutation", "message"),
    [
        (
            "integrations",
            {"transport": {"kind": "stdio", "command": ["s"], "url": "https://h"}},
            "a stdio transport sets command and not url",
        ),
        (
            "integrations",
            {"transport": {"kind": "stdio"}},
            "a stdio transport sets command and not url",
        ),
        (
            "integrations",
            {"transport": {"kind": "http", "url": "https://h", "command": ["s"]}},
            "an http transport sets url and not command",
        ),
        (
            "integrations",
            {"transport": {"kind": "http"}},
            "an http transport sets url and not command",
        ),
        ("integrations", {"kind": "bogus"}, "Input should be"),
        ("instruction_profiles", {"category": "bogus"}, "Input should be"),
        ("blocks", {"block_kind": "bogus"}, "Input should be"),
        ("blocks", {"agent": None}, "an llm block sets agent"),
        (
            "blocks",
            {"block_kind": "deterministic", "agent": None},
            "only a deterministic block sets command, and it must",
        ),
        (
            "blocks",
            {"block_kind": "decision", "agent": None, "command": ["x"]},
            "only a deterministic block sets command, and it must",
        ),
        (
            "workflows",
            {"nodes": [{"key": "a", "kind": "block"}]},
            "a block node sets block and not workflow",
        ),
        (
            "workflows",
            {"nodes": [{"key": "a", "kind": "block", "block": "b", "workflow": "w"}]},
            "a block node sets block and not workflow",
        ),
        (
            "workflows",
            {"nodes": [{"key": "a", "kind": "workflow"}]},
            "a workflow node sets workflow and not block",
        ),
        (
            "workflows",
            {
                "nodes": [
                    {"key": "a", "kind": "workflow", "workflow": "w", "block": "b"}
                ]
            },
            "a workflow node sets workflow and not block",
        ),
        (
            "workflows",
            {"edges": [{"from": "a", "to": "missing"}]},
            "every edge must join existing node keys",
        ),
        (
            "workflows",
            {"edges": [{"from": "missing", "to": "a"}]},
            "every edge must join existing node keys",
        ),
        (
            "workflows",
            {
                "nodes": [
                    {"key": "a", "kind": "block", "block": "x"},
                    {"key": "a", "kind": "block", "block": "y"},
                ],
                "edges": [],
            },
            "node keys must be unique",
        ),
        (
            "workflows",
            {
                "slug": "loop",
                "nodes": [{"key": "a", "kind": "workflow", "workflow": "loop"}],
                "edges": [],
            },
            "a workflow cannot contain itself",
        ),
    ],
)
def test_each_mirrored_check_rejects_a_bad_sample(
    kind: str, mutation: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        DEFINITION_KINDS[kind].model_validate({**SAMPLES[kind](), **mutation})


@pytest.mark.parametrize(
    "slug", ["Upper", "-lead", "has space", "has_underscore", "", "a" * 64, "é"]
)
def test_slug_rejects_bad_values_in_every_slug_field(slug: str) -> None:
    with pytest.raises(ValidationError, match="String should match pattern"):
        AuthoredVariant.model_validate({**SAMPLES["variants"](), "slug": slug})
    with pytest.raises(ValidationError, match="String should match pattern"):
        AuthoredAgent.model_validate({**SAMPLES["agents"](), "logical_model": slug})
    with pytest.raises(ValidationError, match="String should match pattern"):
        AuthoredWorkflow.model_validate(
            {
                **SAMPLES["workflows"](),
                "nodes": [{"key": slug, "kind": "block", "block": "b"}],
                "edges": [],
            }
        )


@pytest.mark.parametrize("slug", ["a", "0", "a-b", "a" * 63, "9-lives"])
def test_slug_accepts_good_values(slug: str) -> None:
    assert AuthoredVariant.model_validate({**SAMPLES["variants"](), "slug": slug})


def test_workflow_edge_uses_from_alias_and_populate_by_name() -> None:
    by_alias = WorkflowEdge.model_validate({"from": "a", "to": "b"})
    by_name = WorkflowEdge.model_validate({"from_": "a", "to": "b"})
    assert by_alias == by_name
    assert by_alias.from_ == "a"
    assert by_alias.model_dump(by_alias=True) == {
        "from": "a",
        "to": "b",
        "condition": None,
    }
    assert "from" in WorkflowEdge.model_json_schema()["properties"]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (
            {"schema_version": 1, "requires": {"unknown_kind": ["a"]}},
            "requires",
        ),
        (
            {"schema_version": 1, "requires": {"agents": ["Bad Slug"]}},
            "String should match pattern",
        ),
        ({"schema_version": 2, "requires": {"agents": []}}, "schema_version"),
        ({"requires": {"agents": []}}, "schema_version"),
        ({"schema_version": 1}, "requires"),
        (
            {"schema_version": 1, "requires": {"agents": []}, "extra": 1},
            "Extra inputs are not permitted",
        ),
    ],
)
def test_requires_manifest_rejects_bad_input(
    data: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        RequiresManifest.model_validate(data)


def test_requires_manifest() -> None:
    manifest = RequiresManifest.model_validate(
        {"schema_version": 1, "requires": {"logical_models": ["platform-default"]}}
    )
    assert manifest.requires == {"logical_models": ["platform-default"]}


def test_requires_manifest_scans_values_for_secrets() -> None:
    token = _slack_token()
    # The token is a valid slug, so only the value scan can reject it.
    assert RequiresManifest.model_validate(
        {"schema_version": 1, "requires": {"agents": ["a"]}}
    )
    with pytest.raises(ValidationError, match="secret-shaped value at requires.agents"):
        RequiresManifest.model_validate(
            {"schema_version": 1, "requires": {"agents": [token]}}
        )


def test_requires_manifest_rejects_a_secret_like_key() -> None:
    with pytest.raises(ValidationError, match="forbidden secret-like key"):
        RequiresManifest.model_validate(
            {"schema_version": 1, "requires": {"agents": ["a"]}, "token": "x"}
        )


# Length caps, counted in characters


@pytest.mark.parametrize(
    ("kind", "field", "limit"),
    [
        ("variants", "description", 2048),
        ("variants", "prompt_prefix", 65536),
        ("instruction_profiles", "body", 65536),
        ("blocks", "inline_script", 65536),
    ],
)
def test_string_caps_count_characters(kind: str, field: str, limit: int) -> None:
    sample = SAMPLES[kind]()
    if kind == "blocks":
        sample = _deterministic(["run"])
    model = DEFINITION_KINDS[kind]
    assert model.model_validate({**sample, field: _CHAR * limit})
    with pytest.raises(ValidationError, match=f"at most {limit} characters"):
        model.model_validate({**sample, field: _CHAR * (limit + 1)})


def _edge_with_condition(text: str) -> dict[str, Any]:
    edge = {"from": "a", "to": "b", "condition": text}
    return {**SAMPLES["workflows"](), "edges": [edge]}


def _with_long_condition(text: str) -> dict[str, Any]:
    """A workflow whose condition is valid and as long as ``text``."""
    frame = "output.a == ''"
    assert len(text) >= len(frame)
    return _edge_with_condition(f"{frame[:-1]}{text[len(frame) :]}'")


def _with_required_input(text: str) -> dict[str, Any]:
    contract: dict[str, Any] = {"inputs": {}, "outputs": {}}
    contract["required_inputs"] = [text]
    return _block(contract=contract)


# Each capped text field: its model, a document that sets it, and the limit.
TEXT_FIELDS: dict[str, tuple[type[BaseModel], Callable[[str], dict[str, Any]], int]] = {
    "provider": (AuthoredLogicalModel, lambda text: _model_with(provider=text), 256),
    "upstream_model": (
        AuthoredLogicalModel,
        lambda text: _model_with(upstream_model=text),
        256,
    ),
    "workspace_mode": (AuthoredBlock, lambda text: _block(workspace_mode=text), 256),
    "required_inputs": (AuthoredBlock, _with_required_input, 256),
    "condition": (AuthoredWorkflow, _with_long_condition, 4096),
    "override_instructions": (
        AuthoredBlock,
        lambda text: _block(override_instructions=text),
        65536,
    ),
}


@pytest.mark.parametrize("text", ["", " ", "ok", "os.system('x')", "output.a = 1"])
def test_a_condition_must_parse(text: str) -> None:
    for model, data in (
        (WorkflowEdge, {"from": "a", "to": "b", "condition": text}),
        (AuthoredWorkflow, _edge_with_condition(text)),
    ):
        with pytest.raises(ValidationError, match="the condition fails at character"):
            model.model_validate(data)


def test_a_refused_condition_is_not_echoed() -> None:
    with pytest.raises(ValidationError) as caught:
        AuthoredWorkflow.model_validate(
            _edge_with_condition("output.SENTINEL == 'SENTINEL' SENTINEL")
        )
    assert "SENTINEL" not in str(caught.value)


def test_a_refused_condition_does_not_keep_the_parser_in_memory() -> None:
    with pytest.raises(ValidationError) as caught:
        AuthoredWorkflow.model_validate(_edge_with_condition("(" * 16 + "x"))
    error = caught.value.errors()[0].get("ctx", {})["error"]
    functions = [frame.name for frame in traceback.extract_tb(error.__traceback__)]
    assert functions == ["_check_condition"]
    assert error.__context__ is None


@pytest.mark.parametrize(
    "text",
    ["output.verdict == 'approve'", "status == 'failed'", " output.ok\n", None],
)
def test_a_condition_is_kept_as_written(text: str | None) -> None:
    edge = WorkflowEdge.model_validate({"from": "a", "to": "b", "condition": text})
    assert edge.condition == text


@pytest.mark.parametrize("field", sorted(TEXT_FIELDS))
def test_text_caps_accept_the_limit_and_reject_one_more(field: str) -> None:
    model, build, limit = TEXT_FIELDS[field]
    assert model.model_validate(build(_CHAR * limit))
    with pytest.raises(ValidationError, match=f"at most {limit} characters"):
        model.model_validate(build(_CHAR * (limit + 1)))


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_name_is_capped_at_256_characters_in_every_kind(kind: str) -> None:
    model = DEFINITION_KINDS[kind]
    assert model.model_validate({**SAMPLES[kind](), "name": _CHAR * 256})
    with pytest.raises(ValidationError, match="at most 256 characters"):
        model.model_validate({**SAMPLES[kind](), "name": _CHAR * 257})


@pytest.mark.parametrize("field", ["workspace_mode", "override_instructions"])
def test_optional_text_may_still_be_empty(field: str) -> None:
    assert AuthoredBlock.model_validate(_block(**{field: ""}))


def test_command_accepts_empty_elements_after_the_first() -> None:
    command = ["run", "", " "]
    assert AuthoredBlock.model_validate(_deterministic(command)).command == command


def _stdio_integration(command: list[str]) -> dict[str, Any]:
    return SAMPLES["integrations"]() | {
        "transport": {"kind": "stdio", "command": command}
    }


@pytest.mark.parametrize("first", ["", " ", "\t", "\r\n", "  \n "])
@pytest.mark.parametrize("rest", [[], ["x"]])
@pytest.mark.parametrize(
    ("model", "build"),
    [(AuthoredBlock, _deterministic), (AuthoredIntegration, _stdio_integration)],
    ids=["block-command", "transport-command"],
)
def test_command_needs_a_first_element_that_is_not_blank(
    model: type[BaseModel],
    build: Callable[[list[str]], dict[str, Any]],
    first: str,
    rest: list[str],
) -> None:
    with pytest.raises(ValidationError, match="first element of command"):
        model.model_validate(build([first, *rest]))


@pytest.mark.parametrize(
    ("model", "build"),
    [(AuthoredBlock, _deterministic), (AuthoredIntegration, _stdio_integration)],
    ids=["block-command", "transport-command"],
)
def test_command_caps_apply_to_element_length_and_element_count(
    model: type[BaseModel], build: Callable[[list[str]], dict[str, Any]]
) -> None:
    assert model.model_validate(build([_CHAR * 4096] * 64))
    assert model.model_validate(build(["x"]))
    with pytest.raises(ValidationError, match="at least 1 item"):
        model.model_validate(build([]))
    with pytest.raises(ValidationError, match="at most 4096 characters"):
        model.model_validate(build([_CHAR * 4097]))
    with pytest.raises(ValidationError, match="at most 4096 characters"):
        model.model_validate(build(["x", _CHAR * 4097]))
    with pytest.raises(ValidationError, match="at most 64 items"):
        model.model_validate(build(["a"] * 65))


# Content that must not be empty

BLANK_NAMES = ["", " ", "\t", "\r", "\n", " \t\r\n ", "   \n"]


@pytest.mark.parametrize("name", BLANK_NAMES)
@pytest.mark.parametrize("kind", KIND_NAMES)
def test_blank_name_is_rejected_by_every_authored_kind(kind: str, name: str) -> None:
    with pytest.raises(ValidationError, match="String should match pattern"):
        DEFINITION_KINDS[kind].model_validate({**SAMPLES[kind](), "name": name})


@pytest.mark.parametrize("name", BLANK_NAMES)
@pytest.mark.parametrize("kind", KIND_NAMES)
def test_blank_name_is_rejected_by_the_shared_definition_models(
    kind: str, name: str
) -> None:
    authored = DEFINITION_KINDS[kind]
    base = next(b for b in authored.__mro__[1:] if issubclass(b, DefinitionBase))
    with pytest.raises(ValidationError, match="String should match pattern"):
        base.model_validate({**_bare(SAMPLES[kind]()), "name": name})


@pytest.mark.parametrize("name", ["a", " a ", "\ta\n", "Main flow", "\u00a0", "\u3000"])
def test_a_name_with_a_visible_or_unusual_character_is_accepted(name: str) -> None:
    assert AuthoredVariant.model_validate({**SAMPLES["variants"](), "name": name})


def test_name_pattern_has_the_same_meaning_in_python_and_the_exported_schema() -> None:
    pattern = AuthoredVariant.model_json_schema()["properties"]["name"]["pattern"]
    assert pattern == r"[^ \t\r\n]"
    for blank in BLANK_NAMES:
        assert re.search(pattern, blank) is None
    assert re.search(pattern, " \u00a0 ") is not None


def test_a_logical_model_needs_a_deployment() -> None:
    sample: dict[str, Any] = {**SAMPLES["logical_models"](), "deployments": []}
    for model in (AuthoredLogicalModel, LogicalModelDefinition):
        with pytest.raises(ValidationError, match="at least 1 item"):
            model.model_validate(_bare(sample))


def test_a_workflow_needs_a_node() -> None:
    sample: dict[str, Any] = {**SAMPLES["workflows"](), "nodes": [], "edges": []}
    for model in (AuthoredWorkflow, WorkflowDefinition):
        with pytest.raises(ValidationError, match="at least 1 item"):
            model.model_validate(_bare(sample))


@pytest.mark.parametrize("model", [AuthoredBlock, BlockDefinition])
def test_a_deterministic_block_needs_a_command_element(model: type[BaseModel]) -> None:
    def build(command: list[str]) -> dict[str, Any]:
        data = _deterministic(command)
        return _bare(data) if model is BlockDefinition else data

    with pytest.raises(ValidationError, match="at least 1 item"):
        model.model_validate(build([]))
    assert model.model_validate(build(["run"]))


def test_the_transport_model_needs_a_command_element() -> None:
    with pytest.raises(ValidationError, match="at least 1 item"):
        IntegrationTransport.model_validate({"kind": "stdio", "command": []})


# Tool references

_ID_BODY = "a" + "b1" * 11 + "c"

ACCEPTED_TOOL_REFS = {
    "toolkit-core-fs/read_file@1": ("toolkit-core-fs", "read_file", 1),
    "platform/run_bash@1": ("platform", "run_bash", 1),
    "x/admin.tools-list_2@12": ("x", "admin.tools-list_2", 12),
    "a/b@999999": ("a", "b", 999999),
    f"{'a' * 63}/b@1": ("a" * 63, "b", 1),
    f"a/{'t' * 128}@1": ("a", "t" * 128, 1),
    "0a-b/T.o_o-l@10": ("0a-b", "T.o_o-l", 10),
}

REFUSED_TOOL_REFS = {
    "bare name": "read_file",
    "no major": "toolkit-core-fs/read_file",
    "major 0": "toolkit-core-fs/read_file@0",
    "leading zero": "toolkit-core-fs/read_file@01",
    "dotted major": "toolkit-core-fs/read_file@1.2",
    "major of 7 digits": "toolkit-core-fs/read_file@1000000",
    "negative major": "toolkit-core-fs/read_file@-1",
    "empty major": "toolkit-core-fs/read_file@",
    "empty integration": "/read_file@1",
    "empty tool": "toolkit-core-fs/@1",
    "two slashes": "a/b/c@1",
    "two at signs": "a/b@1@2",
    "tool name over 128": f"a/{'t' * 129}@1",
    "integration over 63": f"{'a' * 64}/b@1",
    "space in tool": "a/b c@1",
    "leading space": " a/b@1",
    "trailing space": "a/b@1 ",
    "non-ASCII letter": "a/bé@1",
    "non-ASCII digit": "a/b@١",
    "final newline": "a/b@1\n",
    "upper-case integration": "A/b@1",
    "leading hyphen integration": "-a/b@1",
    "underscore in integration": "a_b/c@1",
    "empty": "",
}


def test_the_tool_reference_samples_do_not_overlap() -> None:
    assert len(REFUSED_TOOL_REFS) == len(set(REFUSED_TOOL_REFS.values()))
    assert not set(ACCEPTED_TOOL_REFS) & set(REFUSED_TOOL_REFS.values())


@pytest.mark.parametrize(("ref", "parts"), sorted(ACCEPTED_TOOL_REFS.items()))
def test_parse_tool_ref_splits_an_accepted_reference(
    ref: str, parts: tuple[str, str, int]
) -> None:
    parsed = parse_tool_ref(ref)
    assert isinstance(parsed, ToolRefParts)
    assert (parsed.source, parsed.tool, parsed.major) == parts
    assert tuple(parsed) == parts
    assert TypeAdapter(ToolRef).validate_python(ref) == ref
    assert re.fullmatch(TOOL_REF_PATTERN, ref)


@pytest.mark.parametrize("reason", sorted(REFUSED_TOOL_REFS))
def test_parse_tool_ref_refuses_a_malformed_reference(reason: str) -> None:
    ref = REFUSED_TOOL_REFS[reason]
    said = "must be <integration>/<tool>@<major"
    with pytest.raises(ValueError, match=said):
        parse_tool_ref(ref)
    with pytest.raises(ValidationError, match=said):
        TypeAdapter(ToolRef).validate_python(ref)
    assert re.fullmatch(TOOL_REF_PATTERN, ref) is None


@pytest.mark.parametrize(
    "prefix",
    sorted(
        {
            *contracts.uids.FIRST_PARTY_PREFIXES.values(),
            *contracts.uids.EXTERNAL_PROXY_PREFIXES.values(),
        }
    ),
)
def test_a_tool_reference_refuses_an_integration_shaped_like_a_registered_id(
    prefix: str,
) -> None:
    ref = f"{prefix}-{_ID_BODY}/read@1"
    with pytest.raises(ValueError, match="must not be an id"):
        parse_tool_ref(ref)
    with pytest.raises(ValidationError, match="must not be an id"):
        TypeAdapter(ToolRef).validate_python(ref)


@pytest.mark.parametrize(
    "ref",
    [
        "user-abc/read@1",
        "my-project/read@1",
        "agent-" + _ID_BODY[:23] + "/read@1",
        "agent-" + _ID_BODY + "x/read@1",
        "agent-1" + _ID_BODY[1:] + "/read@1",
        "unknown-" + _ID_BODY + "/read@1",
        "xuser-" + _ID_BODY + "/read@1",
        f"read/agent-{_ID_BODY}@1",
    ],
)
def test_a_tool_reference_accepts_a_source_that_is_not_an_id(ref: str) -> None:
    assert TypeAdapter(ToolRef).validate_python(ref) == ref
    assert parse_tool_ref(ref).major == 1


@pytest.mark.parametrize(
    "ref",
    [
        "Zq9marker",
        "zq9marker/read",
        "zq9marker/read@0",
        "zq9marker/" + "t" * 129 + "@1",
        "zq9marker/read@1\n",
        f"agent-{_ID_BODY}/zq9marker@1",
    ],
)
def test_the_parser_messages_are_fixed_text_that_never_echo_the_input(
    ref: str,
) -> None:
    with pytest.raises(ValueError) as info:
        parse_tool_ref(ref)
    assert "zq9marker" not in str(info.value).lower()
    assert _ID_BODY not in str(info.value)
    with pytest.raises(ValidationError) as typed:
        TypeAdapter(ToolRef).validate_python(ref)
    shown = [e["msg"] for e in typed.value.errors(include_input=False)]
    assert not [m for m in shown if "zq9marker" in m.lower() or _ID_BODY in m]


def test_a_tool_scope_accepts_references_and_the_empty_list() -> None:
    refs = ["toolkit-core-fs/read_file@1", "platform/run_bash@1"]
    agent = SAMPLES["agents"]()
    scoped = AuthoredAgent.model_validate(
        {**agent, "default_tool_scope": {"tools": refs}}
    )
    assert scoped.default_tool_scope.tools == refs
    empty = AuthoredAgent.model_validate({**agent, "default_tool_scope": {"tools": []}})
    assert empty.default_tool_scope.tools == []


def test_a_tool_scope_refuses_a_malformed_reference_and_names_its_place() -> None:
    data = {
        **SAMPLES["agents"](),
        "default_tool_scope": {"tools": ["a/b@1", "read_file"]},
    }
    with pytest.raises(ValidationError, match="default_tool_scope.tools.1"):
        AuthoredAgent.model_validate(data)


def test_a_tool_scope_refuses_a_repeated_reference_and_allows_two_majors() -> None:
    def tools(*refs: str) -> dict[str, Any]:
        return {**SAMPLES["agents"](), "default_tool_scope": {"tools": list(refs)}}

    with pytest.raises(ValidationError, match="item 2 repeats an earlier item"):
        AuthoredAgent.model_validate(tools("a/b@1", "a/c@1", "a/b@1"))
    both = AuthoredAgent.model_validate(tools("a/b@1", "a/b@2", "c/b@1"))
    assert both.default_tool_scope.tools == ["a/b@1", "a/b@2", "c/b@1"]


@pytest.mark.parametrize(
    "name",
    sorted(
        set(SECRET_FACTORIES)
        - {"pem"}  # a header holds spaces, which a tool name cannot
    ),
)
def test_a_secret_inside_a_valid_reference_is_refused_by_the_scan(name: str) -> None:
    secret = SECRET_FACTORIES[name]()
    ref = f"toolkit-fs/{secret}@1"
    assert TypeAdapter(ToolRef).validate_python(ref) == ref
    data = {**SAMPLES["agents"](), "default_tool_scope": {"tools": [ref]}}
    with pytest.raises(
        ValidationError, match=r"secret-shaped value at default_tool"
    ) as e:
        AuthoredAgent.model_validate(data)
    _assert_no_secret(e.value, secret)


# Integration image

IMAGE = "ghcr.io/agent-director/toolkit-core-mcp"


def _image_transport(image: object) -> dict[str, Any]:
    return {"kind": "stdio", "command": ["server"], "image": image}


ACCEPTED_IMAGES = [
    IMAGE,
    "registry.example.com/a/b/c",
    "a.b/c",
    "ghcr.io/a--b/c",
    "ghcr.io/a__b/c.d_e-f",
    "ghcr.io/octo_acme/x",
    "r1.example-host.io/" + "a" * 20,
    "ghcr.io/" + "a" * (255 - len("ghcr.io/")),
]

REFUSED_IMAGES = {
    "tag": "ghcr.io/agent-director/toolkit-core-mcp:1.0",
    "latest tag": "ghcr.io/agent-director/toolkit-core-mcp:latest",
    "digest": "ghcr.io/agent-director/toolkit-core-mcp@sha256:" + "0" * 64,
    "tag and digest": "ghcr.io/a/b:1@sha256:" + "0" * 64,
    "port": "ghcr.io:443/agent-director/toolkit-core-mcp",
    "upper-case path": "ghcr.io/Agent-Director/toolkit-core-mcp",
    "upper-case host": "GHCR.io/agent-director/toolkit-core-mcp",
    "scheme": "https://ghcr.io/agent-director/toolkit-core-mcp",
    "no registry host": "agent-director/toolkit-core-mcp",
    "host without a dot": "localhost/toolkit-core-mcp",
    "bare name": "toolkit-core-mcp",
    "host only": "ghcr.io",
    "host and slash": "ghcr.io/",
    "empty path part": "ghcr.io//b",
    "trailing slash": "ghcr.io/a/b/",
    "leading slash": "/ghcr.io/a/b",
    "empty": "",
    "space": "ghcr.io/a/b c",
    "final newline": "ghcr.io/a/b\n",
    "non-ASCII letter": "ghcr.io/a/bé",
    "over 255": "ghcr.io/" + "a" * (256 - len("ghcr.io/")),
    "host label ends with a hyphen": "ghcr-.io/a/b",
    "empty host label": "ghcr..io/a/b",
    "owner ends with a dot": "ghcr.io/a./b",
    "owner ends with an underscore": "ghcr.io/a_/b",
    "owner ends with a hyphen": "ghcr.io/a-/b",
    "owner starts with an underscore": "ghcr.io/_a/b",
    "two dots in a row": "ghcr.io/a..b/c",
    "three underscores in a row": "ghcr.io/a___b/c",
    "underscore then dot": "ghcr.io/a_.b/c",
    "dot then hyphen": "ghcr.io/a.-b/c",
    "hyphen then underscore": "ghcr.io/a-_b/c",
}


def test_the_image_samples_sit_on_both_sides_of_the_length_limit() -> None:
    assert [len(i) for i in ACCEPTED_IMAGES][-1] == 255
    assert len(REFUSED_IMAGES["over 255"]) == 256


@pytest.mark.parametrize("image", ACCEPTED_IMAGES)
def test_a_stdio_transport_accepts_an_image_repository(image: str) -> None:
    assert IntegrationTransport.model_validate(_image_transport(image)).image == image


@pytest.mark.parametrize("reason", sorted(REFUSED_IMAGES))
def test_a_stdio_transport_refuses_a_malformed_image(reason: str) -> None:
    # The whole message is compared, so it cannot repeat the refused value.
    said = (
        "must be at most 255 characters"
        if reason == "over 255"
        else "must be a lowercase image name that starts with a registry host, for "
        "example ghcr.io/owner/tool, without a port, tag or digest"
    )
    refused = _image_transport(REFUSED_IMAGES[reason])
    assert _messages(IntegrationTransport, refused) == [f"Value error, {said}"]


def test_the_image_is_optional_for_stdio_and_defaults_to_none() -> None:
    unset: dict[str, Any] = {"kind": "stdio", "command": ["server"]}
    for data in (unset, _image_transport(None)):
        transport = IntegrationTransport.model_validate(data)
        assert transport.image is None
        assert "image" not in transport.model_dump()
    kept = IntegrationTransport.model_validate(_image_transport(IMAGE))
    assert kept.model_dump()["image"] == IMAGE


def test_an_http_transport_refuses_an_image_and_accepts_none() -> None:
    http = {"kind": "http", "url": "https://h/mcp"}
    assert _messages(IntegrationTransport, {**http, "image": IMAGE}) == [
        "Value error, an http transport does not set image"
    ]
    assert IntegrationTransport.model_validate({**http, "image": None}).image is None


def test_an_authored_integration_carries_the_image() -> None:
    data = SAMPLES["integrations"]() | {"transport": _image_transport(IMAGE)}
    assert AuthoredIntegration.model_validate(data).transport.image == IMAGE


def test_a_secret_in_an_image_is_still_refused() -> None:
    secret = _github_token()
    with pytest.raises(ValidationError, match="secret-shaped value at transport"):
        AuthoredIntegration.model_validate(
            SAMPLES["integrations"]()
            | {"transport": _image_transport(f"ghcr.io/{secret}/x")}
        )


# The reserved integration slug


def test_an_integration_definition_refuses_the_slug_platform() -> None:
    data = {**SAMPLES["integrations"](), "slug": BUILTIN_TOOL_SOURCE}
    with pytest.raises(ValidationError, match="reserved"):
        AuthoredIntegration.model_validate(data)
    with pytest.raises(ValidationError, match="reserved"):
        IntegrationDefinition.model_validate(_bare(data))


@pytest.mark.parametrize("slug", ["platform-x", "x-platform", "platforms"])
def test_only_the_exact_slug_platform_is_reserved(slug: str) -> None:
    data = {**SAMPLES["integrations"](), "slug": slug}
    assert AuthoredIntegration.model_validate(data).slug == slug


@pytest.mark.parametrize("kind", sorted(set(KIND_NAMES) - {"integrations"}))
def test_the_slug_platform_stays_allowed_for_the_other_kinds(kind: str) -> None:
    data = {**SAMPLES[kind](), "slug": BUILTIN_TOOL_SOURCE}
    model = DEFINITION_KINDS[kind].model_validate(data)
    assert cast("DefinitionBase", model).slug == "platform"


def test_requires_manifest_refuses_platform_as_an_integration() -> None:
    def manifest(**kinds: list[str]) -> dict[str, Any]:
        return {"schema_version": 1, "requires": kinds}

    with pytest.raises(ValidationError, match="reserved") as info:
        RequiresManifest.model_validate(manifest(integrations=["a", "platform"]))
    assert [e["loc"] for e in info.value.errors()] == [("requires",)]
    assert RequiresManifest.model_validate(manifest(integrations=["platform-x"]))
    assert RequiresManifest.model_validate(manifest(integrations=[]))
    for kind in ("agents", "variants", "logical_models"):
        assert RequiresManifest.model_validate(manifest(**{kind: ["platform"]}))


# Required text must hold something


def _required_text_cases() -> list[tuple[type[BaseModel], dict[str, Any]]]:
    return [
        (
            AuthoredLogicalModel,
            {**SAMPLES["logical_models"](), "deployments": [_deployment(provider=" ")]},
        ),
        (
            AuthoredLogicalModel,
            {
                **SAMPLES["logical_models"](),
                "deployments": [_deployment(upstream_model="\n")],
            },
        ),
        (
            AuthoredInstructionProfile,
            {**SAMPLES["instruction_profiles"](), "body": " \n"},
        ),
        (AuthoredVariant, {**SAMPLES["variants"](), "prompt_prefix": ""}),
    ]


@pytest.mark.parametrize(("model", "data"), _required_text_cases())
def test_blank_required_text_is_rejected(
    model: type[BaseModel], data: dict[str, Any]
) -> None:
    with pytest.raises(ValidationError, match="String should match pattern"):
        model.model_validate(data)


@pytest.mark.parametrize(("model", "data"), _required_text_cases())
def test_blank_required_text_is_rejected_by_the_shared_models(
    model: type[BaseModel], data: dict[str, Any]
) -> None:
    base = next(b for b in model.__mro__[1:] if issubclass(b, DefinitionBase))
    with pytest.raises(ValidationError, match="String should match pattern"):
        base.model_validate(_bare(data))


def test_required_text_keeps_its_length_cap_and_inline_script_may_be_blank() -> None:
    long_body = "x" * 65536
    assert AuthoredInstructionProfile.model_validate(
        {**SAMPLES["instruction_profiles"](), "body": long_body}
    )
    with pytest.raises(ValidationError, match="at most 65536 characters"):
        AuthoredInstructionProfile.model_validate(
            {**SAMPLES["instruction_profiles"](), "body": long_body + "x"}
        )
    assert AuthoredBlock.model_validate(
        _block(
            block_kind="deterministic",
            agent=None,
            command=["run"],
            inline_script="",
        )
    )


@pytest.mark.parametrize("names", [[""], [" \t"], ["a", "\n"]])
def test_blank_required_inputs_are_rejected(names: list[str]) -> None:
    with pytest.raises(ValidationError, match="String should match pattern"):
        BlockContract.model_validate(
            {"inputs": {}, "outputs": {}, "required_inputs": names}
        )


def test_repeated_required_inputs_are_rejected_with_their_position() -> None:
    names = ["a", "b", "a"]
    contract: dict[str, Any] = {"inputs": {}, "outputs": {}, "required_inputs": names}
    assert _messages(BlockContract, contract) == [
        "Value error, item 2 repeats an earlier item"
    ]
    contract["required_inputs"] = ["a", "A", "b"]
    assert BlockContract.model_validate(contract).required_inputs == ["a", "A", "b"]


# Repeated slugs


def test_a_repeated_slug_in_a_list_is_rejected_with_its_position() -> None:
    agent = {**SAMPLES["agents"](), "variants": ["a", "b", "a"]}
    with pytest.raises(ValidationError) as info:
        AuthoredAgent.model_validate(agent)
    assert [e["msg"] for e in info.value.errors(include_input=False)] == [
        "Value error, item 2 repeats an earlier item"
    ]
    with pytest.raises(ValidationError, match="item 1 repeats an earlier item"):
        AuthoredBlock.model_validate(_block(integrations=["x", "x"]))


# Integration requirements


def _requirement(**values: Any) -> dict[str, Any]:
    return {"name": "work", "integration": "jira", **values}


def _requirements(*entries: Any) -> list[IntegrationRequirement]:
    block = AuthoredBlock.model_validate(_block(integrations=list(entries)))
    assert all(type(item) is IntegrationRequirement for item in block.integrations)
    return block.integrations


def test_a_slug_stands_for_a_read_requirement_of_that_name() -> None:
    (short,) = _requirements("slack")
    assert short.model_dump(mode="json") == {
        "name": "slack",
        "integration": "slack",
        "access": "read",
    }
    assert short.access is IntegrationAccess.read
    assert _requirements(short) == [short]


def test_a_block_can_require_one_integration_under_two_names() -> None:
    both = _requirements(
        _requirement(name="work"),
        _requirement(name="home", access="change"),
        "jira",
    )
    assert [(item.name, item.integration, item.access) for item in both] == [
        ("work", "jira", IntegrationAccess.read),
        ("home", "jira", IntegrationAccess.change),
        ("jira", "jira", IntegrationAccess.read),
    ]


@pytest.mark.parametrize(
    "entries",
    [
        ["jira", _requirement(name="jira", integration="other")],
        [_requirement(), _requirement(integration="other")],
        [_requirement(), _requirement(access="change")],
    ],
    ids=["slug and object", "two integrations", "two accesses"],
)
def test_two_requirements_of_a_block_cannot_share_a_name(entries: list[Any]) -> None:
    with pytest.raises(ValidationError, match="item 1 repeats an earlier item"):
        AuthoredBlock.model_validate(_block(integrations=entries))


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (_requirement(account="x"), "Extra inputs are not permitted"),
        ({"name": "work"}, "Field required"),
        ({"integration": "jira"}, "Field required"),
        (_requirement(access="write"), "Input should be 'read' or 'change'"),
        (_requirement(access=None), "Input should be 'read' or 'change'"),
        (_requirement(name="Work"), "String should match pattern"),
        (_requirement(name="agent-" + "a" * 24), "must not be an id"),
        (_requirement(integration="agent-" + "a" * 24), "must not be an id"),
        (_requirement(name="platform"), "platform is reserved"),
        (_requirement(integration="platform"), "platform is reserved"),
        ("platform", "platform is reserved"),
        ("agent-" + "a" * 24, "must not be an id"),
        ("Jira", "String should match pattern"),
        (7, "valid dictionary"),
        (None, "valid dictionary"),
    ],
)
def test_a_malformed_requirement_is_refused(entry: Any, message: str) -> None:
    with pytest.raises(ValidationError, match=message):
        AuthoredBlock.model_validate(_block(integrations=[entry]))


def test_a_strict_model_reads_both_forms_of_a_requirement() -> None:
    model = _strict(BlockDefinition)
    block = cast(
        "BlockDefinition",
        model.model_validate(
            _bare(_block(integrations=["slack", _requirement(access="change")]))
        ),
    )
    assert [(item.name, item.access) for item in block.integrations] == [
        ("slack", IntegrationAccess.read),
        ("work", IntegrationAccess.change),
    ]


def test_a_repeated_instruction_profile_is_rejected_whatever_its_priority() -> None:
    profiles = [
        {"profile": "p", "priority": 1},
        {"profile": "q", "priority": 1},
        {"profile": "p", "priority": 2},
    ]
    with pytest.raises(ValidationError) as info:
        AuthoredAgent.model_validate(
            {**SAMPLES["agents"](), "instruction_profiles": profiles}
        )
    assert [e["msg"] for e in info.value.errors(include_input=False)] == [
        "Value error, item 2 repeats an earlier item"
    ]
    assert AuthoredAgent.model_validate(
        {**SAMPLES["agents"](), "instruction_profiles": profiles[:2]}
    )


def test_distinct_slugs_and_repeated_workflow_references_are_accepted() -> None:
    assert AuthoredAgent.model_validate({**SAMPLES["agents"](), "variants": ["a", "b"]})
    workflow = {
        **SAMPLES["workflows"](),
        "nodes": [
            {"key": "a", "kind": "block", "block": "same"},
            {"key": "b", "kind": "block", "block": "same"},
        ],
        "edges": [{"from": "a", "to": "b"}, {"from": "a", "to": "b"}],
    }
    assert AuthoredWorkflow.model_validate(workflow)


def test_unique_slug_lists_export_unique_items_without_changing_type_or_default() -> (
    None
):
    slug = {"pattern": "^[a-z0-9][a-z0-9-]{0,62}$", "type": "string"}
    requirement = {
        "anyOf": [
            {**slug, "not": {"pattern": "^platform$"}},
            {"$ref": "#/$defs/IntegrationRequirement"},
        ]
    }
    for model, field, items in (
        (AuthoredAgent, "variants", slug),
        (AuthoredBlock, "integrations", requirement),
    ):
        prop = model.model_json_schema()["properties"][field]
        assert prop == {
            "default": [],
            "items": items,
            "title": field.capitalize(),
            "type": "array",
            "uniqueItems": True,
        }
    profiles = AuthoredAgent.model_json_schema()["properties"]["instruction_profiles"]
    assert "uniqueItems" not in profiles
    assert AuthoredAgent.model_validate(SAMPLES["agents"]()).variants == ["terse"]
    assert (
        AuthoredAgent.model_validate(
            {k: v for k, v in SAMPLES["agents"]().items() if k != "variants"}
        ).variants
        == []
    )


# NUL and lone surrogates


class _NoScanVariant(VariantDefinition):
    __value_scan__ = False


_BAD_CHARACTERS = ["\x00", "\ud800", "\udfff"]


@pytest.mark.parametrize("model", [AuthoredVariant, _NoScanVariant])
def test_definitions_reject_nul_in_strings_even_without_the_scan(
    model: type[BaseModel],
) -> None:
    data = (
        SAMPLES["variants"]()
        if model is AuthoredVariant
        else _bare(SAMPLES["variants"]())
    )
    with pytest.raises(ValidationError) as info:
        model.model_validate({**data, "prompt_prefix": "a\x00b"})
    messages = [e["msg"] for e in info.value.errors(include_input=False)]
    assert messages == ["Value error, invalid character at prompt_prefix"]


def test_definitions_reject_nul_in_mapping_keys() -> None:
    deployment = _deployment(extra_body={"a": {"k\x00": 1}})
    with pytest.raises(ValidationError) as info:
        ModelDeployment.model_validate(deployment)
    messages = [e["msg"] for e in info.value.errors(include_input=False)]
    assert messages == ["Value error, invalid character in a key at extra_body.a"]
    contract: dict[str, Any] = {
        "inputs": {"properties": {"p\x00": {}}},
        "outputs": {},
    }
    with pytest.raises(ValidationError, match="invalid character in a key at inputs"):
        BlockContract.model_validate(contract)


@pytest.mark.parametrize("code_point", [0xD800, 0xDFFF])
def test_lone_surrogates_are_rejected_in_strings_and_keys(code_point: int) -> None:
    char = chr(code_point)
    with pytest.raises(ValidationError):
        AuthoredVariant.model_validate({**SAMPLES["variants"](), "prompt_prefix": char})
    with pytest.raises(ValidationError):
        ModelDeployment.model_validate(_deployment(extra_body={char: 1}))


def test_invalid_characters_are_checked_once_for_the_whole_tree_in_linear_time() -> (
    None
):
    payload = _model_with(extra_body={"k": ["x" * 100] * 20_000})
    started = time.perf_counter()
    assert AuthoredLogicalModel.model_validate({**payload, "schema_version": 1})
    assert time.perf_counter() - started < 5
    with pytest.raises(ValidationError, match="invalid character at"):
        AuthoredLogicalModel.model_validate(
            {**payload, "schema_version": 1, "name": "a\x00"}
        )


def test_a_plain_guarded_model_does_not_check_characters() -> None:
    class Plain(GuardedModel):
        text: str

    assert Plain.model_validate({"text": "a\x00b"}).text == "a\x00b"


def test_the_character_pattern_is_shared_with_the_loader() -> None:
    assert (
        contracts.definitions._INVALID_CHARACTER is validate_module._INVALID_CHARACTER
    )


# Edges are written `from` on the way out as well as on the way in


def test_a_default_dump_of_an_edge_writes_from() -> None:
    edge = WorkflowEdge.model_validate({"from": "a", "to": "b"})
    expected = {"from": "a", "to": "b", "condition": None}
    assert edge.model_dump() == expected
    assert json.loads(edge.model_dump_json()) == expected
    assert edge.model_dump(by_alias=False) == {
        "from_": "a",
        "to": "b",
        "condition": None,
    }


@pytest.mark.parametrize("mode", ["python", "json"])
def test_a_default_dump_of_a_workflow_passes_the_validator(mode: str) -> None:
    workflow = AuthoredWorkflow.model_validate(SAMPLES["workflows"]())
    dumped = workflow.model_dump(mode=cast("Literal['python', 'json']", mode))
    assert dumped["edges"] == [{"from": "a", "to": "b", "condition": None}]
    again = AuthoredWorkflow.model_validate(dumped, by_alias=True, by_name=False)
    assert again == workflow
    assert json.loads(workflow.model_dump_json())["edges"][0]["from"] == "a"


def test_python_construction_with_the_field_name_still_works() -> None:
    edge = WorkflowEdge.model_validate({"from_": "a", "to": "b"})
    assert edge.from_ == "a"
    workflow = AuthoredWorkflow.model_validate(
        {**SAMPLES["workflows"](), "edges": [{"from_": "a", "to": "b"}]}
    )
    assert workflow.edges[0].from_ == "a"


# Numbers that JSON cannot hold


def _non_finite(value: float) -> list[tuple[str, dict[str, Any], str]]:
    inputs = {"properties": {"api_key": {"default": [1, {"deep": value}]}}}
    return [
        (
            "extra_body",
            _model_with(extra_body={"a": [1, {"b": value}]}),
            "a[1].b",
        ),
        (
            "parameter_overrides",
            {
                **SAMPLES["workflows"](),
                "nodes": [
                    {
                        "key": "a",
                        "kind": "block",
                        "block": "b",
                        "parameter_overrides": {"x": value},
                    }
                ],
                "edges": [],
            },
            "x",
        ),
        (
            "inputs",
            _block(contract={"inputs": inputs, "outputs": {}}),
            "properties.api_key.default[1].deep",
        ),
        (
            "outputs",
            _block(contract={"inputs": {}, "outputs": {"limit": value}}),
            "limit",
        ),
    ]


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
@pytest.mark.parametrize(
    "where", ["extra_body", "parameter_overrides", "inputs", "outputs"]
)
def test_non_finite_numbers_are_rejected_anywhere_in_free_form_values(
    where: str, value: float
) -> None:
    case = next(c for c in _non_finite(value) if c[0] == where)
    model = {
        "extra_body": AuthoredLogicalModel,
        "parameter_overrides": AuthoredWorkflow,
        "inputs": AuthoredBlock,
        "outputs": AuthoredBlock,
    }[where]
    with pytest.raises(ValidationError) as info:
        model.model_validate(case[1])
    messages = [e["msg"] for e in info.value.errors(include_input=False)]
    assert messages == [f"Value error, non-finite number at {case[2]}"]


def test_a_non_finite_number_is_rejected_by_the_free_form_types_alone() -> None:
    with pytest.raises(ValidationError, match="non-finite number"):
        TypeAdapter(JsonPassthrough).validate_python({"a": math.nan})
    with pytest.raises(ValidationError, match="non-finite number"):
        BlockContract.model_validate({"inputs": {"a": math.inf}, "outputs": {}})


def test_a_key_only_guarded_model_does_not_judge_number_values() -> None:
    class Event(GuardedModel):
        payload: dict[str, Any]

    assert math.isnan(Event(payload={"x": math.nan}).payload["x"])


def test_finite_numbers_and_exempt_input_keys_are_still_accepted() -> None:
    contract = {
        "inputs": {"properties": {"token": {"default": 1.5}}},
        "outputs": {"x": -0.0},
    }
    assert AuthoredBlock.model_validate(_block(contract=contract))
    assert AuthoredLogicalModel.model_validate(_model_with(extra_body={"a": 1e300}))


# Strict subclasses accept YAML-shaped dicts


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_strict_subclass_of_each_kind_accepts_yaml_shaped_dicts(kind: str) -> None:
    authored = DEFINITION_KINDS[kind]
    assert _strict(authored).model_validate(SAMPLES[kind]())
    base = next(b for b in authored.__mro__[1:] if issubclass(b, DefinitionBase))
    bare = _bare(SAMPLES[kind]())
    assert _strict(base).model_validate(bare)


def test_strict_block_definition_validates_string_enum_values() -> None:
    class S(BlockDefinition):
        model_config = ConfigDict(strict=True)

    data = _bare(SAMPLES["blocks"]())
    assert S.model_validate(data).block_kind is BlockKind.llm


def test_nested_strict_override_of_deployments_accepts_yaml_shaped_dicts() -> None:
    class StrictDeployment(ModelDeployment):
        model_config = ConfigDict(strict=True)

    class StrictModel(LogicalModelDefinition):
        model_config = ConfigDict(strict=True)
        deployments: list[StrictDeployment]  # pyrefly: ignore[bad-override]

    data = _bare(SAMPLES["logical_models"]())
    model = StrictModel.model_validate(data)
    assert isinstance(model.deployments[0], StrictDeployment)
    with pytest.raises(ValidationError, match="Input should be a valid boolean"):
        StrictModel.model_validate({**data, "cache_enabled": "yes"})


# Strict scalars: YAML 1.1 style coercions are not accepted


def _agent_with_priority(value: object) -> dict[str, Any]:
    sample = SAMPLES["agents"]()
    sample["instruction_profiles"] = [{"profile": "identity-core", "priority": value}]
    return sample


def _model_with_cache(value: object) -> dict[str, Any]:
    return {**SAMPLES["logical_models"](), "cache_enabled": value}


def _deployment_with_cache(value: object) -> dict[str, Any]:
    sample = SAMPLES["logical_models"]()
    sample["deployments"] = [_deployment(cache_enabled=value)]
    return sample


@pytest.mark.parametrize(
    ("model", "build", "bad", "message"),
    [
        (AuthoredAgent, _agent_with_priority, "7", "valid integer"),
        (AuthoredAgent, _agent_with_priority, True, "valid integer"),
        (AuthoredLogicalModel, _model_with_cache, "off", "valid boolean"),
        (AuthoredLogicalModel, _model_with_cache, 0, "valid boolean"),
        (AuthoredLogicalModel, _deployment_with_cache, "off", "valid boolean"),
        (AuthoredLogicalModel, _deployment_with_cache, 0, "valid boolean"),
    ],
)
def test_strict_scalar_fields_reject_coercible_values(
    model: type[BaseModel],
    build: Callable[[object], dict[str, Any]],
    bad: object,
    message: str,
) -> None:
    with pytest.raises(ValidationError, match=message):
        model.model_validate(build(bad))


@pytest.mark.parametrize(
    ("model", "build", "good"),
    [
        (AuthoredAgent, _agent_with_priority, 7),
        (AuthoredLogicalModel, _model_with_cache, False),
        (AuthoredLogicalModel, _deployment_with_cache, None),
        (AuthoredLogicalModel, _deployment_with_cache, False),
    ],
)
def test_strict_scalar_fields_accept_real_values(
    model: type[BaseModel], build: Callable[[object], dict[str, Any]], good: object
) -> None:
    assert model.model_validate(build(good))


@pytest.mark.parametrize("value", [-(2**31), -1, 0, 2**31 - 1])
def test_priority_accepts_the_32_bit_signed_range(value: int) -> None:
    assert AuthoredAgent.model_validate(_agent_with_priority(value))


@pytest.mark.parametrize("value", [-(2**31) - 1, 2**31, 2**63, 10**30])
def test_priority_rejects_values_outside_the_32_bit_signed_range(value: int) -> None:
    with pytest.raises(
        ValidationError, match=r"greater than or equal to|less than or equal to"
    ):
        AuthoredAgent.model_validate(_agent_with_priority(value))


def test_priority_bounds_are_exported() -> None:
    profile = AuthoredAgent.model_json_schema()["$defs"]["AgentInstructionProfile"]
    assert profile["properties"]["priority"] == {
        "maximum": 2**31 - 1,
        "minimum": -(2**31),
        "title": "Priority",
        "type": "integer",
    }


def test_requires_manifest_schema_version_rejects_a_boolean() -> None:
    data: dict[str, Any] = {"schema_version": 1, "requires": {"agents": []}}
    assert RequiresManifest.model_validate(data)
    with pytest.raises(ValidationError, match="schema_version"):
        RequiresManifest.model_validate({**data, "schema_version": True})


@pytest.mark.parametrize("kind", KIND_NAMES)
def test_every_authored_model_rejects_boolean_schema_version(kind: str) -> None:
    with pytest.raises(ValidationError, match="schema_version"):
        DEFINITION_KINDS[kind].model_validate(
            {**SAMPLES[kind](), "schema_version": True}
        )


@pytest.mark.parametrize(
    "prefix",
    sorted(
        {
            *contracts.uids.FIRST_PARTY_PREFIXES.values(),
            *contracts.uids.EXTERNAL_PROXY_PREFIXES.values(),
        }
    ),
)
def test_slug_rejects_a_value_shaped_like_a_registered_id(prefix: str) -> None:
    value = f"{prefix}-{_ID_BODY}"
    assert len(_ID_BODY) == 24
    assert len(value) <= 63
    with pytest.raises(ValidationError, match="slug must not be an id"):
        TypeAdapter(contracts.definitions.Slug).validate_python(value)


@pytest.mark.parametrize(
    "value",
    [
        "user-abc",
        "my-project",
        "agent-" + _ID_BODY[:23],
        "agent-" + _ID_BODY + "x",
        "agent-1" + _ID_BODY[1:],
        "unknown-" + _ID_BODY,
        "xuser-" + _ID_BODY,
    ],
)
def test_slug_accepts_ordinary_values(value: str) -> None:
    assert TypeAdapter(contracts.definitions.Slug).validate_python(value) == value


def test_slug_json_schema_does_not_mention_the_id_rule() -> None:
    assert TypeAdapter(contracts.definitions.Slug).json_schema() == {
        "pattern": "^[a-z0-9][a-z0-9-]{0,62}$",
        "type": "string",
    }

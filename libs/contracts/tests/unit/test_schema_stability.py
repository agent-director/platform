"""Pins the shape of the exported schemas.

Removing or renaming a field, dropping an enum value, making a field required or
tightening a limit changes what documents are accepted, so each of those fails
here. The pinned table lists, for every field path of every schema, its type,
nullability, enum values, constants, patterns, length and item limits, and
whether it is required. Adding an optional field is a deliberate edit: add its
line to the table and set it in the maximal document of its kind.
"""

import inspect
import json
import re
from collections.abc import Mapping
from typing import Any, get_args

import pytest
from pydantic import BaseModel, StringConstraints, TypeAdapter, ValidationError

from contracts import (
    ENDPOINT_URL_PATTERN,
    AuthoredAgent,
    AuthoredBlock,
    AuthoredInstructionProfile,
    AuthoredIntegration,
    AuthoredLogicalModel,
    AuthoredVariant,
    AuthoredWorkflow,
    RequiresManifest,
    definitions,
    uids,
)
from contracts.export_schemas import render

MODELS: dict[str, type[BaseModel]] = {
    "agent": AuthoredAgent,
    "block": AuthoredBlock,
    "instruction-profile": AuthoredInstructionProfile,
    "integration": AuthoredIntegration,
    "logical-model": AuthoredLogicalModel,
    "requires": RequiresManifest,
    "variant": AuthoredVariant,
    "workflow": AuthoredWorkflow,
}

# Written out, so that a change to the constant is a deliberate edit here.
TOOL_IMAGE_PATTERN = (
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
    r"(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)+$"
)
_PATTERN_NAMES = {
    "^[a-z0-9][a-z0-9-]{0,62}$": "slug",
    f"^{ENDPOINT_URL_PATTERN}$": "endpoint-url",
    r"[^ \t\r\n]": "name",
    r"^[a-z0-9][a-z0-9-]{0,62}/[A-Za-z0-9_.-]{1,128}@[1-9][0-9]{0,5}$": (
        "tool-reference"
    ),
    TOOL_IMAGE_PATTERN: "image-repository",
}
_LIMITS = (
    "maxLength",
    "minLength",
    "maxItems",
    "minItems",
    "maxProperties",
    "minimum",
    "maximum",
)


def _resolve(schema: dict[str, Any], node: dict[str, Any]) -> dict[str, Any]:
    while "$ref" in node:
        node = schema["$defs"][node["$ref"].removeprefix("#/$defs/")]
    return node


def _branches(
    schema: dict[str, Any], node: dict[str, Any]
) -> tuple[list[dict[str, Any]], bool]:
    """Return the non-null alternatives of ``node`` and whether null is allowed."""
    options = node.get("anyOf", [node])
    resolved = [_resolve(schema, option) for option in options]
    nullable = any(option.get("type") == "null" for option in resolved)
    return [o for o in resolved if o.get("type") != "null"], nullable


def _describe(
    branches: list[dict[str, Any]], node: dict[str, Any], nullable: bool, required: bool
) -> str:
    types = sorted({str(branch.get("type", "any")) for branch in branches})
    words = ["|".join(types)]
    for branch in branches:
        if "enum" in branch:
            words.append("enum=" + ",".join(sorted(branch["enum"])))
        if "const" in branch:
            words.append(f"const={branch['const']}")
        if "pattern" in branch:
            pattern = branch["pattern"]
            words.append(f"pattern={_PATTERN_NAMES.get(pattern, pattern)}")
        if "prefixItems" in branch:
            words.append(
                "prefixItems=" + json.dumps(branch["prefixItems"], sort_keys=True)
            )
        if branch.get("uniqueItems"):
            words.append("uniqueItems")
        if "not" in branch:
            words.append(f"not-pattern={branch['not']['pattern']}")
        words += [f"{key}={branch[key]}" for key in _LIMITS if key in branch]
    if node.get("default") is not None:
        words.append(f"default={json.dumps(node['default'])}")
    if nullable:
        words.append("nullable")
    if required:
        words.append("required")
    return " ".join(words)


def _collect(
    schema: dict[str, Any],
    node: dict[str, Any],
    path: str,
    required: bool,
    found: dict[str, str],
) -> None:
    branches, nullable = _branches(schema, node)
    found[path] = _describe(branches, node, nullable, required)
    for branch in branches:
        if "properties" in branch:
            needed = set(branch.get("required", []))
            for name, child in branch["properties"].items():
                child_path = f"{path}.{name}".lstrip(".")
                _collect(schema, child, child_path, name in needed, found)
        if "items" in branch:
            _collect(schema, branch["items"], f"{path}[]", False, found)
        values = branch.get("additionalProperties")
        if isinstance(values, dict) and _resolve(schema, values):
            _collect(schema, values, f"{path}.*", False, found)
        if "propertyNames" in branch:
            rule = branch["propertyNames"]
            names = (
                ",".join(sorted(rule["enum"]))
                if "enum" in rule
                else json.dumps(rule, sort_keys=True)
            )
            found[path] += f" keys={names}"


def field_table(name: str) -> dict[str, str]:
    """Return the path-to-description table of one exported schema."""
    schema = json.loads(render()[f"{name}.json"])
    found: dict[str, str] = {}
    _collect(schema, schema, "", True, found)
    del found[""]
    return found


# The exported rule that rejects IP address hosts, written out so that a change
# to the constant is a deliberate edit here.
FIRST_ITEM = (
    r'prefixItems=[{"maxLength": 4096, "pattern": "[^ \\t\\r\\n]", "type": "string"}]'
)
QUERY_PARAMS = (
    r'object maxProperties=64 default={} keys={"maxLength": 256, "pattern": '
    r'"[^ \\t\\r\\n]"}'
)
IP_HOST_NOT = r"^https://(?:[^/:]*\.)?(?:[0-9]+|0[xX][0-9A-Fa-f]*)(?::|/|$)"

PINNED: dict[str, dict[str, str]] = {
    "agent": {
        "default_tool_scope": "object required",
        "default_tool_scope.tools": "array uniqueItems required",
        "default_tool_scope.tools[]": "string pattern=tool-reference",
        "description": "string maxLength=2048 nullable",
        "instruction_profiles": "array default=[]",
        "instruction_profiles[]": "object",
        "instruction_profiles[].priority": (
            "integer minimum=-2147483648 maximum=2147483647 required"
        ),
        "instruction_profiles[].profile": "string pattern=slug required",
        "logical_model": "string pattern=slug required",
        "name": "string pattern=name maxLength=256 required",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug required",
        "variants": "array uniqueItems default=[]",
        "variants[]": "string pattern=slug",
    },
    "block": {
        "agent": "string pattern=slug nullable",
        "block_kind": "string enum=decision,deterministic,llm required",
        "command": "array " + FIRST_ITEM + " maxItems=64 minItems=1 nullable",
        "command[]": "string maxLength=4096",
        "contract": "object required",
        "contract.inputs": "object required",
        "contract.outputs": "object required",
        "contract.required_inputs": "array uniqueItems default=[]",
        "contract.required_inputs[]": "string pattern=name maxLength=256",
        "description": "string maxLength=2048 nullable",
        "inline_script": "string maxLength=65536 nullable",
        "integrations": "array uniqueItems default=[]",
        "integrations[]": "object|string pattern=slug not-pattern=^platform$",
        "integrations[].access": 'string enum=change,read default="read"',
        "integrations[].integration": (
            "string pattern=slug not-pattern=^platform$ required"
        ),
        "integrations[].name": ("string pattern=slug not-pattern=^platform$ required"),
        "name": "string pattern=name maxLength=256 required",
        "override_instructions": "string maxLength=65536 nullable",
        "override_logical_model": "string pattern=slug nullable",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug required",
        "workspace_mode": "string maxLength=256 nullable",
    },
    "instruction-profile": {
        "body": "string pattern=name maxLength=65536 required",
        "category": "string enum=behaviors,domain,identity,imperatives,tools required",
        "description": "string maxLength=2048 nullable",
        "name": "string pattern=name maxLength=256 required",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug required",
    },
    "integration": {
        "description": "string maxLength=2048 nullable",
        "kind": "string enum=platform_mcp,sandbox_mcp required",
        "name": "string pattern=name maxLength=256 required",
        "provider": "string pattern=slug nullable",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug not-pattern=^platform$ required",
        "transport": "object required",
        "transport.command": "array " + FIRST_ITEM + " maxItems=64 minItems=1 nullable",
        "transport.command[]": "string maxLength=4096",
        "transport.image": "string pattern=image-repository maxLength=255 nullable",
        "transport.kind": "string enum=http,stdio required",
        "transport.query_params": QUERY_PARAMS,
        "transport.query_params.*": "string maxLength=2048",
        "transport.url": (
            "string pattern=endpoint-url not-pattern=" + IP_HOST_NOT + " nullable"
        ),
    },
    "logical-model": {
        "cache_enabled": "boolean default=true",
        "deployments": "array minItems=1 required",
        "deployments[]": "object",
        "deployments[].api_base": (
            "string pattern=endpoint-url not-pattern=" + IP_HOST_NOT + " nullable"
        ),
        "deployments[].cache_enabled": "boolean nullable",
        "deployments[].extra_body": "object default={}",
        "deployments[].provider": "string pattern=name maxLength=256 required",
        "deployments[].query_params": QUERY_PARAMS,
        "deployments[].query_params.*": "string maxLength=2048",
        "deployments[].upstream_model": "string pattern=name maxLength=256 required",
        "description": "string maxLength=2048 nullable",
        "name": "string pattern=name maxLength=256 required",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug required",
    },
    "requires": {
        "requires": (
            "object required keys=agents,blocks,instruction_profiles,integrations,"
            "logical_models,variants,workflows"
        ),
        "requires.*": "array",
        "requires.*[]": "string pattern=slug",
        "schema_version": "integer const=1 required",
    },
    "variant": {
        "description": "string maxLength=2048 nullable",
        "name": "string pattern=name maxLength=256 required",
        "prompt_prefix": "string pattern=name maxLength=65536 required",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug required",
    },
    "workflow": {
        "description": "string maxLength=2048 nullable",
        "edges": "array default=[]",
        "edges[]": "object",
        "edges[].condition": "string maxLength=4096 nullable",
        "edges[].from": "string pattern=slug required",
        "edges[].to": "string pattern=slug required",
        "name": "string pattern=name maxLength=256 required",
        "nodes": "array minItems=1 required",
        "nodes[]": "object",
        "nodes[].block": "string pattern=slug nullable",
        "nodes[].key": "string pattern=slug required",
        "nodes[].kind": "string enum=block,workflow required",
        "nodes[].parameter_overrides": "object default={}",
        "nodes[].workflow": "string pattern=slug nullable",
        "schema_version": "integer const=1 required",
        "slug": "string pattern=slug required",
    },
}

# Mappings whose keys are data: the table lists their values under "*".
MAPPINGS = {
    "requires",
    "deployments[].query_params",
    "transport.query_params",
}

# Free-form values and keys: their contents are not fields.
FREE_FORM = {
    "deployments[].extra_body",
    "nodes[].parameter_overrides",
    "contract.inputs",
    "contract.outputs",
}


def document_paths(value: Any, path: str = "") -> set[str]:
    """Return the field paths that a document sets."""
    if path in FREE_FORM:
        return {path}
    found = {path} if path else set()
    if isinstance(value, dict):
        for key, child in value.items():
            name = "*" if path in MAPPINGS else key
            found |= document_paths(child, f"{path}.{name}".lstrip("."))
    elif isinstance(value, list):
        for child in value:
            found |= document_paths(child, f"{path}[]")
    return found


_SLUG_KINDS = (
    "integrations",
    "logical_models",
    "instruction_profiles",
    "variants",
    "agents",
    "blocks",
    "workflows",
)

# One document per schema that sets every field.
MAXIMAL: dict[str, dict[str, Any]] = {
    "agent": {
        "schema_version": 1,
        "slug": "reviewer",
        "name": "Reviewer",
        "description": "Reviews code.",
        "logical_model": "default-model",
        "default_tool_scope": {"tools": ["toolkit-fs/read@1"]},
        "instruction_profiles": [{"profile": "identity-core", "priority": 1}],
        "variants": ["terse"],
    },
    "block": {
        "schema_version": 1,
        "slug": "run-checks",
        "name": "Run checks",
        "description": "Runs the checks.",
        "block_kind": "deterministic",
        "agent": "reviewer",
        "contract": {
            "inputs": {"properties": {"path": {"type": "string"}}},
            "outputs": {"properties": {"ok": {"type": "boolean"}}},
            "required_inputs": ["path"],
        },
        "workspace_mode": "read-write",
        "command": ["make", "check"],
        "inline_script": "echo done",
        "override_logical_model": "default-model",
        "override_instructions": "Be brief.",
        "integrations": [{"name": "code", "integration": "github", "access": "change"}],
    },
    "instruction-profile": {
        "schema_version": 1,
        "slug": "identity-core",
        "name": "Identity",
        "description": "Who the agent is.",
        "category": "identity",
        "body": "You are careful.",
    },
    "integration": {
        "schema_version": 1,
        "slug": "github",
        "name": "GitHub",
        "description": "Code hosting.",
        "kind": "platform_mcp",
        "provider": "github",
        "transport": {
            "kind": "http",
            "url": "https://api.example.com/mcp",
            "command": None,
            "query_params": {"tenant": "example"},
        },
    },
    "logical-model": {
        "schema_version": 1,
        "slug": "default-model",
        "name": "Default model",
        "description": "The default.",
        "cache_enabled": False,
        "deployments": [
            {
                "provider": "openai",
                "upstream_model": "m1",
                "api_base": "https://llama.models.svc.cluster.local:8443/v1",
                "query_params": {"api-version": "2026-01-01"},
                "cache_enabled": True,
                "extra_body": {"seed_key": 1},
            }
        ],
    },
    "requires": {
        "schema_version": 1,
        "requires": {kind: ["other"] for kind in _SLUG_KINDS},
    },
    "variant": {
        "schema_version": 1,
        "slug": "terse",
        "name": "Terse",
        "description": "Short answers.",
        "prompt_prefix": "Be brief.",
    },
    "workflow": {
        "schema_version": 1,
        "slug": "main-flow",
        "name": "Main flow",
        "description": "The main flow.",
        "nodes": [
            {
                "key": "a",
                "kind": "block",
                "block": "run-checks",
                "workflow": None,
                "parameter_overrides": {"retries": 2},
            },
            {"key": "b", "kind": "workflow", "workflow": "other-flow", "block": None},
        ],
        "edges": [{"from": "a", "to": "b", "condition": "output.ok"}],
    },
}


# A transport sets either a command or a url, so an integration needs a second
# document to set the other.
ALTERNATE: dict[str, dict[str, Any]] = {
    "block": {**MAXIMAL["block"], "integrations": ["github"]},
    "integration": {
        **MAXIMAL["integration"],
        "transport": {
            "kind": "stdio",
            "command": ["server", "--stdio"],
            "url": None,
            "image": "ghcr.io/agent-director/toolkit-core-mcp",
        },
    },
}


@pytest.mark.parametrize("name", sorted(MODELS))
def test_exported_fields_match_the_pinned_table(name: str) -> None:
    assert field_table(name) == PINNED[name]


@pytest.mark.parametrize("name", sorted(MODELS))
def test_maximal_documents_set_every_pinned_field_and_validate(name: str) -> None:
    documents = [MAXIMAL[name], *([ALTERNATE[name]] if name in ALTERNATE else [])]
    paths: set[str] = set()
    for document in documents:
        assert MODELS[name].model_validate(document)
        paths |= document_paths(document)
    assert paths == set(PINNED[name])


def test_refused_credential_names_match_the_pinned_lists() -> None:
    """Refusing another name would reject documents that version 1 accepts."""
    assert definitions._FORBIDDEN_KEY.pattern == (
        r"^(token|secret|password|passwd|api[_-]?key|auth|authorization|cookie"
        r"|headers?|private[_-]?key|secret[_-]?key|access[_-]?key"
        r"|credentials?|bearer|passphrase)$"
    )
    assert definitions._FORBIDDEN_KEY_SUFFIXES == (
        "_token",
        "_secret",
        "_password",
        "_passwd",
        "_api_key",
        "_apikey",
        "_private_key",
        "_secret_key",
        "_access_key",
        "_credential",
        "_credentials",
        "_passphrase",
    )
    assert definitions._CREDENTIAL_PARAMS == {
        "code",
        "key",
        "sig",
        "signature",
        "subscriptionkey",
    }
    assert definitions._CREDENTIAL_PARAM_SUFFIXES == (
        "_sig",
        "_signature",
        "_subscription_key",
    )


FIRST_PARTY_SNAPSHOT = {
    "user": "user",
    "user_identity": "ident",
    "project": "project",
    "repo_binding": "repo",
    "integration": "integ",
    "credential": "cred",
    "data_area": "area",
    "outside_account": "acct",
    "logical_model": "model",
    "model_deployment": "deploy",
    "instruction_profile": "profile",
    "variant": "variant",
    "agent": "agent",
    "block": "block",
    "workflow": "workflow",
    "workflow_node": "wnode",
    "workflow_edge": "wedge",
    "binding": "binding",
    "task": "task",
    "artifact": "artifact",
    "approval": "approval",
    "transition": "transition",
    "run": "run",
    "run_event": "event",
    "decision": "decision",
    "audit_event": "audit",
    "risk_profile": "riskprof",
    "zone_override": "zone",
    "risk_evaluation": "riskeval",
    "review_checkpoint": "chkpt",
    "dormant_symbol": "symbol",
    "operator_grade": "grade",
    "grade_outcome": "outcome",
    "stratum_state": "stratum",
    "policy": "policy",
    "policy_revision": "polrev",
    "battery": "battery",
    "battery_revision": "batrev",
    "import_batch": "import",
    "memory": "mem",
    "job": "job",
    "instance": "inst",
    "workspace": "ws",
    "attestation": "attest",
    "bundle": "bundle",
    "break_glass_token": "bgtoken",
    "break_glass_session": "bgsess",
}
EXTERNAL_PROXY_SNAPSHOT = {
    "gh": "gh",
    "jira": "jira",
    "linear": "linear",
    "vikunja": "vikunja",
    "slack": "slack",
    "mcp": "mcp",
    "oci": "oci",
    "pkg": "pkg",
    "toolkit": "toolkit",
    "ext": "ext",
}


@pytest.mark.parametrize(
    ("registry", "snapshot"),
    [
        (uids.FIRST_PARTY_PREFIXES, FIRST_PARTY_SNAPSHOT),
        (uids.EXTERNAL_PROXY_PREFIXES, EXTERNAL_PROXY_SNAPSHOT),
    ],
    ids=["first-party", "external-proxy"],
)
def test_prefixes_are_never_renamed_removed_or_reused(
    registry: Mapping[str, str], snapshot: dict[str, str]
) -> None:
    """Adding a prefix is allowed; stored ids depend on every existing one."""
    for entity, prefix in snapshot.items():
        assert registry.get(entity) == prefix, entity
    assert set(snapshot.values()) <= set(registry.values())


def test_prefix_registries_are_disjoint_and_unambiguous() -> None:
    first_party = list(uids.FIRST_PARTY_PREFIXES.values())
    proxy = list(uids.EXTERNAL_PROXY_PREFIXES.values())
    assert len(set(first_party)) == len(first_party)
    assert len(set(proxy)) == len(proxy)
    assert not set(first_party) & set(proxy)
    assert not set(uids.FIRST_PARTY_PREFIXES) & set(uids.EXTERNAL_PROXY_PREFIXES)
    # No hyphen in a prefix means no registered prefix plus a hyphen can begin
    # another one (``model-`` versus a hypothetical ``model-x-``).
    everything = first_party + proxy
    assert all(re.fullmatch(r"[a-z][a-z0-9]*", prefix) for prefix in everything)
    assert not [
        (a, b)
        for a in everything
        for b in everything
        if a != b and b.startswith(a + "-")
    ]


def _string_constraints(annotated: Any) -> dict[str, Any]:
    """Return the StringConstraints of an ``Annotated[str, StringConstraints(...)]``."""
    base, *metadata = get_args(annotated)
    assert base is str
    (constraints,) = [m for m in metadata if isinstance(m, StringConstraints)]
    return {
        "pattern": constraints.pattern,
        "min_length": constraints.min_length,
        "max_length": constraints.max_length,
        "strip_whitespace": constraints.strip_whitespace,
        "to_lower": constraints.to_lower,
        "to_upper": constraints.to_upper,
    }


def test_names_imported_by_consumers_are_pinned() -> None:
    """Consumers import these from ``contracts.definitions``; a rename or loosening breaks them."""
    assert _string_constraints(definitions.Slug) == {
        "pattern": r"^[a-z0-9][a-z0-9-]{0,62}$",
        "min_length": None,
        "max_length": None,
        "strip_whitespace": None,
        "to_lower": None,
        "to_upper": None,
    }
    assert _string_constraints(definitions.Name) == {
        "pattern": r"[^ \t\r\n]",
        "min_length": None,
        "max_length": 256,
        "strip_whitespace": None,
        "to_lower": None,
        "to_upper": None,
    }

    slug = TypeAdapter(definitions.Slug)
    assert slug.validate_python("a" * 63) == "a" * 63
    for rejected in ("", "-a", "A", "a" * 64):
        with pytest.raises(ValidationError):
            slug.validate_python(rejected)
    name = TypeAdapter(definitions.Name)
    assert name.validate_python("x" * 256) == "x" * 256
    for rejected in ("", " \t\r\n", "x" * 257):
        with pytest.raises(ValidationError):
            name.validate_python(rejected)

    assert list(inspect.signature(definitions.is_forbidden_key).parameters) == ["key"]
    assert list(inspect.signature(definitions.guard_keys_and_urls).parameters) == [
        "value"
    ]
    clean = {"a": [{"b": 1}]}
    assert definitions.guard_keys_and_urls(clean) is clean
    with pytest.raises(ValueError, match="forbidden secret-like key"):
        definitions.guard_keys_and_urls({"a": {"api_key": "v"}})
    with pytest.raises(ValueError, match="URL userinfo is not allowed"):
        definitions.guard_keys_and_urls({"u": "https://u:p@h"})


def test_tool_reference_and_image_constants_are_pinned() -> None:
    """Consumers import these from ``contracts.definitions``; a change is deliberate."""
    assert definitions.BUILTIN_TOOL_SOURCE == "platform"
    assert definitions.TOOL_NAME_PATTERN == r"[A-Za-z0-9_.-]{1,128}"
    assert definitions.TOOL_REF_PATTERN == (
        r"^[a-z0-9][a-z0-9-]{0,62}/[A-Za-z0-9_.-]{1,128}@[1-9][0-9]{0,5}$"
    )
    assert definitions.IMAGE_REPOSITORY_PATTERN == TOOL_IMAGE_PATTERN
    assert definitions.MAX_IMAGE_REPOSITORY == 255

"""Entity id prefixes and the pattern of a prefixed id.

An id is ``<prefix>-<body>``: a registered prefix, a hyphen and a 24-character
cuid2 body (a lowercase letter followed by 23 lowercase letters or digits).
Prefixes are lowercase alphanumeric and carry no hyphen, so the first hyphen
always ends the prefix.

First-party prefixes name entities this platform stores. External-proxy
prefixes are reserved for ids that stand in for objects held by another system;
they have no id aliases here. Adding a prefix is allowed. Renaming, removing or
reusing one is not, because stored ids and database checks depend on it.

Adding a prefix is also a schema change. The database's not-an-id CHECKs on
every login and every column with the shape of a slug, and its first-party id
CHECKs, embed the registry as frozen literals, so one revision must rewrite
them. It first refuses a database whose stored values already match
``<prefix>-<id body>``, then rewrites each constraint (the procedure is in
CONTRIBUTING.md, "Adding an id prefix"). It is a breaking change for a definition
author whose existing slug or ``provider`` matches the new id shape: ``Slug`` is
built from this registry, so that definition stops validating.

This module imports only the standard library and pydantic.
"""

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated

from pydantic import StringConstraints

FIRST_PARTY_PREFIXES: Mapping[str, str] = MappingProxyType(
    {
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
        "permission_grant": "grant",
        "permission_grant_use": "guse",
        "permission_request": "permreq",
        "outside_action": "outact",
        "integration_revision": "integrev",
        "integration_tool": "tool",
        "integration_tool_approval": "toolok",
        "integration_activation": "toolact",
    }
)
"""Entity to prefix for every entity the platform stores."""

EXTERNAL_PROXY_PREFIXES: Mapping[str, str] = MappingProxyType(
    {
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
)
"""Entity to prefix for ids that stand in for objects in another system."""

CUID2_BODY_PATTERN = "[a-z][a-z0-9]{23}"
"""The body of an id: a lowercase letter, then 23 lowercase letters or digits."""

_REGISTERED = frozenset(FIRST_PARTY_PREFIXES.values()) | frozenset(
    EXTERNAL_PROXY_PREFIXES.values()
)
_REGISTERED_ID = re.compile(
    "(?:" + "|".join(sorted(_REGISTERED)) + ")-" + CUID2_BODY_PATTERN
)


def id_pattern(prefix: str) -> str:
    """Return the anchored pattern of an id with ``prefix``.

    Raises ``ValueError`` for a prefix that is not registered.
    """
    if prefix not in _REGISTERED:
        raise ValueError(f"unregistered id prefix: {prefix!r}")
    return f"^{prefix}-{CUID2_BODY_PATTERN}$"


def is_registered_id(value: str) -> bool:
    """Return whether ``value`` is a registered prefix, a hyphen and an id body."""
    return _REGISTERED_ID.fullmatch(value) is not None


def _alias(entity: str) -> str:
    return id_pattern(FIRST_PARTY_PREFIXES[entity])


UserId = Annotated[str, StringConstraints(pattern=_alias("user"))]
UserIdentityId = Annotated[str, StringConstraints(pattern=_alias("user_identity"))]
ProjectId = Annotated[str, StringConstraints(pattern=_alias("project"))]
RepoBindingId = Annotated[str, StringConstraints(pattern=_alias("repo_binding"))]
IntegrationId = Annotated[str, StringConstraints(pattern=_alias("integration"))]
CredentialId = Annotated[str, StringConstraints(pattern=_alias("credential"))]
DataAreaId = Annotated[str, StringConstraints(pattern=_alias("data_area"))]
OutsideAccountId = Annotated[str, StringConstraints(pattern=_alias("outside_account"))]
LogicalModelId = Annotated[str, StringConstraints(pattern=_alias("logical_model"))]
ModelDeploymentId = Annotated[
    str, StringConstraints(pattern=_alias("model_deployment"))
]
InstructionProfileId = Annotated[
    str, StringConstraints(pattern=_alias("instruction_profile"))
]
VariantId = Annotated[str, StringConstraints(pattern=_alias("variant"))]
AgentId = Annotated[str, StringConstraints(pattern=_alias("agent"))]
BlockId = Annotated[str, StringConstraints(pattern=_alias("block"))]
WorkflowId = Annotated[str, StringConstraints(pattern=_alias("workflow"))]
WorkflowNodeId = Annotated[str, StringConstraints(pattern=_alias("workflow_node"))]
WorkflowEdgeId = Annotated[str, StringConstraints(pattern=_alias("workflow_edge"))]
BindingId = Annotated[str, StringConstraints(pattern=_alias("binding"))]
TaskId = Annotated[str, StringConstraints(pattern=_alias("task"))]
ArtifactId = Annotated[str, StringConstraints(pattern=_alias("artifact"))]
ApprovalId = Annotated[str, StringConstraints(pattern=_alias("approval"))]
TransitionId = Annotated[str, StringConstraints(pattern=_alias("transition"))]
RunId = Annotated[str, StringConstraints(pattern=_alias("run"))]
RunEventId = Annotated[str, StringConstraints(pattern=_alias("run_event"))]
DecisionId = Annotated[str, StringConstraints(pattern=_alias("decision"))]
AuditEventId = Annotated[str, StringConstraints(pattern=_alias("audit_event"))]
RiskProfileId = Annotated[str, StringConstraints(pattern=_alias("risk_profile"))]
ZoneOverrideId = Annotated[str, StringConstraints(pattern=_alias("zone_override"))]
RiskEvaluationId = Annotated[str, StringConstraints(pattern=_alias("risk_evaluation"))]
ReviewCheckpointId = Annotated[
    str, StringConstraints(pattern=_alias("review_checkpoint"))
]
DormantSymbolId = Annotated[str, StringConstraints(pattern=_alias("dormant_symbol"))]
OperatorGradeId = Annotated[str, StringConstraints(pattern=_alias("operator_grade"))]
GradeOutcomeId = Annotated[str, StringConstraints(pattern=_alias("grade_outcome"))]
StratumStateId = Annotated[str, StringConstraints(pattern=_alias("stratum_state"))]
PolicyId = Annotated[str, StringConstraints(pattern=_alias("policy"))]
PolicyRevisionId = Annotated[str, StringConstraints(pattern=_alias("policy_revision"))]
BatteryId = Annotated[str, StringConstraints(pattern=_alias("battery"))]
BatteryRevisionId = Annotated[
    str, StringConstraints(pattern=_alias("battery_revision"))
]
ImportBatchId = Annotated[str, StringConstraints(pattern=_alias("import_batch"))]
MemoryId = Annotated[str, StringConstraints(pattern=_alias("memory"))]
JobId = Annotated[str, StringConstraints(pattern=_alias("job"))]
InstanceId = Annotated[str, StringConstraints(pattern=_alias("instance"))]
WorkspaceId = Annotated[str, StringConstraints(pattern=_alias("workspace"))]
AttestationId = Annotated[str, StringConstraints(pattern=_alias("attestation"))]
BundleId = Annotated[str, StringConstraints(pattern=_alias("bundle"))]
BreakGlassTokenId = Annotated[
    str, StringConstraints(pattern=_alias("break_glass_token"))
]
BreakGlassSessionId = Annotated[
    str, StringConstraints(pattern=_alias("break_glass_session"))
]
PermissionGrantId = Annotated[
    str, StringConstraints(pattern=_alias("permission_grant"))
]
PermissionGrantUseId = Annotated[
    str, StringConstraints(pattern=_alias("permission_grant_use"))
]
PermissionRequestId = Annotated[
    str, StringConstraints(pattern=_alias("permission_request"))
]
OutsideActionId = Annotated[str, StringConstraints(pattern=_alias("outside_action"))]
IntegrationRevisionId = Annotated[
    str, StringConstraints(pattern=_alias("integration_revision"))
]
IntegrationToolId = Annotated[
    str, StringConstraints(pattern=_alias("integration_tool"))
]
IntegrationToolApprovalId = Annotated[
    str, StringConstraints(pattern=_alias("integration_tool_approval"))
]
IntegrationActivationId = Annotated[
    str, StringConstraints(pattern=_alias("integration_activation"))
]

"""Text-enum value sets shared by ``CHECK`` constraints and Pydantic models."""

import re
from collections.abc import Sequence
from enum import Enum, StrEnum

from sqlalchemy import CheckConstraint

from contracts.enums import (
    BlockKind,
    InstructionCategory,
    IntegrationAccess,
    IntegrationKind,
    TransportKind,
    WorkflowNodeKind,
)
from contracts.permissions import (
    GRANTABLE_ACTION_CLASSES,
    TAINT_OPT_IN_ACTION_CLASSES,
    ActionClass,
    CallerKind,
    SubjectKind,
)
from contracts.tools import PublisherStatus

_COLUMN_PATTERN = re.compile(r"[a-z][a-z0-9_]*")
# A value is wholly lowercase or wholly uppercase, never mixed: some value sets
# (risk tiers, routing modes, grade verdicts) are uppercase by definition.
_VALUE_PATTERN = re.compile(r"[a-z][a-z0-9_]*|[A-Z][A-Z0-9_]*")


class TextEnum:
    """One value set producing both a ``StrEnum`` and a named ``CHECK``."""

    def __init__(self, name: str, values: Sequence[str]) -> None:
        if not values:
            raise ValueError(f"{name}: at least one value is required")
        if len(set(values)) != len(values):
            raise ValueError(f"{name}: values must be unique")
        for value in values:
            if _VALUE_PATTERN.fullmatch(value) is None:
                raise ValueError(f"{name}: invalid value {value!r}")
        self.name = name
        self.values: tuple[str, ...] = tuple(values)
        self.enum: type[Enum] = StrEnum(
            name, {value.upper(): value for value in values}
        )

    def check(self, column: str, *, name: str) -> CheckConstraint:
        """Return a named ``CHECK (<column> IN (...))`` for this value set."""
        return _in_check(self.name, self.values, column, name)


def _in_check(
    label: str, values: Sequence[str], column: str, name: str
) -> CheckConstraint:
    if _COLUMN_PATTERN.fullmatch(column) is None:
        raise ValueError(f"{label}: invalid column name {column!r}")
    for value in values:
        if _VALUE_PATTERN.fullmatch(value) is None:
            raise ValueError(f"{label}: invalid value {value!r}")
    literals = ", ".join(f"'{value}'" for value in values)
    # The seed coverage test reads the allowed values from here.
    return CheckConstraint(
        f"{column} IN ({literals})",
        name=name,
        info={"column": column, "values": tuple(values)},
    )


def enum_check(enum: type[Enum], column: str, *, name: str) -> CheckConstraint:
    """Return a named ``CHECK (<column> IN (...))`` for the members of ``enum``.

    For an enum that another package owns: its values are the database values and
    the enum is never redefined here.
    """
    return _in_check(
        enum.__name__, [str(member.value) for member in enum], column, name
    )


# The catalogue enums belong to ``contracts.enums``; they are re-exported so the
# models and the import schemas share one definition.
__all__ = [
    "ACCOUNT_KIND",
    "ACTOR_KIND",
    "APPROVAL_ACTION",
    "APPROVER_KIND",
    "ARTIFACT_CLASS",
    "ARTIFACT_KIND",
    "AUDIENCE",
    "AUTO_ADVANCE_BASIS",
    "CHANGE_CLASS",
    "CLIENT_SURFACE",
    "CREDENTIAL_SCOPE",
    "CREDENTIAL_TYPE",
    "DECISION_KIND",
    "DOOR_CLASS",
    "FINANCIAL_COMPLIANCE",
    "FIPS199",
    "GRADE_OUTCOME",
    "GRADE_SEVERITY",
    "GRADE_VERDICT",
    "GRANTABLE_ACTION_CLASS",
    "GRANT_REVOKE_REASON",
    "LADDER_PHASE",
    "LANDING_POSTURE",
    "MISS_TAG",
    "OUTSIDE_ACTION_STATUS",
    "PERMISSION_REQUEST_REASON",
    "PERMISSION_REQUEST_STATUS",
    "PLATFORM_ROLE",
    "POLICY_LAYER",
    "PROJECT_ROLE",
    "PROJECT_STATE",
    "RISK_TIER",
    "ROUTING_MODE",
    "RUN_STATUS",
    "SAFETY_NETS",
    "STRATUM_MODE",
    "SYMBOL_KIND",
    "TAINT_OPT_IN_ACTION_CLASS",
    "TASK_ORIGIN",
    "TOOL_APPROVAL_ACTION",
    "TOOL_EFFECT",
    "TOOL_REPLAY",
    "USER_IDENTITY_SURFACE",
    "VERIFICATION_ORACLE",
    "WORKFLOW_PROFILE",
    "AccountKind",
    "ActionClass",
    "ActorKind",
    "ApprovalAction",
    "ApproverKind",
    "ArtifactClass",
    "ArtifactKind",
    "Audience",
    "AutoAdvanceBasis",
    "BlockKind",
    "CallerKind",
    "ChangeClass",
    "ClientSurface",
    "CredentialScope",
    "CredentialType",
    "DecisionKind",
    "DoorClass",
    "FinancialCompliance",
    "Fips199",
    "GradeOutcome",
    "GradeSeverity",
    "GradeVerdict",
    "GrantRevokeReason",
    "GrantableActionClass",
    "InstructionCategory",
    "IntegrationAccess",
    "IntegrationKind",
    "LadderPhase",
    "LandingPosture",
    "MissTag",
    "OutsideActionStatus",
    "PermissionRequestReason",
    "PermissionRequestStatus",
    "PlatformRole",
    "PolicyLayer",
    "ProjectRole",
    "ProjectState",
    "PublisherStatus",
    "RiskTier",
    "RoutingMode",
    "RunStatus",
    "SafetyNets",
    "StratumMode",
    "SubjectKind",
    "SymbolKind",
    "TaintOptInActionClass",
    "TaskOrigin",
    "TextEnum",
    "ToolApprovalAction",
    "ToolEffect",
    "ToolReplay",
    "TransportKind",
    "UserIdentitySurface",
    "VerificationOracle",
    "WorkflowNodeKind",
    "WorkflowProfile",
    "enum_check",
]

# The identity enums are local to libs/db.
USER_IDENTITY_SURFACE = TextEnum(
    "UserIdentitySurface", ["tailscale", "cli", "acp", "slack", "break_glass"]
)
PROJECT_STATE = TextEnum("ProjectState", ["active", "archived"])
WORKFLOW_PROFILE = TextEnum(
    "WorkflowProfile", ["oneshot", "outline", "full", "freeform"]
)
PROJECT_ROLE = TextEnum("ProjectRole", ["admin", "member", "observer"])
PLATFORM_ROLE = TextEnum("PlatformRole", ["admin", "operator", "viewer"])
# Credential metadata enums are local to libs/db.
CREDENTIAL_SCOPE = TextEnum("CredentialScope", ["global", "project"])
CREDENTIAL_TYPE = TextEnum(
    "CredentialType",
    ["github_app", "api_token", "ssh_key", "oauth_client", "generic"],
)
# Who an agent is in an outside service.
ACCOUNT_KIND = TextEnum("AccountKind", ["person", "bot", "service_account"])

UserIdentitySurface = USER_IDENTITY_SURFACE.enum
ProjectState = PROJECT_STATE.enum
WorkflowProfile = WORKFLOW_PROFILE.enum
ProjectRole = PROJECT_ROLE.enum
PlatformRole = PLATFORM_ROLE.enum
CredentialScope = CREDENTIAL_SCOPE.enum
CredentialType = CREDENTIAL_TYPE.enum
AccountKind = ACCOUNT_KIND.enum

# The specification ladder enums are local to libs/db.
TASK_ORIGIN = TextEnum(
    "TaskOrigin", ["operator", "external_event", "schedule", "supervisor", "agent"]
)
CHANGE_CLASS = TextEnum(
    "ChangeClass", ["structural", "behavioral", "security_or_governance"]
)
DOOR_CLASS = TextEnum("DoorClass", ["expand", "migrate", "contract"])
ARTIFACT_KIND = TextEnum(
    "ArtifactKind", ["questions", "research", "design", "outline", "plan"]
)
ARTIFACT_CLASS = TextEnum("ArtifactClass", ["result", "evidence"])
LADDER_PHASE = TextEnum(
    "LadderPhase",
    ["questions", "research", "design", "outline", "implement", "publish"],
)
ACTOR_KIND = TextEnum("ActorKind", ["human", "virtual_developer", "agent", "system"])
CLIENT_SURFACE = TextEnum(
    "ClientSurface", ["ui", "cli", "acp", "slack", "api", "break_glass"]
)
APPROVAL_ACTION = TextEnum("ApprovalAction", ["approve", "revoke"])
# The part of ACTOR_KIND that may approve an artifact.
APPROVER_KIND = TextEnum("ApproverKind", ["human", "virtual_developer"])
AUTO_ADVANCE_BASIS = TextEnum(
    "AutoAdvanceBasis", ["project_flag", "task_override", "graduation_6_7b"]
)

# The run and decision enums are local to libs/db.
RUN_STATUS = TextEnum(
    "RunStatus", ["pending", "running", "paused", "succeeded", "failed", "cancelled"]
)
DECISION_KIND = TextEnum(
    "DecisionKind",
    [
        "task_arbitration",
        "virtual_developer",
        "permission",
        "definition_proposal",
        "memory_promotion",
        "module_review_approval",
        "stratum_graduation",
    ],
)

TaskOrigin = TASK_ORIGIN.enum
ChangeClass = CHANGE_CLASS.enum
DoorClass = DOOR_CLASS.enum
ArtifactKind = ARTIFACT_KIND.enum
ArtifactClass = ARTIFACT_CLASS.enum
LadderPhase = LADDER_PHASE.enum
ActorKind = ACTOR_KIND.enum
ClientSurface = CLIENT_SURFACE.enum
ApprovalAction = APPROVAL_ACTION.enum
ApproverKind = APPROVER_KIND.enum
AutoAdvanceBasis = AUTO_ADVANCE_BASIS.enum
RunStatus = RUN_STATUS.enum
DecisionKind = DECISION_KIND.enum

# The risk governance enums are local to libs/db. Their values are owned by the
# PR risk entries and copied verbatim, so some are uppercase.
RISK_TIER = TextEnum("RiskTier", ["T0", "T1", "T2", "T3"])
AUDIENCE = TextEnum(
    "Audience",
    [
        "local_personal",
        "internal_tailnet",
        "customer_facing",
        "public_multitenant_untrusted",
    ],
)
FINANCIAL_COMPLIANCE = TextEnum(
    "FinancialCompliance",
    [
        "none",
        "indirect_reputation",
        "direct_revenue_or_billing",
        "regulated_pci_hipaa_soc2",
    ],
)
FIPS199 = TextEnum(
    "Fips199",
    [
        "low_public_ephemeral",
        "moderate_private_recoverable",
        "high_pii_secrets_authoritative_state",
    ],
)
SAFETY_NETS = TextEnum(
    "SafetyNets",
    [
        "none",
        "staging_plus_fast_fixforward",
        "feature_flags_plus_otel_alerts",
        "progressive_canary_plus_error_budget",
    ],
)
VERIFICATION_ORACLE = TextEnum(
    "VerificationOracle",
    [
        "basic_lint_unit",
        "ci_sast_sca_contracts",
        "double_blind_4_16_plus_mutation_jit",
    ],
)
LANDING_POSTURE = TextEnum(
    "LandingPosture",
    [
        "auto_merge_allowed",
        "delayed_veto_auto_merge",
        "auto_approve_human_merge",
        "human_review_all_behavioral",
    ],
)
ROUTING_MODE = TextEnum(
    "RoutingMode", ["SHADOW", "WOULD_AUTO_MERGE", "EXPEDITED_HUMAN", "DEEP_HUMAN"]
)
GRADE_VERDICT = TextEnum(
    "GradeVerdict", ["ALLOW_IN_FUTURE", "REVIEW_IN_FUTURE", "ASK_AGAIN"]
)
GRADE_SEVERITY = TextEnum(
    "GradeSeverity", ["tweak", "reversible_bug", "severe_or_security"]
)
MISS_TAG = TextEnum(
    "MissTag",
    [
        "behavioral_drift",
        "missing_path_exclusion",
        "trust_boundary_miss",
        "one_way_door_miss",
        "smurfing_split",
        "config_risk",
        "subtle_bug",
    ],
)
SYMBOL_KIND = TextEnum(
    "SymbolKind",
    ["function", "class", "method", "module_binding", "config_key", "flag"],
)
GRADE_OUTCOME = TextEnum("GradeOutcome", ["revert", "incident"])
STRATUM_MODE = TextEnum(
    "StratumMode", ["SHADOW", "GRADUATED_AUTO_MERGE", "AUTO_APPROVE_HUMAN_MERGE"]
)

# The OpenAPPA policy layers are local to libs/db.
POLICY_LAYER = TextEnum(
    "PolicyLayer", ["global_base", "project_override", "agent_override"]
)

# Unified permissions and outside-action DB-local enums (subsets/lifecycles).
GRANTABLE_ACTION_CLASS = TextEnum(
    "GrantableActionClass", sorted(c.value for c in GRANTABLE_ACTION_CLASSES)
)
TAINT_OPT_IN_ACTION_CLASS = TextEnum(
    "TaintOptInActionClass", sorted(c.value for c in TAINT_OPT_IN_ACTION_CLASSES)
)
PERMISSION_REQUEST_STATUS = TextEnum(
    "PermissionRequestStatus",
    ["pending", "approved", "denied", "consumed", "expired", "cancelled"],
)
PERMISSION_REQUEST_REASON = TextEnum(
    "PermissionRequestReason",
    ["no_matching_grant", "grant_limit_reached", "tainted_session", "policy_ask"],
)
OUTSIDE_ACTION_STATUS = TextEnum(
    "OutsideActionStatus",
    ["dispatched", "succeeded", "failed", "outcome_unknown", "refused"],
)
GRANT_REVOKE_REASON = TextEnum(
    "GrantRevokeReason",
    [
        "user_revoked",
        "superseded",
        "expired",
        "binding_account_changed",
        "binding_credential_changed",
        "binding_access_changed",
        "restored",
    ],
)

# Tool registry enums (local to libs/db; PublisherStatus belongs to contracts.tools).
TOOL_APPROVAL_ACTION = TextEnum("ToolApprovalAction", ["approve", "reject", "revoke"])
TOOL_EFFECT = TextEnum("ToolEffect", ["read_only", "workspace", "external"])
TOOL_REPLAY = TextEnum("ToolReplay", ["safe", "unsafe"])

ToolApprovalAction = TOOL_APPROVAL_ACTION.enum
ToolEffect = TOOL_EFFECT.enum
ToolReplay = TOOL_REPLAY.enum

GrantableActionClass = GRANTABLE_ACTION_CLASS.enum
TaintOptInActionClass = TAINT_OPT_IN_ACTION_CLASS.enum
PermissionRequestStatus = PERMISSION_REQUEST_STATUS.enum
PermissionRequestReason = PERMISSION_REQUEST_REASON.enum
OutsideActionStatus = OUTSIDE_ACTION_STATUS.enum
GrantRevokeReason = GRANT_REVOKE_REASON.enum
PolicyLayer = POLICY_LAYER.enum
RiskTier = RISK_TIER.enum
Audience = AUDIENCE.enum
FinancialCompliance = FINANCIAL_COMPLIANCE.enum
Fips199 = FIPS199.enum
SafetyNets = SAFETY_NETS.enum
VerificationOracle = VERIFICATION_ORACLE.enum
LandingPosture = LANDING_POSTURE.enum
RoutingMode = ROUTING_MODE.enum
GradeVerdict = GRADE_VERDICT.enum
GradeSeverity = GRADE_SEVERITY.enum
MissTag = MISS_TAG.enum
SymbolKind = SYMBOL_KIND.enum
GradeOutcome = GRADE_OUTCOME.enum
StratumMode = STRATUM_MODE.enum

"""Text-enum value sets shared by ``CHECK`` constraints and Pydantic models."""

import re
from collections.abc import Sequence
from enum import Enum, StrEnum

from sqlalchemy import CheckConstraint

from contracts.enums import (
    BlockKind,
    InstructionCategory,
    IntegrationKind,
    TransportKind,
    WorkflowNodeKind,
)

_VALUE_PATTERN = re.compile(r"[a-z][a-z0-9_]*")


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
    if _VALUE_PATTERN.fullmatch(column) is None:
        raise ValueError(f"{label}: invalid column name {column!r}")
    for value in values:
        if _VALUE_PATTERN.fullmatch(value) is None:
            raise ValueError(f"{label}: invalid value {value!r}")
    literals = ", ".join(f"'{value}'" for value in values)
    return CheckConstraint(f"{column} IN ({literals})", name=name)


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
    "ACTOR_KIND",
    "ARTIFACT_CLASS",
    "ARTIFACT_KIND",
    "AUTO_ADVANCE_BASIS",
    "CHANGE_CLASS",
    "CLIENT_SURFACE",
    "CREDENTIAL_SCOPE",
    "CREDENTIAL_TYPE",
    "DECISION_KIND",
    "DOOR_CLASS",
    "LADDER_PHASE",
    "PLATFORM_ROLE",
    "PROJECT_ROLE",
    "PROJECT_STATE",
    "RUN_STATUS",
    "TASK_ORIGIN",
    "USER_IDENTITY_SURFACE",
    "WORKFLOW_PROFILE",
    "ActorKind",
    "ArtifactClass",
    "ArtifactKind",
    "AutoAdvanceBasis",
    "BlockKind",
    "ChangeClass",
    "ClientSurface",
    "CredentialScope",
    "CredentialType",
    "DecisionKind",
    "DoorClass",
    "InstructionCategory",
    "IntegrationKind",
    "LadderPhase",
    "PlatformRole",
    "ProjectRole",
    "ProjectState",
    "RunStatus",
    "TaskOrigin",
    "TextEnum",
    "TransportKind",
    "UserIdentitySurface",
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

UserIdentitySurface = USER_IDENTITY_SURFACE.enum
ProjectState = PROJECT_STATE.enum
WorkflowProfile = WORKFLOW_PROFILE.enum
ProjectRole = PROJECT_ROLE.enum
PlatformRole = PLATFORM_ROLE.enum
CredentialScope = CREDENTIAL_SCOPE.enum
CredentialType = CREDENTIAL_TYPE.enum

# The specification ladder enums are local to libs/db.
TASK_ORIGIN = TextEnum(
    "TaskOrigin", ["operator", "github_event", "supervisor", "agent"]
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
AutoAdvanceBasis = AUTO_ADVANCE_BASIS.enum
RunStatus = RUN_STATUS.enum
DecisionKind = DECISION_KIND.enum

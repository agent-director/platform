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
    "CREDENTIAL_SCOPE",
    "CREDENTIAL_TYPE",
    "PLATFORM_ROLE",
    "PROJECT_ROLE",
    "PROJECT_STATE",
    "USER_IDENTITY_SURFACE",
    "WORKFLOW_PROFILE",
    "BlockKind",
    "CredentialScope",
    "CredentialType",
    "InstructionCategory",
    "IntegrationKind",
    "PlatformRole",
    "ProjectRole",
    "ProjectState",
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

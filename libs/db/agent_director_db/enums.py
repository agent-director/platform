"""Text-enum value sets shared by ``CHECK`` constraints and Pydantic models."""

import re
from collections.abc import Sequence
from enum import Enum, StrEnum

from sqlalchemy import CheckConstraint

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
        if _VALUE_PATTERN.fullmatch(column) is None:
            raise ValueError(f"{self.name}: invalid column name {column!r}")
        literals = ", ".join(f"'{value}'" for value in self.values)
        return CheckConstraint(f"{column} IN ({literals})", name=name)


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

UserIdentitySurface = USER_IDENTITY_SURFACE.enum
ProjectState = PROJECT_STATE.enum
WorkflowProfile = WORKFLOW_PROFILE.enum
ProjectRole = PROJECT_ROLE.enum
PlatformRole = PLATFORM_ROLE.enum

"""Shared Pydantic v2 contract schemas across Agent Director services."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

CommandStatus = Literal[
    "exited",
    "signalled",
    "timed_out",
    "cancelled",
    "not_started",
    "lost",
]


class CommandResult(BaseModel):
    """Result emitted by the in-sandbox command helper."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    group: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    status: CommandStatus
    exit_code: int | None = Field(default=None, ge=0, le=255)
    signal: int | None = Field(default=None, ge=1)
    started_at: datetime
    ended_at: datetime | None = None
    stdout_bytes: int = Field(ge=0)
    stderr_bytes: int = Field(ge=0)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    truncated: bool = False

    @model_validator(mode="after")
    def _validate_consistency(self) -> "CommandResult":
        if self.started_at.tzinfo is None:
            raise ValueError("started_at must be timezone-aware")
        if self.ended_at is not None and self.ended_at.tzinfo is None:
            raise ValueError("ended_at must be timezone-aware")
        if self.truncated != (self.stdout_truncated or self.stderr_truncated):
            raise ValueError(
                "truncated must equal stdout_truncated or stderr_truncated"
            )
        if self.status == "exited":
            if self.exit_code is None or self.signal is not None:
                raise ValueError("exited status requires exit_code and forbids signal")
        elif self.status == "signalled":
            if self.signal is None or self.exit_code is not None:
                raise ValueError(
                    "signalled status requires signal and forbids exit_code"
                )
        else:
            if self.exit_code is not None or self.signal is not None:
                raise ValueError(f"{self.status} status forbids exit_code and signal")
        return self


class ConfigUpdateRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    config_yaml: str


class ConfigUpdateResponse(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["pr_created"] = "pr_created"
    url: str = Field(min_length=1)

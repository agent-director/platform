"""Shared Pydantic v2 contract schemas across Agent Director services."""

from enum import StrEnum
from typing import Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator


class CommandStatus(StrEnum):
    """Terminal status reported by the in-sandbox command helper."""

    EXITED = "exited"
    SIGNALLED = "signalled"
    TIMED_OUT = "timed_out"
    CANCELLED = "cancelled"
    NOT_STARTED = "not_started"
    LOST = "lost"


class CommandResult(BaseModel):
    """Result emitted by the in-sandbox command helper."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    group: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    status: CommandStatus
    exit_code: int | None = Field(default=None, ge=0, le=255)
    signal: int | None = Field(default=None, ge=1)
    started_at: AwareDatetime
    ended_at: AwareDatetime | None = None
    stdout_bytes: int = Field(ge=0)
    stderr_bytes: int = Field(ge=0)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    truncated: bool = False

    @model_validator(mode="after")
    def _validate_consistency(self) -> Self:
        if self.truncated != (self.stdout_truncated or self.stderr_truncated):
            raise ValueError(
                "truncated must equal stdout_truncated or stderr_truncated"
            )
        if self.status == CommandStatus.EXITED:
            if self.exit_code is None or self.signal is not None:
                raise ValueError("exited status requires exit_code and forbids signal")
        elif self.status == CommandStatus.SIGNALLED:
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

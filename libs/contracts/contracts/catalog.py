"""The model catalog: logical models, their state at the gateway, and credentials.

A catalog resource wraps the toolkit's `LogicalModelDefinition` and adds what the
platform knows about the model. It never repeats a field of the definition.
Credentials appear here by slug only; no secret crosses the API.
"""

import json
from enum import StrEnum
from typing import Annotated, Any, ClassVar, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidatorFunctionWrapHandler,
    WrapValidator,
    field_validator,
    model_validator,
)

from contracts.definitions import (
    LogicalModelDefinition,
    ModelDeployment,
    Slug,
    scan_secret_values,
)
from contracts.uids import LogicalModelId, ProjectId

CredentialRef = Slug
"""The slug of a global credential."""

RESERVED_EXTRA_BODY_KEYS: frozenset[str] = frozenset(
    {"model", "messages", "fallbacks", "stream", "stream_options", "store", "user"}
)
"""Request fields that the platform or the gateway controls, so `extra_body` cannot.

They are compared without regard to case, as the gateway may read them.
"""

# Rules

_ALIGNMENT_RULE = (
    "deployment_credentials holds one entry for each deployment, in the same order"
)
_UNIFORM_RULE = (
    "every deployment has the same extra_body and the same cache_enabled, where a "
    "deployment without cache_enabled takes that of the model"
)
_RESERVED_RULE = (
    "extra_body must not set "
    + ", ".join(sorted(RESERVED_EXTRA_BODY_KEYS))
    + ", in any mix of case"
)


def _check_reserved_keys(definition: LogicalModelDefinition) -> LogicalModelDefinition:
    for index, deployment in enumerate(definition.deployments):
        folded = {key.casefold() for key in deployment.extra_body}
        for key in sorted(RESERVED_EXTRA_BODY_KEYS & folded):
            raise ValueError(f"extra_body of deployment {index} must not set {key}")
    return definition


def _canonical(value: Any) -> str:
    # Python counts `1` and `True` as equal. As text they differ, and so do `1` and
    # `1.0`, which is stricter than needed.
    return json.dumps(value, sort_keys=True)


def _check_uniform(definition: LogicalModelDefinition) -> LogicalModelDefinition:
    """Refuse different settings, because the gateway sends one body to every hop."""

    def cache_enabled(deployment: ModelDeployment) -> bool:
        if deployment.cache_enabled is None:
            return definition.cache_enabled
        return deployment.cache_enabled

    first, *others = definition.deployments
    for index, deployment in enumerate(others, start=1):
        if _canonical(deployment.extra_body) != _canonical(first.extra_body):
            field = "extra_body"
        elif cache_enabled(deployment) != cache_enabled(first):
            field = "cache_enabled"
        else:
            continue
        raise ValueError(
            f"deployment {index} and deployment 0 must have the same {field}"
        )
    return definition


_SubmittedDefinition = Annotated[
    LogicalModelDefinition,
    AfterValidator(_check_reserved_keys),
    AfterValidator(_check_uniform),
]


class _StoredDefinition(LogicalModelDefinition):
    """A definition as the database holds it, without the scan for credentials."""

    __value_scan__: ClassVar[bool] = False


def _read_stored(value: Any, _: ValidatorFunctionWrapHandler) -> LogicalModelDefinition:
    if isinstance(value, LogicalModelDefinition):
        return value
    return _StoredDefinition.model_validate(value)


# An import can store text that the scan of a request would refuse. One such model
# must not make the whole list unreadable.
_ReadDefinition = Annotated[LogicalModelDefinition, WrapValidator(_read_stored)]


def _check_alignment(
    definition: LogicalModelDefinition, credentials: list[CredentialRef | None]
) -> None:
    if len(credentials) != len(definition.deployments):
        raise ValueError(_ALIGNMENT_RULE)


# Requests


class LogicalModelWriteBase(BaseModel):
    """What every request that writes a logical model holds."""

    # The input can hold a credential pasted by mistake.
    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        json_schema_extra={
            "x-constraints": [_ALIGNMENT_RULE, _UNIFORM_RULE, _RESERVED_RULE]
        },
    )

    definition: _SubmittedDefinition = Field(
        description=(
            "The model and its deployments. The gateway tries the deployments in "
            "this order. They share one `extra_body` and one effective "
            "`cache_enabled`."
        )
    )
    deployment_credentials: list[CredentialRef | None] = Field(
        description=(
            "The slug of the global credential of each deployment, in the order of "
            "`definition.deployments`; null for a deployment without one."
        )
    )

    @field_validator("deployment_credentials")
    @classmethod
    def _scan_credentials(
        cls, value: list[CredentialRef | None]
    ) -> list[CredentialRef | None]:
        # Some keys have the form of a slug.
        scan_secret_values(value)
        return value

    @model_validator(mode="after")
    def _align_credentials(self) -> Self:
        _check_alignment(self.definition, self.deployment_credentials)
        return self


class LogicalModelCreate(LogicalModelWriteBase):
    """A logical model to create."""


class LogicalModelUpdate(LogicalModelWriteBase):
    """The new content of a logical model.

    It replaces the whole definition and every credential, so send the parts that
    stay the same too.
    """

    expected_version: int = Field(
        strict=True,
        description=(
            "The `version` that the change is based on. If the model has changed "
            "since, the request is refused with 409."
        ),
    )


class ProjectModelPath(BaseModel):
    """Names a logical model of a project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: ProjectId
    slug: Slug


# State at the gateway


class ReconcileState(StrEnum):
    """Whether the gateway serves a logical model as the catalog describes it.

    `pending` has a change that the gateway does not have yet. `failed` could not
    be applied; `last_error` says why. `drifted` was changed at the gateway itself,
    which the platform undoes.
    """

    pending = "pending"
    applied = "applied"
    failed = "failed"
    drifted = "drifted"


class ReconcileStatus(BaseModel):
    """How far the gateway has taken over a logical model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    state: ReconcileState
    gateway: Literal["bifrost"]
    desired_version: int = Field(description="The version of the model in the catalog.")
    applied_version: int | None = Field(
        description=(
            "The version that the gateway last took over; null if there is none."
        ),
    )
    last_attempt_at: AwareDatetime | None = Field(
        description="When the platform last tried to apply the model; null if never."
    )
    last_error: str | None = Field(
        max_length=500,
        description=(
            "Why the last attempt failed; null if it did not. It holds no response "
            "of the gateway or a provider, and no key."
        ),
    )


class ReconcileRunResponse(BaseModel):
    """The answer to a request to compare the gateway with the catalog."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    queued: bool = Field(
        description=(
            "Whether a run will start. False while the platform does not manage the "
            "gateway."
        )
    )
    desired_models: int = Field(
        ge=0, description="The number of logical models in the catalog."
    )


# Logical models


class LogicalModelResource(BaseModel):
    """A logical model of the catalog."""

    # An imported definition can hold text that looks like a credential.
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    id: LogicalModelId
    version: int = Field(
        description="Send it as `expected_version` to change the model."
    )
    is_global: bool = Field(
        description=(
            "Whether other models can override this one for a project. False for a "
            "model created here; only an import sets it, and an update keeps it."
        )
    )
    created_at: AwareDatetime
    updated_at: AwareDatetime
    definition: _ReadDefinition = Field(
        description=(
            "The model and its deployments. An imported model can have deployments "
            "with different settings, which a request cannot; the gateway does not "
            "take such a model over."
        )
    )
    deployment_credentials: list[CredentialRef | None] = Field(
        description=(
            "The slug of the global credential of each deployment, in the order of "
            "`definition.deployments`; null for a deployment without one."
        )
    )
    reconcile: ReconcileStatus

    @model_validator(mode="after")
    def _align_credentials(self) -> Self:
        _check_alignment(self.definition, self.deployment_credentials)
        return self


class LogicalModelList(BaseModel):
    """One page of logical models."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    items: list[LogicalModelResource]
    next_cursor: str | None


class ProjectModelBinding(BaseModel):
    """Allows a project to use a logical model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    project_id: ProjectId
    slug: Slug = Field(description="The slug of the logical model.")
    auto_created: bool = Field(
        description="Whether the platform made the binding, and not a person."
    )
    created_at: AwareDatetime


# Credentials


class CredentialType(StrEnum):
    """What kind of secret a credential stands for."""

    github_app = "github_app"
    api_token = "api_token"
    ssh_key = "ssh_key"
    oauth_client = "oauth_client"
    generic = "generic"


class CredentialSummary(BaseModel):
    """What the platform knows about a credential. The secret is never part of it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    slug: Slug
    credential_type: CredentialType
    scope: Literal["global"] = Field(
        description="Credentials of a single project are not listed."
    )
    rotated_at: AwareDatetime | None = Field(
        description="When the secret was last replaced; null if never."
    )
    revoked_at: AwareDatetime | None = Field(
        description="When the credential was revoked; null while it is valid."
    )


class CredentialSummaryList(BaseModel):
    """One page of credentials."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[CredentialSummary]
    next_cursor: str | None

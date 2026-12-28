"""The model catalog: logical models, their state at the gateway, and credentials.

A catalog resource wraps the toolkit's `LogicalModelDefinition` and adds what the
platform knows about the model. It never repeats a field of the definition.
Credentials appear here by slug only; no secret crosses the API.
"""

import json
import re
from enum import StrEnum
from itertools import chain, count
from typing import Annotated, Any, ClassVar, Literal, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    ValidatorFunctionWrapHandler,
    WrapValidator,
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

REDACTED = "[redacted]"
"""Stands in a response for stored text that looks like a credential.

Further keys of one object show as `[redacted 2]` and so on.
"""

REDACTED_SLUG = "redacted-slug"
"""Stands in a response for a stored slug that looks like a generated key."""

_PLACEHOLDER = re.compile(r"\[redacted(?: [0-9]+)?\]")
_REDACTED_HOST = "https://redacted.invalid/"
# What a generated key has and a name made of words does not.
_GENERATED = re.compile(r"[A-Za-z0-9]{20}|(?:[0-9][^0-9]*){10}|^xox")

_SECRET_RULE = (
    "neither the definition nor deployment_credentials holds text that looks like a "
    "credential; a slug or host name made of words, such as "
    "sk-platform-inference-gateway, is accepted"
)
_REDACTED_RULE = (
    f"no value, key or URL path of the definition is {REDACTED} or a numbered form "
    "such as [redacted 2], which a response shows in place of a credential: write the "
    "value again"
)
_REDACTED_SLUG_RULE = (
    f"no slug is {REDACTED_SLUG}, which a response shows in place of a slug that looks "
    "like a credential"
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


class _StoredDefinition(LogicalModelDefinition):
    """A definition without the scan for credentials, which `_shown` replaces."""

    __value_scan__: ClassVar[bool] = False


def _checked(value: Any) -> dict[str, Any]:
    if isinstance(value, LogicalModelDefinition):
        value = value.model_dump(include=set(LogicalModelDefinition.model_fields))
    # The dump also turns a deployment that is already a model into plain data, so
    # that it is checked when the result is validated again, and not trusted.
    return _StoredDefinition.model_validate(value).model_dump()


def _looks_secret(text: str) -> bool:
    try:
        scan_secret_values(text)
    except ValueError:
        return True
    return False


def _is_key(name: str) -> bool:
    """Tell a generated key from a slug or host label that only starts like one."""
    return _looks_secret(name) and _GENERATED.search(name) is not None


def _show_slug(slug: str) -> str:
    return REDACTED_SLUG if _is_key(slug) else slug


def _check_slug(slug: str) -> str:
    if _is_key(slug):
        raise ValueError("the slug looks like a credential")
    if slug == REDACTED_SLUG:
        raise ValueError(_REDACTED_SLUG_RULE)
    return slug


def is_accepted_slug(slug: str) -> bool:
    """Whether a model may be stored under ``slug``, by the rule of a request."""
    try:
        _check_slug(slug)
    except ValueError:
        return False
    return True


_ShownSlug = Annotated[Slug, AfterValidator(_show_slug)]
_SubmittedSlug = Annotated[Slug, AfterValidator(_check_slug)]


def _redact(value: Any) -> Any:
    if isinstance(value, str):
        return REDACTED if _looks_secret(value) else value
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if not isinstance(value, dict):
        return value
    shown: dict[str, Any] = {}
    # Each key stays an entry of its own, also next to a stored placeholder.
    numbered = (f"[redacted {number}]" for number in count(2))
    free = (name for name in chain([REDACTED], numbered) if name not in value)
    for key, item in value.items():
        if _looks_secret(key):
            key = next(free)
        shown[key] = _redact(item)
    return shown


def _split_url(url: str) -> tuple[str, str]:
    scheme, _, rest = url.partition("://")
    host, _, path = rest.partition("/")
    return f"{scheme}://{host}/", path


def _shown(definition: dict[str, Any]) -> dict[str, Any]:
    """Replace text that looks like a credential.

    A slug and the host of an endpoint are names, so they stay unless they look like
    a generated key.
    """
    shown: dict[str, Any] = {
        **_redact(definition),
        "slug": _show_slug(definition["slug"]),
    }
    for item, deployment in zip(
        shown["deployments"], definition["deployments"], strict=True
    ):
        url = deployment["api_base"]
        if url is not None:
            host, path = _split_url(url)
            if any(map(_is_key, host.split("/")[2].split("."))):
                item["api_base"] = _REDACTED_HOST + REDACTED
            else:
                item["api_base"] = host + REDACTED if _looks_secret(path) else url
    return shown


def _holds_placeholder(value: Any) -> bool:
    if isinstance(value, str):
        return _PLACEHOLDER.fullmatch(value) is not None
    if isinstance(value, dict):
        return any(map(_holds_placeholder, [*value, *value.values()]))
    return isinstance(value, list) and any(map(_holds_placeholder, value))


def _read_stored(value: Any, _: ValidatorFunctionWrapHandler) -> LogicalModelDefinition:
    return _StoredDefinition.model_validate(_shown(_checked(value)))


def _read_submitted(
    value: Any, _: ValidatorFunctionWrapHandler
) -> LogicalModelDefinition:
    # Refusing exactly what a response would replace keeps a model that was read
    # without a placeholder editable.
    definition = _checked(value)
    if _shown(definition) != definition:
        raise ValueError(_SECRET_RULE)
    paths = [
        _split_url(deployment["api_base"])[1]
        for deployment in definition["deployments"]
        if deployment["api_base"] is not None
    ]
    if _holds_placeholder([definition, paths]):
        raise ValueError(_REDACTED_RULE)
    _check_slug(definition["slug"])
    return _StoredDefinition.model_validate(definition)


# An import can store text that a request may not hold. One such model must not make
# the whole list unreadable, and the text must not reach a client.
_ReadDefinition = Annotated[LogicalModelDefinition, WrapValidator(_read_stored)]
_SubmittedDefinition = Annotated[
    LogicalModelDefinition,
    WrapValidator(_read_submitted),
    AfterValidator(_check_reserved_keys),
    AfterValidator(_check_uniform),
]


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
            "x-constraints": [
                _ALIGNMENT_RULE,
                _UNIFORM_RULE,
                _RESERVED_RULE,
                _SECRET_RULE,
                _REDACTED_RULE,
                _REDACTED_SLUG_RULE,
            ]
        },
    )

    definition: _SubmittedDefinition = Field(
        description=(
            "The model and its deployments. The gateway tries the deployments in "
            "this order. They share one `extra_body` and one effective "
            "`cache_enabled`."
        )
    )
    deployment_credentials: list[_SubmittedSlug | None] = Field(
        description=(
            "The slug of the global credential of each deployment, in the order of "
            "`definition.deployments`; null for a deployment without one. A "
            "credential that belongs to an outside account, or was made for an "
            "integration, is refused."
        )
    )

    @model_validator(mode="after")
    def _align_credentials(self) -> Self:
        _check_alignment(self.definition, self.deployment_credentials)
        return self


class LogicalModelCreate(LogicalModelWriteBase):
    """A logical model to create."""

    is_global: StrictBool = Field(
        default=False,
        description=(
            "Whether other models can override this one for a project. An update "
            "cannot change it."
        ),
    )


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


class ReconcileErrorCode(StrEnum):
    """The reason a logical model could not be applied to the gateway.

    `credential_unavailable`: the gateway does not have the secret of a credential.
    `endpoint_not_allowed`: the configuration of the platform does not allow the
    host of a deployment for its provider or its credential, or the deployment has no
    `api_base` and its provider no default host. `settings_not_allowed`:
    an imported model breaks a rule for `extra_body`, `cache_enabled` or
    `query_params` that a request would have met. `gateway_unreachable`: the gateway
    did not answer. `gateway_refused`: the gateway refused the change.
    `gateway_restart_required`: the gateway takes the change over only after a
    restart. `internal`: any other reason; the log of the platform has it.
    """

    credential_unavailable = "credential_unavailable"
    endpoint_not_allowed = "endpoint_not_allowed"
    settings_not_allowed = "settings_not_allowed"
    gateway_unreachable = "gateway_unreachable"
    gateway_refused = "gateway_refused"
    gateway_restart_required = "gateway_restart_required"
    internal = "internal"


class ReconcileError(BaseModel):
    """Why a logical model could not be applied.

    It has no text, because the answer of a gateway or a provider can repeat a key.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    code: ReconcileErrorCode
    deployment: int | None = Field(
        ge=0,
        description=(
            "The place in `definition.deployments`, from 0, of the deployment that "
            "caused it; null if it was not a single one."
        ),
    )


class ReconcileStatus(BaseModel):
    """How far the gateway has taken over a logical model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    state: ReconcileState
    gateway: Literal["bifrost"]
    desired_version: int = Field(description="The version of the model in the catalog.")
    applied_version: int | None = Field(
        description=(
            "The version that the gateway last took over; null if there is none. It "
            "equals `desired_version` when the state is `applied`."
        ),
    )
    last_attempt_at: AwareDatetime | None = Field(
        description="When the platform last tried to apply the model; null if never."
    )
    last_error: ReconcileError | None = Field(
        description="Set exactly when the state is `failed`."
    )

    @model_validator(mode="after")
    def _check_state(self) -> Self:
        if (
            self.state == ReconcileState.applied
            and self.applied_version != self.desired_version
        ):
            raise ValueError("an applied model has its desired version applied")
        if (self.last_error is not None) != (self.state == ReconcileState.failed):
            raise ValueError("last_error is set exactly when the state is failed")
        return self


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
            "Whether other models can override this one for a project. It is chosen "
            "when the model is created, and an update keeps it."
        )
    )
    created_at: AwareDatetime
    updated_at: AwareDatetime
    definition: _ReadDefinition = Field(
        description=(
            "The model and its deployments. An imported model can have deployments "
            "with different settings, which a request cannot; the gateway does not "
            "take such a model over. Stored text that looks like a credential shows as "
            f"`{REDACTED}`, or `[redacted 2]` and so on for further keys of one object."
        )
    )
    deployment_credentials: list[_ShownSlug | None] = Field(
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
    slug: _ShownSlug = Field(description="The slug of the logical model.")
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

    slug: _ShownSlug = Field(
        description=f"`{REDACTED_SLUG}` if the stored slug looks like a credential."
    )
    credential_type: CredentialType
    scope: Literal["global"] = Field(
        description=(
            "Credentials of a single project are not listed. The list can hold "
            "credentials of an outside account or made for an integration, which a "
            "model cannot use. The response does not say which; a request that names "
            "one is refused with a 422."
        )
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

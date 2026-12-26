"""What model calls cost, and how much of a budget or provider quota is left.

An optional response field can be added here without a new major version of the
contract, because clients ignore fields they do not know. Removing or renaming a
field needs a new major `CONTRACT_VERSION`.
"""

import re
from datetime import datetime, timedelta
from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from contracts.definitions import Slug
from contracts.uids import ProjectId, RunId, UserId

# Money

MONEY_DECIMALS = 12
"""The most decimals an amount can have.

The gateway reports costs as 64-bit floats without a fixed number of decimals.
Rounding to this many changes a cost by less than 1e-12.
"""

Money = Annotated[
    str,
    StringConstraints(pattern=rf"^(0|[1-9][0-9]*)(\.[0-9]{{1,{MONEY_DECIMALS}}})?$"),
]
"""An amount that is not negative, as decimal text. It is never a JSON number."""

# Enough digits for the largest float and for every decimal of `Money`.
_MONEY_CONTEXT = Context(prec=400, rounding=ROUND_HALF_EVEN, traps=[InvalidOperation])
_MONEY_STEP = Decimal(1).scaleb(-MONEY_DECIMALS)


def to_money(value: float | Decimal) -> str:
    """Return a cost as `Money`, rounded half-even to `MONEY_DECIMALS` decimals.

    Raises `ValueError` for a cost that is negative, not finite or far larger than
    any float.
    """
    amount = Decimal(repr(value)) if isinstance(value, float) else Decimal(value)
    if not amount.is_finite() or amount < 0:
        raise ValueError("a cost must be finite and not negative")
    try:
        rounded = amount.copy_abs().quantize(_MONEY_STEP, context=_MONEY_CONTEXT)
    except InvalidOperation:
        raise ValueError("a cost is too large") from None
    return format(rounded, "f").rstrip("0").rstrip(".")


# Queries


class Granularity(StrEnum):
    """The length of time that one point of a series covers."""

    hour = "hour"
    day = "day"
    week = "week"
    month = "month"


# ADR 006, "Request path", lists what the gateway records for a request.
class UsageDimension(StrEnum):
    """What costs can be grouped by.

    `project` and `user` come from requests that people make, and `run` from
    requests of workloads. A group leaves out a dimension that its requests do not
    carry, so grouping by `project` does not assign the cost of a workload to a
    project. `deployment` is a label made of the provider and the model, not an id.
    """

    project = "project"
    logical_model = "logical_model"
    deployment = "deployment"
    user = "user"
    run = "run"


_MAX_RANGE = timedelta(days=400)
# Keeps a series at 2,000 points or fewer. The longest range has fewer points than
# that for every other granularity.
_MAX_HOURLY_RANGE = timedelta(hours=2000)
MAX_USAGE_POINTS = 50_000
"""The most points that one response holds, over all its series."""

_RFC_3339 = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?"
    r"(?:[Zz]|[+-][0-9]{2}:[0-9]{2})"
)


def _require_rfc_3339(value: object) -> object:
    """Refuse a number, which Pydantic would read as seconds since 1970."""
    if isinstance(value, datetime) or (
        isinstance(value, str) and _RFC_3339.fullmatch(value)
    ):
        return value
    raise ValueError(
        "must be an RFC 3339 time with an offset, such as 2026-01-01T00:00:00Z"
    )


def _elapsed(start: datetime, end: datetime) -> timedelta:
    """Return the time that passes from `start` to `end`.

    Python ignores the offsets when it subtracts two times of one zone, so it is
    wrong by an hour across a clock change.
    """
    wall = end.replace(tzinfo=None) - start.replace(tzinfo=None)
    return wall - (
        (end.utcoffset() or timedelta()) - (start.utcoffset() or timedelta())
    )


_QueryTime = Annotated[AwareDatetime, BeforeValidator(_require_rfc_3339)]
_OFFSET_NOTE = "Give the time an offset, and write `+` as `%2B` or use `Z`."


class UsageQueryBase(BaseModel):
    """The query parameters that every cost route takes."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        json_schema_extra={
            "x-constraints": [
                "range_end must be after range_start",
                "range_end must be at most 400 days after range_start",
                "granularity hour allows a range of at most 2,000 hours",
                "a time needs an offset, and its + is written as %2B, or use Z",
                "group_by repeats its key for each value",
                (
                    f"a query whose result would have more than {MAX_USAGE_POINTS:,} "
                    "points over all series is refused (422)"
                ),
            ]
        },
    )

    # Validators read the fields declared before their own.
    range_start: _QueryTime = Field(
        description=f"The start of the range, which is included. {_OFFSET_NOTE}"
    )
    range_end: _QueryTime = Field(
        description=(
            "The end of the range, which is not included. It is after `range_start` "
            f"by at most 400 days. {_OFFSET_NOTE}"
        )
    )
    granularity: Granularity = Field(
        description=(
            "The length of time that one point covers. `hour` allows a range of at "
            "most 2,000 hours."
        )
    )
    group_by: list[UsageDimension] = Field(
        default_factory=list,
        max_length=3,
        description=(
            "Return one series for each combination of these. Repeat the key for "
            "each value. Left out: one series for everything. A query whose result "
            f"would have more than {MAX_USAGE_POINTS:,} points over all series is "
            "refused."
        ),
        json_schema_extra={"uniqueItems": True},
    )
    logical_model: Slug | None = Field(
        default=None, description="Count only requests to this logical model."
    )

    @field_validator("range_end")
    @classmethod
    def _check_range(cls, value: AwareDatetime, info: ValidationInfo) -> AwareDatetime:
        start = info.data.get("range_start")
        if start is not None:
            elapsed = _elapsed(start, value)
            if elapsed <= timedelta():
                raise ValueError("must be after range_start")
            if elapsed > _MAX_RANGE:
                raise ValueError("must be at most 400 days after range_start")
        return value

    @field_validator("granularity")
    @classmethod
    def _check_points(cls, value: Granularity, info: ValidationInfo) -> Granularity:
        start, end = info.data.get("range_start"), info.data.get("range_end")
        if (
            value == Granularity.hour
            and start is not None
            and end is not None
            and _elapsed(start, end) > _MAX_HOURLY_RANGE
        ):
            raise ValueError("hour allows a range of at most 2,000 hours")
        return value

    @field_validator("group_by")
    @classmethod
    def _check_unique(cls, value: list[UsageDimension]) -> list[UsageDimension]:
        if len(set(value)) != len(value):
            raise ValueError("must not repeat a value")
        return value


class UsageQuery(UsageQueryBase):
    """Query parameters of the costs of the whole platform."""

    project_id: ProjectId | None = Field(
        default=None,
        description=(
            "Count only requests that people made in this project. Requests of "
            "workloads, such as agent runs, are left out."
        ),
    )


class ProjectUsageQuery(UsageQueryBase):
    """Query parameters of the costs of one project."""


class ModelSlugPath(BaseModel):
    """Names a logical model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    slug: Slug


# Costs


class UsageQueryEcho(BaseModel):
    """The query that a response answers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    range_start: AwareDatetime
    range_end: AwareDatetime
    granularity: Granularity
    group_by: list[UsageDimension]
    logical_model: Slug | None
    project_id: ProjectId | None = Field(
        description="The project the costs are limited to; null for every project."
    )


class CostPoint(BaseModel):
    """The requests of one stretch of time."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bucket_start: AwareDatetime
    cost: Money
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    requests: int = Field(ge=0)
    errors: int = Field(ge=0)
    fallbacks: int = Field(
        ge=0, description="How often another deployment took over after a failure."
    )


# `deployment` is a free label.
_GROUP_VALUES: dict[UsageDimension, tuple[TypeAdapter[str], str]] = {
    UsageDimension.project: (TypeAdapter(ProjectId), "project must be a project id"),
    UsageDimension.logical_model: (TypeAdapter(Slug), "logical_model must be a slug"),
    UsageDimension.user: (TypeAdapter(UserId), "user must be a user id"),
    UsageDimension.run: (TypeAdapter(RunId), "run must be a run id"),
}


class CostSeries(BaseModel):
    """The costs of one group over time."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    group: dict[UsageDimension, str] = Field(
        description=(
            "The value of each `group_by` dimension: an id for `project`, `user` and "
            "`run`, a slug for `logical_model`, a label for `deployment`. A dimension "
            "that the requests do not carry is left out."
        )
    )
    points: list[CostPoint]

    @field_validator("group")
    @classmethod
    def _check_group(
        cls, value: dict[UsageDimension, str]
    ) -> dict[UsageDimension, str]:
        for dimension, (adapter, message) in _GROUP_VALUES.items():
            if dimension in value:
                try:
                    adapter.validate_python(value[dimension])
                except ValidationError:
                    raise ValueError(message) from None
        return value


class UsageResponse(BaseModel):
    """What model calls cost in a range of time."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    query: UsageQueryEcho
    currency: Literal["USD"]
    source: Literal["gateway", "external_reconciled", "mixed"] = Field(
        description=(
            "Where the costs come from: the gateway's own count, the provider's "
            "billing, or some of each."
        )
    )
    as_of: AwareDatetime = Field(description="The time up to which costs are counted.")
    series: list[CostSeries] = Field(
        description=f"At most {MAX_USAGE_POINTS:,} points in total, over all series."
    )

    @field_validator("series")
    @classmethod
    def _check_total(cls, value: list[CostSeries]) -> list[CostSeries]:
        if sum(len(series.points) for series in value) > MAX_USAGE_POINTS:
            raise ValueError(
                f"must hold at most {MAX_USAGE_POINTS:,} points over all series"
            )
        return value


# Budgets


class BudgetThreshold(BaseModel):
    """What happens when spending reaches a share of the limit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    percent: int = Field(ge=1, le=100, description="The share of the limit.")
    action: Literal["deprioritize", "divert", "hard_stop"]
    crossed_at: AwareDatetime | None = Field(
        description="When spending reached it in this period; null if it has not."
    )


class BudgetStatus(BaseModel):
    """How much of its budget a logical model has spent."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    logical_model: Slug
    period: Literal["month"]
    currency: Literal["USD"]
    limit: Money | None = Field(description="Null when the model has no budget.")
    spent: Money
    source: Literal["gateway", "external"] = Field(
        description="Whether the gateway or the provider's billing counted `spent`."
    )
    reconciled_at: AwareDatetime | None = Field(
        description=(
            "When `spent` was last compared with the provider's billing; null if never."
        )
    )
    thresholds: list[BudgetThreshold] = Field(
        description="Empty when the model has no budget."
    )
    state: Literal["unbudgeted", "ok", "pressure", "diverting", "stopped"] = Field(
        description="`unbudgeted` exactly when `limit` is null."
    )

    @model_validator(mode="after")
    def _check_unbudgeted(self) -> Self:
        unbudgeted = self.state == "unbudgeted"
        if (self.limit is None) != unbudgeted:
            raise ValueError("limit is null exactly when the state is unbudgeted")
        if unbudgeted and self.thresholds:
            raise ValueError("a model without a budget has no thresholds")
        return self


class BudgetStatusList(BaseModel):
    """One page of budgets."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[BudgetStatus]
    next_cursor: str | None


# Quotas


class QuotaHeadroom(BaseModel):
    """How much a provider still allows for one deployment of a logical model."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    logical_model: Slug
    deployment_position: int = Field(
        ge=0, description="The place of the deployment in the model's list, from 0."
    )
    provider: str
    remaining_requests: int | None = Field(ge=0, description="Null if unknown.")
    remaining_tokens: int | None = Field(ge=0, description="Null if unknown.")
    resets_at: AwareDatetime | None = Field(
        description="When the provider's quota starts anew; null if unknown."
    )
    source: Literal["provider_headers", "external_api", "unknown"]


class QuotaHeadroomList(BaseModel):
    """The quota of every deployment of one logical model. The list is not paged."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    items: list[QuotaHeadroom]

"""Tests for the usage, budget and quota contracts."""

import math
import sys
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

import contracts
from contracts import usage
from contracts.conventions import format_validation_detail
from contracts.openapi import build_openapi
from contracts.usage import (
    MAX_USAGE_POINTS,
    MONEY_DECIMALS,
    BudgetStatus,
    BudgetThreshold,
    CostPoint,
    CostSeries,
    Granularity,
    ModelSlugPath,
    Money,
    ProjectUsageQuery,
    QuotaHeadroom,
    UsageDimension,
    UsageQuery,
    UsageQueryBase,
    UsageResponse,
    to_money,
)

PROJECT = "project-aexample0000000000000001"
USER = "user-aexample0000000000000001"
TIME = "2026-01-01T00:00:00Z"
MONEY: TypeAdapter[str] = TypeAdapter(Money)


def refused(model: type[BaseModel], payload: dict[str, Any]) -> str:
    """Return the validation detail of a payload that `model` refuses."""
    with pytest.raises(ValidationError) as caught:
        model.model_validate(payload)
    return format_validation_detail(caught.value.errors())


# Money


@pytest.mark.parametrize(
    "value", ["0", "1.5", "0.000000000001", "12345678901234567890", "10.50"]
)
def test_money_is_decimal_text(value: str) -> None:
    assert MONEY.validate_python(value) == value


@pytest.mark.parametrize(
    "value",
    [
        1.5,
        1,
        Decimal("1.5"),
        "1e3",
        "-1",
        "+1",
        "007",
        "",
        ".5",
        "1.",
        "1,5",
        " 1",
        "1\n",
        "NaN",
        "0.0000000000001",
    ],
)
def test_money_refuses(value: object) -> None:
    with pytest.raises(ValidationError):
        MONEY.validate_python(value)


def test_money_precision() -> None:
    assert MONEY_DECIMALS == 12
    assert MONEY.json_schema() == {
        "type": "string",
        "pattern": r"^(0|[1-9][0-9]*)(\.[0-9]{1,12})?$",
    }


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0.0, "0"),
        (-0.0, "0"),
        (100.0, "100"),
        (3.0864174999999996, "3.0864175"),
        (1e-12, "0.000000000001"),
        (1e-13, "0"),
        (1e22, "10000000000000000000000"),
        (Decimal("1.50"), "1.5"),
        # A tie at the 13th decimal goes to the even neighbour.
        (Decimal("0.0000000000005"), "0"),
        (Decimal("0.0000000000015"), "0.000000000002"),
        (Decimal("0.0000000000025"), "0.000000000002"),
    ],
)
def test_a_gateway_cost_is_rounded_half_even(
    value: float | Decimal, expected: str
) -> None:
    assert to_money(value) == expected
    assert MONEY.validate_python(to_money(value)) == expected


def test_the_largest_float_is_a_cost() -> None:
    text = to_money(sys.float_info.max)
    assert float(text) == sys.float_info.max
    MONEY.validate_python(text)


@pytest.mark.parametrize(
    "value", [-0.01, math.nan, math.inf, -math.inf, Decimal(-1), Decimal("sNaN")]
)
def test_a_cost_that_is_negative_or_not_finite_is_refused(
    value: float | Decimal,
) -> None:
    with pytest.raises(ValueError) as caught:
        to_money(value)
    assert str(caught.value) == "a cost must be finite and not negative"


@pytest.mark.parametrize("value", [Decimal("1e500"), Decimal(10) ** 388])
def test_a_cost_that_is_too_large_is_refused(value: Decimal) -> None:
    with pytest.raises(ValueError) as caught:
        to_money(value)
    assert str(caught.value) == "a cost is too large"


def test_money_is_string_in_openapi() -> None:
    components = build_openapi()["components"]["schemas"]
    assert "Money" not in components
    pattern = MONEY.json_schema()["pattern"]
    money = {"type": "string", "pattern": pattern}
    for component, field in (
        ("CostPoint", "cost"),
        ("BudgetStatus", "spent"),
        ("BudgetStatus", "limit"),
    ):
        schema = components[component]["properties"][field]
        found = schema.get("anyOf", [schema])
        assert {key: found[0][key] for key in ("type", "pattern")} == money
        assert found[1:] in ([], [{"type": "null"}])


# Queries


def query(**changes: Any) -> dict[str, Any]:
    return {
        "range_start": TIME,
        "range_end": "2026-01-31T00:00:00Z",
        "granularity": "day",
        **changes,
    }


def test_enum_values() -> None:
    assert [*Granularity] == ["hour", "day", "week", "month"]
    assert [*UsageDimension] == [
        "project",
        "logical_model",
        "deployment",
        "user",
        "run",
    ]


def test_query_defaults() -> None:
    parsed = UsageQuery.model_validate(query())
    assert parsed.group_by == []
    assert (parsed.logical_model, parsed.project_id) == (None, None)
    assert "project_id" not in ProjectUsageQuery.model_fields
    assert refused(ProjectUsageQuery, query(project_id=PROJECT)) == (
        "<unknown field>: Extra inputs are not permitted"
    )


AFTER = "range_end: Value error, must be after range_start"
TOO_LONG = "range_end: Value error, must be at most 400 days after range_start"
TOO_FINE = "granularity: Value error, hour allows a range of at most 2,000 hours"


@pytest.mark.parametrize("model", [UsageQuery, ProjectUsageQuery])
@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"range_end": TIME}, AFTER),
        ({"range_end": "2025-12-31T23:59:59Z"}, AFTER),
        # The same moment, written with two offsets.
        ({"range_end": "2026-01-01T02:00:00+02:00"}, AFTER),
        ({"range_end": "2027-02-05T00:00:00Z"}, None),
        ({"range_end": "2027-02-05T00:00:01Z"}, TOO_LONG),
        ({"range_end": "2027-02-05T00:00:01Z", "granularity": "month"}, TOO_LONG),
        ({"range_end": "2027-02-05T00:00:01Z", "granularity": "hour"}, TOO_LONG),
        ({"range_end": "2026-03-25T08:00:00Z", "granularity": "hour"}, None),
        ({"range_end": "2026-03-25T08:00:01Z", "granularity": "hour"}, TOO_FINE),
        ({"range_end": "2026-03-25T08:00:01Z", "granularity": "day"}, None),
    ],
)
def test_the_range_of_a_query(
    model: type[UsageQueryBase], changes: dict[str, str], expected: str | None
) -> None:
    if expected is None:
        model.model_validate(query(**changes))
    else:
        assert refused(model, query(**changes)) == expected


RFC_3339 = "must be an RFC 3339 time with an offset, such as 2026-01-01T00:00:00Z"


@pytest.mark.parametrize("granularity", ["hour", "day"])
@pytest.mark.parametrize("field", ["range_start", "range_end"])
@pytest.mark.parametrize(
    "value",
    [
        20260101,
        20260101.5,
        True,
        None,
        "20260101",
        "20260101.5",
        "2026-01-02",
        "2026-01-02T00:00:00",
        "2026-01-02T00:00Z",
        # A `+` that was not percent-encoded.
        "2026-01-02T00:00:00 02:00",
        "2026-01-02T00:00:00Z\n",
        "bad",
    ],
)
def test_a_time_is_rfc_3339_text_with_an_offset(
    field: str, granularity: str, value: object
) -> None:
    detail = refused(UsageQuery, query(granularity=granularity, **{field: value}))
    assert detail == f"{field}: Value error, {RFC_3339}"


def test_a_time_can_be_a_datetime_or_have_a_fraction() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    parsed = UsageQuery.model_validate(query(range_start=start))
    assert parsed.range_start == start
    fraction = UsageQuery.model_validate(
        query(range_start="2026-01-01T02:00:00.5+02:00")
    )
    assert fraction.range_start == start + timedelta(milliseconds=500)
    assert refused(UsageQuery, query(range_start=start.replace(tzinfo=None))) == (
        "range_start: Input should have timezone info"
    )
    schema = UsageQuery.model_json_schema()["properties"]["range_start"]
    assert (schema["type"], schema["format"]) == ("string", "date-time")


NEW_YORK = ZoneInfo("America/New_York")
HOUR = timedelta(hours=1)


def new_york(*parts: int, fold: int = 0) -> datetime:
    return datetime(*parts, tzinfo=NEW_YORK, fold=fold)


# The clock goes back one hour on 1 November 2026, so a range across it is one hour
# longer than the clock says.
@pytest.mark.parametrize(
    ("start", "end", "granularity", "expected"),
    [
        (
            new_york(2026, 11, 1, 1, 30),
            new_york(2026, 11, 1, 1, 15, fold=1),
            "day",
            None,
        ),
        (
            new_york(2026, 11, 1, 1, 30, fold=1),
            new_york(2026, 11, 1, 1, 45),
            "day",
            AFTER,
        ),
        (
            new_york(2026, 10, 15),
            new_york(2026, 10, 15) + timedelta(days=400) - HOUR,
            "day",
            None,
        ),
        (
            new_york(2026, 10, 15),
            new_york(2026, 10, 15) + timedelta(days=400),
            "day",
            TOO_LONG,
        ),
        (
            new_york(2026, 10, 1),
            new_york(2026, 10, 1) + timedelta(hours=2000) - HOUR,
            "hour",
            None,
        ),
        (
            new_york(2026, 10, 1),
            new_york(2026, 10, 1) + timedelta(hours=2000),
            "hour",
            TOO_FINE,
        ),
    ],
)
def test_a_clock_change_does_not_bend_the_range(
    start: datetime, end: datetime, granularity: str, expected: str | None
) -> None:
    payload = query(range_start=start, range_end=end, granularity=granularity)
    if expected is None:
        UsageQuery.model_validate(payload)
    else:
        assert refused(UsageQuery, payload) == expected


def test_a_range_at_the_edge_of_the_calendar_is_no_error_of_its_own() -> None:
    first = query(
        range_start="0001-01-01T00:00:00+14:00", range_end="0001-01-02T00:00:00Z"
    )
    UsageQuery.model_validate(first)


def test_an_impossible_time_is_refused() -> None:
    detail = refused(UsageQuery, query(range_start="2026-13-01T00:00:00Z"))
    assert detail.startswith("range_start: Input should be a valid datetime")


def test_group_by_is_unique_and_short() -> None:
    three = ["project", "user", "run"]
    assert UsageQuery.model_validate(query(group_by=three)).group_by == three
    assert refused(UsageQuery, query(group_by=["user", "user"])) == (
        "group_by: Value error, must not repeat a value"
    )
    assert refused(UsageQuery, query(group_by=[*three, "deployment"])).startswith(
        "group_by: List should have at most 3 items"
    )
    assert refused(UsageQuery, query(group_by=["team"])).startswith("group_by.0: ")


@pytest.mark.parametrize("value", ["3f2504e0-4f89-41d3-9a0c-0305e82c3301", USER])
def test_a_project_id_is_only_a_project_id(value: str) -> None:
    assert UsageQuery.model_validate(query(project_id=PROJECT)).project_id == PROJECT
    detail = refused(UsageQuery, query(project_id=value))
    assert detail.startswith("project_id: String should match pattern")


def test_a_model_is_named_by_its_slug() -> None:
    message = "Value error, slug must not be an id"
    assert refused(ModelSlugPath, {"slug": PROJECT}) == f"slug: {message}"
    assert refused(UsageQuery, query(logical_model=PROJECT)) == (
        f"logical_model: {message}"
    )


def test_the_operations_state_the_rules_of_a_query() -> None:
    paths = build_openapi()["paths"]
    rules = [
        "range_end must be after range_start",
        "range_end must be at most 400 days after range_start",
        "granularity hour allows a range of at most 2,000 hours",
        "a time needs an offset, and its + is written as %2B, or use Z",
        "group_by repeats its key for each value",
        "a query whose result would have more than 50,000 points over all series is refused (422)",
    ]
    for path in ("/api/usage/costs", "/api/projects/{project_id}/usage/costs"):
        operation = paths[path]["get"]
        assert operation["x-constraints"][-len(rules) :] == rules
        (group_by,) = [p for p in operation["parameters"] if p["name"] == "group_by"]
        assert (group_by["style"], group_by["explode"]) == ("form", True)
        assert group_by["schema"]["uniqueItems"] is True
        assert group_by["required"] is False
        assert (
            "more than 50,000 points over all series is refused"
            in group_by["description"]
        )


# Responses

POINT: dict[str, Any] = {
    "bucket_start": TIME,
    "cost": "0.25",
    "input_tokens": 0,
    "output_tokens": 0,
    "requests": 0,
    "errors": 0,
    "fallbacks": 0,
}
RESPONSE: dict[str, Any] = {
    "query": query(group_by=["project"], logical_model=None, project_id=None),
    "currency": "USD",
    "source": "mixed",
    "as_of": TIME,
    "series": [{"group": {"project": PROJECT}, "points": [POINT]}],
}


def test_usage_response_round_trip() -> None:
    parsed = UsageResponse.model_validate(RESPONSE)
    assert parsed.model_dump(mode="json") == RESPONSE
    assert UsageResponse.model_validate_json(parsed.model_dump_json(), strict=True) == (
        parsed
    )


def test_the_limit_on_points_counts_every_series() -> None:
    assert MAX_USAGE_POINTS == 50_000
    point = CostPoint.model_validate(POINT)
    half: dict[str, Any] = {"group": {}, "points": [point] * 25_000}
    one: dict[str, Any] = {"group": {}, "points": [point]}
    UsageResponse.model_validate({**RESPONSE, "series": [half, half]})
    assert refused(UsageResponse, {**RESPONSE, "series": [half, half, one]}) == (
        "series: Value error, must hold at most 50,000 points over all series"
    )


RUN = "run-aexample0000000000000001"


@pytest.mark.parametrize(
    ("dimension", "valid", "invalid", "message"),
    [
        ("project", PROJECT, USER, "project must be a project id"),
        ("user", USER, PROJECT, "user must be a user id"),
        ("run", RUN, "run-1", "run must be a run id"),
        ("logical_model", "code-writer", PROJECT, "logical_model must be a slug"),
        ("logical_model", "code-writer", "Code Writer", "logical_model must be a slug"),
    ],
)
def test_the_values_of_a_group(
    dimension: str, valid: str, invalid: str, message: str
) -> None:
    series: dict[str, Any] = {
        "group": {"deployment": "Any / label", dimension: valid},
        "points": [],
    }
    CostSeries.model_validate(series)
    detail = refused(CostSeries, {**series, "group": {dimension: invalid}})
    assert detail == f"group: Value error, {message}"


def test_a_group_is_keyed_by_dimension() -> None:
    CostSeries.model_validate({"group": {}, "points": []})
    detail = refused(CostSeries, {"group": {"team": "a"}, "points": []})
    assert detail.startswith("group.<key>: Input should be 'project'")


@pytest.mark.parametrize(
    "field", ["input_tokens", "output_tokens", "requests", "errors", "fallbacks"]
)
def test_a_count_is_not_negative(field: str) -> None:
    assert refused(CostPoint, {**POINT, field: -1}) == (
        f"{field}: Input should be greater than or equal to 0"
    )


BUDGET: dict[str, Any] = {
    "logical_model": "platform-default",
    "period": "month",
    "currency": "USD",
    "limit": "200",
    "spent": "1",
    "source": "external",
    "reconciled_at": TIME,
    "thresholds": [{"percent": 80, "action": "divert", "crossed_at": None}],
    "state": "ok",
}
NO_BUDGET: dict[str, Any] = {
    **BUDGET,
    "limit": None,
    "thresholds": [],
    "state": "unbudgeted",
}
LIMIT_RULE = "Value error, limit is null exactly when the state is unbudgeted"


@pytest.mark.parametrize("state", ["ok", "pressure", "diverting", "stopped"])
def test_a_budget_has_a_limit(state: str) -> None:
    payload = {**BUDGET, "state": state}
    assert BudgetStatus.model_validate(payload).model_dump(mode="json") == payload
    BudgetStatus.model_validate({**payload, "thresholds": []})
    assert refused(BudgetStatus, {**payload, "limit": None}) == LIMIT_RULE


def test_a_model_without_a_budget() -> None:
    assert BudgetStatus.model_validate(NO_BUDGET).limit is None
    assert refused(BudgetStatus, {**NO_BUDGET, "limit": "1"}) == LIMIT_RULE
    thresholds = BUDGET["thresholds"]
    assert refused(BudgetStatus, {**NO_BUDGET, "thresholds": thresholds}) == (
        "Value error, a model without a budget has no thresholds"
    )


@pytest.mark.parametrize(
    ("percent", "valid"), [(0, False), (1, True), (100, True), (101, False)]
)
def test_a_threshold_is_a_percentage(percent: int, valid: bool) -> None:
    payload = {"percent": percent, "action": "hard_stop", "crossed_at": None}
    if valid:
        BudgetThreshold.model_validate(payload)
    else:
        assert refused(BudgetThreshold, payload).startswith("percent: ")


@pytest.mark.parametrize(
    "field", ["deployment_position", "remaining_requests", "remaining_tokens"]
)
def test_headroom_is_unknown_or_not_negative(field: str) -> None:
    payload = {
        "logical_model": "platform-default",
        "deployment_position": 0,
        "provider": "openai",
        "remaining_requests": None,
        "remaining_tokens": None,
        "resets_at": None,
        "source": "unknown",
    }
    QuotaHeadroom.model_validate({**payload, field: 0})
    detail = refused(QuotaHeadroom, {**payload, field: -1})
    assert detail == f"{field}: Input should be greater than or equal to 0"


# Every model

MODELS = [
    member
    for member in vars(usage).values()
    if isinstance(member, type)
    and issubclass(member, BaseModel)
    and member.__module__ == usage.__name__
]


@pytest.mark.parametrize("model", MODELS, ids=lambda model: model.__name__)
def test_models_are_frozen_and_only_queries_have_defaults(
    model: type[BaseModel],
) -> None:
    assert model.model_config.get("frozen") is True
    assert model.model_config.get("extra") == "forbid"
    if not issubclass(model, UsageQueryBase):
        assert all(field.is_required() for field in model.model_fields.values())


def test_the_rounding_helper_is_not_part_of_the_package_interface() -> None:
    assert "to_money" not in contracts.__all__

"""Risk profiles, evaluations, review checkpoints, grades and calibration state."""

import hashlib
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _concurrency_support import race
from _error_support import check_name, error_of_action
from _migration_support import DbEnv, connect, last_revision_with, run_sql, scalar
from psycopg.types.json import Jsonb
from schema_asserts import (
    assert_append_only,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_immutable,
    assert_no_secret_columns,
    assert_owner_project_fk,
    assert_owner_scoped,
    assert_unique,
)
from sqlalchemy import CheckConstraint, Table, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import agent_director_db.models  # noqa: F401
from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.models import risk
from agent_director_db.models.config_schemas import (
    EProcessState,
    ErrorBudgetPolicy,
    FanInSummary,
    PrescanFacts,
    RowValidationError,
    StageFacts,
    registered_json_columns,
    validate_row,
)
from agent_director_db.models.risk import (
    DormantSymbolRegistry,
    ModuleReviewCheckpoint,
    PathZoneOverride,
    PrGradeOutcome,
    ProjectRiskProfile,
    PrOperatorGrade,
    PrRiskEvaluation,
    StratumCalibrationState,
)
from contracts.definitions import GuardedModel

RISK_MODELS = (
    ProjectRiskProfile,
    PathZoneOverride,
    PrRiskEvaluation,
    ModuleReviewCheckpoint,
    DormantSymbolRegistry,
    PrOperatorGrade,
    PrGradeOutcome,
    StratumCalibrationState,
)
RISK_TABLES = tuple(model.__tablename__ for model in RISK_MODELS)
# Every risk table except the calibration state is append-only.
APPEND_ONLY = tuple(
    name for name in RISK_TABLES if name != StratumCalibrationState.__tablename__
)
RISK_VIEWS = (
    "effective_project_risk_tier",
    "current_module_review_checkpoints",
    "matured_pr_operator_grades",
    "pr_grade_losses",
)
_REVISION = last_revision_with("_GRADUATION_DECISION_WINDOW")
NO_ITEMS: list[object] = []
NO_FACTS: dict[str, object] = {}
SHA1 = "a" * 40
SHA256 = "b" * 64
TIERS = [str(member.value) for member in enums.RiskTier]
# Offsets from this instant are whole days, so a slow run does not move a value
# across a boundary the tests care about.
NOW = datetime.now(UTC)


def _fresh(seconds: int = 60) -> datetime:
    """A time ``seconds`` before the present, within a native row's freshness bound."""
    return datetime.now(UTC) - timedelta(seconds=seconds)


def _meta(name: str) -> Table:
    return Base.metadata.tables[name]


def _pg_name(name: str) -> str:
    """The name PostgreSQL stores for a convention name: SQLAlchemy shortens one
    longer than 63 characters to 55 characters, an underscore and a 4-digit hash."""
    if len(name) <= 63:
        return name
    return name[:55] + "_" + hashlib.md5(name.encode()).hexdigest()[-4:]


def _fixed_id(prefix: str, number: int) -> str:
    """An id whose bytewise order follows ``number``."""
    return f"{prefix}-a{number:023d}"


def _adapt(value: object) -> object:
    return Jsonb(value) if isinstance(value, (dict, list)) else value


def _put(
    connection: "psycopg.Connection[Any]", table: str, row: Mapping[str, object]
) -> str:
    columns = ", ".join(f'"{column}"' for column in row)
    marks = ", ".join(["%s"] * len(row))
    run_sql(
        connection,
        f'INSERT INTO public."{table}" ({columns}) VALUES ({marks})',
        [_adapt(value) for value in row.values()],
    )
    return str(row.get("id", ""))


@dataclass
class World:
    env: Mapping[str, str]
    app: Mapping[str, str]
    owner: str
    other_owner: str
    human: str
    other_human: str
    project: str
    other_project: str
    foreign_project: str
    repo: str
    second_repo: str
    other_repo: str
    task: str
    other_task: str


def override_columns(
    world: World, tier: str, floor: str, **columns: object
) -> dict[str, object]:
    """The profile columns of a valid downward override, with ``columns`` applied."""
    attested = NOW - timedelta(days=1)
    row: dict[str, object] = {
        "inferred_floor_tier": floor,
        "override_tier": tier,
        "override_justification": "accepted risk",
        "overridden_by_user_id": world.human,
        "override_attested_at": attested,
        "override_expires_at": attested + timedelta(days=30),
    }
    row.update(columns)
    return row


class Rows:
    """Inserts rows with valid defaults on one connection."""

    def __init__(self, connection: "psycopg.Connection[Any]", world: "World") -> None:
        self.connection = connection
        self.world = world

    def _row(
        self, table: str, prefix: str, base: dict[str, object], columns: dict[str, Any]
    ) -> str:
        row: dict[str, object] = {
            "id": make_id(prefix),
            "owner_id": self.world.owner,
            **base,
        }
        row.update(columns)
        return _put(self.connection, table, row)

    def decision(self, project: str | None, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "decision_kind": "module_review_approval",
            "subject_type": "repo_bindings",
            "subject_id": self.world.repo,
            "outcome": "accept",
            "reason": "r",
            "actor_kind": "human",
            "actor_user_id": self.world.human,
            "surface": "ui",
        }
        return self._row("decisions", "decision", base, dict(columns))

    def profile(self, project: str, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "profile_version": 1,
            "prescan_facts": {},
            "inferred_floor_tier": "T0",
            "audience": "local_personal",
            "financial_compliance": "none",
            "fips199": "low_public_ephemeral",
            "safety_nets": "none",
            "verification_oracle": "basic_lint_unit",
            "landing_posture": "human_review_all_behavioral",
            "answered_by_user_id": self.world.human,
        }
        return self._row("project_risk_profiles", "riskprof", base, dict(columns))

    def override(self, tier: str, floor: str, **columns: object) -> dict[str, object]:
        """The profile columns of a valid downward override, with ``columns`` applied."""
        return override_columns(self.world, tier, floor, **columns)

    def zone(self, project: str, profile: str, repo: str, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "risk_profile_id": profile,
            "repo_binding_id": repo,
            "path_glob": "src/**",
            "tier": "T2",
            "position": 0,
        }
        return self._row("path_zone_overrides", "zone", base, dict(columns))

    def zoned(
        self,
        project: str,
        repo: str,
        profile: Mapping[str, object] | None = None,
        **columns: object,
    ) -> str:
        """A profile and one of its zones, written in one transaction."""
        with self.connection.transaction():
            identifier = self.profile(project, **(profile or {}))
            return self.zone(project, identifier, repo, **columns)

    def evaluation(self, project: str, repo: str, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "repo_binding_id": repo,
            "pr_number": 7,
            "base_sha": SHA1,
            "head_sha": SHA256,
            "change_stratum": "behavioral",
            "routing_mode": "SHADOW",
            "stage_facts": {"stage0": {}},
            "verdict": "review",
            "verdict_rule_version": "v1",
        }
        return self._row("pr_risk_evaluations", "riskeval", base, dict(columns))

    def checkpoint(
        self, project: str, repo: str, decision: str | None = None, **columns: object
    ) -> str:
        """A checkpoint; with no ``decision`` it cites a fresh valid one, because an
        approval backs at most one checkpoint."""
        if decision is None:
            decision = self.decision(project)
        base: dict[str, object] = {
            "project_id": project,
            "repo_binding_id": repo,
            "module_path": "src/a",
            "last_human_reviewed_sha": SHA1,
            "reviewed_by_user_id": self.world.human,
            "review_decision_id": decision,
        }
        return self._row("module_review_checkpoints", "chkpt", base, dict(columns))

    def symbol(
        self, project: str, repo: str, evaluation: str, **columns: object
    ) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "repo_binding_id": repo,
            "module_path": "src/a",
            "symbol": "make",
            "symbol_kind": "function",
            "introduced_sha": SHA1,
            "introduced_evaluation_id": evaluation,
        }
        return self._row("dormant_symbol_registry", "symbol", base, dict(columns))

    def grade(self, project: str, evaluation: str, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "evaluation_id": evaluation,
            "verdict": "ALLOW_IN_FUTURE",
            "grader_user_id": self.world.human,
        }
        return self._row("pr_operator_grades", "grade", base, dict(columns))

    def outcome(self, project: str, grade: str, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "grade_id": grade,
            "outcome": "revert",
            "evidence_ref": "revert of the change",
        }
        return self._row("pr_grade_outcomes", "outcome", base, dict(columns))

    def stratum(self, project: str, repo: str, **columns: object) -> str:
        base: dict[str, object] = {
            "project_id": project,
            "repo_binding_id": repo,
            "zone": "core",
            "change_stratum": "behavioral",
            "author_family": "agent-a",
            "alpha": Decimal("0.1000"),
            "n_min": 30,
        }
        return self._row("stratum_calibration_state", "stratum", base, dict(columns))

    def graduation(
        self,
        project: str,
        stratum: str,
        **columns: Any,
    ) -> tuple[str, dict[str, object]]:
        """A valid graduation decision for ``stratum`` and the columns that cite it.

        The decision is made an hour before ``graduated`` (a minute ago by
        default, which a native row's freshness rule accepts).
        """
        graduated: datetime = columns.pop("graduated", None) or _fresh()
        decision = self.decision(
            project,
            **{
                "decision_kind": "stratum_graduation",
                "subject_type": "stratum_calibration_state",
                "subject_id": stratum,
                "occurred_at": graduated - timedelta(hours=1),
                **columns,
            },
        )
        return decision, {
            "mode": "GRADUATED_AUTO_MERGE",
            "graduated_at": graduated,
            "graduation_expires_at": graduated + timedelta(days=30),
            "graduation_decision_id": decision,
        }


def _user(connection: "psycopg.Connection[Any]", login: str) -> str:
    return _put(
        connection,
        "users",
        {"id": make_id("user"), "login": login, "display_name": login},
    )


def _project(connection: "psycopg.Connection[Any]", owner: str, slug: str) -> str:
    return _put(
        connection,
        "projects",
        {"id": make_id("project"), "owner_id": owner, "slug": slug, "name": slug},
    )


def _repo(
    connection: "psycopg.Connection[Any]", owner: str, project: str, slug: str, n: int
) -> str:
    return _put(
        connection,
        "repo_bindings",
        {
            "id": make_id("repo"),
            "owner_id": owner,
            "project_id": project,
            "slug": slug,
            "clone_url": "https://example.test/r.git",
            "default_branch": "main",
            "position": n,
        },
    )


def _task(connection: "psycopg.Connection[Any]", owner: str, project: str) -> str:
    task = make_id("task")
    _put(
        connection,
        "tasks",
        {
            "id": task,
            "owner_id": owner,
            "project_id": project,
            "title": "t",
            "task_origin": "operator",
            "workflow_profile": "full",
            "lineage_root_id": task,
        },
    )
    return task


@pytest.fixture
def world(migrated_db: DbEnv) -> World:
    with connect(migrated_db.owner, autocommit=False) as connection:
        owner = _user(connection, "alice")
        other = _user(connection, "bob")
        human = _user(connection, "carol")
        other_human = _user(connection, "dave")
        project = _project(connection, owner, "alpha")
        other_project = _project(connection, owner, "beta")
        foreign_project = _project(connection, other, "gamma")
        repo = _repo(connection, owner, project, "repo-a", 0)
        second_repo = _repo(connection, owner, project, "repo-b", 1)
        other_repo = _repo(connection, owner, other_project, "repo-c", 0)
        task = _task(connection, owner, project)
        other_task = _task(connection, owner, other_project)
        connection.commit()
    return World(
        migrated_db.owner,
        migrated_db.app,
        owner,
        other,
        human,
        other_human,
        project,
        other_project,
        foreign_project,
        repo,
        second_repo,
        other_repo,
        task,
        other_task,
    )


def _rejected_by(
    world: World, action: Callable[[Rows], object], constraint: str
) -> None:
    error = error_of_action(world.env, lambda c: action(Rows(c, world)))
    assert check_name(error) == constraint


def _raises(world: World, action: Callable[[Rows], object]) -> psycopg.Error:
    return error_of_action(world.env, lambda c: action(Rows(c, world)))


# --- Enums ---------------------------------------------------------------------------


def test_the_enums_have_exactly_the_listed_values() -> None:
    def values(enum: type) -> list[str]:
        return [str(member.value) for member in enum]

    assert values(enums.RiskTier) == ["T0", "T1", "T2", "T3"]
    assert values(enums.Audience) == [
        "local_personal",
        "internal_tailnet",
        "customer_facing",
        "public_multitenant_untrusted",
    ]
    assert values(enums.FinancialCompliance) == [
        "none",
        "indirect_reputation",
        "direct_revenue_or_billing",
        "regulated_pci_hipaa_soc2",
    ]
    assert values(enums.Fips199) == [
        "low_public_ephemeral",
        "moderate_private_recoverable",
        "high_pii_secrets_authoritative_state",
    ]
    assert values(enums.SafetyNets) == [
        "none",
        "staging_plus_fast_fixforward",
        "feature_flags_plus_otel_alerts",
        "progressive_canary_plus_error_budget",
    ]
    assert values(enums.VerificationOracle) == [
        "basic_lint_unit",
        "ci_sast_sca_contracts",
        "double_blind_4_16_plus_mutation_jit",
    ]
    assert values(enums.LandingPosture) == [
        "auto_merge_allowed",
        "delayed_veto_auto_merge",
        "auto_approve_human_merge",
        "human_review_all_behavioral",
    ]
    assert values(enums.RoutingMode) == [
        "SHADOW",
        "WOULD_AUTO_MERGE",
        "EXPEDITED_HUMAN",
        "DEEP_HUMAN",
    ]
    assert values(enums.GradeVerdict) == [
        "ALLOW_IN_FUTURE",
        "REVIEW_IN_FUTURE",
        "ASK_AGAIN",
    ]
    assert values(enums.GradeSeverity) == [
        "tweak",
        "reversible_bug",
        "severe_or_security",
    ]
    assert values(enums.MissTag) == [
        "behavioral_drift",
        "missing_path_exclusion",
        "trust_boundary_miss",
        "one_way_door_miss",
        "smurfing_split",
        "config_risk",
        "subtle_bug",
    ]
    assert values(enums.SymbolKind) == [
        "function",
        "class",
        "method",
        "module_binding",
        "config_key",
        "flag",
    ]
    assert values(enums.GradeOutcome) == ["revert", "incident"]
    assert values(enums.StratumMode) == [
        "SHADOW",
        "GRADUATED_AUTO_MERGE",
        "AUTO_APPROVE_HUMAN_MERGE",
    ]


ENUM_COLUMNS = (
    ("project_risk_profiles", "inferred_floor_tier", enums.RiskTier),
    ("project_risk_profiles", "computed_tier", enums.RiskTier),
    ("project_risk_profiles", "override_tier", enums.RiskTier),
    ("project_risk_profiles", "audience", enums.Audience),
    ("project_risk_profiles", "financial_compliance", enums.FinancialCompliance),
    ("project_risk_profiles", "fips199", enums.Fips199),
    ("project_risk_profiles", "safety_nets", enums.SafetyNets),
    ("project_risk_profiles", "verification_oracle", enums.VerificationOracle),
    ("project_risk_profiles", "landing_posture", enums.LandingPosture),
    ("path_zone_overrides", "tier", enums.RiskTier),
    ("pr_risk_evaluations", "routing_mode", enums.RoutingMode),
    ("dormant_symbol_registry", "symbol_kind", enums.SymbolKind),
    ("pr_operator_grades", "verdict", enums.GradeVerdict),
    ("pr_operator_grades", "severity", enums.GradeSeverity),
    ("pr_operator_grades", "miss_tag", enums.MissTag),
    ("pr_grade_outcomes", "outcome", enums.GradeOutcome),
    ("stratum_calibration_state", "mode", enums.StratumMode),
)


def test_enum_columns_match_their_check_constraints(migrated_db: DbEnv) -> None:
    for table, column, enum in ENUM_COLUMNS:
        assert_enum_matches_check(migrated_db.owner, table, column, enum)


def test_every_enum_column_rejects_a_value_outside_its_set(world: World) -> None:
    for table, column, _enum in ENUM_COLUMNS:
        assert column in _meta(table).c, (table, column)
    # The uppercase sets compare exactly: a lowercase spelling is not a member.
    for value in ("t1", "T4", "T", ""):
        _rejected_by(
            world,
            lambda r, v=value: r.profile(world.project, inferred_floor_tier=v),
            "ck_project_risk_profiles_inferred_floor_tier_values",
        )
    _rejected_by(
        world,
        lambda r: r.evaluation(world.project, world.repo, routing_mode="shadow"),
        "ck_pr_risk_evaluations_routing_mode_values",
    )
    _rejected_by(
        world,
        lambda r: r.zoned(world.project, world.repo, tier="T9"),
        "ck_path_zone_overrides_tier_values",
    )


# --- Model structure -----------------------------------------------------------------


def test_the_risk_models_are_the_models_of_the_risk_module() -> None:
    declared = {
        mapper.class_
        for mapper in Base.registry.mappers
        if mapper.class_.__module__ == risk.__name__
    }
    assert declared == set(RISK_MODELS)


def test_the_prefixes_follow_the_registry() -> None:
    expected = {
        "project_risk_profiles": "riskprof",
        "path_zone_overrides": "zone",
        "pr_risk_evaluations": "riskeval",
        "module_review_checkpoints": "chkpt",
        "dormant_symbol_registry": "symbol",
        "pr_operator_grades": "grade",
        "pr_grade_outcomes": "outcome",
        "stratum_calibration_state": "stratum",
    }
    assert set(expected) == set(RISK_TABLES)
    for name, prefix in expected.items():
        assert ids.prefix_for(name) == prefix
        assert_id_format(_meta(name))


def test_every_table_is_owner_and_project_scoped() -> None:
    for name in RISK_TABLES:
        table = _meta(name)
        assert_owner_scoped(table)
        assert_owner_project_fk(table)
        assert_unique(table, ("owner_id", "id"))
        assert_unique(table, ("project_id", "id"))
        assert table.c.project_id.nullable is False


def test_children_reference_parents_in_the_same_project() -> None:
    for table, column, target in (
        ("path_zone_overrides", "risk_profile_id", "project_risk_profiles"),
        ("path_zone_overrides", "repo_binding_id", "repo_bindings"),
        ("pr_risk_evaluations", "repo_binding_id", "repo_bindings"),
        ("module_review_checkpoints", "repo_binding_id", "repo_bindings"),
        ("module_review_checkpoints", "review_decision_id", "decisions"),
        ("dormant_symbol_registry", "repo_binding_id", "repo_bindings"),
        ("pr_operator_grades", "evaluation_id", "pr_risk_evaluations"),
        ("pr_grade_outcomes", "grade_id", "pr_operator_grades"),
        ("stratum_calibration_state", "repo_binding_id", "repo_bindings"),
        ("stratum_calibration_state", "graduation_decision_id", "decisions"),
    ):
        assert_composite_fk(
            _meta(table), ("project_id", column), target, ("project_id", "id")
        )
    assert_composite_fk(
        _meta("dormant_symbol_registry"),
        ("repo_binding_id", "module_path", "cleared_by_checkpoint_id"),
        "module_review_checkpoints",
        ("repo_binding_id", "module_path", "id"),
    )
    assert_composite_fk(
        _meta("dormant_symbol_registry"),
        ("project_id", "repo_binding_id", "introduced_evaluation_id"),
        "pr_risk_evaluations",
        ("project_id", "repo_binding_id", "id"),
    )
    # The root is named once and compared with both the id and the root of the task.
    assert_composite_fk(
        _meta("pr_risk_evaluations"),
        ("project_id", "lineage_root_id", "lineage_root_id"),
        "tasks",
        ("project_id", "id", "lineage_root_id"),
    )
    assert_composite_fk(
        _meta("pr_operator_grades"),
        (
            "project_id",
            "evaluation_id",
            "grader_user_id",
            "origin",
            "replaces_grade_id",
        ),
        "pr_operator_grades",
        ("project_id", "evaluation_id", "grader_user_id", "origin", "id"),
    )
    assert _meta("pr_risk_evaluations").c.lineage_root_id.nullable is True
    assert _meta("module_review_checkpoints").c.review_decision_id.nullable is False
    assert _meta("module_review_checkpoints").c.reviewed_by_user_id.nullable is False
    assert _meta("pr_operator_grades").c.grader_user_id.nullable is False
    assert _meta("project_risk_profiles").c.answered_by_user_id.nullable is False


def test_natural_keys() -> None:
    assert_unique(_meta("project_risk_profiles"), ("project_id", "profile_version"))
    assert_unique(_meta("path_zone_overrides"), ("risk_profile_id", "position"))
    assert_unique(
        _meta("module_review_checkpoints"),
        ("repo_binding_id", "module_path", "id"),
    )
    assert_unique(
        _meta("stratum_calibration_state"),
        ("repo_binding_id", "zone", "change_stratum", "author_family"),
    )


def test_no_attribution_column_names_an_actor_kind() -> None:
    """Human-only records have no actor-kind column, so no other actor is expressible."""
    for name in (
        "project_risk_profiles",
        "module_review_checkpoints",
        "pr_operator_grades",
        "pr_grade_outcomes",
        "stratum_calibration_state",
    ):
        assert "actor_kind" not in _meta(name).c, name


def test_no_column_can_hold_a_secret() -> None:
    assert_no_secret_columns(Base.metadata)


def test_the_json_columns_are_registered_with_their_schemas() -> None:
    registered = registered_json_columns()
    assert {
        ("project_risk_profiles", "prescan_facts"),
        ("project_risk_profiles", "error_budget_policy"),
        ("pr_risk_evaluations", "stage_facts"),
        ("stratum_calibration_state", "e_process_state"),
    } <= registered
    for name in RISK_TABLES:
        for column in _meta(name).c:
            if column.type.__class__.__name__ == "JSONB":
                assert (name, column.name) in registered


def test_the_registries_hold_the_revision_objects(frozen_registries: Any) -> None:
    assert set(APPEND_ONLY) <= set(frozen_registries.append_only_tables)
    assert "stratum_calibration_state" not in frozen_registries.append_only_tables
    for table in APPEND_ONLY:
        assert (table, f"{table}_append_only") in frozen_registries.triggers
        assert (table, f"{table}_append_only_truncate") in frozen_registries.triggers
    assert (
        "project_risk_profiles",
        "project_risk_profiles_not_in_future",
    ) in frozen_registries.triggers
    assert (
        "module_review_checkpoints",
        "module_review_checkpoints_decision_check",
    ) in frozen_registries.triggers
    assert (
        "stratum_calibration_state",
        "stratum_calibration_state_decision_check",
    ) in frozen_registries.triggers
    assert (
        "stratum_calibration_state",
        "stratum_calibration_state_immutable_columns",
    ) in frozen_registries.triggers
    for table, trigger in (
        ("module_review_checkpoints", "module_review_checkpoints_not_in_future"),
        ("stratum_calibration_state", "stratum_calibration_state_not_in_future"),
        ("pr_operator_grades", "pr_operator_grades_recent"),
        ("stratum_calibration_state", "stratum_calibration_state_recent"),
        ("stratum_calibration_state", "stratum_calibration_state_delete_guard"),
        (
            "stratum_calibration_state",
            "stratum_calibration_state_delete_guard_truncate",
        ),
    ):
        assert (table, trigger) in frozen_registries.triggers
    assert set(RISK_VIEWS) <= set(frozen_registries.views)


def test_the_sha_pattern_is_the_decided_one() -> None:
    assert risk.GIT_SHA_PATTERN == "^([0-9a-f]{40}|[0-9a-f]{64})$"
    assert _REVISION._GIT_SHA == risk.GIT_SHA_PATTERN


def test_the_unique_position_is_deferrable_and_the_partial_index_has_its_predicate(
    migrated_db: DbEnv,
) -> None:
    name = _pg_name("uq_path_zone_overrides_risk_profile_id_position")
    assert scalar(
        migrated_db.owner,
        f"SELECT condeferrable AND condeferred FROM pg_constraint WHERE conname = '{name}'",
    )
    definition = scalar(
        migrated_db.owner,
        "SELECT indexdef FROM pg_indexes WHERE indexname ="
        " 'uq_dormant_symbol_registry_active_symbol'",
    )
    assert "UNIQUE" in definition
    assert "(repo_binding_id, module_path, symbol)" in definition
    assert "WHERE (cleared_at IS NULL)" in definition


def test_the_append_only_tables_have_no_app_privileges_to_change_rows(
    migrated_db: DbEnv,
) -> None:
    for table in APPEND_ONLY:
        for privilege in ("DELETE", "TRUNCATE"):
            assert not scalar(
                migrated_db.owner,
                f"SELECT has_table_privilege('platform_app', 'public.{table}', '{privilege}')",
            ), (table, privilege)
    assert scalar(
        migrated_db.owner,
        "SELECT has_table_privilege('platform_app', 'public.stratum_calibration_state', 'UPDATE')",
    )


# --- project_risk_profiles -----------------------------------------------------------


def test_the_computed_tier_cannot_be_written(world: World) -> None:
    error = _raises(world, lambda r: r.profile(world.project, computed_tier="T0"))
    assert isinstance(error, psycopg.errors.GeneratedAlways)
    assert error.sqlstate == "428C9"


COMPUTED = (
    (NO_FACTS, "T0"),
    ({"audience": "internal_tailnet"}, "T1"),
    ({"audience": "customer_facing"}, "T2"),
    ({"financial_compliance": "direct_revenue_or_billing"}, "T2"),
    ({"financial_compliance": "indirect_reputation"}, "T0"),
    ({"financial_compliance": "regulated_pci_hipaa_soc2"}, "T3"),
    ({"fips199": "high_pii_secrets_authoritative_state"}, "T3"),
    ({"fips199": "moderate_private_recoverable"}, "T0"),
    ({"audience": "public_multitenant_untrusted"}, "T3"),
    (
        {
            "audience": "internal_tailnet",
            "financial_compliance": "direct_revenue_or_billing",
        },
        "T2",
    ),
    (
        {
            "audience": "customer_facing",
            "fips199": "high_pii_secrets_authoritative_state",
        },
        "T3",
    ),
)


def test_the_computed_tier_follows_the_answers(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        for version, (answers, expected) in enumerate(COMPUTED, start=1):
            profile = rows.profile(world.project, profile_version=version, **answers)
            assert run_sql(
                connection,
                "SELECT computed_tier FROM project_risk_profiles WHERE id = %s",
                (profile,),
            ).fetchone() == (expected,), answers
    # Every other answer leaves the tier at the most protective of the rules.
    assert {tier for _, tier in COMPUTED} == set(TIERS)


def test_a_missing_answer_is_rejected_and_never_reads_as_the_lowest_tier(
    world: World,
) -> None:
    for column in (
        "inferred_floor_tier",
        "audience",
        "financial_compliance",
        "fips199",
        "safety_nets",
        "verification_oracle",
        "landing_posture",
        "answered_by_user_id",
        "prescan_facts",
    ):
        error = _raises(
            world, lambda r, c=column: r.profile(world.project, **{c: None})
        )
        assert isinstance(error, psycopg.errors.NotNullViolation), column
        assert error.diag.column_name == column
    with connect(world.env) as connection:
        columns = [
            "id",
            "owner_id",
            "project_id",
            "profile_version",
            "prescan_facts",
            "inferred_floor_tier",
            "audience",
        ]
        with pytest.raises(psycopg.errors.NotNullViolation) as caught:
            run_sql(
                connection,
                f"INSERT INTO project_risk_profiles ({', '.join(columns)})"
                " VALUES (%s, %s, %s, 1, '{}', 'T0', 'local_personal')",
                (make_id("riskprof"), world.owner, world.project),
            )
        assert caught.value.diag.column_name == "financial_compliance"
    assert scalar(world.env, "SELECT count(*) FROM project_risk_profiles") == 0


def test_an_answer_outside_its_value_set_is_rejected(world: World) -> None:
    for column, bad, constraint in (
        ("audience", "everyone", "ck_project_risk_profiles_audience_values"),
        (
            "financial_compliance",
            "maybe",
            "ck_project_risk_profiles_financial_compliance_values",
        ),
        ("fips199", "medium", "ck_project_risk_profiles_fips199_values"),
        ("safety_nets", "hope", "ck_project_risk_profiles_safety_nets_values"),
        (
            "verification_oracle",
            "vibes",
            "ck_project_risk_profiles_verification_oracle_values",
        ),
        (
            "landing_posture",
            "yolo",
            "ck_project_risk_profiles_landing_posture_values",
        ),
    ):
        _rejected_by(
            world,
            lambda r, c=column, v=bad: r.profile(world.project, **{c: v}),
            constraint,
        )


def test_a_profile_version_follows_the_previous_one_of_its_project(
    world: World,
) -> None:
    def refused(version: int) -> None:
        for env in (world.env, world.app):
            error = error_of_action(
                env,
                lambda c: Rows(c, world).profile(
                    world.project, profile_version=version
                ),
            )
            assert error.sqlstate == "P0001", version
            assert "must take the next number" in str(error), version

    for version in (0, 2, 2147483647):
        refused(version)
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        rows.profile(world.project, profile_version=1)
        rows.profile(world.other_project, profile_version=1)
        rows.profile(world.project, profile_version=2)
    for version in (1, 2, 4):
        refused(version)


def test_the_profile_version_constraints_stand_behind_the_trigger(
    world: World,
) -> None:
    def without_triggers(version: int) -> psycopg.Error:
        with connect(world.env, autocommit=False) as connection:
            run_sql(
                connection, "ALTER TABLE project_risk_profiles DISABLE TRIGGER USER"
            )
            rows = Rows(connection, world)
            rows.profile(world.project, profile_version=1)
            with pytest.raises(psycopg.Error) as caught:
                rows.profile(world.project, profile_version=version)
        return caught.value

    assert check_name(without_triggers(0)) == (
        "ck_project_risk_profiles_profile_version_positive"
    )
    error = without_triggers(1)
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == _pg_name(
        "uq_project_risk_profiles_project_id_profile_version"
    )


def test_two_writers_of_one_profile_version_cannot_both_win(world: World) -> None:
    error = race(
        world.env,
        lambda holder: Rows(holder, world).profile(world.project),
        lambda other: Rows(other, world).profile(world.project),
        blocked_env=world.app,
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert scalar(world.env, "SELECT count(*) FROM project_risk_profiles") == 1


def test_prescan_facts_must_be_an_object(world: World) -> None:
    for value in (NO_ITEMS, "text", 7):
        _rejected_by(
            world,
            lambda r, v=value: r.profile(world.project, prescan_facts=Jsonb(v)),
            "ck_project_risk_profiles_prescan_facts_is_object",
        )


def test_a_profile_is_owned_by_the_owner_of_its_project(world: World) -> None:
    error = _raises(world, lambda r: r.profile(world.foreign_project))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert (
        error.diag.constraint_name
        == "fk_project_risk_profiles_owner_id_project_id_projects"
    )


def test_the_override_columns_are_all_set_or_all_empty(world: World) -> None:
    full = override_columns(world, "T1", "T2")
    columns = [
        "override_tier",
        "override_justification",
        "overridden_by_user_id",
        "override_attested_at",
        "override_expires_at",
    ]
    assert set(full) - {"inferred_floor_tier"} == set(columns)
    for column in columns:
        # Dropping one column leaves the other four set.
        partial = {key: value for key, value in full.items() if key != column}
        _rejected_by(
            world,
            lambda r, p=partial: r.profile(world.project, **p),
            "ck_project_risk_profiles_override_all_or_none",
        )
        # Setting only one leaves the other four empty.
        alone = {
            "inferred_floor_tier": "T2",
            column: full[column],
        }
        _rejected_by(
            world,
            lambda r, p=alone: r.profile(world.project, **p),
            "ck_project_risk_profiles_override_all_or_none",
        )
    with connect(world.env) as connection:
        Rows(connection, world).profile(world.project, **full)


def test_a_blank_override_justification_is_rejected(world: World) -> None:
    for blank in ("", "   ", "\t\n", "\u00a0\u3000"):
        _rejected_by(
            world,
            lambda r, b=blank: r.profile(
                world.project, **r.override("T1", "T2", override_justification=b)
            ),
            "ck_project_risk_profiles_override_justification_not_blank",
        )


def test_an_override_only_moves_the_tier_down(world: World) -> None:
    """The comparison is over text, so every pair of tiers is tried."""
    version = 1
    for floor in TIERS:
        for tier in TIERS:
            if TIERS.index(tier) < TIERS.index(floor):
                with connect(world.env) as connection:
                    Rows(connection, world).profile(
                        world.project,
                        profile_version=version,
                        **override_columns(world, tier, floor),
                    )
                version += 1
                continue
            _rejected_by(
                world,
                lambda r, f=floor, t=tier, n=version: r.profile(
                    world.project, profile_version=n, **r.override(t, f)
                ),
                "ck_project_risk_profiles_override_below_floor",
            )
    # The database orders the tiers as text, which agrees with the enum order.
    assert TIERS == sorted(TIERS)
    assert scalar(world.env, "SELECT GREATEST('T0', 'T3')") == "T3"
    assert scalar(world.env, "SELECT GREATEST('T1', 'T2', 'T0')") == "T2"


def test_an_override_expires_within_90_days(world: World) -> None:
    attested = NOW - timedelta(days=100)
    cases = (
        (attested + timedelta(days=90), True),
        (attested + timedelta(days=90, seconds=1), False),
        (attested + timedelta(days=91), False),
        (attested + timedelta(days=1), True),
        (attested, False),
        (attested - timedelta(days=1), False),
    )
    version = 1
    for expires, accepted in cases:
        columns = {
            "override_attested_at": attested,
            "override_expires_at": expires,
        }
        if accepted:
            with connect(world.env) as connection:
                rows = Rows(connection, world)
                rows.profile(
                    world.project,
                    profile_version=version,
                    **rows.override("T1", "T2", **columns),
                )
            version += 1
        else:
            _rejected_by(
                world,
                lambda r, n=version, c=columns: r.profile(
                    world.project, profile_version=n, **r.override("T1", "T2", **c)
                ),
                "ck_project_risk_profiles_override_expiry_within_90_days",
            )


def test_an_attestation_cannot_lie_in_the_future(world: World) -> None:
    future = datetime.now(UTC) + timedelta(hours=1)
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: Rows(c, world).profile(
                world.project,
                **Rows(c, world).override(
                    "T1",
                    "T2",
                    override_attested_at=future,
                    override_expires_at=future + timedelta(days=30),
                ),
            ),
        )
        assert error.sqlstate == "P0001"
        assert "cannot be in the future" in str(error)
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        rows.profile(world.project, **rows.override("T1", "T2"))
    assert scalar(world.env, "SELECT count(*) FROM project_risk_profiles") == 1


def test_profiles_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world).profile(world.project)
    assert_append_only(world.env, world.app, "project_risk_profiles", "audience")


def test_zones_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world).zoned(world.project, world.repo)
    assert_append_only(world.env, world.app, "path_zone_overrides", "path_glob")


def test_the_app_role_can_record_a_profile_and_its_zones(world: World) -> None:
    with connect(world.app) as connection:
        Rows(connection, world).zoned(world.project, world.repo)
    assert scalar(world.env, "SELECT count(*) FROM path_zone_overrides") == 1


def _tier_of(world: World, project: str) -> tuple[str, bool]:
    with connect(world.env) as connection:
        row = run_sql(
            connection,
            "SELECT effective_tier, override_applied FROM effective_project_risk_tier"
            " WHERE project_id = %s",
            (project,),
        ).fetchone()
    assert row is not None
    return row


def _override_world(
    world: World,
    version: int,
    *,
    origin: dict[str, object] | None = None,
    **cols: object,
) -> None:
    """A profile with floor T2, computed T1 and an override down to T1."""
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.profile(
            world.project,
            profile_version=version,
            audience="internal_tailnet",
            **{**rows.override("T1", "T2", **cols), **(origin or {})},
        )


def test_the_effective_tier_honours_a_live_native_override(world: World) -> None:
    _override_world(world, 1)
    assert _tier_of(world, world.project) == ("T1", True)


def test_the_effective_tier_ignores_an_expired_override(world: World) -> None:
    attested = NOW - timedelta(days=60)
    _override_world(
        world,
        1,
        override_attested_at=attested,
        override_expires_at=NOW - timedelta(days=1),
    )
    assert _tier_of(world, world.project) == ("T2", False)


def test_the_effective_tier_ignores_an_imported_override(world: World) -> None:
    _override_world(
        world,
        1,
        origin={"origin": "import", "import_batch_id": make_id("import")},
    )
    assert _tier_of(world, world.project) == ("T2", False)


def test_the_effective_tier_is_never_below_the_computed_tier(world: World) -> None:
    """The override lowers the floor, not the answers' own tier."""
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.profile(
            world.project,
            audience="customer_facing",
            **rows.override("T1", "T3"),
        )
    assert _tier_of(world, world.project) == ("T2", True)


def test_the_effective_tier_uses_the_latest_version_of_each_project(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.profile(world.project, profile_version=1, inferred_floor_tier="T3")
        rows.profile(world.project, profile_version=2, inferred_floor_tier="T1")
        rows.profile(world.other_project, profile_version=1, inferred_floor_tier="T2")
    assert _tier_of(world, world.project) == ("T1", False)
    assert _tier_of(world, world.other_project) == ("T2", False)
    assert scalar(world.env, "SELECT count(*) FROM effective_project_risk_tier") == 2


def test_a_project_without_a_profile_has_no_effective_tier(world: World) -> None:
    assert (
        scalar(
            world.env,
            "SELECT count(*) FROM effective_project_risk_tier WHERE project_id ="
            f" '{world.project}'",
        )
        == 0
    )


# --- path_zone_overrides -------------------------------------------------------------


def test_a_zone_override_cannot_name_a_repo_binding_of_another_project(
    world: World,
) -> None:
    error = _raises(world, lambda r: r.zoned(world.project, world.other_repo))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_path_zone_overrides_project_id_repo_binding_id_repo_bindings"
    )


def test_a_zone_override_cannot_name_a_profile_of_another_project(
    world: World,
) -> None:
    with connect(world.env) as connection:
        profile = Rows(connection, world).profile(world.other_project)
    error = _raises(world, lambda r: r.zone(world.project, profile, world.repo))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_path_zone_overrides_project_id_risk_profile_id_project_risk_profiles"
    )


def test_a_zone_position_is_unique_within_its_profile(world: World) -> None:
    def write(rows: Rows, last: int) -> None:
        with rows.connection.transaction():
            profile = rows.profile(world.project)
            other = rows.profile(world.project, profile_version=2)
            rows.zone(world.project, profile, world.repo, position=0)
            rows.zone(world.project, other, world.repo, position=0)
            rows.zone(world.project, profile, world.second_repo, position=last)

    error = _raises(world, lambda r: write(r, 0))
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == _pg_name(
        "uq_path_zone_overrides_risk_profile_id_position"
    )
    with connect(world.env) as connection:
        write(Rows(connection, world), 1)


def test_a_zone_needs_a_tier_a_glob_and_a_position(world: World) -> None:
    _rejected_by(
        world,
        lambda r: r.zoned(world.project, world.repo, position=-1),
        "ck_path_zone_overrides_position_nonnegative",
    )
    for blank in ("", "   ", "\t\n", "\u00a0\u3000"):
        _rejected_by(
            world,
            lambda r, b=blank: r.zoned(world.project, world.repo, path_glob=b),
            "ck_path_zone_overrides_path_glob_not_blank",
        )


SIGN_OFF = ("justification", "attested_by_user_id", "attested_at", "expires_at")


def sign_off(world: World, **columns: object) -> dict[str, Any]:
    """The columns of a valid sign-off of a zone below its profile's floor."""
    attested = NOW - timedelta(days=1)
    return {
        "justification": "accepted risk",
        "attested_by_user_id": world.human,
        "attested_at": attested,
        "expires_at": attested + timedelta(days=30),
        **columns,
    }


def test_a_zone_below_the_floor_of_its_profile_needs_a_sign_off(world: World) -> None:
    version = 1
    for floor in TIERS:
        for tier in TIERS:
            profile: dict[str, object] = {
                "inferred_floor_tier": floor,
                "profile_version": version,
            }

            def write(
                rows: Rows,
                tier: str = tier,
                profile: dict[str, object] = profile,
                **evidence: object,
            ) -> str:
                return rows.zoned(
                    world.project, world.repo, profile, tier=tier, **evidence
                )

            if tier < floor:
                for env in (world.env, world.app):
                    error = error_of_action(env, lambda c, w=write: w(Rows(c, world)))
                    assert error.sqlstate == "P0001", (floor, tier)
                    assert "needs a sign-off" in str(error)
                evidence = sign_off(world)
            else:
                evidence = dict[str, Any]()
            with connect(world.app) as connection:
                write(Rows(connection, world), **evidence)
            version += 1


def test_the_floor_and_not_the_computed_tier_decides_a_zone_sign_off(
    world: World,
) -> None:
    """The project-level override is measured against the inferred floor as well."""
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.zoned(
            world.project,
            world.repo,
            {"inferred_floor_tier": "T1", "audience": "customer_facing"},
            tier="T1",
        )
        assert run_sql(
            connection, "SELECT computed_tier FROM project_risk_profiles"
        ).fetchone() == ("T2",)


def test_the_sign_off_of_a_zone_is_whole_current_and_bounded(world: World) -> None:
    def refused(constraint: str, evidence: Mapping[str, Any]) -> None:
        _rejected_by(
            world,
            lambda r: r.zoned(world.project, world.repo, **evidence),
            constraint,
        )

    full = sign_off(world)
    assert set(full) == set(SIGN_OFF)
    for column in SIGN_OFF:
        refused("ck_path_zone_overrides_sign_off_all_or_none", {column: full[column]})
        refused(
            "ck_path_zone_overrides_sign_off_all_or_none",
            {key: value for key, value in full.items() if key != column},
        )
    refused(
        "ck_path_zone_overrides_justification_not_blank",
        sign_off(world, justification="  "),
    )
    attested = NOW - timedelta(days=1)
    for expires in (attested, attested + timedelta(days=90, seconds=1)):
        refused(
            "ck_path_zone_overrides_expiry_within_90_days",
            sign_off(world, expires_at=expires),
        )
    ahead = datetime.now(UTC) + timedelta(hours=1)
    error = _raises(
        world,
        lambda r: r.zoned(
            world.project,
            world.repo,
            **sign_off(world, attested_at=ahead, expires_at=ahead + timedelta(days=30)),
        ),
    )
    assert error.sqlstate == "P0001"
    assert "a time recorded in path_zone_overrides cannot be in the future" in str(
        error
    )


def test_a_zone_cannot_be_added_to_a_stored_profile(world: World) -> None:
    with connect(world.env) as connection:
        profile = Rows(connection, world).profile(world.project)
    for env in (world.env, world.app):
        for repo in (world.repo, world.second_repo):
            error = error_of_action(
                env,
                lambda c, r=repo: Rows(c, world).zone(world.project, profile, r),
            )
            assert error.sqlstate == "P0001"
            assert "together with its risk profile" in str(error)
    # Neither a savepoint nor work done earlier in the transaction hides that.
    with connect(world.app, autocommit=False) as connection:
        rows = Rows(connection, world)
        rows.evaluation(world.project, world.repo)
        with (
            pytest.raises(psycopg.errors.RaiseException, match="together with"),
            connection.transaction(),
        ):
            rows.zone(world.project, profile, world.repo)


def test_a_profile_and_its_zones_can_be_written_across_savepoints(
    world: World,
) -> None:
    with connect(world.app, autocommit=False) as connection:
        rows = Rows(connection, world)
        # A statement first, so each block below is a savepoint and not the
        # transaction itself.
        rows.evaluation(world.project, world.repo)
        with connection.transaction():
            profile = rows.profile(world.project)
            rows.zone(world.project, profile, world.repo, position=0)
        rows.zone(world.project, profile, world.repo, position=1)
        with connection.transaction(), connection.transaction():
            rows.zone(world.project, profile, world.repo, position=2)
        connection.commit()
    assert scalar(world.env, "SELECT count(*) FROM path_zone_overrides") == 3


def test_a_zone_cannot_join_a_profile_another_transaction_just_committed(
    world: World,
) -> None:
    """The writer's own transaction is older than the profile's here."""
    with connect(world.app, autocommit=False) as connection:
        rows = Rows(connection, world)
        rows.evaluation(world.project, world.repo)
        with connect(world.app) as other:
            profile = Rows(other, world).profile(world.project)
        with pytest.raises(psycopg.errors.RaiseException, match="together with"):
            rows.zone(world.project, profile, world.repo)


# --- pr_risk_evaluations -------------------------------------------------------------

GOOD_SHAS = (SHA1, SHA256, "0123456789abcdef" * 2 + "01234567", "f" * 64)
BAD_SHAS = (
    "A" * 40,
    "A" * 64,
    "a" * 39 + "G",
    "a" * 39,
    "a" * 41,
    "a" * 63,
    "a" * 65,
    "",
    "a" * 40 + "\n",
    "a" * 64 + "\n",
    " " + "a" * 39,
    "a" * 20 + "-" + "a" * 19,
    "a" * 40 + "a" * 24 + "a" * 10,
)


def _sha_rows(world: World) -> dict[tuple[str, str], Callable[[Rows, str], str]]:
    """For each SHA column, a function that inserts a row holding the given value."""
    state: dict[str, str] = {}

    def prepare(rows: Rows) -> tuple[str, str]:
        if not state:
            state["evaluation"] = rows.evaluation(world.project, world.repo)
            state["decision"] = rows.decision(world.project)
        return state["evaluation"], state["decision"]

    def evaluation(column: str) -> Callable[[Rows, str], str]:
        return lambda r, v: r.evaluation(world.project, world.repo, **{column: v})

    def checkpoint(r: Rows, value: str) -> str:
        return r.checkpoint(world.project, world.repo, last_human_reviewed_sha=value)

    def symbol(r: Rows, value: str) -> str:
        evaluation_id, _ = prepare(r)
        return r.symbol(
            world.project,
            world.repo,
            evaluation_id,
            introduced_sha=value,
            symbol=f"s{len(value)}{value[:2]}{time.monotonic_ns()}",
        )

    return {
        ("pr_risk_evaluations", "base_sha"): evaluation("base_sha"),
        ("pr_risk_evaluations", "head_sha"): evaluation("head_sha"),
        ("module_review_checkpoints", "last_human_reviewed_sha"): checkpoint,
        ("dormant_symbol_registry", "introduced_sha"): symbol,
    }


def test_every_git_sha_column_takes_lowercase_sha1_and_sha256_names(
    world: World,
) -> None:
    inserters = _sha_rows(world)
    assert {table for table, _ in inserters} == {
        "pr_risk_evaluations",
        "module_review_checkpoints",
        "dormant_symbol_registry",
    }
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        for (table, _column), insert_row in inserters.items():
            for value in GOOD_SHAS:
                insert_row(rows, value)
            assert scalar(world.env, f"SELECT count(*) FROM {table}") >= len(GOOD_SHAS)
    for (table, column), insert_row in inserters.items():
        for value in BAD_SHAS:
            error = error_of_action(
                world.env, lambda c, f=insert_row, v=value: f(Rows(c, world), v)
            )
            assert check_name(error) == f"ck_{table}_{column}_format", (column, value)


def test_a_sha_check_is_the_pattern_of_the_models() -> None:
    for table, column in (
        ("pr_risk_evaluations", "base_sha"),
        ("pr_risk_evaluations", "head_sha"),
        ("module_review_checkpoints", "last_human_reviewed_sha"),
        ("dormant_symbol_registry", "introduced_sha"),
    ):
        checks = {
            str(constraint.sqltext)
            for constraint in _meta(table).constraints
            if isinstance(constraint, CheckConstraint)
            and constraint.name == f"ck_{table}_{column}_format"
        }
        assert checks == {f"{column} ~ '{risk.GIT_SHA_PATTERN}'"}


def test_an_evaluation_needs_its_rule_version_and_a_verdict(world: World) -> None:
    error = _raises(
        world,
        lambda r: r.evaluation(world.project, world.repo, verdict_rule_version=None),
    )
    assert isinstance(error, psycopg.errors.NotNullViolation)
    assert error.diag.column_name == "verdict_rule_version"
    for column in ("verdict_rule_version", "verdict", "change_stratum"):
        for blank in ("", "  "):
            _rejected_by(
                world,
                lambda r, c=column, b=blank: r.evaluation(
                    world.project, world.repo, **{c: b}
                ),
                f"ck_pr_risk_evaluations_{column}_not_blank",
            )
    _rejected_by(
        world,
        lambda r: r.evaluation(world.project, world.repo, pr_number=0),
        "ck_pr_risk_evaluations_pr_number_positive",
    )
    for value in (NO_ITEMS, "text"):
        _rejected_by(
            world,
            lambda r, v=value: r.evaluation(
                world.project, world.repo, stage_facts=Jsonb(v)
            ),
            "ck_pr_risk_evaluations_stage_facts_is_object",
        )


def test_an_evaluation_stays_within_its_project(world: World) -> None:
    error = _raises(world, lambda r: r.evaluation(world.project, world.other_repo))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_pr_risk_evaluations_project_id_repo_binding_id_repo_bindings"
    )
    error = _raises(
        world,
        lambda r: r.evaluation(
            world.project, world.repo, lineage_root_id=world.other_task
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_pr_risk_evaluations_project_id_lineage_root_id_tasks"
    )
    # A task of the project that is no root has a root of its own.
    with connect(world.env) as connection:
        child = make_id("task")
        _put(
            connection,
            "tasks",
            {
                "id": child,
                "owner_id": world.owner,
                "project_id": world.project,
                "title": "t",
                "task_origin": "operator",
                "workflow_profile": "full",
                "parent_task_id": world.task,
                "lineage_root_id": world.task,
            },
        )
    error = _raises(
        world,
        lambda r: r.evaluation(world.project, world.repo, lineage_root_id=child),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_pr_risk_evaluations_project_id_lineage_root_id_tasks"
    )
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.evaluation(world.project, world.repo, lineage_root_id=world.task)
        rows.evaluation(world.project, world.repo)


def test_evaluations_are_append_only_and_the_app_role_records_them(
    world: World,
) -> None:
    with connect(world.app) as connection:
        Rows(connection, world).evaluation(world.project, world.repo)
    assert_append_only(world.env, world.app, "pr_risk_evaluations", "verdict")


def test_the_evaluation_lookup_index_exists(migrated_db: DbEnv) -> None:
    definition = scalar(
        migrated_db.owner,
        "SELECT indexdef FROM pg_indexes WHERE indexname ="
        " 'ix_pr_risk_evaluations_repo_binding_id_pr_number_evaluated_at'",
    )
    assert "(repo_binding_id, pr_number, evaluated_at)" in definition


# --- module_review_checkpoints -------------------------------------------------------


def test_a_checkpoint_needs_a_decision_and_a_user(world: World) -> None:
    with connect(world.env) as connection:
        decision = Rows(connection, world).decision(world.project)
    for column in ("review_decision_id", "reviewed_by_user_id"):
        error = _raises(
            world,
            lambda r, c=column: r.checkpoint(
                world.project, world.repo, decision, **{c: None}
            ),
        )
        assert isinstance(error, psycopg.errors.NotNullViolation), column
        assert error.diag.column_name == column


def _checkpoint_rejected(world: World, decision: str, **columns: object) -> None:
    error = _raises(
        world,
        lambda r: r.checkpoint(world.project, world.repo, decision, **columns),
    )
    assert error.sqlstate == "P0001", error
    assert "attribution rule" in str(error)


def test_a_checkpoint_cites_only_a_human_module_review_approval(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        arbitration = rows.decision(world.project, decision_kind="task_arbitration")
        virtual = rows.decision(
            world.project, actor_kind="virtual_developer", actor_user_id=None
        )
        system = rows.decision(world.project, actor_kind="system", actor_user_id=None)
        other_user = rows.decision(world.project, actor_user_id=world.other_human)
        other_project = rows.decision(world.other_project)
        global_decision = rows.decision(None)
        rejected = rows.decision(world.project, outcome="reject")
        good = rows.decision(world.project)
    for decision in (arbitration, virtual, system, other_user, rejected):
        _checkpoint_rejected(world, decision)
    # A decision of another project, or a global one, is no review of this project.
    _checkpoint_rejected(world, other_project)
    _checkpoint_rejected(world, global_decision)
    # The user must be the one who decided.
    _checkpoint_rejected(world, good, reviewed_by_user_id=world.other_human)
    with connect(world.app) as connection:
        Rows(connection, world).checkpoint(world.project, world.repo, good)
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 1


def test_a_checkpoint_cannot_cite_a_missing_decision(world: World) -> None:
    error = _raises(
        world,
        lambda r: r.checkpoint(world.project, world.repo, make_id("decision")),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert "must exist first" in str(error)


def test_a_decision_written_by_the_same_statement_is_held_to_the_same_rule(
    world: World,
) -> None:
    """A data-modifying CTE that writes the decision does not bypass the trigger."""

    def checkpoint_with_new_decision(
        kind: str, actor_kind: str, user: str | None
    ) -> Callable[["psycopg.Connection[Any]"], object]:
        def run(c: "psycopg.Connection[Any]") -> object:
            return run_sql(
                c,
                "WITH d AS (INSERT INTO decisions (id, owner_id, project_id,"
                " decision_kind, subject_type, subject_id, outcome, reason,"
                " actor_kind, actor_user_id, surface) VALUES (%s, %s, %s, %s,"
                " 'repo_bindings', %s, 'accept', 'r', %s, %s, 'ui') RETURNING id)"
                " INSERT INTO module_review_checkpoints (id, owner_id, project_id,"
                " repo_binding_id, module_path, last_human_reviewed_sha,"
                " reviewed_by_user_id, review_decision_id) SELECT %s, %s, %s, %s,"
                " 'm', %s, %s, d.id FROM d",
                (
                    make_id("decision"),
                    world.owner,
                    world.project,
                    kind,
                    world.repo,
                    actor_kind,
                    user,
                    make_id("chkpt"),
                    world.owner,
                    world.project,
                    world.repo,
                    SHA1,
                    world.human,
                ),
            )

        return run

    error = error_of_action(
        world.env,
        checkpoint_with_new_decision("task_arbitration", "virtual_developer", None),
    )
    assert error.sqlstate == "P0001"
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 0
    assert scalar(world.env, "SELECT count(*) FROM decisions") == 0
    with connect(world.app) as connection:
        checkpoint_with_new_decision("module_review_approval", "human", world.human)(
            connection
        )
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 1


def test_every_row_of_a_multi_row_checkpoint_insert_is_checked(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        good = rows.decision(world.project)
        other_good = rows.decision(world.project)
        bad = rows.decision(world.project, decision_kind="task_arbitration")

    def insert_two(
        second: str, first: str = good
    ) -> Callable[["psycopg.Connection[Any]"], object]:
        def run(c: "psycopg.Connection[Any]") -> object:
            return run_sql(
                c,
                "INSERT INTO module_review_checkpoints (id, owner_id, project_id,"
                " repo_binding_id, module_path, last_human_reviewed_sha,"
                " reviewed_by_user_id, review_decision_id) VALUES"
                " (%s, %s, %s, %s, 'a', %s, %s, %s), (%s, %s, %s, %s, 'b', %s, %s, %s)",
                (
                    make_id("chkpt"),
                    world.owner,
                    world.project,
                    world.repo,
                    SHA1,
                    world.human,
                    first,
                    make_id("chkpt"),
                    world.owner,
                    world.project,
                    world.repo,
                    SHA1,
                    world.human,
                    second,
                ),
            )

        return run

    error = error_of_action(world.env, insert_two(bad))
    assert error.sqlstate == "P0001"
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 0
    # One approval backs one checkpoint, also within a single statement.
    error = error_of_action(world.env, insert_two(good))
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert (
        error.diag.constraint_name == "uq_module_review_checkpoints_review_decision_id"
    )
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 0
    with connect(world.env) as connection:
        insert_two(other_good)(connection)
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 2


def test_one_approval_backs_one_checkpoint(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        decision = rows.decision(world.project)
        rows.checkpoint(world.project, world.repo, decision)
    for module in ("src/a", "src/other"):
        for env in (world.env, world.app):
            error = error_of_action(
                env,
                lambda c, m=module: Rows(c, world).checkpoint(
                    world.project, world.repo, decision, module_path=m
                ),
            )
            assert isinstance(error, psycopg.errors.UniqueViolation)
            assert (
                error.diag.constraint_name
                == "uq_module_review_checkpoints_review_decision_id"
            )
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 1


def test_a_checkpoint_cannot_be_dated_ahead_of_its_insert(world: World) -> None:
    future = datetime.now(UTC) + timedelta(hours=1)
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: Rows(c, world).checkpoint(
                world.project, world.repo, reviewed_at=future
            ),
        )
        assert error.sqlstate == "P0001"
        assert (
            "a time recorded in module_review_checkpoints cannot be in the future"
            in str(error)
        )
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 0
    with connect(world.app) as connection:
        Rows(connection, world).checkpoint(world.project, world.repo)


def test_a_purge_of_the_cited_decision_during_an_insert_fails_the_insert(
    world: World,
) -> None:
    with connect(world.env) as connection:
        decision = Rows(connection, world).decision(world.project)

    def hold(holder: "psycopg.Connection[Any]") -> None:
        run_sql(holder, "SELECT set_config('agent_director.purge', 'on', true)")
        run_sql(holder, "DELETE FROM decisions WHERE id = %s", (decision,))

    error = race(
        world.env,
        hold,
        lambda other: Rows(other, world).checkpoint(
            world.project, world.repo, decision
        ),
        blocked_env=world.app,
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_module_review_checkpoints_project_id_review_decision_id_decisions"
    )
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 0


def test_a_checkpoint_blocks_the_delete_of_its_decision(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        decision = rows.decision(world.project)
        rows.checkpoint(world.project, world.repo, decision)
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, "SELECT set_config('agent_director.purge', 'on', true)")
        with pytest.raises(psycopg.errors.RestrictViolation):
            run_sql(connection, "DELETE FROM decisions WHERE id = %s", (decision,))


def test_checkpoints_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.checkpoint(world.project, world.repo, rows.decision(world.project))
    assert_append_only(world.env, world.app, "module_review_checkpoints", "module_path")


def test_the_current_checkpoint_of_a_module_is_its_latest(world: World) -> None:
    older, newer = NOW - timedelta(days=5), NOW - timedelta(days=1)
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.checkpoint(
            world.project,
            world.repo,
            id=_fixed_id("chkpt", 9),
            reviewed_at=older,
            last_human_reviewed_sha="1" * 40,
        )
        rows.checkpoint(
            world.project,
            world.repo,
            id=_fixed_id("chkpt", 1),
            reviewed_at=newer,
            last_human_reviewed_sha="2" * 40,
        )
        # Another module and another repository keep their own current row.
        rows.checkpoint(
            world.project, world.repo, module_path="src/b", reviewed_at=older
        )
        rows.checkpoint(world.project, world.second_repo, reviewed_at=older)
    shas = {(repo, module): sha for repo, module, sha in _current(world)}
    assert shas[(world.repo, "src/a")] == "2" * 40
    assert len(shas) == 3
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 4


def _current(world: World) -> list[tuple[str, str, str]]:
    with connect(world.env) as connection:
        return [
            (row[0], row[1], row[2])
            for row in run_sql(
                connection,
                "SELECT repo_binding_id, module_path, last_human_reviewed_sha"
                " FROM current_module_review_checkpoints",
            ).fetchall()
        ]


def test_a_tie_on_the_review_time_is_broken_by_the_id_bytewise(world: World) -> None:
    stamp = NOW - timedelta(days=2)
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        for number, sha in ((1, "1" * 40), (3, "3" * 40), (2, "2" * 40)):
            rows.checkpoint(
                world.project,
                world.repo,
                id=_fixed_id("chkpt", number),
                reviewed_at=stamp,
                last_human_reviewed_sha=sha,
            )
    assert [row[2] for row in _current(world)] == ["3" * 40]


# --- dormant_symbol_registry ---------------------------------------------------------


@dataclass
class SymbolWorld:
    """An evaluation and checkpoints a symbol can be introduced by and cleared with."""

    evaluation: str
    checkpoint: str
    other_module: str
    other_repo: str


@pytest.fixture
def symbols(world: World) -> SymbolWorld:
    """``checkpoint`` reviews ``src/a`` of the repo; ``other_module`` reviews another
    module of it; ``other_repo`` reviews ``src/a`` of the second repository."""
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        return SymbolWorld(
            rows.evaluation(world.project, world.repo),
            rows.checkpoint(world.project, world.repo),
            rows.checkpoint(world.project, world.repo, module_path="src/other"),
            rows.checkpoint(world.project, world.second_repo),
        )


def test_only_one_symbol_row_is_active_per_module_symbol(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        first = rows.symbol(world.project, world.repo, symbols.evaluation)
        # Another module, another repository and another symbol are independent.
        rows.symbol(
            world.project, world.repo, symbols.evaluation, module_path="src/other"
        )
        elsewhere = rows.evaluation(world.project, world.second_repo)
        rows.symbol(world.project, world.second_repo, elsewhere, symbol="make")
        rows.symbol(world.project, world.repo, symbols.evaluation, symbol="other")
    error = _raises(
        world, lambda r: r.symbol(world.project, world.repo, symbols.evaluation)
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == "uq_dormant_symbol_registry_active_symbol"
    # Once cleared, the symbol can be introduced again.
    with connect(world.app) as connection:
        run_sql(
            connection,
            "UPDATE dormant_symbol_registry SET cleared_by_checkpoint_id = %s,"
            " cleared_at = now() WHERE id = %s",
            (symbols.checkpoint, first),
        )
    with connect(world.env) as connection:
        Rows(connection, world).symbol(world.project, world.repo, symbols.evaluation)


def _clear(
    symbol: str, checkpoint: str | None, at: str = "now()"
) -> Callable[["psycopg.Connection[Any]"], object]:
    def run(connection: "psycopg.Connection[Any]") -> object:
        return run_sql(
            connection,
            f"UPDATE dormant_symbol_registry SET cleared_by_checkpoint_id = %s,"
            f" cleared_at = {at} WHERE id = %s",
            (checkpoint, symbol),
        )

    return run


def test_a_symbol_is_cleared_once_by_a_checkpoint_of_its_module(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        symbol = Rows(connection, world).symbol(
            world.project, world.repo, symbols.evaluation
        )
    with connect(world.app) as connection:
        _clear(symbol, symbols.checkpoint)(connection)
    assert (
        scalar(
            world.env,
            f"SELECT cleared_by_checkpoint_id FROM dormant_symbol_registry WHERE id = '{symbol}'",
        )
        == symbols.checkpoint
    )
    for env in (world.app, world.env):
        error = error_of_action(env, _clear(symbol, symbols.checkpoint))
        assert error.sqlstate == "P0001"
        error = error_of_action(env, _clear(symbol, symbols.other_module))
        assert error.sqlstate == "P0001"
        error = error_of_action(env, _clear(symbol, None, "NULL"))
        assert error.sqlstate == "P0001"


def test_a_symbol_cannot_be_cleared_by_a_review_of_another_module(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        symbol = Rows(connection, world).symbol(
            world.project, world.repo, symbols.evaluation
        )
    for checkpoint in (symbols.other_module, symbols.other_repo):
        error = error_of_action(world.app, _clear(symbol, checkpoint))
        assert isinstance(error, psycopg.errors.ForeignKeyViolation), checkpoint
        assert error.diag.constraint_name == _pg_name(
            "fk_dormant_symbol_registry_repo_binding_id_module_path"
            "_cleared_by_checkpoint_id_module_review_checkpoints"
        )
    assert (
        scalar(
            world.env,
            f"SELECT cleared_at IS NULL FROM dormant_symbol_registry WHERE id = '{symbol}'",
        )
        is True
    )


def test_the_clearing_columns_go_together(world: World, symbols: SymbolWorld) -> None:
    _rejected_by(
        world,
        lambda r: r.symbol(
            world.project, world.repo, symbols.evaluation, cleared_at=NOW
        ),
        "ck_dormant_symbol_registry_cleared_at_matches_checkpoint",
    )
    _rejected_by(
        world,
        lambda r: r.symbol(
            world.project,
            world.repo,
            symbols.evaluation,
            cleared_by_checkpoint_id=symbols.checkpoint,
        ),
        "ck_dormant_symbol_registry_cleared_at_matches_checkpoint",
    )
    with connect(world.env) as connection:
        Rows(connection, world).symbol(
            world.project,
            world.repo,
            symbols.evaluation,
            cleared_by_checkpoint_id=symbols.checkpoint,
            cleared_at=NOW,
        )


def test_nothing_but_the_clearing_of_a_symbol_can_change(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        symbol = Rows(connection, world).symbol(
            world.project, world.repo, symbols.evaluation
        )
    for column, value in (
        ("symbol", "renamed"),
        ("module_path", "src/z"),
        ("introduced_sha", "c" * 40),
    ):
        with (
            connect(world.app) as connection,
            pytest.raises(psycopg.errors.InsufficientPrivilege),
        ):
            run_sql(
                connection,
                f"UPDATE dormant_symbol_registry SET {column} = %s WHERE id = %s",
                (value, symbol),
            )
        error = error_of_action(
            world.env,
            lambda c, k=column, v=value: run_sql(
                c,
                f"UPDATE dormant_symbol_registry SET {k} = %s WHERE id = %s",
                (v, symbol),
            ),
        )
        assert error.sqlstate == "P0001", column
    # Clearing together with an edit is refused too.
    error = error_of_action(
        world.env,
        lambda c: run_sql(
            c,
            "UPDATE dormant_symbol_registry SET cleared_by_checkpoint_id = %s,"
            " cleared_at = now(), symbol = 'renamed' WHERE id = %s",
            (symbols.checkpoint, symbol),
        ),
    )
    assert error.sqlstate == "P0001"
    for env in (world.app, world.env):
        for statement in (
            "DELETE FROM dormant_symbol_registry",
            "TRUNCATE dormant_symbol_registry",
        ):
            error = error_of_action(env, lambda c, s=statement: run_sql(c, s))
            if env is world.app:
                assert isinstance(error, psycopg.errors.InsufficientPrivilege)
            else:
                assert error.sqlstate == "P0001"
    assert scalar(world.env, "SELECT count(*) FROM dormant_symbol_registry") == 1


def test_two_concurrent_clearings_of_one_symbol_clear_it_once(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        symbol = Rows(connection, world).symbol(
            world.project, world.repo, symbols.evaluation
        )
        second = Rows(connection, world).checkpoint(
            world.project, world.repo, Rows(connection, world).decision(world.project)
        )
    error = race(
        world.app,
        _clear(symbol, symbols.checkpoint),
        _clear(symbol, second),
    )
    assert error is not None
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            world.env,
            f"SELECT cleared_by_checkpoint_id FROM dormant_symbol_registry WHERE id = '{symbol}'",
        )
        == symbols.checkpoint
    )


def test_two_concurrent_introductions_of_one_symbol_keep_one_active_row(
    world: World, symbols: SymbolWorld
) -> None:
    error = race(
        world.app,
        lambda holder: Rows(holder, world).symbol(
            world.project, world.repo, symbols.evaluation
        ),
        lambda other: Rows(other, world).symbol(
            world.project, world.repo, symbols.evaluation
        ),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == "uq_dormant_symbol_registry_active_symbol"
    assert scalar(world.env, "SELECT count(*) FROM dormant_symbol_registry") == 1


def test_a_symbol_cites_an_evaluation_of_its_own_project_and_repository(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        foreign = rows.evaluation(world.other_project, world.other_repo)
        sibling = rows.evaluation(world.project, world.second_repo)
    for evaluation in (foreign, sibling):
        error = _raises(
            world, lambda r, e=evaluation: r.symbol(world.project, world.repo, e)
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation)
        assert error.diag.constraint_name == _pg_name(
            "fk_dormant_symbol_registry_project_id_repo_binding_id"
            "_introduced_evaluation_id_pr_risk_evaluations"
        )


def test_a_symbol_row_is_never_deleted_and_the_app_role_can_record_one(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.app) as connection:
        Rows(connection, world).symbol(world.project, world.repo, symbols.evaluation)
    assert (
        scalar(
            world.env,
            "SELECT has_table_privilege('platform_app', 'public.dormant_symbol_registry', 'DELETE')",
        )
        is False
    )


# --- pr_operator_grades and pr_grade_outcomes ----------------------------------------


def test_a_review_in_future_grade_carries_a_severity_and_a_miss_tag(
    world: World,
) -> None:
    with connect(world.env) as connection:
        evaluation = Rows(connection, world).evaluation(world.project, world.repo)
    # PostgreSQL checks the CHECK constraints in name order, so with neither
    # column set the miss-tag constraint is the one reported.
    for columns, constraint in (
        (NO_FACTS, "ck_pr_operator_grades_miss_tag_matches_verdict"),
        (
            {"severity": "tweak"},
            "ck_pr_operator_grades_miss_tag_matches_verdict",
        ),
        (
            {"miss_tag": "config_risk"},
            "ck_pr_operator_grades_severity_matches_verdict",
        ),
    ):
        _rejected_by(
            world,
            lambda r, c=columns: r.grade(
                world.project, evaluation, verdict="REVIEW_IN_FUTURE", **c
            ),
            constraint,
        )
    for verdict in ("ALLOW_IN_FUTURE", "ASK_AGAIN"):
        _rejected_by(
            world,
            lambda r, v=verdict: r.grade(
                world.project, evaluation, verdict=v, severity="tweak"
            ),
            "ck_pr_operator_grades_severity_matches_verdict",
        )
        _rejected_by(
            world,
            lambda r, v=verdict: r.grade(
                world.project, evaluation, verdict=v, miss_tag="subtle_bug"
            ),
            "ck_pr_operator_grades_miss_tag_matches_verdict",
        )
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        for verdict in ("ALLOW_IN_FUTURE", "ASK_AGAIN"):
            rows.grade(world.project, _evaluated(rows), verdict=verdict)
        rows.grade(
            world.project,
            evaluation,
            verdict="REVIEW_IN_FUTURE",
            severity="reversible_bug",
            miss_tag="trust_boundary_miss",
        )


def test_a_grade_needs_a_human_grader_and_a_valid_vocabulary(world: World) -> None:
    with connect(world.env) as connection:
        evaluation = Rows(connection, world).evaluation(world.project, world.repo)
    error = _raises(
        world, lambda r: r.grade(world.project, evaluation, grader_user_id=None)
    )
    assert isinstance(error, psycopg.errors.NotNullViolation)
    assert error.diag.column_name == "grader_user_id"
    error = _raises(
        world,
        lambda r: r.grade(world.project, evaluation, grader_user_id=make_id("user")),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    for columns, constraint in (
        ({"verdict": "MAYBE"}, "ck_pr_operator_grades_verdict_values"),
        (
            {
                "verdict": "REVIEW_IN_FUTURE",
                "severity": "bad",
                "miss_tag": "config_risk",
            },
            "ck_pr_operator_grades_severity_values",
        ),
        (
            {"verdict": "REVIEW_IN_FUTURE", "severity": "tweak", "miss_tag": "bad"},
            "ck_pr_operator_grades_miss_tag_values",
        ),
    ):
        _rejected_by(
            world,
            lambda r, c=columns: r.grade(world.project, evaluation, **c),
            constraint,
        )


def test_a_person_grades_an_evaluation_natively_once(world: World) -> None:
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        evaluation = _evaluated(rows)
        rows.grade(world.project, evaluation)
        # Another person, and another evaluation, are independent.
        rows.grade(world.project, evaluation, grader_user_id=world.other_human)
        rows.grade(world.project, _evaluated(rows))
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: Rows(c, world).grade(
                world.project, evaluation, verdict="ASK_AGAIN"
            ),
        )
        assert isinstance(error, psycopg.errors.UniqueViolation)
        assert error.diag.constraint_name == "uq_pr_operator_grades_native_original"
    # Imported grades are history: they neither count nor stand in the way.
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        for _ in range(2):
            rows.grade(world.project, evaluation, **_imported())


def test_two_people_at_once_grade_once_each_and_one_person_only_once(
    world: World,
) -> None:
    with connect(world.env) as connection:
        evaluation = _evaluated(Rows(connection, world))
    error = race(
        world.app,
        lambda holder: Rows(holder, world).grade(world.project, evaluation),
        lambda other: Rows(other, world).grade(world.project, evaluation),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert scalar(world.env, "SELECT count(*) FROM pr_operator_grades") == 1


def test_a_grade_is_replaced_by_its_own_grader_once(world: World) -> None:
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        evaluation = _evaluated(rows)
        first = rows.grade(world.project, evaluation)
        elsewhere = rows.grade(world.project, _evaluated(rows))
    foreign_key = _pg_name(
        "fk_pr_operator_grades_project_id_evaluation_id_grader_user_id_origin"
        "_replaces_grade_id_pr_operator_grades"
    )
    # Another grader, a grade of another evaluation, one that does not exist and,
    # for an imported row, a native grade.
    cases: tuple[tuple[str, dict[str, object]], ...] = (
        (first, {"grader_user_id": world.other_human}),
        (elsewhere, {}),
        (make_id("grade"), {}),
        (first, _imported()),
    )
    for replaced, columns in cases:
        error = _raises(
            world,
            lambda r, g=replaced, c=columns: r.grade(
                world.project, evaluation, replaces_grade_id=g, **c
            ),
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation), columns
        assert error.diag.constraint_name == foreign_key
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        second = rows.grade(world.project, evaluation, replaces_grade_id=first)
    error = _raises(
        world, lambda r: r.grade(world.project, evaluation, replaces_grade_id=first)
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == "uq_pr_operator_grades_replaces_grade_id"
    # The replacement is itself corrected the same way.
    with connect(world.app) as connection:
        Rows(connection, world).grade(
            world.project, evaluation, replaces_grade_id=second
        )
    itself = make_id("grade")
    _rejected_by(
        world,
        lambda r: r.grade(
            world.project, evaluation, id=itself, replaces_grade_id=itself
        ),
        "ck_pr_operator_grades_replaces_is_not_self",
    )


def test_a_native_grade_cannot_replace_an_imported_one(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        evaluation = _evaluated(rows)
        imported = rows.grade(world.project, evaluation, **_imported())
        latest = rows.grade(
            world.project, evaluation, replaces_grade_id=imported, **_imported()
        )
    error = _raises(
        world,
        lambda r: r.grade(world.project, evaluation, replaces_grade_id=latest),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_two_grades_of_one_insert_cannot_replace_each_other(world: World) -> None:
    with connect(world.env) as connection:
        evaluation = _evaluated(Rows(connection, world))
    first, second = make_id("grade"), make_id("grade")
    row = "(%s, %s, %s, %s, 'ASK_AGAIN', %s, %s)"
    parameters: list[object] = []
    for identifier, replaced in ((first, second), (second, first)):
        parameters += [
            identifier,
            world.owner,
            world.project,
            evaluation,
            world.human,
            replaced,
        ]
    error = error_of_action(
        world.app,
        lambda c: run_sql(
            c,
            "INSERT INTO pr_operator_grades (id, owner_id, project_id, evaluation_id,"
            f" verdict, grader_user_id, replaces_grade_id) VALUES {row}, {row}",
            parameters,
        ),
    )
    assert error.sqlstate == "23503"
    assert "must exist first" in str(error)


def test_a_replaced_grade_no_longer_counts_and_its_replacement_matures_anew(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        young, old = _evaluated(rows), _evaluated(rows)
        replaced = _grade_at(rows, world.project, young, 90)
        _grade_at(rows, world.project, young, 10, replaces_grade_id=replaced)
        corrected = _grade_at(rows, world.project, old, 90, verdict="ASK_AGAIN")
        current = _grade_at(rows, world.project, old, 70, replaces_grade_id=corrected)
    assert _losses(world) == {current: Decimal("0.0")}
    assert scalar(world.env, "SELECT id FROM matured_pr_operator_grades") == current


def test_a_correction_does_not_shed_an_outcome_seen_after_the_first_grade(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        evaluation = _evaluated(rows)
        first = _grade_at(rows, world.project, evaluation, 90)
        rows.outcome(world.project, first)
        current = _grade_at(
            rows, world.project, evaluation, 70, replaces_grade_id=first
        )
        # Another grader's grade has no outcome of its own.
        other = _grade_at(
            rows, world.project, evaluation, 70, grader_user_id=world.other_human
        )
    assert _losses(world) == {current: Decimal("1.0"), other: Decimal("0.0")}


def test_a_grade_stays_within_the_project_of_its_evaluation(world: World) -> None:
    with connect(world.env) as connection:
        foreign = Rows(connection, world).evaluation(
            world.other_project, world.other_repo
        )
    error = _raises(world, lambda r: r.grade(world.project, foreign))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_grades_and_outcomes_are_append_only(world: World) -> None:
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        grade = rows.grade(world.project, rows.evaluation(world.project, world.repo))
        rows.outcome(world.project, grade)
    assert_append_only(world.env, world.app, "pr_operator_grades", "verdict")
    assert_append_only(world.env, world.app, "pr_grade_outcomes", "outcome")


def test_an_outcome_needs_a_known_kind_and_evidence_in_its_own_project(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        grade = rows.grade(world.project, rows.evaluation(world.project, world.repo))
    _rejected_by(
        world,
        lambda r: r.outcome(world.project, grade, outcome="rollback"),
        "ck_pr_grade_outcomes_outcome_values",
    )
    for blank in ("", "  "):
        _rejected_by(
            world,
            lambda r, b=blank: r.outcome(world.project, grade, evidence_ref=b),
            "ck_pr_grade_outcomes_evidence_ref_not_blank",
        )
    error = _raises(world, lambda r: r.outcome(world.other_project, grade))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        for outcome in ("revert", "incident"):
            rows.outcome(world.project, grade, outcome=outcome)


def test_outcome_evidence_never_carries_credentials() -> None:
    userinfo = "https://" + "u:p@h/"
    with pytest.raises(RowValidationError) as caught:
        validate_row(PrGradeOutcome, {"evidence_ref": userinfo})
    assert caught.value.column == "evidence_ref"
    assert "u:p" not in str(caught.value)
    row = {"evidence_ref": "https://example.test/incidents/7"}
    assert validate_row(PrGradeOutcome, row) == row


def _grade_at(
    rows: Rows, project: str, evaluation: str, days: float, **columns: object
) -> str:
    """A grade made ``days`` ago.

    A native grade cannot be backdated through the trigger, so it is switched off
    for the (throwaway) database: old native grades exist only after time passes.
    """
    run_sql(
        rows.connection,
        "ALTER TABLE pr_operator_grades DISABLE TRIGGER pr_operator_grades_recent",
    )
    return rows.grade(
        project, evaluation, graded_at=NOW - timedelta(days=days), **columns
    )


def _losses(world: World) -> dict[str, Decimal]:
    with connect(world.env) as connection:
        return {
            row[0]: row[1]
            for row in run_sql(
                connection, "SELECT grade_id, loss FROM pr_grade_losses"
            ).fetchall()
        }


def _evaluated(rows: Rows) -> str:
    """A new evaluation: a person grades one natively only once."""
    return rows.evaluation(rows.world.project, rows.world.repo)


def test_the_loss_of_a_grade_follows_the_mapping(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        cases: dict[str, Decimal] = {}
        cases[_grade_at(rows, world.project, _evaluated(rows), 70)] = Decimal("0.0")
        cases[
            _grade_at(rows, world.project, _evaluated(rows), 70, verdict="ASK_AGAIN")
        ] = Decimal("1.0")
        for severity, loss in (
            ("tweak", "0.1"),
            ("reversible_bug", "0.5"),
            ("severe_or_security", "1.0"),
        ):
            cases[
                _grade_at(
                    rows,
                    world.project,
                    _evaluated(rows),
                    70,
                    verdict="REVIEW_IN_FUTURE",
                    severity=severity,
                    miss_tag="subtle_bug",
                )
            ] = Decimal(loss)
    assert _losses(world) == cases
    assert {severity.value for severity in enums.GradeSeverity} == {
        "tweak",
        "reversible_bug",
        "severe_or_security",
    }


def test_any_outcome_makes_the_loss_of_a_grade_one(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        allowed = _grade_at(rows, world.project, _evaluated(rows), 70)
        tweaked = _grade_at(
            rows,
            world.project,
            _evaluated(rows),
            70,
            verdict="REVIEW_IN_FUTURE",
            severity="tweak",
            miss_tag="config_risk",
        )
        untouched = _grade_at(rows, world.project, _evaluated(rows), 70)
        rows.outcome(world.project, allowed, outcome="revert")
        rows.outcome(world.project, tweaked, outcome="incident")
        rows.outcome(world.project, tweaked, outcome="revert")
    losses = _losses(world)
    assert losses[allowed] == Decimal("1.0")
    assert losses[tweaked] == Decimal("1.0")
    assert losses[untouched] == Decimal("0.0")


def test_only_native_grades_past_the_label_horizon_count(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        old = _grade_at(
            rows, world.project, _evaluated(rows), 61, id=_fixed_id("grade", 1)
        )
        nearly = _grade_at(
            rows, world.project, _evaluated(rows), 59, id=_fixed_id("grade", 2)
        )
        fresh = _grade_at(
            rows, world.project, _evaluated(rows), 1, id=_fixed_id("grade", 3)
        )
        imported = _grade_at(
            rows,
            world.project,
            _evaluated(rows),
            90,
            origin="import",
            import_batch_id=make_id("import"),
        )
    with connect(world.env) as connection:
        matured = {
            row[0]
            for row in run_sql(
                connection, "SELECT id FROM matured_pr_operator_grades"
            ).fetchall()
        }
    assert matured == {old}
    assert not {nearly, fresh, imported} & matured
    # The loss view is built on the matured grades, so it lists the same ones.
    assert set(_losses(world)) == matured


def test_the_label_horizon_does_not_depend_on_the_session_time_zone(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        hour = 1 / 24
        old = _grade_at(rows, world.project, _evaluated(rows), 60 + hour / 2)
        _grade_at(rows, world.project, _evaluated(rows), 60 - hour / 2)

    def in_zone(turn: datetime, end: datetime, offsets: str) -> list[str]:
        """The matured grades seen from a zone whose clock changes at ``turn``."""
        zone = f"{offsets},{turn.timetuple().tm_yday - 1},{end.timetuple().tm_yday - 1}"
        with connect(world.app) as connection:
            run_sql(connection, "SELECT set_config('TimeZone', %s, false)", (zone,))
            shift = run_sql(
                connection,
                "SELECT date_part('timezone', now())"
                " - date_part('timezone', now() - interval '1440 hours')",
            ).fetchone()
            assert shift is not None and abs(shift[0]) == 3600, zone
            return [
                row[0]
                for row in run_sql(
                    connection, "SELECT id FROM matured_pr_operator_grades"
                ).fetchall()
            ]

    # The clock went forward, and in the second zone back, 30 days ago.
    middle, later = NOW - timedelta(days=30), NOW + timedelta(days=60)
    assert in_zone(middle, later, "AAA0BBB") == [old]
    assert in_zone(later, middle, "AAA0BBB") == [old]


def test_an_outcome_evaluation_or_clearing_time_ahead_of_the_clock_is_refused(
    world: World, symbols: SymbolWorld
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        grade = rows.grade(world.project, symbols.evaluation)
        symbol = rows.symbol(world.project, world.repo, symbols.evaluation)
    for ahead in ("2999-01-01T00:00:00+00:00", "infinity"):
        actions: dict[str, tuple[Callable[[Rows], object], ...]] = {
            "pr_grade_outcomes": (
                lambda r, a=ahead: r.outcome(world.project, grade, observed_at=a),
            ),
            "pr_risk_evaluations": (
                lambda r, a=ahead: r.evaluation(
                    world.project, world.repo, evaluated_at=a
                ),
            ),
            "dormant_symbol_registry": (
                lambda r, a=ahead: r.symbol(
                    world.project,
                    world.repo,
                    symbols.evaluation,
                    symbol="other",
                    cleared_at=a,
                    cleared_by_checkpoint_id=symbols.checkpoint,
                ),
                lambda r, a=ahead: run_sql(
                    r.connection,
                    "UPDATE dormant_symbol_registry SET cleared_at = %s,"
                    " cleared_by_checkpoint_id = %s WHERE id = %s",
                    (a, symbols.checkpoint, symbol),
                ),
            ),
        }
        for table, attempts in actions.items():
            for attempt in attempts:
                for env in (world.env, world.app):
                    error = error_of_action(
                        env, lambda c, act=attempt: act(Rows(c, world))
                    )
                    assert error.sqlstate == "P0001", table
                    assert f"a time recorded in {table} cannot be in the future" in str(
                        error
                    )


def test_the_app_role_reads_the_derived_views_and_cannot_change_them(
    world: World,
) -> None:
    for view in RISK_VIEWS:
        with connect(world.app) as connection:
            run_sql(connection, f"SELECT count(*) FROM {view}").fetchone()
        assert scalar(
            world.env,
            f"SELECT 'security_invoker=true' = ANY (reloptions) FROM pg_class WHERE relname = '{view}'",
        ), view
        for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            assert not scalar(
                world.env,
                f"SELECT has_table_privilege('platform_app', 'public.{view}', '{privilege}')",
            ), (view, privilege)


# --- stratum_calibration_state -------------------------------------------------------


def test_a_stratum_starts_in_shadow_with_the_default_sampling(world: World) -> None:
    with connect(world.app) as connection:
        stratum = Rows(connection, world).stratum(world.project, world.repo)
    with connect(world.env) as connection:
        row = run_sql(
            connection,
            "SELECT mode, n_observed, canary_sample_rate, e_process_state, version"
            " FROM stratum_calibration_state WHERE id = %s",
            (stratum,),
        ).fetchone()
    assert row == ("SHADOW", 0, Decimal("0.100"), {}, 1)


def test_the_numeric_bounds_of_a_stratum(world: World) -> None:
    for column, value, constraint in (
        ("alpha", Decimal(0), "ck_stratum_calibration_state_alpha_range"),
        ("alpha", Decimal(1), "ck_stratum_calibration_state_alpha_range"),
        ("alpha", Decimal("-0.1"), "ck_stratum_calibration_state_alpha_range"),
        ("n_min", 0, "ck_stratum_calibration_state_n_min_positive"),
        ("n_observed", -1, "ck_stratum_calibration_state_n_observed_nonnegative"),
        (
            "canary_sample_rate",
            Decimal("1.5"),
            "ck_stratum_calibration_state_canary_sample_rate_range",
        ),
        (
            "canary_sample_rate",
            Decimal("-0.1"),
            "ck_stratum_calibration_state_canary_sample_rate_range",
        ),
        ("zone", " ", "ck_stratum_calibration_state_zone_not_blank"),
        ("author_family", "", "ck_stratum_calibration_state_author_family_not_blank"),
    ):
        _rejected_by(
            world,
            lambda r, c=column, v=value: r.stratum(world.project, world.repo, **{c: v}),
            constraint,
        )
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.stratum(
            world.project,
            world.repo,
            alpha=Decimal("0.0001"),
            canary_sample_rate=Decimal("1.000"),
            zone="a",
        )
        rows.stratum(
            world.project, world.repo, alpha=Decimal("0.9999"), zone="b", n_observed=0
        )


def test_the_autonomy_unit_is_unique(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.stratum(world.project, world.repo)
        rows.stratum(world.project, world.repo, zone="other")
        rows.stratum(world.project, world.repo, change_stratum="structural")
        rows.stratum(world.project, world.repo, author_family="agent-b")
        rows.stratum(world.project, world.second_repo)
    error = _raises(world, lambda r: r.stratum(world.project, world.repo))
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == _pg_name(
        "uq_stratum_calibration_state_repo_binding_id_zone_change_stratum_author_family"
    )


def test_a_graduation_needs_its_times_an_expiry_within_90_days_and_a_decision(
    world: World,
) -> None:
    graduated = _fresh()
    for columns, constraint in (
        (
            {"mode": "GRADUATED_AUTO_MERGE"},
            "ck_stratum_calibration_state_graduated_mode_needs_graduated_at",
        ),
        (
            {"mode": "AUTO_APPROVE_HUMAN_MERGE"},
            "ck_stratum_calibration_state_graduated_mode_needs_graduated_at",
        ),
        # Two constraints fail; PostgreSQL reports the first by name.
        (
            {"graduated_at": graduated},
            "ck_stratum_calibration_state_graduation_has_decision",
        ),
        (
            {"graduation_expires_at": graduated},
            "ck_stratum_calibration_state_graduation_times_together",
        ),
        (
            {
                "graduated_at": graduated,
                "graduation_expires_at": graduated + timedelta(days=10),
            },
            "ck_stratum_calibration_state_graduation_has_decision",
        ),
        (
            {
                "mode": "GRADUATED_AUTO_MERGE",
                "graduated_at": graduated,
                "graduation_expires_at": graduated + timedelta(days=10),
            },
            "ck_stratum_calibration_state_graduation_has_decision",
        ),
    ):
        _rejected_by(
            world,
            lambda r, c=columns: r.stratum(world.project, world.repo, **c),
            constraint,
        )


def test_a_graduation_expires_within_90_days_of_its_start(world: World) -> None:
    graduated = _fresh()
    cases = (
        (graduated + timedelta(days=90), True),
        (graduated + timedelta(days=90, seconds=1), False),
        (graduated + timedelta(days=91), False),
        (graduated, False),
        (graduated - timedelta(days=1), False),
    )
    for number, (expires, accepted) in enumerate(cases):
        with connect(world.env) as connection:
            rows = Rows(connection, world)
            stratum = make_id("stratum")
            _decision, columns = rows.graduation(
                world.project, stratum, graduated=graduated
            )
            columns.update(graduation_expires_at=expires)

            def attempt(
                r: Rows,
                s: str = stratum,
                c: dict[str, object] = columns,
                n: int = number,
            ) -> str:
                return r.stratum(world.project, world.repo, id=s, zone=f"z{n}", **c)

            if accepted:
                attempt(rows)
                continue
        _rejected_by(
            world,
            attempt,
            "ck_stratum_calibration_state_graduation_expiry_within_90_days",
        )


def _stratum_with(
    world: World, decision_columns: dict[str, object]
) -> tuple[str, str, dict[str, object]]:
    """A stratum id, a decision with ``decision_columns`` for it, and the citing columns."""
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        decision, columns = rows.graduation(world.project, stratum, **decision_columns)
    return stratum, decision, columns


def test_a_graduation_cites_only_a_human_acceptance_of_this_stratum(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        other = rows.stratum(world.project, world.repo, zone="other")
    cases: dict[str, dict[str, object]] = {
        "virtual developer": {"actor_kind": "virtual_developer", "actor_user_id": None},
        "system": {"actor_kind": "system", "actor_user_id": None},
        "agent": {"actor_kind": "agent", "actor_user_id": None},
        "rejection": {"outcome": "reject"},
        "another stratum": {"subject_id": other},
        "another table": {"subject_type": "pr_risk_evaluations"},
        "another kind": {"decision_kind": "module_review_approval"},
        "arbitration": {"decision_kind": "task_arbitration"},
    }
    graduated = _fresh()
    for label, columns in cases.items():
        stratum = make_id("stratum")
        with connect(world.env) as connection:
            rows = Rows(connection, world)
            decision = rows.decision(
                world.project,
                **{
                    "decision_kind": "stratum_graduation",
                    "subject_type": "stratum_calibration_state",
                    "subject_id": stratum,
                    "occurred_at": graduated - timedelta(hours=1),
                    **columns,
                },
            )
        error = _raises(
            world,
            lambda r, s=stratum, d=decision: r.stratum(
                world.project,
                world.repo,
                id=s,
                mode="GRADUATED_AUTO_MERGE",
                graduated_at=graduated,
                graduation_expires_at=graduated + timedelta(days=10),
                graduation_decision_id=d,
            ),
        )
        assert error.sqlstate == "P0001", label
        assert "attribution rule" in str(error), label


def _imported() -> dict[str, object]:
    return {"origin": "import", "import_batch_id": make_id("import")}


def test_a_native_graduation_cannot_cite_an_imported_decision(world: World) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        decision, columns = rows.graduation(world.project, stratum, **_imported())
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: Rows(c, world).stratum(
                world.project, world.repo, id=stratum, **columns
            ),
        )
        assert error.sqlstate == "P0001"
        assert (
            "the decision cited by stratum_calibration_state does not satisfy "
            "its attribution rule" in str(error)
        )
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 0
    assert (
        scalar(world.env, f"SELECT origin FROM decisions WHERE id = '{decision}'")
        == "import"
    )


def test_a_native_checkpoint_cannot_cite_an_imported_decision(world: World) -> None:
    with connect(world.env) as connection:
        imported = Rows(connection, world).decision(world.project, **_imported())
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: Rows(c, world).checkpoint(world.project, world.repo, imported),
        )
        assert error.sqlstate == "P0001"
        assert (
            "the decision cited by module_review_checkpoints does not satisfy "
            "its attribution rule" in str(error)
        )
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 0


def test_an_imported_row_may_cite_an_imported_or_a_native_decision(
    world: World,
) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        _, columns = rows.graduation(world.project, stratum, **_imported())
        rows.stratum(world.project, world.repo, id=stratum, **columns, **_imported())
        native = rows.decision(world.project)
        imported = rows.decision(world.project, **_imported())
        rows.checkpoint(world.project, world.repo, imported, **_imported())
        rows.checkpoint(
            world.project, world.repo, native, module_path="src/b", **_imported()
        )
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 1
    assert scalar(world.env, "SELECT count(*) FROM module_review_checkpoints") == 2


def test_a_graduation_stamped_mid_transaction_is_accepted(world: World) -> None:
    """A time taken from ``clock_timestamp()`` after the transaction began is later
    than ``now()`` but not later than the statement, and so is not in the future."""
    with connect(world.env, autocommit=False) as connection:
        rows = Rows(connection, world)
        stratum = rows.stratum(world.project, world.repo)
        connection.commit()
        run_sql(connection, "SELECT pg_sleep(0.5)")
        clock = run_sql(connection, "SELECT clock_timestamp()").fetchone()
        times = run_sql(connection, "SELECT now(), statement_timestamp()").fetchone()
        assert clock is not None and times is not None
        stamped = clock[0]
        assert times[0] < stamped <= times[1]
        _decision, columns = rows.graduation(world.project, stratum, graduated=stamped)
        run_sql(
            connection,
            "UPDATE stratum_calibration_state SET mode = %s, graduated_at = %s, "
            "graduation_expires_at = %s, graduation_decision_id = %s WHERE id = %s",
            (
                columns["mode"],
                columns["graduated_at"],
                columns["graduation_expires_at"],
                columns["graduation_decision_id"],
                stratum,
            ),
        )
        connection.commit()
    assert (
        scalar(
            world.env,
            f"SELECT graduated_at FROM stratum_calibration_state WHERE id = '{stratum}'",
        )
        == stamped
    )


def test_a_graduation_stamped_after_the_statement_is_still_refused(
    world: World,
) -> None:
    with connect(world.env, autocommit=False) as connection:
        rows = Rows(connection, world)
        stratum = rows.stratum(world.project, world.repo)
        connection.commit()
        ahead = datetime.now(UTC) + timedelta(seconds=30)
        _decision, columns = rows.graduation(world.project, stratum, graduated=ahead)
        with pytest.raises(psycopg.errors.RaiseException) as caught:
            run_sql(
                connection,
                "UPDATE stratum_calibration_state SET graduated_at = %s WHERE id = %s",
                (columns["graduated_at"], stratum),
            )
    assert caught.value.sqlstate == "P0001"
    assert (
        "a time recorded in stratum_calibration_state cannot be in the future"
        in str(caught.value)
    )


def test_a_graduation_of_a_stratum_is_accepted_for_the_app_role(world: World) -> None:
    stratum, _, columns = _stratum_with(world, {})
    with connect(world.app) as connection:
        Rows(connection, world).stratum(
            world.project, world.repo, id=stratum, **columns
        )
    assert (
        scalar(
            world.env,
            f"SELECT mode FROM stratum_calibration_state WHERE id = '{stratum}'",
        )
        == "GRADUATED_AUTO_MERGE"
    )


def test_a_graduation_cannot_cite_a_decision_of_another_project_or_a_global_one(
    world: World,
) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        others = [
            rows.decision(
                project,
                decision_kind="stratum_graduation",
                subject_type="stratum_calibration_state",
                subject_id=stratum,
                occurred_at=_fresh() - timedelta(hours=1),
            )
            for project in (world.other_project, None)
        ]
    graduated = _fresh()
    for decision in others:
        error = _raises(
            world,
            lambda r, d=decision: r.stratum(
                world.project,
                world.repo,
                id=stratum,
                mode="GRADUATED_AUTO_MERGE",
                graduated_at=graduated,
                graduation_expires_at=graduated + timedelta(days=10),
                graduation_decision_id=d,
            ),
        )
        assert error.sqlstate == "P0001"


def test_a_graduation_by_update_is_checked_and_a_later_update_is_not_blocked(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        stratum = rows.stratum(world.project, world.repo)
        good, columns = rows.graduation(world.project, stratum)
        bad = rows.decision(
            world.project,
            decision_kind="stratum_graduation",
            subject_type="stratum_calibration_state",
            subject_id=stratum,
            actor_kind="virtual_developer",
            actor_user_id=None,
            occurred_at=_fresh() - timedelta(hours=1),
        )

    def graduate(decision: str) -> Callable[["psycopg.Connection[Any]"], object]:
        def run(connection: "psycopg.Connection[Any]") -> object:
            return run_sql(
                connection,
                "UPDATE stratum_calibration_state SET mode = %s, graduated_at = %s,"
                " graduation_expires_at = %s, graduation_decision_id = %s WHERE id = %s",
                (
                    columns["mode"],
                    columns["graduated_at"],
                    columns["graduation_expires_at"],
                    decision,
                    stratum,
                ),
            )

        return run

    error = error_of_action(world.app, graduate(bad))
    assert error.sqlstate == "P0001"
    with connect(world.app) as connection:
        graduate(good)(connection)
        run_sql(
            connection,
            "UPDATE stratum_calibration_state SET n_observed = n_observed + 1,"
            " breaker_tripped_at = now(), honeypot_frozen_at = now(),"
            " mode = 'SHADOW' WHERE id = %s",
            (stratum,),
        )
    assert (
        scalar(
            world.env,
            f"SELECT n_observed FROM stratum_calibration_state WHERE id = '{stratum}'",
        )
        == 1
    )


def test_every_row_of_a_multi_row_stratum_insert_is_checked(world: World) -> None:
    first, _, first_columns = _stratum_with(world, {})
    second = make_id("stratum")
    with connect(world.env) as connection:
        _, second_columns = Rows(connection, world).graduation(world.project, second)
    cited = (
        "mode",
        "graduated_at",
        "graduation_expires_at",
        "graduation_decision_id",
    )
    row_sql = "(%s, %s, %s, %s, %s, 'c', 'a', 0.1, 5, %s, %s, %s, %s)"

    def insert_pair(
        second_row: Mapping[str, object],
    ) -> Callable[["psycopg.Connection[Any]"], object]:
        def run(c: "psycopg.Connection[Any]") -> object:
            parameters: list[object] = []
            for identifier, zone, row in (
                (first, "m1", first_columns),
                (second, "m2", second_row),
            ):
                parameters += [
                    identifier,
                    world.owner,
                    world.project,
                    world.repo,
                    zone,
                    *(row[column] for column in cited),
                ]
            return run_sql(
                c,
                "INSERT INTO stratum_calibration_state (id, owner_id, project_id,"
                " repo_binding_id, zone, change_stratum, author_family, alpha, n_min,"
                " mode, graduated_at, graduation_expires_at, graduation_decision_id)"
                f" VALUES {row_sql}, {row_sql}",
                parameters,
            )

        return run

    # The second row cites a decision made for the first stratum.
    wrong = {
        **second_columns,
        "graduation_decision_id": first_columns["graduation_decision_id"],
    }
    error = error_of_action(world.env, insert_pair(wrong))
    assert error.sqlstate == "P0001"
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 0
    with connect(world.env) as connection:
        insert_pair(second_columns)(connection)
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 2


def test_a_purge_of_the_graduation_decision_during_an_insert_fails_the_insert(
    world: World,
) -> None:
    stratum, decision, columns = _stratum_with(world, {})

    def hold(holder: "psycopg.Connection[Any]") -> None:
        run_sql(holder, "SELECT set_config('agent_director.purge', 'on', true)")
        run_sql(holder, "DELETE FROM decisions WHERE id = %s", (decision,))

    error = race(
        world.env,
        hold,
        lambda other: Rows(other, world).stratum(
            world.project, world.repo, id=stratum, **columns
        ),
        blocked_env=world.app,
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == _pg_name(
        "fk_stratum_calibration_state_project_id_graduation_decision_id_decisions"
    )
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 0


def test_the_autonomy_unit_and_identity_of_a_stratum_are_immutable(
    world: World,
) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        stratum = rows.stratum(world.project, world.repo)
    for column, value in (
        ("zone", "elsewhere"),
        ("change_stratum", "structural"),
        ("author_family", "agent-z"),
        ("repo_binding_id", world.second_repo),
        ("project_id", world.other_project),
        ("owner_id", make_id("user")),
        ("id", make_id("stratum")),
    ):
        assert_immutable(
            world.env, "stratum_calibration_state", column, "id", stratum, value
        )
        error = error_of_action(
            world.app,
            lambda c, k=column, v=value: run_sql(
                c,
                f"UPDATE stratum_calibration_state SET {k} = %s WHERE id = %s",
                (v, stratum),
            ),
        )
        assert error.sqlstate == "P0001", column


def test_a_stratum_cannot_change_its_origin_to_skip_the_recency_rule(
    world: World,
) -> None:
    with connect(world.env) as connection:
        stratum = Rows(connection, world).stratum(world.project, world.repo)
    for column, value in (
        ("origin", "import"),
        ("import_batch_id", make_id("import")),
        ("imported_at", datetime.now(UTC)),
    ):
        error = error_of_action(
            world.app,
            lambda c, k=column, v=value: run_sql(
                c,
                f"UPDATE stratum_calibration_state SET {k} = %s WHERE id = %s",
                (v, stratum),
            ),
        )
        assert error.sqlstate == "P0001", column
        assert "immutable column of stratum_calibration_state cannot change" in str(
            error
        ), column


def test_the_engine_updates_a_stratum_through_the_orm(world: World) -> None:
    engine = create_sync(world.app)
    try:
        with Session(engine) as session:
            state = StratumCalibrationState(
                owner_id=world.owner,
                project_id=world.project,
                repo_binding_id=world.repo,
                zone="core",
                change_stratum="behavioral",
                author_family="agent-a",
                alpha=Decimal("0.05"),
                n_min=10,
                e_process_state={"wealth": 1.5, "arms": [{"k": 1}]},
            )
            session.add(state)
            session.commit()
            state.n_observed = 4
            state.e_process_state = {"wealth": 2.0}
            session.commit()
            session.refresh(state)
            assert state.version == 2
            assert state.n_observed == 4
            assert state.e_process_state == {"wealth": 2.0}
            state.e_process_state = {"clientSecret": "x"}
            with pytest.raises(RowValidationError):
                session.flush()
    finally:
        engine.dispose()


def test_an_explicit_none_follows_the_json_convention(world: World) -> None:
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            profile = ProjectRiskProfile(
                owner_id=world.owner,
                project_id=world.project,
                profile_version=1,
                prescan_facts={},
                inferred_floor_tier="T0",
                audience="local_personal",
                financial_compliance="none",
                fips199="low_public_ephemeral",
                safety_nets="none",
                verification_oracle="basic_lint_unit",
                landing_posture="human_review_all_behavioral",
                answered_by_user_id=world.human,
                error_budget_policy=None,
            )
            session.add(profile)
            session.commit()
            session.refresh(profile)
            # A nullable column stores SQL NULL, not a JSON null.
            assert profile.error_budget_policy is None
            assert profile.computed_tier == "T0"
            assert (
                scalar(
                    world.env,
                    "SELECT error_budget_policy IS NULL FROM project_risk_profiles",
                )
                is True
            )
            # A NOT NULL column with a server default treats None as omitted.
            state = StratumCalibrationState(
                owner_id=world.owner,
                project_id=world.project,
                repo_binding_id=world.repo,
                zone="core",
                change_stratum="behavioral",
                author_family="agent-a",
                alpha=Decimal("0.05"),
                n_min=10,
                e_process_state=None,
            )
            session.add(state)
            session.commit()
            session.refresh(state)
            assert state.e_process_state == {}
            # Without a default, a NOT NULL column rejects it.
            session.add(
                PrRiskEvaluation(
                    owner_id=world.owner,
                    project_id=world.project,
                    repo_binding_id=world.repo,
                    pr_number=1,
                    base_sha=SHA1,
                    head_sha=SHA1,
                    change_stratum="x",
                    routing_mode="SHADOW",
                    stage_facts=None,
                    verdict="v",
                    verdict_rule_version="1",
                )
            )
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
        core = insert(_meta("stratum_calibration_state")).values(
            id=make_id("stratum"),
            owner_id=world.owner,
            project_id=world.project,
            repo_binding_id=world.repo,
            zone="other",
            change_stratum="behavioral",
            author_family="agent-a",
            alpha=Decimal("0.05"),
            n_min=10,
            e_process_state=None,
        )
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(core)
        with Session(engine) as session:
            state = session.scalars(select(StratumCalibrationState)).one()
            state.e_process_state = None  # pyrefly: ignore[bad-argument-type]
            with pytest.raises(IntegrityError):
                session.flush()
    finally:
        engine.dispose()


def _renew(
    stratum: str, decision: str, at: datetime
) -> Callable[["psycopg.Connection[Any]"], object]:
    def run(connection: "psycopg.Connection[Any]") -> object:
        return run_sql(
            connection,
            "UPDATE stratum_calibration_state SET graduated_at = %s,"
            " graduation_expires_at = %s, graduation_decision_id = %s WHERE id = %s",
            (at, at + timedelta(days=30), decision, stratum),
        )

    return run


def test_a_renewed_graduation_needs_a_decision_made_after_the_previous_one(
    world: World,
) -> None:
    # Every graduation time is within the freshness bound of the present.
    start = datetime.now(UTC)

    def at(seconds: int) -> datetime:
        return start - timedelta(seconds=seconds)

    first, renewed = at(200), at(150)
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        old, columns = rows.graduation(world.project, stratum, graduated=first)
        rows.stratum(world.project, world.repo, id=stratum, **columns)

        def later(**changes: object) -> str:
            return rows.decision(
                world.project,
                **{
                    "decision_kind": "stratum_graduation",
                    "subject_type": "stratum_calibration_state",
                    "subject_id": stratum,
                    **changes,
                },
            )

        fresh = later(occurred_at=at(170))
        before_previous = later(occurred_at=first - timedelta(hours=2))
        after_new_time = later(occurred_at=at(10))
        newer = later(occurred_at=at(100))
    # The same decision, or one made before the previous graduation began.
    for decision in (old, before_previous):
        error = error_of_action(world.app, _renew(stratum, decision, renewed))
        assert error.sqlstate == "P0001", decision
        assert "renewed stratum_calibration_state" in str(error)
    # A decision made after the new graduation time does not back it.
    error = error_of_action(world.app, _renew(stratum, after_new_time, at(120)))
    assert error.sqlstate == "P0001"
    with connect(world.app) as connection:
        _renew(stratum, fresh, renewed)(connection)
    # The first decision cannot back a later period either.
    error = error_of_action(world.app, _renew(stratum, old, at(60)))
    assert error.sqlstate == "P0001"
    with connect(world.app) as connection:
        _renew(stratum, newer, at(60))(connection)
    assert (
        scalar(
            world.env,
            f"SELECT graduation_decision_id FROM stratum_calibration_state WHERE id = '{stratum}'",
        )
        == newer
    )


def test_a_first_graduation_by_update_cannot_reuse_the_decision_of_the_row(
    world: World,
) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        decision, _ = rows.graduation(world.project, stratum)
        rows.stratum(
            world.project, world.repo, id=stratum, graduation_decision_id=decision
        )
    error = error_of_action(world.app, _renew(stratum, decision, _fresh(30)))
    assert error.sqlstate == "P0001"


def test_a_graduation_cannot_start_in_the_future(world: World) -> None:
    # Less than an hour ahead, so the decision an hour earlier is in the past.
    future = datetime.now(UTC) + timedelta(minutes=30)
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        _, columns = rows.graduation(world.project, stratum, graduated=future)
        other = rows.stratum(world.project, world.repo, zone="existing")
        later, _ = rows.graduation(world.project, other, graduated=future)
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: Rows(c, world).stratum(
                world.project, world.repo, id=stratum, **columns
            ),
        )
        assert error.sqlstate == "P0001"
        assert (
            "a time recorded in stratum_calibration_state cannot be in the future"
            in str(error)
        )
        error = error_of_action(env, _renew(other, later, future))
        assert error.sqlstate == "P0001"
        assert "cannot be in the future" in str(error)
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 1


def test_a_decision_made_after_the_graduation_time_does_not_back_it(
    world: World,
) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        _, columns = rows.graduation(world.project, stratum)
        late = rows.decision(
            world.project,
            decision_kind="stratum_graduation",
            subject_type="stratum_calibration_state",
            subject_id=stratum,
            occurred_at=_fresh(30),
        )
    error = _raises(
        world,
        lambda r: r.stratum(
            world.project,
            world.repo,
            id=stratum,
            **{**columns, "graduation_decision_id": late},
        ),
    )
    assert error.sqlstate == "P0001"


def test_one_decision_backs_one_graduation_and_one_checkpoint(
    migrated_db: DbEnv,
) -> None:
    for name in (
        "uq_module_review_checkpoints_review_decision_id",
        "uq_stratum_calibration_state_graduation_decision_id",
    ):
        assert (
            scalar(
                migrated_db.owner,
                f"SELECT contype FROM pg_constraint WHERE conname = '{_pg_name(name)}'",
            )
            == "u"
        )
    assert_unique(_meta("module_review_checkpoints"), ("review_decision_id",))
    assert_unique(_meta("stratum_calibration_state"), ("graduation_decision_id",))


def test_a_native_grade_cannot_be_backdated_or_postdated(world: World) -> None:
    tolerance = _REVISION._GRADE_TOLERANCE_SECONDS
    assert tolerance > 60
    with connect(world.env) as connection:
        evaluation = Rows(connection, world).evaluation(world.project, world.repo)

    def at(seconds: float) -> datetime:
        return datetime.now(UTC) + timedelta(seconds=seconds)

    accepted = (-1, -(tolerance - 60), -60)
    rejected = (-(tolerance + 60), -86400 * 30, 60, 3600)
    for env in (world.env, world.app):
        for seconds in accepted:
            with connect(env) as connection:
                rows = Rows(connection, world)
                rows.grade(world.project, _evaluated(rows), graded_at=at(seconds))
        for seconds in rejected:
            error = error_of_action(
                env,
                lambda c, s=seconds: Rows(c, world).grade(
                    world.project, evaluation, graded_at=at(s)
                ),
            )
            assert error.sqlstate == "P0001", seconds
            assert (
                "a native time recorded in pr_operator_grades must be current"
                in str(error)
            )
    # An imported grade keeps the time it carries.
    with connect(world.env) as connection:
        Rows(connection, world).grade(
            world.project,
            evaluation,
            graded_at=at(-86400 * 90),
            origin="import",
            import_batch_id=make_id("import"),
        )
    # A grade without an explicit time takes the statement time.
    with connect(world.app) as connection:
        rows = Rows(connection, world)
        rows.grade(world.project, _evaluated(rows))
    assert scalar(world.env, "SELECT count(*) FROM matured_pr_operator_grades") == 0


def test_the_graduation_bounds_are_the_decided_literals() -> None:
    assert _REVISION._GRADUATION_TOLERANCE_SECONDS == 300
    assert _REVISION._GRADUATION_DECISION_WINDOW == timedelta(days=7)


def test_the_recency_lower_bound_is_the_transaction_time(world: World) -> None:
    tolerance = _REVISION._GRADE_TOLERANCE_SECONDS
    with connect(world.env) as connection:
        evaluation = Rows(connection, world).evaluation(world.project, world.repo)

    def grade_at_edge(
        extra_seconds: int,
    ) -> Callable[["psycopg.Connection[Any]"], object]:
        def run(connection: "psycopg.Connection[Any]") -> object:
            started = run_sql(connection, "SELECT now()").fetchone()
            assert started is not None
            # Later statements of the transaction run after this instant, so a bound
            # taken from the statement time would refuse the first edge.
            run_sql(connection, "SELECT pg_sleep(0.05)")
            return Rows(connection, world).grade(
                world.project,
                evaluation,
                graded_at=started[0] - timedelta(seconds=tolerance + extra_seconds),
            )

        return run

    # Each runs in one open transaction, so ``now()`` is older than the statement.
    with connect(world.env, autocommit=False) as connection:
        grade_at_edge(0)(connection)
        connection.commit()
    with (
        connect(world.env, autocommit=False) as connection,
        pytest.raises(psycopg.Error) as caught,
    ):
        grade_at_edge(1)(connection)
    assert caught.value.sqlstate == "P0001"
    assert "must be current" in str(caught.value)


def test_a_default_time_insert_in_a_long_transaction_passes(world: World) -> None:
    for env in (world.env, world.app):
        with connect(env, autocommit=False) as connection:
            rows = Rows(connection, world)
            evaluation = _evaluated(rows)
            run_sql(connection, "SELECT pg_sleep(0.2)")
            rows.grade(world.project, evaluation)
            connection.commit()


# --- Stratum graduation freshness and deletion


def _graduate(
    world: World, stratum: str, decision: str, graduated: datetime
) -> Callable[[Rows], object]:
    return lambda r: r.stratum(
        world.project,
        world.repo,
        id=stratum,
        zone=stratum,
        mode="GRADUATED_AUTO_MERGE",
        graduated_at=graduated,
        graduation_expires_at=graduated + timedelta(days=10),
        graduation_decision_id=decision,
    )


def _graduation_decision(
    rows: Rows, world: World, stratum: str, occurred_at: datetime
) -> str:
    return rows.decision(
        world.project,
        decision_kind="stratum_graduation",
        subject_type="stratum_calibration_state",
        subject_id=stratum,
        occurred_at=occurred_at,
    )


def test_an_old_decision_cannot_back_a_fresh_graduation(world: World) -> None:
    window = _REVISION._GRADUATION_DECISION_WINDOW
    graduated = _fresh()
    cases = (
        (timedelta(days=200), False),
        (window + timedelta(hours=1), False),
        (window - timedelta(hours=1), True),
        (timedelta(days=6), True),
        (timedelta(hours=1), True),
    )
    for number, (age, accepted) in enumerate(cases):
        stratum = make_id("stratum")
        with connect(world.env) as connection:
            decision = _graduation_decision(
                Rows(connection, world), world, stratum, graduated - age
            )
        action = _graduate(world, stratum, decision, graduated)
        if accepted:
            with connect(world.app) as connection:
                action(Rows(connection, world))
            continue
        for env in (world.env, world.app):
            error = error_of_action(env, lambda c, a=action: a(Rows(c, world)))
            assert error.sqlstate == "P0001", number
            assert "attribution rule" in str(error), number


def test_a_native_graduation_cannot_be_backdated(world: World) -> None:
    tolerance = _REVISION._GRADUATION_TOLERANCE_SECONDS
    for seconds, accepted in (
        (tolerance - 60, True),
        (tolerance + 60, False),
        (86400, False),
    ):
        stratum = make_id("stratum")
        graduated = _fresh(seconds)
        with connect(world.env) as connection:
            decision = _graduation_decision(
                Rows(connection, world), world, stratum, graduated - timedelta(hours=1)
            )
        action = _graduate(world, stratum, decision, graduated)
        if accepted:
            with connect(world.app) as connection:
                action(Rows(connection, world))
            continue
        for env in (world.env, world.app):
            error = error_of_action(env, lambda c, a=action: a(Rows(c, world)))
            assert error.sqlstate == "P0001", seconds
            assert (
                "a native time recorded in stratum_calibration_state must be current"
                in str(error)
            ), seconds
    # The same rule holds for a first graduation made by update.
    graduated = _fresh(86400)
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        stratum = rows.stratum(world.project, world.repo, zone="later")
        decision = _graduation_decision(
            rows, world, stratum, graduated - timedelta(hours=1)
        )
    error = error_of_action(world.app, _renew(stratum, decision, graduated))
    assert error.sqlstate == "P0001"
    assert "must be current" in str(error)


def _restored_stratum(world: World, **columns: object) -> str:
    """An imported stratum whose graduation began 40 days ago on an imported decision."""
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        _, cited = rows.graduation(
            world.project,
            stratum,
            graduated=datetime.now(UTC) - timedelta(days=40),
            **_imported(),
        )
        rows.stratum(
            world.project,
            world.repo,
            id=stratum,
            zone=stratum,
            **{**cited, **_imported(), **columns},
        )
    return stratum


def test_a_restored_stratum_is_renewed_under_the_native_rules(world: World) -> None:
    stratum = _restored_stratum(world)
    backdated, fresh = datetime.now(UTC) - timedelta(days=1), _fresh()

    def decided(at: datetime, **columns: object) -> str:
        with connect(world.env) as connection:
            decision, _ = Rows(connection, world).graduation(
                world.project, stratum, graduated=at, **columns
            )
        return decision

    old_time = decided(backdated)
    imported = decided(fresh, **_imported())
    native = decided(fresh)
    for env in (world.env, world.app):
        error = error_of_action(env, _renew(stratum, old_time, backdated))
        assert error.sqlstate == "P0001"
        assert "must be current" in str(error)
        error = error_of_action(env, _renew(stratum, imported, fresh))
        assert error.sqlstate == "P0001"
        assert "attribution rule" in str(error)
        # The citation alone cannot move to an imported decision either.
        error = error_of_action(
            env,
            lambda c: run_sql(
                c,
                "UPDATE stratum_calibration_state SET graduation_decision_id = %s"
                " WHERE id = %s",
                (imported, stratum),
            ),
        )
        assert error.sqlstate == "P0001"
    with connect(world.app) as connection:
        # The engine still updates the rest of a restored row.
        run_sql(
            connection,
            "UPDATE stratum_calibration_state SET n_observed = n_observed + 1"
            " WHERE id = %s",
            (stratum,),
        )
        _renew(stratum, native, fresh)(connection)
    assert (
        scalar(
            world.env,
            "SELECT origin || ' ' || graduation_decision_id"
            f" FROM stratum_calibration_state WHERE id = '{stratum}'",
        )
        == f"import {native}"
    )


def test_a_restored_stratum_in_shadow_graduates_under_the_native_rules(
    world: World,
) -> None:
    stratum = make_id("stratum")
    backdated, fresh = datetime.now(UTC) - timedelta(days=1), _fresh()
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        rows.stratum(world.project, world.repo, id=stratum, **_imported())
        old, _ = rows.graduation(world.project, stratum, graduated=backdated)
        imported, _ = rows.graduation(
            world.project, stratum, graduated=fresh, **_imported()
        )
        native, _ = rows.graduation(world.project, stratum, graduated=fresh)
    for decision, at in ((old, backdated), (imported, fresh)):
        error = error_of_action(world.app, _renew(stratum, decision, at))
        assert error.sqlstate == "P0001"
    with connect(world.app) as connection:
        _renew(stratum, native, fresh)(connection)


def test_a_graduation_cannot_be_extended_without_a_renewal(world: World) -> None:
    def expire(
        stratum: str, expires: object, mode: str = "GRADUATED_AUTO_MERGE"
    ) -> Callable[["psycopg.Connection[Any]"], object]:
        return lambda c: run_sql(
            c,
            "UPDATE stratum_calibration_state SET graduation_expires_at = %s,"
            " mode = %s WHERE id = %s",
            (expires, mode, stratum),
        )

    now = datetime.now(UTC)
    # One graduation has expired; the other is running.
    expired = _restored_stratum(world, graduation_expires_at=now - timedelta(days=10))
    running = _restored_stratum(world, graduation_expires_at=now + timedelta(days=10))
    for env in (world.env, world.app):
        for stratum in (expired, running):
            error = error_of_action(env, expire(stratum, now + timedelta(days=20)))
            assert error.sqlstate == "P0001"
            assert "cannot be extended" in str(error)
    with connect(world.app) as connection:
        expire(running, now + timedelta(days=5))(connection)
        # Unchanged is allowed, and lowering is not undone afterwards.
        expire(running, now + timedelta(days=5), "SHADOW")(connection)
    error = error_of_action(world.app, expire(running, now + timedelta(days=6)))
    assert "cannot be extended" in str(error)
    # A renewal sets a new expiry.
    fresh = _fresh()
    with connect(world.env) as connection:
        decision, _ = Rows(connection, world).graduation(
            world.project, running, graduated=fresh
        )
    with connect(world.app) as connection:
        _renew(running, decision, fresh)(connection)


def test_a_graduation_cannot_be_cleared_and_made_again(world: World) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        _, columns = rows.graduation(world.project, stratum)
        rows.stratum(world.project, world.repo, id=stratum, **columns)
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: run_sql(
                c,
                "UPDATE stratum_calibration_state SET mode = 'SHADOW',"
                " graduated_at = NULL, graduation_expires_at = NULL,"
                " graduation_decision_id = NULL WHERE id = %s",
                (stratum,),
            ),
        )
        assert error.sqlstate == "P0001"
        assert "cannot be cleared" in str(error)
    # Only the cleared time is refused: the graduation can still end by mode.
    with connect(world.app) as connection:
        run_sql(
            connection,
            "UPDATE stratum_calibration_state SET mode = 'SHADOW' WHERE id = %s",
            (stratum,),
        )


def test_a_stratum_row_cannot_be_deleted_outside_a_purge(world: World) -> None:
    stratum = make_id("stratum")
    with connect(world.env) as connection:
        rows = Rows(connection, world)
        decision, columns = rows.graduation(world.project, stratum)
        rows.stratum(world.project, world.repo, id=stratum, **columns)
    delete = "DELETE FROM stratum_calibration_state WHERE id = %s"

    error = error_of_action(world.app, lambda c: run_sql(c, delete, (stratum,)))
    assert isinstance(error, psycopg.errors.InsufficientPrivilege)
    error = error_of_action(
        world.app, lambda c: run_sql(c, "TRUNCATE stratum_calibration_state")
    )
    assert isinstance(error, psycopg.errors.InsufficientPrivilege)

    error = error_of_action(world.env, lambda c: run_sql(c, delete, (stratum,)))
    assert error.sqlstate == "P0001"
    assert "table stratum_calibration_state is append-only" in str(error)
    error = error_of_action(
        world.env, lambda c: run_sql(c, "TRUNCATE stratum_calibration_state")
    )
    assert error.sqlstate == "P0001"

    # Delete then write the row again, citing the same decision: refused at the
    # delete, so the history is untouched.
    def delete_and_reinsert(connection: "psycopg.Connection[Any]") -> object:
        run_sql(connection, delete, (stratum,))
        return Rows(connection, world).stratum(
            world.project, world.repo, id=stratum, **columns
        )

    error = error_of_action(world.env, delete_and_reinsert)
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            world.env,
            f"SELECT graduation_decision_id FROM stratum_calibration_state"
            f" WHERE id = '{stratum}'",
        )
        == decision
    )

    # The owner may delete while the purge setting is on.
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, "SELECT set_config('agent_director.purge', 'on', true)")
        run_sql(connection, delete, (stratum,))
        connection.commit()
    assert scalar(world.env, "SELECT count(*) FROM stratum_calibration_state") == 0


# --- JSON schemas --------------------------------------------------------------------


def test_the_risk_schemas_are_guarded_models() -> None:
    for schema in (PrescanFacts, ErrorBudgetPolicy, StageFacts, EProcessState):
        assert issubclass(schema, GuardedModel)
    for schema in (EProcessState, ErrorBudgetPolicy):
        assert schema.model_config["extra"] == "allow"
    for schema in (PrescanFacts, StageFacts):
        assert schema.model_config["extra"] == "forbid"


def test_prescan_facts_validate_and_take_canonical_form() -> None:
    # No fact is invented: an absent one is null.
    row = validate_row(ProjectRiskProfile, {"prescan_facts": NO_FACTS})
    assert row["prescan_facts"] == {
        "detected_surfaces": None,
        "fan_in": None,
        "ci_maturity": None,
        "flag_maturity": None,
        "otel_maturity": None,
    }
    facts = {
        "detected_surfaces": ["http-api", "cli"],
        "fan_in": {"max_fan_in": 12, "anything": {"nested": [1]}},
        "ci_maturity": "established",
        "flag_maturity": "basic",
        "otel_maturity": "none",
    }
    assert (
        validate_row(ProjectRiskProfile, {"prescan_facts": facts})["prescan_facts"]
        == facts
    )
    assert PrescanFacts.model_config["extra"] == "forbid"
    assert FanInSummary.model_config["extra"] == "allow"
    for bad in (
        {"unknown": 1},
        {"ci_maturity": ""},
        {"ci_maturity": "x" * 257},
        {"fan_in": {"token": "x"}},
        {"fan_in": {"a": {"api_key": "x"}}},
        {"detected_surfaces": [""]},
        {"detected_surfaces": ["x"] * 65},
    ):
        with pytest.raises(RowValidationError) as caught:
            validate_row(ProjectRiskProfile, {"prescan_facts": bad})
        assert caught.value.column == "prescan_facts"


def test_the_error_budget_policy_is_optional_and_bounded() -> None:
    assert validate_row(ProjectRiskProfile, {"error_budget_policy": None}) == {
        "error_budget_policy": None
    }
    assert ErrorBudgetPolicy.model_config["extra"] == "allow"
    for good in (
        NO_FACTS,
        {"window_days": 30, "budget_fraction": 0.01, "nested": {"k": [1]}},
    ):
        assert (
            validate_row(ProjectRiskProfile, {"error_budget_policy": good})[
                "error_budget_policy"
            ]
            == good
        )
    for bad in (
        {"token": "x"},
        {"a": [{"b": {"password": "x"}}]},
        {"url": "https://" + "u:p@h/"},
    ):
        with pytest.raises(RowValidationError) as caught:
            validate_row(ProjectRiskProfile, {"error_budget_policy": bad})
        assert "u:p" not in str(caught.value)


def test_stage_facts_need_stage_zero_and_hold_only_facts() -> None:
    good = {
        "stage0": {"files_changed": 3, "touches_zone": True, "ratio": 0.5},
        "stage1": {"paths": ["a", "b"], "label": "short"},
        "stage1_5": None,
        "stage2": None,
    }
    assert validate_row(PrRiskEvaluation, {"stage_facts": good})["stage_facts"] == good
    assert validate_row(PrRiskEvaluation, {"stage_facts": {"stage0": {}}})[
        "stage_facts"
    ] == {"stage0": {}, "stage1": None, "stage1_5": None, "stage2": None}
    for bad in (
        NO_FACTS,
        {"stage1": NO_FACTS},
        {"stage0": NO_FACTS, "stage3": NO_FACTS},
        {"stage0": {"nested": {"a": 1}}},
        {"stage0": {"prose": "x" * 257}},
        {"stage0": {"empty": ""}},
        {"stage0": {"mixed": [1, {"a": 1}]}},
        {"stage0": {"token": "x"}},
        {"stage0": {"a": {"api_key": "x"}}},
        {"stage0": {"url": "https://" + "u:p@h/"}},
    ):
        with pytest.raises(RowValidationError) as caught:
            validate_row(PrRiskEvaluation, {"stage_facts": bad})
        assert caught.value.column == "stage_facts"
        assert "u:p" not in str(caught.value)


def test_a_rejected_stage_fact_never_echoes_its_value() -> None:
    marker = "SENTINEL-" + "x" * 300
    with pytest.raises(RowValidationError) as caught:
        validate_row(PrRiskEvaluation, {"stage_facts": {"stage0": {"a": marker}}})
    assert "SENTINEL" not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__context__ is None


def test_the_e_process_state_accepts_any_field_but_still_guards() -> None:
    state = {"wealth": 1.25, "arms": [{"k": 1, "nested": {"deep": [1, 2]}}], "n": 3}
    assert (
        validate_row(StratumCalibrationState, {"e_process_state": state})[
            "e_process_state"
        ]
        == state
    )
    for bad in (
        {"token": "x"},
        {"a": [{"b": {"password": "x"}}]},
        {"clientSecret": "x"},
        {"url": "https://" + "u:p@h/"},
    ):
        with pytest.raises(RowValidationError):
            validate_row(StratumCalibrationState, {"e_process_state": bad})

"""risk

Revision ID: 0006_risk
Revises: 0005_runs_audit
Create Date: 2026-12-22 19:20:00.000000
"""

from collections.abc import Sequence
from datetime import timedelta

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from agent_director_db.migrations import helpers

revision: str = "0006_risk"
down_revision: str | Sequence[str] | None = "0005_runs_audit"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every CHECK and pattern below is a frozen literal: this revision never imports
# the models, the id registry or contracts, so those render the same schema
# forever. Changing one later needs a new revision.
_TIERS = ("T0", "T1", "T2", "T3")
_AUDIENCES = (
    "local_personal",
    "internal_tailnet",
    "customer_facing",
    "public_multitenant_untrusted",
)
_FINANCIAL_COMPLIANCE = (
    "none",
    "indirect_reputation",
    "direct_revenue_or_billing",
    "regulated_pci_hipaa_soc2",
)
_FIPS199 = (
    "low_public_ephemeral",
    "moderate_private_recoverable",
    "high_pii_secrets_authoritative_state",
)
_SAFETY_NETS = (
    "none",
    "staging_plus_fast_fixforward",
    "feature_flags_plus_otel_alerts",
    "progressive_canary_plus_error_budget",
)
_VERIFICATION_ORACLES = (
    "basic_lint_unit",
    "ci_sast_sca_contracts",
    "double_blind_4_16_plus_mutation_jit",
)
_LANDING_POSTURES = (
    "auto_merge_allowed",
    "delayed_veto_auto_merge",
    "auto_approve_human_merge",
    "human_review_all_behavioral",
)
_ROUTING_MODES = ("SHADOW", "WOULD_AUTO_MERGE", "EXPEDITED_HUMAN", "DEEP_HUMAN")
_VERDICTS = ("ALLOW_IN_FUTURE", "REVIEW_IN_FUTURE", "ASK_AGAIN")
_SEVERITIES = ("tweak", "reversible_bug", "severe_or_security")
_MISS_TAGS = (
    "behavioral_drift",
    "missing_path_exclusion",
    "trust_boundary_miss",
    "one_way_door_miss",
    "smurfing_split",
    "config_risk",
    "subtle_bug",
)
_SYMBOL_KINDS = (
    "function",
    "class",
    "method",
    "module_binding",
    "config_key",
    "flag",
)
_OUTCOMES = ("revert", "incident")
_STRATUM_MODES = ("SHADOW", "GRADUATED_AUTO_MERGE", "AUTO_APPROVE_HUMAN_MERGE")

# A Git object name: SHA-1 (40) or SHA-256 (64), lowercase hexadecimal.
_GIT_SHA = "^([0-9a-f]{40}|[0-9a-f]{64})$"
_COMPUTED_TIER = (
    "CASE WHEN financial_compliance = 'regulated_pci_hipaa_soc2'"
    " OR fips199 = 'high_pii_secrets_authoritative_state'"
    " OR audience = 'public_multitenant_untrusted' THEN 'T3'"
    " WHEN audience = 'customer_facing'"
    " OR financial_compliance = 'direct_revenue_or_billing' THEN 'T2'"
    " WHEN audience = 'internal_tailnet' THEN 'T1' ELSE 'T0' END"
)
_OVERRIDE_TOGETHER = (
    "((override_tier IS NULL) = (override_justification IS NULL)"
    " AND (override_tier IS NULL) = (override_by_user_id IS NULL)"
    " AND (override_tier IS NULL) = (override_attested_at IS NULL)"
    " AND (override_tier IS NULL) = (override_expires_at IS NULL))"
)
_OVERRIDE_EXPIRY = (
    "override_expires_at IS NULL OR (override_expires_at > override_attested_at"
    " AND (override_expires_at AT TIME ZONE 'UTC')"
    " <= (override_attested_at AT TIME ZONE 'UTC') + interval '90 days')"
)
_GRADUATION_EXPIRY = (
    "graduation_expires_at IS NULL OR (graduation_expires_at > graduated_at"
    " AND (graduation_expires_at AT TIME ZONE 'UTC')"
    " <= (graduated_at AT TIME ZONE 'UTC') + interval '90 days')"
)

# The pattern of ``audit_events.id``, which the purge function checks before
# deleting anything.
_AUDIT_ID_PATTERN = "^audit-[a-z][a-z0-9]{23}$"

# How far before the statement a native grade's time may lie. A grade matures 60
# days after it is made, so a backdated one would mature at once.
_GRADE_TOLERANCE_SECONDS = 300

# How far before the statement a native graduation's time may lie, and how long
# before a graduation the decision it cites may have been made (7 days).
_GRADUATION_TOLERANCE_SECONDS = 300
_GRADUATION_DECISION_WINDOW = timedelta(days=7)

# Foreign-key-safe order, children before parents, ending with ``projects``:
# every table that carries a ``project_id`` except ``audit_events``, which the
# purge never touches. No risk table references ``runs``, so the run purge's
# list of referencing tables does not change.
_PURGE_TABLES = (
    "pr_grade_outcomes",
    "pr_operator_grades",
    "dormant_symbol_registry",
    "module_review_checkpoints",
    "stratum_calibration_state",
    "pr_risk_evaluations",
    "path_zone_overrides",
    "project_risk_profiles",
    "run_events",
    "decisions",
    "phase_transitions",
    "spec_artifact_approvals",
    "spec_artifact_phases",
    "spec_artifacts",
    "runs",
    "tasks",
    "project_agent_bindings",
    "project_block_bindings",
    "project_instruction_profile_bindings",
    "project_integration_bindings",
    "project_logical_model_bindings",
    "project_variant_bindings",
    "project_workflow_bindings",
    "credentials",
    "project_members",
    "repo_bindings",
    "projects",
)


def _provenance_columns() -> list[sa.Column[object]]:
    return [
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
    ]


def _provenance_checks(table: str) -> list[sa.CheckConstraint]:
    return [
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f(f"ck_{table}_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f(f"ck_{table}_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f(f"ck_{table}_origin_values")
        ),
    ]


def _id_check(table: str, prefix: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(
        f"id ~ '^{prefix}-[a-z][a-z0-9]{{23}}$'", name=op.f(f"ck_{table}_id_format")
    )


def _in_check(table: str, column: str, values: Sequence[str]) -> sa.CheckConstraint:
    literals = ", ".join(f"'{value}'" for value in values)
    return sa.CheckConstraint(
        f"{column} IN ({literals})", name=op.f(f"ck_{table}_{column}_values")
    )


def _not_blank(table: str, column: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(
        f"btrim({column}) <> ''", name=op.f(f"ck_{table}_{column}_not_blank")
    )


def _sha_check(table: str, column: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(
        f"{column} ~ '{_GIT_SHA}'", name=op.f(f"ck_{table}_{column}_format")
    )


def _project_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["owner_id", "project_id"],
        ["projects.owner_id", "projects.id"],
        name=op.f(f"fk_{table}_owner_id_project_id_projects"),
        ondelete="RESTRICT",
    )


def _owner_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["owner_id"],
        ["users.id"],
        name=op.f(f"fk_{table}_owner_id_users"),
        ondelete="RESTRICT",
    )


def _user_fk(table: str, column: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column],
        ["users.id"],
        name=op.f(f"fk_{table}_{column}_users"),
        ondelete="RESTRICT",
    )


def _child_fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["project_id", column],
        [f"{target}.project_id", f"{target}.id"],
        name=op.f(f"fk_{table}_project_id_{column}_{target}"),
        ondelete="RESTRICT",
    )


def _timestamp(name: str) -> sa.Column[object]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()"),
        nullable=False,
    )


def _jsonb() -> postgresql.JSONB:
    return postgresql.JSONB(none_as_null=True, astext_type=sa.Text())


def _owner_unique(table: str) -> sa.UniqueConstraint:
    return sa.UniqueConstraint("owner_id", "id", name=op.f(f"uq_{table}_owner_id_id"))


def _project_unique(table: str) -> sa.UniqueConstraint:
    return sa.UniqueConstraint(
        "project_id", "id", name=op.f(f"uq_{table}_project_id_id")
    )


def _owner_index(table: str) -> None:
    op.create_index(op.f(f"ix_{table}_owner_id"), table, ["owner_id"], unique=False)


def _create_profiles() -> None:
    table = "project_risk_profiles"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("profile_version", sa.Integer(), nullable=False),
        sa.Column("prescan_facts", _jsonb(), nullable=False),
        sa.Column("inferred_floor_tier", sa.Text(), nullable=False),
        sa.Column("audience", sa.Text(), nullable=False),
        sa.Column("financial_compliance", sa.Text(), nullable=False),
        sa.Column("fips199", sa.Text(), nullable=False),
        sa.Column("safety_nets", sa.Text(), nullable=False),
        sa.Column("verification_oracle", sa.Text(), nullable=False),
        sa.Column("landing_posture", sa.Text(), nullable=False),
        sa.Column("answered_by_user_id", sa.Text(), nullable=False),
        sa.Column(
            "computed_tier",
            sa.Text(),
            sa.Computed(_COMPUTED_TIER, persisted=True),
            nullable=False,
        ),
        sa.Column("override_tier", sa.Text(), nullable=True),
        sa.Column("override_justification", sa.Text(), nullable=True),
        sa.Column("override_by_user_id", sa.Text(), nullable=True),
        sa.Column("override_attested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("override_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_budget_policy", _jsonb(), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "riskprof"),
        sa.CheckConstraint(
            "profile_version >= 1", name=op.f(f"ck_{table}_profile_version_positive")
        ),
        _in_check(table, "inferred_floor_tier", _TIERS),
        _in_check(table, "computed_tier", _TIERS),
        _in_check(table, "override_tier", _TIERS),
        _in_check(table, "audience", _AUDIENCES),
        _in_check(table, "financial_compliance", _FINANCIAL_COMPLIANCE),
        _in_check(table, "fips199", _FIPS199),
        _in_check(table, "safety_nets", _SAFETY_NETS),
        _in_check(table, "verification_oracle", _VERIFICATION_ORACLES),
        _in_check(table, "landing_posture", _LANDING_POSTURES),
        sa.CheckConstraint(
            'override_tier IS NULL OR override_tier COLLATE "C"'
            ' < inferred_floor_tier COLLATE "C"',
            name=op.f(f"ck_{table}_override_below_floor"),
        ),
        sa.CheckConstraint(
            _OVERRIDE_TOGETHER, name=op.f(f"ck_{table}_override_all_or_none")
        ),
        sa.CheckConstraint(
            "override_justification IS NULL OR btrim(override_justification) <> ''",
            name=op.f(f"ck_{table}_override_justification_not_blank"),
        ),
        sa.CheckConstraint(
            _OVERRIDE_EXPIRY, name=op.f(f"ck_{table}_override_expiry_within_90_days")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(prescan_facts) = 'object'",
            name=op.f(f"ck_{table}_prescan_facts_is_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(error_budget_policy) = 'object'",
            name=op.f(f"ck_{table}_error_budget_policy_is_object"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _user_fk(table, "answered_by_user_id"),
        _user_fk(table, "override_by_user_id"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "project_id",
            "profile_version",
            name=op.f(f"uq_{table}_project_id_profile_version"),
        ),
    )
    _owner_index(table)


def _create_zone_overrides() -> None:
    table = "path_zone_overrides"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("risk_profile_id", sa.Text(), nullable=False),
        sa.Column("repo_binding_id", sa.Text(), nullable=False),
        sa.Column("path_glob", sa.Text(), nullable=False),
        sa.Column("tier", sa.Text(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        _timestamp("created_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "zone"),
        _in_check(table, "tier", _TIERS),
        sa.CheckConstraint(
            "position >= 0", name=op.f(f"ck_{table}_position_nonnegative")
        ),
        _not_blank(table, "path_glob"),
        _owner_fk(table),
        _project_fk(table),
        _child_fk(table, "risk_profile_id", "project_risk_profiles"),
        _child_fk(table, "repo_binding_id", "repo_bindings"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "risk_profile_id",
            "position",
            name=op.f(f"uq_{table}_risk_profile_id_position"),
            deferrable=True,
            initially="DEFERRED",
        ),
    )
    _owner_index(table)


def _create_evaluations() -> None:
    table = "pr_risk_evaluations"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("repo_binding_id", sa.Text(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("base_sha", sa.Text(), nullable=False),
        sa.Column("head_sha", sa.Text(), nullable=False),
        sa.Column("change_stratum", sa.Text(), nullable=False),
        sa.Column("routing_mode", sa.Text(), nullable=False),
        sa.Column("stage_facts", _jsonb(), nullable=False),
        sa.Column("verdict", sa.Text(), nullable=False),
        sa.Column("verdict_rule_version", sa.Text(), nullable=False),
        sa.Column("lineage_root_id", sa.Text(), nullable=True),
        _timestamp("evaluated_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "riskeval"),
        _in_check(table, "routing_mode", _ROUTING_MODES),
        sa.CheckConstraint(
            "pr_number >= 1", name=op.f(f"ck_{table}_pr_number_positive")
        ),
        _sha_check(table, "base_sha"),
        _sha_check(table, "head_sha"),
        _not_blank(table, "change_stratum"),
        _not_blank(table, "verdict"),
        _not_blank(table, "verdict_rule_version"),
        sa.CheckConstraint(
            "jsonb_typeof(stage_facts) = 'object'",
            name=op.f(f"ck_{table}_stage_facts_is_object"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _child_fk(table, "repo_binding_id", "repo_bindings"),
        _child_fk(table, "lineage_root_id", "tasks"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
    )
    _owner_index(table)
    op.create_index(
        "ix_pr_risk_evaluations_repo_binding_id_pr_number_evaluated_at",
        table,
        ["repo_binding_id", "pr_number", "evaluated_at"],
        unique=False,
    )


def _create_checkpoints() -> None:
    table = "module_review_checkpoints"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("repo_binding_id", sa.Text(), nullable=False),
        sa.Column("module_path", sa.Text(), nullable=False),
        sa.Column("last_human_reviewed_sha", sa.Text(), nullable=False),
        sa.Column("reviewed_by_user_id", sa.Text(), nullable=False),
        sa.Column("review_decision_id", sa.Text(), nullable=False),
        _timestamp("reviewed_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "chkpt"),
        _sha_check(table, "last_human_reviewed_sha"),
        _not_blank(table, "module_path"),
        _owner_fk(table),
        _project_fk(table),
        _user_fk(table, "reviewed_by_user_id"),
        _child_fk(table, "repo_binding_id", "repo_bindings"),
        _child_fk(table, "review_decision_id", "decisions"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "repo_binding_id",
            "module_path",
            "id",
            name=op.f(f"uq_{table}_repo_binding_id_module_path_id"),
        ),
        sa.UniqueConstraint(
            "review_decision_id", name=op.f(f"uq_{table}_review_decision_id")
        ),
    )
    _owner_index(table)


def _create_symbols() -> None:
    table = "dormant_symbol_registry"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("repo_binding_id", sa.Text(), nullable=False),
        sa.Column("module_path", sa.Text(), nullable=False),
        sa.Column("symbol", sa.Text(), nullable=False),
        sa.Column("symbol_kind", sa.Text(), nullable=False),
        sa.Column("introduced_sha", sa.Text(), nullable=False),
        sa.Column("introduced_evaluation_id", sa.Text(), nullable=False),
        sa.Column("cleared_by_checkpoint_id", sa.Text(), nullable=True),
        sa.Column("cleared_at", sa.DateTime(timezone=True), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "symbol"),
        _in_check(table, "symbol_kind", _SYMBOL_KINDS),
        _sha_check(table, "introduced_sha"),
        sa.CheckConstraint(
            "((cleared_at IS NULL) = (cleared_by_checkpoint_id IS NULL))",
            name=op.f(f"ck_{table}_cleared_at_matches_checkpoint"),
        ),
        _not_blank(table, "module_path"),
        _not_blank(table, "symbol"),
        _owner_fk(table),
        _project_fk(table),
        _child_fk(table, "repo_binding_id", "repo_bindings"),
        _child_fk(table, "introduced_evaluation_id", "pr_risk_evaluations"),
        sa.ForeignKeyConstraint(
            ["repo_binding_id", "module_path", "cleared_by_checkpoint_id"],
            [
                "module_review_checkpoints.repo_binding_id",
                "module_review_checkpoints.module_path",
                "module_review_checkpoints.id",
            ],
            name=op.f(
                "fk_dormant_symbol_registry_repo_binding_id_module_path"
                "_cleared_by_checkpoint_id_module_review_checkpoints"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
    )
    _owner_index(table)
    op.create_index(
        "uq_dormant_symbol_registry_active_symbol",
        table,
        ["repo_binding_id", "module_path", "symbol"],
        unique=True,
        postgresql_where=sa.text("cleared_at IS NULL"),
    )


def _create_grades() -> None:
    table = "pr_operator_grades"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("evaluation_id", sa.Text(), nullable=False),
        sa.Column("verdict", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=True),
        sa.Column("miss_tag", sa.Text(), nullable=True),
        sa.Column("grader_user_id", sa.Text(), nullable=False),
        _timestamp("graded_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "grade"),
        _in_check(table, "verdict", _VERDICTS),
        _in_check(table, "severity", _SEVERITIES),
        _in_check(table, "miss_tag", _MISS_TAGS),
        sa.CheckConstraint(
            "((verdict = 'REVIEW_IN_FUTURE') = (severity IS NOT NULL))",
            name=op.f(f"ck_{table}_severity_matches_verdict"),
        ),
        sa.CheckConstraint(
            "((verdict = 'REVIEW_IN_FUTURE') = (miss_tag IS NOT NULL))",
            name=op.f(f"ck_{table}_miss_tag_matches_verdict"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _user_fk(table, "grader_user_id"),
        _child_fk(table, "evaluation_id", "pr_risk_evaluations"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
    )
    _owner_index(table)


def _create_outcomes() -> None:
    table = "pr_grade_outcomes"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("grade_id", sa.Text(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        _timestamp("observed_at"),
        sa.Column("evidence_ref", sa.Text(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "outcome"),
        _in_check(table, "outcome", _OUTCOMES),
        _not_blank(table, "evidence_ref"),
        _owner_fk(table),
        _project_fk(table),
        _child_fk(table, "grade_id", "pr_operator_grades"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
    )
    _owner_index(table)


def _create_strata() -> None:
    table = "stratum_calibration_state"
    op.create_table(
        table,
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("repo_binding_id", sa.Text(), nullable=False),
        sa.Column("zone", sa.Text(), nullable=False),
        sa.Column("change_stratum", sa.Text(), nullable=False),
        sa.Column("author_family", sa.Text(), nullable=False),
        sa.Column(
            "mode", sa.Text(), server_default=sa.text("'SHADOW'"), nullable=False
        ),
        sa.Column("alpha", sa.Numeric(5, 4), nullable=False),
        sa.Column("n_min", sa.Integer(), nullable=False),
        sa.Column(
            "n_observed", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("graduated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("graduation_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("graduation_decision_id", sa.Text(), nullable=True),
        sa.Column("breaker_tripped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("honeypot_frozen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "canary_sample_rate",
            sa.Numeric(4, 3),
            server_default=sa.text("0.100"),
            nullable=False,
        ),
        sa.Column(
            "e_process_state",
            _jsonb(),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "stratum"),
        _in_check(table, "mode", _STRATUM_MODES),
        sa.CheckConstraint(
            "mode = 'SHADOW' OR graduated_at IS NOT NULL",
            name=op.f(f"ck_{table}_graduated_mode_needs_graduated_at"),
        ),
        sa.CheckConstraint(
            "alpha > 0 AND alpha < 1", name=op.f(f"ck_{table}_alpha_range")
        ),
        sa.CheckConstraint("n_min > 0", name=op.f(f"ck_{table}_n_min_positive")),
        sa.CheckConstraint(
            "n_observed >= 0", name=op.f(f"ck_{table}_n_observed_nonnegative")
        ),
        sa.CheckConstraint(
            "canary_sample_rate >= 0 AND canary_sample_rate <= 1",
            name=op.f(f"ck_{table}_canary_sample_rate_range"),
        ),
        sa.CheckConstraint(
            "((graduated_at IS NULL) = (graduation_expires_at IS NULL))",
            name=op.f(f"ck_{table}_graduation_times_together"),
        ),
        sa.CheckConstraint(
            _GRADUATION_EXPIRY,
            name=op.f(f"ck_{table}_graduation_expiry_within_90_days"),
        ),
        sa.CheckConstraint(
            "graduated_at IS NULL OR graduation_decision_id IS NOT NULL",
            name=op.f(f"ck_{table}_graduation_has_decision"),
        ),
        _not_blank(table, "zone"),
        _not_blank(table, "change_stratum"),
        _not_blank(table, "author_family"),
        sa.CheckConstraint(
            "jsonb_typeof(e_process_state) = 'object'",
            name=op.f(f"ck_{table}_e_process_state_is_object"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _child_fk(table, "repo_binding_id", "repo_bindings"),
        _child_fk(table, "graduation_decision_id", "decisions"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "repo_binding_id",
            "zone",
            "change_stratum",
            "author_family",
            name=op.f(f"uq_{table}_repo_binding_id_zone_change_stratum_author_family"),
        ),
        sa.UniqueConstraint(
            "graduation_decision_id",
            name=op.f(f"uq_{table}_graduation_decision_id"),
        ),
    )
    _owner_index(table)


def upgrade() -> None:
    _create_profiles()
    _create_zone_overrides()
    _create_evaluations()
    _create_checkpoints()
    _create_symbols()
    _create_grades()
    _create_outcomes()
    _create_strata()

    # Append-only records. An override is attested at or before the moment it is
    # recorded, never ahead of it.
    helpers.make_append_only(op, "project_risk_profiles")
    helpers.create_not_in_future_trigger(
        op, "project_risk_profiles", "override_attested_at"
    )
    helpers.make_append_only(op, "path_zone_overrides")
    helpers.make_append_only(op, "pr_risk_evaluations")
    helpers.make_append_only(op, "module_review_checkpoints")
    helpers.make_append_only(op, "pr_operator_grades")
    helpers.make_append_only(op, "pr_grade_outcomes")

    # A symbol is cleared once, by a checkpoint, and nothing else about it ever
    # changes.
    helpers.make_append_only(
        op,
        "dormant_symbol_registry",
        allowed_update=helpers.AllowedUpdate(
            columns=["cleared_by_checkpoint_id", "cleared_at"],
            condition_sql=(
                "OLD.cleared_at IS NULL AND OLD.cleared_by_checkpoint_id IS NULL"
                " AND NEW.cleared_at IS NOT NULL"
                " AND NEW.cleared_by_checkpoint_id IS NOT NULL"
            ),
        ),
    )

    # The human attribution of a checkpoint and of a graduation is checked against
    # the decision each cites.
    helpers.create_human_decision_trigger(
        op,
        "module_review_checkpoints",
        "review_decision_id",
        decision_kind="module_review_approval",
        user_column="reviewed_by_user_id",
    )
    helpers.create_not_in_future_trigger(op, "module_review_checkpoints", "reviewed_at")
    # A grade matures 60 days after it is made, so a native one cannot be backdated.
    helpers.create_native_recency_trigger(
        op,
        "pr_operator_grades",
        "graded_at",
        tolerance_seconds=_GRADE_TOLERANCE_SECONDS,
    )
    helpers.make_immutable_columns(
        op,
        "stratum_calibration_state",
        [
            "id",
            "owner_id",
            "project_id",
            "repo_binding_id",
            "zone",
            "change_stratum",
            "author_family",
            "origin",
            "import_batch_id",
            "imported_at",
        ],
    )
    helpers.create_human_decision_trigger(
        op,
        "stratum_calibration_state",
        "graduation_decision_id",
        decision_kind="stratum_graduation",
        subject_table="stratum_calibration_state",
        outcome="accept",
        at_column="graduated_at",
        at_window_seconds=int(_GRADUATION_DECISION_WINDOW.total_seconds()),
    )
    helpers.create_not_in_future_trigger(
        op, "stratum_calibration_state", "graduated_at", events="INSERT OR UPDATE"
    )
    # A native graduation is stamped when it is made, and its decision is recent
    # to it, so no old decision can back a new period.
    helpers.create_native_recency_trigger(
        op,
        "stratum_calibration_state",
        "graduated_at",
        tolerance_seconds=_GRADUATION_TOLERANCE_SECONDS,
        events="INSERT OR UPDATE",
    )
    # A stratum row is never deleted outside a project purge, so its history
    # cannot be dropped and re-written.
    helpers.make_delete_guarded(op, "stratum_calibration_state")

    # The effective tier ignores an imported or expired override, which fails
    # toward the higher tier.
    helpers.create_view(
        op,
        "effective_project_risk_tier",
        "SELECT DISTINCT ON (p.project_id) p.owner_id, p.project_id,"
        " p.id AS profile_id, p.profile_version, p.computed_tier,"
        " p.inferred_floor_tier,"
        " (p.override_tier IS NOT NULL AND p.override_expires_at > now()"
        " AND p.origin = 'native') AS override_applied,"
        " CASE WHEN p.override_tier IS NOT NULL AND p.override_expires_at > now()"
        " AND p.origin = 'native'"
        ' THEN GREATEST(p.computed_tier COLLATE "C", p.override_tier COLLATE "C")'
        ' ELSE GREATEST(p.computed_tier COLLATE "C",'
        ' p.inferred_floor_tier COLLATE "C") END AS effective_tier'
        " FROM public.project_risk_profiles AS p"
        " ORDER BY p.project_id, p.profile_version DESC",
    )
    helpers.create_view(
        op,
        "current_module_review_checkpoints",
        "SELECT DISTINCT ON (c.repo_binding_id, c.module_path) c.id, c.owner_id,"
        " c.project_id, c.repo_binding_id, c.module_path, c.last_human_reviewed_sha,"
        " c.reviewed_by_user_id, c.review_decision_id, c.reviewed_at, c.origin,"
        " c.import_batch_id, c.imported_at"
        " FROM public.module_review_checkpoints AS c"
        " ORDER BY c.repo_binding_id, c.module_path, c.reviewed_at DESC,"
        ' c.id COLLATE "C" DESC',
    )
    # An imported grade is never a fresh attestation, and a grade becomes a label
    # only once the 60-day horizon has passed.
    helpers.create_view(
        op,
        "matured_pr_operator_grades",
        "SELECT g.id, g.owner_id, g.project_id, g.evaluation_id, g.verdict,"
        " g.severity, g.miss_tag, g.grader_user_id, g.graded_at, g.origin,"
        " g.import_batch_id, g.imported_at"
        " FROM public.pr_operator_grades AS g"
        " WHERE g.graded_at <= now() - interval '60 days' AND g.origin = 'native'",
    )
    helpers.create_view(
        op,
        "pr_grade_losses",
        "SELECT g.id AS grade_id, g.owner_id, g.project_id, g.evaluation_id,"
        " g.graded_at,"
        " CASE WHEN EXISTS (SELECT 1 FROM public.pr_grade_outcomes AS o"
        " WHERE o.grade_id = g.id) THEN 1.0"
        " WHEN g.verdict = 'ALLOW_IN_FUTURE' THEN 0.0"
        " WHEN g.verdict = 'ASK_AGAIN' THEN 1.0"
        " WHEN g.severity = 'tweak' THEN 0.1"
        " WHEN g.severity = 'reversible_bug' THEN 0.5"
        " WHEN g.severity = 'severe_or_security' THEN 1.0 END AS loss"
        " FROM public.matured_pr_operator_grades AS g",
    )

    # Every new project-owned table is purged with its project.
    helpers.create_purge_project_function(op, _PURGE_TABLES, _AUDIT_ID_PATTERN)


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")

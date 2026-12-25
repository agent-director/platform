"""Pull-request risk governance records.

Every row is owned by a project, so each table carries ``project_id`` and
references its parents through ``(project_id, <parent>_id)``: a row can never
point at a parent in another project. ``(owner_id, project_id)`` references
``projects (owner_id, id)``. A decision is cited through
``(project_id, <decision>_id)`` against ``decisions (project_id, id)``, so a
global decision (no project) can never back a project's record.

Profiles, zone overrides, evaluations, checkpoints, grades and outcomes are
append-only, and so is the dormant-symbol registry apart from the one-time
clearing of a symbol. Only ``stratum_calibration_state`` is mutable, because the
calibration engine updates it. Each human attribution the schema relies on is a
column that names a user, never an actor-kind column, so a row written by an
agent cannot be expressed.
"""

from datetime import datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    Computed,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Numeric,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    Timestamps,
    Versioned,
    mixin_table_args,
)
from agent_director_db.enums import (
    AUDIENCE,
    FINANCIAL_COMPLIANCE,
    FIPS199,
    GRADE_OUTCOME,
    GRADE_SEVERITY,
    GRADE_VERDICT,
    LANDING_POSTURE,
    MISS_TAG,
    RISK_TIER,
    ROUTING_MODE,
    SAFETY_NETS,
    STRATUM_MODE,
    SYMBOL_KIND,
    VERIFICATION_ORACLE,
)
from agent_director_db.models.config_schemas import (
    EProcessState,
    ErrorBudgetPolicy,
    PrescanFacts,
    StageFacts,
    register_config_schema,
    register_text_guard,
)

# A Git object name: SHA-1 (40) or SHA-256 (64), lowercase hexadecimal. A
# per-repository tightening to one length belongs to the repository binding.
GIT_SHA_PATTERN = "^([0-9a-f]{40}|[0-9a-f]{64})$"
_NOT_BLANK = "btrim({column}) <> ''"
# A profile's override is a downward move of the inferred floor and lapses after
# 90 days. The tier compares as text: every value is ``T`` and one digit.
_OVERRIDE_TOGETHER = (
    "((override_tier IS NULL) = (override_justification IS NULL)"
    " AND (override_tier IS NULL) = (overridden_by_user_id IS NULL)"
    " AND (override_tier IS NULL) = (override_attested_at IS NULL)"
    " AND (override_tier IS NULL) = (override_expires_at IS NULL))"
)
_OVERRIDE_EXPIRY = (
    "override_expires_at IS NULL OR (override_expires_at > override_attested_at"
    " AND (override_expires_at AT TIME ZONE 'UTC')"
    " <= (override_attested_at AT TIME ZONE 'UTC') + interval '90 days')"
)
_ZONE_SIGN_OFF_TOGETHER = (
    "((justification IS NULL) = (attested_by_user_id IS NULL)"
    " AND (justification IS NULL) = (attested_at IS NULL)"
    " AND (justification IS NULL) = (expires_at IS NULL))"
)
_ZONE_SIGN_OFF_EXPIRY = (
    "expires_at IS NULL OR (expires_at > attested_at"
    " AND (expires_at AT TIME ZONE 'UTC')"
    " <= (attested_at AT TIME ZONE 'UTC') + interval '90 days')"
)
_COMPUTED_TIER = (
    "CASE WHEN financial_compliance = 'regulated_pci_hipaa_soc2'"
    " OR fips199 = 'high_pii_secrets_authoritative_state'"
    " OR audience = 'public_multitenant_untrusted' THEN 'T3'"
    " WHEN audience = 'customer_facing'"
    " OR financial_compliance = 'direct_revenue_or_billing' THEN 'T2'"
    " WHEN audience = 'internal_tailnet' THEN 'T1' ELSE 'T0' END"
)
_GRADUATION_EXPIRY = (
    "graduation_expires_at IS NULL OR (graduation_expires_at > graduated_at"
    " AND (graduation_expires_at AT TIME ZONE 'UTC')"
    " <= (graduated_at AT TIME ZONE 'UTC') + interval '90 days')"
)


def _project_fk() -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["owner_id", "project_id"],
        ["projects.owner_id", "projects.id"],
        ondelete="RESTRICT",
    )


def _child_fk(column: str, target: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["project_id", column],
        [f"{target}.project_id", f"{target}.id"],
        ondelete="RESTRICT",
    )


def _created_at() -> Mapped[datetime]:
    return mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


def _not_blank(column: str, *, name: str) -> CheckConstraint:
    return CheckConstraint(_NOT_BLANK.format(column=column), name=name)


class ProjectRiskProfile(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One version of a project's risk profile. Append-only: a change is a new version,
    numbered one above the project's highest (a trigger enforces it).

    The six operator answers are ``NOT NULL`` and have no default, so a missing
    answer can never read as the lowest tier. ``computed_tier`` is generated from
    them and cannot be written. A downward override of ``inferred_floor_tier``
    carries its justification, the user who attested it and an expiry within 90
    days; the five override columns are all set or all empty. An answer always
    names a human (``answered_by_user_id``): there is no actor-kind column, so a
    virtual developer or an agent cannot answer.
    """

    __tablename__ = "project_risk_profiles"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    profile_version: Mapped[int] = mapped_column(Integer, nullable=False)
    prescan_facts: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    inferred_floor_tier: Mapped[str] = mapped_column(Text, nullable=False)
    audience: Mapped[str] = mapped_column(Text, nullable=False)
    financial_compliance: Mapped[str] = mapped_column(Text, nullable=False)
    fips199: Mapped[str] = mapped_column(Text, nullable=False)
    safety_nets: Mapped[str] = mapped_column(Text, nullable=False)
    verification_oracle: Mapped[str] = mapped_column(Text, nullable=False)
    landing_posture: Mapped[str] = mapped_column(Text, nullable=False)
    answered_by_user_id: Mapped[str] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    computed_tier: Mapped[str] = mapped_column(
        Text, Computed(_COMPUTED_TIER, persisted=True), nullable=False
    )
    override_tier: Mapped[str | None] = mapped_column(Text, nullable=True)
    override_justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    overridden_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    override_attested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    override_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    error_budget_policy: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    created_at: Mapped[datetime] = _created_at()

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            UniqueConstraint("project_id", "profile_version"),
            CheckConstraint("profile_version >= 1", name="profile_version_positive"),
            RISK_TIER.check("inferred_floor_tier", name="inferred_floor_tier_values"),
            RISK_TIER.check("computed_tier", name="computed_tier_values"),
            RISK_TIER.check("override_tier", name="override_tier_values"),
            AUDIENCE.check("audience", name="audience_values"),
            FINANCIAL_COMPLIANCE.check(
                "financial_compliance", name="financial_compliance_values"
            ),
            FIPS199.check("fips199", name="fips199_values"),
            SAFETY_NETS.check("safety_nets", name="safety_nets_values"),
            VERIFICATION_ORACLE.check(
                "verification_oracle", name="verification_oracle_values"
            ),
            LANDING_POSTURE.check("landing_posture", name="landing_posture_values"),
            CheckConstraint(
                'override_tier IS NULL OR override_tier COLLATE "C"'
                ' < inferred_floor_tier COLLATE "C"',
                name="override_below_floor",
            ),
            CheckConstraint(_OVERRIDE_TOGETHER, name="override_all_or_none"),
            CheckConstraint(
                "override_justification IS NULL OR btrim(override_justification) <> ''",
                name="override_justification_not_blank",
            ),
            CheckConstraint(_OVERRIDE_EXPIRY, name="override_expiry_within_90_days"),
            CheckConstraint(
                "jsonb_typeof(prescan_facts) = 'object'",
                name="prescan_facts_is_object",
            ),
            CheckConstraint(
                "jsonb_typeof(error_budget_policy) = 'object'",
                name="error_budget_policy_is_object",
            ),
        )


class PathZoneOverride(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """The tier of a path glob in one repository, as part of one profile version. Append-only.

    A zone is written in the transaction that writes its profile (a trigger), so a
    stored profile never gains one. A tier below the profile's
    ``inferred_floor_tier``, the value the profile's own override is measured
    against, needs a sign-off (a trigger): a justification, the user who attested
    it, the time and an expiry within 90 days, all set or all empty. A lapsed or
    imported sign-off no longer lowers anything; the reader applies that.
    """

    __tablename__ = "path_zone_overrides"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    risk_profile_id: Mapped[str] = mapped_column(IdText, nullable=False)
    repo_binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    path_glob: Mapped[str] = mapped_column(Text, nullable=False)
    tier: Mapped[str] = mapped_column(Text, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    attested_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    attested_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = _created_at()

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("risk_profile_id", "project_risk_profiles"),
            _child_fk("repo_binding_id", "repo_bindings"),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            # Deferred, so a reordering inside one transaction passes.
            UniqueConstraint(
                "risk_profile_id", "position", deferrable=True, initially="DEFERRED"
            ),
            RISK_TIER.check("tier", name="tier_values"),
            CheckConstraint("position >= 0", name="position_nonnegative"),
            _not_blank("path_glob", name="path_glob_not_blank"),
            CheckConstraint(_ZONE_SIGN_OFF_TOGETHER, name="sign_off_all_or_none"),
            CheckConstraint(
                "justification IS NULL OR btrim(justification) <> ''",
                name="justification_not_blank",
            ),
            CheckConstraint(_ZONE_SIGN_OFF_EXPIRY, name="expiry_within_90_days"),
        )


class PrRiskEvaluation(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One evaluation of a pull request by the risk funnel. Append-only.

    ``stage_facts`` holds the facts each stage derived, never prose.
    ``verdict_rule_version`` names the deterministic rule that produced
    ``verdict``. ``base_sha`` and ``head_sha`` are lowercase Git object names.
    ``lineage_root_id`` names a root task, never a child.
    """

    __tablename__ = "pr_risk_evaluations"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    repo_binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    pr_number: Mapped[int] = mapped_column(Integer, nullable=False)
    base_sha: Mapped[str] = mapped_column(Text, nullable=False)
    head_sha: Mapped[str] = mapped_column(Text, nullable=False)
    change_stratum: Mapped[str] = mapped_column(Text, nullable=False)
    routing_mode: Mapped[str] = mapped_column(Text, nullable=False)
    stage_facts: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    verdict: Mapped[str] = mapped_column(Text, nullable=False)
    verdict_rule_version: Mapped[str] = mapped_column(Text, nullable=False)
    lineage_root_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("repo_binding_id", "repo_bindings"),
            # A root is its own lineage root, so the column is compared with both.
            ForeignKeyConstraint(
                ["project_id", "lineage_root_id", "lineage_root_id"],
                ["tasks.project_id", "tasks.id", "tasks.lineage_root_id"],
                name="fk_pr_risk_evaluations_project_id_lineage_root_id_tasks",
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            Index(
                "ix_pr_risk_evaluations_project_id_lineage_root_id",
                "project_id",
                "lineage_root_id",
            ),
            UniqueConstraint("project_id", "id"),
            # The target of a dormant symbol's evaluation: one of its repository.
            UniqueConstraint("project_id", "repo_binding_id", "id"),
            Index(
                "ix_pr_risk_evaluations_repo_binding_id_pr_number_evaluated_at",
                "repo_binding_id",
                "pr_number",
                "evaluated_at",
            ),
            ROUTING_MODE.check("routing_mode", name="routing_mode_values"),
            CheckConstraint("pr_number >= 1", name="pr_number_positive"),
            CheckConstraint(f"base_sha ~ '{GIT_SHA_PATTERN}'", name="base_sha_format"),
            CheckConstraint(f"head_sha ~ '{GIT_SHA_PATTERN}'", name="head_sha_format"),
            _not_blank("change_stratum", name="change_stratum_not_blank"),
            _not_blank("verdict", name="verdict_not_blank"),
            _not_blank("verdict_rule_version", name="verdict_rule_version_not_blank"),
            CheckConstraint(
                "jsonb_typeof(stage_facts) = 'object'", name="stage_facts_is_object"
            ),
        )


class ModuleReviewCheckpoint(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A human's approval of a module's cumulative diff at one commit. Append-only.

    The history is the table; ``current_module_review_checkpoints`` lists the
    latest row of each module. ``review_decision_id`` cites a human
    ``module_review_approval`` decision of the same project with the outcome
    ``accept``, made by ``reviewed_by_user_id`` (a trigger enforces it).
    """

    __tablename__ = "module_review_checkpoints"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    repo_binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    module_path: Mapped[str] = mapped_column(IdText, nullable=False)
    last_human_reviewed_sha: Mapped[str] = mapped_column(Text, nullable=False)
    reviewed_by_user_id: Mapped[str] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    review_decision_id: Mapped[str] = mapped_column(IdText, nullable=False)
    reviewed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("repo_binding_id", "repo_bindings"),
            _child_fk("review_decision_id", "decisions"),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            # The target of the registry's clearing key: only a review of this
            # module can clear one of its symbols.
            UniqueConstraint("repo_binding_id", "module_path", "id"),
            # One approval backs one checkpoint.
            UniqueConstraint("review_decision_id"),
            CheckConstraint(
                f"last_human_reviewed_sha ~ '{GIT_SHA_PATTERN}'",
                name="last_human_reviewed_sha_format",
            ),
            _not_blank("module_path", name="module_path_not_blank"),
        )


class DormantSymbolRegistry(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A symbol introduced without review, kept until a human reviews its module.

    A symbol is active while it is not cleared, and at most one active row exists
    per symbol of a module. The one permitted update clears it, once, with a
    checkpoint of the same repository and module, and the evaluation that
    introduced it is one of the same repository (composite foreign keys).
    Rows are never deleted: the lookup is repository-wide and has no time limit.
    """

    __tablename__ = "dormant_symbol_registry"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    repo_binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    module_path: Mapped[str] = mapped_column(IdText, nullable=False)
    symbol: Mapped[str] = mapped_column(Text, nullable=False)
    symbol_kind: Mapped[str] = mapped_column(Text, nullable=False)
    introduced_sha: Mapped[str] = mapped_column(Text, nullable=False)
    introduced_evaluation_id: Mapped[str] = mapped_column(IdText, nullable=False)
    cleared_by_checkpoint_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    cleared_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = _created_at()

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("repo_binding_id", "repo_bindings"),
            ForeignKeyConstraint(
                ["project_id", "repo_binding_id", "introduced_evaluation_id"],
                [
                    "pr_risk_evaluations.project_id",
                    "pr_risk_evaluations.repo_binding_id",
                    "pr_risk_evaluations.id",
                ],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["repo_binding_id", "module_path", "cleared_by_checkpoint_id"],
                [
                    "module_review_checkpoints.repo_binding_id",
                    "module_review_checkpoints.module_path",
                    "module_review_checkpoints.id",
                ],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            Index(
                "ix_dormant_symbol_registry_introduced_evaluation_id",
                "project_id",
                "repo_binding_id",
                "introduced_evaluation_id",
            ),
            Index(
                "ix_dormant_symbol_registry_cleared_by_checkpoint_id",
                "repo_binding_id",
                "module_path",
                "cleared_by_checkpoint_id",
            ),
            UniqueConstraint("project_id", "id"),
            Index(
                "uq_dormant_symbol_registry_active_symbol",
                "repo_binding_id",
                "module_path",
                "symbol",
                unique=True,
                postgresql_where=text("cleared_at IS NULL"),
            ),
            SYMBOL_KIND.check("symbol_kind", name="symbol_kind_values"),
            CheckConstraint(
                f"introduced_sha ~ '{GIT_SHA_PATTERN}'", name="introduced_sha_format"
            ),
            CheckConstraint(
                "((cleared_at IS NULL) = (cleared_by_checkpoint_id IS NULL))",
                name="cleared_at_matches_checkpoint",
            ),
            _not_blank("module_path", name="module_path_not_blank"),
            _not_blank("symbol", name="symbol_not_blank"),
        )


class PrOperatorGrade(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A human operator's grade of an evaluated pull request. Append-only.

    ``REVIEW_IN_FUTURE`` carries a severity and a miss tag; the other verdicts
    carry neither. ``grader_user_id`` is required and there is no actor-kind
    column, so only a human can grade. A grade becomes a calibration label 60
    days after it was made (``matured_pr_operator_grades``).

    A person has one native grade per evaluation. A correction is a new row whose
    ``replaces_grade_id`` names the grade it replaces: one of the same person,
    evaluation and origin, replaced once. The replaced grade no longer counts and
    the new one matures from its own time.
    """

    __tablename__ = "pr_operator_grades"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    evaluation_id: Mapped[str] = mapped_column(IdText, nullable=False)
    verdict: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str | None] = mapped_column(Text, nullable=True)
    miss_tag: Mapped[str | None] = mapped_column(Text, nullable=True)
    grader_user_id: Mapped[str] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    replaces_grade_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    graded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("evaluation_id", "pr_risk_evaluations"),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            ForeignKeyConstraint(
                [
                    "project_id",
                    "evaluation_id",
                    "grader_user_id",
                    "origin",
                    "replaces_grade_id",
                ],
                [
                    "pr_operator_grades.project_id",
                    "pr_operator_grades.evaluation_id",
                    "pr_operator_grades.grader_user_id",
                    "pr_operator_grades.origin",
                    "pr_operator_grades.id",
                ],
                ondelete="RESTRICT",
            ),
            # The target of a correction; it also serves the lookup by evaluation.
            UniqueConstraint(
                "project_id", "evaluation_id", "grader_user_id", "origin", "id"
            ),
            UniqueConstraint("replaces_grade_id"),
            Index(
                "uq_pr_operator_grades_native_original",
                "evaluation_id",
                "grader_user_id",
                unique=True,
                postgresql_where=text(
                    "origin = 'native' AND replaces_grade_id IS NULL"
                ),
            ),
            CheckConstraint(
                "replaces_grade_id IS DISTINCT FROM id", name="replaces_is_not_self"
            ),
            GRADE_VERDICT.check("verdict", name="verdict_values"),
            GRADE_SEVERITY.check("severity", name="severity_values"),
            MISS_TAG.check("miss_tag", name="miss_tag_values"),
            CheckConstraint(
                "((verdict = 'REVIEW_IN_FUTURE') = (severity IS NOT NULL))",
                name="severity_matches_verdict",
            ),
            CheckConstraint(
                "((verdict = 'REVIEW_IN_FUTURE') = (miss_tag IS NOT NULL))",
                name="miss_tag_matches_verdict",
            ),
        )


class PrGradeOutcome(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A revert or incident observed after a grade. Append-only.

    The outcome is its own row, so the grade stays immutable; any outcome makes
    the grade's loss 1.0 in ``pr_grade_losses``.
    """

    __tablename__ = "pr_grade_outcomes"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    grade_id: Mapped[str] = mapped_column(IdText, nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    evidence_ref: Mapped[str] = mapped_column(Text, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("grade_id", "pr_operator_grades"),
            UniqueConstraint("owner_id", "id"),
            Index("ix_pr_grade_outcomes_project_id_grade_id", "project_id", "grade_id"),
            UniqueConstraint("project_id", "id"),
            GRADE_OUTCOME.check("outcome", name="outcome_values"),
            _not_blank("evidence_ref", name="evidence_ref_not_blank"),
        )


class StratumCalibrationState(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """The calibration state of one autonomy unit: repository, zone, stratum, author family.

    The row is mutable: the calibration engine updates it. The unit is
    immutable, and a graduation out of ``SHADOW`` needs ``graduated_at``, an
    expiry within 90 days, and ``graduation_decision_id``, which must cite a
    human ``stratum_graduation`` decision whose subject is this row and whose
    outcome is ``accept`` (a trigger enforces it). A graduation set by an update
    is current and cites a native decision, also on an imported row, and its
    expiry can move earlier but never later. ``e_process_state`` is the engine's
    own document and accepts any field.
    """

    __tablename__ = "stratum_calibration_state"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    repo_binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    zone: Mapped[str] = mapped_column(Text, nullable=False)
    change_stratum: Mapped[str] = mapped_column(Text, nullable=False)
    author_family: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'SHADOW'")
    )
    alpha: Mapped[Decimal] = mapped_column(Numeric(5, 4), nullable=False)
    n_min: Mapped[int] = mapped_column(Integer, nullable=False)
    n_observed: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    graduated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    graduation_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    graduation_decision_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    breaker_tripped_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    honeypot_frozen_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    canary_sample_rate: Mapped[Decimal] = mapped_column(
        Numeric(4, 3), nullable=False, server_default=text("0.100")
    )
    e_process_state: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            _child_fk("repo_binding_id", "repo_bindings"),
            _child_fk("graduation_decision_id", "decisions"),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            UniqueConstraint(
                "repo_binding_id", "zone", "change_stratum", "author_family"
            ),
            # One decision backs one graduation.
            UniqueConstraint("graduation_decision_id"),
            STRATUM_MODE.check("mode", name="mode_values"),
            CheckConstraint(
                "mode = 'SHADOW' OR graduated_at IS NOT NULL",
                name="graduated_mode_needs_graduated_at",
            ),
            CheckConstraint("alpha > 0 AND alpha < 1", name="alpha_range"),
            CheckConstraint("n_min > 0", name="n_min_positive"),
            CheckConstraint("n_observed >= 0", name="n_observed_nonnegative"),
            CheckConstraint(
                "canary_sample_rate >= 0 AND canary_sample_rate <= 1",
                name="canary_sample_rate_range",
            ),
            CheckConstraint(
                "((graduated_at IS NULL) = (graduation_expires_at IS NULL))",
                name="graduation_times_together",
            ),
            CheckConstraint(
                _GRADUATION_EXPIRY, name="graduation_expiry_within_90_days"
            ),
            CheckConstraint(
                "graduated_at IS NULL OR graduation_decision_id IS NOT NULL",
                name="graduation_has_decision",
            ),
            _not_blank("zone", name="zone_not_blank"),
            _not_blank("change_stratum", name="change_stratum_not_blank"),
            _not_blank("author_family", name="author_family_not_blank"),
            CheckConstraint(
                "jsonb_typeof(e_process_state) = 'object'",
                name="e_process_state_is_object",
            ),
        )


register_config_schema(ProjectRiskProfile, "prescan_facts", PrescanFacts)
register_config_schema(ProjectRiskProfile, "error_budget_policy", ErrorBudgetPolicy)
register_config_schema(PrRiskEvaluation, "stage_facts", StageFacts)
register_config_schema(StratumCalibrationState, "e_process_state", EProcessState)
register_text_guard(PrGradeOutcome, "evidence_ref")

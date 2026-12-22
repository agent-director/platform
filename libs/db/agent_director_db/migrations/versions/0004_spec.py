"""spec

Revision ID: 0004_spec
Revises: 0003_catalogue
Create Date: 2026-12-22 17:05:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from agent_director_db.migrations import helpers

revision: str = "0004_spec"
down_revision: str | Sequence[str] | None = "0003_catalogue"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every CHECK and pattern below is a frozen literal: this revision never imports
# the models, the id registry or contracts, so those render the same schema
# forever. Changing one later needs a new revision.
_NOT_AN_ID = (
    "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken"
    "|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident"
    "|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy"
    "|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task"
    "|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)"
    "-[a-z][a-z0-9]{23}$'"
)
_ACTOR_KINDS = "'human', 'virtual_developer', 'agent', 'system'"
_PHASES = "'questions', 'research', 'design', 'outline', 'implement', 'publish'"
_OVERRIDES = (
    "auto_advance_questions_to_research_override",
    "auto_advance_research_to_design_override",
    "auto_advance_design_to_outline_override",
    "auto_advance_outline_to_implement_override",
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


def _timestamp(name: str) -> sa.Column[object]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()"),
        nullable=False,
    )


def upgrade() -> None:
    op.create_table(
        "tasks",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("task_origin", sa.Text(), nullable=False),
        sa.Column("workflow_profile", sa.Text(), nullable=False),
        sa.Column("workflow_profile_overridden_by", sa.Text(), nullable=True),
        sa.Column("parent_task_id", sa.Text(), nullable=True),
        sa.Column("lineage_root_id", sa.Text(), nullable=False),
        sa.Column("change_class", sa.Text(), nullable=True),
        *[sa.Column(column, sa.Boolean(), nullable=True) for column in _OVERRIDES],
        sa.Column("auto_advance_overridden_by", sa.Text(), nullable=True),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("tasks"),
        _id_check("tasks", "task"),
        sa.CheckConstraint(
            "task_origin IN ('operator', 'github_event', 'supervisor', 'agent')",
            name=op.f("ck_tasks_task_origin_values"),
        ),
        sa.CheckConstraint(
            "workflow_profile IN ('oneshot', 'outline', 'full', 'freeform')",
            name=op.f("ck_tasks_workflow_profile_values"),
        ),
        sa.CheckConstraint(
            "change_class IN ('structural', 'behavioral', 'security_or_governance')",
            name=op.f("ck_tasks_change_class_values"),
        ),
        sa.CheckConstraint(
            "workflow_profile = 'full' OR task_origin = 'operator'",
            name=op.f("ck_tasks_light_profile_needs_operator"),
        ),
        sa.CheckConstraint(
            "parent_task_id IS NOT NULL OR lineage_root_id = id",
            name=op.f("ck_tasks_root_is_own_lineage_root"),
        ),
        sa.CheckConstraint(
            "parent_task_id IS DISTINCT FROM id",
            name=op.f("ck_tasks_parent_is_not_self"),
        ),
        sa.CheckConstraint(
            "((auto_advance_questions_to_research_override IS NOT NULL"
            " OR auto_advance_research_to_design_override IS NOT NULL"
            " OR auto_advance_design_to_outline_override IS NOT NULL"
            " OR auto_advance_outline_to_implement_override IS NOT NULL)"
            " = (auto_advance_overridden_by IS NOT NULL))",
            name=op.f("ck_tasks_override_has_attribution"),
        ),
        _owner_fk("tasks"),
        _project_fk("tasks"),
        _user_fk("tasks", "workflow_profile_overridden_by"),
        _user_fk("tasks", "auto_advance_overridden_by"),
        sa.ForeignKeyConstraint(
            ["project_id", "parent_task_id"],
            ["tasks.project_id", "tasks.id"],
            name=op.f("fk_tasks_project_id_parent_task_id_tasks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "lineage_root_id"],
            ["tasks.project_id", "tasks.id"],
            name=op.f("fk_tasks_project_id_lineage_root_id_tasks"),
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tasks")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_tasks_owner_id_id")),
        sa.UniqueConstraint("project_id", "id", name=op.f("uq_tasks_project_id_id")),
    )
    op.create_index(op.f("ix_tasks_owner_id"), "tasks", ["owner_id"], unique=False)

    op.create_table(
        "spec_artifacts",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("artifact_class", sa.Text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("shadow_repo_path", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.Text(), nullable=False),
        sa.Column("blob_object_key", sa.Text(), nullable=True),
        sa.Column("created_by_actor_kind", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", sa.Text(), nullable=True),
        sa.Column(
            "auto_advanced",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("auto_advanced_actor_kind", sa.Text(), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("spec_artifacts"),
        _id_check("spec_artifacts", "artifact"),
        sa.CheckConstraint(
            "kind IN ('questions', 'research', 'design', 'outline', 'plan')",
            name=op.f("ck_spec_artifacts_kind_values"),
        ),
        sa.CheckConstraint(
            "artifact_class IN ('result', 'evidence')",
            name=op.f("ck_spec_artifacts_artifact_class_values"),
        ),
        sa.CheckConstraint(
            f"created_by_actor_kind IN ({_ACTOR_KINDS})",
            name=op.f("ck_spec_artifacts_created_by_actor_kind_values"),
        ),
        sa.CheckConstraint(
            f"auto_advanced_actor_kind IN ({_ACTOR_KINDS})",
            name=op.f("ck_spec_artifacts_auto_advanced_actor_kind_values"),
        ),
        sa.CheckConstraint(
            "artifact_class = 'result'",
            name=op.f("ck_spec_artifacts_artifact_class_is_result"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_spec_artifacts_slug_format"),
        ),
        sa.CheckConstraint(_NOT_AN_ID, name=op.f("ck_spec_artifacts_slug_not_an_id")),
        sa.CheckConstraint(
            "seq BETWEEN 1 AND 99", name=op.f("ck_spec_artifacts_seq_range")
        ),
        sa.CheckConstraint(
            "shadow_repo_path = task_id || '/' || lpad(seq::text, 2, '0')"
            " || '-' || kind || '-' || slug || '.md'",
            name=op.f("ck_spec_artifacts_shadow_repo_path_format"),
        ),
        sa.CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_spec_artifacts_content_sha256_format"),
        ),
        sa.CheckConstraint(
            "((created_by_actor_kind = 'human') = (created_by_user_id IS NOT NULL))",
            name=op.f("ck_spec_artifacts_human_creator_has_user"),
        ),
        sa.CheckConstraint(
            "((auto_advanced) = (auto_advanced_actor_kind IS NOT NULL))",
            name=op.f("ck_spec_artifacts_auto_advanced_has_actor"),
        ),
        _owner_fk("spec_artifacts"),
        _project_fk("spec_artifacts"),
        _user_fk("spec_artifacts", "created_by_user_id"),
        sa.ForeignKeyConstraint(
            ["project_id", "task_id"],
            ["tasks.project_id", "tasks.id"],
            name=op.f("fk_spec_artifacts_project_id_task_id_tasks"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_spec_artifacts")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_spec_artifacts_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_spec_artifacts_project_id_id")
        ),
        sa.UniqueConstraint(
            "task_id", "seq", name=op.f("uq_spec_artifacts_task_id_seq")
        ),
    )
    op.create_index(
        op.f("ix_spec_artifacts_owner_id"), "spec_artifacts", ["owner_id"], unique=False
    )

    op.create_table(
        "spec_artifact_phases",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("artifact_id", sa.Text(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("change_class", sa.Text(), nullable=False),
        sa.Column("door_class", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("spec_artifact_phases"),
        sa.CheckConstraint(
            "change_class IN ('structural', 'behavioral', 'security_or_governance')",
            name=op.f("ck_spec_artifact_phases_change_class_values"),
        ),
        sa.CheckConstraint(
            "door_class IN ('expand', 'migrate', 'contract')",
            name=op.f("ck_spec_artifact_phases_door_class_values"),
        ),
        _owner_fk("spec_artifact_phases"),
        _project_fk("spec_artifact_phases"),
        sa.ForeignKeyConstraint(
            ["project_id", "artifact_id"],
            ["spec_artifacts.project_id", "spec_artifacts.id"],
            name=op.f("fk_spec_artifact_phases_project_id_artifact_id_spec_artifacts"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "artifact_id", "position", name=op.f("pk_spec_artifact_phases")
        ),
    )
    op.create_index(
        op.f("ix_spec_artifact_phases_owner_id"),
        "spec_artifact_phases",
        ["owner_id"],
        unique=False,
    )

    op.create_table(
        "spec_artifact_approvals",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("artifact_id", sa.Text(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        _timestamp("decided_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("spec_artifact_approvals"),
        _id_check("spec_artifact_approvals", "approval"),
        sa.CheckConstraint(
            "surface IN ('ui', 'cli', 'acp', 'slack', 'api', 'break_glass')",
            name=op.f("ck_spec_artifact_approvals_surface_values"),
        ),
        sa.CheckConstraint(
            "actor_kind IN ('human', 'virtual_developer')",
            name=op.f("ck_spec_artifact_approvals_actor_kind_values"),
        ),
        sa.CheckConstraint(
            "((actor_kind = 'human') = (user_id IS NOT NULL))",
            name=op.f("ck_spec_artifact_approvals_human_has_user"),
        ),
        _owner_fk("spec_artifact_approvals"),
        _project_fk("spec_artifact_approvals"),
        _user_fk("spec_artifact_approvals", "user_id"),
        sa.ForeignKeyConstraint(
            ["project_id", "artifact_id"],
            ["spec_artifacts.project_id", "spec_artifacts.id"],
            name=op.f(
                "fk_spec_artifact_approvals_project_id_artifact_id_spec_artifacts"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_spec_artifact_approvals")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_spec_artifact_approvals_owner_id_id")
        ),
    )
    op.create_index(
        op.f("ix_spec_artifact_approvals_owner_id"),
        "spec_artifact_approvals",
        ["owner_id"],
        unique=False,
    )

    op.create_table(
        "phase_transitions",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=False),
        sa.Column("run_id", sa.Text(), nullable=True),
        sa.Column("from_phase", sa.Text(), nullable=False),
        sa.Column("to_phase", sa.Text(), nullable=False),
        sa.Column("gated_artifact_id", sa.Text(), nullable=True),
        sa.Column(
            "auto_advanced",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("auto_advance_basis", sa.Text(), nullable=True),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", sa.Text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("phase_transitions"),
        _id_check("phase_transitions", "transition"),
        sa.CheckConstraint(
            f"from_phase IN ({_PHASES})",
            name=op.f("ck_phase_transitions_from_phase_values"),
        ),
        sa.CheckConstraint(
            f"to_phase IN ({_PHASES})",
            name=op.f("ck_phase_transitions_to_phase_values"),
        ),
        sa.CheckConstraint(
            "auto_advance_basis IN ('project_flag', 'task_override', 'graduation_6_7b')",
            name=op.f("ck_phase_transitions_auto_advance_basis_values"),
        ),
        sa.CheckConstraint(
            f"actor_kind IN ({_ACTOR_KINDS})",
            name=op.f("ck_phase_transitions_actor_kind_values"),
        ),
        sa.CheckConstraint(
            "((auto_advanced) = (auto_advance_basis IS NOT NULL))",
            name=op.f("ck_phase_transitions_auto_advanced_has_basis"),
        ),
        sa.CheckConstraint(
            "to_phase <> 'publish' OR NOT auto_advanced"
            " OR auto_advance_basis = 'graduation_6_7b'",
            name=op.f("ck_phase_transitions_publish_not_auto_advanced"),
        ),
        sa.CheckConstraint(
            "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
            name=op.f("ck_phase_transitions_human_actor_has_user"),
        ),
        _owner_fk("phase_transitions"),
        _project_fk("phase_transitions"),
        _user_fk("phase_transitions", "actor_user_id"),
        sa.ForeignKeyConstraint(
            ["project_id", "task_id"],
            ["tasks.project_id", "tasks.id"],
            name=op.f("fk_phase_transitions_project_id_task_id_tasks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "gated_artifact_id"],
            ["spec_artifacts.project_id", "spec_artifacts.id"],
            name=op.f(
                "fk_phase_transitions_project_id_gated_artifact_id_spec_artifacts"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_phase_transitions")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_phase_transitions_owner_id_id")
        ),
    )
    op.create_index(
        op.f("ix_phase_transitions_owner_id"),
        "phase_transitions",
        ["owner_id"],
        unique=False,
    )

    # A child's lineage root equals its parent's, and the lineage columns never
    # change afterwards. The parent pointer is immutable too, so a lineage can
    # never be rewired into a cycle.
    helpers.create_lineage_parent_trigger(op, "tasks")
    helpers.make_immutable_columns(
        op, "tasks", ["lineage_root_id", "task_origin", "project_id", "parent_task_id"]
    )
    helpers.make_append_only(
        op,
        "spec_artifacts",
        allowed_update=helpers.AllowedUpdate(
            columns=["auto_advanced", "auto_advanced_actor_kind"],
            condition_sql=(
                "NOT OLD.auto_advanced AND NEW.auto_advanced"
                " AND NEW.auto_advanced_actor_kind IS NOT NULL"
            ),
        ),
    )
    helpers.make_append_only(op, "spec_artifact_phases")
    helpers.make_append_only(op, "spec_artifact_approvals")
    helpers.make_append_only(op, "phase_transitions")

    # Imported approvals are never fresh attestations.
    helpers.create_view(
        op,
        "effective_spec_artifact_approvals",
        "SELECT id, owner_id, project_id, artifact_id, actor_kind, user_id, surface,"
        " decided_at, origin, import_batch_id, imported_at"
        " FROM public.spec_artifact_approvals WHERE origin = 'native'",
    )


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")

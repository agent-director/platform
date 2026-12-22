"""runs_audit

Revision ID: 0005_runs_audit
Revises: 0004_spec
Create Date: 2026-12-22 18:10:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from agent_director_db.migrations import helpers

revision: str = "0005_runs_audit"
down_revision: str | Sequence[str] | None = "0004_spec"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every CHECK and pattern below is a frozen literal: this revision never imports
# the models, the id registry or contracts, so those render the same schema
# forever. Changing one later needs a new revision.
_SUBJECT_ID = (
    "subject_id ~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess"
    "|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|grade|ident"
    "|import|inst|integ|job|mem|model|outcome|policy|polrev|profile|project|repo"
    "|riskeval|riskprof|run|stratum|symbol|task|transition|user|variant|wedge"
    "|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'"
)
_ACTOR_KINDS = "'human', 'virtual_developer', 'agent', 'system'"
_SURFACES = "'ui', 'cli', 'acp', 'slack', 'api', 'break_glass'"
_PAYLOAD_MAX_BYTES = 65536

# The pattern of ``audit_events.id``, which the purge functions check before
# deleting anything, and the tables whose ``run_id`` keeps a run from being
# purged. Every foreign key into ``runs`` except the events and the fork
# parent must be listed.
_AUDIT_ID_PATTERN = "^audit-[a-z][a-z0-9]{23}$"
_RUN_REFERENCES = ("phase_transitions", "decisions")

# Foreign-key-safe order, children before parents, ending with ``projects``:
# every table that carries a ``project_id`` except ``audit_events``, which the
# purge never touches.
_PURGE_TABLES = (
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


def _timestamp(name: str) -> sa.Column[object]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()"),
        nullable=False,
    )


def _run_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["project_id", "run_id"],
        ["runs.project_id", "runs.id"],
        name=op.f(f"fk_{table}_project_id_run_id_runs"),
        ondelete="RESTRICT",
    )


def _jsonb() -> postgresql.JSONB:
    return postgresql.JSONB(none_as_null=True, astext_type=sa.Text())


def upgrade() -> None:
    op.create_table(
        "runs",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("task_id", sa.Text(), nullable=True),
        sa.Column("temporal_workflow_id", sa.Text(), nullable=False),
        sa.Column("temporal_run_id", sa.Text(), nullable=False),
        sa.Column("parent_run_id", sa.Text(), nullable=True),
        sa.Column("workflow_id", sa.Text(), nullable=True),
        sa.Column("workflow_version", sa.Integer(), nullable=True),
        sa.Column("workflow_profile", sa.Text(), nullable=True),
        sa.Column(
            "status", sa.Text(), server_default=sa.text("'pending'"), nullable=False
        ),
        sa.Column("current_node_key", sa.Text(), nullable=True),
        sa.Column("state_object_key", sa.Text(), nullable=True),
        _timestamp("started_at"),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        *_provenance_columns(),
        *_provenance_checks("runs"),
        _id_check("runs", "run"),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'paused', 'succeeded', 'failed',"
            " 'cancelled')",
            name=op.f("ck_runs_status_values"),
        ),
        sa.CheckConstraint(
            "workflow_profile IN ('oneshot', 'outline', 'full', 'freeform')",
            name=op.f("ck_runs_workflow_profile_values"),
        ),
        sa.CheckConstraint(
            "((workflow_id IS NULL) = (workflow_version IS NULL))",
            name=op.f("ck_runs_workflow_version_matches_workflow"),
        ),
        sa.CheckConstraint(
            "workflow_version IS NULL OR workflow_version >= 1",
            name=op.f("ck_runs_workflow_version_positive"),
        ),
        sa.CheckConstraint(
            "parent_run_id IS DISTINCT FROM id", name=op.f("ck_runs_parent_is_not_self")
        ),
        sa.CheckConstraint(
            "((status = 'succeeded' OR status = 'failed' OR status = 'cancelled')"
            " = (ended_at IS NOT NULL))",
            name=op.f("ck_runs_ended_at_matches_status"),
        ),
        _owner_fk("runs"),
        _project_fk("runs"),
        sa.ForeignKeyConstraint(
            ["project_id", "task_id"],
            ["tasks.project_id", "tasks.id"],
            name=op.f("fk_runs_project_id_task_id_tasks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["project_id", "parent_run_id"],
            ["runs.project_id", "runs.id"],
            name=op.f("fk_runs_project_id_parent_run_id_runs"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "workflow_id"],
            ["workflows.owner_id", "workflows.id"],
            name=op.f("fk_runs_owner_id_workflow_id_workflows"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_runs")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_runs_owner_id_id")),
        sa.UniqueConstraint("project_id", "id", name=op.f("uq_runs_project_id_id")),
        sa.UniqueConstraint(
            "temporal_workflow_id",
            "temporal_run_id",
            name=op.f("uq_runs_temporal_workflow_id_temporal_run_id"),
        ),
    )
    op.create_index(op.f("ix_runs_owner_id"), "runs", ["owner_id"], unique=False)

    op.create_table(
        "run_events",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("run_id", sa.Text(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("node_key", sa.Text(), nullable=True),
        sa.Column(
            "payload", _jsonb(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("payload_object_key", sa.Text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("run_events"),
        _id_check("run_events", "event"),
        sa.CheckConstraint(
            "jsonb_typeof(payload) = 'object'",
            name=op.f("ck_run_events_payload_is_object"),
        ),
        sa.CheckConstraint(
            f"pg_column_size(payload) <= {_PAYLOAD_MAX_BYTES}",
            name=op.f("ck_run_events_payload_size"),
        ),
        _owner_fk("run_events"),
        _project_fk("run_events"),
        _run_fk("run_events"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_run_events")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_run_events_owner_id_id")),
        sa.UniqueConstraint("run_id", "seq", name=op.f("uq_run_events_run_id_seq")),
    )
    op.create_index(
        op.f("ix_run_events_owner_id"), "run_events", ["owner_id"], unique=False
    )

    op.create_table(
        "decisions",
        sa.Column("project_id", sa.Text(), nullable=True),
        sa.Column("decision_kind", sa.Text(), nullable=False),
        sa.Column("subject_type", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.Text(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", sa.Text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("run_id", sa.Text(), nullable=True),
        sa.Column("prompt_object_key", sa.Text(), nullable=True),
        sa.Column("reasoning", sa.Text(), nullable=True),
        sa.Column("research_object_key", sa.Text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("decisions"),
        _id_check("decisions", "decision"),
        sa.CheckConstraint(
            "decision_kind IN ('task_arbitration', 'virtual_developer', 'permission',"
            " 'definition_proposal', 'memory_promotion', 'module_review_approval',"
            " 'stratum_graduation')",
            name=op.f("ck_decisions_decision_kind_values"),
        ),
        sa.CheckConstraint(
            f"actor_kind IN ({_ACTOR_KINDS})",
            name=op.f("ck_decisions_actor_kind_values"),
        ),
        sa.CheckConstraint(
            f"surface IN ({_SURFACES})", name=op.f("ck_decisions_surface_values")
        ),
        sa.CheckConstraint(_SUBJECT_ID, name=op.f("ck_decisions_subject_id_format")),
        sa.CheckConstraint(
            "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
            name=op.f("ck_decisions_human_actor_has_user"),
        ),
        sa.CheckConstraint(
            "run_id IS NULL OR project_id IS NOT NULL",
            name=op.f("ck_decisions_run_needs_project"),
        ),
        _owner_fk("decisions"),
        _project_fk("decisions"),
        _run_fk("decisions"),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_decisions_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_decisions")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_decisions_owner_id_id")),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_decisions_project_id_id")
        ),
    )
    op.create_index(
        op.f("ix_decisions_owner_id"), "decisions", ["owner_id"], unique=False
    )

    op.create_table(
        "audit_events",
        sa.Column("project_id", sa.Text(), nullable=True),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", sa.Text(), nullable=True),
        sa.Column("actor_identity_id", sa.Text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("subject_type", sa.Text(), nullable=True),
        sa.Column("subject_id", sa.Text(), nullable=True),
        sa.Column(
            "details", _jsonb(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("run_id", sa.Text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("audit_events"),
        _id_check("audit_events", "audit"),
        sa.CheckConstraint(
            f"actor_kind IN ({_ACTOR_KINDS})",
            name=op.f("ck_audit_events_actor_kind_values"),
        ),
        sa.CheckConstraint(
            f"surface IN ({_SURFACES})", name=op.f("ck_audit_events_surface_values")
        ),
        sa.CheckConstraint(
            "project_id ~ '^project-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_audit_events_project_id_format"),
        ),
        sa.CheckConstraint(
            "run_id ~ '^run-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_audit_events_run_id_format"),
        ),
        sa.CheckConstraint(_SUBJECT_ID, name=op.f("ck_audit_events_subject_id_format")),
        sa.CheckConstraint(
            "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
            name=op.f("ck_audit_events_human_actor_has_user"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(details) = 'object'",
            name=op.f("ck_audit_events_details_is_object"),
        ),
        _owner_fk("audit_events"),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_audit_events_actor_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["actor_identity_id"],
            ["user_identities.id"],
            name=op.f("fk_audit_events_actor_identity_id_user_identities"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_events")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_audit_events_owner_id_id")),
    )
    op.create_index(
        op.f("ix_audit_events_owner_id"), "audit_events", ["owner_id"], unique=False
    )
    op.create_index(
        "ix_audit_events_project_id_occurred_at",
        "audit_events",
        ["project_id", "occurred_at"],
        unique=False,
    )
    op.create_index(
        "ix_audit_events_event_type_occurred_at",
        "audit_events",
        ["event_type", "occurred_at"],
        unique=False,
    )

    # A phase transition can now name the run that made it.
    op.create_foreign_key(
        op.f("fk_phase_transitions_project_id_run_id_runs"),
        "phase_transitions",
        "runs",
        ["project_id", "run_id"],
        ["project_id", "id"],
        ondelete="RESTRICT",
    )

    helpers.make_immutable_columns(
        op,
        "runs",
        [
            "id",
            "project_id",
            "task_id",
            "parent_run_id",
            "temporal_workflow_id",
            "temporal_run_id",
            "workflow_id",
            "workflow_version",
            "workflow_profile",
            "started_at",
        ],
    )
    helpers.make_append_only(op, "run_events")
    helpers.make_append_only(op, "decisions")
    helpers.make_append_only(op, "audit_events")

    # The two sanctioned deletion paths for append-only rows. They are owned by
    # the migration role and granted to nobody; a reaper role is granted
    # execution later.
    helpers.create_purge_project_function(op, _PURGE_TABLES, _AUDIT_ID_PATTERN)
    helpers.create_purge_runs_function(op, _RUN_REFERENCES, _AUDIT_ID_PATTERN)


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")

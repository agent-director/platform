"""openappa

Revision ID: 0007_openappa
Revises: 0006_risk
Create Date: 2026-12-22 21:10:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.migrations import helpers

revision: str = "0007_openappa"
down_revision: str | Sequence[str] | None = "0006_risk"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every CHECK and pattern below is a frozen literal: this revision never imports
# the models, the id registry or contracts, so those render the same schema
# forever. Changing one later needs a new revision. The trigger bodies come from
# the shared helpers in ``migrations/helpers.py``.
_LAYERS = ("global_base", "project_override", "agent_override")
_NOT_AN_ID = (
    "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken"
    "|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident"
    "|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy"
    "|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task"
    "|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)"
    "-[a-z][a-z0-9]{23}$'"
)
_SHA256_MATCHES = "toml_sha256 = encode(sha256(convert_to(toml_source, 'UTF8')), 'hex')"

# The pattern of ``audit_events.id``, which the purge function checks before
# deleting anything.
_AUDIT_ID_PATTERN = "^audit-[a-z][a-z0-9]{23}$"

# How far before the statement a native revision's publish time may lie.
_PUBLISH_TOLERANCE_SECONDS = 300

# Foreign-key-safe order, children before parents, ending with ``projects``:
# every table that carries a ``project_id`` except ``audit_events``, which the
# purge never touches. The two new binding tables reference no table that carries
# a ``project_id`` and none references ``runs``, so the run purge's list of
# referencing tables does not change.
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
    "project_openappa_battery_bindings",
    "project_openappa_policy_bindings",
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


def _owner_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["owner_id"],
        ["users.id"],
        name=op.f(f"fk_{table}_owner_id_users"),
        ondelete="RESTRICT",
    )


def _owner_ref_fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    """``(owner_id, <column>)`` references ``<target> (owner_id, id)``."""
    return sa.ForeignKeyConstraint(
        ["owner_id", column],
        [f"{target}.owner_id", f"{target}.id"],
        name=op.f(f"fk_{table}_owner_id_{column}_{target}"),
        ondelete="RESTRICT",
    )


def _owner_unique(table: str) -> sa.UniqueConstraint:
    return sa.UniqueConstraint("owner_id", "id", name=op.f(f"uq_{table}_owner_id_id"))


def _timestamp(name: str) -> sa.Column[object]:
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.text("now()"),
        nullable=False,
    )


def _owner_index(table: str) -> None:
    op.create_index(op.f(f"ix_{table}_owner_id"), table, ["owner_id"], unique=False)


def _definition_columns() -> list[sa.Column[object]]:
    return [
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", sa.Text(), nullable=True),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        *_provenance_columns(),
    ]


def _definition_constraints(table: str, prefix: str) -> list[SchemaItem]:
    return [
        *_provenance_checks(table),
        _id_check(table, prefix),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f(f"ck_{table}_name_non_blank")
        ),
        sa.CheckConstraint(_NOT_AN_ID, name=op.f(f"ck_{table}_slug_not_an_id")),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f(f"ck_{table}_slug_format")
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL)"
            " OR (seed_key IS NOT NULL AND seed_version IS NOT NULL"
            " AND seed_content_hash IS NOT NULL)",
            name=op.f(f"ck_{table}_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048",
            name=op.f(f"ck_{table}_description_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f(f"ck_{table}_name_max_length")
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f(f"ck_{table}_override_not_global"),
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR overrides_id <> id",
            name=op.f(f"ck_{table}_override_not_self"),
        ),
        _owner_ref_fk(table, "overrides_id", table),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint("owner_id", "slug", name=op.f(f"uq_{table}_owner_id_slug")),
    ]


def _create_batteries() -> None:
    table = "openappa_batteries"
    op.create_table(
        table,
        sa.Column("integration_id", sa.Text(), nullable=True),
        *_definition_columns(),
        *_definition_constraints(table, "battery"),
        _owner_ref_fk(table, "integration_id", "integrations"),
    )
    _owner_index(table)


def _create_policies() -> None:
    table = "openappa_policies"
    op.create_table(
        table,
        sa.Column("layer", sa.Text(), nullable=False),
        sa.Column("agent_id", sa.Text(), nullable=True),
        *_definition_columns(),
        *_definition_constraints(table, "policy"),
        _in_check(table, "layer", _LAYERS),
        sa.CheckConstraint(
            "((layer = 'agent_override') = (agent_id IS NOT NULL))",
            name=op.f(f"ck_{table}_agent_iff_agent_override"),
        ),
        sa.CheckConstraint(
            "((layer = 'global_base') = is_global)",
            name=op.f(f"ck_{table}_global_iff_global_base"),
        ),
        _owner_ref_fk(table, "agent_id", "agents"),
    )
    _owner_index(table)


def _create_revisions(table: str, prefix: str, parent_column: str, parent: str) -> None:
    op.create_table(
        table,
        sa.Column(parent_column, sa.Text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("toml_source", sa.Text(), nullable=False),
        sa.Column("toml_sha256", sa.Text(), nullable=False),
        sa.Column("published_by_user_id", sa.Text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, prefix),
        sa.CheckConstraint("revision >= 1", name=op.f(f"ck_{table}_revision_positive")),
        sa.CheckConstraint(
            "toml_source <> ''", name=op.f(f"ck_{table}_toml_source_not_empty")
        ),
        sa.CheckConstraint(
            _SHA256_MATCHES, name=op.f(f"ck_{table}_toml_sha256_matches")
        ),
        sa.CheckConstraint(
            "((published_at IS NULL) = (published_by_user_id IS NULL))",
            name=op.f(f"ck_{table}_published_together"),
        ),
        _owner_fk(table),
        _owner_ref_fk(table, parent_column, parent),
        sa.ForeignKeyConstraint(
            ["published_by_user_id"],
            ["users.id"],
            name=op.f(f"fk_{table}_published_by_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint(
            parent_column,
            "revision",
            name=op.f(f"uq_{table}_{parent_column}_revision"),
        ),
    )
    _owner_index(table)


def _create_binding(table: str, entity: str, column: str) -> None:
    op.create_table(
        table,
        sa.Column(column, sa.Text(), nullable=False),
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column(
            "auto_created",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "config",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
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
        _id_check(table, "binding"),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'", name=op.f(f"ck_{table}_config_is_object")
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f(f"fk_{table}_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        _owner_ref_fk(table, column, entity),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint("project_id", "id", name=op.f(f"uq_{table}_project_id_id")),
        sa.UniqueConstraint(
            "project_id", column, name=op.f(f"uq_{table}_project_id_{column}")
        ),
    )
    _owner_index(table)


def upgrade() -> None:
    _create_batteries()
    _create_policies()
    _create_revisions(
        "openappa_policy_revisions", "polrev", "policy_id", "openappa_policies"
    )
    _create_revisions(
        "openappa_battery_revisions", "batrev", "battery_id", "openappa_batteries"
    )
    _create_binding(
        "project_openappa_policy_bindings", "openappa_policies", "openappa_policy_id"
    )
    _create_binding(
        "project_openappa_battery_bindings",
        "openappa_batteries",
        "openappa_battery_id",
    )

    # The override and single-override triggers of the two new definitions. The
    # triggers name every table and column as a literal.
    for binding, entity, column in (
        (
            "project_openappa_policy_bindings",
            "openappa_policies",
            "openappa_policy_id",
        ),
        (
            "project_openappa_battery_bindings",
            "openappa_batteries",
            "openappa_battery_id",
        ),
    ):
        helpers.create_override_triggers(op, entity, binding, column)
        helpers.create_single_override_trigger(op, binding, entity, column)

    # A revision is appended, never changed, apart from the one-time publish
    # stamp. Its number follows the previous one, and a native publish time is the
    # time of the write, so a revision cannot be backdated.
    for table, parent_column in (
        ("openappa_policy_revisions", "policy_id"),
        ("openappa_battery_revisions", "battery_id"),
    ):
        helpers.make_append_only(
            op,
            table,
            allowed_update=helpers.AllowedUpdate(
                columns=["published_by_user_id", "published_at"],
                condition_sql="OLD.published_at IS NULL AND NEW.published_at IS NOT NULL",
            ),
        )
        helpers.create_native_recency_trigger(
            op,
            table,
            "published_at",
            tolerance_seconds=_PUBLISH_TOLERANCE_SECONDS,
            events="INSERT OR UPDATE",
            check_updates_for_all_origins=True,
        )
        helpers.create_sequential_revision_trigger(op, table, parent_column)

    # The current revision is the highest published one, never a stored pointer.
    for view, table, parent_column in (
        (
            "openappa_policy_current_revisions",
            "openappa_policy_revisions",
            "policy_id",
        ),
        (
            "openappa_battery_current_revisions",
            "openappa_battery_revisions",
            "battery_id",
        ),
    ):
        helpers.create_view(
            op,
            view,
            f"SELECT DISTINCT ON (r.{parent_column}) r.id, r.owner_id,"
            f" r.{parent_column}, r.revision, r.toml_source, r.toml_sha256,"
            " r.published_by_user_id, r.published_at, r.origin, r.import_batch_id,"
            f" r.imported_at FROM public.{table} AS r"
            f" WHERE r.published_at IS NOT NULL"
            f" ORDER BY r.{parent_column}, r.revision DESC",
        )

    # Every new project-owned table is purged with its project.
    helpers.create_purge_project_function(op, _PURGE_TABLES, _AUDIT_ID_PATTERN)


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")

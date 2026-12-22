"""identity

Revision ID: 0002_identity
Revises: 0001_roles_and_privileges
Create Date: 2026-12-22 12:53:19.498394
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_identity"
down_revision: str | Sequence[str] | None = "0001_roles_and_privileges"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # The id, slug and login CHECKs are frozen literals: a prefix registered
    # later needs its own revision that rewrites them.
    op.create_table(
        "users",
        sa.Column("login", sa.Text(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column(
            "is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
        sa.Column(
            "is_break_glass",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "platform_role",
            sa.Text(),
            server_default=sa.text("'viewer'"),
            nullable=False,
        ),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_users_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^user-[a-z][a-z0-9]{23}$'", name=op.f("ck_users_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_users_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "login !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_users_login_not_an_id"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_users_origin_values")
        ),
        sa.CheckConstraint(
            "platform_role IN ('admin', 'operator', 'viewer')",
            name=op.f("ck_users_platform_role_values"),
        ),
        sa.CheckConstraint(
            "login = lower(login)", name=op.f("ck_users_login_lowercase")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("login", name=op.f("uq_users_login")),
    )
    op.create_table(
        "projects",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column(
            "state", sa.Text(), server_default=sa.text("'active'"), nullable=False
        ),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("goals", sa.Text(), nullable=True),
        sa.Column(
            "validation_pipeline",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "default_workflow_profile",
            sa.Text(),
            server_default=sa.text("'full'"),
            nullable=False,
        ),
        sa.Column(
            "auto_advance_questions_to_research",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "auto_advance_research_to_design",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "auto_advance_design_to_outline",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "auto_advance_outline_to_implement",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "((state = 'archived') = (archived_at IS NOT NULL))",
            name=op.f("ck_projects_archived_at_matches_state"),
        ),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_projects_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "default_workflow_profile IN ('oneshot', 'outline', 'full', 'freeform')",
            name=op.f("ck_projects_default_workflow_profile_values"),
        ),
        sa.CheckConstraint(
            "id ~ '^project-[a-z][a-z0-9]{23}$'", name=op.f("ck_projects_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_projects_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(validation_pipeline) = 'array'",
            name=op.f("ck_projects_validation_pipeline_is_array"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_projects_origin_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_projects_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f("ck_projects_slug_format")
        ),
        sa.CheckConstraint(
            "state IN ('active', 'archived')", name=op.f("ck_projects_state_values")
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_projects_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_projects")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_projects_owner_id_id")),
        sa.UniqueConstraint("owner_id", "slug", name=op.f("uq_projects_owner_id_slug")),
    )
    op.create_index(
        op.f("ix_projects_owner_id"), "projects", ["owner_id"], unique=False
    )
    op.create_table(
        "user_identities",
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("external_id", sa.Text(), nullable=False),
        sa.Column("tailnet", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "((surface = 'tailscale') = (tailnet IS NOT NULL))",
            name=op.f("ck_user_identities_tailnet_iff_tailscale"),
        ),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_user_identities_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "external_id ~ '^[^[:space:]](.*[^[:space:]])?$'",
            name=op.f("ck_user_identities_external_id_trimmed"),
        ),
        sa.CheckConstraint(
            "id ~ '^ident-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_user_identities_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_user_identities_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_user_identities_origin_values"),
        ),
        sa.CheckConstraint(
            "surface IN ('tailscale', 'cli', 'acp', 'slack', 'break_glass')",
            name=op.f("ck_user_identities_surface_values"),
        ),
        sa.CheckConstraint(
            "surface NOT IN ('tailscale', 'cli') OR external_id = lower(external_id)",
            name=op.f("ck_user_identities_external_id_normalized"),
        ),
        sa.CheckConstraint(
            "tailnet = lower(tailnet) AND tailnet ~ '^[^[:space:]]+$' AND tailnet !~ '\\.$'",
            name=op.f("ck_user_identities_tailnet_normal_form"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_user_identities_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_identities_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_identities")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_user_identities_owner_id_id")
        ),
        sa.UniqueConstraint(
            "surface",
            "tailnet",
            "external_id",
            name=op.f("uq_user_identities_surface_tailnet_external_id"),
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(
        op.f("ix_user_identities_owner_id"),
        "user_identities",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_members",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_members_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_members_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_members_origin_values"),
        ),
        sa.CheckConstraint(
            "role IN ('admin', 'member', 'observer')",
            name=op.f("ck_project_members_role_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_members_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_members_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_project_members_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "project_id", "user_id", name=op.f("pk_project_members")
        ),
    )
    op.create_index(
        op.f("ix_project_members_owner_id"),
        "project_members",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "repo_bindings",
        sa.Column("project_id", sa.Text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("clone_url", sa.Text(), nullable=False),
        sa.Column("default_branch", sa.Text(), nullable=False),
        sa.Column("role_label", sa.Text(), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_repo_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "clone_url !~ '[?#[:space:][:cntrl:]\\\\]'",
            name=op.f("ck_repo_bindings_clone_url_no_query_or_control"),
        ),
        sa.CheckConstraint(
            "clone_url !~ '^https://[^/?#]*@' AND clone_url !~ '^ssh://[^/?#]*:[^/?#]*@'",
            name=op.f("ck_repo_bindings_clone_url_no_credentials"),
        ),
        sa.CheckConstraint(
            "clone_url ~ '^(https|ssh)://'",
            name=op.f("ck_repo_bindings_clone_url_scheme"),
        ),
        sa.CheckConstraint(
            "id ~ '^repo-[a-z][a-z0-9]{23}$'", name=op.f("ck_repo_bindings_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_repo_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_repo_bindings_origin_values"),
        ),
        sa.CheckConstraint(
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_repo_bindings_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_repo_bindings_slug_format"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_repo_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_repo_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_repo_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_repo_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_repo_bindings_project_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "position",
            deferrable=True,
            initially="DEFERRED",
            name=op.f("uq_repo_bindings_project_id_position"),
        ),
        sa.UniqueConstraint(
            "project_id", "slug", name=op.f("uq_repo_bindings_project_id_slug")
        ),
    )
    op.create_index(
        op.f("ix_repo_bindings_owner_id"), "repo_bindings", ["owner_id"], unique=False
    )


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")

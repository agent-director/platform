"""baseline

Revision ID: 0001_baseline
Revises:
Create Date: 2026-12-23
"""

from collections.abc import Sequence
from datetime import timedelta

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.migrations import helpers

revision: str = "0001_baseline"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Every CHECK and pattern below is a frozen literal: this revision never imports
# the models, the id registry or contracts, so those render the same schema
# forever. Before the first release a literal is changed by editing it here;
# from then on a change needs a new revision. The trigger bodies come from the
# shared helpers in ``migrations/helpers.py``.
#
# The sections run in order: roles and privileges, identity, outside accounts and
# their areas, catalogue, spec, runs and audit, risk, OpenAPPA, the limits of every
# timestamp, then the purge functions, which are created once over the final table
# list.


def upgrade() -> None:
    _roles_and_privileges()
    _identity()
    _accounts()
    _catalogue()
    _spec()
    _runs_audit()
    _risk()
    _openappa()
    _permissions()
    _tool_registry()
    _representable_times()
    _purge_functions()
    # Last, once every table exists and every protection is in place.
    helpers.grant_narrowed_roles(op, revision)


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")


def _roles_and_privileges() -> None:
    bind = op.get_bind()
    owner, database_owner, database = bind.execute(
        sa.text(
            "SELECT current_user, pg_get_userbyid(d.datdba), current_database() "
            "FROM pg_database AS d WHERE d.datname = current_database()"
        )
    ).one()
    if owner != database_owner:
        raise RuntimeError(
            f"the migrating role must own database {database!r}; "
            f"expected its owner {database_owner!r}, connected as {owner!r}"
        )
    version = bind.execute(sa.text("SHOW server_version_num")).scalar_one()
    if int(version) < 180000:
        raise RuntimeError("PostgreSQL 18+ required")

    runtime_roles = helpers.runtime_roles()
    probe = helpers.probe_role()

    # Function privileges first, so the trigger function below is born without
    # EXECUTE for PUBLIC.
    for statement in helpers.baseline_grant_statements(
        owner, runtime_roles, probe, alembic_version_exists=True
    ):
        op.execute(sa.text(statement))
    # A narrowed runtime role gets no default privileges; ``grant_narrowed_roles``
    # grants it what it needs at the end of ``upgrade``.
    for statement in helpers.default_privilege_statements(
        owner, helpers.wide_runtime_roles()
    ):
        op.execute(sa.text(statement))
    op.execute(sa.text(helpers.reject_mutation_function_sql(owner)))


# The characters that Python's ``str.isspace`` calls whitespace, whatever the
# locale of the database.
_WHITESPACE = (
    "\\u0009-\\u000D\\u001C-\\u0020\\u0085\\u00A0\\u1680\\u2000-\\u200A"
    "\\u2028\\u2029\\u202F\\u205F\\u3000"
)


def _identity() -> None:
    # The id, slug and login CHECKs are frozen literals: a prefix registered
    # later needs them rewritten.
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
        sa.Column("id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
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
            "login !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
            "login = lower(login COLLATE pg_unicode_fast)",
            name=op.f("ck_users_login_lowercase"),
        ),
        sa.CheckConstraint(
            f"login ~ '^[^{_WHITESPACE}/]([^/]*[^{_WHITESPACE}/])?$'",
            name=op.f("ck_users_login_format"),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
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
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_table(
        "user_identities",
        sa.Column("user_id", _id_text(), nullable=False),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("external_id", sa.Text(), nullable=False),
        sa.Column("tailnet", sa.Text(), nullable=True),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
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
            f"external_id ~ '^[^{_WHITESPACE}](.*[^{_WHITESPACE}])?$'",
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
            "surface NOT IN ('tailscale', 'cli')"
            " OR external_id = lower(external_id COLLATE pg_unicode_fast)",
            name=op.f("ck_user_identities_external_id_normalized"),
        ),
        sa.CheckConstraint(
            "tailnet = lower(tailnet COLLATE pg_unicode_fast)"
            f" AND tailnet ~ '^[^{_WHITESPACE}]+$' AND tailnet !~ '\\.$'",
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
    op.create_table(
        "project_members",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("user_id", _id_text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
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
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("clone_url", sa.Text(), nullable=False),
        sa.Column("default_branch", sa.Text(), nullable=False),
        sa.Column("role_label", sa.Text(), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_repo_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            f"clone_url !~ '[?#\\\\{_WHITESPACE}\\u0001-\\u001F\\u007F-\\u009F]'",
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
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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


def _accounts() -> None:
    op.create_table(
        "data_areas",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        *_owned_columns(),
        *_named_constraints("data_areas", "area"),
    )
    op.create_table(
        "outside_accounts",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("represents_user_id", _id_text(), nullable=True),
        sa.Column("area_id", _id_text(), nullable=False),
        *_owned_columns(),
        *_named_constraints("outside_accounts", "acct"),
        *_provider_checks("outside_accounts"),
        sa.CheckConstraint(
            "kind IN ('person', 'bot', 'service_account')",
            name=op.f("ck_outside_accounts_kind_values"),
        ),
        sa.CheckConstraint(
            "((kind = 'person') = (represents_user_id IS NOT NULL))",
            name=op.f("ck_outside_accounts_person_represents_a_user"),
        ),
        _owner_ref_fk("outside_accounts", "area_id", "data_areas"),
        _user_fk("outside_accounts", "represents_user_id"),
    )
    op.create_table(
        "project_areas",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("area_id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        *_provenance_columns(),
        *_provenance_checks("project_areas"),
        _project_fk("project_areas"),
        _owner_ref_fk("project_areas", "area_id", "data_areas"),
        _owner_fk("project_areas"),
        sa.PrimaryKeyConstraint("project_id", "area_id", name=op.f("pk_project_areas")),
    )
    op.create_index(
        op.f("ix_project_areas_owner_id"), "project_areas", ["owner_id"], unique=False
    )
    # ``owner_id`` is fixed as well: it decides whose projects may use an account.
    helpers.make_immutable_columns(op, "data_areas", ["id", "owner_id"])
    helpers.make_immutable_columns(
        op,
        "outside_accounts",
        ["id", "owner_id", "provider", "kind", "represents_user_id", "area_id"],
    )


def _owned_columns() -> list[sa.Column[object]]:
    return [
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        *_provenance_columns(),
    ]


def _named_constraints(table: str, prefix: str) -> list[SchemaItem]:
    """What a table with an owner, a unique slug and a name has besides its own rules."""
    return [
        *_provenance_checks(table),
        _id_check(table, prefix),
        sa.CheckConstraint(_NOT_AN_ID, name=op.f(f"ck_{table}_slug_not_an_id")),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f(f"ck_{table}_slug_format")
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f(f"ck_{table}_name_non_blank")
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f(f"ck_{table}_name_max_length")
        ),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint("owner_id", "slug", name=op.f(f"uq_{table}_owner_id_slug")),
    ]


def _provider_checks(table: str) -> list[sa.CheckConstraint]:
    return [
        sa.CheckConstraint(
            "provider ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f(f"ck_{table}_provider_format"),
        ),
        sa.CheckConstraint(
            _NOT_AN_ID.replace("slug", "provider", 1),
            name=op.f(f"ck_{table}_provider_not_an_id"),
        ),
    ]


_IMAGE_REPOSITORY_SQL = (
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
    r"(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)+$"
)


def _catalogue() -> None:
    # The command function body is a frozen literal as well. A change to any
    # literal fails test_catalog_matches_models until this revision matches the
    # models. The trigger bodies are not literals here: they come from the shared
    # helpers in ``migrations/helpers.py``.

    # Created before ``blocks``, whose CHECK calls it. The grant to every runtime
    # role is part of the helper: new functions are not executable by PUBLIC.
    helpers.create_check_function(
        op,
        "agent_director_command_ok",
        "c jsonb",
        r"""
SELECT CASE
  WHEN c IS NULL THEN true
  WHEN jsonb_typeof(c) <> 'array' THEN false
  ELSE jsonb_array_length(c) BETWEEN 1 AND 64
    AND (c ->> 0) ~ '[^ \t\r\n]'
    AND NOT EXISTS (
      SELECT 1 FROM jsonb_array_elements(c) e
      WHERE jsonb_typeof(e.value) <> 'string' OR char_length(e.value #>> '{}') > 4096)
END
""",
    )
    op.create_table(
        "instruction_profiles",
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_instruction_profiles_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "body ~ '[^ \\t\\r\\n]'",
            name=op.f("ck_instruction_profiles_body_non_blank"),
        ),
        sa.CheckConstraint(
            "category IN ('identity', 'domain', 'imperatives', 'behaviors', 'tools')",
            name=op.f("ck_instruction_profiles_category_values"),
        ),
        sa.CheckConstraint(
            "id ~ '^profile-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_instruction_profiles_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_instruction_profiles_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'",
            name=op.f("ck_instruction_profiles_name_non_blank"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_instruction_profiles_origin_values"),
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_instruction_profiles_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_instruction_profiles_slug_format"),
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_instruction_profiles_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(body) <= 65536",
            name=op.f("ck_instruction_profiles_body_max_length"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048",
            name=op.f("ck_instruction_profiles_description_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_instruction_profiles_name_max_length")
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_instruction_profiles_override_not_global"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["instruction_profiles.owner_id", "instruction_profiles.id"],
            name=op.f(
                "fk_instruction_profiles_owner_id_overrides_id_instruction_profiles"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_instruction_profiles_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_instruction_profiles")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_instruction_profiles_owner_id_id")
        ),
        sa.UniqueConstraint(
            "owner_id", "slug", name=op.f("uq_instruction_profiles_owner_id_slug")
        ),
    )
    op.create_table(
        "integrations",
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column(
            "transport",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("provider", sa.Text(), nullable=True),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_integrations_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^integ-[a-z][a-z0-9]{23}$'", name=op.f("ck_integrations_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_integrations_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(transport) = 'object'",
            name=op.f("ck_integrations_transport_is_object"),
        ),
        sa.CheckConstraint(
            "kind IN ('platform_mcp', 'sandbox_mcp')",
            name=op.f("ck_integrations_kind_values"),
        ),
        *_provider_checks("integrations"),
        sa.CheckConstraint(
            "(provider IS NULL OR kind = 'platform_mcp')",
            name=op.f("ck_integrations_provider_needs_platform_mcp"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_integrations_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_integrations_origin_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_integrations_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_integrations_slug_format"),
        ),
        sa.CheckConstraint(
            "((transport ->> 'url') IS NULL OR ((transport ->> 'url') ~ '^https://[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(?:/[!\"$->@-\\[\\]-~]*)?$' AND (transport ->> 'url') !~ '^https://(?:[^/:]*\\.)?(?:[0-9]+|0[xX][0-9A-Fa-f]*)(?::|/|$)'))",
            name=op.f("ck_integrations_transport_url"),
        ),
        sa.CheckConstraint(
            "(transport ->> 'image') IS NULL OR ("
            "(transport ->> 'kind') IS NOT DISTINCT FROM 'stdio' AND "
            "(char_length((transport ->> 'image')) <= 255 AND "
            f"(transport ->> 'image') ~ '{_IMAGE_REPOSITORY_SQL}'))",
            name=op.f("ck_integrations_transport_image"),
        ),
        sa.CheckConstraint(
            "slug <> 'platform'",
            name=op.f("ck_integrations_slug_not_reserved"),
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_integrations_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048",
            name=op.f("ck_integrations_description_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_integrations_name_max_length")
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_integrations_override_not_global"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["integrations.owner_id", "integrations.id"],
            name=op.f("fk_integrations_owner_id_overrides_id_integrations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_integrations_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_integrations")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_integrations_owner_id_id")),
        sa.UniqueConstraint(
            "owner_id", "slug", name=op.f("uq_integrations_owner_id_slug")
        ),
    )
    op.create_table(
        "logical_models",
        sa.Column(
            "cache_enabled",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_logical_models_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^model-[a-z][a-z0-9]{23}$'", name=op.f("ck_logical_models_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_logical_models_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_logical_models_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_logical_models_origin_values"),
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_logical_models_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_logical_models_slug_format"),
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_logical_models_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048",
            name=op.f("ck_logical_models_description_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_logical_models_name_max_length")
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_logical_models_override_not_global"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["logical_models.owner_id", "logical_models.id"],
            name=op.f("fk_logical_models_owner_id_overrides_id_logical_models"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_logical_models_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_logical_models")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_logical_models_owner_id_id")
        ),
        sa.UniqueConstraint(
            "owner_id", "slug", name=op.f("uq_logical_models_owner_id_slug")
        ),
    )
    op.create_table(
        "variants",
        sa.Column("prompt_prefix", sa.Text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_variants_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^variant-[a-z][a-z0-9]{23}$'", name=op.f("ck_variants_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_variants_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_variants_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_variants_origin_values")
        ),
        sa.CheckConstraint(
            "prompt_prefix ~ '[^ \\t\\r\\n]'",
            name=op.f("ck_variants_prompt_prefix_non_blank"),
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_variants_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f("ck_variants_slug_format")
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_variants_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048",
            name=op.f("ck_variants_description_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_variants_name_max_length")
        ),
        sa.CheckConstraint(
            "length(prompt_prefix) <= 65536",
            name=op.f("ck_variants_prompt_prefix_max_length"),
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_variants_override_not_global"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["variants.owner_id", "variants.id"],
            name=op.f("fk_variants_owner_id_overrides_id_variants"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_variants_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_variants")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_variants_owner_id_id")),
        sa.UniqueConstraint("owner_id", "slug", name=op.f("uq_variants_owner_id_slug")),
    )
    op.create_table(
        "workflows",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_workflows_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^workflow-[a-z][a-z0-9]{23}$'", name=op.f("ck_workflows_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_workflows_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_workflows_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_workflows_origin_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_workflows_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f("ck_workflows_slug_format")
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_workflows_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048",
            name=op.f("ck_workflows_description_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_workflows_name_max_length")
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_workflows_override_not_global"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["workflows.owner_id", "workflows.id"],
            name=op.f("fk_workflows_owner_id_overrides_id_workflows"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_workflows_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_workflows")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_workflows_owner_id_id")),
        sa.UniqueConstraint(
            "owner_id", "slug", name=op.f("uq_workflows_owner_id_slug")
        ),
    )
    op.create_table(
        "agents",
        sa.Column("logical_model_id", _id_text(), nullable=False),
        sa.Column(
            "default_tool_scope",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_agents_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^agent-[a-z][a-z0-9]{23}$'", name=op.f("ck_agents_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_agents_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(default_tool_scope) = 'object'",
            name=op.f("ck_agents_default_tool_scope_is_object"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_agents_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_agents_origin_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_agents_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f("ck_agents_slug_format")
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_agents_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048", name=op.f("ck_agents_description_max_length")
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_agents_name_max_length")
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_agents_override_not_global"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "logical_model_id"],
            ["logical_models.owner_id", "logical_models.id"],
            name=op.f("fk_agents_owner_id_logical_model_id_logical_models"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["agents.owner_id", "agents.id"],
            name=op.f("fk_agents_owner_id_overrides_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_agents_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agents")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_agents_owner_id_id")),
        sa.UniqueConstraint("owner_id", "slug", name=op.f("uq_agents_owner_id_slug")),
    )
    op.create_table(
        "credentials",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("scope", sa.Text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=True),
        sa.Column("credential_type", sa.Text(), nullable=False),
        sa.Column("integration_id", _id_text(), nullable=True),
        sa.Column("account_id", _id_text(), nullable=True),
        sa.Column(
            "secret_name", _id_text(), sa.Computed("id", persisted=True), nullable=False
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "((scope = 'project') = (project_id IS NOT NULL))",
            name=op.f("ck_credentials_scope_matches_project"),
        ),
        sa.CheckConstraint(
            "(integration_id IS NULL OR account_id IS NOT NULL)",
            name=op.f("ck_credentials_integration_needs_account"),
        ),
        sa.CheckConstraint(
            "(scope <> 'project' OR account_id IS NOT NULL)",
            name=op.f("ck_credentials_project_needs_account"),
        ),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_credentials_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "credential_type IN ('github_app', 'api_token', 'ssh_key', 'oauth_client', 'generic')",
            name=op.f("ck_credentials_credential_type_values"),
        ),
        sa.CheckConstraint(
            "id ~ '^cred-[a-z][a-z0-9]{23}$'", name=op.f("ck_credentials_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_credentials_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_credentials_origin_values")
        ),
        sa.CheckConstraint(
            "scope IN ('global', 'project')", name=op.f("ck_credentials_scope_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_credentials_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_credentials_slug_format"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_id"],
            ["integrations.owner_id", "integrations.id"],
            name=op.f("fk_credentials_owner_id_integration_id_integrations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_credentials_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_credentials_owner_id_users"),
            ondelete="RESTRICT",
        ),
        _owner_ref_fk("credentials", "account_id", "outside_accounts"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_credentials")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_credentials_owner_id_id")),
        sa.UniqueConstraint(
            "owner_id",
            "project_id",
            "slug",
            name=op.f("uq_credentials_owner_id_project_id_slug"),
            postgresql_nulls_not_distinct=True,
        ),
        sa.UniqueConstraint("secret_name", name=op.f("uq_credentials_secret_name")),
    )
    op.create_table(
        "project_instruction_profile_bindings",
        sa.Column("instruction_profile_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f(
                "ck_project_instruction_profile_bindings_origin_batch_consistent"
            ),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_instruction_profile_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_instruction_profile_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_instruction_profile_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_instruction_profile_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "instruction_profile_id"],
            ["instruction_profiles.owner_id", "instruction_profiles.id"],
            name=op.f(
                "fk_project_instruction_profile_bindings_owner_id_instruction_profile_id_instruction_profiles"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f(
                "fk_project_instruction_profile_bindings_owner_id_project_id_projects"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_instruction_profile_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "id", name=op.f("pk_project_instruction_profile_bindings")
        ),
        sa.UniqueConstraint(
            "owner_id",
            "id",
            name=op.f("uq_project_instruction_profile_bindings_owner_id_id"),
        ),
        sa.UniqueConstraint(
            "project_id",
            "id",
            name=op.f("uq_project_instruction_profile_bindings_project_id_id"),
        ),
        sa.UniqueConstraint(
            "project_id",
            "instruction_profile_id",
            name=op.f(
                "uq_project_instruction_profile_bindings_project_id_instruction_profile_id"
            ),
        ),
    )
    op.create_table(
        "project_logical_model_bindings",
        sa.Column("logical_model_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_logical_model_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_logical_model_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_logical_model_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_logical_model_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_logical_model_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "logical_model_id"],
            ["logical_models.owner_id", "logical_models.id"],
            name=op.f(
                "fk_project_logical_model_bindings_owner_id_logical_model_id_logical_models"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_logical_model_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_logical_model_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_logical_model_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_project_logical_model_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "id",
            name=op.f("uq_project_logical_model_bindings_project_id_id"),
        ),
        sa.UniqueConstraint(
            "project_id",
            "logical_model_id",
            name=op.f("uq_project_logical_model_bindings_project_id_logical_model_id"),
        ),
    )
    op.create_table(
        "project_variant_bindings",
        sa.Column("variant_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_variant_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_variant_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_variant_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_variant_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_variant_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_variant_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "variant_id"],
            ["variants.owner_id", "variants.id"],
            name=op.f("fk_project_variant_bindings_owner_id_variant_id_variants"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_variant_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_variant_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_project_variant_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_project_variant_bindings_project_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "variant_id",
            name=op.f("uq_project_variant_bindings_project_id_variant_id"),
        ),
    )
    op.create_table(
        "project_workflow_bindings",
        sa.Column("workflow_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_workflow_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_workflow_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_workflow_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_workflow_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_workflow_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_workflow_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "workflow_id"],
            ["workflows.owner_id", "workflows.id"],
            name=op.f("fk_project_workflow_bindings_owner_id_workflow_id_workflows"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_workflow_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_workflow_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_project_workflow_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_project_workflow_bindings_project_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "workflow_id",
            name=op.f("uq_project_workflow_bindings_project_id_workflow_id"),
        ),
    )
    op.create_table(
        "agent_instruction_profiles",
        sa.Column("agent_id", _id_text(), nullable=False),
        sa.Column("instruction_profile_id", _id_text(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["owner_id", "agent_id"],
            ["agents.owner_id", "agents.id"],
            name=op.f("fk_agent_instruction_profiles_owner_id_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "instruction_profile_id"],
            ["instruction_profiles.owner_id", "instruction_profiles.id"],
            name=op.f(
                "fk_agent_instruction_profiles_owner_id_instruction_profile_id_instruction_profiles"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_agent_instruction_profiles_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "agent_id",
            "instruction_profile_id",
            name=op.f("pk_agent_instruction_profiles"),
        ),
        sa.UniqueConstraint(
            "agent_id",
            "position",
            deferrable=True,
            initially="DEFERRED",
            name=op.f("uq_agent_instruction_profiles_agent_id_position"),
        ),
    )
    op.create_index(
        op.f("ix_agent_instruction_profiles_owner_id"),
        "agent_instruction_profiles",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "agent_variants",
        sa.Column("agent_id", _id_text(), nullable=False),
        sa.Column("variant_id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["owner_id", "agent_id"],
            ["agents.owner_id", "agents.id"],
            name=op.f("fk_agent_variants_owner_id_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "variant_id"],
            ["variants.owner_id", "variants.id"],
            name=op.f("fk_agent_variants_owner_id_variant_id_variants"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_agent_variants_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "agent_id", "variant_id", name=op.f("pk_agent_variants")
        ),
    )
    op.create_index(
        op.f("ix_agent_variants_owner_id"), "agent_variants", ["owner_id"], unique=False
    )
    op.create_table(
        "blocks",
        sa.Column("block_kind", sa.Text(), nullable=False),
        sa.Column("agent_id", _id_text(), nullable=True),
        sa.Column(
            "contract",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("workspace_mode", sa.Text(), nullable=True),
        sa.Column(
            "command",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column("inline_script", sa.Text(), nullable=True),
        sa.Column("override_logical_model_id", _id_text(), nullable=True),
        sa.Column("override_instructions", sa.Text(), nullable=True),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "((block_kind = 'deterministic') = (command IS NOT NULL))",
            name=op.f("ck_blocks_command_iff_deterministic"),
        ),
        sa.CheckConstraint(
            "(block_kind <> 'llm' OR agent_id IS NOT NULL)",
            name=op.f("ck_blocks_llm_needs_agent"),
        ),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_blocks_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "block_kind IN ('llm', 'deterministic', 'decision')",
            name=op.f("ck_blocks_block_kind_values"),
        ),
        sa.CheckConstraint(
            "id ~ '^block-[a-z][a-z0-9]{23}$'", name=op.f("ck_blocks_id_format")
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_blocks_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(command) = 'array'", name=op.f("ck_blocks_command_is_array")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(contract) = 'object'",
            name=op.f("ck_blocks_contract_is_object"),
        ),
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_blocks_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_blocks_origin_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_blocks_slug_not_an_id"),
        ),
        sa.CheckConstraint(
            "slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'", name=op.f("ck_blocks_slug_format")
        ),
        sa.CheckConstraint(
            "(seed_key IS NULL AND seed_version IS NULL AND seed_content_hash IS NULL) OR (seed_key IS NOT NULL AND seed_version IS NOT NULL AND seed_content_hash IS NOT NULL)",
            name=op.f("ck_blocks_seed_all_or_none"),
        ),
        sa.CheckConstraint(
            "length(description) <= 2048", name=op.f("ck_blocks_description_max_length")
        ),
        sa.CheckConstraint(
            "length(inline_script) <= 65536",
            name=op.f("ck_blocks_inline_script_max_length"),
        ),
        sa.CheckConstraint(
            "length(name) <= 256", name=op.f("ck_blocks_name_max_length")
        ),
        sa.CheckConstraint(
            "length(override_instructions) <= 65536",
            name=op.f("ck_blocks_override_instructions_max_length"),
        ),
        sa.CheckConstraint(
            "length(workspace_mode) <= 256",
            name=op.f("ck_blocks_workspace_mode_max_length"),
        ),
        sa.CheckConstraint(
            "overrides_id IS NULL OR NOT is_global",
            name=op.f("ck_blocks_override_not_global"),
        ),
        sa.CheckConstraint(
            "public.agent_director_command_ok(command)",
            name=op.f("ck_blocks_command_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "agent_id"],
            ["agents.owner_id", "agents.id"],
            name=op.f("fk_blocks_owner_id_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "override_logical_model_id"],
            ["logical_models.owner_id", "logical_models.id"],
            name=op.f("fk_blocks_owner_id_override_logical_model_id_logical_models"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "overrides_id"],
            ["blocks.owner_id", "blocks.id"],
            name=op.f("fk_blocks_owner_id_overrides_id_blocks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_blocks_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_blocks")),
        sa.UniqueConstraint("owner_id", "id", name=op.f("uq_blocks_owner_id_id")),
        sa.UniqueConstraint("owner_id", "slug", name=op.f("uq_blocks_owner_id_slug")),
    )
    op.create_table(
        "model_deployments",
        sa.Column("logical_model_id", _id_text(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("provider", sa.Text(), nullable=False),
        sa.Column("upstream_model", sa.Text(), nullable=False),
        sa.Column("api_base", sa.Text(), nullable=True),
        sa.Column("cache_enabled", sa.Boolean(), nullable=True),
        sa.Column(
            "extra_body",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "query_params",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("credential_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_model_deployments_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^deploy-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_model_deployments_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_model_deployments_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(extra_body) = 'object'",
            name=op.f("ck_model_deployments_extra_body_is_object"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(query_params) = 'object'",
            name=op.f("ck_model_deployments_query_params_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_model_deployments_origin_values"),
        ),
        sa.CheckConstraint(
            "provider ~ '[^ \\t\\r\\n]'",
            name=op.f("ck_model_deployments_provider_non_blank"),
        ),
        sa.CheckConstraint(
            "query_params = '{}'::jsonb OR api_base IS NOT NULL",
            name=op.f("ck_model_deployments_query_params_need_api_base"),
        ),
        sa.CheckConstraint(
            "upstream_model ~ '[^ \\t\\r\\n]'",
            name=op.f("ck_model_deployments_upstream_model_non_blank"),
        ),
        sa.CheckConstraint(
            "(api_base IS NULL OR (api_base ~ '^https://[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*(?::(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5]))?(?:/[!\"$->@-\\[\\]-~]*)?$' AND api_base !~ '^https://(?:[^/:]*\\.)?(?:[0-9]+|0[xX][0-9A-Fa-f]*)(?::|/|$)'))",
            name=op.f("ck_model_deployments_api_base_endpoint"),
        ),
        sa.CheckConstraint(
            "length(provider) <= 256",
            name=op.f("ck_model_deployments_provider_max_length"),
        ),
        sa.CheckConstraint(
            "length(upstream_model) <= 256",
            name=op.f("ck_model_deployments_upstream_model_max_length"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "credential_id"],
            ["credentials.owner_id", "credentials.id"],
            name=op.f("fk_model_deployments_owner_id_credential_id_credentials"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "logical_model_id"],
            ["logical_models.owner_id", "logical_models.id"],
            name=op.f("fk_model_deployments_owner_id_logical_model_id_logical_models"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_model_deployments_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_model_deployments")),
        sa.UniqueConstraint(
            "logical_model_id",
            "position",
            deferrable=True,
            initially="DEFERRED",
            name=op.f("uq_model_deployments_logical_model_id_position"),
        ),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_model_deployments_owner_id_id")
        ),
    )
    op.create_table(
        "project_agent_bindings",
        sa.Column("agent_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_agent_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_agent_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_agent_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_agent_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_agent_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "agent_id"],
            ["agents.owner_id", "agents.id"],
            name=op.f("fk_project_agent_bindings_owner_id_agent_id_agents"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_agent_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_agent_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_agent_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_project_agent_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "agent_id",
            name=op.f("uq_project_agent_bindings_project_id_agent_id"),
        ),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_project_agent_bindings_project_id_id")
        ),
    )
    op.create_table(
        "project_integration_bindings",
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column(
            "access", sa.Text(), server_default=sa.text("'read'"), nullable=False
        ),
        sa.Column("account_id", _id_text(), nullable=True),
        sa.Column("credential_id", _id_text(), nullable=True),
        sa.Column(
            "credential_set",
            sa.Boolean(),
            sa.Computed("credential_id IS NOT NULL", persisted=True),
            nullable=False,
        ),
        sa.Column("integration_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column(
            "auto_created",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "config",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("""'{"settings": {}}'::jsonb"""),
            nullable=False,
        ),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_integration_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "access IN ('read', 'change')",
            name=op.f("ck_project_integration_bindings_access_values"),
        ),
        sa.CheckConstraint(
            "name !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_integration_bindings_name_not_an_id"),
        ),
        sa.CheckConstraint(
            "name <> 'platform'",
            name=op.f("ck_project_integration_bindings_name_not_reserved"),
        ),
        sa.CheckConstraint(
            "name ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_project_integration_bindings_name_format"),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_integration_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_integration_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_integration_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_integration_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "credential_id"],
            ["credentials.owner_id", "credentials.id"],
            name=op.f(
                "fk_project_integration_bindings_owner_id_credential_id_credentials"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_id"],
            ["integrations.owner_id", "integrations.id"],
            name=op.f(
                "fk_project_integration_bindings_owner_id_integration_id_integrations"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_integration_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_integration_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        _owner_ref_fk("project_integration_bindings", "account_id", "outside_accounts"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_integration_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_project_integration_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "id",
            name=op.f("uq_project_integration_bindings_project_id_id"),
        ),
        sa.UniqueConstraint(
            "project_id",
            "name",
            name=op.f("uq_project_integration_bindings_project_id_name"),
        ),
    )
    op.create_table(
        "block_integration_requirements",
        sa.Column("block_id", _id_text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("integration_id", _id_text(), nullable=False),
        sa.Column(
            "access", sa.Text(), server_default=sa.text("'read'"), nullable=False
        ),
        sa.Column("owner_id", _id_text(), nullable=False),
        sa.CheckConstraint(
            "access IN ('read', 'change')",
            name=op.f("ck_block_integration_requirements_access_values"),
        ),
        sa.CheckConstraint(
            "name !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_block_integration_requirements_name_not_an_id"),
        ),
        sa.CheckConstraint(
            "name <> 'platform'",
            name=op.f("ck_block_integration_requirements_name_not_reserved"),
        ),
        sa.CheckConstraint(
            "name ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_block_integration_requirements_name_format"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "block_id"],
            ["blocks.owner_id", "blocks.id"],
            name=op.f("fk_block_integration_requirements_owner_id_block_id_blocks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_id"],
            ["integrations.owner_id", "integrations.id"],
            name=op.f(
                "fk_block_integration_requirements_owner_id_integration_id_integrations"
            ),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_block_integration_requirements_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "block_id", "name", name=op.f("pk_block_integration_requirements")
        ),
    )
    op.create_index(
        op.f("ix_block_integration_requirements_owner_id"),
        "block_integration_requirements",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_block_bindings",
        sa.Column("block_id", _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("import_batch_id", _id_text(), nullable=True),
        sa.Column("imported_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_block_bindings_origin_batch_consistent"),
        ),
        sa.CheckConstraint(
            "id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_block_bindings_id_format"),
        ),
        sa.CheckConstraint(
            "import_batch_id ~ '^import-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_project_block_bindings_import_batch_id_format"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(config) = 'object'",
            name=op.f("ck_project_block_bindings_config_is_object"),
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')",
            name=op.f("ck_project_block_bindings_origin_values"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "block_id"],
            ["blocks.owner_id", "blocks.id"],
            name=op.f("fk_project_block_bindings_owner_id_block_id_blocks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "project_id"],
            ["projects.owner_id", "projects.id"],
            name=op.f("fk_project_block_bindings_owner_id_project_id_projects"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_project_block_bindings_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_project_block_bindings")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_project_block_bindings_owner_id_id")
        ),
        sa.UniqueConstraint(
            "project_id",
            "block_id",
            name=op.f("uq_project_block_bindings_project_id_block_id"),
        ),
        sa.UniqueConstraint(
            "project_id", "id", name=op.f("uq_project_block_bindings_project_id_id")
        ),
    )
    op.create_table(
        "workflow_nodes",
        sa.Column("workflow_id", _id_text(), nullable=False),
        sa.Column("node_key", sa.Text(), nullable=False),
        sa.Column("node_kind", sa.Text(), nullable=False),
        sa.Column("block_id", _id_text(), nullable=True),
        sa.Column("child_workflow_id", _id_text(), nullable=True),
        sa.Column(
            "parameter_overrides",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        sa.CheckConstraint(
            "((node_kind = 'block') = (block_id IS NOT NULL)) AND ((node_kind = 'workflow') = (child_workflow_id IS NOT NULL))",
            name=op.f("ck_workflow_nodes_exactly_one_target"),
        ),
        sa.CheckConstraint(
            "id ~ '^wnode-[a-z][a-z0-9]{23}$'", name=op.f("ck_workflow_nodes_id_format")
        ),
        sa.CheckConstraint(
            "jsonb_typeof(parameter_overrides) = 'object'",
            name=op.f("ck_workflow_nodes_parameter_overrides_is_object"),
        ),
        sa.CheckConstraint(
            "node_key !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_workflow_nodes_node_key_not_an_id"),
        ),
        sa.CheckConstraint(
            "node_key ~ '^[a-z0-9][a-z0-9-]{0,62}$'",
            name=op.f("ck_workflow_nodes_node_key_format"),
        ),
        sa.CheckConstraint(
            "node_kind IN ('block', 'workflow')",
            name=op.f("ck_workflow_nodes_node_kind_values"),
        ),
        sa.CheckConstraint(
            "child_workflow_id <> workflow_id",
            name=op.f("ck_workflow_nodes_no_self_nesting"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "block_id"],
            ["blocks.owner_id", "blocks.id"],
            name=op.f("fk_workflow_nodes_owner_id_block_id_blocks"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "child_workflow_id"],
            ["workflows.owner_id", "workflows.id"],
            name=op.f("fk_workflow_nodes_owner_id_child_workflow_id_workflows"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "workflow_id"],
            ["workflows.owner_id", "workflows.id"],
            name=op.f("fk_workflow_nodes_owner_id_workflow_id_workflows"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_workflow_nodes_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_workflow_nodes")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_workflow_nodes_owner_id_id")
        ),
        sa.UniqueConstraint(
            "workflow_id", "id", name=op.f("uq_workflow_nodes_workflow_id_id")
        ),
        sa.UniqueConstraint(
            "workflow_id",
            "node_key",
            name=op.f("uq_workflow_nodes_workflow_id_node_key"),
        ),
    )
    op.create_table(
        "workflow_edges",
        sa.Column("workflow_id", _id_text(), nullable=False),
        sa.Column("from_node_id", _id_text(), nullable=False),
        sa.Column("to_node_id", _id_text(), nullable=False),
        sa.Column("condition", sa.Text(), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        sa.CheckConstraint(
            "id ~ '^wedge-[a-z][a-z0-9]{23}$'", name=op.f("ck_workflow_edges_id_format")
        ),
        sa.CheckConstraint(
            "length(condition) <= 4096",
            name=op.f("ck_workflow_edges_condition_max_length"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "workflow_id"],
            ["workflows.owner_id", "workflows.id"],
            name=op.f("fk_workflow_edges_owner_id_workflow_id_workflows"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_workflow_edges_owner_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["workflow_id", "from_node_id"],
            ["workflow_nodes.workflow_id", "workflow_nodes.id"],
            name=op.f("fk_workflow_edges_workflow_id_from_node_id_workflow_nodes"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["workflow_id", "to_node_id"],
            ["workflow_nodes.workflow_id", "workflow_nodes.id"],
            name=op.f("fk_workflow_edges_workflow_id_to_node_id_workflow_nodes"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_workflow_edges")),
        sa.UniqueConstraint(
            "from_node_id",
            "position",
            deferrable=True,
            initially="DEFERRED",
            name=op.f("uq_workflow_edges_from_node_id_position"),
        ),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_workflow_edges_owner_id_id")
        ),
    )

    for table in (
        "integrations",
        "logical_models",
        "instruction_profiles",
        "variants",
        "agents",
        "blocks",
        "workflows",
    ):
        op.create_check_constraint(
            op.f(f"ck_{table}_override_not_self"),
            table,
            "overrides_id IS NULL OR overrides_id <> id",
        )

    # The triggers name every table and column as a literal.
    for binding, entity, column in (
        ("project_integration_bindings", "integrations", "integration_id"),
        ("project_logical_model_bindings", "logical_models", "logical_model_id"),
        (
            "project_instruction_profile_bindings",
            "instruction_profiles",
            "instruction_profile_id",
        ),
        ("project_variant_bindings", "variants", "variant_id"),
        ("project_agent_bindings", "agents", "agent_id"),
        ("project_block_bindings", "blocks", "block_id"),
        ("project_workflow_bindings", "workflows", "workflow_id"),
    ):
        helpers.create_override_triggers(op, entity, binding, column)
        helpers.create_single_override_trigger(op, binding, entity, column)
        # The binding, override and minimum-children rules find a definition by
        # its id, so an id can never pass to another row.
        # The account of a binding, and of a credential made for the integration, was
        # checked against the provider, so that is fixed too.
        helpers.make_immutable_columns(
            op,
            entity,
            ["id"],
            set_once=["provider"] if entity == "integrations" else [],
        )
    helpers.create_binding_account_trigger(op, "project_integration_bindings")
    helpers.create_credential_account_trigger(op)
    helpers.create_area_in_use_trigger(op)
    helpers.create_credential_scope_trigger(
        op, "project_integration_bindings", rule="integration_binding"
    )
    helpers.create_credential_scope_trigger(op, "model_deployments", rule="global_only")
    helpers.make_immutable_columns(
        op,
        "credentials",
        ["id", "owner_id", "scope", "project_id", "integration_id", "account_id"],
    )
    helpers.make_min_children(
        op, "logical_models", "model_deployments", "logical_model_id"
    )
    helpers.make_min_children(op, "workflows", "workflow_nodes", "workflow_id")


# Spec: tasks, spec artifacts, their approvals and phase transitions.
_NOT_AN_ID = (
    "slug !~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess|bgtoken"
    "|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|grant|guse|ident"
    "|import|inst|integ|integrev|jira|job|linear|mcp|mem|model|oci|outact|outcome|permreq"
    "|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task"
    "|tool|toolact|toolkit|toolok|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)"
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


def _id_text() -> sa.Text:
    """The type of every first-party id and of every column that holds one."""
    return sa.Text(collation="C")


def _provenance_columns() -> list[sa.Column[object]]:
    return [
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", _id_text(), nullable=True),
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


def _spec() -> None:
    op.create_table(
        "tasks",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("task_origin", sa.Text(), nullable=False),
        sa.Column("workflow_profile", sa.Text(), nullable=False),
        sa.Column("workflow_profile_overridden_by_user_id", _id_text(), nullable=True),
        sa.Column("parent_task_id", _id_text(), nullable=True),
        sa.Column("lineage_root_id", _id_text(), nullable=False),
        sa.Column("change_class", sa.Text(), nullable=True),
        *[sa.Column(column, sa.Boolean(), nullable=True) for column in _OVERRIDES],
        sa.Column("auto_advance_overridden_by_user_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        _timestamp("created_at"),
        _timestamp("updated_at"),
        sa.Column("version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("tasks"),
        _id_check("tasks", "task"),
        sa.CheckConstraint(
            "task_origin IN ('operator', 'external_event', 'schedule', 'supervisor', 'agent')",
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
        # The database cannot see whether a workflow is read-only; enforcing
        # read-only workflows for external_event and schedule light profiles is
        # not implemented here and belongs to standing task intake.
        sa.CheckConstraint(
            "workflow_profile = 'full' OR task_origin IN "
            "('operator', 'external_event', 'schedule')",
            name=op.f("ck_tasks_light_profile_allowed_origin"),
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
            " = (auto_advance_overridden_by_user_id IS NOT NULL))",
            name=op.f("ck_tasks_override_has_attribution"),
        ),
        _owner_fk("tasks"),
        _project_fk("tasks"),
        _user_fk("tasks", "workflow_profile_overridden_by_user_id"),
        _user_fk("tasks", "auto_advance_overridden_by_user_id"),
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
        sa.UniqueConstraint(
            "project_id",
            "id",
            "lineage_root_id",
            name=op.f("uq_tasks_project_id_id_lineage_root_id"),
        ),
    )
    op.create_index(
        op.f("ix_tasks_project_id_parent_task_id"),
        "tasks",
        ["project_id", "parent_task_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_tasks_project_id_lineage_root_id"),
        "tasks",
        ["project_id", "lineage_root_id"],
        unique=False,
    )

    op.create_table(
        "spec_artifacts",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("task_id", _id_text(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column("artifact_class", sa.Text(), nullable=False),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("shadow_repo_path", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.Text(), nullable=False),
        sa.Column("blob_object_key", sa.Text(), nullable=True),
        sa.Column("created_by_actor_kind", sa.Text(), nullable=False),
        sa.Column("created_by_user_id", _id_text(), nullable=True),
        sa.Column(
            "auto_advanced",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("auto_advanced_actor_kind", sa.Text(), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
            "project_id",
            "task_id",
            "id",
            name=op.f("uq_spec_artifacts_project_id_task_id_id"),
        ),
        sa.UniqueConstraint(
            "task_id", "seq", name=op.f("uq_spec_artifacts_task_id_seq")
        ),
    )

    op.create_table(
        "spec_artifact_phases",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("artifact_id", _id_text(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("change_class", sa.Text(), nullable=False),
        sa.Column("door_class", sa.Text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
    op.create_index(
        op.f("ix_spec_artifact_phases_project_id_artifact_id"),
        "spec_artifact_phases",
        ["project_id", "artifact_id"],
        unique=False,
    )

    op.create_table(
        "spec_artifact_approvals",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("artifact_id", _id_text(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("user_id", _id_text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        _timestamp("decided_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("spec_artifact_approvals"),
        _id_check("spec_artifact_approvals", "approval"),
        sa.CheckConstraint(
            "action IN ('approve', 'revoke')",
            name=op.f("ck_spec_artifact_approvals_action_values"),
        ),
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
        op.f("ix_spec_artifact_approvals_project_id_artifact_id"),
        "spec_artifact_approvals",
        ["project_id", "artifact_id"],
        unique=False,
    )

    op.create_table(
        "phase_transitions",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("task_id", _id_text(), nullable=False),
        sa.Column("run_id", _id_text(), nullable=True),
        sa.Column("from_phase", sa.Text(), nullable=False),
        sa.Column("to_phase", sa.Text(), nullable=False),
        sa.Column("gated_artifact_id", _id_text(), nullable=True),
        sa.Column(
            "auto_advanced",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("auto_advance_basis", sa.Text(), nullable=True),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", _id_text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
            ["project_id", "task_id", "gated_artifact_id"],
            [
                "spec_artifacts.project_id",
                "spec_artifacts.task_id",
                "spec_artifacts.id",
            ],
            name=op.f(
                "fk_phase_transitions_project_id_task_id_gated_artifact_id"
                "_spec_artifacts"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_phase_transitions")),
        sa.UniqueConstraint(
            "owner_id", "id", name=op.f("uq_phase_transitions_owner_id_id")
        ),
    )
    op.create_index(
        op.f("ix_phase_transitions_project_id_run_id"),
        "phase_transitions",
        ["project_id", "run_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_phase_transitions_project_id_task_id_gated_artifact_id"),
        "phase_transitions",
        ["project_id", "task_id", "gated_artifact_id"],
        unique=False,
    )

    # A child's lineage root equals its parent's, and the lineage columns never
    # change afterwards. The parent pointer is immutable too, so a lineage can
    # never be rewired into a cycle.
    helpers.create_lineage_parent_trigger(op, "tasks")
    helpers.make_immutable_columns(
        op,
        "tasks",
        ["id", "lineage_root_id", "task_origin", "project_id", "parent_task_id"],
    )
    helpers.create_workflow_profile_no_downgrade_trigger(op, "tasks")
    helpers.make_append_only(
        op,
        "spec_artifacts",
        allowed_update=helpers.AllowedUpdate(
            columns=helpers.update_columns("spec_artifacts", [revision]),
            condition_sql=(
                "NOT OLD.auto_advanced AND NEW.auto_advanced"
                " AND NEW.auto_advanced_actor_kind IS NOT NULL"
            ),
        ),
    )
    helpers.make_append_only(op, "spec_artifact_phases")
    helpers.make_append_only(op, "spec_artifact_approvals")
    helpers.create_not_in_future_trigger(op, "spec_artifact_approvals", "decided_at")
    helpers.create_revocation_trigger(op, "spec_artifact_approvals")
    helpers.make_append_only(op, "phase_transitions")
    helpers.create_not_in_future_trigger(op, "phase_transitions", "occurred_at")

    # The approvals in force. An imported row is never a fresh attestation, nor
    # does it withdraw one. A revoke of the same approver at the same time or
    # later ends an approval, so a tie reads as not approved.
    helpers.create_view(
        op,
        "effective_spec_artifact_approvals",
        "SELECT a.id, a.owner_id, a.project_id, a.artifact_id, a.actor_kind,"
        " a.user_id, a.surface, a.decided_at, a.origin, a.import_batch_id,"
        " a.imported_at FROM public.spec_artifact_approvals AS a"
        " WHERE a.origin = 'native' AND a.action = 'approve' AND NOT EXISTS ("
        "SELECT 1 FROM public.spec_artifact_approvals AS r"
        " WHERE r.project_id = a.project_id AND r.artifact_id = a.artifact_id"
        " AND r.action = 'revoke' AND r.origin = 'native'"
        " AND r.actor_kind = a.actor_kind"
        " AND r.user_id IS NOT DISTINCT FROM a.user_id"
        " AND r.decided_at >= a.decided_at)",
    )


# Runs and audit: runs, run events, decisions and the audit log.
_SUBJECT_ID = (
    "subject_id ~ '^(acct|agent|approval|area|artifact|attest|audit|batrev|battery|bgsess"
    "|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|grade|grant|guse|ident"
    "|import|inst|integ|integrev|job|mem|model|outact|outcome|permreq|policy|polrev|profile"
    "|project|repo|riskeval|riskprof|run|stratum|symbol|task|tool|toolact|toolok|transition"
    "|user|variant|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'"
)


_SURFACES = "'ui', 'cli', 'acp', 'slack', 'api', 'break_glass'"


_PAYLOAD_MAX_BYTES = 65536


# The pattern of ``audit_events.id``, which the purge functions check before
# deleting anything, and the tables whose ``run_id`` keeps a run from being
# purged. Every foreign key into ``runs`` except the events and the fork
# parent must be listed.
_AUDIT_ID_PATTERN = "^audit-[a-z][a-z0-9]{23}$"


_RUN_REFERENCES = ("phase_transitions", "decisions", "permission_requests")


def _run_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["project_id", "run_id"],
        ["runs.project_id", "runs.id"],
        name=op.f(f"fk_{table}_project_id_run_id_runs"),
        ondelete="RESTRICT",
    )


def _jsonb() -> postgresql.JSONB:
    return postgresql.JSONB(none_as_null=True, astext_type=sa.Text())


def _runs_audit() -> None:
    op.create_table(
        "runs",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("task_id", _id_text(), nullable=True),
        sa.Column("temporal_workflow_id", sa.Text(), nullable=False),
        sa.Column("temporal_run_id", sa.Text(), nullable=False),
        sa.Column("parent_run_id", _id_text(), nullable=True),
        sa.Column("workflow_id", _id_text(), nullable=True),
        sa.Column("workflow_version", sa.Integer(), nullable=True),
        sa.Column("workflow_profile", sa.Text(), nullable=True),
        sa.Column(
            "status", sa.Text(), server_default=sa.text("'pending'"), nullable=False
        ),
        sa.Column("current_node_key", sa.Text(), nullable=True),
        sa.Column("state_object_key", sa.Text(), nullable=True),
        _timestamp("started_at"),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("tainted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
    op.create_index(
        op.f("ix_runs_project_id_parent_run_id"),
        "runs",
        ["project_id", "parent_run_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_runs_project_id_task_id"),
        "runs",
        ["project_id", "task_id"],
        unique=False,
    )

    op.create_table(
        "run_events",
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("run_id", _id_text(), nullable=False),
        sa.Column("seq", sa.BigInteger(), nullable=False),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("node_key", sa.Text(), nullable=True),
        sa.Column(
            "payload", _jsonb(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("payload_object_key", sa.Text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks("run_events"),
        _id_check("run_events", "event"),
        sa.CheckConstraint(
            "jsonb_typeof(payload) = 'object'",
            name=op.f("ck_run_events_payload_is_object"),
        ),
        sa.CheckConstraint(
            f"octet_length(payload::text) <= {_PAYLOAD_MAX_BYTES}",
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
        op.f("ix_run_events_project_id_run_id"),
        "run_events",
        ["project_id", "run_id"],
        unique=False,
    )

    op.create_table(
        "decisions",
        sa.Column("project_id", _id_text(), nullable=True),
        sa.Column("decision_kind", sa.Text(), nullable=False),
        sa.Column("subject_type", sa.Text(), nullable=False),
        sa.Column("subject_id", _id_text(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", _id_text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("run_id", _id_text(), nullable=True),
        sa.Column("prompt_object_key", sa.Text(), nullable=True),
        sa.Column("reasoning", sa.Text(), nullable=True),
        sa.Column("research_object_key", sa.Text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        _not_blank("decisions", "reason"),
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
        op.f("ix_decisions_project_id_run_id"),
        "decisions",
        ["project_id", "run_id"],
        unique=False,
    )

    op.create_table(
        "audit_events",
        sa.Column("project_id", _id_text(), nullable=True),
        sa.Column("event_type", sa.Text(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", _id_text(), nullable=True),
        sa.Column("actor_identity_id", _id_text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("subject_type", sa.Text(), nullable=True),
        sa.Column("subject_id", _id_text(), nullable=True),
        sa.Column(
            "details", _jsonb(), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.Column("run_id", _id_text(), nullable=True),
        _timestamp("occurred_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
    op.create_index(
        op.f("ix_audit_events_actor_identity_id"),
        "audit_events",
        ["actor_identity_id"],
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
    helpers.create_run_task_trigger(op, "phase_transitions")
    helpers.create_run_taint_triggers(op)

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
            "origin",
            "import_batch_id",
            "imported_at",
        ],
    )
    # A fork names a stored run, and the parent pointer is immutable, so the
    # parents of a run can never form a cycle.
    helpers.create_parent_first_trigger(op, "runs", "parent_run_id")
    # An append-only row can never be corrected, so one dated ahead of the clock
    # is refused whatever its origin. A decision dated ahead could otherwise back
    # a graduation or a renewal made later.
    helpers.make_append_only(op, "run_events")
    helpers.create_not_in_future_trigger(op, "run_events", "occurred_at")
    helpers.make_append_only(op, "decisions")
    helpers.create_not_in_future_trigger(op, "decisions", "occurred_at")
    helpers.make_append_only(op, "audit_events")
    helpers.create_not_in_future_trigger(op, "audit_events", "occurred_at")

    # The two sanctioned deletion paths for append-only rows. They are owned by
    # the migration role and granted to nobody; a reaper role is granted
    # execution later.


# Risk: profiles, evaluations, grades, outcomes and stratum calibration.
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
    " AND (override_tier IS NULL) = (overridden_by_user_id IS NULL)"
    " AND (override_tier IS NULL) = (override_attested_at IS NULL)"
    " AND (override_tier IS NULL) = (override_expires_at IS NULL))"
)


_OVERRIDE_EXPIRY = (
    "override_expires_at IS NULL OR (override_expires_at > override_attested_at"
    " AND (override_expires_at AT TIME ZONE 'UTC')"
    " <= (override_attested_at AT TIME ZONE 'UTC') + interval '90 days')"
)


# The sign-off of a zone below its profile's floor: whole or absent, and lapsing
# like a project's override.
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


_GRADUATION_EXPIRY = (
    "graduation_expires_at IS NULL OR (graduation_expires_at > graduated_at"
    " AND (graduation_expires_at AT TIME ZONE 'UTC')"
    " <= (graduated_at AT TIME ZONE 'UTC') + interval '90 days')"
)


# How far before the statement a native grade's time may lie. A grade matures 60
# days after it is made, so a backdated one would mature at once.
_GRADE_TOLERANCE_SECONDS = 300


# How far before the statement a native graduation's time may lie, and how long
# before a graduation the decision it cites may have been made (7 days).
_GRADUATION_TOLERANCE_SECONDS = 300


_GRADUATION_DECISION_WINDOW = timedelta(days=7)


def _in_check(table: str, column: str, values: Sequence[str]) -> sa.CheckConstraint:
    literals = ", ".join(f"'{value}'" for value in values)
    return sa.CheckConstraint(
        f"{column} IN ({literals})", name=op.f(f"ck_{table}_{column}_values")
    )


def _not_blank(table: str, column: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(
        f"{column} ~ '[^{_WHITESPACE}]'", name=op.f(f"ck_{table}_{column}_not_blank")
    )


def _sha_check(table: str, column: str) -> sa.CheckConstraint:
    return sa.CheckConstraint(
        f"{column} ~ '{_GIT_SHA}'", name=op.f(f"ck_{table}_{column}_format")
    )


def _child_fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["project_id", column],
        [f"{target}.project_id", f"{target}.id"],
        name=op.f(f"fk_{table}_project_id_{column}_{target}"),
        ondelete="RESTRICT",
    )


def _owner_unique(table: str) -> sa.UniqueConstraint:
    return sa.UniqueConstraint("owner_id", "id", name=op.f(f"uq_{table}_owner_id_id"))


def _project_unique(table: str) -> sa.UniqueConstraint:
    return sa.UniqueConstraint(
        "project_id", "id", name=op.f(f"uq_{table}_project_id_id")
    )


def _create_profiles() -> None:
    table = "project_risk_profiles"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("profile_version", sa.Integer(), nullable=False),
        sa.Column("prescan_facts", _jsonb(), nullable=False),
        sa.Column("inferred_floor_tier", sa.Text(), nullable=False),
        sa.Column("audience", sa.Text(), nullable=False),
        sa.Column("financial_compliance", sa.Text(), nullable=False),
        sa.Column("fips199", sa.Text(), nullable=False),
        sa.Column("safety_nets", sa.Text(), nullable=False),
        sa.Column("verification_oracle", sa.Text(), nullable=False),
        sa.Column("landing_posture", sa.Text(), nullable=False),
        sa.Column("answered_by_user_id", _id_text(), nullable=False),
        sa.Column(
            "computed_tier",
            sa.Text(),
            sa.Computed(_COMPUTED_TIER, persisted=True),
            nullable=False,
        ),
        sa.Column("override_tier", sa.Text(), nullable=True),
        sa.Column("override_justification", sa.Text(), nullable=True),
        sa.Column("overridden_by_user_id", _id_text(), nullable=True),
        sa.Column("override_attested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("override_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_budget_policy", _jsonb(), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        _not_blank(table, "override_justification"),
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
        _user_fk(table, "overridden_by_user_id"),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "project_id",
            "profile_version",
            name=op.f(f"uq_{table}_project_id_profile_version"),
        ),
    )


def _create_zone_overrides() -> None:
    table = "path_zone_overrides"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("risk_profile_id", _id_text(), nullable=False),
        sa.Column("repo_binding_id", _id_text(), nullable=False),
        sa.Column("path_glob", sa.Text(), nullable=False),
        sa.Column("tier", sa.Text(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("justification", sa.Text(), nullable=True),
        sa.Column("attested_by_user_id", _id_text(), nullable=True),
        sa.Column("attested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "zone"),
        _in_check(table, "tier", _TIERS),
        sa.CheckConstraint(
            "position >= 0", name=op.f(f"ck_{table}_position_nonnegative")
        ),
        _not_blank(table, "path_glob"),
        sa.CheckConstraint(
            _ZONE_SIGN_OFF_TOGETHER, name=op.f(f"ck_{table}_sign_off_all_or_none")
        ),
        _not_blank(table, "justification"),
        sa.CheckConstraint(
            _ZONE_SIGN_OFF_EXPIRY, name=op.f(f"ck_{table}_expiry_within_90_days")
        ),
        _owner_fk(table),
        _project_fk(table),
        _user_fk(table, "attested_by_user_id"),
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


def _create_evaluations() -> None:
    table = "pr_risk_evaluations"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("repo_binding_id", _id_text(), nullable=False),
        sa.Column("pr_number", sa.Integer(), nullable=False),
        sa.Column("base_sha", sa.Text(), nullable=False),
        sa.Column("head_sha", sa.Text(), nullable=False),
        sa.Column("change_stratum", sa.Text(), nullable=False),
        sa.Column("routing_mode", sa.Text(), nullable=False),
        sa.Column("stage_facts", _jsonb(), nullable=False),
        sa.Column("verdict", sa.Text(), nullable=False),
        sa.Column("verdict_rule_version", sa.Text(), nullable=False),
        sa.Column("lineage_root_id", _id_text(), nullable=True),
        _timestamp("evaluated_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        # A root is its own lineage root, so the column is compared with both.
        sa.ForeignKeyConstraint(
            ["project_id", "lineage_root_id", "lineage_root_id"],
            ["tasks.project_id", "tasks.id", "tasks.lineage_root_id"],
            name=op.f(f"fk_{table}_project_id_lineage_root_id_tasks"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "project_id",
            "repo_binding_id",
            "id",
            name=op.f(f"uq_{table}_project_id_repo_binding_id_id"),
        ),
    )
    op.create_index(
        op.f("ix_pr_risk_evaluations_project_id_lineage_root_id"),
        table,
        ["project_id", "lineage_root_id"],
        unique=False,
    )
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
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("repo_binding_id", _id_text(), nullable=False),
        sa.Column("module_path", _id_text(), nullable=False),
        sa.Column("last_human_reviewed_sha", sa.Text(), nullable=False),
        sa.Column("reviewed_by_user_id", _id_text(), nullable=False),
        sa.Column("review_decision_id", _id_text(), nullable=False),
        _timestamp("reviewed_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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


def _create_symbols() -> None:
    table = "dormant_symbol_registry"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("repo_binding_id", _id_text(), nullable=False),
        sa.Column("module_path", _id_text(), nullable=False),
        sa.Column("symbol", sa.Text(), nullable=False),
        sa.Column("symbol_kind", sa.Text(), nullable=False),
        sa.Column("introduced_sha", sa.Text(), nullable=False),
        sa.Column("introduced_evaluation_id", _id_text(), nullable=False),
        sa.Column("cleared_by_checkpoint_id", _id_text(), nullable=True),
        sa.Column("cleared_at", sa.DateTime(timezone=True), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.ForeignKeyConstraint(
            ["project_id", "repo_binding_id", "introduced_evaluation_id"],
            [
                "pr_risk_evaluations.project_id",
                "pr_risk_evaluations.repo_binding_id",
                "pr_risk_evaluations.id",
            ],
            name=op.f(
                f"fk_{table}_project_id_repo_binding_id_introduced_evaluation_id"
                "_pr_risk_evaluations"
            ),
            ondelete="RESTRICT",
        ),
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
    op.create_index(
        op.f("ix_dormant_symbol_registry_introduced_evaluation_id"),
        table,
        ["project_id", "repo_binding_id", "introduced_evaluation_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_dormant_symbol_registry_cleared_by_checkpoint_id"),
        table,
        ["repo_binding_id", "module_path", "cleared_by_checkpoint_id"],
        unique=False,
    )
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
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("evaluation_id", _id_text(), nullable=False),
        sa.Column("verdict", sa.Text(), nullable=False),
        sa.Column("severity", sa.Text(), nullable=True),
        sa.Column("miss_tag", sa.Text(), nullable=True),
        sa.Column("grader_user_id", _id_text(), nullable=False),
        sa.Column("replaces_grade_id", _id_text(), nullable=True),
        _timestamp("graded_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.CheckConstraint(
            "replaces_grade_id IS DISTINCT FROM id",
            name=op.f(f"ck_{table}_replaces_is_not_self"),
        ),
        # A correction names a grade of the same person, evaluation and origin.
        sa.ForeignKeyConstraint(
            [
                "project_id",
                "evaluation_id",
                "grader_user_id",
                "origin",
                "replaces_grade_id",
            ],
            [
                f"{table}.project_id",
                f"{table}.evaluation_id",
                f"{table}.grader_user_id",
                f"{table}.origin",
                f"{table}.id",
            ],
            name=op.f(
                f"fk_{table}_project_id_evaluation_id_grader_user_id_origin"
                f"_replaces_grade_id_{table}"
            ),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        _project_unique(table),
        sa.UniqueConstraint(
            "project_id",
            "evaluation_id",
            "grader_user_id",
            "origin",
            "id",
            name=op.f(f"uq_{table}_project_id_evaluation_id_grader_user_id_origin_id"),
        ),
        sa.UniqueConstraint(
            "replaces_grade_id", name=op.f(f"uq_{table}_replaces_grade_id")
        ),
    )
    # One native grade per person and evaluation; a correction names the grade it
    # replaces instead of standing beside it.
    op.create_index(
        "uq_pr_operator_grades_native_original",
        table,
        ["evaluation_id", "grader_user_id"],
        unique=True,
        postgresql_where=sa.text("origin = 'native' AND replaces_grade_id IS NULL"),
    )


def _create_outcomes() -> None:
    table = "pr_grade_outcomes"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("grade_id", _id_text(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        _timestamp("observed_at"),
        sa.Column("evidence_ref", sa.Text(), nullable=False),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
    op.create_index(
        op.f("ix_pr_grade_outcomes_project_id_grade_id"),
        table,
        ["project_id", "grade_id"],
        unique=False,
    )


def _create_strata() -> None:
    table = "stratum_calibration_state"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("repo_binding_id", _id_text(), nullable=False),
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
        sa.Column("graduation_decision_id", _id_text(), nullable=True),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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


def _risk() -> None:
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
    # The highest version is the effective one, so a number that skipped ahead
    # would pin the tier until the versions caught up.
    helpers.create_sequential_revision_trigger(
        op, "project_risk_profiles", "project_id", number_column="profile_version"
    )
    helpers.make_append_only(op, "path_zone_overrides")
    helpers.create_not_in_future_trigger(op, "path_zone_overrides", "attested_at")
    helpers.create_zone_sign_off_trigger(op)
    helpers.make_append_only(op, "pr_risk_evaluations")
    helpers.create_not_in_future_trigger(op, "pr_risk_evaluations", "evaluated_at")
    helpers.make_append_only(op, "module_review_checkpoints")
    helpers.make_append_only(op, "pr_operator_grades")
    helpers.create_parent_first_trigger(
        op,
        "pr_operator_grades",
        "replaces_grade_id",
        key_columns=("project_id", "evaluation_id", "grader_user_id", "origin"),
        lock=False,
    )
    helpers.make_append_only(op, "pr_grade_outcomes")
    helpers.create_not_in_future_trigger(op, "pr_grade_outcomes", "observed_at")

    # A symbol is cleared once, by a checkpoint, and nothing else about it ever
    # changes.
    helpers.make_append_only(
        op,
        "dormant_symbol_registry",
        allowed_update=helpers.AllowedUpdate(
            columns=helpers.update_columns("dormant_symbol_registry", [revision]),
            condition_sql=(
                "OLD.cleared_at IS NULL AND OLD.cleared_by_checkpoint_id IS NULL"
                " AND NEW.cleared_at IS NOT NULL"
                " AND NEW.cleared_by_checkpoint_id IS NOT NULL"
            ),
        ),
    )
    helpers.create_not_in_future_trigger(
        op, "dormant_symbol_registry", "cleared_at", events="INSERT OR UPDATE"
    )

    # The human attribution of a checkpoint and of a graduation is checked against
    # the decision each cites.
    helpers.create_human_decision_trigger(
        op,
        "module_review_checkpoints",
        "review_decision_id",
        decision_kind="module_review_approval",
        user_column="reviewed_by_user_id",
        outcome="accept",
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
    # A graduation is stamped when it is made, and its decision is recent to it,
    # so no old decision can back a new period. Only the INSERT of a restored row
    # keeps an older time; a later graduation of that row is held to the rule.
    helpers.create_native_recency_trigger(
        op,
        "stratum_calibration_state",
        "graduated_at",
        tolerance_seconds=_GRADUATION_TOLERANCE_SECONDS,
        events="INSERT OR UPDATE",
        check_updates_for_all_origins=True,
    )
    # An expired graduation comes back only as a new one.
    helpers.create_no_extension_trigger(
        op, "stratum_calibration_state", "graduated_at", "graduation_expires_at"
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
    # only once the 60-day horizon has passed. The horizon is in elapsed hours:
    # subtracting days follows the clock changes of the session's time zone. A
    # replaced grade no longer counts, and its replacement matures from its own
    # time.
    helpers.create_view(
        op,
        "matured_pr_operator_grades",
        "SELECT g.id, g.owner_id, g.project_id, g.evaluation_id, g.verdict,"
        " g.severity, g.miss_tag, g.grader_user_id, g.graded_at, g.origin,"
        " g.import_batch_id, g.imported_at"
        " FROM public.pr_operator_grades AS g"
        " WHERE g.graded_at <= now() - interval '1440 hours' AND g.origin = 'native'"
        " AND NOT EXISTS (SELECT 1 FROM public.pr_operator_grades AS r"
        " WHERE r.replaces_grade_id = g.id)",
    )
    # An outcome seen after a grade that was corrected later still counts: it was
    # recorded against another grade of the same person, evaluation and origin.
    helpers.create_view(
        op,
        "pr_grade_losses",
        "SELECT g.id AS grade_id, g.owner_id, g.project_id, g.evaluation_id,"
        " g.graded_at,"
        " CASE WHEN EXISTS (SELECT 1 FROM public.pr_operator_grades AS s"
        " JOIN public.pr_grade_outcomes AS o"
        " ON o.project_id = s.project_id AND o.grade_id = s.id"
        " WHERE s.project_id = g.project_id AND s.evaluation_id = g.evaluation_id"
        " AND s.grader_user_id = g.grader_user_id AND s.origin = g.origin) THEN 1.0"
        " WHEN g.verdict = 'ALLOW_IN_FUTURE' THEN 0.0"
        " WHEN g.verdict = 'ASK_AGAIN' THEN 1.0"
        " WHEN g.severity = 'tweak' THEN 0.1"
        " WHEN g.severity = 'reversible_bug' THEN 0.5"
        " WHEN g.severity = 'severe_or_security' THEN 1.0 END AS loss"
        " FROM public.matured_pr_operator_grades AS g",
    )


# OpenAPPA: batteries, policies, their revisions and their project bindings.
_LAYERS = ("global_base", "project_override", "agent_override")


_SHA256_MATCHES = "toml_sha256 = encode(sha256(convert_to(toml_source, 'UTF8')), 'hex')"


# How far before the statement a native revision's publish time may lie.
_PUBLISH_TOLERANCE_SECONDS = 300


# Foreign-key-safe order, children before parents, ending with ``projects``:
# every table that carries a ``project_id`` except ``audit_events``, which the
# purge never touches.
_PURGE_TABLES = (
    "permission_grant_uses",
    "permission_requests",
    "permission_grants",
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
    "project_areas",
    "project_members",
    "repo_bindings",
    "projects",
)


def _owner_ref_fk(table: str, column: str, target: str) -> sa.ForeignKeyConstraint:
    """``(owner_id, <column>)`` references ``<target> (owner_id, id)``."""
    return sa.ForeignKeyConstraint(
        ["owner_id", column],
        [f"{target}.owner_id", f"{target}.id"],
        name=op.f(f"fk_{table}_owner_id_{column}_{target}"),
        ondelete="RESTRICT",
    )


def _definition_columns() -> list[sa.Column[object]]:
    return [
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", _id_text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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
        sa.Column("integration_id", _id_text(), nullable=True),
        *_definition_columns(),
        *_definition_constraints(table, "battery"),
        _owner_ref_fk(table, "integration_id", "integrations"),
    )


def _create_policies() -> None:
    table = "openappa_policies"
    op.create_table(
        table,
        sa.Column("layer", sa.Text(), nullable=False),
        sa.Column("agent_id", _id_text(), nullable=True),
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


def _create_revisions(table: str, prefix: str, parent_column: str, parent: str) -> None:
    op.create_table(
        table,
        sa.Column(parent_column, _id_text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("toml_source", sa.Text(), nullable=False),
        sa.Column("toml_sha256", sa.Text(), nullable=False),
        sa.Column("published_by_user_id", _id_text(), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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


def _create_binding(table: str, entity: str, column: str) -> None:
    op.create_table(
        table,
        sa.Column(column, _id_text(), nullable=False),
        sa.Column("project_id", _id_text(), nullable=False),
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
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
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


def _openappa() -> None:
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

    # The override and single-override triggers of the two definitions. The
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
        helpers.make_immutable_columns(op, entity, ["id"])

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
                columns=helpers.update_columns(table, [revision]),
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


_PERM_ENVELOPE_OBJECT_KEY_SQL = (
    "char_length(envelope_object_key) <= 256"
    r" AND envelope_object_key !~ '\.\.'"
    " AND envelope_object_key ~ ('^envelopes/' || project_id || '/[a-z0-9._-]+$')"
)
_PERM_EXTERNAL_REF_SAFE_SQL = (
    "external_ref IS NULL OR ("
    "char_length(external_ref) BETWEEN 1 AND 512"
    rf" AND external_ref !~ '[\u0000-\u001F\u007F-\u009F{_WHITESPACE}]'"
    " AND external_ref !~ '://[^/]*@'"
    " AND external_ref !~ '[?#]')"
)
_PERM_GRANTABLE_CLASSES = (
    "browser_submit",
    "ci_rerun",
    "external_api_write",
    "message_send",
    "pr_requeue",
    "tracker_write",
)
_PERM_ALL_ACTION_CLASSES = (
    "code_publish",
    "pr_auto_merge",
    "outbound_voice",
    "host_exec",
    "capability_proposal",
    "ci_rerun",
    "pr_requeue",
    "tracker_write",
    "message_send",
    "external_api_write",
    "browser_submit",
)
_PERM_TAINT_OPT_IN_SQL = "'ci_rerun', 'pr_requeue'"
_PERM_SUBJECT_KINDS = ("check", "pr", "issue", "run", "target")
_PERM_REVOKE_REASONS = (
    "user_revoked",
    "superseded",
    "expired",
    "binding_account_changed",
    "binding_credential_changed",
    "binding_access_changed",
    "restored",
)


def _create_permission_grants() -> None:
    table = "permission_grants"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("binding_id", _id_text(), nullable=False),
        sa.Column("account_id", _id_text(), nullable=False),
        sa.Column("action_class", sa.Text(), nullable=False),
        sa.Column("tool_ref", sa.Text(), nullable=False),
        sa.Column("targets", _jsonb(), nullable=False),
        sa.Column(
            "allow_when_tainted",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("per_subject_max", sa.Integer(), nullable=True),
        sa.Column("per_subject_kind", sa.Text(), nullable=True),
        sa.Column("per_window_max", sa.Integer(), nullable=True),
        sa.Column("window_seconds", sa.Integer(), nullable=True),
        sa.Column("total_max", sa.Integer(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("granted_by_user_id", _id_text(), nullable=False),
        sa.Column("grant_decision_id", _id_text(), nullable=False),
        sa.Column("supersedes_grant_id", _id_text(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_by_user_id", _id_text(), nullable=True),
        sa.Column("revoke_decision_id", _id_text(), nullable=True),
        sa.Column("revoke_reason", sa.Text(), nullable=True),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "grant"),
        _in_check(table, "action_class", _PERM_GRANTABLE_CLASSES),
        _not_blank(table, "tool_ref"),
        sa.CheckConstraint(
            "char_length(tool_ref) <= 256",
            name=op.f("ck_permission_grants_tool_ref_length"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(targets) = 'array' AND jsonb_array_length(targets) > 0",
            name=op.f("ck_permission_grants_targets_nonempty_array"),
        ),
        sa.CheckConstraint(
            f"NOT allow_when_tainted OR action_class IN ({_PERM_TAINT_OPT_IN_SQL})",
            name=op.f("ck_permission_grants_taint_opt_in_action_class"),
        ),
        _in_check(table, "per_subject_kind", _PERM_SUBJECT_KINDS),
        sa.CheckConstraint(
            "((per_subject_max IS NULL) = (per_subject_kind IS NULL))",
            name=op.f("ck_permission_grants_per_subject_pair"),
        ),
        sa.CheckConstraint(
            "per_subject_max IS NULL OR per_subject_max >= 1",
            name=op.f("ck_permission_grants_per_subject_max_positive"),
        ),
        sa.CheckConstraint(
            "((per_window_max IS NULL) = (window_seconds IS NULL))",
            name=op.f("ck_permission_grants_per_window_pair"),
        ),
        sa.CheckConstraint(
            "per_window_max IS NULL OR per_window_max >= 1",
            name=op.f("ck_permission_grants_per_window_max_positive"),
        ),
        sa.CheckConstraint(
            "window_seconds IS NULL OR window_seconds >= 1",
            name=op.f("ck_permission_grants_window_seconds_positive"),
        ),
        sa.CheckConstraint(
            "total_max IS NULL OR total_max >= 1",
            name=op.f("ck_permission_grants_total_max_positive"),
        ),
        sa.CheckConstraint(
            "expires_at IS NULL OR expires_at > created_at",
            name=op.f("ck_permission_grants_expires_after_created"),
        ),
        sa.CheckConstraint(
            "supersedes_grant_id IS DISTINCT FROM id",
            name=op.f("ck_permission_grants_supersedes_not_self"),
        ),
        _in_check(table, "revoke_reason", _PERM_REVOKE_REASONS),
        sa.CheckConstraint(
            "(revoked_at IS NULL AND revoked_by_user_id IS NULL"
            " AND revoke_decision_id IS NULL AND revoke_reason IS NULL)"
            " OR (revoked_at IS NOT NULL AND revoked_at >= created_at"
            " AND revoked_by_user_id IS NULL AND revoke_decision_id IS NULL"
            " AND revoke_reason IN ('binding_account_changed',"
            " 'binding_credential_changed', 'binding_access_changed',"
            " 'expired', 'restored'))"
            " OR (revoked_at IS NOT NULL AND revoked_at >= created_at"
            " AND revoked_by_user_id IS NOT NULL"
            " AND revoke_decision_id IS NOT NULL"
            " AND revoke_reason IN ('user_revoked', 'superseded'))",
            name=op.f("ck_permission_grants_revocation_state"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _user_fk(table, "granted_by_user_id"),
        _user_fk(table, "revoked_by_user_id"),
        _child_fk(table, "binding_id", "project_integration_bindings"),
        sa.ForeignKeyConstraint(
            ["owner_id", "account_id"],
            ["outside_accounts.owner_id", "outside_accounts.id"],
            name=op.f("fk_permission_grants_owner_id_account_id_outside_accounts"),
            ondelete="RESTRICT",
        ),
        _child_fk(table, "grant_decision_id", "decisions"),
        _child_fk(table, "revoke_decision_id", "decisions"),
        _child_fk(table, "supersedes_grant_id", "permission_grants"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_permission_grants")),
        _owner_unique(table),
        _project_unique(table),
    )
    op.create_index(
        "uq_permission_grants_active_native",
        table,
        ["project_id", "binding_id", "action_class", "tool_ref"],
        unique=True,
        postgresql_where=sa.text("revoked_at IS NULL AND origin = 'native'"),
    )
    op.create_index(
        "ix_permission_grants_project_id_binding_id",
        table,
        ["project_id", "binding_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_grants_owner_id_account_id",
        table,
        ["owner_id", "account_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_grants_project_id_grant_decision_id",
        table,
        ["project_id", "grant_decision_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_grants_project_id_revoke_decision_id",
        table,
        ["project_id", "revoke_decision_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_grants_project_id_supersedes_grant_id",
        table,
        ["project_id", "supersedes_grant_id"],
        unique=False,
    )


def _create_permission_grant_uses() -> None:
    table = "permission_grant_uses"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("grant_id", _id_text(), nullable=False),
        sa.Column("run_id", _id_text(), nullable=False),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("subject_key", sa.Text(), nullable=False),
        _timestamp("used_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "guse"),
        sa.CheckConstraint(
            "run_id ~ '^run-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_permission_grant_uses_run_id_format"),
        ),
        _not_blank(table, "idempotency_key"),
        sa.CheckConstraint(
            "char_length(idempotency_key) <= 600",
            name=op.f("ck_permission_grant_uses_idempotency_key_length"),
        ),
        _not_blank(table, "subject_key"),
        sa.CheckConstraint(
            "char_length(subject_key) <= 256",
            name=op.f("ck_permission_grant_uses_subject_key_length"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _child_fk(table, "grant_id", "permission_grants"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_permission_grant_uses")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "grant_id",
            "idempotency_key",
            name=op.f("uq_permission_grant_uses_grant_id_idempotency_key"),
        ),
    )
    op.create_index(
        "ix_permission_grant_uses_project_id_grant_id",
        table,
        ["project_id", "grant_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_grant_uses_grant_id_subject_key",
        table,
        ["grant_id", "subject_key"],
        unique=False,
    )
    op.create_index(
        "ix_permission_grant_uses_grant_id_used_at",
        table,
        ["grant_id", "used_at"],
        unique=False,
    )


def _create_permission_requests() -> None:
    table = "permission_requests"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("run_id", _id_text(), nullable=False),
        sa.Column("binding_id", _id_text(), nullable=False),
        sa.Column("account_id", _id_text(), nullable=False),
        sa.Column("credential_id", _id_text(), nullable=False),
        sa.Column("action_class", sa.Text(), nullable=False),
        sa.Column("tool_ref", sa.Text(), nullable=False),
        sa.Column("target", _jsonb(), nullable=False),
        sa.Column("envelope_sha256", sa.Text(), nullable=False),
        sa.Column("envelope_object_key", sa.Text(), nullable=False),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("suggested_grant", _jsonb(), nullable=True),
        sa.Column(
            "status", sa.Text(), server_default=sa.text("'pending'"), nullable=False
        ),
        sa.Column("decision_id", _id_text(), nullable=True),
        sa.Column("decided_by_user_id", _id_text(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "permreq"),
        _in_check(table, "action_class", _PERM_ALL_ACTION_CLASSES),
        _not_blank(table, "tool_ref"),
        sa.CheckConstraint(
            "char_length(tool_ref) <= 256",
            name=op.f("ck_permission_requests_tool_ref_length"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(target) = 'object'",
            name=op.f("ck_permission_requests_target_is_object"),
        ),
        sa.CheckConstraint(
            "suggested_grant IS NULL OR jsonb_typeof(suggested_grant) = 'object'",
            name=op.f("ck_permission_requests_suggested_grant_is_object"),
        ),
        sa.CheckConstraint(
            "envelope_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_permission_requests_envelope_sha256_hex"),
        ),
        sa.CheckConstraint(
            _PERM_ENVELOPE_OBJECT_KEY_SQL,
            name=op.f("ck_permission_requests_envelope_object_key_format"),
        ),
        _not_blank(table, "idempotency_key"),
        sa.CheckConstraint(
            "char_length(idempotency_key) <= 600",
            name=op.f("ck_permission_requests_idempotency_key_length"),
        ),
        _in_check(
            table,
            "reason",
            (
                "no_matching_grant",
                "grant_limit_reached",
                "tainted_session",
                "policy_ask",
            ),
        ),
        _in_check(
            table,
            "status",
            ("pending", "approved", "denied", "consumed", "expired", "cancelled"),
        ),
        sa.CheckConstraint(
            "status NOT IN ('approved', 'denied', 'consumed')"
            " OR (decision_id IS NOT NULL AND decided_by_user_id IS NOT NULL"
            " AND decided_at IS NOT NULL)",
            name=op.f("ck_permission_requests_decided_status_has_decision"),
        ),
        sa.CheckConstraint(
            "((decision_id IS NULL) = (decided_by_user_id IS NULL))"
            " AND ((decision_id IS NULL) = (decided_at IS NULL))",
            name=op.f("ck_permission_requests_decision_fields_together"),
        ),
        sa.CheckConstraint(
            "(status = 'consumed') = (consumed_at IS NOT NULL)",
            name=op.f("ck_permission_requests_consumed_at_matches_status"),
        ),
        sa.CheckConstraint(
            "expires_at > created_at",
            name=op.f("ck_permission_requests_expires_after_created"),
        ),
        sa.CheckConstraint(
            "decided_at IS NULL OR decided_at >= created_at",
            name=op.f("ck_permission_requests_decided_after_created"),
        ),
        sa.CheckConstraint(
            "consumed_at IS NULL OR (decided_at IS NOT NULL"
            " AND consumed_at >= decided_at)",
            name=op.f("ck_permission_requests_consumed_after_decided"),
        ),
        _owner_fk(table),
        _project_fk(table),
        _run_fk(table),
        _user_fk(table, "decided_by_user_id"),
        _child_fk(table, "binding_id", "project_integration_bindings"),
        sa.ForeignKeyConstraint(
            ["owner_id", "account_id"],
            ["outside_accounts.owner_id", "outside_accounts.id"],
            name=op.f("fk_permission_requests_owner_id_account_id_outside_accounts"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "credential_id"],
            ["credentials.owner_id", "credentials.id"],
            name=op.f("fk_permission_requests_owner_id_credential_id_credentials"),
            ondelete="RESTRICT",
        ),
        _child_fk(table, "decision_id", "decisions"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_permission_requests")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "project_id",
            "run_id",
            "idempotency_key",
            name=op.f("uq_permission_requests_project_id_run_id_idempotency_key"),
        ),
    )
    op.create_index(
        "ix_permission_requests_project_id_binding_id",
        table,
        ["project_id", "binding_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_requests_open_project_id_binding_id",
        table,
        ["project_id", "binding_id"],
        unique=False,
        postgresql_where=sa.text(
            "status IN ('pending', 'approved') AND origin = 'native'"
        ),
    )
    op.create_index(
        "ix_permission_requests_owner_id_account_id",
        table,
        ["owner_id", "account_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_requests_owner_id_credential_id",
        table,
        ["owner_id", "credential_id"],
        unique=False,
    )
    op.create_index(
        "ix_permission_requests_project_id_decision_id",
        table,
        ["project_id", "decision_id"],
        unique=False,
    )


def _create_outside_actions() -> None:
    table = "outside_actions"
    op.create_table(
        table,
        sa.Column("project_id", _id_text(), nullable=False),
        sa.Column("run_id", _id_text(), nullable=False),
        sa.Column("step_key", sa.Text(), nullable=True),
        sa.Column("idempotency_key", sa.Text(), nullable=False),
        sa.Column("caller_kind", sa.Text(), nullable=False),
        sa.Column("action_class", sa.Text(), nullable=False),
        sa.Column("tool_ref", sa.Text(), nullable=False),
        sa.Column("binding_id", _id_text(), nullable=False),
        sa.Column("account_id", _id_text(), nullable=False),
        sa.Column("credential_id", _id_text(), nullable=True),
        sa.Column("represented_user_id", _id_text(), nullable=True),
        sa.Column("envelope_sha256", sa.Text(), nullable=False),
        sa.Column("envelope_object_key", sa.Text(), nullable=False),
        sa.Column("permission_request_id", _id_text(), nullable=True),
        sa.Column("grant_use_id", _id_text(), nullable=True),
        sa.Column("status", sa.Text(), nullable=False),
        _timestamp("started_at"),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("external_ref", sa.Text(), nullable=True),
        sa.Column("error_code", sa.Text(), nullable=True),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "outact"),
        sa.CheckConstraint(
            "project_id ~ '^project-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_project_id_format"),
        ),
        sa.CheckConstraint(
            "run_id ~ '^run-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_run_id_format"),
        ),
        sa.CheckConstraint(
            "binding_id ~ '^binding-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_binding_id_format"),
        ),
        sa.CheckConstraint(
            "account_id ~ '^acct-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_account_id_format"),
        ),
        sa.CheckConstraint(
            "credential_id ~ '^cred-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_credential_id_format"),
        ),
        sa.CheckConstraint(
            "represented_user_id ~ '^user-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_represented_user_id_format"),
        ),
        sa.CheckConstraint(
            "permission_request_id ~ '^permreq-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_permission_request_id_format"),
        ),
        sa.CheckConstraint(
            "grant_use_id ~ '^guse-[a-z][a-z0-9]{23}$'",
            name=op.f("ck_outside_actions_grant_use_id_format"),
        ),
        sa.CheckConstraint(
            f"step_key IS NULL OR (char_length(step_key) BETWEEN 1 AND 600"
            f" AND step_key ~ '[^{_WHITESPACE}]')",
            name=op.f("ck_outside_actions_step_key_format"),
        ),
        _not_blank(table, "idempotency_key"),
        sa.CheckConstraint(
            "char_length(idempotency_key) <= 600",
            name=op.f("ck_outside_actions_idempotency_key_length"),
        ),
        _in_check(table, "caller_kind", ("agent", "workflow_step")),
        _in_check(table, "action_class", _PERM_ALL_ACTION_CLASSES),
        _not_blank(table, "tool_ref"),
        sa.CheckConstraint(
            "char_length(tool_ref) <= 256",
            name=op.f("ck_outside_actions_tool_ref_length"),
        ),
        sa.CheckConstraint(
            "envelope_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_outside_actions_envelope_sha256_hex"),
        ),
        sa.CheckConstraint(
            _PERM_ENVELOPE_OBJECT_KEY_SQL,
            name=op.f("ck_outside_actions_envelope_object_key_format"),
        ),
        _in_check(
            table,
            "status",
            ("dispatched", "succeeded", "failed", "outcome_unknown", "refused"),
        ),
        sa.CheckConstraint(
            "status = 'refused' OR ((permission_request_id IS NOT NULL)"
            " <> (grant_use_id IS NOT NULL))",
            name=op.f("ck_outside_actions_authorization_pointer_required"),
        ),
        sa.CheckConstraint(
            "status <> 'refused' OR grant_use_id IS NULL",
            name=op.f("ck_outside_actions_refused_has_no_grant_use"),
        ),
        sa.CheckConstraint(
            "(status IN ('succeeded', 'failed', 'outcome_unknown'))"
            " = (finished_at IS NOT NULL)",
            name=op.f("ck_outside_actions_finished_at_matches_status"),
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= started_at",
            name=op.f("ck_outside_actions_finished_after_started"),
        ),
        sa.CheckConstraint(
            _PERM_EXTERNAL_REF_SAFE_SQL,
            name=op.f("ck_outside_actions_external_ref_safe"),
        ),
        sa.CheckConstraint(
            "error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,63}$'",
            name=op.f("ck_outside_actions_error_code_format"),
        ),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_outside_actions")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "project_id",
            "run_id",
            "idempotency_key",
            name=op.f("uq_outside_actions_project_id_run_id_idempotency_key"),
        ),
    )
    op.create_index(
        "uq_outside_actions_permission_request_id",
        table,
        ["permission_request_id"],
        unique=True,
        postgresql_where=sa.text("permission_request_id IS NOT NULL"),
    )
    op.create_index(
        "uq_outside_actions_grant_use_id",
        table,
        ["grant_use_id"],
        unique=True,
        postgresql_where=sa.text("grant_use_id IS NOT NULL"),
    )
    op.create_index(
        "ix_outside_actions_project_id_started_at",
        table,
        ["project_id", "started_at"],
        unique=False,
    )


def _permissions() -> None:
    _create_permission_grants()
    _create_permission_grant_uses()
    _create_permission_requests()
    _create_outside_actions()

    helpers.create_view(
        op,
        "active_permission_grants",
        "SELECT id, owner_id, project_id, binding_id, account_id, action_class,"
        " tool_ref, targets, allow_when_tainted, per_subject_max,"
        " per_subject_kind, per_window_max, window_seconds, total_max,"
        " expires_at, granted_by_user_id, grant_decision_id,"
        " supersedes_grant_id, created_at"
        " FROM public.permission_grants"
        " WHERE origin = 'native' AND revoked_at IS NULL"
        " AND (expires_at IS NULL OR expires_at > now())",
    )

    helpers.make_append_only(
        op,
        "permission_grants",
        allowed_update=helpers.AllowedUpdate(
            columns=helpers.update_columns("permission_grants", [revision]),
            condition_sql=(
                "OLD.origin = 'native' AND OLD.revoked_at IS NULL"
                " AND NEW.revoked_at IS NOT NULL"
            ),
        ),
    )
    helpers.create_not_in_future_trigger(op, "permission_grants", "created_at")
    helpers.create_parent_first_trigger(
        op, "permission_grants", "supersedes_grant_id", lock=False
    )
    helpers.create_permission_decision_trigger(
        op,
        "permission_grants",
        "grant_decision_id",
        name_suffix="grant",
        user_column="granted_by_user_id",
        subject_table="permission_grants",
        allow_break_glass=False,
        outcome="approved",
    )
    helpers.create_permission_decision_trigger(
        op,
        "permission_grants",
        "revoke_decision_id",
        name_suffix="revoke",
        user_column="revoked_by_user_id",
        subject_table="permission_grants",
        allow_break_glass=True,
        outcome="revoked",
    )
    helpers.create_permission_grant_triggers(op)

    helpers.make_append_only(op, "permission_grant_uses", allowed_update=None)
    helpers.create_not_in_future_trigger(op, "permission_grant_uses", "used_at")
    helpers.create_permission_grant_use_trigger(op)

    helpers.make_delete_guarded(op, "permission_requests")
    helpers.make_immutable_columns(
        op,
        "permission_requests",
        columns=[
            "id",
            "owner_id",
            "project_id",
            "run_id",
            "binding_id",
            "account_id",
            "credential_id",
            "action_class",
            "tool_ref",
            "target",
            "envelope_sha256",
            "envelope_object_key",
            "idempotency_key",
            "reason",
            "suggested_grant",
            "created_at",
            "expires_at",
            "origin",
            "import_batch_id",
            "imported_at",
        ],
        set_once=["decision_id", "decided_by_user_id", "decided_at", "consumed_at"],
    )
    helpers.create_permission_decision_trigger(
        op,
        "permission_requests",
        "decision_id",
        name_suffix="decide",
        user_column="decided_by_user_id",
        subject_table="permission_requests",
        allow_break_glass=False,
        outcome_column="status",
    )
    helpers.create_permission_request_triggers(op)

    helpers.make_append_only(
        op,
        "outside_actions",
        allowed_update=helpers.AllowedUpdate(
            columns=helpers.update_columns("outside_actions", [revision]),
            condition_sql=(
                "OLD.status = 'dispatched' AND OLD.origin = 'native'"
                " AND NEW.status IN ('succeeded', 'failed', 'outcome_unknown')"
                " AND NEW.finished_at IS NOT NULL"
            ),
        ),
    )
    helpers.create_not_in_future_trigger(op, "outside_actions", "started_at")
    helpers.create_outside_action_trigger(op)


def _tool_actor_checks(table: str) -> list[sa.CheckConstraint]:
    return [
        sa.CheckConstraint(
            f"actor_kind IN ({_ACTOR_KINDS})",
            name=op.f(f"ck_{table}_actor_kind_values"),
        ),
        sa.CheckConstraint(
            f"surface IN ({_SURFACES})",
            name=op.f(f"ck_{table}_surface_values"),
        ),
        sa.CheckConstraint(
            "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
            name=op.f(f"ck_{table}_human_has_user"),
        ),
        sa.CheckConstraint(
            f"operator ~ '[^{_WHITESPACE}]' AND char_length(operator) <= 256",
            name=op.f(f"ck_{table}_operator_valid"),
        ),
    ]


_TOOL_SHA256_SQL = r"^[0-9a-f]{64}$"


def _create_integration_revisions() -> None:
    table = "integration_revisions"
    op.create_table(
        table,
        sa.Column("integration_id", _id_text(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column(
            "definition",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("source_repository", sa.Text(), nullable=False),
        sa.Column("source_release", sa.Text(), nullable=False),
        sa.Column(
            "source_version",
            sa.Text(),
            sa.Computed("ltrim(source_release, 'v')", persisted=True),
            nullable=False,
        ),
        sa.Column("source_commit", sa.Text(), nullable=False),
        sa.Column("image_repository", sa.Text(), nullable=False),
        sa.Column("image_digest", sa.Text(), nullable=False),
        sa.Column("image_platform", sa.Text(), nullable=False),
        sa.Column("publisher_status", sa.Text(), nullable=False),
        sa.Column("publisher_reason", sa.Text(), nullable=True),
        sa.Column("signer_workflow", sa.Text(), nullable=True),
        sa.Column("source_ref", sa.Text(), nullable=True),
        sa.Column("lock_sha256", sa.Text(), nullable=False),
        sa.Column("scanned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", _id_text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("operator", sa.Text(), nullable=False),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "integrev"),
        sa.CheckConstraint("revision >= 1", name=op.f(f"ck_{table}_revision_positive")),
        sa.CheckConstraint(
            "jsonb_typeof(definition) = 'object'",
            name=op.f(f"ck_{table}_definition_is_object"),
        ),
        sa.CheckConstraint(
            "char_length(source_repository) <= 256"
            r" AND source_repository ~ '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$'"
            r" AND source_repository !~ '/\.{1,2}$'",
            name=op.f(f"ck_{table}_source_repository_format"),
        ),
        sa.CheckConstraint(
            r"source_release ~ '^v?(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$'",
            name=op.f(f"ck_{table}_source_release_format"),
        ),
        sa.CheckConstraint(
            r"source_commit ~ '^[0-9a-f]{40}([0-9a-f]{24})?$'",
            name=op.f(f"ck_{table}_source_commit_format"),
        ),
        sa.CheckConstraint(
            f"(char_length(image_repository) <= 255"
            f" AND image_repository ~ '{_IMAGE_REPOSITORY_SQL}')",
            name=op.f(f"ck_{table}_image_repository_format"),
        ),
        sa.CheckConstraint(
            "(definition -> 'transport' ->> 'image')"
            " IS NOT DISTINCT FROM image_repository",
            name=op.f(f"ck_{table}_image_matches_definition"),
        ),
        sa.CheckConstraint(
            r"image_digest ~ '^sha256:[0-9a-f]{64}$'",
            name=op.f(f"ck_{table}_image_digest_format"),
        ),
        sa.CheckConstraint(
            "image_platform = 'linux/amd64'",
            name=op.f(f"ck_{table}_image_platform_linux_amd64"),
        ),
        sa.CheckConstraint(
            "publisher_status IN ('verified', 'exception')",
            name=op.f(f"ck_{table}_publisher_status_values"),
        ),
        sa.CheckConstraint(
            f"publisher_reason IS NULL OR (publisher_reason ~ '[^{_WHITESPACE}]'"
            " AND char_length(publisher_reason) <= 2048)",
            name=op.f(f"ck_{table}_publisher_reason_valid"),
        ),
        sa.CheckConstraint(
            "signer_workflow IS NULL OR (char_length(signer_workflow) <= 512"
            r" AND signer_workflow ~ '^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+/\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$'"
            r" AND signer_workflow !~ '/\.{1,2}/\.github/workflows/')",
            name=op.f(f"ck_{table}_signer_workflow_format"),
        ),
        sa.CheckConstraint(
            "signer_workflow IS NULL OR starts_with("
            "signer_workflow, source_repository || '/.github/workflows/')",
            name=op.f(f"ck_{table}_signer_workflow_matches_repo"),
        ),
        sa.CheckConstraint(
            "source_ref IS NULL OR (char_length(source_ref) <= 256"
            " AND source_ref = 'refs/tags/' || source_release)",
            name=op.f(f"ck_{table}_source_ref_matches_release"),
        ),
        sa.CheckConstraint(
            "(publisher_status = 'verified' AND signer_workflow IS NOT NULL"
            " AND source_ref IS NOT NULL AND publisher_reason IS NULL)"
            " OR (publisher_status = 'exception' AND signer_workflow IS NULL"
            " AND source_ref IS NULL AND publisher_reason IS NOT NULL)",
            name=op.f(f"ck_{table}_publisher_fields_match_status"),
        ),
        sa.CheckConstraint(
            f"lock_sha256 ~ '{_TOOL_SHA256_SQL}'",
            name=op.f(f"ck_{table}_lock_sha256_format"),
        ),
        *_tool_actor_checks(table),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_id"],
            ["integrations.owner_id", "integrations.id"],
            name=op.f(f"fk_{table}_owner_id_integration_id_integrations"),
            ondelete="RESTRICT",
        ),
        _user_fk(table, "actor_user_id"),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "integration_id",
            "revision",
            name=op.f(f"uq_{table}_integration_id_revision"),
        ),
        sa.UniqueConstraint(
            "integration_id",
            "id",
            name=op.f(f"uq_{table}_integration_id_id"),
        ),
        sa.UniqueConstraint(
            "integration_id",
            "source_version",
            name=op.f(f"uq_{table}_integration_id_source_version"),
        ),
    )


def _create_integration_tools() -> None:
    table = "integration_tools"
    op.create_table(
        table,
        sa.Column("integration_revision_id", _id_text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("title", sa.Text(), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "input_schema",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column(
            "output_schema",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column(
            "annotations",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column("version", sa.Text(), nullable=False),
        sa.Column(
            "major",
            sa.Integer(),
            sa.Computed("split_part(version, '.', 1)::integer", persisted=True),
            nullable=False,
        ),
        sa.Column("fingerprint", sa.Text(), nullable=False),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "tool"),
        sa.CheckConstraint(
            r"name ~ '^[A-Za-z0-9_.-]{1,128}$'",
            name=op.f(f"ck_{table}_name_format"),
        ),
        sa.CheckConstraint(
            "title IS NULL OR char_length(title) <= 256",
            name=op.f(f"ck_{table}_title_max_length"),
        ),
        sa.CheckConstraint(
            "description IS NULL OR char_length(description) <= 16384",
            name=op.f(f"ck_{table}_description_max_length"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(input_schema) = 'object'",
            name=op.f(f"ck_{table}_input_schema_is_object"),
        ),
        sa.CheckConstraint(
            "output_schema IS NULL OR jsonb_typeof(output_schema) = 'object'",
            name=op.f(f"ck_{table}_output_schema_is_object"),
        ),
        sa.CheckConstraint(
            "annotations IS NULL OR jsonb_typeof(annotations) = 'object'",
            name=op.f(f"ck_{table}_annotations_is_object"),
        ),
        sa.CheckConstraint(
            r"version ~ '^[1-9][0-9]{0,5}(\.(0|[1-9][0-9]{0,5})){2}$'",
            name=op.f(f"ck_{table}_version_format"),
        ),
        sa.CheckConstraint(
            f"fingerprint ~ '{_TOOL_SHA256_SQL}'",
            name=op.f(f"ck_{table}_fingerprint_format"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_revision_id"],
            ["integration_revisions.owner_id", "integration_revisions.id"],
            name=op.f("fk_integration_tools_owner_revision_id"),
            ondelete="RESTRICT",
        ),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "integration_revision_id",
            "name",
            name=op.f(f"uq_{table}_integration_revision_id_name"),
        ),
        sa.UniqueConstraint(
            "owner_id",
            "id",
            "fingerprint",
            name=op.f(f"uq_{table}_owner_id_id_fingerprint"),
        ),
    )


def _create_integration_tool_approvals() -> None:
    table = "integration_tool_approvals"
    op.create_table(
        table,
        sa.Column("integration_tool_id", _id_text(), nullable=False),
        sa.Column("tool_fingerprint", sa.Text(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("effect", sa.Text(), nullable=True),
        sa.Column("replay", sa.Text(), nullable=True),
        sa.Column(
            "external_prose_fields",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column("approval_sha256", sa.Text(), nullable=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("carried_from_id", _id_text(), nullable=True),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", _id_text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("operator", sa.Text(), nullable=False),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "toolok"),
        sa.CheckConstraint(
            f"tool_fingerprint ~ '{_TOOL_SHA256_SQL}'",
            name=op.f(f"ck_{table}_tool_fingerprint_format"),
        ),
        sa.CheckConstraint("sequence >= 1", name=op.f(f"ck_{table}_sequence_positive")),
        sa.CheckConstraint(
            "action IN ('approve', 'reject', 'revoke')",
            name=op.f(f"ck_{table}_action_values"),
        ),
        sa.CheckConstraint(
            "effect IN ('read_only', 'workspace', 'external')",
            name=op.f(f"ck_{table}_effect_values"),
        ),
        sa.CheckConstraint(
            "replay IN ('safe', 'unsafe')",
            name=op.f(f"ck_{table}_replay_values"),
        ),
        sa.CheckConstraint(
            "external_prose_fields IS NULL"
            " OR jsonb_typeof(external_prose_fields) = 'array'",
            name=op.f(f"ck_{table}_external_prose_fields_is_array"),
        ),
        sa.CheckConstraint(
            f"approval_sha256 IS NULL OR approval_sha256 ~ '{_TOOL_SHA256_SQL}'",
            name=op.f(f"ck_{table}_approval_sha256_format"),
        ),
        sa.CheckConstraint(
            "(action = 'approve' AND effect IS NOT NULL AND replay IS NOT NULL"
            " AND approval_sha256 IS NOT NULL)"
            " OR (action <> 'approve' AND effect IS NULL AND replay IS NULL"
            " AND approval_sha256 IS NULL)",
            name=op.f(f"ck_{table}_approve_fields_match_action"),
        ),
        sa.CheckConstraint(
            "(effect IS NOT DISTINCT FROM 'external')"
            " = (external_prose_fields IS NOT NULL)",
            name=op.f(f"ck_{table}_prose_fields_match_effect"),
        ),
        sa.CheckConstraint(
            f"reason IS NULL OR (reason ~ '[^{_WHITESPACE}]'"
            " AND char_length(reason) <= 2048)",
            name=op.f(f"ck_{table}_reason_valid"),
        ),
        sa.CheckConstraint(
            "action <> 'revoke' OR reason IS NOT NULL",
            name=op.f(f"ck_{table}_revoke_has_reason"),
        ),
        sa.CheckConstraint(
            "carried_from_id ~ '^toolok-[a-z][a-z0-9]{23}$'",
            name=op.f(f"ck_{table}_carried_from_id_format"),
        ),
        sa.CheckConstraint(
            "carried_from_id IS NULL OR carried_from_id <> id",
            name=op.f(f"ck_{table}_carried_from_not_self"),
        ),
        *_tool_actor_checks(table),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_tool_id", "tool_fingerprint"],
            [
                "integration_tools.owner_id",
                "integration_tools.id",
                "integration_tools.fingerprint",
            ],
            name=op.f("fk_integration_tool_approvals_owner_tool_fingerprint"),
            ondelete="RESTRICT",
        ),
        _user_fk(table, "actor_user_id"),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "integration_tool_id",
            "sequence",
            name=op.f(f"uq_{table}_integration_tool_id_sequence"),
        ),
    )
    op.create_index(
        "ix_integration_tool_approvals_tool_id_fingerprint",
        table,
        ["integration_tool_id", "tool_fingerprint"],
        unique=False,
    )


def _create_integration_activations() -> None:
    table = "integration_activations"
    op.create_table(
        table,
        sa.Column("integration_id", _id_text(), nullable=False),
        sa.Column("integration_revision_id", _id_text(), nullable=False),
        sa.Column("sequence", sa.Integer(), nullable=False),
        sa.Column("routine", sa.Boolean(), nullable=False),
        sa.Column("actor_kind", sa.Text(), nullable=False),
        sa.Column("actor_user_id", _id_text(), nullable=True),
        sa.Column("surface", sa.Text(), nullable=False),
        sa.Column("operator", sa.Text(), nullable=False),
        _timestamp("created_at"),
        sa.Column("id", _id_text(), nullable=False),
        sa.Column("owner_id", _id_text(), nullable=False),
        *_provenance_columns(),
        *_provenance_checks(table),
        _id_check(table, "toolact"),
        sa.CheckConstraint("sequence >= 1", name=op.f(f"ck_{table}_sequence_positive")),
        *_tool_actor_checks(table),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_id"],
            ["integrations.owner_id", "integrations.id"],
            name=op.f(f"fk_{table}_owner_id_integration_id_integrations"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["owner_id", "integration_revision_id"],
            ["integration_revisions.owner_id", "integration_revisions.id"],
            name=op.f("fk_integration_activations_owner_revision_id"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["integration_id", "integration_revision_id"],
            ["integration_revisions.integration_id", "integration_revisions.id"],
            name=op.f("fk_integration_activations_integ_revision_id"),
            ondelete="RESTRICT",
        ),
        _user_fk(table, "actor_user_id"),
        _owner_fk(table),
        sa.PrimaryKeyConstraint("id", name=op.f(f"pk_{table}")),
        _owner_unique(table),
        sa.UniqueConstraint(
            "integration_id",
            "sequence",
            name=op.f(f"uq_{table}_integration_id_sequence"),
        ),
    )
    op.create_index(
        "ix_integration_activations_revision_id_integration_id",
        table,
        ["integration_revision_id", "integration_id"],
        unique=False,
    )


def _tool_registry() -> None:
    _create_integration_revisions()
    _create_integration_tools()
    _create_integration_tool_approvals()
    _create_integration_activations()

    helpers.make_append_only(
        op,
        "integration_revisions",
        allowed_update=helpers.AllowedUpdate(
            columns=helpers.update_columns("integration_revisions", [revision]),
            condition_sql="NEW.scanned_at > OLD.scanned_at",
        ),
    )
    helpers.make_append_only(op, "integration_tools")
    helpers.make_append_only(op, "integration_tool_approvals")
    helpers.make_append_only(op, "integration_activations")

    helpers.create_sequential_revision_trigger(
        op, "integration_revisions", "integration_id"
    )
    helpers.create_sequential_revision_trigger(
        op,
        "integration_tool_approvals",
        "integration_tool_id",
        number_column="sequence",
    )
    helpers.create_sequential_revision_trigger(
        op, "integration_activations", "integration_id", number_column="sequence"
    )

    helpers.create_not_in_future_trigger(
        op, "integration_revisions", "scanned_at", events="INSERT OR UPDATE"
    )
    helpers.create_not_in_future_trigger(op, "integration_tools", "created_at")
    helpers.create_not_in_future_trigger(op, "integration_tool_approvals", "created_at")
    helpers.create_not_in_future_trigger(op, "integration_activations", "created_at")

    # Restored approvals and activations count immediately (no origin filter).
    helpers.create_view(
        op,
        "active_integration_tools",
        "SELECT a.owner_id, a.integration_id, i.slug AS integration_slug,"
        " a.integration_revision_id, a.id AS integration_activation_id,"
        " t.id AS integration_tool_id, p.id AS integration_tool_approval_id,"
        " r.image_repository, r.image_digest, t.name, t.major, t.version,"
        " t.fingerprint, p.effect, p.replay, p.external_prose_fields"
        " FROM ("
        "SELECT DISTINCT ON (integration_id)"
        " id, owner_id, integration_id, integration_revision_id"
        " FROM public.integration_activations"
        " ORDER BY integration_id, sequence DESC"
        ") AS a"
        " JOIN public.integrations AS i"
        " ON i.owner_id = a.owner_id AND i.id = a.integration_id"
        " JOIN public.integration_revisions AS r"
        " ON r.owner_id = a.owner_id"
        " AND r.integration_id = a.integration_id"
        " AND r.id = a.integration_revision_id"
        " JOIN public.integration_tools AS t"
        " ON t.owner_id = r.owner_id AND t.integration_revision_id = r.id"
        " JOIN ("
        "SELECT DISTINCT ON (integration_tool_id)"
        " id, owner_id, integration_tool_id, tool_fingerprint, action,"
        " effect, replay, external_prose_fields"
        " FROM public.integration_tool_approvals"
        " ORDER BY integration_tool_id, sequence DESC"
        ") AS p"
        " ON p.owner_id = t.owner_id"
        " AND p.integration_tool_id = t.id"
        " AND p.tool_fingerprint = t.fingerprint"
        " WHERE p.action = 'approve'",
    )


_MUTABLE_ROW_TIMES = ("created_at", "imported_at", "updated_at")
# Every timestamp column of every table, sorted within a table.
_TIME_COLUMNS: dict[str, tuple[str, ...]] = {
    "agents": _MUTABLE_ROW_TIMES,
    "audit_events": ("imported_at", "occurred_at"),
    "blocks": _MUTABLE_ROW_TIMES,
    "credentials": (
        "created_at",
        "imported_at",
        "revoked_at",
        "rotated_at",
        "updated_at",
    ),
    "data_areas": _MUTABLE_ROW_TIMES,
    "decisions": ("imported_at", "occurred_at"),
    "dormant_symbol_registry": ("cleared_at", "created_at", "imported_at"),
    "instruction_profiles": _MUTABLE_ROW_TIMES,
    "integration_activations": ("created_at", "imported_at"),
    "integration_revisions": ("created_at", "imported_at", "scanned_at"),
    "integration_tool_approvals": ("created_at", "imported_at"),
    "integration_tools": ("created_at", "imported_at"),
    "integrations": _MUTABLE_ROW_TIMES,
    "logical_models": _MUTABLE_ROW_TIMES,
    "model_deployments": _MUTABLE_ROW_TIMES,
    "module_review_checkpoints": ("imported_at", "reviewed_at"),
    "openappa_batteries": _MUTABLE_ROW_TIMES,
    "openappa_battery_revisions": ("created_at", "imported_at", "published_at"),
    "openappa_policies": _MUTABLE_ROW_TIMES,
    "openappa_policy_revisions": ("created_at", "imported_at", "published_at"),
    "outside_accounts": _MUTABLE_ROW_TIMES,
    "outside_actions": ("finished_at", "imported_at", "started_at"),
    "path_zone_overrides": (
        "attested_at",
        "created_at",
        "expires_at",
        "imported_at",
    ),
    "permission_grant_uses": ("imported_at", "used_at"),
    "permission_grants": ("created_at", "expires_at", "imported_at", "revoked_at"),
    "permission_requests": (
        "consumed_at",
        "created_at",
        "decided_at",
        "expires_at",
        "imported_at",
    ),
    "phase_transitions": ("imported_at", "occurred_at"),
    "pr_grade_outcomes": ("imported_at", "observed_at"),
    "pr_operator_grades": ("graded_at", "imported_at"),
    "pr_risk_evaluations": ("evaluated_at", "imported_at"),
    "project_agent_bindings": _MUTABLE_ROW_TIMES,
    "project_areas": _MUTABLE_ROW_TIMES,
    "project_block_bindings": _MUTABLE_ROW_TIMES,
    "project_instruction_profile_bindings": _MUTABLE_ROW_TIMES,
    "project_integration_bindings": _MUTABLE_ROW_TIMES,
    "project_logical_model_bindings": _MUTABLE_ROW_TIMES,
    "project_members": _MUTABLE_ROW_TIMES,
    "project_openappa_battery_bindings": _MUTABLE_ROW_TIMES,
    "project_openappa_policy_bindings": _MUTABLE_ROW_TIMES,
    "project_risk_profiles": (
        "created_at",
        "imported_at",
        "override_attested_at",
        "override_expires_at",
    ),
    "project_variant_bindings": _MUTABLE_ROW_TIMES,
    "project_workflow_bindings": _MUTABLE_ROW_TIMES,
    "projects": ("archived_at", *_MUTABLE_ROW_TIMES),
    "repo_bindings": _MUTABLE_ROW_TIMES,
    "run_events": ("imported_at", "occurred_at"),
    "runs": (
        "created_at",
        "ended_at",
        "imported_at",
        "started_at",
        "tainted_at",
        "updated_at",
    ),
    "spec_artifact_approvals": ("decided_at", "imported_at"),
    "spec_artifact_phases": ("imported_at",),
    "spec_artifacts": ("created_at", "imported_at"),
    "stratum_calibration_state": (
        "breaker_tripped_at",
        "created_at",
        "graduated_at",
        "graduation_expires_at",
        "honeypot_frozen_at",
        "imported_at",
        "updated_at",
    ),
    "tasks": _MUTABLE_ROW_TIMES,
    "user_identities": (*_MUTABLE_ROW_TIMES, "verified_at"),
    "users": _MUTABLE_ROW_TIMES,
    "variants": _MUTABLE_ROW_TIMES,
    "workflows": _MUTABLE_ROW_TIMES,
}


def _representable_times() -> None:
    # ``infinity`` and a year Python cannot hold make every read of the row fail.
    for table, columns in _TIME_COLUMNS.items():
        op.create_check_constraint(
            op.f(f"ck_{table}_times_representable"),
            table,
            " AND ".join(
                f"EXTRACT(year FROM {column} AT TIME ZONE 'UTC') BETWEEN 2 AND 9998"
                for column in columns
            ),
        )


def _purge_functions() -> None:
    # Every project-owned table is purged with its project.
    helpers.create_purge_project_function(op, _PURGE_TABLES, _AUDIT_ID_PATTERN)
    helpers.create_purge_runs_function(op, _RUN_REFERENCES, _AUDIT_ID_PATTERN)

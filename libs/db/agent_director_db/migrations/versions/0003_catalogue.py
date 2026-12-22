"""catalogue

Revision ID: 0003_catalogue
Revises: 0002_identity
Create Date: 2026-12-22 13:34:30.799367
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

from agent_director_db.migrations import helpers

revision: str = "0003_catalogue"
down_revision: str | Sequence[str] | None = "0002_identity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Every CHECK, pattern and the command function body below is a frozen
    # literal: this revision never imports the models, the id registry or
    # contracts, so those render the same schema forever. Changing one later needs
    # a new revision, and test_catalog_matches_models fails until it exists. The
    # trigger bodies are not literals here: they come from the shared helpers in
    # ``migrations/helpers.py``.

    # Created before ``blocks``, whose CHECK calls it. The grant to the app role
    # is part of the helper: new functions are not executable by PUBLIC.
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
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_instruction_profiles_owner_id"),
        "instruction_profiles",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "integrations",
        sa.Column("kind", sa.Text(), nullable=False),
        sa.Column(
            "transport",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
        sa.CheckConstraint(
            "name ~ '[^ \\t\\r\\n]'", name=op.f("ck_integrations_name_non_blank")
        ),
        sa.CheckConstraint(
            "origin IN ('native', 'import')", name=op.f("ck_integrations_origin_values")
        ),
        sa.CheckConstraint(
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_integrations_owner_id"), "integrations", ["owner_id"], unique=False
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
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_logical_models_owner_id"), "logical_models", ["owner_id"], unique=False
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
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_variants_owner_id"), "variants", ["owner_id"], unique=False
    )
    op.create_table(
        "workflows",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_workflows_owner_id"), "workflows", ["owner_id"], unique=False
    )
    op.create_table(
        "agents",
        sa.Column("logical_model_id", sa.Text(), nullable=False),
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
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(op.f("ix_agents_owner_id"), "agents", ["owner_id"], unique=False)
    op.create_table(
        "credentials",
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("scope", sa.Text(), nullable=False),
        sa.Column("project_id", sa.Text(), nullable=True),
        sa.Column("credential_type", sa.Text(), nullable=False),
        sa.Column("integration_id", sa.Text(), nullable=True),
        sa.Column(
            "secret_name", sa.Text(), sa.Computed("id", persisted=True), nullable=False
        ),
        sa.Column("rotated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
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
            "((scope = 'project') = (project_id IS NOT NULL))",
            name=op.f("ck_credentials_scope_matches_project"),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_credentials_owner_id"), "credentials", ["owner_id"], unique=False
    )
    op.create_table(
        "project_instruction_profile_bindings",
        sa.Column("instruction_profile_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_project_instruction_profile_bindings_owner_id"),
        "project_instruction_profile_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_logical_model_bindings",
        sa.Column("logical_model_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_project_logical_model_bindings_owner_id"),
        "project_logical_model_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_variant_bindings",
        sa.Column("variant_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_project_variant_bindings_owner_id"),
        "project_variant_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_workflow_bindings",
        sa.Column("workflow_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_project_workflow_bindings_owner_id"),
        "project_workflow_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "agent_instruction_profiles",
        sa.Column("agent_id", sa.Text(), nullable=False),
        sa.Column("instruction_profile_id", sa.Text(), nullable=False),
        sa.Column("priority", sa.Integer(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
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
        sa.Column("agent_id", sa.Text(), nullable=False),
        sa.Column("variant_id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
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
        sa.Column("agent_id", sa.Text(), nullable=True),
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
        sa.Column("override_logical_model_id", sa.Text(), nullable=True),
        sa.Column("override_instructions", sa.Text(), nullable=True),
        sa.Column("slug", sa.Text(), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "is_global", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("overrides_id", sa.Text(), nullable=True),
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
        sa.Column("seed_key", sa.Text(), nullable=True),
        sa.Column("seed_version", sa.Text(), nullable=True),
        sa.Column("seed_content_hash", sa.Text(), nullable=True),
        sa.Column(
            "origin", sa.Text(), server_default=sa.text("'native'"), nullable=False
        ),
        sa.Column("import_batch_id", sa.Text(), nullable=True),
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
            "slug !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(op.f("ix_blocks_owner_id"), "blocks", ["owner_id"], unique=False)
    op.create_table(
        "model_deployments",
        sa.Column("logical_model_id", sa.Text(), nullable=False),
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
        sa.Column("credential_id", sa.Text(), nullable=True),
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
    op.create_index(
        op.f("ix_model_deployments_owner_id"),
        "model_deployments",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_agent_bindings",
        sa.Column("agent_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_project_agent_bindings_owner_id"),
        "project_agent_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "project_integration_bindings",
        sa.Column("credential_id", sa.Text(), nullable=True),
        sa.Column("integration_id", sa.Text(), nullable=False),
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
            server_default=sa.text("""'{"settings": {}}'::jsonb"""),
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
            "(origin = 'native') = (import_batch_id IS NULL)",
            name=op.f("ck_project_integration_bindings_origin_batch_consistent"),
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
            "integration_id",
            name=op.f("uq_project_integration_bindings_project_id_integration_id"),
        ),
    )
    op.create_index(
        op.f("ix_project_integration_bindings_owner_id"),
        "project_integration_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "block_integration_requirements",
        sa.Column("block_id", sa.Text(), nullable=False),
        sa.Column("integration_id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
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
            "block_id", "integration_id", name=op.f("pk_block_integration_requirements")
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
        sa.Column("block_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_project_block_bindings_owner_id"),
        "project_block_bindings",
        ["owner_id"],
        unique=False,
    )
    op.create_table(
        "workflow_nodes",
        sa.Column("workflow_id", sa.Text(), nullable=False),
        sa.Column("node_key", sa.Text(), nullable=False),
        sa.Column("node_kind", sa.Text(), nullable=False),
        sa.Column("block_id", sa.Text(), nullable=True),
        sa.Column("child_workflow_id", sa.Text(), nullable=True),
        sa.Column(
            "parameter_overrides",
            postgresql.JSONB(none_as_null=True, astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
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
            "node_key !~ '^(agent|approval|artifact|attest|audit|batrev|battery|bgsess|bgtoken|binding|block|bundle|chkpt|cred|decision|deploy|event|ext|gh|grade|ident|import|inst|integ|jira|job|linear|mcp|mem|model|oci|outcome|pkg|policy|polrev|profile|project|repo|riskeval|riskprof|run|slack|stratum|symbol|task|toolkit|transition|user|variant|vikunja|wedge|wnode|workflow|ws|zone)-[a-z][a-z0-9]{23}$'",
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
    op.create_index(
        op.f("ix_workflow_nodes_owner_id"), "workflow_nodes", ["owner_id"], unique=False
    )
    op.create_table(
        "workflow_edges",
        sa.Column("workflow_id", sa.Text(), nullable=False),
        sa.Column("from_node_id", sa.Text(), nullable=False),
        sa.Column("to_node_id", sa.Text(), nullable=False),
        sa.Column("condition", sa.Text(), nullable=True),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("owner_id", sa.Text(), nullable=False),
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
    op.create_index(
        op.f("ix_workflow_edges_owner_id"), "workflow_edges", ["owner_id"], unique=False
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
    helpers.create_credential_scope_trigger(
        op, "project_integration_bindings", rule="same_project"
    )
    helpers.create_credential_scope_trigger(op, "model_deployments", rule="global_only")
    helpers.make_immutable_columns(op, "credentials", ["scope", "project_id"])
    helpers.make_min_children(
        op, "logical_models", "model_deployments", "logical_model_id"
    )
    helpers.make_min_children(op, "workflows", "workflow_nodes", "workflow_id")


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")

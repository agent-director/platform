"""Catalogue definitions: integrations, models, profiles, agents, blocks, workflows.

A definition is owned by a user and never carries a ``project_id``: it becomes
available to a project through a binding row (``models/bindings.py``). Every
reference between owner-scoped rows is a composite foreign key on
``(owner_id, ...)``, so no row can point at another tenant's row.

Every contracts limit has a database counterpart here, so a row the database
accepts can be exported and imported again. The endpoint URL and image repository
rules are built from the contracts constants; the other limits are literals, and the
boundary test that runs each value through the database and the contracts model is
their drift guard. The exceptions are a logical model's slug that looks like a
generated key, the syntax of an edge condition, and most limits inside JSONB
values, such as the shape of a tool reference: only the write-time validation
enforces them.
"""

from datetime import datetime
from typing import Any

from pydantic import ConfigDict, TypeAdapter
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Computed,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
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
    Seeded,
    Timestamps,
    Versioned,
    mixin_table_args,
)
from agent_director_db.enums import (
    CREDENTIAL_SCOPE,
    CREDENTIAL_TYPE,
    BlockKind,
    InstructionCategory,
    IntegrationAccess,
    IntegrationKind,
    WorkflowNodeKind,
    enum_check,
)
from agent_director_db.ids import not_an_id_sql
from agent_director_db.models.config_schemas import (
    DeploymentRow,
    register_config_schema,
    register_row_schema,
    register_slug,
    register_text_guard,
    register_text_list_guard,
    register_text_rule,
)
from contracts.catalog import is_accepted_slug
from contracts.conditions import ConditionError, parse
from contracts.definitions import (
    BUILTIN_TOOL_SOURCE,
    ENDPOINT_IP_HOST_PATTERN,
    ENDPOINT_URL_PATTERN,
    IMAGE_REPOSITORY_PATTERN,
    MAX_IMAGE_REPOSITORY,
    BlockContract,
    IntegrationTransport,
    JsonPassthrough,
    ToolScope,
)

_NON_BLANK_SQL = r"[^ \t\r\n]"
_SLUG_FORMAT_SQL = "^[a-z0-9][a-z0-9-]{0,62}$"
# One-line limits of the contracts text types.
NAME_MAX = 256
DESCRIPTION_MAX = 2048
CONDITION_MAX = 4096
LONG_TEXT_MAX = 65536

COMMAND_FUNCTION = "agent_director_command_ok"
"""The CHECK function of ``blocks.command``; the baseline revision creates it."""


def _checked_pattern(pattern: str) -> str:
    if "'" in pattern:
        raise ValueError("a pattern cannot be embedded in a SQL literal")
    return pattern


def endpoint_check_sql(expression: str) -> str:
    """Return the predicate that holds when ``expression`` is NULL or an endpoint URL.

    The URL must fully match ``ENDPOINT_URL_PATTERN`` and must not begin with a
    host whose last label is a number (``ENDPOINT_IP_HOST_PATTERN``).
    """
    url = _checked_pattern(ENDPOINT_URL_PATTERN)
    host = _checked_pattern(ENDPOINT_IP_HOST_PATTERN)
    return (
        f"({expression} IS NULL OR ({expression} ~ '^{url}$' "
        f"AND {expression} !~ '^{host}'))"
    )


def image_repository_check_sql(expression: str) -> str:
    """Return the predicate that holds when ``expression`` is an image repository.

    ``IMAGE_REPOSITORY_PATTERN`` is already anchored, so it is embedded without
    adding another ``^...$`` wrapper.
    """
    pattern = _checked_pattern(IMAGE_REPOSITORY_PATTERN)
    return (
        f"(char_length({expression}) <= {MAX_IMAGE_REPOSITORY}"
        f" AND {expression} ~ '{pattern}')"
    )


def non_blank_check(column: str) -> CheckConstraint:
    return CheckConstraint(f"{column} ~ '{_NON_BLANK_SQL}'", name=f"{column}_non_blank")


def max_length_check(column: str, limit: int) -> CheckConstraint:
    return CheckConstraint(f"length({column}) <= {limit}", name=f"{column}_max_length")


def is_not_reserved(value: str) -> bool:
    return value != BUILTIN_TOOL_SOURCE


def is_condition(value: str) -> bool:
    try:
        parse(value)
    except ConditionError:
        return False
    return True


def register_tool_name(model_cls: type) -> None:
    """Apply the rules of ``tool_name_checks`` to ``name`` on write."""
    register_slug(model_cls, "name")
    register_text_rule(model_cls, "name", "not reserved", is_not_reserved)


def tool_name_checks() -> tuple[CheckConstraint, ...]:
    """The rules a tool binding and a block's requirement share for ``name``.

    A requirement is met by the binding of the same name, so both accept exactly
    the same names.
    """
    return (
        *slug_checks("name"),
        CheckConstraint(
            f"name <> '{_checked_pattern(BUILTIN_TOOL_SOURCE)}'",
            name="name_not_reserved",
        ),
    )


def slug_checks(column: str = "slug") -> tuple[CheckConstraint, CheckConstraint]:
    return (
        CheckConstraint(f"{column} ~ '{_SLUG_FORMAT_SQL}'", name=f"{column}_format"),
        CheckConstraint(not_an_id_sql(column), name=f"{column}_not_an_id"),
    )


def _is_object(column: str) -> CheckConstraint:
    return CheckConstraint(
        f"jsonb_typeof({column}) = 'object'", name=f"{column}_is_object"
    )


def owner_fk(column: str, target: str) -> ForeignKeyConstraint:
    """``(owner_id, <column>)`` references ``<target> (owner_id, id)``."""
    return ForeignKeyConstraint(
        ["owner_id", column],
        [f"{target}.owner_id", f"{target}.id"],
        ondelete="RESTRICT",
    )


class CatalogueDefinition(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, Seeded, ImportProvenance
):
    """Columns and constraints shared by every catalogue definition.

    ``overrides_id`` lets a project-bound definition shadow a global one of the
    same name. The target rule is a trigger (``create_override_triggers``); the
    constraints here are the structure around it.
    """

    __tablename__: str

    slug: Mapped[str] = mapped_column(Text, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_global: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    overrides_id: Mapped[str | None] = mapped_column(IdText, nullable=True)

    @classmethod
    def _mixin_constraints(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        table = cls.__tablename__
        return (
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("owner_id", "slug"),
            *slug_checks(),
            non_blank_check("name"),
            max_length_check("name", NAME_MAX),
            max_length_check("description", DESCRIPTION_MAX),
            CheckConstraint(
                "overrides_id IS NULL OR NOT is_global", name="override_not_global"
            ),
            CheckConstraint(
                "overrides_id IS NULL OR overrides_id <> id", name="override_not_self"
            ),
            ForeignKeyConstraint(
                ["owner_id", "overrides_id"],
                [f"{table}.owner_id", f"{table}.id"],
                ondelete="RESTRICT",
            ),
        )


class Integration(CatalogueDefinition, Base):
    """A tool server that blocks can require, and how to reach it.

    ``provider`` is the outside service whose account the tool signs in with. A tool
    without one takes no account and so no credential. It can be set once and then
    never changes. Only a tool that runs on the platform may have one.
    """

    __tablename__ = "integrations"

    kind: Mapped[str] = mapped_column(Text, nullable=False)
    transport: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    provider: Mapped[str | None] = mapped_column(Text, nullable=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            enum_check(IntegrationKind, "kind", name="kind_values"),
            _is_object("transport"),
            CheckConstraint(
                endpoint_check_sql("(transport ->> 'url')"), name="transport_url"
            ),
            CheckConstraint(
                "(transport ->> 'image') IS NULL OR ("
                "(transport ->> 'kind') IS NOT DISTINCT FROM 'stdio' AND "
                + image_repository_check_sql("(transport ->> 'image')")
                + ")",
                name="transport_image",
            ),
            CheckConstraint(
                f"slug <> '{_checked_pattern(BUILTIN_TOOL_SOURCE)}'",
                name="slug_not_reserved",
            ),
            *slug_checks("provider"),
            CheckConstraint(
                "(provider IS NULL OR kind = 'platform_mcp')",
                name="provider_needs_platform_mcp",
            ),
        )


class Credential(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """Metadata about a credential. No column holds secret bytes.

    ``secret_name`` is the id, which is already a valid Kubernetes Secret name; it
    is generated, so it cannot be written. A credential keeps its id across export
    and import, so ``secret_name`` still names the existing Secret after a restore.

    ``account_id`` is the outside account the credential signs in as. It is empty for
    a secret that is nobody's account, such as the key of a model provider. A
    credential of a project, or one made for an integration, always has one, because
    nothing could use it otherwise.
    """

    __tablename__ = "credentials"

    slug: Mapped[str] = mapped_column(Text, nullable=False)
    scope: Mapped[str] = mapped_column(Text, nullable=False)
    project_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    credential_type: Mapped[str] = mapped_column(Text, nullable=False)
    integration_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    account_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    secret_name: Mapped[str] = mapped_column(
        IdText, Computed("id", persisted=True), nullable=False
    )
    rotated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("secret_name"),
            UniqueConstraint(
                "owner_id", "project_id", "slug", postgresql_nulls_not_distinct=True
            ),
            *slug_checks(),
            CREDENTIAL_SCOPE.check("scope", name="scope_values"),
            CREDENTIAL_TYPE.check("credential_type", name="credential_type_values"),
            CheckConstraint(
                "((scope = 'project') = (project_id IS NOT NULL))",
                name="scope_matches_project",
            ),
            CheckConstraint(
                "(integration_id IS NULL OR account_id IS NOT NULL)",
                name="integration_needs_account",
            ),
            CheckConstraint(
                "(scope <> 'project' OR account_id IS NOT NULL)",
                name="project_needs_account",
            ),
            owner_fk("project_id", "projects"),
            owner_fk("integration_id", "integrations"),
            owner_fk("account_id", "outside_accounts"),
        )


class LogicalModel(CatalogueDefinition, Base):
    """A named model that agents use, backed by ordered upstream deployments."""

    __tablename__ = "logical_models"

    cache_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("true")
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return mixin_table_args(cls)


class ModelDeployment(
    PrefixedIdPrimaryKey, OwnerScoped, Timestamps, Versioned, ImportProvenance, Base
):
    """One upstream deployment that serves a logical model, in fallback order."""

    __tablename__ = "model_deployments"

    logical_model_id: Mapped[str] = mapped_column(IdText, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    provider: Mapped[str] = mapped_column(Text, nullable=False)
    upstream_model: Mapped[str] = mapped_column(Text, nullable=False)
    api_base: Mapped[str | None] = mapped_column(Text, nullable=True)
    cache_enabled: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    extra_body: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )
    query_params: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )
    credential_id: Mapped[str | None] = mapped_column(IdText, nullable=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint(
                "logical_model_id", "position", deferrable=True, initially="DEFERRED"
            ),
            owner_fk("logical_model_id", "logical_models"),
            owner_fk("credential_id", "credentials"),
            non_blank_check("provider"),
            non_blank_check("upstream_model"),
            max_length_check("provider", NAME_MAX),
            max_length_check("upstream_model", NAME_MAX),
            _is_object("extra_body"),
            _is_object("query_params"),
            CheckConstraint(
                "query_params = '{}'::jsonb OR api_base IS NOT NULL",
                name="query_params_need_api_base",
            ),
            CheckConstraint(endpoint_check_sql("api_base"), name="api_base_endpoint"),
        )


class InstructionProfile(CatalogueDefinition, Base):
    """A reusable block of instruction text for one prompt category."""

    __tablename__ = "instruction_profiles"

    category: Mapped[str] = mapped_column(Text, nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            enum_check(InstructionCategory, "category", name="category_values"),
            non_blank_check("body"),
            max_length_check("body", LONG_TEXT_MAX),
        )


class Variant(CatalogueDefinition, Base):
    """A prompt prefix that changes how an agent behaves."""

    __tablename__ = "variants"

    prompt_prefix: Mapped[str] = mapped_column(Text, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            non_blank_check("prompt_prefix"),
            max_length_check("prompt_prefix", LONG_TEXT_MAX),
        )


class Agent(CatalogueDefinition, Base):
    """A model with a tool scope, instruction profiles and variants."""

    __tablename__ = "agents"

    logical_model_id: Mapped[str] = mapped_column(IdText, nullable=False)
    default_tool_scope: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            owner_fk("logical_model_id", "logical_models"),
            _is_object("default_tool_scope"),
        )


class AgentInstructionProfile(OwnerScoped, Base):
    """An instruction profile attached to an agent. A join table, so no id."""

    __tablename__ = "agent_instruction_profiles"

    agent_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    instruction_profile_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    priority: Mapped[int] = mapped_column(Integer, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            UniqueConstraint(
                "agent_id", "position", deferrable=True, initially="DEFERRED"
            ),
            owner_fk("agent_id", "agents"),
            owner_fk("instruction_profile_id", "instruction_profiles"),
            Index("ix_agent_instruction_profiles_owner_id", "owner_id"),
        )


class AgentVariant(OwnerScoped, Base):
    """A variant an agent offers. A join table, so no id."""

    __tablename__ = "agent_variants"

    agent_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    variant_id: Mapped[str] = mapped_column(IdText, primary_key=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            owner_fk("agent_id", "agents"),
            owner_fk("variant_id", "variants"),
            Index("ix_agent_variants_owner_id", "owner_id"),
        )


class Block(CatalogueDefinition, Base):
    """A unit of work in a workflow: an LLM call, a command, or a decision."""

    __tablename__ = "blocks"

    block_kind: Mapped[str] = mapped_column(Text, nullable=False)
    agent_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    contract: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    workspace_mode: Mapped[str | None] = mapped_column(Text, nullable=True)
    command: Mapped[list[str] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    inline_script: Mapped[str | None] = mapped_column(Text, nullable=True)
    override_logical_model_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    override_instructions: Mapped[str | None] = mapped_column(Text, nullable=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            enum_check(BlockKind, "block_kind", name="block_kind_values"),
            owner_fk("agent_id", "agents"),
            owner_fk("override_logical_model_id", "logical_models"),
            # An llm block needs an agent (implication, written as a disjunction).
            CheckConstraint(
                "(block_kind <> 'llm' OR agent_id IS NOT NULL)",
                name="llm_needs_agent",
            ),
            CheckConstraint(
                "((block_kind = 'deterministic') = (command IS NOT NULL))",
                name="command_iff_deterministic",
            ),
            CheckConstraint("jsonb_typeof(command) = 'array'", name="command_is_array"),
            CheckConstraint(
                f"public.{COMMAND_FUNCTION}(command)", name="command_valid"
            ),
            _is_object("contract"),
            max_length_check("workspace_mode", NAME_MAX),
            max_length_check("inline_script", LONG_TEXT_MAX),
            max_length_check("override_instructions", LONG_TEXT_MAX),
        )


class BlockIntegrationRequirement(OwnerScoped, Base):
    """An integration a block requires, under a name. A join table, so no id."""

    __tablename__ = "block_integration_requirements"

    block_id: Mapped[str] = mapped_column(IdText, primary_key=True)
    name: Mapped[str] = mapped_column(Text, primary_key=True)
    integration_id: Mapped[str] = mapped_column(IdText, nullable=False)
    access: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'read'")
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            owner_fk("block_id", "blocks"),
            owner_fk("integration_id", "integrations"),
            *tool_name_checks(),
            enum_check(IntegrationAccess, "access", name="access_values"),
            Index("ix_block_integration_requirements_owner_id", "owner_id"),
        )


class Workflow(CatalogueDefinition, Base):
    """A graph of nodes joined by edges."""

    __tablename__ = "workflows"

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return mixin_table_args(cls)


class WorkflowNode(PrefixedIdPrimaryKey, OwnerScoped, Base):
    """A step in a workflow that runs a block or another workflow."""

    __tablename__ = "workflow_nodes"

    workflow_id: Mapped[str] = mapped_column(IdText, nullable=False)
    node_key: Mapped[str] = mapped_column(Text, nullable=False)
    node_kind: Mapped[str] = mapped_column(Text, nullable=False)
    block_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    child_workflow_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    parameter_overrides: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, server_default=text("'{}'::jsonb")
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("workflow_id", "id"),
            UniqueConstraint("workflow_id", "node_key"),
            owner_fk("workflow_id", "workflows"),
            owner_fk("block_id", "blocks"),
            owner_fk("child_workflow_id", "workflows"),
            *slug_checks("node_key"),
            enum_check(WorkflowNodeKind, "node_kind", name="node_kind_values"),
            CheckConstraint(
                "((node_kind = 'block') = (block_id IS NOT NULL))"
                " AND ((node_kind = 'workflow') = (child_workflow_id IS NOT NULL))",
                name="exactly_one_target",
            ),
            CheckConstraint("child_workflow_id <> workflow_id", name="no_self_nesting"),
            _is_object("parameter_overrides"),
        )


class WorkflowEdge(PrefixedIdPrimaryKey, OwnerScoped, Base):
    """A directed edge between two nodes of one workflow, in evaluation order."""

    __tablename__ = "workflow_edges"

    workflow_id: Mapped[str] = mapped_column(IdText, nullable=False)
    from_node_id: Mapped[str] = mapped_column(IdText, nullable=False)
    to_node_id: Mapped[str] = mapped_column(IdText, nullable=False)
    condition: Mapped[str | None] = mapped_column(Text, nullable=True)
    position: Mapped[int] = mapped_column(Integer, nullable=False)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint(
                "from_node_id", "position", deferrable=True, initially="DEFERRED"
            ),
            owner_fk("workflow_id", "workflows"),
            ForeignKeyConstraint(
                ["workflow_id", "from_node_id"],
                ["workflow_nodes.workflow_id", "workflow_nodes.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["workflow_id", "to_node_id"],
                ["workflow_nodes.workflow_id", "workflow_nodes.id"],
                ondelete="RESTRICT",
            ),
            max_length_check("condition", CONDITION_MAX),
        )


# --- Write-time validation -------------------------------------------------

_HIDE_INPUT = ConfigDict(hide_input_in_errors=True)

register_config_schema(Integration, "transport", IntegrationTransport)
register_config_schema(Block, "contract", BlockContract)
register_config_schema(Agent, "default_tool_scope", ToolScope)
register_config_schema(
    WorkflowNode,
    "parameter_overrides",
    TypeAdapter(JsonPassthrough, config=_HIDE_INPUT),
)
register_row_schema(
    ModelDeployment,
    ("extra_body", "query_params"),
    DeploymentRow,
    inputs=("provider", "upstream_model", "api_base", "cache_enabled"),
)

for _model in (
    Integration,
    Credential,
    LogicalModel,
    InstructionProfile,
    Variant,
    Agent,
    Block,
    Workflow,
):
    register_slug(_model, "slug")
register_slug(Integration, "provider")
# A slug is stored and exported in clear, so one that looks like a key is refused, as in
# the API. The database holds no CHECK for this rule.
register_text_rule(LogicalModel, "slug", "not a credential", is_accepted_slug)
register_slug(WorkflowNode, "node_key")
register_tool_name(BlockIntegrationRequirement)
# The bundle model and the database CHECK both refuse this slug.
register_text_rule(Integration, "slug", "not reserved", is_not_reserved)

# The text rule: a column that is wholly a URL with userinfo is refused on write,
# so the exported bundle never fails to import because of one. A URL inside longer
# text, and ``git@host:path``, are accepted.
for _model in (
    Integration,
    LogicalModel,
    InstructionProfile,
    Variant,
    Agent,
    Block,
    Workflow,
):
    register_text_guard(_model, "name", "description")
register_text_guard(InstructionProfile, "body")
register_text_guard(Variant, "prompt_prefix")
register_text_guard(Block, "workspace_mode", "inline_script", "override_instructions")
register_text_list_guard(Block, "command")
register_text_guard(ModelDeployment, "provider", "upstream_model", "api_base")
register_text_guard(WorkflowNode, "node_key")
# The bundle model parses a condition, so other text could be exported and then
# never imported. There is no CHECK for it.
register_text_rule(WorkflowEdge, "condition", "condition syntax", is_condition)

"""Catalogue definitions and per-entity bindings: structure, constraints, triggers.

The boundary tests at the end run each value through the database and through the
contracts model and require the two verdicts to agree, which is what keeps a row
the database accepts importable.
"""

import threading
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, cast

import psycopg
import psycopg.errors
import pytest
from _catalogue_support import (
    GOOD_CONTRACT,
    condition_text,
    contracts_accepts,
    text_cases,
)
from _concurrency_support import lock_waiters, race, wait_until
from _error_support import error_of_action, error_of_sql
from _migration_support import DbEnv, connect, run_sql, scalar
from psycopg.types.json import Jsonb
from pydantic import TypeAdapter
from schema_asserts import (
    assert_check_rejects,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_no_secret_columns,
    assert_owner_scoped,
    assert_unique,
)
from sqlalchemy import CheckConstraint, Table, insert
from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import agent_director_db.models  # noqa: F401
from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.models import bindings, catalogue, config_schemas
from agent_director_db.models.bindings import (
    BINDING_ENTITIES,
    ProjectIntegrationBinding,
)
from agent_director_db.models.catalogue import (
    Agent,
    Block,
    BlockIntegrationRequirement,
    CatalogueDefinition,
    Credential,
    InstructionProfile,
    Integration,
    LogicalModel,
    ModelDeployment,
    Variant,
    Workflow,
    WorkflowEdge,
    WorkflowNode,
)
from agent_director_db.models.config_schemas import (
    RowValidationError,
    registered_json_columns,
    validate_row,
)
from agent_director_db.yamlio.schemas import BundleDataArea, BundleOutsideAccount
from contracts import enums as contract_enums
from contracts.catalog import REDACTED_SLUG, CredentialType
from contracts.definitions import (
    AgentDefinition,
    AgentInstructionProfile,
    BlockDefinition,
    InstructionProfileDefinition,
    IntegrationDefinition,
    IntegrationTransport,
    Slug,
    VariantDefinition,
)
from contracts.definitions import ModelDeployment as ContractDeployment
from contracts.definitions import (
    WorkflowEdge as ContractEdge,
)
from contracts.definitions import (
    WorkflowNode as ContractNode,
)

_BODY = "a" * 24
SENTINEL = "SENTINEL"

CATALOGUE_DEFINITIONS = (
    "integrations",
    "logical_models",
    "instruction_profiles",
    "variants",
    "agents",
    "blocks",
    "workflows",
)
JOIN_TABLES = (
    "agent_instruction_profiles",
    "agent_variants",
    "block_integration_requirements",
)
CATALOGUE_TABLES = (
    *CATALOGUE_DEFINITIONS,
    "credentials",
    "model_deployments",
    "workflow_nodes",
    "workflow_edges",
    *JOIN_TABLES,
)
BINDING_TABLES = tuple(binding.__tablename__ for binding in BINDING_ENTITIES.values())
PROVIDER = "github"
GOOD_TRANSPORT: dict[str, object] = {"kind": "http", "url": "https://h/"}
EMPTY_OBJECT: dict[str, object] = {}
NO_ITEMS: list[object] = []


def _table(model: type) -> Table:
    return cast(Table, sa_inspect(model).local_table)


def _meta(name: str) -> Table:
    return Base.metadata.tables[name]


# --- A tiny SQL toolkit -------------------------------------------------------------


def _adapt(value: object) -> object:
    if isinstance(value, (dict, list)):
        return Jsonb(value)
    return value


def _insert_row(
    connection: "psycopg.Connection[Any]", table: str, row: Mapping[str, object]
) -> None:
    columns = ", ".join(f'"{column}"' for column in row)
    marks = ", ".join(["%s"] * len(row))
    run_sql(
        connection,
        f'INSERT INTO public."{table}" ({columns}) VALUES ({marks})',
        [_adapt(value) for value in row.values()],
    )


@contextmanager
def _transaction(env: Mapping[str, str]) -> Generator["psycopg.Connection[Any]"]:
    """A connection whose transaction commits on a clean exit."""
    with connect(env, autocommit=False) as connection:
        yield connection
        connection.commit()


@dataclass
class World:
    """Committed rows the tests build on."""

    env: Mapping[str, str]
    owner: str
    other_owner: str
    project: str
    other_project: str
    foreign_project: str
    model: str
    deployment: str
    agent: str
    variant: str
    profile: str
    integration: str
    block: str
    workflow: str
    node: str
    policy: str
    battery: str
    area: str
    account: str


class Builder:
    """Inserts rows with valid defaults, one connection at a time."""

    def __init__(self, connection: "psycopg.Connection[Any]", owner: str) -> None:
        self.connection = connection
        self.owner = owner
        self._count = 0

    def _slug(self, prefix: str) -> str:
        self._count += 1
        return f"{prefix}-{self._count}"

    def _put(self, table: str, row: dict[str, object]) -> str:
        _insert_row(self.connection, table, row)
        return str(row["id"])

    def definition(self, table: str, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id(ids.prefix_for(table)),
            "owner_id": self.owner,
            "slug": self._slug(table[:3]),
            "name": "n",
        }
        row.update(columns)
        return self._put(table, row)

    def variant(self, **columns: object) -> str:
        return self.definition("variants", **{"prompt_prefix": "p", **columns})

    def profile(self, **columns: object) -> str:
        return self.definition(
            "instruction_profiles", **{"category": "identity", "body": "b", **columns}
        )

    def integration(self, **columns: object) -> str:
        return self.definition(
            "integrations",
            **{"kind": "platform_mcp", "transport": GOOD_TRANSPORT, **columns},
        )

    def deployment(self, model: str, position: int = 0, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("deploy"),
            "owner_id": self.owner,
            "logical_model_id": model,
            "position": position,
            "provider": "p",
            "upstream_model": "m",
        }
        row.update(columns)
        return self._put("model_deployments", row)

    def model(self, *, deployments: int = 1, **columns: object) -> str:
        identifier = self.definition("logical_models", **columns)
        for position in range(deployments):
            self.deployment(identifier, position)
        return identifier

    def agent(self, model: str, **columns: object) -> str:
        return self.definition(
            "agents",
            **{
                "logical_model_id": model,
                "default_tool_scope": {"tools": []},
                **columns,
            },
        )

    def block(self, **columns: object) -> str:
        row: dict[str, object] = {
            "block_kind": "deterministic",
            "contract": GOOD_CONTRACT,
            "command": ["make"],
        }
        row.update(columns)
        return self.definition("blocks", **row)

    def node(
        self, workflow: str, block: str, key: str | None = None, **c: object
    ) -> str:
        row: dict[str, object] = {
            "id": make_id("wnode"),
            "owner_id": self.owner,
            "workflow_id": workflow,
            "node_key": key or self._slug("node"),
            "node_kind": "block",
            "block_id": block,
        }
        row.update(c)
        return self._put("workflow_nodes", row)

    def workflow(self, block: str, **columns: object) -> tuple[str, str]:
        identifier = self.definition("workflows", **columns)
        return identifier, self.node(identifier, block)

    def credential(
        self, *, scope: str = "global", project: str | None = None, **c: object
    ) -> str:
        row: dict[str, object] = {
            "id": make_id("cred"),
            "owner_id": self.owner,
            "slug": self._slug("cred"),
            "scope": scope,
            "project_id": project,
            "credential_type": "generic",
        }
        row.update(c)
        return self._put("credentials", row)

    def area(self, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("area"),
            "owner_id": self.owner,
            "slug": self._slug("area"),
            "name": "n",
        }
        row.update(columns)
        return self._put("data_areas", row)

    def account(self, area: str, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("acct"),
            "owner_id": self.owner,
            "slug": self._slug("acct"),
            "name": "n",
            "provider": PROVIDER,
            "kind": "bot",
            "area_id": area,
        }
        row.update(columns)
        return self._put("outside_accounts", row)

    def project_area(self, project: str, area: str) -> None:
        _insert_row(
            self.connection,
            "project_areas",
            {"owner_id": self.owner, "project_id": project, "area_id": area},
        )

    def binding(self, entity: str, project: str, definition: str, **c: object) -> str:
        cls = BINDING_ENTITIES[entity]
        table = cls.__tablename__
        column = bindings.entity_column(table)
        row: dict[str, object] = {
            "id": make_id("binding"),
            "owner_id": self.owner,
            "project_id": project,
            column: definition,
        }
        if entity == "integrations":
            # One name for each definition, unless the test chooses one.
            row["name"] = "svc-" + definition.rpartition("-")[2]
        row.update(c)
        return self._put(table, row)


def _user(env: Mapping[str, str], login: str) -> str:
    identifier = make_id("user")
    with connect(env) as connection:
        run_sql(
            connection,
            "INSERT INTO users (id, login, display_name) VALUES (%s, %s, %s)",
            (identifier, login, login),
        )
    return identifier


def _project(connection: "psycopg.Connection[Any]", owner: str, slug: str) -> str:
    identifier = make_id("project")
    _insert_row(
        connection,
        "projects",
        {"id": identifier, "owner_id": owner, "slug": slug, "name": slug},
    )
    return identifier


@pytest.fixture
def world(migrated_db: DbEnv) -> World:
    owner = _user(migrated_db.owner, "alice")
    other = _user(migrated_db.owner, "bob")
    with _transaction(migrated_db.owner) as connection:
        builder = Builder(connection, owner)
        project = _project(connection, owner, "alpha")
        other_project = _project(connection, owner, "beta")
        foreign_project = _project(connection, other, "gamma")
        model = builder.model(slug="model-1")
        agent = builder.agent(model, slug="agent-1")
        variant = builder.variant(slug="variant-1")
        profile = builder.profile(slug="profile-1")
        integration = builder.integration(slug="integ-1", provider=PROVIDER)
        area = builder.area(slug="work")
        account = builder.account(area, slug="bot-1")
        builder.project_area(project, area)
        builder.project_area(other_project, area)
        block = builder.block(slug="block-1")
        workflow, node = builder.workflow(block, slug="flow-1")
        policy = builder.definition(
            "openappa_policies", slug="policy-1", layer="project_override"
        )
        battery = builder.definition("openappa_batteries", slug="battery-1")
    deployment = str(
        scalar(
            migrated_db.owner,
            f"SELECT id FROM model_deployments WHERE logical_model_id = '{model}'",
        )
    )
    return World(
        migrated_db.owner,
        owner,
        other,
        project,
        other_project,
        foreign_project,
        model,
        deployment,
        agent,
        variant,
        profile,
        integration,
        block,
        workflow,
        node,
        policy,
        battery,
        area,
        account,
    )


def _commit_error(
    env: Mapping[str, str], action: Callable[[Builder], object], owner: str
) -> psycopg.Error | None:
    """Run ``action`` in one transaction and return the error at commit, if any."""
    with connect(env, autocommit=False) as connection:
        try:
            action(Builder(connection, owner))
            connection.commit()
        except psycopg.Error as error:
            return error
    return None


# --- Enums -------------------------------------------------------------------------


def test_the_catalogue_enums_are_the_contracts_enums() -> None:
    assert enums.IntegrationKind is contract_enums.IntegrationKind
    assert enums.TransportKind is contract_enums.TransportKind
    assert enums.InstructionCategory is contract_enums.InstructionCategory
    assert enums.BlockKind is contract_enums.BlockKind
    assert enums.WorkflowNodeKind is contract_enums.WorkflowNodeKind


def test_the_credential_enums_have_exactly_the_listed_values() -> None:
    assert {str(member.value) for member in enums.CredentialScope} == {
        "global",
        "project",
    }
    assert {str(member.value) for member in enums.CredentialType} == {
        "github_app",
        "api_token",
        "ssh_key",
        "oauth_client",
        "generic",
    }
    # The API lists credentials with their type, so it needs every value.
    assert set(CredentialType) == {member.value for member in enums.CredentialType}


def test_enum_columns_match_their_check_constraints(migrated_db: DbEnv) -> None:
    for table, column, enum in (
        ("integrations", "kind", enums.IntegrationKind),
        ("instruction_profiles", "category", enums.InstructionCategory),
        ("blocks", "block_kind", enums.BlockKind),
        ("workflow_nodes", "node_kind", enums.WorkflowNodeKind),
        ("credentials", "scope", enums.CredentialScope),
        ("credentials", "credential_type", enums.CredentialType),
    ):
        assert_enum_matches_check(migrated_db.owner, table, column, enum)


# --- Model structure ---------------------------------------------------------------


def test_the_models_register_every_catalogue_table() -> None:
    assert set(CATALOGUE_TABLES) <= set(Base.metadata.tables)
    assert set(BINDING_TABLES) <= set(Base.metadata.tables)


def test_every_table_with_an_id_has_its_registry_prefix_check() -> None:
    for name in (*CATALOGUE_TABLES, *BINDING_TABLES):
        table = _meta(name)
        if name in JOIN_TABLES:
            assert "id" not in table.c, name
            continue
        assert ids.entity_for(name)
        assert_id_format(table)


def test_the_catalogue_prefixes_follow_the_registry() -> None:
    expected = {
        "integrations": "integ",
        "credentials": "cred",
        "logical_models": "model",
        "model_deployments": "deploy",
        "instruction_profiles": "profile",
        "variants": "variant",
        "agents": "agent",
        "blocks": "block",
        "workflows": "workflow",
        "workflow_nodes": "wnode",
        "workflow_edges": "wedge",
        **dict.fromkeys(BINDING_TABLES, "binding"),
    }
    for name, prefix in expected.items():
        assert ids.prefix_for(name) == prefix


def test_join_tables_are_composite_key_tables_without_an_id() -> None:
    keys = {
        "agent_instruction_profiles": ["agent_id", "instruction_profile_id"],
        "agent_variants": ["agent_id", "variant_id"],
        "block_integration_requirements": ["block_id", "name"],
    }
    for name, columns in keys.items():
        assert [c.name for c in _meta(name).primary_key.columns] == columns


def test_owner_scoping_and_composite_foreign_keys() -> None:
    for name in (*CATALOGUE_TABLES, *BINDING_TABLES):
        assert_owner_scoped(_meta(name))
        if name not in JOIN_TABLES:
            assert_unique(_meta(name), ("owner_id", "id"))
    references = [
        ("credentials", "project_id", "projects"),
        ("credentials", "integration_id", "integrations"),
        ("credentials", "account_id", "outside_accounts"),
        ("model_deployments", "logical_model_id", "logical_models"),
        ("model_deployments", "credential_id", "credentials"),
        ("agents", "logical_model_id", "logical_models"),
        ("agent_instruction_profiles", "agent_id", "agents"),
        (
            "agent_instruction_profiles",
            "instruction_profile_id",
            "instruction_profiles",
        ),
        ("agent_variants", "agent_id", "agents"),
        ("agent_variants", "variant_id", "variants"),
        ("blocks", "agent_id", "agents"),
        ("blocks", "override_logical_model_id", "logical_models"),
        ("block_integration_requirements", "block_id", "blocks"),
        ("block_integration_requirements", "integration_id", "integrations"),
        ("workflow_nodes", "workflow_id", "workflows"),
        ("workflow_nodes", "block_id", "blocks"),
        ("workflow_nodes", "child_workflow_id", "workflows"),
        ("workflow_edges", "workflow_id", "workflows"),
        ("project_integration_bindings", "credential_id", "credentials"),
        ("project_integration_bindings", "account_id", "outside_accounts"),
    ]
    references += [(name, "overrides_id", name) for name in CATALOGUE_DEFINITIONS]
    for name, binding in zip(BINDING_TABLES, BINDING_ENTITIES.items(), strict=True):
        entity, cls = binding
        references.append((name, bindings.entity_column(name), entity))
        assert cls.__tablename__ == name
    for name in BINDING_TABLES:
        references.append((name, "project_id", "projects"))
    for table, column, target in references:
        assert_composite_fk(
            _meta(table), ("owner_id", column), target, ("owner_id", "id")
        )
    for column in ("from_node_id", "to_node_id"):
        assert_composite_fk(
            _meta("workflow_edges"),
            ("workflow_id", column),
            "workflow_nodes",
            ("workflow_id", "id"),
        )


def test_natural_keys_and_deferred_positions() -> None:
    for name in CATALOGUE_DEFINITIONS:
        assert_unique(_meta(name), ("owner_id", "slug"))
    assert_unique(_meta("workflow_nodes"), ("workflow_id", "node_key"))
    assert_unique(_meta("workflow_nodes"), ("workflow_id", "id"))
    assert_unique(_meta("credentials"), ("secret_name",))
    for name in BINDING_TABLES:
        assert_unique(_meta(name), ("project_id", "id"))
        tool = name == "project_integration_bindings"
        key = "name" if tool else bindings.entity_column(name)
        assert_unique(_meta(name), ("project_id", key))
    for name, columns in (
        ("model_deployments", ("logical_model_id", "position")),
        ("agent_instruction_profiles", ("agent_id", "position")),
        ("workflow_edges", ("from_node_id", "position")),
    ):
        assert_unique(_meta(name), columns)
    deferred = {
        (table.name, tuple(c.name for c in cast(Any, constraint).columns))
        for table in (_meta(n) for n in CATALOGUE_TABLES)
        for constraint in table.constraints
        if getattr(constraint, "deferrable", None)
    }
    assert deferred == {
        ("model_deployments", ("logical_model_id", "position")),
        ("agent_instruction_profiles", ("agent_id", "position")),
        ("workflow_edges", ("from_node_id", "position")),
    }


def test_the_slug_of_a_model_cannot_be_a_generated_key() -> None:
    generated = "sk-" + "a1b2c3d4e5f6" * 3
    with pytest.raises(RowValidationError) as caught:
        validate_row(LogicalModel, {"slug": generated})
    assert generated not in str(caught.value)
    with pytest.raises(RowValidationError):
        validate_row(LogicalModel, {"slug": REDACTED_SLUG})
    validate_row(LogicalModel, {"slug": "sk-platform-inference-gateway"})


def test_every_slug_and_node_key_carries_the_registry_built_rule() -> None:
    tables = (
        *CATALOGUE_DEFINITIONS,
        "credentials",
        "data_areas",
        "outside_accounts",
    )
    columns = [(name, "slug") for name in tables]
    columns.append(("workflow_nodes", "node_key"))
    columns.append(("integrations", "provider"))
    columns.append(("outside_accounts", "provider"))
    for name, column in columns:
        table = _meta(name)
        rules = {
            constraint.name: str(constraint.sqltext)
            for constraint in table.constraints
            if isinstance(constraint, CheckConstraint)
        }
        assert rules[f"ck_{name}_{column}_not_an_id"] == ids.not_an_id_sql(column)
        assert (
            rules[f"ck_{name}_{column}_format"]
            == f"{column} ~ '^[a-z0-9][a-z0-9-]{{0,62}}$'"
        )


def test_no_column_can_hold_a_secret() -> None:
    assert_no_secret_columns(Base.metadata)
    names = {column.name for column in _meta("credentials").c}
    assert "secret_name" in names
    assert not {"secret", "token", "password", "value", "key"} & names


def test_generated_secret_name_is_stored_and_unique() -> None:
    column = _meta("credentials").c.secret_name
    assert column.computed is not None
    assert column.computed.persisted is True
    assert str(column.computed.sqltext) == "id"


def test_every_definition_carries_the_definition_columns() -> None:
    for name in CATALOGUE_DEFINITIONS:
        table = _meta(name)
        for column in (
            "slug",
            "name",
            "description",
            "is_global",
            "overrides_id",
            "version",
            "seed_key",
            "origin",
        ):
            assert column in table.c, (name, column)
        assert table.c.is_global.nullable is False
        assert "project_id" not in table.c


def test_the_json_columns_follow_the_conventions() -> None:
    from sqlalchemy.dialects.postgresql import JSONB

    found = {
        (table.name, column.name)
        for table in Base.metadata.tables.values()
        for column in table.c
        if isinstance(column.type, JSONB)
    }
    expected = {
        ("integrations", "transport"),
        ("blocks", "contract"),
        ("blocks", "command"),
        ("agents", "default_tool_scope"),
        ("model_deployments", "extra_body"),
        ("model_deployments", "query_params"),
        ("workflow_nodes", "parameter_overrides"),
        *((name, "config") for name in BINDING_TABLES),
    }
    assert expected <= found
    registered = registered_json_columns()
    assert (expected - {("blocks", "command")}) <= registered
    for table, column in expected:
        assert cast(Any, _meta(table).c[column].type).none_as_null is True


# --- Check function and grants -------------------------------------------------------


def test_the_app_role_can_insert_a_valid_block_and_the_probe_cannot_run_the_check(
    world: World, migrated_db: DbEnv
) -> None:
    with connect(migrated_db.app, autocommit=False) as connection:
        Builder(connection, world.owner).block(slug="from-app")
        connection.commit()
    assert (
        scalar(migrated_db.owner, "SELECT count(*) FROM blocks WHERE slug = 'from-app'")
        == 1
    )
    assert not scalar(
        migrated_db.owner,
        "SELECT has_function_privilege('platform_probe', "
        "'public.agent_director_command_ok(jsonb)', 'EXECUTE')",
    )
    assert scalar(
        migrated_db.owner,
        "SELECT has_function_privilege('platform_app', "
        "'public.agent_director_command_ok(jsonb)', 'EXECUTE')",
    )


def test_the_app_role_can_run_the_whole_definition_flow(
    world: World, migrated_db: DbEnv
) -> None:
    with connect(migrated_db.app, autocommit=False) as connection:
        builder = Builder(connection, world.owner)
        model = builder.model(slug="app-model", deployments=2)
        agent = builder.agent(model, slug="app-agent")
        block = builder.block(
            slug="app-llm",
            block_kind="llm",
            agent_id=agent,
            command=None,
        )
        builder.workflow(block, slug="app-flow")
        builder.binding("agents", world.project, agent)
        connection.commit()


# --- Override rule --------------------------------------------------------------------


def test_an_override_needs_a_global_target_of_the_same_name(world: World) -> None:
    owner = world.owner
    with _transaction(world.env) as connection:
        builder = Builder(connection, owner)
        global_one = builder.variant(slug="g", name="shared", is_global=True)
        local_one = builder.variant(slug="l", name="shared")
        other_name = builder.variant(slug="n", name="other", is_global=True)
    # A non-global target is rejected.
    error = error_of_sql(
        world.env,
        "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, overrides_id)"
        " VALUES (%s, %s, 'o1', 'shared', 'p', %s)",
        (make_id("variant"), owner, local_one),
    )
    assert error.sqlstate == "P0001"
    # A global target with a different name is rejected.
    error = error_of_sql(
        world.env,
        "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, overrides_id)"
        " VALUES (%s, %s, 'o2', 'shared', 'p', %s)",
        (make_id("variant"), owner, other_name),
    )
    assert error.sqlstate == "P0001"
    # A missing target is rejected (here by the trigger, before the foreign key).
    error = error_of_sql(
        world.env,
        "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, overrides_id)"
        " VALUES (%s, %s, 'o3', 'shared', 'p', %s)",
        (make_id("variant"), owner, make_id("variant")),
    )
    assert error.sqlstate == "P0001"
    # A global target of the same name is accepted.
    with connect(world.env) as connection:
        run_sql(
            connection,
            "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, overrides_id)"
            " VALUES (%s, %s, 'o4', 'shared', 'p', %s)",
            (make_id("variant"), owner, global_one),
        )


def test_a_global_definition_cannot_override(world: World) -> None:
    with _transaction(world.env) as connection:
        target = Builder(connection, world.owner).variant(
            slug="g", name="same", is_global=True
        )
    assert_check_rejects(
        world.env,
        "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, is_global,"
        " overrides_id) VALUES (%s, %s, 'o', 'same', 'p', true, %s)",
        (make_id("variant"), world.owner, target),
        "ck_variants_override_not_global",
    )


def test_an_overridden_definition_cannot_change_name_or_global_flag(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        builder.variant(slug="o", name="same", overrides_id=target)
        free = builder.variant(slug="f", name="free", is_global=True)
    for statement in (
        "UPDATE variants SET name = 'renamed' WHERE id = %s",
        "UPDATE variants SET is_global = false WHERE id = %s",
    ):
        assert error_of_sql(world.env, statement, (target,)).sqlstate == "P0001"
    # An unrelated global can be renamed, and the overridden one can change
    # anything else.
    with connect(world.env) as connection:
        run_sql(connection, "UPDATE variants SET name = 'new' WHERE id = %s", (free,))
        run_sql(
            connection,
            "UPDATE variants SET description = 'd' WHERE id = %s",
            (target,),
        )
    # The override cannot be moved to a different name either.
    assert (
        error_of_sql(
            world.env,
            "UPDATE variants SET name = 'moved' WHERE slug = 'o'",
        ).sqlstate
        == "P0001"
    )


def test_an_override_cannot_target_another_owners_definition(world: World) -> None:
    with _transaction(world.env) as connection:
        foreign = Builder(connection, world.other_owner).variant(
            slug="g", name="same", is_global=True
        )
    error = error_of_sql(
        world.env,
        "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, overrides_id)"
        " VALUES (%s, %s, 'o', 'same', 'p', %s)",
        (make_id("variant"), world.owner, foreign),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


@pytest.mark.parametrize("table", CATALOGUE_DEFINITIONS)
def test_every_definition_table_has_both_override_triggers(
    migrated_db: DbEnv, table: str
) -> None:
    for suffix in ("override_target", "override_pinned"):
        assert (
            scalar(
                migrated_db.owner,
                "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                f"WHERE c.relname = '{table}' AND t.tgname = '{table}_{suffix}'",
            )
            == 1
        )


def test_a_concurrent_rename_waits_for_an_uncommitted_override(world: World) -> None:
    with _transaction(world.env) as connection:
        target = Builder(connection, world.owner).variant(
            slug="g", name="same", is_global=True
        )
    outcome: dict[str, object] = {}

    def rename() -> None:
        with connect(world.env) as other:
            run_sql(other, "SET lock_timeout = '30s'")
            try:
                run_sql(
                    other, "UPDATE variants SET name = 'x' WHERE id = %s", (target,)
                )
            except psycopg.Error as error:
                outcome["error"] = error

    with connect(world.env, autocommit=False) as holder:
        Builder(holder, world.owner).variant(slug="o", name="same", overrides_id=target)
        thread = threading.Thread(target=rename)
        thread.start()
        holder_pid = holder.info.backend_pid
        assert wait_until(lambda: lock_waiters(world.env, holder_pid) > 0), (
            "the rename did not wait for the override"
        )
        holder.commit()
        thread.join(30)
    error = outcome.get("error")
    assert isinstance(error, psycopg.Error)
    assert error.sqlstate == "P0001"


# --- Natural keys ------------------------------------------------------------------------


def test_a_definition_slug_is_unique_per_owner_only(world: World) -> None:
    repeats: dict[str, Callable[[Builder], object]] = {
        "integrations": lambda b: b.integration(slug="integ-1"),
        "logical_models": lambda b: b.model(slug="model-1"),
        "instruction_profiles": lambda b: b.profile(slug="profile-1"),
        "variants": lambda b: b.variant(slug="variant-1"),
        "agents": lambda b: b.agent(world.model, slug="agent-1"),
        "blocks": lambda b: b.block(slug="block-1"),
        "workflows": lambda b: b.definition("workflows", slug="flow-1"),
    }
    assert set(repeats) == set(CATALOGUE_DEFINITIONS)
    for table, repeat in repeats.items():
        error = _commit_error(world.env, repeat, world.owner)
        assert isinstance(error, psycopg.errors.UniqueViolation), table

    def another_tenant(builder: Builder) -> None:
        model = builder.model(slug="model-1")
        builder.agent(model, slug="agent-1")
        builder.variant(slug="variant-1")
        builder.profile(slug="profile-1")
        builder.integration(slug="integ-1")
        block = builder.block(slug="block-1")
        builder.workflow(block, slug="flow-1")

    assert _commit_error(world.env, another_tenant, world.other_owner) is None


def test_a_row_needs_an_existing_owner(world: World) -> None:
    error = _commit_error(
        world.env, lambda b: b.variant(slug="orphan"), make_id("user")
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


# --- Credentials -----------------------------------------------------------------------


def test_credential_scope_and_project_agree(world: World) -> None:
    for scope, project in (("global", world.project), ("project", None)):
        assert_check_rejects(
            world.env,
            "INSERT INTO credentials (id, owner_id, slug, scope, project_id,"
            " credential_type, account_id) VALUES (%s, %s, 'c', %s, %s, 'generic', %s)",
            (make_id("cred"), world.owner, scope, project, world.account),
            "ck_credentials_scope_matches_project",
        )
    assert_check_rejects(
        world.env,
        "INSERT INTO credentials (id, owner_id, slug, scope, credential_type)"
        " VALUES (%s, %s, 'c', 'team', 'generic')",
        (make_id("cred"), world.owner),
        "ck_credentials_scope_values",
    )
    assert_check_rejects(
        world.env,
        "INSERT INTO credentials (id, owner_id, slug, scope, credential_type)"
        " VALUES (%s, %s, 'c', 'global', 'password')",
        (make_id("cred"), world.owner),
        "ck_credentials_credential_type_values",
    )


def test_credential_slugs_are_unique_per_owner_and_project(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        builder.credential(slug="shared")
        for project in (world.project, world.other_project):
            builder.credential(
                slug="shared",
                scope="project",
                project=project,
                account_id=world.account,
            )
    for scope, project in (("global", None), ("project", world.project)):
        error = error_of_sql(
            world.env,
            "INSERT INTO credentials (id, owner_id, slug, scope, project_id,"
            " credential_type, account_id)"
            " VALUES (%s, %s, 'shared', %s, %s, 'generic', %s)",
            (make_id("cred"), world.owner, scope, project, world.account),
        )
        assert isinstance(error, psycopg.errors.UniqueViolation)
    assert_check_rejects(
        world.env,
        "INSERT INTO credentials (id, owner_id, slug, scope, credential_type)"
        " VALUES (%s, %s, %s, 'global', 'generic')",
        (make_id("cred"), world.owner, f"cred-{_BODY}"),
        "ck_credentials_slug_not_an_id",
    )


def test_secret_name_equals_the_id_and_cannot_be_written(world: World) -> None:
    with _transaction(world.env) as connection:
        identifier = Builder(connection, world.owner).credential(slug="c1")
    row = scalar(
        world.env,
        f"SELECT secret_name FROM credentials WHERE id = '{identifier}'",
    )
    assert row == identifier
    assert identifier.startswith("cred-")
    assert (
        scalar(
            world.env,
            "SELECT attgenerated FROM pg_attribute WHERE attrelid = 'credentials'::regclass"
            " AND attname = 'secret_name'",
        )
        == "s"
    )
    update = "UPDATE credentials SET secret_name = 'x'"
    insert_named = (
        "INSERT INTO credentials (id, owner_id, slug, scope, credential_type,"
        " secret_name) VALUES (%s, %s, 'c2', 'global', 'generic', 'x')"
    )
    for statement, params in (
        (update, ()),
        (insert_named, (make_id("cred"), world.owner)),
    ):
        error = error_of_sql(world.env, statement, params)
        assert error.sqlstate == "428C9", error.sqlstate
        assert "secret_name" in str(error)
        assert not isinstance(error, psycopg.errors.RaiseException)


def test_credential_scope_and_project_are_immutable(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        scoped = builder.credential(
            slug="p",
            scope="project",
            project=world.project,
            account_id=world.account,
        )
        free = builder.credential(slug="g")
    for statement, params in (
        (
            "UPDATE credentials SET scope = 'global', project_id = NULL WHERE id = %s",
            (scoped,),
        ),
        (
            "UPDATE credentials SET project_id = %s WHERE id = %s",
            (world.other_project, scoped),
        ),
        (
            "UPDATE credentials SET scope = 'project', project_id = %s WHERE id = %s",
            (world.project, free),
        ),
    ):
        assert error_of_sql(world.env, statement, params).sqlstate == "P0001"
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE credentials SET revoked_at = now() WHERE id = %s",
            (scoped,),
        )


# --- Deployments and logical models ----------------------------------------------------


def test_a_deployment_credential_must_be_global(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        project_credential = builder.credential(
            slug="p",
            scope="project",
            project=world.project,
            account_id=world.account,
        )
        global_credential = builder.credential(slug="g")
    error = error_of_sql(
        world.env,
        "UPDATE model_deployments SET credential_id = %s WHERE id = %s",
        (project_credential, world.deployment),
    )
    assert error.sqlstate == "P0001"
    assert "only a global credential can be used here" in str(error)
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE model_deployments SET credential_id = %s WHERE id = %s",
            (global_credential, world.deployment),
        )
    insert_error = _commit_error(
        world.env,
        lambda b: b.deployment(world.model, 5, credential_id=project_credential),
        world.owner,
    )
    assert isinstance(insert_error, psycopg.errors.RaiseException)
    assert "only a global credential can be used here" in str(insert_error)


@pytest.mark.parametrize("made_for_a_tool", [False, True])
def test_a_deployment_takes_only_a_credential_that_is_nobodys_account(
    made_for_a_tool: bool, world: World
) -> None:
    with _transaction(world.env) as connection:
        credential = Builder(connection, world.owner).credential(
            account_id=world.account,
            integration_id=world.integration if made_for_a_tool else None,
        )
    inserted = _commit_error(
        world.env,
        lambda b: b.deployment(world.model, 5, credential_id=credential),
        world.owner,
    )
    updated = error_of_sql(
        world.env,
        "UPDATE model_deployments SET credential_id = %s WHERE id = %s",
        (credential, world.deployment),
    )
    for error in (inserted, updated):
        assert error is not None
        assert error.sqlstate == "P0001"
        assert "a credential of an outside account cannot be used here" in str(error)


def test_deployment_positions_are_unique_per_model_but_reorderable(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).deployment(world.model, 1)
    assert isinstance(
        _commit_error(world.env, lambda b: b.deployment(world.model, 1), world.owner),
        psycopg.errors.UniqueViolation,
    )
    with _transaction(world.env) as connection:
        run_sql(
            connection,
            "UPDATE model_deployments SET position = 1 - position"
            " WHERE logical_model_id = %s",
            (world.model,),
        )


def test_query_params_need_api_base_in_the_database(world: World) -> None:
    assert_check_rejects(
        world.env,
        "INSERT INTO model_deployments (id, owner_id, logical_model_id, position,"
        " provider, upstream_model, query_params)"
        " VALUES (%s, %s, %s, 9, 'p', 'm', '{\"a\": \"b\"}'::jsonb)",
        (make_id("deploy"), world.owner, world.model),
        "ck_model_deployments_query_params_need_api_base",
    )


def test_a_logical_model_needs_a_deployment_at_commit(world: World) -> None:
    error = _commit_error(
        world.env, lambda b: b.model(slug="bare", deployments=0), world.owner
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert "model_deployments" in str(error)
    assert (
        scalar(world.env, "SELECT count(*) FROM logical_models WHERE slug = 'bare'")
        == 0
    )


def test_deleting_the_last_deployment_fails_but_one_of_two_is_fine(
    world: World,
) -> None:
    error = _commit_error(
        world.env,
        lambda b: run_sql(
            b.connection,
            "DELETE FROM model_deployments WHERE logical_model_id = %s",
            (world.model,),
        ),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).deployment(world.model, 1)
    with _transaction(world.env) as connection:
        run_sql(
            connection,
            "DELETE FROM model_deployments WHERE logical_model_id = %s AND position = 1",
            (world.model,),
        )


def test_replacing_every_deployment_in_one_transaction_succeeds(
    world: World,
) -> None:
    def replace(builder: Builder) -> None:
        run_sql(
            builder.connection,
            "DELETE FROM model_deployments WHERE logical_model_id = %s",
            (world.model,),
        )
        builder.deployment(world.model, 0, provider="new")

    assert _commit_error(world.env, replace, world.owner) is None
    assert (
        scalar(
            world.env,
            "SELECT provider FROM model_deployments WHERE logical_model_id = "
            f"'{world.model}'",
        )
        == "new"
    )


def test_moving_the_last_deployment_to_another_model_fails(world: World) -> None:
    with _transaction(world.env) as connection:
        other = Builder(connection, world.owner).model(slug="second")
    error = _commit_error(
        world.env,
        lambda b: run_sql(
            b.connection,
            "UPDATE model_deployments SET logical_model_id = %s, position = 5"
            " WHERE logical_model_id = %s",
            (other, world.model),
        ),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)


def test_deleting_a_model_with_its_deployments_in_one_transaction_works(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        extra = Builder(connection, world.owner).model(slug="gone", deployments=2)

    def remove(builder: Builder) -> None:
        run_sql(
            builder.connection,
            "DELETE FROM model_deployments WHERE logical_model_id = %s",
            (extra,),
        )
        run_sql(
            builder.connection, "DELETE FROM logical_models WHERE id = %s", (extra,)
        )

    assert _commit_error(world.env, remove, world.owner) is None


def test_a_model_cannot_be_deleted_while_a_deployment_remains(world: World) -> None:
    error = error_of_sql(
        world.env, "DELETE FROM logical_models WHERE id = %s", (world.model,)
    )
    assert isinstance(
        error, (psycopg.errors.ForeignKeyViolation, psycopg.errors.RestrictViolation)
    )


# --- Blocks -----------------------------------------------------------------------------


def test_an_llm_block_needs_an_agent(world: World) -> None:
    assert_check_rejects(
        world.env,
        "INSERT INTO blocks (id, owner_id, slug, name, block_kind, contract)"
        " VALUES (%s, %s, 'b', 'n', 'llm', %s)",
        (make_id("block"), world.owner, Jsonb(GOOD_CONTRACT)),
        "ck_blocks_llm_needs_agent",
    )
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).block(
            slug="ok", block_kind="llm", agent_id=world.agent, command=None
        )


def test_a_deterministic_block_needs_a_command_and_no_other_kind_has_one(
    world: World,
) -> None:
    assert_check_rejects(
        world.env,
        "INSERT INTO blocks (id, owner_id, slug, name, block_kind, contract)"
        " VALUES (%s, %s, 'b', 'n', 'deterministic', %s)",
        (make_id("block"), world.owner, Jsonb(GOOD_CONTRACT)),
        "ck_blocks_command_iff_deterministic",
    )
    assert_check_rejects(
        world.env,
        "INSERT INTO blocks (id, owner_id, slug, name, block_kind, contract, command)"
        " VALUES (%s, %s, 'b', 'n', 'decision', %s, %s)",
        (make_id("block"), world.owner, Jsonb(GOOD_CONTRACT), Jsonb(["make"])),
        "ck_blocks_command_iff_deterministic",
    )


def test_a_block_command_must_be_a_json_array(world: World) -> None:
    for command, constraint in (
        (Jsonb({"a": 1}), "ck_blocks_command_is_array"),
        (Jsonb("make"), "ck_blocks_command_is_array"),
        (Jsonb(None), "ck_blocks_command_is_array"),
        (Jsonb([]), "ck_blocks_command_valid"),
    ):
        assert_check_rejects(
            world.env,
            "INSERT INTO blocks (id, owner_id, slug, name, block_kind, contract,"
            " command) VALUES (%s, %s, 'b', 'n', 'deterministic', %s, %s)",
            (make_id("block"), world.owner, Jsonb(GOOD_CONTRACT), command),
            constraint,
        )


_REQUIRE = (
    "INSERT INTO block_integration_requirements"
    " (block_id, name, integration_id, owner_id) "
)


def test_a_block_can_override_the_model_and_require_integrations(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        block = builder.block(
            slug="o",
            override_logical_model_id=world.model,
            override_instructions="be brief",
        )
        run_sql(
            connection,
            _REQUIRE + "VALUES (%s, 'work', %s, %s), (%s, 'home', %s, %s)",
            (block, world.integration, world.owner) * 2,
        )
    assert scalar(
        world.env,
        "SELECT string_agg(name || ':' || access, ',' ORDER BY name)"
        " FROM block_integration_requirements",
    ) == ("home:read,work:read")
    error = error_of_sql(
        world.env,
        _REQUIRE + "VALUES (%s, 'work', %s, %s)",
        (block, world.integration, world.owner),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    error = error_of_sql(
        world.env, "DELETE FROM integrations WHERE id = %s", (world.integration,)
    )
    assert isinstance(error, psycopg.errors.RestrictViolation)


@pytest.mark.parametrize(
    ("column", "value", "rule"),
    [
        ("name", "Work", "name_format"),
        ("name", "w" * 64, "name_format"),
        ("name", "", "name_format"),
        ("name", "integ-" + "a" * 24, "name_not_an_id"),
        ("name", "platform", "name_not_reserved"),
        ("access", "write", "access_values"),
    ],
)
@pytest.mark.parametrize(
    "table", ["project_integration_bindings", "block_integration_requirements"]
)
def test_a_tool_name_and_access_follow_the_same_rules_in_both_tables(
    world: World, table: str, column: str, value: str, rule: str
) -> None:
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).binding(
            "integrations", world.project, world.integration
        )
        run_sql(
            connection,
            _REQUIRE + "VALUES (%s, 'work', %s, %s)",
            (world.block, world.integration, world.owner),
        )
    assert_check_rejects(
        world.env, f"UPDATE {table} SET {column} = %s", (value,), f"ck_{table}_{rule}"
    )
    if column == "name":
        model = {
            "project_integration_bindings": ProjectIntegrationBinding,
            "block_integration_requirements": BlockIntegrationRequirement,
        }[table]
        with pytest.raises(RowValidationError) as caught:
            validate_row(model, {"name": value})
        assert caught.value.column == "name"
        assert validate_row(model, {"name": "w" * 63}) == {"name": "w" * 63}


# --- Workflows --------------------------------------------------------------------------


def test_a_workflow_needs_a_node_at_commit(world: World) -> None:
    error = _commit_error(
        world.env,
        lambda b: b.definition("workflows", slug="empty"),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert "workflow_nodes" in str(error)
    assert (
        _commit_error(
            world.env, lambda b: b.workflow(world.block, slug="full"), world.owner
        )
        is None
    )


def test_deleting_the_last_node_fails_and_replacing_every_node_works(
    world: World,
) -> None:
    error = _commit_error(
        world.env,
        lambda b: run_sql(
            b.connection,
            "DELETE FROM workflow_nodes WHERE workflow_id = %s",
            (world.workflow,),
        ),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)

    def replace(builder: Builder) -> None:
        run_sql(
            builder.connection,
            "DELETE FROM workflow_nodes WHERE workflow_id = %s",
            (world.workflow,),
        )
        builder.node(world.workflow, world.block, key="fresh")

    assert _commit_error(world.env, replace, world.owner) is None


def test_removing_the_last_node_does_not_wait_for_a_run_that_starts_on_the_workflow(
    world: World,
) -> None:
    """The commit-time minimum check takes the parent ``FOR NO KEY UPDATE``, which
    does not conflict with the ``FOR KEY SHARE`` a run insert holds on the workflow."""
    run = make_id("run")
    with connect(world.env, autocommit=False) as starter:
        run_sql(
            starter,
            "INSERT INTO runs (id, owner_id, project_id, temporal_workflow_id, "
            "temporal_run_id, workflow_id, workflow_version, workflow_profile) "
            "VALUES (%s, %s, %s, %s, %s, %s, 1, 'outline')",
            (
                run,
                world.owner,
                world.project,
                f"wf-{run}",
                f"tr-{run}",
                world.workflow,
            ),
        )
        with connect(world.env, autocommit=False) as remover:
            run_sql(remover, "SET lock_timeout = '2s'")
            run_sql(
                remover,
                "DELETE FROM workflow_nodes WHERE workflow_id = %s",
                (world.workflow,),
            )
            with pytest.raises(psycopg.errors.RaiseException) as caught:
                remover.commit()
        assert caught.value.sqlstate == "P0001"
        assert "workflows needs at least one row in workflow_nodes" in str(caught.value)
        starter.commit()
    assert scalar(world.env, f"SELECT count(*) FROM runs WHERE id = '{run}'") == 1
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM workflow_nodes WHERE workflow_id = '{world.workflow}'",
        )
        == 1
    )


def test_two_removers_of_the_last_two_nodes_serialize_at_commit(world: World) -> None:
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).node(world.workflow, world.block, key="second")
    with connect(world.env) as connection:
        nodes = [
            row[0]
            for row in run_sql(
                connection,
                "SELECT id FROM workflow_nodes WHERE workflow_id = %s ORDER BY id",
                (world.workflow,),
            ).fetchall()
        ]
    assert len(nodes) == 2
    outcomes: dict[str, psycopg.Error | None] = {}

    def remove(node: str, ready: threading.Event) -> None:
        with connect(world.env, autocommit=False) as connection:
            run_sql(connection, "DELETE FROM workflow_nodes WHERE id = %s", (node,))
            ready.set()
            try:
                connection.commit()
                outcomes[node] = None
            except psycopg.Error as error:
                outcomes[node] = error

    with connect(world.env, autocommit=False) as gate:
        # The gate holds the workflow row, so neither commit finishes before it does.
        run_sql(
            gate,
            "SELECT 1 FROM workflows WHERE id = %s FOR NO KEY UPDATE",
            (world.workflow,),
        )
        events = [threading.Event(), threading.Event()]
        threads = [
            threading.Thread(target=remove, args=(node, event))
            for node, event in zip(nodes, events, strict=True)
        ]
        for thread in threads:
            thread.start()
        for event in events:
            assert event.wait(20)
        # The first remover waits on the gate; the second queues on the tuple lock the
        # first holds while it waits, so only the total count names both.
        gate_pid = gate.info.backend_pid
        assert wait_until(lambda: lock_waiters(world.env) == 2), (
            "both removers did not wait for the workflow row"
        )
        assert lock_waiters(world.env, gate_pid) >= 1, "no remover waited on the gate"
        gate.commit()
    for thread in threads:
        thread.join(30)
    failed = [error for error in outcomes.values() if error is not None]
    assert len(outcomes) == 2
    assert len(failed) == 1
    assert isinstance(failed[0], psycopg.errors.RaiseException)
    assert failed[0].sqlstate == "P0001"
    assert "workflows needs at least one row in workflow_nodes" in str(failed[0])
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM workflow_nodes WHERE workflow_id = '{world.workflow}'",
        )
        == 1
    )


def test_a_node_targets_exactly_one_of_a_block_or_a_workflow(world: World) -> None:
    other_flow = world.workflow
    for columns in (
        {
            "node_kind": "block",
            "block_id": world.block,
            "child_workflow_id": other_flow,
        },
        {"node_kind": "block", "block_id": None},
        {"node_kind": "workflow", "block_id": world.block, "child_workflow_id": None},
        {"node_kind": "workflow", "block_id": None, "child_workflow_id": None},
    ):
        row: dict[str, object] = {
            "id": make_id("wnode"),
            "owner_id": world.owner,
            "workflow_id": world.workflow,
            "node_key": "n",
            **columns,
        }
        names = ", ".join(row)
        marks = ", ".join(["%s"] * len(row))
        assert_check_rejects(
            world.env,
            f"INSERT INTO workflow_nodes ({names}) VALUES ({marks})",
            [_adapt(value) for value in row.values()],
            "ck_workflow_nodes_exactly_one_target",
        )


def test_a_workflow_cannot_contain_itself(world: World) -> None:
    assert_check_rejects(
        world.env,
        "INSERT INTO workflow_nodes (id, owner_id, workflow_id, node_key, node_kind,"
        " child_workflow_id) VALUES (%s, %s, %s, 'self', 'workflow', %s)",
        (make_id("wnode"), world.owner, world.workflow, world.workflow),
        "ck_workflow_nodes_no_self_nesting",
    )
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        child = builder.workflow(world.block, slug="child")[0]
        builder.node(
            world.workflow,
            world.block,
            key="nested",
            node_kind="workflow",
            block_id=None,
            child_workflow_id=child,
        )


def test_node_keys_are_unique_per_workflow_and_never_id_shaped(world: World) -> None:
    def twice(builder: Builder) -> None:
        builder.node(world.workflow, world.block, key="dup")
        builder.node(world.workflow, world.block, key="dup")

    error = _commit_error(world.env, twice, world.owner)
    assert isinstance(error, psycopg.errors.UniqueViolation)
    for key, constraint in (
        ("Bad", "ck_workflow_nodes_node_key_format"),
        (f"agent-{_BODY}", "ck_workflow_nodes_node_key_not_an_id"),
    ):
        assert_check_rejects(
            world.env,
            "INSERT INTO workflow_nodes (id, owner_id, workflow_id, node_key,"
            " node_kind, block_id) VALUES (%s, %s, %s, %s, 'block', %s)",
            (make_id("wnode"), world.owner, world.workflow, key, world.block),
            constraint,
        )


def test_an_edge_cannot_cross_workflows(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        other_flow, other_node = builder.workflow(world.block, slug="other")
    edge = (
        "INSERT INTO workflow_edges (id, owner_id, workflow_id, from_node_id,"
        " to_node_id, position) VALUES (%s, %s, %s, %s, %s, %s)"
    )
    for from_node, to_node in (
        (world.node, other_node),
        (other_node, world.node),
    ):
        error = error_of_sql(
            world.env,
            edge,
            (make_id("wedge"), world.owner, world.workflow, from_node, to_node, 0),
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    with _transaction(world.env) as connection:
        run_sql(
            connection,
            edge,
            (make_id("wedge"), world.owner, world.workflow, world.node, world.node, 0),
        )
    assert other_flow


def test_edge_positions_are_unique_per_source_node(world: World) -> None:
    edge = (
        "INSERT INTO workflow_edges (id, owner_id, workflow_id, from_node_id,"
        " to_node_id, position) VALUES (%s, %s, %s, %s, %s, 0)"
    )
    with _transaction(world.env) as connection:
        run_sql(
            connection,
            edge,
            (make_id("wedge"), world.owner, world.workflow, world.node, world.node),
        )
    with connect(world.env, autocommit=False) as connection:
        run_sql(
            connection,
            edge,
            (make_id("wedge"), world.owner, world.workflow, world.node, world.node),
        )
        with pytest.raises(psycopg.errors.UniqueViolation):
            connection.commit()


# --- Cross-tenant references ------------------------------------------------------------


def test_a_row_cannot_reference_another_owners_row(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.other_owner)
        foreign_model = builder.model(slug="foreign")
    error = _commit_error(
        world.env,
        lambda b: b.agent(foreign_model, slug="crossing"),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    error = _commit_error(
        world.env,
        lambda b: b.binding("agents", world.foreign_project, world.agent),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


# --- JSONB nulls ------------------------------------------------------------------------


def test_an_llm_block_saved_with_command_none_stores_sql_null(
    world: World,
) -> None:
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            session.add(
                Block(
                    owner_id=world.owner,
                    slug="orm-llm",
                    name="n",
                    block_kind="llm",
                    agent_id=world.agent,
                    contract=GOOD_CONTRACT,
                    command=None,
                )
            )
            session.commit()
        with engine.begin() as connection:
            connection.execute(
                insert(_table(Block)).values(
                    id=make_id("block"),
                    owner_id=world.owner,
                    slug="core-llm",
                    name="n",
                    block_kind="llm",
                    agent_id=world.agent,
                    contract=GOOD_CONTRACT,
                    command=None,
                )
            )
    finally:
        engine.dispose()
    assert (
        scalar(
            world.env,
            "SELECT count(*) FROM blocks WHERE slug IN ('orm-llm', 'core-llm')"
            " AND command IS NULL AND command IS NOT DISTINCT FROM NULL::jsonb",
        )
        == 2
    )


def test_json_defaults_and_explicit_none_follow_the_convention(
    world: World,
) -> None:
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            deployment = ModelDeployment(
                owner_id=world.owner,
                logical_model_id=world.model,
                position=7,
                provider="p",
                upstream_model="m",
                extra_body=None,
                query_params=None,
            )
            node = WorkflowNode(
                owner_id=world.owner,
                workflow_id=world.workflow,
                node_key="orm-node",
                node_kind="block",
                block_id=world.block,
                parameter_overrides=None,
            )
            session.add_all([deployment, node])
            session.commit()
            session.refresh(deployment)
            session.refresh(node)
            assert deployment.extra_body == {}
            assert deployment.query_params == {}
            assert node.parameter_overrides == {}
            deployment.extra_body = None  # pyrefly: ignore[bad-argument-type]
            with pytest.raises(IntegrityError):
                session.flush()
            session.rollback()
        core = insert(_table(ModelDeployment)).values(
            id=make_id("deploy"),
            owner_id=world.owner,
            logical_model_id=world.model,
            position=8,
            provider="p",
            upstream_model="m",
            query_params=None,
        )
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(core)
    finally:
        engine.dispose()


def test_a_json_null_is_not_a_sql_null_and_is_rejected(world: World) -> None:
    for column, table, extra in (
        ("transport", "integrations", {"kind": "platform_mcp"}),
        ("default_tool_scope", "agents", {"logical_model_id": world.model}),
    ):
        row: dict[str, object] = {
            "id": make_id(ids.prefix_for(table)),
            "owner_id": world.owner,
            "slug": f"nul-{column}".replace("_", "-"),
            "name": "n",
            **extra,
        }
        names = ", ".join([*row, column])
        marks = ", ".join(["%s"] * (len(row) + 1))
        assert_check_rejects(
            world.env,
            f"INSERT INTO {table} ({names}) VALUES ({marks})",
            [*[_adapt(v) for v in row.values()], Jsonb(None)],
            f"ck_{table}_{column}_is_object",
        )


# --- Bindings ---------------------------------------------------------------------------


def test_the_binding_tables_equal_the_registry() -> None:
    on_metadata = {
        name
        for name in Base.metadata.tables
        if name.startswith("project_") and name.endswith("_bindings")
    }
    on_metadata -= {"repo_bindings"}
    assert on_metadata == set(BINDING_TABLES)
    assert len(BINDING_ENTITIES) == len(set(BINDING_TABLES))
    for entity, cls in BINDING_ENTITIES.items():
        assert getattr(bindings, cls.__name__) is cls
        assert cls.__binding_entity__ == entity
        assert entity in Base.metadata.tables
        assert bindings.entity_column(cls.__tablename__) in _table(cls).c
        assert ids.prefix_for(cls.__tablename__) == "binding"
    assert {cls.__name__ for cls in BINDING_ENTITIES.values()} == {
        "ProjectIntegrationBinding",
        "ProjectLogicalModelBinding",
        "ProjectInstructionProfileBinding",
        "ProjectVariantBinding",
        "ProjectAgentBinding",
        "ProjectBlockBinding",
        "ProjectWorkflowBinding",
        "ProjectOpenappaPolicyBinding",
        "ProjectOpenappaBatteryBinding",
    }


def test_entity_column_refuses_other_tables() -> None:
    assert bindings.entity_column("project_agent_bindings") == "agent_id"
    for bad in ("repo_bindings", "project_bindings", "agents", "project_x_binding"):
        with pytest.raises(ValueError, match="not a project binding table"):
            bindings.entity_column(bad)


def test_every_binding_table_carries_the_binding_columns() -> None:
    for name in BINDING_TABLES:
        table = _meta(name)
        for column in ("auto_created", "config", "project_id", "owner_id", "version"):
            assert column in table.c, (name, column)
        assert table.c.config.nullable is False
        assert table.c.auto_created.nullable is False


def _entity_definitions(world: World) -> dict[str, str]:
    definitions = {
        "integrations": world.integration,
        "logical_models": world.model,
        "instruction_profiles": world.profile,
        "variants": world.variant,
        "agents": world.agent,
        "blocks": world.block,
        "workflows": world.workflow,
        "openappa_policies": world.policy,
        "openappa_batteries": world.battery,
    }
    # A binding entity added later fails here until the world builds one.
    assert set(definitions) == set(BINDING_ENTITIES)
    return definitions


def test_a_binding_is_unique_per_project_and_definition(world: World) -> None:
    definitions = _entity_definitions(world)
    # An integration is bound by name; every other definition once per project.
    del definitions["integrations"]
    for entity, definition in definitions.items():
        table = BINDING_ENTITIES[entity].__tablename__
        with _transaction(world.env) as connection:
            builder = Builder(connection, world.owner)
            builder.binding(entity, world.project, definition)
            builder.binding(entity, world.other_project, definition)
        error = _commit_error(
            world.env,
            lambda b, e=entity, d=definition: b.binding(e, world.project, d),
            world.owner,
        )
        assert isinstance(error, psycopg.errors.UniqueViolation), table


def test_a_project_binds_one_integration_under_several_names(world: World) -> None:
    def bind(project: str, name: str | None) -> Callable[[Builder], object]:
        return lambda b: b.binding(
            "integrations", project, world.integration, name=name
        )

    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        bind(world.project, "work")(builder)
        bind(world.project, "home")(builder)
        bind(world.other_project, "work")(builder)
    assert (
        scalar(
            world.env,
            "SELECT string_agg(access, ',') FROM project_integration_bindings",
        )
        == "read,read,read"
    )
    error = _commit_error(world.env, bind(world.project, "work"), world.owner)
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == (
        "uq_project_integration_bindings_project_id_name"
    )
    error = _commit_error(world.env, bind(world.project, None), world.owner)
    assert isinstance(error, psycopg.errors.NotNullViolation)
    assert error.diag.column_name == "name"


def test_the_default_binding_name_is_the_slug_a_block_asks_for() -> None:
    assert bindings.default_binding_name("jira") == "jira"
    assert bindings.default_binding_name("my-jira", "jira") == "jira"


def test_a_binding_cannot_cross_owners_or_name_a_missing_definition(
    world: World,
) -> None:
    for entity, definition in _entity_definitions(world).items():
        error = _commit_error(
            world.env,
            lambda b, e=entity, d=definition: b.binding(e, world.foreign_project, d),
            world.owner,
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation), entity
        error = _commit_error(
            world.env,
            lambda b, e=entity: b.binding(e, world.project, make_id("agent")),
            world.owner,
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation), entity


def test_a_secret_like_key_in_a_binding_config_is_rejected_on_every_table(
    world: World,
) -> None:
    for entity, cls in BINDING_ENTITIES.items():
        for config in ({"token": "x"}, {"settings": {"api_key": "x"}}):
            with pytest.raises(RowValidationError) as caught:
                validate_row(cls, {"config": config})
            assert caught.value.column == "config"
    engine = create_sync(world.env)
    try:
        for entity, cls in BINDING_ENTITIES.items():
            definition = _entity_definitions(world)[entity]
            column = bindings.entity_column(cls.__tablename__)
            with Session(engine) as session:
                session.add(
                    cast(Any, cls)(
                        owner_id=world.owner,
                        project_id=world.project,
                        config={"token": "x"},
                        **{column: definition},
                    )
                )
                with pytest.raises(RowValidationError):
                    session.flush()
    finally:
        engine.dispose()


def test_binding_config_accepts_only_its_documented_shape() -> None:
    integration = BINDING_ENTITIES["integrations"]
    assert validate_row(integration, {"config": {"settings": {"a": "b", "n": 3}}})[
        "config"
    ] == {"settings": {"a": "b", "n": 3}}
    assert validate_row(integration, {"config": {}})["config"] == {"settings": {}}
    assert validate_row(integration, {"config": {"settings": {"on": True}}})[
        "config"
    ] == {"settings": {"on": True}}
    assert validate_row(integration, {"config": {"settings": {"l": ["a", "b"]}}})[
        "config"
    ] == {"settings": {"l": ["a", "b"]}}
    with pytest.raises(RowValidationError):
        validate_row(integration, {"config": {"settings": {"nested": {"a": 1}}}})
    with pytest.raises(RowValidationError):
        validate_row(integration, {"config": {"url": "https://" + "u:p@h/"}})
    with pytest.raises(RowValidationError):
        validate_row(
            integration, {"config": {"settings": {"u": "https://" + "u:p@h/"}}}
        )
    for entity, cls in BINDING_ENTITIES.items():
        if entity == "integrations":
            continue
        assert validate_row(cls, {"config": {}})["config"] == {}
        with pytest.raises(RowValidationError):
            validate_row(cls, {"config": {"settings": {}}})


def test_binding_config_defaults_to_an_empty_object(world: World) -> None:
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).binding("agents", world.project, world.agent)
    assert scalar(world.env, "SELECT config::text FROM project_agent_bindings") == "{}"
    assert_check_rejects(
        world.env,
        "INSERT INTO project_agent_bindings (id, owner_id, project_id, agent_id,"
        " config) VALUES (%s, %s, %s, %s, '[]'::jsonb)",
        (make_id("binding"), world.owner, world.project, world.agent),
        "ck_project_agent_bindings_config_is_object",
    )


def test_an_integration_binding_cannot_use_another_projects_credential(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        account = {"account_id": world.account}
        own = builder.credential(
            slug="own", scope="project", project=world.project, **account
        )
        foreign = builder.credential(
            slug="foreign", scope="project", project=world.other_project, **account
        )
        shared = builder.credential(slug="shared", **account)
    error = _commit_error(
        world.env,
        lambda b: b.binding(
            "integrations",
            world.project,
            world.integration,
            credential_id=foreign,
            **account,
        ),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert "only in its own project" in str(error)
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).binding(
            "integrations",
            world.project,
            world.integration,
            credential_id=own,
            **account,
        )
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).binding(
            "integrations",
            world.other_project,
            world.integration,
            credential_id=shared,
            **account,
        )
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET credential_id = %s"
        " WHERE project_id = %s",
        (foreign, world.project),
    )
    assert error.sqlstate == "P0001"
    assert "only in its own project" in str(error)
    # Moving a binding to another project keeps the rule.
    with connect(world.env) as connection:
        run_sql(
            connection,
            "DELETE FROM project_integration_bindings WHERE project_id = %s",
            (world.other_project,),
        )
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET project_id = %s WHERE project_id = %s",
        (world.other_project, world.project),
    )
    assert error.sqlstate == "P0001"
    assert "only in its own project" in str(error)


def test_two_overrides_of_one_global_cannot_share_a_project(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        global_one = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="o1", name="same", overrides_id=global_one)
        second = builder.variant(slug="o2", name="same", overrides_id=global_one)
        builder.binding("variants", world.project, global_one)
        builder.binding("variants", world.project, first)
        builder.binding("variants", world.other_project, second)
    error = _commit_error(
        world.env,
        lambda b: b.binding("variants", world.project, second),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert "overrides" in str(error)
    # Rebinding the same definition is a unique violation, not an override clash.
    error = _commit_error(
        world.env,
        lambda b: b.binding("variants", world.project, first),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    # Pointing another binding of the project at a second override is refused too,
    # while swapping the only override for the other one is allowed.
    with _transaction(world.env) as connection:
        plain = Builder(connection, world.owner).variant(slug="plain", name="plain")
        Builder(connection, world.owner).binding("variants", world.project, plain)
    error = error_of_sql(
        world.env,
        "UPDATE project_variant_bindings SET variant_id = %s"
        " WHERE project_id = %s AND variant_id = %s",
        (second, world.project, plain),
    )
    assert error.sqlstate == "P0001"
    # So is moving a binding of the second override into the project.
    error = error_of_sql(
        world.env,
        "UPDATE project_variant_bindings SET project_id = %s WHERE variant_id = %s",
        (world.project, second),
    )
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)
    with connect(world.env) as connection:
        run_sql(
            connection,
            "UPDATE project_variant_bindings SET variant_id = %s"
            " WHERE project_id = %s AND variant_id = %s",
            (second, world.project, first),
        )


def test_a_credential_made_for_an_integration_binds_only_that_integration(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        shared = builder.integration(
            slug="shared", name="same", is_global=True, provider=PROVIDER
        )
        override = builder.integration(
            slug="mine", name="same", overrides_id=shared, provider=PROVIDER
        )
        account = {"account_id": world.account}
        for_shared = builder.credential(integration_id=shared, **account)
        for_override = builder.credential(integration_id=override, **account)
        in_project = builder.credential(
            scope="project", project=world.project, integration_id=shared, **account
        )
        free = builder.credential(**account)

    def bind(integration: str, credential: str) -> Callable[[Builder], object]:
        return lambda b: b.binding(
            "integrations",
            world.project,
            integration,
            credential_id=credential,
            **account,
        )

    # An override has a transport of its own, so the credential of the definition it
    # replaces would go to another address.
    for integration, credential in (
        (world.integration, for_shared),
        (override, for_shared),
        (override, in_project),
        (shared, for_override),
    ):
        error = _commit_error(world.env, bind(integration, credential), world.owner)
        assert isinstance(error, psycopg.errors.RaiseException)
        assert "made for another integration" in str(error)
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        bind(shared, for_shared)(builder)
        bind(override, for_override)(builder)
        bind(world.integration, free)(builder)
    # Neither side can be moved afterwards.
    for column, value, where in (
        ("credential_id", for_shared, world.integration),
        ("integration_id", world.integration, override),
    ):
        error = error_of_sql(
            world.env,
            f"UPDATE project_integration_bindings SET {column} = %s"
            " WHERE project_id = %s AND integration_id = %s"
            " AND credential_id IS NOT NULL",
            (value, world.project, where),
        )
        assert error.sqlstate == "P0001", column
        assert "made for another integration" in str(error), column
    for credential, value in ((for_shared, None), (free, shared)):
        error = error_of_sql(
            world.env,
            "UPDATE credentials SET integration_id = %s WHERE id = %s",
            (value, credential),
        )
        assert error.sqlstate == "P0001"
        assert "immutable column" in str(error)


def _binding_before(
    connection: "psycopg.Connection[Any]",
    binding: tuple[str, str, Mapping[str, object]],
    referenced: tuple[str, Mapping[str, object]],
) -> object:
    """Write a referencing row first and the row it names later, in one statement.

    ``binding`` is ``(table, id prefix, columns)``. The second ``INSERT`` reads
    the first one's ``RETURNING``, so the referenced row does not exist yet when
    the referencing row's triggers run.
    """
    table, prefix, columns = binding
    first = {"id": make_id(prefix), **columns}
    target, second = referenced
    return run_sql(
        connection,
        f"WITH b AS (INSERT INTO {table} ({', '.join(first)})"
        f" VALUES ({', '.join(['%s'] * len(first))}) RETURNING id)"
        f" INSERT INTO {target} ({', '.join(second)})"
        f" SELECT {', '.join(['%s'] * len(second))} FROM b",
        [_adapt(value) for value in (*first.values(), *second.values())],
    )


def test_a_binding_written_before_its_credential_is_refused(world: World) -> None:
    credential = make_id("cred")
    row = {
        "id": credential,
        "owner_id": world.owner,
        "slug": "late",
        "scope": "project",
        "project_id": world.other_project,
        "credential_type": "generic",
    }
    bindings_first: tuple[tuple[str, str, dict[str, object]], ...] = (
        (
            "project_integration_bindings",
            "binding",
            {
                "owner_id": world.owner,
                "project_id": world.project,
                "name": "tool",
                "integration_id": world.integration,
                "account_id": world.account,
                "credential_id": credential,
            },
        ),
        (
            "model_deployments",
            "deploy",
            {
                "owner_id": world.owner,
                "logical_model_id": world.model,
                "position": 7,
                "provider": "p",
                "upstream_model": "m",
                "credential_id": credential,
            },
        ),
    )
    for binding in bindings_first:
        error = error_of_action(
            world.env,
            lambda c, b=binding: _binding_before(c, b, ("credentials", row)),
        )
        assert error.sqlstate == "23503", binding[0]
        assert "must exist first" in str(error), binding[0]
    assert scalar(world.env, "SELECT count(*) FROM credentials") == 0


@pytest.mark.parametrize("table", ["project_integration_bindings", "model_deployments"])
def test_a_credential_cannot_be_swapped_between_the_scope_check_and_the_foreign_key(
    table: str, world: World, migrated_db: DbEnv
) -> None:
    """The checks hold the credential, so its id cannot pass to another one.

    A last trigger stops the ``INSERT`` after the checks and before the foreign key
    check, the only moment in which the row is not yet referenced. For a deployment
    only the scope check holds the credential; for a binding the account check does too.
    """
    pause = 7311
    credential = make_id("cred")
    if table == "model_deployments":
        scope = "'global', NULL, 'generic', NULL"
        insert = (
            "INSERT INTO model_deployments (id, owner_id, logical_model_id, position,"
            " provider, upstream_model, credential_id)"
            f" SELECT '{make_id('deploy')}', owner_id, logical_model_id, 7, 'p', 'm',"
            f" '{credential}' FROM model_deployments WHERE id = '{world.deployment}'"
        )
    else:
        scope = f"'project', '{world.project}', 'generic', '{world.account}'"
        insert = (
            "INSERT INTO project_integration_bindings"
            " (id, owner_id, project_id, name, integration_id, account_id,"
            " credential_id)"
            f" VALUES ('{make_id('binding')}', '{world.owner}', '{world.project}',"
            f" 'tool', '{world.integration}', '{world.account}', '{credential}')"
        )
    with connect(migrated_db.owner) as owner:
        run_sql(
            owner,
            f"""
            CREATE FUNCTION zz_pause() RETURNS trigger LANGUAGE plpgsql AS
              $$ BEGIN PERFORM pg_advisory_xact_lock({pause}); RETURN NEW; END $$;
            CREATE TRIGGER zz_pause BEFORE INSERT ON {table}
              FOR EACH ROW EXECUTE FUNCTION zz_pause();
            GRANT EXECUTE ON FUNCTION zz_pause() TO platform_app;
            INSERT INTO credentials
              (id, owner_id, slug, scope, project_id, credential_type, account_id)
              VALUES ('{credential}', '{world.owner}', 'swapped', {scope})
            """,
        )

    def bind() -> None:
        with connect(migrated_db.app) as binder:
            run_sql(binder, insert)

    thread = threading.Thread(target=bind)
    with connect(migrated_db.owner) as gate, connect(migrated_db.app) as thief:
        run_sql(gate, f"SELECT pg_advisory_lock({pause})")
        thread.start()
        assert wait_until(lambda: lock_waiters(migrated_db.superuser) == 1)
        run_sql(thief, "SET lock_timeout = '300ms'")
        try:
            with pytest.raises(psycopg.errors.LockNotAvailable):
                run_sql(thief, f"DELETE FROM credentials WHERE id = '{credential}'")
        finally:
            run_sql(gate, f"SELECT pg_advisory_unlock({pause})")
            thread.join(timeout=30)
    assert not thread.is_alive()
    assert (
        scalar(
            migrated_db.owner,
            f"SELECT count(*) FROM {table} WHERE credential_id = '{credential}'",
        )
        == 1
    )


def test_a_binding_written_before_its_definition_is_refused(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="o1", name="same", overrides_id=target)
        builder.binding("variants", world.project, first)
    second = make_id("variant")
    error = error_of_action(
        world.env,
        lambda c: _binding_before(
            c,
            (
                "project_variant_bindings",
                "binding",
                {
                    "owner_id": world.owner,
                    "project_id": world.project,
                    "variant_id": second,
                },
            ),
            (
                "variants",
                {
                    "id": second,
                    "owner_id": world.owner,
                    "slug": "o2",
                    "name": "same",
                    "prompt_prefix": "p",
                    "overrides_id": target,
                },
            ),
        ),
    )
    assert error.sqlstate == "23503"
    assert "must exist first" in str(error)
    assert scalar(world.env, "SELECT count(*) FROM project_variant_bindings") == 1


def test_a_binding_without_a_definition_is_a_not_null_violation(world: World) -> None:
    error = _commit_error(
        world.env,
        lambda b: b.binding("variants", world.project, world.variant, variant_id=None),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.NotNullViolation)


def test_the_id_of_a_definition_and_of_a_credential_is_immutable(
    world: World,
) -> None:
    with connect(world.env) as connection:
        credential = Builder(connection, world.owner).credential()
    rows = {
        "integrations": world.integration,
        "logical_models": world.model,
        "instruction_profiles": world.profile,
        "variants": world.variant,
        "agents": world.agent,
        "blocks": world.block,
        "workflows": world.workflow,
        "openappa_policies": world.policy,
        "openappa_batteries": world.battery,
        "credentials": credential,
    }
    for table, identifier in rows.items():
        error = error_of_sql(
            world.env,
            f"UPDATE {table} SET id = %s WHERE id = %s",
            (make_id(ids.prefix_for(table)), identifier),
        )
        assert error.sqlstate == "P0001", table
        assert "immutable column" in str(error), table


def test_a_parent_cannot_shed_its_required_child_by_changing_its_id(
    world: World,
) -> None:
    for table in ("logical_models", "workflows"):

        def insert_then_rename(builder: Builder, table: str = table) -> object:
            identifier = builder.definition(table, slug="bare")
            return run_sql(
                builder.connection,
                f"UPDATE {table} SET id = %s WHERE id = %s",
                (make_id(ids.prefix_for(table)), identifier),
            )

        error = _commit_error(world.env, insert_then_rename, world.owner)
        assert isinstance(error, psycopg.errors.RaiseException), table
        assert (
            scalar(world.env, f"SELECT count(*) FROM {table} WHERE slug = 'bare'") == 0
        )

    def delete_then_rename(builder: Builder) -> None:
        run_sql(
            builder.connection,
            "DELETE FROM model_deployments WHERE logical_model_id = %s",
            (model,),
        )
        run_sql(
            builder.connection,
            "UPDATE logical_models SET id = %s WHERE id = %s",
            (make_id("model"), model),
        )

    with _transaction(world.env) as connection:
        model = Builder(connection, world.owner).model(slug="renamed")
    error = _commit_error(world.env, delete_then_rename, world.owner)
    assert isinstance(error, psycopg.errors.RaiseException)
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM model_deployments WHERE logical_model_id = '{model}'",
        )
        == 1
    )


def test_every_binding_table_has_the_single_override_trigger(
    migrated_db: DbEnv,
) -> None:
    for name in BINDING_TABLES:
        assert (
            scalar(
                migrated_db.owner,
                "SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
                f"WHERE c.relname = '{name}' AND t.tgname = '{name}_single_override'",
            )
            == 1
        )


def test_a_secret_name_update_fails_with_the_generated_column_error(
    world: World,
) -> None:
    error = error_of_sql(world.env, "UPDATE credentials SET secret_name = 'x'")
    assert isinstance(error, psycopg.errors.GeneratedAlways)


# --- Write-time validation --------------------------------------------------------------


def _rejected(model: type, values: Mapping[str, object]) -> RowValidationError | None:
    failure: RowValidationError | None = None
    try:
        validate_row(model, values)
    except RowValidationError as error:
        failure = error
    return failure


def test_each_validator_rejects_secret_keys_and_userinfo_and_accepts_its_shape() -> (
    None
):
    userinfo = "https://" + "user:pw@host/"
    assert validate_row(Integration, {"transport": GOOD_TRANSPORT})["transport"] == {
        "kind": "http",
        "command": None,
        "url": "https://h/",
        "query_params": {},
    }
    assert validate_row(Integration, {"transport": {"kind": "stdio", "command": ["x"]}})
    for model, column, bad in (
        (Integration, "transport", {**GOOD_TRANSPORT, "api_key": "x"}),
        (Integration, "transport", {**GOOD_TRANSPORT, "headers": {"a": "b"}}),
        (Integration, "transport", {**GOOD_TRANSPORT, "url": userinfo}),
        (Block, "contract", {**GOOD_CONTRACT, "api_key": "x"}),
        (Block, "contract", {**GOOD_CONTRACT, "headers": {"a": "b"}}),
        (Block, "contract", {"inputs": {"u": userinfo}, "outputs": EMPTY_OBJECT}),
        (Agent, "default_tool_scope", {"tools": NO_ITEMS, "api_key": "x"}),
        (WorkflowNode, "parameter_overrides", {"api_key": "x"}),
        (WorkflowNode, "parameter_overrides", {"headers": {"a": "b"}}),
        (WorkflowNode, "parameter_overrides", {"u": userinfo}),
    ):
        failure = _rejected(model, {column: bad})
        assert failure is not None, (model.__name__, column, bad)
        assert failure.column == column
    for model, column, good in (
        (
            Block,
            "contract",
            {"inputs": {"api_key": {"type": "string"}}, "outputs": EMPTY_OBJECT},
        ),
        (
            Agent,
            "default_tool_scope",
            {"tools": ["gh-http/read@1", "platform/run_bash@1"]},
        ),
        (WorkflowNode, "parameter_overrides", {"node_key": "x", "n": 1.5}),
    ):
        assert _rejected(model, {column: good}) is None


def test_deployment_row_validator_applies_the_model_level_rules() -> None:
    base = {"provider": "p", "upstream_model": "m"}
    userinfo = "https://" + "u:p@h/"
    for bad in (
        {"extra_body": {"api_key": "x"}},
        {"extra_body": {"headers": {"a": "b"}}},
        {"extra_body": {"u": userinfo}},
        {"extra_body": {"x": float("nan")}},
        {"extra_body": {"x": float("inf")}},
        {"query_params": {"a": "b"}},
        {"query_params": {"a": "b"}, "api_base": None},
        {"query_params": {"a": userinfo}, "api_base": "https://h/"},
        {"query_params": {"api_key": "x"}, "api_base": "https://h/"},
        {"extra_body": EMPTY_OBJECT, "api_base": "http://h/"},
    ):
        failure = _rejected(ModelDeployment, {**base, "extra_body": {}, **bad})
        assert failure is not None, bad
        assert failure.column == "extra_body, query_params"
    canonical = validate_row(
        ModelDeployment,
        {**base, "api_base": "https://h/", "query_params": {"api-version": "1"}},
    )
    assert canonical["query_params"] == {"api-version": "1"}


def test_a_stdio_transport_with_query_params_is_rejected() -> None:
    failure = _rejected(
        Integration,
        {"transport": {"kind": "stdio", "command": ["x"], "query_params": {"a": "b"}}},
    )
    assert failure is not None
    assert failure.column == "transport"
    assert (
        _rejected(
            Integration,
            {"transport": {**GOOD_TRANSPORT, "query_params": {"a": "b"}}},
        )
        is None
    )


def test_a_stdio_transport_keeps_its_image_and_an_image_is_checked() -> None:
    stdio = {"kind": "stdio", "command": ["x"]}
    canonical = validate_row(
        Integration, {"transport": {**stdio, "image": "ghcr.io/example/tool"}}
    )
    assert canonical["transport"] == {
        "kind": "stdio",
        "command": ["x"],
        "image": "ghcr.io/example/tool",
        "url": None,
        "query_params": {},
    }
    for bad in (
        {**GOOD_TRANSPORT, "image": "ghcr.io/example/tool"},
        {**stdio, "image": "ghcr.io/example/tool:1"},
    ):
        failure = _rejected(Integration, {"transport": bad})
        assert failure is not None
        assert failure.column == "transport"


def test_a_stored_transport_without_an_image_keeps_its_exact_form() -> None:
    # An import that added a key would change the bytes of the next export and the
    # hash of an approved grant.
    for target in (
        {"kind": "stdio", "command": ["x"], "url": None},
        {"kind": "http", "command": None, "url": "https://h/"},
    ):
        stored = {**target, "query_params": EMPTY_OBJECT}
        assert validate_row(Integration, {"transport": stored})["transport"] == stored


def test_the_slug_platform_is_refused_for_an_integration_only(world: World) -> None:
    failure = _rejected(Integration, {"slug": "platform"})
    assert failure is not None
    assert failure.column == "slug"
    assert _rejected(Integration, {"slug": "platform-tools"}) is None
    assert _rejected(Variant, {"slug": "platform"}) is None
    assert_check_rejects(
        world.env,
        "INSERT INTO integrations (id, owner_id, slug, name, kind, transport)"
        " VALUES (%s, %s, 'platform', 'n', 'platform_mcp', %s)",
        (make_id("integ"), world.owner, Jsonb(GOOD_TRANSPORT)),
        "ck_integrations_slug_not_reserved",
    )
    with _transaction(world.env) as connection:
        Builder(connection, world.owner).integration(slug="platform-tools")


IMAGE_REPOSITORY_CASES: list[tuple[str | None, bool]] = [
    ("ghcr.io/agent-director/toolkit-core-mcp", True),
    ("ghcr.io/org/a.b_c--d", True),
    ("ghcr.io/a/" + "b" * 245, True),
    ("ghcr.io/a/" + "b" * 246, False),
    ("GHCR.io/agent-director/toolkit-core-mcp", False),
    ("ghcr.io/Agent-Director/toolkit-core-mcp", False),
    ("ghcr.io:5000/agent-director/toolkit-core-mcp", False),
    ("ghcr.io/agent-director/toolkit-core-mcp:latest", False),
    ("ghcr.io/agent-director/toolkit-core-mcp:1.0.0", False),
    (f"ghcr.io/agent-director/toolkit-core-mcp@sha256:{'a' * 64}", False),
    ("https://ghcr.io/agent-director/toolkit-core-mcp", False),
    ("agent-director/toolkit-core-mcp", False),
    ("localhost/agent-director/toolkit-core-mcp", False),
    ("toolkit-core-mcp", False),
    ("ghcr.io/agent-director/toolkit-core-mcp\n", False),
    ("", False),
    (None, True),
]


def test_transport_image_agrees_with_contracts(world: World) -> None:
    with _boundary(world.env, world.owner) as b:
        for image, expected in IMAGE_REPOSITORY_CASES:
            stdio: dict[str, object] = {"kind": "stdio", "command": ["x"]}
            if image is not None:
                stdio["image"] = image
            else:
                stdio["image"] = None
            integration_row = _row_for(
                b,
                "integrations",
                {"kind": "sandbox_mcp", "transport": stdio},
            )
            _agrees(
                f"transport image stdio {image!r}",
                b.accepts(
                    lambda row=integration_row: _insert_row(
                        b.connection, "integrations", row
                    )
                ),
                contracts_accepts(
                    lambda transport=stdio: IntegrationTransport.model_validate(
                        transport
                    )
                ),
                expected,
            )
            if image is not None:
                http: dict[str, object] = {**GOOD_TRANSPORT, "image": image}
                http_row = _row_for(
                    b,
                    "integrations",
                    {"kind": "platform_mcp", "transport": http},
                )
                _agrees(
                    f"transport image http {image!r}",
                    b.accepts(
                        lambda row=http_row: _insert_row(
                            b.connection, "integrations", row
                        )
                    ),
                    contracts_accepts(
                        lambda transport=http: IntegrationTransport.model_validate(
                            transport
                        )
                    ),
                    False,
                )
        # image=None on http is accepted by both.
        http_none: dict[str, object] = {**GOOD_TRANSPORT, "image": None}
        http_none_row = _row_for(
            b,
            "integrations",
            {"kind": "platform_mcp", "transport": http_none},
        )
        _agrees(
            "transport image http None",
            b.accepts(
                lambda row=http_none_row: _insert_row(b.connection, "integrations", row)
            ),
            contracts_accepts(lambda: IntegrationTransport.model_validate(http_none)),
            True,
        )
    # Explicit refusal check name on http image, missing kind, and null kind.
    for slug, bad_transport in (
        ("bad-http-img", {**GOOD_TRANSPORT, "image": "ghcr.io/org/app"}),
        ("bad-nokind-img", {"image": "ghcr.io/org/app"}),
        ("bad-nullkind-img", {"kind": None, "image": "ghcr.io/org/app"}),
    ):
        assert_check_rejects(
            world.env,
            "INSERT INTO integrations (id, owner_id, slug, name, kind, transport)"
            " VALUES (%s, %s, %s, 'n', 'platform_mcp', %s)",
            (make_id("integ"), world.owner, slug, Jsonb(bad_transport)),
            "ck_integrations_transport_image",
        )


def test_secret_shaped_values_are_scanned_only_where_the_contract_says() -> None:
    token = "ghp_" + "a" * 36
    # The three contracts value objects scan their values.
    assert _rejected(
        Integration, {"transport": {"kind": "stdio", "command": ["run", token]}}
    )
    assert _rejected(Block, {"contract": {"inputs": {"a": token}, "outputs": {}}})
    # The token sits in a valid reference, so the scan refuses it and not the shape:
    # a shape failure names the list item, the scan names the whole column.
    assert _rejected(Agent, {"default_tool_scope": {"tools": ["x/harmless@1"]}}) is None
    failure = _rejected(Agent, {"default_tool_scope": {"tools": [f"x/{token}@1"]}})
    assert failure is not None
    assert failure.location == ""
    shape = _rejected(Agent, {"default_tool_scope": {"tools": ["harmless"]}})
    assert shape is not None
    assert shape.location == "tools[0]"
    # Free-form columns and plain text do not.
    assert _rejected(WorkflowNode, {"parameter_overrides": {"a": token}}) is None
    assert (
        _rejected(
            ModelDeployment,
            {
                "provider": "p",
                "upstream_model": "m",
                "extra_body": {"a": token},
                "query_params": {},
            },
        )
        is None
    )
    for model, column in (
        (Variant, "description"),
        (Variant, "prompt_prefix"),
        (InstructionProfile, "body"),
        (Block, "inline_script"),
    ):
        assert _rejected(model, {column: token}) is None, column
    # ``query_params`` values are scanned, but not ``extra_body``.
    failure = _rejected(
        ModelDeployment,
        {
            "provider": "p",
            "upstream_model": "m",
            "api_base": "https://h/",
            "extra_body": {},
            "query_params": {"a": token},
        },
    )
    assert failure is not None
    assert token not in str(failure)
    assert token not in repr(failure)


def test_a_url_with_userinfo_is_refused_as_a_whole_text_value() -> None:
    hostile = "ssh://" + "git@github.com/org/repo.git"
    longer = f"clone {hostile} and build"
    definitions = CatalogueDefinition.__subclasses__()
    assert len(definitions) == 9
    for model, column in (
        *((model, "name") for model in definitions),
        *((model, "description") for model in definitions),
        (InstructionProfile, "body"),
        (Variant, "prompt_prefix"),
        (Block, "inline_script"),
        (Block, "override_instructions"),
        (Block, "workspace_mode"),
        (ModelDeployment, "provider"),
        (ModelDeployment, "upstream_model"),
        (ModelDeployment, "api_base"),
    ):
        failure = _rejected(model, {column: hostile})
        assert failure is not None, (model.__name__, column)
        assert failure.column == column
        assert hostile not in str(failure)
        assert _rejected(model, {column: longer}) is None, (model.__name__, column)
        assert _rejected(model, {column: "git@github.com:org/repo.git"}) is None
    # A command element is held to the same rule; a longer one is not.
    failure = _rejected(Block, {"command": ["git", "clone", hostile]})
    assert failure is not None
    assert failure.column == "command"
    assert hostile not in str(failure)
    assert _rejected(Block, {"command": ["git", longer]}) is None
    assert _rejected(Block, {"command": "not a list"}) is not None
    assert _rejected(Block, {"command": ["a", 1]}) is not None
    assert _rejected(Block, {"command": None}) is None


def test_a_condition_that_does_not_parse_is_refused_on_write() -> None:
    for good in ("output.ok == 'yes'", "status == 'failed'", None):
        assert _rejected(WorkflowEdge, {"condition": good}) is None
    hostile = "ssh://" + "git@github.com/org/repo.git"
    for bad in ("", "SENTINEL", "output.a == SENTINEL", "output.a" * 600, hostile):
        failure = _rejected(WorkflowEdge, {"condition": bad})
        assert failure is not None, bad
        assert failure.column == "condition"
        assert str(failure) == "condition: the value fails the condition syntax rule"


def test_the_text_rule_does_not_cover_clone_urls_or_unregistered_columns() -> None:
    assert _rejected(Variant, {"seed_key": "ssh://" + "git@h/o"}) is None


def test_slug_and_node_key_rules_agree_with_the_database_shape() -> None:
    for model, column in (
        (Integration, "slug"),
        (Credential, "slug"),
        (LogicalModel, "slug"),
        (InstructionProfile, "slug"),
        (Variant, "slug"),
        (Agent, "slug"),
        (Block, "slug"),
        (Workflow, "slug"),
        (WorkflowNode, "node_key"),
    ):
        assert _rejected(model, {column: "ok-slug"}) is None
        for bad in ("Bad", "-a", "a_b", f"agent-{_BODY}", f"gh-{_BODY}", "a" * 64):
            failure = _rejected(model, {column: bad})
            assert failure is not None, (model.__name__, bad)
            assert failure.column == column
        for good in ("agent-abc", "my-project", f"agent-{_BODY[:23]}", "a" * 63):
            assert _rejected(model, {column: good}) is None, (model.__name__, good)


def test_validate_row_and_the_orm_give_the_same_verdicts(world: World) -> None:
    hostile = "ssh://" + "git@github.com/org/repo.git"
    token = "ghp_" + "a" * 36
    cases: list[tuple[type, Callable[[], object], dict[str, object], bool]] = [
        (
            Variant,
            lambda: Variant(
                owner_id=world.owner, slug="v1", name="n", prompt_prefix="p"
            ),
            {"slug": "v1", "name": "n", "prompt_prefix": "p"},
            True,
        ),
        (
            Variant,
            lambda: Variant(
                owner_id=world.owner,
                slug="v2",
                name="n",
                prompt_prefix="p",
                description=hostile,
            ),
            {"slug": "v2", "description": hostile},
            False,
        ),
        (
            Variant,
            lambda: Variant(
                owner_id=world.owner,
                slug="v3",
                name="n",
                prompt_prefix="p",
                description=f"see {hostile}",
            ),
            {"slug": "v3", "description": f"see {hostile}"},
            True,
        ),
        (
            Variant,
            lambda: Variant(
                owner_id=world.owner,
                slug=f"variant-{_BODY}",
                name="n",
                prompt_prefix="p",
            ),
            {"slug": f"variant-{_BODY}"},
            False,
        ),
        (
            Block,
            lambda: Block(
                owner_id=world.owner,
                slug="b-ok",
                name="n",
                block_kind="deterministic",
                contract=GOOD_CONTRACT,
                command=["git", "clone", hostile],
            ),
            {"command": ["git", "clone", hostile]},
            False,
        ),
        (
            Block,
            lambda: Block(
                owner_id=world.owner,
                slug="b-fine",
                name="n",
                block_kind="deterministic",
                contract=GOOD_CONTRACT,
                command=["make", f"x {hostile}"],
            ),
            {"command": ["make", f"x {hostile}"]},
            True,
        ),
        (
            Integration,
            lambda: Integration(
                owner_id=world.owner,
                slug="i-tok",
                name="n",
                kind="platform_mcp",
                transport={"kind": "stdio", "command": ["run", token]},
            ),
            {"transport": {"kind": "stdio", "command": ["run", token]}},
            False,
        ),
        (
            Integration,
            lambda: Integration(
                owner_id=world.owner,
                slug="i-good",
                name="n",
                kind="platform_mcp",
                transport=GOOD_TRANSPORT,
            ),
            {"transport": GOOD_TRANSPORT},
            True,
        ),
        (
            ModelDeployment,
            lambda: ModelDeployment(
                owner_id=world.owner,
                logical_model_id=world.model,
                position=3,
                provider="p",
                upstream_model="m",
                extra_body={"x": float("nan")},
            ),
            {
                "provider": "p",
                "upstream_model": "m",
                "extra_body": {"x": float("nan")},
            },
            False,
        ),
        (
            ModelDeployment,
            lambda: ModelDeployment(
                owner_id=world.owner,
                logical_model_id=world.model,
                position=4,
                provider="p",
                upstream_model="m",
                api_base="https://h/",
                query_params={"api-version": "1"},
            ),
            {
                "provider": "p",
                "upstream_model": "m",
                "api_base": "https://h/",
                "query_params": {"api-version": "1"},
            },
            True,
        ),
    ]
    engine = create_sync(world.env)
    try:
        for model, build, values, expected in cases:
            assert (_rejected(model, values) is None) is expected, values
            with Session(engine) as session:
                session.add(build())
                try:
                    session.commit()
                except RowValidationError:
                    accepted = False
                else:
                    accepted = True
            assert accepted is expected, values
    finally:
        engine.dispose()


def test_an_orm_write_stores_the_canonical_json(world: World) -> None:
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            integration = Integration(
                owner_id=world.owner,
                slug="canon",
                name="n",
                kind="platform_mcp",
                transport={"kind": "http", "url": "https://h/"},
            )
            deployment = ModelDeployment(
                owner_id=world.owner,
                logical_model_id=world.model,
                position=2,
                provider="p",
                upstream_model="m",
                api_base="https://h/",
                query_params={"a": "b"},
            )
            session.add_all([integration, deployment])
            session.commit()
            session.refresh(integration)
            session.refresh(deployment)
            assert integration.transport == {
                "kind": "http",
                "command": None,
                "url": "https://h/",
                "query_params": {},
            }
            assert deployment.query_params == {"a": "b"}
            assert deployment.extra_body == {}
    finally:
        engine.dispose()


def test_an_orm_update_of_one_json_column_still_validates_the_whole_row(
    world: World,
) -> None:
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            deployment = session.get(ModelDeployment, world.deployment)
            assert deployment is not None
            deployment.extra_body = {"api_key": "x"}
            with pytest.raises(RowValidationError):
                session.flush()
            session.rollback()
        with Session(engine) as session:
            deployment = session.get(ModelDeployment, world.deployment)
            assert deployment is not None
            session.expire(deployment)
            deployment.extra_body = {"fine": 1}
            session.commit()
        with Session(engine) as session:
            deployment = session.get(ModelDeployment, world.deployment)
            assert deployment is not None
            assert deployment.extra_body == {"fine": 1}
    finally:
        engine.dispose()


def test_an_orm_update_of_a_plain_column_validates_the_row_it_belongs_to(
    world: World,
) -> None:
    """``query_params`` need an ``api_base``, also when only that one is written."""
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            deployment = session.get(ModelDeployment, world.deployment)
            assert deployment is not None
            deployment.api_base = "https://h/"
            deployment.query_params = {"a": "b"}
            session.commit()
            deployment.api_base = None
            with pytest.raises(RowValidationError):
                session.flush()
            session.rollback()
            deployment.provider = "other"
            session.commit()
            assert deployment.query_params == {"a": "b"}
    finally:
        engine.dispose()


def test_an_orm_write_stores_the_canonical_form_of_an_equal_number(
    world: World,
) -> None:
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            session.add(
                ProjectIntegrationBinding(
                    owner_id=world.owner,
                    project_id=world.project,
                    name="tool",
                    integration_id=world.integration,
                    config={"settings": {"limit": 3.0}},
                )
            )
            session.commit()
    finally:
        engine.dispose()
    assert (
        scalar(
            world.env,
            "SELECT config #>> '{settings,limit}' FROM project_integration_bindings",
        )
        == "3"
    )


# --- Database counterparts of the contracts limits ---------------------------------------


def _agrees(
    label: str, database: bool, contracts: bool, expected: bool | None = None
) -> None:
    assert database == contracts, f"{label}: database={database}, contracts={contracts}"
    if expected is not None:
        assert database is expected, f"{label}: expected {expected}"


class Boundary:
    """A rolled-back transaction in which each candidate row is tried in a savepoint."""

    def __init__(self, connection: "psycopg.Connection[Any]", owner: str) -> None:
        self.connection = connection
        self.builder = Builder(connection, owner)
        self.owner = owner
        self.model = self.builder.model(slug="bm")
        self.agent = self.builder.agent(self.model, slug="ba")
        self.block = self.builder.block(slug="bb")
        self.workflow, self.node = self.builder.workflow(self.block, slug="bw")
        self.variant = self.builder.variant(slug="bv")
        self.profile = self.builder.profile(slug="bp")
        self.integration = self.builder.integration(slug="bi")
        self.area = self.builder.area(slug="bd")
        self.count = 0

    def accepts(self, action: Callable[[], object]) -> bool:
        try:
            with self.connection.transaction():
                action()
        except (psycopg.errors.IntegrityError, psycopg.errors.DataError):
            return False
        return True

    def unique(self, prefix: str = "x") -> str:
        self.count += 1
        return f"b{prefix}-{self.count}"


@contextmanager
def _boundary(env: Mapping[str, str], owner: str) -> Generator[Boundary]:
    with (
        connect(env, autocommit=False) as connection,
        connection.transaction(force_rollback=True),
    ):
        yield Boundary(connection, owner)


_BUNDLE_STAMPS = {
    "created_at": "2026-01-01T00:00:00.000000Z",
    "updated_at": "2026-01-01T00:00:00.000000Z",
    "version": 1,
}


def _bundle_area(**fields: object) -> object:
    return BundleDataArea.model_validate(
        {"owner": "alice", "slug": "s", "name": "n", **_BUNDLE_STAMPS, **fields}
    )


def _bundle_account(**fields: object) -> object:
    return BundleOutsideAccount.model_validate(
        {
            "owner": "alice",
            "slug": "s",
            "name": "n",
            "provider": "p",
            "kind": "bot",
            "represents": None,
            "area": "a",
            **_BUNDLE_STAMPS,
            **fields,
        }
    )


def test_text_limits_and_non_blank_rules_agree_with_contracts(world: World) -> None:
    def variant_def(**fields: object) -> object:
        return VariantDefinition.model_validate(
            {"slug": "s", "name": "n", "prompt_prefix": "p", **fields}
        )

    def profile_def(**fields: object) -> object:
        return InstructionProfileDefinition.model_validate(
            {"slug": "s", "name": "n", "category": "identity", "body": "b", **fields}
        )

    def block_def(**fields: object) -> object:
        return BlockDefinition.model_validate(
            {
                "slug": "s",
                "name": "n",
                "block_kind": "deterministic",
                "contract": GOOD_CONTRACT,
                "command": ["make"],
                **fields,
            }
        )

    def deployment(**fields: object) -> object:
        return ContractDeployment.model_validate(
            {"provider": "p", "upstream_model": "m", **fields}
        )

    specs: list[
        tuple[
            str,
            str,
            int | None,
            bool,
            Callable[[Boundary, str], object],
            Callable[[str], object],
        ]
    ] = []

    def add(
        table: str,
        column: str,
        limit: int | None,
        non_blank: bool,
        contract: Callable[[str], object],
        extra: Callable[[Boundary], dict[str, object]] = lambda _b: {},
    ) -> None:
        def database(b: Boundary, value: str) -> object:
            row = _row_for(b, table, extra(b))
            row[column] = value
            return _insert_row(b.connection, table, row)

        specs.append((table, column, limit, non_blank, database, contract))

    for table in CATALOGUE_DEFINITIONS:
        add(
            table,
            "name",
            256,
            True,
            lambda v: variant_def(name=v),
            _definition_extra(table),
        )
        add(
            table,
            "description",
            2048,
            False,
            lambda v: variant_def(description=v),
            _definition_extra(table),
        )
    add("data_areas", "name", 256, True, lambda v: _bundle_area(name=v))
    add(
        "outside_accounts",
        "name",
        256,
        True,
        lambda v: _bundle_account(name=v),
        _definition_extra("outside_accounts"),
    )
    add("model_deployments", "provider", 256, True, lambda v: deployment(provider=v))
    add(
        "model_deployments",
        "upstream_model",
        256,
        True,
        lambda v: deployment(upstream_model=v),
    )
    add(
        "instruction_profiles",
        "body",
        65536,
        True,
        lambda v: profile_def(body=v),
        _definition_extra("instruction_profiles"),
    )
    add(
        "variants",
        "prompt_prefix",
        65536,
        True,
        lambda v: variant_def(prompt_prefix=v),
        _definition_extra("variants"),
    )
    add(
        "blocks",
        "inline_script",
        65536,
        False,
        lambda v: block_def(inline_script=v),
        _definition_extra("blocks"),
    )
    add(
        "blocks",
        "override_instructions",
        65536,
        False,
        lambda v: block_def(override_instructions=v),
        _definition_extra("blocks"),
    )
    add(
        "blocks",
        "workspace_mode",
        256,
        False,
        lambda v: block_def(workspace_mode=v),
        _definition_extra("blocks"),
    )
    add(
        "workflow_edges",
        "condition",
        4096,
        False,
        lambda v: ContractEdge.model_validate(
            {"from": "a", "to": "b", "condition": condition_text(v)}
        ),
    )

    with _boundary(world.env, world.owner) as b:
        for table, column, limit, non_blank, database, contract in specs:
            for label, value, expected in text_cases(limit, non_blank=non_blank):
                _agrees(
                    f"{table}.{column} {label}",
                    b.accepts(
                        lambda database=database, value=value: database(b, value)
                    ),
                    contracts_accepts(
                        lambda contract=contract, value=value: contract(value)
                    ),
                    expected,
                )


def _definition_extra(table: str) -> Callable[[Boundary], dict[str, object]]:
    def extra(b: Boundary) -> dict[str, object]:
        extras: dict[str, dict[str, object]] = {
            "integrations": {"kind": "platform_mcp", "transport": GOOD_TRANSPORT},
            "instruction_profiles": {"category": "identity", "body": "b"},
            "variants": {"prompt_prefix": "p"},
            "outside_accounts": {
                "provider": PROVIDER,
                "kind": "bot",
                "area_id": b.area,
            },
            "agents": {
                "logical_model_id": b.model,
                "default_tool_scope": {"tools": []},
            },
            "blocks": {
                "block_kind": "deterministic",
                "contract": GOOD_CONTRACT,
                "command": ["make"],
            },
        }
        return extras.get(table, {})

    return extra


def _row_for(b: Boundary, table: str, extra: Mapping[str, object]) -> dict[str, object]:
    row: dict[str, object] = {
        "id": make_id(ids.prefix_for(table)),
        "owner_id": b.owner,
    }
    if table == "model_deployments":
        row.update(
            logical_model_id=b.model,
            position=b.count + 100,
            provider="p",
            upstream_model="m",
        )
        b.count += 1
    elif table == "workflow_edges":
        row.update(
            workflow_id=b.workflow,
            from_node_id=b.node,
            to_node_id=b.node,
            position=b.count + 100,
        )
        b.count += 1
    else:
        row.update(slug=b.unique(table[:3]), name="n")
    row.update(extra)
    return row


def test_command_limits_agree_with_contracts(world: World) -> None:
    def contract(command: object) -> object:
        return BlockDefinition.model_validate(
            {
                "slug": "s",
                "name": "n",
                "block_kind": "deterministic",
                "contract": GOOD_CONTRACT,
                "command": command,
            }
        )

    cases: list[tuple[str, object, bool]] = [
        ("zero elements", [], False),
        ("one element", ["make"], True),
        ("64 elements", ["x"] * 64, True),
        ("65 elements", ["x"] * 65, False),
        ("blank first", [" "], False),
        ("empty first", [""], False),
        ("tab first", ["\t", "x"], False),
        ("blank later", ["make", " "], True),
        ("empty later", ["make", ""], True),
        ("4096 ascii", ["make", "a" * 4096], True),
        ("4097 ascii", ["make", "a" * 4097], False),
        ("4096 multibyte", ["make", "é" * 4096], True),
        ("4097 multibyte", ["make", "é" * 4097], False),
        ("4096 first", ["a" * 4096], True),
        ("4097 first", ["a" * 4097], False),
        ("number element", ["make", 1], False),
        ("null element", ["make", None], False),
        ("nested element", ["make", ["x"]], False),
        ("object", {"a": 1}, False),
        ("string", "make", False),
        ("json null", None, False),
    ]
    with _boundary(world.env, world.owner) as b:
        for label, command, expected in cases:
            row = _row_for(b, "blocks", _definition_extra("blocks")(b))
            row["command"] = Jsonb(command)
            _agrees(
                f"command {label}",
                b.accepts(lambda row=row: _insert_row(b.connection, "blocks", row)),
                contracts_accepts(lambda command=command: contract(command)),
                expected,
            )


def test_repeats_agree_with_contracts(world: World) -> None:
    def twice(
        table: str, first: str, second: str, one: str, two: str, b: Boundary
    ) -> bool:
        row: dict[str, object] = {"owner_id": b.owner, first: one, second: two}
        if table == "agent_instruction_profiles":
            row.update(priority=1, position=0)
        if table == "block_integration_requirements":
            row["name"] = "a"
        _insert_row(b.connection, table, row)
        row2 = dict(row)
        if table == "agent_instruction_profiles":
            row2["position"] = 1
        return b.accepts(lambda: _insert_row(b.connection, table, row2))

    with _boundary(world.env, world.owner) as b:
        other_variant = b.builder.variant(slug="bv2")
        # A repeated variant, instruction profile and block integration.
        _agrees(
            "repeated variant",
            twice("agent_variants", "agent_id", "variant_id", b.agent, b.variant, b),
            contracts_accepts(
                lambda: AgentDefinition.model_validate(
                    {
                        "slug": "s",
                        "name": "n",
                        "logical_model": "m",
                        "default_tool_scope": {"tools": []},
                        "variants": ["a", "a"],
                    }
                )
            ),
            False,
        )
        _agrees(
            "repeated profile",
            twice(
                "agent_instruction_profiles",
                "agent_id",
                "instruction_profile_id",
                b.agent,
                b.profile,
                b,
            ),
            contracts_accepts(
                lambda: AgentDefinition.model_validate(
                    {
                        "slug": "s",
                        "name": "n",
                        "logical_model": "m",
                        "default_tool_scope": {"tools": []},
                        "instruction_profiles": [
                            {"profile": "a", "priority": 1},
                            {"profile": "a", "priority": 2},
                        ],
                    }
                )
            ),
            False,
        )
        _agrees(
            "repeated block integration",
            twice(
                "block_integration_requirements",
                "block_id",
                "integration_id",
                b.block,
                b.integration,
                b,
            ),
            contracts_accepts(
                lambda: BlockDefinition.model_validate(
                    {
                        "slug": "s",
                        "name": "n",
                        "block_kind": "deterministic",
                        "contract": GOOD_CONTRACT,
                        "command": ["make"],
                        "integrations": ["a", "a"],
                    }
                )
            ),
            False,
        )
        # Different items are accepted by both.
        _insert_row(
            b.connection,
            "agent_variants",
            {"owner_id": b.owner, "agent_id": b.agent, "variant_id": other_variant},
        )
        assert contracts_accepts(
            lambda: AgentDefinition.model_validate(
                {
                    "slug": "s",
                    "name": "n",
                    "logical_model": "m",
                    "default_tool_scope": {"tools": []},
                    "variants": ["a", "b"],
                    "instruction_profiles": [
                        {"profile": "a", "priority": 1},
                        {"profile": "b", "priority": 1},
                    ],
                }
            )
        )


def test_priority_bounds_agree_with_contracts(world: World) -> None:
    with _boundary(world.env, world.owner) as b:
        for value, expected in (
            (-(2**31), True),
            (2**31 - 1, True),
            (-(2**31) - 1, False),
            (2**31, False),
            (0, True),
        ):
            profile = b.builder.profile(slug=b.unique("pp"))
            _agrees(
                f"priority {value}",
                b.accepts(
                    lambda profile=profile, value=value: _insert_row(
                        b.connection,
                        "agent_instruction_profiles",
                        {
                            "owner_id": b.owner,
                            "agent_id": b.agent,
                            "instruction_profile_id": profile,
                            "priority": value,
                            "position": b.count + 10,
                        },
                    )
                ),
                contracts_accepts(
                    lambda value=value: AgentInstructionProfile.model_validate(
                        {"profile": "p", "priority": value}
                    )
                ),
                expected,
            )
            b.count += 1


URL_CASES: list[tuple[str, bool]] = [
    ("https://h/", True),
    ("https://h", True),
    ("https://a-b.example.com/v1/chat", True),
    ("https://h:1/", True),
    ("https://h:65535/", True),
    ("https://h:0/", False),
    ("https://h:01/", False),
    ("https://h:65536/", False),
    ("https://h:100000/", False),
    ("https://h/%3F", True),
    ('https://h/a[b]"$@~', True),
    ("https://h/a b", False),
    ("http://h/", False),
    ("HTTPS://h/", False),
    ("https://h./", False),
    ("https://10.0.0.1/", False),
    ("https://0x7f000001/", False),
    ("https://127.1/", False),
    ("https://foo.1/", False),
    ("https://foo.0x1f/", False),
    ("https://u@h/", False),
    ("https://u:p@h/", False),
    ("https://h/?a=b", False),
    ("https://h/#x", False),
    ("https://h/a\\b", False),
    ("https://h/é", False),
    ("https://h/a\x00", False),
    ("", False),
    ("h/", False),
    ("https://-h/", False),
    ("https://" + "a" * 64 + "/", False),
    ("https://" + "a" * 63 + "/", True),
]


def test_endpoint_urls_agree_with_contracts(world: World) -> None:
    with _boundary(world.env, world.owner) as b:
        for url, expected in URL_CASES:
            if "\x00" in url:
                # PostgreSQL text cannot hold NUL; contracts rejects it, so both refuse.
                assert not contracts_accepts(
                    lambda url=url: ContractDeployment.model_validate(
                        {"provider": "p", "upstream_model": "m", "api_base": url}
                    )
                )
                continue
            contracts_deployment = contracts_accepts(
                lambda url=url: ContractDeployment.model_validate(
                    {"provider": "p", "upstream_model": "m", "api_base": url}
                )
            )
            contracts_transport = contracts_accepts(
                lambda url=url: IntegrationTransport.model_validate(
                    {"kind": "http", "url": url}
                )
            )
            deployment_row = _row_for(b, "model_deployments", {"api_base": url})
            integration_row = _row_for(
                b,
                "integrations",
                {"kind": "platform_mcp", "transport": {"kind": "http", "url": url}},
            )
            _agrees(
                f"api_base {url!r}",
                b.accepts(
                    lambda row=deployment_row: _insert_row(
                        b.connection, "model_deployments", row
                    )
                ),
                contracts_deployment,
                expected,
            )
            _agrees(
                f"transport url {url!r}",
                b.accepts(
                    lambda row=integration_row: _insert_row(
                        b.connection, "integrations", row
                    )
                ),
                contracts_transport,
                expected,
            )


def test_a_stdio_transport_and_an_absent_url_pass_the_url_check(world: World) -> None:
    with _boundary(world.env, world.owner) as b:
        row = _row_for(
            b,
            "integrations",
            {"kind": "sandbox_mcp", "transport": {"kind": "stdio", "command": ["x"]}},
        )
        _insert_row(b.connection, "integrations", row)
        row = _row_for(b, "model_deployments", {"api_base": None})
        _insert_row(b.connection, "model_deployments", row)
        row = _row_for(
            b,
            "integrations",
            {
                "kind": "sandbox_mcp",
                "transport": {"kind": "stdio", "command": ["x"], "url": None},
            },
        )
        _insert_row(b.connection, "integrations", row)


SLUG_CASES: list[tuple[str, bool]] = [
    ("a", True),
    ("Bad", False),
    ("a" * 63, True),
    ("a" * 64, False),
    ("0a", True),
    ("-a", False),
    ("a_b", False),
    ("a b", False),
    ("", False),
    (f"agent-{_BODY}", False),
    (f"gh-{_BODY}", False),
    (f"cred-{_BODY}", False),
    ("agent-abc", True),
    ("my-project", True),
    (f"agent-{_BODY[:23]}", True),
    (f"agent-{_BODY}0", True),
    (f"agent-1{'a' * 23}", True),
    (f"nope-{_BODY}", True),
]


def _integration_with(**fields: object) -> object:
    return IntegrationDefinition.model_validate(
        {
            "slug": "s",
            "name": "n",
            "kind": "platform_mcp",
            "transport": GOOD_TRANSPORT,
            **fields,
        }
    )


def test_slugs_and_node_keys_agree_with_contracts_and_the_id_rule(
    world: World,
) -> None:
    slug = TypeAdapter(Slug)
    with _boundary(world.env, world.owner) as b:
        for value, expected in SLUG_CASES:
            contracts_slug = contracts_accepts(lambda v=value: slug.validate_python(v))
            contracts_node = contracts_accepts(
                lambda v=value: ContractNode.model_validate(
                    {"key": v, "kind": "block", "block": "b"}
                )
            )
            row = _row_for(b, "variants", {"prompt_prefix": "p"})
            row["slug"] = value
            _agrees(
                f"variants.slug {value!r}",
                b.accepts(lambda row=row: _insert_row(b.connection, "variants", row)),
                contracts_slug,
                expected,
            )
            for table, column, contract in (
                ("data_areas", "slug", _bundle_area),
                ("outside_accounts", "slug", _bundle_account),
                ("outside_accounts", "provider", _bundle_account),
                ("integrations", "provider", _integration_with),
            ):
                row = _row_for(b, table, _definition_extra(table)(b))
                row[column] = value
                _agrees(
                    f"{table}.{column} {value!r}",
                    b.accepts(
                        lambda table=table, row=row: _insert_row(
                            b.connection, table, row
                        )
                    ),
                    contracts_accepts(
                        lambda contract=contract, column=column, value=value: contract(
                            **{column: value}
                        )
                    ),
                    expected,
                )
            node_row: dict[str, object] = {
                "id": make_id("wnode"),
                "owner_id": b.owner,
                "workflow_id": b.workflow,
                "node_key": value,
                "node_kind": "block",
                "block_id": b.block,
            }
            _agrees(
                f"workflow_nodes.node_key {value!r}",
                b.accepts(
                    lambda row=node_row: _insert_row(
                        b.connection, "workflow_nodes", row
                    )
                ),
                contracts_node,
                expected,
            )
            assert (_rejected(Variant, {"slug": value}) is None) is expected, value


def _database_verdict_for_deployment_json(
    b: Boundary, fields: Mapping[str, object]
) -> bool:
    """The write path for values inside JSONB: ``validate_row``, then a Core insert."""
    row = _row_for(b, "model_deployments", {})
    row.update(fields)
    try:
        checked = validate_row(ModelDeployment, row)
    except RowValidationError:
        return False
    return b.accepts(lambda: _insert_row(b.connection, "model_deployments", checked))


def test_query_params_agree_with_contracts(world: World) -> None:
    def contract(**fields: object) -> object:
        return ContractDeployment.model_validate(
            {"provider": "p", "upstream_model": "m", **fields}
        )

    url = "https://h/"
    userinfo = "https://" + "u:p@h/"
    cases: list[tuple[str, dict[str, object], bool]] = [
        ("empty without api_base", {"query_params": {}}, True),
        ("set without api_base", {"query_params": {"a": "b"}}, False),
        ("set with api_base", {"api_base": url, "query_params": {"a": "b"}}, True),
        (
            "64 entries",
            {"api_base": url, "query_params": {f"p{i}": "v" for i in range(64)}},
            True,
        ),
        (
            "65 entries",
            {"api_base": url, "query_params": {f"p{i}": "v" for i in range(65)}},
            False,
        ),
        ("value 2048", {"api_base": url, "query_params": {"a": "v" * 2048}}, True),
        ("value 2049", {"api_base": url, "query_params": {"a": "v" * 2049}}, False),
        ("name 256", {"api_base": url, "query_params": {"n" * 256: "v"}}, True),
        ("name 257", {"api_base": url, "query_params": {"n" * 257: "v"}}, False),
        ("api_key", {"api_base": url, "query_params": {"api_key": "v"}}, False),
        ("key", {"api_base": url, "query_params": {"key": "v"}}, False),
        ("sig", {"api_base": url, "query_params": {"sig": "v"}}, False),
        ("code", {"api_base": url, "query_params": {"code": "v"}}, False),
        ("signature", {"api_base": url, "query_params": {"signature": "v"}}, False),
        (
            "subscription key header name",
            {"api_base": url, "query_params": {"Ocp-Apim-Subscription-Key": "v"}},
            False,
        ),
        ("x_sig", {"api_base": url, "query_params": {"x_sig": "v"}}, False),
        ("api-version", {"api_base": url, "query_params": {"api-version": "v"}}, True),
        ("blank name", {"api_base": url, "query_params": {" ": "v"}}, False),
        ("empty name", {"api_base": url, "query_params": {"": "v"}}, False),
        ("userinfo value", {"api_base": url, "query_params": {"a": userinfo}}, False),
        ("number value", {"api_base": url, "query_params": {"a": 1}}, False),
    ]
    with _boundary(world.env, world.owner) as b:
        for label, fields, expected in cases:
            _agrees(
                f"query_params {label}",
                _database_verdict_for_deployment_json(b, fields),
                contracts_accepts(lambda fields=fields: contract(**fields)),
                expected,
            )


def test_the_row_schema_is_the_only_gate_inside_the_deployment_json(
    world: World,
) -> None:
    """The database alone accepts what only ``validate_row`` can refuse."""
    with _boundary(world.env, world.owner) as b:
        row = _row_for(
            b,
            "model_deployments",
            {"api_base": "https://h/", "query_params": {"api_key": "x"}},
        )
        assert b.accepts(lambda: _insert_row(b.connection, "model_deployments", row))
        assert _rejected(ModelDeployment, {**row}) is not None


def test_tool_references_and_the_first_command_element_are_checked_on_write() -> None:
    for tools in ([""], ["read"], ["x/read"], ["x/read@0"], ["x/read@1", "x/read@1"]):
        assert _rejected(Agent, {"default_tool_scope": {"tools": tools}}) is not None
    assert _rejected(Agent, {"default_tool_scope": {"tools": []}}) is None
    accepted = {"default_tool_scope": {"tools": ["x/read@1", "platform/run_bash@1"]}}
    assert _rejected(Agent, accepted) is None
    for command in ([""], [" "], ["\t", "x"]):
        failure = _rejected(
            Integration, {"transport": {"kind": "stdio", "command": command}}
        )
        assert failure is not None
    assert (
        _rejected(Integration, {"transport": {"kind": "stdio", "command": ["x", " "]}})
        is None
    )


def test_nul_and_lone_surrogates_need_no_check_because_postgres_rejects_them(
    world: World,
) -> None:
    with _boundary(world.env, world.owner) as b:
        row = _row_for(b, "variants", {"prompt_prefix": "p"})
        row["description"] = "a\x00b"
        assert not b.accepts(lambda: _insert_row(b.connection, "variants", row))
    assert _rejected(Variant, {"description": "a\x00b"}) is None, (
        "the text rule leaves NUL to the contracts model and the database"
    )
    assert not contracts_accepts(
        lambda: VariantDefinition.model_validate(
            {"slug": "s", "name": "n", "prompt_prefix": "p", "description": "a\x00b"}
        )
    )
    assert not contracts_accepts(
        lambda: VariantDefinition.model_validate(
            {"slug": "s", "name": "n", "prompt_prefix": "p\ud800"}
        )
    )


def test_a_json_server_default_is_already_the_canonical_form(world: World) -> None:
    """A raw insert that omits a defaulted JSONB column stores what ``validate_row``
    would write, so export and re-import reproduce the same bytes."""
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        rows = {
            "projects": world.project,
            "model_deployments": world.deployment,
            "workflow_nodes": world.node,
        }
        for entity, definition in _entity_definitions(world).items():
            cls = BINDING_ENTITIES[entity]
            rows[cls.__tablename__] = builder.binding(entity, world.project, definition)
        run = make_id("run")
        _insert_row(
            connection,
            "runs",
            {
                "id": run,
                "owner_id": world.owner,
                "project_id": world.project,
                "temporal_workflow_id": f"wf-{run}",
                "temporal_run_id": f"tr-{run}",
            },
        )
        rows["run_events"] = make_id("event")
        _insert_row(
            connection,
            "run_events",
            {
                "id": rows["run_events"],
                "owner_id": world.owner,
                "project_id": world.project,
                "run_id": run,
                "seq": 1,
                "event_type": "step.started",
            },
        )
        rows["audit_events"] = make_id("audit")
        _insert_row(
            connection,
            "audit_events",
            {
                "id": rows["audit_events"],
                "owner_id": world.owner,
                "event_type": "e",
                "actor_kind": "system",
                "surface": "api",
            },
        )
        repo = make_id("repo")
        _insert_row(
            connection,
            "repo_bindings",
            {
                "id": repo,
                "owner_id": world.owner,
                "project_id": world.project,
                "slug": "canonical-repo",
                "clone_url": "https://example.test/r.git",
                "default_branch": "main",
                "position": 0,
            },
        )
        rows["stratum_calibration_state"] = make_id("stratum")
        _insert_row(
            connection,
            "stratum_calibration_state",
            {
                "id": rows["stratum_calibration_state"],
                "owner_id": world.owner,
                "project_id": world.project,
                "repo_binding_id": repo,
                "zone": "core",
                "change_stratum": "behavioral",
                "author_family": "agent-a",
                "alpha": 0.1,
                "n_min": 10,
            },
        )
    registered = registered_json_columns()
    models = {
        model
        for model in (
            *config_schemas._JSON_COLUMNS,
            *config_schemas._ROW_SCHEMAS,
        )
        if getattr(model, "__table__", None) is not None
        and model.__table__.metadata is Base.metadata
    }
    checked = 0
    for model in models:
        table = _table(model)
        for column in table.c:
            if (
                table.name,
                column.name,
            ) not in registered or column.server_default is None:
                continue
            assert table.name in rows, f"no raw row for {table.name}"
            stored = scalar(
                world.env,
                f"SELECT to_jsonb(t) FROM {table.name} AS t "
                f"WHERE id = '{rows[table.name]}'",
            )
            canonical = validate_row(model, stored)
            assert canonical[column.name] == stored[column.name], (
                table.name,
                column.name,
            )
            checked += 1
    expected = [
        (table.name, column.name)
        for table in Base.metadata.tables.values()
        for column in table.c
        if (table.name, column.name) in registered and column.server_default is not None
    ]
    assert checked == len(expected)
    # validation_pipeline, extra_body, query_params, parameter_overrides, 7 configs.
    assert checked >= 11


def test_a_parent_and_its_children_can_be_inserted_and_deleted_in_one_transaction(
    world: World,
) -> None:
    def model_round_trip(builder: Builder) -> None:
        model = builder.model(slug="short-lived", deployments=2)
        run_sql(
            builder.connection,
            "DELETE FROM model_deployments WHERE logical_model_id = %s",
            (model,),
        )
        run_sql(
            builder.connection, "DELETE FROM logical_models WHERE id = %s", (model,)
        )

    def workflow_round_trip(builder: Builder) -> None:
        workflow, _node = builder.workflow(world.block, slug="short-lived-flow")
        run_sql(
            builder.connection,
            "DELETE FROM workflow_nodes WHERE workflow_id = %s",
            (workflow,),
        )
        run_sql(builder.connection, "DELETE FROM workflows WHERE id = %s", (workflow,))

    assert _commit_error(world.env, model_round_trip, world.owner) is None
    assert _commit_error(world.env, workflow_round_trip, world.owner) is None
    for table, slug in (
        ("logical_models", "short-lived"),
        ("workflows", "short-lived-flow"),
    ):
        assert (
            scalar(world.env, f"SELECT count(*) FROM {table} WHERE slug = '{slug}'")
            == 0
        )


def test_a_definition_cannot_override_itself(world: World) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        local = builder.variant(slug="local", name="same")
        shared = builder.variant(slug="shared", name="same", is_global=True)
    for identifier in (local, shared):
        error = error_of_sql(
            world.env,
            "UPDATE variants SET overrides_id = id WHERE id = %s",
            (identifier,),
        )
        assert error.sqlstate in {"P0001", "23514"}
    # Clearing the global flag and pointing at itself in one statement: the target
    # row still reads as global, so only the CHECK refuses it.
    error = error_of_sql(
        world.env,
        "UPDATE variants SET is_global = false, overrides_id = id WHERE id = %s",
        (shared,),
    )
    assert isinstance(error, psycopg.errors.CheckViolation)
    assert error.diag.constraint_name == "ck_variants_override_not_self"
    own_id = make_id("variant")
    error = error_of_sql(
        world.env,
        "INSERT INTO variants (id, owner_id, slug, name, prompt_prefix, overrides_id)"
        " VALUES (%s, %s, 'selfish', 'n', 'p', %s)",
        (own_id, world.owner, own_id),
    )
    assert error.sqlstate in {"P0001", "23514"}
    # The CHECK itself, with the override triggers out of the way.
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, "ALTER TABLE variants DISABLE TRIGGER USER")
        with pytest.raises(psycopg.errors.CheckViolation) as caught:
            run_sql(
                connection,
                "UPDATE variants SET overrides_id = id WHERE id = %s",
                (local,),
            )
        assert caught.value.diag.constraint_name == "ck_variants_override_not_self"
    for name in CATALOGUE_DEFINITIONS:
        assert (
            scalar(
                world.env,
                "SELECT count(*) FROM pg_constraint "
                f"WHERE conname = 'ck_{name}_override_not_self'",
            )
            == 1
        )


def test_an_existing_definition_cannot_become_a_second_override_in_a_project(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="d1", name="same", overrides_id=target)
        plain = builder.variant(slug="d2", name="same")
        builder.binding("variants", world.project, first)
        builder.binding("variants", world.project, plain)
        builder.binding("variants", world.other_project, plain)
    error = error_of_sql(
        world.env,
        "UPDATE variants SET overrides_id = %s WHERE id = %s",
        (target, plain),
    )
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)
    # Without the clash, the same update is accepted.
    with connect(world.env) as connection:
        run_sql(
            connection,
            "DELETE FROM project_variant_bindings WHERE variant_id = %s"
            " AND project_id = %s",
            (first, world.project),
        )
        run_sql(
            connection,
            "UPDATE variants SET overrides_id = %s WHERE id = %s",
            (target, plain),
        )


def test_binding_a_definition_that_is_being_retargeted_waits_and_is_refused(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="d1", name="same", overrides_id=target)
        second = builder.variant(slug="d2", name="same")
        builder.binding("variants", world.project, first)
    error = race(
        world.env,
        lambda holder: run_sql(
            holder,
            "UPDATE variants SET overrides_id = %s WHERE id = %s",
            (target, second),
        ),
        lambda other: Builder(other, world.owner).binding(
            "variants", world.project, second
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)
    assert (
        scalar(
            world.env,
            "SELECT count(*) FROM project_variant_bindings "
            f"WHERE variant_id = '{second}'",
        )
        == 0
    )


def test_retargeting_a_definition_that_is_being_bound_waits_and_is_refused(
    world: World,
) -> None:
    """The retarget locks its own row ``FOR UPDATE``, which waits for the binder's
    ``KEY SHARE`` on it; without that lock the retarget would not wait at all."""
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="d1", name="same", overrides_id=target)
        second = builder.variant(slug="d2", name="same")
        builder.binding("variants", world.project, first)
    error = race(
        world.env,
        lambda holder: Builder(holder, world.owner).binding(
            "variants", world.project, second
        ),
        lambda other: run_sql(
            other,
            "UPDATE variants SET overrides_id = %s WHERE id = %s",
            (target, second),
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)
    assert (
        scalar(
            world.env,
            f"SELECT overrides_id FROM variants WHERE id = '{second}'",
        )
        is None
    )


def test_two_overrides_of_one_global_bound_at_once_into_one_project_cannot_both_win(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="d1", name="same", overrides_id=target)
        second = builder.variant(slug="d2", name="same", overrides_id=target)
    error = race(
        world.env,
        lambda holder: Builder(holder, world.owner).binding(
            "variants", world.project, first
        ),
        lambda other: Builder(other, world.owner).binding(
            "variants", world.project, second
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            world.env,
            "SELECT count(*) FROM project_variant_bindings "
            f"WHERE project_id = '{world.project}'",
        )
        == 1
    )


def _tool_with_two_overrides(world: World) -> tuple[str, str, str]:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.integration(slug="g", name="same", is_global=True)
        first = builder.integration(slug="d1", name="same", overrides_id=target)
        second = builder.integration(slug="d2", name="same", overrides_id=target)
    return target, first, second


@pytest.mark.parametrize("reverse", [False, True])
def test_a_tool_bound_twice_keeps_the_single_override_rule(
    world: World, reverse: bool
) -> None:
    target, *overrides = _tool_with_two_overrides(world)
    if reverse:
        overrides.reverse()
    bound, other = overrides
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        for name, definition in (("a", target), ("b", bound), ("c", bound)):
            builder.binding("integrations", world.project, definition, name=name)
    error = _commit_error(
        world.env,
        lambda b: b.binding("integrations", world.project, other, name="d"),
        world.owner,
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)
    # Moving one of the two bindings leaves the other in the way.
    error = error_of_sql(
        world.env,
        "UPDATE project_integration_bindings SET integration_id = %s WHERE name = 'b'",
        (other,),
    )
    assert error.sqlstate == "P0001"


def test_two_named_overrides_of_one_tool_bound_at_once_cannot_both_win(
    world: World,
) -> None:
    _, first, second = _tool_with_two_overrides(world)
    error = race(
        world.env,
        lambda holder: Builder(holder, world.owner).binding(
            "integrations", world.project, first, name="a"
        ),
        lambda other: Builder(other, world.owner).binding(
            "integrations", world.project, second, name="b"
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert scalar(world.env, "SELECT name FROM project_integration_bindings") == "a"


def test_two_definitions_retargeted_at_once_in_one_project_cannot_both_win(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="d1", name="same")
        second = builder.variant(slug="d2", name="same")
        builder.binding("variants", world.project, first)
        builder.binding("variants", world.project, second)
    error = race(
        world.env,
        lambda holder: run_sql(
            holder,
            "UPDATE variants SET overrides_id = %s WHERE id = %s",
            (target, first),
        ),
        lambda other: run_sql(
            other,
            "UPDATE variants SET overrides_id = %s WHERE id = %s",
            (target, second),
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM variants WHERE overrides_id = '{target}'",
        )
        == 1
    )


def test_an_override_arriving_during_an_uncommitted_rename_is_refused(
    world: World,
) -> None:
    with _transaction(world.env) as connection:
        target = Builder(connection, world.owner).variant(
            slug="g", name="same", is_global=True
        )
    error = race(
        world.env,
        lambda holder: run_sql(
            holder, "UPDATE variants SET name = 'renamed' WHERE id = %s", (target,)
        ),
        lambda other: Builder(other, world.owner).variant(
            slug="o", name="same", overrides_id=target
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert scalar(world.env, "SELECT count(*) FROM variants WHERE slug = 'o'") == 0


def test_an_override_does_not_block_ordinary_references_to_its_target(
    world: World,
) -> None:
    """The target is locked without ``FOR UPDATE``, so a foreign key reference to
    it (``FOR KEY SHARE``) goes ahead while an override insert is uncommitted."""
    with _transaction(world.env) as connection:
        target = Builder(connection, world.owner).integration(
            slug="g", name="same", is_global=True
        )
    with connect(world.env, autocommit=False) as holder:
        Builder(holder, world.owner).integration(
            slug="o", name="same", overrides_id=target
        )
        with connect(world.env) as other:
            run_sql(other, "SET lock_timeout = '3s'")
            run_sql(
                other,
                _REQUIRE + "VALUES (%s, 'tool', %s, %s)",
                (world.block, target, world.owner),
            )
        holder.commit()


def test_binders_of_one_global_in_two_projects_do_not_deadlock(world: World) -> None:
    """Each transaction binds the global itself, then an override of it.

    Share locks on the global that each held would make the second step an upgrade
    that neither can take; the weaker locks serialize the two steps instead.
    """
    with _transaction(world.env) as connection:
        builder = Builder(connection, world.owner)
        target = builder.variant(slug="g", name="same", is_global=True)
        first = builder.variant(slug="d1", name="same", overrides_id=target)
        second = builder.variant(slug="d2", name="same", overrides_id=target)
    errors: list[psycopg.Error] = []
    barrier = threading.Barrier(2)

    def bind(project: str, override: str) -> None:
        with connect(world.env, autocommit=False) as connection:
            try:
                run_sql(connection, "SET lock_timeout = '30s'")
                builder = Builder(connection, world.owner)
                builder.binding("variants", project, target)
                barrier.wait(timeout=20)
                builder.binding("variants", project, override)
                connection.commit()
            except psycopg.Error as error:
                errors.append(error)

    threads = [
        threading.Thread(target=bind, args=(world.project, first)),
        threading.Thread(target=bind, args=(world.other_project, second)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
        assert not thread.is_alive()
    assert errors == []
    assert scalar(world.env, "SELECT count(*) FROM project_variant_bindings") == 4


def _top_level_alternation(pattern: str) -> bool:
    depth = 0
    in_class = False
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            index += 1
            # A leading ``]`` or ``^]`` is a literal member of the class.
            if pattern[index : index + 1] == "^":
                index += 1
            if pattern[index : index + 1] == "]":
                index += 1
            continue
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            return True
        index += 1
    return False


def test_the_endpoint_patterns_have_no_top_level_alternation() -> None:
    """The CHECK wraps each pattern in ``^...$`` and ``^...`` without a group, which
    is only equivalent to the contracts full match while this holds."""
    from contracts.definitions import ENDPOINT_IP_HOST_PATTERN, ENDPOINT_URL_PATTERN

    assert not _top_level_alternation(ENDPOINT_URL_PATTERN)
    assert not _top_level_alternation(ENDPOINT_IP_HOST_PATTERN)
    assert _top_level_alternation("a|b")
    assert not _top_level_alternation("(a|b)c[|]")


def test_the_catalogue_module_exposes_its_models() -> None:
    for name in (
        "Integration",
        "Credential",
        "LogicalModel",
        "ModelDeployment",
        "InstructionProfile",
        "Variant",
        "Agent",
        "AgentInstructionProfile",
        "AgentVariant",
        "Block",
        "BlockIntegrationRequirement",
        "Workflow",
        "WorkflowNode",
        "WorkflowEdge",
    ):
        assert hasattr(catalogue, name)

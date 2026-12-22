"""OpenAPPA policies and batteries: definitions, revision chains, bindings.

The definitions are catalogue definitions, so the override rule and the binding
rules of the catalogue apply to them; the tests here run those rules against the
two new tables and cover what is new: the policy layers, the append-only revision
chains with their sequential numbers and one-time publish stamp, and the views
that name the current revision.
"""

import hashlib
import importlib
import re
import threading
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _migration_support import DbEnv, RecordingOp, connect, run_sql, scalar
from psycopg.types.json import Jsonb
from schema_asserts import (
    assert_append_only,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_no_secret_columns,
    assert_owner_scoped,
    assert_unique,
)
from sqlalchemy import Table

import agent_director_db.models  # noqa: F401
from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.ids import make_id
from agent_director_db.migrations import helpers
from agent_director_db.models import bindings, policy
from agent_director_db.models.bindings import (
    BINDING_ENTITIES,
    ProjectOpenappaBatteryBinding,
    ProjectOpenappaPolicyBinding,
)
from agent_director_db.models.catalogue import CatalogueDefinition
from agent_director_db.models.config_schemas import RowValidationError, validate_row
from agent_director_db.models.policy import (
    OpenappaBattery,
    OpenappaBatteryRevision,
    OpenappaPolicy,
    OpenappaPolicyRevision,
)

DEFINITIONS = ("openappa_policies", "openappa_batteries")
NEW_BINDING_TABLES = (
    "project_openappa_policy_bindings",
    "project_openappa_battery_bindings",
)
SOURCE = 'title = "base"\n'


@dataclass(frozen=True)
class Kind:
    """One definition table and its revision chain."""

    definition: str
    revisions: str
    parent_column: str
    view: str
    model: type


KINDS = (
    Kind(
        "openappa_policies",
        "openappa_policy_revisions",
        "policy_id",
        "openappa_policy_current_revisions",
        OpenappaPolicyRevision,
    ),
    Kind(
        "openappa_batteries",
        "openappa_battery_revisions",
        "battery_id",
        "openappa_battery_current_revisions",
        OpenappaBatteryRevision,
    ),
)


def _meta(name: str) -> Table:
    return Base.metadata.tables[name]


def _sha(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def _adapt(value: object) -> object:
    return Jsonb(value) if isinstance(value, (dict, list)) else value


def _put(
    connection: "psycopg.Connection[Any]", table: str, row: Mapping[str, object]
) -> str:
    columns = ", ".join(f'"{column}"' for column in row)
    marks = ", ".join(["%s"] * len(row))
    run_sql(
        connection,
        f'INSERT INTO public."{table}" ({columns}) VALUES ({marks})',
        [_adapt(value) for value in row.values()],
    )
    return str(row.get("id", ""))


def _put_many(
    connection: "psycopg.Connection[Any]",
    table: str,
    rows: Sequence[Mapping[str, object]],
) -> None:
    """Insert every row in one statement; the rows share their columns."""
    columns = ", ".join(f'"{column}"' for column in rows[0])
    group = "(" + ", ".join(["%s"] * len(rows[0])) + ")"
    params = [_adapt(value) for row in rows for value in row.values()]
    run_sql(
        connection,
        f'INSERT INTO public."{table}" ({columns}) VALUES '
        + ", ".join([group] * len(rows)),
        params,
    )


@contextmanager
def _transaction(env: Mapping[str, str]) -> Generator["psycopg.Connection[Any]"]:
    """A connection whose transaction commits on a clean exit."""
    with connect(env, autocommit=False) as connection:
        yield connection
        connection.commit()


def _definition(
    connection: "psycopg.Connection[Any]",
    owner: str,
    entity: str,
    slug: str,
    *,
    name: str = "same",
    is_global: bool = False,
    overrides_id: str | None = None,
    **extra: object,
) -> str:
    """Insert a policy or a battery; a global policy is the global base."""
    row: dict[str, object] = {
        "id": make_id(ids.prefix_for(entity)),
        "owner_id": owner,
        "slug": slug,
        "name": name,
        "is_global": is_global,
        "overrides_id": overrides_id,
    }
    if entity == "openappa_policies":
        row["layer"] = "global_base" if is_global else "project_override"
    row.update(extra)
    return _put(connection, entity, row)


def _bind(
    connection: "psycopg.Connection[Any]",
    owner: str,
    entity: str,
    project: str,
    definition: str,
) -> str:
    table = BINDING_ENTITIES[entity].__tablename__
    return _put(
        connection,
        table,
        {
            "id": make_id("binding"),
            "owner_id": owner,
            "project_id": project,
            bindings.entity_column(table): definition,
        },
    )


def _revision_row(
    kind: Kind,
    owner: str,
    parent: str,
    number: int,
    source: str = SOURCE,
    **extra: object,
) -> dict[str, object]:
    row: dict[str, object] = {
        "id": make_id(ids.prefix_for(kind.revisions)),
        "owner_id": owner,
        kind.parent_column: parent,
        "revision": number,
        "toml_source": source,
        "toml_sha256": _sha(source),
    }
    row.update(extra)
    return row


def _revise(
    connection: "psycopg.Connection[Any]",
    kind: Kind,
    owner: str,
    parent: str,
    number: int,
    source: str = SOURCE,
    **extra: object,
) -> str:
    return _put(
        connection,
        kind.revisions,
        _revision_row(kind, owner, parent, number, source, **extra),
    )


@dataclass
class World:
    env: Mapping[str, str]
    app: Mapping[str, str]
    owner: str
    other_owner: str
    publisher: str
    project: str
    other_project: str
    foreign_project: str
    agent: str
    integration: str
    foreign_agent: str
    foreign_integration: str


def _user(env: Mapping[str, str], login: str) -> str:
    identifier = make_id("user")
    with connect(env) as connection:
        run_sql(
            connection,
            "INSERT INTO users (id, login, display_name) VALUES (%s, %s, %s)",
            (identifier, login, login),
        )
    return identifier


def _agent_and_integration(
    connection: "psycopg.Connection[Any]", owner: str, tag: str
) -> tuple[str, str]:
    model = _put(
        connection,
        "logical_models",
        {
            "id": make_id("model"),
            "owner_id": owner,
            "slug": f"model-{tag}",
            "name": "n",
        },
    )
    _put(
        connection,
        "model_deployments",
        {
            "id": make_id("deploy"),
            "owner_id": owner,
            "logical_model_id": model,
            "position": 0,
            "provider": "p",
            "upstream_model": "m",
        },
    )
    agent = _put(
        connection,
        "agents",
        {
            "id": make_id("agent"),
            "owner_id": owner,
            "slug": f"agent-{tag}",
            "name": "n",
            "logical_model_id": model,
            "default_tool_scope": {"tools": []},
        },
    )
    integration = _put(
        connection,
        "integrations",
        {
            "id": make_id("integ"),
            "owner_id": owner,
            "slug": f"integ-{tag}",
            "name": "n",
            "kind": "platform_mcp",
            "transport": {"kind": "http", "url": "https://h/"},
        },
    )
    return agent, integration


@pytest.fixture
def world(migrated_db: DbEnv) -> World:
    owner = _user(migrated_db.owner, "alice")
    other = _user(migrated_db.owner, "bob")
    publisher = _user(migrated_db.owner, "carol")
    with _transaction(migrated_db.owner) as connection:
        projects = []
        for who, slug in ((owner, "alpha"), (owner, "beta"), (other, "gamma")):
            projects.append(
                _put(
                    connection,
                    "projects",
                    {
                        "id": make_id("project"),
                        "owner_id": who,
                        "slug": slug,
                        "name": slug,
                    },
                )
            )
        agent, integration = _agent_and_integration(connection, owner, "own")
        foreign_agent, foreign_integration = _agent_and_integration(
            connection, other, "foreign"
        )
    return World(
        migrated_db.owner,
        migrated_db.app,
        owner,
        other,
        publisher,
        projects[0],
        projects[1],
        projects[2],
        agent,
        integration,
        foreign_agent,
        foreign_integration,
    )


def _error(
    env: Mapping[str, str], action: Callable[["psycopg.Connection[Any]"], object]
) -> psycopg.Error:
    with connect(env) as connection, pytest.raises(psycopg.Error) as caught:
        action(connection)
    return caught.value


def _race(
    env: Mapping[str, str],
    hold: Callable[["psycopg.Connection[Any]"], object],
    blocked: Callable[["psycopg.Connection[Any]"], object],
) -> psycopg.Error | None:
    """Run ``blocked`` while ``hold``'s transaction is open, then commit ``hold``.

    ``blocked`` must wait for a lock held by the holder's backend: the test polls
    ``pg_blocking_pids`` until it names the holder, and fails if it never does.
    Returns the error ``blocked`` ended with, if any.
    """
    outcome: dict[str, psycopg.Error] = {}
    blocked_pid: list[int] = []

    def run() -> None:
        with connect(env) as other:
            run_sql(other, "SET lock_timeout = '30s'")
            blocked_pid.append(other.info.backend_pid)
            try:
                blocked(other)
            except psycopg.Error as error:
                outcome["error"] = error

    with connect(env, autocommit=False) as holder:
        hold(holder)
        holder_pid = holder.info.backend_pid
        thread = threading.Thread(target=run)
        thread.start()
        deadline = time.monotonic() + 20
        waiting = False
        while time.monotonic() < deadline and not waiting:
            if blocked_pid:
                waiting = bool(
                    scalar(
                        env,
                        f"SELECT {holder_pid} = ANY (pg_blocking_pids({blocked_pid[0]}))",
                    )
                )
            time.sleep(0.05)
        assert waiting, "the second statement was not blocked by the first"
        holder.commit()
        thread.join(30)
        assert not thread.is_alive()
    return outcome.get("error")


def _constraint(error: psycopg.Error) -> str | None:
    return error.diag.constraint_name


def _new_parent(world: World, kind: Kind, slug: str) -> str:
    with _transaction(world.env) as connection:
        return _definition(connection, world.owner, kind.definition, slug)


def _revision_numbers(env: Mapping[str, str], kind: Kind, parent: str) -> list[int]:
    with connect(env) as connection:
        rows = run_sql(
            connection,
            f"SELECT revision FROM {kind.revisions} WHERE {kind.parent_column} = %s"
            " ORDER BY revision",
            (parent,),
        ).fetchall()
    return [row[0] for row in rows]


# --- Enum and registry ---------------------------------------------------------------


def test_the_policy_layers_are_exactly_the_listed_values(migrated_db: DbEnv) -> None:
    assert [str(member.value) for member in enums.PolicyLayer] == [
        "global_base",
        "project_override",
        "agent_override",
    ]
    assert_enum_matches_check(
        migrated_db.owner, "openappa_policies", "layer", enums.PolicyLayer
    )


def test_the_two_binding_classes_join_the_registry() -> None:
    for entity, cls in (
        ("openappa_policies", ProjectOpenappaPolicyBinding),
        ("openappa_batteries", ProjectOpenappaBatteryBinding),
    ):
        assert BINDING_ENTITIES[entity] is cls
        assert getattr(bindings, cls.__name__) is cls
        assert cls.__binding_entity__ == entity
        assert bindings.entity_column(cls.__tablename__) == (
            "openappa_policy_id"
            if entity == "openappa_policies"
            else "openappa_battery_id"
        )
    assert {cls.__tablename__ for cls in BINDING_ENTITIES.values()} >= set(
        NEW_BINDING_TABLES
    )
    assert set(NEW_BINDING_TABLES) <= set(Base.metadata.tables)


def test_the_models_are_exposed_and_registered() -> None:
    for name in (
        "OpenappaPolicy",
        "OpenappaBattery",
        "OpenappaPolicyRevision",
        "OpenappaBatteryRevision",
    ):
        assert isinstance(getattr(policy, name), type)
    registered = {
        OpenappaPolicy: "openappa_policies",
        OpenappaBattery: "openappa_batteries",
        OpenappaPolicyRevision: "openappa_policy_revisions",
        OpenappaBatteryRevision: "openappa_battery_revisions",
    }
    for model, table in registered.items():
        assert model.__tablename__ == table
        assert table in Base.metadata.tables
    assert issubclass(OpenappaPolicy, CatalogueDefinition)
    assert issubclass(OpenappaBattery, CatalogueDefinition)


def test_every_new_table_has_its_registry_prefix_check() -> None:
    expected = {
        "openappa_policies": "policy",
        "openappa_policy_revisions": "polrev",
        "openappa_batteries": "battery",
        "openappa_battery_revisions": "batrev",
        **dict.fromkeys(NEW_BINDING_TABLES, "binding"),
    }
    for name, prefix in expected.items():
        assert ids.prefix_for(name) == prefix
        assert_id_format(_meta(name))


def test_owner_scoping_and_composite_foreign_keys() -> None:
    for name in (
        *DEFINITIONS,
        *(kind.revisions for kind in KINDS),
        *NEW_BINDING_TABLES,
    ):
        assert_owner_scoped(_meta(name))
        assert_unique(_meta(name), ("owner_id", "id"))
    for name in DEFINITIONS:
        assert_composite_fk(
            _meta(name), ("owner_id", "overrides_id"), name, ("owner_id", "id")
        )
        assert_unique(_meta(name), ("owner_id", "slug"))
    assert_composite_fk(
        _meta("openappa_policies"),
        ("owner_id", "agent_id"),
        "agents",
        ("owner_id", "id"),
    )
    assert_composite_fk(
        _meta("openappa_batteries"),
        ("owner_id", "integration_id"),
        "integrations",
        ("owner_id", "id"),
    )
    for kind in KINDS:
        table = _meta(kind.revisions)
        assert_composite_fk(
            table,
            ("owner_id", kind.parent_column),
            kind.definition,
            ("owner_id", "id"),
        )
        assert_composite_fk(
            table, ("published_by_user_id",), "users", ("id",), ondelete="RESTRICT"
        )
        assert_unique(table, (kind.parent_column, "revision"))
        assert "updated_at" not in table.c
        assert "version" not in table.c
    for name, definition in zip(
        NEW_BINDING_TABLES, ("openappa_policies", "openappa_batteries"), strict=True
    ):
        column = bindings.entity_column(name)
        assert_composite_fk(
            _meta(name), ("owner_id", column), definition, ("owner_id", "id")
        )
        assert_composite_fk(
            _meta(name), ("owner_id", "project_id"), "projects", ("owner_id", "id")
        )
        assert_unique(_meta(name), ("project_id", column))


def test_no_column_can_hold_a_secret() -> None:
    assert_no_secret_columns(Base.metadata)


def test_the_new_tables_carry_no_json_column() -> None:
    from sqlalchemy.dialects.postgresql import JSONB

    for name in (*DEFINITIONS, *(kind.revisions for kind in KINDS)):
        assert not [c for c in _meta(name).c if isinstance(c.type, JSONB)], name
    for name in NEW_BINDING_TABLES:
        assert [c.name for c in _meta(name).c if isinstance(c.type, JSONB)] == [
            "config"
        ]


def test_every_binding_entity_has_the_override_and_single_override_triggers(
    migrated_db: DbEnv,
) -> None:
    """Derived from the registry, so a later entity is covered without an edit."""
    assert set(DEFINITIONS) <= set(BINDING_ENTITIES)
    for entity, cls in BINDING_ENTITIES.items():
        table = cls.__tablename__
        expected = (
            (entity, f"{entity}_override_target"),
            (entity, f"{entity}_override_pinned"),
            (table, f"{table}_single_override"),
        )
        for relation, trigger in expected:
            assert (
                scalar(
                    migrated_db.owner,
                    "SELECT count(*) FROM pg_trigger t JOIN pg_class c"
                    f" ON c.oid = t.tgrelid WHERE c.relname = '{relation}'"
                    f" AND t.tgname = '{trigger}'",
                )
                == 1
            ), (relation, trigger)


def test_binding_config_of_the_new_tables_accepts_only_an_empty_object() -> None:
    for cls in (ProjectOpenappaPolicyBinding, ProjectOpenappaBatteryBinding):
        assert validate_row(cls, {"config": {}})["config"] == {}
        refused: list[dict[str, object]] = [{"token": "x"}, {"settings": {}}]
        for config in refused:
            with pytest.raises(RowValidationError):
                validate_row(cls, {"config": config})


# --- Definitions -----------------------------------------------------------------------


def test_the_layer_rules_of_a_policy(world: World) -> None:
    def insert(**columns: Any) -> Callable[["psycopg.Connection[Any]"], object]:
        slug = f"p-{make_id('policy')[-8:]}"
        return lambda c: _definition(
            c, world.owner, "openappa_policies", slug, **columns
        )

    cases: list[tuple[dict[str, object], str]] = [
        ({"layer": "agent_override"}, "ck_openappa_policies_agent_iff_agent_override"),
        (
            {"layer": "project_override", "agent_id": world.agent},
            "ck_openappa_policies_agent_iff_agent_override",
        ),
        (
            {"layer": "global_base", "is_global": False},
            "ck_openappa_policies_global_iff_global_base",
        ),
        (
            {"layer": "project_override", "is_global": True},
            "ck_openappa_policies_global_iff_global_base",
        ),
        (
            {"layer": "agent_override", "agent_id": world.agent, "is_global": True},
            "ck_openappa_policies_global_iff_global_base",
        ),
        ({"layer": "other"}, "ck_openappa_policies_layer_values"),
    ]
    for columns, constraint in cases:
        error = _error(world.env, insert(**columns))
        assert isinstance(error, psycopg.errors.CheckViolation), columns
        assert _constraint(error) == constraint, columns
    with _transaction(world.env) as connection:
        for columns in (
            {"layer": "global_base", "is_global": True},
            {"layer": "project_override"},
            {"layer": "agent_override", "agent_id": world.agent},
        ):
            insert(**columns)(connection)


def test_a_policy_agent_and_a_battery_integration_must_belong_to_the_owner(
    world: World,
) -> None:
    error = _error(
        world.env,
        lambda c: _definition(
            c,
            world.owner,
            "openappa_policies",
            "foreign-agent",
            layer="agent_override",
            agent_id=world.foreign_agent,
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    error = _error(
        world.env,
        lambda c: _definition(
            c,
            world.owner,
            "openappa_batteries",
            "foreign-integration",
            integration_id=world.foreign_integration,
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    with _transaction(world.env) as connection:
        _definition(
            connection,
            world.owner,
            "openappa_batteries",
            "own-integration",
            integration_id=world.integration,
        )


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_an_override_needs_a_global_target_of_the_same_name(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        shared = _definition(connection, world.owner, entity, "g", is_global=True)
        local = _definition(connection, world.owner, entity, "l")
        other = _definition(
            connection, world.owner, entity, "n", name="other", is_global=True
        )
    for slug, name, target in (
        ("o1", "same", local),
        ("o2", "same", other),
        ("o3", "same", make_id(ids.prefix_for(entity))),
    ):
        error = _error(
            world.env,
            lambda c, s=slug, n=name, t=target: _definition(
                c, world.owner, entity, s, name=n, overrides_id=t
            ),
        )
        assert error.sqlstate == "P0001", slug
    with _transaction(world.env) as connection:
        _definition(connection, world.owner, entity, "o4", overrides_id=shared)
    # An overridden definition cannot change its name or its global flag.
    for statement in (
        f"UPDATE {entity} SET name = 'renamed' WHERE id = %s",
        f"UPDATE {entity} SET is_global = false WHERE id = %s",
    ):
        error = _error(world.env, lambda c, s=statement: run_sql(c, s, (shared,)))
        assert error.sqlstate == "P0001", statement


def test_a_global_policy_cannot_override(world: World) -> None:
    with _transaction(world.env) as connection:
        target = _definition(
            connection, world.owner, "openappa_policies", "g", is_global=True
        )
    error = _error(
        world.env,
        lambda c: _definition(
            c,
            world.owner,
            "openappa_policies",
            "o",
            is_global=True,
            overrides_id=target,
        ),
    )
    assert isinstance(error, psycopg.errors.CheckViolation)
    assert _constraint(error) == "ck_openappa_policies_override_not_global"


def test_a_policy_override_cannot_target_another_owners_policy(world: World) -> None:
    with _transaction(world.env) as connection:
        foreign = _definition(
            connection, world.other_owner, "openappa_policies", "g", is_global=True
        )
    error = _error(
        world.env,
        lambda c: _definition(
            c, world.owner, "openappa_policies", "o", overrides_id=foreign
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_a_slug_is_unique_per_owner_and_never_id_shaped(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        _definition(connection, world.owner, entity, "taken")
        _definition(connection, world.other_owner, entity, "taken")
    error = _error(
        world.env, lambda c: _definition(c, world.owner, entity, "taken", name="again")
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert _constraint(error) == f"uq_{entity}_owner_id_slug"
    id_shaped = f"{ids.prefix_for(entity)}-{'a' * 24}"
    error = _error(world.env, lambda c: _definition(c, world.owner, entity, id_shaped))
    assert isinstance(error, psycopg.errors.CheckViolation)
    assert _constraint(error) == f"ck_{entity}_slug_not_an_id"


# --- Revisions -----------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_revision_number_is_the_previous_number_plus_one(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "chain")
    other_parent = _new_parent(world, kind, "chain-two")
    # The first revision is 1, and a number that skips ahead is refused.
    for number in (2, 0, -1):
        error = _error(
            world.env,
            lambda c, n=number: _revise(c, kind, world.owner, parent, n),
        )
        assert error.sqlstate == "P0001", number
    with connect(world.env) as connection:
        _revise(connection, kind, world.owner, parent, 1)
    error = _error(world.env, lambda c: _revise(c, kind, world.owner, parent, 3))
    assert error.sqlstate == "P0001"
    # A number that is already taken is refused too, and chains are independent.
    error = _error(world.env, lambda c: _revise(c, kind, world.owner, parent, 1))
    assert error.sqlstate == "P0001"
    with connect(world.env) as connection:
        _revise(connection, kind, world.owner, other_parent, 1)
        _revise(connection, kind, world.owner, parent, 2)
    assert _revision_numbers(world.env, kind, parent) == [1, 2]
    assert _revision_numbers(world.env, kind, other_parent) == [1]


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_multi_row_insert_must_list_the_numbers_in_order(
    world: World, kind: Kind
) -> None:
    def rows(parent: str, numbers: Sequence[int]) -> list[dict[str, object]]:
        return [_revision_row(kind, world.owner, parent, n) for n in numbers]

    ordered = _new_parent(world, kind, "ordered")
    with connect(world.env) as connection:
        _put_many(connection, kind.revisions, rows(ordered, (1, 2, 3)))
    assert _revision_numbers(world.env, kind, ordered) == [1, 2, 3]
    for slug, numbers in (("reversed", (2, 1)), ("skipping", (1, 3)), ("late", (2, 3))):
        parent = _new_parent(world, kind, slug)
        error = _error(
            world.env,
            lambda c, p=parent, n=numbers: _put_many(c, kind.revisions, rows(p, n)),
        )
        assert error.sqlstate == "P0001", slug
        assert _revision_numbers(world.env, kind, parent) == []
    # Two definitions in one statement are numbered independently.
    first, second = (_new_parent(world, kind, f"mixed-{i}") for i in range(2))
    with connect(world.env) as connection:
        _put_many(
            connection,
            kind.revisions,
            [
                *rows(first, (1,)),
                *rows(second, (1,)),
                *rows(first, (2,)),
                *rows(second, (2,)),
            ],
        )
    assert _revision_numbers(world.env, kind, first) == [1, 2]
    assert _revision_numbers(world.env, kind, second) == [1, 2]


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_two_writers_of_the_same_next_revision_cannot_both_win(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "contended")
    error = _race(
        world.env,
        lambda holder: _revise(holder, kind, world.owner, parent, 1),
        lambda other: _revise(other, kind, world.owner, parent, 1),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert _constraint(error) == f"uq_{kind.revisions}_{kind.parent_column}_revision"
    assert _revision_numbers(world.env, kind, parent) == [1]


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_the_unique_constraint_stands_behind_the_trigger(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "backstop")
    with connect(world.env) as connection:
        _revise(connection, kind, world.owner, parent, 1)
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, f"ALTER TABLE {kind.revisions} DISABLE TRIGGER USER")
        with pytest.raises(psycopg.errors.UniqueViolation) as caught:
            _revise(connection, kind, world.owner, parent, 1)
        assert _constraint(caught.value) == (
            f"uq_{kind.revisions}_{kind.parent_column}_revision"
        )
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, f"ALTER TABLE {kind.revisions} DISABLE TRIGGER USER")
        with pytest.raises(psycopg.errors.CheckViolation) as caught:
            _revise(connection, kind, world.owner, parent, 0)
        assert _constraint(caught.value) == f"ck_{kind.revisions}_revision_positive"


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_revision_needs_an_existing_parent_of_the_same_owner(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "owned")
    missing = make_id(ids.prefix_for(kind.definition))
    for owner, target in ((world.owner, missing), (world.other_owner, parent)):
        error = _error(
            world.env, lambda c, o=owner, t=target: _revise(c, kind, o, t, 1)
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation)


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_the_hash_must_match_the_source(world: World, kind: Kind) -> None:
    parent = _new_parent(world, kind, "hashed")
    constraint = f"ck_{kind.revisions}_toml_sha256_matches"
    wrong = {
        "another source": _sha("other"),
        "uppercase": _sha(SOURCE).upper(),
        "truncated": _sha(SOURCE)[:63],
        "blank": "",
    }
    for label, digest in wrong.items():
        error = _error(
            world.env,
            lambda c, d=digest: _revise(c, kind, world.owner, parent, 1, toml_sha256=d),
        )
        assert isinstance(error, psycopg.errors.CheckViolation), label
        assert _constraint(error) == constraint, label
    # The hash is over the UTF-8 bytes of the source.
    with connect(world.env) as connection:
        _revise(connection, kind, world.owner, parent, 1, 'title = "café"\n')
    error = _error(
        world.env,
        lambda c: _revise(c, kind, world.owner, parent, 2, "", toml_sha256=_sha("")),
    )
    assert isinstance(error, psycopg.errors.CheckViolation)
    assert _constraint(error) == f"ck_{kind.revisions}_toml_source_not_empty"


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_revision_is_append_only_apart_from_the_publish_stamp(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "frozen")
    with connect(world.env) as connection:
        revision = _revise(connection, kind, world.owner, parent, 1)
    assert_append_only(world.env, world.app, kind.revisions, "toml_source")
    for column, value in (
        ("toml_source", "tampered"),
        ("toml_sha256", _sha("tampered")),
        ("revision", 9),
        ("origin", "import"),
        ("owner_id", world.other_owner),
    ):
        error = _error(
            world.env,
            lambda c, col=column, v=value: run_sql(
                c,
                f"UPDATE {kind.revisions} SET {col} = %s WHERE id = %s",
                (v, revision),
            ),
        )
        assert error.sqlstate == "P0001", column
        # The app role has no privilege on those columns at all.
        error = _error(
            world.app,
            lambda c, col=column, v=value: run_sql(
                c,
                f"UPDATE {kind.revisions} SET {col} = %s WHERE id = %s",
                (v, revision),
            ),
        )
        assert isinstance(error, psycopg.errors.InsufficientPrivilege), column
    # The source cannot change together with a publish.
    error = _error(
        world.env,
        lambda c: run_sql(
            c,
            f"UPDATE {kind.revisions} SET toml_source = 'x', toml_sha256 = %s,"
            " published_by_user_id = %s, published_at = now() WHERE id = %s",
            (_sha("x"), world.publisher, revision),
        ),
    )
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            world.env,
            f"SELECT toml_source FROM {kind.revisions} WHERE id = '{revision}'",
        )
        == SOURCE
    )


def _publish(
    kind: Kind, revision: str, user: str
) -> Callable[["psycopg.Connection[Any]"], object]:
    return lambda c: run_sql(
        c,
        f"UPDATE {kind.revisions} SET published_by_user_id = %s, published_at = now()"
        " WHERE id = %s",
        (user, revision),
    )


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_revision_is_published_once_by_the_app_role(world: World, kind: Kind) -> None:
    parent = _new_parent(world, kind, "published")
    with connect(world.app) as connection:
        revision = _revise(connection, kind, world.owner, parent, 1)
    with connect(world.app) as connection:
        _publish(kind, revision, world.publisher)(connection)
    stamped = scalar(
        world.env,
        f"SELECT published_by_user_id FROM {kind.revisions} WHERE id = '{revision}'",
    )
    assert stamped == world.publisher

    # A second publish, another user, and an unpublish are all refused.
    def unpublish(c: "psycopg.Connection[Any]") -> object:
        return run_sql(
            c,
            f"UPDATE {kind.revisions} SET published_by_user_id = NULL,"
            " published_at = NULL WHERE id = %s",
            (revision,),
        )

    for action in (
        _publish(kind, revision, world.publisher),
        _publish(kind, revision, world.owner),
        unpublish,
    ):
        error = _error(world.app, action)
        assert error.sqlstate == "P0001"
    assert (
        scalar(
            world.env,
            f"SELECT published_by_user_id FROM {kind.revisions}"
            f" WHERE id = '{revision}'",
        )
        == world.publisher
    )


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_the_publish_stamp_is_set_as_a_pair_by_a_real_user(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "paired")
    with connect(world.env) as connection:
        revision = _revise(connection, kind, world.owner, parent, 1)
    # A time without a user violates the pair CHECK; a user without a time is not
    # a publish the guard accepts.
    error = _error(
        world.app,
        lambda c: run_sql(
            c,
            f"UPDATE {kind.revisions} SET published_at = now() WHERE id = %s",
            (revision,),
        ),
    )
    assert isinstance(error, psycopg.errors.CheckViolation)
    assert _constraint(error) == f"ck_{kind.revisions}_published_together"
    error = _error(
        world.app,
        lambda c: run_sql(
            c,
            f"UPDATE {kind.revisions} SET published_by_user_id = %s WHERE id = %s",
            (world.publisher, revision),
        ),
    )
    assert error.sqlstate == "P0001"
    error = _error(world.app, _publish(kind, revision, make_id("user")))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    with connect(world.env) as connection:
        run_sql(
            connection,
            f"UPDATE {kind.revisions} SET published_by_user_id = %s,"
            " published_at = now() WHERE id = %s",
            (world.publisher, revision),
        )


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_native_publish_time_cannot_be_backdated_or_post_dated(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "timed")
    with connect(world.env) as connection:
        revision = _revise(connection, kind, world.owner, parent, 1)
    now = datetime.now(UTC)
    for label, stamp in (
        ("old", now - timedelta(days=30)),
        ("future", now + timedelta(days=1)),
    ):
        error = _error(
            world.env,
            lambda c, s=stamp: run_sql(
                c,
                f"UPDATE {kind.revisions} SET published_by_user_id = %s,"
                " published_at = %s WHERE id = %s",
                (world.publisher, s, revision),
            ),
        )
        assert error.sqlstate == "P0001", label
        # An insert that is already published is held to the same bound.
        error = _error(
            world.env,
            lambda c, s=stamp: _revise(
                c,
                kind,
                world.owner,
                parent,
                2,
                published_by_user_id=world.publisher,
                published_at=s,
            ),
        )
        assert error.sqlstate == "P0001", label
    assert _revision_numbers(world.env, kind, parent) == [1]
    # A publish at the moment of the write is accepted, also at insert.
    with connect(world.env) as connection:
        _revise(
            connection,
            kind,
            world.owner,
            parent,
            2,
            published_by_user_id=world.publisher,
            published_at=now,
        )


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_an_imported_revision_cannot_be_published_with_an_old_or_future_time(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "import-publish")
    with connect(world.app) as connection:
        revision = _revise(
            connection,
            kind,
            world.owner,
            parent,
            1,
            origin="import",
            import_batch_id=make_id("import"),
            imported_at=datetime.now(UTC),
        )
    now = datetime.now(UTC)
    for label, stamp in (
        ("old", now - timedelta(days=30)),
        ("future", now + timedelta(days=1)),
    ):
        error = _error(
            world.app,
            lambda c, s=stamp: run_sql(
                c,
                f"UPDATE {kind.revisions} SET published_by_user_id = %s,"
                " published_at = %s WHERE id = %s",
                (world.publisher, s, revision),
            ),
        )
        assert error.sqlstate == "P0001", label
    assert (
        scalar(
            world.env,
            f"SELECT published_at FROM {kind.revisions} WHERE id = '{revision}'",
        )
        is None
    )
    with connect(world.app) as connection:
        _publish(kind, revision, world.publisher)(connection)


def test_the_all_origins_option_changes_only_the_origin_test_of_the_recency_trigger() -> (
    None
):
    plain, explicit, widened = RecordingOp(), RecordingOp(), RecordingOp()
    options = {"tolerance_seconds": 300, "events": "INSERT OR UPDATE"}
    helpers.create_native_recency_trigger(plain, "graded", "at", **options)
    helpers.create_native_recency_trigger(
        explicit, "graded", "at", check_updates_for_all_origins=False, **options
    )
    helpers.create_native_recency_trigger(
        widened, "graded", "at", check_updates_for_all_origins=True, **options
    )
    assert plain.statements == explicit.statements
    native = "IF NEW.origin = 'native' AND NEW.at IS NOT NULL"
    assert any(native in s for s in plain.statements)
    assert [
        s.replace(
            "IF (TG_OP = 'UPDATE' OR NEW.origin = 'native') AND",
            "IF NEW.origin = 'native' AND",
        )
        for s in widened.statements
    ] == plain.statements
    with pytest.raises(ValueError, match="INSERT OR UPDATE"):
        helpers.create_native_recency_trigger(
            RecordingOp(),
            "graded",
            "at",
            tolerance_seconds=300,
            check_updates_for_all_origins=True,
        )


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_number_beyond_an_uncommitted_next_revision_is_refused_at_once(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "held")
    with connect(world.env) as connection:
        _revise(connection, kind, world.owner, parent, 1)
    with connect(world.env, autocommit=False) as holder:
        _revise(holder, kind, world.owner, parent, 2)
        with connect(world.env) as other:
            run_sql(other, "SET lock_timeout = '3s'")
            with pytest.raises(psycopg.Error) as caught:
                _revise(other, kind, world.owner, parent, 3)
        assert caught.value.sqlstate == "P0001"
        holder.commit()
    assert _revision_numbers(world.env, kind, parent) == [1, 2]


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_an_old_repeatable_read_snapshot_cannot_repeat_the_next_number(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "snapshot")
    with connect(world.env, autocommit=False) as old:
        run_sql(old, "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        run_sql(old, f"SELECT count(*) FROM {kind.revisions}").fetchone()
        with connect(world.env) as other:
            _revise(other, kind, world.owner, parent, 1)
        with pytest.raises(psycopg.errors.UniqueViolation) as caught:
            _revise(old, kind, world.owner, parent, 1)
        assert _constraint(caught.value) == (
            f"uq_{kind.revisions}_{kind.parent_column}_revision"
        )
    assert _revision_numbers(world.env, kind, parent) == [1]


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_two_concurrent_multi_row_inserts_of_the_same_numbers_cannot_both_win(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "multi-race")

    def both(c: "psycopg.Connection[Any]") -> None:
        _put_many(
            c,
            kind.revisions,
            [_revision_row(kind, world.owner, parent, n) for n in (1, 2)],
        )

    error = _race(world.env, both, both)
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert _constraint(error) == f"uq_{kind.revisions}_{kind.parent_column}_revision"
    assert _revision_numbers(world.env, kind, parent) == [1, 2]


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_an_imported_revision_keeps_the_publish_time_it_carries(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "imported")
    stamp = datetime.now(UTC) - timedelta(days=90)
    with connect(world.env) as connection:
        revision = _revise(
            connection,
            kind,
            world.owner,
            parent,
            1,
            origin="import",
            import_batch_id=make_id("import"),
            imported_at=datetime.now(UTC),
            published_by_user_id=world.publisher,
            published_at=stamp,
        )
    assert (
        scalar(
            world.env,
            f"SELECT published_at FROM {kind.revisions} WHERE id = '{revision}'",
        )
        == stamp
    )
    # The origin cannot be relabelled to turn the carried time into a native one.
    error = _error(
        world.env,
        lambda c: run_sql(
            c,
            f"UPDATE {kind.revisions} SET origin = 'native', import_batch_id = NULL,"
            " imported_at = NULL WHERE id = %s",
            (revision,),
        ),
    )
    assert error.sqlstate == "P0001"


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_the_current_revision_is_the_highest_published_one(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "current")
    silent = _new_parent(world, kind, "silent")
    with connect(world.env) as connection:
        revisions = [
            _revise(connection, kind, world.owner, parent, n, f'title = "v{n}"\n')
            for n in (1, 2, 3)
        ]
        _revise(connection, kind, world.owner, silent, 1)
    assert scalar(world.env, f"SELECT count(*) FROM {kind.view}") == 0
    for number in (2, 1):
        with connect(world.app) as connection:
            _publish(kind, revisions[number - 1], world.publisher)(connection)
    # Revision 3 is not published and revision 1 was published after 2.
    with connect(world.app) as connection:
        rows = run_sql(
            connection,
            f"SELECT {kind.parent_column}, revision, toml_source, published_by_user_id"
            f" FROM {kind.view}",
        ).fetchall()
    assert rows == [(parent, 2, 'title = "v2"\n', world.publisher)]
    for privilege in ("INSERT", "UPDATE", "DELETE"):
        assert not scalar(
            world.env,
            f"SELECT has_table_privilege('platform_app', 'public.{kind.view}',"
            f" '{privilege}')",
        )
    assert scalar(
        world.env,
        f"SELECT has_table_privilege('platform_app', 'public.{kind.view}', 'SELECT')",
    )


@pytest.mark.parametrize("kind", KINDS, ids=lambda kind: kind.revisions)
def test_a_definition_with_revisions_cannot_be_deleted(
    world: World, kind: Kind
) -> None:
    parent = _new_parent(world, kind, "kept")
    with connect(world.env) as connection:
        _revise(connection, kind, world.owner, parent, 1)
    error = _error(
        world.env,
        lambda c: run_sql(c, f"DELETE FROM {kind.definition} WHERE id = %s", (parent,)),
    )
    assert isinstance(error, psycopg.errors.RestrictViolation)


def test_the_app_role_runs_the_whole_flow(world: World) -> None:
    with _transaction(world.app) as connection:
        policy_id = _definition(
            connection, world.owner, "openappa_policies", "flow", is_global=True
        )
        battery_id = _definition(
            connection,
            world.owner,
            "openappa_batteries",
            "flow",
            integration_id=world.integration,
        )
        for kind, parent in zip(KINDS, (policy_id, battery_id), strict=True):
            _revise(connection, kind, world.owner, parent, 1)
        _bind(connection, world.owner, "openappa_policies", world.project, policy_id)
        _bind(connection, world.owner, "openappa_batteries", world.project, battery_id)


# --- Bindings -------------------------------------------------------------------------------


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_a_binding_is_unique_and_stays_inside_one_owner(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        definition = _definition(connection, world.owner, entity, "bound")
        _bind(connection, world.owner, entity, world.project, definition)
        _bind(connection, world.owner, entity, world.other_project, definition)
    error = _error(
        world.env,
        lambda c: _bind(c, world.owner, entity, world.project, definition),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    error = _error(
        world.env,
        lambda c: _bind(c, world.owner, entity, world.foreign_project, definition),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    error = _error(
        world.env,
        lambda c: _bind(
            c, world.owner, entity, world.project, make_id(ids.prefix_for(entity))
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    table = BINDING_ENTITIES[entity].__tablename__
    assert scalar(world.env, f"SELECT config::text FROM {table} LIMIT 1") == "{}"


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_two_overrides_of_one_global_cannot_share_a_project(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        target = _definition(connection, world.owner, entity, "g", is_global=True)
        first = _definition(connection, world.owner, entity, "o1", overrides_id=target)
        second = _definition(connection, world.owner, entity, "o2", overrides_id=target)
        _bind(connection, world.owner, entity, world.project, target)
        _bind(connection, world.owner, entity, world.project, first)
        _bind(connection, world.owner, entity, world.other_project, second)
    error = _error(
        world.env,
        lambda c: _bind(c, world.owner, entity, world.project, second),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)
    # Multi-row path: two overrides of one global in a single statement.
    table = BINDING_ENTITIES[entity].__tablename__
    column = bindings.entity_column(table)
    with _transaction(world.env) as connection:
        third = _definition(connection, world.owner, entity, "o3", overrides_id=target)
        fourth = _definition(connection, world.owner, entity, "o4", overrides_id=target)
        fresh = _put(
            connection,
            "projects",
            {
                "id": make_id("project"),
                "owner_id": world.owner,
                "slug": "fresh",
                "name": "fresh",
            },
        )
    error = _error(
        world.env,
        lambda c: _put_many(
            c,
            table,
            [
                {
                    "id": make_id("binding"),
                    "owner_id": world.owner,
                    "project_id": fresh,
                    column: definition,
                }
                for definition in (third, fourth)
            ],
        ),
    )
    assert error.sqlstate == "P0001"
    assert (
        scalar(world.env, f"SELECT count(*) FROM {table} WHERE project_id = '{fresh}'")
        == 0
    )


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_two_overrides_bound_at_once_into_one_project_cannot_both_win(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        target = _definition(connection, world.owner, entity, "g", is_global=True)
        first = _definition(connection, world.owner, entity, "o1", overrides_id=target)
        second = _definition(connection, world.owner, entity, "o2", overrides_id=target)
    error = _race(
        world.env,
        lambda holder: _bind(holder, world.owner, entity, world.project, first),
        lambda other: _bind(other, world.owner, entity, world.project, second),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    table = BINDING_ENTITIES[entity].__tablename__
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM {table} WHERE project_id = '{world.project}'",
        )
        == 1
    )


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_binding_a_definition_that_is_being_retargeted_waits_and_is_refused(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        target = _definition(connection, world.owner, entity, "g", is_global=True)
        first = _definition(connection, world.owner, entity, "o1", overrides_id=target)
        second = _definition(connection, world.owner, entity, "o2")
        _bind(connection, world.owner, entity, world.project, first)
    error = _race(
        world.env,
        lambda holder: run_sql(
            holder,
            f"UPDATE {entity} SET overrides_id = %s WHERE id = %s",
            (target, second),
        ),
        lambda other: _bind(other, world.owner, entity, world.project, second),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert "overrides" in str(error)


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_retargeting_a_definition_that_is_being_bound_waits_and_is_refused(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        target = _definition(connection, world.owner, entity, "g", is_global=True)
        first = _definition(connection, world.owner, entity, "o1", overrides_id=target)
        second = _definition(connection, world.owner, entity, "o2")
        _bind(connection, world.owner, entity, world.project, first)
    error = _race(
        world.env,
        lambda holder: _bind(holder, world.owner, entity, world.project, second),
        lambda other: run_sql(
            other,
            f"UPDATE {entity} SET overrides_id = %s WHERE id = %s",
            (target, second),
        ),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert (
        scalar(world.env, f"SELECT overrides_id FROM {entity} WHERE id = '{second}'")
        is None
    )


@pytest.mark.parametrize("entity", DEFINITIONS)
def test_an_override_arriving_during_an_uncommitted_rename_is_refused(
    world: World, entity: str
) -> None:
    with _transaction(world.env) as connection:
        target = _definition(connection, world.owner, entity, "g", is_global=True)
    error = _race(
        world.env,
        lambda holder: run_sql(
            holder, f"UPDATE {entity} SET name = 'renamed' WHERE id = %s", (target,)
        ),
        lambda other: _definition(other, world.owner, entity, "o", overrides_id=target),
    )
    assert isinstance(error, psycopg.errors.RaiseException)
    assert error.sqlstate == "P0001"
    assert scalar(world.env, f"SELECT count(*) FROM {entity} WHERE slug = 'o'") == 0


# --- Helper and frozen purge list -------------------------------------------------------------


def test_the_sequential_revision_helper_registers_and_renders_one_function() -> None:
    op = RecordingOp()
    before = set(helpers.REGISTERED_TRIGGERS)
    helpers.create_sequential_revision_trigger(op, "things", "parent_id")
    assert set(helpers.REGISTERED_TRIGGERS) - before == {
        ("things", "things_sequential")
    }
    functions = [s for s in op.statements if s.lstrip().startswith("CREATE FUNCTION")]
    assert len(functions) == 1
    statement = functions[0]
    assert "SET search_path = pg_catalog, pg_temp" in statement
    assert "SECURITY DEFINER" not in statement
    assert "public.things" in statement
    # A plain read: the unique constraint serializes writers, so no lock is taken.
    assert "FOR " not in statement.replace("FOR EACH", "")
    assert "(?:" not in statement
    assert not re.search(r"(?<![:\w]):[A-Za-z_]", statement)
    assert any(
        "BEFORE INSERT ON public.things" in s
        for s in op.statements
        if s.lstrip().startswith("CREATE TRIGGER")
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {"table": "t; DROP", "parent": "p"},
        {"table": "t", "parent": "p'p"},
        {"table": "x" * 60, "parent": "p"},
    ],
)
def test_the_sequential_revision_helper_rejects_unsafe_names(
    arguments: dict[str, str],
) -> None:
    op = RecordingOp()
    with pytest.raises(ValueError):
        helpers.create_sequential_revision_trigger(
            op, arguments["table"], arguments["parent"]
        )
    assert op.statements == []


def test_the_frozen_purge_list_grows_by_exactly_the_new_binding_tables() -> None:
    previous = importlib.import_module(
        "agent_director_db.migrations.versions.0006_risk"
    )
    current = importlib.import_module(
        "agent_director_db.migrations.versions.0007_openappa"
    )
    added = set(current._PURGE_TABLES) - set(previous._PURGE_TABLES)
    assert added == set(NEW_BINDING_TABLES)
    assert set(previous._PURGE_TABLES) <= set(current._PURGE_TABLES)
    assert len(current._PURGE_TABLES) == len(set(current._PURGE_TABLES))
    # Every binding table of the registry is purged.
    assert {cls.__tablename__ for cls in BINDING_ENTITIES.values()} <= set(
        current._PURGE_TABLES
    )
    assert current._AUDIT_ID_PATTERN == ids.id_check_sql("id", "audit").split(" ~ ")[
        1
    ].strip("'")

"""Runs, run events, decisions and the audit trail."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _catalogue_support import GOOD_CONTRACT
from _concurrency_support import race
from _error_support import check_name, error_of_action
from _import_support import Signer, app_engine, export_signed, owner_engine
from _migration_support import DbEnv, connect, run_sql, scalar
from fixtures.seed_records import seed_records
from psycopg.types.json import Jsonb
from schema_asserts import (
    assert_append_only,
    assert_check_rejects,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_immutable,
    assert_no_secret_columns,
    assert_owner_project_fk,
    assert_owner_scoped,
    assert_unique,
)
from sqlalchemy import Table, insert
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import agent_director_db.models  # noqa: F401
from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.models.audit import AuditEvent, Decision
from agent_director_db.models.config_schemas import (
    AuditDetails,
    RowValidationError,
    registered_json_columns,
    validate_row,
)
from agent_director_db.models.runs import PAYLOAD_MAX_BYTES, Run, RunEvent
from agent_director_db.yamlio import ImportRejectCode, ImportRejected
from agent_director_db.yamlio.import_ import import_bundle
from contracts import uids
from contracts.run_events import RUN_EVENT_PAYLOADS, RunEventType

RUN_TABLES = ("runs", "run_events")
RECORD_TABLES = ("run_events", "decisions", "audit_events")
NO_ITEMS: list[object] = []
TERMINAL = ("succeeded", "failed", "cancelled")
OPEN = ("pending", "running", "paused")


def _meta(name: str) -> Table:
    return Base.metadata.tables[name]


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


@dataclass
class World:
    env: Mapping[str, str]
    app: Mapping[str, str]
    worker: Mapping[str, str]
    owner: str
    other_owner: str
    project: str
    other_project: str
    foreign_project: str
    human: str
    identity: str
    task: str
    workflow: str
    foreign_workflow: str


class Rows:
    """Inserts rows with valid defaults on one connection."""

    def __init__(self, connection: "psycopg.Connection[Any]", owner: str) -> None:
        self.connection = connection
        self.owner = owner

    def run(self, project: str, **columns: object) -> str:
        identifier = str(columns.pop("id", None) or make_id("run"))
        row: dict[str, object] = {
            "id": identifier,
            "owner_id": self.owner,
            "project_id": project,
            "temporal_workflow_id": f"wf-{identifier}",
            "temporal_run_id": f"tr-{identifier}",
        }
        row.update(columns)
        return _put(self.connection, "runs", row)

    def event(self, project: str, run: str, seq: int = 1, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("event"),
            "owner_id": self.owner,
            "project_id": project,
            "run_id": run,
            "seq": seq,
            "event_type": "step.started",
        }
        row.update(columns)
        return _put(self.connection, "run_events", row)

    def decision(self, project: str | None, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("decision"),
            "owner_id": self.owner,
            "project_id": project,
            "decision_kind": "task_arbitration",
            "subject_type": "tasks",
            "subject_id": make_id("task"),
            "outcome": "accept",
            "reason": "r",
            "actor_kind": "system",
            "surface": "api",
        }
        row.update(columns)
        return _put(self.connection, "decisions", row)

    def audit(self, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("audit"),
            "owner_id": self.owner,
            "event_type": "test.event",
            "actor_kind": "system",
            "surface": "api",
        }
        row.update(columns)
        return _put(self.connection, "audit_events", row)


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
    return _put(
        connection,
        "projects",
        {"id": make_id("project"), "owner_id": owner, "slug": slug, "name": slug},
    )


def _workflow(connection: "psycopg.Connection[Any]", owner: str, slug: str) -> str:
    block = _put(
        connection,
        "blocks",
        {
            "id": make_id("block"),
            "owner_id": owner,
            "slug": f"b-{slug}",
            "name": "n",
            "block_kind": "deterministic",
            "contract": GOOD_CONTRACT,
            "command": ["make"],
        },
    )
    workflow = _put(
        connection,
        "workflows",
        {"id": make_id("workflow"), "owner_id": owner, "slug": slug, "name": "n"},
    )
    _put(
        connection,
        "workflow_nodes",
        {
            "id": make_id("wnode"),
            "owner_id": owner,
            "workflow_id": workflow,
            "node_key": "n1",
            "node_kind": "block",
            "block_id": block,
        },
    )
    return workflow


@pytest.fixture
def world(migrated_db: DbEnv) -> World:
    owner = _user(migrated_db.owner, "alice")
    other = _user(migrated_db.owner, "bob")
    human = _user(migrated_db.owner, "carol")
    identity = make_id("ident")
    with connect(migrated_db.owner, autocommit=False) as connection:
        project = _project(connection, owner, "alpha")
        other_project = _project(connection, owner, "beta")
        foreign_project = _project(connection, other, "gamma")
        task = make_id("task")
        _put(
            connection,
            "tasks",
            {
                "id": task,
                "owner_id": owner,
                "project_id": project,
                "title": "t",
                "task_origin": "operator",
                "workflow_profile": "full",
                "lineage_root_id": task,
            },
        )
        _put(
            connection,
            "user_identities",
            {
                "id": identity,
                "owner_id": owner,
                "user_id": human,
                "surface": "cli",
                "external_id": "carol",
            },
        )
        workflow = _workflow(connection, owner, "flow")
        foreign_workflow = _workflow(connection, other, "foreign-flow")
        connection.commit()
    return World(
        migrated_db.owner,
        migrated_db.app,
        migrated_db.worker,
        owner,
        other,
        project,
        other_project,
        foreign_project,
        human,
        identity,
        task,
        workflow,
        foreign_workflow,
    )


def _rejected_by(
    world: World, action: Callable[[Rows], object], constraint: str
) -> None:
    error = error_of_action(world.env, lambda c: action(Rows(c, world.owner)))
    assert check_name(error) == constraint


# --- Enums ---------------------------------------------------------------------------


def test_the_enums_have_exactly_the_listed_values() -> None:
    def values(enum: type) -> set[str]:
        return {str(member.value) for member in enum}

    assert values(enums.RunStatus) == {*OPEN, *TERMINAL}
    assert values(enums.DecisionKind) == {
        "task_arbitration",
        "virtual_developer",
        "permission",
        "definition_proposal",
        "memory_promotion",
        "module_review_approval",
        "stratum_graduation",
    }


def test_enum_columns_match_their_check_constraints(migrated_db: DbEnv) -> None:
    for table, column, enum in (
        ("runs", "status", enums.RunStatus),
        ("runs", "workflow_profile", enums.WorkflowProfile),
        ("decisions", "decision_kind", enums.DecisionKind),
        ("decisions", "actor_kind", enums.ActorKind),
        ("decisions", "surface", enums.ClientSurface),
        ("audit_events", "actor_kind", enums.ActorKind),
        ("audit_events", "surface", enums.ClientSurface),
    ):
        assert_enum_matches_check(migrated_db.owner, table, column, enum)


# --- Model structure -----------------------------------------------------------------


def test_the_prefixes_follow_the_registry() -> None:
    expected = {
        "runs": "run",
        "run_events": "event",
        "decisions": "decision",
        "audit_events": "audit",
    }
    for name, prefix in expected.items():
        assert ids.prefix_for(name) == prefix
        assert_id_format(_meta(name))
    assert {Run.__tablename__, RunEvent.__tablename__} == set(RUN_TABLES)
    assert Decision.__tablename__ == "decisions"
    assert AuditEvent.__tablename__ == "audit_events"


def test_every_table_is_owner_scoped_and_unique_per_owner() -> None:
    for name in (*RUN_TABLES, "decisions", "audit_events"):
        table = _meta(name)
        assert_owner_scoped(table)
        assert_unique(table, ("owner_id", "id"))
    for name in ("runs", "run_events", "decisions"):
        assert_owner_project_fk(_meta(name))
    assert _meta("runs").c.project_id.nullable is False
    assert _meta("run_events").c.project_id.nullable is False
    assert _meta("decisions").c.project_id.nullable is True


def test_children_reference_parents_in_the_same_project() -> None:
    for table, column, target in (
        ("runs", "task_id", "tasks"),
        ("runs", "parent_run_id", "runs"),
        ("run_events", "run_id", "runs"),
        ("decisions", "run_id", "runs"),
        ("phase_transitions", "run_id", "runs"),
    ):
        assert_composite_fk(
            _meta(table), ("project_id", column), target, ("project_id", "id")
        )
    assert_composite_fk(
        _meta("runs"), ("owner_id", "workflow_id"), "workflows", ("owner_id", "id")
    )
    assert _meta("runs").c.task_id.nullable is True
    assert _meta("decisions").c.run_id.nullable is True


def test_natural_keys() -> None:
    assert_unique(_meta("runs"), ("project_id", "id"))
    assert_unique(_meta("runs"), ("temporal_workflow_id", "temporal_run_id"))
    assert_unique(_meta("run_events"), ("run_id", "seq"))
    assert_unique(_meta("decisions"), ("project_id", "id"))


def test_audit_pointers_and_decision_subjects_have_no_foreign_key() -> None:
    for table, columns in (
        ("audit_events", ("project_id", "run_id", "subject_id", "subject_type")),
        ("decisions", ("subject_id", "subject_type")),
    ):
        for column in columns:
            assert not _meta(table).c[column].foreign_keys, (table, column)
    audit = _meta("audit_events")
    referenced = {
        element.column.table.name
        for constraint in audit.foreign_key_constraints
        for element in constraint.elements
    }
    assert referenced == {"users", "user_identities"}
    assert all(
        constraint.ondelete == "RESTRICT"
        for constraint in audit.foreign_key_constraints
    )
    assert "project_id" not in {
        column.name
        for constraint in audit.foreign_key_constraints
        for column in constraint.columns
    }


def test_the_audit_indexes_are_the_planned_ones(migrated_db: DbEnv) -> None:
    modelled = {
        tuple(column.name for column in index.columns)
        for index in _meta("audit_events").indexes
    }
    assert {("project_id", "occurred_at"), ("event_type", "occurred_at")} <= modelled
    with connect(migrated_db.owner) as connection:
        definitions = [
            row[0]
            for row in run_sql(
                connection,
                "SELECT indexdef FROM pg_indexes WHERE schemaname = 'public'"
                " AND tablename = 'audit_events'",
            ).fetchall()
        ]
    assert any("(project_id, occurred_at)" in item for item in definitions)
    assert any("(event_type, occurred_at)" in item for item in definitions)


def test_no_column_can_hold_a_secret() -> None:
    assert_no_secret_columns(Base.metadata)


def test_the_json_columns_are_registered_with_their_schemas() -> None:
    registered = registered_json_columns()
    assert ("run_events", "payload") in registered
    assert ("audit_events", "details") in registered
    for name in ("runs", "decisions"):
        assert not [c for c in _meta(name).c if isinstance(c.type, JSONB)], name


def test_the_registries_hold_the_revision_objects(frozen_registries: Any) -> None:
    assert set(RECORD_TABLES) <= set(frozen_registries.append_only_tables)
    assert "runs" not in frozen_registries.append_only_tables
    assert ("runs", "runs_immutable_columns") in frozen_registries.triggers
    for table in RECORD_TABLES:
        assert (table, f"{table}_append_only") in frozen_registries.triggers
        assert (table, f"{table}_append_only_truncate") in frozen_registries.triggers


# --- runs ----------------------------------------------------------------------------


def test_a_terminal_status_and_an_end_time_go_together(world: World) -> None:
    for status in TERMINAL:
        _rejected_by(
            world,
            lambda r, status=status: r.run(world.project, status=status),
            "ck_runs_ended_at_matches_status",
        )
    for status in OPEN:
        _rejected_by(
            world,
            lambda r, status=status: r.run(
                world.project, status=status, ended_at="2026-01-01T00:00:00+00:00"
            ),
            "ck_runs_ended_at_matches_status",
        )
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        for status in TERMINAL:
            rows.run(world.project, status=status, ended_at="2026-01-01T00:00:00+00:00")
        for status in OPEN:
            rows.run(world.project, status=status)


def test_a_run_starts_pending_with_its_start_time(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    assert scalar(world.env, f"SELECT status FROM runs WHERE id = '{run}'") == "pending"
    assert scalar(
        world.env, f"SELECT started_at IS NOT NULL FROM runs WHERE id = '{run}'"
    )


def test_a_run_rejects_bad_enum_values(world: World) -> None:
    for column, value, constraint in (
        ("status", "bogus", "ck_runs_status_values"),
        ("workflow_profile", "huge", "ck_runs_workflow_profile_values"),
    ):
        _rejected_by(
            world,
            lambda r, c=column, v=value: r.run(world.project, **{c: v}),
            constraint,
        )


def test_the_workflow_and_its_version_go_together(world: World) -> None:
    _rejected_by(
        world,
        lambda r: r.run(world.project, workflow_id=world.workflow),
        "ck_runs_workflow_version_matches_workflow",
    )
    _rejected_by(
        world,
        lambda r: r.run(world.project, workflow_version=1),
        "ck_runs_workflow_version_matches_workflow",
    )
    _rejected_by(
        world,
        lambda r: r.run(world.project, workflow_id=world.workflow, workflow_version=0),
        "ck_runs_workflow_version_positive",
    )
    with connect(world.env) as connection:
        Rows(connection, world.owner).run(
            world.project,
            workflow_id=world.workflow,
            workflow_version=3,
            workflow_profile="outline",
        )


def test_a_run_cannot_name_another_owners_workflow(world: World) -> None:
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).run(
            world.project, workflow_id=world.foreign_workflow, workflow_version=1
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == "fk_runs_owner_id_workflow_id_workflows"


def test_an_interactive_run_needs_no_task_and_a_task_must_be_in_the_project(
    world: World,
) -> None:
    with connect(world.env) as connection:
        Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).run(world.project, task_id=world.task)
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).run(world.other_project, task_id=world.task),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == "fk_runs_project_id_task_id_tasks"


def test_a_fork_parent_must_be_a_run_of_the_same_project(world: World) -> None:
    with connect(world.env) as connection:
        parent = Rows(connection, world.owner).run(world.project)
        elsewhere = Rows(connection, world.owner).run(world.other_project)
        Rows(connection, world.owner).run(world.project, parent_run_id=parent)
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).run(world.project, parent_run_id=elsewhere),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == "fk_runs_project_id_parent_run_id_runs"
    identifier = make_id("run")
    _rejected_by(
        world,
        lambda r: r.run(world.project, id=identifier, parent_run_id=identifier),
        "ck_runs_parent_is_not_self",
    )


def _insert_runs(
    connection: "psycopg.Connection[Any]",
    world: World,
    rows: Sequence[tuple[str, str | None]],
) -> object:
    """Insert ``(id, parent)`` runs with one multi-row statement."""
    marks = ", ".join(["(%s, %s, %s, %s, %s, %s)"] * len(rows))
    params: list[object] = []
    for identifier, parent_id in rows:
        params += [
            identifier,
            world.owner,
            world.project,
            f"wf-{identifier}",
            f"tr-{identifier}",
            parent_id,
        ]
    return run_sql(
        connection,
        "INSERT INTO runs (id, owner_id, project_id, temporal_workflow_id,"
        f" temporal_run_id, parent_run_id) VALUES {marks}",
        params,
    )


def test_two_runs_of_one_insert_cannot_name_each_other(world: World) -> None:
    first, second = make_id("run"), make_id("run")
    for env in (world.env, world.app):
        error = error_of_action(
            env,
            lambda c: _insert_runs(c, world, [(first, second), (second, first)]),
        )
        assert error.sqlstate == "23503"
        assert error.diag.constraint_name == "fk_runs_project_id_parent_run_id_runs"
    assert scalar(world.env, "SELECT count(*) FROM runs") == 0


def test_a_parent_run_is_listed_before_its_child_in_one_insert(world: World) -> None:
    parent, child = make_id("run"), make_id("run")
    error = error_of_action(
        world.env, lambda c: _insert_runs(c, world, [(child, parent), (parent, None)])
    )
    assert error.sqlstate == "23503"
    assert "must exist first" in str(error)
    with connect(world.app) as connection:
        _insert_runs(connection, world, [(parent, None), (child, parent)])
    assert (
        scalar(
            world.env,
            f"SELECT parent_run_id FROM runs WHERE id = '{child}'",
        )
        == parent
    )


def test_a_fork_of_a_run_that_is_being_deleted_waits_and_is_refused(
    world: World,
) -> None:
    with connect(world.env) as connection:
        parent = Rows(connection, world.owner).run(world.project)
    error = race(
        world.env,
        lambda holder: run_sql(holder, "DELETE FROM runs WHERE id = %s", (parent,)),
        lambda other: Rows(other, world.owner).run(world.project, parent_run_id=parent),
        blocked_env=world.app,
    )
    assert error is not None and error.sqlstate == "23503"
    assert scalar(world.env, "SELECT count(*) FROM runs") == 0


def test_a_temporal_run_is_recorded_once(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world.owner).run(
            world.project, temporal_workflow_id="wf", temporal_run_id="tr"
        )
        Rows(connection, world.owner).run(
            world.project, temporal_workflow_id="wf", temporal_run_id="tr2"
        )
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).run(
            world.other_project, temporal_workflow_id="wf", temporal_run_id="tr"
        ),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == "uq_runs_temporal_workflow_id_temporal_run_id"


def test_the_identity_columns_of_a_run_are_immutable(world: World) -> None:
    with connect(world.env) as connection:
        parent = Rows(connection, world.owner).run(world.project)
        run = Rows(connection, world.owner).run(
            world.project,
            parent_run_id=parent,
            task_id=world.task,
            workflow_id=world.workflow,
            workflow_version=1,
            workflow_profile="full",
        )
    for column, value in (
        ("id", make_id("run")),
        ("project_id", world.other_project),
        ("task_id", None),
        ("parent_run_id", None),
        ("temporal_workflow_id", "other"),
        ("temporal_run_id", "other"),
        ("workflow_id", None),
        ("workflow_version", 2),
        ("workflow_profile", "outline"),
        ("started_at", "2020-01-01T00:00:00+00:00"),
    ):
        assert_immutable(world.env, "runs", column, "id", run, value)


def test_the_state_of_a_run_changes_as_it_executes(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        run_sql(
            connection,
            "UPDATE runs SET status = 'running', current_node_key = 'n1',"
            " state_object_key = 'state/1' WHERE id = %s",
            (run,),
        )
        run_sql(
            connection,
            "UPDATE runs SET status = 'succeeded', ended_at = now() WHERE id = %s",
            (run,),
        )
    assert scalar(world.env, f"SELECT status FROM runs WHERE id = '{run}'") == (
        "succeeded"
    )


def test_the_app_role_can_run_a_run_and_its_events(world: World) -> None:
    with connect(world.app, autocommit=False) as connection:
        rows = Rows(connection, world.owner)
        run = rows.run(world.project)
        rows.event(world.project, run, 1)
        run_sql(connection, "UPDATE runs SET status = 'running' WHERE id = %s", (run,))
        connection.commit()
    assert scalar(world.env, "SELECT count(*) FROM run_events") == 1


# --- run_events ----------------------------------------------------------------------


def test_the_event_sequence_of_a_run_is_unique(world: World) -> None:
    with connect(world.env) as connection:
        first = Rows(connection, world.owner).run(world.project)
        second = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).event(world.project, first, 1)
        Rows(connection, world.owner).event(world.project, second, 1)
        Rows(connection, world.owner).event(world.project, first, 2**40)
    error = error_of_action(
        world.env, lambda c: Rows(c, world.owner).event(world.project, first, 1)
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == "uq_run_events_run_id_seq"
    error = error_of_action(
        world.env,
        lambda c: run_sql(
            c,
            "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
            " event_type) VALUES (%s, %s, %s, %s, 5, 'a'), (%s, %s, %s, %s, 5, 'b')",
            [
                make_id("event"),
                world.owner,
                world.project,
                second,
                make_id("event"),
                world.owner,
                world.project,
                second,
            ],
        ),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert scalar(world.env, "SELECT count(*) FROM run_events") == 3


def test_an_event_cannot_name_a_run_of_another_project(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    for project in (world.other_project, world.foreign_project):
        error = error_of_action(
            world.env, lambda c, p=project: Rows(c, world.owner).event(p, run, 1)
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_run_events_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).event(world.project, run, 1)
    assert_append_only(world.env, world.app, "run_events", "event_type")


def _payload_with_size(size: int, filler: str = "a") -> dict[str, str]:
    """A payload whose text form (``{"d": "..."}``) is exactly ``size`` bytes."""
    room = size - len('{"d": ""}')
    width = len(filler.encode())
    return {"d": filler * (room // width) + "a" * (room % width)}


def test_the_payload_is_capped_at_the_inline_size(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        # The cap counts bytes, so a two-byte character counts twice.
        for seq, filler in ((1, "a"), (2, "é")):
            Rows(connection, world.owner).event(
                world.project,
                run,
                seq,
                payload=_payload_with_size(PAYLOAD_MAX_BYTES, filler),
            )
    for seq, size in ((3, PAYLOAD_MAX_BYTES + 1), (4, PAYLOAD_MAX_BYTES + 500)):
        for filler in ("a", "é"):
            error = error_of_action(
                world.env,
                lambda c, s=seq, z=size, f=filler: Rows(c, world.owner).event(
                    world.project, run, s, payload=_payload_with_size(z, f)
                ),
            )
            assert check_name(error) == "ck_run_events_payload_size"
    assert PAYLOAD_MAX_BYTES == 65536
    assert scalar(world.env, "SELECT count(*) FROM run_events") == 2


def test_the_payload_cap_ignores_how_the_value_is_stored(world: World) -> None:
    """A value copied from a table is compressed already; the cap still sees its
    text, so what one ``INSERT`` accepts a restore of the dump accepts too."""
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        run = rows.run(world.project)
        source = rows.audit(details=_payload_with_size(PAYLOAD_MAX_BYTES + 1))
    assert (
        scalar(world.env, "SELECT pg_column_size(details) FROM audit_events")
        < PAYLOAD_MAX_BYTES
    )
    error = error_of_action(
        world.env,
        lambda c: run_sql(
            c,
            "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
            " event_type, payload) SELECT %s, %s, %s, %s, 1, 'e', details"
            " FROM audit_events WHERE id = %s",
            (make_id("event"), world.owner, world.project, run, source),
        ),
    )
    assert check_name(error) == "ck_run_events_payload_size"


def test_the_payload_is_an_object_and_defaults_to_empty(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        event = Rows(connection, world.owner).event(world.project, run, 1)
    assert (
        scalar(world.env, f"SELECT payload::text FROM run_events WHERE id = '{event}'")
        == "{}"
    )
    for seq, value in ((2, NO_ITEMS), (3, "text"), (4, 7), (5, None)):
        error = error_of_action(
            world.env,
            lambda c, s=seq, v=value: run_sql(
                c,
                "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
                " event_type, payload) VALUES (%s, %s, %s, %s, %s, 'a', %s)",
                [
                    make_id("event"),
                    world.owner,
                    world.project,
                    run,
                    s,
                    Jsonb(v),
                ],
            ),
        )
        assert check_name(error) == "ck_run_events_payload_is_object"


def test_an_explicit_none_follows_the_json_convention(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            event = RunEvent(
                owner_id=world.owner,
                project_id=world.project,
                run_id=run,
                seq=1,
                event_type="step.started",
                payload=None,
            )
            session.add(event)
            session.commit()
            session.refresh(event)
            assert event.payload == {}
        core = insert(_meta("run_events")).values(
            id=make_id("event"),
            owner_id=world.owner,
            project_id=world.project,
            run_id=run,
            seq=2,
            event_type="step.started",
            payload=None,
        )
        with pytest.raises(IntegrityError), engine.begin() as connection:
            connection.execute(core)
    finally:
        engine.dispose()


_USERINFO = "https://" + "u:p@h/"
_GUARDED_BAD_PAYLOADS: tuple[object, ...] = (
    {"credentials": {"a": 1}},
    {"token": "x"},
    {"a": {"api_key": "x"}},
    {"a": [{"b": {"password": "x"}}]},
    {"clientSecret": "x"},
    {"a": {"x-api-key": "x"}},
    {"url": _USERINFO},
    {"a": [_USERINFO]},
)


def test_a_run_event_payload_refuses_unknown_fields_without_leaking_input() -> None:
    for payload in _GUARDED_BAD_PAYLOADS:
        with pytest.raises(RowValidationError) as caught:
            validate_row(RunEvent, {"event_type": "step.started", "payload": payload})
        assert caught.value.column == "payload"
        assert "u:p" not in str(caught.value)
        assert caught.value.__cause__ is None


def test_a_free_form_guarded_payload_is_guarded_at_every_depth() -> None:
    for payload in _GUARDED_BAD_PAYLOADS:
        with pytest.raises(RowValidationError) as caught:
            validate_row(AuditEvent, {"details": payload})
        assert caught.value.column == "details"
        assert "u:p" not in str(caught.value)
        assert caught.value.__cause__ is None

    # A secret-looking value under an ordinary key is NOT rejected here —
    # free-form JSON guards reject forbidden keys and URL userinfo only.
    good = {
        "output": "ghp_" + "a" * 36,
        "nested": {"node_key": "n1", "credential_ref": "c"},
        "n": 3,
    }
    assert validate_row(AuditEvent, {"details": good})["details"] == good


_EVENT_ERROR: dict[str, object] = {
    "code": "step_failed",
    "definitions": [],
    "nodes": ["a/b"],
    "exit_code": 1,
}
_PAUSE: dict[str, object] = {"pause_id": "pause-a" + "1" * 23, "kind": "question"}
_OBJECT_REF: dict[str, object] = {
    "key": "runs/run-a" + "1" * 23 + "/pause-0",
    "mac": "key-1:" + "f" * 64,
    "size": 7,
}
_RUN_EVENT_EXAMPLES: dict[RunEventType, dict[str, object]] = {
    RunEventType.run_started: {
        "request_mac": "key-1:" + "0123456789abcdef" * 4,
        "definitions": [
            {
                "kind": "workflows",
                "slug": "main-flow",
                "id": "workflow-a" + "1" * 23,
                "version": 3,
            }
        ],
    },
    RunEventType.run_refused: {
        "error": {"code": "invalid_reference", "definitions": [], "nodes": []},
        "fields": ["task_id", "parent_run_id"],
    },
    RunEventType.run_succeeded: {},
    RunEventType.run_failed: {"error": _EVENT_ERROR},
    RunEventType.run_cancelled: {"request_mac": "key-1:" + "f" * 64},
    RunEventType.run_paused: _PAUSE | {"prompt_ref": _OBJECT_REF},
    RunEventType.run_resumed: _PAUSE
    | {"verdict": "answered", "answer_ref": _OBJECT_REF},
    RunEventType.run_pause_expired: _PAUSE,
    RunEventType.run_pause_cancelled: _PAUSE,
    RunEventType.run_killed: {
        "error": {"code": "killed", "definitions": [], "nodes": ["a"]}
    },
    RunEventType.step_started: {},
    RunEventType.step_succeeded: {"attempts": 2, "output_bytes": 10},
    RunEventType.step_failed: {"attempts": 0, "output_bytes": 0, "error": _EVENT_ERROR},
    RunEventType.step_skipped: {},
    RunEventType.turn_finished: {"turn": 1, "tool_calls": 0},
}


@pytest.mark.parametrize("event_type", sorted(RUN_EVENT_PAYLOADS))
def test_a_payload_of_every_event_type_comes_back_unchanged_from_the_row_check(
    event_type: RunEventType,
) -> None:
    assert event_type in _RUN_EVENT_EXAMPLES, "add an example for the new event type"
    example = _RUN_EVENT_EXAMPLES[event_type]
    model = RUN_EVENT_PAYLOADS[event_type]
    stored = model.model_validate(example).model_dump(mode="json", exclude_none=True)
    assert stored == example
    assert (
        validate_row(RunEvent, {"event_type": event_type.value, "payload": example})[
            "payload"
        ]
        == example
    )


@pytest.mark.parametrize(
    "event_type", [RunEventType.run_paused, RunEventType.run_resumed]
)
def test_the_object_of_a_pause_event_belongs_to_the_run_of_its_row(
    event_type: RunEventType,
) -> None:
    row = {
        "event_type": event_type.value,
        "payload": _RUN_EVENT_EXAMPLES[event_type],
    }
    own_run = "run-a" + "1" * 23
    assert (
        validate_row(RunEvent, row | {"run_id": own_run})["payload"] == (row["payload"])
    )
    other_run = "run-b" + "2" * 23
    with pytest.raises(RowValidationError) as info:
        validate_row(RunEvent, row | {"run_id": other_run})
    assert own_run not in str(info.value)


def test_a_run_event_payload_is_validated_on_orm_write(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    engine = create_sync(world.env)
    try:
        with Session(engine) as session:
            session.add(
                RunEvent(
                    owner_id=world.owner,
                    project_id=world.project,
                    run_id=run,
                    seq=1,
                    event_type="step.started",
                    payload={"a": {"api_key": "x"}},
                )
            )
            with pytest.raises(RowValidationError):
                session.flush()
    finally:
        engine.dispose()


def test_the_extra_allow_schemas_still_reject_what_they_guard() -> None:
    for schema in (AuditDetails,):
        assert schema.model_config["extra"] == "allow"
        assert schema.model_validate({"anything": [1, {"deep": "ok"}]})
        with pytest.raises(ValueError, match="forbidden secret-like key"):
            schema.model_validate({"deleted": [{"credentials": 1}]})
        with pytest.raises(ValueError, match="URL userinfo"):
            schema.model_validate({"u": "https://" + "u:p@h/"})


# --- decisions -----------------------------------------------------------------------


def test_a_decision_needs_a_reason_and_its_subject(world: World) -> None:
    for column in ("reason", "subject_id", "subject_type", "outcome"):
        error = error_of_action(
            world.env,
            lambda c, column=column: Rows(c, world.owner).decision(
                world.project, **{column: None}
            ),
        )
        assert isinstance(error, psycopg.errors.NotNullViolation), column


def test_a_blank_decision_reason_is_rejected(world: World) -> None:
    for blank in ("", "   ", "\t\n", "\u00a0\u3000"):
        _rejected_by(
            world,
            lambda r, b=blank: r.decision(world.project, reason=b),
            "ck_decisions_reason_not_blank",
        )


def test_a_human_decision_names_its_user(world: World) -> None:
    _rejected_by(
        world,
        lambda r: r.decision(world.project, actor_kind="human"),
        "ck_decisions_human_actor_has_user",
    )
    _rejected_by(
        world,
        lambda r: r.decision(world.project, actor_user_id=world.human),
        "ck_decisions_human_actor_has_user",
    )
    with connect(world.env) as connection:
        Rows(connection, world.owner).decision(
            world.project, actor_kind="human", actor_user_id=world.human
        )


def test_a_decision_rejects_bad_enum_values(world: World) -> None:
    for column, value, constraint in (
        ("decision_kind", "other", "ck_decisions_decision_kind_values"),
        ("actor_kind", "robot", "ck_decisions_actor_kind_values"),
        ("surface", "fax", "ck_decisions_surface_values"),
    ):
        _rejected_by(
            world,
            lambda r, c=column, v=value: r.decision(world.project, **{c: v}),
            constraint,
        )


def test_a_global_decision_names_no_run(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).decision(None)
        Rows(connection, world.owner).decision(world.project, run_id=run)
    _rejected_by(
        world,
        lambda r: r.decision(None, run_id=run),
        "ck_decisions_run_needs_project",
    )


def test_a_decision_run_must_belong_to_its_project(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).decision(world.other_project, run_id=run),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == "fk_decisions_project_id_run_id_runs"


def test_a_decision_project_must_belong_to_its_owner(world: World) -> None:
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).decision(world.foreign_project),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert error.diag.constraint_name == "fk_decisions_owner_id_project_id_projects"


def test_the_decision_subject_is_a_first_party_id_without_a_foreign_key(
    world: World,
) -> None:
    body = make_id("task").split("-", 1)[1]
    with connect(world.env) as connection:
        for prefix in sorted(uids.FIRST_PARTY_PREFIXES.values()):
            Rows(connection, world.owner).decision(
                world.project, subject_id=f"{prefix}-{body}"
            )
    bad = (
        f"gh-{body}",
        f"nope-{body}",
        f"task-{body.upper()}",
        f"task-{body[:-1]}",
        f"task-{body}a",
        f"task-1{body[1:]}",
        f"task-{body}\n",
        body,
        "",
    )
    for value in bad:
        _rejected_by(
            world,
            lambda r, v=value: r.decision(world.project, subject_id=v),
            "ck_decisions_subject_id_format",
        )
    assert scalar(world.env, "SELECT count(*) FROM decisions") == len(
        uids.FIRST_PARTY_PREFIXES.values()
    )


def test_decisions_are_append_only_and_the_app_role_can_record_one(
    world: World,
) -> None:
    with connect(world.app) as connection:
        Rows(connection, world.owner).decision(world.project)
    assert_append_only(world.env, world.app, "decisions", "reason")


def test_a_decision_dated_ahead_of_the_clock_is_refused_whatever_its_origin(
    world: World,
) -> None:
    ahead = datetime.now(UTC) + timedelta(days=30)
    imported: dict[str, object] = {
        "origin": "import",
        "import_batch_id": make_id("import"),
    }
    native: dict[str, object] = {}
    for env in (world.env, world.app):
        for origin in (native, imported):
            error = error_of_action(
                env,
                lambda c, o=origin: Rows(c, world.owner).decision(
                    world.project, occurred_at=ahead, **o
                ),
            )
            assert error.sqlstate == "P0001"
            assert "a time recorded in decisions cannot be in the future" in str(error)
    assert scalar(world.env, "SELECT count(*) FROM decisions") == 0


def test_an_event_time_ahead_of_the_clock_is_refused(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    native: dict[str, object] = {}
    imported: dict[str, object] = {
        "origin": "import",
        "import_batch_id": make_id("import"),
    }
    for env in (world.env, world.app):
        for ahead in ("2999-01-01T00:00:00+00:00", "infinity"):
            for origin in (native, imported):
                columns: dict[str, object] = {"occurred_at": ahead, **origin}
                error = error_of_action(
                    env,
                    lambda c, o=columns: Rows(c, world.owner).event(
                        world.project, run, 1, **o
                    ),
                )
                assert error.sqlstate == "P0001"
                assert "a time recorded in run_events cannot be in the future" in str(
                    error
                )
                error = error_of_action(
                    env, lambda c, o=columns: Rows(c, world.owner).audit(**o)
                )
                assert error.sqlstate == "P0001"
                assert "a time recorded in audit_events cannot be in the future" in str(
                    error
                )
    with connect(world.app) as connection:
        Rows(connection, world.owner).event(world.project, run, 1)
        Rows(connection, world.owner).audit()


def test_a_decision_stamped_during_its_transaction_is_accepted(world: World) -> None:
    with connect(world.app, autocommit=False) as connection:
        run_sql(connection, "SELECT pg_sleep(0.3)")
        row = run_sql(connection, "SELECT clock_timestamp()").fetchone()
        assert row is not None
        decision = Rows(connection, world.owner).decision(
            world.project, occurred_at=row[0]
        )
        connection.commit()
    assert (
        scalar(world.env, f"SELECT count(*) FROM decisions WHERE id = '{decision}'")
        == 1
    )


def test_a_bundle_with_a_decision_ahead_of_the_target_clock_is_reported_and_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    seed_records(owner_engine(source.owner), 0)
    with connect(source.superuser) as connection:
        run_sql(connection, "SET session_replication_role = replica")
        run_sql(
            connection,
            "UPDATE decisions SET occurred_at = now() + interval '2 days' "
            "WHERE decision_kind = 'task_arbitration'",
        )
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "skewed", include_records=True
    )
    message = "a record time is later than this database's clock"
    report = import_bundle(
        app_engine(target),
        bundle,
        actor="tests@host",
        trusted_keys=signer.trusted,
    )
    assert report.conflicts == [f"decisions: {message}"]
    with pytest.raises(ImportRejected) as error:
        import_bundle(
            app_engine(target),
            bundle,
            apply=True,
            actor="tests@host",
            trusted_keys=signer.trusted,
            allow_role_grants=True,
        )
    assert error.value.code is ImportRejectCode.INVALID
    assert str(error.value) == f"{message} (table decisions)"
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


# --- audit_events --------------------------------------------------------------------


def test_the_app_role_can_append_an_audit_event(world: World) -> None:
    with connect(world.app) as connection:
        Rows(connection, world.owner).audit(
            project_id=make_id("project"),
            run_id=make_id("run"),
            subject_type="tasks",
            subject_id=make_id("task"),
            actor_kind="human",
            actor_user_id=world.human,
            actor_identity_id=world.identity,
            details={"reason": "test", "n": 1},
        )
    assert scalar(world.env, "SELECT count(*) FROM audit_events") == 1


def test_audit_events_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world.owner).audit()
    assert_append_only(world.env, world.app, "audit_events", "event_type")


def test_an_audit_event_needs_its_surface_and_valid_enums(world: World) -> None:
    error = error_of_action(
        world.env, lambda c: Rows(c, world.owner).audit(surface=None)
    )
    assert isinstance(error, psycopg.errors.NotNullViolation)
    for column, value, constraint in (
        ("surface", "fax", "ck_audit_events_surface_values"),
        ("actor_kind", "robot", "ck_audit_events_actor_kind_values"),
    ):
        _rejected_by(world, lambda r, c=column, v=value: r.audit(**{c: v}), constraint)
    _rejected_by(
        world,
        lambda r: r.audit(actor_kind="human"),
        "ck_audit_events_human_actor_has_user",
    )
    _rejected_by(
        world,
        lambda r: r.audit(actor_user_id=world.human),
        "ck_audit_events_human_actor_has_user",
    )


def test_an_audit_event_can_name_an_identity_of_another_owner(world: World) -> None:
    """A platform admin acts on a tenant's subject, and the write must not fail."""
    with connect(world.app) as connection:
        event = Rows(connection, world.other_owner).audit(
            actor_kind="human",
            actor_user_id=world.human,
            actor_identity_id=world.identity,
        )
    assert scalar(
        world.env,
        "SELECT a.owner_id <> i.owner_id FROM audit_events a"
        f" JOIN user_identities i ON i.id = a.actor_identity_id WHERE a.id = '{event}'",
    )


def test_an_audit_event_names_an_existing_identity(world: World) -> None:
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).audit(actor_identity_id=make_id("ident")),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    error = error_of_action(
        world.env,
        lambda c: Rows(c, world.owner).audit(
            actor_kind="human", actor_user_id=make_id("user")
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def _bad_ids(prefix: str) -> list[str]:
    body = make_id("task").split("-", 1)[1]
    return [
        f"gh-{body}" if prefix != "gh" else f"user-{body}",
        f"nope-{body}",
        f"{prefix}-{body.upper()}",
        f"{prefix}-{body[:-1]}",
        f"{prefix}-{body}a",
        f"{prefix}-1{body[1:]}",
        f"{prefix}-{body}\n",
        f" {prefix}-{body}",
        body,
        "",
    ]


def test_the_audit_pointers_are_format_checked(world: World) -> None:
    for column, prefix in (
        ("project_id", "project"),
        ("run_id", "run"),
        ("subject_id", "task"),
    ):
        for value in _bad_ids(prefix):
            _rejected_by(
                world,
                lambda r, c=column, v=value: r.audit(**{c: v}),
                f"ck_audit_events_{column}_format",
            )
    body = make_id("task").split("-", 1)[1]
    # Each pointer takes its own prefix only, except the subject.
    for column, wrong in (
        ("project_id", f"run-{body}"),
        ("run_id", f"project-{body}"),
    ):
        _rejected_by(
            world,
            lambda r, c=column, v=wrong: r.audit(**{c: v}),
            f"ck_audit_events_{column}_format",
        )
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        for prefix in sorted(uids.FIRST_PARTY_PREFIXES.values()):
            rows.audit(subject_id=f"{prefix}-{body}")
        # Pointers to rows that do not exist are accepted: there is no foreign key.
        rows.audit(project_id=make_id("project"), run_id=make_id("run"))
        rows.audit(project_id=None, run_id=None, subject_id=None)


def test_audit_details_must_be_an_object_and_default_to_empty(world: World) -> None:
    with connect(world.env) as connection:
        event = Rows(connection, world.owner).audit()
    assert (
        scalar(
            world.env, f"SELECT details::text FROM audit_events WHERE id = '{event}'"
        )
        == "{}"
    )
    for value in (NO_ITEMS, "x", 1, None):
        error = error_of_action(
            world.env,
            lambda c, v=value: Rows(c, world.owner).audit(details=Jsonb(v)),
        )
        assert check_name(error) == "ck_audit_events_details_is_object"


def test_audit_details_are_guarded_at_every_depth() -> None:
    userinfo = "https://" + "u:p@h/"
    for details in (
        {"credentials": 1},
        {"deleted": {"credentials": 4}},
        {"deleted": [{"table": "t", "rows": 1, "secret": "x"}]},
        {"a": {"b": {"c": {"api_key": "x"}}}},
        {"a": [[{"passphrase": "x"}]]},
        {"clientSecret": "x"},
        {"u": userinfo},
        {"a": {"b": [userinfo]}},
    ):
        with pytest.raises(RowValidationError) as caught:
            validate_row(AuditEvent, {"details": details})
        assert caught.value.column == "details"
        assert "u:p" not in str(caught.value)
    # Values are never scanned for credential-shaped tokens.
    ghp = "ghp_" + "a" * 36
    deleted = [{"table": "credentials", "rows": 2}, {"table": "runs", "rows": 0}]
    details = {"deleted": deleted, "reason": ghp, "session_user": "platform"}
    assert validate_row(AuditEvent, {"details": details})["details"] == details


def test_an_audit_row_survives_the_deletion_of_what_it_names(world: World) -> None:
    project = make_id("project")
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).audit(project_id=world.project, run_id=run)
        run_sql(connection, "DELETE FROM runs WHERE id = %s", (run,))
        run_sql(connection, "DELETE FROM tasks WHERE id = %s", (world.task,))
        run_sql(connection, "DELETE FROM projects WHERE id = %s", (world.project,))
        Rows(connection, world.owner).audit(project_id=project)
    assert scalar(world.env, "SELECT count(*) FROM audit_events") == 2
    assert (
        scalar(world.env, f"SELECT run_id FROM audit_events WHERE run_id = '{run}'")
        == run
    )
    assert (
        scalar(world.env, f"SELECT count(*) FROM projects WHERE id = '{world.project}'")
        == 0
    )


def test_a_pointer_check_rejects_a_bad_value_without_an_insert(
    world: World,
) -> None:
    assert_check_rejects(
        world.env,
        "INSERT INTO audit_events (id, owner_id, event_type, actor_kind, surface,"
        " project_id) VALUES (%s, %s, 'e', 'system', 'api', 'not-a-project')",
        (make_id("audit"), world.owner),
        "ck_audit_events_project_id_format",
    )
    assert scalar(world.env, "SELECT count(*) FROM audit_events") == 0


def test_a_run_cannot_be_deleted_while_an_event_names_it(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).event(world.project, run, 1)
    error = error_of_action(
        world.env, lambda c: run_sql(c, "DELETE FROM runs WHERE id = %s", (run,))
    )
    assert isinstance(error, psycopg.errors.RestrictViolation)
    assert error.diag.constraint_name == "fk_run_events_project_id_run_id_runs"


def test_a_concurrent_event_insert_blocks_the_delete_of_its_run(world: World) -> None:
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
    error = race(
        world.env,
        lambda holder: Rows(holder, world.owner).event(world.project, run, 1),
        lambda other: run_sql(other, "DELETE FROM runs WHERE id = %s", (run,)),
    )
    assert isinstance(error, psycopg.errors.RestrictViolation)
    assert scalar(world.env, "SELECT count(*) FROM runs") == 1

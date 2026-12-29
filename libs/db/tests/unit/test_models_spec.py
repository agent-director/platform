"""Specification ladder: tasks, artifacts, phases, approvals, phase transitions."""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import psycopg
import psycopg.errors
import pytest
from _concurrency_support import race
from _error_support import check_name, error_of_sql
from _migration_support import DbEnv, connect, run_sql, scalar
from pydantic import ValidationError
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
from sqlalchemy import CheckConstraint, Table
from sqlalchemy import exc as sa_exc
from sqlalchemy.orm import Session

import agent_director_db.models  # noqa: F401
from agent_director_db import enums, ids
from agent_director_db.base import Base
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.migrations import helpers
from agent_director_db.models import config_schemas
from agent_director_db.models.spec import (
    PhaseTransition,
    SpecArtifact,
    SpecArtifactApproval,
    SpecArtifactPhase,
    Task,
)
from agent_director_db.yamlio.schemas import BundleTask
from contracts import uids

SPEC_TABLES = (
    "tasks",
    "spec_artifacts",
    "spec_artifact_phases",
    "spec_artifact_approvals",
    "phase_transitions",
)
APPEND_ONLY = SPEC_TABLES[1:]
SHA = "a" * 64
VIEW = "effective_spec_artifact_approvals"


def _meta(name: str) -> Table:
    return Base.metadata.tables[name]


def _insert(
    connection: "psycopg.Connection[Any]", table: str, row: Mapping[str, object]
) -> str:
    columns = ", ".join(f'"{column}"' for column in row)
    marks = ", ".join(["%s"] * len(row))
    run_sql(
        connection,
        f'INSERT INTO public."{table}" ({columns}) VALUES ({marks})',
        list(row.values()),
    )
    return str(row.get("id", ""))


@dataclass
class World:
    env: Mapping[str, str]
    app: Mapping[str, str]
    owner: str
    other_owner: str
    project: str
    other_project: str
    foreign_project: str
    human: str
    task: str
    artifact: str


class Rows:
    """Inserts rows with valid defaults on one connection."""

    def __init__(self, connection: "psycopg.Connection[Any]", owner: str) -> None:
        self.connection = connection
        self.owner = owner

    def task(self, project: str, **columns: object) -> str:
        identifier = str(columns.pop("id", None) or make_id("task"))
        row: dict[str, object] = {
            "id": identifier,
            "owner_id": self.owner,
            "project_id": project,
            "title": "t",
            "task_origin": "operator",
            "workflow_profile": "full",
            "lineage_root_id": identifier,
        }
        row.update(columns)
        return _insert(self.connection, "tasks", row)

    def artifact(
        self,
        project: str,
        task: str,
        *,
        seq: int = 1,
        kind: str = "questions",
        slug: str = "q",
        **columns: object,
    ) -> str:
        row: dict[str, object] = {
            "id": make_id("artifact"),
            "owner_id": self.owner,
            "project_id": project,
            "task_id": task,
            "seq": seq,
            "kind": kind,
            "artifact_class": "result",
            "slug": slug,
            "shadow_repo_path": f"{task}/{seq:02d}-{kind}-{slug}.md",
            "content_sha256": SHA,
            "created_by_actor_kind": "system",
        }
        row.update(columns)
        return _insert(self.connection, "spec_artifacts", row)

    def approval(self, project: str, artifact: str, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("approval"),
            "owner_id": self.owner,
            "project_id": project,
            "artifact_id": artifact,
            "action": "approve",
            "actor_kind": "virtual_developer",
            "surface": "api",
        }
        row.update(columns)
        return _insert(self.connection, "spec_artifact_approvals", row)

    def run(self, project: str, **columns: object) -> str:
        identifier = make_id("run")
        row: dict[str, object] = {
            "id": identifier,
            "owner_id": self.owner,
            "project_id": project,
            "temporal_workflow_id": f"wf-{identifier}",
            "temporal_run_id": f"tr-{identifier}",
        }
        row.update(columns)
        return _insert(self.connection, "runs", row)

    def transition(self, project: str, task: str, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id("transition"),
            "owner_id": self.owner,
            "project_id": project,
            "task_id": task,
            "from_phase": "questions",
            "to_phase": "research",
            "actor_kind": "system",
        }
        row.update(columns)
        return _insert(self.connection, "phase_transitions", row)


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
    return _insert(
        connection,
        "projects",
        {"id": make_id("project"), "owner_id": owner, "slug": slug, "name": slug},
    )


@pytest.fixture
def world(migrated_db: DbEnv) -> World:
    owner = _user(migrated_db.owner, "alice")
    other = _user(migrated_db.owner, "bob")
    human = _user(migrated_db.owner, "carol")
    with connect(migrated_db.owner, autocommit=False) as connection:
        rows = Rows(connection, owner)
        project = _project(connection, owner, "alpha")
        other_project = _project(connection, owner, "beta")
        foreign_project = _project(connection, other, "gamma")
        task = rows.task(project)
        artifact = rows.artifact(project, task)
        connection.commit()
    return World(
        migrated_db.owner,
        migrated_db.app,
        owner,
        other,
        project,
        other_project,
        foreign_project,
        human,
        task,
        artifact,
    )


def _fails(world: World, action: Callable[[Rows], object]) -> psycopg.Error:
    with (
        connect(world.env, autocommit=False) as connection,
        pytest.raises(psycopg.Error) as caught,
    ):
        action(Rows(connection, world.owner))
        connection.commit()
    return caught.value


# --- Enums ---------------------------------------------------------------------------


def test_the_enums_have_exactly_the_listed_values() -> None:
    def values(enum: type) -> set[str]:
        return {str(member.value) for member in enum}

    assert values(enums.TaskOrigin) == {
        "operator",
        "external_event",
        "schedule",
        "supervisor",
        "agent",
    }
    assert values(enums.ChangeClass) == {
        "structural",
        "behavioral",
        "security_or_governance",
    }
    assert values(enums.DoorClass) == {"expand", "migrate", "contract"}
    assert values(enums.ArtifactKind) == {
        "questions",
        "research",
        "design",
        "outline",
        "plan",
    }
    assert values(enums.ArtifactClass) == {"result", "evidence"}
    assert values(enums.LadderPhase) == {
        "questions",
        "research",
        "design",
        "outline",
        "implement",
        "publish",
    }
    assert values(enums.ActorKind) == {"human", "virtual_developer", "agent", "system"}
    assert values(enums.ClientSurface) == {
        "ui",
        "cli",
        "acp",
        "slack",
        "api",
        "break_glass",
    }
    assert values(enums.ApprovalAction) == {"approve", "revoke"}
    assert values(enums.AutoAdvanceBasis) == {
        "project_flag",
        "task_override",
        "graduation_6_7b",
    }


def test_enum_columns_match_their_check_constraints(migrated_db: DbEnv) -> None:
    for table, column, enum in (
        ("tasks", "task_origin", enums.TaskOrigin),
        ("tasks", "workflow_profile", enums.WorkflowProfile),
        ("tasks", "change_class", enums.ChangeClass),
        ("spec_artifacts", "kind", enums.ArtifactKind),
        ("spec_artifacts", "artifact_class", enums.ArtifactClass),
        ("spec_artifacts", "created_by_actor_kind", enums.ActorKind),
        ("spec_artifacts", "auto_advanced_actor_kind", enums.ActorKind),
        ("spec_artifact_phases", "change_class", enums.ChangeClass),
        ("spec_artifact_phases", "door_class", enums.DoorClass),
        ("spec_artifact_approvals", "action", enums.ApprovalAction),
        ("spec_artifact_approvals", "surface", enums.ClientSurface),
        ("phase_transitions", "from_phase", enums.LadderPhase),
        ("phase_transitions", "to_phase", enums.LadderPhase),
        ("phase_transitions", "auto_advance_basis", enums.AutoAdvanceBasis),
        ("phase_transitions", "actor_kind", enums.ActorKind),
    ):
        assert_enum_matches_check(migrated_db.owner, table, column, enum)


# --- Model structure -----------------------------------------------------------------


def test_the_prefixes_follow_the_registry() -> None:
    expected = {
        "tasks": "task",
        "spec_artifacts": "artifact",
        "spec_artifact_approvals": "approval",
        "phase_transitions": "transition",
    }
    for name, prefix in expected.items():
        assert ids.prefix_for(name) == prefix
        assert_id_format(_meta(name))
    assert "spec_artifact_phases" not in ids.TABLE_ENTITY
    assert "id" not in _meta("spec_artifact_phases").c


def test_every_table_is_owner_scoped_with_an_owner_consistent_project() -> None:
    for name in SPEC_TABLES:
        table = _meta(name)
        assert_owner_scoped(table)
        assert_owner_project_fk(table)
        assert table.c.project_id.nullable is False
        if "id" in table.c:
            assert_unique(table, ("owner_id", "id"))
    for name in ("tasks", "spec_artifacts"):
        assert_unique(_meta(name), ("project_id", "id"))


def test_children_reference_parents_in_the_same_project() -> None:
    for table, column, target in (
        ("tasks", "parent_task_id", "tasks"),
        ("tasks", "lineage_root_id", "tasks"),
        ("spec_artifacts", "task_id", "tasks"),
        ("spec_artifact_phases", "artifact_id", "spec_artifacts"),
        ("spec_artifact_approvals", "artifact_id", "spec_artifacts"),
        ("phase_transitions", "task_id", "tasks"),
    ):
        assert_composite_fk(
            _meta(table), ("project_id", column), target, ("project_id", "id")
        )
    assert_composite_fk(
        _meta("phase_transitions"),
        ("project_id", "task_id", "gated_artifact_id"),
        "spec_artifacts",
        ("project_id", "task_id", "id"),
    )


def test_the_lineage_root_reference_is_deferred_and_no_other_reference_is() -> None:
    deferred = {
        constraint.name
        for table in map(_meta, SPEC_TABLES)
        for constraint in table.foreign_key_constraints
        if constraint.deferrable
    }
    assert deferred == {"fk_tasks_project_id_lineage_root_id_tasks"}


def test_natural_keys_and_the_phase_key() -> None:
    assert_unique(_meta("spec_artifacts"), ("task_id", "seq"))
    key = [column.name for column in _meta("spec_artifact_phases").primary_key.columns]
    assert key == ["artifact_id", "position"]


def test_phase_transitions_run_id_is_a_same_project_reference() -> None:
    table = _meta("phase_transitions")
    assert table.c.run_id.nullable is True
    assert_composite_fk(table, ("project_id", "run_id"), "runs", ("project_id", "id"))


def test_no_publish_override_or_secret_column_exists() -> None:
    columns = {column.name for column in _meta("tasks").c}
    assert "auto_advance_implement_to_publish" not in columns
    assert not {name for name in columns if "publish" in name}
    assert_no_secret_columns(Base.metadata)


def test_the_models_register_every_table_and_the_slug_rule() -> None:
    assert set(SPEC_TABLES) <= set(Base.metadata.tables)
    assert {
        Task.__tablename__,
        SpecArtifact.__tablename__,
        SpecArtifactPhase.__tablename__,
        SpecArtifactApproval.__tablename__,
        PhaseTransition.__tablename__,
    } == set(SPEC_TABLES)
    checks = {
        str(constraint.sqltext)
        for constraint in _meta("spec_artifacts").constraints
        if isinstance(constraint, CheckConstraint)
    }
    assert ids.not_an_id_sql("slug") in checks
    with pytest.raises(config_schemas.RowValidationError):
        config_schemas.validate_row(SpecArtifact, {"slug": "task-" + "a" * 24})


def test_the_spec_tables_hold_no_json_columns() -> None:
    from sqlalchemy.dialects.postgresql import JSONB

    for name in SPEC_TABLES:
        assert not [c for c in _meta(name).c if isinstance(c.type, JSONB)], name


def test_append_only_tables_are_registered_by_the_revision(
    frozen_registries: Any,
) -> None:
    assert set(APPEND_ONLY) <= set(frozen_registries.append_only_tables)
    assert "tasks" not in frozen_registries.append_only_tables
    assert VIEW in frozen_registries.views
    for trigger in (
        ("tasks", "tasks_lineage_parent"),
        ("tasks", "tasks_immutable_columns"),
        ("tasks", "tasks_workflow_profile_no_downgrade"),
        ("spec_artifacts", "spec_artifacts_append_only"),
    ):
        assert trigger in frozen_registries.triggers


# --- tasks ---------------------------------------------------------------------------


def test_light_profiles_require_an_allowed_task_origin(world: World) -> None:
    lighter = [value for value in enums.WORKFLOW_PROFILE.values if value != "full"]
    assert len(lighter) == 3
    light_allowed = ("operator", "external_event", "schedule")
    full_only = ("supervisor", "agent")
    assert set(light_allowed) | set(full_only) == set(enums.TASK_ORIGIN.values)

    for origin in full_only:
        for profile in lighter:
            error = _fails(
                world,
                lambda r, o=origin, p=profile: r.task(
                    world.project, task_origin=o, workflow_profile=p
                ),
            )
            assert check_name(error) == "ck_tasks_light_profile_allowed_origin"

    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        for origin in light_allowed:
            rows.task(world.project, task_origin=origin, workflow_profile="full")
            for profile in lighter:
                rows.task(world.project, task_origin=origin, workflow_profile=profile)
        full_only_ids = {
            origin: rows.task(
                world.project, task_origin=origin, workflow_profile="full"
            )
            for origin in full_only
        }
        operator_full_id = rows.task(
            world.project, task_origin="operator", workflow_profile="full"
        )
        automated_full_ids = {
            origin: rows.task(
                world.project, task_origin=origin, workflow_profile="full"
            )
            for origin in ("external_event", "schedule")
        }
        automated_light_ids = {
            origin: rows.task(
                world.project, task_origin=origin, workflow_profile="oneshot"
            )
            for origin in ("external_event", "schedule")
        }

    for task_id in full_only_ids.values():
        for profile in lighter:
            with (
                connect(world.env) as connection,
                pytest.raises(psycopg.errors.CheckViolation) as caught,
            ):
                run_sql(
                    connection,
                    "UPDATE tasks SET workflow_profile = %s WHERE id = %s",
                    (profile, task_id),
                )
            assert check_name(caught.value) == "ck_tasks_light_profile_allowed_origin"

    for task_id in automated_full_ids.values():
        for profile in lighter:
            with (
                connect(world.env) as connection,
                pytest.raises(
                    psycopg.errors.RaiseException,
                    match="cannot be downgraded from full",
                ),
            ):
                run_sql(
                    connection,
                    "UPDATE tasks SET workflow_profile = %s WHERE id = %s",
                    (profile, task_id),
                )

    with connect(world.env) as connection:
        for profile in lighter:
            run_sql(
                connection,
                "UPDATE tasks SET workflow_profile = %s WHERE id = %s",
                (profile, operator_full_id),
            )
        # Light external_event and schedule tasks may still escalate to full.
        for task_id in automated_light_ids.values():
            run_sql(
                connection,
                "UPDATE tasks SET workflow_profile = 'full' WHERE id = %s",
                (task_id,),
            )

    # Once escalated to full, downgrading back to a light profile is rejected.
    for task_id in automated_light_ids.values():
        with (
            connect(world.env) as connection,
            pytest.raises(
                psycopg.errors.RaiseException,
                match="cannot be downgraded from full",
            ),
        ):
            run_sql(
                connection,
                "UPDATE tasks SET workflow_profile = 'oneshot' WHERE id = %s",
                (task_id,),
            )


def test_a_root_task_is_its_own_lineage_root_in_one_insert(migrated_db: DbEnv) -> None:
    owner = _user(migrated_db.owner, "orm-owner")
    with connect(migrated_db.owner) as connection:
        project = _project(connection, owner, "orm")
    engine = create_sync(migrated_db.app)
    try:
        with Session(engine) as session:
            task = Task(
                owner_id=owner,
                project_id=project,
                title="root",
                task_origin="operator",
                workflow_profile="full",
            )
            task.id = make_id("task")
            task.lineage_root_id = task.id
            session.add(task)
            session.commit()
            assert task.id.startswith("task-")
    finally:
        engine.dispose()


def test_the_task_id_default_is_generated_client_side() -> None:
    column = _meta("tasks").c.id
    assert column.server_default is None
    assert column.default is not None
    generated = cast(Any, column.default).arg(None)
    assert uids.is_registered_id(generated)
    assert generated.startswith("task-")


def test_a_root_must_be_its_own_lineage_root(world: World) -> None:
    other_root = make_id("task")
    error = _fails(
        world,
        lambda r: r.task(world.project, lineage_root_id=other_root, id=make_id("task")),
    )
    assert check_name(error) == "ck_tasks_root_is_own_lineage_root"


def test_exchanging_task_ids_cannot_build_a_cycle(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        chain = [world.task]
        for _ in range(3):
            chain.append(
                rows.task(
                    world.project,
                    parent_task_id=chain[-1],
                    lineage_root_id=world.task,
                )
            )
    first, last = chain[1], chain[3]
    error = error_of_sql(
        world.app,
        "UPDATE tasks SET id = CASE id WHEN %s THEN %s ELSE %s END WHERE id IN (%s, %s)",
        (first, last, first, first, last),
    )
    assert error.sqlstate == "P0001"
    assert "immutable column" in str(error)


def test_a_task_cannot_be_its_own_parent(world: World) -> None:
    identifier = make_id("task")
    error = _fails(
        world,
        lambda r: r.task(
            world.project,
            id=identifier,
            parent_task_id=identifier,
            lineage_root_id=identifier,
        ),
    )
    # The lineage trigger runs before the CHECKs and finds no stored parent, so it
    # reports the missing parent; the CHECK is a second line of defence.
    assert error.sqlstate == "23503"
    names = {
        constraint.name
        for constraint in _meta("tasks").constraints
        if isinstance(constraint, CheckConstraint)
    }
    assert "ck_tasks_parent_is_not_self" in names


def test_the_self_parent_check_holds_without_the_lineage_trigger(
    world: World,
) -> None:
    identifier = make_id("task")
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, "ALTER TABLE tasks DISABLE TRIGGER tasks_lineage_parent")
        with pytest.raises(psycopg.errors.CheckViolation) as caught:
            Rows(connection, world.owner).task(
                world.project,
                id=identifier,
                parent_task_id=identifier,
                lineage_root_id=identifier,
            )
        assert caught.value.diag.constraint_name == "ck_tasks_parent_is_not_self"
        connection.rollback()
    assert (
        scalar(
            world.env,
            "SELECT tgenabled FROM pg_trigger WHERE tgname = 'tasks_lineage_parent'",
        )
        == "O"
    )


def test_a_child_keeps_the_lineage_root_of_its_parent(world: World) -> None:
    with connect(world.env) as connection:
        child = Rows(connection, world.owner).task(
            world.project, parent_task_id=world.task, lineage_root_id=world.task
        )
        grandchild = Rows(connection, world.owner).task(
            world.project, parent_task_id=child, lineage_root_id=world.task
        )
    assert grandchild
    # A child that names itself as the root is refused by the trigger.
    identifier = make_id("task")
    error = _fails(
        world,
        lambda r: r.task(
            world.project,
            id=identifier,
            parent_task_id=world.task,
            lineage_root_id=identifier,
        ),
    )
    assert error.sqlstate == "P0001"
    assert "lineage root" in str(error)
    # A deeper child must name the root, not its direct parent.
    error = _fails(
        world,
        lambda r: r.task(world.project, parent_task_id=child, lineage_root_id=child),
    )
    assert error.sqlstate == "P0001"


def test_a_child_cannot_cross_projects(world: World) -> None:
    with connect(world.env) as connection:
        other = Rows(connection, world.owner).task(world.other_project)
    error = _fails(
        world,
        lambda r: r.task(world.project, parent_task_id=other, lineage_root_id=other),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    foreign = _fails(
        world,
        lambda r: r.task(world.foreign_project),
    )
    assert isinstance(foreign, psycopg.errors.ForeignKeyViolation)


def test_the_lineage_columns_and_origin_are_immutable(world: World) -> None:
    with connect(world.env) as connection:
        child = Rows(connection, world.owner).task(
            world.project, parent_task_id=world.task, lineage_root_id=world.task
        )
    for column, key, value in (
        ("lineage_root_id", world.task, child),
        ("task_origin", world.task, "agent"),
        ("project_id", world.task, world.other_project),
        ("parent_task_id", child, None),
    ):
        assert_immutable(world.env, "tasks", column, "id", key, value)
    error = error_of_sql(
        world.env,
        "UPDATE tasks SET lineage_root_id = %s WHERE id = %s",
        (child, world.task),
    )
    assert error.sqlstate == "P0001"
    with connect(world.env) as connection:
        run_sql(
            connection, "UPDATE tasks SET title = 'renamed' WHERE id = %s", (child,)
        )


def test_an_auto_advance_override_needs_its_attribution(world: World) -> None:
    for step in (
        "questions_to_research",
        "research_to_design",
        "design_to_outline",
        "outline_to_implement",
    ):
        column = f"auto_advance_{step}_override"
        error = _fails(world, lambda r, c=column: r.task(world.project, **{c: True}))
        assert check_name(error) == "ck_tasks_override_has_attribution", column
    error = _fails(
        world,
        lambda r: r.task(world.project, auto_advance_overridden_by_user_id=world.human),
    )
    assert check_name(error) == "ck_tasks_override_has_attribution"
    with connect(world.env) as connection:
        Rows(connection, world.owner).task(
            world.project,
            auto_advance_design_to_outline_override=False,
            auto_advance_overridden_by_user_id=world.human,
        )
        Rows(connection, world.owner).task(
            world.project,
            workflow_profile_overridden_by_user_id=world.human,
            change_class="structural",
        )


def test_a_task_rejects_bad_enum_values(world: World) -> None:
    for column, value, constraint in (
        ("task_origin", "github_event", "ck_tasks_task_origin_values"),
        ("task_origin", "robot", "ck_tasks_task_origin_values"),
        ("workflow_profile", "huge", "ck_tasks_workflow_profile_values"),
        ("change_class", "cosmetic", "ck_tasks_change_class_values"),
    ):
        error = _fails(
            world, lambda r, c=column, v=value: r.task(world.project, **{c: v})
        )
        assert check_name(error) == constraint


def test_bundle_task_accepts_current_origins_and_rejects_github_event() -> None:
    task_id = make_id("task")
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    base: dict[str, Any] = {
        "id": task_id,
        "owner": "alice",
        "project": "demo",
        "title": "triage",
        "task_origin": "operator",
        "workflow_profile": "full",
        "workflow_profile_overridden_by": None,
        "parent_task_id": None,
        "lineage_root_id": task_id,
        "change_class": None,
        "auto_advance_questions_to_research_override": None,
        "auto_advance_research_to_design_override": None,
        "auto_advance_design_to_outline_override": None,
        "auto_advance_outline_to_implement_override": None,
        "auto_advance_overridden_by": None,
        "created_at": now,
        "updated_at": now,
        "version": 1,
    }
    for origin in ("operator", "external_event", "schedule", "supervisor", "agent"):
        row = BundleTask.model_validate({**base, "task_origin": origin})
        assert row.task_origin == origin
    for bad in ("github_event", "robot"):
        with pytest.raises(ValidationError) as caught:
            BundleTask.model_validate({**base, "task_origin": bad})
        assert any(err["loc"] == ("task_origin",) for err in caught.value.errors())


def test_a_concurrent_parent_delete_makes_a_child_insert_wait_then_fail(
    world: World,
) -> None:
    with connect(world.env) as connection:
        parent = Rows(connection, world.owner).task(world.project)
    error = race(
        world.env,
        lambda holder: run_sql(holder, "DELETE FROM tasks WHERE id = %s", (parent,)),
        lambda other: Rows(other, world.owner).task(
            world.project, parent_task_id=parent, lineage_root_id=parent
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


_TASK_COLUMNS = (
    "id, owner_id, project_id, title, task_origin, workflow_profile,"
    " parent_task_id, lineage_root_id"
)


def _task_values(
    world: World, identifier: str, parent: str | None, root: str
) -> tuple[object, ...]:
    return (
        identifier,
        world.owner,
        world.project,
        "t",
        "operator",
        "full",
        parent,
        root,
    )


def _multi_row_insert(world: World, rows: Sequence[tuple[object, ...]]) -> None:
    marks = ", ".join(["(%s, %s, %s, %s, %s, %s, %s, %s)"] * len(rows))
    params = [value for row in rows for value in row]
    with connect(world.env, autocommit=False) as connection:
        run_sql(
            connection,
            f"INSERT INTO tasks ({_TASK_COLUMNS}) VALUES {marks}",
            params,
        )
        connection.commit()


def test_a_child_listed_before_its_parent_in_one_insert_is_rejected(
    world: World,
) -> None:
    parent, child = make_id("task"), make_id("task")
    with pytest.raises(psycopg.Error) as caught:
        _multi_row_insert(
            world,
            [
                # The wrong root would pass the end-of-statement foreign key.
                _task_values(world, child, parent, child),
                _task_values(world, parent, None, parent),
            ],
        )
    assert caught.value.sqlstate == "23503"
    assert scalar(world.env, "SELECT count(*) FROM tasks") == 1


def test_a_two_row_lineage_cycle_in_one_insert_is_rejected(world: World) -> None:
    first, second = make_id("task"), make_id("task")
    with pytest.raises(psycopg.Error) as caught:
        _multi_row_insert(
            world,
            [
                _task_values(world, first, second, first),
                _task_values(world, second, first, first),
            ],
        )
    assert caught.value.sqlstate == "23503"
    assert scalar(world.env, "SELECT count(*) FROM tasks") == 1


def test_a_parent_listed_before_its_child_in_one_insert_is_accepted(
    world: World,
) -> None:
    parent, child = make_id("task"), make_id("task")
    _multi_row_insert(
        world,
        [
            _task_values(world, parent, None, parent),
            _task_values(world, child, parent, parent),
        ],
    )
    assert scalar(world.env, "SELECT count(*) FROM tasks") == 3
    with pytest.raises(psycopg.Error) as caught:
        _multi_row_insert(
            world,
            [
                _task_values(world, make_id("task"), None, world.task),
            ],
        )
    assert caught.value.sqlstate == "23514"


def test_an_orm_flush_of_a_parent_and_child_succeeds_when_the_parent_is_added_first(
    migrated_db: DbEnv,
) -> None:
    """The unit of work inserts same-table rows in the order they were added, so a
    parent added before its child flushes cleanly in one flush. A child added
    first fails with the foreign key error, and nothing is stored."""
    owner = _user(migrated_db.owner, "flush-owner")
    with connect(migrated_db.owner) as connection:
        project = _project(connection, owner, "flush")

    def task(identifier: str, parent: str | None, root: str) -> Task:
        row = Task(
            owner_id=owner,
            project_id=project,
            title="t",
            task_origin="operator",
            workflow_profile="full",
            parent_task_id=parent,
        )
        row.id = identifier
        row.lineage_root_id = root
        return row

    engine = create_sync(migrated_db.app)
    try:
        parent, child = make_id("task"), make_id("task")
        with Session(engine) as session:
            session.add(task(parent, None, parent))
            session.add(task(child, parent, parent))
            session.commit()
        parent, child = make_id("task"), make_id("task")
        with Session(engine) as session:
            session.add(task(child, parent, parent))
            session.add(task(parent, None, parent))
            with pytest.raises(sa_exc.DBAPIError) as caught:
                session.commit()
            assert getattr(caught.value.orig, "sqlstate", None) == "23503"
    finally:
        engine.dispose()
    assert (
        scalar(
            migrated_db.owner,
            f"SELECT count(*) FROM tasks WHERE project_id = '{project}'",
        )
        == 2
    )


def test_a_concurrent_unrelated_parent_update_does_not_block_a_child_insert(
    world: World,
) -> None:
    with connect(world.env, autocommit=False) as holder:
        run_sql(holder, "UPDATE tasks SET title = 'busy' WHERE id = %s", (world.task,))
        with connect(world.env) as other:
            run_sql(other, "SET lock_timeout = '2s'")
            Rows(other, world.owner).task(
                world.project, parent_task_id=world.task, lineage_root_id=world.task
            )
        holder.rollback()


# --- spec_artifacts and spec_artifact_phases -----------------------------------------


def test_an_artifact_revision_is_a_new_seq(world: World) -> None:
    error = _fails(world, lambda r: r.artifact(world.project, world.task, seq=1))
    assert isinstance(error, psycopg.errors.UniqueViolation)
    with connect(world.env) as connection:
        Rows(connection, world.owner).artifact(world.project, world.task, seq=2)
        Rows(connection, world.owner).artifact(
            world.project, world.task, seq=99, kind="plan", slug="p"
        )


def test_the_sequence_is_one_to_ninety_nine(world: World) -> None:
    for seq in (0, 100):
        error = _fails(
            world, lambda r, seq=seq: r.artifact(world.project, world.task, seq=seq)
        )
        assert check_name(error) == "ck_spec_artifacts_seq_range"


def test_every_spec_rung_is_a_result(world: World) -> None:
    error = _fails(
        world,
        lambda r: r.artifact(
            world.project, world.task, seq=2, artifact_class="evidence"
        ),
    )
    assert check_name(error) == "ck_spec_artifacts_artifact_class_is_result"


def test_the_shadow_path_follows_the_formula(world: World) -> None:
    for path in (
        f"{world.task}/2-questions-q.md",
        f"{world.task}/02-questions-other.md",
        f"{world.task}/02-research-q.md",
        f"x/{world.task}/02-questions-q.md",
        f"{world.task}/02-questions-q.txt",
        f"{make_id('task')}/02-questions-q.md",
    ):
        error = _fails(
            world,
            lambda r, path=path: r.artifact(
                world.project, world.task, seq=2, shadow_repo_path=path
            ),
        )
        assert check_name(error) == "ck_spec_artifacts_shadow_repo_path_format"
    with connect(world.env) as connection:
        Rows(connection, world.owner).artifact(world.project, world.task, seq=10)


def test_the_hash_slug_and_kind_are_checked(world: World) -> None:
    for column, value, constraint in (
        ("content_sha256", "A" * 64, "ck_spec_artifacts_content_sha256_format"),
        ("content_sha256", "a" * 63, "ck_spec_artifacts_content_sha256_format"),
        ("content_sha256", "a" * 65, "ck_spec_artifacts_content_sha256_format"),
        (
            "created_by_actor_kind",
            "robot",
            "ck_spec_artifacts_created_by_actor_kind_values",
        ),
    ):
        error = _fails(
            world,
            lambda r, c=column, v=value: r.artifact(
                world.project, world.task, seq=2, **{c: v}
            ),
        )
        assert check_name(error) == constraint
    for slug in ("Bad", "-x", "artifact-" + "a" * 24):
        error = _fails(
            world,
            lambda r, slug=slug: r.artifact(
                world.project,
                world.task,
                seq=2,
                slug=slug,
                shadow_repo_path=f"{world.task}/02-questions-{slug}.md",
            ),
        )
        assert check_name(error) in {
            "ck_spec_artifacts_slug_format",
            "ck_spec_artifacts_slug_not_an_id",
        }
    error = _fails(
        world,
        lambda r: r.artifact(world.project, world.task, seq=2, kind="notes"),
    )
    assert check_name(error) == "ck_spec_artifacts_kind_values"


def test_a_human_artifact_needs_a_user_and_other_actors_forbid_one(
    world: World,
) -> None:
    error = _fails(
        world,
        lambda r: r.artifact(
            world.project, world.task, seq=2, created_by_actor_kind="human"
        ),
    )
    assert check_name(error) == "ck_spec_artifacts_human_creator_has_user"
    error = _fails(
        world,
        lambda r: r.artifact(
            world.project, world.task, seq=2, created_by_user_id=world.human
        ),
    )
    assert check_name(error) == "ck_spec_artifacts_human_creator_has_user"
    with connect(world.env) as connection:
        Rows(connection, world.owner).artifact(
            world.project,
            world.task,
            seq=2,
            created_by_actor_kind="human",
            created_by_user_id=world.human,
        )


def test_the_auto_advanced_flag_and_actor_agree(world: World) -> None:
    error = _fails(
        world,
        lambda r: r.artifact(world.project, world.task, seq=2, auto_advanced=True),
    )
    assert check_name(error) == "ck_spec_artifacts_auto_advanced_has_actor"
    error = _fails(
        world,
        lambda r: r.artifact(
            world.project, world.task, seq=2, auto_advanced_actor_kind="system"
        ),
    )
    assert check_name(error) == "ck_spec_artifacts_auto_advanced_has_actor"
    with connect(world.env) as connection:
        Rows(connection, world.owner).artifact(
            world.project,
            world.task,
            seq=2,
            auto_advanced=True,
            auto_advanced_actor_kind="system",
        )


def test_an_artifact_cannot_reference_another_projects_task(world: World) -> None:
    error = _fails(world, lambda r: r.artifact(world.other_project, world.task, seq=2))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_artifacts_are_append_only_for_both_roles(world: World) -> None:
    for statement in (
        "UPDATE spec_artifacts SET content_sha256 = %s",
        "UPDATE spec_artifacts SET slug = 'z'",
        "UPDATE spec_artifacts SET auto_advanced = auto_advanced",
    ):
        params = ("b" * 64,) if "%s" in statement else ()
        with connect(world.app) as connection, pytest.raises(psycopg.Error) as caught:
            run_sql(connection, statement, params)
        if "auto_advanced =" in statement:
            assert caught.value.sqlstate == "P0001"
        else:
            assert isinstance(caught.value, psycopg.errors.InsufficientPrivilege)
    error = error_of_sql(
        world.env, "UPDATE spec_artifacts SET content_sha256 = %s", ("b" * 64,)
    )
    assert error.sqlstate == "P0001"
    assert error_of_sql(world.app, "DELETE FROM spec_artifacts").sqlstate == "42501"
    assert error_of_sql(world.env, "DELETE FROM spec_artifacts").sqlstate == "P0001"
    # TRUNCATE of a table that other tables reference is refused (0A000) before
    # the append-only trigger runs; with CASCADE it reaches the trigger. The app role
    # has no privilege.
    for role, suffix, sqlstate in (
        (world.app, "", "42501"),
        (world.app, " CASCADE", "42501"),
        (world.env, "", "0A000"),
        (world.env, " CASCADE", "P0001"),
    ):
        error = error_of_sql(role, f"TRUNCATE spec_artifacts{suffix}")
        assert error.sqlstate == sqlstate
    assert "table spec_artifacts is append-only" in str(error)
    assert scalar(world.env, "SELECT count(*) FROM spec_artifacts") == 1


def test_the_single_permitted_update_is_recorded_auto_advance(world: World) -> None:
    update = (
        "UPDATE spec_artifacts SET auto_advanced = true,"
        " auto_advanced_actor_kind = 'system' WHERE id = %s"
    )
    with connect(world.app) as connection:
        run_sql(connection, update, (world.artifact,))
    assert (
        scalar(
            world.env,
            f"SELECT auto_advanced FROM spec_artifacts WHERE id = '{world.artifact}'",
        )
        is True
    )
    # True to false, a changed actor kind, or a second advance is refused.
    for statement in (
        (
            "UPDATE spec_artifacts SET auto_advanced = false,"
            " auto_advanced_actor_kind = NULL WHERE id = %s"
        ),
        update,
    ):
        for role in (world.app, world.env):
            error = error_of_sql(role, statement, (world.artifact,))
            assert error.sqlstate == "P0001"


def test_the_permitted_update_cannot_carry_another_change(world: World) -> None:
    with connect(world.env) as connection:
        artifact = Rows(connection, world.owner).artifact(
            world.project, world.task, seq=2
        )
    # The app role has no column grant on slug, so it is refused by privilege; the
    # owner reaches the trigger, which refuses the combined change.
    error = error_of_sql(
        world.env,
        "UPDATE spec_artifacts SET auto_advanced = true,"
        " auto_advanced_actor_kind = 'system', slug = 'other' WHERE id = %s",
        (artifact,),
    )
    assert error.sqlstate == "P0001"
    error = error_of_sql(
        world.app,
        "UPDATE spec_artifacts SET auto_advanced = true,"
        " auto_advanced_actor_kind = 'system', slug = 'other' WHERE id = %s",
        (artifact,),
    )
    assert isinstance(error, psycopg.errors.InsufficientPrivilege)
    error = error_of_sql(
        world.env,
        "UPDATE spec_artifacts SET auto_advanced = true WHERE id = %s",
        (artifact,),
    )
    assert error.sqlstate in {"23514", "P0001"}


def test_a_phase_needs_both_classes_and_a_position(world: World) -> None:
    base: dict[str, object] = {
        "owner_id": world.owner,
        "project_id": world.project,
        "artifact_id": world.artifact,
        "position": 0,
        "change_class": "structural",
        "door_class": "expand",
    }
    with connect(world.env) as connection:
        _insert(connection, "spec_artifact_phases", base)
    for column in ("door_class", "change_class"):
        row = {k: v for k, v in base.items() if k != column} | {"position": 1}
        with (
            connect(world.env) as connection,
            pytest.raises(psycopg.errors.NotNullViolation),
        ):
            _insert(connection, "spec_artifact_phases", row)
    with (
        connect(world.env) as connection,
        pytest.raises(psycopg.errors.UniqueViolation),
    ):
        _insert(connection, "spec_artifact_phases", base)
    assert_check_rejects(
        world.env,
        "INSERT INTO spec_artifact_phases (owner_id, project_id, artifact_id,"
        " position, change_class, door_class) VALUES (%s, %s, %s, 3, 'x', 'expand')",
        (world.owner, world.project, world.artifact),
        "ck_spec_artifact_phases_change_class_values",
    )
    assert_check_rejects(
        world.env,
        "INSERT INTO spec_artifact_phases (owner_id, project_id, artifact_id,"
        " position, change_class, door_class) VALUES (%s, %s, %s, 3, 'structural', 'x')",
        (world.owner, world.project, world.artifact),
        "ck_spec_artifact_phases_door_class_values",
    )


def test_a_phase_cannot_point_at_another_projects_artifact(world: World) -> None:
    with (
        connect(world.env) as connection,
        pytest.raises(psycopg.errors.ForeignKeyViolation),
    ):
        _insert(
            connection,
            "spec_artifact_phases",
            {
                "owner_id": world.owner,
                "project_id": world.other_project,
                "artifact_id": world.artifact,
                "position": 0,
                "change_class": "structural",
                "door_class": "expand",
            },
        )


def test_phases_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        _insert(
            connection,
            "spec_artifact_phases",
            {
                "owner_id": world.owner,
                "project_id": world.project,
                "artifact_id": world.artifact,
                "position": 0,
                "change_class": "structural",
                "door_class": "expand",
            },
        )
    assert_append_only(world.env, world.app, "spec_artifact_phases", "position")


# --- spec_artifact_approvals ---------------------------------------------------------


def test_a_human_approval_needs_a_user(world: World) -> None:
    error = _fails(
        world, lambda r: r.approval(world.project, world.artifact, actor_kind="human")
    )
    assert check_name(error) == "ck_spec_artifact_approvals_human_has_user"
    error = _fails(
        world,
        lambda r: r.approval(world.project, world.artifact, user_id=world.human),
    )
    assert check_name(error) == "ck_spec_artifact_approvals_human_has_user"
    with connect(world.env) as connection:
        Rows(connection, world.owner).approval(
            world.project,
            world.artifact,
            actor_kind="human",
            user_id=world.human,
            surface="ui",
        )


def test_an_agent_cannot_approve(world: World) -> None:
    for kind in ("agent", "system"):
        error = _fails(
            world,
            lambda r, kind=kind: r.approval(
                world.project, world.artifact, actor_kind=kind
            ),
        )
        assert check_name(error) == "ck_spec_artifact_approvals_actor_kind_values"


def test_every_client_surface_is_accepted_and_others_are_not(world: World) -> None:
    with connect(world.env) as connection:
        for surface in enums.ClientSurface:
            Rows(connection, world.owner).approval(
                world.project, world.artifact, surface=str(surface.value)
            )
    error = _fails(
        world,
        lambda r: r.approval(world.project, world.artifact, surface="tailscale"),
    )
    assert check_name(error) == "ck_spec_artifact_approvals_surface_values"


def test_an_approval_cannot_cross_projects(world: World) -> None:
    error = _fails(world, lambda r: r.approval(world.other_project, world.artifact))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_approvals_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world.owner).approval(world.project, world.artifact)
    assert_append_only(world.env, world.app, "spec_artifact_approvals", "surface")


def test_the_view_leaves_out_imported_approvals(world: World) -> None:
    batch = make_id("import")
    with connect(world.env) as connection:
        native = Rows(connection, world.owner).approval(world.project, world.artifact)
        imported = Rows(connection, world.owner).approval(
            world.project,
            world.artifact,
            origin="import",
            import_batch_id=batch,
            imported_at="2026-01-01T00:00:00Z",
        )
    visible = {row[0] for row in _rows(world.app, f"SELECT id FROM {VIEW}")}
    assert native in visible
    assert imported not in visible
    assert scalar(world.env, "SELECT count(*) FROM spec_artifact_approvals") == 2


def _effective(world: World) -> set[str]:
    return {row[0] for row in _rows(world.app, f"SELECT id FROM {VIEW}")}


def _ago(minutes: int) -> datetime:
    return datetime.now(UTC) - timedelta(minutes=minutes)


def test_an_approval_names_its_action(world: World) -> None:
    error = _fails(
        world, lambda r: r.approval(world.project, world.artifact, action=None)
    )
    assert isinstance(error, psycopg.errors.NotNullViolation)
    assert error.diag.column_name == "action"
    assert _meta("spec_artifact_approvals").c.action.server_default is None
    error = _fails(
        world, lambda r: r.approval(world.project, world.artifact, action="maybe")
    )
    assert check_name(error) == "ck_spec_artifact_approvals_action_values"


def test_a_revoke_withdraws_the_approvals_of_the_same_approver(world: World) -> None:
    human = {"actor_kind": "human", "user_id": world.human, "surface": "ui"}
    other = {**human, "user_id": world.owner}
    with connect(world.app) as connection:
        rows = Rows(connection, world.owner)

        def record(minutes: int, **columns: object) -> str:
            return rows.approval(
                world.project, world.artifact, decided_at=_ago(minutes), **columns
            )

        elsewhere = rows.approval(
            world.project,
            rows.artifact(world.project, world.task, seq=2, slug="second"),
            decided_at=_ago(60),
            **human,
        )
        record(60, **human)
        record(50, **human)
        by_other = record(55, **other)
        virtual = record(55)
        assert len(_effective(world)) == 5
        record(40, action="revoke", **human)
        # The other person's and the virtual developer's approvals stand, and so does
        # the same person's approval of another artifact.
        assert _effective(world) == {elsewhere, by_other, virtual}
        record(30, action="revoke")
        assert _effective(world) == {elsewhere, by_other}
        # Approving again after a revoke counts, and a second revoke ends that.
        again = record(20, **human)
        assert _effective(world) == {elsewhere, by_other, again}
        record(10, action="revoke", **human)
        assert _effective(world) == {elsewhere, by_other}


def test_a_revoke_at_the_time_of_the_approval_wins(world: World) -> None:
    """One transaction gives both rows the same default time."""
    with connect(world.app, autocommit=False) as connection:
        rows = Rows(connection, world.owner)
        rows.approval(world.project, world.artifact)
        rows.approval(world.project, world.artifact, action="revoke")
        rows.approval(world.project, world.artifact)
        connection.commit()
    assert _effective(world) == set()


def test_a_revoke_needs_an_earlier_approval_by_the_same_approver(
    world: World,
) -> None:
    human = {"actor_kind": "human", "user_id": world.human, "surface": "ui"}
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        elsewhere = rows.artifact(world.project, world.task, seq=2, slug="other")
        rows.approval(world.project, elsewhere, **human)
        rows.approval(world.project, world.artifact)
        rows.approval(
            world.project, world.artifact, **{**human, "user_id": world.owner}
        )
        rows.approval(world.project, world.artifact, decided_at=_ago(5), **human)
    for columns in (
        {**human, "user_id": world.other_owner},
        {**human, "decided_at": _ago(10)},
    ):
        error = _fails(
            world,
            lambda r, c=columns: r.approval(
                world.project, world.artifact, action="revoke", **c
            ),
        )
        assert error.sqlstate == "P0001"
        assert "has no earlier approval" in str(error)
    assert len(_effective(world)) == 4


def test_an_imported_approval_or_revoke_has_no_effect(world: World) -> None:
    imported = {"origin": "import", "import_batch_id": make_id("import")}
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        # A restore writes rows in id order, so a revoke can precede its approval.
        rows.approval(world.project, world.artifact, action="revoke", **imported)
        rows.approval(world.project, world.artifact, decided_at=_ago(30), **imported)
        assert _effective(world) == set()
        # An imported approval can be revoked natively: the withdrawal is recorded.
        rows.approval(
            world.project, world.artifact, action="revoke", decided_at=_ago(20)
        )
        native = rows.approval(world.project, world.artifact, decided_at=_ago(10))
        rows.approval(world.project, world.artifact, action="revoke", **imported)
    assert _effective(world) == {native}


def _rows(env: Mapping[str, str], statement: str) -> list[tuple[Any, ...]]:
    with connect(env) as connection:
        return [tuple(row) for row in run_sql(connection, statement).fetchall()]


def test_the_view_is_read_only_for_the_app_role(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world.owner).approval(world.project, world.artifact)
    options = scalar(
        world.env,
        f"SELECT reloptions::text FROM pg_class WHERE relname = '{VIEW}'",
    )
    assert "security_invoker=true" in str(options)
    assert len(_rows(world.app, f"SELECT * FROM {VIEW}")) == 1
    for statement in (
        f"UPDATE {VIEW} SET surface = 'ui'",
        f"DELETE FROM {VIEW}",
        f"INSERT INTO {VIEW} (id) VALUES ('x')",
    ):
        error = error_of_sql(world.app, statement)
        assert isinstance(error, psycopg.errors.InsufficientPrivilege)


# --- phase_transitions ---------------------------------------------------------------


def test_publish_is_never_auto_advanced_by_a_flag(world: World) -> None:
    for basis in ("project_flag", "task_override"):
        error = _fails(
            world,
            lambda r, basis=basis: r.transition(
                world.project,
                world.task,
                from_phase="implement",
                to_phase="publish",
                auto_advanced=True,
                auto_advance_basis=basis,
            ),
        )
        assert check_name(error) == "ck_phase_transitions_publish_not_auto_advanced"
    with connect(world.env) as connection:
        Rows(connection, world.owner).transition(
            world.project,
            world.task,
            from_phase="implement",
            to_phase="publish",
            auto_advanced=True,
            auto_advance_basis="graduation_6_7b",
        )
        Rows(connection, world.owner).transition(
            world.project,
            world.task,
            to_phase="design",
            auto_advanced=True,
            auto_advance_basis="project_flag",
        )


def test_auto_advance_and_its_basis_agree(world: World) -> None:
    error = _fails(
        world, lambda r: r.transition(world.project, world.task, auto_advanced=True)
    )
    assert check_name(error) == "ck_phase_transitions_auto_advanced_has_basis"
    error = _fails(
        world,
        lambda r: r.transition(
            world.project, world.task, auto_advance_basis="project_flag"
        ),
    )
    assert check_name(error) == "ck_phase_transitions_auto_advanced_has_basis"


def test_a_human_transition_needs_a_user(world: World) -> None:
    error = _fails(
        world, lambda r: r.transition(world.project, world.task, actor_kind="human")
    )
    assert check_name(error) == "ck_phase_transitions_human_actor_has_user"
    error = _fails(
        world,
        lambda r: r.transition(world.project, world.task, actor_user_id=world.human),
    )
    assert check_name(error) == "ck_phase_transitions_human_actor_has_user"
    with connect(world.env) as connection:
        run = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).transition(
            world.project,
            world.task,
            actor_kind="human",
            actor_user_id=world.human,
            gated_artifact_id=world.artifact,
            run_id=run,
        )


def test_a_transition_names_a_run_of_its_own_project_or_none(world: World) -> None:
    with connect(world.env) as connection:
        other_run = Rows(connection, world.owner).run(world.other_project)
        own_run = Rows(connection, world.owner).run(world.project)
        Rows(connection, world.owner).transition(
            world.project, world.task, run_id=own_run
        )
        Rows(connection, world.owner).transition(world.project, world.task)
    for run in (other_run, make_id("run")):
        error = _fails(
            world,
            lambda r, run=run: r.transition(world.project, world.task, run_id=run),
        )
        assert isinstance(error, psycopg.errors.ForeignKeyViolation)
        assert (
            error.diag.constraint_name == "fk_phase_transitions_project_id_run_id_runs"
        )


def test_a_transition_gates_on_an_artifact_of_its_own_task(world: World) -> None:
    with connect(world.env) as connection:
        rows = Rows(connection, world.owner)
        sibling = rows.task(world.project)
        rows.transition(world.project, world.task, gated_artifact_id=world.artifact)
    error = _fails(
        world,
        lambda r: r.transition(
            world.project, sibling, gated_artifact_id=world.artifact
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_a_transition_names_a_run_of_its_own_task_or_a_run_without_one(
    world: World,
) -> None:
    with connect(world.app) as connection:
        rows = Rows(connection, world.owner)
        sibling = rows.task(world.project)
        own = rows.run(world.project, task_id=world.task)
        free = rows.run(world.project)
        foreign = rows.run(world.project, task_id=sibling)
        for run in (own, free):
            rows.transition(world.project, world.task, run_id=run)
    for env in (world.env, world.app):
        with connect(env) as connection, pytest.raises(psycopg.Error) as caught:
            Rows(connection, world.owner).transition(
                world.project, world.task, run_id=foreign
            )
        assert caught.value.sqlstate == "P0001"
        assert "belongs to another task" in str(caught.value)


def test_a_transition_cannot_cross_projects(world: World) -> None:
    error = _fails(world, lambda r: r.transition(world.other_project, world.task))
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    with connect(world.env) as connection:
        other_task = Rows(connection, world.owner).task(world.other_project)
    error = _fails(
        world,
        lambda r: r.transition(
            world.other_project, other_task, gated_artifact_id=world.artifact
        ),
    )
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)


def test_transitions_are_append_only(world: World) -> None:
    with connect(world.env) as connection:
        Rows(connection, world.owner).transition(world.project, world.task)
    assert_append_only(world.env, world.app, "phase_transitions", "to_phase")


# --- The app role ----------------------------------------------------------------------


def test_an_approval_or_transition_time_ahead_of_the_clock_is_refused(
    world: World,
) -> None:
    for ahead in ("2999-01-01T00:00:00+00:00", "infinity"):
        actions: tuple[tuple[str, Callable[[Rows], object]], ...] = (
            (
                "spec_artifact_approvals",
                lambda r, a=ahead: r.approval(
                    world.project, world.artifact, decided_at=a
                ),
            ),
            (
                "phase_transitions",
                lambda r, a=ahead: r.transition(
                    world.project, world.task, occurred_at=a
                ),
            ),
        )
        for table, action in actions:
            error = _fails(world, action)
            assert error.sqlstate == "P0001", table
            assert f"a time recorded in {table} cannot be in the future" in str(error)


def test_the_app_role_can_run_the_ladder(world: World) -> None:
    with connect(world.app, autocommit=False) as connection:
        rows = Rows(connection, world.owner)
        task = rows.task(world.project)
        child = rows.task(world.project, parent_task_id=task, lineage_root_id=task)
        artifact = rows.artifact(world.project, child)
        rows.approval(world.project, artifact)
        rows.transition(world.project, child, gated_artifact_id=artifact)
        connection.commit()
    assert _rows(world.app, f"SELECT count(*) FROM {VIEW}") == [(1,)]


# --- Helper and registry hygiene -----------------------------------------------------


def test_the_lineage_helper_rejects_an_unsafe_table() -> None:
    class Recorder:
        statements: list[str]

        def __init__(self) -> None:
            self.statements = []

        def execute(self, sqltext: object, /) -> object:
            self.statements.append(str(sqltext))
            return None

    recorder = Recorder()
    before = set(helpers.REGISTERED_TRIGGERS)
    for unsafe in ("things; DROP TABLE users", 'th"ings', "public.things", ""):
        with pytest.raises(ValueError):
            helpers.create_lineage_parent_trigger(recorder, unsafe)
        with pytest.raises(ValueError):
            helpers.create_workflow_profile_no_downgrade_trigger(recorder, unsafe)
    assert recorder.statements == []
    assert set(helpers.REGISTERED_TRIGGERS) == before
    try:
        helpers.create_lineage_parent_trigger(recorder, "things")
        assert ("things", "things_lineage_parent") in helpers.REGISTERED_TRIGGERS
        helpers.create_workflow_profile_no_downgrade_trigger(recorder, "things")
        assert (
            "things",
            "things_workflow_profile_no_downgrade",
        ) in helpers.REGISTERED_TRIGGERS
    finally:
        helpers.REGISTERED_TRIGGERS.intersection_update(before)
    assert all("public." in statement for statement in recorder.statements)

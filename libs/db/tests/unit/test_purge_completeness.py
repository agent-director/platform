"""The purge functions remove every project-owned row, and nothing else.

``seed_project`` is the seed builder. ``SEEDERS`` maps each table that carries a
``project_id`` to the function that inserts a row for it; a schema revision that
adds a project-owned table adds its seeder here, and the introspection test below
fails with ``unseeded project table: <name>`` until it does.
"""

import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _catalogue_support import GOOD_CONTRACT
from _concurrency_support import is_blocked_by, race, wait_until
from _error_support import error_of_sql
from _migration_support import (
    DbEnv,
    PgServer,
    RecordingHook,
    connect,
    last_revision_with,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from psycopg import sql
from psycopg.types.json import Jsonb

import agent_director_db.models  # noqa: F401
from agent_director_db import ids, migrate
from agent_director_db.ids import make_id
from agent_director_db.locks import MIGRATION_LOCK_KEY, LockTimeout
from agent_director_db.models.audit import AuditEvent
from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.models.config_schemas import validate_row
from contracts import uids

PURGE_PROJECT = "agent_director_purge_project"
PURGE_RUNS = "agent_director_purge_runs_before"
# Tables that carry a ``project_id`` but are never purged.
KEPT_TABLES = frozenset({"audit_events", "outside_actions"})
# The revisions that last froze the run-purge references and the project-purge list.
_RUN_PURGE_REVISION = last_revision_with("_RUN_REFERENCES")
_PROJECT_PURGE_REVISION = last_revision_with("_PURGE_TABLES")
# The tables whose run_id keeps a run from the run purge, as the revision froze them.
RUN_REFERENCES = ("phase_transitions", "decisions", "permission_requests")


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


def _user(connection: "psycopg.Connection[Any]", login: str) -> str:
    return _put(
        connection,
        "users",
        {"id": make_id("user"), "login": login, "display_name": login},
    )


@dataclass
class Shared:
    """Owner-level rows that projects reference and the purge must leave alone."""

    owner: str
    human: str
    definitions: dict[str, str]
    area: str
    account: str


def seed_shared(connection: "psycopg.Connection[Any]", tag: str) -> Shared:
    owner = _user(connection, f"owner-{tag}")
    human = _user(connection, f"human-{tag}")

    def definition(table: str, **columns: object) -> str:
        row: dict[str, object] = {
            "id": make_id(ids.prefix_for(table)),
            "owner_id": owner,
            "slug": f"{table[:3]}-{tag}",
            "name": "n",
        }
        row.update(columns)
        return _put(connection, table, row)

    model = definition("logical_models")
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
    block = definition(
        "blocks",
        block_kind="deterministic",
        contract=GOOD_CONTRACT,
        command=["make"],
    )
    workflow = definition("workflows")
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
    definitions = {
        "integrations": definition(
            "integrations",
            kind="platform_mcp",
            provider="github",
            transport={"kind": "http", "url": "https://h/"},
        ),
        "logical_models": model,
        "instruction_profiles": definition(
            "instruction_profiles", category="identity", body="b"
        ),
        "variants": definition("variants", prompt_prefix="p"),
        "agents": definition(
            "agents", logical_model_id=model, default_tool_scope={"tools": []}
        ),
        "blocks": block,
        "workflows": workflow,
        "openappa_policies": definition("openappa_policies", layer="project_override"),
        "openappa_batteries": definition("openappa_batteries"),
    }
    area = definition("data_areas")
    account = definition(
        "outside_accounts", provider="github", kind="bot", area_id=area
    )
    return Shared(owner, human, definitions, area, account)


@dataclass
class Seed:
    """The rows one project's seeders have inserted so far."""

    connection: "psycopg.Connection[Any]"
    shared: Shared
    project: str
    tag: str
    task: str = ""
    child_task: str = ""
    artifact: str = ""
    credential: str = ""
    integration_binding: str = ""
    run: str = ""
    forked_run: str = ""
    open_run: str = ""
    grant: str = ""
    grant_use: str = ""
    perm_request: str = ""
    repo: str = ""
    profile: str = ""
    evaluation: str = ""
    checkpoint: str = ""
    grade: str = ""

    def put(self, table: str, row: Mapping[str, object]) -> str:
        return _put(
            self.connection,
            table,
            {"owner_id": self.shared.owner, "project_id": self.project, **row},
        )


Seeder = Callable[[Seed], None]


def _seed_project_members(seed: Seed) -> None:
    seed.put("project_members", {"user_id": seed.shared.human, "role": "member"})


def _seed_repo_bindings(seed: Seed) -> None:
    seed.repo = seed.put(
        "repo_bindings",
        {
            "id": make_id("repo"),
            "slug": "repo-1",
            "clone_url": "https://example.test/r.git",
            "default_branch": "main",
            "position": 0,
        },
    )


def _seed_project_areas(seed: Seed) -> None:
    seed.put("project_areas", {"area_id": seed.shared.area})


def _seed_credentials(seed: Seed) -> None:
    seed.credential = seed.put(
        "credentials",
        {
            "id": make_id("cred"),
            "slug": f"cred-{seed.tag}",
            "scope": "project",
            "credential_type": "generic",
            "account_id": seed.shared.account,
        },
    )


def _binding_seeder(entity: str) -> Seeder:
    column = entity_column(BINDING_ENTITIES[entity].__tablename__)

    def seed(seed: Seed) -> None:
        row: dict[str, object] = {
            "id": make_id("binding"),
            column: seed.shared.definitions[entity],
        }
        if entity == "integrations":
            row["name"] = "tool"
            row["access"] = "change"
            row["account_id"] = seed.shared.account
            row["credential_id"] = seed.credential
        binding_id = seed.put(BINDING_ENTITIES[entity].__tablename__, row)
        if entity == "integrations":
            seed.integration_binding = binding_id

    return seed


def _seed_tasks(seed: Seed) -> None:
    seed.task = make_id("task")
    seed.put(
        "tasks",
        {
            "id": seed.task,
            "title": "t",
            "task_origin": "operator",
            "workflow_profile": "full",
            "lineage_root_id": seed.task,
        },
    )
    seed.child_task = make_id("task")
    seed.put(
        "tasks",
        {
            "id": seed.child_task,
            "title": "child",
            "task_origin": "operator",
            "workflow_profile": "full",
            "parent_task_id": seed.task,
            "lineage_root_id": seed.task,
        },
    )


def _seed_spec_artifacts(seed: Seed) -> None:
    seed.artifact = seed.put(
        "spec_artifacts",
        {
            "id": make_id("artifact"),
            "task_id": seed.task,
            "seq": 1,
            "kind": "questions",
            "artifact_class": "result",
            "slug": "q",
            "shadow_repo_path": f"{seed.task}/01-questions-q.md",
            "content_sha256": "a" * 64,
            "created_by_actor_kind": "system",
        },
    )


def _seed_spec_artifact_phases(seed: Seed) -> None:
    seed.put(
        "spec_artifact_phases",
        {
            "artifact_id": seed.artifact,
            "position": 0,
            "change_class": "structural",
            "door_class": "expand",
        },
    )


def _seed_spec_artifact_approvals(seed: Seed) -> None:
    for action in ("approve", "revoke"):
        seed.put(
            "spec_artifact_approvals",
            {
                "id": make_id("approval"),
                "artifact_id": seed.artifact,
                "action": action,
                "actor_kind": "virtual_developer",
                "surface": "api",
            },
        )


def _seed_runs(seed: Seed) -> None:
    ended = datetime.now(UTC) - timedelta(days=3)
    seed.run = make_id("run")
    seed.put(
        "runs",
        {
            "id": seed.run,
            "task_id": seed.task,
            "temporal_workflow_id": f"wf-{seed.run}",
            "temporal_run_id": f"tr-{seed.run}",
            "workflow_id": seed.shared.definitions["workflows"],
            "workflow_version": 1,
            "status": "succeeded",
            "ended_at": ended,
        },
    )
    seed.forked_run = make_id("run")
    seed.put(
        "runs",
        {
            "id": seed.forked_run,
            "parent_run_id": seed.run,
            "temporal_workflow_id": f"wf-{seed.forked_run}",
            "temporal_run_id": f"tr-{seed.forked_run}",
            "status": "failed",
            "ended_at": ended,
        },
    )
    seed.open_run = make_id("run")
    seed.put(
        "runs",
        {
            "id": seed.open_run,
            "temporal_workflow_id": f"wf-{seed.open_run}",
            "temporal_run_id": f"tr-{seed.open_run}",
            "status": "running",
        },
    )


def _seed_run_events(seed: Seed) -> None:
    for number in (1, 2):
        seed.put(
            "run_events",
            {
                "id": make_id("event"),
                "run_id": seed.run,
                "seq": number,
                "event_type": "node.started",
                "payload": {"n": number},
            },
        )


def _seed_phase_transitions(seed: Seed) -> None:
    seed.put(
        "phase_transitions",
        {
            "id": make_id("transition"),
            "task_id": seed.task,
            "run_id": seed.run,
            "from_phase": "questions",
            "to_phase": "research",
            "gated_artifact_id": seed.artifact,
            "actor_kind": "system",
        },
    )


def _seed_decisions(seed: Seed) -> None:
    seed.put(
        "decisions",
        {
            "id": make_id("decision"),
            "decision_kind": "task_arbitration",
            "subject_type": "tasks",
            "subject_id": seed.task,
            "outcome": "accept",
            "reason": "r",
            "actor_kind": "system",
            "surface": "api",
            "run_id": seed.run,
        },
    )


def _seed_project_risk_profiles(seed: Seed) -> None:
    seed.profile = seed.put(
        "project_risk_profiles",
        {
            "id": make_id("riskprof"),
            "profile_version": 1,
            "prescan_facts": {},
            "inferred_floor_tier": "T1",
            "audience": "internal_tailnet",
            "financial_compliance": "none",
            "fips199": "low_public_ephemeral",
            "safety_nets": "none",
            "verification_oracle": "basic_lint_unit",
            "landing_posture": "human_review_all_behavioral",
            "answered_by_user_id": seed.shared.human,
        },
    )


def _seed_path_zone_overrides(seed: Seed) -> None:
    seed.put(
        "path_zone_overrides",
        {
            "id": make_id("zone"),
            "risk_profile_id": seed.profile,
            "repo_binding_id": seed.repo,
            "path_glob": "src/**",
            "tier": "T2",
            "position": 0,
        },
    )


def _seed_pr_risk_evaluations(seed: Seed) -> None:
    seed.evaluation = seed.put(
        "pr_risk_evaluations",
        {
            "id": make_id("riskeval"),
            "repo_binding_id": seed.repo,
            "pr_number": 1,
            "base_sha": "a" * 40,
            "head_sha": "b" * 64,
            "change_stratum": "behavioral",
            "routing_mode": "SHADOW",
            "stage_facts": {"stage0": {}},
            "verdict": "review",
            "verdict_rule_version": "v1",
            "lineage_root_id": seed.task,
        },
    )


def _seed_human_decision(seed: Seed, kind: str, subject: str) -> str:
    return seed.put(
        "decisions",
        {
            "id": make_id("decision"),
            "decision_kind": kind,
            "subject_type": "repo_bindings",
            "subject_id": subject,
            "outcome": "accept",
            "reason": "r",
            "actor_kind": "human",
            "actor_user_id": seed.shared.human,
            "surface": "ui",
        },
    )


def _seed_module_review_checkpoints(seed: Seed) -> None:
    decision = _seed_human_decision(seed, "module_review_approval", seed.repo)
    seed.checkpoint = seed.put(
        "module_review_checkpoints",
        {
            "id": make_id("chkpt"),
            "repo_binding_id": seed.repo,
            "module_path": "src/a",
            "last_human_reviewed_sha": "c" * 40,
            "reviewed_by_user_id": seed.shared.human,
            "review_decision_id": decision,
        },
    )


def _seed_dormant_symbol_registry(seed: Seed) -> None:
    for symbol, cleared in (("active", False), ("cleared", True)):
        row: dict[str, object] = {
            "id": make_id("symbol"),
            "repo_binding_id": seed.repo,
            "module_path": "src/a",
            "symbol": symbol,
            "symbol_kind": "function",
            "introduced_sha": "d" * 40,
            "introduced_evaluation_id": seed.evaluation,
        }
        if cleared:
            row["cleared_by_checkpoint_id"] = seed.checkpoint
            row["cleared_at"] = datetime.now(UTC) - timedelta(seconds=10)
        seed.put("dormant_symbol_registry", row)


def _seed_pr_operator_grades(seed: Seed) -> None:
    replaced: str | None = None
    for _ in range(2):
        seed.grade = replaced = seed.put(
            "pr_operator_grades",
            {
                "id": make_id("grade"),
                "evaluation_id": seed.evaluation,
                "verdict": "REVIEW_IN_FUTURE",
                "severity": "tweak",
                "miss_tag": "subtle_bug",
                "grader_user_id": seed.shared.human,
                "replaces_grade_id": replaced,
            },
        )


def _seed_pr_grade_outcomes(seed: Seed) -> None:
    seed.put(
        "pr_grade_outcomes",
        {
            "id": make_id("outcome"),
            "grade_id": seed.grade,
            "outcome": "revert",
            "evidence_ref": "revert of the change",
        },
    )


def _seed_stratum_calibration_state(seed: Seed) -> None:
    stratum = make_id("stratum")
    graduated = datetime.now(UTC) - timedelta(seconds=30)
    decision = seed.put(
        "decisions",
        {
            "occurred_at": graduated - timedelta(hours=1),
            "id": make_id("decision"),
            "decision_kind": "stratum_graduation",
            "subject_type": "stratum_calibration_state",
            "subject_id": stratum,
            "outcome": "accept",
            "reason": "r",
            "actor_kind": "human",
            "actor_user_id": seed.shared.human,
            "surface": "ui",
        },
    )
    seed.put(
        "stratum_calibration_state",
        {
            "id": stratum,
            "repo_binding_id": seed.repo,
            "zone": "core",
            "change_stratum": "behavioral",
            "author_family": "agent-a",
            "mode": "GRADUATED_AUTO_MERGE",
            "alpha": 0.1,
            "n_min": 30,
            "graduated_at": graduated,
            "graduation_expires_at": graduated + timedelta(days=30),
            "graduation_decision_id": decision,
            "e_process_state": {"wealth": 1.0},
        },
    )


def _seed_permission_grants(seed: Seed) -> None:
    seed.grant = make_id("grant")
    decision = seed.put(
        "decisions",
        {
            "id": make_id("decision"),
            "decision_kind": "permission",
            "subject_type": "permission_grants",
            "subject_id": seed.grant,
            "outcome": "approved",
            "reason": "allow ci reruns",
            "actor_kind": "human",
            "actor_user_id": seed.shared.human,
            "surface": "ui",
        },
    )
    seed.put(
        "permission_grants",
        {
            "id": seed.grant,
            "binding_id": seed.integration_binding,
            "account_id": seed.shared.account,
            "action_class": "ci_rerun",
            "tool_ref": "github/rerun@1",
            "targets": [
                {
                    "provider": "github",
                    "resource_kind": "repo",
                    "external_resource_id": "org/repo",
                }
            ],
            "granted_by_user_id": seed.shared.human,
            "grant_decision_id": decision,
        },
    )


def _seed_permission_grant_uses(seed: Seed) -> None:
    seed.grant_use = seed.put(
        "permission_grant_uses",
        {
            "id": make_id("guse"),
            "grant_id": seed.grant,
            "run_id": seed.open_run,
            "idempotency_key": f"idem-guse-{seed.tag}",
            "subject_key": "check:github:repo:org/repo:chk-1",
        },
    )


def _seed_permission_requests(seed: Seed) -> None:
    seed.perm_request = seed.put(
        "permission_requests",
        {
            "id": make_id("permreq"),
            "run_id": seed.open_run,
            "binding_id": seed.integration_binding,
            "account_id": seed.shared.account,
            "credential_id": seed.credential,
            "action_class": "tracker_write",
            "tool_ref": "github/comment@1",
            "target": {
                "provider": "github",
                "resource_kind": "issue",
                "external_resource_id": "org/repo#1",
            },
            "envelope_sha256": "a" * 64,
            "envelope_object_key": f"envelopes/{seed.project}/req-1.bin",
            "idempotency_key": f"idem-req-{seed.tag}",
            "reason": "no_matching_grant",
            "expires_at": datetime.now(UTC) + timedelta(hours=1),
        },
    )


def _seed_outside_actions(seed: Seed) -> None:
    seed.put(
        "outside_actions",
        {
            "id": make_id("outact"),
            "run_id": seed.open_run,
            "idempotency_key": f"idem-guse-{seed.tag}",
            "caller_kind": "workflow_step",
            "action_class": "ci_rerun",
            "tool_ref": "github/rerun@1",
            "binding_id": seed.integration_binding,
            "account_id": seed.shared.account,
            "credential_id": seed.credential,
            "envelope_sha256": "b" * 64,
            "envelope_object_key": f"envelopes/{seed.project}/act-1.bin",
            "grant_use_id": seed.grant_use,
            "status": "dispatched",
        },
    )


def _seed_audit_events(seed: Seed) -> None:
    seed.put(
        "audit_events",
        {
            "id": make_id("audit"),
            "event_type": "test.before",
            "actor_kind": "system",
            "surface": "api",
            "subject_type": "tasks",
            "subject_id": seed.task,
            "run_id": seed.run,
        },
    )


# Insertion order is dependency order. ``audit_events`` is seeded to prove the
# purge leaves it alone.
SEEDERS: dict[str, Seeder] = {
    "project_members": _seed_project_members,
    "repo_bindings": _seed_repo_bindings,
    "project_areas": _seed_project_areas,
    "credentials": _seed_credentials,
    **{
        entity_binding.__tablename__: _binding_seeder(entity)
        for entity, entity_binding in BINDING_ENTITIES.items()
    },
    "tasks": _seed_tasks,
    "spec_artifacts": _seed_spec_artifacts,
    "spec_artifact_phases": _seed_spec_artifact_phases,
    "spec_artifact_approvals": _seed_spec_artifact_approvals,
    "runs": _seed_runs,
    "run_events": _seed_run_events,
    "phase_transitions": _seed_phase_transitions,
    "decisions": _seed_decisions,
    "permission_grants": _seed_permission_grants,
    "permission_grant_uses": _seed_permission_grant_uses,
    "permission_requests": _seed_permission_requests,
    "outside_actions": _seed_outside_actions,
    "project_risk_profiles": _seed_project_risk_profiles,
    "path_zone_overrides": _seed_path_zone_overrides,
    "pr_risk_evaluations": _seed_pr_risk_evaluations,
    "module_review_checkpoints": _seed_module_review_checkpoints,
    "dormant_symbol_registry": _seed_dormant_symbol_registry,
    "pr_operator_grades": _seed_pr_operator_grades,
    "pr_grade_outcomes": _seed_pr_grade_outcomes,
    "stratum_calibration_state": _seed_stratum_calibration_state,
    "audit_events": _seed_audit_events,
}


def project_tables(env: Mapping[str, str]) -> list[str]:
    """Every base table in ``public`` with a ``project_id`` column."""
    with connect(env) as connection:
        return [
            row[0]
            for row in run_sql(
                connection,
                "SELECT c.table_name FROM information_schema.columns c"
                " JOIN information_schema.tables t"
                "  ON t.table_schema = c.table_schema AND t.table_name = c.table_name"
                " WHERE c.table_schema = 'public' AND c.column_name = 'project_id'"
                " AND t.table_type = 'BASE TABLE' ORDER BY c.table_name",
            ).fetchall()
        ]


def seed_project(
    connection: "psycopg.Connection[Any]", shared: Shared, slug: str
) -> Seed:
    """Insert a project with a row in every table that carries its ``project_id``."""
    project = make_id("project")
    _put(
        connection,
        "projects",
        {"id": project, "owner_id": shared.owner, "slug": slug, "name": slug},
    )
    seed = Seed(connection, shared, project, slug)
    for seeder in SEEDERS.values():
        seeder(seed)
    return seed


def row_counts(
    env: Mapping[str, str], project: str, tables: Sequence[str]
) -> dict[str, int]:
    counts: dict[str, int] = {}
    with connect(env) as connection:
        for table in tables:
            query = sql.SQL("SELECT count(*) FROM public.{} WHERE project_id = %s")
            row = connection.execute(
                query.format(sql.Identifier(table)), (project,)
            ).fetchone()
            assert row is not None
            counts[table] = int(row[0])
    return counts


def archive(env: Mapping[str, str], project: str) -> None:
    with connect(env) as connection:
        run_sql(
            connection,
            "UPDATE projects SET state = 'archived', archived_at = now() WHERE id = %s",
            (project,),
        )


def _purge(env: Mapping[str, str], project: str, reason: str, audit_id: str) -> Any:
    with connect(env) as connection:
        row = run_sql(
            connection,
            f"SELECT public.{PURGE_PROJECT}(%s, %s, %s)",
            (project, reason, audit_id),
        ).fetchone()
    assert row is not None
    return row[0]


@dataclass
class PurgeWorld:
    env: Mapping[str, str]
    app: Mapping[str, str]
    probe: Mapping[str, str]
    superuser: Mapping[str, str]
    shared: Shared
    seeded: Seed
    other: Seed
    tables: list[str]
    before: dict[str, int]
    before_other: dict[str, int]


@pytest.fixture
def purge_world(migrated_db: DbEnv) -> PurgeWorld:
    with connect(migrated_db.owner, autocommit=False) as connection:
        shared = seed_shared(connection, "p")
        seeded = seed_project(connection, shared, "alpha")
        other = seed_project(connection, shared, "beta")
        connection.commit()
    archive(migrated_db.owner, seeded.project)
    tables = project_tables(migrated_db.owner)
    return PurgeWorld(
        migrated_db.owner,
        migrated_db.app,
        migrated_db.probe,
        migrated_db.superuser,
        shared,
        seeded,
        other,
        tables,
        row_counts(migrated_db.owner, seeded.project, tables),
        row_counts(migrated_db.owner, other.project, tables),
    )


def _audit_count(env: Mapping[str, str]) -> int:
    return int(scalar(env, "SELECT count(*) FROM audit_events"))


# --- Completeness ---------------------------------------------------------------------


def test_every_project_table_has_a_seeder(migrated_db: DbEnv) -> None:
    tables = project_tables(migrated_db.owner)
    unseeded = [name for name in tables if name not in SEEDERS]
    assert not unseeded, "unseeded project table: " + ", ".join(unseeded)
    assert set(SEEDERS) <= set(tables), "a seeder names a table with no project_id"
    assert set(tables) - KEPT_TABLES <= set(SEEDERS)
    # The binding tables on the database are exactly the registry's.
    binding_tables = {binding.__tablename__ for binding in BINDING_ENTITIES.values()}
    assert {
        name
        for name in tables
        if name.startswith("project_") and name.endswith("_bindings")
    } == binding_tables


def test_the_seed_puts_a_row_in_every_project_table(purge_world: PurgeWorld) -> None:
    assert set(purge_world.shared.definitions) == set(BINDING_ENTITIES)
    assert purge_world.tables == sorted(purge_world.tables)
    assert all(count >= 1 for count in purge_world.before.values()), purge_world.before
    assert purge_world.before.keys() == purge_world.before_other.keys()


def test_the_purge_removes_every_project_row_and_nothing_else(
    pg_server: PgServer,
    purge_world: PurgeWorld,
) -> None:
    world = purge_world
    owner_user = world.shared.owner
    shared_before = {
        table: scalar(world.env, f"SELECT count(*) FROM {table}")
        for table in (
            "users",
            "data_areas",
            "outside_accounts",
            "integrations",
            "logical_models",
            "model_deployments",
            "blocks",
            "workflows",
            "workflow_nodes",
            "agents",
            "variants",
            "instruction_profiles",
            "openappa_policies",
            "openappa_batteries",
        )
    }
    with connect(world.env) as connection:
        run_sql(
            connection,
            "INSERT INTO decisions (id, owner_id, decision_kind, subject_type,"
            " subject_id, outcome, reason, actor_kind, surface) VALUES"
            " (%s, %s, 'permission', 'users', %s, 'accept', 'global', 'system', 'api')",
            (make_id("decision"), owner_user, owner_user),
        )
    audit_id = make_id("audit")
    audit_before = _audit_count(world.env)
    deleted = _purge(world.env, world.seeded.project, "project deleted", audit_id)

    counts = row_counts(world.env, world.seeded.project, world.tables)
    assert {t: n for t, n in counts.items() if t not in KEPT_TABLES} == {
        t: 0 for t in world.tables if t not in KEPT_TABLES
    }
    assert counts["audit_events"] == world.before["audit_events"] + 1
    assert (
        row_counts(world.env, world.other.project, world.tables) == world.before_other
    )
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM projects WHERE id = '{world.seeded.project}'",
        )
        == 0
    )
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM projects WHERE id = '{world.other.project}'",
        )
        == 1
    )
    assert _audit_count(world.env) == audit_before + 1
    assert (
        scalar(world.env, "SELECT count(*) FROM decisions WHERE project_id IS NULL")
        == 1
    )
    for table, count in shared_before.items():
        assert scalar(world.env, f"SELECT count(*) FROM {table}") == count, table

    # The result lists every purged table once, children before ``projects``.
    names = [entry["table"] for entry in deleted]
    assert names[-1] == "projects"
    assert len(names) == len(set(names))
    assert set(names) == (set(world.tables) - KEPT_TABLES) | {"projects"}
    assert {entry["table"]: entry["rows"] for entry in deleted} == {
        **{t: n for t, n in world.before.items() if t not in KEPT_TABLES},
        "projects": 1,
    }
    for entry in deleted:
        assert set(entry) == {"table", "rows"}

    # The audit row keeps the same list, and it re-validates as audit details.
    with connect(world.env) as connection:
        row = run_sql(
            connection,
            "SELECT id, owner_id, project_id, actor_kind, surface, event_type, details"
            " FROM audit_events WHERE id = %s",
            (audit_id,),
        ).fetchone()
    assert row is not None
    (
        identifier,
        owner,
        project,
        actor_kind,
        surface,
        event_type,
        details,
    ) = row
    assert (identifier, owner, project) == (
        audit_id,
        world.shared.owner,
        world.seeded.project,
    )
    assert (actor_kind, surface, event_type) == ("system", "cli", "db.purge_project")
    assert details["deleted"] == deleted
    assert details["reason"] == "project deleted"
    assert details["session_user"] == "platform"
    assert details["client_addr"] == pg_server.client_addr
    assert validate_row(AuditEvent, {"details": details})["details"] == details
    # An object keyed by table name could not: ``credentials`` is a guarded key.
    assert "credentials" not in details
    assert any(entry["table"] == "credentials" for entry in details["deleted"])


# --- Who can call the functions -------------------------------------------------------


def test_only_the_owner_can_call_the_purge_functions(purge_world: PurgeWorld) -> None:
    world = purge_world
    calls = (
        f"SELECT public.{PURGE_PROJECT}(%s, 'r', %s)",
        f"SELECT public.{PURGE_RUNS}(%s, now(), 'r', %s)",
    )
    for env in (world.app, world.probe):
        for call in calls:
            error = error_of_sql(env, call, (world.seeded.project, make_id("audit")))
            assert isinstance(error, psycopg.errors.InsufficientPrivilege)
    assert row_counts(world.env, world.seeded.project, world.tables) == world.before


def test_the_purge_setting_does_not_let_the_app_role_delete(
    purge_world: PurgeWorld,
) -> None:
    world = purge_world
    for table in ("run_events", "decisions", "audit_events", "spec_artifacts"):
        with connect(world.app, autocommit=False) as connection:
            run_sql(connection, "SELECT set_config('agent_director.purge', 'on', true)")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                run_sql(connection, f"DELETE FROM {table}")
    assert row_counts(world.env, world.seeded.project, world.tables) == world.before


def test_the_setting_is_off_after_a_purge_and_a_later_delete_is_rejected(
    purge_world: PurgeWorld,
) -> None:
    world = purge_world
    with connect(world.superuser, autocommit=False) as connection:
        run_sql(connection, "SET ROLE platform")
        run_sql(
            connection,
            f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
            (world.seeded.project, make_id("audit")),
        )
        row = run_sql(
            connection, "SELECT current_setting('agent_director.purge', true)"
        ).fetchone()
        assert row == ("off",)
        with pytest.raises(psycopg.Error) as owner_error, connection.transaction():
            run_sql(connection, "DELETE FROM run_events")
        assert owner_error.value.sqlstate == "P0001"
        run_sql(connection, "SET ROLE platform_app")
        with (
            pytest.raises(psycopg.errors.InsufficientPrivilege),
            connection.transaction(),
        ):
            run_sql(connection, "DELETE FROM run_events")


def test_the_owner_can_delete_outside_the_function_with_the_setting_on(
    purge_world: PurgeWorld,
) -> None:
    """The owner holds every privilege and the trigger accepts the owner with the
    setting on, so the setting grants nothing the owner lacks. Documented."""
    world = purge_world
    with connect(world.env, autocommit=False) as connection:
        run_sql(connection, "SELECT set_config('agent_director.purge', 'on', true)")
        run_sql(connection, "DELETE FROM run_events")
        connection.rollback()
        with pytest.raises(psycopg.Error) as caught, connection.transaction():
            run_sql(connection, "DELETE FROM run_events")
        assert caught.value.sqlstate == "P0001"


# --- What the project purge refuses ---------------------------------------------------


def test_a_blank_reason_is_refused(purge_world: PurgeWorld) -> None:
    world = purge_world
    for reason in ("", "   ", "\t\n", "\u00a0\u3000", None):
        error = error_of_sql(
            world.env,
            f"SELECT public.{PURGE_PROJECT}(%s, %s, %s)",
            (world.seeded.project, reason, make_id("audit")),
        )
        assert "a purge reason is required" in str(error)
    assert row_counts(world.env, world.seeded.project, world.tables) == world.before


def test_an_active_project_is_refused(purge_world: PurgeWorld) -> None:
    world = purge_world
    audit_before = _audit_count(world.env)
    error = error_of_sql(
        world.env,
        f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
        (world.other.project, make_id("audit")),
    )
    assert "project must be archived" in str(error)
    assert row_counts(world.env, world.other.project, world.tables) == (
        world.before_other
    )
    assert _audit_count(world.env) == audit_before


def test_an_unknown_project_is_refused(purge_world: PurgeWorld) -> None:
    error = error_of_sql(
        purge_world.env,
        f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
        (make_id("project"), make_id("audit")),
    )
    assert "project not found" in str(error)


def _bad_audit_ids(good: str) -> list[str]:
    body = good.split("-", 1)[1]
    return [
        "user-" + body,
        "audit-short",
        "audit-" + body.upper(),
        good + "\n",
        "",
    ]


def test_a_bad_audit_id_deletes_nothing(purge_world: PurgeWorld) -> None:
    world = purge_world
    reused = scalar(
        world.env,
        f"SELECT id FROM audit_events WHERE project_id = '{world.seeded.project}'",
    )
    audit_before = _audit_count(world.env)
    for bad in _bad_audit_ids(reused):
        error = error_of_sql(
            world.env,
            f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
            (world.seeded.project, bad),
        )
        assert isinstance(error, psycopg.errors.CheckViolation), bad
        assert error.diag.constraint_name == "ck_audit_events_id_format"
    error = error_of_sql(
        world.env,
        f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
        (world.seeded.project, reused),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert error.diag.constraint_name == "pk_audit_events"
    assert row_counts(world.env, world.seeded.project, world.tables) == world.before
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM projects WHERE id = '{world.seeded.project}'",
        )
        == 1
    )
    assert _audit_count(world.env) == audit_before


# --- purge_runs_before ----------------------------------------------------------------


@dataclass
class RunSet:
    project: str
    cutoff: datetime
    deletable: list[str]
    kept: list[str]
    events: dict[str, int]
    owner: str
    task: str


def _run(
    seed: Seed,
    *,
    ended: datetime | None,
    parent: str | None = None,
    events: int = 0,
) -> str:
    identifier = make_id("run")
    seed.put(
        "runs",
        {
            "id": identifier,
            "temporal_workflow_id": f"wf-{identifier}",
            "temporal_run_id": f"tr-{identifier}",
            "parent_run_id": parent,
            "status": "succeeded" if ended is not None else "running",
            "ended_at": ended,
        },
    )
    for number in range(1, events + 1):
        seed.put(
            "run_events",
            {
                "id": make_id("event"),
                "run_id": identifier,
                "seq": number,
                "event_type": "e",
            },
        )
    return identifier


@pytest.fixture
def run_set(purge_world: PurgeWorld) -> RunSet:
    """Runs around a cutoff, in a project with no other runs."""
    world = purge_world
    now = datetime.now(UTC)
    old = now - timedelta(days=10)
    cutoff = now - timedelta(days=5)
    recent = now - timedelta(days=1)
    with connect(world.env, autocommit=False) as connection:
        seed = Seed(connection, world.shared, "", "runs")
        seed.project = _fresh_project(connection, world.shared, "runs-project")
        seed.task = make_id("task")
        seed.put(
            "tasks",
            {
                "id": seed.task,
                "title": "t",
                "task_origin": "operator",
                "workflow_profile": "full",
                "lineage_root_id": seed.task,
            },
        )
        plain = _run(seed, ended=old, events=2)
        old_parent = _run(seed, ended=old, events=1)
        old_child = _run(seed, ended=old, parent=old_parent, events=1)
        fork_parent = _run(seed, ended=old, events=1)
        recent_child = _run(seed, ended=recent, parent=fork_parent)
        decided = _run(seed, ended=old, events=1)
        transitioned = _run(seed, ended=old)
        requested = _run(seed, ended=None)
        running = _run(seed, ended=None)
        recent_only = _run(seed, ended=recent)
        seed.put(
            "decisions",
            {
                "id": make_id("decision"),
                "decision_kind": "permission",
                "subject_type": "runs",
                "subject_id": decided,
                "outcome": "accept",
                "reason": "r",
                "actor_kind": "system",
                "surface": "api",
                "run_id": decided,
            },
        )
        seed.put(
            "phase_transitions",
            {
                "id": make_id("transition"),
                "task_id": seed.task,
                "run_id": transitioned,
                "from_phase": "questions",
                "to_phase": "research",
                "actor_kind": "system",
            },
        )
        _seed_project_areas(seed)
        _seed_credentials(seed)
        SEEDERS["project_integration_bindings"](seed)
        seed.open_run = requested
        _seed_permission_requests(seed)
        connection.execute(
            "UPDATE runs SET status = 'succeeded', ended_at = %s WHERE id = %s",
            (old, requested),
        )
        connection.commit()
    return RunSet(
        seed.project,
        cutoff,
        [plain, old_parent, old_child],
        [
            fork_parent,
            recent_child,
            decided,
            transitioned,
            requested,
            running,
            recent_only,
        ],
        {plain: 2, old_parent: 1, old_child: 1},
        world.shared.owner,
        seed.task,
    )


def _fresh_project(
    connection: "psycopg.Connection[Any]", shared: Shared, slug: str
) -> str:
    project = make_id("project")
    _put(
        connection,
        "projects",
        {"id": project, "owner_id": shared.owner, "slug": slug, "name": slug},
    )
    return project


def _purge_runs(
    env: Mapping[str, str], project: str, before: datetime, reason: str, audit_id: str
) -> Any:
    with connect(env) as connection:
        row = run_sql(
            connection,
            f"SELECT public.{PURGE_RUNS}(%s, %s, %s, %s)",
            (project, before, reason, audit_id),
        ).fetchone()
    assert row is not None
    return row[0]


def _run_ids(env: Mapping[str, str], project: str) -> set[str]:
    with connect(env) as connection:
        return {
            row[0]
            for row in run_sql(
                connection, "SELECT id FROM runs WHERE project_id = %s", (project,)
            ).fetchall()
        }


def test_purge_runs_deletes_only_ended_unreferenced_old_runs(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    other_runs = _run_ids(world.env, world.other.project)
    audit_id = make_id("audit")
    result = _purge_runs(
        world.env, run_set.project, run_set.cutoff, "retention", audit_id
    )
    # Three runs go with four events; the old fork parent stays because its
    # child run is newer than the cutoff. Three runs ended before the cutoff and
    # remain: that fork parent, the run a decision names and the run a transition
    # names.
    assert result == {
        "deleted": [
            {"table": "run_events", "rows": sum(run_set.events.values())},
            {"table": "runs", "rows": len(run_set.deletable)},
        ],
        "kept_runs": 4,
    }
    assert _run_ids(world.env, run_set.project) == set(run_set.kept)
    assert _run_ids(world.env, world.other.project) == other_runs
    assert row_counts(world.env, world.other.project, world.tables) == (
        world.before_other
    )
    assert (
        scalar(
            world.env, f"SELECT count(*) FROM projects WHERE id = '{run_set.project}'"
        )
        == 1
    )
    with connect(world.env) as connection:
        details = run_sql(
            connection,
            "SELECT details, event_type, project_id, owner_id FROM audit_events"
            " WHERE id = %s",
            (audit_id,),
        ).fetchone()
    assert details is not None
    assert details[1:] == ("db.purge_runs", run_set.project, run_set.owner)
    assert details[0]["deleted"] == result["deleted"]
    assert details[0]["kept_runs"] == 4
    assert details[0]["reason"] == "retention"
    assert details[0]["session_user"] == "platform"
    assert validate_row(AuditEvent, {"details": details[0]})["details"] == details[0]


def test_purge_runs_again_removes_the_fork_parent_once_its_child_is_gone(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    _purge_runs(world.env, run_set.project, run_set.cutoff, "first", make_id("audit"))
    far_future = datetime.now(UTC) + timedelta(days=1)
    result = _purge_runs(
        world.env, run_set.project, far_future, "second", make_id("audit")
    )
    # The fork parent and its child go; runs that a decision, a transition or a
    # permission request names, and runs that have not ended, stay.
    assert result["kept_runs"] == 3
    assert len(_run_ids(world.env, run_set.project)) == 4


def test_purge_runs_checks_its_arguments_before_deleting(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    before = _run_ids(world.env, run_set.project)
    events_before = scalar(world.env, "SELECT count(*) FROM run_events")
    for reason in ("", "  ", None):
        error = error_of_sql(
            world.env,
            f"SELECT public.{PURGE_RUNS}(%s, %s, %s, %s)",
            (run_set.project, run_set.cutoff, reason, make_id("audit")),
        )
        assert "a purge reason is required" in str(error)
    error = error_of_sql(
        world.env,
        f"SELECT public.{PURGE_RUNS}(%s, %s, 'r', %s)",
        (make_id("project"), run_set.cutoff, make_id("audit")),
    )
    assert "project not found" in str(error)
    reused = scalar(world.env, "SELECT id FROM audit_events LIMIT 1")
    for bad in _bad_audit_ids(reused):
        error = error_of_sql(
            world.env,
            f"SELECT public.{PURGE_RUNS}(%s, %s, 'r', %s)",
            (run_set.project, run_set.cutoff, bad),
        )
        assert isinstance(error, psycopg.errors.CheckViolation), bad
        assert error.diag.constraint_name == "ck_audit_events_id_format"
    error = error_of_sql(
        world.env,
        f"SELECT public.{PURGE_RUNS}(%s, %s, 'r', %s)",
        (run_set.project, run_set.cutoff, reused),
    )
    assert isinstance(error, psycopg.errors.UniqueViolation)
    assert _run_ids(world.env, run_set.project) == before
    assert scalar(world.env, "SELECT count(*) FROM run_events") == events_before


def test_purge_runs_needs_a_cutoff_and_records_it(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    before = _run_ids(world.env, run_set.project)
    audit_before = _audit_count(world.env)
    error = error_of_sql(
        world.env,
        f"SELECT public.{PURGE_RUNS}(%s, NULL, 'r', %s)",
        (run_set.project, make_id("audit")),
    )
    assert "a purge cutoff is required" in str(error)
    assert _run_ids(world.env, run_set.project) == before
    assert _audit_count(world.env) == audit_before

    audit_id = make_id("audit")
    _purge_runs(world.env, run_set.project, run_set.cutoff, "retention", audit_id)
    recorded = scalar(
        world.env,
        f"SELECT details ->> 'before' FROM audit_events WHERE id = '{audit_id}'",
    )
    assert datetime.fromisoformat(recorded) == run_set.cutoff


@pytest.mark.parametrize("plan", ["force_generic_plan", "force_custom_plan"])
def test_a_run_purge_keeps_every_ancestor_of_a_kept_run_under_any_plan(
    plan: str, purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    old = run_set.cutoff - timedelta(days=5)
    with connect(world.env, autocommit=False) as connection:
        seed = Seed(connection, world.shared, "", "chains")
        seed.project = run_set.project

        def chain(length: int, parent: str | None = None) -> list[str]:
            runs: list[str] = []
            for _ in range(length):
                parent = _run(seed, ended=old, parent=parent, events=1)
                runs.append(parent)
            return runs

        gone = chain(6)
        # A running leaf keeps its whole ancestry, not its siblings.
        kept = chain(6)
        leaf = _run(seed, ended=None, parent=kept[-1])
        siblings = chain(3, kept[2])
        connection.commit()
    with connect(world.env) as connection:
        run_sql(connection, f"SET plan_cache_mode = {plan}")
        run_sql(
            connection,
            f"SELECT public.{PURGE_RUNS}(%s, %s, 'retention', %s)",
            (run_set.project, run_set.cutoff, make_id("audit")),
        )
    remaining = _run_ids(world.env, run_set.project)
    assert remaining == {*run_set.kept, *kept, leaf}
    assert not remaining & {*gone, *siblings, *run_set.deletable}


def test_the_run_purge_never_scans_its_candidates_once_per_run(
    migrated_db: DbEnv,
) -> None:
    """A generic plan compares ``<> ALL (array)`` element by element for each run,
    so the time is quadratic. The body removes candidates with set operations."""
    body = scalar(
        migrated_db.owner, f"SELECT prosrc FROM pg_proc WHERE proname = '{PURGE_RUNS}'"
    )
    assert "ALL (" not in body
    assert "EXCEPT" in body


def test_a_decision_written_during_a_run_purge_is_never_orphaned(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    """A concurrent decision on a run the purge chose makes the purge fail whole."""
    world = purge_world
    victim = run_set.deletable[0]
    audit_before = _audit_count(world.env)
    events_before = scalar(world.env, "SELECT count(*) FROM run_events")

    def hold(holder: "psycopg.Connection[Any]") -> None:
        run_sql(
            holder,
            "INSERT INTO decisions (id, owner_id, project_id, decision_kind,"
            " subject_type, subject_id, outcome, reason, actor_kind, surface,"
            " run_id) VALUES (%s, %s, %s, 'permission', 'runs', %s, 'accept', 'r',"
            " 'system', 'api', %s)",
            (make_id("decision"), run_set.owner, run_set.project, victim, victim),
        )

    error = race(
        world.env,
        hold,
        lambda other: run_sql(
            other,
            f"SELECT public.{PURGE_RUNS}(%s, %s, 'retention', %s)",
            (run_set.project, run_set.cutoff, make_id("audit")),
        ),
    )
    assert isinstance(error, psycopg.errors.RestrictViolation)
    assert victim in _run_ids(world.env, run_set.project)
    assert scalar(world.env, "SELECT count(*) FROM run_events") == events_before
    assert _audit_count(world.env) == audit_before


def test_a_concurrent_unarchive_stops_the_project_purge(
    purge_world: PurgeWorld,
) -> None:
    world = purge_world
    project = world.seeded.project
    audit_before = _audit_count(world.env)

    def hold(holder: "psycopg.Connection[Any]") -> None:
        run_sql(
            holder,
            "UPDATE projects SET state = 'active', archived_at = NULL WHERE id = %s",
            (project,),
        )

    error = race(
        world.env,
        hold,
        lambda other: run_sql(
            other,
            f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
            (project, make_id("audit")),
        ),
    )
    assert error is not None
    assert "project must be archived" in str(error)
    assert row_counts(world.env, project, world.tables) == world.before
    assert (
        scalar(world.env, f"SELECT count(*) FROM projects WHERE id = '{project}'") == 1
    )
    assert _audit_count(world.env) == audit_before


def test_a_run_reopened_during_a_run_purge_is_kept(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    victim = run_set.deletable[0]

    def hold(holder: "psycopg.Connection[Any]") -> None:
        run_sql(
            holder,
            "UPDATE runs SET status = 'running', ended_at = NULL WHERE id = %s",
            (victim,),
        )

    error = race(
        world.env,
        hold,
        lambda other: run_sql(
            other,
            f"SELECT public.{PURGE_RUNS}(%s, %s, 'retention', %s)",
            (run_set.project, run_set.cutoff, make_id("audit")),
        ),
    )
    assert error is None
    remaining = _run_ids(world.env, run_set.project)
    assert victim in remaining
    assert set(run_set.deletable) - {victim} & remaining == set()
    assert (
        scalar(world.env, f"SELECT count(*) FROM run_events WHERE run_id = '{victim}'")
        == run_set.events[victim]
    )


def test_every_foreign_key_into_runs_is_a_purge_reference(
    migrated_db: DbEnv,
) -> None:
    """A table that points at runs must be listed for the run purge, or the purge
    would abort on a RESTRICT foreign key instead of keeping the run."""
    with connect(migrated_db.owner) as connection:
        referencing = {
            row[0]
            for row in run_sql(
                connection,
                "SELECT c.conrelid::regclass::text FROM pg_constraint c"
                " WHERE c.contype = 'f' AND c.confrelid = 'public.runs'::regclass",
            ).fetchall()
        }
    handled = {"run_events", "runs", *RUN_REFERENCES}
    assert referencing <= handled, sorted(referencing - handled)
    for table in RUN_REFERENCES:
        assert table in referencing


def test_the_frozen_purge_list_covers_every_project_table_and_is_foreign_key_safe(
    migrated_db: DbEnv,
) -> None:
    frozen = list(_PROJECT_PURGE_REVISION._PURGE_TABLES)
    assert len(frozen) == len(set(frozen))
    tables = project_tables(migrated_db.owner)
    assert set(frozen) == (set(tables) - KEPT_TABLES) | {"projects"}
    assert frozen[-1] == "projects"
    with connect(migrated_db.owner) as connection:
        edges = [
            (row[0], row[1])
            for row in run_sql(
                connection,
                "SELECT c.conrelid::regclass::text, c.confrelid::regclass::text"
                " FROM pg_constraint c WHERE c.contype = 'f'",
            ).fetchall()
        ]
    inside = [(a, b) for a, b in edges if a in frozen and b in frozen and a != b]
    assert inside
    for referencing, referenced in inside:
        assert frozen.index(referencing) < frozen.index(referenced), (
            referencing,
            referenced,
        )


def test_a_risk_row_written_while_its_project_is_purged_is_refused(
    purge_world: PurgeWorld,
) -> None:
    """A writer that waits on the purge fails once the purge commits, so no risk row
    is left behind for a project that no longer exists."""
    world = purge_world
    project, repo = world.seeded.project, world.seeded.repo

    def hold(holder: "psycopg.Connection[Any]") -> None:
        run_sql(
            holder,
            f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
            (project, make_id("audit")),
        )

    def insert_evaluation(other: "psycopg.Connection[Any]") -> object:
        return run_sql(
            other,
            "INSERT INTO pr_risk_evaluations (id, owner_id, project_id,"
            " repo_binding_id, pr_number, base_sha, head_sha, change_stratum,"
            " routing_mode, stage_facts, verdict, verdict_rule_version) VALUES"
            " (%s, %s, %s, %s, 2, %s, %s, 'x', 'SHADOW', %s, 'v', '1')",
            (
                make_id("riskeval"),
                world.shared.owner,
                project,
                repo,
                "a" * 40,
                "b" * 40,
                Jsonb({"stage0": {}}),
            ),
        )

    error = race(world.env, hold, insert_evaluation)
    assert isinstance(error, psycopg.errors.ForeignKeyViolation)
    assert (
        scalar(
            world.env,
            f"SELECT count(*) FROM pr_risk_evaluations WHERE project_id = '{project}'",
        )
        == 0
    )


def test_the_frozen_revision_literals_match_the_registry() -> None:
    assert _RUN_PURGE_REVISION._AUDIT_ID_PATTERN == uids.id_pattern("audit")
    assert _PROJECT_PURGE_REVISION._AUDIT_ID_PATTERN == uids.id_pattern("audit")
    assert _RUN_PURGE_REVISION._AUDIT_ID_PATTERN == ids.id_check_sql(
        "id", "audit"
    ).split(" ~ ")[1].strip("'")
    assert tuple(_RUN_PURGE_REVISION._RUN_REFERENCES) == RUN_REFERENCES


# --- Coordination with the migrator --------------------------------------------------


def _hold_migration_lock_exclusively(holder: "psycopg.Connection[Any]") -> None:
    run_sql(holder, "SELECT pg_advisory_xact_lock(%s)", (MIGRATION_LOCK_KEY,))


def _purge_project_in(connection: "psycopg.Connection[Any]", project: str) -> object:
    return run_sql(
        connection,
        f"SELECT public.{PURGE_PROJECT}(%s, 'cleanup', %s)",
        (project, make_id("audit")),
    ).fetchone()


def test_both_purge_functions_take_the_migration_lock_shared_first(
    migrated_db: DbEnv,
) -> None:
    for name in (PURGE_PROJECT, PURGE_RUNS):
        body = scalar(
            migrated_db.owner,
            f"SELECT prosrc FROM pg_proc WHERE proname = '{name}'",
        )
        lock = f"PERFORM pg_advisory_xact_lock_shared({MIGRATION_LOCK_KEY});"
        assert lock in body
        assert body.index(lock) < body.index("a purge reason is required")
        assert body.index(lock) < body.index("FROM public.projects")


def test_a_project_purge_waits_for_a_running_migration_and_then_runs(
    purge_world: PurgeWorld,
) -> None:
    world = purge_world
    project = world.seeded.project
    error = race(
        world.env,
        _hold_migration_lock_exclusively,
        lambda other: _purge_project_in(other, project),
    )
    assert error is None
    assert (
        scalar(world.env, f"SELECT count(*) FROM projects WHERE id = '{project}'") == 0
    )


def test_a_run_purge_waits_for_a_running_migration_and_then_runs(
    purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    error = race(
        world.env,
        _hold_migration_lock_exclusively,
        lambda other: run_sql(
            other,
            f"SELECT public.{PURGE_RUNS}(%s, %s, 'retention', %s)",
            (run_set.project, run_set.cutoff, make_id("audit")),
        ),
    )
    assert error is None
    assert not set(run_set.deletable) & _run_ids(world.env, run_set.project)


@pytest.mark.parametrize("function", [PURGE_PROJECT, PURGE_RUNS])
def test_a_purge_gives_up_at_its_lock_timeout_while_a_migration_runs(
    function: str, purge_world: PurgeWorld, run_set: RunSet
) -> None:
    world = purge_world
    project = world.seeded.project
    audit_before = _audit_count(world.env)
    with connect(world.env) as migrator, connect(world.env) as purger:
        run_sql(migrator, "SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
        run_sql(purger, "SET lock_timeout = '300ms'")
        with pytest.raises(psycopg.errors.LockNotAvailable) as caught:
            if function == PURGE_PROJECT:
                _purge_project_in(purger, project)
            else:
                run_sql(
                    purger,
                    f"SELECT public.{PURGE_RUNS}(%s, %s, 'retention', %s)",
                    (run_set.project, run_set.cutoff, make_id("audit")),
                )
    assert caught.value.sqlstate == "55P03"
    assert "canceling statement due to lock timeout" in str(caught.value)
    assert row_counts(world.env, project, world.tables) == world.before
    assert set(run_set.deletable) <= _run_ids(world.env, run_set.project)
    assert _audit_count(world.env) == audit_before


def test_purges_share_the_migration_lock_with_each_other(
    purge_world: PurgeWorld,
) -> None:
    world = purge_world
    project = world.seeded.project
    with connect(world.env, autocommit=False) as other_purge:
        run_sql(
            other_purge,
            "SELECT pg_advisory_xact_lock_shared(%s)",
            (MIGRATION_LOCK_KEY,),
        )
        with connect(world.env) as connection:
            run_sql(connection, "SET lock_timeout = '2s'")
            _purge_project_in(connection, project)
    assert (
        scalar(world.env, f"SELECT count(*) FROM projects WHERE id = '{project}'") == 0
    )


def test_the_migrator_stops_before_its_backup_while_a_purge_is_open(
    purge_world: PurgeWorld, tmp_path: Path
) -> None:
    world = purge_world
    head = packaged_head()
    write_test_revision(
        tmp_path,
        "9102_marker",
        head,
        ["CREATE TABLE public.purge_marker (id int)"],
    )
    hook = RecordingHook()
    with connect(world.env, autocommit=False) as purger:
        _purge_project_in(purger, world.seeded.project)
        with pytest.raises(LockTimeout) as caught:
            migrate.upgrade(
                world.env,
                lock_timeout_s=3,
                backup=hook,
                version_locations=[str(tmp_path)],
            )
        purger.rollback()
    assert str(caught.value) == "timed out waiting for the migration lock"
    assert hook.calls == []
    assert scalar(world.env, "SELECT to_regclass('public.purge_marker')") is None
    result = migrate.upgrade(
        world.env,
        lock_timeout_s=60,
        backup=hook,
        version_locations=[str(tmp_path)],
    )
    assert result.outcome is migrate.UpgradeOutcome.UPGRADED
    assert hook.calls == [(head, "9102_marker")]
    assert scalar(world.env, "SELECT to_regclass('public.purge_marker')") is not None


def test_a_purge_that_loses_a_deadlock_with_a_writer_rolls_back_whole(
    purge_world: PurgeWorld,
) -> None:
    """A writer locks a run row and then references the project, the opposite order
    to the purge. The detector ends one of them with ``40P01``; whichever it is,
    nothing it did remains, so the failure is retryable."""
    world = purge_world
    project = world.seeded.project
    run = world.seeded.run
    audit_before = _audit_count(world.env)
    outcome: dict[str, psycopg.Error] = {}
    purge_pid: list[int] = []

    def purge() -> None:
        with connect(world.env) as other:
            purge_pid.append(other.info.backend_pid)
            try:
                _purge_project_in(other, project)
            except psycopg.Error as error:
                outcome["purge"] = error

    with connect(world.env, autocommit=False) as writer:
        run_sql(writer, "UPDATE runs SET status = status WHERE id = %s", (run,))
        writer_pid = writer.info.backend_pid
        thread = threading.Thread(target=purge)
        thread.start()
        assert wait_until(
            lambda: (
                bool(purge_pid) and is_blocked_by(world.env, writer_pid, purge_pid[0])
            )
        ), "the purge never waited for the writer's run row"
        try:
            _put(
                writer,
                "decisions",
                {
                    "id": make_id("decision"),
                    "owner_id": world.shared.owner,
                    "project_id": project,
                    "decision_kind": "task_arbitration",
                    "subject_type": "tasks",
                    "subject_id": make_id("task"),
                    "outcome": "accept",
                    "reason": "r",
                    "actor_kind": "system",
                    "surface": "api",
                },
            )
            writer.commit()
        except psycopg.Error as error:
            outcome["writer"] = error
            writer.rollback()
        thread.join(60)
    assert not thread.is_alive()
    assert set(outcome) in ({"purge"}, {"writer"})
    (loser,) = outcome.values()
    assert loser.sqlstate == "40P01"
    assert "deadlock detected" in str(loser)
    if "purge" in outcome:
        # Only the writer's own committed decision differs from the seed.
        assert row_counts(world.env, project, world.tables) == {
            **world.before,
            "decisions": world.before["decisions"] + 1,
        }
        assert _audit_count(world.env) == audit_before

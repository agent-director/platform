"""A dataset of records on top of the definitions seed.

``seed_records`` calls ``seed_definitions`` and then adds, for two projects
(``alpha`` and ``beta``, both owned by ``alice``), a row of every record kind:
tasks with lineage, artifacts with phases, approvals by a human and by a virtual
developer, transitions including a graduated publish, runs with a fork parent and
events, decisions (one with no project), audit rows (one written by the purge
function for a project that no longer exists), risk evaluations, a cleared and an
active dormant symbol, grades with an outcome, and calibration state with a
graduation. The archived project ``omega`` has the rows of ``_seed_every_value``, so
that each column has a value somewhere and each allowed value is used
(``test_seed_coverage.py``). The order in which independent rows are inserted depends on
``order_seed``, so two databases built from different seeds hold the same data in a
different physical layout.
"""

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Engine, insert, select, text, update

from agent_director_db import enums
from agent_director_db.base import Base
from agent_director_db.ids import make_id
from agent_director_db.models.config_schemas import validate_row
from agent_director_db.models.tools import IntegrationRevision, approval_hash
from contracts.tools import DiscoveredTool
from contracts.tools import fingerprint as tool_fingerprint
from fixtures.seed_definitions import SeedInfo, seed_definitions

PURGE_REASON = "seed: project retired"


@dataclass
class ProjectRecords:
    """The ids of one project's records, by role."""

    project: str
    owner: str
    repo: str
    tasks: list[str] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    runs: list[str] = field(default_factory=list)
    decisions: list[str] = field(default_factory=list)
    evaluation: str = ""
    checkpoint: str = ""
    grades: list[str] = field(default_factory=list)
    stratum: str = ""


@dataclass
class RecordsInfo:
    definitions: SeedInfo
    projects: dict[str, ProjectRecords]
    global_decision: str
    purged_project: str


def _table(name: str) -> Any:
    return Base.metadata.tables[name]


def _insert(
    connection: Any, order: random.Random, table: str, rows: list[dict[str, Any]]
) -> None:
    """Insert ``rows`` in a shuffled order (a parent must not be in the same batch
    as a child that needs it; the caller batches by level)."""
    shuffled = list(rows)
    order.shuffle(shuffled)
    for row in shuffled:
        # One statement per row: the rows of a batch name different columns.
        connection.execute(insert(_table(table)).values(**row))


def seed_records(engine: Engine, order_seed: int = 0) -> RecordsInfo:
    """Insert the definitions seed, then the records, as the owner role."""
    order = random.Random(order_seed)
    definitions = seed_definitions(engine, order_seed)
    now = datetime.now(UTC)
    users = definitions.users
    alice, bob, carol = users["alice"], users["bob"], users["carol"]
    projects: dict[str, ProjectRecords] = {}
    with engine.begin() as connection:
        repo_ids = {
            (row.project_id, row.slug): row.id
            for row in connection.execute(
                select(
                    _table("repo_bindings").c.id,
                    _table("repo_bindings").c.project_id,
                    _table("repo_bindings").c.slug,
                )
            )
        }
        identity = connection.execute(
            select(_table("user_identities").c.id).where(
                _table("user_identities").c.surface == "slack"
            )
        ).scalar_one()
        workflow = definitions.definitions["a-parent"]
        for name, repo_slug in (("alpha", "app"), ("beta", "tool")):
            project = definitions.projects[name]
            projects[name] = ProjectRecords(
                project, alice, repo_ids[(project, repo_slug)]
            )
        for name, records in projects.items():
            _seed_project(
                connection, order, records, name, workflow, alice, bob, carol, now
            )
        omega = definitions.projects["omega"]
        _seed_every_value(
            connection,
            order,
            {"owner_id": alice, "project_id": omega},
            repo_ids[(omega, "attic")],
            [alice, bob, carol],
            now,
        )
        _seed_permissions(connection, order, projects["alpha"], alice, bob, now)
        _seed_tool_registry(connection, order, definitions, alice, carol, now)
        global_decision = make_id("decision")
        _insert(
            connection,
            order,
            "decisions",
            [
                {
                    "id": global_decision,
                    "owner_id": alice,
                    "project_id": None,
                    "decision_kind": "definition_proposal",
                    "subject_type": "agents",
                    "subject_id": definitions.definitions["reviewer"],
                    "outcome": "accept",
                    "reason": "A global decision that a project's audit row points at.",
                    "actor_kind": "human",
                    "actor_user_id": carol,
                    "surface": "cli",
                }
            ],
        )
        alpha = projects["alpha"]
        audit = [
            {
                "id": make_id("audit"),
                "owner_id": alice,
                "project_id": alpha.project,
                "event_type": "test.pointer",
                "actor_kind": "human",
                "actor_user_id": alice,
                "actor_identity_id": identity,
                "surface": "ui",
                "subject_type": "decisions",
                "subject_id": global_decision,
                "details": {"note": "points at a decision that has no project"},
                "run_id": alpha.runs[0],
            },
            {
                "id": make_id("audit"),
                "owner_id": alice,
                "project_id": None,
                "event_type": "test.global",
                "actor_kind": "system",
                "surface": "api",
                "details": dict[str, Any](),
            },
            {
                "id": make_id("audit"),
                "owner_id": alice,
                "project_id": projects["beta"].project,
                "event_type": "test.beta",
                "actor_kind": "system",
                "surface": "api",
                "subject_type": "tasks",
                "subject_id": projects["beta"].tasks[0],
                "details": {"other": "project"},
            },
        ]
        _insert(connection, order, "audit_events", audit)
        purged = _purge_a_project(connection, alice)
    return RecordsInfo(definitions, projects, global_decision, purged)


def _purge_a_project(connection: Any, owner: str) -> str:
    """Archive a throwaway project and purge it: its audit row outlives it."""
    project = make_id("project")
    connection.execute(
        insert(_table("projects")),
        [{"id": project, "owner_id": owner, "slug": "delta", "name": "Delta"}],
    )
    connection.execute(
        text(
            "UPDATE projects SET state = 'archived', archived_at = now() WHERE id = :p"
        ),
        {"p": project},
    )
    connection.execute(
        text("SELECT public.agent_director_purge_project(:p, :r, :a)"),
        {"p": project, "r": PURGE_REASON, "a": make_id("audit")},
    )
    return project


def _seed_project(
    connection: Any,
    order: random.Random,
    records: ProjectRecords,
    name: str,
    workflow: str,
    alice: str,
    bob: str,
    carol: str,
    now: datetime,
) -> None:
    base = {"owner_id": records.owner, "project_id": records.project}

    def rows(table: str, items: list[dict[str, Any]]) -> None:
        _insert(connection, order, table, [{**base, **item} for item in items])

    # Tasks: two roots, a child and a grandchild, inserted level by level.
    root, other, child, grandchild = (make_id("task") for _ in range(4))
    common = {"task_origin": "operator", "workflow_profile": "full"}
    rows(
        "tasks",
        [
            {"id": root, "title": f"{name} root", "lineage_root_id": root, **common},
            {"id": other, "title": f"{name} other", "lineage_root_id": other, **common},
        ],
    )
    rows(
        "tasks",
        [
            {
                "id": child,
                "title": f"{name} child",
                "parent_task_id": root,
                "lineage_root_id": root,
                "change_class": "structural",
                "auto_advance_questions_to_research_override": True,
                "auto_advance_overridden_by_user_id": alice,
                **common,
            }
        ],
    )
    rows(
        "tasks",
        [
            {
                "id": grandchild,
                "title": f"{name} grandchild",
                "parent_task_id": child,
                "lineage_root_id": root,
                **common,
            }
        ],
    )
    records.tasks = [root, other, child, grandchild]

    # Artifacts: a questions artifact, an outline with two phases (positions with a
    # gap) and one advanced past automatically.
    def artifact(
        task: str, seq: int, kind: str, slug: str, **more: Any
    ) -> dict[str, Any]:
        return {
            "id": make_id("artifact"),
            "task_id": task,
            "seq": seq,
            "kind": kind,
            "artifact_class": "result",
            "slug": slug,
            "shadow_repo_path": f"{task}/{seq:02d}-{kind}-{slug}.md",
            "content_sha256": "a" * 64,
            "created_by_actor_kind": "system",
            **more,
        }

    questions = artifact(
        root, 1, "questions", "q", auto_advanced=True, auto_advanced_actor_kind="system"
    )
    outline = artifact(
        root, 2, "outline", "o", created_by_actor_kind="human", created_by_user_id=carol
    )
    rows("spec_artifacts", [questions, outline])
    records.artifacts = [questions["id"], outline["id"]]
    rows(
        "spec_artifact_phases",
        [
            {
                "artifact_id": outline["id"],
                "position": 0,
                "change_class": "structural",
                "door_class": "expand",
            },
            {
                "artifact_id": outline["id"],
                "position": 3,
                "change_class": "behavioral",
                "door_class": "contract",
            },
        ],
    )
    rows(
        "spec_artifact_approvals",
        [
            {
                "id": make_id("approval"),
                "artifact_id": outline["id"],
                "action": "approve",
                "actor_kind": "human",
                "user_id": carol,
                "surface": "ui",
            },
            {
                "id": make_id("approval"),
                "artifact_id": outline["id"],
                "action": "approve",
                "actor_kind": "virtual_developer",
                "surface": "api",
            },
        ],
    )
    rows(
        "spec_artifact_approvals",
        [
            {
                "id": make_id("approval"),
                "artifact_id": outline["id"],
                "action": "revoke",
                "actor_kind": "virtual_developer",
                "surface": "api",
            }
        ],
    )

    # Runs: a run and a fork of it.
    first, forked = make_id("run"), make_id("run")
    ended = now - timedelta(days=3)

    def run(identifier: str, **more: Any) -> dict[str, Any]:
        return {
            "id": identifier,
            "temporal_workflow_id": f"wf-{identifier}",
            "temporal_run_id": f"tr-{identifier}",
            "status": "succeeded",
            "ended_at": ended,
            **more,
        }

    rows(
        "runs",
        [run(first, task_id=root, workflow_id=workflow, workflow_version=1)],
    )
    rows("runs", [run(forked, parent_run_id=first, status="failed")])
    records.runs = [first, forked]
    rows(
        "run_events",
        [
            {
                "id": make_id("event"),
                "run_id": run_id,
                "seq": seq,
                "event_type": "step.succeeded",
                "node_key": "start",
                "payload_object_key": f"runs/{run_id}/detail-{seq:064x}",
                "payload": {"attempts": seq, "output_bytes": seq * 10},
            }
            for run_id in (first, forked)
            for seq in (1, 2, 3)
        ],
    )
    rows(
        "phase_transitions",
        [
            {
                "id": make_id("transition"),
                "task_id": root,
                "run_id": first,
                "from_phase": "questions",
                "to_phase": "research",
                "gated_artifact_id": questions["id"],
                "actor_kind": "system",
            },
            {
                "id": make_id("transition"),
                "task_id": root,
                "from_phase": "implement",
                "to_phase": "publish",
                "auto_advanced": True,
                "auto_advance_basis": "graduation_6_7b",
                "actor_kind": "system",
            },
        ],
    )

    # Decisions: a plain one, a human module-review approval, and the human
    # graduation decision of a calibration row (the decision names the row).
    plain = make_id("decision")
    review = make_id("decision")
    stratum = make_id("stratum")
    graduated = now - timedelta(seconds=30)
    graduation = make_id("decision")
    rows(
        "decisions",
        [
            {
                "id": plain,
                "decision_kind": "task_arbitration",
                "subject_type": "tasks",
                "subject_id": root,
                "outcome": "accept",
                "reason": "Arbitrated.",
                "actor_kind": "system",
                "surface": "api",
                "run_id": first,
            },
            {
                "id": review,
                "decision_kind": "module_review_approval",
                "subject_type": "repo_bindings",
                "subject_id": records.repo,
                "outcome": "accept",
                "reason": "Reviewed.",
                "actor_kind": "human",
                "actor_user_id": carol,
                "surface": "ui",
            },
            {
                "id": graduation,
                "decision_kind": "stratum_graduation",
                "subject_type": "stratum_calibration_state",
                "subject_id": stratum,
                "outcome": "accept",
                "reason": "Graduated.",
                "actor_kind": "human",
                "actor_user_id": alice,
                "surface": "ui",
                "occurred_at": graduated - timedelta(hours=1),
            },
        ],
    )
    records.decisions = [plain, review, graduation]

    # Risk records.
    evaluation = make_id("riskeval")
    rows(
        "pr_risk_evaluations",
        [
            {
                "id": evaluation,
                "repo_binding_id": records.repo,
                "pr_number": 7,
                "base_sha": "a" * 40,
                "head_sha": "b" * 64,
                "change_stratum": "behavioral",
                "routing_mode": "SHADOW",
                # The canonical form the write path stores: absent stages are null.
                "stage_facts": {
                    "stage0": {"touches_auth": True, "files": 3},
                    "stage1": None,
                    "stage1_5": None,
                    "stage2": None,
                },
                "verdict": "review",
                "verdict_rule_version": "v1",
                "lineage_root_id": root,
            }
        ],
    )
    records.evaluation = evaluation
    checkpoint = make_id("chkpt")
    rows(
        "module_review_checkpoints",
        [
            {
                "id": checkpoint,
                "repo_binding_id": records.repo,
                "module_path": "src/a",
                "last_human_reviewed_sha": "c" * 40,
                "reviewed_by_user_id": carol,
                "review_decision_id": review,
            }
        ],
    )
    records.checkpoint = checkpoint
    rows(
        "dormant_symbol_registry",
        [
            {
                "id": make_id("symbol"),
                "repo_binding_id": records.repo,
                "module_path": "src/a",
                "symbol": symbol,
                "symbol_kind": "function",
                "introduced_sha": "d" * 40,
                "introduced_evaluation_id": evaluation,
                **(
                    {
                        "cleared_by_checkpoint_id": checkpoint,
                        "cleared_at": now - timedelta(seconds=10),
                    }
                    if cleared
                    else {}
                ),
            }
            for symbol, cleared in (("kept", False), ("done", True))
        ],
    )
    review_grade, allow_grade = make_id("grade"), make_id("grade")
    rows(
        "pr_operator_grades",
        [
            {
                "id": review_grade,
                "evaluation_id": evaluation,
                "verdict": "REVIEW_IN_FUTURE",
                "severity": "tweak",
                "miss_tag": "subtle_bug",
                "grader_user_id": carol,
            },
            {
                "id": allow_grade,
                "evaluation_id": evaluation,
                "verdict": "ALLOW_IN_FUTURE",
                "grader_user_id": bob,
            },
        ],
    )
    correction = make_id("grade")
    rows(
        "pr_operator_grades",
        [
            {
                "id": correction,
                "evaluation_id": evaluation,
                "verdict": "ASK_AGAIN",
                "grader_user_id": bob,
                "replaces_grade_id": allow_grade,
            }
        ],
    )
    records.grades = [review_grade, allow_grade, correction]
    rows(
        "pr_grade_outcomes",
        [
            {
                "id": make_id("outcome"),
                "grade_id": review_grade,
                "outcome": "revert",
                "evidence_ref": "revert of the change",
            }
        ],
    )
    rows(
        "stratum_calibration_state",
        [
            {
                "id": stratum,
                "repo_binding_id": records.repo,
                "zone": "core",
                "change_stratum": "behavioral",
                "author_family": "agent-a",
                "mode": "GRADUATED_AUTO_MERGE",
                "alpha": "0.1000",
                "n_min": 30,
                "n_observed": 41,
                "graduated_at": graduated,
                "graduation_expires_at": graduated + timedelta(days=30),
                "graduation_decision_id": graduation,
                "canary_sample_rate": "0.250",
                "e_process_state": {"wealth": 1.5, "history": [1, 2]},
            },
            {
                "id": make_id("stratum"),
                "repo_binding_id": records.repo,
                "zone": "docs",
                "change_stratum": "structural",
                "author_family": "agent-a",
                "alpha": "0.0500",
                "n_min": 10,
            },
        ],
    )
    records.stratum = stratum


def _seed_every_value(
    connection: Any,
    order: random.Random,
    base: dict[str, str],
    repo: str,
    users: list[str],
    now: datetime,
) -> None:
    """Records with the columns and allowed values that ``_seed_project`` leaves out."""
    alice = users[0]

    def rows(table: str, items: list[dict[str, Any]]) -> None:
        _insert(connection, order, table, [{**base, **item} for item in items])

    def actor(
        position: int, kind: str = "actor_kind", user: str = "actor_user_id"
    ) -> dict[str, Any]:
        """The kinds of actor in turn, in the given columns. Only a human has a user."""
        kinds = enums.ACTOR_KIND.values
        value = kinds[position % len(kinds)]
        return {kind: value, **({user: alice} if value == "human" else {})}

    def task(**more: Any) -> dict[str, Any]:
        identifier = make_id("task")
        return {
            "id": identifier,
            "title": "omega",
            "lineage_root_id": identifier,
            "task_origin": "operator",
            "workflow_profile": "full",
            **more,
        }

    # Only operator, external_event and schedule tasks may pick a lighter profile than ``full``.
    tasks = [
        *(task(task_origin=origin) for origin in enums.TASK_ORIGIN.values),
        *(
            task(workflow_profile=profile, workflow_profile_overridden_by_user_id=alice)
            for profile in enums.WORKFLOW_PROFILE.values
        ),
        task(task_origin="external_event", workflow_profile="oneshot"),
        task(task_origin="schedule", workflow_profile="outline"),
        *(task(change_class=change) for change in enums.CHANGE_CLASS.values),
        *(
            task(
                version=2,
                auto_advance_questions_to_research_override=skip,
                auto_advance_research_to_design_override=skip,
                auto_advance_design_to_outline_override=skip,
                auto_advance_outline_to_implement_override=skip,
                auto_advance_overridden_by_user_id=alice,
            )
            for skip in (True, False)
        ),
    ]
    rows("tasks", tasks)
    root = tasks[0]["id"]

    artifacts: list[dict[str, Any]] = []
    for position, kind in enumerate(enums.ARTIFACT_KIND.values):
        seq = position + 1
        artifacts.append(
            {
                "id": make_id("artifact"),
                "task_id": root,
                "seq": seq,
                "kind": kind,
                "artifact_class": "result",
                "slug": "omega",
                "shadow_repo_path": f"{root}/{seq:02d}-{kind}-omega.md",
                "content_sha256": "b" * 64,
                "blob_object_key": f"artifacts/{root}/{seq}",
                "auto_advanced": True,
                "auto_advanced_actor_kind": actor(position)["actor_kind"],
                **actor(position, "created_by_actor_kind", "created_by_user_id"),
            }
        )
    rows("spec_artifacts", artifacts)
    outline = next(item["id"] for item in artifacts if item["kind"] == "outline")
    changes, doors = enums.CHANGE_CLASS.values, enums.DOOR_CLASS.values
    rows(
        "spec_artifact_phases",
        [
            {
                "artifact_id": outline,
                "position": position,
                "change_class": changes[position % len(changes)],
                "door_class": doors[position % len(doors)],
            }
            for position in range(max(len(changes), len(doors)))
        ],
    )
    rows(
        "spec_artifact_approvals",
        [
            {
                "id": make_id("approval"),
                "artifact_id": outline,
                "action": "approve",
                "actor_kind": "human",
                "user_id": alice,
                "surface": surface,
            }
            for surface in enums.CLIENT_SURFACE.values
        ],
    )

    terminal = {"succeeded", "failed", "cancelled"}
    profiles = enums.WORKFLOW_PROFILE.values
    runs = [
        {
            "id": make_id("run"),
            "temporal_workflow_id": f"wf-omega-{status}",
            "temporal_run_id": f"tr-omega-{status}",
            "status": status,
            "workflow_profile": profiles[position % len(profiles)],
            "current_node_key": "start",
            "state_object_key": f"runs/omega/{status}",
            **({"ended_at": now - timedelta(days=2)} if status in terminal else {}),
            **({"tainted_at": now - timedelta(hours=1)} if status == "running" else {}),
        }
        for position, status in enumerate(enums.RUN_STATUS.values)
    ]
    rows("runs", runs)

    # Every phase to the next one, and from the last back to the first. A flag never
    # publishes, so the moves without a basis are the last two.
    phases = enums.LADDER_PHASE.values
    bases = enums.AUTO_ADVANCE_BASIS.values
    moves = [
        (
            source,
            phases[(position + 1) % len(phases)],
            bases[position % len(bases)] if position < len(phases) - 2 else None,
        )
        for position, source in enumerate(phases)
    ]
    rows(
        "phase_transitions",
        [
            {
                "id": make_id("transition"),
                "task_id": root,
                "from_phase": source,
                "to_phase": target,
                "auto_advanced": basis is not None,
                "auto_advance_basis": basis,
                **actor(position),
            }
            for position, (source, target, basis) in enumerate(moves)
        ],
    )

    # The two kinds with a rule about their subject are in ``_seed_project``; here the
    # graduation decision names the calibration row below.
    stratum, graduation = make_id("stratum"), make_id("decision")
    graduated = now - timedelta(seconds=30)
    plain = [
        kind
        for kind in enums.DECISION_KIND.values
        if kind not in ("module_review_approval", "stratum_graduation")
    ]
    surfaces = enums.CLIENT_SURFACE.values
    rows(
        "decisions",
        [
            *(
                {
                    "id": make_id("decision"),
                    "decision_kind": kind,
                    "subject_type": "tasks",
                    "subject_id": root,
                    "outcome": "reject",
                    "reason": "Not needed.",
                    "surface": surfaces[position % len(surfaces)],
                    "prompt_object_key": f"decisions/{kind}/prompt",
                    "reasoning": "The project is archived.\n",
                    "research_object_key": f"decisions/{kind}/research",
                    **actor(position),
                }
                for position in range(max(len(plain), len(surfaces)))
                for kind in (plain[position % len(plain)],)
            ),
            {
                "id": graduation,
                "decision_kind": "stratum_graduation",
                "subject_type": "stratum_calibration_state",
                "subject_id": stratum,
                "outcome": "accept",
                "reason": "Graduated.",
                "actor_kind": "human",
                "actor_user_id": alice,
                "surface": "ui",
                "occurred_at": graduated - timedelta(hours=1),
            },
        ],
    )
    rows(
        "audit_events",
        [
            {
                "id": make_id("audit"),
                "event_type": "test.omega",
                "surface": surface,
                **actor(position),
            }
            for position, surface in enumerate(surfaces)
        ],
    )

    evaluations = [
        {
            "id": make_id("riskeval"),
            "repo_binding_id": repo,
            "pr_number": number,
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
            "change_stratum": "behavioral",
            "routing_mode": mode,
            "stage_facts": {
                "stage0": {"files": number},
                "stage1": None,
                "stage1_5": None,
                "stage2": None,
            },
            "verdict": "review",
            "verdict_rule_version": "v1",
        }
        for number, mode in enumerate(enums.ROUTING_MODE.values, start=1)
    ]
    rows("pr_risk_evaluations", evaluations)
    rows(
        "dormant_symbol_registry",
        [
            {
                "id": make_id("symbol"),
                "repo_binding_id": repo,
                "module_path": "src/omega",
                "symbol": f"omega_{kind}",
                "symbol_kind": kind,
                "introduced_sha": "d" * 40,
                "introduced_evaluation_id": evaluations[0]["id"],
            }
            for kind in enums.SYMBOL_KIND.values
        ],
    )
    # A person grades an evaluation once.
    graders = [(item["id"], user) for item in evaluations for user in users]
    severities = enums.GRADE_SEVERITY.values
    grades = [
        {
            "id": make_id("grade"),
            "evaluation_id": evaluation,
            "verdict": "REVIEW_IN_FUTURE",
            "severity": severities[position % len(severities)],
            "miss_tag": tag,
            "grader_user_id": user,
        }
        for position, (tag, (evaluation, user)) in enumerate(
            zip(enums.MISS_TAG.values, graders, strict=False)
        )
    ]
    rows("pr_operator_grades", grades)
    rows(
        "pr_grade_outcomes",
        [
            {
                "id": make_id("outcome"),
                "grade_id": grades[0]["id"],
                "outcome": outcome,
                "evidence_ref": f"{outcome} of the change",
            }
            for outcome in enums.GRADE_OUTCOME.values
        ],
    )
    rows(
        "stratum_calibration_state",
        [
            {
                "id": stratum,
                "repo_binding_id": repo,
                "zone": "core",
                "change_stratum": "behavioral",
                "author_family": "agent-a",
                "version": 2,
                "mode": "AUTO_APPROVE_HUMAN_MERGE",
                "alpha": "0.1000",
                "n_min": 30,
                "graduated_at": graduated,
                "graduation_expires_at": graduated + timedelta(days=30),
                "graduation_decision_id": graduation,
                "breaker_tripped_at": now - timedelta(seconds=20),
                "honeypot_frozen_at": now - timedelta(seconds=10),
            }
        ],
    )


def _seed_permissions(
    connection: Any,
    order: random.Random,
    alpha: ProjectRecords,
    alice: str,
    bob: str,
    now: datetime,
) -> None:
    """Seed permission grants, grant uses, approval requests, and outside actions."""
    bindings = _table("project_integration_bindings")
    binding = connection.execute(
        select(bindings.c.id, bindings.c.account_id, bindings.c.credential_id).where(
            bindings.c.project_id == alpha.project,
            bindings.c.access == "change",
            bindings.c.account_id.isnot(None),
            bindings.c.credential_id.isnot(None),
        )
    ).first()
    assert binding is not None
    binding_id, account_id, credential_id = binding
    base = {"owner_id": alpha.owner, "project_id": alpha.project}
    target = {
        "provider": "github",
        "resource_kind": "repo",
        "external_resource_id": "agent-director/platform",
        "display_label": None,
        "path_segments": None,
    }

    # Open run in alpha for permission_requests (which require an open run).
    open_run = make_id("run")
    _insert(
        connection,
        order,
        "runs",
        [
            {
                **base,
                "id": open_run,
                "temporal_workflow_id": f"wf-perm-{open_run}",
                "temporal_run_id": f"tr-perm-{open_run}",
                "status": "running",
            }
        ],
    )
    alpha.runs.append(open_run)

    def perm_decision(subject_table: str, subject_id: str, outcome: str) -> str:
        did = make_id("decision")
        _insert(
            connection,
            order,
            "decisions",
            [
                {
                    **base,
                    "id": did,
                    "decision_kind": "permission",
                    "subject_type": subject_table,
                    "subject_id": subject_id,
                    "outcome": outcome,
                    "reason": f"seed {outcome}",
                    "actor_kind": "human",
                    "actor_user_id": alice,
                    "surface": "ui",
                }
            ],
        )
        return did

    # 1. Revoked grants covering every GRANT_REVOKE_REASON and supersedes_grant_id.
    #    Seed binding-triggered revocations first so toggling the binding does not
    #    revoke the active grants created below.
    grants_tbl = _table("permission_grants")

    def _insert_unrevoked_grant(
        gid: str,
        tool_ref: str,
        *,
        created_at: datetime | None = None,
        expires_at: datetime | None = None,
        supersedes_grant_id: str | None = None,
        allow_when_tainted: bool = False,
    ) -> None:
        gdid = perm_decision("permission_grants", gid, "approved")
        row: dict[str, Any] = {
            **base,
            "id": gid,
            "binding_id": binding_id,
            "account_id": account_id,
            "action_class": "ci_rerun",
            "tool_ref": tool_ref,
            "targets": [target],
            "allow_when_tainted": allow_when_tainted,
            "granted_by_user_id": alice,
            "grant_decision_id": gdid,
            "expires_at": expires_at,
            "supersedes_grant_id": supersedes_grant_id,
        }
        if created_at is not None:
            row["created_at"] = created_at
        _insert(connection, order, "permission_grants", [row])

    # binding_credential_changed
    cred_gid = make_id("grant")
    _insert_unrevoked_grant(
        cred_gid,
        "github/revoked-binding_credential_changed@1",
        created_at=now - timedelta(hours=3),
    )
    connection.execute(
        update(bindings).where(bindings.c.id == binding_id).values(credential_id=None)
    )
    connection.execute(
        update(bindings)
        .where(bindings.c.id == binding_id)
        .values(credential_id=credential_id)
    )

    # binding_account_changed
    acct_gid = make_id("grant")
    _insert_unrevoked_grant(
        acct_gid,
        "github/revoked-binding_account_changed@1",
        created_at=now - timedelta(hours=3),
    )
    connection.execute(
        update(bindings)
        .where(bindings.c.id == binding_id)
        .values(account_id=None, credential_id=None)
    )
    connection.execute(
        update(bindings)
        .where(bindings.c.id == binding_id)
        .values(account_id=account_id, credential_id=credential_id)
    )

    # binding_access_changed
    access_gid = make_id("grant")
    _insert_unrevoked_grant(
        access_gid,
        "github/revoked-binding_access_changed@1",
        created_at=now - timedelta(hours=3),
    )
    connection.execute(
        update(bindings).where(bindings.c.id == binding_id).values(access="read")
    )
    connection.execute(
        update(bindings).where(bindings.c.id == binding_id).values(access="change")
    )

    # Grant chain covering supersedes_grant_id.
    superseded_id = make_id("grant")
    _insert_unrevoked_grant(
        superseded_id,
        "github/rerun-chain@1",
        created_at=now - timedelta(hours=2),
    )
    superseded_revoke_did = perm_decision("permission_grants", superseded_id, "revoked")
    connection.execute(
        update(grants_tbl)
        .where(grants_tbl.c.id == superseded_id)
        .values(
            revoked_at=now - timedelta(hours=1),
            revoked_by_user_id=alice,
            revoke_decision_id=superseded_revoke_did,
            revoke_reason="superseded",
        )
    )
    replacement_id = make_id("grant")
    _insert_unrevoked_grant(
        replacement_id,
        "github/rerun-chain@1",
        supersedes_grant_id=superseded_id,
        allow_when_tainted=True,
    )

    # user_revoked, expired, and restored (owner-level disaster recovery)
    user_rev_gid = make_id("grant")
    _insert_unrevoked_grant(
        user_rev_gid,
        "github/revoked-user_revoked@1",
        created_at=now - timedelta(hours=3),
    )
    user_rev_did = perm_decision("permission_grants", user_rev_gid, "revoked")
    connection.execute(
        update(grants_tbl)
        .where(grants_tbl.c.id == user_rev_gid)
        .values(
            revoked_at=now - timedelta(hours=1),
            revoked_by_user_id=alice,
            revoke_decision_id=user_rev_did,
            revoke_reason="user_revoked",
        )
    )

    exp_gid = make_id("grant")
    _insert_unrevoked_grant(
        exp_gid,
        "github/revoked-expired@1",
        created_at=now - timedelta(hours=3),
        expires_at=now - timedelta(hours=2),
    )
    connection.execute(
        update(grants_tbl)
        .where(grants_tbl.c.id == exp_gid)
        .values(
            revoked_at=now - timedelta(hours=1),
            revoke_reason="expired",
        )
    )

    restored_gid = make_id("grant")
    _insert_unrevoked_grant(
        restored_gid,
        "github/revoked-restored@1",
        created_at=now - timedelta(hours=3),
    )
    connection.execute(
        update(grants_tbl)
        .where(grants_tbl.c.id == restored_gid)
        .values(
            revoked_at=now - timedelta(hours=1),
            revoke_reason="restored",
        )
    )

    # 2. Active grants covering all GRANTABLE_ACTION_CLASS, SubjectKind, and allow_when_tainted.
    subject_kinds = [member.value for member in enums.SubjectKind]
    active_grants: list[tuple[str, str, str]] = []
    for idx, action_class in enumerate(enums.GRANTABLE_ACTION_CLASS.values):
        gid = make_id("grant")
        did = perm_decision("permission_grants", gid, "approved")
        sk = subject_kinds[idx % len(subject_kinds)]
        tool_ref = f"github/{action_class}@1"
        _insert(
            connection,
            order,
            "permission_grants",
            [
                {
                    **base,
                    "id": gid,
                    "binding_id": binding_id,
                    "account_id": account_id,
                    "action_class": action_class,
                    "tool_ref": tool_ref,
                    "targets": [target],
                    "allow_when_tainted": action_class
                    in enums.TAINT_OPT_IN_ACTION_CLASS.values,
                    "per_subject_max": 3,
                    "per_subject_kind": sk,
                    "per_window_max": 10 if idx == 0 else None,
                    "window_seconds": 3600 if idx == 0 else None,
                    "total_max": 50 if idx == 0 else None,
                    "expires_at": now + timedelta(days=30) if idx == 0 else None,
                    "granted_by_user_id": alice,
                    "grant_decision_id": did,
                }
            ],
        )
        active_grants.append((gid, action_class, tool_ref))

    # 3. Grant uses on active_grants[0].
    first_grant_id, first_grant_class, first_grant_tool = active_grants[0]
    grant_uses: list[tuple[str, str]] = []
    for idx in range(4):
        guse_id = make_id("guse")
        idem = f"seed-guse-{idx}"
        _insert(
            connection,
            order,
            "permission_grant_uses",
            [
                {
                    **base,
                    "id": guse_id,
                    "grant_id": first_grant_id,
                    "run_id": open_run,
                    "idempotency_key": idem,
                    "subject_key": f"check:github:repo:agent-director/platform:c{idx}",
                    "used_at": now - timedelta(minutes=10 - idx),
                }
            ],
        )
        grant_uses.append((guse_id, idem))

    # 4. Permission requests covering all ActionClass, PermissionRequestReason, and PermissionRequestStatus.
    all_actions = [member.value for member in enums.ActionClass]
    reasons = enums.PERMISSION_REQUEST_REASON.values
    statuses = enums.PERMISSION_REQUEST_STATUS.values
    requests_tbl = _table("permission_requests")
    consumed_req: tuple[str, str, str, str, str, str] | None = None
    for idx in range(max(len(all_actions), len(reasons), len(statuses))):
        req_id = make_id("permreq")
        action_class = all_actions[idx % len(all_actions)]
        tool_ref = f"github/{action_class}@1"
        req_sha = f"{idx:064x}"
        req_key = f"envelopes/{alpha.project}/req-{idx}.bin"
        req_idem = f"seed-req-{idx}"
        reason = reasons[idx % len(reasons)]
        target_status = statuses[idx % len(statuses)]
        suggested = (
            {
                "action_class": "ci_rerun",
                "tool_ref": "github/rerun@1",
                "targets": [target],
                "allow_when_tainted": False,
                "limits": None,
                "rationale": "rerun flaky CI checks",
            }
            if idx == 0
            else None
        )
        _insert(
            connection,
            order,
            "permission_requests",
            [
                {
                    **base,
                    "id": req_id,
                    "run_id": open_run,
                    "binding_id": binding_id,
                    "account_id": account_id,
                    "credential_id": credential_id,
                    "action_class": action_class,
                    "tool_ref": tool_ref,
                    "target": target,
                    "envelope_sha256": req_sha,
                    "envelope_object_key": req_key,
                    "idempotency_key": req_idem,
                    "reason": reason,
                    "suggested_grant": suggested,
                    "expires_at": now + timedelta(hours=2),
                    "created_at": now - timedelta(minutes=5),
                }
            ],
        )
        if target_status in ("approved", "consumed"):
            did = perm_decision("permission_requests", req_id, "approved")
            connection.execute(
                update(requests_tbl)
                .where(requests_tbl.c.id == req_id)
                .values(
                    status="approved",
                    decision_id=did,
                    decided_by_user_id=alice,
                    decided_at=now - timedelta(minutes=2),
                )
            )
            if target_status == "consumed":
                connection.execute(
                    update(requests_tbl)
                    .where(requests_tbl.c.id == req_id)
                    .values(
                        status="consumed",
                        consumed_at=now - timedelta(minutes=1),
                    )
                )
                if consumed_req is None:
                    consumed_req = (
                        req_id,
                        req_idem,
                        action_class,
                        tool_ref,
                        req_sha,
                        req_key,
                    )
        elif target_status == "denied":
            did = perm_decision("permission_requests", req_id, "denied")
            connection.execute(
                update(requests_tbl)
                .where(requests_tbl.c.id == req_id)
                .values(
                    status="denied",
                    decision_id=did,
                    decided_by_user_id=alice,
                    decided_at=now - timedelta(minutes=2),
                )
            )
        elif target_status in ("expired", "cancelled"):
            connection.execute(
                update(requests_tbl)
                .where(requests_tbl.c.id == req_id)
                .values(status=target_status)
            )

    # 5. Outside actions covering all ActionClass, CallerKind, OutsideActionStatus, and optional columns.
    assert consumed_req is not None
    c_req_id, c_req_idem, c_req_class, c_req_tool, c_req_sha, c_req_key = consumed_req
    caller_kinds = [member.value for member in enums.CallerKind]
    authorized_rows: list[dict[str, Any]] = [
        {
            **base,
            "id": make_id("outact"),
            "run_id": open_run,
            "step_key": "step-0",
            "idempotency_key": grant_uses[0][1],
            "caller_kind": caller_kinds[0],
            "action_class": first_grant_class,
            "tool_ref": first_grant_tool,
            "binding_id": binding_id,
            "account_id": account_id,
            "credential_id": credential_id,
            "represented_user_id": bob,
            "envelope_sha256": f"{100:064x}",
            "envelope_object_key": f"envelopes/{alpha.project}/act-g0.bin",
            "permission_request_id": None,
            "grant_use_id": grant_uses[0][0],
            "status": "dispatched",
            "started_at": now - timedelta(minutes=1),
            "finished_at": None,
            "external_ref": None,
            "error_code": None,
        },
        {
            **base,
            "id": make_id("outact"),
            "run_id": open_run,
            "step_key": None,
            "idempotency_key": c_req_idem,
            "caller_kind": caller_kinds[1 % len(caller_kinds)],
            "action_class": c_req_class,
            "tool_ref": c_req_tool,
            "binding_id": binding_id,
            "account_id": account_id,
            "credential_id": credential_id,
            "represented_user_id": None,
            "envelope_sha256": c_req_sha,
            "envelope_object_key": c_req_key,
            "permission_request_id": c_req_id,
            "grant_use_id": None,
            "status": "succeeded",
            "started_at": now - timedelta(minutes=1),
            "finished_at": now - timedelta(seconds=30),
            "external_ref": "https://github.com/org/repo/runs/1",
            "error_code": None,
        },
        {
            **base,
            "id": make_id("outact"),
            "run_id": open_run,
            "step_key": "step-2",
            "idempotency_key": grant_uses[1][1],
            "caller_kind": caller_kinds[0],
            "action_class": first_grant_class,
            "tool_ref": first_grant_tool,
            "binding_id": binding_id,
            "account_id": account_id,
            "credential_id": credential_id,
            "represented_user_id": None,
            "envelope_sha256": f"{102:064x}",
            "envelope_object_key": f"envelopes/{alpha.project}/act-g1.bin",
            "permission_request_id": None,
            "grant_use_id": grant_uses[1][0],
            "status": "failed",
            "started_at": now - timedelta(minutes=1),
            "finished_at": now - timedelta(seconds=30),
            "external_ref": None,
            "error_code": "upstream_502",
        },
        {
            **base,
            "id": make_id("outact"),
            "run_id": open_run,
            "step_key": None,
            "idempotency_key": grant_uses[2][1],
            "caller_kind": caller_kinds[1 % len(caller_kinds)],
            "action_class": first_grant_class,
            "tool_ref": first_grant_tool,
            "binding_id": binding_id,
            "account_id": account_id,
            "credential_id": credential_id,
            "represented_user_id": None,
            "envelope_sha256": f"{103:064x}",
            "envelope_object_key": f"envelopes/{alpha.project}/act-g2.bin",
            "permission_request_id": None,
            "grant_use_id": grant_uses[2][0],
            "status": "outcome_unknown",
            "started_at": now - timedelta(minutes=1),
            "finished_at": now - timedelta(seconds=30),
            "external_ref": None,
            "error_code": "transport_timeout",
        },
    ]
    _insert(connection, order, "outside_actions", authorized_rows)
    for idx, action_class in enumerate(all_actions):
        _insert(
            connection,
            order,
            "outside_actions",
            [
                {
                    **base,
                    "id": make_id("outact"),
                    "run_id": open_run,
                    "step_key": f"refused-{idx}" if idx % 2 == 0 else None,
                    "idempotency_key": f"seed-outact-refused-{idx}",
                    "caller_kind": caller_kinds[idx % len(caller_kinds)],
                    "action_class": action_class,
                    "tool_ref": f"github/{action_class}@1",
                    "binding_id": binding_id,
                    "account_id": account_id,
                    "credential_id": credential_id,
                    "represented_user_id": None,
                    "envelope_sha256": f"{(idx + 200):064x}",
                    "envelope_object_key": f"envelopes/{alpha.project}/act-r-{idx}.bin",
                    "permission_request_id": None,
                    "grant_use_id": None,
                    "status": "refused",
                    "started_at": now - timedelta(minutes=1),
                    "finished_at": None,
                    "external_ref": None,
                    "error_code": "policy_denied",
                }
            ],
        )


def _seed_tool_registry(
    connection: Any,
    order: random.Random,
    definitions: SeedInfo,
    alice: str,
    carol: str,
    now: datetime,
) -> None:
    """Seed tool registry rows covering every column, enum value, and sequence edge case.

    ``local-stdio`` (bound to ``alpha``) receives two revisions whose IDs sort against
    their revision numbers, a carried approval -> revoke -> new approval chain, and three
    activations (forward, forward, rollback). ``shared-tool`` (unbound to any project)
    receives additional revisions/activations so every ``ACTOR_KIND`` and ``CLIENT_SURFACE``
    value is seeded while keeping ``alpha``'s user closure limited to alice, bob, and carol.
    """
    owner = alice
    local_id = definitions.definitions["local-stdio"]
    shared_id = definitions.definitions["shared-tool"]

    local_def = validate_row(
        IntegrationRevision,
        {
            "definition": {
                "slug": "local-stdio",
                "name": "Local tool",
                "kind": "sandbox_mcp",
                "transport": {
                    "kind": "stdio",
                    "command": ["python", "-m", "tool", "on"],
                    "image": "ghcr.io/example/local-tool",
                },
            }
        },
    )["definition"]
    assert isinstance(local_def, dict)
    shared_def = validate_row(
        IntegrationRevision,
        {
            "definition": {
                "slug": "shared-tool",
                "name": "Shared tool",
                "kind": "platform_mcp",
                "transport": {
                    "kind": "stdio",
                    "command": ["python", "-m", "shared_tool"],
                    "image": "ghcr.io/example/shared-tool",
                },
            }
        },
    )["definition"]
    assert isinstance(shared_def, dict)

    def make_rev(
        rev_id: str,
        integration_id: str,
        revision: int,
        definition: dict[str, Any],
        source_repo: str,
        release: str,
        commit: str,
        image_repo: str,
        digest_char: str,
        lock_char: str,
        scanned_at: datetime,
        publisher_status: str,
        actor_kind: str,
        surface: str,
        actor_user_id: str | None = None,
        publisher_reason: str | None = None,
        signer_workflow: str | None = None,
    ) -> dict[str, Any]:
        return {
            "id": rev_id,
            "owner_id": owner,
            "integration_id": integration_id,
            "revision": revision,
            "definition": definition,
            "source_repository": source_repo,
            "source_release": release,
            "source_commit": commit,
            "image_repository": image_repo,
            "image_digest": "sha256:" + digest_char * 64,
            "image_platform": "linux/amd64",
            "publisher_status": publisher_status,
            "publisher_reason": publisher_reason,
            "signer_workflow": signer_workflow,
            "source_ref": f"refs/tags/{release}"
            if publisher_status == "verified"
            else None,
            "lock_sha256": lock_char * 64,
            "scanned_at": scanned_at,
            "actor_kind": actor_kind,
            "actor_user_id": actor_user_id,
            "surface": surface,
            "operator": "alice@seed",
        }

    # Generate two revision IDs for local-stdio and assign the larger ID to revision 1
    # so ID ordering disagrees with numeric revision ordering.
    small_rev_id, large_rev_id = sorted([make_id("integrev"), make_id("integrev")])
    local_rev1_id, local_rev2_id = large_rev_id, small_rev_id

    _insert(
        connection,
        order,
        "integration_revisions",
        [
            make_rev(
                local_rev1_id,
                local_id,
                1,
                local_def,
                "example/local-tool",
                "v1.0.0",
                "a" * 40,
                "ghcr.io/example/local-tool",
                "1",
                "2",
                now - timedelta(days=5),
                "verified",
                "human",
                "ui",
                actor_user_id=alice,
                signer_workflow="example/local-tool/.github/workflows/ci.yml",
            )
        ],
    )
    _insert(
        connection,
        order,
        "integration_revisions",
        [
            make_rev(
                local_rev2_id,
                local_id,
                2,
                local_def,
                "example/local-tool",
                "1.1.0",
                "b" * 64,
                "ghcr.io/example/local-tool",
                "3",
                "4",
                now - timedelta(days=2),
                "exception",
                "system",
                "cli",
                publisher_reason="seed unsigned release",
            )
        ],
    )

    shared_rev_ids = [make_id("integrev") for _ in range(4)]
    shared_specs = [
        (
            1,
            "v1.0.0",
            "5",
            "6",
            "verified",
            "agent",
            "acp",
            None,
            None,
            "example/shared-tool/.github/workflows/ci.yml",
        ),
        (
            2,
            "v1.1.0",
            "7",
            "8",
            "exception",
            "virtual_developer",
            "slack",
            None,
            "seed exception",
            None,
        ),
        (
            3,
            "v1.2.0",
            "9",
            "a",
            "verified",
            "human",
            "api",
            carol,
            None,
            "example/shared-tool/.github/workflows/ci.yml",
        ),
        (
            4,
            "v1.3.0",
            "b",
            "c",
            "exception",
            "system",
            "break_glass",
            None,
            "seed break-glass exception",
            None,
        ),
    ]
    for rev_id, (num, rel, dch, lch, pstat, akind, surf, auid, preason, swf) in zip(
        shared_rev_ids, shared_specs, strict=True
    ):
        _insert(
            connection,
            order,
            "integration_revisions",
            [
                make_rev(
                    rev_id,
                    shared_id,
                    num,
                    shared_def,
                    "example/shared-tool",
                    rel,
                    "c" * 40,
                    "ghcr.io/example/shared-tool",
                    dch,
                    lch,
                    now - timedelta(days=6 - num),
                    pstat,
                    akind,
                    surf,
                    actor_user_id=auid,
                    publisher_reason=preason,
                    signer_workflow=swf,
                )
            ],
        )

    def make_tool(
        tool_id: str,
        rev_id: str,
        name: str,
        title: str | None,
        description: str | None,
        input_schema: dict[str, Any],
        output_schema: dict[str, Any] | None,
        annotations: dict[str, Any] | None,
        version: str,
    ) -> dict[str, Any]:
        discovered = DiscoveredTool(
            name=name,
            title=title,
            description=description,
            input_schema=input_schema,
            output_schema=output_schema,
            annotations=annotations,
            version=version,
        )
        return {
            "id": tool_id,
            "owner_id": owner,
            "integration_revision_id": rev_id,
            "name": name,
            "title": title,
            "description": description,
            "input_schema": input_schema,
            "output_schema": output_schema,
            "annotations": annotations,
            "version": version,
            "fingerprint": tool_fingerprint(discovered),
        }

    read_input: dict[str, Any] = {
        "type": "object",
        "properties": {"path": {"type": "string"}, "token": {"type": "string"}},
        "required": ["path"],
        "additionalProperties": False,
    }
    read_output: dict[str, Any] = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}},
    }
    comment_input: dict[str, Any] = {
        "type": "object",
        "properties": {
            "body": {"type": "string"},
            "comments": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {"body": {"type": "string"}},
                },
            },
        },
        "additionalProperties": False,
    }
    delete_input: dict[str, Any] = {
        "type": "object",
        "properties": {"id": {"type": "string"}},
        "additionalProperties": False,
    }
    lookup_input: dict[str, Any] = {
        "type": "object",
        "properties": {"q": {"type": "string"}},
        "additionalProperties": False,
    }

    t1_read = make_tool(
        make_id("tool"),
        local_rev1_id,
        "read_item",
        "Read item",
        "Reads an item.",
        read_input,
        read_output,
        {"readOnlyHint": True},
        "1.0.0",
    )
    t1_comment = make_tool(
        make_id("tool"),
        local_rev1_id,
        "post_comment",
        None,
        "Posts a comment.",
        comment_input,
        None,
        None,
        "1.0.0",
    )
    t2_read = make_tool(
        make_id("tool"),
        local_rev2_id,
        "read_item",
        "Read item",
        "Reads an item.",
        read_input,
        read_output,
        {"readOnlyHint": True},
        "1.0.0",
    )
    t2_delete = make_tool(
        make_id("tool"),
        local_rev2_id,
        "delete_item",
        None,
        None,
        delete_input,
        None,
        None,
        "1.0.0",
    )
    t_shared = make_tool(
        make_id("tool"),
        shared_rev_ids[0],
        "lookup",
        "Lookup",
        "Unbound tool.",
        lookup_input,
        None,
        None,
        "1.0.0",
    )
    _insert(
        connection,
        order,
        "integration_tools",
        [t1_read, t1_comment, t2_read, t2_delete, t_shared],
    )

    def make_approval(
        tool: dict[str, Any],
        sequence: int,
        action: str,
        effect: str | None,
        replay: str | None,
        prose_fields: list[str] | None,
        actor_kind: str,
        surface: str,
        actor_user_id: str | None = None,
        reason: str | None = None,
        carried_from_id: str | None = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        digest = (
            approval_hash(tool["fingerprint"], effect, replay, prose_fields)
            if action == "approve" and effect is not None and replay is not None
            else None
        )
        return {
            "id": approval_id or make_id("toolok"),
            "owner_id": owner,
            "integration_tool_id": tool["id"],
            "tool_fingerprint": tool["fingerprint"],
            "sequence": sequence,
            "action": action,
            "effect": effect,
            "replay": replay,
            "external_prose_fields": prose_fields,
            "approval_sha256": digest,
            "reason": reason,
            "carried_from_id": carried_from_id,
            "actor_kind": actor_kind,
            "actor_user_id": actor_user_id,
            "surface": surface,
            "operator": "alice@seed",
        }

    carried_source_id = make_id("toolok")
    # Sequence 1 rows
    _insert(
        connection,
        order,
        "integration_tool_approvals",
        [
            make_approval(
                t1_read,
                1,
                "approve",
                "read_only",
                "safe",
                None,
                "human",
                "ui",
                actor_user_id=alice,
                approval_id=carried_source_id,
            ),
            make_approval(
                t1_comment,
                1,
                "approve",
                "external",
                "unsafe",
                ["body", "comments[*].body"],
                "system",
                "cli",
                reason="approved with prose fields",
            ),
            make_approval(
                t2_read,
                1,
                "approve",
                "read_only",
                "safe",
                None,
                "agent",
                "acp",
                carried_from_id=carried_source_id,
            ),
            make_approval(
                t2_delete,
                1,
                "reject",
                None,
                None,
                None,
                "system",
                "cli",
                reason="rejected in seed",
            ),
            make_approval(
                t_shared,
                1,
                "approve",
                "read_only",
                "safe",
                None,
                "human",
                "ui",
                actor_user_id=carol,
            ),
        ],
    )
    # Sequence 2 rows (revokes)
    _insert(
        connection,
        order,
        "integration_tool_approvals",
        [
            make_approval(
                t1_comment,
                2,
                "revoke",
                None,
                None,
                None,
                "virtual_developer",
                "api",
                reason="revoked in seed",
            ),
            make_approval(
                t2_read,
                2,
                "revoke",
                None,
                None,
                None,
                "system",
                "break_glass",
                reason="revoked carried approval",
            ),
        ],
    )
    # Sequence 3 rows (re-approvals)
    _insert(
        connection,
        order,
        "integration_tool_approvals",
        [
            make_approval(
                t1_comment,
                3,
                "approve",
                "external",
                "safe",
                [],
                "human",
                "slack",
                actor_user_id=carol,
                reason="re-approved after revoke",
            ),
            make_approval(
                t2_read,
                3,
                "approve",
                "workspace",
                "unsafe",
                None,
                "human",
                "ui",
                actor_user_id=alice,
                reason="re-approved after revoking carried",
            ),
        ],
    )

    def make_activation(
        integration_id: str,
        rev_id: str,
        sequence: int,
        routine: bool,
        actor_kind: str,
        surface: str,
        actor_user_id: str | None = None,
    ) -> dict[str, Any]:
        return {
            "id": make_id("toolact"),
            "owner_id": owner,
            "integration_id": integration_id,
            "integration_revision_id": rev_id,
            "sequence": sequence,
            "routine": routine,
            "actor_kind": actor_kind,
            "actor_user_id": actor_user_id,
            "surface": surface,
            "operator": "alice@seed",
        }

    # Three activations on local-stdio (forward -> forward -> rollback) and three on shared-tool.
    _insert(
        connection,
        order,
        "integration_activations",
        [
            make_activation(local_id, local_rev1_id, 1, False, "human", "ui", alice),
            make_activation(shared_id, shared_rev_ids[0], 1, False, "agent", "acp"),
        ],
    )
    _insert(
        connection,
        order,
        "integration_activations",
        [
            make_activation(local_id, local_rev2_id, 2, True, "system", "cli"),
            make_activation(
                shared_id, shared_rev_ids[1], 2, True, "human", "slack", carol
            ),
        ],
    )
    _insert(
        connection,
        order,
        "integration_activations",
        [
            make_activation(
                local_id, local_rev1_id, 3, False, "virtual_developer", "api"
            ),
            make_activation(
                shared_id, shared_rev_ids[0], 3, False, "system", "break_glass"
            ),
        ],
    )

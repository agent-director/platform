"""Freeze workflow definitions for a run, and write and read runs and events.

All functions are synchronous on a SQLAlchemy ``Connection``. Async callers
(the worker and the API) invoke them through ``AsyncConnection.run_sync``.

``load_snapshot`` runs in a single ``REPEATABLE READ, READ ONLY`` transaction
so concurrent edits cannot produce a torn snapshot, and reads only the tables
and columns granted to ``platform_worker`` (no credentials, accounts or model
deployments).

Every ``UPDATE`` of ``runs`` sets ``updated_at = now()`` because the table has
no update-timestamp trigger. Every write to ``run_events`` validates each row
through ``validate_row`` before executing SQL and omits ``occurred_at`` so the
database clock fills it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Literal, cast

from pydantic import BaseModel, ConfigDict
from sqlalchemy import (
    Connection,
    and_,
    column,
    desc,
    func,
    or_,
    select,
    table,
    tuple_,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert

from agent_director_db.enums import RUN_STATUS
from agent_director_db.ids import make_id, prefix_for
from agent_director_db.models.bindings import (
    ProjectAgentBinding,
    ProjectBlockBinding,
    ProjectInstructionProfileBinding,
    ProjectIntegrationBinding,
    ProjectLogicalModelBinding,
    ProjectVariantBinding,
    ProjectWorkflowBinding,
    default_binding_name,
)
from agent_director_db.models.catalogue import (
    Agent,
    AgentInstructionProfile,
    AgentVariant,
    Block,
    BlockIntegrationRequirement,
    InstructionProfile,
    Integration,
    LogicalModel,
    Variant,
    Workflow,
    WorkflowEdge,
    WorkflowNode,
)
from agent_director_db.models.config_schemas import RowValidationError, validate_row
from agent_director_db.models.identity import Project
from agent_director_db.models.runs import Run, RunEvent
from agent_director_db.models.spec import Task
from contracts.conditions import ConditionError
from contracts.conditions import parse as parse_condition
from contracts.definitions import KindName
from contracts.run_events import (
    MAX_RUN_DEFINITIONS,
    RunDefinitionRef,
    RunError,
    RunErrorCode,
    RunErrorDefinition,
    RunEventRecord,
    RunEventType,
    RunFailedPayload,
    RunReferenceField,
    is_node_path,
    is_run_object_key,
    validate_event_payload,
)
from contracts.run_types import DECODING, RunRequest

__all__ = [
    "MAX_EVENT_LIST_LIMIT",
    "MAX_RUN_LIST_LIMIT",
    "MAX_SNAPSHOT_DEPTH",
    "MAX_SNAPSHOT_EDGES",
    "MAX_SNAPSHOT_STEPS",
    "OPEN_RUN_STATUSES",
    "TERMINAL_RUN_STATUSES",
    "Closed",
    "FrozenAgent",
    "FrozenBlock",
    "FrozenEdge",
    "FrozenInstructionProfile",
    "FrozenIntegrationBinding",
    "FrozenLogicalModel",
    "FrozenNode",
    "FrozenVariant",
    "FrozenWorkflow",
    "Refused",
    "RunCursor",
    "RunIdentity",
    "RunIdentityConflict",
    "RunNotRecordable",
    "RunPage",
    "RunRecord",
    "Snapshot",
    "StoredRunEvent",
    "Written",
    "append_events",
    "close_run",
    "ensure_run",
    "get_run",
    "interrupt_open_runs",
    "list_events",
    "list_runs",
    "load_snapshot",
]

MAX_SNAPSHOT_STEPS: Final = 500
MAX_SNAPSHOT_EDGES: Final = 2_000
MAX_SNAPSHOT_DEPTH: Final = 5
MAX_RUN_LIST_LIMIT: Final = 200
MAX_EVENT_LIST_LIMIT: Final = 1_000

TERMINAL_RUN_STATUSES: Final = frozenset({"succeeded", "failed", "cancelled"})
OPEN_RUN_STATUSES: Final = frozenset({"pending", "running", "paused"})
_VALID_RUN_STATUSES: Final = frozenset(RUN_STATUS.values)

# Lightweight table descriptors containing only the worker-writable columns, so
# SQLAlchemy does not inject ImportProvenance.origin's Python-side default into
# INSERT statements (platform_worker has no INSERT privilege on provenance columns).
_RUNS_INSERT_TABLE = table(
    "runs",
    column("id"),
    column("owner_id"),
    column("project_id"),
    column("task_id"),
    column("temporal_workflow_id"),
    column("temporal_run_id"),
    column("parent_run_id"),
    column("workflow_id"),
    column("workflow_version"),
    column("workflow_profile"),
)
_RUN_EVENTS_INSERT_TABLE = table(
    "run_events",
    column("id"),
    column("owner_id"),
    column("project_id"),
    column("run_id"),
    column("seq"),
    column("event_type"),
    column("node_key"),
    column("payload", JSONB(none_as_null=True)),
    column("payload_object_key"),
)


class _UnsetType:
    pass


_UNSET: Final = _UnsetType()


class RunNotRecordable(RuntimeError):
    """Raised when a run cannot be recorded because its project or workflow is missing."""


class RunIdentityConflict(RuntimeError):
    """Raised when an existing run row conflicts with the requested identity."""


# --- Frozen snapshot models ------------------------------------------------

_FROZEN_MODEL = ConfigDict(frozen=True, extra="forbid")


class FrozenEdge(BaseModel):
    """A directed edge in a frozen workflow, in evaluation order."""

    model_config = _FROZEN_MODEL

    id: str
    from_node_key: str
    to_node_key: str
    condition: str | None
    position: int


class FrozenNode(BaseModel):
    """A node in a frozen workflow."""

    model_config = _FROZEN_MODEL

    id: str
    node_key: str
    node_kind: str
    block_id: str | None
    child_workflow_id: str | None
    parameter_overrides: dict[str, Any]


class FrozenWorkflow(BaseModel):
    """A frozen workflow with its nodes and edges."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    nodes: tuple[FrozenNode, ...]
    edges: tuple[FrozenEdge, ...]


class FrozenIntegrationBinding(BaseModel):
    """A resolved integration requirement without credential or account identifiers."""

    model_config = _FROZEN_MODEL

    requirement_name: str
    binding_id: str
    binding_name: str
    access: str
    integration_id: str
    integration_slug: str
    integration_version: int
    integration_kind: str
    transport: dict[str, Any]
    provider: str | None
    config: dict[str, Any]


class FrozenBlock(BaseModel):
    """A frozen block definition."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    block_kind: str
    agent_id: str | None
    contract: dict[str, Any]
    workspace_mode: str | None
    command: tuple[str, ...] | None
    inline_script: str | None
    override_logical_model_id: str | None
    override_logical_model_slug: str | None
    override_instructions: str | None
    integration_bindings: tuple[FrozenIntegrationBinding, ...]


class FrozenInstructionProfile(BaseModel):
    """A frozen instruction profile attached to an agent."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    category: str
    body: str
    priority: int
    position: int


class FrozenVariant(BaseModel):
    """A frozen variant offered by an agent."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    prompt_prefix: str


class FrozenLogicalModel(BaseModel):
    """A frozen logical model (without upstream deployments or credentials)."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    cache_enabled: bool


class FrozenAgent(BaseModel):
    """A frozen agent with its logical model, profiles (priority, position) and variants."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    logical_model_id: str
    logical_model_slug: str
    default_tool_scope: dict[str, Any]
    instruction_profiles: tuple[FrozenInstructionProfile, ...]
    variants: tuple[FrozenVariant, ...]


class Snapshot(BaseModel):
    """A consistent, credential-free freeze of a workflow and all definitions it uses."""

    model_config = _FROZEN_MODEL

    kind: Literal["snapshot"] = "snapshot"
    project_id: str
    project_slug: str
    root_workflow_id: str
    workflows: dict[str, FrozenWorkflow]
    blocks: dict[str, FrozenBlock]
    agents: dict[str, FrozenAgent]
    logical_models: dict[str, FrozenLogicalModel]
    definitions: tuple[RunDefinitionRef, ...]


# --- Result and record types -----------------------------------------------


@dataclass(frozen=True)
class Refused:
    """A run could not start for a recordable reason."""

    __pydantic_config__ = DECODING

    error: RunError
    fields: tuple[RunReferenceField, ...] = ()
    kind: Literal["refused"] = "refused"


@dataclass(frozen=True)
class Written:
    """Events were appended (or already present) and the run row was updated."""

    __pydantic_config__ = DECODING

    inserted: int
    last_seq: int | None
    kind: Literal["written"] = "written"


@dataclass(frozen=True)
class Closed:
    """The run was already closed or missing, so nothing was written."""

    __pydantic_config__ = DECODING

    status: str | None = None
    kind: Literal["closed"] = "closed"


@dataclass(frozen=True)
class RunIdentity:
    """The immutable identity columns of a ``runs`` row."""

    run_id: str
    owner_id: str
    project_id: str
    temporal_workflow_id: str
    temporal_run_id: str
    workflow_id: str | None = None
    workflow_version: int | None = None
    workflow_profile: str | None = None
    task_id: str | None = None
    parent_run_id: str | None = None


@dataclass(frozen=True)
class RunRecord:
    """A stored ``runs`` row."""

    id: str
    owner_id: str
    project_id: str
    task_id: str | None
    temporal_workflow_id: str
    temporal_run_id: str
    parent_run_id: str | None
    workflow_id: str | None
    workflow_version: int | None
    workflow_profile: str | None
    status: str
    current_node_key: str | None
    state_object_key: str | None
    started_at: datetime
    ended_at: datetime | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True)
class StoredRunEvent:
    """A stored ``run_events`` row."""

    id: str
    owner_id: str
    project_id: str
    run_id: str
    seq: int
    event_type: str
    node_key: str | None
    payload: dict[str, Any]
    payload_object_key: str | None
    occurred_at: datetime


@dataclass(frozen=True)
class RunCursor:
    """Keyset pagination cursor for ``list_runs`` (``started_at DESC, id DESC``)."""

    started_at: datetime
    id: str


@dataclass(frozen=True)
class RunPage:
    """One page of ``list_runs`` results."""

    items: tuple[RunRecord, ...]
    next_cursor: RunCursor | None


# --- Snapshot helpers ------------------------------------------------------


def _load_bound_entities(
    connection: Connection,
    entity_cls: Any,
    binding_cls: Any,
    fk_col: str,
    owner_id: str,
    project_id: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return ``(bound_by_id, override_by_global_id)`` for one entity kind in one query."""
    table = entity_cls.__table__
    btable = binding_cls.__table__
    stmt = (
        select(table)
        .join(btable, btable.c[fk_col] == table.c.id)
        .where(
            btable.c.owner_id == owner_id,
            btable.c.project_id == project_id,
            table.c.owner_id == owner_id,
        )
    )
    bound_by_id: dict[str, Any] = {}
    override_by_global_id: dict[str, Any] = {}
    for row in connection.execute(stmt).mappings():
        bound_by_id[row["id"]] = row
        if row["overrides_id"] is not None:
            override_by_global_id[row["overrides_id"]] = row
    return bound_by_id, override_by_global_id


def _load_entities_by_ids(
    connection: Connection,
    entity_cls: Any,
    owner_id: str,
    ids: set[str],
    already_loaded: Mapping[str, Any],
) -> dict[str, Any]:
    """Fetch any rows in ``ids`` not already present in ``already_loaded``."""
    result: dict[str, Any] = {
        eid: already_loaded[eid] for eid in ids if eid in already_loaded
    }
    missing = sorted(ids - result.keys())
    if not missing:
        return result
    table = entity_cls.__table__
    stmt = select(table).where(table.c.owner_id == owner_id, table.c.id.in_(missing))
    for row in connection.execute(stmt).mappings():
        result[row["id"]] = row
    return result


def _resolve_definition(
    row: Mapping[Any, Any],
    kind: KindName,
    bound_by_id: Mapping[str, Any],
    override_by_global_id: Mapping[str, Any],
    unmet: list[RunErrorDefinition],
) -> Mapping[Any, Any]:
    """Apply project override / availability rules for one non-integration definition."""
    if row["is_global"]:
        override = override_by_global_id.get(row["id"])
        return override if override is not None else row
    if row["id"] not in bound_by_id:
        unmet.append(RunErrorDefinition(kind=kind, slug=row["slug"]))
    return row


def _dedup_error_defs(
    items: Sequence[RunErrorDefinition],
) -> tuple[RunErrorDefinition, ...]:
    seen: set[tuple[str, str]] = set()
    ordered: list[RunErrorDefinition] = []
    for item in sorted(items, key=lambda d: (d.kind, d.slug)):
        key = (item.kind, item.slug)
        if key not in seen:
            seen.add(key)
            ordered.append(item)
    return tuple(ordered)


def _definition_ref(kind: KindName, row: Mapping[Any, Any]) -> RunDefinitionRef:
    return RunDefinitionRef(
        kind=kind,
        slug=row["slug"],
        id=row["id"],
        version=row["version"],
    )


def _count_expanded(
    root_id: str,
    nodes_by_wf: Mapping[str, Sequence[Mapping[Any, Any]]],
    edges_by_wf: Mapping[str, Sequence[Mapping[Any, Any]]],
    resolved_child_by_node: Mapping[str, str],
) -> tuple[int, int, int] | RunErrorCode:
    """Bottom-up DP returning ``(max_depth, expanded_steps, expanded_edges)`` or error code.

    Counts totals from per-workflow counts without expanding the graph, so
    exponential fanout is refused in O(distinct workflows + distinct nodes).
    """
    memo: dict[str, tuple[int, int, int]] = {}
    visiting: set[str] = set()

    def _visit(wf_id: str) -> tuple[int, int, int] | RunErrorCode:
        cached = memo.get(wf_id)
        if cached is not None:
            return cached
        if wf_id in visiting:
            return RunErrorCode.too_deep
        visiting.add(wf_id)
        max_child_depth = 0
        total_steps = 0
        total_edges = len(edges_by_wf.get(wf_id, ()))
        if total_edges > MAX_SNAPSHOT_EDGES:
            visiting.remove(wf_id)
            return RunErrorCode.too_large
        for node in nodes_by_wf.get(wf_id, ()):
            if node["node_kind"] == "block":
                total_steps += 1
            else:
                child_id = resolved_child_by_node[node["id"]]
                child_res = _visit(child_id)
                if isinstance(child_res, RunErrorCode):
                    visiting.remove(wf_id)
                    return child_res
                c_depth, c_steps, c_edges = child_res
                max_child_depth = max(max_child_depth, c_depth)
                total_steps += max(1, c_steps)
                total_edges += c_edges
            if total_steps > MAX_SNAPSHOT_STEPS or total_edges > MAX_SNAPSHOT_EDGES:
                visiting.remove(wf_id)
                return RunErrorCode.too_large
        visiting.remove(wf_id)
        depth = 1 + max_child_depth
        if depth > MAX_SNAPSHOT_DEPTH:
            return RunErrorCode.too_deep
        ans = (depth, total_steps, total_edges)
        memo[wf_id] = ans
        return ans

    return _visit(root_id)


def _load_snapshot_in_tx(
    connection: Connection, request: RunRequest
) -> Snapshot | Refused:
    owner_id = request.owner_id
    project_id = request.project_id

    # 1. Project and root workflow must exist for this owner.
    proj_t = Project.__table__
    project = (
        connection.execute(
            select(proj_t.c.id, proj_t.c.slug, proj_t.c.state).where(
                proj_t.c.owner_id == owner_id, proj_t.c.id == project_id
            )
        )
        .mappings()
        .first()
    )
    if project is None:
        raise RunNotRecordable("project does not exist")

    wf_t = Workflow.__table__
    requested_wf = (
        connection.execute(
            select(wf_t).where(
                wf_t.c.owner_id == owner_id, wf_t.c.id == request.workflow_id
            )
        )
        .mappings()
        .first()
    )
    if requested_wf is None:
        raise RunNotRecordable("workflow does not exist")

    if project["state"] == "archived":
        return Refused(error=RunError(code=RunErrorCode.project_archived))

    # 2. Check task_id and parent_run_id references within the same project.
    invalid_fields: list[RunReferenceField] = []
    if request.task_id is not None:
        task_t = Task.__table__
        task_found = connection.execute(
            select(task_t.c.id).where(
                task_t.c.owner_id == owner_id,
                task_t.c.project_id == project_id,
                task_t.c.id == request.task_id,
            )
        ).first()
        if task_found is None:
            invalid_fields.append("task_id")

    if request.parent_run_id is not None:
        if request.parent_run_id == request.run_id:
            invalid_fields.append("parent_run_id")
        else:
            run_t = Run.__table__
            parent_found = connection.execute(
                select(run_t.c.id).where(
                    run_t.c.owner_id == owner_id,
                    run_t.c.project_id == project_id,
                    run_t.c.id == request.parent_run_id,
                )
            ).first()
            if parent_found is None:
                invalid_fields.append("parent_run_id")

    if invalid_fields:
        return Refused(
            error=RunError(code=RunErrorCode.invalid_reference),
            fields=tuple(invalid_fields),
        )

    # 3. Check requested workflow version.
    if requested_wf["version"] != request.workflow_version:
        return Refused(
            error=RunError(
                code=RunErrorCode.definition_changed,
                definitions=(
                    RunErrorDefinition(kind="workflows", slug=requested_wf["slug"]),
                ),
            )
        )

    unmet: list[RunErrorDefinition] = []

    # 4. Load workflow bindings and resolve root workflow.
    wf_bound, wf_override = _load_bound_entities(
        connection,
        Workflow,
        ProjectWorkflowBinding,
        "workflow_id",
        owner_id,
        project_id,
    )
    root_wf = _resolve_definition(
        requested_wf, "workflows", wf_bound, wf_override, unmet
    )

    # 5. BFS up to MAX_SNAPSHOT_DEPTH levels to load all reachable workflows, nodes, edges.
    loaded_wfs: dict[str, Mapping[Any, Any]] = {root_wf["id"]: root_wf}
    nodes_by_wf: dict[str, list[Mapping[Any, Any]]] = {}
    edges_by_wf: dict[str, list[Mapping[Any, Any]]] = {}
    resolved_child_by_node: dict[str, str] = {}
    frontier: set[str] = {root_wf["id"]}

    node_t = WorkflowNode.__table__
    edge_t = WorkflowEdge.__table__

    for level in range(1, MAX_SNAPSHOT_DEPTH + 1):
        if not frontier:
            break
        wf_ids = sorted(frontier)
        for wf_id in wf_ids:
            nodes_by_wf.setdefault(wf_id, [])
            edges_by_wf.setdefault(wf_id, [])

        node_rows = (
            connection.execute(
                select(node_t)
                .where(
                    node_t.c.owner_id == owner_id,
                    node_t.c.workflow_id.in_(wf_ids),
                )
                .order_by(node_t.c.workflow_id, node_t.c.node_key)
            )
            .mappings()
            .all()
        )
        child_wf_ids: set[str] = set()
        for nrow in node_rows:
            entry = dict(nrow)
            nodes_by_wf[entry["workflow_id"]].append(entry)
            if entry["node_kind"] == "workflow" and entry["child_workflow_id"]:
                child_wf_ids.add(entry["child_workflow_id"])

        edge_rows = (
            connection.execute(
                select(edge_t)
                .where(
                    edge_t.c.owner_id == owner_id,
                    edge_t.c.workflow_id.in_(wf_ids),
                )
                .order_by(
                    edge_t.c.workflow_id, edge_t.c.from_node_id, edge_t.c.position
                )
            )
            .mappings()
            .all()
        )
        for erow in edge_rows:
            entry = dict(erow)
            cond = entry["condition"]
            if cond is not None:
                try:
                    parse_condition(cond)
                except ConditionError:
                    bad_wf = loaded_wfs[entry["workflow_id"]]
                    return Refused(
                        error=RunError(
                            code=RunErrorCode.engine_error,
                            definitions=(
                                RunErrorDefinition(
                                    kind="workflows", slug=bad_wf["slug"]
                                ),
                            ),
                        )
                    )
            edges_by_wf[entry["workflow_id"]].append(entry)

        if not child_wf_ids:
            break

        if level == MAX_SNAPSHOT_DEPTH:
            return Refused(error=RunError(code=RunErrorCode.too_deep))

        raw_children = _load_entities_by_ids(
            connection, Workflow, owner_id, child_wf_ids, wf_bound
        )
        next_frontier: set[str] = set()
        resolved_map: dict[str, Mapping[Any, Any]] = {}
        for cid in sorted(child_wf_ids):
            crow = raw_children[cid]
            resolved = _resolve_definition(
                crow, "workflows", wf_bound, wf_override, unmet
            )
            resolved_map[cid] = resolved
            rid = resolved["id"]
            if rid not in loaded_wfs:
                loaded_wfs[rid] = resolved
                next_frontier.add(rid)

        for wf_id in wf_ids:
            for n in nodes_by_wf[wf_id]:
                if n["node_kind"] == "workflow" and n["child_workflow_id"]:
                    resolved_child_by_node[n["id"]] = resolved_map[
                        n["child_workflow_id"]
                    ]["id"]

        frontier = next_frontier

    # 6. Bottom-up DP count before expanding or loading further definitions.
    counts = _count_expanded(
        root_wf["id"], nodes_by_wf, edges_by_wf, resolved_child_by_node
    )
    if isinstance(counts, RunErrorCode):
        return Refused(error=RunError(code=counts))

    # 7. Load blocks in one batch + project bindings/overrides.
    raw_block_ids = {
        n["block_id"]
        for nodes in nodes_by_wf.values()
        for n in nodes
        if n["node_kind"] == "block" and n["block_id"] is not None
    }
    block_bound, block_override = _load_bound_entities(
        connection, Block, ProjectBlockBinding, "block_id", owner_id, project_id
    )
    raw_blocks = _load_entities_by_ids(
        connection, Block, owner_id, raw_block_ids, block_bound
    )
    resolved_blocks_by_orig_id: dict[str, Mapping[Any, Any]] = {}
    resolved_blocks: dict[str, Mapping[Any, Any]] = {}
    for bid in sorted(raw_block_ids):
        resolved = _resolve_definition(
            raw_blocks[bid], "blocks", block_bound, block_override, unmet
        )
        resolved_blocks_by_orig_id[bid] = resolved
        resolved_blocks[resolved["id"]] = resolved

    # 8. Load agents in one batch + project bindings/overrides.
    raw_agent_ids = {
        b["agent_id"] for b in resolved_blocks.values() if b["agent_id"] is not None
    }
    agent_bound, agent_override = _load_bound_entities(
        connection, Agent, ProjectAgentBinding, "agent_id", owner_id, project_id
    )
    raw_agents = _load_entities_by_ids(
        connection, Agent, owner_id, raw_agent_ids, agent_bound
    )
    resolved_agents_by_orig_id: dict[str, Mapping[Any, Any]] = {}
    resolved_agents: dict[str, Mapping[Any, Any]] = {}
    for aid in sorted(raw_agent_ids):
        resolved = _resolve_definition(
            raw_agents[aid], "agents", agent_bound, agent_override, unmet
        )
        resolved_agents_by_orig_id[aid] = resolved
        resolved_agents[resolved["id"]] = resolved

    # 9. Load agent_instruction_profiles (priority, position) and agent_variants.
    resolved_agent_ids = sorted(resolved_agents.keys())
    aip_by_agent: dict[str, list[Mapping[Any, Any]]] = {
        aid: [] for aid in resolved_agent_ids
    }
    av_by_agent: dict[str, list[str]] = {aid: [] for aid in resolved_agent_ids}
    raw_profile_ids: set[str] = set()
    raw_variant_ids: set[str] = set()
    if resolved_agent_ids:
        aip_t = AgentInstructionProfile.__table__
        for row in (
            connection.execute(
                select(aip_t)
                .where(
                    aip_t.c.owner_id == owner_id,
                    aip_t.c.agent_id.in_(resolved_agent_ids),
                )
                .order_by(aip_t.c.agent_id, aip_t.c.priority, aip_t.c.position)
            )
            .mappings()
            .all()
        ):
            aip_by_agent[row["agent_id"]].append(row)
            raw_profile_ids.add(row["instruction_profile_id"])

        av_t = AgentVariant.__table__
        for row in (
            connection.execute(
                select(av_t)
                .where(
                    av_t.c.owner_id == owner_id,
                    av_t.c.agent_id.in_(resolved_agent_ids),
                )
                .order_by(av_t.c.agent_id, av_t.c.variant_id)
            )
            .mappings()
            .all()
        ):
            av_by_agent[row["agent_id"]].append(row["variant_id"])
            raw_variant_ids.add(row["variant_id"])

    # 10. Load logical models, instruction profiles, and variants in one batch each.
    raw_model_ids = {a["logical_model_id"] for a in resolved_agents.values()} | {
        b["override_logical_model_id"]
        for b in resolved_blocks.values()
        if b["override_logical_model_id"] is not None
    }
    model_bound, model_override = _load_bound_entities(
        connection,
        LogicalModel,
        ProjectLogicalModelBinding,
        "logical_model_id",
        owner_id,
        project_id,
    )
    raw_models = _load_entities_by_ids(
        connection, LogicalModel, owner_id, raw_model_ids, model_bound
    )
    resolved_models_by_orig_id: dict[str, Mapping[Any, Any]] = {}
    resolved_models: dict[str, Mapping[Any, Any]] = {}
    for mid in sorted(raw_model_ids):
        resolved = _resolve_definition(
            raw_models[mid], "logical_models", model_bound, model_override, unmet
        )
        resolved_models_by_orig_id[mid] = resolved
        resolved_models[resolved["id"]] = resolved

    profile_bound, profile_override = _load_bound_entities(
        connection,
        InstructionProfile,
        ProjectInstructionProfileBinding,
        "instruction_profile_id",
        owner_id,
        project_id,
    )
    raw_profiles = _load_entities_by_ids(
        connection, InstructionProfile, owner_id, raw_profile_ids, profile_bound
    )
    resolved_profiles_by_orig_id: dict[str, Mapping[Any, Any]] = {}
    resolved_profiles: dict[str, Mapping[Any, Any]] = {}
    for pid in sorted(raw_profile_ids):
        resolved = _resolve_definition(
            raw_profiles[pid],
            "instruction_profiles",
            profile_bound,
            profile_override,
            unmet,
        )
        resolved_profiles_by_orig_id[pid] = resolved
        resolved_profiles[resolved["id"]] = resolved

    variant_bound, variant_override = _load_bound_entities(
        connection,
        Variant,
        ProjectVariantBinding,
        "variant_id",
        owner_id,
        project_id,
    )
    raw_variants = _load_entities_by_ids(
        connection, Variant, owner_id, raw_variant_ids, variant_bound
    )
    resolved_variants_by_orig_id: dict[str, Mapping[Any, Any]] = {}
    resolved_variants: dict[str, Mapping[Any, Any]] = {}
    for vid in sorted(raw_variant_ids):
        resolved = _resolve_definition(
            raw_variants[vid], "variants", variant_bound, variant_override, unmet
        )
        resolved_variants_by_orig_id[vid] = resolved
        resolved_variants[resolved["id"]] = resolved

    # 11. Load block integration requirements and project integration bindings
    #     (ONLY worker-readable columns; never credential_id or account_id).
    resolved_block_ids = sorted(resolved_blocks.keys())
    reqs_by_block: dict[str, list[Mapping[Any, Any]]] = {
        bid: [] for bid in resolved_block_ids
    }
    req_integration_ids: set[str] = set()
    if resolved_block_ids:
        bir_t = BlockIntegrationRequirement.__table__
        for row in (
            connection.execute(
                select(bir_t)
                .where(
                    bir_t.c.owner_id == owner_id,
                    bir_t.c.block_id.in_(resolved_block_ids),
                )
                .order_by(bir_t.c.block_id, bir_t.c.name)
            )
            .mappings()
            .all()
        ):
            reqs_by_block[row["block_id"]].append(row)
            req_integration_ids.add(row["integration_id"])

    pib_t = ProjectIntegrationBinding.__table__
    integ_t = Integration.__table__
    # Explicit column projection matching WORKER_TABLES for project_integration_bindings.
    project_integ_bindings: list[Mapping[Any, Any]] = []
    bindings_by_name: dict[str, Mapping[Any, Any]] = {}
    bound_override_targets: set[str] = set()
    integrations_by_id: dict[str, Mapping[Any, Any]] = {}

    if req_integration_ids:
        binding_rows = (
            connection.execute(
                select(
                    pib_t.c.id,
                    pib_t.c.owner_id,
                    pib_t.c.project_id,
                    pib_t.c.integration_id,
                    pib_t.c.name,
                    pib_t.c.access,
                    pib_t.c.credential_set,
                    pib_t.c.config,
                    pib_t.c.version,
                ).where(
                    pib_t.c.owner_id == owner_id,
                    pib_t.c.project_id == project_id,
                )
            )
            .mappings()
            .all()
        )
        project_integ_bindings = list(binding_rows)
        for brow in project_integ_bindings:
            bindings_by_name[brow["name"]] = brow

        all_integ_ids = set(req_integration_ids) | {
            brow["integration_id"] for brow in project_integ_bindings
        }
        for irow in (
            connection.execute(
                select(integ_t).where(
                    integ_t.c.owner_id == owner_id,
                    integ_t.c.id.in_(sorted(all_integ_ids)),
                )
            )
            .mappings()
            .all()
        ):
            integrations_by_id[irow["id"]] = irow

        # Load any global integrations overridden by a required integration
        # (needed for default_binding_name(slug, overridden_slug)).
        overridden_ids = {
            integrations_by_id[iid]["overrides_id"]
            for iid in req_integration_ids
            if integrations_by_id[iid]["overrides_id"] is not None
            and integrations_by_id[iid]["overrides_id"] not in integrations_by_id
        }
        if overridden_ids:
            for irow in (
                connection.execute(
                    select(integ_t).where(
                        integ_t.c.owner_id == owner_id,
                        integ_t.c.id.in_(sorted(overridden_ids)),
                    )
                )
                .mappings()
                .all()
            ):
                integrations_by_id[irow["id"]] = irow

        for brow in project_integ_bindings:
            bound_integ = integrations_by_id[brow["integration_id"]]
            if bound_integ["overrides_id"] is not None:
                bound_override_targets.add(bound_integ["overrides_id"])

    resolved_bindings_by_block: dict[str, list[FrozenIntegrationBinding]] = {
        bid: [] for bid in resolved_block_ids
    }
    used_integrations: dict[str, Mapping[Any, Any]] = {}

    for bid in resolved_block_ids:
        for req in reqs_by_block[bid]:
            req_integ = integrations_by_id[req["integration_id"]]
            overridden_slug = (
                integrations_by_id[req_integ["overrides_id"]]["slug"]
                if req_integ["overrides_id"] is not None
                else None
            )
            # Rule (1): exact name, or (only when name == tool's own slug) default_binding_name.
            binding = bindings_by_name.get(req["name"])
            if binding is None and req["name"] == req_integ["slug"]:
                fallback = default_binding_name(req_integ["slug"], overridden_slug)
                if fallback != req["name"]:
                    binding = bindings_by_name.get(fallback)
            if binding is None:
                unmet.append(
                    RunErrorDefinition(kind="integrations", slug=req_integ["slug"])
                )
                continue

            bound_integ = integrations_by_id[binding["integration_id"]]
            # Rule (2): bound integration must be the required one or an override of it.
            if (
                bound_integ["id"] != req_integ["id"]
                and bound_integ["overrides_id"] != req_integ["id"]
            ):
                unmet.append(
                    RunErrorDefinition(kind="integrations", slug=req_integ["slug"])
                )
                continue

            # Rule (3): if it binds a global and the project also binds an override of
            # that global, refuse as ambiguous (the override does not win).
            if bound_integ["is_global"] and bound_integ["id"] in bound_override_targets:
                unmet.append(
                    RunErrorDefinition(kind="integrations", slug=req_integ["slug"])
                )
                continue

            # Rule (4): binding access must cover requirement access.
            if req["access"] == "change" and binding["access"] != "change":
                unmet.append(
                    RunErrorDefinition(kind="integrations", slug=req_integ["slug"])
                )
                continue

            # Rule (5): a tool with a provider needs a binding with an account and a
            # credential (reflected by credential_set; the DB trigger enforces account).
            if bound_integ["provider"] is not None and not binding["credential_set"]:
                unmet.append(
                    RunErrorDefinition(kind="integrations", slug=req_integ["slug"])
                )
                continue

            used_integrations[bound_integ["id"]] = bound_integ
            resolved_bindings_by_block[bid].append(
                FrozenIntegrationBinding(
                    requirement_name=req["name"],
                    binding_id=binding["id"],
                    binding_name=binding["name"],
                    access=binding["access"],
                    integration_id=bound_integ["id"],
                    integration_slug=bound_integ["slug"],
                    integration_version=bound_integ["version"],
                    integration_kind=bound_integ["kind"],
                    transport=dict(bound_integ["transport"]),
                    provider=bound_integ["provider"],
                    config=dict(binding["config"]),
                )
            )

    if unmet:
        return Refused(
            error=RunError(
                code=RunErrorCode.not_bound,
                definitions=_dedup_error_defs(unmet),
            )
        )

    # 12. Collect distinct definitions and enforce MAX_RUN_DEFINITIONS.
    all_defs: list[RunDefinitionRef] = []
    for row in loaded_wfs.values():
        all_defs.append(_definition_ref("workflows", row))
    for row in resolved_blocks.values():
        all_defs.append(_definition_ref("blocks", row))
    for row in resolved_agents.values():
        all_defs.append(_definition_ref("agents", row))
    for row in resolved_models.values():
        all_defs.append(_definition_ref("logical_models", row))
    for row in resolved_profiles.values():
        all_defs.append(_definition_ref("instruction_profiles", row))
    for row in resolved_variants.values():
        all_defs.append(_definition_ref("variants", row))
    for row in used_integrations.values():
        all_defs.append(_definition_ref("integrations", row))

    if len(all_defs) > MAX_RUN_DEFINITIONS:
        return Refused(error=RunError(code=RunErrorCode.too_large))

    definitions = tuple(sorted(all_defs, key=lambda d: (d.kind, d.slug, d.id)))

    # 13. Build the frozen Snapshot models.
    frozen_workflows: dict[str, FrozenWorkflow] = {}
    for wf_id, wrow in loaded_wfs.items():
        node_key_by_id = {n["id"]: n["node_key"] for n in nodes_by_wf[wf_id]}
        frozen_nodes = tuple(
            FrozenNode(
                id=n["id"],
                node_key=n["node_key"],
                node_kind=n["node_kind"],
                block_id=(
                    resolved_blocks_by_orig_id[n["block_id"]]["id"]
                    if n["node_kind"] == "block" and n["block_id"] is not None
                    else None
                ),
                child_workflow_id=(
                    resolved_child_by_node[n["id"]]
                    if n["node_kind"] == "workflow"
                    else None
                ),
                parameter_overrides=dict(n["parameter_overrides"]),
            )
            for n in nodes_by_wf[wf_id]
        )
        frozen_edges = tuple(
            FrozenEdge(
                id=e["id"],
                from_node_key=node_key_by_id[e["from_node_id"]],
                to_node_key=node_key_by_id[e["to_node_id"]],
                condition=e["condition"],
                position=e["position"],
            )
            for e in edges_by_wf[wf_id]
        )
        frozen_workflows[wf_id] = FrozenWorkflow(
            id=wrow["id"],
            slug=wrow["slug"],
            name=wrow["name"],
            version=wrow["version"],
            nodes=frozen_nodes,
            edges=frozen_edges,
        )

    frozen_models = {
        mid: FrozenLogicalModel(
            id=mrow["id"],
            slug=mrow["slug"],
            name=mrow["name"],
            version=mrow["version"],
            cache_enabled=mrow["cache_enabled"],
        )
        for mid, mrow in resolved_models.items()
    }

    frozen_agents: dict[str, FrozenAgent] = {}
    for aid, arow in resolved_agents.items():
        model_row = resolved_models_by_orig_id[arow["logical_model_id"]]
        profiles = tuple(
            FrozenInstructionProfile(
                id=resolved_profiles_by_orig_id[link["instruction_profile_id"]]["id"],
                slug=resolved_profiles_by_orig_id[link["instruction_profile_id"]][
                    "slug"
                ],
                name=resolved_profiles_by_orig_id[link["instruction_profile_id"]][
                    "name"
                ],
                version=resolved_profiles_by_orig_id[link["instruction_profile_id"]][
                    "version"
                ],
                category=resolved_profiles_by_orig_id[link["instruction_profile_id"]][
                    "category"
                ],
                body=resolved_profiles_by_orig_id[link["instruction_profile_id"]][
                    "body"
                ],
                priority=link["priority"],
                position=link["position"],
            )
            for link in aip_by_agent[aid]
        )
        variants = tuple(
            FrozenVariant(
                id=resolved_variants_by_orig_id[vid]["id"],
                slug=resolved_variants_by_orig_id[vid]["slug"],
                name=resolved_variants_by_orig_id[vid]["name"],
                version=resolved_variants_by_orig_id[vid]["version"],
                prompt_prefix=resolved_variants_by_orig_id[vid]["prompt_prefix"],
            )
            for vid in av_by_agent[aid]
        )
        frozen_agents[aid] = FrozenAgent(
            id=arow["id"],
            slug=arow["slug"],
            name=arow["name"],
            version=arow["version"],
            logical_model_id=model_row["id"],
            logical_model_slug=model_row["slug"],
            default_tool_scope=dict(arow["default_tool_scope"]),
            instruction_profiles=profiles,
            variants=variants,
        )

    frozen_blocks: dict[str, FrozenBlock] = {}
    for bid, brow in resolved_blocks.items():
        override_model = (
            resolved_models_by_orig_id[brow["override_logical_model_id"]]
            if brow["override_logical_model_id"] is not None
            else None
        )
        frozen_blocks[bid] = FrozenBlock(
            id=brow["id"],
            slug=brow["slug"],
            name=brow["name"],
            version=brow["version"],
            block_kind=brow["block_kind"],
            agent_id=(
                resolved_agents_by_orig_id[brow["agent_id"]]["id"]
                if brow["agent_id"] is not None
                else None
            ),
            contract=dict(brow["contract"]),
            workspace_mode=brow["workspace_mode"],
            command=tuple(brow["command"]) if brow["command"] is not None else None,
            inline_script=brow["inline_script"],
            override_logical_model_id=(
                override_model["id"] if override_model is not None else None
            ),
            override_logical_model_slug=(
                override_model["slug"] if override_model is not None else None
            ),
            override_instructions=brow["override_instructions"],
            integration_bindings=tuple(resolved_bindings_by_block[bid]),
        )

    return Snapshot(
        project_id=project["id"],
        project_slug=project["slug"],
        root_workflow_id=root_wf["id"],
        workflows=frozen_workflows,
        blocks=frozen_blocks,
        agents=frozen_agents,
        logical_models=frozen_models,
        definitions=definitions,
    )


def load_snapshot(connection: Connection, request: RunRequest) -> Snapshot | Refused:
    """Freeze a workflow and all definitions it uses in one REPEATABLE READ READ ONLY transaction.

    Raises ``RunNotRecordable`` when the project or workflow does not exist for
    ``request.owner_id``, and ``RuntimeError`` if ``connection`` already has an
    open transaction.
    """
    if connection.in_transaction():
        raise RuntimeError(
            "load_snapshot must own its REPEATABLE READ READ ONLY transaction"
        )
    isolated = connection.execution_options(
        isolation_level="REPEATABLE READ", postgresql_readonly=True
    )
    with isolated.begin():
        return _load_snapshot_in_tx(isolated, request)


# --- Write runs and events -------------------------------------------------


def _row_to_run_record(row: Mapping[Any, Any]) -> RunRecord:
    return RunRecord(
        id=row["id"],
        owner_id=row["owner_id"],
        project_id=row["project_id"],
        task_id=row["task_id"],
        temporal_workflow_id=row["temporal_workflow_id"],
        temporal_run_id=row["temporal_run_id"],
        parent_run_id=row["parent_run_id"],
        workflow_id=row["workflow_id"],
        workflow_version=row["workflow_version"],
        workflow_profile=row["workflow_profile"],
        status=row["status"],
        current_node_key=row["current_node_key"],
        state_object_key=row["state_object_key"],
        started_at=row["started_at"],
        ended_at=row["ended_at"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _row_to_stored_event(row: Mapping[Any, Any]) -> StoredRunEvent:
    return StoredRunEvent(
        id=row["id"],
        owner_id=row["owner_id"],
        project_id=row["project_id"],
        run_id=row["run_id"],
        seq=row["seq"],
        event_type=row["event_type"],
        node_key=row["node_key"],
        payload=dict(row["payload"]),
        payload_object_key=row["payload_object_key"],
        occurred_at=row["occurred_at"],
    )


def ensure_run(connection: Connection, identity: RunIdentity) -> RunRecord:
    """Idempotently create a ``runs`` row, raising ``RunIdentityConflict`` on mismatch.

    Uses ``ON CONFLICT DO NOTHING`` without a target because ``runs`` has four
    unique constraints that concurrent writers can collide on, then reads the
    row back and checks every identity column.
    """
    runs_t = Run.__table__
    stmt = (
        pg_insert(_RUNS_INSERT_TABLE)
        .values(
            id=identity.run_id,
            owner_id=identity.owner_id,
            project_id=identity.project_id,
            task_id=identity.task_id,
            temporal_workflow_id=identity.temporal_workflow_id,
            temporal_run_id=identity.temporal_run_id,
            parent_run_id=identity.parent_run_id,
            workflow_id=identity.workflow_id,
            workflow_version=identity.workflow_version,
            workflow_profile=identity.workflow_profile,
        )
        .on_conflict_do_nothing()
    )
    connection.execute(stmt)

    found = (
        connection.execute(
            select(runs_t).where(
                or_(
                    runs_t.c.id == identity.run_id,
                    and_(
                        runs_t.c.temporal_workflow_id == identity.temporal_workflow_id,
                        runs_t.c.temporal_run_id == identity.temporal_run_id,
                    ),
                )
            )
        )
        .mappings()
        .all()
    )
    if len(found) != 1:
        raise RunIdentityConflict("existing run row conflicts with requested identity")
    row = found[0]
    if (
        row["id"] != identity.run_id
        or row["owner_id"] != identity.owner_id
        or row["project_id"] != identity.project_id
        or row["task_id"] != identity.task_id
        or row["temporal_workflow_id"] != identity.temporal_workflow_id
        or row["temporal_run_id"] != identity.temporal_run_id
        or row["parent_run_id"] != identity.parent_run_id
        or row["workflow_id"] != identity.workflow_id
        or row["workflow_version"] != identity.workflow_version
        or row["workflow_profile"] != identity.workflow_profile
    ):
        raise RunIdentityConflict("existing run row has a different identity")
    return _row_to_run_record(row)


def _prepare_event_payload(event: RunEventRecord, run_id: str) -> dict[str, Any]:
    """Validate an event through ``validate_row`` before any SQL executes."""
    # Re-validate from dumped form so even a model_construct RunEventRecord or
    # payload cannot bypass RUN_EVENT_PAYLOADS.
    raw_type = event.event_type
    try:
        event_type = RunEventType(raw_type)
    except ValueError:
        raise RowValidationError(
            "event_type", "", "the value fails the run event type rule"
        ) from None
    raw_payload: dict[str, Any]
    if isinstance(event.payload, BaseModel):
        raw_payload = event.payload.model_dump(mode="python", warnings=False)
        for key, value in event.payload.__dict__.items():
            if key not in raw_payload:
                raw_payload[key] = value
        if event.payload.model_extra:
            for key, value in event.payload.model_extra.items():
                if key not in raw_payload:
                    raw_payload[key] = value
    elif isinstance(event.payload, Mapping):
        raw_payload = dict(event.payload)
    else:
        raise RowValidationError("payload", "", "the value is not JSON data")

    checked = validate_row(
        RunEvent,
        {
            "run_id": run_id,
            "event_type": event_type.value,
            "node_key": event.node_key,
            "payload": raw_payload,
            "payload_object_key": event.payload_object_key,
        },
    )
    return cast("dict[str, Any]", checked["payload"])


def append_events(
    connection: Connection,
    run_id: str,
    events: Sequence[RunEventRecord],
    *,
    status: str | None = None,
    current_node_key: str | None | _UnsetType = _UNSET,
    state_object_key: str | None | _UnsetType = _UNSET,
) -> Written | Closed:
    """Lock the run row, append validated events idempotently, and update the run.

    Returns ``Closed`` without writing anything if the run row does not exist or
    is already in a terminal status. Never sends ``occurred_at`` (the database
    clock fills it). Always sets ``runs.updated_at = now()`` and clears
    ``current_node_key`` when setting a terminal status.
    """
    if status is not None and status not in _VALID_RUN_STATUSES:
        raise ValueError(f"invalid run status: {status!r}")
    if (
        not isinstance(current_node_key, _UnsetType)
        and current_node_key is not None
        and not is_node_path(current_node_key)
    ):
        raise ValueError("current_node_key must be a valid node path")
    if (
        not isinstance(state_object_key, _UnsetType)
        and state_object_key is not None
        and not is_run_object_key(state_object_key, run_id)
    ):
        raise ValueError("state_object_key must be a valid object key for this run")

    # Validate every event before taking any lock or executing SQL.
    validated_events: list[tuple[RunEventRecord, dict[str, Any]]] = []
    for event in events:
        if (
            not isinstance(event.seq, int)
            or isinstance(event.seq, bool)
            or event.seq < 1
        ):
            raise ValueError("event seq must be a positive integer")
        payload = _prepare_event_payload(event, run_id)
        validated_events.append((event, payload))

    runs_t = Run.__table__

    run_row = (
        connection.execute(
            select(
                runs_t.c.id,
                runs_t.c.owner_id,
                runs_t.c.project_id,
                runs_t.c.status,
            )
            .where(runs_t.c.id == run_id)
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if run_row is None:
        return Closed(status=None)
    if run_row["status"] in TERMINAL_RUN_STATUSES:
        return Closed(status=run_row["status"])

    inserted = 0
    last_seq: int | None = None
    event_prefix = prefix_for("run_events")
    for event, payload in validated_events:
        res = connection.execute(
            pg_insert(_RUN_EVENTS_INSERT_TABLE)
            .values(
                id=make_id(event_prefix),
                owner_id=run_row["owner_id"],
                project_id=run_row["project_id"],
                run_id=run_row["id"],
                seq=event.seq,
                event_type=str(event.event_type),
                node_key=event.node_key,
                payload=payload,
                payload_object_key=event.payload_object_key,
            )
            .on_conflict_do_nothing(index_elements=["run_id", "seq"])
            .returning(_RUN_EVENTS_INSERT_TABLE.c.seq)
        )
        if res.first() is not None:
            inserted += 1
        last_seq = event.seq if last_seq is None else max(last_seq, event.seq)

    updates: dict[str, Any] = {"updated_at": func.now()}
    if status is not None:
        updates["status"] = status
        if status in TERMINAL_RUN_STATUSES:
            updates["ended_at"] = func.now()
            updates["current_node_key"] = None
    if not isinstance(current_node_key, _UnsetType) and (
        status is None or status not in TERMINAL_RUN_STATUSES
    ):
        updates["current_node_key"] = current_node_key
    if not isinstance(state_object_key, _UnsetType):
        updates["state_object_key"] = state_object_key

    connection.execute(update(Run).where(Run.id == run_id).values(**updates))
    return Written(inserted=inserted, last_seq=last_seq)


def _close_locked_run(
    connection: Connection,
    run_id: str,
    owner_id: str,
    project_id: str,
    code: RunErrorCode,
) -> None:
    events_t = RunEvent.__table__
    max_seq = connection.execute(
        select(func.coalesce(func.max(events_t.c.seq), 0)).where(
            events_t.c.run_id == run_id
        )
    ).scalar_one()
    next_seq = int(max_seq) + 1

    payload_model = validate_event_payload(
        RunEventType.run_failed,
        RunFailedPayload(error=RunError(code=code)),
    )
    checked = validate_row(
        RunEvent,
        {
            "run_id": run_id,
            "event_type": RunEventType.run_failed.value,
            "node_key": None,
            "payload": payload_model.model_dump(mode="json", exclude_none=True),
            "payload_object_key": None,
        },
    )

    connection.execute(
        pg_insert(_RUN_EVENTS_INSERT_TABLE).values(
            id=make_id(prefix_for("run_events")),
            owner_id=owner_id,
            project_id=project_id,
            run_id=run_id,
            seq=next_seq,
            event_type=RunEventType.run_failed.value,
            node_key=None,
            payload=checked["payload"],
            payload_object_key=None,
        )
    )
    connection.execute(
        update(Run)
        .where(Run.id == run_id)
        .values(
            status="failed",
            ended_at=func.now(),
            current_node_key=None,
            updated_at=func.now(),
        )
    )


def close_run(connection: Connection, run_id: str, *, code: RunErrorCode) -> bool:
    """Lock ``run_id`` and close it as failed with ``code`` if still open.

    Appends one ``run.failed`` event at ``max(seq) + 1``. Returns ``True`` if
    the run was closed, ``False`` if it was missing or already closed.
    """
    runs_t = Run.__table__
    row = (
        connection.execute(
            select(
                runs_t.c.id,
                runs_t.c.owner_id,
                runs_t.c.project_id,
                runs_t.c.status,
            )
            .where(runs_t.c.id == run_id)
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if row is None or row["status"] in TERMINAL_RUN_STATUSES:
        return False
    _close_locked_run(connection, row["id"], row["owner_id"], row["project_id"], code)
    return True


def interrupt_open_runs(connection: Connection) -> int:
    """Close every open run as failed with ``RunErrorCode.interrupted``."""
    runs_t = Run.__table__
    open_rows = (
        connection.execute(
            select(runs_t.c.id, runs_t.c.owner_id, runs_t.c.project_id)
            .where(runs_t.c.status.notin_(sorted(TERMINAL_RUN_STATUSES)))
            .order_by(runs_t.c.id)
            .with_for_update()
        )
        .mappings()
        .all()
    )
    for row in open_rows:
        _close_locked_run(
            connection,
            row["id"],
            row["owner_id"],
            row["project_id"],
            RunErrorCode.interrupted,
        )
    return len(open_rows)


# --- Read runs and events --------------------------------------------------


def get_run(connection: Connection, project_id: str, run_id: str) -> RunRecord | None:
    """Return one run belonging to ``project_id``, or ``None`` if not found."""
    runs_t = Run.__table__
    row = (
        connection.execute(
            select(runs_t).where(
                runs_t.c.project_id == project_id,
                runs_t.c.id == run_id,
            )
        )
        .mappings()
        .first()
    )
    return _row_to_run_record(row) if row is not None else None


def list_runs(
    connection: Connection,
    project_id: str,
    *,
    status: str | None = None,
    cursor: RunCursor | None = None,
    limit: int = 50,
) -> RunPage:
    """List runs of ``project_id`` ordered by ``(started_at, id)`` descending."""
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not (1 <= limit <= MAX_RUN_LIST_LIMIT)
    ):
        raise ValueError(f"limit must be between 1 and {MAX_RUN_LIST_LIMIT}")
    if status is not None and status not in _VALID_RUN_STATUSES:
        raise ValueError(f"invalid run status: {status!r}")

    runs_t = Run.__table__
    predicates = [runs_t.c.project_id == project_id]
    if status is not None:
        predicates.append(runs_t.c.status == status)
    if cursor is not None:
        predicates.append(
            tuple_(runs_t.c.started_at, runs_t.c.id)
            < tuple_(cursor.started_at, cursor.id)
        )

    rows = (
        connection.execute(
            select(runs_t)
            .where(*predicates)
            .order_by(desc(runs_t.c.started_at), desc(runs_t.c.id))
            .limit(limit + 1)
        )
        .mappings()
        .all()
    )
    has_more = len(rows) > limit
    page_rows = rows[:limit]
    items = tuple(_row_to_run_record(r) for r in page_rows)
    next_cursor = (
        RunCursor(started_at=items[-1].started_at, id=items[-1].id)
        if has_more and items
        else None
    )
    return RunPage(items=items, next_cursor=next_cursor)


def list_events(
    connection: Connection,
    project_id: str,
    run_id: str,
    *,
    after_seq: int = 0,
    limit: int = 100,
) -> tuple[StoredRunEvent, ...]:
    """List events of ``run_id`` in ``project_id`` with ``seq > after_seq`` in order."""
    if not isinstance(after_seq, int) or isinstance(after_seq, bool) or after_seq < 0:
        raise ValueError("after_seq must be a non-negative integer")
    if (
        not isinstance(limit, int)
        or isinstance(limit, bool)
        or not (1 <= limit <= MAX_EVENT_LIST_LIMIT)
    ):
        raise ValueError(f"limit must be between 1 and {MAX_EVENT_LIST_LIMIT}")

    events_t = RunEvent.__table__
    rows = (
        connection.execute(
            select(events_t)
            .where(
                events_t.c.project_id == project_id,
                events_t.c.run_id == run_id,
                events_t.c.seq > after_seq,
            )
            .order_by(events_t.c.seq.asc())
            .limit(limit)
        )
        .mappings()
        .all()
    )
    return tuple(_row_to_stored_event(r) for r in rows)

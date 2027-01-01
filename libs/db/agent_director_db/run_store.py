"""Freeze workflow definitions for a run, and write and read runs and events.

All functions are synchronous on a SQLAlchemy ``Connection``. Async callers
(the worker and the API) invoke them through ``AsyncConnection.run_sync``.

``load_snapshot`` runs in a single ``REPEATABLE READ, READ ONLY`` transaction
so concurrent edits cannot produce a torn snapshot, and reads only the tables
and columns granted to ``platform_worker`` (no credentials, accounts or model
deployments).

Every ``UPDATE`` of ``runs`` sets ``updated_at`` from ``now()`` because the table has
no update-timestamp trigger. Every write to ``run_events`` validates each row
through ``validate_row`` before executing SQL and omits ``occurred_at`` so the
database clock fills it.
"""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Any, Final, Literal, cast

from psycopg import IsolationLevel
from pydantic import BaseModel, ConfigDict, field_serializer, field_validator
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
from agent_director_db.models.runs import Run, RunEvent, is_event_seq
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
    extract_event_payload_dict,
    is_node_path,
    is_run_object_key,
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
    "RunEventConflict",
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
# Rows or ids per statement, to stay well below PostgreSQL's 65,535 bind-parameter limit.
_STATEMENT_CHUNK: Final = 2_000

TERMINAL_RUN_STATUSES: Final = frozenset({"succeeded", "failed", "cancelled"})
OPEN_RUN_STATUSES: Final = frozenset({"pending", "running", "paused"})
_VALID_RUN_STATUSES: Final = frozenset(RUN_STATUS.values)
_TERMINAL_EVENT_TYPES_FOR_STATUS: Final[dict[str, frozenset[str]]] = {
    "succeeded": frozenset({RunEventType.run_succeeded.value}),
    "failed": frozenset(
        {RunEventType.run_failed.value, RunEventType.run_refused.value}
    ),
    "cancelled": frozenset(
        {RunEventType.run_cancelled.value, RunEventType.run_killed.value}
    ),
}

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


class RunNotRecordable(Exception):
    """Raised when a run cannot be recorded because its project or workflow is missing."""


class RunIdentityConflict(Exception):
    """Raised when an existing run row conflicts with the requested identity."""


class RunEventConflict(Exception):
    """Raised when an incoming event disagrees with an already-stored event at the same seq."""


# --- Frozen snapshot models ------------------------------------------------

_FROZEN_MODEL = ConfigDict(frozen=True, extra="forbid")


def _freeze_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(v) for v in value)
    return value


def _thaw_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_value(v) for v in value]
    return value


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
    parameter_overrides: Mapping[str, Any]

    @field_validator("parameter_overrides", mode="after")
    @classmethod
    def _freeze_parameter_overrides(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return cast("Mapping[str, Any]", _freeze_value(value))

    @field_serializer("parameter_overrides")
    def _serialize_parameter_overrides(
        self, value: Mapping[str, Any]
    ) -> dict[str, Any]:
        return cast("dict[str, Any]", _thaw_value(value))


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
    transport: Mapping[str, Any]
    provider: str | None
    config: Mapping[str, Any]

    @field_validator("transport", "config", mode="after")
    @classmethod
    def _freeze_mappings(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return cast("Mapping[str, Any]", _freeze_value(value))

    @field_serializer("transport", "config")
    def _serialize_mappings(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return cast("dict[str, Any]", _thaw_value(value))


class FrozenBlock(BaseModel):
    """A frozen block definition."""

    model_config = _FROZEN_MODEL

    id: str
    slug: str
    name: str
    version: int
    block_kind: str
    agent_id: str | None
    contract: Mapping[str, Any]
    workspace_mode: str | None
    command: tuple[str, ...] | None
    inline_script: str | None
    override_logical_model_id: str | None
    override_logical_model_slug: str | None
    override_instructions: str | None
    integration_bindings: tuple[FrozenIntegrationBinding, ...]

    @field_validator("contract", mode="after")
    @classmethod
    def _freeze_contract(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return cast("Mapping[str, Any]", _freeze_value(value))

    @field_serializer("contract")
    def _serialize_contract(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return cast("dict[str, Any]", _thaw_value(value))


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
    default_tool_scope: Mapping[str, Any]
    instruction_profiles: tuple[FrozenInstructionProfile, ...]
    variants: tuple[FrozenVariant, ...]

    @field_validator("default_tool_scope", mode="after")
    @classmethod
    def _freeze_default_tool_scope(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return cast("Mapping[str, Any]", _freeze_value(value))

    @field_serializer("default_tool_scope")
    def _serialize_default_tool_scope(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return cast("dict[str, Any]", _thaw_value(value))


class Snapshot(BaseModel):
    """A consistent, credential-free freeze of a workflow and all definitions it uses."""

    model_config = _FROZEN_MODEL

    kind: Literal["snapshot"] = "snapshot"
    project_id: str
    project_slug: str
    root_workflow_id: str
    workflows: Mapping[str, FrozenWorkflow]
    blocks: Mapping[str, FrozenBlock]
    agents: Mapping[str, FrozenAgent]
    logical_models: Mapping[str, FrozenLogicalModel]
    definitions: tuple[RunDefinitionRef, ...]

    @field_validator("workflows", "blocks", "agents", "logical_models", mode="after")
    @classmethod
    def _freeze_collections(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return MappingProxyType(dict(value))

    @field_serializer("workflows", "blocks", "agents", "logical_models")
    def _serialize_collections(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return dict(value)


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
    *,
    filter_ids: set[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return ``(bound_by_id, override_by_global_id)`` for one entity kind in one query."""
    table = entity_cls.__table__
    btable = binding_cls.__table__
    predicates = [
        btable.c.owner_id == owner_id,
        btable.c.project_id == project_id,
        table.c.owner_id == owner_id,
    ]
    if filter_ids is not None:
        sorted_ids = sorted(filter_ids)
        predicates.append(
            or_(
                table.c.id.in_(sorted_ids),
                table.c.overrides_id.in_(sorted_ids),
            )
        )
    stmt = select(table).join(btable, btable.c[fk_col] == table.c.id).where(*predicates)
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


def _load_and_resolve_kind(
    connection: Connection,
    entity_cls: Any,
    binding_cls: Any,
    fk_col: str,
    kind: KindName,
    owner_id: str,
    project_id: str,
    raw_ids: set[str],
    unmet: list[RunErrorDefinition],
) -> tuple[dict[str, Mapping[Any, Any]], dict[str, Mapping[Any, Any]]]:
    """Load project bindings and resolve all ``raw_ids`` for one non-integration kind."""
    if not raw_ids:
        return {}, {}
    bound_by_id, override_by_global = _load_bound_entities(
        connection,
        entity_cls,
        binding_cls,
        fk_col,
        owner_id,
        project_id,
        filter_ids=raw_ids,
    )
    raw_rows = _load_entities_by_ids(
        connection, entity_cls, owner_id, raw_ids, bound_by_id
    )
    by_orig_id: dict[str, Mapping[Any, Any]] = {}
    by_resolved_id: dict[str, Mapping[Any, Any]] = {}
    for eid in sorted(raw_ids):
        resolved = _resolve_definition(
            raw_rows[eid], kind, bound_by_id, override_by_global, unmet
        )
        by_orig_id[eid] = resolved
        by_resolved_id[resolved["id"]] = resolved
    return by_orig_id, by_resolved_id


def _validate_snapshot_references(
    connection: Connection,
    request: RunRequest,
) -> tuple[Mapping[Any, Any], Mapping[Any, Any]] | Refused:
    """Validate project, root workflow, archived state, references, and version."""
    owner_id = request.owner_id
    project_id = request.project_id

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

    return project, requested_wf


@dataclass(frozen=True)
class _WorkflowGraphData:
    root_wf: Mapping[Any, Any]
    loaded_wfs: dict[str, Mapping[Any, Any]]
    nodes_by_wf: dict[str, list[Mapping[Any, Any]]]
    edges_by_wf: dict[str, list[Mapping[Any, Any]]]
    resolved_child_by_node: dict[str, str]


def _load_workflow_graph(
    connection: Connection,
    owner_id: str,
    project_id: str,
    requested_wf: Mapping[Any, Any],
    requested_version: int,
    unmet: list[RunErrorDefinition],
) -> _WorkflowGraphData | Refused:
    """BFS reachable workflows with bounded row fetches, DP cap check, and edge validation."""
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
    if root_wf["version"] != requested_version:
        return Refused(
            error=RunError(
                code=RunErrorCode.definition_changed,
                definitions=(
                    RunErrorDefinition(kind="workflows", slug=root_wf["slug"]),
                ),
            )
        )

    loaded_wfs: dict[str, Mapping[Any, Any]] = {root_wf["id"]: root_wf}
    nodes_by_wf: dict[str, list[Mapping[Any, Any]]] = {}
    edges_by_wf: dict[str, list[Mapping[Any, Any]]] = {}
    resolved_child_by_node: dict[str, str] = {}
    frontier: set[str] = {root_wf["id"]}

    node_t = WorkflowNode.__table__
    edge_t = WorkflowEdge.__table__
    max_distinct_nodes = MAX_SNAPSHOT_STEPS * MAX_SNAPSHOT_DEPTH
    total_nodes = 0
    total_block_nodes = 0
    total_edges = 0

    for level in range(1, MAX_SNAPSHOT_DEPTH + 1):
        if not frontier:
            break
        wf_ids = sorted(frontier)
        for wf_id in wf_ids:
            nodes_by_wf.setdefault(wf_id, [])
            edges_by_wf.setdefault(wf_id, [])

        remaining_nodes = max_distinct_nodes - total_nodes
        node_rows = (
            connection.execute(
                select(node_t)
                .where(
                    node_t.c.owner_id == owner_id,
                    node_t.c.workflow_id.in_(wf_ids),
                )
                .order_by(node_t.c.workflow_id, node_t.c.node_key)
                .limit(remaining_nodes + 1)
            )
            .mappings()
            .all()
        )
        if len(node_rows) > remaining_nodes:
            return Refused(error=RunError(code=RunErrorCode.too_large))
        total_nodes += len(node_rows)

        child_wf_ids: set[str] = set()
        for nrow in node_rows:
            entry = dict(nrow)
            wf_nodes = nodes_by_wf[entry["workflow_id"]]
            wf_nodes.append(entry)
            if len(wf_nodes) > MAX_SNAPSHOT_STEPS:
                return Refused(error=RunError(code=RunErrorCode.too_large))
            if entry["node_kind"] == "block":
                total_block_nodes += 1
                if total_block_nodes > MAX_SNAPSHOT_STEPS:
                    return Refused(error=RunError(code=RunErrorCode.too_large))
            elif entry["child_workflow_id"]:
                child_wf_ids.add(entry["child_workflow_id"])

        remaining_edges = MAX_SNAPSHOT_EDGES - total_edges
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
                .limit(remaining_edges + 1)
            )
            .mappings()
            .all()
        )
        if len(edge_rows) > remaining_edges:
            return Refused(error=RunError(code=RunErrorCode.too_large))
        total_edges += len(edge_rows)
        for erow in edge_rows:
            entry = dict(erow)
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
            resolved = _resolve_definition(
                raw_children[cid], "workflows", wf_bound, wf_override, unmet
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

    counts = _count_expanded(
        root_wf["id"], nodes_by_wf, edges_by_wf, resolved_child_by_node
    )
    if isinstance(counts, RunErrorCode):
        return Refused(error=RunError(code=counts))

    # Validate stored edge conditions only after size/depth caps pass.
    for wf_id in sorted(edges_by_wf):
        for entry in edges_by_wf[wf_id]:
            cond = entry["condition"]
            if cond is not None:
                try:
                    parse_condition(cond)
                except ConditionError:
                    bad_wf = loaded_wfs[wf_id]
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

    return _WorkflowGraphData(
        root_wf=root_wf,
        loaded_wfs=loaded_wfs,
        nodes_by_wf=nodes_by_wf,
        edges_by_wf=edges_by_wf,
        resolved_child_by_node=resolved_child_by_node,
    )


def _resolve_integration_bindings(
    connection: Connection,
    owner_id: str,
    project_id: str,
    resolved_block_ids: list[str],
    unmet: list[RunErrorDefinition],
) -> tuple[dict[str, list[FrozenIntegrationBinding]], dict[str, Mapping[Any, Any]]]:
    """Load block integration requirements and resolve project integration bindings.

    Reads only worker-readable columns on ``project_integration_bindings``
    (never ``credential_id`` or ``account_id``).
    """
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

    resolved_bindings_by_block: dict[str, list[FrozenIntegrationBinding]] = {
        bid: [] for bid in resolved_block_ids
    }
    used_integrations: dict[str, Mapping[Any, Any]] = {}
    if not req_integration_ids:
        return resolved_bindings_by_block, used_integrations

    pib_t = ProjectIntegrationBinding.__table__
    integ_t = Integration.__table__
    project_integ_bindings = list(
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
    bindings_by_name = {brow["name"]: brow for brow in project_integ_bindings}

    all_integ_ids = set(req_integration_ids) | {
        brow["integration_id"] for brow in project_integ_bindings
    }
    integrations_by_id: dict[str, Mapping[Any, Any]] = {
        irow["id"]: irow
        for irow in connection.execute(
            select(integ_t).where(
                integ_t.c.owner_id == owner_id,
                integ_t.c.id.in_(sorted(all_integ_ids)),
            )
        )
        .mappings()
        .all()
    }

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

    bound_override_targets = {
        integrations_by_id[brow["integration_id"]]["overrides_id"]
        for brow in project_integ_bindings
        if integrations_by_id[brow["integration_id"]]["overrides_id"] is not None
    }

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
            # Rules (2)-(5): matching/override integration, no global+override ambiguity,
            # sufficient access, and credential_set when provider is set.
            if (
                (
                    bound_integ["id"] != req_integ["id"]
                    and bound_integ["overrides_id"] != req_integ["id"]
                )
                or (
                    bound_integ["is_global"]
                    and bound_integ["id"] in bound_override_targets
                )
                or (req["access"] == "change" and binding["access"] != "change")
                or (
                    bound_integ["provider"] is not None
                    and not binding["credential_set"]
                )
            ):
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
                    transport=bound_integ["transport"],
                    provider=bound_integ["provider"],
                    config=binding["config"],
                )
            )

    return resolved_bindings_by_block, used_integrations


def _build_frozen_snapshot(
    project: Mapping[Any, Any],
    graph: _WorkflowGraphData,
    resolved_blocks_by_orig_id: Mapping[str, Mapping[Any, Any]],
    resolved_blocks: Mapping[str, Mapping[Any, Any]],
    resolved_agents_by_orig_id: Mapping[str, Mapping[Any, Any]],
    resolved_agents: Mapping[str, Mapping[Any, Any]],
    resolved_models_by_orig_id: Mapping[str, Mapping[Any, Any]],
    resolved_models: Mapping[str, Mapping[Any, Any]],
    resolved_profiles_by_orig_id: Mapping[str, Mapping[Any, Any]],
    resolved_variants_by_orig_id: Mapping[str, Mapping[Any, Any]],
    aip_by_agent: Mapping[str, Sequence[Mapping[Any, Any]]],
    av_by_agent: Mapping[str, Sequence[str]],
    resolved_bindings_by_block: Mapping[str, Sequence[FrozenIntegrationBinding]],
    definitions: tuple[RunDefinitionRef, ...],
) -> Snapshot:
    """Assemble the deeply immutable ``Snapshot`` from resolved rows."""
    frozen_workflows: dict[str, FrozenWorkflow] = {}
    for wf_id, wrow in graph.loaded_wfs.items():
        node_key_by_id = {n["id"]: n["node_key"] for n in graph.nodes_by_wf[wf_id]}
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
                    graph.resolved_child_by_node[n["id"]]
                    if n["node_kind"] == "workflow"
                    else None
                ),
                parameter_overrides=n["parameter_overrides"],
            )
            for n in graph.nodes_by_wf[wf_id]
        )
        frozen_edges = tuple(
            FrozenEdge(
                id=e["id"],
                from_node_key=node_key_by_id[e["from_node_id"]],
                to_node_key=node_key_by_id[e["to_node_id"]],
                condition=e["condition"],
                position=e["position"],
            )
            for e in graph.edges_by_wf[wf_id]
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
                id=prow["id"],
                slug=prow["slug"],
                name=prow["name"],
                version=prow["version"],
                category=prow["category"],
                body=prow["body"],
                priority=link["priority"],
                position=link["position"],
            )
            for link in aip_by_agent[aid]
            for prow in (resolved_profiles_by_orig_id[link["instruction_profile_id"]],)
        )
        variants = tuple(
            FrozenVariant(
                id=vrow["id"],
                slug=vrow["slug"],
                name=vrow["name"],
                version=vrow["version"],
                prompt_prefix=vrow["prompt_prefix"],
            )
            for vid in av_by_agent[aid]
            for vrow in (resolved_variants_by_orig_id[vid],)
        )
        frozen_agents[aid] = FrozenAgent(
            id=arow["id"],
            slug=arow["slug"],
            name=arow["name"],
            version=arow["version"],
            logical_model_id=model_row["id"],
            logical_model_slug=model_row["slug"],
            default_tool_scope=arow["default_tool_scope"],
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
            contract=brow["contract"],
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
        root_workflow_id=graph.root_wf["id"],
        workflows=frozen_workflows,
        blocks=frozen_blocks,
        agents=frozen_agents,
        logical_models=frozen_models,
        definitions=definitions,
    )


def _load_snapshot_in_tx(
    connection: Connection, request: RunRequest
) -> Snapshot | Refused:
    owner_id = request.owner_id
    project_id = request.project_id

    validated = _validate_snapshot_references(connection, request)
    if isinstance(validated, Refused):
        return validated
    project, requested_wf = validated

    unmet: list[RunErrorDefinition] = []
    graph = _load_workflow_graph(
        connection, owner_id, project_id, requested_wf, request.workflow_version, unmet
    )
    if isinstance(graph, Refused):
        return graph

    raw_block_ids = {
        n["block_id"]
        for nodes in graph.nodes_by_wf.values()
        for n in nodes
        if n["node_kind"] == "block" and n["block_id"] is not None
    }
    resolved_blocks_by_orig_id, resolved_blocks = _load_and_resolve_kind(
        connection,
        Block,
        ProjectBlockBinding,
        "block_id",
        "blocks",
        owner_id,
        project_id,
        raw_block_ids,
        unmet,
    )

    raw_agent_ids = {
        b["agent_id"] for b in resolved_blocks.values() if b["agent_id"] is not None
    }
    resolved_agents_by_orig_id, resolved_agents = _load_and_resolve_kind(
        connection,
        Agent,
        ProjectAgentBinding,
        "agent_id",
        "agents",
        owner_id,
        project_id,
        raw_agent_ids,
        unmet,
    )

    if (
        not unmet
        and len(graph.loaded_wfs) + len(resolved_blocks) + len(resolved_agents)
        > MAX_RUN_DEFINITIONS
    ):
        return Refused(error=RunError(code=RunErrorCode.too_large))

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

    raw_model_ids = {a["logical_model_id"] for a in resolved_agents.values()} | {
        b["override_logical_model_id"]
        for b in resolved_blocks.values()
        if b["override_logical_model_id"] is not None
    }
    resolved_models_by_orig_id, resolved_models = _load_and_resolve_kind(
        connection,
        LogicalModel,
        ProjectLogicalModelBinding,
        "logical_model_id",
        "logical_models",
        owner_id,
        project_id,
        raw_model_ids,
        unmet,
    )
    resolved_profiles_by_orig_id, resolved_profiles = _load_and_resolve_kind(
        connection,
        InstructionProfile,
        ProjectInstructionProfileBinding,
        "instruction_profile_id",
        "instruction_profiles",
        owner_id,
        project_id,
        raw_profile_ids,
        unmet,
    )
    resolved_variants_by_orig_id, resolved_variants = _load_and_resolve_kind(
        connection,
        Variant,
        ProjectVariantBinding,
        "variant_id",
        "variants",
        owner_id,
        project_id,
        raw_variant_ids,
        unmet,
    )

    resolved_bindings_by_block, used_integrations = _resolve_integration_bindings(
        connection, owner_id, project_id, sorted(resolved_blocks.keys()), unmet
    )
    if unmet:
        return Refused(
            error=RunError(
                code=RunErrorCode.not_bound,
                definitions=_dedup_error_defs(unmet),
            )
        )

    all_defs = [
        _definition_ref(kind, row)
        for kind, rows in (
            ("workflows", graph.loaded_wfs),
            ("blocks", resolved_blocks),
            ("agents", resolved_agents),
            ("logical_models", resolved_models),
            ("instruction_profiles", resolved_profiles),
            ("variants", resolved_variants),
            ("integrations", used_integrations),
        )
        for row in rows.values()
    ]
    if len(all_defs) > MAX_RUN_DEFINITIONS:
        return Refused(error=RunError(code=RunErrorCode.too_large))

    definitions = tuple(sorted(all_defs, key=lambda d: (d.kind, d.slug, d.id)))
    return _build_frozen_snapshot(
        project=project,
        graph=graph,
        resolved_blocks_by_orig_id=resolved_blocks_by_orig_id,
        resolved_blocks=resolved_blocks,
        resolved_agents_by_orig_id=resolved_agents_by_orig_id,
        resolved_agents=resolved_agents,
        resolved_models_by_orig_id=resolved_models_by_orig_id,
        resolved_models=resolved_models,
        resolved_profiles_by_orig_id=resolved_profiles_by_orig_id,
        resolved_variants_by_orig_id=resolved_variants_by_orig_id,
        aip_by_agent=aip_by_agent,
        av_by_agent=av_by_agent,
        resolved_bindings_by_block=resolved_bindings_by_block,
        definitions=definitions,
    )


def load_snapshot(connection: Connection, request: RunRequest) -> Snapshot | Refused:
    """Freeze a workflow and all definitions it uses in one REPEATABLE READ READ ONLY transaction.

    Raises ``RunNotRecordable`` when the project or workflow does not exist for
    ``request.owner_id``, and ``RuntimeError`` if ``connection`` already has an
    open transaction. ``connection`` keeps its own isolation level and stays
    writable afterwards.
    """
    if connection.in_transaction():
        raise RuntimeError(
            "load_snapshot must own its REPEATABLE READ READ ONLY transaction"
        )
    # ``Connection.execution_options`` changes the caller's connection for good, and
    # ``SET TRANSACTION`` fails once a ``begin`` hook has run a query. So the modes
    # are set on the driver connection before the transaction, and restored after it.
    dbapi_connection = cast("Any", connection.connection.dbapi_connection)
    # The async adapter has no ``isolation_level`` to read; the driver always does.
    driver = cast("Any", connection.connection.driver_connection)
    autocommit = driver.autocommit
    isolation_level = driver.isolation_level
    read_only = driver.read_only
    try:
        dbapi_connection.set_autocommit(False)
        dbapi_connection.set_isolation_level(IsolationLevel.REPEATABLE_READ)
        dbapi_connection.set_read_only(True)
        with connection.begin():
            return _load_snapshot_in_tx(connection, request)
    finally:
        if not connection.invalidated:
            try:
                # Does nothing unless a failed ``begin`` hook left a transaction open.
                dbapi_connection.rollback()
                dbapi_connection.set_autocommit(autocommit)
                dbapi_connection.set_isolation_level(isolation_level)
                dbapi_connection.set_read_only(read_only)
            except BaseException:
                connection.invalidate()
                raise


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


def is_autocommit(connection: Connection) -> bool:
    """Whether each statement commits on its own, which also drops its row locks."""
    driver = cast("Any", connection.connection.driver_connection)
    return connection.get_execution_options().get(
        "isolation_level"
    ) == "AUTOCOMMIT" or bool(getattr(driver, "autocommit", False))


def _require_transactional_connection(connection: Connection, operation: str) -> None:
    """Refuse AUTOCOMMIT connections on multi-statement or row-locked writes."""
    if is_autocommit(connection):
        raise RuntimeError(
            f"{operation} requires a transactional connection, not AUTOCOMMIT"
        )


def ensure_run(connection: Connection, identity: RunIdentity) -> RunRecord:
    """Idempotently create a ``runs`` row, raising ``RunIdentityConflict`` on mismatch.

    Uses ``ON CONFLICT DO NOTHING`` without a target because ``runs`` has four
    unique constraints that concurrent writers can collide on, then reads the
    row back and checks every identity column.
    """
    _require_transactional_connection(connection, "ensure_run")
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
    try:
        raw_payload = extract_event_payload_dict(event.payload)
    except ValueError:
        raise RowValidationError("payload", "", "the value is not JSON data") from None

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


def _validate_append_inputs(
    run_id: str,
    events: Sequence[RunEventRecord],
    *,
    status: str | None,
    current_node_key: str | None | _UnsetType,
    state_object_key: str | None | _UnsetType,
) -> list[tuple[RunEventRecord, dict[str, Any]]]:
    """Validate ``append_events`` arguments and event payloads before locking."""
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

    validated_events: list[tuple[RunEventRecord, dict[str, Any]]] = []
    seen_seqs: set[int] = set()
    for event in events:
        if not is_event_seq(event.seq):
            raise ValueError("event seq must be a positive integer")
        if event.seq in seen_seqs:
            raise ValueError("duplicate event seq in batch")
        seen_seqs.add(event.seq)
        payload = _prepare_event_payload(event, run_id)
        validated_events.append((event, payload))

    validated_events.sort(key=lambda item: item[0].seq)

    if status in TERMINAL_RUN_STATUSES:
        expected_types = _TERMINAL_EVENT_TYPES_FOR_STATUS[status]
        if (
            not validated_events
            or str(validated_events[-1][0].event_type) not in expected_types
        ):
            raise ValueError(
                f"terminal status {status!r} must end with a matching terminal event"
            )

    return validated_events


def _event_matches_row(
    event: RunEventRecord, payload: dict[str, Any], row: Mapping[Any, Any]
) -> bool:
    """Return True when an incoming event matches a stored ``run_events`` row."""
    return (
        row["event_type"] == str(event.event_type)
        and row["node_key"] == event.node_key
        and row["payload_object_key"] == event.payload_object_key
        and json.dumps(row["payload"], sort_keys=True)
        == json.dumps(payload, sort_keys=True)
    )


def _verify_and_split_events(
    connection: Connection,
    run_id: str,
    stored_seq: int,
    validated_events: Sequence[tuple[RunEventRecord, dict[str, Any]]],
) -> list[tuple[RunEventRecord, dict[str, Any]]]:
    """Verify overlapping events match stored rows and new events are contiguous."""
    overlap_events: list[tuple[RunEventRecord, dict[str, Any]]] = []
    new_events: list[tuple[RunEventRecord, dict[str, Any]]] = []
    for item in validated_events:
        if item[0].seq <= stored_seq:
            overlap_events.append(item)
        else:
            new_events.append(item)

    expected_seq = max(stored_seq, 0) + 1
    for event, _ in new_events:
        if event.seq != expected_seq:
            raise ValueError(
                f"event seq must be contiguous starting at {max(stored_seq, 0) + 1}"
            )
        expected_seq += 1

    if overlap_events:
        events_t = RunEvent.__table__
        overlap_seqs = [event.seq for event, _ in overlap_events]
        existing_by_seq: dict[int, Mapping[Any, Any]] = {}
        for start in range(0, len(overlap_seqs), _STATEMENT_CHUNK):
            chunk = overlap_seqs[start : start + _STATEMENT_CHUNK]
            rows = (
                connection.execute(
                    select(
                        events_t.c.seq,
                        events_t.c.event_type,
                        events_t.c.node_key,
                        events_t.c.payload,
                        events_t.c.payload_object_key,
                    ).where(
                        events_t.c.run_id == run_id,
                        events_t.c.seq.in_(chunk),
                    )
                )
                .mappings()
                .all()
            )
            for row in rows:
                existing_by_seq[int(row["seq"])] = row

        for event, payload in overlap_events:
            existing = existing_by_seq.get(event.seq)
            if existing is None:
                raise ValueError(
                    f"event seq {event.seq} cannot fill a gap below highest stored seq {stored_seq}"
                )
            if not _event_matches_row(event, payload, existing):
                raise RunEventConflict(
                    f"existing event at seq {event.seq} differs from incoming event"
                )

    return new_events


def _insert_run_events(
    connection: Connection,
    run_row: Mapping[Any, Any],
    new_events: Sequence[tuple[RunEventRecord, dict[str, Any]]],
) -> int:
    """Insert verified new events in parameter-bounded chunks."""
    event_prefix = prefix_for("run_events")
    insert_rows = [
        {
            "id": make_id(event_prefix),
            "owner_id": run_row["owner_id"],
            "project_id": run_row["project_id"],
            "run_id": run_row["id"],
            "seq": event.seq,
            "event_type": str(event.event_type),
            "node_key": event.node_key,
            "payload": payload,
            "payload_object_key": event.payload_object_key,
        }
        for event, payload in new_events
    ]
    inserted = 0
    for start in range(0, len(insert_rows), _STATEMENT_CHUNK):
        res = connection.execute(
            pg_insert(_RUN_EVENTS_INSERT_TABLE)
            .values(insert_rows[start : start + _STATEMENT_CHUNK])
            .on_conflict_do_nothing(index_elements=["run_id", "seq"])
            .returning(_RUN_EVENTS_INSERT_TABLE.c.seq)
        )
        inserted += len(res.all())
    if inserted != len(new_events):
        raise RunEventConflict(
            "concurrent event write conflicted on run_events sequence"
        )
    return inserted


def _build_run_updates(
    *,
    apply_state: bool,
    status: str | None,
    current_node_key: str | None | _UnsetType,
    state_object_key: str | None | _UnsetType,
) -> dict[str, Any]:
    """Build monotonic ``runs`` column updates for ``append_events``."""
    # now() is transaction start time, which can precede started_at or updated_at.
    monotonic_now = func.greatest(Run.started_at, Run.updated_at, func.now())
    updates: dict[str, Any] = {"updated_at": monotonic_now}
    if not apply_state:
        return updates
    is_terminal = status is not None and status in TERMINAL_RUN_STATUSES
    if status is not None:
        updates["status"] = status
        if is_terminal:
            updates["ended_at"] = monotonic_now
            updates["current_node_key"] = None
    if not isinstance(current_node_key, _UnsetType) and not is_terminal:
        updates["current_node_key"] = current_node_key
    if not isinstance(state_object_key, _UnsetType):
        updates["state_object_key"] = state_object_key
    return updates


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
    clock fills it). Clamps ``updated_at`` and ``ended_at`` with
    ``GREATEST(started_at, updated_at, now())`` so an older transaction never
    moves timestamps backward or sets ``ended_at < started_at``.

    Events must form a contiguous sequence without gaps: new events must start at
    ``stored_seq + 1``, and overlapping events (``seq <= stored_seq``) must match
    the already-stored rows identically or ``RunEventConflict`` is raised before
    any write. Setting a terminal ``status`` requires a matching terminal event
    in the batch. A pure replay (``last_seq <= stored_seq``) ignores ``status``,
    ``current_node_key`` and ``state_object_key``, except that replaying a
    matching terminal event at ``stored_seq`` closes an open run row. To change
    non-terminal fields without a new event, pass no events.
    """
    _require_transactional_connection(connection, "append_events")
    validated_events = _validate_append_inputs(
        run_id,
        events,
        status=status,
        current_node_key=current_node_key,
        state_object_key=state_object_key,
    )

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
    apply_state = True
    if validated_events:
        last_seq = validated_events[-1][0].seq
        events_t = RunEvent.__table__
        stats = (
            connection.execute(
                select(
                    func.coalesce(func.max(events_t.c.seq), 0).label("max_seq"),
                    func.count(events_t.c.seq)
                    .filter(events_t.c.seq >= 1)
                    .label("positive_count"),
                ).where(events_t.c.run_id == run_row["id"])
            )
            .mappings()
            .one()
        )
        stored_seq = int(stats["max_seq"])
        positive_count = int(stats["positive_count"])
        if status == "succeeded" and positive_count != max(stored_seq, 0):
            raise RunEventConflict(
                "cannot mark run succeeded: stored event history has gaps "
                f"({positive_count} of {max(stored_seq, 0)} events present)"
            )
        new_events = _verify_and_split_events(
            connection, run_row["id"], stored_seq, validated_events
        )
        if new_events:
            inserted = _insert_run_events(connection, run_row, new_events)
        else:
            apply_state = status in TERMINAL_RUN_STATUSES and last_seq == stored_seq

    updates = _build_run_updates(
        apply_state=apply_state,
        status=status,
        current_node_key=current_node_key,
        state_object_key=state_object_key,
    )
    connection.execute(update(Run).where(Run.id == run_id).values(**updates))
    return Written(inserted=inserted, last_seq=last_seq)


def _validated_close_payload(run_id: str, code: RunErrorCode) -> dict[str, Any]:
    checked = validate_row(
        RunEvent,
        {
            "run_id": run_id,
            "event_type": RunEventType.run_failed.value,
            "node_key": None,
            "payload": RunFailedPayload(error=RunError(code=code)).model_dump(
                mode="json", exclude_none=True
            ),
            "payload_object_key": None,
        },
    )
    return cast("dict[str, Any]", checked["payload"])


def close_run(connection: Connection, run_id: str, *, code: RunErrorCode) -> bool:
    """Lock ``run_id`` and close it as failed with ``code`` if still open.

    Appends one ``run.failed`` event at ``max(seq) + 1``. Returns ``True`` if
    the run was closed, ``False`` if it was missing or already closed.
    """
    _require_transactional_connection(connection, "close_run")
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

    events_t = RunEvent.__table__
    max_seq = connection.execute(
        select(func.coalesce(func.max(events_t.c.seq), 0)).where(
            events_t.c.run_id == row["id"]
        )
    ).scalar_one()
    payload = _validated_close_payload(row["id"], code)

    connection.execute(
        pg_insert(_RUN_EVENTS_INSERT_TABLE).values(
            id=make_id(prefix_for("run_events")),
            owner_id=row["owner_id"],
            project_id=row["project_id"],
            run_id=row["id"],
            # Floor at 0 so a direct-SQL row with seq <= 0 still gets a positive seq.
            seq=max(int(max_seq), 0) + 1,
            event_type=RunEventType.run_failed.value,
            node_key=None,
            payload=payload,
            payload_object_key=None,
        )
    )
    monotonic_now = func.greatest(Run.started_at, Run.updated_at, func.now())
    connection.execute(
        update(Run)
        .where(Run.id == row["id"])
        .values(
            status="failed",
            ended_at=monotonic_now,
            current_node_key=None,
            updated_at=monotonic_now,
        )
    )
    return True


def interrupt_open_runs(connection: Connection) -> int:
    """Close every open run as failed with ``RunErrorCode.interrupted``."""
    _require_transactional_connection(connection, "interrupt_open_runs")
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
    if not open_rows:
        return 0

    events_t = RunEvent.__table__
    payload = _validated_close_payload(open_rows[0]["id"], RunErrorCode.interrupted)
    event_prefix = prefix_for("run_events")
    for start in range(0, len(open_rows), _STATEMENT_CHUNK):
        rows = open_rows[start : start + _STATEMENT_CHUNK]
        run_ids = [row["id"] for row in rows]
        max_seq_by_run: dict[str, int] = {
            row["run_id"]: int(row["max_seq"])
            for row in connection.execute(
                select(
                    events_t.c.run_id,
                    func.coalesce(func.max(events_t.c.seq), 0).label("max_seq"),
                )
                .where(events_t.c.run_id.in_(run_ids))
                .group_by(events_t.c.run_id)
            )
            .mappings()
            .all()
        }
        connection.execute(
            pg_insert(_RUN_EVENTS_INSERT_TABLE).values(
                [
                    {
                        "id": make_id(event_prefix),
                        "owner_id": row["owner_id"],
                        "project_id": row["project_id"],
                        "run_id": row["id"],
                        # Floor at 0 so a direct-SQL row with seq <= 0 still gets a positive seq.
                        "seq": max(max_seq_by_run.get(row["id"], 0), 0) + 1,
                        "event_type": RunEventType.run_failed.value,
                        "node_key": None,
                        "payload": payload,
                        "payload_object_key": None,
                    }
                    for row in rows
                ]
            )
        )
        monotonic_now = func.greatest(Run.started_at, Run.updated_at, func.now())
        connection.execute(
            update(Run)
            .where(runs_t.c.id.in_(run_ids))
            .values(
                status="failed",
                ended_at=monotonic_now,
                current_node_key=None,
                updated_at=monotonic_now,
            )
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

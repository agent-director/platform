"""The declarative export registry: what each table is called in a bundle and how
a row is written.

Every definition kind is one ``ExportKind``: its file, its ORM model and bundle
schema, its natural key, and an explicit column allowlist in emission order. A
column that is not exported is listed in ``excluded`` with a reason. Nothing is
found by reflection, so the leakage control and the byte-identity control are one
definition, and a table or column added later must be decided here: the registry
self-tests (``test_export_import_definitions.py``) fail until it is.

Writing a row follows each column's ``render``:

* ``plain`` and ``json`` write the value (JSON is key-sorted by the emitter);
* ``time`` writes a UTC ``YYYY-MM-DDTHH:MM:SS.ffffffZ``;
* ``login`` writes ``users.login``; ``slug`` writes the slug of the row it
  references (the referencing row's owner, and project where the target is
  project-scoped, are implied by the composite foreign keys);
* ``credential`` is a bare slug (a deployment's credential is always global);
  ``credential_ref`` is ``{scope, slug}``, because a global and a project
  credential may share a slug;
* ``node_key`` writes the key of a workflow node of the same workflow.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, cast

from pydantic import BaseModel

import agent_director_db.models  # noqa: F401 - registers every table on the metadata
from agent_director_db.base import Base, ImportProvenance
from agent_director_db.models import risk as risk_models
from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.models.catalogue import (
    Agent,
    AgentInstructionProfile,
    AgentVariant,
    Block,
    BlockIntegrationRequirement,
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
from agent_director_db.models.identity import (
    Project,
    ProjectMember,
    RepoBinding,
    User,
    UserIdentity,
)
from agent_director_db.models.policy import (
    OpenappaBattery,
    OpenappaBatteryRevision,
    OpenappaPolicy,
    OpenappaPolicyRevision,
)
from agent_director_db.yamlio import schemas
from contracts.definitions import (
    AgentInstructionProfile as AgentInstructionProfileItem,
)
from contracts.definitions import WorkflowEdge as WorkflowEdgeItem
from contracts.definitions import WorkflowNode as WorkflowNodeItem

__all__ = [
    "DEFINITIONS_SCOPE",
    "DEFINITION_KINDS",
    "NOT_EXPORTED",
    "RECORD_PENDING",
    "ChildKind",
    "Col",
    "ExportKind",
    "Render",
    "kind_by_name",
    "registered_tables",
]

Render = Literal[
    "plain", "json", "time", "login", "slug", "credential", "credential_ref", "node_key"
]
IdPolicy = Literal["always", "records", "never"]
Scope = Literal["definitions", "definitions+records"]
DEFINITIONS_SCOPE: Final[Scope] = "definitions"

PROVENANCE: Final[Mapping[str, str]] = MappingProxyType(
    dict.fromkeys(ImportProvenance.__annotations__, "provenance")
)
"""The import provenance columns: they describe this database, not the data."""


@dataclass(frozen=True)
class Col:
    """One exported column: the bundle field, the ORM column and how it is written."""

    bundle: str
    column: str
    render: Render = "plain"
    target: str | None = None


@dataclass(frozen=True)
class ChildKind:
    """A table whose rows are written as an ordered list inside a parent row.

    ``order`` names bundle fields (``"@position"`` is the stored position, which
    is never written: import assigns positions from 0 in list order, counted per
    ``position_group`` when one is given). ``scalar`` children are one reference
    per row and are written as a bare list of that reference.
    """

    field: str
    model: type[Base]
    schema: type[BaseModel] | None
    parent_column: str
    cols: tuple[Col, ...]
    excluded: Mapping[str, str]
    order: tuple[str, ...]
    position_column: str | None = None
    position_group: str | None = None
    scalar: bool = False
    id_policy: IdPolicy = "never"

    @property
    def table(self) -> str:
        return str(self.model.__tablename__)


@dataclass(frozen=True)
class ExportKind:
    """A definition kind: one file, one ORM table, rows keyed by a natural key."""

    name: str
    model: type[Base]
    schema: type[BaseModel]
    cols: tuple[Col, ...]
    natural_key: tuple[str, ...]
    excluded: Mapping[str, str]
    children: tuple[ChildKind, ...] = ()
    id_policy: IdPolicy = "records"
    override_column: str | None = None

    @property
    def table(self) -> str:
        return str(self.model.__tablename__)

    @property
    def file(self) -> str:
        return f"{self.name}.yaml"


def allowlist(kind: ExportKind | ChildKind, scope: Scope) -> tuple[Col, ...]:
    """The columns written for ``kind`` in ``scope``, in emission order."""
    if _writes_id(kind.id_policy, scope):
        return (Col("id", "id"), *kind.cols)
    return kind.cols


def excluded_columns(kind: ExportKind | ChildKind, scope: Scope) -> Mapping[str, str]:
    """Every column of ``kind``'s table that ``scope`` does not write, with its reason."""
    if _writes_id(kind.id_policy, scope) or "id" not in kind.model.__table__.c:
        return kind.excluded
    return {**kind.excluded, "id": "id-not-exported"}


def _writes_id(policy: IdPolicy, scope: Scope) -> bool:
    return policy == "always" or (policy == "records" and scope != DEFINITIONS_SCOPE)


_OWNER = Col("owner", "owner_id", "login", "users")
_PROJECT = Col("project", "project_id", "slug", "projects")
_STAMPS = (
    Col("created_at", "created_at", "time"),
    Col("updated_at", "updated_at", "time"),
)
_VERSION = Col("version", "version")
_SEED = (
    Col("seed_key", "seed_key"),
    Col("seed_version", "seed_version"),
    Col("seed_content_hash", "seed_content_hash"),
)
_SAME_AS_PARENT = "same-as-parent"


def _definition_cols(table: str, *specific: Col) -> tuple[Col, ...]:
    """The columns every catalogue definition shares, around its own."""
    return (
        _OWNER,
        Col("slug", "slug"),
        Col("name", "name"),
        Col("description", "description"),
        *specific,
        Col("is_global", "is_global"),
        Col("overrides", "overrides_id", "slug", table),
        *_STAMPS,
        _VERSION,
        *_SEED,
    )


def _definition(
    name: str,
    model: type[Base],
    schema: type[BaseModel],
    *specific: Col,
    children: tuple[ChildKind, ...] = (),
) -> ExportKind:
    return ExportKind(
        name=name,
        model=model,
        schema=schema,
        cols=_definition_cols(name, *specific),
        natural_key=("owner", "slug"),
        excluded=dict(PROVENANCE),
        children=children,
        override_column="overrides_id",
    )


_DEPLOYMENTS = ChildKind(
    field="deployments",
    model=ModelDeployment,
    schema=schemas.BundleModelDeployment,
    parent_column="logical_model_id",
    cols=(
        Col("provider", "provider"),
        Col("upstream_model", "upstream_model"),
        Col("api_base", "api_base"),
        Col("query_params", "query_params", "json"),
        Col("cache_enabled", "cache_enabled"),
        Col("extra_body", "extra_body", "json"),
        Col("credential_ref", "credential_id", "credential", "credentials"),
        *_STAMPS,
        _VERSION,
    ),
    excluded={
        "id": "id-not-exported",
        "owner_id": _SAME_AS_PARENT,
        "logical_model_id": _SAME_AS_PARENT,
        "position": "list-order",
        **PROVENANCE,
    },
    order=("@position",),
    position_column="position",
    id_policy="never",
)

_AGENT_PROFILES = ChildKind(
    field="instruction_profiles",
    model=AgentInstructionProfile,
    schema=AgentInstructionProfileItem,
    parent_column="agent_id",
    cols=(
        Col("profile", "instruction_profile_id", "slug", "instruction_profiles"),
        Col("priority", "priority"),
    ),
    excluded={
        "owner_id": _SAME_AS_PARENT,
        "agent_id": _SAME_AS_PARENT,
        "position": "list-order",
    },
    order=("@position",),
    position_column="position",
)

_AGENT_VARIANTS = ChildKind(
    field="variants",
    model=AgentVariant,
    schema=None,
    parent_column="agent_id",
    cols=(Col("variants", "variant_id", "slug", "variants"),),
    excluded={"owner_id": _SAME_AS_PARENT, "agent_id": _SAME_AS_PARENT},
    order=("@value",),
    scalar=True,
)

_BLOCK_INTEGRATIONS = ChildKind(
    field="integrations",
    model=BlockIntegrationRequirement,
    schema=None,
    parent_column="block_id",
    cols=(Col("integrations", "integration_id", "slug", "integrations"),),
    excluded={"owner_id": _SAME_AS_PARENT, "block_id": _SAME_AS_PARENT},
    order=("@value",),
    scalar=True,
)

_NODES = ChildKind(
    field="nodes",
    model=WorkflowNode,
    schema=WorkflowNodeItem,
    parent_column="workflow_id",
    cols=(
        Col("key", "node_key"),
        Col("kind", "node_kind"),
        Col("block", "block_id", "slug", "blocks"),
        Col("workflow", "child_workflow_id", "slug", "workflows"),
        Col("parameter_overrides", "parameter_overrides", "json"),
    ),
    excluded={
        "id": "id-not-exported",
        "owner_id": _SAME_AS_PARENT,
        "workflow_id": _SAME_AS_PARENT,
    },
    order=("key",),
    id_policy="never",
)

_EDGES = ChildKind(
    field="edges",
    model=WorkflowEdge,
    schema=WorkflowEdgeItem,
    parent_column="workflow_id",
    cols=(
        Col("from", "from_node_id", "node_key"),
        Col("to", "to_node_id", "node_key"),
        Col("condition", "condition"),
    ),
    excluded={
        "id": "id-not-exported",
        "owner_id": _SAME_AS_PARENT,
        "workflow_id": _SAME_AS_PARENT,
        "position": "list-order",
    },
    order=("from", "@position"),
    position_column="position",
    position_group="from",
    id_policy="never",
)


def _revisions(model: type[Base], schema: type[BaseModel], parent: str) -> ChildKind:
    return ChildKind(
        field="revisions",
        model=model,
        schema=schema,
        parent_column=parent,
        cols=(
            Col("revision", "revision"),
            Col("toml_source", "toml_source"),
            Col("toml_sha256", "toml_sha256"),
            Col("published_by", "published_by_user_id", "login", "users"),
            Col("published_at", "published_at", "time"),
            Col("created_at", "created_at", "time"),
        ),
        excluded={"owner_id": _SAME_AS_PARENT, parent: _SAME_AS_PARENT, **PROVENANCE},
        order=("revision",),
        id_policy="records",
    )


_ZONES = ChildKind(
    field="path_zone_overrides",
    model=risk_models.PathZoneOverride,
    schema=schemas.BundleZoneOverride,
    parent_column="risk_profile_id",
    cols=(
        Col("repo", "repo_binding_id", "slug", "repo_bindings"),
        Col("path_glob", "path_glob"),
        Col("tier", "tier"),
        Col("created_at", "created_at", "time"),
    ),
    excluded={
        "owner_id": _SAME_AS_PARENT,
        "project_id": _SAME_AS_PARENT,
        "risk_profile_id": _SAME_AS_PARENT,
        "position": "list-order",
        **PROVENANCE,
    },
    order=("@position",),
    position_column="position",
    id_policy="records",
)


def _binding_kind(entity: str) -> ExportKind:
    binding = BINDING_ENTITIES[entity]
    table = binding.__tablename__
    column = entity_column(table)
    reference = column.removesuffix("_id")
    cols: list[Col] = [_OWNER, _PROJECT, Col(reference, column, "slug", entity)]
    if entity == "integrations":
        cols.append(
            Col("credential_ref", "credential_id", "credential_ref", "credentials")
        )
    cols.extend([Col("auto_created", "auto_created"), Col("config", "config", "json")])
    cols.extend([*_STAMPS, _VERSION])
    return ExportKind(
        name=table,
        model=cast("type[Base]", binding),
        schema=schemas.binding_model(entity),
        cols=tuple(cols),
        natural_key=("owner", "project", reference),
        excluded=dict(PROVENANCE),
    )


def _build_kinds() -> tuple[ExportKind, ...]:
    """The definition kinds in load order: every reference points to an earlier kind."""
    users = ExportKind(
        name="users",
        model=User,
        schema=schemas.BundleUser,
        cols=(
            Col("login", "login"),
            Col("display_name", "display_name"),
            Col("is_active", "is_active"),
            Col("is_break_glass", "is_break_glass"),
            Col("platform_role", "platform_role"),
            *_STAMPS,
            _VERSION,
        ),
        natural_key=("login",),
        excluded=dict(PROVENANCE),
    )
    identities = ExportKind(
        name="user_identities",
        model=UserIdentity,
        schema=schemas.BundleUserIdentity,
        cols=(
            _OWNER,
            Col("user", "user_id", "login", "users"),
            Col("surface", "surface"),
            Col("external_id", "external_id"),
            Col("tailnet", "tailnet"),
            Col("verified_at", "verified_at", "time"),
            *_STAMPS,
        ),
        natural_key=("surface", "tailnet", "external_id"),
        excluded=dict(PROVENANCE),
    )
    projects = ExportKind(
        name="projects",
        model=Project,
        schema=schemas.BundleProject,
        cols=(
            _OWNER,
            Col("slug", "slug"),
            Col("name", "name"),
            Col("state", "state"),
            Col("archived_at", "archived_at", "time"),
            Col("goals", "goals"),
            Col("validation_pipeline", "validation_pipeline", "json"),
            Col("default_workflow_profile", "default_workflow_profile"),
            Col(
                "auto_advance_questions_to_research",
                "auto_advance_questions_to_research",
            ),
            Col("auto_advance_research_to_design", "auto_advance_research_to_design"),
            Col("auto_advance_design_to_outline", "auto_advance_design_to_outline"),
            Col(
                "auto_advance_outline_to_implement",
                "auto_advance_outline_to_implement",
            ),
            *_STAMPS,
            _VERSION,
        ),
        natural_key=("owner", "slug"),
        excluded=dict(PROVENANCE),
    )
    members = ExportKind(
        name="project_members",
        model=ProjectMember,
        schema=schemas.BundleProjectMember,
        cols=(
            _OWNER,
            _PROJECT,
            Col("user", "user_id", "login", "users"),
            Col("role", "role"),
            *_STAMPS,
        ),
        natural_key=("owner", "project", "user"),
        excluded=dict(PROVENANCE),
        id_policy="never",
    )
    repo_bindings = ExportKind(
        name="repo_bindings",
        model=RepoBinding,
        schema=schemas.BundleRepoBinding,
        cols=(
            _OWNER,
            _PROJECT,
            Col("slug", "slug"),
            Col("clone_url", "clone_url"),
            Col("default_branch", "default_branch"),
            Col("role_label", "role_label"),
            Col("position", "position"),
            *_STAMPS,
            _VERSION,
        ),
        natural_key=("owner", "project", "slug"),
        excluded=dict(PROVENANCE),
    )
    integrations = _definition(
        "integrations",
        Integration,
        schemas.BundleIntegration,
        Col("kind", "kind"),
        Col("transport", "transport", "json"),
    )
    credentials = ExportKind(
        name="credentials",
        model=Credential,
        schema=schemas.BundleCredential,
        cols=(
            _OWNER,
            Col("project", "project_id", "slug", "projects"),
            Col("slug", "slug"),
            Col("scope", "scope"),
            Col("credential_type", "credential_type"),
            Col("integration", "integration_id", "slug", "integrations"),
            Col("rotated_at", "rotated_at", "time"),
            Col("revoked_at", "revoked_at", "time"),
            *_STAMPS,
            _VERSION,
        ),
        natural_key=("owner", "project", "slug"),
        excluded={"secret_name": "generated", **PROVENANCE},
        id_policy="always",
    )
    logical_models = _definition(
        "logical_models",
        LogicalModel,
        schemas.BundleLogicalModel,
        Col("cache_enabled", "cache_enabled"),
        children=(_DEPLOYMENTS,),
    )
    profiles = _definition(
        "instruction_profiles",
        InstructionProfile,
        schemas.BundleInstructionProfile,
        Col("category", "category"),
        Col("body", "body"),
    )
    variants = _definition(
        "variants",
        Variant,
        schemas.BundleVariant,
        Col("prompt_prefix", "prompt_prefix"),
    )
    agents = _definition(
        "agents",
        Agent,
        schemas.BundleAgent,
        Col("logical_model", "logical_model_id", "slug", "logical_models"),
        Col("default_tool_scope", "default_tool_scope", "json"),
        children=(_AGENT_PROFILES, _AGENT_VARIANTS),
    )
    blocks = _definition(
        "blocks",
        Block,
        schemas.BundleBlock,
        Col("block_kind", "block_kind"),
        Col("agent", "agent_id", "slug", "agents"),
        Col("contract", "contract", "json"),
        Col("workspace_mode", "workspace_mode"),
        Col("command", "command", "json"),
        Col("inline_script", "inline_script"),
        Col(
            "override_logical_model",
            "override_logical_model_id",
            "slug",
            "logical_models",
        ),
        Col("override_instructions", "override_instructions"),
        children=(_BLOCK_INTEGRATIONS,),
    )
    workflows = _definition(
        "workflows",
        Workflow,
        schemas.BundleWorkflow,
        children=(_NODES, _EDGES),
    )
    bindings = tuple(_binding_kind(entity) for entity in BINDING_ENTITIES)
    batteries = ExportKind(
        name="openappa_batteries",
        model=OpenappaBattery,
        schema=schemas.BundleBattery,
        cols=_definition_cols(
            "openappa_batteries",
            Col("integration", "integration_id", "slug", "integrations"),
        ),
        natural_key=("owner", "slug"),
        excluded=dict(PROVENANCE),
        children=(
            _revisions(
                OpenappaBatteryRevision, schemas.BundleBatteryRevision, "battery_id"
            ),
        ),
        override_column="overrides_id",
    )
    policies = ExportKind(
        name="openappa_policies",
        model=OpenappaPolicy,
        schema=schemas.BundlePolicy,
        cols=_definition_cols(
            "openappa_policies",
            Col("layer", "layer"),
            Col("agent", "agent_id", "slug", "agents"),
        ),
        natural_key=("owner", "slug"),
        excluded=dict(PROVENANCE),
        children=(
            _revisions(
                OpenappaPolicyRevision, schemas.BundlePolicyRevision, "policy_id"
            ),
        ),
        override_column="overrides_id",
    )
    risk_profiles = ExportKind(
        name="project_risk_profiles",
        model=risk_models.ProjectRiskProfile,
        schema=schemas.BundleRiskProfile,
        cols=(
            _OWNER,
            _PROJECT,
            Col("profile_version", "profile_version"),
            Col("prescan_facts", "prescan_facts", "json"),
            Col("inferred_floor_tier", "inferred_floor_tier"),
            Col("audience", "audience"),
            Col("financial_compliance", "financial_compliance"),
            Col("fips199", "fips199"),
            Col("safety_nets", "safety_nets"),
            Col("verification_oracle", "verification_oracle"),
            Col("landing_posture", "landing_posture"),
            Col("answered_by", "answered_by_user_id", "login", "users"),
            Col("override_tier", "override_tier"),
            Col("override_justification", "override_justification"),
            Col("override_by", "override_by_user_id", "login", "users"),
            Col("override_attested_at", "override_attested_at", "time"),
            Col("override_expires_at", "override_expires_at", "time"),
            Col("error_budget_policy", "error_budget_policy", "json"),
            Col("created_at", "created_at", "time"),
        ),
        natural_key=("owner", "project", "profile_version"),
        excluded={"computed_tier": "generated", **PROVENANCE},
        children=(_ZONES,),
    )
    return (
        users,
        identities,
        projects,
        members,
        repo_bindings,
        integrations,
        credentials,
        logical_models,
        profiles,
        variants,
        agents,
        blocks,
        workflows,
        batteries,
        policies,
        risk_profiles,
        *bindings,
    )


DEFINITION_KINDS: Final[tuple[ExportKind, ...]] = _build_kinds()
"""Every definition kind, in the order a bundle loads them."""

_BY_NAME: Final[Mapping[str, ExportKind]] = MappingProxyType(
    {kind.name: kind for kind in DEFINITION_KINDS}
)

RECORD_PENDING: Final[frozenset[str]] = frozenset(
    {
        "tasks",
        "spec_artifacts",
        "spec_artifact_phases",
        "spec_artifact_approvals",
        "phase_transitions",
        "runs",
        "run_events",
        "decisions",
        "audit_events",
        "pr_risk_evaluations",
        "module_review_checkpoints",
        "dormant_symbol_registry",
        "pr_operator_grades",
        "pr_grade_outcomes",
        "stratum_calibration_state",
    }
)
"""Record tables that no kind covers yet; the records scope registers them."""

NOT_EXPORTED: Final[Mapping[str, str]] = MappingProxyType({})
"""Tables that are deliberately never exported, each with its reason."""


def kind_by_name(name: str) -> ExportKind:
    return _BY_NAME[name]


def registered_tables() -> frozenset[str]:
    """Every table a kind or a nested child covers."""
    tables: set[str] = set()
    for kind in DEFINITION_KINDS:
        tables.add(kind.table)
        tables.update(child.table for child in kind.children)
    return frozenset(tables)

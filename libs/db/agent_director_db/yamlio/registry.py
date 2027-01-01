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
* ``node_key`` writes the key of a workflow node of the same workflow;
* ``numeric`` writes a ``numeric`` column as a fixed-scale decimal string.

Record kinds (``RecordKind``) are written only in the records scope. Each is
keyed and sorted by its ``id`` (``ORDER BY id COLLATE "C"``, so the bytes never
depend on the server collation), written to numbered files, and references
other records by id (``plain``) and definitions by login or slug. A column that
points at a row with no foreign key (the pointers of the audit trail) is
``plain`` as well, because the row it names may be gone.

A column whose value belongs to the platform and not to a project is ``withheld``:
a project export (``--project``) writes a fixed value for it and does not follow it
to another row. Every other export writes what is stored.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, cast

from pydantic import BaseModel

import agent_director_db.models  # noqa: F401 - registers every table on the metadata
from agent_director_db.base import Base, ImportProvenance
from agent_director_db.models import risk as risk_models
from agent_director_db.models.accounts import DataArea, OutsideAccount
from agent_director_db.models.audit import AuditEvent, Decision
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
    ProjectArea,
    ProjectMember,
    RepoBinding,
    User,
    UserIdentity,
)
from agent_director_db.models.permissions import (
    OutsideAction,
    PermissionGrant,
    PermissionGrantUse,
    PermissionRequest,
)
from agent_director_db.models.policy import (
    OpenappaBattery,
    OpenappaBatteryRevision,
    OpenappaPolicy,
    OpenappaPolicyRevision,
)
from agent_director_db.models.runs import Run, RunEvent
from agent_director_db.models.spec import (
    PhaseTransition,
    SpecArtifact,
    SpecArtifactApproval,
    SpecArtifactPhase,
    Task,
)
from agent_director_db.models.tools import (
    IntegrationActivation,
    IntegrationRevision,
    IntegrationTool,
    IntegrationToolApproval,
)
from agent_director_db.yamlio import schemas
from contracts.definitions import (
    AgentInstructionProfile as AgentInstructionProfileItem,
)
from contracts.definitions import (
    IntegrationRequirement as IntegrationRequirementItem,
)
from contracts.definitions import WorkflowEdge as WorkflowEdgeItem
from contracts.definitions import WorkflowNode as WorkflowNodeItem

__all__ = [
    "DEFINITIONS_SCOPE",
    "DEFINITION_KINDS",
    "IMPORT_EVENT_TYPE",
    "NOT_EXPORTED",
    "RECORDS_SCOPE",
    "RECORD_KINDS",
    "RECORD_PENDING",
    "ChildKind",
    "Col",
    "ExportKind",
    "RecordKind",
    "Render",
    "Withheld",
    "kind_by_name",
    "record_kind_by_name",
    "registered_tables",
    "writes_id",
]

Render = Literal[
    "plain",
    "json",
    "time",
    "login",
    "slug",
    "credential",
    "credential_ref",
    "binding_name",
    "node_key",
    "numeric",
]
IdPolicy = Literal["always", "records", "never"]
Scope = Literal["definitions", "definitions+records"]
DEFINITIONS_SCOPE: Final[Scope] = "definitions"
RECORDS_SCOPE: Final[Scope] = "definitions+records"
IMPORT_EVENT_TYPE: Final = "db.import"
"""The ``event_type`` of the audit row an import writes; a bundle never carries one."""

PROVENANCE: Final[Mapping[str, str]] = MappingProxyType(
    dict.fromkeys(ImportProvenance.__annotations__, "provenance")
)
"""The import provenance columns: they describe this database, not the data."""


@dataclass(frozen=True)
class Withheld:
    """What a project export writes in place of a column's stored value."""

    value: str | None


@dataclass(frozen=True)
class Col:
    """One exported column: the bundle field, the ORM column and how it is written.

    ``withheld`` marks a column whose stored value does not belong to a project.
    """

    bundle: str
    column: str
    render: Render = "plain"
    target: str | None = None
    withheld: Withheld | None = None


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
    # The database requires each new row to take the next number in this column.
    sequence_column: str | None = None

    @property
    def table(self) -> str:
        return str(self.model.__tablename__)

    @property
    def file(self) -> str:
        return f"{self.name}.yaml"


@dataclass(frozen=True)
class RecordKind(ExportKind):
    """A record kind: numbered files, rows keyed and sorted by ``id``.

    ``order_by`` names the columns of the export cursor's ``ORDER BY`` (each
    compared with ``COLLATE "C"`` when it is text). ``self_reference`` is the
    column that points at a row of the same kind; such rows are inserted parent
    first. ``omitted`` lists ``(column, value)`` pairs whose rows are never
    exported. ``pointer`` names the ``(type, id)`` columns of a row that points at
    another row without a foreign key.
    """

    order_by: tuple[str, ...] = ("id",)
    self_reference: str | None = None
    omitted: tuple[tuple[str, str], ...] = ()
    pointer: tuple[str, str] | None = None

    @property
    def file(self) -> str:  # pyrefly: ignore[missing-override-decorator]
        raise TypeError("a record kind is written to numbered files")

    def file_name(self, number: int) -> str:
        return f"{self.name}.{number:04d}.yaml"


def allowlist(kind: ExportKind | ChildKind, scope: Scope) -> tuple[Col, ...]:
    """The columns written for ``kind`` in ``scope``, in emission order."""
    if writes_id(kind.id_policy, scope):
        return (Col("id", "id"), *kind.cols)
    return kind.cols


def excluded_columns(kind: ExportKind | ChildKind, scope: Scope) -> Mapping[str, str]:
    """Every column of ``kind``'s table that ``scope`` does not write, with its reason."""
    if writes_id(kind.id_policy, scope) or "id" not in kind.model.__table__.c:
        return kind.excluded
    return {**kind.excluded, "id": "id-not-exported"}


def writes_id(policy: IdPolicy, scope: Scope) -> bool:
    """Whether a table with ``policy`` writes its ``id`` in ``scope``."""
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
    schema=IntegrationRequirementItem,
    parent_column="block_id",
    cols=(
        Col("name", "name"),
        Col("integration", "integration_id", "slug", "integrations"),
        Col("access", "access"),
    ),
    excluded={"owner_id": _SAME_AS_PARENT, "block_id": _SAME_AS_PARENT},
    order=("name",),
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
        Col("justification", "justification"),
        Col("attested_by", "attested_by_user_id", "login", "users"),
        Col("attested_at", "attested_at", "time"),
        Col("expires_at", "expires_at", "time"),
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
    key = reference
    excluded = dict(PROVENANCE)
    if entity == "integrations":
        excluded["credential_set"] = "generated"
        # A project may bind one integration under several names.
        key = "name"
        cols.extend(
            [
                Col("name", "name"),
                Col("access", "access"),
                Col("account", "account_id", "slug", "outside_accounts"),
                Col("credential_ref", "credential_id", "credential_ref", "credentials"),
            ]
        )
    cols.extend([Col("auto_created", "auto_created"), Col("config", "config", "json")])
    cols.extend([*_STAMPS, _VERSION])
    return ExportKind(
        name=table,
        model=cast("type[Base]", binding),
        schema=schemas.binding_model(entity),
        cols=tuple(cols),
        natural_key=("owner", "project", key),
        excluded=excluded,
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
            Col(
                "platform_role",
                "platform_role",
                withheld=Withheld("viewer"),
            ),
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
    areas = ExportKind(
        name="data_areas",
        model=DataArea,
        schema=schemas.BundleDataArea,
        cols=(_OWNER, Col("slug", "slug"), Col("name", "name"), *_STAMPS, _VERSION),
        natural_key=("owner", "slug"),
        excluded=dict(PROVENANCE),
    )
    accounts = ExportKind(
        name="outside_accounts",
        model=OutsideAccount,
        schema=schemas.BundleOutsideAccount,
        cols=(
            _OWNER,
            Col("slug", "slug"),
            Col("name", "name"),
            Col("provider", "provider"),
            Col("kind", "kind"),
            Col("represents", "represents_user_id", "login", "users"),
            Col("area", "area_id", "slug", "data_areas"),
            *_STAMPS,
            _VERSION,
        ),
        natural_key=("owner", "slug"),
        excluded=dict(PROVENANCE),
        # A secret is stored under its credential's id, for one account.
        id_policy="always",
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
    project_areas = ExportKind(
        name="project_areas",
        model=ProjectArea,
        schema=schemas.BundleProjectArea,
        cols=(
            _OWNER,
            _PROJECT,
            Col("area", "area_id", "slug", "data_areas"),
            *_STAMPS,
        ),
        natural_key=("owner", "project", "area"),
        excluded=dict(PROVENANCE),
        id_policy="never",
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
        Col("provider", "provider"),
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
            Col("account", "account_id", "slug", "outside_accounts"),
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
            Col("overridden_by", "overridden_by_user_id", "login", "users"),
            Col("override_attested_at", "override_attested_at", "time"),
            Col("override_expires_at", "override_expires_at", "time"),
            Col("error_budget_policy", "error_budget_policy", "json"),
            Col("created_at", "created_at", "time"),
        ),
        natural_key=("owner", "project", "profile_version"),
        excluded={"computed_tier": "generated", **PROVENANCE},
        children=(_ZONES,),
        sequence_column="profile_version",
    )
    return (
        users,
        identities,
        areas,
        accounts,
        projects,
        project_areas,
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

_PHASES = ChildKind(
    field="phases",
    model=SpecArtifactPhase,
    schema=schemas.BundleArtifactPhase,
    parent_column="artifact_id",
    cols=(
        Col("position", "position"),
        Col("change_class", "change_class"),
        Col("door_class", "door_class"),
    ),
    excluded={
        "owner_id": _SAME_AS_PARENT,
        "project_id": _SAME_AS_PARENT,
        "artifact_id": _SAME_AS_PARENT,
        **PROVENANCE,
    },
    order=("position",),
)


def _record(
    name: str,
    model: type[Base],
    schema: type[BaseModel],
    *specific: Col,
    children: tuple[ChildKind, ...] = (),
    order_by: tuple[str, ...] = ("id",),
    self_reference: str | None = None,
    omitted: tuple[tuple[str, str], ...] = (),
    pointer: tuple[str, str] | None = None,
    project: bool = True,
    extra_excluded: Mapping[str, str] = MappingProxyType({}),
) -> RecordKind:
    cols = (_OWNER, _PROJECT, *specific) if project else (_OWNER, *specific)
    return RecordKind(
        name=name,
        model=model,
        schema=schema,
        cols=cols,
        natural_key=("id",),
        excluded={**extra_excluded, **PROVENANCE},
        children=children,
        order_by=order_by,
        self_reference=self_reference,
        omitted=omitted,
        pointer=pointer,
    )


def _user(bundle: str, column: str) -> Col:
    return Col(bundle, column, "login", "users")


def _repo() -> Col:
    return Col("repo", "repo_binding_id", "slug", "repo_bindings")


def _build_record_kinds() -> tuple[RecordKind, ...]:
    """The record kinds in load order: every reference points to an earlier kind
    (or, within ``tasks``, ``runs``, ``pr_operator_grades`` and ``permission_grants``,
    to an earlier level of the same kind)."""
    overrides = (
        "auto_advance_questions_to_research_override",
        "auto_advance_research_to_design_override",
        "auto_advance_design_to_outline_override",
        "auto_advance_outline_to_implement_override",
    )
    tasks = _record(
        "tasks",
        Task,
        schemas.BundleTask,
        Col("title", "title"),
        Col("task_origin", "task_origin"),
        Col("workflow_profile", "workflow_profile"),
        _user(
            "workflow_profile_overridden_by", "workflow_profile_overridden_by_user_id"
        ),
        Col("parent_task_id", "parent_task_id"),
        Col("lineage_root_id", "lineage_root_id"),
        Col("change_class", "change_class"),
        *(Col(name, name) for name in overrides),
        _user("auto_advance_overridden_by", "auto_advance_overridden_by_user_id"),
        *_STAMPS,
        _VERSION,
        self_reference="parent_task_id",
    )
    artifacts = _record(
        "spec_artifacts",
        SpecArtifact,
        schemas.BundleArtifact,
        Col("task_id", "task_id"),
        Col("seq", "seq"),
        Col("kind", "kind"),
        Col("artifact_class", "artifact_class"),
        Col("slug", "slug"),
        Col("shadow_repo_path", "shadow_repo_path"),
        Col("content_sha256", "content_sha256"),
        Col("blob_object_key", "blob_object_key"),
        Col("created_by_actor_kind", "created_by_actor_kind"),
        _user("created_by", "created_by_user_id"),
        Col("auto_advanced", "auto_advanced"),
        Col("auto_advanced_actor_kind", "auto_advanced_actor_kind"),
        Col("created_at", "created_at", "time"),
        children=(_PHASES,),
    )
    approvals = _record(
        "spec_artifact_approvals",
        SpecArtifactApproval,
        schemas.BundleApproval,
        Col("artifact_id", "artifact_id"),
        Col("action", "action"),
        Col("actor_kind", "actor_kind"),
        _user("user", "user_id"),
        Col("surface", "surface"),
        Col("decided_at", "decided_at", "time"),
    )
    runs = _record(
        "runs",
        Run,
        schemas.BundleRun,
        Col("task_id", "task_id"),
        Col("temporal_workflow_id", "temporal_workflow_id"),
        Col("temporal_run_id", "temporal_run_id"),
        Col("parent_run_id", "parent_run_id"),
        Col("workflow", "workflow_id", "slug", "workflows"),
        Col("workflow_version", "workflow_version"),
        Col("workflow_profile", "workflow_profile"),
        Col("status", "status"),
        Col("current_node_key", "current_node_key"),
        Col("state_object_key", "state_object_key"),
        Col("started_at", "started_at", "time"),
        Col("ended_at", "ended_at", "time"),
        Col("tainted_at", "tainted_at", "time"),
        *_STAMPS,
        self_reference="parent_run_id",
    )
    events = _record(
        "run_events",
        RunEvent,
        schemas.BundleRunEvent,
        Col("run_id", "run_id"),
        Col("seq", "seq"),
        Col("event_type", "event_type"),
        Col("node_key", "node_key"),
        Col("payload", "payload", "json"),
        Col("payload_object_key", "payload_object_key"),
        Col("occurred_at", "occurred_at", "time"),
        order_by=("run_id", "seq"),
    )
    transitions = _record(
        "phase_transitions",
        PhaseTransition,
        schemas.BundleTransition,
        Col("task_id", "task_id"),
        Col("run_id", "run_id"),
        Col("from_phase", "from_phase"),
        Col("to_phase", "to_phase"),
        Col("gated_artifact_id", "gated_artifact_id"),
        Col("auto_advanced", "auto_advanced"),
        Col("auto_advance_basis", "auto_advance_basis"),
        Col("actor_kind", "actor_kind"),
        _user("actor", "actor_user_id"),
        Col("occurred_at", "occurred_at", "time"),
    )
    decisions = _record(
        "decisions",
        Decision,
        schemas.BundleDecision,
        Col("decision_kind", "decision_kind"),
        Col("subject_type", "subject_type"),
        Col("subject_id", "subject_id"),
        Col("outcome", "outcome"),
        Col("reason", "reason"),
        Col("actor_kind", "actor_kind"),
        _user("actor", "actor_user_id"),
        Col("surface", "surface"),
        Col("run_id", "run_id"),
        Col("prompt_object_key", "prompt_object_key"),
        Col("reasoning", "reasoning"),
        Col("research_object_key", "research_object_key"),
        Col("occurred_at", "occurred_at", "time"),
        pointer=("subject_type", "subject_id"),
    )
    evaluations = _record(
        "pr_risk_evaluations",
        risk_models.PrRiskEvaluation,
        schemas.BundleEvaluation,
        _repo(),
        Col("pr_number", "pr_number"),
        Col("base_sha", "base_sha"),
        Col("head_sha", "head_sha"),
        Col("change_stratum", "change_stratum"),
        Col("routing_mode", "routing_mode"),
        Col("stage_facts", "stage_facts", "json"),
        Col("verdict", "verdict"),
        Col("verdict_rule_version", "verdict_rule_version"),
        Col("lineage_root_id", "lineage_root_id"),
        Col("evaluated_at", "evaluated_at", "time"),
    )
    checkpoints = _record(
        "module_review_checkpoints",
        risk_models.ModuleReviewCheckpoint,
        schemas.BundleCheckpoint,
        _repo(),
        Col("module_path", "module_path"),
        Col("last_human_reviewed_sha", "last_human_reviewed_sha"),
        _user("reviewed_by", "reviewed_by_user_id"),
        Col("review_decision_id", "review_decision_id"),
        Col("reviewed_at", "reviewed_at", "time"),
    )
    symbols = _record(
        "dormant_symbol_registry",
        risk_models.DormantSymbolRegistry,
        schemas.BundleDormantSymbol,
        _repo(),
        Col("module_path", "module_path"),
        Col("symbol", "symbol"),
        Col("symbol_kind", "symbol_kind"),
        Col("introduced_sha", "introduced_sha"),
        Col("introduced_evaluation_id", "introduced_evaluation_id"),
        Col("cleared_by_checkpoint_id", "cleared_by_checkpoint_id"),
        Col("cleared_at", "cleared_at", "time"),
        Col("created_at", "created_at", "time"),
    )
    grades = _record(
        "pr_operator_grades",
        risk_models.PrOperatorGrade,
        schemas.BundleGrade,
        Col("evaluation_id", "evaluation_id"),
        Col("verdict", "verdict"),
        Col("severity", "severity"),
        Col("miss_tag", "miss_tag"),
        _user("grader", "grader_user_id"),
        Col("replaces_grade_id", "replaces_grade_id"),
        Col("graded_at", "graded_at", "time"),
        self_reference="replaces_grade_id",
    )
    outcomes = _record(
        "pr_grade_outcomes",
        risk_models.PrGradeOutcome,
        schemas.BundleGradeOutcome,
        Col("grade_id", "grade_id"),
        Col("outcome", "outcome"),
        Col("observed_at", "observed_at", "time"),
        Col("evidence_ref", "evidence_ref"),
    )
    strata = _record(
        "stratum_calibration_state",
        risk_models.StratumCalibrationState,
        schemas.BundleStratumState,
        _repo(),
        Col("zone", "zone"),
        Col("change_stratum", "change_stratum"),
        Col("author_family", "author_family"),
        Col("mode", "mode"),
        Col("alpha", "alpha", "numeric"),
        Col("n_min", "n_min"),
        Col("n_observed", "n_observed"),
        Col("graduated_at", "graduated_at", "time"),
        Col("graduation_expires_at", "graduation_expires_at", "time"),
        Col("graduation_decision_id", "graduation_decision_id"),
        Col("breaker_tripped_at", "breaker_tripped_at", "time"),
        Col("honeypot_frozen_at", "honeypot_frozen_at", "time"),
        Col("canary_sample_rate", "canary_sample_rate", "numeric"),
        Col("e_process_state", "e_process_state", "json"),
        *_STAMPS,
        _VERSION,
    )
    # The audit trail points at projects, runs and subjects without a foreign
    # key (a record outlives the row it names), so those columns stay ids.
    audit = RecordKind(
        name="audit_events",
        model=AuditEvent,
        schema=schemas.BundleAuditEvent,
        cols=(
            _OWNER,
            Col("project_id", "project_id"),
            Col("event_type", "event_type"),
            Col("actor_kind", "actor_kind"),
            _user("actor", "actor_user_id"),
            Col(
                "actor_identity_id",
                "actor_identity_id",
                "plain",
                "user_identities",
                withheld=Withheld(None),
            ),
            Col("surface", "surface"),
            Col("subject_type", "subject_type"),
            Col("subject_id", "subject_id"),
            Col("details", "details", "json"),
            Col("run_id", "run_id"),
            Col("occurred_at", "occurred_at", "time"),
        ),
        natural_key=("id",),
        excluded=dict(PROVENANCE),
        # The import's own audit rows describe the destination database.
        omitted=(("event_type", IMPORT_EVENT_TYPE),),
        pointer=("subject_type", "subject_id"),
    )
    permission_grants = _record(
        "permission_grants",
        PermissionGrant,
        schemas.BundlePermissionGrant,
        Col("binding", "binding_id", "binding_name", "project_integration_bindings"),
        Col("account", "account_id", "slug", "outside_accounts"),
        Col("action_class", "action_class"),
        Col("tool_ref", "tool_ref"),
        Col("targets", "targets", "json"),
        Col("allow_when_tainted", "allow_when_tainted"),
        Col("per_subject_max", "per_subject_max"),
        Col("per_subject_kind", "per_subject_kind"),
        Col("per_window_max", "per_window_max"),
        Col("window_seconds", "window_seconds"),
        Col("total_max", "total_max"),
        Col("expires_at", "expires_at", "time"),
        _user("granted_by", "granted_by_user_id"),
        Col("grant_decision_id", "grant_decision_id"),
        Col("supersedes_grant_id", "supersedes_grant_id"),
        Col("revoked_at", "revoked_at", "time"),
        _user("revoked_by", "revoked_by_user_id"),
        Col("revoke_decision_id", "revoke_decision_id"),
        Col("revoke_reason", "revoke_reason"),
        Col("created_at", "created_at", "time"),
        self_reference="supersedes_grant_id",
    )
    permission_grant_uses = _record(
        "permission_grant_uses",
        PermissionGrantUse,
        schemas.BundlePermissionGrantUse,
        Col("grant_id", "grant_id"),
        Col("run_id", "run_id"),
        Col("idempotency_key", "idempotency_key"),
        Col("subject_key", "subject_key"),
        Col("used_at", "used_at", "time"),
    )
    permission_requests = _record(
        "permission_requests",
        PermissionRequest,
        schemas.BundlePermissionRequest,
        Col("run_id", "run_id"),
        Col("binding", "binding_id", "binding_name", "project_integration_bindings"),
        Col("account", "account_id", "slug", "outside_accounts"),
        Col("credential_ref", "credential_id", "credential_ref", "credentials"),
        Col("action_class", "action_class"),
        Col("tool_ref", "tool_ref"),
        Col("target", "target", "json"),
        Col("envelope_sha256", "envelope_sha256"),
        Col("envelope_object_key", "envelope_object_key"),
        Col("idempotency_key", "idempotency_key"),
        Col("reason", "reason"),
        Col("suggested_grant", "suggested_grant", "json"),
        Col("status", "status"),
        Col("decision_id", "decision_id"),
        _user("decided_by", "decided_by_user_id"),
        Col("decided_at", "decided_at", "time"),
        Col("consumed_at", "consumed_at", "time"),
        Col("expires_at", "expires_at", "time"),
        Col("created_at", "created_at", "time"),
    )
    outside_actions = RecordKind(
        name="outside_actions",
        model=OutsideAction,
        schema=schemas.BundleOutsideAction,
        cols=(
            _OWNER,
            Col("project_id", "project_id"),
            Col("run_id", "run_id"),
            Col("step_key", "step_key"),
            Col("idempotency_key", "idempotency_key"),
            Col("caller_kind", "caller_kind"),
            Col("action_class", "action_class"),
            Col("tool_ref", "tool_ref"),
            Col("binding_id", "binding_id"),
            Col("account_id", "account_id"),
            Col("credential_id", "credential_id"),
            Col("represented_user_id", "represented_user_id"),
            Col("envelope_sha256", "envelope_sha256"),
            Col("envelope_object_key", "envelope_object_key"),
            Col("permission_request_id", "permission_request_id"),
            Col("grant_use_id", "grant_use_id"),
            Col("status", "status"),
            Col("started_at", "started_at", "time"),
            Col("finished_at", "finished_at", "time"),
            Col("external_ref", "external_ref"),
            Col("error_code", "error_code"),
        ),
        natural_key=("id",),
        excluded=dict(PROVENANCE),
    )
    integration_revisions = _record(
        "integration_revisions",
        IntegrationRevision,
        schemas.BundleIntegrationRevision,
        Col("integration_id", "integration_id"),
        Col("revision", "revision"),
        Col("definition", "definition", "json"),
        Col("source_repository", "source_repository"),
        Col("source_release", "source_release"),
        Col("source_commit", "source_commit"),
        Col("image_repository", "image_repository"),
        Col("image_digest", "image_digest"),
        Col("image_platform", "image_platform"),
        Col("publisher_status", "publisher_status"),
        Col("publisher_reason", "publisher_reason"),
        Col("signer_workflow", "signer_workflow"),
        Col("source_ref", "source_ref"),
        Col("lock_sha256", "lock_sha256"),
        Col("scanned_at", "scanned_at", "time"),
        Col("actor_kind", "actor_kind"),
        _user("actor", "actor_user_id"),
        Col("surface", "surface"),
        Col("operator", "operator"),
        Col("created_at", "created_at", "time"),
        order_by=("integration_id", "revision"),
        project=False,
        extra_excluded={"source_version": "generated"},
    )
    integration_tools = _record(
        "integration_tools",
        IntegrationTool,
        schemas.BundleIntegrationTool,
        Col("integration_revision_id", "integration_revision_id"),
        Col("name", "name"),
        Col("title", "title"),
        Col("description", "description"),
        Col("input_schema", "input_schema", "json"),
        Col("output_schema", "output_schema", "json"),
        Col("annotations", "annotations", "json"),
        Col("version", "version"),
        Col("fingerprint", "fingerprint"),
        Col("created_at", "created_at", "time"),
        order_by=("integration_revision_id", "name"),
        project=False,
        extra_excluded={"major": "generated"},
    )
    integration_tool_approvals = _record(
        "integration_tool_approvals",
        IntegrationToolApproval,
        schemas.BundleIntegrationToolApproval,
        Col("integration_tool_id", "integration_tool_id"),
        Col("tool_fingerprint", "tool_fingerprint"),
        Col("sequence", "sequence"),
        Col("action", "action"),
        Col("effect", "effect"),
        Col("replay", "replay"),
        Col("external_prose_fields", "external_prose_fields", "json"),
        Col("approval_sha256", "approval_sha256"),
        Col("reason", "reason"),
        Col("carried_from_id", "carried_from_id"),
        Col("actor_kind", "actor_kind"),
        _user("actor", "actor_user_id"),
        Col("surface", "surface"),
        Col("operator", "operator"),
        Col("created_at", "created_at", "time"),
        order_by=("integration_tool_id", "sequence"),
        project=False,
    )
    integration_activations = _record(
        "integration_activations",
        IntegrationActivation,
        schemas.BundleIntegrationActivation,
        Col("integration_id", "integration_id"),
        Col("integration_revision_id", "integration_revision_id"),
        Col("sequence", "sequence"),
        Col("routine", "routine"),
        Col("actor_kind", "actor_kind"),
        _user("actor", "actor_user_id"),
        Col("surface", "surface"),
        Col("operator", "operator"),
        Col("created_at", "created_at", "time"),
        order_by=("integration_id", "sequence"),
        project=False,
    )
    return (
        tasks,
        artifacts,
        approvals,
        runs,
        events,
        transitions,
        decisions,
        permission_grants,
        permission_grant_uses,
        permission_requests,
        evaluations,
        checkpoints,
        symbols,
        grades,
        outcomes,
        strata,
        outside_actions,
        audit,
        integration_revisions,
        integration_tools,
        integration_tool_approvals,
        integration_activations,
    )


RECORD_KINDS: Final[tuple[RecordKind, ...]] = _build_record_kinds()
"""Every record kind, in the order a records bundle loads them."""

_RECORDS_BY_NAME: Final[Mapping[str, RecordKind]] = MappingProxyType(
    {kind.name: kind for kind in RECORD_KINDS}
)

RECORD_PENDING: Final[frozenset[str]] = frozenset()
"""Record tables that no kind covers yet; empty, and a self-test keeps it empty."""

NOT_EXPORTED: Final[Mapping[str, str]] = MappingProxyType({})
"""Tables that are deliberately never exported, each with its reason."""


def kind_by_name(name: str) -> ExportKind:
    return _BY_NAME[name]


def record_kind_by_name(name: str) -> RecordKind:
    return _RECORDS_BY_NAME[name]


def registered_tables() -> frozenset[str]:
    """Every table a kind or a nested child covers, definitions and records."""
    tables: set[str] = set()
    for kind in (*DEFINITION_KINDS, *RECORD_KINDS):
        tables.add(kind.table)
        tables.update(child.table for child in kind.children)
    return frozenset(tables)

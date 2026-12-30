"""Strict Pydantic models of one bundle row per kind.

Every model forbids unknown fields (so ``origin``, ``import_batch_id`` and
``imported_at`` are refused at every depth, nested children included: only the
importer stamps them) and is strict about scalars. YAML delivers text, so three
types stay lax: timestamps, which must carry a zone, the enum values, which are
checked against the one value set the database ``CHECK`` uses, and nothing else;
``int`` and ``bool`` stay strict.

The seven catalogue kinds extend the matching ``contracts.definitions`` model, so
the bundle accepts exactly what a toolkit definition does, plus the database
columns. They turn the credential-shaped value scan off, because plain text
columns such as ``description`` and ``body`` are not scanned on write and an
import must accept what the write path accepted; the key rule, the URL rule, the
character check and every length cap still apply. All other kinds are plain
models with the same configuration, so ``repo_bindings.clone_url`` can be an
``ssh://git@host/...`` URL.

A validation failure becomes ``ImportRejected`` with the kind, the row's
position, the field location and the rule, never the input.
"""

import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from datetime import datetime
from decimal import Decimal
from functools import cache
from typing import Annotated, Any, ClassVar, Final, TypeVar

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    ValidationError,
    create_model,
    field_validator,
    model_validator,
)

from agent_director_db.base import EARLIEST_TIME, END_OF_TIME
from agent_director_db.enums import (
    ACCOUNT_KIND,
    ACTOR_KIND,
    APPROVAL_ACTION,
    ARTIFACT_CLASS,
    ARTIFACT_KIND,
    AUDIENCE,
    AUTO_ADVANCE_BASIS,
    CHANGE_CLASS,
    CLIENT_SURFACE,
    CREDENTIAL_SCOPE,
    CREDENTIAL_TYPE,
    DECISION_KIND,
    DOOR_CLASS,
    FINANCIAL_COMPLIANCE,
    FIPS199,
    GRADE_OUTCOME,
    GRADE_SEVERITY,
    GRADE_VERDICT,
    GRANT_REVOKE_REASON,
    GRANTABLE_ACTION_CLASS,
    LADDER_PHASE,
    LANDING_POSTURE,
    MISS_TAG,
    OUTSIDE_ACTION_STATUS,
    PERMISSION_REQUEST_REASON,
    PERMISSION_REQUEST_STATUS,
    PLATFORM_ROLE,
    POLICY_LAYER,
    PROJECT_ROLE,
    PROJECT_STATE,
    RISK_TIER,
    ROUTING_MODE,
    RUN_STATUS,
    SAFETY_NETS,
    STRATUM_MODE,
    SYMBOL_KIND,
    TASK_ORIGIN,
    TOOL_APPROVAL_ACTION,
    TOOL_EFFECT,
    TOOL_REPLAY,
    USER_IDENTITY_SURFACE,
    VERIFICATION_ORACLE,
    WORKFLOW_PROFILE,
    ActionClass,
    CallerKind,
    IntegrationAccess,
    PublisherStatus,
    SubjectKind,
    TextEnum,
)
from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.models.config_schemas import (
    RowValidationError,
    is_login,
    is_not_an_id,
)
from agent_director_db.models.tools import (
    IntegrationToolApprovalRow,
    IntegrationToolRow,
)
from agent_director_db.yamlio.errors import ImportRejected
from contracts.definitions import (
    AgentDefinition,
    BlockDefinition,
    InstructionProfileDefinition,
    IntegrationDefinition,
    LogicalModelDefinition,
    ModelDeployment,
    Name,
    Slug,
    VariantDefinition,
    WorkflowDefinition,
    scan_secret_values,
)
from contracts.uids import (
    FIRST_PARTY_PREFIXES,
    AgentId,
    ApprovalId,
    ArtifactId,
    AuditEventId,
    BatteryId,
    BatteryRevisionId,
    BindingId,
    BlockId,
    CredentialId,
    DataAreaId,
    DecisionId,
    DormantSymbolId,
    GradeOutcomeId,
    InstructionProfileId,
    IntegrationActivationId,
    IntegrationId,
    IntegrationRevisionId,
    IntegrationToolApprovalId,
    IntegrationToolId,
    LogicalModelId,
    OperatorGradeId,
    OutsideAccountId,
    OutsideActionId,
    PermissionGrantId,
    PermissionGrantUseId,
    PermissionRequestId,
    PolicyId,
    PolicyRevisionId,
    ProjectId,
    RepoBindingId,
    ReviewCheckpointId,
    RiskEvaluationId,
    RiskProfileId,
    RunEventId,
    RunId,
    StratumStateId,
    TaskId,
    TransitionId,
    UserId,
    UserIdentityId,
    VariantId,
    WorkflowId,
    ZoneOverrideId,
)

__all__ = [
    "BundleModel",
    "JsonObject",
    "Timestamp",
    "binding_model",
    "describe_validation_error",
    "validate_rows",
]


def _in_the_allowed_years(value: datetime) -> datetime:
    if not EARLIEST_TIME <= value < END_OF_TIME:
        raise ValueError("a time outside the years the database accepts")
    return value


Timestamp = Annotated[
    AwareDatetime, Field(strict=False), AfterValidator(_in_the_allowed_years)
]
"""A timestamp with a zone. YAML gives text, so this one is lax."""

JsonObject = dict[str, JsonValue]
_Row = TypeVar("_Row", bound=BaseModel)


def _member_of(spec: TextEnum) -> Callable[[str], str]:
    values = frozenset(spec.values)

    def check(value: str) -> str:
        if value not in values:
            raise ValueError("not an allowed value")
        return value

    return check


PlatformRoleValue = Annotated[str, AfterValidator(_member_of(PLATFORM_ROLE))]
ProjectRoleValue = Annotated[str, AfterValidator(_member_of(PROJECT_ROLE))]
ProjectStateValue = Annotated[str, AfterValidator(_member_of(PROJECT_STATE))]
WorkflowProfileValue = Annotated[str, AfterValidator(_member_of(WORKFLOW_PROFILE))]
SurfaceValue = Annotated[str, AfterValidator(_member_of(USER_IDENTITY_SURFACE))]
CredentialScopeValue = Annotated[str, AfterValidator(_member_of(CREDENTIAL_SCOPE))]
CredentialTypeValue = Annotated[str, AfterValidator(_member_of(CREDENTIAL_TYPE))]
AccountKindValue = Annotated[str, AfterValidator(_member_of(ACCOUNT_KIND))]
PolicyLayerValue = Annotated[str, AfterValidator(_member_of(POLICY_LAYER))]
RiskTierValue = Annotated[str, AfterValidator(_member_of(RISK_TIER))]
AudienceValue = Annotated[str, AfterValidator(_member_of(AUDIENCE))]
FinancialComplianceValue = Annotated[
    str, AfterValidator(_member_of(FINANCIAL_COMPLIANCE))
]
Fips199Value = Annotated[str, AfterValidator(_member_of(FIPS199))]
SafetyNetsValue = Annotated[str, AfterValidator(_member_of(SAFETY_NETS))]
VerificationOracleValue = Annotated[
    str, AfterValidator(_member_of(VERIFICATION_ORACLE))
]
LandingPostureValue = Annotated[str, AfterValidator(_member_of(LANDING_POSTURE))]
GrantableActionClassValue = Annotated[
    str, AfterValidator(_member_of(GRANTABLE_ACTION_CLASS))
]
GrantRevokeReasonValue = Annotated[str, AfterValidator(_member_of(GRANT_REVOKE_REASON))]
PermissionRequestStatusValue = Annotated[
    str, AfterValidator(_member_of(PERMISSION_REQUEST_STATUS))
]
PermissionRequestReasonValue = Annotated[
    str, AfterValidator(_member_of(PERMISSION_REQUEST_REASON))
]
OutsideActionStatusValue = Annotated[
    str, AfterValidator(_member_of(OUTSIDE_ACTION_STATUS))
]
ActionClassValue = Annotated[ActionClass, Field(strict=False)]
CallerKindValue = Annotated[CallerKind, Field(strict=False)]
SubjectKindValue = Annotated[SubjectKind, Field(strict=False)]
PublisherStatusValue = Annotated[PublisherStatus, Field(strict=False)]
ToolApprovalActionValue = Annotated[
    str, AfterValidator(_member_of(TOOL_APPROVAL_ACTION))
]
ToolEffectValue = Annotated[str, AfterValidator(_member_of(TOOL_EFFECT))]
ToolReplayValue = Annotated[str, AfterValidator(_member_of(TOOL_REPLAY))]


class BundleModel(BaseModel):
    """Base of every bundle row that is not a catalogue definition."""

    model_config = ConfigDict(
        extra="forbid", strict=True, hide_input_in_errors=True, populate_by_name=False
    )


# --- Identity ---------------------------------------------------------------------


class BundleUser(BundleModel):
    id: UserId | None = None
    login: str
    display_name: str
    is_active: bool
    is_break_glass: bool
    platform_role: PlatformRoleValue
    created_at: Timestamp
    updated_at: Timestamp
    version: int

    @field_validator("login")
    @classmethod
    def _login_rules(cls, value: str) -> str:
        if not is_login(value):
            raise ValueError("a login is not blank or padded and holds no slash")
        if value != value.lower():
            raise ValueError("a login is lowercase")
        if not is_not_an_id(value):
            raise ValueError("a login is never an id")
        return value


class BundleUserIdentity(BundleModel):
    id: UserIdentityId | None = None
    owner: str
    user: str
    surface: SurfaceValue
    external_id: str
    tailnet: str | None
    verified_at: Timestamp | None
    created_at: Timestamp
    updated_at: Timestamp


class BundleDataArea(BundleModel):
    id: DataAreaId | None = None
    owner: str
    slug: Slug
    name: Name
    created_at: Timestamp
    updated_at: Timestamp
    version: int


class BundleOutsideAccount(BundleModel):
    id: OutsideAccountId | None = None
    owner: str
    slug: Slug
    name: Name
    provider: Slug
    kind: AccountKindValue
    represents: str | None
    area: Slug
    created_at: Timestamp
    updated_at: Timestamp
    version: int


class BundleProject(BundleModel):
    id: ProjectId | None = None
    owner: str
    slug: Slug
    name: str
    state: ProjectStateValue
    archived_at: Timestamp | None
    goals: str | None
    validation_pipeline: list[JsonObject]
    default_workflow_profile: WorkflowProfileValue
    auto_advance_questions_to_research: bool
    auto_advance_research_to_design: bool
    auto_advance_design_to_outline: bool
    auto_advance_outline_to_implement: bool
    created_at: Timestamp
    updated_at: Timestamp
    version: int


class BundleProjectArea(BundleModel):
    owner: str
    project: Slug
    area: Slug
    created_at: Timestamp
    updated_at: Timestamp


class BundleProjectMember(BundleModel):
    owner: str
    project: Slug
    user: str
    role: ProjectRoleValue
    created_at: Timestamp
    updated_at: Timestamp


class BundleRepoBinding(BundleModel):
    id: RepoBindingId | None = None
    owner: str
    project: Slug
    slug: Slug
    clone_url: str
    default_branch: str
    role_label: str | None
    position: int
    created_at: Timestamp
    updated_at: Timestamp
    version: int


class BundleCredential(BundleModel):
    id: CredentialId | None = None
    owner: str
    project: Slug | None
    slug: Slug
    scope: CredentialScopeValue
    credential_type: CredentialTypeValue
    integration: Slug | None
    account: Slug | None
    rotated_at: Timestamp | None
    revoked_at: Timestamp | None
    created_at: Timestamp
    updated_at: Timestamp
    version: int


# --- Catalogue --------------------------------------------------------------------


class _CatalogueFields(BaseModel):
    """The columns a catalogue definition has beyond its contracts fields."""

    model_config = ConfigDict(strict=True)
    # Descriptions, instructions and passthrough JSON are not scanned for
    # credential-shaped text, as on the write path; the value objects that are
    # (transport, contract, tool scope, deployment query parameters) are scanned
    # by the validators below.
    __value_scan__: ClassVar[bool] = False

    owner: str
    is_global: bool
    overrides: Slug | None = None
    created_at: Timestamp
    updated_at: Timestamp
    version: int
    seed_key: str | None = None
    seed_version: str | None = None
    seed_content_hash: str | None = None

    @model_validator(mode="after")
    def _seed_all_or_none(self) -> "_CatalogueFields":
        seeds = (self.seed_key, self.seed_version, self.seed_content_hash)
        if any(value is None for value in seeds) and any(
            value is not None for value in seeds
        ):
            raise ValueError("the seed columns are all set or all empty")
        return self


class BundleModelDeployment(ModelDeployment):
    """A deployment with its credential reference and row columns.

    The field is ``credential_ref``, never ``credential``: the shared guard
    rejects a bare ``credential`` key at any depth.
    """

    model_config = ConfigDict(strict=True)
    __value_scan__: ClassVar[bool] = False

    credential_ref: Slug | None = None
    created_at: Timestamp
    updated_at: Timestamp
    version: int

    @model_validator(mode="after")
    def _scan_query_param_values(self) -> "BundleModelDeployment":
        scan_secret_values(list(self.query_params.values()))
        return self


class BundleIntegration(_CatalogueFields, IntegrationDefinition):
    id: IntegrationId | None = None

    @model_validator(mode="after")
    def _scan_transport(self) -> "BundleIntegration":
        scan_secret_values(self.transport)
        return self


class BundleLogicalModel(_CatalogueFields, LogicalModelDefinition):
    id: LogicalModelId | None = None
    # The minimum is restated: an override drops the parent's constraint.
    deployments: Annotated[  # pyrefly: ignore[bad-override]
        list[BundleModelDeployment], Field(min_length=1)
    ]


class BundleInstructionProfile(_CatalogueFields, InstructionProfileDefinition):
    id: InstructionProfileId | None = None


class BundleVariant(_CatalogueFields, VariantDefinition):
    id: VariantId | None = None


class BundleAgent(_CatalogueFields, AgentDefinition):
    id: AgentId | None = None

    @model_validator(mode="after")
    def _scan_tool_scope(self) -> "BundleAgent":
        scan_secret_values(self.default_tool_scope)
        return self


class BundleBlock(_CatalogueFields, BlockDefinition):
    id: BlockId | None = None

    @model_validator(mode="after")
    def _scan_contract(self) -> "BundleBlock":
        scan_secret_values(self.contract)
        return self


class BundleWorkflow(_CatalogueFields, WorkflowDefinition):
    id: WorkflowId | None = None


# --- Bindings ---------------------------------------------------------------------


class BundleCredentialRef(BundleModel):
    """A credential named by scope and slug, so a global and a project credential
    with one slug can never be mistaken for each other."""

    scope: CredentialScopeValue
    slug: Slug


def binding_model(entity: str) -> type[BaseModel]:
    """The bundle model of ``project_<entity>_bindings`` for a binding entity table.

    The reference field is the entity column without ``_id``; an integration
    binding also carries its name, its access, its account and its credential.
    """
    binding = BINDING_ENTITIES[entity]
    reference = entity_column(binding.__tablename__).removesuffix("_id")
    fields: dict[str, Any] = {
        "id": (BindingId | None, None),
        "owner": (str, ...),
        "project": (Slug, ...),
        reference: (Slug, ...),
        "auto_created": (bool, ...),
        "config": (JsonObject, ...),
        "created_at": (Timestamp, ...),
        "updated_at": (Timestamp, ...),
        "version": (int, ...),
    }
    if entity == "integrations":
        fields["name"] = (Slug, ...)
        fields["access"] = (IntegrationAccess, Field(strict=False))
        fields["account"] = (Slug | None, ...)
        fields["credential_ref"] = (BundleCredentialRef | None, ...)
    return create_model(  # type: ignore[call-overload]
        f"Bundle{binding.__name__}", __base__=BundleModel, **fields
    )


# --- OpenAPPA ---------------------------------------------------------------------


class _RevisionFields(BundleModel):
    revision: int
    toml_source: str
    toml_sha256: str
    published_by: str | None
    published_at: Timestamp | None
    created_at: Timestamp

    @model_validator(mode="after")
    def _consistent(self) -> "_RevisionFields":
        digest = hashlib.sha256(self.toml_source.encode("utf-8")).hexdigest()
        if digest != self.toml_sha256:
            raise ValueError("toml_sha256 does not match toml_source")
        if (self.published_at is None) != (self.published_by is None):
            raise ValueError("published_at and published_by are set together")
        return self


class BundlePolicyRevision(_RevisionFields):
    id: PolicyRevisionId | None = None


class BundleBatteryRevision(_RevisionFields):
    id: BatteryRevisionId | None = None


class _OpenappaFields(BundleModel):
    owner: str
    slug: Slug
    name: Name
    description: Annotated[str, Field(max_length=2048)] | None
    is_global: bool
    overrides: Slug | None
    created_at: Timestamp
    updated_at: Timestamp
    version: int
    seed_key: str | None
    seed_version: str | None
    seed_content_hash: str | None


class BundlePolicy(_OpenappaFields):
    id: PolicyId | None = None
    layer: PolicyLayerValue
    agent: Slug | None
    revisions: list[BundlePolicyRevision]


class BundleBattery(_OpenappaFields):
    id: BatteryId | None = None
    integration: Slug | None
    revisions: list[BundleBatteryRevision]


# --- Risk profiles ------------------------------------------------------------------


class BundleZoneOverride(BundleModel):
    id: ZoneOverrideId | None = None
    repo: Slug
    path_glob: str
    tier: RiskTierValue
    justification: str | None
    attested_by: str | None
    attested_at: Timestamp | None
    expires_at: Timestamp | None
    created_at: Timestamp


class BundleRiskProfile(BundleModel):
    id: RiskProfileId | None = None
    owner: str
    project: Slug
    profile_version: int
    prescan_facts: JsonObject
    inferred_floor_tier: RiskTierValue
    audience: AudienceValue
    financial_compliance: FinancialComplianceValue
    fips199: Fips199Value
    safety_nets: SafetyNetsValue
    verification_oracle: VerificationOracleValue
    landing_posture: LandingPostureValue
    answered_by: str
    override_tier: RiskTierValue | None
    override_justification: str | None
    overridden_by: str | None
    override_attested_at: Timestamp | None
    override_expires_at: Timestamp | None
    error_budget_policy: JsonObject | None
    created_at: Timestamp
    path_zone_overrides: list[BundleZoneOverride]


# --- Records ------------------------------------------------------------------------
#
# A record row names definitions by login and slug and other records by id. A
# pointer (an audit row's project, run and subject) is an id with no row behind
# it that has to exist, so it is checked for its shape only.

_FIRST_PARTY_ID = re.compile(
    "(?:" + "|".join(sorted(FIRST_PARTY_PREFIXES.values())) + ")-[a-z][a-z0-9]{23}"
)


def _first_party_id(value: str) -> str:
    if _FIRST_PARTY_ID.fullmatch(value) is None:
        raise ValueError("not a first-party id")
    return value


PointerId = Annotated[str, AfterValidator(_first_party_id)]
FixedDecimal = Annotated[Decimal, Field(strict=False, allow_inf_nan=False)]
"""A ``numeric`` value. YAML gives fixed-scale text, so this one is lax."""

TaskOriginValue = Annotated[str, AfterValidator(_member_of(TASK_ORIGIN))]
ChangeClassValue = Annotated[str, AfterValidator(_member_of(CHANGE_CLASS))]
DoorClassValue = Annotated[str, AfterValidator(_member_of(DOOR_CLASS))]
ArtifactKindValue = Annotated[str, AfterValidator(_member_of(ARTIFACT_KIND))]
ArtifactClassValue = Annotated[str, AfterValidator(_member_of(ARTIFACT_CLASS))]
ActorKindValue = Annotated[str, AfterValidator(_member_of(ACTOR_KIND))]
ApprovalActionValue = Annotated[str, AfterValidator(_member_of(APPROVAL_ACTION))]
ClientSurfaceValue = Annotated[str, AfterValidator(_member_of(CLIENT_SURFACE))]
LadderPhaseValue = Annotated[str, AfterValidator(_member_of(LADDER_PHASE))]
AutoAdvanceBasisValue = Annotated[str, AfterValidator(_member_of(AUTO_ADVANCE_BASIS))]
RunStatusValue = Annotated[str, AfterValidator(_member_of(RUN_STATUS))]
DecisionKindValue = Annotated[str, AfterValidator(_member_of(DECISION_KIND))]
RoutingModeValue = Annotated[str, AfterValidator(_member_of(ROUTING_MODE))]
SymbolKindValue = Annotated[str, AfterValidator(_member_of(SYMBOL_KIND))]
GradeVerdictValue = Annotated[str, AfterValidator(_member_of(GRADE_VERDICT))]
GradeSeverityValue = Annotated[str, AfterValidator(_member_of(GRADE_SEVERITY))]
MissTagValue = Annotated[str, AfterValidator(_member_of(MISS_TAG))]
GradeOutcomeValue = Annotated[str, AfterValidator(_member_of(GRADE_OUTCOME))]
StratumModeValue = Annotated[str, AfterValidator(_member_of(STRATUM_MODE))]


class BundleTask(BundleModel):
    id: TaskId | None = None
    owner: str
    project: Slug
    title: str
    task_origin: TaskOriginValue
    workflow_profile: WorkflowProfileValue
    workflow_profile_overridden_by: str | None
    parent_task_id: TaskId | None
    lineage_root_id: TaskId
    change_class: ChangeClassValue | None
    auto_advance_questions_to_research_override: bool | None
    auto_advance_research_to_design_override: bool | None
    auto_advance_design_to_outline_override: bool | None
    auto_advance_outline_to_implement_override: bool | None
    auto_advance_overridden_by: str | None
    created_at: Timestamp
    updated_at: Timestamp
    version: int


class BundleArtifactPhase(BundleModel):
    position: int
    change_class: ChangeClassValue
    door_class: DoorClassValue


class BundleArtifact(BundleModel):
    id: ArtifactId | None = None
    owner: str
    project: Slug
    task_id: TaskId
    seq: int
    kind: ArtifactKindValue
    artifact_class: ArtifactClassValue
    slug: Slug
    shadow_repo_path: str
    content_sha256: str
    blob_object_key: str | None
    created_by_actor_kind: ActorKindValue
    created_by: str | None
    auto_advanced: bool
    auto_advanced_actor_kind: ActorKindValue | None
    created_at: Timestamp
    phases: list[BundleArtifactPhase]


class BundleApproval(BundleModel):
    id: ApprovalId | None = None
    owner: str
    project: Slug
    artifact_id: ArtifactId
    action: ApprovalActionValue
    actor_kind: ActorKindValue
    user: str | None
    surface: ClientSurfaceValue
    decided_at: Timestamp


class BundleRun(BundleModel):
    id: RunId | None = None
    owner: str
    project: Slug
    task_id: TaskId | None
    temporal_workflow_id: str
    temporal_run_id: str
    parent_run_id: RunId | None
    workflow: Slug | None
    workflow_version: int | None
    workflow_profile: WorkflowProfileValue | None
    status: RunStatusValue
    current_node_key: str | None
    state_object_key: str | None
    started_at: Timestamp
    ended_at: Timestamp | None
    tainted_at: Timestamp | None
    created_at: Timestamp
    updated_at: Timestamp


class BundleRunEvent(BundleModel):
    id: RunEventId | None = None
    owner: str
    project: Slug
    run_id: RunId
    seq: int
    event_type: str
    node_key: str | None
    payload: JsonObject
    payload_object_key: str | None
    occurred_at: Timestamp


class BundleTransition(BundleModel):
    id: TransitionId | None = None
    owner: str
    project: Slug
    task_id: TaskId
    run_id: RunId | None
    from_phase: LadderPhaseValue
    to_phase: LadderPhaseValue
    gated_artifact_id: ArtifactId | None
    auto_advanced: bool
    auto_advance_basis: AutoAdvanceBasisValue | None
    actor_kind: ActorKindValue
    actor: str | None
    occurred_at: Timestamp


class BundleDecision(BundleModel):
    id: DecisionId | None = None
    owner: str
    project: Slug | None
    decision_kind: DecisionKindValue
    subject_type: str
    subject_id: PointerId
    outcome: str
    reason: str
    actor_kind: ActorKindValue
    actor: str | None
    surface: ClientSurfaceValue
    run_id: RunId | None
    prompt_object_key: str | None
    reasoning: str | None
    research_object_key: str | None
    occurred_at: Timestamp


class BundleEvaluation(BundleModel):
    id: RiskEvaluationId | None = None
    owner: str
    project: Slug
    repo: Slug
    pr_number: int
    base_sha: str
    head_sha: str
    change_stratum: str
    routing_mode: RoutingModeValue
    stage_facts: JsonObject
    verdict: str
    verdict_rule_version: str
    lineage_root_id: TaskId | None
    evaluated_at: Timestamp


class BundleCheckpoint(BundleModel):
    id: ReviewCheckpointId | None = None
    owner: str
    project: Slug
    repo: Slug
    module_path: str
    last_human_reviewed_sha: str
    reviewed_by: str
    review_decision_id: DecisionId
    reviewed_at: Timestamp


class BundleDormantSymbol(BundleModel):
    id: DormantSymbolId | None = None
    owner: str
    project: Slug
    repo: Slug
    module_path: str
    symbol: str
    symbol_kind: SymbolKindValue
    introduced_sha: str
    introduced_evaluation_id: RiskEvaluationId
    cleared_by_checkpoint_id: ReviewCheckpointId | None
    cleared_at: Timestamp | None
    created_at: Timestamp


class BundleGrade(BundleModel):
    id: OperatorGradeId | None = None
    owner: str
    project: Slug
    evaluation_id: RiskEvaluationId
    verdict: GradeVerdictValue
    severity: GradeSeverityValue | None
    miss_tag: MissTagValue | None
    grader: str
    replaces_grade_id: OperatorGradeId | None
    graded_at: Timestamp


class BundleGradeOutcome(BundleModel):
    id: GradeOutcomeId | None = None
    owner: str
    project: Slug
    grade_id: OperatorGradeId
    outcome: GradeOutcomeValue
    observed_at: Timestamp
    evidence_ref: str


class BundleStratumState(BundleModel):
    id: StratumStateId | None = None
    owner: str
    project: Slug
    repo: Slug
    zone: str
    change_stratum: str
    author_family: str
    mode: StratumModeValue
    alpha: FixedDecimal
    n_min: int
    n_observed: int
    graduated_at: Timestamp | None
    graduation_expires_at: Timestamp | None
    graduation_decision_id: DecisionId | None
    breaker_tripped_at: Timestamp | None
    honeypot_frozen_at: Timestamp | None
    canary_sample_rate: FixedDecimal
    e_process_state: JsonObject
    created_at: Timestamp
    updated_at: Timestamp
    version: int


class BundleAuditEvent(BundleModel):
    id: AuditEventId | None = None
    owner: str
    project_id: ProjectId | None
    event_type: str
    actor_kind: ActorKindValue
    actor: str | None
    actor_identity_id: UserIdentityId | None
    surface: ClientSurfaceValue
    subject_type: str | None
    subject_id: PointerId | None
    details: JsonObject
    run_id: RunId | None
    occurred_at: Timestamp


class BundlePermissionGrant(BundleModel):
    id: PermissionGrantId | None = None
    owner: str
    project: Slug
    binding: str
    account: Slug
    action_class: GrantableActionClassValue
    tool_ref: str
    targets: list[JsonObject]
    allow_when_tainted: bool
    per_subject_max: int | None
    per_subject_kind: SubjectKindValue | None
    per_window_max: int | None
    window_seconds: int | None
    total_max: int | None
    expires_at: Timestamp | None
    granted_by: str
    grant_decision_id: DecisionId
    supersedes_grant_id: PermissionGrantId | None
    revoked_at: Timestamp | None
    revoked_by: str | None
    revoke_decision_id: DecisionId | None
    revoke_reason: GrantRevokeReasonValue | None
    created_at: Timestamp


class BundlePermissionGrantUse(BundleModel):
    id: PermissionGrantUseId | None = None
    owner: str
    project: Slug
    grant_id: PermissionGrantId
    run_id: RunId
    idempotency_key: str
    subject_key: str
    used_at: Timestamp


class BundlePermissionRequest(BundleModel):
    id: PermissionRequestId | None = None
    owner: str
    project: Slug
    run_id: RunId
    binding: str
    account: Slug
    credential_ref: BundleCredentialRef
    action_class: ActionClassValue
    tool_ref: str
    target: JsonObject
    envelope_sha256: str
    envelope_object_key: str
    idempotency_key: str
    reason: PermissionRequestReasonValue
    suggested_grant: JsonObject | None
    status: PermissionRequestStatusValue
    decision_id: DecisionId | None
    decided_by: str | None
    decided_at: Timestamp | None
    consumed_at: Timestamp | None
    expires_at: Timestamp
    created_at: Timestamp


class BundleOutsideAction(BundleModel):
    id: OutsideActionId | None = None
    owner: str
    project_id: ProjectId
    run_id: RunId
    step_key: str | None
    idempotency_key: str
    caller_kind: CallerKindValue
    action_class: ActionClassValue
    tool_ref: str
    binding_id: BindingId
    account_id: OutsideAccountId
    credential_id: CredentialId | None
    represented_user_id: UserId | None
    envelope_sha256: str
    envelope_object_key: str
    permission_request_id: PermissionRequestId | None
    grant_use_id: PermissionGrantUseId | None
    status: OutsideActionStatusValue
    started_at: Timestamp
    finished_at: Timestamp | None
    external_ref: str | None
    error_code: str | None


class BundleIntegrationRevision(BundleModel):
    id: IntegrationRevisionId | None = None
    owner: str
    integration_id: IntegrationId
    revision: int
    definition: JsonObject
    source_repository: str
    source_release: str
    source_commit: str
    image_repository: str
    image_digest: str
    image_platform: str
    publisher_status: PublisherStatusValue
    publisher_reason: str | None
    signer_workflow: str | None
    source_ref: str | None
    lock_sha256: str
    scanned_at: Timestamp
    actor_kind: ActorKindValue
    actor: str | None
    surface: ClientSurfaceValue
    operator: str
    created_at: Timestamp


class BundleIntegrationTool(BundleModel):
    id: IntegrationToolId | None = None
    owner: str
    integration_revision_id: IntegrationRevisionId
    name: str
    title: str | None
    description: str | None
    input_schema: JsonObject
    output_schema: JsonObject | None
    annotations: JsonObject | None
    version: str
    fingerprint: str
    created_at: Timestamp

    @model_validator(mode="after")
    def _validate_tool_row(self) -> "BundleIntegrationTool":
        IntegrationToolRow.model_validate(
            {
                "name": self.name,
                "title": self.title,
                "description": self.description,
                "input_schema": self.input_schema,
                "output_schema": self.output_schema,
                "annotations": self.annotations,
                "version": self.version,
                "fingerprint": self.fingerprint,
            }
        )
        return self


class BundleIntegrationToolApproval(BundleModel):
    id: IntegrationToolApprovalId | None = None
    owner: str
    integration_tool_id: IntegrationToolId
    tool_fingerprint: str
    sequence: int
    action: ToolApprovalActionValue
    effect: ToolEffectValue | None
    replay: ToolReplayValue | None
    external_prose_fields: list[str] | None
    approval_sha256: str | None
    reason: str | None
    carried_from_id: IntegrationToolApprovalId | None
    actor_kind: ActorKindValue
    actor: str | None
    surface: ClientSurfaceValue
    operator: str
    created_at: Timestamp

    @model_validator(mode="after")
    def _validate_approval_row(self) -> "BundleIntegrationToolApproval":
        IntegrationToolApprovalRow.model_validate(
            {
                "action": self.action,
                "effect": self.effect,
                "replay": self.replay,
                "tool_fingerprint": self.tool_fingerprint,
                "external_prose_fields": self.external_prose_fields,
                "approval_sha256": self.approval_sha256,
            }
        )
        return self


class BundleIntegrationActivation(BundleModel):
    id: IntegrationActivationId | None = None
    owner: str
    integration_id: IntegrationId
    integration_revision_id: IntegrationRevisionId
    sequence: int
    routine: bool
    actor_kind: ActorKindValue
    actor: str | None
    surface: ClientSurfaceValue
    operator: str
    created_at: Timestamp


# --- Validation --------------------------------------------------------------------

_MESSAGES: Final[Mapping[str, str]] = {
    "extra_forbidden": "an unknown field is not allowed",
    "missing": "a required field is missing",
    "value_error": "the value was rejected by a validation rule",
    "assertion_error": "the value was rejected by a validation rule",
    "string_pattern_mismatch": "a string does not match the required pattern",
    "string_too_long": "a string is too long",
    "string_too_short": "a string is too short",
    "too_short": "a list is too short",
    "too_long": "a list is too long",
    "bool_type": "a boolean is required",
    "int_type": "an integer is required",
    "string_type": "text is required",
    "dict_type": "a mapping is required",
    "list_type": "a list is required",
    "model_type": "a mapping is required",
    "none_required": "the value must be empty",
    "datetime_type": "a timestamp is required",
    "datetime_parsing": "the timestamp is not valid",
    "datetime_from_date_parsing": "the timestamp is not valid",
    "timezone_aware": "the timestamp needs a time zone",
    "json_type": "the value is not JSON data",
    "int_parsing": "an integer is required",
    "greater_than_equal": "a number is too small",
    "less_than_equal": "a number is too large",
    "literal_error": "the value is not allowed",
    "enum": "the value is not allowed",
    "union_tag_invalid": "the value is not allowed",
}


@cache
def _declared_names(model: type[BaseModel]) -> frozenset[str]:
    """Every property name the model's schema declares, by alias."""
    names: set[str] = set()
    document: object = None
    with suppress(Exception):
        document = model.model_json_schema(by_alias=True)
    stack: list[object] = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                names.update(key for key in properties if isinstance(key, str))
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return frozenset(names)


def describe_validation_error(
    kind: str, index: int, model: type[BaseModel], error: ValidationError
) -> str:
    """Name the kind, the row, the field and the rule of the first error.

    A location part the schema does not declare may be a submitted key, so it is
    written ``*``; a submitted unknown field is always ``*``.
    """
    details = error.errors(
        include_url=False, include_context=False, include_input=False
    )
    if not details:
        return f"{kind}[{index}]: the row was rejected"
    first = details[0]
    known = _declared_names(model)
    kind_of_error = first["type"]
    parts: list[str] = []
    for position, item in enumerate(first["loc"]):
        if isinstance(item, int):
            parts.append(f"[{item}]")
        elif item in known and not (
            kind_of_error == "extra_forbidden" and position == len(first["loc"]) - 1
        ):
            parts.append(f".{item}")
        else:
            parts.append(".*")
    where = "".join(parts).lstrip(".")
    message = _MESSAGES.get(kind_of_error, "the value was rejected")
    return (
        f"{kind}[{index}]{': ' + where if where else ''}: {message} ({kind_of_error})"
    )


def validate_rows(kind: str, model: type[_Row], rows: Sequence[object]) -> list[_Row]:
    """Validate every row of ``kind``; the first failure raises ``ImportRejected``.

    Rows are validated with ``by_alias=True, by_name=False`` so a field written
    by its Python name (``from_`` for ``from``) is refused.
    """
    validated: list[_Row] = []
    for index, row in enumerate(rows):
        failure: str | None = None
        try:
            validated.append(model.model_validate(row, by_alias=True, by_name=False))
        except ValidationError as error:
            failure = describe_validation_error(kind, index, model, error)
        except RowValidationError as error:
            failure = f"{kind}[{index}]: {error}"
        if failure is not None:
            raise ImportRejected(failure)
    return validated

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
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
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

from agent_director_db.enums import (
    AUDIENCE,
    CREDENTIAL_SCOPE,
    CREDENTIAL_TYPE,
    FINANCIAL_COMPLIANCE,
    FIPS199,
    LANDING_POSTURE,
    PLATFORM_ROLE,
    POLICY_LAYER,
    PROJECT_ROLE,
    PROJECT_STATE,
    RISK_TIER,
    SAFETY_NETS,
    USER_IDENTITY_SURFACE,
    VERIFICATION_ORACLE,
    WORKFLOW_PROFILE,
    TextEnum,
)
from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.models.config_schemas import RowValidationError, is_not_an_id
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
    AgentId,
    BatteryId,
    BatteryRevisionId,
    BindingId,
    BlockId,
    CredentialId,
    InstructionProfileId,
    IntegrationId,
    LogicalModelId,
    PolicyId,
    PolicyRevisionId,
    ProjectId,
    RepoBindingId,
    RiskProfileId,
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

Timestamp = Annotated[AwareDatetime, Field(strict=False)]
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
    binding also carries its credential.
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
    override_by: str | None
    override_attested_at: Timestamp | None
    override_expires_at: Timestamp | None
    error_budget_policy: JsonObject | None
    created_at: Timestamp
    path_zone_overrides: list[BundleZoneOverride]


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

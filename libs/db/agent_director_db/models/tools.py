"""Tool registry: staged integration revisions, tools, approvals, and activations.

All four tables are owner-scoped, append-only, and carry ``ImportProvenance``.
Every reference between owner-scoped rows is a composite foreign key on
``(owner_id, ...)`` with ``ON DELETE RESTRICT``. Status is derived from the
newest ``sequence`` row in ``integration_activations`` and
``integration_tool_approvals`` rather than stored as a mutable column.

``integration_tool_approvals.carried_from_id`` intentionally has no foreign key
so that sequence-ordered restore works; it is format-checked and cannot equal
``id``. Any caller dereferencing ``carried_from_id`` must scope the lookup by
``owner_id = current_row.owner_id``.
"""

import hashlib
import re
from collections.abc import Sequence
from datetime import datetime
from typing import Annotated, Any, Self

from pydantic import AfterValidator, Field, StringConstraints, model_validator
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Computed,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    mixin_table_args,
    not_blank_sql,
)
from agent_director_db.enums import (
    ACTOR_KIND,
    CLIENT_SURFACE,
    TOOL_APPROVAL_ACTION,
    TOOL_EFFECT,
    TOOL_REPLAY,
    PublisherStatus,
    ToolApprovalAction,
    ToolEffect,
    ToolReplay,
    enum_check,
)
from agent_director_db.ids import id_check_sql
from agent_director_db.models.catalogue import (
    _checked_pattern,
    image_repository_check_sql,
)
from agent_director_db.models.config_schemas import (
    register_row_schema,
    register_text_guard,
)
from contracts import uids
from contracts.definitions import (
    TOOL_NAME_PATTERN,
    DefinitionModel,
    IntegrationDefinition,
)
from contracts.tools import (
    MAX_DESCRIPTION,
    MAX_TITLE,
    DiscoveredTool,
    canonical_json,
)
from contracts.tools import fingerprint as tool_fingerprint

OPERATOR_MAX = 256
REASON_MAX = 2048
SOURCE_REPOSITORY_MAX = 256
SIGNER_WORKFLOW_MAX = 512
SOURCE_REF_MAX = 256
MAX_PROSE_FIELDS = 256
MAX_SELECTOR_LENGTH = 256

_SHA256_SQL = r"^[0-9a-f]{64}$"
_SOURCE_REPOSITORY_SQL = r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$"
_BAD_REPO_NAME_SQL = r"/\.{1,2}$"
_SOURCE_RELEASE_SQL = r"^v?(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$"
_SOURCE_COMMIT_SQL = r"^[0-9a-f]{40}([0-9a-f]{24})?$"
_IMAGE_DIGEST_SQL = r"^sha256:[0-9a-f]{64}$"
_SIGNER_WORKFLOW_SQL = (
    r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+/\.github/workflows/"
    r"[A-Za-z0-9._-]+\.ya?ml$"
)
_BAD_SIGNER_REPO_NAME_SQL = r"/\.{1,2}/\.github/workflows/"
_TOOL_VERSION_SQL = r"^[1-9][0-9]{0,5}(\.(0|[1-9][0-9]{0,5})){2}$"

_SHA256_RE = re.compile(r"[0-9a-f]{64}")
_PROSE_SELECTOR_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_-]*(?:\[\*\])?(?:\.[A-Za-z_][A-Za-z0-9_-]*(?:\[\*\])?)*"
)


def _check_sha256(value: str) -> str:
    if _SHA256_RE.fullmatch(value) is None:
        raise ValueError("must be 64 lowercase hex characters")
    return value


def _check_prose_selector(value: str) -> str:
    if _PROSE_SELECTOR_RE.fullmatch(value) is None:
        raise ValueError("must be a field selector such as body or comments[*].body")
    return value


Sha256Hex = Annotated[
    str,
    StringConstraints(min_length=64, max_length=64),
    AfterValidator(_check_sha256),
]
ProseFieldSelector = Annotated[
    str,
    StringConstraints(min_length=1, max_length=MAX_SELECTOR_LENGTH),
    AfterValidator(_check_prose_selector),
]


def approval_hash(
    fingerprint: str,
    effect: str,
    replay: str,
    external_prose_fields: Sequence[str] | None,
) -> str:
    """Return the SHA-256 hex digest binding a tool approval to its scope."""
    fields = list(external_prose_fields) if external_prose_fields is not None else None
    content = canonical_json(
        {
            "fingerprint": fingerprint,
            "effect": effect,
            "replay": replay,
            "external_prose_fields": fields,
        }
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _actor_checks() -> tuple[CheckConstraint, ...]:
    return (
        ACTOR_KIND.check("actor_kind", name="actor_kind_values"),
        CLIENT_SURFACE.check("surface", name="surface_values"),
        CheckConstraint(
            "((actor_kind = 'human') = (actor_user_id IS NOT NULL))",
            name="human_has_user",
        ),
        CheckConstraint(
            f"{not_blank_sql('operator')} AND char_length(operator) <= {OPERATOR_MAX}",
            name="operator_valid",
        ),
    )


class IntegrationRevision(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One staged release of an integration, with its provenance and image digest.

    Append-only except for ``scanned_at``, which may move strictly forward to
    record a fresh scan of the same content.
    """

    __tablename__ = "integration_revisions"

    integration_id: Mapped[str] = mapped_column(IdText, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    definition: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    source_repository: Mapped[str] = mapped_column(Text, nullable=False)
    source_release: Mapped[str] = mapped_column(Text, nullable=False)
    source_version: Mapped[str] = mapped_column(
        Text, Computed("ltrim(source_release, 'v')", persisted=True), nullable=False
    )
    source_commit: Mapped[str] = mapped_column(Text, nullable=False)
    image_repository: Mapped[str] = mapped_column(Text, nullable=False)
    image_digest: Mapped[str] = mapped_column(Text, nullable=False)
    image_platform: Mapped[str] = mapped_column(Text, nullable=False)
    publisher_status: Mapped[str] = mapped_column(Text, nullable=False)
    publisher_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    signer_workflow: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    lock_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    operator: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "integration_id"],
                ["integrations.owner_id", "integrations.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("integration_id", "revision"),
            UniqueConstraint("integration_id", "id"),
            UniqueConstraint("integration_id", "source_version"),
            CheckConstraint("revision >= 1", name="revision_positive"),
            CheckConstraint(
                "jsonb_typeof(definition) = 'object'", name="definition_is_object"
            ),
            CheckConstraint(
                f"char_length(source_repository) <= {SOURCE_REPOSITORY_MAX}"
                f" AND source_repository ~ '{_SOURCE_REPOSITORY_SQL}'"
                f" AND source_repository !~ '{_BAD_REPO_NAME_SQL}'",
                name="source_repository_format",
            ),
            CheckConstraint(
                f"source_release ~ '{_SOURCE_RELEASE_SQL}'",
                name="source_release_format",
            ),
            CheckConstraint(
                f"source_commit ~ '{_SOURCE_COMMIT_SQL}'",
                name="source_commit_format",
            ),
            CheckConstraint(
                image_repository_check_sql("image_repository"),
                name="image_repository_format",
            ),
            CheckConstraint(
                "(definition -> 'transport' ->> 'image')"
                " IS NOT DISTINCT FROM image_repository",
                name="image_matches_definition",
            ),
            CheckConstraint(
                f"image_digest ~ '{_IMAGE_DIGEST_SQL}'",
                name="image_digest_format",
            ),
            CheckConstraint(
                "image_platform = 'linux/amd64'",
                name="image_platform_linux_amd64",
            ),
            enum_check(
                PublisherStatus,
                "publisher_status",
                name="publisher_status_values",
            ),
            CheckConstraint(
                f"publisher_reason IS NULL OR ({not_blank_sql('publisher_reason')}"
                f" AND char_length(publisher_reason) <= {REASON_MAX})",
                name="publisher_reason_valid",
            ),
            CheckConstraint(
                f"signer_workflow IS NULL OR ("
                f"char_length(signer_workflow) <= {SIGNER_WORKFLOW_MAX}"
                f" AND signer_workflow ~ '{_SIGNER_WORKFLOW_SQL}'"
                f" AND signer_workflow !~ '{_BAD_SIGNER_REPO_NAME_SQL}')",
                name="signer_workflow_format",
            ),
            CheckConstraint(
                "signer_workflow IS NULL OR starts_with("
                "signer_workflow, source_repository || '/.github/workflows/')",
                name="signer_workflow_matches_repo",
            ),
            CheckConstraint(
                f"source_ref IS NULL OR (char_length(source_ref) <= {SOURCE_REF_MAX}"
                " AND source_ref = 'refs/tags/' || source_release)",
                name="source_ref_matches_release",
            ),
            CheckConstraint(
                "(publisher_status = 'verified' AND signer_workflow IS NOT NULL"
                " AND source_ref IS NOT NULL AND publisher_reason IS NULL)"
                " OR (publisher_status = 'exception' AND signer_workflow IS NULL"
                " AND source_ref IS NULL AND publisher_reason IS NOT NULL)",
                name="publisher_fields_match_status",
            ),
            CheckConstraint(
                f"lock_sha256 ~ '{_SHA256_SQL}'",
                name="lock_sha256_format",
            ),
            *_actor_checks(),
        )


class IntegrationTool(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One tool discovered in an ``integration_revisions`` row. Append-only."""

    __tablename__ = "integration_tools"

    integration_revision_id: Mapped[str] = mapped_column(IdText, nullable=False)
    name: Mapped[str] = mapped_column(Text, nullable=False)
    title: Mapped[str | None] = mapped_column(Text, nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    input_schema: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    output_schema: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    annotations: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    version: Mapped[str] = mapped_column(Text, nullable=False)
    major: Mapped[int] = mapped_column(
        Integer,
        Computed("split_part(version, '.', 1)::integer", persisted=True),
        nullable=False,
    )
    fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "integration_revision_id"],
                ["integration_revisions.owner_id", "integration_revisions.id"],
                ondelete="RESTRICT",
                name="fk_integration_tools_owner_revision_id",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("integration_revision_id", "name"),
            UniqueConstraint("owner_id", "id", "fingerprint"),
            CheckConstraint(
                f"name ~ '^{_checked_pattern(TOOL_NAME_PATTERN)}$'",
                name="name_format",
            ),
            CheckConstraint(
                f"title IS NULL OR char_length(title) <= {MAX_TITLE}",
                name="title_max_length",
            ),
            CheckConstraint(
                f"description IS NULL OR char_length(description) <= {MAX_DESCRIPTION}",
                name="description_max_length",
            ),
            CheckConstraint(
                "jsonb_typeof(input_schema) = 'object'",
                name="input_schema_is_object",
            ),
            CheckConstraint(
                "output_schema IS NULL OR jsonb_typeof(output_schema) = 'object'",
                name="output_schema_is_object",
            ),
            CheckConstraint(
                "annotations IS NULL OR jsonb_typeof(annotations) = 'object'",
                name="annotations_is_object",
            ),
            CheckConstraint(
                f"version ~ '{_TOOL_VERSION_SQL}'",
                name="version_format",
            ),
            CheckConstraint(
                f"fingerprint ~ '{_SHA256_SQL}'",
                name="fingerprint_format",
            ),
        )


class IntegrationToolApproval(
    PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base
):
    """A decision (approve, reject, or revoke) about one tool. Append-only.

    The newest ``sequence`` row for a tool determines its status.
    ``tool_fingerprint`` duplicates ``integration_tools.fingerprint`` under a
    composite foreign key so stateless row validation can recompute
    ``approval_sha256`` on every write and import.

    ``carried_from_id`` has no foreign key so sequence-ordered restore works;
    any query dereferencing it must scope by ``owner_id = current_row.owner_id``.
    """

    __tablename__ = "integration_tool_approvals"

    integration_tool_id: Mapped[str] = mapped_column(IdText, nullable=False)
    tool_fingerprint: Mapped[str] = mapped_column(Text, nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    effect: Mapped[str | None] = mapped_column(Text, nullable=True)
    replay: Mapped[str | None] = mapped_column(Text, nullable=True)
    external_prose_fields: Mapped[list[str] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    approval_sha256: Mapped[str | None] = mapped_column(Text, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    carried_from_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    operator: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "integration_tool_id", "tool_fingerprint"],
                [
                    "integration_tools.owner_id",
                    "integration_tools.id",
                    "integration_tools.fingerprint",
                ],
                ondelete="RESTRICT",
                name="fk_integration_tool_approvals_owner_tool_fingerprint",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("integration_tool_id", "sequence"),
            Index(
                "ix_integration_tool_approvals_tool_id_fingerprint",
                "integration_tool_id",
                "tool_fingerprint",
            ),
            CheckConstraint(
                f"tool_fingerprint ~ '{_SHA256_SQL}'",
                name="tool_fingerprint_format",
            ),
            CheckConstraint("sequence >= 1", name="sequence_positive"),
            TOOL_APPROVAL_ACTION.check("action", name="action_values"),
            TOOL_EFFECT.check("effect", name="effect_values"),
            TOOL_REPLAY.check("replay", name="replay_values"),
            CheckConstraint(
                "external_prose_fields IS NULL"
                " OR jsonb_typeof(external_prose_fields) = 'array'",
                name="external_prose_fields_is_array",
            ),
            CheckConstraint(
                f"approval_sha256 IS NULL OR approval_sha256 ~ '{_SHA256_SQL}'",
                name="approval_sha256_format",
            ),
            CheckConstraint(
                "(action = 'approve' AND effect IS NOT NULL AND replay IS NOT NULL"
                " AND approval_sha256 IS NOT NULL)"
                " OR (action <> 'approve' AND effect IS NULL AND replay IS NULL"
                " AND approval_sha256 IS NULL)",
                name="approve_fields_match_action",
            ),
            CheckConstraint(
                "(effect IS NOT DISTINCT FROM 'external')"
                " = (external_prose_fields IS NOT NULL)",
                name="prose_fields_match_effect",
            ),
            CheckConstraint(
                f"reason IS NULL OR ({not_blank_sql('reason')}"
                f" AND char_length(reason) <= {REASON_MAX})",
                name="reason_valid",
            ),
            CheckConstraint(
                "action <> 'revoke' OR reason IS NOT NULL",
                name="revoke_has_reason",
            ),
            CheckConstraint(
                id_check_sql(
                    "carried_from_id",
                    uids.FIRST_PARTY_PREFIXES["integration_tool_approval"],
                ),
                name="carried_from_id_format",
            ),
            CheckConstraint(
                "carried_from_id IS NULL OR carried_from_id <> id",
                name="carried_from_not_self",
            ),
            *_actor_checks(),
        )


class IntegrationActivation(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """Records which revision of an integration is active. Append-only.

    The newest ``sequence`` row for an integration determines its active revision.
    """

    __tablename__ = "integration_activations"

    integration_id: Mapped[str] = mapped_column(IdText, nullable=False)
    integration_revision_id: Mapped[str] = mapped_column(IdText, nullable=False)
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    routine: Mapped[bool] = mapped_column(Boolean, nullable=False)
    actor_kind: Mapped[str] = mapped_column(Text, nullable=False)
    actor_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    surface: Mapped[str] = mapped_column(Text, nullable=False)
    operator: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            ForeignKeyConstraint(
                ["owner_id", "integration_id"],
                ["integrations.owner_id", "integrations.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", "integration_revision_id"],
                ["integration_revisions.owner_id", "integration_revisions.id"],
                ondelete="RESTRICT",
                name="fk_integration_activations_owner_revision_id",
            ),
            ForeignKeyConstraint(
                ["integration_id", "integration_revision_id"],
                ["integration_revisions.integration_id", "integration_revisions.id"],
                ondelete="RESTRICT",
                name="fk_integration_activations_integ_revision_id",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("integration_id", "sequence"),
            Index(
                "ix_integration_activations_revision_id_integration_id",
                "integration_revision_id",
                "integration_id",
            ),
            CheckConstraint("sequence >= 1", name="sequence_positive"),
            *_actor_checks(),
        )


# --- Write-time validation -------------------------------------------------


class IntegrationRevisionRow(DefinitionModel):
    """An ``integration_revisions`` row, validating ``definition`` and lock bindings."""

    definition: IntegrationDefinition | None = None
    source_repository: str | None = None
    image_repository: str | None = None
    signer_workflow: str | None = None

    @model_validator(mode="after")
    def _provenance_matches(self) -> Self:
        if (
            self.definition is not None
            and self.image_repository is not None
            and self.definition.transport.image != self.image_repository
        ):
            raise ValueError("image_repository must match definition.transport.image")
        if (
            self.signer_workflow is not None
            and self.source_repository is not None
            and not self.signer_workflow.startswith(
                f"{self.source_repository}/.github/workflows/"
            )
        ):
            raise ValueError("signer_workflow must belong to source_repository")
        return self


class IntegrationToolRow(DiscoveredTool):
    """An ``integration_tools`` row, validated as ``DiscoveredTool`` with its hash."""

    fingerprint: Sha256Hex

    @model_validator(mode="after")
    def _fingerprint_matches(self) -> Self:
        discovered = DiscoveredTool.model_construct(
            name=self.name,
            title=self.title,
            description=self.description,
            input_schema=self.input_schema,
            output_schema=self.output_schema,
            annotations=self.annotations,
            version=self.version,
        )
        if self.fingerprint != tool_fingerprint(discovered):
            raise ValueError("fingerprint does not match the tool")
        return self


class IntegrationToolApprovalRow(DefinitionModel):
    """An ``integration_tool_approvals`` row, checking fields and ``approval_sha256``."""

    action: ToolApprovalAction
    effect: ToolEffect | None = None
    replay: ToolReplay | None = None
    tool_fingerprint: Sha256Hex
    external_prose_fields: (
        Annotated[list[ProseFieldSelector], Field(max_length=MAX_PROSE_FIELDS)] | None
    ) = None
    approval_sha256: Sha256Hex | None = None

    def _validate_approve(self) -> None:
        if self.effect is None or self.replay is None or self.approval_sha256 is None:
            raise ValueError(
                "an approve row requires effect, replay, and approval_sha256"
            )
        if self.effect == "external":
            if self.external_prose_fields is None:
                raise ValueError("an external approval requires external_prose_fields")
            if len(set(self.external_prose_fields)) != len(self.external_prose_fields):
                raise ValueError("external_prose_fields must not repeat entries")
        elif self.external_prose_fields is not None:
            raise ValueError(
                "external_prose_fields is only allowed for external approvals"
            )
        expected = approval_hash(
            self.tool_fingerprint,
            self.effect.value,
            self.replay.value,
            self.external_prose_fields,
        )
        if self.approval_sha256 != expected:
            raise ValueError("approval_sha256 does not match the approval")

    @model_validator(mode="after")
    def _approval_matches_action(self) -> Self:
        if self.action == "approve":
            self._validate_approve()
            return self
        if any(
            v is not None
            for v in (
                self.effect,
                self.replay,
                self.external_prose_fields,
                self.approval_sha256,
            )
        ):
            raise ValueError(
                "reject and revoke rows must leave effect, replay, "
                "external_prose_fields, and approval_sha256 empty"
            )
        return self


register_row_schema(
    IntegrationRevision,
    ("definition",),
    IntegrationRevisionRow,
    inputs=("source_repository", "image_repository", "signer_workflow"),
    validate_on_inputs=True,
)
register_row_schema(
    IntegrationTool,
    ("input_schema", "output_schema", "annotations"),
    IntegrationToolRow,
    inputs=("name", "title", "description", "version", "fingerprint"),
    validate_on_inputs=True,
)
register_row_schema(
    IntegrationToolApproval,
    ("external_prose_fields",),
    IntegrationToolApprovalRow,
    inputs=("action", "effect", "replay", "tool_fingerprint", "approval_sha256"),
    validate_on_inputs=True,
)
register_text_guard(IntegrationRevision, "operator", "publisher_reason")
register_text_guard(IntegrationToolApproval, "operator", "reason")
register_text_guard(IntegrationActivation, "operator")

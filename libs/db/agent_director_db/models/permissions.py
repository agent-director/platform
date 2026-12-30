"""Unified permissions: ongoing grants, grant uses, one-time approvals, and outside actions.

Every outside change — whether from an agent tool call or an agentless workflow
step — is authorized by either an ongoing ``permission_grants`` row (recording
each use in ``permission_grant_uses``) or a single-use ``permission_requests``
row, and recorded in the append-only ``outside_actions`` ledger.

``outside_actions`` holds format-checked pointer columns with no foreign keys to
purged tables (matching ``audit_events``), so it survives ``purge_project`` and
``purge_runs_before``.
"""

from datetime import datetime
from typing import Annotated, Any

from pydantic import ConfigDict, Field, TypeAdapter
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, declared_attr, mapped_column
from sqlalchemy.sql.schema import SchemaItem

from agent_director_db.base import (
    WHITESPACE_SQL,
    Base,
    IdText,
    ImportProvenance,
    OwnerScoped,
    PrefixedIdPrimaryKey,
    mixin_table_args,
    not_blank_sql,
)
from agent_director_db.enums import (
    GRANT_REVOKE_REASON,
    GRANTABLE_ACTION_CLASS,
    OUTSIDE_ACTION_STATUS,
    PERMISSION_REQUEST_REASON,
    PERMISSION_REQUEST_STATUS,
    TAINT_OPT_IN_ACTION_CLASS,
    ActionClass,
    CallerKind,
    SubjectKind,
    enum_check,
)
from agent_director_db.ids import id_check_sql
from agent_director_db.models.config_schemas import register_config_schema
from contracts import uids
from contracts.permissions import SuggestedGrantHint, TargetRef

_TAINT_OPT_IN_LITERALS = ", ".join(
    f"'{value}'" for value in TAINT_OPT_IN_ACTION_CLASS.values
)

ENVELOPE_OBJECT_KEY_SQL = (
    "char_length(envelope_object_key) <= 256"
    r" AND envelope_object_key !~ '\.\.'"
    " AND envelope_object_key ~ ('^envelopes/' || project_id || '/[a-z0-9._-]+$')"
)

EXTERNAL_REF_SAFE_SQL = (
    "external_ref IS NULL OR ("
    "char_length(external_ref) BETWEEN 1 AND 512"
    rf" AND external_ref !~ '[\u0000-\u001F\u007F-\u009F{WHITESPACE_SQL}]'"
    " AND external_ref !~ '://[^/]*@'"
    " AND external_ref !~ '[?#]')"
)

GrantTargetList: TypeAdapter[list[TargetRef]] = TypeAdapter(
    Annotated[list[TargetRef], Field(min_length=1)],
    config=ConfigDict(hide_input_in_errors=True),
)
"""Non-empty list of structured ``TargetRef`` objects stored in ``permission_grants.targets``."""


def _project_fk() -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["owner_id", "project_id"],
        ["projects.owner_id", "projects.id"],
        ondelete="RESTRICT",
    )


class PermissionGrant(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """An ongoing project-scoped permission grant with immutable scope columns.

    At most one unrevoked native grant may exist per
    ``(project_id, binding_id, action_class, tool_ref)``. Widening a grant
    atomically revokes the existing row and inserts a replacement row pointing
    to it via ``supersedes_grant_id``.
    """

    __tablename__ = "permission_grants"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    account_id: Mapped[str] = mapped_column(IdText, nullable=False)
    action_class: Mapped[str] = mapped_column(Text, nullable=False)
    tool_ref: Mapped[str] = mapped_column(Text, nullable=False)
    targets: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    allow_when_tainted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, server_default=text("false")
    )
    per_subject_max: Mapped[int | None] = mapped_column(Integer, nullable=True)
    per_subject_kind: Mapped[str | None] = mapped_column(Text, nullable=True)
    per_window_max: Mapped[int | None] = mapped_column(Integer, nullable=True)
    window_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_max: Mapped[int | None] = mapped_column(Integer, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    granted_by_user_id: Mapped[str] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    grant_decision_id: Mapped[str] = mapped_column(IdText, nullable=False)
    supersedes_grant_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revoked_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    revoke_decision_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    revoke_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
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
            _project_fk(),
            ForeignKeyConstraint(
                ["project_id", "binding_id"],
                [
                    "project_integration_bindings.project_id",
                    "project_integration_bindings.id",
                ],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", "account_id"],
                ["outside_accounts.owner_id", "outside_accounts.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "grant_decision_id"],
                ["decisions.project_id", "decisions.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "revoke_decision_id"],
                ["decisions.project_id", "decisions.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "supersedes_grant_id"],
                ["permission_grants.project_id", "permission_grants.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "id"),
            Index(
                "uq_permission_grants_active_native",
                "project_id",
                "binding_id",
                "action_class",
                "tool_ref",
                unique=True,
                postgresql_where=text("revoked_at IS NULL AND origin = 'native'"),
            ),
            Index(
                "ix_permission_grants_project_id_binding_id",
                "project_id",
                "binding_id",
            ),
            Index(
                "ix_permission_grants_owner_id_account_id",
                "owner_id",
                "account_id",
            ),
            Index(
                "ix_permission_grants_project_id_grant_decision_id",
                "project_id",
                "grant_decision_id",
            ),
            Index(
                "ix_permission_grants_project_id_revoke_decision_id",
                "project_id",
                "revoke_decision_id",
            ),
            Index(
                "ix_permission_grants_project_id_supersedes_grant_id",
                "project_id",
                "supersedes_grant_id",
            ),
            GRANTABLE_ACTION_CLASS.check("action_class", name="action_class_values"),
            CheckConstraint(not_blank_sql("tool_ref"), name="tool_ref_not_blank"),
            CheckConstraint("char_length(tool_ref) <= 256", name="tool_ref_length"),
            CheckConstraint(
                "jsonb_typeof(targets) = 'array' AND jsonb_array_length(targets) > 0",
                name="targets_nonempty_array",
            ),
            CheckConstraint(
                f"NOT allow_when_tainted OR action_class IN ({_TAINT_OPT_IN_LITERALS})",
                name="taint_opt_in_action_class",
            ),
            enum_check(SubjectKind, "per_subject_kind", name="per_subject_kind_values"),
            CheckConstraint(
                "((per_subject_max IS NULL) = (per_subject_kind IS NULL))",
                name="per_subject_pair",
            ),
            CheckConstraint(
                "per_subject_max IS NULL OR per_subject_max >= 1",
                name="per_subject_max_positive",
            ),
            CheckConstraint(
                "((per_window_max IS NULL) = (window_seconds IS NULL))",
                name="per_window_pair",
            ),
            CheckConstraint(
                "per_window_max IS NULL OR per_window_max >= 1",
                name="per_window_max_positive",
            ),
            CheckConstraint(
                "window_seconds IS NULL OR window_seconds >= 1",
                name="window_seconds_positive",
            ),
            CheckConstraint(
                "total_max IS NULL OR total_max >= 1", name="total_max_positive"
            ),
            CheckConstraint(
                "expires_at IS NULL OR expires_at > created_at",
                name="expires_after_created",
            ),
            CheckConstraint(
                "supersedes_grant_id IS DISTINCT FROM id",
                name="supersedes_not_self",
            ),
            GRANT_REVOKE_REASON.check("revoke_reason", name="revoke_reason_values"),
            CheckConstraint(
                "(revoked_at IS NULL AND revoked_by_user_id IS NULL"
                " AND revoke_decision_id IS NULL AND revoke_reason IS NULL)"
                " OR (revoked_at IS NOT NULL AND revoked_at >= created_at"
                " AND revoked_by_user_id IS NULL AND revoke_decision_id IS NULL"
                " AND revoke_reason IN ('binding_account_changed',"
                " 'binding_credential_changed', 'binding_access_changed',"
                " 'expired', 'restored'))"
                " OR (revoked_at IS NOT NULL AND revoked_at >= created_at"
                " AND revoked_by_user_id IS NOT NULL"
                " AND revoke_decision_id IS NOT NULL"
                " AND revoke_reason IN ('user_revoked', 'superseded'))",
                name="revocation_state",
            ),
        )


class PermissionGrantUse(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """One consumed slot of an ongoing ``permission_grants`` row. Append-only."""

    __tablename__ = "permission_grant_uses"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    grant_id: Mapped[str] = mapped_column(IdText, nullable=False)
    run_id: Mapped[str] = mapped_column(IdText, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    subject_key: Mapped[str] = mapped_column(Text, nullable=False)
    used_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            _project_fk(),
            ForeignKeyConstraint(
                ["project_id", "grant_id"],
                ["permission_grants.project_id", "permission_grants.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("grant_id", "idempotency_key"),
            Index(
                "ix_permission_grant_uses_project_id_grant_id",
                "project_id",
                "grant_id",
            ),
            Index(
                "ix_permission_grant_uses_grant_id_subject_key",
                "grant_id",
                "subject_key",
            ),
            Index(
                "ix_permission_grant_uses_grant_id_used_at",
                "grant_id",
                "used_at",
            ),
            CheckConstraint(
                id_check_sql("run_id", uids.FIRST_PARTY_PREFIXES["run"]),
                name="run_id_format",
            ),
            CheckConstraint(
                not_blank_sql("idempotency_key"), name="idempotency_key_not_blank"
            ),
            CheckConstraint(
                "char_length(idempotency_key) <= 600",
                name="idempotency_key_length",
            ),
            CheckConstraint(not_blank_sql("subject_key"), name="subject_key_not_blank"),
            CheckConstraint(
                "char_length(subject_key) <= 256", name="subject_key_length"
            ),
        )


class PermissionRequest(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """A one-time approval prompt for one exact prepared outside action.

    Delete-guarded; scope columns are immutable and decision/consumption
    timestamps are set-once. Status transitions monotonically from ``pending``
    to ``approved | denied | expired | cancelled`` and from ``approved`` to
    ``consumed | expired``.
    """

    __tablename__ = "permission_requests"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    run_id: Mapped[str] = mapped_column(IdText, nullable=False)
    binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    account_id: Mapped[str] = mapped_column(IdText, nullable=False)
    credential_id: Mapped[str] = mapped_column(IdText, nullable=False)
    action_class: Mapped[str] = mapped_column(Text, nullable=False)
    tool_ref: Mapped[str] = mapped_column(Text, nullable=False)
    target: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )
    envelope_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    envelope_object_key: Mapped[str] = mapped_column(Text, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    suggested_grant: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    status: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'pending'")
    )
    decision_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    decided_by_user_id: Mapped[str | None] = mapped_column(
        IdText, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    consumed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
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
            _project_fk(),
            ForeignKeyConstraint(
                ["project_id", "run_id"],
                ["runs.project_id", "runs.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "binding_id"],
                [
                    "project_integration_bindings.project_id",
                    "project_integration_bindings.id",
                ],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", "account_id"],
                ["outside_accounts.owner_id", "outside_accounts.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["owner_id", "credential_id"],
                ["credentials.owner_id", "credentials.id"],
                ondelete="RESTRICT",
            ),
            ForeignKeyConstraint(
                ["project_id", "decision_id"],
                ["decisions.project_id", "decisions.id"],
                ondelete="RESTRICT",
            ),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "run_id", "idempotency_key"),
            Index(
                "ix_permission_requests_project_id_binding_id",
                "project_id",
                "binding_id",
            ),
            Index(
                "ix_permission_requests_open_project_id_binding_id",
                "project_id",
                "binding_id",
                postgresql_where=text(
                    "status IN ('pending', 'approved') AND origin = 'native'"
                ),
            ),
            Index(
                "ix_permission_requests_owner_id_account_id",
                "owner_id",
                "account_id",
            ),
            Index(
                "ix_permission_requests_owner_id_credential_id",
                "owner_id",
                "credential_id",
            ),
            Index(
                "ix_permission_requests_project_id_decision_id",
                "project_id",
                "decision_id",
            ),
            enum_check(ActionClass, "action_class", name="action_class_values"),
            CheckConstraint(not_blank_sql("tool_ref"), name="tool_ref_not_blank"),
            CheckConstraint("char_length(tool_ref) <= 256", name="tool_ref_length"),
            CheckConstraint("jsonb_typeof(target) = 'object'", name="target_is_object"),
            CheckConstraint(
                "suggested_grant IS NULL OR jsonb_typeof(suggested_grant) = 'object'",
                name="suggested_grant_is_object",
            ),
            CheckConstraint(
                "envelope_sha256 ~ '^[0-9a-f]{64}$'", name="envelope_sha256_hex"
            ),
            CheckConstraint(ENVELOPE_OBJECT_KEY_SQL, name="envelope_object_key_format"),
            CheckConstraint(
                not_blank_sql("idempotency_key"), name="idempotency_key_not_blank"
            ),
            CheckConstraint(
                "char_length(idempotency_key) <= 600",
                name="idempotency_key_length",
            ),
            PERMISSION_REQUEST_REASON.check("reason", name="reason_values"),
            PERMISSION_REQUEST_STATUS.check("status", name="status_values"),
            CheckConstraint(
                "status NOT IN ('approved', 'denied', 'consumed')"
                " OR (decision_id IS NOT NULL AND decided_by_user_id IS NOT NULL"
                " AND decided_at IS NOT NULL)",
                name="decided_status_has_decision",
            ),
            CheckConstraint(
                "((decision_id IS NULL) = (decided_by_user_id IS NULL))"
                " AND ((decision_id IS NULL) = (decided_at IS NULL))",
                name="decision_fields_together",
            ),
            CheckConstraint(
                "(status = 'consumed') = (consumed_at IS NOT NULL)",
                name="consumed_at_matches_status",
            ),
            CheckConstraint("expires_at > created_at", name="expires_after_created"),
            CheckConstraint(
                "decided_at IS NULL OR decided_at >= created_at",
                name="decided_after_created",
            ),
            CheckConstraint(
                "consumed_at IS NULL OR (decided_at IS NOT NULL"
                " AND consumed_at >= decided_at)",
                name="consumed_after_decided",
            ),
        )


class OutsideAction(PrefixedIdPrimaryKey, OwnerScoped, ImportProvenance, Base):
    """Append-only ledger of dispatched and refused outside-changing actions.

    Holds format-checked pointer columns with no ``ON DELETE RESTRICT`` foreign
    keys to purged tables, so rows survive ``purge_project`` and
    ``purge_runs_before``.
    """

    __tablename__ = "outside_actions"

    project_id: Mapped[str] = mapped_column(IdText, nullable=False)
    run_id: Mapped[str] = mapped_column(IdText, nullable=False)
    step_key: Mapped[str | None] = mapped_column(Text, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(Text, nullable=False)
    caller_kind: Mapped[str] = mapped_column(Text, nullable=False)
    action_class: Mapped[str] = mapped_column(Text, nullable=False)
    tool_ref: Mapped[str] = mapped_column(Text, nullable=False)
    binding_id: Mapped[str] = mapped_column(IdText, nullable=False)
    account_id: Mapped[str] = mapped_column(IdText, nullable=False)
    credential_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    represented_user_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    envelope_sha256: Mapped[str] = mapped_column(Text, nullable=False)
    envelope_object_key: Mapped[str] = mapped_column(Text, nullable=False)
    permission_request_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    grant_use_id: Mapped[str | None] = mapped_column(IdText, nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    external_ref: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_code: Mapped[str | None] = mapped_column(Text, nullable=True)

    @declared_attr.directive
    @classmethod
    def __table_args__(  # pyrefly: ignore[missing-override-decorator]
        cls,
    ) -> tuple[SchemaItem, ...]:
        return (
            *mixin_table_args(cls),
            UniqueConstraint("owner_id", "id"),
            UniqueConstraint("project_id", "run_id", "idempotency_key"),
            Index(
                "uq_outside_actions_permission_request_id",
                "permission_request_id",
                unique=True,
                postgresql_where=text("permission_request_id IS NOT NULL"),
            ),
            Index(
                "uq_outside_actions_grant_use_id",
                "grant_use_id",
                unique=True,
                postgresql_where=text("grant_use_id IS NOT NULL"),
            ),
            Index(
                "ix_outside_actions_project_id_started_at",
                "project_id",
                "started_at",
            ),
            CheckConstraint(
                id_check_sql("project_id", uids.FIRST_PARTY_PREFIXES["project"]),
                name="project_id_format",
            ),
            CheckConstraint(
                id_check_sql("run_id", uids.FIRST_PARTY_PREFIXES["run"]),
                name="run_id_format",
            ),
            CheckConstraint(
                id_check_sql("binding_id", uids.FIRST_PARTY_PREFIXES["binding"]),
                name="binding_id_format",
            ),
            CheckConstraint(
                id_check_sql(
                    "account_id", uids.FIRST_PARTY_PREFIXES["outside_account"]
                ),
                name="account_id_format",
            ),
            CheckConstraint(
                id_check_sql("credential_id", uids.FIRST_PARTY_PREFIXES["credential"]),
                name="credential_id_format",
            ),
            CheckConstraint(
                id_check_sql("represented_user_id", uids.FIRST_PARTY_PREFIXES["user"]),
                name="represented_user_id_format",
            ),
            CheckConstraint(
                id_check_sql(
                    "permission_request_id",
                    uids.FIRST_PARTY_PREFIXES["permission_request"],
                ),
                name="permission_request_id_format",
            ),
            CheckConstraint(
                id_check_sql(
                    "grant_use_id",
                    uids.FIRST_PARTY_PREFIXES["permission_grant_use"],
                ),
                name="grant_use_id_format",
            ),
            CheckConstraint(
                "step_key IS NULL OR ("
                f"char_length(step_key) BETWEEN 1 AND 600 AND {not_blank_sql('step_key')})",
                name="step_key_format",
            ),
            CheckConstraint(
                not_blank_sql("idempotency_key"), name="idempotency_key_not_blank"
            ),
            CheckConstraint(
                "char_length(idempotency_key) <= 600",
                name="idempotency_key_length",
            ),
            enum_check(CallerKind, "caller_kind", name="caller_kind_values"),
            enum_check(ActionClass, "action_class", name="action_class_values"),
            CheckConstraint(not_blank_sql("tool_ref"), name="tool_ref_not_blank"),
            CheckConstraint("char_length(tool_ref) <= 256", name="tool_ref_length"),
            CheckConstraint(
                "envelope_sha256 ~ '^[0-9a-f]{64}$'", name="envelope_sha256_hex"
            ),
            CheckConstraint(ENVELOPE_OBJECT_KEY_SQL, name="envelope_object_key_format"),
            OUTSIDE_ACTION_STATUS.check("status", name="status_values"),
            CheckConstraint(
                "status = 'refused' OR ((permission_request_id IS NOT NULL)"
                " <> (grant_use_id IS NOT NULL))",
                name="authorization_pointer_required",
            ),
            CheckConstraint(
                "status <> 'refused' OR grant_use_id IS NULL",
                name="refused_has_no_grant_use",
            ),
            CheckConstraint(
                "(status IN ('succeeded', 'failed', 'outcome_unknown'))"
                " = (finished_at IS NOT NULL)",
                name="finished_at_matches_status",
            ),
            CheckConstraint(
                "finished_at IS NULL OR finished_at >= started_at",
                name="finished_after_started",
            ),
            CheckConstraint(EXTERNAL_REF_SAFE_SQL, name="external_ref_safe"),
            CheckConstraint(
                "error_code IS NULL OR error_code ~ '^[a-z][a-z0-9_]{0,63}$'",
                name="error_code_format",
            ),
        )


register_config_schema(PermissionGrant, "targets", GrantTargetList)
register_config_schema(PermissionRequest, "target", TargetRef)
register_config_schema(PermissionRequest, "suggested_grant", SuggestedGrantHint)

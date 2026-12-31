"""Transactional permission store and fail-closed atomic outside-action gate.

All functions are synchronous on a SQLAlchemy ``Connection`` (async callers use
``AsyncConnection.run_sync``). Every mutation runs under the caller's
transaction using the PostgreSQL server clock (``now()``) for timestamps and
follows one global lock ordering matching the database triggers:

1. Restore write-lock check via ``require_unlocked`` (gate Stage 1 only).
2. ``runs`` row lock (``FOR SHARE`` in gate Stage 1 and ``decide_permission_request``;
   ``FOR UPDATE`` in taint updates).
3. ``project_integration_bindings`` row lock (``FOR SHARE``).
4. ``pg_advisory_xact_lock`` for the grant scope
   (``perm_grant_scope:<project>:<binding>:<class>:<tool>``).
5. ``pg_advisory_xact_lock`` for the grant id (``perm_grant:<grant_id>``).
6. ``permission_grants`` row lock (``FOR SHARE`` / ``FOR UPDATE`` / ``UPDATE``).
7. ``permission_requests`` row lock (``FOR UPDATE`` / conditional ``UPDATE``).
8. ``permission_grant_uses`` and ``outside_actions`` inserts.

Missing hooks, unknown or strictly gated action classes, corrupt grant targets,
inactive credentials, parity mismatches, and database errors all fail closed.
"""

import hmac
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Final, Literal, Protocol, TypeVar, cast

from pydantic import BaseModel, ConfigDict, TypeAdapter, ValidationError
from sqlalchemy import Connection, Table, and_, func, insert, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError

from agent_director_db.base import EARLIEST_TIME, END_OF_TIME, WHITESPACE_SQL, Base
from agent_director_db.enums import PERMISSION_REQUEST_REASON
from agent_director_db.ids import make_id
from agent_director_db.models.accounts import OutsideAccount
from agent_director_db.models.audit import AuditEvent, Decision
from agent_director_db.models.bindings import ProjectIntegrationBinding
from agent_director_db.models.catalogue import Credential
from agent_director_db.models.config_schemas import RowValidationError, validate_row
from agent_director_db.models.identity import (
    Project,
    ProjectArea,
    ProjectMember,
    User,
    UserIdentity,
)
from agent_director_db.models.permissions import (
    GrantTargetList,
    OutsideAction,
    PermissionGrant,
    PermissionGrantUse,
    PermissionRequest,
)
from agent_director_db.models.runs import Run, RunEvent
from agent_director_db.run_store import OPEN_RUN_STATUSES
from contracts import uids
from contracts.definitions import ToolRef
from contracts.identity import (
    CapabilityCeiling,
    IdentitySurface,
    Permission,
    PlatformRole,
    ProjectRole,
    effective_permissions,
)
from contracts.permissions import (
    ActionClass,
    ActionProposal,
    DefaultDenyPolicyEngine,
    FrozenActionEnvelope,
    GrantLimits,
    PermissionVerdict,
    PolicyDecision,
    PolicyEngine,
    PolicyEvaluationRequest,
    PolicyVerdict,
    SubjectKind,
    SuggestedGrantHint,
    TargetRef,
    canonical_jcs,
    derive_subject_key,
    hash_action_envelope,
    is_grantable_action_class,
    is_strictly_gated,
    may_opt_in_when_tainted,
)

__all__ = [
    "DEFAULT_REQUEST_TTL",
    "MAX_REQUEST_TTL",
    "SURFACE_TO_CLIENT_SURFACE",
    "AuthorizationResult",
    "DecisionOutcomeResult",
    "GrantSpec",
    "OutsideActionRecord",
    "PermissionActor",
    "PermissionConflictError",
    "PermissionDeniedError",
    "PermissionGrantRecord",
    "PermissionNotFoundError",
    "PermissionRequestRecord",
    "PermissionStoreError",
    "PermissionValidationError",
    "RequireUnlockedHook",
    "ToolCheckerHook",
    "authorize_outside_action",
    "create_grant",
    "decide_permission_request",
    "inherit_parent_taint",
    "mark_run_tainted",
    "record_outside_action_outcome",
    "revoke_grant",
    "target_matches",
    "widen_grant",
]

DEFAULT_REQUEST_TTL: Final[timedelta] = timedelta(hours=24)
MAX_REQUEST_TTL: Final[timedelta] = timedelta(days=30)
SURFACE_TO_CLIENT_SURFACE: Final[Mapping[str, str]] = MappingProxyType(
    {
        IdentitySurface.tailscale.value: "ui",
        IdentitySurface.cli.value: "cli",
        IdentitySurface.acp.value: "acp",
        IdentitySurface.slack.value: "slack",
        IdentitySurface.break_glass.value: "break_glass",
    }
)

_MAX_REASON_LENGTH: Final[int] = 2048
_MAX_TOOL_REF_LENGTH: Final[int] = 256
_MAX_ENVELOPE_KEY_LENGTH: Final[int] = 256
_MAX_EXTERNAL_REF_LENGTH: Final[int] = 512

_TOOL_REF_ADAPTER: Final[TypeAdapter[str]] = TypeAdapter(
    ToolRef, config=ConfigDict(hide_input_in_errors=True)
)
_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_ERROR_CODE_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_EXTERNAL_REF_FORBIDDEN_RE: Final[re.Pattern[str]] = re.compile(
    rf"[\u0000-\u001f\u007f-\u009f{WHITESPACE_SQL}]|://[^/]*@|[?#]"
)
_CONTROL_OTHER_THAN_NEWLINE_RE: Final[re.Pattern[str]] = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]"
)
_ID_PATTERNS: Final[Mapping[str, re.Pattern[str]]] = MappingProxyType(
    {
        entity: re.compile(uids.id_pattern(prefix))
        for entity, prefix in uids.FIRST_PARTY_PREFIXES.items()
    }
)
_VALID_REQUEST_REASONS: Final[frozenset[str]] = frozenset(
    PERMISSION_REQUEST_REASON.values
)
_TERMINAL_OUTCOME_STATUSES: Final[frozenset[str]] = frozenset(
    {"succeeded", "failed", "outcome_unknown"}
)
_REQUEST_TERMINAL_REFUSE_STATUSES: Final[frozenset[str]] = frozenset(
    {"denied", "cancelled", "expired"}
)
_NON_REFUSED_REPLAY_STATUSES: Final[frozenset[str]] = frozenset(
    {"dispatched", "succeeded", "failed", "outcome_unknown"}
)
_ADVISORY_LOCK_SQL = text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))")


# --- Exceptions ------------------------------------------------------------


class PermissionStoreError(Exception):
    """Base error for permission store failures without echoing sensitive input."""


class PermissionDeniedError(PermissionStoreError):
    """Actor lacks authority, is inactive/unverified, or violates account policy."""


class PermissionNotFoundError(PermissionStoreError):
    """Referenced project, binding, grant, request, run, or action was not found."""


class PermissionValidationError(PermissionStoreError):
    """Input field or stored record failed permission store validation."""


class PermissionConflictError(PermissionStoreError):
    """Operation conflicts with existing grant, request, or action state."""


# --- Injected hook protocols -----------------------------------------------


class RequireUnlockedHook(Protocol):
    """Return strict ``True`` only when the restore write-lock is released."""

    def __call__(self, conn: Connection, /) -> bool: ...


class ToolCheckerHook(Protocol):
    """Return strict ``True`` only when the bound tool fingerprint is active."""

    def __call__(
        self,
        conn: Connection,
        /,
        *,
        project_id: str,
        binding_id: str,
        tool_ref: str,
        tool_fingerprint: str,
    ) -> bool: ...


# --- Frozen input and record types -----------------------------------------


@dataclass(frozen=True)
class PermissionActor:
    """Caller identity attributes verified against PostgreSQL before any mutation."""

    actor_kind: str
    user_id: str | None
    surface: IdentitySurface | str
    verified: bool = False
    capability_ceiling: CapabilityCeiling | None = None
    identity_id: str | None = None


@dataclass(frozen=True)
class GrantSpec:
    """Specification for creating or superseding an ongoing grant during approval."""

    targets: tuple[TargetRef, ...]
    allow_when_tainted: bool = False
    limits: GrantLimits | None = None
    expires_at: datetime | None = None


@dataclass(frozen=True)
class PermissionGrantRecord:
    """Immutable projection of a ``permission_grants`` row."""

    id: str
    owner_id: str
    project_id: str
    binding_id: str
    account_id: str
    action_class: str
    tool_ref: str
    targets: tuple[TargetRef, ...]
    allow_when_tainted: bool
    per_subject_max: int | None
    per_subject_kind: str | None
    per_window_max: int | None
    window_seconds: int | None
    total_max: int | None
    expires_at: datetime | None
    granted_by_user_id: str
    grant_decision_id: str
    supersedes_grant_id: str | None
    revoked_at: datetime | None
    revoked_by_user_id: str | None
    revoke_decision_id: str | None
    revoke_reason: str | None
    origin: str
    created_at: datetime


@dataclass(frozen=True)
class PermissionRequestRecord:
    """Immutable projection of a ``permission_requests`` row."""

    id: str
    owner_id: str
    project_id: str
    run_id: str
    binding_id: str
    account_id: str
    credential_id: str
    action_class: str
    tool_ref: str
    target: dict[str, Any]
    envelope_sha256: str
    envelope_object_key: str
    idempotency_key: str
    reason: str
    suggested_grant: dict[str, Any] | None
    status: str
    decision_id: str | None
    decided_by_user_id: str | None
    decided_at: datetime | None
    consumed_at: datetime | None
    expires_at: datetime
    origin: str
    created_at: datetime


@dataclass(frozen=True)
class OutsideActionRecord:
    """Immutable projection of an ``outside_actions`` row."""

    id: str
    owner_id: str
    project_id: str
    run_id: str
    step_key: str | None
    idempotency_key: str
    caller_kind: str
    action_class: str
    tool_ref: str
    binding_id: str
    account_id: str
    credential_id: str | None
    represented_user_id: str | None
    envelope_sha256: str
    envelope_object_key: str
    permission_request_id: str | None
    grant_use_id: str | None
    status: str
    started_at: datetime
    finished_at: datetime | None
    external_ref: str | None
    error_code: str | None
    origin: str


@dataclass(frozen=True)
class DecisionOutcomeResult:
    """Result returned by ``decide_permission_request``."""

    request: PermissionRequestRecord
    grant: PermissionGrantRecord | None


@dataclass(frozen=True)
class AuthorizationResult:
    """Outcome of ``authorize_outside_action``."""

    verdict: PermissionVerdict
    reason: str
    outside_action_id: str | None = None
    permission_request_id: str | None = None
    grant_id: str | None = None
    grant_use_id: str | None = None
    replayed: bool = False
    outside_action_status: str | None = None
    policy_remedy_notice: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class _VerifiedActor:
    user_id: str
    surface: IdentitySurface
    client_surface: str
    identity_id: str | None
    permissions: frozenset[Permission]


@dataclass(frozen=True)
class _GateContext:
    owner_id: str
    proposal: ActionProposal
    envelope: FrozenActionEnvelope
    envelope_sha256: str
    envelope_object_key: str
    account_id: str
    credential_id: str
    represented_user_id: str | None
    account_kind: str
    run_tainted: bool


# --- Validation and matching helpers ---------------------------------------


def _is_id(value: object, entity: str) -> bool:
    return isinstance(value, str) and _ID_PATTERNS[entity].fullmatch(value) is not None


_ModelT = TypeVar("_ModelT", bound=BaseModel)


def _revalidate_model(model_cls: type[_ModelT], value: object) -> _ModelT | None:
    if not isinstance(value, model_cls):
        return None
    try:
        if value.__pydantic_extra__:
            return None
        if set(value.__dict__) - set(model_cls.model_fields):
            return None
        return model_cls.model_validate(value.model_dump(mode="python"))
    except (ValidationError, ValueError, TypeError, AttributeError):
        return None


def _require_id(value: object, entity: str, label: str) -> str:
    if not _is_id(value, entity):
        raise PermissionValidationError(f"invalid {label}")
    return cast("str", value)


def _is_storable_text(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return "\x00" not in value


def _validate_reason(reason: object) -> str:
    if not isinstance(reason, str):
        raise PermissionValidationError("reason must be a string")
    if len(reason) > _MAX_REASON_LENGTH * 4:
        raise PermissionValidationError("reason is too long")
    if not _is_storable_text(reason):
        raise PermissionValidationError("reason contains invalid characters")
    if _CONTROL_OTHER_THAN_NEWLINE_RE.search(reason) is not None:
        raise PermissionValidationError("reason contains control characters")
    normalized = unicodedata.normalize("NFC", reason)
    if not normalized.strip() or len(normalized) > _MAX_REASON_LENGTH:
        raise PermissionValidationError("reason must be non-blank and within length")
    return normalized


def _validate_tool_ref(tool_ref: object) -> str:
    if not isinstance(tool_ref, str) or len(tool_ref) > _MAX_TOOL_REF_LENGTH:
        raise PermissionValidationError("invalid tool_ref")
    try:
        validated = _TOOL_REF_ADAPTER.validate_python(tool_ref)
    except ValidationError:
        raise PermissionValidationError("invalid tool_ref") from None
    if len(validated) > _MAX_TOOL_REF_LENGTH:
        raise PermissionValidationError("invalid tool_ref")
    return validated


def _validate_grantable_action_class(action_class: object) -> ActionClass:
    if not isinstance(action_class, (ActionClass, str)):
        raise PermissionValidationError("unknown action class")
    try:
        resolved = ActionClass(action_class)
    except ValueError:
        raise PermissionValidationError("unknown action class") from None
    if not is_grantable_action_class(resolved):
        raise PermissionValidationError("action class is not grantable")
    return resolved


def _validate_targets(targets: object) -> tuple[TargetRef, ...]:
    if not isinstance(targets, Sequence) or isinstance(targets, (str, bytes)):
        raise PermissionValidationError("targets must be a non-empty sequence")
    if not targets:
        raise PermissionValidationError("targets must not be empty")
    raw_items: list[dict[str, Any]] = []
    for item in targets:
        if not isinstance(item, TargetRef):
            raise PermissionValidationError("targets must contain TargetRef entries")
        raw_items.append(item.model_dump(mode="python"))
    try:
        validated = GrantTargetList.validate_python(raw_items)
    except ValidationError:
        raise PermissionValidationError("invalid grant targets") from None
    return tuple(validated)


def _validate_limits(limits: GrantLimits | None) -> GrantLimits | None:
    if limits is None:
        return None
    if not isinstance(limits, GrantLimits):
        raise PermissionValidationError("limits must be a GrantLimits instance")
    try:
        return GrantLimits.model_validate(limits.model_dump(mode="python"))
    except ValidationError:
        raise PermissionValidationError("invalid grant limits") from None


def _validate_allow_when_tainted(
    allow_when_tainted: object, action_class: ActionClass
) -> bool:
    if not isinstance(allow_when_tainted, bool):
        raise PermissionValidationError("allow_when_tainted must be a boolean")
    if allow_when_tainted and not may_opt_in_when_tainted(action_class):
        raise PermissionValidationError(
            "action class does not allow allow_when_tainted"
        )
    return allow_when_tainted


def _validate_expires_at(expires_at: object, db_now: datetime) -> datetime | None:
    if expires_at is None:
        return None
    if not isinstance(expires_at, datetime):
        raise PermissionValidationError("expires_at must be a datetime")
    if expires_at.tzinfo is None or expires_at.utcoffset() is None:
        raise PermissionValidationError("expires_at must be timezone-aware")
    if expires_at < EARLIEST_TIME or expires_at >= END_OF_TIME:
        raise PermissionValidationError("expires_at is out of supported range")
    if expires_at <= db_now:
        raise PermissionValidationError("expires_at must be in the future")
    return expires_at


def _validate_request_ttl(request_ttl: object) -> bool:
    return (
        isinstance(request_ttl, timedelta)
        and timedelta(0) < request_ttl <= MAX_REQUEST_TTL
    )


def _is_valid_envelope_object_key(project_id: str, key: object) -> bool:
    if not isinstance(key, str) or len(key) > _MAX_ENVELOPE_KEY_LENGTH:
        return False
    if ".." in key:
        return False
    pattern = rf"^envelopes/{re.escape(project_id)}/[a-z0-9._-]+$"
    return re.fullmatch(pattern, key) is not None


def _is_valid_sha256_hex(value: object) -> bool:
    return isinstance(value, str) and _SHA256_RE.fullmatch(value) is not None


def _validate_external_ref(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise PermissionValidationError("external_ref must be a string")
    if not (1 <= len(value) <= _MAX_EXTERNAL_REF_LENGTH):
        raise PermissionValidationError("external_ref length out of bounds")
    if not _is_storable_text(value):
        raise PermissionValidationError("external_ref contains invalid characters")
    if _EXTERNAL_REF_FORBIDDEN_RE.search(value) is not None:
        raise PermissionValidationError("external_ref contains forbidden characters")
    return value


def _validate_error_code(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or _ERROR_CODE_RE.fullmatch(value) is None:
        raise PermissionValidationError("invalid error_code")
    return value


def _serialize_targets(targets: Sequence[TargetRef]) -> list[dict[str, Any]]:
    raw = [target.model_dump(mode="json") for target in targets]
    try:
        checked = validate_row(PermissionGrant, {"targets": raw})
    except RowValidationError:
        raise PermissionValidationError("invalid grant targets") from None
    return cast("list[dict[str, Any]]", checked["targets"])


def _serialize_request_jsonb(
    target: TargetRef, suggested_grant: SuggestedGrantHint | None
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    payload: dict[str, object] = {"target": target.model_dump(mode="json")}
    if suggested_grant is not None:
        if not isinstance(suggested_grant, SuggestedGrantHint):
            raise PermissionValidationError("invalid permission request target")
        payload["suggested_grant"] = suggested_grant.model_dump(mode="json")
    try:
        checked = validate_row(PermissionRequest, payload)
    except RowValidationError:
        raise PermissionValidationError("invalid permission request target") from None
    return (
        cast("dict[str, Any]", checked["target"]),
        cast("dict[str, Any] | None", checked.get("suggested_grant")),
    )


def target_matches(grant_target: TargetRef, proposal_target: TargetRef) -> bool:
    """Return whether two ``TargetRef`` objects refer to the exact same resource.

    Compares only ``(provider, resource_kind, external_resource_id, path_segments)``
    and ignores ``display_label``. Never uses glob, ``LIKE``, or regex matching.
    """
    if not isinstance(grant_target, TargetRef) or not isinstance(
        proposal_target, TargetRef
    ):
        return False
    return (
        grant_target.provider == proposal_target.provider
        and grant_target.resource_kind == proposal_target.resource_kind
        and grant_target.external_resource_id == proposal_target.external_resource_id
        and grant_target.path_segments == proposal_target.path_segments
    )


def _exact_target_matches(left: TargetRef, right: TargetRef) -> bool:
    return target_matches(left, right) and left.display_label == right.display_label


# --- Row projection helpers ------------------------------------------------


def _parse_stored_targets(raw: object) -> tuple[TargetRef, ...]:
    try:
        parsed = GrantTargetList.validate_python(raw)
    except ValidationError:
        raise PermissionValidationError("stored grant targets are invalid") from None
    return tuple(parsed)


def _row_to_grant_record(row: Mapping[Any, Any]) -> PermissionGrantRecord:
    return PermissionGrantRecord(
        id=row["id"],
        owner_id=row["owner_id"],
        project_id=row["project_id"],
        binding_id=row["binding_id"],
        account_id=row["account_id"],
        action_class=row["action_class"],
        tool_ref=row["tool_ref"],
        targets=_parse_stored_targets(row["targets"]),
        allow_when_tainted=row["allow_when_tainted"],
        per_subject_max=row["per_subject_max"],
        per_subject_kind=row["per_subject_kind"],
        per_window_max=row["per_window_max"],
        window_seconds=row["window_seconds"],
        total_max=row["total_max"],
        expires_at=row["expires_at"],
        granted_by_user_id=row["granted_by_user_id"],
        grant_decision_id=row["grant_decision_id"],
        supersedes_grant_id=row["supersedes_grant_id"],
        revoked_at=row["revoked_at"],
        revoked_by_user_id=row["revoked_by_user_id"],
        revoke_decision_id=row["revoke_decision_id"],
        revoke_reason=row["revoke_reason"],
        origin=row["origin"],
        created_at=row["created_at"],
    )


def _row_to_request_record(row: Mapping[Any, Any]) -> PermissionRequestRecord:
    return PermissionRequestRecord(
        id=row["id"],
        owner_id=row["owner_id"],
        project_id=row["project_id"],
        run_id=row["run_id"],
        binding_id=row["binding_id"],
        account_id=row["account_id"],
        credential_id=row["credential_id"],
        action_class=row["action_class"],
        tool_ref=row["tool_ref"],
        target=dict(row["target"]),
        envelope_sha256=row["envelope_sha256"],
        envelope_object_key=row["envelope_object_key"],
        idempotency_key=row["idempotency_key"],
        reason=row["reason"],
        suggested_grant=(
            dict(row["suggested_grant"]) if row["suggested_grant"] is not None else None
        ),
        status=row["status"],
        decision_id=row["decision_id"],
        decided_by_user_id=row["decided_by_user_id"],
        decided_at=row["decided_at"],
        consumed_at=row["consumed_at"],
        expires_at=row["expires_at"],
        origin=row["origin"],
        created_at=row["created_at"],
    )


def _row_to_outside_action_record(row: Mapping[Any, Any]) -> OutsideActionRecord:
    return OutsideActionRecord(
        id=row["id"],
        owner_id=row["owner_id"],
        project_id=row["project_id"],
        run_id=row["run_id"],
        step_key=row["step_key"],
        idempotency_key=row["idempotency_key"],
        caller_kind=row["caller_kind"],
        action_class=row["action_class"],
        tool_ref=row["tool_ref"],
        binding_id=row["binding_id"],
        account_id=row["account_id"],
        credential_id=row["credential_id"],
        represented_user_id=row["represented_user_id"],
        envelope_sha256=row["envelope_sha256"],
        envelope_object_key=row["envelope_object_key"],
        permission_request_id=row["permission_request_id"],
        grant_use_id=row["grant_use_id"],
        status=row["status"],
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        external_ref=row["external_ref"],
        error_code=row["error_code"],
        origin=row["origin"],
    )


# --- Advisory lock helpers -------------------------------------------------


def _lock_grant_scope(
    conn: Connection,
    *,
    project_id: str,
    binding_id: str,
    action_class: str,
    tool_ref: str,
) -> None:
    key = f"perm_grant_scope:{project_id}:{binding_id}:{action_class}:{tool_ref}"
    conn.execute(_ADVISORY_LOCK_SQL, {"key": key})


def _lock_grant(conn: Connection, grant_id: str) -> None:
    conn.execute(_ADVISORY_LOCK_SQL, {"key": f"perm_grant:{grant_id}"})


def _table(model: type[Base]) -> Table:
    return cast("Table", model.__table__)


def _db_now(conn: Connection) -> datetime:
    return conn.execute(select(func.now())).scalar_one()


# --- Authority, area, decision, and audit helpers --------------------------


def _verify_actor(
    conn: Connection,
    actor: PermissionActor,
    *,
    owner_id: str,
    project_id: str,
    allow_break_glass: bool,
) -> _VerifiedActor:
    if not isinstance(actor, PermissionActor):
        raise PermissionDeniedError("invalid actor")
    if actor.actor_kind != "human":
        raise PermissionDeniedError("only human actors may manage permissions")
    if not _is_id(actor.user_id, "user"):
        raise PermissionDeniedError("actor user_id is missing or invalid")
    user_id = cast("str", actor.user_id)
    if actor.verified is not True:
        raise PermissionDeniedError("actor identity must be verified")
    try:
        surface = IdentitySurface(actor.surface)
    except ValueError:
        raise PermissionDeniedError("identity surface is not permitted") from None
    if surface == IdentitySurface.break_glass and not allow_break_glass:
        raise PermissionDeniedError("break-glass sessions may not perform this action")
    if surface == IdentitySurface.tailscale:
        if not isinstance(actor.capability_ceiling, CapabilityCeiling):
            raise PermissionDeniedError("tailscale actor requires a capability ceiling")
    elif actor.capability_ceiling is not None:
        raise PermissionDeniedError(
            "only tailscale actors may supply a capability ceiling"
        )

    users_t = User.__table__
    user_row = (
        conn.execute(
            select(users_t.c.is_active, users_t.c.platform_role).where(
                users_t.c.id == user_id
            )
        )
        .mappings()
        .first()
    )
    if user_row is None or user_row["is_active"] is not True:
        raise PermissionDeniedError("actor user is missing or inactive")
    try:
        platform_role = PlatformRole(user_row["platform_role"])
    except ValueError:
        raise PermissionDeniedError("actor has an unknown platform role") from None

    identity_id: str | None = None
    if actor.identity_id is not None:
        if not _is_id(actor.identity_id, "user_identity"):
            raise PermissionDeniedError("actor identity_id is invalid")
        ident_t = UserIdentity.__table__
        ident_row = (
            conn.execute(
                select(
                    ident_t.c.id,
                    ident_t.c.user_id,
                    ident_t.c.surface,
                    ident_t.c.verified_at,
                ).where(ident_t.c.id == actor.identity_id)
            )
            .mappings()
            .first()
        )
        if (
            ident_row is None
            or ident_row["user_id"] != user_id
            or ident_row["verified_at"] is None
        ):
            raise PermissionDeniedError("actor identity is missing or unverified")
        if (
            surface != IdentitySurface.break_glass
            and ident_row["surface"] != surface.value
        ):
            raise PermissionDeniedError("actor identity surface mismatch")
        identity_id = ident_row["id"]

    pm_t = ProjectMember.__table__
    member_row = (
        conn.execute(
            select(pm_t.c.role).where(
                pm_t.c.owner_id == owner_id,
                pm_t.c.project_id == project_id,
                pm_t.c.user_id == user_id,
            )
        )
        .mappings()
        .first()
    )
    project_role: ProjectRole | None = None
    if member_row is not None:
        try:
            project_role = ProjectRole(member_row["role"])
        except ValueError:
            raise PermissionDeniedError("actor has an unknown project role") from None

    try:
        perms = effective_permissions(
            platform_role=platform_role,
            project_role=project_role,
            surface=surface,
            verified=True,
            ceiling=actor.capability_ceiling,
        )
    except ValueError:
        raise PermissionDeniedError("effective permissions check failed") from None

    return _VerifiedActor(
        user_id=user_id,
        surface=surface,
        client_surface=SURFACE_TO_CLIENT_SURFACE[surface.value],
        identity_id=identity_id,
        permissions=perms,
    )


def _require_project_admin_and_account_access(
    verified: _VerifiedActor,
    account: Mapping[Any, Any],
    *,
    allow_when_tainted: bool,
) -> None:
    if Permission.approvals_decide not in verified.permissions:
        raise PermissionDeniedError("actor lacks project approval authority")
    if account["kind"] == "person":
        if verified.user_id != account["represents_user_id"]:
            raise PermissionDeniedError(
                "only the represented user may authorize a person account"
            )
        if allow_when_tainted:
            raise PermissionDeniedError(
                "person-account grants cannot allow tainted runs"
            )


def _has_project_area(
    conn: Connection, *, owner_id: str, project_id: str, area_id: str
) -> bool:
    pa_t = ProjectArea.__table__
    row = conn.execute(
        select(pa_t.c.area_id).where(
            pa_t.c.owner_id == owner_id,
            pa_t.c.project_id == project_id,
            pa_t.c.area_id == area_id,
        )
    ).first()
    return row is not None


def _is_credential_active(
    conn: Connection,
    *,
    owner_id: str,
    credential_id: str,
    account_id: str,
) -> bool:
    cred_t = Credential.__table__
    row = (
        conn.execute(
            select(cred_t.c.account_id, cred_t.c.revoked_at).where(
                cred_t.c.owner_id == owner_id,
                cred_t.c.id == credential_id,
            )
        )
        .mappings()
        .first()
    )
    return (
        row is not None
        and row["account_id"] == account_id
        and row["revoked_at"] is None
    )


def _insert_permission_decision(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    subject_type: str,
    subject_id: str,
    outcome: str,
    reason: str,
    verified: _VerifiedActor,
    run_id: str | None = None,
) -> str:
    decision_id = make_id("decision")
    conn.execute(
        insert(_table(Decision)).values(
            id=decision_id,
            owner_id=owner_id,
            project_id=project_id,
            decision_kind="permission",
            subject_type=subject_type,
            subject_id=subject_id,
            outcome=outcome,
            reason=reason,
            actor_kind="human",
            actor_user_id=verified.user_id,
            surface=verified.client_surface,
            run_id=run_id,
            origin="native",
        )
    )
    return decision_id


def _insert_audit_event(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    event_type: str,
    actor_kind: str,
    actor_user_id: str | None,
    actor_identity_id: str | None,
    surface: str,
    subject_type: str,
    subject_id: str,
    details: Mapping[str, object],
    run_id: str | None = None,
) -> None:
    try:
        checked = validate_row(AuditEvent, {"details": dict(details)})
    except RowValidationError:
        raise PermissionValidationError("audit event details rejected") from None
    conn.execute(
        insert(_table(AuditEvent)).values(
            id=make_id("audit"),
            owner_id=owner_id,
            project_id=project_id,
            event_type=event_type,
            actor_kind=actor_kind,
            actor_user_id=actor_user_id,
            actor_identity_id=actor_identity_id,
            surface=surface,
            subject_type=subject_type,
            subject_id=subject_id,
            details=checked["details"],
            run_id=run_id,
            origin="native",
        )
    )


def _auto_revoke_expired_grant(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    grant_id: str,
) -> None:
    g_t = _table(PermissionGrant)
    updated = conn.execute(
        update(g_t)
        .where(
            g_t.c.id == grant_id,
            g_t.c.project_id == project_id,
            g_t.c.origin == "native",
            g_t.c.revoked_at.is_(None),
        )
        .values(
            revoked_at=func.greatest(func.now(), g_t.c.created_at),
            revoked_by_user_id=None,
            revoke_decision_id=None,
            revoke_reason="expired",
        )
        .returning(g_t.c.id)
    ).first()
    if updated is not None:
        _insert_audit_event(
            conn,
            owner_id=owner_id,
            project_id=project_id,
            event_type="permission_grant.expired_auto_revoked",
            actor_kind="system",
            actor_user_id=None,
            actor_identity_id=None,
            surface="api",
            subject_type="permission_grants",
            subject_id=grant_id,
            details={"revoke_reason": "expired"},
        )


def _insert_new_grant(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    binding_id: str,
    account_id: str,
    action_class: ActionClass,
    tool_ref: str,
    targets: tuple[TargetRef, ...],
    allow_when_tainted: bool,
    limits: GrantLimits | None,
    expires_at: datetime | None,
    verified: _VerifiedActor,
    reason: str,
    supersedes_grant_id: str | None = None,
    audit_event_type: str = "permission_grant.created",
) -> PermissionGrantRecord:
    grant_id = make_id("grant")
    decision_id = _insert_permission_decision(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        subject_type="permission_grants",
        subject_id=grant_id,
        outcome="approved",
        reason=reason,
        verified=verified,
    )
    g_t = _table(PermissionGrant)
    serialized_targets = _serialize_targets(targets)
    row = (
        conn.execute(
            insert(g_t)
            .values(
                id=grant_id,
                owner_id=owner_id,
                project_id=project_id,
                binding_id=binding_id,
                account_id=account_id,
                action_class=action_class.value,
                tool_ref=tool_ref,
                targets=serialized_targets,
                allow_when_tainted=allow_when_tainted,
                per_subject_max=limits.per_subject_max if limits is not None else None,
                per_subject_kind=(
                    limits.per_subject_kind.value
                    if limits is not None and limits.per_subject_kind is not None
                    else None
                ),
                per_window_max=limits.per_window_max if limits is not None else None,
                window_seconds=limits.window_seconds if limits is not None else None,
                total_max=limits.total_max if limits is not None else None,
                expires_at=expires_at,
                granted_by_user_id=verified.user_id,
                grant_decision_id=decision_id,
                supersedes_grant_id=supersedes_grant_id,
                origin="native",
            )
            .returning(g_t)
        )
        .mappings()
        .one()
    )
    details: dict[str, object] = {
        "binding_id": binding_id,
        "action_class": action_class.value,
        "tool_ref": tool_ref,
        "allow_when_tainted": allow_when_tainted,
        "decision_id": decision_id,
    }
    if supersedes_grant_id is not None:
        details["supersedes_grant_id"] = supersedes_grant_id
    _insert_audit_event(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        event_type=audit_event_type,
        actor_kind="human",
        actor_user_id=verified.user_id,
        actor_identity_id=verified.identity_id,
        surface=verified.client_surface,
        subject_type="permission_grants",
        subject_id=grant_id,
        details=details,
    )
    return _row_to_grant_record(row)


# --- Shared grant lifecycle helpers ----------------------------------------


@dataclass(frozen=True)
class _ValidatedGrantSpec:
    targets: tuple[TargetRef, ...]
    limits: GrantLimits | None
    allow_when_tainted: bool
    expires_at: datetime | None


def _load_account_and_verify_admin(
    conn: Connection,
    *,
    actor: PermissionActor,
    owner_id: str,
    project_id: str,
    account_id: str,
    allow_when_tainted: bool,
    require_project_area: bool = True,
) -> _VerifiedActor:
    oa_t = OutsideAccount.__table__
    account_row = (
        conn.execute(
            select(
                oa_t.c.id,
                oa_t.c.kind,
                oa_t.c.represents_user_id,
                oa_t.c.area_id,
            ).where(oa_t.c.owner_id == owner_id, oa_t.c.id == account_id)
        )
        .mappings()
        .first()
    )
    if account_row is None:
        raise PermissionNotFoundError("outside account not found")
    verified = _verify_actor(
        conn,
        actor,
        owner_id=owner_id,
        project_id=project_id,
        allow_break_glass=False,
    )
    _require_project_admin_and_account_access(
        verified, account_row, allow_when_tainted=allow_when_tainted
    )
    if require_project_area and not _has_project_area(
        conn, owner_id=owner_id, project_id=project_id, area_id=account_row["area_id"]
    ):
        raise PermissionDeniedError("project is not allowed to use this account area")
    return verified


def _lock_existing_scope_grant(
    conn: Connection,
    *,
    project_id: str,
    binding_id: str,
    action_class: str,
    tool_ref: str,
) -> Mapping[Any, Any] | None:
    _lock_grant_scope(
        conn,
        project_id=project_id,
        binding_id=binding_id,
        action_class=action_class,
        tool_ref=tool_ref,
    )
    g_t = _table(PermissionGrant)
    existing_id = conn.execute(
        select(g_t.c.id).where(
            g_t.c.project_id == project_id,
            g_t.c.binding_id == binding_id,
            g_t.c.action_class == action_class,
            g_t.c.tool_ref == tool_ref,
            g_t.c.origin == "native",
            g_t.c.revoked_at.is_(None),
        )
    ).scalar_one_or_none()
    if existing_id is None:
        return None
    _lock_grant(conn, existing_id)
    return (
        conn.execute(
            select(
                g_t.c.id,
                (
                    g_t.c.expires_at.is_not(None) & (g_t.c.expires_at <= func.now())
                ).label("is_expired"),
            )
            .where(
                g_t.c.id == existing_id,
                g_t.c.origin == "native",
                g_t.c.revoked_at.is_(None),
            )
            .with_for_update()
        )
        .mappings()
        .first()
    )


def _revoke_native_grant_row(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    grant_id: str,
    revoke_reason: str,
    verified: _VerifiedActor,
    reason: str,
) -> tuple[Mapping[Any, Any], str]:
    revoke_decision_id = _insert_permission_decision(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        subject_type="permission_grants",
        subject_id=grant_id,
        outcome="revoked",
        reason=reason,
        verified=verified,
    )
    g_t = _table(PermissionGrant)
    row = (
        conn.execute(
            update(g_t)
            .where(
                g_t.c.id == grant_id,
                g_t.c.origin == "native",
                g_t.c.revoked_at.is_(None),
            )
            .values(
                revoked_at=func.greatest(func.now(), g_t.c.created_at),
                revoked_by_user_id=verified.user_id,
                revoke_decision_id=revoke_decision_id,
                revoke_reason=revoke_reason,
            )
            .returning(g_t)
        )
        .mappings()
        .first()
    )
    if row is None:
        raise PermissionConflictError("grant is already revoked")
    return row, revoke_decision_id


def _audit_grant_revoked(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    grant_id: str,
    revoke_reason: str,
    decision_id: str,
    verified: _VerifiedActor,
    replaced_by_grant_id: str | None = None,
) -> None:
    details: dict[str, object] = {
        "revoke_reason": revoke_reason,
        "decision_id": decision_id,
    }
    if replaced_by_grant_id is not None:
        details["replaced_by_grant_id"] = replaced_by_grant_id
    _insert_audit_event(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        event_type="permission_grant.revoked",
        actor_kind="human",
        actor_user_id=verified.user_id,
        actor_identity_id=verified.identity_id,
        surface=verified.client_surface,
        subject_type="permission_grants",
        subject_id=grant_id,
        details=details,
    )


def _validate_ongoing_grant_spec(
    create_ongoing_grant: GrantSpec | None,
    *,
    outcome: Literal["approved", "denied"],
) -> _ValidatedGrantSpec | None:
    if create_ongoing_grant is None:
        return None
    if outcome != "approved":
        raise PermissionValidationError(
            "create_ongoing_grant is only allowed when approving"
        )
    if not isinstance(create_ongoing_grant, GrantSpec):
        raise PermissionValidationError(
            "create_ongoing_grant must be a GrantSpec instance"
        )
    if not isinstance(create_ongoing_grant.allow_when_tainted, bool):
        raise PermissionValidationError("allow_when_tainted must be a boolean")
    return _ValidatedGrantSpec(
        targets=_validate_targets(create_ongoing_grant.targets),
        limits=_validate_limits(create_ongoing_grant.limits),
        allow_when_tainted=create_ongoing_grant.allow_when_tainted,
        expires_at=create_ongoing_grant.expires_at,
    )


def _apply_ongoing_grant_on_approval(
    conn: Connection,
    *,
    owner_id: str,
    project_id: str,
    binding_id: str,
    account_id: str,
    action_class: ActionClass,
    tool_ref: str,
    spec: _ValidatedGrantSpec,
    validated_expires_at: datetime | None,
    existing_grant_row: Mapping[Any, Any] | None,
    verified: _VerifiedActor,
    reason: str,
) -> PermissionGrantRecord:
    supersedes_id: str | None = None
    audit_type = "permission_grant.created"
    old_revoke_decision_id: str | None = None
    if existing_grant_row is not None:
        old_grant_id = existing_grant_row["id"]
        if existing_grant_row["is_expired"]:
            _auto_revoke_expired_grant(
                conn,
                owner_id=owner_id,
                project_id=project_id,
                grant_id=old_grant_id,
            )
        else:
            _, old_revoke_decision_id = _revoke_native_grant_row(
                conn,
                owner_id=owner_id,
                project_id=project_id,
                grant_id=old_grant_id,
                revoke_reason="superseded",
                verified=verified,
                reason=reason,
            )
            supersedes_id = old_grant_id
            audit_type = "permission_grant.widened"
    created_grant = _insert_new_grant(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        binding_id=binding_id,
        account_id=account_id,
        action_class=action_class,
        tool_ref=tool_ref,
        targets=spec.targets,
        allow_when_tainted=spec.allow_when_tainted,
        limits=spec.limits,
        expires_at=validated_expires_at,
        verified=verified,
        reason=reason,
        supersedes_grant_id=supersedes_id,
        audit_event_type=audit_type,
    )
    if supersedes_id is not None and old_revoke_decision_id is not None:
        _audit_grant_revoked(
            conn,
            owner_id=owner_id,
            project_id=project_id,
            grant_id=supersedes_id,
            revoke_reason="superseded",
            decision_id=old_revoke_decision_id,
            verified=verified,
            replaced_by_grant_id=created_grant.id,
        )
    return created_grant


# --- Grant lifecycle and approval mutations --------------------------------


def create_grant(
    conn: Connection,
    *,
    actor: PermissionActor,
    project_id: str,
    binding_id: str,
    action_class: ActionClass | str,
    tool_ref: str,
    targets: Sequence[TargetRef],
    allow_when_tainted: bool = False,
    limits: GrantLimits | None = None,
    expires_at: datetime | None = None,
    reason: str,
) -> PermissionGrantRecord:
    """Create an ongoing native permission grant for a change integration binding.

    Auto-revokes an expired unrevoked grant in the same scope before inserting;
    raises ``PermissionConflictError`` if an unexpired native grant exists.
    """
    _require_id(project_id, "project", "project_id")
    _require_id(binding_id, "binding", "binding_id")
    resolved_class = _validate_grantable_action_class(action_class)
    validated_tool_ref = _validate_tool_ref(tool_ref)
    validated_targets = _validate_targets(targets)
    validated_allow_tainted = _validate_allow_when_tainted(
        allow_when_tainted, resolved_class
    )
    validated_limits = _validate_limits(limits)
    validated_reason = _validate_reason(reason)

    proj_t = Project.__table__
    project_row = (
        conn.execute(
            select(proj_t.c.id, proj_t.c.owner_id).where(proj_t.c.id == project_id)
        )
        .mappings()
        .first()
    )
    if project_row is None:
        raise PermissionNotFoundError("project not found")
    owner_id = project_row["owner_id"]

    # Lock binding FOR SHARE before any advisory or grant locks.
    pib_t = ProjectIntegrationBinding.__table__
    binding_row = (
        conn.execute(
            select(pib_t.c.id, pib_t.c.owner_id, pib_t.c.access, pib_t.c.account_id)
            .where(
                pib_t.c.owner_id == owner_id,
                pib_t.c.project_id == project_id,
                pib_t.c.id == binding_id,
            )
            .with_for_update(read=True)
        )
        .mappings()
        .first()
    )
    if binding_row is None:
        raise PermissionNotFoundError("integration binding not found in project")
    if binding_row["access"] != "change":
        raise PermissionValidationError("binding does not allow changes")
    account_id = binding_row["account_id"]
    if account_id is None:
        raise PermissionValidationError("binding has no outside account")

    verified = _load_account_and_verify_admin(
        conn,
        actor=actor,
        owner_id=owner_id,
        project_id=project_id,
        account_id=account_id,
        allow_when_tainted=validated_allow_tainted,
    )
    validated_expires_at = _validate_expires_at(expires_at, _db_now(conn))

    existing_row = _lock_existing_scope_grant(
        conn,
        project_id=project_id,
        binding_id=binding_id,
        action_class=resolved_class.value,
        tool_ref=validated_tool_ref,
    )
    if existing_row is not None:
        if existing_row["is_expired"]:
            _auto_revoke_expired_grant(
                conn,
                owner_id=owner_id,
                project_id=project_id,
                grant_id=existing_row["id"],
            )
        else:
            raise PermissionConflictError(
                "an active grant already exists for this scope"
            )

    return _insert_new_grant(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        binding_id=binding_id,
        account_id=account_id,
        action_class=resolved_class,
        tool_ref=validated_tool_ref,
        targets=validated_targets,
        allow_when_tainted=validated_allow_tainted,
        limits=validated_limits,
        expires_at=validated_expires_at,
        verified=verified,
        reason=validated_reason,
    )


def widen_grant(
    conn: Connection,
    *,
    actor: PermissionActor,
    grant_id: str,
    targets: Sequence[TargetRef],
    allow_when_tainted: bool = False,
    limits: GrantLimits | None = None,
    expires_at: datetime | None = None,
    reason: str,
) -> PermissionGrantRecord:
    """Atomically supersede an active native grant with a replacement grant."""
    _require_id(grant_id, "permission_grant", "grant_id")
    validated_targets = _validate_targets(targets)
    validated_limits = _validate_limits(limits)
    validated_reason = _validate_reason(reason)

    # Read immutable routing columns without locking first to match global lock order.
    g_t = _table(PermissionGrant)
    initial = (
        conn.execute(
            select(
                g_t.c.id,
                g_t.c.owner_id,
                g_t.c.project_id,
                g_t.c.binding_id,
                g_t.c.account_id,
                g_t.c.action_class,
                g_t.c.tool_ref,
                g_t.c.origin,
                g_t.c.revoked_at,
            ).where(g_t.c.id == grant_id)
        )
        .mappings()
        .first()
    )
    if initial is None:
        raise PermissionNotFoundError("grant not found")
    if initial["origin"] != "native":
        raise PermissionConflictError("imported grants cannot be widened")
    if initial["revoked_at"] is not None:
        raise PermissionConflictError("grant is already revoked")

    resolved_class = _validate_grantable_action_class(initial["action_class"])
    validated_allow_tainted = _validate_allow_when_tainted(
        allow_when_tainted, resolved_class
    )

    owner_id = initial["owner_id"]
    project_id = initial["project_id"]
    binding_id = initial["binding_id"]
    account_id = initial["account_id"]

    pib_t = ProjectIntegrationBinding.__table__
    binding_row = (
        conn.execute(
            select(pib_t.c.id, pib_t.c.access, pib_t.c.account_id)
            .where(
                pib_t.c.owner_id == owner_id,
                pib_t.c.project_id == project_id,
                pib_t.c.id == binding_id,
            )
            .with_for_update(read=True)
        )
        .mappings()
        .first()
    )
    if binding_row is None:
        raise PermissionNotFoundError("integration binding not found in project")
    if binding_row["access"] != "change" or binding_row["account_id"] != account_id:
        raise PermissionConflictError("binding no longer matches grant")

    verified = _load_account_and_verify_admin(
        conn,
        actor=actor,
        owner_id=owner_id,
        project_id=project_id,
        account_id=account_id,
        allow_when_tainted=validated_allow_tainted,
    )
    validated_expires_at = _validate_expires_at(expires_at, _db_now(conn))

    _lock_grant_scope(
        conn,
        project_id=project_id,
        binding_id=binding_id,
        action_class=resolved_class.value,
        tool_ref=initial["tool_ref"],
    )
    _lock_grant(conn, grant_id)

    locked = (
        conn.execute(
            select(g_t.c.id, g_t.c.origin, g_t.c.revoked_at)
            .where(g_t.c.id == grant_id)
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if locked is None:
        raise PermissionNotFoundError("grant not found")
    if locked["origin"] != "native":
        raise PermissionConflictError("imported grants cannot be widened")
    if locked["revoked_at"] is not None:
        raise PermissionConflictError("grant is already revoked")

    _, revoke_decision_id = _revoke_native_grant_row(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        grant_id=grant_id,
        revoke_reason="superseded",
        verified=verified,
        reason=validated_reason,
    )
    new_grant = _insert_new_grant(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        binding_id=binding_id,
        account_id=account_id,
        action_class=resolved_class,
        tool_ref=initial["tool_ref"],
        targets=validated_targets,
        allow_when_tainted=validated_allow_tainted,
        limits=validated_limits,
        expires_at=validated_expires_at,
        verified=verified,
        reason=validated_reason,
        supersedes_grant_id=grant_id,
        audit_event_type="permission_grant.widened",
    )
    _audit_grant_revoked(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        grant_id=grant_id,
        revoke_reason="superseded",
        decision_id=revoke_decision_id,
        verified=verified,
        replaced_by_grant_id=new_grant.id,
    )
    return new_grant


def revoke_grant(
    conn: Connection,
    *,
    actor: PermissionActor,
    grant_id: str,
    reason: str,
) -> PermissionGrantRecord:
    """Immediately revoke an active native grant with full decision and audit trail.

    Permitted actors: verified platform admin (including ``break_glass``),
    verified non-break-glass project admin, or verified non-break-glass active
    non-observer project member who is either ``granted_by_user_id`` or the
    account's ``represents_user_id``.
    """
    _require_id(grant_id, "permission_grant", "grant_id")
    validated_reason = _validate_reason(reason)

    # Read immutable routing columns without locking first to match global lock order.
    g_t = _table(PermissionGrant)
    initial = (
        conn.execute(
            select(
                g_t.c.id,
                g_t.c.owner_id,
                g_t.c.project_id,
                g_t.c.binding_id,
                g_t.c.account_id,
                g_t.c.granted_by_user_id,
                g_t.c.origin,
                g_t.c.revoked_at,
            ).where(g_t.c.id == grant_id)
        )
        .mappings()
        .first()
    )
    if initial is None:
        raise PermissionNotFoundError("grant not found")
    if initial["origin"] != "native":
        raise PermissionConflictError("imported grants cannot be revoked")
    if initial["revoked_at"] is not None:
        raise PermissionConflictError("grant is already revoked")

    owner_id = initial["owner_id"]
    project_id = initial["project_id"]

    pib_t = ProjectIntegrationBinding.__table__
    binding_exists = conn.execute(
        select(pib_t.c.id)
        .where(
            pib_t.c.owner_id == owner_id,
            pib_t.c.project_id == project_id,
            pib_t.c.id == initial["binding_id"],
        )
        .with_for_update(read=True)
    ).first()
    if binding_exists is None:
        raise PermissionNotFoundError("integration binding not found in project")

    oa_t = OutsideAccount.__table__
    account_row = (
        conn.execute(
            select(oa_t.c.represents_user_id).where(
                oa_t.c.owner_id == owner_id, oa_t.c.id == initial["account_id"]
            )
        )
        .mappings()
        .first()
    )
    represents_user_id = (
        account_row["represents_user_id"] if account_row is not None else None
    )

    verified = _verify_actor(
        conn,
        actor,
        owner_id=owner_id,
        project_id=project_id,
        allow_break_glass=True,
    )
    if verified.surface == IdentitySurface.break_glass:
        allowed = Permission.platform_permissions_revoke in verified.permissions
    else:
        is_platform_admin = (
            Permission.platform_permissions_revoke in verified.permissions
        )
        is_project_admin = Permission.approvals_decide in verified.permissions
        is_eligible_member = Permission.project_operate in verified.permissions and (
            verified.user_id == initial["granted_by_user_id"]
            or (
                represents_user_id is not None
                and verified.user_id == represents_user_id
            )
        )
        allowed = is_platform_admin or is_project_admin or is_eligible_member
    if not allowed:
        raise PermissionDeniedError("actor lacks authority to revoke this grant")

    _lock_grant(conn, grant_id)

    locked = (
        conn.execute(
            select(g_t.c.id, g_t.c.origin, g_t.c.revoked_at)
            .where(g_t.c.id == grant_id)
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if locked is None:
        raise PermissionNotFoundError("grant not found")
    if locked["origin"] != "native":
        raise PermissionConflictError("imported grants cannot be revoked")
    if locked["revoked_at"] is not None:
        raise PermissionConflictError("grant is already revoked")

    row, revoke_decision_id = _revoke_native_grant_row(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        grant_id=grant_id,
        revoke_reason="user_revoked",
        verified=verified,
        reason=validated_reason,
    )
    _audit_grant_revoked(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        grant_id=grant_id,
        revoke_reason="user_revoked",
        decision_id=revoke_decision_id,
        verified=verified,
    )
    return _row_to_grant_record(row)


def decide_permission_request(
    conn: Connection,
    *,
    actor: PermissionActor,
    request_id: str,
    outcome: Literal["approved", "denied"],
    reason: str,
    create_ongoing_grant: GrantSpec | None = None,
) -> DecisionOutcomeResult:
    """Record a human approval or denial on a pending native permission request.

    Optionally creates or supersedes an ongoing grant in the same transaction
    when ``outcome == "approved"`` and the action class is grantable.
    """
    _require_id(request_id, "permission_request", "request_id")
    if outcome not in ("approved", "denied"):
        raise PermissionValidationError("outcome must be approved or denied")
    validated_reason = _validate_reason(reason)
    validated_spec = _validate_ongoing_grant_spec(create_ongoing_grant, outcome=outcome)

    # Read immutable routing columns without locking first to match global lock order.
    pr_t = _table(PermissionRequest)
    initial = (
        conn.execute(
            select(
                pr_t.c.id,
                pr_t.c.owner_id,
                pr_t.c.project_id,
                pr_t.c.run_id,
                pr_t.c.binding_id,
                pr_t.c.account_id,
                pr_t.c.credential_id,
                pr_t.c.action_class,
                pr_t.c.tool_ref,
                pr_t.c.origin,
                pr_t.c.status,
            ).where(pr_t.c.id == request_id)
        )
        .mappings()
        .first()
    )
    if initial is None:
        raise PermissionNotFoundError("permission request not found")
    if initial["origin"] != "native":
        raise PermissionConflictError("imported permission requests cannot be decided")
    if initial["status"] != "pending":
        raise PermissionConflictError("permission request is not pending")

    resolved_grant_class: ActionClass | None = None
    if validated_spec is not None:
        resolved_grant_class = _validate_grantable_action_class(initial["action_class"])
        _validate_allow_when_tainted(
            validated_spec.allow_when_tainted, resolved_grant_class
        )

    owner_id = initial["owner_id"]
    project_id = initial["project_id"]
    run_id = initial["run_id"]
    binding_id = initial["binding_id"]
    account_id = initial["account_id"]
    credential_id = initial["credential_id"]

    # Lock runs FOR SHARE (Level 2) before project_integration_bindings (Level 3)
    # so the decisions(project_id, run_id) FK check never inverts lock order.
    runs_t = _table(Run)
    run_exists = conn.execute(
        select(runs_t.c.id)
        .where(
            runs_t.c.owner_id == owner_id,
            runs_t.c.project_id == project_id,
            runs_t.c.id == run_id,
        )
        .with_for_update(read=True)
    ).first()
    if run_exists is None:
        raise PermissionNotFoundError("run not found in project")

    pib_t = ProjectIntegrationBinding.__table__
    binding_row = (
        conn.execute(
            select(
                pib_t.c.id,
                pib_t.c.access,
                pib_t.c.account_id,
                pib_t.c.credential_id,
            )
            .where(
                pib_t.c.owner_id == owner_id,
                pib_t.c.project_id == project_id,
                pib_t.c.id == binding_id,
            )
            .with_for_update(read=True)
        )
        .mappings()
        .first()
    )
    if binding_row is None:
        raise PermissionNotFoundError("integration binding not found in project")
    if outcome == "approved" and (
        binding_row["access"] != "change"
        or binding_row["account_id"] != account_id
        or binding_row["credential_id"] != credential_id
    ):
        raise PermissionConflictError(
            "binding no longer matches the permission request"
        )

    verified = _load_account_and_verify_admin(
        conn,
        actor=actor,
        owner_id=owner_id,
        project_id=project_id,
        account_id=account_id,
        allow_when_tainted=(
            validated_spec.allow_when_tainted if validated_spec is not None else False
        ),
        require_project_area=(outcome == "approved"),
    )
    if outcome == "approved" and not _is_credential_active(
        conn,
        owner_id=owner_id,
        credential_id=credential_id,
        account_id=account_id,
    ):
        raise PermissionConflictError("credential is missing or revoked")

    validated_expires_at: datetime | None = None
    existing_grant_row: Mapping[Any, Any] | None = None
    if validated_spec is not None:
        assert resolved_grant_class is not None
        validated_expires_at = _validate_expires_at(
            validated_spec.expires_at, _db_now(conn)
        )
        existing_grant_row = _lock_existing_scope_grant(
            conn,
            project_id=project_id,
            binding_id=binding_id,
            action_class=resolved_grant_class.value,
            tool_ref=initial["tool_ref"],
        )

    locked_req = (
        conn.execute(
            select(
                pr_t.c.id,
                pr_t.c.origin,
                pr_t.c.status,
                (pr_t.c.expires_at <= func.now()).label("is_expired"),
            )
            .where(pr_t.c.id == request_id)
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if locked_req is None:
        raise PermissionNotFoundError("permission request not found")
    if locked_req["origin"] != "native":
        raise PermissionConflictError("imported permission requests cannot be decided")
    if locked_req["status"] != "pending":
        raise PermissionConflictError("permission request is not pending")
    if outcome == "approved" and locked_req["is_expired"]:
        raise PermissionConflictError("permission request has expired")

    decision_id = _insert_permission_decision(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        subject_type="permission_requests",
        subject_id=request_id,
        outcome=outcome,
        reason=validated_reason,
        verified=verified,
        run_id=initial["run_id"],
    )
    updated_req = (
        conn.execute(
            update(pr_t)
            .where(
                pr_t.c.id == request_id,
                pr_t.c.origin == "native",
                pr_t.c.status == "pending",
            )
            .values(
                status=outcome,
                decision_id=decision_id,
                decided_by_user_id=verified.user_id,
                decided_at=func.greatest(func.now(), pr_t.c.created_at),
            )
            .returning(pr_t)
        )
        .mappings()
        .first()
    )
    if updated_req is None:
        raise PermissionConflictError("permission request is not pending")

    created_grant: PermissionGrantRecord | None = None
    if validated_spec is not None:
        assert resolved_grant_class is not None
        created_grant = _apply_ongoing_grant_on_approval(
            conn,
            owner_id=owner_id,
            project_id=project_id,
            binding_id=binding_id,
            account_id=account_id,
            action_class=resolved_grant_class,
            tool_ref=initial["tool_ref"],
            spec=validated_spec,
            validated_expires_at=validated_expires_at,
            existing_grant_row=existing_grant_row,
            verified=verified,
            reason=validated_reason,
        )

    req_details: dict[str, object] = {
        "outcome": outcome,
        "decision_id": decision_id,
    }
    if created_grant is not None:
        req_details["created_grant_id"] = created_grant.id
    _insert_audit_event(
        conn,
        owner_id=owner_id,
        project_id=project_id,
        event_type="permission_request.decided",
        actor_kind="human",
        actor_user_id=verified.user_id,
        actor_identity_id=verified.identity_id,
        surface=verified.client_surface,
        subject_type="permission_requests",
        subject_id=request_id,
        run_id=initial["run_id"],
        details=req_details,
    )
    return DecisionOutcomeResult(
        request=_row_to_request_record(updated_req),
        grant=created_grant,
    )


# --- Monotonic run taint helpers -------------------------------------------


def mark_run_tainted(
    conn: Connection,
    *,
    project_id: str,
    run_id: str,
    source_event_id: str | None = None,
) -> datetime:
    """Monotonically stamp ``runs.tainted_at`` for a run in ``project_id``."""
    _require_id(project_id, "project", "project_id")
    _require_id(run_id, "run", "run_id")
    if source_event_id is not None:
        _require_id(source_event_id, "run_event", "source_event_id")

    runs_t = _table(Run)
    run_row = (
        conn.execute(
            select(runs_t.c.id, runs_t.c.owner_id, runs_t.c.tainted_at)
            .where(runs_t.c.project_id == project_id, runs_t.c.id == run_id)
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if run_row is None:
        raise PermissionNotFoundError("run not found in project")

    if source_event_id is not None:
        ev_t = RunEvent.__table__
        event_exists = conn.execute(
            select(ev_t.c.id).where(
                ev_t.c.project_id == project_id,
                ev_t.c.run_id == run_id,
                ev_t.c.id == source_event_id,
            )
        ).first()
        if event_exists is None:
            raise PermissionNotFoundError("source event not found for run")

    existing = run_row["tainted_at"]
    if existing is not None:
        return cast("datetime", existing)

    stamped = cast(
        "datetime",
        conn.execute(
            update(runs_t)
            .where(
                runs_t.c.project_id == project_id,
                runs_t.c.id == run_id,
                runs_t.c.tainted_at.is_(None),
            )
            .values(tainted_at=func.now(), updated_at=func.now())
            .returning(runs_t.c.tainted_at)
        ).scalar_one(),
    )
    details: dict[str, object] = {}
    if source_event_id is not None:
        details["source_event_id"] = source_event_id
    _insert_audit_event(
        conn,
        owner_id=run_row["owner_id"],
        project_id=project_id,
        event_type="run.tainted",
        actor_kind="system",
        actor_user_id=None,
        actor_identity_id=None,
        surface="api",
        subject_type="runs",
        subject_id=run_id,
        run_id=run_id,
        details=details,
    )
    return stamped


def inherit_parent_taint(
    conn: Connection,
    *,
    project_id: str,
    child_run_id: str,
    parent_run_id: str,
) -> datetime | None:
    """Monotonically propagate taint from ``parent_run_id`` to its direct child."""
    _require_id(project_id, "project", "project_id")
    _require_id(child_run_id, "run", "child_run_id")
    _require_id(parent_run_id, "run", "parent_run_id")
    if child_run_id == parent_run_id:
        raise PermissionValidationError("child run cannot inherit taint from itself")

    runs_t = _table(Run)
    # Lock parent (FOR SHARE) and child (FOR UPDATE) in ascending id order to avoid
    # AB-BA deadlocks with run_store.interrupt_open_runs (ORDER BY runs.id FOR UPDATE).
    if parent_run_id < child_run_id:
        parent_row = (
            conn.execute(
                select(runs_t.c.id, runs_t.c.tainted_at)
                .where(runs_t.c.project_id == project_id, runs_t.c.id == parent_run_id)
                .with_for_update(read=True)
            )
            .mappings()
            .first()
        )
        if parent_row is None:
            raise PermissionNotFoundError("parent run not found in project")
        child_row = (
            conn.execute(
                select(
                    runs_t.c.id,
                    runs_t.c.owner_id,
                    runs_t.c.parent_run_id,
                    runs_t.c.tainted_at,
                )
                .where(runs_t.c.project_id == project_id, runs_t.c.id == child_run_id)
                .with_for_update()
            )
            .mappings()
            .first()
        )
        if child_row is None:
            raise PermissionNotFoundError("child run not found in project")
    else:
        child_row = (
            conn.execute(
                select(
                    runs_t.c.id,
                    runs_t.c.owner_id,
                    runs_t.c.parent_run_id,
                    runs_t.c.tainted_at,
                )
                .where(runs_t.c.project_id == project_id, runs_t.c.id == child_run_id)
                .with_for_update()
            )
            .mappings()
            .first()
        )
        if child_row is None:
            raise PermissionNotFoundError("child run not found in project")
        parent_row = (
            conn.execute(
                select(runs_t.c.id, runs_t.c.tainted_at)
                .where(runs_t.c.project_id == project_id, runs_t.c.id == parent_run_id)
                .with_for_update(read=True)
            )
            .mappings()
            .first()
        )
        if parent_row is None:
            raise PermissionNotFoundError("parent run not found in project")
    if child_row["parent_run_id"] != parent_run_id:
        raise PermissionValidationError("child run does not descend from parent run")

    if child_row["tainted_at"] is not None:
        return cast("datetime", child_row["tainted_at"])
    parent_tainted = parent_row["tainted_at"]
    if parent_tainted is None:
        return None

    stamped = cast(
        "datetime",
        conn.execute(
            update(runs_t)
            .where(
                runs_t.c.project_id == project_id,
                runs_t.c.id == child_run_id,
                runs_t.c.tainted_at.is_(None),
            )
            .values(tainted_at=parent_tainted, updated_at=func.now())
            .returning(runs_t.c.tainted_at)
        ).scalar_one(),
    )
    _insert_audit_event(
        conn,
        owner_id=child_row["owner_id"],
        project_id=project_id,
        event_type="run.taint_inherited",
        actor_kind="system",
        actor_user_id=None,
        actor_identity_id=None,
        surface="api",
        subject_type="runs",
        subject_id=child_run_id,
        run_id=child_run_id,
        details={"parent_run_id": parent_run_id},
    )
    return stamped


# --- Atomic outside-action gate helpers ------------------------------------


def _lookup_outside_action(
    conn: Connection, *, project_id: str, run_id: str, idempotency_key: str
) -> Mapping[Any, Any] | None:
    oa_t = _table(OutsideAction)
    return (
        conn.execute(
            select(oa_t).where(
                oa_t.c.project_id == project_id,
                oa_t.c.run_id == run_id,
                oa_t.c.idempotency_key == idempotency_key,
            )
        )
        .mappings()
        .first()
    )


def _outside_action_matches(row: Mapping[Any, Any], ctx: _GateContext) -> bool:
    return (
        row["owner_id"] == ctx.owner_id
        and row["project_id"] == ctx.proposal.project_id
        and row["run_id"] == ctx.proposal.run_id
        and row["idempotency_key"] == ctx.proposal.idempotency_key
        and row["caller_kind"] == ctx.proposal.caller_kind.value
        and row["action_class"] == ctx.proposal.action_class.value
        and row["tool_ref"] == ctx.proposal.tool_ref
        and row["binding_id"] == ctx.proposal.binding_id
        and row["account_id"] == ctx.account_id
        and row["credential_id"] == ctx.credential_id
        and row["step_key"] == ctx.proposal.step_key
        and isinstance(row["envelope_sha256"], str)
        and hmac.compare_digest(row["envelope_sha256"], ctx.envelope_sha256)
        and row["envelope_object_key"] == ctx.envelope_object_key
    )


def _permission_request_matches(row: Mapping[Any, Any], ctx: _GateContext) -> bool:
    return (
        row["owner_id"] == ctx.owner_id
        and row["project_id"] == ctx.proposal.project_id
        and row["run_id"] == ctx.proposal.run_id
        and row["idempotency_key"] == ctx.proposal.idempotency_key
        and row["binding_id"] == ctx.proposal.binding_id
        and row["account_id"] == ctx.account_id
        and row["credential_id"] == ctx.credential_id
        and row["action_class"] == ctx.proposal.action_class.value
        and row["tool_ref"] == ctx.proposal.tool_ref
        and isinstance(row["envelope_sha256"], str)
        and hmac.compare_digest(row["envelope_sha256"], ctx.envelope_sha256)
        and row["envelope_object_key"] == ctx.envelope_object_key
    )


def _replay_result_for_existing(
    row: Mapping[Any, Any],
    ctx: _GateContext,
    *,
    policy_remedy_notice: Mapping[str, Any] | None = None,
) -> AuthorizationResult:
    if not _outside_action_matches(row, ctx):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse,
            reason="idempotency_key_conflict",
            outside_action_id=row["id"],
            outside_action_status=row["status"],
            replayed=False,
            policy_remedy_notice=policy_remedy_notice,
        )
    if row["origin"] != "native":
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse,
            reason="outside_action_imported",
            outside_action_id=row["id"],
            outside_action_status=row["status"],
            replayed=False,
            policy_remedy_notice=policy_remedy_notice,
        )
    if row["status"] == "refused":
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse,
            reason="action_previously_refused",
            outside_action_id=row["id"],
            permission_request_id=row["permission_request_id"],
            outside_action_status="refused",
            replayed=True,
            policy_remedy_notice=policy_remedy_notice,
        )
    if row["status"] in _NON_REFUSED_REPLAY_STATUSES:
        return AuthorizationResult(
            verdict=PermissionVerdict.allow,
            reason="replayed",
            outside_action_id=row["id"],
            permission_request_id=row["permission_request_id"],
            grant_use_id=row["grant_use_id"],
            replayed=True,
            outside_action_status=row["status"],
            policy_remedy_notice=policy_remedy_notice,
        )
    return AuthorizationResult(
        verdict=PermissionVerdict.refuse,
        reason="unknown_outside_action_status",
        outside_action_id=row["id"],
        outside_action_status=row["status"],
        replayed=False,
        policy_remedy_notice=policy_remedy_notice,
    )


def _record_refused_outside_action(
    conn: Connection,
    ctx: _GateContext,
    *,
    error_code: str,
    permission_request_id: str | None = None,
) -> tuple[str | None, str | None, str | None]:
    """Insert a refused ``outside_actions`` row if none already exists for the key.

    Returns ``(outside_action_id, outside_action_status, existing_request_id)``
    for an inserted or existing ``refused`` row, or ``(None, None, None)`` if a
    pre-existing non-refused row occupies the idempotency key.
    """
    oa_t = _table(OutsideAction)
    oa_id = make_id("outact")
    inserted_id = conn.execute(
        pg_insert(oa_t)
        .values(
            id=oa_id,
            owner_id=ctx.owner_id,
            project_id=ctx.proposal.project_id,
            run_id=ctx.proposal.run_id,
            step_key=ctx.proposal.step_key,
            idempotency_key=ctx.proposal.idempotency_key,
            caller_kind=ctx.proposal.caller_kind.value,
            action_class=ctx.proposal.action_class.value,
            tool_ref=ctx.proposal.tool_ref,
            binding_id=ctx.proposal.binding_id,
            account_id=ctx.account_id,
            credential_id=ctx.credential_id,
            represented_user_id=ctx.represented_user_id,
            envelope_sha256=ctx.envelope_sha256,
            envelope_object_key=ctx.envelope_object_key,
            permission_request_id=permission_request_id,
            grant_use_id=None,
            status="refused",
            finished_at=None,
            external_ref=None,
            error_code=error_code,
            origin="native",
        )
        .on_conflict_do_nothing(
            index_elements=["project_id", "run_id", "idempotency_key"]
        )
        .returning(oa_t.c.id)
    ).scalar_one_or_none()
    if inserted_id is not None:
        return (cast("str", inserted_id), "refused", permission_request_id)
    existing = _lookup_outside_action(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if (
        existing is None
        or existing["status"] != "refused"
        or existing["origin"] != "native"
        or not _outside_action_matches(existing, ctx)
    ):
        return (None, None, None)
    return (
        cast("str", existing["id"]),
        "refused",
        cast("str | None", existing["permission_request_id"]),
    )


def _refuse_with_record(
    conn: Connection,
    ctx: _GateContext,
    *,
    reason: str,
    error_code: str,
    permission_request_id: str | None = None,
    grant_id: str | None = None,
    policy_remedy_notice: Mapping[str, Any] | None = None,
) -> AuthorizationResult:
    oa_id, oa_status, recorded_req_id = _record_refused_outside_action(
        conn,
        ctx,
        error_code=error_code,
        permission_request_id=permission_request_id,
    )
    return AuthorizationResult(
        verdict=PermissionVerdict.refuse,
        reason=reason,
        outside_action_id=oa_id,
        permission_request_id=(
            recorded_req_id if oa_id is not None else permission_request_id
        ),
        grant_id=grant_id,
        outside_action_status=oa_status,
        policy_remedy_notice=policy_remedy_notice,
    )


def _insert_dispatched_outside_action(
    conn: Connection,
    ctx: _GateContext,
    *,
    permission_request_id: str | None,
    grant_use_id: str | None,
) -> str:
    oa_t = _table(OutsideAction)
    oa_id = make_id("outact")
    conn.execute(
        insert(oa_t).values(
            id=oa_id,
            owner_id=ctx.owner_id,
            project_id=ctx.proposal.project_id,
            run_id=ctx.proposal.run_id,
            step_key=ctx.proposal.step_key,
            idempotency_key=ctx.proposal.idempotency_key,
            caller_kind=ctx.proposal.caller_kind.value,
            action_class=ctx.proposal.action_class.value,
            tool_ref=ctx.proposal.tool_ref,
            binding_id=ctx.proposal.binding_id,
            account_id=ctx.account_id,
            credential_id=ctx.credential_id,
            represented_user_id=ctx.represented_user_id,
            envelope_sha256=ctx.envelope_sha256,
            envelope_object_key=ctx.envelope_object_key,
            permission_request_id=permission_request_id,
            grant_use_id=grant_use_id,
            status="dispatched",
            origin="native",
        )
    )
    return oa_id


def _lookup_permission_request(
    conn: Connection, *, project_id: str, run_id: str, idempotency_key: str
) -> Mapping[Any, Any] | None:
    pr_t = _table(PermissionRequest)
    return (
        conn.execute(
            select(
                pr_t,
                (pr_t.c.expires_at <= func.now()).label("is_expired"),
            ).where(
                pr_t.c.project_id == project_id,
                pr_t.c.run_id == run_id,
                pr_t.c.idempotency_key == idempotency_key,
            )
        )
        .mappings()
        .first()
    )


def _recheck_after_request_race(
    conn: Connection,
    ctx: _GateContext,
    *,
    req_id: str,
    policy_remedy_notice: Mapping[str, Any] | None,
) -> AuthorizationResult:
    rechecked_oa = _lookup_outside_action(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if rechecked_oa is not None:
        return _replay_result_for_existing(
            rechecked_oa, ctx, policy_remedy_notice=policy_remedy_notice
        )

    rechecked_req = _lookup_permission_request(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if rechecked_req is None:
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_unavailable",
            error_code="request_unavailable",
            policy_remedy_notice=policy_remedy_notice,
        )
    if not _permission_request_matches(rechecked_req, ctx):
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_mismatch",
            error_code="permission_request_mismatch",
            permission_request_id=None,
            policy_remedy_notice=policy_remedy_notice,
        )
    if rechecked_req["origin"] != "native":
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_imported",
            error_code="request_imported",
            permission_request_id=None,
            policy_remedy_notice=policy_remedy_notice,
        )

    pr_t = _table(PermissionRequest)
    if rechecked_req["status"] == "approved" and rechecked_req["is_expired"]:
        expired_approved = conn.execute(
            update(pr_t)
            .where(
                pr_t.c.id == req_id,
                pr_t.c.origin == "native",
                pr_t.c.status == "approved",
                pr_t.c.expires_at <= func.now(),
            )
            .values(status="expired")
            .returning(pr_t.c.id)
        ).first()
        if expired_approved is not None:
            return _refuse_with_record(
                conn,
                ctx,
                reason="permission_request_expired",
                error_code="request_expired",
                permission_request_id=req_id,
                policy_remedy_notice=policy_remedy_notice,
            )
        # Concurrent consumption won the race between rechecked_req and UPDATE.
        post_race_oa = _lookup_outside_action(
            conn,
            project_id=ctx.proposal.project_id,
            run_id=ctx.proposal.run_id,
            idempotency_key=ctx.proposal.idempotency_key,
        )
        if post_race_oa is not None:
            return _replay_result_for_existing(
                post_race_oa, ctx, policy_remedy_notice=policy_remedy_notice
            )
        rechecked_req = _lookup_permission_request(
            conn,
            project_id=ctx.proposal.project_id,
            run_id=ctx.proposal.run_id,
            idempotency_key=ctx.proposal.idempotency_key,
        )
        if rechecked_req is None:
            return _refuse_with_record(
                conn,
                ctx,
                reason="permission_request_unavailable",
                error_code="request_unavailable",
                policy_remedy_notice=policy_remedy_notice,
            )

    new_status = rechecked_req["status"]
    return _refuse_with_record(
        conn,
        ctx,
        reason=f"permission_request_{new_status}",
        error_code=f"request_{new_status}"
        if _ERROR_CODE_RE.fullmatch(f"request_{new_status}")
        else "request_unavailable",
        permission_request_id=req_id,
        policy_remedy_notice=policy_remedy_notice,
    )


def _handle_existing_permission_request(
    conn: Connection,
    ctx: _GateContext,
    req_row: Mapping[Any, Any],
    *,
    policy_remedy_notice: Mapping[str, Any] | None,
) -> AuthorizationResult:
    if not _permission_request_matches(req_row, ctx):
        # Never attach permission_request_id to outside_actions on parity mismatch.
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_mismatch",
            error_code="permission_request_mismatch",
            permission_request_id=None,
            policy_remedy_notice=policy_remedy_notice,
        )

    if req_row["origin"] != "native":
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_imported",
            error_code="request_imported",
            permission_request_id=None,
            policy_remedy_notice=policy_remedy_notice,
        )

    req_id = req_row["id"]
    status = req_row["status"]
    pr_t = _table(PermissionRequest)

    if status == "pending":
        if req_row["is_expired"]:
            expired_pending = conn.execute(
                update(pr_t)
                .where(
                    pr_t.c.id == req_id,
                    pr_t.c.origin == "native",
                    pr_t.c.status == "pending",
                    pr_t.c.expires_at <= func.now(),
                )
                .values(status="expired")
                .returning(pr_t.c.id)
            ).first()
            if expired_pending is not None:
                return _refuse_with_record(
                    conn,
                    ctx,
                    reason="permission_request_expired",
                    error_code="request_expired",
                    permission_request_id=req_id,
                    policy_remedy_notice=policy_remedy_notice,
                )
            return _recheck_after_request_race(
                conn,
                ctx,
                req_id=req_id,
                policy_remedy_notice=policy_remedy_notice,
            )
        return AuthorizationResult(
            verdict=PermissionVerdict.ask,
            reason=req_row["reason"],
            permission_request_id=req_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    if status == "approved":
        consumed = (
            conn.execute(
                update(pr_t)
                .where(
                    pr_t.c.id == req_id,
                    pr_t.c.origin == "native",
                    pr_t.c.status == "approved",
                    pr_t.c.consumed_at.is_(None),
                    pr_t.c.expires_at > func.now(),
                )
                .values(
                    status="consumed",
                    consumed_at=func.greatest(func.now(), pr_t.c.decided_at),
                )
                .returning(pr_t.c.id)
            )
            .mappings()
            .first()
        )
        if consumed is not None:
            oa_id = _insert_dispatched_outside_action(
                conn,
                ctx,
                permission_request_id=req_id,
                grant_use_id=None,
            )
            return AuthorizationResult(
                verdict=PermissionVerdict.allow,
                reason="permission_request_consumed",
                outside_action_id=oa_id,
                permission_request_id=req_id,
                replayed=False,
                outside_action_status="dispatched",
                policy_remedy_notice=policy_remedy_notice,
            )

        # Conditional update lost a race or approval expired: re-check outside_actions
        # first, then permission_requests, with no grant fallthrough.
        return _recheck_after_request_race(
            conn,
            ctx,
            req_id=req_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    if status in _REQUEST_TERMINAL_REFUSE_STATUSES:
        return _refuse_with_record(
            conn,
            ctx,
            reason=f"permission_request_{status}",
            error_code=f"request_{status}",
            permission_request_id=req_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    if status == "consumed":
        rechecked_oa = _lookup_outside_action(
            conn,
            project_id=ctx.proposal.project_id,
            run_id=ctx.proposal.run_id,
            idempotency_key=ctx.proposal.idempotency_key,
        )
        if rechecked_oa is not None:
            return _replay_result_for_existing(
                rechecked_oa, ctx, policy_remedy_notice=policy_remedy_notice
            )
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_already_consumed",
            error_code="request_consumed",
            permission_request_id=req_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    return _refuse_with_record(
        conn,
        ctx,
        reason="permission_request_invalid_state",
        error_code="request_invalid_state",
        permission_request_id=req_id,
        policy_remedy_notice=policy_remedy_notice,
    )


def _create_or_load_permission_request(
    conn: Connection,
    ctx: _GateContext,
    *,
    reason: str,
    request_ttl: timedelta,
    policy_remedy_notice: Mapping[str, Any] | None,
) -> AuthorizationResult:
    if reason not in _VALID_REQUEST_REASONS:
        return _refuse_with_record(
            conn,
            ctx,
            reason="invalid_request_reason",
            error_code="invalid_request_reason",
            policy_remedy_notice=policy_remedy_notice,
        )
    try:
        target_json, suggested_json = _serialize_request_jsonb(
            ctx.proposal.target, ctx.proposal.suggested_grant
        )
    except PermissionValidationError:
        return _refuse_with_record(
            conn,
            ctx,
            reason="invalid_request_payload",
            error_code="invalid_request_payload",
            policy_remedy_notice=policy_remedy_notice,
        )
    pr_t = _table(PermissionRequest)
    req_id = make_id("permreq")
    inserted_id = conn.execute(
        pg_insert(pr_t)
        .values(
            id=req_id,
            owner_id=ctx.owner_id,
            project_id=ctx.proposal.project_id,
            run_id=ctx.proposal.run_id,
            binding_id=ctx.proposal.binding_id,
            account_id=ctx.account_id,
            credential_id=ctx.credential_id,
            action_class=ctx.proposal.action_class.value,
            tool_ref=ctx.proposal.tool_ref,
            target=target_json,
            envelope_sha256=ctx.envelope_sha256,
            envelope_object_key=ctx.envelope_object_key,
            idempotency_key=ctx.proposal.idempotency_key,
            reason=reason,
            suggested_grant=suggested_json,
            status="pending",
            expires_at=func.now() + request_ttl,
            origin="native",
        )
        .on_conflict_do_nothing(
            index_elements=["project_id", "run_id", "idempotency_key"]
        )
        .returning(pr_t.c.id)
    ).scalar_one_or_none()
    if inserted_id is not None:
        return AuthorizationResult(
            verdict=PermissionVerdict.ask,
            reason=reason,
            permission_request_id=inserted_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    existing_req = _lookup_permission_request(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if existing_req is None:
        return _refuse_with_record(
            conn,
            ctx,
            reason="permission_request_conflict",
            error_code="request_conflict",
            policy_remedy_notice=policy_remedy_notice,
        )
    return _handle_existing_permission_request(
        conn, ctx, existing_req, policy_remedy_notice=policy_remedy_notice
    )


def _evaluate_active_grant(
    conn: Connection,
    ctx: _GateContext,
    *,
    grant_id: str,
    subject_ids: Mapping[str, object] | None,
    request_ttl: timedelta,
    policy_remedy_notice: Mapping[str, Any] | None,
) -> AuthorizationResult:
    _lock_grant(conn, grant_id)

    # Re-check outside_actions after acquiring the per-grant advisory lock.
    existing_oa = _lookup_outside_action(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if existing_oa is not None:
        return _replay_result_for_existing(
            existing_oa, ctx, policy_remedy_notice=policy_remedy_notice
        )

    # Re-check permission_requests in case another call created one while waiting.
    existing_req = _lookup_permission_request(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if existing_req is not None:
        return _handle_existing_permission_request(
            conn, ctx, existing_req, policy_remedy_notice=policy_remedy_notice
        )

    g_t = _table(PermissionGrant)
    grant_row = (
        conn.execute(
            select(
                g_t,
                (
                    g_t.c.expires_at.is_not(None) & (g_t.c.expires_at <= func.now())
                ).label("is_expired"),
            )
            .where(
                g_t.c.id == grant_id,
                g_t.c.project_id == ctx.proposal.project_id,
                g_t.c.binding_id == ctx.proposal.binding_id,
                g_t.c.account_id == ctx.account_id,
                g_t.c.action_class == ctx.proposal.action_class.value,
                g_t.c.tool_ref == ctx.proposal.tool_ref,
                g_t.c.origin == "native",
                g_t.c.revoked_at.is_(None),
            )
            .with_for_update(read=True)
        )
        .mappings()
        .first()
    )
    if grant_row is None or grant_row["is_expired"]:
        return _create_or_load_permission_request(
            conn,
            ctx,
            reason="no_matching_grant",
            request_ttl=request_ttl,
            policy_remedy_notice=policy_remedy_notice,
        )

    try:
        parsed_targets = GrantTargetList.validate_python(grant_row["targets"])
    except (ValidationError, ValueError):
        return _refuse_with_record(
            conn,
            ctx,
            reason="invalid_grant_targets",
            error_code="invalid_grant_targets",
            grant_id=grant_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    if not any(target_matches(gt, ctx.proposal.target) for gt in parsed_targets):
        return _create_or_load_permission_request(
            conn,
            ctx,
            reason="no_matching_grant",
            request_ttl=request_ttl,
            policy_remedy_notice=policy_remedy_notice,
        )

    if ctx.run_tainted and (
        not grant_row["allow_when_tainted"]
        or ctx.account_kind == "person"
        or not may_opt_in_when_tainted(ctx.proposal.action_class)
    ):
        return _create_or_load_permission_request(
            conn,
            ctx,
            reason="tainted_session",
            request_ttl=request_ttl,
            policy_remedy_notice=policy_remedy_notice,
        )

    per_subject_max = grant_row["per_subject_max"]
    per_subject_kind = grant_row["per_subject_kind"]
    per_window_max = grant_row["per_window_max"]
    window_seconds = grant_row["window_seconds"]
    total_max = grant_row["total_max"]

    try:
        if per_subject_kind is not None:
            resolved_kind = SubjectKind(per_subject_kind)
            effective_ids: dict[str, object] = (
                dict(subject_ids) if subject_ids is not None else {}
            )
            if resolved_kind == SubjectKind.run:
                effective_ids["run_id"] = ctx.proposal.run_id
            subject_key = derive_subject_key(
                resolved_kind, ctx.proposal.target, effective_ids
            )
        else:
            subject_key = derive_subject_key(SubjectKind.target, ctx.proposal.target)
    except (ValueError, TypeError):
        return _refuse_with_record(
            conn,
            ctx,
            reason="invalid_subject_id",
            error_code="invalid_subject_id",
            grant_id=grant_id,
            policy_remedy_notice=policy_remedy_notice,
        )

    gu_t = _table(PermissionGrantUse)
    if per_subject_max is not None:
        subject_count = conn.execute(
            select(func.count())
            .select_from(gu_t)
            .where(
                gu_t.c.grant_id == grant_id,
                gu_t.c.subject_key == subject_key,
            )
        ).scalar_one()
        if subject_count >= per_subject_max:
            return _create_or_load_permission_request(
                conn,
                ctx,
                reason="grant_limit_reached",
                request_ttl=request_ttl,
                policy_remedy_notice=policy_remedy_notice,
            )

    if per_window_max is not None and window_seconds is not None:
        window_count = conn.execute(
            select(func.count())
            .select_from(gu_t)
            .where(
                gu_t.c.grant_id == grant_id,
                gu_t.c.used_at > func.now() - timedelta(seconds=int(window_seconds)),
            )
        ).scalar_one()
        if window_count >= per_window_max:
            return _create_or_load_permission_request(
                conn,
                ctx,
                reason="grant_limit_reached",
                request_ttl=request_ttl,
                policy_remedy_notice=policy_remedy_notice,
            )

    if total_max is not None:
        total_count = conn.execute(
            select(func.count()).select_from(gu_t).where(gu_t.c.grant_id == grant_id)
        ).scalar_one()
        if total_count >= total_max:
            return _create_or_load_permission_request(
                conn,
                ctx,
                reason="grant_limit_reached",
                request_ttl=request_ttl,
                policy_remedy_notice=policy_remedy_notice,
            )

    grant_use_id = make_id("guse")
    conn.execute(
        insert(gu_t).values(
            id=grant_use_id,
            owner_id=ctx.owner_id,
            project_id=ctx.proposal.project_id,
            grant_id=grant_id,
            run_id=ctx.proposal.run_id,
            idempotency_key=ctx.proposal.idempotency_key,
            subject_key=subject_key,
            origin="native",
        )
    )
    oa_id = _insert_dispatched_outside_action(
        conn,
        ctx,
        permission_request_id=None,
        grant_use_id=grant_use_id,
    )
    return AuthorizationResult(
        verdict=PermissionVerdict.allow,
        reason="grant_authorized",
        outside_action_id=oa_id,
        grant_id=grant_id,
        grant_use_id=grant_use_id,
        replayed=False,
        outside_action_status="dispatched",
        policy_remedy_notice=policy_remedy_notice,
    )


def _check_require_unlocked(
    conn: Connection, require_unlocked: RequireUnlockedHook | None
) -> str | None:
    if require_unlocked is None:
        return "restore_lock_hook_missing"
    try:
        with conn.begin_nested():
            unlocked = require_unlocked(conn)
    except Exception:  # noqa: BLE001 - fail closed on any injected hook error
        return "restore_lock_check_failed"
    if unlocked is not True:
        return "restore_write_lock_active"
    return None


def _check_tool_active(
    conn: Connection,
    tool_checker: ToolCheckerHook | None,
    ctx: _GateContext,
) -> tuple[str, str] | None:
    if tool_checker is None:
        return ("tool_checker_missing", "tool_checker_missing")
    try:
        with conn.begin_nested():
            active = tool_checker(
                conn,
                project_id=ctx.proposal.project_id,
                binding_id=ctx.proposal.binding_id,
                tool_ref=ctx.proposal.tool_ref,
                tool_fingerprint=ctx.envelope.tool_fingerprint,
            )
    except Exception:  # noqa: BLE001 - fail closed on any injected hook error
        return ("tool_check_failed", "tool_check_failed")
    if active is not True:
        return ("tool_not_active", "tool_not_active")
    return None


def _proposal_matches_envelope(
    proposal: ActionProposal, envelope: FrozenActionEnvelope
) -> bool:
    if (
        proposal.project_id != envelope.project_id
        or proposal.run_id != envelope.run_id
        or proposal.binding_id != envelope.binding_id
        or proposal.caller_kind != envelope.caller_kind
        or proposal.action_class != envelope.action_class
        or proposal.tool_ref != envelope.tool_ref
        or not _exact_target_matches(proposal.target, envelope.target)
    ):
        return False
    try:
        return canonical_jcs(proposal.arguments) == canonical_jcs(envelope.arguments)
    except (ValueError, TypeError):
        return False


def _validate_and_build_gate_context(
    conn: Connection,
    *,
    proposal: ActionProposal,
    envelope: FrozenActionEnvelope,
    envelope_sha256: str,
    envelope_object_key: str,
    require_unlocked: RequireUnlockedHook | None,
    tool_checker: ToolCheckerHook | None,
    request_ttl: timedelta,
) -> _GateContext | AuthorizationResult:
    # Stage 1: restore write-lock, input shape, run lock/status, strictly-gated rejection.
    lock_failure = _check_require_unlocked(conn, require_unlocked)
    if lock_failure is not None:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason=lock_failure
        )

    if not _validate_request_ttl(request_ttl):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="invalid_request_ttl"
        )
    validated_proposal = _revalidate_model(ActionProposal, proposal)
    validated_envelope = _revalidate_model(FrozenActionEnvelope, envelope)
    if validated_proposal is None or validated_envelope is None:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="invalid_proposal_or_envelope"
        )
    if not _is_valid_sha256_hex(envelope_sha256):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="invalid_envelope_sha256"
        )
    if not _is_valid_envelope_object_key(
        validated_proposal.project_id, envelope_object_key
    ):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="invalid_envelope_object_key"
        )
    try:
        if is_strictly_gated(validated_proposal.action_class) or is_strictly_gated(
            validated_envelope.action_class
        ):
            return AuthorizationResult(
                verdict=PermissionVerdict.refuse,
                reason="strictly_gated_action_class",
            )
    except ValueError:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="unknown_action_class"
        )

    runs_t = _table(Run)
    run_row = (
        conn.execute(
            select(runs_t.c.id, runs_t.c.owner_id, runs_t.c.status, runs_t.c.tainted_at)
            .where(
                runs_t.c.project_id == validated_proposal.project_id,
                runs_t.c.id == validated_proposal.run_id,
            )
            .with_for_update(read=True)
        )
        .mappings()
        .first()
    )
    if run_row is None:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="run_not_found"
        )
    if run_row["status"] not in OPEN_RUN_STATUSES:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="run_closed"
        )
    owner_id = run_row["owner_id"]
    run_tainted = run_row["tainted_at"] is not None

    # Stage 2: envelope hash/parity, binding lock, account/credential, tool, area.
    try:
        computed_sha256 = hash_action_envelope(validated_envelope)
    except (ValueError, TypeError):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="envelope_hash_error"
        )
    if not hmac.compare_digest(computed_sha256, envelope_sha256):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="envelope_hash_mismatch"
        )
    if not _proposal_matches_envelope(validated_proposal, validated_envelope):
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="proposal_envelope_mismatch"
        )

    pib_t = ProjectIntegrationBinding.__table__
    binding_row = (
        conn.execute(
            select(
                pib_t.c.id,
                pib_t.c.access,
                pib_t.c.account_id,
                pib_t.c.credential_id,
            )
            .where(
                pib_t.c.owner_id == owner_id,
                pib_t.c.project_id == validated_proposal.project_id,
                pib_t.c.id == validated_proposal.binding_id,
            )
            .with_for_update(read=True)
        )
        .mappings()
        .first()
    )
    if binding_row is None:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="binding_not_found"
        )
    if binding_row["access"] != "change":
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="binding_read_only"
        )
    account_id = binding_row["account_id"]
    credential_id = binding_row["credential_id"]
    if account_id is None or credential_id is None:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="binding_account_missing"
        )
    if validated_envelope.account_id != account_id:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="account_mismatch"
        )
    if validated_envelope.credential_id != credential_id:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="credential_mismatch"
        )

    oa_t = OutsideAccount.__table__
    account_row = (
        conn.execute(
            select(
                oa_t.c.id,
                oa_t.c.kind,
                oa_t.c.represents_user_id,
                oa_t.c.area_id,
            ).where(oa_t.c.owner_id == owner_id, oa_t.c.id == account_id)
        )
        .mappings()
        .first()
    )
    if account_row is None:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse, reason="account_not_found"
        )

    ctx = _GateContext(
        owner_id=owner_id,
        proposal=validated_proposal,
        envelope=validated_envelope,
        envelope_sha256=envelope_sha256,
        envelope_object_key=envelope_object_key,
        account_id=account_id,
        credential_id=credential_id,
        represented_user_id=account_row["represents_user_id"],
        account_kind=account_row["kind"],
        run_tainted=run_tainted,
    )

    if not _is_credential_active(
        conn,
        owner_id=owner_id,
        credential_id=credential_id,
        account_id=account_id,
    ):
        return _refuse_with_record(
            conn,
            ctx,
            reason="credential_invalid_or_revoked",
            error_code="credential_revoked",
        )

    tool_failure = _check_tool_active(conn, tool_checker, ctx)
    if tool_failure is not None:
        reason, error_code = tool_failure
        return _refuse_with_record(conn, ctx, reason=reason, error_code=error_code)

    if not _has_project_area(
        conn,
        owner_id=owner_id,
        project_id=validated_proposal.project_id,
        area_id=account_row["area_id"],
    ):
        return _refuse_with_record(
            conn,
            ctx,
            reason="area_not_allowed",
            error_code="area_not_allowed",
        )
    return ctx


def _evaluate_policy(
    conn: Connection,
    ctx: _GateContext,
    policy_engine: PolicyEngine | None,
) -> tuple[PolicyVerdict, Mapping[str, Any] | None] | AuthorizationResult:
    engine = policy_engine if policy_engine is not None else DefaultDenyPolicyEngine()
    try:
        policy_request = PolicyEvaluationRequest.from_proposal(ctx.proposal)
        raw_verdict = engine.evaluate(policy_request, tainted=ctx.run_tainted)
    except Exception:  # noqa: BLE001 - fail closed on any policy engine error
        return _refuse_with_record(
            conn,
            ctx,
            reason="policy_engine_error",
            error_code="policy_engine_error",
        )
    policy_verdict = _revalidate_model(PolicyVerdict, raw_verdict)
    if (
        policy_verdict is None
        or policy_verdict.decision
        not in (PolicyDecision.allow, PolicyDecision.ask, PolicyDecision.deny)
        or (
            policy_verdict.taint_downgraded is True
            and policy_verdict.decision == PolicyDecision.allow
        )
    ):
        return _refuse_with_record(
            conn,
            ctx,
            reason="invalid_policy_verdict",
            error_code="invalid_policy_verdict",
        )
    remedy_notice: Mapping[str, Any] | None = (
        dict(policy_verdict.remedy_notice)
        if policy_verdict.remedy_notice is not None
        else None
    )
    if policy_verdict.decision == PolicyDecision.deny:
        return _refuse_with_record(
            conn,
            ctx,
            reason=policy_verdict.reason,
            error_code="policy_denied",
            policy_remedy_notice=remedy_notice,
        )
    return policy_verdict, remedy_notice


def _authorize_outside_action_in_savepoint(
    conn: Connection,
    *,
    proposal: ActionProposal,
    envelope: FrozenActionEnvelope,
    envelope_sha256: str,
    envelope_object_key: str,
    policy_engine: PolicyEngine | None,
    require_unlocked: RequireUnlockedHook | None,
    tool_checker: ToolCheckerHook | None,
    subject_ids: Mapping[str, object] | None,
    request_ttl: timedelta,
) -> AuthorizationResult:
    ctx_or_refusal = _validate_and_build_gate_context(
        conn,
        proposal=proposal,
        envelope=envelope,
        envelope_sha256=envelope_sha256,
        envelope_object_key=envelope_object_key,
        require_unlocked=require_unlocked,
        tool_checker=tool_checker,
        request_ttl=request_ttl,
    )
    if isinstance(ctx_or_refusal, AuthorizationResult):
        return ctx_or_refusal
    ctx = ctx_or_refusal

    policy_or_refusal = _evaluate_policy(conn, ctx, policy_engine)
    if isinstance(policy_or_refusal, AuthorizationResult):
        return policy_or_refusal
    policy_verdict, remedy_notice = policy_or_refusal

    # Stage 3: idempotent replay check, permission_requests check, then grant check.
    existing_oa = _lookup_outside_action(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if existing_oa is not None:
        return _replay_result_for_existing(
            existing_oa, ctx, policy_remedy_notice=remedy_notice
        )

    existing_req = _lookup_permission_request(
        conn,
        project_id=ctx.proposal.project_id,
        run_id=ctx.proposal.run_id,
        idempotency_key=ctx.proposal.idempotency_key,
    )
    if existing_req is not None:
        return _handle_existing_permission_request(
            conn, ctx, existing_req, policy_remedy_notice=remedy_notice
        )

    if policy_verdict.decision == PolicyDecision.ask:
        return _create_or_load_permission_request(
            conn,
            ctx,
            reason="policy_ask",
            request_ttl=request_ttl,
            policy_remedy_notice=remedy_notice,
        )

    g_t = _table(PermissionGrant)
    active_grant_id = conn.execute(
        select(g_t.c.id).where(
            and_(
                g_t.c.project_id == ctx.proposal.project_id,
                g_t.c.binding_id == ctx.proposal.binding_id,
                g_t.c.action_class == ctx.proposal.action_class.value,
                g_t.c.tool_ref == ctx.proposal.tool_ref,
                g_t.c.origin == "native",
                g_t.c.revoked_at.is_(None),
                (g_t.c.expires_at.is_(None) | (g_t.c.expires_at > func.now())),
            )
        )
    ).scalar_one_or_none()
    if active_grant_id is None:
        return _create_or_load_permission_request(
            conn,
            ctx,
            reason="no_matching_grant",
            request_ttl=request_ttl,
            policy_remedy_notice=remedy_notice,
        )

    return _evaluate_active_grant(
        conn,
        ctx,
        grant_id=active_grant_id,
        subject_ids=subject_ids,
        request_ttl=request_ttl,
        policy_remedy_notice=remedy_notice,
    )


def authorize_outside_action(
    conn: Connection,
    *,
    proposal: ActionProposal,
    envelope: FrozenActionEnvelope,
    envelope_sha256: str,
    envelope_object_key: str,
    policy_engine: PolicyEngine | None = None,
    require_unlocked: RequireUnlockedHook | None = None,
    tool_checker: ToolCheckerHook | None = None,
    subject_ids: Mapping[str, object] | None = None,
    request_ttl: timedelta = DEFAULT_REQUEST_TTL,
) -> AuthorizationResult:
    """Atomically authorize one prepared outside action inside a SAVEPOINT.

    Fails closed with ``PermissionVerdict.refuse`` on missing hooks, invalid
    inputs, strictly gated classes, revoked credentials, corrupt grant targets,
    and database errors without leaving the caller transaction aborted.
    """
    try:
        with conn.begin_nested():
            return _authorize_outside_action_in_savepoint(
                conn,
                proposal=proposal,
                envelope=envelope,
                envelope_sha256=envelope_sha256,
                envelope_object_key=envelope_object_key,
                policy_engine=policy_engine,
                require_unlocked=require_unlocked,
                tool_checker=tool_checker,
                subject_ids=subject_ids,
                request_ttl=request_ttl,
            )
    except SQLAlchemyError:
        return AuthorizationResult(
            verdict=PermissionVerdict.refuse,
            reason="database_error",
        )


# --- Outside-action outcome recording --------------------------------------


def record_outside_action_outcome(
    conn: Connection,
    *,
    project_id: str,
    outside_action_id: str,
    status: Literal["succeeded", "failed", "outcome_unknown"],
    external_ref: str | None = None,
    error_code: str | None = None,
) -> OutsideActionRecord:
    """Transition a dispatched native ``outside_actions`` row to a terminal outcome.

    Never releases consumed ``permission_requests`` or ``permission_grant_uses`` slots.
    """
    _require_id(project_id, "project", "project_id")
    _require_id(outside_action_id, "outside_action", "outside_action_id")
    if status not in _TERMINAL_OUTCOME_STATUSES:
        raise PermissionValidationError(
            "status must be succeeded, failed, or outcome_unknown"
        )
    validated_external_ref = _validate_external_ref(external_ref)
    validated_error_code = _validate_error_code(error_code)

    oa_t = _table(OutsideAction)
    locked = (
        conn.execute(
            select(oa_t.c.id, oa_t.c.origin, oa_t.c.status)
            .where(
                oa_t.c.project_id == project_id,
                oa_t.c.id == outside_action_id,
            )
            .with_for_update()
        )
        .mappings()
        .first()
    )
    if locked is None:
        raise PermissionNotFoundError("outside action not found in project")
    if locked["origin"] != "native":
        raise PermissionConflictError("imported outside actions cannot be updated")
    if locked["status"] != "dispatched":
        raise PermissionConflictError("outside action is already in a terminal status")

    row = (
        conn.execute(
            update(oa_t)
            .where(
                oa_t.c.project_id == project_id,
                oa_t.c.id == outside_action_id,
                oa_t.c.origin == "native",
                oa_t.c.status == "dispatched",
            )
            .values(
                status=status,
                finished_at=func.greatest(func.now(), oa_t.c.started_at),
                external_ref=validated_external_ref,
                error_code=validated_error_code,
            )
            .returning(oa_t)
        )
        .mappings()
        .first()
    )
    if row is None:
        raise PermissionConflictError("outside action is already in a terminal status")
    return _row_to_outside_action_record(row)

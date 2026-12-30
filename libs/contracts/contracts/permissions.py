"""Unified permission contracts, RFC 8785 canonical hashing, and PolicyEngine protocol.

Every outside change — whether from an agent tool call or an agentless workflow
step — is represented as an ``ActionProposal`` (naming a binding, never an
account) and, once prepared by the Control-Plane Action Broker, hashed as a
``FrozenActionEnvelope`` before approval or dispatch.

This module lives in ``libs/contracts`` so ``libs/db`` and ``apps/core`` share
one canonical representation of action classes, structured targets, grant limits,
server-derived subject keys, canonical hashing, and the ``PolicyEngine``
protocol without circular dependencies.
"""

import decimal
import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Mapping
from decimal import Decimal
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final, Protocol, Self, runtime_checkable

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictBool,
    StrictInt,
    field_serializer,
    field_validator,
    model_validator,
)

from contracts.admin_jobs import Sha256Hex
from contracts.definitions import _INVALID_CHARACTER, Slug, ToolRef
from contracts.text import is_visible
from contracts.tools import parse_json
from contracts.uids import (
    AgentId,
    BindingId,
    CredentialId,
    OutsideAccountId,
    ProjectId,
    RunId,
    id_pattern,
)

# Domain separation tags and bounds

ENVELOPE_HASH_DOMAIN: Final[str] = "ad-perm-v1"
"""Domain separation prefix for canonical frozen-envelope SHA-256 digests."""

_SUBJECT_KEY_DOMAIN: Final[str] = "ad-subj-v1"
_JCS_DECIMAL_CTX: Final[decimal.Context] = decimal.Context(prec=28)

MAX_EXTERNAL_RESOURCE_ID_LENGTH: Final[int] = 512
MAX_PATH_SEGMENTS: Final[int] = 64
MAX_PATH_SEGMENT_LENGTH: Final[int] = 256
MAX_DISPLAY_LABEL_LENGTH: Final[int] = 256
MAX_ACTION_KEY_LENGTH: Final[int] = 600
"""Shared upper bound (characters and UTF-8 bytes) for step, idempotency, and action keys.

Covers a 128-character run or task id plus a 5-level nested 63-character slug path
(319 characters) and visit/turn index suffixes while keeping every key at most 600
UTF-8 bytes, well within PostgreSQL's 2,704-byte B-tree index tuple limit including
composite indexes.
"""
MAX_IDEMPOTENCY_KEY_LENGTH: Final[int] = MAX_ACTION_KEY_LENGTH
MAX_STEP_KEY_LENGTH: Final[int] = MAX_ACTION_KEY_LENGTH
MAX_RATIONALE_LENGTH: Final[int] = 512
MAX_DISCLOSURE_NOTE_LENGTH: Final[int] = 1024
MAX_POLICY_REASON_LENGTH: Final[int] = 256
MAX_SUGGESTED_TARGETS: Final[int] = 64
MAX_ARGUMENTS_DEPTH: Final[int] = 64
MAX_ARGUMENTS_NODES: Final[int] = 4096
MAX_ARGUMENTS_BYTES: Final[int] = 262_144
_JCS_MAX_DEPTH: Final[int] = MAX_ARGUMENTS_DEPTH + 4
_JCS_MAX_NODES: Final[int] = MAX_ARGUMENTS_NODES + 128
_JCS_MAX_BYTES: Final[int] = MAX_ARGUMENTS_BYTES + 81_920
MAX_JCS_RAW_BYTES: Final[int] = _JCS_MAX_BYTES * 6
MAX_LIMIT_INT: Final[int] = 2**31 - 1
MIN_JSON_INT: Final[int] = -(2**53 - 1)
MAX_JSON_INT: Final[int] = 2**53 - 1
_JCS_FIXED_FLOAT_LIMIT: Final[int] = 10**21

_RUN_ID_RE = re.compile(id_pattern("run"))
_FORBIDDEN_TARGET_CHARS = frozenset({"\\", "*", "?", "%"})


# Enums and allowlists


class ActionClass(StrEnum):
    """Classification of every outside-changing action.

    Partitioned into ``STRICTLY_GATED_ACTION_CLASSES`` (never grantable via
    generic ``permission_grants``) and ``GRANTABLE_ACTION_CLASSES``.
    """

    # Strictly gated classes (dedicated gates, never bypassable by grants)
    code_publish = "code_publish"
    pr_auto_merge = "pr_auto_merge"
    outbound_voice = "outbound_voice"
    host_exec = "host_exec"
    capability_proposal = "capability_proposal"

    # Grantable outside-action classes
    ci_rerun = "ci_rerun"
    pr_requeue = "pr_requeue"
    tracker_write = "tracker_write"
    message_send = "message_send"
    external_api_write = "external_api_write"
    browser_submit = "browser_submit"


STRICTLY_GATED_ACTION_CLASSES: Final[frozenset[ActionClass]] = frozenset(
    {
        ActionClass.code_publish,
        ActionClass.pr_auto_merge,
        ActionClass.outbound_voice,
        ActionClass.host_exec,
        ActionClass.capability_proposal,
    }
)
"""Action classes that require their dedicated gate and may never be granted."""

GRANTABLE_ACTION_CLASSES: Final[frozenset[ActionClass]] = frozenset(
    {
        ActionClass.ci_rerun,
        ActionClass.pr_requeue,
        ActionClass.tracker_write,
        ActionClass.message_send,
        ActionClass.external_api_write,
        ActionClass.browser_submit,
    }
)
"""Action classes eligible for ongoing ``permission_grants``."""

TAINT_OPT_IN_ACTION_CLASSES: Final[frozenset[ActionClass]] = frozenset(
    {
        ActionClass.ci_rerun,
        ActionClass.pr_requeue,
    }
)
"""Narrow non-prose, non-code classes eligible for ``allow_when_tainted = true``."""


class CallerKind(StrEnum):
    """Whether an outside action was submitted by an agent or a workflow step."""

    agent = "agent"
    workflow_step = "workflow_step"


class PermissionVerdict(StrEnum):
    """Outcome of the unified permissions gate."""

    allow = "allow"
    ask = "ask"
    refuse = "refuse"


class PolicyDecision(StrEnum):
    """Decision returned by a ``PolicyEngine`` implementation."""

    allow = "allow"
    ask = "ask"
    deny = "deny"


class SubjectKind(StrEnum):
    """Scope unit for ``GrantLimits.per_subject_max`` rate/retry caps."""

    check = "check"
    pr = "pr"
    issue = "issue"
    run = "run"
    target = "target"


SUBJECT_ID_FIELDS: Final[Mapping[SubjectKind, str]] = MappingProxyType(
    {
        SubjectKind.check: "check_id",
        SubjectKind.pr: "pr_id",
        SubjectKind.issue: "issue_id",
        SubjectKind.run: "run_id",
    }
)
"""Required ``subject_ids`` key for each non-target ``SubjectKind``."""


def _parse_action_class(action_class: ActionClass | str) -> ActionClass:
    try:
        return ActionClass(action_class)
    except ValueError:
        raise ValueError("unknown action class") from None


def is_strictly_gated(action_class: ActionClass | str) -> bool:
    """Return whether ``action_class`` requires its dedicated stricter gate."""
    return _parse_action_class(action_class) in STRICTLY_GATED_ACTION_CLASSES


def is_grantable_action_class(action_class: ActionClass | str) -> bool:
    """Return whether ``action_class`` may be covered by an ongoing grant."""
    return _parse_action_class(action_class) in GRANTABLE_ACTION_CLASSES


def may_opt_in_when_tainted(action_class: ActionClass | str) -> bool:
    """Return whether ``action_class`` may opt in to ``allow_when_tainted``."""
    return _parse_action_class(action_class) in TAINT_OPT_IN_ACTION_CLASSES


# Validation & deep-freeze helpers


def _validate_visible_text(
    value: str,
    *,
    max_length: int,
    max_bytes: int | None = None,
    allow_leading_trailing_space: bool = False,
) -> str:
    # Pre-check raw length before scanning or NFC normalization to prevent DoS
    # on huge inputs while still allowing valid NFD inputs that shrink under NFC.
    if len(value) > max_length * 4:
        raise ValueError(f"must be between 1 and {max_length} characters")
    if _INVALID_CHARACTER.search(value) is not None:
        raise ValueError("must not contain NUL or lone surrogate characters")
    normalized = unicodedata.normalize("NFC", value)
    if not normalized or len(normalized) > max_length:
        raise ValueError(f"must be between 1 and {max_length} characters")
    if max_bytes is not None and len(normalized.encode("utf-8")) > max_bytes:
        raise ValueError(f"must be at most {max_bytes} UTF-8 bytes")
    if not is_visible(normalized):
        raise ValueError("must not contain control or invisible characters")
    if not allow_leading_trailing_space and normalized != normalized.strip():
        raise ValueError("must not have leading or trailing whitespace")
    if normalized.strip() == "":
        raise ValueError("must not be blank")
    return normalized


def _validate_optional_visible_text(
    value: str | None,
    *,
    max_length: int,
    max_bytes: int | None = None,
    allow_leading_trailing_space: bool = False,
) -> str | None:
    if value is None:
        return None
    return _validate_visible_text(
        value,
        max_length=max_length,
        max_bytes=max_bytes,
        allow_leading_trailing_space=allow_leading_trailing_space,
    )


def _validate_target_identifier(
    value: str, *, max_length: int, forbid_slash: bool
) -> str:
    normalized = _validate_visible_text(value, max_length=max_length)
    if ".." in normalized:
        raise ValueError("must not contain parent-directory traversal")
    if normalized in {".", "_"}:
        raise ValueError("must not be a traversal or wildcard token")
    if any(ch in _FORBIDDEN_TARGET_CHARS for ch in normalized):
        raise ValueError("must not contain wildcard, backslash, or percent characters")
    if forbid_slash and "/" in normalized:
        raise ValueError("path segment must not contain '/'")
    if "/" in normalized and any(
        part in {"", ".", "_"} for part in normalized.split("/")
    ):
        raise ValueError("must not contain empty, traversal, or wildcard path segments")
    return normalized


class _JsonBudget:
    __slots__ = ("label", "max_bytes", "max_nodes", "nodes", "text_bytes")

    def __init__(
        self,
        *,
        label: str = "value",
        max_nodes: int = MAX_ARGUMENTS_NODES,
        max_bytes: int = MAX_ARGUMENTS_BYTES,
    ) -> None:
        self.label = label
        self.max_nodes = max_nodes
        self.max_bytes = max_bytes
        self.nodes = 0
        self.text_bytes = 0

    def consume_node(self) -> None:
        self.nodes += 1
        if self.nodes > self.max_nodes:
            raise ValueError(f"{self.label} exceed {self.max_nodes} nodes")

    def consume_text(self, text: str) -> None:
        if self.text_bytes + len(text) > self.max_bytes:
            raise ValueError(f"{self.label} exceed {self.max_bytes} bytes")
        try:
            byte_len = len(text) if text.isascii() else len(text.encode())
        except UnicodeEncodeError:
            raise ValueError(
                f"{self.label} must not contain lone surrogate characters"
            ) from None
        self.text_bytes += byte_len
        if self.text_bytes > self.max_bytes:
            raise ValueError(f"{self.label} exceed {self.max_bytes} bytes")


def _validate_json_string(value: str, *, budget: _JsonBudget, kind: str) -> str:
    budget.consume_text(value)
    if _INVALID_CHARACTER.search(value) is not None:
        raise ValueError(f"{kind} must not contain NUL or lone surrogate characters")
    return value


def _walk_json_value(
    value: object,
    *,
    depth: int,
    max_depth: int,
    budget: _JsonBudget,
    freeze: bool,
    promote_jcs_floats: bool,
) -> Any:
    """Validate and optionally deep-freeze a JSON value tree.

    Strings and keys are preserved verbatim without Unicode normalization,
    matching RFC 8785 §3.2.2.2 so outbound payloads retain exact wire fidelity.
    """
    if depth > max_depth:
        raise ValueError(f"{budget.label} nested deeper than {max_depth} levels")
    budget.consume_node()
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if MIN_JSON_INT <= value <= MAX_JSON_INT:
            return value
        if (
            promote_jcs_floats
            and -_JCS_FIXED_FLOAT_LIMIT < value < _JCS_FIXED_FLOAT_LIMIT
        ):
            as_float = float(value)
            if math.isfinite(as_float) and int(Decimal(repr(as_float))) == value:
                return as_float
        raise ValueError(
            f"{budget.label} contain an integer outside IEEE-754 safe integer range"
        )
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{budget.label} must not contain non-finite numbers")
        return value
    if isinstance(value, str):
        return _validate_json_string(value, budget=budget, kind=budget.label)
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for k, v in value.items():
            if not isinstance(k, str):
                # Pydantic v2 wraps ValueError (not TypeError) into ValidationError.
                raise ValueError(  # noqa: TRY004
                    f"{budget.label} keys must be valid strings"
                )
            _validate_json_string(k, budget=budget, kind=f"{budget.label} keys")
            result[k] = _walk_json_value(
                v,
                depth=depth + 1,
                max_depth=max_depth,
                budget=budget,
                freeze=freeze,
                promote_jcs_floats=promote_jcs_floats,
            )
        return MappingProxyType(result) if freeze else result
    if isinstance(value, list) or (freeze and isinstance(value, tuple)):
        items = [
            _walk_json_value(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                budget=budget,
                freeze=freeze,
                promote_jcs_floats=promote_jcs_floats,
            )
            for item in value
        ]
        return tuple(items) if freeze else items
    raise ValueError(f"{budget.label} contain a non-JSON value")


def _freeze_json_mapping(
    value: Mapping[str, Any], *, label: str = "arguments"
) -> Mapping[str, Any]:
    return _walk_json_value(
        value,
        depth=0,
        max_depth=MAX_ARGUMENTS_DEPTH,
        budget=_JsonBudget(label=label),
        freeze=True,
        promote_jcs_floats=False,
    )


def _thaw_json_value(value: object) -> Any:
    if isinstance(value, Mapping):
        return {k: _thaw_json_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json_value(item) for item in value]
    return value


# RFC 8785 (JCS) canonical JSON serialization & parsing


def parse_jcs_json(content: bytes | str) -> JsonValue:
    """Parse JSON strictly for JCS, rejecting duplicate keys, non-finite numbers, and invalid characters."""
    if isinstance(content, bytes):
        if len(content) > MAX_JCS_RAW_BYTES:
            raise ValueError("not valid JSON")
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("not valid JSON") from None
    else:
        if len(content) > MAX_JCS_RAW_BYTES:
            raise ValueError("not valid JSON")
        if _INVALID_CHARACTER.search(content) is not None:
            raise ValueError("not valid JSON")
        if not content.isascii() and len(content.encode("utf-8")) > MAX_JCS_RAW_BYTES:
            raise ValueError("not valid JSON")
        text = content
    if _INVALID_CHARACTER.search(text) is not None:
        raise ValueError("not valid JSON")
    parsed: JsonValue = parse_json(text)
    try:
        return _walk_json_value(
            parsed,
            depth=0,
            max_depth=_JCS_MAX_DEPTH,
            budget=_JsonBudget(
                label="value", max_nodes=_JCS_MAX_NODES, max_bytes=_JCS_MAX_BYTES
            ),
            freeze=False,
            promote_jcs_floats=True,
        )
    except ValueError:
        raise ValueError("not valid JSON") from None


def _format_jcs_float(value: float) -> str:
    """Format a finite IEEE 754 float per RFC 8785 §3.2.2.3 (ECMAScript Number::toString)."""
    if not math.isfinite(value):
        raise ValueError("non-finite float is not allowed in JCS")
    if value == 0.0:
        return "0"
    dec = Decimal(repr(value)).normalize(_JCS_DECIMAL_CTX)
    sign = "-" if dec.is_signed() else ""
    tup = dec.as_tuple()
    exponent = tup.exponent
    if not isinstance(exponent, int):  # pragma: no cover - guarded by isfinite
        raise TypeError("non-finite float is not allowed in JCS")
    digits = "".join(str(d) for d in tup.digits)
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"
    mantissa = digits if k == 1 else f"{digits[0]}.{digits[1:]}"
    exp_val = n - 1
    exp_sign = "+" if exp_val >= 0 else "-"
    return f"{sign}{mantissa}e{exp_sign}{abs(exp_val)}"


def _encode_jcs(
    value: object, *, depth: int, budget: _JsonBudget, chunks: list[str]
) -> None:
    if depth > _JCS_MAX_DEPTH:
        raise ValueError("value is nested too deeply for JCS")
    budget.consume_node()
    if value is None:
        chunks.append("null")
        return
    if isinstance(value, bool):
        chunks.append("true" if value else "false")
        return
    if isinstance(value, int):
        if value < MIN_JSON_INT or value > MAX_JSON_INT:
            raise ValueError("integer outside IEEE-754 safe integer range for JCS")
        chunks.append(str(value))
        return
    if isinstance(value, float):
        chunks.append(_format_jcs_float(value))
        return
    if isinstance(value, str):
        _validate_json_string(value, budget=budget, kind="string")
        chunks.append(json.dumps(value, ensure_ascii=False))
        return
    if isinstance(value, (list, tuple)):
        if budget.nodes + len(value) > budget.max_nodes:
            raise ValueError(f"{budget.label} exceed {budget.max_nodes} nodes")
        chunks.append("[")
        for idx, item in enumerate(value):
            if idx:
                chunks.append(",")
            _encode_jcs(item, depth=depth + 1, budget=budget, chunks=chunks)
        chunks.append("]")
        return
    if isinstance(value, Mapping):
        if budget.nodes + len(value) > budget.max_nodes:
            raise ValueError(f"{budget.label} exceed {budget.max_nodes} nodes")
        entries: list[tuple[bytes, str, object]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
            _validate_json_string(k, budget=budget, kind="object key")
            entries.append((k.encode("utf-16-be"), k, v))
        entries.sort(key=lambda entry: entry[0])
        chunks.append("{")
        for idx, (_, k, v) in enumerate(entries):
            if idx:
                chunks.append(",")
            chunks.append(json.dumps(k, ensure_ascii=False))
            chunks.append(":")
            _encode_jcs(v, depth=depth + 1, budget=budget, chunks=chunks)
        chunks.append("}")
        return
    raise TypeError("unsupported type for JCS")


def canonical_jcs(value: object) -> str:
    """Serialize a JSON-compatible value per RFC 8785 (JSON Canonicalization Scheme).

    Object keys are ordered by UTF-16 code units, strings are preserved verbatim
    without Unicode normalization (RFC 8785 §3.2.2.2), numbers follow ECMAScript
    binary64 serialization (``-0.0`` becomes ``0``), integers are bounded to the
    IEEE-754 safe integer range ``[-(2**53 - 1), 2**53 - 1]`` (larger 64-bit IDs
    must be passed as strings), and invalid values or non-JSON types raise
    ``ValueError`` or ``TypeError`` without echoing input.
    """
    chunks: list[str] = []
    _encode_jcs(
        value,
        depth=0,
        budget=_JsonBudget(
            label="value", max_nodes=_JCS_MAX_NODES, max_bytes=_JCS_MAX_BYTES
        ),
        chunks=chunks,
    )
    return "".join(chunks)


def _domain_sha256(domain: str, canonical: str) -> str:
    hasher = hashlib.sha256()
    hasher.update(domain.encode())
    hasher.update(b"\x00")
    hasher.update(canonical.encode())
    return hasher.hexdigest()


# Core permission models


class TargetRef(BaseModel):
    """Structured, immutable reference to an external resource target.

    Matched strictly by structured provider identity fields — never by glob,
    SQL ``LIKE``, or regex.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    provider: Slug
    resource_kind: Slug
    external_resource_id: str
    display_label: str | None = None
    path_segments: tuple[str, ...] | None = None

    @field_validator("external_resource_id")
    @classmethod
    def _check_external_resource_id(cls, value: str) -> str:
        return _validate_target_identifier(
            value, max_length=MAX_EXTERNAL_RESOURCE_ID_LENGTH, forbid_slash=False
        )

    @field_validator("display_label")
    @classmethod
    def _check_display_label(cls, value: str | None) -> str | None:
        return _validate_optional_visible_text(
            value,
            max_length=MAX_DISPLAY_LABEL_LENGTH,
            allow_leading_trailing_space=True,
        )

    @field_validator("path_segments")
    @classmethod
    def _check_path_segments(
        cls, value: tuple[str, ...] | None
    ) -> tuple[str, ...] | None:
        if value is None:
            return None
        if not value or len(value) > MAX_PATH_SEGMENTS:
            raise ValueError(
                f"path_segments must contain between 1 and {MAX_PATH_SEGMENTS} segments"
            )
        return tuple(
            _validate_target_identifier(
                seg, max_length=MAX_PATH_SEGMENT_LENGTH, forbid_slash=True
            )
            for seg in value
        )


class GrantLimits(BaseModel):
    """Optional usage bounds on an ongoing permission grant."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    per_subject_max: StrictInt | None = Field(default=None, ge=1, le=MAX_LIMIT_INT)
    per_subject_kind: SubjectKind | None = None
    per_window_max: StrictInt | None = Field(default=None, ge=1, le=MAX_LIMIT_INT)
    window_seconds: StrictInt | None = Field(default=None, ge=1, le=MAX_LIMIT_INT)
    total_max: StrictInt | None = Field(default=None, ge=1, le=MAX_LIMIT_INT)

    @model_validator(mode="after")
    def _check_paired_fields(self) -> Self:
        if (self.per_subject_max is None) != (self.per_subject_kind is None):
            raise ValueError(
                "per_subject_max and per_subject_kind must be set together"
            )
        if (self.per_window_max is None) != (self.window_seconds is None):
            raise ValueError("per_window_max and window_seconds must be set together")
        return self


def derive_subject_key(
    kind: SubjectKind | str,
    target: TargetRef,
    subject_ids: Mapping[str, object] | None = None,
) -> str:
    """Deterministically derive the server-side ``subject_key`` for limit accounting.

    Uses only canonical identity fields of ``target`` (never ``display_label``)
    plus the structured provider/run identifier required by ``kind``.
    """
    try:
        resolved_kind = SubjectKind(kind)
    except ValueError:
        raise ValueError("unknown subject kind") from None

    if not isinstance(target, TargetRef):
        raise TypeError("target must be a TargetRef")

    payload: dict[str, Any] = {
        "kind": resolved_kind.value,
        "provider": target.provider,
        "resource_kind": target.resource_kind,
        "external_resource_id": target.external_resource_id,
        "path_segments": (
            list(target.path_segments) if target.path_segments is not None else None
        ),
    }

    if resolved_kind != SubjectKind.target:
        field_name = SUBJECT_ID_FIELDS[resolved_kind]
        if subject_ids is None or field_name not in subject_ids:
            raise ValueError(f"missing required subject id: {field_name}")
        raw_id = subject_ids[field_name]
        if not isinstance(raw_id, str):
            raise ValueError("invalid subject id")
        if resolved_kind == SubjectKind.run:
            if _RUN_ID_RE.fullmatch(raw_id) is None:
                raise ValueError("invalid run_id")
            normalized_id = raw_id
        else:
            try:
                normalized_id = _validate_target_identifier(
                    raw_id,
                    max_length=MAX_EXTERNAL_RESOURCE_ID_LENGTH,
                    forbid_slash=False,
                )
            except ValueError:
                raise ValueError("invalid subject id") from None
        payload["subject_id"] = normalized_id

    return f"{resolved_kind.value}:{_domain_sha256(_SUBJECT_KEY_DOMAIN, canonical_jcs(payload))}"


class SuggestedGrantHint(BaseModel):
    """Non-authorizing grant suggestion attached by an agent to an approval prompt."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    action_class: ActionClass
    tool_ref: ToolRef
    targets: tuple[TargetRef, ...]
    allow_when_tainted: StrictBool = False
    limits: GrantLimits | None = None
    rationale: str | None = None

    @field_validator("targets")
    @classmethod
    def _check_targets(cls, value: tuple[TargetRef, ...]) -> tuple[TargetRef, ...]:
        if not value or len(value) > MAX_SUGGESTED_TARGETS:
            raise ValueError(
                f"targets must contain between 1 and {MAX_SUGGESTED_TARGETS} entries"
            )
        return value

    @field_validator("rationale")
    @classmethod
    def _check_rationale(cls, value: str | None) -> str | None:
        return _validate_optional_visible_text(
            value, max_length=MAX_RATIONALE_LENGTH, allow_leading_trailing_space=True
        )

    @model_validator(mode="after")
    def _check_grant_invariants(self) -> Self:
        if not is_grantable_action_class(self.action_class):
            raise ValueError("strictly gated action classes cannot be granted")
        if self.allow_when_tainted and not may_opt_in_when_tainted(self.action_class):
            raise ValueError(
                "action class is not eligible for allow_when_tainted grants"
            )
        return self


class ActionProposal(BaseModel):
    """Normalized outside-action proposal submitted to the Control-Plane Action Broker.

    Names ``binding_id`` and never ``account_id`` (ADR 015: callers never pick
    an account directly, and ``platform_worker`` cannot read binding accounts).
    Deliberately carries neither a caller-supplied ``tainted`` flag nor
    caller-supplied ``subject_ids``; taint is read exclusively from Postgres
    ``runs.tainted_at`` and subject keys are derived server-side. ``arguments``
    is deeply frozen, preserved verbatim without Unicode normalization, and
    omitted from ``repr`` so outbound payloads are neither mutated after
    validation nor echoed into logs.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    project_id: ProjectId
    run_id: RunId
    binding_id: BindingId
    caller_kind: CallerKind
    action_class: ActionClass
    tool_ref: ToolRef
    target: TargetRef
    arguments: Mapping[str, Any] = Field(repr=False)
    idempotency_key: str
    agent_id: AgentId | None = None
    step_key: str | None = None
    suggested_grant: SuggestedGrantHint | None = None

    @field_validator("arguments", mode="after")
    @classmethod
    def _check_arguments(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return _freeze_json_mapping(value, label="arguments")

    @field_serializer("arguments")
    def _serialize_arguments(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return _thaw_json_value(value)

    @field_validator("idempotency_key")
    @classmethod
    def _check_idempotency_key(cls, value: str) -> str:
        return _validate_visible_text(
            value,
            max_length=MAX_IDEMPOTENCY_KEY_LENGTH,
            max_bytes=MAX_IDEMPOTENCY_KEY_LENGTH,
        )

    @field_validator("step_key")
    @classmethod
    def _check_step_key(cls, value: str | None) -> str | None:
        return _validate_optional_visible_text(
            value,
            max_length=MAX_STEP_KEY_LENGTH,
            max_bytes=MAX_STEP_KEY_LENGTH,
        )

    @model_validator(mode="after")
    def _check_caller_agent(self) -> Self:
        if self.caller_kind == CallerKind.workflow_step and self.agent_id is not None:
            raise ValueError("workflow_step proposals must not set agent_id")
        return self


class FrozenActionEnvelope(BaseModel):
    """Deeply immutable outbound action payload frozen and hashed before approval/dispatch.

    Binds ``run_id`` and ``caller_kind`` alongside broker-resolved ``account_id``,
    ``credential_id``, ``tool_fingerprint``, and ``disclosure_note`` so a one-time
    approval digest cannot match another run, caller kind, credential, or altered
    payload. ``arguments`` is deeply frozen into ``MappingProxyType``/``tuple``
    on construction and omitted from ``repr`` to prevent post-hash mutation and
    accidental payload logging.
    """

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    project_id: ProjectId
    run_id: RunId
    binding_id: BindingId
    account_id: OutsideAccountId
    credential_id: CredentialId
    caller_kind: CallerKind
    action_class: ActionClass
    tool_ref: ToolRef
    tool_fingerprint: Sha256Hex
    target: TargetRef
    arguments: Mapping[str, Any] = Field(repr=False)
    disclosure_note: str | None = None

    @field_validator("arguments", mode="after")
    @classmethod
    def _check_arguments(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return _freeze_json_mapping(value, label="arguments")

    @field_serializer("arguments")
    def _serialize_arguments(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return _thaw_json_value(value)

    @field_validator("disclosure_note")
    @classmethod
    def _check_disclosure_note(cls, value: str | None) -> str | None:
        return _validate_optional_visible_text(
            value,
            max_length=MAX_DISCLOSURE_NOTE_LENGTH,
            allow_leading_trailing_space=True,
        )


def canonical_action_envelope(envelope: FrozenActionEnvelope) -> str:
    """Return the RFC 8785 (JCS) canonical JSON string of a ``FrozenActionEnvelope``."""
    payload: dict[str, Any] = {
        "project_id": envelope.project_id,
        "run_id": envelope.run_id,
        "binding_id": envelope.binding_id,
        "account_id": envelope.account_id,
        "credential_id": envelope.credential_id,
        "caller_kind": envelope.caller_kind.value,
        "action_class": envelope.action_class.value,
        "tool_ref": envelope.tool_ref,
        "tool_fingerprint": envelope.tool_fingerprint,
        "target": {
            "provider": envelope.target.provider,
            "resource_kind": envelope.target.resource_kind,
            "external_resource_id": envelope.target.external_resource_id,
            "display_label": envelope.target.display_label,
            "path_segments": (
                list(envelope.target.path_segments)
                if envelope.target.path_segments is not None
                else None
            ),
        },
        "arguments": envelope.arguments,
        "disclosure_note": envelope.disclosure_note,
    }
    return canonical_jcs(payload)


def hash_action_envelope(envelope: FrozenActionEnvelope) -> str:
    """Compute the domain-separated SHA-256 hex digest of a ``FrozenActionEnvelope``."""
    return _domain_sha256(ENVELOPE_HASH_DOMAIN, canonical_action_envelope(envelope))


# PolicyEngine protocol & fail-closed default


class PolicyEvaluationRequest(BaseModel):
    """Unified input to ``PolicyEngine.evaluate`` for external and local tool calls.

    External outside-changing actions populate ``binding_id``, ``action_class``,
    and ``target`` (via ``from_proposal``). Worker-side local read-only or
    workspace tool calls omit all three while supplying ``project_id``,
    ``run_id``, ``caller_kind``, ``tool_ref``, ``arguments``, and optional
    ``agent_id`` (for ``agent_override`` policy compilation).
    """

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    project_id: ProjectId
    run_id: RunId
    caller_kind: CallerKind
    tool_ref: ToolRef
    arguments: Mapping[str, Any] = Field(repr=False)
    agent_id: AgentId | None = None
    binding_id: BindingId | None = None
    action_class: ActionClass | None = None
    target: TargetRef | None = None

    @field_validator("arguments", mode="after")
    @classmethod
    def _check_arguments(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return _freeze_json_mapping(value, label="arguments")

    @field_serializer("arguments")
    def _serialize_arguments(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return _thaw_json_value(value)

    @model_validator(mode="after")
    def _check_request_shape(self) -> Self:
        if self.caller_kind == CallerKind.workflow_step and self.agent_id is not None:
            raise ValueError("workflow_step policy requests must not set agent_id")
        external_fields = (self.binding_id, self.action_class, self.target)
        if any(field is not None for field in external_fields) and not all(
            field is not None for field in external_fields
        ):
            raise ValueError(
                "binding_id, action_class, and target must be set together for external actions"
            )
        return self

    @classmethod
    def from_proposal(cls, proposal: ActionProposal) -> Self:
        """Build a ``PolicyEvaluationRequest`` from an external ``ActionProposal``."""
        return cls(
            project_id=proposal.project_id,
            run_id=proposal.run_id,
            caller_kind=proposal.caller_kind,
            tool_ref=proposal.tool_ref,
            arguments=proposal.arguments,
            agent_id=proposal.agent_id,
            binding_id=proposal.binding_id,
            action_class=proposal.action_class,
            target=proposal.target,
        )


class PolicyVerdict(BaseModel):
    """Result of evaluating a ``PolicyEvaluationRequest`` against a ``PolicyEngine``."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    decision: PolicyDecision
    reason: str
    taint_downgraded: StrictBool = False
    remedy_notice: Mapping[str, Any] | None = None

    @field_validator("reason")
    @classmethod
    def _check_reason(cls, value: str) -> str:
        return _validate_visible_text(value, max_length=MAX_POLICY_REASON_LENGTH)

    @field_validator("remedy_notice", mode="after")
    @classmethod
    def _check_remedy_notice(
        cls, value: Mapping[str, Any] | None
    ) -> Mapping[str, Any] | None:
        if value is None:
            return None
        return _freeze_json_mapping(value, label="remedy_notice")

    @field_serializer("remedy_notice")
    def _serialize_remedy_notice(
        self, value: Mapping[str, Any] | None
    ) -> dict[str, Any] | None:
        if value is None:
            return None
        return _thaw_json_value(value)


class PolicyValidationResult(BaseModel):
    """Result of validating a policy TOML source document."""

    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    valid: StrictBool
    errors: tuple[str, ...] = ()


@runtime_checkable
class PolicyEngine(Protocol):
    """Protocol implemented by policy engines (such as ``OpenAPPAEngine``)."""

    def evaluate(
        self,
        request: PolicyEvaluationRequest,
        *,
        tainted: bool,
    ) -> PolicyVerdict:
        """Evaluate ``request`` against the active policy and run taint state."""
        ...

    def validate_toml(self, toml_source: str) -> PolicyValidationResult:
        """Validate a policy TOML document before publishing a revision."""
        ...


class DefaultDenyPolicyEngine:
    """Fail-closed ``PolicyEngine`` used when no concrete policy engine is configured."""

    def evaluate(
        self,
        request: PolicyEvaluationRequest,
        *,
        tainted: bool,
    ) -> PolicyVerdict:
        del request, tainted
        return PolicyVerdict(
            decision=PolicyDecision.deny,
            reason="policy_engine_not_configured",
        )

    def validate_toml(self, toml_source: str) -> PolicyValidationResult:
        del toml_source
        return PolicyValidationResult(
            valid=False,
            errors=("policy_engine_not_configured",),
        )

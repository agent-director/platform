"""Step executor interface, stable action identifiers, and kind registry.

Every workflow step executes through a ``StepExecutor`` selected by ``BlockKind``.
The default registry starts empty so untrusted block definitions (such as a
``deterministic`` block's ``command`` or ``inline_script``) are refused unless an
explicit executor is registered for that kind.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from types import MappingProxyType
from typing import Final, Literal, Protocol, get_args, runtime_checkable

from pydantic import JsonValue

from contracts.enums import BlockKind
from contracts.run_events import RunError, RunErrorCode
from contracts.run_types import MAX_COUNT, ObjectRef
from orchestrator.engine.outline import MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS

_SLUG_PATTERN = r"[a-z0-9][a-z0-9-]{0,62}"
_SLUG_RE = re.compile(rf"^{_SLUG_PATTERN}$")
_NODE_PATH_RE = re.compile(rf"^{_SLUG_PATTERN}(?:/{_SLUG_PATTERN}){{0,4}}$")
_OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_VISIBLE_KEY_RE = re.compile(r"^[\x21-\x7e]{1,512}$")

StepStatus = Literal["succeeded", "failed", "unknown"]
"""Outcome returned by a ``StepExecutor``."""

ObjectLoader = Callable[[ObjectRef], Awaitable[bytes]]
"""Async loader that fetches and verifies an encrypted run object by reference."""


def _require_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not _OPAQUE_ID_RE.fullmatch(value):
        raise ValueError(f"{label} must be a non-empty identifier without '/' or ':'")
    return value


def _require_node_path(node_path: str) -> str:
    if not isinstance(node_path, str) or not _NODE_PATH_RE.fullmatch(node_path):
        raise ValueError("node_path must be 1 to 5 slug segments separated by '/'")
    return node_path


def _require_key(value: str, label: str) -> str:
    if not isinstance(value, str) or not _VISIBLE_KEY_RE.fullmatch(value):
        raise ValueError(f"{label} must be non-empty printable ASCII without spaces")
    return value


def make_idempotency_key(run_id: str, node_path: str) -> str:
    """Return ``<run_id>:<node_path>``, stable across every attempt of one step."""
    _require_id(run_id, "run_id")
    _require_node_path(node_path)
    return f"{run_id}:{node_path}"


def make_action_id(
    *,
    task_id: str | None,
    run_id: str,
    workflow_slug: str,
    node_path: str,
    action_index: int | None = None,
) -> str:
    """Return ``<task_id|run_id>/<workflow_slug>/<node_path>[:<n>]``.

    Uses ``task_id`` when present so a second run repeating the same task shares
    the same outside-action identifier; falls back to ``run_id`` otherwise.
    """
    _require_id(run_id, "run_id")
    prefix = _require_id(task_id, "task_id") if task_id is not None else run_id
    if not isinstance(workflow_slug, str) or not _SLUG_RE.fullmatch(workflow_slug):
        raise ValueError("workflow_slug must be a valid slug")
    _require_node_path(node_path)
    base = f"{prefix}/{workflow_slug}/{node_path}"
    if action_index is None:
        return base
    return child_action_id(base, action_index)


def child_action_id(action_id: str, index: int) -> str:
    """Derive ``<action_id>:<index>`` for an executor that performs multiple actions."""
    _require_key(action_id, "action_id")
    if type(index) is not int or not 0 <= index <= MAX_COUNT:
        raise ValueError("action index must be a non-negative integer in range")
    return f"{action_id}:{index}"


def validate_timeout(timeout: timedelta) -> timedelta:
    """Ensure an executor timeout fits ``NodeOutline`` bounds."""
    if not isinstance(timeout, timedelta):
        raise TypeError("timeout must be a timedelta")
    seconds = timeout.total_seconds()
    if not (MIN_TIMEOUT_SECONDS <= seconds <= MAX_TIMEOUT_SECONDS):
        raise ValueError(
            f"timeout must be from {MIN_TIMEOUT_SECONDS} to {MAX_TIMEOUT_SECONDS} seconds"
        )
    return timeout


@runtime_checkable
class StepBlock(Protocol):
    """Frozen block definition fields visible to a ``StepExecutor``."""

    @property
    def slug(self) -> str: ...

    @property
    def block_kind(self) -> BlockKind: ...

    @property
    def workspace_mode(self) -> str | None: ...

    @property
    def command(self) -> Sequence[str] | None: ...

    @property
    def inline_script(self) -> str | None: ...


@runtime_checkable
class StepAgent(Protocol):
    """Frozen agent definition fields visible to a ``StepExecutor``."""

    @property
    def slug(self) -> str: ...

    @property
    def logical_model(self) -> str: ...


@dataclass(frozen=True)
class StepRequest:
    """Frozen input passed to ``StepExecutor.execute``.

    ``parameters`` and ``load`` are omitted from ``repr`` so private inputs are
    not echoed into logs or tracebacks. ``parameters`` and ``upstream`` are
    wrapped in read-only mappings so concurrent attempts cannot mutate shared state.
    """

    run_id: str
    task_id: str | None
    project_id: str
    node_path: str
    idempotency_key: str
    action_id: str
    attempt: int
    block: StepBlock
    agent: StepAgent | None
    parameters: Mapping[str, JsonValue] = field(repr=False)
    run_input: ObjectRef
    upstream: Mapping[str, ObjectRef]
    load: ObjectLoader = field(repr=False)

    def __post_init__(self) -> None:
        _require_id(self.run_id, "run_id")
        if self.task_id is not None:
            _require_id(self.task_id, "task_id")
        _require_id(self.project_id, "project_id")
        _require_node_path(self.node_path)
        _require_key(self.idempotency_key, "idempotency_key")
        _require_key(self.action_id, "action_id")
        if type(self.attempt) is not int or not 1 <= self.attempt <= MAX_COUNT:
            raise ValueError("attempt must be a positive integer in range")
        if not isinstance(self.block, StepBlock):
            raise TypeError("block must implement StepBlock")
        if self.agent is not None and not isinstance(self.agent, StepAgent):
            raise TypeError("agent must implement StepAgent or be None")
        if not isinstance(self.parameters, Mapping) or any(
            not isinstance(key, str) for key in self.parameters
        ):
            raise ValueError("parameters must be a string-keyed mapping")
        if not isinstance(self.run_input, ObjectRef):
            raise TypeError("run_input must be an ObjectRef")
        if not isinstance(self.upstream, Mapping) or any(
            not isinstance(key, str) or not isinstance(ref, ObjectRef)
            for key, ref in self.upstream.items()
        ):
            raise ValueError("upstream must map strings to ObjectRef values")
        if not callable(self.load):
            raise TypeError("load must be callable")
        object.__setattr__(self, "parameters", MappingProxyType(dict(self.parameters)))
        object.__setattr__(self, "upstream", MappingProxyType(dict(self.upstream)))


_EMPTY_OUTPUT: Final[Mapping[str, JsonValue]] = MappingProxyType({})


@dataclass(frozen=True)
class StepResult:
    """Outcome of one step attempt.

    ``error`` holds only the typed, free-text-free ``RunError`` for run events.
    ``detail`` holds optional outside text (for example command output or a
    remote error) that the engine stores only in an encrypted object and never
    writes to an event or log. Both ``output`` and ``detail`` are omitted from
    ``repr``.
    """

    status: StepStatus
    output: Mapping[str, JsonValue] = field(default=_EMPTY_OUTPUT, repr=False)
    error: RunError | None = None
    detail: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.status not in get_args(StepStatus):
            raise ValueError("status must be 'succeeded', 'failed', or 'unknown'")
        if not isinstance(self.output, Mapping) or any(
            not isinstance(key, str) for key in self.output
        ):
            raise ValueError("output must be a string-keyed JSON object")
        if self.error is not None and not isinstance(self.error, RunError):
            raise ValueError("error must be a RunError or None")
        if self.detail is not None and not isinstance(self.detail, str):
            raise ValueError("detail must be a string or None")

        if self.status == "succeeded":
            if self.error is not None or self.detail is not None:
                raise ValueError("a succeeded step must not carry an error or detail")
        elif self.status == "failed":
            if self.error is None:
                raise ValueError("a failed step must carry a RunError")
            if self.error.code == RunErrorCode.outcome_unknown:
                raise ValueError("use status='unknown' for outcome_unknown")
        else:
            if (
                self.error is not None
                and self.error.code != RunErrorCode.outcome_unknown
            ):
                raise ValueError("an unknown step error must have code outcome_unknown")
            if self.output:
                raise ValueError("an unknown step must not return an output object")

        object.__setattr__(self, "output", MappingProxyType(dict(self.output)))


@runtime_checkable
class StepExecutor(Protocol):
    """Contract implemented by every block-kind executor.

    An executor must make repeated, cancelled-and-repeated, and overlapping
    concurrent attempts of the same ``StepRequest`` produce the same outside
    effects as a single attempt. Raising an exception signals an executor
    failure that the engine may retry; returning ``status='failed'`` records a
    normal step failure; returning ``status='unknown'`` halts retries because
    an outside effect may have occurred.
    """

    @property
    def kinds(self) -> Collection[BlockKind]: ...

    def timeout(
        self, block: StepBlock, parameters: Mapping[str, JsonValue]
    ) -> timedelta: ...

    async def execute(self, request: StepRequest) -> StepResult: ...

    async def release(self, run_id: str) -> None: ...


class NoExecutor(LookupError):
    """Raised when no ``StepExecutor`` is registered for a ``BlockKind``."""

    def __init__(self, kind: BlockKind) -> None:
        self.kind = kind
        super().__init__(f"no step executor registered for block kind {kind.value!r}")


class Registry:
    """Maps each ``BlockKind`` to the ``StepExecutor`` that runs it."""

    def __init__(self) -> None:
        self._by_kind: dict[BlockKind, StepExecutor] = {}

    def register(self, executor: StepExecutor, *, replace: bool = False) -> None:
        """Register ``executor`` for every kind in ``executor.kinds``."""
        kinds = tuple(executor.kinds)
        if not kinds:
            raise ValueError("an executor must declare at least one BlockKind")
        for kind in kinds:
            if not isinstance(kind, BlockKind):
                raise TypeError(f"unsupported block kind: {kind!r}")
        if not replace:
            for kind in kinds:
                if kind in self._by_kind:
                    raise ValueError(
                        f"an executor is already registered for {kind.value!r}"
                    )
        for kind in kinds:
            self._by_kind[kind] = executor

    def for_kind(self, kind: BlockKind) -> StepExecutor:
        """Return the executor for ``kind`` or raise ``NoExecutor``."""
        executor = self._by_kind.get(kind)
        if executor is None:
            raise NoExecutor(kind)
        return executor

    def kinds(self) -> frozenset[BlockKind]:
        """Return the set of registered block kinds."""
        return frozenset(self._by_kind)

    def executors(self) -> tuple[StepExecutor, ...]:
        """Return unique registered executors in registration order."""
        seen: list[StepExecutor] = []
        for executor in self._by_kind.values():
            if not any(existing is executor for existing in seen):
                seen.append(executor)
        return tuple(seen)

    def __contains__(self, kind: object) -> bool:
        return kind in self._by_kind


def default_registry() -> Registry:
    """Return the default executor registry (empty until real executors ship)."""
    return Registry()


__all__ = [
    "NoExecutor",
    "ObjectLoader",
    "Registry",
    "StepAgent",
    "StepBlock",
    "StepExecutor",
    "StepRequest",
    "StepResult",
    "StepStatus",
    "child_action_id",
    "default_registry",
    "make_action_id",
    "make_idempotency_key",
    "validate_timeout",
]

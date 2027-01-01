"""Step executor interface, stable action identifiers, and kind registry.

Every workflow step executes through a ``StepExecutor`` selected by ``BlockKind``.
The default registry starts empty so untrusted block definitions (such as a
``deterministic`` block's ``command`` or ``inline_script``) are refused unless an
explicit executor is registered for that kind.
"""

import inspect
import math
import re
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from types import MappingProxyType
from typing import Final, Literal, Protocol, TypeAlias, get_args, runtime_checkable

from contracts.definitions import _INVALID_CHARACTER, AgentDefinition, BlockDefinition
from contracts.enums import BlockKind
from contracts.run_events import RunError, RunErrorCode
from contracts.run_types import MAX_COUNT, MAX_INPUT_DEPTH, ObjectRef
from orchestrator.engine.outline import MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS

_SLUG_PATTERN = r"[a-z0-9][a-z0-9-]{0,62}"
_SLUG_RE = re.compile(rf"^{_SLUG_PATTERN}$")
_NODE_PATH_RE = re.compile(rf"^{_SLUG_PATTERN}(?:/{_SLUG_PATTERN}){{0,4}}$")
_OPAQUE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_KEY_LENGTH: Final = 600
_VISIBLE_KEY_RE = re.compile(rf"^[\x21-\x7e]{{1,{_MAX_KEY_LENGTH}}}$")
_INDEX_SUFFIX_RE = re.compile(r"^(?::(?:0|[1-9][0-9]*))*$")

StepStatus = Literal["succeeded", "failed", "unknown"]
"""Outcome returned by a ``StepExecutor``."""

ObjectLoader = Callable[[ObjectRef], Awaitable[bytes]]
"""Async loader that fetches and verifies an encrypted run object by reference."""

FrozenJsonValue: TypeAlias = (
    None
    | bool
    | int
    | float
    | str
    | Sequence["FrozenJsonValue"]
    | Mapping[str, "FrozenJsonValue"]
)


def _require_id(value: str, label: str) -> str:
    if not isinstance(value, str) or not _OPAQUE_ID_RE.fullmatch(value):
        raise ValueError(
            f"{label} must be 1 to 128 characters of ASCII letters, digits, '.', '_', or '-'"
        )
    return value


def _require_node_path(node_path: str) -> str:
    if not isinstance(node_path, str) or not _NODE_PATH_RE.fullmatch(node_path):
        raise ValueError("node_path must be 1 to 5 slug segments separated by '/'")
    return node_path


def _require_key(value: str, label: str) -> str:
    if not isinstance(value, str) or not _VISIBLE_KEY_RE.fullmatch(value):
        raise ValueError(
            f"{label} must be 1 to {_MAX_KEY_LENGTH} characters of printable ASCII without spaces"
        )
    return value


def _freeze_json_value(value: object, *, label: str, depth: int = 0) -> FrozenJsonValue:
    if depth > MAX_INPUT_DEPTH:
        raise ValueError(f"{label} is nested deeper than {MAX_INPUT_DEPTH} levels")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value.bit_length() > 64:
            raise ValueError(f"{label} holds an integer of more than 64 bits")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{label} holds a number that is not finite")
        return value
    if isinstance(value, str):
        if _INVALID_CHARACTER.search(value):
            raise ValueError(f"{label} holds a NUL or a lone surrogate")
        return value
    if isinstance(value, Mapping):
        return _freeze_json_mapping(value, label=label, depth=depth)
    if isinstance(value, (list, tuple)):
        return tuple(
            _freeze_json_value(item, label=label, depth=depth + 1) for item in value
        )
    raise TypeError(f"{label} contains unsupported type {type(value).__name__}")


def _freeze_json_mapping(
    value: Mapping[str, FrozenJsonValue], *, label: str, depth: int = 0
) -> Mapping[str, FrozenJsonValue]:
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be a mapping")
    frozen_items: dict[str, FrozenJsonValue] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise TypeError(f"{label} keys must be strings")
        if _INVALID_CHARACTER.search(key):
            raise ValueError(f"{label} holds a NUL or a lone surrogate")
        frozen_items[key] = _freeze_json_value(item, label=label, depth=depth + 1)
    return MappingProxyType(frozen_items)


def _matches_with_optional_index(value: str, expected: str) -> bool:
    return value.startswith(expected) and bool(
        _INDEX_SUFFIX_RE.fullmatch(value[len(expected) :])
    )


def _validate_idempotency_key_matches(
    idempotency_key: str, run_id: str, node_path: str
) -> None:
    expected = make_idempotency_key(run_id, node_path)
    if not _matches_with_optional_index(idempotency_key, expected):
        raise ValueError("idempotency_key must match '<run_id>:<node_path>'")


def _validate_action_id_matches(
    action_id: str, task_id: str | None, run_id: str, node_path: str
) -> None:
    prefix = f"{task_id if task_id is not None else run_id}/"
    if not action_id.startswith(prefix):
        raise ValueError("action_id must start with '<task_id|run_id>/'")
    rest = action_id[len(prefix) :]
    workflow_slug, sep, path_and_suffix = rest.partition("/")
    if not sep or not _SLUG_RE.fullmatch(workflow_slug):
        raise ValueError("action_id must include a valid workflow slug")
    if not _matches_with_optional_index(path_and_suffix, node_path):
        raise ValueError(
            "action_id must match '<task_id|run_id>/<workflow_slug>/<node_path>'"
        )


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
        return _require_key(base, "action_id")
    return child_action_id(base, action_index)


def child_action_id(action_id: str, index: int) -> str:
    """Derive ``<action_id>:<index>`` for an executor that performs multiple actions."""
    _require_key(action_id, "action_id")
    if type(index) is not int or not 0 <= index <= MAX_COUNT:
        raise ValueError("action index must be a non-negative integer in range")
    return _require_key(f"{action_id}:{index}", "action_id")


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


@dataclass(frozen=True)
class StepRequest:
    """Frozen input passed to ``StepExecutor.execute``.

    ``block``, ``agent``, ``parameters``, and ``load`` are omitted from ``repr``
    so private inputs and untrusted block text are not echoed into logs or
    tracebacks. ``parameters`` is recursively frozen and ``upstream`` is wrapped
    in a read-only mapping so concurrent attempts cannot mutate shared state.
    """

    run_id: str
    task_id: str | None
    project_id: str
    node_path: str
    idempotency_key: str
    action_id: str
    attempt: int
    block: BlockDefinition = field(repr=False)
    agent: AgentDefinition | None = field(repr=False)
    parameters: Mapping[str, FrozenJsonValue] = field(repr=False)
    run_input: ObjectRef
    upstream: Mapping[str, ObjectRef] = field(repr=False)
    load: ObjectLoader = field(repr=False)

    def __post_init__(self) -> None:
        _require_id(self.run_id, "run_id")
        if self.task_id is not None:
            _require_id(self.task_id, "task_id")
        _require_id(self.project_id, "project_id")
        _require_node_path(self.node_path)
        _require_key(self.idempotency_key, "idempotency_key")
        _require_key(self.action_id, "action_id")
        _validate_idempotency_key_matches(
            self.idempotency_key, self.run_id, self.node_path
        )
        _validate_action_id_matches(
            self.action_id, self.task_id, self.run_id, self.node_path
        )
        if type(self.attempt) is not int or not 1 <= self.attempt <= MAX_COUNT:
            raise ValueError("attempt must be a positive integer in range")
        if not isinstance(self.block, BlockDefinition):
            raise TypeError("block must be a BlockDefinition")
        if self.agent is not None and not isinstance(self.agent, AgentDefinition):
            raise TypeError("agent must be an AgentDefinition or None")
        frozen_parameters = _freeze_json_mapping(self.parameters, label="parameters")
        if not isinstance(self.run_input, ObjectRef):
            raise TypeError("run_input must be an ObjectRef")
        if not isinstance(self.upstream, Mapping):
            raise TypeError("upstream must be a mapping")
        for key, ref in self.upstream.items():
            if not isinstance(key, str) or not isinstance(ref, ObjectRef):
                raise TypeError("upstream must map strings to ObjectRef values")
        if not callable(self.load):
            raise TypeError("load must be callable")
        object.__setattr__(self, "block", self.block.model_copy(deep=True))
        if self.agent is not None:
            object.__setattr__(self, "agent", self.agent.model_copy(deep=True))
        object.__setattr__(self, "parameters", frozen_parameters)
        object.__setattr__(self, "upstream", MappingProxyType(dict(self.upstream)))


_EMPTY_OUTPUT: Final[Mapping[str, FrozenJsonValue]] = MappingProxyType({})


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
    output: Mapping[str, FrozenJsonValue] = field(default=_EMPTY_OUTPUT, repr=False)
    error: RunError | None = None
    detail: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self.status not in get_args(StepStatus):
            raise ValueError("status must be 'succeeded', 'failed', or 'unknown'")
        frozen_output = (
            _EMPTY_OUTPUT
            if self.output is _EMPTY_OUTPUT
            else _freeze_json_mapping(self.output, label="output")
        )
        if self.error is not None and not isinstance(self.error, RunError):
            raise TypeError("error must be a RunError or None")
        if self.detail is not None and not isinstance(self.detail, str):
            raise TypeError("detail must be a string or None")

        if self.status == "succeeded":
            if self.error is not None or self.detail is not None:
                raise ValueError("a succeeded step must not carry an error or detail")
        elif self.status == "failed":
            if self.error is None:
                raise ValueError("a failed step must carry a RunError")
            if self.error.code == RunErrorCode.outcome_unknown:
                raise ValueError("use status='unknown' for outcome_unknown")
            if self.error.code == RunErrorCode.killed:
                raise ValueError("only a run can be killed, not a step")
        else:
            if (
                self.error is not None
                and self.error.code != RunErrorCode.outcome_unknown
            ):
                raise ValueError("an unknown step error must have code outcome_unknown")
            if frozen_output:
                raise ValueError("an unknown step must not return an output object")

        object.__setattr__(self, "output", frozen_output)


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
        self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
    ) -> timedelta: ...

    async def execute(self, request: StepRequest) -> StepResult: ...

    async def release(self, run_id: str) -> None: ...


class NoExecutor(LookupError):
    """Raised when no ``StepExecutor`` is registered for a ``BlockKind``."""

    def __init__(self, kind: BlockKind) -> None:
        if not isinstance(kind, BlockKind):
            raise TypeError(f"unsupported block kind type: {type(kind).__name__}")
        self.kind = kind
        super().__init__(f"no step executor registered for block kind {kind.value!r}")


class Registry:
    """Maps each ``BlockKind`` to the ``StepExecutor`` that runs it."""

    def __init__(self) -> None:
        self._by_kind: dict[BlockKind, StepExecutor] = {}

    def register(self, executor: StepExecutor, *, replace: bool = False) -> None:
        """Register ``executor`` for every kind in ``executor.kinds``."""
        if not isinstance(executor, StepExecutor):
            raise TypeError("executor must implement StepExecutor")
        if not callable(executor.timeout):
            raise TypeError("executor.timeout must be callable")
        if not inspect.iscoroutinefunction(executor.execute):
            raise TypeError("executor.execute must be an async function")
        if not inspect.iscoroutinefunction(executor.release):
            raise TypeError("executor.release must be an async function")
        kinds = tuple(executor.kinds)
        if not kinds:
            raise ValueError("an executor must declare at least one BlockKind")
        seen_kinds: set[BlockKind] = set()
        for kind in kinds:
            if not isinstance(kind, BlockKind):
                raise TypeError(f"unsupported block kind type: {type(kind).__name__}")
            if kind in seen_kinds:
                raise ValueError(
                    f"duplicate block kind {kind.value!r} in executor.kinds"
                )
            seen_kinds.add(kind)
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
        if not isinstance(kind, BlockKind):
            raise TypeError(f"unsupported block kind type: {type(kind).__name__}")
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
        return isinstance(kind, BlockKind) and kind in self._by_kind


def default_registry() -> Registry:
    """Return the default executor registry (empty until real executors ship)."""
    return Registry()


__all__ = [
    "FrozenJsonValue",
    "NoExecutor",
    "ObjectLoader",
    "Registry",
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

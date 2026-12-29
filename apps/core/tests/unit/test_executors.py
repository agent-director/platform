"""Unit tests for the step executor interface, registry, stand-in, and conformance check."""

from __future__ import annotations

import ast
import asyncio
import logging
import os
import subprocess
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from executor_conformance import EffectGate, check_idempotent
from pydantic import JsonValue

from contracts.definitions import (
    AgentDefinition,
    BlockContract,
    BlockDefinition,
    ToolScope,
)
from contracts.enums import BlockKind
from contracts.run_events import RunError, RunErrorCode
from contracts.run_types import ObjectRef
from orchestrator.engine.executors import (
    NoExecutor,
    Registry,
    StepBlock,
    StepExecutor,
    StepRequest,
    StepResult,
    child_action_id,
    default_registry,
    make_action_id,
    make_idempotency_key,
    validate_timeout,
)
from orchestrator.engine.executors.standin import (
    DEFAULT_TIMEOUT_SECONDS,
    STANDIN_ENV_VAR,
    StandinExecutor,
    registry_from_environment,
)
from orchestrator.engine.outline import MAX_TIMEOUT_SECONDS, MIN_TIMEOUT_SECONDS

_UNIT_TESTS_DIR = Path(__file__).resolve().parent


def _deterministic_block(
    *,
    slug: str = "run-script",
    command: list[str] | None = None,
    inline_script: str | None = "exit 42",
) -> BlockDefinition:
    return BlockDefinition(
        slug=slug,
        name="Run script",
        block_kind=BlockKind.deterministic,
        contract=BlockContract(inputs={}, outputs={}),
        command=["echo", "should-never-run"] if command is None else command,
        inline_script=inline_script,
    )


def _llm_block(slug: str = "review-step") -> BlockDefinition:
    return BlockDefinition(
        slug=slug,
        name="Review step",
        block_kind=BlockKind.llm,
        agent="reviewer",
        contract=BlockContract(inputs={}, outputs={}),
    )


def _agent(slug: str = "reviewer") -> AgentDefinition:
    return AgentDefinition(
        slug=slug,
        name="Reviewer",
        logical_model="sonnet",
        default_tool_scope=ToolScope(tools=[]),
    )


async def _noop_load(ref: ObjectRef) -> bytes:
    del ref
    return b"{}"


def _sample_request(
    *,
    run_id: str = "run-abc123",
    task_id: str | None = "tsk-xyz789",
    project_id: str = "prj-001",
    workflow_slug: str = "deploy-app",
    node_path: str = "build/test-step",
    attempt: int = 1,
    block: StepBlock | None = None,
    agent: AgentDefinition | None = None,
    parameters: Mapping[str, JsonValue] | None = None,
) -> StepRequest:
    chosen_block = _deterministic_block() if block is None else block
    return StepRequest(
        run_id=run_id,
        task_id=task_id,
        project_id=project_id,
        node_path=node_path,
        idempotency_key=make_idempotency_key(run_id, node_path),
        action_id=make_action_id(
            task_id=task_id,
            run_id=run_id,
            workflow_slug=workflow_slug,
            node_path=node_path,
        ),
        attempt=attempt,
        block=chosen_block,
        agent=agent,
        parameters={} if parameters is None else parameters,
        run_input=ObjectRef(key=f"runs/{run_id}/input", mac="k1:" + "0" * 64, size=2),
        upstream={},
        load=_noop_load,
    )


# Stable identifiers


def test_idempotency_key_and_action_id_formats() -> None:
    assert make_idempotency_key("run-1", "outer/step-a") == "run-1:outer/step-a"
    assert (
        make_action_id(
            task_id="tsk-1",
            run_id="run-1",
            workflow_slug="release-flow",
            node_path="outer/step-a",
        )
        == "tsk-1/release-flow/outer/step-a"
    )
    # Without a task, action_id falls back to run_id.
    assert (
        make_action_id(
            task_id=None,
            run_id="run-1",
            workflow_slug="release-flow",
            node_path="step-a",
        )
        == "run-1/release-flow/step-a"
    )
    # Multiple outside actions inside one step append :<n>.
    base = make_action_id(
        task_id="tsk-1",
        run_id="run-1",
        workflow_slug="release-flow",
        node_path="step-a",
    )
    assert child_action_id(base, 1) == "tsk-1/release-flow/step-a:1"
    assert (
        make_action_id(
            task_id="tsk-1",
            run_id="run-1",
            workflow_slug="release-flow",
            node_path="step-a",
            action_index=2,
        )
        == "tsk-1/release-flow/step-a:2"
    )


@pytest.mark.parametrize(
    ("run_id", "node_path"),
    [
        ("", "step-a"),
        ("run/1", "step-a"),
        ("run:1", "step-a"),
        ("run 1", "step-a"),
        ("run-1", ""),
        ("run-1", "UPPER"),
        ("run-1", "a/b/c/d/e/f"),
    ],
)
def test_make_idempotency_key_rejects_invalid_parts(
    run_id: str, node_path: str
) -> None:
    with pytest.raises(ValueError):
        make_idempotency_key(run_id, node_path)


def test_child_action_id_rejects_bool_and_negative() -> None:
    with pytest.raises(ValueError):
        child_action_id("tsk-1/wf/step", True)
    with pytest.raises(ValueError):
        child_action_id("tsk-1/wf/step", -1)


# StepRequest and StepResult invariants


def test_step_request_freezes_mappings_and_hides_private_fields_in_repr() -> None:
    raw_params: dict[str, JsonValue] = {"secret": "super-secret-value"}
    req = _sample_request(block=_llm_block(), agent=_agent(), parameters=raw_params)
    raw_params["secret"] = "mutated"
    assert req.parameters["secret"] == "super-secret-value"
    assert "super-secret-value" not in repr(req)
    with pytest.raises(TypeError):
        cast(Any, req.parameters)["x"] = 1


def test_step_request_rejects_bool_attempt_and_zero_attempt() -> None:
    with pytest.raises(ValueError, match="attempt"):
        _sample_request(attempt=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="attempt"):
        _sample_request(attempt=0)


def test_step_result_invariants_and_repr_privacy() -> None:
    ok = StepResult(status="succeeded", output={"token": "secret-output"})
    assert ok.output == {"token": "secret-output"}
    assert "secret-output" not in repr(ok)
    with pytest.raises(TypeError):
        cast(Any, ok.output)["x"] = 1

    failed = StepResult(
        status="failed",
        error=RunError(code=RunErrorCode.step_failed, exit_code=1),
        detail="stderr: secret-password",
    )
    assert "secret-password" not in repr(failed)

    unknown = StepResult(
        status="unknown",
        error=RunError(code=RunErrorCode.outcome_unknown),
        detail="connection dropped mid-POST",
    )
    assert unknown.status == "unknown"
    assert StepResult(status="unknown").error is None

    # Invalid combinations are refused.
    with pytest.raises(ValueError):
        StepResult(
            status="succeeded",
            error=RunError(code=RunErrorCode.step_failed),
        )
    with pytest.raises(ValueError):
        StepResult(status="succeeded", detail="unexpected detail")
    with pytest.raises(ValueError):
        StepResult(status="failed", error=None)
    with pytest.raises(ValueError):
        StepResult(
            status="failed",
            error=RunError(code=RunErrorCode.outcome_unknown),
        )
    with pytest.raises(ValueError):
        StepResult(
            status="unknown",
            error=RunError(code=RunErrorCode.step_failed),
        )
    with pytest.raises(ValueError):
        StepResult(status="unknown", output={"partial": True})


def test_validate_timeout_bounds() -> None:
    assert validate_timeout(timedelta(seconds=MIN_TIMEOUT_SECONDS)) == timedelta(
        seconds=MIN_TIMEOUT_SECONDS
    )
    assert validate_timeout(timedelta(seconds=MAX_TIMEOUT_SECONDS)) == timedelta(
        seconds=MAX_TIMEOUT_SECONDS
    )
    with pytest.raises(ValueError):
        validate_timeout(timedelta(seconds=0))
    with pytest.raises(ValueError):
        validate_timeout(timedelta(seconds=MAX_TIMEOUT_SECONDS + 1))


# Registry and default safety


def test_default_registry_refuses_all_three_block_kinds() -> None:
    registry = default_registry()
    assert registry.kinds() == frozenset()
    assert registry.executors() == ()
    for kind in BlockKind:
        assert kind not in registry
        with pytest.raises(NoExecutor) as exc_info:
            registry.for_kind(kind)
        assert exc_info.value.kind == kind


def test_registry_rejects_duplicate_kind_unless_replace_is_set() -> None:
    registry = Registry()
    first = StandinExecutor()
    second = StandinExecutor()
    registry.register(first)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(second)
    registry.register(second, replace=True)
    assert registry.for_kind(BlockKind.deterministic) is second
    assert registry.executors() == (second,)


def test_registry_from_environment_only_enables_standin_when_true(
    caplog: pytest.LogCaptureFixture,
) -> None:
    disabled_envs: tuple[dict[str, str], ...] = (
        {},
        {STANDIN_ENV_VAR: ""},
        {STANDIN_ENV_VAR: "false"},
    )
    for env in disabled_envs:
        registry = registry_from_environment(env)
        for kind in BlockKind:
            with pytest.raises(NoExecutor):
                registry.for_kind(kind)

    with pytest.raises(ValueError, match=STANDIN_ENV_VAR):
        registry_from_environment({STANDIN_ENV_VAR: "yes"})

    with caplog.at_level(logging.WARNING):
        enabled = registry_from_environment({STANDIN_ENV_VAR: "true"})
    for kind in BlockKind:
        assert isinstance(enabled.for_kind(kind), StandinExecutor)
    assert any(STANDIN_ENV_VAR in record.getMessage() for record in caplog.records)


# Stand-in executor


@pytest.mark.asyncio
async def test_standin_never_executes_command_or_inline_script(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("stand-in must never spawn a process")

    for name in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, _forbid)
    for name in dir(os):
        if name.startswith("exec") or name in ("system", "popen", "posix_spawn"):
            monkeypatch.setattr(os, name, _forbid)

    executor = StandinExecutor()
    assert isinstance(executor, StepExecutor)
    req = _sample_request(
        block=_deterministic_block(
            command=["sh", "-c", "echo planted"],
            inline_script="echo planted",
        ),
        parameters={"standin": {"status": "succeeded", "output": {"ok": True}}},
    )
    result = await executor.execute(req)
    assert result.status == "succeeded"
    assert result.output == {"ok": True}
    assert result.error is None
    assert result.detail is None


@pytest.mark.asyncio
async def test_standin_handles_status_seconds_and_errors() -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    executor = StandinExecutor(sleep=fake_sleep)
    block = _deterministic_block()

    # Timeout scales with standin seconds and stays within outline bounds.
    assert executor.timeout(block, {}) == timedelta(seconds=DEFAULT_TIMEOUT_SECONDS)
    assert executor.timeout(block, {"standin": {"seconds": 120}}) == timedelta(
        seconds=150
    )

    # Sleep + success.
    ok = await executor.execute(
        _sample_request(
            parameters={
                "standin": {
                    "status": "succeeded",
                    "output": {"answer": 42},
                    "seconds": 0.25,
                }
            }
        )
    )
    assert slept == [0.25]
    assert ok.status == "succeeded"
    assert ok.output == {"answer": 42}

    # Failed with structured error.
    failed = await executor.execute(
        _sample_request(
            parameters={
                "standin": {
                    "status": "failed",
                    "error": {
                        "code": "step_failed",
                        "exit_code": 7,
                        "detail": "unit test failure text",
                    },
                }
            }
        )
    )
    assert failed.status == "failed"
    assert failed.error == RunError(code=RunErrorCode.step_failed, exit_code=7)
    assert failed.detail == "unit test failure text"

    # Failed with free-text error string -> detail, never inside RunError.
    failed_text = await executor.execute(
        _sample_request(
            parameters={"standin": {"status": "failed", "error": "boom secret"}}
        )
    )
    assert failed_text.status == "failed"
    assert failed_text.error == RunError(code=RunErrorCode.step_failed)
    assert failed_text.detail == "boom secret"

    # Unknown outcome.
    unknown = await executor.execute(
        _sample_request(
            parameters={"standin": {"status": "unknown", "error": "lost ack"}}
        )
    )
    assert unknown.status == "unknown"
    assert unknown.error == RunError(code=RunErrorCode.outcome_unknown)
    assert unknown.detail == "lost ack"

    # Bool seconds rejected cleanly as executor_error.
    bad_seconds = await executor.execute(
        _sample_request(parameters={"standin": {"seconds": True}})
    )
    assert bad_seconds.status == "failed"
    assert bad_seconds.error == RunError(code=RunErrorCode.executor_error)


# Idempotency conformance checks


@pytest.mark.asyncio
async def test_standin_executor_passes_idempotency_conformance() -> None:
    executor = StandinExecutor()
    request = _sample_request(
        parameters={"standin": {"status": "succeeded", "output": {"v": 1}}}
    )
    report = await check_idempotent(executor, request, lambda: ())
    assert report.baseline.status == "succeeded"
    assert report.repeat.output == {"v": 1}
    assert report.after_cancel.output == {"v": 1}
    assert report.overlap[0].output == {"v": 1}
    assert report.overlap[1].output == {"v": 1}


class _NaiveCheckThenActExecutor:
    """Deliberately flawed executor: checks seen keys, yields, then acts.

    Passes Case 1 (repeat after finish) and Case 2 (cancel before acting, then
    repeat), but FAILS Case 3 (two overlapping attempts both see the key as
    absent and both perform the outside effect).
    """

    kinds: frozenset[BlockKind] = frozenset({BlockKind.deterministic})

    def __init__(self, effects: list[str], gate: EffectGate) -> None:
        self._effects = effects
        self._seen: set[str] = set()
        self._gate = gate

    def reset(self) -> None:
        self._effects.clear()
        self._seen.clear()

    def timeout(
        self, block: StepBlock, parameters: Mapping[str, JsonValue]
    ) -> timedelta:
        del block, parameters
        return timedelta(seconds=30)

    async def execute(self, request: StepRequest) -> StepResult:
        if request.idempotency_key in self._seen:
            return StepResult(status="succeeded", output={"cached": True})
        # Held here while a second attempt checks self._seen.
        await self._gate.hold()
        self._effects.append(request.action_id)
        self._seen.add(request.idempotency_key)
        return StepResult(status="succeeded", output={"cached": False})

    async def release(self, run_id: str) -> None:
        del run_id


class _AtomicClaimExecutor:
    """Executor that atomically claims the key before awaiting any outside work."""

    kinds: frozenset[BlockKind] = frozenset({BlockKind.deterministic})

    def __init__(self, effects: list[str], gate: EffectGate) -> None:
        self._effects = effects
        self._inflight: dict[str, asyncio.Task[StepResult]] = {}
        self._completed: dict[str, StepResult] = {}
        self._gate = gate

    def reset(self) -> None:
        self._effects.clear()
        self._inflight.clear()
        self._completed.clear()

    def timeout(
        self, block: StepBlock, parameters: Mapping[str, JsonValue]
    ) -> timedelta:
        del block, parameters
        return timedelta(seconds=30)

    async def _do_work(self, request: StepRequest) -> StepResult:
        await self._gate.hold()
        self._effects.append(request.action_id)
        result = StepResult(status="succeeded", output={"done": True})
        self._completed[request.idempotency_key] = result
        return result

    async def execute(self, request: StepRequest) -> StepResult:
        key = request.idempotency_key
        if key in self._completed:
            return self._completed[key]
        task = self._inflight.get(key)
        if task is None or task.cancelled():
            task = asyncio.create_task(self._do_work(request))
            self._inflight[key] = task
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            if not task.done():
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                self._inflight.pop(key, None)
            raise

    async def release(self, run_id: str) -> None:
        del run_id


@pytest.mark.asyncio
async def test_naive_check_then_act_executor_fails_conformance_case_3() -> None:
    effects: list[str] = []
    gate = EffectGate()
    executor = _NaiveCheckThenActExecutor(effects, gate)
    request = _sample_request()

    with pytest.raises(AssertionError, match="case 3"):
        await check_idempotent(
            executor,
            request,
            lambda: tuple(effects),
            reset=executor.reset,
            gate=gate,
        )


@pytest.mark.asyncio
async def test_atomic_claim_executor_passes_all_conformance_cases() -> None:
    effects: list[str] = []
    gate = EffectGate()
    executor = _AtomicClaimExecutor(effects, gate)
    request = _sample_request()

    report = await check_idempotent(
        executor,
        request,
        lambda: tuple(effects),
        reset=executor.reset,
        gate=gate,
    )
    assert report.baseline.status == "succeeded"
    assert effects == [request.action_id]


# Guard: every executor registered in default_registry() must have a test
# that calls check_idempotent.


def _is_check_idempotent_call(node: ast.Call) -> bool:
    func = node.func
    if isinstance(func, ast.Name) and func.id == "check_idempotent":
        return True
    return isinstance(func, ast.Attribute) and func.attr == "check_idempotent"


def _executor_names_tested_with_conformance(tests_dir: Path) -> set[str]:
    """Scan unit test sources for test functions calling ``check_idempotent``."""
    covered: set[str] = set()
    for path in sorted(tests_dir.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("test_"):
                continue
            calls_check = any(
                isinstance(child, ast.Call) and _is_check_idempotent_call(child)
                for child in ast.walk(node)
            )
            if not calls_check:
                continue
            for child in ast.walk(node):
                if isinstance(child, ast.Name):
                    covered.add(child.id)
                elif isinstance(child, ast.Attribute):
                    covered.add(child.attr)
    return covered


def _assert_registry_executors_have_conformance_tests(
    registry: Registry, tests_dir: Path = _UNIT_TESTS_DIR
) -> None:
    covered = _executor_names_tested_with_conformance(tests_dir)
    missing = [
        type(executor).__name__
        for executor in registry.executors()
        if type(executor).__name__ not in covered
    ]
    assert not missing, (
        "every executor registered in default_registry() must have a unit test "
        f"calling check_idempotent; missing: {missing}"
    )


def test_every_default_registry_executor_has_idempotency_conformance_test() -> None:
    _assert_registry_executors_have_conformance_tests(default_registry())
    assert "StandinExecutor" in _executor_names_tested_with_conformance(_UNIT_TESTS_DIR)


def test_conformance_guard_fails_for_untested_executor() -> None:
    class _UncheckedExecutor:
        kinds: frozenset[BlockKind] = frozenset({BlockKind.decision})

        def timeout(
            self, block: StepBlock, parameters: Mapping[str, JsonValue]
        ) -> timedelta:
            del block, parameters
            return timedelta(seconds=10)

        async def execute(self, request: StepRequest) -> StepResult:
            del request
            return StepResult(status="succeeded")

        async def release(self, run_id: str) -> None:
            del run_id

    registry = Registry()
    registry.register(_UncheckedExecutor())
    with pytest.raises(AssertionError, match="_UncheckedExecutor"):
        _assert_registry_executors_have_conformance_tests(registry)

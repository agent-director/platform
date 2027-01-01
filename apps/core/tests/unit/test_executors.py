"""Unit tests for the step executor interface, registry, stand-in, and conformance check."""

import ast
import asyncio
import contextlib
import logging
import os
import subprocess
from collections.abc import Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from executor_conformance import EffectGate, check_idempotent

from contracts.definitions import (
    AgentDefinition,
    BlockContract,
    BlockDefinition,
    ToolScope,
)
from contracts.enums import BlockKind
from contracts.run_events import RunError, RunErrorCode
from contracts.run_types import MAX_COUNT, MAX_INPUT_DEPTH, ObjectRef
from orchestrator.engine.executors import (
    FrozenJsonValue,
    NoExecutor,
    Registry,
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
    override_instructions: str | None = None,
) -> BlockDefinition:
    return BlockDefinition(
        slug=slug,
        name="Run script",
        block_kind=BlockKind.deterministic,
        contract=BlockContract(inputs={}, outputs={}),
        command=["echo", "should-never-run"] if command is None else command,
        inline_script=inline_script,
        override_instructions=override_instructions,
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
    block: BlockDefinition | None = None,
    agent: AgentDefinition | None = None,
    parameters: Mapping[str, FrozenJsonValue] | None = None,
    upstream: Mapping[str, ObjectRef] | None = None,
    idempotency_key: str | None = None,
    action_id: str | None = None,
) -> StepRequest:
    chosen_block = _deterministic_block() if block is None else block
    return StepRequest(
        run_id=run_id,
        task_id=task_id,
        project_id=project_id,
        node_path=node_path,
        idempotency_key=(
            make_idempotency_key(run_id, node_path)
            if idempotency_key is None
            else idempotency_key
        ),
        action_id=(
            make_action_id(
                task_id=task_id,
                run_id=run_id,
                workflow_slug=workflow_slug,
                node_path=node_path,
            )
            if action_id is None
            else action_id
        ),
        attempt=attempt,
        block=chosen_block,
        agent=agent,
        parameters={} if parameters is None else parameters,
        run_input=ObjectRef(key=f"runs/{run_id}/input", mac="k1:" + "0" * 64, size=2),
        upstream={} if upstream is None else upstream,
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


def test_max_length_action_id_with_child_index_is_accepted_by_step_request() -> None:
    max_id = "a" * 128
    max_slug = "s" * 63
    max_node_path = "/".join([max_slug] * 5)
    action_id = make_action_id(
        task_id=max_id,
        run_id=max_id,
        workflow_slug=max_slug,
        node_path=max_node_path,
        action_index=0,
    )
    nested = child_action_id(action_id, 1)
    req = _sample_request(
        run_id=max_id,
        task_id=max_id,
        workflow_slug=max_slug,
        node_path=max_node_path,
        action_id=nested,
    )
    assert req.action_id == nested


@pytest.mark.parametrize(
    ("run_id", "node_path"),
    [
        ("", "step-a"),
        (".", "step-a"),
        ("..", "step-a"),
        ("-lead", "step-a"),
        ("a" * 129, "step-a"),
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


@pytest.mark.parametrize(
    ("task_id", "workflow_slug"),
    [
        ("", "release-flow"),
        ("tsk/1", "release-flow"),
        ("tsk-1", "INVALID_SLUG"),
        ("tsk-1", ""),
    ],
)
def test_make_action_id_rejects_invalid_task_id_or_workflow_slug(
    task_id: str, workflow_slug: str
) -> None:
    with pytest.raises(ValueError):
        make_action_id(
            task_id=task_id,
            run_id="run-1",
            workflow_slug=workflow_slug,
            node_path="step-a",
        )


def test_child_action_id_rejects_invalid_inputs() -> None:
    with pytest.raises(ValueError):
        child_action_id("tsk-1/wf/step", True)
    with pytest.raises(ValueError):
        child_action_id("tsk-1/wf/step", -1)
    with pytest.raises(ValueError):
        child_action_id("tsk-1/wf/step", MAX_COUNT + 1)
    with pytest.raises(ValueError):
        child_action_id("bad key with space", 0)
    with pytest.raises(ValueError):
        child_action_id("k" * 599, 10)


# StepRequest and StepResult invariants


def test_step_request_deep_freezes_and_hides_private_fields_in_repr() -> None:
    nested_dict: dict[str, FrozenJsonValue] = {"token": "nested-secret"}
    nested_list: list[FrozenJsonValue] = ["item-1", {"inner": "val"}]
    raw_params: dict[str, FrozenJsonValue] = {
        "secret": "super-secret-value",
        "nested": nested_dict,
        "items": nested_list,
    }
    raw_upstream = {
        "prev": ObjectRef(key="runs/run-abc123/prev", mac="k1:" + "a" * 64, size=10)
    }
    block = _deterministic_block(
        command=["sh", "-c", "secret-command-token"],
        inline_script="echo secret-inline-script",
        override_instructions="secret-override-instructions",
    )
    agent = _agent()
    req = _sample_request(
        block=block,
        agent=agent,
        parameters=raw_params,
        upstream=raw_upstream,
    )

    # Mutating caller containers or models does not affect req.
    raw_params["secret"] = "mutated"
    nested_dict["token"] = "mutated-nested"
    nested_list.append("extra")
    raw_upstream["new"] = ObjectRef(
        key="runs/run-abc123/new", mac="k1:" + "b" * 64, size=1
    )
    assert block.command is not None
    block.command.append("mutated-arg")
    agent.variants.append("mutated-variant")

    assert req.parameters["secret"] == "super-secret-value"
    frozen_nested = cast(Mapping[str, Any], req.parameters["nested"])
    assert frozen_nested["token"] == "nested-secret"
    assert req.parameters["items"] == ("item-1", {"inner": "val"})
    assert "new" not in req.upstream
    assert req.block.command == ["sh", "-c", "secret-command-token"]
    assert req.agent is not None
    assert req.agent.variants == []

    # Nested containers are immutable.
    with pytest.raises(TypeError):
        cast(Any, req.parameters)["x"] = 1
    with pytest.raises(TypeError):
        cast(Any, frozen_nested)["token"] = "overwrite"
    with pytest.raises(TypeError):
        cast(Any, req.upstream)["x"] = req.run_input

    # Private fields and untrusted block text never appear in repr(req).
    rendered = repr(req)
    for forbidden in (
        "super-secret-value",
        "nested-secret",
        "secret-command-token",
        "secret-inline-script",
        "secret-override-instructions",
        "reviewer",
        "runs/run-abc123/prev",
    ):
        assert forbidden not in rendered


def test_step_request_rejects_mismatched_keys_and_bad_types() -> None:
    with pytest.raises(ValueError, match="attempt"):
        _sample_request(attempt=True)
    with pytest.raises(ValueError, match="attempt"):
        _sample_request(attempt=0)
    with pytest.raises(ValueError, match="idempotency_key"):
        _sample_request(idempotency_key="run-other:build/test-step")
    with pytest.raises(ValueError, match="action_id"):
        _sample_request(action_id="tsk-other/deploy-app/build/test-step")
    with pytest.raises(ValueError, match="action_id"):
        _sample_request(action_id="tsk-xyz789/deploy-app/other/step")

    # Visit suffix on idempotency_key is allowed for future loop support.
    with_visit = _sample_request(idempotency_key="run-abc123:build/test-step:2")
    assert with_visit.idempotency_key == "run-abc123:build/test-step:2"

    # Wrong types raise TypeError.
    with pytest.raises(TypeError, match="block"):
        _sample_request(block=cast(Any, object()))
    with pytest.raises(TypeError, match="agent"):
        _sample_request(agent=cast(Any, object()))
    with pytest.raises(TypeError, match="parameters"):
        _sample_request(parameters=cast(Any, ["not-a-mapping"]))
    with pytest.raises(TypeError, match="parameters"):
        _sample_request(parameters=cast(Any, {1: "bad-key"}))
    with pytest.raises(TypeError, match="parameters"):
        _sample_request(parameters=cast(Any, {"bad": object()}))
    with pytest.raises(TypeError, match="upstream"):
        _sample_request(upstream=cast(Any, ["not-a-mapping"]))
    with pytest.raises(TypeError, match="upstream"):
        _sample_request(upstream=cast(Any, {"prev": "not-an-object-ref"}))

    base = _sample_request()
    with pytest.raises(TypeError, match="run_input"):
        StepRequest(
            run_id=base.run_id,
            task_id=base.task_id,
            project_id=base.project_id,
            node_path=base.node_path,
            idempotency_key=base.idempotency_key,
            action_id=base.action_id,
            attempt=1,
            block=base.block,
            agent=None,
            parameters={},
            run_input=cast(Any, "not-a-ref"),
            upstream={},
            load=_noop_load,
        )
    with pytest.raises(TypeError, match="load"):
        StepRequest(
            run_id=base.run_id,
            task_id=base.task_id,
            project_id=base.project_id,
            node_path=base.node_path,
            idempotency_key=base.idempotency_key,
            action_id=base.action_id,
            attempt=1,
            block=base.block,
            agent=None,
            parameters={},
            run_input=base.run_input,
            upstream={},
            load=cast(Any, "not-callable"),
        )


def test_step_request_rejects_excessive_parameter_nesting() -> None:
    deep: dict[str, Any] = {"a": "leaf"}
    for _ in range(MAX_INPUT_DEPTH + 1):
        deep = {"a": deep}
    with pytest.raises(ValueError, match="nested deeper"):
        _sample_request(parameters=deep)


def test_step_result_invariants_deep_freeze_and_repr_privacy() -> None:
    nested: dict[str, FrozenJsonValue] = {"k": "v"}
    ok = StepResult(
        status="succeeded",
        output={"token": "secret-output", "nested": nested, "arr": [1, 2]},
    )
    nested["k"] = "mutated"
    assert ok.output["token"] == "secret-output"
    assert cast(Mapping[str, Any], ok.output["nested"])["k"] == "v"
    assert ok.output["arr"] == (1, 2)
    assert "secret-output" not in repr(ok)
    with pytest.raises(TypeError):
        cast(Any, ok.output)["x"] = 1
    with pytest.raises(TypeError):
        cast(Any, ok.output["nested"])["k"] = "overwrite"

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

    # Invalid combinations and types are refused.
    with pytest.raises(ValueError):
        StepResult(status=cast(Any, "bogus"))
    with pytest.raises(TypeError, match="output"):
        StepResult(status="succeeded", output=cast(Any, ["not-a-mapping"]))
    with pytest.raises(TypeError, match="error"):
        StepResult(status="failed", error=cast(Any, "not-a-run-error"))
    with pytest.raises(TypeError, match="detail"):
        StepResult(
            status="failed",
            error=RunError(code=RunErrorCode.step_failed),
            detail=cast(Any, 123),
        )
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
    with pytest.raises(ValueError, match="only a run can be killed"):
        StepResult(status="failed", error=RunError(code=RunErrorCode.killed))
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
    with pytest.raises(TypeError, match="timedelta"):
        validate_timeout(cast(Any, 30))
    with pytest.raises(ValueError):
        validate_timeout(timedelta(seconds=-1))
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


def test_registry_refuses_invalid_and_duplicate_declarations() -> None:
    registry = Registry()

    class _NotAnExecutor:
        kinds = frozenset({BlockKind.llm})

    with pytest.raises(TypeError, match="StepExecutor"):
        registry.register(cast(Any, _NotAnExecutor()))

    class _EmptyKindsExecutor:
        kinds: tuple[BlockKind, ...] = ()

        def timeout(
            self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
        ) -> timedelta:
            del block, parameters
            return timedelta(seconds=10)

        async def execute(self, request: StepRequest) -> StepResult:
            del request
            return StepResult(status="succeeded")

        async def release(self, run_id: str) -> None:
            del run_id

    with pytest.raises(ValueError, match="at least one"):
        registry.register(_EmptyKindsExecutor())

    class _SecretRepr:
        def __repr__(self) -> str:
            return "SECRET_KIND_VALUE"

    class _BadKindExecutor(_EmptyKindsExecutor):
        kinds: Any = (_SecretRepr(),)

    with pytest.raises(TypeError) as exc_info:
        registry.register(_BadKindExecutor())
    assert "SECRET_KIND_VALUE" not in str(exc_info.value)

    class _DupKindsExecutor(_EmptyKindsExecutor):
        kinds: tuple[BlockKind, ...] = (BlockKind.llm, BlockKind.llm)

    with pytest.raises(ValueError, match="duplicate"):
        registry.register(_DupKindsExecutor())

    class _SyncExecuteExecutor:
        kinds: tuple[BlockKind, ...] = (BlockKind.llm,)

        def timeout(
            self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
        ) -> timedelta:
            del block, parameters
            return timedelta(seconds=10)

        def execute(self, request: StepRequest) -> StepResult:
            del request
            return StepResult(status="succeeded")

        async def release(self, run_id: str) -> None:
            del run_id

    with pytest.raises(TypeError, match="async"):
        registry.register(cast(Any, _SyncExecuteExecutor()))

    class _SyncReleaseExecutor:
        kinds: tuple[BlockKind, ...] = (BlockKind.llm,)

        def timeout(
            self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
        ) -> timedelta:
            del block, parameters
            return timedelta(seconds=10)

        async def execute(self, request: StepRequest) -> StepResult:
            del request
            return StepResult(status="succeeded")

        def release(self, run_id: str) -> None:
            del run_id

    with pytest.raises(TypeError, match="async"):
        registry.register(cast(Any, _SyncReleaseExecutor()))

    # Atomic rollback on partial conflict.
    class _SingleKindExecutor(_EmptyKindsExecutor):
        def __init__(self, kind: BlockKind) -> None:
            self.kinds = (kind,)

    det_exec = _SingleKindExecutor(BlockKind.deterministic)
    llm_exec = _SingleKindExecutor(BlockKind.llm)
    registry.register(det_exec)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(StandinExecutor())
    assert registry.kinds() == frozenset({BlockKind.deterministic})
    assert registry.for_kind(BlockKind.deterministic) is det_exec

    # Raw string kinds are refused by for_kind, __contains__, and NoExecutor.
    assert "deterministic" not in registry
    with pytest.raises(TypeError, match="unsupported block kind"):
        registry.for_kind(cast(Any, "deterministic"))

    class _FakeKind:
        value = "SECRET_LEAK"

    with pytest.raises(TypeError) as bad_kind_exc:
        registry.for_kind(cast(Any, _FakeKind()))
    assert "SECRET_LEAK" not in str(bad_kind_exc.value)
    with pytest.raises(TypeError) as bad_noexec_exc:
        NoExecutor(cast(Any, _FakeKind()))
    assert "SECRET_LEAK" not in str(bad_noexec_exc.value)

    registry.register(llm_exec)
    assert registry.executors() == (det_exec, llm_exec)

    # Explicit replace=True overwrites.
    standin = StandinExecutor()
    registry.register(standin, replace=True)
    assert registry.for_kind(BlockKind.deterministic) is standin
    assert registry.executors() == (standin,)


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
    assert executor.timeout(block, {"standin": "not-a-dict"}) == timedelta(
        seconds=DEFAULT_TIMEOUT_SECONDS
    )
    assert executor.timeout(block, {"standin": {"seconds": -5}}) == timedelta(
        seconds=DEFAULT_TIMEOUT_SECONDS
    )
    assert executor.timeout(block, {"standin": {"seconds": 10}}) == timedelta(
        seconds=DEFAULT_TIMEOUT_SECONDS
    )
    assert executor.timeout(block, {"standin": {"seconds": 120}}) == timedelta(
        seconds=150
    )
    assert executor.timeout(
        block, {"standin": {"seconds": MAX_TIMEOUT_SECONDS}}
    ) == timedelta(seconds=MAX_TIMEOUT_SECONDS)

    # Missing standin parameter succeeds with empty output.
    empty = await executor.execute(_sample_request(parameters={}))
    assert empty.status == "succeeded"
    assert empty.output == {}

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

    # Failed with default/null error, known code string, structured error, and free-text error.
    failed_default = await executor.execute(
        _sample_request(parameters={"standin": {"status": "failed"}})
    )
    assert failed_default.error == RunError(code=RunErrorCode.step_failed)
    assert failed_default.detail is None

    failed_code = await executor.execute(
        _sample_request(
            parameters={"standin": {"status": "failed", "error": "timed_out"}}
        )
    )
    assert failed_code.error == RunError(code=RunErrorCode.timed_out)
    assert failed_code.detail is None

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

    failed_text = await executor.execute(
        _sample_request(
            parameters={"standin": {"status": "failed", "error": "boom secret"}}
        )
    )
    assert failed_text.status == "failed"
    assert failed_text.error == RunError(code=RunErrorCode.step_failed)
    assert failed_text.detail == "boom secret"

    # Unknown outcome with string, mapping, and missing detail.
    unknown_str = await executor.execute(
        _sample_request(
            parameters={"standin": {"status": "unknown", "error": "lost ack"}}
        )
    )
    assert unknown_str.status == "unknown"
    assert unknown_str.error == RunError(code=RunErrorCode.outcome_unknown)
    assert unknown_str.detail == "lost ack"

    unknown_map = await executor.execute(
        _sample_request(
            parameters={
                "standin": {"status": "unknown", "error": {"detail": "socket reset"}}
            }
        )
    )
    assert unknown_map.detail == "socket reset"

    unknown_none = await executor.execute(
        _sample_request(
            parameters={"standin": {"status": "unknown", "error": {"detail": 99}}}
        )
    )
    assert unknown_none.detail is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "standin_spec",
    [
        "not-an-object",
        {"seconds": True},
        {"seconds": -1},
        {"seconds": MAX_TIMEOUT_SECONDS + 1},
        {"seconds": "10"},
        {"status": "bogus"},
        {"output": ["not-a-dict"]},
        {"status": "unknown", "output": {"leaked": 1}},
        {
            "status": "failed",
            "seconds": 10,
            "output": {"a": 1},
            "error": "outcome_unknown",
        },
        {"status": "failed", "error": 123},
        {"status": "failed", "error": {"code": 42}},
        {
            "status": "failed",
            "seconds": 10,
            "output": {"a": 1},
            "error": {"code": "no_such_code"},
        },
        {"status": "failed", "error": {"code": "outcome_unknown"}},
        {"status": "failed", "error": "killed"},
        {"status": "failed", "error": {"code": "killed"}},
        {"status": "failed", "error": {"exit_code": True}},
        {"status": "failed", "error": {"exit_code": 2**32}},
        {"status": "failed", "error": {"detail": 42}},
    ],
)
async def test_standin_invalid_spec_returns_executor_error(
    standin_spec: FrozenJsonValue,
) -> None:
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)

    executor = StandinExecutor(sleep=fake_sleep)
    res = await executor.execute(_sample_request(parameters={"standin": standin_spec}))
    assert res.status == "failed"
    assert res.error == RunError(code=RunErrorCode.executor_error)
    assert res.detail is not None
    assert res.output == {}
    assert slept == []


def test_json_guard_rejects_non_finite_surrogates_nul_and_huge_ints() -> None:
    bad_values: tuple[Any, ...] = (
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        "a\x00b",
        "bad\ud800surrogate",
    )
    for bad in bad_values:
        with pytest.raises(ValueError):
            _sample_request(parameters={"v": bad})
        with pytest.raises(ValueError):
            StepResult(status="succeeded", output={"v": bad})

    # StandinExecutor.timeout also guards against huge ints and non-finite floats.
    executor = StandinExecutor()
    block = _deterministic_block()
    for bad in (float("inf"), float("nan"), 10**400):
        assert executor.timeout(block, {"standin": {"seconds": bad}}) == timedelta(
            seconds=DEFAULT_TIMEOUT_SECONDS
        )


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

    def __init__(
        self, effects: list[str], gate: EffectGate, *, pre_check_ticks: int = 0
    ) -> None:
        self._effects = effects
        self._seen: set[str] = set()
        self._gate = gate
        self._pre_check_ticks = pre_check_ticks

    def reset(self) -> None:
        self._effects.clear()
        self._seen.clear()

    def timeout(
        self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
    ) -> timedelta:
        del block, parameters
        return timedelta(seconds=30)

    async def execute(self, request: StepRequest) -> StepResult:
        for _ in range(self._pre_check_ticks):
            await asyncio.sleep(0)
        if request.idempotency_key in self._seen:
            return StepResult(status="succeeded", output={"cached": True})
        await self._gate.hold()
        self._effects.append(request.action_id)
        self._seen.add(request.idempotency_key)
        return StepResult(status="succeeded", output={"cached": False})

    async def release(self, run_id: str) -> None:
        del run_id


class _CancelAfterEffectNaiveExecutor:
    """Deliberately flawed executor: acts, yields before recording completion."""

    kinds: frozenset[BlockKind] = frozenset({BlockKind.deterministic})

    def __init__(
        self, effects: list[str], gate: EffectGate, post_gate: EffectGate
    ) -> None:
        self._effects = effects
        self._seen: set[str] = set()
        self._lock = asyncio.Lock()
        self._gate = gate
        self._post_gate = post_gate

    def reset(self) -> None:
        self._effects.clear()
        self._seen.clear()

    def timeout(
        self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
    ) -> timedelta:
        del block, parameters
        return timedelta(seconds=30)

    async def execute(self, request: StepRequest) -> StepResult:
        async with self._lock:
            if request.idempotency_key in self._seen:
                return StepResult(status="succeeded", output={"cached": True})
            await self._gate.hold()
            self._effects.append(request.action_id)
            # Cancelled here before local completion is recorded -> retry duplicates effect.
            await self._post_gate.hold()
            self._seen.add(request.idempotency_key)
            return StepResult(status="succeeded", output={"cached": False})

    async def release(self, run_id: str) -> None:
        del run_id


class _AtomicClaimExecutor:
    """Executor that atomically claims the key and deduplicates at the outside ledger."""

    kinds: frozenset[BlockKind] = frozenset({BlockKind.deterministic})

    def __init__(
        self,
        effects: list[str],
        gate: EffectGate,
        post_gate: EffectGate | None = None,
    ) -> None:
        self._effects = effects
        self._ledger: set[str] = set()
        self._inflight: dict[str, asyncio.Task[StepResult]] = {}
        self._completed: dict[str, StepResult] = {}
        self._gate = gate
        self._post_gate = post_gate

    def reset(self) -> None:
        self._effects.clear()
        self._ledger.clear()
        self._inflight.clear()
        self._completed.clear()

    def timeout(
        self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
    ) -> timedelta:
        del block, parameters
        return timedelta(seconds=30)

    async def _do_work(self, request: StepRequest) -> StepResult:
        await self._gate.hold()
        if request.action_id not in self._ledger:
            self._ledger.add(request.action_id)
            self._effects.append(request.action_id)
        if self._post_gate is not None:
            await self._post_gate.hold()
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
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                self._inflight.pop(key, None)
            raise

    async def release(self, run_id: str) -> None:
        del run_id


@pytest.mark.asyncio
async def test_naive_check_then_act_executor_fails_conformance_case_3() -> None:
    effects: list[str] = []
    gate = EffectGate()
    executor = _NaiveCheckThenActExecutor(effects, gate, pre_check_ticks=5)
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
async def test_cancel_after_effect_naive_executor_fails_conformance_case_2b() -> None:
    effects: list[str] = []
    gate = EffectGate()
    post_gate = EffectGate()
    executor = _CancelAfterEffectNaiveExecutor(effects, gate, post_gate)
    request = _sample_request()

    with pytest.raises(AssertionError, match="case 2b"):
        await check_idempotent(
            executor,
            request,
            lambda: tuple(effects),
            reset=executor.reset,
            gate=gate,
            post_effect_gate=post_gate,
        )


@pytest.mark.asyncio
async def test_in_memory_only_executor_fails_conformance_across_worker_restarts() -> (
    None
):
    class _InMemoryOnlyExecutor:
        kinds: frozenset[BlockKind] = frozenset({BlockKind.deterministic})

        def __init__(self, effects: list[str], gate: EffectGate) -> None:
            self._effects = effects
            self._gate = gate
            self._seen: set[str] = set()
            self._lock = asyncio.Lock()

        def timeout(
            self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
        ) -> timedelta:
            del block, parameters
            return timedelta(seconds=30)

        async def execute(self, request: StepRequest) -> StepResult:
            async with self._lock:
                if request.idempotency_key in self._seen:
                    return StepResult(status="succeeded", output={"cached": True})
                await self._gate.hold()
                self._effects.append(request.action_id)
                self._seen.add(request.idempotency_key)
                return StepResult(status="succeeded", output={"cached": False})

        async def release(self, run_id: str) -> None:
            del run_id

    effects: list[str] = []
    gate = EffectGate()
    request = _sample_request()

    with pytest.raises(AssertionError, match="case 1"):
        await check_idempotent(
            lambda: _InMemoryOnlyExecutor(effects, gate),
            request,
            lambda: tuple(effects),
            reset=effects.clear,
            gate=gate,
        )


@pytest.mark.asyncio
async def test_atomic_claim_executor_passes_all_conformance_cases() -> None:
    effects: list[str] = []
    gate = EffectGate()
    post_gate = EffectGate()
    executor = _AtomicClaimExecutor(effects, gate, post_gate)
    request = _sample_request()

    report = await check_idempotent(
        executor,
        request,
        lambda: tuple(effects),
        reset=executor.reset,
        gate=gate,
        post_effect_gate=post_gate,
    )
    assert report.baseline.status == "succeeded"
    assert report.after_post_effect_cancel is not None
    assert report.after_post_effect_cancel.status == "succeeded"
    assert effects == [request.action_id]


@pytest.mark.asyncio
async def test_check_idempotent_requires_reset_when_gate_is_given() -> None:
    gate = EffectGate()
    executor = StandinExecutor()
    with pytest.raises(ValueError, match="reset is required"):
        await check_idempotent(executor, _sample_request(), lambda: (), gate=gate)


@pytest.mark.asyncio
async def test_check_idempotent_rejects_status_drift_on_retry() -> None:
    class _StatusDriftExecutor:
        kinds: frozenset[BlockKind] = frozenset({BlockKind.deterministic})

        def timeout(
            self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
        ) -> timedelta:
            del block, parameters
            return timedelta(seconds=10)

        async def execute(self, request: StepRequest) -> StepResult:
            if request.attempt == 1:
                return StepResult(status="succeeded", output={})
            return StepResult(
                status="failed", error=RunError(code=RunErrorCode.step_failed)
            )

        async def release(self, run_id: str) -> None:
            del run_id

    with pytest.raises(AssertionError, match="changed status"):
        await check_idempotent(_StatusDriftExecutor(), _sample_request(), lambda: ())


# Guard: every executor registered in default_registry() must have a positive
# unit test that awaits check_idempotent with that executor.

_SKIP_MARKERS = frozenset({"skip", "skipif", "xfail"})


def _is_skipped_test(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for decorator in node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        if _callee_name(target) in _SKIP_MARKERS:
            return True
    return False


def _callee_name(expr: ast.expr) -> str | None:
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    return None


def _is_suppressing_with(node: ast.With | ast.AsyncWith) -> bool:
    return any(
        isinstance(item.context_expr, ast.Call)
        and _callee_name(item.context_expr.func) in ("raises", "suppress")
        for item in node.items
    )


def _is_early_exit(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Return):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        return _callee_name(stmt.value.func) in _SKIP_MARKERS
    return False


def _is_check_idempotent_call(node: ast.Call) -> bool:
    return _callee_name(node.func) == "check_idempotent"


def _conformance_executors_in_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    """Return executor class names passed to a positive ``await check_idempotent``."""
    if _is_skipped_test(fn):
        return set()

    bindings: dict[str, str] = {}
    found: set[str] = set()

    def _visit_stmts(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if _is_early_exit(stmt):
                break
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                if _is_suppressing_with(stmt):
                    continue
                _visit_stmts(stmt.body)
                continue
            if isinstance(stmt, ast.If):
                if isinstance(stmt.test, ast.Constant):
                    if not stmt.test.value:
                        _visit_stmts(stmt.orelse)
                    else:
                        _visit_stmts(stmt.body)
                    continue
                _visit_stmts(stmt.body)
                _visit_stmts(stmt.orelse)
                continue
            if isinstance(stmt, ast.While):
                if isinstance(stmt.test, ast.Constant) and not stmt.test.value:
                    _visit_stmts(stmt.orelse)
                    continue
                _visit_stmts(stmt.body)
                _visit_stmts(stmt.orelse)
                continue
            if isinstance(stmt, (ast.For, ast.AsyncFor)):
                if isinstance(stmt.iter, (ast.Tuple, ast.List)) and not stmt.iter.elts:
                    _visit_stmts(stmt.orelse)
                    continue
                _visit_stmts(stmt.body)
                _visit_stmts(stmt.orelse)
                continue
            if isinstance(stmt, (ast.Try, ast.TryStar)):
                if not stmt.handlers:
                    _visit_stmts(stmt.body)
                    _visit_stmts(stmt.orelse)
                _visit_stmts(stmt.finalbody)
                continue

            # Track simple local assignments: executor = MyExecutor(...)
            if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                cname = _callee_name(stmt.value.func)
                if cname is not None:
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            bindings[target.id] = cname
            elif (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and isinstance(stmt.value, ast.Call)
            ):
                cname = _callee_name(stmt.value.func)
                if cname is not None:
                    bindings[stmt.target.id] = cname

            # Check awaited check_idempotent(...) calls in this statement.
            for child in ast.walk(stmt):
                if not isinstance(child, ast.Await):
                    continue
                call = child.value
                if not isinstance(call, ast.Call) or not _is_check_idempotent_call(
                    call
                ):
                    continue
                arg: ast.expr | None = call.args[0] if call.args else None
                if arg is None:
                    for kw in call.keywords:
                        if kw.arg == "executor":
                            arg = kw.value
                            break
                if arg is None:
                    continue
                if isinstance(arg, ast.Lambda) and isinstance(arg.body, ast.Call):
                    cname = _callee_name(arg.body.func)
                    if cname is not None:
                        found.add(cname)
                elif isinstance(arg, ast.Call):
                    cname = _callee_name(arg.func)
                    if cname is not None:
                        found.add(cname)
                elif isinstance(arg, ast.Name) and arg.id in bindings:
                    found.add(bindings[arg.id])

    _visit_stmts(fn.body)
    return found


def _module_has_skip_pytestmark(tree: ast.Module) -> bool:
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(
            isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets
        ):
            continue
        for child in ast.walk(node.value):
            if (
                _callee_name(child) in _SKIP_MARKERS
                if isinstance(child, ast.expr)
                else False
            ):
                return True
    return False


def _executor_names_tested_with_conformance(tests_dir: Path) -> set[str]:
    """Scan unit test sources for positive tests awaiting ``check_idempotent``."""
    covered: set[str] = set()
    for path in sorted(tests_dir.glob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        if _module_has_skip_pytestmark(tree):
            continue
        for node in tree.body:
            if isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef)
            ) and node.name.startswith("test_"):
                covered.update(_conformance_executors_in_function(node))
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
    covered = _executor_names_tested_with_conformance(_UNIT_TESTS_DIR)
    assert "StandinExecutor" in covered
    assert "_AtomicClaimExecutor" in covered
    # Negative tests inside pytest.raises must NOT count as passing coverage.
    assert "_NaiveCheckThenActExecutor" not in covered
    assert "_CancelAfterEffectNaiveExecutor" not in covered


def test_conformance_guard_rejects_untested_and_bypass_patterns(
    tmp_path: Path,
) -> None:
    class _UncheckedExecutor:
        kinds: frozenset[BlockKind] = frozenset({BlockKind.decision})

        def timeout(
            self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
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

    # Synthetic bypass attempts must all be rejected by the AST scanner.
    (tmp_path / "test_bypasses.py").write_text(
        """import pytest

@pytest.mark.skip(reason='skipped')
async def test_skipped():
    ex = SkippedExec()
    await check_idempotent(ex, req, obs)

async def test_unawaited():
    ex = UnawaitedExec()
    check_idempotent(ex, req, obs)

async def test_mentions_only():
    _ = MentionedExec
    await check_idempotent(RealExec(), req, obs)

async def test_dead_branch():
    if False:
        await check_idempotent(DeadExec(), req, obs)

async def test_raises_only():
    with pytest.raises(AssertionError):
        await check_idempotent(FailingExec(), req, obs)

async def test_suppressed_and_try_except():
    with contextlib.suppress(AssertionError):
        await check_idempotent(SuppressedExec(), req, obs)
    try:
        await check_idempotent(CaughtExec(), req, obs)
    except AssertionError:
        pass

@skip
async def test_bare_skip():
    await check_idempotent(BareSkipExec(), req, obs)

async def test_early_return():
    return
    await check_idempotent(AfterReturnExec(), req, obs)

async def test_runtime_skip():
    pytest.skip('nope')
    await check_idempotent(RuntimeSkipExec(), req, obs)

async def test_dead_loops_and_else():
    while False:
        await check_idempotent(WhileFalseExec(), req, obs)
    for _ in ():
        await check_idempotent(EmptyForExec(), req, obs)
    if True:
        await check_idempotent(lambda: FactoryExec(), req, obs)
    else:
        await check_idempotent(DeadElseExec(), req, obs)
""",
        encoding="utf-8",
    )
    (tmp_path / "test_module_skipped.py").write_text(
        """import pytest

pytestmark = pytest.mark.skip(reason='module skipped')

async def test_skipped_module():
    await check_idempotent(ModuleSkippedExec(), req, obs)
""",
        encoding="utf-8",
    )
    covered = _executor_names_tested_with_conformance(tmp_path)
    assert covered == {"RealExec", "FactoryExec"}

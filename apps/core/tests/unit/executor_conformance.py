"""Conformance check that every ``StepExecutor`` must pass.

An executor's outside effects must be identical to a single execution under:
1. Repeating the same request after it has finished.
2. Cancelling the request partway through (before and, when ``post_effect_gate``
   is provided, after the outside effect), then repeating it.
3. Starting a second attempt while the first is still running and held in the
   middle of its effect (what a stalled worker causes; naive check-then-act
   fails this case).
"""

import asyncio
import contextlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from orchestrator.engine.executors import StepExecutor, StepRequest, StepResult

Observer = Callable[[], Any]
Resetter = Callable[[], None]
ExecutorFactory = Callable[[], StepExecutor]

_GATE_TIMEOUT_SECONDS = 5.0
_OVERLAP_YIELD_TICKS = 20


class EffectGate:
    """Deterministic mid-effect barrier for testing cancel and overlap races.

    An executor (or its fake external backend) calls ``await gate.hold()`` right
    in the middle of performing its outside effect. In pass-through mode
    ``hold()`` returns after yielding once; in armed mode it signals ``entered``
    and blocks until ``unblock()`` is called.
    """

    def __init__(self) -> None:
        self._armed = False
        self._entered = asyncio.Event()
        self._release = asyncio.Event()
        self._release.set()

    def arm(self) -> None:
        """Hold the next caller inside ``hold()`` until ``unblock()`` is called."""
        self._armed = True
        self._entered.clear()
        self._release.clear()

    def pass_through(self) -> None:
        """Let ``hold()`` proceed without blocking."""
        self._armed = False
        self._entered.set()
        self._release.set()

    def unblock(self) -> None:
        """Release any caller currently paused in ``hold()``."""
        self._armed = False
        self._release.set()

    async def wait_entered(self, *, timeout: float = _GATE_TIMEOUT_SECONDS) -> None:
        await asyncio.wait_for(self._entered.wait(), timeout=timeout)

    async def hold(self) -> None:
        if not self._armed:
            await asyncio.sleep(0)
            return
        self._armed = False
        self._entered.set()
        await self._release.wait()


def _with_attempt(request: StepRequest, attempt: int) -> StepRequest:
    return replace(request, attempt=attempt)


def _assert_result_consistent(
    label: str, result: StepResult, baseline: StepResult
) -> None:
    assert isinstance(result, StepResult), (
        f"idempotency {label} did not return a StepResult: {type(result).__name__}"
    )
    assert result.status == baseline.status, (
        f"idempotency {label} changed status: "
        f"expected {baseline.status!r}, got {result.status!r}"
    )
    expected_code = baseline.error.code if baseline.error is not None else None
    actual_code = result.error.code if result.error is not None else None
    assert actual_code == expected_code, (
        f"idempotency {label} changed error code: "
        f"expected {expected_code!r}, got {actual_code!r}"
    )


def _assert_effects_unchanged(
    label: str, observe: Observer, expected_effects: Any
) -> None:
    actual_effects = observe()
    assert actual_effects == expected_effects, (
        f"idempotency {label} changed outside effects: "
        f"expected {expected_effects!r}, got {actual_effects!r}"
    )


async def _wait_for_gate_or_task(
    gate: EffectGate, task: asyncio.Task[StepResult]
) -> None:
    """Wait until ``gate`` is entered, surfacing early task failure immediately."""
    waiter = asyncio.create_task(gate.wait_entered())
    try:
        done, _ = await asyncio.wait(
            {waiter, task}, return_when=asyncio.FIRST_COMPLETED
        )
        if task in done and waiter not in done:
            waiter.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await waiter
            # Re-raise any exception from task; otherwise fail loudly that it exited early.
            task.result()
            raise AssertionError("executor returned without entering EffectGate")
        await waiter
    finally:
        if not waiter.done():
            waiter.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await waiter


async def _run_cancelled_and_retry(
    make_executor: ExecutorFactory,
    request: StepRequest,
    *,
    attempt: int,
    gate: EffectGate | None,
    reset: Resetter | None,
    assert_paused_effects: tuple[Observer, Any] | None = None,
) -> StepResult:
    if reset is not None:
        reset()
    if gate is not None:
        gate.arm()
    cancelled_task = asyncio.create_task(
        make_executor().execute(_with_attempt(request, attempt))
    )
    try:
        if gate is not None:
            await _wait_for_gate_or_task(gate, cancelled_task)
        else:
            await asyncio.sleep(0)
        if assert_paused_effects is not None:
            observe, expected_effects = assert_paused_effects
            actual = observe()
            assert actual == expected_effects, (
                "post_effect_gate paused before the outside effect occurred: "
                f"expected {expected_effects!r}, got {actual!r}"
            )
    finally:
        cancelled_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await cancelled_task
        if gate is not None:
            gate.pass_through()
    return await make_executor().execute(_with_attempt(request, attempt + 1))


@dataclass(frozen=True)
class ConformanceReport:
    """Results observed across the idempotency conformance cases."""

    baseline: StepResult
    repeat: StepResult
    after_cancel: StepResult
    overlap: tuple[StepResult, StepResult]
    after_post_effect_cancel: StepResult | None = None


async def check_idempotent(
    executor: StepExecutor | ExecutorFactory,
    request: StepRequest,
    observe: Observer,
    *,
    reset: Resetter | None = None,
    gate: EffectGate | None = None,
    post_effect_gate: EffectGate | None = None,
) -> ConformanceReport:
    """Verify ``executor`` produces single-run outside effects in every retry case.

    ``executor`` may be a single ``StepExecutor`` instance (for stateless
    executors) or a zero-argument factory returning a fresh ``StepExecutor``
    bound to the same fake external backend. Passing a factory is recommended
    for stateful executors because it simulates worker restarts and two
    independent workers executing overlapping attempts without shared memory.

    ``observe`` returns a value representing the outside effects caused so far
    and is compared with ``==`` against a single baseline run. Every retry and
    overlapping attempt must also return a ``StepResult`` with the same status
    and error code as the baseline.

    Stateful executors must supply ``reset`` (to clear fake external state
    between independent cases so Cases 2 and 3 run on unseen keys) and ``gate``
    (wired into the fake external backend to pause the first attempt mid-effect).
    When ``post_effect_gate`` is also provided, Case 2b pauses and cancels the
    attempt *after* the outside effect has already happened, verifying that the
    retry does not duplicate it. Passing ``gate`` or ``post_effect_gate``
    without ``reset`` raises ``ValueError``.
    """
    if (gate is not None or post_effect_gate is not None) and reset is None:
        raise ValueError(
            "reset is required when gate or post_effect_gate is provided "
            "so cancel and overlap cases run against unseen state"
        )

    make_executor: ExecutorFactory = (
        executor if callable(executor) else (lambda: executor)
    )

    if gate is not None:
        gate.pass_through()
    if post_effect_gate is not None:
        post_effect_gate.pass_through()
    if reset is not None:
        reset()

    # Baseline: one clean execution.
    baseline = await make_executor().execute(_with_attempt(request, 1))
    assert isinstance(baseline, StepResult), (
        f"baseline did not return a StepResult: {type(baseline).__name__}"
    )
    expected_effects = observe()

    # Case 1: the same request again after it finished.
    repeat_result = await make_executor().execute(_with_attempt(request, 2))
    _assert_result_consistent("case 1 (repeat after finish)", repeat_result, baseline)
    _assert_effects_unchanged("case 1 (repeat after finish)", observe, expected_effects)

    # Case 2: the request cancelled partway through, then repeated.
    cancel_attempt = 1 if reset is not None else 3
    after_cancel_result = await _run_cancelled_and_retry(
        make_executor,
        request,
        attempt=cancel_attempt,
        gate=gate,
        reset=reset,
    )
    _assert_result_consistent(
        "case 2 (cancelled partway then repeated)", after_cancel_result, baseline
    )
    _assert_effects_unchanged(
        "case 2 (cancelled partway then repeated)", observe, expected_effects
    )

    # Case 2b (optional): cancelled *after* the outside effect happened, then repeated.
    after_post_effect_cancel_result: StepResult | None = None
    if post_effect_gate is not None:
        after_post_effect_cancel_result = await _run_cancelled_and_retry(
            make_executor,
            request,
            attempt=1,
            gate=post_effect_gate,
            reset=reset,
            assert_paused_effects=(observe, expected_effects),
        )
        _assert_result_consistent(
            "case 2b (cancelled after effect then repeated)",
            after_post_effect_cancel_result,
            baseline,
        )
        _assert_effects_unchanged(
            "case 2b (cancelled after effect then repeated)",
            observe,
            expected_effects,
        )

    # Case 3: a second attempt starts while the first is still running and held
    # in the middle of its effect.
    if reset is not None:
        reset()
    overlap_attempt = 1 if reset is not None else 5
    if gate is not None:
        gate.arm()
    first = asyncio.create_task(
        make_executor().execute(_with_attempt(request, overlap_attempt))
    )
    second: asyncio.Task[StepResult] | None = None
    try:
        if gate is not None:
            await _wait_for_gate_or_task(gate, first)
        else:
            await asyncio.sleep(0)
        second = asyncio.create_task(
            make_executor().execute(_with_attempt(request, overlap_attempt + 1))
        )
        # Yield enough event-loop turns for the second attempt to reach its
        # deduplication check or effect while the first attempt is still held.
        for _ in range(_OVERLAP_YIELD_TICKS):
            if second.done():
                break
            await asyncio.sleep(0)
        if gate is not None:
            assert not first.done(), (
                "idempotency case 3 did not hold the first attempt while the second started"
            )
            gate.unblock()
        first_result, second_result = await asyncio.gather(first, second)
    finally:
        if gate is not None:
            gate.pass_through()
        for pending in (first, second):
            if pending is not None and not pending.done():
                pending.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await pending

    _assert_result_consistent("case 3 (overlapping attempt 1)", first_result, baseline)
    _assert_result_consistent("case 3 (overlapping attempt 2)", second_result, baseline)
    _assert_effects_unchanged(
        "case 3 (overlapping concurrent attempts)", observe, expected_effects
    )

    # release(run_id) must be safe to call more than once.
    release_exec = make_executor()
    await release_exec.release(request.run_id)
    await release_exec.release(request.run_id)

    return ConformanceReport(
        baseline=baseline,
        repeat=repeat_result,
        after_cancel=after_cancel_result,
        overlap=(first_result, second_result),
        after_post_effect_cancel=after_post_effect_cancel_result,
    )

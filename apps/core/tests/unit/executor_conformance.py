"""Conformance check that every ``StepExecutor`` must pass.

An executor's outside effects must be identical to a single execution under:
1. Repeating the same request after it has finished.
2. Cancelling the request partway through, then repeating it.
3. Starting a second attempt while the first is still running and held in the
   middle of its effect (what a stalled worker causes; naive check-then-act
   fails this case).
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any

from orchestrator.engine.executors import StepExecutor, StepRequest, StepResult

Observer = Callable[[], Any]
Resetter = Callable[[], None]

_GATE_TIMEOUT_SECONDS = 5.0


class EffectGate:
    """Deterministic mid-effect barrier for testing cancel and overlap races.

    An executor (or its fake external backend) calls ``await gate.hold()`` right
    in the middle of performing its outside effect. In pass-through mode
    ``hold()`` returns after yielding once; in armed mode it signals ``entered``
    and blocks until ``release`` is set.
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


@dataclass(frozen=True)
class ConformanceReport:
    """Results observed across the three idempotency cases."""

    baseline: StepResult
    repeat: StepResult
    after_cancel: StepResult
    overlap: tuple[StepResult, StepResult]


async def check_idempotent(
    executor: StepExecutor,
    request: StepRequest,
    observe: Observer,
    *,
    reset: Resetter | None = None,
    gate: EffectGate | None = None,
) -> ConformanceReport:
    """Verify ``executor`` produces single-run outside effects in all three cases.

    Parameters
    ----------
    executor:
        The ``StepExecutor`` under test.
    request:
        A representative ``StepRequest`` (its ``attempt`` is varied across retries).
    observe:
        Zero-argument callable returning a value representing the outside effects
        caused so far. Compared with ``==`` against a single baseline run.
    reset:
        Optional callback that resets fake external state between independent
        cases so Case 2 and Case 3 exercise an unseen ``idempotency_key`` /
        ``action_id`` rather than hitting Case 1's completed state.
    gate:
        Optional ``EffectGate`` wired into the fake external backend to pause the
        first attempt deterministically in the middle of its effect.
    """
    if gate is not None:
        gate.pass_through()
    if reset is not None:
        reset()

    # Baseline: one clean execution.
    baseline = await executor.execute(_with_attempt(request, 1))
    expected_effects = observe()

    # Case 1: the same request again after it finished.
    repeat_result = await executor.execute(_with_attempt(request, 2))
    repeat_effects = observe()
    assert repeat_effects == expected_effects, (
        "idempotency case 1 (repeat after finish) changed outside effects: "
        f"expected {expected_effects!r}, got {repeat_effects!r}"
    )

    # Case 2: the request cancelled partway, then repeated.
    if reset is not None:
        reset()
    cancel_attempt = 1 if reset is not None else 3
    if gate is not None:
        gate.arm()
    cancelled_task = asyncio.create_task(
        executor.execute(_with_attempt(request, cancel_attempt))
    )
    if gate is not None:
        await gate.wait_entered()
    else:
        await asyncio.sleep(0)
    cancelled_task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await cancelled_task
    if gate is not None:
        gate.pass_through()

    after_cancel_result = await executor.execute(
        _with_attempt(request, cancel_attempt + 1)
    )
    after_cancel_effects = observe()
    assert after_cancel_effects == expected_effects, (
        "idempotency case 2 (cancelled partway then repeated) changed outside effects: "
        f"expected {expected_effects!r}, got {after_cancel_effects!r}"
    )

    # Case 3: a second attempt starts while the first is still running and held
    # in the middle of its effect.
    if reset is not None:
        reset()
    overlap_attempt = 1 if reset is not None else 5
    if gate is not None:
        gate.arm()
    first = asyncio.create_task(
        executor.execute(_with_attempt(request, overlap_attempt))
    )
    if gate is not None:
        await gate.wait_entered()
    else:
        await asyncio.sleep(0)
    second = asyncio.create_task(
        executor.execute(_with_attempt(request, overlap_attempt + 1))
    )
    # Yield so the second attempt reaches its check/effect while the first is held.
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    if gate is not None:
        gate.unblock()
    first_result, second_result = await asyncio.gather(first, second)
    overlap_effects = observe()
    assert overlap_effects == expected_effects, (
        "idempotency case 3 (overlapping concurrent attempts) changed outside effects: "
        f"expected {expected_effects!r}, got {overlap_effects!r}"
    )

    # release(run_id) must be safe to call more than once.
    await executor.release(request.run_id)
    await executor.release(request.run_id)

    return ConformanceReport(
        baseline=baseline,
        repeat=repeat_result,
        after_cancel=after_cancel_result,
        overlap=(first_result, second_result),
    )

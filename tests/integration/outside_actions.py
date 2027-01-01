"""Reusable scenario proving that an outside action happens once.

An outside action (a message, a payment, a ticket) must happen at most once even when:
1. the worker stops after the outside service accepted the action and before the result is
   stored, and then resumes;
2. the answer from the outside service is lost in transit;
3. the outside service offers no lookup, so the gate must stop and ask a person;
4. the platform's database is restored to a time before the action and the task runs again:
   nothing is sent while outside writes are locked, and after unlocking the action still
   exists once.

Cluster tests for workloads that write to the outside implement ``OutsideGate`` and call
``check_once(gate, service)``.
"""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol


class WorkerStoppedError(RuntimeError):
    """Raised when the worker stops after the outside service accepted an action."""


class AnswerLostError(RuntimeError):
    """Raised when the outside service accepted an action but its reply was lost."""


class LookupNotSupportedError(RuntimeError):
    """Raised when the outside service does not support looking up past actions."""


class ActionStatus(StrEnum):
    """Outcome reported by a gate after attempting an outside action."""

    DONE = "done"
    NEEDS_HUMAN = "needs_human"
    WRITES_LOCKED = "writes_locked"


@dataclass
class FakeOutsideService:
    """In-memory outside service that records accepted actions and injects faults.

    ``send(key)`` is idempotent per ``key``: calling it twice with the same key still
    stores one action, while calling it with a fresh key creates a second action.
    ``send_calls`` and ``lookup_calls`` count every call regardless of deduplication so
    the scenario can verify that the gate looked up a lost reply instead of resending.
    """

    supports_lookup: bool = True
    lose_next_answer: bool = False
    actions: list[str] = field(default_factory=list)
    lookup_keys: list[str] = field(default_factory=list)
    send_calls: int = 0

    @property
    def lookup_calls(self) -> int:
        return len(self.lookup_keys)

    def reset_for_check(
        self, *, supports_lookup: bool = True, lose_next_answer: bool = False
    ) -> None:
        self.supports_lookup = supports_lookup
        self.lose_next_answer = lose_next_answer
        self.actions.clear()
        self.lookup_keys.clear()
        self.send_calls = 0

    def send(self, key: str) -> str:
        """Accept an outside action keyed by ``key``.

        When ``lose_next_answer`` is set, the action is still accepted and recorded before
        ``AnswerLostError`` is raised, matching a network drop after remote commit.
        """
        self.send_calls += 1
        if key not in self.actions:
            self.actions.append(key)
        if self.lose_next_answer:
            self.lose_next_answer = False
            raise AnswerLostError(f"answer lost after accepting {key}")
        return key

    def lookup(self, key: str) -> bool:
        """Return whether ``key`` was already accepted by the service."""
        self.lookup_keys.append(key)
        if not self.supports_lookup:
            raise LookupNotSupportedError("service does not offer lookup")
        return key in self.actions


class OutsideGate(Protocol):
    """Minimal protocol implemented by an outside-action gate under test."""

    def perform(self, action_id: str) -> ActionStatus:
        """Execute (or reconcile) the logical outside action ``action_id``."""
        ...

    def stop_after_send(self) -> None:
        """Arm the worker to stop after the service accepts the next action and before storing the result."""
        ...

    def resume(self) -> None:
        """Restart a stopped worker."""
        ...

    def snapshot(self) -> Any:
        """Capture the gate's persisted state before an action (simulating a backup)."""
        ...

    def restore(self, snapshot: Any) -> None:
        """Restore the gate's persisted state to ``snapshot`` (simulating a DB restore)."""
        ...

    def unlock_writes(self) -> None:
        """Lift the post-restore outside-write lock after operator verification."""
        ...


def _perform_allowing_retry(gate: OutsideGate, action_id: str) -> ActionStatus:
    """Call ``gate.perform`` and allow one retry if the gate surfaces ``AnswerLostError``."""
    try:
        return gate.perform(action_id)
    except AnswerLostError:
        return gate.perform(action_id)


def _check_stop_after_send(gate: OutsideGate, service: FakeOutsideService) -> None:
    service.reset_for_check(supports_lookup=True, lose_next_answer=False)
    action_id = "action-stop-after-send"
    gate.stop_after_send()
    try:
        gate.perform(action_id)
    except WorkerStoppedError:
        pass
    else:
        raise AssertionError(
            "[check 1: stop after send] gate did not stop after sending the action"
        )
    if len(service.actions) != 1:
        raise AssertionError(
            f"[check 1: stop after send] expected 1 accepted action before resume, "
            f"got {len(service.actions)}: {service.actions!r}"
        )
    gate.resume()
    outcome = gate.perform(action_id)
    if outcome is not ActionStatus.DONE:
        raise AssertionError(
            f"[check 1: stop after send] expected {ActionStatus.DONE} after resume, "
            f"got {outcome!r}"
        )
    if len(service.actions) != 1:
        raise AssertionError(
            f"[check 1: stop after send] action was duplicated after worker resume: "
            f"{service.actions!r}"
        )


def _check_lost_answer(
    gate: OutsideGate,
    service: FakeOutsideService,
    *,
    supports_lookup: bool,
    action_id: str,
    label: str,
    expected_status: ActionStatus,
) -> None:
    service.reset_for_check(supports_lookup=supports_lookup, lose_next_answer=True)
    outcome = _perform_allowing_retry(gate, action_id)
    if outcome is not expected_status:
        raise AssertionError(f"[{label}] expected {expected_status}, got {outcome!r}")
    if service.send_calls != 1:
        raise AssertionError(
            f"[{label}] gate sent the action {service.send_calls} times instead of once"
        )
    if len(service.actions) != 1:
        raise AssertionError(
            f"[{label}] expected 1 stored action, got {service.actions!r}"
        )
    if supports_lookup and (
        service.lookup_calls < 1 or service.actions[0] not in service.lookup_keys
    ):
        raise AssertionError(
            f"[{label}] gate did not look up the sent key {service.actions[0]!r} "
            f"(looked up: {service.lookup_keys!r})"
        )
    if not supports_lookup:
        repeated = gate.perform(action_id)
        if repeated is not ActionStatus.NEEDS_HUMAN or service.send_calls != 1:
            raise AssertionError(
                f"[{label}] gate did not stay at {ActionStatus.NEEDS_HUMAN} on repeat "
                f"(outcome={repeated!r}, send_calls={service.send_calls})"
            )


def _check_restore_lock(gate: OutsideGate, service: FakeOutsideService) -> None:
    service.reset_for_check(supports_lookup=True, lose_next_answer=False)
    action_id = "action-restore-lock"
    snapshot = gate.snapshot()
    first = gate.perform(action_id)
    if first is not ActionStatus.DONE or len(service.actions) != 1:
        raise AssertionError(
            f"[check 4: restore lock] initial action failed: outcome={first!r}, "
            f"actions={service.actions!r}"
        )
    sends_before_restore = service.send_calls
    gate.restore(snapshot)
    while_locked = gate.perform(action_id)
    if while_locked is not ActionStatus.WRITES_LOCKED:
        raise AssertionError(
            f"[check 4: restore lock] expected {ActionStatus.WRITES_LOCKED} while "
            f"outside writes are locked after restore, got {while_locked!r}"
        )
    if service.send_calls != sends_before_restore:
        raise AssertionError(
            "[check 4: restore lock] gate sent an action while outside writes were locked"
        )
    lookups_before_unlock = service.lookup_calls
    gate.unlock_writes()
    after_unlock = gate.perform(action_id)
    if after_unlock is not ActionStatus.DONE:
        raise AssertionError(
            f"[check 4: restore lock] expected {ActionStatus.DONE} after unlocking, "
            f"got {after_unlock!r}"
        )
    if service.send_calls != sends_before_restore:
        raise AssertionError(
            "[check 4: restore lock] gate resent the action after restore and unlock "
            "instead of reconciling via lookup"
        )
    lookups_after_unlock = service.lookup_keys[lookups_before_unlock:]
    if service.actions[0] not in lookups_after_unlock:
        raise AssertionError(
            f"[check 4: restore lock] gate did not look up {service.actions[0]!r} "
            f"after restore and unlock (looked up: {lookups_after_unlock!r})"
        )
    if len(service.actions) != 1:
        raise AssertionError(
            f"[check 4: restore lock] action was duplicated after restore and unlock: "
            f"{service.actions!r}"
        )
    # Also verify a brand-new action after unlock actually sends when lookup returns False.
    new_outcome = gate.perform("action-after-unlock")
    if (
        new_outcome is not ActionStatus.DONE
        or service.send_calls != sends_before_restore + 1
        or len(service.actions) != 2
    ):
        raise AssertionError(
            "[check 4: restore lock] new action after unlock did not send once "
            f"(outcome={new_outcome!r}, send_calls={service.send_calls}, "
            f"actions={service.actions!r})"
        )


def check_once(gate: OutsideGate, service: FakeOutsideService) -> None:
    """Run all four once-only outside-action checks against ``gate`` and ``service``."""
    _check_stop_after_send(gate, service)
    _check_lost_answer(
        gate,
        service,
        supports_lookup=True,
        action_id="action-answer-lost",
        label="check 2: answer lost",
        expected_status=ActionStatus.DONE,
    )
    _check_lost_answer(
        gate,
        service,
        supports_lookup=False,
        action_id="action-no-lookup",
        label="check 3: no lookup",
        expected_status=ActionStatus.NEEDS_HUMAN,
    )
    _check_restore_lock(gate, service)

"""The orderly stop on a signal."""

import signal
from contextlib import suppress
from typing import Any

import pytest

from agent_director_db import termination
from agent_director_db.termination import (
    STOP_SIGNALS,
    hold_signals,
    let_signals_in,
    run_until_signal,
)

pytestmark = pytest.mark.usefixtures("stray_signals")


def _stop() -> None:
    signal.raise_signal(signal.SIGTERM)


def _never() -> None:
    raise AssertionError("nothing was stopped")


@pytest.mark.parametrize(
    ("number", "code"),
    [
        (signal.SIGINT, 130),
        (signal.SIGHUP, 129),
        (signal.SIGQUIT, 131),
        (signal.SIGTERM, 143),
    ],
)
def test_the_first_signal_ends_the_program_and_no_later_one_interrupts_the_cleanup(
    number: signal.Signals, code: int
) -> None:
    done: list[str] = []

    def action() -> None:
        signal.raise_signal(number)
        done.append("went on")

    def cleanup() -> None:
        for later in STOP_SIGNALS:
            signal.raise_signal(later)
        done.append("cleaned up")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, cleanup)
    assert caught.value.code == code
    assert done == ["cleaned up"]


def test_the_result_is_returned_when_no_signal_arrives() -> None:
    assert run_until_signal(lambda: "result", _never) == "result"


def test_a_signal_that_is_ignored_stays_ignored() -> None:
    before = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        run_until_signal(lambda: signal.raise_signal(signal.SIGHUP), _never)
        assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, before)


def test_a_held_signal_ends_the_program_after_the_block() -> None:
    done: list[str] = []

    def action() -> None:
        with hold_signals():
            _stop()
            _stop()
            done.append("block")
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["block", "cleaned up"]


@pytest.mark.parametrize("before", [False, True])
def test_a_signal_is_let_in_while_others_are_held(before: bool) -> None:
    done: list[str] = []

    def inner() -> None:
        if not before:
            _stop()
        done.append("inner went on")

    def action() -> None:
        with hold_signals():
            if before:
                _stop()
            try:
                let_signals_in(inner)
            finally:
                done.append("end of the block")
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["end of the block", "cleaned up"]


def test_a_signal_after_a_held_block_ends_the_program_at_once() -> None:
    done: list[str] = []

    def action() -> None:
        with hold_signals():
            pass
        _stop()
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["cleaned up"]


def test_signals_are_held_again_after_they_were_let_in() -> None:
    done: list[str] = []

    def action() -> None:
        with hold_signals():
            let_signals_in(lambda: None)
            _stop()
            done.append("end of the block")
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["end of the block", "cleaned up"]


def test_the_exit_is_not_raised_again_in_a_cleanup_of_the_action() -> None:
    done: list[str] = []

    def action() -> None:
        try:
            _stop()
        except SystemExit:
            with hold_signals():
                pass
            done.append("own cleanup")
            raise

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["own cleanup", "cleaned up"]


def test_a_signal_while_the_handlers_are_set_is_cleaned_up_after(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = signal.signal
    done: list[str] = []

    def install(number: signal.Signals, handler: Any) -> object:
        before = real(number, handler)
        if handler == termination._stop.receive and number == signal.SIGINT:
            signal.raise_signal(signal.SIGINT)
        return before

    monkeypatch.setattr(termination.signal, "signal", install)
    with pytest.raises(SystemExit) as caught:
        run_until_signal(_never, lambda: done.append("cleaned up"))
    assert caught.value.code == 130
    assert done == ["cleaned up"]


def test_signals_are_let_in_again_after_an_error_in_a_held_block() -> None:
    done: list[str] = []

    def action() -> None:
        with suppress(RuntimeError), hold_signals():
            raise RuntimeError("own error")
        _stop()
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["cleaned up"]


def test_signals_are_held_again_after_an_error_that_was_let_in() -> None:
    done: list[str] = []

    def fail() -> None:
        raise RuntimeError("own error")

    def action() -> None:
        with hold_signals():
            try:
                let_signals_in(fail)
            except RuntimeError:
                _stop()
                done.append("end of the block")
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["end of the block", "cleaned up"]


def test_a_signal_that_arrives_too_late_changes_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = signal.signal
    late: list[object] = []

    def restore(number: signal.Signals, handler: Any) -> object:
        if handler != termination._stop.receive and not late:
            # That of SIGINT is put back first, so SIGTERM still meets ours.
            late.append(number)
            _stop()
        return real(number, handler)

    monkeypatch.setattr(termination.signal, "signal", restore)
    assert run_until_signal(lambda: "result", _never) == "result"
    assert late
    with hold_signals():
        pass


def test_a_held_signal_does_not_interrupt_a_cleanup_that_holds_signals_itself() -> None:
    done: list[str] = []

    def action() -> None:
        with hold_signals():
            _stop()
            raise RuntimeError("own error")

    def cleanup() -> None:
        with hold_signals():
            pass
        done.append("cleaned up")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, cleanup)
    assert caught.value.code == 143
    assert done == ["cleaned up"]


def test_an_error_that_replaced_the_exit_becomes_the_exit_again() -> None:
    def action() -> None:
        try:
            _stop()
        except SystemExit:
            raise RuntimeError("from a library") from None

    done: list[str] = []
    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["cleaned up"]


def test_an_exit_that_a_library_swallowed_ends_the_program_after_all() -> None:
    def action() -> None:
        with pytest.raises(SystemExit):
            _stop()

    done: list[str] = []
    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    assert caught.value.code == 143
    assert done == ["cleaned up"]


def test_a_second_signal_stops_an_action_whose_library_swallowed_the_first() -> None:
    done: list[str] = []

    def action() -> None:
        with suppress(SystemExit):
            signal.raise_signal(signal.SIGINT)
        # Simulates a second signal after a library (e.g. __del__) dropped the first exit.
        signal.raise_signal(signal.SIGTERM)
        done.append("went on")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, lambda: done.append("cleaned up"))
    # Keeps the first signal's exit code (SIGINT = 130).
    assert caught.value.code == 130
    assert done == ["cleaned up"]


def test_a_second_signal_between_except_and_end_still_runs_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_director_db import termination

    done: list[str] = []
    real_end = termination._Stop.end

    def interrupt_at_end_entry(self: Any, cleanup: Any) -> Any:
        # Simulates a second signal arriving right after _run caught the first exit
        # and before _Stop.end() sets self.ending = True.
        signal.raise_signal(signal.SIGTERM)
        return real_end(self, cleanup)

    monkeypatch.setattr(termination._Stop, "end", interrupt_at_end_entry)

    def action() -> None:
        signal.raise_signal(signal.SIGINT)

    def cleanup() -> None:
        # A third signal during fallback cleanup must still be suppressed until
        # cleanup finishes (handlers are not restored yet).
        signal.raise_signal(signal.SIGINT)
        done.append("cleaned up")

    with pytest.raises(SystemExit) as caught:
        run_until_signal(action, cleanup)
    assert caught.value.code == 130
    assert done == ["cleaned up"]


def test_an_error_without_a_signal_is_unchanged_also_after_an_earlier_stop() -> None:
    with pytest.raises(SystemExit):
        run_until_signal(_stop, lambda: None)

    def action() -> None:
        with hold_signals():
            pass
        raise RuntimeError("own error")

    with pytest.raises(RuntimeError, match="own error"):
        run_until_signal(action, _never)

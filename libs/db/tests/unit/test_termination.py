"""The orderly stop on a signal."""

import signal

import pytest

from agent_director_db.termination import (
    STOP_SIGNALS,
    exit_on_signal,
    hold_signals,
)

pytestmark = pytest.mark.usefixtures("stray_signals")


def _stop() -> None:
    signal.raise_signal(signal.SIGTERM)


@pytest.mark.parametrize(
    ("number", "code"),
    [(signal.SIGINT, 130), (signal.SIGHUP, 129), (signal.SIGTERM, 143)],
)
def test_the_first_signal_ends_the_program_and_no_later_one_interrupts_the_cleanup(
    number: signal.Signals, code: int
) -> None:
    done: list[str] = []
    with pytest.raises(SystemExit) as caught, exit_on_signal():
        try:
            signal.raise_signal(number)
            done.append("went on")
        finally:
            for later in STOP_SIGNALS:
                signal.raise_signal(later)
            done.append("cleaned up")
    assert caught.value.code == code
    assert done == ["cleaned up"]


def test_a_signal_that_is_ignored_stays_ignored() -> None:
    before = signal.signal(signal.SIGHUP, signal.SIG_IGN)
    try:
        with exit_on_signal():
            signal.raise_signal(signal.SIGHUP)
        assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN
    finally:
        signal.signal(signal.SIGHUP, before)


def test_a_held_signal_ends_the_program_after_the_block() -> None:
    done: list[str] = []
    with pytest.raises(SystemExit) as caught, exit_on_signal():
        with hold_signals():
            _stop()
            _stop()
            done.append("block")
        done.append("went on")
    assert caught.value.code == 143
    assert done == ["block"]


def test_a_cleanup_after_the_signal_is_not_ended_by_it_again() -> None:
    done: list[str] = []
    with pytest.raises(SystemExit), exit_on_signal():
        try:
            _stop()
        finally:
            with hold_signals():
                done.append("first")
            with hold_signals():
                done.append("second")
    assert done == ["first", "second"]


def test_an_error_that_replaced_the_exit_becomes_the_exit_again() -> None:
    with pytest.raises(SystemExit) as caught, exit_on_signal():
        try:
            _stop()
        except SystemExit:
            raise RuntimeError("from a library") from None
    assert caught.value.code == 143


def test_an_error_without_a_signal_is_unchanged_also_after_an_earlier_stop() -> None:
    with pytest.raises(SystemExit), exit_on_signal():
        _stop()
    with pytest.raises(RuntimeError, match="own error"), exit_on_signal():
        with hold_signals():
            pass
        raise RuntimeError("own error")

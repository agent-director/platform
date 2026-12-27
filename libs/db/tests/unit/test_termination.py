"""The orderly stop on SIGTERM."""

import signal
from collections.abc import Generator

import pytest

from agent_director_db.termination import exit_on_sigterm, hold_sigterm


@pytest.fixture(autouse=True)
def _survive_a_stray_signal() -> Generator[None]:
    """A broken handler fails the test here, and does not end the test process."""

    def stray(_signal: int, _frame: object) -> None:
        raise AssertionError("the signal reached the handler of the test")

    before = signal.signal(signal.SIGTERM, stray)
    try:
        yield
        assert signal.getsignal(signal.SIGTERM) is stray
    finally:
        signal.signal(signal.SIGTERM, before)


def _stop() -> None:
    signal.raise_signal(signal.SIGTERM)


def test_the_first_signal_exits_143_and_later_ones_do_not_interrupt_the_cleanup() -> (
    None
):
    done: list[str] = []
    with pytest.raises(SystemExit) as caught, exit_on_sigterm():
        try:
            _stop()
            done.append("went on")
        finally:
            _stop()
            done.append("cleaned up")
    assert caught.value.code == 143
    assert done == ["cleaned up"]


def test_a_held_signal_ends_the_program_after_the_block() -> None:
    done: list[str] = []
    with pytest.raises(SystemExit) as caught, exit_on_sigterm():
        with hold_sigterm():
            _stop()
            _stop()
            done.append("block")
        done.append("went on")
    assert caught.value.code == 143
    assert done == ["block"]


def test_a_cleanup_after_the_signal_is_not_ended_by_it_again() -> None:
    done: list[str] = []
    with pytest.raises(SystemExit), exit_on_sigterm():
        try:
            _stop()
        finally:
            with hold_sigterm():
                done.append("first")
            with hold_sigterm():
                done.append("second")
    assert done == ["first", "second"]


def test_an_error_that_replaced_the_exit_becomes_the_exit_again() -> None:
    with pytest.raises(SystemExit) as caught, exit_on_sigterm():
        try:
            _stop()
        except SystemExit:
            raise RuntimeError("from a library") from None
    assert caught.value.code == 143


def test_an_error_without_a_signal_is_unchanged_also_after_an_earlier_stop() -> None:
    with pytest.raises(SystemExit), exit_on_sigterm():
        _stop()
    with pytest.raises(RuntimeError, match="own error"), exit_on_sigterm():
        with hold_sigterm():
            pass
        raise RuntimeError("own error")

"""How a program ends: its termination message, and an orderly stop on a signal.

Importable without the ops extra.
"""

import signal
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn, TypeVar

TERMINATION_LOG = Path("/dev/termination-log")
# Ctrl-C, a closed terminal, Ctrl-\, and the kubelet or ``kill``.
STOP_SIGNALS = (signal.SIGINT, signal.SIGHUP, signal.SIGQUIT, signal.SIGTERM)

_T = TypeVar("_T")


def write_termination_message(line: str, path: Path = TERMINATION_LOG) -> None:
    """Append ``line`` to the termination message file.

    ``kubectl describe`` shows the message after the container exits, so a line
    written here survives a failure later in the same container. A path that
    cannot be written (outside a pod, a read-only mount) is ignored.
    """
    try:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(line if line.endswith("\n") else f"{line}\n")
    except OSError:
        return


@dataclass
class _Stop:
    """The first signal that arrived. Its exit code is kept for the whole stop.

    ``raise_pending`` raises at most once, so a ``hold_signals`` block inside an
    action's own cleanup does not re-raise. A later signal still raises until
    ``end`` starts the final cleanup, in case a library (such as a ``__del__``)
    swallowed the first exit.
    """

    received: int | None = None
    raised: bool = False
    held: bool = False
    ending: bool = False
    cleaned: bool = False

    def receive(self, number: int, _frame: object) -> None:
        if self.received is None:
            self.received = number
        if not self.held and not self.ending:
            self.raised = True
            raise SystemExit(128 + self.received)

    def raise_pending(self) -> None:
        if self.received is not None and not self.raised:
            self.raised = True
            raise SystemExit(128 + self.received)

    def end(self, cleanup: Callable[[], object]) -> NoReturn:
        assert self.received is not None
        self.ending = True
        self.held = True
        self.raised = True
        if not self.cleaned:
            self.cleaned = True
            cleanup()
        raise SystemExit(128 + self.received)


# One for the process, as the handlers are.
_stop = _Stop()


def _run(action: Callable[[], _T], cleanup: Callable[[], object]) -> _T:
    try:
        for number in STOP_SIGNALS:
            if signal.getsignal(number) is not signal.SIG_IGN:
                signal.signal(number, _stop.receive)
        result = action()
        # From here on a signal is only noted, so none is raised after the check.
        _stop.held = True
    except BaseException:
        # A library may have turned the exit into an error of its own.
        if _stop.received is None:
            raise
        _stop.end(cleanup)
    if _stop.received is not None:
        _stop.end(cleanup)
    return result


def run_until_signal(action: Callable[[], _T], cleanup: Callable[[], object]) -> _T:
    """Run ``action``, and end it with ``SystemExit(128 + number)`` on a stop signal.

    ``cleanup`` then runs, wherever the signal arrived, and no later signal
    interrupts it. ``action`` cleans up after its own errors. A signal that the process
    already ignores, as under ``nohup``, stays ignored. For the main thread only, and
    not to be nested.
    """
    _stop.received, _stop.raised, _stop.held, _stop.ending, _stop.cleaned = (
        None,
        False,
        False,
        False,
        False,
    )
    previous = {number: signal.getsignal(number) for number in STOP_SIGNALS}
    completed = False
    try:
        try:
            result = _run(action, cleanup)
            completed = True
            return result
        finally:
            # A signal that is raised before this line still meets the outer block.
            _stop.ending = True
            _stop.held = True
            _stop.raised = True
            if not completed and _stop.received is not None and not _stop.cleaned:
                _stop.cleaned = True
                cleanup()
                raise SystemExit(128 + _stop.received)
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
        # One that arrived too late must not end a later ``hold_signals`` block.
        _stop.received = None


@contextmanager
def hold_signals() -> Generator[None]:
    """Inside ``run_until_signal``, let the block finish before a signal ends it.

    Without ``run_until_signal`` it changes nothing. Not to be nested either.

    A signal mask would not do: it covers one thread, and the handler runs in the
    main thread whichever thread the signal reached.
    """
    _stop.held = True
    try:
        yield
    finally:
        _stop.held = False
    _stop.raise_pending()


def let_signals_in(action: Callable[[], _T]) -> _T:
    """Inside ``hold_signals``, run ``action`` so that a signal ends it at once."""
    _stop.held = False
    try:
        _stop.raise_pending()
        return action()
    finally:
        _stop.held = True

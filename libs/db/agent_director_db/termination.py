"""How a program ends: its termination message, and an orderly stop on a signal.

Importable without the ops extra.
"""

import signal
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

TERMINATION_LOG = Path("/dev/termination-log")
# Ctrl-C, a closed terminal, and the kubelet or ``kill``.
STOP_SIGNALS = (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)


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
    received: int | None = None
    held: bool = False

    def exit(self) -> SystemExit:
        assert self.received is not None
        return SystemExit(128 + self.received)


# One for the process, as the handlers are.
_stop = _Stop()


@contextmanager
def exit_on_signal() -> Generator[None]:
    """Turn the first of ``STOP_SIGNALS`` in the block into ``SystemExit(128 + number)``.

    So every ``finally`` runs. Later signals are ignored, because they would
    interrupt that. A signal that the process already ignores, as under ``nohup``,
    stays ignored. For the main thread only, and not to be nested.
    """
    _stop.received = None

    def stop(number: int, _frame: object) -> None:
        if _stop.received is not None:
            return
        _stop.received = number
        if not _stop.held:
            raise _stop.exit()

    previous = {number: signal.getsignal(number) for number in STOP_SIGNALS}
    try:
        for number, handler in previous.items():
            if handler is not signal.SIG_IGN:
                signal.signal(number, stop)
        yield
    except Exception:
        # A library may have turned the exit into an error of its own.
        if _stop.received is not None:
            raise _stop.exit() from None
        raise
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)


@contextmanager
def hold_signals() -> Generator[None]:
    """Inside ``exit_on_signal``, let the block finish before a signal ends it.

    Without ``exit_on_signal`` it changes nothing. Not to be nested either.

    A signal mask would not do: it covers one thread, and the handler runs in the
    main thread whichever thread the signal reached.
    """
    received_before = _stop.received is not None
    _stop.held = True
    try:
        yield
    finally:
        _stop.held = False
    if _stop.received is not None and not received_before:
        raise _stop.exit()

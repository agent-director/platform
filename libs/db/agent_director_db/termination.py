"""How a container ends: its termination message, and an orderly stop on SIGTERM.

Importable without the ops extra.
"""

import signal
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

TERMINATION_LOG = Path("/dev/termination-log")
EXIT_SIGTERM = 128 + signal.SIGTERM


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
class _Sigterm:
    received: bool = False
    held: bool = False


# One for the process, as the handler is.
_sigterm = _Sigterm()


@contextmanager
def exit_on_sigterm() -> Generator[None]:
    """Turn the first ``SIGTERM`` in the block into ``SystemExit(143)``.

    So every ``finally`` runs. Later signals are ignored, because they would
    interrupt that. For the main thread only, and not to be nested.
    """
    _sigterm.received = False

    def stop(_signal: int, _frame: object) -> None:
        if _sigterm.received:
            return
        _sigterm.received = True
        if not _sigterm.held:
            raise SystemExit(EXIT_SIGTERM)

    previous = signal.signal(signal.SIGTERM, stop)
    try:
        yield
    except Exception:
        # A library may have turned the exit into an error of its own.
        if _sigterm.received:
            raise SystemExit(EXIT_SIGTERM) from None
        raise
    finally:
        signal.signal(signal.SIGTERM, previous)


@contextmanager
def hold_sigterm() -> Generator[None]:
    """Inside ``exit_on_sigterm``, let the block finish before a signal ends it.

    Not to be nested either.

    A signal mask would not do: it covers one thread, and the handler runs in the
    main thread whichever thread the signal reached.
    """
    received_before = _sigterm.received
    _sigterm.held = True
    try:
        yield
    finally:
        _sigterm.held = False
    if _sigterm.received and not received_before:
        raise SystemExit(EXIT_SIGTERM)

"""Kubernetes termination message writer, importable without the ops extra."""

from pathlib import Path

TERMINATION_LOG = Path("/dev/termination-log")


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

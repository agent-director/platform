"""Command-line interface for the in-sandbox command helper."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import NoReturn

from sandbox_exec.runner import (
    DEFAULT_ENV_FILE,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_RUNS_DIR,
    EXIT_FAILED,
    EXIT_OK,
    EXIT_REFUSED,
    build_command_env,
    cancel_run,
    follow_run,
    list_runs,
    run_command,
    status_run,
)

PROTOCOL_VERSION = 1


class _RefusedError(Exception):
    """Raised when CLI arguments are invalid so main() exits with EXIT_REFUSED."""


class _StrictArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:  # pyrefly: ignore [missing-override-decorator]
        raise _RefusedError(message)


def _package_version() -> str:
    # The image holds this file next to the package, as the repository does.
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    return str(tomllib.loads(pyproject.read_text("utf-8"))["project"]["version"])


def _parse_env_pairs(raw_pairs: Sequence[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_pairs:
        name, separator, value = item.partition("=")
        if not name or not separator or "\x00" in item:
            raise _RefusedError("Invalid --env")
        parsed[name] = value
    return parsed


def _split_command_args(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split argv at the first '--' into (options, command)."""
    args = list(argv)
    if "--" in args:
        idx = args.index("--")
        return (args[:idx], args[idx + 1 :])
    return (args, [])


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(prog="sandbox-exec", add_help=True)
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--runs", type=Path, default=DEFAULT_RUNS_DIR)
    p_run.add_argument("--id", dest="run_id", required=True)
    p_run.add_argument("--group", required=True)
    p_run.add_argument("--timeout", type=float, required=True)
    p_run.add_argument("--cwd", default=None)
    p_run.add_argument("--env", action="append", default=[])
    p_run.add_argument("--max-output", type=int, default=DEFAULT_MAX_OUTPUT_BYTES)
    p_run.add_argument("--files-bytes", type=int, default=None)
    p_run.add_argument("--files-sha256", default=None)

    p_follow = sub.add_parser("follow")
    p_follow.add_argument("--runs", type=Path, default=DEFAULT_RUNS_DIR)
    p_follow.add_argument("--id", dest="run_id", required=True)
    p_follow.add_argument("--stdout-from", type=int, default=0)
    p_follow.add_argument("--stderr-from", type=int, default=0)

    p_status = sub.add_parser("status")
    p_status.add_argument("--runs", type=Path, default=DEFAULT_RUNS_DIR)
    p_status.add_argument("--id", dest="run_id", required=True)

    p_cancel = sub.add_parser("cancel")
    p_cancel.add_argument("--runs", type=Path, default=DEFAULT_RUNS_DIR)
    p_cancel.add_argument("--id", dest="run_id", default=None)
    p_cancel.add_argument("--group", default=None)

    p_list = sub.add_parser("list")
    p_list.add_argument("--runs", type=Path, default=DEFAULT_RUNS_DIR)

    p_exec = sub.add_parser("exec")
    p_exec.add_argument("--cwd", default=None)
    p_exec.add_argument("--env", action="append", default=[])

    sub.add_parser("version")
    return parser


def _exec_command(
    command: list[str],
    *,
    cwd: str | None,
    env: Mapping[str, str],
) -> NoReturn:
    """Become command. Python ignores these signals, and exec would pass that on."""
    if cwd is not None:
        os.chdir(cwd)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    os.execvpe(command[0], command, env)


def _discard_output() -> None:
    """Point both streams at /dev/null, so that the last flush finds no closed pipe."""
    null_fd = os.open(os.devnull, os.O_WRONLY)
    for stream in (sys.stdout, sys.stderr):
        os.dup2(null_fd, stream.fileno())


def main(
    argv: Sequence[str] | None = None,
    *,
    env_file: Path | None = None,
) -> int:
    """Entry point for the sandbox-exec CLI."""
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    opt_argv, cmd_argv = _split_command_args(raw_argv)
    parser = _build_parser()
    try:
        ns = parser.parse_args(opt_argv)
    except _RefusedError:
        return EXIT_REFUSED

    subcommand: str = ns.subcommand
    resolved_env_file = DEFAULT_ENV_FILE if env_file is None else env_file

    if subcommand in ("run", "exec"):
        if not cmd_argv:
            return EXIT_REFUSED
    elif cmd_argv:
        return EXIT_REFUSED

    try:
        return _dispatch(ns, cmd_argv, resolved_env_file)
    except _RefusedError:
        return EXIT_REFUSED
    except OSError as exc:
        if subcommand == "follow":
            # Its streams carry the command's own bytes and nothing else.
            _discard_output()
        else:
            sys.stderr.write(f"sandbox-exec: {exc.strerror or 'I/O error'}\n")
        return EXIT_FAILED


def _dispatch(
    ns: argparse.Namespace, cmd_argv: list[str], resolved_env_file: Path
) -> int:
    subcommand: str = ns.subcommand
    if subcommand == "version":
        payload = {
            "name": "sandbox-exec",
            "version": _package_version(),
            "protocol": PROTOCOL_VERSION,
        }
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
        return EXIT_OK

    if subcommand == "run":
        return run_command(
            runs_dir=ns.runs,
            run_id=ns.run_id,
            group=ns.group,
            timeout=ns.timeout,
            command=cmd_argv,
            cwd=ns.cwd,
            env=_parse_env_pairs(ns.env),
            max_output=ns.max_output,
            files_bytes=ns.files_bytes,
            files_sha256=ns.files_sha256,
            env_file=resolved_env_file,
        )

    if subcommand == "follow":
        return follow_run(
            ns.runs,
            ns.run_id,
            stdout_from=ns.stdout_from,
            stderr_from=ns.stderr_from,
        )

    if subcommand == "status":
        code, result = status_run(ns.runs, ns.run_id)
        if code == EXIT_OK and result is not None:
            sys.stdout.write(json.dumps(result, sort_keys=True) + "\n")
        return code

    if subcommand == "cancel":
        return cancel_run(ns.runs, run_id=ns.run_id, group=ns.group)

    if subcommand == "list":
        sys.stdout.write(json.dumps(list_runs(ns.runs), sort_keys=True) + "\n")
        return EXIT_OK

    if subcommand == "exec":
        try:
            merged = build_command_env(
                _parse_env_pairs(ns.env), env_file=resolved_env_file
            )
            _exec_command(cmd_argv, cwd=ns.cwd, env=merged)
        except (OSError, TypeError, ValueError):
            return EXIT_REFUSED

    raise AssertionError(f"unhandled subcommand {subcommand}")


if __name__ == "__main__":
    raise SystemExit(main())

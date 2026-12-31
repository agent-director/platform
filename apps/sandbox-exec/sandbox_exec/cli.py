"""Command-line interface for the in-sandbox command helper."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

from sandbox_exec.runner import (
    DEFAULT_ENV_FILE,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_RUNS_DIR,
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
    try:
        return importlib.metadata.version("agent-director-sandbox-exec")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0"


def _parse_env_pairs(raw_pairs: Sequence[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_pairs:
        if "=" not in item or "\x00" in item:
            raise _RefusedError(f"Invalid --env value: {item!r}")
        name, value = item.split("=", 1)
        if not name:
            raise _RefusedError("Empty environment variable name")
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

    if subcommand == "version":
        payload = {
            "name": "sandbox-exec",
            "version": _package_version(),
            "protocol": PROTOCOL_VERSION,
        }
        sys.stdout.write(json.dumps(payload, sort_keys=True) + "\n")
        return EXIT_OK

    if subcommand == "run":
        try:
            env_overrides = _parse_env_pairs(ns.env)
        except _RefusedError:
            return EXIT_REFUSED
        return run_command(
            runs_dir=ns.runs,
            run_id=ns.run_id,
            group=ns.group,
            timeout=ns.timeout,
            command=cmd_argv,
            cwd=ns.cwd,
            env=env_overrides,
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
            env_overrides = _parse_env_pairs(ns.env)
            merged = build_command_env(env_overrides, env_file=resolved_env_file)
            if ns.cwd is not None:
                os.chdir(ns.cwd)
            os.execvpe(cmd_argv[0], cmd_argv, merged)
        except (_RefusedError, OSError, TypeError, ValueError):
            return EXIT_REFUSED

    return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main())

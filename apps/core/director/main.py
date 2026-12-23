import argparse
import importlib.metadata
import os
import shutil
import sys

DB_COMMAND = "director-db"
DB_MISSING_MESSAGE = (
    f"{DB_COMMAND} not found; install agent-director-db (uv sync --all-packages)"
)


def delegate_to_db(arguments: list[str]) -> None:
    """Replace this process with ``director-db``, which owns every ``db`` argument."""
    if shutil.which(DB_COMMAND) is None:
        print(DB_MISSING_MESSAGE, file=sys.stderr)
        sys.exit(127)
    try:
        os.execvp(DB_COMMAND, [DB_COMMAND, *arguments])
    except OSError:
        print(DB_MISSING_MESSAGE, file=sys.stderr)
        sys.exit(127)


def main(args: list[str] | None = None) -> None:
    arguments = sys.argv[1:] if args is None else args
    if arguments[:1] == ["db"]:
        delegate_to_db(arguments[1:])
        return
    parser = argparse.ArgumentParser(description="Director CLI for Agent Director")
    parser.add_argument(
        "--version",
        action="version",
        version=importlib.metadata.version("agent-director-core"),
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    run_parser = subparsers.add_parser("run", help="Run a workflow")
    run_parser.add_argument("workflow_name", help="Name of the workflow to run")

    # Listed for --help only: `db` is handled above, before argparse sees its flags.
    subparsers.add_parser(
        "db", help=f"Run {DB_COMMAND} with the remaining arguments", add_help=False
    )

    parsed_args = parser.parse_args(arguments)

    if parsed_args.command == "run":
        print(f"Running workflow: {parsed_args.workflow_name}")
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()

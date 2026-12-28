import argparse
import importlib.metadata
import json
import os
import re
import shutil
import sys
from pathlib import Path

from contracts.remotes import RemoteAddressError, parse_remote
from git_remote import (
    ExtraBlockedError,
    GitError,
    HostRefused,
    PinnedRemote,
    resolve_public,
    run_git,
)
from repo_scan import BareRepoTree, DirectoryTree, TreeError, scan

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


class GitFailed(Exception):
    """git reached no answer. The text is safe to print."""


def check_repository(address: str, *, connect: bool) -> int:
    """Print whether git may reach ``address``, and return the exit code."""
    try:
        remote = parse_remote(address)
        if connect and remote.scheme != "https":
            print("refused: --connect works for https only", file=sys.stderr)
            return 1
        pinned = resolve_public(remote)
        branch = default_branch(pinned) if connect else None
    except HostRefused as error:
        print(f"refused: {error} ({error.reason})", file=sys.stderr)
        return 1
    except (RemoteAddressError, ExtraBlockedError, GitError, GitFailed) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 1
    print(f"{remote} ok")
    if connect:
        print(f"default branch: {branch or 'none'}")
    return 0


def default_branch(pinned: PinnedRemote) -> str | None:
    """Ask the server for its default branch. An empty repository has none."""
    result = run_git(pinned, None, ["ls-remote", "--symref", "HEAD"], timeout_s=30)
    if result.returncode != 0:
        # The server wrote part of this, so no control character reaches the terminal.
        text = " ".join(result.stderr.split())
        raise GitFailed(
            "".join(c if c.isprintable() else "?" for c in text)
            or f"git ended with exit code {result.returncode}"
        )
    match = re.search(r"^ref: refs/heads/([!-~]+)\tHEAD$", result.stdout, re.MULTILINE)
    return match[1] if match else None


def scan_repository(path: Path, commit: str | None) -> int:
    """Print the facts and the lowest tier of a local repository as JSON."""
    try:
        tree = open_tree(path, commit)
        result = scan(tree)
    except TreeError as error:
        print(f"cannot scan: {error}", file=sys.stderr)
        return 1
    print(
        json.dumps(
            {
                "commit": tree.commit if isinstance(tree, BareRepoTree) else None,
                "facts": result.facts,
                "floor_tier": result.floor_tier,
                "rules_version": result.rules_version,
                "incomplete": result.incomplete,
                "gaps": result.gaps,
            },
            indent=2,
        )
    )
    return 0


def open_tree(path: Path, commit: str | None) -> BareRepoTree | DirectoryTree:
    """Choose how to read ``path``: at a commit, or as it is on disk."""
    git_dir = path / ".git"
    if os.path.lexists(git_dir):
        return DirectoryTree(path) if commit is None else BareRepoTree(git_dir, commit)
    if commit is not None:
        return BareRepoTree(path, commit)
    # HEAD can be a link to a branch that is packed, so that it leads nowhere on disk.
    if os.path.lexists(path / "HEAD") and os.path.isdir(path / "objects"):
        # Any folder can hold these names, next to files that a commit does not show.
        raise TreeError(
            "this looks like a bare repository; to read it as one, add --commit HEAD"
        )
    return DirectoryTree(path)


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

    repo_parser = subparsers.add_parser("repo", help="Work with repositories")
    repo_commands = repo_parser.add_subparsers(dest="repo_command", required=True)
    check_parser = repo_commands.add_parser(
        "check", help="Check that a repository address leads to the public internet"
    )
    check_parser.add_argument("address", help="https:// or ssh:// address")
    check_parser.add_argument(
        "--connect",
        action="store_true",
        help="Also connect over https and print the default branch",
    )

    scan_parser = repo_commands.add_parser(
        "scan", help="Infer the lowest risk tier of a local repository from its files"
    )
    scan_parser.add_argument(
        "path", type=Path, help="A checkout, a bare repository or another directory"
    )
    scan_parser.add_argument(
        "--commit",
        metavar="REV",
        help="Read this commit instead of the files on disk; required for a bare repository",
    )

    parsed_args = parser.parse_args(arguments)

    if parsed_args.command == "run":
        print(f"Running workflow: {parsed_args.workflow_name}")
    elif parsed_args.command == "repo" and parsed_args.repo_command == "scan":
        sys.exit(scan_repository(parsed_args.path, parsed_args.commit))
    elif parsed_args.command == "repo":
        sys.exit(check_repository(parsed_args.address, connect=parsed_args.connect))
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()

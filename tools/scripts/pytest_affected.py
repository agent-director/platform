#!/usr/bin/env python3
"""Run Nx unit-test targets for projects affected since the merge base of main.

Used by the pre-push hook (`make pytest-unit-affected`). Compares only
committed changes between the merge base of `upstream/main` (or `origin/main`
when `upstream/main` does not exist) and `HEAD`; uncommitted and untracked
files do not count. When the base ref or merge base cannot be resolved, or when
Nx fails to compute affected projects, falls back to running every configured
pytest project and explains why on stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

DEFAULT_PROJECTS = ("core", "sandbox-exec", "contracts", "db", "repo-tests")
BASE_REFS = (
    ("upstream/main", "refs/remotes/upstream/main"),
    ("origin/main", "refs/remotes/origin/main"),
)


def _git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )


def resolve_merge_base(repo_root: Path) -> tuple[str | None, str | None, str | None]:
    """Return (base_label, merge_base_sha, fallback_reason)."""
    base_label: str | None = None
    full_ref: str | None = None
    for label, ref in BASE_REFS:
        check = _git(repo_root, "rev-parse", "--verify", "--quiet", ref)
        if check.returncode == 0 and check.stdout.strip():
            base_label = label
            full_ref = ref
            break

    if base_label is None or full_ref is None:
        return (
            None,
            None,
            "neither upstream/main nor origin/main exists",
        )

    mb = _git(repo_root, "merge-base", full_ref, "HEAD")
    sha = mb.stdout.strip()
    if mb.returncode != 0 or not sha:
        detail = mb.stderr.strip() or "no common ancestor"
        return (
            base_label,
            None,
            f"could not determine merge-base between {base_label} and HEAD ({detail})",
        )

    return base_label, sha, None


def _nx_prefix(mise_bin: str) -> list[str]:
    return [mise_bin, "exec", "--", "pnpm", "exec", "nx"]


def query_affected_test_projects(
    repo_root: Path, merge_base: str, mise_bin: str
) -> tuple[list[str] | None, str | None]:
    """Ask Nx for committed-only affected projects with a `test` target."""
    cmd = [
        *_nx_prefix(mise_bin),
        "show",
        "projects",
        "--affected",
        f"--base={merge_base}",
        "--head=HEAD",
        "-t",
        "test",
        "--json",
    ]
    result = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        summary = detail[-1] if detail else f"exit code {result.returncode}"
        return None, f"nx show projects failed ({summary})"

    raw = result.stdout.strip()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"nx show projects returned non-JSON output ({exc.msg})"

    if not isinstance(parsed, list) or not all(isinstance(p, str) for p in parsed):
        return None, "nx show projects returned an unexpected JSON shape"

    return parsed, None


def run_nx_tests(
    repo_root: Path, projects: list[str], parallel: str, mise_bin: str
) -> int:
    cmd = [
        *_nx_prefix(mise_bin),
        "run-many",
        "-t",
        "test",
        "-p",
        ",".join(projects),
        f"--parallel={parallel}",
    ]
    return subprocess.run(cmd, cwd=repo_root, check=False).returncode


def parse_projects(raw: str) -> list[str]:
    projects = [item.strip() for item in raw.split(",") if item.strip()]
    if not projects:
        raise ValueError("--projects must name at least one Nx project")
    return projects


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--projects",
        default=",".join(DEFAULT_PROJECTS),
        help="Comma-separated list of Nx pytest projects.",
    )
    parser.add_argument(
        "--parallel",
        default="3",
        help="Value passed to nx run-many --parallel.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path.cwd(),
        help="Repository root directory.",
    )
    args = parser.parse_args(argv)

    all_projects = parse_projects(args.projects)
    repo_root = args.repo_root.resolve()
    mise_bin = os.environ.get("MISE", "mise")

    base_label, merge_base, fallback_reason = resolve_merge_base(repo_root)
    if merge_base is None or base_label is None:
        print(
            f"pre-push pytest: {fallback_reason}; running all unit tests "
            f"({','.join(all_projects)}).",
            file=sys.stderr,
        )
        return run_nx_tests(repo_root, all_projects, args.parallel, mise_bin)

    affected, nx_error = query_affected_test_projects(repo_root, merge_base, mise_bin)
    if affected is None:
        print(
            f"pre-push pytest: {nx_error}; running all unit tests "
            f"({','.join(all_projects)}).",
            file=sys.stderr,
        )
        return run_nx_tests(repo_root, all_projects, args.parallel, mise_bin)

    affected_set = set(affected)
    selected = [project for project in all_projects if project in affected_set]
    short_sha = merge_base[:12]
    if not selected:
        print(
            f"pre-push pytest: no unit-test projects affected since {base_label} "
            f"({short_sha}); skipping.",
            file=sys.stderr,
        )
        return 0

    print(
        f"pre-push pytest: running affected unit tests ({','.join(selected)}) "
        f"since {base_label} ({short_sha}).",
        file=sys.stderr,
    )
    return run_nx_tests(repo_root, selected, args.parallel, mise_bin)


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Run Nx unit-test targets for projects affected since the merge base of main.

Used by the pre-push hook (`make pytest-unit-affected`). Compares only
committed changes between the merge base of `upstream/main` (or `origin/main`
when `upstream/main` does not exist) and `HEAD`; uncommitted and untracked
files do not count. Refuses single-ref pushes whose `PRE_COMMIT_TO_REF` does not match the
checked-out `HEAD` (since Nx runs tests against the working tree; note that
`prek` consumes git's pre-push stdin and exports only the first ref in
`PRE_COMMIT_TO_REF` on multi-ref pushes, where GitHub CI still tests every PR),
skips remote branch deletions, and falls back to running every configured
pytest project with an explicit stderr explanation when the base ref, merge
base, or Nx query fails.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

DEFAULT_PROJECTS = ("core", "sandbox-exec", "contracts", "db", "repo-tests")
BASE_REFS = (
    ("upstream/main", "refs/remotes/upstream/main"),
    ("origin/main", "refs/remotes/origin/main"),
)


def _git(
    repo_root: Path, *args: str
) -> tuple[subprocess.CompletedProcess[str] | None, str | None]:
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return None, f"git failed to start ({exc})"
    return proc, None


def _git_path(repo_root: Path, rel: str) -> Path | None:
    proc, err = _git(repo_root, "rev-parse", "--git-path", rel)
    if err is not None or proc is None or proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    path = Path(raw)
    return path if path.is_absolute() else repo_root / path


def _ref_entry_exists(repo_root: Path, full_ref: str) -> bool:
    """Return True if a loose or packed entry for `full_ref` exists on disk."""
    loose_path = _git_path(repo_root, full_ref)
    if loose_path is not None and (loose_path.exists() or loose_path.is_symlink()):
        return True

    packed_path = _git_path(repo_root, "packed-refs")
    if packed_path is not None and packed_path.is_file():
        try:
            for line in packed_path.read_text(
                encoding="utf-8", errors="replace"
            ).splitlines():
                if not line or line.startswith(("#", "^")):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2 and parts[1] == full_ref:
                    return True
        except OSError:
            return True
    return False


def check_pushed_ref(repo_root: Path) -> tuple[bool, int | None, str | None]:
    """Validate `PRE_COMMIT_TO_REF` against checked-out `HEAD`.

    Returns `(should_continue, immediate_exit_code, fallback_reason)`.
    """
    to_ref = os.environ.get("PRE_COMMIT_TO_REF", "").strip()
    if not to_ref:
        return True, None, None
    if set(to_ref) == {"0"} and len(to_ref) in (40, 64):
        print(
            "pre-push pytest: remote branch deletion (no commit pushed); skipping.",
            file=sys.stderr,
        )
        return False, 0, None

    head_proc, head_err = _git(repo_root, "rev-parse", "--verify", "HEAD^{commit}")
    if head_err is not None or head_proc is None or head_proc.returncode != 0:
        detail = head_err or (
            head_proc.stderr.strip() if head_proc is not None else "unknown error"
        )
        return False, None, f"could not resolve HEAD ({detail})"

    to_proc, to_err = _git(
        repo_root, "rev-parse", "--verify", "--end-of-options", f"{to_ref}^{{commit}}"
    )
    if to_err is not None or to_proc is None or to_proc.returncode != 0:
        detail = to_err or (
            to_proc.stderr.strip() if to_proc is not None else "unknown error"
        )
        print(
            f"pre-push pytest: could not resolve pushed ref {to_ref!r} ({detail}); "
            "refusing push because the pushed commit could not be verified against HEAD.",
            file=sys.stderr,
        )
        return False, 1, None

    head_sha = head_proc.stdout.strip()
    to_sha = to_proc.stdout.strip()
    if to_sha != head_sha:
        print(
            f"pre-push pytest: pushed commit ({to_sha[:12]}) does not match "
            f"checked-out HEAD ({head_sha[:12]}); check out the branch being "
            "pushed before pushing so tests run against the pushed commit.",
            file=sys.stderr,
        )
        return False, 1, None
    return True, None, None


def resolve_merge_base(
    repo_root: Path,
) -> tuple[tuple[str, str] | None, str | None]:
    """Return `((base_label, merge_base_sha), fallback_reason)`."""
    base_label: str | None = None
    full_ref: str | None = None
    for label, ref in BASE_REFS:
        check, git_err = _git(repo_root, "rev-parse", "--verify", f"{ref}^{{commit}}")
        if git_err is not None or check is None:
            return None, git_err or "git rev-parse failed"
        if check.returncode == 0 and check.stdout.strip():
            base_label = label
            full_ref = ref
            break
        stderr = check.stderr.strip()
        if "not a git repository" in stderr.lower():
            return None, f"git rev-parse failed ({stderr})"
        if _ref_entry_exists(repo_root, ref) or "ignoring broken ref" in stderr.lower():
            detail = stderr or "corrupt or unreadable ref"
            return None, f"{label} ref is broken or unreadable ({detail})"
        if label == "upstream/main":
            remote_check, remote_err = _git(repo_root, "remote", "get-url", "upstream")
            if remote_err is not None:
                return None, remote_err
            if remote_check is not None and remote_check.returncode == 0:
                return (
                    None,
                    "upstream remote is configured but upstream/main is missing (run git fetch upstream main)",
                )

    if base_label is None or full_ref is None:
        return None, "neither upstream/main nor origin/main exists"

    mb, git_err = _git(repo_root, "merge-base", full_ref, "HEAD")
    if git_err is not None or mb is None:
        return None, git_err or "git merge-base failed"
    sha = mb.stdout.strip()
    if mb.returncode != 0 or not sha:
        detail = mb.stderr.strip() or "no common ancestor"
        return (
            None,
            f"could not determine merge-base between {base_label} and HEAD ({detail})",
        )

    return (base_label, sha), None


def _nx_prefix(repo_root: Path, mise_env: str | None) -> list[str]:
    if mise_env and mise_env != "mise":
        return [mise_env, "exec", "--", "pnpm", "exec", "nx"]
    local_nx = repo_root / "node_modules" / ".bin" / "nx"
    if local_nx.is_file() and shutil.which("node"):
        return [str(local_nx)]
    return [mise_env or "mise", "exec", "--", "pnpm", "exec", "nx"]


def query_affected_test_projects(
    repo_root: Path, merge_base: str, nx_prefix: list[str]
) -> tuple[list[str] | None, str | None]:
    """Ask Nx for committed-only affected projects with a `test` target."""
    cmd = [
        *nx_prefix,
        "show",
        "projects",
        "--affected",
        f"--base={merge_base}",
        "--head=HEAD",
        "-t",
        "test",
        "--json",
    ]
    try:
        result = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return None, f"nx show projects failed to start ({exc})"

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
    repo_root: Path, projects: list[str], parallel: str, nx_prefix: list[str]
) -> int:
    cmd = [
        *nx_prefix,
        "run-many",
        "-t",
        "test",
        "-p",
        ",".join(projects),
        f"--parallel={parallel}",
    ]
    try:
        return subprocess.run(cmd, cwd=repo_root, check=False).returncode
    except OSError as exc:
        print(f"pre-push pytest: failed to launch nx ({exc}).", file=sys.stderr)
        return 127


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

    try:
        all_projects = parse_projects(args.projects)
    except ValueError as exc:
        parser.error(str(exc))

    repo_root = args.repo_root.resolve()
    nx_prefix = _nx_prefix(repo_root, os.environ.get("MISE"))

    def run_all(reason: str) -> int:
        print(
            f"pre-push pytest: {reason}; running all unit tests "
            f"({','.join(all_projects)}).",
            file=sys.stderr,
        )
        return run_nx_tests(repo_root, all_projects, args.parallel, nx_prefix)

    should_continue, immediate_exit, ref_fallback = check_pushed_ref(repo_root)
    if not should_continue:
        if immediate_exit is not None:
            return immediate_exit
        return run_all(ref_fallback or "could not validate pushed ref")

    resolved, fallback_reason = resolve_merge_base(repo_root)
    if resolved is None:
        return run_all(fallback_reason or "could not resolve merge-base")
    base_label, merge_base = resolved

    affected, nx_error = query_affected_test_projects(repo_root, merge_base, nx_prefix)
    if affected is None:
        return run_all(nx_error or "nx show projects failed")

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
    return run_nx_tests(repo_root, selected, args.parallel, nx_prefix)


if __name__ == "__main__":
    raise SystemExit(main())

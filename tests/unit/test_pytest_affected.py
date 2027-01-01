"""Tests for the pre-push affected pytest selector (`tools/scripts/pytest_affected.py`)."""

import ast
import importlib.util
import json
import os
import re
import shlex
import stat
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).absolute().parents[2]
SCRIPT = ROOT / "tools/scripts/pytest_affected.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("pytest_affected", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PYTEST_AFFECTED = _load_module()
ALL_PROJECTS = ",".join(PYTEST_AFFECTED.DEFAULT_PROJECTS)


def _git_env() -> dict[str, str]:
    env = {
        **os.environ,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    env.pop("PRE_COMMIT_TO_REF", None)
    return env


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
        cwd=repo,
        env=_git_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _init_repo(repo: Path) -> str:
    _git(repo, "init", "-b", "main")
    (repo / "README.md").write_text("initial\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial")
    return _git(repo, "rev-parse", "HEAD")


def _make_fake_mise(
    tmp_path: Path,
    *,
    show_stdout: str = '["db"]',
    show_exit: int = 0,
    run_exit: int = 0,
) -> tuple[Path, Path]:
    log_path = tmp_path / "mise-calls.jsonl"
    helper_py = tmp_path / "fake-mise-impl.py"
    helper_py.write_text(
        f"""import json, sys
log = {str(log_path)!r}
args = sys.argv[1:]
with open(log, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")
if "show" in args and "projects" in args:
    sys.stdout.write({show_stdout!r})
    raise SystemExit({show_exit})
if "run-many" in args:
    raise SystemExit({run_exit})
raise SystemExit(99)
""",
        encoding="utf-8",
    )
    mise_bin = tmp_path / "fake-mise"
    mise_bin.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(helper_py))} "$@"\n',
        encoding="utf-8",
    )
    mise_bin.chmod(mise_bin.stat().st_mode | stat.S_IXUSR)
    return mise_bin, log_path


def _read_calls(log_path: Path) -> list[list[str]]:
    if not log_path.exists():
        return []
    return [
        json.loads(line)
        for line in log_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _run_script(
    repo: Path,
    mise_bin: Path | str,
    *extra: str,
    env_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {**_git_env(), "MISE": str(mise_bin)}
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--repo-root",
            str(repo),
            "--projects",
            ALL_PROJECTS,
            "--parallel",
            "3",
            *extra,
        ],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def test_default_projects_matches_makefile_nx_pytest_projects() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    match = re.search(r"^NX_PYTEST_PROJECTS\s*:=\s*(.+)$", makefile, re.MULTILINE)
    assert match is not None
    assert match.group(1).strip() == ALL_PROJECTS


def test_prefers_upstream_main_merge_base_over_origin_main(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)

    # Advance upstream/main by one commit, branch from it, then advance upstream/main again.
    (repo / "upstream.txt").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "upstream.txt")
    _git(repo, "commit", "-m", "upstream v1")
    merge_base = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "feature")
    (repo / "feature.txt").write_text("feat\n", encoding="utf-8")
    _git(repo, "add", "feature.txt")
    _git(repo, "commit", "-m", "feature")

    # Move upstream/main ahead on a divergent commit so merge-base != upstream/main tip.
    _git(repo, "checkout", merge_base)
    (repo / "upstream2.txt").write_text("v2\n", encoding="utf-8")
    _git(repo, "add", "upstream2.txt")
    _git(repo, "commit", "-m", "upstream v2")
    upstream_tip = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/upstream/main", upstream_tip)
    _git(repo, "checkout", "feature")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["db", "ui"]')
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert f"upstream/main ({merge_base[:12]})" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert f"--base={merge_base}" in calls[0]
    assert "--head=HEAD" in calls[0]
    # Filters out non-pytest project `ui` and runs only `db`.
    assert calls[1] == [
        "exec",
        "--",
        "pnpm",
        "exec",
        "nx",
        "run-many",
        "-t",
        "test",
        "-p",
        "db",
        "--parallel=3",
    ]


def test_merge_commit_on_feature_branch_uses_merged_upstream_as_base(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    _git(repo, "checkout", "-b", "feature")
    (repo / "feature.txt").write_text("feat\n", encoding="utf-8")
    _git(repo, "add", "feature.txt")
    _git(repo, "commit", "-m", "feature")

    _git(repo, "checkout", "main")
    (repo / "upstream.txt").write_text("up\n", encoding="utf-8")
    _git(repo, "add", "upstream.txt")
    _git(repo, "commit", "-m", "upstream update")
    upstream_tip = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/upstream/main", upstream_tip)

    _git(repo, "checkout", "feature")
    _git(repo, "merge", "--no-ff", "refs/remotes/upstream/main", "-m", "merge main")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["core"]')
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert f"--base={upstream_tip}" in calls[0]
    assert "--head=HEAD" in calls[0]


def test_falls_back_to_origin_main_when_upstream_missing(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["core", "repo-tests"]')
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert f"origin/main ({base_sha[:12]})" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert f"--base={base_sha}" in calls[0]
    assert "--head=HEAD" in calls[0]
    assert calls[1][-2:] == ["core,repo-tests", "--parallel=3"]


def test_corrupt_upstream_ref_runs_all_projects_instead_of_using_origin(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
    corrupt_ref = repo / ".git" / "refs" / "remotes" / "upstream" / "main"
    corrupt_ref.parent.mkdir(parents=True, exist_ok=True)
    corrupt_ref.write_text("not-a-valid-sha\n", encoding="utf-8")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "upstream/main ref is broken or unreadable" in result.stderr
    assert "running all unit tests" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert ALL_PROJECTS in calls[0]


def test_upstream_remote_configured_without_fetched_ref_runs_all_projects(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
    _git(repo, "remote", "add", "upstream", "git@github.com:example/repo.git")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "upstream remote is configured but upstream/main is missing" in result.stderr
    assert "running all unit tests" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert ALL_PROJECTS in calls[0]


def test_missing_base_refs_runs_all_projects_and_explains_why(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "neither upstream/main nor origin/main exists" in result.stderr
    assert "running all unit tests" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert calls[0] == [
        "exec",
        "--",
        "pnpm",
        "exec",
        "nx",
        "run-many",
        "-t",
        "test",
        "-p",
        ALL_PROJECTS,
        "--parallel=3",
    ]


def test_unrelated_history_base_runs_all_projects_and_explains_why(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    _git(repo, "checkout", "--orphan", "other")
    _git(repo, "rm", "-rf", ".")
    (repo / "orphan.txt").write_text("orphan\n", encoding="utf-8")
    _git(repo, "add", "orphan.txt")
    _git(repo, "commit", "-m", "orphan")
    orphan_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/upstream/main", orphan_sha)
    _git(repo, "checkout", "main")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "could not determine merge-base" in result.stderr
    assert "running all unit tests" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert "-p" in calls[0] and ALL_PROJECTS in calls[0]


def test_nx_query_failure_falls_back_to_all_projects(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="not json", show_exit=1)
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "nx show projects failed" in result.stderr
    assert "running all unit tests" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert ALL_PROJECTS in calls[1]


@pytest.mark.parametrize(
    ("show_stdout", "expected_reason"),
    [
        ("not json", "returned non-JSON output"),
        ("", "returned non-JSON output"),
        ("{}", "returned an unexpected JSON shape"),
        ('"db"', "returned an unexpected JSON shape"),
        ("null", "returned an unexpected JSON shape"),
        ('["db", 123]', "returned an unexpected JSON shape"),
    ],
)
def test_nx_malformed_json_with_exit_zero_falls_back_to_all_projects(
    tmp_path: Path, show_stdout: str, expected_reason: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout=show_stdout, show_exit=0)
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert expected_reason in result.stderr
    assert "running all unit tests" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert ALL_PROJECTS in calls[1]


def test_no_affected_pytest_projects_skips_run_many(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["ui", "caddy-plugin"]')
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "no unit-test projects affected" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1


def test_propagates_nx_test_failure_exit_code(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["db"]', run_exit=17)
    result = _run_script(repo, mise_bin)

    assert result.returncode == 17, result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert "run-many" in calls[1]


def test_refuses_push_when_pre_commit_to_ref_differs_from_head(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)
    _git(repo, "checkout", "-b", "feature")
    (repo / "feature.txt").write_text("feat\n", encoding="utf-8")
    _git(repo, "add", "feature.txt")
    _git(repo, "commit", "-m", "feature")
    feature_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "checkout", "main")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(
        repo, mise_bin, env_overrides={"PRE_COMMIT_TO_REF": feature_sha}
    )

    assert result.returncode == 1
    assert "does not match checked-out HEAD" in result.stderr
    assert _read_calls(log_path) == []


def test_allows_push_when_pre_commit_to_ref_matches_head(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["db"]')
    result = _run_script(repo, mise_bin, env_overrides={"PRE_COMMIT_TO_REF": base_sha})

    assert result.returncode == 0, result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 2
    assert "db" in calls[1]


def test_skips_remote_branch_deletion_all_zero_to_ref(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["db"]')
    result = _run_script(repo, mise_bin, env_overrides={"PRE_COMMIT_TO_REF": "0" * 40})

    assert result.returncode == 0, result.stderr
    assert "remote branch deletion" in result.stderr
    assert _read_calls(log_path) == []


@pytest.mark.parametrize("raw_projects", ["", " , , "])
def test_empty_projects_exits_with_usage_error(
    tmp_path: Path, raw_projects: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    mise_bin, log_path = _make_fake_mise(tmp_path)

    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--repo-root",
            str(repo),
            "--projects",
            raw_projects,
        ],
        cwd=repo,
        env={**_git_env(), "MISE": str(mise_bin)},
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )

    assert result.returncode == 2
    assert "--projects must name at least one Nx project" in result.stderr
    assert "Traceback" not in result.stderr
    assert _read_calls(log_path) == []


def test_missing_mise_binary_fails_closed_without_traceback(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    missing_bin = tmp_path / "does-not-exist-mise"
    result = _run_script(repo, missing_bin)

    assert result.returncode == 127
    assert "failed to start" in result.stderr
    assert "failed to launch nx" in result.stderr
    assert "Traceback" not in result.stderr


def test_empty_mise_env_defaults_to_mise_or_local_nx(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert PYTEST_AFFECTED._nx_prefix(tmp_path, "") == [
        "mise",
        "exec",
        "--",
        "pnpm",
        "exec",
        "nx",
    ]
    local_nx = tmp_path / "node_modules" / ".bin" / "nx"
    local_nx.parent.mkdir(parents=True)
    local_nx.write_text("#!/bin/sh\n", encoding="utf-8")

    def _found(_cmd: str) -> str:
        return "/usr/bin/node"

    def _missing(_cmd: str) -> None:
        return None

    monkeypatch.setattr(PYTEST_AFFECTED.shutil, "which", _found)
    assert PYTEST_AFFECTED._nx_prefix(tmp_path, "mise") == [str(local_nx)]
    assert PYTEST_AFFECTED._nx_prefix(tmp_path, "") == [str(local_nx)]
    monkeypatch.setattr(PYTEST_AFFECTED.shutil, "which", _missing)
    assert PYTEST_AFFECTED._nx_prefix(tmp_path, "mise") == [
        "mise",
        "exec",
        "--",
        "pnpm",
        "exec",
        "nx",
    ]


def test_corrupt_packed_upstream_ref_runs_all_projects(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
    packed_refs = repo / ".git" / "packed-refs"
    packed_refs.write_text(
        "# pack-refs with: peeled fully-peeled sorted\n"
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef refs/remotes/upstream/main\n",
        encoding="utf-8",
    )

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "upstream/main ref is broken or unreadable" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert ALL_PROJECTS in calls[0]


def test_dangling_symlink_upstream_ref_runs_all_projects(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
    ref_link = repo / ".git" / "refs" / "remotes" / "upstream" / "main"
    ref_link.parent.mkdir(parents=True, exist_ok=True)
    ref_link.symlink_to(tmp_path / "missing-target")

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin)

    assert result.returncode == 0, result.stderr
    assert "upstream/main ref is broken or unreadable" in result.stderr
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert ALL_PROJECTS in calls[0]


def test_non_git_repo_root_runs_all_projects(tmp_path: Path) -> None:
    plain_dir = tmp_path / "not-a-repo"
    plain_dir.mkdir()
    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(
        plain_dir,
        mise_bin,
        env_overrides={"GIT_CEILING_DIRECTORIES": str(tmp_path)},
    )

    assert result.returncode == 0, result.stderr
    assert "not a git repository" in result.stderr.lower()
    calls = _read_calls(log_path)
    assert len(calls) == 1
    assert ALL_PROJECTS in calls[0]


@pytest.mark.parametrize("bad_ref", ["not-a-real-ref", "--help"])
def test_unresolvable_pre_commit_to_ref_refuses_push(
    tmp_path: Path, bad_ref: str
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout="[]")
    result = _run_script(repo, mise_bin, env_overrides={"PRE_COMMIT_TO_REF": bad_ref})

    assert result.returncode == 1
    assert "could not resolve pushed ref" in result.stderr
    assert _read_calls(log_path) == []


def test_skips_remote_branch_deletion_sha256_zero_to_ref(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    base_sha = _init_repo(repo)
    _git(repo, "update-ref", "refs/remotes/upstream/main", base_sha)

    mise_bin, log_path = _make_fake_mise(tmp_path, show_stdout='["db"]')
    result = _run_script(repo, mise_bin, env_overrides={"PRE_COMMIT_TO_REF": "0" * 64})

    assert result.returncode == 0, result.stderr
    assert "remote branch deletion" in result.stderr
    assert _read_calls(log_path) == []


def test_nx_get_files_using_base_and_head_ignores_dirty_and_tracks_renames_deletes(
    tmp_path: Path,
) -> None:
    """Verify pinned Nx's git diff helper ignores uncommitted/untracked files and captures renames/deletes."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_repo(repo)
    (repo / "nx.json").write_text('{"defaultBase": "main"}\n', encoding="utf-8")
    (repo / "keep.txt").write_text("k\n", encoding="utf-8")
    (repo / "delete_me.txt").write_text("d\n", encoding="utf-8")
    (repo / "rename_from.txt").write_text("r\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "setup")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Committed rename + delete
    _git(repo, "mv", "rename_from.txt", "rename_to.txt")
    _git(repo, "rm", "delete_me.txt")
    _git(repo, "commit", "-m", "rename and delete")

    # Unstaged, staged, and untracked files must NOT appear
    (repo / "keep.txt").write_text("dirty unstaged\n", encoding="utf-8")
    (repo / "staged.txt").write_text("dirty staged\n", encoding="utf-8")
    _git(repo, "add", "staged.txt")
    (repo / "untracked.txt").write_text("dirty untracked\n", encoding="utf-8")

    node_script = (
        f"const {{ parseFiles }} = require({str(ROOT / 'node_modules/nx/dist/src/utils/command-line-utils')!r});"
        f"(async () => console.log(JSON.stringify((await parseFiles({{ base: {base_sha!r}, head: 'HEAD' }})).files)))();"
    )
    mise_bin = os.environ.get("MISE") or "mise"
    env = {k: v for k, v in _git_env().items() if not k.startswith("NX_")}
    env["NX_WORKSPACE_ROOT_PATH"] = str(repo)
    result = subprocess.run(
        [mise_bin, "exec", "--", "node", "-e", node_script],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    files = set(json.loads(result.stdout))
    assert {"delete_me.txt", "rename_from.txt", "rename_to.txt"} <= files
    assert "keep.txt" not in files
    assert "staged.txt" not in files
    assert "untracked.txt" not in files


def _iter_module_level_stmts(stmts: list[ast.stmt]) -> list[ast.stmt]:
    """Flatten top-level statements while skipping function and class bodies."""
    result: list[ast.stmt] = []
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        result.append(stmt)
        if isinstance(stmt, ast.If):
            result.extend(_iter_module_level_stmts(stmt.body))
            result.extend(_iter_module_level_stmts(stmt.orelse))
        elif isinstance(stmt, (ast.Try, ast.TryStar)):
            result.extend(_iter_module_level_stmts(stmt.body))
            result.extend(_iter_module_level_stmts(stmt.orelse))
            result.extend(_iter_module_level_stmts(stmt.finalbody))
            for handler in stmt.handlers:
                result.extend(_iter_module_level_stmts(handler.body))
        elif isinstance(stmt, (ast.With, ast.AsyncWith)):
            result.extend(_iter_module_level_stmts(stmt.body))
    return result


def _eval_path_file_expr(node: ast.expr, current: Path) -> Path | None:
    """Resolve `Path(__file__)` / `.resolve()` / `.parent` / `.parents[N]` / `/` chains."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Path"
        and len(node.args) == 1
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id == "__file__"
    ):
        return current
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "resolve"
        and not node.args
    ):
        base = _eval_path_file_expr(node.func.value, current)
        return base.resolve() if base is not None else None
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        base = _eval_path_file_expr(node.value, current)
        return base.parent if base is not None else None
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "parents"
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, int)
    ):
        base = _eval_path_file_expr(node.value.value, current)
        if base is not None and 0 <= node.slice.value < len(base.parents):
            return base.parents[node.slice.value]
    if (
        isinstance(node, ast.BinOp)
        and isinstance(node.op, ast.Div)
        and isinstance(node.right, ast.Constant)
        and isinstance(node.right.value, str)
    ):
        base = _eval_path_file_expr(node.left, current)
        return base / node.right.value if base is not None else None
    return None


def _discover_root_conftest_shared_inputs() -> set[str]:
    """Derive every repo file loaded at import time by root `conftest.py` and its plugins."""
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    raw_pythonpath = (
        pyproject.get("tool", {})
        .get("pytest", {})
        .get("ini_options", {})
        .get("pythonpath", ["."])
    )
    search_roots = [(ROOT / entry).resolve() for entry in raw_pythonpath]

    discovered: set[str] = {"conftest.py"}
    queue: list[Path] = [ROOT / "conftest.py"]
    visited: set[Path] = set()

    def _resolve_module(module_name: str, base_dirs: list[Path]) -> list[Path]:
        parts = [p for p in module_name.split(".") if p]
        if not parts:
            return []
        for root_dir in base_dirs:
            found: list[Path] = []
            for depth in range(1, len(parts)):
                pkg_init = root_dir.joinpath(*parts[:depth], "__init__.py")
                if pkg_init.is_file() and pkg_init.is_relative_to(ROOT):
                    found.append(pkg_init)
            leaf_py = root_dir.joinpath(*parts).with_suffix(".py")
            leaf_init = root_dir.joinpath(*parts, "__init__.py")
            for leaf in (leaf_py, leaf_init):
                if leaf.is_file() and leaf.is_relative_to(ROOT):
                    found.append(leaf)
                    return found
        return []

    def _record(paths: list[Path]) -> None:
        for target in paths:
            discovered.add(target.relative_to(ROOT).as_posix())
            queue.append(target)

    while queue:
        current = queue.pop()
        if current in visited or not current.is_file():
            continue
        visited.add(current)
        tree = ast.parse(current.read_text(encoding="utf-8"), filename=str(current))
        for stmt in _iter_module_level_stmts(tree.body):
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    _record(_resolve_module(alias.name, search_roots))
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.level > 0:
                    rel_base = current.parent
                    for _ in range(stmt.level - 1):
                        rel_base = rel_base.parent
                    bases = [rel_base]
                else:
                    bases = search_roots
                mod = stmt.module or ""
                if mod:
                    _record(_resolve_module(mod, bases))
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    sub = f"{mod}.{alias.name}" if mod else alias.name
                    _record(_resolve_module(sub, bases))
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                targets = (
                    stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                )
                is_plugins = any(
                    isinstance(t, ast.Name) and t.id == "pytest_plugins"
                    for t in targets
                )
                val = stmt.value
                if is_plugins and val is not None:
                    elts = val.elts if isinstance(val, (ast.List, ast.Tuple)) else [val]
                    for elt in elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            _record(_resolve_module(elt.value, search_roots))
            for subnode in ast.walk(stmt):
                if isinstance(subnode, ast.BinOp) and isinstance(subnode.op, ast.Div):
                    resolved = _eval_path_file_expr(subnode, current)
                    if (
                        resolved is not None
                        and resolved.is_file()
                        and resolved.is_relative_to(ROOT)
                    ):
                        discovered.add(resolved.relative_to(ROOT).as_posix())
    return discovered


_ALL_PYTEST_PROJECTS = set(PYTEST_AFFECTED.DEFAULT_PROJECTS)
_REAL_NX_CASES: dict[str, set[str]] = {
    "libs/db/agent_director_db/base.py": {"core", "db", "repo-tests"},
    "libs/db/README.md": {"core", "db", "repo-tests"},
    "libs/db/tests/pg_plugin.py": _ALL_PYTEST_PROJECTS,
    "libs/db/postgres-test-image.txt": _ALL_PYTEST_PROJECTS,
    "apps/sandbox-exec/tests/unit/fixtures/command_results.json": {
        "contracts",
        "sandbox-exec",
        "repo-tests",
    },
    "charts/platform/README.md": {"db", "repo-tests"},
    "charts/platform/values.yaml": {"repo-tests"},
    "charts/platform/files/litellm_config.yaml": {"core", "repo-tests"},
    "docs/adr/009-release-and-promotion.md": set(),
    "Makefile": {"repo-tests"},
    "prek.toml": {"repo-tests"},
    ".github/workflows/infra-ci.yml": {"repo-tests"},
    ".github/actions.lock": {"repo-tests"},
    ".trivyignore": {"repo-tests"},
    ".trivyignore.yaml": {"repo-tests"},
    "trivy-secret.yaml": {"repo-tests"},
    ".gitleaks.toml": {"repo-tests"},
    ".secrets.baseline": {"repo-tests"},
    ".kube-linter-operator.yaml": {"repo-tests"},
    ".graphifyignore": {"repo-tests"},
    "scripts/legacy.py": {"repo-tests"},
    "upgrades/README.md": {"repo-tests"},
    "tools/scripts/release.py": {"repo-tests"},
    "tools/contracts-codegen/generate.mjs": {"repo-tests"},
    "tools/toolkit-template/template/README.md": {"repo-tests"},
}


def test_real_nx_graph_maps_files_to_expected_pytest_projects() -> None:
    """Evaluate all file -> affected pytest project mappings in a single Nx process."""
    probe = """
const { createProjectGraphAsync } = require("./node_modules/nx/dist/src/project-graph/project-graph");
const { computeAffectedTasks } = require("./node_modules/nx/dist/src/project-graph/affected/affected-tasks");
const { calculateFileChanges } = require("./node_modules/nx/dist/src/project-graph/file-utils");
const { readNxJson } = require("./node_modules/nx/dist/src/config/nx-json");
const files = JSON.parse(process.argv[1]);
(async () => {
  const graph = await createProjectGraphAsync();
  const nxJson = readNxJson();
  const out = {};
  for (const f of files) {
    const touchedFiles = calculateFileChanges([f]);
    const affectedTasks = await computeAffectedTasks({
      projectGraph: graph,
      nxJson,
      targets: ["test"],
      touchedFiles,
      fileChangeArgs: { files: [f] },
      explain: false,
    });
    const { taskGraph, initiatingTaskIds } = affectedTasks.taskSelection;
    out[f] = [...new Set(initiatingTaskIds.map((id) => taskGraph.tasks[id].target.project))];
  }
  console.log(JSON.stringify(out));
})();
"""
    derived_shared = _discover_root_conftest_shared_inputs()
    assert "libs/db/tests/pg_plugin.py" in derived_shared
    assert "libs/db/postgres-test-image.txt" in derived_shared
    cases = {
        **_REAL_NX_CASES,
        **{path: _ALL_PYTEST_PROJECTS for path in derived_shared},
    }
    mise_bin = os.environ.get("MISE") or "mise"
    result = subprocess.run(
        [
            mise_bin,
            "exec",
            "--",
            "node",
            "-e",
            probe,
            json.dumps(list(cases)),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    pytest_projects = set(PYTEST_AFFECTED.DEFAULT_PROJECTS)
    raw = json.loads(result.stdout)
    mismatches = {
        path: (set(raw[path]) & pytest_projects, expected)
        for path, expected in cases.items()
        if (set(raw[path]) & pytest_projects) != expected
    }
    assert not mismatches, f"Unexpected affected pytest projects: {mismatches}"


def test_prek_always_run_hook_executes_on_deletion_only_push(tmp_path: Path) -> None:
    """Prove `always_run = true` runs on deletion-only commits (unlike `files:` hooks)."""
    bare = tmp_path / "remote.git"
    repo = tmp_path / "repo"
    log_file = tmp_path / "hook.log"
    helper = tmp_path / "probe.py"
    helper.write_text(
        "import sys\n"
        f"with open({str(log_file)!r}, 'a', encoding='utf-8') as fh:\n"
        "    fh.write(sys.argv[1] + '\\n')\n",
        encoding="utf-8",
    )
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", str(bare))
    cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(helper))}"
    (repo / "prek.toml").write_text(
        'default_install_hook_types = ["pre-push"]\n'
        "[[repos]]\n"
        'repo = "local"\n'
        "hooks = [\n"
        f'  {{ id = "always", name = "always", entry = "{cmd} ALWAYS", language = "system", stages = ["pre-push"], pass_filenames = false, always_run = true }},\n'
        f'  {{ id = "filtered", name = "filtered", entry = "{cmd} FILTERED", language = "system", stages = ["pre-push"], files = "^libs/db/", pass_filenames = false }},\n'
        "]\n",
        encoding="utf-8",
    )
    (repo / "libs/db").mkdir(parents=True)
    (repo / "libs/db/example.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    _git(repo, "push", "-u", "origin", "main")

    mise_bin = os.environ.get("MISE") or "mise"
    install = subprocess.run(
        [mise_bin, "exec", "--", "prek", "install", "--hook-type", "pre-push"],
        cwd=repo,
        env=_git_env(),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert install.returncode == 0, install.stderr

    _git(repo, "rm", "libs/db/example.py")
    _git(repo, "commit", "-m", "delete db file")
    push = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "push", "origin", "main"],
        cwd=repo,
        env=_git_env(),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert push.returncode == 0, push.stderr
    ran = log_file.read_text(encoding="utf-8").splitlines()
    assert ran == ["ALWAYS"]


def test_real_nx_cli_show_projects_smoke() -> None:
    """Smoke-test the exact `nx show projects --affected -t test --json` CLI contract."""
    mise_bin = os.environ.get("MISE") or "mise"
    result = subprocess.run(
        [
            mise_bin,
            "exec",
            "--",
            "pnpm",
            "exec",
            "nx",
            "show",
            "projects",
            "--affected",
            "--files=libs/db/agent_director_db/base.py",
            "-t",
            "test",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    pytest_projects = set(PYTEST_AFFECTED.DEFAULT_PROJECTS)
    assert set(json.loads(result.stdout)) & pytest_projects == {
        "core",
        "db",
        "repo-tests",
    }

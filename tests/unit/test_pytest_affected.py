"""Tests for the pre-push affected pytest selector (`tools/scripts/pytest_affected.py`)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).absolute().parents[2]
SCRIPT = ROOT / "tools/scripts/pytest_affected.py"
ALL_PROJECTS = "core,sandbox-exec,contracts,db,repo-tests"


def _git_env() -> dict[str, str]:
    return {
        **os.environ,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }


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
    mise_bin = tmp_path / "fake-mise"
    mise_bin.write_text(
        f"""#!{sys.executable}
import json, sys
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
    repo: Path, mise_bin: Path, *extra: str
) -> subprocess.CompletedProcess[str]:
    env = {**_git_env(), "MISE": str(mise_bin)}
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
    )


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

    mise_bin, _ = _make_fake_mise(tmp_path, show_stdout='["db"]', run_exit=1)
    result = _run_script(repo, mise_bin)
    assert result.returncode == 1


def _nx_affected_pytest_projects(files: str) -> set[str]:
    result = subprocess.run(
        [
            "mise",
            "exec",
            "--",
            "pnpm",
            "exec",
            "nx",
            "show",
            "projects",
            "--affected",
            f"--files={files}",
            "-t",
            "test",
            "--json",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    pytest_projects = set(ALL_PROJECTS.split(","))
    return set(json.loads(result.stdout)) & pytest_projects


@pytest.mark.parametrize(
    ("changed_file", "expected"),
    [
        ("libs/db/agent_director_db/base.py", {"db", "repo-tests"}),
        ("libs/db/README.md", {"db"}),
        ("charts/platform/values.yaml", {"repo-tests"}),
        ("charts/platform/files/litellm_config.yaml", {"core", "repo-tests"}),
        ("docs/adr/009-release-and-promotion.md", set()),
        ("Makefile", {"repo-tests"}),
        ("prek.toml", {"repo-tests"}),
        (".github/workflows/infra-ci.yml", {"repo-tests"}),
        ("upgrades/README.md", {"repo-tests"}),
        ("tools/scripts/release.py", {"repo-tests"}),
        ("tools/contracts-codegen/generate.mjs", {"repo-tests"}),
        ("tools/toolkit-template/template/README.md", {"repo-tests"}),
    ],
)
def test_real_nx_graph_maps_files_to_expected_pytest_projects(
    changed_file: str, expected: set[str]
) -> None:
    assert _nx_affected_pytest_projects(changed_file) == expected

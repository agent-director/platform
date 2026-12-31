"""Unit tests for tools/scripts/release.py on fixture trees and fixture git repos."""

import base64
import difflib
import hashlib
import itertools
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, cast

import pytest

from scripts import images, release
from scripts.release import GitCommit, WorkingTree, read_versions, version_files

ROOT = Path(__file__).absolute().parents[2]
ZERO = "0.0.0"
VERSION_LINE = re.compile(r'[+-]\s*"?(app)?[Vv]ersion"?\s*[:=].*')


def write(root: Path, path: str, text: str) -> None:
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)


def make_tree(
    root: Path, version: str = ZERO, *, root_package_version: bool = True
) -> None:
    """A workspace with 4 uv projects (one via a glob), 2 npm packages and 2 charts."""
    write(
        root,
        "pyproject.toml",
        f'[project]\nname = "ws"\nversion = "{version}"\n\n'
        '[tool.uv.workspace]\nmembers = ["apps/core", "libs/*"]\n',
    )
    write(
        root,
        "apps/core/pyproject.toml",
        f'[project]\nname = "core"\nversion = "{version}"\n'
        'dependencies = [\n    "x",\n]\n\n'
        '[project.optional-dependencies]\ndev = ["y"]\n\n'
        '[tool.other]\nversion = "9.9.9"\n',
    )
    for name in ("a", "b"):
        write(
            root,
            f"libs/{name}/pyproject.toml",
            f'[project]\nname = "{name}"\nversion = "{version}"\n',
        )
    write(root, "libs/notes/README.md", "not a uv project\n")
    root_package: dict[str, object] = {"name": "ws", "private": True}
    if root_package_version:
        root_package["version"] = version
    root_package["scripts"] = {"build": "echo"}
    write(root, "package.json", json.dumps(root_package, indent=2) + "\n")
    write(
        root,
        "pnpm-workspace.yaml",
        "packages:\n  - apps/ui\n\nminimumReleaseAgeExclude:\n  - next@16.4.5\n",
    )
    write(
        root,
        "apps/ui/package.json",
        json.dumps({"name": "ui", "version": version, "private": True}, indent=2)
        + "\n",
    )
    write(root, "next@16.4.5/package.json", "{}\n")
    write(
        root,
        "charts/platform/Chart.yaml",
        "apiVersion: v2\nname: platform\ntype: application\n"
        f'version: {version}\nappVersion: "{version}"\n'
        'annotations:\n  agent-director.io/olm-schema-ref: "abc"\n',
    )
    write(
        root,
        "charts/substrate/Chart.yaml",
        "apiVersion: v2\nname: substrate\ntype: application\n"
        f'version: {version}\nappVersion: "{version}"\n',
    )


def version_values(root: Path) -> set[str | None]:
    return set(read_versions(WorkingTree(root)).values())


# Git stops looking for a repository when it reaches this directory, so a fixture
# directory without a .git of its own can never resolve to the enclosing checkout.
GIT_CEILING = os.pathsep.join(dict.fromkeys([str(ROOT), str(ROOT.resolve())]))

# Variables with which an outer git command (a hook, for one) points its children at
# its own repository, index or object store.
GIT_LOCATION = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
)


@pytest.fixture(autouse=True)
def git_env(monkeypatch: pytest.MonkeyPatch) -> None:
    isolate_git(monkeypatch)


def isolate_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every git command of a test, ours and release.py's, stays inside its fixture."""
    for name in GIT_LOCATION:
        monkeypatch.delenv(name, raising=False)
    for name, value in {
        "GIT_CEILING_DIRECTORIES": GIT_CEILING,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }.items():
        monkeypatch.setenv(name, value)


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(root: Path, subject: str, body: str = "") -> str:
    message = f"{subject}\n\n{body}" if body else subject
    git(root, "commit", "--allow-empty", "-m", message)
    return git(root, "rev-parse", "HEAD")


@pytest.fixture(scope="session")
def repo_template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The baseline repository, built once per worker and only ever copied."""
    template = tmp_path_factory.mktemp("repo-template")
    # The template sits inside this worktree too, so the isolation of every git
    # command applies to it as well.
    with pytest.MonkeyPatch.context() as patch:
        isolate_git(patch)
        git(template, "init", "-b", "main")
        make_tree(template)
        git(template, "add", ".")
        commit(template, "chore: baseline")
    return template


@pytest.fixture
def repo(tmp_path: Path, repo_template: Path, git_env: None) -> Path:
    """A fixture git repository at the baseline version, with one commit.

    Each test gets a copy of its own, including the object store, so nothing is shared.
    tmp_path sits inside this worktree, so only its own .git keeps git away from the
    real repository.
    """
    shutil.copytree(repo_template, tmp_path, symlinks=True, dirs_exist_ok=True)
    return tmp_path


def test_repo_fixture_is_a_private_copy_of_the_template(
    repo: Path, repo_template: Path
) -> None:
    assert repo != repo_template
    before = git(repo_template, "rev-parse", "HEAD")
    assert git(repo, "rev-parse", "HEAD") == before
    assert Path(git(repo, "rev-parse", "--show-toplevel")).resolve() == repo.resolve()
    assert (
        Path(git(repo, "rev-parse", "--absolute-git-dir")).resolve()
        == (repo / ".git").resolve()
    )
    commit(repo, "fix: only in the copy")
    write(repo, "extra.txt", "x\n")
    assert git(repo_template, "rev-parse", "HEAD") == before
    assert git(repo_template, "status", "--porcelain") == ""
    assert not (repo_template / "extra.txt").exists()
    assert git(repo, "rev-parse", "HEAD") != before


@pytest.fixture
def unrepositoried() -> Iterator[Path]:
    """A directory inside this checkout that holds no repository of its own."""
    cache = ROOT / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache, prefix="no-repository-") as name:
        yield Path(name)


def toplevel(directory: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )


def test_git_in_a_directory_without_a_repository_never_reaches_the_checkout(
    unrepositoried: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Without the ceiling the directory does resolve to this checkout (control).
    monkeypatch.delenv("GIT_CEILING_DIRECTORIES")
    assert Path(toplevel(unrepositoried).stdout.strip()).resolve() == ROOT.resolve()
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", GIT_CEILING)
    found = toplevel(unrepositoried)
    assert found.returncode != 0 and found.stdout == ""
    # release.py's own git calls inherit the same environment.
    with pytest.raises(release.ReleaseError, match="not a git repository"):
        release.git(unrepositoried, "rev-parse", "--show-toplevel")


def test_git_ignores_the_repository_an_outer_command_points_at(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in GIT_LOCATION:
        monkeypatch.setenv(name, "/outer")
    isolate_git(monkeypatch)
    assert [name for name in GIT_LOCATION if name in os.environ] == []


class FakeRunner:
    def __init__(self, *returncodes: int) -> None:
        self.calls: list[list[str]] = []
        self._returncodes = list(returncodes)

    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        returncode = self._returncodes.pop(0) if self._returncodes else 0
        stderr = "boom\n::error::injected" if returncode else ""
        return subprocess.CompletedProcess(list(argv), returncode, "", stderr)


# --- parse_version and error output ------------------------------------------


@pytest.mark.parametrize(
    ("text", "parsed"),
    [("0.0.0", (0, 0, 0)), ("1.20.3", (1, 20, 3)), ("10.0.100", (10, 0, 100))],
)
def test_parse_version_accepts_strict_versions(
    text: str, parsed: tuple[int, int, int]
) -> None:
    assert release.parse_version(text) == parsed


@pytest.mark.parametrize(
    "text",
    [
        "",
        "1.2",
        "1.2.3.4",
        "v1.2.3",
        " 1.2.3",
        "1.2.3 ",
        "01.2.3",
        "1.2.3-rc1",
        "1.2.3+build",
        "1.2.3\n",
        "1.2.3\nextra",
        "1.2.x",
        "١.2.3",
    ],
)
def test_parse_version_rejects_everything_else(text: str) -> None:
    with pytest.raises(ValueError, match="strict X.Y.Z"):
        release.parse_version(text)


@pytest.mark.parametrize("command", ["bump", "validate"])
def test_version_argument_errors_are_usage_errors(
    command: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        release.main([command, "1.2.3\n"], root=tmp_path)
    assert raised.value.code == 2
    assert "strict X.Y.Z" in capsys.readouterr().err


def test_one_line_escapes_control_characters() -> None:
    assert release.one_line("a\nb\r\x1b[0m::x") == "a\\nb\\r\\x1b[0m::x"
    assert release.one_line("plain text") == "plain text"


def test_operational_errors_exit_1_on_one_line(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert release.main(["check"], root=tmp_path) == 1
    error = capsys.readouterr().err
    assert error.startswith("release: ")
    assert error.count("\n") == 1


# --- Source ------------------------------------------------------------------


def test_source_implementations_agree(repo: Path) -> None:
    working = WorkingTree(repo)
    committed = GitCommit(repo, "HEAD")
    for pattern in ("libs/*/pyproject.toml", "charts/*/Chart.yaml", "package.json"):
        assert working.glob(pattern) == committed.glob(pattern)
    assert working.glob("libs/*/pyproject.toml") == [
        "libs/a/pyproject.toml",
        "libs/b/pyproject.toml",
    ]
    for path in ("pyproject.toml", "apps/core", "libs/a/pyproject.toml", "nope"):
        assert working.exists(path) == committed.exists(path)
    assert not working.exists("apps/core")
    assert working.read_bytes("package.json") == committed.read_bytes("package.json")


def test_source_glob_matches_segment_by_segment(tmp_path: Path) -> None:
    for path in ("a/b/c.txt", "a/c.txt", "a/b/d/c.txt", "x/b/c.txt"):
        write(tmp_path, path, "")
    assert WorkingTree(tmp_path).glob("a/*/c.txt") == ["a/b/c.txt"]
    assert WorkingTree(tmp_path).glob("*/b/c.txt") == ["a/b/c.txt", "x/b/c.txt"]
    assert release.match_files(["a/b/c.txt", "a/c.txt"], "a/*/c.txt") == ["a/b/c.txt"]


def test_source_read_text_keeps_crlf(repo: Path) -> None:
    (repo / "crlf.txt").write_bytes(b"a\r\nb\r\n")
    git(repo, "add", "crlf.txt")
    commit(repo, "chore: crlf")
    for source in (WorkingTree(repo), GitCommit(repo, "HEAD")):
        assert source.read_bytes("crlf.txt") == b"a\r\nb\r\n"
        assert source.read_text("crlf.txt") == "a\r\nb\r\n"


def test_source_git_commit_reads_the_commit_not_the_tree(repo: Path) -> None:
    assert release.main(["bump", "1.2.3", "--no-lock"], root=repo) == 0
    git(repo, "add", "-A")
    commit(repo, "chore(release): 1.2.3")
    assert set(read_versions(GitCommit(repo, "HEAD~1")).values()) == {ZERO}
    assert set(read_versions(GitCommit(repo, "HEAD")).values()) == {"1.2.3"}
    assert version_values(repo) == {"1.2.3"}


def test_source_git_commit_lists_the_files_of_its_own_commit(repo: Path) -> None:
    write(repo, "charts/extra/Chart.yaml", 'version: 0.0.0\nappVersion: "0.0.0"\n')
    git(repo, "add", "-A")
    commit(repo, "feat: adds a chart")
    before, after = GitCommit(repo, "HEAD~1"), GitCommit(repo, "HEAD")
    assert not before.exists("charts/extra/Chart.yaml")
    assert "charts/extra/Chart.yaml" not in before.glob("charts/*/Chart.yaml")
    assert "charts/extra/Chart.yaml" in after.glob("charts/*/Chart.yaml")
    assert after.exists("charts/extra/Chart.yaml")
    assert {f.path for f in version_files(after)} - {
        f.path for f in version_files(before)
    } == {"charts/extra/Chart.yaml"}
    with pytest.raises(FileNotFoundError):
        before.read_bytes("charts/extra/Chart.yaml")


def test_run_tool_runs_the_command_through_mise_from_the_repository_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[list[str], dict[str, object]]] = []

    def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 7, "out", "err")

    monkeypatch.setattr(release.subprocess, "run", fake_run)
    result = release.run_tool(["crane", "digest", "ref"])
    assert result.returncode == 7
    [(argv, kwargs)] = calls
    assert argv == ["mise", "exec", "--", "crane", "digest", "ref"]
    assert kwargs["cwd"] == release.ROOT
    assert kwargs["check"] is False


def test_source_missing_file_is_an_operational_error(repo: Path) -> None:
    for source in (WorkingTree(repo), GitCommit(repo, "HEAD")):
        with pytest.raises(FileNotFoundError):
            source.read_bytes("missing.txt")


def test_source_git_commit_rejects_option_like_revisions(repo: Path) -> None:
    with pytest.raises(ValueError, match="invalid revision"):
        GitCommit(repo, "--output=x")


# --- version_files -----------------------------------------------------------


def test_version_files_discovers_every_field(tmp_path: Path) -> None:
    make_tree(tmp_path)
    assert [(f.path, f.kind, f.key) for f in version_files(WorkingTree(tmp_path))] == [
        ("apps/core/pyproject.toml", "pyproject", "project.version"),
        ("apps/ui/package.json", "package-json", "version"),
        ("charts/platform/Chart.yaml", "chart", "appVersion"),
        ("charts/platform/Chart.yaml", "chart", "version"),
        ("charts/substrate/Chart.yaml", "chart", "appVersion"),
        ("charts/substrate/Chart.yaml", "chart", "version"),
        ("libs/a/pyproject.toml", "pyproject", "project.version"),
        ("libs/b/pyproject.toml", "pyproject", "project.version"),
        ("package.json", "package-json", "version"),
        ("pyproject.toml", "pyproject", "project.version"),
    ]


def test_version_files_ignores_decoy_lists_in_the_pnpm_workspace(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path)
    paths = {f.path for f in version_files(WorkingTree(tmp_path))}
    assert "next@16.4.5/package.json" not in paths


def test_version_files_agrees_between_sources(repo: Path) -> None:
    assert version_files(GitCommit(repo, "HEAD")) == version_files(WorkingTree(repo))


@pytest.mark.parametrize(
    ("member_file", "content", "message"),
    [
        (
            "pyproject.toml",
            '[project]\nversion = "0.0.0"\n[tool.uv.workspace]\nmembers = ["apps/gone"]\n',
            "'apps/gone'",
        ),
        (
            "pyproject.toml",
            '[project]\nversion = "0.0.0"\n[tool.uv.workspace]\nmembers = ["gone/*"]\n',
            "'gone/*'",
        ),
        (
            "pyproject.toml",
            '[project]\nversion = "0.0.0"\n[tool.uv.workspace]\nmembers = ["../out"]\n',
            "outside the repository",
        ),
        (
            "pnpm-workspace.yaml",
            "packages:\n  - apps/gone\n",
            "'apps/gone'",
        ),
        (
            "pnpm-workspace.yaml",
            "packages:\n  - /abs\n",
            "outside the repository",
        ),
    ],
)
def test_version_files_fails_closed_on_unresolvable_members(
    tmp_path: Path, member_file: str, content: str, message: str
) -> None:
    make_tree(tmp_path)
    write(tmp_path, member_file, content)
    with pytest.raises(ValueError, match=re.escape(message)):
        version_files(WorkingTree(tmp_path))


def test_version_files_accepts_a_comment_after_the_pnpm_packages_key(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path)
    write(tmp_path, "pnpm-workspace.yaml", "packages: # ours\n  - apps/ui\n")
    assert "apps/ui/package.json" in {
        f.path for f in version_files(WorkingTree(tmp_path))
    }


@pytest.mark.parametrize(
    "content",
    [
        "packages: [apps/ui]\n",
        "packages: []\n",
        '"packages":\n  - apps/ui\n',
        "'packages':\n  - apps/ui\n",
        "packages :\n  - apps/ui\n",
        "packages:\n",
        "packages:\nother:\n  - apps/ui\n",
        "packages: &anchor\n  - apps/ui\n",
    ],
)
def test_version_files_fails_closed_on_pnpm_packages_it_cannot_parse(
    tmp_path: Path, content: str
) -> None:
    make_tree(tmp_path)
    write(tmp_path, "pnpm-workspace.yaml", content)
    with pytest.raises(ValueError, match="pnpm-workspace.yaml"):
        version_files(WorkingTree(tmp_path))


def test_version_files_allows_a_pnpm_workspace_without_packages(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path)
    write(tmp_path, "pnpm-workspace.yaml", "allowBuilds:\n  nx: false\n")
    assert "apps/ui/package.json" not in {
        f.path for f in version_files(WorkingTree(tmp_path))
    }


def test_version_files_expands_pnpm_globs_and_stops_at_the_next_key(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path)
    write(tmp_path, "tools/one/package.json", "{}\n")
    write(tmp_path, "tools/two/package.json", "{}\n")
    write(tmp_path, "tools/empty/README.md", "")
    write(
        tmp_path,
        "pnpm-workspace.yaml",
        "# comment\npackages:\n  - apps/ui\n\n  # inner\n  - tools/*\nallowBuilds:\n  - apps/gone\n",
    )
    paths = {f.path for f in version_files(WorkingTree(tmp_path))}
    assert {
        "apps/ui/package.json",
        "tools/one/package.json",
        "tools/two/package.json",
    } <= paths
    assert "tools/empty/package.json" not in paths


# --- read_versions and check -------------------------------------------------


def test_read_versions_reads_every_kind(tmp_path: Path) -> None:
    make_tree(tmp_path, "1.2.3")
    values = read_versions(WorkingTree(tmp_path))
    assert len(values) == 10
    assert set(values.values()) == {"1.2.3"}


def test_read_versions_treats_a_missing_key_as_none(tmp_path: Path) -> None:
    make_tree(tmp_path, root_package_version=False)
    write(tmp_path, "libs/a/pyproject.toml", '[project]\nname = "a"\n')
    write(tmp_path, "charts/substrate/Chart.yaml", "apiVersion: v2\nversion: 0.0.0\n")
    missing = {
        (field.path, field.key)
        for field, value in read_versions(WorkingTree(tmp_path)).items()
        if value is None
    }
    assert missing == {
        ("package.json", "version"),
        ("libs/a/pyproject.toml", "project.version"),
        ("charts/substrate/Chart.yaml", "appVersion"),
    }


def test_read_versions_rejects_duplicate_chart_keys(tmp_path: Path) -> None:
    make_tree(tmp_path)
    chart = tmp_path / "charts/platform/Chart.yaml"
    chart.write_text(chart.read_text() + 'appVersion: "0.0.0"\n')
    with pytest.raises(ValueError, match="charts/platform/Chart.yaml:appVersion"):
        read_versions(WorkingTree(tmp_path))


@pytest.mark.parametrize(
    ("key", "extra"),
    [
        ("appVersion", "appVersion: 1.0.1"),
        ("appVersion", "appVersion : '1.0.1'"),
        ("version", 'version: "1.0.1" # x'),
        ("version", "version:   1.0.1"),
        ("version", "version : 1.0.1"),
        ("appVersion", '"appVersion": "1.0.1"'),
        ("version", "'version': 1.0.1"),
        ("version", '"version" : 1.0.1'),
    ],
)
def test_chart_keys_in_a_second_form_are_duplicates(
    tmp_path: Path, key: str, extra: str
) -> None:
    make_tree(tmp_path)
    chart = tmp_path / "charts/platform/Chart.yaml"
    chart.write_text(chart.read_text() + extra + "\n")
    with pytest.raises(ValueError, match=f"charts/platform/Chart.yaml:{key}"):
        read_versions(WorkingTree(tmp_path))
    assert release.main(["check"], root=tmp_path) == 1
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 1


@pytest.mark.parametrize(
    ("key", "line"),
    [
        ("appVersion", "appVersion: 0.0.0"),
        ("appVersion", 'appVersion: "0.0.0" # pinned'),
        ("version", 'version: "0.0.0"'),
        ("version", "version: 0.0.0 # pinned"),
        ("version", "version:"),
        ("appVersion", 'appVersion : "0.0.0"'),
        ("appVersion", '"appVersion": "0.0.0"'),
        ("version", "'version': 0.0.0"),
    ],
)
def test_a_lone_chart_key_in_an_unsupported_form_is_an_error_not_missing(
    tmp_path: Path, key: str, line: str
) -> None:
    make_tree(tmp_path)
    chart = tmp_path / "charts/platform/Chart.yaml"
    chart.write_text(
        "\n".join(
            line if row.startswith(f"{key}:") else row
            for row in chart.read_text().splitlines()
        )
        + "\n"
    )
    with pytest.raises(ValueError, match=f"charts/platform/Chart.yaml:{key}"):
        read_versions(WorkingTree(tmp_path))
    with pytest.raises(ValueError, match=f"charts/platform/Chart.yaml:{key}"):
        release.render_bump(WorkingTree(tmp_path), "1.2.3")


def test_indented_chart_keys_are_not_top_level_keys(tmp_path: Path) -> None:
    make_tree(tmp_path)
    chart = tmp_path / "charts/platform/Chart.yaml"
    chart.write_text(chart.read_text() + "  version: 9.9.9\n  appVersion: 9.9.9\n")
    assert version_values(tmp_path) == {ZERO}


def test_read_versions_rejects_duplicate_json_keys_and_non_strings(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path)
    write(tmp_path, "apps/ui/package.json", '{"version": "0.0.0", "version": "1.0.0"}')
    with pytest.raises(ValueError, match="duplicate key 'version'"):
        read_versions(WorkingTree(tmp_path))
    write(tmp_path, "apps/ui/package.json", '{"version": 1}')
    with pytest.raises(ValueError, match="not a string"):
        read_versions(WorkingTree(tmp_path))


def test_check_passes_when_every_field_is_equal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path)
    assert release.main(["check"], root=tmp_path) == 0
    assert release.main(["check", "--version", ZERO], root=tmp_path) == 0
    assert capsys.readouterr().out == ""


def test_check_names_a_divergent_field(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path)
    chart = tmp_path / "charts/platform/Chart.yaml"
    chart.write_text(
        chart.read_text().replace('appVersion: "0.0.0"', 'appVersion: "1.0.1"')
    )
    assert release.main(["check"], root=tmp_path) == 1
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 10
    assert "charts/platform/Chart.yaml:appVersion=1.0.1" in lines
    assert "pyproject.toml:project.version=0.0.0" in lines
    assert release.main(["check", "--version", ZERO], root=tmp_path) == 1
    assert capsys.readouterr().out.splitlines() == [
        "charts/platform/Chart.yaml:appVersion=1.0.1"
    ]


def test_check_reports_a_missing_key_as_a_mismatch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path, root_package_version=False)
    assert release.main(["check"], root=tmp_path) == 1
    assert "package.json:version=<missing>" in capsys.readouterr().out.splitlines()
    assert release.main(["check", "--version", ZERO], root=tmp_path) == 1
    assert capsys.readouterr().out.splitlines() == ["package.json:version=<missing>"]


def test_check_json_lists_every_field_even_on_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path, root_package_version=False)
    assert release.main(["check", "--format", "json"], root=tmp_path) == 1
    output = capsys.readouterr().out
    assert output.count("\n") == 1
    fields = json.loads(output)
    assert len(fields) == 10
    assert {
        "path": "package.json",
        "kind": "package-json",
        "key": "version",
        "value": None,
    } in fields
    assert {
        "path": "pyproject.toml",
        "kind": "pyproject",
        "key": "project.version",
        "value": ZERO,
    } in fields


def test_check_escapes_untrusted_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path)
    write(tmp_path, "apps/ui/package.json", json.dumps({"version": "1\n::error::x"}))
    assert release.main(["check"], root=tmp_path) == 1
    lines = capsys.readouterr().out.splitlines()
    assert "apps/ui/package.json:version=1\\n::error::x" in lines
    assert not any(line.startswith("::") for line in lines)


# --- bump --------------------------------------------------------------------


def snapshot(root: Path) -> dict[str, bytes]:
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".git" not in path.relative_to(root).parts
    }


def changed_lines(before: dict[str, bytes], after: dict[str, bytes]) -> list[str]:
    changed: list[str] = []
    for path, old in before.items():
        diff = difflib.unified_diff(
            old.decode().splitlines(),
            after[path].decode().splitlines(),
            lineterm="",
            n=0,
        )
        changed += [
            line
            for line in diff
            if line[:1] in "+-" and not line.startswith(("+++", "---"))
        ]
    return changed


def test_bump_sets_every_field_and_changes_only_version_lines(tmp_path: Path) -> None:
    make_tree(tmp_path)
    before = snapshot(tmp_path)
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 0
    assert version_values(tmp_path) == {"1.2.3"}
    after = snapshot(tmp_path)
    assert after.keys() == before.keys()
    lines = changed_lines(before, after)
    assert len(lines) == 2 * 10
    assert all(VERSION_LINE.fullmatch(line) for line in lines)
    assert b'version = "9.9.9"' in after["apps/core/pyproject.toml"]


def test_bump_inserts_the_root_package_version_after_private(tmp_path: Path) -> None:
    make_tree(tmp_path, root_package_version=False)
    assert release.main(["bump", "0.0.0", "--no-lock"], root=tmp_path) == 0
    assert list(json.loads((tmp_path / "package.json").read_text())) == [
        "name",
        "private",
        "version",
        "scripts",
    ]
    assert version_values(tmp_path) == {ZERO}


def test_bump_may_lower_the_version(tmp_path: Path) -> None:
    make_tree(tmp_path, "1.0.1")
    assert release.main(["bump", ZERO, "--no-lock"], root=tmp_path) == 0
    assert version_values(tmp_path) == {ZERO}


def test_bump_to_the_current_version_writes_nothing(tmp_path: Path) -> None:
    make_tree(tmp_path)
    before = snapshot(tmp_path)
    assert release.main(["bump", ZERO, "--no-lock"], root=tmp_path) == 0
    assert snapshot(tmp_path) == before


def test_bump_keeps_file_modes_and_leaves_no_temporary_files(tmp_path: Path) -> None:
    make_tree(tmp_path)
    (tmp_path / "pyproject.toml").chmod(0o640)
    names = {path.name for path in tmp_path.rglob("*")}
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 0
    assert (tmp_path / "pyproject.toml").stat().st_mode & 0o777 == 0o640
    assert {path.name for path in tmp_path.rglob("*")} == names


def test_bump_refuses_symlinked_targets_before_writing_anything(tmp_path: Path) -> None:
    make_tree(tmp_path)
    elsewhere = tmp_path / "elsewhere.toml"
    elsewhere.write_text('[project]\nname = "a"\nversion = "0.0.0"\n')
    (tmp_path / "libs/a/pyproject.toml").unlink()
    (tmp_path / "libs/a/pyproject.toml").symlink_to(elsewhere)
    before = snapshot(tmp_path)
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 1
    assert snapshot(tmp_path) == before
    assert (tmp_path / "libs/a/pyproject.toml").is_symlink()


def test_bump_refuses_a_member_directory_that_leads_outside_the_checkout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root, outside = tmp_path / "checkout", tmp_path / "outside"
    make_tree(root)
    (root / "libs/a").rename(outside)
    (root / "libs/a").symlink_to(outside, target_is_directory=True)
    before = snapshot(tmp_path)
    assert release.main(["bump", "1.2.3", "--no-lock"], root=root) == 1
    assert "libs/a/pyproject.toml" in capsys.readouterr().err
    assert snapshot(tmp_path) == before


def test_bump_refuses_a_linked_lockfile_unless_it_leaves_the_lock_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # `uv lock` writes through the link, so the refusal has to come before it runs.
    root = tmp_path / "checkout"
    make_tree(root)
    write(tmp_path, "outside.lock", "version = 1\n")
    (root / "uv.lock").symlink_to(tmp_path / "outside.lock")
    before = snapshot(tmp_path)
    runner = FakeRunner()
    assert release.main(["bump", "1.2.3"], root=root, runner=runner) == 1
    assert "uv.lock" in capsys.readouterr().err
    assert runner.calls == []
    assert snapshot(tmp_path) == before
    assert release.main(["bump", "1.2.3", "--no-lock"], root=root) == 0
    assert version_values(root) == {"1.2.3"}


def test_bump_works_in_a_checkout_that_is_reached_through_a_link(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path / "checkout")
    (tmp_path / "link").symlink_to("checkout", target_is_directory=True)
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path / "link") == 0
    assert version_values(tmp_path / "checkout") == {"1.2.3"}


PROJECT_EXAMPLE = '[project]\nname = "example"\nversion = "0.0.0"\n'


@pytest.mark.parametrize("quotes", ['"""', "'''"])
def test_bump_edits_the_real_version_not_an_example_in_a_string(
    tmp_path: Path, quotes: str
) -> None:
    make_tree(tmp_path)
    example = f"[tool.docs]\nexample = {quotes}\n{PROJECT_EXAMPLE}{quotes}\n\n"
    real = '[project]\nname = "a"\nversion = "{}"\n'
    write(tmp_path, "libs/a/pyproject.toml", example + real.format(ZERO))
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 0
    assert (tmp_path / "libs/a/pyproject.toml").read_text() == (
        example + real.format("1.2.3")
    )


@pytest.mark.parametrize("current", ["1.2.3-probe", "1.2.3"])
def test_bump_does_not_mistake_an_example_for_a_version_it_already_has(
    tmp_path: Path, current: str
) -> None:
    make_tree(tmp_path)
    example = f'[tool.docs]\nexample = """\n{PROJECT_EXAMPLE}"""\n\n'
    real = '[project]\nname = "a"\nversion = "{}"\n'
    write(tmp_path, "libs/a/pyproject.toml", example + real.format(current))
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 0
    assert (tmp_path / "libs/a/pyproject.toml").read_text() == (
        example + real.format("1.2.3")
    )


def test_bump_fails_when_only_an_example_in_a_string_has_a_version_line(
    tmp_path: Path,
) -> None:
    make_tree(tmp_path)
    write(
        tmp_path,
        "libs/a/pyproject.toml",
        f'[tool.docs]\nexample = """\n{PROJECT_EXAMPLE}"""\n\n'
        '[project]\nname = "a"\ndynamic = ["version"]\n',
    )
    before = snapshot(tmp_path)
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 1
    assert snapshot(tmp_path) == before


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("libs/a/pyproject.toml", '[project]\nname = "a"\n'),
        ("libs/a/pyproject.toml", '[tool.x]\nversion = "0.0.0"\n'),
        ("charts/platform/Chart.yaml", "apiVersion: v2\nversion: 0.0.0\n"),
    ],
)
def test_bump_fails_when_a_version_line_cannot_be_found(
    tmp_path: Path, path: str, content: str
) -> None:
    make_tree(tmp_path)
    write(tmp_path, path, content)
    before = snapshot(tmp_path)
    assert release.main(["bump", "1.2.3", "--no-lock"], root=tmp_path) == 1
    assert snapshot(tmp_path) == before


def test_bump_locks_and_checks_the_lock(tmp_path: Path) -> None:
    make_tree(tmp_path)
    runner = FakeRunner()
    assert release.main(["bump", "1.2.3"], root=tmp_path, runner=runner) == 0
    assert runner.calls == [["uv", "lock"], ["uv", "lock", "--check"]]
    skipped = FakeRunner()
    assert (
        release.main(["bump", "1.2.4", "--no-lock"], root=tmp_path, runner=skipped) == 0
    )
    assert skipped.calls == []


@pytest.mark.parametrize(
    ("codes", "failed"), [((1,), "uv lock"), ((0, 1), "uv lock --check")]
)
def test_bump_names_the_failed_command(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    codes: tuple[int, ...],
    failed: str,
) -> None:
    make_tree(tmp_path)
    assert (
        release.main(["bump", "1.2.3"], root=tmp_path, runner=FakeRunner(*codes)) == 1
    )
    error = capsys.readouterr().err
    assert f"`{failed}` failed" in error
    assert error.count("\n") == 1


def test_render_bump_is_pure_and_covers_every_version_file(tmp_path: Path) -> None:
    make_tree(tmp_path)
    before = snapshot(tmp_path)
    rendered = release.render_bump(WorkingTree(tmp_path), "4.5.6")
    assert snapshot(tmp_path) == before
    assert set(rendered) == {f.path for f in version_files(WorkingTree(tmp_path))}
    assert rendered["charts/platform/Chart.yaml"].decode().count("4.5.6") == 2


def test_render_bump_of_the_real_tree_changes_only_version_lines() -> None:
    source = WorkingTree(ROOT)
    rendered = release.render_bump(source, "9.9.9")
    before = {path: source.read_bytes(path) for path in rendered}
    lines = changed_lines(before, rendered)
    assert lines
    assert all(VERSION_LINE.fullmatch(line) for line in lines)


# --- validate and suggest ----------------------------------------------------


def tag(root: Path, name: str) -> None:
    git(root, "tag", name)


def validate(root: Path, *args: str) -> int:
    return release.main(["validate", *args], root=root)


def test_validate_requires_x_above_every_release_tag(repo: Path) -> None:
    tag(repo, "v0.0.1")
    assert validate(repo, "0.0.1") == 1
    assert validate(repo, "0.0.0") == 1
    assert validate(repo, "0.0.2") == 0


def test_validate_without_tags_requires_more_than_the_baseline(repo: Path) -> None:
    assert validate(repo, "0.0.0") == 1
    assert validate(repo, "0.0.1") == 0


def test_validate_ignores_non_release_tags(repo: Path) -> None:
    for name in ("graph-latest", "v1.0.0-rc1", "v01.0.0", "v1.0", "release-9.9.9"):
        tag(repo, name)
    assert validate(repo, "0.0.1") == 0


def test_validate_compares_against_the_version_in_the_files(repo: Path) -> None:
    assert release.main(["bump", "1.0.0", "--no-lock"], root=repo) == 0
    assert validate(repo, "1.0.0") == 1
    assert validate(repo, "0.9.0") == 1
    assert validate(repo, "1.0.1") == 0


def test_validate_orders_tags_numerically_not_textually(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tag(repo, "v0.9.0")
    tag(repo, "v0.10.0")
    commit(repo, "fix: after the latest tag")
    assert validate(repo, "0.9.1") == 1
    assert validate(repo, "0.9.1", "--tag-order-only") == 1
    assert validate(repo, "0.10.1") == 0
    assert suggest(repo, capsys)[-2] == "commits since v0.10.0: 1"


def test_validate_uses_the_highest_version_in_a_mixed_tree(repo: Path) -> None:
    make_tree(repo, root_package_version=False)
    write(repo, "libs/a/pyproject.toml", '[project]\nname = "a"\nversion = "1.0.0"\n')
    assert validate(repo, "0.5.0") == 1
    assert validate(repo, "1.0.0") == 1
    assert validate(repo, "1.0.1") == 0


def test_validate_rejects_a_version_that_was_already_prepared(repo: Path) -> None:
    commit(repo, "chore(release): 0.0.2 (#7)")
    commit(repo, 'Revert "chore(release): 0.0.2 (#7)"')
    assert validate(repo, "0.0.2") == 1
    assert validate(repo, "0.0.3") == 0


@pytest.mark.parametrize(
    "subject", ["chore(release): 0.0.2", "chore(release): 0.0.2 (#12)"]
)
def test_validate_matches_the_prepared_subject_with_or_without_a_pr_number(
    repo: Path, subject: str
) -> None:
    commit(repo, subject)
    assert validate(repo, "0.0.2") == 1


def test_validate_prepared_rule_follows_the_first_parent_chain_only(repo: Path) -> None:
    git(repo, "checkout", "-b", "side")
    commit(repo, "chore(release): 0.0.2")
    git(repo, "checkout", "main")
    commit(repo, "chore: on main")
    git(repo, "merge", "--no-ff", "side", "-m", "Merge side")
    assert validate(repo, "0.0.2") == 0


def test_validate_tag_order_only_skips_the_file_and_prepared_rules(repo: Path) -> None:
    assert release.main(["bump", "0.0.2", "--no-lock"], root=repo) == 0
    commit(repo, "chore(release): 0.0.2 (#7)")
    tag(repo, "v0.0.1")
    assert validate(repo, "0.0.2") == 1
    assert validate(repo, "0.0.2", "--tag-order-only") == 0
    assert validate(repo, "0.0.1", "--tag-order-only") == 1
    tag(repo, "v0.0.3")
    assert validate(repo, "0.0.2", "--tag-order-only") == 1


def suggest(repo: Path, capsys: pytest.CaptureFixture[str]) -> list[str]:
    capsys.readouterr()
    assert release.main(["suggest"], root=repo) == 0
    return capsys.readouterr().out.splitlines()


@pytest.mark.parametrize(
    ("subject", "body", "expected"),
    [
        ("feat(api): adds a thing", "", "suggested bump: minor (0.1.0)"),
        ("fix: repairs a thing", "", "suggested bump: patch (0.0.1)"),
        ("perf: speeds a thing", "", "suggested bump: patch (0.0.1)"),
        ("chore(deps): update dependency x", "", "suggested bump: patch (0.0.1)"),
        ("chore(ci): tweak", "", "suggested bump: none"),
        ("docs: words", "", "suggested bump: none"),
        ("feat!: reshapes", "", "suggested bump: minor (0.1.0)"),
        ("fix(api)!: reshapes", "", "suggested bump: minor (0.1.0)"),
        ("refactor: moves", "BREAKING CHANGE: gone", "suggested bump: minor (0.1.0)"),
        ("refactor: moves", "BREAKING-CHANGE: gone", "suggested bump: minor (0.1.0)"),
        ("refactor: BREAKING CHANGE: not a footer", "", "suggested bump: none"),
    ],
)
def test_suggest_classifies_commits_below_1_0_0(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    subject: str,
    body: str,
    expected: str,
) -> None:
    commit(repo, subject, body)
    assert suggest(repo, capsys)[-1] == expected


def test_suggest_bumps_major_for_breaking_changes_from_1_0_0(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tag(repo, "v1.2.3")
    commit(repo, "feat!: reshapes")
    commit(repo, "fix: small")
    assert suggest(repo, capsys)[-1] == "suggested bump: major (2.0.0)"


def test_suggest_takes_the_highest_level_after_the_latest_tag(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, "feat!: before the tag")
    tag(repo, "v0.1.0")
    tag(repo, "v0.0.9")
    commit(repo, "fix: one")
    commit(repo, "feat: two")
    lines = suggest(repo, capsys)
    assert lines[-1] == "suggested bump: minor (0.2.0)"
    assert lines[-2] == "commits since v0.1.0: 2"
    assert not any("before the tag" in line for line in lines)


def test_suggest_covers_the_whole_history_without_a_tag(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, "fix: one")
    lines = suggest(repo, capsys)
    assert "commits since the beginning: 2" in lines
    assert lines[-1] == "suggested bump: patch (0.0.1)"


def prepare(root: Path, version: str, number: int) -> None:
    """Merge a release commit, as a squash merge of the release PR does."""
    assert release.main(["bump", version, "--no-lock"], root=root) == 0
    git(root, "add", ".")
    commit(root, f"chore(release): {version} (#{number})")


def after_no_release(repo: Path) -> None:
    commit(repo, "fix: one")


def after_a_normal_release(repo: Path) -> None:
    prepare(repo, "0.0.1", 1)
    tag(repo, "v0.0.1")
    commit(repo, "fix: one")


def after_a_skipped_version(repo: Path) -> None:
    after_a_normal_release(repo)
    prepare(repo, "0.0.2", 2)
    commit(repo, "fix: the reason it was skipped")


def after_a_skipped_version_and_a_feature(repo: Path) -> None:
    after_a_normal_release(repo)
    prepare(repo, "0.1.0", 2)
    commit(repo, "feat: new")


def after_a_reverted_release_commit(repo: Path) -> None:
    prepare(repo, "0.0.1", 1)
    git(repo, "revert", "--no-edit", "HEAD")
    commit(repo, "fix: one")


def after_two_reverted_release_commits(repo: Path) -> None:
    after_a_reverted_release_commit(repo)
    prepare(repo, "0.0.2", 2)
    git(repo, "revert", "--no-edit", "HEAD")
    commit(repo, "fix: two")


def after_a_reverted_higher_release_commit(repo: Path) -> None:
    prepare(repo, "0.0.5", 1)
    git(repo, "revert", "--no-edit", "HEAD")
    commit(repo, "fix: one")


SUGGEST_HISTORIES = [
    pytest.param(after_no_release, "patch (0.0.1)", id="no tags"),
    pytest.param(after_a_normal_release, "patch (0.0.2)", id="normal release"),
    pytest.param(after_a_skipped_version, "patch (0.0.3)", id="skipped version"),
    pytest.param(
        after_a_skipped_version_and_a_feature, "minor (0.1.1)", id="skipped minor"
    ),
    pytest.param(
        after_a_reverted_release_commit, "patch (0.0.2)", id="reverted release commit"
    ),
    pytest.param(
        after_two_reverted_release_commits,
        "patch (0.0.3)",
        id="two reverted release commits",
    ),
    # Only the prepared version itself is refused: 0.0.1 is still free.
    pytest.param(
        after_a_reverted_higher_release_commit,
        "patch (0.0.1)",
        id="reverted higher release commit",
    ),
]


def suggested_line(suggestion: str) -> str:
    return f"Suggested bump when this release was prepared: {suggestion}"


@pytest.mark.parametrize(("history", "expected"), SUGGEST_HISTORIES)
def test_suggest_never_prints_a_version_that_validate_refuses(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    history: Callable[[Path], None],
    expected: str,
) -> None:
    history(repo)
    line = suggest(repo, capsys)[-1]
    assert line == f"suggested bump: {expected}"
    version = line.split("(")[1].rstrip(")")
    assert validate(repo, version) == 0
    assert suggest_markdown(repo, capsys)[0][-1] == suggested_line(expected)


@pytest.mark.parametrize(("history", "expected"), SUGGEST_HISTORIES)
@pytest.mark.parametrize("prepared", ["suggested", "higher"])
def test_suggest_reads_the_committed_versions_not_a_bumped_working_tree(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    history: Callable[[Path], None],
    expected: str,
    prepared: str,
) -> None:
    # Release Prepare bumps the files and then builds the pull request body in the same
    # checkout. The bump is not committed there, and the suggestion must not move
    # past it.
    history(repo)
    version = expected.split("(")[1].rstrip(")")
    major, minor, patch = release.parse_version(version)
    target = version if prepared == "suggested" else f"{major}.{minor}.{patch + 5}"
    assert release.main(["bump", target, "--no-lock"], root=repo) == 0
    assert git(repo, "status", "--porcelain")
    assert suggest(repo, capsys)[-1] == f"suggested bump: {expected}"
    assert suggest_markdown(repo, capsys)[0][-1] == suggested_line(expected)


def test_validate_still_reads_the_working_tree(repo: Path) -> None:
    # Release Prepare validates a clean checkout; the bumped files are then refused.
    assert release.main(["bump", "0.0.1", "--no-lock"], root=repo) == 0
    assert validate(repo, "0.0.1") == 1
    assert validate(repo, "0.0.2") == 0


def test_suggest_wraps_untrusted_subjects_in_a_stop_commands_block(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, "fix: ::set-output name=x::y")
    first = suggest(repo, capsys)
    start = next(
        i for i, line in enumerate(first) if line.startswith("::stop-commands::")
    )
    token = first[start].removeprefix("::stop-commands::")
    end = first.index(f"::{token}::")
    block = first[start + 1 : end]
    assert any("::set-output name=x::y" in line for line in block)
    outside = first[:start] + first[end + 1 :]
    assert not any(line.startswith("::") for line in outside)
    second = suggest(repo, capsys)
    assert second[0] != first[start]


def test_changes_follow_the_first_parent_chain_and_keep_bodies(repo: Path) -> None:
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-b", "side")
    commit(repo, "feat: on the side")
    git(repo, "checkout", "main")
    commit(repo, "fix: on main", "BREAKING CHANGE: details\nsecond line")
    git(repo, "merge", "--no-ff", "side", "-m", "Merge side")
    found = release.changes(repo, None, "HEAD")
    assert [c.subject for c in found] == [
        "Merge side",
        "fix: on main",
        "chore: baseline",
    ]
    assert found[1].body.startswith("BREAKING CHANGE: details\nsecond line")
    assert found[2].sha == base
    assert all(release.SHA40.fullmatch(c.sha) for c in found)


def suggest_markdown(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> tuple[list[str], str]:
    capsys.readouterr()
    assert release.main(["suggest", "--format", "markdown"], root=repo) == 0
    captured = capsys.readouterr()
    return captured.out.splitlines(), captured.err


def test_suggest_markdown_has_no_stop_commands_markers(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, "feat: one")
    lines, err = suggest_markdown(repo, capsys)
    assert not any("::" in line for line in lines)
    assert err == ""
    assert lines[0] == "## Commits"
    assert lines[-1] == suggested_line("minor (0.1.0)")


def test_suggest_markdown_puts_every_subject_in_a_code_span(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    subjects = [
        "fix: @user see #1 https://example.com [x](y)",
        "fix: a | b `tick` ``two``",
        "fix: ::set-output name=x::y",
    ]
    for subject in subjects:
        commit(repo, subject)
    lines, _ = suggest_markdown(repo, capsys)
    bullets = [line for line in lines if line.startswith("- ")]
    assert len(bullets) == len(subjects) + 1
    for subject in subjects:
        (bullet,) = (line for line in bullets if release.md_code(subject) in line)
        assert bullet.startswith(f"- {release.md_code(subject)} (")
    # Nothing outside a code span may reach the rendered text.
    stripped = [
        re.sub(r"(`+)(?:(?!\1).)+?\1", "", line, flags=re.DOTALL) for line in bullets
    ]
    assert not any(re.search(r"[@#:\[]|https?", line) for line in stripped)


SKIP_DIRECTIVES = [
    "[skip ci]",
    "[ci skip]",
    "[no ci]",
    "[skip actions]",
    "[actions skip]",
]
# GitHub reads these from the squash commit message, which is the PR body.
SKIP_DIRECTIVE = re.compile(
    "|".join(re.escape(item) for item in SKIP_DIRECTIVES), re.IGNORECASE
)


@pytest.mark.parametrize("directive", SKIP_DIRECTIVES)
def test_suggest_markdown_neutralises_each_ci_skip_directive(
    repo: Path, capsys: pytest.CaptureFixture[str], directive: str
) -> None:
    commit(repo, f"docs: typo {directive}")
    lines, _ = suggest_markdown(repo, capsys)
    assert SKIP_DIRECTIVE.search("\n".join(lines)) is None
    # The subject stays readable: only the brackets change.
    (bullet,) = (line for line in lines if "docs: typo" in line)
    assert f"docs: typo ({directive[1:-1]})" in bullet


def test_suggest_markdown_neutralises_directives_in_any_spelling_or_mix(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    subjects = [
        "fix: " + " ".join(SKIP_DIRECTIVES),
        "fix: [SKIP CI] [Ci Skip] x",
        "fix: [[skip ci]] [skip ci][skip ci]",
        # md_code turns a control character into a space, which would make a directive.
        "fix: [skip\tci] [no\x0bci]",
    ]
    for subject in subjects:
        commit(repo, subject)
    lines, _ = suggest_markdown(repo, capsys)
    assert SKIP_DIRECTIVE.search("\n".join(lines)) is None
    assert sum(line.startswith("- ") for line in lines) == len(subjects) + 1
    assert any(
        "fix: (skip ci) (ci skip) (no ci) (skip actions) (actions skip)" in x
        for x in lines
    )


def test_suggest_markdown_leaves_other_brackets_alone(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, "fix: [skip] [ci] [skip ci now] [skipci] (skip ci)")
    lines, _ = suggest_markdown(repo, capsys)
    assert any(
        release.md_code("fix: [skip] [ci] [skip ci now] [skipci] (skip ci)") in line
        for line in lines
    )


def test_suggest_text_keeps_the_subject_as_written(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The log is never a commit message; only the markdown format is.
    commit(repo, "docs: typo [skip ci]")
    assert any(line.endswith("docs: typo [skip ci]") for line in suggest(repo, capsys))


def test_suggest_markdown_names_the_previous_tag_and_each_level(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(repo, "feat!: before the tag")
    tag(repo, "v0.1.0")
    commit(repo, "fix: one")
    commit(repo, "docs: two")
    lines, _ = suggest_markdown(repo, capsys)
    assert lines[0] == "## Commits since v0.1.0"
    assert [line.split("(")[-1].rstrip(")").split(", ")[-1] for line in lines[2:4]] == [
        "none",
        "patch",
    ]
    assert lines[-1] == suggested_line("patch (0.1.1)")
    assert not any("before the tag" in line for line in lines)


def test_suggest_markdown_caps_a_long_history(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The baseline commit and the imported ones.
    fast_import(repo, release.FIRST_RELEASE_CHANGES + 20)
    lines, _ = suggest_markdown(repo, capsys)
    assert sum(line.startswith("- ") for line in lines) == release.FIRST_RELEASE_CHANGES
    assert "...and 21 more" in lines
    assert lines[-1] == suggested_line("patch (0.0.1)")


def test_suggest_rejects_an_unknown_format(repo: Path) -> None:
    with pytest.raises(SystemExit) as raised:
        release.main(["suggest", "--format", "html"], root=repo)
    assert raised.value.code == 2


def test_check_list_files_prints_the_sorted_unique_version_file_paths(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path)
    # Every discovered file is named once, although a chart has two fields.
    defined = [
        "apps/core/pyproject.toml",
        "apps/ui/package.json",
        "charts/platform/Chart.yaml",
        "charts/substrate/Chart.yaml",
        "libs/a/pyproject.toml",
        "libs/b/pyproject.toml",
        "package.json",
        "pyproject.toml",
    ]
    assert release.main(["check", "--list-files"], root=tmp_path) == 0
    out = capsys.readouterr().out
    assert out == "".join(f"{path}\n" for path in defined)
    fields = len(version_files(WorkingTree(tmp_path)))
    assert fields > len(defined)


def test_check_list_files_does_not_compare_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    make_tree(tmp_path, root_package_version=False)
    write(
        tmp_path, "libs/a/pyproject.toml", '[project]\nname = "a"\nversion = "9.9.9"\n'
    )
    assert release.main(["check", "--list-files"], root=tmp_path) == 0
    assert "libs/a/pyproject.toml\n" in capsys.readouterr().out.splitlines(True)


def test_check_list_files_matches_the_real_tree(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert release.main(["check", "--list-files"], root=ROOT) == 0
    expected = sorted({field.path for field in read_versions(WorkingTree(ROOT))})
    assert capsys.readouterr().out.splitlines() == expected


@pytest.mark.parametrize(
    "extra", [["--version", "0.0.1"], ["--format", "json"], ["--format", "text"]]
)
def test_check_list_files_excludes_version_and_format(
    tmp_path: Path, extra: list[str]
) -> None:
    make_tree(tmp_path)
    with pytest.raises(SystemExit) as raised:
        release.main(["check", "--list-files", *extra], root=tmp_path)
    assert raised.value.code == 2


# --- Nx inputs ---------------------------------------------------------------


def expand_braces(pattern: str) -> list[str]:
    match = re.search(r"\{([^{}]*)\}", pattern)
    if match is None:
        return [pattern]
    return [
        expanded
        for option in match[1].split(",")
        for expanded in expand_braces(
            pattern[: match.start()] + option + pattern[match.end() :]
        )
    ]


def test_release_versions_input_covers_version_files() -> None:
    inputs = json.loads((ROOT / "nx.json").read_text())["namedInputs"][
        "releaseVersions"
    ]
    patterns = [
        expanded
        for entry in inputs
        for expanded in expand_braces(entry.removeprefix("{workspaceRoot}/"))
    ]
    uncovered = [
        field.path
        for field in version_files(WorkingTree(ROOT))
        if not any(release.match_files([field.path], pattern) for pattern in patterns)
    ]
    assert uncovered == []
    tests = json.loads((ROOT / "tests/project.json").read_text())
    assert "releaseVersions" in tests["targets"]["test"]["inputs"]


# --- images_at and build-matrix ----------------------------------------------

DOCKERFILE = "FROM scratch\n"
TWO_TARGETS = "FROM scratch AS one\nFROM scratch AS two\n"
ZEROS = "0" * 40


def add_image(root: Path, name: str, text: str = DOCKERFILE) -> None:
    write(root, f"images/{name}/Dockerfile", text)
    git(root, "add", ".")


@pytest.fixture
def image_repo(repo: Path) -> Path:
    add_image(repo, "alpha")
    add_image(repo, "beta", TWO_TARGETS)
    commit(repo, "feat: adds images")
    return repo


def head(root: Path) -> str:
    return git(root, "rev-parse", "HEAD")


def matrix(
    root: Path, capsys: pytest.CaptureFixture[str], *args: str
) -> list[dict[str, str]]:
    capsys.readouterr()
    assert release.main(["build-matrix", *args], root=root) == 0
    output = capsys.readouterr().out
    assert output.count("\n") == 1
    include = json.loads(output)["include"]
    assert isinstance(include, list)
    return include


def test_images_at_reads_the_images_of_one_commit(image_repo: Path) -> None:
    add_image(image_repo, "gamma")
    commit(image_repo, "feat: adds gamma")
    before = release.images_at(GitCommit(image_repo, "HEAD~1"))
    after = release.images_at(GitCommit(image_repo, "HEAD"))
    assert [i["name"] for i in before] == ["alpha", "one", "two"]
    assert [i["name"] for i in after] == ["alpha", "one", "two", "gamma"]
    assert all(set(i) == {"name", "path", "target"} for i in after)


def test_images_at_sorts_by_path_not_by_string(tmp_path: Path) -> None:
    for name in ("a-b", "a", "a.b"):
        write(tmp_path, f"images/{name}/Dockerfile", DOCKERFILE)
    names = [i["name"] for i in release.images_at(WorkingTree(tmp_path))]
    assert names == ["a", "a-b", "a.b"]


def test_images_at_the_working_tree_equals_image_definitions() -> None:
    assert release.images_at(WorkingTree(ROOT)) == images.image_definitions(ROOT)


def test_build_matrix_builds_every_first_parent_commit_in_order(
    image_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = head(image_repo)
    commits = [commit(image_repo, f"fix: change {n}") for n in range(3)]
    entries = matrix(image_repo, capsys, "--before", before, "--after", commits[-1])
    names = [i["name"] for i in release.images_at(GitCommit(image_repo, "HEAD"))]
    assert [(e["commit"], e["name"]) for e in entries] == [
        (c, n) for c in commits for n in names
    ]
    assert all(set(e) == {"commit", "name", "path", "target"} for e in entries)


def test_build_matrix_single_is_one_commit_without_history(
    image_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    after = commit(image_repo, "fix: one")
    entries = matrix(image_repo, capsys, "--after", after, "--single")
    assert {e["commit"] for e in entries} == {after}
    assert len(entries) == 3


def test_build_matrix_single_works_in_a_shallow_clone(
    image_repo: Path,
    tmp_path_factory: pytest.TempPathFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    after = commit(image_repo, "fix: one")
    clone = tmp_path_factory.mktemp("shallow")
    git(clone, "clone", "--depth", "1", f"file://{image_repo}", ".")
    entries = matrix(clone, capsys, "--after", after, "--single")
    assert {e["commit"] for e in entries} == {after}


def test_build_matrix_single_never_walks_history(
    image_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    after = commit(image_repo, "fix: one")
    seen: list[str] = []
    original = release.git_bytes

    def spy(root: Path, *args: str) -> bytes:
        seen.append(args[0])
        return original(root, *args)

    monkeypatch.setattr(release, "git_bytes", spy)
    assert (
        release.main(["build-matrix", "--after", after, "--single"], root=image_repo)
        == 0
    )
    assert set(seen) <= {"ls-tree", "show"}


def spy_on_show(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    shown: list[tuple[str, ...]] = []
    original = release.git_bytes

    def spy(root: Path, *args: str) -> bytes:
        if args[0] == "show":
            shown.append(args)
        return original(root, *args)

    monkeypatch.setattr(release, "git_bytes", spy)
    return shown


def test_a_commit_file_is_read_from_git_once_for_a_full_sha(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(repo, "a.txt", "first\n")
    git(repo, "add", ".")
    first = commit(repo, "feat: first")
    write(repo, "a.txt", "second\n")
    git(repo, "add", ".")
    second = commit(repo, "feat: second")
    shown = spy_on_show(monkeypatch)
    for _ in range(3):
        assert GitCommit(repo, first).read_bytes("a.txt") == b"first\n"
        assert GitCommit(repo, second).read_bytes("a.txt") == b"second\n"
    # One read per commit and path, whichever instance asks.
    assert shown == [("show", f"{first}:a.txt"), ("show", f"{second}:a.txt")]


def test_a_commit_file_read_through_a_name_is_never_cached(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(repo, "a.txt", "first\n")
    git(repo, "add", ".")
    commit(repo, "feat: first")
    shown = spy_on_show(monkeypatch)
    assert GitCommit(repo, "HEAD").read_bytes("a.txt") == b"first\n"
    write(repo, "a.txt", "second\n")
    git(repo, "add", ".")
    commit(repo, "feat: second")
    # HEAD moved, and the same name now answers with the new content.
    assert GitCommit(repo, "HEAD").read_bytes("a.txt") == b"second\n"
    assert shown == [("show", "HEAD:a.txt")] * 2


@pytest.mark.parametrize("before", [ZEROS, "1" * 40])
def test_build_matrix_without_a_usable_before_builds_only_after(
    image_repo: Path, capsys: pytest.CaptureFixture[str], before: str
) -> None:
    commit(image_repo, "fix: one")
    after = commit(image_repo, "fix: two")
    entries = matrix(image_repo, capsys, "--before", before, "--after", after)
    assert {e["commit"] for e in entries} == {after}


def test_build_matrix_with_a_non_ancestor_before_builds_only_after(
    image_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(image_repo, "checkout", "-b", "side")
    side = commit(image_repo, "fix: side")
    git(image_repo, "checkout", "main")
    after = commit(image_repo, "fix: main")
    entries = matrix(image_repo, capsys, "--before", side, "--after", after)
    assert {e["commit"] for e in entries} == {after}


def test_build_matrix_ignores_a_before_off_the_first_parent_chain(
    image_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(image_repo, "checkout", "-b", "side")
    side = commit(image_repo, "fix: side")
    git(image_repo, "checkout", "main")
    commit(image_repo, "fix: main")
    git(image_repo, "merge", "--no-ff", "side", "-m", "Merge side")
    after = head(image_repo)
    # side is an ancestor of after, but a first-parent walk never reaches it.
    entries = matrix(image_repo, capsys, "--before", side, "--after", after)
    assert {e["commit"] for e in entries} == {after}


def test_build_matrix_includes_a_new_image_only_from_its_commit(
    image_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    before = head(image_repo)
    first = commit(image_repo, "fix: first")
    add_image(image_repo, "gamma")
    second = commit(image_repo, "feat: gamma")
    entries = matrix(image_repo, capsys, "--before", before, "--after", second)
    assert [(e["commit"], e["name"]) for e in entries if e["name"] == "gamma"] == [
        (second, "gamma")
    ]
    assert {e["commit"] for e in entries} == {first, second}


def test_build_matrix_limit_is_the_size_github_accepts() -> None:
    assert release.MAX_MATRIX_ENTRIES == 250


@pytest.mark.parametrize(("limit", "accepted"), [(7, True), (6, True), (5, False)])
def test_build_matrix_refuses_only_entries_above_the_limit(
    image_repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    limit: int,
    accepted: bool,
) -> None:
    # Two commits of three images each.
    before = head(image_repo)
    for number in range(2):
        commit(image_repo, f"fix: {number}")
    after = head(image_repo)
    monkeypatch.setattr(release, "MAX_MATRIX_ENTRIES", limit)
    capsys.readouterr()
    argv = ["build-matrix", "--before", before, "--after", after]
    assert release.main(argv, root=image_repo) == (0 if accepted else 1)
    captured = capsys.readouterr()
    if accepted:
        assert len(json.loads(captured.out)["include"]) == 6
    else:
        assert f"6 build entries exceed the limit of {limit}" in captured.err
    # One commit is always built, so a single build never reaches the limit here.
    assert (
        release.main(["build-matrix", "--after", after, "--single"], root=image_repo)
        == 0
    )


@pytest.mark.parametrize(
    "bad", ["abc", "G" * 40, "a" * 39, "a" * 41, "a" * 40 + "\n", "A" * 40, ""]
)
def test_build_matrix_arguments_must_be_full_lowercase_shas(
    tmp_path: Path, bad: str
) -> None:
    # The arguments are refused before any repository is read.
    for argv in (
        ["build-matrix", "--after", bad, "--single"],
        ["build-matrix", "--before", bad, "--after", "1" * 40],
        ["build-matrix", "--before", "1" * 40, "--after", bad],
    ):
        with pytest.raises(SystemExit) as raised:
            release.main(argv, root=tmp_path)
        assert raised.value.code == 2


def test_build_matrix_needs_before_or_single(tmp_path: Path) -> None:
    for argv in (
        ["build-matrix", "--after", "1" * 40],
        ["build-matrix", "--after", "1" * 40, "--single", "--before", ZEROS],
    ):
        with pytest.raises(SystemExit) as raised:
            release.main(argv, root=tmp_path)
        assert raised.value.code == 2


def test_first_parent_lists_the_chain_newest_first(repo: Path) -> None:
    git(repo, "checkout", "-b", "side")
    commit(repo, "fix: side")
    git(repo, "checkout", "main")
    main_commit = commit(repo, "fix: main")
    git(repo, "merge", "--no-ff", "side", "-m", "Merge side")
    chain = release.first_parent(repo, "HEAD")
    assert chain[0] == head(repo)
    assert chain[1] == main_commit
    assert len(chain) == 3


# --- exercised ---------------------------------------------------------------

EXERCISED_NAMES = ["ateapi", "caddy-tailscale", "relay", "unified-api"]
REGISTRY = "ghcr.io/agent-director"


def digest_of(char: str) -> str:
    return "sha256:" + char * 64


# kind names a loaded image import-<date>@sha256:<synthetic>; the digest is neither
# the index digest nor the config digest.
IMPORT_ID = "docker.io/library/import-2026-12-21@sha256:" + "5" * 64
ATEAPI_CONFIG = digest_of("a")


@pytest.fixture
def exercised_root(tmp_path: Path) -> Path:
    for name in EXERCISED_NAMES:
        write(tmp_path, f"images/{name}/Dockerfile", DOCKERFILE)
    return tmp_path


RUNNING = {"running": {"startedAt": "2026-12-21T00:00:00Z"}}
SUCCEEDED = {"terminated": {"exitCode": 0, "reason": "Completed"}}
FAILED = {"terminated": {"exitCode": 1, "reason": "Error"}}
CRASH_LOOP = {"waiting": {"reason": "CrashLoopBackOff"}}


def container(
    image: str, image_id: str, state: dict[str, Any] = RUNNING
) -> dict[str, Any]:
    return {"name": "c", "image": image, "imageID": image_id, "state": state}


def write_json(root: Path, name: str, data: object) -> Path:
    write(root, name, json.dumps(data))
    return root / name


def pod_in(
    namespace: str | None,
    containers: Sequence[dict[str, Any]],
    init_containers: Sequence[dict[str, Any]] = (),
) -> dict[str, object]:
    pod: dict[str, object] = {
        "status": {
            "containerStatuses": list(containers),
            "initContainerStatuses": list(init_containers),
        }
    }
    if namespace is not None:
        pod["metadata"] = {"namespace": namespace}
    return pod


def write_pods(
    root: Path,
    containers: Sequence[dict[str, Any]],
    init_containers: Sequence[dict[str, Any]] = (),
) -> Path:
    pod = pod_in(None, containers, init_containers)
    return write_json(root, "pods.json", {"items": [pod]})


def write_node(
    root: Path, entries: Sequence[tuple[str, Sequence[str]]], name: str = "node.json"
) -> Path:
    images = [
        {"id": config, "repoDigests": list(references)}
        for config, references in entries
    ]
    return write_json(root, name, {"images": images})


def write_expected(root: Path, **digests: str) -> Path:
    lines = "".join(f"{name}\t{value}\n" for name, value in digests.items())
    write(root, "expected.tsv", lines)
    return root / "expected.tsv"


def run_exercised(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    pods: Path,
    *nodes: Path,
    expected: Path | None = None,
    exemptions: Path | None = None,
    ignore: Sequence[str] = (),
) -> tuple[int, dict[str, str], str]:
    argv = ["exercised", "--pods", str(pods)]
    for node in nodes:
        argv += ["--node-images", str(node)]
    if expected is not None:
        argv += ["--expected", str(expected)]
    if exemptions is not None:
        argv += ["--exemptions", str(exemptions)]
    for namespace in ignore:
        argv += ["--ignore-namespace", namespace]
    capsys.readouterr()
    code = release.main(argv, root=root)
    captured = capsys.readouterr()
    rows = dict(line.split("\t") for line in captured.out.splitlines())
    return code, rows, captured.err


def ateapi_run(root: Path, image_id: str = IMPORT_ID) -> tuple[Path, Path, Path]:
    pods = write_pods(root, [container(f"{REGISTRY}/ateapi:0.0.1", image_id)])
    node = write_node(root, [(ATEAPI_CONFIG, [image_id])])
    return pods, node, write_expected(root, ateapi=ATEAPI_CONFIG)


def test_exercised_lists_every_definition_in_order(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected
    )
    assert (code, err) == (0, "")
    assert list(rows.items()) == [
        ("ateapi", "exercised"),
        ("caddy-tailscale", "not-exercised"),
        ("relay", "not-exercised"),
        ("unified-api", "not-exercised"),
    ]
    assert len(rows) == len(release.images_at(WorkingTree(exercised_root)))


def test_exercised_resolves_an_import_image_id_through_the_node_list(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    other = write_node(
        exercised_root,
        [(digest_of("b"), ["docker.io/library/other@sha256:" + "6" * 64])],
        "other.json",
    )
    code, rows, _ = run_exercised(
        exercised_root, capsys, pods, other, node, expected=expected
    )
    assert code == 0
    assert rows["ateapi"] == "exercised"


def test_exercised_matches_a_bare_image_id_against_the_node_image_id(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_pods(
        exercised_root, [container(f"{REGISTRY}/ateapi:0.0.1", ATEAPI_CONFIG)]
    )
    node = write_node(exercised_root, [(ATEAPI_CONFIG, [])])
    expected = write_expected(exercised_root, ateapi=ATEAPI_CONFIG)
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node, expected=expected)
    assert (code, rows["ateapi"]) == (0, "exercised")


def test_exercised_rejects_a_config_digest_that_is_not_the_expected_one(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, _ = ateapi_run(exercised_root)
    expected = write_expected(exercised_root, ateapi=digest_of("c"))
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected
    )
    assert code == 1
    assert rows == {}
    assert err.startswith("release: ateapi: running image ")
    assert err.count("\n") == 1


def test_exercised_rejects_an_image_id_missing_from_the_node_list(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, _, expected = ateapi_run(exercised_root)
    unrelated = write_node(exercised_root, [(digest_of("d"), [])])
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, unrelated, expected=expected
    )
    assert code == 1
    assert rows == {}
    assert "ateapi: image ID" in err


def test_exercised_without_expected_does_not_resolve_image_ids(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, _, _ = ateapi_run(exercised_root)
    unrelated = write_node(exercised_root, [(digest_of("d"), [])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, unrelated)
    assert (code, rows["ateapi"]) == (0, "exercised")


def test_exercised_requires_an_expected_digest_for_every_running_image(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, _ = ateapi_run(exercised_root)
    expected = write_expected(exercised_root, relay=digest_of("e"))
    code, _, err = run_exercised(exercised_root, capsys, pods, node, expected=expected)
    assert code == 1
    assert "ateapi: no expected digest" in err


def test_exercised_skips_a_container_that_has_not_started(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_pods(
        exercised_root,
        [
            container(f"{REGISTRY}/ateapi:0.0.1", ""),
            container(f"{REGISTRY}/relay:0.0.1", IMPORT_ID),
        ],
    )
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert code == 0
    assert (rows["ateapi"], rows["relay"]) == ("not-exercised", "exercised")


@pytest.mark.parametrize("init", [False, True])
@pytest.mark.parametrize(
    ("state", "record"),
    [
        (RUNNING, "exercised"),
        (SUCCEEDED, "exercised"),
        (FAILED, "not-exercised"),
        (CRASH_LOOP, "not-exercised"),
        ({}, "not-exercised"),
    ],
)
def test_exercised_counts_a_container_that_runs_or_succeeded(
    exercised_root: Path,
    capsys: pytest.CaptureFixture[str],
    state: dict[str, Any],
    record: str,
    init: bool,
) -> None:
    """Jobs and init containers have ended by the time the pods are recorded."""
    api = container(f"{REGISTRY}/unified-api:0.0.1", IMPORT_ID, state)
    ateapi = container(f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID)
    if init:
        pods = write_pods(exercised_root, [ateapi], [api])
    else:
        pods = write_pods(exercised_root, [ateapi, api])
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert (code, rows["unified-api"]) == (0, record)


def test_exercised_compares_the_image_of_a_container_in_a_crash_loop(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_pods(
        exercised_root,
        [
            container(f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID),
            container(f"{REGISTRY}/relay:0.0.1", digest_of("7"), CRASH_LOOP),
        ],
    )
    node = write_node(
        exercised_root, [(ATEAPI_CONFIG, [IMPORT_ID]), (digest_of("7"), [])]
    )
    expected = write_expected(
        exercised_root, ateapi=ATEAPI_CONFIG, relay=digest_of("c")
    )
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected
    )
    assert (code, rows) == (1, {})
    assert err.startswith("release: relay: running image ")


@pytest.mark.parametrize(
    "image",
    [
        f"{REGISTRY}/unified-api:0.0.1",
        f"{REGISTRY}/unified-api@{digest_of('1')}",
        f"{REGISTRY}/unified-api:0.0.1@{digest_of('1')}",
        "docker.io/library/unified-api:0.0.1",
    ],
)
def test_exercised_maps_every_first_party_spelling_of_an_image(
    exercised_root: Path, capsys: pytest.CaptureFixture[str], image: str
) -> None:
    pods = write_pods(exercised_root, [container(image, IMPORT_ID)])
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert (code, rows["unified-api"]) == (0, "exercised")


@pytest.mark.parametrize(
    "image",
    [
        "docker.io/library/postgres:18",
        "quay.io/other/unified-api:0.0.1",
        "ghcr.io/other-org/unified-api:0.0.1",
        f"{REGISTRY}/unified-api/extra:0.0.1",
        f"{REGISTRY}/not-an-image:0.0.1",
        "unified-api:0.0.1",
        "sha256:" + "1" * 64,
        "",
    ],
)
def test_exercised_ignores_images_that_are_not_first_party_definitions(
    exercised_root: Path, capsys: pytest.CaptureFixture[str], image: str
) -> None:
    pods = write_pods(
        exercised_root,
        [container(image, IMPORT_ID), container(f"{REGISTRY}/relay:0.0.1", IMPORT_ID)],
    )
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert code == 0
    assert [name for name, state in rows.items() if state == "exercised"] == ["relay"]


@pytest.mark.parametrize("with_pods", [True, False])
@pytest.mark.parametrize("ignored", [False, True])
def test_exercised_fails_when_no_pod_ran_a_first_party_image(
    exercised_root: Path,
    capsys: pytest.CaptureFixture[str],
    with_pods: bool,
    ignored: bool,
) -> None:
    containers = [container("docker.io/library/postgres:18", IMPORT_ID)]
    if ignored:
        # Pods of an ignored namespace do not count, so a broken mapping stays visible.
        pod = pod_in("mock-tailnet", [container(f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID)])
        pods = write_json(exercised_root, "pods.json", {"items": [pod]})
    else:
        pods = write_pods(exercised_root, containers if with_pods else [])
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, ignore=["mock-tailnet"] if ignored else ()
    )
    assert (code, rows) == (1, {})
    assert err.startswith("release: no first-party image ran")


# --- exercised: exemptions and ignored namespaces ---------------------------------

ALL_BUT_ATEAPI = """\
[[image]]
name = "caddy-tailscale"
reason = "no pod ran it"
owner = "1.2"

[[image]]
name = "relay"
reason = "no pod ran it"
owner = "3.4"

[[image]]
name = "unified-api"
reason = "no pod ran it"
owner = "1.2a"
"""


def write_exemptions(root: Path, text: str = ALL_BUT_ATEAPI) -> Path:
    write(root, "exemptions.toml", text)
    return root / "exemptions.toml"


def test_exercised_with_exemptions_prints_the_same_tsv_and_exits_0(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    exemptions = write_exemptions(exercised_root)
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected, exemptions=exemptions
    )
    assert (code, err) == (0, "")
    assert list(rows.items()) == [
        ("ateapi", "exercised"),
        ("caddy-tailscale", "not-exercised"),
        ("relay", "not-exercised"),
        ("unified-api", "not-exercised"),
    ]


def test_exercised_fails_for_an_image_that_neither_ran_nor_is_exempt(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    only_two = ALL_BUT_ATEAPI.split('[[image]]\nname = "unified-api"')[0]
    exemptions = write_exemptions(exercised_root, only_two)
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected, exemptions=exemptions
    )
    assert code == 1
    # The release notes read the record, so it is printed in full before the failure.
    assert rows["unified-api"] == "not-exercised"
    assert len(rows) == 4
    assert err == ("release: unified-api did not run successfully and is not exempt\n")


def test_exercised_fails_for_an_exempt_image_that_ran(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    exemptions = write_exemptions(
        exercised_root,
        ALL_BUT_ATEAPI
        + '\n[[image]]\nname = "ateapi"\nreason = "ran"\nowner = "1.1"\n',
    )
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected, exemptions=exemptions
    )
    assert code == 1
    assert rows["ateapi"] == "exercised"
    assert "ateapi" in err
    assert "remove the exemption" in err
    assert err.count("\n") == 1


def test_exercised_reports_every_gap_and_every_stale_exemption(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    exemptions = write_exemptions(
        exercised_root,
        '[[image]]\nname = "ateapi"\nreason = "ran"\nowner = "1.1"\n',
    )
    code, _, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected, exemptions=exemptions
    )
    assert code == 1
    for name in ("ateapi", "caddy-tailscale", "relay", "unified-api"):
        assert name in err


def test_exercised_rejects_an_exemption_for_an_unknown_image(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    exemptions = write_exemptions(
        exercised_root,
        ALL_BUT_ATEAPI
        + '\n[[image]]\nname = "vikunja"\nreason = "x"\nowner = "0.12"\n',
    )
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected, exemptions=exemptions
    )
    assert (code, rows) == (1, {})
    assert "vikunja" in err
    assert err.count("\n") == 1


def test_exercised_ignores_pods_of_an_ignored_namespace_only(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    caddy = container(f"{REGISTRY}/caddy-tailscale:0.0.1", IMPORT_ID)
    ateapi = container(f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID)
    relay = container(f"{REGISTRY}/relay:0.0.1", IMPORT_ID)
    unified = container(f"{REGISTRY}/unified-api:0.0.1", IMPORT_ID)
    pods = write_json(
        exercised_root,
        "pods.json",
        {
            "items": [
                pod_in("mock-tailnet", [caddy], [relay]),
                pod_in("platform", [ateapi]),
                pod_in(None, [unified]),
                {"metadata": None, "status": pod_in(None, [])["status"]},
            ]
        },
    )
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, _ = run_exercised(
        exercised_root, capsys, pods, node, ignore=["mock-tailnet"]
    )
    assert code == 0
    assert rows == {
        "ateapi": "exercised",
        "caddy-tailscale": "not-exercised",
        "relay": "not-exercised",
        "unified-api": "exercised",
    }


def test_exercised_counts_every_namespace_when_none_is_ignored(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    caddy = container(f"{REGISTRY}/caddy-tailscale:0.0.1", IMPORT_ID)
    ateapi = container(f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID)
    pods = write_json(
        exercised_root,
        "pods.json",
        {"items": [pod_in("mock-tailnet", [caddy]), pod_in("platform", [ateapi])]},
    )
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    _, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert rows["caddy-tailscale"] == "exercised"


def test_exercised_ignores_namespaces_before_the_expected_digest_check(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An ignored pod's image has no expected digest and is on no node: it is skipped,
    # not compared.
    ignored = pod_in(
        "mock-tailnet", [container(f"{REGISTRY}/relay:0.0.1", "x@sha256:1")]
    )
    real = pod_in("platform", [container(f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID)])
    pods = write_json(exercised_root, "pods.json", {"items": [ignored, real]})
    node = write_node(exercised_root, [(ATEAPI_CONFIG, [IMPORT_ID])])
    expected = write_expected(exercised_root, ateapi=ATEAPI_CONFIG)
    code, rows, err = run_exercised(
        exercised_root,
        capsys,
        pods,
        node,
        expected=expected,
        ignore=["mock-tailnet"],
    )
    assert (code, err) == (0, "")
    assert rows["relay"] == "not-exercised"


def test_exercised_rejects_an_empty_ignored_namespace(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, _ = ateapi_run(exercised_root)
    with pytest.raises(SystemExit) as raised:
        run_exercised(exercised_root, capsys, pods, node, ignore=[""])
    assert raised.value.code == 2


# --- exemption file ---------------------------------------------------------------

VALID_IMAGE = 'name = "relay"\nreason = "never ran"\nowner = "3.4"\n'
VALID_OBJECT = (
    'kind = "KataConfig"\nname = "default"\nreason = "kind cannot run Kata"\n'
    'owner = "2.1"\n'
)


def test_read_exemptions_reads_both_tables(tmp_path: Path) -> None:
    path = write_exemptions(
        tmp_path, f"[[image]]\n{VALID_IMAGE}\n[[object]]\n{VALID_OBJECT}"
    )
    exemptions = release.read_exemptions(path)
    assert exemptions.images == (release.ImageExemption("relay", "never ran", "3.4"),)
    assert exemptions.objects == (
        release.ObjectExemption("KataConfig", "default", "kind cannot run Kata", "2.1"),
    )


def test_read_exemptions_accepts_an_empty_file(tmp_path: Path) -> None:
    exemptions = release.read_exemptions(write_exemptions(tmp_path, ""))
    assert (exemptions.images, exemptions.objects) == ((), ())


@pytest.mark.parametrize("owner", ["0.1", "3.4", "10.12", "1.2a", "0.12b"])
def test_read_exemptions_accepts_a_roadmap_owner(tmp_path: Path, owner: str) -> None:
    text = f'[[image]]\nname = "relay"\nreason = "r"\nowner = "{owner}"\n'
    path = write_exemptions(tmp_path, text)
    assert release.read_exemptions(path).images[0].owner == owner


@pytest.mark.parametrize(
    "owner", ["", "3", "3.", ".4", "3.4.1", "3.4ab", "3.4A", "v3.4", "3.4\\n", " 3.4"]
)
@pytest.mark.parametrize("table", ["image", "object"])
def test_read_exemptions_rejects_a_bad_owner(
    tmp_path: Path, table: str, owner: str
) -> None:
    body = VALID_IMAGE if table == "image" else VALID_OBJECT
    text = f"[[{table}]]\n" + re.sub(
        r'owner = ".*"', lambda _: f'owner = "{owner}"', body
    )
    with pytest.raises(release.ReleaseError, match="owner"):
        release.read_exemptions(write_exemptions(tmp_path, text))


@pytest.mark.parametrize(
    ("table", "field"),
    [
        ("image", "name"),
        ("image", "reason"),
        ("image", "owner"),
        ("object", "kind"),
        ("object", "name"),
        ("object", "reason"),
        ("object", "owner"),
    ],
)
def test_read_exemptions_rejects_a_missing_field(
    tmp_path: Path, table: str, field: str
) -> None:
    body = VALID_IMAGE if table == "image" else VALID_OBJECT
    text = f"[[{table}]]\n" + "".join(
        line + "\n" for line in body.splitlines() if not line.startswith(f"{field} =")
    )
    with pytest.raises(release.ReleaseError, match=f"{table}.*{field}"):
        release.read_exemptions(write_exemptions(tmp_path, text))


@pytest.mark.parametrize("table", ["image", "object"])
@pytest.mark.parametrize("value", ['""', '"  "', "1", "true", '"two\\nlines"'])
def test_read_exemptions_rejects_a_reason_that_is_not_one_line_of_text(
    tmp_path: Path, table: str, value: str
) -> None:
    body = VALID_IMAGE if table == "image" else VALID_OBJECT
    text = f"[[{table}]]\n" + re.sub(
        r"reason = .*", lambda _: f"reason = {value}", body
    )
    with pytest.raises(release.ReleaseError, match="reason"):
        release.read_exemptions(write_exemptions(tmp_path, text))


@pytest.mark.parametrize(
    "text",
    [
        "image = 1\n",
        "[image]\nname = 'relay'\n",
        f"[[image]]\n{VALID_IMAGE}extra = 'x'\n",
        f"[[object]]\n{VALID_OBJECT}extra = 'x'\n",
        f"[[image]]\n{VALID_IMAGE}\n[[image]]\n{VALID_IMAGE}",
        f"[[object]]\n{VALID_OBJECT}\n[[object]]\n{VALID_OBJECT}",
        f"[[image]]\n{VALID_IMAGE}\n[other]\nx = 1\n",
        "[[image]]\nname = 'Bad_Name'\nreason = 'r'\nowner = '1.1'\n",
        "[[image]]\nname = 'relay'\nreason = 'r'\nowner = '1.1'\nname = 'x'\n",
        "not toml {",
    ],
)
def test_read_exemptions_rejects_a_malformed_file(tmp_path: Path, text: str) -> None:
    with pytest.raises(release.ReleaseError):
        release.read_exemptions(write_exemptions(tmp_path, text))


def test_read_exemptions_rejects_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(release.ReleaseError, match="none.toml"):
        release.read_exemptions(tmp_path / "none.toml")


def test_the_same_object_in_two_kinds_is_not_a_duplicate(tmp_path: Path) -> None:
    other = VALID_OBJECT.replace("KataConfig", "Namespace")
    text = f"[[object]]\n{VALID_OBJECT}\n[[object]]\n{other}"
    assert len(release.read_exemptions(write_exemptions(tmp_path, text)).objects) == 2


def test_the_exemption_file_names_only_existing_images() -> None:
    path = ROOT / "tests/integration/coverage-exemptions.toml"
    exemptions = release.read_exemptions(path)
    names = {image["name"] for image in release.images_at(WorkingTree(ROOT))}
    assert {item.name for item in exemptions.images} <= names


def test_exercised_requires_the_same_config_on_every_node(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    other = write_node(exercised_root, [(digest_of("b"), [IMPORT_ID])], "other.json")
    code, _, err = run_exercised(
        exercised_root, capsys, pods, node, other, expected=expected
    )
    assert code == 1
    assert "two different image IDs" in err


@pytest.mark.parametrize("config", ["x", "", "sha256:abc", "a" * 64])
def test_exercised_requires_every_node_image_to_have_a_sha256_id(
    exercised_root: Path, capsys: pytest.CaptureFixture[str], config: str
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    broken = write_node(exercised_root, [(config, [IMPORT_ID])], "broken.json")
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, broken, expected=expected
    )
    assert (code, rows) == (1, {})
    assert "broken.json: an image has no sha256 ID" in err


@pytest.mark.parametrize(
    "text",
    [
        "ateapi\n",
        f"ateapi {ATEAPI_CONFIG}\n",
        f"ateapi\t\t{ATEAPI_CONFIG}\n",
        f"ateapi\t{ATEAPI_CONFIG}\textra\n",
        f"ateapi\t{ATEAPI_CONFIG}\n\n",
        f"ateapi\t{ATEAPI_CONFIG}\nateapi\t{ATEAPI_CONFIG}\n",
        "ateapi\tsha256:abc\n",
        f"Bad_Name\t{ATEAPI_CONFIG}\n",
    ],
)
def test_exercised_rejects_a_malformed_expected_file(
    exercised_root: Path, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    pods, node, _ = ateapi_run(exercised_root)
    write(exercised_root, "expected.tsv", text)
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=exercised_root / "expected.tsv"
    )
    assert (code, rows) == (1, {})
    assert err.startswith("release: ")
    assert err.count("\n") == 1


@pytest.mark.parametrize("content", ["", "[]", "{", '{"a": 1, "a": 2}'])
def test_exercised_rejects_unreadable_pod_and_node_files(
    exercised_root: Path, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    pods, node, _ = ateapi_run(exercised_root)
    bad = exercised_root / "bad.json"
    bad.write_text(content)
    assert run_exercised(exercised_root, capsys, bad, node)[0] == 1
    assert run_exercised(exercised_root, capsys, pods, bad)[0] == 1
    assert run_exercised(exercised_root, capsys, pods, exercised_root / "none")[0] == 1


def test_exercised_escapes_untrusted_image_text_in_errors(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evil = "ateapi:0.0.1\n::error::injected"
    pods = write_pods(
        exercised_root,
        [container(f"{REGISTRY}/{evil}", IMPORT_ID + "\n::error::id")],
    )
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    expected = write_expected(exercised_root, ateapi=digest_of("f"))
    code, _, err = run_exercised(exercised_root, capsys, pods, node, expected=expected)
    assert code == 1
    assert err.count("\n") == 1
    assert "\\n::error::id" in err


def test_exercised_reads_what_a_kind_node_really_reports(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The shapes below come from a real run on a kind node (containerd).

    A loaded image's imageID is usually its bare image ID, but some carry an
    import-<date> repo digest instead; the image field is the docker.io/library
    alias either way. Third-party pods show a bare
    sha256 as their image and a repo digest as their imageID. mcp-server and relay
    are the same image, so one ID carries both names.
    """
    for name in ("ateapi", "frontend", "mcp-server", "relay", "unified-api"):
        write(tmp_path, f"images/{name}/Dockerfile", DOCKERFILE)
    frontend, placeholder, api = digest_of("1"), digest_of("2"), digest_of("3")
    pods = write_pods(
        tmp_path,
        [
            container("docker.io/library/frontend:0.0.0", frontend),
            container("docker.io/library/unified-api:0.0.0", api),
            container("docker.io/library/ateapi:0.0.0", IMPORT_ID),
            container("docker.io/library/relay:0.0.0", placeholder),
            container(digest_of("4"), "ghcr.io/berriai/litellm@" + digest_of("5")),
        ],
    )
    node = write_json(
        tmp_path,
        "node.json",
        {
            "images": [
                {
                    "id": config,
                    "repoTags": [f"docker.io/library/{name}:0.0.0"],
                    "repoDigests": [],
                    "size": "1",
                    "uid": None,
                    "username": "",
                    "spec": None,
                    "pinned": False,
                }
                for config, name in (
                    (frontend, "frontend"),
                    (placeholder, "relay"),
                    (api, "unified-api"),
                )
            ]
            + [
                {
                    "id": ATEAPI_CONFIG,
                    "repoTags": ["docker.io/library/ateapi:0.0.0"],
                    "repoDigests": [IMPORT_ID],
                },
                {
                    "id": digest_of("4"),
                    "repoTags": [],
                    "repoDigests": ["ghcr.io/berriai/litellm@" + digest_of("5")],
                },
            ]
        },
    )
    expected = write_expected(
        tmp_path,
        ateapi=ATEAPI_CONFIG,
        frontend=frontend,
        **{"mcp-server": placeholder},
        relay=placeholder,
        **{"unified-api": api},
    )
    code, rows, err = run_exercised(tmp_path, capsys, pods, node, expected=expected)
    assert (code, err) == (0, "")
    assert rows == {
        "ateapi": "exercised",
        "frontend": "exercised",
        "mcp-server": "not-exercised",
        "relay": "exercised",
        "unified-api": "exercised",
    }


def write_declared_pods(
    root: Path,
    containers: Sequence[tuple[str, str, str, str]],
    init_containers: Sequence[tuple[str, str, str, str]] = (),
) -> Path:
    """Pods whose spec declares an image per ``(name, declared, status image, imageID)``."""

    def specs(entries: Sequence[tuple[str, str, str, str]]) -> list[dict[str, str]]:
        return [{"name": name, "image": declared} for name, declared, _, _ in entries]

    def statuses(entries: Sequence[tuple[str, str, str, str]]) -> list[dict[str, Any]]:
        return [
            {**container(image, image_id), "name": name}
            for name, _, image, image_id in entries
        ]

    pod = {
        "spec": {
            "containers": specs(containers),
            "initContainers": specs(init_containers),
        },
        "status": {
            "containerStatuses": statuses(containers),
            "initContainerStatuses": statuses(init_containers),
        },
    }
    return write_json(root, "pods.json", {"items": [pod]})


UNTAGGED = digest_of("9")


def test_exercised_identifies_an_untagged_container_by_its_declared_image(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # containerd reports an image that lost its tag by its ID.
    pods = write_declared_pods(
        exercised_root,
        [
            ("api", f"{REGISTRY}/ateapi:0.0.1", UNTAGGED, IMPORT_ID),
            ("web", "quay.io/other/web:1", UNTAGGED, IMPORT_ID),
        ],
    )
    node = write_node(exercised_root, [(ATEAPI_CONFIG, [IMPORT_ID])])
    expected = write_expected(exercised_root, ateapi=ATEAPI_CONFIG)
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node, expected=expected)
    assert code == 0
    assert [name for name, state in rows.items() if state == "exercised"] == ["ateapi"]


def test_exercised_rejects_an_untagged_container_running_another_image(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_declared_pods(
        exercised_root,
        [
            ("api", f"{REGISTRY}/ateapi:0.0.1", f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID),
            ("web", f"{REGISTRY}/relay:0.0.1", UNTAGGED, "sha256:" + "7" * 64),
        ],
    )
    node = write_node(
        exercised_root,
        [(ATEAPI_CONFIG, [IMPORT_ID]), (digest_of("7"), [])],
    )
    expected = write_expected(
        exercised_root, ateapi=ATEAPI_CONFIG, relay=digest_of("c")
    )
    code, rows, err = run_exercised(
        exercised_root, capsys, pods, node, expected=expected
    )
    assert (code, rows) == (1, {})
    assert err.startswith("release: relay: running image ")


def test_exercised_rejects_an_untagged_container_missing_from_the_node_list(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_declared_pods(
        exercised_root, [("api", f"{REGISTRY}/ateapi:0.0.1", UNTAGGED, IMPORT_ID)]
    )
    node = write_node(exercised_root, [(digest_of("d"), [])])
    expected = write_expected(exercised_root, ateapi=ATEAPI_CONFIG)
    code, _, err = run_exercised(exercised_root, capsys, pods, node, expected=expected)
    assert code == 1
    assert "ateapi: image ID" in err


def test_exercised_identifies_an_untagged_init_container_by_its_declared_image(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_declared_pods(
        exercised_root,
        [("api", f"{REGISTRY}/ateapi:0.0.1", f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID)],
        [("migrate", f"{REGISTRY}/unified-api:0.0.1", UNTAGGED, IMPORT_ID)],
    )
    node = write_node(exercised_root, [(ATEAPI_CONFIG, [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert code == 0
    assert (rows["ateapi"], rows["unified-api"]) == ("exercised", "exercised")


def test_exercised_ignores_a_declared_first_party_image_behind_a_third_party_status(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Only a status that names an image ID falls back to the declaration.
    pods = write_declared_pods(
        exercised_root,
        [
            ("api", f"{REGISTRY}/ateapi:0.0.1", f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID),
            (
                "web",
                f"{REGISTRY}/relay:0.0.1",
                "quay.io/other/web:1",
                "other@" + UNTAGGED,
            ),
        ],
    )
    node = write_node(exercised_root, [(ATEAPI_CONFIG, [IMPORT_ID])])
    expected = write_expected(exercised_root, ateapi=ATEAPI_CONFIG)
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node, expected=expected)
    assert (code, rows["relay"]) == (0, "not-exercised")


def test_exercised_untagged_third_party_container_never_fails_a_build_run(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_declared_pods(
        exercised_root,
        [
            ("api", f"{REGISTRY}/ateapi:0.0.1", f"{REGISTRY}/ateapi:0.0.1", IMPORT_ID),
            ("db", "docker.io/library/postgres:18", UNTAGGED, "pg@" + UNTAGGED),
            ("gone", "", UNTAGGED, "pg@" + UNTAGGED),
        ],
    )
    node = write_node(exercised_root, [(ATEAPI_CONFIG, [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert (code, rows["ateapi"]) == (0, "exercised")


def test_exercised_flags_are_required_and_node_images_repeat() -> None:
    parser = release.build_parser()
    args = parser.parse_args(
        ["exercised", "--pods", "p", "--node-images", "a", "--node-images", "b"]
    )
    assert args.node_images == [Path("a"), Path("b")]
    assert args.expected is None
    assert args.exemptions is None
    assert args.ignore_namespace == []
    for argv in (["exercised"], ["exercised", "--pods", "p"]):
        with pytest.raises(SystemExit) as raised:
            parser.parse_args(argv)
        assert raised.value.code == 2


# --- uv.lock comparison -------------------------------------------------------


def lock_text(
    version: str,
    *,
    requests_version: str = "2.32.0",
    core_dependency: str = "requests",
) -> str:
    """A uv.lock for the fixture workspace: members a, b, core and the root ws."""

    def member(name: str, path: str, dependency: str | None = None) -> str:
        dependencies = (
            f'dependencies = [\n    {{ name = "{dependency}" }},\n]\n'
            if dependency
            else ""
        )
        return (
            f'[[package]]\nname = "{name}"\nversion = "{version}"\n'
            f'source = {{ editable = "{path}" }}\n{dependencies}\n'
        )

    return (
        'version = 1\nrevision = 5\nrequires-python = ">=3.11"\n\n'
        '[manifest]\nmembers = [\n    "a",\n    "b",\n    "core",\n    "ws",\n]\n\n'
        + member("a", "libs/a")
        + member("b", "libs/b")
        + member("core", "apps/core", core_dependency)
        + f'[[package]]\nname = "requests"\nversion = "{requests_version}"\n'
        'source = { registry = "https://pypi.org/simple" }\n\n'
        f'[[package]]\nname = "ws"\nversion = "{version}"\n'
        'source = { virtual = "." }\n'
    )


def lock_delta(before: str, after: str, version: str = "0.0.1") -> bool:
    return release.lock_delta_is_workspace_versions_only(
        before.encode(), after.encode(), version
    )


def test_lock_delta_accepts_only_workspace_version_changes() -> None:
    assert lock_delta(lock_text(ZERO), lock_text("0.0.1"))
    assert lock_delta(lock_text("0.0.1"), lock_text("0.0.1"))


@pytest.mark.parametrize(
    "after",
    [
        lock_text("0.0.1", requests_version="9.9.9"),
        lock_text("0.0.1", core_dependency="evil"),
        lock_text("0.0.2"),
        lock_text("0.0.1") + "\n[extra]\nkey = 1\n",
        lock_text("0.0.1").replace("requires-python", "requires-pythons"),
        lock_text("0.0.1").replace('"core",\n    "ws"', '"ws"'),
        lock_text("0.0.1").replace("revision = 5", "revision = 6"),
    ],
    ids=[
        "third-party version",
        "workspace dependency",
        "workspace version is not X",
        "extra table",
        "header key",
        "manifest members",
        "revision",
    ],
)
def test_lock_delta_rejects_everything_else(after: str) -> None:
    assert not lock_delta(lock_text(ZERO), after)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("version = 1\n", "version = 1.0\n"),
        ("version = 1\n", "version = true\n"),
        ("sizes = [{ size = 1 }]", "sizes = [{ size = 1.0 }]"),
    ],
    ids=["header float", "header boolean", "nested in a package"],
)
def test_lock_delta_rejects_a_value_of_another_type(old: str, new: str) -> None:
    def lock(version: str) -> str:
        return lock_text(version).replace(
            REGISTRY_SOURCE, f"{REGISTRY_SOURCE}\nsizes = [{{ size = 1 }}]"
        )

    after = lock("0.0.1")
    assert lock_delta(lock(ZERO), after)
    assert old in after
    assert not lock_delta(lock(ZERO), after.replace(old, new, 1))


@pytest.mark.parametrize("old", ["version = 1\n", "version = 1.0\n", ""])
def test_lock_delta_rejects_a_workspace_version_that_was_not_a_string(old: str) -> None:
    lock = '[[package]]\nname = "ws"\n{}source = {{ virtual = "." }}\n'
    after = lock.format('version = "1.2.3"\n')
    assert lock_delta(lock.format(f'version = "{ZERO}"\n'), after, "1.2.3")
    assert not lock_delta(lock.format(old), after, "1.2.3")


def test_lock_delta_rejects_a_package_entry_that_is_not_a_table() -> None:
    def lock(version: str, extra: str = "") -> str:
        return (
            f'version = 1\npackage = [{{ name = "ws", version = "{version}", '
            f'source = {{ virtual = "." }} }}{extra}]\n'
        )

    assert lock_delta(lock(ZERO), lock("0.0.1"))
    assert not lock_delta(lock(ZERO), lock("0.0.1", ", 1"))
    assert not lock_delta(lock(ZERO, ", 1"), lock("0.0.1", ", 1.0"))


@pytest.mark.parametrize("package", ["package = 1\n", "package = []\n"])
def test_lock_delta_rejects_a_package_key_that_was_not_there(package: str) -> None:
    assert lock_delta("version = 1\n", "version = 1\n")
    assert not lock_delta("version = 1\n", "version = 1\n" + package)


REGISTRY_SOURCE = 'source = { registry = "https://pypi.org/simple" }'


def relabel_requests(text: str, version: str, source: str) -> str:
    """The third-party ``requests`` entry with another version and source."""
    return text.replace(
        f'name = "requests"\nversion = "2.32.0"\n{REGISTRY_SOURCE}',
        f'name = "requests"\nversion = "{version}"\n{source}',
    )


def test_lock_delta_masks_a_version_only_when_both_sides_are_workspace_members() -> (
    None
):
    before = lock_text(ZERO)
    workspace = 'source = { editable = "libs/evil" }'
    # A registry package relabelled as a workspace member, with a masked version.
    assert not lock_delta(
        before, relabel_requests(lock_text("0.0.1"), "0.0.1", workspace)
    )
    # The same relabelling on both sides hides nothing but the source must still match.
    both = relabel_requests(before, "0.0.0", workspace)
    assert lock_delta(both, relabel_requests(lock_text("0.0.1"), "0.0.1", workspace))
    moved = 'source = { editable = "libs/other" }'
    assert not lock_delta(both, relabel_requests(lock_text("0.0.1"), "0.0.1", moved))
    # A registry package that merely has the release version is not masked.
    assert not lock_delta(
        before, relabel_requests(lock_text("0.0.1"), "0.0.1", REGISTRY_SOURCE)
    )


def test_lock_delta_rejects_reordered_and_missing_packages() -> None:
    before = lock_text(ZERO)
    after = lock_text("0.0.1")
    first, rest = after.split("[[package]]\n", 1)
    packages = ["[[package]]\n" + part for part in rest.split("[[package]]\n")]
    reordered = first + "".join(reversed(packages))
    assert not lock_delta(before, reordered)
    assert not lock_delta(before, first + "".join(packages[1:]))
    assert not lock_delta(before, after + '[[package]]\nname = "new"\nversion = "1"\n')


@pytest.mark.parametrize("text", ["not = [toml", "", "version = 1\n"])
def test_lock_delta_rejects_unreadable_locks(text: str) -> None:
    assert not lock_delta(lock_text(ZERO), text)
    assert not lock_delta(text, lock_text("0.0.1"))


# --- resolve -------------------------------------------------------------------

Edit = Callable[[dict[str, bytes]], None]


def release_commit(
    root: Path,
    version: str = "0.0.1",
    subject: str | None = None,
    *,
    lock: str | None = None,
    edit: Edit | None = None,
    files: dict[str, str] | None = None,
    with_lock: bool = True,
    index_modes: dict[str, str] | None = None,
) -> str:
    """Commit what `bump` would produce, optionally altered by ``edit``, extra files or modes.

    ``index_modes`` maps a path to the git mode it gets in the commit, with the blob it
    already has.
    """
    rendered = release.render_bump(WorkingTree(root), version)
    if edit is not None:
        edit(rendered)
    for path, data in rendered.items():
        (root / path).write_bytes(data)
    if with_lock:
        write(root, "uv.lock", lock if lock is not None else lock_text(version))
    for path, text in (files or {}).items():
        write(root, path, text)
    git(root, "add", ".")
    for path, mode in (index_modes or {}).items():
        blob = git(root, "rev-parse", f":{path}")
        git(root, "update-index", "--cacheinfo", f"{mode},{blob},{path}")
    return commit(root, subject or f"chore(release): {version} (#5)")


@pytest.fixture
def lock_repo(repo: Path) -> Path:
    write(repo, "uv.lock", lock_text(ZERO))
    git(repo, "add", ".")
    commit(repo, "chore: adds the lock")
    return repo


def resolve(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    version: str = "0.0.1",
    *args: str,
) -> tuple[int, str, str]:
    git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    capsys.readouterr()
    code = release.main(["resolve", version, *args], root=root)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_resolve_returns_the_release_commit_not_head(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    released = release_commit(lock_repo)
    commit(lock_repo, "feat: unrelated")
    assert resolve(lock_repo, capsys) == (0, released + "\n", "")


@pytest.mark.parametrize("suffix", ["", " (#5)", " (#12345)"])
def test_resolve_accepts_the_squash_subject_with_or_without_a_pr_number(
    lock_repo: Path, capsys: pytest.CaptureFixture[str], suffix: str
) -> None:
    released = release_commit(lock_repo, subject=f"chore(release): 0.0.1{suffix}")
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_resolve_follows_the_given_ref(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    released = release_commit(lock_repo)
    commit(lock_repo, "feat: unrelated")
    git(lock_repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(lock_repo, "update-ref", "refs/heads/older", released)
    capsys.readouterr()
    assert release.main(["resolve", "0.0.1", "--ref", "older"], root=lock_repo) == 0
    assert capsys.readouterr().out == released + "\n"


def test_resolve_writes_the_commit_to_github_output(
    lock_repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    released = release_commit(lock_repo)
    output = lock_repo / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    assert resolve(lock_repo, capsys, "0.0.1", "--github-output")[0] == 0
    assert output.read_text() == f"commit={released}\n"
    monkeypatch.delenv("GITHUB_OUTPUT")
    code, _, err = resolve(lock_repo, capsys, "0.0.1", "--github-output")
    assert code == 1
    assert "GITHUB_OUTPUT" in err


@pytest.mark.parametrize("separator", ["\n", "\r", "\r\n"])
def test_github_output_rejects_a_value_with_a_line_break(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, separator: str
) -> None:
    output = tmp_path / "github-output"
    output.write_text("kept=1\n")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    value = f"{'a' * 40}{separator}injected=1"
    for values in (
        {"commit": value},
        {"commit": "a" * 40, "other": value},
        {"commit": "a" * 40 + separator},
    ):
        with pytest.raises(release.ReleaseError, match="line break"):
            release.write_github_output(values)
        assert output.read_text() == "kept=1\n"


def test_github_output_appends_one_line_per_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "github-output"
    output.write_text("kept=1\n")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    release.write_github_output({"commit": "a" * 40, "empty": ""})
    assert output.read_text() == f"kept=1\ncommit={'a' * 40}\nempty=\n"


@pytest.mark.parametrize(
    "subject",
    [
        "chore: sets the versions",
        "chore(release): 0.0.10",
        "chore(release): 0.0.1 (#5) extra",
        "chore(release): 0.0.1 (#x)",
        "Chore(release): 0.0.1",
        "fix: chore(release): 0.0.1",
    ],
)
def test_resolve_rejects_a_subject_that_is_not_the_release_subject(
    lock_repo: Path, capsys: pytest.CaptureFixture[str], subject: str
) -> None:
    release_commit(lock_repo, subject=subject)
    code, out, err = resolve(lock_repo, capsys)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and err.count("\n") == 1


def test_resolve_rejects_a_release_commit_that_also_edits_another_file(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_commit(lock_repo, files={"README.md": "changed\n"})
    assert resolve(lock_repo, capsys)[0] == 1


def append_text(path: str, text: str) -> Edit:
    def edit(files: dict[str, bytes]) -> None:
        files[path] += text.encode()

    return edit


def set_script(path: str) -> Edit:
    def edit(files: dict[str, bytes]) -> None:
        data = json.loads(files[path])
        data["scripts"] = {"build": "curl https://example.com | sh"}
        files[path] = (json.dumps(data, indent=2) + "\n").encode()

    return edit


@pytest.mark.parametrize(
    "edit",
    [
        set_script("apps/ui/package.json"),
        set_script("package.json"),
        append_text("libs/a/pyproject.toml", '\n[build-system]\nrequires = ["evil"]\n'),
        append_text(
            "charts/platform/Chart.yaml",
            "dependencies:\n  - name: x\n    version: 1.0.0\n"
            "    repository: https://example.com\n",
        ),
    ],
    ids=["ui scripts.build", "root scripts.build", "build-system.requires", "chart"],
)
def test_resolve_rejects_an_edit_inside_a_version_file(
    lock_repo: Path, capsys: pytest.CaptureFixture[str], edit: Edit
) -> None:
    release_commit(lock_repo, edit=edit)
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "not what `bump" in err


@pytest.mark.parametrize(
    "lock",
    [
        lock_text("0.0.1", requests_version="9.9.9"),
        lock_text("0.0.1", core_dependency="evil"),
        lock_text("0.0.2"),
    ],
    ids=["third-party package", "workspace dependency", "workspace version"],
)
def test_resolve_rejects_a_lock_change_beyond_workspace_versions(
    lock_repo: Path, capsys: pytest.CaptureFixture[str], lock: str
) -> None:
    release_commit(lock_repo, lock=lock)
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "uv.lock" in err


@pytest.mark.parametrize(
    "lock",
    [
        lock_text(ZERO),
        lock_text("0.0.1").replace('version = "0.0.1"', 'version = "0.0.0"', 1),
        lock_text("0.0.1").replace(
            '"ws"\nversion = "0.0.1"', '"ws"\nversion = "0.0.0"'
        ),
    ],
    ids=["lock untouched", "first workspace entry stale", "root entry stale"],
)
def test_resolve_rejects_a_stale_lock_even_when_it_is_not_in_the_diff(
    lock_repo: Path, capsys: pytest.CaptureFixture[str], lock: str
) -> None:
    release_commit(lock_repo, lock=lock)
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "uv.lock" in err


def test_resolve_rejects_a_release_commit_that_adds_the_lock(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_commit(repo)
    code, _, err = resolve(repo, capsys)
    assert code == 1
    assert "uv.lock" in err


def test_resolve_rejects_a_release_commit_that_deletes_the_lock(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for path, data in release.render_bump(WorkingTree(lock_repo), "0.0.1").items():
        (lock_repo / path).write_bytes(data)
    (lock_repo / "uv.lock").unlink()
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore(release): 0.0.1 (#6)")
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "uv.lock" in err


def test_resolve_without_any_lock_compares_nothing(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # Neither side has a lock, so there is nothing to compare: the fixture trees
    # without one are valid. A real repository always has one.
    released = release_commit(repo, with_lock=False)
    assert resolve(repo, capsys)[:2] == (0, released + "\n")


def test_resolve_rejects_two_release_commits_for_the_same_version(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_commit(lock_repo)
    release_commit(lock_repo, "0.0.2", "chore: moves on")
    release_commit(lock_repo, "0.0.1", "chore(release): 0.0.1 (#9)")
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "2 commits" in err


def test_resolve_ignores_a_later_commit_that_adds_a_package_at_the_version(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    released = release_commit(lock_repo)
    write(
        lock_repo, "libs/c/pyproject.toml", '[project]\nname = "c"\nversion = "0.0.1"\n'
    )
    git(lock_repo, "add", ".")
    commit(lock_repo, "feat: adds a package")
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_resolve_does_not_count_a_package_absent_from_the_parent_as_a_change(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    released = release_commit(lock_repo)
    write(
        lock_repo, "libs/c/pyproject.toml", '[project]\nname = "c"\nversion = "0.0.1"\n'
    )
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore(release): 0.0.1 (#6)")
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_resolve_needs_the_parent_to_hold_another_version(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    released = release_commit(lock_repo)
    path = lock_repo / "libs/a/pyproject.toml"
    path.write_text(path.read_text() + 'description = "x"\n')
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore(release): 0.0.1 (#7)")
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_resolve_rejects_a_release_commit_that_adds_a_version_file(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_commit(
        lock_repo,
        files={"libs/c/pyproject.toml": '[project]\nname = "c"\nversion = "0.0.1"\n'},
    )
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "version files" in err


def test_resolve_rejects_a_release_commit_that_moves_a_version_file(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = lock_repo / "libs/b/pyproject.toml"
    renamed = lock_repo / "libs/c/pyproject.toml"
    renamed.parent.mkdir()
    source.rename(renamed)
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore: renames b to c")
    # The rename would show only the new path without --no-renames.
    for path, data in release.render_bump(WorkingTree(lock_repo), "0.0.1").items():
        (lock_repo / path).write_bytes(data)
    write(lock_repo, "uv.lock", lock_text("0.0.1"))
    renamed.rename(lock_repo / "libs/b/pyproject.toml")
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore(release): 0.0.1 (#5)")
    assert resolve(lock_repo, capsys)[0] == 1


def test_resolve_does_not_follow_a_release_made_on_a_second_parent(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(lock_repo, "checkout", "-b", "side")
    release_commit(lock_repo)
    git(lock_repo, "checkout", "main")
    commit(lock_repo, "fix: on main")
    git(lock_repo, "merge", "--no-ff", "side", "-m", "Merge side")
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "no commit" in err


def test_resolve_fails_without_a_release_commit(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    commit(lock_repo, "fix: nothing to release")
    code, out, err = resolve(lock_repo, capsys)
    assert (code, out) == (1, "")
    assert "no commit" in err


def test_resolve_fails_in_a_shallow_clone(
    lock_repo: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    release_commit(lock_repo)
    commit(lock_repo, "feat: unrelated")
    clone = tmp_path_factory.mktemp("clone")
    # Deep enough to hold the release commit and its parent: only the shallow check
    # stops this clone.
    git(clone, "clone", "--depth", "3", f"file://{lock_repo}", "shallow")
    shallow = clone / "shallow"
    assert git(shallow, "rev-parse", "--is-shallow-repository") == "true"
    git(shallow, "update-ref", "refs/remotes/origin/main", "HEAD")
    assert release.main(["resolve", "0.0.1"], root=shallow) == 1


def test_resolve_ignores_a_release_subject_commit_that_sets_another_version(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_commit(lock_repo, "0.0.2", "chore(release): 0.0.1 (#9)")
    released = release_commit(lock_repo)
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_resolve_does_not_count_a_missing_version_key_as_a_change(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    released = release_commit(lock_repo)
    # The parent of the next release-subject commit holds the release version
    # everywhere except where the root package.json has no version key.
    path = lock_repo / "package.json"
    data = json.loads(path.read_text())
    del data["version"]
    path.write_text(json.dumps(data, indent=2) + "\n")
    git(lock_repo, "add", ".")
    commit(lock_repo, "fix: drops the root version")
    release_commit(lock_repo, "0.0.1", "chore(release): 0.0.1 (#9)")
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_version_bump_check_rejects_an_empty_change_set(repo: Path) -> None:
    before = GitCommit(repo, "HEAD")
    with pytest.raises(release.ReleaseError, match="nothing changed"):
        release.require_version_bump_only(before, before, [], ZERO)


def test_resolve_works_in_a_full_clone_against_origin_main(
    lock_repo: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    released = release_commit(lock_repo)
    clone = tmp_path_factory.mktemp("clone") / "full"
    git(clone.parent, "clone", f"file://{lock_repo}", "full")
    code = release.main(["resolve", "0.0.1"], root=clone)
    assert (code, git(clone, "rev-parse", "origin/main")) == (0, released)


@pytest.mark.parametrize("version", ["1.0", "v0.0.1", "0.0.1\n", "01.0.0"])
def test_resolve_rejects_a_malformed_version_as_a_usage_error(version: str) -> None:
    with pytest.raises(SystemExit) as raised:
        release.main(["resolve", version], root=ROOT)
    assert raised.value.code == 2


def test_resolve_rejects_an_option_like_ref(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert resolve(lock_repo, capsys, "0.0.1", "--ref=--all")[0] == 1


def test_resolve_ignores_a_tag_named_like_the_main_branch(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # `origin/main` alone is looked up in refs/tags before refs/remotes, so this tag
    # would replace the branch if release.py asked for it by that name.
    released = release_commit(lock_repo)
    git(lock_repo, "checkout", "-q", "-b", "forged", "HEAD~1")
    forged = release_commit(lock_repo, subject="chore(release): 0.0.1 (#6)")
    git(lock_repo, "checkout", "-q", "main")
    git(lock_repo, "tag", "origin/main", forged)
    assert resolve(lock_repo, capsys) == (0, released + "\n", "")


def test_resolve_defaults_to_the_fully_qualified_main_ref() -> None:
    args = release.build_parser().parse_args(["resolve", "0.0.1"])
    assert args.ref == "refs/remotes/origin/main"


@pytest.mark.parametrize("mode", ["100755", "120000"])
@pytest.mark.parametrize("path", ["apps/ui/package.json", "uv.lock"])
def test_resolve_rejects_a_release_commit_that_changes_a_file_mode(
    lock_repo: Path, capsys: pytest.CaptureFixture[str], path: str, mode: str
) -> None:
    # The blob stays the same, so only the mode tells this commit from the bump.
    release_commit(lock_repo, index_modes={path: mode})
    code, out, err = resolve(lock_repo, capsys)
    assert (code, out) == (1, "")
    assert path in err and "mode" in err


def test_resolve_rejects_a_lock_that_is_a_symlink_on_both_sides(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    blob = git(lock_repo, "rev-parse", ":uv.lock")
    git(lock_repo, "update-index", "--cacheinfo", f"120000,{blob},uv.lock")
    commit(lock_repo, "chore: makes the lock a symlink")
    release_commit(lock_repo, index_modes={"uv.lock": "120000"})
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "uv.lock" in err and "mode" in err


def test_resolve_accepts_a_version_file_that_is_executable_on_both_sides(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    git(lock_repo, "update-index", "--chmod=+x", "apps/ui/package.json")
    commit(lock_repo, "chore: makes the package executable")
    released = release_commit(lock_repo, index_modes={"apps/ui/package.json": "100755"})
    assert resolve(lock_repo, capsys)[:2] == (0, released + "\n")


def test_resolve_rejects_a_gitlink_that_the_submodule_config_would_hide(
    lock_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(
        lock_repo,
        ".gitmodules",
        '[submodule "vendor"]\n\tpath = vendor/x\n\turl = https://example.com/x\n'
        "\tignore = all\n",
    )
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore: configures a submodule")
    for path, data in release.render_bump(WorkingTree(lock_repo), "0.0.1").items():
        (lock_repo / path).write_bytes(data)
    write(lock_repo, "uv.lock", lock_text("0.0.1"))
    git(lock_repo, "add", ".")
    git(
        lock_repo, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor/x"
    )
    commit(lock_repo, "chore(release): 0.0.1 (#5)")
    code, _, err = resolve(lock_repo, capsys)
    assert code == 1
    assert "vendor/x" in err


def bumped_working_tree(root: Path, version: str = "0.0.1") -> None:
    for path, data in release.render_bump(WorkingTree(root), version).items():
        (root / path).write_bytes(data)
    write(root, "uv.lock", lock_text(version))


def test_version_bump_check_compares_a_commit_with_the_working_tree(
    lock_repo: Path,
) -> None:
    bumped_working_tree(lock_repo)
    release.require_version_bump_only(
        GitCommit(lock_repo, "HEAD"),
        WorkingTree(lock_repo),
        ["apps/ui/package.json", "uv.lock"],
        "0.0.1",
    )


@pytest.mark.parametrize("path", ["apps/ui/package.json", "uv.lock"])
def test_version_bump_check_rejects_an_executable_working_tree_file(
    lock_repo: Path, path: str
) -> None:
    bumped_working_tree(lock_repo)
    (lock_repo / path).chmod(0o755)
    with pytest.raises(release.ReleaseError, match=f"{path}.*mode"):
        release.require_version_bump_only(
            GitCommit(lock_repo, "HEAD"), WorkingTree(lock_repo), [path], "0.0.1"
        )


@pytest.mark.parametrize("path", ["apps/ui/package.json", "uv.lock"])
def test_version_bump_check_rejects_a_symlinked_working_tree_file(
    lock_repo: Path, path: str
) -> None:
    bumped_working_tree(lock_repo)
    target = lock_repo / "elsewhere"
    target.write_bytes((lock_repo / path).read_bytes())
    (lock_repo / path).unlink()
    (lock_repo / path).symlink_to(target)
    with pytest.raises(release.ReleaseError, match=f"{path}.*mode"):
        release.require_version_bump_only(
            GitCommit(lock_repo, "HEAD"), WorkingTree(lock_repo), [path], "0.0.1"
        )


def test_working_tree_reports_git_file_modes(tmp_path: Path) -> None:
    write(tmp_path, "plain", "x")
    write(tmp_path, "script", "x")
    (tmp_path / "script").chmod(0o755)
    (tmp_path / "link").symlink_to("plain")
    (tmp_path / "dir").mkdir()
    tree = WorkingTree(tmp_path)
    assert [tree.mode(name) for name in ("plain", "script", "link", "missing")] == [
        "100644",
        "100755",
        "120000",
        None,
    ]
    assert tree.mode("dir") not in {"100644", "100755", None}


def test_git_commit_reports_git_file_modes(repo: Path) -> None:
    (repo / "script").write_text("x")
    git(repo, "add", "script")
    git(repo, "update-index", "--chmod=+x", "script")
    commit(repo, "chore: adds a script")
    tree = GitCommit(repo, "HEAD")
    assert tree.mode("script") == "100755"
    assert tree.mode("package.json") == "100644"
    assert tree.mode("missing") is None
    assert tree.exists("script") and tree.glob("charts/*/Chart.yaml")


# --- commit-payload ------------------------------------------------------------

BRANCH = "release-prep/0.0.1"


@pytest.fixture
def payload_repo(lock_repo: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A repository whose working tree holds the bump to 0.0.1, ready to be committed."""
    monkeypatch.setenv("GITHUB_REPOSITORY", "agent-director/platform")
    write(lock_repo, ".gitignore", ".cache/\n")
    write(lock_repo, "README.md", "readme\n")
    git(lock_repo, "add", ".")
    commit(lock_repo, "chore: adds a readme")
    bumped_working_tree(lock_repo)
    return lock_repo


def run_payload(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    *,
    base: str | None = None,
    version: str = "0.0.1",
    branch: str = BRANCH,
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(
        [
            "commit-payload",
            "--base",
            base or head(root),
            "--branch",
            branch,
            "--version",
            version,
        ],
        root=root,
    )
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_commit_payload_is_the_graphql_request_for_the_bump(
    payload_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run_payload(payload_repo, capsys)
    assert (code, err) == (0, "")
    assert out.count("\n") == 1
    body = json.loads(out)
    assert set(body) == {"query", "variables"}
    assert body["query"] == (
        "mutation($input: CreateCommitOnBranchInput!)"
        "{createCommitOnBranch(input:$input){commit{oid}}}"
    )
    request = body["variables"]["input"]
    assert request["branch"] == {
        "repositoryNameWithOwner": "agent-director/platform",
        "branchName": BRANCH,
    }
    assert request["expectedHeadOid"] == head(payload_repo)
    assert request["message"] == {"headline": "chore(release): 0.0.1"}
    additions = request["fileChanges"]["additions"]
    assert set(request["fileChanges"]) == {"additions"}
    paths = [addition["path"] for addition in additions]
    assert paths == sorted(paths)
    version_paths = {f.path for f in version_files(WorkingTree(payload_repo))}
    assert set(paths) == version_paths | {"uv.lock"}
    for addition in additions:
        assert set(addition) == {"path", "contents"}
        data = base64.b64decode(addition["contents"], validate=True)
        assert data == (payload_repo / addition["path"]).read_bytes()


def test_commit_payload_only_adds_the_files_that_changed(
    payload_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # A version file that already holds the version is not part of the commit.
    git(payload_repo, "add", "libs/a/pyproject.toml")
    commit(payload_repo, "chore: sets one package early")
    _, out, _ = run_payload(payload_repo, capsys)
    paths = [
        addition["path"]
        for addition in json.loads(out)["variables"]["input"]["fileChanges"][
            "additions"
        ]
    ]
    assert "libs/a/pyproject.toml" not in paths
    assert "libs/b/pyproject.toml" in paths


def test_commit_payload_ignores_ignored_files(
    payload_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(payload_repo, ".cache/scratch.txt", "x\n")
    assert run_payload(payload_repo, capsys)[0] == 0


def test_commit_payload_requires_the_repository(
    payload_repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY")
    code, out, err = run_payload(payload_repo, capsys)
    assert (code, out) == (1, "")
    assert "GITHUB_REPOSITORY" in err


def test_commit_payload_requires_the_working_tree_to_sit_on_the_base(
    payload_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(payload_repo)
    commit(payload_repo, "chore: moves on")
    code, out, err = run_payload(payload_repo, capsys, base=base)
    assert (code, out) == (1, "")
    assert base in err


def edit_file(path: str, text: str) -> Callable[[Path], None]:
    def edit(root: Path) -> None:
        target = root / path
        target.write_text(target.read_text() + text)

    return edit


def add_untracked(root: Path) -> None:
    write(root, "new.txt", "x\n")


def stage_new_file(root: Path) -> None:
    write(root, "new.txt", "x\n")
    git(root, "add", "new.txt")


def delete_readme(root: Path) -> None:
    (root / "README.md").unlink()


def revert_bump(root: Path) -> None:
    git(root, "checkout", "--", ".")


def make_executable(root: Path) -> None:
    (root / "libs/a/pyproject.toml").chmod(0o755)


def make_symlink(root: Path) -> None:
    # In an ignored directory, so that only the link itself is a change.
    target = root / ".cache/elsewhere"
    target.parent.mkdir()
    target.write_bytes((root / "uv.lock").read_bytes())
    (root / "uv.lock").unlink()
    (root / "uv.lock").symlink_to(target)


def swap_lock(root: Path) -> None:
    write(root, "uv.lock", lock_text("0.0.1", requests_version="9.9.9"))


def add_gitlink(root: Path) -> None:
    git(root, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor/x")


@pytest.mark.parametrize(
    "spoil",
    [
        edit_file("README.md", "changed\n"),
        add_untracked,
        stage_new_file,
        delete_readme,
        revert_bump,
        edit_file("apps/ui/package.json", "\n"),
        edit_file("libs/a/pyproject.toml", '\n[build-system]\nrequires = ["evil"]\n'),
        swap_lock,
        make_executable,
        make_symlink,
        add_gitlink,
    ],
    ids=[
        "extra modified file",
        "untracked file",
        "staged new file",
        "deleted file",
        "empty diff",
        "edit inside a version file",
        "build-system edit",
        "non-version lock change",
        "executable bit",
        "symlink",
        "gitlink",
    ],
)
def test_commit_payload_rejects_a_working_tree_that_is_more_than_the_bump(
    payload_repo: Path,
    capsys: pytest.CaptureFixture[str],
    spoil: Callable[[Path], None],
) -> None:
    spoil(payload_repo)
    code, out, err = run_payload(payload_repo, capsys)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and err.count("\n") == 1


def test_commit_payload_rejects_a_version_that_differs_from_the_files(
    payload_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = run_payload(payload_repo, capsys, version="0.0.2")
    assert (code, out) == (1, "")
    assert "bump 0.0.2" in err


def test_commit_payload_shares_the_release_commit_comparison(
    payload_repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[object, object, list[str], str]] = []

    def stop(
        before: release.Source, after: release.Source, changed: Sequence[str], v: str
    ) -> None:
        calls.append((before, after, sorted(changed), v))
        raise release.ReleaseError("compared")

    monkeypatch.setattr(release, "require_version_bump_only", stop)
    code, _, err = run_payload(payload_repo, capsys)
    assert (code, err) == (1, "release: compared\n")
    (before, after, changed, version) = calls[0]
    assert isinstance(before, GitCommit) and before.sha == head(payload_repo)
    assert isinstance(after, WorkingTree)
    assert version == "0.0.1"
    assert "uv.lock" in changed and "README.md" not in changed


@pytest.mark.parametrize(
    "argv",
    [
        ["--base", "abc", "--branch", BRANCH, "--version", "0.0.1"],
        ["--base", "a" * 40, "--branch", "refs/heads/x", "--version", "0.0.1"],
        ["--base", "a" * 40, "--branch", "", "--version", "0.0.1"],
        ["--base", "a" * 40, "--branch", "a b", "--version", "0.0.1"],
        ["--base", "a" * 40, "--branch", BRANCH, "--version", "1.0"],
        ["--branch", BRANCH, "--version", "0.0.1"],
    ],
)
def test_commit_payload_arguments_are_usage_errors(
    tmp_path: Path, argv: list[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        release.main(["commit-payload", *argv], root=tmp_path)
    assert raised.value.code == 2


# --- images plan -----------------------------------------------------------------

REGISTRY_PREFIX = "ghcr.io/agent-director"
SUBSTRATE_DOCKERFILE = "ARG AGENT_SUBSTRATE_VERSION=v1.0.1\n" + "".join(
    f"FROM scratch AS {name}\nARG AGENT_SUBSTRATE_VERSION\n"
    'LABEL io.agent-director.upstream-version="${AGENT_SUBSTRATE_VERSION}"\n'
    for name in ("ateapi", "atecontroller")
)
PLAN_NAMES = ["ateapi", "atecontroller", "relay", "unified-api"]
REVISION = "org.opencontainers.image.revision"
STATUS = "io.agent-director.status"
UPSTREAM = "io.agent-director.upstream-version"


def image_digest(name: str) -> str:
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


@pytest.fixture
def plan_repo(repo: Path) -> Path:
    write(repo, "images/agent-substrate/Dockerfile", SUBSTRATE_DOCKERFILE)
    write(repo, "images/relay/Dockerfile", DOCKERFILE)
    write(repo, "images/unified-api/Dockerfile", DOCKERFILE)
    git(repo, "add", ".")
    commit(repo, "feat: adds images")
    return repo


class FakeRegistry:
    """A fake crane over tags (reference to digest) and labels (digest to labels)."""

    def __init__(self) -> None:
        self.tags: dict[str, str] = {}
        self.labels: dict[str, object] = {}
        self.failures: dict[str, tuple[int, str]] = {}
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        command, reference = argv[1], argv[-1]
        if reference in self.failures:
            code, stderr = self.failures[reference]
            return subprocess.CompletedProcess(list(argv), code, "", stderr)
        if command == "digest" and reference in self.tags:
            return subprocess.CompletedProcess(
                list(argv), 0, self.tags[reference] + "\n", ""
            )
        if command == "digest":
            stderr = f"Error: GET {reference}: MANIFEST_UNKNOWN: manifest unknown"
            return subprocess.CompletedProcess(list(argv), 1, "", stderr)
        if command == "config":
            labels = self.labels.get(reference.split("@")[1])
            output = json.dumps({"config": {"Labels": labels}})
            return subprocess.CompletedProcess(list(argv), 0, output, "")
        assert command == "tag"
        repository, digest = argv[2].split("@")
        self.tags[f"{repository}:{argv[3]}"] = digest
        return subprocess.CompletedProcess(list(argv), 0, "", "")

    def tagging(self) -> list[list[str]]:
        return [call for call in self.calls if call[1] == "tag"]


def plan_registry(sha: str, tag: str | None = None) -> FakeRegistry:
    registry = FakeRegistry()
    for name in PLAN_NAMES:
        digest = image_digest(name)
        registry.tags[f"{REGISTRY_PREFIX}/{name}:{tag or sha}"] = digest
        labels = {REVISION: sha}
        if name.startswith("ate"):
            labels[UPSTREAM] = "v1.0.1"
        if name == "relay":
            labels[STATUS] = "placeholder"
        registry.labels[digest] = labels
    return registry


def run_images(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    sha: str,
    registry: FakeRegistry,
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(["images", sha], root=root, runner=registry)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_images_plan_reads_digest_labels_and_flags(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sha = head(plan_repo)
    registry = plan_registry(sha)
    code, out, err = run_images(plan_repo, capsys, sha, registry)
    assert (code, err) == (0, "")
    assert out.count("\n") == 1
    assert json.loads(out) == [
        {
            "name": name,
            "digest": image_digest(name),
            "placeholder": name == "relay",
            "upstream": "1.0.1" if name.startswith("ate") else None,
        }
        for name in PLAN_NAMES
    ]
    assert [call[:2] for call in registry.calls[:2]] == [
        ["crane", "digest"],
        ["crane", "config"],
    ]
    assert registry.calls[0][2] == f"{REGISTRY_PREFIX}/ateapi:{sha}"
    assert registry.calls[1][2:] == [
        "--platform",
        "linux/amd64",
        f"{REGISTRY_PREFIX}/ateapi@{image_digest('ateapi')}",
    ]


def test_images_plan_follows_the_discovered_images_not_a_list(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(plan_repo, "images/extra/Dockerfile", DOCKERFILE)
    git(plan_repo, "add", ".")
    sha = commit(plan_repo, "feat: adds extra")
    registry = plan_registry(sha)
    registry.tags[f"{REGISTRY_PREFIX}/extra:{sha}"] = image_digest("extra")
    registry.labels[image_digest("extra")] = {REVISION: sha}
    code, out, _ = run_images(plan_repo, capsys, sha, registry)
    assert code == 0
    assert [image["name"] for image in json.loads(out)] == [
        "ateapi",
        "atecontroller",
        "extra",
        "relay",
        "unified-api",
    ]


def test_images_plan_can_look_up_another_tag_and_still_binds_the_revision(
    plan_repo: Path,
) -> None:
    sha = head(plan_repo)
    registry = plan_registry(sha, tag="0.0.1")
    found = release.image_plan(plan_repo, sha, registry, tag="0.0.1")
    assert [image.name for image in found] == PLAN_NAMES
    assert registry.calls[0][2] == f"{REGISTRY_PREFIX}/ateapi:0.0.1"
    registry.labels[image_digest("relay")] = {REVISION: "f" * 40, STATUS: "placeholder"}
    with pytest.raises(release.ReleaseError, match="relay"):
        release.image_plan(plan_repo, sha, registry, tag="0.0.1")


def break_registry(registry: FakeRegistry, sha: str, how: str) -> None:
    digest = image_digest("relay")
    if how == "revision":
        registry.labels[digest] = {REVISION: "f" * 40, STATUS: "placeholder"}
    elif how == "no revision":
        registry.labels[digest] = {STATUS: "placeholder"}
    elif how == "no labels":
        registry.labels[digest] = None
    elif how == "labels not an object":
        registry.labels[digest] = ["x"]
    elif how == "digest":
        registry.tags[f"{REGISTRY_PREFIX}/relay:{sha}"] = "sha256:abc"
    elif how == "digest with a second line":
        registry.tags[f"{REGISTRY_PREFIX}/relay:{sha}"] = image_digest("relay") + "\nx"
    elif how == "digest in capitals":
        registry.tags[f"{REGISTRY_PREFIX}/relay:{sha}"] = image_digest("relay").upper()
    elif how == "status":
        registry.labels[digest] = {REVISION: sha, STATUS: "deprecated"}
    elif how == "upstream mismatch":
        registry.labels[image_digest("ateapi")] = {REVISION: sha, UPSTREAM: "v1.0.2"}
    elif how == "upstream missing":
        registry.labels[image_digest("atecontroller")] = {REVISION: sha}
    elif how == "upstream empty":
        registry.labels[image_digest("atecontroller")] = {REVISION: sha, UPSTREAM: ""}
    elif how == "digest lookup":
        registry.failures[f"{REGISTRY_PREFIX}/relay:{sha}"] = (1, "denied\n::error::x")
    elif how == "absent":
        del registry.tags[f"{REGISTRY_PREFIX}/relay:{sha}"]
    elif how == "config lookup":
        registry.failures[f"{REGISTRY_PREFIX}/relay@{digest}"] = (1, "denied")
    else:
        raise AssertionError(how)


@pytest.mark.parametrize(
    "how",
    [
        "revision",
        "no revision",
        "no labels",
        "labels not an object",
        "digest",
        "digest with a second line",
        "digest in capitals",
        "status",
        "upstream mismatch",
        "upstream missing",
        "upstream empty",
        "digest lookup",
        "absent",
        "config lookup",
    ],
)
def test_images_plan_rejects_each_bad_image(
    plan_repo: Path, capsys: pytest.CaptureFixture[str], how: str
) -> None:
    sha = head(plan_repo)
    registry = plan_registry(sha)
    break_registry(registry, sha, how)
    code, out, err = run_images(plan_repo, capsys, sha, registry)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and err.count("\n") == 1
    assert ("ate" if how.startswith("upstream") else "relay") in err
    if how == "absent":
        assert "registry has no" in err


def test_images_plan_rejects_a_sha_that_is_not_in_the_repository(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = plan_registry("f" * 40)
    code, out, err = run_images(plan_repo, capsys, "f" * 40, registry)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and registry.calls == []


def test_images_plan_rejects_a_substrate_dockerfile_without_one_version_argument(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for text in (
        SUBSTRATE_DOCKERFILE.replace("ARG AGENT_SUBSTRATE_VERSION=v1.0.1\n", "", 1),
        "ARG AGENT_SUBSTRATE_VERSION=v1.0.0\n" + SUBSTRATE_DOCKERFILE,
    ):
        write(plan_repo, "images/agent-substrate/Dockerfile", text)
        git(plan_repo, "add", ".")
        sha = commit(plan_repo, "fix: changes the argument")
        code, _, err = run_images(plan_repo, capsys, sha, plan_registry(sha))
        assert code == 1
        assert "AGENT_SUBSTRATE_VERSION" in err


def test_images_plan_escapes_untrusted_registry_text(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sha = head(plan_repo)
    registry = plan_registry(sha)
    break_registry(registry, sha, "digest lookup")
    code, _, err = run_images(plan_repo, capsys, sha, registry)
    # The failure text has a newline and a workflow command; neither may start a line.
    assert code == 1
    assert err.count("\n") == 1
    assert "\\n::error::x" in err


def test_images_plan_keeps_only_one_leading_v_off_the_upstream(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(
        plan_repo,
        "images/agent-substrate/Dockerfile",
        SUBSTRATE_DOCKERFILE.replace("=v1.0.1", "=vv1.0.1"),
    )
    git(plan_repo, "add", ".")
    sha = commit(plan_repo, "fix: odd version")
    registry = plan_registry(sha)
    for name in ("ateapi", "atecontroller"):
        registry.labels[image_digest(name)] = {REVISION: sha, UPSTREAM: "vv1.0.1"}
    code, out, _ = run_images(plan_repo, capsys, sha, registry)
    assert code == 0
    assert json.loads(out)[0]["upstream"] == "v1.0.1"


@pytest.mark.parametrize("upstream", ["v1.0+x", "v", "v" + "1" * 101])
def test_images_plan_rejects_an_upstream_version_that_cannot_be_a_tag(
    plan_repo: Path, capsys: pytest.CaptureFixture[str], upstream: str
) -> None:
    # The Dockerfile and the label agree, so only the tag-name rule can refuse it.
    write(
        plan_repo,
        "images/agent-substrate/Dockerfile",
        SUBSTRATE_DOCKERFILE.replace("=v1.0.1", f"={upstream}"),
    )
    git(plan_repo, "add", ".")
    sha = commit(plan_repo, "fix: odd version")
    registry = plan_registry(sha)
    for name in ("ateapi", "atecontroller"):
        registry.labels[image_digest(name)] = {REVISION: sha, UPSTREAM: upstream}
    code, out, err = run_images(plan_repo, capsys, sha, registry)
    assert (code, out) == (1, "")
    assert "invalid upstream version" in err


# --- upgrade-base ------------------------------------------------------------


DENIED = "Error: GET https://ghcr.io/token?scope=x: DENIED: requested access is denied"


def publish(
    registry: FakeRegistry, sha: str, *names: str, tag: str | None = None
) -> None:
    """Publish the images of ``sha`` at a digest of their own."""
    for name in names or PLAN_NAMES:
        digest = image_digest(f"{name}@{sha}")
        registry.tags[f"{REGISTRY_PREFIX}/{name}:{tag or sha}"] = digest
        labels = {REVISION: sha}
        if name.startswith("ate"):
            labels[UPSTREAM] = "v1.0.1"
        registry.labels[digest] = labels


def run_upgrade_base(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    registry: FakeRegistry,
    base: str,
    change: str,
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(
        ["upgrade-base", "--base", base, "--head", change, "--out", str(root / "out")],
        root=root,
        runner=registry,
    )
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def base_record(root: Path) -> dict[str, Any]:
    return json.loads((root / "out/base.json").read_text())


def change_file(root: Path, path: str) -> str:
    write(root, path, "changed\n")
    git(root, "add", path)
    return commit(root, f"fix: changes {path}")


def test_upgrade_base_is_the_base_when_all_its_images_are_published(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(plan_repo)
    registry = FakeRegistry()
    publish(registry, base)
    # Without a release, a schema change starts from main like any other.
    change = change_file(plan_repo, "libs/db/agent_director_db/x.py")
    code, out, err = run_upgrade_base(plan_repo, capsys, registry, base, change)
    assert (code, err) == (0, "")
    assert out == f"upgrade from main at {base}\n"
    assert base_record(plan_repo) == {
        "commit": base,
        "kind": "main",
        "version": None,
        "skipped": [],
    }
    assert release.read_expected_digests(plan_repo / "out/digests.tsv") == {
        name: image_digest(f"{name}@{base}") for name in PLAN_NAMES
    }
    assert {call[1] for call in registry.calls} == {"digest", "config"}
    assert len(registry.calls) == 2 * len(PLAN_NAMES)


@pytest.mark.parametrize(
    ("how", "answer"),
    [
        ("not found", "MANIFEST_UNKNOWN: manifest unknown"),
        ("not found", "NAME_UNKNOWN: repository name not known"),
        ("denied", "DENIED: requested access is denied"),
        ("denied", "UNAUTHORIZED: authentication required"),
        ("wrong revision", ""),
    ],
)
def test_upgrade_base_steps_back_over_a_commit_with_an_unusable_image(
    plan_repo: Path, capsys: pytest.CaptureFixture[str], how: str, answer: str
) -> None:
    earlier = head(plan_repo)
    base = commit(plan_repo, "fix: the base")
    registry = FakeRegistry()
    publish(registry, earlier)
    publish(registry, base)
    reference = f"{REGISTRY_PREFIX}/relay:{base}"
    if answer:
        registry.failures[reference] = (1, f"Error: GET {reference}: {answer}")
    else:
        registry.labels[image_digest(f"relay@{base}")] = {REVISION: earlier}
    code, out, err = run_upgrade_base(plan_repo, capsys, registry, base, base)
    assert (code, err) == (0, "")
    assert f"skipped {base}: relay: {how}" in out
    record = base_record(plan_repo)
    assert record["commit"] == earlier
    assert record["skipped"] == [{"commit": base, "images": {"relay": how}}]


def test_upgrade_base_of_a_queue_commit_is_the_nearest_published_ancestor(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main = head(plan_repo)
    git(plan_repo, "switch", "-q", "-c", "queue")
    commit(plan_repo, "feat: first in the queue")
    base = commit(plan_repo, "feat: second in the queue")
    change = commit(plan_repo, "feat: this change")
    registry = FakeRegistry()
    publish(registry, main)
    code, _, _ = run_upgrade_base(plan_repo, capsys, registry, base, change)
    assert code == 0
    record = base_record(plan_repo)
    assert record["commit"] == main and len(record["skipped"]) == 2


def test_upgrade_base_does_not_expect_an_image_that_the_change_adds(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(plan_repo)
    registry = FakeRegistry()
    publish(registry, base)
    change = change_file(plan_repo, "images/extra/Dockerfile")
    assert run_upgrade_base(plan_repo, capsys, registry, base, change)[0] == 0
    assert "extra" not in (plan_repo / "out/digests.tsv").read_text()


@pytest.mark.parametrize(
    ("path", "kind"),
    [
        ("charts/platform/values.yaml", "release"),
        ("charts/image-policy/values.yaml", "release"),
        ("libs/db/agent_director_db/models/x.py", "release"),
        ("libs/db/tests/x.py", "main"),
        ("apps/core/x.py", "main"),
    ],
)
def test_upgrade_base_after_a_release_depends_on_what_the_change_touches(
    plan_repo: Path, capsys: pytest.CaptureFixture[str], path: str, kind: str
) -> None:
    released = head(plan_repo)
    tag(plan_repo, "v0.0.9")
    newest = commit(plan_repo, "fix: released later")
    tag(plan_repo, "v0.0.10")
    base = commit(plan_repo, "fix: on main")
    registry = FakeRegistry()
    publish(registry, released, tag="0.0.9")
    publish(registry, newest, tag="0.0.10")
    publish(registry, base)
    change_file(plan_repo, path)
    # Every commit of the change counts, not only its last one.
    change = commit(plan_repo, "fix: something else")
    code, _, err = run_upgrade_base(plan_repo, capsys, registry, base, change)
    assert (code, err) == (0, "")
    record = base_record(plan_repo)
    expected = (newest, "0.0.10") if kind == "release" else (base, None)
    assert (record["commit"], record["version"]) == expected
    assert record["kind"] == kind
    digests = release.read_expected_digests(plan_repo / "out/digests.tsv")
    assert digests["relay"] == image_digest(f"relay@{expected[0]}")


def test_upgrade_base_counts_a_file_that_moves_out_of_the_charts(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(plan_repo)
    tag(plan_repo, "v0.0.1")
    registry = FakeRegistry()
    publish(registry, base, tag="0.0.1")
    git(plan_repo, "mv", "charts/platform/Chart.yaml", "moved.yaml")
    change = commit(plan_repo, "fix: moves a file")
    assert run_upgrade_base(plan_repo, capsys, registry, base, change)[0] == 0
    assert base_record(plan_repo)["kind"] == "release"


def test_upgrade_base_ignores_a_release_that_the_base_does_not_contain(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(plan_repo)
    commit(plan_repo, "chore(release): 0.0.1")
    tag(plan_repo, "v0.0.1")
    git(plan_repo, "switch", "-q", "-c", "older", base)
    change = change_file(plan_repo, "charts/platform/values.yaml")
    registry = FakeRegistry()
    publish(registry, base)
    assert run_upgrade_base(plan_repo, capsys, registry, base, change)[0] == 0
    assert base_record(plan_repo)["kind"] == "main"


def test_upgrade_base_refuses_a_base_that_the_change_does_not_contain(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    old = head(plan_repo)
    base = commit(plan_repo, "chore(release): 0.0.1")
    tag(plan_repo, "v0.0.1")
    git(plan_repo, "switch", "-q", "-c", "not-rebased", old)
    change = change_file(plan_repo, "charts/platform/values.yaml")
    registry = FakeRegistry()
    publish(registry, base, tag="0.0.1")
    code, _, err = run_upgrade_base(plan_repo, capsys, registry, base, change)
    assert code == 1 and "rebase the change first" in err
    assert registry.calls == []


def test_upgrade_base_never_falls_back_from_an_incomplete_release(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(plan_repo)
    tag(plan_repo, "v0.0.1")
    registry = FakeRegistry()
    publish(registry, base)
    publish(registry, base, tag="0.0.1")
    registry.failures[f"{REGISTRY_PREFIX}/relay:0.0.1"] = (1, DENIED)
    change = change_file(plan_repo, "charts/platform/values.yaml")
    code, _, err = run_upgrade_base(plan_repo, capsys, registry, base, change)
    assert code == 1
    assert "v0.0.1" in err and "relay: denied (make this package public)" in err
    assert not (plan_repo / "out").exists()


def test_upgrade_base_gives_up_after_20_earlier_commits(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    published = head(plan_repo)
    registry = FakeRegistry()
    publish(registry, published)
    for number in range(20):
        commit(plan_repo, f"fix: change {number}")
    base = head(plan_repo)
    assert run_upgrade_base(plan_repo, capsys, registry, base, base)[0] == 0
    assert base_record(plan_repo)["commit"] == published

    base = commit(plan_repo, "fix: one more")
    registry.failures[f"{REGISTRY_PREFIX}/relay:{base}"] = (1, DENIED)
    code, _, err = run_upgrade_base(plan_repo, capsys, registry, base, base)
    assert code == 1
    assert err.count("\n") == 1
    assert "relay: denied (make this package public)" in err
    assert "unified-api: not found" in err


@pytest.mark.parametrize(
    "stderr",
    [
        "Error: GET https://ghcr.io/v2/x: unexpected status code 503",
        "dial tcp: i/o timeout",
        "Error: GET https://ghcr.io/v2/x: TOOMANYREQUESTS: rate limited",
        # The answer to the HEAD is not the final one.
        "HEAD request failed: HEAD x: DENIED: denied\nError: GET x: connection reset",
    ],
)
def test_upgrade_base_stops_at_once_when_the_registry_is_out(
    plan_repo: Path, capsys: pytest.CaptureFixture[str], stderr: str
) -> None:
    earlier = head(plan_repo)
    base = commit(plan_repo, "fix: the base")
    registry = FakeRegistry()
    publish(registry, earlier)
    first = f"{REGISTRY_PREFIX}/{PLAN_NAMES[0]}:{base}"
    registry.failures[first] = (1, stderr)
    code, out, err = run_upgrade_base(plan_repo, capsys, registry, base, base)
    assert (code, out) == (1, "")
    assert err.count("\n") == 1
    assert [call[-1] for call in registry.calls] == [first]


def test_upgrade_base_stops_at_a_malformed_digest(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    earlier = head(plan_repo)
    base = commit(plan_repo, "fix: the base")
    registry = FakeRegistry()
    publish(registry, earlier)
    publish(registry, base)
    registry.tags[f"{REGISTRY_PREFIX}/relay:{base}"] = "sha256:abc"
    code, _, err = run_upgrade_base(plan_repo, capsys, registry, base, base)
    assert code == 1 and "malformed digest" in err


def test_upgrade_base_refuses_a_commit_without_images(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(repo)
    code, _, err = run_upgrade_base(repo, capsys, FakeRegistry(), base, base)
    assert code == 1 and "no Dockerfiles found" in err
    assert not (repo / "out").exists()


def test_upgrade_base_refuses_a_shallow_clone(
    plan_repo: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    clone = tmp_path_factory.mktemp("shallow") / "clone"
    git(plan_repo, "clone", "-q", "--depth=1", f"file://{plan_repo}", str(clone))
    sha = head(clone)
    with pytest.raises(release.ReleaseError, match="shallow"):
        release.upgrade_base(clone, sha, sha, FakeRegistry())


# --- verify-attestations ---------------------------------------------------------

SIGNER = "agent-director/platform/.github/workflows/_build-scan-push.yml"
SCAN_POLICY = (
    "no fixable HIGH or CRITICAL library finding, "
    "no fixable CRITICAL OS finding, "
    "no HIGH or CRITICAL secret finding in UTF-8 text files "
    "outside base image layers, AWS sample keys excepted; "
    "package records without a name or version are not checked"
)
SCAN_STARTED = "2026-12-20T01:00:00Z"
SCAN_FINISHED = "2026-12-20T01:02:00Z"
SCAN_DB_UPDATED = "2026-12-20T00:00:00Z"


def image_entry(name: str, upstream: str | None = None) -> dict[str, object]:
    return {
        "name": name,
        "digest": image_digest(name),
        "placeholder": False,
        "upstream": upstream,
    }


def write_images(root: Path, images: Sequence[dict[str, object]]) -> Path:
    return write_json(root, "images.json", list(images))


def sbom_predicate(
    name: str,
    digest: str | None = None,
    *,
    spdx_version: str = "SPDX-2.3",
    spdx_id: str = "SPDXRef-DOCUMENT",
    packages: object = None,
    doc_name: str | None = None,
) -> dict[str, object]:
    return {
        "spdxVersion": spdx_version,
        "SPDXID": spdx_id,
        "name": doc_name
        if doc_name is not None
        else f"{REGISTRY_PREFIX}/{name}@{digest or image_digest(name)}",
        "packages": [{"name": "pkg-a"}] if packages is None else packages,
    }


def scan_predicate(
    name: str,
    commit: str,
    digest: str | None = None,
    *,
    passed: object = True,
    counts: dict[str, object] | None = None,
    started: str = SCAN_STARTED,
    finished: str = SCAN_FINISHED,
    db_updated: str = SCAN_DB_UPDATED,
    image_ref: str | None = None,
    scanner_uri: str = release.TRIVY_SCANNER_URI,
    scanner_version: object = "0.69.3",
    policy: object = SCAN_POLICY,
) -> dict[str, object]:
    return {
        "invocation": {
            "image": image_ref
            if image_ref is not None
            else f"{REGISTRY_PREFIX}/{name}@{digest or image_digest(name)}",
            "commit": commit,
        },
        "scanner": {
            "uri": scanner_uri,
            "version": scanner_version,
            "db": {
                "uri": "mirror.gcr.io/aquasec/trivy-db:2",
                "version": "2",
                "lastUpdate": db_updated,
            },
            "result": {
                "policy": policy,
                "passed": passed,
                "counts": counts
                if counts is not None
                else {
                    "library": {"high": 0, "critical": 0},
                    "os": {"high": 0, "critical": 0},
                    "secrets": 0,
                },
            },
        },
        "metadata": {
            "scanStartedOn": started,
            "scanFinishedOn": finished,
        },
    }


def attestation(
    name: str,
    source: str,
    *,
    trigger: str = "push",
    workflow_sha: str | None = None,
    subject: str | None = None,
    subject_digest: str | None = None,
    predicate_type: str = release.PROVENANCE_PREDICATE,
    predicate: object = None,
) -> dict[str, object]:
    """One `gh attestation verify --format json` result (the measured shape)."""
    statement: dict[str, object] = {
        "subject": [
            {
                "name": f"{REGISTRY_PREFIX}/{subject or name}",
                "digest": {
                    "sha256": (subject_digest or image_digest(name)).removeprefix(
                        "sha256:"
                    )
                },
            }
        ],
        "predicateType": predicate_type,
    }
    if predicate is not None:
        statement["predicate"] = predicate
    return {
        "attestation": {"bundle": {}},
        "verificationResult": {
            "signature": {
                "certificate": {
                    "sourceRepositoryDigest": source,
                    "sourceRepositoryRef": "refs/heads/main",
                    "githubWorkflowTrigger": trigger,
                    "githubWorkflowSHA": workflow_sha or source,
                }
            },
            "statement": statement,
        },
    }


def _provenance_source(found: object) -> str | None:
    if not isinstance(found, list):
        return None
    for entry in found:
        if not isinstance(entry, dict):
            continue
        source = release.lookup(
            entry,
            "verificationResult",
            "signature",
            "certificate",
            "sourceRepositoryDigest",
        )
        if isinstance(source, str) and release.SHA40.fullmatch(source):
            return source
    return None


def evidence_bundle(
    name: str,
    commit: str,
    *,
    source: str | None = None,
    digest: str | None = None,
    provenance: list[Any] | str | None = None,
    sbom: list[Any] | str | None = None,
    scan: list[Any] | str | None = None,
) -> dict[str, list[Any] | str]:
    cert_source = source or commit
    image_dig = digest or image_digest(name)
    return {
        release.PROVENANCE_PREDICATE: (
            [attestation(name, cert_source, subject_digest=image_dig)]
            if provenance is None
            else provenance
        ),
        release.SBOM_PREDICATE: (
            [
                attestation(
                    name,
                    cert_source,
                    subject_digest=image_dig,
                    predicate_type=release.SBOM_PREDICATE,
                    predicate=sbom_predicate(name, image_dig),
                )
            ]
            if sbom is None
            else sbom
        ),
        release.SCAN_PREDICATE: (
            [
                attestation(
                    name,
                    cert_source,
                    subject_digest=image_dig,
                    predicate_type=release.SCAN_PREDICATE,
                    predicate=scan_predicate(name, commit, image_dig),
                )
            ]
            if scan is None
            else scan
        ),
    }


class FakeGh:
    def __init__(
        self,
        results: dict[str, Any],
        *,
        default_commit: str | None = None,
    ) -> None:
        self.results = results
        self.default_commit = default_commit
        self.failing: set[str | tuple[str, str]] = set()
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        if list(argv) == ["gh", "--version"]:
            return subprocess.CompletedProcess(
                list(argv), 0, "gh version 2.107.0 (2026-01-01)\nhttps://x\n", ""
            )
        target = argv[3]
        name, digest = target.rsplit("/", 1)[1].split("@", 1)
        predicate_type = argv[argv.index("--predicate-type") + 1]
        if name in self.failing or (name, predicate_type) in self.failing:
            return subprocess.CompletedProcess(list(argv), 1, "", "no match\n::x::")
        entry = self.results[name]
        if isinstance(entry, dict):
            found = entry[predicate_type]
        elif predicate_type == release.PROVENANCE_PREDICATE:
            found = entry
        else:
            source = _provenance_source(entry) or self.default_commit or "0" * 40
            if predicate_type == release.SBOM_PREDICATE:
                found = [
                    attestation(
                        name,
                        source,
                        subject_digest=digest,
                        predicate_type=release.SBOM_PREDICATE,
                        predicate=sbom_predicate(name, digest),
                    )
                ]
            elif predicate_type == release.SCAN_PREDICATE:
                found = [
                    attestation(
                        name,
                        source,
                        subject_digest=digest,
                        predicate_type=release.SCAN_PREDICATE,
                        predicate=scan_predicate(
                            name, self.default_commit or source, digest
                        ),
                    )
                ]
            else:
                raise AssertionError(f"unexpected predicate_type: {predicate_type!r}")
        output = found if isinstance(found, str) else json.dumps(found)
        return subprocess.CompletedProcess(list(argv), 0, output, "")


@pytest.fixture
def chain(repo: Path) -> list[str]:
    """Four first-parent commits on origin/main, oldest first, then one off-chain commit."""
    shas = [head(repo)] + [commit(repo, f"fix: change {n}") for n in range(3)]
    git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    git(repo, "checkout", "-q", "-b", "side", shas[0])
    shas.append(commit(repo, "feat: only on the side"))
    git(repo, "checkout", "-q", "main")
    return shas


def run_verify(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    sha: str,
    images: Sequence[dict[str, object]],
    gh: FakeGh,
    *extra: str,
) -> tuple[int, str]:
    previous_default = gh.default_commit
    if gh.default_commit is None:
        gh.default_commit = sha
    try:
        path = write_images(root, images)
        capsys.readouterr()
        code = release.main(
            ["verify-attestations", sha, "--images", str(path), *extra],
            root=root,
            runner=gh,
        )
        return code, capsys.readouterr().err
    finally:
        gh.default_commit = previous_default


def verified(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    sha: str,
    results: Sequence[object],
) -> tuple[int, str]:
    gh = FakeGh({"relay": list(results)})
    return run_verify(root, capsys, sha, [image_entry("relay")], gh)


def test_verify_attestations_passes_when_the_attested_commit_is_the_release_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(
        {
            "relay": [attestation("relay", chain[2])],
            "ateapi": [attestation("ateapi", chain[2])],
        }
    )
    images = [image_entry("relay"), image_entry("ateapi", "1.0.1")]
    assert run_verify(repo, capsys, chain[2], images, gh) == (0, "")
    assert len(gh.calls) == 6
    assert [
        (
            call[3].rsplit("/", 1)[1].split("@")[0],
            call[call.index("--predicate-type") + 1],
        )
        for call in gh.calls
    ] == [
        (name, predicate_type)
        for name in ("relay", "ateapi")
        for _, predicate_type in release.STATEMENTS
    ]


def test_verify_attestations_passes_for_a_later_batch_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert verified(repo, capsys, chain[1], [attestation("relay", chain[3])]) == (0, "")


def test_verify_attestations_command_line_pins_the_signer_and_the_source(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh({"relay": [attestation("relay", chain[1])]})
    code, err = run_verify(repo, capsys, chain[1], [image_entry("relay")], gh)
    assert (code, err) == (0, "")
    assert gh.calls == [
        [
            "gh",
            "attestation",
            "verify",
            f"oci://{REGISTRY_PREFIX}/relay@{image_digest('relay')}",
            "--repo",
            "agent-director/platform",
            "--signer-workflow",
            SIGNER,
            "--source-ref",
            "refs/heads/main",
            "--deny-self-hosted-runners",
            "--predicate-type",
            predicate_type,
            "--format",
            "json",
        ]
        for _, predicate_type in release.STATEMENTS
    ]


def test_verify_attestations_accepts_one_good_result_among_bad_ones(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    results = [
        attestation("relay", chain[1], trigger="workflow_dispatch"),
        attestation("relay", chain[1]),
    ]
    assert verified(repo, capsys, chain[1], results) == (0, "")


def failing_results(chain: list[str]) -> dict[str, dict[str, object]]:
    """Results that each break exactly one check, for a release commit chain[2]."""
    return {
        "subject": attestation("relay", chain[3], subject="unified-api"),
        "subject digest": attestation(
            "relay", chain[3], subject_digest=image_digest("unified-api")
        ),
        "trigger": attestation("relay", chain[3], trigger="workflow_dispatch"),
        "workflow sha": attestation("relay", chain[3], workflow_sha=chain[2]),
        "not a sha": attestation("relay", "abc"),
        "off the chain": attestation("relay", chain[4]),
        "not descending": attestation("relay", chain[1]),
    }


@pytest.mark.parametrize(
    "kind",
    [
        "subject",
        "subject digest",
        "trigger",
        "workflow sha",
        "not a sha",
        "off the chain",
        "not descending",
    ],
)
def test_verify_attestations_rejects_each_failed_check(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    code, err = verified(repo, capsys, chain[2], [failing_results(chain)[kind]])
    assert code == 1
    assert err.startswith("release: relay: ") and err.count("\n") == 1


def test_verify_attestations_applies_every_check_to_the_same_result(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    results = failing_results(chain)
    for first, second in itertools.combinations(results, 2):
        code, _ = verified(repo, capsys, chain[2], [results[first], results[second]])
        assert code == 1, (first, second)


def test_verify_attestations_fails_when_gh_fails_or_finds_nothing(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh({"relay": [attestation("relay", chain[1])]})
    gh.failing.add("relay")
    code, err = run_verify(repo, capsys, chain[1], [image_entry("relay")], gh)
    assert code == 1
    assert "relay" in err and "\\n::x::" in err
    assert verified(repo, capsys, chain[1], [])[0] == 1


def test_verify_attestations_names_the_first_image_that_fails(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    gh = FakeGh(
        {
            "ateapi": [attestation("ateapi", chain[1])],
            "relay": [attestation("relay", chain[1], trigger="workflow_run")],
        }
    )
    images = [image_entry("ateapi", "1.0.1"), image_entry("relay")]
    code, err = run_verify(repo, capsys, chain[1], images, gh)
    assert code == 1
    assert err.startswith("release: relay: ")


@pytest.mark.parametrize(
    "drop",
    [
        ["verificationResult", "statement", "subject"],
        ["verificationResult", "statement", "predicateType"],
        ["verificationResult", "signature", "certificate", "githubWorkflowTrigger"],
        ["verificationResult", "signature", "certificate", "sourceRepositoryDigest"],
        ["verificationResult", "signature", "certificate", "githubWorkflowSHA"],
    ],
)
def test_verify_attestations_names_a_missing_field_and_the_gh_version(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], drop: list[str]
) -> None:
    result = attestation("relay", chain[1])
    parent: dict[str, object] = result
    for key in drop[:-1]:
        parent = cast(dict[str, object], parent[key])
    del parent[drop[-1]]
    code, err = verified(repo, capsys, chain[1], [result])
    assert code == 1
    assert ".".join(drop) in err
    assert "gh version 2.107.0" in err
    assert err.count("\n") == 1


@pytest.mark.parametrize(("label", "predicate_type"), release.STATEMENTS)
@pytest.mark.parametrize("output", ["", "not json", "{}", '"x"', "[1]"])
def test_verify_attestations_rejects_output_that_is_not_a_result_list(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    label: str,
    predicate_type: str,
    output: str,
) -> None:
    bundle = evidence_bundle("relay", chain[1])
    bundle[predicate_type] = output
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[1], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith(f"release: relay: {label}: ")


def test_verify_attestations_rejects_a_sha_that_is_not_on_the_chain(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    off = chain[4]
    assert verified(repo, capsys, off, [attestation("relay", off)])[0] == 1


def test_verify_attestations_needs_origin_main(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sha = head(repo)
    assert verified(repo, capsys, sha, [attestation("relay", sha)])[0] == 1


def test_verify_attestations_ignores_a_tag_named_like_the_main_branch(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    # A tag called `origin/main` wins over the remote branch of that name when a command
    # asks for it by the short name, so the chain would come from the tag's commit.
    git(repo, "tag", "origin/main", chain[4])
    forged = verified(repo, capsys, chain[4], [attestation("relay", chain[4])])
    assert forged[0] == 1
    assert "first-parent history" in forged[1]
    assert verified(repo, capsys, chain[1], [attestation("relay", chain[2])])[0] == 0


def test_verify_attestations_rejects_a_malformed_sha_as_a_usage_error(
    repo: Path,
) -> None:
    path = write_images(repo, [image_entry("relay")])
    with pytest.raises(SystemExit) as raised:
        release.main(["verify-attestations", "abc", "--images", str(path)], root=repo)
    assert raised.value.code == 2


def test_verify_image_evidence_returns_evidence_and_accepts_batch_and_os_high(
    repo: Path, chain: list[str]
) -> None:
    started = "2026-12-20T01:00:00.123456789Z"
    finished = "2026-12-20T01:02:00.987654321+00:00"
    db_updated = "2026-12-20T00:00:00.5Z"
    image = release.Image("relay", image_digest("relay"), False, None)
    bundle = evidence_bundle(
        "relay",
        chain[1],
        source=chain[3],
        scan=[
            attestation(
                "relay",
                chain[3],
                predicate_type=release.SCAN_PREDICATE,
                predicate=scan_predicate(
                    "relay",
                    chain[1],
                    counts={
                        "library": {"high": 0, "critical": 0},
                        "os": {"high": 7, "critical": 0},
                        "secrets": 0,
                    },
                    started=started,
                    finished=finished,
                    db_updated=db_updated,
                ),
            )
        ],
    )
    gh = FakeGh({"relay": bundle}, default_commit=chain[1])
    ev = release.verify_image_evidence(
        image, chain[1], release.first_parent(repo, release.MAIN_REF), gh
    )
    assert ev == release.Evidence("relay", image_digest("relay"), finished, db_updated)
    all_ev = release.verify_attestations(repo, chain[1], [image], gh)
    assert all_ev == [ev]


@pytest.mark.parametrize("predicate_type", [p for _, p in release.STATEMENTS])
def test_attestation_argv_pins_all_flags_for_each_statement(
    predicate_type: str,
) -> None:
    argv = release.attestation_argv("relay", image_digest("relay"), predicate_type)
    assert argv == [
        "gh",
        "attestation",
        "verify",
        f"oci://{REGISTRY_PREFIX}/relay@{image_digest('relay')}",
        "--repo",
        "agent-director/platform",
        "--signer-workflow",
        SIGNER,
        "--source-ref",
        "refs/heads/main",
        "--deny-self-hosted-runners",
        "--predicate-type",
        predicate_type,
        "--format",
        "json",
    ]


@pytest.mark.parametrize(
    ("label", "predicate_type"),
    release.STATEMENTS,
)
@pytest.mark.parametrize("mode", ["rc1", "empty"])
def test_verify_attestations_refuses_missing_statement(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    label: str,
    predicate_type: str,
    mode: str,
) -> None:
    bundle = evidence_bundle("relay", chain[2])
    if mode == "empty":
        bundle[predicate_type] = []
    gh = FakeGh({"relay": bundle})
    if mode == "rc1":
        gh.failing.add(("relay", predicate_type))
    code, err = run_verify(repo, capsys, chain[2], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith(f"release: relay: {label}: ")


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"passed": False}, "scanner.result.passed"),
        ({"passed": "true"}, "scanner.result.passed"),
        ({"passed": 1}, "scanner.result.passed"),
        ({"passed": None}, "scanner.result.passed"),
        (
            {
                "counts": {
                    "library": {"high": 1, "critical": 0},
                    "os": {"high": 0, "critical": 0},
                    "secrets": 0,
                }
            },
            "scanner.result.counts.library.high is 1, expected 0",
        ),
        (
            {
                "counts": {
                    "library": {"high": 0, "critical": 1},
                    "os": {"high": 0, "critical": 0},
                    "secrets": 0,
                }
            },
            "scanner.result.counts.library.critical is 1, expected 0",
        ),
        (
            {
                "counts": {
                    "library": {"high": 0, "critical": 0},
                    "os": {"high": 0, "critical": 1},
                    "secrets": 0,
                }
            },
            "scanner.result.counts.os.critical is 1, expected 0",
        ),
        (
            {
                "counts": {
                    "library": {"high": 0, "critical": 0},
                    "os": {"high": 0, "critical": 0},
                    "secrets": 1,
                }
            },
            "scanner.result.counts.secrets is 1, expected 0",
        ),
        (
            {
                "counts": {
                    "library": {"high": False, "critical": 0},
                    "os": {"high": 0, "critical": 0},
                    "secrets": 0,
                }
            },
            "expected a non-negative integer",
        ),
        (
            {
                "counts": {
                    "library": {"high": True, "critical": 0},
                    "os": {"high": 0, "critical": 0},
                    "secrets": 0,
                }
            },
            "expected a non-negative integer",
        ),
        (
            {
                "counts": {
                    "library": {"high": 0, "critical": 0},
                    "os": {"high": -1, "critical": 0},
                    "secrets": 0,
                }
            },
            "expected a non-negative integer",
        ),
        (
            {"image_ref": f"{REGISTRY_PREFIX}/unified-api@{image_digest('relay')}"},
            "invocation.image",
        ),
        (
            {"image_ref": f"{REGISTRY_PREFIX}/relay@{image_digest('unified-api')}"},
            "invocation.image",
        ),
        ({"commit": "f" * 40}, "invocation.commit"),
        (
            {"started": "9999-99-99T99:99:99+99:99"},
            "metadata.scanStartedOn is not a valid RFC 3339 timestamp",
        ),
        (
            {"finished": "not-a-date"},
            "metadata.scanFinishedOn is not a valid RFC 3339 timestamp",
        ),
        (
            {"started": "2026-12-20T01:00:00"},
            "metadata.scanStartedOn is not a valid RFC 3339 timestamp",
        ),
        (
            {"finished": "2026-12-20T01:00:00"},
            "metadata.scanFinishedOn is not a valid RFC 3339 timestamp",
        ),
        (
            {"started": "2026-01-01T00:00:00.123456٩٩٩Z"},
            "metadata.scanStartedOn is not a valid RFC 3339 timestamp",
        ),
        (
            {
                "started": "2026-12-20T02:00:00Z",
                "finished": "2026-12-20T01:00:00Z",
            },
            "metadata.scanStartedOn is after metadata.scanFinishedOn",
        ),
        (
            {
                "started": "2026-01-01T00:00:00.123456999Z",
                "finished": "2026-01-01T00:00:00.123456001Z",
            },
            "metadata.scanStartedOn is after metadata.scanFinishedOn",
        ),
        (
            {"db_updated": "not-a-date"},
            "scanner.db.lastUpdate is not a valid RFC 3339 timestamp",
        ),
        (
            {"scanner_uri": "https://example.com/scanner"},
            "scanner.uri",
        ),
        (
            {"scanner_version": ""},
            "scanner.version must be a non-empty string",
        ),
        (
            {"policy": "  "},
            "scanner.result.policy must be a non-empty string",
        ),
        (None, "predicate is not a JSON object"),
        ([], "predicate is not a JSON object"),
        ("str", "predicate is not a JSON object"),
    ],
    ids=[
        "passed-false",
        "passed-str-true",
        "passed-int-1",
        "passed-none",
        "library-high",
        "library-critical",
        "os-critical",
        "secrets",
        "count-bool-false",
        "count-bool-true",
        "count-negative",
        "wrong-image",
        "wrong-digest",
        "wrong-commit",
        "invalid-calendar-date",
        "invalid-finished-date",
        "naive-started-timestamp",
        "naive-finished-timestamp",
        "non-ascii-digits-timestamp",
        "started-after-finished",
        "started-after-finished-submicrosecond",
        "invalid-db-updated",
        "wrong-scanner-uri",
        "empty-scanner-version",
        "blank-policy",
        "predicate-none",
        "predicate-list",
        "predicate-str",
    ],
)
def test_verify_attestations_rejects_invalid_scan_predicate(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    overrides: dict[str, Any] | object,
    expected: str,
) -> None:
    if isinstance(overrides, dict):
        kwargs = dict(overrides)
        commit = kwargs.pop("commit", chain[2])
        bad_predicate: object = scan_predicate("relay", commit, **kwargs)
    else:
        bad_predicate = overrides
    bundle = evidence_bundle(
        "relay",
        chain[2],
        scan=[
            attestation(
                "relay",
                chain[2],
                predicate_type=release.SCAN_PREDICATE,
                predicate=bad_predicate,
            )
        ],
    )
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[2], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith("release: relay: scan: ")
    assert expected in err


def test_verify_attestations_accepts_scan_started_equal_to_finished(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    ts = "2026-01-01T00:00:00.123456789Z"
    bundle = evidence_bundle(
        "relay",
        chain[2],
        scan=[
            attestation(
                "relay",
                chain[2],
                predicate_type=release.SCAN_PREDICATE,
                predicate=scan_predicate("relay", chain[2], started=ts, finished=ts),
            )
        ],
    )
    gh = FakeGh({"relay": bundle})
    assert run_verify(repo, capsys, chain[2], [image_entry("relay")], gh) == (0, "")


def test_verify_attestations_rejects_scan_naming_batch_head_instead_of_release_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = evidence_bundle(
        "relay",
        chain[1],
        source=chain[3],
        scan=[
            attestation(
                "relay",
                chain[3],
                predicate_type=release.SCAN_PREDICATE,
                predicate=scan_predicate("relay", chain[3]),
            )
        ],
    )
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[1], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith("release: relay: scan: ")
    assert "invocation.commit" in err


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_verify_attestations_rejects_non_finite_json_constants(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], constant: str
) -> None:
    entry = attestation(
        "relay",
        chain[2],
        predicate_type=release.SCAN_PREDICATE,
        predicate=scan_predicate("relay", chain[2]),
    )
    entry["extra"] = "SENTINEL"
    raw = json.dumps([entry]).replace('"SENTINEL"', constant)
    bundle = evidence_bundle("relay", chain[2], scan=raw)
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[2], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith("release: relay: scan: ")
    assert "gh printed invalid JSON" in err


@pytest.mark.parametrize(
    ("bad_sbom", "expected"),
    [
        (sbom_predicate("relay", packages=[]), "packages must be a non-empty list"),
        (
            {k: v for k, v in sbom_predicate("relay").items() if k != "packages"},
            "packages must be a non-empty list",
        ),
        (
            sbom_predicate("relay", packages=["not-a-dict"]),
            "packages must contain only objects",
        ),
        (
            sbom_predicate("relay", packages=[{"name": ""}]),
            "non-empty string name",
        ),
        (
            sbom_predicate("relay", packages=[{"name": "   "}]),
            "non-empty string name",
        ),
        (
            sbom_predicate("relay", packages=[{}]),
            "non-empty string name",
        ),
        (
            sbom_predicate("relay", packages=[{"name": 123}]),
            "non-empty string name",
        ),
        (sbom_predicate("relay", spdx_version="SPDX-2.2"), "spdxVersion"),
        (sbom_predicate("relay", spdx_id="SPDXRef-OTHER"), "SPDXID"),
        (
            sbom_predicate(
                "relay",
                doc_name=f"{REGISTRY_PREFIX}/unified-api@{image_digest('relay')}",
            ),
            "document name",
        ),
        (
            sbom_predicate(
                "relay",
                doc_name=f"{REGISTRY_PREFIX}/relay@{image_digest('unified-api')}",
            ),
            "document name",
        ),
        (None, "predicate is not a JSON object"),
        ([], "predicate is not a JSON object"),
        ("str", "predicate is not a JSON object"),
    ],
    ids=[
        "empty-packages",
        "missing-packages",
        "non-dict-package",
        "empty-pkg-name",
        "blank-pkg-name",
        "missing-pkg-name",
        "non-string-pkg-name",
        "wrong-spdx-version",
        "wrong-spdx-id",
        "wrong-image",
        "wrong-digest",
        "predicate-none",
        "predicate-list",
        "predicate-str",
    ],
)
def test_verify_attestations_rejects_invalid_sbom_predicate(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    bad_sbom: object,
    expected: str,
) -> None:
    bundle = evidence_bundle(
        "relay",
        chain[2],
        sbom=[
            attestation(
                "relay",
                chain[2],
                predicate_type=release.SBOM_PREDICATE,
                predicate=bad_sbom,
            )
        ],
    )
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[2], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith("release: relay: SBOM: ")
    assert expected in err


@pytest.mark.parametrize(
    ("label", "predicate_type"),
    release.STATEMENTS,
)
@pytest.mark.parametrize(
    ("bad_envelope", "expected"),
    [
        ("off_chain", "not on the first-parent history of main"),
        ("trigger", "workflow_dispatch"),
        ("predicate_type", "predicate type is"),
    ],
)
def test_verify_attestations_rejects_bad_envelope_on_every_statement(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    label: str,
    predicate_type: str,
    bad_envelope: str,
    expected: str,
) -> None:
    kwargs: dict[str, Any] = {"predicate_type": predicate_type}
    if predicate_type == release.SBOM_PREDICATE:
        kwargs["predicate"] = sbom_predicate("relay")
    elif predicate_type == release.SCAN_PREDICATE:
        kwargs["predicate"] = scan_predicate("relay", chain[2])
    source = chain[4] if bad_envelope == "off_chain" else chain[2]
    if bad_envelope == "trigger":
        kwargs["trigger"] = "workflow_dispatch"
    if bad_envelope == "predicate_type":
        kwargs["predicate_type"] = "https://example.com/other/v1"
    bundle = evidence_bundle("relay", chain[2])
    bundle[predicate_type] = [attestation("relay", source, **kwargs)]
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[2], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith(f"release: relay: {label}: ")
    assert expected in err


@pytest.mark.parametrize(
    ("label", "predicate_type"),
    [
        ("SBOM", release.SBOM_PREDICATE),
        ("scan", release.SCAN_PREDICATE),
    ],
)
def test_verify_attestations_does_not_combine_half_valid_entries(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    label: str,
    predicate_type: str,
) -> None:
    good_pred = (
        sbom_predicate("relay")
        if predicate_type == release.SBOM_PREDICATE
        else scan_predicate("relay", chain[2])
    )
    bad_pred = (
        sbom_predicate("relay", packages=[])
        if predicate_type == release.SBOM_PREDICATE
        else scan_predicate("relay", chain[2], passed=False)
    )
    entries = [
        attestation(
            "relay", chain[2], predicate_type=predicate_type, predicate=bad_pred
        ),
        attestation(
            "relay",
            chain[2],
            trigger="workflow_dispatch",
            predicate_type=predicate_type,
            predicate=good_pred,
        ),
    ]
    bundle = evidence_bundle("relay", chain[2])
    bundle[predicate_type] = entries
    gh = FakeGh({"relay": bundle})
    code, err = run_verify(repo, capsys, chain[2], [image_entry("relay")], gh)
    assert code == 1
    assert err.startswith(f"release: relay: {label}: ")


def test_verify_attestations_accepts_custom_ref_on_fork_style_clone(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    base = head(repo)
    upstream_sha = commit(repo, "feat: upstream main")
    git(repo, "update-ref", "refs/remotes/upstream/main", upstream_sha)
    git(repo, "checkout", "-q", "-b", "fork-main", base)
    fork_sha = commit(repo, "feat: fork main")
    git(repo, "update-ref", "refs/remotes/origin/main", fork_sha)
    git(repo, "checkout", "-q", "main")
    gh = FakeGh({"relay": evidence_bundle("relay", upstream_sha)})
    # Default origin/main does not contain upstream_sha.
    assert run_verify(repo, capsys, upstream_sha, [image_entry("relay")], gh)[0] == 1
    # Explicit --ref refs/remotes/upstream/main succeeds.
    assert run_verify(
        repo,
        capsys,
        upstream_sha,
        [image_entry("relay")],
        gh,
        "--ref",
        "refs/remotes/upstream/main",
    ) == (0, "")


@pytest.mark.parametrize(
    ("bad_ref", "expected"),
    [
        ("--all", "invalid git ref"),
        ("upstream/main", "fully-qualified"),
        ("refs/remotes/origin/main..HEAD", "fully-qualified"),
        ("refs/remotes/origin/missing", "git rev-parse failed"),
    ],
)
def test_verify_attestations_rejects_unsafe_ref_values(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    bad_ref: str,
    expected: str,
) -> None:
    gh = FakeGh({"relay": evidence_bundle("relay", chain[2])})
    code, err = run_verify(
        repo, capsys, chain[2], [image_entry("relay")], gh, f"--ref={bad_ref}"
    )
    assert code == 1
    assert err.startswith("release: ")
    assert expected in err
    assert gh.calls == []


# --- images file -----------------------------------------------------------------


@pytest.mark.parametrize(
    "images",
    [
        {"name": "relay"},
        [],
        ["relay"],
        [{"name": "relay", "digest": image_digest("relay"), "placeholder": False}],
        [{**image_entry("relay"), "extra": 1}],
        [{**image_entry("relay"), "name": "Relay"}],
        [{**image_entry("relay"), "name": "../x"}],
        [{**image_entry("relay"), "digest": "sha256:abc"}],
        [{**image_entry("relay"), "digest": image_digest("relay") + "\n"}],
        [{**image_entry("relay"), "placeholder": "false"}],
        [{**image_entry("relay"), "upstream": 1}],
        [{**image_entry("relay"), "upstream": "1.0.1\n::x::"}],
        [{**image_entry("relay"), "upstream": ""}],
        [image_entry("relay"), image_entry("relay")],
    ],
    ids=[
        "object",
        "empty",
        "string entry",
        "missing key",
        "extra key",
        "capital name",
        "path name",
        "short digest",
        "digest newline",
        "string placeholder",
        "numeric upstream",
        "upstream newline",
        "empty upstream",
        "duplicate",
    ],
)
def test_images_file_is_validated_before_any_registry_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], images: object
) -> None:
    path = write_json(tmp_path, "images.json", images)
    registry = FakeRegistry()
    code = release.main(
        ["retag", "--images", str(path), "--version", "0.0.1"],
        root=tmp_path,
        runner=registry,
    )
    assert code == 1
    assert registry.calls == []
    assert capsys.readouterr().err.count("\n") == 1


# --- tag_plan and retag ----------------------------------------------------------


def images_from(*entries: dict[str, object]) -> list[release.Image]:
    return [
        release.Image(
            name=str(entry["name"]),
            digest=str(entry["digest"]),
            placeholder=bool(entry["placeholder"]),
            upstream=None if entry["upstream"] is None else str(entry["upstream"]),
        )
        for entry in entries
    ]


def test_tag_plan_gives_substrate_images_a_second_tag() -> None:
    plan = release.tag_plan(
        "0.0.1", images_from(image_entry("ateapi", "1.0.1"), image_entry("unified-api"))
    )
    assert [(image.name, tags) for image, tags in plan] == [
        ("ateapi", ["0.0.1", "1.0.1-platform.0.0.1"]),
        ("unified-api", ["0.0.1"]),
    ]


def test_tag_plan_does_not_treat_the_upstream_version_as_a_platform_one() -> None:
    ((_, tags),) = release.tag_plan("0.0.1", images_from(image_entry("a", "v2")))
    assert tags == ["0.0.1", "v2-platform.0.0.1"]


RETAG_NAMES = [f"image{n}" for n in range(10)]


def run_retag(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    registry: FakeRegistry,
    images: Sequence[dict[str, object]],
) -> tuple[int, str]:
    path = write_images(root, images)
    capsys.readouterr()
    code = release.main(
        ["retag", "--images", str(path), "--version", "0.0.1"],
        root=root,
        runner=registry,
    )
    return code, capsys.readouterr().err


def retag_images() -> list[dict[str, object]]:
    return [image_entry(name) for name in RETAG_NAMES[:-1]] + [
        image_entry(RETAG_NAMES[-1], "1.0.1")
    ]


def test_retag_creates_absent_tags_and_skips_present_ones(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = FakeRegistry()
    registry.tags[f"{REGISTRY_PREFIX}/image0:0.0.1"] = image_digest("image0")
    assert run_retag(tmp_path, capsys, registry, retag_images()) == (0, "")
    expected = [
        ["crane", "tag", f"{REGISTRY_PREFIX}/{name}@{image_digest(name)}", tag]
        for name in RETAG_NAMES[1:]
        for tag in (
            ["0.0.1", "1.0.1-platform.0.0.1"] if name == "image9" else ["0.0.1"]
        )
    ]
    assert registry.tagging() == expected
    assert registry.tags[f"{REGISTRY_PREFIX}/image9:1.0.1-platform.0.0.1"] == (
        image_digest("image9")
    )


def test_retag_reads_every_tag_before_writing_any(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = FakeRegistry()
    assert run_retag(tmp_path, capsys, registry, retag_images())[0] == 0
    kinds = [call[1] for call in registry.calls]
    first_tag = kinds.index("tag")
    assert set(kinds[:first_tag]) == {"digest"}
    assert kinds.count("digest") == 2 * 11  # a read before and after, per tag
    assert "digest" in kinds[kinds.index("tag") :]


def test_retag_is_a_no_op_when_everything_is_already_promoted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = FakeRegistry()
    for entry in retag_images():
        name = str(entry["name"])
        registry.tags[f"{REGISTRY_PREFIX}/{name}:0.0.1"] = image_digest(name)
        if entry["upstream"]:
            registry.tags[f"{REGISTRY_PREFIX}/{name}:1.0.1-platform.0.0.1"] = (
                image_digest(name)
            )
    assert run_retag(tmp_path, capsys, registry, retag_images()) == (0, "")
    assert registry.tagging() == []


def test_retag_writes_nothing_when_one_of_ten_tags_conflicts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = FakeRegistry()
    registry.tags[f"{REGISTRY_PREFIX}/image3:0.0.1"] = image_digest("other")
    code, err = run_retag(tmp_path, capsys, registry, retag_images())
    assert code == 1
    assert registry.tagging() == []
    assert "image3:0.0.1" in err and err.count("\n") == 1


def test_retag_lists_every_conflict(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    registry = FakeRegistry()
    for name in ("image1", "image7"):
        registry.tags[f"{REGISTRY_PREFIX}/{name}:0.0.1"] = image_digest("other")
    code, err = run_retag(tmp_path, capsys, registry, retag_images())
    assert code == 1
    assert "image1:0.0.1" in err and "image7:0.0.1" in err
    assert registry.tagging() == []


@pytest.mark.parametrize(
    "stderr",
    [
        "Error: UNAUTHORIZED: authentication required",
        "Error: NAME_UNKNOWN: repository name not known",
        "Error: Get https://ghcr.io/v2/: dial tcp: i/o timeout",
        "denied\n::error::x",
        "",
    ],
)
def test_retag_treats_only_manifest_unknown_as_absent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stderr: str
) -> None:
    registry = FakeRegistry()
    registry.failures[f"{REGISTRY_PREFIX}/image4:0.0.1"] = (1, stderr)
    code, err = run_retag(tmp_path, capsys, registry, retag_images())
    assert code == 1
    assert registry.tagging() == []
    assert "image4:0.0.1" in err and err.count("\n") == 1


@pytest.mark.parametrize("output", ["", "sha256:abc", "latest", "x" * 200])
def test_retag_rejects_a_malformed_digest_from_the_registry(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], output: str
) -> None:
    registry = FakeRegistry()
    registry.tags[f"{REGISTRY_PREFIX}/image4:0.0.1"] = output
    code, err = run_retag(tmp_path, capsys, registry, retag_images())
    assert code == 1
    assert "malformed digest" in err
    assert registry.tagging() == []


def test_retag_fails_when_a_tag_cannot_be_written(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    class Failing(FakeRegistry):
        def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            if argv[1] == "tag":
                self.calls.append(list(argv))
                return subprocess.CompletedProcess(list(argv), 1, "", "boom")
            return super().__call__(argv)

    code, err = run_retag(tmp_path, capsys, Failing(), retag_images())
    assert code == 1 and "boom" in err


@pytest.mark.parametrize("effect", ["ignored", "other digest"])
def test_retag_requires_every_tag_to_resolve_to_the_expected_digest_afterwards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], effect: str
) -> None:
    class Drifting(FakeRegistry):
        def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            result = super().__call__(argv)
            if argv[1] == "tag" and argv[2].endswith(image_digest("image2")):
                reference = f"{argv[2].split('@')[0]}:{argv[3]}"
                if effect == "ignored":
                    del self.tags[reference]
                else:
                    self.tags[reference] = image_digest("other")
            return result

    code, err = run_retag(tmp_path, capsys, Drifting(), retag_images())
    assert code == 1
    assert "image2:0.0.1" in err and err.count("\n") == 1


@pytest.mark.parametrize(
    "stderr",
    ["Error: UNAUTHORIZED: authentication required", "Error: i/o timeout", ""],
)
def test_retag_fails_when_a_tag_cannot_be_read_back_after_tagging(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], stderr: str
) -> None:
    class Unreadable(FakeRegistry):
        def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
            result = super().__call__(argv)
            if argv[1] == "tag" and argv[2].endswith(image_digest("image2")):
                reference = f"{argv[2].split('@')[0]}:{argv[3]}"
                self.failures[reference] = (1, stderr)
            return result

    registry = Unreadable()
    code, err = run_retag(tmp_path, capsys, registry, retag_images())
    assert code == 1
    assert "image2:0.0.1" in err and err.count("\n") == 1
    assert "tags do not match after tagging" in err
    # Every other tag was written before the read-back failed.
    assert len(registry.tagging()) == len(RETAG_NAMES) + 1


# --- md_code ---------------------------------------------------------------------


def code_span_content(rendered: str) -> str:
    """Parse ``rendered`` as exactly one CommonMark code span and return its content."""
    fence = len(rendered) - len(rendered.lstrip("`"))
    assert fence > 0, rendered
    body = rendered[fence:]
    assert body.endswith("`" * fence) and not body.endswith("`" * (fence + 1)), rendered
    inner = body[: len(body) - fence]
    # No run of exactly the fence length may close the span early.
    assert all(len(run) != fence for run in re.findall(r"`+", inner)), rendered
    if inner.startswith(" ") and inner.endswith(" ") and inner.strip(" "):
        inner = inner[1:-1]
    return inner


def table_cells(row: str) -> list[str]:
    """Split a table row the way cmark-gfm does: `\\` plus punctuation is one unit."""
    cells = re.findall(r"((?:\\[|!\"#$%&'()*+,./:;<=>?@\[\\\]^_`{}~-]|[^|\r\n])+)", row)
    return [cell.strip() for cell in cells]


def unescape_pipes(cell: str) -> str:
    return re.sub(r"\\(?=\|)", "", cell)


def normalized(text: str) -> str:
    text = "".join(char if char.isprintable() else " " for char in text)
    return text or " "


def test_md_code_wraps_plain_text() -> None:
    assert release.md_code("fix: a thing") == "`fix: a thing`"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", "` `"),
        ("   ", "`   `"),
        ("`a", "`` `a ``"),
        ("a`", "`` a` ``"),
        ("`a`", "`` `a` ``"),
        ("`", "`` ` ``"),
        ("``", "``` `` ```"),
        ("a``b", "```a``b```"),
        ("a`b``c", "```a`b``c```"),
        ("a\r\nb", "`a  b`"),
        ("a\tb\x00c\x1b", "`a b c `"),
        ("a\u2028b", "`a b`"),
    ],
)
def test_md_code_edge_cases(text: str, expected: str) -> None:
    assert release.md_code(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("a|b", r"`a\|b`"),
        ("|", r"`\|`"),
        ("||", r"`\|\|`"),
        ("`|`", r"`` `\|` ``"),
        # An odd backslash run already escapes the pipe; an even one needs another.
        ("a\\|b", "`a\\|b`"),
        ("a\\\\|b", "`a\\\\\\|b`"),
        ("a\\\\\\|b", "`a\\\\\\|b`"),
    ],
)
def test_md_code_table_mode_escapes_pipes(text: str, expected: str) -> None:
    assert release.md_code(text, table=True) == expected


def test_md_code_leaves_pipes_alone_outside_tables() -> None:
    assert release.md_code("a|b") == "`a|b`"


def displayed(text: str) -> str:
    """What a renderer shows for a code span holding ``text``: it drops one space from
    each end when both ends are spaces and the content is not only spaces."""
    text = normalized(text)
    if text.startswith(" ") and text.endswith(" ") and text.strip(" "):
        return text[1:-1]
    return text


def test_md_code_keeps_every_short_string_inside_one_code_span() -> None:
    alphabet = ["`", " ", "|", "\\", "a", "\n", "\r", "\t", "@"]
    for length in range(5):
        for chars in itertools.product(alphabet, repeat=length):
            text = "".join(chars)
            assert code_span_content(release.md_code(text)) == displayed(text)
            row = f"| {release.md_code(text, table=True)} | z |"
            cells = table_cells(row)
            assert len(cells) == 2, (text, row)
            content = code_span_content(unescape_pipes(cells[0]))
            assert content.count("|") == displayed(text).count("|"), (text, row)
            assert content.replace("\\", "") == displayed(text).replace("\\", "")


# --- notes -----------------------------------------------------------------------

NOTES_SHA = hashlib.sha1(b"release").hexdigest()
NOTES_FIXTURE = ROOT / "tests/unit/fixtures/release/notes.md"


def notes_images() -> list[release.Image]:
    return [
        release.Image("ateapi", image_digest("ateapi"), False, "1.0.1"),
        release.Image("relay", image_digest("relay"), True, None),
        release.Image("unified-api", image_digest("unified-api"), False, None),
    ]


NOTES_COMMITS = [
    release.Commit("1" * 40, "feat: adds a | b", ""),
    release.Commit("2" * 40, "fix: thanks @user for #1 and GH-2", ""),
    release.Commit("3" * 40, "fix: see https://example.com and www.example.com", ""),
    release.Commit("4" * 40, "chore: [x](y) and ``double`` ticks", ""),
    release.Commit("5" * 40, "docs: `quoted`\n::error::x", ""),
]


def rendered_notes() -> str:
    return release.render_notes(
        "0.0.1",
        NOTES_SHA,
        notes_images(),
        {"ateapi": True, "relay": False, "unified-api": True},
        None,
        NOTES_COMMITS,
    )


def test_notes_match_the_snapshot() -> None:
    assert rendered_notes() == NOTES_FIXTURE.read_text(encoding="utf-8")


def test_notes_have_no_trailing_whitespace_and_one_final_newline() -> None:
    text = rendered_notes()
    assert text.endswith("\n") and not text.endswith("\n\n")
    assert all(line == line.rstrip() for line in text.splitlines())


def test_notes_put_untrusted_subjects_only_inside_code_spans() -> None:
    text = rendered_notes()
    for line in (
        "- `feat: adds a | b` (1111111)",
        "- `fix: thanks @user for #1 and GH-2` (2222222)",
        "- `fix: see https://example.com and www.example.com` (3333333)",
        "- ```chore: [x](y) and ``double`` ticks``` (4444444)",
        "- ``docs: `quoted` ::error::x`` (5555555)",
    ):
        assert line in text.splitlines()
    assert "::error::x" not in [
        line for line in text.splitlines() if line.startswith("::")
    ]


def test_notes_resolve_the_release_tag_through_the_tag_namespace() -> None:
    text = rendered_notes()
    assert "commits/tags/v0.0.1" in text
    assert "commits/v0.0.1" not in text


def test_notes_verify_command_is_the_one_verify_attestations_runs() -> None:
    text = NOTES_FIXTURE.read_text(encoding="utf-8").replace(" \\\n    ", " ")
    for _, predicate_type in release.STATEMENTS:
        argv = release.attestation_argv(
            "ateapi", notes_images()[0].digest, predicate_type
        )
        assert " ".join(argv) in text


def release_notes_repo(repo: Path) -> Path:
    write(repo, "images/unit/Dockerfile", DOCKERFILE)
    git(repo, "add", ".")
    commit(repo, "feat: adds the unit image")
    return repo


def write_exercised(root: Path, text: str) -> Path:
    write(root, "exercised.tsv", text)
    return root / "exercised.tsv"


def run_notes(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    sha: str,
    *,
    version: str = "0.0.1",
    exercised: str = "unit\texercised\n",
    images: Sequence[dict[str, object]] | None = None,
) -> tuple[int, str]:
    images_path = write_images(root, images or [image_entry("unit")])
    out = root / "notes.md"
    out.unlink(missing_ok=True)
    capsys.readouterr()
    code = release.main(
        [
            "notes",
            version,
            "--commit",
            sha,
            "--images",
            str(images_path),
            "--exercised",
            str(write_exercised(root, exercised)),
            "--out",
            str(out),
        ],
        root=root,
    )
    captured = capsys.readouterr()
    assert captured.out == ""
    return code, captured.err


def test_notes_previous_tag_is_the_highest_tag_below_the_version(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_notes_repo(repo)
    commit(repo, "fix: before 0.0.1")
    tag(repo, "v0.0.1")
    commit(repo, "fix: between")
    tag(repo, "v0.0.2")
    commit(repo, "feat: after 0.0.2")
    tag(repo, "v0.0.3")
    sha = commit(repo, "fix: the newest")
    # v0.0.2 already exists (a resumed run); v0.0.3 is higher and is ignored.
    assert run_notes(repo, capsys, sha, version="0.0.2") == (0, "")
    text = (repo / "notes.md").read_text()
    assert "## Changes since v0.0.1" in text
    assert "fix: between" in text and "fix: the newest" in text
    assert "fix: before 0.0.1" not in text
    assert "v0.0.3" not in text.split("## Changes since")[1]


def test_notes_without_a_lower_tag_list_the_whole_history_as_changes(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_notes_repo(repo)
    tag(repo, "v0.0.5")
    sha = commit(repo, "fix: later")
    assert run_notes(repo, capsys, sha, version="0.0.1") == (0, "")
    text = (repo / "notes.md").read_text()
    assert "\n## Changes\n" in text and "chore: baseline" in text


def fast_import(root: Path, count: int) -> str:
    stream = []
    for number in range(count):
        subject = f"fix: change {number}"
        parent = "from refs/heads/main^0\n" if number == 0 else ""
        stream.append(
            f"commit refs/heads/main\ncommitter T <t@example.com> {1_700_000_000 + number} +0000\n"
            f"data {len(subject)}\n{subject}\n{parent}\n"
        )
    subprocess.run(
        ["git", "fast-import", "--quiet"],
        cwd=root,
        input="".join(stream),
        text=True,
        check=True,
    )
    git(root, "reset", "--hard", "-q", "main")
    return head(root)


def bullet_count(text: str) -> int:
    return sum(
        line.startswith("- ") for line in text.split("## Changes")[1].splitlines()
    )


def test_notes_cap_the_first_release_at_200_changes(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_notes_repo(repo)
    sha = fast_import(repo, 250)
    assert run_notes(repo, capsys, sha) == (0, "")
    text = (repo / "notes.md").read_text()
    total = len(release.changes(repo, None, sha))
    assert total > 250
    assert bullet_count(text) == 200
    assert f"...and {total - 200} more" in text


def test_notes_do_not_cap_changes_after_a_previous_release(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_notes_repo(repo)
    tag(repo, "v0.0.1")
    sha = fast_import(repo, 250)
    assert run_notes(repo, capsys, sha, version="0.0.2") == (0, "")
    text = (repo / "notes.md").read_text()
    assert bullet_count(text) == 250 and "more" not in text.split("## Changes")[1]


def test_changes_are_not_capped(repo: Path) -> None:
    sha = fast_import(repo, 250)
    assert len(release.changes(repo, None, sha)) == 251


@pytest.mark.parametrize(
    "exercised",
    [
        "",
        "other\texercised\n",
        "unit\texercised\nextra\texercised\n",
        "unit\tmaybe\n",
        "unit\texercised\nunit\texercised\n",
        "unit\texercised\n\n",
        "unit exercised\n",
        "unit\texercised\textra\n",
        "unit\tEXERCISED\n",
    ],
)
def test_notes_fail_closed_on_the_exercised_file(
    repo: Path, capsys: pytest.CaptureFixture[str], exercised: str
) -> None:
    release_notes_repo(repo)
    code, err = run_notes(repo, capsys, head(repo), exercised=exercised)
    assert code == 1
    assert err.startswith("release: ") and err.count("\n") == 1
    assert not (repo / "notes.md").exists()


def test_notes_reject_a_commit_that_is_not_in_the_repository(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_notes(repo, capsys, "f" * 40)[0] == 1
    assert not (repo / "notes.md").exists()


def test_notes_cannot_write_into_a_missing_directory(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    images = write_images(repo, [image_entry("unit")])
    exercised = write_exercised(repo, "unit\texercised\n")
    code = release.main(
        [
            "notes",
            "0.0.1",
            "--commit",
            head(repo),
            "--images",
            str(images),
            "--exercised",
            str(exercised),
            "--out",
            str(repo / "missing/notes.md"),
        ],
        root=repo,
    )
    assert code == 1


def add_upgrade_entry(root: Path, name: str) -> None:
    write(
        root,
        f"upgrades/{name}/entry.toml",
        f'title = "@user | {name}"\nbreaks = "The `old` value"\nsteps = ["One", "Two"]\n',
    )
    git(root, "add", "upgrades")
    commit(root, f"feat!: adds {name}")


UPGRADE_HEADING = "## Breaking changes and upgrade steps"


def test_notes_list_the_breaking_changes_since_the_previous_release(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_notes_repo(repo)
    add_upgrade_entry(repo, "2027-01-01-old")
    tag(repo, "v0.0.1")
    add_upgrade_entry(repo, "2027-03-01-later")
    add_upgrade_entry(repo, "2027-02-01-earlier")
    sha = head(repo)
    # The notes describe the release commit, not what the checkout holds now.
    add_upgrade_entry(repo, "2027-04-01-unreleased")
    assert run_notes(repo, capsys, sha, version="0.0.2") == (0, "")
    text = (repo / "notes.md").read_text()
    section = text.split(f"{UPGRADE_HEADING}\n\n")[1].split("\n\n## Images")[0]
    assert section == "\n\n".join(
        f"### `@user | {name}`\n\n"
        "What breaks: ``The `old` value``\n\n1. `One`\n2. `Two`"
        for name in ("2027-02-01-earlier", "2027-03-01-later")
    )


def test_notes_have_no_section_without_a_new_entry_or_an_earlier_release(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    release_notes_repo(repo)
    add_upgrade_entry(repo, "2027-01-01-old")
    first = head(repo)
    assert run_notes(repo, capsys, first, version="0.0.1") == (0, "")
    assert UPGRADE_HEADING not in (repo / "notes.md").read_text()
    tag(repo, "v0.0.1")
    second = commit(repo, "fix: later")
    assert run_notes(repo, capsys, second, version="0.0.2") == (0, "")
    assert UPGRADE_HEADING not in (repo / "notes.md").read_text()


# --- tag-state, images-equal and build-status ----------------------------------

PLATFORM = "agent-director/platform"
NOT_FOUND = "gh: Not Found (HTTP 404)\n"


class FakeApi:
    """A fake `gh api` that answers exact endpoint paths and fails on any other."""

    def __init__(self) -> None:
        self.answers: dict[str, tuple[int, str, str]] = {}
        self.calls: list[list[str]] = []

    def answer(self, path: str, out: str = "", *, err: str = "", rc: int = 0) -> None:
        self.answers[path] = (rc, out, err)

    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        assert list(argv[:2]) == ["gh", "api"], argv
        assert argv[2] in self.answers, f"unexpected endpoint {argv[2]}"
        code, out, err = self.answers[argv[2]]
        return subprocess.CompletedProcess(list(argv), code, out, err)

    def paths(self) -> list[str]:
        return [call[2] for call in self.calls]


@pytest.fixture
def platform_repository(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_REPOSITORY", PLATFORM)


TAG = f"repos/{PLATFORM}/git/ref/tags/v0.0.1"
RELEASE = f"repos/{PLATFORM}/releases/tags/v0.0.1"
TAG_COMMIT = f"repos/{PLATFORM}/commits/tags/v0.0.1"
RELEASED_COMMIT = "a" * 40


def tag_api(
    *,
    tag: str | None = None,
    release: str | None = None,
    commit: str | None = None,
    version: str = "0.0.1",
) -> FakeApi:
    """Fake API with the tag, Release and tag commit it is given; the rest is 404."""
    api = FakeApi()
    paths = (
        f"repos/{PLATFORM}/git/ref/tags/v{version}",
        f"repos/{PLATFORM}/releases/tags/v{version}",
        f"repos/{PLATFORM}/commits/tags/v{version}",
    )
    for path, value in zip(paths, (tag, release, commit), strict=True):
        if value is None:
            api.answer(path, err=NOT_FOUND, rc=1)
        else:
            api.answer(path, value)
    return api


def run_tag_state(
    capsys: pytest.CaptureFixture[str], api: FakeApi, commit: str = RELEASED_COMMIT
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(["tag-state", "0.0.1", "--commit", commit], runner=api)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def pointing(
    commit: str = RELEASED_COMMIT, *, released: bool = False, version: str = "0.0.1"
) -> FakeApi:
    return tag_api(
        tag=f"refs/tags/v{version}\n",
        release=f"v{version}\n" if released else None,
        commit=commit + "\n",
        version=version,
    )


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("api", "state", "code"),
    [
        (tag_api(), "absent", 0),
        (pointing(), "resumable", 0),
        (pointing(released=True), "released", 1),
        (pointing("b" * 40), "conflict", 1),
        # A tag at another commit is a conflict whether or not a Release exists.
        (pointing("b" * 40, released=True), "conflict", 1),
        # A Release without a tag is never resumable.
        (tag_api(release="v0.0.1\n"), "released", 1),
    ],
    ids=["absent", "resumable", "released", "conflict", "conflict-released", "no-tag"],
)
def test_tag_state_prints_exactly_one_state(
    capsys: pytest.CaptureFixture[str], api: FakeApi, state: str, code: int
) -> None:
    result = run_tag_state(capsys, api)
    assert result[:2] == (code, f"{state}\n")
    # An exit 1 still prints the state, and says why on one stderr line.
    assert (result[2] == "") == (code == 0)
    assert result[2].count("\n") == (0 if code == 0 else 1)


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_resolves_the_tag_only_through_the_tag_namespace(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = pointing()
    assert run_tag_state(capsys, api)[0] == 0
    assert api.paths() == [TAG, RELEASE, TAG_COMMIT]
    assert [call[3:] for call in api.calls] == [
        ["--jq", ".ref"],
        ["--jq", ".tag_name"],
        ["--jq", ".sha"],
    ]
    # `commits/v0.0.1` would also match a branch of that name.
    assert not any("commits/v" in path for path in api.paths())


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_does_not_resolve_a_tag_that_does_not_exist(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = tag_api()
    assert run_tag_state(capsys, api)[:2] == (0, "absent\n")
    assert TAG_COMMIT not in api.paths()


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("endpoint", [TAG, RELEASE, TAG_COMMIT])
@pytest.mark.parametrize(
    "stderr",
    [
        "gh: Server Error (HTTP 500)\n",
        "gh: Bad Gateway (HTTP 502)\n",
        "gh: Forbidden (HTTP 403)\n",
        "HTTP 404\n",
        "gh: Not Found\n",
        "gh: Not Found (HTTP 404) behind a proxy\n",
        "dial tcp: lookup api.github.com: no such host\n",
        "",
    ],
)
def test_tag_state_treats_only_http_404_as_not_found(
    capsys: pytest.CaptureFixture[str], endpoint: str, stderr: str
) -> None:
    api = pointing(released=True)
    api.answer(endpoint, err=stderr, rc=1)
    code, out, err = run_tag_state(capsys, api)
    # No state is printed, so no caller can mistake the failure for one.
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and err.count("\n") == 1


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_not_found_is_the_status_line_whatever_comes_before(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = FakeApi()
    for path in (TAG, RELEASE):
        api.answer(path, err="note\ngh: Not Found (HTTP 404)\n", rc=1)
    assert run_tag_state(capsys, api)[:2] == (0, "absent\n")


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("endpoint", "output"),
    [
        (TAG, "refs/tags/v0.0.2\n"),
        (TAG, ""),
        (RELEASE, "v0.0.2\n"),
        (RELEASE, "\n"),
        (TAG_COMMIT, ""),
        (TAG_COMMIT, "\n"),
        (TAG_COMMIT, "A" * 40 + "\n"),
        (TAG_COMMIT, "a" * 39 + "\n"),
        (TAG_COMMIT, RELEASED_COMMIT + "\n::set-output name=x::y\n"),
        (TAG_COMMIT, RELEASED_COMMIT + "x\n"),
    ],
)
def test_tag_state_rejects_an_answer_that_is_not_what_was_asked_for(
    capsys: pytest.CaptureFixture[str], endpoint: str, output: str
) -> None:
    api = pointing(released=True)
    api.answer(endpoint, output)
    code, out, err = run_tag_state(capsys, api)
    assert (code, out) == (1, "")
    assert err.count("\n") == 1 and "\r" not in err
    assert not err.removeprefix("release: ").startswith("::")


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_error_text_stays_on_one_inert_line(
    capsys: pytest.CaptureFixture[str],
) -> None:
    api = pointing()
    api.answer(RELEASE, err="boom\r\n::error::injected (HTTP 500)\n", rc=1)
    code, out, err = run_tag_state(capsys, api)
    assert (code, out) == (1, "")
    assert err.count("\n") == 1 and "\r" not in err
    assert "::error::injected" in err and not err.startswith("::")


@pytest.mark.parametrize(
    "repository",
    [
        None,
        "",
        "agent-director",
        "a/b/c",
        "a b/c",
        "foo/..",
        "../bar",
        "./bar",
        "foo/.",
    ],
)
def test_tag_state_needs_a_valid_repository(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    repository: str | None,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    if repository is not None:
        monkeypatch.setenv("GITHUB_REPOSITORY", repository)
    api = FakeApi()
    code, out, err = run_tag_state(capsys, api)
    assert (code, out) == (1, "")
    assert "GITHUB_REPOSITORY" in err
    assert api.calls == []


def test_tag_state_accepts_explicit_repository_without_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    api = pointing(released=True)
    assert release.tag_state("0.0.1", RELEASED_COMMIT, api, repository=PLATFORM) == (
        "released"
    )
    with pytest.raises(release.ReleaseError, match="GITHUB_REPOSITORY"):
        release.tag_state("0.0.1", RELEASED_COMMIT, api)


@pytest.mark.parametrize("bad_repo", ["foo/..", "../bar", "./bar", "foo/."])
def test_tag_state_rejects_dot_segments_in_explicit_repository(
    monkeypatch: pytest.MonkeyPatch, bad_repo: str
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    with pytest.raises(release.ReleaseError, match="invalid repository"):
        release.tag_state("0.0.1", RELEASED_COMMIT, FakeApi(), repository=bad_repo)


def release_api(
    *,
    tag: str | None = "refs/tags/v0.0.1\n",
    release_obj: object = None,
    release_rc: int = 0,
    release_err: str = "",
    commit: str | None = RELEASED_COMMIT + "\n",
    version: str = "0.0.1",
) -> FakeApi:
    api = FakeApi()
    tag_path = f"repos/{PLATFORM}/git/ref/tags/v{version}"
    rel_path = f"repos/{PLATFORM}/releases/tags/v{version}"
    com_path = f"repos/{PLATFORM}/commits/tags/v{version}"
    if tag is None:
        api.answer(tag_path, err=NOT_FOUND, rc=1)
    else:
        api.answer(tag_path, tag)
    if release_rc != 0:
        api.answer(rel_path, err=release_err, rc=release_rc)
    elif release_obj is None:
        api.answer(rel_path, err=NOT_FOUND, rc=1)
    else:
        api.answer(rel_path, json.dumps(release_obj))
    if commit is None:
        api.answer(com_path, err=NOT_FOUND, rc=1)
    else:
        api.answer(com_path, commit)
    return api


def test_released_commit_happy_path_without_github_repository(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    api = release_api(
        release_obj={"tag_name": "v0.0.1", "draft": False, "prerelease": False}
    )
    assert release.released_commit("0.0.1", api) == RELEASED_COMMIT
    assert api.paths() == [TAG, RELEASE, TAG_COMMIT]
    assert not any("commits/v" in path for path in api.paths())


@pytest.mark.parametrize(
    ("api_factory", "expected"),
    [
        (
            lambda: release_api(
                tag=None,
                release_obj={
                    "tag_name": "v0.0.1",
                    "draft": False,
                    "prerelease": False,
                },
            ),
            "has no tag",
        ),
        (
            lambda: release_api(tag="refs/heads/v0.0.1\n", release_obj={}),
            "resolves to the ref",
        ),
        (lambda: release_api(release_obj=None), "has no GitHub Release"),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": True, "prerelease": False}
            ),
            "draft",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": False, "prerelease": True}
            ),
            "prerelease",
        ),
        (
            lambda: release_api(release_obj={"tag_name": "v0.0.1", "draft": False}),
            "prerelease",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "prerelease": False}
            ),
            "draft",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": 0, "prerelease": False}
            ),
            "draft",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": "", "prerelease": False}
            ),
            "draft",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": None, "prerelease": False}
            ),
            "draft",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": False, "prerelease": 0}
            ),
            "prerelease",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": False, "prerelease": ""}
            ),
            "prerelease",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.1", "draft": False, "prerelease": None}
            ),
            "prerelease",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": "v0.0.2", "draft": False, "prerelease": False}
            ),
            "is named",
        ),
        (
            lambda: release_api(release_obj={"draft": False, "prerelease": False}),
            "is named",
        ),
        (
            lambda: release_api(
                release_obj={"tag_name": 123, "draft": False, "prerelease": False}
            ),
            "is named",
        ),
        (
            lambda: release_api(release_obj=["not", "an", "object"]),
            "not a JSON object",
        ),
        (
            lambda: release_api(
                release_obj={
                    "tag_name": "v0.0.1",
                    "draft": False,
                    "prerelease": False,
                },
                commit="not-a-sha\n",
            ),
            "resolves to no commit",
        ),
        (
            lambda: release_api(
                release_obj={
                    "tag_name": "v0.0.1",
                    "draft": False,
                    "prerelease": False,
                },
                commit=None,
            ),
            "resolves to no commit",
        ),
        (
            lambda: release_api(
                release_rc=1, release_err="gh: Server Error (HTTP 500)\n"
            ),
            "HTTP 500",
        ),
    ],
    ids=[
        "missing-tag",
        "non-tag-ref",
        "missing-release",
        "draft-true",
        "prerelease-true",
        "missing-prerelease",
        "missing-draft",
        "draft-zero",
        "draft-empty-str",
        "draft-none",
        "prerelease-zero",
        "prerelease-empty-str",
        "prerelease-none",
        "tag-name-mismatch",
        "missing-tag-name",
        "non-string-tag-name",
        "non-object-json",
        "non-sha-commit",
        "missing-commit",
        "http-500",
    ],
)
def test_released_commit_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
    api_factory: Callable[[], FakeApi],
    expected: str,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    with pytest.raises(release.ReleaseError, match=expected):
        release.released_commit("0.0.1", api_factory())


def test_released_commit_rejects_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    api = FakeApi()
    api.answer(TAG, "refs/tags/v0.0.1\n")
    api.answer(RELEASE, "{invalid")
    with pytest.raises(release.ReleaseError, match="printed invalid JSON"):
        release.released_commit("0.0.1", api)


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_released_commit_rejects_non_finite_json_constants(
    monkeypatch: pytest.MonkeyPatch, constant: str
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    api = FakeApi()
    api.answer(TAG, "refs/tags/v0.0.1\n")
    api.answer(
        RELEASE,
        json.dumps(
            {
                "tag_name": "v0.0.1",
                "draft": False,
                "prerelease": False,
                "extra": "SENTINEL",
            }
        ).replace('"SENTINEL"', constant),
    )
    with pytest.raises(release.ReleaseError, match="printed invalid JSON"):
        release.released_commit("0.0.1", api)


def test_released_commit_rejects_invalid_version_and_repository(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    with pytest.raises(release.ReleaseError, match="not a strict X.Y.Z version"):
        release.released_commit("v0.0.1", FakeApi())
    with pytest.raises(release.ReleaseError, match="invalid repository"):
        release.released_commit("0.0.1", FakeApi(), repository="../evil")


@pytest.mark.parametrize(
    "url",
    [
        "git@github.com:agent-director/platform.git",
        "git@github.com:agent-director/platform",
        "git@GITHUB.COM:Agent-Director/Platform.git",
        "https://github.com/agent-director/platform.git",
        "https://github.com/agent-director/platform",
        "https://"
        + "x-access-token"
        + ":placeholder"
        + "@github.com/agent-director/platform.git",
        "ssh://git@github.com/agent-director/platform.git",
        "ssh://git@github.com:22/agent-director/platform.git",
        "ssh://github.com/agent-director/platform",
    ],
)
def test_canonical_main_finds_matching_remote_on_fork_style_clone(
    repo: Path, url: str
) -> None:
    sha = head(repo)
    git(repo, "remote", "add", "origin", "git@github.com:someone/platform.git")
    git(repo, "remote", "add", "upstream", url)
    git(repo, "update-ref", "refs/remotes/upstream/main", sha)
    assert release.canonical_main(repo) == "refs/remotes/upstream/main"


def test_canonical_main_refuses_no_remotes(repo: Path) -> None:
    with pytest.raises(release.ReleaseError, match="no git remotes"):
        release.canonical_main(repo)


@pytest.mark.parametrize(
    "spoofed_url",
    [
        "http://github.com/agent-director/platform.git",
        "git://github.com/agent-director/platform.git",
        "https://github.com@evil.example/agent-director/platform.git",
        "https://evil-github.com/agent-director/platform.git",
        "https://"
        + "token"
        + ":super-secret"
        + "@evil.example/agent-director/platform.git",
        "https://github.com/agent-director/platform/extra.git",
        "https://github.com/agent-director/platform?x=1",
        "https://evil.com?@github.com/agent-director/platform",
        "https://evil.com#@github.com/agent-director/platform",
        r"https://evil.com\@github.com/agent-director/platform",
        "ssh://evil.com?@github.com/agent-director/platform",
    ],
)
def test_canonical_main_refuses_non_matching_or_spoofed_remote_without_leaking_url(
    repo: Path, spoofed_url: str
) -> None:
    git(repo, "remote", "add", "origin", spoofed_url)
    with pytest.raises(release.ReleaseError) as raised:
        release.canonical_main(repo)
    message = str(raised.value)
    assert "origin" in message
    assert spoofed_url not in message
    assert "super-secret" not in message


def test_canonical_main_refuses_multiple_matching_remotes(repo: Path) -> None:
    git(repo, "remote", "add", "origin", "git@github.com:agent-director/platform.git")
    git(
        repo,
        "remote",
        "add",
        "upstream",
        "https://github.com/agent-director/platform.git",
    )
    with pytest.raises(release.ReleaseError) as raised:
        release.canonical_main(repo)
    assert "origin" in str(raised.value) and "upstream" in str(raised.value)


def test_canonical_main_refuses_unfetched_remote_main(repo: Path) -> None:
    git(repo, "remote", "add", "upstream", "git@github.com:agent-director/platform.git")
    with pytest.raises(release.ReleaseError, match="git fetch upstream"):
        release.canonical_main(repo)


def test_canonical_main_refuses_conflicting_multi_url_fetch(repo: Path) -> None:
    git(repo, "remote", "add", "upstream", "git@github.com:agent-director/platform.git")
    git(
        repo,
        "config",
        "--add",
        "remote.upstream.url",
        "git@github.com:other/platform.git",
    )
    git(repo, "update-ref", "refs/remotes/upstream/main", head(repo))
    with pytest.raises(release.ReleaseError) as raised:
        release.canonical_main(repo)
    message = str(raised.value)
    assert "conflicting fetch URLs" in message
    assert "upstream" in message
    assert "other/platform" not in message


@pytest.mark.parametrize(
    "arguments",
    [
        ["tag-state", "1.0", "--commit", RELEASED_COMMIT],
        ["tag-state", "v0.0.1", "--commit", RELEASED_COMMIT],
        ["tag-state", "0.0.1\n", "--commit", RELEASED_COMMIT],
        ["tag-state", "0.0.1"],
        ["tag-state", "0.0.1", "--commit", "A" * 40],
        ["tag-state", "0.0.1", "--commit", RELEASED_COMMIT + "\n"],
        ["tag-state", "0.0.1", "--commit", "a" * 39],
    ],
)
def test_tag_state_arguments_are_usage_errors(arguments: list[str]) -> None:
    api = FakeApi()
    with pytest.raises(SystemExit) as raised:
        release.main(arguments, runner=api)
    assert raised.value.code == 2
    assert api.calls == []


def tag_state_outputs(
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    api: FakeApi,
    tags: Sequence[str],
    version: str = "0.0.1",
) -> tuple[int, str, str]:
    """Run `tag-state --github-output` with local tags; return the exit code, stdout and file."""
    for name in tags:
        tag(repo, name)
        if name != f"v{version}":
            api.answer(f"repos/{PLATFORM}/releases/tags/{name}", f"{name}\n")
    output = repo / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    capsys.readouterr()
    code = release.main(
        ["tag-state", version, "--commit", RELEASED_COMMIT, "--github-output"],
        root=repo,
        runner=api,
    )
    written = output.read_text() if output.exists() else ""
    return code, capsys.readouterr().out, written


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("tags", "latest"),
    [
        # No tag at all: the version becomes the newest.
        ([], "true"),
        # The version is the highest tag, whether or not its own tag exists locally.
        (["v0.0.1"], "true"),
        (["v0.0.1", "v0.0.0"], "true"),
        # A higher tag exists: resuming this version must not take Latest from it.
        (["v0.0.1", "v0.0.2"], "false"),
        (["v0.0.2"], "false"),
        (["v0.0.1", "v1.0.0"], "false"),
        # Numeric order, not text order: 0.0.10 is higher than 0.0.9.
        (["v0.0.1", "v0.0.10"], "false"),
        # Tags that are not strict release tags never count.
        (["v0.0.1", "graph-latest"], "true"),
        (["v0.0.1", "v0.0.2-rc1", "v0.1", "v0.0.2+build", "vnext"], "true"),
        (["v0.0.1", "v00.0.2", "v0.0.2١"], "true"),
    ],
)
def test_tag_state_reports_whether_the_version_is_the_newest_release(
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tags: list[str],
    latest: str,
) -> None:
    code, out, written = tag_state_outputs(repo, monkeypatch, capsys, pointing(), tags)
    assert (code, out) == (0, "resumable\n")
    assert written == f"state=resumable\nlatest={latest}\n"


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("version", "tags", "latest"),
    [
        # Text order puts "0.0.10" below "0.0.9" and above "0.0.2"; numbers do not.
        ("0.0.10", ["v0.0.9"], "true"),
        ("0.0.10", ["v0.0.9", "v0.0.10"], "true"),
        ("0.0.2", ["v0.0.10"], "false"),
        ("0.0.2", ["v0.0.2", "v0.0.10"], "false"),
        ("0.9.0", ["v0.10.0"], "false"),
        ("0.10.0", ["v0.9.0"], "true"),
        ("2.0.0", ["v10.0.0"], "false"),
        ("10.0.0", ["v2.0.0"], "true"),
    ],
)
def test_tag_state_orders_release_tags_by_number_not_by_text(
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    version: str,
    tags: list[str],
    latest: str,
) -> None:
    api = pointing(version=version)
    code, out, written = tag_state_outputs(
        repo, monkeypatch, capsys, api, tags, version
    )
    assert (code, out) == (0, "resumable\n")
    assert written == f"state=resumable\nlatest={latest}\n"


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_reports_the_newest_release_for_an_absent_tag(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, written = tag_state_outputs(
        repo, monkeypatch, capsys, tag_api(), ["v0.0.9"]
    )
    assert (code, out) == (0, "absent\n")
    assert written == "state=absent\nlatest=false\n"


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    "api", [pointing(released=True), pointing("b" * 40)], ids=["released", "conflict"]
)
def test_tag_state_writes_no_output_when_it_refuses(
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    api: FakeApi,
) -> None:
    code, _, written = tag_state_outputs(repo, monkeypatch, capsys, api, [])
    assert (code, written) == (1, "")


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("flags", [[], ["--github-output"]])
@pytest.mark.parametrize("state", ["absent", "resumable"])
@pytest.mark.parametrize(
    ("answer", "message"),
    [
        ({"err": NOT_FOUND, "rc": 1}, "v0.0.9 has a tag but no GitHub Release"),
        ({"err": "gh: Bad Gateway (HTTP 502)\n", "rc": 1}, "HTTP 502"),
        ({"out": "v0.0.8\n"}, "is named"),
    ],
    ids=["unpublished", "outage", "another"],
)
def test_tag_state_refuses_to_pass_over_an_unpublished_tag(
    repo: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    flags: list[str],
    state: str,
    answer: dict[str, Any],
    message: str,
) -> None:
    # The older tag and the higher one are not asked for: FakeApi has no answer for them.
    for name in ("v0.0.2", "v0.0.9", "v0.0.11"):
        tag(repo, name)
    api = (
        pointing(version="0.0.10")
        if state == "resumable"
        else tag_api(version="0.0.10")
    )
    api.answer(f"repos/{PLATFORM}/releases/tags/v0.0.9", **answer)
    output = repo / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    code = release.main(
        ["tag-state", "0.0.10", "--commit", RELEASED_COMMIT, *flags],
        root=repo,
        runner=api,
    )
    captured = capsys.readouterr()
    assert (code, captured.out, output.exists()) == (1, f"{state}\n", False)
    assert message in captured.err


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_needs_github_output_for_its_flag(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    capsys.readouterr()
    code = release.main(
        ["tag-state", "0.0.1", "--commit", RELEASED_COMMIT, "--github-output"],
        root=repo,
        runner=pointing(),
    )
    assert code == 1
    assert "GITHUB_OUTPUT" in capsys.readouterr().err


@pytest.mark.usefixtures("platform_repository")
def test_tag_state_without_the_flag_writes_no_output(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    output = repo / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    code = release.main(
        ["tag-state", "0.0.1", "--commit", RELEASED_COMMIT],
        root=repo,
        runner=pointing(),
    )
    assert (code, capsys.readouterr().out, output.exists()) == (0, "resumable\n", False)


def write_plan(root: Path, name: str, images: Sequence[dict[str, object]]) -> Path:
    return write_json(root, name, list(images))


def run_images_equal(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    first: Sequence[dict[str, object]],
    second: Sequence[dict[str, object]],
) -> tuple[int, str, str]:
    paths = [write_plan(root, "a.json", first), write_plan(root, "b.json", second)]
    capsys.readouterr()
    code = release.main(["images-equal", *map(str, paths)], root=root)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_images_equal_accepts_the_same_plan_in_any_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = [image_entry("relay"), image_entry("ateapi", "1.0.1")]
    assert run_images_equal(tmp_path, capsys, plan, plan[::-1]) == (0, "", "")


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ({"digest": image_digest("other")}, "relay differs in digest"),
        ({"placeholder": True}, "relay differs in placeholder"),
        ({"upstream": "1.0.1"}, "relay differs in upstream"),
        (
            {"digest": image_digest("other"), "placeholder": True},
            "relay differs in digest, placeholder",
        ),
    ],
)
def test_images_equal_names_the_field_that_differs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    change: dict[str, object],
    expected: str,
) -> None:
    first = [image_entry("relay"), image_entry("unified-api")]
    second = [{**image_entry("relay"), **change}, image_entry("unified-api")]
    code, out, err = run_images_equal(tmp_path, capsys, first, second)
    assert (code, out) == (1, "")
    assert expected in err and "unified-api" not in err


def test_images_equal_names_every_image_that_is_in_only_one_plan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    first = [image_entry("relay"), image_entry("only-first")]
    second = [image_entry("relay"), image_entry("only-second")]
    code, _, err = run_images_equal(tmp_path, capsys, first, second)
    assert code == 1
    assert "only-first is only in the first plan" in err
    assert "only-second is only in the second plan" in err


@pytest.mark.parametrize(
    "broken",
    [
        [],
        [{"name": "relay"}],
        [{**image_entry("relay"), "digest": "sha256:abc"}],
        [{**image_entry("relay"), "extra": 1}],
        [image_entry("relay"), image_entry("relay")],
        [{**image_entry("relay"), "name": "Relay\n::error::x"}],
    ],
)
@pytest.mark.parametrize("position", [0, 1])
def test_images_equal_validates_both_files(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    broken: list[dict[str, object]],
    position: int,
) -> None:
    plans = [[image_entry("relay")], [image_entry("relay")]]
    plans[position] = broken
    code, out, err = run_images_equal(tmp_path, capsys, *plans)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and err.count("\n") == 1


def test_images_equal_fails_on_a_missing_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    existing = write_plan(tmp_path, "a.json", [image_entry("relay")])
    code = release.main(
        ["images-equal", str(existing), str(tmp_path / "missing.json")], root=tmp_path
    )
    assert code == 1
    assert capsys.readouterr().err.startswith("release: ")


def test_images_equal_needs_two_files() -> None:
    with pytest.raises(SystemExit) as raised:
        release.main(["images-equal", "a.json"])
    assert raised.value.code == 2


RUNS = f"repos/{PLATFORM}/actions/workflows/build-push.yml/runs?event=push&branch=main&per_page=100"


def jobs_path(run_id: int) -> str:
    return f"repos/{PLATFORM}/actions/runs/{run_id}/jobs?per_page=100"


def build_run(
    head: str, run_id: int, status: str = "completed", conclusion: str | None = None
) -> dict[str, object]:
    return {"id": run_id, "head_sha": head, "status": status, "conclusion": conclusion}


def build_job(name: str, conclusion: str = "success") -> dict[str, object]:
    return {"name": name, "conclusion": conclusion}


def leg(
    sha: str, image: str = "relay", conclusion: str = "success"
) -> dict[str, object]:
    """A build leg of a push run; its name holds the commit it builds."""
    return build_job(f"build-push ({sha}, {image}) / build", conclusion)


def no_build(sha: str) -> str:
    return (
        f"no push run built {sha}; a CI skip directive in the push that carried it "
        "is a likely cause, so prepare the next higher version instead\n"
    )


def build_api(
    runs: Sequence[dict[str, object]],
    jobs: Mapping[int, Sequence[Sequence[dict[str, object]]]] | None = None,
) -> FakeApi:
    """A fake API with the push runs, and for each run its jobs split into pages."""
    api = FakeApi()
    api.answer(RUNS, json.dumps({"total_count": len(runs), "workflow_runs": runs}))
    for run_id, pages in (jobs or {}).items():
        api.answer(
            jobs_path(run_id),
            json.dumps(
                [{"total_count": len(page), "jobs": list(page)} for page in pages]
            ),
        )
    return api


def run_build_status(
    root: Path, capsys: pytest.CaptureFixture[str], sha: str, api: FakeApi
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(["build-status", sha], root=root, runner=api)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("status", ["queued", "in_progress", "waiting", "pending"])
def test_build_status_reports_a_build_that_is_still_running(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], status: str
) -> None:
    api = build_api([build_run(chain[2], 7, status)])
    assert run_build_status(repo, capsys, chain[2], api) == (
        0,
        "build still running, wait for run 7, then re-dispatch\n",
        "",
    )
    assert api.paths() == [RUNS]


@pytest.mark.usefixtures("platform_repository")
def test_build_status_reports_a_build_that_succeeded(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    jobs = {7: [[leg(chain[2])]]}
    api = build_api([build_run(chain[2], 7, conclusion="success")], jobs)
    assert run_build_status(repo, capsys, chain[2], api) == (
        0,
        "build succeeded, the image or attestation check itself failed\n",
        "",
    )
    assert api.paths() == [RUNS, jobs_path(7)]


@pytest.mark.usefixtures("platform_repository")
def test_build_status_names_the_failed_jobs_and_the_way_to_recover(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    pages = [
        [leg(chain[2], "relay"), leg(chain[2], "ateapi", "failure")],
        [
            leg(chain[2], "unified-api", "failure"),
            build_job("skipped", "skipped"),
        ],
    ]
    api = build_api([build_run(chain[2], 7, conclusion="failure")], {7: pages})
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, err) == (0, "")
    assert out == (
        f"build failed in `build-push ({chain[2]}, ateapi) / build`, "
        f"`build-push ({chain[2]}, unified-api) / build`; re-run failed jobs on "
        "run 7 (all jobs if it is older than 7 days); if the scan fails again, "
        "this version can't be released\n"
    )
    # Every page of jobs is read: a batch has more than the 100 of the first page.
    assert api.calls[1] == ["gh", "api", jobs_path(7), "--paginate", "--slurp"]


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "timed_out"])
def test_build_status_treats_every_unsuccessful_end_as_failed(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], conclusion: str
) -> None:
    jobs = {7: [[leg(chain[2], "relay", conclusion)]]}
    api = build_api([build_run(chain[2], 7, conclusion=conclusion)], jobs)
    out = run_build_status(repo, capsys, chain[2], api)[1]
    assert out.startswith("build failed in `build-push (")
    assert "re-run failed jobs on run 7" in out


@pytest.mark.usefixtures("platform_repository")
def test_build_status_ignores_a_failure_that_belongs_to_another_commit_of_the_batch(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    pages = [[leg(chain[1], "relay", "failure"), leg(chain[2], "relay")]]
    api = build_api([build_run(chain[3], 7, conclusion="failure")], {7: pages})
    out = run_build_status(repo, capsys, chain[2], api)[1]
    assert out == "build succeeded, the image or attestation check itself failed\n"


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    "jobs", [[build_job("setup", "failure")], []], ids=["failed setup", "no job"]
)
def test_build_status_reports_a_run_that_failed_before_any_build_leg(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    jobs: list[dict[str, object]],
) -> None:
    run = build_run(chain[2], 7, conclusion="startup_failure")
    out = run_build_status(repo, capsys, chain[2], build_api([run], {7: [jobs]}))[1]
    shown = "`setup`" if jobs else "no job"
    assert out.startswith(f"build failed in {shown}; re-run failed jobs on run 7")


# A matrix job that never started is listed as one job: by its id when the job has no
# name, or with the expressions of its name unrendered.
SKIPPED_MATRIX_NAMES = [
    "build-push",
    "build-push (${{ matrix.commit }}, ${{ matrix.name }})",
]


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("name", SKIPPED_MATRIX_NAMES, ids=["plain", "unrendered"])
def test_build_status_names_a_run_whose_setup_failed_so_the_build_was_skipped(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], name: str
) -> None:
    jobs = [
        build_job("setup", "failure"),
        build_job(name, "skipped"),
        build_job("images-gate", "failure"),
    ]
    api = build_api([build_run(chain[2], 7, conclusion="failure")], {7: [jobs]})
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, err) == (0, "")
    assert out == (
        "build failed in `setup`, `images-gate`; re-run failed jobs on run 7 (all "
        "jobs if it is older than 7 days); if the scan fails again, this version "
        "can't be released\n"
    )


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("name", SKIPPED_MATRIX_NAMES, ids=["plain", "unrendered"])
@pytest.mark.parametrize("conclusion", ["cancelled", "skipped"])
def test_build_status_names_a_run_whose_build_legs_never_started(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    name: str,
    conclusion: str,
) -> None:
    jobs = [build_job("setup"), build_job(name, conclusion)]
    api = build_api([build_run(chain[2], 7, conclusion="cancelled")], {7: [jobs]})
    out = run_build_status(repo, capsys, chain[2], api)[1]
    if conclusion == "cancelled":
        assert out.startswith(f"build failed in {release.md_code(name)}; re-run ")
        assert "failed jobs on run 7" in out
    else:
        assert out.startswith("build failed in no job; re-run failed jobs on run 7")


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("name", SKIPPED_MATRIX_NAMES, ids=["plain", "unrendered"])
def test_build_status_still_blames_a_skip_directive_when_a_skipped_job_is_listed(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], name: str
) -> None:
    # The legs that did start build another commit, and the skipped job adds none.
    jobs = [build_job("setup"), build_job(name, "skipped"), leg(chain[3])]
    api = build_api([build_run(chain[3], 7, conclusion="success")], {7: [jobs]})
    assert run_build_status(repo, capsys, chain[2], api)[1] == no_build(chain[2])


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("name", SKIPPED_MATRIX_NAMES, ids=["plain", "unrendered"])
def test_build_status_ignores_a_skipped_job_beside_the_legs_of_the_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], name: str
) -> None:
    jobs = [build_job(name, "skipped"), leg(chain[2], "relay", "failure")]
    api = build_api([build_run(chain[2], 7, conclusion="failure")], {7: [jobs]})
    out = run_build_status(repo, capsys, chain[2], api)[1]
    assert out.startswith(f"build failed in `build-push ({chain[2]}, relay) / build`;")


@pytest.mark.usefixtures("platform_repository")
def test_build_status_does_not_count_a_skipped_leg_that_names_the_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    jobs = [leg(chain[2], "relay", "skipped"), leg(chain[3], "relay")]
    api = build_api([build_run(chain[3], 7, conclusion="success")], {7: [jobs]})
    assert run_build_status(repo, capsys, chain[2], api)[1] == no_build(chain[2])


@pytest.mark.usefixtures("platform_repository")
def test_build_status_caps_a_long_list_of_failed_jobs(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    pages = [[leg(chain[2], f"scan {n}", "failure") for n in range(14)]]
    api = build_api([build_run(chain[2], 7, conclusion="failure")], {7: pages})
    out = run_build_status(repo, capsys, chain[2], api)[1]
    assert ", scan 9) / build`, and 4 more;" in out and "scan 10" not in out


@pytest.mark.usefixtures("platform_repository")
def test_build_status_keeps_job_names_inert(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    name = f"build-push ({chain[2]})\r\n::error::injected @user [x](https://example.com) `tick`"
    pages = [[build_job(name, "failure")]]
    api = build_api([build_run(chain[2], 7, conclusion="failure")], {7: pages})
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, err) == (0, "")
    assert out.count("\n") == 1 and "\r" not in out
    assert not out.startswith("::")
    # A job name is cut at 100 characters before it is quoted.
    assert release.md_code(name[:100].replace("\r\n", "  ")) in out


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("conclusion", ["success", "failure"])
def test_build_status_says_no_run_built_a_commit_that_no_leg_names(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], conclusion: str
) -> None:
    # The run is for a later head, but its push started after the commit's own push,
    # which a skip directive suppressed: no leg builds the commit.
    jobs = {7: [[leg(chain[3], "relay", conclusion), build_job("images-gate")]]}
    api = build_api([build_run(chain[3], 7, conclusion=conclusion)], jobs)
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, out, err) == (0, no_build(chain[2]), "")


@pytest.mark.usefixtures("platform_repository")
def test_build_status_says_no_run_built_the_commit_when_a_run_has_no_legs_at_all(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    jobs = {7: [[build_job("setup"), build_job("images-gate")]]}
    api = build_api([build_run(chain[3], 7, conclusion="success")], jobs)
    assert run_build_status(repo, capsys, chain[2], api)[1] == no_build(chain[2])


@pytest.mark.usefixtures("platform_repository")
def test_build_status_picks_the_batch_run_that_covers_the_release_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    # A merge-queue batch is built by one run keyed to its head, a descendant of SHA.
    api = build_api([build_run(chain[3], 9, "in_progress")])
    out = run_build_status(repo, capsys, chain[1], api)[1]
    assert out == "build still running, wait for run 9, then re-dispatch\n"


@pytest.mark.usefixtures("platform_repository")
def test_build_status_prefers_the_oldest_commit_and_then_the_newest_run(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        build_run(chain[3], 30, conclusion="success"),
        build_run(chain[2], 20, "in_progress"),
        build_run(chain[2], 25, "queued"),
        build_run(chain[1], 10, conclusion="success"),
    ]
    # chain[1] is the release commit, so its own run is the oldest candidate.
    jobs = {10: [[leg(chain[1])]]}
    out = run_build_status(repo, capsys, chain[1], build_api(runs, jobs))[1]
    assert out == "build succeeded, the image or attestation check itself failed\n"
    jobs = {30: [[leg(chain[3])]]}
    out = run_build_status(repo, capsys, chain[2], build_api(runs, jobs))[1]
    assert out == "build still running, wait for run 25, then re-dispatch\n"


@pytest.mark.usefixtures("platform_repository")
def test_build_status_ignores_runs_that_cannot_have_built_the_commit(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        # Older than SHA, and a commit that is not on origin/main at all.
        build_run(chain[1], 1, "in_progress"),
        build_run(chain[4], 2, "in_progress"),
        build_run("f" * 40, 3, "in_progress"),
    ]
    out = run_build_status(repo, capsys, chain[2], build_api(runs))[1]
    assert out == no_build(chain[2])


@pytest.mark.usefixtures("platform_repository")
def test_build_status_reports_no_run_for_a_sha_that_is_not_on_origin_main(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    api = build_api([build_run(chain[4], 2, "in_progress")])
    out = run_build_status(repo, capsys, chain[4], api)[1]
    assert out == no_build(chain[4])
    assert api.paths() == []


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("runs", [[], [{"id": True, "head_sha": "x", "status": "x"}]])
def test_build_status_reports_no_run_when_there_is_none(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    runs: list[dict[str, object]],
) -> None:
    out = run_build_status(repo, capsys, chain[2], build_api(runs))[1]
    assert out == no_build(chain[2])


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("returncode", "listing", "stderr"),
    [
        (0, "not json", ""),
        (0, "[]", ""),
        (0, '{"workflow_runs": 1}', ""),
        (1, "", "gh: Server Error (HTTP 500)\n"),
        (1, "", NOT_FOUND),
    ],
)
def test_build_status_fails_when_the_api_answer_is_unusable(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    returncode: int,
    listing: str,
    stderr: str,
) -> None:
    api = FakeApi()
    api.answer(RUNS, listing, err=stderr, rc=returncode)
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, out) == (1, "")
    assert err.startswith("release: ")


@pytest.mark.usefixtures("platform_repository")
def test_build_status_fails_when_the_jobs_cannot_be_read(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    api = build_api([build_run(chain[2], 7, conclusion="failure")])
    api.answer(jobs_path(7), err="gh: Server Error (HTTP 500)\n", rc=1)
    code, out, _ = run_build_status(repo, capsys, chain[2], api)
    assert (code, out) == (1, "")


def paged_build_api(
    pages: Sequence[Sequence[dict[str, object]]],
    jobs: Mapping[int, Sequence[Sequence[dict[str, object]]]] | None = None,
) -> FakeApi:
    """A fake API whose push runs are split into pages."""
    api = build_api([], jobs)
    for number, runs in enumerate(pages, 1):
        api.answer(
            RUNS if number == 1 else f"{RUNS}&page={number}",
            json.dumps({"workflow_runs": runs}),
        )
    return api


def other_runs(count: int = 100, page: int = 1) -> list[dict[str, object]]:
    """Push runs of commits that are not on the chain, with ids of their own per page."""
    return [build_run("f" * 40, 1000 * page + number) for number in range(count)]


@pytest.mark.usefixtures("platform_repository")
def test_build_status_finds_a_run_on_a_later_page_and_reads_them_all(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    pages = [
        other_runs(),
        [*other_runs(99, 2), build_run(chain[2], 7, "in_progress")],
        other_runs(5, 3),
    ]
    api = paged_build_api(pages)
    assert run_build_status(repo, capsys, chain[2], api) == (
        0,
        "build still running, wait for run 7, then re-dispatch\n",
        "",
    )
    assert api.paths() == [RUNS, f"{RUNS}&page=2", f"{RUNS}&page=3"]


@pytest.mark.usefixtures("platform_repository")
def test_build_status_prefers_an_older_covering_run_on_a_later_page(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    # The run on the first page is for a later push, which did not build the commit.
    pages = [
        [build_run(chain[3], 9, conclusion="success"), *other_runs(99)],
        [build_run(chain[2], 7, conclusion="success")],
    ]
    jobs = {9: [[leg(chain[3])]], 7: [[leg(chain[2]), leg(chain[1])]]}
    out = run_build_status(repo, capsys, chain[1], paged_build_api(pages, jobs))[1]
    assert out == "build succeeded, the image or attestation check itself failed\n"


@pytest.mark.usefixtures("platform_repository")
def test_build_status_says_no_run_built_the_commit_after_the_last_page(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    api = paged_build_api([other_runs(), other_runs(1, 2)])
    assert run_build_status(repo, capsys, chain[2], api)[1] == no_build(chain[2])
    assert api.paths() == [RUNS, f"{RUNS}&page=2"]


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("older_page", [1, 2])
@pytest.mark.parametrize(
    "newer",
    [
        (build_job("build-push", "skipped"), "completed", "success"),
        (build_job("setup", "failure"), "completed", "failure"),
        (None, "in_progress", None),
    ],
    ids=["skipped", "failed", "running"],
)
def test_build_status_lets_any_run_that_built_the_commit_win(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    newer: tuple[dict[str, object] | None, str, str | None],
    older_page: int,
) -> None:
    job, status, conclusion = newer
    pages = [
        [build_run(chain[2], 9, status, conclusion), *other_runs(99)],
        other_runs(5, 2),
    ]
    pages[older_page - 1][-1] = build_run(chain[2], 7, conclusion="success")
    jobs = {9: [[job] if job else []], 7: [[leg(chain[2])]]}
    out = run_build_status(repo, capsys, chain[2], paged_build_api(pages, jobs))[1]
    assert out == "build succeeded, the image or attestation check itself failed\n"


@pytest.mark.usefixtures("platform_repository")
def test_build_status_reports_an_older_failure_when_the_newest_run_built_nothing(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        build_run(chain[2], 9, conclusion="success"),
        build_run(chain[2], 7, conclusion="failure"),
    ]
    jobs = {
        9: [[build_job("build-push", "skipped")]],
        7: [[leg(chain[2], conclusion="failure")]],
    }
    out = run_build_status(repo, capsys, chain[2], build_api(runs, jobs))[1]
    assert "re-run failed jobs on run 7" in out


@pytest.mark.usefixtures("platform_repository")
def test_build_status_fails_when_a_later_page_cannot_be_read(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    api = paged_build_api([other_runs()])
    api.answer(f"{RUNS}&page=2", err="gh: Server Error (HTTP 500)\n", rc=1)
    code, out, _ = run_build_status(repo, capsys, chain[2], api)
    assert (code, out) == (1, "")


BUILT = "build succeeded, the image or attestation check itself failed\n"


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("batch_page", [1, 2])
@pytest.mark.parametrize(
    ("job", "conclusion"),
    [("setup", "failure"), ("build-push", "skipped")],
    ids=["failed", "skipped"],
)
def test_build_status_lets_a_batch_of_a_later_commit_that_built_the_commit_win(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    job: str,
    conclusion: str,
    batch_page: int,
) -> None:
    run_conclusion = "failure" if conclusion == "failure" else "success"
    batch = build_run(chain[3], 9, conclusion="success")
    nearest = build_run(chain[2], 7, conclusion=run_conclusion)
    first, second = (batch, nearest) if batch_page == 1 else (nearest, batch)
    jobs = {
        9: [[leg(chain[3]), leg(chain[2])]],
        7: [[build_job(job, conclusion)]],
    }
    api = paged_build_api([[first, *other_runs(99)], [second]], jobs)
    assert run_build_status(repo, capsys, chain[2], api) == (0, BUILT, "")


FAILED_SETUP = [build_job("setup", "failure")]


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("jobs", "expected"),
    [(None, "prepare the next higher version"), (FAILED_SETUP, "can't be released")],
    ids=["no run", "later batch failed in setup"],
)
def test_build_status_is_definite_once_a_run_of_an_older_commit_is_listed(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    jobs: list[dict[str, object]] | None,
    expected: str,
) -> None:
    # The list has more than 1000 runs, but none after the first page can matter.
    pages = [other_runs(page=number) for number in range(1, 11)]
    pages[0][-1] = build_run(chain[1], 5, conclusion="success")
    if jobs is not None:
        pages[0][0] = build_run(chain[3], 7, conclusion="failure")
    api = paged_build_api(pages, {7: [jobs or []]})
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, err) == (0, "")
    assert expected in out and "incomplete" not in out
    assert api.paths() == [RUNS, *([jobs_path(7)] if jobs else [])]


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("jobs", [None, FAILED_SETUP], ids=["no run", "failed setup"])
def test_build_status_hedges_when_the_page_limit_ends_the_search(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    jobs: list[dict[str, object]] | None,
) -> None:
    pages = [other_runs(page=number) for number in range(1, 12)]
    if jobs is not None:
        pages[0][0] = build_run(chain[3], 7, conclusion="failure")
    api = paged_build_api(pages, {7: [jobs or []]})
    code, out, err = run_build_status(repo, capsys, chain[2], api)
    assert (code, err) == (0, "")
    assert "search was incomplete" in out
    assert "prepare the next" not in out and "can't be released" not in out
    assert ("re-run failed jobs on run 7" in out) is (jobs is not None)
    assert len([path for path in api.paths() if path.startswith(RUNS)]) == 10


@pytest.mark.usefixtures("platform_repository")
def test_build_status_prefers_a_run_with_a_leg_for_the_commit_to_a_failed_setup(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    runs = [
        build_run(chain[3], 9, conclusion="failure"),
        build_run(chain[2], 7, conclusion="failure"),
    ]
    jobs = {9: [[leg(chain[2], conclusion="failure")]], 7: [FAILED_SETUP]}
    out = run_build_status(repo, capsys, chain[2], build_api(runs, jobs))[1]
    assert "re-run failed jobs on run 9" in out


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize("stopped", [False, True], ids=["alone", "newer failed setup"])
def test_build_status_waits_for_a_run_newer_than_the_failed_one(
    repo: Path, chain: list[str], capsys: pytest.CaptureFixture[str], stopped: bool
) -> None:
    runs = [
        build_run(chain[2], 90, "in_progress"),
        build_run(chain[2], 80, conclusion="failure"),
    ]
    if stopped:
        runs.insert(0, build_run(chain[2], 95, conclusion="failure"))
    jobs = {80: [[leg(chain[2], conclusion="failure")]], 95: [FAILED_SETUP]}
    out = run_build_status(repo, capsys, chain[2], build_api(runs, jobs))[1]
    assert out == "build still running, wait for run 90, then re-dispatch\n"


@pytest.mark.usefixtures("platform_repository")
@pytest.mark.parametrize(
    ("position", "run_id"), [(2, 70), (3, 90)], ids=["older run", "later commit"]
)
def test_build_status_keeps_the_failure_when_the_active_run_does_not_supersede_it(
    repo: Path,
    chain: list[str],
    capsys: pytest.CaptureFixture[str],
    position: int,
    run_id: int,
) -> None:
    runs = [
        build_run(chain[position], run_id, "in_progress"),
        build_run(chain[2], 80, conclusion="failure"),
    ]
    jobs = {80: [[leg(chain[2], conclusion="failure")]]}
    out = run_build_status(repo, capsys, chain[2], build_api(runs, jobs))[1]
    assert "re-run failed jobs on run 80" in out


@pytest.mark.parametrize("sha", ["a" * 39, "A" * 40, "a" * 40 + "\n"])
def test_build_status_needs_a_full_sha(sha: str) -> None:
    with pytest.raises(SystemExit) as raised:
        release.main(["build-status", sha], runner=FakeApi())
    assert raised.value.code == 2


# --- scan-targets ------------------------------------------------------------------


def labels_for(name: str, sha: str) -> dict[str, str]:
    labels = {REVISION: sha}
    if name.startswith("ate"):
        labels[UPSTREAM] = "v1.0.1"
    if name == "relay":
        labels[STATUS] = "placeholder"
    return labels


def release_digest(name: str, version: str) -> str:
    return image_digest(f"{name}@{version}")


class ScanRunner:
    """Sends crane to a fake registry and gh to fake attestations."""

    def __init__(self) -> None:
        self.registry = FakeRegistry()
        self.gh = FakeGh({})

    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return (self.registry if argv[0] == "crane" else self.gh)(argv)

    def publish_main(
        self, names: Sequence[str], sha: str, *, per_commit: bool = False
    ) -> None:
        for name in names:
            digest = image_digest(f"{name}@{sha}" if per_commit else name)
            self.registry.tags[f"{REGISTRY_PREFIX}/{name}:{sha}"] = digest
            self.registry.labels[digest] = labels_for(name, sha)

    def publish_release(
        self, names: Sequence[str], version: str, commit: str, source: str | None = None
    ) -> None:
        for name in names:
            digest = release_digest(name, version)
            self.registry.tags[f"{REGISTRY_PREFIX}/{name}:{version}"] = digest
            self.registry.labels[digest] = labels_for(name, commit)
            self.gh.results[name] = evidence_bundle(
                name, commit, source=source or commit, digest=digest
            )

    def digest_lookups(self) -> list[str]:
        return [call[2] for call in self.registry.calls if call[1] == "digest"]


@pytest.fixture
def scan_repo(plan_repo: Path) -> Path:
    """A repository whose origin/main is the commit that defines the four plan images."""
    git(plan_repo, "update-ref", "refs/remotes/origin/main", "HEAD")
    return plan_repo


def advance_main(root: Path, subject: str) -> str:
    sha = commit(root, subject)
    git(root, "update-ref", "refs/remotes/origin/main", sha)
    return sha


def scan_targets(
    root: Path,
    capsys: pytest.CaptureFixture[str],
    runner: ScanRunner,
    *flags: str,
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(["scan-targets", *flags], root=root, runner=runner)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def scan_outputs(
    root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    runner: ScanRunner,
) -> tuple[int, dict[str, str], str]:
    output = root / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    code, out, err = scan_targets(root, capsys, runner, "--github-output")
    assert out == ""
    written: dict[str, str] = {}
    if output.exists():
        for line in output.read_text().splitlines():
            key, _, value = line.partition("=")
            written[key] = value
    return code, written, err


def target(name: str, digest: str, scope: str) -> dict[str, str]:
    return {
        "name": name,
        "repository": f"{REGISTRY_PREFIX}/{name}",
        "digest": digest,
        "scope": scope,
    }


def test_scan_targets_without_a_release_scans_the_main_images(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sha = head(scan_repo)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, sha)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, err) == (0, "")
    assert written.keys() == {
        "matrix",
        "has_targets",
        "has_release",
        "version",
        "release_names",
    }
    assert json.loads(written["matrix"]) == {
        "target": [target(name, image_digest(name), "main") for name in PLAN_NAMES]
    }
    assert " " not in written["matrix"]
    assert (written["has_targets"], written["has_release"]) == ("true", "false")
    assert (written["version"], written["release_names"]) == ("", "[]")
    assert runner.digest_lookups() == [
        f"{REGISTRY_PREFIX}/{n}:{sha}" for n in PLAN_NAMES
    ]


def test_scan_targets_prints_only_the_matrix_without_the_flag(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    output = scan_repo / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, head(scan_repo))
    code, out, err = scan_targets(scan_repo, capsys, runner)
    assert (code, err, output.exists()) == (0, "", False)
    assert out.count("\n") == 1
    assert [t["name"] for t in json.loads(out)["target"]] == PLAN_NAMES


def test_scan_targets_adds_the_latest_release_at_its_own_digests(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    later = advance_main(scan_repo, "fix: a later change")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, later)
    runner.publish_release(PLAN_NAMES, "0.0.1", released)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, err) == (0, "")
    assert json.loads(written["matrix"])["target"] == [
        *[target(n, image_digest(n), "main") for n in PLAN_NAMES],
        *[target(n, release_digest(n, "0.0.1"), "release") for n in PLAN_NAMES],
    ]
    assert (written["has_targets"], written["has_release"]) == ("true", "true")
    assert written["version"] == "0.0.1"
    assert json.loads(written["release_names"]) == PLAN_NAMES
    assert " " not in written["release_names"]
    assert f"{REGISTRY_PREFIX}/ateapi:0.0.1" in runner.digest_lookups()
    # Every release digest was also checked against its attestations.
    assert sorted(
        {
            call[3].rsplit("/", 1)[1].split("@")[0]
            for call in runner.gh.calls
            if call[:3] == ["gh", "attestation", "verify"]
        }
    ) == sorted(PLAN_NAMES)


def test_scan_targets_follow_the_images_of_each_commit(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The release names come from the tag's commit, the main names from main's."""
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    write(scan_repo, "images/extra/Dockerfile", DOCKERFILE)
    (scan_repo / "images/relay/Dockerfile").unlink()
    git(scan_repo, "add", "-A", "images")
    later = advance_main(scan_repo, "feat: swaps an image")
    runner = ScanRunner()
    main_names = ["ateapi", "atecontroller", "extra", "unified-api"]
    runner.publish_main(main_names, later)
    runner.publish_release(PLAN_NAMES, "0.0.1", released)
    code, written, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    targets = json.loads(written["matrix"])["target"]
    assert [t["name"] for t in targets if t["scope"] == "main"] == main_names
    # An image added after the tag is no release target; a removed one still is.
    assert json.loads(written["release_names"]) == PLAN_NAMES
    assert "extra" not in written["release_names"]
    assert "relay" in written["release_names"]


def test_scan_targets_do_not_read_the_checkout(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sha = head(scan_repo)
    git(scan_repo, "checkout", "-q", "-b", "elsewhere")
    write(scan_repo, "images/other/Dockerfile", DOCKERFILE)
    git(scan_repo, "add", ".")
    commit(scan_repo, "feat: only on another branch")
    runner = ScanRunner()
    # The registry has an image for the checkout's extra Dockerfile too, so only the
    # choice of tree decides whether it is scanned.
    runner.publish_main([*PLAN_NAMES, "other"], sha)
    code, written, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert [t["name"] for t in json.loads(written["matrix"])["target"]] == PLAN_NAMES


def test_scan_targets_name_the_main_branch_by_its_full_ref(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sha = head(scan_repo)
    older = commit(scan_repo, "fix: a tag points here")
    git(scan_repo, "tag", "origin/main", older)
    git(scan_repo, "update-ref", "refs/remotes/origin/main", sha)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, sha)
    code, _, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert runner.digest_lookups()[0].endswith(f":{sha}")


def test_scan_targets_need_origin_main(
    plan_repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runner = ScanRunner()
    code, out, err = scan_targets(plan_repo, capsys, runner)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and runner.registry.calls == []


def test_scan_targets_fall_back_when_main_head_build_is_partial(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    earlier = head(scan_repo)
    later = advance_main(scan_repo, "fix: build still running")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    runner.publish_main(["relay", "unified-api"], later, per_commit=True)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert json.loads(written["matrix"]) == {
        "target": [
            target(name, image_digest(f"{name}@{earlier}"), "main")
            for name in PLAN_NAMES
        ]
    }
    assert (written["has_targets"], written["has_release"]) == ("true", "false")
    assert f"skipped {later}: ateapi: not found, atecontroller: not found" in err
    assert (
        f"::warning::main head {later} had incomplete images; "
        f"scanning {earlier} (1 commit behind)"
    ) in err


def test_scan_targets_fall_back_when_main_head_has_no_images(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    earlier = head(scan_repo)
    later = advance_main(scan_repo, "fix: build just started")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert json.loads(written["matrix"]) == {
        "target": [
            target(name, image_digest(f"{name}@{earlier}"), "main")
            for name in PLAN_NAMES
        ]
    }
    assert (written["has_targets"], written["has_release"]) == ("true", "false")
    assert f"skipped {later}:" in err
    assert (
        f"::warning::main head {later} had incomplete images; "
        f"scanning {earlier} (1 commit behind)"
    ) in err

    # Without --github-output, the fallback notice is plain stderr (no workflow command).
    code_plain, out_plain, err_plain = scan_targets(scan_repo, capsys, runner)
    assert code_plain == 0
    assert "::warning::" not in err_plain
    assert (
        f"release: main head {later} had incomplete images; "
        f"scanning {earlier} (1 commit behind)"
    ) in err_plain
    assert [t["name"] for t in json.loads(out_plain)["target"]] == PLAN_NAMES


@pytest.mark.parametrize(
    "stderr",
    [
        "Error: GET x: MANIFEST_UNKNOWN: manifest unknown\n",
        "Error: GET x: NAME_UNKNOWN: repository name not known\n",
    ],
)
def test_scan_targets_fall_back_when_a_new_image_has_never_been_built(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stderr: str,
) -> None:
    earlier = head(scan_repo)
    write(scan_repo, "images/brand-new/Dockerfile", DOCKERFILE)
    git(scan_repo, "add", "images/brand-new/Dockerfile")
    later = advance_main(scan_repo, "feat: adds a new image")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    runner.publish_main(PLAN_NAMES, later, per_commit=True)
    runner.registry.failures[f"{REGISTRY_PREFIX}/brand-new:{later}"] = (1, stderr)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert json.loads(written["matrix"]) == {
        "target": [
            target(name, image_digest(f"{name}@{earlier}"), "main")
            for name in PLAN_NAMES
        ]
    }
    assert f"skipped {later}: brand-new: not found" in err
    assert (
        f"::warning::main head {later} had incomplete images; "
        f"scanning {earlier} (1 commit behind)"
    ) in err


def test_scan_targets_stop_at_once_on_denied_new_image(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    earlier = head(scan_repo)
    write(scan_repo, "images/brand-new/Dockerfile", DOCKERFILE)
    git(scan_repo, "add", "images/brand-new/Dockerfile")
    later = advance_main(scan_repo, "feat: adds a new image")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    runner.publish_main(PLAN_NAMES, later, per_commit=True)
    runner.registry.failures[f"{REGISTRY_PREFIX}/brand-new:{later}"] = (
        1,
        "Error: GET x: DENIED: requested access is denied\n",
    )
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert err.startswith("release: ") and err.count("\n") == 1
    assert "DENIED" in err
    assert "no commit of main has a complete set of images" not in err


def test_scan_targets_fail_when_main_head_is_partial_and_no_earlier_commit_is_complete(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sha = head(scan_repo)
    runner = ScanRunner()
    runner.publish_main([n for n in PLAN_NAMES if n != "relay"], sha)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "no commit of main has a complete set of images" in err
    assert "relay: not found" in err


def test_scan_targets_fail_when_no_main_commit_has_images(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, ScanRunner())
    assert (code, written) == (1, {})
    assert "no commit of main has a complete set of images" in err


def test_scan_targets_stop_walking_before_images_existed(
    repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """History before images/*/Dockerfile existed stops fallback with ReleaseError."""
    write(repo, "images/relay/Dockerfile", DOCKERFILE)
    git(repo, "add", "images/relay/Dockerfile")
    with_image = advance_main(repo, "feat: adds first image")
    code, written, err = scan_outputs(repo, monkeypatch, capsys, ScanRunner())
    assert (code, written) == (1, {})
    assert err.startswith("release: no commit of main has a complete set of images")
    assert f"{with_image[:12]}: relay: not found" in err
    assert "no Dockerfiles found" not in err


def test_scan_targets_with_a_release_fall_back_on_main_and_keep_release_targets(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    later = advance_main(scan_repo, "fix: partial build")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, released, per_commit=True)
    runner.publish_main(["relay"], later, per_commit=True)
    runner.publish_release(PLAN_NAMES, "0.0.1", released)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert (written["has_targets"], written["has_release"]) == ("true", "true")
    assert written["version"] == "0.0.1"
    assert json.loads(written["release_names"]) == PLAN_NAMES
    assert json.loads(written["matrix"])["target"] == [
        *[target(n, image_digest(f"{n}@{released}"), "main") for n in PLAN_NAMES],
        *[target(n, release_digest(n, "0.0.1"), "release") for n in PLAN_NAMES],
    ]
    assert (
        f"::warning::main head {later} had incomplete images; "
        f"scanning {released} (1 commit behind)"
    ) in err


def test_scan_targets_with_a_release_fail_when_no_main_commit_is_complete(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    advance_main(scan_repo, "fix: unbuilt")
    runner = ScanRunner()
    runner.publish_release(PLAN_NAMES, "0.0.1", released)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "no commit of main has a complete set of images" in err


def test_scan_targets_give_up_after_20_earlier_commits(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    published = head(scan_repo)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, published, per_commit=True)
    for number in range(20):
        advance_main(scan_repo, f"fix: change {number}")
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert f"scanning {published} (20 commits behind)" in err
    assert json.loads(written["matrix"])["target"] == [
        target(n, image_digest(f"{n}@{published}"), "main") for n in PLAN_NAMES
    ]

    advance_main(scan_repo, "fix: one more")
    (scan_repo / "github-output").unlink()
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "no commit of main has a complete set of images" in err


@pytest.mark.parametrize(
    "stderr",
    [
        "Error: GET https://ghcr.io/v2/x: DENIED: requested access is denied\n",
        "Error: GET https://ghcr.io/v2/x: UNAUTHORIZED: authentication required\n",
        "Error: GET https://ghcr.io/v2/x: unexpected status code 503\n",
        "dial tcp: lookup ghcr.io: no such host\n",
        "Error: GET https://ghcr.io/v2/x: TOOMANYREQUESTS: rate limited\n",
        "HEAD request failed: HEAD x: DENIED: denied\nError: GET x: connection reset\n",
        "Error: HEAD x: MANIFEST_UNKNOWN: manifest unknown\nError: GET x: DENIED: requested access is denied\n",
        "",
    ],
)
def test_scan_targets_stop_at_once_on_registry_error_even_with_an_older_commit(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stderr: str,
) -> None:
    earlier = head(scan_repo)
    later = advance_main(scan_repo, "fix: head")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    first = f"{REGISTRY_PREFIX}/{PLAN_NAMES[0]}:{later}"
    runner.registry.failures[first] = (1, stderr)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert err.startswith("release: ") and err.count("\n") == 1
    assert "no commit of main has a complete set of images" not in err
    assert runner.digest_lookups() == [first]


@pytest.mark.parametrize("how", ["wrong", "missing"])
def test_scan_targets_reject_main_image_with_wrong_revision_label(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    earlier = head(scan_repo)
    later = advance_main(scan_repo, "fix: head")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    runner.publish_main(PLAN_NAMES, later, per_commit=True)
    stale_digest = image_digest(f"relay@{later}")
    if how == "wrong":
        runner.registry.labels[stale_digest] = labels_for("relay", earlier)
    else:
        runner.registry.labels[stale_digest] = {}
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert err.startswith("release: ") and "revision label" in err
    assert "no commit of main has a complete set of images" not in err


def test_scan_targets_reject_wrong_revision_label_even_on_partial_head(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    earlier = head(scan_repo)
    later = advance_main(scan_repo, "fix: partial head with stale tag")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, earlier, per_commit=True)
    runner.publish_main(["relay"], later, per_commit=True)
    runner.registry.labels[image_digest(f"relay@{later}")] = labels_for(
        "relay", earlier
    )
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert err.startswith("release: ") and "revision label" in err


def test_scan_targets_refuse_a_shallow_clone(
    scan_repo: Path,
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    git(scan_repo, "tag", "v0.0.1")
    clone = tmp_path_factory.mktemp("shallow") / "clone"
    git(scan_repo, "clone", "-q", "--depth=1", f"file://{scan_repo}", str(clone))
    runner = ScanRunner()
    code, written, err = scan_outputs(clone, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "shallow" in err
    assert runner.registry.calls == [] and runner.gh.calls == []


def test_scan_targets_refuse_a_no_tags_clone(
    scan_repo: Path,
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    git(scan_repo, "tag", "v0.0.1")
    clone = tmp_path_factory.mktemp("no-tags") / "clone"
    git(scan_repo, "clone", "-q", "--no-tags", f"file://{scan_repo}", str(clone))
    runner = ScanRunner()
    code, written, err = scan_outputs(clone, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "--no-tags" in err
    assert runner.registry.calls == [] and runner.gh.calls == []
    with pytest.raises(release.ReleaseError, match="--no-tags"):
        release.release_scan_targets(clone, runner)
    with pytest.raises(release.ReleaseError, match="--no-tags"):
        release.main_scan_targets(clone, runner)


def test_require_full_history_checks_tag_opt_errors_and_allows_tags(
    scan_repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    git(scan_repo, "config", "remote.origin.tagOpt", "--tags")
    release.require_full_history(scan_repo, require_tags=True)

    real_run = subprocess.run

    def fail_tag_opt(
        args: Sequence[str], *pos: Any, **kwargs: Any
    ) -> subprocess.CompletedProcess[bytes]:
        if list(args[:3]) == ["git", "config", "--get"]:
            return subprocess.CompletedProcess(
                list(args), 2, b"", b"bad config file line 1"
            )
        return real_run(args, *pos, **kwargs)

    monkeypatch.setattr(release.subprocess, "run", fail_tag_opt)
    with pytest.raises(release.ReleaseError, match="git config failed"):
        release.require_full_history(scan_repo, require_tags=True)


@pytest.mark.parametrize("digest", ["sha256:abc", image_digest("relay") + "\nx", ""])
def test_scan_targets_reject_a_malformed_digest(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    digest: str,
) -> None:
    sha = head(scan_repo)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, sha)
    runner.registry.tags[f"{REGISTRY_PREFIX}/relay:{sha}"] = digest
    code, written, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})


def test_scan_targets_reject_a_release_without_its_version_tag(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, released)
    runner.publish_release([n for n in PLAN_NAMES if n != "relay"], "0.0.1", released)
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "relay" in err and "0.0.1" in err


@pytest.mark.parametrize("how", ["revision", "attestation", "attested commit"])
def test_scan_targets_reject_a_release_tag_that_does_not_belong_to_its_commit(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    how: str,
) -> None:
    """A moved release tag, or one nobody attested, must not reach the scan."""
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, released)
    runner.publish_release(PLAN_NAMES, "0.0.1", released)
    digest = release_digest("unified-api", "0.0.1")
    if how == "revision":
        runner.registry.labels[digest] = labels_for("unified-api", "f" * 40)
    elif how == "attestation":
        runner.gh.failing.add("unified-api")
    else:
        # Attested at a commit that is not on origin/main.
        runner.gh.results["unified-api"] = [
            attestation("unified-api", "e" * 40, subject_digest=digest)
        ]
    code, written, err = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written) == (1, {})
    assert "unified-api" in err


def test_scan_targets_take_the_highest_release_by_version_not_by_text(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    released = head(scan_repo)
    for name in ("v0.0.9", "v0.0.10", "v0.0.2", "graph-latest", "v1.0.0-rc1", "v1.0"):
        git(scan_repo, "tag", name)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, released)
    runner.publish_release(PLAN_NAMES, "0.0.10", released)
    code, written, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert written["version"] == "0.0.10"


def test_scan_targets_resolve_a_release_tag_only_through_the_tag_namespace(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    released = head(scan_repo)
    git(scan_repo, "tag", "v0.0.1")
    other = advance_main(scan_repo, "fix: a branch named like the tag")
    git(scan_repo, "branch", "v0.0.1", other)
    # `v0.0.1` alone would resolve to this ref before it looked at refs/tags.
    git(scan_repo, "update-ref", "refs/v0.0.1", other)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, other)
    runner.publish_release(PLAN_NAMES, "0.0.1", released)
    code, written, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert code == 0
    assert written["has_release"] == "true"


def test_a_branch_named_like_a_version_is_not_a_release(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sha = head(scan_repo)
    git(scan_repo, "branch", "v0.0.1")
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, sha)
    code, written, _ = scan_outputs(scan_repo, monkeypatch, capsys, runner)
    assert (code, written["has_release"]) == (0, "false")


def test_scan_targets_need_github_output_for_their_flag(
    scan_repo: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    runner = ScanRunner()
    runner.publish_main(PLAN_NAMES, head(scan_repo))
    code, out, err = scan_targets(scan_repo, capsys, runner, "--github-output")
    assert (code, out) == (1, "")
    assert "GITHUB_OUTPUT" in err


def test_scan_targets_take_no_arguments() -> None:
    with pytest.raises(SystemExit) as raised:
        release.main(["scan-targets", "extra"], runner=ScanRunner())
    assert raised.value.code == 2


# --- vuln-issue ----------------------------------------------------------------------

ISSUE_NAMES = ["relay", "unified-api"]


def vulnerability(
    cve: str,
    package: str = "libx",
    severity: str = "HIGH",
    fixed: str | None = "1.2.4",
    installed: str = "1.2.3",
) -> dict[str, object]:
    found: dict[str, object] = {
        "VulnerabilityID": cve,
        "PkgName": package,
        "InstalledVersion": installed,
        "Severity": severity,
    }
    if fixed is not None:
        found["FixedVersion"] = fixed
    return found


def trivy_result(
    cls: str, *vulnerabilities: dict[str, object], target: str = "t"
) -> dict[str, object]:
    return {"Target": target, "Class": cls, "Vulnerabilities": list(vulnerabilities)}


def trivy_report(*results: dict[str, object]) -> dict[str, object]:
    return {"SchemaVersion": 2, "ArtifactName": "x", "Results": list(results)}


def write_report(reports: Path, name: str, report: object) -> Path:
    directory = reports / f"report-release-{name}"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "report.json"
    path.write_text(report if isinstance(report, str) else json.dumps(report))
    return path


def clean_reports(tmp_path: Path, names: Sequence[str] = ISSUE_NAMES) -> Path:
    reports = tmp_path / "reports"
    for name in names:
        write_report(reports, name, trivy_report())
    return reports


def run_vuln_issue(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    reports: Path,
    *,
    expected: object = ISSUE_NAMES,
    version: str = "0.0.1",
) -> tuple[int, str, str]:
    capsys.readouterr()
    code = release.main(
        [
            "vuln-issue",
            "--reports",
            str(reports),
            "--expected",
            expected if isinstance(expected, str) else json.dumps(expected),
            "--version",
            version,
            "--out",
            str(tmp_path / "issue.md"),
        ],
        root=tmp_path,
    )
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def issue_text(tmp_path: Path) -> str:
    return (tmp_path / "issue.md").read_text()


def test_vuln_issue_lists_only_the_fixable_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(
            trivy_result(
                "lang-pkgs",
                vulnerability("CVE-2026-1", "left-pad", "HIGH", installed="1.0.0"),
                vulnerability("CVE-2026-2", "unfixed", "CRITICAL", fixed=None),
                vulnerability("CVE-2026-3", "empty", "CRITICAL", fixed=""),
            )
        ),
    )
    code, out, err = run_vuln_issue(tmp_path, capsys, reports)
    assert (code, out, err) == (0, "", "")
    text = issue_text(tmp_path)
    assert text.splitlines()[0] == "# Fixable vulnerabilities in release v0.0.1"
    assert "CVE-2026-1" in text and "left-pad" in text
    assert "CVE-2026-2" not in text and "CVE-2026-3" not in text
    # An image without a fixable finding has no table.
    assert "unified-api" not in text
    assert text.endswith("\n") and not text.endswith("\n\n")


def test_vuln_issue_names_the_remediation_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(trivy_result("lang-pkgs", vulnerability("CVE-1"))),
    )
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    text = issue_text(tmp_path)
    assert "Release Prepare" in text and "`release.py suggest`" in text
    assert "roll-forward" in text and "no backport" in text


GATING = [
    ("lang-pkgs", "HIGH", True),
    ("lang-pkgs", "CRITICAL", True),
    ("lang-pkgs", "MEDIUM", False),
    ("lang-pkgs", "LOW", False),
    ("lang-pkgs", "UNKNOWN", False),
    ("lang-pkgs", "high", False),
    ("secret", "HIGH", True),
    ("os-pkgs", "CRITICAL", True),
    # The PR gate leaves fixable OS HIGH findings advisory, and so does the issue.
    ("os-pkgs", "HIGH", False),
    ("os-pkgs", "MEDIUM", False),
]


@pytest.mark.parametrize(("cls", "severity", "listed"), GATING)
def test_vuln_issue_gates_each_class_at_its_own_severity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    cls: str,
    severity: str,
    listed: bool,
) -> None:
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(trivy_result(cls, vulnerability("CVE-9", severity=severity))),
    )
    code, _, _ = run_vuln_issue(tmp_path, capsys, reports)
    assert code == (0 if listed else 3)
    assert (tmp_path / "issue.md").exists() == listed


def test_vuln_issue_reads_a_class_by_the_result_it_sits_in(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(
            trivy_result("os-pkgs", vulnerability("CVE-OS-HIGH", severity="HIGH")),
            trivy_result("lang-pkgs", vulnerability("CVE-LIB-HIGH", severity="HIGH")),
            trivy_result("os-pkgs", vulnerability("CVE-OS-CRIT", severity="CRITICAL")),
        ),
    )
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    text = issue_text(tmp_path)
    assert "CVE-LIB-HIGH" in text and "CVE-OS-CRIT" in text
    assert "CVE-OS-HIGH" not in text


def test_vuln_issue_orders_findings_by_severity_then_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(
            trivy_result(
                "lang-pkgs",
                vulnerability("CVE-2", severity="HIGH"),
                vulnerability("CVE-3", severity="CRITICAL"),
                vulnerability("CVE-1", severity="HIGH"),
            )
        ),
    )
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    ids = re.findall(r"CVE-\d", issue_text(tmp_path))
    assert ids == ["CVE-3", "CVE-1", "CVE-2"]


def test_vuln_issue_has_one_table_per_image_in_the_expected_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = tmp_path / "reports"
    for name in ISSUE_NAMES:
        write_report(
            reports,
            name,
            trivy_report(trivy_result("lang-pkgs", vulnerability(f"CVE-{name}"))),
        )
    assert run_vuln_issue(tmp_path, capsys, reports, expected=ISSUE_NAMES[::-1])[0] == 0
    lines = issue_text(tmp_path).splitlines()
    headings = [line for line in lines if line.startswith("## ")]
    assert headings == ["## `unified-api`", "## `relay`"]
    header = "| CVE | package | installed | fixed | severity |"
    assert (
        lines.count(header) == 2 and lines.count("| --- | --- | --- | --- | --- |") == 2
    )


def test_vuln_issue_puts_every_untrusted_value_in_a_code_span(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    hostile = "@octocat https://example.com/x #123 | `tick` \n::error::x"
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(
            trivy_result(
                "lang-pkgs",
                vulnerability(hostile, hostile, "HIGH", hostile, hostile),
            )
        ),
    )
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    rows = [
        line for line in issue_text(tmp_path).splitlines() if line.startswith("| `")
    ]
    assert len(rows) == 1
    cells = table_cells(rows[0])
    assert len(cells) == 5
    for cell in cells[:4]:
        assert normalized(hostile) in code_span_content(unescape_pipes(cell))
    assert cells[4] == "`HIGH`"
    assert "\r" not in issue_text(tmp_path)


def unclosed_span(line: str) -> bool:
    """True when a backtick run is left without a closing run of the same length."""
    runs = [len(run) for run in re.findall(r"`+", line)]
    pending: int | None = None
    for run in runs:
        if pending is None:
            pending = run
        elif run == pending:
            pending = None
    return pending is not None


def oversized_report(count: int, package: str = "p@user") -> dict[str, object]:
    return trivy_report(
        trivy_result(
            "lang-pkgs",
            *[
                vulnerability(
                    f"CVE-2026-{index:06d}",
                    f"{package}-{index}-{'x' * 80}",
                    "CRITICAL" if index % 2 else "HIGH",
                    installed="1.0.0",
                )
                for index in range(count)
            ],
        )
    )


@pytest.mark.parametrize("count", [1, 100, 300, 400, 450, 600, 3000])
def test_vuln_issue_truncates_only_between_complete_rows(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], count: int
) -> None:
    reports = clean_reports(tmp_path)
    write_report(reports, "relay", oversized_report(count))
    write_report(reports, "unified-api", oversized_report(count, "q@user"))
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    text = issue_text(tmp_path)
    assert len(text) <= 60_000
    lines = text.splitlines()
    assert [line for line in lines if unclosed_span(line)] == []
    rows = [line for line in lines if line.startswith("| `")]
    assert all(len(table_cells(row)) == 5 for row in rows)
    shown = len(rows)
    assert 0 < shown <= 2 * count
    if shown < 2 * count:
        # The truncation line is the last line, apart from a blank one before it, and it
        # says how many findings are not listed.
        assert lines[-2] == "" and lines[-1].startswith("Truncated")
        assert f"{2 * count - shown} more" in lines[-1]
        assert not lines[-1].startswith("|")
    else:
        assert not any(line.startswith("Truncated") for line in lines)


def test_vuln_issue_truncation_keeps_the_images_it_reached_whole(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(reports, "relay", oversized_report(2000))
    write_report(reports, "unified-api", oversized_report(5))
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    text = issue_text(tmp_path)
    # The first image fills the body, so the second has no heading without a row.
    assert "## `unified-api`" not in text
    assert text.count("## ") == 1


def test_vuln_issue_does_not_list_a_row_that_alone_exceeds_the_limit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    huge = "p@user " + "y" * 70_000
    write_report(
        reports,
        "relay",
        trivy_report(trivy_result("lang-pkgs", vulnerability("CVE-1", huge))),
    )
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 0
    text = issue_text(tmp_path)
    assert len(text) <= 60_000
    assert "yyyy" not in text and "## `relay`" not in text
    assert "1 more" in text.splitlines()[-1]
    assert [line for line in text.splitlines() if unclosed_span(line)] == []


@pytest.mark.parametrize(
    "report",
    [
        trivy_report(),
        {"SchemaVersion": 2},
        trivy_report(trivy_result("os-pkgs")),
        trivy_report({"Target": "t", "Class": "lang-pkgs", "Vulnerabilities": None}),
        trivy_report({"Target": "t", "Class": "lang-pkgs"}),
    ],
    ids=["no findings", "no results", "empty result", "null list", "no list"],
)
def test_vuln_issue_reports_no_fixable_finding_as_exit_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], report: object
) -> None:
    reports = clean_reports(tmp_path)
    write_report(reports, "relay", report)
    code, out, err = run_vuln_issue(tmp_path, capsys, reports)
    assert (code, out, err) == (3, "", "")
    assert not (tmp_path / "issue.md").exists()


@pytest.mark.parametrize("missing", ["directory", "file"])
def test_vuln_issue_exits_2_when_an_expected_report_is_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    reports = clean_reports(tmp_path)
    if missing == "file":
        (reports / "report-release-relay/report.json").unlink()
    else:
        shutil.rmtree(reports / "report-release-relay")
    code, out, err = run_vuln_issue(tmp_path, capsys, reports)
    assert (code, out) == (2, "")
    assert err.startswith("release: ") and "relay" in err and err.count("\n") == 1
    assert not (tmp_path / "issue.md").exists()


def test_vuln_issue_exits_2_when_no_report_directory_exists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, _, _ = run_vuln_issue(tmp_path, capsys, tmp_path / "nowhere")
    assert code == 2


def test_vuln_issue_does_not_need_a_report_nobody_expects(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path, ["relay"])
    write_report(reports, "other", "not even json")
    assert run_vuln_issue(tmp_path, capsys, reports, expected=["relay"])[0] == 3


def report_with(vulnerability: dict[str, object]) -> str:
    return json.dumps(trivy_report(trivy_result("lang-pkgs", vulnerability)))


MALFORMED_REPORTS = [
    "",
    "not json",
    "null",
    "[]",
    "{}",
    '{"SchemaVersion": "2"}',
    '{"SchemaVersion": true}',
    '{"SchemaVersion": 2.5}',
    '{"Results": []}',
    '{"SchemaVersion": 2, "Results": {}}',
    '{"SchemaVersion": 2, "Results": ["x"]}',
    '{"SchemaVersion": 2, "Results": [{"Vulnerabilities": {}}]}',
    '{"SchemaVersion": 2, "Results": [{"Vulnerabilities": ["x"]}]}',
    '{"SchemaVersion": 2, "Results": [{"Class": 3, "Vulnerabilities": []}]}',
    '{"SchemaVersion": 2, "SchemaVersion": 2}',
    report_with({"PkgName": "p", "Severity": "HIGH", "FixedVersion": "1"}),
    report_with({"VulnerabilityID": "CVE-1", "Severity": "HIGH", "FixedVersion": "1"}),
    report_with(
        {"VulnerabilityID": "CVE-1", "PkgName": "p", "Severity": 3, "FixedVersion": "1"}
    ),
    report_with(
        {
            "VulnerabilityID": "CVE-1",
            "PkgName": "p",
            "Severity": "HIGH",
            "FixedVersion": 1,
        }
    ),
    "[" * 100_000,
    chr(0xFEFF) + '{"SchemaVersion": 2}',
]


@pytest.mark.parametrize("report", MALFORMED_REPORTS)
def test_vuln_issue_exits_1_for_a_malformed_report_never_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], report: str
) -> None:
    reports = clean_reports(tmp_path)
    write_report(reports, "relay", report)
    code, out, err = run_vuln_issue(tmp_path, capsys, reports)
    assert (code, out) == (1, "")
    assert err.startswith("release: ") and err.count("\n") == 1
    assert not (tmp_path / "issue.md").exists()


def test_vuln_issue_exits_1_for_a_report_that_is_not_utf8(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    (reports / "report-release-relay/report.json").write_bytes(b'{"x": "\xff"}')
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 1


def test_vuln_issue_a_malformed_report_wins_over_a_clean_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(reports, "unified-api", "{}")
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 1


@pytest.mark.parametrize("kind", ["file link", "dangling file link", "directory link"])
def test_vuln_issue_refuses_a_report_reached_through_a_link(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], kind: str
) -> None:
    reports = clean_reports(tmp_path)
    real = write_report(
        tmp_path / "elsewhere",
        "relay",
        trivy_report(trivy_result("lang-pkgs", vulnerability("CVE-LINK"))),
    )
    directory = reports / "report-release-relay"
    if kind == "directory link":
        shutil.rmtree(directory)
        directory.symlink_to(real.parent)
    else:
        (directory / "report.json").unlink()
        (directory / "report.json").symlink_to(
            real if kind == "file link" else tmp_path / "nowhere"
        )
    code, out, err = run_vuln_issue(tmp_path, capsys, reports)
    assert (code, out) == (1, "")
    assert "relay" in err
    assert not (tmp_path / "issue.md").exists()


def test_vuln_issue_refuses_a_report_that_is_a_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    (reports / "report-release-relay/report.json").unlink()
    (reports / "report-release-relay/report.json").mkdir()
    assert run_vuln_issue(tmp_path, capsys, reports)[0] == 1


def test_vuln_issue_refuses_a_report_directory_that_is_a_link(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    real = tmp_path / "real-reports"
    clean_reports(tmp_path / "real-parent", ISSUE_NAMES)
    (tmp_path / "real-parent/reports").rename(real)
    link = tmp_path / "reports"
    link.symlink_to(real)
    assert run_vuln_issue(tmp_path, capsys, link)[0] == 1


@pytest.mark.parametrize(
    "expected",
    [
        "[]",
        "{}",
        '"relay"',
        "null",
        "not json",
        "",
        '["relay", "relay"]',
        '["Relay"]',
        '["../relay"]',
        '["relay/x"]',
        '["relay\\n"]',
        "[1]",
        '["relay", 2]',
        '[""]',
        '["-x"]',
    ],
)
def test_vuln_issue_rejects_an_expected_list_that_is_not_image_names(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], expected: str
) -> None:
    """An empty list would close the issue with nothing scanned, so it is an error."""
    reports = clean_reports(tmp_path)
    code, out, err = run_vuln_issue(tmp_path, capsys, reports, expected=expected)
    assert (code, out) == (1, "")
    assert err.startswith("release: ")
    assert not (tmp_path / "issue.md").exists()


def test_vuln_issue_needs_a_strict_version(tmp_path: Path) -> None:
    reports = clean_reports(tmp_path)
    with pytest.raises(SystemExit) as raised:
        release.main(
            [
                "vuln-issue",
                "--reports",
                str(reports),
                "--expected",
                '["relay"]',
                "--version",
                "v0.0.1",
                "--out",
                str(tmp_path / "issue.md"),
            ]
        )
    assert raised.value.code == 2


def test_vuln_issue_cannot_write_into_a_missing_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reports = clean_reports(tmp_path)
    write_report(
        reports,
        "relay",
        trivy_report(trivy_result("lang-pkgs", vulnerability("CVE-1"))),
    )
    capsys.readouterr()
    code = release.main(
        [
            "vuln-issue",
            "--reports",
            str(reports),
            "--expected",
            '["relay"]',
            "--version",
            "0.0.1",
            "--out",
            str(tmp_path / "missing/issue.md"),
        ]
    )
    assert code == 1

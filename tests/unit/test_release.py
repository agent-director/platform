"""Unit tests for tools/scripts/release.py on fixture trees and fixture git repos."""

import difflib
import json
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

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


@pytest.fixture
def git_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {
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


@pytest.fixture
def repo(tmp_path: Path, git_env: None) -> Path:
    """A fixture git repository at the baseline version, with one commit."""
    # tmp_path sits inside this worktree, so only its own .git keeps git away from the real repository.
    git(tmp_path, "init", "-b", "main")
    make_tree(tmp_path)
    git(tmp_path, "add", ".")
    commit(tmp_path, "chore: baseline")
    return tmp_path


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


def test_build_matrix_rejects_more_than_250_entries(
    image_repo: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for number in range(30):
        add_image(image_repo, f"extra-{number:02}")
    before = commit(image_repo, "feat: many images")
    for number in range(8):
        commit(image_repo, f"fix: {number}")
    after = head(image_repo)
    capsys.readouterr()
    assert (
        release.main(
            ["build-matrix", "--before", before, "--after", after], root=image_repo
        )
        == 1
    )
    assert "250" in capsys.readouterr().err
    assert (
        release.main(["build-matrix", "--after", after, "--single"], root=image_repo)
        == 0
    )


@pytest.mark.parametrize(
    "bad", ["abc", "G" * 40, "a" * 39, "a" * 41, "a" * 40 + "\n", "A" * 40, ""]
)
def test_build_matrix_arguments_must_be_full_lowercase_shas(
    image_repo: Path, bad: str
) -> None:
    for argv in (
        ["build-matrix", "--after", bad, "--single"],
        ["build-matrix", "--before", bad, "--after", head(image_repo)],
        ["build-matrix", "--before", head(image_repo), "--after", bad],
    ):
        with pytest.raises(SystemExit) as raised:
            release.main(argv, root=image_repo)
        assert raised.value.code == 2


def test_build_matrix_needs_before_or_single(image_repo: Path) -> None:
    for argv in (
        ["build-matrix", "--after", head(image_repo)],
        ["build-matrix", "--after", head(image_repo), "--single", "--before", ZEROS],
    ):
        with pytest.raises(SystemExit) as raised:
            release.main(argv, root=image_repo)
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


def container(image: str, image_id: str) -> dict[str, str]:
    return {"name": "c", "image": image, "imageID": image_id}


def write_json(root: Path, name: str, data: object) -> Path:
    write(root, name, json.dumps(data))
    return root / name


def write_pods(
    root: Path,
    containers: Sequence[dict[str, str]],
    init_containers: Sequence[dict[str, str]] = (),
) -> Path:
    status = {
        "containerStatuses": list(containers),
        "initContainerStatuses": list(init_containers),
    }
    return write_json(root, "pods.json", {"items": [{"status": status}]})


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
    extra: Sequence[str] = (),
) -> tuple[int, dict[str, str], str]:
    argv = ["exercised", "--pods", str(pods)]
    for node in nodes:
        argv += ["--node-images", str(node)]
    if expected is not None:
        argv += ["--expected", str(expected)]
    for image in extra:
        argv += ["--extra-image", image]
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


def test_exercised_counts_a_started_init_container(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods = write_pods(
        exercised_root, [], [container(f"{REGISTRY}/unified-api:0.0.1", IMPORT_ID)]
    )
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, _ = run_exercised(exercised_root, capsys, pods, node)
    assert (code, rows["unified-api"]) == (0, "exercised")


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


def test_exercised_marks_extra_images_without_looking_at_pods(
    exercised_root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pods, node, expected = ateapi_run(exercised_root)
    code, rows, _ = run_exercised(
        exercised_root,
        capsys,
        pods,
        node,
        expected=expected,
        extra=[f"{REGISTRY}/caddy-tailscale:0.0.1", "docker.io/library/postgres:18"],
    )
    assert code == 0
    assert rows["caddy-tailscale"] == "exercised"
    assert rows["relay"] == "not-exercised"


@pytest.mark.parametrize("with_pods", [True, False])
@pytest.mark.parametrize(
    "extra", ["docker.io/library/postgres:18", f"{REGISTRY}/caddy-tailscale:0.0.1"]
)
def test_exercised_fails_when_no_pod_ran_a_first_party_image(
    exercised_root: Path,
    capsys: pytest.CaptureFixture[str],
    with_pods: bool,
    extra: str,
) -> None:
    # The caller always passes the caddy image, so it must not hide a broken mapping.
    containers = [container("docker.io/library/postgres:18", IMPORT_ID)]
    pods = write_pods(exercised_root, containers if with_pods else [])
    node = write_node(exercised_root, [(digest_of("f"), [IMPORT_ID])])
    code, rows, err = run_exercised(exercised_root, capsys, pods, node, extra=[extra])
    assert (code, rows) == (1, {})
    assert err.startswith("release: no first-party image ran")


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

    def statuses(entries: Sequence[tuple[str, str, str, str]]) -> list[dict[str, str]]:
        return [
            {"name": name, "image": image, "imageID": image_id}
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
    assert args.extra_image == []
    for argv in (["exercised"], ["exercised", "--pods", "p"]):
        with pytest.raises(SystemExit) as raised:
            parser.parse_args(argv)
        assert raised.value.code == 2

"""Security gate controls use nonfunctional values assembled only at runtime."""

import fnmatch
import functools
import hashlib
import io
import json
import os
import pty
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any, Literal, NamedTuple, cast

import pytest
import yaml

from scripts.mock_tailnet import PLACEHOLDER_IMAGE
from scripts.mock_tailnet import images as mock_tailnet_images
from tests.integration.test_smoke import go_suite_versions, replaced_modules

ROOT = Path(__file__).absolute().parents[2]


def _synthetic_token() -> str:
    prefix = "ghp_"
    return (
        prefix
        + hashlib.sha256(b"nonfunctional scanner positive control").hexdigest()[:36]
    )


@functools.cache
def _tool_binary(tool: str) -> str:
    if shutil.which("mise") is not None:
        result = subprocess.run(
            ["mise", "which", tool],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        resolved = result.stdout.strip()
        if result.returncode == 0 and resolved and Path(resolved).is_file():
            return resolved
    executable = shutil.which(tool)
    assert executable is not None and Path(executable).is_file(), (
        f"Missing tool: {tool}"
    )
    return executable


@pytest.fixture(scope="session")
def betterleaks_binary() -> str:
    return _tool_binary("betterleaks")


@pytest.fixture(scope="session")
def kube_linter_binary() -> str:
    return _tool_binary("kube-linter")


def _isolated_git_env(repo: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CEILING_DIRECTORIES": str(repo.parent),
        }
    )
    return env


def _scan_git(
    directory: Path, executable: str, *, staged: bool = False
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, Any]]]:
    git_env = _isolated_git_env(directory)
    report = directory / "report.json"
    report.unlink(missing_ok=True)
    if staged:
        diff = subprocess.run(
            [
                "git",
                "diff",
                "--cached",
                "--no-ext-diff",
                "--no-textconv",
                "--no-color",
                "--src-prefix=a/",
                "--dst-prefix=b/",
            ],
            cwd=directory,
            env=git_env,
            capture_output=True,
            text=True,
            check=True,
        )
        args = [
            executable,
            "stdin",
            "--git-diff",
            "--redact",
            "--config",
            str(ROOT / ".betterleaks.toml"),
            "--output",
            str(report),
        ]
        stdin_text: str | None = diff.stdout
    else:
        args = [
            executable,
            "git",
            ".",
            "--revision=HEAD",
            "--redact",
            "--config",
            str(ROOT / ".betterleaks.toml"),
            "--output",
            str(report),
        ]
        stdin_text = None
    result = subprocess.run(
        args,
        cwd=directory,
        env=git_env,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )
    assert report.is_file(), result.stderr
    payload = json.loads(report.read_text())
    assert payload["schema_version"] == "1"
    assert payload["scan"]["state"] == "complete"
    return result, payload["findings"]


def _init_temp_git_repo(repo: Path) -> None:
    subprocess.run(
        ["git", "init"],
        cwd=repo,
        env=_isolated_git_env(repo),
        check=True,
        capture_output=True,
    )


def _stage_file(repo: Path, rel_path: str, content: str | bytes) -> None:
    path = repo / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    subprocess.run(
        ["git", "add", rel_path],
        cwd=repo,
        env=_isolated_git_env(repo),
        check=True,
        capture_output=True,
    )


_TEMP_GIT_COMMIT_CONFIG = (
    "-c",
    "user.name=Test",
    "-c",
    "user.email=test@example.com",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "core.hooksPath=/dev/null",
)


def _commit_temp_git_repo(repo: Path, message: str) -> None:
    subprocess.run(
        ["git", *_TEMP_GIT_COMMIT_CONFIG, "commit", "-m", message],
        cwd=repo,
        env=_isolated_git_env(repo),
        check=True,
        capture_output=True,
    )


@pytest.mark.parametrize(
    "filename",
    [
        "source.txt",
        "charts/component/key.txt",
        ".secrets.baseline",
        ".secrets.baseline.backup",
        "source/.secrets.baseline",
    ],
)
def test_betterleaks_inherited_rules_detect_first_party_and_baseline_lookalikes(
    tmp_path: Path, filename: str, betterleaks_binary: str
) -> None:
    _init_temp_git_repo(tmp_path)
    _stage_file(tmp_path, filename, "token = " + _synthetic_token() + "\n")
    result, findings = _scan_git(tmp_path, betterleaks_binary, staged=True)
    assert result.returncode == 1, result.stdout + result.stderr
    assert any(
        finding["rule_id"] == "github-pat"
        and finding["location"]["path"].endswith(filename)
        for finding in findings
    )
    _commit_temp_git_repo(tmp_path, "leak")
    committed_result, committed_findings = _scan_git(
        tmp_path, betterleaks_binary, staged=False
    )
    assert committed_result.returncode == 1, (
        committed_result.stdout + committed_result.stderr
    )
    assert any(
        finding["rule_id"] == "github-pat"
        and finding["location"]["path"].endswith(filename)
        for finding in committed_findings
    )


def test_betterleaks_git_mode_ignores_untracked_and_gitignored_files(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    _init_temp_git_repo(tmp_path)
    _stage_file(tmp_path, ".gitignore", ".cache/\n.venv/\nnode_modules/\n")
    for untracked in (".cache/test.env", ".venv/config.txt", "untracked.txt"):
        p = tmp_path / untracked
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("token = " + _synthetic_token() + "\n")
    result, findings = _scan_git(tmp_path, betterleaks_binary, staged=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert findings == []
    _stage_file(tmp_path, "first-party.txt", "token = " + _synthetic_token() + "\n")
    result, findings = _scan_git(tmp_path, betterleaks_binary, staged=True)
    assert result.returncode == 1, result.stdout + result.stderr
    assert any(
        finding["location"]["path"].endswith("first-party.txt") for finding in findings
    )


def test_betterleaks_inline_allow_marker_suppresses_only_the_marked_line(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    _init_temp_git_repo(tmp_path)
    line = "token = " + _synthetic_token()
    _stage_file(tmp_path, "marked.txt", line + "  # betterleaks:allow\n")
    result, findings = _scan_git(tmp_path, betterleaks_binary, staged=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert findings == []
    _stage_file(tmp_path, "unmarked.txt", line + "\n")
    result, findings = _scan_git(tmp_path, betterleaks_binary, staged=True)
    assert result.returncode == 1, result.stdout + result.stderr
    assert {finding["location"]["path"] for finding in findings} == {"unmarked.txt"}


def test_betterleaks_config_check_passes(betterleaks_binary: str) -> None:
    result = subprocess.run(
        [
            betterleaks_binary,
            "config",
            "check",
            "--config",
            str(ROOT / ".betterleaks.toml"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def _write_betterleaks_shim(
    directory: Path, betterleaks_binary: str
) -> tuple[Path, Path]:
    """Create a fake `mise` shim that validates the `exec -- betterleaks` prefix and records its exit code."""
    status_file = directory / "betterleaks.rc"
    shim = directory / "run-betterleaks"
    shim.write_text(
        "#!/bin/sh\n"
        '[ "$1" = exec ] && [ "$2" = -- ] && [ "$3" = betterleaks ] || exit 90\n'
        "shift 3\n"
        f'"{betterleaks_binary}" "$@"\n'
        "rc=$?\n"
        f'printf "%s" "$rc" > "{status_file}"\n'
        'exit "$rc"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    return shim, status_file


def _run_make_secret_scan(
    repo: Path, shim: Path, status_file: Path, target: str
) -> tuple[subprocess.CompletedProcess[str], str]:
    status_file.unlink(missing_ok=True)
    proc = subprocess.run(
        ["make", "-f", str(ROOT / "Makefile"), f"MISE={shim}", target],
        cwd=repo,
        env=_isolated_git_env(repo),
        capture_output=True,
        text=True,
        check=False,
    )
    rc_text = status_file.read_text(encoding="utf-8") if status_file.is_file() else ""
    return proc, rc_text


@pytest.mark.parametrize(
    "target", ["scan-secrets", "scan-secrets-staged", "scan-secrets-staged-binary"]
)
@pytest.mark.parametrize("mode", ["missing", "broken"])
def test_makefile_secret_scan_fails_closed_when_binary_is_missing_or_broken(
    tmp_path: Path, target: str, mode: str
) -> None:
    _init_temp_git_repo(tmp_path)
    shutil.copy2(ROOT / ".betterleaks.toml", tmp_path / ".betterleaks.toml")
    exit_code = 127 if mode == "missing" else 126
    called_marker = tmp_path / "mise-called"
    fake_mise = tmp_path / "fake-mise"
    if target == "scan-secrets-staged-binary":
        _stage_file(
            tmp_path, "clean.tar.gz", _tar({"note.txt": b"clean\n"}, mode="w:gz")
        )
        # Let `stdin --git-diff` pass so the failure specifically exercises the `fs` binary scan path.
        fake_mise.write_text(
            "#!/bin/sh\n"
            'if [ "$4" = "stdin" ]; then cat >/dev/null; exit 0; fi\n'
            f'printf "%s" "$4" > "{called_marker}"\n'
            f"exit {exit_code}\n",
            encoding="utf-8",
        )
        make_target = "scan-secrets-staged"
    else:
        fake_mise.write_text(
            f'#!/bin/sh\nprintf "%s" "$4" > "{called_marker}"\nexit {exit_code}\n',
            encoding="utf-8",
        )
        make_target = target
    fake_mise.chmod(0o755)
    result = subprocess.run(
        ["make", "-f", str(ROOT / "Makefile"), f"MISE={fake_mise}", make_target],
        cwd=tmp_path,
        env=_isolated_git_env(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert called_marker.is_file(), result.stdout + result.stderr
    if target == "scan-secrets-staged-binary":
        assert called_marker.read_text(encoding="utf-8") == "fs"
    assert f"Error {exit_code}" in result.stdout + result.stderr


def test_temp_git_helpers_do_not_inherit_caller_git_index_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, betterleaks_binary: str
) -> None:
    caller_index = tmp_path / "caller-index"
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setenv("GIT_INDEX_FILE", str(caller_index))
    _init_temp_git_repo(repo)
    _stage_file(repo, "clean.txt", "hello\n")
    result, findings = _scan_git(repo, betterleaks_binary, staged=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert findings == []
    _commit_temp_git_repo(repo, "clean")
    assert not caller_index.exists()


def test_betterleaks_prefilter_suppresses_only_listed_commit_shas(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    _init_temp_git_repo(tmp_path)
    _stage_file(tmp_path, "first.txt", "token = " + _synthetic_token() + "\n")
    _commit_temp_git_repo(tmp_path, "first")
    first_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=tmp_path,
        env=_isolated_git_env(tmp_path),
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    _stage_file(tmp_path, "second.txt", "token = " + _synthetic_token() + "\n")
    _commit_temp_git_repo(tmp_path, "second")

    config_text = (ROOT / ".betterleaks.toml").read_text(encoding="utf-8")
    patched_config = tmp_path / ".betterleaks.toml"
    patched_config.write_text(
        config_text.replace(
            '"8990d700b7310bd9fd5666b846ee2ca2eeafee88"', f'"{first_sha}"', 1
        ),
        encoding="utf-8",
    )

    def _scan_rev(revision: str) -> tuple[int, list[dict[str, Any]]]:
        report = tmp_path / "prefilter-report.json"
        report.unlink(missing_ok=True)
        proc = subprocess.run(
            [
                betterleaks_binary,
                "git",
                ".",
                f"--revision={revision}",
                "--redact",
                "--config",
                str(patched_config),
                "--output",
                str(report),
            ],
            cwd=tmp_path,
            env=_isolated_git_env(tmp_path),
            capture_output=True,
            text=True,
            check=False,
        )
        assert report.is_file(), proc.stdout + proc.stderr
        return proc.returncode, json.loads(report.read_text(encoding="utf-8"))[
            "findings"
        ]

    first_rc, first_findings = _scan_rev(first_sha)
    assert first_rc == 0
    assert first_findings == []

    head_rc, head_findings = _scan_rev("HEAD")
    assert head_rc == 1
    assert [f["location"]["path"] for f in head_findings] == ["second.txt"]


def test_makefile_secret_scan_targets_pass_clean_and_catch_canary(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    _init_temp_git_repo(tmp_path)
    shutil.copy2(ROOT / ".betterleaks.toml", tmp_path / ".betterleaks.toml")
    _stage_file(tmp_path, "clean.txt", "hello world\n")
    _commit_temp_git_repo(tmp_path, "clean")
    shim, status_file = _write_betterleaks_shim(tmp_path, betterleaks_binary)

    for target in ("scan-secrets", "scan-secrets-staged"):
        clean, rc = _run_make_secret_scan(tmp_path, shim, status_file, target)
        assert clean.returncode == 0, clean.stdout + clean.stderr
        assert rc == "0"

    _stage_file(tmp_path, "canary.txt", "token = " + _synthetic_token() + "\n")
    staged, rc = _run_make_secret_scan(
        tmp_path, shim, status_file, "scan-secrets-staged"
    )
    assert staged.returncode == 2, staged.stdout + staged.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", staged.stdout + staged.stderr)

    # Committing the canary must make both `scan-secrets` and CI's `lint-residual` fail.
    _commit_temp_git_repo(tmp_path, "canary")
    for target in ("scan-secrets", "lint-residual"):
        committed, rc = _run_make_secret_scan(tmp_path, shim, status_file, target)
        assert committed.returncode == 2, committed.stdout + committed.stderr
        assert rc == "1", target
        assert re.search(
            r"leaks found: 1(?:\D|$)", committed.stdout + committed.stderr
        ), target


def test_makefile_scan_secrets_staged_scans_binary_archives_and_edge_cases(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    _init_temp_git_repo(tmp_path)
    shutil.copy2(ROOT / ".betterleaks.toml", tmp_path / ".betterleaks.toml")
    git_env = _isolated_git_env(tmp_path)
    canary_tar = _tar(
        {"inside.txt": ("token = " + _synthetic_token() + "\n").encode()}, mode="w:gz"
    )
    clean_tar = _tar({"note.txt": b"clean\n"}, mode="w:gz")

    # Seed a tracked symlink and a clean archive so we can test typechange (T) and rename.
    (tmp_path / "sym").symlink_to("clean.txt")
    _stage_file(tmp_path, "clean.txt", "hello\n")
    _stage_file(tmp_path, "old.tar.gz", clean_tar)
    subprocess.run(
        ["git", "add", "sym"],
        cwd=tmp_path,
        env=git_env,
        check=True,
        capture_output=True,
    )
    _commit_temp_git_repo(tmp_path, "seed")
    shim, status_file = _write_betterleaks_shim(tmp_path, betterleaks_binary)

    # Clean staged archive in a nested path with spaces passes.
    _stage_file(tmp_path, "sub dir/clean archive.tar.gz", clean_tar)
    proc, rc = _run_make_secret_scan(tmp_path, shim, status_file, "scan-secrets-staged")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert rc == "0"

    # Nested path with spaces holding a canary fails with exit 1.
    _stage_file(tmp_path, "sub dir/canary archive.tar.gz", canary_tar)
    proc, rc = _run_make_secret_scan(tmp_path, shim, status_file, "scan-secrets-staged")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", proc.stdout + proc.stderr)
    subprocess.run(
        ["git", "reset", "HEAD", "--", "sub dir"],
        cwd=tmp_path,
        env=git_env,
        check=True,
        capture_output=True,
    )
    shutil.rmtree(tmp_path / "sub dir")

    # Typechange (T): replacing a tracked symlink with a binary archive holding a canary fails.
    (tmp_path / "sym").unlink()
    _stage_file(tmp_path, "sym", canary_tar)
    proc, rc = _run_make_secret_scan(tmp_path, shim, status_file, "scan-secrets-staged")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", proc.stdout + proc.stderr)
    subprocess.run(
        ["git", "checkout", "HEAD", "--", "sym"],
        cwd=tmp_path,
        env=git_env,
        check=True,
        capture_output=True,
    )

    # Renamed + modified binary archive holding a canary fails.
    subprocess.run(
        ["git", "mv", "old.tar.gz", "renamed.tar.gz"],
        cwd=tmp_path,
        env=git_env,
        check=True,
        capture_output=True,
    )
    _stage_file(tmp_path, "renamed.tar.gz", canary_tar)
    proc, rc = _run_make_secret_scan(tmp_path, shim, status_file, "scan-secrets-staged")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", proc.stdout + proc.stderr)
    subprocess.run(
        ["git", "reset", "--hard", "HEAD"],
        cwd=tmp_path,
        env=git_env,
        check=True,
        capture_output=True,
    )

    # Leading-tab filename shadowed by a committed clean archive is not stripped by IFS.
    _stage_file(tmp_path, "\told.tar.gz", canary_tar)
    proc, rc = _run_make_secret_scan(tmp_path, shim, status_file, "scan-secrets-staged")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", proc.stdout + proc.stderr)


def test_makefile_scan_secrets_on_shallow_clone(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    origin = tmp_path / "origin"
    origin.mkdir()
    _init_temp_git_repo(origin)
    for idx in range(3):
        _stage_file(origin, f"f{idx}.txt", f"clean {idx}\n")
        _commit_temp_git_repo(origin, f"clean {idx}")

    shallow = tmp_path / "shallow"
    subprocess.run(
        ["git", "clone", "--depth", "2", f"file://{origin}", str(shallow)],
        cwd=tmp_path,
        env=_isolated_git_env(tmp_path),
        check=True,
        capture_output=True,
    )
    shutil.copy2(ROOT / ".betterleaks.toml", shallow / ".betterleaks.toml")
    shim, status_file = _write_betterleaks_shim(tmp_path, betterleaks_binary)

    clean, rc = _run_make_secret_scan(shallow, shim, status_file, "scan-secrets")
    assert clean.returncode == 0, clean.stdout + clean.stderr
    assert rc == "0"

    _stage_file(shallow, "tip-canary.txt", "token = " + _synthetic_token() + "\n")
    _commit_temp_git_repo(shallow, "tip canary")
    leaked, rc = _run_make_secret_scan(shallow, shim, status_file, "scan-secrets")
    assert leaked.returncode == 2, leaked.stdout + leaked.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", leaked.stdout + leaked.stderr)


def test_makefile_scan_secrets_catches_added_then_removed_secret_in_pr_merge_commit(
    tmp_path: Path, betterleaks_binary: str
) -> None:
    """A full-history checkout of a PR merge commit catches secrets removed in later commits."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _init_temp_git_repo(repo)
    git_env = _isolated_git_env(repo)
    shutil.copy2(ROOT / ".betterleaks.toml", repo / ".betterleaks.toml")
    _stage_file(repo, "base.txt", "base\n")
    _commit_temp_git_repo(repo, "base")

    subprocess.run(
        ["git", "switch", "-q", "-c", "pr"],
        cwd=repo,
        env=git_env,
        check=True,
        capture_output=True,
    )
    _stage_file(repo, "ephemeral.txt", "token = " + _synthetic_token() + "\n")
    _commit_temp_git_repo(repo, "add canary")
    (repo / "ephemeral.txt").unlink()
    subprocess.run(
        ["git", "add", "-u", "ephemeral.txt"],
        cwd=repo,
        env=git_env,
        check=True,
        capture_output=True,
    )
    _commit_temp_git_repo(repo, "remove canary")

    # Simulate GitHub's pull_request synthetic merge commit (HEAD^1 = base, HEAD^2 = pr).
    subprocess.run(
        ["git", "switch", "-q", "-"],
        cwd=repo,
        env=git_env,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "git",
            *_TEMP_GIT_COMMIT_CONFIG,
            "merge",
            "-q",
            "--no-ff",
            "-m",
            "Merge pr into main",
            "pr",
        ],
        cwd=repo,
        env=git_env,
        check=True,
        capture_output=True,
    )

    shim, status_file = _write_betterleaks_shim(tmp_path, betterleaks_binary)
    proc, rc = _run_make_secret_scan(repo, shim, status_file, "scan-secrets")
    assert proc.returncode == 2, proc.stdout + proc.stderr
    assert rc == "1"
    assert re.search(r"leaks found: 1(?:\D|$)", proc.stdout + proc.stderr)


def _bare_version(version: str) -> str:
    """Drop the `v` tag prefix, which mise accepts in mise.toml but may not lock."""
    return re.sub(r"^v(?=\d)", "", version)


def _assert_mise_tool_locked(tool_name: str, root: Path = ROOT) -> dict[str, Any]:
    mise_tools = tomllib.loads((root / "mise.toml").read_text(encoding="utf-8"))
    version = mise_tools["tools"].get(tool_name)
    assert isinstance(version, str) and bool(version.strip()), tool_name
    mise_lock = tomllib.loads((root / "mise.lock").read_text(encoding="utf-8"))
    entries = mise_lock["tools"][tool_name]
    assert isinstance(entries, list) and len(entries) == 1
    entry = entries[0]
    assert isinstance(entry, dict)
    assert _bare_version(entry["version"]) == _bare_version(version), tool_name
    # mise resolves a locked tool by the exact pin string, `v` prefix included.
    assert version in entry["specifiers"], tool_name
    return entry


def _write_mise_pin(
    root: Path, tool_name: str, pinned: str, locked: str, specifier: str
) -> None:
    (root / "mise.toml").write_text(
        f'[tools]\n"{tool_name}" = "{pinned}"\n', encoding="utf-8"
    )
    (root / "mise.lock").write_text(
        f'[[tools."{tool_name}"]]\nversion = "{locked}"\n'
        f'specifiers = ["{specifier}"]\n',
        encoding="utf-8",
    )


@pytest.mark.parametrize("tool_name", ["betterleaks", "github:temporalio/cli"])
@pytest.mark.parametrize(
    ("pinned", "locked"),
    [
        ("1.10.2", "1.10.2"),
        ("v1.10.2", "1.10.2"),
        ("1.10.2", "v1.10.2"),
        ("v1.10.2", "v1.10.2"),
    ],
)
def test_mise_lock_check_accepts_equivalent_version_prefixes(
    tmp_path: Path, tool_name: str, pinned: str, locked: str
) -> None:
    _write_mise_pin(tmp_path, tool_name, pinned, locked, specifier=pinned)
    assert _assert_mise_tool_locked(tool_name, tmp_path)["version"] == locked


@pytest.mark.parametrize(
    ("pinned", "locked", "specifier"),
    [
        ("1.10.2", "1.9.1", "1.10.2"),
        ("v1.10.2", "1.9.1", "v1.10.2"),
        ("v1.10.2", "1.10.20", "v1.10.2"),
        ("vv1.10.2", "1.10.2", "vv1.10.2"),
        ("version-1.10.2", "1.10.2", "version-1.10.2"),
        ("1.10.2", "1.10.2", "v1.10.2"),
        ("v1.10.2", "1.10.2", "1.10.2"),
    ],
)
def test_mise_lock_check_rejects_unlocked_pins(
    tmp_path: Path, pinned: str, locked: str, specifier: str
) -> None:
    _write_mise_pin(tmp_path, "github:temporalio/cli", pinned, locked, specifier)
    with pytest.raises(AssertionError, match="github:temporalio/cli"):
        _assert_mise_tool_locked("github:temporalio/cli", tmp_path)


def _mise_extract_version(rules: list[dict[str, Any]], tool_name: str) -> str | None:
    """Return the last extractVersion that Renovate applies to a mise tool.

    A rule without a name matcher applies to every tool. Rules that select by
    `matchPackageNames` alone are not modelled.
    """
    patterns = [
        rule["extractVersion"]
        for rule in rules
        if "extractVersion" in rule
        and "mise" in rule.get("matchManagers", ["mise"])
        and "github-releases" in rule.get("matchDatasources", ["github-releases"])
        and any(
            re.search(name[1:-1], tool_name)
            if name.startswith("/")
            else fnmatch.fnmatchcase(tool_name, name)
            for name in rule.get(
                "matchDepNames", [] if "matchPackageNames" in rule else ["*"]
            )
        )
    ]
    return patterns[-1] if patterns else None


def test_renovate_writes_bare_versions_for_mise_github_release_tools() -> None:
    rules = json.loads((ROOT / "renovate.json").read_text(encoding="utf-8"))[
        "packageRules"
    ]
    mise_tools = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))
    github_tools = [name for name in mise_tools["tools"] if name.startswith("github:")]
    assert github_tools
    for tool_name in ("betterleaks", *github_tools):
        pattern = _mise_extract_version(rules, tool_name)
        assert pattern is not None, tool_name
        extract = re.compile(pattern.replace("(?<", "(?P<"))
        for tag, expected in (
            ("v1.10.2", "1.10.2"),
            ("18.7.0", "18.7.0"),
            ("v2.0.0-rc.1", "2.0.0-rc.1"),
        ):
            match = extract.search(tag)
            assert match is not None, (tool_name, tag)
            assert match.group("version") == expected, tool_name
    assert _mise_extract_version(rules, "jq") is None


@pytest.mark.parametrize(
    ("selector", "applies"),
    [
        ({}, True),
        ({"matchDepNames": ["*"]}, True),
        ({"matchDepNames": ["/^github:/"]}, True),
        ({"matchDepNames": ["jq"]}, False),
        ({"matchManagers": ["asdf"]}, False),
    ],
)
def test_mise_extract_version_uses_the_last_matching_rule(
    selector: dict[str, Any], applies: bool
) -> None:
    rules = [
        {"matchDepNames": ["github:temporalio/cli"], "extractVersion": "first"},
        {**selector, "extractVersion": "last"},
    ]
    expected = "last" if applies else "first"
    assert _mise_extract_version(rules, "github:temporalio/cli") == expected


def test_postgresql_test_binaries_are_locked_and_capped_below_major_19() -> None:
    entry = _assert_mise_tool_locked("github:theseus-rs/postgresql-binaries")
    assert str(entry["version"]).split(".")[0] == "18"

    rules = json.loads((ROOT / "renovate.json").read_text(encoding="utf-8"))[
        "packageRules"
    ]
    matching = [
        rule
        for rule in rules
        if "theseus-rs/postgresql-binaries" in rule.get("matchPackageNames", [])
    ]
    assert matching, "renovate.json has no rule for theseus-rs/postgresql-binaries"
    assert all(rule.get("allowedVersions") == "<19" for rule in matching)


def test_dev_temporal_makefile_target_binds_loopback() -> None:
    _assert_mise_tool_locked("github:temporalio/cli")
    dev_temporal = subprocess.run(
        ["make", "-n", "dev-temporal"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "temporal server start-dev" in dev_temporal
    assert "--ip 127.0.0.1" in dev_temporal
    assert "--port 7233" in dev_temporal
    assert "--ui-port 8233" in dev_temporal
    assert "--db-filename .cache/temporal/dev.db" in dev_temporal
    assert "0.0.0.0" not in dev_temporal


def test_scanner_policy_preserves_complementary_enforcement() -> None:
    assert (ROOT / ".betterleaks.toml").is_file()
    assert not (ROOT / ".gitleaks.toml").exists()
    assert not (ROOT / ".secrets.baseline").exists()
    betterleaks = tomllib.loads((ROOT / ".betterleaks.toml").read_text())
    assert "betterleaksMinVersion" not in betterleaks
    assert "allowlists" not in betterleaks
    assert "filter" not in betterleaks
    min_version = tuple(int(part) for part in betterleaks["minVersion"].split("."))
    assert min_version >= (2, 0, 2)
    assert betterleaks["extend"]["useDefault"] is True
    assert not betterleaks["extend"].get("disabledRules")
    prefilter_match = re.fullmatch(
        r'\s*"git\.sha"\s+in\s+attributes\s+&&\s+attributes\["git\.sha"\]\s+in\s+(\[.*?\])\s*',
        betterleaks["prefilter"],
        re.DOTALL,
    )
    assert prefilter_match is not None, betterleaks["prefilter"]
    commits = tomllib.loads(f"commits = {prefilter_match.group(1)}")["commits"]
    assert all(isinstance(c, str) and re.fullmatch(r"[0-9a-f]{40}", c) for c in commits)
    assert sorted(commits) == sorted(
        {
            "8990d700b7310bd9fd5666b846ee2ca2eeafee88",
            "587339a494b92ad2bcb4240a88013c533144c8a5",
            "611d282f947d493ea8f908c27367a9046dabcd2b",
            "589c09e5db866f1b40806ce78c6efc2068063325",
            "482b5eaa0479370fa5729ea8eafdd071a5cde7c4",
            "0a7921b688c74d943c8b0c4ae0f89f49fdbc8fb0",
            "b0b93e47eb1f903a8cbb3c7adc619c34de4c326f",
            "4e123f0c03d86dbee8a1e9aa3d563c1c37994eed",
            "44c90d6ba327d5ee751a1b4523cbaadd39b7f250",
        }
    )

    _assert_mise_tool_locked("betterleaks")
    mise_tools = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
    assert "gitleaks" not in mise_tools

    kube_linter = yaml.safe_load((ROOT / ".kube-linter.yaml").read_text())["checks"]
    assert kube_linter["addAllBuiltIn"] is True
    excluded = set(kube_linter.get("exclude") or ())
    assert {
        "no-readiness-probe",
        "no-liveness-probe",
        "run-as-non-root",
        "no-read-only-root-fs",
        "privilege-escalation-container",
        "privileged-container",
    }.isdisjoint(excluded)
    assert not (ROOT / ".kube-linter-operator.yaml").exists()
    for template in (ROOT / "charts").glob("*/templates/*"):
        if template.is_file():
            assert "ignore-check.kube-linter.io/all" not in template.read_text(), (
                template
            )

    trivy = yaml.safe_load((ROOT / "trivy.yaml").read_text())
    assert set(trivy["scan"]["scanners"]) == {"vuln", "misconfig", "secret"}
    assert set(trivy["severity"]) == {"HIGH", "CRITICAL"}
    assert trivy["vulnerability"]["ignore-unfixed"] is True
    assert set(trivy["pkg-types"]) == {"os", "library"}
    assert trivy["exit-code"] == 1
    assert "cache-dir" not in trivy
    assert trivy["cache"]["dir"] == ".cache/trivy"
    assert "db" not in trivy
    assert _makefile_var("TRIVY_REPO_SKIP_DIRS").split(",") == [
        ".cache",
        ".claude",
        ".mise",
        ".nx",
        ".venv",
        "hack",
        "node_modules",
        "apps/ui/node_modules",
        "apps/ui/.cache",
        "apps/ui/.next",
        ".git",
    ]

    checkov = yaml.safe_load((ROOT / ".checkov.yaml").read_text())
    assert "skip-path" not in checkov
    assert set(checkov["skip-check"]) == {
        "CKV_K8S_14",
        "CKV_K8S_21",
        "CKV_K8S_35",
        "CKV_K8S_43",
    }


def test_ui_workspace_and_ignore_files_enforce_relocated_paths() -> None:
    pnpm_ws = yaml.safe_load((ROOT / "pnpm-workspace.yaml").read_text())
    assert pnpm_ws["packages"] == ["apps/ui", "tools/contracts-codegen"]
    assert pnpm_ws["strictDepBuilds"] is True
    assert pnpm_ws["minimumReleaseAge"] == 2880
    assert pnpm_ws["allowBuilds"] == {"nx": False, "msw": False}
    assert not (ROOT / "apps/ui/pnpm-workspace.yaml").exists()
    assert not (ROOT / "apps/ui/pnpm-lock.yaml").exists()
    assert (ROOT / "pnpm-lock.yaml").is_file()

    root_pkg = json.loads((ROOT / "package.json").read_text())
    assert "nx" in root_pkg["devDependencies"]
    assert "nx-mcp" not in root_pkg["devDependencies"]
    ui_pkg = json.loads((ROOT / "apps/ui/package.json").read_text())
    assert "nx" not in ui_pkg.get("devDependencies", {})
    assert "nx-mcp" not in ui_pkg.get("devDependencies", {})

    gitignore_lines = {
        line.strip()
        for line in (ROOT / ".gitignore").read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert {
        "hack/",
        ".claude/",
        ".mcp.json",
        ".nx/",
        "apps/ui/.next/",
        "apps/ui/next-env.d.ts",
        "apps/ui/tsconfig.tsbuildinfo",
    } <= gitignore_lines
    assert not any(line.startswith("frontend/") for line in gitignore_lines)

    dockerignore_lines = {
        line.strip()
        for line in (ROOT / ".dockerignore").read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert {
        ".claude",
        ".mcp.json",
        ".nx/",
        "hack",
        # The browser mocks are for development, so no image serves their worker.
        "apps/ui/public/mockServiceWorker.js",
    } <= dockerignore_lines
    assert not any(line.startswith("frontend/") for line in dockerignore_lines)

    env_example = (ROOT / ".env.example").read_text()
    assert (
        'GITHUB_CONFIG_PATH="charts/platform/files/litellm_config.yaml"' in env_example
    )
    assert 'GITHUB_CONFIG_PATH="unified_api/litellm_config.yaml"' not in env_example


@pytest.mark.parametrize(
    "violation", ["no-liveness-probe", "no-readiness-probe", "run-as-non-root"]
)
def test_kube_linter_real_default_and_probe_positive_controls(
    tmp_path: Path, kube_linter_binary: str, violation: str
) -> None:
    container: dict[str, Any] = {
        "name": "app",
        "image": "busybox:1.37.0",
        "command": ["sleep", "3600"],
        "resources": {
            "requests": {"cpu": "10m", "memory": "16Mi"},
            "limits": {"cpu": "100m", "memory": "32Mi"},
        },
        "securityContext": {
            "runAsUser": 1000,
            "runAsNonRoot": True,
            "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True,
            "capabilities": {"drop": ["ALL"]},
        },
        "livenessProbe": {"exec": {"command": ["/bin/true"]}},
        "readinessProbe": {"exec": {"command": ["/bin/true"]}},
    }
    document = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "security-control", "namespace": "fixture"},
        "spec": {"containers": [container]},
    }
    path = tmp_path / "pod.yaml"
    path.write_text(yaml.safe_dump(document))
    command = [
        kube_linter_binary,
        "lint",
        "--config",
        str(ROOT / ".kube-linter.yaml"),
        "--format",
        "json",
        str(path),
    ]
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    if violation == "no-liveness-probe":
        container.pop("livenessProbe")
    elif violation == "no-readiness-probe":
        container.pop("readinessProbe")
    else:
        container["securityContext"].update(runAsUser=0, runAsNonRoot=False)
    path.write_text(yaml.safe_dump(document))
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert violation in result.stdout + result.stderr
    assert "security-control" in result.stdout + result.stderr


def test_kube_linter_scans_enabled_kind_workload_not_only_defaults(
    tmp_path: Path, kube_linter_binary: str
) -> None:
    helm = _tool_binary("helm")
    path = tmp_path / "kind.yaml"
    rendered = subprocess.run(
        [
            helm,
            "template",
            "platform",
            str(ROOT / "charts/platform"),
            "--namespace",
            "platform",
            "-f",
            str(ROOT / "charts/platform/values-kind.yaml"),
            "-f",
            str(ROOT / "charts/platform" / PLATFORM_RECIPIENTS),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    path.write_text(rendered.stdout)
    command = [
        kube_linter_binary,
        "lint",
        "--config",
        str(ROOT / ".kube-linter.yaml"),
        str(path),
    ]
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr
    documents = [
        document for document in yaml.safe_load_all(path.read_text()) if document
    ]
    temporal = [
        document
        for document in documents
        if document.get("kind") == "Deployment"
        and any(
            container["name"] == "temporal-dev"
            for container in document["spec"]["template"]["spec"]["containers"]
        )
    ]
    assert len(temporal) == 1
    temporal[0]["spec"]["template"]["spec"]["containers"][0].pop("livenessProbe")
    path.write_text(yaml.safe_dump_all(documents))
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "no-liveness-probe" in result.stdout + result.stderr
    assert temporal[0]["metadata"]["name"] in result.stdout + result.stderr


def _trivy_scan(
    directory: Path, *helm_values: str
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    executable = _tool_binary("trivy")
    assert not (ROOT / ".trivyignore.yaml").exists()
    command = [
        executable,
        "fs",
        "--skip-check-update",
        "--offline-scan",
        "--skip-version-check",
        "--disable-telemetry",
        "--timeout",
        "30s",
        "--config",
        str(ROOT / "trivy.yaml"),
        "--scanners",
        "misconfig,secret",
        "--cache-dir",
        str(ROOT / ".cache/trivy"),
        "--include-non-failures",
        "--format",
        "json",
    ]
    result = subprocess.run(
        [
            *command,
            *(arg for path in helm_values for arg in ("--helm-values", path)),
            ".",
        ],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode in {0, 1}, result.stdout + result.stderr
    assert result.stdout.strip().startswith("{"), result.stdout + result.stderr
    assert "failed to parse" not in result.stderr.lower(), result.stderr
    return result, json.loads(result.stdout)


def _trivy_failures(report: dict[str, Any]) -> set[tuple[str, str]]:
    return {
        (item["Target"], finding["ID"])
        for item in report.get("Results", [])
        for finding in (item.get("Misconfigurations") or ())
        if finding["Status"] == "FAIL"
    }


PLATFORM_RECIPIENTS = "ci/test-recipient-values.yaml"
POLICY_TEST_IMAGES = "charts/image-policy/ci/test-images-values.yaml"
CHECKOV_PLATFORM_VARS = ("--var-file", f"charts/platform/{PLATFORM_RECIPIENTS}")


def _copy_chart(directory: Path, name: str) -> Path:
    destination = directory / "charts" / name
    shutil.copytree(ROOT / "charts" / name, destination)
    return destination


def test_trivy_real_iac_misconfiguration_positive_control(tmp_path: Path) -> None:
    clean = tmp_path / "clean" / "Dockerfile"
    clean.parent.mkdir()
    clean.write_text("FROM alpine:3.20.0\nUSER 1000\nHEALTHCHECK CMD /bin/true\n")
    violating = tmp_path / "violating" / "Dockerfile"
    violating.parent.mkdir()
    violating.write_text("FROM alpine:3.20.0\nHEALTHCHECK CMD /bin/true\n")
    result, report = _trivy_scan(tmp_path)
    assert result.returncode == 1, result.stdout + result.stderr
    assert any(
        item["Target"] == "clean/Dockerfile" and item["MisconfSummary"]["Successes"] > 0
        for item in report["Results"]
    )
    assert _trivy_failures(report) == {("violating/Dockerfile", "DS-0002")}


@pytest.mark.parametrize("case", ["clean", "remove_ignore", "broaden_resources"])
def test_trivy_substrate_inline_exception_does_not_hide_adjacent_rule(
    tmp_path: Path, case: str
) -> None:
    chart = _copy_chart(tmp_path, "agent-substrate")
    target = "charts/agent-substrate/templates/rbac.yaml"
    rbac = chart / "templates/rbac.yaml"
    original = rbac.read_text()
    assert original.count("# trivy:ignore:KSV-0056") == 1
    rule = '  resources: ["pods"]\n  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]'
    assert original.count(rule) == 1
    if case == "remove_ignore":
        rbac.write_text(original.replace("# trivy:ignore:KSV-0056\n", ""))
    elif case == "broaden_resources":
        rbac.write_text(
            original.replace(rule, rule.replace('["pods"]', '["pods", "services"]'))
        )
    result, report = _trivy_scan(tmp_path)
    if case == "clean":
        assert result.returncode == 0, result.stdout + result.stderr
        assert any(
            item["Target"] == target and item["MisconfSummary"]["Successes"] > 0
            for item in report["Results"]
        )
    else:
        assert result.returncode == 1, result.stdout + result.stderr
        assert _trivy_failures(report) == {(target, "KSV-0056")}


def test_trivy_platform_workloads_scanned(tmp_path: Path) -> None:
    chart = _copy_chart(tmp_path, "platform")
    target = "charts/platform/templates/frontend.yaml"
    frontend = chart / "templates/frontend.yaml"
    original = frontend.read_text()
    frontend.write_text(
        original.replace(
            "allowPrivilegeEscalation: false",
            "allowPrivilegeEscalation: false\n            privileged: true",
        )
    )
    result, report = _trivy_scan(tmp_path, f"charts/platform/{PLATFORM_RECIPIENTS}")
    assert result.returncode == 1, result.stdout + result.stderr
    assert any(
        item["Target"] == target and item["MisconfSummary"]["Successes"] > 0
        for item in report["Results"]
    )
    assert _trivy_failures(report) == {(target, "KSV-0017")}


def test_scan_iac_substrate_pass_scans_substrate_templates_the_first_pass_skips(
    tmp_path: Path,
) -> None:
    _copy_chart(tmp_path, "platform")
    _copy_chart(tmp_path, "agent-substrate")
    _, first = _trivy_scan(tmp_path, f"charts/platform/{PLATFORM_RECIPIENTS}")
    substrate_templates = "charts/agent-substrate/templates/"
    assert not any(
        item["Target"].startswith(substrate_templates) for item in first["Results"]
    )
    separate = tmp_path / "substrate-only"
    separate.mkdir()
    _copy_chart(separate, "agent-substrate")
    _, second = _trivy_scan(separate)
    assert any(
        item["Target"].startswith(substrate_templates)
        and item["MisconfSummary"]["Successes"] > 0
        for item in second["Results"]
    )


def test_scan_iac_gives_trivy_the_recipient_and_scans_substrate_separately() -> None:
    lines = [
        line.strip()
        for line in (ROOT / "Makefile").read_text().splitlines()
        if "trivy fs" in line and "--scanners misconfig,secret" in line
    ]
    assert len(lines) == 4
    assert any(
        f"--helm-values charts/platform/{PLATFORM_RECIPIENTS}" in line for line in lines
    )
    assert any(
        line.endswith("charts/agent-substrate") and "--helm-values" not in line
        for line in lines
    )
    assert any(
        line.endswith("charts/postgres-operator-rbac") and "--helm-values" not in line
        for line in lines
    )
    assert any(
        line.endswith(f"--helm-values {POLICY_TEST_IMAGES} charts/image-policy")
        for line in lines
    )
    (whole_repository,) = [line for line in lines if line.endswith(" .")]
    assert "--skip-dirs $(TRIVY_REPO_SKIP_DIRS) " in whole_repository


def test_every_recipe_gives_the_policy_chart_its_test_list() -> None:
    lines = [
        line
        for line in (ROOT / "Makefile").read_text().splitlines()
        if re.search(
            r"(helm (lint|template image-policy)|-d|trivy .*) charts/image-policy\b",
            line,
        )
    ]
    assert len(lines) == 10
    assert [
        line
        for line in lines
        if "$(POLICY_CI)" not in line and POLICY_TEST_IMAGES not in line
    ] == []


@pytest.mark.parametrize(
    "target",
    ["lint-helm", "lint-kubernetes", "check-schema", "lint-checkov", "scan-iac"],
)
def test_every_chart_directory_is_named_by_each_lint_and_scan_recipe(
    target: str,
) -> None:
    """A chart that a recipe leaves out is never linted, validated or scanned."""
    charts = sorted(path.parent.name for path in (ROOT / "charts").glob("*/Chart.yaml"))
    assert "image-policy" in charts
    named = {
        PurePosixPath(token).parts[1]
        for command in _make_commands(target)
        for token in command
        if token.startswith("charts/")
    }
    assert named == set(charts), (target, sorted(set(charts) - named))


def _makefile_var(name: str) -> str:
    match = re.search(
        rf"^{re.escape(name)}\s*[:?]?=\s*(\S+)\s*$",
        (ROOT / "Makefile").read_text(),
        re.MULTILINE,
    )
    assert match is not None, name
    return match.group(1)


def _run_checkov(
    directory: Path, framework: str, *extra_args: str, quiet: bool = True
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, Any]]]:
    proxy_vars = {
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
    }
    env = {k: v for k, v in os.environ.items() if k not in proxy_vars}
    result = subprocess.run(
        [
            "mise",
            "exec",
            "--",
            "uvx",
            f"checkov@{_makefile_var('CHECKOV_VERSION')}",
            "--framework",
            framework,
            "--config-file",
            ".checkov.yaml",
            *(("--quiet",) if quiet else ()),
            "--compact",
            "-o",
            "json",
            *extra_args,
        ],
        cwd=directory,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.stdout.strip(), result.stderr
    payload = json.loads(result.stdout)
    reports = payload if isinstance(payload, list) else [payload]
    return result, reports


def _prepare_checkov_workspace(tmp_path: Path, charts: tuple[str, ...]) -> None:
    shutil.copy2(ROOT / ".checkov.yaml", tmp_path / ".checkov.yaml")
    for chart in charts:
        _copy_chart(tmp_path, chart)


@pytest.mark.parametrize(
    ("chart", "args"),
    [
        pytest.param(
            "platform",
            ("-d", "charts/platform", *CHECKOV_PLATFORM_VARS),
            id="platform-default",
        ),
        pytest.param(
            "agent-substrate", ("-d", "charts/agent-substrate"), id="substrate"
        ),
        pytest.param(
            "postgres-operator-rbac",
            ("-d", "charts/postgres-operator-rbac"),
            id="postgres-operator-rbac",
        ),
        pytest.param(
            "platform",
            (
                "-d",
                "charts/platform",
                "--var-file",
                "charts/platform/values-kind.yaml",
                *CHECKOV_PLATFORM_VARS,
            ),
            id="platform-kind",
        ),
    ],
)
def test_checkov_helm_charts_pass_cleanly(
    tmp_path: Path, chart: str, args: tuple[str, ...]
) -> None:
    _prepare_checkov_workspace(tmp_path, (chart,))
    result, reports = _run_checkov(tmp_path, "helm", *args)
    assert result.returncode == 0, result.stdout + result.stderr
    passed = sum(report["summary"]["passed"] for report in reports)
    failed = sum(report["summary"]["failed"] for report in reports)
    parsing_errors = sum(report["summary"]["parsing_errors"] for report in reports)
    assert passed > 0
    assert failed == 0
    assert parsing_errors == 0
    # A silently failed render would pass with nothing scanned, so the scan must name this chart's resources.
    _, verbose = _run_checkov(tmp_path, "helm", *args, quiet=False)
    scanned = {
        check["resource"]
        for report in verbose
        for check in report.get("results", {}).get("passed_checks", ())
    }
    if chart == "platform":
        assert any(
            resource.startswith("Deployment.") and resource.endswith("-unified-api")
            for resource in scanned
        )
        assert any(
            resource.startswith("Job.") and "rustfs-bucket-init" in resource
            for resource in scanned
        )
    elif chart == "postgres-operator-rbac":
        assert "Role.platform.platform-postgres-operator" in scanned, scanned
        assert "ClusterRole.default.platform-postgres-operator-cluster" in scanned, (
            scanned
        )
    else:
        assert any(
            resource.startswith("Deployment.") and resource.endswith("-ateapi")
            for resource in scanned
        )


# Only a render turns it into YAML: Trivy also scans a template that is plain YAML.
PRIVILEGED_DEPLOYMENT = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
spec:
  selector: {matchLabels: {app: planted}}
  template:
    metadata: {labels: {app: planted}}
    spec:
      containers:
        - name: planted
          image: registry.example.com/planted:1
          securityContext: {privileged: true}
"""


@pytest.mark.parametrize("scanner", ["checkov", "trivy"])
def test_the_scanners_render_the_policy_chart_with_its_test_list(
    tmp_path: Path, scanner: str
) -> None:
    """Neither has a check for an admission policy, so a render that fails looks like a pass.

    A planted workload shows that the chart renders, and that it needs the test list for that.
    """
    _prepare_checkov_workspace(tmp_path, ("image-policy",))
    planted = tmp_path / "charts/image-policy/templates/planted.yaml"
    planted.write_text(PRIVILEGED_DEPLOYMENT)

    def failures(*values: str) -> set[str]:
        if scanner == "trivy":
            return {
                check for _, check in _trivy_failures(_trivy_scan(tmp_path, *values)[1])
            }
        options = [word for path in values for word in ("--var-file", path)]
        _, reports = _run_checkov(
            tmp_path, "helm", "-d", "charts/image-policy", *options
        )
        return {
            check["check_id"]
            for report in reports
            for check in report.get("results", {}).get("failed_checks", ())
        }

    privileged = {"checkov": "CKV_K8S_16", "trivy": "KSV-0017"}[scanner]
    assert privileged in failures(POLICY_TEST_IMAGES)
    assert failures() == set()
    planted.unlink()
    assert failures(POLICY_TEST_IMAGES) == set()


def test_checkov_helm_violation_positive_control(tmp_path: Path) -> None:
    _prepare_checkov_workspace(tmp_path, ("platform",))
    frontend_tpl = tmp_path / "charts/platform/templates/frontend.yaml"
    original = frontend_tpl.read_text()
    assert "runAsUser: 65532" in original
    frontend_tpl.write_text(original.replace("runAsUser: 65532", "runAsUser: 1000", 1))
    violating_result, violating_reports = _run_checkov(
        tmp_path, "helm", "-d", "charts/platform", *CHECKOV_PLATFORM_VARS
    )
    assert violating_result.returncode != 0, (
        violating_result.stdout + violating_result.stderr
    )
    failed_check_ids = {
        check["check_id"]
        for report in violating_reports
        for check in report.get("results", {}).get("failed_checks", ())
    }
    assert "CKV_K8S_40" in failed_check_ids


def _workflow_files() -> list[Path]:
    workflows_dir = ROOT / ".github/workflows"
    files = sorted([*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")])
    assert files
    return files


def _workflow_external_uses(doc: dict[str, Any]) -> list[tuple[str, str]]:
    refs: list[tuple[str, str]] = []
    for job_name, job in (doc.get("jobs") or {}).items():
        job_uses = job.get("uses")
        if job_uses and not str(job_uses).startswith("./"):
            refs.append((job_name, str(job_uses)))
        for step in job.get("steps") or ():
            step_uses = step.get("uses")
            if step_uses and not str(step_uses).startswith("./"):
                refs.append((job_name, str(step_uses)))
    return refs


def test_github_workflows_restrict_permissions() -> None:
    for wf_path in _workflow_files():
        doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        assert "permissions" in doc, f"Missing top-level permissions in {wf_path.name}"
        assert doc["permissions"] != "write-all", wf_path.name
        assert isinstance(doc["permissions"], dict), wf_path.name
        for job_name, job in (doc.get("jobs") or {}).items():
            if "permissions" in job:
                assert job["permissions"] != "write-all", f"{wf_path.name}:{job_name}"
                assert isinstance(job["permissions"], dict), (
                    f"{wf_path.name}:{job_name}"
                )


def test_github_workflows_lock_all_external_actions_in_actions_lock() -> None:
    actions_lock = yaml.safe_load(
        (ROOT / ".github/workflows/actions.lock").read_text(encoding="utf-8")
    )
    locked_workflows = actions_lock["workflows"]
    locked_deps = actions_lock["dependencies"]
    sha1_re = re.compile(r"^sha1-[0-9a-f]{40}$")
    for wf_path in _workflow_files():
        doc = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        wf_rel = f".github/workflows/{wf_path.name}"
        wf_locked_refs = set(locked_workflows.get(wf_rel, ()))
        for job_name, uses in _workflow_external_uses(doc):
            repo_path, _, ref = uses.partition("@")
            repo_root = "/".join(repo_path.split("/")[:2])
            lock_key = f"{repo_root}@{ref}"
            assert lock_key in wf_locked_refs, (
                f"Action {uses!r} ({lock_key}) missing from actions.lock for {wf_rel}:{job_name}"
            )
            dep = locked_deps[lock_key]
            assert dep.get("ref") == ref, f"Mismatched ref for {lock_key}: {dep}"
            assert sha1_re.fullmatch(str(dep.get("commit", ""))), (
                f"Action {lock_key} missing immutable 40-char SHA in actions.lock"
            )
            assert dep.get("owner_id") and dep.get("repo_id"), lock_key


def test_hook_installation_and_parallel_priority_tiers() -> None:
    config = tomllib.loads((ROOT / "prek.toml").read_text())
    assert set(config["default_install_hook_types"]) == {"pre-commit", "pre-push"}
    assert config["default_stages"] == ["pre-commit"]
    hooks = {hook["id"]: hook for repo in config["repos"] for hook in repo["hooks"]}
    assert hooks["trailing-whitespace"]["priority"] == 0
    assert hooks["end-of-file-fixer"]["priority"] == 0
    assert hooks["actions-lock"]["priority"] == 0
    assert hooks["actions-lock"]["entry"] == "make actions-lock"
    assert "check-helm-deps" not in hooks
    assert hooks["ruff"]["priority"] == 0
    assert hooks["ruff"]["entry"] == "mise exec -- ruff check --fix"
    assert hooks["ruff-format"]["priority"] == 1
    assert hooks["ruff-format"]["entry"] == "mise exec -- ruff format"
    assert hooks["biome"]["entry"] == (
        "mise exec -- biome check --config-path apps/ui/biome.json apps/ui/src"
        " apps/ui/scripts tools/contracts-codegen/generate.mjs"
    )
    assert hooks["biome"]["priority"] == 1
    assert hooks["actionlint"]["entry"] == "mise exec -- actionlint"
    assert hooks["hadolint"]["entry"] == "mise exec -- hadolint"
    assert hooks["typecheck"]["entry"] == "make typecheck"
    assert hooks["typecheck"]["types"] == ["python"]
    assert hooks["typecheck"].get("always_run") is not True
    assert hooks["betterleaks"]["entry"] == "make scan-secrets-staged"
    assert hooks["pytest"]["entry"] == "make pytest-unit-affected"
    assert hooks["pytest"]["stages"] == ["pre-push", "manual"]
    assert hooks["pytest"]["always_run"] is True
    for name in ("trivy-fs", "trivy-ci-parity"):
        assert hooks[name]["stages"] == ["pre-push", "manual"]
        assert hooks[name]["always_run"] is True
        assert "files" not in hooks[name]
    for name in (
        "betterleaks",
        "detect-private-key",
        "check-added-large-files",
        "check-merge-conflict",
        "check-yaml",
        "check-json",
        "check-toml",
        "actionlint",
        "hadolint",
        "actions-lock",
        "checkov",
        "kube-linter",
        "helm-lint",
        "kubeconform",
    ):
        assert "stages" not in hooks[name], f"{name} must stay on pre-commit"
    for name in [
        "betterleaks",
        "checkov",
        "kube-linter",
        "helm-lint",
        "kubeconform",
        "trivy-fs",
        "pytest",
    ]:
        assert hooks[name]["pass_filenames"] is False, name
        assert hooks[name]["priority"] == 1, name
        assert hooks[name]["entry"].startswith("make "), name


def test_nx_workspace_biome_and_project_graph_descriptors() -> None:
    mise_cfg = tomllib.loads((ROOT / "mise.toml").read_text())
    assert mise_cfg["env"]["NX_NO_CLOUD"] == "true"
    assert mise_cfg["env"]["NX_DAEMON"] == "false"
    assert (
        mise_cfg["env"]["NX_CACHE_DIRECTORY"]
        == "{% if env.CI | default(value='false') == 'true' %}{{ config_root }}/.cache/nx{% endif %}"
    )

    nx_cfg = json.loads((ROOT / "nx.json").read_text())
    assert "cacheDirectory" not in nx_cfg
    assert set(nx_cfg["targetDefaults"]) >= {"lint", "typecheck", "test", "build"}
    for target in ("lint", "typecheck", "test", "build"):
        assert nx_cfg["targetDefaults"][target]["cache"] is True
    assert "^default" in nx_cfg["targetDefaults"]["typecheck"]["inputs"]
    assert "^default" in nx_cfg["targetDefaults"]["test"]["inputs"]
    python_ws = nx_cfg["namedInputs"]["pythonWorkspace"]
    assert "{workspaceRoot}/libs/db/**/*" not in python_ws
    assert "!{workspaceRoot}/libs/db/**/*.md" not in python_ws
    assert python_ws.index("!{workspaceRoot}/libs/contracts/**/*.md") > python_ws.index(
        "{workspaceRoot}/libs/contracts/**/*"
    )

    default_test_inputs = nx_cfg["targetDefaults"]["test"]["inputs"]
    contracts_proj = json.loads((ROOT / "libs/contracts/project.json").read_text())
    contracts_test_inputs = contracts_proj["targets"]["test"]["inputs"]
    assert contracts_test_inputs[: len(default_test_inputs)] == default_test_inputs
    assert "{projectRoot}/README.md" in contracts_test_inputs
    assert contracts_test_inputs.index(
        "{projectRoot}/README.md"
    ) > contracts_test_inputs.index("pythonWorkspace")

    core_proj = json.loads((ROOT / "apps/core/project.json").read_text())
    core_test_inputs = core_proj["targets"]["test"]["inputs"]
    assert core_test_inputs[: len(default_test_inputs)] == default_test_inputs
    assert (
        "{workspaceRoot}/charts/platform/files/litellm_config.yaml" in core_test_inputs
    )

    nxignore = {
        line.strip()
        for line in (ROOT / ".nxignore").read_text().splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert {
        "hack/",
        ".claude/",
        ".mcp.json",
        ".cache/",
        ".venv/",
    } <= nxignore
    assert "graphify-out/" not in nxignore
    assert "charts/*/charts/" not in nxignore
    assert ".schemas/" not in nxignore

    biome_cfg = json.loads((ROOT / "apps/ui/biome.json").read_text())
    assert biome_cfg["root"] is False
    assert biome_cfg["linter"]["enabled"] is True
    assert biome_cfg["linter"]["rules"]["recommended"] is True
    assert biome_cfg["linter"]["rules"]["security"]["recommended"] is True
    ui_pkg = json.loads((ROOT / "apps/ui/package.json").read_text())
    assert ui_pkg["scripts"]["lint"] == (
        "biome check --config-path biome.json src scripts"
        " ../../tools/contracts-codegen/generate.mjs"
    )
    assert ui_pkg["scripts"]["test"] == 'node --test "src/**/*.test.ts"'
    # The first tsc run skips declaration files, so only this one checks api.d.ts.
    assert ui_pkg["scripts"]["typecheck"].endswith(
        " && tsc --ignoreConfig --noEmit --strict src/contracts/api.d.ts"
    )

    project_paths = {
        "contracts": "libs/contracts/project.json",
        "core": "apps/core/project.json",
        "sandbox-exec": "apps/sandbox-exec/project.json",
        "ui": "apps/ui/project.json",
        "charts": "charts/project.json",
        "scripts": "tools/scripts/project.json",
        "repo-tests": "tests/project.json",
        "caddy-plugin": "images/caddy-tailscale/identitytest/project.json",
    }
    without_pytest = {"ui", "caddy-plugin"}
    basetemps: set[str] = set()
    for expected_name, rel_path in project_paths.items():
        proj = json.loads((ROOT / rel_path).read_text())
        assert proj["name"] == expected_name
        assert "apps/ui/node_modules" not in proj["$schema"]
        if expected_name not in without_pytest and "test" in proj.get("targets", {}):
            cmd = proj["targets"]["test"]["command"]
            assert "--no-sync" in cmd
            match = re.search(r"--basetemp=(\S+)", cmd)
            assert match is not None, f"Missing --basetemp in {rel_path}"
            basetemps.add(match.group(1))
    assert len(basetemps) == 4

    ui_proj = json.loads((ROOT / "apps/ui/project.json").read_text())
    assert ui_proj["targets"]["build"]["dependsOn"] == ["typecheck"]
    assert "{projectRoot}/.next/types/**" in ui_proj["targets"]["typecheck"]["outputs"]
    assert (
        ui_proj["targets"]["test"]["command"]
        == "mise exec -- pnpm --filter platform-ui run test"
    )

    charts_proj = json.loads((ROOT / "charts/project.json").read_text())
    assert {
        "{workspaceRoot}/Makefile",
        "{workspaceRoot}/.kube-linter.yaml",
        "{workspaceRoot}/.checkov.yaml",
        "{workspaceRoot}/.schemas/**/*",
    } <= set(charts_proj["targets"]["lint"]["inputs"])

    # Without these inputs, a change of the type generator reuses cached results.
    nx_inputs = json.loads((ROOT / "nx.json").read_text())["namedInputs"]
    codegen = "{workspaceRoot}/tools/contracts-codegen"
    assert f"{codegen}/**/*" in nx_inputs["nodeWorkspace"]
    assert "nodeWorkspace" in ui_proj["targets"]["test"]["inputs"]
    assert f"{codegen}/generate.mjs" in ui_proj["targets"]["lint"]["inputs"]
    assert ui_pkg["scripts"]["contracts:types"] == "node scripts/generate-contracts.mjs"

    # The committed contract must come from the mocks as they are now.
    merge = "mise exec -- node apps/ui/scripts/merge-pacts.mjs"
    record = ui_proj["targets"]["pact-record"]
    check = ui_proj["targets"]["pact-check"]
    assert (record["command"], record["cache"]) == (f"{merge} record", False)
    assert (check["command"], check["cache"]) == (f"{merge} check", True)
    assert {
        "default",
        "^default",
        "nodeWorkspace",
        "{projectRoot}/pacts/**",
    } <= set(check["inputs"])
    makefile = (ROOT / "Makefile").read_text()
    recipe = makefile.partition("\ncontracts-export:\n")[2].partition("\n\n")[0]
    assert "pnpm --filter platform-ui run contracts:types" in recipe

    repo_tests_proj = json.loads((ROOT / "tests/project.json").read_text())
    for target_name in ("typecheck", "test"):
        target_inputs = repo_tests_proj["targets"][target_name]["inputs"]
        assert target_inputs.index(
            "!{workspaceRoot}/libs/db/**/*.md"
        ) > target_inputs.index("{workspaceRoot}/libs/db/**/*"), target_name
    assert {
        "{workspaceRoot}/Makefile",
        "{workspaceRoot}/prek.toml",
        "{workspaceRoot}/package.json",
        "{workspaceRoot}/pnpm-workspace.yaml",
        "{workspaceRoot}/pnpm-lock.yaml",
        "{workspaceRoot}/nx.json",
        "{workspaceRoot}/.nxignore",
        "{workspaceRoot}/.gitignore",
        "{workspaceRoot}/.dockerignore",
        "{workspaceRoot}/trivy.yaml",
        "{workspaceRoot}/trivy-image-secrets.yaml",
        "{workspaceRoot}/trivy-secret.yaml",
        "{workspaceRoot}/.trivyignore",
        "{workspaceRoot}/.trivyignore.yaml",
        "{workspaceRoot}/.betterleaks.toml",
        "{workspaceRoot}/.gitleaks.toml",
        "{workspaceRoot}/.secrets.baseline",
        "{workspaceRoot}/.kube-linter.yaml",
        "{workspaceRoot}/.kube-linter-operator.yaml",
        "{workspaceRoot}/.graphifyignore",
        "{workspaceRoot}/.checkov.yaml",
        "{workspaceRoot}/images/**/*",
        "{workspaceRoot}/scripts/**/*",
        "{workspaceRoot}/upgrades/**/*",
        "{workspaceRoot}/.github/**/*",
        "{workspaceRoot}/.schemas/**/*",
        "{workspaceRoot}/tools/contracts-codegen/**/*",
    } <= set(repo_tests_proj["targets"]["test"]["inputs"])
    assert (
        "{workspaceRoot}/.github/workflows/**/*"
        not in repo_tests_proj["targets"]["test"]["inputs"]
    )
    db_proj = json.loads((ROOT / "libs/db/project.json").read_text())
    assert (
        "{workspaceRoot}/charts/platform/README.md"
        in (db_proj["targets"]["test"]["inputs"])
    )
    shared_pytest_inputs = {
        "{workspaceRoot}/conftest.py",
        "{workspaceRoot}/libs/db/tests/pg_plugin.py",
        "{workspaceRoot}/libs/db/postgres-test-image.txt",
    }
    assert shared_pytest_inputs <= set(nx_cfg["targetDefaults"]["test"]["inputs"])
    contracts_proj = json.loads((ROOT / "libs/contracts/project.json").read_text())
    assert shared_pytest_inputs <= set(contracts_proj["targets"]["test"]["inputs"])


def test_nx_cache_directory_is_shared_locally_and_workspace_local_in_ci() -> None:
    # Probes pinned Nx 24 internal cache/DB resolution modules directly because
    # Nx exposes no public CLI command to report its resolved shared layout.
    probe = (
        "const cd = require('./node_modules/nx/dist/src/utils/cache-directory'); "
        "const db = require('./node_modules/nx/dist/src/utils/db-connection'); "
        "const root = process.cwd(); "
        "console.log(JSON.stringify({"
        "env: process.env.NX_CACHE_DIRECTORY ?? null, "
        "location: cd.resolveSharedDataLocation(root), "
        "cacheDir: cd.cacheDir, "
        "dbDir: db.sharedWorkspaceDataDirectory(root)"
        "}));"
    )

    def run_probe(ci_value: str | None) -> dict[str, object]:
        env = {
            k: v for k, v in os.environ.items() if k != "CI" and not k.startswith("NX_")
        }
        if ci_value is not None:
            env["CI"] = ci_value
        result = subprocess.run(
            ["mise", "exec", "--", "node", "-e", probe],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return json.loads(result.stdout)

    nx_home = Path.home() / ".nx"
    for local_ci in (None, "false"):
        local = run_probe(local_ci)
        assert local["env"] in (None, ""), local
        assert isinstance(local["location"], dict)
        assert local["location"]["share"] == "user", local
        cache_path = Path(str(local["cacheDir"]))
        db_path = Path(str(local["dbDir"]))
        assert cache_path.parent.parent == nx_home, local
        assert cache_path.name == "cache", local
        assert db_path.parent == cache_path.parent, local
        assert db_path.name == "databases", local

    ci = run_probe("true")
    expected_ci_cache = str(ROOT / ".cache/nx")
    assert ci["env"] == expected_ci_cache, ci
    assert isinstance(ci["location"], dict)
    assert ci["location"]["share"] == "none", ci
    assert ci["cacheDir"] == expected_ci_cache, ci


def test_ci_nx_gates_own_every_skipped_prek_hook() -> None:
    makefile = (ROOT / "Makefile").read_text()

    def make_var(name: str) -> list[str]:
        match = re.search(rf"^{name} :?= (.+)$", makefile, re.MULTILINE)
        assert match is not None, name
        return match.group(1).replace(",", " ").split()

    owned = make_var("NX_OWNED_HOOKS")
    prek_hooks = {
        hook["id"]: hook
        for repo in tomllib.loads((ROOT / "prek.toml").read_text())["repos"]
        for hook in repo["hooks"]
    }
    assert set(owned) <= set(prek_hooks)

    project_paths = {
        "contracts": "libs/contracts",
        "db": "libs/db",
        "core": "apps/core",
        "sandbox-exec": "apps/sandbox-exec",
        "ui": "apps/ui",
        "charts": "charts",
        "scripts": "tools/scripts",
        "repo-tests": "tests",
        "caddy-plugin": "images/caddy-tailscale/identitytest",
    }
    targets = {
        name: json.loads((ROOT / path / "project.json").read_text())["targets"]
        for name, path in project_paths.items()
    }

    assert {
        "lint",
        "format-check",
        "typecheck",
        "test",
        "build",
        "pact-check",
    } <= set(make_var("NX_CI_TARGETS"))
    python_projects = (
        "core",
        "sandbox-exec",
        "contracts",
        "db",
        "scripts",
        "repo-tests",
    )
    for name in python_projects:
        assert "ruff check" in targets[name]["lint"]["command"], name
        assert "ruff format --check" in targets[name]["format-check"]["command"], name
    assert {"ruff", "ruff-format"} <= set(owned)

    assert prek_hooks["biome"]["entry"] == targets["ui"]["lint"]["command"]
    assert "biome" in owned

    for hook_id, target in {
        "typecheck": "typecheck",
        "pytest": "test",
    }.items():
        assert hook_id in owned
        assert f"$(NX) run-many -t {target} " in makefile, hook_id
    assert "$(NX) run ui:build" in makefile

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert set(pyproject["tool"]["pytest"]["ini_options"]["testpaths"]) == {
        "tests/unit",
        "apps/core/tests/unit",
        "apps/sandbox-exec/tests/unit",
        "libs/contracts/tests/unit",
        "libs/db/tests/unit",
    }
    assert set(make_var("NX_PYTEST_PROJECTS")) == {
        "core",
        "sandbox-exec",
        "contracts",
        "db",
        "repo-tests",
    }
    for name in make_var("NX_PYTEST_PROJECTS"):
        assert "test" in targets[name], name

    charts_lint = targets["charts"]["lint"]["command"]
    for hook_id in ("helm-lint", "kubeconform", "kube-linter", "checkov"):
        assert hook_id in owned
        make_target = prek_hooks[hook_id]["entry"].removeprefix("make ")
        assert make_target in charts_lint, hook_id

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/infra-ci.yml").read_text(encoding="utf-8")
    )
    triggers = workflow.get("on", workflow.get(True))  # YAML 1.1 parses `on` as True
    assert triggers["push"] == {"branches": ["main"]}
    assert "pull_request" in triggers
    assert "ready_for_review" in triggers["pull_request"]["types"]
    assert "merge_group" in triggers
    assert "environment" not in workflow["jobs"]["kind-integration"]
    assert workflow["jobs"]["kind-integration"]["if"] == (
        "github.event_name == 'merge_group' || (github.event_name == 'pull_request' && github.event.pull_request.draft == false)"
    )

    build_push = yaml.safe_load(
        (ROOT / ".github/workflows/build-push.yml").read_text(encoding="utf-8")
    )
    build_triggers = build_push.get("on", build_push.get(True))
    assert "merge_group" in build_triggers
    assert (
        build_push["jobs"]["build-push"]["if"]
        == "github.event_name == 'push' && github.ref == 'refs/heads/main'"
    )
    assert (
        build_push["jobs"]["build-scan"]["uses"]
        == "./.github/workflows/_build-scan.yml"
    )
    assert build_push["jobs"]["images-gate"]["needs"] == [
        "setup",
        "build-scan",
        "build-push",
    ]
    steps = workflow["jobs"]["scan-and-lint"]["steps"]
    commands = [step["run"] for step in steps if "run" in step]
    assert "make nx-ci" in commands
    assert "make lint-residual" in commands
    assert "make lint" not in commands
    assert "make build-frontend" not in commands
    nx_cache = next(
        step for step in steps if step.get("with", {}).get("path") == ".cache/nx"
    )
    assert str(nx_cache["uses"]).startswith("actions/cache@")
    assert "github.sha" in nx_cache["with"]["key"]

    kind_steps = workflow["jobs"]["kind-integration"]["steps"]
    kind_commands = [step["run"] for step in kind_steps if "run" in step]
    mirror_idx = next(
        i
        for i, cmd in enumerate(kind_commands)
        if "/etc/docker/daemon.json" in cmd and "https://mirror.gcr.io" in cmd
    )
    cluster_up_idx = kind_commands.index("make cluster-up")
    assert mirror_idx < cluster_up_idx

    # Both build paths use the same mirrored buildx driver, pinned by version and by
    # digest: the build that main signs runs in it, and a PR must test that builder.
    builders: set[str] = set()
    for workflow_name, job_name in (
        ("_build-scan.yml", "build-scan"),
        ("_build-scan-push.yml", "push-scan"),
    ):
        reusable_build = yaml.safe_load(
            (ROOT / ".github/workflows" / workflow_name).read_text(encoding="utf-8")
        )
        buildx_step = next(
            step
            for step in reusable_build["jobs"][job_name]["steps"]
            if str(step.get("uses", "")).startswith("docker/setup-buildx-action@")
        )
        (image,) = [
            line.removeprefix("image=")
            for line in buildx_step["with"]["driver-opts"].splitlines()
            if line.startswith("image=")
        ]
        assert re.fullmatch(
            r"mirror\.gcr\.io/moby/buildkit:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}", image
        ), workflow_name
        builders.add(image)
        buildkitd_config = tomllib.loads(buildx_step["with"]["buildkitd-config-inline"])
        assert buildkitd_config["registry"]["docker.io"]["mirrors"] == [
            "mirror.gcr.io"
        ], workflow_name
    assert len(builders) == 1, builders


# --- Image build, scan and attest pipeline -----------------------------------

MAIN_REF = "github.ref == 'refs/heads/main'"
STATUS_FUNCTIONS = ("always()", "failure()", "cancelled()", "success()")


def _workflow(name: str) -> dict[str, Any]:
    return yaml.safe_load(
        (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
    )


def _steps(workflow: dict[str, Any], job: str) -> list[dict[str, Any]]:
    return list(workflow["jobs"][job]["steps"])


def _uses(steps: list[dict[str, Any]], action: str) -> list[dict[str, Any]]:
    return [s for s in steps if str(s.get("uses", "")).startswith(f"{action}@")]


def _index(
    steps: list[dict[str, Any]], predicate: Callable[[dict[str, Any]], bool]
) -> int:
    return next(i for i, step in enumerate(steps) if predicate(step))


def test_image_pipeline_workflows_grant_least_privilege() -> None:
    build_push = _workflow("build-push.yml")
    build_scan = _workflow("_build-scan.yml")
    build_scan_push = _workflow("_build-scan-push.yml")
    for workflow in (build_push, build_scan, build_scan_push):
        assert workflow["permissions"] == {}

    def write_scopes(permissions: dict[str, str]) -> list[str]:
        return [scope for scope, level in permissions.items() if level == "write"]

    assert write_scopes(build_scan["jobs"]["build-scan"]["permissions"]) == []
    assert build_scan["jobs"]["build-scan"]["permissions"] == {"contents": "read"}
    assert build_push["jobs"]["build-scan"]["permissions"] == {"contents": "read"}
    assert build_push["jobs"]["setup"]["permissions"] == {"contents": "read"}
    assert build_push["jobs"]["images-gate"]["permissions"] == {}
    assert build_push["jobs"]["build-push"]["permissions"] == {
        "contents": "read",
        "packages": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert build_scan_push["jobs"]["push-scan"]["permissions"] == {
        "contents": "read",
        "packages": "write",
    }
    assert build_scan_push["jobs"]["attest"]["permissions"] == {
        "id-token": "write",
        "attestations": "write",
        "packages": "write",
    }


def test_attestation_runs_only_after_a_scanned_push_and_never_checks_out_code() -> None:
    jobs = _workflow("_build-scan-push.yml")["jobs"]
    # No status function: it would drop the implicit success() gate on needs.
    assert jobs["attest"]["needs"] == "push-scan"
    assert jobs["attest"]["if"] == MAIN_REF
    assert jobs["push-scan"]["if"] == MAIN_REF
    assert "needs" not in jobs["push-scan"]
    for job in jobs.values():
        assert not any(fn in job["if"] for fn in STATUS_FUNCTIONS)
    assert _uses(jobs["attest"]["steps"], "actions/checkout") == []
    assert _uses(jobs["attest"]["steps"], "jdx/mise-action") == []
    assert not any("mise" in s.get("run", "") for s in jobs["attest"]["steps"])
    build_push = _workflow("build-push.yml")["jobs"]["build-push"]
    assert build_push["if"] == "github.event_name == 'push' && " + MAIN_REF


def test_attest_signs_the_sbom_then_the_scan_then_the_provenance() -> None:
    steps = _steps(_workflow("_build-scan-push.yml"), "attest")
    subject = {
        "subject-name": "${{ inputs.image }}",
        "subject-digest": "${{ needs.push-scan.outputs.digest }}",
        "push-to-registry": True,
        "create-storage-record": False,
    }
    # Provenance is last: promote requires it, so it must imply the other two.
    assert [s["with"] for s in _uses(steps, "actions/attest")] == [
        {**subject, "sbom-path": "${{ runner.temp }}/evidence/sbom.spdx.json"},
        {
            **subject,
            "predicate-type": "https://cosign.sigstore.dev/attestation/vuln/v1",
            "predicate-path": "${{ runner.temp }}/evidence/scan.json",
        },
        subject,
    ]


def test_push_scan_uploads_the_evidence_of_the_scan_by_file_name() -> None:
    steps = _steps(_workflow("_build-scan-push.yml"), "push-scan")
    scan = _index(steps, lambda s: s.get("run") == "make scan-image")
    (upload,) = _uses(steps, "actions/upload-artifact")
    name = _index(steps, lambda s: s.get("id") == "evidence")
    assert scan < name < steps.index(upload)
    paths = upload["with"].pop("path").splitlines()
    assert paths == [
        "${{ runner.temp }}/evidence/sbom.spdx.json",
        "${{ runner.temp }}/evidence/scan.json",
    ]
    assert upload["with"] == {
        "name": "${{ steps.evidence.outputs.name }}",
        "if-no-files-found": "error",
        "overwrite": True,
        "retention-days": 7,
    }


def test_push_scan_restores_nothing_from_any_cache() -> None:
    jobs = _workflow("_build-scan-push.yml")["jobs"]
    for job_name, job in jobs.items():
        steps = job["steps"]
        assert [
            s for s in steps if str(s.get("uses", "")).startswith("actions/cache")
        ] == []
        assert not any("cache-from" in s.get("with", {}) for s in steps), job_name
    push_steps = jobs["push-scan"]["steps"]
    (mise,) = _uses(push_steps, "jdx/mise-action")
    assert mise["with"]["cache"] is False
    (buildx,) = _uses(push_steps, "docker/setup-buildx-action")
    assert buildx["with"]["cache-binary"] is False
    (build,) = _uses(push_steps, "docker/build-push-action")
    # Writing the cache is fine: it seeds PR builds. Restoring it is not. Only the head
    # of a batch writes, because each commit would overwrite the same scope.
    assert build["with"]["cache-to"] == (
        "${{ inputs.commit == github.sha && "
        "format('type=gha,mode=max,scope={0}', inputs.image) || '' }}"
    )


def test_push_scan_builds_once_and_binds_the_image_to_its_commit() -> None:
    steps = _steps(_workflow("_build-scan-push.yml"), "push-scan")
    (build,) = _uses(steps, "docker/build-push-action")
    assert build["id"] == "build"
    assert build["with"]["context"] == "."
    assert build["with"]["push"] is True
    assert build["with"]["tags"] == "${{ inputs.image }}:${{ inputs.commit }}"
    assert build["with"]["labels"] == (
        "org.opencontainers.image.revision=${{ inputs.commit }}"
    )
    assert build["with"]["provenance"] == "mode=max"
    (checkout,) = _uses(steps, "actions/checkout")
    assert checkout["with"] == {
        "ref": "${{ inputs.commit }}",
        "fetch-depth": 0,
        "persist-credentials": False,
    }
    scan = next(s for s in steps if s.get("run") == "make scan-image")
    assert scan["env"] == {
        "IMAGE_REF": "${{ inputs.image }}@${{ steps.build.outputs.digest }}",
        "TRIVY_IMAGE_FLAGS": "--skip-db-update --skip-java-db-update",
        "SCAN_EVIDENCE_DIR": "${{ runner.temp }}/evidence",
        "SCAN_EVIDENCE_COMMIT": "${{ inputs.commit }}",
    }
    assert steps.index(scan) > steps.index(build)


# `docker.io` is spelled out by Docker's own rules: the builder's registry mirror applies to
# it, so the generator is pulled the way the builder image and every base image are.
SBOM_GENERATOR = re.compile(
    r"generator=docker/buildkit-syft-scanner:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}"
)


def test_every_sbom_is_made_by_a_generator_pinned_by_version_and_digest() -> None:
    """`sbom: true` runs whatever `stable-1` points at when the build happens.

    The build that main signs must not depend on a tag that moves. The version is not
    named here: a bump of the pin changes one value in the workflow.
    """
    found: list[tuple[str, str]] = []
    for path in _workflow_files():
        workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
        for job_name, job in workflow["jobs"].items():
            steps = job.get("steps", ())
            for step in _uses(steps, "docker/build-push-action"):
                inputs = step.get("with", {})
                # Another way to switch the attestation on, with the same default scanner.
                attests = [a for a in str(inputs.get("attests", "")).split() if a]
                assert not any("sbom" in attest for attest in attests), path.name
                if "sbom" not in inputs:
                    continue
                assert isinstance(inputs["sbom"], str), (path.name, inputs["sbom"])
                assert SBOM_GENERATOR.fullmatch(inputs["sbom"]), path.name
                found.append((path.name, job_name))
                # The reference is a docker.io one, and the builder mirrors docker.io.
                (buildx,) = _uses(steps, "docker/setup-buildx-action")
                config = tomllib.loads(buildx["with"]["buildkitd-config-inline"])
                assert config["registry"]["docker.io"]["mirrors"] == ["mirror.gcr.io"]
    # Only the build that main signs produces an SBOM; the pull request build loads its
    # image and attaches none.
    assert found == [("_build-scan-push.yml", "push-scan")]


def test_push_scan_checks_the_matrix_entry_and_loads_the_database_before_building() -> (
    None
):
    steps = _steps(_workflow("_build-scan-push.yml"), "push-scan")
    validate = _index(
        steps, lambda s: "COMMIT" in s.get("env", {}) and "=~" in s.get("run", "")
    )
    checkout = _index(
        steps, lambda s: str(s.get("uses", "")).startswith("actions/checkout@")
    )
    matrix = _index(steps, lambda s: "images.py --format tsv" in s.get("run", ""))
    download = _index(
        steps, lambda s: str(s.get("uses", "")).startswith("actions/download-artifact@")
    )
    extract = _index(steps, lambda s: "trivy-db.tar" in s.get("run", ""))
    build = _index(steps, lambda s: s.get("id") == "build")
    assert validate < checkout < matrix < download < extract < build
    run = steps[extract]["run"]
    assert "trivy.db" in run and "java-db" in run
    assert steps[download]["with"]["name"] == "trivy-db"
    assert "first-parent" in steps[matrix]["run"]


def test_attest_validates_the_digest_before_logging_in_or_signing() -> None:
    steps = _steps(_workflow("_build-scan-push.yml"), "attest")
    validate = _index(steps, lambda s: "=~" in s.get("run", ""))
    login = _index(
        steps, lambda s: str(s.get("uses", "")).startswith("docker/login-action@")
    )
    attest = _index(
        steps, lambda s: str(s.get("uses", "")).startswith("actions/attest@")
    )
    name = _index(steps, lambda s: s.get("id") == "evidence")
    (download,) = _uses(steps, "actions/download-artifact")
    check = _index(steps, lambda s: s.get("name") == EVIDENCE_CHECK)
    assert validate == 0
    assert validate < name < steps.index(download) < check < login < attest
    assert r"^sha256:[0-9a-f]{64}$" in steps[validate]["run"]
    assert download["with"] == {
        "name": "${{ steps.evidence.outputs.name }}",
        "path": "${{ runner.temp }}/evidence",
    }
    assert steps[check]["env"] == {
        "COMMIT": "${{ inputs.commit }}",
        "IMAGE_REF": "${{ inputs.image }}@${{ needs.push-scan.outputs.digest }}",
    }


def _cache_steps(
    workflow_name: str,
) -> list[tuple[str, str, dict[str, Any]]]:
    """Every actions/cache step of a workflow as (job, kind, step).

    The kind is `restore`, `save`, or `both` for the combined action.
    """
    found: list[tuple[str, str, dict[str, Any]]] = []
    for job_name, job in _workflow(workflow_name)["jobs"].items():
        for step in job.get("steps", ()):
            action = str(step.get("uses", "")).partition("@")[0]
            if action == "actions/cache":
                found.append((job_name, "both", step))
            elif action in ("actions/cache/restore", "actions/cache/save"):
                found.append((job_name, action.rpartition("/")[2], step))
    return found


CACHE_WORKFLOWS = (
    "build-push.yml",
    "_build-scan.yml",
    "_build-scan-push.yml",
    "release-prepare.yml",
    "release-promote.yml",
    "image-security-scan.yml",
)
NOT_A_PUSH = "github.event_name != 'push'"
TRIVY_CACHE_PREFIX = "trivy-db-${{ runner.os }}-"


def test_no_cache_is_restored_on_a_push_anywhere_in_the_image_pipeline() -> None:
    restoring = {
        name: [step for _, kind, step in _cache_steps(name) if kind != "save"]
        for name in CACHE_WORKFLOWS
    }
    # Only the pull request path restores, and only in these two places.
    assert {name: len(steps) for name, steps in restoring.items() if steps} == {
        "build-push.yml": 1,
        "_build-scan.yml": 1,
    }
    (warm,) = restoring["build-push.yml"]
    assert warm["if"] == NOT_A_PUSH
    # _build-scan.yml has no condition of its own: its only caller does not run on push.
    callers = [
        (name, job_name, job)
        for name in CACHE_WORKFLOWS
        for job_name, job in _workflow(name)["jobs"].items()
        if str(job.get("uses", "")).endswith("/_build-scan.yml")
    ]
    assert [(name, job_name) for name, job_name, _ in callers] == [
        ("build-push.yml", "build-scan")
    ]
    assert callers[0][2]["if"] == NOT_A_PUSH
    (restore,) = restoring["_build-scan.yml"]
    for step in (warm, restore):
        assert step["with"]["path"] == ".cache/trivy"
        assert step["with"]["restore-keys"].strip() == TRIVY_CACHE_PREFIX
    # No step of the signing workflow reads a cache either.
    assert _cache_steps("_build-scan-push.yml") == []


def test_one_save_only_step_keeps_the_trivy_database_warm_for_pull_requests() -> None:
    saves = [
        (name, job_name, step)
        for name in CACHE_WORKFLOWS
        for job_name, kind, step in _cache_steps(name)
        if kind == "save"
    ]
    assert [(name, job_name) for name, job_name, _ in saves] == [
        ("build-push.yml", "setup")
    ]
    ((_, _, save),) = saves
    assert save["if"] == "github.event_name == 'push'"
    assert save["with"] == {
        "path": ".cache/trivy",
        "key": f"{TRIVY_CACHE_PREFIX}${{{{ github.run_id }}}}",
    }
    # A pull request restores it through the prefix, so the key must start with it.
    assert save["with"]["key"].startswith(TRIVY_CACHE_PREFIX)
    steps = _steps(_workflow("build-push.yml"), "setup")
    names = [s["name"] for s in steps]
    # After the databases are current, so the cache holds a database that is usable.
    assert names.index(save["name"]) == (
        names.index("Ensure Trivy vulnerability databases are current") + 1
    )
    assert _cache_steps("_build-scan-push.yml") == []


def test_build_push_setup_builds_a_fresh_matrix_from_a_full_checkout_on_push() -> None:
    build_push = _workflow("build-push.yml")
    steps = _steps(build_push, "setup")
    (checkout,) = _uses(steps, "actions/checkout")
    # `event == 'push' && 0 || 1` would always be 1: 0 is falsy in expressions.
    assert (
        checkout["with"]["fetch-depth"]
        == "${{ github.event_name != 'push' && 1 || 0 }}"
    )
    assert checkout["with"]["persist-credentials"] is False
    (mise,) = _uses(steps, "jdx/mise-action")
    assert mise["with"]["cache"] is False
    matrix_step = next(s for s in steps if s.get("id") == "set-matrix")
    assert "release.py build-matrix --before" in matrix_step["run"]
    assert "release.py build-matrix --after" in matrix_step["run"]
    assert "--single" in matrix_step["run"]
    assert matrix_step["env"]["BEFORE"] == "${{ github.event.before }}"
    (upload,) = _uses(steps, "actions/upload-artifact")
    assert upload["if"] == "github.event_name == 'push'"
    assert upload["with"]["name"] == "trivy-db"
    assert upload["with"]["retention-days"] == 7
    assert upload["with"]["overwrite"] is True


def test_image_workflows_use_one_matrix_shape_and_no_removed_inputs() -> None:
    for path in _workflow_files():
        text = path.read_text(encoding="utf-8")
        assert "push_image" not in text, path.name
        assert "matrix.component" not in text, path.name
    jobs = _workflow("build-push.yml")["jobs"]
    for job_name in ("build-scan", "build-push"):
        with_ = jobs[job_name]["with"]
        assert with_["dockerfile"] == "${{ matrix.path }}"
        assert with_["target"] == "${{ matrix.target }}"
        assert with_["image"] == (
            "ghcr.io/${{ github.repository_owner }}/${{ matrix.name }}"
        )
    assert jobs["build-push"]["with"]["commit"] == "${{ matrix.commit }}"
    assert jobs["build-push"]["uses"] == "./.github/workflows/_build-scan-push.yml"
    assert jobs["build-scan"]["if"] == "github.event_name != 'push'"


@pytest.mark.parametrize(
    ("setup", "scan", "push", "passes"),
    [
        ("success", "success", "skipped", True),
        ("success", "skipped", "success", True),
        ("success", "success", "success", False),
        ("success", "skipped", "skipped", False),
        ("success", "failure", "skipped", False),
        ("success", "skipped", "failure", False),
        ("success", "cancelled", "skipped", False),
        ("success", "skipped", "cancelled", False),
        ("failure", "skipped", "skipped", False),
        ("skipped", "skipped", "skipped", False),
        ("cancelled", "success", "skipped", False),
    ],
)
def test_images_gate_passes_only_for_one_successful_build_path(
    setup: str, scan: str, push: str, passes: bool
) -> None:
    gate = _workflow("build-push.yml")["jobs"]["images-gate"]
    (step,) = gate["steps"]
    assert set(step["env"]) == {"SETUP_RESULT", "SCAN_RESULT", "PUSH_RESULT"}
    result = subprocess.run(
        ["bash", "-c", step["run"]],
        env={
            "SETUP_RESULT": setup,
            "SCAN_RESULT": scan,
            "PUSH_RESULT": push,
            "PATH": os.environ["PATH"],
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) is passes, result.stderr


def test_images_gate_cannot_be_skipped_when_a_build_fails() -> None:
    # GitHub counts a skipped job as passing for a required check, so a gate
    # that is skipped after a failed build would let the image through.
    gate = _workflow("build-push.yml")["jobs"]["images-gate"]
    assert gate["if"] == (
        "always() && "
        "(github.event_name != 'pull_request' || github.event.pull_request.draft == false)"
    )
    assert "continue-on-error" not in gate
    (step,) = gate["steps"]
    assert "if" not in step
    assert "continue-on-error" not in step


IMAGE_PIPELINE_WORKFLOWS = (
    "build-push.yml",
    "_build-scan.yml",
    "_build-scan-push.yml",
)


def test_image_pipeline_failures_are_never_masked() -> None:
    for name in IMAGE_PIPELINE_WORKFLOWS:
        for job_name, job in _workflow(name)["jobs"].items():
            assert "continue-on-error" not in job, (name, job_name)
            for step in job.get("steps", ()):
                assert "continue-on-error" not in step, (name, job_name, step)


@pytest.mark.parametrize(
    ("workflow_name", "job_name"),
    [
        ("_build-scan-push.yml", "push-scan"),
        ("_build-scan-push.yml", "attest"),
        ("_build-scan.yml", "build-scan"),
    ],
)
def test_scan_and_attest_steps_always_run(workflow_name: str, job_name: str) -> None:
    # A step-level `if` could skip the scan or the signature while the job
    # still succeeds and promote reads the attestation as "this digest passed".
    for step in _steps(_workflow(workflow_name), job_name):
        assert "if" not in step, (workflow_name, job_name, step)


def test_matrix_setup_skips_only_the_push_and_pull_request_specific_steps() -> None:
    steps = _steps(_workflow("build-push.yml"), "setup")
    assert {s["name"]: s["if"] for s in steps if "if" in s} == {
        "Warm and cache Trivy vulnerability databases": "github.event_name != 'push'",
        "Save the Trivy vulnerability databases for pull requests": "github.event_name == 'push'",
        "Package the Trivy vulnerability databases": "github.event_name == 'push'",
        "Upload the Trivy vulnerability databases": "github.event_name == 'push'",
    }


# Git stops looking for a repository at ROOT, so a fixture directory without a .git of
# its own never resolves to this checkout. Nothing else of the outer environment is
# passed on, so no GIT_DIR or GIT_INDEX_FILE of a calling hook reaches a fixture.
GIT_ENV = {
    "GIT_CEILING_DIRECTORIES": os.pathsep.join(
        dict.fromkeys([str(ROOT), str(ROOT.resolve())])
    ),
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_SYSTEM": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "Test",
    "GIT_AUTHOR_EMAIL": "test@example.com",
    "GIT_COMMITTER_NAME": "Test",
    "GIT_COMMITTER_EMAIL": "test@example.com",
}


def _step_named(workflow: dict[str, Any], job: str, name: str) -> dict[str, Any]:
    (step,) = [s for s in _steps(workflow, job) if s.get("name") == name]
    return step


def _run_step(
    step: dict[str, Any],
    cwd: Path,
    values: dict[str, str],
    *,
    runner_env: dict[str, str] | None = None,
    bin_dir: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a step's script as the runner does: `values` is the step's own env."""
    assert set(step.get("env", {})) == set(values), step["name"]
    path = os.environ["PATH"]
    if bin_dir is not None:
        path = f"{bin_dir}{os.pathsep}{path}"
    return subprocess.run(
        ["bash", "-e", "-c", step["run"]],
        cwd=cwd,
        env={"PATH": path, **GIT_ENV, **(runner_env or {}), **values},
        capture_output=True,
        text=True,
        check=False,
    )


def _git(cwd: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env={"PATH": os.environ["PATH"], **GIT_ENV},
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def test_git_in_a_directory_without_a_repository_never_reaches_the_checkout() -> None:
    cache = ROOT / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache, prefix="no-repository-") as name:
        directory = Path(name)

        def toplevel(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=directory,
                env={"PATH": os.environ["PATH"], **env},
                capture_output=True,
                text=True,
                check=False,
            )

        # Without the ceiling the directory does resolve to this checkout (control).
        control = toplevel({k: v for k, v in GIT_ENV.items() if "CEILING" not in k})
        assert Path(control.stdout.strip()).resolve() == ROOT.resolve()
        found = toplevel(GIT_ENV)
        assert found.returncode != 0 and found.stdout == ""
        with pytest.raises(subprocess.CalledProcessError):
            _git(directory, "rev-parse", "--show-toplevel")


VALID_SHA = "0123456789abcdef0123456789abcdef01234567"
VALID_DIGEST = "sha256:" + "ab" * 32
VALID_IMAGE = "ghcr.io/agent-director/unified-api"
EVIDENCE_NAME = "Name the scan evidence"
EVIDENCE_CHECK = "Check the scan evidence"


@pytest.mark.parametrize(
    ("workflow_name", "job_name", "step_name", "variable", "valid"),
    [
        (
            "_build-scan-push.yml",
            "push-scan",
            "Validate inputs",
            "COMMIT",
            VALID_SHA,
        ),
        (
            "_build-scan-push.yml",
            "push-scan",
            "Validate the pushed digest",
            "DIGEST",
            VALID_DIGEST,
        ),
        (
            "_build-scan-push.yml",
            "attest",
            "Validate the digest",
            "DIGEST",
            VALID_DIGEST,
        ),
        ("_build-scan-push.yml", "push-scan", EVIDENCE_NAME, "COMMIT", VALID_SHA),
        ("_build-scan-push.yml", "attest", EVIDENCE_NAME, "COMMIT", VALID_SHA),
    ],
)
def test_attested_value_validation_scripts_reject_everything_but_one_exact_value(
    tmp_path: Path,
    workflow_name: str,
    job_name: str,
    step_name: str,
    variable: str,
    valid: str,
) -> None:
    step = _step_named(_workflow(workflow_name), job_name, step_name)
    others = {"IMAGE": VALID_IMAGE} if step_name == EVIDENCE_NAME else {}

    def run(value: str) -> subprocess.CompletedProcess[str]:
        return _run_step(
            step,
            tmp_path,
            {**others, variable: value},
            runner_env={"GITHUB_OUTPUT": str(tmp_path / "output")},
        )

    assert run(valid).returncode == 0
    for invalid in (
        "",
        valid.upper(),
        valid[:-1],
        valid + "0",
        # grep would accept a multi-line value when one line matches.
        valid + "\nextra=1",
        "extra=1\n" + valid,
    ):
        result = run(invalid)
        assert result.returncode == 1, repr(invalid)
        assert result.stderr.strip(), repr(invalid)


@pytest.mark.parametrize("job_name", ["push-scan", "attest"])
def test_each_job_names_the_evidence_from_the_inputs(
    tmp_path: Path, job_name: str
) -> None:
    step = _step_named(_workflow("_build-scan-push.yml"), job_name, EVIDENCE_NAME)
    assert step["id"] == "evidence"
    # Not from an output of push-scan, which ran repository code.
    assert step["env"] == {
        "COMMIT": "${{ inputs.commit }}",
        "IMAGE": "${{ inputs.image }}",
    }
    output = tmp_path / "output"

    def run(image: str) -> subprocess.CompletedProcess[str]:
        output.write_text("", encoding="utf-8")
        return _run_step(
            step,
            tmp_path,
            {"COMMIT": VALID_SHA, "IMAGE": image},
            runner_env={"GITHUB_OUTPUT": str(output)},
        )

    assert run(VALID_IMAGE).returncode == 0
    assert output.read_text(encoding="utf-8") == (
        f"name=evidence-unified-api-{VALID_SHA}\n"
    )
    for invalid in (
        "",
        "unified-api",
        VALID_IMAGE.upper(),
        VALID_IMAGE + "/",
        VALID_IMAGE + ":latest",
        VALID_IMAGE + "\nname=other",
        "name=other\n" + VALID_IMAGE,
    ):
        result = run(invalid)
        assert result.returncode == 1, repr(invalid)
        assert result.stderr.strip(), repr(invalid)
        assert output.read_text(encoding="utf-8") == "", repr(invalid)


EVIDENCE_LIMIT = 16 * 1024 * 1024
EVIDENCE_FILES = ("sbom.spdx.json", "scan.json")


def _check_evidence(
    tmp_path: Path, change: Callable[[Path], object] = lambda directory: None
) -> subprocess.CompletedProcess[str]:
    """Run the check of the attest job on good evidence that `change` has altered."""
    directory = tmp_path / "temp/evidence"
    directory.mkdir(parents=True)
    ref = f"{VALID_IMAGE}@{VALID_DIGEST}"
    # Trivy names an SPDX document after the reference it scanned.
    sbom = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": ref}
    scan = {"invocation": {"image": ref, "commit": VALID_SHA}}
    for name, value in zip(EVIDENCE_FILES, (sbom, scan), strict=True):
        (directory / name).write_text(json.dumps(value), encoding="utf-8")
    change(directory)
    return _run_step(
        _step_named(_workflow("_build-scan-push.yml"), "attest", EVIDENCE_CHECK),
        tmp_path,
        {"COMMIT": VALID_SHA, "IMAGE_REF": ref},
        runner_env={"RUNNER_TEMP": str(tmp_path / "temp")},
    )


def test_evidence_check_accepts_files_that_name_the_signed_image(
    tmp_path: Path,
) -> None:
    result = _check_evidence(tmp_path)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("name", EVIDENCE_FILES)
@pytest.mark.parametrize("kind", ["link", "dangling", "directory", "missing"])
def test_evidence_check_refuses_anything_but_a_regular_file(
    tmp_path: Path, name: str, kind: str
) -> None:
    def change(directory: Path) -> None:
        file = directory / name
        good = file.rename(tmp_path / "elsewhere")
        if kind == "link":
            file.symlink_to(good)
        elif kind == "dangling":
            file.symlink_to(tmp_path / "nowhere")
        elif kind == "directory":
            file.mkdir()

    result = _check_evidence(tmp_path, change)
    assert result.returncode == 1
    assert f"{name} is not a regular file" in result.stderr


@pytest.mark.parametrize("name", EVIDENCE_FILES)
def test_evidence_check_accepts_exactly_16_mb_and_no_more(
    tmp_path: Path, name: str
) -> None:
    def pad(size: int) -> Callable[[Path], object]:
        def change(directory: Path) -> None:
            file = directory / name
            file.write_text(file.read_text().ljust(size), encoding="utf-8")

        return change

    at_limit = _check_evidence(tmp_path / "at", pad(EVIDENCE_LIMIT))
    assert at_limit.returncode == 0, at_limit.stderr
    over = _check_evidence(tmp_path / "over", pad(EVIDENCE_LIMIT + 1))
    assert over.returncode == 1
    assert f"{name} is larger than 16 MB" in over.stderr


@pytest.mark.parametrize(
    ("name", "old", "new"),
    [
        *((name, None, "") for name in EVIDENCE_FILES),
        *((name, None, "{") for name in EVIDENCE_FILES),
        *((name, None, "[]") for name in EVIDENCE_FILES),
        # Two documents, each valid on its own.
        ("sbom.spdx.json", '"}', '"}{}'),
        ("scan.json", '"}}', '"}}{}'),
        *((name, VALID_DIGEST, "sha256:" + "cd" * 32) for name in EVIDENCE_FILES),
        *((name, "unified-api@", "relay@") for name in EVIDENCE_FILES),
        ("scan.json", VALID_SHA, "f" * 40),
        ("scan.json", '"commit"', '"other"'),
        # The attest action takes the predicate type from the version.
        ("sbom.spdx.json", "SPDX-2.3", "SPDX-2.2"),
        ("sbom.spdx.json", '"SPDXID"', '"other"'),
    ],
)
def test_evidence_check_refuses_content_that_is_not_for_the_signed_image(
    tmp_path: Path, name: str, old: str | None, new: str
) -> None:
    def change(directory: Path) -> None:
        file = directory / name
        good = file.read_text(encoding="utf-8")
        bad = new if old is None else good.replace(old, new)
        assert bad != good
        file.write_text(bad, encoding="utf-8")

    result = _check_evidence(tmp_path, change)
    assert result.returncode == 1
    assert f"{name} is not" in result.stderr


@pytest.mark.parametrize("name", EVIDENCE_FILES)
@pytest.mark.parametrize(
    "value", [b"NaN", b"nan", b"Infinity", b"-Infinity", b"01", b"+1", b".5", b'"\xff"']
)
def test_evidence_check_refuses_invalid_json_that_jq_accepts(
    tmp_path: Path, name: str, value: bytes
) -> None:
    def change(directory: Path) -> None:
        file = directory / name
        file.write_bytes(b'{"extra":' + value + b"," + file.read_bytes()[1:])

    result = _check_evidence(tmp_path, change)
    assert result.returncode == 1
    assert f"{name} is not valid JSON" in result.stderr


@pytest.mark.parametrize("name", EVIDENCE_FILES)
def test_evidence_check_refuses_a_byte_order_mark(tmp_path: Path, name: str) -> None:
    def change(directory: Path) -> None:
        file = directory / name
        file.write_bytes(b"\xef\xbb\xbf" + file.read_bytes())

    result = _check_evidence(tmp_path, change)
    assert result.returncode == 1
    assert f"{name} is not valid JSON" in result.stderr


MATRIX_ROWS = (
    "ateapi\timages/agent-substrate/Dockerfile\tateapi\n"
    "relay\timages/relay/Dockerfile\t"
)


@pytest.fixture
def matrix_check_repo(tmp_path: Path) -> dict[str, str]:
    """A repository whose first-parent chain differs from its full history."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "--initial-branch=main")

    def commit(name: str) -> str:
        (repo / name).write_text(name, encoding="utf-8")
        _git(repo, "add", name)
        _git(repo, "commit", "--message", name)
        return _git(repo, "rev-parse", "HEAD")

    first = commit("first")
    _git(repo, "checkout", "-b", "side")
    side = commit("side")
    _git(repo, "checkout", "main")
    second = commit("second")
    _git(repo, "merge", "--no-ff", "--message", "merge", "side")
    head = _git(repo, "rev-parse", "HEAD")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "mise"
    # The stub also pins how the script asks for the image list.
    stub.write_text(
        "#!/bin/sh\n"
        '[ "$*" = "exec -- uv run --no-project tools/scripts/images.py --format tsv" ]'
        " || exit 97\n"
        "printf '%s\\n' \"$STUB_ROWS\"\n",
        encoding="utf-8",
    )
    stub.chmod(0o755)
    return {
        "repo": str(repo),
        "bin": str(bin_dir),
        "first": first,
        "second": second,
        "side": side,
        "head": head,
    }


@pytest.mark.parametrize(
    ("commit", "dockerfile", "image", "target", "accepted"),
    [
        ("second", "images/agent-substrate/Dockerfile", "ateapi", "ateapi", True),
        ("first", "images/relay/Dockerfile", "relay", "", True),
        ("head", "images/relay/Dockerfile", "ghcr.io/o/relay", "", True),
        # The registry path is irrelevant, the final name is not.
        ("second", "images/agent-substrate/Dockerfile", "relay", "ateapi", False),
        (
            "second",
            "images/agent-substrate/Dockerfile",
            "ateapi",
            "atecontroller",
            False,
        ),
        ("second", "images/relay/Dockerfile", "ateapi", "ateapi", False),
        ("second", "images/agent-substrate/Dockerfile", "ateapi", "", False),
        # Reachable from the head, but only through the merged side branch.
        ("side", "images/relay/Dockerfile", "relay", "", False),
        ("0" * 40, "images/relay/Dockerfile", "relay", "", False),
    ],
)
def test_matrix_entry_check_accepts_only_a_real_image_on_the_first_parent_chain(
    matrix_check_repo: dict[str, str],
    commit: str,
    dockerfile: str,
    image: str,
    target: str,
    accepted: bool,
) -> None:
    step = _step_named(
        _workflow("_build-scan-push.yml"),
        "push-scan",
        "Check the matrix entry against the repository",
    )
    result = _run_step(
        step,
        Path(matrix_check_repo["repo"]),
        {
            "COMMIT": matrix_check_repo.get(commit, commit),
            "DOCKERFILE": dockerfile,
            "IMAGE": image,
            "TARGET": target,
        },
        runner_env={
            "GITHUB_SHA": matrix_check_repo["head"],
            "STUB_ROWS": MATRIX_ROWS,
        },
        bin_dir=Path(matrix_check_repo["bin"]),
    )
    assert (result.returncode == 0) is accepted, result.stderr
    if not accepted:
        assert result.returncode == 1, result.stderr


def test_trivy_database_artifact_round_trips_between_setup_and_push_scan(
    tmp_path: Path,
) -> None:
    package = _step_named(
        _workflow("build-push.yml"),
        "setup",
        "Package the Trivy vulnerability databases",
    )
    extract = _step_named(
        _workflow("_build-scan-push.yml"),
        "push-scan",
        "Extract the Trivy vulnerability databases",
    )

    def producer(name: str, *, with_java_db: bool) -> Path:
        root = tmp_path / name
        (root / ".cache/trivy/db").mkdir(parents=True)
        (root / ".cache/trivy/db/trivy.db").write_text("db", encoding="utf-8")
        if with_java_db:
            (root / ".cache/trivy/java-db").mkdir()
            (root / ".cache/trivy/java-db/trivy-java.db").write_text(
                "java", encoding="utf-8"
            )
        (root / "temp").mkdir()
        return root

    def consume(root: Path, archive: Path) -> subprocess.CompletedProcess[str]:
        (root / "temp/trivy-db").mkdir(parents=True)
        shutil.copy(archive, root / "temp/trivy-db/trivy-db.tar")
        return _run_step(
            extract, root, {}, runner_env={"RUNNER_TEMP": str(root / "temp")}
        )

    def pack(root: Path) -> subprocess.CompletedProcess[str]:
        return _run_step(
            package, root, {}, runner_env={"RUNNER_TEMP": str(root / "temp")}
        )

    source = producer("source", with_java_db=True)
    packaged = pack(source)
    assert packaged.returncode == 0, packaged.stderr
    archive = source / "temp/trivy-db.tar"

    target = tmp_path / "target"
    target.mkdir()
    extracted = consume(target, archive)
    assert extracted.returncode == 0, extracted.stderr
    assert (target / ".cache/trivy/db/trivy.db").read_text(encoding="utf-8") == "db"
    assert (target / ".cache/trivy/java-db/trivy-java.db").is_file()

    # An archive without the Java database must not reach the build.
    partial = tmp_path / "partial"
    partial.mkdir()
    only_db = tmp_path / "only-db.tar"
    with tarfile.open(only_db, "w") as tar:
        tar.add(source / ".cache/trivy/db", arcname="db")
    assert consume(partial, only_db).returncode != 0

    # And a producer that cannot find a database fails before uploading.
    broken = producer("broken", with_java_db=False)
    assert pack(broken).returncode != 0


def test_monorepo_documentation_scopes_and_paths() -> None:
    contributing = (ROOT / "CONTRIBUTING.md").read_text()
    for scope in (
        "workspace",
        "layout",
        "nx",
        "dx",
        "core",
        "ui",
        "sandbox-exec",
        "contracts",
    ):
        assert f"- `{scope}`:" in contributing

    readme = (ROOT / "README.md").read_text()
    for module_path in (
        "apps/core",
        "apps/ui",
        "apps/sandbox-exec",
        "libs/contracts",
        "tools/scripts",
    ):
        assert module_path in readme


def test_ui_msw_server_and_handlers_match_dashboard_and_unified_api_contracts() -> None:
    result = subprocess.run(
        ["mise", "exec", "--", "pnpm", "--filter", "platform-ui", "run", "test"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


FAKE_SCAN_MISE = r"""#!/bin/bash
set -euo pipefail
[[ "$1" == exec && "$2" == -- ]] || exit 90
shift 2
printf '%s\n' "$*" >> "$FAKE_SCAN_LOG"
cmd="$1"
shift
case "$cmd" in
  jq)
    exec "$REAL_JQ" "$@"
    ;;
  uv)
    [[ "$*" != "run --no-project python -c "* ]] || exec "$REAL_PYTHON" "${@:4}"
    exec "$REAL_PYTHON" "$FAKE_REPO_ROOT/tools/scripts/images.py" --format tsv
    ;;
  docker)
    [[ "$*" != "image inspect "* ]] || exit "${FAKE_INSPECT_EXIT:-0}"
    exit 0
    ;;
  crane)
    manifest='{"config": {}}'
    # A digest that the manifest lists is one platform of it.
    [[ "${FAKE_MANIFEST:-}" != *"${2##*@}"* ]] || FAKE_MANIFEST=""
    printf '%s\n' "${FAKE_MANIFEST:-$manifest}"
    ;;
  trivy)
    subcmd="$1"
    shift
    if [[ "$subcmd" == version ]]; then
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --format|--cache-dir) shift 2 ;;
          --cache-dir=*) shift ;;
          *) exit 91 ;;
        esac
      done
      printf 'INFO\tfake trivy log line\n' >&2
      printf '%s\n' "${FAKE_TRIVY_VERSION:-}"
      exit 0
    fi
    if [[ "$subcmd" == image ]]; then
      if [[ -n "${FAKE_DB_LOCK:-}" ]]; then
        "$REAL_PYTHON" -c "$FAKE_LOCK_PROBE" "$FAKE_DB_LOCK" >> "$FAKE_DB_LOCK.seen"
      fi
      if [[ " $* " == *" --download-db-only "* ]]; then
        [[ -z "${FAKE_DB_EXIT:-}" ]] || exit "$FAKE_DB_EXIT"
        cache=.cache/trivy
        while [[ $# -gt 0 ]]; do
          [[ "$1" != --cache-dir ]] || cache="$2"
          shift
        done
        mkdir -p "$cache/db"
        : > "$cache/db/trivy.db"
        printf '%s\n' "${FAKE_DB_METADATA:-}" > "$cache/db/metadata.json"
        exit 0
      fi
      sbom=0
      [[ " $* " == *" --format spdx-json "* ]] && sbom=1
      out=""
      while [[ $# -gt 0 ]]; do
        if [[ "$1" == "--output" ]]; then
          out="$2"
          shift 2
        else
          shift
        fi
      done
      if [[ "$sbom" == 1 ]]; then
        printf '{"spdxVersion":"SPDX-2.3","packages":[]}\n' > "$out"
        if [[ -n "${FAKE_SBOM_HOLD:-}" ]]; then
          : > "$FAKE_SBOM_HOLD.started"
          for _ in {1..1200}; do
            [[ ! -e "$FAKE_SBOM_HOLD.release" ]] || break
            sleep 0.05
          done
        fi
        exit "${FAKE_SBOM_EXIT:-0}"
      fi
      printf '%b' "${FAKE_TRIVY_LOG:-T\tDEBUG\tstarted\n}" >&2
      cp "$FAKE_TRIVY_REPORT" "$out"
      exit "${FAKE_SCAN_EXIT:-0}"
    elif [[ "$subcmd" == convert ]]; then
      exit_code=0
      severities=""
      report_file=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --exit-code) exit_code="$2"; shift 2 ;;
          --severity) severities="$2"; shift 2 ;;
          --config|--scanners|--format) shift 2 ;;
          *) report_file="$1"; shift ;;
        esac
      done
      if [[ "$exit_code" != "0" && -z "${FAKE_GATES_OFF:-}" ]]; then
        if "$REAL_JQ" -e --arg sev "$severities" '
          ($sev | split(",")) as $allowed
          | [(.Results // [])[] | ((.Vulnerabilities // [])[], (.Secrets // [])[]) | select(.Severity as $s | $allowed | index($s))]
          | length > 0
        ' "$report_file" >/dev/null; then
          exit "$exit_code"
        fi
      fi
      exit 0
    fi
    exit 91
    ;;
  *)
    exit 92
    ;;
esac
"""


# Prints the locks that another process could take now.
FAKE_LOCK_PROBE = """
import fcntl, sys
free = []
for name in ("LOCK_SH", "LOCK_EX"):
    with open(sys.argv[1], "a") as file:
        try:
            fcntl.flock(file, getattr(fcntl, name) | fcntl.LOCK_NB)
            free.append(name)
        except BlockingIOError:
            pass
print(",".join(free) or "none")
"""


def _write_fake_scan_mise(directory: Path) -> Path:
    script = directory / "fake-mise"
    script.write_text(FAKE_SCAN_MISE, encoding="utf-8")
    script.chmod(0o755)
    return script


@pytest.mark.parametrize(
    ("results", "expected_ok"),
    [
        (
            [
                {
                    "Target": "debian",
                    "Class": "os-pkgs",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-1", "Severity": "HIGH"}
                    ],
                }
            ],
            True,
        ),
        (
            [
                {
                    "Target": "debian",
                    "Class": "os-pkgs",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-2", "Severity": "CRITICAL"}
                    ],
                }
            ],
            False,
        ),
        (
            [
                {
                    "Target": "Python",
                    "Class": "lang-pkgs",
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-3", "Severity": "HIGH"}
                    ],
                }
            ],
            False,
        ),
    ],
)
def test_makefile_scan_image_splits_os_and_library_severity_gates(
    tmp_path: Path, results: list[dict[str, Any]], expected_ok: bool
) -> None:
    shutil.copy2(ROOT / "Makefile", tmp_path / "Makefile")
    for name in ("trivy.yaml", "trivy-image-secrets.yaml"):
        shutil.copy2(ROOT / name, tmp_path / name)
    (tmp_path / "tools/scripts").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        ROOT / "tools/scripts/scan-images.sh",
        tmp_path / "tools/scripts/scan-images.sh",
    )
    fake_mise = _write_fake_scan_mise(tmp_path)
    report_path = tmp_path / "fixture-report.json"
    report_path.write_text(json.dumps({"Results": results}), encoding="utf-8")
    log_path = tmp_path / "scan.log"
    env = {
        **os.environ,
        "FAKE_SCAN_LOG": str(log_path),
        "FAKE_TRIVY_REPORT": str(report_path),
        "FAKE_REPO_ROOT": str(tmp_path),
        "REAL_JQ": _tool_binary("jq"),
        "REAL_PYTHON": sys.executable,
        "CI": "true",
    }
    missing = subprocess.run(
        ["make", "-C", str(tmp_path), f"MISE={fake_mise}", "scan-image"],
        env={k: v for k, v in env.items() if k != "IMAGE_REF"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing.returncode != 0
    assert "ERROR: Set IMAGE_REF=<image:tag>" in missing.stderr

    proc = subprocess.run(
        [
            "make",
            "-C",
            str(tmp_path),
            f"MISE={fake_mise}",
            "scan-image",
            "IMAGE_REF=local-scan/test:latest",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if expected_ok:
        assert proc.returncode == 0, proc.stdout + proc.stderr
    else:
        assert proc.returncode != 0, proc.stdout + proc.stderr
    reports_dir = tmp_path / ".cache/trivy/reports"
    assert (list(reports_dir.iterdir()) if reports_dir.exists() else []) == []


_SCAN_REF = "ghcr.io/agent-director/unified-api@sha256:" + "a" * 64
_SCAN_COMMIT = "b" * 40
_SCAN_VERSION = json.dumps(
    {
        "Version": "0.75.0",
        "VulnerabilityDB": {"Version": 2, "UpdatedAt": "2026-12-22T06:00:00.5Z"},
    }
)
_SCAN_POLICY = (
    "no fixable HIGH or CRITICAL library finding, "
    "no fixable CRITICAL OS finding, no HIGH or CRITICAL secret finding in UTF-8 text files "
    "outside base image layers, "
    "AWS sample keys excepted; "
    "package records without a name or version are not checked"
)
_SCAN_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


class _ScanRun(NamedTuple):
    proc: subprocess.CompletedProcess[str]
    log: list[str]
    reports: list[Path]


def _scan_vulns(kind: str, severity: str, count: int = 1) -> dict[str, Any]:
    vulns = [
        {"VulnerabilityID": f"CVE-{n}", "Severity": severity} for n in range(count)
    ]
    return {"Target": kind, "Class": kind, "Vulnerabilities": vulns}


def _scan_secret(kind: str, severity: str) -> dict[str, Any]:
    return {
        "Target": kind,
        "Class": kind,
        "Secrets": [{"RuleID": "rule", "Severity": severity}],
    }


def _run_scan(
    tmp_path: Path,
    *,
    command: str = "scan-image",
    ref: str = _SCAN_REF,
    results: list[dict[str, Any]] | None = None,
    artifact: str | None = None,
    evidence: str | None = None,
    flags: str = "",
    env: dict[str, str | None] | None = None,
    root_file: str | None = None,
    without: str | None = None,
    terminate: bool = False,
) -> _ScanRun:
    """Run scan-images.sh in a sandbox with the fake mise.

    TRIVY_* and SCAN_EVIDENCE_* of the caller's shell are dropped, and CI is set, so that
    no run touches the shared cache in the caller's home. `scan-image` goes
    through make, `scan-local` runs the script itself so that its exit code is seen.
    `terminate` sends SIGTERM to the script alone while it writes the SBOM, and again
    while it removes files.
    """
    repo = tmp_path / "repo"
    (repo / "tools/scripts").mkdir(parents=True, exist_ok=True)
    for rel in (
        "Makefile",
        "trivy.yaml",
        "trivy-image-secrets.yaml",
        "tools/scripts/scan-images.sh",
    ):
        if rel != without:
            shutil.copy2(ROOT / rel, repo / rel)
    if command == "scan-local":
        shutil.copy2(ROOT / "tools/scripts/images.py", repo / "tools/scripts")
    if root_file is not None:
        (repo / root_file).touch()
    fake_mise = _write_fake_scan_mise(tmp_path)
    report = tmp_path / "fixture-report.json"
    report.write_text(
        json.dumps({"ArtifactName": artifact or ref, "Results": results or []}),
        encoding="utf-8",
    )
    log = tmp_path / "scan.log"
    child_env: dict[str, str] = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("TRIVY_", "SCAN_EVIDENCE_"))
        and k not in ("IMAGE_REF", "IMAGE")
    }
    child_env.update(
        FAKE_SCAN_LOG=str(log),
        FAKE_TRIVY_REPORT=str(report),
        FAKE_TRIVY_VERSION=_SCAN_VERSION,
        FAKE_DB_METADATA='{"DownloadedAt": "2026-12-22T07:00:00Z"}',
        FAKE_LOCK_PROBE=FAKE_LOCK_PROBE,
        FAKE_REPO_ROOT=str(repo),
        REAL_JQ=_tool_binary("jq"),
        REAL_PYTHON=sys.executable,
        MISE=str(fake_mise),
        TRIVY_IMAGE_FLAGS=flags,
        CI="true",
    )
    if evidence is not None:
        child_env["SCAN_EVIDENCE_DIR"] = evidence
        child_env["SCAN_EVIDENCE_COMMIT"] = _SCAN_COMMIT
    for key, value in (env or {}).items():
        if value is None:
            child_env.pop(key, None)
        else:
            child_env[key] = value
    if command == "scan-image" and not terminate:
        argv = [
            "make",
            "-C",
            str(repo),
            f"MISE={fake_mise}",
            command,
            f"IMAGE_REF={ref}",
        ]
    else:
        argv = [str(repo / "tools/scripts/scan-images.sh"), command]
    if terminate:
        child_env["IMAGE_REF"] = ref
        hold = tmp_path / "sbom"
        child_env["FAKE_SBOM_HOLD"] = str(hold)
        cleaning = tmp_path / "cleaning"
        shim = tmp_path / "bin"
        shim.mkdir()
        (shim / "rm").write_text(
            f'#!/bin/bash\n: > "{cleaning}"\nsleep 1\nexec /bin/rm "$@"\n',
            encoding="utf-8",
        )
        (shim / "rm").chmod(0o755)
        child_env["PATH"] = f"{shim}{os.pathsep}{child_env['PATH']}"
        with subprocess.Popen(
            argv,
            cwd=repo,
            env=child_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as script:
            while not hold.with_suffix(".started").exists():
                assert script.poll() is None, "the script ended before the SBOM run"
                time.sleep(0.05)
            script.terminate()
            hold.with_suffix(".release").touch()
            while script.poll() is None and not cleaning.exists():
                time.sleep(0.05)
            script.terminate()
            # Also waits for any process the script leaves behind, which holds the pipes.
            out, err = script.communicate(timeout=120)
        proc = subprocess.CompletedProcess(argv, script.returncode, out, err)
    else:
        proc = subprocess.run(
            argv,
            cwd=repo,
            env=child_env,
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
    commands: list[str] = []
    for line in log.read_text(encoding="utf-8").splitlines() if log.exists() else []:
        # a jq program spans several lines; only a command starts a new entry
        if re.match(r"(trivy|jq|uv|docker|crane) ", line) or not commands:
            commands.append(line)
        else:
            commands[-1] += "\n" + line
    reports_dir = repo / ".cache/trivy/reports"
    return _ScanRun(
        proc,
        commands,
        list(reports_dir.iterdir()) if reports_dir.exists() else [],
    )


def _scan_commands(run: _ScanRun, evidence: str | None = None) -> list[str]:
    """The logged commands, without the random names of the temporary reports."""
    lines = [re.sub(r"\.[A-Za-z0-9]{8}(?=\s|$)", ".TMP", line) for line in run.log]
    return [
        line.replace(evidence, "<evidence>") if evidence else line for line in lines
    ]


def _gate_commands(ref: str = _SCAN_REF, flags: str = "") -> list[str]:
    reports = ".cache/trivy/reports"
    extra = f" {flags}" if flags else ""
    jq = 'if .Results then .Results |= map(select(.Class {} "os-pkgs")) else . end'
    convert = "trivy convert --config trivy.yaml --scanners {} --format table"
    image = (
        f"trivy image --config trivy.yaml{extra} --debug --cache-backend memory "
        f"--scanners vuln,secret --secret-config {reports}/secrets.TMP "
        "--pkg-types os,library --severity HIGH,CRITICAL --exit-code 0 "
        f"--format json --output {reports}/full.TMP {ref}"
    )
    lib_gate = (
        f"{convert.format('vuln,secret')} --severity HIGH,CRITICAL --exit-code 1 "
        f"{reports}/lib.TMP"
    )
    os_high = f"{convert.format('vuln')} --severity HIGH --exit-code 0 {reports}/os.TMP"
    os_gate = (
        f"{convert.format('vuln')} --severity CRITICAL --exit-code 1 {reports}/os.TMP"
    )
    return [
        image,
        f"jq {jq.format('!=')} {reports}/full.TMP",
        f"jq {jq.format('==')} {reports}/full.TMP",
        lib_gate,
        os_high,
        os_gate,
    ]


def _lay_out(tmp_path: Path, layout: str) -> str:
    """Prepare the evidence path; return the value for SCAN_EVIDENCE_DIR."""
    target = tmp_path / "evidence dir's"
    if layout == "empty":
        target.mkdir()
    elif layout == "file":
        target.write_text("x", encoding="utf-8")
    elif layout == "dotfile":
        target.mkdir()
        (target / ".hidden").write_text("x", encoding="utf-8")
    elif layout in ("symlink", "symlink/"):
        (tmp_path / "real").mkdir()
        target.symlink_to(tmp_path / "real")
    return str(target) + ("/" if layout.endswith("/") else "")


def test_scan_image_without_evidence_runs_the_gate_commands_only(
    tmp_path: Path,
) -> None:
    run = _run_scan(tmp_path)
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    commands = _scan_commands(run)
    assert commands[0] == f"crane manifest {_SCAN_REF}"
    assert commands[1].startswith("jq -e ")
    assert commands[2:] == _gate_commands()
    assert run.reports == []


def test_scan_image_writes_the_sbom_and_scan_result_through_make(
    tmp_path: Path,
) -> None:
    evidence = _lay_out(tmp_path, "missing")
    flags = "--cache-dir cache --skip-db-update --skip-java-db-update"
    results = [
        _scan_vulns("os-pkgs", "HIGH", 2),
        {"Target": "app", "Class": "lang-pkgs"},
    ]
    run = _run_scan(tmp_path, results=results, evidence=evidence, flags=flags)
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    directory = Path(evidence)
    assert sorted(p.name for p in directory.iterdir()) == [
        "sbom.spdx.json",
        "scan.json",
    ]
    assert run.reports == []

    commands = _scan_commands(run, evidence)
    assert commands[0] == f"crane manifest {_SCAN_REF}"
    assert commands[1].startswith("jq -e ")
    assert commands[2:8] == _gate_commands(flags=flags)
    assert len(commands) == 11
    assert commands[8] == "trivy version --format json --cache-dir cache"
    assert commands[9].startswith("jq -n ")
    assert commands[10] == (
        "trivy image --config trivy.yaml --cache-dir cache --skip-db-update "
        "--skip-java-db-update --cache-backend memory --scanners vuln --format spdx-json --exit-code 0 "
        f"--output <evidence>/.sbom.partial {_SCAN_REF}"
    )
    assert json.loads((directory / "sbom.spdx.json").read_text())["spdxVersion"]

    scan = json.loads((directory / "scan.json").read_text())
    started = scan["metadata"]["scanStartedOn"]
    finished = scan["metadata"]["scanFinishedOn"]
    assert _SCAN_TIME.match(started)
    assert _SCAN_TIME.match(finished)
    assert started <= finished
    expected = {
        "invocation": {"image": _SCAN_REF, "commit": _SCAN_COMMIT},
        "scanner": {
            "uri": "https://github.com/aquasecurity/trivy",
            "version": "0.75.0",
            "db": {
                "uri": "mirror.gcr.io/aquasec/trivy-db:2",
                "version": "2",
                "lastUpdate": "2026-12-22T06:00:00.5Z",
            },
            "result": {
                "policy": _SCAN_POLICY,
                "passed": True,
                "counts": {
                    "library": {"high": 0, "critical": 0},
                    "os": {"high": 2, "critical": 0},
                    "secrets": 0,
                },
            },
        },
        "metadata": {"scanStartedOn": started, "scanFinishedOn": finished},
    }
    # dumps compares the order of the keys as well as their values
    assert json.dumps(scan) == json.dumps(expected)


@pytest.mark.parametrize(
    "results",
    [
        pytest.param([_scan_vulns("lang-pkgs", "HIGH")], id="library-high"),
        pytest.param([_scan_vulns("os-pkgs", "CRITICAL")], id="os-critical"),
        pytest.param([_scan_secret("secret", "HIGH")], id="secret"),
    ],
)
def test_scan_image_evidence_is_not_written_when_a_gate_fails(
    tmp_path: Path, results: list[dict[str, Any]]
) -> None:
    evidence = _lay_out(tmp_path, "missing")
    run = _run_scan(tmp_path, results=results, evidence=evidence)
    assert run.proc.returncode != 0
    assert os.listdir(evidence) == []
    assert not [c for c in run.log if c.startswith("trivy version") or "spdx-json" in c]


@pytest.mark.parametrize(
    "case",
    [
        pytest.param(
            {"env": {"FAKE_TRIVY_VERSION": '{"Version": "0.75.0"}'}}, id="no-database"
        ),
        pytest.param(
            {
                "env": {
                    "FAKE_TRIVY_VERSION": json.dumps(
                        {
                            "Version": "0.75.0",
                            "VulnerabilityDB": {"Version": 2, "UpdatedAt": ""},
                        }
                    )
                }
            },
            id="empty-update-date",
        ),
        pytest.param(
            {"env": {"FAKE_TRIVY_VERSION": "not json"}}, id="version-not-json"
        ),
        pytest.param({"env": {"FAKE_SBOM_EXIT": "3"}}, id="sbom-fails"),
        # findings that a gate let through
        *(
            pytest.param(
                {"results": [finding], "env": {"FAKE_GATES_OFF": "1"}}, id=name
            )
            for name, finding in {
                "library-high": _scan_vulns("lang-pkgs", "HIGH"),
                "library-critical": _scan_vulns("lang-pkgs", "CRITICAL"),
                "os-critical": _scan_vulns("os-pkgs", "CRITICAL"),
                "secret-high": _scan_secret("secret", "HIGH"),
            }.items()
        ),
        pytest.param(
            {"artifact": "ghcr.io/agent-director/other@sha256:" + "c" * 64},
            id="report-of-another-image",
        ),
        pytest.param({"mv_fails_second_time": True}, id="second-rename-fails"),
    ],
)
def test_scan_image_evidence_is_not_left_behind_when_writing_fails(
    tmp_path: Path, case: dict[str, Any]
) -> None:
    evidence = _lay_out(tmp_path, "missing")
    env: dict[str, str | None] = dict(case.get("env", {}))
    if case.get("mv_fails_second_time"):
        shim = tmp_path / "bin"
        shim.mkdir()
        (shim / "mv").write_text(
            '#!/bin/bash\n[[ -e "$MV_SHIM_STATE" ]] && exit 1\n: > "$MV_SHIM_STATE"\n'
            'exec /bin/mv "$@"\n',
            encoding="utf-8",
        )
        (shim / "mv").chmod(0o755)
        env["PATH"] = f"{shim}{os.pathsep}{os.environ['PATH']}"
        env["MV_SHIM_STATE"] = str(tmp_path / "mv-state")
    run = _run_scan(
        tmp_path,
        results=case.get("results"),
        artifact=case.get("artifact"),
        evidence=evidence,
        env=env,
    )
    assert run.proc.returncode != 0
    assert any(c.startswith("trivy version") for c in run.log)
    assert os.listdir(evidence) == []
    assert run.reports == []


def test_scan_image_evidence_is_not_left_behind_when_the_script_is_terminated(
    tmp_path: Path,
) -> None:
    evidence = _lay_out(tmp_path, "missing")
    run = _run_scan(tmp_path, evidence=evidence, terminate=True)
    assert os.listdir(evidence) == []
    assert run.proc.returncode == 143, run.proc.stdout + run.proc.stderr
    assert run.reports == []


@pytest.mark.parametrize(
    ("layout", "change"),
    [
        pytest.param(
            "missing",
            {"ref": "ghcr.io/agent-director/unified-api:latest"},
            id="ref-without-digest",
        ),
        pytest.param("missing", {"ref": _SCAN_REF[:-1]}, id="short-digest"),
        pytest.param(
            "missing",
            {"ref": "ghcr.io/agent-director/unified-api@sha256:" + "A" * 64},
            id="uppercase-digest",
        ),
        pytest.param(
            "missing", {"env": {"SCAN_EVIDENCE_COMMIT": None}}, id="commit-missing"
        ),
        pytest.param(
            "missing", {"env": {"SCAN_EVIDENCE_COMMIT": "b" * 39}}, id="commit-short"
        ),
        pytest.param(
            "missing",
            {"env": {"SCAN_EVIDENCE_COMMIT": "B" * 40}},
            id="commit-uppercase",
        ),
        pytest.param("missing", {"evidence": ""}, id="directory-empty-string"),
        pytest.param("missing", {"evidence": "/"}, id="directory-is-the-root"),
        pytest.param("file", {}, id="directory-is-a-file"),
        pytest.param("symlink", {}, id="directory-is-a-symlink"),
        pytest.param("symlink/", {}, id="directory-is-a-symlink-with-slash"),
        pytest.param("dotfile", {}, id="directory-holds-a-dotfile"),
    ],
)
def test_scan_image_refuses_a_request_evidence_cannot_meet(
    tmp_path: Path, layout: str, change: dict[str, Any]
) -> None:
    run = _run_scan(
        tmp_path,
        ref=change.get("ref", _SCAN_REF),
        evidence=change.get("evidence", _lay_out(tmp_path, layout)),
        flags=change.get("flags", ""),
        env=change.get("env"),
        root_file=change.get("root_file"),
    )
    assert run.proc.returncode != 0
    assert "ERROR" in run.proc.stderr
    assert run.log == []


@pytest.mark.parametrize("evidence", [True, False], ids=["evidence", "gate-only"])
@pytest.mark.parametrize(
    "change",
    [
        pytest.param({"flags": "--ignorefile=x"}, id="flag-ignorefile"),
        pytest.param({"flags": "--skip-dirs app"}, id="flag-skip-dirs"),
        pytest.param({"flags": "--cache-dir"}, id="flag-without-value"),
        pytest.param(
            {"env": {"TRIVY_IGNOREFILE": "sentinel-value"}}, id="exported-ignorefile"
        ),
        pytest.param(
            {"env": {"TRIVY_SKIP_DIRS": "sentinel-value"}}, id="exported-skip-dirs"
        ),
        pytest.param({"root_file": ".trivyignore"}, id="ignore-file"),
        pytest.param({"root_file": ".trivyignore.yaml"}, id="ignore-yaml-file"),
        pytest.param({"root_file": "trivy-secret.yaml"}, id="secret-config"),
    ],
)
def test_every_image_scan_refuses_settings_that_hide_findings(
    tmp_path: Path, change: dict[str, Any], evidence: bool
) -> None:
    directory = _lay_out(tmp_path, "missing") if evidence else None
    run = _run_scan(tmp_path, evidence=directory, **change)
    assert run.proc.returncode != 0
    assert "ERROR" in run.proc.stderr
    assert run.log == []
    assert "sentinel-value" not in run.proc.stdout + run.proc.stderr


def test_scan_local_refuses_exported_settings_before_it_builds(tmp_path: Path) -> None:
    run = _run_scan(tmp_path, command="scan-local", env={"TRIVY_SKIP_DIRS": "app"})
    assert run.proc.returncode != 0
    assert "exported variable TRIVY_SKIP_DIRS" in run.proc.stderr
    assert run.log == []


_OCI = "application/vnd.oci.image"
_AMD64 = {
    "mediaType": f"{_OCI}.manifest.v1+json",
    "platform": {"os": "linux", "architecture": "amd64"},
}
_ARM64 = {**_AMD64, "platform": {"os": "linux", "architecture": "arm64"}}
_UNKNOWN = {**_AMD64, "platform": {"os": "unknown", "architecture": "unknown"}}
_ATTESTATION = {
    **_UNKNOWN,
    "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
}


@pytest.mark.parametrize(
    ("manifest", "accepted"),
    [
        pytest.param({"config": {}, "layers": []}, True, id="plain-image"),
        pytest.param({"manifests": [_AMD64, _ATTESTATION]}, True, id="attested"),
        pytest.param({"manifests": [_AMD64, _ARM64]}, False, id="two-platforms"),
        pytest.param({"manifests": [_AMD64, _UNKNOWN]}, False, id="unknown-entry"),
        pytest.param(
            {
                "manifests": [
                    _AMD64,
                    {**_ARM64, "annotations": _ATTESTATION["annotations"]},
                ]
            },
            False,
            id="platform-marked-as-attestation",
        ),
        pytest.param(
            {"manifests": [{**_AMD64, "mediaType": f"{_OCI}.index.v1+json"}]},
            False,
            id="nested-index",
        ),
        pytest.param({"manifests": [_ATTESTATION]}, False, id="no-image"),
        pytest.param({}, False, id="neither-image-nor-index"),
    ],
)
@pytest.mark.parametrize(
    "kind", ["evidence", "gate-only", "gate-only-tag", "gate-only-local"]
)
def test_an_image_scan_needs_an_image_with_one_platform(
    tmp_path: Path, manifest: dict[str, Any], accepted: bool, kind: str
) -> None:
    evidence = _lay_out(tmp_path, "missing") if kind == "evidence" else None
    tagged = kind in ("gate-only-tag", "gate-only-local")
    run = _run_scan(
        tmp_path,
        ref="ghcr.io/agent-director/unified-api:latest" if tagged else _SCAN_REF,
        evidence=evidence,
        env={
            "FAKE_MANIFEST": json.dumps(manifest),
            "FAKE_INSPECT_EXIT": "0" if kind == "gate-only-local" else "1",
        },
    )
    if kind == "gate-only-local":
        # The local Docker holds one platform, whatever the registry says.
        accepted = True
        assert not [c for c in run.log if c.startswith("crane")]
    scanned = [c for c in run.log if c.startswith("trivy")]
    if accepted:
        assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
        assert scanned
    else:
        assert run.proc.returncode != 0
        assert "exactly one platform" in run.proc.stderr
        assert not scanned
        assert evidence is None or os.listdir(evidence) == []


@pytest.mark.parametrize(
    ("line", "accepted"),
    [
        ("INFO\tDetected OS\tfamily=debian", True),
        ("DEBUG\t[dpkg] Unable to parse the available file\terr=x", True),
        ("WARN\tUsing severities from other vendors for some vulnerabilities.", True),
        ("WARN\t[secret] The size of the scanned file is too large. Use x", True),
        ("WARN\tUnsupported os\tfamily=none", False),
        ("WARN\tUnsupported os\tUsing severities from other vendors", False),
        ("WARN\tVersion matching error\terr=x", False),
        ("ERROR\tUsing severities from other vendors", False),
        ("ERROR\t[secret] Failed to read content during streaming\terr=x", False),
        ("DEBUG\tWalk error\tfile_path=x", False),
        (
            "DEBUG\tWalk error\tfile_path=\tWARN\tUsing severities from other vendors",
            False,
        ),
    ],
)
def test_scan_image_refuses_a_scan_that_logs_trouble(
    tmp_path: Path, line: str, accepted: bool
) -> None:
    evidence = _lay_out(tmp_path, "missing")
    log = f"T\tDEBUG\tstarted\nT\t{line}\n"
    run = _run_scan(tmp_path, evidence=evidence, env={"FAKE_TRIVY_LOG": log})
    assert (run.proc.returncode == 0) is accepted, run.proc.stderr
    assert bool(os.listdir(evidence)) is accepted
    # Trouble is shown even where Trivy itself logs it only for debugging.
    assert (line in run.proc.stderr) is not (accepted and line.startswith("DEBUG"))
    assert run.reports == []


def test_scan_image_handles_nul_bytes_in_trivy_log(tmp_path: Path) -> None:
    log = "T\\tDEBUG\\tstarted\\nT\\tWARN\\tUnsupported os\\tblob\\0000tail\\nT\\tDEBUG\\tblob\\0000tail\\n"
    run = _run_scan(tmp_path, env={"FAKE_TRIVY_LOG": log})
    assert run.proc.returncode != 0
    assert "Unsupported os" in run.proc.stderr


def test_scan_image_prints_fatal_error_when_log_has_nul_bytes(tmp_path: Path) -> None:
    log = "T\\tDEBUG\\tblob\\0000tail\\n2026-12-26T00:00:00Z\\tFATAL\\tFatal error\\n"
    run = _run_scan(tmp_path, env={"FAKE_SCAN_EXIT": "1", "FAKE_TRIVY_LOG": log})
    assert run.proc.returncode != 0
    assert "Fatal error" in run.proc.stderr


def test_scan_image_handles_invalid_utf8_in_trivy_log(tmp_path: Path) -> None:
    log = "T\\tDEBUG\\tstarted\\n\\0377T\\tWARN\\tUnsupported os\\n"
    run = _run_scan(
        tmp_path,
        env={"FAKE_TRIVY_LOG": log, "LC_ALL": "en_US.UTF-8"},
    )
    assert run.proc.returncode != 0
    assert "Unsupported os" in run.proc.stderr


@pytest.mark.parametrize(
    ("flag", "log"),
    [
        ("-aE", "T\tDEBUG\tstarted\n"),
        (
            "-avE",
            "T\tDEBUG\tstarted\nT\tWARN\tUsing severities from other vendors for some vulnerabilities.\n",
        ),
    ],
)
def test_scan_image_fails_when_grep_errors(tmp_path: Path, flag: str, log: str) -> None:
    real_grep = _tool_binary("grep")
    shim = tmp_path / "bin"
    shim.mkdir()
    (shim / "grep").write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f"  *{flag}*) exit 2 ;;\n"
        f'  *) exec "{real_grep}" "$@" ;;\n'
        "esac\n",
        encoding="utf-8",
    )
    (shim / "grep").chmod(0o755)
    run = _run_scan(
        tmp_path,
        env={
            "FAKE_TRIVY_LOG": log,
            "PATH": f"{shim}{os.pathsep}{os.environ['PATH']}",
        },
    )
    assert run.proc.returncode != 0
    assert "grep exit 2" in run.proc.stderr


def test_scan_image_refuses_a_log_it_cannot_read(tmp_path: Path) -> None:
    log = "T\\t\\033[33mWARN\\033[0m\\tUnsupported os\\n"
    run = _run_scan(tmp_path, env={"FAKE_TRIVY_LOG": log})
    assert run.proc.returncode != 0
    assert "unknown format" in run.proc.stderr


def test_scan_image_fails_when_trivy_fails(tmp_path: Path) -> None:
    log = "2026-12-26T00:00:00Z\tFATAL\tFatal error\n"
    run = _run_scan(tmp_path, env={"FAKE_SCAN_EXIT": "1", "FAKE_TRIVY_LOG": log})
    assert run.proc.returncode != 0
    assert "Fatal error" in run.proc.stderr
    assert not [c for c in run.log if c.startswith("trivy convert")]


def _tar(files: dict[str, bytes], *, mode: Literal["w", "w:gz"] = "w") -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode) as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return buffer.getvalue()


def _image_archive(path: Path, layers: list[dict[str, bytes]], base: bool) -> None:
    """Write a `docker save` archive; `base` puts a CMD after the first layer."""
    tars = {hashlib.sha256(tar).hexdigest(): tar for tar in map(_tar, layers)}
    history: list[dict[str, Any]] = [{"created_by": "COPY"} for _ in tars]
    if base:
        history.insert(1, {"created_by": 'CMD ["sh"]', "empty_layer": True})
    config: dict[str, Any] = {
        "architecture": "amd64",
        "os": "linux",
        "config": {},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{name}" for name in tars]},
        "history": history,
    }
    manifest = [{"Config": "config.json", "Layers": [f"{name}.tar" for name in tars]}]
    files = {f"{name}.tar": tar for name, tar in tars.items()}
    files["config.json"] = json.dumps(config).encode()
    files["manifest.json"] = json.dumps(manifest).encode()
    path.write_bytes(_tar(files))


# Runs the real Trivy on $ARCHIVE. The license scanner stands in for the vulnerability
# scanner: it reads the same package lists and needs no database.
_ARCHIVE_MISE = r"""#!/bin/bash
set -euo pipefail
shift 2
cmd="$1"
shift
[[ "$cmd" != docker ]] || exit 0
[[ "$cmd" == trivy ]] || exec "$REAL_JQ" "$@"
if [[ "$1" == image ]]; then
  args=("${@:1:$#-1}")
  exec "$REAL_TRIVY" "${args[@]/#vuln,secret/secret,license}" --input "$ARCHIVE"
fi
exec "$REAL_TRIVY" "$@"
"""


def _scan_archive(
    tmp_path: Path,
    name: str,
    layers: list[dict[str, bytes]],
    base: bool = False,
    stdout: int = subprocess.PIPE,
) -> subprocess.CompletedProcess[str]:
    repo = tmp_path / "repo"
    (repo / "tools/scripts").mkdir(parents=True, exist_ok=True)
    for rel in (
        "trivy.yaml",
        "trivy-image-secrets.yaml",
        "tools/scripts/scan-images.sh",
    ):
        shutil.copy2(ROOT / rel, repo / rel)
    mise = tmp_path / "mise"
    mise.write_text(_ARCHIVE_MISE, encoding="utf-8")
    mise.chmod(0o755)
    archive = tmp_path / f"{name}.tar"
    _image_archive(archive, layers, base)
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("TRIVY_", "SCAN_EVIDENCE_"))
    }
    env.update(
        MISE=str(mise),
        ARCHIVE=str(archive),
        IMAGE_REF="archive",
        REAL_JQ=_tool_binary("jq"),
        REAL_TRIVY=_tool_binary("trivy"),
        TRIVY_IMAGE_FLAGS=f"--cache-dir {tmp_path / 'cache'}",
    )
    return subprocess.run(
        [str(repo / "tools/scripts/scan-images.sh"), "scan-image"],
        cwd=repo,
        env=env,
        stdout=stdout,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


_DEBIAN = {"etc/debian_version": b"13.0\n"}
_DPKG = (
    b"Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\n"
    b"Version: 1:1.3-1\nDescription: x\n\n"
)
_DIST_INFO = "app/lib/python3.14/site-packages/x-1.0.dist-info/METADATA"


@pytest.mark.parametrize(
    ("files", "accepted"),
    [
        pytest.param({**_DEBIAN, "var/lib/dpkg/status": _DPKG}, True, id="readable"),
        pytest.param(
            {**_DEBIAN, "var/lib/dpkg/status": b"no colon\n" * 9}, False, id="garbage"
        ),
        pytest.param(
            {
                **_DEBIAN,
                "var/lib/dpkg/status": _DPKG + _DPKG.replace(b"1:1.3-1", b"@@"),
            },
            False,
            id="one-bad-version",
        ),
        pytest.param(
            {
                **_DEBIAN,
                "var/lib/dpkg/status": b"Package: "
                + b"x" * 5_000_000
                + b"\n\n"
                + _DPKG,
            },
            False,
            id="line-too-long",
        ),
        pytest.param(_DEBIAN, False, id="no-package-list"),
        pytest.param({_DIST_INFO: b"garbage\n"}, False, id="python-metadata"),
        pytest.param(
            {"app/node_modules/x/package.json": b"{broken"}, False, id="node-package"
        ),
    ],
)
def test_scan_image_refuses_package_lists_that_trivy_cannot_read(
    tmp_path: Path, files: dict[str, bytes], accepted: bool
) -> None:
    proc = _scan_archive(tmp_path, "image", [files])
    assert (proc.returncode == 0) is accepted, proc.stdout + proc.stderr
    assert ("could not read everything" in proc.stderr) is not accepted


def test_scan_image_reads_the_log_of_trivy_on_a_terminal(tmp_path: Path) -> None:
    files = {**_DEBIAN, "var/lib/dpkg/status": b"no colon\n" * 9}
    controller, terminal = pty.openpty()
    try:
        proc = _scan_archive(tmp_path, "image", [files], stdout=terminal)
    finally:
        os.close(terminal)
        os.close(controller)
    assert proc.returncode != 0
    assert "could not read everything" in proc.stderr


@pytest.mark.parametrize("secret", [False, True], ids=["clean", "secret-at-the-end"])
def test_scan_image_reads_a_large_text_file_to_its_end(
    tmp_path: Path, secret: bool
) -> None:
    text = b"hello world\n" * 920_000
    if secret:
        text += b'key = "ghp_' + b"a1B2" * 9 + b'"\n'
    proc = _scan_archive(tmp_path, "image", [{"app/large.txt": text}])
    assert "The size of the scanned file is too large" in proc.stderr
    assert (proc.returncode != 0) is secret, proc.stdout + proc.stderr
    assert ("app/large.txt" in proc.stdout) is secret


def test_scan_image_does_not_reuse_a_layer_that_was_a_base_layer(
    tmp_path: Path,
) -> None:
    """The policy text excludes base layers, but only of the image that is scanned."""
    layers = [
        {"app/a.py": b'key = "ghp_' + b"a1B2" * 9 + b'"\n'},
        {"app/b.py": b"print('hello')\n"},
    ]
    as_base = _scan_archive(tmp_path, "with-base", layers, base=True)
    assert as_base.returncode == 0, as_base.stdout + as_base.stderr
    alone = _scan_archive(tmp_path, "without-base", layers)
    assert alone.returncode != 0
    assert "app/a.py" in alone.stdout


def test_scan_image_searches_a_root_file_named_like_the_secret_rules(
    tmp_path: Path,
) -> None:
    secret = b'key = "ghp_' + b"a1B2" * 9 + b'"\n'
    proc = _scan_archive(tmp_path, "image", [{"trivy-image-secrets.yaml": secret}])
    assert proc.returncode != 0
    assert "trivy-image-secrets.yaml" in proc.stdout


@pytest.mark.parametrize(
    ("ref", "layout", "env"),
    [
        pytest.param(
            "localhost:5001/unified-api@sha256:" + "d" * 64,
            "empty",
            {},
            id="local-registry-empty-directory",
        ),
        pytest.param(
            _SCAN_REF, "missing", {"TRIVY_CACHE_DIR": "cache"}, id="cache-dir"
        ),
    ],
)
def test_scan_image_accepts_a_request_evidence_can_meet(
    tmp_path: Path, ref: str, layout: str, env: dict[str, str | None]
) -> None:
    evidence = _lay_out(tmp_path, layout)
    run = _run_scan(tmp_path, ref=ref, evidence=evidence, env=env)
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert sorted(os.listdir(evidence)) == ["sbom.spdx.json", "scan.json"]


def test_scan_image_gives_trivy_version_only_the_cache_dir(tmp_path: Path) -> None:
    evidence = _lay_out(tmp_path, "missing")
    run = _run_scan(
        tmp_path,
        evidence=evidence,
        flags="--cache-dir=cache --skip-db-update --skip-java-db-update",
    )
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert [c for c in run.log if c.startswith("trivy version")] == [
        "trivy version --format json --cache-dir=cache"
    ]


def test_scan_image_policy_text_states_the_gates() -> None:
    script = (ROOT / "tools/scripts/scan-images.sh").read_text(encoding="utf-8")
    script = script.replace("\\\n", " ")
    blocking: dict[str, str] = {}
    for match in re.finditer(
        r'^\s*run trivy convert (?P<args>.*) "\$(?P<report>lib|os)_report"$',
        script,
        re.MULTILINE,
    ):
        if "--exit-code 1" in match["args"]:
            blocking[match["report"]] = match["args"]
    assert sorted(blocking) == ["lib", "os"]

    def option(args: str, name: str) -> str:
        (value,) = re.findall(rf"--{name} (\S+)", args)
        return value

    (image_call,) = re.findall(r"run trivy image [^\n]*--format json", script)
    config = yaml.safe_load((ROOT / "trivy.yaml").read_text(encoding="utf-8"))
    fixable = "fixable " if config["vulnerability"]["ignore-unfixed"] else ""

    def either(severities: str) -> str:
        return " or ".join(severities.split(","))

    library = option(blocking["lib"], "severity")
    assert "secret" in option(blocking["lib"], "scanners").split(",")
    secrets = [
        s for s in option(image_call, "severity").split(",") if s in library.split(",")
    ]
    expected = (
        f"no {fixable}{either(library)} library finding, "
        f"no {fixable}{either(option(blocking['os'], 'severity'))} OS finding, "
        f"no {either(','.join(secrets))} secret finding in UTF-8 text files "
        "outside base image layers, AWS sample keys excepted; "
        "package records without a name or version are not checked"
    )
    (policy,) = re.findall(r'^SCAN_POLICY="([^"]+)"$', script, re.MULTILINE)
    assert policy == expected

    # Each exception to the secret scan is named in the policy text.
    secret_config = yaml.safe_load(
        (ROOT / "trivy-image-secrets.yaml").read_text(encoding="utf-8")
    )
    assert set(secret_config) == {"disable-allow-rules", "skip-patterns", "allow-rules"}
    assert secret_config["skip-patterns"] == []
    assert [set(rule) for rule in secret_config["allow-rules"]] == [
        {"id", "description", "regex"}
    ]
    assert secret_config["allow-rules"][0]["id"] == "aws-sample-keys"

    for name in (".trivyignore", "trivy-secret.yaml"):
        assert not (ROOT / name).exists()
    assert config["vulnerability"] == {"ignore-unfixed": True}
    # The policy text names no skipped path, so an image scan may not skip any.
    assert not re.search(r"--skip-(dirs|files)\b", script)
    # The script sees only its own environment, not what `mise exec` adds.
    mise = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))
    assert [k for k in mise["env"] if k.startswith("TRIVY_")] == ["TRIVY_CACHE_DIR"]

    def keys(node: Any) -> set[str]:
        if isinstance(node, dict):
            return set(node) | {k for v in node.values() for k in keys(v)}
        if isinstance(node, list):
            return {k for v in node for k in keys(v)}
        return set()

    assert not keys(config) & {
        "ignorefile",
        "ignore-file",
        "ignore-policy",
        "vex",
        "secret",
        "skip-dirs",
        "skip-files",
    }


def test_scan_image_needs_the_secret_rules(tmp_path: Path) -> None:
    run = _run_scan(tmp_path, without="trivy-image-secrets.yaml")
    assert run.proc.returncode != 0
    assert "ERROR: trivy-image-secrets.yaml is missing" in run.proc.stderr
    assert run.log == []


def test_image_secret_rules_leave_no_path_out_and_allow_only_aws_sample_keys(
    tmp_path: Path,
) -> None:
    """Runs Trivy on paths that its default rules leave out of the secret scan."""
    token = "ghp_" + "a1B2" * 9
    paths = {
        "app/x.dist-info/a.txt",
        "tests/a.py",
        "app/tests/a.py",
        "app/examples/a.py",
        "app/vendor/a.py",
        "usr/lib/a.conf",
        "usr/share/a.conf",
        "app/locale/a.txt",
        "app/notes.md",
        "opt/yarn-v1.2/a.js",
        "usr/local/go/a.go",
        "usr/local/lib/python3.14/a.py",
        "usr/lib/gems/a.rb",
        "usr/src/wordpress/a.php",
        "var/log/anaconda/a.log",
        "app/node_modules/x/a.js",
        "app/package-lock.json",
        "app/a.svg",
    }
    root = tmp_path / "root"
    contents = dict.fromkeys(paths, token)
    contents["app/examples/key.py"] = "AKIA" + "Q7ZT2MWX4KLP6RBV"
    contents["app/examples/sample.py"] = "AKIA" + "IOSFODNN7EXAMPLE"
    # A sample does not hide the secret around it, nor does the word EXAMPLE.
    contents["app/token.py"] = "ghp_" + "a1B2" * 7 + "cEXAMPLE"
    body = "\n".join(["MIIEpAIBAAKCAQEA" + "a1B2" * 12] * 6)
    label = "RSA PRIVATE" + " KEY-----"
    contents["app/key.pem"] = (
        f"\n-----BEGIN {label}\n{body}\nAKIA" + "IOSFODNN7EXAMPLE"
        f"\n{body}\n-----END {label}\n"
    )
    reported = paths | {"app/examples/key.py", "app/token.py", "app/key.pem"}
    for path, value in contents.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(f'key = "{value}"\n', encoding="utf-8")

    def found(*config: str) -> set[str]:
        env = {k: v for k, v in os.environ.items() if not k.startswith("TRIVY_")}
        result = subprocess.run(
            [
                _tool_binary("trivy"),
                "fs",
                "--skip-version-check",
                "--disable-telemetry",
                "--cache-dir",
                str(tmp_path / "cache"),
                "--scanners",
                "secret",
                "--severity",
                "HIGH,CRITICAL",
                "--format",
                "json",
                *config,
                str(root),
            ],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return {item["Target"] for item in json.loads(result.stdout).get("Results", [])}

    assert not found() & paths
    config = str(ROOT / "trivy-image-secrets.yaml")
    assert found("--secret-config", config) == reported


def test_scan_image_database_uri_is_the_default_of_trivy(tmp_path: Path) -> None:
    script = (ROOT / "tools/scripts/scan-images.sh").read_text(encoding="utf-8")
    (uri,) = re.findall(r'^TRIVY_DB_URI="([^"]+)"$', script, re.MULTILINE)
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRIVY_")}
    help_text = subprocess.run(
        [_tool_binary("trivy"), "image", "--help"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    match = re.search(r"--db-repository strings.*\(default \[([^\],\s]+)", help_text)
    assert match is not None
    assert uri == match[1]
    config = yaml.safe_load((ROOT / "trivy.yaml").read_text(encoding="utf-8"))
    assert "db" not in config


def _lock_command(mode: str) -> str:
    code = "import fcntl, sys; fcntl.flock(9, getattr(fcntl, sys.argv[1]))"
    return f"uv run --no-project python -c {code} {mode}"


def _run_local_scan(
    tmp_path: Path, command: str = "scan-image", **env: str | None
) -> _ScanRun:
    """Run a scan outside CI, with a home in the sandbox and two images to build.

    IMAGE names every image, because the default selection asks git, which would answer
    for the checkout around the sandbox.
    """
    for name in ("frontend", "sandbox"):
        image = tmp_path / "repo/images" / name
        image.mkdir(parents=True)
        (image / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    home = str(tmp_path / "home")
    return _run_scan(
        tmp_path,
        command=command,
        env={"CI": None, "IMAGE": "all", "XDG_CACHE_HOME": None, "HOME": home, **env},
    )


def test_local_scan_links_to_the_shared_database(tmp_path: Path) -> None:
    stale = tmp_path / "repo/.cache/trivy/db"
    stale.mkdir(parents=True)
    (stale / "trivy.db").write_text("private copy", encoding="utf-8")
    run = _run_local_scan(tmp_path)
    assert run.proc.returncode == 0, run.proc.stderr
    shared = tmp_path / "home/.cache/agent-director-platform/trivy"
    # The update names the shared directory, because Trivy replaces a linked one.
    complete = '.DownloadedAt // "0001" | startswith("0001") | not'
    commands = _scan_commands(run)
    assert commands[0] == f"crane manifest {_SCAN_REF}"
    assert commands[2:] == [
        _lock_command("LOCK_EX"),
        f"trivy image --config trivy.yaml --cache-dir {shared} --download-db-only",
        _lock_command("LOCK_SH"),
        f"jq -e {complete} .cache/trivy/db/metadata.json",
        *_gate_commands(),
    ]
    assert stale.is_symlink()
    assert stale.readlink() == shared / "db"
    assert (shared / "db/trivy.db").read_text(encoding="utf-8") == ""


def test_scan_local_scans_every_image_with_the_shared_database(
    tmp_path: Path,
) -> None:
    run = _run_local_scan(tmp_path, "scan-local")
    assert run.proc.returncode == 0, run.proc.stderr
    shared = tmp_path / "home/.cache/agent-director-platform/trivy"
    assert [line for line in run.log if "--download-db-only" in line] == [
        f"trivy image --config trivy.yaml --cache-dir {shared} --download-db-only"
    ]
    for name in ("frontend", "sandbox"):
        worker = tmp_path / "repo/.cache/trivy/workers" / name / "db"
        assert worker.resolve() == (shared / "db").resolve()


def test_scan_with_ci_set_drops_the_link_to_the_shared_database(tmp_path: Path) -> None:
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "trivy.db").write_text("shared", encoding="utf-8")
    cache = tmp_path / "repo/.cache/trivy"
    cache.mkdir(parents=True)
    (cache / "db").symlink_to(shared)
    run = _run_local_scan(tmp_path, "scan-local", CI="true")
    assert run.proc.returncode == 0, run.proc.stderr
    assert not (cache / "db").is_symlink()
    assert (shared / "trivy.db").read_text(encoding="utf-8") == "shared"


@pytest.mark.parametrize(("command", "scans"), [("scan-image", 1), ("scan-local", 2)])
def test_local_scan_holds_the_lock_of_the_shared_database(
    tmp_path: Path, command: str, scans: int
) -> None:
    lock = tmp_path / "home/.cache/agent-director-platform/trivy/lock"
    run = _run_local_scan(tmp_path, command, FAKE_DB_LOCK=str(lock))
    assert run.proc.returncode == 0, run.proc.stderr
    # Nobody may scan during the update. Others may scan, but not update, during the scan.
    seen = Path(f"{lock}.seen").read_text(encoding="utf-8").splitlines()
    assert seen == ["none", *["LOCK_SH"] * scans]


@pytest.mark.parametrize("command", ["scan-image", "scan-local"])
@pytest.mark.parametrize(
    "failure",
    [
        {"FAKE_DB_EXIT": "1"},
        {"FAKE_DB_METADATA": ""},
        {"FAKE_DB_METADATA": "{}"},
        {"FAKE_DB_METADATA": '{"DownloadedAt": "0001-01-01T00:00:00Z"}'},
    ],
    ids=["update-fails", "no-metadata", "no-time", "zero-time"],
)
def test_local_scan_fails_without_a_complete_shared_database(
    tmp_path: Path, command: str, failure: dict[str, str]
) -> None:
    run = _run_local_scan(tmp_path, command, **failure)
    assert run.proc.returncode != 0
    assert not [line for line in run.log if "--scanners" in line]


def test_local_scan_with_its_own_cache_directory_leaves_the_shared_one_alone(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    flags = "--cache-dir own"
    run = _run_scan(
        tmp_path,
        flags=flags,
        env={"CI": None, "XDG_CACHE_HOME": None, "HOME": str(home)},
    )
    assert run.proc.returncode == 0, run.proc.stderr
    assert _scan_commands(run)[2:] == _gate_commands(flags=flags)
    assert not home.exists()


def test_scan_local_refuses_scan_evidence_and_runs_nothing(tmp_path: Path) -> None:
    run = _run_scan(tmp_path, command="scan-local", evidence=str(tmp_path / "evidence"))
    assert run.proc.returncode == 2
    assert "SCAN_EVIDENCE_DIR" in run.proc.stderr
    assert run.log == []


def test_makefile_scan_local_affected_selection_and_ci_sequential_wait(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    origin = tmp_path / "origin.git"
    repo.mkdir()
    subprocess.run(
        ["git", "init", "--bare", str(origin)], check=True, capture_output=True
    )
    subprocess.run(
        ["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"], cwd=repo, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)

    shutil.copy2(ROOT / "Makefile", repo / "Makefile")
    for name in ("trivy.yaml", "trivy-image-secrets.yaml"):
        shutil.copy2(ROOT / name, repo / name)
    (repo / "tools/scripts").mkdir(parents=True)
    shutil.copy2(ROOT / "tools/scripts/images.py", repo / "tools/scripts/images.py")
    shutil.copy2(
        ROOT / "tools/scripts/scan-images.sh", repo / "tools/scripts/scan-images.sh"
    )
    for name in ("unified-api", "platform-worker", "sandbox", "frontend"):
        img_dir = repo / "images" / name
        img_dir.mkdir(parents=True)
        (img_dir / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    for rel in (
        "apps/core/pyproject.toml",
        "apps/sandbox-exec/pyproject.toml",
        "apps/ui/package.json",
    ):
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# initial\n", encoding="utf-8")

    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(
        ["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "remote", "add", "origin", str(origin)], cwd=repo, check=True
    )
    subprocess.run(
        ["git", "push", "-u", "origin", "main"],
        cwd=repo,
        check=True,
        capture_output=True,
    )

    fake_mise = _write_fake_scan_mise(tmp_path)
    report_path = tmp_path / "clean-report.json"
    report_path.write_text(json.dumps({"Results": []}), encoding="utf-8")
    log_path = tmp_path / "scan.log"
    env = {
        **os.environ,
        "FAKE_SCAN_LOG": str(log_path),
        "FAKE_TRIVY_REPORT": str(report_path),
        "FAKE_REPO_ROOT": str(repo),
        "REAL_JQ": _tool_binary("jq"),
        "REAL_PYTHON": sys.executable,
        "CI": "true",
    }

    clean = subprocess.run(
        ["make", "-C", str(repo), f"MISE={fake_mise}", "scan-local"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert clean.returncode == 0, clean.stdout + clean.stderr
    assert "No image or runtime dependency files modified" in clean.stdout

    subprocess.run(
        ["git", "checkout", "-b", "feature"], cwd=repo, check=True, capture_output=True
    )
    (repo / "apps/sandbox-exec/pyproject.toml").write_text(
        "# changed\n", encoding="utf-8"
    )
    subprocess.run(
        ["git", "add", "apps/sandbox-exec/pyproject.toml"], cwd=repo, check=True
    )
    subprocess.run(
        ["git", "commit", "-m", "change sandbox pyproject"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "push", "-u", "origin", "feature"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    (repo / "apps/ui/package.json").write_text("# dirty ui\n", encoding="utf-8")

    affected = subprocess.run(
        ["make", "-C", str(repo), f"MISE={fake_mise}", "scan-local"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert affected.returncode == 0, affected.stdout + affected.stderr
    for expected_image in ("unified-api", "platform-worker", "sandbox", "frontend"):
        assert f"PASS {expected_image}" in affected.stdout

    # A change to the scan settings alone selects every image.
    subprocess.run(
        ["git", "checkout", "-f", "main"], cwd=repo, check=True, capture_output=True
    )
    for settings in ("trivy.yaml", "trivy-image-secrets.yaml"):
        original = (repo / settings).read_text(encoding="utf-8")
        (repo / settings).write_text(original + "# changed\n", encoding="utf-8")
        selected = subprocess.run(
            ["make", "-C", str(repo), f"MISE={fake_mise}", "scan-local"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert selected.returncode == 0, selected.stdout + selected.stderr
        for expected_image in ("unified-api", "platform-worker", "sandbox", "frontend"):
            assert f"PASS {expected_image}" in selected.stdout, settings
        (repo / settings).write_text(original, encoding="utf-8")

    unknown = subprocess.run(
        [
            "make",
            "-C",
            str(repo),
            f"MISE={fake_mise}",
            "scan-local",
            "IMAGE=does-not-exist",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert unknown.returncode == 2
    assert "ERROR: Unknown image selection: does-not-exist" in unknown.stderr


def test_scan_local_scans_all_images_when_only_branch_upstream_exists(
    tmp_path: Path,
) -> None:
    """Without upstream/main or origin/main, scan-local must not diff against @{upstream}."""
    repo = tmp_path / "repo"
    origin = tmp_path / "origin.git"
    repo.mkdir()
    _git(tmp_path, "init", "--bare", str(origin))
    _git(repo, "init", "-b", "feature")

    (repo / "tools/scripts").mkdir(parents=True)
    for rel in (
        "Makefile",
        "trivy.yaml",
        "trivy-image-secrets.yaml",
        "tools/scripts/images.py",
        "tools/scripts/scan-images.sh",
    ):
        shutil.copy2(ROOT / rel, repo / rel)
    for name in ("unified-api", "sandbox"):
        img_dir = repo / "images" / name
        img_dir.mkdir(parents=True)
        (img_dir / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    _git(repo, "remote", "add", "origin", str(origin))
    _git(repo, "push", "-u", "origin", "feature")

    # Modify a Dockerfile, commit, and push so @{upstream} == HEAD and the tree is clean.
    (repo / "images/sandbox/Dockerfile").write_text(
        "FROM scratch\nLABEL test=1\n", encoding="utf-8"
    )
    _git(repo, "add", "images/sandbox/Dockerfile")
    _git(repo, "commit", "-m", "change sandbox")
    _git(repo, "push")
    assert _git(repo, "status", "--porcelain") == ""

    run = _run_scan(
        tmp_path,
        command="scan-local",
        env={**GIT_ENV, "GIT_DIR": None, "GIT_INDEX_FILE": None},
    )
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "No image or runtime dependency files modified" not in run.proc.stdout
    for expected_image in ("unified-api", "sandbox"):
        assert f"PASS {expected_image}" in run.proc.stdout


def test_scan_local_scans_all_images_when_git_diff_has_no_merge_base(
    tmp_path: Path,
) -> None:
    """When origin/main exists but git diff fails (no merge base), scan-local scans all images."""
    repo = tmp_path / "repo"
    origin = tmp_path / "origin.git"
    repo.mkdir()
    _git(tmp_path, "init", "--bare", str(origin))
    _git(repo, "init", "-b", "main")

    (repo / "tools/scripts").mkdir(parents=True)
    for rel in (
        "Makefile",
        "trivy.yaml",
        "trivy-image-secrets.yaml",
        "tools/scripts/images.py",
        "tools/scripts/scan-images.sh",
    ):
        shutil.copy2(ROOT / rel, repo / rel)
    for name in ("unified-api", "sandbox"):
        img_dir = repo / "images" / name
        img_dir.mkdir(parents=True)
        (img_dir / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "init")
    _git(repo, "remote", "add", "origin", str(origin))
    _git(repo, "push", "-u", "origin", "main")

    # Switch to an unrelated orphan history so origin/main exists but
    # `git diff --name-only origin/main...HEAD` exits 128 (no merge base).
    _git(repo, "checkout", "--orphan", "unrelated")
    _git(repo, "commit", "-m", "unrelated root")
    assert _git(repo, "status", "--porcelain") == ""

    run = _run_scan(
        tmp_path,
        command="scan-local",
        env={**GIT_ENV, "GIT_DIR": None, "GIT_INDEX_FILE": None},
    )
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert "No image or runtime dependency files modified" not in run.proc.stdout
    for expected_image in ("unified-api", "sandbox"):
        assert f"PASS {expected_image}" in run.proc.stdout


def test_trivy_yaml_cache_dir_takes_effect_without_env_var(tmp_path: Path) -> None:
    """trivy.yaml must direct Trivy to .cache/trivy even when TRIVY_CACHE_DIR is unset."""
    shutil.copy2(ROOT / "trivy.yaml", tmp_path / "trivy.yaml")
    db_dir = tmp_path / ".cache/trivy/db"
    db_dir.mkdir(parents=True)
    sentinel_updated = "2026-01-02T03:04:05Z"
    (db_dir / "metadata.json").write_text(
        json.dumps(
            {
                "Version": 2,
                "NextUpdate": "2099-01-01T00:00:00Z",
                "UpdatedAt": sentinel_updated,
                "DownloadedAt": sentinel_updated,
            }
        ),
        encoding="utf-8",
    )
    empty_home = tmp_path / "home"
    empty_home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRIVY_")}
    env["HOME"] = str(empty_home)
    env["XDG_CACHE_HOME"] = str(empty_home / ".cache")

    proc = subprocess.run(
        [
            _tool_binary("trivy"),
            "version",
            "--config",
            "trivy.yaml",
            "--format",
            "json",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    info = json.loads(proc.stdout)
    assert info.get("VulnerabilityDB", {}).get("UpdatedAt") == sentinel_updated


def test_scan_image_mktemp_templates_expand_under_bsd_mktemp(tmp_path: Path) -> None:
    """BSD mktemp only expands trailing X's; parallel scans must not collide."""
    bsd_bin = tmp_path / "bsd-bin"
    bsd_bin.mkdir()
    mktemp_shim = bsd_bin / "mktemp"
    mktemp_shim.write_text(
        f"#!{sys.executable}\n"
        "import os, random, string, sys\n"
        "template = sys.argv[-1]\n"
        "if template.endswith('XXXXXX'):\n"
        "    prefix = template.rstrip('X')\n"
        "    n = len(template) - len(prefix)\n"
        "    for _ in range(100):\n"
        "        suffix = ''.join(random.choices(string.ascii_letters + string.digits, k=n))\n"
        "        path = prefix + suffix\n"
        "        try:\n"
        "            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)\n"
        "            os.close(fd)\n"
        "            print(path)\n"
        "            sys.exit(0)\n"
        "        except FileExistsError:\n"
        "            continue\n"
        "    sys.exit(1)\n"
        "# BSD mktemp does not expand non-trailing X's.\n"
        "try:\n"
        "    fd = os.open(template, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)\n"
        "    os.close(fd)\n"
        "    print(template)\n"
        "except FileExistsError:\n"
        "    print(f'mktemp: mkstemp failed on {template}: File exists', file=sys.stderr)\n"
        "    sys.exit(1)\n",
        encoding="utf-8",
    )
    mktemp_shim.chmod(0o755)
    shim_path = f"{bsd_bin}{os.pathsep}{os.environ['PATH']}"

    run = _run_scan(tmp_path, env={"PATH": shim_path})
    assert run.proc.returncode == 0, run.proc.stdout + run.proc.stderr
    assert all("XXXXXXXX" not in line for line in run.log), run.log

    # Two parallel scan-local workers must both succeed without colliding on report files.
    parallel_root = tmp_path / "parallel"
    parallel_root.mkdir()
    # Pre-seed the legacy unexpanded .json names so reverting to them collides deterministically.
    reports_dir = parallel_root / "repo/.cache/trivy/reports"
    reports_dir.mkdir(parents=True)
    for literal in ("full.XXXXXXXX.json", "lib.XXXXXXXX.json", "os.XXXXXXXX.json"):
        (reports_dir / literal).touch()

    parallel = _run_local_scan(parallel_root, "scan-local", PATH=shim_path)
    assert parallel.proc.returncode == 0, parallel.proc.stdout + parallel.proc.stderr
    assert "PASS frontend" in parallel.proc.stdout
    assert "PASS sandbox" in parallel.proc.stdout
    assert all("XXXXXXXX" not in line for line in parallel.log), parallel.log


def test_ripwire_toolchain_makefile_and_graphify_nx_mcp_removal() -> None:
    mise_cfg = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))
    min_version = tuple(int(part) for part in mise_cfg["min_version"].split("."))
    assert min_version >= (2026, 10, 8)
    assert mise_cfg["env"]["RIPWIRE_CACHE_DIR"] == "{{ config_root }}/.cache"

    expected_platforms = ["linux-arm64", "linux-x64", "macos-arm64"]
    assert mise_cfg["settings"]["lockfile_platforms"] == expected_platforms

    tools_cfg = mise_cfg["tools"]
    assert "github:redhat-et/ripwire" in tools_cfg
    entry = _assert_mise_tool_locked("github:redhat-et/ripwire")
    assert entry["backend"] == "github:redhat-et/ripwire"
    assert entry.get("unsupported_platforms", []) == []

    for platform in expected_platforms:
        checksum = entry[f"platforms.{platform}"]["checksum"]
        assert isinstance(checksum, str) and bool(checksum.strip())

    makefile_text = (ROOT / "Makefile").read_text(encoding="utf-8")
    setup_match = re.search(
        r"^setup:\n((?:\t[^\n]*\n?)+)",
        makefile_text,
        flags=re.MULTILINE,
    )
    assert setup_match is not None, "Missing Makefile target: setup"
    setup_lines = [line.lstrip("\t") for line in setup_match.group(1).splitlines()]
    assert "@mkdir -p .cache" in setup_lines
    phony_targets = {
        token
        for line in re.findall(r"^\.PHONY:\s*(.+)$", makefile_text, flags=re.MULTILINE)
        for token in line.split()
    }
    expected_targets = {
        "map": "$(RUN) ripwire . --legend=dict --top-k=25",
        "quality-delta": "$(RUN) ripwire . --quality-delta --legend=dict",
        "quality-panel": "$(RUN) ripwire . --quality-panel --ignore-tests --limit=15 --legend=dict",
        "test-gate": "$(RUN) ripwire . --test-gate --legend=dict",
    }
    assert set(expected_targets).issubset(phony_targets)
    for target, expected_cmd in expected_targets.items():
        match = re.search(
            rf"^{re.escape(target)}:\n((?:\t[^\n]*\n?)+)",
            makefile_text,
            flags=re.MULTILINE,
        )
        assert match is not None, f"Missing Makefile target: {target}"
        recipe_lines = [line.lstrip("\t") for line in match.group(1).splitlines()]
        assert recipe_lines == ["@mkdir -p .cache", expected_cmd]

    assert not re.search(
        r"^\s*graphify(?:-fetch)?\s*:", makefile_text, flags=re.MULTILINE
    )
    assert not re.search(
        r"^\s*GRAPHIFY(?:_BACKEND)?\s*[:?]?=", makefile_text, flags=re.MULTILINE
    )

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "graphify" not in pyproject["dependency-groups"]
    assert (
        "graphify-out"
        not in pyproject["tool"]["pytest"]["ini_options"]["norecursedirs"]
    )
    assert "graphify-out/**" not in pyproject["tool"]["pyrefly"]["project-excludes"]

    for removed_path in (
        ".graphifyignore",
        ".github/workflows/graphify-brain-refresh.yaml",
        "tools/scripts/fetch-graphify-brain.sh",
    ):
        assert not (ROOT / removed_path).exists(), f"{removed_path} should be removed"

    root_pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    assert "nx-mcp" not in root_pkg["devDependencies"]
    assert "nx" in root_pkg["devDependencies"]

    pnpm_ws = yaml.safe_load((ROOT / "pnpm-workspace.yaml").read_text(encoding="utf-8"))
    assert "nx-mcp" not in pnpm_ws["allowBuilds"]


def test_ripwire_makefile_targets_execute_and_propagate_exit_codes(
    tmp_path: Path,
) -> None:
    ripwire_bin = _tool_binary("ripwire")
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(
        ["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"], cwd=repo, check=True
    )
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)

    shutil.copy2(ROOT / "Makefile", repo / "Makefile")
    (repo / "pkg").mkdir()
    (repo / "pkg/math_ops.py").write_text(
        "def add(a: int, b: int) -> int:\n"
        "    return a + b\n\n\n"
        "def multiply(a: int, b: int) -> int:\n"
        "    return a * b\n",
        encoding="utf-8",
    )
    (repo / "tests").mkdir()
    (repo / "tests/test_math_ops.py").write_text(
        "from pkg.math_ops import add\n\n\n"
        "def test_add() -> None:\n"
        "    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"],
        cwd=repo,
        check=True,
        capture_output=True,
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake_mise = bin_dir / "mise"
    fake_mise.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        'if [[ "${1:-}" == "exec" && "${2:-}" == "--" && "${3:-}" == "ripwire" ]]; then\n'
        "  shift 3\n"
        '  exec "$REAL_RIPWIRE" "$@"\n'
        "fi\n"
        'echo "unexpected mise invocation: $*" >&2\n'
        "exit 1\n",
        encoding="utf-8",
    )
    fake_mise.chmod(0o755)

    env = {
        **os.environ,
        "REAL_RIPWIRE": ripwire_bin,
        "RIPWIRE_CACHE_DIR": str(repo / ".cache"),
    }

    def _run_make(target: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["make", "-C", str(repo), f"MISE={fake_mise}", target],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    assert not (repo / ".cache").exists()

    map_proc = _run_make("map")
    assert map_proc.returncode == 0, map_proc.stdout + map_proc.stderr
    assert (repo / ".cache/ripwire").is_dir()
    assert "math_ops.py" in map_proc.stdout

    panel_proc = _run_make("quality-panel")
    assert panel_proc.returncode == 0, panel_proc.stdout + panel_proc.stderr
    assert "<quality_panel" in panel_proc.stdout
    assert "test_math_ops.py" not in panel_proc.stdout

    delta_proc = _run_make("quality-delta")
    assert delta_proc.returncode == 0, delta_proc.stdout + delta_proc.stderr
    assert "<quality-delta" in delta_proc.stdout

    clean_gate = _run_make("test-gate")
    assert clean_gate.returncode == 0, clean_gate.stdout + clean_gate.stderr

    (repo / "pkg/math_ops.py").write_text(
        "def add(a: int, b: int) -> int:\n"
        "    return a + b + 0\n\n\n"
        "def multiply(a: int, b: int) -> int:\n"
        "    return a * b + 1\n",
        encoding="utf-8",
    )
    # Ripwire exits 4 on open test obligations; GNU Make maps non-zero recipe exits to 2.
    direct_gate = subprocess.run(
        [ripwire_bin, ".", "--test-gate", "--legend=dict"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert direct_gate.returncode == 4, direct_gate.stdout + direct_gate.stderr

    dirty_gate = _run_make("test-gate")
    assert dirty_gate.returncode == 2, dirty_gate.stdout + dirty_gate.stderr
    assert "<test-gate" in dirty_gate.stdout
    assert "test_math_ops.py" in dirty_gate.stdout
    assert "Error 4" in dirty_gate.stderr


MOCK_TAILNET_DIRECTORY = ROOT / "tests/integration/tailnet"
MOCK_HEADSCALE = "docker.io/headscale/headscale"


def _mock_manifests() -> list[str]:
    """The files of the mock tailnet that hold Kubernetes objects, relative to ROOT."""
    manifests = []
    for path in sorted(MOCK_TAILNET_DIRECTORY.glob("*.yaml")):
        documents = [
            document for document in yaml.safe_load_all(path.read_text()) if document
        ]
        if documents and all(
            isinstance(document, dict) and {"apiVersion", "kind"} <= set(document)
            for document in documents
        ):
            manifests.append(path.relative_to(ROOT).as_posix())
    return manifests


def _make_commands(target: str) -> list[list[str]]:
    result = subprocess.run(
        ["make", "--dry-run", "--no-print-directory", "-C", str(ROOT), target],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    text = result.stdout.replace("\\\n", " ")
    return [shlex.split(line) for line in text.splitlines() if line.strip()]


def test_scan_images_image_affected_covers_db_and_scanner_configs() -> None:
    """Verify image_affected() in tools/scripts/scan-images.sh matches DB and scanner files."""
    script_path = ROOT / "tools/scripts/scan-images.sh"
    images = (
        ("unified-api", "images/unified-api/Dockerfile"),
        ("platform-worker", "images/platform-worker/Dockerfile"),
        ("sandbox", "images/sandbox/Dockerfile"),
        ("db-migrator", "images/db-migrator/Dockerfile"),
        ("frontend", "images/frontend/Dockerfile"),
    )
    cases = (
        ("trivy-secret.yaml", {name for name, _ in images}),
        (".trivyignore", {name for name, _ in images}),
        (".trivyignore.yaml", {name for name, _ in images}),
        ("tools/scripts/scan-images.sh", {name for name, _ in images}),
        ("tools/scripts/images.py", {name for name, _ in images}),
        (
            "libs/db/pyproject.toml",
            {"unified-api", "platform-worker", "db-migrator"},
        ),
        ("apps/sandbox-exec/sandbox_exec/runner.py", {"sandbox"}),
        ("images/sandbox/sandbox-exec", {"sandbox"}),
        (
            "libs/db/agent_director_db/SCHEMA_HEAD",
            {"platform-worker", "db-migrator"},
        ),
        (
            "libs/db/agent_director_db/base.py",
            {"platform-worker", "db-migrator"},
        ),
        ("docs/adr/009-release-and-promotion.md", set()),
    )
    probe_lines = [
        f"source <(sed '/^cmd=/,$d' {shlex.quote(str(script_path))})",
    ]
    for diff_file, _ in cases:
        for name, dockerfile in images:
            probe_lines.append(
                f"if image_affected {shlex.quote(name)} {shlex.quote(dockerfile)} {shlex.quote(diff_file)}; "
                f"then printf '%s\\t%s\\n' {shlex.quote(diff_file)} {shlex.quote(name)}; fi"
            )
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", "\n".join(probe_lines)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    actual: dict[str, set[str]] = {diff_file: set() for diff_file, _ in cases}
    for line in result.stdout.splitlines():
        if "\t" in line:
            diff_file, name = line.split("\t", 1)
            actual[diff_file].add(name)
    for diff_file, expected in cases:
        assert actual[diff_file] == expected, diff_file


def _manifest_runs(target: str) -> list[list[str]]:
    return [
        command
        for command in _make_commands(target)
        if any(token.startswith("tests/integration/tailnet/") for token in command)
    ]


MOCK_TAILNET_OTHER_FILES = {
    "client.Caddyfile",
    "config.yaml",
    "policy.hujson",
    "values.yaml",
}


def test_every_file_of_the_mock_tailnet_directory_is_a_manifest_or_a_known_other() -> (
    None
):
    assert _mock_manifests() == [
        "tests/integration/tailnet/client.yaml",
        "tests/integration/tailnet/headscale.yaml",
        "tests/integration/tailnet/peer-policy.yaml",
    ]
    entries = sorted(MOCK_TAILNET_DIRECTORY.iterdir())
    assert all(entry.is_file() for entry in entries), entries
    assert {entry.name for entry in entries} == {
        Path(manifest).name for manifest in _mock_manifests()
    } | MOCK_TAILNET_OTHER_FILES


SOFT_FAIL_TOKENS = {
    "|",
    "||",
    "&&",
    ";",
    "true",
    "false",
    "-ignore-missing-schemas",
    "--ignore-missing-schemas",
}


@pytest.mark.parametrize(
    ("target", "tool"),
    [
        ("lint-kubernetes", "kube-linter"),
        ("check-schema", "kubeconform"),
        ("lint-checkov", "checkov"),
    ],
)
def test_each_lint_recipe_reads_every_mock_tailnet_manifest_in_one_run(
    target: str, tool: str
) -> None:
    manifests = set(_mock_manifests())
    runs = _manifest_runs(target)
    assert len(runs) == 1, runs
    command = runs[0]
    assert {
        token for token in command if token.startswith("tests/integration/tailnet/")
    } == manifests
    assert any(token.split("@")[0] == tool for token in command), command
    assert not SOFT_FAIL_TOKENS & set(command), command
    assert not [token for token in command if token.startswith("--soft-fail")]
    if tool == "kube-linter":
        assert command[command.index("--config") + 1] == ".kube-linter.yaml"
    elif tool == "kubeconform":
        assert "-strict" in command
        assert [token for token in command if token.startswith("-skip")] == ["-skip"]
        assert command[command.index("-skip") + 1] == "KataConfig"
    else:
        assert command[command.index("--framework") + 1] == "kubernetes"
        assert command[command.index("--config-file") + 1] == ".checkov.yaml"
        assert not [token for token in command if token.startswith("--skip")]
        assert all(
            command[index - 1] == "-f"
            for index, token in enumerate(command)
            if token in manifests
        )


def test_the_mock_tailnet_manifests_are_named_once_in_the_makefile() -> None:
    makefile = (ROOT / "Makefile").read_text()
    definition = re.search(r"^MOCK_TAILNET_MANIFESTS := (.+)$", makefile, re.MULTILINE)
    assert definition is not None
    assert sorted(definition.group(1).split()) == _mock_manifests()
    assert makefile.count("tests/integration/tailnet/") == len(_mock_manifests())
    for target in ("lint-kubernetes", "check-schema", "lint-checkov"):
        recipe = re.search(rf"^{target}:.*\n((?:\t.*\n)+)", makefile, re.MULTILINE)
        assert recipe is not None, target
        assert recipe.group(1).count("$(MOCK_TAILNET_MANIFESTS)") == 1, target
    assert makefile.count("$(MOCK_TAILNET_MANIFESTS)") == 3


def test_lint_hooks_and_the_charts_nx_target_watch_the_mock_tailnet() -> None:
    hooks = {
        hook["id"]: hook
        for repo in tomllib.loads((ROOT / "prek.toml").read_text())["repos"]
        for hook in repo["hooks"]
    }
    for hook_id in ("checkov", "kube-linter", "kubeconform"):
        pattern = re.compile(hooks[hook_id]["files"])
        for manifest in _mock_manifests():
            assert pattern.search(manifest), (hook_id, manifest)
        assert not pattern.search("tests/integration/unrelated.yaml"), hook_id
    inputs = json.loads((ROOT / "charts/project.json").read_text())["targets"]["lint"][
        "inputs"
    ]
    assert "{workspaceRoot}/tests/integration/tailnet/**/*" in inputs


def test_infra_ci_scans_the_mock_tailnet_images_after_the_iac_scan() -> None:
    steps = yaml.safe_load((ROOT / ".github/workflows/infra-ci.yml").read_text())[
        "jobs"
    ]["scan-and-lint"]["steps"]
    commands = [step.get("run") for step in steps]
    assert commands.count("make scan-mock-images") == 1
    assert commands.index("make scan-mock-images") > commands.index("make scan-iac")
    step = steps[commands.index("make scan-mock-images")]
    assert not step.get("continue-on-error")
    assert "if" not in step


FAKE_MOCK_SCAN_MISE = r"""#!/bin/bash
set -euo pipefail
if [[ "$1" == exec && "$2" == -- && "$3" == uv ]]; then
  printf '%s\n' "$*" >> "$FAKE_SCAN_LOG"
  [[ -n "${FAKE_MOCK_IMAGES+x}" ]] || exit 3
  [[ -z "$FAKE_MOCK_IMAGES" ]] || printf '%s\n' "$FAKE_MOCK_IMAGES"
  exit 0
fi
if [[ "$1" == exec && "$2" == -- && "$3" == trivy && "$4" == image ]]; then
  report="$FAKE_TRIVY_REPORT"
  [[ "${@: -1}" != "${FAKE_BAD_IMAGE:-}" ]] || report="$FAKE_BAD_REPORT"
  FAKE_TRIVY_REPORT="$report" exec "$FAKE_SCAN_MISE" "$@"
fi
exec "$FAKE_SCAN_MISE" "$@"
"""

MOCK_SCAN_IMAGES = (
    "docker.io/example/control:v1.2.3@sha256:" + "ab" * 32,
    "docker.io/example/other:v4.5.6@sha256:" + "cd" * 32,
)
HIGH_LIBRARY_FINDING = [
    {
        "Target": "Go",
        "Class": "lang-pkgs",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH"}],
    }
]
CRITICAL_OS_FINDING = [
    {
        "Target": "debian",
        "Class": "os-pkgs",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2", "Severity": "CRITICAL"}],
    }
]


@pytest.mark.parametrize(
    ("findings", "bad_index", "listing", "expected_ok"),
    [
        pytest.param([], None, MOCK_SCAN_IMAGES, True, id="clean"),
        pytest.param(
            HIGH_LIBRARY_FINDING, 0, MOCK_SCAN_IMAGES, False, id="bad-then-good"
        ),
        pytest.param(
            HIGH_LIBRARY_FINDING, 1, MOCK_SCAN_IMAGES, False, id="good-then-bad"
        ),
        pytest.param(
            CRITICAL_OS_FINDING, 0, MOCK_SCAN_IMAGES, False, id="critical-os-first"
        ),
        pytest.param([], None, (), False, id="empty-listing"),
        pytest.param([], None, None, False, id="listing-fails"),
    ],
)
@pytest.mark.parametrize(
    "caller_asks_for_evidence", [False, True], ids=["plain", "evidence-in-env"]
)
def test_makefile_scan_mock_images_scans_every_listed_image_and_fails_like_scan_image(
    tmp_path: Path,
    findings: list[dict[str, Any]],
    bad_index: int | None,
    listing: tuple[str, ...] | None,
    expected_ok: bool,
    caller_asks_for_evidence: bool,
) -> None:
    shutil.copy2(ROOT / "Makefile", tmp_path / "Makefile")
    for name in ("trivy.yaml", "trivy-image-secrets.yaml"):
        shutil.copy2(ROOT / name, tmp_path / name)
    (tmp_path / "tools/scripts").mkdir(parents=True)
    shutil.copy2(
        ROOT / "tools/scripts/scan-images.sh",
        tmp_path / "tools/scripts/scan-images.sh",
    )
    fake_mise = tmp_path / "fake-mock-mise"
    fake_mise.write_text(FAKE_MOCK_SCAN_MISE, encoding="utf-8")
    fake_mise.chmod(0o755)
    clean_report = tmp_path / "clean-report.json"
    clean_report.write_text(json.dumps({"Results": []}), encoding="utf-8")
    bad_report = tmp_path / "bad-report.json"
    bad_report.write_text(json.dumps({"Results": findings}), encoding="utf-8")
    log_path = tmp_path / "scan.log"
    env = {
        **os.environ,
        "FAKE_SCAN_LOG": str(log_path),
        "FAKE_SCAN_MISE": str(_write_fake_scan_mise(tmp_path)),
        "FAKE_TRIVY_REPORT": str(clean_report),
        "FAKE_BAD_REPORT": str(bad_report),
        "FAKE_REPO_ROOT": str(tmp_path),
        "REAL_JQ": _tool_binary("jq"),
        "REAL_PYTHON": sys.executable,
        "CI": "true",
    }
    env.pop("FAKE_MOCK_IMAGES", None)
    # The gates of the mock's images need no evidence, and a directory that scan-image
    # fills for the first image would be refused for the second.
    for name in [name for name in env if name.startswith(("TRIVY_", "SCAN_EVIDENCE_"))]:
        del env[name]
    evidence = tmp_path / "evidence"
    if caller_asks_for_evidence:
        env["SCAN_EVIDENCE_DIR"] = str(evidence)
        env["SCAN_EVIDENCE_COMMIT"] = _SCAN_COMMIT
    if listing is not None:
        env["FAKE_MOCK_IMAGES"] = "\n".join(listing)
        if bad_index is not None:
            env["FAKE_BAD_IMAGE"] = listing[bad_index]
    result = subprocess.run(
        ["make", "-C", str(tmp_path), f"MISE={fake_mise}", "scan-mock-images"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    log = log_path.read_text().splitlines()
    assert any("mock_tailnet.py images" in line for line in log)
    assert not evidence.exists()
    scanned = [line.split()[-1] for line in log if line.startswith("trivy image ")]
    if expected_ok:
        assert result.returncode == 0, result.stdout + result.stderr
        assert scanned == list(listing or ())
        assert scanned
    else:
        assert result.returncode != 0, result.stdout + result.stderr
        if bad_index is None:
            assert scanned == []
        else:
            assert scanned[-1] == (listing or ())[bad_index]


@pytest.mark.parametrize("bad", [False, True], ids=["clean", "second-platform-bad"])
def test_makefile_scan_mock_images_scans_every_platform(
    tmp_path: Path, bad: bool
) -> None:
    for rel in (
        "Makefile",
        "trivy.yaml",
        "trivy-image-secrets.yaml",
        "tools/scripts/scan-images.sh",
    ):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, tmp_path / rel)
    fake_mise = tmp_path / "fake-mock-mise"
    fake_mise.write_text(FAKE_MOCK_SCAN_MISE, encoding="utf-8")
    fake_mise.chmod(0o755)
    clean_report = tmp_path / "clean-report.json"
    clean_report.write_text(json.dumps({"Results": []}), encoding="utf-8")
    bad_report = tmp_path / "bad-report.json"
    bad_report.write_text(
        json.dumps({"Results": HIGH_LIBRARY_FINDING}), encoding="utf-8"
    )
    name = "docker.io/headscale/headscale:v1"
    first, second = (f"{name}@sha256:{digit * 64}" for digit in "12")
    entries = [
        {**_AMD64, "digest": "sha256:" + "1" * 64},
        {**_ARM64, "digest": "sha256:" + "2" * 64},
        {**_ATTESTATION, "digest": "sha256:" + "3" * 64},
    ]
    log = tmp_path / "scan.log"
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("TRIVY_", "SCAN_EVIDENCE_", "FAKE_"))
    }
    env.update(
        FAKE_SCAN_LOG=str(log),
        FAKE_SCAN_MISE=str(_write_fake_scan_mise(tmp_path)),
        FAKE_TRIVY_REPORT=str(clean_report),
        FAKE_BAD_REPORT=str(bad_report),
        FAKE_REPO_ROOT=str(tmp_path),
        FAKE_MOCK_IMAGES=f"{name}@sha256:{'0' * 64}",
        FAKE_MANIFEST=json.dumps({"manifests": entries}),
        REAL_JQ=_tool_binary("jq"),
        REAL_PYTHON=sys.executable,
        # Outside CI a scan updates the database that all local worktrees share.
        CI="true",
        HOME=str(tmp_path / "home"),
    )
    if bad:
        env["FAKE_BAD_IMAGE"] = second
    result = subprocess.run(
        ["make", "-C", str(tmp_path), f"MISE={fake_mise}", "scan-mock-images"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    scanned = [
        line.split()[-1]
        for line in log.read_text(encoding="utf-8").splitlines()
        if line.startswith("trivy image ")
    ]
    assert scanned == [first, second], result.stdout + result.stderr
    assert (result.returncode != 0) is bad


def _renovate_pattern(pattern: str) -> re.Pattern[str]:
    assert pattern.startswith("/") and pattern.endswith("/"), pattern
    return re.compile(pattern[1:-1])


def test_renovate_moves_the_headscale_tag_and_digest_together_and_skips_the_placeholder() -> (
    None
):
    config = json.loads((ROOT / "renovate.json").read_text())
    patterns = config["kubernetes"]["managerFilePatterns"]
    for manifest in _mock_manifests():
        assert any(
            _renovate_pattern(pattern).search(manifest) for pattern in patterns
        ), manifest
        # The shared configuration ignores every tests directory unless the manager
        # sets its own list.
        assert not any(
            PurePosixPath(manifest).full_match(pattern)
            for pattern in config["kubernetes"]["ignorePaths"]
        ), manifest

    # The images the scan lists: every one but the platform's own placeholder.
    pinned = mock_tailnet_images()
    assert len(pinned) == 1
    pin = re.fullmatch(
        r"(?P<name>[^:@\s]+):(?P<tag>[^@\s]+)@(?P<digest>sha256:[0-9a-f]{64})",
        pinned[0],
    )
    assert pin is not None, pinned
    assert pin["name"] == MOCK_HEADSCALE

    # The image is written in the mock's manifest and in the inventory; one rule without a
    # manager moves both in one branch, which a person merges.
    headscale = [
        rule
        for rule in config["packageRules"]
        if MOCK_HEADSCALE in rule.get("matchPackageNames", [])
    ]
    assert len(headscale) == 1
    (rule,) = headscale
    assert rule["matchPackageNames"] == [MOCK_HEADSCALE]
    assert not {"matchManagers", "matchFileNames", "matchDatasources"} & set(rule)
    assert rule["groupName"] not in {"third-party-images", "", None}
    assert rule["automerge"] is False
    assert rule["pinDigests"] is True
    assert rule.get("enabled", True) is True
    assert any("trust block" in note for note in rule["prBodyNotes"])
    inventory = "charts/image-policy/files/third-party-images.yaml"
    (regex_manager,) = [
        manager
        for manager in config["customManagers"]
        if any(
            _renovate_pattern(pattern).search(inventory)
            for pattern in manager["managerFilePatterns"]
        )
    ]
    assert regex_manager["datasourceTemplate"] == "docker"
    entry = re.search(
        rf"- repository: {re.escape(MOCK_HEADSCALE)}\n.*",
        (ROOT / inventory).read_text(),
        re.DOTALL,
    )
    assert entry is not None
    extract = re.compile(regex_manager["matchStrings"][0].replace("(?<", "(?P<"))
    found = extract.match(entry.group(0))
    assert found is not None
    assert found["depName"] == MOCK_HEADSCALE

    rules = [
        rule
        for rule in config["packageRules"]
        if rule.get("matchManagers") == ["kubernetes"]
    ]
    disabled = [rule for rule in rules if rule.get("enabled") is False]
    assert len(disabled) == 1
    assert disabled[0]["matchPackageNames"] == ["ghcr.io/agent-director/**"]
    assert any(
        PLACEHOLDER_IMAGE in (ROOT / manifest).read_text()
        for manifest in _mock_manifests()
    )
    name = PLACEHOLDER_IMAGE.split(":", 1)[0]
    assert fnmatch.fnmatchcase(name, disabled[0]["matchPackageNames"][0]), name


def _copy_mock_manifests(directory: Path) -> list[str]:
    manifests = _mock_manifests()
    for manifest in manifests:
        destination = directory / manifest
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / manifest, destination)
    return manifests


def test_kube_linter_needs_the_dangling_policy_annotation_of_the_peer_policy(
    tmp_path: Path, kube_linter_binary: str
) -> None:
    manifests = _copy_mock_manifests(tmp_path)
    (tmp_path / ".schemas").symlink_to(ROOT / ".schemas")
    command = [
        kube_linter_binary,
        "lint",
        "--config",
        str(ROOT / ".kube-linter.yaml"),
        *manifests,
    ]
    result = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stdout + result.stderr

    peer_path = tmp_path / "tests/integration/tailnet/peer-policy.yaml"
    peer = yaml.safe_load(peer_path.read_text())
    assert list(peer["metadata"]["annotations"]) == [
        "ignore-check.kube-linter.io/dangling-networkpolicy"
    ]
    del peer["metadata"]["annotations"]
    peer_path.write_text(yaml.safe_dump(peer))
    result = subprocess.run(
        command, cwd=tmp_path, capture_output=True, text=True, check=False
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "dangling-networkpolicy" in result.stdout + result.stderr


def test_checkov_kubernetes_passes_the_mock_manifests_and_fails_a_privileged_pod(
    tmp_path: Path,
) -> None:
    _prepare_checkov_workspace(tmp_path, ())
    manifests = _copy_mock_manifests(tmp_path)
    files = [argument for manifest in manifests for argument in ("-f", manifest)]
    result, reports = _run_checkov(tmp_path, "kubernetes", *files)
    assert result.returncode == 0, result.stdout + result.stderr
    assert sum(report["summary"]["passed"] for report in reports) > 0
    assert sum(report["summary"]["failed"] for report in reports) == 0
    assert sum(report["summary"]["parsing_errors"] for report in reports) == 0

    headscale_path = tmp_path / "tests/integration/tailnet/headscale.yaml"
    documents = list(yaml.safe_load_all(headscale_path.read_text()))
    deployment = next(
        document for document in documents if document["kind"] == "Deployment"
    )
    container = deployment["spec"]["template"]["spec"]["containers"][0]
    container.setdefault("securityContext", {})["privileged"] = True
    headscale_path.write_text(yaml.safe_dump_all(documents))
    violating, violating_reports = _run_checkov(tmp_path, "kubernetes", *files)
    assert violating.returncode != 0, violating.stdout + violating.stderr
    failed_check_ids = {
        check["check_id"]
        for report in violating_reports
        for check in report.get("results", {}).get("failed_checks", ())
    }
    assert "CKV_K8S_16" in failed_check_ids


GO_SUITE = "images/caddy-tailscale/identitytest"
CADDY_MODULE = "github.com/caddyserver/caddy/v2"
CADDY_PLUGIN_MODULE = "github.com/tailscale/caddy-tailscale"


def test_go_is_locked_for_every_platform() -> None:
    entry = _assert_mise_tool_locked("go")
    mise = tomllib.loads((ROOT / "mise.toml").read_text())
    platforms = {f"platforms.{name}" for name in mise["settings"]["lockfile_platforms"]}
    assert {key for key in entry if key.startswith("platforms.")} == platforms
    for platform in platforms:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", entry[platform]["checksum"])
    env = mise["env"]
    assert env["GOTOOLCHAIN"] == "local"
    assert "-mod=readonly" in env["GOFLAGS"].split()


def test_the_go_suite_runs_in_nx_without_network_side_effects_or_stale_results() -> (
    None
):
    project = json.loads((ROOT / GO_SUITE / "project.json").read_text())
    assert project["tags"] == ["scope:infra", "type:tests"]
    targets = project["targets"]
    assert targets["lint"]["command"] == f"mise exec -- go -C {GO_SUITE} vet ./..."
    assert targets["format-check"]["command"] == f"mise exec -- gofmt -d {GO_SUITE}"
    # The lint target vets the suite; go test would vet every dependency a second time.
    assert targets["test"]["command"] == (
        "TS_DISABLE_PORTMAPPER=1 TS_NO_LOGS_NO_SUPPORT=1 "
        f"mise exec -- go -C {GO_SUITE} test -vet=off -count=1 ./..."
    )
    # Run side by side, both would compile the same dependencies.
    assert targets["test"]["dependsOn"] == ["lint"]
    toolchain = {
        "default",
        "{workspaceRoot}/mise.toml",
        "{workspaceRoot}/mise.lock",
    }
    for target in ("lint", "format-check"):
        assert set(targets[target]["inputs"]) == toolchain, target
    assert set(targets["test"]["inputs"]) == toolchain | {
        "{workspaceRoot}/images/caddy-tailscale/Dockerfile",
        "{workspaceRoot}/charts/platform/**/*",
    }


def test_infra_ci_caches_go_build_results_apart_from_the_shared_cache() -> None:
    workflow = _workflow("infra-ci.yml")
    steps = _steps(workflow, "scan-and-lint")
    go_caches = [
        step
        for step in _uses(steps, "actions/cache")
        if ".cache/go" in step["with"]["path"]
    ]
    assert len(go_caches) == 1
    assert go_caches[0]["with"]["path"] == ".cache/go/build"
    key = go_caches[0]["with"]["key"]
    assert f"hashFiles('{GO_SUITE}/go.sum')" in key
    # The output of a step that is missing or runs later is empty, without an error.
    assert "steps.go.outputs.version" in key
    before = steps[: steps.index(go_caches[0])]
    (version,) = [step for step in before if step.get("id") == "go"]
    assert "go env GOVERSION" in version["run"]

    # actions/cache restores an entry only for the path list it was saved with.
    shared = {
        job: step["with"]["path"]
        for job, _, step in _cache_steps("infra-ci.yml")
        if step["with"]["key"].startswith("project-cache-")
    }
    assert set(shared) == {"scan-and-lint", "kind-integration"}
    assert shared["scan-and-lint"] == shared["kind-integration"]


def test_the_go_suite_requires_the_versions_of_the_ingress_image() -> None:
    dockerfile = (ROOT / "images/caddy-tailscale/Dockerfile").read_text()
    builder = re.search(r"^FROM caddy:(\S+)-builder@sha256:", dockerfile, re.MULTILINE)
    plugin = re.search(r"^ARG CADDY_TAILSCALE_VERSION=(\S+)$", dockerfile, re.MULTILINE)
    certificates = re.search(
        r"^ARG SMALLSTEP_CERTIFICATES_VERSION=(\S+)$", dockerfile, re.MULTILINE
    )
    assert builder is not None and plugin is not None
    versions = go_suite_versions()
    assert versions[CADDY_MODULE] == f"v{builder.group(1)}"
    assert versions[CADDY_PLUGIN_MODULE] == plugin.group(1)
    if certificates is not None:
        assert versions["github.com/smallstep/certificates"] == certificates.group(1), (
            "if Caddy selects a newer smallstep/certificates than the Dockerfile sets, "
            "remove the replacement from the Dockerfile"
        )


BUILD_INFO = (
    "path\tgithub.com/caddyserver/caddy/v2/cmd/caddy\n"
    "mod\tgithub.com/caddyserver/caddy/v2\tv2.10.0\th1:a\n"
    "dep\tgithub.com/example/other\tv1.0.0\th1:b\n"
    "=>\tgithub.com/fork/other\tv1.0.1\th1:c\n"
    "dep\ttailscale.com\tv1.90.0\th1:d\n"
    "dep\tgithub.com/example/last\tv0.1.0\th1:e\n"
)


def test_replaced_modules_lists_the_dep_lines_that_a_replacement_follows() -> None:
    assert replaced_modules(BUILD_INFO) == {"github.com/example/other"}


@pytest.mark.parametrize("module", [CADDY_MODULE, CADDY_PLUGIN_MODULE, "tailscale.com"])
def test_replaced_modules_finds_a_replacement_of_a_compared_module(module: str) -> None:
    build_info = BUILD_INFO + f"dep\t{module}\tv1.2.3\th1:f\n=>\t./local\n"
    assert module in replaced_modules(build_info)


def test_renovate_moves_the_ingress_image_and_its_go_suite_together() -> None:
    config = json.loads((ROOT / "renovate.json").read_text())
    rules = config["packageRules"]
    # A security update for one half of a pair is alone in its branch and must still be proposed.
    assert config["vulnerabilityAlerts"]["minimumGroupSize"] == 1

    def rules_for(name: str) -> list[dict[str, Any]]:
        return [rule for rule in rules if name in rule.get("matchPackageNames", [])]

    # The image takes tailscale.com from the plugin, so go mod tidy moves it here too.
    assert "tailscale.com" in go_suite_versions()
    (tailscale,) = rules_for("tailscale.com")
    assert tailscale["matchManagers"] == ["gomod"]
    assert tailscale["enabled"] is False

    def group_of(name: str) -> dict[str, Any]:
        (rule,) = [rule for rule in rules_for(name) if "groupName" in rule]
        assert rule["minimumGroupSize"] == 2, name
        # A manager or file matcher would leave one half of the pair outside the group.
        assert not {"matchManagers", "matchFileNames", "matchDatasources"} & set(rule)
        return rule

    plugin = group_of(CADDY_PLUGIN_MODULE)
    # In go.mod a pseudo-version update has the type digest.
    assert "matchUpdateTypes" not in plugin
    # With 'pin', which the shared configuration sets, Renovate skips an outdated pseudo-version.
    assert plugin["rangeStrategy"] == "replace"
    cap = _renovate_pattern(plugin["allowedVersions"])
    assert cap.search(go_suite_versions()[CADDY_PLUGIN_MODULE])
    assert cap.search("v1.0.0") and not cap.search("v2.0.0")

    caddy = group_of("caddy")
    assert caddy == group_of(CADDY_MODULE)
    # A rebuilt builder image changes only its digest and has no counterpart in go.mod.
    assert set(caddy["matchUpdateTypes"]) == {"major", "minor", "patch"}
    assert caddy["groupName"] != plugin["groupName"]


def test_infra_ci_checks_changed_third_party_images_on_pull_requests_only() -> None:
    workflow = _workflow("infra-ci.yml")
    step = _step_named(workflow, "scan-and-lint", "Check changed third-party images")
    assert step == {
        "name": "Check changed third-party images",
        "if": "github.event_name == 'pull_request'",
        "env": {"GH_TOKEN": "${{ github.token }}"},
        "run": "mise exec -- uv run --locked tools/scripts/image_inventory.py "
        "check --changed-since 'HEAD^1'",
    }
    # Full history gives HEAD^1 for the image check and every PR/queue/main commit for secret scanning.
    (checkout,) = _uses(_steps(workflow, "scan-and-lint"), "actions/checkout")
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}


EXCEPTIONS = "image-exceptions.yml"
EXCEPTIONS_STEP = "Update the exceptions issue"


def test_image_exceptions_separates_registry_access_from_issue_access() -> None:
    workflow = _workflow(EXCEPTIONS)
    assert workflow["permissions"] == {}
    jobs = workflow["jobs"]
    assert {name: job["permissions"] for name, job in jobs.items()} == {
        "report": {"contents": "read"},
        "issue": {"contents": "read", "issues": "write"},
    }
    for step in _steps(workflow, "issue"):
        assert re.search(r"crane|trivy|uv run|attestation", str(step)) is None, step
    assert re.search(r"gh (issue|label)", str(_steps(workflow, "report"))) is None
    holders = {
        (name, step["name"])
        for name in jobs
        for step in _steps(workflow, name)
        if "github.token" in str(step)
    }
    assert holders == {
        ("report", "Review the third-party images"),
        ("issue", EXCEPTIONS_STEP),
    }


def test_image_exceptions_runs_weekly_on_main_with_the_tools_of_the_daily_scan() -> (
    None
):
    workflow = _workflow(EXCEPTIONS)
    # YAML reads the key `on` as true.
    triggers = cast("dict[object, Any]", workflow)[True]
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    ((minute, hour, *days, weekday),) = [
        entry["cron"].split() for entry in triggers["schedule"]
    ]
    assert all(value.isdecimal() for value in (minute, hour, weekday))
    assert days == ["*", "*"]
    (mise, *_) = _uses(
        _steps(_workflow("image-security-scan.yml"), "issue"), "jdx/mise-action"
    )
    for name, job in workflow["jobs"].items():
        assert job["if"] == "github.ref == 'refs/heads/main'"
        assert isinstance(job["timeout-minutes"], int)
        steps = _steps(workflow, name)
        assert _uses(steps, "jdx/mise-action") == [mise]
        (checkout,) = _uses(steps, "actions/checkout")
        assert checkout["with"] == {"persist-credentials": False}
    # Without a status function, a failed report skips the job that edits the issue.
    assert workflow["jobs"]["issue"]["needs"] == "report"


def _run_exceptions_issue(
    tmp_path: Path,
    count: str,
    number: str,
    *,
    body: bool = True,
    symlink_body: bool = False,
) -> tuple[int, list[str]]:
    """Run the issue step with a fake gh; returns its exit code and the gh commands."""
    log = tmp_path / "gh.log"
    log.touch()
    mise = tmp_path / "bin/mise"
    mise.parent.mkdir()
    mise.write_text(
        "#!/bin/bash\n"
        '[[ "$1 $2 $3" == "exec -- gh" ]] || exit 9\n'
        f'echo "${{*:4}}" >> "{log}"\n'
        f'[[ "$4 $5" != "issue list" ]] || echo "{number}"\n'
    )
    mise.chmod(0o755)
    if symlink_body:
        (tmp_path / "report").mkdir()
        target = tmp_path / "real-issue.md"
        target.write_text("text")
        (tmp_path / "report/issue.md").symlink_to(target)
    elif body:
        (tmp_path / "report").mkdir()
        (tmp_path / "report/issue.md").write_text("text")
    result = _run_step(
        _step_named(_workflow(EXCEPTIONS), "issue", EXCEPTIONS_STEP),
        tmp_path,
        {"GH_TOKEN": "x", "COUNT": count},
        runner_env={"RUNNER_TEMP": str(tmp_path), "GITHUB_REPOSITORY": "o/r"},
        bin_dir=mise.parent,
    )
    return result.returncode, log.read_text().splitlines()


@pytest.mark.parametrize(
    ("count", "number", "command"),
    [
        pytest.param("2", "", "issue create", id="create"),
        pytest.param("2", "7", "issue edit 7", id="edit"),
        pytest.param("0", "7", "issue close 7", id="close"),
        pytest.param("0", "", None, id="nothing"),
    ],
)
def test_image_exceptions_keeps_one_issue(
    tmp_path: Path, count: str, number: str, command: str | None
) -> None:
    code, commands = _run_exceptions_issue(tmp_path, count, number)
    assert code == 0
    label, listing, *changes = commands
    assert label.startswith("label create image-exceptions ")
    assert listing.startswith("issue list ")
    assert "--label image-exceptions --state open" in listing
    if command is None:
        assert changes == []
    else:
        (change,) = changes
        assert change.startswith(f"{command} --repo o/r")


@pytest.mark.parametrize(
    ("count", "number", "body", "symlink_body"),
    [
        ("", "7", True, False),
        ("x", "7", True, False),
        ("0", "7", False, False),
        ("0", "7", False, True),
        ("0", "seven", True, False),
    ],
)
def test_image_exceptions_changes_no_issue_without_a_full_report(
    tmp_path: Path, count: str, number: str, body: bool, symlink_body: bool
) -> None:
    code, commands = _run_exceptions_issue(
        tmp_path, count, number, body=body, symlink_body=symlink_body
    )
    assert code == 1
    assert not [
        c for c in commands if c.startswith("issue") and not c.startswith("issue list")
    ]


def _mise_env_for_cache_vars(
    tmp_path: Path, names: tuple[str, ...], ci: str | None, xdg: str | None
) -> tuple[Path, dict[str, str]]:
    mise = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))
    tables = {"vars": mise["vars"], "env": {k: mise["env"][k] for k in names}}
    (tmp_path / "mise.toml").write_text(
        "".join(
            f"[{table}]\n"
            + "".join(f"{k} = {json.dumps(v)}\n" for k, v in entries.items())
            for table, entries in tables.items()
        ),
        encoding="utf-8",
    )
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("MISE_", "__MISE_", "XDG_")) and k not in ("CI", *names)
    }
    env |= {
        "HOME": str(tmp_path / "home"),
        "MISE_TRUSTED_CONFIG_PATHS": str(tmp_path),
        # Keeps mise from also reading the mise.toml of the checkout around this directory.
        "MISE_CEILING_PATHS": str(tmp_path.parent),
    }
    if xdg is not None:
        env["XDG_CACHE_HOME"] = str(tmp_path / xdg) if xdg else ""
    if ci is not None:
        env["CI"] = ci
    result = subprocess.run(
        ["mise", "env", "--json"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    root = tmp_path.resolve() if ci == "true" else tmp_path
    return root, json.loads(result.stdout)


@pytest.mark.parametrize(
    ("ci", "xdg", "base"),
    [
        (None, "xdg", "xdg/agent-director-platform"),
        (None, None, "home/.cache/agent-director-platform"),
        (None, "", "home/.cache/agent-director-platform"),
        ("", "xdg", "xdg/agent-director-platform"),
        ("false", "xdg", "xdg/agent-director-platform"),
        ("1", "xdg", "xdg/agent-director-platform"),
        ("true", "xdg", ".cache"),
    ],
)
def test_shared_caches_are_used_by_local_worktrees_and_stay_in_the_workspace_in_ci(
    tmp_path: Path, ci: str | None, xdg: str | None, base: str
) -> None:
    root, found = _mise_env_for_cache_vars(
        tmp_path,
        (
            "GOMODCACHE",
            "GOCACHE",
            "UV_CACHE_DIR",
            "UV_LINK_MODE",
            "pnpm_config_store_dir",
            "pnpm_config_cache_dir",
            "pnpm_config_state_dir",
            "pnpm_config_package_import_method",
        ),
        ci,
        xdg,
    )
    assert Path(found["GOMODCACHE"]) == root / base / "go/mod"
    assert Path(found["GOCACHE"]) == root / base / "go/build"
    assert Path(found["UV_CACHE_DIR"]) == root / base / "uv"
    assert found["UV_LINK_MODE"] == (
        "clone" if sys.platform == "darwin" or ci == "true" else "copy"
    )
    assert Path(found["pnpm_config_store_dir"]) == root / base / "pnpm/store"
    assert Path(found["pnpm_config_cache_dir"]) == root / base / "pnpm/cache"
    assert Path(found["pnpm_config_state_dir"]) == root / base / "pnpm/state"
    assert found["pnpm_config_package_import_method"] == (
        "auto" if ci == "true" else "clone-or-copy"
    )


def test_pyproject_does_not_pin_the_uv_cache_to_the_checkout() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "cache-dir" not in pyproject["tool"]["uv"]


def test_pytest_keeps_only_the_tmp_path_of_failed_tests() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    options = pyproject["tool"]["pytest"]["ini_options"]
    assert options["tmp_path_retention_policy"] == "failed"


def test_ci_workflows_cache_uv_and_pnpm_under_workspace_cache() -> None:
    expected = {
        "infra-ci.yml": ("project-cache-", {"scan-and-lint", "kind-integration"}),
        "update-schemas.yml": ("project-cache-", {"update-schemas"}),
        "toolkit-template.yml": ("toolkit-template-cache-", {"e2e"}),
    }
    for workflow, (key_prefix, jobs) in expected.items():
        shared = {
            job: step["with"]["path"].splitlines()
            for job, _, step in _cache_steps(workflow)
            if step["with"]["key"].startswith(key_prefix)
        }
        assert set(shared) == jobs, f"{workflow}: unexpected cache jobs {set(shared)}"
        for paths in shared.values():
            assert {".cache/uv", ".cache/pnpm"} <= set(paths)


def test_shared_uv_cache_isolates_venv_edits_across_worktrees(tmp_path: Path) -> None:
    mise_dir = tmp_path / "mise"
    mise_dir.mkdir()
    _, found = _mise_env_for_cache_vars(mise_dir, ("UV_LINK_MODE",), None, None)

    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    with zipfile.ZipFile(wheelhouse / "demo-0.1.0-py3-none-any.whl", "w") as wheel:
        wheel.writestr("demo/__init__.py", "VALUE = 1\n")
        wheel.writestr(
            "demo-0.1.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: demo\nVersion: 0.1.0\n",
        )
        wheel.writestr(
            "demo-0.1.0.dist-info/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        wheel.writestr("demo-0.1.0.dist-info/RECORD", "")

    env = {
        k: v for k, v in os.environ.items() if not k.startswith(("UV_", "VIRTUAL_ENV"))
    } | {
        "UV_CACHE_DIR": str(tmp_path / "cache"),
        "UV_LINK_MODE": found["UV_LINK_MODE"],
        "UV_NO_CONFIG": "1",
        "UV_PYTHON_DOWNLOADS": "never",
    }

    uv = _tool_binary("uv")
    installed: list[Path] = []
    for name in ("v1", "v2"):
        venv = tmp_path / name
        subprocess.run(
            [uv, "venv", "--quiet", "--python", sys.executable, str(venv)],
            env=env,
            check=True,
        )
        python_bin = venv / "bin" / "python"
        subprocess.run(
            [
                uv,
                "pip",
                "install",
                "--quiet",
                "--python",
                str(python_bin),
                "--no-deps",
                "--no-index",
                "--find-links",
                str(wheelhouse),
                "demo",
            ],
            env=env,
            check=True,
        )
        (pkg_file,) = venv.glob("lib/python*/site-packages/demo/__init__.py")
        installed.append(pkg_file)

    first, second = installed
    assert first.stat().st_nlink == 1
    assert second.stat().st_nlink == 1
    first.write_text("VALUE = 999\n", encoding="utf-8")
    assert second.read_text(encoding="utf-8") == "VALUE = 1\n"


def test_shared_pnpm_store_isolates_dependency_edits_across_worktrees(
    tmp_path: Path,
) -> None:
    mise_dir = tmp_path / "mise"
    mise_dir.mkdir()
    method = "pnpm_config_package_import_method"
    _, found = _mise_env_for_cache_vars(mise_dir, (method,), None, None)

    (tmp_path / "demo.tgz").write_bytes(
        _tar(
            {
                "package/package.json": b'{"name": "demo", "version": "0.1.0"}',
                "package/index.js": b"module.exports = 1\n",
            },
            mode="w:gz",
        )
    )

    env = {
        k: v
        for k, v in os.environ.items()
        if not k.lower().startswith(("pnpm_", "npm_config_", "xdg_"))
    } | {
        "HOME": str(tmp_path / "home"),
        "pnpm_config_store_dir": str(tmp_path / "store"),
        method: found[method],
    }

    pnpm = _tool_binary("pnpm")
    installed: list[Path] = []
    for name in ("p1", "p2"):
        project = tmp_path / name
        project.mkdir()
        (project / "package.json").write_text(
            '{"dependencies": {"demo": "file:../demo.tgz"}}', encoding="utf-8"
        )
        subprocess.run(
            [pnpm, "install", "--offline", "--ignore-workspace"],
            cwd=project,
            env=env,
            check=True,
        )
        installed.append(project / "node_modules/demo/index.js")

    first, second = installed
    assert first.stat().st_nlink == 1
    assert second.stat().st_nlink == 1
    first.write_text("module.exports = 999\n", encoding="utf-8")
    assert second.read_text(encoding="utf-8") == "module.exports = 1\n"

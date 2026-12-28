import importlib.metadata
import json
import os
import shutil
import socket
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from director import main as cli
from director.main import main
from git_remote import EXTRA_BLOCKED_ENV, GitError, GitErrorReason, GitResult
from repo_scan import RULES_VERSION


def test_cli_help(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as e:
        main(["--help"])
    assert e.value.code == 0
    captured = capsys.readouterr()
    assert "Director CLI for Agent Director" in captured.out


def test_cli_version(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    looked_up: list[str] = []

    def fake_version(distribution: str) -> str:
        looked_up.append(distribution)
        return "9.9.9"

    monkeypatch.setattr(importlib.metadata, "version", fake_version)
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0
    assert capsys.readouterr().out == "9.9.9\n"
    assert looked_up == ["agent-director-core"]


def test_cli_run(capsys: pytest.CaptureFixture[str]) -> None:
    main(["run", "test_workflow"])
    captured = capsys.readouterr()
    assert "Running workflow: test_workflow" in captured.out


REPO = "https://Git.Example.test/o/r/"
STORED = "https://git.example.test/o/r"


@pytest.fixture
def answer(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], None]:
    """Make every host name resolve to one address."""
    monkeypatch.delenv(EXTRA_BLOCKED_ENV, raising=False)

    def install(address: str) -> None:
        def lookup(host: str, port: int, **_kwargs: object) -> list[object]:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

        monkeypatch.setattr(socket, "getaddrinfo", lookup)

    return install


def run_check(
    capsys: pytest.CaptureFixture[str], *args: str
) -> tuple[object, str, str]:
    with pytest.raises(SystemExit) as e:
        main(["repo", "check", *args])
    captured = capsys.readouterr()
    return e.value.code, captured.out, captured.err


def test_cli_repo_check_prints_the_stored_form(
    capsys: pytest.CaptureFixture[str], answer: Callable[[str], None]
) -> None:
    answer("140.82.121.4")
    assert run_check(capsys, REPO) == (0, f"{STORED} ok\n", "")


def test_cli_repo_check_refuses_with_the_reason(
    capsys: pytest.CaptureFixture[str],
    answer: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answer("10.0.0.1")
    code, out, err = run_check(capsys, REPO)
    assert (code, out) == (1, "")
    assert "(blocked_address)" in err
    code, out, err = run_check(capsys, "git@git.example.test:o/r")
    assert (code, out) == (1, "")
    assert "ssh://git@host/path" in err
    monkeypatch.setenv(EXTRA_BLOCKED_ENV, "not-a-network")
    code, out, err = run_check(capsys, REPO)
    assert (code, out) == (1, "")
    assert EXTRA_BLOCKED_ENV in err


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (
            GitResult(0, "ref: refs/heads/trunk\tHEAD\n1111\tHEAD\n", ""),
            (0, f"{STORED} ok\ndefault branch: trunk\n", ""),
        ),
        (GitResult(0, "", ""), (0, f"{STORED} ok\ndefault branch: none\n", "")),
        (
            GitResult(0, "ref: refs/heads/\x1b[2J\tHEAD\n", ""),
            (0, f"{STORED} ok\ndefault branch: none\n", ""),
        ),
        (
            GitResult(128, "", "remote: \x1b[2Jno\nfatal: gone\n"),
            (1, "", "refused: remote: ?[2Jno fatal: gone\n"),
        ),
        (GitResult(3, "", ""), (1, "", "refused: git ended with exit code 3\n")),
        (GitError(GitErrorReason.TIMEOUT, "too slow"), (1, "", "refused: too slow\n")),
    ],
)
def test_cli_repo_check_connect(
    capsys: pytest.CaptureFixture[str],
    answer: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
    result: GitResult | GitError,
    expected: tuple[int, str, str],
) -> None:
    def fake_run_git(
        _pinned: object, git_dir: object, args: list[str], *, timeout_s: float
    ) -> GitResult:
        assert (git_dir, args) == (None, ["ls-remote", "--symref", "HEAD"])
        assert timeout_s > 0
        if isinstance(result, GitError):
            raise result
        return result

    answer("140.82.121.4")
    monkeypatch.setattr(cli, "run_git", fake_run_git)
    assert run_check(capsys, "--connect", REPO) == expected


def test_cli_repo_check_connects_over_https_only(
    capsys: pytest.CaptureFixture[str],
    answer: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("git must not run")

    answer("140.82.121.4")
    monkeypatch.setattr(cli, "run_git", unexpected)
    ssh = "ssh://git@git.example.test/o/r"
    assert run_check(capsys, ssh) == (0, f"{ssh} ok\n", "")
    code, out, err = run_check(capsys, "--connect", ssh)
    assert (code, out) == (1, "")
    assert "https only" in err


def found_on_path(name: str) -> str:
    return f"/bin/{name}"


def missing_from_path(name: str) -> None:
    return None


def test_cli_db_replaces_the_process_with_director_db(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executed: list[tuple[str, list[str]]] = []

    def fake_execvp(file: str, argv: list[str]) -> None:
        executed.append((file, argv))

    monkeypatch.setattr(shutil, "which", found_on_path)
    monkeypatch.setattr(os, "execvp", fake_execvp)
    main(["db", "export", "--out", "x"])
    assert executed == [("director-db", ["director-db", "export", "--out", "x"])]


def test_cli_db_passes_flags_through_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    executed: list[list[str]] = []

    def fake_execvp(file: str, argv: list[str]) -> None:
        executed.append(argv)

    monkeypatch.setattr(shutil, "which", found_on_path)
    monkeypatch.setattr(os, "execvp", fake_execvp)
    main(["db", "--help"])
    main(["db"])
    assert executed == [["director-db", "--help"], ["director-db"]]


def test_cli_db_exec_failure_exits_127(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_execvp(file: str, argv: list[str]) -> None:
        raise PermissionError(file)

    monkeypatch.setattr(shutil, "which", found_on_path)
    monkeypatch.setattr(os, "execvp", failing_execvp)
    with pytest.raises(SystemExit) as e:
        main(["db", "export"])
    assert e.value.code == 127
    captured = capsys.readouterr()
    assert captured.out == ""
    assert (
        captured.err
        == "director-db not found; install agent-director-db (uv sync --all-packages)\n"
    )


def test_cli_db_without_director_db_exits_127(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def unexpected_execvp(file: str, argv: list[str]) -> None:
        raise AssertionError("execvp must not run when director-db is absent")

    monkeypatch.setattr(shutil, "which", missing_from_path)
    monkeypatch.setattr(os, "execvp", unexpected_execvp)
    with pytest.raises(SystemExit) as e:
        main(["db", "export"])
    assert e.value.code == 127
    captured = capsys.readouterr()
    assert captured.out == ""
    assert (
        captured.err
        == "director-db not found; install agent-director-db (uv sync --all-packages)\n"
    )


def run_scan(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[object, str, str]:
    with pytest.raises(SystemExit) as e:
        main(["repo", "scan", *args])
    captured = capsys.readouterr()
    return e.value.code, captured.out, captured.err


def test_cli_repo_scan_prints_json(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "fly.toml").touch()
    code, out, err = run_scan(capsys, str(tmp_path))
    assert (code, err) == (0, "")
    assert json.loads(out) == {
        "commit": None,
        "facts": {
            "detected_surfaces": ["public_ingress"],
            "fan_in": None,
            "ci_maturity": "none",
            "flag_maturity": "none",
            "otel_maturity": "none",
        },
        "floor_tier": "T2",
        "rules_version": RULES_VERSION,
        "incomplete": False,
        "gaps": [],
    }


def test_cli_repo_scan_says_what_it_left_out(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    (tmp_path / "a.yaml").write_bytes(b" " * (256 * 1024 + 1))
    code, out, err = run_scan(capsys, str(tmp_path))
    assert (code, err) == (0, "")
    result = json.loads(out)
    assert (result["incomplete"], result["gaps"]) == (True, ["file_too_large"])
    assert result["floor_tier"] == "T3"


def test_cli_repo_scan_chooses_the_files_or_a_commit(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    def git(*args: str) -> None:
        identity = ["-c", "user.name=a", "-c", "user.email=a@example.test"]
        command = ["git", *identity, *args]
        env = {
            "PATH": os.environ["PATH"],
            "HOME": "/nonexistent",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        subprocess.run(command, cwd=tmp_path, env=env, check=True, capture_output=True)

    def floor(*args: str) -> str:
        code, out, _ = run_scan(capsys, *args)
        assert code == 0
        return str(json.loads(out)["floor_tier"])

    checkout = tmp_path / "r"
    git("init", "--quiet", "r")
    git("-C", "r", "commit", "--quiet", "--allow-empty", "--message=x")
    (checkout / "fly.toml").touch()
    git("-C", "r", "add", "fly.toml")
    assert floor(str(checkout)) == "T2"
    assert floor(str(checkout), "--commit", "HEAD") == "T0"
    git("-C", "r", "commit", "--quiet", "--message=x")
    git("clone", "--quiet", "--mirror", "r", "bare")
    assert floor(str(tmp_path / "bare"), "--commit", "HEAD") == "T2"
    assert floor(str(tmp_path / "bare"), "--commit", "HEAD~1") == "T0"
    _, out, _ = run_scan(capsys, str(tmp_path / "bare"), "--commit", "HEAD")
    assert len(json.loads(out)["commit"]) == 40


def test_cli_repo_scan_says_why_it_cannot(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    code, out, err = run_scan(capsys, str(tmp_path / "missing"))
    assert (code, out) == (1, "")
    assert err == "cannot scan: there is no such directory\n"
    code, out, err = run_scan(capsys, str(tmp_path), "--commit", "HEAD")
    assert (code, out) == (1, "")
    assert "no such commit" in err


def test_cli_repo_scan_does_not_guess_what_a_folder_is(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """An unpacked archive can hold a small bare repository beside its real files."""
    (tmp_path / "fly.toml").touch()
    (tmp_path / "objects").mkdir()
    assert run_scan(capsys, str(tmp_path))[0] == 0
    (tmp_path / "objects").rmdir()
    (tmp_path / "HEAD").write_text("ref: refs/heads/main\n")
    assert run_scan(capsys, str(tmp_path))[0] == 0
    (tmp_path / "objects").mkdir()
    code, out, err = run_scan(capsys, str(tmp_path))
    assert (code, out) == (1, "")
    assert "add --commit HEAD" in err
    (tmp_path / "HEAD").unlink()
    (tmp_path / "HEAD").symlink_to("refs/heads/main")
    code, out, err = run_scan(capsys, str(tmp_path))
    assert (code, out) == (1, "")
    assert "add --commit HEAD" in err

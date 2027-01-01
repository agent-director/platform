"""Unit tests for the sandbox-exec CLI."""

from __future__ import annotations

import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path
from typing import Any

import pytest

from sandbox_exec.cli import main
from sandbox_exec.runner import (
    EXIT_ALREADY_EXISTS,
    EXIT_FAILED,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_STILL_RUNNING,
    EXIT_UNKNOWN,
)


def test_version_outputs_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == EXIT_OK
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["name"] == "sandbox-exec"
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    project = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]
    assert data["version"] == project["version"]
    assert data["protocol"] == 1
    assert captured.err == ""


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "--id", "a", "--group", "g", "--", "true"],  # missing --timeout
        ["run", "--id", "a", "--group", "g", "--timeout", "0", "--", "true"],
        ["run", "--id", "a", "--group", "g", "--timeout", "-5", "--", "true"],
        ["run", "--id", "a", "--group", "g", "--timeout", "nan", "--", "true"],
        ["run", "--id", "a", "--group", "g", "--timeout", "inf", "--", "true"],
        ["run", "--id", "a", "--group", "g", "--timeout", "5"],  # no command
        [
            "run",
            "--id",
            "a",
            "--group",
            "g",
            "--timeout",
            "5",
            "--files-bytes",
            "10",
            "--",
            "true",
        ],
        [
            "run",
            "--id",
            "a",
            "--group",
            "g",
            "--timeout",
            "5",
            "--env",
            "NO_EQUALS",
            "--",
            "true",
        ],
        [
            "run",
            "--id",
            "a",
            "--group",
            "g",
            "--timeout",
            "5",
            "--max-output",
            "-1",
            "--",
            "true",
        ],
        ["follow", "--id", "../bad"],
        ["follow", "--id", "ok", "--stdout-from", "-1"],
        ["follow", "--id", "ok", "--stdout-from", "99999999999999999999999999"],
        ["status", "--id", "../bad"],
        ["cancel"],
        ["cancel", "--id", "a", "--group", "g"],
        ["exec"],
    ],
)
def test_invalid_cli_arguments_return_refused(
    argv: list[str], tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    runs = tmp_path / "runs"
    if argv[0] != "exec":
        argv = [argv[0], "--runs", str(runs), *argv[1:]]
    assert main(argv) == EXIT_REFUSED
    assert not runs.exists()
    assert capfd.readouterr() == ("", "")


def _cli(*argv: str, **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-m", "sandbox_exec.cli", *argv],
        capture_output=True,
        check=False,
        **kwargs,
    )


def _run_args(runs: Path | str, run_id: str, *options: str) -> list[str]:
    return [
        *(
            "run",
            "--runs",
            str(runs),
            "--id",
            run_id,
            "--group",
            "g",
            "--timeout",
            "30",
        ),
        *options,
        "--",
    ]


def test_cli_upload_from_stdin(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("note.txt")
        info.size = 5
        tf.addfile(info, io.BytesIO(b"hello"))
    data = buf.getvalue()
    digest = hashlib.sha256(data).hexdigest()
    runs = tmp_path / "runs"
    options = ("--files-bytes", str(len(data)), "--files-sha256", digest)
    proc = _cli(*_run_args(runs, "up-1", *options), "true", input=data)
    assert proc.returncode == EXIT_OK, proc.stderr
    assert (runs / "up-1/files/note.txt").read_bytes() == b"hello"


def test_cli_names_the_reason_of_a_failure_without_any_argument(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    runs.mkdir(mode=0o500)
    if os.access(runs, os.W_OK):
        pytest.skip("root may write to every folder")
    args = _run_args(runs, "ro-1", "--env", "TOKEN=hunter2")
    proc = _cli(*args, "true", "hunter2")
    assert proc.returncode == EXIT_FAILED
    assert proc.stderr == b"sandbox-exec: Permission denied\n"


def test_cli_follow_stays_silent_when_its_reader_goes_away(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    assert main([*_run_args(runs, "gone-1"), "echo", "text"]) == EXIT_OK
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    try:
        proc = subprocess.run(
            [
                *(sys.executable, "-m", "sandbox_exec.cli", "follow"),
                *("--runs", str(runs), "--id", "gone-1"),
            ],
            stdout=write_fd,
            stderr=subprocess.PIPE,
            check=False,
        )
    finally:
        os.close(write_fd)
    assert proc.returncode == EXIT_FAILED
    assert proc.stderr == b""


def test_cli_exec_restores_the_signals_that_python_ignores(tmp_path: Path) -> None:
    # Without a reader left, only a default SIGPIPE ends the writer silently.
    proc = _cli("exec", "--", "sh", "-c", "yes | head -n 1")
    assert proc.stdout == b"y\n"
    assert proc.stderr == b""
    # A file beyond the size limit ends the shell only through a default SIGXFSZ.
    proc = _cli("exec", "--", "sh", "-c", "ulimit -f 0; echo x > f", cwd=tmp_path)
    assert proc.returncode == -signal.SIGXFSZ


def test_cli_accepts_an_id_that_starts_with_a_dash(tmp_path: Path) -> None:
    runs = f"--runs={tmp_path / 'runs'}"
    argv = ["run", runs, "--id=-a", "--group=-g", "--timeout=30", "--", "true"]
    assert main(argv) == EXIT_OK
    assert main(["follow", runs, "--id=-a"]) == EXIT_OK


def test_cli_runs_in_the_given_folder_and_follows_from_the_given_offsets(
    tmp_path: Path,
) -> None:
    runs = tmp_path / "runs"
    workdir = tmp_path / "work"
    workdir.mkdir()
    args = _run_args(runs, "cwd-1", f"--cwd={workdir}")
    script = "pwd -P > where; printf abcdef; printf uvwxyz >&2"
    assert main([*args, "sh", "-c", script]) == EXIT_OK
    offsets = ("--stdout-from=2", "--stderr-from=3")
    proc = _cli("follow", f"--runs={runs}", "--id=cwd-1", *offsets)
    assert (proc.returncode, proc.stdout, proc.stderr) == (EXIT_OK, b"cdef", b"xyz")
    assert (workdir / "where").read_text().strip() == os.path.realpath(workdir)


def test_unknown_ids_return_exit_5(tmp_path: Path) -> None:
    runs = str(tmp_path / "runs")
    assert main(["status", "--runs", runs, "--id", "missing"]) == EXIT_UNKNOWN
    assert main(["follow", "--runs", runs, "--id", "missing"]) == EXIT_UNKNOWN
    assert main(["cancel", "--runs", runs, "--id", "missing"]) == EXIT_UNKNOWN
    assert main(["cancel", "--runs", runs, "--group", "missing"]) == EXIT_UNKNOWN


def test_list_on_missing_dir_returns_empty_json_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = str(tmp_path / "does-not-exist")
    assert main(["list", "--runs", runs]) == EXIT_OK
    assert json.loads(capsys.readouterr().out) == []


def test_cli_run_follow_status_list_round_trip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = str(tmp_path / "runs")
    env_file = tmp_path / "env.json"
    env_file.write_text(
        json.dumps({"FROM_IMAGE": "image-val", "OVERRIDE_ME": "from-image"}),
        encoding="utf-8",
    )

    code = main(
        [
            *_run_args(
                runs,
                "cli-1",
                "--env=OVERRIDE_ME=from-flag",
                "--env=ONLY_FLAG=flag-val",
            ),
            sys.executable,
            "-c",
            "import json, os; print(json.dumps({k: os.environ.get(k) for k in ['FROM_IMAGE', 'OVERRIDE_ME', 'ONLY_FLAG']}))",
        ],
        env_file=env_file,
    )
    assert code == EXIT_OK

    # Second run with same id returns 3.
    assert main([*_run_args(runs, "cli-1"), "true"]) == EXIT_ALREADY_EXISTS

    # Follow via CLI subprocess to verify raw stdout/stderr bytes with nothing extra.
    proc = _cli("follow", "--runs", runs, "--id", "cli-1")
    assert proc.returncode == EXIT_OK
    assert proc.stderr == b""
    env_seen = json.loads(proc.stdout.decode("utf-8"))
    assert env_seen == {
        "FROM_IMAGE": "image-val",
        "OVERRIDE_ME": "from-flag",
        "ONLY_FLAG": "flag-val",
    }

    capsys.readouterr()
    assert main(["status", "--runs", runs, "--id", "cli-1"]) == EXIT_OK
    status = json.loads(capsys.readouterr().out)
    assert status["status"] == "exited"
    assert status["exit_code"] == 0
    assert status["id"] == "cli-1"
    assert status["group"] == "g"


def test_cli_exec_applies_env_file_and_flag_overrides(tmp_path: Path) -> None:
    env_file = tmp_path / "env.json"
    env_file.write_text(
        json.dumps({"IMG_VAR": "from-img", "BOTH": "from-img"}),
        encoding="utf-8",
    )
    driver = (
        "from pathlib import Path; import sys; "
        "from sandbox_exec.cli import main; "
        f"raise SystemExit(main(sys.argv[1:], env_file=Path({str(env_file)!r})))"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            driver,
            "exec",
            "--env",
            "BOTH=from-flag",
            "--",
            sys.executable,
            "-c",
            "import json, os, sys; print(json.dumps({'IMG_VAR': os.environ.get('IMG_VAR'), 'BOTH': os.environ.get('BOTH')})); sys.exit(9)",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 9
    assert json.loads(proc.stdout) == {"IMG_VAR": "from-img", "BOTH": "from-flag"}


def test_cli_exec_and_run_refuse_corrupt_env_file(tmp_path: Path) -> None:
    bad_env = tmp_path / "bad-env.json"
    bad_env.write_text("{not-json", encoding="utf-8")
    assert (
        main(["exec", "--", sys.executable, "-c", "pass"], env_file=bad_env)
        == EXIT_REFUSED
    )
    args = _run_args(tmp_path / "runs", "env-err")
    assert main([*args, "true"], env_file=bad_env) == EXIT_REFUSED
    assert not (tmp_path / "runs" / "env-err").exists()


def test_cli_rejects_trailing_command_on_non_command_subcommands(
    tmp_path: Path,
) -> None:
    runs = str(tmp_path / "runs")
    assert main(["version", "--", "extra"]) == EXIT_REFUSED
    assert main(["list", "--runs", runs, "--", "extra"]) == EXIT_REFUSED
    assert main(["status", "--runs", runs, "--id", "r1", "--", "extra"]) == EXIT_REFUSED
    assert main(["follow", "--runs", runs, "--id", "r1", "--", "extra"]) == EXIT_REFUSED
    assert main(["cancel", "--runs", runs, "--id", "r1", "--", "extra"]) == EXIT_REFUSED


def test_cli_exec_cwd_and_missing_executable(tmp_path: Path) -> None:
    workdir = tmp_path / "sub"
    workdir.mkdir()
    proc = _cli("exec", "--cwd", str(workdir), "--", "pwd", "-P")
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.decode().strip() == os.path.realpath(workdir)

    missing = str(tmp_path / "missing")
    assert _cli("exec", "--cwd", missing, "--", "true").returncode == EXIT_REFUSED
    assert _cli("exec", "--", missing).returncode == EXIT_REFUSED


def test_cli_list_returns_only_active_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = str(tmp_path / "runs")
    assert main([*_run_args(runs, "done-1"), "true"]) == EXIT_OK
    assert main(["follow", "--runs", runs, "--id", "done-1"]) == EXIT_OK
    assert main([*_run_args(runs, "active-1"), "sleep", "30"]) == EXIT_OK
    try:
        capsys.readouterr()
        assert main(["status", "--runs", runs, "--id", "active-1"]) == (
            EXIT_STILL_RUNNING
        )
        assert capsys.readouterr().out == ""

        assert main(["list", "--runs", runs]) == EXIT_OK
        entries = json.loads(capsys.readouterr().out)
        assert [item["id"] for item in entries] == ["active-1"]
        assert entries[0]["group"] == "g"
    finally:
        main(["cancel", "--runs", runs, "--id", "active-1"])


@pytest.mark.parametrize("subcommand", ["run", "exec"])
def test_cli_an_unreadable_env_file_is_a_failure(
    tmp_path: Path, subcommand: str, capfd: pytest.CaptureFixture[str]
) -> None:
    env_file = tmp_path / "env.json"
    env_file.mkdir()
    runs = tmp_path / "runs"
    args = _run_args(runs, "env-1") if subcommand == "run" else ["exec", "--"]
    assert main([*args, "true"], env_file=env_file) == EXIT_FAILED
    assert capfd.readouterr().err == "sandbox-exec: Is a directory\n"
    assert not runs.exists()


def _cli_in_shell(redirection: str, *argv: str) -> subprocess.CompletedProcess[bytes]:
    shell = ["sh", "-c", f'exec "$@" {redirection}', "sh"]
    command = [*shell, sys.executable, "-m", "sandbox_exec.cli", *argv]
    return subprocess.run(command, capture_output=True, check=False, timeout=60)


@pytest.mark.parametrize("closed", ["<&-", "<&- >&- 2>&-"])
def test_cli_run_keeps_its_lock_when_the_caller_closed_its_streams(
    tmp_path: Path, closed: str
) -> None:
    runs = tmp_path / "runs"
    args = _run_args(runs, "closed-1")
    assert _cli_in_shell(closed, *args, "sleep", "60").returncode == EXIT_OK
    try:
        status = _cli("status", f"--runs={runs}", "--id=closed-1")
        assert status.returncode == EXIT_STILL_RUNNING
    finally:
        assert main(["cancel", f"--runs={runs}", "--id=closed-1"]) == EXIT_OK


def test_cli_output_that_cannot_be_written_is_a_failure(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    script = "echo out; echo err >&2"
    assert main([*_run_args(runs, "lost-1"), "sh", "-c", script]) == EXIT_OK
    run = (f"--runs={runs}", "--id=lost-1")
    assert _cli("follow", *run).stdout == b"out\n"
    for closed, subcommand in (
        (">&-", "status"),
        (">&-", "follow"),
        ("2>&-", "follow"),
    ):
        proc = _cli_in_shell(closed, subcommand, *run)
        assert proc.returncode == EXIT_FAILED, (closed, subcommand)
        assert b"Traceback" not in proc.stderr


def test_cli_says_why_run_and_cancel_failed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:
    runs = tmp_path / "runs"
    with monkeypatch.context() as patch:
        patch.setattr(sys, "executable", "/usr/bin/false")
        # More than a pipe holds, so that the write outlasts the supervisor.
        command = ["true", "x" * 200_000]
        assert main([*_run_args(runs, "why-1"), *command]) == EXIT_FAILED
    assert capfd.readouterr().err == "sandbox-exec: the supervisor did not start\n"
    (runs / "dead-1").mkdir()
    assert main(["cancel", f"--runs={runs}", "--id=dead-1"]) == EXIT_FAILED
    reason = "sandbox-exec: not confirmed, processes may be left\n"
    assert capfd.readouterr().err == reason


def test_cli_reason_that_cannot_be_written_keeps_the_exit_code(tmp_path: Path) -> None:
    (tmp_path / "dead-1").mkdir()
    proc = _cli_in_shell("2>&-", "cancel", f"--runs={tmp_path}", "--id=dead-1")
    assert proc.returncode == EXIT_FAILED


def test_cli_interrupted_follow_adds_nothing_to_the_output(tmp_path: Path) -> None:
    runs = tmp_path / "runs"
    script = "echo out; echo err >&2; exec sleep 60"
    assert main([*_run_args(runs, "int-1"), "sh", "-c", script]) == EXIT_OK
    command = [sys.executable, "-m", "sandbox_exec.cli", "follow"]
    try:
        with subprocess.Popen(
            [*command, f"--runs={runs}", "--id=int-1"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            assert proc.stdout is not None
            assert proc.stderr is not None
            assert proc.stdout.readline() == b"out\n"
            assert proc.stderr.readline() == b"err\n"
            proc.send_signal(signal.SIGINT)
            assert proc.communicate(timeout=30) == (b"", b"")
        assert proc.returncode == -signal.SIGINT
    finally:
        assert main(["cancel", f"--runs={runs}", "--id=int-1"]) == EXIT_OK

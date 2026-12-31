"""Unit tests for the sandbox-exec CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from sandbox_exec.cli import main
from sandbox_exec.runner import (
    EXIT_ALREADY_EXISTS,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_UNKNOWN,
)


def test_version_outputs_json(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == EXIT_OK
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["name"] == "sandbox-exec"
    assert isinstance(data["version"], str) and data["version"]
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
def test_invalid_cli_arguments_return_refused(argv: list[str]) -> None:
    assert main(argv) == EXIT_REFUSED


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
            "run",
            "--runs",
            runs,
            "--id",
            "cli-1",
            "--group",
            "g1",
            "--timeout",
            "10",
            "--env",
            "OVERRIDE_ME=from-flag",
            "--env",
            "ONLY_FLAG=flag-val",
            "--",
            sys.executable,
            "-c",
            "import json, os; print(json.dumps({k: os.environ.get(k) for k in ['FROM_IMAGE', 'OVERRIDE_ME', 'ONLY_FLAG']}))",
        ],
        env_file=env_file,
    )
    assert code == EXIT_OK

    # Second run with same id returns 3.
    assert (
        main(
            [
                "run",
                "--runs",
                runs,
                "--id",
                "cli-1",
                "--group",
                "g1",
                "--timeout",
                "10",
                "--",
                sys.executable,
                "-c",
                "print('dup')",
            ],
            env_file=env_file,
        )
        == EXIT_ALREADY_EXISTS
    )

    # Follow via CLI subprocess to verify raw stdout/stderr bytes with nothing extra.
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "sandbox_exec.cli",
            "follow",
            "--runs",
            runs,
            "--id",
            "cli-1",
        ],
        capture_output=True,
        check=False,
    )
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
    assert status["group"] == "g1"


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
    assert (
        main(
            [
                "run",
                "--runs",
                str(tmp_path / "runs"),
                "--id",
                "env-err",
                "--group",
                "g1",
                "--timeout",
                "5",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            env_file=bad_env,
        )
        == EXIT_REFUSED
    )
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
    driver = (
        "import sys; from sandbox_exec.cli import main; "
        "raise SystemExit(main(sys.argv[1:]))"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            driver,
            "exec",
            "--cwd",
            str(workdir),
            "--",
            sys.executable,
            "-c",
            "import os; print(os.getcwd())",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert Path(proc.stdout.strip()).resolve() == workdir.resolve()

    assert (
        main(["exec", "--cwd", str(tmp_path / "missing"), "--", sys.executable])
        == EXIT_REFUSED
    )
    assert main(["exec", "--", "/nonexistent-binary-sandbox-exec"]) == EXIT_REFUSED


def test_cli_list_returns_only_active_runs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    runs = str(tmp_path / "runs")
    assert (
        main(
            [
                "run",
                "--runs",
                runs,
                "--id",
                "done-1",
                "--group",
                "g1",
                "--timeout",
                "10",
                "--",
                sys.executable,
                "-c",
                "print('done')",
            ]
        )
        == EXIT_OK
    )
    assert main(["follow", "--runs", runs, "--id", "done-1"]) == EXIT_OK
    assert (
        main(
            [
                "run",
                "--runs",
                runs,
                "--id",
                "active-1",
                "--group",
                "g2",
                "--timeout",
                "30",
                "--",
                sys.executable,
                "-c",
                "import time; time.sleep(30)",
            ]
        )
        == EXIT_OK
    )
    try:
        capsys.readouterr()
        assert main(["status", "--runs", runs, "--id", "active-1"]) == 7
        assert capsys.readouterr().out == ""

        assert main(["list", "--runs", runs]) == EXIT_OK
        entries = json.loads(capsys.readouterr().out)
        assert [item["id"] for item in entries] == ["active-1"]
        assert entries[0]["group"] == "g2"
    finally:
        main(["cancel", "--runs", runs, "--id", "active-1"])

import importlib.metadata
import os
import shutil

import pytest

from director.main import main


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

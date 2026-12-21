import importlib.metadata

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

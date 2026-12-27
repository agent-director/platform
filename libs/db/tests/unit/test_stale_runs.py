"""Cleanup of abandoned PostgreSQL test-server run directories."""

import importlib.util
import os
import subprocess
import time
from pathlib import Path
from types import ModuleType

import pytest


def _load_fixture_module() -> ModuleType:
    path = Path(__file__).with_name("conftest.py")
    spec = importlib.util.spec_from_file_location("_db_fixture_module", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fixtures = _load_fixture_module()
OLD = fixtures._STALE_AGE_SECONDS + 300


def _run_dir(base: Path, name: str, pid_text: str | None, age: float) -> Path:
    run_dir = base / name
    data = run_dir / "data"
    data.mkdir(parents=True)
    paths = [run_dir, data]
    if pid_text is not None:
        pid_file = data / "postmaster.pid"
        pid_file.write_text(pid_text, encoding="utf-8")
        paths.append(pid_file)
    stamp = time.time() - age
    for path in paths:
        os.utime(path, (stamp, stamp))
    return run_dir


def _dead_pid() -> int:
    process = subprocess.Popen(["true"])
    process.wait()
    return process.pid


def test_missing_base_directory_is_a_no_op(tmp_path: Path) -> None:
    fixtures._remove_stale_runs(tmp_path / "absent")


def test_dead_pid_run_is_removed_and_live_pid_run_is_kept(tmp_path: Path) -> None:
    dead = _run_dir(tmp_path, "dead", f"{_dead_pid()}\n/data\n", age=0)
    live = _run_dir(tmp_path, "live", f"{os.getpid()}\n/data\n", age=OLD)

    fixtures._remove_stale_runs(tmp_path)

    assert not dead.exists()
    assert live.exists()


def test_unparseable_pid_file_is_removed_only_when_old(tmp_path: Path) -> None:
    old = _run_dir(tmp_path, "old", "not-a-pid\n", age=OLD)
    young = _run_dir(tmp_path, "young", "not-a-pid\n", age=0)
    empty = _run_dir(tmp_path, "empty", "", age=OLD)

    fixtures._remove_stale_runs(tmp_path)

    assert not old.exists()
    assert not empty.exists()
    assert young.exists()


def test_run_without_pid_file_is_removed_only_when_old(tmp_path: Path) -> None:
    old = _run_dir(tmp_path, "old", None, age=OLD)
    young = _run_dir(tmp_path, "young", None, age=0)

    fixtures._remove_stale_runs(tmp_path)

    assert not old.exists()
    assert young.exists()


def test_run_vanishing_before_stat_is_tolerated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _run_dir(tmp_path, "racy", None, age=OLD)
    original_stat = Path.stat

    def flaky_stat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self == run_dir:
            raise FileNotFoundError(self)
        return original_stat(self)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    fixtures._remove_stale_runs(tmp_path)

    assert run_dir.exists()


def test_stray_files_in_base_directory_are_ignored(tmp_path: Path) -> None:
    stray = tmp_path / "note.txt"
    stray.write_text("keep", encoding="utf-8")

    fixtures._remove_stale_runs(tmp_path)

    assert stray.read_text(encoding="utf-8") == "keep"


def test_pid_file_vanishing_before_stat_is_tolerated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _run_dir(tmp_path, "racy", "not-a-pid\n", age=OLD)
    original_stat = Path.stat

    def flaky_stat(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self.name == "postmaster.pid":
            raise FileNotFoundError(self)
        return original_stat(self)

    monkeypatch.setattr(Path, "stat", flaky_stat)
    fixtures._remove_stale_runs(tmp_path)

    assert run_dir.exists()

"""Cleanup of abandoned PostgreSQL test-server run directories."""

import importlib.util
import os
import shutil
import subprocess
import time
from pathlib import Path
from types import ModuleType

import pytest


def _load_fixture_module() -> ModuleType:
    path = Path(__file__).resolve().parents[1] / "pg_plugin.py"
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


def test_stray_files_in_base_directory_are_ignored(tmp_path: Path) -> None:
    stray = tmp_path / "note.txt"
    stray.write_text("keep", encoding="utf-8")

    fixtures._remove_stale_runs(tmp_path)

    assert stray.read_text(encoding="utf-8") == "keep"


def test_a_path_that_vanished_is_not_stale(tmp_path: Path) -> None:
    assert not fixtures._is_stale(tmp_path / "absent")


@pytest.mark.parametrize("pid_text", [None, "not-a-pid\n"])
def test_a_run_that_vanishes_during_the_check_is_left_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pid_text: str | None
) -> None:
    """Another run's teardown removes its directory after this run has listed it."""
    run_dir = _run_dir(tmp_path, "racy", pid_text, age=OLD)
    is_stale, rmtree = fixtures._is_stale, shutil.rmtree
    removed: list[Path] = []

    def vanish(path: Path) -> bool:
        rmtree(run_dir)
        return is_stale(path)

    def record(path: Path, **_kwargs: object) -> None:
        removed.append(path)

    monkeypatch.setattr(fixtures, "_is_stale", vanish)
    monkeypatch.setattr(fixtures.shutil, "rmtree", record)
    fixtures._remove_stale_runs(tmp_path)

    assert not run_dir.exists()
    assert removed == []

"""Unit tests for the sandbox command runner."""

from __future__ import annotations

import ast
import errno
import fcntl
import hashlib
import io
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import textwrap
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from sandbox_exec import runner
from sandbox_exec.runner import (
    DEFAULT_CANCEL_GRACE_SECONDS,
    DEFAULT_CANCEL_WAIT_SECONDS,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_UPLOAD_BYTES,
    EXIT_ALREADY_EXISTS,
    EXIT_FAILED,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_STILL_RUNNING,
    EXIT_UNKNOWN,
    EXIT_UPLOAD_INCOMPLETE,
    MAX_UPLOAD_DEPTH,
    MAX_UPLOAD_ENTRIES,
    build_command_env,
    cancel_run,
    cleanup_abandoned_staging,
    follow_run,
    list_runs,
    run_command,
    status_run,
)

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "command_results.json"
_LINUX_TREES = pytest.mark.skipif(
    sys.platform != "linux",
    reason="descendant tracking requires Linux /proc and PR_SET_CHILD_SUBREAPER",
)


def _make_tar(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _tar_upload(tar_bytes: bytes) -> dict[str, Any]:
    return {
        "files_bytes": len(tar_bytes),
        "files_sha256": hashlib.sha256(tar_bytes).hexdigest(),
        "stdin_stream": io.BytesIO(tar_bytes),
    }


def _start(runs_dir: Path, run_id: str, script: str, **options: Any) -> int:
    options = {"group": "grp-1", "timeout": 60.0, "cancel_grace": 0.3, **options}
    return run_command(
        runs_dir=runs_dir,
        run_id=run_id,
        command=[sys.executable, "-c", script],
        **options,
    )


def _wait_for_text(path: Path, *, timeout: float = 15.0) -> str:
    """Return the content of path once a whole line is there."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and (text := path.read_text(encoding="utf-8")).endswith("\n"):
            return text
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for {path.name}")


def _orphan_a_command(runs_dir: Path, run_id: str, **options: Any) -> int:
    """Start a command, kill its supervisor with SIGKILL, and return the command's PID."""
    pids_file = runs_dir.parent / f"{run_id}.pids"
    script = (
        "import os, pathlib, time\n"
        "print('x' * 99, flush=True)\n"
        f"pathlib.Path({str(pids_file)!r}).write_text(f'{{os.getppid()}} {{os.getpid()}}\\n')\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, run_id, script, **options) == EXIT_OK
    supervisor_pid, command_pid = map(int, _wait_for_text(pids_file).split())
    saved_bytes = min(100, options.get("max_output", 100))
    deadline = time.monotonic() + 15
    while (runs_dir / run_id / "stdout").stat().st_size < saved_bytes:
        assert time.monotonic() < deadline, "The output was not saved in time"
        time.sleep(0.02)
    os.kill(supervisor_pid, signal.SIGKILL)
    assert _wait_for_status(runs_dir, run_id)["status"] == "lost"
    return command_pid


def _dead_run(runs_dir: Path, run_id: str) -> Path:
    """A run folder whose supervisor is gone without a result."""
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True)
    for name in ("stdout", "stderr", "runner.lock", "cancel.armed"):
        (run_dir / name).touch()
    meta = {
        "id": run_id,
        "group": "grp-1",
        "started_at": "2026-12-29T00:00:00.000000Z",
    }
    (run_dir / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return run_dir


def _wait_for_status(
    runs_dir: Path, run_id: str, *, timeout: float = 15.0
) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        code, payload = status_run(runs_dir, run_id)
        if code == EXIT_OK and payload is not None:
            return payload
        time.sleep(0.03)
    raise AssertionError(f"Timed out waiting for run {run_id} to finish")


def _wait_until_running(runs_dir: Path, run_id: str, *, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        active = {entry["id"] for entry in list_runs(runs_dir)}
        if run_id in active:
            return
        time.sleep(0.02)
    raise AssertionError(f"Timed out waiting for run {run_id} to appear in list")


def test_default_limits() -> None:
    assert DEFAULT_MAX_OUTPUT_BYTES == 64 * 1024 * 1024
    assert DEFAULT_MAX_UPLOAD_BYTES == 64 * 1024 * 1024
    assert DEFAULT_CANCEL_GRACE_SECONDS == 10.0
    assert DEFAULT_CANCEL_WAIT_SECONDS > DEFAULT_CANCEL_GRACE_SECONDS


def test_concurrent_run_with_same_id_starts_once(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    marker = tmp_path / "starts.log"
    barrier = threading.Barrier(2)

    def invoke() -> int:
        barrier.wait(timeout=5.0)
        return run_command(
            runs_dir=runs_dir,
            run_id="dup-1",
            group="grp-1",
            timeout=10.0,
            command=[
                sys.executable,
                "-c",
                f"open({str(marker)!r}, 'a').write('started\\n')",
            ],
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(invoke) for _ in range(2)]
        codes = sorted(f.result() for f in futures)

    assert codes == [EXIT_OK, EXIT_ALREADY_EXISTS]
    result = _wait_for_status(runs_dir, "dup-1")
    assert result["status"] == "exited"
    assert result["exit_code"] == 0
    assert marker.read_text(encoding="utf-8").splitlines() == ["started"]


def test_run_directory_mode_and_symlink_refusal(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    code = run_command(
        runs_dir=runs_dir,
        run_id="perm-1",
        group="grp-1",
        timeout=10.0,
        command=[sys.executable, "-c", "print('ok')"],
    )
    assert code == EXIT_OK
    _wait_for_status(runs_dir, "perm-1")
    mode = stat.S_IMODE((runs_dir / "perm-1").stat().st_mode)
    assert mode == 0o700

    # Symlinked run folder must not be followed by status/follow/cancel.
    target = tmp_path / "elsewhere"
    target.mkdir()
    (target / "result.json").write_text('{"status":"exited"}', encoding="utf-8")
    (runs_dir / "link-id").symlink_to(target)
    status_code, _ = status_run(runs_dir, "link-id")
    assert status_code == EXIT_UNKNOWN
    assert follow_run(runs_dir, "link-id") == EXIT_UNKNOWN
    assert cancel_run(runs_dir, run_id="link-id") == EXIT_UNKNOWN


def test_upload_valid_and_failure_leaves_id_free(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    tar_bytes = _make_tar([("sub/hello.txt", b"hello world")])
    valid = _tar_upload(tar_bytes)
    for fault in (
        {"stdin_stream": io.BytesIO(tar_bytes[:-5])},
        {"stdin_stream": io.BytesIO(tar_bytes + b"extra")},
        {"files_sha256": "0" * 64, "stdin_stream": io.BytesIO(tar_bytes)},
    ):
        upload = {**valid, **fault}
        assert _start(runs_dir, "up-1", "pass", **upload) == EXIT_UPLOAD_INCOMPLETE
        assert not (runs_dir / "up-1").exists()

    uploaded = runs_dir / "up-1" / "files" / "sub" / "hello.txt"
    script = f"import pathlib; print(pathlib.Path({str(uploaded)!r}).read_text())"
    assert _start(runs_dir, "up-1", script, **valid) == EXIT_OK
    result = _wait_for_status(runs_dir, "up-1")
    assert result["status"] == "exited"
    assert result["exit_code"] == 0
    assert (runs_dir / "up-1" / "stdout").read_bytes() == b"hello world\n"


def test_abandoned_staging_cleanup(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    old_staging = runs_dir / ".staging-old-1234"
    old_staging.mkdir()
    (old_staging / "meta.json").write_text("{}", encoding="utf-8")
    old_time = time.time() - 7200
    os.utime(old_staging, (old_time, old_time))

    locked_staging = runs_dir / ".staging-locked-9999"
    locked_staging.mkdir()
    lock_file = locked_staging / "runner.lock"
    lock_fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
    os.utime(locked_staging, (old_time, old_time))

    fresh_staging = runs_dir / ".staging-fresh-5678"
    fresh_staging.mkdir()

    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        cleanup_abandoned_staging(runs_dir)
    finally:
        os.close(lock_fd)

    assert not old_staging.exists()
    assert locked_staging.exists()
    assert fresh_staging.exists()


@pytest.mark.parametrize(
    "tar_builder",
    [
        "absolute",
        "dotdot",
        "symlink",
        "hardlink",
        "fifo",
        "char_device",
        "block_device",
        "too_many_files",
        "too_many_dirs",
        "duplicate_entry",
        "compressed_tar",
    ],
)
def test_malicious_or_oversized_tar_refused(tmp_path: Path, tar_builder: str) -> None:
    runs_dir = tmp_path / "runs"
    buf = io.BytesIO()
    mode = "w:gz" if tar_builder == "compressed_tar" else "w"
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        if tar_builder == "absolute":
            info = tarfile.TarInfo(name="/etc/passwd")
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
        elif tar_builder == "dotdot":
            info = tarfile.TarInfo(name="a/../../escape.txt")
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
        elif tar_builder == "symlink":
            info = tarfile.TarInfo(name="link")
            info.type = tarfile.SYMTYPE
            info.linkname = "/etc/passwd"
            tf.addfile(info)
        elif tar_builder == "hardlink":
            info = tarfile.TarInfo(name="hlink")
            info.type = tarfile.LNKTYPE
            info.linkname = "other"
            tf.addfile(info)
        elif tar_builder == "fifo":
            info = tarfile.TarInfo(name="pipe")
            info.type = tarfile.FIFOTYPE
            tf.addfile(info)
        elif tar_builder == "char_device":
            info = tarfile.TarInfo(name="cdev")
            info.type = tarfile.CHRTYPE
            info.devmajor = 1
            info.devminor = 3
            tf.addfile(info)
        elif tar_builder == "block_device":
            info = tarfile.TarInfo(name="bdev")
            info.type = tarfile.BLKTYPE
            info.devmajor = 8
            info.devminor = 0
            tf.addfile(info)
        elif tar_builder == "too_many_files":
            for i in range(1001):
                info = tarfile.TarInfo(name=f"f{i}.txt")
                info.size = 0
                tf.addfile(info, io.BytesIO(b""))
        elif tar_builder == "too_many_dirs":
            for i in range(1001):
                info = tarfile.TarInfo(name=f"d{i}")
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
        elif tar_builder == "duplicate_entry":
            for payload in (b"first", b"second"):
                info = tarfile.TarInfo(name="dup.txt")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
        elif tar_builder == "compressed_tar":
            info = tarfile.TarInfo(name="ok.txt")
            info.size = 2
            tf.addfile(info, io.BytesIO(b"hi"))

    tar_bytes = buf.getvalue()
    digest = hashlib.sha256(tar_bytes).hexdigest()

    code = run_command(
        runs_dir=runs_dir,
        run_id="bad-tar",
        group="grp-1",
        timeout=10.0,
        command=[sys.executable, "-c", "print('nope')"],
        files_bytes=len(tar_bytes),
        files_sha256=digest,
        stdin_stream=io.BytesIO(tar_bytes),
    )
    assert code == EXIT_REFUSED
    assert not (runs_dir / "bad-tar").exists()


def test_crash_between_rename_and_start_reports_lost(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    _dead_run(runs_dir, "crashed-1")

    code, payload = status_run(runs_dir, "crashed-1")
    assert code == EXIT_OK
    assert payload is not None
    assert payload["status"] == "lost"
    assert payload["id"] == "crashed-1"
    assert payload["group"] == "grp-1"
    assert payload["exit_code"] is None
    assert payload["signal"] is None
    assert payload["ended_at"] is None
    assert list_runs(runs_dir) == []


def test_works_with_readonly_workspace_when_runs_elsewhere(tmp_path: Path) -> None:
    ro_workspace = tmp_path / "ro-workspace"
    ro_workspace.mkdir()
    (ro_workspace / "data.txt").write_text("readonly-ok", encoding="utf-8")
    os.chmod(ro_workspace, 0o555)
    runs_dir = tmp_path / "writable-runs"

    try:
        code = run_command(
            runs_dir=runs_dir,
            run_id="ro-1",
            group="grp-1",
            timeout=10.0,
            cwd=str(ro_workspace),
            command=[
                sys.executable,
                "-c",
                "import pathlib; print(pathlib.Path('data.txt').read_text())",
            ],
        )
        assert code == EXIT_OK
        out = io.BytesIO()
        err = io.BytesIO()
        assert follow_run(runs_dir, "ro-1", stdout_out=out, stderr_out=err) == EXIT_OK
        assert out.getvalue() == b"readonly-ok\n"
        assert err.getvalue() == b""
        result = _wait_for_status(runs_dir, "ro-1")
        assert result["status"] == "exited"
        assert result["exit_code"] == 0
    finally:
        os.chmod(ro_workspace, 0o755)


def test_streams_exit_code_signal_timeout_and_not_started(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"

    # 1. Both streams in full + non-zero exit code.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="streams-1",
            group="grp-1",
            timeout=10.0,
            command=[
                sys.executable,
                "-c",
                "import sys; sys.stdout.buffer.write(b'out-1\\x00\\xff'); sys.stderr.buffer.write(b'err-2'); sys.exit(42)",
            ],
        )
        == EXIT_OK
    )
    out = io.BytesIO()
    err = io.BytesIO()
    assert follow_run(runs_dir, "streams-1", stdout_out=out, stderr_out=err) == EXIT_OK
    assert out.getvalue() == b"out-1\x00\xff"
    assert err.getvalue() == b"err-2"
    res = _wait_for_status(runs_dir, "streams-1")
    assert res["status"] == "exited"
    assert res["exit_code"] == 42
    assert res["signal"] is None
    assert res["stdout_bytes"] == len(b"out-1\x00\xff")
    assert res["stderr_bytes"] == len(b"err-2")
    assert res["truncated"] is False

    # 2. Signal termination.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="sig-1",
            group="grp-1",
            timeout=10.0,
            command=[
                sys.executable,
                "-c",
                "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
            ],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "sig-1")
    assert res["status"] == "signalled"
    assert res["signal"] == int(signal.SIGKILL)
    assert res["exit_code"] is None

    # 3. Timeout.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="to-1",
            group="grp-1",
            timeout=0.3,
            command=[sys.executable, "-c", "import time; time.sleep(30)"],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "to-1")
    assert res["status"] == "timed_out"
    assert res["exit_code"] is None

    # 4. Program that cannot start.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="missing-1",
            group="grp-1",
            timeout=10.0,
            command=["/nonexistent-binary-for-sandbox-exec-test"],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "missing-1")
    assert res["status"] == "not_started"
    assert res["exit_code"] is None
    assert res["signal"] is None


def test_follow_resume_from_offset_delivers_every_byte_once(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    gate = tmp_path / "gate"
    script = (
        "import pathlib, sys, time\n"
        "for i in range(10):\n"
        "    print(f'line-{i:02d}', flush=True)\n"
        f"while not pathlib.Path({str(gate)!r}).exists():\n"
        "    time.sleep(0.02)\n"
        "for i in range(10, 20):\n"
        "    print(f'line-{i:02d}', flush=True)\n"
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="follow-1",
            group="grp-1",
            timeout=15.0,
            command=[sys.executable, "-c", script],
        )
        == EXIT_OK
    )

    # Start a live `follow` process, read exactly 10 lines, then stop it.
    follower = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "sandbox_exec.cli",
            "follow",
            "--runs",
            str(runs_dir),
            "--id",
            "follow-1",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert follower.stdout is not None and follower.stderr is not None
    part1_lines: list[bytes] = []
    try:
        for _ in range(10):
            line = follower.stdout.readline()
            assert line, "follower closed before 10 lines"
            part1_lines.append(line)
    finally:
        follower.terminate()
        follower.wait(timeout=5.0)
    assert follower.stderr.read() == b""
    part1 = b"".join(part1_lines)
    expected_first = "".join(f"line-{i:02d}\n" for i in range(10)).encode("utf-8")
    assert part1 == expected_first

    # Release gate and resume follow from len(part1).
    gate.write_text("go", encoding="utf-8")
    part2_buf = io.BytesIO()
    err_buf = io.BytesIO()
    assert (
        follow_run(
            runs_dir,
            "follow-1",
            stdout_from=len(part1),
            stderr_from=0,
            stdout_out=part2_buf,
            stderr_out=err_buf,
        )
        == EXIT_OK
    )
    combined = part1 + part2_buf.getvalue()
    expected_all = "".join(f"line-{i:02d}\n" for i in range(20)).encode("utf-8")
    assert combined == expected_all
    assert err_buf.getvalue() == b""


def test_fake_result_text_on_stdout_does_not_affect_status(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    fake = json.dumps(
        {
            "id": "spoof-1",
            "group": "grp-1",
            "status": "exited",
            "exit_code": 0,
            "signal": None,
            "started_at": "2026-12-29T00:00:00Z",
            "ended_at": "2026-12-29T00:00:01Z",
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
            "truncated": False,
        }
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="spoof-1",
            group="grp-1",
            timeout=10.0,
            command=[
                sys.executable,
                "-c",
                f"import sys; print({fake!r}); sys.exit(7)",
            ],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "spoof-1")
    assert res["status"] == "exited"
    assert res["exit_code"] == 7


def test_cancel_kills_a_child_that_ignores_sigterm(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    script = (
        "import pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
        "while True:\n"
        "    time.sleep(1)\n"
    )
    # Use a short cancel_grace in this unit test so it proves SIGTERM -> SIGKILL
    # escalation without waiting 10 seconds, while production default stays 10s.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="ign-1",
            group="grp-1",
            timeout=30.0,
            command=[sys.executable, "-c", script],
            cancel_grace=0.3,
        )
        == EXIT_OK
    )
    deadline = time.monotonic() + 10.0
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ready.exists()

    def forbidden(*_args: Any) -> None:
        raise AssertionError("cancel leaves every signal to the supervisor")

    monkeypatch.setattr(os, "kill", forbidden)
    monkeypatch.setattr(os, "killpg", forbidden)

    assert cancel_run(runs_dir, run_id="ign-1") == EXIT_OK
    res = _wait_for_status(runs_dir, "ign-1")
    assert res["status"] == "cancelled"


def test_terminate_uses_only_positive_single_pid_signals(tmp_path: Path) -> None:
    """End a process tree inside an isolated helper process (never pytest's PID)."""
    ready = tmp_path / "ready"
    pkg_parent = str(Path(__file__).resolve().parents[2])
    driver = f"""
import json, os, pathlib, signal, subprocess, sys, time
sys.path.insert(0, {pkg_parent!r})
from sandbox_exec.runner import _ProcessTree

child = subprocess.Popen(
    [
        sys.executable,
        "-c",
        (
            "import pathlib, signal, time\\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\\n"
            f"pathlib.Path({str(ready)!r}).write_text('ready')\\n"
            "time.sleep(30)\\n"
        ),
    ],
    start_new_session=True,
)
deadline = time.monotonic() + 5.0
while not pathlib.Path({str(ready)!r}).exists() and time.monotonic() < deadline:
    time.sleep(0.02)
assert pathlib.Path({str(ready)!r}).exists()

real_kill = os.kill
calls = []

def guarded_kill(pid, sig):
    assert pid > 0, f"Forbidden os.kill with pid={{pid}}"
    calls.append([pid, int(sig)])
    real_kill(pid, sig)

def forbidden_killpg(*args, **kwargs):
    raise AssertionError("os.killpg is forbidden under OpenShell seccomp")

os.kill = guarded_kill
os.killpg = forbidden_killpg

tree = _ProcessTree(child.pid)
tree.terminate(0.2)
assert tree.gone and tree.child_rc == -signal.SIGKILL
print(json.dumps({{"child_pid": child.pid, "calls": calls}}))
"""
    proc = subprocess.run(
        [sys.executable, "-c", driver],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    child_pid = data["child_pid"]
    calls = [tuple(c) for c in data["calls"]]
    assert all(pid > 0 for pid, _ in calls)
    assert (child_pid, int(signal.SIGTERM)) in calls
    assert (child_pid, int(signal.SIGKILL)) in calls


def test_cancel_finished_run_does_not_signal_stale_pid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="done-1",
            group="grp-done",
            timeout=10.0,
            command=[sys.executable, "-c", "print('done')"],
        )
        == EXIT_OK
    )
    _wait_for_status(runs_dir, "done-1")

    def forbidden_kill(pid: int, sig: int) -> None:
        raise AssertionError(f"Should not signal finished run pid={pid} sig={sig}")

    monkeypatch.setattr(os, "kill", forbidden_kill)
    assert cancel_run(runs_dir, run_id="done-1") == EXIT_OK
    assert cancel_run(runs_dir, group="grp-done") == EXIT_OK


@_LINUX_TREES
def test_cancel_ends_grandchild_and_double_forked_session_leader(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    pids_file = tmp_path / "pids.json"
    script = f"""
import json, os, pathlib, signal, subprocess, sys, time

# Grandchild in same session
grandchild = subprocess.Popen(
    [sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(60)"]
)

# Double-forked daemon in a new session
r_fd, w_fd = os.pipe()
pid1 = os.fork()
if pid1 == 0:
    os.close(r_fd)
    os.setsid()
    pid2 = os.fork()
    if pid2 == 0:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        os.write(w_fd, str(os.getpid()).encode())
        os.close(w_fd)
        time.sleep(60)
        os._exit(0)
    os.close(w_fd)
    os._exit(0)
os.close(w_fd)
os.waitpid(pid1, 0)
daemon_pid = int(os.read(r_fd, 64).decode())
os.close(r_fd)

pathlib.Path({str(pids_file)!r}).write_text(
    json.dumps({{"grandchild": grandchild.pid, "daemon": daemon_pid}}) + "\\n"
)
time.sleep(60)
"""
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="desc-1",
            group="grp-1",
            timeout=30.0,
            command=[sys.executable, "-c", script],
            cancel_grace=0.3,
        )
        == EXIT_OK
    )
    pids = json.loads(_wait_for_text(pids_file))

    assert cancel_run(runs_dir, run_id="desc-1") == EXIT_OK
    res = _wait_for_status(runs_dir, "desc-1")
    assert res["status"] == "cancelled"

    for pid in pids.values():
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_cancel_group_only_stops_target_group(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    sleeper = [sys.executable, "-c", "import time; time.sleep(30)"]
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="g1-a",
            group="grp-a",
            timeout=30.0,
            command=sleeper,
            cancel_grace=0.3,
        )
        == EXIT_OK
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="g1-b",
            group="grp-a",
            timeout=30.0,
            command=sleeper,
            cancel_grace=0.3,
        )
        == EXIT_OK
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="g2-a",
            group="grp-b",
            timeout=30.0,
            command=sleeper,
            cancel_grace=0.3,
        )
        == EXIT_OK
    )
    _wait_until_running(runs_dir, "g1-a")
    _wait_until_running(runs_dir, "g1-b")
    _wait_until_running(runs_dir, "g2-a")

    try:
        assert cancel_run(runs_dir, group="grp-a") == EXIT_OK
        assert _wait_for_status(runs_dir, "g1-a")["status"] == "cancelled"
        assert _wait_for_status(runs_dir, "g1-b")["status"] == "cancelled"
        active = {entry["id"] for entry in list_runs(runs_dir)}
        assert "g2-a" in active
    finally:
        cancel_run(runs_dir, run_id="g2-a")


def test_output_truncation_keeps_command_running(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    marker = tmp_path / "completed"
    script = (
        "import pathlib, sys\n"
        "sys.stdout.buffer.write(b'A' * 5000)\n"
        "sys.stdout.buffer.flush()\n"
        "sys.stderr.buffer.write(b'B' * 50)\n"
        "sys.stderr.buffer.flush()\n"
        f"pathlib.Path({str(marker)!r}).write_text('done')\n"
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="trunc-1",
            group="grp-1",
            timeout=10.0,
            max_output=100,
            command=[sys.executable, "-c", script],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "trunc-1")
    assert res["status"] == "exited"
    assert res["exit_code"] == 0
    assert marker.read_text(encoding="utf-8") == "done"
    assert res["stdout_bytes"] == 100
    assert res["stderr_bytes"] == 50
    assert res["stdout_truncated"] is True
    assert res["stderr_truncated"] is False
    assert res["truncated"] is True
    assert (runs_dir / "trunc-1" / "stdout").read_bytes() == b"A" * 100
    assert (runs_dir / "trunc-1" / "stderr").read_bytes() == b"B" * 50


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "a" * 65,
        "../escape",
        "with space",
        "dot.name",
        "slash/name",
        "colon:name",
        "café",
    ],
)
def test_invalid_id_or_group_refused(tmp_path: Path, bad_id: str) -> None:
    runs_dir = tmp_path / "runs"
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id=bad_id,
            group="good",
            timeout=10.0,
            command=[sys.executable, "-c", "pass"],
        )
        == EXIT_REFUSED
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="good",
            group=bad_id,
            timeout=10.0,
            command=[sys.executable, "-c", "pass"],
        )
        == EXIT_REFUSED
    )


def test_nul_bytes_and_invalid_runs_dir_are_refused(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="nul-cmd",
            group="grp-1",
            timeout=10.0,
            command=["echo", "bad\x00arg"],
        )
        == EXIT_REFUSED
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="nul-cwd",
            group="grp-1",
            timeout=10.0,
            cwd="/tmp\x00bad",
            command=[sys.executable, "-c", "pass"],
        )
        == EXIT_REFUSED
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="nul-env",
            group="grp-1",
            timeout=10.0,
            env={"BAD": "val\x00ue"},
            command=[sys.executable, "-c", "pass"],
        )
        == EXIT_REFUSED
    )
    assert not (runs_dir / "nul-cmd").exists()

    # runs_dir pointing to a regular file is refused cleanly (no traceback).
    file_runs = tmp_path / "not-a-dir"
    file_runs.write_text("x", encoding="utf-8")
    assert (
        run_command(
            runs_dir=file_runs,
            run_id="file-runs",
            group="grp-1",
            timeout=10.0,
            command=[sys.executable, "-c", "pass"],
        )
        == EXIT_REFUSED
    )


def test_a_killed_supervisor_gives_lost_and_cancel_does_not_claim_gone(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    command_pid = _orphan_a_command(runs_dir, "orphan-1", max_output=10)
    try:
        result = _wait_for_status(runs_dir, "orphan-1")
        assert result["exit_code"] is None
        assert result["stdout_bytes"] == 10
        assert result["truncated"] is True
        os.kill(command_pid, 0)
        assert cancel_run(runs_dir, run_id="orphan-1") == EXIT_FAILED
        assert cancel_run(runs_dir, group="grp-1") == EXIT_FAILED
    finally:
        os.kill(command_pid, signal.SIGKILL)


def test_runner_source_never_uses_killpg_or_pidfd_open() -> None:
    pkg_dir = Path(__file__).resolve().parents[2] / "sandbox_exec"
    forbidden = {"killpg", "pidfd_open"}
    for py_file in sorted(pkg_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in forbidden:
                raise AssertionError(f"{py_file.name} references .{node.attr}")
            if isinstance(node, ast.Name) and node.id in forbidden:
                raise AssertionError(f"{py_file.name} references {node.id}")


def test_command_results_fixture_matches_real_runner_schema(tmp_path: Path) -> None:
    """Verify every fixture entry matches real runner outputs across all statuses."""
    assert FIXTURE_PATH.exists(), f"Missing fixture {FIXTURE_PATH}"
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert isinstance(fixtures, list)

    runs_dir = tmp_path / "runs"
    real_by_key: dict[tuple[str, bool], dict[str, Any]] = {}

    # 1. exited (non-truncated)
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="fx-exited",
            group="fx-grp",
            timeout=10.0,
            command=[sys.executable, "-c", "print('hi')"],
        )
        == EXIT_OK
    )
    real_by_key[("exited", False)] = _wait_for_status(runs_dir, "fx-exited")

    # 2. exited (truncated)
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="fx-trunc",
            group="fx-grp",
            timeout=10.0,
            max_output=10,
            command=[sys.executable, "-c", "print('A' * 100)"],
        )
        == EXIT_OK
    )
    real_by_key[("exited", True)] = _wait_for_status(runs_dir, "fx-trunc")

    # 3. signalled
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="fx-sig",
            group="fx-grp",
            timeout=10.0,
            command=[
                sys.executable,
                "-c",
                "import os, signal; os.kill(os.getpid(), signal.SIGKILL)",
            ],
        )
        == EXIT_OK
    )
    real_by_key[("signalled", False)] = _wait_for_status(runs_dir, "fx-sig")

    # 4. timed_out
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="fx-to",
            group="fx-grp",
            timeout=0.2,
            command=[sys.executable, "-c", "import time; time.sleep(30)"],
        )
        == EXIT_OK
    )
    real_by_key[("timed_out", False)] = _wait_for_status(runs_dir, "fx-to")

    # 5. cancelled
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="fx-cancel",
            group="fx-grp",
            timeout=30.0,
            command=[sys.executable, "-c", "import time; time.sleep(30)"],
            cancel_grace=0.2,
        )
        == EXIT_OK
    )
    _wait_until_running(runs_dir, "fx-cancel")
    assert cancel_run(runs_dir, run_id="fx-cancel") == EXIT_OK
    real_by_key[("cancelled", False)] = _wait_for_status(runs_dir, "fx-cancel")

    # 6. not_started
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="fx-not-started",
            group="fx-grp",
            timeout=10.0,
            command=["/nonexistent-binary-for-fixture-check"],
        )
        == EXIT_OK
    )
    real_by_key[("not_started", False)] = _wait_for_status(runs_dir, "fx-not-started")

    # 7. lost (unlocked runner.lock, no result.json)
    _dead_run(runs_dir, "fx-lost")
    lost_code, lost_res = status_run(runs_dir, "fx-lost")
    assert lost_code == EXIT_OK and lost_res is not None
    real_by_key[("lost", True)] = lost_res

    assert len(fixtures) == len(real_by_key)
    seen_keys: set[tuple[str, bool]] = set()
    for item in fixtures:
        key = (item["status"], bool(item["truncated"]))
        assert key not in seen_keys, f"Duplicate fixture entry for {key}"
        seen_keys.add(key)
        assert key in real_by_key, f"Unexpected fixture status/truncated pair: {key}"
        real = real_by_key[key]
        assert set(item.keys()) == set(real.keys())
        for field_name in real:
            assert type(item[field_name]) is type(real[field_name]), (
                f"{key}.{field_name}: fixture {type(item[field_name])} != real {type(real[field_name])}"
            )
        # Verify semantic invariants on both real and fixture results.
        for sample in (item, real):
            assert sample["started_at"].endswith("Z")
            assert sample["stdout_bytes"] >= 0 and sample["stderr_bytes"] >= 0
            assert sample["truncated"] == (
                sample["stdout_truncated"] or sample["stderr_truncated"]
            )
            if sample["status"] == "exited":
                assert isinstance(sample["exit_code"], int)
                assert 0 <= sample["exit_code"] <= 255
                assert sample["signal"] is None
                assert isinstance(sample["ended_at"], str) and sample[
                    "ended_at"
                ].endswith("Z")
            elif sample["status"] == "signalled":
                assert sample["exit_code"] is None
                assert isinstance(sample["signal"], int) and sample["signal"] > 0
                assert isinstance(sample["ended_at"], str) and sample[
                    "ended_at"
                ].endswith("Z")
            elif sample["status"] == "lost":
                assert sample["exit_code"] is None
                assert sample["signal"] is None
                assert sample["ended_at"] is None
            else:
                assert sample["exit_code"] is None
                assert sample["signal"] is None
                assert isinstance(sample["ended_at"], str) and sample[
                    "ended_at"
                ].endswith("Z")


def test_output_write_failure_kills_child_process(tmp_path: Path) -> None:
    """An OSError while writing stdout/stderr must terminate the child before exiting."""
    runs_dir = tmp_path / "runs"
    pid_file = tmp_path / "child.pid"
    pkg_parent = str(Path(__file__).resolve().parents[2])
    # Run the supervisor under a tight RLIMIT_FSIZE (4096 bytes) so writing 16 KiB
    # to stdout raises EFBIG inside the supervisor.
    driver = f"""
import resource, sys
from pathlib import Path
sys.path.insert(0, {pkg_parent!r})
from sandbox_exec.runner import run_command
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
rc = run_command(
    runs_dir=Path({str(runs_dir)!r}),
    run_id="fsize-1",
    group="grp-fsize",
    timeout=30.0,
    command=[
        sys.executable,
        "-c",
        (
            "import os, pathlib, sys, time\\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(f'{{{{os.getpid()}}}}\\\\n')\\n"
            "sys.stdout.buffer.write(b'X' * 16384)\\n"
            "sys.stdout.buffer.flush()\\n"
            "time.sleep(30)\\n"
        ),
    ],
    cancel_grace=0.2,
)
raise SystemExit(rc)
"""
    proc = subprocess.run(
        [sys.executable, "-c", driver],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr
    child_pid = int(_wait_for_text(pid_file))

    # Wait for supervisor to exit (status reports lost because stdout write failed).
    res = _wait_for_status(runs_dir, "fsize-1")
    assert res["status"] == "lost"

    # The child process must have been killed by the supervisor before releasing lock.
    with pytest.raises(ProcessLookupError):
        os.kill(child_pid, 0)


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="descendant cleanup requires Linux /proc and PR_SET_CHILD_SUBREAPER",
)
def test_background_descendant_with_redirected_stdio_is_terminated_on_exit(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    bg_pid_file = tmp_path / "bg.pid"
    script = (
        "import pathlib, subprocess, sys\n"
        "p = subprocess.Popen(\n"
        "    [sys.executable, '-c', 'import time; time.sleep(60)'],\n"
        "    stdin=subprocess.DEVNULL,\n"
        "    stdout=subprocess.DEVNULL,\n"
        "    stderr=subprocess.DEVNULL,\n"
        "    start_new_session=True,\n"
        ")\n"
        f"pathlib.Path({str(bg_pid_file)!r}).write_text(str(p.pid))\n"
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="bg-desc-1",
            group="grp-bg",
            timeout=10.0,
            command=[sys.executable, "-c", script],
            cancel_grace=0.2,
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "bg-desc-1")
    assert res["status"] == "exited"
    assert res["exit_code"] == 0
    bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())
    with pytest.raises(ProcessLookupError):
        os.kill(bg_pid, 0)


def test_cancel_group_handles_many_historical_runs_without_holding_fds(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    for i in range(150):
        rd = runs_dir / f"hist-{i:03d}"
        rd.mkdir()
        (rd / "meta.json").write_text(
            json.dumps(
                {
                    "id": f"hist-{i:03d}",
                    "group": "grp-many",
                    "started_at": "2026-12-29T00:00:00.000000Z",
                }
            ),
            encoding="utf-8",
        )
        (rd / "result.json").write_text(
            json.dumps(
                {
                    "id": f"hist-{i:03d}",
                    "group": "grp-many",
                    "status": "exited",
                    "exit_code": 0,
                    "signal": None,
                    "started_at": "2026-12-29T00:00:00.000000Z",
                    "ended_at": "2026-12-29T00:00:01.000000Z",
                    "stdout_bytes": 0,
                    "stderr_bytes": 0,
                    "stdout_truncated": False,
                    "stderr_truncated": False,
                    "truncated": False,
                }
            ),
            encoding="utf-8",
        )

    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="live-1",
            group="grp-many",
            timeout=30.0,
            command=[sys.executable, "-c", "import time; time.sleep(30)"],
            cancel_grace=0.2,
        )
        == EXIT_OK
    )
    _wait_until_running(runs_dir, "live-1")
    # Run cancel_run in a subprocess with RLIMIT_NOFILE below the 150 historical runs
    # so holding one FD per directory would deterministically fail with EMFILE.
    pkg_parent = str(Path(__file__).resolve().parents[2])
    cancel_driver = f"""
import resource, sys
from pathlib import Path
sys.path.insert(0, {pkg_parent!r})
from sandbox_exec.runner import cancel_run
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
target = min(soft, 64)
resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
raise SystemExit(cancel_run(Path({str(runs_dir)!r}), group="grp-many"))
"""
    proc = subprocess.run(
        [sys.executable, "-c", cancel_driver],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr
    assert _wait_for_status(runs_dir, "live-1")["status"] == "cancelled"


def test_no_free_file_descriptor_is_never_reported_as_an_ended_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "run-1", "import time; time.sleep(60)") == EXIT_OK
    real_open = os.open

    for failing in ("run-1", "runner.lock", "result.json"):

        def fail(
            path: Any, flags: int, *args: Any, bad: str = failing, **kwargs: Any
        ) -> int:
            if path == bad:
                raise OSError(errno.EMFILE, "Too many open files")
            return real_open(path, flags, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(os, "open", fail)
            with pytest.raises(OSError, match="Too many open files"):
                status_run(runs_dir, "run-1")
            if failing != "result.json":
                with pytest.raises(OSError, match="Too many open files"):
                    list_runs(runs_dir)
            if failing == "run-1":
                assert cancel_run(runs_dir, group="grp-1") == EXIT_FAILED

    assert cancel_run(runs_dir, run_id="run-1") == EXIT_OK


def test_cancel_drains_large_cleanup_output_during_grace_period(tmp_path: Path) -> None:
    """At one pipe buffer per poll interval, this much output would outlast the grace."""
    size = 64 * 1024 * 1024
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    script = (
        "import pathlib, signal, sys, time\n"
        "def on_term(_s, _f):\n"
        f"    for _ in range({size // 65536}): sys.stdout.buffer.write(b'Z' * 65536)\n"
        "    sys.stdout.buffer.flush()\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        f"pathlib.Path({str(ready)!r}).write_text('ready')\n"
        "time.sleep(30)\n"
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="drain-grace-1",
            group="grp-drain",
            timeout=30.0,
            command=[sys.executable, "-c", script],
            cancel_grace=2.0,
        )
        == EXIT_OK
    )
    deadline = time.monotonic() + 15.0
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ready.exists()

    assert cancel_run(runs_dir, run_id="drain-grace-1") == EXIT_OK
    res = _wait_for_status(runs_dir, "drain-grace-1")
    assert res["status"] == "cancelled"
    assert res["stdout_bytes"] == size


def test_follow_rejects_oversized_and_negative_offsets_and_resumes_stderr(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    max_seek = (1 << 63) - 1
    assert follow_run(runs_dir, "any-id", stdout_from=-1) == EXIT_REFUSED
    assert follow_run(runs_dir, "any-id", stderr_from=-1) == EXIT_REFUSED
    assert follow_run(runs_dir, "any-id", stdout_from=max_seek + 1) == EXIT_REFUSED
    assert follow_run(runs_dir, "any-id", stderr_from=max_seek + 1) == EXIT_REFUSED
    assert follow_run(runs_dir, "any-id", stdout_from=max_seek) == EXIT_UNKNOWN
    assert follow_run(runs_dir, "any-id", stderr_from=max_seek) == EXIT_UNKNOWN

    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="stderr-resume",
            group="grp-1",
            timeout=10.0,
            command=[
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('abcdef\\n'); sys.stderr.flush()",
            ],
        )
        == EXIT_OK
    )
    _wait_for_status(runs_dir, "stderr-resume")
    out_buf = io.BytesIO()
    err_buf = io.BytesIO()
    assert (
        follow_run(
            runs_dir,
            "stderr-resume",
            stdout_from=0,
            stderr_from=3,
            stdout_out=out_buf,
            stderr_out=err_buf,
        )
        == EXIT_OK
    )
    assert err_buf.getvalue() == b"def\n"


def test_a_supervisor_that_does_not_start_leaves_the_id_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"

    class _DeadSupervisor:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

    def no_process(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EAGAIN, "Resource temporarily unavailable")

    with monkeypatch.context() as patch:
        # Nobody reads the command here, so writing it fails.
        patch.setattr(subprocess, "Popen", _DeadSupervisor)
        assert _start(runs_dir, "dead-1", "pass") == EXIT_FAILED
        patch.setattr(subprocess, "Popen", no_process)
        with pytest.raises(BlockingIOError):
            _start(runs_dir, "dead-1", "pass")
    assert list(runs_dir.iterdir()) == []

    assert _start(runs_dir, "dead-1", "pass") == EXIT_OK
    assert _wait_for_status(runs_dir, "dead-1")["status"] == "exited"


def test_a_supervisor_that_ends_before_it_is_ready_leaves_the_id_free(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    real_popen = subprocess.Popen

    def reads_then_ends(argv: list[str], **kwargs: Any) -> subprocess.Popen[bytes]:
        script = "import os, sys; os.fdopen(int(sys.argv[1])).read()"
        return real_popen([sys.executable, "-c", script, argv[-2]], **kwargs)

    monkeypatch.setattr(subprocess, "Popen", reads_then_ends)
    assert _start(runs_dir, "dead-2", "pass") == EXIT_FAILED
    assert list(runs_dir.iterdir()) == []


def test_the_command_does_not_start_when_run_has_gone_away(tmp_path: Path) -> None:
    """`run` frees the id unless it hears from the supervisor, which must then give up."""
    run_dir = tmp_path / "runs" / "gone-1"
    run_dir.mkdir(parents=True)
    for name in ("stdout", "stderr", "runner.lock"):
        (run_dir / name).touch()
    marker = tmp_path / "started"
    spec = {
        "id": "gone-1",
        "group": "g",
        "started_at": "2026-12-29T00:00:00.000000Z",
        "timeout": 5.0,
        "max_output": 10,
        "cancel_grace": 0.1,
        "command": ["touch", str(marker)],
        "cwd": None,
        "env": {"PATH": os.defpath},
    }
    proc = _run_supervisor(run_dir, spec, ready_reader=False)
    assert proc.returncode != 0
    assert not marker.exists()


def _run_supervisor(
    run_dir: Path, spec: dict[str, Any], *, ready_reader: bool = True
) -> subprocess.CompletedProcess[str]:
    """Run supervise_main in a process of its own, as `run` does."""
    driver = f"""
import json, os, sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
from sandbox_exec.runner import supervise_main
spec_r, spec_w = os.pipe()
os.write(spec_w, {json.dumps(spec).encode()!r})
os.close(spec_w)
ready_r, ready_w = os.pipe()
if not {ready_reader}:
    os.close(ready_r)
lock_fd = os.open(os.devnull, os.O_RDONLY)
raise SystemExit(supervise_main([{str(run_dir)!r}, str(lock_fd), str(spec_r), str(ready_w)]))
"""
    return subprocess.run(
        [sys.executable, "-c", driver],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_a_run_cancelled_before_its_command_starts_never_starts_it(
    tmp_path: Path,
) -> None:
    run_dir = tmp_path / "runs" / "early-1"
    run_dir.mkdir(parents=True)
    for name in ("stdout", "stderr", "runner.lock", "cancel.flag"):
        (run_dir / name).touch()
    marker = tmp_path / "started"
    spec = {
        "id": "early-1",
        "group": "g",
        "started_at": "2026-12-29T00:00:00.000000Z",
        "timeout": 5.0,
        "max_output": 10,
        "cancel_grace": 0.1,
        "command": ["touch", str(marker)],
        "cwd": None,
        "env": {"PATH": os.defpath},
    }
    proc = _run_supervisor(run_dir, spec)
    assert proc.returncode == 0, proc.stderr
    assert json.loads((run_dir / "result.json").read_text())["status"] == "cancelled"
    assert not marker.exists()


def test_descendant_flood_after_direct_child_exit_does_not_starve_timeout(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    flooder_pid_file = tmp_path / "flooder.pid"
    flooder_script = (
        "import os, pathlib, sys\n"
        f"pathlib.Path({str(flooder_pid_file)!r}).write_text(str(os.getpid()))\n"
        "chunk = b'F' * 65536\n"
        "try:\n"
        "    while True:\n"
        "        os.write(1, chunk)\n"
        "except OSError:\n"
        "    pass\n"
    )
    parent_script = (
        "import subprocess, sys\n"
        f"subprocess.Popen([sys.executable, '-c', {flooder_script!r}])\n"
    )
    start = time.monotonic()
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="desc-flood-1",
            group="grp-desc-flood",
            timeout=4.0,
            max_output=1024,
            cancel_grace=0.2,
            command=[sys.executable, "-c", parent_script],
        )
        == EXIT_OK
    )
    try:
        res = _wait_for_status(runs_dir, "desc-flood-1", timeout=20.0)
        elapsed = time.monotonic() - start
        assert elapsed < 15.0
        assert res["status"] == "timed_out"
        assert res["stdout_bytes"] == 1024
        assert res["stdout_truncated"] is True
    finally:
        if flooder_pid_file.exists():
            try:
                os.kill(
                    int(flooder_pid_file.read_text(encoding="utf-8").strip()),
                    signal.SIGKILL,
                )
            except (ProcessLookupError, ValueError):
                pass


def test_continuous_output_after_truncation_does_not_starve_timeout(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    script = (
        "import sys\n"
        "chunk = b'A' * 65536\n"
        "while True:\n"
        "    sys.stdout.buffer.write(chunk)\n"
    )
    start = time.monotonic()
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="flood-timeout-1",
            group="grp-flood",
            timeout=3.0,
            max_output=1024,
            cancel_grace=0.2,
            command=[sys.executable, "-c", script],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "flood-timeout-1", timeout=20.0)
    elapsed = time.monotonic() - start
    assert elapsed < 15.0
    assert res["status"] == "timed_out"
    assert res["stdout_bytes"] == 1024
    assert res["stdout_truncated"] is True
    assert res["truncated"] is True


def test_timeout_drains_large_cleanup_output_during_grace_period(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    script = (
        "import signal, sys, time\n"
        "def on_term(_s, _f):\n"
        "    sys.stdout.buffer.write(b'O' * (128 * 1024))\n"
        "    sys.stdout.buffer.flush()\n"
        "    sys.stderr.buffer.write(b'E' * (128 * 1024))\n"
        "    sys.stderr.buffer.flush()\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "time.sleep(30)\n"
    )
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="timeout-drain-1",
            group="grp-timeout-drain",
            # Long enough for the handler to be in place on a busy machine.
            timeout=10.0,
            cancel_grace=2.0,
            command=[sys.executable, "-c", script],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "timeout-drain-1", timeout=40.0)
    assert res["status"] == "timed_out"
    assert res["stdout_bytes"] == 128 * 1024
    assert res["stderr_bytes"] == 128 * 1024


def test_write_failure_during_grace_period_does_not_write_result_json(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    pkg_parent = str(Path(__file__).resolve().parents[2])
    driver = f"""
import resource, sys
from pathlib import Path
sys.path.insert(0, {pkg_parent!r})
from sandbox_exec.runner import run_command
resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
script = (
    "import pathlib, signal, sys, time\\n"
    "def on_term(_s, _f):\\n"
    "    sys.stdout.buffer.write(b'X' * 16384)\\n"
    "    sys.stdout.buffer.flush()\\n"
    "    sys.exit(0)\\n"
    "signal.signal(signal.SIGTERM, on_term)\\n"
    f"pathlib.Path({str(ready)!r}).write_text('ready')\\n"
    "time.sleep(30)\\n"
)
rc = run_command(
    runs_dir=Path({str(runs_dir)!r}),
    run_id="grace-fsize-1",
    group="grp-grace-fsize",
    timeout=30.0,
    cancel_grace=1.0,
    command=[sys.executable, "-c", script],
)
raise SystemExit(rc)
"""
    proc = subprocess.run(
        [sys.executable, "-c", driver],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_OK, proc.stderr
    deadline = time.monotonic() + 5.0
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ready.exists()

    assert cancel_run(runs_dir, run_id="grace-fsize-1") == EXIT_FAILED
    res = _wait_for_status(runs_dir, "grace-fsize-1")
    assert res["status"] == "lost"
    assert not (runs_dir / "grace-fsize-1" / "result.json").exists()


def test_build_command_env_handles_non_dict_and_symlink_env_file(
    tmp_path: Path,
) -> None:
    list_env = tmp_path / "list.json"
    list_env.write_text('["not", "a", "dict"]', encoding="utf-8")
    with pytest.raises(TypeError):
        build_command_env(base_env={}, env_file=list_env)

    mixed_env = tmp_path / "mixed.json"
    mixed_env.write_text(json.dumps({"GOOD": "ok", "BAD": 123}), encoding="utf-8")
    with pytest.raises(TypeError):
        build_command_env(base_env={}, env_file=mixed_env)

    real_env = tmp_path / "real.json"
    real_env.write_text(json.dumps({"LEAK": "should-ignore"}), encoding="utf-8")
    link_env = tmp_path / "link.json"
    link_env.symlink_to(real_env)
    assert build_command_env(base_env={"BASE": "1"}, env_file=link_env) == {"BASE": "1"}


def test_a_command_that_ended_before_the_deadline_check_is_not_timed_out(
    tmp_path: Path,
) -> None:
    """In a process of its own, because the supervisor reaps every child it has."""
    driver = f"""
import os, subprocess, sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
from sandbox_exec.runner import _Capture, _ProcessTree, _supervise_child
child = subprocess.Popen(
    [sys.executable, "-c", "print('done-on-time')"],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
)
os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOWAIT)
out_fd = os.open({str(tmp_path / "out")!r}, os.O_WRONLY | os.O_CREAT)
tree = _ProcessTree(child.pid)
captures = [_Capture(pipe.fileno(), out_fd, 1000) for pipe in (child.stdout, child.stderr)]
stopped = _supervise_child(
    tree=tree,
    captures=captures,
    timeout_s=0.0,
    cancel_grace=0.2,
    is_cancelled=lambda: False,
)
print(stopped, tree.child_rc, captures[0].saved, captures[0].truncated)
"""
    proc = subprocess.run(
        [sys.executable, "-c", driver], capture_output=True, text=True, check=False
    )
    assert proc.stdout.split() == ["None", "0", "13", "False"], proc.stderr


def _hostile_sibling(run_dir: Path, kind: str) -> None:
    run_dir.mkdir()
    meta = run_dir / "meta.json"
    if kind == "unreadable":
        run_dir.chmod(0o000)
    elif kind == "fifo":
        os.mkfifo(meta)
    elif kind == "huge integer":
        meta.write_text('{"group": ' + "9" * 5000 + "}")
    elif kind == "deep nesting":
        meta.write_text("[" * 200_000)
    else:
        meta.write_bytes(b" " * (2 * 1024 * 1024) + b"{}")


@pytest.mark.parametrize(
    "kind", ["unreadable", "fifo", "huge integer", "deep nesting", "too large"]
)
def test_a_damaged_sibling_does_not_shield_the_rest_of_a_group(
    tmp_path: Path, kind: str
) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "live-1", "import time; time.sleep(60)") == EXIT_OK
    _hostile_sibling(runs_dir / "aaa", kind)
    try:
        assert "live-1" in {run["id"] for run in list_runs(runs_dir)}
        # A folder that cannot be opened may hold a running command of the group.
        readable = kind != "unreadable" or os.geteuid() == 0
        expected = EXIT_OK if readable else EXIT_FAILED
        assert cancel_run(runs_dir, group="grp-1") == expected
        assert _wait_for_status(runs_dir, "live-1")["status"] == "cancelled"
    finally:
        (runs_dir / "aaa").chmod(0o700)


def test_a_running_command_with_a_damaged_meta_file_is_not_reported_as_gone(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "hidden-1", "import time; time.sleep(60)") == EXIT_OK
    (runs_dir / "hidden-1" / "meta.json").write_text("{}x")
    assert cancel_run(runs_dir, group="grp-1") == EXIT_FAILED
    assert [run["id"] for run in list_runs(runs_dir)] == ["hidden-1"]
    assert cancel_run(runs_dir, run_id="hidden-1") == EXIT_OK


@pytest.mark.parametrize(
    ("name", "call"),
    [
        ("result.json", status_run),
        ("meta.json", status_run),
        ("runner.lock", status_run),
        ("stdout", follow_run),
    ],
)
def test_a_fifo_in_a_run_folder_blocks_no_call(
    tmp_path: Path, name: str, call: Any
) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "fifo-1", "pass") == EXIT_OK
    _wait_for_status(runs_dir, "fifo-1")
    # result.json comes before the supervisor releases its lock.
    with open(runs_dir / "fifo-1" / "runner.lock", "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
    (runs_dir / "fifo-1" / "result.json").unlink()
    (runs_dir / "fifo-1" / name).unlink(missing_ok=True)
    os.mkfifo(runs_dir / "fifo-1" / name)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(call, runs_dir, "fifo-1")
        try:
            error = future.exception(timeout=10.0)
        except TimeoutError:
            # Let the blocked thread end, or the pool waits for it for ever.
            os.close(os.open(runs_dir / "fifo-1" / name, os.O_RDWR))
            raise
    if name in ("runner.lock", "stdout"):
        assert isinstance(error, OSError)
    else:
        assert error is None
        assert future.result()[1]["status"] == "lost"


def test_cancel_gives_up_when_the_run_does_not_end(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "stuck-1"
    run_dir.mkdir(parents=True)
    lock_fd = os.open(run_dir / "runner.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        assert cancel_run(runs_dir, run_id="stuck-1", wait_seconds=0.1) == EXIT_FAILED
        assert (run_dir / "cancel.flag").exists()
        assert status_run(runs_dir, "stuck-1") == (EXIT_STILL_RUNNING, None)
    finally:
        os.close(lock_fd)


def test_probing_a_dead_run_from_two_places_never_shows_it_as_running(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "dead-1"
    run_dir.mkdir(parents=True)
    other_probe = os.open(run_dir / "runner.lock", os.O_RDONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(other_probe, fcntl.LOCK_SH)
        code, payload = status_run(runs_dir, "dead-1")
        assert code == EXIT_OK and payload is not None
        assert payload["status"] == "lost"
    finally:
        os.close(other_probe)


def test_a_linked_parent_of_the_runs_folder_is_refused(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / ".scratch").symlink_to(outside)
    runs_dir = tmp_path / ".scratch" / "runs"
    assert _start(runs_dir, "link-1", "pass") == EXIT_REFUSED
    assert list(outside.iterdir()) == []
    (outside / "runs" / "link-1").mkdir(parents=True)
    assert status_run(runs_dir, "link-1") == (EXIT_UNKNOWN, None)


def test_a_repeated_id_is_reported_before_its_upload_is_read(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "again-1", "pass") == EXIT_OK
    short = {**_tar_upload(_make_tar([("a", b"x")])), "stdin_stream": io.BytesIO(b"")}
    assert _start(runs_dir, "again-1", "pass", **short) == EXIT_ALREADY_EXISTS


def test_run_holds_its_lock_through_the_upload_and_the_claim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    (runs_dir / ".staging-old").mkdir(parents=True)
    os.utime(runs_dir / ".staging-old", (0, 0))
    held: list[str] = []

    def check(moment: str) -> None:
        (staging,) = runs_dir.glob(".staging-*")
        with open(staging / "runner.lock", "rb") as fh, pytest.raises(BlockingIOError):
            fcntl.flock(fh, fcntl.LOCK_SH | fcntl.LOCK_NB)
        held.append(moment)

    class _Upload(io.BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:  # pyrefly: ignore [missing-override-decorator]
            check("upload")
            return super().read(size)

    real_rename = os.rename

    def checked_rename(src: Any, dst: Any, **kwargs: Any) -> None:
        check("claim")
        real_rename(src, dst, **kwargs)

    monkeypatch.setattr(os, "rename", checked_rename)
    tar_bytes = _make_tar([("a", b"x")])
    upload = {**_tar_upload(tar_bytes), "stdin_stream": _Upload(tar_bytes)}
    assert _start(runs_dir, "locked-1", "pass", **upload) == EXIT_OK
    assert held == ["upload", "upload", "claim"]


def test_upload_keeps_folders_and_the_executable_bit(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name in (".", "bin"):
            folder = tarfile.TarInfo(name)
            folder.type = tarfile.DIRTYPE
            tf.addfile(folder)
        for name, mode in (("bin/tool", 0o755), ("bin/data", 0o644)):
            info = tarfile.TarInfo(name)
            info.mode = mode
            tf.addfile(info)
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "modes-1", "pass", **_tar_upload(buf.getvalue())) == EXIT_OK
    files = runs_dir / "modes-1" / "files"
    assert stat.S_IMODE((files / "bin/tool").stat().st_mode) == 0o700
    assert stat.S_IMODE((files / "bin/data").stat().st_mode) == 0o600
    assert not (runs_dir / "modes-1" / ".upload.tar").exists()


def _sparse_tar(size: int) -> bytes:
    """A GNU sparse member that holds no data but declares size bytes."""
    info = tarfile.TarInfo("sparse")
    info.type = tarfile.GNUTYPE_SPARSE
    header = bytearray(info.tobuf(tarfile.GNU_FORMAT))
    header[386:410] = b"%011o\0%011o\0" % (size, 0)
    header[483:495] = b"%011o\0" % size
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header) + b"\0" * 1024


def _broken_archives() -> dict[str, bytes]:
    two_files = _make_tar([("a", b"abc"), ("b", b"abc")])
    bad_header = bytearray(two_files)
    bad_header[1024 + 148 : 1024 + 156] = b"garbage!"
    pax = tarfile.TarInfo("x")
    pax.type = tarfile.XHDTYPE
    record = b"12 path=abc\n"
    pax.size = len(record)
    pax_block = pax.tobuf(tarfile.USTAR_FORMAT) + record.ljust(512, b"\0")
    extended_sparse = bytearray(_sparse_tar(4096)[:512])
    extended_sparse[482] = 1
    extended_sparse[148:156] = b" " * 8
    extended_sparse[148:156] = b"%06o\0 " % sum(extended_sparse)
    negative = tarfile.TarInfo("x")
    negative.type = tarfile.XHDTYPE
    record = b"13 size=-512\n"
    negative.size = len(record)
    negative_size = negative.tobuf(tarfile.USTAR_FORMAT) + record.ljust(512, b"\0")
    return {
        "sparse header without its extension": bytes(extended_sparse),
        "only member has a negative size": negative_size + _make_tar([("a", b"")]),
        "damaged second header": bytes(bad_header),
        "cut second header": two_files[: 1024 + 300],
        "cut before the end marker": two_files[:2048],
        "half an end marker": two_files[: 2048 + 512],
        "data after the end marker": two_files + b"x" * 512,
        "chained pax headers": pax_block * 3000,
        "declares more than it holds": _sparse_tar(100 * 1024 * 1024),
    }


@pytest.mark.parametrize("name", list(_broken_archives()))
def test_an_archive_that_cannot_be_read_to_its_end_is_refused(
    tmp_path: Path, name: str
) -> None:
    runs_dir = tmp_path / "runs"
    upload = _tar_upload(_broken_archives()[name])
    assert _start(runs_dir, "broken-1", "pass", **upload) == EXIT_REFUSED
    assert list(runs_dir.iterdir()) == []


def test_a_sparse_member_within_the_limit_is_accepted(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    upload = _tar_upload(_sparse_tar(4096))
    assert _start(runs_dir, "sparse-1", "pass", **upload) == EXIT_OK
    assert (runs_dir / "sparse-1/files/sparse").read_bytes() == b"\0" * 4096


def test_a_full_disk_during_the_upload_is_an_error_and_frees_the_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    real_write = os.write

    def full(fd: int, data: Any) -> int:
        if bytes(data) == b"content":
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", full)
    with pytest.raises(OSError, match="No space left"):
        _start(
            runs_dir, "full-1", "pass", **_tar_upload(_make_tar([("a", b"content")]))
        )
    assert list(runs_dir.iterdir()) == []


def test_follow_fails_when_saved_output_is_missing(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "no-out", "print('x')") == EXIT_OK
    _wait_for_status(runs_dir, "no-out")
    (runs_dir / "no-out" / "stdout").unlink()
    with pytest.raises(FileNotFoundError):
        follow_run(runs_dir, "no-out", stdout_out=io.BytesIO(), stderr_out=io.BytesIO())


def test_follow_gives_stderr_its_turn_while_stdout_has_more(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    script = (
        "import os, time\n"
        "os.write(2, b'problem')\n"
        "for _ in range(64): os.write(1, b'o' * 65536)\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "turns-1", script) == EXIT_OK
    deadline = time.monotonic() + 15.0
    size = 64 * 65536
    while (runs_dir / "turns-1/stdout").stat().st_size < size:
        assert time.monotonic() < deadline
        time.sleep(0.02)
    out = io.BytesIO()
    out_when_stderr_came: list[int] = []

    class _Stderr(io.BytesIO):
        def write(self, data: Any, /) -> int:  # pyrefly: ignore [missing-override-decorator]
            out_when_stderr_came.append(len(out.getvalue()))
            cancel_run(runs_dir, run_id="turns-1")
            return super().write(data)

    err = _Stderr()
    assert follow_run(runs_dir, "turns-1", stdout_out=out, stderr_out=err) == EXIT_OK
    assert out_when_stderr_came[0] < size
    assert len(out.getvalue()) == size
    assert err.getvalue() == b"problem"


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="orphans only become children of the supervisor on Linux",
)
def test_ended_orphans_do_not_pile_up_while_the_command_runs(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    pids_file = tmp_path / "pids"
    script = (
        "import os, pathlib, time\n"
        "r, w = os.pipe()\n"
        "for _ in range(20):\n"
        "    if (pid := os.fork()) == 0:\n"
        "        if os.fork() == 0:\n"
        "            os.write(w, b'%d ' % os.getpid())\n"
        "        os._exit(0)\n"
        "    os.waitpid(pid, 0)\n"
        "os.close(w)\n"
        "text = os.fdopen(r).read()\n"
        f"pathlib.Path({str(pids_file)!r}).write_text(text + '\\n')\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "orphans-1", script) == EXIT_OK
    pids = _wait_for_text(pids_file).split()
    assert len(pids) == 20
    deadline = time.monotonic() + 10.0
    while left := [pid for pid in pids if Path(f"/proc/{pid}").exists()]:
        assert time.monotonic() < deadline, f"{len(left)} orphans were not reaped"
        time.sleep(0.02)
    assert status_run(runs_dir, "orphans-1") == (EXIT_STILL_RUNNING, None)
    assert cancel_run(runs_dir, run_id="orphans-1") == EXIT_OK


@_LINUX_TREES
def test_scan_finds_a_child_that_starts_after_the_proc_listing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_listdir = os.listdir
    late: list[subprocess.Popen[bytes]] = []

    def listing_before_the_child(path: str) -> list[str]:
        entries = real_listdir(path)
        late.append(subprocess.Popen(["cat"], stdin=subprocess.PIPE))
        return entries

    monkeypatch.setattr(os, "listdir", listing_before_the_child)
    try:
        found = runner._descendant_pids(os.getpid())
        assert late[0].pid in found
    finally:
        for child in late:
            child.communicate()


@_LINUX_TREES
def test_scan_works_on_a_kernel_without_the_children_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_such_file(path: Path) -> bytes:
        raise FileNotFoundError(path)

    with subprocess.Popen(["cat"], stdin=subprocess.PIPE) as child:
        monkeypatch.setattr(Path, "read_bytes", no_such_file)
        assert child.pid in runner._descendant_pids(os.getpid())


@_LINUX_TREES
def test_cancel_outlasts_a_command_that_keeps_forking(tmp_path: Path) -> None:
    """Each process replaces itself, in a new session, so no list of PIDs stays right."""
    runs_dir = tmp_path / "runs"
    log = tmp_path / "generations"
    script = (
        "import os, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"log = os.open({str(log)!r}, os.O_WRONLY | os.O_CREAT | os.O_APPEND)\n"
        "while True:\n"
        "    os.write(log, b'%d\\n' % os.getpid())\n"
        "    if os.fork(): os._exit(0)\n"
        "    os.setsid()\n"
        "    time.sleep(0.002)\n"
    )
    assert _start(runs_dir, "forker-1", script) == EXIT_OK
    _wait_for_text(log)
    assert cancel_run(runs_dir, run_id="forker-1") == EXIT_OK
    assert _wait_for_status(runs_dir, "forker-1")["status"] == "cancelled"
    size = log.stat().st_size
    time.sleep(0.3)
    assert log.stat().st_size == size


def test_follow_ends_when_the_supervisor_has_died(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    (_dead_run(runs_dir, "dead-2") / "stdout").write_bytes(b"saved")
    proc = subprocess.run(
        [
            *(sys.executable, "-m", "sandbox_exec.cli", "follow"),
            *(f"--runs={runs_dir}", "--id=dead-2"),
        ],
        capture_output=True,
        check=False,
        timeout=30,
    )
    assert (proc.returncode, proc.stdout) == (EXIT_OK, b"saved")


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="only Linux reports a closed reader without a write",
)
def test_follow_of_a_silent_command_ends_when_its_reader_goes_away(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "silent-1", "import time; time.sleep(60)") == EXIT_OK
    try:
        with subprocess.Popen(
            [
                *(sys.executable, "-m", "sandbox_exec.cli", "follow"),
                *(f"--runs={runs_dir}", "--id=silent-1"),
            ],
            stdout=subprocess.PIPE,
        ) as follower:
            assert follower.stdout is not None
            with pytest.raises(subprocess.TimeoutExpired):
                follower.wait(timeout=0.5)
            follower.stdout.close()
            try:
                assert follower.wait(timeout=10) == EXIT_FAILED
            finally:
                follower.kill()
    finally:
        cancel_run(runs_dir, run_id="silent-1")


def test_sigterm_to_the_supervisor_cancels_the_run(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    pid_file = tmp_path / "supervisor"
    script = (
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(f'{{os.getppid()}}\\n')\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "term-1", script) == EXIT_OK
    try:
        os.kill(int(_wait_for_text(pid_file)), signal.SIGTERM)
        assert _wait_for_status(runs_dir, "term-1")["status"] == "cancelled"
    finally:
        cancel_run(runs_dir, run_id="term-1")


def test_the_exit_code_survives_a_caller_that_ignores_sigchld(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    before = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    try:
        assert _start(runs_dir, "chld-1", "raise SystemExit(3)") == EXIT_OK
    finally:
        signal.signal(signal.SIGCHLD, before)
    assert _wait_for_status(runs_dir, "chld-1")["exit_code"] == 3


def test_the_supervisor_and_the_command_lead_sessions_of_their_own(
    tmp_path: Path,
) -> None:
    runs_dir = tmp_path / "runs"
    script = "import os\nfor pid in (os.getpid(), os.getppid()): print(os.getsid(pid) == pid)"
    assert _start(runs_dir, "session-1", script) == EXIT_OK
    _wait_for_status(runs_dir, "session-1")
    assert (runs_dir / "session-1/stdout").read_text().split() == ["True", "True"]


def test_a_linked_file_in_a_run_folder_is_not_read(tmp_path: Path) -> None:
    run_dir = _dead_run(tmp_path / "runs", "linked-1")
    other = tmp_path / "other"
    other.write_text('{"status": "exited"}')
    (run_dir / "result.json").symlink_to(other)
    code, payload = status_run(tmp_path / "runs", "linked-1")
    assert code == EXIT_OK and payload is not None
    assert payload["status"] == "lost"
    (run_dir / "result.json").unlink()

    (run_dir / "stdout").unlink()
    (run_dir / "stdout").symlink_to(other)
    out = io.BytesIO()
    with pytest.raises(OSError):
        follow_run(
            tmp_path / "runs", "linked-1", stdout_out=out, stderr_out=io.BytesIO()
        )
    assert out.getvalue() == b""


def test_a_run_that_ends_during_the_status_call_is_not_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = _dead_run(tmp_path / "runs", "ending-1")
    real_read = runner._read_json_in_dir
    real_alive = runner._is_runner_alive

    def finish() -> None:
        (run_dir / "result.json").write_text('{"status": "exited"}')

    def alive(dir_fd: int) -> bool:
        finish()
        return real_alive(dir_fd)

    def read(dir_fd: int, name: str) -> dict[str, Any] | None:
        data = real_read(dir_fd, name)
        finish()
        return data

    monkeypatch.setattr(runner, "_is_runner_alive", alive)
    monkeypatch.setattr(runner, "_read_json_in_dir", read)
    assert status_run(tmp_path / "runs", "ending-1") == (EXIT_OK, {"status": "exited"})


def test_two_callers_can_cancel_the_same_run(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    script = (
        "import pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"pathlib.Path({str(ready)!r}).write_text('ready\\n')\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "twice-1", script, cancel_grace=1.0) == EXIT_OK
    _wait_for_text(ready)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(cancel_run, runs_dir, run_id="twice-1")
        while not (runs_dir / "twice-1/cancel.flag").exists():
            assert not first.done()
            time.sleep(0.01)
        assert cancel_run(runs_dir, run_id="twice-1") == EXIT_OK
        assert first.result() == EXIT_OK


class _Unread(io.BytesIO):
    def read(self, size: int | None = -1, /) -> bytes:  # pyrefly: ignore [missing-override-decorator]
        raise AssertionError("the upload must not be read")


def test_an_upload_that_is_declared_too_large_is_refused_unread(tmp_path: Path) -> None:
    upload = {"files_sha256": "0" * 64, "stdin_stream": _Unread()}
    options = {**upload, "files_bytes": 11, "max_upload_bytes": 10}
    assert _start(tmp_path / "runs", "big-1", "pass", **options) == EXIT_REFUSED


@pytest.mark.parametrize(
    ("entries", "max_bytes", "accepted"),
    [
        ([("a", b"x" * 600), ("b", b"x" * 400)], 1000, True),
        ([("a", b"x" * 600), ("b", b"x" * 401)], 1000, False),
        ([(f"f{i}", b"") for i in range(MAX_UPLOAD_ENTRIES)], 0, True),
        ([(f"d/f{i}", b"") for i in range(MAX_UPLOAD_ENTRIES - 1)], 0, True),
        ([(f"d/f{i}", b"") for i in range(MAX_UPLOAD_ENTRIES)], 0, False),
        ([("d/" * (MAX_UPLOAD_DEPTH - 1) + "f", b"")], 0, True),
        ([("d/" * MAX_UPLOAD_DEPTH + "f", b"")], 0, False),
        ([("d" * 200 + "/./" * 1400 + "f", b"")], 0, False),
    ],
    ids=[
        "size",
        "size+1",
        "files",
        "files in folder",
        "files in folder+1",
        "depth",
        "depth+1",
        "long name",
    ],
)
def test_upload_limits_are_exact(
    tmp_path: Path, entries: list[tuple[str, bytes]], max_bytes: int, accepted: bool
) -> None:
    tar_path = tmp_path / "upload.tar"
    tar_path.write_bytes(_make_tar(entries))
    files_dir = tmp_path / "files"
    files_dir.mkdir()
    result = runner._validate_and_extract_tar(tar_path, files_dir, max_bytes=max_bytes)
    assert result is accepted


def test_output_and_id_of_exactly_the_limit_are_complete(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run_id = "a" * 64
    script = "import os; os.write(1, b'x' * 10)"
    assert _start(runs_dir, run_id, script, max_output=10) == EXIT_OK
    result = _wait_for_status(runs_dir, run_id)
    assert (result["stdout_bytes"], result["truncated"]) == (10, False)


@_LINUX_TREES
def test_a_process_name_with_a_parenthesis_hides_no_descendant(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    child = (
        "import os, pathlib, signal, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "pathlib.Path('/proc/self/comm').write_text('a) b')\n"
        f"pathlib.Path({str(ready)!r}).write_text('ready\\n')\n"
        "time.sleep(60)\n"
    )
    script = (
        "import subprocess, sys, time\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}], start_new_session=True)\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "paren-1", script) == EXIT_OK
    _wait_for_text(ready)
    assert cancel_run(runs_dir, run_id="paren-1", wait_seconds=15) == EXIT_OK


@_LINUX_TREES
def test_a_clean_up_command_of_a_sigterm_handler_can_finish(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    script = (
        "import pathlib, signal, subprocess, sys, time\n"
        "def on_term(_s, _f):\n"
        "    subprocess.run(['sh', '-c', 'sleep 0.5; echo cleaned'])\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        f"pathlib.Path({str(ready)!r}).write_text('ready\\n')\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "clean-1", script, cancel_grace=10.0) == EXIT_OK
    _wait_for_text(ready)
    assert cancel_run(runs_dir, run_id="clean-1") == EXIT_OK
    assert (runs_dir / "clean-1/stdout").read_text() == "cleaned\n"


@_LINUX_TREES
def test_a_process_left_behind_gets_the_grace_period(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    cleaned = tmp_path / "cleaned"
    child = (
        "import pathlib, signal, sys, time\n"
        "def on_term(_s, _f):\n"
        "    time.sleep(0.3)\n"
        f"    pathlib.Path({str(cleaned)!r}).touch()\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        f"pathlib.Path({str(ready)!r}).touch()\n"
        "time.sleep(60)\n"
    )
    script = (
        "import pathlib, subprocess, sys, time\n"
        "null = subprocess.DEVNULL\n"
        f"subprocess.Popen([sys.executable, '-c', {child!r}], stdout=null, stderr=null)\n"
        f"while not pathlib.Path({str(ready)!r}).exists(): time.sleep(0.02)\n"
    )
    assert _start(runs_dir, "left-1", script, cancel_grace=10.0) == EXIT_OK
    assert _wait_for_status(runs_dir, "left-1", timeout=30)["status"] == "exited"
    assert cleaned.exists()


def _terminate_with_scan(child: str, scan: str, grace: float) -> str:
    """End child with terminate() and return what its tree printed after the first line.

    scan is the body of a function that replaces the scan for PIDs. Lines that it reads
    from child are not returned. All of this happens in a process of its own, because that
    becomes the reaper of everything below it.
    """
    driver = f"""
import os, signal, subprocess, sys, time
sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
from sandbox_exec import runner
runner._set_child_subreaper()
pipe = subprocess.PIPE
child = subprocess.Popen(
    [sys.executable, "-c", {child!r}], stdin=pipe, stdout=pipe, text=True
)
child.stdout.readline()
real_scan = runner._descendant_pids
scans = 0
def scan(pid):
    global scans
    scans += 1
{textwrap.indent(scan, "    ")}
runner._descendant_pids = scan
def wait(seconds):
    # Called first after both SIGTERM passes. Ends a `read` from stdin in the tree.
    child.stdin.close()
    time.sleep(seconds)
tree = runner._ProcessTree(child.pid)
try:
    tree.terminate({grace}, wait)
finally:
    # Only after an error is something left, which would keep stderr open.
    for pid in real_scan(os.getpid()):
        runner._signal_pid(pid, signal.SIGKILL)
assert tree.gone
print(child.stdout.read())
"""
    proc = subprocess.run(
        [sys.executable, "-c", driver],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


@_LINUX_TREES
def test_a_process_forked_during_the_first_scan_gets_sigterm() -> None:
    grandchild = (
        "import os, signal, sys, time; "
        "signal.signal(signal.SIGTERM, lambda *_: (os.write(1, b'SIGTERM'), sys.exit())); "
        "os.write(1, b'ready\\n'); time.sleep(60)"
    )
    child = (
        "import subprocess, sys\n"
        "print('ready', flush=True)\n"
        "sys.stdin.readline()\n"
        f"subprocess.run([sys.executable, '-c', {grandchild!r}])\n"
    )
    scan = """
pids = real_scan(pid)
if scans == 1:
    child.stdin.write("fork\\n")
    child.stdin.flush()
    child.stdout.readline()
return pids
"""
    assert _terminate_with_scan(child, scan, grace=10.0) == "SIGTERM"


@_LINUX_TREES
def test_the_second_sigterm_pass_spares_a_clean_up_command() -> None:
    child = (
        "import signal, subprocess, sys, time\n"
        "def on_term(_s, _f):\n"
        "    subprocess.run(['sh', '-c', 'echo started; read _; echo cleaned'])\n"
        "    sys.exit()\n"
        "signal.signal(signal.SIGTERM, on_term)\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n"
    )
    # Waits for the clean-up command right after the first signals, before anything else
    # in terminate() can look at /proc.
    scan = """
if scans == 1:
    real_signal = runner._signal_pids
    def signal_then_wait(pids, sig):
        runner._signal_pids = real_signal
        real_signal(pids, sig)
        child.stdout.readline()
    runner._signal_pids = signal_then_wait
return real_scan(pid)
"""
    assert _terminate_with_scan(child, scan, grace=10.0) == "cleaned"


@_LINUX_TREES
@pytest.mark.parametrize(
    ("on_sigterm", "missed_scans", "grace", "ended_by"),
    [
        ("lambda *_: (os.write(1, b'SIGTERM\\n'), sys.exit())", 1, 10.0, "SIGTERM"),
        # Both scans for SIGTERM, and the first one for SIGKILL.
        ("signal.SIG_IGN", 3, 0.0, "SIGKILL"),
    ],
    ids=["SIGTERM", "SIGKILL"],
)
def test_signals_are_repeated_for_a_process_that_a_scan_missed(
    on_sigterm: str, missed_scans: int, grace: float, ended_by: str
) -> None:
    grandchild = (
        "import os, signal, sys, time; "
        f"signal.signal(signal.SIGTERM, {on_sigterm}); "
        "os.write(1, b'ready\\n'); time.sleep(60)"
    )
    child = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {grandchild!r}])"
    scan = f"return [] if scans <= {missed_scans} else real_scan(pid)"
    assert (_terminate_with_scan(child, scan, grace) or "SIGKILL") == ended_by


def test_a_dead_run_without_metadata_always_reports_the_same_start(
    tmp_path: Path,
) -> None:
    (_dead_run(tmp_path / "runs", "bare-1") / "meta.json").unlink()
    first = status_run(tmp_path / "runs", "bare-1")
    assert first[1] is not None and first[1]["group"] == "unknown"
    assert status_run(tmp_path / "runs", "bare-1") == first


@pytest.mark.parametrize("name", ["A=B", ""])
def test_an_env_file_with_an_impossible_name_is_refused(
    tmp_path: Path, name: str
) -> None:
    env_file = tmp_path / "env.json"
    env_file.write_text(json.dumps({name: "x"}), encoding="utf-8")
    runs_dir = tmp_path / "runs"
    assert _start(runs_dir, "name-1", "pass", env_file=env_file) == EXIT_REFUSED


def test_an_id_that_is_a_file_or_a_link_is_not_taken_for_a_run(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    (runs_dir / "file").touch()
    (runs_dir / "link").symlink_to(tmp_path)
    for run_id in ("file", "link"):
        assert _start(runs_dir, run_id, "pass") == EXIT_REFUSED


def test_a_file_name_that_the_disk_cannot_hold_is_a_bad_archive(tmp_path: Path) -> None:
    upload = _tar_upload(_make_tar([("a" * 300, b"")]))
    assert _start(tmp_path / "runs", "name-2", "pass", **upload) == EXIT_REFUSED


def test_the_digest_of_an_upload_may_be_in_upper_case(tmp_path: Path) -> None:
    upload = _tar_upload(_make_tar([("a", b"x")]))
    upload["files_sha256"] = upload["files_sha256"].upper()
    assert _start(tmp_path / "runs", "upper-1", "pass", **upload) == EXIT_OK


def test_all_runs_of_a_group_share_one_deadline(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    locks: list[int] = []
    try:
        for index in range(20):
            lock = _dead_run(runs_dir, f"stuck-{index}") / "runner.lock"
            locks.append(os.open(lock, os.O_RDWR))
            fcntl.flock(locks[-1], fcntl.LOCK_EX)
        start = time.monotonic()
        assert cancel_run(runs_dir, group="grp-1", wait_seconds=0.5) == EXIT_FAILED
        assert time.monotonic() - start < 5.0
    finally:
        for fd in locks:
            os.close(fd)


def test_output_from_a_pipe_that_is_still_open_counts_as_cut(tmp_path: Path) -> None:
    read_fd, write_fd = os.pipe()
    os.set_blocking(read_fd, False)
    out_fd = os.open(tmp_path / "out", os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        capture = runner._Capture(read_fd, out_fd, 100)
        os.write(write_fd, b"ab")
        capture.finish()
        assert (capture.saved, capture.truncated) == (2, True)
    finally:
        for fd in (read_fd, write_fd, out_fd):
            os.close(fd)


def test_a_command_does_not_outlive_its_deleted_run_folder(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    pid_file = tmp_path / "pid"
    script = (
        "import os, pathlib, time\n"
        f"pathlib.Path({str(pid_file)!r}).write_text(f'{{os.getpid()}}\\n')\n"
        "time.sleep(60)\n"
    )
    assert _start(runs_dir, "deleted-1", script) == EXIT_OK
    pid = int(_wait_for_text(pid_file))
    shutil.rmtree(runs_dir / "deleted-1")
    deadline = time.monotonic() + 15
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        assert time.monotonic() < deadline, "The command is still running"
        time.sleep(0.02)

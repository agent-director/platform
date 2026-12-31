"""Unit tests for the sandbox command runner."""

from __future__ import annotations

import ast
import errno
import fcntl
import hashlib
import io
import json
import os
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from sandbox_exec.runner import (
    DEFAULT_MAX_OUTPUT_BYTES,
    EXIT_ALREADY_EXISTS,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_UNKNOWN,
    EXIT_UPLOAD_INCOMPLETE,
    _supervise_child,
    build_command_env,
    cancel_run,
    cleanup_abandoned_staging,
    follow_run,
    list_runs,
    run_command,
    status_run,
)

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "command_results.json"


def _make_tar(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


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


def test_default_max_output_is_64_mib() -> None:
    assert DEFAULT_MAX_OUTPUT_BYTES == 64 * 1024 * 1024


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
    digest = hashlib.sha256(tar_bytes).hexdigest()

    # 1. Cut upload (too short) -> exit 6, id stays free.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="up-1",
            group="grp-1",
            timeout=10.0,
            command=[sys.executable, "-c", "print('should not run')"],
            files_bytes=len(tar_bytes),
            files_sha256=digest,
            stdin_stream=io.BytesIO(tar_bytes[:-5]),
        )
        == EXIT_UPLOAD_INCOMPLETE
    )
    assert not (runs_dir / "up-1").exists()

    # 2. Too-long upload -> exit 6, id stays free.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="up-1",
            group="grp-1",
            timeout=10.0,
            command=[sys.executable, "-c", "print('should not run')"],
            files_bytes=len(tar_bytes),
            files_sha256=digest,
            stdin_stream=io.BytesIO(tar_bytes + b"extra"),
        )
        == EXIT_UPLOAD_INCOMPLETE
    )
    assert not (runs_dir / "up-1").exists()

    # 3. Wrong digest -> exit 6, id stays free.
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="up-1",
            group="grp-1",
            timeout=10.0,
            command=[sys.executable, "-c", "print('should not run')"],
            files_bytes=len(tar_bytes),
            files_sha256="0" * 64,
            stdin_stream=io.BytesIO(tar_bytes),
        )
        == EXIT_UPLOAD_INCOMPLETE
    )
    assert not (runs_dir / "up-1").exists()

    # 4. Same id succeeds on the next valid try and files are extracted.
    code = run_command(
        runs_dir=runs_dir,
        run_id="up-1",
        group="grp-1",
        timeout=10.0,
        command=[
            sys.executable,
            "-c",
            f"import pathlib; print(pathlib.Path({str(runs_dir / 'up-1' / 'files' / 'sub' / 'hello.txt')!r}).read_text())",
        ],
        files_bytes=len(tar_bytes),
        files_sha256=digest,
        stdin_stream=io.BytesIO(tar_bytes),
    )
    assert code == EXIT_OK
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
        cleanup_abandoned_staging(runs_dir, max_age_seconds=3600)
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
        "too_large",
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
        elif tar_builder == "too_large":
            info = tarfile.TarInfo(name="big.bin")
            info.size = 1024
            tf.addfile(info, io.BytesIO(b"a" * 1024))

    tar_bytes = buf.getvalue()
    digest = hashlib.sha256(tar_bytes).hexdigest()
    max_upload_bytes = 512 if tar_builder == "too_large" else 64 * 1024 * 1024

    code = run_command(
        runs_dir=runs_dir,
        run_id="bad-tar",
        group="grp-1",
        timeout=10.0,
        command=[sys.executable, "-c", "print('nope')"],
        files_bytes=len(tar_bytes),
        files_sha256=digest,
        stdin_stream=io.BytesIO(tar_bytes),
        max_upload_bytes=max_upload_bytes,
    )
    assert code == EXIT_REFUSED
    assert not (runs_dir / "bad-tar").exists()


def test_crash_between_rename_and_start_reports_lost(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run_dir = runs_dir / "crashed-1"
    run_dir.mkdir(parents=True)
    os.chmod(run_dir, 0o700)
    (run_dir / "meta.json").write_text(
        json.dumps(
            {
                "id": "crashed-1",
                "group": "grp-1",
                "started_at": "2026-12-29T00:00:00.000000Z",
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "stdout").write_bytes(b"")
    (run_dir / "stderr").write_bytes(b"")
    # Unlocked runner.lock and no result.json simulates crash right after rename.
    (run_dir / "runner.lock").write_bytes(b"")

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
            "sandbox_exec",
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


def test_cancel_kills_sigterm_ignoring_child_with_single_pid_signals(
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

    real_kill = os.kill
    killed_pids: list[int] = []

    def guarded_kill(pid: int, sig: int) -> None:
        assert pid > 0, f"Forbidden os.kill with pid={pid}"
        killed_pids.append(pid)
        real_kill(pid, sig)

    def forbidden_killpg(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("os.killpg is forbidden under OpenShell seccomp")

    monkeypatch.setattr(os, "kill", guarded_kill)
    monkeypatch.setattr(os, "killpg", forbidden_killpg)

    assert cancel_run(runs_dir, run_id="ign-1") == EXIT_OK
    assert killed_pids
    res = _wait_for_status(runs_dir, "ign-1")
    assert res["status"] == "cancelled"


def test_terminate_tree_uses_only_positive_single_pid_signals(tmp_path: Path) -> None:
    """Run _terminate_tree inside an isolated helper process (never pytest's PID)."""
    ready = tmp_path / "ready"
    pkg_parent = str(Path(__file__).resolve().parents[2])
    driver = f"""
import json, os, pathlib, signal, subprocess, sys, time
sys.path.insert(0, {pkg_parent!r})
from sandbox_exec.runner import _terminate_tree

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

_terminate_tree(os.getpid(), child.pid, grace_seconds=0.2)
assert child.poll() is not None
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


@pytest.mark.skipif(
    sys.platform != "linux",
    reason="descendant tracking requires Linux /proc and PR_SET_CHILD_SUBREAPER",
)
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
    json.dumps({{"grandchild": grandchild.pid, "daemon": daemon_pid}})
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
    deadline = time.monotonic() + 10.0
    while not pids_file.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert pids_file.exists()
    pids = json.loads(pids_file.read_text(encoding="utf-8"))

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


def test_sigkill_runner_produces_lost_never_exited(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="kill-runner-1",
            group="grp-1",
            timeout=30.0,
            command=[sys.executable, "-c", "import time; time.sleep(30)"],
        )
        == EXIT_OK
    )
    _wait_until_running(runs_dir, "kill-runner-1")
    runner_pid = int(
        (runs_dir / "kill-runner-1" / "runner.pid").read_text(encoding="utf-8").strip()
    )
    child_pid_file = runs_dir / "kill-runner-1" / "child.pid"
    child_pid: int | None = None
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if child_pid_file.exists():
            raw = child_pid_file.read_text(encoding="utf-8").strip()
            if raw:
                child_pid = int(raw)
                break
        time.sleep(0.02)
    assert child_pid is not None, "Timed out waiting for child.pid"

    try:
        os.kill(runner_pid, signal.SIGKILL)
        # Wait until runner lock is released.
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, payload = status_run(runs_dir, "kill-runner-1")
            if code == EXIT_OK and payload is not None:
                assert payload["status"] == "lost"
                assert payload["exit_code"] is None
                break
            time.sleep(0.02)
        else:
            raise AssertionError("status did not report lost after runner SIGKILL")
    finally:
        if child_pid is not None:
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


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
    lost_dir = runs_dir / "fx-lost"
    lost_dir.mkdir(parents=True)
    os.chmod(lost_dir, 0o700)
    (lost_dir / "meta.json").write_text(
        json.dumps(
            {
                "id": "fx-lost",
                "group": "fx-grp",
                "started_at": "2026-12-29T12:00:00.000000Z",
            }
        ),
        encoding="utf-8",
    )
    (lost_dir / "stdout").write_bytes(b"part")
    (lost_dir / "stderr").write_bytes(b"")
    (lost_dir / "runner.lock").write_bytes(b"")
    lost_code, lost_res = status_run(runs_dir, "fx-lost")
    assert lost_code == EXIT_OK and lost_res is not None
    real_by_key[("lost", False)] = lost_res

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
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\\n"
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
    deadline = time.monotonic() + 10.0
    while not pid_file.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert pid_file.exists()
    child_pid = int(pid_file.read_text(encoding="utf-8").strip())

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


def test_cancel_group_and_list_runs_propagate_emfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"
    runs_dir.mkdir()
    (runs_dir / "run-1").mkdir()

    real_open = os.open

    def fail_on_child(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if path == "run-1" and "dir_fd" in kwargs:
            raise OSError(errno.EMFILE, "Too many open files")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", fail_on_child)
    with pytest.raises(OSError) as cancel_exc:
        cancel_run(runs_dir, group="grp-1")
    assert cancel_exc.value.errno == errno.EMFILE

    with pytest.raises(OSError) as list_exc:
        list_runs(runs_dir)
    assert list_exc.value.errno == errno.EMFILE


def test_cancel_drains_large_cleanup_output_during_grace_period(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    ready = tmp_path / "ready"
    script = (
        "import pathlib, signal, sys, time\n"
        "def on_term(_s, _f):\n"
        "    sys.stdout.buffer.write(b'Z' * (256 * 1024))\n"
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
            cancel_grace=5.0,
        )
        == EXIT_OK
    )
    deadline = time.monotonic() + 5.0
    while not ready.exists() and time.monotonic() < deadline:
        time.sleep(0.02)
    assert ready.exists()

    start = time.monotonic()
    assert cancel_run(runs_dir, run_id="drain-grace-1") == EXIT_OK
    elapsed = time.monotonic() - start
    # Should finish cleanly well before the 5.0s grace period expires.
    assert elapsed < 3.0
    res = _wait_for_status(runs_dir, "drain-grace-1")
    assert res["status"] == "cancelled"
    assert res["stdout_bytes"] == 256 * 1024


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


def test_run_command_returns_refused_when_supervisor_exits_before_handshake(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs_dir = tmp_path / "runs"

    class _DeadSupervisor:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

    monkeypatch.setattr(subprocess, "Popen", _DeadSupervisor)
    rc = run_command(
        runs_dir=runs_dir,
        run_id="dead-sup-1",
        group="grp-1",
        timeout=10.0,
        command=[sys.executable, "-c", "pass"],
    )
    assert rc == EXIT_REFUSED

    def fail_popen(*_args: object, **_kwargs: object) -> None:
        raise OSError(errno.EAGAIN, "Resource temporarily unavailable")

    monkeypatch.setattr(subprocess, "Popen", fail_popen)
    assert (
        run_command(
            runs_dir=runs_dir,
            run_id="eagain-sup-1",
            group="grp-1",
            timeout=10.0,
            command=[sys.executable, "-c", "pass"],
        )
        == EXIT_REFUSED
    )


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
            timeout=0.4,
            max_output=1024,
            cancel_grace=0.2,
            command=[sys.executable, "-c", parent_script],
        )
        == EXIT_OK
    )
    try:
        res = _wait_for_status(runs_dir, "desc-flood-1", timeout=5.0)
        elapsed = time.monotonic() - start
        assert elapsed < 4.0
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
            timeout=0.4,
            max_output=1024,
            cancel_grace=0.2,
            command=[sys.executable, "-c", script],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "flood-timeout-1", timeout=5.0)
    elapsed = time.monotonic() - start
    assert elapsed < 4.0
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
            timeout=0.3,
            cancel_grace=2.0,
            command=[sys.executable, "-c", script],
        )
        == EXIT_OK
    )
    res = _wait_for_status(runs_dir, "timeout-drain-1", timeout=5.0)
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

    assert cancel_run(runs_dir, run_id="grace-fsize-1") == EXIT_OK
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
    assert build_command_env(base_env={}, env_file=mixed_env) == {"GOOD": "ok"}

    real_env = tmp_path / "real.json"
    real_env.write_text(json.dumps({"LEAK": "should-ignore"}), encoding="utf-8")
    link_env = tmp_path / "link.json"
    link_env.symlink_to(real_env)
    assert build_command_env(base_env={"BASE": "1"}, env_file=link_env) == {"BASE": "1"}


def test_supervise_child_polls_and_drains_before_deadline_expiry(
    tmp_path: Path,
) -> None:
    """A child that has already exited right as timeout expires reports exited, not timed_out."""
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    stdout_path = run_dir / "stdout"
    stderr_path = run_dir / "stderr"
    stdout_path.write_bytes(b"")
    stderr_path.write_bytes(b"")

    child = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stdout.write('done-on-time\\n')"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    # Wait for the child to exit before entering _supervise_child with timeout_s=0.0
    # so the first loop iteration sees both child.poll() == 0 and now >= deadline.
    child.wait(timeout=5.0)

    dir_fd = os.open(run_dir, os.O_RDONLY | os.O_DIRECTORY)
    stdout_fd = os.open("stdout", os.O_WRONLY, dir_fd=dir_fd)
    stderr_fd = os.open("stderr", os.O_WRONLY, dir_fd=dir_fd)
    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    try:
        drainer, cancelled, timed_out, child_rc, _ = _supervise_child(
            child=child,
            dir_fd=dir_fd,
            wake_r=wake_r,
            stdout_fd=stdout_fd,
            stderr_fd=stderr_fd,
            timeout_s=0.0,
            max_output=DEFAULT_MAX_OUTPUT_BYTES,
            cancel_grace=0.2,
            is_cancelled=lambda: False,
        )
    finally:
        os.close(wake_r)
        os.close(wake_w)
        os.close(stdout_fd)
        os.close(stderr_fd)
        os.close(dir_fd)

    assert cancelled is False
    assert timed_out is False
    assert child_rc == 0
    assert drainer.stdout_bytes == len(b"done-on-time\n")
    assert stdout_path.read_bytes() == b"done-on-time\n"

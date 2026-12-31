"""In-sandbox command runner using Python standard library only."""

from __future__ import annotations

import ctypes
import datetime
import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

DEFAULT_RUNS_DIR = Path("/workspace/.scratch/runs")
DEFAULT_ENV_FILE = Path("/opt/agent-director/env.json")
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_UPLOAD_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_UPLOAD_FILES = 1000
DEFAULT_CANCEL_GRACE_SECONDS = 10.0
ABANDONED_STAGING_MAX_AGE_SECONDS = 3600.0

EXIT_OK = 0
EXIT_ALREADY_EXISTS = 3
EXIT_REFUSED = 4
EXIT_UNKNOWN = 5
EXIT_UPLOAD_INCOMPLETE = 6
EXIT_STILL_RUNNING = 7

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)
_PR_SET_CHILD_SUBREAPER = 36
_COPY_CHUNK_SIZE = 65536
_MAX_SEEK_OFFSET = (1 << 63) - 1
_MAX_DRAIN_CHUNKS_PER_TICK = 8
_PROC_RESCAN_INTERVAL_SECONDS = 0.1


def is_valid_token(value: str) -> bool:
    """Return True if value is 1..64 ASCII characters in [A-Za-z0-9_-]."""
    return bool(_ID_RE.fullmatch(value))


def _utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _signal_pid(pid: int, sig: int) -> bool:
    """Send a signal to a single positive PID. Never uses killpg or pid <= 0."""
    if pid <= 0:
        raise ValueError(f"Refusing to signal non-positive pid {pid}")
    try:
        os.kill(pid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


def _set_child_subreaper() -> None:
    if sys.platform != "linux":
        return
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl.argtypes = [
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        libc.prctl.restype = ctypes.c_int
        libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)
    except OSError:
        pass


def _descendant_pids(root_pid: int) -> list[int]:
    """Return all descendant PIDs of root_pid by walking Linux /proc."""
    if sys.platform != "linux":
        return []
    children_map: dict[int, list[int]] = {}
    entries: list[str] = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        rparen = raw.rfind(b")")
        if rparen < 0:
            continue
        rest = raw[rparen + 2 :].split()
        if len(rest) < 2:
            continue
        try:
            ppid = int(rest[1])
        except ValueError:
            continue
        children_map.setdefault(ppid, []).append(pid)

    descendants: list[int] = []
    queue: deque[int] = deque(children_map.get(root_pid, ()))
    seen: set[int] = {root_pid}
    while queue:
        current = queue.popleft()
        if current in seen:
            continue
        seen.add(current)
        descendants.append(current)
        queue.extend(children_map.get(current, ()))
    return descendants


def _open_dir_nofollow(path: Path) -> int | None:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        return os.open(path, flags)
    except OSError:
        return None


def _open_child_dir_or_none(parent_fd: int, name: str) -> int | None:
    """Open a child directory without following symlinks, ignoring benign races."""
    try:
        return os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent_fd,
        )
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            return None
        raise


def _has_cancel_flag(dir_fd: int) -> bool:
    try:
        os.stat("cancel.flag", dir_fd=dir_fd, follow_symlinks=False)
        return True
    except OSError:
        return False


def _open_run_dir_fd(runs_dir: Path, run_id: str) -> int | None:
    if not is_valid_token(run_id):
        return None
    parent_fd = _open_dir_nofollow(runs_dir)
    if parent_fd is None:
        return None
    try:
        return os.open(
            run_id,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent_fd,
        )
    except OSError:
        return None
    finally:
        os.close(parent_fd)


def _read_json_in_dir(dir_fd: int, filename: str) -> dict[str, Any] | None:
    try:
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            data = json.loads(fh.read().decode("utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _write_json_atomic(dir_fd: int, filename: str, payload: Mapping[str, Any]) -> None:
    tmp_name = f".{filename}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        _write_all(fd, encoded)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _write_pid_file(dir_fd: int, filename: str, pid: int) -> None:
    fd = os.open(
        filename,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
        dir_fd=dir_fd,
    )
    try:
        _write_all(fd, f"{pid}\n".encode("ascii"))
    finally:
        os.close(fd)


def _build_result(
    *,
    run_id: str,
    group: str,
    status: str,
    exit_code: int | None,
    term_signal: int | None,
    started_at: str,
    ended_at: str | None,
    stdout_bytes: int,
    stderr_bytes: int,
    stdout_truncated: bool = False,
    stderr_truncated: bool = False,
) -> dict[str, Any]:
    return {
        "id": run_id,
        "group": group,
        "status": status,
        "exit_code": exit_code,
        "signal": term_signal,
        "started_at": started_at,
        "ended_at": ended_at,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "stdout_truncated": stdout_truncated,
        "stderr_truncated": stderr_truncated,
        "truncated": stdout_truncated or stderr_truncated,
    }


def _is_run_finished(dir_fd: int) -> bool:
    try:
        os.stat("result.json", dir_fd=dir_fd, follow_symlinks=False)
        return True
    except OSError:
        return not _is_runner_alive(dir_fd)


def _is_runner_alive(dir_fd: int) -> bool:
    """Return True iff runner.lock is currently held by a live process."""
    try:
        fd = os.open("runner.lock", os.O_RDWR | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except OSError as exc:
            return exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
    finally:
        os.close(fd)


def _file_size_in_dir(dir_fd: int, filename: str) -> int:
    try:
        st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        return st.st_size if stat.S_ISREG(st.st_mode) else 0
    except OSError:
        return 0


def build_command_env(
    env_overrides: Mapping[str, str] | None = None,
    *,
    base_env: Mapping[str, str] | None = None,
    env_file: Path | None = None,
) -> dict[str, str]:
    """Layer OpenShell env -> image env.json -> explicit --env overrides."""
    merged: dict[str, str] = dict(os.environ if base_env is None else base_env)
    target_env_file = DEFAULT_ENV_FILE if env_file is None else env_file
    try:
        fd = os.open(target_env_file, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            raise
    else:
        try:
            with os.fdopen(fd, "rb") as fh:
                raw = json.loads(fh.read().decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid env file {target_env_file}") from exc
        if not isinstance(raw, dict):
            raise TypeError(f"Invalid env file {target_env_file}: expected object")
        for key, value in raw.items():
            if isinstance(key, str) and isinstance(value, str):
                merged[key] = value
    if env_overrides:
        merged.update(env_overrides)
    return merged


def cleanup_abandoned_staging(
    runs_dir: Path,
    *,
    max_age_seconds: float = ABANDONED_STAGING_MAX_AGE_SECONDS,
) -> None:
    """Remove abandoned .staging-* directories older than max_age_seconds."""
    if not runs_dir.is_dir() or runs_dir.is_symlink():
        return
    cutoff = time.time() - max_age_seconds
    try:
        scanner = os.scandir(runs_dir)
    except OSError:
        return
    with scanner as entries:
        for entry in entries:
            if not entry.name.startswith(".staging-"):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode):
                continue
            if st.st_mtime >= cutoff:
                continue
            # Skip if actively locked by a concurrent run.
            stage_fd = _open_dir_nofollow(Path(entry.path))
            if stage_fd is not None:
                try:
                    if _is_runner_alive(stage_fd):
                        continue
                finally:
                    os.close(stage_fd)
            shutil.rmtree(entry.path, ignore_errors=True)


def _resolve_tar_member_target(
    member: tarfile.TarInfo,
    files_dir: Path,
    files_root: Path,
) -> tuple[bool, Path | None]:
    """Validate a tar member path. Returns (ok, target_path_or_None_to_skip)."""
    if not (member.isreg() or member.isdir()):
        return (False, None)
    raw_name = member.name
    if (
        not raw_name
        or "\x00" in raw_name
        or "\\" in raw_name
        or raw_name.startswith("/")
    ):
        return (False, None)
    posix = PurePosixPath(raw_name)
    if posix.is_absolute():
        return (False, None)
    parts = [p for p in posix.parts if p != "."]
    if any(p == ".." for p in parts):
        return (False, None)
    if not parts:
        return (True, None) if member.isdir() else (False, None)

    target = files_dir / Path(*parts)
    resolved = target.resolve(strict=False)
    if resolved != files_root and files_root not in resolved.parents:
        return (False, None)
    return (True, target)


def _extract_regular_member(
    tf: tarfile.TarFile,
    member: tarfile.TarInfo,
    target: Path,
    *,
    max_bytes: int,
    total_bytes: int,
) -> int | None:
    """Extract one regular tar member into target; return new total_bytes or None."""
    if member.size < 0 or total_bytes + member.size > max_bytes:
        return None
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    extracted = tf.extractfile(member)
    if extracted is None:
        return None
    file_mode = 0o700 if (member.mode & 0o100) else 0o600
    with extracted:
        out_fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            file_mode,
        )
        file_bytes = 0
        try:
            while True:
                chunk = extracted.read(_COPY_CHUNK_SIZE)
                if not chunk:
                    break
                file_bytes += len(chunk)
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    return None
                _write_all(out_fd, chunk)
        finally:
            os.close(out_fd)
    return total_bytes if file_bytes == member.size else None


def _validate_and_extract_tar(
    tar_path: Path,
    files_dir: Path,
    *,
    max_bytes: int,
    max_files: int,
) -> bool:
    """Validate and extract an uncompressed tar archive into files_dir without following links."""
    files_root = files_dir.resolve()
    total_members = 0
    total_bytes = 0
    try:
        with tarfile.open(tar_path, mode="r:") as tf:
            for member in tf:
                total_members += 1
                if total_members > max_files:
                    return False
                ok, target = _resolve_tar_member_target(member, files_dir, files_root)
                if not ok:
                    return False
                if target is None:
                    continue
                if member.isdir():
                    target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    continue
                updated_bytes = _extract_regular_member(
                    tf, member, target, max_bytes=max_bytes, total_bytes=total_bytes
                )
                if updated_bytes is None:
                    return False
                total_bytes = updated_bytes
    except (tarfile.TarError, OSError, ValueError, EOFError):
        return False
    return True


def _receive_upload(
    staging_dir: Path,
    files_dir: Path,
    *,
    files_bytes: int,
    files_sha256: str,
    stdin_stream: BinaryIO,
    max_upload_bytes: int,
    max_upload_files: int,
) -> int:
    if files_bytes < 0 or files_bytes > max_upload_bytes:
        return EXIT_REFUSED
    if not _SHA256_RE.fullmatch(files_sha256):
        return EXIT_REFUSED

    tar_path = staging_dir / ".upload.tar"
    hasher = hashlib.sha256()
    received = 0
    fd = os.open(
        tar_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )
    try:
        while received < files_bytes:
            to_read = min(_COPY_CHUNK_SIZE, files_bytes - received)
            chunk = stdin_stream.read(to_read)
            if not chunk:
                return EXIT_UPLOAD_INCOMPLETE
            received += len(chunk)
            hasher.update(chunk)
            _write_all(fd, chunk)
        # Check for trailing bytes beyond declared files_bytes.
        extra = stdin_stream.read(1)
        if extra:
            return EXIT_UPLOAD_INCOMPLETE
    finally:
        os.close(fd)

    if not hmac.compare_digest(hasher.hexdigest(), files_sha256.lower()):
        return EXIT_UPLOAD_INCOMPLETE

    if not _validate_and_extract_tar(
        tar_path,
        files_dir,
        max_bytes=max_upload_bytes,
        max_files=max_upload_files,
    ):
        return EXIT_REFUSED

    try:
        tar_path.unlink()
    except OSError:
        pass
    return EXIT_OK


def _validate_run_inputs(
    *,
    run_id: str,
    group: str,
    timeout: float,
    command: Sequence[str],
    cwd: str | None,
    env: Mapping[str, str] | None,
    max_output: int,
    files_bytes: int | None,
    files_sha256: str | None,
    env_file: Path | None,
) -> dict[str, str] | None:
    """Validate run arguments and return merged command env, or None if refused."""
    if not is_valid_token(run_id) or not is_valid_token(group):
        return None
    if not math.isfinite(timeout) or timeout <= 0 or max_output < 0:
        return None
    if not command or any("\x00" in arg for arg in command):
        return None
    if cwd is not None and "\x00" in cwd:
        return None
    if (files_bytes is None) != (files_sha256 is None):
        return None
    try:
        merged_env = build_command_env(env, env_file=env_file)
    except (OSError, TypeError, ValueError):
        return None
    if any(
        not key or "=" in key or "\x00" in key or "\x00" in value
        for key, value in merged_env.items()
    ):
        return None
    return merged_env


def _spawn_supervisor(final_dir: Path, lock_fd: int, spec_bytes: bytes) -> int:
    """Spawn the detached supervisor process and wait for its ready handshake."""
    spec_r: int | None = None
    spec_w: int | None = None
    ready_r: int | None = None
    ready_w: int | None = None
    try:
        spec_r, spec_w = os.pipe()
        ready_r, ready_w = os.pipe()
        pkg_parent = str(Path(__file__).resolve().parents[1])
        bootstrap = (
            f"import sys; sys.path.insert(0, {pkg_parent!r}); "
            "from sandbox_exec.runner import supervise_main; "
            "raise SystemExit(supervise_main())"
        )
        subprocess.Popen(
            [
                sys.executable,
                "-I",
                "-c",
                bootstrap,
                str(final_dir),
                str(lock_fd),
                str(spec_r),
                str(ready_w),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
            pass_fds=(lock_fd, spec_r, ready_w),
        )
        os.close(spec_r)
        spec_r = None
        os.close(ready_w)
        ready_w = None

        try:
            _write_all(spec_w, spec_bytes)
            os.close(spec_w)
            spec_w = None
            ready = os.read(ready_r, 1)
            os.close(ready_r)
            ready_r = None
        except OSError:
            return EXIT_REFUSED
        return EXIT_OK if ready == b"1" else EXIT_REFUSED
    finally:
        for fd in (spec_r, spec_w, ready_r, ready_w):
            if fd is not None:
                os.close(fd)


def run_command(
    *,
    runs_dir: Path,
    run_id: str,
    group: str,
    timeout: float,
    command: Sequence[str],
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    max_output: int = DEFAULT_MAX_OUTPUT_BYTES,
    files_bytes: int | None = None,
    files_sha256: str | None = None,
    stdin_stream: BinaryIO | None = None,
    env_file: Path | None = None,
    cancel_grace: float = DEFAULT_CANCEL_GRACE_SECONDS,
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    max_upload_files: int = DEFAULT_MAX_UPLOAD_FILES,
) -> int:
    """Start command once for run_id and return immediately."""
    merged_env = _validate_run_inputs(
        run_id=run_id,
        group=group,
        timeout=timeout,
        command=command,
        cwd=cwd,
        env=env,
        max_output=max_output,
        files_bytes=files_bytes,
        files_sha256=files_sha256,
        env_file=env_file,
    )
    if merged_env is None or runs_dir.is_symlink():
        return EXIT_REFUSED
    try:
        runs_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return EXIT_REFUSED
    cleanup_abandoned_staging(runs_dir)

    staging_dir = runs_dir / f".staging-{run_id}-{uuid.uuid4().hex[:12]}"
    try:
        os.mkdir(staging_dir, 0o700)
        os.chmod(staging_dir, 0o700)
    except OSError:
        return EXIT_REFUSED

    lock_fd: int | None = None
    claimed = False
    try:
        files_dir = staging_dir / "files"
        os.mkdir(files_dir, 0o700)

        if files_bytes is not None and files_sha256 is not None:
            stream = sys.stdin.buffer if stdin_stream is None else stdin_stream
            upload_rc = _receive_upload(
                staging_dir,
                files_dir,
                files_bytes=files_bytes,
                files_sha256=files_sha256,
                stdin_stream=stream,
                max_upload_bytes=max_upload_bytes,
                max_upload_files=max_upload_files,
            )
            if upload_rc != EXIT_OK:
                return upload_rc

        started_at = _utc_now_iso()
        stage_fd = _open_dir_nofollow(staging_dir)
        if stage_fd is None:
            return EXIT_REFUSED
        try:
            for stream_name in ("stdout", "stderr"):
                sfd = os.open(
                    stream_name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=stage_fd,
                )
                os.close(sfd)

            meta = {
                "id": run_id,
                "group": group,
                "started_at": started_at,
                "timeout": timeout,
                "max_output": max_output,
            }
            _write_json_atomic(stage_fd, "meta.json", meta)

            lock_fd = os.open(
                "runner.lock",
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=stage_fd,
            )
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(stage_fd)

        final_dir = runs_dir / run_id
        try:
            os.rename(staging_dir, final_dir)
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                return EXIT_ALREADY_EXISTS
            if exc.errno in (errno.ENOTDIR, errno.EACCES, errno.EPERM, errno.EROFS):
                return EXIT_REFUSED
            raise
        claimed = True

        spec_bytes = json.dumps(
            {
                "id": run_id,
                "group": group,
                "started_at": started_at,
                "timeout": timeout,
                "max_output": max_output,
                "cancel_grace": cancel_grace,
                "command": list(command),
                "cwd": cwd,
                "env": merged_env,
            }
        ).encode("utf-8")
        return _spawn_supervisor(final_dir, lock_fd, spec_bytes)
    finally:
        if lock_fd is not None:
            os.close(lock_fd)
        if not claimed:
            shutil.rmtree(staging_dir, ignore_errors=True)


def _terminate_tree(
    runner_pid: int,
    child_pid: int | None,
    grace_seconds: float,
    *,
    on_tick: Callable[[], None] | None = None,
) -> None:
    """Terminate all descendant processes one PID at a time: SIGTERM then SIGKILL."""
    live_child_pid = child_pid

    def collect_targets() -> list[int]:
        pids = set(_descendant_pids(runner_pid))
        if live_child_pid is not None and live_child_pid > 0:
            pids.add(live_child_pid)
        pids.discard(runner_pid)
        return sorted(pids)

    def reap_all() -> None:
        nonlocal live_child_pid
        while True:
            try:
                waited_pid, _ = os.waitpid(-1, os.WNOHANG)
                if waited_pid == 0:
                    break
                if waited_pid == live_child_pid:
                    live_child_pid = None
            except ChildProcessError:
                live_child_pid = None
                break

    def tick() -> None:
        if on_tick is not None:
            try:
                on_tick()
            except OSError:
                pass

    known_targets = collect_targets()
    for pid in known_targets:
        _signal_pid(pid, signal.SIGTERM)

    deadline = time.monotonic() + max(0.0, grace_seconds)
    next_rescan = time.monotonic() + _PROC_RESCAN_INTERVAL_SECONDS
    while time.monotonic() < deadline:
        tick()
        reap_all()
        now = time.monotonic()
        if now >= next_rescan:
            known_targets = collect_targets()
            next_rescan = now + _PROC_RESCAN_INTERVAL_SECONDS
        alive = [pid for pid in known_targets if _signal_pid(pid, 0)]
        if not alive:
            # Confirm via one final /proc scan before returning early.
            known_targets = collect_targets()
            alive = [pid for pid in known_targets if _signal_pid(pid, 0)]
            if not alive:
                tick()
                return
        time.sleep(0.02)

    # Escalate to SIGKILL one PID at a time.
    kill_deadline = time.monotonic() + 2.0
    next_rescan = 0.0
    while time.monotonic() < kill_deadline:
        tick()
        reap_all()
        now = time.monotonic()
        if now >= next_rescan:
            known_targets = collect_targets()
            next_rescan = now + _PROC_RESCAN_INTERVAL_SECONDS
        if not known_targets:
            tick()
            return
        any_alive = False
        for pid in known_targets:
            if _signal_pid(pid, signal.SIGKILL):
                any_alive = True
        if not any_alive:
            reap_all()
            known_targets = collect_targets()
            if not known_targets:
                tick()
                return
        time.sleep(0.02)
    reap_all()
    tick()


def _read_spec_fd(spec_r: int) -> dict[str, Any]:
    chunks: list[bytes] = []
    try:
        while True:
            data = os.read(spec_r, _COPY_CHUNK_SIZE)
            if not data:
                break
            chunks.append(data)
    finally:
        os.close(spec_r)
    return dict(json.loads(b"".join(chunks).decode("utf-8")))


class _PipeDrainer:
    """Bounded non-blocking pipe drainer with truncation and write-error capture."""

    def __init__(
        self,
        sel: selectors.BaseSelector,
        out_pipe_fd: int,
        err_pipe_fd: int,
        stdout_fd: int,
        stderr_fd: int,
        max_output: int,
    ) -> None:
        self._sel = sel
        self._out_pipe_fd = out_pipe_fd
        self._err_pipe_fd = err_pipe_fd
        self._stdout_fd = stdout_fd
        self._stderr_fd = stderr_fd
        self._max_output = max_output
        self.open_pipes: set[int] = {out_pipe_fd, err_pipe_fd}
        self.stdout_bytes = 0
        self.stderr_bytes = 0
        self.stdout_truncated = False
        self.stderr_truncated = False
        self.write_error: OSError | None = None

    def _append_chunk(
        self, out_fd: int, chunk: bytes, count: int, truncated: bool
    ) -> tuple[int, bool]:
        remaining = self._max_output - count
        if remaining <= 0:
            return (count, True)
        to_write = chunk[:remaining]
        _write_all(out_fd, to_write)
        return (count + len(to_write), truncated or len(chunk) > remaining)

    def drain_pipe(
        self,
        pipe_fd: int,
        kind: str,
        *,
        max_chunks: int | None = _MAX_DRAIN_CHUNKS_PER_TICK,
    ) -> None:
        chunks_read = 0
        while max_chunks is None or chunks_read < max_chunks:
            try:
                chunk = os.read(pipe_fd, _COPY_CHUNK_SIZE)
            except BlockingIOError:
                return
            except OSError:
                chunk = b""
            if not chunk:
                self._sel.unregister(pipe_fd)
                self.open_pipes.discard(pipe_fd)
                return
            chunks_read += 1
            if self.write_error is not None:
                continue
            if kind == "stdout":
                self.stdout_bytes, self.stdout_truncated = self._append_chunk(
                    self._stdout_fd, chunk, self.stdout_bytes, self.stdout_truncated
                )
            else:
                self.stderr_bytes, self.stderr_truncated = self._append_chunk(
                    self._stderr_fd, chunk, self.stderr_bytes, self.stderr_truncated
                )

    def drain_ready(
        self, *, max_chunks: int | None = _MAX_DRAIN_CHUNKS_PER_TICK
    ) -> None:
        for pipe_fd in tuple(self.open_pipes):
            kind = "stdout" if pipe_fd == self._out_pipe_fd else "stderr"
            self.drain_pipe(pipe_fd, kind, max_chunks=max_chunks)

    def drain_ready_capturing_error(self) -> None:
        try:
            self.drain_ready()
        except OSError as exc:
            if self.write_error is None:
                self.write_error = exc


def _classify_exit_status(
    *, cancelled: bool, timed_out: bool, child_rc: int | None
) -> tuple[str, int | None, int | None]:
    if cancelled:
        return ("cancelled", None, None)
    if timed_out:
        return ("timed_out", None, None)
    if child_rc is not None and child_rc < 0:
        return ("signalled", None, -child_rc)
    if child_rc is None:
        return ("lost", None, None)
    return ("exited", child_rc, None)


def _supervise_child(
    *,
    child: subprocess.Popen[bytes],
    dir_fd: int,
    wake_r: int,
    stdout_fd: int,
    stderr_fd: int,
    timeout_s: float,
    max_output: int,
    cancel_grace: float,
    is_cancelled: Callable[[], bool],
) -> tuple[_PipeDrainer, bool, bool, int | None, bool]:
    """Run the select/poll/cancel/timeout loop for a spawned child."""
    assert child.stdout is not None and child.stderr is not None
    out_pipe_fd = child.stdout.fileno()
    err_pipe_fd = child.stderr.fileno()
    os.set_blocking(out_pipe_fd, False)
    os.set_blocking(err_pipe_fd, False)

    sel = selectors.DefaultSelector()
    sel.register(out_pipe_fd, selectors.EVENT_READ, "stdout")
    sel.register(err_pipe_fd, selectors.EVENT_READ, "stderr")
    sel.register(wake_r, selectors.EVENT_READ, "wake")

    drainer = _PipeDrainer(
        sel, out_pipe_fd, err_pipe_fd, stdout_fd, stderr_fd, max_output
    )
    deadline = time.monotonic() + timeout_s
    cancelled = False
    timed_out = False
    tree_cleaned = False
    child_rc: int | None = None
    child_exited_drained = False

    try:
        while True:
            if not cancelled and (is_cancelled() or _has_cancel_flag(dir_fd)):
                cancelled = True

            if cancelled:
                _terminate_tree(
                    os.getpid(),
                    child.pid if child_rc is None else None,
                    cancel_grace,
                    on_tick=drainer.drain_ready_capturing_error,
                )
                tree_cleaned = True
                if child_rc is None:
                    child_rc = child.poll()
                if drainer.write_error is not None:
                    raise drainer.write_error
                break

            if child_rc is None:
                child_rc = child.poll()
            if child_rc is not None:
                if not child_exited_drained:
                    drainer.drain_ready(max_chunks=None)
                    child_exited_drained = True
                if not drainer.open_pipes:
                    break

            now = time.monotonic()
            if now >= deadline:
                timed_out = True
                _terminate_tree(
                    os.getpid(),
                    child.pid if child_rc is None else None,
                    cancel_grace,
                    on_tick=drainer.drain_ready_capturing_error,
                )
                tree_cleaned = True
                if child_rc is None:
                    child_rc = child.poll()
                if drainer.write_error is not None:
                    raise drainer.write_error
                break

            wait_for = min(0.05, max(0.0, deadline - now))
            for key, _ in sel.select(timeout=wait_for):
                if key.data == "wake":
                    try:
                        os.read(wake_r, 1024)
                    except OSError:
                        pass
                else:
                    drainer.drain_pipe(key.fd, str(key.data))

        drainer.drain_ready(max_chunks=None)
    finally:
        sel.close()
        child.stdout.close()
        child.stderr.close()

    return (drainer, cancelled, timed_out, child_rc, tree_cleaned)


def supervise_main(argv: Sequence[str] | None = None) -> int:
    """Internal detached supervisor entry point."""
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 4:
        return 2
    run_dir = Path(args[0])
    lock_fd = int(args[1])
    spec_r = int(args[2])
    ready_w = int(args[3])

    _set_child_subreaper()
    spec = _read_spec_fd(spec_r)

    dir_fd = _open_dir_nofollow(run_dir)
    if dir_fd is None:
        os.close(ready_w)
        os.close(lock_fd)
        return 2

    wake_r, wake_w = os.pipe()
    os.set_blocking(wake_r, False)
    os.set_blocking(wake_w, False)
    sigterm_received = False

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        nonlocal sigterm_received
        sigterm_received = True
        try:
            os.write(wake_w, b"c")
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _handle_sigterm)

    # Record runner PID and unblock parent `run` command only after SIGTERM is armed.
    _write_pid_file(dir_fd, "runner.pid", os.getpid())
    try:
        os.write(ready_w, b"1")
    except OSError:
        pass
    finally:
        os.close(ready_w)

    run_id: str = spec["id"]
    group: str = spec["group"]
    started_at: str = spec["started_at"]
    timeout_s: float = float(spec["timeout"])
    max_output: int = int(spec["max_output"])
    cancel_grace: float = float(spec["cancel_grace"])
    command: list[str] = list(spec["command"])
    cwd: str | None = spec.get("cwd")
    cmd_env: dict[str, str] = dict(spec["env"])

    stdout_fd = os.open("stdout", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    stderr_fd = os.open("stderr", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    child_ref: subprocess.Popen[bytes] | None = None
    tree_cleaned = False

    try:
        if sigterm_received or _has_cancel_flag(dir_fd):
            _write_json_atomic(
                dir_fd,
                "result.json",
                _build_result(
                    run_id=run_id,
                    group=group,
                    status="cancelled",
                    exit_code=None,
                    term_signal=None,
                    started_at=started_at,
                    ended_at=_utc_now_iso(),
                    stdout_bytes=0,
                    stderr_bytes=0,
                ),
            )
            return 0

        try:
            child = subprocess.Popen(
                command,
                cwd=cwd,
                env=cmd_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
            )
        except OSError:
            _write_json_atomic(
                dir_fd,
                "result.json",
                _build_result(
                    run_id=run_id,
                    group=group,
                    status="not_started",
                    exit_code=None,
                    term_signal=None,
                    started_at=started_at,
                    ended_at=_utc_now_iso(),
                    stdout_bytes=0,
                    stderr_bytes=0,
                ),
            )
            return 0
        child_ref = child
        _write_pid_file(dir_fd, "child.pid", child.pid)

        drainer, cancelled, timed_out, child_rc, tree_cleaned = _supervise_child(
            child=child,
            dir_fd=dir_fd,
            wake_r=wake_r,
            stdout_fd=stdout_fd,
            stderr_fd=stderr_fd,
            timeout_s=timeout_s,
            max_output=max_output,
            cancel_grace=cancel_grace,
            is_cancelled=lambda: sigterm_received,
        )

        if child_rc is None:
            try:
                child_rc = child.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                child_rc = child.poll()

        # Reap or terminate any lingering background descendants (e.g. with
        # redirected stdio) before marking the run finished in result.json.
        if not tree_cleaned:
            if child_rc is None or _descendant_pids(os.getpid()):
                _terminate_tree(
                    os.getpid(),
                    child.pid if child_rc is None else None,
                    cancel_grace,
                )
            tree_cleaned = True

        status, exit_code, term_signal = _classify_exit_status(
            cancelled=cancelled, timed_out=timed_out, child_rc=child_rc
        )
        _write_json_atomic(
            dir_fd,
            "result.json",
            _build_result(
                run_id=run_id,
                group=group,
                status=status,
                exit_code=exit_code,
                term_signal=term_signal,
                started_at=started_at,
                ended_at=_utc_now_iso(),
                stdout_bytes=drainer.stdout_bytes,
                stderr_bytes=drainer.stderr_bytes,
                stdout_truncated=drainer.stdout_truncated,
                stderr_truncated=drainer.stderr_truncated,
            ),
        )
        return 0
    finally:
        if child_ref is not None and not tree_cleaned:
            _terminate_tree(
                os.getpid(),
                child_ref.pid if child_ref.poll() is None else None,
                cancel_grace,
            )
        os.close(stdout_fd)
        os.close(stderr_fd)
        os.close(wake_r)
        os.close(wake_w)
        os.close(dir_fd)
        os.close(lock_fd)


def status_run(runs_dir: Path, run_id: str) -> tuple[int, dict[str, Any] | None]:
    """Read the status of a run. Returns (exit_code, result_dict | None)."""
    if not is_valid_token(run_id):
        return (EXIT_REFUSED, None)
    dir_fd = _open_run_dir_fd(runs_dir, run_id)
    if dir_fd is None:
        return (EXIT_UNKNOWN, None)
    try:
        result = _read_json_in_dir(dir_fd, "result.json")
        if result is not None:
            return (EXIT_OK, result)

        if _is_runner_alive(dir_fd):
            return (EXIT_STILL_RUNNING, None)

        # Re-check result.json in case the runner wrote it just before exiting.
        result = _read_json_in_dir(dir_fd, "result.json")
        if result is not None:
            return (EXIT_OK, result)

        meta = _read_json_in_dir(dir_fd, "meta.json") or {}
        lost_result = _build_result(
            run_id=str(meta.get("id", run_id)),
            group=str(meta.get("group", "unknown")),
            status="lost",
            exit_code=None,
            term_signal=None,
            started_at=str(meta.get("started_at", _utc_now_iso())),
            ended_at=None,
            stdout_bytes=_file_size_in_dir(dir_fd, "stdout"),
            stderr_bytes=_file_size_in_dir(dir_fd, "stderr"),
        )
        return (EXIT_OK, lost_result)
    finally:
        os.close(dir_fd)


def follow_run(
    runs_dir: Path,
    run_id: str,
    *,
    stdout_from: int = 0,
    stderr_from: int = 0,
    stdout_out: BinaryIO | None = None,
    stderr_out: BinaryIO | None = None,
) -> int:
    """Stream saved and new output from byte offsets until the command ends."""
    if (
        not is_valid_token(run_id)
        or stdout_from < 0
        or stderr_from < 0
        or stdout_from > _MAX_SEEK_OFFSET
        or stderr_from > _MAX_SEEK_OFFSET
    ):
        return EXIT_REFUSED
    dir_fd = _open_run_dir_fd(runs_dir, run_id)
    if dir_fd is None:
        return EXIT_UNKNOWN

    out_sink = sys.stdout.buffer if stdout_out is None else stdout_out
    err_sink = sys.stderr.buffer if stderr_out is None else stderr_out
    stream_fds: dict[str, int | None] = {"stdout": None, "stderr": None}
    initial_offsets = {"stdout": stdout_from, "stderr": stderr_from}

    def drain(filename: str, sink: BinaryIO) -> None:
        fd = stream_fds[filename]
        if fd is None:
            try:
                fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
            except OSError:
                return
            try:
                os.lseek(fd, initial_offsets[filename], os.SEEK_SET)
            except (OSError, OverflowError):
                os.close(fd)
                return
            stream_fds[filename] = fd

        wrote = False
        while True:
            chunk = os.read(fd, _COPY_CHUNK_SIZE)
            if not chunk:
                break
            sink.write(chunk)
            wrote = True
        if wrote:
            sink.flush()

    try:
        while True:
            drain("stdout", out_sink)
            drain("stderr", err_sink)

            if _is_run_finished(dir_fd):
                drain("stdout", out_sink)
                drain("stderr", err_sink)
                return EXIT_OK

            time.sleep(0.02)
    finally:
        for fd in stream_fds.values():
            if fd is not None:
                os.close(fd)
        os.close(dir_fd)


def _trigger_cancel(dir_fd: int) -> None:
    if _is_run_finished(dir_fd):
        return
    try:
        fd = os.open(
            "cancel.flag",
            os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
            0o600,
            dir_fd=dir_fd,
        )
        os.close(fd)
    except OSError:
        pass
    if not _is_runner_alive(dir_fd):
        return
    try:
        pfd = os.open("runner.pid", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        return
    try:
        with os.fdopen(pfd, "rb") as fh:
            raw = fh.read().decode("ascii").strip()
        pid = int(raw)
    except (OSError, ValueError):
        return
    if pid > 0:
        _signal_pid(pid, signal.SIGTERM)


def _wait_for_gone(dir_fd: int) -> None:
    while not _is_run_finished(dir_fd):
        time.sleep(0.02)


def cancel_run(
    runs_dir: Path,
    *,
    run_id: str | None = None,
    group: str | None = None,
) -> int:
    """Cancel a run by id or all runs in a group and wait until gone."""
    if (run_id is None) == (group is None):
        return EXIT_REFUSED

    if run_id is not None:
        if not is_valid_token(run_id):
            return EXIT_REFUSED
        dir_fd = _open_run_dir_fd(runs_dir, run_id)
        if dir_fd is None:
            return EXIT_UNKNOWN
        try:
            _trigger_cancel(dir_fd)
            _wait_for_gone(dir_fd)
            return EXIT_OK
        finally:
            os.close(dir_fd)

    assert group is not None
    if not is_valid_token(group):
        return EXIT_REFUSED
    parent_fd = _open_dir_nofollow(runs_dir)
    if parent_fd is None:
        return EXIT_UNKNOWN

    found_any = False
    active_ids: list[str] = []
    try:
        try:
            names = os.listdir(parent_fd)
        except OSError:
            return EXIT_UNKNOWN
        for name in names:
            if not is_valid_token(name):
                continue
            dfd = _open_child_dir_or_none(parent_fd, name)
            if dfd is None:
                continue
            try:
                meta = _read_json_in_dir(dfd, "meta.json")
                if meta is not None and meta.get("group") == group:
                    found_any = True
                    try:
                        os.stat("result.json", dir_fd=dfd, follow_symlinks=False)
                    except OSError:
                        active_ids.append(name)
            finally:
                os.close(dfd)

        if not found_any:
            return EXIT_UNKNOWN

        for rid in active_ids:
            dfd = _open_child_dir_or_none(parent_fd, rid)
            if dfd is None:
                continue
            try:
                _trigger_cancel(dfd)
            finally:
                os.close(dfd)

        for rid in active_ids:
            dfd = _open_child_dir_or_none(parent_fd, rid)
            if dfd is None:
                continue
            try:
                _wait_for_gone(dfd)
            finally:
                os.close(dfd)
        return EXIT_OK
    finally:
        os.close(parent_fd)


def list_runs(runs_dir: Path) -> list[dict[str, str]]:
    """Return currently active runs as [{"id", "group", "started_at"}, ...]."""
    parent_fd = _open_dir_nofollow(runs_dir)
    if parent_fd is None:
        return []
    active: list[dict[str, str]] = []
    try:
        try:
            names = sorted(os.listdir(parent_fd))
        except OSError:
            return []
        for name in names:
            if not is_valid_token(name):
                continue
            dfd = _open_child_dir_or_none(parent_fd, name)
            if dfd is None:
                continue
            try:
                try:
                    os.stat("result.json", dir_fd=dfd, follow_symlinks=False)
                    continue
                except OSError:
                    pass
                if not _is_runner_alive(dfd):
                    continue
                meta = _read_json_in_dir(dfd, "meta.json")
                if meta is None:
                    continue
                active.append(
                    {
                        "id": str(meta.get("id", name)),
                        "group": str(meta.get("group", "")),
                        "started_at": str(meta.get("started_at", "")),
                    }
                )
            finally:
                os.close(dfd)
    finally:
        os.close(parent_fd)
    return active


if __name__ == "__main__":
    raise SystemExit(supervise_main())

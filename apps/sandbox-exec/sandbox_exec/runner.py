"""In-sandbox command runner using Python standard library only."""

from __future__ import annotations

import ctypes
import datetime
import errno
import fcntl
import hashlib
import hmac
import io
import json
import math
import os
import re
import select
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
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager, suppress
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

DEFAULT_RUNS_DIR = Path("/workspace/.scratch/runs")
DEFAULT_ENV_FILE = Path("/opt/agent-director/env.json")
DEFAULT_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_UPLOAD_ENTRIES = 1000
MAX_UPLOAD_DEPTH = 100
DEFAULT_CANCEL_GRACE_SECONDS = 10.0
DEFAULT_CANCEL_WAIT_SECONDS = 30.0
ABANDONED_STAGING_MAX_AGE_SECONDS = 3600.0

EXIT_OK = 0
EXIT_ALREADY_EXISTS = 3
EXIT_REFUSED = 4
EXIT_UNKNOWN = 5
EXIT_UPLOAD_INCOMPLETE = 6
EXIT_STILL_RUNNING = 7
EXIT_FAILED = 8

_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$", re.ASCII)
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$", re.ASCII)
_PR_SET_CHILD_SUBREAPER = 36
_COPY_CHUNK_SIZE = 65536
_MAX_SEEK_OFFSET = (1 << 63) - 1
_MAX_CHUNKS_PER_TURN = 8
_MAX_FINAL_DRAIN_CHUNKS = 64
_MAX_JSON_BYTES = 1024 * 1024
_POLL_SECONDS = 0.02
_CANCEL_POLL_SECONDS = 0.05
_SCAN_INTERVAL_SECONDS = 0.1
_TAR_BLOCK = 512
_MAX_PATH_LENGTH = 4096

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
# The entry is gone, or is not the kind of file the helper creates.
_ABSENT_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ELOOP})
# An archive whose own names or types clash fails with one of these.
_BAD_ARCHIVE_ERRNOS = frozenset(
    {
        errno.EEXIST,
        errno.ENOTDIR,
        errno.EISDIR,
        errno.ENAMETOOLONG,
        errno.EINVAL,
        errno.EILSEQ,
        errno.ELOOP,
    }
)


def is_valid_token(value: str) -> bool:
    """Return True if value is 1..64 ASCII characters in [A-Za-z0-9_-]."""
    return bool(_ID_RE.fullmatch(value))


def _iso(moment: datetime.datetime) -> str:
    return moment.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _utc_now_iso() -> str:
    return _iso(datetime.datetime.now(datetime.UTC))


def _signal_pid(pid: int, sig: int) -> None:
    """Send a signal to a single positive PID. Never uses killpg or pid <= 0."""
    if pid <= 0:
        raise ValueError(f"Refusing to signal non-positive pid {pid}")
    try:
        os.kill(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _signal_pids(pids: set[int], sig: int) -> None:
    for pid in sorted(pids):
        _signal_pid(pid, sig)


def _set_child_subreaper() -> None:
    """Make orphaned descendants children of this process. Raises OSError."""
    if sys.platform != "linux":
        return
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, *([ctypes.c_ulong] * 4)]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(_PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER failed")


def _proc_pids() -> set[int]:
    try:
        return {int(entry) for entry in os.listdir("/proc") if entry.isdigit()}
    except OSError:
        return set()


def _descendant_pids(root_pid: int) -> list[int]:
    """Return the PIDs of all descendants of root_pid by walking Linux /proc."""
    if sys.platform != "linux":
        return []
    children_map: dict[int, list[int]] = {}
    for pid in _proc_pids():
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                raw = fh.read()
            # The command name, in parentheses, may itself hold spaces and parentheses.
            ppid = int(raw[raw.rindex(b")") + 2 :].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children_map.setdefault(ppid, []).append(pid)

    # A command that keeps replacing itself can be missed by every walk, which is slow on
    # a busy machine. A process whose parent has ended is a child of the supervisor,
    # unless a process in between is a subreaper too, so those children are read last.
    # The supervisor has one thread, which makes this file the whole list, and the kernel
    # skips none unless some are reaped meanwhile. A kernel without CONFIG_PROC_CHILDREN
    # has no such file; then only the walk counts.
    with suppress(OSError):
        children = Path(f"/proc/{root_pid}/task/{root_pid}/children").read_bytes()
        children_map.setdefault(root_pid, []).extend(map(int, children.split()))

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


def _open_dir_or_none(path: str | Path, *, dir_fd: int | None = None) -> int | None:
    """Open a directory without following a link, or None if there is none."""
    try:
        return os.open(path, _DIR_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno in _ABSENT_ERRNOS:
            return None
        raise


def _leads_through_link(runs_dir: Path) -> bool:
    """Return True if any component of the runs folder is a symbolic link."""
    return os.path.realpath(runs_dir) != os.path.abspath(runs_dir)


def _open_runs_dir(runs_dir: Path) -> int | None:
    return None if _leads_through_link(runs_dir) else _open_dir_or_none(runs_dir)


def _open_run_dir(runs_dir: Path, run_id: str) -> int | None:
    parent_fd = _open_runs_dir(runs_dir)
    if parent_fd is None:
        return None
    try:
        return _open_dir_or_none(run_id, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def _open_regular(dir_fd: int, name: str, flags: int) -> int:
    """Open an existing regular file without following a link or blocking on a FIFO."""
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(errno.EINVAL, f"{name} is not a regular file")
    return fd


def _exists_in_dir(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _read_json_in_dir(dir_fd: int, name: str) -> dict[str, Any] | None:
    """Read a small JSON object; None if it is absent or not one the helper wrote."""
    try:
        fd = _open_regular(dir_fd, name, os.O_RDONLY)
    except OSError as exc:
        if exc.errno in _ABSENT_ERRNOS | {errno.EINVAL, errno.EACCES}:
            return None
        raise
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(_MAX_JSON_BYTES + 1)
    if len(raw) > _MAX_JSON_BYTES:
        return None
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _create_file(dir_fd: int, name: str) -> int:
    return os.open(
        name,
        os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
        dir_fd=dir_fd,
    )


def _write_json_atomic(dir_fd: int, filename: str, payload: Mapping[str, Any]) -> None:
    tmp_name = f".{filename}.tmp.{uuid.uuid4().hex}"
    fd = _create_file(dir_fd, tmp_name)
    try:
        _write_all(fd, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _build_result(
    *,
    run_id: str,
    group: str,
    status: str,
    exit_code: int | None = None,
    term_signal: int | None = None,
    started_at: str,
    ended_at: str | None,
    stdout_bytes: int = 0,
    stderr_bytes: int = 0,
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


def _is_runner_alive(dir_fd: int) -> bool:
    """Return True iff the supervisor holds runner.lock. Raises OSError if unsure."""
    try:
        fd = _open_regular(dir_fd, "runner.lock", os.O_RDONLY)
    except FileNotFoundError:
        return False
    try:
        # A shared lock, so that two probes of a dead run don't see each other.
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def _is_run_finished(dir_fd: int) -> bool:
    return _exists_in_dir(dir_fd, "result.json") or not _is_runner_alive(dir_fd)


def _file_size_in_dir(dir_fd: int, filename: str) -> int:
    try:
        st = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return 0
    return st.st_size if stat.S_ISREG(st.st_mode) else 0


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
        if exc.errno not in _ABSENT_ERRNOS:
            raise
    else:
        with os.fdopen(fd, "rb") as fh:
            raw = json.loads(fh.read().decode("utf-8"))
        if not isinstance(raw, dict):
            raise TypeError(f"Invalid env file {target_env_file}: expected object")
        for key, value in raw.items():
            if not isinstance(value, str):
                raise TypeError(
                    f"Invalid env file {target_env_file}: {key} is no string"
                )
            merged[key] = value
    if env_overrides:
        merged.update(env_overrides)
    return merged


def cleanup_abandoned_staging(runs_dir: Path) -> None:
    """Remove old .staging-* folders that no `run` still holds."""
    cutoff = time.time() - ABANDONED_STAGING_MAX_AGE_SECONDS
    with os.scandir(runs_dir) as entries:
        for entry in entries:
            if not entry.name.startswith(".staging-"):
                continue
            try:
                if entry.stat(follow_symlinks=False).st_mtime >= cutoff:
                    continue
                stage_fd = _open_dir_or_none(entry.path)
                if stage_fd is None:
                    continue
                try:
                    in_use = _is_runner_alive(stage_fd)
                finally:
                    os.close(stage_fd)
            except OSError:
                continue
            if not in_use:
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
        or len(raw_name) > _MAX_PATH_LENGTH
    ):
        return (False, None)
    parts = PurePosixPath(raw_name).parts
    # Every folder on the path costs work for every member below it.
    if ".." in parts or len(parts) > MAX_UPLOAD_DEPTH:
        return (False, None)
    if not parts:
        return (True, None) if member.isdir() else (False, None)

    target = files_dir / Path(*parts)
    if files_root not in target.resolve(strict=False).parents:
        return (False, None)
    return (True, target)


def _extract_regular_member(
    tf: tarfile.TarFile, member: tarfile.TarInfo, target: Path
) -> bool:
    """Write one regular member to target. Returns False if its data is cut short."""
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    extracted = tf.extractfile(member)
    if extracted is None:
        return False
    file_mode = 0o700 if (member.mode & 0o100) else 0o600
    copied = 0
    with extracted:
        out_fd = os.open(
            target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            file_mode,
        )
        try:
            while chunk := extracted.read(_COPY_CHUNK_SIZE):
                copied += len(chunk)
                _write_all(out_fd, chunk)
        finally:
            os.close(out_fd)
    return copied == member.size


def _ends_with_zero_blocks(tar_path: Path, offset: int) -> bool:
    """Return True if only the end-of-archive marker follows offset.

    tarfile takes a damaged header after the first member for the end of the archive,
    which would leave out every later file without an error.
    """
    with open(tar_path, "rb") as fh:
        fh.seek(offset)
        remaining = 0
        while chunk := fh.read(_COPY_CHUNK_SIZE):
            if chunk.strip(b"\0"):
                return False
            remaining += len(chunk)
    return remaining >= 2 * _TAR_BLOCK


def _validate_and_extract_tar(
    tar_path: Path, files_dir: Path, *, max_bytes: int
) -> bool:
    """Extract an uncompressed tar archive into files_dir, or return False if it is bad."""
    files_root = files_dir.resolve()
    total_members = 0
    total_bytes = 0
    # Also holds the folders that are only named in the path of another member.
    paths: set[Path] = set()
    try:
        with tarfile.open(tar_path, mode="r:") as tf:
            # Without a member, as for a bad first one, the whole file must be zero.
            end_offset = 0
            for member in tf:
                total_members += 1
                total_bytes += member.size
                if (
                    member.size < 0
                    or total_members > MAX_UPLOAD_ENTRIES
                    or total_bytes > max_bytes
                ):
                    return False
                ok, target = _resolve_tar_member_target(member, files_dir, files_root)
                if not ok:
                    return False
                if target is not None:
                    relative = target.relative_to(files_dir)
                    paths.update((relative, *relative.parents[:-1]))
                    if len(paths) > MAX_UPLOAD_ENTRIES:
                        return False
                    if member.isdir():
                        target.mkdir(mode=0o700, parents=True, exist_ok=True)
                    elif not _extract_regular_member(tf, member, target):
                        return False
                end_offset = tf.offset
        return _ends_with_zero_blocks(tar_path, end_offset)
    except (tarfile.TarError, ValueError, IndexError, EOFError, RecursionError):
        # tarfile lets some of these out for a damaged header.
        return False
    except OSError as exc:
        if exc.errno in _BAD_ARCHIVE_ERRNOS:
            return False
        raise


def _receive_upload(
    staging_dir: Path,
    files_dir: Path,
    *,
    files_bytes: int,
    files_sha256: str,
    stdin_stream: BinaryIO,
    max_upload_bytes: int,
) -> int:
    tar_path = staging_dir / ".upload.tar"
    hasher = hashlib.sha256()
    received = 0
    with open(tar_path, "xb") as tar_file:
        while received < files_bytes:
            chunk = stdin_stream.read(min(_COPY_CHUNK_SIZE, files_bytes - received))
            if not chunk:
                return EXIT_UPLOAD_INCOMPLETE
            received += len(chunk)
            hasher.update(chunk)
            tar_file.write(chunk)
        if stdin_stream.read(1):
            return EXIT_UPLOAD_INCOMPLETE

    if not hmac.compare_digest(hasher.hexdigest(), files_sha256.lower()):
        return EXIT_UPLOAD_INCOMPLETE
    if not _validate_and_extract_tar(tar_path, files_dir, max_bytes=max_upload_bytes):
        return EXIT_REFUSED
    tar_path.unlink()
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
    max_upload_bytes: int,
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
    if files_bytes is not None and not 0 <= files_bytes <= max_upload_bytes:
        return None
    if files_sha256 is not None and not _SHA256_RE.fullmatch(files_sha256):
        return None
    try:
        merged_env = build_command_env(env, env_file=env_file)
    except (TypeError, ValueError):
        return None
    if any(
        not key or "=" in key or "\x00" in key or "\x00" in value
        for key, value in merged_env.items()
    ):
        return None
    return merged_env


def _spawn_supervisor(final_dir: Path, lock_fd: int, spec_bytes: bytes) -> bool:
    """Spawn the detached supervisor; True once it is ready to start the command.

    False or OSError means that it never starts the command: it gives up when it
    cannot report that it is ready.
    """
    pkg_parent = str(Path(__file__).resolve().parents[1])
    bootstrap = (
        f"import sys; sys.path.insert(0, {pkg_parent!r}); "
        "from sandbox_exec.runner import supervise_main; "
        "raise SystemExit(supervise_main())"
    )
    open_fds: set[int] = set()

    def close(fd: int) -> None:
        open_fds.discard(fd)
        os.close(fd)

    try:
        spec_r, spec_w = os.pipe()
        open_fds |= {spec_r, spec_w}
        ready_r, ready_w = os.pipe()
        open_fds |= {ready_r, ready_w}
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
        close(spec_r)
        close(ready_w)
        # A supervisor that is already gone never reports that it is ready.
        with suppress(BrokenPipeError):
            _write_all(spec_w, spec_bytes)
        close(spec_w)
        return os.read(ready_r, 1) == b"1"
    finally:
        for fd in tuple(open_fds):
            close(fd)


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
) -> int:
    """Start command once for run_id and return immediately.

    Any result other than EXIT_OK and EXIT_ALREADY_EXISTS leaves the id free, and so
    does an OSError, for example for a full disk.
    """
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
        max_upload_bytes=max_upload_bytes,
        env_file=env_file,
    )
    if merged_env is None or _leads_through_link(runs_dir):
        return EXIT_REFUSED
    try:
        runs_dir.mkdir(parents=True, exist_ok=True)
    except (FileExistsError, NotADirectoryError):
        return EXIT_REFUSED
    final_dir = runs_dir / run_id
    if os.path.lexists(final_dir):
        is_run = final_dir.is_dir() and not final_dir.is_symlink()
        return EXIT_ALREADY_EXISTS if is_run else EXIT_REFUSED
    cleanup_abandoned_staging(runs_dir)

    with _staging_dir(runs_dir, run_id) as (staging_dir, lock_fd):
        files_dir = staging_dir / "files"
        files_dir.mkdir(mode=0o700)
        if files_bytes is not None and files_sha256 is not None:
            upload_rc = _receive_upload(
                staging_dir,
                files_dir,
                files_bytes=files_bytes,
                files_sha256=files_sha256,
                stdin_stream=(
                    sys.stdin.buffer if stdin_stream is None else stdin_stream
                ),
                max_upload_bytes=max_upload_bytes,
            )
            if upload_rc != EXIT_OK:
                return upload_rc

        meta = {
            "id": run_id,
            "group": group,
            "started_at": _utc_now_iso(),
            "timeout": timeout,
            "max_output": max_output,
        }
        stage_fd = os.open(staging_dir, _DIR_FLAGS)
        try:
            for name in ("stdout", "stderr", "cancel.armed"):
                os.close(_create_file(stage_fd, name))
            _write_json_atomic(stage_fd, "meta.json", meta)
        finally:
            os.close(stage_fd)

        try:
            os.rename(staging_dir, final_dir)
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY):
                return EXIT_ALREADY_EXISTS
            raise
        spec = {
            **meta,
            "cancel_grace": cancel_grace,
            "command": list(command),
            "cwd": cwd,
            "env": merged_env,
        }
        try:
            started = _spawn_supervisor(
                final_dir, lock_fd, json.dumps(spec).encode("utf-8")
            )
        except OSError:
            os.rename(final_dir, staging_dir)
            raise
        if not started:
            os.rename(final_dir, staging_dir)
            return EXIT_FAILED
        return EXIT_OK


@contextmanager
def _staging_dir(
    runs_dir: Path, run_id: str
) -> Generator[tuple[Path, int], None, None]:
    """Yield a private folder and its held lock; remove it unless it was renamed away."""
    staging_dir = runs_dir / f".staging-{run_id}-{uuid.uuid4().hex[:12]}"
    staging_dir.mkdir(mode=0o700)
    lock_fd: int | None = None
    try:
        staging_dir.chmod(0o700)
        lock_fd = os.open(
            staging_dir / "runner.lock",
            os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield (staging_dir, lock_fd)
    finally:
        shutil.rmtree(staging_dir, ignore_errors=True)
        if lock_fd is not None:
            os.close(lock_fd)


class _ProcessTree:
    """The command and everything it started, as children of this process.

    This process is a child subreaper, so a live descendant always means that it still
    has a child. Only "no child left" from the kernel counts as gone: a walk through
    /proc can miss a process that changes its parent at that moment.
    """

    def __init__(self, child_pid: int) -> None:
        self._child_pid = child_pid
        self.child_rc: int | None = None
        self.gone = False

    def reap(self) -> None:
        """Collect every ended child, also orphans that were handed to this process."""
        while not self.gone:
            try:
                pid, wait_status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                self.gone = True
                return
            if pid == 0:
                return
            if pid == self._child_pid:
                self.child_rc = os.waitstatus_to_exitcode(wait_status)

    def _scan(self) -> set[int]:
        """Find the PIDs to signal. Scan again each time: old PIDs may be in use again.

        A child cannot lose its PID before reap(). A deeper descendant can, if its parent
        reaps it between the scan and the signal, so little may happen in between.
        """
        pids = set(_descendant_pids(os.getpid()))
        if self.child_rc is None:
            pids.add(self._child_pid)
        return pids

    def terminate(
        self, grace_seconds: float, wait: Callable[[float], None] = time.sleep
    ) -> None:
        """SIGTERM, then SIGKILL until nothing is left. Returns only when all is gone.

        wait gets the longest time in seconds that it may take.
        """
        self.reap()
        if self.gone:
            return
        first_pass = self._scan()
        # Listed before the first signal, so it holds no clean-up command of a SIGTERM
        # handler. Those get the grace period, and the second pass must not hit them.
        before_term = _proc_pids()
        _signal_pids(first_pass, signal.SIGTERM)
        # This pass reaches what the first scan missed, or what was forked during it.
        _signal_pids((self._scan() & before_term) - first_pass, signal.SIGTERM)
        deadline = time.monotonic() + grace_seconds
        while not self.gone and time.monotonic() < deadline:
            wait(_POLL_SECONDS)
            self.reap()
        next_pass = 0.0
        while not self.gone:
            if time.monotonic() >= next_pass:
                _signal_pids(self._scan(), signal.SIGKILL)
                next_pass = time.monotonic() + _SCAN_INTERVAL_SECONDS
            wait(_POLL_SECONDS)
            self.reap()


class _Capture:
    """Copies one pipe of the command into its file, up to max_output bytes."""

    def __init__(self, pipe_fd: int, out_fd: int, max_output: int) -> None:
        self.pipe_fd = pipe_fd
        self._out_fd = out_fd
        self._max_output = max_output
        self.open = True
        self.saved = 0
        self.truncated = False
        self.write_error: OSError | None = None

    def drain(self, max_chunks: int = _MAX_CHUNKS_PER_TURN) -> None:
        """Read what is there, at most max_chunks, so that no writer can hold the loop.

        A write error is kept, and the pipe is still emptied, so that the command does
        not block on it while it is being ended.
        """
        for _ in range(max_chunks):
            if not self.open:
                return
            try:
                chunk = os.read(self.pipe_fd, _COPY_CHUNK_SIZE)
            except BlockingIOError:
                return
            if not chunk:
                self.open = False
                return
            keep = chunk[: self._max_output - self.saved]
            if len(keep) < len(chunk):
                self.truncated = True
            if keep and self.write_error is None:
                try:
                    _write_all(self._out_fd, keep)
                except OSError as exc:
                    self.write_error = exc
                else:
                    self.saved += len(keep)

    def finish(self) -> None:
        """Take what is left; a pipe that is still open then may have held more."""
        self.drain(_MAX_FINAL_DRAIN_CHUNKS)
        if self.open:
            self.truncated = True


def _supervise_child(
    *,
    tree: _ProcessTree,
    captures: Sequence[_Capture],
    timeout_s: float,
    cancel_grace: float,
    is_cancelled: Callable[[], bool],
) -> str | None:
    """Capture output until the command ends. Returns "cancelled", "timed_out" or None.

    When it returns, no process of the command is left.
    """
    stopped: str | None = None
    deadline = time.monotonic() + timeout_s
    with selectors.DefaultSelector() as sel:
        for capture in captures:
            os.set_blocking(capture.pipe_fd, False)
            sel.register(capture.pipe_fd, selectors.EVENT_READ, capture)

        def drain_ready(timeout: float) -> None:
            """Wait for output for at most timeout seconds, and save it."""
            for key, _ in sel.select(timeout):
                key.data.drain()
                if not key.data.open:
                    sel.unregister(key.fd)

        while True:
            if is_cancelled():
                stopped = "cancelled"
                break
            tree.reap()
            if tree.child_rc is not None:
                drain_ready(0.0)
                if not any(capture.open for capture in captures):
                    break
            if time.monotonic() >= deadline:
                stopped = "timed_out"
                break
            if any(capture.write_error for capture in captures):
                break
            drain_ready(
                min(_CANCEL_POLL_SECONDS, max(0.0, deadline - time.monotonic()))
            )

        tree.terminate(cancel_grace, drain_ready)
    for capture in captures:
        capture.finish()
        if capture.write_error is not None:
            raise capture.write_error
    return stopped


def supervise_main(argv: Sequence[str] | None = None) -> int:
    """Internal detached supervisor entry point."""
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 4:
        return 2
    run_dir = args[0]
    # Held, and so shown as running, until this process ends.
    _lock_fd, spec_r, ready_w = (int(arg) for arg in args[1:])

    sigterm_received = False

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        nonlocal sigterm_received
        sigterm_received = True

    signal.signal(signal.SIGTERM, _handle_sigterm)
    # If the caller ignored SIGCHLD, the kernel would drop the command's exit code.
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    _set_child_subreaper()
    with os.fdopen(spec_r, "rb") as fh:
        spec: dict[str, Any] = json.loads(fh.read())
    dir_fd = os.open(run_dir, _DIR_FLAGS)
    stdout_fd = _open_regular(dir_fd, "stdout", os.O_WRONLY)
    stderr_fd = _open_regular(dir_fd, "stderr", os.O_WRONLY)

    def is_cancelled() -> bool:
        # Without its lock file, as in a deleted folder, nobody could find the run.
        return (
            sigterm_received
            or _exists_in_dir(dir_fd, "cancel.flag")
            or not _exists_in_dir(dir_fd, "runner.lock")
        )

    def write_result(status: str, **fields: Any) -> None:
        _write_json_atomic(
            dir_fd,
            "result.json",
            _build_result(
                run_id=spec["id"],
                group=spec["group"],
                status=status,
                started_at=spec["started_at"],
                ended_at=_utc_now_iso(),
                **fields,
            ),
        )

    # `run` frees the id when this fails, so the command must not start then.
    os.write(ready_w, b"1")
    os.close(ready_w)

    if is_cancelled():
        write_result("cancelled")
        return 0
    try:
        child = subprocess.Popen(
            spec["command"],
            cwd=spec["cwd"],
            env=spec["env"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            close_fds=True,
        )
    except OSError:
        write_result("not_started")
        return 0

    assert child.stdout is not None and child.stderr is not None
    tree = _ProcessTree(child.pid)
    out = _Capture(child.stdout.fileno(), stdout_fd, spec["max_output"])
    err = _Capture(child.stderr.fileno(), stderr_fd, spec["max_output"])
    try:
        stopped = _supervise_child(
            tree=tree,
            captures=(out, err),
            timeout_s=spec["timeout"],
            cancel_grace=spec["cancel_grace"],
            is_cancelled=is_cancelled,
        )
    finally:
        tree.terminate(spec["cancel_grace"])

    child_rc = tree.child_rc
    assert child_rc is not None
    if stopped is not None:
        status, exit_code, term_signal = (stopped, None, None)
    elif child_rc < 0:
        status, exit_code, term_signal = ("signalled", None, -child_rc)
    else:
        status, exit_code, term_signal = ("exited", child_rc, None)
    write_result(
        status,
        exit_code=exit_code,
        term_signal=term_signal,
        stdout_bytes=out.saved,
        stderr_bytes=err.saved,
        stdout_truncated=out.truncated,
        stderr_truncated=err.truncated,
    )
    return 0


def status_run(runs_dir: Path, run_id: str) -> tuple[int, dict[str, Any] | None]:
    """Read the status of a run. Returns (exit_code, result_dict | None)."""
    if not is_valid_token(run_id):
        return (EXIT_REFUSED, None)
    dir_fd = _open_run_dir(runs_dir, run_id)
    if dir_fd is None:
        return (EXIT_UNKNOWN, None)
    try:
        # The lock is probed first: once it is free, result.json is final.
        alive = _is_runner_alive(dir_fd)
        result = _read_json_in_dir(dir_fd, "result.json")
        if result is not None:
            return (EXIT_OK, result)
        if alive:
            return (EXIT_STILL_RUNNING, None)

        meta = _read_json_in_dir(dir_fd, "meta.json") or {}
        # CommandResult needs a group and a time, also when meta.json is damaged.
        changed_at = datetime.datetime.fromtimestamp(
            os.fstat(dir_fd).st_mtime, datetime.UTC
        )
        lost_result = _build_result(
            run_id=run_id,
            group=str(meta.get("group", "unknown")),
            status="lost",
            started_at=str(meta.get("started_at", _iso(changed_at))),
            ended_at=None,
            stdout_bytes=_file_size_in_dir(dir_fd, "stdout"),
            stderr_bytes=_file_size_in_dir(dir_fd, "stderr"),
            # Nobody knows what the command wrote after the supervisor ended.
            stdout_truncated=True,
            stderr_truncated=True,
        )
        return (EXIT_OK, lost_result)
    finally:
        os.close(dir_fd)


def _copy_available(fd: int, sink: BinaryIO, max_chunks: int | None) -> bool:
    """Copy from fd to sink up to its current end. Returns True if it got that far."""
    end = os.fstat(fd).st_size
    chunks = 0
    while (left := end - os.lseek(fd, 0, os.SEEK_CUR)) > 0:
        if max_chunks is not None and chunks >= max_chunks:
            return False
        chunk = os.read(fd, min(_COPY_CHUNK_SIZE, left))
        if not chunk:
            break
        sink.write(chunk)
        chunks += 1
    if chunks:
        sink.flush()
    return True


def _raise_if_reader_is_gone(sinks: Sequence[BinaryIO]) -> None:
    """Raise BrokenPipeError for a closed pipe, which a silent command would hide."""
    poller = select.poll()
    for sink in sinks:
        try:
            # Linux reports a closed reader even when no event is asked for.
            poller.register(sink.fileno(), 0)
        except io.UnsupportedOperation:
            continue
    if any(event & (select.POLLERR | select.POLLHUP) for _, event in poller.poll(0)):
        raise BrokenPipeError(errno.EPIPE, os.strerror(errno.EPIPE))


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
    if not is_valid_token(run_id) or not (
        0 <= stdout_from <= _MAX_SEEK_OFFSET and 0 <= stderr_from <= _MAX_SEEK_OFFSET
    ):
        return EXIT_REFUSED
    dir_fd = _open_run_dir(runs_dir, run_id)
    if dir_fd is None:
        return EXIT_UNKNOWN

    streams: list[tuple[int, BinaryIO]] = []
    try:
        for name, offset, sink in (
            ("stdout", stdout_from, stdout_out or sys.stdout.buffer),
            ("stderr", stderr_from, stderr_out or sys.stderr.buffer),
        ):
            fd = _open_regular(dir_fd, name, os.O_RDONLY)
            streams.append((fd, sink))
            os.lseek(fd, offset, os.SEEK_SET)

        while True:
            # Checked before the copy, so that the last turn sees all output.
            finished = _is_run_finished(dir_fd)
            max_chunks = None if finished else _MAX_CHUNKS_PER_TURN
            caught_up = [_copy_available(fd, sink, max_chunks) for fd, sink in streams]
            if finished:
                return EXIT_OK
            if all(caught_up):
                _raise_if_reader_is_gone([sink for _, sink in streams])
                time.sleep(_POLL_SECONDS)
    finally:
        for fd, _ in streams:
            os.close(fd)
        os.close(dir_fd)


def _trigger_cancel(dir_fd: int) -> None:
    """Create cancel.flag, which the supervisor polls. Raises OSError."""
    try:
        # A rename of a file that `run` made also works when the disk is full.
        os.rename("cancel.armed", "cancel.flag", src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except FileNotFoundError:
        if not _exists_in_dir(dir_fd, "cancel.flag"):
            os.close(_create_file(dir_fd, "cancel.flag"))


def _cancel_one(parent_fd: int, name: str, group: str | None) -> tuple[bool, bool]:
    """Ask one run to end. Returns (it is meant, it still has to end)."""
    dir_fd = _open_dir_or_none(name, dir_fd=parent_fd)
    if dir_fd is None:
        return (False, False)
    try:
        if group is not None:
            meta = _read_json_in_dir(dir_fd, "meta.json")
            if meta is None and _is_runner_alive(dir_fd):
                raise OSError(errno.EINVAL, "meta.json of a running command is damaged")
            if meta is None or meta.get("group") != group:
                return (False, False)
        if _exists_in_dir(dir_fd, "result.json"):
            return (True, False)
        _trigger_cancel(dir_fd)
        return (True, True)
    finally:
        os.close(dir_fd)


def _wait_for_result(parent_fd: int, name: str, deadline: float) -> bool:
    """Wait for the end of a run. True only if its supervisor says that all is gone."""
    dir_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
    try:
        while not _is_run_finished(dir_fd):
            if time.monotonic() >= deadline:
                return False
            time.sleep(_POLL_SECONDS)
        return _exists_in_dir(dir_fd, "result.json")
    finally:
        os.close(dir_fd)


def cancel_run(
    runs_dir: Path,
    *,
    run_id: str | None = None,
    group: str | None = None,
    wait_seconds: float = DEFAULT_CANCEL_WAIT_SECONDS,
) -> int:
    """Cancel one run, or all runs of a group, and wait until they are gone.

    EXIT_FAILED means that some process may be left: the supervisor died, did not
    finish in time, or a folder could not be read.
    """
    if (run_id is None) == (group is None):
        return EXIT_REFUSED
    token = run_id if run_id is not None else group
    assert token is not None
    if not is_valid_token(token):
        return EXIT_REFUSED
    parent_fd = _open_runs_dir(runs_dir)
    if parent_fd is None:
        return EXIT_UNKNOWN

    try:
        names = [run_id] if run_id is not None else os.listdir(parent_fd)
        found = False
        confirmed = True
        pending: list[str] = []
        for name in filter(is_valid_token, names):
            try:
                is_meant, must_end = _cancel_one(parent_fd, name, group)
            except OSError:
                confirmed = False
                continue
            found = found or is_meant
            if must_end:
                pending.append(name)

        deadline = time.monotonic() + wait_seconds
        for name in pending:
            try:
                if not _wait_for_result(parent_fd, name, deadline):
                    confirmed = False
            except OSError:
                confirmed = False
    finally:
        os.close(parent_fd)
    if not confirmed:
        return EXIT_FAILED
    return EXIT_OK if found else EXIT_UNKNOWN


def list_runs(runs_dir: Path) -> list[dict[str, str]]:
    """Return active runs as [{"id", "group", "started_at"}, ...].

    A run whose folder cannot be read may be active, so it is in the list, with an
    empty group and start.
    """
    parent_fd = _open_runs_dir(runs_dir)
    if parent_fd is None:
        return []
    active: list[dict[str, str]] = []
    try:
        for name in sorted(filter(is_valid_token, os.listdir(parent_fd))):
            meta: dict[str, Any] | None = None
            try:
                dir_fd = _open_dir_or_none(name, dir_fd=parent_fd)
                if dir_fd is None:
                    continue
                try:
                    if _is_run_finished(dir_fd):
                        continue
                    meta = _read_json_in_dir(dir_fd, "meta.json")
                finally:
                    os.close(dir_fd)
            except OSError as exc:
                if exc.errno in (errno.EMFILE, errno.ENFILE, errno.ENOMEM):
                    raise
            meta = meta or {}
            active.append(
                {
                    "id": name,
                    "group": str(meta.get("group", "")),
                    "started_at": str(meta.get("started_at", "")),
                }
            )
    finally:
        os.close(parent_fd)
    return active

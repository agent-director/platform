"""Check a toolkit release on a workstation and write its lock file.

The operator's workstation has Docker, ``gh``, ``crane`` and Trivy, and cannot
reach the platform database. This script verifies a tagged release from GitHub,
checks its publisher attestation and image scan, lists each MCP server's tools in
an isolated container without network, checks tool version conformance against
other releases when ``tools.json`` is present, and writes one ``ToolkitLock`` JSON
file with mode ``0600``.

Order of checks: clean platform checkout commit -> resolved tag -> commit on default
branch -> definitions valid -> stdio integrations with ``image`` only -> image digest ->
publisher and scan -> container pull, volume check and tool discovery -> version
conformance -> lock.
No container runs before the publisher and scan checks pass.
"""

import argparse
import base64
import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, cast

from pydantic import ValidationError

from contracts.definitions import IntegrationDefinition, TransportKind
from contracts.discover import DiscoveryError, Launch, list_tools
from contracts.text import has_visible_text
from contracts.tool_list import conformance_problems
from contracts.tools import (
    MAX_LIST_BYTES,
    DiscoveredTool,
    LockedImage,
    LockedIntegration,
    LockedPublisher,
    LockedSource,
    PublisherStatus,
    ToolkitLock,
    ToolListError,
    has_hidden_characters,
    parse_json,
    read_tool_list,
    tools_from_mcp,
)
from contracts.validate import load_tree

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PUBLISHERS = ROOT / "tools/scripts/toolkit-publishers.yaml"
IMAGE_INVENTORY = ROOT / "tools/scripts/image_inventory.py"
PLATFORM = "linux/amd64"

GITHUB_REPOSITORY = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+"
)
RELEASE_TAG = re.compile(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
DEFAULT_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,256}")

MAX_REPOSITORY_CHARS = 256
MAX_TAG_HOPS = 8
MAX_DEFINITION_FILES = 200
MAX_DEFINITION_FILE_BYTES = 1 << 20
MAX_CONFORMANCE_RELEASES = 100
MAX_CONFORMANCE_TOTAL_BYTES = 64 << 20
MAX_COMMAND_OUTPUT_BYTES = 32 << 20
CONFORMANCE_TIMEOUT = 60.0
DISCOVER_TIMEOUT = 60.0
TOOL_TIMEOUT = 300.0
CLEANUP_TIMEOUT = 30.0

DOCKER_CLIENT_ENV_KEYS = (
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "XDG_RUNTIME_DIR",
)
PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "FTP_PROXY",
    "ftp_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
)

Runner = Callable[
    [Sequence[str], Mapping[str, str] | None], subprocess.CompletedProcess[str]
]
DiscoverFn = Callable[[Launch, float], list[dict[str, Any]]]
NowFn = Callable[[], datetime]
ReleaseToolEntry = tuple[str, Mapping[str, DiscoveredTool]]


class ReleaseCheckError(ValueError):
    """A toolkit release was refused; holds one or more unescaped lines."""

    def __init__(self, lines: Sequence[str] | str) -> None:
        self.lines = (lines,) if isinstance(lines, str) else tuple(lines)
        super().__init__("; ".join(self.lines))


@dataclass(frozen=True)
class _VerifiedImage:
    repository: str
    digest: str
    scanned_at: datetime
    publisher: LockedPublisher


@dataclass(frozen=True)
class _ConformanceBaselines:
    earlier: list[ReleaseToolEntry]
    beside: list[ReleaseToolEntry]
    later: list[ReleaseToolEntry]


@dataclass(frozen=True)
class CheckResult:
    lock: ToolkitLock
    lock_sha256: str
    left_out: dict[str, dict[str, list[str]]]
    hidden_tools: dict[str, list[str]]


def escape_text(text: str) -> str:
    """Escape control and non-ASCII characters and neutralize GitHub runner commands."""
    parts: list[str] = []
    for char in text:
        code = ord(char)
        if 0x20 <= code <= 0x7E:
            parts.append(char)
        elif code <= 0xFF:
            parts.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            parts.append(f"\\u{code:04x}")
        else:
            parts.append(f"\\U{code:08x}")
    return "".join(parts).replace("##[", "\\x23\\x23[")


_GIT_OVERRIDE_ENV_KEYS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_PREFIX",
    }
)


def _git_clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _GIT_OVERRIDE_ENV_KEYS}
    env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


def _resolve_platform_commit(runner: Runner, repo_root: Path = ROOT) -> str:
    """Return HEAD of the clean platform checkout running this check."""
    git_env = _git_clean_env()
    rev = runner(
        ["git", "-C", str(repo_root), "rev-parse", "--show-toplevel", "HEAD"], git_env
    )
    if rev.returncode != 0:
        detail = rev.stderr.strip() or rev.stdout.strip() or f"exit {rev.returncode}"
        raise ReleaseCheckError(
            f"cannot determine platform commit from {repo_root}: {detail}"
        )
    lines = rev.stdout.splitlines()
    if len(lines) != 2 or Path(lines[0]).resolve() != repo_root.resolve():
        raise ReleaseCheckError(
            f"cannot determine platform commit from {repo_root}: not a git checkout root"
        )
    commit = lines[1].strip()
    if not COMMIT_SHA.fullmatch(commit):
        raise ReleaseCheckError(
            f"unexpected platform commit {commit!r} from {repo_root}"
        )
    status = runner(
        [
            "git",
            "-C",
            str(repo_root),
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--ignore-submodules=none",
        ],
        git_env,
    )
    if status.returncode != 0:
        detail = (
            status.stderr.strip()
            or status.stdout.strip()
            or f"exit {status.returncode}"
        )
        raise ReleaseCheckError(
            f"cannot check platform checkout cleanliness at {repo_root}: {detail}"
        )
    if status.stdout.strip():
        raise ReleaseCheckError(
            f"platform checkout at {repo_root} has uncommitted changes; "
            "commit or clean them before writing a lock"
        )
    return commit


def _version_tuple(tag: str) -> tuple[int, int, int]:
    major, minor, patch = tag.removeprefix("v").split(".")
    return int(major), int(minor), int(patch)


def _read_bounded(
    stream: IO[bytes],
    limit: int,
    out: bytearray,
    overflow: threading.Event,
) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                return
            remaining = limit - len(out)
            if len(chunk) > remaining:
                out.extend(chunk[:remaining])
                overflow.set()
                return
            out.extend(chunk)
    finally:
        with contextlib.suppress(OSError):
            stream.close()


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    with contextlib.suppress(OSError):
        os.killpg(proc.pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()


def run_tool(
    argv: Sequence[str],
    env: Mapping[str, str] | None = None,
    *,
    timeout: float = TOOL_TIMEOUT,
    max_output_bytes: int = MAX_COMMAND_OUTPUT_BYTES,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess from the repository root with bounded output and timeout."""
    command = list(argv)
    if command and command[0] in ("gh", "crane"):
        command = ["mise", "exec", "--", *command]
    try:
        proc = subprocess.Popen(
            command,
            cwd=ROOT,
            env=None if env is None else dict(env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except OSError as error:
        return subprocess.CompletedProcess(argv, 127, "", str(error))

    assert proc.stdout is not None and proc.stderr is not None
    stdout_buf = bytearray()
    stderr_buf = bytearray()
    overflow = threading.Event()
    t_out = threading.Thread(
        target=_read_bounded,
        args=(proc.stdout, max_output_bytes, stdout_buf, overflow),
        daemon=True,
    )
    t_err = threading.Thread(
        target=_read_bounded,
        args=(proc.stderr, max_output_bytes, stderr_buf, overflow),
        daemon=True,
    )
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + max(0.0, timeout)
    timed_out = False
    try:
        while proc.poll() is None:
            if overflow.is_set():
                _kill_process_group(proc)
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                _kill_process_group(proc)
                break
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=min(0.05, remaining))
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        _kill_process_group(proc)
    finally:
        _kill_process_group(proc)
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait(timeout=5.0)
        t_out.join(timeout=5.0)
        t_err.join(timeout=5.0)

    if overflow.is_set():
        return subprocess.CompletedProcess(
            argv, 125, "", f"output exceeded limit of {max_output_bytes} bytes"
        )
    if timed_out:
        return subprocess.CompletedProcess(
            argv, 124, "", f"timed out after {timeout:g}s"
        )
    if t_out.is_alive() or t_err.is_alive():
        return subprocess.CompletedProcess(
            argv, 124, "", "subprocess left output stream open"
        )
    return subprocess.CompletedProcess(
        argv,
        proc.returncode if proc.returncode is not None else 1,
        stdout_buf.decode("utf-8", errors="replace"),
        stderr_buf.decode("utf-8", errors="replace"),
    )


def _call_runner(
    runner: Runner,
    argv: Sequence[str],
    env: Mapping[str, str] | None,
    *,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    if runner is run_tool and timeout is not None:
        return run_tool(argv, env, timeout=timeout)
    return runner(argv, env)


def _default_discover(launch: Launch, timeout: float) -> list[dict[str, Any]]:
    return list_tools(launch, timeout=timeout)


def docker_client_env(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return only the environment variables the Docker client needs."""
    source = os.environ if environ is None else environ
    return {key: source[key] for key in DOCKER_CLIENT_ENV_KEYS if key in source}


def docker_run_argv(
    name: str,
    image_ref: str,
    command: Sequence[str],
    *,
    tmpfs_uid_gid: bool = True,
) -> list[str]:
    """Build the exact isolated ``docker run`` command for tool discovery."""
    if not command:
        raise ReleaseCheckError("integration command must not be empty")
    ownership = "mode=0700,uid=65532,gid=65532" if tmpfs_uid_gid else "mode=1777"
    workspace_tmpfs = f"/workspace:rw,noexec,nosuid,nodev,size=16m,{ownership}"
    tmp_tmpfs = f"/tmp:rw,noexec,nosuid,nodev,size=64m,{ownership}"
    proxy_args: list[str] = []
    for key in PROXY_ENV_KEYS:
        proxy_args.extend(["--env", f"{key}="])
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull",
        "never",
        "--platform",
        PLATFORM,
        "--name",
        name,
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "65532:65532",
        "--memory",
        "512m",
        "--memory-swap",
        "512m",
        "--cpus",
        "1",
        "--pids-limit",
        "256",
        "--log-driver",
        "none",
        "--no-healthcheck",
        *proxy_args,
        "--tmpfs",
        workspace_tmpfs,
        "--tmpfs",
        tmp_tmpfs,
        "--entrypoint",
        command[0],
        image_ref,
        *command[1:],
    ]


def make_container_launch(
    image_ref: str,
    command: Sequence[str],
    runner: Runner,
    *,
    tmpfs_uid_gid: bool = True,
    client_env: Mapping[str, str] | None = None,
) -> Launch:
    """Return a ``list_tools`` launch factory with a fresh container name per attempt."""
    env = docker_client_env() if client_env is None else dict(client_env)

    @contextmanager
    def launch() -> Generator[tuple[Sequence[str], Mapping[str, str]]]:
        name = f"toolkit-import-{secrets.token_hex(8)}"
        argv = docker_run_argv(name, image_ref, command, tmpfs_uid_gid=tmpfs_uid_gid)
        try:
            yield argv, env
        finally:
            _call_runner(
                runner,
                ["docker", "rm", "-f", "-v", name],
                env,
                timeout=CLEANUP_TIMEOUT,
            )

    return launch


def _gh_json(
    runner: Runner,
    endpoint: str,
    what: str,
    *,
    timeout: float | None = None,
) -> Any:
    result = _call_runner(runner, ["gh", "api", endpoint], None, timeout=timeout)
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit {result.returncode}"
        raise ReleaseCheckError(f"{what}: gh api failed: {detail}")
    try:
        return parse_json(result.stdout)
    except ValueError:
        raise ReleaseCheckError(f"{what}: gh api returned invalid JSON") from None


def _peel_tag_object(
    runner: Runner,
    repository: str,
    tag: str,
    obj: object,
    *,
    timeout: float | None = None,
) -> str:
    current = obj
    for _ in range(MAX_TAG_HOPS):
        if not isinstance(current, dict):
            raise ReleaseCheckError(f"tag {tag}: missing target object")
        obj_type = current.get("type")
        sha = current.get("sha")
        if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
            raise ReleaseCheckError(f"tag {tag}: invalid object sha")
        if obj_type == "commit":
            return sha
        if obj_type == "tag":
            tag_obj = _gh_json(
                runner,
                f"repos/{repository}/git/tags/{sha}",
                f"annotated tag {tag}",
                timeout=timeout,
            )
            if not isinstance(tag_obj, dict):
                raise ReleaseCheckError(
                    f"annotated tag {tag}: unexpected response from GitHub"
                )
            current = tag_obj.get("object")
            continue
        raise ReleaseCheckError(f"tag {tag}: points to {obj_type!r}, not a commit")
    raise ReleaseCheckError(f"tag {tag}: too many nested annotated tags")


def _resolve_tag_to_commit(runner: Runner, repository: str, release: str) -> str:
    data = _gh_json(
        runner,
        f"repos/{repository}/git/ref/tags/{release}",
        f"tag {release}",
    )
    if not isinstance(data, dict):
        raise ReleaseCheckError(f"tag {release}: unexpected response from GitHub")
    return _peel_tag_object(runner, repository, release, data.get("object"))


def _require_on_default_branch(
    runner: Runner, repository: str, commit: str
) -> tuple[str, str]:
    repo_info = _gh_json(runner, f"repos/{repository}", f"repository {repository}")
    if not isinstance(repo_info, dict):
        raise ReleaseCheckError(
            f"repository {repository}: unexpected response from GitHub"
        )
    default_branch = repo_info.get("default_branch")
    if (
        not isinstance(default_branch, str)
        or DEFAULT_BRANCH.fullmatch(default_branch) is None
        or ".." in default_branch
    ):
        raise ReleaseCheckError(f"repository {repository}: invalid default_branch")

    full_name = repo_info.get("full_name")
    if full_name is not None:
        if (
            not isinstance(full_name, str)
            or GITHUB_REPOSITORY.fullmatch(full_name) is None
            or full_name.casefold() != repository.casefold()
        ):
            raise ReleaseCheckError(
                f"repository {repository}: unexpected full_name {full_name!r}"
            )
        canonical_repo = full_name.lower()
    else:
        canonical_repo = repository.lower()

    comparison = _gh_json(
        runner,
        f"repos/{repository}/compare/{default_branch}...{commit}",
        f"default-branch check for {commit}",
    )
    if not isinstance(comparison, dict):
        raise ReleaseCheckError(
            f"commit {commit}: unexpected compare response from GitHub"
        )
    status = comparison.get("status")
    if status not in ("identical", "behind"):
        raise ReleaseCheckError(
            f"commit {commit} is not on default branch {default_branch} "
            f"(compare status: {status!r})"
        )
    return default_branch, canonical_repo


def _validate_tree_path(path: str, prefix: str) -> Path:
    if (
        not path.startswith(prefix)
        or "\\" in path
        or "\x00" in path
        or path.startswith("/")
    ):
        raise ReleaseCheckError(f"refused path in repository tree: {path}")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ReleaseCheckError(f"refused path in repository tree: {path}")
    return Path(*parts)


def _fetch_blob(
    runner: Runner,
    repository: str,
    sha: str,
    path: str,
    max_bytes: int,
    *,
    timeout: float | None = None,
) -> bytes:
    blob = _gh_json(
        runner,
        f"repos/{repository}/git/blobs/{sha}",
        f"blob {path}",
        timeout=timeout,
    )
    if not isinstance(blob, dict):
        raise ReleaseCheckError(f"{path}: unexpected blob response from GitHub")
    blob_size = blob.get("size")
    if isinstance(blob_size, int) and blob_size > max_bytes:
        raise ReleaseCheckError(f"{path}: file exceeds size limit of {max_bytes} bytes")
    if blob.get("encoding") != "base64":
        raise ReleaseCheckError(f"{path}: unsupported blob encoding")
    content = blob.get("content")
    if not isinstance(content, str):
        raise ReleaseCheckError(f"{path}: missing blob content")
    max_b64 = ((max_bytes + 2) // 3) * 4
    if len(content) > max_b64 * 2 + 1024:
        raise ReleaseCheckError(f"{path}: file exceeds size limit of {max_bytes} bytes")
    compact = "".join(content.split())
    if len(compact) > max_b64:
        raise ReleaseCheckError(f"{path}: file exceeds size limit of {max_bytes} bytes")
    try:
        data = base64.b64decode(compact, validate=True)
    except ValueError:
        raise ReleaseCheckError(f"{path}: invalid base64 blob content") from None
    if len(data) > max_bytes:
        raise ReleaseCheckError(f"{path}: file exceeds size limit of {max_bytes} bytes")
    return data


def _write_definition_blob(
    runner: Runner,
    repository: str,
    raw_entry: Mapping[str, Any],
    scratch: Path,
    resolved_defs_root: Path,
) -> None:
    path = cast("str", raw_entry["path"])
    rel_path = _validate_tree_path(path, "definitions/")
    mode = raw_entry.get("mode")
    entry_type = raw_entry.get("type")
    if mode == "120000":
        raise ReleaseCheckError(f"{path}: symbolic links are not allowed")
    if mode == "160000":
        raise ReleaseCheckError(f"{path}: submodules are not allowed")
    if entry_type != "blob" or mode not in ("100644", "100755"):
        raise ReleaseCheckError(f"{path}: unexpected entry type or mode")
    size = raw_entry.get("size")
    if isinstance(size, int) and size > MAX_DEFINITION_FILE_BYTES:
        raise ReleaseCheckError(
            f"{path}: file exceeds {MAX_DEFINITION_FILE_BYTES} bytes"
        )
    sha = raw_entry.get("sha")
    if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
        raise ReleaseCheckError(f"{path}: invalid blob sha")

    dest = scratch / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not dest.parent.resolve().is_relative_to(resolved_defs_root):
        raise ReleaseCheckError(f"{path}: path escapes definitions/")
    data = _fetch_blob(runner, repository, sha, path, MAX_DEFINITION_FILE_BYTES)
    dest.write_bytes(data)


def _fetch_root_tools_json(
    runner: Runner, repository: str, entry: Mapping[str, Any]
) -> dict[str, DiscoveredTool]:
    size = entry.get("size")
    if isinstance(size, int) and size > MAX_LIST_BYTES:
        raise ReleaseCheckError(f"tools.json exceeds {MAX_LIST_BYTES >> 20} MiB")
    sha = entry.get("sha")
    if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
        raise ReleaseCheckError("tools.json: invalid blob sha")
    tools_bytes = _fetch_blob(runner, repository, sha, "tools.json", MAX_LIST_BYTES)
    try:
        return read_tool_list(tools_bytes)
    except ToolListError as error:
        raise ReleaseCheckError(
            [f"tools.json: {line}" for line in error.problems]
        ) from None


def _download_definitions_and_tools(
    runner: Runner, repository: str, commit: str, scratch: Path
) -> dict[str, DiscoveredTool] | None:
    tree_resp = _gh_json(
        runner,
        f"repos/{repository}/git/trees/{commit}?recursive=1",
        f"tree {commit}",
    )
    if not isinstance(tree_resp, dict):
        raise ReleaseCheckError(f"tree {commit}: unexpected response from GitHub")
    if tree_resp.get("truncated"):
        raise ReleaseCheckError(
            f"tree {commit}: GitHub truncated the recursive tree response"
        )
    entries = tree_resp.get("tree")
    if not isinstance(entries, list):
        raise ReleaseCheckError(f"tree {commit}: missing tree entries")

    definitions_root = scratch / "definitions"
    definitions_root.mkdir(mode=0o700)
    resolved_defs_root = definitions_root.resolve()

    file_count = 0
    seen_paths: set[str] = set()
    tools_json_entry: dict[str, Any] | None = None

    for raw_entry in entries:
        if not isinstance(raw_entry, dict):
            continue
        path = raw_entry.get("path")
        if not isinstance(path, str):
            continue
        mode = raw_entry.get("mode")
        entry_type = raw_entry.get("type")

        if path == "tools.json":
            if tools_json_entry is not None:
                raise ReleaseCheckError("tools.json: duplicate tree entry")
            if mode in ("120000", "160000") or entry_type != "blob":
                raise ReleaseCheckError(
                    "tools.json must be a regular file, not a symlink or submodule"
                )
            tools_json_entry = raw_entry
            continue

        if path == "definitions" and mode in ("120000", "160000"):
            raise ReleaseCheckError(
                "definitions must be a directory, not a symlink or submodule"
            )
        if not path.startswith("definitions/"):
            continue
        if entry_type == "tree":
            _validate_tree_path(path, "definitions/")
            continue

        folded = path.casefold()
        if folded in seen_paths:
            raise ReleaseCheckError(
                f"{path}: duplicate or case-colliding path in definitions/"
            )
        seen_paths.add(folded)

        file_count += 1
        if file_count > MAX_DEFINITION_FILES:
            raise ReleaseCheckError(
                f"definitions/ holds more than {MAX_DEFINITION_FILES} files"
            )
        _write_definition_blob(
            runner, repository, raw_entry, scratch, resolved_defs_root
        )

    if file_count == 0:
        raise ReleaseCheckError("definitions/ has no files at this commit")
    if tools_json_entry is None:
        return None
    return _fetch_root_tools_json(runner, repository, tools_json_entry)


def _load_and_filter_integrations(
    definitions_dir: Path,
) -> list[tuple[str, IntegrationDefinition]]:
    loaded, errors = load_tree(definitions_dir)
    if errors:
        raise ReleaseCheckError([f"{path}: {msg}" for path, msg in errors])

    refusals: list[str] = []
    integrations: list[tuple[str, IntegrationDefinition]] = []
    for item in loaded:
        rel_path = item.path
        if item.kind == "requires":
            refusals.append(
                f"{rel_path}: requires.yaml is not supported for tool-server-only imports"
            )
            continue
        if item.kind != "integrations":
            refusals.append(
                f"{rel_path}: kind {item.kind!r} is not supported; "
                "only integrations are imported"
            )
            continue
        model = cast("IntegrationDefinition", item.model)
        if model.transport.kind == TransportKind.http:
            refusals.append(
                f"{rel_path}: hosted servers need credentials and the tool broker"
            )
            continue
        if model.transport.image is None:
            refusals.append(f"{rel_path}: stdio integration must set transport.image")
            continue
        integrations.append((rel_path, model))

    if refusals:
        raise ReleaseCheckError(refusals)
    if not integrations:
        raise ReleaseCheckError("no integrations found in definitions/")
    return integrations


def _crane_digest(runner: Runner, image_repo: str, release: str) -> str:
    ref = f"{image_repo}:{release}"
    result = runner(["crane", "digest", ref], None)
    if result.returncode != 0:
        if "MANIFEST_UNKNOWN" in result.stderr:
            raise ReleaseCheckError(
                f"{ref}: no such tag; the image must be published by this "
                "repository's release"
            )
        detail = result.stderr.strip() or f"exit {result.returncode}"
        raise ReleaseCheckError(f"{ref}: crane digest failed: {detail}")
    digest = result.stdout.strip()
    if DIGEST.fullmatch(digest) is None:
        raise ReleaseCheckError(f"{ref}: crane printed no digest")
    return digest


def _verify_attested_payload(
    payload: Mapping[str, Any],
    *,
    image_ref: str,
    repository: str,
    release: str,
    commit: str,
) -> LockedPublisher:
    if payload.get("status") != "verified":
        raise ReleaseCheckError(
            f"{image_ref}: expected status 'verified', got {payload.get('status')!r}"
        )
    publisher_repo = payload.get("publisher")
    source_ref = payload.get("source_ref")
    source_commit = payload.get("source_commit")
    signer_workflow = payload.get("signer_workflow")

    expected_ref = f"refs/tags/{release}"
    if (
        not isinstance(publisher_repo, str)
        or not publisher_repo.isascii()
        or publisher_repo.lower() != repository.lower()
    ):
        raise ReleaseCheckError(
            f"{image_ref}: attested publisher {publisher_repo!r} does not "
            f"match repository {repository!r}"
        )
    if source_ref != expected_ref:
        raise ReleaseCheckError(
            f"{image_ref}: attested source_ref {source_ref!r} does not "
            f"match {expected_ref!r}"
        )
    if source_commit != commit:
        raise ReleaseCheckError(
            f"{image_ref}: attested source_commit {source_commit!r} does not "
            f"match commit {commit!r}"
        )
    if (
        not isinstance(signer_workflow, str)
        or not signer_workflow.isascii()
        or signer_workflow[: len(repository)].lower() != repository.lower()
        or not signer_workflow[len(repository) :].startswith("/.github/workflows/")
    ):
        raise ReleaseCheckError(
            f"{image_ref}: signer_workflow {signer_workflow!r} does not "
            f"belong to repository {repository!r}"
        )
    canonical_workflow = repository + signer_workflow[len(repository) :]
    try:
        return LockedPublisher(
            status=PublisherStatus.verified,
            signer_workflow=canonical_workflow,
            source_ref=source_ref,
        )
    except ValidationError as error:
        raise ReleaseCheckError(
            f"{image_ref}: invalid verified publisher: {error}"
        ) from None


def _verify_exception_payload(
    payload: Mapping[str, Any],
    *,
    image_ref: str,
    repository: str,
    commit: str,
    image_repo: str,
    digest: str,
    approved_images: set[str],
) -> LockedPublisher:
    if payload.get("status") != "exception":
        raise ReleaseCheckError(
            f"{image_ref}: expected status 'exception', got {payload.get('status')!r}"
        )
    reason = payload.get("reason")
    if not isinstance(reason, str) or not has_visible_text(reason):
        raise ReleaseCheckError(
            f"{image_ref}: exception publisher has no visible reason"
        )
    if digest not in approved_images:
        raise ReleaseCheckError(
            [
                f"unsigned image requires explicit approval (--approve-image {digest}):",
                f"  repository: {repository}",
                f"  commit: {commit}",
                f"  image: {image_repo}",
                f"  digest: {digest}",
                f"  reason: {reason}",
                "nothing proves this image was built from that commit",
            ]
        )
    try:
        return LockedPublisher(status=PublisherStatus.exception, reason=reason)
    except ValidationError as error:
        raise ReleaseCheckError(
            f"{image_ref}: invalid exception publisher: {error}"
        ) from None


def _verify_image_publisher_and_scan(
    *,
    runner: Runner,
    repository: str,
    release: str,
    commit: str,
    image_repo: str,
    digest: str,
    publishers_path: Path,
    approved_images: set[str],
    now_fn: NowFn,
) -> _VerifiedImage:
    image_ref = f"{image_repo}@{digest}"
    scanned_at = now_fn()
    argv = [
        sys.executable,
        str(IMAGE_INVENTORY),
        "verify-publisher",
        "--image",
        image_ref,
        "--publishers",
        str(publishers_path),
        "--source-commit",
        commit,
        "--scan",
    ]
    result = runner(argv, None)
    if result.returncode not in (0, 3):
        detail = result.stderr.strip() or f"exit {result.returncode}"
        raise ReleaseCheckError(
            f"{image_ref}: publisher or scan check failed: {detail}"
        )
    try:
        payload = parse_json(result.stdout)
    except ValueError:
        raise ReleaseCheckError(
            f"{image_ref}: verify-publisher returned invalid JSON"
        ) from None
    if not isinstance(payload, dict):
        raise ReleaseCheckError(
            f"{image_ref}: verify-publisher returned unexpected JSON"
        )
    if payload.get("image") != image_ref:
        raise ReleaseCheckError(
            f"{image_ref}: verify-publisher answered for another image "
            f"{payload.get('image')!r}"
        )

    if result.returncode == 0:
        publisher = _verify_attested_payload(
            payload,
            image_ref=image_ref,
            repository=repository,
            release=release,
            commit=commit,
        )
    else:
        publisher = _verify_exception_payload(
            payload,
            image_ref=image_ref,
            repository=repository,
            commit=commit,
            image_repo=image_repo,
            digest=digest,
            approved_images=approved_images,
        )
    return _VerifiedImage(
        repository=image_repo,
        digest=digest,
        scanned_at=scanned_at,
        publisher=publisher,
    )


def _remaining_conformance_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ReleaseCheckError(
            f"conformance check timed out after {CONFORMANCE_TIMEOUT:g}s"
        )
    return remaining


def _list_release_tags(
    runner: Runner,
    repository: str,
    release: str,
    commit: str,
    deadline: float,
) -> list[tuple[str, str]]:
    refs = _gh_json(
        runner,
        f"repos/{repository}/git/matching-refs/tags/v",
        "release tags",
        timeout=_remaining_conformance_timeout(deadline),
    )
    if not isinstance(refs, list):
        raise ReleaseCheckError("release tags: unexpected response from GitHub")

    candidates: list[tuple[str, dict[str, Any]]] = []
    seen_tags: set[str] = set()
    for entry in refs:
        if not isinstance(entry, dict):
            continue
        ref_name = entry.get("ref")
        if not isinstance(ref_name, str) or not ref_name.startswith("refs/tags/"):
            continue
        tag = ref_name.removeprefix("refs/tags/")
        if RELEASE_TAG.fullmatch(tag) is None:
            continue
        if tag in seen_tags:
            raise ReleaseCheckError(f"release tags: duplicate tag {tag}")
        obj = entry.get("object")
        if not isinstance(obj, dict):
            continue
        if obj.get("type") not in ("commit", "tag"):
            continue
        seen_tags.add(tag)
        candidates.append((tag, obj))

    if len(candidates) > MAX_CONFORMANCE_RELEASES:
        raise ReleaseCheckError(
            f"repository has {len(candidates)} release tags, above the limit "
            f"of {MAX_CONFORMANCE_RELEASES}"
        )

    release_tags: list[tuple[str, str]] = []
    for tag, obj in candidates:
        if tag == release:
            release_tags.append((tag, commit))
            continue
        tag_commit = _peel_tag_object(
            runner,
            repository,
            tag,
            obj,
            timeout=_remaining_conformance_timeout(deadline),
        )
        release_tags.append((tag, tag_commit))
    return release_tags


def _classify_release_tag(
    runner: Runner,
    repository: str,
    release: str,
    commit: str,
    own_version: tuple[int, int, int],
    tag: str,
    tag_commit: str,
    compare_cache: dict[str, str],
    deadline: float,
) -> str | None:
    if tag_commit == commit:
        return "earlier"
    status = compare_cache.get(tag_commit)
    if status is None:
        comp = _gh_json(
            runner,
            f"repos/{repository}/compare/{commit}...{tag_commit}",
            f"compare {release} and {tag}",
            timeout=_remaining_conformance_timeout(deadline),
        )
        raw_status = comp.get("status") if isinstance(comp, dict) else None
        if not isinstance(raw_status, str):
            raise ReleaseCheckError(
                f"compare {release} and {tag}: unexpected status {raw_status!r}"
            )
        status = raw_status
        compare_cache[tag_commit] = status
    if status in ("identical", "behind"):
        return "earlier"
    if status == "ahead":
        if _version_tuple(tag) > own_version:
            return None
        return "later"
    if status == "diverged":
        return "beside"
    raise ReleaseCheckError(
        f"compare {release} and {tag}: unexpected status {status!r}"
    )


def _fetch_release_tool_list(
    runner: Runner,
    repository: str,
    tag: str,
    tag_commit: str,
    *,
    commit_tools_cache: dict[str, Mapping[str, DiscoveredTool] | None],
    blob_tools_cache: dict[str, Mapping[str, DiscoveredTool]],
    total_bytes: list[int],
    deadline: float,
) -> Mapping[str, DiscoveredTool] | None:
    if tag_commit in commit_tools_cache:
        return commit_tools_cache[tag_commit]

    tree_resp = _gh_json(
        runner,
        f"repos/{repository}/git/trees/{tag_commit}",
        f"tree {tag}",
        timeout=_remaining_conformance_timeout(deadline),
    )
    if not isinstance(tree_resp, dict):
        raise ReleaseCheckError(f"tree {tag}: unexpected response from GitHub")
    if tree_resp.get("truncated"):
        raise ReleaseCheckError(f"tree {tag}: GitHub truncated the tree response")
    entries = tree_resp.get("tree")
    if not isinstance(entries, list):
        raise ReleaseCheckError(f"tree {tag}: missing tree entries")

    tools_entry = next(
        (
            item
            for item in entries
            if isinstance(item, dict) and item.get("path") == "tools.json"
        ),
        None,
    )
    if tools_entry is None:
        commit_tools_cache[tag_commit] = None
        return None
    if tools_entry.get("type") != "blob" or tools_entry.get("mode") not in (
        "100644",
        "100755",
    ):
        raise ReleaseCheckError(
            f"{tag}: tools.json must be a regular file, not a symlink or submodule"
        )
    size = tools_entry.get("size")
    if isinstance(size, int) and size > MAX_LIST_BYTES:
        raise ReleaseCheckError(f"{tag}: tools.json exceeds {MAX_LIST_BYTES >> 20} MiB")
    sha = tools_entry.get("sha")
    if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
        raise ReleaseCheckError(f"{tag}: tools.json has invalid blob sha")

    if sha in blob_tools_cache:
        parsed = blob_tools_cache[sha]
        commit_tools_cache[tag_commit] = parsed
        return parsed

    blob = _fetch_blob(
        runner,
        repository,
        sha,
        f"{tag}:tools.json",
        MAX_LIST_BYTES,
        timeout=_remaining_conformance_timeout(deadline),
    )
    total_bytes[0] += len(blob)
    if total_bytes[0] > MAX_CONFORMANCE_TOTAL_BYTES:
        raise ReleaseCheckError(
            f"release tool lists exceed total limit of "
            f"{MAX_CONFORMANCE_TOTAL_BYTES >> 20} MiB"
        )
    try:
        parsed = read_tool_list(blob)
    except ToolListError as error:
        raise ReleaseCheckError(
            [f"{tag}: tools.json: {line}" for line in error.problems]
        ) from None
    blob_tools_cache[sha] = parsed
    commit_tools_cache[tag_commit] = parsed
    return parsed


def _gather_conformance_releases(
    runner: Runner,
    repository: str,
    release: str,
    commit: str,
    stored_tools: Mapping[str, DiscoveredTool],
) -> _ConformanceBaselines:
    """Read and classify other release tags' ``tools.json`` per README rules."""
    deadline = time.monotonic() + CONFORMANCE_TIMEOUT
    release_tags = _list_release_tags(runner, repository, release, commit, deadline)

    own_tags = [tag for tag, tag_commit in release_tags if tag_commit == commit]
    if release not in own_tags:
        own_tags.append(release)
    own_version = max(_version_tuple(tag) for tag in own_tags)

    earlier: list[ReleaseToolEntry] = []
    beside: list[ReleaseToolEntry] = []
    later: list[ReleaseToolEntry] = []
    compare_cache: dict[str, str] = {}
    commit_tools_cache: dict[str, Mapping[str, DiscoveredTool] | None] = {
        commit: stored_tools
    }
    blob_tools_cache: dict[str, Mapping[str, DiscoveredTool]] = {}
    total_bytes = [0]

    for tag, tag_commit in sorted(
        release_tags, key=lambda item: _version_tuple(item[0])
    ):
        if tag == release:
            continue
        _remaining_conformance_timeout(deadline)
        group = _classify_release_tag(
            runner,
            repository,
            release,
            commit,
            own_version,
            tag,
            tag_commit,
            compare_cache,
            deadline,
        )
        if group is None:
            continue
        parsed = _fetch_release_tool_list(
            runner,
            repository,
            tag,
            tag_commit,
            commit_tools_cache=commit_tools_cache,
            blob_tools_cache=blob_tools_cache,
            total_bytes=total_bytes,
            deadline=deadline,
        )
        if parsed is None:
            continue
        if group == "earlier":
            earlier.append((tag, parsed))
        elif group == "later":
            later.append((tag, parsed))
        else:
            beside.append((tag, parsed))

    return _ConformanceBaselines(earlier=earlier, beside=beside, later=later)


def _pull_and_inspect_image(runner: Runner, image_ref: str) -> None:
    env = docker_client_env()
    pull = runner(["docker", "pull", "--platform", PLATFORM, image_ref], env)
    if pull.returncode != 0:
        detail = pull.stderr.strip() or f"exit {pull.returncode}"
        raise ReleaseCheckError(f"{image_ref}: docker pull failed: {detail}")

    inspect = runner(["docker", "image", "inspect", image_ref], env)
    if inspect.returncode != 0:
        detail = inspect.stderr.strip() or f"exit {inspect.returncode}"
        raise ReleaseCheckError(f"{image_ref}: docker image inspect failed: {detail}")
    try:
        info = parse_json(inspect.stdout)
    except ValueError:
        raise ReleaseCheckError(
            f"{image_ref}: docker image inspect returned invalid JSON"
        ) from None
    items = info if isinstance(info, list) else [info]
    if not items or not isinstance(items[0], dict):
        raise ReleaseCheckError(
            f"{image_ref}: docker image inspect returned no image metadata"
        )
    expected_os, _, expected_arch = PLATFORM.partition("/")
    actual_os = items[0].get("Os")
    actual_arch = items[0].get("Architecture")
    if actual_os != expected_os or actual_arch != expected_arch:
        raise ReleaseCheckError(
            f"{image_ref}: image platform is {actual_os}/{actual_arch}, "
            f"expected {PLATFORM}"
        )
    config = items[0].get("Config")
    volumes = config.get("Volumes") if isinstance(config, dict) else None
    if volumes:
        raise ReleaseCheckError(
            f"{image_ref}: image declares VOLUME(s), which stay writable despite "
            "--read-only"
        )


def _write_lock_direct_excl(out_path: Path, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(out_path, flags, 0o600)
    except FileExistsError:
        raise ReleaseCheckError(f"{out_path}: output file already exists") from None
    except OSError as error:
        raise ReleaseCheckError(
            f"{out_path}: cannot create output file: {error.strerror or error}"
        ) from None
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException as error:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            out_path.unlink()
        if isinstance(error, OSError):
            raise ReleaseCheckError(
                f"{out_path}: failed writing lock file: {error.strerror or error}"
            ) from None
        raise


def _write_lock_exclusively(out_path: Path, data: bytes) -> None:
    """Write ``data`` atomically to a new mode-0600 file, never overwriting."""
    if out_path.exists() or out_path.is_symlink():
        raise ReleaseCheckError(f"{out_path}: output file already exists")
    try:
        fd, raw_tmp = tempfile.mkstemp(
            prefix=f".{out_path.name}.", suffix=".tmp", dir=out_path.parent
        )
    except OSError as error:
        raise ReleaseCheckError(
            f"{out_path}: cannot create output file: {error.strerror or error}"
        ) from None
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(tmp_path, out_path)
    except FileExistsError:
        raise ReleaseCheckError(f"{out_path}: output file already exists") from None
    except OSError as error:
        if error.errno in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP):
            _write_lock_direct_excl(out_path, data)
            return
        raise ReleaseCheckError(
            f"{out_path}: failed writing lock file: {error.strerror or error}"
        ) from None
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink()


def _validate_check_inputs(
    repository: str,
    release: str,
    out_path: Path,
    publishers_path: Path,
    approved_images: Sequence[str],
) -> set[str]:
    if (
        len(repository) > MAX_REPOSITORY_CHARS
        or GITHUB_REPOSITORY.fullmatch(repository) is None
    ):
        raise ReleaseCheckError(
            f"invalid repository {repository!r}: must be OWNER/NAME"
        )
    if RELEASE_TAG.fullmatch(release) is None:
        raise ReleaseCheckError(
            f"invalid release {release!r}: must be vMAJOR.MINOR.PATCH"
        )
    approved_set: set[str] = set()
    for digest in approved_images:
        if DIGEST.fullmatch(digest) is None:
            raise ReleaseCheckError(
                f"invalid --approve-image digest {digest!r}: "
                "must be sha256: and 64 lowercase hex digits"
            )
        approved_set.add(digest)
    if out_path.exists() or out_path.is_symlink():
        raise ReleaseCheckError(f"{out_path}: output file already exists")
    if not publishers_path.is_file():
        raise ReleaseCheckError(f"{publishers_path}: publishers file not found")
    return approved_set


def _discover_integration_tools(
    defn: IntegrationDefinition,
    image_ref: str,
    *,
    runner: Runner,
    discover_fn: DiscoverFn,
    tmpfs_uid_gid: bool | None,
) -> tuple[list[DiscoveredTool], dict[str, list[str]]]:
    command = defn.transport.command
    if not command:
        raise ReleaseCheckError(f"{defn.slug}: stdio integration has no command")

    modes = (True, False) if tmpfs_uid_gid is None else (tmpfs_uid_gid,)
    raw_tools: list[dict[str, Any]] | None = None
    last_error: DiscoveryError | None = None
    for idx, use_uid_gid in enumerate(modes):
        launch = make_container_launch(
            image_ref, command, runner, tmpfs_uid_gid=use_uid_gid
        )
        try:
            raw_tools = discover_fn(launch, DISCOVER_TIMEOUT)
            break
        except DiscoveryError as error:
            last_error = error
            if idx == 0 and len(modes) > 1 and "ended without an answer" in str(error):
                continue
            raise ReleaseCheckError(
                f"{defn.slug}: tool discovery failed: {error}"
            ) from None
    if raw_tools is None:
        raise ReleaseCheckError(f"{defn.slug}: tool discovery failed: {last_error}")

    try:
        tools, left_out = tools_from_mcp(raw_tools)
    except ToolListError as error:
        raise ReleaseCheckError(
            [f"{defn.slug}: {line}" for line in error.problems]
        ) from None
    tools.sort(key=lambda item: item.name)
    return tools, left_out


def _build_and_write_lock(
    *,
    repository: str,
    release: str,
    commit: str,
    platform_commit: str,
    locked_integrations: list[LockedIntegration],
    out_path: Path,
    now_fn: NowFn,
    left_out: dict[str, dict[str, list[str]]],
    hidden_tools: dict[str, list[str]],
) -> CheckResult:
    lock = ToolkitLock(
        schema_version=1,
        source=LockedSource(
            repository=repository,
            release=release,
            commit=commit,
        ),
        platform=PLATFORM,
        platform_commit=platform_commit,
        created_at=now_fn(),
        integrations=locked_integrations,
    )
    payload_text = (
        json.dumps(
            lock.model_dump(mode="json", exclude_none=True),
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    ToolkitLock.model_validate(parse_json(payload_text))
    payload_bytes = payload_text.encode("utf-8")
    _write_lock_exclusively(out_path, payload_bytes)
    lock_sha256 = hashlib.sha256(payload_bytes).hexdigest()
    return CheckResult(
        lock=lock,
        lock_sha256=lock_sha256,
        left_out=left_out,
        hidden_tools=hidden_tools,
    )


def check_release(
    repository: str,
    release: str,
    out_path: Path,
    *,
    publishers_path: Path = DEFAULT_PUBLISHERS,
    approved_images: Sequence[str] = (),
    runner: Runner = run_tool,
    discover_fn: DiscoverFn = _default_discover,
    now_fn: NowFn = lambda: datetime.now(UTC),
    cache_root: Path | None = None,
    tmpfs_uid_gid: bool | None = None,
) -> CheckResult:
    """Verify a toolkit release and write its lock file to ``out_path``."""
    approved_set = _validate_check_inputs(
        repository, release, out_path, publishers_path, approved_images
    )

    # 0. Record the clean platform commit whose comparison rules run this check
    platform_commit = _resolve_platform_commit(runner)

    # 1. Resolve tag -> commit (never a branch)
    commit = _resolve_tag_to_commit(runner, repository, release)
    # 2. Require commit on default branch and canonicalize repository spelling
    _, canonical_repo = _require_on_default_branch(runner, repository, commit)

    # 3. Download definitions/ (and root tools.json if present) into .cache/
    base_cache = (ROOT / ".cache") if cache_root is None else cache_root
    base_cache.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="toolkit-import-", dir=base_cache))
    try:
        stored_tools = _download_definitions_and_tools(
            runner, repository, commit, scratch
        )
        # 4. Validate definitions tree
        # 5. Keep stdio integrations with transport.image only
        integrations = _load_and_filter_integrations(scratch / "definitions")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)

    if len(integrations) > 1 and stored_tools is not None:
        raise ReleaseCheckError(
            "tools.json cannot be checked when definitions/ declares multiple "
            "integrations"
        )

    # 6. Resolve each distinct image digest via crane
    distinct_images = list(
        dict.fromkeys(cast("str", defn.transport.image) for _, defn in integrations)
    )
    digests = {
        image_repo: _crane_digest(runner, image_repo, release)
        for image_repo in distinct_images
    }

    # 7. Verify publisher & scan each distinct image BEFORE any docker command
    verified_images = {
        image_repo: _verify_image_publisher_and_scan(
            runner=runner,
            repository=canonical_repo,
            release=release,
            commit=commit,
            image_repo=image_repo,
            digest=digests[image_repo],
            publishers_path=publishers_path,
            approved_images=approved_set,
            now_fn=now_fn,
        )
        for image_repo in distinct_images
    }

    # Read other releases' tools.json BEFORE starting any container
    conformance_baselines: _ConformanceBaselines | None = None
    if stored_tools is not None:
        conformance_baselines = _gather_conformance_releases(
            runner, repository, release, commit, stored_tools
        )

    # 8. Pull, inspect for platform/VOLUME, and list tools in isolated containers
    for image_repo in distinct_images:
        _pull_and_inspect_image(runner, f"{image_repo}@{digests[image_repo]}")

    locked_integrations: list[LockedIntegration] = []
    all_left_out: dict[str, dict[str, list[str]]] = {}
    all_hidden: dict[str, list[str]] = {}

    for _, defn in integrations:
        image_repo = cast("str", defn.transport.image)
        verified = verified_images[image_repo]
        image_ref = f"{image_repo}@{verified.digest}"
        tools, left_out = _discover_integration_tools(
            defn,
            image_ref,
            runner=runner,
            discover_fn=discover_fn,
            tmpfs_uid_gid=tmpfs_uid_gid,
        )
        if left_out:
            all_left_out[defn.slug] = left_out
        hidden = [tool.name for tool in tools if has_hidden_characters(tool)]
        if hidden:
            all_hidden[defn.slug] = hidden

        if conformance_baselines is not None and stored_tools is not None:
            problems = conformance_problems(
                tools,
                stored_tools,
                conformance_baselines.earlier,
                conformance_baselines.beside,
                conformance_baselines.later,
                file="tools.json",
            )
            if problems:
                raise ReleaseCheckError(problems)

        locked_integrations.append(
            LockedIntegration(
                definition=IntegrationDefinition.model_validate(
                    defn.model_dump(exclude={"schema_version"})
                ),
                image=LockedImage(repository=image_repo, digest=verified.digest),
                tools=tools,
                scanned_at=verified.scanned_at,
                publisher=verified.publisher,
            )
        )

    # 9. Build, round-trip validate, and write lock file (mode 0600)
    return _build_and_write_lock(
        repository=canonical_repo,
        release=release,
        commit=commit,
        platform_commit=platform_commit,
        locked_integrations=locked_integrations,
        out_path=out_path,
        now_fn=now_fn,
        left_out=all_left_out,
        hidden_tools=all_hidden,
    )


def _print_summary(result: CheckResult, out_path: Path) -> None:
    lock = result.lock
    lines = [
        f"repository: {lock.source.repository}",
        f"release: {lock.source.release}",
        f"commit: {lock.source.commit}",
        f"platform: {lock.platform}",
        f"platform_commit: {lock.platform_commit}",
    ]
    for item in lock.integrations:
        slug = item.definition.slug
        lines.append(
            f"integration {slug}: {item.image.repository}@{item.image.digest} "
            f"({item.publisher.status.value}, {len(item.tools)} tool(s))"
        )
        for tool_name, fields in result.left_out.get(slug, {}).items():
            lines.append(f"  note: {tool_name}: not kept: {', '.join(fields)}")
        for tool_name in result.hidden_tools.get(slug, ()):
            lines.append(
                f"  note: {tool_name}: its text holds invisible or format characters"
            )
    lines.append(f"lock: {out_path}")
    lines.append(f"sha256: {result.lock_sha256}")
    for line in lines:
        sys.stdout.write(escape_text(line) + "\n")


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Runner = run_tool,
    discover_fn: DiscoverFn = _default_discover,
    now_fn: NowFn = lambda: datetime.now(UTC),
    cache_root: Path | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Check a toolkit release and write its ToolkitLock file."
    )
    parser.add_argument("repository", metavar="REPOSITORY", help="GitHub OWNER/NAME")
    parser.add_argument(
        "release", metavar="RELEASE", help="release tag vMAJOR.MINOR.PATCH"
    )
    parser.add_argument(
        "--out", required=True, type=Path, metavar="FILE", help="lock file to write"
    )
    parser.add_argument(
        "--publishers",
        type=Path,
        default=DEFAULT_PUBLISHERS,
        metavar="FILE",
        help="approved publishers YAML file",
    )
    parser.add_argument(
        "--approve-image",
        action="append",
        default=[],
        metavar="DIGEST",
        help="explicitly approve an unsigned image digest (repeatable)",
    )
    args = parser.parse_args(argv)
    try:
        result = check_release(
            args.repository,
            args.release,
            args.out,
            publishers_path=args.publishers,
            approved_images=args.approve_image,
            runner=runner,
            discover_fn=discover_fn,
            now_fn=now_fn,
            cache_root=cache_root,
        )
    except ReleaseCheckError as error:
        for line in error.lines:
            sys.stderr.write(f"toolkit_import: {escape_text(line)}\n")
        return 1
    except OSError as error:
        sys.stderr.write(f"toolkit_import: {escape_text(str(error))}\n")
        return 1
    _print_summary(result, args.out)
    return 0


def _stop(number: int, _: object) -> None:
    for other in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(other, signal.SIG_IGN)
    raise SystemExit(128 + number)


if __name__ == "__main__":
    for _number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(_number) in (signal.SIG_DFL, signal.default_int_handler):
            signal.signal(_number, _stop)
    raise SystemExit(main())

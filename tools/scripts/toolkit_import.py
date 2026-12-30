"""Check a toolkit release on a workstation and write its lock file.

The operator's workstation has Docker, ``gh``, ``crane`` and Trivy, and cannot
reach the platform database. This script verifies a tagged release from GitHub,
checks its publisher attestation and image scan, lists each MCP server's tools in
an isolated container without network, checks tool version conformance against
other releases when ``tools.json`` is present, and writes one ``ToolkitLock`` JSON
file with mode ``0600``.

Order of checks: resolved tag -> commit on default branch -> definitions valid ->
stdio integrations with ``image`` only -> image digest -> publisher and scan ->
container pull, volume check and tool discovery -> version conformance -> lock.
No container runs before the publisher and scan checks pass.
"""

import argparse
import base64
import contextlib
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
import time
from collections.abc import Callable, Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from contracts.definitions import IntegrationDefinition, TransportKind
from contracts.discover import DiscoveryError, Launch, list_tools
from contracts.text import is_visible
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


class ReleaseCheckError(ValueError):
    """A toolkit release was refused; holds one or more unescaped lines."""

    def __init__(self, lines: Sequence[str] | str) -> None:
        self.lines = (lines,) if isinstance(lines, str) else tuple(lines)
        super().__init__("; ".join(self.lines))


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


def _has_visible_text(text: str) -> bool:
    return any(is_visible(char) and not char.isspace() for char in text)


def _version_tuple(tag: str) -> tuple[int, int, int]:
    major, minor, patch = tag.removeprefix("v").split(".")
    return int(major), int(minor), int(patch)


def run_command(
    argv: Sequence[str],
    env: Mapping[str, str] | None = None,
    *,
    timeout: float = TOOL_TIMEOUT,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess from the repository root without raising on failure."""
    command = list(argv)
    if command and command[0] in ("gh", "crane"):
        command = ["mise", "exec", "--", *command]
    try:
        return subprocess.run(
            command,
            cwd=ROOT,
            env=None if env is None else dict(env),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            argv, 124, "", f"timed out after {timeout:g}s"
        )
    except OSError as error:
        return subprocess.CompletedProcess(argv, 127, "", str(error))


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
            runner(["docker", "rm", "-f", "-v", name], env)

    return launch


def _gh_json(runner: Runner, endpoint: str, what: str) -> Any:
    result = runner(["gh", "api", endpoint], None)
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit {result.returncode}"
        raise ReleaseCheckError(f"{what}: gh api failed: {detail}")
    try:
        return parse_json(result.stdout)
    except ValueError:
        raise ReleaseCheckError(f"{what}: gh api returned invalid JSON") from None


def _resolve_tag_to_commit(runner: Runner, repository: str, release: str) -> str:
    data = _gh_json(
        runner,
        f"repos/{repository}/git/ref/tags/{release}",
        f"tag {release}",
    )
    if not isinstance(data, dict):
        raise ReleaseCheckError(f"tag {release}: unexpected response from GitHub")
    obj = data.get("object")
    for _ in range(MAX_TAG_HOPS):
        if not isinstance(obj, dict):
            raise ReleaseCheckError(f"tag {release}: missing target object")
        obj_type = obj.get("type")
        sha = obj.get("sha")
        if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
            raise ReleaseCheckError(f"tag {release}: invalid object sha")
        if obj_type == "commit":
            return sha
        if obj_type == "tag":
            tag_obj = _gh_json(
                runner,
                f"repos/{repository}/git/tags/{sha}",
                f"annotated tag {release}",
            )
            if not isinstance(tag_obj, dict):
                raise ReleaseCheckError(
                    f"annotated tag {release}: unexpected response from GitHub"
                )
            obj = tag_obj.get("object")
            continue
        raise ReleaseCheckError(f"tag {release}: points to {obj_type!r}, not a commit")
    raise ReleaseCheckError(f"tag {release}: too many nested annotated tags")


def _require_on_default_branch(runner: Runner, repository: str, commit: str) -> str:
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
    return default_branch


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
    runner: Runner, repository: str, sha: str, path: str, max_bytes: int
) -> bytes:
    blob = _gh_json(runner, f"repos/{repository}/git/blobs/{sha}", f"blob {path}")
    if not isinstance(blob, dict):
        raise ReleaseCheckError(f"{path}: unexpected blob response from GitHub")
    if blob.get("encoding") != "base64":
        raise ReleaseCheckError(f"{path}: unsupported blob encoding")
    content = blob.get("content")
    if not isinstance(content, str):
        raise ReleaseCheckError(f"{path}: missing blob content")
    try:
        data = base64.b64decode(content, validate=False)
    except ValueError:
        raise ReleaseCheckError(f"{path}: invalid base64 blob content") from None
    if len(data) > max_bytes:
        raise ReleaseCheckError(f"{path}: file exceeds size limit of {max_bytes} bytes")
    return data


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

        rel_path = _validate_tree_path(path, "definitions/")
        if mode == "120000":
            raise ReleaseCheckError(f"{path}: symbolic links are not allowed")
        if mode == "160000":
            raise ReleaseCheckError(f"{path}: submodules are not allowed")
        if entry_type == "tree":
            continue
        if entry_type != "blob" or mode not in ("100644", "100755"):
            raise ReleaseCheckError(f"{path}: unexpected entry type or mode")

        file_count += 1
        if file_count > MAX_DEFINITION_FILES:
            raise ReleaseCheckError(
                f"definitions/ holds more than {MAX_DEFINITION_FILES} files"
            )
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

    if file_count == 0:
        raise ReleaseCheckError("definitions/ has no files at this commit")

    if tools_json_entry is None:
        return None

    size = tools_json_entry.get("size")
    if isinstance(size, int) and size > MAX_LIST_BYTES:
        raise ReleaseCheckError(f"tools.json exceeds {MAX_LIST_BYTES >> 20} MiB")
    sha = tools_json_entry.get("sha")
    if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
        raise ReleaseCheckError("tools.json: invalid blob sha")
    tools_bytes = _fetch_blob(runner, repository, sha, "tools.json", MAX_LIST_BYTES)
    try:
        return read_tool_list(tools_bytes)
    except ToolListError as error:
        raise ReleaseCheckError(
            [f"tools.json: {line}" for line in error.problems]
        ) from None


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


@dataclass(frozen=True)
class _VerifiedImage:
    repository: str
    digest: str
    scanned_at: datetime
    publisher: LockedPublisher


def _verify_image_publisher_and_scan(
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
    env = {**os.environ, "TRIVY_IMAGE_FLAGS": f"--platform={PLATFORM}"}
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
    result = runner(argv, env)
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
            or publisher_repo.casefold() != repository.casefold()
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
        if not isinstance(
            signer_workflow, str
        ) or not signer_workflow.casefold().startswith(
            f"{repository.casefold()}/.github/workflows/"
        ):
            raise ReleaseCheckError(
                f"{image_ref}: signer_workflow {signer_workflow!r} does not "
                f"belong to repository {repository!r}"
            )
        return _VerifiedImage(
            repository=image_repo,
            digest=digest,
            scanned_at=scanned_at,
            publisher=LockedPublisher(
                status=PublisherStatus.verified,
                signer_workflow=signer_workflow,
                source_ref=source_ref,
            ),
        )

    # Exit 3: exception
    if payload.get("status") != "exception":
        raise ReleaseCheckError(
            f"{image_ref}: expected status 'exception', got {payload.get('status')!r}"
        )
    reason = payload.get("reason")
    if not isinstance(reason, str) or not _has_visible_text(reason):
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
    return _VerifiedImage(
        repository=image_repo,
        digest=digest,
        scanned_at=scanned_at,
        publisher=LockedPublisher(
            status=PublisherStatus.exception,
            reason=reason,
        ),
    )


def _gather_conformance_releases(
    runner: Runner, repository: str, release: str, commit: str
) -> tuple[
    list[tuple[str, Mapping[str, DiscoveredTool]]],
    list[tuple[str, Mapping[str, DiscoveredTool]]],
    list[tuple[str, Mapping[str, DiscoveredTool]]],
]:
    """Read and classify other release tags' ``tools.json`` per README rules."""
    deadline = time.monotonic() + CONFORMANCE_TIMEOUT
    refs = _gh_json(
        runner,
        f"repos/{repository}/git/matching-refs/tags/v",
        "release tags",
    )
    if not isinstance(refs, list):
        raise ReleaseCheckError("release tags: unexpected response from GitHub")

    release_tags: list[tuple[str, str]] = []
    for entry in refs:
        if not isinstance(entry, dict):
            continue
        ref_name = entry.get("ref")
        if not isinstance(ref_name, str) or not ref_name.startswith("refs/tags/"):
            continue
        tag = ref_name.removeprefix("refs/tags/")
        if RELEASE_TAG.fullmatch(tag) is None:
            continue
        obj = entry.get("object")
        if not isinstance(obj, dict):
            continue
        obj_type = obj.get("type")
        sha = obj.get("sha")
        if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
            continue
        if obj_type == "tag":
            tag_commit = _resolve_tag_to_commit(runner, repository, tag)
        elif obj_type == "commit":
            tag_commit = sha
        else:
            continue
        release_tags.append((tag, tag_commit))

    if len(release_tags) > MAX_CONFORMANCE_RELEASES:
        raise ReleaseCheckError(
            f"repository has {len(release_tags)} release tags, above the limit "
            f"of {MAX_CONFORMANCE_RELEASES}"
        )

    own_tags = [tag for tag, tag_commit in release_tags if tag_commit == commit]
    if release not in own_tags:
        own_tags.append(release)
    own_version = max(_version_tuple(tag) for tag in own_tags)

    earlier: list[tuple[str, Mapping[str, DiscoveredTool]]] = []
    beside: list[tuple[str, Mapping[str, DiscoveredTool]]] = []
    later: list[tuple[str, Mapping[str, DiscoveredTool]]] = []
    total_bytes = 0

    for tag, tag_commit in sorted(
        release_tags, key=lambda item: _version_tuple(item[0])
    ):
        if tag == release:
            continue
        if time.monotonic() > deadline:
            raise ReleaseCheckError(
                f"conformance check timed out after {CONFORMANCE_TIMEOUT:g}s"
            )
        if tag_commit == commit:
            group = "earlier"
        else:
            comp = _gh_json(
                runner,
                f"repos/{repository}/compare/{commit}...{tag_commit}",
                f"compare {release} and {tag}",
            )
            status = comp.get("status") if isinstance(comp, dict) else None
            if status in ("identical", "behind"):
                group = "earlier"
            elif status == "ahead":
                if _version_tuple(tag) > own_version:
                    continue
                group = "later"
            elif status == "diverged":
                group = "beside"
            else:
                raise ReleaseCheckError(
                    f"compare {release} and {tag}: unexpected status {status!r}"
                )

        tree_resp = _gh_json(
            runner, f"repos/{repository}/git/trees/{tag_commit}", f"tree {tag}"
        )
        entries = tree_resp.get("tree") if isinstance(tree_resp, dict) else None
        if not isinstance(entries, list):
            continue
        tools_entry = next(
            (
                item
                for item in entries
                if isinstance(item, dict)
                and item.get("path") == "tools.json"
                and item.get("type") == "blob"
                and item.get("mode") in ("100644", "100755")
            ),
            None,
        )
        if tools_entry is None:
            continue
        size = tools_entry.get("size")
        if isinstance(size, int) and size > MAX_LIST_BYTES:
            raise ReleaseCheckError(
                f"{tag}: tools.json exceeds {MAX_LIST_BYTES >> 20} MiB"
            )
        sha = tools_entry.get("sha")
        if not isinstance(sha, str) or COMMIT_SHA.fullmatch(sha) is None:
            raise ReleaseCheckError(f"{tag}: tools.json has invalid blob sha")
        blob = _fetch_blob(runner, repository, sha, f"{tag}:tools.json", MAX_LIST_BYTES)
        total_bytes += len(blob)
        if total_bytes > MAX_CONFORMANCE_TOTAL_BYTES:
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

        if group == "earlier":
            earlier.append((tag, parsed))
        elif group == "later":
            later.append((tag, parsed))
        else:
            beside.append((tag, parsed))

    return earlier, beside, later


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
    config = items[0].get("Config")
    volumes = config.get("Volumes") if isinstance(config, dict) else None
    if volumes:
        raise ReleaseCheckError(
            f"{image_ref}: image declares VOLUME(s), which stay writable despite "
            "--read-only"
        )


def _write_lock_exclusively(out_path: Path, data: bytes) -> None:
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
            handle.write(data)
    except OSError as error:
        with contextlib.suppress(OSError):
            out_path.unlink()
        raise ReleaseCheckError(
            f"{out_path}: failed writing lock file: {error.strerror or error}"
        ) from None


@dataclass(frozen=True)
class CheckResult:
    lock: ToolkitLock
    lock_sha256: str
    left_out: dict[str, dict[str, list[str]]]
    hidden_tools: dict[str, list[str]]


def check_release(
    repository: str,
    release: str,
    out_path: Path,
    *,
    publishers_path: Path = DEFAULT_PUBLISHERS,
    approved_images: Sequence[str] = (),
    runner: Runner = run_command,
    discover_fn: DiscoverFn = _default_discover,
    now_fn: NowFn = lambda: datetime.now(UTC),
    cache_root: Path | None = None,
    tmpfs_uid_gid: bool = True,
) -> CheckResult:
    """Verify a toolkit release and write its lock file to ``out_path``."""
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

    # 1. Resolve tag -> commit (never a branch)
    commit = _resolve_tag_to_commit(runner, repository, release)
    # 2. Require commit on default branch
    _require_on_default_branch(runner, repository, commit)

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
            runner,
            repository,
            release,
            commit,
            image_repo,
            digests[image_repo],
            publishers_path,
            approved_set,
            now_fn,
        )
        for image_repo in distinct_images
    }

    # Read other releases' tools.json BEFORE starting any container
    conformance_baselines: (
        tuple[
            list[tuple[str, Mapping[str, DiscoveredTool]]],
            list[tuple[str, Mapping[str, DiscoveredTool]]],
            list[tuple[str, Mapping[str, DiscoveredTool]]],
        ]
        | None
    ) = None
    if len(integrations) == 1 and stored_tools is not None:
        conformance_baselines = _gather_conformance_releases(
            runner, repository, release, commit
        )

    # 8. Pull, inspect for VOLUME, and list tools in isolated containers
    for image_repo in distinct_images:
        _pull_and_inspect_image(runner, f"{image_repo}@{digests[image_repo]}")

    locked_integrations: list[LockedIntegration] = []
    all_left_out: dict[str, dict[str, list[str]]] = {}
    all_hidden: dict[str, list[str]] = {}

    for _, defn in integrations:
        image_repo = cast("str", defn.transport.image)
        verified = verified_images[image_repo]
        image_ref = f"{image_repo}@{verified.digest}"
        command = defn.transport.command
        if not command:
            raise ReleaseCheckError(f"{defn.slug}: stdio integration has no command")
        launch = make_container_launch(
            image_ref, command, runner, tmpfs_uid_gid=tmpfs_uid_gid
        )
        try:
            raw_tools = discover_fn(launch, DISCOVER_TIMEOUT)
        except DiscoveryError as error:
            raise ReleaseCheckError(
                f"{defn.slug}: tool discovery failed: {error}"
            ) from None
        try:
            tools, left_out = tools_from_mcp(raw_tools)
        except ToolListError as error:
            raise ReleaseCheckError(
                [f"{defn.slug}: {line}" for line in error.problems]
            ) from None
        tools.sort(key=lambda item: item.name)

        if left_out:
            all_left_out[defn.slug] = left_out
        hidden = [tool.name for tool in tools if has_hidden_characters(tool)]
        if hidden:
            all_hidden[defn.slug] = hidden

        if conformance_baselines is not None and stored_tools is not None:
            earlier, beside, later = conformance_baselines
            problems = conformance_problems(
                tools, stored_tools, earlier, beside, later, file="tools.json"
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
    lock = ToolkitLock(
        schema_version=1,
        source=LockedSource(
            repository=repository,
            release=release,
            commit=commit,
        ),
        platform=PLATFORM,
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
    runner: Runner = run_command,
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

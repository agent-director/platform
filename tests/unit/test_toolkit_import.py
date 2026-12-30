"""Unit tests for tools/scripts/toolkit_import.py and toolkit-publishers.yaml."""

import base64
import errno
import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

import pytest

from contracts.discover import DiscoveryError, list_tools
from contracts.tools import (
    DiscoveredTool,
    LockedPublisher,
    PublisherStatus,
    ToolkitLock,
    format_tool_list,
    parse_json,
)
from scripts import toolkit_import
from scripts.image_inventory import Verified, parse_publishers
from scripts.toolkit_import import (
    DEFAULT_PUBLISHERS,
    MAX_CONFORMANCE_RELEASES,
    MAX_DEFINITION_FILE_BYTES,
    MAX_DEFINITION_FILES,
    ReleaseCheckError,
    _stop,
    _write_lock_exclusively,
    check_release,
    docker_client_env,
    docker_run_argv,
    escape_text,
    main,
    make_container_launch,
    run_tool,
)

REPO = "agent-director/toolkit-core"
RELEASE = "v0.1.0"
COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
TAG_OBJ_SHA = "c" * 40
PLATFORM_COMMIT = "d" * 40
IMAGE_REPO = "ghcr.io/agent-director/toolkit-core-mcp"
DIGEST = f"sha256:{'1' * 64}"
OTHER_DIGEST = f"sha256:{'2' * 64}"
WORKFLOW = "agent-director/toolkit-core/.github/workflows/ci.yml"
NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=UTC)

INTEGRATION_YAML = f"""\
schema_version: 1
slug: toolkit-core-mcp
name: Toolkit Core MCP
description: Core filesystem tools.
kind: sandbox_mcp
transport:
  kind: stdio
  command:
    - /opt/toolkit/bin/server
    - --stdio
  image: {IMAGE_REPO}
"""

HTTP_INTEGRATION_YAML = """\
schema_version: 1
slug: hosted-mcp
name: Hosted MCP
description: Hosted server.
kind: platform_mcp
transport:
  kind: http
  url: https://example.com/mcp
"""

STDIO_NO_IMAGE_YAML = """\
schema_version: 1
slug: no-image-mcp
name: No Image MCP
description: Missing image field.
kind: sandbox_mcp
transport:
  kind: stdio
  command:
    - /opt/toolkit/bin/server
"""

AGENT_YAML = """\
schema_version: 1
slug: helper-agent
name: Helper
description: An agent.
logical_model: platform-default
default_tool_scope:
  tools:
    - toolkit-core-mcp/read_file@1
"""

REQUIRES_YAML = """\
schema_version: 1
requires:
  logical_models:
    - platform-default
"""


def _mcp_tool(
    name: str = "read_file",
    version: str = "1.0.0",
    description: str = "Read a file.",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
        "_meta": {"fastmcp": {"version": version}},
    }
    if extra:
        raw.update(extra)
    return raw


def _tools_json_bytes(*raw_tools: dict[str, Any]) -> bytes:
    parsed = [DiscoveredTool.from_mcp(item)[0] for item in raw_tools]
    return format_tool_list(parsed).encode("utf-8")


def _b64(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    encoded = base64.b64encode(raw).decode("ascii")
    # Match GitHub's git/blobs API which wraps base64 at 60 characters with \n.
    return "\n".join(encoded[i : i + 60] for i in range(0, len(encoded), 60)) + "\n"


def _blob_sha(index: int) -> str:
    return f"{index:040x}"


class FakeEnv:
    """Fake gh, crane, verify-publisher and docker runner for toolkit_import."""

    def __init__(
        self,
        *,
        repository: str = REPO,
        release: str = RELEASE,
        commit: str = COMMIT,
        annotated: bool = False,
        compare_status: str = "identical",
        files: Mapping[str, bytes | str] | None = None,
        tree_entries_extra: Sequence[dict[str, Any]] = (),
        truncated: bool = False,
        digest: str = DIGEST,
        crane_missing: bool = False,
        verify_code: int = 0,
        verify_payload: dict[str, Any] | None = None,
        verify_raw_stdout: str | None = None,
        inspect_volumes: dict[str, Any] | None = None,
        inspect_os: str = "linux",
        inspect_arch: str = "amd64",
        matching_refs: Sequence[dict[str, Any]] = (),
        other_commits_compare: Mapping[str, str] | None = None,
        other_commits_tools: Mapping[str, bytes] | None = None,
        other_trees_raw: Mapping[str, dict[str, Any]] | None = None,
        annotated_tags: Mapping[str, dict[str, Any]] | None = None,
        default_branch: str = "main",
        full_name: str | None = None,
        blob_overrides: Mapping[str, dict[str, Any]] | None = None,
        platform_commit: str = PLATFORM_COMMIT,
        platform_dirty: bool = False,
        platform_git_error: bool = False,
        platform_status_error: bool = False,
    ) -> None:
        self.repository = repository
        self.release = release
        self.commit = commit
        self.annotated = annotated
        self.compare_status = compare_status
        self.truncated = truncated
        self.digest = digest
        self.crane_missing = crane_missing
        self.verify_code = verify_code
        self.verify_raw_stdout = verify_raw_stdout
        self.inspect_volumes = inspect_volumes
        self.inspect_os = inspect_os
        self.inspect_arch = inspect_arch
        self.matching_refs = list(matching_refs)
        self.other_commits_compare = dict(other_commits_compare or {})
        self.other_commits_tools = dict(other_commits_tools or {})
        self.other_trees_raw = dict(other_trees_raw or {})
        self.annotated_tags = dict(annotated_tags or {})
        self.default_branch = default_branch
        self.full_name = repository if full_name is None else full_name
        self.blob_overrides = dict(blob_overrides or {})
        self.platform_commit = platform_commit
        self.platform_dirty = platform_dirty
        self.platform_git_error = platform_git_error
        self.platform_status_error = platform_status_error

        if verify_payload is not None:
            self.verify_payload = verify_payload
        elif verify_code == 0:
            self.verify_payload = {
                "image": f"{IMAGE_REPO}@{digest}",
                "status": "verified",
                "publisher": repository,
                "source_ref": f"refs/tags/{release}",
                "signer_workflow": WORKFLOW,
                "source_commit": commit,
            }
        else:
            self.verify_payload = {
                "image": f"{IMAGE_REPO}@{digest}",
                "status": "exception",
                "reason": "Unsigned private image.",
            }

        file_map = (
            {
                "definitions/integrations/core.yaml": INTEGRATION_YAML,
                "tools.json": _tools_json_bytes(_mcp_tool()),
            }
            if files is None
            else dict(files)
        )
        self.blobs: dict[str, bytes] = {}
        self.tree: list[dict[str, Any]] = []
        idx = 1
        for path, content in file_map.items():
            raw = content.encode("utf-8") if isinstance(content, str) else content
            sha = _blob_sha(idx)
            idx += 1
            self.blobs[sha] = raw
            self.tree.append(
                {
                    "path": path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": sha,
                    "size": len(raw),
                }
            )
        self.tree.extend(tree_entries_extra)

        self.other_trees: dict[str, list[dict[str, Any]]] = {}
        for other_commit, tools_bytes in self.other_commits_tools.items():
            sha = _blob_sha(idx)
            idx += 1
            self.blobs[sha] = tools_bytes
            self.other_trees[other_commit] = [
                {
                    "path": "tools.json",
                    "mode": "100644",
                    "type": "blob",
                    "sha": sha,
                    "size": len(tools_bytes),
                }
            ]

        self.calls: list[tuple[list[str], Mapping[str, str] | None]] = []

    def __call__(
        self, argv: Sequence[str], env: Mapping[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        self.calls.append((cmd, env))
        if cmd[0] == "git":
            if "rev-parse" in cmd:
                if self.platform_git_error:
                    return subprocess.CompletedProcess(
                        cmd, 128, "", "fatal: not a git repository\n"
                    )
                return subprocess.CompletedProcess(
                    cmd, 0, f"{toolkit_import.ROOT}\n{self.platform_commit}\n", ""
                )
            if "status" in cmd:
                if self.platform_status_error:
                    return subprocess.CompletedProcess(
                        cmd, 128, "", "fatal: status failed\n"
                    )
                stdout = (
                    " M libs/contracts/contracts/tools.py\n"
                    if self.platform_dirty
                    else ""
                )
                return subprocess.CompletedProcess(cmd, 0, stdout, "")
        if cmd[0] == "gh":
            assert cmd[1] == "api"
            return self._gh(cmd[2])
        if cmd[0] == "crane":
            if self.crane_missing:
                return subprocess.CompletedProcess(
                    cmd, 1, "", "MANIFEST_UNKNOWN: manifest unknown"
                )
            return subprocess.CompletedProcess(cmd, 0, f"{self.digest}\n", "")
        if len(cmd) >= 3 and cmd[2] == "verify-publisher":
            if self.verify_code not in (0, 3):
                return subprocess.CompletedProcess(
                    cmd, self.verify_code, "", "verification failed\n"
                )
            stdout = (
                self.verify_raw_stdout
                if self.verify_raw_stdout is not None
                else json.dumps(self.verify_payload) + "\n"
            )
            return subprocess.CompletedProcess(cmd, self.verify_code, stdout, "")
        if cmd[0] == "docker":
            if cmd[1] == "pull":
                return subprocess.CompletedProcess(cmd, 0, "Pulled\n", "")
            if cmd[1] == "image" and cmd[2] == "inspect":
                payload = [
                    {
                        "Os": self.inspect_os,
                        "Architecture": self.inspect_arch,
                        "Config": {"Volumes": self.inspect_volumes},
                    }
                ]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            if cmd[1] == "rm":
                return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"unexpected command: {cmd}")

    def _gh(self, endpoint: str) -> subprocess.CompletedProcess[str]:
        prefix = f"repos/{self.repository}"
        if endpoint == prefix:
            return self._ok(
                {"default_branch": self.default_branch, "full_name": self.full_name}
            )
        if endpoint == f"{prefix}/git/ref/tags/{self.release}":
            if self.annotated:
                return self._ok({"object": {"type": "tag", "sha": TAG_OBJ_SHA}})
            return self._ok({"object": {"type": "commit", "sha": self.commit}})
        if endpoint == f"{prefix}/git/tags/{TAG_OBJ_SHA}":
            return self._ok({"object": {"type": "commit", "sha": self.commit}})
        if endpoint.startswith(f"{prefix}/git/tags/"):
            sha = endpoint.removeprefix(f"{prefix}/git/tags/")
            if sha in self.annotated_tags:
                return self._ok(self.annotated_tags[sha])
        if endpoint == f"{prefix}/compare/{self.default_branch}...{self.commit}":
            return self._ok({"status": self.compare_status})
        if endpoint == f"{prefix}/git/trees/{self.commit}?recursive=1":
            return self._ok({"truncated": self.truncated, "tree": self.tree})
        if endpoint == f"{prefix}/git/matching-refs/tags/v":
            return self._ok(self.matching_refs)
        if endpoint.startswith(f"{prefix}/compare/{self.commit}..."):
            other = endpoint.removeprefix(f"{prefix}/compare/{self.commit}...")
            status = self.other_commits_compare.get(other, "diverged")
            return self._ok({"status": status})
        if endpoint.startswith(f"{prefix}/git/trees/"):
            sha = endpoint.removeprefix(f"{prefix}/git/trees/")
            if sha in self.other_trees_raw:
                return self._ok(self.other_trees_raw[sha])
            return self._ok({"tree": self.other_trees.get(sha, [])})
        if endpoint.startswith(f"{prefix}/git/blobs/"):
            sha = endpoint.removeprefix(f"{prefix}/git/blobs/")
            if sha in self.blob_overrides:
                return self._ok(self.blob_overrides[sha])
            data = self.blobs[sha]
            return self._ok(
                {"encoding": "base64", "size": len(data), "content": _b64(data)}
            )
        return subprocess.CompletedProcess(["gh", "api", endpoint], 1, "", "404")

    @staticmethod
    def _ok(data: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["gh"], 0, json.dumps(data), "")

    def docker_calls(self) -> list[list[str]]:
        return [cmd for cmd, _ in self.calls if cmd[0] == "docker"]


def _fake_discover(tools: Sequence[dict[str, Any]] | None = None) -> Any:
    items = [_mcp_tool()] if tools is None else list(tools)

    def discover(launch: Any, timeout: float) -> list[dict[str, Any]]:
        assert timeout == 60.0
        with launch() as (argv, env):
            assert argv[0] == "docker" and argv[1] == "run"
            assert isinstance(env, Mapping)
        return items

    return discover


# --- Publishers file ---------------------------------------------------------


def test_committed_publishers_file_parses_with_parse_publishers() -> None:
    text = DEFAULT_PUBLISHERS.read_bytes().decode("utf-8")
    publishers = parse_publishers(text, DEFAULT_PUBLISHERS.name)
    assert len(publishers) == 1
    entry = publishers[0]
    assert entry.repositories == ("ghcr.io/agent-director/toolkit-core-mcp",)
    assert entry.trust == Verified(
        repository="agent-director/toolkit-core",
        signer_workflow="agent-director/toolkit-core/.github/workflows/ci.yml",
        trigger="push",
        source_ref=None,
        source_ref_pattern=r"^refs/tags/v[0-9]+[.][0-9]+[.][0-9]+$",
    )


# --- Happy paths & lock output -----------------------------------------------


@pytest.mark.parametrize("annotated", [False, True], ids=["lightweight", "annotated"])
@pytest.mark.parametrize("compare_status", ["identical", "behind"])
def test_check_release_writes_valid_lock_with_mode_0600(
    tmp_path: Path, annotated: bool, compare_status: str
) -> None:
    fake = FakeEnv(annotated=annotated, compare_status=compare_status)
    out = tmp_path / "lock.json"
    cache = tmp_path / "cache"
    result = check_release(
        REPO,
        RELEASE,
        out,
        runner=fake,
        discover_fn=_fake_discover([_mcp_tool(extra={"icons": [{"src": "x"}]})]),
        now_fn=lambda: NOW,
        cache_root=cache,
    )
    assert out.is_file()
    assert stat.S_IMODE(out.stat().st_mode) == 0o600
    raw_bytes = out.read_bytes()
    assert result.lock_sha256 == hashlib.sha256(raw_bytes).hexdigest()
    lock = ToolkitLock.model_validate(parse_json(raw_bytes))
    assert lock.source.repository == REPO
    assert lock.source.release == RELEASE
    assert lock.source.commit == COMMIT
    assert lock.platform == "linux/amd64"
    assert lock.platform_commit == PLATFORM_COMMIT
    assert len(lock.integrations) == 1
    assert lock.integrations[0].image.digest == DIGEST
    assert result.left_out == {"toolkit-core-mcp": {"read_file": ["icons"]}}
    # Scratch directory was cleaned up.
    assert list(cache.iterdir()) == []
    # Verify verify-publisher ran with --source-commit and --scan (without
    # overriding TRIVY_IMAGE_FLAGS, which scan-images.sh strictly allowlists).
    vp_calls = [
        (c, e) for c, e in fake.calls if len(c) >= 3 and c[2] == "verify-publisher"
    ]
    assert len(vp_calls) == 1
    assert vp_calls[0][1] is None
    assert "--source-commit" in vp_calls[0][0]
    assert "--scan" in vp_calls[0][0]
    # Pull, inspect, and rm all ran with the same platform and digest.
    docker = fake.docker_calls()
    assert docker[0] == [
        "docker",
        "pull",
        "--platform",
        "linux/amd64",
        f"{IMAGE_REPO}@{DIGEST}",
    ]
    assert docker[1] == ["docker", "image", "inspect", f"{IMAGE_REPO}@{DIGEST}"]
    assert docker[2][:4] == ["docker", "rm", "-f", "-v"]


def test_check_release_refuses_existing_output_file(tmp_path: Path) -> None:
    out = tmp_path / "lock.json"
    out.write_text("existing", encoding="utf-8")
    fake = FakeEnv()
    with pytest.raises(ReleaseCheckError, match="already exists"):
        check_release(
            REPO,
            RELEASE,
            out,
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert out.read_text(encoding="utf-8") == "existing"
    assert fake.calls == []


# --- Default branch & tag rules ----------------------------------------------


@pytest.mark.parametrize("status", ["ahead", "diverged", ""])
def test_default_branch_rule_refuses_unmerged_commits_even_for_unsigned(
    tmp_path: Path, status: str
) -> None:
    fake = FakeEnv(compare_status=status, verify_code=3)
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError, match="not on default branch"):
        check_release(
            REPO,
            RELEASE,
            out,
            approved_images=[DIGEST],
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert not out.exists()
    assert fake.docker_calls() == []


# --- Tree safety & definition filtering --------------------------------------


@pytest.mark.parametrize(
    ("extra_entry", "match"),
    [
        pytest.param(
            {
                "path": "definitions/integrations/link.yaml",
                "mode": "120000",
                "type": "blob",
                "sha": COMMIT,
            },
            "symbolic links",
            id="symlink",
        ),
        pytest.param(
            {
                "path": "definitions/integrations/sub",
                "mode": "160000",
                "type": "commit",
                "sha": COMMIT,
            },
            "submodules",
            id="submodule",
        ),
        pytest.param(
            {
                "path": "definitions/../escape.yaml",
                "mode": "100644",
                "type": "blob",
                "sha": COMMIT,
            },
            "refused path",
            id="path-traversal",
        ),
        pytest.param(
            {
                "path": "definitions/integrations/huge.yaml",
                "mode": "100644",
                "type": "blob",
                "sha": COMMIT,
                "size": MAX_DEFINITION_FILE_BYTES + 1,
            },
            "exceeds",
            id="too-large",
        ),
    ],
)
def test_tree_download_refuses_unsafe_entries_and_cleans_scratch(
    tmp_path: Path, extra_entry: dict[str, Any], match: str
) -> None:
    fake = FakeEnv(tree_entries_extra=[extra_entry])
    cache = tmp_path / "cache"
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError, match=match):
        check_release(
            REPO,
            RELEASE,
            out,
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=cache,
        )
    assert not out.exists()
    assert list(cache.iterdir()) == []


def test_tree_download_refuses_truncated_and_too_many_files(tmp_path: Path) -> None:
    fake_trunc = FakeEnv(truncated=True)
    with pytest.raises(ReleaseCheckError, match="truncated"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "a.json",
            runner=fake_trunc,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c1",
        )
    too_many = {
        f"definitions/integrations/i{i}.yaml": INTEGRATION_YAML
        for i in range(MAX_DEFINITION_FILES + 1)
    }
    fake_many = FakeEnv(files=too_many)
    with pytest.raises(ReleaseCheckError, match=str(MAX_DEFINITION_FILES)):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "b.json",
            runner=fake_many,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c2",
        )


@pytest.mark.parametrize(
    ("files", "match"),
    [
        pytest.param(
            {
                "definitions/integrations/core.yaml": INTEGRATION_YAML,
                "definitions/agents/helper.yaml": AGENT_YAML,
                "definitions/requires.yaml": REQUIRES_YAML,
            },
            "agents",
            id="non-integration-kind",
        ),
        pytest.param(
            {
                "definitions/integrations/core.yaml": INTEGRATION_YAML,
                "definitions/requires.yaml": REQUIRES_YAML,
            },
            "requires.yaml",
            id="requires-yaml",
        ),
        pytest.param(
            {"definitions/integrations/hosted.yaml": HTTP_INTEGRATION_YAML},
            "hosted servers need credentials and the tool broker",
            id="http-transport",
        ),
        pytest.param(
            {"definitions/integrations/no_img.yaml": STDIO_NO_IMAGE_YAML},
            "transport.image",
            id="stdio-without-image",
        ),
    ],
)
def test_definition_filtering_refuses_unsupported_entries(
    tmp_path: Path, files: dict[str, str], match: str
) -> None:
    fake = FakeEnv(files=files)
    with pytest.raises(ReleaseCheckError, match=match):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert fake.docker_calls() == []


# --- Crane, publisher chain, fork & exception checks -------------------------


def test_missing_image_tag_gives_release_message_and_runs_no_docker(
    tmp_path: Path,
) -> None:
    fake = FakeEnv(crane_missing=True)
    with pytest.raises(
        ReleaseCheckError, match="published by this repository's release"
    ):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert fake.docker_calls() == []


@pytest.mark.parametrize(
    ("overrides", "match"),
    [
        pytest.param(
            {"image": f"{IMAGE_REPO}@{OTHER_DIGEST}"},
            "another image",
            id="image-mismatch",
        ),
        pytest.param(
            {"publisher": "someone-else/toolkit-core"},
            "attested publisher",
            id="fork-publisher",
        ),
        pytest.param(
            {"source_ref": "refs/tags/v9.9.9"}, "source_ref", id="ref-mismatch"
        ),
        pytest.param(
            {"source_commit": OTHER_COMMIT}, "source_commit", id="commit-mismatch"
        ),
        pytest.param(
            {"signer_workflow": "someone-else/toolkit-core/.github/workflows/ci.yml"},
            "signer_workflow",
            id="workflow-mismatch",
        ),
    ],
)
def test_publisher_chain_comparisons_refuse_every_mismatch_before_docker(
    tmp_path: Path, overrides: dict[str, str], match: str
) -> None:
    payload = {
        "image": f"{IMAGE_REPO}@{DIGEST}",
        "status": "verified",
        "publisher": REPO,
        "source_ref": f"refs/tags/{RELEASE}",
        "signer_workflow": WORKFLOW,
        "source_commit": COMMIT,
        **overrides,
    }
    fake = FakeEnv(verify_code=0, verify_payload=payload)
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError, match=match):
        check_release(
            REPO,
            RELEASE,
            out,
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert not out.exists()
    assert fake.docker_calls() == []


def test_unsigned_exception_requires_approve_image_and_shows_warning(
    tmp_path: Path,
) -> None:
    fake = FakeEnv(verify_code=3)
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError) as exc:
        check_release(
            REPO,
            RELEASE,
            out,
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    text = "\n".join(exc.value.lines)
    assert REPO in text
    assert COMMIT in text
    assert IMAGE_REPO in text
    assert DIGEST in text
    assert "Unsigned private image." in text
    assert "nothing proves this image was built from that commit" in text
    assert fake.docker_calls() == []
    assert not out.exists()

    # Wrong --approve-image digest still refuses.
    with pytest.raises(ReleaseCheckError, match="explicit approval"):
        check_release(
            REPO,
            RELEASE,
            out,
            approved_images=[OTHER_DIGEST],
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c1",
        )
    assert fake.docker_calls() == []
    assert not out.exists()

    # With --approve-image DIGEST it succeeds and records full LockedPublisher.
    result = check_release(
        REPO,
        RELEASE,
        out,
        approved_images=[DIGEST],
        runner=fake,
        discover_fn=_fake_discover(),
        cache_root=tmp_path / "c2",
    )
    assert result.lock.integrations[0].publisher == LockedPublisher(
        status=PublisherStatus.exception,
        reason="Unsigned private image.",
    )
    assert result.lock.integrations[0].publisher.signer_workflow is None
    assert result.lock.integrations[0].publisher.source_ref is None


def test_unsigned_exception_refuses_invisible_only_reason(tmp_path: Path) -> None:
    fake = FakeEnv(
        verify_code=3,
        verify_payload={
            "image": f"{IMAGE_REPO}@{DIGEST}",
            "status": "exception",
            "reason": "\u200b   ",
        },
    )
    with pytest.raises(ReleaseCheckError, match="no visible reason"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            approved_images=[DIGEST],
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )


def test_verify_publisher_failure_runs_no_docker(tmp_path: Path) -> None:
    fake = FakeEnv(verify_code=1)
    with pytest.raises(ReleaseCheckError, match="publisher or scan check failed"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert fake.docker_calls() == []


# --- Container command, volume rule & cleanup --------------------------------


def test_docker_run_argv_exact_isolation_flags() -> None:
    argv = docker_run_argv(
        "toolkit-import-1234",
        f"{IMAGE_REPO}@{DIGEST}",
        ["/opt/toolkit/bin/server", "--stdio"],
    )
    assert argv == [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull",
        "never",
        "--platform",
        "linux/amd64",
        "--name",
        "toolkit-import-1234",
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
        "--env",
        "HTTP_PROXY=",
        "--env",
        "http_proxy=",
        "--env",
        "HTTPS_PROXY=",
        "--env",
        "https_proxy=",
        "--env",
        "FTP_PROXY=",
        "--env",
        "ftp_proxy=",
        "--env",
        "ALL_PROXY=",
        "--env",
        "all_proxy=",
        "--env",
        "NO_PROXY=",
        "--env",
        "no_proxy=",
        "--tmpfs",
        "/workspace:rw,noexec,nosuid,nodev,size=16m,mode=0700,uid=65532,gid=65532",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=65532,gid=65532",
        "--entrypoint",
        "/opt/toolkit/bin/server",
        f"{IMAGE_REPO}@{DIGEST}",
        "--stdio",
    ]
    fallback = docker_run_argv(
        "toolkit-import-1234",
        f"{IMAGE_REPO}@{DIGEST}",
        ["/opt/toolkit/bin/server"],
        tmpfs_uid_gid=False,
    )
    assert "/workspace:rw,noexec,nosuid,nodev,size=16m,mode=1777" in fallback
    assert "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777" in fallback


def test_docker_client_env_strips_host_secrets() -> None:
    filtered = docker_client_env(
        {
            "PATH": "/usr/bin",
            "HOME": "/home/op",
            "DOCKER_HOST": "unix:///var/run/docker.sock",
            "AWS_SECRET_ACCESS_KEY": "secret",
            "GH_TOKEN": "ghp_secret",
        }
    )
    assert filtered == {
        "PATH": "/usr/bin",
        "HOME": "/home/op",
        "DOCKER_HOST": "unix:///var/run/docker.sock",
    }


def test_image_declaring_volumes_is_refused(tmp_path: Path) -> None:
    fake = FakeEnv(inspect_volumes={"/data": {}})
    with pytest.raises(ReleaseCheckError, match="VOLUME"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )


@pytest.mark.parametrize(
    ("script", "timeout", "expected_attempts", "expected_msg"),
    [
        pytest.param(
            "import sys; sys.exit(0)",
            5.0,
            2,
            "ended without an answer",
            id="early-exit-two-attempts",
        ),
        pytest.param(
            "import time; time.sleep(5)",
            0.2,
            1,
            "did not answer in time",
            id="timeout",
        ),
        pytest.param(
            "import sys; sys.stdout.write('not-json\\n'); sys.stdout.flush()",
            5.0,
            1,
            "not a JSON-RPC message",
            id="invalid-json",
        ),
        pytest.param(
            "import sys; sys.stdout.write('x' * (2 * 1024 * 1024 + 10)); sys.stdout.flush()",
            5.0,
            1,
            "too long",
            id="line-too-long",
        ),
        pytest.param(
            'import sys; [sys.stdout.write(\'{"jsonrpc":"2.0","method":"ping","params":{"p":"\' + \'a\'*100000 + \'"}}\\n\') for _ in range(45)]; sys.stdout.flush()',
            5.0,
            1,
            "more than 4 MiB",
            id="output-too-large",
        ),
    ],
)
def test_container_cleanup_runs_between_attempts_and_on_every_discovery_error(
    script: str, timeout: float, expected_attempts: int, expected_msg: str
) -> None:
    seen_names: list[str] = []
    events: list[str] = []

    def recording_runner(
        argv: Sequence[str], _env: Mapping[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        assert list(argv[:4]) == ["docker", "rm", "-f", "-v"]
        events.append(f"rm:{argv[4]}")
        return subprocess.CompletedProcess(argv, 0, "", "")

    base_launch = make_container_launch(
        f"{IMAGE_REPO}@{DIGEST}", ["/bin/true"], recording_runner
    )

    @contextmanager
    def wrapped_launch() -> Any:
        with base_launch() as (argv, env):
            name = argv[argv.index("--name") + 1]
            seen_names.append(name)
            events.append(f"start:{name}")
            yield [sys.executable, "-c", script], env

    with pytest.raises(DiscoveryError, match=expected_msg):
        list_tools(wrapped_launch, timeout=timeout)

    assert len(seen_names) == expected_attempts
    assert len(set(seen_names)) == expected_attempts
    expected_events = [
        ev for name in seen_names for ev in (f"start:{name}", f"rm:{name}")
    ]
    assert events == expected_events


# --- Conformance checks ------------------------------------------------------


def test_conformance_refuses_unbumped_breaking_change_against_earlier_tag(
    tmp_path: Path,
) -> None:
    v1_tool = _mcp_tool(version="1.0.0")
    v2_breaking = _mcp_tool(version="1.0.0")
    v2_breaking["inputSchema"]["required"] = ["path", "extra"]
    v2_breaking["inputSchema"]["properties"]["extra"] = {"type": "string"}

    fake = FakeEnv(
        release="v0.2.0",
        files={
            "definitions/integrations/core.yaml": INTEGRATION_YAML,
            "tools.json": _tools_json_bytes(v2_breaking),
        },
        matching_refs=[
            {
                "ref": "refs/tags/v0.1.0",
                "object": {"type": "commit", "sha": OTHER_COMMIT},
            },
            {"ref": "refs/tags/v0.2.0", "object": {"type": "commit", "sha": COMMIT}},
        ],
        other_commits_compare={OTHER_COMMIT: "behind"},
        other_commits_tools={OTHER_COMMIT: _tools_json_bytes(v1_tool)},
    )
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError, match="2.0.0"):
        check_release(
            REPO,
            "v0.2.0",
            out,
            runner=fake,
            discover_fn=_fake_discover([v2_breaking]),
            cache_root=tmp_path / "c",
        )
    assert not out.exists()


def test_conformance_refuses_too_many_release_tags(tmp_path: Path) -> None:
    refs = [
        {
            "ref": f"refs/tags/v0.{i}.0",
            "object": {"type": "commit", "sha": OTHER_COMMIT},
        }
        for i in range(MAX_CONFORMANCE_RELEASES + 1)
    ]
    fake = FakeEnv(matching_refs=refs)
    with pytest.raises(ReleaseCheckError, match=str(MAX_CONFORMANCE_RELEASES)):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )


# --- Escaping & CLI ----------------------------------------------------------


def test_escape_text_escapes_non_ascii_controls_and_runner_commands() -> None:
    assert escape_text("ok") == "ok"
    assert escape_text("a\nb\u200bc") == "a\\x0ab\\u200bc"
    assert "##[" not in escape_text("evil ##[set-env name=X]val")


def test_cli_prints_escaped_summary_and_hidden_char_note(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake = FakeEnv(
        files={
            "definitions/integrations/core.yaml": INTEGRATION_YAML,
            "tools.json": _tools_json_bytes(_mcp_tool(description="Hello\u200bworld")),
        }
    )
    out = tmp_path / "lock.json"
    code = main(
        [REPO, RELEASE, "--out", str(out)],
        runner=fake,
        discover_fn=_fake_discover([_mcp_tool(description="Hello\u200bworld")]),
        now_fn=lambda: NOW,
        cache_root=tmp_path / "c",
    )
    assert code == 0
    stdout, stderr = capsys.readouterr()
    assert stderr == ""
    assert "invisible or format characters" in stdout
    assert f"platform_commit: {PLATFORM_COMMIT}" in stdout
    assert "sha256: " in stdout


# --- Input validation, atomic writes, and security hardening -----------------


@pytest.mark.parametrize(
    ("repo", "release", "approved", "match"),
    [
        pytest.param("no-slash", RELEASE, (), "invalid repository", id="no-slash"),
        pytest.param("a/..", RELEASE, (), "invalid repository", id="dotdot-repo"),
        pytest.param(
            "a/" + "b" * 260, RELEASE, (), "invalid repository", id="long-repo"
        ),
        pytest.param(REPO, "main", (), "invalid release", id="branch-name"),
        pytest.param(REPO, "v1.0", (), "invalid release", id="two-part-ver"),
        pytest.param(REPO, "v01.0.0", (), "invalid release", id="leading-zero"),
        pytest.param(REPO, "v1.0.0-rc1", (), "invalid release", id="prerelease"),
        pytest.param(
            REPO,
            RELEASE,
            ("sha256:" + "A" * 64,),
            "invalid --approve-image",
            id="upper-digest",
        ),
        pytest.param(
            REPO,
            RELEASE,
            ("md5:" + "1" * 64,),
            "invalid --approve-image",
            id="wrong-alg",
        ),
    ],
)
def test_check_release_validates_inputs_before_running_commands(
    tmp_path: Path,
    repo: str,
    release: str,
    approved: tuple[str, ...],
    match: str,
) -> None:
    fake = FakeEnv()
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError, match=match):
        check_release(
            repo,
            release,
            out,
            approved_images=approved,
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    assert fake.calls == []
    assert not out.exists()


def test_check_release_refuses_dangling_symlink_and_missing_publishers(
    tmp_path: Path,
) -> None:
    fake = FakeEnv()
    dangling = tmp_path / "dangling.lock.json"
    dangling.symlink_to(tmp_path / "does-not-exist")
    with pytest.raises(ReleaseCheckError, match="already exists"):
        check_release(
            REPO, RELEASE, dangling, runner=fake, discover_fn=_fake_discover()
        )
    assert fake.calls == []

    missing_pub = tmp_path / "no-such-publishers.yaml"
    with pytest.raises(ReleaseCheckError, match="publishers file not found"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            publishers_path=missing_pub,
            runner=fake,
            discover_fn=_fake_discover(),
        )
    assert fake.calls == []


def test_write_lock_exclusively_atomic_and_cleans_on_signal_or_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    existing = tmp_path / "exists.json"
    existing.write_text("old")
    with pytest.raises(ReleaseCheckError, match="already exists"):
        _write_lock_exclusively(existing, b"{}\n")
    assert existing.read_text() == "old"

    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "missing")
    with pytest.raises(ReleaseCheckError, match="already exists"):
        _write_lock_exclusively(dangling, b"{}\n")

    # Simulate SystemExit (from SIGTERM/_stop) mid-write: neither out nor .tmp remains.
    real_fdopen = os.fdopen

    class _ExplodingWriter:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.close()

        def write(self, _data: bytes) -> int:
            raise SystemExit(143)

    def _fake_fdopen(fd: int, mode: str = "r") -> _ExplodingWriter:
        return _ExplodingWriter(real_fdopen(fd, mode))

    monkeypatch.setattr(os, "fdopen", _fake_fdopen)
    interrupted = tmp_path / "interrupted.json"
    with pytest.raises(SystemExit) as exc:
        _write_lock_exclusively(interrupted, b'{"partial": true}\n')
    assert exc.value.code == 143
    assert not interrupted.exists()
    assert not any(p.name.endswith(".tmp") for p in tmp_path.iterdir())

    # Fallback path when os.link raises ENOTSUP: happy path, SystemExit cleanup,
    # and TOCTOU FileExistsError.
    def _no_link(_src: Any, _dst: Any) -> None:
        raise OSError(errno.ENOTSUP, "hardlinks unsupported")

    monkeypatch.setattr(os, "link", _no_link)
    monkeypatch.setattr(os, "fdopen", real_fdopen)
    fallback_out = tmp_path / "fallback.json"
    _write_lock_exclusively(fallback_out, b'{"ok": true}\n')
    assert fallback_out.read_bytes() == b'{"ok": true}\n'
    assert stat.S_IMODE(fallback_out.stat().st_mode) == 0o600
    assert not any(p.name.endswith(".tmp") for p in tmp_path.iterdir())

    # Direct O_EXCL fallback also cleans up on SystemExit and refuses existing files.
    fallback_interrupted = tmp_path / "fallback_interrupted.json"
    monkeypatch.setattr(os, "fdopen", _fake_fdopen)
    with pytest.raises(SystemExit) as exc2:
        toolkit_import._write_lock_direct_excl(fallback_interrupted, b'{"x": 1}\n')
    assert exc2.value.code == 143
    assert not fallback_interrupted.exists()

    monkeypatch.setattr(os, "fdopen", real_fdopen)
    with pytest.raises(ReleaseCheckError, match="already exists"):
        toolkit_import._write_lock_direct_excl(fallback_out, b'{"x": 2}\n')


def test_repository_spelling_normalized_and_metadata_guards(tmp_path: Path) -> None:
    mixed = "Agent-Director/Toolkit-Core"
    fake = FakeEnv(repository=mixed, full_name="Agent-Director/Toolkit-Core")
    out = tmp_path / "lock.json"
    result = check_release(
        mixed,
        RELEASE,
        out,
        runner=fake,
        discover_fn=_fake_discover(),
        now_fn=lambda: NOW,
        cache_root=tmp_path / "c",
    )
    assert result.lock.source.repository == "agent-director/toolkit-core"

    # Mismatched full_name (redirected/renamed repo) is refused.
    fake_mismatch = FakeEnv(full_name="other-org/other-repo")
    with pytest.raises(ReleaseCheckError, match="unexpected full_name"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l_mismatch.json",
            runner=fake_mismatch,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c_m",
        )
    assert fake_mismatch.docker_calls() == []

    # Invalid default_branch (e.g. containing "..") is refused.
    fake_bad_branch = FakeEnv(default_branch="main..evil")
    with pytest.raises(ReleaseCheckError, match="invalid default_branch"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l_branch.json",
            runner=fake_bad_branch,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c_b",
        )
    assert fake_bad_branch.docker_calls() == []


def test_tree_download_refuses_additional_hostile_inputs(tmp_path: Path) -> None:
    # 1. Case-colliding paths under definitions/
    fake = FakeEnv(
        files={
            "definitions/integrations/core.yaml": INTEGRATION_YAML,
            "definitions/integrations/Core.yaml": INTEGRATION_YAML,
        }
    )
    with pytest.raises(ReleaseCheckError, match="duplicate or case-colliding"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l1.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c1",
        )

    # 2. Duplicate tools.json entry
    fake = FakeEnv(
        tree_entries_extra=[
            {
                "path": "tools.json",
                "mode": "100644",
                "type": "blob",
                "sha": _blob_sha(1),
                "size": 10,
            }
        ]
    )
    with pytest.raises(ReleaseCheckError, match="duplicate tree entry"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l2.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c2",
        )

    # 3. tools.json symlink
    fake = FakeEnv(
        files={"definitions/integrations/core.yaml": INTEGRATION_YAML},
        tree_entries_extra=[
            {
                "path": "tools.json",
                "mode": "120000",
                "type": "blob",
                "sha": _blob_sha(99),
                "size": 5,
            }
        ],
    )
    with pytest.raises(ReleaseCheckError, match="regular file"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l3.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c3",
        )

    # 4. definitions itself as symlink
    fake = FakeEnv(
        files={"definitions/integrations/core.yaml": INTEGRATION_YAML},
        tree_entries_extra=[
            {
                "path": "definitions",
                "mode": "120000",
                "type": "blob",
                "sha": _blob_sha(98),
                "size": 5,
            }
        ],
    )
    with pytest.raises(ReleaseCheckError, match="definitions must be a directory"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l4.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c4",
        )

    # 5. Invalid base64 (non-base64 chars rejected by validate=True)
    fake = FakeEnv(
        blob_overrides={
            _blob_sha(1): {
                "encoding": "base64",
                "size": 10,
                "content": "!!!not-base64!!!",
            }
        }
    )
    with pytest.raises(ReleaseCheckError, match="invalid base64"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l5.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c5",
        )

    # 6. Decoded blob exceeds limit even when tree size is understated
    oversized = b"a" * (MAX_DEFINITION_FILE_BYTES + 1)
    fake = FakeEnv(
        blob_overrides={
            _blob_sha(1): {
                "encoding": "base64",
                "size": 10,
                "content": base64.b64encode(oversized).decode("ascii"),
            }
        }
    )
    with pytest.raises(ReleaseCheckError, match="exceeds size limit"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l6.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c6",
        )

    # 7. Empty definitions/ (zero files)
    fake = FakeEnv(files={})
    with pytest.raises(ReleaseCheckError, match="no files"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l7.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c7",
        )


def test_multi_integration_deduplicates_images_and_refuses_root_tools_json(
    tmp_path: Path,
) -> None:
    second_yaml = INTEGRATION_YAML.replace(
        "slug: toolkit-core-mcp", "slug: toolkit-extra-mcp"
    )
    # With root tools.json -> refused fail-closed.
    fake_with_tools = FakeEnv(
        files={
            "definitions/integrations/a.yaml": INTEGRATION_YAML,
            "definitions/integrations/b.yaml": second_yaml,
            "tools.json": _tools_json_bytes(_mcp_tool()),
        }
    )
    with pytest.raises(ReleaseCheckError, match="multiple integrations"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l1.json",
            runner=fake_with_tools,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c1",
        )
    assert fake_with_tools.docker_calls() == []

    # Without root tools.json -> succeeds and runs crane/verify/pull once for shared image.
    fake = FakeEnv(
        files={
            "definitions/integrations/a.yaml": INTEGRATION_YAML,
            "definitions/integrations/b.yaml": second_yaml,
        }
    )
    out = tmp_path / "l2.json"
    result = check_release(
        REPO,
        RELEASE,
        out,
        runner=fake,
        discover_fn=_fake_discover(),
        now_fn=lambda: NOW,
        cache_root=tmp_path / "c2",
    )
    assert len(result.lock.integrations) == 2
    assert sum(1 for cmd, _ in fake.calls if cmd[0] == "crane") == 1
    assert sum(1 for cmd, _ in fake.calls if cmd[:2] == ["docker", "pull"]) == 1


@pytest.mark.parametrize(
    ("os_name", "arch_name"),
    [
        pytest.param("linux", "arm64", id="wrong-arch"),
        pytest.param("windows", "amd64", id="wrong-os"),
    ],
)
def test_image_inspect_refuses_wrong_os_or_architecture(
    tmp_path: Path, os_name: str, arch_name: str
) -> None:
    fake = FakeEnv(inspect_os=os_name, inspect_arch=arch_name)
    with pytest.raises(ReleaseCheckError, match=f"{os_name}/{arch_name}"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )


def test_tmpfs_uid_gid_auto_fallback_to_mode_1777(tmp_path: Path) -> None:
    fake = FakeEnv()
    seen_tmpfs: list[str] = []

    def discover_fallback(launch: Any, _timeout: float) -> list[dict[str, Any]]:
        with launch() as (argv, _env):
            idx = argv.index("--tmpfs")
            mount = argv[idx + 1]
            seen_tmpfs.append(mount)
            if "uid=65532" in mount:
                raise DiscoveryError("the server ended without an answer")
        return [_mcp_tool()]

    out = tmp_path / "lock.json"
    result = check_release(
        REPO,
        RELEASE,
        out,
        runner=fake,
        discover_fn=discover_fallback,
        now_fn=lambda: NOW,
        cache_root=tmp_path / "c",
    )
    assert len(seen_tmpfs) == 2
    assert "uid=65532,gid=65532" in seen_tmpfs[0]
    assert "mode=1777" in seen_tmpfs[1]
    assert len(result.lock.integrations[0].tools) == 1


def test_verify_publisher_bad_status_and_invalid_json_refused(tmp_path: Path) -> None:
    fake_bad_json = FakeEnv(verify_code=0, verify_raw_stdout="{not-json")
    with pytest.raises(ReleaseCheckError, match="invalid JSON"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l1.json",
            runner=fake_bad_json,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c1",
        )
    assert fake_bad_json.docker_calls() == []

    fake_bad_status = FakeEnv(
        verify_code=0,
        verify_payload={"image": f"{IMAGE_REPO}@{DIGEST}", "status": "exception"},
    )
    with pytest.raises(ReleaseCheckError, match="expected status 'verified'"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "l2.json",
            runner=fake_bad_status,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c2",
        )
    assert fake_bad_status.docker_calls() == []


def test_conformance_beside_later_higher_ahead_annotated_and_symlink_guards(
    tmp_path: Path,
) -> None:
    t_v1 = _mcp_tool(version="1.0.0")
    t_v1_changed = _mcp_tool(version="1.0.0", description="Different description.")
    t_v2 = _mcp_tool(version="2.0.0")
    t_v2["inputSchema"]["required"] = ["path", "extra"]
    t_v2["inputSchema"]["properties"]["extra"] = {"type": "string"}
    commit_beside = "d" * 40
    commit_later_low = "e" * 40
    commit_ahead_high = "f" * 40
    ann_sha = "9" * 40

    # 1. Beside (diverged) with different schema/description at same version -> refused.
    fake_beside = FakeEnv(
        release="v0.2.0",
        files={
            "definitions/integrations/core.yaml": INTEGRATION_YAML,
            "tools.json": _tools_json_bytes(t_v1_changed),
        },
        matching_refs=[
            {
                "ref": "refs/tags/v0.1.0-alpha",
                "object": {"type": "commit", "sha": commit_beside},
            },
            {"ref": "refs/tags/v0.1.5", "object": {"type": "tag", "sha": ann_sha}},
            {"ref": "refs/tags/v0.2.0", "object": {"type": "commit", "sha": COMMIT}},
            # Higher-version ahead tag is ignored.
            {
                "ref": "refs/tags/v0.3.0",
                "object": {"type": "commit", "sha": commit_ahead_high},
            },
        ],
        annotated_tags={ann_sha: {"object": {"type": "commit", "sha": commit_beside}}},
        other_commits_compare={
            commit_beside: "diverged",
            commit_ahead_high: "ahead",
        },
        other_commits_tools={
            commit_beside: _tools_json_bytes(t_v1),
            commit_ahead_high: _tools_json_bytes(t_v2),
        },
    )
    with pytest.raises(ReleaseCheckError, match="v0.1.5"):
        check_release(
            REPO,
            "v0.2.0",
            tmp_path / "l1.json",
            runner=fake_beside,
            discover_fn=_fake_discover([t_v1_changed]),
            cache_root=tmp_path / "c1",
        )
    # Annotated tag in matching-refs was peeled via git/tags/{sha}, NOT git/ref/tags/v0.1.5.
    assert not any(
        cmd == ["gh", "api", f"repos/{REPO}/git/ref/tags/v0.1.5"]
        for cmd, _ in fake_beside.calls
    )
    # Higher-version ahead tag v0.3.0 was ignored (its tree was never fetched).
    assert not any(
        cmd == ["gh", "api", f"repos/{REPO}/git/trees/{commit_ahead_high}"]
        for cmd, _ in fake_beside.calls
    )

    # 1b. Standalone passing case with only a higher-version ahead tag v0.3.0.
    fake_ahead_only = FakeEnv(
        release="v0.2.0",
        files={
            "definitions/integrations/core.yaml": INTEGRATION_YAML,
            "tools.json": _tools_json_bytes(t_v1),
        },
        matching_refs=[
            {"ref": "refs/tags/v0.2.0", "object": {"type": "commit", "sha": COMMIT}},
            {
                "ref": "refs/tags/v0.3.0",
                "object": {"type": "commit", "sha": commit_ahead_high},
            },
        ],
        other_commits_compare={commit_ahead_high: "ahead"},
        other_commits_tools={commit_ahead_high: _tools_json_bytes(t_v2)},
    )
    out_ahead = tmp_path / "l_ahead.json"
    check_release(
        REPO,
        "v0.2.0",
        out_ahead,
        runner=fake_ahead_only,
        discover_fn=_fake_discover([t_v1]),
        now_fn=lambda: NOW,
        cache_root=tmp_path / "c_ahead",
    )
    assert out_ahead.is_file()
    assert not any(
        cmd == ["gh", "api", f"repos/{REPO}/git/trees/{commit_ahead_high}"]
        for cmd, _ in fake_ahead_only.calls
    )

    # 2. Later (ahead with version <= own_version) is checked.
    fake_later = FakeEnv(
        release="v0.2.0",
        files={
            "definitions/integrations/core.yaml": INTEGRATION_YAML,
            "tools.json": _tools_json_bytes(t_v2),
        },
        matching_refs=[
            {
                "ref": "refs/tags/v0.1.9",
                "object": {"type": "commit", "sha": commit_later_low},
            },
            {"ref": "refs/tags/v0.2.0", "object": {"type": "commit", "sha": COMMIT}},
        ],
        other_commits_compare={commit_later_low: "ahead"},
        other_commits_tools={commit_later_low: _tools_json_bytes(t_v1)},
    )
    with pytest.raises(ReleaseCheckError, match="v0.1.9"):
        check_release(
            REPO,
            "v0.2.0",
            tmp_path / "l2.json",
            runner=fake_later,
            discover_fn=_fake_discover([t_v2]),
            cache_root=tmp_path / "c2",
        )

    # 3. Historical release with symlink tools.json is refused (not silently skipped).
    fake_sym = FakeEnv(
        release="v0.2.0",
        matching_refs=[
            {
                "ref": "refs/tags/v0.1.0",
                "object": {"type": "commit", "sha": OTHER_COMMIT},
            },
            {"ref": "refs/tags/v0.2.0", "object": {"type": "commit", "sha": COMMIT}},
        ],
        other_commits_compare={OTHER_COMMIT: "behind"},
        other_trees_raw={
            OTHER_COMMIT: {
                "tree": [
                    {
                        "path": "tools.json",
                        "mode": "120000",
                        "type": "blob",
                        "sha": _blob_sha(1),
                    }
                ]
            }
        },
    )
    with pytest.raises(ReleaseCheckError, match="regular file"):
        check_release(
            REPO,
            "v0.2.0",
            tmp_path / "l3.json",
            runner=fake_sym,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c3",
        )

    # 4. Historical release with truncated tree is refused.
    fake_trunc = FakeEnv(
        release="v0.2.0",
        matching_refs=[
            {
                "ref": "refs/tags/v0.1.0",
                "object": {"type": "commit", "sha": OTHER_COMMIT},
            },
        ],
        other_commits_compare={OTHER_COMMIT: "behind"},
        other_trees_raw={OTHER_COMMIT: {"truncated": True, "tree": []}},
    )
    with pytest.raises(ReleaseCheckError, match="truncated"):
        check_release(
            REPO,
            "v0.2.0",
            tmp_path / "l4.json",
            runner=fake_trunc,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c4",
        )


def test_conformance_caps_before_peeling_annotated_tags(tmp_path: Path) -> None:
    refs = [
        {"ref": f"refs/tags/v0.{i}.0", "object": {"type": "tag", "sha": f"{i:040x}"}}
        for i in range(MAX_CONFORMANCE_RELEASES + 1)
    ]
    fake = FakeEnv(matching_refs=refs)
    with pytest.raises(ReleaseCheckError, match=str(MAX_CONFORMANCE_RELEASES)):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "lock.json",
            runner=fake,
            discover_fn=_fake_discover(),
            cache_root=tmp_path / "c",
        )
    # No git/tags/* call should have run before the cap triggered.
    assert not any(cmd[0] == "gh" and "/git/tags/" in cmd[2] for cmd, _ in fake.calls)


def test_cli_error_escaping_oserror_run_tool_and_stop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeEnv(compare_status="ahead")
    out = tmp_path / "lock.json"
    code = main(
        [REPO, RELEASE, "--out", str(out)],
        runner=fake,
        discover_fn=_fake_discover(),
        cache_root=tmp_path / "c",
    )
    assert code == 1
    stdout, stderr = capsys.readouterr()
    assert stdout == ""
    assert stderr.startswith("toolkit_import: ")
    assert "not on default branch" in stderr

    # OSError in main() returns 1 with escaped stderr instead of traceback.
    def _boom(*_args: object, **_kwargs: object) -> Any:
        raise OSError("disk full ##[error]evil\nline")

    monkeypatch.setattr(toolkit_import, "check_release", _boom)
    assert main([REPO, RELEASE, "--out", str(out)]) == 1
    _, err2 = capsys.readouterr()
    assert "##[" not in err2
    assert "\\x0a" in err2

    # run_tool timeout -> 124, overflow -> 125, OSError -> 127.
    res_to = run_tool([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.1)
    assert res_to.returncode == 124
    res_ov = run_tool(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 2048)"],
        max_output_bytes=128,
    )
    assert res_ov.returncode == 125
    res_os = run_tool(["/nonexistent-binary-toolkit-import-test"])
    assert res_os.returncode == 127

    # _stop ignores further signals and raises SystemExit(128 + sig).
    ignored: list[int] = []

    def _record_signal(sig: int, handler: object) -> None:
        if handler == signal.SIG_IGN:
            ignored.append(sig)

    monkeypatch.setattr(signal, "signal", _record_signal)
    with pytest.raises(SystemExit) as exc:
        _stop(signal.SIGTERM, None)
    assert exc.value.code == 128 + signal.SIGTERM
    assert set(ignored) == {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        pytest.param(
            {"platform_dirty": True},
            "uncommitted changes",
            id="dirty-checkout",
        ),
        pytest.param(
            {"platform_git_error": True},
            "cannot determine platform commit",
            id="git-rev-parse-error",
        ),
        pytest.param(
            {"platform_commit": "not-a-commit-sha"},
            "unexpected platform commit",
            id="malformed-sha",
        ),
        pytest.param(
            {"platform_status_error": True},
            "cannot check platform checkout cleanliness",
            id="git-status-error",
        ),
    ],
)
def test_platform_commit_refuses_dirty_or_unknown_checkout(
    tmp_path: Path, kwargs: dict[str, Any], match: str
) -> None:
    fake = FakeEnv(**kwargs)
    out = tmp_path / "lock.json"
    with pytest.raises(ReleaseCheckError, match=match):
        check_release(
            REPO,
            RELEASE,
            out,
            runner=fake,
            discover_fn=_fake_discover(),
            now_fn=lambda: NOW,
            cache_root=tmp_path / "cache",
        )
    assert not out.exists()
    assert not any(cmd[0] in ("gh", "crane", "docker") for cmd, _ in fake.calls)


def test_resolve_platform_commit_against_real_git_repo(tmp_path: Path) -> None:
    isolated_env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
    }

    def _git_runner(
        argv: Sequence[str], env: Mapping[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        merged = dict(env) if env else {}
        merged.update(isolated_env)
        return subprocess.run(
            list(argv),
            env=merged,
            capture_output=True,
            text=True,
            check=False,
        )

    non_git = tmp_path / "plain"
    non_git.mkdir()
    with pytest.raises(ReleaseCheckError, match="cannot determine platform commit"):
        toolkit_import._resolve_platform_commit(_git_runner, repo_root=non_git)

    repo = tmp_path / "repo"
    repo.mkdir()
    assert _git_runner(["git", "-C", str(repo), "init", "-q"]).returncode == 0
    tracked = repo / "file.txt"
    tracked.write_text("v1\n", encoding="utf-8")
    assert _git_runner(["git", "-C", str(repo), "add", "file.txt"]).returncode == 0
    assert (
        _git_runner(
            ["git", "-C", str(repo), "commit", "--no-gpg-sign", "-q", "-m", "init"]
        ).returncode
        == 0
    )
    expected = _git_runner(["git", "-C", str(repo), "rev-parse", "HEAD"]).stdout.strip()
    assert (
        toolkit_import._resolve_platform_commit(_git_runner, repo_root=repo) == expected
    )

    # Modified tracked file is refused.
    tracked.write_text("v2\n", encoding="utf-8")
    with pytest.raises(ReleaseCheckError, match="uncommitted changes"):
        toolkit_import._resolve_platform_commit(_git_runner, repo_root=repo)
    tracked.write_text("v1\n", encoding="utf-8")
    assert (
        toolkit_import._resolve_platform_commit(_git_runner, repo_root=repo) == expected
    )

    # Subdirectory of a git repo is refused.
    sub = repo / "sub"
    sub.mkdir()
    with pytest.raises(ReleaseCheckError, match="not a git checkout root"):
        toolkit_import._resolve_platform_commit(_git_runner, repo_root=sub)

    # Untracked file is refused (even if user config disables untracked files).
    (repo / "stray.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ReleaseCheckError, match="uncommitted changes"):
        toolkit_import._resolve_platform_commit(_git_runner, repo_root=repo)

    # Truncated rev-parse output (not 2 lines) is refused.
    def _one_line_runner(
        argv: Sequence[str], env: Mapping[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(list(argv), 0, f"{repo}\n", "")

    with pytest.raises(ReleaseCheckError, match="not a git checkout root"):
        toolkit_import._resolve_platform_commit(_one_line_runner, repo_root=repo)


def test_mixed_case_signer_workflow_prefix_normalized_to_canonical_repository(
    tmp_path: Path,
) -> None:
    mixed_repo = "Agent-Director/Toolkit-Core"
    mixed_workflow = f"{mixed_repo}/.github/workflows/CI.yml"
    fake = FakeEnv(
        repository=mixed_repo,
        full_name=mixed_repo,
        verify_payload={
            "image": f"{IMAGE_REPO}@{DIGEST}",
            "status": "verified",
            "publisher": mixed_repo,
            "source_ref": f"refs/tags/{RELEASE}",
            "signer_workflow": mixed_workflow,
            "source_commit": COMMIT,
        },
    )
    out = tmp_path / "lock.json"
    result = check_release(
        mixed_repo,
        RELEASE,
        out,
        runner=fake,
        discover_fn=_fake_discover(),
        now_fn=lambda: NOW,
        cache_root=tmp_path / "cache",
    )
    assert result.lock.source.repository == "agent-director/toolkit-core"
    assert (
        result.lock.integrations[0].publisher.signer_workflow
        == "agent-director/toolkit-core/.github/workflows/CI.yml"
    )

    # Non-ASCII Kelvin sign (\u212a -> k), uppercase .GITHUB/WORKFLOWS/, or invalid
    # workflow filename raises ReleaseCheckError (never raw ValidationError).
    for bad_workflow in (
        "agent-director/tool\u212ait-core/.github/workflows/ci.yml",
        f"{mixed_repo}/.GITHUB/WORKFLOWS/ci.yml",
        f"{REPO}/.github/workflows/sub/ci.yml",
    ):
        bad_fake = FakeEnv(
            repository=REPO,
            verify_payload={
                "image": f"{IMAGE_REPO}@{DIGEST}",
                "status": "verified",
                "publisher": REPO,
                "source_ref": f"refs/tags/{RELEASE}",
                "signer_workflow": bad_workflow,
                "source_commit": COMMIT,
            },
        )
        with pytest.raises(ReleaseCheckError, match="signer_workflow"):
            check_release(
                REPO,
                RELEASE,
                tmp_path / "bad.json",
                runner=bad_fake,
                discover_fn=_fake_discover(),
                now_fn=lambda: NOW,
                cache_root=tmp_path / "cache_bad",
            )
        assert bad_fake.docker_calls() == []

    # Non-ASCII Kelvin sign in attested publisher is also refused.
    bad_pub_fake = FakeEnv(
        repository=REPO,
        verify_payload={
            "image": f"{IMAGE_REPO}@{DIGEST}",
            "status": "verified",
            "publisher": "agent-director/tool\u212ait-core",
            "source_ref": f"refs/tags/{RELEASE}",
            "signer_workflow": WORKFLOW,
            "source_commit": COMMIT,
        },
    )
    with pytest.raises(ReleaseCheckError, match="attested publisher"):
        check_release(
            REPO,
            RELEASE,
            tmp_path / "bad_pub.json",
            runner=bad_pub_fake,
            discover_fn=_fake_discover(),
            now_fn=lambda: NOW,
            cache_root=tmp_path / "cache_bad_pub",
        )
    assert bad_pub_fake.docker_calls() == []

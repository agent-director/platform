"""Unit tests for tools/scripts/toolkit_import.py and toolkit-publishers.yaml."""

import base64
import hashlib
import json
import stat
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from contracts.discover import DiscoveryError, list_tools
from contracts.tools import (
    DiscoveredTool,
    ToolkitLock,
    format_tool_list,
    parse_json,
)
from scripts.image_inventory import Verified, parse_publishers
from scripts.toolkit_import import (
    DEFAULT_PUBLISHERS,
    MAX_CONFORMANCE_RELEASES,
    MAX_DEFINITION_FILE_BYTES,
    MAX_DEFINITION_FILES,
    ReleaseCheckError,
    check_release,
    docker_client_env,
    docker_run_argv,
    escape_text,
    main,
    make_container_launch,
)

REPO = "agent-director/toolkit-core"
RELEASE = "v0.1.0"
COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
TAG_OBJ_SHA = "c" * 40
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
    return base64.b64encode(raw).decode("ascii")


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
        inspect_volumes: dict[str, Any] | None = None,
        matching_refs: Sequence[dict[str, Any]] = (),
        other_commits_compare: Mapping[str, str] | None = None,
        other_commits_tools: Mapping[str, bytes] | None = None,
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
        self.inspect_volumes = inspect_volumes
        self.matching_refs = list(matching_refs)
        self.other_commits_compare = dict(other_commits_compare or {})
        self.other_commits_tools = dict(other_commits_tools or {})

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
            return subprocess.CompletedProcess(
                cmd, self.verify_code, json.dumps(self.verify_payload) + "\n", ""
            )
        if cmd[0] == "docker":
            if cmd[1] == "pull":
                return subprocess.CompletedProcess(cmd, 0, "Pulled\n", "")
            if cmd[1] == "image" and cmd[2] == "inspect":
                payload = [{"Config": {"Volumes": self.inspect_volumes}}]
                return subprocess.CompletedProcess(cmd, 0, json.dumps(payload), "")
            if cmd[1] == "rm":
                return subprocess.CompletedProcess(cmd, 0, "", "")
        raise AssertionError(f"unexpected command: {cmd}")

    def _gh(self, endpoint: str) -> subprocess.CompletedProcess[str]:
        prefix = f"repos/{self.repository}"
        if endpoint == prefix:
            return self._ok({"default_branch": "main", "full_name": self.repository})
        if endpoint == f"{prefix}/git/ref/tags/{self.release}":
            if self.annotated:
                return self._ok({"object": {"type": "tag", "sha": TAG_OBJ_SHA}})
            return self._ok({"object": {"type": "commit", "sha": self.commit}})
        if endpoint == f"{prefix}/git/tags/{TAG_OBJ_SHA}":
            return self._ok({"object": {"type": "commit", "sha": self.commit}})
        if endpoint == f"{prefix}/compare/main...{self.commit}":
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
            return self._ok({"tree": self.other_trees.get(sha, [])})
        if endpoint.startswith(f"{prefix}/git/blobs/"):
            sha = endpoint.removeprefix(f"{prefix}/git/blobs/")
            data = self.blobs[sha]
            return self._ok({"encoding": "base64", "content": _b64(data)})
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
    assert len(lock.integrations) == 1
    assert lock.integrations[0].image.digest == DIGEST
    assert result.left_out == {"toolkit-core-mcp": {"read_file": ["icons"]}}
    # Scratch directory was cleaned up.
    assert list(cache.iterdir()) == []
    # Verify TRIVY_IMAGE_FLAGS was passed to verify-publisher.
    vp_calls = [
        (c, e) for c, e in fake.calls if len(c) >= 3 and c[2] == "verify-publisher"
    ]
    assert len(vp_calls) == 1
    assert vp_calls[0][1] is not None
    assert vp_calls[0][1]["TRIVY_IMAGE_FLAGS"] == "--platform=linux/amd64"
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

    # With --approve-image DIGEST it succeeds.
    result = check_release(
        REPO,
        RELEASE,
        out,
        approved_images=[DIGEST],
        runner=fake,
        discover_fn=_fake_discover(),
        cache_root=tmp_path / "c2",
    )
    assert result.lock.integrations[0].publisher.status.value == "exception"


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


def test_container_cleanup_runs_between_attempts_and_on_every_discovery_error() -> None:
    removed: list[str] = []

    def runner(
        argv: Sequence[str], _env: Mapping[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        assert list(argv[:4]) == ["docker", "rm", "-f", "-v"]
        removed.append(argv[4])
        return subprocess.CompletedProcess(argv, 0, "", "")

    # Wrap make_container_launch so the yielded command exits immediately without
    # answering: list_tools makes two attempts (modern then older handshake) and
    # must remove the first container before starting the second, then remove the
    # second on DiscoveryError.
    base_launch = make_container_launch(f"{IMAGE_REPO}@{DIGEST}", ["/bin/true"], runner)
    seen_names: list[str] = []
    events: list[str] = []

    def recording_runner(
        argv: Sequence[str], env: Mapping[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        events.append(f"rm:{argv[4]}")
        return runner(argv, env)

    base_launch = make_container_launch(
        f"{IMAGE_REPO}@{DIGEST}", ["/bin/true"], recording_runner
    )

    from contextlib import contextmanager

    @contextmanager
    def wrapped_launch() -> Any:
        with base_launch() as (argv, env):
            name = argv[argv.index("--name") + 1]
            seen_names.append(name)
            events.append(f"start:{name}")
            yield [sys.executable, "-c", "import sys; sys.exit(0)"], env

    with pytest.raises(DiscoveryError):
        list_tools(wrapped_launch, timeout=5.0)

    assert len(seen_names) == 2
    assert seen_names[0] != seen_names[1]
    assert events == [
        f"start:{seen_names[0]}",
        f"rm:{seen_names[0]}",
        f"start:{seen_names[1]}",
        f"rm:{seen_names[1]}",
    ]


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
    assert "sha256: " in stdout

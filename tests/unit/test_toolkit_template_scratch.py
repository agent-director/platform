"""The toolkit images keep their own files in /tmp, never in the task's /workspace.

The workspace is a shared volume that may be mounted read-only. The root filesystem is
read-only too, so whatever runs the images has to mount a writable /tmp.
"""

import re
from pathlib import Path

import pytest
import yaml

TOOLKIT = Path(__file__).absolute().parents[2] / "tools/toolkit-template"
KIND_MANIFEST = TOOLKIT / "template/deploy/kind/worker.yaml.jinja"
SCRATCH = {"HOME": "/tmp", "TMPDIR": "/tmp"}


@pytest.mark.parametrize("image", ["mcp", "nexus"])
def test_image_keeps_its_own_files_in_tmp(image: str) -> None:
    text = (TOOLKIT / f"template/images/{image}/Dockerfile").read_text()
    settings = re.findall(r"^(?:ENV)?\s+(HOME|TMPDIR)=(\S+)", text, re.MULTILINE)
    assert sorted(settings) == sorted(SCRATCH.items())


def test_kind_worker_mounts_a_bounded_writable_tmp() -> None:
    text = re.sub(r"\{\{[^}]*\}\}", "x", KIND_MANIFEST.read_text())
    [pod] = [
        document["spec"]["template"]["spec"]
        for document in yaml.safe_load_all(text)
        if document["kind"] == "Deployment"
    ]
    [worker] = pod["containers"]
    env = {entry["name"]: entry["value"] for entry in worker["env"]}
    assert {name: env.get(name) for name in SCRATCH} == SCRATCH

    [mount] = [m for m in worker["volumeMounts"] if m["mountPath"] == "/tmp"]
    assert not mount.get("readOnly", False)
    [volume] = [v for v in pod["volumes"] if v["name"] == mount["name"]]
    assert volume["emptyDir"]["sizeLimit"]
    # The kubelet makes an emptyDir writable for the worker's group.
    assert pod["securityContext"]["fsGroup"] == pod["securityContext"]["runAsGroup"]


def test_e2e_runs_the_images_with_a_bounded_writable_tmp() -> None:
    text = (TOOLKIT / "scripts/e2e.sh").read_text()
    [command] = re.findall(r"^\s*DOCKER_RUN=\((.*)\)$", text, re.MULTILINE)
    assert "--read-only " in command
    [tmpfs] = re.findall(r'--tmpfs "([^"]+)"', command)
    path, _, options = tmpfs.partition(":")
    assert path == "/tmp"
    assert {"uid=65532", "gid=65532"} <= set(options.split(","))
    assert re.search(r"(^|,)size=\d+m(,|$)", options)

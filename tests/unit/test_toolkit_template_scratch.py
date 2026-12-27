"""The toolkit images keep their own files in /tmp, never in the task's /workspace.

The workspace is a shared volume that may be mounted read-only. The root filesystem is
read-only too, so whatever runs the images has to mount a writable /tmp.
"""

import re
import shlex

import pytest

from tests.unit.test_toolkit_template import TEMPLATE, kind_manifest

SCRATCH = {"HOME": "/tmp", "TMPDIR": "/tmp"}


@pytest.mark.parametrize("image", ["mcp", "nexus"])
def test_image_keeps_its_own_files_in_tmp(image: str) -> None:
    text = (TEMPLATE / f"images/{image}/Dockerfile").read_text()
    # Only the last stage reaches the image, and there the last ENV of a name wins.
    # Docker accepts an instruction in either case.
    runtime = re.split(r"^FROM\s", text, flags=re.MULTILINE | re.IGNORECASE)[-1]
    env: dict[str, str] = {}
    joined = runtime.replace("\\\n", " ")
    for arguments in re.findall(r"^ENV\s+(.+)$", joined, re.MULTILINE | re.IGNORECASE):
        words = shlex.split(arguments)
        if "=" in words[0]:
            env.update(dict(word.split("=", 1) for word in words))
        else:
            env[words[0]] = " ".join(words[1:])
    assert {name: env.get(name) for name in SCRATCH} == SCRATCH


def test_kind_worker_mounts_a_bounded_writable_tmp() -> None:
    [pod] = [
        document["spec"]["template"]["spec"]
        for name, document in kind_manifest().items()
        if name.startswith("Deployment/")
    ]
    [worker] = pod["containers"]
    env = {entry["name"]: entry["value"] for entry in worker["env"]}
    assert {name: env.get(name) for name in SCRATCH} == SCRATCH

    [mount] = [m for m in worker["volumeMounts"] if m["mountPath"] == "/tmp"]
    assert not mount.get("readOnly", False)
    [volume] = [v for v in pod["volumes"] if v["name"] == mount["name"]]
    assert volume["emptyDir"]["sizeLimit"]


def test_e2e_runs_the_images_with_a_bounded_writable_tmp() -> None:
    text = (TEMPLATE.parent / "scripts/e2e.sh").read_text()
    [command] = re.findall(r"^\s*DOCKER_RUN=\((.*)\)$", text, re.MULTILINE)
    assert "--read-only " in command
    [tmpfs] = re.findall(r'--tmpfs "([^"]+)"', command)
    path, _, options = tmpfs.partition(":")
    assert path == "/tmp"
    assert {"uid=65532", "gid=65532"} <= set(options.split(","))
    assert re.search(r"(^|,)size=\d+m(,|$)", options)

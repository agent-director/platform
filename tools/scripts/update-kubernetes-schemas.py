#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Update the validation schemas of the built-in Kubernetes kinds in .schemas/.

The Kubernetes version is that of KIND_NODE_IMAGE in deploy.sh. Lint reads only the files in
.schemas/, so a kind that the charts start to use must be added to KINDS first.
"""

import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# A commit of yannh/kubernetes-json-schema that has the schemas of the Kubernetes version.
REVISION = "d1c4696e4196b30341bd6831f1eaead0585ce936"
KINDS = {
    "v1": (
        "ConfigMap",
        "Namespace",
        "PersistentVolumeClaim",
        # In no chart; the unit tests lint Pods.
        "Pod",
        "Secret",
        "Service",
        "ServiceAccount",
    ),
    "admissionregistration.k8s.io/v1": (
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
    ),
    "apps/v1": ("Deployment",),
    "batch/v1": ("Job",),
    "networking.k8s.io/v1": ("NetworkPolicy",),
    "rbac.authorization.k8s.io/v1": (
        "ClusterRole",
        "ClusterRoleBinding",
        "Role",
        "RoleBinding",
    ),
}
KIND_NODE_VERSION = re.compile(
    r'^KIND_NODE_IMAGE="kindest/node:(v\d+\.\d+\.\d+)@sha256:', re.MULTILINE
)


def read_url(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def kubernetes_version(root: Path) -> str:
    deploy_script = root / "tools/scripts/deploy.sh"
    match = KIND_NODE_VERSION.search(deploy_script.read_text())
    if match is None:
        raise ValueError(f"Missing exact KIND_NODE_IMAGE version in {deploy_script}")
    return match.group(1)


def sources(root: Path) -> dict[Path, str]:
    """`schema file -> URL`, with the file names that kubeconform looks up in .schemas/."""
    base = (
        f"https://raw.githubusercontent.com/yannh/kubernetes-json-schema/{REVISION}/"
        f"{kubernetes_version(root)}-standalone-strict"
    )
    result: dict[Path, str] = {}
    for api_version, kinds in KINDS.items():
        group, _, version = api_version.rpartition("/")
        suffix = f"{group.split('.')[0]}-{version}" if group else version
        for kind in kinds:
            # For the core group, kubeconform uses the version as the group.
            path = root / ".schemas" / (group or version)
            result[path / f"{kind.lower()}_{version}.json"] = (
                f"{base}/{kind.lower()}-{suffix}.json"
            )
    return result


def update(root: Path) -> list[Path]:
    outputs: dict[Path, str] = {}
    for path, url in sources(root).items():
        schema = json.loads(read_url(url))
        if not isinstance(schema, dict) or "properties" not in schema:
            raise ValueError(f"Not an object schema: {url}")
        outputs[path] = json.dumps({"$comment": f"Source: {url}"} | schema, indent=2)
    for path, content in outputs.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content + "\n")
    return sorted(outputs)


if __name__ == "__main__":
    for updated in update(ROOT):
        print(updated.relative_to(ROOT))

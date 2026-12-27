"""A second release of the image policy chart, for a scratch namespace.

The policy that guards the platform is never changed by a test. The names of the policy and its
binding come from the release name, so a second release covers only the namespace it is given.
"""

import json
import secrets
import subprocess
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scripts import image_policy
from tests.integration.conftest import ClusterContract, run_tool

# No image has these digests, and no container with them ever starts.
CURRENT = f"ghcr.io/agent-director/example@sha256:{'1' * 64}"
PREVIOUS = f"ghcr.io/agent-director/example@sha256:{'2' * 64}"

Result = subprocess.CompletedProcess[str]
Values = Mapping[str, Any]


def runner(argv: Sequence[str], *, stdin: str | None, timeout: float) -> Result:
    return run_tool(*argv, check=False, stdin=stdin or "", timeout=timeout)


def cluster_of(contract: ClusterContract) -> image_policy.Cluster:
    return image_policy.Cluster(contract.context, contract.kubeconfig, runner)


@dataclass(frozen=True)
class ScratchRelease:
    """The release and the namespace that it covers. Both have the same name."""

    contract: ClusterContract
    name: str
    directory: Path
    chart: Path = image_policy.CHART

    @property
    def cluster(self) -> image_policy.Cluster:
        return cluster_of(self.contract)

    @property
    def objects(self) -> str:
        """The name of the policy and of its binding."""
        return image_policy.policy_name(self.name)

    def options(self, values: Values) -> list[str]:
        file = self.directory / "values.json"
        file.write_text(
            json.dumps(
                {"namespaces": [self.name], "firstPartyImages": [CURRENT], **values}
            ),
            encoding="utf-8",
        )
        return ["--namespace", self.name, "--values", str(file)]

    def upgrade(self, values: Values, *, check: bool = True) -> Result:
        result = run_tool(
            *("helm", "upgrade", "--install", self.name, str(self.chart)),
            *self.options(values),
            *("--kube-context", self.contract.context),
            *("--kubeconfig", self.contract.kubeconfig),
            check=False,
        )
        assert not check or result.returncode == 0, result.stderr
        return result

    def wait(self, values: Values) -> image_policy.Policy:
        """Return the live policy once the API server acts on exactly the one of ``values``."""
        render = self.directory / "policy.yaml"
        render.write_text(
            run_tool(
                *("helm", "template", self.name, str(self.chart)),
                *self.options(values),
            ).stdout,
            encoding="utf-8",
        )
        proof = image_policy.wait_active(
            self.cluster,
            self.name,
            every=True,
            expect=render,
            allow_report=values.get("enforcement", {}).get("mode") == "report",
        )
        return proof.seen.policy

    def install(self, values: Values) -> image_policy.Policy:
        self.upgrade(values)
        return self.wait(values)

    def patch(self, kind: str, change: Mapping[str, Any]) -> None:
        """Change the policy or the binding by hand, as somebody with kubectl would."""
        self.contract.kubectl(
            *("patch", kind, self.objects, "--type=merge", "--patch"),
            json.dumps(change),
        )

    def remove_policy(self) -> None:
        """Delete the policy and the binding by hand, and leave the release as it is."""
        self.contract.kubectl(
            "delete",
            "validatingadmissionpolicybinding,validatingadmissionpolicy",
            self.objects,
        )


@contextmanager
def scratch_release(
    contract: ClusterContract, directory: Path
) -> Generator[ScratchRelease]:
    """A namespace that the platform's own policy does not cover, and a release for it.

    The name is random, because the policy belongs to the cluster and an interrupted run can leave
    one behind. Uninstall the release by hand then, before you delete its namespace.
    """
    name = f"image-policy-test-{secrets.token_hex(3)}"
    labels = {"app.kubernetes.io/managed-by": "integration-tests"}
    namespace = {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": name, "labels": labels},
    }
    # The probes must pass a quota that asks every pod for requests and limits.
    quota = {
        "apiVersion": "v1",
        "kind": "ResourceQuota",
        "metadata": {"name": "small", "namespace": name},
        "spec": {
            "hard": {
                f"{kind}.{resource}": amount
                for kind in ("requests", "limits")
                for resource, amount in (("cpu", "2"), ("memory", "2Gi"))
            }
        },
    }
    contract.kubectl("create", "--filename", "-", stdin=json.dumps(namespace))
    try:
        contract.kubectl("create", "--filename", "-", stdin=json.dumps(quota))
        # The API server refuses every pod until the cluster has filled these in.
        for ready in (
            ("--for=create", "serviceaccount/default"),
            ("--for=jsonpath={.status.hard}", "resourcequota/small"),
        ):
            contract.kubectl("wait", *ready, "--namespace", name, "--timeout=60s")
        yield ScratchRelease(contract, name, directory)
    finally:
        try:
            run_tool(
                *("helm", "uninstall", name, "--namespace", name),
                *("--kube-context", contract.context),
                *("--kubeconfig", contract.kubeconfig),
                check=False,
            )
            # The namespace does not hold these, and an uninstall can fail.
            contract.kubectl(
                "delete",
                "validatingadmissionpolicybinding,validatingadmissionpolicy",
                *(image_policy.policy_name(name), "--ignore-not-found"),
                check=False,
            )
        finally:
            contract.kubectl(
                *("delete", "namespace", name, "--ignore-not-found", "--wait=false"),
                check=False,
            )

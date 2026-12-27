"""The API server drops an image from a list, which the deploy of a fresh cluster never does."""

import json
import secrets
import subprocess
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

from scripts import image_policy
from tests.integration.conftest import (
    ClusterContract,
    IntegrationEnvironment,
    run_tool,
)

# No image has these digests, and no pod with them is ever created.
CURRENT = f"ghcr.io/agent-director/example@sha256:{'1' * 64}"
PREVIOUS = f"ghcr.io/agent-director/example@sha256:{'2' * 64}"


def runner(
    argv: Sequence[str], *, stdin: str | None, timeout: float
) -> subprocess.CompletedProcess[str]:
    return run_tool(*argv, check=False, stdin=stdin or "", timeout=timeout)


def cluster_of(contract: ClusterContract) -> image_policy.Cluster:
    return image_policy.Cluster(contract.context, contract.kubeconfig, runner)


@pytest.fixture
def scratch_namespace(integration_env: IntegrationEnvironment) -> Iterator[str]:
    """A namespace that the platform's own policy does not cover.

    The release has the same name: the policy belongs to the cluster, so one that an interrupted
    run left behind must not be in the way.
    """
    contract = integration_env.contract
    name = f"image-policy-trim-{secrets.token_hex(3)}"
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
                for resource, amount in (("cpu", "1"), ("memory", "1Gi"))
            }
        },
    }
    contract.kubectl("create", "--filename", "-", stdin=json.dumps(namespace))
    try:
        contract.kubectl("create", "--filename", "-", stdin=json.dumps(quota))
        yield name
    finally:
        try:
            run_tool(
                *("helm", "uninstall", name, "--namespace", name),
                *("--kube-context", contract.context),
                *("--kubeconfig", contract.kubeconfig),
                check=False,
            )
        finally:
            contract.kubectl(
                *("delete", "namespace", name, "--ignore-not-found", "--wait=false"),
                check=False,
            )


def install(
    contract: ClusterContract, namespace: str, directory: Path, previous: list[str]
) -> image_policy.Policy:
    """Install a policy for ``namespace`` and return it once the API server enforces it."""
    values = directory / "values.json"
    values.write_text(
        json.dumps(
            {
                "namespaces": [namespace],
                "firstPartyImages": [CURRENT],
                "previousImages": previous,
            }
        )
    )
    options = ("--namespace", namespace, "--values", str(values))
    chart = str(image_policy.CHART)
    render = directory / "policy.yaml"
    render.write_text(
        run_tool("helm", "template", namespace, chart, *options).stdout,
        encoding="utf-8",
    )
    run_tool(
        *("helm", "upgrade", "--install", namespace, chart, *options),
        *("--kube-context", contract.context, "--kubeconfig", contract.kubeconfig),
    )
    proof = image_policy.wait_active(
        cluster_of(contract), namespace, every=True, expect=render
    )
    return proof.seen.policy


def test_an_image_is_admitted_until_an_upgrade_drops_it_from_the_list(
    integration_env: IntegrationEnvironment, scratch_namespace: str, tmp_path: Path
) -> None:
    contract = integration_env.contract
    cluster = cluster_of(contract)

    wide = install(contract, scratch_namespace, tmp_path, [PREVIOUS])
    assert {CURRENT, PREVIOUS} <= set(wide.approved)
    assert image_policy.live_list(cluster, scratch_namespace) == sorted(wide.approved)
    image_policy.check_approved(cluster, wide, scratch_namespace, PREVIOUS)

    final = install(contract, scratch_namespace, tmp_path, [])
    assert set(wide.approved) - set(final.approved) == {PREVIOUS}
    assert image_policy.live_list(cluster, scratch_namespace) == sorted(final.approved)
    refused = image_policy.probe(cluster, scratch_namespace, PREVIOUS)
    assert refused.returncode != 0
    assert image_policy.refusal_text(
        final.name, final.revision, PREVIOUS
    ) in image_policy.squeeze(refused.stderr)


def test_the_images_in_use_are_read_from_pods_and_their_owners(
    integration_env: IntegrationEnvironment,
) -> None:
    """The last step of an upgrade depends on this read, and a fresh cluster never needs it."""
    contract = integration_env.contract
    cluster = cluster_of(contract)
    approved = image_policy.live_list(cluster, "image-policy")
    users = image_policy.image_users(cluster, contract.namespace, approved)
    assert {"Pod", "Deployment", "StatefulSet"} <= {user.split()[0] for user in users}

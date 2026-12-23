"""Identity and access through the deployed Tailscale ingress, with real nodes of the mock tailnet.

A dead ingress looks like one that denies access, so every denial is checked next to a request
that succeeds.
"""

import json
import time
from contextlib import ExitStack
from dataclasses import dataclass

import httpx
import pytest

from scripts.mock_tailnet import (
    BYPASS_POLICY,
    CLIENT,
    IDENTITIES,
    INGRESS_APP,
    NAMESPACE,
    SERVER,
    delete_node,
    ingress_values,
    list_nodes,
    node_online,
)
from tests.integration import tailnet_client
from tests.integration.conftest import (
    IntegrationEnvironment,
    Resource,
    required_value,
)
from tests.integration.tailnet_client import UNREACHABLE, IngressClient, Tailnet
from tests.integration.test_smoke import ATTACK_TEXT

# A test that is run alone also waits for the ingress, like the first one below.
pytestmark = pytest.mark.timeout(300)

ingress_client = tailnet_client.ingress_client
tailnet_ready = tailnet_client.tailnet_ready

ADMIN = IDENTITIES["admin"].login
MEMBER = IDENTITIES["member"].login
LOGIN_HEADER = "Tailscale-User-Login"
FORGED = {LOGIN_HEADER: ADMIN}
WORKFLOW: dict[str, object] = {"name": "identity", "args": {}}
STATE_PATH = "/api/workflows/x/state"
NOT_ADMIN = {"detail": "Admin privileges required"}

# The listener of the client pod that skips the ingress.
BYPASS_PORT = 9005
POLICY_TIMEOUT = 60.0
# A policy applies to new connections only. This listener opens one for each request, so a short
# pause between attempts is enough.
POLICY_INTERVAL = 1.0

# A stopped ingress logs its ephemeral node out by itself.
NODE_LOGOUT_TIMEOUT = 20.0
POD_START_TIMEOUT = 60.0


def submitted_by(response: httpx.Response) -> str:
    """The user that the API took a workflow request from."""
    assert response.status_code == 200, response.text
    return response.json()["user"]


def ingress_deployment(integration_env: IntegrationEnvironment) -> Resource:
    (deployment,) = [
        resource
        for resource in integration_env.platform_manifest
        if resource["kind"] == "Deployment"
        and resource["spec"]["selector"]["matchLabels"].get("app") == INGRESS_APP
    ]
    return deployment


# First in this file: on a cluster that is kept, a deploy of a rebuilt image with the same tag leaves
# the old ingress pod running. The tests below must judge the new image.
# It also waits for the ingress, which can take 170 s including the diagnosis.
@pytest.mark.timeout(420)
def test_ingress_rejoins_after_a_restart(
    integration_env: IntegrationEnvironment, tailnet_ready: Tailnet
) -> None:
    contract = integration_env.contract
    ingress = ingress_deployment(integration_env)["metadata"]["name"]
    tailnet_ready.joined.clear()
    target = (f"deployment/{ingress}", "--namespace", contract.namespace)
    contract.kubectl("rollout", "restart", *target)
    # From here on only the new pod exists, so an answer cannot come from the old one.
    contract.kubectl("rollout", "status", *target, "--timeout=120s")
    response = tailnet_ready.wait_answer("admin", timeout=60)
    assert response.status_code == 200, response.text


def test_tailnet_login_reaches_the_api(ingress_client: IngressClient) -> None:
    response = ingress_client("admin").post("/api/workflows", json=WORKFLOW)
    assert submitted_by(response) == ADMIN


def test_forged_identity_is_replaced(ingress_client: IngressClient) -> None:
    """The bypass test shows that the client pod passes a forged header on."""
    forms = {
        "exact": [(LOGIN_HEADER, ADMIN)],
        "lower case": [(LOGIN_HEADER.lower(), ADMIN)],
        "twice": [(LOGIN_HEADER, ADMIN), (LOGIN_HEADER, ADMIN)],
    }
    member = ingress_client("member")
    users = {
        form: submitted_by(member.post("/api/workflows", json=WORKFLOW, headers=forged))
        for form, forged in forms.items()
    }
    assert users == dict.fromkeys(forms, MEMBER)


def test_authorization_follows_the_real_login(ingress_client: IngressClient) -> None:
    allowed = ingress_client("admin").get("/api/config")
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["model_list"]
    member = ingress_client("member")
    for headers in (None, FORGED):
        denied = member.get("/api/config", headers=headers)
        assert denied.status_code == 403
        assert denied.json() == NOT_ADMIN


def test_tagged_device_is_rejected_by_the_ingress(
    ingress_client: IngressClient,
) -> None:
    denied = ingress_client("tagged").get(STATE_PATH)
    assert denied.status_code == 401
    # The API also answers 401 to a request without a login, but with a JSON detail.
    assert "detail" not in denied.text
    allowed = ingress_client("admin").get(STATE_PATH)
    assert allowed.status_code == 200
    assert allowed.json() == {"id": "x", "state": "running"}


def test_user_without_network_grant_cannot_connect(
    ingress_client: IngressClient, tailnet_ready: Tailnet
) -> None:
    denied = ingress_client("outsider").get(STATE_PATH)
    assert denied.status_code == 502
    assert ingress_client("admin").get(STATE_PATH).status_code == 200
    assert node_online(tailnet_ready.cluster, "outsider")


def bypass_policy(integration_env: IntegrationEnvironment) -> Resource:
    """Lets the client pod, and nothing else, reach this release's API directly."""
    (service,) = [
        resource
        for resource in integration_env.platform_manifest
        if resource["kind"] == "Service"
        and resource["spec"].get("selector", {}).get("app") == "unified-api"
    ]
    client_pod = {
        "namespaceSelector": {
            "matchLabels": {"kubernetes.io/metadata.name": NAMESPACE}
        },
        "podSelector": {"matchLabels": {"app": CLIENT}},
    }
    port = int(required_value(integration_env.lifecycle, "apiPort"))
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": BYPASS_POLICY,
            "namespace": integration_env.contract.namespace,
            "labels": {"app": BYPASS_POLICY},
        },
        "spec": {
            "podSelector": {"matchLabels": service["spec"]["selector"]},
            "policyTypes": ["Ingress"],
            "ingress": [
                {"from": [client_pod], "ports": [{"protocol": "TCP", "port": port}]}
            ],
        },
    }


def test_api_is_unreachable_around_the_ingress(
    integration_env: IntegrationEnvironment, tailnet_ready: Tailnet
) -> None:
    """The API trusts the login header, so only its NetworkPolicy keeps a forged one out."""
    cluster = tailnet_ready.cluster
    policy = bypass_policy(integration_env)

    def remove_policy() -> None:
        cluster.delete(
            "networkpolicy", BYPASS_POLICY, integration_env.contract.namespace
        )

    with tailnet_ready.open(BYPASS_PORT) as client:

        def wait_status(expected: frozenset[int]) -> httpx.Response:
            """Repeat the forged request until a change of the policies has taken effect."""
            deadline = time.monotonic() + POLICY_TIMEOUT
            while True:
                response = client.post("/api/workflows", json=WORKFLOW, headers=FORGED)
                if response.status_code in expected:
                    return response
                assert time.monotonic() < deadline, (
                    f"Port {BYPASS_PORT} still answers {response.status_code}, "
                    f"expected {sorted(expected)}"
                )
                time.sleep(POLICY_INTERVAL)

        remove_policy()
        try:
            wait_status(UNREACHABLE)
            # The same request succeeds once the client pod is admitted: the address is right,
            # the forged header leaves the pod, and the shipped policy is what blocked it.
            cluster.apply(policy)
            assert submitted_by(wait_status(frozenset({200}))) == ADMIN
        finally:
            remove_policy()
        wait_status(UNREACHABLE)


def test_frontend_is_served_through_the_ingress(ingress_client: IngressClient) -> None:
    response = ingress_client("admin").get("/")
    assert response.status_code == 200
    assert "Workflows" in response.text


def test_waf_filters_requests_from_the_tailnet(ingress_client: IngressClient) -> None:
    admin = ingress_client("admin")
    harmless = {"name": "identity", "args": {"text": "hello"}}
    attack = {"name": "identity", "args": {"text": ATTACK_TEXT}}
    assert submitted_by(admin.post("/api/workflows", json=harmless)) == ADMIN
    blocked = admin.post("/api/workflows", json=attack)
    assert blocked.status_code == 403
    # The API's own 403 carries a JSON detail.
    assert "detail" not in blocked.text


@dataclass(frozen=True)
class IngressLifecycle:
    """Stops, resets and restores the ingress and the control server of its tailnet."""

    environment: IntegrationEnvironment
    tailnet: Tailnet
    ingress: Resource
    claim: Resource

    @property
    def namespace(self) -> str:
        return self.environment.contract.namespace

    @property
    def selector(self) -> str:
        labels = self.ingress["spec"]["selector"]["matchLabels"]
        return ",".join(f"{key}={value}" for key, value in labels.items())

    def pods(self) -> list[Resource]:
        return self.tailnet.cluster.find("pod", self.namespace, self.selector)

    def scale(self, name: str, namespace: str, selector: str, replicas: int) -> None:
        contract = self.environment.contract
        target = (f"deployment/{name}", "--namespace", namespace)
        contract.kubectl("scale", *target, f"--replicas={replicas}")
        if replicas == 0:
            # The rollout counts as finished while the pod is still stopping.
            contract.kubectl(
                "wait",
                "pod",
                "--namespace",
                namespace,
                f"--selector={selector}",
                "--for=delete",
                "--timeout=90s",
            )

    def scale_ingress(self, replicas: int) -> None:
        name = self.ingress["metadata"]["name"]
        self.scale(name, self.namespace, self.selector, replicas)

    def scale_headscale(self, replicas: int) -> None:
        self.scale(SERVER, NAMESPACE, f"app={SERVER}", replicas)

    def forget_node(self) -> None:
        """Wait until the stopped ingress has left the tailnet, and remove its entry if it stays."""
        cluster = self.tailnet.cluster
        name = ingress_values()["hostname"]
        deadline = time.monotonic() + NODE_LOGOUT_TIMEOUT
        while nodes := list_nodes(cluster, name):
            if time.monotonic() > deadline:
                for node in nodes:
                    delete_node(cluster, node["id"])
                return
            time.sleep(2)

    def delete_claim(self) -> None:
        name = self.claim["metadata"]["name"]
        self.tailnet.cluster.delete("persistentvolumeclaim", name, self.namespace)

    def apply_claim(self) -> None:
        # Under Helm's name, so that its next upgrade does not conflict with another owner.
        self.tailnet.cluster.run(
            "apply",
            "--server-side",
            "--field-manager=helm",
            "-f",
            "-",
            stdin=json.dumps(self.claim),
        )

    def wait_running_pod(self) -> str:
        """The name of the only ingress pod, once its container runs."""
        deadline = time.monotonic() + POD_START_TIMEOUT
        while True:
            pods = self.pods()
            if len(pods) == 1 and "running" in container_status(pods[0])["state"]:
                return pods[0]["metadata"]["name"]
            assert time.monotonic() < deadline, "The ingress pod did not start"
            time.sleep(1)

    def becomes(self, pod: str, condition: str, seconds: int) -> bool:
        """Watch the pod until it reaches ``condition``, for ``seconds`` at most."""
        result = self.environment.contract.kubectl(
            "wait",
            f"pod/{pod}",
            "--namespace",
            self.namespace,
            f"--for=condition={condition}",
            f"--timeout={seconds}s",
            check=False,
        )
        # Any other error would otherwise read as "never happened".
        reached = result.returncode == 0
        assert reached or "timed out waiting" in result.stderr, result.stderr
        return reached

    def assert_same_run(self, pod: str) -> None:
        """No other pod, and no restart of its container."""
        assert [
            (item["metadata"]["name"], container_status(item)["restartCount"])
            for item in self.pods()
        ] == [(pod, 0)]

    def wait_ready(self) -> None:
        self.environment.contract.kubectl(
            "rollout",
            "status",
            f"deployment/{self.ingress['metadata']['name']}",
            "--namespace",
            self.namespace,
            "--timeout=170s",
        )


def container_status(pod: Resource) -> Resource:
    """The status of the pod's only container, or an empty state before it has one."""
    statuses = pod["status"].get("containerStatuses") or [{"state": {}}]
    (status,) = statuses
    return status


def ingress_claim(environment: IntegrationEnvironment) -> Resource:
    """The volume claim of the ingress exactly as Helm applies it.

    The live claim also has fields that the cluster filled in. Applied under Helm's name, they
    would become Helm's, and its next upgrade would fail when it tries to remove them.
    """
    (claim,) = [
        resource
        for resource in environment.platform_manifest
        if resource["kind"] == "PersistentVolumeClaim"
        and resource["metadata"].get("labels", {}).get("app") == INGRESS_APP
    ]
    contract = environment.contract
    metadata = claim["metadata"]
    # Helm adds this to every object, and its manifest does not show it.
    owner = {
        "namespace": contract.namespace,
        "labels": {**metadata["labels"], "app.kubernetes.io/managed-by": "Helm"},
        "annotations": {
            **metadata.get("annotations", {}),
            "meta.helm.sh/release-name": contract.release,
            "meta.helm.sh/release-namespace": contract.namespace,
        },
    }
    return {**claim, "metadata": {**metadata, **owner}}


@pytest.mark.timeout(600)
def test_ingress_is_ready_only_after_it_joined_its_tailnet(
    integration_env: IntegrationEnvironment, tailnet_ready: Tailnet
) -> None:
    lifecycle = IngressLifecycle(
        integration_env,
        tailnet_ready,
        ingress_deployment(integration_env),
        ingress_claim(integration_env),
    )
    tailnet_ready.joined.clear()
    # Callbacks run in reverse order, each one even if an earlier one failed.
    with ExitStack() as restore:
        restore.callback(lifecycle.wait_ready)
        restore.callback(lifecycle.scale_ingress, 1)
        restore.callback(lifecycle.apply_claim)
        restore.callback(lifecycle.scale_headscale, 1)

        lifecycle.scale_ingress(0)
        lifecycle.forget_node()
        lifecycle.scale_headscale(0)
        # A node with saved state may start without the control server.
        lifecycle.delete_claim()
        lifecycle.apply_claim()
        lifecycle.scale_ingress(1)
        pod = lifecycle.wait_running_pod()
        assert not lifecycle.becomes(pod, "Ready", 60)
        lifecycle.assert_same_run(pod)

        lifecycle.scale_headscale(1)
        if not lifecycle.becomes(pod, "Ready", 120):
            tailnet_ready.fail("The ingress was not Ready 120 s after Headscale")
        lifecycle.assert_same_run(pod)
        response = tailnet_ready.wait_answer("admin", timeout=60)
        assert response.status_code == 200, response.text

        lifecycle.scale_headscale(0)
        assert not lifecycle.becomes(pod, "Ready=false", 60)
        lifecycle.assert_same_run(pod)

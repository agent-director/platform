"""Identity and access through the deployed Tailscale ingress, with real nodes of the mock tailnet.

A dead ingress looks like one that denies access, so every denial is checked next to a request
that succeeds.
"""

import time

import httpx
import pytest

from scripts.mock_tailnet import (
    BYPASS_POLICY,
    CLIENT,
    IDENTITIES,
    NAMESPACE,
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

# The first test also waits for the ingress, which can take 170 s including the diagnosis.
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


def submitted_by(response: httpx.Response) -> str:
    """The user that the API took a workflow request from."""
    assert response.status_code == 200, response.text
    return response.json()["user"]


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


def test_ingress_rejoins_after_a_restart(
    integration_env: IntegrationEnvironment, tailnet_ready: Tailnet
) -> None:
    contract = integration_env.contract
    (ingress,) = [
        resource["metadata"]["name"]
        for resource in integration_env.platform_manifest
        if resource["kind"] == "Deployment"
        and resource["spec"]["selector"]["matchLabels"].get("app") == "caddy-tailscale"
    ]
    tailnet_ready.joined.clear()
    target = (f"deployment/{ingress}", "--namespace", contract.namespace)
    contract.kubectl("rollout", "restart", *target)
    # From here on only the new pod exists, so an answer cannot come from the old one.
    contract.kubectl("rollout", "status", *target, "--timeout=120s")
    response = tailnet_ready.wait_answer("admin", timeout=60)
    assert response.status_code == 200, response.text

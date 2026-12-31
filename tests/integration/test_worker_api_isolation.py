"""Network isolation between workers and unified-api, and ingress identity header handling.

Every refusal is paired with a positive control so a dead service or broken DNS cannot pass.
"""

import json
import urllib.parse

import httpx
import pytest

from scripts.mock_tailnet import IDENTITIES
from tests.integration import tailnet_client
from tests.integration.conftest import (
    IntegrationEnvironment,
    Resource,
    required_value,
)
from tests.integration.tailnet_client import IngressClient

pytestmark = pytest.mark.timeout(300)

ingress_client = tailnet_client.ingress_client
tailnet_ready = tailnet_client.tailnet_ready

ADMIN = IDENTITIES["admin"].login
MEMBER = IDENTITIES["member"].login
LOGIN_HEADER = "Tailscale-User-Login"
FORGED = {LOGIN_HEADER: ADMIN}
WORKFLOW: dict[str, object] = {"name": "isolation-check", "args": {}}
NOT_ADMIN = {"detail": "Admin privileges required", "code": "forbidden"}


def _ready_pod(integration_env: IntegrationEnvironment, selector_key: str) -> Resource:
    contract = integration_env.contract
    selector = required_value(integration_env.lifecycle, selector_key)
    pods = json.loads(
        contract.kubectl(
            "get",
            "pods",
            "--namespace",
            contract.namespace,
            f"--selector={selector}",
            "-o",
            "json",
        ).stdout
    )["items"]
    for pod in pods:
        conditions = pod.get("status", {}).get("conditions", [])
        if any(
            cond.get("type") == "Ready" and cond.get("status") == "True"
            for cond in conditions
        ):
            return pod
    raise AssertionError(f"No Ready pod matched selector {selector!r}")


def test_worker_pod_cannot_reach_unified_api_directly(
    integration_env: IntegrationEnvironment,
) -> None:
    """A worker pod has no UNIFIED_API_URL and cannot open a TCP connection to unified-api."""
    contract = integration_env.contract
    namespace = contract.namespace
    api_service = required_value(integration_env.lifecycle, "apiService")
    api_port = int(required_value(integration_env.lifecycle, "apiPort"))
    api_host = f"{api_service}.{namespace}.svc.cluster.local"

    worker_pod = _ready_pod(integration_env, "workersSelector")
    worker_container = worker_pod["spec"]["containers"][0]
    worker_env = {
        item["name"]: item.get("value") for item in worker_container.get("env", [])
    }
    assert "UNIFIED_API_URL" not in worker_env

    # Positive control 1: unified-api itself is live on this exact Service and port.
    with integration_env.forward_manager.scoped_forward(
        namespace, api_service, str(api_port)
    ) as local_port:
        health = httpx.get(
            f"http://127.0.0.1:{local_port}/health", timeout=10.0, trust_env=False
        )
        assert health.status_code == 200, health.text

    # Positive control 2 + NetworkPolicy probe from inside the worker pod:
    # DNS resolves unified-api and the worker can reach Temporal, but TCP to unified-api fails.
    temporal_url = worker_env.get("TEMPORAL_URL")
    assert temporal_url, "Expected TEMPORAL_URL on worker container"
    parsed_temporal = urllib.parse.urlsplit(f"tcp://{temporal_url}")
    assert parsed_temporal.hostname and parsed_temporal.port

    probe_script = (
        "import json, socket\n"
        f"api_host, api_port = {api_host!r}, {api_port!r}\n"
        f"temporal_host, temporal_port = {parsed_temporal.hostname!r}, {parsed_temporal.port!r}\n"
        "resolved = [info[4][0] for info in socket.getaddrinfo(api_host, api_port, type=socket.SOCK_STREAM)]\n"
        "api_connected, api_error = False, None\n"
        "try:\n"
        "    with socket.create_connection((api_host, api_port), timeout=3):\n"
        "        api_connected = True\n"
        "except OSError as exc:\n"
        "    api_error = type(exc).__name__\n"
        "temporal_connected = False\n"
        "with socket.create_connection((temporal_host, temporal_port), timeout=5):\n"
        "    temporal_connected = True\n"
        "print(json.dumps({'resolved': resolved, 'api_connected': api_connected, "
        "'api_error': api_error, 'temporal_connected': temporal_connected}))\n"
    )
    result = contract.kubectl(
        "exec",
        worker_pod["metadata"]["name"],
        "--namespace",
        namespace,
        "--container",
        worker_container["name"],
        "--",
        "python",
        "-c",
        probe_script,
    )
    probe = json.loads(result.stdout.strip())
    assert probe["resolved"], f"DNS failed to resolve {api_host}"
    assert probe["temporal_connected"] is True
    assert probe["api_connected"] is False, (
        f"Worker pod connected directly to {api_host}:{api_port}"
    )
    assert probe["api_error"] is not None


def test_forged_identity_header_through_caddy_is_overwritten(
    ingress_client: IngressClient,
) -> None:
    """Caddy overwrites forged Tailscale-User-Login headers before forwarding to unified-api."""
    admin = ingress_client("admin")
    admin_workflow = admin.post("/api/workflows", json=WORKFLOW)
    assert admin_workflow.status_code == 200, admin_workflow.text
    assert admin_workflow.json()["user"] == ADMIN

    admin_config = admin.get("/api/config")
    assert admin_config.status_code == 200, admin_config.text

    member = ingress_client("member")
    forged_variants = (
        [(LOGIN_HEADER, ADMIN)],
        [(LOGIN_HEADER.lower(), ADMIN)],
        [(LOGIN_HEADER, ADMIN), (LOGIN_HEADER, ADMIN)],
    )
    for headers in forged_variants:
        response = member.post("/api/workflows", json=WORKFLOW, headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["user"] == MEMBER

    denied = member.get("/api/config", headers=FORGED)
    assert denied.status_code == 403, denied.text
    assert denied.json() == NOT_ADMIN


def test_deployed_unified_api_does_not_run_in_dev_env(
    integration_env: IntegrationEnvironment,
) -> None:
    """The deployed unified-api pod never runs with ENV=dev."""
    pod = _ready_pod(integration_env, "unifiedApiSelector")
    containers = [
        *pod["spec"].get("initContainers", []),
        *pod["spec"]["containers"],
    ]
    for container in containers:
        env = {item["name"]: item.get("value") for item in container.get("env", [])}
        assert "ENV" not in env, container["name"]
        assert not container.get("envFrom"), container["name"]

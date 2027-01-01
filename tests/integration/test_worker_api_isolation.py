"""Network isolation between the workers and unified-api."""

import json
import re

import httpx
import pytest

from tests.integration.conftest import IntegrationEnvironment, required_value
from tests.integration.test_task_tracker import ISOLATION_SCRIPT, deployment

pytestmark = pytest.mark.timeout(300)


def test_workers_cannot_connect_to_the_api(
    integration_env: IntegrationEnvironment,
) -> None:
    """A worker reaches Temporal but cannot connect to the API."""
    contract = integration_env.contract
    namespace = contract.namespace
    lifecycle = integration_env.lifecycle
    api_service = required_value(lifecycle, "apiService")
    api_port = required_value(lifecycle, "apiPort")
    temporal_service = required_value(lifecycle, "temporalService")
    worker = deployment(integration_env, "workers")

    output = contract.kubectl(
        "exec",
        f"deployment/{worker['metadata']['name']}",
        "--namespace",
        namespace,
        "--container",
        worker["spec"]["template"]["spec"]["containers"][0]["name"],
        "--",
        "python",
        "-c",
        ISOLATION_SCRIPT,
        f"{temporal_service}.{namespace}.svc.cluster.local",
        required_value(lifecycle, "temporalPort"),
        f"{api_service}.{namespace}.svc.cluster.local",
        api_port,
    ).stdout
    match = re.search(r"^RESULT (\{.*\})$", output, re.MULTILINE)
    assert match is not None, output
    assert json.loads(match.group(1)) == {
        "resolved": [True, True],
        "allowed": "connected",
        "blocked": "timeout",
        "allowed_again": "connected",
    }

    # The API is running, so the timeout did not come from a stopped server.
    # test_ingress_identity.py covers the path through its Service.
    with integration_env.forward_manager.scoped_forward(
        namespace, api_service, api_port
    ) as local_port:
        health = httpx.get(
            f"http://127.0.0.1:{local_port}/health", timeout=10.0, trust_env=False
        )
    assert health.status_code == 200, health.text

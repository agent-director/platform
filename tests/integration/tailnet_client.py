"""Fixtures that send requests to the platform's ingress as the users of the mock tailnet.

A test module takes them over by assignment (``ingress_client = tailnet_client.ingress_client``).
Importing them by name would make every test parameter shadow an import.
"""

import subprocess
import time
from collections.abc import Callable, Generator, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from typing import NoReturn

import httpx
import pytest

from scripts.mock_tailnet import (
    CLIENT,
    CLIENT_HEADERS,
    FORWARD_TIMEOUT,
    IDENTITIES,
    NAMESPACE,
    PROBE_PATH,
    Cluster,
    connect,
    ingress_values,
    node_online,
)
from tests.integration.conftest import (
    ClusterContract,
    IntegrationEnvironment,
    run_tool,
)

IngressClient = Callable[[str], httpx.Client]

# A client node registers on its first request, which takes about 15 s.
REQUEST_TIMEOUT = 20.0
JOIN_TIMEOUT = 60.0
# How the client pod's Caddy answers when it cannot reach its upstream.
UNREACHABLE = frozenset({502, 504})
# Identities without a grant in policy.hujson: the ingress never answers them.
WITHOUT_ACCESS = frozenset({"outsider"})


def run_mock_tailnet(
    contract: ClusterContract, command: str, *arguments: str
) -> subprocess.CompletedProcess[str]:
    return run_tool(
        "uv",
        "run",
        "--locked",
        "--no-sync",
        "python",
        "tools/scripts/mock_tailnet.py",
        command,
        "--context",
        contract.context,
        *arguments,
        check=False,
    )


@dataclass(frozen=True)
class Tailnet:
    """The mock tailnet of the cluster under test."""

    environment: IntegrationEnvironment
    cluster: Cluster
    # Identities whose requests are known to reach the ingress. Clear it before a change that
    # interrupts them, such as a restart of the ingress.
    joined: set[str] = field(default_factory=set)

    @contextmanager
    def open(
        self, port: int, forward_timeout: float = FORWARD_TIMEOUT
    ) -> Generator[httpx.Client]:
        """A client for one listener of the client pod, over a forward of its own."""
        manager = self.environment.forward_manager
        local_port = manager.start(
            NAMESPACE, f"deployment/{CLIENT}", str(port), forward_timeout
        )
        forward = manager.forwards[-1]
        ingress = ingress_values()
        headers = {
            **CLIENT_HEADERS,
            "Origin": f"https://{ingress['hostname']}.{ingress['tailnet']}",
        }
        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{local_port}",
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                trust_env=False,
            ) as client:
                yield client
        finally:
            forward.close()

    def attempt(self, identity: str, deadline: float) -> httpx.Response | str:
        """Send one request as ``identity`` over a new forward; a string says why it failed."""

        def remaining(limit: float) -> float:
            return min(limit, max(0.1, deadline - time.monotonic()))

        try:
            with self.open(
                IDENTITIES[identity].port, remaining(FORWARD_TIMEOUT)
            ) as client:
                return client.get(PROBE_PATH, timeout=remaining(REQUEST_TIMEOUT))
        # The last two are what a forward that does not start raises.
        except (httpx.TransportError, RuntimeError, TimeoutError) as error:
            return f"{type(error).__name__} {error}".rstrip()

    def wait_answer(self, identity: str, timeout: float) -> httpx.Response:
        """Repeat a request as ``identity`` until the ingress answers it, whatever the status."""
        deadline = time.monotonic() + timeout
        last = "no request sent"
        while time.monotonic() < deadline:
            result = self.attempt(identity, deadline)
            if isinstance(result, str):
                last = result
            elif result.status_code in UNREACHABLE:
                last = f"HTTP {result.status_code}"
            else:
                return result
            time.sleep(1)
        self.fail(
            f"The ingress did not answer {identity} within {timeout:.0f} s; last: {last}"
        )

    def wait_online(self, identity: str, timeout: float) -> None:
        """Repeat a request as ``identity``, which registers its node, until that is online."""
        deadline = time.monotonic() + timeout
        last = "no request sent"
        while time.monotonic() < deadline:
            result = self.attempt(identity, deadline)
            if node_online(self.cluster, identity):
                return
            last = result if isinstance(result, str) else f"HTTP {result.status_code}"
            time.sleep(1)
        self.fail(
            f"The node of {identity} was not online within {timeout:.0f} s; last: {last}"
        )

    def join(self, identity: str) -> None:
        """Absorb the start of a node, so that a test's own requests need no retry."""
        if identity in self.joined:
            return
        if identity in WITHOUT_ACCESS:
            self.wait_online(identity, JOIN_TIMEOUT)
        else:
            self.wait_answer(identity, JOIN_TIMEOUT)
        self.joined.add(identity)

    def fail(self, reason: str) -> NoReturn:
        contract = self.environment.contract
        state = run_mock_tailnet(
            contract, "diagnose", "--namespace", contract.namespace
        )
        pytest.fail(f"{reason}\n{state.stdout}{state.stderr}", pytrace=False)


@pytest.fixture(scope="session")
def tailnet_ready(integration_env: IntegrationEnvironment) -> Tailnet:
    """The mock tailnet, once the API has answered the admin through the ingress."""
    contract = integration_env.contract
    probe = run_mock_tailnet(contract, "probe")
    if probe.returncode != 0:
        pytest.fail(
            "The ingress does not answer over the mock tailnet. These tests need a cluster "
            f"deployed with MOCK_TAILNET=true.\n{probe.stdout}{probe.stderr}",
            pytrace=False,
        )
    return Tailnet(integration_env, connect(contract.context), {"admin"})


@pytest.fixture
def ingress_client(tailnet_ready: Tailnet) -> Iterator[IngressClient]:
    """Return an HTTP client whose requests reach the ingress as the named identity."""
    clients: dict[str, httpx.Client] = {}
    with ExitStack() as stack:

        def client_for(identity: str) -> httpx.Client:
            if identity not in clients:
                tailnet_ready.join(identity)
                clients[identity] = stack.enter_context(
                    tailnet_ready.open(IDENTITIES[identity].port)
                )
            return clients[identity]

        yield client_for

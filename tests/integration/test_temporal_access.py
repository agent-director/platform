"""Who can talk to the full Temporal server, checked over real connections to its internal ports."""

import asyncio
import base64
import json
import socket
import ssl
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import timedelta

import pytest
from temporalio.service import ConnectConfig, ServiceClient, TLSConfig

from tests.integration.conftest import (
    IntegrationEnvironment,
    Resource,
    parse_resources,
    required_value,
    run_tool,
    secret_data,
)

SERVER_NAME = "temporal-internode"
CERTIFICATE_KEYS = {"ca.crt", "tls.crt", "tls.key"}
HISTORY = ("history", "7234")
MATCHING = ("matching", "7235")
GRPC_PORTS = [
    pytest.param(*HISTORY, id="history"),
    pytest.param(*MATCHING, id="matching"),
]
# An HTTP/2 client's first bytes. A gRPC server without TLS answers them and keeps the connection open.
HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00" + bytes(4)


@dataclass(frozen=True)
class Certificate:
    """The internal certificate. pytest prints the arguments of a failing test, so the values stay out of the repr."""

    data: dict[str, str] = field(repr=False)


@dataclass(frozen=True)
class Rendered:
    """The objects of a rendered release, Secrets included, so they stay out of the repr too."""

    resources: list[Resource] = field(repr=False)


@dataclass(frozen=True)
class TemporalServers:
    environment: IntegrationEnvironment = field(repr=False)
    name: str

    def headless(self, role: str) -> str:
        return f"{self.name}-{role}-headless"

    def certificate(self) -> Certificate:
        contract = self.environment.contract
        deployment = json.loads(
            contract.kubectl(
                "get",
                "deployment",
                f"{self.name}-history",
                "--namespace",
                contract.namespace,
                "-o",
                "json",
            ).stdout
        )
        (name,) = (
            volume["secret"]["secretName"]
            for volume in deployment["spec"]["template"]["spec"]["volumes"]
            if volume["name"] == "internode-tls"
        )
        return Certificate(secret_data(contract, contract.namespace, name))


@pytest.fixture
def temporal(integration_env: IntegrationEnvironment) -> TemporalServers:
    if integration_env.contract.profile != "full":
        pytest.skip("the kind profile runs Temporal's development server")
    service = required_value(integration_env.lifecycle, "temporalService")
    return TemporalServers(integration_env, service.removesuffix("-frontend"))


@contextmanager
def connected_without_certificate(
    temporal: TemporalServers, role: str, port: str
) -> Generator[ssl.SSLSocket]:
    """In TLS 1.3 the client finishes first, so this proves the server's certificate and name, but no access yet."""
    environment = temporal.environment
    context = ssl.create_default_context(cadata=temporal.certificate().data["ca.crt"])
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2"])
    # Each connection gets its own forward, because a refused one can end it.
    with (
        environment.forward_manager.scoped_forward(
            environment.contract.namespace, temporal.headless(role), port
        ) as local,
        socket.create_connection(("127.0.0.1", local), timeout=10) as raw,
        context.wrap_socket(raw, server_hostname=SERVER_NAME) as connection,
    ):
        yield connection


@pytest.mark.parametrize(("role", "port"), GRPC_PORTS)
def test_internal_grpc_ports_refuse_plaintext(
    temporal: TemporalServers, role: str, port: str
) -> None:
    # A port that nothing listens on would look like a refusal below.
    with connected_without_certificate(temporal, role, port):
        pass
    environment = temporal.environment
    with (
        environment.forward_manager.scoped_forward(
            environment.contract.namespace, temporal.headless(role), port
        ) as local,
        socket.create_connection(("127.0.0.1", local), timeout=10) as connection,
    ):
        connection.sendall(HTTP2_PREFACE)
        reply = b""
        try:
            # A server that accepts the client keeps the connection open, which ends here in a TimeoutError.
            while part := connection.recv(4096):
                reply += part
        except ConnectionResetError:
            pass
    # Nothing, or a TLS alert record (type 21).
    assert reply == b"" or reply[0] == 21


@pytest.mark.parametrize(
    ("role", "port"),
    [
        *GRPC_PORTS,
        pytest.param("frontend", "6933", id="frontend-membership"),
        pytest.param("history", "6934", id="history-membership"),
        pytest.param("matching", "6935", id="matching-membership"),
        pytest.param("worker", "6939", id="worker-membership"),
    ],
)
def test_internal_ports_refuse_a_client_without_a_certificate(
    temporal: TemporalServers, role: str, port: str
) -> None:
    with (
        connected_without_certificate(temporal, role, port) as connection,
        # Only the alert proves the refusal: a membership port also closes a client that it accepted, if that stays silent.
        pytest.raises(ssl.SSLError, match="CERTIFICATE_REQUIRED"),
    ):
        connection.recv(1)


async def is_serving(port: int, service: str, certificate: Certificate) -> bool:
    try:
        client = await ServiceClient.connect(
            ConnectConfig(
                target_host=f"127.0.0.1:{port}",
                tls=TLSConfig(
                    server_root_ca_cert=certificate.data["ca.crt"].encode(),
                    client_cert=certificate.data["tls.crt"].encode(),
                    client_private_key=certificate.data["tls.key"].encode(),
                    domain=SERVER_NAME,
                ),
                connect_timeout=timedelta(seconds=10),
            )
        )
        return await client.check_health(service=service, timeout=timedelta(seconds=10))
    except Exception as error:  # noqa: BLE001 -- the SDK's own frames would print the key
        raise RuntimeError(
            f"Health call to {service} failed: {type(error).__name__}: {error}"
        ) from None


# Longer than the wait below, so that a failure names its reason.
@pytest.mark.timeout(240)
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "port", "service"),
    [
        pytest.param(
            *HISTORY, "temporal.api.workflowservice.v1.HistoryService", id="history"
        ),
        pytest.param(
            *MATCHING, "temporal.api.workflowservice.v1.MatchingService", id="matching"
        ),
    ],
)
async def test_internal_ports_accept_the_internode_certificate(
    temporal: TemporalServers, role: str, port: str, service: str
) -> None:
    environment = temporal.environment
    certificate = temporal.certificate()
    # History reports that it is not serving until some seconds after its start, although its pod is ready.
    deadline = time.monotonic() + 90
    while True:
        with environment.forward_manager.scoped_forward(
            environment.contract.namespace, temporal.headless(role), port
        ) as local:
            try:
                if await is_serving(local, service, certificate):
                    return
                problem = f"{service} is not serving"
            except RuntimeError as error:
                problem = str(error)
        assert time.monotonic() < deadline, problem
        await asyncio.sleep(3)


def rendered_upgrade(
    temporal: TemporalServers, chart_dir: str, *settings: str
) -> Rendered:
    """What an upgrade of the installed release would apply. The dry run changes nothing."""
    contract = temporal.environment.contract
    result = run_tool(
        "helm",
        "upgrade",
        contract.release,
        chart_dir,
        "--namespace",
        contract.namespace,
        "--kube-context",
        contract.context,
        "--kubeconfig",
        contract.kubeconfig,
        "--dry-run=server",
        "--reset-then-reuse-values",
        "--output",
        "json",
        *settings,
    )
    try:
        return Rendered(parse_resources(json.loads(result.stdout)["manifest"]))
    except Exception as error:  # noqa: BLE001 -- a parser's message and frames can quote a Secret
        raise RuntimeError(
            f"Unreadable dry run of helm: {type(error).__name__}"
        ) from None


def rendered_certificate(temporal: TemporalServers, rendered: Rendered) -> Certificate:
    prefix = f"{temporal.name}-internode-tls-"
    (secret,) = (
        resource
        for resource in rendered.resources
        if resource["kind"] == "Secret"
        and resource["metadata"]["name"].startswith(prefix)
    )
    return Certificate(
        {key: base64.b64decode(value).decode() for key, value in secret["data"].items()}
    )


def certificate_checksums(temporal: TemporalServers, rendered: Rendered) -> set[str]:
    deployments = [
        resource
        for resource in rendered.resources
        if resource["kind"] == "Deployment"
        and resource["metadata"]["name"].startswith(f"{temporal.name}-")
        and "checksum/temporal-tls"
        in resource["spec"]["template"]["metadata"].get("annotations", {})
    ]
    assert len(deployments) == 4
    return {
        deployment["spec"]["template"]["metadata"]["annotations"][
            "checksum/temporal-tls"
        ]
        for deployment in deployments
    }


def test_an_upgrade_replaces_the_certificate_only_for_a_new_revision(
    temporal: TemporalServers, chart_dir: str
) -> None:
    contract = temporal.environment.contract
    installed = temporal.certificate()
    live = json.loads(
        contract.kubectl(
            "get", "deployments", "--namespace", contract.namespace, "-o", "json"
        ).stdout
    )["items"]
    (running,) = certificate_checksums(temporal, Rendered(live))

    # Compared as booleans, so that a failure cannot print a key.
    same = rendered_upgrade(temporal, chart_dir)
    kept = rendered_certificate(temporal, same) == installed
    assert kept
    assert certificate_checksums(temporal, same) == {running}

    raised = rendered_upgrade(
        temporal, chart_dir, "--set", "temporal.tls.revision=1000"
    )
    renewed = rendered_certificate(temporal, raised)
    assert set(renewed.data) == CERTIFICATE_KEYS
    unchanged = [
        key
        for key in sorted(CERTIFICATE_KEYS)
        if renewed.data[key] == installed.data[key]
    ]
    assert unchanged == []
    (checksum,) = certificate_checksums(temporal, raised)
    assert checksum != running

import json
import os
import re
import socket
import ssl
import textwrap
import warnings
from datetime import datetime
from pathlib import Path

import httpx
import pytest

from tests.integration.conftest import (
    DatabaseEndpoint,
    IntegrationEnvironment,
    Resource,
    parse_resources,
    required_value,
    run_tool,
    secret_data,
    substrate_service,
)


def test_api_health_via_owned_forward(api_url: str) -> None:
    response = httpx.get(f"{api_url}/health", timeout=5.0)
    assert response.status_code == 200


def test_frontend_serves_page_and_built_assets(
    integration_env: IntegrationEnvironment,
) -> None:
    """Exercise standalone SSR and asset packaging, not merely server startup."""
    contract = integration_env.contract
    services = [
        resource
        for resource in integration_env.platform_manifest
        if resource["kind"] == "Service"
        and resource.get("spec", {}).get("selector", {}).get("app") == "frontend"
    ]
    assert len(services) == 1, "Expected one chart-owned frontend Service"
    service = services[0]
    port = next(
        port["port"] for port in service["spec"]["ports"] if port["name"] == "http"
    )
    with integration_env.forward_manager.scoped_forward(
        contract.namespace, service["metadata"]["name"], str(port)
    ) as local_port:
        url = f"http://127.0.0.1:{local_port}"
        response = httpx.get(url, timeout=10)
        assert response.status_code == 200
        assert "Workflows" in response.text
        assets = re.findall(r'<script[^>]+src="([^"]+)"', response.text)
        assert assets, "Expected built JavaScript assets in frontend HTML"
        for asset in assets:
            assert asset.startswith("/_next/")
            script = httpx.get(f"{url}{asset}", timeout=10)
            assert script.status_code == 200
            assert "javascript" in script.headers["content-type"]


def test_every_rendered_workload_is_ready(
    integration_env: IntegrationEnvironment,
) -> None:
    """Discover all installed platform/provider/substrate workloads; never reduce coverage on errors."""
    contract = integration_env.contract
    for workload in integration_env.workloads:
        contract.kubectl(
            "rollout",
            "status",
            f"{workload.kind.lower()}/{workload.name}",
            "--namespace",
            workload.namespace,
            "--timeout=120s",
        )
        contract.kubectl(
            "wait",
            "--for=condition=Ready",
            "pod",
            "--selector",
            workload.selector,
            "--namespace",
            workload.namespace,
            "--timeout=120s",
        )
    # Spilo is created by the provider rather than appearing in Helm's manifest.
    contract.kubectl(
        "wait",
        "--for=condition=Ready",
        "pod",
        "--selector",
        f"cluster-name={required_value(integration_env.lifecycle, 'databaseResource')}",
        "--namespace",
        contract.namespace,
        "--timeout=120s",
    )


@pytest.mark.parametrize("client_certificate", [False, True])
def test_substrate_grpc_listener_presents_valid_tls(
    integration_env: IntegrationEnvironment, tmp_path: Path, client_certificate: bool
) -> None:
    """Verify server identity and transport with/without the controller's client cert."""
    endpoint = integration_env.substrate
    context = ssl.create_default_context(cafile=str(endpoint.ca_file))
    context.set_alpn_protocols(["h2"])
    if client_certificate:
        contract = integration_env.contract
        _, _, name = substrate_service(integration_env.substrate_manifest)
        bundle = tmp_path / "client-bundle.pem"
        bundle.write_text(
            secret_data(contract, contract.substrate_namespace, name)["bundle.pem"]
        )
        bundle.chmod(0o600)
        context.load_cert_chain(str(bundle))
    with (
        socket.create_connection((endpoint.address, endpoint.port), timeout=5) as raw,
        context.wrap_socket(raw, server_hostname=endpoint.server_name) as connection,
    ):
        assert connection.getpeercert()
        assert connection.selected_alpn_protocol() == "h2"
        # TLS 1.3 can complete client-side before server client-cert verification.
        # A real HTTP/2 SETTINGS response proves the server accepted the transport.
        connection.sendall(
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
            + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        )
        header = b""
        while len(header) < 9:
            part = connection.recv(9 - len(header))
            assert part, "Substrate closed transport before its HTTP/2 SETTINGS"
            header += part
        assert header[3] == 4


def _substrate_deployment(
    integration_env: IntegrationEnvironment, component: str
) -> Resource:
    manifest = getattr(integration_env, "substrate_manifest", None)
    if manifest is None:
        contract = integration_env.contract
        manifest = contract.manifest(
            contract.substrate_release, contract.substrate_namespace
        )
    deployments = [
        resource
        for resource in manifest
        if resource["kind"] == "Deployment"
        and resource["spec"]["selector"]["matchLabels"].get(
            "app.kubernetes.io/component"
        )
        == component
    ]
    assert len(deployments) == 1, f"Expected one {component} Deployment"
    return deployments[0]


def test_substrate_database_password_stays_out_of_flags_and_logs(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    api = _substrate_deployment(integration_env, "ateapi")
    container = next(
        entry
        for entry in api["spec"]["template"]["spec"]["containers"]
        if entry["name"] == "ateapi"
    )
    settings = {entry["name"]: entry for entry in container["env"]}
    assert "$(PGPASSWORD)" not in settings["POSTGRES_URL"]["value"]
    assert "$(PGPASSWORD)" not in " ".join(container["args"])
    reference = settings["PGPASSWORD"]["valueFrom"]["secretKeyRef"]
    password = secret_data(contract, contract.substrate_namespace, reference["name"])[
        reference["key"]
    ]
    logs = contract.kubectl(
        "logs",
        f"deployment/{api['metadata']['name']}",
        "-c",
        "ateapi",
        "--namespace",
        contract.substrate_namespace,
    ).stdout
    if password in logs:
        pytest.fail("Scoped database password is present in substrate logs")
    if "Final flag values" not in logs:
        pytest.fail("Substrate startup flag log is missing")
    if "PostgreSQL migrations ready" not in logs:
        pytest.fail("Substrate database migration readiness log is missing")


def test_substrate_objectstore_sidecar_and_health_listener(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    api = _substrate_deployment(integration_env, "ateapi")
    api_name = str(api["metadata"]["name"])
    match_labels = api["spec"]["selector"]["matchLabels"]
    selector = ",".join(f"{key}={value}" for key, value in sorted(match_labels.items()))
    pods = json.loads(
        contract.kubectl(
            "get",
            "pods",
            "--selector",
            selector,
            "--namespace",
            contract.substrate_namespace,
            "-o",
            "json",
        ).stdout
    )["items"]
    assert pods, "Expected at least one ateapi pod"
    ready_pods = [
        pod
        for pod in pods
        if any(
            condition.get("type") == "Ready" and condition.get("status") == "True"
            for condition in pod.get("status", {}).get("conditions", [])
        )
    ]
    assert ready_pods, "Expected at least one Ready ateapi pod"
    init_statuses = ready_pods[0].get("status", {}).get("initContainerStatuses", [])
    sidecar = next(
        (entry for entry in init_statuses if entry.get("name") == "objectstore-plugin"),
        None,
    )
    assert sidecar is not None, "Expected objectstore-plugin native sidecar status"
    assert sidecar.get("ready") is True
    assert sidecar.get("started") is True
    assert sidecar.get("restartCount") == 0

    with integration_env.forward_manager.scoped_forward(
        contract.substrate_namespace, f"deployment/{api_name}", "9091"
    ) as health_port:
        for path in ("/healthz", "/readyz"):
            response = httpx.get(f"http://127.0.0.1:{health_port}{path}", timeout=5.0)
            assert response.status_code == 200


def test_substrate_crds_serve_v1_and_admission_policy_enforces(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> None:
    contract = integration_env.contract
    crds = json.loads(
        contract.kubectl(
            "get",
            "crd",
            "csidriverconfigs.ate.dev",
            "sandboxconfigs.ate.dev",
            "workerpools.ate.dev",
            "-o",
            "json",
        ).stdout
    )["items"]
    assert len(crds) == 3
    for crd in crds:
        served = [
            version["name"]
            for version in crd["spec"]["versions"]
            if version.get("served")
        ]
        assert "v1" in served
        assert "v1alpha1" not in served

    manifest_path = tmp_path / "invalid-sandboxconfig.yaml"
    manifest_path.write_text(
        textwrap.dedent(
            """\
            apiVersion: ate.dev/v1
            kind: SandboxConfig
            metadata:
              name: invalid-gvisor-smoke
            spec:
              sandboxClass: gvisor
              defaultVersion: v1
              versions:
                - name: v1
                  assets:
                    amd64:
                      other:
                        url: https://example.invalid/a
                        sha256: "0000000000000000000000000000000000000000000000000000000000000000"
            """
        ),
        encoding="utf-8",
    )
    result = contract.kubectl(
        "apply", "--dry-run=server", "-f", str(manifest_path), check=False
    )
    assert result.returncode != 0
    assert "a gvisor SandboxConfig must define a 'gvisor'" in result.stderr


def test_substrate_controller_ready_without_panics_or_restarts(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    controller = _substrate_deployment(integration_env, "atecontroller")
    controller_name = str(controller["metadata"]["name"])
    match_labels = controller["spec"]["selector"]["matchLabels"]
    selector = ",".join(f"{key}={value}" for key, value in sorted(match_labels.items()))
    pods = json.loads(
        contract.kubectl(
            "get",
            "pods",
            "--selector",
            selector,
            "--namespace",
            contract.substrate_namespace,
            "-o",
            "json",
        ).stdout
    )["items"]
    assert len(pods) == 1, "Expected one atecontroller pod"
    pod = pods[0]
    assert any(
        condition.get("type") == "Ready" and condition.get("status") == "True"
        for condition in pod.get("status", {}).get("conditions", [])
    ), "atecontroller pod is not Ready"
    container_statuses = pod.get("status", {}).get("containerStatuses", [])
    controller_status = next(
        (entry for entry in container_statuses if entry.get("name") == "atecontroller"),
        None,
    )
    assert controller_status is not None
    assert controller_status.get("restartCount") == 0

    logs = contract.kubectl(
        "logs",
        f"deployment/{controller_name}",
        "--namespace",
        contract.substrate_namespace,
    ).stdout
    assert "panic:" not in logs.lower()
    assert not re.search(r'(?i)(?:level=fatal|"level"\s*:\s*"fatal"|\bFATAL\b)', logs)


def test_platform_snapshot_bucket_init_job_succeeded(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    jobs = json.loads(
        contract.kubectl(
            "get",
            "job",
            "-l",
            f"app=rustfs-bucket-init,app.kubernetes.io/instance={contract.release}",
            "--namespace",
            contract.namespace,
            "-o",
            "json",
        ).stdout
    )["items"]
    assert jobs, "Expected rustfs-bucket-init Job in platform namespace"
    assert any((job.get("status") or {}).get("succeeded") == 1 for job in jobs)


def test_substrate_ateapi_connection_budget_and_startup_timing(
    integration_env: IntegrationEnvironment, database_endpoint: DatabaseEndpoint
) -> None:
    contract = integration_env.contract
    platform = integration_env.platform_manifest
    pg_resources = [
        resource for resource in platform if resource["kind"] == "postgresql"
    ]
    assert len(pg_resources) == 1
    pg_spec = pg_resources[0]["spec"]
    substrate_user = next(
        user
        for user in pg_spec["users"]
        if user not in {"platform", "langfuse", "temporal"}
    )
    substrate_db = next(
        db_name
        for db_name, owner in pg_spec["databases"].items()
        if owner == substrate_user
    )

    api = _substrate_deployment(integration_env, "ateapi")
    container = next(
        entry
        for entry in api["spec"]["template"]["spec"]["containers"]
        if entry["name"] == "ateapi"
    )
    pool_arg = next(
        (
            arg
            for arg in container["args"]
            if arg.startswith("--postgres-pool-max-conns=")
        ),
        None,
    )
    assert pool_arg is not None, "Expected --postgres-pool-max-conns arg on ateapi"
    pool_max_conns = int(pool_arg.split("=", 1)[1])

    match_labels = api["spec"]["selector"]["matchLabels"]
    selector = ",".join(f"{key}={value}" for key, value in sorted(match_labels.items()))
    pods = json.loads(
        contract.kubectl(
            "get",
            "pods",
            "--selector",
            selector,
            "--namespace",
            contract.substrate_namespace,
            "-o",
            "json",
        ).stdout
    )["items"]
    assert pods
    ready_pods = [
        pod
        for pod in pods
        if any(
            condition.get("type") == "Ready" and condition.get("status") == "True"
            for condition in pod.get("status", {}).get("conditions", [])
        )
    ]
    assert ready_pods, "Expected at least one Ready ateapi pod"

    with database_endpoint.connect() as connection:
        row = connection.execute(
            "SELECT count(*) FROM pg_stat_activity WHERE datname = %s",
            (substrate_db,),
        ).fetchone()
    assert row is not None
    active_conns = int(row[0])
    budget = (pool_max_conns + 6) * len(ready_pods)
    assert 1 <= active_conns <= budget, (
        f"Expected 1..{budget} connections for {substrate_db}, got {active_conns}"
    )
    pod_status = ready_pods[0].get("status", {})
    start_time_raw = pod_status.get("startTime")
    ready_time_raw = next(
        (
            condition.get("lastTransitionTime")
            for condition in pod_status.get("conditions", [])
            if condition.get("type") == "Ready" and condition.get("status") == "True"
        ),
        None,
    )
    assert start_time_raw and ready_time_raw
    ready_seconds = (
        datetime.fromisoformat(ready_time_raw) - datetime.fromisoformat(start_time_raw)
    ).total_seconds()
    print(
        f"ateapi time-to-Ready: {ready_seconds:.2f}s "
        f"(active_conns={active_conns}, budget={budget})"
    )
    if ready_seconds > 60.0:
        warnings.warn(
            f"ateapi time-to-Ready exceeded 60s ({ready_seconds:.2f}s); "
            "consider raising ateapi.resources.limits.cpu in values.yaml",
            stacklevel=1,
        )


def test_rendered_caddy_config_with_built_plugin_image(
    integration_env: IntegrationEnvironment, chart_dir: str, tmp_path: Path
) -> None:
    """Validate with the repository's built plugin image; no stock-image fallback or silent skip."""
    image = os.environ.get("CADDY_IMAGE")
    if not image:
        raise ValueError("CADDY_IMAGE must identify the locally built plugin image")
    contract = integration_env.contract
    rendered = run_tool(
        "helm",
        "template",
        contract.release,
        chart_dir,
        "--namespace",
        contract.namespace,
        "-f",
        str(Path(chart_dir) / "values-kind.yaml"),
        "--set",
        "caddyTailscale.enabled=true",
        "--set",
        "caddyTailscale.tailnet=integration.invalid",
    )
    resources = parse_resources(rendered.stdout)
    configs = [
        resource["data"]["Caddyfile"]
        for resource in resources
        if resource["kind"] == "ConfigMap" and "Caddyfile" in resource.get("data", {})
    ]
    assert len(configs) == 1, "Caddy ConfigMap discovery failed"
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(configs[0], encoding="utf-8")
    caddyfile.chmod(0o644)
    run_tool(
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--env",
        "XDG_CONFIG_HOME=/tmp/config",
        "--env",
        "XDG_DATA_HOME=/tmp/data",
        "--volume",
        f"{caddyfile}:/etc/caddy/Caddyfile:ro",
        "--entrypoint",
        "/usr/bin/caddy",
        image,
        "validate",
        "--config",
        "/etc/caddy/Caddyfile",
        "--adapter",
        "caddyfile",
    )

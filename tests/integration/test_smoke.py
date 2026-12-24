import base64
import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import textwrap
import time
import warnings
from datetime import datetime
from pathlib import Path

import httpx
import pytest
import yaml

from tests.integration.conftest import (
    REPO_ROOT,
    DatabaseEndpoint,
    IntegrationEnvironment,
    Resource,
    parse_resources,
    required_value,
    run_tool,
    secret_data,
    substrate_service,
)
from tests.integration.container_security import run_hardened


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


def _substrate_pods(
    integration_env: IntegrationEnvironment, component: str
) -> tuple[Resource, list[Resource], list[Resource]]:
    contract = integration_env.contract
    deployment = _substrate_deployment(integration_env, component)
    match_labels = deployment["spec"]["selector"]["matchLabels"]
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
    ready_pods = [
        pod
        for pod in pods
        if any(
            condition.get("type") == "Ready" and condition.get("status") == "True"
            for condition in pod.get("status", {}).get("conditions", [])
        )
    ]
    return deployment, pods, ready_pods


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
    api, pods, ready_pods = _substrate_pods(integration_env, "ateapi")
    api_name = str(api["metadata"]["name"])
    assert pods, "Expected at least one ateapi pod"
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

    dummy_sha = "0000000000000000000000000000000000000000000000000000000000000000"
    cases = (
        (
            "invalid-gvisor-smoke",
            f"""\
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
                        sha256: "{dummy_sha}"
            """,
            "a gvisor SandboxConfig must define a 'gvisor'",
        ),
        (
            "invalid-microvm-smoke",
            f"""\
            apiVersion: ate.dev/v1
            kind: SandboxConfig
            metadata:
              name: invalid-microvm-smoke
            spec:
              sandboxClass: microvm
              defaultVersion: v1
              versions:
                - name: v1
                  assets:
                    amd64:
                      cloud-hypervisor:
                        url: https://example.invalid/ch
                        sha256: "{dummy_sha}"
            """,
            "a microvm SandboxConfig must define cloud-hypervisor, virtiofsd, kata-kernel, and kata-image",
        ),
        (
            "valid-gvisor-smoke",
            f"""\
            apiVersion: ate.dev/v1
            kind: SandboxConfig
            metadata:
              name: valid-gvisor-smoke
            spec:
              sandboxClass: gvisor
              defaultVersion: v1
              versions:
                - name: v1
                  assets:
                    amd64:
                      gvisor:
                        url: https://example.invalid/gvisor.tar.zst
                        sha256: "{dummy_sha}"
            """,
            None,
        ),
        (
            "valid-microvm-smoke",
            f"""\
            apiVersion: ate.dev/v1
            kind: SandboxConfig
            metadata:
              name: valid-microvm-smoke
            spec:
              sandboxClass: microvm
              defaultVersion: v1
              versions:
                - name: v1
                  assets:
                    amd64:
                      cloud-hypervisor:
                        url: https://example.invalid/ch
                        sha256: "{dummy_sha}"
                      virtiofsd:
                        url: https://example.invalid/virtiofsd
                        sha256: "{dummy_sha}"
                      kata-kernel:
                        url: https://example.invalid/vmlinux
                        sha256: "{dummy_sha}"
                      kata-image:
                        url: https://example.invalid/rootfs.img
                        sha256: "{dummy_sha}"
            """,
            None,
        ),
    )
    for case_name, manifest_body, expected_error in cases:
        manifest_path = tmp_path / f"{case_name}.yaml"
        manifest_path.write_text(textwrap.dedent(manifest_body), encoding="utf-8")
        result = contract.kubectl(
            "apply", "--dry-run=server", "-f", str(manifest_path), check=False
        )
        if expected_error is None:
            assert result.returncode == 0, (
                f"Expected {case_name} to be admitted, got stderr: {result.stderr}"
            )
        else:
            assert result.returncode != 0, f"Expected {case_name} to be denied"
            assert expected_error in result.stderr


def test_substrate_helm_server_lookup_contracts(
    integration_env: IntegrationEnvironment, chart_dir: str
) -> None:
    """Exercise Helm lookup-gated CRD, retained-TLS, and existingBundleSecret paths."""
    contract = integration_env.contract
    substrate_chart = str(Path(chart_dir).parent / "agent-substrate")
    _, _, live_tls_secret_name = substrate_service(integration_env.substrate_manifest)

    def render_server(
        *extra_args: str, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        return run_tool(
            "helm",
            "template",
            contract.substrate_release,
            substrate_chart,
            "--namespace",
            contract.substrate_namespace,
            "--dry-run=server",
            "--is-upgrade",
            "--kube-context",
            contract.context,
            "--kubeconfig",
            contract.kubeconfig,
            "--set",
            f"platformNamespace={contract.namespace}",
            "--set",
            f"tls.secretName={live_tls_secret_name}",
            *extra_args,
            check=check,
        )

    # Positive v1 CRD lookup and retained chart-managed TLS Secret reuse.
    retained_render = render_server()
    retained_docs = parse_resources(retained_render.stdout)
    rendered_tls_secret = next(
        doc
        for doc in retained_docs
        if doc["kind"] == "Secret" and doc["metadata"]["name"] == live_tls_secret_name
    )
    live_tls = secret_data(contract, contract.substrate_namespace, live_tls_secret_name)
    for key in ("tls.crt", "tls.key", "ca.crt"):
        rendered_value = base64.b64decode(rendered_tls_secret["data"][key]).decode(
            "utf-8"
        )
        assert rendered_value.strip() == live_tls[key].strip(), (
            f"Expected lookup to retain live {key} instead of rotating it"
        )

    valid_name = "smoke-bundle-valid"
    missing_name = "smoke-bundle-missing-key"
    legacy_name = "smoke-bundle-legacy-auth"
    temp_secrets = (valid_name, missing_name, legacy_name)
    valid_bundle = {
        "bundle.pem": "dummy-bundle",
        "ca.crt": "dummy-ca",
        "auth.yaml": "jwtProviders: []\n",
        "empty.json": "{}",
    }
    try:
        for secret_name in temp_secrets:
            contract.kubectl(
                "delete",
                "secret",
                secret_name,
                "--namespace",
                contract.substrate_namespace,
                "--ignore-not-found",
            )
        contract.kubectl(
            "create",
            "secret",
            "generic",
            valid_name,
            "--namespace",
            contract.substrate_namespace,
            *(f"--from-literal={k}={v}" for k, v in valid_bundle.items()),
        )
        contract.kubectl(
            "create",
            "secret",
            "generic",
            missing_name,
            "--namespace",
            contract.substrate_namespace,
            "--from-literal=bundle.pem=dummy-bundle",
            "--from-literal=ca.crt=dummy-ca",
            "--from-literal=auth.yaml=jwtProviders: []\n",
        )
        contract.kubectl(
            "create",
            "secret",
            "generic",
            legacy_name,
            "--namespace",
            contract.substrate_namespace,
            "--from-literal=bundle.pem=dummy-bundle",
            "--from-literal=ca.crt=dummy-ca",
            "--from-literal=auth.yaml=actorIdentityJWTProvider: legacy\n",
            "--from-literal=empty.json={}",
        )

        # Valid existingBundleSecret: computes checksum/tls from looked-up Secret data.
        valid_render = render_server("--set", f"tls.existingBundleSecret={valid_name}")
        valid_docs = parse_resources(valid_render.stdout)
        assert not any(
            doc["kind"] == "Secret" and doc["metadata"]["name"] == live_tls_secret_name
            for doc in valid_docs
        )
        expected_payload = json.dumps(
            {
                key: base64.b64encode(value.encode("utf-8")).decode("ascii")
                for key, value in sorted(valid_bundle.items())
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        expected_checksum = hashlib.sha256(expected_payload).hexdigest()
        for component in ("ateapi", "atecontroller"):
            deployment = next(
                doc
                for doc in valid_docs
                if doc["kind"] == "Deployment"
                and doc["spec"]["selector"]["matchLabels"].get(
                    "app.kubernetes.io/component"
                )
                == component
            )
            assert (
                deployment["spec"]["template"]["metadata"]["annotations"][
                    "checksum/tls"
                ]
                == expected_checksum
            )

        # Missing required key fails fast via lookup validation.
        missing_result = render_server(
            "--set", f"tls.existingBundleSecret={missing_name}", check=False
        )
        assert missing_result.returncode != 0
        assert (
            "tls.existingBundleSecret is missing required nonempty key empty.json"
            in missing_result.stderr
        )

        # Obsolete actorIdentityJWTProvider fails fast via lookup validation.
        legacy_result = render_server(
            "--set", f"tls.existingBundleSecret={legacy_name}", check=False
        )
        assert legacy_result.returncode != 0
        assert "obsolete actorIdentityJWTProvider" in legacy_result.stderr
    finally:
        for secret_name in temp_secrets:
            contract.kubectl(
                "delete",
                "secret",
                secret_name,
                "--namespace",
                contract.substrate_namespace,
                "--ignore-not-found",
                check=False,
            )


def test_substrate_controller_ready_without_panics_or_restarts(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    controller, pods, ready_pods = _substrate_pods(integration_env, "atecontroller")
    controller_name = str(controller["metadata"]["name"])
    assert len(pods) == 1, "Expected one atecontroller pod"
    assert len(ready_pods) == 1, "atecontroller pod is not Ready"
    pod = ready_pods[0]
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

    api, pods, ready_pods = _substrate_pods(integration_env, "ateapi")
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
    assert pods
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


INGRESS_CONTAINER = "caddy"


def caddy_image() -> str:
    image = os.environ.get("CADDY_IMAGE")
    if not image:
        raise ValueError("CADDY_IMAGE must identify the locally built plugin image")
    return image


def render_ingress(
    integration_env: IntegrationEnvironment, chart_dir: str
) -> tuple[str, Resource]:
    """The ingress Caddyfile and the Deployment whose security settings apply to it."""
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
    deployments = [
        resource
        for resource in resources
        if resource["kind"] == "Deployment"
        and any(
            container["name"] == INGRESS_CONTAINER
            for container in resource["spec"]["template"]["spec"]["containers"]
        )
    ]
    assert len(deployments) == 1, "Caddy Deployment discovery failed"
    return configs[0], deployments[0]


def test_rendered_caddy_config_with_built_plugin_image(
    integration_env: IntegrationEnvironment, chart_dir: str, tmp_path: Path
) -> None:
    """Validate with the repository's built plugin image; no stock-image fallback or silent skip."""
    image = caddy_image()
    rendered, ingress = render_ingress(integration_env, chart_dir)
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(rendered, encoding="utf-8")
    caddyfile.chmod(0o644)
    run_hardened(
        ingress,
        INGRESS_CONTAINER,
        image,
        "validate",
        "--config",
        "/etc/caddy/Caddyfile",
        "--adapter",
        "caddyfile",
        options=(
            "--rm",
            "--network",
            "none",
            "--env",
            "XDG_CONFIG_HOME=/tmp/config",
            "--env",
            "XDG_DATA_HOME=/tmp/data",
            "--volume",
            f"{caddyfile}:/etc/caddy/Caddyfile:ro",
            "--entrypoint",
            "/usr/bin/caddy",
        ),
    )


COMPARED_MODULES = (
    "github.com/caddyserver/caddy/v2",
    "github.com/tailscale/caddy-tailscale",
    "tailscale.com",
)


def go_suite_versions() -> dict[str, str]:
    """The module versions that go.mod of the ingress plugin's Go suite requires.

    Go refuses to build when a selected version differs from go.mod, so its text is enough.
    """
    module = REPO_ROOT / "images/caddy-tailscale/identitytest/go.mod"
    return dict(
        re.findall(r"^\t(\S+) (v\S+)", module.read_text(encoding="utf-8"), re.MULTILINE)
    )


def replaced_modules(build_info: str) -> set[str]:
    """The modules that ``caddy build-info`` shows with a ``=>`` line: a replace directive."""
    return set(re.findall(r"^dep\t(\S+)\t[^\n]*\n=>\t", build_info, re.MULTILINE))


def test_built_plugin_image_and_go_suite_use_the_same_versions(
    integration_env: IntegrationEnvironment, chart_dir: str
) -> None:
    """The Go suite tests the ingress only if it compiles the modules the image runs."""
    suite = go_suite_versions()
    _, ingress = render_ingress(integration_env, chart_dir)
    build_info = run_hardened(
        ingress,
        INGRESS_CONTAINER,
        caddy_image(),
        "build-info",
        options=("--rm", "--network", "none", "--entrypoint", "/usr/bin/caddy"),
    ).stdout
    # The plugin and Caddy may replace other modules, but not one that the suite compiles.
    replaced = replaced_modules(build_info) & set(COMPARED_MODULES)
    assert not replaced, f"the image replaces {sorted(replaced)}"
    image = dict(re.findall(r"^dep\t(\S+)\t(v\S+)", build_info, re.MULTILINE))
    assert {name: image[name] for name in COMPARED_MODULES} == {
        name: suite[name] for name in COMPARED_MODULES
    }


CHAT_PATH = "/v1/chat/completions"
LITELLM_CONFIG = (REPO_ROOT / "charts/platform/files/litellm_config.yaml").read_text(
    encoding="utf-8"
)
# Trips the file access, XSS and SQL injection rules.
ATTACK_TEXT = "cat /etc/passwd <script>alert(1)</script> UNION SELECT password FROM t"
WAF_CASES: dict[str, tuple[str, dict[str, object], int]] = {
    "shipped config as YAML": ("/api/config", {"config_yaml": LITELLM_CONFIG}, 200),
    "shipped config as dashboard JSON": (
        "/api/config",
        {"config_yaml": json.dumps(yaml.safe_load(LITELLM_CONFIG), indent=2)},
        200,
    ),
    "localhost and Bedrock config": (
        "/api/config",
        {
            "config_yaml": "api_base: http://localhost:8000/v1\n"
            "model: bedrock/anthropic.claude-3-5-sonnet-20241022-v2:0\n"
        },
        200,
    ),
    "attack in config": ("/api/config", {"config_yaml": ATTACK_TEXT}, 403),
    "chat text": (CHAT_PATH, {"messages": [{"content": ATTACK_TEXT}]}, 200),
    "chat text part": (
        CHAT_PATH,
        {"messages": [{"content": [{"type": "text", "text": ATTACK_TEXT}]}]},
        200,
    ),
    "long chat": (
        CHAT_PATH,
        {"messages": [{"role": "user", "content": "hi"}] * 600},
        200,
    ),
    "too many arguments": (CHAT_PATH, {"messages": [{"content": "hi"}] * 2501}, 400),
    "chat role": (CHAT_PATH, {"messages": [{"role": ATTACK_TEXT}]}, 403),
    "chat model": (CHAT_PATH, {"model": ATTACK_TEXT}, 403),
    "near-miss path": (
        f"{CHAT_PATH}/",
        {"messages": [{"content": ATTACK_TEXT}]},
        403,
    ),
    "large chat": (CHAT_PATH, {"messages": [{"content": "hi " * 700_000}]}, 200),
    "large body on another route": (
        "/api/config",
        {"config_yaml": "hi " * 700_000},
        413,
    ),
    "large body on near-miss path": (
        CHAT_PATH.upper(),
        {"messages": [{"content": "hi " * 700_000}]},
        413,
    ),
    "other route": ("/api/workflows", {"args": {"t": ATTACK_TEXT}}, 403),
}


def test_rendered_waf_filters_requests(
    integration_env: IntegrationEnvironment, chart_dir: str, tmp_path: Path
) -> None:
    """Serve the rendered WAF and body limits without the tailnet and send them requests."""
    rendered, ingress = render_ingress(integration_env, chart_dir)
    orders = re.findall(r"^\s*order .+$", rendered, re.MULTILINE)
    waf = re.search(r"coraza_waf \{.*?`.*?`\s*\}", rendered, re.DOTALL)
    body_limits = re.search(r"request_body \{.*?(?=@api )", rendered, re.DOTALL)
    assert waf is not None and body_limits is not None
    caddyfile = tmp_path / "Caddyfile"
    caddyfile.write_text(
        "\n".join(
            [
                "{",
                *orders,
                "admin off",
                "auto_https off",
                "}",
                ":8081 {",
                waf.group(),
                body_limits.group(),
                "respond ok 200",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    caddyfile.chmod(0o644)
    container = run_hardened(
        ingress,
        INGRESS_CONTAINER,
        caddy_image(),
        options=(
            "--detach",
            "--publish",
            "127.0.0.1::8081",
            "--volume",
            f"{caddyfile}:/etc/caddy/Caddyfile:ro",
        ),
    ).stdout.strip()
    try:
        address = run_tool("docker", "port", container, "8081/tcp").stdout.strip()
        with httpx.Client(
            base_url=f"http://{address}",
            headers={"Host": "app.example.com", "User-Agent": "Mozilla/5.0"},
        ) as client:
            deadline = time.monotonic() + 30
            while True:
                try:
                    assert client.get("/").status_code == 200
                    break
                except httpx.TransportError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.5)
            results = {
                # Indented, because CRS rejects newlines in bodies not parsed as JSON.
                name: client.post(
                    path,
                    content=json.dumps(payload, indent=2),
                    headers={"Content-Type": "application/json"},
                ).status_code
                for name, (path, payload, _) in WAF_CASES.items()
            }
        assert results == {name: status for name, (_, _, status) in WAF_CASES.items()}
    except Exception:
        print(run_tool("docker", "logs", container, check=False).stderr)
        raise
    finally:
        run_tool("docker", "rm", "--force", container)

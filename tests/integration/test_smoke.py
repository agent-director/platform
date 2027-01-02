import base64
import contextlib
import hashlib
import importlib
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import textwrap
import time
import warnings
from collections.abc import Generator
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import psycopg
import psycopg.errors
import psycopg.sql
import pytest
import yaml

from tests.integration.conftest import (
    REPO_ROOT,
    ClusterContract,
    DatabaseEndpoint,
    IntegrationEnvironment,
    Resource,
    connect_role,
    helm_upgrade,
    long_tool,
    migrator_pod_spec,
    parse_resources,
    pod_ready,
    required_value,
    role_endpoint,
    run_one_off_pod,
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
    pg_annotations = pg_resources[0]["metadata"].get("annotations") or {}
    names: dict[str, str] = {}
    for annotation, section in (
        ("agent-director.io/substrate-database-user", "users"),
        ("agent-director.io/substrate-database", "databases"),
    ):
        name = pg_annotations.get(annotation)
        assert name, f"postgresql lacks the annotation {annotation}"
        assert name in pg_spec[section], (
            f"{annotation} names {name}, which is not in spec.{section}"
        )
        names[section] = name
    substrate_db = names["databases"]
    assert pg_spec["databases"][substrate_db] == names["users"]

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


def _ready_pod(integration_env: IntegrationEnvironment, selector_key: str) -> Resource:
    contract = integration_env.contract
    pods = json.loads(
        contract.kubectl(
            "get",
            "pods",
            "--selector",
            required_value(integration_env.lifecycle, selector_key),
            "--namespace",
            contract.namespace,
            "-o",
            "json",
        ).stdout
    )["items"]
    ready = [pod for pod in pods if pod_ready(pod)]
    assert ready, f"No Ready pod for {selector_key}"
    return ready[0]


def _run_python_in_migrator_image(
    integration_env: IntegrationEnvironment,
    directory: Path,
    name: str,
    script: str,
    root_key: bool = False,
    extra_env: dict[str, str] | None = None,
) -> str:
    spec = migrator_pod_spec(
        integration_env,
        required_value(integration_env.lifecycle, "unifiedApiDeployment"),
        "db-migrate",
        command=["python", "-c", textwrap.dedent(script)],
        root_key=root_key,
        extra_env=extra_env,
    )
    return run_one_off_pod(integration_env, directory, name, spec, timeout=180)


S3_CLIENT_PRELUDE = """
import base64, json, os
from botocore.exceptions import ClientError
from agent_director_db.backup import BackupConfig, build_s3_client
config = BackupConfig.from_environment(os.environ)
client = build_s3_client(config)
bucket = config.bucket
"""


def test_db_migrator_init_container_completed(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    pod = _ready_pod(integration_env, "unifiedApiSelector")
    status = next(
        entry
        for entry in pod["status"]["initContainerStatuses"]
        if entry["name"] == "db-migrate"
    )
    assert status["state"]["terminated"]["exitCode"] == 0
    logs = contract.kubectl(
        "logs",
        pod["metadata"]["name"],
        "--container",
        "db-migrate",
        "--namespace",
        contract.namespace,
    )
    output = logs.stdout + logs.stderr
    assert re.search(r"fresh install; no backup|up to date|migrated ", output), output
    owner = secret_data(
        contract,
        contract.namespace,
        required_value(integration_env.lifecycle, "databaseCredentialSecret"),
    )
    assert owner["password"] not in output
    assert not re.search(r"[a-z][a-z0-9+.-]*://[^/\s:@]+:[^@\s]+@", output)
    assert "postgresql://" not in output


def test_platform_schema_at_head(
    integration_env: IntegrationEnvironment,
    database_endpoint: DatabaseEndpoint,
    tmp_path: Path,
) -> None:
    heads = run_one_off_pod(
        integration_env,
        tmp_path,
        "schema-heads",
        migrator_pod_spec(
            integration_env,
            required_value(integration_env.lifecycle, "unifiedApiDeployment"),
            "db-migrate",
            args=["heads"],
            environment=False,
        ),
    ).split()
    assert len(heads) == 1, f"Expected exactly one Alembic head, got {heads}"
    app = role_endpoint(
        integration_env, database_endpoint, "databaseAppCredentialSecret"
    )
    connection = connect_role(app)
    row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
    assert row is not None and row[0] == heads[0]


SESSION_SWITCH_FUNCTIONS = ["set_user", "set_user_u", "set_session_auth", "reset_user"]
# The set_user extension grants reset_user to PUBLIC and the superuser owns it, so the
# platform owner cannot revoke it. It only undoes a switch; without one it returns OK.
PUBLIC_SESSION_RESET = {"reset_user()", "reset_user(text)"}


def _assert_no_session_switch_execute(
    connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    rows = connection.execute(
        "SELECT p.oid::regprocedure::text, has_function_privilege(current_user, p.oid, 'EXECUTE')"
        " FROM pg_proc p WHERE p.proname = ANY(%s)",
        (SESSION_SWITCH_FUNCTIONS,),
    ).fetchall()
    executable = {name for name, allowed in rows if allowed}
    assert executable <= PUBLIC_SESSION_RESET, (
        f"Role can EXECUTE session-switching functions: {sorted(executable)}"
    )


# Spilo's PUBLIC-executable function set, held as an accepted residual: the images
# install these with EXECUTE granted to PUBLIC and the platform owner cannot revoke them.
SPILO_PUBLIC_FUNCTIONS = {
    "public.pg_stat_kcache()",
    "public.pg_stat_statements(boolean)",
    "public.pg_stat_statements_info()",
    "public.reset_user()",
    "public.reset_user(text)",
    "user_management.random_password(integer)",
}
# Functions the schema grants to a role on purpose, by schema-qualified name. They are
# matched by name (the registry in the db helpers fills only while migrations run).
APP_GRANTED_FUNCTIONS = {"public.agent_director_command_ok"}
WORKER_GRANTED_FUNCTIONS = {"public.agent_director_command_ok"}
PROBE_GRANTED_FUNCTIONS: set[str] = set()


def _assert_executable_functions_are_exactly_expected(
    connection: psycopg.Connection[tuple[Any, ...]], granted: set[str]
) -> None:
    rows = connection.execute(
        "SELECT n.nspname || '.' || p.proname, oidvectortypes(p.proargtypes)"
        " FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')"
        " AND has_function_privilege(current_user, p.oid, 'EXECUTE')"
    ).fetchall()
    executable = {f"{name}({arguments})" for name, arguments in rows}
    expected = SPILO_PUBLIC_FUNCTIONS | {
        signature for signature in executable if signature.split("(", 1)[0] in granted
    }
    assert executable == expected, (
        f"unexpected: {sorted(executable - expected)}, "
        f"missing: {sorted(expected - executable)}"
    )
    for name in granted:
        assert any(s.split("(", 1)[0] == name for s in executable), (
            f"granted function {name} is not executable"
        )


def test_platform_app_role_is_least_privilege(
    integration_env: IntegrationEnvironment, database_endpoint: DatabaseEndpoint
) -> None:
    app = role_endpoint(
        integration_env, database_endpoint, "databaseAppCredentialSecret"
    )
    # Each role's session lives only for its own checks: a session that sits idle
    # while another role is checked can be dropped by a middlebox or the server.
    with connect_role(app) as connection:
        assert connection.execute("SELECT current_user").fetchone() == (
            required_value(integration_env.lifecycle, "databaseAppRole"),
        )
        assert connection.execute(
            "SELECT count(*) FROM alembic_version"
        ).fetchone() == (1,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("CREATE TABLE app_must_not_create (id integer)")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("UPDATE alembic_version SET version_num = version_num")
        _assert_no_session_switch_execute(connection)
        _assert_executable_functions_are_exactly_expected(
            connection, APP_GRANTED_FUNCTIONS
        )
        _assert_audit_trail_is_append_only(connection)
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for view effective_spec_artifact_approvals",
        ):
            connection.execute(
                "UPDATE effective_spec_artifact_approvals SET surface = surface"
            )
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for function agent_director_purge_project",
        ):
            connection.execute(
                "SELECT agent_director_purge_project(%s::text, %s::text, %s::text)",
                (
                    "project-" + IMPOSSIBLE_ID_BODY,
                    "least-privilege check",
                    "audit-" + IMPOSSIBLE_ID_BODY,
                ),
            )
        _assert_no_database_privileges_beyond_connect(connection)
    # Closing a TLS session ends its port-forward, so the worker and probe roles each get their own tunnel.
    with integration_env.forward_manager.scoped_forward(
        integration_env.contract.namespace,
        required_value(integration_env.lifecycle, "databaseService"),
        required_value(integration_env.lifecycle, "databasePort"),
    ) as worker_port:
        worker = replace(
            role_endpoint(
                integration_env, database_endpoint, "databaseWorkerCredentialSecret"
            ),
            port=worker_port,
        )
        _assert_worker_role_is_least_privilege(
            worker, required_value(integration_env.lifecycle, "databaseWorkerRole")
        )
    with integration_env.forward_manager.scoped_forward(
        integration_env.contract.namespace,
        required_value(integration_env.lifecycle, "databaseService"),
        required_value(integration_env.lifecycle, "databasePort"),
    ) as probe_port:
        probe = replace(
            role_endpoint(
                integration_env, database_endpoint, "databaseProbeCredentialSecret"
            ),
            port=probe_port,
        )
        _assert_probe_role_is_least_privilege(probe)


def _assert_worker_role_is_least_privilege(
    worker: DatabaseEndpoint, expected_role: str
) -> None:
    with connect_role(worker) as worker_connection:
        assert worker_connection.execute("SELECT current_user").fetchone() == (
            expected_role,
        )
        worker_connection.execute("SELECT 1 FROM workflows LIMIT 1").fetchall()
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table credentials",
        ):
            worker_connection.execute("SELECT 1 FROM credentials LIMIT 1")
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table project_integration_bindings",
        ):
            worker_connection.execute(
                "SELECT * FROM project_integration_bindings LIMIT 1"
            )
        # Allowed write paths on runs/run_events pass PostgreSQL privilege checks
        # (hitting ForeignKeyViolation on synthetic ids, never InsufficientPrivilege).
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            worker_connection.execute(
                "INSERT INTO runs "
                "(id, owner_id, project_id, temporal_workflow_id, temporal_run_id) "
                "VALUES (%s, %s, %s, %s, %s)",
                (
                    "run-" + IMPOSSIBLE_ID_BODY,
                    "user-" + IMPOSSIBLE_ID_BODY,
                    "project-" + IMPOSSIBLE_ID_BODY,
                    "smoke-wf-" + IMPOSSIBLE_ID_BODY,
                    "smoke-run-" + IMPOSSIBLE_ID_BODY,
                ),
            )
        with pytest.raises(psycopg.errors.ForeignKeyViolation):
            worker_connection.execute(
                "INSERT INTO run_events "
                "(id, owner_id, project_id, run_id, seq, event_type) "
                "VALUES (%s, %s, %s, %s, 1, 'run.started')",
                (
                    "event-" + IMPOSSIBLE_ID_BODY,
                    "user-" + IMPOSSIBLE_ID_BODY,
                    "project-" + IMPOSSIBLE_ID_BODY,
                    "run-" + IMPOSSIBLE_ID_BODY,
                ),
            )
        updated = worker_connection.execute(
            "UPDATE runs SET status = 'failed' WHERE id = %s",
            ("run-" + IMPOSSIBLE_ID_BODY,),
        )
        assert updated.rowcount == 0
        # Unlisted columns and DELETE on runs/run_events are refused.
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table runs",
        ):
            worker_connection.execute("INSERT INTO runs (origin) VALUES ('import')")
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table run_events",
        ):
            worker_connection.execute(
                "INSERT INTO run_events (origin) VALUES ('import')"
            )
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table runs",
        ):
            worker_connection.execute(
                "UPDATE runs SET origin = 'import' WHERE id = %s",
                ("run-" + IMPOSSIBLE_ID_BODY,),
            )
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table runs",
        ):
            worker_connection.execute(
                "DELETE FROM runs WHERE id = %s",
                ("run-" + IMPOSSIBLE_ID_BODY,),
            )
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table run_events",
        ):
            worker_connection.execute(
                "DELETE FROM run_events WHERE id = %s",
                ("event-" + IMPOSSIBLE_ID_BODY,),
            )
        _assert_executable_functions_are_exactly_expected(
            worker_connection, WORKER_GRANTED_FUNCTIONS
        )
        _assert_no_database_privileges_beyond_connect(worker_connection)


def _assert_probe_role_is_least_privilege(probe: DatabaseEndpoint) -> None:
    with connect_role(probe) as probe_connection:
        with pytest.raises(
            psycopg.errors.InsufficientPrivilege,
            match=r"permission denied for table audit_events",
        ):
            probe_connection.execute("SELECT 1 FROM audit_events LIMIT 1")
        _assert_executable_functions_are_exactly_expected(
            probe_connection, PROBE_GRANTED_FUNCTIONS
        )
        _assert_no_database_privileges_beyond_connect(probe_connection)


def _assert_no_database_privileges_beyond_connect(
    connection: "psycopg.Connection[Any]",
) -> None:
    """The database grants PUBLIC nothing, and the connected role no temporary objects."""
    assert connection.execute(
        "SELECT count(*) FROM pg_database AS d, "
        "aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) AS a "
        "WHERE d.datname = current_database() AND a.grantee = 0"
    ).fetchone() == (0,)
    assert connection.execute(
        "SELECT has_database_privilege(current_user, current_database(), 'CONNECT'), "
        "has_database_privilege(current_user, current_database(), 'TEMPORARY')"
    ).fetchone() == (True, False)
    with pytest.raises(
        psycopg.errors.InsufficientPrivilege,
        match=r"permission denied to create temporary tables in database",
    ):
        connection.execute("CREATE TEMP TABLE temp_must_not_create (id integer)")


# A well-formed id body that no row carries: a letter then 23 characters of [a-z0-9].
IMPOSSIBLE_ID_BODY = "z" + "0" * 23


class _RollBack(Exception):
    """Raised inside a transaction to discard everything it wrote."""


def _assert_audit_trail_is_append_only(
    connection: psycopg.Connection[tuple[Any, ...]],
) -> None:
    """The app role can append an audit row but cannot rewrite or remove it.

    The owner row and the audit row are written in one transaction that is
    rolled back, so the permanent trail stays untouched.
    """
    owner_id = "user-a" + "1" * 23
    audit_id = "audit-a" + "2" * 23
    with pytest.raises(_RollBack), connection.transaction():
        connection.execute(
            "INSERT INTO users (id, login, display_name) VALUES (%s, %s, %s)",
            (owner_id, "least-privilege-owner", "Least privilege owner"),
        )
        inserted = connection.execute(
            "INSERT INTO audit_events"
            " (id, owner_id, event_type, actor_kind, surface)"
            " VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (audit_id, owner_id, "least_privilege.check", "system", "cli"),
        ).fetchone()
        assert inserted == (audit_id,)
        for statement in (
            "UPDATE audit_events SET event_type = event_type",
            "DELETE FROM audit_events",
        ):
            with (
                pytest.raises(
                    psycopg.errors.InsufficientPrivilege,
                    match=r"permission denied for table audit_events",
                ),
                connection.transaction(),
            ):
                connection.execute(statement)
        raise _RollBack


def test_db_backup_bucket_is_write_only(
    integration_env: IntegrationEnvironment, tmp_path: Path, chart_dir: str
) -> None:
    contract = integration_env.contract
    bucket_init_jobs = json.loads(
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
    assert bucket_init_jobs, "Expected rustfs-bucket-init Job in platform namespace"
    create_bucket = next(
        container
        for container in bucket_init_jobs[0]["spec"]["template"]["spec"]["containers"]
        if container["name"] == "create-bucket"
    )
    snapshot_bucket = next(
        entry["value"] for entry in create_bucket["env"] if entry["name"] == "BUCKET"
    )
    output = _run_python_in_migrator_image(
        integration_env,
        tmp_path,
        "writer-probe",
        S3_CLIENT_PRELUDE
        + f"\nsnapshot_bucket = {json.dumps(snapshot_bucket)}\n"
        + """
import uuid
from datetime import UTC, datetime
from agent_director_db.backup import MIGRATION_PREFIX, STAMP_FORMAT
from agent_director_db.migrate import schema_head
revision = schema_head()
prefix = f"{MIGRATION_PREFIX}platform/{revision}_to_{revision}/{datetime.now(UTC):{STAMP_FORMAT}}-"
key = prefix + uuid.uuid4().hex[:12] + ".dump.age"
mpu_key = prefix + uuid.uuid4().hex[:12] + ".dump.age"
upload_id = client.create_multipart_upload(Bucket=bucket, Key=mpu_key)["UploadId"]
results = {}
for name, call in {
    "put": lambda: client.put_object(Bucket=bucket, Key=key, Body=b"probe"),
    "outside_prefix": lambda: client.put_object(Bucket=bucket, Key="writer-probe/" + uuid.uuid4().hex, Body=b"probe"),
    "get": lambda: client.get_object(Bucket=bucket, Key=key),
    "list": lambda: client.list_objects_v2(Bucket=bucket),
    "delete": lambda: client.delete_object(Bucket=bucket, Key=key),
    "abort_multipart": lambda: client.abort_multipart_upload(
        Bucket=bucket, Key=mpu_key, UploadId=upload_id
    ),
    "snapshot_put": lambda: client.put_object(
        Bucket=snapshot_bucket, Key=key, Body=b"probe"
    ),
    "snapshot_get": lambda: client.get_object(Bucket=snapshot_bucket, Key=key),
    "snapshot_list": lambda: client.list_objects_v2(Bucket=snapshot_bucket),
    "snapshot_delete": lambda: client.delete_object(Bucket=snapshot_bucket, Key=key),
}.items():
    try:
        call()
        results[name] = "ok"
    except ClientError as error:
        results[name] = error.response["Error"]["Code"]
print("RESULT " + json.dumps(results))
""",
    )
    match = re.search(r"^RESULT (\{.*\})$", output, re.MULTILINE)
    assert match is not None, output
    results = json.loads(match.group(1))
    assert results["put"] == "ok", results
    refused_ops = (
        "outside_prefix",
        "get",
        "list",
        "delete",
        "abort_multipart",
        "snapshot_put",
        "snapshot_get",
        "snapshot_list",
        "snapshot_delete",
    )
    assert {op: results[op] for op in refused_ops} == dict.fromkeys(
        refused_ops, "AccessDenied"
    ), results

    # The writer key is generated once: a server-side no-op upgrade renders the live value back.
    writer_secret = required_value(integration_env.lifecycle, "dbBackupWriterSecret")
    live = secret_data(contract, contract.namespace, writer_secret)
    assert re.fullmatch(r"[A-Za-z0-9]{32}", live["accessKey"])
    upgrade = run_tool(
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
        "--reuse-values",
        "--dry-run=server",
    ).stdout
    manifest = upgrade.split("\nMANIFEST:\n", 1)[1].split("\nNOTES:", 1)[0]
    rendered = next(
        resource
        for resource in parse_resources(manifest)
        if resource["kind"] == "Secret"
        and resource["metadata"]["name"] == writer_secret
    )
    assert rendered["stringData"]["accessKey"] == live["accessKey"]
    assert rendered["stringData"]["secretKey"] == live["secretKey"]


def test_migrator_backup_writes_to_rustfs(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> None:
    # pyrage is a compiled module without type stubs.
    pyrage: Any = importlib.import_module("pyrage")
    x25519: Any = importlib.import_module("pyrage.x25519")

    selftest = _run_python_in_migrator_image(
        integration_env,
        tmp_path,
        "backup-selftest",
        """
        from agent_director_db.backup import run_backup_selftest
        run_backup_selftest()
        """,
    )
    match = re.search(
        r"^backup s3://(\S+?)/(\S+) sha256\(cipher\)=([0-9a-f]{64}) sha256\(plain\)=([0-9a-f]{64})$",
        selftest,
        re.MULTILINE,
    )
    assert match is not None, selftest
    bucket, key, cipher_sha256, plain_sha256 = match.groups()
    assert bucket == required_value(integration_env.lifecycle, "dbBackupBucket")
    assert key.startswith("migration-backups/platform/") and key.endswith(".dump.age")

    fetched = _run_python_in_migrator_image(
        integration_env,
        tmp_path,
        "backup-fetch",
        S3_CLIENT_PRELUDE
        + """
body = client.get_object(Bucket=bucket, Key=os.environ["FETCH_KEY"])["Body"].read()
print("OBJECT " + base64.b64encode(body).decode())
""",
        root_key=True,
        extra_env={"FETCH_KEY": key},
    )
    encoded = re.search(r"^OBJECT (\S+)$", fetched, re.MULTILINE)
    assert encoded is not None, "Root key could not fetch the stored dump"
    ciphertext = base64.b64decode(encoded.group(1), validate=True)
    assert ciphertext.startswith(b"age-encryption.org/v1")
    assert hashlib.sha256(ciphertext).hexdigest() == cipher_sha256

    identity_file = (
        REPO_ROOT
        / ".cache"
        / "clusters"
        / integration_env.contract.cluster_name
        / "db-backup-age.key"
    )
    identity = x25519.Identity.from_str(
        identity_file.read_text(encoding="utf-8").strip()
    )
    plaintext = pyrage.decrypt(ciphertext, [identity])
    assert hashlib.sha256(plaintext).hexdigest() == plain_sha256
    dump = tmp_path / "platform.dump"
    dump.write_bytes(plaintext)
    listing = run_tool("pg_restore", "--list", str(dump)).stdout
    assert "alembic_version" in listing


def test_rustfs_serves_tls_only(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> None:
    output = _run_python_in_migrator_image(
        integration_env,
        tmp_path,
        "rustfs-tls",
        """
        import json, os, ssl, urllib.request
        https = os.environ["DB_BACKUP_S3_ENDPOINT"]
        results = {}
        def attempt(name, url, context):
            try:
                with urllib.request.urlopen(url + "/health", context=context, timeout=10) as response:
                    results[name] = response.status
            except Exception as error:
                results[name] = type(error).__name__ + ": " + str(getattr(error, "reason", error))
        attempt("with_ca", https, ssl.create_default_context(cafile=os.environ["AWS_CA_BUNDLE"]))
        attempt("without_ca", https, ssl.create_default_context())
        attempt("plain_http", https.replace("https://", "http://", 1), None)
        print("RESULT " + json.dumps(results))
        """,
    )
    match = re.search(r"^RESULT (\{.*\})$", output, re.MULTILINE)
    assert match is not None, output
    results = json.loads(match.group(1))
    assert results["with_ca"] == 200, results
    assert "CERTIFICATE_VERIFY_FAILED" in str(results["without_ca"]), results
    assert not isinstance(results["plain_http"], int), results


def test_db_backup_bucket_lifecycle_configured(
    integration_env: IntegrationEnvironment, tmp_path: Path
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
    configured = {
        item["name"]: item.get("value")
        for job in jobs
        for item in job["spec"]["template"]["spec"]["containers"][0]["env"]
    }["DB_BACKUP_LIFECYCLE"]
    days = json.loads(str(configured))["Rules"][0]["Expiration"]["Days"]
    output = _run_python_in_migrator_image(
        integration_env,
        tmp_path,
        "lifecycle",
        S3_CLIENT_PRELUDE
        + """
rules = client.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
print("RESULT " + json.dumps([[rule["Filter"]["Prefix"], rule["Expiration"]["Days"]] for rule in rules]))
""",
        root_key=True,
    )
    match = re.search(r"^RESULT (\[.*\])$", output, re.MULTILINE)
    assert match is not None, output
    assert json.loads(match.group(1)) == [["migration-backups/", days]]


def test_unified_api_has_no_db_credentials(
    integration_env: IntegrationEnvironment,
) -> None:
    pod = _ready_pod(integration_env, "unifiedApiSelector")
    main = next(
        entry for entry in pod["spec"]["containers"] if entry["name"] == "unified-api"
    )
    names = {item["name"] for item in main.get("env", [])}
    forbidden = {name for name in names if re.match(r"(PG|AWS_|DB_)", name)}
    assert not forbidden and "DATABASE_URL" not in names, forbidden
    assert not main.get("envFrom")
    assert not [
        item
        for item in main.get("env", [])
        if "secretKeyRef" in item.get("valueFrom", {})
        and ".credentials.postgresql.acid.zalan.do"
        in item["valueFrom"]["secretKeyRef"]["name"]
    ]
    mounts = {mount["name"] for mount in main.get("volumeMounts", [])}
    assert mounts.isdisjoint(
        {"db-trust", "rustfs-trust", "backup-scratch", "migrator-tmp"}
    ), mounts


def test_worker_ready_implies_schema_at_head(
    integration_env: IntegrationEnvironment, database_endpoint: DatabaseEndpoint
) -> None:
    contract = integration_env.contract
    pod = _ready_pod(integration_env, "workersSelector")
    worker = pod["spec"]["containers"][0]
    env = {item["name"]: item.get("value") for item in worker["env"]}
    head_file = env["DB_SCHEMA_HEAD_FILE"]
    assert head_file
    shipped = contract.kubectl(
        "exec",
        pod["metadata"]["name"],
        "--namespace",
        contract.namespace,
        "--container",
        worker["name"],
        "--",
        "python",
        "-c",
        f"print(open({head_file!r}, encoding='utf-8').read().strip())",
    ).stdout.strip()
    probe = role_endpoint(
        integration_env, database_endpoint, "databaseProbeCredentialSecret"
    )
    connection = connect_role(probe)
    assert connection.execute("SELECT current_user").fetchone() == (
        required_value(integration_env.lifecycle, "databaseProbeRole"),
    )
    row = connection.execute("SELECT version_num FROM alembic_version").fetchone()
    assert row is not None and row[0] == shipped
    others = [
        name
        for (name,) in connection.execute(
            "SELECT tablename FROM pg_tables"
            " WHERE schemaname = 'public' AND tablename <> 'alembic_version'"
        ).fetchall()
    ]
    assert others, "Expected domain tables beside alembic_version"
    for table in others:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute(
                psycopg.sql.SQL("SELECT 1 FROM {} LIMIT 1").format(
                    psycopg.sql.Identifier(table)
                )
            )
    _assert_no_session_switch_execute(connection)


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
        "-f",
        str(Path(chart_dir) / "ci" / "test-recipient-values.yaml"),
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


# --- First-run records restore ---------------------------------------------------------------
# Keep this the last test in the module: it needs a platform database that no earlier test filled
# (the audit-trail check rolls back), and it leaves the restored records behind.

POSTGRES_TOOL = "github:theseus-rs/postgresql-binaries"
RESTORE_PVC = "first-run-bundle"
RESTORE_SOURCE_MAP = "first-run-bundle-source"
RESTORE_CONFIGMAP_LIMIT = 900 * 1024  # a ConfigMap holds at most 1 MiB
RESTORE_VALUES = "dbMigrator.firstRunRestore"
RESTORE_UNCOMPARED = {"alembic_version", "audit_events"}
RESTORE_COPY_SCRIPT = """
import os, shutil
shutil.copyfile("/source/bundle.tar.gz", "/restore/bundle.tar.gz")
print("COPIED", os.path.getsize("/restore/bundle.tar.gz"))
"""


@contextlib.contextmanager
def _host_postgres(directory: Path) -> Generator[dict[str, str]]:
    """A throwaway PostgreSQL server on a loopback port; yields the owner's ``PG*`` variables."""
    from agent_director_db.migrations import helpers

    located = subprocess.run(
        ["mise", "where", POSTGRES_TOOL],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
        timeout=60,
    )
    bin_dir = Path(located.stdout.strip()) / "bin"
    directory.mkdir(parents=True)
    data = directory / "data"
    subprocess.run(
        [
            str(bin_dir / "initdb"),
            "--auth=trust",
            "--username=postgres",
            "--encoding=UTF8",
            "--locale=C",
            "--no-sync",
            "-D",
            str(data),
        ],
        check=True,
        capture_output=True,
        timeout=120,
    )
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with (directory / "postgres.log").open("wb") as log:
        server = subprocess.Popen(
            [
                str(bin_dir / "postgres"),
                "-D",
                str(data),
                "-c",
                "listen_addresses=127.0.0.1",
                "-c",
                f"port={port}",
                "-c",
                "unix_socket_directories=",
                "-c",
                "fsync=off",
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 60
            while True:
                try:
                    admin = psycopg.connect(
                        host="127.0.0.1",
                        port=port,
                        user="postgres",
                        dbname="postgres",
                        sslmode="disable",
                        autocommit=True,
                        connect_timeout=5,
                    )
                    break
                except psycopg.OperationalError:
                    if server.poll() is not None or time.monotonic() > deadline:
                        raise
                    time.sleep(0.2)
            with admin:
                for role in (
                    "platform",
                    *helpers.runtime_roles(),
                    helpers.probe_role(),
                ):
                    admin.execute(
                        psycopg.sql.SQL("CREATE ROLE {} LOGIN").format(
                            psycopg.sql.Identifier(role)
                        )
                    )
                admin.execute("CREATE DATABASE restore_source OWNER platform")
            yield {
                "PGHOST": "127.0.0.1",
                "PGPORT": str(port),
                "PGDATABASE": "restore_source",
                "PGUSER": "platform",
                "PGSSLMODE": "disable",
            }
        finally:
            # SIGINT is PostgreSQL's fast shutdown.
            server.send_signal(signal.SIGINT)
            try:
                server.wait(timeout=60)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def _signed_records_bundle(
    directory: Path,
) -> tuple[Path, str, str, str, dict[str, int]]:
    """Seed a host database with the unit-test records, export, sign with a throwaway key and pack.

    Returns the archive, the signer's ``authorized_keys`` line, the role-grant hash and the
    manifest digest of the bundle, and the row count of every platform table in the source database.
    """
    unit_tests = str(REPO_ROOT / "libs" / "db" / "tests" / "unit")
    sys.path.insert(0, unit_tests)
    try:
        from fixtures.seed_records import seed_records
        from sshsig_signer import authorized_key_line, generate_key, sign
    finally:
        sys.path.remove(unit_tests)
    from sqlalchemy import func, select

    from agent_director_db import migrate
    from agent_director_db.backup_types import NoBackupConfigured
    from agent_director_db.base import Base
    from agent_director_db.engine import create_sync
    from agent_director_db.migrations import helpers
    from agent_director_db.yamlio.export import export_definitions, pack_bundle
    from agent_director_db.yamlio.import_ import read_records_plan

    bundle = directory / "bundle"
    archive = directory / "bundle.tar.gz"
    trusted = directory / "trusted-keys"
    key = generate_key()
    key_line = authorized_key_line(key)
    with _host_postgres(directory / "server") as owner_env:
        migrate.upgrade(owner_env, lock_timeout_s=60, backup=NoBackupConfigured())
        owner = create_sync(owner_env)
        application = create_sync({**owner_env, "PGUSER": helpers.app_role()})
        try:
            seed_records(owner, 1)
            export_definitions(application, bundle, include_records=True)
            with owner.connect() as connection:
                counts = {
                    table.name: connection.execute(
                        select(func.count()).select_from(table)
                    ).scalar_one()
                    for table in Base.metadata.sorted_tables
                }
        finally:
            application.dispose()
            owner.dispose()
    (bundle / "manifest.yaml.sig").write_bytes(
        sign(key, (bundle / "manifest.yaml").read_bytes())
    )
    pack_bundle(bundle, archive)
    trusted.write_text(key_line, encoding="utf-8")
    trusted.chmod(0o600)
    plan = read_records_plan(archive, trusted_keys=trusted)
    return (
        archive,
        key_line.strip(),
        plan.report.role_grants_sha256,
        plan.manifest_sha256,
        counts,
    )


def _populated_tables(
    connection: psycopg.Connection[tuple[Any, ...]], tables: list[str]
) -> list[str]:
    return [
        table
        for table in tables
        if connection.execute(
            psycopg.sql.SQL("SELECT EXISTS (SELECT 1 FROM {})").format(
                psycopg.sql.Identifier(table)
            )
        ).fetchone()
        == (True,)
    ]


def _row_counts(
    connection: psycopg.Connection[tuple[Any, ...]], tables: list[str]
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for table in tables:
        row = connection.execute(
            psycopg.sql.SQL("SELECT count(*) FROM {}").format(
                psycopg.sql.Identifier(table)
            )
        ).fetchone()
        assert row is not None
        counts[table] = row[0]
    return counts


def _restore_status(
    integration_env: IntegrationEnvironment,
) -> tuple[Resource, dict[str, Any], str]:
    """The Ready API pod, the restore initContainer's terminated state and its logged line."""
    contract = integration_env.contract
    pod = _ready_pod(integration_env, "unifiedApiSelector")
    status = next(
        entry
        for entry in pod["status"]["initContainerStatuses"]
        if entry["name"] == "db-first-run-restore"
    )
    terminated = status["state"]["terminated"]
    logs = contract.kubectl(
        "logs",
        pod["metadata"]["name"],
        "--container",
        "db-first-run-restore",
        "--namespace",
        contract.namespace,
    )
    # The migrator's image logs alembic lines first; the outcome is the last line.
    return pod, terminated, logs.stdout.strip().splitlines()[-1]


@pytest.mark.timeout(1800)
def test_first_run_restore_applies_once_and_is_skipped_after_a_restart(
    integration_env: IntegrationEnvironment,
    database_endpoint: DatabaseEndpoint,
    chart_dir: str,
    tmp_path: Path,
) -> None:
    contract = integration_env.contract
    lifecycle = integration_env.lifecycle
    archive, key_line, grants_hash, manifest_hash, expected = _signed_records_bundle(
        tmp_path / "host"
    )
    assert archive.stat().st_size < RESTORE_CONFIGMAP_LIMIT, archive.stat().st_size
    tables = sorted(expected)
    assert sum(expected.values()) > 0

    connection = connect_role(database_endpoint)
    assert _populated_tables(connection, tables) == [], (
        "the platform database must be empty before the first-run restore"
    )

    claim = tmp_path / "claim.json"
    claim.write_text(
        json.dumps(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": RESTORE_PVC},
                "spec": {
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }
        ),
        encoding="utf-8",
    )
    namespace = contract.namespace
    restore_settings = (
        "--set",
        f"{RESTORE_VALUES}.enabled=true",
        "--set",
        f"{RESTORE_VALUES}.bundle.existingClaim={RESTORE_PVC}",
        "--set-json",
        f"{RESTORE_VALUES}.trustedKeys={json.dumps([key_line])}",
        "--set-string",
        f"{RESTORE_VALUES}.bundleManifestSha256={manifest_hash}",
        "--set-string",
        f"{RESTORE_VALUES}.roleGrantsSha256={grants_hash}",
    )
    try:
        contract.kubectl("create", "--namespace", namespace, "--filename", str(claim))
        contract.kubectl(
            "create",
            "configmap",
            RESTORE_SOURCE_MAP,
            "--namespace",
            namespace,
            f"--from-file=bundle.tar.gz={archive}",
        )
        # The one-off pod gets the migrator image's security context; it copies the archive onto the claim.
        spec: dict[str, Any] = migrator_pod_spec(
            integration_env,
            required_value(lifecycle, "unifiedApiDeployment"),
            "db-migrate",
            command=["python", "-c", textwrap.dedent(RESTORE_COPY_SCRIPT)],
            environment=False,
        )
        spec["containers"][0]["volumeMounts"] += [
            {"name": "bundle-source", "mountPath": "/source", "readOnly": True},
            {"name": "restore-bundle", "mountPath": "/restore"},
        ]
        spec["volumes"] += [
            {"name": "bundle-source", "configMap": {"name": RESTORE_SOURCE_MAP}},
            {
                "name": "restore-bundle",
                "persistentVolumeClaim": {"claimName": RESTORE_PVC},
            },
        ]
        copied = run_one_off_pod(
            integration_env, tmp_path, "restore-copy", spec, timeout=180
        )
        assert f"COPIED {archive.stat().st_size}" in copied

        helm_upgrade(contract, chart_dir, *restore_settings)

        pod, terminated, line = _restore_status(integration_env)
        applied = re.compile(
            r"first-run-restore outcome=APPLIED rows=(\d+) role_grants=\d+ "
            rf"role_grants_sha256={grants_hash} manifest_sha256={manifest_hash} "
            r"signer=SHA256:\S+"
        )
        # An exit code of 0 also proves the ConfigMap-mounted trusted keys passed the owner and mode
        # check under fsGroup 65532.
        assert terminated["exitCode"] == 0, terminated
        assert applied.fullmatch(terminated["message"].strip()), terminated["message"]
        assert applied.fullmatch(line), line
        restore = next(
            item
            for item in pod["spec"]["initContainers"]
            if item["name"] == "db-first-run-restore"
        )
        credentials = {
            item["valueFrom"]["secretKeyRef"]["name"]
            for item in restore["env"]
            if "secretKeyRef" in item.get("valueFrom", {})
        }
        assert credentials == {required_value(lifecycle, "databaseAppCredentialSecret")}
        assert {item["name"] for item in restore["volumeMounts"]} >= {
            "restore-bundle",
            "restore-trust",
        }
        assert all(
            mount.get("readOnly")
            for mount in restore["volumeMounts"]
            if mount["name"] != "restore-tmp"
        )
        migrator = next(
            item
            for item in pod["spec"]["initContainers"]
            if item["name"] == "db-migrate"
        )
        assert {mount["name"] for mount in restore["volumeMounts"]} & {
            mount["name"] for mount in migrator["volumeMounts"]
        } == {"db-trust"}

        restored = _row_counts(connection, tables)
        for table in tables:
            if table not in RESTORE_UNCOMPARED:
                assert restored[table] == expected[table], table
        assert restored["audit_events"] >= expected["audit_events"]
        imports = connection.execute(
            "SELECT count(*) FROM audit_events WHERE event_type = 'db.import'"
        ).fetchone()
        assert imports is not None and imports[0] >= 1

        deployment = required_value(lifecycle, "unifiedApiDeployment")
        contract.kubectl(
            "rollout", "restart", f"deployment/{deployment}", "--namespace", namespace
        )
        long_tool(
            "kubectl",
            "--context",
            contract.context,
            "--kubeconfig",
            contract.kubeconfig,
            "rollout",
            "status",
            f"deployment/{deployment}",
            "--namespace",
            namespace,
            "--timeout=600s",
            timeout=660,
        )
        second_pod, terminated, line = _restore_status(integration_env)
        assert second_pod["metadata"]["name"] != pod["metadata"]["name"]
        assert terminated["exitCode"] == 0, terminated
        skipped = re.compile(
            r"first-run-restore outcome=SKIPPED reason=already_restored "
            r"non_empty_tables=\d+"
        )
        assert skipped.fullmatch(terminated["message"].strip()), terminated["message"]
        assert skipped.fullmatch(line), line
        assert _row_counts(connection, tables) == restored
        again = connection.execute(
            "SELECT count(*) FROM audit_events WHERE event_type = 'db.import'"
        ).fetchone()
        assert again == imports
    finally:
        # The claim holds personal data, and a deleted claim would block scheduling while the value stays on.
        helm_upgrade(
            contract,
            chart_dir,
            "--set",
            f"{RESTORE_VALUES}.enabled=false",
            "--set",
            f"{RESTORE_VALUES}.bundle.existingClaim=",
            "--set-json",
            f"{RESTORE_VALUES}.trustedKeys=[]",
            "--set-string",
            f"{RESTORE_VALUES}.bundleManifestSha256=",
            "--set-string",
            f"{RESTORE_VALUES}.roleGrantsSha256=",
        )
        contract.kubectl(
            "delete",
            "persistentvolumeclaim",
            RESTORE_PVC,
            "--namespace",
            namespace,
            "--ignore-not-found",
            "--wait=false",
            check=False,
        )
        contract.kubectl(
            "delete",
            "configmap",
            RESTORE_SOURCE_MAP,
            "--namespace",
            namespace,
            "--ignore-not-found",
            check=False,
        )


def _ready_master_pod(
    contract: ClusterContract, namespace: str, db_service: str
) -> dict[str, Any] | None:
    result = contract.kubectl(
        "get",
        "pods",
        "--namespace",
        namespace,
        "--selector",
        f"cluster-name={db_service},spilo-role=master",
        "-o",
        "json",
    )
    items = json.loads(result.stdout).get("items", [])
    for pod in items:
        if pod["metadata"].get("deletionTimestamp"):
            continue
        status = pod.get("status", {})
        if status.get("phase") != "Running":
            continue
        conditions = status.get("conditions", [])
        if any(
            cond.get("type") == "Ready" and cond.get("status") == "True"
            for cond in conditions
        ):
            return pod
    return None


# Intentionally deletes the master pod; keep it after earlier tests that rely on
# per-test database_endpoint forwards.
def test_postgres_operator_has_narrowed_rights_and_recovers_database_pod(
    integration_env: IntegrationEnvironment,
) -> None:
    contract = integration_env.contract
    provider_manifest = contract.manifest(
        contract.provider_release, contract.provider_namespace
    )
    operator_deployments = [
        item for item in provider_manifest if item["kind"] == "Deployment"
    ]
    assert len(operator_deployments) == 1, operator_deployments
    deployment = operator_deployments[0]
    pod_spec = deployment["spec"]["template"]["spec"]
    service_account = pod_spec.get("serviceAccountName") or pod_spec.get(
        "serviceAccount"
    )
    assert service_account, deployment

    subject = f"system:serviceaccount:{contract.provider_namespace}:{service_account}"
    for target_namespace in ("kube-system", "default"):
        for verb, resource, subresource in (
            ("create", "statefulsets.apps", None),
            ("get", "secrets", None),
            ("list", "secrets", None),
            ("create", "pods", "exec"),
        ):
            args = ["auth", "can-i", verb, resource]
            if subresource is not None:
                args.append(f"--subresource={subresource}")
            args.extend(("--namespace", target_namespace, "--as", subject))
            result = contract.kubectl(*args, check=False)
            assert result.returncode == 1, (
                target_namespace,
                verb,
                resource,
                subresource,
                result.stdout,
                result.stderr,
            )
            assert result.stdout.strip() == "no", (
                target_namespace,
                verb,
                resource,
                subresource,
                result.stdout,
                result.stderr,
            )

    exec_allowed = contract.kubectl(
        "auth",
        "can-i",
        "create",
        "pods",
        "--subresource=exec",
        "--namespace",
        contract.namespace,
        "--as",
        subject,
        check=False,
    )
    assert exec_allowed.returncode == 0, (
        contract.namespace,
        exec_allowed.stdout,
        exec_allowed.stderr,
    )
    assert exec_allowed.stdout.strip() == "yes", (
        contract.namespace,
        exec_allowed.stdout,
        exec_allowed.stderr,
    )

    db_service = required_value(integration_env.lifecycle, "databaseService")
    original = _ready_master_pod(contract, contract.namespace, db_service)
    assert original is not None, f"no Running Ready master pod for {db_service}"
    original_name = original["metadata"]["name"]
    original_uid = original["metadata"]["uid"]

    contract.kubectl(
        "delete",
        "pod",
        original_name,
        "--namespace",
        contract.namespace,
        "--wait=false",
    )

    deadline = time.monotonic() + 240.0
    recovered = None
    while time.monotonic() < deadline:
        candidate = _ready_master_pod(contract, contract.namespace, db_service)
        if candidate is not None and candidate["metadata"]["uid"] != original_uid:
            recovered = candidate
            break
        time.sleep(2.0)
    assert recovered is not None, (
        f"master pod for {db_service} did not recover with a new UID"
    )

    match_labels = deployment["spec"]["selector"]["matchLabels"]
    selector = ",".join(f"{key}={value}" for key, value in match_labels.items())
    logs = contract.kubectl(
        "logs",
        "--namespace",
        contract.provider_namespace,
        "--selector",
        selector,
        "--all-containers=true",
        "--tail=-1",
    ).stdout
    assert logs.strip(), "postgres-operator produced no logs"
    forbidden_lines = [
        line for line in logs.splitlines() if "forbidden" in line.lower()
    ]
    assert not forbidden_lines, forbidden_lines

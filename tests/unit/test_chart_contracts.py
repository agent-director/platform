"""Independent rendered contracts; these tests never deploy or run containers."""

import base64
import hashlib
import json
import re
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization

Manifest = dict[str, Any]
EMPTY_ITEMS: tuple[object, ...] = ()
RELEASE = "raven"
NAMESPACE = "lab-two"


def render(
    chart: Path,
    settings: Mapping[str, str | int | bool | None] | None = None,
    string_settings: Mapping[str, str] | None = None,
    *,
    namespace: str = NAMESPACE,
) -> list[Manifest]:
    command = ["helm", "template", RELEASE, str(chart), "--namespace", namespace]
    for key, value in (settings or {}).items():
        if value is None:
            serialized = "null"
        elif isinstance(value, bool):
            serialized = str(value).lower()
        else:
            serialized = str(value)
        command.extend(["--set", f"{key}={serialized}"])
    for key, value in (string_settings or {}).items():
        command.extend(["--set-string", f"{key}={value}"])
    result = subprocess.run(command, text=True, capture_output=True, check=True)
    return [document for document in yaml.safe_load_all(result.stdout) if document]


def resource(documents: list[Manifest], kind: str, name: str) -> Manifest:
    return next(
        document
        for document in documents
        if document["kind"] == kind and document["metadata"]["name"] == name
    )


def environment(container: Manifest) -> dict[str, Any]:
    return {
        item["name"]: item.get("value", item.get("valueFrom"))
        for item in container.get("env", EMPTY_ITEMS)
    }


def test_default_profile_renders_backing_and_full_temporal(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    assert all(
        document["metadata"]["labels"]["app.kubernetes.io/instance"] == RELEASE
        for document in documents
        if document["kind"] == "Deployment"
        and "app.kubernetes.io/instance" in document["metadata"].get("labels", {})
    )
    postgres = resource(documents, "postgresql", "raven-db")
    assert postgres["spec"]["databases"]["agent_substrate"] == "agent_substrate"
    assert all(not flags for flags in postgres["spec"]["users"].values()), (
        "Application database roles must not be superusers"
    )
    resource(documents, "ServiceAccount", "raven-platform-temporal-schema")
    resource(documents, "Secret", "raven-db-tls")
    trust = resource(documents, "ConfigMap", "raven-db-trust")
    assert set(trust["data"]) == {"ca.crt"}
    assert "PRIVATE KEY" not in trust["data"]["ca.crt"]
    resource(documents, "Deployment", "raven-platform-workers")
    resource(documents, "Deployment", "raven-platform-langfuse")
    resource(documents, "Deployment", "platform-temporal-frontend")


def test_nondefault_names_ports_and_consumers(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir),
        {
            "fullnameOverride": "control-plane",
            "temporal.enabled": False,
            "temporalDev.enabled": True,
            "workers.enabled": True,
            "unifiedApi.service.port": 8189,
            "frontend.service.port": 3339,
            "litellm.service.port": 4149,
            "rustfs.service.port": 9199,
            "langfuse.service.port": 3439,
            "temporalDev.service.port": 7339,
            "workers.health.port": 8099,
            "workers.temporalNamespace": "tenant-one",
            "workers.taskQueue": "queue-one",
        },
    )
    for component, port in (
        ("unified-api", 8189),
        ("frontend", 3339),
        ("litellm", 4149),
        ("rustfs", 9199),
        ("langfuse", 3439),
        ("temporal-dev", 7339),
    ):
        service = resource(documents, "Service", f"control-plane-{component}")
        deployment = resource(documents, "Deployment", f"control-plane-{component}")
        container = deployment["spec"]["template"]["spec"]["containers"][0]
        assert service["spec"]["ports"][0]["port"] == port
        assert any(entry["containerPort"] == port for entry in container["ports"])
    litellm = resource(documents, "Deployment", "control-plane-litellm")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert litellm["args"][litellm["args"].index("--port") + 1] == "4149"
    rustfs = resource(documents, "Deployment", "control-plane-rustfs")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert environment(rustfs)["RUSTFS_ADDRESS"] == ":9199"
    langfuse = resource(documents, "Deployment", "control-plane-langfuse")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert environment(langfuse)["PORT"] == "3439"
    assert (
        environment(langfuse)["NEXTAUTH_URL"]
        == "http://control-plane-langfuse.lab-two.svc.cluster.local:3439"
    )
    api = resource(documents, "Deployment", "control-plane-unified-api")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert environment(api)["UVICORN_PORT"] == "8189"
    assert (
        environment(api)["LITELLM_URL"]
        == "http://control-plane-litellm.lab-two.svc.cluster.local:4149"
    )
    assert environment(api)["ADMIN_ALLOWLIST_PATH"] == "/etc/unified-api/allowlist.yaml"
    frontend = resource(documents, "Deployment", "control-plane-frontend")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert environment(frontend)["PORT"] == "3339"
    assert "NEXT_PUBLIC_API_URL" not in environment(frontend)
    worker = resource(documents, "Deployment", "control-plane-workers")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert (
        environment(worker)["UNIFIED_API_URL"]
        == "http://control-plane-unified-api.lab-two.svc.cluster.local:8189"
    )
    assert (
        environment(worker)["TEMPORAL_URL"]
        == "control-plane-temporal-dev.lab-two.svc.cluster.local:7339"
    )
    assert environment(worker)["TEMPORAL_NAMESPACE"] == "tenant-one"
    assert environment(worker)["TEMPORAL_TASK_QUEUE"] == "queue-one"
    assert environment(worker)["WORKER_HEALTH_PORT"] == "8099"
    worker_policy = resource(documents, "NetworkPolicy", "control-plane-workers-netpol")
    assert {7339, 8189, 4149} <= {
        entry["port"]
        for rule in worker_policy["spec"]["egress"]
        for entry in rule.get("ports", EMPTY_ITEMS)
    }
    cli = resource(documents, "Deployment", "control-plane-temporal-dev")["spec"][
        "template"
    ]["spec"]["containers"][0]
    dev_image = yaml.safe_load((Path(chart_dir) / "values.yaml").read_text())[
        "temporalDev"
    ]["image"]
    assert dev_image["repository"] == "temporalio/admin-tools"
    assert re.fullmatch(r"[\w.-]+@sha256:[0-9a-f]{64}", dev_image["tag"])
    assert cli["image"] == f"{dev_image['repository']}:{dev_image['tag']}"
    assert cli["args"][cli["args"].index("--port") + 1] == "7339"
    assert cli["args"][cli["args"].index("--db-filename") + 1] == "/scratch/temporal.db"
    assert cli["args"][cli["args"].index("--namespace") + 1] == "tenant-one"


def test_full_temporal_uses_v1_sql_datastores_without_hooks(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir),
        {
            "fullnameOverride": "control-plane",
            "temporal.server.frontend.service.port": 7338,
        },
    )
    config = resource(documents, "ConfigMap", "platform-temporal-config")
    rendered_config = config["data"]["config_template.yaml"]
    for expected in (
        "defaultStore: default",
        "visibilityStore: visibility",
        "pluginName: postgres12",
        "connectAddr: platform-db.platform.svc.cluster.local:5432",
        "databaseName: temporal",
        "databaseName: temporal_visibility",
        "serverName: platform-db.platform.svc.cluster.local",
        "caFile: /etc/db-trust/ca.crt",
    ):
        assert expected in rendered_config
    assert "existingSecret:" not in rendered_config
    assert "driver: sql" not in rendered_config
    jobs = [
        doc
        for doc in documents
        if doc["kind"] == "Job" and "temporal" in doc["metadata"]["name"]
    ]
    assert len(jobs) == 2
    assert all(
        "helm.sh/hook" not in job["metadata"].get("annotations", {}) for job in jobs
    )


@pytest.mark.parametrize(
    "settings,error",
    [
        ({"temporal.enabled": True, "temporalDev.enabled": True}, "mutually exclusive"),
        (
            {
                "temporal.enabled": False,
                "temporalDev.enabled": False,
                "workers.enabled": True,
            },
            "requires one Temporal profile",
        ),
        ({"frontend.service.port": 70000}, "between 1 and 65535"),
        ({"workers.health.port": 0}, "between 1 and 65535"),
        ({"workers.health.port": 70000}, "between 1 and 65535"),
        ({"temporal.server.frontend.service.port": 70000}, "between 1 and 65535"),
        ({"database.port": 5544}, "Spilo listener"),
        ({"database.substrateUser": "postgres"}, "distinct non-system SQL role"),
        ({"database.substrateDatabase": "postgres"}, "distinct application database"),
        ({"rustfs.snapshotBucket": "Invalid_Bucket"}, "rustfs.snapshotBucket"),
        ({"rustfs.bucketInit.region": "US_EAST_1"}, "rustfs.bucketInit.region"),
        ({"rustfs.bucketInit.region": "eu-west-1"}, "rustfs.bucketInit.region"),
    ],
)
def test_invalid_profiles_fail(
    chart_dir: str, settings: dict[str, Any], error: str
) -> None:
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(Path(chart_dir), settings)
    assert error in captured.value.stderr


def test_substrate_service_tls_database_and_policy_alignment(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    documents = render(
        substrate,
        {
            "ateapi.service.port": 51159,
            "platformNamespace": "backing",
            "database.host": "raven-db",
            "database.user": "sandbox_role",
            "database.name": "sandbox_state",
            "database.port": 5549,
            "database.trustConfigMap": "raven-db-trust",
            "rustfs.host": "raven-platform-rustfs",
            "rustfs.port": 9195,
            "global.apiServerCIDRs[0]": "10.20.0.1/32",
        },
    )
    service_name = "raven-agent-substrate-ateapi"
    service = resource(documents, "Service", service_name)
    assert service["spec"]["ports"] == [
        {
            "port": 51159,
            "targetPort": "grpc",
            "name": "grpc",
        }
    ]
    api_deployment = resource(documents, "Deployment", service_name)
    api = api_deployment["spec"]["template"]["spec"]
    assert api["terminationGracePeriodSeconds"] == 40
    api_annotations = api_deployment["spec"]["template"]["metadata"]["annotations"]
    assert api_annotations["checksum/config"]
    container = api["containers"][0]
    assert "--grpc-listen-addr=0.0.0.0:51159" in container["args"]
    assert "--grpc-server-cred-bundle=/etc/tls/bundle.pem" in container["args"]
    assert "--pod-identity-ca-certs=/etc/tls/ca.crt" in container["args"]
    for expected_flag in (
        "--config-file=/etc/ateapi/apiconfig.textproto",
        "--health-listen-addr=:9091",
        "--metrics-listen-addr=:9090",
        "--authz-bootstrap-owners=system:serviceaccount:lab-two:raven-agent-substrate-admin",
        "--actor-jwt-issuer=https://raven-agent-substrate-idp.lab-two.svc",
        "--snapshot-location=s3://substrate-snapshots",
        "--controller-spiffe-id=spiffe://cluster.local/ns/lab-two/sa/raven-agent-substrate-controller",
        "--api-server-sidecar-spiffe-id=spiffe://cluster.local/ns/lab-two/sa/raven-agent-substrate-api",
        "--ingress-router-spiffe-id=spiffe://cluster.local/ns/lab-two/sa/atenet-router",
        "--egress-gateway-spiffe-id=spiffe://cluster.local/ns/lab-two/sa/atenet-egress",
        "--atelet-client-cred-bundle=/etc/tls/bundle.pem",
        "--objectstore-plugin-socket=/run/objectstore-plugin/control.sock",
        "--drain-delay=13s",
        "--drain-timeout=15s",
    ):
        assert expected_flag in container["args"]
    assert container["ports"] == [
        {"containerPort": 51159, "name": "grpc"},
        {"containerPort": 9090, "name": "prometheus"},
        {"containerPort": 9091, "name": "health"},
    ]
    assert container["startupProbe"]["httpGet"] == {
        "path": "/healthz",
        "port": "health",
    }
    assert container["livenessProbe"]["httpGet"] == {
        "path": "/healthz",
        "port": "health",
    }
    assert container["readinessProbe"]["httpGet"] == {
        "path": "/readyz",
        "port": "health",
    }
    api_env = environment(container)
    assert "ATE_STORAGE_BACKEND" not in api_env
    assert not any(key.startswith("AWS_") for key in api_env)
    assert (
        api_env["PGUSER"]["secretKeyRef"]["name"]
        == "sandbox-role.raven-db.credentials.postgresql.acid.zalan.do"
    )
    assert api_env["PGPASSWORD"] == {
        "secretKeyRef": {
            "name": "sandbox-role.raven-db.credentials.postgresql.acid.zalan.do",
            "key": "password",
        }
    }
    assert api_env["POSTGRES_URL"] == (
        "postgres://$(PGUSER)@raven-db.backing.svc.cluster.local:5549/sandbox_state"
        "?sslmode=verify-full&sslrootcert=/etc/db-trust/ca.crt&connect_timeout=10"
    )
    assert "$(PGPASSWORD)" not in " ".join(container["args"])
    assert (
        "--postgres-read-write-connection-string=$(POSTGRES_URL)" in container["args"]
    )
    assert "--postgres-owner-connection-string=$(POSTGRES_URL)" in container["args"]
    assert "--postgres-read-write-role=sandbox_role" in container["args"]
    assert "--postgres-owner-role=sandbox_role" in container["args"]

    apiconfig = resource(documents, "ConfigMap", "raven-agent-substrate-apiconfig")
    assert 'level: "info"' in apiconfig["data"]["apiconfig.textproto"]
    tls_secret = resource(documents, "Secret", "raven-agent-substrate-tls")
    assert "jwt.pem" not in tls_secret["data"]
    raw_auth_yaml = base64.b64decode(tls_secret["data"]["auth.yaml"]).decode("utf-8")
    assert "actorIdentityJWTProvider" not in raw_auth_yaml
    auth_config = yaml.safe_load(raw_auth_yaml)
    assert auth_config["jwtProviders"] == [
        {
            "name": "cluster-idp",
            "issuer": "https://raven-agent-substrate-idp.lab-two.svc",
            "audiences": ["agent-substrate"],
            "certificateAuthorityFile": "/etc/tls/ca.crt",
        }
    ]

    objectstore_plugin = api["initContainers"][0]
    assert objectstore_plugin["name"] == "objectstore-plugin"
    assert objectstore_plugin["restartPolicy"] == "Always"
    assert "--socket=/run/objectstore-plugin/control.sock" in objectstore_plugin["args"]
    assert not any(
        arg.startswith("--exchange-listen") for arg in objectstore_plugin["args"]
    )
    assert "ports" not in objectstore_plugin
    for probe_name in ("startupProbe", "readinessProbe", "livenessProbe"):
        assert objectstore_plugin[probe_name]["timeoutSeconds"] == 5
    plugin_sc = objectstore_plugin["securityContext"]
    assert plugin_sc["allowPrivilegeEscalation"] is False
    assert plugin_sc["readOnlyRootFilesystem"] is True
    assert plugin_sc["capabilities"]["drop"] == ["ALL"]
    assert "runAsUser" not in plugin_sc
    plugin_volume = next(
        vol for vol in api["volumes"] if vol["name"] == "objectstore-plugin"
    )
    assert plugin_volume["emptyDir"] == {"medium": "Memory", "sizeLimit": "1Mi"}
    assert objectstore_plugin["volumeMounts"] == [
        {"name": "objectstore-plugin", "mountPath": "/run/objectstore-plugin"}
    ]
    plugin_env = environment(objectstore_plugin)
    assert plugin_env["ATE_STORAGE_BACKEND"] == "s3"
    assert (
        plugin_env["AWS_ENDPOINT_URL_S3"]
        == "http://raven-platform-rustfs.backing.svc.cluster.local:9195"
    )
    assert plugin_env["AWS_ACCESS_KEY_ID"] == {
        "secretKeyRef": {"name": "platform-rustfs-auth", "key": "accessKey"}
    }
    assert plugin_env["AWS_SECRET_ACCESS_KEY"] == {
        "secretKeyRef": {"name": "platform-rustfs-auth", "key": "secretKey"}
    }
    assert plugin_env["OTEL_TRACES_EXPORTER"] == "none"
    assert not any(key.startswith("PG") or key == "POSTGRES_URL" for key in plugin_env)

    controller_deployment = resource(
        documents, "Deployment", "raven-agent-substrate-atecontroller"
    )
    assert "annotations" not in controller_deployment["metadata"]
    controller_pod = controller_deployment["spec"]["template"]["spec"]
    assert "initContainers" not in controller_pod
    controller = controller_pod["containers"][0]
    assert "--dns-egress-policy=enforce-in-atunnel" in controller["args"]
    assert "--atelet-service-account=atelet" in controller["args"]
    controller_env = environment(controller)
    assert controller_env["OTEL_METRICS_EXPORTER"] == "prometheus"
    assert controller_env["OTEL_TRACES_EXPORTER"] == "none"
    assert controller["ports"] == [{"containerPort": 8080, "name": "metrics"}]
    assert controller["readinessProbe"]["httpGet"] == {
        "path": "/metrics",
        "port": "metrics",
    }
    assert controller["livenessProbe"]["httpGet"] == {
        "path": "/metrics",
        "port": "metrics",
    }

    role = resource(documents, "Role", "raven-agent-substrate-egress-secret-reader")
    assert role["metadata"]["namespace"] == NAMESPACE
    assert role["rules"][0]["resources"] == ["secrets"]
    assert role["rules"][0]["resourceNames"] == ["egress-mitm-ca-pool"]
    assert role["rules"][1] == {
        "apiGroups": ["discovery.k8s.io"],
        "resources": ["endpointslices"],
        "verbs": ["get", "list", "watch"],
    }
    api_observer = resource(
        documents, "ClusterRole", "raven-agent-substrate-api-observer"
    )
    assert {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get"]} in (
        api_observer["rules"]
    )
    assert "sandboxconfigs" not in {
        res for rule in api_observer["rules"] for res in rule["resources"]
    }
    controller_core = resource(
        documents, "ClusterRole", "raven-agent-substrate-controller-core"
    )
    assert {
        "apiGroups": ["certificates.k8s.io"],
        "resources": ["clustertrustbundles"],
        "resourceNames": ["egress-mitm.ate.dev:mitm:primary-bundle"],
        "verbs": ["update", "patch", "delete"],
    } in controller_core["rules"]
    assert {
        "apiGroups": ["certificates.k8s.io"],
        "resources": ["signers"],
        "resourceNames": ["egress-mitm.ate.dev/mitm"],
        "verbs": ["attest"],
    } in controller_core["rules"]
    assert {
        "apiGroups": ["apps"],
        "resources": ["replicasets"],
        "verbs": ["get"],
    } in controller_core["rules"]
    assert {
        "apiGroups": ["events.k8s.io"],
        "resources": ["events"],
        "verbs": ["create", "patch"],
    } in controller_core["rules"]
    controller_resources = {
        res for rule in controller_core["rules"] for res in rule["resources"]
    }
    assert "actortemplates" not in controller_resources
    assert "csidriverconfigs" not in controller_resources
    workload_manager = resource(
        documents, "Role", "raven-agent-substrate-workload-manager"
    )
    assert {
        "apiGroups": [""],
        "resources": ["serviceaccounts"],
        "verbs": ["create"],
    } in workload_manager["rules"]
    assert {
        "apiGroups": [""],
        "resources": ["serviceaccounts"],
        "resourceNames": ["ateworker"],
        "verbs": ["patch"],
    } in workload_manager["rules"]
    assert all(
        "secrets" not in rule["resources"]
        for document in documents
        if document["kind"] == "ClusterRole"
        for rule in document["rules"]
    )


def assert_substrate_bundle_matches_pinned_loader(secret: Manifest) -> None:
    data = {name: base64.b64decode(value) for name, value in secret["data"].items()}
    bundle = data["bundle.pem"]
    assert re.findall(rb"-----BEGIN ([A-Z ]+)-----", bundle) == [
        b"PRIVATE KEY",
        b"CERTIFICATE",
        b"CERTIFICATE",
    ]
    assert bundle == b"\n".join([data["tls.key"], data["tls.crt"], data["ca.crt"]])
    key = serialization.load_pem_private_key(data["tls.key"], password=None)
    assert (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        == data["tls.key"]
    )
    leaf, authority = x509.load_pem_x509_certificates(bundle)
    assert leaf.public_bytes(serialization.Encoding.PEM) == data["tls.crt"]
    assert authority.public_bytes(serialization.Encoding.PEM) == data["ca.crt"]
    leaf.verify_directly_issued_by(authority)


def substrate_tls_checksums(documents: list[Manifest]) -> dict[str, str]:
    checksums: dict[str, str] = {}
    for component in ("ateapi", "atecontroller"):
        metadata = resource(
            documents, "Deployment", f"raven-agent-substrate-{component}"
        )["spec"]["template"]["metadata"]
        checksums[component] = metadata.get("annotations", {}).get("checksum/tls", "")
    return checksums


def assert_substrate_tls_checksums_match_secret(documents: list[Manifest]) -> None:
    secret = resource(documents, "Secret", "raven-agent-substrate-tls")
    data = json.dumps(secret["data"], sort_keys=True, separators=(",", ":"))
    expected = hashlib.sha256(data.encode()).hexdigest()
    assert substrate_tls_checksums(documents) == {
        "ateapi": expected,
        "atecontroller": expected,
    }


@pytest.mark.parametrize("secret_template", ["secret-tls.yaml", "000-secret-tls.yaml"])
def test_substrate_bundle_matches_pinned_pkcs8_loader(
    chart_dir: str, tmp_path: Path, secret_template: str
) -> None:
    chart = tmp_path / "agent-substrate"
    shutil.copytree(Path(chart_dir).parent / "agent-substrate", chart)
    if secret_template != "secret-tls.yaml":
        (chart / "templates" / "secret-tls.yaml").rename(
            chart / "templates" / secret_template
        )
    documents = render(chart)
    assert_substrate_bundle_matches_pinned_loader(
        resource(documents, "Secret", "raven-agent-substrate-tls")
    )
    assert_substrate_tls_checksums_match_secret(documents)


def test_substrate_metadata_matches_selected_source_version(chart_dir: str) -> None:
    metadata = yaml.safe_load(
        (Path(chart_dir).parent / "agent-substrate" / "Chart.yaml").read_text()
    )
    source = (
        Path(__file__).absolute().parents[2]
        / "images"
        / "agent-substrate"
        / "Dockerfile"
    ).read_text()
    selected = re.search(r"^ARG AGENT_SUBSTRATE_VERSION=(\S+)$", source, re.MULTILINE)
    assert selected is not None
    assert metadata["appVersion"] == selected.group(1).removeprefix("v")


def test_provider_spilo_identity_can_read_group_owned_tls(chart_dir: str) -> None:
    values = yaml.safe_load(
        (Path(chart_dir).parent / "postgres-operator-values.yaml").read_text()
    )
    configuration = values["configKubernetes"]
    assert configuration["enable_readiness_probe"] is True
    assert configuration["spilo_runasuser"] == 101
    assert configuration["spilo_runasgroup"] == 103
    assert configuration["spilo_fsgroup"] == 103


def test_chart_values_use_renovate_compatible_image_mappings(chart_dir: str) -> None:
    charts_root = Path(chart_dir).parent

    def check_images(node: Any, path: str = "") -> None:
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            current = f"{path}.{key}" if path else key
            if key == "image":
                assert isinstance(value, dict), (
                    f"{current} must be a {{repository, tag}} mapping for Renovate helm-values"
                )
                if path.startswith("platform/"):
                    assert not current.endswith(".global.image"), (
                        f"{current} must not use a global image prefix in platform values"
                    )
                    assert {"repository", "tag"} <= set(value), (
                        f"{current} must define repository and tag"
                    )
                    assert "/" in str(value["repository"]).removeprefix("ghcr.io/"), (
                        f"{current}.repository must be a complete image path, not a registry/org prefix"
                    )
                else:
                    assert "repository" in value or "tag" in value, (
                        f"{current} must define repository or tag"
                    )
            else:
                check_images(value, current)

    for values_file in sorted(charts_root.glob("*/values*.yaml")):
        rel = f"{values_file.parent.name}/{values_file.name}"
        check_images(yaml.safe_load(values_file.read_text()), rel)


def test_rustfs_bucket_init_job_contract(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    jobs = [
        doc
        for doc in documents
        if doc["kind"] == "Job"
        and doc["metadata"]["name"] == f"{RELEASE}-platform-rustfs-bucket-init"
    ]
    assert len(jobs) == 1
    job = jobs[0]
    annotations = job["metadata"]["annotations"]
    assert annotations["helm.sh/hook"] == "post-install,post-upgrade"
    assert annotations["helm.sh/hook-delete-policy"] == "before-hook-creation"

    expected_labels = {
        "app": "rustfs-bucket-init",
        "app.kubernetes.io/instance": RELEASE,
    }
    assert job["metadata"]["labels"] == expected_labels
    pod_template = job["spec"]["template"]
    assert pod_template["metadata"]["labels"] == expected_labels

    pod_spec = pod_template["spec"]
    assert pod_spec["automountServiceAccountToken"] is False
    container = pod_spec["containers"][0]
    security_context = container["securityContext"]
    assert security_context["readOnlyRootFilesystem"] is True
    assert security_context["allowPrivilegeEscalation"] is False
    assert security_context["capabilities"]["drop"] == ["ALL"]

    assert "@sha256:" in container["image"]
    assert not container["image"].endswith(":latest")

    env = environment(container)
    assert env["BUCKET"] == "substrate-snapshots"
    assert env["AWS_EC2_METADATA_DISABLED"] == "true"
    assert env["AWS_REGION"] == "us-east-1"
    assert env["AWS_ENDPOINT_URL"] == (
        f"http://{RELEASE}-platform-rustfs.{NAMESPACE}.svc.cluster.local:9000"
    )
    assert env["HOME"] == "/tmp"
    assert env["AWS_ACCESS_KEY_ID"] == {
        "secretKeyRef": {
            "name": f"{RELEASE}-platform-rustfs-auth",
            "key": "accessKey",
        }
    }
    assert env["AWS_SECRET_ACCESS_KEY"] == {
        "secretKeyRef": {
            "name": f"{RELEASE}-platform-rustfs-auth",
            "key": "secretKey",
        }
    }

    custom_docs = render(
        Path(chart_dir),
        {
            "fullnameOverride": "custom-plat",
            "rustfs.service.port": 9199,
            "rustfs.snapshotBucket": "custom-snaps",
        },
    )
    custom_job = resource(custom_docs, "Job", "custom-plat-rustfs-bucket-init")
    custom_env = environment(custom_job["spec"]["template"]["spec"]["containers"][0])
    assert custom_env["BUCKET"] == "custom-snaps"
    assert (
        custom_env["AWS_ENDPOINT_URL"]
        == f"http://custom-plat-rustfs.{NAMESPACE}.svc.cluster.local:9199"
    )
    assert custom_env["AWS_ACCESS_KEY_ID"] == {
        "secretKeyRef": {"name": "custom-plat-rustfs-auth", "key": "accessKey"}
    }
    assert custom_env["AWS_SECRET_ACCESS_KEY"] == {
        "secretKeyRef": {"name": "custom-plat-rustfs-auth", "key": "secretKey"}
    }


def test_rustfs_bucket_init_omitted_when_rustfs_disabled(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"rustfs.enabled": False})
    jobs = [
        doc
        for doc in documents
        if doc["kind"] == "Job" and "rustfs-bucket-init" in doc["metadata"]["name"]
    ]
    assert jobs == []


def test_substrate_snapshot_location_matches_platform_rustfs_bucket(
    chart_dir: str,
) -> None:
    charts_root = Path(chart_dir).parent
    platform_values = yaml.safe_load(
        (charts_root / "platform" / "values.yaml").read_text()
    )
    substrate_values = yaml.safe_load(
        (charts_root / "agent-substrate" / "values.yaml").read_text()
    )
    assert (
        urlparse(substrate_values["ateapi"]["snapshotLocation"]).netloc
        == platform_values["rustfs"]["snapshotBucket"]
    )


def test_substrate_crds_serve_v1_only(chart_dir: str) -> None:
    crds_dir = Path(chart_dir).parent / "agent-substrate" / "crds"
    crd_files = sorted(crds_dir.glob("*.yaml"))
    assert len(crd_files) == 3
    for crd_file in crd_files:
        crd = yaml.safe_load(crd_file.read_text(encoding="utf-8"))
        version_names = [entry["name"] for entry in crd["spec"]["versions"]]
        assert "v1" in version_names
        assert "v1alpha1" not in version_names
        v1_entry = next(
            entry for entry in crd["spec"]["versions"] if entry["name"] == "v1"
        )
        assert v1_entry["served"] is True
        assert v1_entry["storage"] is True


def test_substrate_validating_admission_policy_toggle(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    enabled_docs = render(substrate)
    policy = resource(
        enabled_docs,
        "ValidatingAdmissionPolicy",
        "raven-agent-substrate-sandboxconfig-assets",
    )
    assert policy["spec"]["failurePolicy"] == "Fail"
    binding = resource(
        enabled_docs,
        "ValidatingAdmissionPolicyBinding",
        "raven-agent-substrate-sandboxconfig-assets",
    )
    assert binding["spec"]["policyName"] == "raven-agent-substrate-sandboxconfig-assets"

    disabled_docs = render(substrate, {"admissionPolicy.enabled": False})
    assert not any(
        doc["kind"] in {"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}
        for doc in disabled_docs
    )


def test_substrate_postgres_pool_max_conns_contract(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    default_docs = render(substrate)
    api = resource(default_docs, "Deployment", "raven-agent-substrate-ateapi")["spec"][
        "template"
    ]["spec"]["containers"][0]
    pool_args = [
        arg for arg in api["args"] if arg.startswith("--postgres-pool-max-conns=")
    ]
    assert pool_args == ["--postgres-pool-max-conns=8"]
    assert "ATE_API_POSTGRES_POOL_MAX_CONNS" not in environment(api)
    for expected in (
        "--grpc-listen-addr=0.0.0.0:50051",
        "--postgres-read-write-connection-string=$(POSTGRES_URL)",
        "--postgres-owner-connection-string=$(POSTGRES_URL)",
        "--postgres-read-write-role=agent_substrate",
        "--postgres-owner-role=agent_substrate",
        "--grpc-server-cred-bundle=/etc/tls/bundle.pem",
        "--pod-identity-ca-certs=/etc/tls/ca.crt",
        "--authentication-config=/etc/tls/auth.yaml",
        "--actor-id-ca-pool=/etc/tls/empty.json",
        "--actor-id-jwt-pool=/etc/tls/empty.json",
    ):
        assert expected in api["args"]

    custom_docs = render(substrate, {"ateapi.postgres.poolMaxConns": 16})
    custom_api = resource(custom_docs, "Deployment", "raven-agent-substrate-ateapi")[
        "spec"
    ]["template"]["spec"]["containers"][0]
    assert "--postgres-pool-max-conns=16" in custom_api["args"]


@pytest.mark.parametrize(
    "settings,string_settings",
    [
        ({"ateapi.postgres.poolMaxConns": 0}, None),
        ({"ateapi.postgres.poolMaxConns": 3}, None),
        ({"ateapi.postgres.poolMaxConns": -1}, None),
        (None, {"ateapi.postgres.poolMaxConns": "8"}),
    ],
)
def test_substrate_postgres_pool_max_conns_validation(
    chart_dir: str,
    settings: Mapping[str, str | int | bool | None] | None,
    string_settings: Mapping[str, str] | None,
) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, settings, string_settings)
    assert "ateapi.postgres.poolMaxConns must be an integer >= 4" in (
        captured.value.stderr
    )


def test_substrate_otel_egress_and_guards(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    default_docs = render(substrate)
    for component in ("ateapi", "atecontroller"):
        policy = resource(
            default_docs, "NetworkPolicy", f"raven-agent-substrate-{component}"
        )
        assert not any(
            peer.get("namespaceSelector", {})
            .get("matchLabels", {})
            .get("kubernetes.io/metadata.name")
            == "monitoring"
            for rule in policy["spec"]["egress"]
            for peer in rule.get("to", ())
        )

    otlp_docs = render(
        substrate,
        {
            "otel.otlpEndpoint": "http://collector.monitoring.svc:4317",
            "otel.egress.namespace": "monitoring",
            "otel.tracesExporter": "otlp",
            "otel.metricsExporter": r"prometheus\,otlp",
            "otel.egress.port": 4317,
        },
    )
    expected_rule = {
        "to": [
            {
                "namespaceSelector": {
                    "matchLabels": {"kubernetes.io/metadata.name": "monitoring"}
                }
            }
        ],
        "ports": [{"protocol": "TCP", "port": 4317}],
    }
    for component in ("ateapi", "atecontroller"):
        policy = resource(
            otlp_docs, "NetworkPolicy", f"raven-agent-substrate-{component}"
        )
        assert expected_rule in policy["spec"]["egress"]

    otlp_api_spec = resource(otlp_docs, "Deployment", "raven-agent-substrate-ateapi")[
        "spec"
    ]["template"]["spec"]
    otlp_api_env = environment(otlp_api_spec["containers"][0])
    assert otlp_api_env["OTEL_EXPORTER_OTLP_ENDPOINT"] == (
        "http://collector.monitoring.svc:4317"
    )
    assert otlp_api_env["OTEL_TRACES_EXPORTER"] == "otlp"
    assert otlp_api_env["OTEL_METRICS_EXPORTER"] == "prometheus,otlp"

    otlp_sidecar_env = environment(otlp_api_spec["initContainers"][0])
    assert otlp_sidecar_env["OTEL_EXPORTER_OTLP_ENDPOINT"] == (
        "http://collector.monitoring.svc:4317"
    )
    assert otlp_sidecar_env["OTEL_TRACES_EXPORTER"] == "otlp"

    otlp_controller_env = environment(
        resource(otlp_docs, "Deployment", "raven-agent-substrate-atecontroller")[
            "spec"
        ]["template"]["spec"]["containers"][0]
    )
    assert otlp_controller_env["OTEL_EXPORTER_OTLP_ENDPOINT"] == (
        "http://collector.monitoring.svc:4317"
    )
    assert otlp_controller_env["OTEL_TRACES_EXPORTER"] == "otlp"
    assert otlp_controller_env["OTEL_METRICS_EXPORTER"] == "prometheus,otlp"


@pytest.mark.parametrize(
    "settings,error",
    [
        (
            {"otel.tracesExporter": "otlp"},
            "otel.otlpEndpoint and otel.egress.namespace must be non-empty",
        ),
        (
            {
                "otel.tracesExporter": "otlp",
                "otel.otlpEndpoint": "http://collector.monitoring.svc:4317",
            },
            "otel.egress.namespace must be non-empty",
        ),
        (
            {
                "otel.metricsExporter": r"prometheus\,otlp",
                "otel.egress.namespace": "monitoring",
            },
            "otel.otlpEndpoint and otel.egress.namespace must be non-empty",
        ),
        (
            {
                "otel.metricsExporter": r"prometheus\,OTLP",
                "otel.egress.namespace": "monitoring",
            },
            "otel.otlpEndpoint and otel.egress.namespace must be non-empty",
        ),
        (
            {"otel.metricsExporter": ""},
            "otel.metricsExporter must be non-empty and include prometheus",
        ),
        (
            {"otel.metricsExporter": 123},
            "otel.metricsExporter must be a non-empty comma-separated string",
        ),
        (
            {"otel.metricsExporter": r"prometheus\,none"},
            'otel.metricsExporter token "none" must be prometheus or otlp',
        ),
        (
            {"otel.tracesExporter": ""},
            'otel.tracesExporter ("") must be "none" or "otlp"',
        ),
        (
            {
                "otel.otlpEndpoint": "http://collector.monitoring.svc:4317",
                "otel.egress.namespace": "",
            },
            "otel.egress.namespace must be non-empty when otel.otlpEndpoint is set",
        ),
    ],
)
def test_substrate_otel_guards_fail_fast(
    chart_dir: str, settings: dict[str, Any], error: str
) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, settings)
    assert error in captured.value.stderr


def test_substrate_ocp_sno_portability_and_dns_egress(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    documents = render(
        substrate,
        {
            "podSecurityContext.runAsUser": None,
            "podSecurityContext.runAsGroup": None,
            "podSecurityContext.fsGroup": None,
            "global.tls.useOcpServingCert": True,
            "tls.existingBundleSecret": "custom-bundle",
        },
    )
    for component in ("ateapi", "atecontroller"):
        deployment = resource(
            documents, "Deployment", f"raven-agent-substrate-{component}"
        )
        pod_sc = deployment["spec"]["template"]["spec"]["securityContext"]
        assert pod_sc["runAsNonRoot"] is True
        assert "runAsUser" not in pod_sc
        assert "runAsGroup" not in pod_sc
        assert "fsGroup" not in pod_sc
        policy = resource(
            documents, "NetworkPolicy", f"raven-agent-substrate-{component}"
        )
        for dns_ns, dns_port in (("kube-system", 53), ("openshift-dns", 5353)):
            assert {
                "to": [
                    {
                        "namespaceSelector": {
                            "matchLabels": {"kubernetes.io/metadata.name": dns_ns}
                        }
                    }
                ],
                "ports": [
                    {"protocol": "UDP", "port": dns_port},
                    {"protocol": "TCP", "port": dns_port},
                ],
            } in policy["spec"]["egress"]

    api_service = resource(documents, "Service", "raven-agent-substrate-ateapi")
    assert (
        api_service["metadata"]["annotations"][
            "service.beta.openshift.io/serving-cert-secret-name"
        ]
        == "raven-agent-substrate-tls"
    )
    for component in ("ateapi", "atecontroller"):
        deployment = resource(
            documents, "Deployment", f"raven-agent-substrate-{component}"
        )
        tls_volume = next(
            vol
            for vol in deployment["spec"]["template"]["spec"]["volumes"]
            if vol["name"] == "tls"
        )
        assert tls_volume["secret"]["secretName"] == "custom-bundle"

    api_annotations = resource(documents, "Deployment", "raven-agent-substrate-ateapi")[
        "spec"
    ]["template"]["metadata"]["annotations"]
    assert api_annotations["checksum/config"]
    assert "checksum/tls" not in api_annotations
    controller_pod_metadata = resource(
        documents, "Deployment", "raven-agent-substrate-atecontroller"
    )["spec"]["template"]["metadata"]
    assert "annotations" not in controller_pod_metadata


def test_substrate_positive_overrides_contract(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    custom_issuer = "https://idp.example.com/tenant"
    documents = render(
        substrate,
        {
            "ateapi.actorJwtIssuer": custom_issuer,
            "ateapi.authz.bootstrapOwners[0]": "user:alice",
            "ateapi.authz.bootstrapOwners[1]": "user:bob",
            "ateapi.spiffe.ateletServiceAccount": "custom-atelet",
            "ateapi.spiffe.egressGatewayIds[0]": "spiffe://cluster.local/ns/gw/sa/egress-a",
            "ateapi.spiffe.egressGatewayIds[1]": "spiffe://cluster.local/ns/gw/sa/egress-b",
            "podAnnotations.team": "platform",
        },
    )
    api_deploy = resource(documents, "Deployment", "raven-agent-substrate-ateapi")
    api_container = api_deploy["spec"]["template"]["spec"]["containers"][0]
    assert f"--actor-jwt-issuer={custom_issuer}" in api_container["args"]
    assert "--authz-bootstrap-owners=user:alice,user:bob" in api_container["args"]
    assert "--atelet-service-account=custom-atelet" in api_container["args"]
    assert (
        "--egress-gateway-spiffe-id=spiffe://cluster.local/ns/gw/sa/egress-a"
        in api_container["args"]
    )
    assert (
        "--egress-gateway-spiffe-id=spiffe://cluster.local/ns/gw/sa/egress-b"
        in api_container["args"]
    )

    tls_secret = resource(documents, "Secret", "raven-agent-substrate-tls")
    auth_config = yaml.safe_load(
        base64.b64decode(tls_secret["data"]["auth.yaml"]).decode("utf-8")
    )
    assert auth_config["jwtProviders"][0]["issuer"] == custom_issuer

    controller_deploy = resource(
        documents, "Deployment", "raven-agent-substrate-atecontroller"
    )
    controller_container = controller_deploy["spec"]["template"]["spec"]["containers"][
        0
    ]
    assert "--atelet-service-account=custom-atelet" in controller_container["args"]
    assert api_deploy["spec"]["template"]["metadata"]["annotations"]["team"] == (
        "platform"
    )
    assert controller_deploy["spec"]["template"]["metadata"]["annotations"]["team"] == (
        "platform"
    )

    # Verify atecontroller renders podAnnotations cleanly when checksum/tls is omitted.
    bundle_docs = render(
        substrate,
        {
            "tls.existingBundleSecret": "custom-bundle",
            "podAnnotations.team": "platform",
        },
    )
    bundle_controller_annotations = resource(
        bundle_docs, "Deployment", "raven-agent-substrate-atecontroller"
    )["spec"]["template"]["metadata"]["annotations"]
    assert bundle_controller_annotations == {"team": "platform"}


def test_substrate_snapshot_location_allows_atespaces_in_bucket_name(
    chart_dir: str,
) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    documents = render(
        substrate, {"ateapi.snapshotLocation": "s3://my-atespaces-bucket"}
    )
    api = resource(documents, "Deployment", "raven-agent-substrate-ateapi")["spec"][
        "template"
    ]["spec"]["containers"][0]
    assert "--snapshot-location=s3://my-atespaces-bucket" in api["args"]


@pytest.mark.parametrize(
    "settings,error",
    [
        ({"ateapi.logging.level": "trace"}, "ateapi.logging.level"),
        (
            {"ateapi.service.port": 9091},
            "hardcoded internal metrics (9090) or health (9091)",
        ),
        (
            {"ateapi.service.port": 9090},
            "hardcoded internal metrics (9090) or health (9091)",
        ),
        ({"atecontroller.dnsEgressPolicy": "allow-all"}, "enforce-in-atunnel"),
        (
            {"otel.metricsExporter": "otlp"},
            "otel.metricsExporter must include prometheus",
        ),
        (
            {"otel.metricsExporter": "none"},
            "otel.metricsExporter must include prometheus",
        ),
        ({"otel.tracesExporter": "jaeger"}, "otel.tracesExporter"),
        (
            {
                "ateapi.authz.bootstrapOwners[0]": (
                    "spiffe://cluster.local/ns/lab-two/sa/raven-agent-substrate-controller"
                )
            },
            "system SPIFFE identity",
        ),
        (
            {
                "ateapi.authz.bootstrapOwners[0]": (
                    "user:spiffe://cluster.local/ns/lab-two/sa/raven-agent-substrate-api"
                )
            },
            "system SPIFFE identity",
        ),
        (
            {
                "ateapi.authz.bootstrapOwners[0]": (
                    "spiffe://cluster.local/ns/lab-two/sa/atelet"
                )
            },
            "system SPIFFE identity",
        ),
        (
            {"ateapi.authz.bootstrapOwners[0]": r"alice\,bob"},
            "must not contain commas or newlines",
        ),
        ({"ateapi.spiffe.controllerId": "https://bad"}, "must start with spiffe://"),
        (
            {"ateapi.spiffe.egressGatewayIds[0]": ""},
            "must be a non-empty string starting with spiffe://",
        ),
        (
            {"ateapi.actorJwtIssuer": "https://user@idp.example.com"},
            "ateapi.actorJwtIssuer",
        ),
        ({"ateapi.snapshotLocation": "s3://"}, "ateapi.snapshotLocation"),
        (
            {"ateapi.snapshotLocation": "s3://bucket/atespaces"},
            "ateapi.snapshotLocation",
        ),
        (
            {"ateapi.terminationGracePeriodSeconds": 20},
            "ateapi.terminationGracePeriodSeconds must be an integer",
        ),
        (
            {"global.tls.useOcpServingCert": True},
            "OpenShift serving-cert mode requires tls.existingBundleSecret",
        ),
        (
            {
                "global.tls.useOcpServingCert": True,
                "tls.existingBundleSecret": "raven-agent-substrate-tls",
            },
            "must not equal the OCP serving-cert Secret name",
        ),
        (
            {"global.apiServerPorts": None},
            "global.apiServerPorts must list at least one allowed API-server listener port",
        ),
        (
            {"database.port": 0},
            "Substrate listener, backing-service and API-server ports must be integers between 1 and 65535",
        ),
        (
            {"database.port": True},
            "Substrate listener, backing-service and API-server ports must be integers between 1 and 65535",
        ),
        (
            {"rustfs.port": 70000},
            "Substrate listener, backing-service and API-server ports must be integers between 1 and 65535",
        ),
        (
            {"global.apiServerPorts[0]": 70000},
            "Substrate listener, backing-service and API-server ports must be integers between 1 and 65535",
        ),
        (
            {"workloadNamespace": "kube-system "},
            "workloadNamespace must be a valid DNS label (<= 63 chars)",
        ),
        (
            {"workloadNamespace": "Bad_NS"},
            "workloadNamespace must be a valid DNS label (<= 63 chars)",
        ),
        (
            {"workloadNamespace": NAMESPACE},
            "workloadNamespace must be a valid DNS label (<= 63 chars) and distinct from Release.Namespace, platformNamespace, ate-system, and kube-system",
        ),
        (
            {"workloadNamespace": "platform"},
            "workloadNamespace must be a valid DNS label (<= 63 chars) and distinct from Release.Namespace, platformNamespace, ate-system, and kube-system",
        ),
        (
            {"workloadNamespace": "ate-system"},
            "workloadNamespace must be a valid DNS label (<= 63 chars) and distinct from Release.Namespace, platformNamespace, ate-system, and kube-system",
        ),
        (
            {"workloadNamespace": "kube-system"},
            "workloadNamespace must be a valid DNS label (<= 63 chars) and distinct from Release.Namespace, platformNamespace, ate-system, and kube-system",
        ),
        (
            {
                "ateapi.spiffe.controllerId": 'spiffe://cluster.local/ns/a/sa/b"\n- "--x=y'
            },
            "must start with spiffe:// and contain no whitespace, control characters, quotes, or backslashes",
        ),
        (
            {"tls.ateletClientCredBundlePath": "etc/tls/bundle.pem"},
            "must start with / and contain no whitespace, control characters, quotes, or backslashes",
        ),
        (
            {"tls.ateletClientCredBundlePath": '/etc/tls/bundle.pem" --x'},
            "must start with / and contain no whitespace, control characters, quotes, or backslashes",
        ),
        (
            {"otel.egress.namespace": "monitoring\nmatchLabels: {}"},
            "otel.egress.namespace must be a valid DNS label (<= 63 chars)",
        ),
        (
            {"otel.egress.namespace": "Bad_NS"},
            "otel.egress.namespace must be a valid DNS label (<= 63 chars)",
        ),
        (
            {"networkPolicy.dnsEgress[0].namespace": "Bad_NS"},
            "networkPolicy.dnsEgress[*].namespace must be a valid DNS label (<= 63 chars)",
        ),
        (
            {"ateapi.drain.delay": 13},
            "ateapi.drain.delay and ateapi.drain.timeout must match ^[0-9]+s$",
        ),
        (
            {"ateapi.drain.delay": "13m"},
            "ateapi.drain.delay and ateapi.drain.timeout must match ^[0-9]+s$",
        ),
        (
            {"otel.egress.port": 0},
            "otel.egress.port must be an integer between 1 and 65535",
        ),
        (
            {"otel.egress.port": 70000},
            "otel.egress.port must be an integer between 1 and 65535",
        ),
        (
            {
                "networkPolicy.dnsEgress[0].namespace": "kube-system",
                "networkPolicy.dnsEgress[0].port": 0,
            },
            "networkPolicy.dnsEgress[*].port must be an integer between 1 and 65535",
        ),
        (
            {"ateapi.spiffe.trustDomain": ""},
            "ateapi.spiffe.trustDomain and ateapi.spiffe.ateletServiceAccount must be non-empty strings",
        ),
        (
            {"ateapi.spiffe.ateletServiceAccount": ""},
            "ateapi.spiffe.trustDomain and ateapi.spiffe.ateletServiceAccount must be non-empty strings",
        ),
        (
            {"podAnnotations.checksum/config": "override"},
            "podAnnotations must not override reserved keys checksum/config or checksum/tls",
        ),
        (
            {"podAnnotations.checksum/tls": "override"},
            "podAnnotations must not override reserved keys checksum/config or checksum/tls",
        ),
    ],
)
def test_substrate_validation_negative_guards(
    chart_dir: str, settings: dict[str, Any], error: str
) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, settings)
    assert error in captured.value.stderr


def test_substrate_validation_rejects_string_otel_egress_port(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, string_settings={"otel.egress.port": "4317"})
    assert (
        "otel.egress.port must be an integer between 1 and 65535"
        in captured.value.stderr
    )


def test_substrate_validation_rejects_string_database_port(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, string_settings={"database.port": "5432"})
    assert (
        "Substrate listener, backing-service and API-server ports must be integers between 1 and 65535"
        in captured.value.stderr
    )


def test_substrate_validation_rejects_ate_system_namespace(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, namespace="ate-system")
    assert "DEPLOYMENT REJECTED (Security Constraint)" in captured.value.stderr

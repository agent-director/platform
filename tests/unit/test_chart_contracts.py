"""Independent rendered contracts; these tests never deploy or run containers."""

import ast
import base64
import hashlib
import json
import re
import secrets
import shutil
import subprocess
import threading
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from copy import deepcopy
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import product
from pathlib import Path
from typing import Any, TypedDict, Unpack, override
from urllib.parse import urlparse

import pytest
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

Manifest = dict[str, Any]
Setting = str | int | bool | None
EMPTY_ITEMS: tuple[object, ...] = ()
RELEASE = "raven"
NAMESPACE = "lab-two"
FULLNAME = f"{RELEASE}-platform"
PLATFORM = "platform"
SUBSTRATE = "agent-substrate"
SCHEMA_ERROR = "values don't meet the specifications of the schema"


class HelmOptions(TypedDict, total=False):
    string_settings: Mapping[str, str] | None
    json_settings: Mapping[str, Any]
    values_files: Sequence[Path]
    release: str
    namespace: str
    without_recipients: bool
    without_kube_api_server: bool
    kubeconfig: Path


RECIPIENT_VALUES = Path("ci") / "test-recipient-values.yaml"
TEST_KUBE_API_CIDR = "192.0.2.1/32"


def helm_template(
    chart: Path,
    settings: Mapping[str, Setting] | None = None,
    **options: Unpack[HelmOptions],
) -> subprocess.CompletedProcess[str]:
    command = [
        "helm",
        "template",
        options.get("release", RELEASE),
        str(chart),
        "--namespace",
        options.get("namespace", NAMESPACE),
    ]
    # The platform chart refuses to render without a backup recipient and (in full profile) kubeApiServer.cidrs;
    # test-recipient-values.yaml supplies both for lint/render checks. without_recipients omits only the recipient.
    recipients = chart / RECIPIENT_VALUES
    if recipients.is_file():
        if not options.get("without_recipients"):
            command.extend(["--values", str(recipients)])
        elif not options.get("without_kube_api_server"):
            command.extend(
                [
                    "--set-json",
                    f"networkPolicy.kubeApiServer.cidrs={json.dumps([TEST_KUBE_API_CIDR])}",
                ]
            )
        if options.get("without_kube_api_server"):
            command.extend(["--set-json", "networkPolicy.kubeApiServer.cidrs=[]"])
    for values_file in options.get("values_files", ()):
        command.extend(["--values", str(values_file)])
    for key, value in (settings or {}).items():
        if value is None:
            serialized = "null"
        elif isinstance(value, bool):
            serialized = str(value).lower()
        else:
            serialized = str(value)
        command.extend(["--set", f"{key}={serialized}"])
    for key, text in (options.get("string_settings") or {}).items():
        command.extend(["--set-string", f"{key}={text}"])
    for key, data in options.get("json_settings", {}).items():
        command.extend(["--set-json", f"{key}={json.dumps(data)}"])
    # Only a server-side dry run answers the templates' lookup calls.
    if kubeconfig := options.get("kubeconfig"):
        command.extend(["--dry-run=server", "--disable-openapi-validation"])
        command.extend(["--kubeconfig", str(kubeconfig)])
    return subprocess.run(command, text=True, capture_output=True, check=False)


def render(
    chart: Path,
    settings: Mapping[str, Setting] | None = None,
    string_settings_pos: Mapping[str, str] | None = None,
    **options: Unpack[HelmOptions],
) -> list[Manifest]:
    if string_settings_pos is not None:
        options = {**options, "string_settings": string_settings_pos}
    result = helm_template(chart, settings, **options)
    result.check_returncode()
    return [document for document in yaml.safe_load_all(result.stdout) if document]


def render_error(
    chart: Path,
    settings: Mapping[str, Setting] | None = None,
    **options: Unpack[HelmOptions],
) -> str:
    result = helm_template(chart, settings, **options)
    assert result.returncode != 0, "helm template unexpectedly succeeded"
    return result.stderr


def chart_path(chart_dir: str, name: str) -> Path:
    return Path(chart_dir).parent / name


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
    )
    postgres = resource(documents, "postgresql", "raven-db")
    assert postgres["spec"]["databases"]["agent_substrate"] == "agent_substrate"
    assert all(not flags for flags in postgres["spec"]["users"].values()), (
        "Application database roles must not be superusers"
    )
    resource(documents, "ServiceAccount", f"{FULLNAME}-temporal-schema")
    resource(documents, "Secret", "raven-db-tls")
    trust = resource(documents, "ConfigMap", "raven-db-trust")
    assert set(trust["data"]) == {"ca.crt"}
    assert "PRIVATE KEY" not in trust["data"]["ca.crt"]
    resource(documents, "Deployment", "raven-platform-workers")
    resource(documents, "Deployment", "raven-platform-langfuse")
    resource(documents, "Deployment", TEMPORAL_FRONTEND)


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
            "litellm.enabled": True,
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
    assert "UNIFIED_API_URL" not in environment(worker)
    assert (
        environment(worker)["TEMPORAL_URL"]
        == "control-plane-temporal-dev.lab-two.svc.cluster.local:7339"
    )
    assert environment(worker)["TEMPORAL_NAMESPACE"] == "tenant-one"
    assert environment(worker)["TEMPORAL_TASK_QUEUE"] == "queue-one"
    assert environment(worker)["WORKER_HEALTH_PORT"] == "8099"
    worker_policy = resource(documents, "NetworkPolicy", "control-plane-workers-netpol")
    worker_egress_ports = {
        entry["port"]
        for rule in worker_policy["spec"]["egress"]
        for entry in rule.get("ports", EMPTY_ITEMS)
    }
    assert {7339, 4149} <= worker_egress_ports
    assert 8189 not in worker_egress_ports
    cli = resource(documents, "Deployment", "control-plane-temporal-dev")["spec"][
        "template"
    ]["spec"]["containers"][0]
    dev_image = yaml.safe_load((Path(chart_dir) / "values.yaml").read_text())[
        "temporalDev"
    ]["image"]
    assert dev_image["repository"] == "docker.io/temporalio/admin-tools"
    assert re.fullmatch(r"[\w.-]+@sha256:[0-9a-f]{64}", dev_image["tag"])
    assert cli["image"] == f"{dev_image['repository']}:{dev_image['tag']}"
    assert cli["args"][cli["args"].index("--port") + 1] == "7339"
    assert cli["args"][cli["args"].index("--db-filename") + 1] == "/scratch/temporal.db"
    assert cli["args"][cli["args"].index("--namespace") + 1] == "tenant-one"


def test_temporal_config_uses_sql_datastores_with_password_command(
    chart_dir: str,
) -> None:
    documents = render(
        Path(chart_dir),
        {
            "fullnameOverride": "control-plane",
            "temporal.server.frontend.service.port": 7338,
        },
    )
    config = temporal_config_map(documents, "config")
    rendered_config = config["data"]["config_template.yaml"]
    for expected in (
        "defaultStore: default",
        "visibilityStore: visibility",
        "pluginName: postgres12",
        "connectAddr: raven-db.lab-two.svc.cluster.local:5432",
        "databaseName: temporal",
        "databaseName: temporal_visibility",
        "serverName: raven-db.lab-two.svc.cluster.local",
        "caFile: /etc/db-trust/ca.crt",
        "passwordCommand:",
        "/bin/printenv",
        "grpcPort: 7338",
    ):
        assert expected in rendered_config
    assert "password:" not in rendered_config
    assert "existingSecret:" not in rendered_config
    assert "driver: sql" not in rendered_config


POD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod")
TEMPORAL_ROLES = ("frontend", "history", "matching", "worker")
TEMPORAL_LABELS = {
    "app.kubernetes.io/name": "temporal",
    "app.kubernetes.io/instance": RELEASE,
}
SCHEMA_JOB = f"{RELEASE}-temporal-schema-1"
NAMESPACE_JOB = f"{RELEASE}-temporal-namespace-1"
JOB_COMPONENTS = {SCHEMA_JOB: "database", NAMESPACE_JOB: "namespace"}
TEMPORAL_FRONTEND = f"{RELEASE}-temporal-frontend"
POD_SECURITY: Manifest = {
    "runAsNonRoot": True,
    "runAsUser": 10001,
    "runAsGroup": 10001,
    "fsGroup": 10001,
    "seccompProfile": {"type": "RuntimeDefault"},
}
CONTAINER_SECURITY: Manifest = {
    "runAsNonRoot": True,
    "readOnlyRootFilesystem": True,
    "allowPrivilegeEscalation": False,
    "capabilities": {"drop": ["ALL"]},
}


def workload(component: str) -> str:
    return f"{FULLNAME}-{component}"


def pod_templates(documents: list[Manifest]) -> dict[str, Manifest]:
    """Pod templates of every workload kind the chart can render, keyed by workload name.

    A bare ``Pod`` is its own template and a ``CronJob``'s lives under ``jobTemplate``.
    """

    def template(document: Manifest) -> Manifest:
        if document["kind"] == "Pod":
            return {"metadata": document["metadata"], "spec": document["spec"]}
        if document["kind"] == "CronJob":
            return document["spec"]["jobTemplate"]["spec"]["template"]
        return document["spec"]["template"]

    return {
        document["metadata"]["name"]: template(document)
        for document in documents
        if document["kind"] in POD_KINDS
    }


def selector_matches(selector: Mapping[str, str], labels: Mapping[str, str]) -> bool:
    """Equality-selector semantics; an empty selector deliberately matches nothing."""
    return bool(selector) and selector.items() <= labels.items()


def selected_workloads(
    documents: list[Manifest], selector: Mapping[str, str]
) -> set[str]:
    return {
        name
        for name, template in pod_templates(documents).items()
        if selector_matches(selector, template["metadata"].get("labels", {}))
    }


def pod_selector_matches(selector: Manifest, labels: Mapping[str, str]) -> bool:
    """A NetworkPolicy `podSelector` as Kubernetes reads it: every label and expression must hold."""
    assert selector.keys() <= {"matchLabels", "matchExpressions"}, selector

    def holds(expression: Manifest) -> bool:
        value, values = labels.get(expression["key"]), expression.get("values", [])
        match expression["operator"]:
            case "In":
                return value in values
            case "NotIn":
                return value not in values
            case "Exists":
                return value is not None
            case "DoesNotExist":
                return value is None
            case unknown:
                raise AssertionError(f"unknown operator {unknown}")

    return (selector.get("matchLabels") or {}).items() <= labels.items() and all(
        holds(expression) for expression in selector.get("matchExpressions") or []
    )


def policy_pods(documents: list[Manifest], selector: Manifest) -> set[str]:
    """Workloads whose pods a NetworkPolicy `podSelector` selects."""
    return {
        name
        for name, template in pod_templates(documents).items()
        if pod_selector_matches(selector, template["metadata"].get("labels", {}))
    }


def pod_containers(template: Manifest) -> list[Manifest]:
    spec = template["spec"]
    return [*spec.get("initContainers", []), *spec["containers"]]


TEMPORAL_CREDENTIAL = f"temporal.{RELEASE}-db.credentials.postgresql.acid.zalan.do"
TEMPORAL_SECRET_REF = {"secretKeyRef": {"name": TEMPORAL_CREDENTIAL, "key": "password"}}


def names_mentioning(documents: list[Manifest], text: str) -> list[str]:
    """Names only: an assertion on the documents themselves would print their Secrets when it fails."""
    return [
        f"{document['kind']} {document['metadata']['name']}"
        for document in documents
        if text in json.dumps(document)
    ]


def names_of(documents: list[Manifest], kind: str) -> set[str]:
    return {
        document["metadata"]["name"]
        for document in documents
        if document["kind"] == kind
    }


def hashed(documents: list[Manifest], kind: str, stem: str) -> Manifest:
    """The one object of this kind that is named <temporal>-<stem>-<hash>."""
    name = re.compile(rf"\S*temporal-{stem}-[0-9a-f]{{10}}")
    (found,) = (
        document
        for document in documents
        if document["kind"] == kind and name.fullmatch(document["metadata"]["name"])
    )
    return found


def temporal_config_map(documents: list[Manifest], stem: str) -> Manifest:
    return hashed(documents, "ConfigMap", stem)


def temporal_deployments(documents: list[Manifest]) -> dict[str, Manifest]:
    """First-party Temporal server Deployments keyed by role."""
    return {
        document["metadata"]["labels"]["app.kubernetes.io/component"]: document
        for document in documents
        if document["kind"] == "Deployment"
        and selector_matches(
            TEMPORAL_LABELS, document["spec"]["template"]["metadata"]["labels"]
        )
    }


def temporal_jobs(documents: list[Manifest]) -> dict[str, Manifest]:
    return {
        document["metadata"]["name"]: document
        for document in documents
        if document["kind"] == "Job"
        and selector_matches(
            TEMPORAL_LABELS, document["spec"]["template"]["metadata"]["labels"]
        )
    }


def frontend_services(documents: list[Manifest]) -> tuple[Manifest, Manifest]:
    """The UI frontend Service and the Temporal frontend Service (not headless)."""
    services = [document for document in documents if document["kind"] == "Service"]
    (ui,) = (s for s in services if s["spec"]["selector"].get("app") == "frontend")
    (temporal,) = (
        service
        for service in services
        if service["spec"]["selector"].get("app.kubernetes.io/component") == "frontend"
        and not service["metadata"]["name"].endswith("-headless")
    )
    return ui, temporal


def test_temporal_server_deployments_contract(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    config = temporal_config_map(documents, "config")["data"]["config_template.yaml"]
    deployments = temporal_deployments(documents)
    assert set(deployments) == set(TEMPORAL_ROLES)
    assert 'env "POD_IP"' in config
    for role, deployment in deployments.items():
        name = deployment["metadata"]["name"]
        assert name == f"{RELEASE}-temporal-{role}"
        selector = deployment["spec"]["selector"]["matchLabels"]
        assert selector["app.kubernetes.io/component"] == role
        assert selected_workloads(documents, selector) == {name}
        (container,) = deployment["spec"]["template"]["spec"]["containers"]
        env = environment(container)
        port_names = {port["name"] for port in container["ports"]}
        for probe in ("readinessProbe", "livenessProbe"):
            assert container[probe]["tcpSocket"]["port"] in port_names
        assert env["TEMPORAL_SERVICES"] == role
        assert env["POD_IP"] == {
            "fieldRef": {"apiVersion": "v1", "fieldPath": "status.podIP"}
        }
        for variable in (
            "TEMPORAL_DEFAULT_STORE_PASSWORD",
            "TEMPORAL_VISIBILITY_STORE_PASSWORD",
        ):
            assert env[variable] == TEMPORAL_SECRET_REF
            assert variable in config
        # The entrypoint reads only TEMPORAL_SERVICES, and the config template
        # resolves the broadcast address from POD_IP.
        assert not {"SERVICES", "TEMPORAL_BROADCAST_ADDRESS"} & set(env)


def test_temporal_pods_are_hardened(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    service_account = f"{FULLNAME}-temporal-schema"
    guard_account = f"{RELEASE}-temporal-guard"
    workloads = [
        *temporal_deployments(documents).values(),
        *temporal_jobs(documents).values(),
    ]
    assert len(workloads) == len(TEMPORAL_ROLES) + 2
    for item in workloads:
        template = item["spec"]["template"]
        pod = template["spec"]
        expected_sa = (
            guard_account
            if item["metadata"]["name"] == TEMPORAL_FRONTEND
            else service_account
        )
        assert pod["serviceAccountName"] == expected_sa
        assert pod["automountServiceAccountToken"] is False
        assert POD_SECURITY.items() <= pod["securityContext"].items()
        for container in pod_containers(template):
            assert CONTAINER_SECURITY.items() <= container["securityContext"].items()
            env = environment(container)
            assert env["HOME"] == "/tmp"
            assert env["USER"] == "temporal"
            assert "/tmp" in {mount["mountPath"] for mount in container["volumeMounts"]}


def test_temporal_services_resolve_to_container_ports(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    services = {
        document["metadata"]["name"]: document
        for document in documents
        if document["kind"] == "Service"
        and selector_matches(TEMPORAL_LABELS, document["spec"]["selector"])
    }
    assert set(services) == {
        TEMPORAL_FRONTEND,
        *(f"{RELEASE}-temporal-{role}-headless" for role in TEMPORAL_ROLES),
    }
    templates = pod_templates(documents)
    for name, service in services.items():
        targets = selected_workloads(documents, service["spec"]["selector"])
        assert len(targets) == 1, name
        container_ports = {
            port["name"]: port["containerPort"]
            for container in templates[next(iter(targets))]["spec"]["containers"]
            for port in container["ports"]
        }
        for port in service["spec"]["ports"]:
            assert container_ports[port["targetPort"]] == port["port"], (name, port)
        headless = name.endswith("-headless")
        assert (service["spec"].get("clusterIP") == "None") is headless, name
        assert service["spec"].get("publishNotReadyAddresses", False) is headless, name


def test_temporal_jobs_contract(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    jobs = temporal_jobs(documents)
    assert set(jobs) == set(JOB_COMPONENTS)
    for name, job in jobs.items():
        # Checkov CKV2_K8S_6 and each Job's own NetworkPolicy depend on pod labels.
        labels = {
            **TEMPORAL_LABELS,
            "app.kubernetes.io/component": JOB_COMPONENTS[name],
        }
        assert labels.items() <= job["metadata"]["labels"].items()
        assert labels.items() <= job["spec"]["template"]["metadata"]["labels"].items()
        assert "helm.sh/hook" not in job["metadata"].get("annotations", {})
        assert job["spec"]["template"]["spec"]["restartPolicy"] == "OnFailure"

    schema = jobs[f"{RELEASE}-temporal-schema-1"]["spec"]["template"]["spec"]
    init = {container["name"]: container for container in schema["initContainers"]}
    assert list(init) == ["setup-default-store", "setup-visibility-store"]
    assert [container["name"] for container in schema["containers"]] == ["done"]
    for store, database, versioned in (
        ("setup-default-store", "temporal", "/temporal/versioned"),
        ("setup-visibility-store", "temporal_visibility", "/visibility/versioned"),
    ):
        script = " ".join(init[store]["args"])
        assert set(re.findall(r"--database (\w+)", script)) == {database}, store
        # setup-schema overwrites the stored version when a version read fails, so it
        # must only run as the fallback for a missing schema_version table.
        assert script.index("update-schema") < script.index("setup-schema -v 0.0"), (
            store
        )
        assert "*schema_version*" in script, store
        assert '*"no rows in result set"*' in script, store
        assert "*) exit 1 ;;" in script, store
        assert versioned in script
        env = environment(init[store])
        assert env["SQL_USER"] == "temporal"
        assert env["SQL_PASSWORD"] == TEMPORAL_SECRET_REF
        assert env["SQL_HOST"] == f"{RELEASE}-db.{NAMESPACE}.svc.cluster.local"
        assert env["SQL_PORT"] == "5432"
        assert env["SQL_TLS"] == "true"
        assert env["SQL_TLS_DISABLE_HOST_VERIFICATION"] == "false"

    (create,) = jobs[f"{RELEASE}-temporal-namespace-1"]["spec"]["template"]["spec"][
        "containers"
    ]
    assert (
        environment(create)["TEMPORAL_ADDRESS"]
        == f"{TEMPORAL_FRONTEND}.{NAMESPACE}.svc.cluster.local:7233"
    )


def test_temporal_namespace_job_follows_values(chart_dir: str) -> None:
    chart = Path(chart_dir)
    enabled = render(
        chart,
        {
            "workers.temporalNamespace": "tenant-one",
            "temporal.server.config.namespaces.retention": "72h",
        },
    )
    job = resource(enabled, "Job", f"{RELEASE}-temporal-namespace-1")
    rendered = json.dumps(job["spec"]["template"]["spec"]["containers"])
    assert "tenant-one" in rendered
    assert "72h" in rendered
    disabled = render(chart, {"temporal.server.config.namespaces.create": False})
    assert set(temporal_jobs(disabled)) == {f"{RELEASE}-temporal-schema-1"}


def zone_affinity(zone: str) -> Manifest:
    return {
        "nodeAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [
                    {
                        "matchExpressions": [
                            {"key": "zone", "operator": "In", "values": [zone]}
                        ]
                    }
                ]
            }
        }
    }


def scheduling_values(group: str) -> dict[str, Any]:
    return {
        "nodeSelector": {"pool": group},
        "tolerations": [{"key": group, "operator": "Exists"}],
        "affinity": zone_affinity(group),
        "podAnnotations": {"team": group},
    }


def test_temporal_scheduling_values_reach_their_own_pods(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir),
        json_settings={
            f"temporal.{group}.{key}": value
            for group in ("server", "schema")
            for key, value in scheduling_values(group).items()
        },
    )
    templates = pod_templates(documents)
    expected = {
        **{f"{RELEASE}-temporal-{role}": "server" for role in TEMPORAL_ROLES},
        f"{RELEASE}-temporal-schema-1": "schema",
        f"{RELEASE}-temporal-namespace-1": "schema",
    }
    for name, group in expected.items():
        values = scheduling_values(group)
        template = templates[name]
        assert template["spec"]["nodeSelector"] == values["nodeSelector"], name
        assert template["spec"]["tolerations"] == values["tolerations"], name
        assert template["spec"]["affinity"] == values["affinity"], name
        annotations = dict(template["metadata"]["annotations"])
        assert ("checksum/temporal-tls" in annotations) is (group == "server"), name
        annotations.pop("checksum/temporal-tls", None)
        assert annotations == values["podAnnotations"], name


INTERNODE_NAME = "temporal-internode"
PRIVATE_KEY_PEM = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL
)


def internode_data(documents: list[Manifest]) -> dict[str, bytes]:
    data = hashed(documents, "Secret", "internode-tls")["data"]
    return {key: base64.b64decode(value) for key, value in data.items()}


def texts(value: object) -> Iterator[str]:
    """Every string in a manifest, and its decoded form when it is base64."""
    if isinstance(value, dict):
        for item in value.values():
            yield from texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from texts(item)
    elif isinstance(value, str):
        yield value
        try:
            yield base64.b64decode(value, validate=True).decode()
        except ValueError:
            pass


def public_bytes(key: Any) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@pytest.mark.parametrize("ocp_serving_cert", [False, True])
def test_temporal_internode_certificate_belongs_to_a_private_ca(
    chart_dir: str, ocp_serving_cert: bool
) -> None:
    documents = render(
        Path(chart_dir), {"global.tls.useOcpServingCert": ocp_serving_cert}
    )
    secret = hashed(documents, "Secret", "internode-tls")
    assert secret["type"] == "kubernetes.io/tls"
    # A changed server name must replace the certificate just as a raised revision does.
    inputs = hashlib.sha256(f"1 {INTERNODE_NAME}".encode()).hexdigest()
    assert secret["metadata"]["name"].endswith(f"-{inputs[:10]}")
    data = internode_data(documents)
    assert set(data) == {"ca.crt", "tls.crt", "tls.key"}
    (ca,) = x509.load_pem_x509_certificates(data["ca.crt"])
    (certificate,) = x509.load_pem_x509_certificates(data["tls.crt"])
    certificate.verify_directly_issued_by(ca)
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert not certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    assert list(names.value) == [x509.DNSName(INTERNODE_NAME)]
    usages = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert set(usages.value) == {
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    }
    for item in (ca, certificate):
        assert (item.not_valid_after_utc - item.not_valid_before_utc).days == 3650

    # The Secret holds the certificate's own key. The CA's key is nowhere, and no other object repeats the first one.
    key = serialization.load_pem_private_key(data["tls.key"], password=None)
    assert public_bytes(key.public_key()) == public_bytes(certificate.public_key())
    holders: list[tuple[str, str]] = []
    for document in documents:
        for text in texts(document):
            for pem in PRIVATE_KEY_PEM.findall(text):
                found = serialization.load_pem_private_key(pem.encode(), password=None)
                public = public_bytes(found.public_key())
                name = (document["kind"], document["metadata"]["name"])
                assert public != public_bytes(ca.public_key()), name
                if public == public_bytes(certificate.public_key()):
                    holders.append(name)
    assert holders == [("Secret", secret["metadata"]["name"])]


def temporal_server_config(documents: list[Manifest]) -> Manifest:
    data = temporal_config_map(documents, "config")["data"]
    # The server fills in the pod's address before it reads the file as YAML.
    return yaml.safe_load(
        data["config_template.yaml"].replace('{{ env "POD_IP" | quote }}', "192.0.2.1")
    )


def test_temporal_servers_require_the_internode_certificate(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    config = temporal_server_config(documents)
    tls = config["global"]["tls"]
    server, client = tls["internode"]["server"], tls["internode"]["client"]
    assert server["requireClientAuth"] is True
    assert client["serverName"] == INTERNODE_NAME
    assert "disableHostVerification" not in client
    # The frontend's own port stays as it is, and a changed Secret must not reach running servers.
    assert set(tls) == {"internode", "expirationChecks"}
    # The only notice before the certificates expire: a warning from 90 days, an error from 30.
    assert tls["expirationChecks"] == {
        "warningWindow": "2160h",
        "errorWindow": "720h",
        "checkInterval": "24h",
    }
    dynamic = temporal_config_map(documents, "dynamic-config")
    assert yaml.safe_load(dynamic["data"]["dynamic_config.yaml"]) == {
        "system.enableRingpopTLS": [{"value": True}]
    }


def test_temporal_servers_stop_before_their_successors_start(chart_dir: str) -> None:
    deployments = temporal_deployments(render(Path(chart_dir)))
    assert set(deployments) == set(TEMPORAL_ROLES)
    for role, deployment in deployments.items():
        # The type is written out: Kubernetes refuses Recreate on an installed Deployment.
        assert deployment["spec"]["strategy"] == {
            "type": "RollingUpdate",
            "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1},
        }, role


def test_only_temporal_servers_mount_the_internode_certificate(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    config = temporal_server_config(documents)
    internode = config["global"]["tls"]["internode"]
    server, client = internode["server"], internode["client"]
    dynamic = temporal_config_map(documents, "dynamic-config")
    # Without a configured file Temporal uses its defaults, which leave membership traffic unencrypted. It does not
    # start when the configured file is missing.
    dynamic_file = Path(config["dynamicConfigClient"]["filepath"])
    assert dynamic_file.name in dynamic["data"]

    secret_name = hashed(documents, "Secret", "internode-tls")["metadata"]["name"]
    for role, deployment in temporal_deployments(documents).items():
        pod = deployment["spec"]["template"]["spec"]
        (volume,) = (
            item
            for item in pod["volumes"]
            if item.get("secret", {}).get("secretName") == secret_name
        )
        assert volume["secret"]["defaultMode"] == 0o440
        assert pod["securityContext"]["fsGroup"] == 10001
        (container,) = pod["containers"]
        mounts = {item["name"]: item for item in container["volumeMounts"]}
        mount = mounts[volume["name"]]
        assert mount["readOnly"] is True
        (dynamic_volume,) = (
            item["name"]
            for item in pod["volumes"]
            if item.get("configMap", {}).get("name") == dynamic["metadata"]["name"]
        )
        assert mounts[dynamic_volume]["mountPath"] == str(dynamic_file.parent), role
        files = {f"{mount['mountPath']}/{key}" for key in internode_data(documents)}
        assert {
            server["certFile"],
            server["keyFile"],
            *server["clientCaFiles"],
            *client["rootCaFiles"],
        } == files, role
    users = {
        name
        for name, template in pod_templates(documents).items()
        if secret_name in json.dumps(template)
    }
    assert users == {f"{RELEASE}-temporal-{role}" for role in TEMPORAL_ROLES}


def temporal_startup_inputs(documents: list[Manifest]) -> set[str]:
    """The hashed names that every server mounts; each must exist in the same render."""
    names = {kind: names_of(documents, kind) for kind in ("ConfigMap", "Secret")}
    mounted: list[set[str]] = []
    for deployment in temporal_deployments(documents).values():
        found: set[str] = set()
        for volume in deployment["spec"]["template"]["spec"]["volumes"]:
            for kind, name in (
                ("ConfigMap", volume.get("configMap", {}).get("name")),
                ("Secret", volume.get("secret", {}).get("secretName")),
            ):
                if name and re.search(r"-[0-9a-f]{10}$", name):
                    assert name in names[kind], name
                    found.add(name)
        mounted.append(found)
    assert len(mounted) == len(TEMPORAL_ROLES)
    assert all(found == mounted[0] for found in mounted)
    assert len(mounted[0]) == 3
    return mounted[0]


def test_changed_temporal_startup_inputs_get_new_names(
    chart_dir: str, tmp_path: Path
) -> None:
    """A node may hand a new pod an outdated copy of an object whose name an older pod still uses."""
    chart = Path(chart_dir)
    documents = render(chart)
    names = temporal_startup_inputs(documents)
    assert temporal_startup_inputs(render(chart)) == names
    shards = "temporal.server.config.persistence.numHistoryShards"
    (changed,) = temporal_startup_inputs(render(chart, {shards: 8})) - names
    assert "-temporal-config-" in changed
    revision = "temporal.tls.revision"
    (changed,) = temporal_startup_inputs(render(chart, {revision: 2})) - names
    assert "-temporal-internode-tls-" in changed
    # No value reaches the file that turns on membership encryption, so a copy of the chart changes it.
    copy = shutil.copytree(chart, tmp_path / "platform")
    template = copy / "templates" / "temporal-config.yaml"
    source = template.read_text()
    assert source.count("- value: true") == 1
    template.write_text(source.replace("- value: true", "- value: false"))
    (changed,) = temporal_startup_inputs(render(copy)) - names
    assert "-temporal-dynamic-config-" in changed
    for stem in ("config", "dynamic-config"):
        config = temporal_config_map(documents, stem)
        assert config["immutable"] is True
        (text,) = config["data"].values()
        assert text.strip()


def test_the_kind_profile_has_no_internode_certificate(chart_dir: str) -> None:
    documents = render_profile(chart_dir, "kind")
    assert names_mentioning(documents, "internode") == []


def internode_checksum(documents: list[Manifest]) -> str:
    """The certificate checksum, which must be the same on all four servers."""
    (checksum,) = {
        deployment["spec"]["template"]["metadata"]["annotations"][
            "checksum/temporal-tls"
        ]
        for deployment in temporal_deployments(documents).values()
    }
    return checksum


def test_temporal_certificate_checksum_covers_public_certificates_only(
    chart_dir: str,
) -> None:
    documents = render(
        Path(chart_dir),
        json_settings={
            "temporal.server.podAnnotations": {"checksum/temporal-tls": "forged"}
        },
    )
    data = internode_data(documents)
    public = hashlib.sha256(data["ca.crt"] + data["tls.crt"]).hexdigest()
    assert internode_checksum(documents) == public


def test_temporal_policies_cover_the_pods_an_upgrade_has_yet_to_replace(
    chart_dir: str,
) -> None:
    """Pods of an earlier release are only sure to carry the labels of their Deployment's immutable selector."""
    documents = render(Path(chart_dir))
    current = temporal_reach(documents)
    for role, deployment in temporal_deployments(documents).items():
        selector = deployment["spec"]["selector"]["matchLabels"]
        assert selector == {**TEMPORAL_LABELS, "app.kubernetes.io/component": role}
        deployment["spec"]["template"]["metadata"]["labels"] = selector
    assert temporal_reach(documents) == current


def long_name(seed: str, length: int) -> str:
    padding = "x" * length
    return f"{seed}-{padding}"[:length]


# Helm rejects release names over 53 characters, so very long names also arrive
# through fullnameOverride.
LONG_NAME_CASES: list[Any] = [
    *(
        pytest.param({}, long_name(seed, length), id=f"release-{seed}-{length}")
        for seed in ("platform", "temporal", "stack")
        for length in (40, 44, 45, 46, 53)
    ),
    *(
        pytest.param(
            {"fullnameOverride": long_name(seed, length)},
            RELEASE,
            id=f"fullname-{seed}-{length}",
        )
        for seed in ("platform", "temporal")
        for length in (44, 45, 46, 63)
    ),
    pytest.param({}, "platform-temporal", id="release-platform-temporal"),
]


@pytest.mark.parametrize("settings,release", LONG_NAME_CASES)
def test_long_names_stay_within_limits_and_unique(
    chart_dir: str, settings: dict[str, Setting], release: str
) -> None:
    documents = render(Path(chart_dir), settings, release=release)
    identities = [
        (
            document["kind"],
            document["metadata"].get("namespace", NAMESPACE),
            document["metadata"]["name"],
        )
        for document in documents
    ]
    assert [item for item, count in Counter(identities).items() if count > 1] == []
    # A ConfigMap or Secret name is neither a label nor a DNS label, so Kubernetes allows it 253 characters.
    limits = {"ConfigMap": 253, "Secret": 253}
    too_long = [item for item in identities if len(item[2]) > limits.get(item[0], 63)]
    assert too_long == []
    ui_frontend, temporal_frontend = frontend_services(documents)
    assert ui_frontend["metadata"]["name"] != temporal_frontend["metadata"]["name"]
    address = (
        f"{temporal_frontend['metadata']['name']}.{NAMESPACE}.svc.cluster.local:7233"
    )
    worker = next(
        document
        for document in documents
        if document["kind"] == "Deployment"
        and document["metadata"]["labels"].get("app") == "workers"
    )
    assert (
        environment(worker["spec"]["template"]["spec"]["containers"][0])["TEMPORAL_URL"]
        == address
    )
    job = next(
        document
        for document in documents
        if document["kind"] == "Job"
        and document["metadata"]["name"].endswith("-namespace-1")
    )
    assert (
        environment(job["spec"]["template"]["spec"]["containers"][0])[
            "TEMPORAL_ADDRESS"
        ]
        == address
    )


# 45 is the longest base reused as is; one more character forces truncation.
REUSED_45 = "temporal-" + "x" * 36
TRUNCATED_46 = "temporal-" + "x" * 37
TRIMMED_46 = "a" * 35 + "-" + "b" * 10


@pytest.mark.parametrize(
    "release,fullname_override,expected",
    [
        ("raven", None, "raven-temporal-frontend"),
        # A base that already contains "temporal" is reused unless it is the UI fullname.
        ("temporal", None, "temporal-frontend"),
        ("my-temporal", None, "my-temporal-frontend"),
        (REUSED_45, None, f"{REUSED_45}-frontend"),
        (TRUNCATED_46, None, f"temporal-{'x' * 27}-temporal-frontend"),
        (TRIMMED_46, None, f"{'a' * 35}-temporal-frontend"),
        ("temporal-platform", None, "temporal-platform-temporal-frontend"),
        ("platform", None, "platform-temporal-frontend"),
        (RELEASE, "control-plane", "control-plane-temporal-frontend"),
        (RELEASE, "temporal-x", "temporal-x-temporal-frontend"),
        (RELEASE, "temporal", "temporal-temporal-frontend"),
    ],
)
def test_temporal_frontend_name_reuses_release_name_only_when_distinct_from_ui(
    chart_dir: str, release: str, fullname_override: str | None, expected: str
) -> None:
    settings: dict[str, Setting] = (
        {} if fullname_override is None else {"fullnameOverride": fullname_override}
    )
    documents = render(Path(chart_dir), settings, release=release)
    ui_frontend, temporal_frontend = frontend_services(documents)
    assert temporal_frontend["metadata"]["name"] == expected
    assert ui_frontend["metadata"]["name"] != expected


@pytest.mark.parametrize(
    "settings,frontend,label",
    [
        ({"temporal.nameOverride": "custom"}, f"{RELEASE}-custom-frontend", "custom"),
        (
            {"temporal.nameOverride": "n" * 62},
            f"{RELEASE}-{'n' * 20}-frontend",
            "n" * 62,
        ),
        ({"temporal.fullnameOverride": "f" * 63}, f"{'f' * 45}-frontend", "temporal"),
    ],
    ids=["name-override", "long-name-override", "long-fullname-override"],
)
def test_temporal_name_overrides_flow_through_names_labels_and_selectors(
    chart_dir: str, settings: dict[str, Setting], frontend: str, label: str
) -> None:
    documents = render(Path(chart_dir), settings)
    _, temporal_frontend = frontend_services(documents)
    assert temporal_frontend["metadata"]["name"] == frontend
    selector = {"app.kubernetes.io/name": label, "app.kubernetes.io/instance": RELEASE}
    temporal_pods = selected_workloads(documents, selector)
    assert len(temporal_pods) == len(TEMPORAL_ROLES) + 2
    assert all(
        name.startswith(frontend.removesuffix("-frontend")) for name in temporal_pods
    )
    policy = resource(documents, "NetworkPolicy", workload("temporal-netpol"))
    assert policy["spec"]["podSelector"]["matchLabels"] == selector
    for component, value in (
        ("temporal-frontend-netpol", "frontend"),
        ("temporal-schema-netpol", "database"),
        ("temporal-namespace-netpol", "namespace"),
    ):
        policy = resource(documents, "NetworkPolicy", workload(component))
        assert policy["spec"]["podSelector"]["matchLabels"] == {
            **selector,
            "app.kubernetes.io/component": value,
        }
    address = f"{frontend}.{NAMESPACE}.svc.cluster.local:7233"
    worker = resource(documents, "Deployment", workload("workers"))
    (container,) = worker["spec"]["template"]["spec"]["containers"]
    assert environment(container)["TEMPORAL_URL"] == address


@pytest.mark.parametrize(
    "settings",
    [
        {"nameOverride": "temporal"},
        {"temporal.nameOverride": "platform"},
        {"temporal.fullnameOverride": "raven-platform"},
    ],
    ids=[
        "chart-name-override-equals-temporal",
        "temporal-name-equals-chart-name",
        "temporal-fullname-equals-ui-fullname",
    ],
)
def test_temporal_names_that_collide_with_platform_names_are_rejected(
    chart_dir: str, settings: dict[str, Setting]
) -> None:
    stderr = render_error(Path(chart_dir), settings)
    assert "would collide with platform resources" in stderr


def platform_components(chart: Path) -> set[str]:
    """Component names the chart uses to name platform objects, read from its templates."""
    names: set[str] = set()
    for path in (chart / "templates").iterdir():
        if path.name != "temporal.yaml" and path.suffix in {".yaml", ".tpl"}:
            names |= set(re.findall(r'"component" "([a-z-]+)"', path.read_text()))
    return names


TEMPORAL_SUFFIXES = (
    "frontend",
    "history",
    "matching",
    "worker",
    "frontend-headless",
    "history-headless",
    "matching-headless",
    "worker-headless",
    "namespace",
    "operator",
    "token-generation",
)


def collision_prone_temporal_names(components: set[str]) -> set[str]:
    """Temporal base names ("" = the UI fullname itself) for which some
    `<temporal>-<suffix>` equals some `<ui>-<component>`."""
    names: set[str] = set()
    for component in components:
        for suffix in TEMPORAL_SUFFIXES:
            if component == suffix:
                names.add("")
            elif component.endswith(f"-{suffix}"):
                names.add(component.removesuffix(f"-{suffix}"))
    return names


@pytest.mark.parametrize("form", ["name-override", "fullname-override"])
def test_no_temporal_override_collides_with_any_platform_component(
    chart_dir: str, form: str
) -> None:
    """A colliding name must fail at render; anything that renders must be unique."""
    chart = Path(chart_dir)
    components = platform_components(chart)
    assert {"caddy-config", "litellm-config", "unified-api"} <= components
    assert collision_prone_temporal_names({"x-frontend"}) == {"x"}
    candidates = collision_prone_temporal_names(components)
    assert "" in candidates
    # `<ui>-caddy-config` and `<ui>-litellm-config` differ from Temporal's ConfigMaps only by the hash.
    candidates |= {"caddy", "litellm"}
    for candidate in sorted(candidates):
        if form == "name-override":
            if not candidate:
                continue  # an empty name cannot be expressed as a name override
            settings: dict[str, Setting] = {"temporal.nameOverride": candidate}
        else:
            base = f"{PLATFORM}-{candidate}" if candidate else PLATFORM
            settings = {"temporal.fullnameOverride": base}
        release = PLATFORM  # UI fullname equals the release name
        component = candidate or "(ui fullname)"
        result = helm_template(chart, settings, release=release)
        if result.returncode != 0:
            assert "would collide with platform resources" in result.stderr, component
            continue
        identities = [
            (
                document["kind"],
                document["metadata"].get("namespace", NAMESPACE),
                document["metadata"]["name"],
            )
            for document in yaml.safe_load_all(result.stdout)
            if document
        ]
        duplicates = [item for item, count in Counter(identities).items() if count > 1]
        assert duplicates == [], component


def test_temporal_name_collision_check_only_applies_to_the_full_profile(
    chart_dir: str,
) -> None:
    documents = render(
        Path(chart_dir),
        {
            "temporal.enabled": False,
            "temporalDev.enabled": True,
            "temporal.nameOverride": "platform",
        },
    )
    assert not temporal_deployments(documents)


def test_temporal_frontend_port_override_reaches_every_consumer(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"temporal.server.frontend.service.port": 7338})
    deployment = temporal_deployments(documents)["frontend"]
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    assert {port["name"]: port["containerPort"] for port in container["ports"]}[
        "rpc"
    ] == 7338
    _, temporal_frontend = frontend_services(documents)
    assert {port["name"]: port["port"] for port in temporal_frontend["spec"]["ports"]}[
        "grpc-rpc"
    ] == 7338
    address = f"{TEMPORAL_FRONTEND}.{NAMESPACE}.svc.cluster.local:7338"
    (create,) = resource(documents, "Job", f"{RELEASE}-temporal-namespace-1")["spec"][
        "template"
    ]["spec"]["containers"]
    assert environment(create)["TEMPORAL_ADDRESS"] == address
    worker = resource(documents, "Deployment", workload("workers"))
    (worker_container,) = worker["spec"]["template"]["spec"]["containers"]
    assert environment(worker_container)["TEMPORAL_URL"] == address
    temporal_policy = resource(documents, "NetworkPolicy", workload("temporal-netpol"))
    for direction in ("ingress", "egress"):
        ports = {port for _, port in policy_ports(temporal_policy, direction)}
        assert 7338 in ports
        assert 7233 not in ports
    for component in ("temporal-namespace-netpol", "workers-netpol"):
        policy = resource(documents, "NetworkPolicy", workload(component))
        assert allowed_workloads(documents, policy, "egress", 7338) == {
            TEMPORAL_FRONTEND
        }
        assert not rules_for_port(policy, "egress", 7233)


DATABASE_SELECTOR = {"cluster-name": f"{RELEASE}-db"}
PRIVATE_CIDRS = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"}
PEER_KEYS = {"ingress": "from", "egress": "to"}
TEMPORAL_RING_PORTS = (7234, 7235, 6933, 6934, 6935, 6939)
NETWORK_POLICY_PROFILES = ("default", "kind", "temporal-dev", "litellm")


def render_profile(chart_dir: str, profile: str) -> list[Manifest]:
    chart = Path(chart_dir)
    if profile == "kind":
        return render(chart, values_files=[chart / "values-kind.yaml"])
    if profile == "temporal-dev":
        return render(chart, {"temporal.enabled": False, "temporalDev.enabled": True})
    if profile == "litellm":
        return render(chart, {"litellm.enabled": True})
    return render(chart)


def rule_ports(rule: Manifest) -> set[int]:
    return {entry["port"] for entry in rule.get("ports", []) if "port" in entry}


def rules_for_port(policy: Manifest, direction: str, port: int) -> list[Manifest]:
    return [
        rule for rule in policy["spec"].get(direction) or [] if port in rule_ports(rule)
    ]


def policy_ports(policy: Manifest, direction: str) -> set[tuple[str, int]]:
    """Every (protocol, port) a policy opens in one direction."""
    return {
        (entry["protocol"], entry["port"])
        for rule in policy["spec"].get(direction) or []
        for entry in rule.get("ports", [])
        if "port" in entry
    }


def peer_kinds(policy: Manifest, direction: str) -> set[str]:
    """Selector kinds (podSelector, namespaceSelector, ipBlock) used as peers."""
    return {
        kind
        for rule in policy["spec"].get(direction) or []
        for peer in rule.get(PEER_KEYS[direction], [])
        for kind in peer
    }


def allowed_workloads(
    documents: list[Manifest], policy: Manifest, direction: str, port: int
) -> set[str]:
    """In-release workloads reachable on `port` through same-namespace pod peers."""
    allowed: set[str] = set()
    for rule in rules_for_port(policy, direction, port):
        for peer in rule.get(PEER_KEYS[direction], []):
            if "podSelector" in peer and "namespaceSelector" not in peer:
                allowed |= policy_pods(documents, peer["podSelector"])
    return allowed


def allowed_namespaces(policy: Manifest, direction: str, port: int) -> set[str]:
    return {
        peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
        for rule in rules_for_port(policy, direction, port)
        for peer in rule.get(PEER_KEYS[direction], [])
        if "namespaceSelector" in peer
    }


def egress_ports_to(policy: Manifest, selector: Mapping[str, str]) -> set[int]:
    return {
        port
        for rule in policy["spec"].get("egress") or []
        for peer in rule.get("to", [])
        if peer.get("podSelector") == {"matchLabels": selector}
        and "namespaceSelector" not in peer
        for port in rule_ports(rule)
    }


def public_egress_ports(policy: Manifest) -> set[int]:
    ports: set[int] = set()
    for rule in policy["spec"].get("egress") or []:
        for peer in rule.get("to", []):
            if "ipBlock" in peer:
                assert peer["ipBlock"]["cidr"] == "0.0.0.0/0"
                assert PRIVATE_CIDRS <= set(peer["ipBlock"]["except"])
                ports |= rule_ports(rule)
    return ports


def assert_peer_is_scoped(
    documents: list[Manifest], policy_name: str, peer: Manifest
) -> None:
    pod, namespace = peer.get("podSelector"), peer.get("namespaceSelector")
    if "ipBlock" in peer:
        assert pod is None and namespace is None, policy_name
        if peer["ipBlock"]["cidr"] == "0.0.0.0/0":
            assert PRIVATE_CIDRS <= set(peer["ipBlock"].get("except", [])), policy_name
        return
    assert pod is not None or namespace is not None, f"{policy_name}: empty peer"
    if namespace is not None:
        assert namespace.get("matchLabels"), (
            f"{policy_name}: namespaceSelector selects every namespace"
        )
        # `allowed_namespaces` and `pod_reach` read the labels only.
        assert set(namespace) == {"matchLabels"}, policy_name
    if pod is not None:
        assert pod.get("matchLabels"), f"{policy_name}: podSelector selects every pod"
    if pod is not None and namespace is None:
        labels = pod["matchLabels"]
        if "cluster-name" in labels:  # Spilo/Zalando pods have no chart template
            assert pod == {"matchLabels": DATABASE_SELECTOR}, policy_name
            resource(documents, "postgresql", DATABASE_SELECTOR["cluster-name"])
        else:
            assert policy_pods(documents, pod), (
                f"{policy_name}: peer {pod} matches no rendered workload"
            )


@pytest.mark.parametrize("profile", NETWORK_POLICY_PROFILES)
def test_network_policies_are_scoped_to_real_pods(chart_dir: str, profile: str) -> None:
    documents = render_profile(chart_dir, profile)
    policies = [d for d in documents if d["kind"] == "NetworkPolicy"]
    assert policies
    covered: set[str] = set()
    for policy in policies:
        name, spec = policy["metadata"]["name"], policy["spec"]
        assert set(spec["policyTypes"]) == {"Ingress", "Egress"}, name
        assert spec["podSelector"].get("matchLabels"), (
            f"{name}: empty podSelector selects every pod"
        )
        selected = policy_pods(documents, spec["podSelector"])
        assert selected, f"{name}: podSelector matches no rendered workload"
        covered |= selected
        for direction, key in PEER_KEYS.items():
            for rule in spec.get(direction) or []:
                assert rule.get("ports"), f"{name}: {direction} rule opens every port"
                assert rule.get(key), f"{name}: {direction} rule allows every peer"
                for peer in rule[key]:
                    assert_peer_is_scoped(documents, name, peer)
    uncovered = set(pod_templates(documents)) - covered
    assert not uncovered, f"workloads without a NetworkPolicy: {uncovered}"


def test_service_network_policy_contracts(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"litellm.enabled": True})
    api, workers = workload("unified-api"), workload("workers")
    litellm, langfuse = workload("litellm"), workload("langfuse")

    def policy(component: str) -> Manifest:
        return resource(documents, "NetworkPolicy", workload(component))

    default_dns_ports = {("UDP", 53), ("TCP", 53), ("UDP", 5353), ("TCP", 5353)}

    litellm_policy = policy("litellm-netpol")
    assert allowed_workloads(documents, litellm_policy, "ingress", 4000) == {
        api,
        workers,
    }
    assert allowed_workloads(documents, litellm_policy, "egress", 3000) == {langfuse}
    assert allowed_namespaces(litellm_policy, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(litellm_policy, "egress", 5353) == {"openshift-dns"}
    assert public_egress_ports(litellm_policy) == {443}
    assert egress_ports_to(litellm_policy, DATABASE_SELECTOR) == set()
    assert policy_ports(litellm_policy, "ingress") == {("TCP", 4000)}
    assert policy_ports(litellm_policy, "egress") == default_dns_ports | {
        ("TCP", 3000),
        ("TCP", 443),
    }

    langfuse_policy = policy("langfuse-netpol")
    assert allowed_workloads(documents, langfuse_policy, "ingress", 3000) == {
        litellm,
        workers,
        api,
    }
    assert egress_ports_to(langfuse_policy, DATABASE_SELECTOR) == {5432}
    assert allowed_namespaces(langfuse_policy, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(langfuse_policy, "egress", 5353) == {"openshift-dns"}
    assert public_egress_ports(langfuse_policy) == set()
    assert policy_ports(langfuse_policy, "ingress") == {("TCP", 3000)}
    assert policy_ports(langfuse_policy, "egress") == default_dns_ports | {
        ("TCP", 5432),
    }

    api_policy = policy("unified-api-ingress")
    assert allowed_workloads(documents, api_policy, "ingress", 8000) == {
        workload("caddy-tailscale"),
    }
    assert allowed_workloads(documents, api_policy, "egress", 4000) == {litellm}
    assert allowed_workloads(documents, api_policy, "egress", 3000) == {langfuse}
    assert not rules_for_port(api_policy, "egress", 7233)
    assert egress_ports_to(api_policy, DATABASE_SELECTOR) == {5432}
    assert allowed_namespaces(api_policy, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(api_policy, "egress", 5353) == {"openshift-dns"}
    assert public_egress_ports(api_policy) == {443}
    assert policy_ports(api_policy, "ingress") == {("TCP", 8000)}

    workers_policy = policy("workers-netpol")
    assert workers_policy["spec"]["ingress"] == []
    assert allowed_workloads(documents, workers_policy, "egress", 3000) == {langfuse}
    assert allowed_workloads(documents, workers_policy, "egress", 4000) == {litellm}
    assert not rules_for_port(workers_policy, "egress", 8000)
    assert allowed_workloads(documents, workers_policy, "egress", 7233) == {
        TEMPORAL_FRONTEND
    }
    assert allowed_namespaces(workers_policy, "egress", 50051) == {"agent-substrate"}
    assert allowed_namespaces(workers_policy, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(workers_policy, "egress", 5353) == {"openshift-dns"}

    temporal_policy = policy("temporal-netpol")
    pods = pod_templates(documents)
    servers = {f"{RELEASE}-temporal-{role}" for role in TEMPORAL_ROLES}
    assert policy_pods(documents, temporal_policy["spec"]["podSelector"]) == servers
    for port in (7233, *TEMPORAL_RING_PORTS):
        for direction in ("ingress", "egress"):
            peers = allowed_workloads(documents, temporal_policy, direction, port)
            assert peers == servers, (direction, port)
    for name in servers:  # every rpc/membership containerPort must stay reachable
        (container,) = pods[name]["spec"]["containers"]
        for port in container["ports"]:
            if port["name"] in {"rpc", "membership"}:
                reachable = allowed_workloads(
                    documents, temporal_policy, "ingress", port["containerPort"]
                )
                assert servers <= reachable, (name, port)
    assert egress_ports_to(temporal_policy, DATABASE_SELECTOR) == {5432}
    assert allowed_namespaces(temporal_policy, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(temporal_policy, "egress", 5353) == {"openshift-dns"}
    assert public_egress_ports(temporal_policy) == set()
    # Exact surface: any extra port, protocol or peer kind widens the policy.
    ring = {("TCP", port) for port in (7233, *TEMPORAL_RING_PORTS)}
    dns_and_database = default_dns_ports | {("TCP", 5432)}
    assert policy_ports(temporal_policy, "ingress") == ring
    assert policy_ports(temporal_policy, "egress") == ring | dns_and_database
    assert peer_kinds(temporal_policy, "ingress") == {"podSelector"}
    assert peer_kinds(temporal_policy, "egress") == {
        "podSelector",
        "namespaceSelector",
    }

    frontend_policy = policy("temporal-frontend-netpol")
    assert policy_pods(documents, frontend_policy["spec"]["podSelector"]) == {
        TEMPORAL_FRONTEND
    }
    assert allowed_workloads(documents, frontend_policy, "ingress", 7233) == {
        workers,
        NAMESPACE_JOB,
    }
    assert policy_ports(frontend_policy, "ingress") == {("TCP", 7233)}
    assert peer_kinds(frontend_policy, "ingress") == {"podSelector"}
    assert frontend_policy["spec"]["egress"] == []

    for component, job, port in (
        ("temporal-schema-netpol", SCHEMA_JOB, 5432),
        ("temporal-namespace-netpol", NAMESPACE_JOB, 7233),
    ):
        job_policy = policy(component)
        assert policy_pods(documents, job_policy["spec"]["podSelector"]) == {job}
        assert job_policy["spec"]["ingress"] == []
        assert policy_ports(job_policy, "egress") == default_dns_ports | {("TCP", port)}
        assert peer_kinds(job_policy, "egress") == {"podSelector", "namespaceSelector"}
    assert egress_ports_to(policy("temporal-schema-netpol"), DATABASE_SELECTOR) == {
        5432
    }
    assert allowed_workloads(
        documents, policy("temporal-namespace-netpol"), "egress", 7233
    ) == {TEMPORAL_FRONTEND}

    custom_dns_docs = render(
        Path(chart_dir),
        {"litellm.enabled": True},
        json_settings={
            "networkPolicy.dnsEgress": [{"namespace": "coredns-custom", "port": 1053}]
        },
    )
    for policy_name in (
        "tailscale-egress",
        "unified-api-ingress",
        "litellm-netpol",
        "langfuse-netpol",
        "workers-netpol",
        "temporal-netpol",
        "temporal-schema-netpol",
        "temporal-namespace-netpol",
        "rustfs-bucket-init-netpol",
        "vikunja-netpol",
    ):
        custom_policy = resource(
            custom_dns_docs, "NetworkPolicy", workload(policy_name)
        )
        assert allowed_namespaces(custom_policy, "egress", 1053) == {"coredns-custom"}
        assert allowed_namespaces(custom_policy, "egress", 53) == set()
        assert allowed_namespaces(custom_policy, "egress", 5353) == set()


def test_temporal_dev_network_policy_contract(chart_dir: str) -> None:
    documents = render_profile(chart_dir, "kind")
    dev, workers = workload("temporal-dev"), workload("workers")
    dev_policy = resource(documents, "NetworkPolicy", workload("temporal-dev-netpol"))
    assert allowed_workloads(documents, dev_policy, "ingress", 7233) == {workers}
    assert dev_policy["spec"]["egress"] == []
    assert not {
        workload(f"temporal-{name}")
        for name in ("netpol", "frontend-netpol", "schema-netpol", "namespace-netpol")
    } & names_of(documents, "NetworkPolicy")
    workers_policy = resource(documents, "NetworkPolicy", workload("workers-netpol"))
    assert allowed_workloads(documents, workers_policy, "egress", 7233) == {dev}
    api_policy = resource(documents, "NetworkPolicy", workload("unified-api-ingress"))
    assert not rules_for_port(api_policy, "egress", 7233)
    assert api_policy["spec"]["ingress"] == []
    assert pod_reach(documents, {dev}) == {(workers, dev, "TCP/7233")}


TEMPORAL_SERVERS = {role: f"{RELEASE}-temporal-{role}" for role in TEMPORAL_ROLES}
TEMPORAL_PEER_PORTS = {
    "frontend": (7233, 6933),
    "history": (7234, 6934),
    "matching": (7235, 6935),
    "worker": (6939,),
}
Reach = set[tuple[str, str, str]]


def pod_reach(documents: list[Manifest], targets: set[str]) -> Reach:
    """Every (source, destination, protocol/port) the policies leave open around `targets`.

    A connection between two pods of the release needs both sides: the source's egress and the target's
    ingress. Policies add up, and a pod that no policy selects is open. Peers outside the release (a
    namespace, a CIDR or the database cluster) are listed from the rules of `targets` alone.
    """
    pods = pod_templates(documents)
    policies = {
        pod: [
            document
            for document in documents
            if document["kind"] == "NetworkPolicy"
            and pod_selector_matches(
                document["spec"]["podSelector"], template["metadata"]["labels"]
            )
        ]
        for pod, template in pods.items()
    }

    for applied in policies.values():
        for policy in applied:
            for direction, key in PEER_KEYS.items():
                for rule in policy["spec"].get(direction) or []:
                    # Left out or empty, either list would mean "any".
                    assert rule.get(key) and rule.get("ports"), policy["metadata"]
                    # The checks here compare single ports, so a range would go unseen.
                    assert not any("endPort" in entry for entry in rule["ports"])

    def admits(pod: str, direction: str, peer: str, protocol: str, number: int) -> bool:
        return not policies[pod] or any(
            entry["protocol"] == protocol
            and entry.get("port", number) == number
            and "podSelector" in selector
            and "namespaceSelector" not in selector
            and pod_selector_matches(
                selector["podSelector"], pods[peer]["metadata"]["labels"]
            )
            for policy in policies[pod]
            for rule in policy["spec"].get(direction) or []
            for entry in rule["ports"]
            for selector in rule[PEER_KEYS[direction]]
        )

    def listening_containers(pod_spec: Manifest) -> list[Manifest]:
        sidecars = [
            container
            for container in pod_spec.get("initContainers") or []
            if container.get("restartPolicy") == "Always"
        ]
        return [*pod_spec["containers"], *sidecars]

    reach = {
        (source, target, f"{protocol}/{number}")
        for target in targets
        for container in listening_containers(pods[target]["spec"])
        for port in container.get("ports", [])
        for protocol, number in [(port.get("protocol", "TCP"), port["containerPort"])]
        for source in pods
        if admits(source, "egress", target, protocol, number)
        and admits(target, "ingress", source, protocol, number)
    }
    for pod in targets:
        assert policies[pod], f"{pod}: no policy selects it, so anything reaches it"
        for policy, (direction, key) in product(policies[pod], PEER_KEYS.items()):
            for rule in policy["spec"].get(direction) or []:
                for peer, entry in product(rule[key], rule["ports"]):
                    if "namespaceSelector" in peer:
                        labels = peer["namespaceSelector"]["matchLabels"]
                        outside = labels["kubernetes.io/metadata.name"]
                    elif "ipBlock" in peer:
                        outside = peer["ipBlock"]["cidr"]
                    elif peer["podSelector"] == {"matchLabels": DATABASE_SELECTOR}:
                        outside = "database"
                    else:
                        continue
                    source, target = (
                        (pod, outside) if direction == "egress" else (outside, pod)
                    )
                    port = f"{entry['protocol']}/{entry.get('port', '*')}"
                    reach.add((source, target, port))
    return reach


def temporal_reach(documents: list[Manifest]) -> Reach:
    return pod_reach(documents, {*TEMPORAL_SERVERS.values(), *temporal_jobs(documents)})


def expected_temporal_reach(frontend_callers: set[str], frontend_port: int) -> Reach:
    """Servers reach each other's peer ports, callers the frontend port, and nobody the HTTP (7243) or metrics
    (9090) ports. Servers and the schema Job reach the database; they and the namespace Job reach DNS."""
    servers = set(TEMPORAL_SERVERS.values())
    peers = {
        (source, TEMPORAL_SERVERS[role], f"TCP/{frontend_port if p == 7233 else p}")
        for source in servers
        for role, ports in TEMPORAL_PEER_PORTS.items()
        for p in ports
    }
    callers = {
        (caller, TEMPORAL_FRONTEND, f"TCP/{frontend_port}")
        for caller in frontend_callers
    }
    database = {(pod, "database", "TCP/5432") for pod in servers | {SCHEMA_JOB}}
    dns = {
        (pod, namespace, port)
        for pod in servers | {SCHEMA_JOB} | ({NAMESPACE_JOB} & frontend_callers)
        for namespace, port in (
            ("kube-system", "UDP/53"),
            ("kube-system", "TCP/53"),
            ("openshift-dns", "UDP/5353"),
            ("openshift-dns", "TCP/5353"),
        )
    }
    api_server = {(TEMPORAL_FRONTEND, TEST_KUBE_API_CIDR, "TCP/6443")}
    return peers | callers | database | dns | api_server


# 6934 and 7234 are history's own ports, which the frontend's callers must not reach through such a value.
@pytest.mark.parametrize("port", [7233, 7338, 6934, 7234])
@pytest.mark.parametrize("workers", [True, False], ids=["workers", "no-workers"])
@pytest.mark.parametrize(
    "namespace_job", [True, False], ids=["namespace-job", "no-namespace-job"]
)
def test_only_the_named_callers_reach_temporal(
    chart_dir: str, workers: bool, namespace_job: bool, port: int
) -> None:
    documents = render(
        Path(chart_dir),
        {
            "litellm.enabled": True,
            "workers.enabled": workers,
            "temporal.server.config.namespaces.create": namespace_job,
            "temporal.server.frontend.service.port": port,
        },
    )
    callers = {
        name
        for name, enabled in (
            (workload("workers"), workers),
            (NAMESPACE_JOB, namespace_job),
        )
        if enabled
    }
    assert temporal_reach(documents) == expected_temporal_reach(callers, port)

    # A path needs both sides, so the servers' side is also checked alone.
    servers = set(TEMPORAL_SERVERS.values())
    accepted = {
        name: {
            source
            for policy in documents
            if policy["kind"] == "NetworkPolicy"
            and name in policy_pods(documents, policy["spec"]["podSelector"])
            for source in allowed_workloads(documents, policy, "ingress", port)
        }
        for name in servers
    }
    assert accepted == {
        name: servers | (callers if name == TEMPORAL_FRONTEND else set())
        for name in servers
    }


def narrowed_policies(policy: Manifest) -> Iterator[tuple[str, Manifest]]:
    """The policy once per peer and once per port, each time with that one entry removed."""
    for direction, peer_key in PEER_KEYS.items():
        for index, rule in enumerate(policy["spec"].get(direction) or []):
            for key in (peer_key, "ports"):
                for position, entry in enumerate(rule[key]):
                    narrowed = deepcopy(policy)
                    rules = narrowed["spec"][direction]
                    del rules[index][key][position]
                    if not rules[index][key]:  # an empty list would mean "any"
                        del rules[index]
                    yield f"{direction}[{index}].{key} {entry}", narrowed


def test_temporal_reach_notices_missing_rules_and_new_paths(chart_dir: str) -> None:
    """Controls: the exact comparison above fails when any one entry of the policies goes, or when a new path opens.

    A path needs a rule on both sides. A rule widened on one side only is caught by the one-sided
    assertions in `test_service_network_policy_contracts`.
    """
    documents = render(Path(chart_dir))
    expected = temporal_reach(documents)

    def reach_with(policy: Manifest) -> Reach:
        name = policy["metadata"]["name"]
        others = [
            d
            for d in documents
            if (d["kind"], d["metadata"]["name"]) != ("NetworkPolicy", name)
        ]
        return temporal_reach([*others, policy])

    (
        servers_policy,
        frontend_policy,
        schema_policy,
        namespace_policy,
        workers_policy,
        api_policy,
    ) = (
        resource(documents, "NetworkPolicy", workload(component))
        for component in (
            "temporal-netpol",
            "temporal-frontend-netpol",
            "temporal-schema-netpol",
            "temporal-namespace-netpol",
            "workers-netpol",
            "unified-api-ingress",
        )
    )
    (workers_rule,) = rules_for_port(workers_policy, "egress", 7233)
    workers_policy = deepcopy(workers_policy)
    workers_policy["spec"]["egress"] = [workers_rule]
    for policy in (
        servers_policy,
        frontend_policy,
        schema_policy,
        namespace_policy,
        workers_policy,
    ):
        mutants = dict(narrowed_policies(policy))
        assert mutants
        for change, mutant in mutants.items():
            missing = expected - reach_with(mutant)
            assert missing, (policy["metadata"]["name"], change)

    # Without its expression, the servers' selector lets the Jobs into the peer rules.
    widened = deepcopy(servers_policy)
    selectors = [widened["spec"]["podSelector"]] + [
        peer["podSelector"]
        for direction, key in PEER_KEYS.items()
        for rule in widened["spec"][direction]
        for peer in rule[key]
        if "podSelector" in peer
    ]
    assert sum("matchExpressions" in selector for selector in selectors) == 3
    for selector in selectors:
        selector.pop("matchExpressions", None)
    assert {
        (job, TEMPORAL_SERVERS["history"], "TCP/7234")
        for job in (SCHEMA_JOB, NAMESPACE_JOB)
    } <= reach_with(widened) - expected

    # An expression that no worker meets cuts the workers off, although the labels still match.
    unmet = deepcopy(frontend_policy)
    for peer in unmet["spec"]["ingress"][0]["from"]:
        peer["podSelector"]["matchExpressions"] = [
            {"key": "app", "operator": "NotIn", "values": ["workers"]}
        ]
    assert expected - reach_with(unmet) == {
        (workload("workers"), TEMPORAL_FRONTEND, "TCP/7233")
    }

    # The API needs a rule on both sides, so either one alone changes nothing; both are asserted absent.
    api_labels = api_policy["spec"]["podSelector"]["matchLabels"]
    opened = deepcopy(frontend_policy)
    opened["spec"]["ingress"].append(
        {
            "from": [{"podSelector": {"matchLabels": api_labels}}],
            "ports": [{"protocol": "TCP", "port": 7233}],
        }
    )
    api_policy["spec"]["egress"].append(workers_rule)
    assert reach_with(opened) - expected == {
        (workload("unified-api"), TEMPORAL_FRONTEND, "TCP/7233")
    }

    # Policies add up, so a second one can open a port to sources outside the release.
    namespace = {"kubernetes.io/metadata.name": "elsewhere"}
    second = deepcopy(servers_policy)
    second["metadata"]["name"] = workload("second")
    second["spec"]["egress"] = []
    second["spec"]["ingress"] = [
        {
            "from": [
                {"namespaceSelector": {"matchLabels": namespace}},
                {"ipBlock": {"cidr": "10.0.0.0/8"}},
            ],
            "ports": [{"protocol": "TCP", "port": 7234}],
        }
    ]
    assert {
        ("elsewhere", TEMPORAL_SERVERS["history"], "TCP/7234"),
        ("10.0.0.0/8", TEMPORAL_SERVERS["history"], "TCP/7234"),
    } <= reach_with(second) - expected


def frontend_listeners(documents: list[Manifest]) -> list[int]:
    """Every port the Temporal frontend pod listens on, the configured pprof port included."""
    deployment = resource(documents, "Deployment", TEMPORAL_FRONTEND)
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    config = temporal_config_map(documents, "config")["data"]
    (pprof,) = re.findall(r"pprof:\n\s+port: (\d+)\n", config["config_template.yaml"])
    return [*(port["containerPort"] for port in container["ports"]), int(pprof)]


def test_temporal_frontend_port_is_refused_only_when_the_frontend_already_uses_it(
    chart_dir: str,
) -> None:
    chart, key = Path(chart_dir), "temporal.server.frontend.service.port"
    taken = set(frontend_listeners(render(chart))) - {7233}
    assert taken == {6933, 7243, 7936, 9090}
    for port in sorted(taken):
        assert f"{key} must not be {port}:" in render_error(chart, {key: port})
    # The ports of the other servers, each in its own pod, and an unrelated one.
    for port in (7234, 7235, 6934, 6935, 6939, 7338):
        documents = render(chart, {key: port})
        listeners = frontend_listeners(documents)
        assert port in listeners
        assert len(listeners) == len(set(listeners)), port
        _, service = frontend_services(documents)
        numbers = [entry["port"] for entry in service["spec"]["ports"]]
        assert len(numbers) == len(set(numbers)), port


def test_network_policies_omit_disabled_components(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir), {"litellm.enabled": False, "langfuse.enabled": False}
    )
    names = names_of(documents, "NetworkPolicy")
    assert not {workload("litellm-netpol"), workload("langfuse-netpol")} & names
    for component in ("unified-api-ingress", "workers-netpol"):
        policy = resource(documents, "NetworkPolicy", workload(component))
        for port in (4000, 3000):
            assert not rules_for_port(policy, "egress", port), component


@pytest.mark.parametrize("litellm", [False, True])
@pytest.mark.parametrize("langfuse", [False, True])
def test_egress_names_exactly_the_enabled_components(
    chart_dir: str, litellm: bool, langfuse: bool
) -> None:
    documents = render(
        Path(chart_dir), {"litellm.enabled": litellm, "langfuse.enabled": langfuse}
    )
    api, workers = (
        resource(documents, "NetworkPolicy", workload(name))
        for name in ("unified-api-ingress", "workers-netpol")
    )
    for policy in (api, workers):
        for component, port, enabled in (
            ("litellm", 4000, litellm),
            ("langfuse", 3000, langfuse),
        ):
            expected = {workload(component)} if enabled else set()
            assert allowed_workloads(documents, policy, "egress", port) == expected


def test_workers_cannot_reach_unified_api(chart_dir: str) -> None:
    """Only the ingress reaches unified-api."""
    api, workers, caddy = (
        workload("unified-api"),
        workload("workers"),
        workload("caddy-tailscale"),
    )
    for profile, documents in i16_profiles(Path(chart_dir)).items():
        workers_policy = resource(
            documents, "NetworkPolicy", workload("workers-netpol")
        )
        api_policy = resource(
            documents, "NetworkPolicy", workload("unified-api-ingress")
        )
        assert not rules_for_port(workers_policy, "egress", 8000), profile
        assert workers not in allowed_workloads(
            documents, api_policy, "ingress", 8000
        ), profile

        expected_reach = {(caddy, api, "TCP/8000")} if profile == "default" else set()
        inbound_to_api = {
            edge for edge in pod_reach(documents, {api}) if edge[1] == api
        }
        assert inbound_to_api == expected_reach, profile


@pytest.mark.parametrize("profile", ["default", "kind", "temporal-dev"])
def test_litellm_is_off_unless_enabled(chart_dir: str, profile: str) -> None:
    documents = render_profile(chart_dir, profile)
    for kind in ("Deployment", "Service"):
        assert workload("litellm") not in names_of(documents, kind)
    assert names_mentioning(documents, "berriai/litellm") == []
    # The API still serves the model configuration from this file.
    assert workload("litellm-config") in names_of(documents, "ConfigMap")


def test_runtime_environment_and_pull_policy_are_rendered(chart_dir: str) -> None:
    chart = Path(chart_dir)
    default = render(chart)
    kind = render(chart, values_files=[chart / "values-kind.yaml"])

    def container(documents: list[Manifest], component: str) -> Manifest:
        deployment = resource(documents, "Deployment", workload(component))
        return deployment["spec"]["template"]["spec"]["containers"][0]

    rustfs = container(default, "rustfs")
    assert environment(rustfs)["RUSTFS_OBS_LOG_DIRECTORY"] == ""
    langfuse = container(default, "langfuse")
    assert environment(langfuse)["HOME"] == "/tmp"
    assert "/tmp" in {mount["mountPath"] for mount in langfuse["volumeMounts"]}
    temporal_dev = container(kind, "temporal-dev")
    assert environment(temporal_dev)["USER"] == "temporal"
    assert environment(temporal_dev)["HOME"] in {
        mount["mountPath"] for mount in temporal_dev["volumeMounts"]
    }
    for component in (
        "unified-api",
        "frontend",
        "workers",
        "caddy-tailscale",
        "vikunja",
    ):
        pod = resource(default, "Deployment", workload(component))["spec"]["template"][
            "spec"
        ]
        assert {c["imagePullPolicy"] for c in pod["containers"]} == {"Always"}, (
            component
        )


PLATFORM_PORTS = (
    "rustfs.service.port",
    "rustfs.consolePort",
    "unifiedApi.service.port",
    "frontend.service.port",
    "workers.health.port",
    "workers.substratePort",
    "litellm.service.port",
    "langfuse.service.port",
    "temporalDev.service.port",
    "temporal.server.frontend.service.port",
)
SUBSTRATE_PORTS = ("ateapi.service.port", "database.port", "rustfs.port")
BAD_PORTS = (0, 65536)
BAD_DNS_LABELS = ("Bad_Name", "-leading", "trailing-", "")
REFUSED_TEMPORAL_NAMESPACES = ("temporal-system", "sandbox", "workspace", "a/b")


def rejected(chart: str, key: str, *values: Setting) -> list[tuple[str, str, Setting]]:
    return [(chart, key, value) for value in values]


def _batch_invalid_values(
    cases: Sequence[tuple[str, str, Setting]],
) -> list[Any]:
    """Pack non-overlapping invalid overrides per chart into grouped helm calls."""
    batches_by_chart: dict[str, list[dict[str, Setting]]] = {}
    for chart, key, value in cases:
        chart_batches = batches_by_chart.setdefault(chart, [])
        for batch in chart_batches:
            if key not in batch:
                batch[key] = value
                break
        else:
            chart_batches.append({key: value})
    return [
        pytest.param(chart, batch, id=f"{chart}-invalid-batch-{index}")
        for chart, chart_batches in batches_by_chart.items()
        for index, batch in enumerate(chart_batches, start=1)
    ]


INVALID_VALUE_CASES: list[tuple[str, str, Setting]] = [
    *(c for port in PLATFORM_PORTS for c in rejected(PLATFORM, port, *BAD_PORTS)),
    *(c for port in SUBSTRATE_PORTS for c in rejected(SUBSTRATE, port, *BAD_PORTS)),
    *rejected(PLATFORM, "database.port", 5544),
    *rejected(PLATFORM, "workers.temporalNamespace", *BAD_DNS_LABELS, "a" * 47),
    # Temporal's own namespace, the two whose audiences the token rule lets through, and a slash, which ends the generation.
    *rejected(PLATFORM, "workers.temporalNamespace", *REFUSED_TEMPORAL_NAMESPACES),
    *rejected(PLATFORM, "temporal.tls.revision", 0, -1, "1.5", "one", 2**53),
    *rejected(PLATFORM, "temporal.access.generation", 0, -1, "1.5", "one", 2**53),
    *rejected(PLATFORM, "workers.substrateNamespace", *BAD_DNS_LABELS, "a" * 64),
    *rejected(PLATFORM, "rustfs.substrateNamespace", *BAD_DNS_LABELS, "a" * 64),
    *rejected(PLATFORM, "rustfs.snapshotBucket", "Invalid_Bucket", "ab", "a" * 64),
    *rejected(PLATFORM, "rustfs.bucketInit.region", "US_EAST_1", "eu-west-1"),
    *rejected(PLATFORM, "networkPolicy.dnsEgress[0].namespace", "Bad_NS"),
    *rejected(PLATFORM, "networkPolicy.dnsEgress[0].port", 0, 65536),
    *rejected(
        PLATFORM,
        "database.substrateUser",
        "postgres",
        "platform",
        "langfuse",
        "temporal",
        "vikunja",
        "admin",
        "pg_admin",
        "Upper",
        "1abc",
        "",
        "a" * 64,
    ),
    *rejected(
        PLATFORM,
        "database.substrateDatabase",
        "postgres",
        "template0",
        "template1",
        "platform",
        "langfuse",
        "temporal",
        "temporal_visibility",
        "vikunja",
        "Upper",
        "1abc",
        "",
        "a" * 64,
    ),
    *rejected(SUBSTRATE, "platformNamespace", *BAD_DNS_LABELS, "a" * 64),
    *rejected(SUBSTRATE, "workloadNamespace", *BAD_DNS_LABELS, "a" * 64),
    *rejected(SUBSTRATE, "objectstorePlugin.socketVolume.medium", "Disk", "HugePages-"),
    *rejected(SUBSTRATE, "objectstorePlugin.socketVolume.sizeLimit", ""),
    *rejected(
        PLATFORM,
        "temporal.server.config.namespaces.retention",
        "$(id)",
        # Temporal rejects a local-namespace retention below one hour.
        "30m",
        "0s",
        "500ms",
        "0h",
        "0d",
        "3 days",
        "",
        "abc",
    ),
]
INVALID_VALUE_BATCHES = _batch_invalid_values(INVALID_VALUE_CASES)

ACCEPTED_BOUNDARY_VALUES: list[Any] = [
    pytest.param(PLATFORM, {p: 1 for p in PLATFORM_PORTS}, id="platform-ports-min"),
    pytest.param(PLATFORM, {p: 65535 for p in PLATFORM_PORTS}, id="platform-ports-max"),
    pytest.param(
        PLATFORM,
        {
            "workers.temporalNamespace": "a",
            "workers.substrateNamespace": "a",
            "rustfs.substrateNamespace": "a",
            "database.substrateUser": "a",
            "database.substrateDatabase": "a",
        },
        id="platform-single-character-names",
    ),
    pytest.param(
        PLATFORM,
        {
            "workers.temporalNamespace": "a" * 46,
            "workers.substrateNamespace": "a" * 63,
            "rustfs.substrateNamespace": "a" * 63,
            "database.substrateUser": "a" * 63,
            "database.substrateDatabase": "a" * 63,
        },
        id="platform-maximum-length-names",
    ),
    pytest.param(
        PLATFORM,
        {
            "rustfs.enabled": False,
            "dbMigrator.enabled": False,
            "vikunja.enabled": False,
            "workers.enabled": False,
            "rustfs.snapshotBucket": "",
            "rustfs.bucketInit.region": "eu-west-1",
        },
        id="platform-rustfs-disabled-skips-bucket-and-region-bounds",
    ),
    *(
        pytest.param(
            PLATFORM,
            {"temporal.server.config.namespaces.retention": retention},
            id=f"platform-retention-{retention}",
        )
        for retention in ("3d", "72h", "1h", "1d12h")
    ),
    pytest.param(SUBSTRATE, {p: 1 for p in SUBSTRATE_PORTS}, id="substrate-ports-min"),
    pytest.param(
        SUBSTRATE, {p: 65535 for p in SUBSTRATE_PORTS}, id="substrate-ports-max"
    ),
    pytest.param(
        SUBSTRATE,
        {"platformNamespace": "a", "workloadNamespace": "b"},
        id="substrate-single-character-namespaces",
    ),
    pytest.param(
        SUBSTRATE,
        {"platformNamespace": "a" * 63, "workloadNamespace": "b" * 63},
        id="substrate-maximum-length-namespaces",
    ),
    pytest.param(
        SUBSTRATE,
        {
            "podSecurityContext.seccompProfile": None,
            "ateapi.image.tag": "",
            "otel.egress.namespace": None,
            "objectstorePlugin.socketVolume.medium": "",
            "objectstorePlugin.socketVolume.sizeLimit": "1Mi",
        },
        id="substrate-nullable-and-empty-fallback-values",
    ),
    pytest.param(
        SUBSTRATE,
        {"objectstorePlugin.socketVolume.medium": "HugePages-2Mi"},
        id="substrate-socket-volume-hugepages-medium",
    ),
]


def _json_pointer(key: str) -> str:
    return "/" + re.sub(r"\[(\d+)\]", r"/\1", key).replace(".", "/")


@pytest.mark.parametrize("chart,batch", INVALID_VALUE_BATCHES)
def test_values_schema_rejects_out_of_contract_values(
    chart_dir: str, chart: str, batch: dict[str, Setting]
) -> None:
    stderr = render_error(chart_path(chart_dir, chart), batch)
    assert SCHEMA_ERROR in stderr
    for key in batch:
        pointer = _json_pointer(key)
        assert f"at '{pointer}'" in stderr, (key, stderr)


@pytest.mark.parametrize("chart,settings", ACCEPTED_BOUNDARY_VALUES)
def test_values_schema_accepts_boundary_values(
    chart_dir: str, chart: str, settings: dict[str, Setting]
) -> None:
    render(chart_path(chart_dir, chart), settings)


@pytest.mark.parametrize(
    "key,value,pointer",
    [
        ("global.apiServerPorts", [], "/global/apiServerPorts"),
        ("global.apiServerPorts", [0], "/global/apiServerPorts/0"),
        ("global.apiServerPorts", [65536], "/global/apiServerPorts/0"),
        ("global.apiServerCIDRs", [""], "/global/apiServerCIDRs/0"),
    ],
)
def test_substrate_schema_rejects_invalid_api_server_lists(
    chart_dir: str, key: str, value: list[Any], pointer: str
) -> None:
    stderr = render_error(chart_path(chart_dir, SUBSTRATE), json_settings={key: value})
    assert SCHEMA_ERROR in stderr
    assert f"at '{pointer}'" in stderr


@pytest.mark.parametrize("ports", [[1], [65535], [1, 443, 65535]])
def test_substrate_schema_accepts_api_server_port_bounds(
    chart_dir: str, ports: list[int]
) -> None:
    render(
        chart_path(chart_dir, SUBSTRATE), json_settings={"global.apiServerPorts": ports}
    )


@pytest.mark.parametrize(
    "key,value",
    [
        (f"temporal.{group}.{key}", wrong)
        for group in ("server", "schema")
        for key, wrong in (
            ("nodeSelector", "notamap"),
            ("tolerations", "notalist"),
            ("affinity", "notamap"),
            ("podAnnotations", "notamap"),
        )
    ],
)
def test_temporal_scheduling_values_are_schema_validated(
    chart_dir: str, key: str, value: str
) -> None:
    stderr = render_error(Path(chart_dir), string_settings={key: value})
    assert SCHEMA_ERROR in stderr
    assert "/" + key.replace(".", "/") in stderr


@pytest.mark.parametrize(
    "chart,settings,namespace,expected",
    [
        (
            PLATFORM,
            {"temporal.enabled": True, "temporalDev.enabled": True},
            NAMESPACE,
            "mutually exclusive",
        ),
        (
            PLATFORM,
            {
                "temporal.enabled": False,
                "temporalDev.enabled": False,
                "workers.enabled": True,
            },
            NAMESPACE,
            "requires one Temporal profile",
        ),
        (
            SUBSTRATE,
            {},
            "ate-system",
            "must NOT be deployed into the 'ate-system' namespace",
        ),
        (
            SUBSTRATE,
            {"global.tls.useOcpServingCert": True},
            NAMESPACE,
            "OpenShift serving-cert mode requires tls.existingBundleSecret",
        ),
    ],
)
def test_cross_field_validation_rejects_invalid_profiles(
    chart_dir: str,
    chart: str,
    settings: dict[str, Setting],
    namespace: str,
    expected: str,
) -> None:
    stderr = render_error(chart_path(chart_dir, chart), settings, namespace=namespace)
    assert expected in stderr


@pytest.mark.parametrize(
    "chart,key",
    [
        (PLATFORM, "unknownKey"),
        (PLATFORM, "unifiedApi.unknownKey"),
        (PLATFORM, "temporal.unknownKey"),
        (PLATFORM, "temporal.tls.unknownKey"),
        (PLATFORM, "temporal.access.unknownKey"),
        (SUBSTRATE, "unknownKey"),
        (SUBSTRATE, "ateapi.unknownKey"),
    ],
)
def test_values_schema_rejects_unknown_properties(
    chart_dir: str, chart: str, key: str
) -> None:
    stderr = render_error(chart_path(chart_dir, chart), {key: True})
    assert SCHEMA_ERROR in stderr
    assert "additional properties 'unknownKey' not allowed" in stderr


@pytest.mark.parametrize(
    "chart,key,value,expected",
    [
        (PLATFORM, "frontend.service.port", "3000", "got string, want integer"),
        (PLATFORM, "unifiedApi.enabled", "true", "got string, want boolean"),
        (SUBSTRATE, "ateapi.service.port", "50051", "got string, want integer"),
    ],
)
def test_values_schema_rejects_string_coerced_values(
    chart_dir: str, chart: str, key: str, value: str, expected: str
) -> None:
    stderr = render_error(chart_path(chart_dir, chart), string_settings={key: value})
    assert SCHEMA_ERROR in stderr
    assert expected in stderr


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
        {"name": "objectstore-plugin", "mountPath": "/run/objectstore-plugin"},
        {"name": "rustfs-trust", "mountPath": "/etc/rustfs-ca", "readOnly": True},
    ]
    plugin_env = environment(objectstore_plugin)
    assert plugin_env["ATE_STORAGE_BACKEND"] == "s3"
    assert (
        plugin_env["AWS_ENDPOINT_URL_S3"]
        == "https://raven-platform-rustfs.backing.svc.cluster.local:9195"
    )
    assert plugin_env["AWS_CA_BUNDLE"] == "/etc/rustfs-ca/ca.crt"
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
    assert metadata["annotations"][
        "agent-director.io/upstream-version"
    ] == selected.group(1).removeprefix("v")
    assert metadata["appVersion"] == metadata["version"]


def test_provider_spilo_identity_can_read_group_owned_tls(chart_dir: str) -> None:
    values = yaml.safe_load(
        (Path(chart_dir).parent / "postgres-operator-values.yaml").read_text()
    )
    assert values["rbac"]["create"] is False
    assert values["serviceAccount"] == {
        "create": False,
        "name": "platform-postgres-operator",
    }
    assert values["podServiceAccount"] == {"name": "platform-postgres-pod"}
    assert values["configGeneral"]["enable_crd_registration"] is False
    configuration = values["configKubernetes"]
    assert configuration["watched_namespace"] == "platform"
    assert configuration["enable_readiness_probe"] is True
    assert configuration["spilo_runasuser"] == 101
    assert configuration["spilo_runasgroup"] == 103
    assert configuration["spilo_fsgroup"] == 103


def test_postgres_operator_rbac_same_namespace_renders_six_scoped_objects(
    chart_dir: str,
) -> None:
    rbac_chart = chart_path(chart_dir, "postgres-operator-rbac")
    documents = render(rbac_chart, namespace="platform")
    objects = {
        (doc["kind"], doc["metadata"]["name"], doc["metadata"].get("namespace"))
        for doc in documents
    }
    assert len(documents) == 6
    assert objects == {
        ("ServiceAccount", "platform-postgres-operator", "platform"),
        ("ClusterRole", "platform-postgres-pod", None),
        ("ClusterRole", "platform-postgres-operator-cluster", None),
        ("ClusterRoleBinding", "platform-postgres-operator-cluster", None),
        ("Role", "platform-postgres-operator", "platform"),
        ("RoleBinding", "platform-postgres-operator", "platform"),
    }

    pod_role = resource(documents, "ClusterRole", "platform-postgres-pod")
    assert pod_role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["configmaps", "endpoints"],
            "verbs": [
                "create",
                "delete",
                "deletecollection",
                "get",
                "list",
                "patch",
                "update",
                "watch",
            ],
        },
        {
            "apiGroups": [""],
            "resources": ["pods"],
            "verbs": ["get", "list", "patch", "update", "watch"],
        },
        {
            "apiGroups": [""],
            "resources": ["services"],
            "verbs": ["create"],
        },
    ]

    cluster_role = resource(
        documents, "ClusterRole", "platform-postgres-operator-cluster"
    )
    assert cluster_role["rules"] == [
        {
            "apiGroups": ["apiextensions.k8s.io"],
            "resources": ["customresourcedefinitions"],
            "verbs": ["get"],
        },
        {
            "apiGroups": [""],
            "resources": ["nodes"],
            "verbs": ["get", "list", "watch"],
        },
        {
            "apiGroups": [""],
            "resources": ["persistentvolumes"],
            "verbs": ["get", "list"],
        },
        {
            "apiGroups": [""],
            "resources": ["namespaces"],
            "verbs": ["get"],
        },
    ]

    cluster_binding = resource(
        documents, "ClusterRoleBinding", "platform-postgres-operator-cluster"
    )
    assert cluster_binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "ClusterRole",
        "name": "platform-postgres-operator-cluster",
    }
    assert cluster_binding["subjects"] == [
        {
            "kind": "ServiceAccount",
            "name": "platform-postgres-operator",
            "namespace": "platform",
        }
    ]

    for doc in documents:
        if doc["kind"] in {"Role", "ClusterRole"}:
            for rule in doc["rules"]:
                for field in ("apiGroups", "resources", "verbs"):
                    assert "*" not in rule[field], (doc["metadata"]["name"], field)
        if doc["kind"] == "ClusterRoleBinding":
            assert doc["roleRef"]["name"] != "platform-postgres-pod"

    operator_role = resource(documents, "Role", "platform-postgres-operator")
    config_rules = [
        rule
        for rule in operator_role["rules"]
        if "operatorconfigurations" in rule["resources"]
    ]
    assert config_rules == [
        {
            "apiGroups": ["acid.zalan.do"],
            "resources": ["operatorconfigurations"],
            "verbs": ["get", "list", "watch"],
        }
    ]
    secrets_rules = [
        rule for rule in operator_role["rules"] if "secrets" in rule["resources"]
    ]
    assert secrets_rules == [
        {
            "apiGroups": [""],
            "resources": ["secrets"],
            "verbs": ["create", "delete", "get", "patch", "update"],
        }
    ]
    exec_rules = [
        rule for rule in operator_role["rules"] if "pods/exec" in rule["resources"]
    ]
    assert exec_rules == [
        {
            "apiGroups": [""],
            "resources": ["pods/exec"],
            "verbs": ["create"],
        }
    ]
    operator_binding = resource(documents, "RoleBinding", "platform-postgres-operator")
    assert operator_binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": "platform-postgres-operator",
    }

    sa = resource(documents, "ServiceAccount", "platform-postgres-operator")
    assert sa.get("automountServiceAccountToken") is not False


def test_postgres_operator_rbac_separate_namespace_adds_config_role(
    chart_dir: str,
) -> None:
    rbac_chart = chart_path(chart_dir, "postgres-operator-rbac")
    documents = render(
        rbac_chart,
        namespace="postgres-op",
        string_settings={"watchedNamespace": "platform"},
    )
    objects = {
        (doc["kind"], doc["metadata"]["name"], doc["metadata"].get("namespace"))
        for doc in documents
    }
    assert len(documents) == 8
    assert objects == {
        ("ServiceAccount", "platform-postgres-operator", "postgres-op"),
        ("ClusterRole", "platform-postgres-pod", None),
        ("ClusterRole", "platform-postgres-operator-cluster", None),
        ("ClusterRoleBinding", "platform-postgres-operator-cluster", None),
        ("Role", "platform-postgres-operator", "platform"),
        ("RoleBinding", "platform-postgres-operator", "platform"),
        ("Role", "platform-postgres-operator-config", "postgres-op"),
        ("RoleBinding", "platform-postgres-operator-config", "postgres-op"),
    }

    operator_role = resource(documents, "Role", "platform-postgres-operator")
    for rule in operator_role["rules"]:
        assert "operatorconfigurations" not in rule["resources"]

    config_role = resource(documents, "Role", "platform-postgres-operator-config")
    assert config_role["rules"] == [
        {
            "apiGroups": ["acid.zalan.do"],
            "resources": ["operatorconfigurations"],
            "verbs": ["get", "list", "watch"],
        },
        {
            "apiGroups": [""],
            "resources": ["configmaps"],
            "verbs": ["get", "list", "watch"],
        },
        {
            "apiGroups": [""],
            "resources": ["events"],
            "verbs": ["create", "get", "list", "patch", "update", "watch"],
        },
    ]

    config_binding = resource(
        documents, "RoleBinding", "platform-postgres-operator-config"
    )
    assert config_binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": "platform-postgres-operator-config",
    }
    assert config_binding["subjects"] == [
        {
            "kind": "ServiceAccount",
            "name": "platform-postgres-operator",
            "namespace": "postgres-op",
        }
    ]
    operator_binding = resource(documents, "RoleBinding", "platform-postgres-operator")
    assert operator_binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": "platform-postgres-operator",
    }
    assert operator_binding["subjects"] == [
        {
            "kind": "ServiceAccount",
            "name": "platform-postgres-operator",
            "namespace": "postgres-op",
        }
    ]


@pytest.mark.parametrize(
    "invalid_namespace",
    [
        "UPPER",
        "",
        "a" * 64,
        'bad namespace"',
    ],
)
def test_postgres_operator_rbac_rejects_invalid_watched_namespace(
    chart_dir: str, invalid_namespace: str
) -> None:
    rbac_chart = chart_path(chart_dir, "postgres-operator-rbac")
    schema_stderr = render_error(
        rbac_chart,
        namespace="platform",
        string_settings={"watchedNamespace": invalid_namespace},
    )
    assert SCHEMA_ERROR in schema_stderr

    bypass = subprocess.run(
        [
            "helm",
            "template",
            RELEASE,
            str(rbac_chart),
            "--namespace",
            "platform",
            "--skip-schema-validation",
            "--set-string",
            f"watchedNamespace={invalid_namespace}",
        ],
        text=True,
        capture_output=True,
        check=False,
    )
    assert bypass.returncode != 0
    assert "watchedNamespace" in bypass.stderr


def test_postgres_operator_rbac_schema_rejects_unknown_keys(chart_dir: str) -> None:
    rbac_chart = chart_path(chart_dir, "postgres-operator-rbac")
    stderr = render_error(rbac_chart, {"unexpectedKey": "value"}, namespace="platform")
    assert SCHEMA_ERROR in stderr
    assert "additional properties 'unexpectedKey' not allowed" in stderr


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


PINNED_IMAGE = re.compile(
    r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?/[a-z0-9._/-]+"
    r":\w[\w.-]*@sha256:[0-9a-f]{64}"
)
FIRST_PARTY_IMAGES = "ghcr.io/agent-director/"


def image_references(node: Any, path: str = "") -> dict[str, str]:
    """Every image that a values tree names, by its path in the tree."""
    if isinstance(node, str):
        # `dockerImage: name`, or an entry of a `sidecar_images` map or list.
        is_image = re.search(r"(image|images\.[^.]+)$", path, re.IGNORECASE)
        return {path: node} if is_image else {}
    found: dict[str, str] = {}
    if isinstance(node, dict) and "repository" in node:
        registry = f"{node['registry']}/" if node.get("registry") else ""
        found[path] = f"{registry}{node['repository']}:{node.get('tag') or ''}"
    items = node.items() if isinstance(node, dict) else ()
    if isinstance(node, list):
        items = enumerate(node)
    for key, value in items:
        found |= image_references(value, f"{path}.{key}" if path else str(key))
    return found


def test_image_references_finds_every_form_of_image_value() -> None:
    values = {
        "image": {"registry": "ghcr.io", "repository": "a/mapping", "tag": "1"},
        "nested": {"jobImage": "inline", "imagePullPolicy": "Always"},
        "sidecar_docker_images": {"proxy": "in-map"},
        "extraImages": ["in-list", {"repository": "mapping-in-list"}],
    }
    assert image_references(values) == {
        "image": "ghcr.io/a/mapping:1",
        "nested.jobImage": "inline",
        "sidecar_docker_images.proxy": "in-map",
        "extraImages.0": "in-list",
        "extraImages.1": "mapping-in-list:",
    }


def test_third_party_images_name_their_registry_and_digest(chart_dir: str) -> None:
    charts_root = Path(chart_dir).parent
    operator_values = charts_root / "postgres-operator-values.yaml"
    third_party: dict[Path, dict[str, str]] = {}
    for values_file in [*sorted(charts_root.glob("*/values*.yaml")), operator_values]:
        images = image_references(yaml.safe_load(values_file.read_text()))
        third_party[values_file] = {
            path: image
            for path, image in images.items()
            if not image.startswith(FIRST_PARTY_IMAGES)
        }
    assert third_party[Path(chart_dir) / "values.yaml"]
    # Without these keys the operator chart falls back to images without a digest.
    assert {"image", "configGeneral.docker_image"} <= set(third_party[operator_values])
    for values_file, images in third_party.items():
        for path, image in images.items():
            assert PINNED_IMAGE.fullmatch(image), (
                f"{values_file.name}: write {path} as "
                f"<registry>/<repository>:<tag>@sha256:<digest>, got {image!r}"
            )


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
        f"https://{RELEASE}-platform-rustfs.{NAMESPACE}.svc.cluster.local:9000"
    )
    assert env["AWS_CA_BUNDLE"] == "/etc/rustfs-ca/ca.crt"
    assert env["DB_BACKUP_BUCKET"] == "platform-db-backups"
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
        == f"https://custom-plat-rustfs.{NAMESPACE}.svc.cluster.local:9199"
    )
    assert custom_env["AWS_ACCESS_KEY_ID"] == {
        "secretKeyRef": {"name": "custom-plat-rustfs-auth", "key": "accessKey"}
    }
    assert custom_env["AWS_SECRET_ACCESS_KEY"] == {
        "secretKeyRef": {"name": "custom-plat-rustfs-auth", "key": "secretKey"}
    }

    init_netpol = resource(
        documents, "NetworkPolicy", f"{RELEASE}-platform-rustfs-bucket-init-netpol"
    )
    assert init_netpol["spec"]["ingress"] == []
    assert allowed_workloads(documents, init_netpol, "egress", 9000) == {
        workload("rustfs")
    }
    assert allowed_namespaces(init_netpol, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(init_netpol, "egress", 5353) == {"openshift-dns"}
    custom_netpol = resource(
        custom_docs, "NetworkPolicy", "custom-plat-rustfs-bucket-init-netpol"
    )
    assert allowed_workloads(custom_docs, custom_netpol, "egress", 9199) == {
        "custom-plat-rustfs"
    }


def test_rustfs_bucket_init_omitted_when_rustfs_disabled(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir),
        {
            "rustfs.enabled": False,
            "dbMigrator.enabled": False,
            "vikunja.enabled": False,
            "workers.enabled": False,
        },
    )
    jobs = [
        doc
        for doc in documents
        if doc["kind"] == "Job" and "rustfs-bucket-init" in doc["metadata"]["name"]
    ]
    assert jobs == []
    assert workload("rustfs-bucket-init-netpol") not in names_of(
        documents, "NetworkPolicy"
    )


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
    assert SCHEMA_ERROR in captured.value.stderr
    assert "/ateapi/postgres/poolMaxConns" in captured.value.stderr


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
            "/otel/metricsExporter",
        ),
        (
            {"otel.metricsExporter": 123},
            "/otel/metricsExporter",
        ),
        (
            {"otel.metricsExporter": r"prometheus\,none"},
            'otel.metricsExporter token "none" must be prometheus or otlp',
        ),
        (
            {"otel.tracesExporter": ""},
            "/otel/tracesExporter",
        ),
        (
            {
                "otel.otlpEndpoint": "http://collector.monitoring.svc:4317",
                "otel.egress.namespace": "",
            },
            "otel.egress.namespace must be non-empty when otel.otlpEndpoint is set",
        ),
        (
            {
                "otel.otlpEndpoint": "http://collector.monitoring.svc:4317",
                "otel.egress.namespace": None,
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


def substrate_trust_keys(documents: list[Manifest]) -> dict[str, str]:
    """The ConfigMap key that each CA volume of ateapi mounts as ca.crt."""
    pod = resource(documents, "Deployment", "raven-agent-substrate-ateapi")["spec"][
        "template"
    ]["spec"]
    keys: dict[str, str] = {}
    for volume in pod["volumes"]:
        if volume["name"] in {"db-trust", "rustfs-trust"}:
            (item,) = volume["configMap"]["items"]
            assert item["path"] == "ca.crt"
            keys[volume["name"]] = item["key"]
    return keys


@pytest.mark.parametrize("openshift", [False, True])
def test_substrate_trust_keys_follow_the_tls_mode_unless_set(
    chart_dir: str, openshift: bool
) -> None:
    substrate = chart_path(chart_dir, SUBSTRATE)
    settings: dict[str, Setting] = {}
    if openshift:
        settings = {
            "global.tls.useOcpServingCert": True,
            "tls.existingBundleSecret": "custom-bundle",
        }
    derived = "service-ca.crt" if openshift else "ca.crt"
    assert substrate_trust_keys(render(substrate, settings)) == {
        "db-trust": derived,
        "rustfs-trust": derived,
    }
    explicit = {**settings, "database.trustKey": "db.pem", "rustfs.trustKey": "s3.pem"}
    assert substrate_trust_keys(render(substrate, explicit)) == {
        "db-trust": "db.pem",
        "rustfs-trust": "s3.pem",
    }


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
    assert substrate_trust_keys(documents) == {
        "db-trust": "service-ca.crt",
        "rustfs-trust": "service-ca.crt",
    }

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
        ({"ateapi.logging.level": "trace"}, "/ateapi/logging/level"),
        ({"ateapi.service.port": 9091}, "/ateapi/service/port"),
        ({"ateapi.service.port": 9090}, "/ateapi/service/port"),
        (
            {"atecontroller.dnsEgressPolicy": "allow-all"},
            "/atecontroller/dnsEgressPolicy",
        ),
        (
            {"otel.metricsExporter": "otlp"},
            "otel.metricsExporter must include prometheus",
        ),
        (
            {"otel.metricsExporter": "none"},
            "otel.metricsExporter must include prometheus",
        ),
        ({"otel.tracesExporter": "jaeger"}, "/otel/tracesExporter"),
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
            "/ateapi/authz/bootstrapOwners/0",
        ),
        ({"ateapi.spiffe.controllerId": "https://bad"}, "/ateapi/spiffe/controllerId"),
        (
            {"ateapi.spiffe.egressGatewayIds[0]": ""},
            "/ateapi/spiffe/egressGatewayIds/0",
        ),
        (
            {"ateapi.actorJwtIssuer": "https://user@idp.example.com"},
            "/ateapi/actorJwtIssuer",
        ),
        ({"ateapi.snapshotLocation": "s3://"}, "/ateapi/snapshotLocation"),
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
        ({"global.apiServerPorts": None}, "missing property 'apiServerPorts'"),
        ({"database.port": 0}, "/database/port"),
        ({"database.port": True}, "/database/port"),
        ({"rustfs.port": 70000}, "/rustfs/port"),
        ({"global.apiServerPorts[0]": 70000}, "/global/apiServerPorts/0"),
        ({"workloadNamespace": "kube-system "}, "/workloadNamespace"),
        ({"workloadNamespace": "Bad_NS"}, "/workloadNamespace"),
        (
            {"workloadNamespace": NAMESPACE},
            "workloadNamespace must be distinct from Release.Namespace and platformNamespace",
        ),
        (
            {"workloadNamespace": "platform"},
            "workloadNamespace must be distinct from Release.Namespace and platformNamespace",
        ),
        ({"workloadNamespace": "ate-system"}, "/workloadNamespace"),
        ({"workloadNamespace": "kube-system"}, "/workloadNamespace"),
        (
            {
                "ateapi.spiffe.controllerId": 'spiffe://cluster.local/ns/a/sa/b"\n- "--x=y'
            },
            "/ateapi/spiffe/controllerId",
        ),
        (
            {"tls.ateletClientCredBundlePath": "etc/tls/bundle.pem"},
            "/tls/ateletClientCredBundlePath",
        ),
        (
            {"tls.ateletClientCredBundlePath": '/etc/tls/bundle.pem" --x'},
            "/tls/ateletClientCredBundlePath",
        ),
        (
            {"otel.egress.namespace": "monitoring\nmatchLabels: {}"},
            "/otel/egress/namespace",
        ),
        ({"otel.egress.namespace": "Bad_NS"}, "/otel/egress/namespace"),
        (
            {"networkPolicy.dnsEgress[0].namespace": "Bad_NS"},
            "/networkPolicy/dnsEgress/0/namespace",
        ),
        ({"ateapi.drain.delay": 13}, "/ateapi/drain/delay"),
        ({"ateapi.drain.delay": "13m"}, "/ateapi/drain/delay"),
        ({"otel.egress.port": 0}, "/otel/egress/port"),
        ({"otel.egress.port": 70000}, "/otel/egress/port"),
        (
            {
                "networkPolicy.dnsEgress[0].namespace": "kube-system",
                "networkPolicy.dnsEgress[0].port": 0,
            },
            "/networkPolicy/dnsEgress/0/port",
        ),
        ({"ateapi.spiffe.trustDomain": ""}, "/ateapi/spiffe/trustDomain"),
        (
            {"ateapi.spiffe.ateletServiceAccount": ""},
            "/ateapi/spiffe/ateletServiceAccount",
        ),
        ({"podAnnotations.checksum/config": "override"}, "/podAnnotations"),
        ({"podAnnotations.checksum/tls": "override"}, "/podAnnotations"),
        ({"podAnnotations.checksum/rustfs": "override"}, "/podAnnotations"),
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
    assert SCHEMA_ERROR in captured.value.stderr
    assert "/otel/egress/port" in captured.value.stderr


def test_substrate_validation_rejects_string_database_port(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, string_settings={"database.port": "5432"})
    assert SCHEMA_ERROR in captured.value.stderr
    assert "/database/port" in captured.value.stderr


def test_substrate_validation_rejects_ate_system_namespace(chart_dir: str) -> None:
    substrate = Path(chart_dir).parent / "agent-substrate"
    with pytest.raises(subprocess.CalledProcessError) as captured:
        render(substrate, namespace="ate-system")
    assert "DEPLOYMENT REJECTED (Security Constraint)" in captured.value.stderr


# --- Schema migrator, database roles, backup bucket and RustFS TLS -------------------------------

OWNER_CREDENTIAL = f"platform.{RELEASE}-db.credentials.postgresql.acid.zalan.do"
APP_CREDENTIAL = f"platform-app.{RELEASE}-db.credentials.postgresql.acid.zalan.do"
WORKER_CREDENTIAL = f"platform-worker.{RELEASE}-db.credentials.postgresql.acid.zalan.do"
PROBE_CREDENTIAL = f"platform-probe.{RELEASE}-db.credentials.postgresql.acid.zalan.do"
ROOT_SECRET = f"{FULLNAME}-rustfs-auth"
WRITER_SECRET = f"{FULLNAME}-db-backup-writer"
RUSTFS_TRUST = f"{FULLNAME}-rustfs-trust"
BACKUP_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["s3:PutObject"],
            "Resource": ["arn:aws:s3:::platform-db-backups/migration-backups/*"],
        }
    ],
}
VALID_RECIPIENT = "age1t86j3wmmy2wg58mefkh9uewej0qd544edmkhnvr8h63m8t8hp90s6uelwt"


def unified_api_pod(documents: list[Manifest]) -> Manifest:
    return resource(documents, "Deployment", workload("unified-api"))["spec"]


def secret_names_referenced(container: Manifest) -> set[str]:
    names = {
        entry["valueFrom"]["secretKeyRef"]["name"]
        for entry in container.get("env", EMPTY_ITEMS)
        if "secretKeyRef" in entry.get("valueFrom", {})
    }
    names |= {
        entry["secretRef"]["name"] for entry in container.get("envFrom", EMPTY_ITEMS)
    }
    return names


def test_database_runtime_and_probe_roles_are_flagless_and_never_the_substrate_user(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    users = resource(documents, "postgresql", f"{RELEASE}-db")["spec"]["users"]
    assert users["platform_app"] == [] and users["platform_probe"] == []
    assert users["platform_worker"] == []
    known = {
        "platform",
        "langfuse",
        "temporal",
        "vikunja",
        "platform_app",
        "platform_worker",
        "platform_probe",
    }
    assert [user for user in users if user not in known] == ["agent_substrate"]
    custom = render(
        Path(chart_dir),
        {
            "database.appUser": "svc_app",
            "database.workerUser": "svc_worker",
            "database.probeUser": "svc_probe",
        },
    )
    custom_users = resource(custom, "postgresql", f"{RELEASE}-db")["spec"]["users"]
    assert {"svc_app", "svc_worker", "svc_probe"} <= set(custom_users)
    assert "platform_app" not in custom_users
    assert "platform_worker" not in custom_users
    migrator = environment(
        next(
            item
            for item in unified_api_pod(custom)["template"]["spec"]["initContainers"]
            if item["name"] == "db-migrate"
        )
    )
    assert migrator["PLATFORM_APP_ROLE"] == "svc_app"
    assert migrator["PLATFORM_WORKER_ROLE"] == "svc_worker"
    assert migrator["PLATFORM_PROBE_ROLE"] == "svc_probe"


def test_task_tracker_role_is_flagless_and_owns_only_its_own_database(
    chart_dir: str,
) -> None:
    spec = resource(render(Path(chart_dir)), "postgresql", f"{RELEASE}-db")["spec"]
    assert spec["users"]["vikunja"] == []
    assert [
        name for name, owner in spec["databases"].items() if owner == "vikunja"
    ] == ["vikunja"]


def test_postgres_names_the_substrate_user_and_database_in_annotations(
    chart_dir: str,
) -> None:
    annotations = resource(render(Path(chart_dir)), "postgresql", f"{RELEASE}-db")[
        "metadata"
    ]["annotations"]
    assert annotations["agent-director.io/substrate-database-user"] == "agent_substrate"
    assert annotations["agent-director.io/substrate-database"] == "agent_substrate"
    custom = render(
        Path(chart_dir),
        {
            "database.substrateUser": "svc_substrate",
            "database.substrateDatabase": "svc_substrate_db",
        },
    )
    postgres = resource(custom, "postgresql", f"{RELEASE}-db")
    assert postgres["metadata"]["annotations"] == {
        "agent-director.io/substrate-database-user": "svc_substrate",
        "agent-director.io/substrate-database": "svc_substrate_db",
    }
    assert postgres["spec"]["users"]["svc_substrate"] == []
    assert postgres["spec"]["databases"]["svc_substrate_db"] == "svc_substrate"


def runtime_role_slots() -> list[tuple[str, str]]:
    """``(env_key, default)`` of every ``RUNTIME_ROLES`` entry, read without importing."""
    source = (
        Path(__file__).absolute().parents[2]
        / "libs/db/agent_director_db/migrations/helpers.py"
    )
    tree = ast.parse(source.read_text(encoding="utf-8"))
    strings = {
        node.targets[0].id: node.value.value
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
    }

    def text(node: ast.expr) -> str:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        assert isinstance(node, ast.Name), ast.dump(node)
        return strings[node.id]

    entries = [
        node.value
        for node in tree.body
        if isinstance(node, ast.AnnAssign)
        and isinstance(node.target, ast.Name)
        and node.target.id == "RUNTIME_ROLES"
        and isinstance(node.value, ast.Tuple)
    ]
    assert len(entries) == 1
    slots = []
    for call in entries[0].elts:
        assert isinstance(call, ast.Call) and len(call.args) == 3
        slots.append((text(call.args[1]), text(call.args[2])))
    return slots


def test_every_runtime_role_is_rendered_on_the_migrator_and_is_a_database_user(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    users = resource(documents, "postgresql", f"{RELEASE}-db")["spec"]["users"]
    pod = unified_api_pod(documents)["template"]["spec"]
    env = environment(
        next(item for item in pod["initContainers"] if item["name"] == "db-migrate")
    )
    slots = runtime_role_slots()
    assert slots
    for env_key, default in slots:
        assert env[env_key] == default
        assert default in users


def test_unified_api_runs_the_migrator_as_a_recreate_initcontainer(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    deployment = resource(documents, "Deployment", workload("unified-api"))
    assert deployment["spec"]["strategy"]["type"] == "Recreate"
    pod = deployment["spec"]["template"]["spec"]
    assert [item["name"] for item in pod["initContainers"]] == ["db-migrate"]
    migrator = pod["initContainers"][0]
    main = pod["containers"][0]
    assert migrator["image"].startswith("ghcr.io/agent-director/db-migrator:")
    assert migrator["args"] == [
        "upgrade",
        "--lock-timeout",
        "120",
        "--dump-timeout",
        "180",
    ]
    assert migrator["securityContext"] == main["securityContext"]
    env = environment(migrator)
    assert env["PGHOST"] == f"{RELEASE}-db.{NAMESPACE}.svc.cluster.local"
    assert env["PGDATABASE"] == "platform"
    assert env["PGSSLMODE"] == "verify-full"
    assert env["PGCHANNELBINDING"] == "require"
    assert env["PGSSLROOTCERT"] == "/etc/db-trust/ca.crt"
    assert env["PGUSER"]["secretKeyRef"]["name"] == OWNER_CREDENTIAL
    assert env["PGPASSWORD"]["secretKeyRef"]["name"] == OWNER_CREDENTIAL
    assert env["PLATFORM_APP_ROLE"] == "platform_app"
    assert env["PLATFORM_WORKER_ROLE"] == "platform_worker"
    assert env["PLATFORM_PROBE_ROLE"] == "platform_probe"
    assert env["DB_BACKUP_S3_ENDPOINT"] == (
        f"https://{FULLNAME}-rustfs.{NAMESPACE}.svc.cluster.local:9000"
    )
    assert env["AWS_CA_BUNDLE"] == "/etc/rustfs-ca/ca.crt"
    assert env["DB_BACKUP_AGE_RECIPIENTS"] == VALID_RECIPIENT
    assert env["DB_BACKUP_BUCKET"] == "platform-db-backups"
    assert env["DB_BACKUP_SCRATCH_DIR"] == "/backup"
    assert env["DB_BACKUP_SCRATCH_LIMIT_BYTES"] == str(2 * 1024**3)
    assert env["DB_BACKUP_REUSE_POD_RECEIPT"] == "1"
    assert env["AWS_REGION"] == "us-east-1"
    # The migrator holds only the PutObject-only writer key, never the RustFS root key.
    assert secret_names_referenced(migrator) == {OWNER_CREDENTIAL, WRITER_SECRET}
    mounts = {mount["name"]: mount for mount in migrator["volumeMounts"]}
    assert set(mounts) == {"db-trust", "rustfs-trust", "backup-scratch", "migrator-tmp"}
    assert mounts["db-trust"]["readOnly"] and mounts["rustfs-trust"]["readOnly"]
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert volumes["backup-scratch"]["emptyDir"]["sizeLimit"] == "2Gi"
    assert volumes["rustfs-trust"]["configMap"]["name"] == RUSTFS_TRUST
    assert "db-trust" in volumes
    assert not any("$(PGPASSWORD)" in str(value) for value in env.values())


def test_unified_api_main_container_holds_no_database_or_rustfs_credential(
    chart_dir: str,
) -> None:
    """1.2/1.3 adds the app credential here when the API opens sessions, and rewrites this test."""
    documents = render(Path(chart_dir))
    pod = unified_api_pod(documents)["template"]["spec"]
    main = pod["containers"][0]
    names = set(environment(main))
    assert not [
        name
        for name in names
        if name.startswith(("PG", "AWS_", "DB_BACKUP_")) or name == "DATABASE_URL"
    ]
    assert not {
        OWNER_CREDENTIAL,
        APP_CREDENTIAL,
        WORKER_CREDENTIAL,
        PROBE_CREDENTIAL,
    } & (secret_names_referenced(main))
    assert not {ROOT_SECRET, WRITER_SECRET} & secret_names_referenced(main)
    assert {mount["name"] for mount in main["volumeMounts"]} == {
        "tmp",
        "admin-allowlist",
        "litellm-config",
        "vikunja-token",
    }
    assert not pod.get("shareProcessNamespace")
    assert not any("$(PGPASSWORD)" in str(entry) for entry in main.get("env", ()))


def containers_referencing(documents: list[Manifest], secret: str) -> set[str]:
    """``<workload>/<container>`` of every container that reads ``secret``.

    A container reads it through ``env``, ``envFrom`` or any other field that
    names it, or through a mount of a volume (a ``secret`` or a ``projected``
    source) that names it. A volume that names it and that no container mounts
    is reported as ``<workload>/volume:<name>``.
    """
    found: set[str] = set()
    for name, template in pod_templates(documents).items():
        spec = template["spec"]
        volumes = {
            volume["name"]
            for volume in spec.get("volumes", EMPTY_ITEMS)
            if secret in json.dumps(volume)
        }
        mounted: set[str] = set()
        for container in pod_containers(template):
            mounts = {mount["name"] for mount in container.get("volumeMounts", ())}
            if secret in json.dumps(
                {key: value for key, value in container.items() if key != "name"}
            ) or (mounts & volumes):
                found.add(f"{name}/{container['name']}")
            mounted |= mounts
        found |= {f"{name}/volume:{volume}" for volume in volumes - mounted}
    return found


def test_no_rendered_workload_references_the_app_credential(chart_dir: str) -> None:
    profiles: tuple[dict[str, bool], ...] = (
        dict[str, bool](),
        {"global.tls.useOcpServingCert": True},
    )
    for profile in profiles:
        documents = render(Path(chart_dir), profile)
        assert containers_referencing(documents, APP_CREDENTIAL) == set()
    # Operator-run export/import pods read the credential; the Secret itself is Zalando's.
    assert f"{RELEASE}-db" in APP_CREDENTIAL
    # Only the first-run restore, and only when it is switched on, holds it.
    for kind_profile in (False, True):
        restoring = render_restore(chart_dir, kind=kind_profile)
        assert containers_referencing(restoring, APP_CREDENTIAL) == {
            f"{workload('unified-api')}/db-first-run-restore"
        }, kind_profile


def test_the_credential_check_sees_secret_and_projected_volumes(
    chart_dir: str,
) -> None:
    documents = render_restore(chart_dir)
    pod = unified_api_pod(documents)["template"]["spec"]
    main = pod["containers"][0]
    expected = f"{workload('unified-api')}/db-first-run-restore"
    projected = {
        "name": "planted-projected",
        "projected": {"sources": [{"secret": {"name": APP_CREDENTIAL}}]},
    }
    planted = {"name": "planted", "secret": {"secretName": APP_CREDENTIAL}}
    pod["volumes"] += [planted, projected]
    assert containers_referencing(documents, APP_CREDENTIAL) == {
        expected,
        f"{workload('unified-api')}/volume:planted",
        f"{workload('unified-api')}/volume:planted-projected",
    }
    main["volumeMounts"] += [{"name": "planted", "mountPath": "/planted"}]
    assert f"{workload('unified-api')}/unified-api" in containers_referencing(
        documents, APP_CREDENTIAL
    )
    main["volumeMounts"].pop()
    main["volumeMounts"].append({"name": "planted-projected", "mountPath": "/p"})
    assert f"{workload('unified-api')}/unified-api" in containers_referencing(
        documents, APP_CREDENTIAL
    )
    main["volumeMounts"].pop()
    main["env"] = [
        {
            "name": "X",
            "valueFrom": {"secretKeyRef": {"name": APP_CREDENTIAL, "key": "k"}},
        }
    ]
    assert f"{workload('unified-api')}/unified-api" in containers_referencing(
        documents, APP_CREDENTIAL
    )


def test_every_workload_kind_is_a_pod_template_source() -> None:
    meta = {"name": "w"}
    pod_spec = {"containers": [{"name": "c"}]}
    documents: list[Manifest] = [
        {
            "kind": "StatefulSet",
            "metadata": {"name": "s"},
            "spec": {"template": {"spec": pod_spec}},
        },
        {
            "kind": "DaemonSet",
            "metadata": {"name": "d"},
            "spec": {"template": {"spec": pod_spec}},
        },
        {
            "kind": "CronJob",
            "metadata": {"name": "c"},
            "spec": {"jobTemplate": {"spec": {"template": {"spec": pod_spec}}}},
        },
        {"kind": "Pod", "metadata": meta, "spec": pod_spec},
    ]
    assert set(pod_templates(documents)) == {"s", "d", "c", "w"}


# --- First-run records restore -------------------------------------------------------------------

RESTORE_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl "
    "signer@example"
)
OTHER_RESTORE_KEY = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdxhPAbq2bKWxC5nqQ0xkwE9OZXhM6RiiYKvwZnLxhB"
)
RESTORE_TRUST = f"{FULLNAME}-db-restore-trust"
RESTORE_CLAIM = "records-bundle"
RESTORE_HASH = "0123456789abcdef" * 4
RESTORE_MANIFEST_HASH = "fedcba9876543210" * 4
RESTORE = "dbMigrator.firstRunRestore"


def restore_settings(
    extra: Mapping[str, Setting] | None = None,
) -> dict[str, Setting]:
    return {
        f"{RESTORE}.enabled": True,
        f"{RESTORE}.bundle.existingClaim": RESTORE_CLAIM,
        **(extra or {}),
    }


def restore_strings(strings: Mapping[str, str] | None = None) -> dict[str, str]:
    """String values of an enabled restore: the pinned manifest digest, then ``strings``."""
    return {f"{RESTORE}.bundleManifestSha256": RESTORE_MANIFEST_HASH, **(strings or {})}


def render_restore(
    chart_dir: str,
    extra: Mapping[str, Setting] | None = None,
    keys: Sequence[str] | None = None,
    strings: Mapping[str, str] | None = None,
    kind: bool = False,
) -> list[Manifest]:
    chosen = [RESTORE_KEY] if keys is None else list(keys)
    chart = Path(chart_dir)
    return render(
        chart,
        restore_settings(extra),
        string_settings_pos=restore_strings(strings),
        json_settings={f"{RESTORE}.trustedKeys": chosen},
        values_files=[chart / "values-kind.yaml"] if kind else [],
    )


def restore_container(documents: list[Manifest]) -> Manifest:
    pod = unified_api_pod(documents)["template"]["spec"]
    return next(
        item for item in pod["initContainers"] if item["name"] == "db-first-run-restore"
    )


def test_the_default_render_has_no_first_run_restore(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    pod = unified_api_pod(documents)["template"]["spec"]
    assert [item["name"] for item in pod["initContainers"]] == ["db-migrate"]
    assert {volume["name"] for volume in pod["volumes"]}.isdisjoint(
        {"restore-bundle", "restore-trust", "restore-tmp"}
    )
    assert RESTORE_TRUST not in names_of(documents, "ConfigMap")
    assert "first-run-restore" not in yaml.safe_dump(documents)


def test_an_enabled_first_run_restore_runs_after_the_migrator_with_the_app_credential(
    chart_dir: str,
) -> None:
    documents = render_restore(chart_dir)
    pod = unified_api_pod(documents)["template"]["spec"]
    assert [item["name"] for item in pod["initContainers"]] == [
        "db-migrate",
        "db-first-run-restore",
    ]
    migrator, restore = pod["initContainers"]
    main = pod["containers"][0]
    assert restore["image"] == migrator["image"]
    assert restore["imagePullPolicy"] == migrator["imagePullPolicy"]
    assert restore["resources"] == migrator["resources"]
    assert restore["args"] == [
        "first-run-restore",
        "--source",
        "/restore/bundle.tar.gz",
        "--trusted-keys",
        "/etc/db-restore-trust/trusted_keys",
        "--bundle-manifest-sha256",
        RESTORE_MANIFEST_HASH,
        "--source-root",
        "/restore",
    ]
    assert restore["securityContext"] == {
        "runAsNonRoot": True,
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }
    assert not pod.get("shareProcessNamespace")

    env = environment(restore)
    assert set(env) == {
        "PGHOST",
        "PGPORT",
        "PGDATABASE",
        "PGSSLMODE",
        "PGCHANNELBINDING",
        "PGSSLROOTCERT",
        "PGUSER",
        "PGPASSWORD",
        "HOME",
        "TMPDIR",
    }
    for name in ("PGHOST", "PGPORT", "PGDATABASE", "PGSSLMODE", "PGCHANNELBINDING"):
        assert env[name] == environment(migrator)[name]
    assert env["PGSSLROOTCERT"] == "/etc/db-trust/ca.crt"
    assert env["PGUSER"]["secretKeyRef"] == {"name": APP_CREDENTIAL, "key": "username"}
    assert env["PGPASSWORD"]["secretKeyRef"] == {
        "name": APP_CREDENTIAL,
        "key": "password",
    }
    assert secret_names_referenced(restore) == {APP_CREDENTIAL}
    assert "envFrom" not in restore
    assert secret_names_referenced(migrator) == {OWNER_CREDENTIAL, WRITER_SECRET}
    assert "firstRunRestore" not in str(environment(migrator))

    mounts = {mount["name"]: mount for mount in restore["volumeMounts"]}
    assert set(mounts) == {
        "db-trust",
        "restore-bundle",
        "restore-trust",
        "restore-tmp",
    }
    assert mounts["restore-bundle"]["mountPath"] == "/restore"
    assert mounts["restore-trust"]["mountPath"] == "/etc/db-restore-trust"
    for name in ("db-trust", "restore-bundle", "restore-trust"):
        assert mounts[name]["readOnly"] is True, name
    assert "readOnly" not in mounts["restore-tmp"]
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert volumes["restore-tmp"] == {
        "name": "restore-tmp",
        "emptyDir": {"sizeLimit": "16Mi"},
    }
    # No writable volume is shared with db-migrate: only the public CA is common to both.
    shared = {mount["name"] for mount in restore["volumeMounts"]} & {
        mount["name"] for mount in migrator["volumeMounts"]
    }
    assert shared == {"db-trust"}
    assert volumes["restore-bundle"]["persistentVolumeClaim"] == {
        "claimName": RESTORE_CLAIM,
        "readOnly": True,
    }
    assert volumes["restore-trust"]["configMap"] == {
        "name": RESTORE_TRUST,
        "defaultMode": 0o444,
    }

    trust = resource(documents, "ConfigMap", RESTORE_TRUST)
    assert trust["data"] == {"trusted_keys": f"{RESTORE_KEY}\n"}
    # Nothing else in the pod changes: the main container still has no database or storage credential.
    assert not [
        name
        for name in environment(main)
        if name.startswith(("PG", "AWS_", "DB_BACKUP_"))
    ]
    assert not {
        OWNER_CREDENTIAL,
        APP_CREDENTIAL,
        WORKER_CREDENTIAL,
        PROBE_CREDENTIAL,
        WRITER_SECRET,
    } & (secret_names_referenced(main))
    assert {mount["name"] for mount in main["volumeMounts"]} == {
        "tmp",
        "admin-allowlist",
        "litellm-config",
        "vikunja-token",
    }
    # The restore reaches only the database, which the pod's egress already allows.
    defaults = render(Path(chart_dir))
    assert [d for d in documents if d["kind"] == "NetworkPolicy"] == [
        d for d in defaults if d["kind"] == "NetworkPolicy"
    ]


def test_the_trusted_keys_configmap_lists_every_key_in_order(chart_dir: str) -> None:
    documents = render_restore(chart_dir, keys=[RESTORE_KEY, OTHER_RESTORE_KEY])
    trust = resource(documents, "ConfigMap", RESTORE_TRUST)
    assert trust["data"]["trusted_keys"] == f"{RESTORE_KEY}\n{OTHER_RESTORE_KEY}\n"


def test_the_role_grants_hash_and_path_reach_the_args_only_when_set(
    chart_dir: str,
) -> None:
    plain = restore_container(render_restore(chart_dir))
    assert "--role-grants-sha256" not in plain["args"]
    hashed = restore_container(
        render_restore(
            chart_dir,
            {f"{RESTORE}.bundle.path": "signed/dir"},
            strings={f"{RESTORE}.roleGrantsSha256": RESTORE_HASH},
        )
    )
    assert hashed["args"] == [
        "first-run-restore",
        "--source",
        "/restore/signed/dir",
        "--trusted-keys",
        "/etc/db-restore-trust/trusted_keys",
        "--bundle-manifest-sha256",
        RESTORE_MANIFEST_HASH,
        "--source-root",
        "/restore",
        "--role-grants-sha256",
        RESTORE_HASH,
    ]


@pytest.mark.parametrize(
    ("extra", "keys", "fragment"),
    [
        ({f"{RESTORE}.bundle.existingClaim": ""}, None, "existingClaim"),
        ({}, [], "trustedKeys"),
        ({}, ["ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB"], "trustedKeys"),
        ({}, [RESTORE_KEY, RESTORE_KEY], "trustedKeys"),
        ({}, [RESTORE_KEY + "\nssh-ed25519 AAAA"], "trustedKeys"),
        ({f"{RESTORE}.bundle.path": "../bundle.tar.gz"}, None, "path"),
        ({f"{RESTORE}.bundle.path": "a/../b"}, None, "path"),
        ({f"{RESTORE}.bundle.path": "./bundle.tar.gz"}, None, "path"),
        ({f"{RESTORE}.bundle.path": "/bundle.tar.gz"}, None, "path"),
        ({f"{RESTORE}.bundle.path": ""}, None, "path"),
        ({f"{RESTORE}.bundle.existingClaim": "Records_Bundle"}, None, "existingClaim"),
    ],
    ids=[
        "no-claim",
        "no-keys",
        "rsa-key",
        "duplicate-key",
        "multiline-key",
        "parent-first",
        "parent-middle",
        "dot-segment",
        "absolute-path",
        "empty-path",
        "bad-claim-name",
    ],
)
def test_first_run_restore_values_are_schema_validated(
    chart_dir: str,
    extra: Mapping[str, Setting],
    keys: Sequence[str] | None,
    fragment: str,
) -> None:
    chosen = [RESTORE_KEY] if keys is None else list(keys)
    error = render_error(
        Path(chart_dir),
        restore_settings(extra),
        json_settings={f"{RESTORE}.trustedKeys": chosen},
        string_settings=restore_strings(),
    )
    assert SCHEMA_ERROR in error
    assert fragment in error


@pytest.mark.parametrize(
    "digest", ["ABCDEF" * 10 + "abcd", "ab" * 31, "ab" * 33, "x" * 64]
)
def test_the_role_grants_hash_must_be_lowercase_hex_of_full_length(
    chart_dir: str, digest: str
) -> None:
    error = render_error(
        Path(chart_dir),
        restore_settings(),
        json_settings={f"{RESTORE}.trustedKeys": [RESTORE_KEY]},
        string_settings=restore_strings({f"{RESTORE}.roleGrantsSha256": digest}),
    )
    assert SCHEMA_ERROR in error
    assert "roleGrantsSha256" in error


@pytest.mark.parametrize(
    "digest", ["", "ABCDEF" * 10 + "abcd", "ab" * 31, "ab" * 33, "x" * 64]
)
def test_an_enabled_restore_needs_a_full_lowercase_manifest_digest(
    chart_dir: str, digest: str
) -> None:
    error = render_error(
        Path(chart_dir),
        restore_settings(),
        json_settings={f"{RESTORE}.trustedKeys": [RESTORE_KEY]},
        string_settings={f"{RESTORE}.bundleManifestSha256": digest},
    )
    assert SCHEMA_ERROR in error
    assert "bundleManifestSha256" in error


def test_first_run_restore_needs_the_migrator(chart_dir: str) -> None:
    error = render_error(
        Path(chart_dir),
        {**restore_settings(), "dbMigrator.enabled": False, "workers.enabled": False},
        json_settings={f"{RESTORE}.trustedKeys": [RESTORE_KEY]},
        string_settings=restore_strings(),
        without_recipients=True,
    )
    assert (
        "dbMigrator.firstRunRestore.enabled requires dbMigrator.enabled=true" in error
    )


def test_a_disabled_first_run_restore_accepts_empty_claim_and_keys(
    chart_dir: str,
) -> None:
    documents = render(
        Path(chart_dir),
        {f"{RESTORE}.enabled": False, f"{RESTORE}.bundle.existingClaim": ""},
        json_settings={f"{RESTORE}.trustedKeys": []},
    )
    pod = unified_api_pod(documents)["template"]["spec"]
    assert [item["name"] for item in pod["initContainers"]] == ["db-migrate"]


@pytest.mark.parametrize(
    "settings",
    [
        {"unifiedApi.replicaCount": 2},
        {"unifiedApi.enabled": False},
        {"rustfs.enabled": False},
        {"dbMigrator.lockTimeoutSeconds": 300, "dbMigrator.dumpBudgetSeconds": 121},
        {"rustfs.dbBackupBucket": "substrate-snapshots"},
    ],
    ids=["replicas", "no-api", "no-rustfs", "budget-421", "same-bucket"],
)
def test_migrator_validation_rules_fail_the_render(
    chart_dir: str, settings: dict[str, Setting]
) -> None:
    result = helm_template(Path(chart_dir), settings)
    assert result.returncode != 0, result.stdout[:200]


@pytest.mark.parametrize(
    ("limit", "expected"),
    [("2Gi", 2 * 1024**3), ("512Mi", 512 * 1024**2), ("10Gi", 10 * 1024**3)],
)
def test_the_scratch_limit_reaches_the_backup_in_bytes(
    chart_dir: str, limit: str, expected: int
) -> None:
    documents = render(Path(chart_dir), {"dbMigrator.scratchSizeLimit": limit})
    pod = unified_api_pod(documents)["template"]["spec"]
    migrator = pod["initContainers"][0]
    assert environment(migrator)["DB_BACKUP_SCRATCH_LIMIT_BYTES"] == str(expected)
    volumes = {volume["name"]: volume for volume in pod["volumes"]}
    assert volumes["backup-scratch"]["emptyDir"]["sizeLimit"] == limit


def test_the_scratch_and_reuse_variables_stay_on_the_migrator_only(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    for name, template in pod_templates(documents).items():
        for container in pod_containers(template):
            names = set(environment(container))
            if container["name"] in {"db-migrate", "vikunja-prepare"}:
                assert {
                    "DB_BACKUP_SCRATCH_LIMIT_BYTES",
                    "DB_BACKUP_REUSE_POD_RECEIPT",
                } <= names
            else:
                assert (
                    not {
                        "DB_BACKUP_SCRATCH_LIMIT_BYTES",
                        "DB_BACKUP_REUSE_POD_RECEIPT",
                    }
                    & names
                ), name


@pytest.mark.parametrize("limit", ["2G", "2.5Gi", "0Gi", "0Mi", "2Ti", "Gi", "", "2gi"])
def test_the_scratch_limit_pattern_rejects_other_quantity_forms(
    chart_dir: str, limit: str
) -> None:
    assert SCHEMA_ERROR in render_error(
        Path(chart_dir), {"dbMigrator.scratchSizeLimit": limit}
    )


def test_the_budget_error_says_the_dump_budget_covers_the_whole_backup(
    chart_dir: str,
) -> None:
    error = render_error(
        Path(chart_dir),
        {"dbMigrator.lockTimeoutSeconds": 300, "dbMigrator.dumpBudgetSeconds": 121},
    )
    assert "must not exceed 420" in error
    assert "whole backup" in error


def test_migrator_validation_allows_the_budget_limit_and_a_disabled_migrator(
    chart_dir: str,
) -> None:
    render(
        Path(chart_dir),
        {"dbMigrator.lockTimeoutSeconds": 300, "dbMigrator.dumpBudgetSeconds": 120},
    )
    documents = render(
        Path(chart_dir),
        {
            "dbMigrator.enabled": False,
            "vikunja.enabled": False,
            "workers.enabled": False,
            "unifiedApi.replicaCount": 2,
            "caddyTailscale.tailnet": "example.ts.net",
        },
        without_recipients=True,
    )
    pod = unified_api_pod(documents)["template"]["spec"]
    assert "initContainers" not in pod
    assert WRITER_SECRET not in names_of(documents, "Secret")


def test_recipient_schema_rules(chart_dir: str) -> None:
    chart = Path(chart_dir)
    assert "recipients" in render_error(
        chart, json_settings={"dbMigrator.backupEncryption.recipients": []}
    )
    assert "recipients" in render_error(chart, without_recipients=True)
    for bad in ("age1pq1" + "q" * 60, "age1short", VALID_RECIPIENT.upper(), "x"):
        error = render_error(
            chart, json_settings={"dbMigrator.backupEncryption.recipients": [bad]}
        )
        assert SCHEMA_ERROR in error
    assert SCHEMA_ERROR in render_error(chart, {"dbMigrator.lockTimeoutSeconds": "abc"})
    render(
        chart,
        {
            "dbMigrator.enabled": False,
            "vikunja.enabled": False,
            "workers.enabled": False,
            "caddyTailscale.tailnet": "example.ts.net",
        },
        json_settings={"dbMigrator.backupEncryption.recipients": []},
        without_recipients=True,
    )
    documents = render(
        chart,
        json_settings={
            "dbMigrator.backupEncryption.recipients": [
                VALID_RECIPIENT,
                "age1" + "q" * 58,
            ]
        },
    )
    env = environment(
        unified_api_pod(documents)["template"]["spec"]["initContainers"][0]
    )
    assert env["DB_BACKUP_AGE_RECIPIENTS"].splitlines()[0] == VALID_RECIPIENT


@pytest.mark.parametrize(
    "key,value",
    [
        ("rustfs.secretKey", "short"),
        ("rustfs.secretKey", "a" * 31 + "+"),
        ("rustfs.accessKey", "root:key"),
        ("rustfs.bucketInit.adminImage", "docker.io/rustfs/rc:v0.1.40"),
        ("rustfs.bucketInit.adminImage", "docker.io/rustfs/rc@sha256:abc"),
        (
            "rustfs.bucketInit.adminImage",
            "docker.io/rustfs/rc@sha256:" + "a" * 64,
        ),
        (
            "rustfs.bucketInit.adminImage",
            "cgr.dev/chainguard/minio-client:latest@sha256:" + "a" * 64,
        ),
        (
            "rustfs.bucketInit.adminImage",
            "docker.io/rustfs/rc:-bad@sha256:" + "a" * 64,
        ),
        (
            "rustfs.bucketInit.adminImage",
            "docker.io/rustfs/rc:.bad@sha256:" + "a" * 64,
        ),
        (
            "rustfs.bucketInit.adminImage",
            "docker.io/rustfs/rc:" + "v" * 129 + "@sha256:" + "a" * 64,
        ),
        ("rustfs.dbBackupBucket", "Bad_Bucket"),
        ("database.appUser", "postgres"),
        ("database.appUser", "vikunja"),
        ("database.appUser", "a_"),
        ("database.workerUser", "pg_worker"),
        ("database.workerUser", "vikunja"),
        ("database.workerUser", "platform_worker_"),
        ("database.probeUser", "Bad-Role"),
        ("database.probeUser", "vikunja"),
    ],
)
def test_backup_and_role_values_are_schema_validated(
    chart_dir: str, key: str, value: str
) -> None:
    assert SCHEMA_ERROR in render_error(Path(chart_dir), string_settings={key: value})


def test_reused_rustfs_secrets_are_checked_for_url_safe_keys_without_printing_them(
    chart_dir: str,
) -> None:
    # The guards are asserted in the template text, so that every one of them is covered.
    text = (Path(chart_dir) / "templates/rustfs-secret.yaml").read_text()
    assert text.count('regexMatch "^[A-Za-z0-9]+$"') >= 4
    guards = re.findall(r"\{\{-? fail \(printf \"([^\"]*)\" ([^)]*)\) \}\}", text)
    assert len(guards) == 2
    for message, arguments in guards:
        assert "^[A-Za-z0-9]+$" in message
        assert "$secretName" in arguments or "$writerName" in arguments
        assert "Key" not in arguments


def test_database_roles_must_be_pairwise_distinct(chart_dir: str) -> None:
    for settings in (
        {"database.appUser": "agent_substrate"},
        {"database.workerUser": "platform_app"},
        {"database.workerUser": "platform_probe"},
        {"database.workerUser": "agent_substrate"},
        {"database.probeUser": "platform_app"},
        {"database.probeUser": "platform_worker"},
        {"database.probeUser": "agent_substrate"},
    ):
        error = render_error(Path(chart_dir), settings)
        assert "pairwise distinct" in error


def test_rustfs_generated_keys_are_alphanumeric(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    for name in (ROOT_SECRET, WRITER_SECRET):
        data = resource(documents, "Secret", name)["stringData"]
        assert re.fullmatch(r"[A-Za-z0-9]{32,}", data["secretKey"]), name
    assert re.fullmatch(
        r"[A-Za-z0-9]{32,}",
        resource(documents, "Secret", WRITER_SECRET)["stringData"]["accessKey"],
    )


def bucket_init_job(documents: list[Manifest]) -> Manifest:
    return resource(documents, "Job", f"{FULLNAME}-rustfs-bucket-init")["spec"][
        "template"
    ]["spec"]


@pytest.mark.parametrize("migrator", [True, False])
def test_snapshot_expiry_is_removed_even_on_bucket_swap(
    chart_dir: str, migrator: bool
) -> None:
    documents = render(
        Path(chart_dir),
        {
            "rustfs.snapshotBucket": "platform-db-backups",
            "rustfs.dbBackupBucket": "substrate-snapshots",
            "dbMigrator.enabled": migrator,
            "workers.enabled": migrator,
            "vikunja.enabled": migrator,
        },
    )
    pod = bucket_init_job(documents)
    steps = [step["args"] for step in pod.get("initContainers", [])]
    assert steps[:2] == [
        ["bucket", "create", "--ignore-existing", "rfs/platform-db-backups"],
        ["bucket", "lifecycle", "rule", "remove", "--all", "rfs/platform-db-backups"],
    ]
    if not migrator:
        assert len(steps) == 5
        assert "put-bucket-lifecycle" not in pod["containers"][0]["args"][0]


@pytest.mark.parametrize("readback", ["present", "denied", "absent"])
def test_lifecycle_readback_requires_absence(chart_dir: str, readback: str) -> None:
    pod = bucket_init_job(render(Path(chart_dir)))
    verify = next(
        step for step in pod["initContainers"] if step["name"] == "verify-expiry"
    )
    env = environment(verify)
    fake_aws = """
    aws() {
        echo "$2 $3" >&2
        case "$3:$READBACK" in
            --bucket=platform-db-backups:present) return 0 ;;
            --bucket=platform-db-backups:denied) echo "(AccessDenied)" >&2 ;;
            *) echo "(NoSuchLifecycleConfiguration)" >&2 ;;
        esac
        return 1
    }
    """
    result = subprocess.run(
        [*verify["command"], fake_aws + verify["args"][0]],
        env={
            "BUCKET": env["BUCKET"],
            "DB_BACKUP_BUCKET": env["DB_BACKUP_BUCKET"],
            "READBACK": readback,
        },
        text=True,
        capture_output=True,
        check=False,
    )
    assert (result.returncode == 0) == (readback == "absent")
    if readback != "absent":
        assert env["DB_BACKUP_BUCKET"] in result.stderr and "retry" in result.stderr


def test_backup_bucket_policy_lifecycle_and_rc_steps(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"dbMigrator.backupRetentionDays": 14})
    pod = bucket_init_job(documents)
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsNonRoot"] is True
    policy_map = resource(documents, "ConfigMap", f"{FULLNAME}-db-backup-policy")
    policy = json.loads(policy_map["data"]["policy.json"])
    assert policy == BACKUP_POLICY
    granted = {
        action for statement in policy["Statement"] for action in statement["Action"]
    }
    assert granted == {"s3:PutObject"}
    assert not any(
        word in action
        for action in granted
        for word in ("GetObject", "ListBucket", "DeleteObject", "Multipart")
    )

    aws = pod["containers"][0]
    assert aws["name"] == "create-bucket"
    assert aws["image"].startswith("docker.io/amazon/aws-cli:")
    env = environment(aws)
    assert env["BUCKET"] == "substrate-snapshots"
    assert env["DB_BACKUP_BUCKET"] == "platform-db-backups"
    assert json.loads(env["DB_BACKUP_LIFECYCLE"]) == {
        "Rules": [
            {
                "ID": "expire-dumps",
                "Status": "Enabled",
                "Filter": {"Prefix": "migration-backups/"},
                "Expiration": {"Days": 14},
                "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 1},
            }
        ]
    }
    assert "put-bucket-lifecycle-configuration" in aws["args"][0]

    values = yaml.safe_load((Path(chart_dir) / "values.yaml").read_text())
    admin_image = values["rustfs"]["bucketInit"]["adminImage"]
    assert admin_image.startswith("docker.io/rustfs/rc:")
    assert "@sha256:" in admin_image
    steps = {step["name"]: step for step in pod["initContainers"]}
    assert list(steps) == [
        "rc-snapshot-create",
        "rc-snapshot-clear-expiry",
        "rc-backup-create",
        "rc-backup-clear-expiry",
        "verify-expiry",
        "rc-user-add",
        "rc-policy-create",
        "rc-policy-attach",
    ]
    assert steps.pop("verify-expiry")["image"] == aws["image"]
    for step in steps.values():
        assert step["image"] == admin_image
        assert step["securityContext"]["readOnlyRootFilesystem"] is True
        step_env = environment(step)
        assert step_env["HOME"] == "/tmp"
        assert "MC_CONFIG_DIR" not in step_env
        assert "MC_HOST_rfs" not in step_env
        assert step_env["SSL_CERT_FILE"] == "/etc/rustfs-ca/ca.crt"
        # The root key reaches rc only through RC_HOST_*; no argument may reference it.
        assert step_env["RC_HOST_rfs"] == (
            "https://$(RUSTFS_ROOT_USER):$(RUSTFS_ROOT_SECRET)@"
            f"{FULLNAME}-rustfs.{NAMESPACE}.svc.cluster.local:9000"
        )
        assert not any("RUSTFS_ROOT" in arg for arg in step["args"])
        assert not any("$(WRITER_SECRET_KEY)" in arg for arg in step["args"])
        assert {mount["name"] for mount in step["volumeMounts"]} >= {
            "tmp",
            "rustfs-trust",
        }
    # Neither root nor writer secret appears in argv; the writer secret is read via --secret-from-env.
    assert "WRITER_SECRET_KEY" in environment(steps["rc-user-add"])
    assert "WRITER_ACCESS_KEY" in environment(steps["rc-user-add"])
    assert "WRITER_SECRET_KEY" not in environment(steps["rc-policy-create"])
    assert "WRITER_ACCESS_KEY" not in environment(steps["rc-policy-create"])
    assert "WRITER_SECRET_KEY" not in environment(steps["rc-policy-attach"])
    assert "WRITER_ACCESS_KEY" in environment(steps["rc-policy-attach"])
    assert steps["rc-user-add"]["args"] == [
        "admin",
        "user",
        "add",
        "rfs",
        "$(WRITER_ACCESS_KEY)",
        "--secret-from-env",
        "WRITER_SECRET_KEY",
    ]
    assert steps["rc-policy-create"]["args"] == [
        "admin",
        "policy",
        "create",
        "rfs",
        "db-backup-put-only",
        "/etc/db-backup-policy/policy.json",
    ]
    assert steps["rc-policy-attach"]["args"] == [
        "admin",
        "policy",
        "attach",
        "rfs",
        "db-backup-put-only",
        "--user",
        "$(WRITER_ACCESS_KEY)",
    ]
    assert not any("ROOT" in " ".join(step["args"]) for step in steps.values())


def rustfs_root_consumers(documents: list[Manifest]) -> set[tuple[str, str]]:
    return {
        (name, container["name"])
        for name, template in pod_templates(documents).items()
        for container in pod_containers(template)
        if any(
            secret.endswith("rustfs-auth")
            for secret in secret_names_referenced(container)
        )
    }


def test_rustfs_root_key_consumers_are_an_exhaustive_allowlist(chart_dir: str) -> None:
    charts = Path(chart_dir).parent
    platform = render(charts / PLATFORM)
    substrate = render(
        charts / SUBSTRATE,
        {"rustfs.secretName": ROOT_SECRET, "platformNamespace": NAMESPACE},
        namespace="agent-substrate",
    )
    assert rustfs_root_consumers(platform) == {
        (workload("rustfs"), "rustfs"),
        (f"{FULLNAME}-rustfs-bucket-init", "create-bucket"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-snapshot-create"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-snapshot-clear-expiry"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-backup-create"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-backup-clear-expiry"),
        (f"{FULLNAME}-rustfs-bucket-init", "verify-expiry"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-user-add"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-policy-create"),
        (f"{FULLNAME}-rustfs-bucket-init", "rc-policy-attach"),
    }
    plugin_consumers = rustfs_root_consumers(substrate)
    assert {container for _, container in plugin_consumers} == {"objectstore-plugin"}
    assert len(plugin_consumers) == 1
    # Nothing else, in either chart, may reference the root Secret in any other way.
    for documents in (platform, substrate):
        for document in documents:
            if document["kind"] in {"Deployment", "Job"}:
                continue
            assert (
                ROOT_SECRET not in json.dumps(document) or document["kind"] == "Secret"
            )


def test_rustfs_serves_tls_only_and_clients_trust_the_ca(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    rustfs = resource(documents, "Deployment", workload("rustfs"))["spec"]["template"][
        "spec"
    ]
    container = rustfs["containers"][0]
    assert environment(container)["RUSTFS_TLS_PATH"] == "/opt/tls"
    volume = next(item for item in rustfs["volumes"] if item["name"] == "tls")
    assert volume["secret"]["secretName"] == f"{FULLNAME}-rustfs-tls"
    assert volume["secret"]["defaultMode"] == 0o440
    assert {item["path"] for item in volume["secret"]["items"]} == {
        "rustfs_cert.pem",
        "rustfs_key.pem",
    }
    assert rustfs["securityContext"]["fsGroup"] == 10001
    for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
        assert container[probe]["httpGet"]["scheme"] == "HTTPS"
    tls_secret = resource(documents, "Secret", f"{FULLNAME}-rustfs-tls")
    assert tls_secret["type"] == "kubernetes.io/tls"
    trust = resource(documents, "ConfigMap", RUSTFS_TRUST)
    assert set(trust["data"]) == {"ca.crt"}
    assert "PRIVATE KEY" not in trust["data"]["ca.crt"]
    cert = x509.load_pem_x509_certificate(
        base64.b64decode(tls_secret["data"]["tls.crt"])
    )
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    service = f"{FULLNAME}-rustfs"
    assert set(san.value.get_values_for_type(x509.DNSName)) == {
        service,
        f"{service}.{NAMESPACE}",
        f"{service}.{NAMESPACE}.svc",
        f"{service}.{NAMESPACE}.svc.cluster.local",
    }
    # Every rendered RustFS endpoint is https, and every client mounts the CA and names its bundle variable.
    for name, template in pod_templates(documents).items():
        for client in pod_containers(template):
            env = environment(client)
            endpoints = [
                value
                for value in env.values()
                if isinstance(value, str) and "-rustfs." in value
            ]
            assert all(value.startswith("https://") for value in endpoints)
            if client["name"] in {"create-bucket", "db-migrate"}:
                assert env["AWS_CA_BUNDLE"] == "/etc/rustfs-ca/ca.crt"
            if client["name"].startswith("rc-"):
                assert env["SSL_CERT_FILE"] == "/etc/rustfs-ca/ca.crt"
            if client["name"] in {"create-bucket", "db-migrate"} or client[
                "name"
            ].startswith("rc-"):
                assert any(
                    mount["mountPath"] == "/etc/rustfs-ca" and mount["readOnly"]
                    for mount in client["volumeMounts"]
                ), name


def test_rustfs_tls_on_openshift_uses_the_service_ca(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"global.tls.useOcpServingCert": True})
    service = resource(documents, "Service", f"{FULLNAME}-rustfs")
    assert (
        service["metadata"]["annotations"][
            "service.beta.openshift.io/serving-cert-secret-name"
        ]
        == f"{FULLNAME}-rustfs-tls"
    )
    assert f"{FULLNAME}-rustfs-tls" not in names_of(documents, "Secret")
    trust = resource(documents, "ConfigMap", RUSTFS_TRUST)
    assert (
        trust["metadata"]["annotations"]["service.beta.openshift.io/inject-cabundle"]
        == "true"
    )
    pod = unified_api_pod(documents)["template"]["spec"]
    volume = next(item for item in pod["volumes"] if item["name"] == "rustfs-trust")
    assert volume["configMap"]["items"] == [{"key": "service-ca.crt", "path": "ca.crt"}]


def test_substrate_reaches_rustfs_over_https_with_the_platform_ca(
    chart_dir: str,
) -> None:
    substrate = Path(chart_dir).parent / SUBSTRATE
    documents = render(substrate, namespace="agent-substrate")
    api = resource(documents, "Deployment", "raven-agent-substrate-ateapi")["spec"][
        "template"
    ]["spec"]
    plugin = api["initContainers"][0]
    env = environment(plugin)
    assert env["AWS_ENDPOINT_URL_S3"].startswith("https://")
    assert env["AWS_CA_BUNDLE"] == "/etc/rustfs-ca/ca.crt"
    volume = next(item for item in api["volumes"] if item["name"] == "rustfs-trust")
    assert volume["configMap"]["name"] == "platform-rustfs-trust"
    custom = render(
        substrate,
        {"rustfs.trustConfigMap": "other-trust", "rustfs.trustKey": "service-ca.crt"},
        namespace="agent-substrate",
    )
    custom_api = resource(custom, "Deployment", "raven-agent-substrate-ateapi")["spec"][
        "template"
    ]["spec"]
    custom_volume = next(
        item for item in custom_api["volumes"] if item["name"] == "rustfs-trust"
    )
    assert custom_volume["configMap"]["name"] == "other-trust"
    assert custom_volume["configMap"]["items"][0]["key"] == "service-ca.crt"


CLUSTER_SCOPED_KINDS = {
    "ClusterRole",
    "ClusterRoleBinding",
    "CustomResourceDefinition",
    "KataConfig",
    "Namespace",
    "ValidatingAdmissionPolicy",
    "ValidatingAdmissionPolicyBinding",
}
STORED_KINDS = {
    "Secret",
    "ConfigMap",
    "Namespace",
    "OperatorGroup",
    "Subscription",
    "KataConfig",
}
CRD_GROUPS = {
    "kataconfiguration.openshift.io",
    "operators.coreos.com",
}


class FakeCluster:
    """A loopback API server that answers the templates' lookup calls."""

    def __init__(self, directory: Path) -> None:
        self.objects: dict[tuple[str, str], Manifest] = {}
        self.rendered: dict[Path, set[tuple[str, str]]] = {}
        # What lookup asks for; upgrade adds every kind that the chart renders.
        self.kinds = {
            ("v1", "Secret"),
            ("v1", "ConfigMap"),
            ("v1", "Service"),
            ("v1", "Endpoints"),
            ("v1", "Namespace"),
            ("apiextensions.k8s.io/v1", "CustomResourceDefinition"),
        }
        cluster = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                status, body = cluster.answer(self.path.partition("?")[0])
                payload = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            @override
            def log_message(self, format: str, *args: Any) -> None:
                """Keeps requests out of the test output."""

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.kubeconfig = directory / "kubeconfig"
        self.kubeconfig.write_text(
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Config",
                    "current-context": "fake",
                    "contexts": [
                        {"name": "fake", "context": {"cluster": "fake", "user": ""}}
                    ],
                    "clusters": [
                        {
                            "name": "fake",
                            "cluster": {
                                "server": f"http://127.0.0.1:{self.server.server_port}"
                            },
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

    def answer(self, path: str) -> tuple[int, Manifest]:
        def group(version: str) -> Manifest:
            entry = {"groupVersion": version, "version": version.rpartition("/")[2]}
            return {
                "name": version.partition("/")[0],
                "versions": [entry],
                "preferredVersion": entry,
            }

        versions = sorted({version for version, _ in self.kinds})
        discovery: dict[str, Manifest] = {
            "/version": {"major": "1", "minor": "37", "gitVersion": "v1.37.0"},
            "/api": {"kind": "APIVersions", "versions": ["v1"]},
            "/apis": {
                "kind": "APIGroupList",
                "apiVersion": "v1",
                "groups": [group(version) for version in versions if version != "v1"],
            },
        }
        for version in versions:
            root = "/api/v1" if version == "v1" else f"/apis/{version}"
            discovery[root] = {
                "kind": "APIResourceList",
                "apiVersion": "v1",
                "groupVersion": version,
                "resources": [
                    {
                        "name": f"{kind.lower()}s",
                        "singularName": kind.lower(),
                        "kind": kind,
                        "namespaced": kind not in CLUSTER_SCOPED_KINDS,
                        "verbs": ["get"],
                    }
                    for group_version, kind in sorted(self.kinds)
                    if group_version == version
                ],
            }
        if path in discovery:
            return 200, discovery[path]
        plurals = {f"{kind.lower()}s": kind for _, kind in self.kinds}
        parts = path.split("/")
        plural, name = parts[-2], parts[-1]
        kind_name = plurals.get(plural)
        found = self.objects.get((kind_name, name)) if kind_name else None
        if found is not None:
            stored_ns = found.get("metadata", {}).get("namespace")
            if stored_ns is not None and (
                "namespaces" not in parts[:-2]
                or parts[parts.index("namespaces") + 1] != stored_ns
            ):
                found = None
        if found is not None:
            return 200, found
        return 404, {
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": "NotFound",
            "code": 404,
        }

    def store(self, documents: list[Manifest]) -> None:
        for document in documents:
            if document["kind"] not in STORED_KINDS:
                continue
            stored = json.loads(json.dumps(document))
            # Helm refuses to install over an object that it does not own.
            stored["metadata"].setdefault("labels", {})[
                "app.kubernetes.io/managed-by"
            ] = "Helm"
            stored["metadata"].setdefault("annotations", {}).update(
                {
                    "meta.helm.sh/release-name": RELEASE,
                    "meta.helm.sh/release-namespace": NAMESPACE,
                }
            )
            if text := stored.pop("stringData", None):
                stored["data"] = {
                    key: base64.b64encode(value.encode()).decode()
                    for key, value in text.items()
                }
            self.objects[document["kind"], document["metadata"]["name"]] = stored

    def upgrade(self, chart: Path, settings: Mapping[str, Setting]) -> list[Manifest]:
        new_kinds = {
            (document["apiVersion"], document["kind"])
            for document in render(chart, settings)
        }
        self.kinds |= new_kinds
        for api_version, kind in new_kinds:
            group = api_version.partition("/")[0]
            if "/" in api_version and group in CRD_GROUPS:
                crd_name = f"{kind.lower()}s.{group}"
                self.objects.setdefault(
                    ("CustomResourceDefinition", crd_name),
                    {
                        "apiVersion": "apiextensions.k8s.io/v1",
                        "kind": "CustomResourceDefinition",
                        "metadata": {"name": crd_name},
                    },
                )
        result = helm_template(chart, settings, kubeconfig=self.kubeconfig)
        assert result.returncode == 0, result.stderr
        documents = [item for item in yaml.safe_load_all(result.stdout) if item]
        # Helm deletes what the chart no longer renders, unless the live object has resource-policy=keep.
        rendered = {(item["kind"], item["metadata"]["name"]) for item in documents}
        for identity in self.rendered.get(chart, set()) - rendered:
            live = self.objects.get(identity)
            annotations = (live or {}).get("metadata", {}).get("annotations", {})
            if annotations.get("helm.sh/resource-policy") != "keep":
                self.objects.pop(identity, None)
        self.rendered[chart] = rendered
        self.store(documents)
        return documents

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def cluster(tmp_path: Path) -> Iterator[FakeCluster]:
    fake = FakeCluster(tmp_path)
    yield fake
    fake.close()


def pod_template(documents: list[Manifest], name: str) -> Manifest:
    return resource(documents, "Deployment", name)["spec"]["template"]


RUSTFS_TLS = f"{FULLNAME}-rustfs-tls"


@pytest.mark.parametrize("rotated", [ROOT_SECRET, RUSTFS_TLS])
def test_rustfs_restarts_only_when_one_of_its_secrets_changes(
    chart_dir: str, cluster: FakeCluster, rotated: str
) -> None:
    chart = Path(chart_dir)
    rustfs = workload("rustfs")
    installed = cluster.upgrade(chart, {})
    unchanged = cluster.upgrade(chart, {})
    assert pod_template(unchanged, rustfs) == pod_template(installed, rustfs)

    before = cluster.objects.pop(("Secret", rotated))["data"]
    regenerated = cluster.upgrade(chart, {})
    assert cluster.objects["Secret", rotated]["data"] != before
    assert pod_template(regenerated, rustfs) != pod_template(installed, rustfs)
    settled = cluster.upgrade(chart, {})
    assert pod_template(settled, rustfs) == pod_template(regenerated, rustfs)

    certificate = resource(regenerated, "Secret", RUSTFS_TLS)["data"]["ca.crt"]
    trust = resource(regenerated, "ConfigMap", RUSTFS_TRUST)["data"]["ca.crt"]
    assert base64.b64decode(certificate).decode() == trust


def test_the_openshift_certificate_does_not_restart_rustfs_on_an_unchanged_upgrade(
    chart_dir: str, cluster: FakeCluster
) -> None:
    settings: dict[str, Setting] = {"global.tls.useOcpServingCert": True}
    rustfs = workload("rustfs")
    installed = cluster.upgrade(Path(chart_dir), settings)
    # The service CA creates the Secret only after the first install has rendered.
    cluster.objects["Secret", RUSTFS_TLS] = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": RUSTFS_TLS},
        "data": {"tls.crt": "Y2VydA==", "tls.key": "a2V5"},
    }
    upgraded = cluster.upgrade(Path(chart_dir), settings)
    assert pod_template(upgraded, rustfs) == pod_template(installed, rustfs)


@pytest.mark.parametrize("rotated", ["Secret", "ConfigMap"])
def test_ateapi_restarts_only_when_the_copied_rustfs_key_or_ca_changes(
    chart_dir: str, cluster: FakeCluster, rotated: str
) -> None:
    substrate = chart_path(chart_dir, SUBSTRATE)
    api = "raven-agent-substrate-ateapi"

    def copy(kind: str, name: str, data: Mapping[str, str], version: str) -> None:
        cluster.objects[kind, name] = {
            "apiVersion": "v1",
            "kind": kind,
            "metadata": {"name": name, "resourceVersion": version},
            "data": dict(data),
        }

    key = {"accessKey": "cm9vdA==", "secretKey": "b2xk"}
    copy("Secret", "platform-rustfs-auth", key, "1")
    copy("ConfigMap", "platform-rustfs-trust", {"ca.crt": "old"}, "1")
    installed = cluster.upgrade(substrate, {})
    copy("Secret", "platform-rustfs-auth", key, "2")
    copy("ConfigMap", "platform-rustfs-trust", {"ca.crt": "old"}, "2")
    unchanged = cluster.upgrade(substrate, {})
    assert pod_template(unchanged, api) == pod_template(installed, api)

    if rotated == "Secret":
        copy("Secret", "platform-rustfs-auth", {**key, "secretKey": "bmV3"}, "3")
    else:
        copy("ConfigMap", "platform-rustfs-trust", {"ca.crt": "new"}, "3")
    changed = cluster.upgrade(substrate, {})
    assert pod_template(changed, api) != pod_template(installed, api)
    controller = "raven-agent-substrate-atecontroller"
    assert pod_template(changed, controller) == pod_template(installed, controller)


def test_temporal_certificate_is_kept_until_its_revision_is_raised(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    revision = "temporal.tls.revision"
    installed = cluster.upgrade(chart, {})
    unchanged = cluster.upgrade(chart, {})
    # Compared as booleans, so that a failure cannot print a key.
    kept = internode_data(unchanged) == internode_data(installed)
    assert kept
    for role in TEMPORAL_ROLES:
        name = f"{RELEASE}-temporal-{role}"
        assert pod_template(unchanged, name) == pod_template(installed, name)

    renewed = cluster.upgrade(chart, {revision: 2})
    old, new = internode_data(installed), internode_data(renewed)
    assert {key for key in new if new[key] != old[key]} == {
        "ca.crt",
        "tls.crt",
        "tls.key",
    }
    assert internode_checksum(renewed) != internode_checksum(installed)
    settled = cluster.upgrade(chart, {revision: 2})
    kept = internode_data(settled) == new
    assert kept
    # Helm has deleted the Secret of the earlier revision, so going back to its number makes a new certificate.
    lowered = internode_data(cluster.upgrade(chart, {revision: 1}))
    assert all(lowered[key] not in {old[key], new[key]} for key in new)


@pytest.mark.parametrize("missing", ["Secret", "data", "ca.crt", "tls.crt", "tls.key"])
def test_an_incomplete_temporal_certificate_is_replaced_as_a_whole(
    chart_dir: str, cluster: FakeCluster, missing: str
) -> None:
    chart = Path(chart_dir)
    installed = cluster.upgrade(chart, {})
    old = internode_data(installed)
    identity = (
        "Secret",
        hashed(installed, "Secret", "internode-tls")["metadata"]["name"],
    )
    stored = cluster.objects[identity]
    if missing == "Secret":
        del cluster.objects[identity]
    elif missing == "data":
        del stored["data"]
    else:
        del stored["data"][missing]
    new = internode_data(cluster.upgrade(chart, {}))
    assert {key for key in new if new[key] != old[key]} == {
        "ca.crt",
        "tls.crt",
        "tls.key",
    }


def test_a_rollout_checksum_is_not_a_fast_hash_of_the_rustfs_key(
    chart_dir: str, cluster: FakeCluster
) -> None:
    """Whoever reads a Deployment could otherwise test guesses of a weak key offline."""

    def fast(value: object) -> str:
        text = json.dumps(value, separators=(",", ":"), sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()

    keys = {"accessKey": "admin", "secretKey": "password" * 4}
    settings: dict[str, Setting] = {
        "global.tls.useOcpServingCert": True,
        **{f"rustfs.{name}": value for name, value in keys.items()},
    }
    documents = cluster.upgrade(Path(chart_dir), settings)
    platform = pod_template(documents, workload("rustfs"))["metadata"]["annotations"]
    assert re.fullmatch("[0-9a-f]{64}", platform["checksum/secrets"])
    assert platform["checksum/secrets"] != fast(keys)

    auth = {
        name: base64.b64encode(value.encode()).decode() for name, value in keys.items()
    }
    trust = {"ca.crt": "public"}
    for kind, name, data in (
        ("Secret", "platform-rustfs-auth", auth),
        ("ConfigMap", "platform-rustfs-trust", trust),
    ):
        cluster.objects[kind, name] = {
            "apiVersion": "v1",
            "kind": kind,
            "metadata": {"name": name},
            "data": data,
        }
    documents = cluster.upgrade(chart_path(chart_dir, SUBSTRATE), {})
    substrate = pod_template(documents, "raven-agent-substrate-ateapi")["metadata"]
    checksum = substrate["annotations"]["checksum/rustfs"]
    assert re.fullmatch("[0-9a-f]{64}", checksum)
    assert checksum != fast({"auth": auth, "trust": trust})


def test_unified_api_egress_to_rustfs_exists_only_with_the_migrator(
    chart_dir: str,
) -> None:
    name = f"{FULLNAME}-unified-api-ingress"
    rustfs_labels = {"app": "rustfs", "app.kubernetes.io/instance": RELEASE}
    enabled = resource(render(Path(chart_dir)), "NetworkPolicy", name)
    assert egress_ports_to(enabled, rustfs_labels) == {9000}
    disabled = resource(
        render(
            Path(chart_dir),
            {
                "dbMigrator.enabled": False,
                "vikunja.enabled": False,
                "workers.enabled": False,
            },
        ),
        "NetworkPolicy",
        name,
    )
    assert egress_ports_to(disabled, rustfs_labels) == set()


def test_workers_connect_to_database_as_the_worker_role(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    pod = resource(documents, "Deployment", workload("workers"))["spec"]["template"][
        "spec"
    ]
    container = pod["containers"][0]
    env = environment(container)
    assert env["DB_SCHEMA_HEAD_FILE"] == "/app/db_schema_head"
    assert env["PGHOST"] == f"{RELEASE}-db.{NAMESPACE}.svc.cluster.local"
    assert env["PGDATABASE"] == "platform"
    assert env["PGSSLMODE"] == "verify-full"
    assert env["PGCHANNELBINDING"] == "require"
    assert env["PGSSLROOTCERT"] == "/etc/db-trust/ca.crt"
    assert env["PGUSER"]["secretKeyRef"]["name"] == WORKER_CREDENTIAL
    assert env["PGPASSWORD"]["secretKeyRef"]["name"] == WORKER_CREDENTIAL
    assert secret_names_referenced(container) == {WORKER_CREDENTIAL}
    assert "DATABASE_URL" not in env
    assert not [name for name in env if name.startswith(("AWS_", "DB_BACKUP_"))]
    assert any(
        mount["mountPath"] == "/etc/db-trust" and mount["readOnly"]
        for mount in container["volumeMounts"]
    )
    # /ready runs the Temporal check and an uncached database connect in turn, each bounded at 3 s.
    assert container["readinessProbe"]["timeoutSeconds"] >= 6
    policy = resource(documents, "NetworkPolicy", f"{FULLNAME}-workers-netpol")
    assert egress_ports_to(policy, DATABASE_SELECTOR) == {5432}


def test_workers_require_the_migrator(chart_dir: str) -> None:
    error = render_error(
        Path(chart_dir), {"dbMigrator.enabled": False, "vikunja.enabled": False}
    )
    assert "workers.enabled requires dbMigrator.enabled=true" in error
    assert "workers.enabled=false" in error


@pytest.mark.parametrize(
    "field",
    [
        "database.appUser",
        "database.workerUser",
        "database.probeUser",
        "database.substrateUser",
    ],
)
def test_database_role_named_null_renders_as_string_key(
    chart_dir: str, field: str
) -> None:
    documents = render(Path(chart_dir), string_settings={field: "null"})
    users = resource(documents, "postgresql", f"{RELEASE}-db")["spec"]["users"]
    assert "null" in users and users["null"] == []


def i16_profiles(chart: Path) -> dict[str, list[Manifest]]:
    kind = [chart / "values-kind.yaml"]
    return {
        "default": render(chart),
        "kind": render(chart, values_files=kind),
        "kind-full-temporal": render(
            chart,
            {"temporal.enabled": True, "temporalDev.enabled": False},
            values_files=kind,
        ),
    }


def test_i16_no_deployed_profile_sets_env_dev_on_unified_api(chart_dir: str) -> None:
    for profile, documents in i16_profiles(Path(chart_dir)).items():
        pod = unified_api_pod(documents)["template"]["spec"]
        containers = [*pod.get("initContainers", EMPTY_ITEMS), *pod["containers"]]
        assert [container["name"] for container in pod["containers"]] == [
            "unified-api"
        ], profile
        for container in containers:
            assert "ENV" not in environment(container), (profile, container["name"])
            # A bulk source could carry ENV without naming it in `env`.
            assert not container.get("envFrom"), (profile, container["name"])


def test_i16_profiles_render_the_temporal_variants_they_claim(chart_dir: str) -> None:
    profiles = i16_profiles(Path(chart_dir))
    temporal = {
        name: bool(temporal_deployments(documents))
        for name, documents in profiles.items()
    }
    assert temporal == {"default": True, "kind": False, "kind-full-temporal": True}


def test_i16_values_schema_offers_no_env_passthrough_for_unified_api(
    chart_dir: str,
) -> None:
    schema = json.loads((Path(chart_dir) / "values.schema.json").read_text("utf-8"))
    assert schema["additionalProperties"] is False
    unified = schema["properties"]["unifiedApi"]
    assert unified["additionalProperties"] is False
    assert not {
        name
        for name in unified["properties"]
        if "env" in name.lower() or name.lower() == "extraenvfrom"
    }


@pytest.mark.parametrize(
    "key,rejected",
    [
        ("unifiedApi.env.ENV", "env"),
        ("unifiedApi.extraEnv", "extraEnv"),
        ("env", "env"),
    ],
)
def test_i16_env_passthrough_values_are_rejected_by_the_schema(
    chart_dir: str, key: str, rejected: str
) -> None:
    stderr = render_error(Path(chart_dir), {key: "dev"})
    assert SCHEMA_ERROR in stderr
    assert f"additional properties '{rejected}' not allowed" in stderr


# --- Who can get a token for Temporal ----------------------------------------------------

TOKEN_POLICY = "ValidatingAdmissionPolicy"
TOKEN_BINDING = "ValidatingAdmissionPolicyBinding"
TOKEN_ADDRESS = f"{TEMPORAL_FRONTEND}.{NAMESPACE}.svc"
TOKEN_PATTERN = "agent-director.io/temporal-permissions-pattern"
TOKEN_PREFIX = "agent-director.io/temporal-audience-prefix"
TOKEN_GENERATION = re.compile(r"g[1-9][0-9]*-[0-9a-f]{32}")
TOKEN_SECRET = f"{RELEASE}-temporal-token-generation"
TOKEN_NUMBER = "temporal.access.generation"
WORKERS_OFF: dict[str, Setting] = {"workers.enabled": False}
NAMESPACE_JOB_OFF: dict[str, Setting] = {
    "temporal.server.config.namespaces.create": False
}
WORKERS_ACCOUNT = workload("workers")
NAMESPACE_ACCOUNT = f"{RELEASE}-temporal-namespace"
OPERATOR_ACCOUNT = f"{RELEASE}-temporal-operator"


def one_of_kind(documents: list[Manifest], kind: str) -> Manifest:
    (found,) = (document for document in documents if document["kind"] == kind)
    return found


def token_prefix(documents: list[Manifest]) -> str:
    """<address>/<generation>, which every audience of this render starts with."""
    return one_of_kind(documents, TOKEN_POLICY)["metadata"]["annotations"][TOKEN_PREFIX]


def token_list(documents: list[Manifest], variable: str) -> list[str]:
    """The entries of one of the rule's lists. No entry holds a quote, so CEL and JSON differ only in the quotes."""
    variables = one_of_kind(documents, TOKEN_POLICY)["spec"]["variables"]
    (expression,) = (
        item["expression"] for item in variables if item["name"] == variable
    )
    return json.loads(expression.replace("'", '"'))


def token_generation(documents: list[Manifest]) -> dict[str, str]:
    data = resource(documents, "Secret", TOKEN_SECRET)["data"]
    return {key: base64.b64decode(value).decode() for key, value in data.items()}


def test_token_rule_is_exactly_the_one_that_was_tried_on_a_cluster(
    chart_dir: str,
) -> None:
    """No unit test can evaluate CEL, so the whole rule is compared as text."""
    documents = render(Path(chart_dir))
    policy = one_of_kind(documents, TOKEN_POLICY)
    prefix = token_prefix(documents)
    spec = deepcopy(policy["spec"])
    messages = [item.pop("message") for item in spec["validations"]]
    assert spec == {
        "failurePolicy": "Fail",
        "matchConstraints": {
            "resourceRules": [
                {
                    "apiGroups": [""],
                    "apiVersions": ["v1"],
                    "operations": ["CREATE"],
                    "resources": ["serviceaccounts/token"],
                }
            ]
        },
        "matchConditions": [
            {
                "name": "concerns-temporal",
                "expression": (
                    f"object.spec.audiences.exists(a, a.startsWith('{TOKEN_ADDRESS}/') || "
                    r"(a.matches(r'(?i)^[^:/]*:(read|wr[i\x{130}]te|adm[i\x{130}]n|worker)$') && "
                    "!(a in ['sandbox:read', 'sandbox:write', 'workspace:read', 'workspace:write'])))"
                ),
            }
        ],
        "variables": [
            {
                "name": "wanted",
                "expression": "request.namespace + '|' + request.name + '|' + object.spec.audiences[0]",
            },
            {
                "name": "forPods",
                "expression": (
                    f"['{NAMESPACE}|{WORKERS_ACCOUNT}|{prefix}/default:write', "
                    f"'{NAMESPACE}|{NAMESPACE_ACCOUNT}|{prefix}/default:admin']"
                ),
            },
            {
                "name": "forPeople",
                "expression": f"['{NAMESPACE}|{OPERATOR_ACCOUNT}|{prefix}/default:admin']",
            },
            {
                "name": "node",
                "expression": (
                    "'system:nodes' in request.userInfo.groups && "
                    "request.userInfo.username.startsWith('system:node:') && "
                    "has(object.spec.boundObjectRef) && object.spec.boundObjectRef.kind == 'Pod'"
                ),
            },
            {
                "name": "person",
                "expression": (
                    "!('system:nodes' in request.userInfo.groups) && "
                    "!('system:serviceaccounts' in request.userInfo.groups) && "
                    "!request.userInfo.username.startsWith('system:serviceaccount:')"
                ),
            },
        ],
        "validations": [
            {
                "expression": "object.spec.audiences.size() == 1",
                "reason": "Forbidden",
            },
            {
                "expression": "object.spec.expirationSeconds <= 3600",
                "reason": "Forbidden",
            },
            {
                "expression": (
                    "(variables.node && variables.wanted in variables.forPods) || "
                    "(variables.person && variables.wanted in variables.forPeople)"
                ),
                "reason": "Forbidden",
            },
        ],
    }
    # Each message names a section that the README has.
    readme = (Path(chart_dir) / "README.md").read_text(encoding="utf-8")
    assert "\n## Tokens for Temporal\n" in readme
    assert messages == [
        f'{reason}; see charts/platform/README.md, "Tokens for Temporal"'
        for reason in (
            "a token for Temporal must have exactly one audience",
            "a token for Temporal may live at most one hour",
            "this account may not have this permission in Temporal, or not for this requester",
        )
    ]


def test_token_rule_is_bound_in_every_namespace_and_refuses(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    name = one_of_kind(documents, TOKEN_POLICY)["metadata"]["name"]
    binding = one_of_kind(documents, TOKEN_BINDING)
    assert binding["metadata"]["name"] == name
    # Without matchResources the binding covers every request that the policy matches.
    assert binding["spec"] == {
        "policyName": name,
        "validationActions": ["Deny", "Audit"],
    }
    # The README finds both objects with these labels.
    for kind in (TOKEN_POLICY, TOKEN_BINDING):
        labels = one_of_kind(documents, kind)["metadata"]["labels"]
        assert labels == {
            **TEMPORAL_LABELS,
            "app.kubernetes.io/component": "token-rule",
        }


@pytest.mark.parametrize(
    ("settings", "for_pods"),
    [
        ({}, [(WORKERS_ACCOUNT, "write"), (NAMESPACE_ACCOUNT, "admin")]),
        (WORKERS_OFF, [(NAMESPACE_ACCOUNT, "admin")]),
        (NAMESPACE_JOB_OFF, [(WORKERS_ACCOUNT, "write")]),
        ({**WORKERS_OFF, **NAMESPACE_JOB_OFF}, []),
    ],
    ids=["default", "workers-off", "namespace-job-off", "both-off"],
)
def test_token_rule_lists_exactly_the_accounts_of_this_render(
    chart_dir: str, settings: dict[str, Setting], for_pods: list[tuple[str, str]]
) -> None:
    documents = render(
        Path(chart_dir), {**settings, "workers.temporalNamespace": "tenant-one"}
    )
    prefix = token_prefix(documents)
    assert token_list(documents, "forPods") == [
        f"{NAMESPACE}|{account}|{prefix}/tenant-one:{role}"
        for account, role in for_pods
    ]
    assert token_list(documents, "forPeople") == [
        f"{NAMESPACE}|{OPERATOR_ACCOUNT}|{prefix}/tenant-one:admin"
    ]
    accounts = [item for item in documents if item["kind"] == "ServiceAccount"]
    assert {item["metadata"]["name"] for item in accounts} == {
        workload("temporal-schema"),
        f"{RELEASE}-temporal-guard",
        OPERATOR_ACCOUNT,
        *(account for account, _ in for_pods),
    }
    for account in accounts:
        assert account["metadata"]["namespace"] == NAMESPACE
        assert account["automountServiceAccountToken"] is False


def test_token_rule_pattern_reads_exactly_the_granted_audiences(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"workers.temporalNamespace": "tenant-one"})
    annotations = one_of_kind(documents, TOKEN_POLICY)["metadata"]["annotations"]
    pattern, prefix = re.compile(annotations[TOKEN_PATTERN]), token_prefix(documents)
    granted = [
        entry.split("|")[2]
        for variable in ("forPods", "forPeople")
        for entry in token_list(documents, variable)
    ]
    read = [found.groupdict() for found in map(pattern.search, granted) if found]
    assert read == [
        {"namespace": "tenant-one", "role": "write"},
        {"namespace": "tenant-one", "role": "admin"},
        {"namespace": "tenant-one", "role": "admin"},
    ]
    # No account has this role by default, but Temporal knows it.
    assert pattern.search(f"{prefix}/tenant-one:read")
    address, generation = prefix.split("/")
    refused = [
        f"{address}/rule-check",
        f"{address}/g1-{'0' * 32}/tenant-one:write",
        f"{address.replace('.', 'x', 1)}/{generation}/tenant-one:write",
        f"other.{address}/{generation}/tenant-one:write",
        f"{prefix}/default:write",
        f"{prefix}/tenant-one:worker",
        f"{prefix}/tenant-one:write.",
        f"{prefix}/tenant-one:WRITE",
        "tenant-one:write",
    ]
    assert [text for text in refused if pattern.search(text)] == []


def test_token_rule_uses_one_generation_in_the_whole_render(chart_dir: str) -> None:
    chart = Path(chart_dir)
    first, second = render(chart), render(chart)
    generations: list[str] = []
    for documents in (first, second):
        address, generation = token_prefix(documents).split("/")
        assert address == TOKEN_ADDRESS
        assert TOKEN_GENERATION.fullmatch(generation)
        policy = one_of_kind(documents, TOKEN_POLICY)
        assert set(TOKEN_GENERATION.findall(json.dumps(policy))) == {generation}
        stored = token_generation(documents)
        assert stored == {
            "number": "1",
            "epoch": "0",
            "digits": generation.removeprefix("g1-"),
        }
        generations.append(generation)
    # Without a cluster no earlier value is known, and nobody can predict the new one.
    assert generations[0] != generations[1]


def test_token_rule_changes_with_the_number_and_nothing_else_does(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    before = cluster.upgrade(chart, {})
    after = cluster.upgrade(chart, {TOKEN_NUMBER: 2})
    old, new = (token_generation(documents)["digits"] for documents in (before, after))

    def by_name(
        documents: list[Manifest], digits: str
    ) -> dict[tuple[str, str], Manifest]:
        """With the digits of every render made equal, in clear and as a Secret stores them."""
        text = json.dumps(documents).replace(digits, "D")
        text = text.replace(base64.b64encode(digits.encode()).decode(), "D")
        return {
            (item["kind"], item["metadata"]["name"]): item for item in json.loads(text)
        }

    first, second = by_name(before, old), by_name(after, new)
    assert first.keys() == second.keys()
    policy = one_of_kind(before, TOKEN_POLICY)["metadata"]["name"]
    changed = {identity for identity in first if first[identity] != second[identity]}
    assert changed == {("Secret", TOKEN_SECRET), (TOKEN_POLICY, policy)}
    # Names only: a failing comparison of the documents would print Secrets.
    secrets_differ = {
        key
        for key, value in first["Secret", TOKEN_SECRET]["data"].items()
        if second["Secret", TOKEN_SECRET]["data"][key] != value
    }
    assert secrets_differ == {"number"}
    lowered = json.dumps(second[TOKEN_POLICY, policy]).replace("/g2-D", "/g1-D")
    assert json.loads(lowered) == first[TOKEN_POLICY, policy]
    assert "/g1-" not in json.dumps(second[TOKEN_POLICY, policy])


@pytest.mark.parametrize(
    ("steps", "values"),
    [
        # Each step is (number, epoch); the letters say which of the steps share their digits.
        ([(1, 0), (1, 0), (1, 0)], "AAA"),
        ([(1, 0), (2, 0), (2, 0)], "ABB"),
        ([(2, 0), (1, 0)], "AB"),
        ([(1, 0), (1, 1), (1, 1)], "ABB"),
        # A sum of the two would not change here.
        ([(2, 0), (1, 1)], "AB"),
        ([(1, 0), (2, 0), (1, 0)], "ABC"),
    ],
    ids=["equal", "raised", "lowered", "epoch", "cancelling-out", "back-again"],
)
def test_token_rule_generation_is_new_whenever_a_number_changes(
    chart_dir: str,
    tmp_path: Path,
    cluster: FakeCluster,
    steps: list[tuple[int, int]],
    values: str,
) -> None:
    chart = Path(chart_dir)
    # No value sets the epoch, so a copy of the chart raises it.
    raised = shutil.copytree(chart, tmp_path / "raised")
    helpers = raised / "templates" / "_helpers.tpl"
    source = helpers.read_text(encoding="utf-8")
    epoch = '{{- define "platform.temporalTokenEpoch" -}}0{{- end -}}'
    assert source.count(epoch) == 1
    helpers.write_text(source.replace(epoch, epoch.replace("}0{", "}1{")))
    seen: list[str] = []
    for number, step_epoch in steps:
        documents = cluster.upgrade(
            raised if step_epoch else chart, {TOKEN_NUMBER: number}
        )
        stored = token_generation(documents)
        assert (stored["number"], stored["epoch"]) == (str(number), str(step_epoch))
        generation = f"g{number}-{stored['digits']}"
        assert token_prefix(documents) == f"{TOKEN_ADDRESS}/{generation}"
        seen.append(stored["digits"])
    assert [seen.index(digits) for digits in seen] == [
        values.index(letter) for letter in values
    ]


def test_token_rule_generation_cannot_be_guessed(chart_dir: str) -> None:
    """Two renders differ even with four random digits, so only the source shows how many there are."""
    source = (Path(chart_dir) / "templates/_helpers.tpl").read_text(encoding="utf-8")
    assert source.count("$digits = ") == 1
    assert source.count("{{- $digits = randAlphaNum 64 | sha256sum | trunc 32 -}}") == 1


def test_token_rule_keeps_the_digits_of_a_restored_secret_with_the_same_number(
    chart_dir: str, cluster: FakeCluster
) -> None:
    """The reason why the README asks for a number that was never used."""
    chart = Path(chart_dir)
    old = token_generation(cluster.upgrade(chart, {}))
    restored = cluster.objects["Secret", TOKEN_SECRET]
    assert token_generation(cluster.upgrade(chart, {TOKEN_NUMBER: 2})) != old
    cluster.objects["Secret", TOKEN_SECRET] = restored
    assert token_generation(cluster.upgrade(chart, {TOKEN_NUMBER: 1})) == old


def test_token_rule_takes_only_whole_numbers(chart_dir: str, tmp_path: Path) -> None:
    chart = Path(chart_dir)
    for wrong in (1.5, None):
        stderr = render_error(chart, json_settings={TOKEN_NUMBER: wrong})
        assert SCHEMA_ERROR in stderr and "/temporal/access" in stderr
    # Helm reads a number in a values file as a float.
    values = tmp_path / "values.yaml"
    for number in (1000000, 2**53 - 1):
        values.write_text(json.dumps({"temporal": {"access": {"generation": number}}}))
        prefix = token_prefix(render(chart, values_files=[values]))
        assert f"/g{number}-" in prefix


@pytest.mark.parametrize(
    "stored",
    [None, "", "0" * 31, "0" * 33, "A" * 32, "g" * 32, "0" * 32 + "\n"],
    ids=["missing", "empty", "short", "long", "upper-case", "not-hex", "newline"],
)
def test_token_rule_replaces_digits_that_it_did_not_make(
    chart_dir: str, cluster: FakeCluster, stored: str | None
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {})
    data = cluster.objects["Secret", TOKEN_SECRET]["data"]
    if stored is None:
        del data["digits"]
    else:
        data["digits"] = base64.b64encode(stored.encode()).decode()
    digits = token_generation(cluster.upgrade(chart, {}))["digits"]
    assert digits != stored
    assert re.fullmatch(r"[0-9a-f]{32}", digits)
    # The control: digits of the right form are kept.
    assert token_generation(cluster.upgrade(chart, {}))["digits"] == digits


def test_token_rule_names_and_addresses_differ_between_installations(
    chart_dir: str,
) -> None:
    chart = Path(chart_dir)
    long_release = "r" * 53
    installations = [
        render(chart),
        render(chart, namespace="lab-three"),
        render(chart, release="heron"),
        render(chart, {"temporal.nameOverride": "clock"}),
        render(chart, release=long_release),
        # The names of these two are equal once they are cut.
        render(chart, release=long_release[:-1] + "s"),
    ]
    names = [
        one_of_kind(documents, TOKEN_POLICY)["metadata"]["name"]
        for documents in installations
    ]
    assert len(set(names)) == len(names)
    assert max(map(len, names)) == 63
    assert names[-1][:-10] == names[-2][:-10]
    addresses = [token_prefix(documents).split("/")[0] for documents in installations]
    # The last two are cut to one address, so they cannot share a namespace; Kubernetes refuses their Services.
    assert len(set(addresses[:-1])) == len(addresses) - 1
    # One Service has one address: a caller compares it with the name that it dials.
    for documents, address in zip(installations, addresses, strict=True):
        _, frontend = frontend_services(documents)
        metadata = frontend["metadata"]
        assert address == f"{metadata['name']}.{metadata['namespace']}.svc"


@pytest.mark.parametrize("name", ["it's", "back\\slash", "two\nlines", "two\rlines"])
@pytest.mark.parametrize("setting", ["temporal.fullnameOverride", "fullnameOverride"])
def test_token_rule_refuses_a_name_that_would_end_its_text(
    chart_dir: str, setting: str, name: str
) -> None:
    # The second setting reaches only the workers' account when Temporal has a name of its own.
    names = {"temporal.fullnameOverride": "clock", setting: name}
    stderr = render_error(Path(chart_dir), json_settings=names)
    assert "cannot be written into the rule for Temporal's tokens" in stderr


def test_token_rule_is_absent_from_the_kind_profile(chart_dir: str) -> None:
    documents = render_profile(chart_dir, "kind")
    kinds = {document["kind"] for document in documents}
    assert not kinds & {TOKEN_POLICY, TOKEN_BINDING}
    assert names_mentioning(documents, "token-generation") == []
    # The workers' account is no part of the rule, so every profile with workers has it.
    assert names_of(documents, "ServiceAccount") == {WORKERS_ACCOUNT}


# --- Task tracker (Vikunja) ----------------------------------------------------------------------
#
# The tokens are generated per render and are never public, but a failing assertion prints its operands.
# Comparisons that involve a token therefore go into a variable first.

REPO = Path(__file__).absolute().parents[2]
VIKUNJA = workload("vikunja")
ORCHESTRATOR_TOKEN = f"{FULLNAME}-vikunja-token-orchestrator"
DASHBOARD_TOKEN = f"{FULLNAME}-vikunja-token-dashboard"
VIKUNJA_CREDENTIAL = f"vikunja.{RELEASE}-db.credentials.postgresql.acid.zalan.do"
VIKUNJA_PORT = 3456
TOKEN_FORM = re.compile(r"tk_[0-9a-f]{40}")
FILE_MODE = 0o440
VIKUNJA_INIT_CONTAINERS = ["vikunja-prepare", "vikunja-migrate", "vikunja-provision"]
MIGRATOR_USER = {"runAsUser": 65532, "runAsGroup": 65532}
VIKUNJA_ENV = {
    "HOME": "/tmp",
    "VIKUNJA_SERVICE_ROOTPATH": "/tmp",
    "VIKUNJA_SERVICE_INTERFACE": f":{VIKUNJA_PORT}",
    "VIKUNJA_AUTH_LOCAL_ENABLED": "false",
    "VIKUNJA_SERVICE_ENABLEREGISTRATION": "false",
    "VIKUNJA_SERVICE_ENABLELINKSHARING": "false",
    "VIKUNJA_SERVICE_ENABLECALDAV": "false",
    "VIKUNJA_SERVICE_ENABLETASKATTACHMENTS": "false",
    "VIKUNJA_SERVICE_ENABLETOTP": "false",
    "VIKUNJA_SERVICE_ENABLEUSERDELETION": "false",
    "VIKUNJA_SERVICE_ENABLEEMAILREMINDERS": "false",
    "VIKUNJA_BACKGROUNDS_ENABLED": "false",
    "VIKUNJA_WEBHOOKS_ENABLED": "false",
    "VIKUNJA_CORS_ENABLE": "false",
    "VIKUNJA_METRICS_ENABLED": "false",
    "VIKUNJA_SENTRY_ENABLED": "false",
    "VIKUNJA_FILES_BASEPATH": "/tmp/files",
    "VIKUNJA_LOG_PATH": "/tmp/logs",
    "VIKUNJA_DATABASE_TYPE": "postgres",
    "VIKUNJA_DATABASE_HOST": f"{RELEASE}-db.{NAMESPACE}.svc.cluster.local:5432",
    "VIKUNJA_DATABASE_DATABASE": "vikunja",
    "VIKUNJA_DATABASE_USER": "vikunja",
    "VIKUNJA_DATABASE_PASSWORD_FILE": "/etc/vikunja-db/password",
    "VIKUNJA_DATABASE_SSLMODE": "verify-full",
    "VIKUNJA_DATABASE_SSLROOTCERT": "/etc/db-trust/ca.crt",
    "VIKUNJA_DATABASE_MAXOPENCONNECTIONS": "10",
    "VIKUNJA_DATABASE_MAXIDLECONNECTIONS": "2",
}
BACKUP_ENV = (
    "DB_BACKUP_S3_ENDPOINT",
    "AWS_CA_BUNDLE",
    "DB_BACKUP_AGE_RECIPIENTS",
    "DB_BACKUP_BUCKET",
    "DB_BACKUP_SCRATCH_DIR",
    "DB_BACKUP_SCRATCH_LIMIT_BYTES",
    "DB_BACKUP_REUSE_POD_RECEIPT",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_REGION",
    "HOME",
    "TMPDIR",
)


def vikunja_template(documents: list[Manifest]) -> Manifest:
    return pod_templates(documents)[VIKUNJA]


def vikunja_containers(documents: list[Manifest]) -> dict[str, Manifest]:
    return {
        container["name"]: container
        for container in pod_containers(vikunja_template(documents))
    }


def vikunja_volumes(documents: list[Manifest]) -> dict[str, Manifest]:
    return {
        volume["name"]: volume
        for volume in vikunja_template(documents)["spec"]["volumes"]
    }


def vikunja_migration_identity() -> tuple[str, str]:
    """The newest migration ID and the migration count that the image build checks."""
    text = (REPO / "images/vikunja/Dockerfile").read_text(encoding="utf-8")
    head = re.search(r"^ARG VIKUNJA_MIGRATION_HEAD=(\d{14})$", text, re.MULTILINE)
    count = re.search(r"^ARG VIKUNJA_MIGRATION_COUNT=(\d+)$", text, re.MULTILINE)
    assert head and count
    return head[1], count[1]


def rendered_tokens(documents: list[Manifest]) -> list[str]:
    return [
        resource(documents, "Secret", name)["stringData"]["token"]
        for name in (ORCHESTRATOR_TOKEN, DASHBOARD_TOKEN)
    ]


def tokens_checksum(tokens: Sequence[str]) -> str:
    return hashlib.sha256(":".join(tokens).encode()).hexdigest()


def test_vikunja_runs_three_initcontainers_and_the_server(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    spec = resource(documents, "Deployment", VIKUNJA)["spec"]
    assert spec["replicas"] == 1
    assert spec["strategy"] == {"type": "Recreate"}
    # The same as deploy.sh's migration wait: waiting for the database, the dump and the migration add up.
    assert spec["progressDeadlineSeconds"] == 900
    pod = spec["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["enableServiceLinks"] is False
    assert pod["securityContext"] == POD_SECURITY
    assert [item["name"] for item in pod["initContainers"]] == VIKUNJA_INIT_CONTAINERS
    assert [item["name"] for item in pod["containers"]] == ["vikunja"]

    containers = vikunja_containers(documents)
    head, count = vikunja_migration_identity()
    api_migrator = unified_api_pod(documents)["template"]["spec"]["initContainers"][0]
    assert containers["vikunja-prepare"]["args"] == [
        "vikunja",
        "prepare",
        "--expected-head",
        head,
        "--expected-count",
        count,
        "--lock-timeout",
        "120",
        "--dump-timeout",
        "180",
    ]
    assert containers["vikunja-migrate"]["args"] == ["migrate"]
    assert containers["vikunja-provision"]["args"] == [
        "vikunja",
        "provision",
        "--token-dir",
        "/etc/vikunja-tokens",
    ]
    assert containers["vikunja"]["args"] == ["web"]
    for name in ("vikunja-prepare", "vikunja-provision"):
        container = containers[name]
        assert container["image"] == api_migrator["image"], name
        assert container["imagePullPolicy"] == "Always", name
        assert container["resources"] == api_migrator["resources"], name
        assert container["securityContext"] == {**CONTAINER_SECURITY, **MIGRATOR_USER}
    for name in ("vikunja-migrate", "vikunja"):
        container = containers[name]
        assert container["image"].startswith("ghcr.io/agent-director/vikunja:"), name
        assert container["imagePullPolicy"] == "Always", name
        assert container["resources"] == {
            "requests": {"cpu": "50m", "memory": "64Mi"},
            "limits": {"cpu": "500m", "memory": "256Mi"},
        }
        assert container["securityContext"] == CONTAINER_SECURITY, name


def test_vikunja_containers_get_the_environment_they_need_and_no_more(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    containers = vikunja_containers(documents)
    for name in ("vikunja-migrate", "vikunja"):
        # Plain values only: the password is a file, and no secret is ever in env.
        assert environment(containers[name]) == VIKUNJA_ENV, name
        assert not any("valueFrom" in item for item in containers[name]["env"]), name
        assert not {
            "VIKUNJA_SERVICE_SECRET",
            "VIKUNJA_SERVICE_JWTSECRET",
            "VIKUNJA_SERVICE_TESTINGTOKEN",
            "VIKUNJA_URL",
            "VIKUNJA_TOKEN_FILE",
        } & set(environment(containers[name])), name

    host = f"{RELEASE}-db.{NAMESPACE}.svc.cluster.local"
    for name in ("vikunja-prepare", "vikunja-provision"):
        env = environment(containers[name])
        assert env["PGHOST"] == host
        assert env["PGPORT"] == "5432"
        assert env["PGDATABASE"] == "vikunja"
        assert env["PGSSLMODE"] == "verify-full"
        assert env["PGCHANNELBINDING"] == "require"
        assert env["PGSSLROOTCERT"] == "/etc/db-trust/ca.crt"
        assert env["PGUSER"]["secretKeyRef"] == {
            "name": VIKUNJA_CREDENTIAL,
            "key": "username",
        }
        assert env["PGPASSWORD"]["secretKeyRef"] == {
            "name": VIKUNJA_CREDENTIAL,
            "key": "password",
        }
        assert env["HOME"] == env["TMPDIR"] == "/tmp"
        # The runtime roles belong to the platform database.
        assert not {
            "PLATFORM_APP_ROLE",
            "PLATFORM_WORKER_ROLE",
            "PLATFORM_PROBE_ROLE",
        } & set(env)
    for name in ("vikunja-migrate", "vikunja-provision", "vikunja"):
        assert not [
            key
            for key in environment(containers[name])
            if key.startswith(("AWS_", "DB_BACKUP_"))
        ], name

    # The backup environment is the one the platform migrator uses, from one helper.
    api_env = environment(
        unified_api_pod(documents)["template"]["spec"]["initContainers"][0]
    )
    prepare_env = environment(containers["vikunja-prepare"])
    assert {key: prepare_env[key] for key in BACKUP_ENV} == {
        key: api_env[key] for key in BACKUP_ENV
    }


def test_vikunja_secrets_reach_only_the_containers_that_need_them(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    containers = vikunja_containers(documents)
    prepare = f"{VIKUNJA}/vikunja-prepare"
    assert containers_referencing(documents, VIKUNJA_CREDENTIAL) == {
        f"{VIKUNJA}/{name}" for name in (*VIKUNJA_INIT_CONTAINERS, "vikunja")
    }

    def in_vikunja(secret: str) -> set[str]:
        return {
            name
            for name in containers_referencing(documents, secret)
            if name.startswith(f"{VIKUNJA}/")
        }

    assert in_vikunja(WRITER_SECRET) == {prepare}
    assert in_vikunja(RUSTFS_TRUST) == {prepare}
    assert in_vikunja(ROOT_SECRET) == set()
    assert secret_names_referenced(containers["vikunja-prepare"]) == {
        VIKUNJA_CREDENTIAL,
        WRITER_SECRET,
    }
    assert secret_names_referenced(containers["vikunja-provision"]) == {
        VIKUNJA_CREDENTIAL
    }
    for name in ("vikunja-migrate", "vikunja"):
        assert secret_names_referenced(containers[name]) == set(), name


def test_vikunja_mounts_are_read_only_and_keep_each_volume_to_its_user(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    containers = vikunja_containers(documents)
    volumes = vikunja_volumes(documents)

    def mounts(name: str) -> dict[str, str]:
        return {
            mount["name"]: mount["mountPath"]
            for mount in containers[name]["volumeMounts"]
        }

    assert mounts("vikunja-prepare") == {
        "db-trust": "/etc/db-trust",
        "rustfs-trust": "/etc/rustfs-ca",
        "backup-scratch": "/backup",
        "migrator-tmp": "/tmp",
    }
    assert mounts("vikunja-provision") == {
        "db-trust": "/etc/db-trust",
        "migrator-tmp": "/tmp",
        "vikunja-tokens": "/etc/vikunja-tokens",
    }
    for name in ("vikunja-migrate", "vikunja"):
        assert mounts(name) == {
            "db-trust": "/etc/db-trust",
            "vikunja-tmp": "/tmp",
            "vikunja-db-password": "/etc/vikunja-db",
        }, name
    assert set(volumes) == {
        "db-trust",
        "vikunja-tmp",
        "rustfs-trust",
        "backup-scratch",
        "migrator-tmp",
        "vikunja-db-password",
        "vikunja-tokens",
    }
    # A subPath mount is never refreshed, so a rotated token would not arrive.
    assert not [
        (name, mount["name"])
        for name, container in containers.items()
        for mount in container["volumeMounts"]
        if "subPath" in mount
    ]
    for name, container in containers.items():
        secret_mounts = [
            mount
            for mount in container["volumeMounts"]
            if mount["name"] in {"vikunja-db-password", "vikunja-tokens"}
        ]
        assert all(mount.get("readOnly") is True for mount in secret_mounts), name
    # Explicit items, mode 0440 and not optional: a missing Secret or key stops the pod.
    assert volumes["vikunja-db-password"]["secret"] == {
        "secretName": VIKUNJA_CREDENTIAL,
        "items": [{"key": "password", "path": "password"}],
        "defaultMode": FILE_MODE,
    }
    assert volumes["vikunja-tokens"]["projected"] == {
        "defaultMode": FILE_MODE,
        "sources": [
            {
                "secret": {
                    "name": ORCHESTRATOR_TOKEN,
                    "items": [{"key": "token", "path": "orchestrator"}],
                }
            },
            {
                "secret": {
                    "name": DASHBOARD_TOKEN,
                    "items": [{"key": "token", "path": "dashboard"}],
                }
            },
        ],
    }
    assert volumes["backup-scratch"]["emptyDir"]["sizeLimit"] == "2Gi"
    for tmp in ("migrator-tmp", "vikunja-tmp"):
        assert volumes[tmp]["emptyDir"]["sizeLimit"], tmp
    assert volumes["rustfs-trust"]["configMap"]["name"] == RUSTFS_TRUST


def test_vikunja_probes_ports_and_service(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    server = vikunja_containers(documents)["vikunja"]
    health = {"path": "/health", "port": "http"}
    assert server["startupProbe"]["httpGet"] == health
    assert server["readinessProbe"]["httpGet"] == health
    # /health fails while Postgres is down, and a restart would not help.
    assert server["livenessProbe"] == {"tcpSocket": {"port": "http"}}
    startup = server["startupProbe"]
    assert startup["failureThreshold"] * startup["periodSeconds"] >= 300
    assert server["ports"] == [{"name": "http", "containerPort": VIKUNJA_PORT}]
    service = resource(documents, "Service", VIKUNJA)["spec"]
    assert service["type"] == "ClusterIP"
    assert service["ports"] == [
        {"name": "http", "port": VIKUNJA_PORT, "targetPort": "http", "protocol": "TCP"}
    ]
    assert service["selector"] == {
        "app": "vikunja",
        "app.kubernetes.io/instance": RELEASE,
    }


def test_vikunja_scheduling_values_and_annotations_reach_the_pod(
    chart_dir: str,
) -> None:
    default = vikunja_template(render(Path(chart_dir)))
    assert not {"nodeSelector", "tolerations", "affinity"} & set(default["spec"])
    values = scheduling_values("vikunja")
    documents = render(
        Path(chart_dir),
        json_settings={
            f"vikunja.{key}": (
                {**value, "checksum/tokens": "forged"}
                if key == "podAnnotations"
                else value
            )
            for key, value in values.items()
        },
    )
    template = vikunja_template(documents)
    for key in ("nodeSelector", "tolerations", "affinity"):
        assert template["spec"][key] == values[key], key
    annotations = template["metadata"]["annotations"]
    assert annotations["team"] == "vikunja"
    # An annotation of the same name cannot replace the one that restarts the pod.
    forged = annotations["checksum/tokens"] == "forged"
    assert not forged
    genuine = annotations["checksum/tokens"] == tokens_checksum(
        rendered_tokens(documents)
    )
    assert genuine


def test_vikunja_values_reach_the_containers_that_use_them(chart_dir: str) -> None:
    migrator_resources = {
        "requests": {"cpu": "11m", "memory": "33Mi"},
        "limits": {"cpu": "222m", "memory": "444Mi"},
    }
    vikunja_resources = {
        "requests": {"cpu": "12m", "memory": "34Mi"},
        "limits": {"cpu": "333m", "memory": "555Mi"},
    }
    pull_secrets = [{"name": "registry-credentials"}]
    documents = render(
        Path(chart_dir),
        json_settings={
            "imagePullSecrets": pull_secrets,
            "dbMigrator.lockTimeoutSeconds": 61,
            "dbMigrator.dumpBudgetSeconds": 77,
            "dbMigrator.image.tag": "9.9.9-migrator",
            "dbMigrator.image.pullPolicy": "IfNotPresent",
            "dbMigrator.resources": migrator_resources,
            "vikunja.image.tag": "9.9.9-vikunja",
            "vikunja.image.pullPolicy": "Never",
            "vikunja.resources": vikunja_resources,
        },
    )
    assert vikunja_template(documents)["spec"]["imagePullSecrets"] == pull_secrets
    containers = vikunja_containers(documents)
    prepare_args = containers["vikunja-prepare"]["args"]
    assert prepare_args[prepare_args.index("--lock-timeout") + 1] == "61"
    assert prepare_args[prepare_args.index("--dump-timeout") + 1] == "77"
    for name in ("vikunja-prepare", "vikunja-provision"):
        container = containers[name]
        assert container["image"] == "ghcr.io/agent-director/db-migrator:9.9.9-migrator"
        assert container["imagePullPolicy"] == "IfNotPresent", name
        assert container["resources"] == migrator_resources, name
    for name in ("vikunja-migrate", "vikunja"):
        container = containers[name]
        assert container["image"] == "ghcr.io/agent-director/vikunja:9.9.9-vikunja"
        assert container["imagePullPolicy"] == "Never", name
        assert container["resources"] == vikunja_resources, name


def test_every_vikunja_name_follows_the_release(chart_dir: str) -> None:
    documents = render(Path(chart_dir), release="other-rel")
    workload_name = "other-rel-platform-vikunja"
    containers = {
        container["name"]: container
        for container in pod_containers(pod_templates(documents)[workload_name])
    }
    host = f"other-rel-db.{NAMESPACE}.svc.cluster.local"
    credential = "vikunja.other-rel-db.credentials.postgresql.acid.zalan.do"
    assert environment(containers["vikunja"])["VIKUNJA_DATABASE_HOST"] == f"{host}:5432"
    assert environment(containers["vikunja-migrate"])["VIKUNJA_DATABASE_HOST"] == (
        f"{host}:5432"
    )
    for name in ("vikunja-prepare", "vikunja-provision"):
        assert environment(containers[name])["PGHOST"] == host
    assert containers_referencing(documents, credential) == {
        f"{workload_name}/{name}" for name in (*VIKUNJA_INIT_CONTAINERS, "vikunja")
    }
    volumes = {
        volume["name"]: volume
        for volume in pod_templates(documents)[workload_name]["spec"]["volumes"]
    }
    assert volumes["db-trust"]["configMap"]["name"] == "other-rel-db-trust"
    assert volumes["rustfs-trust"]["configMap"]["name"] == (
        "other-rel-platform-rustfs-trust"
    )
    # Nothing keeps the name of the default release.
    assert f"{RELEASE}-db" not in json.dumps(pod_templates(documents)[workload_name])


def test_vikunja_prepare_is_given_the_migration_identity_that_the_image_checks(
    chart_dir: str,
) -> None:
    head, count = vikunja_migration_identity()
    prepare = vikunja_containers(render(Path(chart_dir)))["vikunja-prepare"]
    args = prepare["args"]
    assert args[args.index("--expected-head") + 1] == head
    assert args[args.index("--expected-count") + 1] == count
    # Whoever bumps the image is told where else the two values live.
    for path in ("images/vikunja/Dockerfile", "CONTRIBUTING.md"):
        text = (REPO / path).read_text(encoding="utf-8")
        assert "platform.vikunjaMigrations" in text, path


def test_vikunja_token_secrets_hold_two_generated_tokens(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    for name in (ORCHESTRATOR_TOKEN, DASHBOARD_TOKEN):
        secret = resource(documents, "Secret", name)
        assert secret["type"] == "Opaque"
        assert set(secret["stringData"]) == {"token"}
    first, second = rendered_tokens(documents)
    assert TOKEN_FORM.fullmatch(first) and TOKEN_FORM.fullmatch(second)
    distinct = first != second
    assert distinct
    checksum = vikunja_template(documents)["metadata"]["annotations"]["checksum/tokens"]
    matches = checksum == tokens_checksum([first, second])
    assert matches
    # The hash of one token is the value that the database stores, so it must never be rendered.
    alone = {hashlib.sha256(token.encode()).hexdigest() for token in (first, second)}
    exposed = checksum in alone or any(
        hashlib.sha256(token.encode()).hexdigest() in json.dumps(documents)
        for token in (first, second)
    )
    assert not exposed


def test_vikunja_objects_are_absent_when_it_is_disabled_but_its_database_stays(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir), {"vikunja.enabled": False})
    names = {document["metadata"]["name"] for document in documents}
    assert (
        not {
            VIKUNJA,
            ORCHESTRATOR_TOKEN,
            DASHBOARD_TOKEN,
            workload("vikunja-netpol"),
        }
        & names
    )
    spec = resource(documents, "postgresql", f"{RELEASE}-db")["spec"]
    assert spec["users"]["vikunja"] == [] and spec["databases"]["vikunja"] == "vikunja"


@pytest.mark.parametrize(
    "field",
    ["appUser", "workerUser", "probeUser", "substrateUser", "substrateDatabase"],
)
@pytest.mark.parametrize(
    "name", ["restore_check", "restore_check_live", "restore_checker"]
)
def test_restore_check_prefix_is_reserved(
    chart_dir: str, field: str, name: str
) -> None:
    error = render_error(Path(chart_dir), {f"database.{field}": name})
    assert SCHEMA_ERROR in error and f"database/{field}" in error


@pytest.mark.parametrize(
    "key", ["database.substrateUser", "database.substrateDatabase"]
)
def test_the_vikunja_names_stay_reserved_when_it_is_disabled(
    chart_dir: str, key: str
) -> None:
    """The role and database exist anyway, so a second owner of the name would share them."""
    error = render_error(Path(chart_dir), {key: "vikunja", "vikunja.enabled": False})
    assert key.replace(".", "/") in error


def test_the_vikunja_names_are_visible_to_the_collision_check(chart_dir: str) -> None:
    names = {
        "vikunja",
        "vikunja-netpol",
        "vikunja-token-orchestrator",
        "vikunja-token-dashboard",
    }
    assert names <= platform_components(Path(chart_dir))
    validation = (Path(chart_dir) / "templates/validation.yaml").read_text()
    for name in names:
        assert f'"{name}"' in validation, name


def stored_tokens(cluster: FakeCluster) -> dict[str, str]:
    return {
        name: base64.b64decode(
            cluster.objects["Secret", name]["data"]["token"]
        ).decode()
        for name in (ORCHESTRATOR_TOKEN, DASHBOARD_TOKEN)
    }


def plant_token(
    cluster: FakeCluster, name: str, data: Mapping[str, str] | None
) -> None:
    """Replace a stored token Secret; ``data`` is the decoded content, or None for a Secret without any."""
    secret = cluster.objects["Secret", name]
    if data is None:
        secret.pop("data", None)
    else:
        secret["data"] = {
            key: base64.b64encode(value.encode()).decode()
            for key, value in data.items()
        }


def new_token() -> str:
    return f"tk_{secrets.token_hex(20)}"


def test_vikunja_tokens_are_reused_and_rotate_with_a_restart(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    installed = cluster.upgrade(chart, {})
    stored = stored_tokens(cluster)
    unchanged = cluster.upgrade(chart, {})
    reused = stored_tokens(cluster) == stored
    assert reused
    # An upgrade that changes nothing restarts nothing.
    assert pod_template(unchanged, VIKUNJA) == pod_template(installed, VIKUNJA)

    # Rotation by deleting a Secret: it is generated again, the other keeps its value.
    del cluster.objects["Secret", ORCHESTRATOR_TOKEN]
    regenerated = cluster.upgrade(chart, {})
    after = stored_tokens(cluster)
    rotated = after[ORCHESTRATOR_TOKEN] != stored[ORCHESTRATOR_TOKEN]
    kept = after[DASHBOARD_TOKEN] == stored[DASHBOARD_TOKEN]
    assert rotated and kept
    assert pod_template(regenerated, VIKUNJA) != pod_template(installed, VIKUNJA)
    settled = cluster.upgrade(chart, {})
    assert pod_template(settled, VIKUNJA) == pod_template(regenerated, VIKUNJA)

    # Rotation by patching a valid token into a Secret: that value is kept and restarts the pod.
    replacement = new_token()
    plant_token(cluster, DASHBOARD_TOKEN, {"token": replacement})
    patched = cluster.upgrade(chart, {})
    adopted = rendered_tokens(patched)[1] == replacement
    assert adopted
    assert pod_template(patched, VIKUNJA) != pod_template(settled, VIKUNJA)


@pytest.mark.parametrize(
    "case",
    ["malformed", "trailing-newline", "other-key", "no-data"],
)
def test_a_reused_vikunja_token_must_be_well_formed_and_is_never_printed(
    chart_dir: str, cluster: FakeCluster, case: str
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {})
    planted = f"tk_{'z' * 40}"
    data: dict[str, str] | None = {
        "malformed": {"token": planted},
        "trailing-newline": {"token": new_token() + "\n"},
        "other-key": {"value": new_token()},
        "no-data": None,
    }[case]
    plant_token(cluster, ORCHESTRATOR_TOKEN, data)
    secret_texts = [planted, *(data or {}).values()]
    result = helm_template(chart, {}, kubeconfig=cluster.kubeconfig)
    assert result.returncode != 0
    assert ORCHESTRATOR_TOKEN in result.stderr
    assert "does not hold a task tracker token" in result.stderr
    # The promised message, not a template error about a missing map or key.
    assert "nil pointer" not in result.stderr
    assert "error calling" not in result.stderr
    leaked = any(
        text.strip() in result.stderr
        or base64.b64encode(text.encode()).decode() in result.stderr
        for text in secret_texts
    )
    assert not leaked


def test_two_equal_vikunja_tokens_are_refused_without_printing_them(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {})
    shared = new_token()
    for name in (ORCHESTRATOR_TOKEN, DASHBOARD_TOKEN):
        plant_token(cluster, name, {"token": shared})
    result = helm_template(chart, {}, kubeconfig=cluster.kubeconfig)
    assert result.returncode != 0
    assert ORCHESTRATOR_TOKEN in result.stderr and DASHBOARD_TOKEN in result.stderr
    assert "must differ" in result.stderr
    leaked = shared in result.stderr or base64.b64encode(shared.encode()).decode() in (
        result.stderr
    )
    assert not leaked


def vikunja_policy(documents: list[Manifest]) -> Manifest:
    return resource(documents, "NetworkPolicy", workload("vikunja-netpol"))


def test_vikunja_network_policy_admits_its_callers_and_reaches_only_its_backends(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    policy = vikunja_policy(documents)
    api, workers = workload("unified-api"), workload("workers")
    assert set(policy["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    assert policy_pods(documents, policy["spec"]["podSelector"]) == {VIKUNJA}
    assert allowed_workloads(documents, policy, "ingress", VIKUNJA_PORT) == {
        api,
        workers,
    }
    assert policy_ports(policy, "ingress") == {("TCP", VIKUNJA_PORT)}
    assert peer_kinds(policy, "ingress") == {"podSelector"}
    # Exactly DNS, Postgres and RustFS; no ipBlock.
    dns = {("UDP", 53), ("TCP", 53), ("UDP", 5353), ("TCP", 5353)}
    assert policy_ports(policy, "egress") == dns | {("TCP", 5432), ("TCP", 9000)}
    assert peer_kinds(policy, "egress") == {"podSelector", "namespaceSelector"}
    assert egress_ports_to(policy, DATABASE_SELECTOR) == {5432}
    rustfs = {"app": "rustfs", "app.kubernetes.io/instance": RELEASE}
    assert egress_ports_to(policy, rustfs) == {9000}
    assert allowed_namespaces(policy, "egress", 53) == {"kube-system"}
    assert allowed_namespaces(policy, "egress", 5353) == {"openshift-dns"}
    assert public_egress_ports(policy) == set()

    # With no workers there is no pod to select, so a leftover rule for them shows only in the peers' labels.
    without_workers = render(Path(chart_dir), {"workers.enabled": False})
    peers = [
        peer["podSelector"]["matchLabels"]
        for rule in rules_for_port(
            vikunja_policy(without_workers), "ingress", VIKUNJA_PORT
        )
        for peer in rule["from"]
    ]
    assert peers == [{"app": "unified-api", "app.kubernetes.io/instance": RELEASE}]


def test_rustfs_admits_the_vikunja_pod_and_no_policy_selects_postgres(
    chart_dir: str,
) -> None:
    documents = render(Path(chart_dir))
    # Without a policy of their own the Postgres pods accept every connection.
    for policy in (d for d in documents if d["kind"] == "NetworkPolicy"):
        selector = policy["spec"]["podSelector"]["matchLabels"]
        assert "cluster-name" not in selector, policy["metadata"]["name"]
    rustfs_policy = resource(documents, "NetworkPolicy", workload("rustfs-netpol"))
    assert VIKUNJA in allowed_workloads(documents, rustfs_policy, "ingress", 9000)


def test_vikunja_requires_the_migrator_and_names_the_way_out(chart_dir: str) -> None:
    error = render_error(
        Path(chart_dir), {"dbMigrator.enabled": False, "workers.enabled": False}
    )
    assert "vikunja.enabled requires dbMigrator.enabled=true" in error
    assert "vikunja.enabled=false" in error
    # Earlier messages still win.
    error = render_error(Path(chart_dir), {"rustfs.enabled": False})
    assert "dbMigrator.enabled requires rustfs.enabled=true" in error
    all_off = {
        "dbMigrator.enabled": False,
        "vikunja.enabled": False,
        "workers.enabled": False,
        "caddyTailscale.tailnet": "example.ts.net",
    }
    render(Path(chart_dir), all_off, without_recipients=True)
    advice = (Path(chart_dir) / "templates/rustfs-secret.yaml").read_text()
    assert (
        "dbMigrator.enabled=false, vikunja.enabled=false and workers.enabled=false"
        in advice
    )


@pytest.mark.parametrize(
    "key,value,fragment",
    [
        ("vikunja.unknownKey", True, "additional properties 'unknownKey' not allowed"),
        ("vikunja.replicaCount", 2, "additional properties 'replicaCount' not allowed"),
        ("vikunja.service.port", 3457, "additional properties 'service' not allowed"),
    ],
)
def test_vikunja_values_reject_unknown_keys_and_a_port_or_replica_count(
    chart_dir: str, key: str, value: Setting, fragment: str
) -> None:
    error = render_error(Path(chart_dir), {key: value})
    assert SCHEMA_ERROR in error
    assert fragment in error


@pytest.mark.parametrize(
    "key,value",
    [
        ("vikunja.image.repository", "docker.io/vikunja/vikunja"),
        ("vikunja.image.pullPolicy", "Sometimes"),
        ("vikunja.nodeSelector", "notamap"),
        ("vikunja.tolerations", "notalist"),
        ("vikunja.affinity", "notamap"),
        ("vikunja.podAnnotations", "notamap"),
    ],
)
def test_vikunja_values_are_schema_validated(
    chart_dir: str, key: str, value: str
) -> None:
    error = render_error(Path(chart_dir), string_settings={key: value})
    assert SCHEMA_ERROR in error
    assert "/" + key.replace(".", "/") in error


def caller_containers(documents: list[Manifest]) -> dict[str, Manifest]:
    """The main containers of the two pods that call Vikunja, by workload name."""
    return {
        name: pod_templates(documents)[name]["spec"]["containers"][0]
        for name in (workload("workers"), workload("unified-api"))
    }


@pytest.mark.parametrize(
    "profile",
    ["default", "first-run-restore", "kind"],
)
def test_each_token_secret_is_referenced_by_provision_and_its_one_caller(
    chart_dir: str, profile: str
) -> None:
    chart = Path(chart_dir)
    documents = {
        "default": lambda: render(chart),
        "first-run-restore": lambda: render_restore(chart_dir),
        "kind": lambda: render(chart, values_files=[chart / "values-kind.yaml"]),
    }[profile]()
    provision = f"{VIKUNJA}/vikunja-provision"
    assert containers_referencing(documents, ORCHESTRATOR_TOKEN) == {
        provision,
        f"{workload('workers')}/temporal-worker",
    }
    assert containers_referencing(documents, DASHBOARD_TOKEN) == {
        provision,
        f"{workload('unified-api')}/unified-api",
    }


def test_the_callers_get_the_url_and_a_refreshable_token_file(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    url = f"http://{FULLNAME}-vikunja.{NAMESPACE}.svc.cluster.local:{VIKUNJA_PORT}"
    secrets_by_pod = {
        workload("workers"): ORCHESTRATOR_TOKEN,
        workload("unified-api"): DASHBOARD_TOKEN,
    }
    for name, container in caller_containers(documents).items():
        env = environment(container)
        assert env["VIKUNJA_URL"] == url, name
        assert env["VIKUNJA_TOKEN_FILE"] == "/etc/vikunja/token", name
        mounts = [m for m in container["volumeMounts"] if m["name"] == "vikunja-token"]
        # The directory is mounted: a subPath mount is never refreshed after a rotation.
        assert mounts == [
            {"name": "vikunja-token", "mountPath": "/etc/vikunja", "readOnly": True}
        ], name
        volumes = {
            volume["name"]: volume
            for volume in pod_templates(documents)[name]["spec"]["volumes"]
        }
        assert volumes["vikunja-token"] == {
            "name": "vikunja-token",
            "secret": {
                "secretName": secrets_by_pod[name],
                "defaultMode": FILE_MODE,
                "items": [{"key": "token", "path": "token"}],
            },
        }, name
    # Only the main containers: the migrator and the restore get neither.
    restoring = render_restore(chart_dir)
    mains = {
        (name, container["name"])
        for name, container in caller_containers(restoring).items()
    }
    assert len(mains) == 2
    for name, template in pod_templates(restoring).items():
        if name == VIKUNJA:
            continue
        for container in pod_containers(template):
            if (name, container["name"]) in mains:
                continue
            wired = [
                key for key in environment(container) if key.startswith("VIKUNJA_")
            ]
            assert not wired, (name, container["name"])
            mounted = {mount["name"] for mount in container.get("volumeMounts", ())}
            assert "vikunja-token" not in mounted, (name, container["name"])


def test_the_callers_have_no_vikunja_wiring_when_it_is_disabled(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"vikunja.enabled": False})
    for name, container in caller_containers(documents).items():
        assert not [k for k in environment(container) if k.startswith("VIKUNJA_")], name
        assert "vikunja-token" not in {m["name"] for m in container["volumeMounts"]}
        volumes = pod_templates(documents)[name]["spec"]["volumes"]
        assert "vikunja-token" not in {volume["name"] for volume in volumes}
    for policy in (d for d in documents if d["kind"] == "NetworkPolicy"):
        assert "vikunja" not in json.dumps(policy), policy["metadata"]["name"]
        assert not opens_the_vikunja_port(policy)


def opens_the_vikunja_port(policy: Manifest) -> bool:
    return any(
        rules_for_port(policy, direction, VIKUNJA_PORT)
        for direction in ("ingress", "egress")
    )


def test_only_the_callers_policies_open_the_vikunja_port(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    api, workers = workload("unified-api-ingress"), workload("workers-netpol")
    for name in (api, workers):
        policy = resource(documents, "NetworkPolicy", name)
        assert allowed_workloads(documents, policy, "egress", VIKUNJA_PORT) == {
            VIKUNJA
        }, name
        assert policy_ports(policy, "egress") >= {("TCP", VIKUNJA_PORT)}
    # Every other policy, among them Caddy, the frontend, LiteLLM, Langfuse and Temporal, never mentions it.
    opening = {
        policy["metadata"]["name"]
        for policy in documents
        if policy["kind"] == "NetworkPolicy" and opens_the_vikunja_port(policy)
    }
    assert opening == {api, workers, workload("vikunja-netpol")}
    mentioning = {
        policy["metadata"]["name"]
        for policy in documents
        if policy["kind"] == "NetworkPolicy"
        and "vikunja" in json.dumps(policy["spec"])
        and policy["metadata"]["name"] not in opening
    }
    assert mentioning == set()


def test_the_caddyfile_has_no_vikunja_route(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    config = resource(documents, "ConfigMap", workload("caddy-config"))
    text = json.dumps(config).lower()
    assert "vikunja" not in text
    assert str(VIKUNJA_PORT) not in text


def test_vikunja_trusts_the_service_ca_on_openshift(chart_dir: str) -> None:
    documents = render(Path(chart_dir), {"global.tls.useOcpServingCert": True})
    volumes = vikunja_volumes(documents)
    for name in ("db-trust", "rustfs-trust"):
        (item,) = volumes[name]["configMap"]["items"]
        assert item == {"key": "service-ca.crt", "path": "ca.crt"}, name
    # The files keep their names in the pod, so no container setting changes.
    containers = vikunja_containers(documents)
    assert environment(containers["vikunja"])["VIKUNJA_DATABASE_SSLROOTCERT"] == (
        "/etc/db-trust/ca.crt"
    )
    assert environment(containers["vikunja-prepare"])["AWS_CA_BUNDLE"] == (
        "/etc/rustfs-ca/ca.crt"
    )


KATA_RESOURCES = (
    ("Namespace", "openshift-sandboxed-containers-operator"),
    ("OperatorGroup", "openshift-sandboxed-containers-operator"),
    ("Subscription", "sandboxed-containers-operator"),
    ("KataConfig", "cluster-kataconfig"),
)


def test_sandboxed_containers_is_off_by_default_and_opt_in(chart_dir: str) -> None:
    default_docs = render(Path(chart_dir))
    default_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in default_docs}
    assert not (set(KATA_RESOURCES) & default_ids)

    enabled_docs = render(Path(chart_dir), {"sandboxedContainers.enabled": True})
    for kind, name in KATA_RESOURCES:
        obj = resource(enabled_docs, kind, name)
        assert obj["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"


GUARD_ACCOUNT = f"{RELEASE}-temporal-guard"


def test_token_guard_is_wired_only_on_the_frontend(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir),
        json_settings={"imagePullSecrets": [{"name": "registry-pull"}]},
    )
    deployments = temporal_deployments(documents)
    policy = one_of_kind(documents, TOKEN_POLICY)
    rule_name = policy["metadata"]["name"]

    for role, deployment in deployments.items():
        pod = deployment["spec"]["template"]["spec"]
        if role != "frontend":
            assert pod["serviceAccountName"] == f"{FULLNAME}-temporal-schema"
            assert not pod.get("initContainers")
            assert "imagePullSecrets" not in pod
            assert "token-keys" not in {v["name"] for v in pod["volumes"]}
            assert "kube-api-access" not in {v["name"] for v in pod["volumes"]}
            continue

        assert pod["serviceAccountName"] == GUARD_ACCOUNT
        assert pod["imagePullSecrets"] == [{"name": "registry-pull"}]
        (guard,) = pod["initContainers"]
        assert guard["name"] == "token-guard"
        assert guard["restartPolicy"] == "Always"
        assert guard["image"].startswith("ghcr.io/agent-director/platform-worker:")
        # Guard defaults to IfNotPresent even though workers.image.pullPolicy defaults to Always.
        assert guard["imagePullPolicy"] == "IfNotPresent"
        assert guard["command"] == ["python", "-m", "temporal_access.token_guard"]

        args = dict(zip(guard["args"][::2], guard["args"][1::2], strict=True))
        assert args == {
            "--audience": f"{TEMPORAL_FRONTEND}.{NAMESPACE}.svc/rule-check",
            "--policy": rule_name,
            "--binding": rule_name,
            "--namespace": NAMESPACE,
            "--service-account": GUARD_ACCOUNT,
            "--keys-file": "/run/temporal-token-keys/jwks.json",
            "--port": "8086",
            "--api-server": "https://kubernetes.default.svc",
            "--token-file": "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "--ca-file": "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        }
        assert guard["ports"] == [
            {"name": "guard-probe", "containerPort": 8086, "protocol": "TCP"}
        ]
        assert guard["startupProbe"] == {
            "httpGet": {"path": "/started", "port": "guard-probe"},
            "periodSeconds": 5,
            "failureThreshold": 720,
        }
        guard_startup_seconds = (
            guard["startupProbe"]["periodSeconds"]
            * guard["startupProbe"]["failureThreshold"]
        )
        namespace_job = temporal_jobs(documents)[f"{RELEASE}-temporal-namespace-1"]
        assert namespace_job["spec"]["activeDeadlineSeconds"] >= guard_startup_seconds
        assert namespace_job["spec"]["activeDeadlineSeconds"] == guard_startup_seconds

        longer_docs = render(
            Path(chart_dir), {"temporal.schema.activeDeadlineSeconds": 4200}
        )
        assert (
            temporal_jobs(longer_docs)[f"{RELEASE}-temporal-namespace-1"]["spec"][
                "activeDeadlineSeconds"
            ]
            == 4200
        )
        assert guard["readinessProbe"] == {
            "httpGet": {"path": "/ready", "port": "guard-probe"},
            "periodSeconds": 5,
        }
        assert guard["livenessProbe"] == {
            "httpGet": {"path": "/alive", "port": "guard-probe"},
            "periodSeconds": 15,
        }

        guard_mounts = {m["name"]: m for m in guard["volumeMounts"]}
        assert guard_mounts["token-keys"]["mountPath"] == "/run/temporal-token-keys"
        assert not guard_mounts["token-keys"].get("readOnly", False)
        assert (
            guard_mounts["kube-api-access"]["mountPath"]
            == "/var/run/secrets/kubernetes.io/serviceaccount"
        )
        assert guard_mounts["kube-api-access"]["readOnly"] is True
        assert guard_mounts["guard-tmp"]["mountPath"] == "/tmp"
        assert "scratch" not in guard_mounts

        (server,) = pod["containers"]
        server_mounts = {m["name"]: m for m in server["volumeMounts"]}
        assert server_mounts["token-keys"] == {
            "name": "token-keys",
            "mountPath": "/run/temporal-token-keys",
            "readOnly": True,
        }
        assert "kube-api-access" not in server_mounts
        assert "guard-tmp" not in server_mounts

        volumes = {v["name"]: v for v in pod["volumes"]}
        assert volumes["token-keys"] == {
            "name": "token-keys",
            "emptyDir": {"sizeLimit": "1Mi"},
        }
        assert volumes["guard-tmp"] == {
            "name": "guard-tmp",
            "emptyDir": {"sizeLimit": "16Mi"},
        }
        projected = volumes["kube-api-access"]["projected"]["sources"]
        assert projected == [
            {"serviceAccountToken": {"expirationSeconds": 3600, "path": "token"}},
            {
                "configMap": {
                    "name": "kube-root-ca.crt",
                    "items": [{"key": "ca.crt", "path": "ca.crt"}],
                }
            },
        ]


def test_token_guard_rbac_is_least_privilege(chart_dir: str) -> None:
    documents = render(Path(chart_dir))
    role = resource(documents, "Role", GUARD_ACCOUNT)
    assert role["metadata"]["namespace"] == NAMESPACE
    assert role["rules"] == [
        {
            "apiGroups": [""],
            "resources": ["serviceaccounts/token"],
            "resourceNames": [GUARD_ACCOUNT],
            "verbs": ["create"],
        }
    ]
    binding = resource(documents, "RoleBinding", GUARD_ACCOUNT)
    assert binding["metadata"]["namespace"] == NAMESPACE
    assert binding["roleRef"] == {
        "apiGroup": "rbac.authorization.k8s.io",
        "kind": "Role",
        "name": GUARD_ACCOUNT,
    }
    assert binding["subjects"] == [
        {"kind": "ServiceAccount", "name": GUARD_ACCOUNT, "namespace": NAMESPACE}
    ]


def test_token_guard_network_policy_survives_disabled_callers(chart_dir: str) -> None:
    documents = render(
        Path(chart_dir),
        {
            "workers.enabled": False,
            "temporal.server.config.namespaces.create": False,
        },
        json_settings={
            "networkPolicy.kubeApiServer.cidrs": ["10.96.0.1/32", "2001:db8::1/128"]
        },
    )
    netpol = resource(documents, "NetworkPolicy", workload("temporal-guard-netpol"))
    assert netpol["spec"]["ingress"] == []
    assert netpol["spec"]["egress"] == [
        {
            "to": [
                {"ipBlock": {"cidr": "10.96.0.1/32"}},
                {"ipBlock": {"cidr": "2001:db8::1/128"}},
            ],
            "ports": [{"protocol": "TCP", "port": 6443}],
        }
    ]

    custom_port_docs = render(
        Path(chart_dir),
        {"networkPolicy.kubeApiServer.port": 443},
    )
    custom_netpol = resource(
        custom_port_docs, "NetworkPolicy", workload("temporal-guard-netpol")
    )
    assert custom_netpol["spec"]["egress"][0]["ports"] == [
        {"protocol": "TCP", "port": 443}
    ]


def test_token_guard_requires_kube_api_server_cidrs_and_refuses_port_8086(
    chart_dir: str,
) -> None:
    chart = Path(chart_dir)
    error = render_error(chart, without_kube_api_server=True)
    assert "networkPolicy.kubeApiServer.cidrs" in error
    assert "kubectl get endpointslice" in error

    port_error = render_error(chart, {"temporal.server.frontend.service.port": 8086})
    assert "8086" in port_error

    for bad_cidr in (
        "10.96.0.1",
        "not-a-cidr",
        "10.96.0.1/33",
        "0.0.0.0/0",
        "::/0",
        "999.999.999.999/32",
        "256.0.0.1/32",
        ":::/128",
        "1234/128",
        "10.96.0.1/32\nextra",
    ):
        bad = render_error(
            chart, json_settings={"networkPolicy.kubeApiServer.cidrs": [bad_cidr]}
        )
        assert SCHEMA_ERROR in bad, bad_cidr


def test_token_guard_is_absent_in_kind_profile_without_api_cidrs(
    chart_dir: str,
) -> None:
    documents = render(
        Path(chart_dir),
        {"temporal.enabled": False, "temporalDev.enabled": True},
        without_kube_api_server=True,
    )
    names = {(d["kind"], d["metadata"]["name"]) for d in documents}
    assert ("ServiceAccount", GUARD_ACCOUNT) not in names
    assert ("Role", GUARD_ACCOUNT) not in names
    assert ("RoleBinding", GUARD_ACCOUNT) not in names
    assert ("NetworkPolicy", workload("temporal-guard-netpol")) not in names


def test_unified_api_public_origin_and_absent_allowed_origins(chart_dir: str) -> None:
    chart = Path(chart_dir)
    expected_host = (
        f"{NAMESPACE}-platform-{hashlib.sha256(RELEASE.encode()).hexdigest()[:4]}"
    )

    default_docs = render(chart, {"caddyTailscale.tailnet": "corp.ts.net"})
    default_api = resource(default_docs, "Deployment", workload("unified-api"))["spec"][
        "template"
    ]["spec"]["containers"][0]
    default_env = environment(default_api)
    assert default_env["PUBLIC_ORIGIN"] == f"https://{expected_host}.corp.ts.net"
    assert "ALLOWED_ORIGINS" not in default_env

    kind_docs = render(chart, values_files=(chart / "values-kind.yaml",))
    kind_api = resource(kind_docs, "Deployment", workload("unified-api"))["spec"][
        "template"
    ]["spec"]["containers"][0]
    kind_env = environment(kind_api)
    assert kind_env["PUBLIC_ORIGIN"] == f"https://{expected_host}.kind.test.ts.net"
    assert "ALLOWED_ORIGINS" not in kind_env

    disabled_no_tailnet = render(
        chart,
        {"caddyTailscale.enabled": False, "caddyTailscale.tailnet": ""},
    )
    disabled_api = resource(disabled_no_tailnet, "Deployment", workload("unified-api"))[
        "spec"
    ]["template"]["spec"]["containers"][0]
    disabled_env = environment(disabled_api)
    assert "PUBLIC_ORIGIN" not in disabled_env
    assert "ALLOWED_ORIGINS" not in disabled_env

    error = render_error(
        chart,
        {"caddyTailscale.enabled": True, "caddyTailscale.tailnet": ""},
    )
    assert "caddyTailscale.tailnet is required" in error


@pytest.mark.parametrize("field", ["user", "name"])
@pytest.mark.parametrize("value", ["restore_check", "restore_check_live"])
def test_substrate_reserves_scratch_names(
    chart_dir: str, field: str, value: str
) -> None:
    error = render_error(chart_path(chart_dir, SUBSTRATE), {f"database.{field}": value})
    assert f"database/{field}" in error


def test_lifecycle_excludes_future_snapshot_keys(chart_dir: str) -> None:
    pod = bucket_init_job(render(Path(chart_dir)))
    config = environment(pod["containers"][0])["DB_BACKUP_LIFECYCLE"]
    (rule,) = json.loads(config)["Rules"]
    assert not "snapshots/new".startswith(rule["Filter"]["Prefix"])
    assert rule["Filter"]["Prefix"] == "migration-backups/"


def test_expiry_cleared_and_verified_before_writer_provisioning(chart_dir: str) -> None:
    steps = bucket_init_job(render(Path(chart_dir)))["initContainers"]
    args = [step["args"] for step in steps]
    clear = args.index(
        ["bucket", "lifecycle", "rule", "remove", "--all", "rfs/platform-db-backups"]
    )
    verify = next(
        i
        for i, step in enumerate(steps)
        if "get-bucket-lifecycle-configuration" in step["args"][0]
    )
    provision = next(i for i, step in enumerate(steps) if step["name"] == "rc-user-add")
    assert clear < verify < provision


def test_legacy_objects_do_not_block_prefix_expiry(chart_dir: str) -> None:
    pod = bucket_init_job(render(Path(chart_dir)))
    assert "list-objects" not in json.dumps(pod)

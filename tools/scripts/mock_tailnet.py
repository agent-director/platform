"""A disposable tailnet for local kind clusters.

It runs a Headscale control server and one client pod that holds a node per test user, so tests
reach the platform's own ingress with real tailnet identities. Its keys are valid only for this
Headscale. The manifests are in tests/integration/tailnet.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import selectors
import shlex
import signal
import subprocess
import sys
import time
from collections.abc import Generator, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NoReturn, Protocol

import httpx
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from cryptography.x509.verification import PolicyBuilder, Store, VerificationError

ROOT = Path(__file__).resolve().parents[2]
MANIFESTS = ROOT / "tests/integration/tailnet"

NAMESPACE = "mock-tailnet"
SERVER = "headscale"
CLIENT = "tailnet-client"
CLIENT_KEYS = "tailnet-client-keys"
CA_CONFIG = "mock-tailnet-ca"
INGRESS_APP = "caddy-tailscale"
INGRESS_TAG = "tag:agent-director"
# Network policies in the platform's namespace: the one in peer-policy.yaml, and the one with which
# a test lets the client pod reach the API directly.
PEER_POLICY = "mock-tailnet-peer"
BYPASS_POLICY = "mock-tailnet-bypass"
# Stands for the image under test in client.yaml.
PLACEHOLDER_IMAGE = "ghcr.io/agent-director/caddy-tailscale:local"

ANNOTATIONS = "agent-director.dev"
TARGET_NAMESPACE = f"{ANNOTATIONS}/platform-namespace"
TARGET_RELEASE = f"{ANNOTATIONS}/platform-release"
ISSUED_KEYS = f"{ANNOTATIONS}/issued-keys"
INGRESS_CHECKSUM = f"{ANNOTATIONS}/ingress-checksum"
POD_CHECKSUM = "checksum/config"

COMMAND_TIMEOUT = 30.0
ROLLOUT_TIMEOUT = 300.0
# Longer than the 30 s a pod may take to stop.
POD_DELETE_TIMEOUT = 90.0
NAMESPACE_DELETE_TIMEOUT = 180.0
FORWARD_TIMEOUT = 30.0
# Together under the 180 s that the integration tests give a command.
PROBE_TIMEOUT = 120.0
DIAGNOSE_TIMEOUT = 30.0
# Nodes need about 20 s to come back online after a restart of Headscale.
RECONNECT_TIME = timedelta(seconds=60)
PROBE_PATH = "/api/workflows/probe/state"
# What a browser sends: the firewall inspects the agent, and the API wants the other on changes.
CLIENT_HEADERS = {
    "User-Agent": "Mozilla/5.0",
    "X-Requested-With": "XMLHttpRequest",
}

# Headscale accepts a key for 30 days. A replacement restarts its readers, so keys are kept.
KEY_LIFETIME = "720h"
KEY_REUSE = timedelta(days=20)
CERTIFICATE_LIFETIME = timedelta(days=30)
CERTIFICATE_MARGIN = timedelta(days=7)

LOCAL_SERVER = re.compile(r"https://127\.0\.0\.1:[0-9]+")
LABEL = r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
SERVICE_ADDRESS = re.compile(rf"{LABEL}\.{LABEL}\.svc\.cluster\.local:[0-9]{{1,5}}")
AUTH_KEY = re.compile(r"""(?:hskey|tskey)-[^\s"']+""")


class MockTailnetError(ValueError):
    """An operational failure that is reported on one line and exits 1."""


@dataclass(frozen=True)
class Identity:
    """A client node: requests to ``port`` of the client pod arrive as this user or tag."""

    name: str
    port: int
    tag: str | None = None

    @property
    def login(self) -> str:
        return f"{self.name}@kind.test"

    @property
    def key(self) -> str:
        """The variable that holds the node's auth key in the client pod."""
        return f"KEY_{self.name.upper()}"


IDENTITIES: dict[str, Identity] = {
    identity.name: identity
    for identity in (
        Identity("admin", 9001),
        Identity("member", 9002),
        Identity("outsider", 9003),
        Identity("tagged", 9004, tag="tag:ci-client"),
    )
}
# Requests to these ports of the client pod go straight to the API and to Headscale,
# without an identity.
API_PORT = 9005
HEADSCALE_PORT = 9006


@dataclass(frozen=True)
class Target:
    """The platform release whose ingress joins the mock tailnet."""

    namespace: str
    release: str


def redact(text: str) -> str:
    return AUTH_KEY.sub("<redacted>", text)


class Runner(Protocol):
    def __call__(
        self, argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> subprocess.CompletedProcess[str]: ...


def run_tool(
    argv: Sequence[str], *, stdin: str | None, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        input=stdin or "",
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


@dataclass(frozen=True)
class Cluster:
    """A cluster that ``connect`` accepted."""

    context: str
    runner: Runner = run_tool

    def argv(self, *arguments: str) -> list[str]:
        return ["kubectl", "--context", self.context, *arguments]

    def run(
        self,
        *arguments: str,
        stdin: str | None = None,
        timeout: float = COMMAND_TIMEOUT,
        secret: bool = False,
    ) -> str:
        """Run kubectl and return its stdout.

        Neither stdin nor stdout is ever part of an error; ``secret`` hides stderr as well.
        """
        command = f"kubectl {shlex.join(arguments)}"
        try:
            result = self.runner(self.argv(*arguments), stdin=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise MockTailnetError(f"{command} timed out") from None
        if result.returncode != 0:
            detail = "output hidden" if secret else redact(result.stderr)
            raise MockTailnetError(f"{command} failed: {detail}") from None
        return result.stdout

    def get(
        self, *arguments: str, timeout: float = COMMAND_TIMEOUT, secret: bool = False
    ) -> dict[str, Any] | None:
        options = ("--ignore-not-found", "-o", "json")
        text = self.run("get", *arguments, *options, timeout=timeout, secret=secret)
        return parse_json(text, f"kubectl get {arguments[0]}") if text.strip() else None

    def find(self, kind: str, namespace: str, selector: str) -> list[dict[str, Any]]:
        found = self.get(kind, "--namespace", namespace, "--selector", selector)
        return (found or {}).get("items") or []

    def apply(self, *resources: dict[str, Any], secret: bool = False) -> None:
        document = {"apiVersion": "v1", "kind": "List", "items": list(resources)}
        # A client-side apply would copy the keys of a Secret into its annotations.
        self.run(
            "apply",
            "--server-side",
            "--force-conflicts",
            "-f",
            "-",
            stdin=json.dumps(document),
            secret=secret,
        )

    def restart(self, name: str, namespace: str) -> None:
        self.run("rollout", "restart", f"deployment/{name}", "--namespace", namespace)

    def wait_rollout(self, name: str, namespace: str) -> None:
        self.run(
            "rollout",
            "status",
            f"deployment/{name}",
            "--namespace",
            namespace,
            "--timeout",
            f"{ROLLOUT_TIMEOUT:.0f}s",
            timeout=ROLLOUT_TIMEOUT + COMMAND_TIMEOUT,
        )

    def delete(
        self,
        kind: str,
        name: str,
        namespace: str | None = None,
        timeout: float = COMMAND_TIMEOUT,
        *,
        foreground: bool = False,
    ) -> None:
        """Delete an object if it exists, and wait up to ``timeout`` until it is gone.

        With ``foreground`` it is gone only after everything it owns, such as its pods.
        """
        scope = ["--namespace", namespace] if namespace else []
        cascade = ["--cascade=foreground"] if foreground else []
        limit = ["--timeout", f"{timeout:.0f}s"]
        self.run(
            "delete",
            kind,
            name,
            *scope,
            "--ignore-not-found",
            *cascade,
            *limit,
            timeout=timeout + COMMAND_TIMEOUT,
        )


def parse_json(text: str, source: str) -> Any:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # The original error carries the whole text, which can contain a key.
        raise MockTailnetError(f"{source} did not return JSON") from None


def connect(context: str, runner: Runner = run_tool) -> Cluster:
    """Accept only a kind context whose API server listens on this machine."""
    if not context.startswith("kind-"):
        raise MockTailnetError(
            f"The mock tailnet needs a kind- context, not {context!r}"
        )
    cluster = Cluster(context, runner)
    server = cluster.run(
        "config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}"
    )
    if not LOCAL_SERVER.fullmatch(server):
        raise MockTailnetError(
            f"The API server must be https://127.0.0.1:<port>, not {server!r}"
        )
    return cluster


# Manifests


def ingress_values() -> dict[str, Any]:
    """The ingress settings that the platform chart gets in mock mode."""
    return yaml.safe_load((MANIFESTS / "values.yaml").read_text())["caddyTailscale"]


def load_manifests(name: str) -> dict[str, dict[str, Any]]:
    documents = yaml.safe_load_all((MANIFESTS / name).read_text())
    return {document["kind"]: document for document in documents}


def config_map(name: str, data: Mapping[str, str]) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": NAMESPACE},
        "data": dict(data),
    }


def secret(
    namespace: str,
    name: str,
    data: Mapping[str, str],
    *,
    kind: str = "Opaque",
    annotations: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "annotations": dict(annotations or {}),
        },
        "type": kind,
        "data": {
            key: base64.b64encode(value.encode()).decode()
            for key, value in data.items()
        },
    }


def secret_data(resource: Mapping[str, Any] | None) -> dict[str, str]:
    encoded: dict[str, str] = (resource or {}).get("data") or {}
    return {key: base64.b64decode(value).decode() for key, value in encoded.items()}


def checksum(*parts: Mapping[str, str]) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def set_pod_checksum(deployment: dict[str, Any], *parts: Mapping[str, str]) -> None:
    """Make the pod restart when its inputs change; its program reads them only at start."""
    metadata = deployment["spec"]["template"]["metadata"]
    metadata["annotations"] = {POD_CHECKSUM: checksum(*parts)}


def headscale_manifests(target: Target) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The namespace with its record of the target, and everything else."""
    manifests = load_manifests("headscale.yaml")
    namespace = manifests.pop("Namespace")
    namespace["metadata"]["annotations"] = {
        TARGET_NAMESPACE: target.namespace,
        TARGET_RELEASE: target.release,
    }
    settings = {
        name: (MANIFESTS / name).read_text()
        for name in ("config.yaml", "policy.hujson")
    }
    set_pod_checksum(manifests["Deployment"], settings)
    peer = load_manifests("peer-policy.yaml")["NetworkPolicy"]
    peer["metadata"]["namespace"] = target.namespace
    labels = peer["spec"]["podSelector"]["matchLabels"]
    labels["app.kubernetes.io/instance"] = target.release
    return namespace, [
        config_map("headscale-config", settings),
        *manifests.values(),
        peer,
    ]


def images() -> list[str]:
    """Every image the mock runs, except the platform's own."""

    def references(value: object) -> Iterator[str]:
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "image" and isinstance(child, str):
                    yield child
                else:
                    yield from references(child)
        elif isinstance(value, list):
            for child in value:
                yield from references(child)

    found = {
        image
        for path in sorted(MANIFESTS.glob("*.yaml"))
        for document in yaml.safe_load_all(path.read_text())
        for image in references(document)
    }
    listed = sorted(found - {PLACEHOLDER_IMAGE})
    if not listed:
        raise MockTailnetError(f"No image found in {MANIFESTS}")
    return listed


def tailscale_settings(caddyfile: str) -> Iterator[str]:
    """The words inside every ``tailscale`` block, without quotes and comments."""
    depth = 0
    previous = ""
    pattern = r'#.*|"((?:\\.|[^"\\])*)"|`([^`]*)`|(\S+)'
    for match in re.finditer(pattern, caddyfile):
        word = match[3]
        if word == "\\":  # A continued line.
            continue
        if depth:
            depth += (word == "{") - (word == "}")
            yield match[match.lastindex or 0]
        elif previous == "tailscale" and word == "{":
            depth = 1
        previous = word


def check_render(documents: Iterable[Any]) -> str:
    """Return the image of the rendered ingress, after checking that it can only join the mock.

    The render contains the caller's own Helm values, so this judges what takes effect, however it
    was set. Errors never quote the Caddyfile, which could contain a real key.
    """
    resources = [document for document in documents if isinstance(document, dict)]
    deployments = [
        resource
        for resource in resources
        if resource.get("kind") == "Deployment"
        and (resource["metadata"].get("labels") or {}).get("app") == INGRESS_APP
    ]
    if len(deployments) != 1:
        raise MockTailnetError(
            f"The platform chart must render one ingress, not {len(deployments)}"
        )
    values = ingress_values()
    pod = deployments[0]["spec"]["template"]["spec"]
    if len(pod["containers"]) != 1:
        raise MockTailnetError(
            f"The rendered ingress must have one container, not {len(pod['containers'])}"
        )
    (container,) = pod["containers"]

    # Counts mentions like the chart's templates/validation.yaml, after joining continued lines: a
    # quoted name or a one-line block is a mention, but not the exact line.
    text = re.sub(
        r"(?m)^[ \t]*#.*$",
        "",
        "\n".join(
            (resource.get("data") or {}).get("Caddyfile", "")
            for resource in resources
            if resource.get("kind") == "ConfigMap"
        ),
    )
    caddyfile = re.sub(r"\\\r?\n", " ", text)
    # Caddy replaces both before it reads the words, so they can split or hide a directive's name.
    for replaced in ("{$", "{args"):
        if replaced in caddyfile:
            raise MockTailnetError(
                f"The rendered ingress uses {replaced}…}} in its Caddyfile; what Caddy puts there "
                "cannot be checked"
            )
    mentions = len(re.findall("control_url", caddyfile))
    exact = re.findall(
        rf"(?m)^[ \t]*control_url[ \t]+{re.escape(values['controlUrl'])}"
        r"(?:[ \t]+#.*)?[ \t\r]*$",
        caddyfile,
    )
    if not mentions or mentions != len(exact):
        raise MockTailnetError(
            f"The rendered ingress must use only `control_url {values['controlUrl']}`: "
            f"{len(exact)} of {mentions} mentions of control_url are that line"
        )
    if "auth_key" in caddyfile:
        raise MockTailnetError(
            "The rendered ingress has an auth_key directive; the mock gives it its key"
        )

    # Not the joined lines: a comment ends with its line, also after a backslash.
    if "import" in tailscale_settings(text):
        raise MockTailnetError(
            "The rendered ingress has an import in its tailscale block; the settings it adds "
            "cannot be checked"
        )

    # The plugin also reads TS_AUTHKEY_<HOST>, which wins over TS_AUTHKEY.
    keys = [
        variable
        for variable in container.get("env") or []
        if variable["name"].startswith("TS_AUTH")
    ]
    reference = {"name": values["secretName"], "key": "TS_AUTHKEY"}
    if keys != [{"name": "TS_AUTHKEY", "valueFrom": {"secretKeyRef": reference}}]:
        raise MockTailnetError(
            f"The rendered ingress must take its key only from Secret {values['secretName']}"
        )
    mounts = {
        mount["name"]
        for mount in container.get("volumeMounts") or []
        if mount["mountPath"] == "/etc/caddy/tls"
    }
    certificates = [
        (volume.get("secret") or {}).get("secretName")
        for volume in pod.get("volumes") or []
        if volume["name"] in mounts
    ]
    if certificates != [values["tls"]["secretName"]]:
        raise MockTailnetError(
            "The rendered ingress must take its certificate from Secret "
            f"{values['tls']['secretName']}"
        )
    return container["image"]


# Headscale


def headscale(cluster: Cluster, *arguments: str, secret: bool = False) -> Any:
    text = cluster.run(
        "exec",
        "--namespace",
        NAMESPACE,
        f"deployment/{SERVER}",
        "--",
        "headscale",
        *arguments,
        "--output",
        "json",
        secret=secret,
    )
    return parse_json(text, f"headscale {arguments[0]} {arguments[1]}")


def headscale_list(cluster: Cluster, kind: str) -> list[dict[str, Any]]:
    # Headscale prints null for an empty list and omits fields that are false.
    return headscale(cluster, kind, "list") or []


def list_nodes(cluster: Cluster, name: str) -> list[dict[str, Any]]:
    """The nodes that registered under ``name``, whatever DNS name they got."""
    return [
        node
        for node in headscale_list(cluster, "nodes")
        if node["name"].startswith(name)
    ]


def node_online(cluster: Cluster, name: str) -> bool:
    return any(node.get("online", False) for node in list_nodes(cluster, name))


def delete_node(cluster: Cluster, node_id: int) -> None:
    headscale(cluster, "nodes", "delete", "--identifier", str(node_id), "--force")


def delete_offline_nodes(cluster: Cluster, nodes: Sequence[Mapping[str, Any]]) -> bool:
    """Remove entries of dead nodes, which would keep their DNS name from a successor.

    Return whether the ingress is online.
    """
    ingress = ingress_values()["hostname"]
    ingress_online = False
    for node in nodes:
        if node.get("online", False):
            ingress_online |= node["name"].startswith(ingress)
        elif node["name"].startswith((ingress, *IDENTITIES)):
            delete_node(cluster, node["id"])
    return ingress_online


def ensure_users(cluster: Cluster) -> dict[str, int]:
    """Create the missing users and return the id of each."""
    ids = {user["name"]: user["id"] for user in headscale_list(cluster, "users")}
    for identity in IDENTITIES.values():
        if identity.tag is None and identity.name not in ids:
            created = headscale(
                cluster, "users", "create", identity.name, "--email", identity.login
            )
            ids[identity.name] = created["id"]
    return ids


def mint_key(cluster: Cluster, owner: Sequence[str]) -> tuple[int, str]:
    minted = headscale(
        cluster,
        "preauthkeys",
        "create",
        # A pod that lost its state registers again with the same key. Not ephemeral: Headscale
        # deletes such a node when it is offline for a while, and a running one never returns.
        "--reusable",
        "--expiration",
        KEY_LIFETIME,
        *owner,
        secret=True,
    )
    match minted:
        case {"id": int(key_id), "key": str(key)} if key:
            return key_id, key
    raise MockTailnetError("headscale preauthkeys create returned no key")


def ensure_keys(
    cluster: Cluster,
    namespace: str,
    name: str,
    owners: Mapping[str, Sequence[str]],
    now: datetime,
) -> dict[str, str]:
    """Return the keys of a Secret after replacing the ones that are old or unknown.

    ``owners`` maps each key of the Secret to the option that names who owns the auth key.
    """
    stored = cluster.get("secret", name, "--namespace", namespace, secret=True)
    data = secret_data(stored)
    annotations = (stored or {}).get("metadata", {}).get("annotations") or {}
    issued: Any = None
    with suppress(ValueError):
        issued = json.loads(annotations.get(ISSUED_KEYS, "{}"))
    # A listed key ends in ***. Ids start again at 1 in a new Headscale, so the id is not enough.
    known = {
        key["id"]: key["key"].removesuffix("***")
        for key in headscale_list(cluster, "preauthkeys")
    }

    def usable(field: str) -> bool:
        try:
            prefix = known[issued[field]["id"]]
            age = now - datetime.fromisoformat(issued[field]["created"])
            return bool(prefix) and data[field].startswith(prefix) and age < KEY_REUSE
        except (KeyError, TypeError, ValueError):
            # No record, or a damaged one: a new key is always safe.
            return False

    keys: dict[str, str] = {}
    records: dict[str, Any] = {}
    for field, owner in owners.items():
        if usable(field):
            keys[field], records[field] = data[field], issued[field]
        else:
            key_id, keys[field] = mint_key(cluster, owner)
            records[field] = {"id": key_id, "created": now.isoformat()}
    if keys != data:
        record = {ISSUED_KEYS: json.dumps(records)}
        cluster.apply(secret(namespace, name, keys, annotations=record), secret=True)
    return keys


# Certificate


@dataclass(frozen=True, repr=False)
class Certificate:
    """A certificate with its private key and the CA that signed it, all as PEM."""

    ca: str
    certificate: str
    key: str


def issue_certificate(host: str, now: datetime) -> Certificate:
    """Issue a certificate from a new CA, whose private key is discarded."""
    ca_key = ec.generate_private_key(ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Mock tailnet CA")])

    def builder(
        subject: x509.Name, public_key: ec.EllipticCurvePublicKey
    ) -> x509.CertificateBuilder:
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            # A node's clock may be slightly behind.
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + CERTIFICATE_LIFETIME)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
        )

    def key_usage(*, signs_certificates: bool) -> x509.KeyUsage:
        return x509.KeyUsage(
            digital_signature=not signs_certificates,
            key_cert_sign=signs_certificates,
            crl_sign=signs_certificates,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            encipher_only=False,
            decipher_only=False,
        )

    ca = (
        builder(ca_name, ca_key.public_key())
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(key_usage(signs_certificates=True), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    leaf = (
        builder(leaf_name, key.public_key())
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(key_usage(signs_certificates=False), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    return Certificate(
        ca.public_bytes(serialization.Encoding.PEM).decode(),
        leaf.public_bytes(serialization.Encoding.PEM).decode(),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode(),
    )


def certificate_is_usable(stored: Certificate, host: str, now: datetime) -> bool:
    """Whether the CA verifies the certificate for ``host`` until the margin before its end."""
    try:
        ca = x509.load_pem_x509_certificate(stored.ca.encode())
        leaf = x509.load_pem_x509_certificate(stored.certificate.encode())
        key = serialization.load_pem_private_key(stored.key.encode(), password=None)
        PolicyBuilder().store(Store([ca])).time(
            now + CERTIFICATE_MARGIN
        ).build_server_verifier(x509.DNSName(host)).verify(leaf, [])
    except (ValueError, VerificationError):
        return False
    return key.public_key() == leaf.public_key()


def ensure_certificate(
    cluster: Cluster, namespace: str, now: datetime
) -> dict[str, str]:
    """Return the data of the ingress TLS Secret, replaced together with its CA if necessary."""
    values = ingress_values()
    name = values["tls"]["secretName"]
    host = f"{values['hostname']}.{values['tailnet']}"
    data = secret_data(
        cluster.get("secret", name, "--namespace", namespace, secret=True)
    )
    ca = cluster.get("configmap", CA_CONFIG, "--namespace", NAMESPACE) or {}
    stored = Certificate(
        ca.get("data", {}).get("ca.crt", ""),
        data.get("tls.crt", ""),
        data.get("tls.key", ""),
    )
    if certificate_is_usable(stored, host, now):
        return data
    issued = issue_certificate(host, now)
    data = {"tls.crt": issued.certificate, "tls.key": issued.key}
    cluster.apply(
        config_map(CA_CONFIG, {"ca.crt": issued.ca}),
        secret(namespace, name, data, kind="kubernetes.io/tls"),
        secret=True,
    )
    return data


# Commands


def recorded_target(
    cluster: Cluster, timeout: float = COMMAND_TIMEOUT
) -> Target | None:
    """The release the installed mock belongs to; None when it is not installed."""
    namespace = cluster.get("namespace", NAMESPACE, timeout=timeout)
    if namespace is None:
        return None
    annotations = namespace["metadata"].get("annotations") or {}
    try:
        return Target(annotations[TARGET_NAMESPACE], annotations[TARGET_RELEASE])
    except KeyError:
        raise MockTailnetError(
            f"Namespace {NAMESPACE} was not created by this script"
        ) from None


def ingress_claims(cluster: Cluster, namespace: str, release: str | None) -> list[str]:
    """Volume claims with ingress state that Helm assigns to ``release``, or to none."""
    return [
        claim["metadata"]["name"]
        for claim in cluster.find(
            "persistentvolumeclaim", namespace, f"app={INGRESS_APP}"
        )
        if (claim["metadata"].get("annotations") or {}).get("meta.helm.sh/release-name")
        == release
    ]


def ingress_selector(release: str) -> str:
    return f"app={INGRESS_APP},app.kubernetes.io/instance={release}"


def ingress_deployments(cluster: Cluster, target: Target) -> list[str]:
    selector = ingress_selector(target.release)
    return [
        deployment["metadata"]["name"]
        for deployment in cluster.find("deployment", target.namespace, selector)
    ]


def check_target(cluster: Cluster, target: Target) -> bool:
    """Whether the mock is already installed for ``target``; an error when it must not be."""
    if target.namespace == NAMESPACE:
        raise MockTailnetError(f"The platform cannot run in namespace {NAMESPACE}")
    recorded = recorded_target(cluster)
    if recorded == target:
        return True
    if recorded is not None:
        raise MockTailnetError(
            f"The mock tailnet belongs to namespace {recorded.namespace}, "
            f"release {recorded.release}"
        )
    claims = [
        name
        for release in (target.release, None)
        for name in ingress_claims(cluster, target.namespace, release)
    ]
    if claims:
        raise MockTailnetError(
            f"PVC {', '.join(claims)} in namespace {target.namespace} holds the state of an "
            "ingress that did not join this mock. If you no longer need it, delete the "
            f"Deployment labelled {ingress_selector(target.release)}, if there is one, then "
            "the claim; Kubernetes keeps a claim that a pod still uses"
        )
    return False


def running_since(cluster: Cluster, namespace: str, selector: str) -> datetime | None:
    """When the newest container of these pods started.

    None unless every container runs and has passed its startup probe, and no pod is stopping.
    """
    pods = cluster.find("pod", namespace, selector)
    containers = [
        container
        for pod in pods
        for container in pod["status"].get("containerStatuses", [])
    ]
    if not containers or any("deletionTimestamp" in pod["metadata"] for pod in pods):
        return None
    if not all(
        item.get("started") and "running" in item["state"] for item in containers
    ):
        return None
    return max(
        datetime.fromisoformat(item["state"]["running"]["startedAt"])
        for item in containers
    )


def headscale_settled(cluster: Cluster, now: datetime) -> bool:
    """Whether Headscale has run long enough for every living node to be online again."""
    deployment = cluster.get("deployment", SERVER, "--namespace", NAMESPACE) or {}
    times = [
        datetime.fromisoformat(condition["lastTransitionTime"])
        for condition in deployment.get("status", {}).get("conditions", [])
        if condition["type"] == "Available" and condition["status"] == "True"
    ]
    # A crash can be too short to change the condition, so the container's start counts as well.
    started = running_since(cluster, NAMESPACE, f"app={SERVER}")
    if not times or started is None:
        return False
    return now - max(started, *times) >= RECONNECT_TIME


def restart_lost_client(
    cluster: Cluster, nodes: Sequence[Mapping[str, Any]], now: datetime
) -> None:
    """Restart the client pod if one of its nodes registered and is offline.

    A missing entry shows nothing, because a client node registers on its first use; only a
    person deletes the entry of a living one. An entry older than the running container can
    belong to an earlier pod.
    """
    online = {node["name"] for node in nodes if node.get("online", False)}
    registered = [
        node["created_at"]["seconds"]
        for node in nodes
        if node["name"] in IDENTITIES and node["name"] not in online
    ]
    if not registered:
        return
    started = running_since(cluster, NAMESPACE, f"app={CLIENT}")
    if (
        started is not None
        and now - started >= RECONNECT_TIME
        and max(registered) >= started.timestamp()
    ):
        cluster.restart(CLIENT, NAMESPACE)


def restart_ingress(
    cluster: Cluster, target: Target, *inputs: Mapping[str, str], lost: bool
) -> None:
    """Restart an ingress that is lost, or still runs with an earlier key or certificate.

    The checksum is recorded last, so a restart that failed is repeated by the next ``up``.
    """
    namespace = cluster.get("namespace", NAMESPACE) or {}
    current = checksum(*inputs)
    recorded = (namespace.get("metadata", {}).get("annotations") or {}).get(
        INGRESS_CHECKSUM
    )
    if recorded == current and not lost:
        return
    for name in ingress_deployments(cluster, target):
        cluster.restart(name, target.namespace)
    cluster.run(
        "annotate",
        "namespace",
        NAMESPACE,
        "--overwrite",
        f"{INGRESS_CHECKSUM}={current}",
    )


def up(cluster: Cluster, target: Target, now: datetime) -> None:
    """Install Headscale with its users, keys and the ingress certificate. Safe to repeat."""
    lost = False
    if check_target(cluster, target) and headscale_settled(cluster, now):
        # Every node is offline for a moment after a restart of Headscale, which the apply
        # below can cause, so dead nodes can only be told apart before it. A living node whose
        # entry is deleted does not register again. Otherwise a later ``up`` cleans up.
        nodes = list_nodes(cluster, "")
        # Before the deletion, so the next ``up`` repeats a restart that failed.
        restart_lost_client(cluster, nodes, now)
        ingress_online = delete_offline_nodes(cluster, nodes)
        # A running ingress without a node never joins again by itself. It is then not Ready, but
        # its startup probe has passed, unlike that of one that is still joining.
        selector = ingress_selector(target.release)
        started = running_since(cluster, target.namespace, selector)
        lost = (
            not ingress_online
            and started is not None
            and now - started >= RECONNECT_TIME
        )
    namespace, resources = headscale_manifests(target)
    cluster.apply(namespace)
    try:
        cluster.apply(*resources)
    except MockTailnetError as error:
        if "clusterIP" not in str(error):
            raise
        raise MockTailnetError(
            "The cluster refused the fixed address of the Headscale Service. Its service range is "
            f"probably not kind's default 10.96.0.0/16. {error}"
        ) from None
    cluster.delete("networkpolicy", BYPASS_POLICY, target.namespace)
    cluster.wait_rollout(SERVER, NAMESPACE)

    users = ensure_users(cluster)
    ingress_key = ensure_keys(
        cluster,
        target.namespace,
        ingress_values()["secretName"],
        {"TS_AUTHKEY": ["--tags", INGRESS_TAG]},
        now,
    )
    ensure_keys(
        cluster,
        NAMESPACE,
        CLIENT_KEYS,
        {
            identity.key: ["--tags", identity.tag]
            if identity.tag
            else ["--user", str(users[identity.name])]
            for identity in IDENTITIES.values()
        },
        now,
    )
    certificate = ensure_certificate(cluster, target.namespace, now)
    restart_ingress(cluster, target, ingress_key, certificate, lost=lost)


def clients(cluster: Cluster, image: str, api_address: str) -> None:
    """Deploy the client pod with the platform's Caddy image."""
    # A short Service name does not resolve from this namespace, and the listener that must be
    # blocked by the API's policy would then fail for another reason.
    if not SERVICE_ADDRESS.fullmatch(api_address):
        raise MockTailnetError(
            "The API address must be <service>.<namespace>.svc.cluster.local:<port>, "
            f"not {api_address!r}"
        )
    keys = secret_data(
        cluster.get("secret", CLIENT_KEYS, "--namespace", NAMESPACE, secret=True)
    )
    ca = (cluster.get("configmap", CA_CONFIG, "--namespace", NAMESPACE) or {}).get(
        "data"
    )
    if not keys or not ca:
        raise MockTailnetError("The mock tailnet has no keys or no CA; run up first")
    config = {"Caddyfile": (MANIFESTS / "client.Caddyfile").read_text()}
    manifests = load_manifests("client.yaml")
    deployment = manifests["Deployment"]
    set_pod_checksum(deployment, config, ca, keys)
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    container["image"] = image
    container["imagePullPolicy"] = "IfNotPresent"
    (address,) = [entry for entry in container["env"] if entry["name"] == "API_ADDRESS"]
    address["value"] = api_address
    (ports,) = [
        rule["ports"]
        for rule in manifests["NetworkPolicy"]["spec"]["egress"]
        if "unified-api" in json.dumps(rule["to"])
    ]
    ports[0]["port"] = int(api_address.rpartition(":")[2])
    cluster.apply(config_map("tailnet-client-config", config), *manifests.values())
    cluster.wait_rollout(CLIENT, NAMESPACE)


def down(cluster: Cluster) -> None:
    """Remove the mock and the ingress that joined it. Safe to repeat.

    The namespace holds the record of the target, so it goes last: a run that stopped earlier
    can be repeated.
    """
    target = recorded_target(cluster)
    if target is None:
        print("The mock tailnet is not installed; nothing was removed.")
        return
    # Helm creates a missing Deployment again.
    for name in ingress_deployments(cluster, target):
        cluster.delete(
            "deployment", name, target.namespace, POD_DELETE_TIMEOUT, foreground=True
        )
    # Kubernetes keeps a claim until no pod uses it.
    for name in ingress_claims(cluster, target.namespace, target.release):
        cluster.delete("persistentvolumeclaim", name, target.namespace)
    for name in (PEER_POLICY, BYPASS_POLICY):
        cluster.delete("networkpolicy", name, target.namespace)
    values = ingress_values()
    for name in (values["secretName"], values["tls"]["secretName"]):
        cluster.delete("secret", name, target.namespace)
    unowned = ingress_claims(cluster, target.namespace, None)
    cluster.delete("namespace", NAMESPACE, timeout=NAMESPACE_DELETE_TIMEOUT)
    print(
        f"Removed the mock tailnet and the ingress of release {target.release} "
        f"in namespace {target.namespace}."
    )
    if unowned:
        print(
            f"Left PVC {', '.join(unowned)}, which belongs to no Helm release. Delete it "
            "yourself before you install the mock again."
        )


def forwarded_port(process: subprocess.Popen[bytes], timeout: float) -> int:
    """Read kubectl's output until it names the local port it chose."""
    assert process.stdout is not None
    output = b""
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while selector.select(max(0.0, deadline - time.monotonic())):
            chunk = os.read(process.stdout.fileno(), 4096)
            if not chunk:
                break
            output += chunk
            match = re.search(rb"Forwarding from 127\.0\.0\.1:([0-9]+) ->", output)
            if match:
                return int(match[1])
    detail = redact(output.decode(errors="replace"))
    raise MockTailnetError(f"kubectl port-forward did not start: {detail}")


@contextmanager
def port_forward(
    cluster: Cluster, port: int, timeout: float = FORWARD_TIMEOUT
) -> Generator[str]:
    """Forward a random local port to the client pod and yield its URL."""
    process = subprocess.Popen(
        cluster.argv(
            "port-forward",
            "--namespace",
            NAMESPACE,
            "--address",
            "127.0.0.1",
            f"deployment/{CLIENT}",
            f":{port}",
        ),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    with process:
        try:
            yield f"http://127.0.0.1:{forwarded_port(process, timeout)}"
        finally:
            process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()


def probe(cluster: Cluster, deadline: float) -> None:
    """Wait until the API answers the admin through the ingress, until ``deadline`` at most."""
    last = "no answer"
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            with port_forward(
                cluster, IDENTITIES["admin"].port, min(FORWARD_TIMEOUT, remaining)
            ) as url:
                while (remaining := deadline - time.monotonic()) > 0:
                    # A request hangs while the client's node is still registering.
                    response = httpx.get(
                        url + PROBE_PATH,
                        headers=CLIENT_HEADERS,
                        timeout=min(20.0, remaining),
                        trust_env=False,
                    )
                    if response.status_code == 200:
                        return
                    last = f"HTTP {response.status_code}"
                    time.sleep(1)
        except (httpx.TransportError, MockTailnetError) as error:
            # The forward ends with its pod, so each lost connection opens a new one.
            last = str(error) or type(error).__name__
            time.sleep(1)
    raise MockTailnetError(
        f"The ingress did not answer the admin within {PROBE_TIMEOUT:.0f} s; last: {last}"
    )


def diagnose(cluster: Cluster, namespace: str) -> None:
    """Print the state of the mock and the ingress; a part that fails does not stop the rest."""

    def logs(where: str, selected: str) -> list[str]:
        selector = ["--selector", selected]
        return ["logs", "--namespace", where, *selector, "--tail", "60", "--prefix"]

    def ingress_logs(timeout: float) -> list[str]:
        # An ingress outside the mock would show the nodes and the login URL of a real tailnet.
        target = recorded_target(cluster, timeout)
        if target is None or target.namespace != namespace:
            raise MockTailnetError("Not shown: the ingress did not join this mock")
        return logs(namespace, ingress_selector(target.release))

    nodes = ["exec", "--namespace", NAMESPACE, f"deployment/{SERVER}", "--"]
    deadline = time.monotonic() + DIAGNOSE_TIMEOUT
    for title, arguments in (
        ("Mock pods", ["get", "pods", "--namespace", NAMESPACE, "-o", "wide"]),
        ("Platform pods", ["get", "pods", "--namespace", namespace, "-o", "wide"]),
        ("Tailnet nodes", [*nodes, "headscale", "nodes", "list"]),
        ("Headscale log", logs(NAMESPACE, f"app={SERVER}")),
        ("Client log", logs(NAMESPACE, f"app={CLIENT}")),
        ("Ingress log", None),
    ):
        limit = max(1.0, min(10.0, deadline - time.monotonic()))
        try:
            text = cluster.run(*(arguments or ingress_logs(limit)), timeout=limit)
        except MockTailnetError as error:
            text = str(error)
        print(f"--- {title}\n{redact(text).rstrip()}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="mock_tailnet.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        command.add_argument("--context", required=True, help="kind- context")
        return command

    command = add("up", "Install Headscale, its users and keys, and the certificate.")
    command.add_argument("--namespace", required=True, help="namespace of the platform")
    command.add_argument("--release", required=True, help="release of the platform")
    command = add("clients", "Deploy the pod that holds every client node.")
    command.add_argument("--image", required=True, help="the platform's Caddy image")
    command.add_argument(
        "--api-address",
        required=True,
        help="<service>.<namespace>.svc.cluster.local:<port> of the unified API",
    )
    add("probe", "Wait until the API answers a request through the ingress.")
    command = add("diagnose", "Print pod states, nodes and logs without keys.")
    command.add_argument("--namespace", required=True, help="namespace of the platform")
    add("down", "Remove the mock tailnet and the ingress that joined it.")
    for name, text in (
        ("images", "Print the third-party images of the mock, one per line."),
        (
            "check-render",
            "Check that the ingress in a rendered platform chart (stdin) can only join the mock.",
        ),
    ):
        commands.add_parser(name, help=text, description=text)
    return parser


def run_command(args: argparse.Namespace, runner: Runner) -> None:
    if args.command == "images":
        print("\n".join(images()))
        return
    if args.command == "check-render":
        try:
            documents = list(yaml.safe_load_all(sys.stdin))
        except (yaml.YAMLError, ValueError):
            # The original error can quote the render, which contains Secrets.
            raise MockTailnetError("The rendered chart is not valid YAML") from None
        print(check_render(documents))
        return
    started = time.monotonic()
    cluster = connect(args.context, runner)
    match args.command:
        case "up":
            up(cluster, Target(args.namespace, args.release), datetime.now(UTC))
        case "clients":
            clients(cluster, args.image, args.api_address)
        case "diagnose":
            diagnose(cluster, args.namespace)
        case "down":
            down(cluster)
        case "probe":
            target = recorded_target(cluster)
            if target is None:
                raise MockTailnetError(
                    "The mock tailnet is not installed; run up first"
                )
            try:
                probe(cluster, started + PROBE_TIMEOUT)
            except MockTailnetError:
                diagnose(cluster, target.namespace)
                raise


def main(argv: Sequence[str] | None = None, *, runner: Runner = run_tool) -> int:
    args = build_parser().parse_args(argv)
    try:
        run_command(args, runner)
    except (MockTailnetError, OSError) as error:
        print(f"mock-tailnet: {' '.join(str(error).split())}", file=sys.stderr)
        return 1
    return 0


def stop(signum: int, _frame: object) -> NoReturn:
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    # By default SIGTERM would leave the port-forward of probe running, and Ctrl-C would print
    # a traceback.
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    raise SystemExit(main())

"""Unit tests for tools/scripts/mock_tailnet.py and the manifests of the mock tailnet.

Keys are nonfunctional and assembled only at run time, so no secret scanner sees one.
"""

import base64
import copy
import hashlib
import io
import ipaddress
import json
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any, Self

import httpx
import pytest
import yaml
from cryptography import x509
from cryptography.x509.verification import PolicyBuilder, Store

from scripts import mock_tailnet
from scripts.mock_tailnet import (
    API_PORT,
    BYPASS_POLICY,
    HEADSCALE_PORT,
    IDENTITIES,
    PEER_POLICY,
    MockTailnetError,
    Target,
)
from tests.integration.tailnet_client import WITHOUT_ACCESS
from tests.unit.test_chart_contracts import helm_template, render

ROOT = Path(__file__).absolute().parents[2]
MANIFESTS = ROOT / "tests/integration/tailnet"
SERVER = "https://127.0.0.1:6443"
NOW = datetime(2026, 12, 23, 12, tzinfo=UTC)
TARGET = Target("apps", "demo")
# Another port than the one in client.yaml.
API_ADDRESS = "demo-platform-unified-api.apps.svc.cluster.local:18000"
IMAGE = "ghcr.io/agent-director/caddy-tailscale:test"
KEY_PREFIX = "hsk" + "ey-auth-"

Resource = dict[str, Any]


def overlay() -> dict[str, Any]:
    return yaml.safe_load((MANIFESTS / "values.yaml").read_text())


INGRESS = overlay()["caddyTailscale"]
HOST = f"{INGRESS['hostname']}.{INGRESS['tailnet']}"
AUTH_SECRET = ("secret", TARGET.namespace, INGRESS["secretName"])
TLS_SECRET = ("secret", TARGET.namespace, INGRESS["tls"]["secretName"])
CLIENT_SECRET = ("secret", "mock-tailnet", "tailnet-client-keys")
CA = ("configmap", "mock-tailnet", "mock-tailnet-ca")
RECORD = ("namespace", "", "mock-tailnet")
USERS = [name for name, identity in IDENTITIES.items() if identity.tag is None]
# One for each client node and one for the ingress.
KEYS = len(IDENTITIES) + 1
HEADSCALE = ("deployment", "mock-tailnet", "headscale")
INGRESS_LABELS = "app=caddy-tailscale,app.kubernetes.io/instance=demo"
# How long nodes stayed offline after a restart of Headscale in a kind cluster.
RECONNECTED = timedelta(seconds=18)


def kubernetes_time(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def container_status(since: datetime, started: bool = True) -> Resource:
    running = {"startedAt": kubernetes_time(since)}
    return {"state": {"running": running}, "started": started}


def pod_with(containers: list[Resource]) -> Resource:
    return {"metadata": {}, "status": {"containerStatuses": containers}}


def synthetic_key(number: int) -> str:
    digest = hashlib.sha256(f"nonfunctional key {number}".encode()).hexdigest()
    return f"{KEY_PREFIX}{digest[:12]}-{digest}"


class FakeCluster:
    """Answers the kubectl calls of the script from memory, including Headscale's CLI."""

    def __init__(self, server: str = SERVER) -> None:
        self.server = server
        self.calls: list[tuple[list[str], str | None]] = []
        self.objects: dict[tuple[str, str, str], Resource] = {}
        self.users: list[Resource] = []
        self.auth_keys: list[Resource] = []
        self.nodes: list[Resource] = []
        self.minted: list[str] = []
        self.replies: dict[str, Callable[[], subprocess.CompletedProcess[str]]] = {}
        self.timeouts: list[float] = []
        self.now = NOW
        # When the Headscale Deployment became available, and when its container started.
        self.available_since: datetime | None = None
        self.running_since: datetime | None = None
        # When the ingress container started, and whether its startup probe has passed.
        self.ingress_since: datetime | None = None
        self.ingress_started = True
        self.ingress_stopping = False
        # When the container of the client pod started.
        self.client_since: datetime | None = None

    def restart_headscale(self) -> None:
        self.available_since = self.running_since = self.now

    def __call__(
        self, argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        assert timeout > 0
        self.timeouts.append(timeout)
        self.calls.append((list(argv), stdin))
        assert argv[:3] == ["kubectl", "--context", "kind-demo"]
        arguments = list(argv[3:])
        command = " ".join(arguments)
        for fragment, reply in self.replies.items():
            if fragment in command:
                return reply()
        return subprocess.CompletedProcess(argv, 0, self.answer(arguments, stdin), "")

    def commands(self) -> list[str]:
        return [" ".join(argv[3:]) for argv, _ in self.calls]

    def applied(self) -> list[Resource]:
        return [
            item
            for argv, stdin in self.calls
            if argv[3] == "apply"
            for item in json.loads(stdin or "")["items"]
        ]

    def answer(self, arguments: list[str], stdin: str | None) -> str:
        match arguments:
            case ["config", "view", *_]:
                return self.server
            case ["get", *rest]:
                return self.get(rest)
            case ["apply", *flags, "-f", "-"]:
                assert stdin is not None
                for item in json.loads(stdin)["items"]:
                    if "--server-side" not in flags:
                        annotations = item["metadata"].setdefault("annotations", {})
                        annotations["last-applied-configuration"] = json.dumps(item)
                    self.apply(item)
                return ""
            case ["annotate", "namespace", name, "--overwrite", pair]:
                key, _, value = pair.partition("=")
                self.annotations(("namespace", "", name))[key] = value
                return ""
            case ["exec", "--namespace", "mock-tailnet", "deployment/headscale", *rest]:
                assert rest[:2] == ["--", "headscale"]
                return self.headscale(rest[2:])
            case ["delete", kind, name, *rest]:
                assert "--ignore-not-found" in rest
                scope = rest[1] if rest[0] == "--namespace" else ""
                self.objects.pop((kind, scope, name), None)
                if (kind, name) == RECORD[::2]:
                    self.forget_mock()
                return ""
            case ["rollout" | "logs", *_]:
                return ""
        raise AssertionError(f"unexpected kubectl call: {arguments}")

    def forget_mock(self) -> None:
        """The namespace takes Headscale and its volume with it."""
        self.objects = {
            key: item for key, item in self.objects.items() if key[1] != RECORD[2]
        }
        for listed in (self.users, self.auth_keys, self.nodes):
            listed.clear()
        self.available_since = self.running_since = None

    def annotations(self, key: tuple[str, str, str]) -> dict[str, str]:
        return self.objects[key]["metadata"].setdefault("annotations", {})

    def apply(self, item: Resource) -> None:
        metadata = item["metadata"]
        key = (item["kind"].lower(), metadata.get("namespace", ""), metadata["name"])
        kept = self.objects.get(key, item)["metadata"].get("annotations")
        if kept is not None:
            # An apply keeps annotations that it did not set itself.
            metadata["annotations"] = {
                **kept,
                **metadata.get("annotations", {}),
            }
        previous = self.objects.get(key, {})
        self.objects[key] = item
        if key == HEADSCALE and previous.get("spec") != item["spec"]:
            self.restart_headscale()

    def get(self, arguments: list[str]) -> str:
        def option(name: str) -> str:
            return arguments[arguments.index(name) + 1] if name in arguments else ""

        if "wide" in arguments:
            return "NAME READY\n"
        assert "--ignore-not-found" in arguments and option("-o") == "json"
        kind, namespace = arguments[0], option("--namespace")
        if "--selector" not in arguments:
            key = (kind, namespace, arguments[1])
            found = self.objects.get(key)
            if found is not None and key == HEADSCALE:
                found = {**found, "status": self.headscale_status()}
            return "" if found is None else json.dumps(found)
        if kind == "pod":
            pods = {
                ("mock-tailnet", "app=headscale"): self.headscale_pod(),
                ("apps", INGRESS_LABELS): self.ingress_pod(),
                ("mock-tailnet", "app=tailnet-client"): self.client_pod(),
            }
            pod = pods[namespace, option("--selector")]
            return json.dumps({"kind": "List", "items": [pod] if pod else []})
        wanted = dict(pair.split("=") for pair in option("--selector").split(","))
        items = [
            item
            for key, item in self.objects.items()
            if key[:2] == (kind, namespace)
            and wanted.items() <= item["metadata"].get("labels", {}).items()
        ]
        return json.dumps({"kind": "List", "items": items}) if items else ""

    def headscale_status(self) -> Resource:
        available = {
            "type": "Available",
            "status": "True" if self.available_since else "False",
            "lastTransitionTime": kubernetes_time(self.available_since or NOW),
        }
        progressing = {
            "type": "Progressing",
            "status": "True",
            "lastTransitionTime": kubernetes_time(NOW - timedelta(days=9)),
        }
        return {"conditions": [progressing, available]}

    def headscale_pod(self) -> Resource:
        state = (
            {"running": {"startedAt": kubernetes_time(self.running_since)}}
            if self.running_since
            else {"waiting": {"reason": "CrashLoopBackOff"}}
        )
        started = self.running_since is not None
        container = {"state": state, "started": started}
        return {"metadata": {}, "status": {"containerStatuses": [container]}}

    def ingress_pod(self) -> Resource | None:
        if self.ingress_since is None:
            return None
        pod = pod_with([container_status(self.ingress_since, self.ingress_started)])
        if self.ingress_stopping:
            pod["metadata"]["deletionTimestamp"] = "now"
        return pod

    def client_pod(self) -> Resource | None:
        if self.client_since is None:
            return None
        return pod_with([container_status(self.client_since)])

    def reported_nodes(self) -> list[Resource]:
        """The node list; no node is online until it had time to reconnect."""
        created = {"created_at": {"seconds": int(NOW.timestamp())}}
        nodes = [{**created, **node} for node in self.nodes]
        if self.running_since and self.now - self.running_since >= RECONNECTED:
            return nodes
        return [
            {key: value for key, value in node.items() if key != "online"}
            for node in nodes
        ]

    def headscale(self, arguments: list[str]) -> str:
        match arguments:
            case ["nodes", "list"]:
                return "ID | Hostname\n"
            case ["users", "list", "--output", "json"]:
                return json.dumps(self.users or None)
            case ["users", "create", name, "--email", email, "--output", "json"]:
                assert name not in [user["name"] for user in self.users]
                self.users.append(
                    {"id": len(self.users) + 1, "name": name, "email": email}
                )
                return json.dumps(self.users[-1])
            case ["preauthkeys", "list", "--output", "json"]:
                return json.dumps(self.auth_keys or None)
            case ["preauthkeys", "create", *rest]:
                key = synthetic_key(len(self.minted))
                self.minted.append(key)
                number = max((item["id"] for item in self.auth_keys), default=0) + 1
                masked = key.rsplit("-", 1)[0] + "-***"
                self.auth_keys.append({"id": number, "key": masked, "arguments": rest})
                return json.dumps({"id": number, "key": key})
            case ["nodes", "list", "--output", "json"]:
                return json.dumps(self.reported_nodes() or None)
            case ["nodes", "delete", "--identifier", number, "--force", *_]:
                self.nodes = [node for node in self.nodes if node["id"] != int(number)]
                return "{}"
        raise AssertionError(f"unexpected headscale call: {arguments}")


@pytest.fixture
def fake() -> FakeCluster:
    return FakeCluster()


def run_up(fake: FakeCluster, target: Target = TARGET, now: datetime = NOW) -> None:
    fake.now = now
    mock_tailnet.up(mock_tailnet.connect("kind-demo", fake), target, now)


def run_clients(
    fake: FakeCluster, image: str = IMAGE, api_address: str = API_ADDRESS
) -> None:
    mock_tailnet.clients(mock_tailnet.connect("kind-demo", fake), image, api_address)


def ingress_deployment(release: str = TARGET.release) -> Resource:
    return {
        "kind": "Deployment",
        "metadata": {
            "name": f"{release}-platform-caddy-tailscale",
            "namespace": TARGET.namespace,
            "labels": {
                "app": "caddy-tailscale",
                "app.kubernetes.io/instance": release,
            },
        },
    }


def ingress_claim(release: str | None = TARGET.release) -> Resource:
    annotations = {} if release is None else {"meta.helm.sh/release-name": release}
    return {
        "kind": "PersistentVolumeClaim",
        "metadata": {
            "name": "demo-platform-tailscale-data",
            "namespace": TARGET.namespace,
            "labels": {"app": "caddy-tailscale"},
            "annotations": annotations,
        },
    }


def data(resource: Resource) -> dict[str, str]:
    return {
        key: base64.b64decode(value).decode() for key, value in resource["data"].items()
    }


def manifest(name: str, kind: str) -> Resource:
    documents = yaml.safe_load_all((MANIFESTS / name).read_text())
    (found,) = [document for document in documents if document["kind"] == kind]
    return found


def pod_annotations(resource: Resource) -> dict[str, str]:
    return resource["spec"]["template"]["metadata"].get("annotations", {})


# Which clusters the script accepts


@pytest.mark.parametrize(
    "arguments",
    [
        ["up", "--namespace", "apps", "--release", "demo"],
        ["clients", "--image", IMAGE, "--api-address", API_ADDRESS],
        ["probe"],
        ["diagnose", "--namespace", "apps"],
        ["down"],
    ],
)
@pytest.mark.parametrize("context", ["production", "my-kind-demo", ""])
def test_a_context_that_is_not_kind_is_refused_before_any_command(
    fake: FakeCluster,
    capsys: pytest.CaptureFixture[str],
    arguments: list[str],
    context: str,
) -> None:
    command, *options = arguments
    assert (
        mock_tailnet.main([command, "--context", context, *options], runner=fake) == 1
    )
    assert fake.calls == []
    assert "kind-" in capsys.readouterr().err


@pytest.mark.parametrize(
    "server",
    [
        "https://10.0.0.1:6443",
        "https://127.0.0.1.example.com:6443",
        "http://127.0.0.1:6443",
        "https://127.0.0.1",
        "https://127.0.0.1:6443/proxy",
        "",
    ],
)
def test_an_api_server_that_is_not_local_is_refused(server: str) -> None:
    fake = FakeCluster(server)
    with pytest.raises(MockTailnetError, match="127.0.0.1"):
        run_up(fake)
    assert len(fake.calls) == 1


# up


def test_up_records_its_target_before_it_creates_anything_else(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    first = fake.applied()[0]
    assert (first["kind"], first["metadata"]["name"]) == ("Namespace", "mock-tailnet")
    applies = [stdin for argv, stdin in fake.calls if argv[3] == "apply"]
    assert len(json.loads(applies[0] or "")["items"]) == 1
    assert mock_tailnet.recorded_target(
        mock_tailnet.connect("kind-demo", fake)
    ) == Target("apps", "demo")


@pytest.mark.parametrize("target", [Target("other", "demo"), Target("apps", "other")])
def test_up_refuses_another_target_than_the_recorded_one(
    fake: FakeCluster, target: Target
) -> None:
    run_up(fake)
    fake.calls.clear()
    with pytest.raises(MockTailnetError, match="apps.*demo"):
        run_up(fake, target)
    assert fake.applied() == []


def test_up_refuses_a_namespace_that_it_did_not_create(fake: FakeCluster) -> None:
    fake.objects[RECORD] = {"kind": "Namespace", "metadata": {"name": "mock-tailnet"}}
    with pytest.raises(MockTailnetError, match="was not created by"):
        run_up(fake)
    assert fake.applied() == []


def test_up_refuses_to_install_the_mock_into_its_own_namespace(
    fake: FakeCluster,
) -> None:
    with pytest.raises(MockTailnetError, match="mock-tailnet"):
        run_up(fake, Target("mock-tailnet", "demo"))
    assert fake.applied() == []


@pytest.mark.parametrize("owner", [TARGET.release, None])
def test_up_refuses_ingress_state_that_the_mock_does_not_own(
    fake: FakeCluster, owner: str | None
) -> None:
    fake.apply(ingress_claim(owner))
    with pytest.raises(
        MockTailnetError, match="demo-platform-tailscale-data"
    ) as caught:
        run_up(fake)
    # A claim that a pod uses is not removed, so the order matters.
    assert re.search(
        f"delete the Deployment labelled {INGRESS_LABELS}.*, then the claim",
        str(caught.value),
    )
    assert fake.applied() == []
    assert not any(" delete " in f" {command} " for command in fake.commands())


def test_up_accepts_ingress_state_of_its_own_and_of_another_release(
    fake: FakeCluster,
) -> None:
    fake.apply(ingress_claim("other"))
    run_up(fake)
    fake.apply(ingress_claim())
    run_up(fake)


def test_up_creates_each_user_once(fake: FakeCluster) -> None:
    run_up(fake)
    run_up(fake)
    assert [(user["name"], user["email"]) for user in fake.users] == [
        (name, f"{name}@kind.test") for name in USERS
    ]


def test_up_mints_one_reusable_ephemeral_key_per_node_for_its_owner(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    common = ["--reusable", "--ephemeral", "--expiration", "720h"]
    json_output = ["--output", "json"]
    assert [key["arguments"] for key in fake.auth_keys] == [
        [*common, "--tags", "tag:agent-director", *json_output],
        *(
            [*common, *owner, *json_output]
            for name, identity in IDENTITIES.items()
            for owner in [
                ["--tags", identity.tag]
                if identity.tag
                else ["--user", str(USERS.index(name) + 1)]
            ]
        ),
    ]
    assert data(fake.objects[AUTH_SECRET]) == {"TS_AUTHKEY": fake.minted[0]}
    assert data(fake.objects[CLIENT_SECRET]) == dict(
        zip(
            [identity.key for identity in IDENTITIES.values()],
            fake.minted[1:],
            strict=True,
        )
    )


def test_an_unchanged_second_up_changes_nothing(fake: FakeCluster) -> None:
    run_up(fake)
    before = copy.deepcopy(fake.objects)
    fake.calls.clear()
    run_up(fake, now=NOW + timedelta(days=1))
    assert fake.objects == before
    assert len(fake.minted) == KEYS
    assert not [
        command
        for command in fake.commands()
        if " create " in command or command.startswith(("rollout restart", "annotate"))
    ]


@pytest.mark.parametrize(
    ("age", "replaced"), [(timedelta(days=19), False), (timedelta(days=20), True)]
)
def test_up_replaces_keys_that_are_twenty_days_old(
    fake: FakeCluster, age: timedelta, replaced: bool
) -> None:
    run_up(fake)
    run_up(fake, now=NOW + age)
    assert len(fake.minted) == KEYS * (1 + replaced)
    assert (
        data(fake.objects[AUTH_SECRET])["TS_AUTHKEY"]
        == (fake.minted[KEYS if replaced else 0])
    )


def test_up_replaces_a_key_that_headscale_no_longer_lists(fake: FakeCluster) -> None:
    run_up(fake)
    del fake.auth_keys[0]
    run_up(fake)
    assert len(fake.minted) == KEYS + 1
    assert data(fake.objects[AUTH_SECRET])["TS_AUTHKEY"] == fake.minted[-1]


def test_up_replaces_a_key_of_an_earlier_headscale_with_the_same_id(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    for key in fake.auth_keys:
        key["key"] = f"{KEY_PREFIX}anotherprefix-***"
    run_up(fake)
    assert len(fake.minted) == 2 * KEYS


@pytest.mark.parametrize(
    "record",
    [
        "{not json",
        "[]",
        "null",
        '{"TS_AUTHKEY": 1}',
        '{"TS_AUTHKEY": {}}',
        '{"TS_AUTHKEY": {"id": [], "created": "2026-12-23T12:00:00+00:00"}}',
        '{"TS_AUTHKEY": {"id": 1, "created": "yesterday"}}',
        # A time without a zone cannot be compared.
        '{"TS_AUTHKEY": {"id": 1, "created": "2026-12-23T12:00:00"}}',
    ],
)
def test_up_replaces_a_key_whose_record_is_damaged(
    fake: FakeCluster, record: str
) -> None:
    run_up(fake)
    fake.annotations(AUTH_SECRET)[mock_tailnet.ISSUED_KEYS] = record
    run_up(fake)
    assert len(fake.minted) == KEYS + 1
    assert data(fake.objects[AUTH_SECRET])["TS_AUTHKEY"] == fake.minted[-1]
    run_up(fake)
    assert len(fake.minted) == KEYS + 1


def test_up_restarts_an_existing_ingress_only_for_a_new_key_or_certificate(
    fake: FakeCluster,
) -> None:
    restart = (
        "rollout restart deployment/demo-platform-caddy-tailscale --namespace apps"
    )
    run_up(fake)
    assert restart not in fake.commands()
    fake.apply(ingress_deployment())
    fake.apply(ingress_deployment("other"))
    run_up(fake)
    assert restart not in fake.commands()
    del fake.auth_keys[0]
    run_up(fake)
    assert fake.commands().count(restart) == 1
    del fake.objects[TLS_SECRET]
    run_up(fake)
    assert fake.commands().count(restart) == 2
    assert not [command for command in fake.commands() if "other-platform" in command]


INGRESS_NODE: Resource = {"id": 1, "name": "ingress", "online": True}
OLD_INGRESS_NODE: Resource = {"id": 2, "name": "ingress"}


@pytest.mark.parametrize(
    ("nodes", "headscale", "ingress", "started", "restarted"),
    [
        pytest.param([], 61, 61, True, True, id="no entry"),
        pytest.param([OLD_INGRESS_NODE], 61, 61, True, True, id="offline entry"),
        pytest.param([INGRESS_NODE], 61, 61, True, False, id="online"),
        pytest.param(
            [{"id": 1, "name": "member", "online": True}],
            61,
            61,
            True,
            True,
            id="only a client online",
        ),
        pytest.param(
            [OLD_INGRESS_NODE, INGRESS_NODE], 61, 61, True, False, id="old entry left"
        ),
        # Living nodes may still be offline, or not listed yet.
        pytest.param([], 59, 3600, True, False, id="Headscale just restarted"),
        pytest.param([], None, 3600, True, False, id="Headscale is down"),
        pytest.param([], 3600, 59, True, False, id="ingress just started"),
        pytest.param([], 3600, 200, False, False, id="ingress still starting"),
        pytest.param([], 3600, None, True, False, id="no ingress pod"),
    ],
)
def test_up_restarts_an_ingress_only_when_its_node_is_lost(
    fake: FakeCluster,
    nodes: list[Resource],
    headscale: int | None,
    ingress: int | None,
    started: bool,
    restarted: bool,
) -> None:
    def before(seconds: int | None) -> datetime | None:
        return None if seconds is None else now - timedelta(seconds=seconds)

    now = NOW + timedelta(days=1)
    run_up(fake)
    fake.apply(ingress_deployment())
    fake.nodes = copy.deepcopy(nodes)
    fake.available_since = fake.running_since = before(headscale)
    fake.ingress_since, fake.ingress_started = before(ingress), started
    fake.calls.clear()
    run_up(fake, now=now)
    commands = fake.commands()
    restarts = [
        index
        for index, command in enumerate(commands)
        if command.startswith("rollout restart")
    ]
    assert len(restarts) == int(restarted)
    # The new pod must find the current policies, key and certificate.
    assert all(
        index < restart
        for restart in restarts
        for index, command in enumerate(commands)
        if command.startswith("apply")
    )


def test_up_leaves_an_ingress_alone_that_is_being_replaced(fake: FakeCluster) -> None:
    run_up(fake)
    fake.apply(ingress_deployment())
    fake.ingress_since, fake.ingress_stopping = NOW, True
    run_up(fake, now=NOW + timedelta(hours=1))
    assert not [line for line in fake.commands() if line.startswith("rollout restart")]


def test_a_failed_restart_of_a_lost_ingress_is_repeated(fake: FakeCluster) -> None:
    run_up(fake)
    fake.apply(ingress_deployment())
    fake.ingress_since = NOW
    fake.replies["rollout restart"] = lambda: subprocess.CompletedProcess([], 1, "", "")
    with pytest.raises(MockTailnetError):
        run_up(fake, now=NOW + timedelta(hours=1))
    fake.replies.clear()
    fake.calls.clear()
    run_up(fake, now=NOW + timedelta(hours=1))
    assert any(line.startswith("rollout restart") for line in fake.commands())


def test_an_ingress_restart_that_failed_is_repeated(fake: FakeCluster) -> None:
    run_up(fake)
    fake.apply(ingress_deployment())
    del fake.auth_keys[0]
    fake.replies["rollout restart"] = lambda: subprocess.CompletedProcess([], 1, "", "")
    with pytest.raises(MockTailnetError):
        run_up(fake)
    fake.replies.clear()
    fake.calls.clear()
    run_up(fake)
    assert any(command.startswith("rollout restart") for command in fake.commands())


CLIENT_RESTART = "rollout restart deployment/tailnet-client --namespace mock-tailnet"


def client_node(number: int, name: str, age: int, online: bool = False) -> Resource:
    """A node that registered ``age`` seconds before the ``up`` of the test."""
    created = {"seconds": int((NOW + timedelta(days=1)).timestamp()) - age}
    node = {"id": number, "name": name, "created_at": created}
    return {**node, "online": True} if online else node


@pytest.mark.parametrize(
    ("nodes", "headscale", "client", "restarted"),
    [
        pytest.param([client_node(1, "member", 50)], 61, 61, True, id="lost"),
        pytest.param(
            [client_node(1, "member", 50), client_node(2, "admin", 50, True)],
            61,
            61,
            True,
            id="one of two lost",
        ),
        pytest.param(
            [client_node(1, "admin", 90), client_node(2, "member", 50)],
            3600,
            60,
            True,
            id="lost next to one of an earlier pod",
        ),
        pytest.param([client_node(1, "member", 50, True)], 61, 61, False, id="online"),
        # Client nodes register on their first use.
        pytest.param([], 3600, 3600, False, id="never used"),
        pytest.param(
            [client_node(1, "member", 90)], 3600, 61, False, id="of an earlier pod"
        ),
        pytest.param(
            [client_node(1, "member", 50), client_node(2, "member", 40, True)],
            61,
            61,
            False,
            id="registered again",
        ),
        pytest.param([client_node(1, "ingress", 50)], 61, 61, False, id="ingress"),
        pytest.param([client_node(1, "member", 50)], 3600, 59, False, id="new pod"),
        pytest.param(
            [client_node(1, "member", 50)], 59, 3600, False, id="Headscale restarted"
        ),
        pytest.param([client_node(1, "member", 50)], 61, None, False, id="no pod"),
    ],
)
def test_up_restarts_the_client_only_when_it_lost_a_node(
    fake: FakeCluster,
    nodes: list[Resource],
    headscale: int,
    client: int | None,
    restarted: bool,
) -> None:
    now = NOW + timedelta(days=1)
    run_up(fake)
    fake.nodes = copy.deepcopy(nodes)
    fake.available_since = fake.running_since = now - timedelta(seconds=headscale)
    if client is not None:
        fake.client_since = now - timedelta(seconds=client)
    fake.calls.clear()
    run_up(fake, now=now)
    assert fake.commands().count(CLIENT_RESTART) == int(restarted)


def test_a_failed_restart_of_a_client_that_lost_a_node_is_repeated(
    fake: FakeCluster,
) -> None:
    now = NOW + timedelta(days=1)
    run_up(fake)
    fake.client_since = now - timedelta(hours=1)
    fake.nodes = [client_node(1, "member", 50)]
    fake.replies["rollout restart"] = lambda: subprocess.CompletedProcess([], 1, "", "")
    with pytest.raises(MockTailnetError):
        run_up(fake, now=now)
    fake.replies.clear()
    fake.calls.clear()
    run_up(fake, now=now)
    assert CLIENT_RESTART in fake.commands()
    assert fake.nodes == []


@pytest.mark.parametrize(
    ("second_started", "since"), [(True, NOW), (False, None)], ids=["both", "one"]
)
def test_a_pod_runs_since_its_last_container_started(
    fake: FakeCluster, second_started: bool, since: datetime | None
) -> None:
    pod = pod_with(
        [
            container_status(NOW - timedelta(hours=1)),
            container_status(NOW, second_started),
            container_status(NOW - timedelta(hours=2)),
        ]
    )
    listed = json.dumps({"items": [pod]})
    fake.replies["get pod "] = lambda: subprocess.CompletedProcess([], 0, listed, "")
    cluster = mock_tailnet.connect("kind-demo", fake)
    assert mock_tailnet.running_since(cluster, "apps", "app=demo") == since


def test_up_removes_offline_nodes_before_it_can_restart_headscale(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    fake.nodes = [
        {"id": 1, "name": "ingress"},
        {"id": 2, "name": "ingress", "given_name": "ingress-x1", "online": True},
        {"id": 3, "name": "member"},
        {"id": 4, "name": "laptop"},
    ]
    fake.calls.clear()
    run_up(fake, now=NOW + timedelta(hours=1))
    assert [node["id"] for node in fake.nodes] == [2, 4]
    # Every node looks offline right after a restart, so the check comes first.
    commands = fake.commands()
    assert max(
        index for index, command in enumerate(commands) if "nodes delete" in command
    ) < min(
        index for index, command in enumerate(commands) if command.startswith("apply")
    )


@pytest.mark.parametrize(
    ("available", "running", "kept"),
    [
        (5, 5, [1, 2]),
        (59, 59, [1, 2]),
        (61, 61, [1]),
        # A crash that was too short for the Deployment to become unavailable.
        (3600, 5, [1, 2]),
        # Available again after its container failed a probe but kept running.
        (5, 3600, [1, 2]),
        (None, 3600, [1, 2]),
        (3600, None, [1, 2]),
    ],
)
def test_up_deletes_nodes_only_once_living_ones_had_time_to_reconnect(
    fake: FakeCluster, available: int | None, running: int | None, kept: list[int]
) -> None:
    now = NOW + timedelta(days=1)
    run_up(fake)
    fake.nodes = [
        {"id": 1, "name": "ingress", "online": True},
        {"id": 2, "name": "member"},
    ]
    fake.available_since, fake.running_since = (
        None if age is None else now - timedelta(seconds=age)
        for age in (available, running)
    )
    run_up(fake, now=now)
    assert [node["id"] for node in fake.nodes] == kept


def test_up_deletes_no_node_when_headscale_has_no_pod(fake: FakeCluster) -> None:
    run_up(fake)
    fake.nodes = [{"id": 1, "name": "ingress"}]
    fake.replies["get pod "] = lambda: subprocess.CompletedProcess([], 0, "", "")
    run_up(fake, now=NOW + timedelta(days=1))
    assert [node["id"] for node in fake.nodes] == [1]


def test_up_connects_the_peer_policy_to_the_release(fake: FakeCluster) -> None:
    run_up(fake)
    policy = fake.objects[("networkpolicy", "apps", PEER_POLICY)]
    assert policy["spec"]["podSelector"]["matchLabels"] == {
        "app": "caddy-tailscale",
        "app.kubernetes.io/instance": "demo",
    }


def test_up_removes_a_leftover_bypass_policy(fake: FakeCluster) -> None:
    run_up(fake)
    assert (
        f"delete networkpolicy {BYPASS_POLICY} --namespace apps --ignore-not-found"
        " --timeout 30s"
    ) in fake.commands()


def test_waiting_commands_take_any_namespace_and_outlast_their_own_timeout(
    fake: FakeCluster,
) -> None:
    cluster = mock_tailnet.connect("kind-demo", fake)
    cluster.delete("namespace", "mock-tailnet", timeout=180)
    assert fake.commands()[-1] == (
        "delete namespace mock-tailnet --ignore-not-found --timeout 180s"
    )
    assert fake.timeouts[-1] > 180
    cluster.wait_rollout("ingress", "apps")
    assert fake.commands()[-1] == (
        "rollout status deployment/ingress --namespace apps --timeout 300s"
    )
    assert fake.timeouts[-1] > 300


def test_a_changed_policy_changes_the_headscale_pod_template(
    fake: FakeCluster, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    deployment = ("deployment", "mock-tailnet", "headscale")
    manifests = tmp_path / "tailnet"
    shutil.copytree(MANIFESTS, manifests)
    monkeypatch.setattr(mock_tailnet, "MANIFESTS", manifests)
    run_up(fake)
    before = pod_annotations(fake.objects[deployment])
    policy = manifests / "policy.hujson"
    policy.write_text(policy.read_text().replace("tcp:443", "tcp:80"))
    run_up(fake)
    assert before and pod_annotations(fake.objects[deployment]) != before
    config = fake.objects[("configmap", "mock-tailnet", "headscale-config")]
    assert "tcp:80" in config["data"]["policy.hujson"]


# down


def run_down(fake: FakeCluster) -> int:
    return mock_tailnet.main(["down", "--context", "kind-demo"], runner=fake)


def installed(fake: FakeCluster) -> FakeCluster:
    """A cluster with the mock, its ingress, and objects that ``down`` must leave alone."""
    run_up(fake)
    foreign_claim = ingress_claim("other")
    foreign_claim["metadata"]["name"] = "other-platform-tailscale-data"
    for item in (
        ingress_deployment(),
        ingress_deployment("other"),
        ingress_claim(),
        foreign_claim,
        {
            "kind": "Secret",
            "metadata": {"name": "tailscale-auth", "namespace": TARGET.namespace},
        },
        {
            "kind": "NetworkPolicy",
            "metadata": {"name": BYPASS_POLICY, "namespace": TARGET.namespace},
        },
    ):
        fake.apply(item)
    fake.calls.clear()
    return fake


def test_down_leaves_and_names_a_claim_that_helm_does_not_own(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str]
) -> None:
    installed(fake)
    manual = ingress_claim(None)
    manual["metadata"]["name"] = "manual-claim"
    fake.apply(manual)
    assert run_down(fake) == 0
    assert not [command for command in fake.commands() if "manual-claim" in command]
    assert ("persistentvolumeclaim", "apps", "manual-claim") in fake.objects
    assert deletions(fake)[-1].startswith("delete namespace mock-tailnet ")
    output = capsys.readouterr().out
    assert "manual-claim" in output
    assert "other-platform-tailscale-data" not in output


def deletions(fake: FakeCluster) -> list[str]:
    return [command for command in fake.commands() if command.startswith("delete ")]


# The pods must be gone before the volume claim: Kubernetes keeps a claim that is in use.
DELETED = [
    ("deployment", "demo-platform-caddy-tailscale"),
    ("persistentvolumeclaim", "demo-platform-tailscale-data"),
    ("networkpolicy", PEER_POLICY),
    ("networkpolicy", BYPASS_POLICY),
    ("secret", INGRESS["secretName"]),
    ("secret", INGRESS["tls"]["secretName"]),
    ("namespace", "mock-tailnet"),
]


def test_down_removes_the_ingress_first_and_the_namespace_last(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str]
) -> None:
    installed(fake)
    assert run_down(fake) == 0
    commands = deletions(fake)
    assert [tuple(command.split()[1:3]) for command in commands] == DELETED
    assert commands[0] == (
        "delete deployment demo-platform-caddy-tailscale --namespace apps"
        " --ignore-not-found --cascade=foreground --timeout 90s"
    )
    assert commands[-1] == (
        "delete namespace mock-tailnet --ignore-not-found --timeout 180s"
    )
    assert all(" --namespace apps " in command for command in commands[:-1])
    assert fake.objects.keys() == {
        ("deployment", "apps", "other-platform-caddy-tailscale"),
        ("persistentvolumeclaim", "apps", "other-platform-tailscale-data"),
        ("secret", "apps", "tailscale-auth"),
    }
    assert not any("tailscale-auth" in command for command in fake.commands())
    assert "apps" in capsys.readouterr().out


def test_down_does_nothing_without_the_mock(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str]
) -> None:
    fake.apply(ingress_deployment())
    fake.apply(ingress_claim())
    assert run_down(fake) == 0
    assert [command.split()[0] for command in fake.commands()] == ["config", "get"]
    assert "not installed" in capsys.readouterr().out


def test_down_accepts_that_everything_but_the_namespace_is_gone(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    for key in list(fake.objects):
        if key[1] == TARGET.namespace:
            del fake.objects[key]
    assert run_down(fake) == 0
    assert RECORD not in fake.objects


@pytest.mark.parametrize("failed", [" ".join(entry) for entry in DELETED[:-1]])
def test_down_keeps_its_record_until_everything_else_is_gone(
    fake: FakeCluster, failed: str
) -> None:
    installed(fake)
    fake.replies[f"delete {failed}"] = lambda: subprocess.CompletedProcess(
        [], 1, "", "timed out waiting for the condition"
    )
    assert run_down(fake) == 1
    assert RECORD in fake.objects
    assert deletions(fake)[-1].startswith(f"delete {failed} ")
    fake.replies.clear()
    assert run_down(fake) == 0
    assert RECORD not in fake.objects


def test_down_refuses_a_namespace_that_up_did_not_create(fake: FakeCluster) -> None:
    fake.objects[RECORD] = {"kind": "Namespace", "metadata": {"name": "mock-tailnet"}}
    assert run_down(fake) == 1
    assert deletions(fake) == []


def test_up_installs_the_mock_again_after_down(fake: FakeCluster) -> None:
    run_up(fake)
    fake.apply(ingress_deployment())
    fake.apply(ingress_claim())
    assert run_down(fake) == 0
    assert fake.objects == {}
    first = list(fake.minted)
    run_up(fake, Target("elsewhere", "demo"))
    assert [user["name"] for user in fake.users] == USERS
    assert len(fake.minted) == 2 * len(first)
    stored = fake.objects[("secret", "elsewhere", INGRESS["secretName"])]
    assert data(stored)["TS_AUTHKEY"] not in first


# The rendered ingress


CONTROL_LINE = f"control_url {INGRESS['controlUrl']}"
OTHER_SERVER = "control_url http://control.example.com"


@cache
def rendered_platform() -> str:
    documents = render(
        ROOT / "charts/platform",
        {"caddyTailscale.image.tag": "test"},
        values_files=[MANIFESTS / "values.yaml"],
    )
    return json.dumps(documents)


def rendered_ingress() -> tuple[list[Resource], Resource, Resource]:
    """A new copy of the whole render, with its ingress config and Deployment."""
    documents: list[Resource] = json.loads(rendered_platform())
    (config,) = [item for item in documents if "Caddyfile" in (item.get("data") or {})]
    (deployment,) = [
        item
        for item in documents
        if item["kind"] == "Deployment"
        and item["metadata"].get("labels", {}).get("app") == "caddy-tailscale"
    ]
    return documents, config, deployment


def test_check_render_prints_the_image_of_the_ingress(
    fake: FakeCluster,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    documents, _, _ = rendered_ingress()
    monkeypatch.setattr("sys.stdin", io.StringIO(yaml.safe_dump_all(documents)))
    assert mock_tailnet.main(["check-render"], runner=fake) == 0
    assert capsys.readouterr().out == f"{IMAGE}\n"
    assert fake.calls == []


@pytest.mark.parametrize("text", ["", "a: [", "kind: ConfigMap\n"])
def test_check_render_refuses_a_render_without_an_ingress(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(text))
    assert mock_tailnet.main(["check-render"]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err.startswith("mock-tailnet: ")


@pytest.mark.parametrize(
    "text",
    [
        "a: [ {marker}",
        "a: *{marker}",
        "a: !{marker} b",
        "a: !!int {marker}",
        "a: b\n{marker}",
        "a: {marker}\x07",
    ],
)
def test_check_render_does_not_quote_a_malformed_render(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], text: str
) -> None:
    marker = "marker0of0a0secret"
    monkeypatch.setattr("sys.stdin", io.StringIO(text.format(marker=marker)))
    assert mock_tailnet.main(["check-render"]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not valid YAML" in captured.err
    assert marker not in captured.err


@pytest.mark.parametrize(
    "replacement",
    [
        f"{CONTROL_LINE}  # the mock",
        f"# {OTHER_SERVER}\n{CONTROL_LINE}",
        f"# auth_key {{env.OTHER}}\n{CONTROL_LINE}",
        f"{CONTROL_LINE}\n{CONTROL_LINE}",
        f"{CONTROL_LINE} # import nothing",
        f"{CONTROL_LINE}\n}}\nservers {{\nimport snippet",
    ],
)
def test_check_render_accepts_the_mock_control_server(replacement: str) -> None:
    documents, config, _ = rendered_ingress()
    text = config["data"]["Caddyfile"]
    assert text.count(CONTROL_LINE) == 1
    config["data"]["Caddyfile"] = text.replace(CONTROL_LINE, replacement)
    assert mock_tailnet.check_render(documents) == IMAGE


@pytest.mark.parametrize(
    "replacement",
    [
        "",
        f"# {CONTROL_LINE}",
        OTHER_SERVER,
        f"{CONTROL_LINE}\n{OTHER_SERVER}",
        f"{CONTROL_LINE}.evil.example",
        f'{CONTROL_LINE}\n"control_url" http://control.example.com',
        f"{CONTROL_LINE}\n`control_url` http://control.example.com",
        f"{CONTROL_LINE}\ningress {{ {OTHER_SERVER} }}",
        f"{CONTROL_LINE}\ncontrol_url \\\nhttp://control.example.com",
        f"{CONTROL_LINE} \\\nhttp://control.example.com",
        # Here the exact line only continues the arguments of the directive before it.
        f"ephemeral \\\n{CONTROL_LINE}",
    ],
)
def test_check_render_refuses_any_other_control_server(replacement: str) -> None:
    documents, config, _ = rendered_ingress()
    text = config["data"]["Caddyfile"]
    config["data"]["Caddyfile"] = text.replace(CONTROL_LINE, replacement)
    with pytest.raises(MockTailnetError, match="control_url"):
        mock_tailnet.check_render(documents)


@pytest.mark.parametrize(
    "replacement",
    [
        CONTROL_LINE,
        f"{CONTROL_LINE}  # the mock",
        f"# {OTHER_SERVER}\n{CONTROL_LINE}",
        f"{CONTROL_LINE}\n{CONTROL_LINE}",
        f"{CONTROL_LINE}\t\r",
        "",
        f"# {CONTROL_LINE}",
        OTHER_SERVER,
        f"{CONTROL_LINE}\n{OTHER_SERVER}",
        f"{CONTROL_LINE}.evil.example",
        f'"control_url" {INGRESS["controlUrl"]}',
        f"{CONTROL_LINE}\n`control_url` http://control.example.com",
        f"{CONTROL_LINE}\ningress {{ {OTHER_SERVER} }}",
        f"{CONTROL_LINE} \\\nhttp://control.example.com",
        f"ephemeral \\\n{CONTROL_LINE}",
        CONTROL_LINE.replace(" ", " \\\n"),
        CONTROL_LINE.replace(".", "x"),
    ],
)
def test_the_chart_and_check_render_agree_on_the_control_server(
    replacement: str,
) -> None:
    documents, config, _ = rendered_ingress()
    config["data"]["Caddyfile"] = config["data"]["Caddyfile"].replace(
        CONTROL_LINE, replacement
    )
    try:
        mock_tailnet.check_render(documents)
        refused = False
    except MockTailnetError as error:
        assert "control_url" in str(error)
        refused = True
    # Backticks and braces of the rendered text are no template actions, so it is a valid value.
    result = helm_template(
        ROOT / "charts/platform",
        values_files=[MANIFESTS / "values.yaml"],
        json_settings={"caddyTailscale.caddyConfig": config["data"]["Caddyfile"]},
    )
    assert (result.returncode != 0) is refused, result.stderr
    assert not refused or "control_url" in result.stderr


@pytest.mark.parametrize(
    "directive",
    [
        "auth_key {}",
        '"auth_key" {}',
        "auth_key \\\n{}",
        "ingress {{ auth_key {} }}",
    ],
)
def test_check_render_refuses_an_auth_key_without_showing_it(directive: str) -> None:
    documents, config, _ = rendered_ingress()
    key = synthetic_key(1)
    text = config["data"]["Caddyfile"]
    config["data"]["Caddyfile"] = text.replace(
        CONTROL_LINE, f"{CONTROL_LINE}\n{directive.format(key)}"
    )
    with pytest.raises(MockTailnetError, match="auth_key") as caught:
        mock_tailnet.check_render(documents)
    assert key not in str(caught.value)


@pytest.mark.parametrize(
    "directive",
    [
        "import settings",
        '"import" settings',
        "`import` settings",
        "ingress {\nimport settings\n}",
        "ingress {\nhostname {env.HOST}\n}\nimport settings",
        "webui # }\nimport settings",
        "webui # note \\\nimport settings",
        'hostname "}"\nimport settings',
    ],
)
def test_check_render_refuses_an_import_among_the_tailscale_settings(
    directive: str,
) -> None:
    """The arguments of a snippet can form a directive that no search of the text finds."""
    documents, config, _ = rendered_ingress()
    text = config["data"]["Caddyfile"]
    config["data"]["Caddyfile"] = text.replace(
        CONTROL_LINE, f"{CONTROL_LINE}\n{directive}"
    )
    with pytest.raises(MockTailnetError, match="import"):
        mock_tailnet.check_render(documents)


@pytest.mark.parametrize(
    "directive",
    [
        "auth{$UNSET:_}key KEY",
        "ingress {\ncontrol{$UNSET:_}url http://control.example.com\n}",
        "auth{args[0]}key KEY",
    ],
)
def test_check_render_refuses_text_that_caddy_replaces(directive: str) -> None:
    documents, config, _ = rendered_ingress()
    text = config["data"]["Caddyfile"]
    config["data"]["Caddyfile"] = text.replace(
        CONTROL_LINE, f"{CONTROL_LINE}\n{directive}"
    )
    with pytest.raises(MockTailnetError, match="Caddy puts there"):
        mock_tailnet.check_render(documents)


def test_check_render_refuses_a_second_container() -> None:
    documents, _, deployment = rendered_ingress()
    containers = deployment["spec"]["template"]["spec"]["containers"]
    containers.append({"name": "sidecar", "image": "sidecar"})
    with pytest.raises(MockTailnetError, match="one container, not 2"):
        mock_tailnet.check_render(documents)


@pytest.mark.parametrize("change", ["secret", "literal", "per-host", "missing"])
def test_check_render_refuses_another_source_of_the_key(change: str) -> None:
    documents, _, deployment = rendered_ingress()
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    (entry,) = [item for item in container["env"] if item["name"] == "TS_AUTHKEY"]
    if change == "secret":
        entry["valueFrom"]["secretKeyRef"]["name"] = "tailscale-auth"
    elif change == "literal":
        del entry["valueFrom"]
        entry["value"] = synthetic_key(1)
    elif change == "per-host":
        # The plugin prefers this variable to TS_AUTHKEY.
        container["env"].append({"name": "TS_AUTHKEY_INGRESS", "value": "other"})
    else:
        container["env"].remove(entry)
    with pytest.raises(MockTailnetError, match=INGRESS["secretName"]) as caught:
        mock_tailnet.check_render(documents)
    assert synthetic_key(1) not in str(caught.value)


@pytest.mark.parametrize("change", ["secret", "missing", "no mounts", "no volumes"])
def test_check_render_refuses_another_certificate(change: str) -> None:
    documents, _, deployment = rendered_ingress()
    volumes = deployment["spec"]["template"]["spec"]["volumes"]
    (volume,) = [item for item in volumes if item["name"] == "tls"]
    if change == "secret":
        volume["secret"]["secretName"] = "other-certificate"
    elif change == "no mounts":
        del deployment["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]
    elif change == "no volumes":
        del deployment["spec"]["template"]["spec"]["volumes"]
    else:
        volumes.remove(volume)
    with pytest.raises(MockTailnetError, match=INGRESS["tls"]["secretName"]):
        mock_tailnet.check_render(documents)


# The certificate


def test_the_certificate_verifies_against_the_stored_ca_for_the_ingress_host(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    secret = fake.objects[TLS_SECRET]
    assert secret["type"] == "kubernetes.io/tls"
    leaf = x509.load_pem_x509_certificate(data(secret)["tls.crt"].encode())
    ca = x509.load_pem_x509_certificate(fake.objects[CA]["data"]["ca.crt"].encode())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == [HOST]
    PolicyBuilder().store(Store([ca])).time(NOW).build_server_verifier(
        x509.DNSName(HOST)
    ).verify(leaf, [])
    assert timedelta(days=29) < leaf.not_valid_after_utc - NOW <= timedelta(days=30)


def test_the_ca_private_key_is_not_stored(fake: FakeCluster) -> None:
    run_up(fake)
    marker = "PRIVATE " + "KEY"
    assert sum((stdin or "").count(marker) for _, stdin in fake.calls) == 0
    holders = [
        name
        for item in fake.applied()
        for name, value in item.get("data", {}).items()
        if marker in (data(item)[name] if item["kind"] == "Secret" else value)
    ]
    assert holders == ["tls.key"]
    assert list(fake.objects[CA]["data"]) == ["ca.crt"]


@pytest.mark.parametrize(
    ("age", "replaced"),
    [(timedelta(days=22), False), (timedelta(days=23, minutes=1), True)],
)
def test_an_expiring_certificate_is_replaced(
    fake: FakeCluster, age: timedelta, replaced: bool
) -> None:
    run_up(fake)
    before = data(fake.objects[TLS_SECRET])
    ca = fake.objects[CA]["data"]
    run_up(fake, now=NOW + age)
    assert (data(fake.objects[TLS_SECRET]) != before) is replaced
    assert (fake.objects[CA]["data"] != ca) is replaced


@pytest.mark.parametrize("broken", ["ca", "key", "host", "garbage"])
def test_a_certificate_that_would_not_verify_is_replaced(
    fake: FakeCluster, broken: str
) -> None:
    run_up(fake)
    other = mock_tailnet.issue_certificate(
        "other.kind.test.ts.net" if broken == "host" else HOST, NOW
    )

    def encoded(value: str) -> str:
        return base64.b64encode(value.encode()).decode()

    if broken in {"ca", "host"}:
        fake.objects[CA]["data"]["ca.crt"] = other.ca
    if broken == "host":
        fake.objects[TLS_SECRET]["data"]["tls.crt"] = encoded(other.certificate)
    if broken in {"key", "host"}:
        fake.objects[TLS_SECRET]["data"]["tls.key"] = encoded(other.key)
    if broken == "garbage":
        fake.objects[TLS_SECRET]["data"]["tls.crt"] = encoded("not a certificate")
    before = data(fake.objects[TLS_SECRET])
    run_up(fake)
    after = data(fake.objects[TLS_SECRET])
    assert after["tls.crt"] != before["tls.crt"]
    assert mock_tailnet.certificate_is_usable(
        mock_tailnet.Certificate(
            fake.objects[CA]["data"]["ca.crt"], after["tls.crt"], after["tls.key"]
        ),
        HOST,
        NOW,
    )


# The client pod


def test_clients_sets_image_pull_policy_api_address_and_checksum_together(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    run_clients(fake)
    deployment = fake.objects[("deployment", "mock-tailnet", "tailnet-client")]
    (container,) = deployment["spec"]["template"]["spec"]["containers"]
    assert container["image"] == IMAGE
    assert container["imagePullPolicy"] == "IfNotPresent"
    environment = {entry["name"]: entry.get("value") for entry in container["env"]}
    assert environment["API_ADDRESS"] == API_ADDRESS
    policy = fake.objects[("networkpolicy", "mock-tailnet", "tailnet-client")]
    shipped = manifest("client.yaml", "NetworkPolicy")["spec"]["egress"]
    assert policy["spec"]["egress"] == [
        *shipped[:-1],
        {**shipped[-1], "ports": [{"protocol": "TCP", "port": 18000}]},
    ]
    assert pod_annotations(deployment)
    config = fake.objects[("configmap", "mock-tailnet", "tailnet-client-config")]
    assert config["data"]["Caddyfile"] == (MANIFESTS / "client.Caddyfile").read_text()
    assert fake.commands()[-1].startswith("rollout status deployment/tailnet-client")


@pytest.mark.parametrize("changed", ["nothing", "key", "ca", "config"])
def test_the_client_restarts_for_a_new_key_ca_or_config(
    fake: FakeCluster, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: str
) -> None:
    def template() -> Resource:
        deployment = fake.objects[("deployment", "mock-tailnet", "tailnet-client")]
        return deployment["spec"]["template"]

    run_up(fake)
    run_clients(fake)
    before = template()
    if changed == "key":
        del fake.auth_keys[1]
    if changed == "ca":
        del fake.objects[CA]
    if changed == "config":
        manifests = tmp_path / "tailnet"
        shutil.copytree(MANIFESTS, manifests)
        caddyfile = manifests / "client.Caddyfile"
        caddyfile.write_text(caddyfile.read_text() + "\n# changed\n")
        monkeypatch.setattr(mock_tailnet, "MANIFESTS", manifests)
    run_up(fake)
    run_clients(fake)
    assert (template() == before) is (changed == "nothing")


@pytest.mark.parametrize(
    "address",
    [
        "platform-unified-api:8000",
        "platform-unified-api.platform:8000",
        "platform-unified-api.platform.svc:8000",
        "platform-unified-api.platform.svc.cluster.local",
        "platform-unified-api.platform.svc.cluster.local:",
        "platform-unified-api.platform.svc.cluster.local:8000\n",
        "a.b.svc.cluster.local:8000 { }",
        "http://a.b.svc.cluster.local:8000",
    ],
)
def test_an_api_address_that_would_not_resolve_is_refused(
    fake: FakeCluster, address: str
) -> None:
    run_up(fake)
    fake.calls.clear()
    with pytest.raises(MockTailnetError, match="svc.cluster.local"):
        run_clients(fake, api_address=address)
    assert fake.applied() == []


@pytest.mark.parametrize("missing", [CLIENT_SECRET, CA], ids=["keys", "ca"])
def test_clients_needs_a_finished_up(
    fake: FakeCluster, missing: tuple[str, str, str]
) -> None:
    run_up(fake)
    del fake.objects[missing]
    fake.calls.clear()
    with pytest.raises(MockTailnetError, match="run up first"):
        run_clients(fake)
    assert fake.applied() == []


# Nodes


def test_node_online_and_delete_node(fake: FakeCluster) -> None:
    cluster = mock_tailnet.connect("kind-demo", fake)
    assert not mock_tailnet.node_online(cluster, "outsider")
    fake.running_since = NOW - timedelta(hours=1)
    fake.nodes = [
        {"id": 7, "name": "outsider"},
        {"id": 8, "name": "outsider", "given_name": "outsider-x", "online": True},
        {"id": 9, "name": "member"},
    ]
    assert mock_tailnet.node_online(cluster, "outsider")
    assert not mock_tailnet.node_online(cluster, "member")
    assert [node["id"] for node in mock_tailnet.list_nodes(cluster, "outsider")] == [
        7,
        8,
    ]
    mock_tailnet.delete_node(cluster, 8)
    assert not mock_tailnet.node_online(cluster, "outsider")


def test_no_node_name_is_the_start_of_another() -> None:
    names = [INGRESS["hostname"], *IDENTITIES]
    assert not [
        (one, other)
        for one in names
        for other in names
        if one != other and other.startswith(one)
    ]


# Secrets


def test_no_argument_and_no_output_contains_a_key(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str]
) -> None:
    base = ["--context", "kind-demo"]
    up = ["up", *base, "--namespace", "apps", "--release", "demo"]
    client = ["clients", *base, "--image", IMAGE, "--api-address", API_ADDRESS]
    assert mock_tailnet.main(up, runner=fake) == 0
    assert mock_tailnet.main(client, runner=fake) == 0
    captured = capsys.readouterr()
    text = "\n".join([*fake.commands(), captured.out, captured.err])
    assert KEY_PREFIX not in text
    assert "PRIVATE " + "KEY" not in text
    for key in fake.minted:
        assert base64.b64encode(key.encode()).decode() not in text


def test_no_annotation_contains_a_key(fake: FakeCluster) -> None:
    run_up(fake)
    run_clients(fake)
    annotations = json.dumps(
        [
            [resource["metadata"].get("annotations"), pod_annotations(resource)]
            if resource["kind"] == "Deployment"
            else resource["metadata"].get("annotations")
            for resource in fake.objects.values()
        ]
    )
    private_key = data(fake.objects[TLS_SECRET])["tls.key"]
    for value in (*fake.minted, private_key):
        assert value not in annotations
        assert base64.b64encode(value.encode()).decode() not in annotations


def failing(key: str) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["kubectl"], 1, f"out {key}", f"err {key}")


def timing_out(key: str) -> subprocess.CompletedProcess[str]:
    raise subprocess.TimeoutExpired(["kubectl"], 1, output=key, stderr=key)


def malformed(key: str) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["kubectl"], 0, f"not json {key}", "")


@pytest.mark.parametrize("failure", [failing, timing_out, malformed])
@pytest.mark.parametrize(
    "command", ["preauthkeys create", "get secret", "nodes list", "users list"]
)
def test_a_failed_command_never_reveals_a_key(
    fake: FakeCluster,
    failure: Callable[[str], subprocess.CompletedProcess[str]],
    command: str,
) -> None:
    run_up(fake)
    fake.auth_keys.clear()
    key = synthetic_key(99)
    fake.replies[command] = lambda: failure(key)
    with pytest.raises(MockTailnetError) as caught:
        run_up(fake, now=NOW + timedelta(hours=1))
    assert key not in str(caught.value)
    assert caught.value.__cause__ is None
    assert caught.value.__suppress_context__


# Redaction does not recognise this text, so only hiding the whole output keeps it out.
UNREDACTED = "detail that no pattern matches"


@pytest.mark.parametrize("failure", [failing, timing_out, malformed])
@pytest.mark.parametrize(
    "command",
    [
        "preauthkeys create",
        f"get secret {INGRESS['secretName']}",
        "get secret tailnet-client-keys",
        f"get secret {INGRESS['tls']['secretName']}",
    ],
)
def test_a_failed_command_with_secret_output_shows_none_of_it(
    fake: FakeCluster,
    failure: Callable[[str], subprocess.CompletedProcess[str]],
    command: str,
) -> None:
    fake.replies[command] = lambda: failure(UNREDACTED)
    with pytest.raises(MockTailnetError, match=" ".join(command.split()[:2])) as caught:
        run_up(fake)
    assert UNREDACTED not in str(caught.value)


def test_clients_shows_no_output_of_a_failed_read_of_the_keys(
    fake: FakeCluster,
) -> None:
    run_up(fake)
    fake.replies["get secret"] = lambda: failing(UNREDACTED)
    with pytest.raises(MockTailnetError, match="get secret") as caught:
        run_clients(fake)
    assert UNREDACTED not in str(caught.value)


@pytest.mark.parametrize("failure", [failing, timing_out])
@pytest.mark.parametrize("content", ["TS_AUTHKEY", "KEY_ADMIN", "tls.key"])
def test_a_failed_apply_of_a_secret_shows_no_output(
    fake: FakeCluster,
    failure: Callable[[str], subprocess.CompletedProcess[str]],
    content: str,
) -> None:
    def refuse_the_secret(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        if argv[3] == "apply" and f'"{content}":' in (stdin or ""):
            return failure(UNREDACTED)
        return fake(argv, stdin=stdin, timeout=timeout)

    cluster = mock_tailnet.connect("kind-demo", refuse_the_secret)
    with pytest.raises(MockTailnetError, match="kubectl apply") as caught:
        mock_tailnet.up(cluster, TARGET, NOW)
    assert UNREDACTED not in str(caught.value)


@pytest.mark.parametrize(
    ("detail", "explained"),
    [
        ("spec.clusterIPs: Invalid value: the provided IP is not in the range", True),
        ("connection refused", False),
    ],
)
def test_a_refused_service_address_names_the_service_range(
    fake: FakeCluster,
    capsys: pytest.CaptureFixture[str],
    detail: str,
    explained: bool,
) -> None:
    key = synthetic_key(1)

    def refuse_the_service(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        if argv[3] == "apply" and '"Service"' in (stdin or ""):
            return subprocess.CompletedProcess(argv, 1, key, f"{detail} {key}")
        return fake(argv, stdin=stdin, timeout=timeout)

    up = ["up", "--context", "kind-demo", "--namespace", "apps", "--release", "demo"]
    assert mock_tailnet.main(up, runner=refuse_the_service) == 1
    error = capsys.readouterr().err
    assert detail in error
    assert ("service range" in error) is explained
    assert key not in error
    assert fake.minted == []


def test_a_failed_ordinary_command_shows_its_redacted_error(fake: FakeCluster) -> None:
    key = synthetic_key(1)
    fake.replies["rollout status"] = lambda: subprocess.CompletedProcess(
        [], 1, "", f"timed out\nwaiting for {key}"
    )
    with pytest.raises(MockTailnetError) as caught:
        run_up(fake)
    assert "waiting for <redacted>" in str(caught.value)
    assert key not in str(caught.value)


def test_diagnose_redacts_and_survives_a_broken_cluster(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str]
) -> None:
    run_up(fake)
    fake.calls.clear()
    tailscale_key = "tsk" + "ey-auth-abc123-DEF_456"
    text = f'login with {synthetic_key(1)} and "{tailscale_key}", then ready\n'
    fake.replies["logs"] = lambda: subprocess.CompletedProcess([], 0, text, "")
    fake.replies["nodes list"] = lambda: subprocess.CompletedProcess(
        [], 1, "", f"refused {synthetic_key(2)}"
    )
    arguments = ["diagnose", "--context", "kind-demo", "--namespace", "apps"]
    assert mock_tailnet.main(arguments, runner=fake) == 0
    output = capsys.readouterr().out
    assert "ey-auth-" not in output
    assert output.count("then ready") == 3
    assert "refused" in output
    logs = [command for command in fake.commands() if command.startswith("logs")]
    assert len(logs) == 3 and all("--tail 60" in command for command in logs)
    (ingress,) = [command for command in logs if "--namespace apps" in command]
    assert f"--selector {INGRESS_LABELS} " in ingress


@pytest.mark.parametrize("state", ["foreign claim", "other namespace", "unreadable"])
def test_diagnose_shows_no_log_of_an_ingress_outside_the_mock(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str], state: str
) -> None:
    """The log of an ingress in a real tailnet names its nodes and its login URL."""
    base = ["--context", "kind-demo", "--namespace", "apps"]
    if state == "foreign claim":
        fake.apply(ingress_claim())
        assert mock_tailnet.main(["up", *base, "--release", "demo"], runner=fake) == 1
    elif state == "other namespace":
        run_up(fake, Target("elsewhere", "demo"))
    else:
        fake.replies["get namespace"] = lambda: subprocess.CompletedProcess(
            [], 1, "", "connection refused"
        )
    fake.calls.clear()
    assert mock_tailnet.main(["diagnose", *base], runner=fake) == 0
    logs = [command for command in fake.commands() if command.startswith("logs")]
    assert len(logs) == 2 and not [line for line in logs if "--namespace apps" in line]
    assert "--- Ingress log" in capsys.readouterr().out


# probe


def patch_probe(
    monkeypatch: pytest.MonkeyPatch, answers: list[int | Exception]
) -> list[int]:
    """Serves the answers in order, repeats the last one, and steps a fake clock."""
    clock = [0.0]
    ports: list[int] = []

    @contextmanager
    def forward(_cluster: object, port: int, timeout: float) -> Generator[str]:
        assert timeout > 0
        ports.append(port)
        yield "http://127.0.0.1:1"

    def get(url: str, **options: Any) -> httpx.Response:
        assert url == "http://127.0.0.1:1/api/workflows/probe/state"
        assert options["trust_env"] is False
        assert options["headers"] == {
            "User-Agent": "Mozilla/5.0",
            "X-Requested-With": "XMLHttpRequest",
        }
        clock[0] += 5
        answer = answers.pop(0) if len(answers) > 1 else answers[0]
        if isinstance(answer, Exception):
            raise answer
        return httpx.Response(answer)

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(mock_tailnet, "port_forward", forward)
    monkeypatch.setattr(mock_tailnet.httpx, "get", get)
    monkeypatch.setattr(mock_tailnet.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(mock_tailnet.time, "sleep", sleep)
    return ports


def test_probe_waits_for_200_and_reopens_a_lost_forward(
    fake: FakeCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_up(fake)
    ports = patch_probe(
        monkeypatch, [502, httpx.ReadTimeout("slow"), httpx.ConnectError("gone"), 200]
    )
    assert mock_tailnet.main(["probe", "--context", "kind-demo"], runner=fake) == 0
    assert ports == [IDENTITIES["admin"].port] * 3


@pytest.mark.parametrize("answer", [401, httpx.ReadTimeout("slow")])
def test_probe_that_fails_prints_a_diagnosis(
    fake: FakeCluster,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    answer: int | Exception,
) -> None:
    run_up(fake)
    patch_probe(monkeypatch, [answer])
    fake.calls.clear()
    assert mock_tailnet.main(["probe", "--context", "kind-demo"], runner=fake) == 1
    assert any("--namespace apps" in command for command in fake.commands())
    assert "120 s" in capsys.readouterr().err


def test_probe_without_the_mock_fails_at_once(
    fake: FakeCluster,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ports = patch_probe(monkeypatch, [200])
    assert mock_tailnet.main(["probe", "--context", "kind-demo"], runner=fake) == 1
    assert ports == []
    assert "run up first" in capsys.readouterr().err


@pytest.mark.parametrize("slow_start", [False, True])
@pytest.mark.parametrize("stuck", ["forward", "request"])
def test_a_failing_probe_ends_before_the_limit_of_the_integration_tests(
    fake: FakeCluster, monkeypatch: pytest.MonkeyPatch, stuck: str, slow_start: bool
) -> None:
    """Every step takes as long as it may; the integration tests stop a command at 180 s."""
    run_up(fake)
    clock = [0.0]
    diagnosed: list[str] = []

    def runner(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> subprocess.CompletedProcess[str]:
        if argv[3] == "config" or argv[3:5] == ["get", "namespace"]:
            clock[0] += timeout if slow_start else 0
            return fake(argv, stdin=stdin, timeout=timeout)
        diagnosed.append(argv[3])
        clock[0] += timeout
        raise subprocess.TimeoutExpired(argv, timeout)

    class StuckProcess:
        def __init__(self, *_arguments: object, **_options: object) -> None:
            pass

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *_error: object) -> None:
            pass

        def terminate(self) -> None:
            pass

        def kill(self) -> None:
            pass

        def wait(self, timeout: float) -> int:
            clock[0] += timeout
            raise subprocess.TimeoutExpired("kubectl", timeout)

    def forwarded_port(_process: object, timeout: float) -> int:
        assert 0 < timeout <= 120 - clock[0]
        if stuck == "forward":
            clock[0] += timeout
            raise MockTailnetError("no port")
        return 1

    def get(_url: str, *, timeout: float, **_options: object) -> httpx.Response:
        clock[0] += timeout
        raise httpx.ReadTimeout("slow")

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(mock_tailnet.subprocess, "Popen", StuckProcess)
    monkeypatch.setattr(mock_tailnet, "forwarded_port", forwarded_port)
    monkeypatch.setattr(mock_tailnet.httpx, "get", get)
    monkeypatch.setattr(mock_tailnet.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(mock_tailnet.time, "sleep", sleep)
    assert mock_tailnet.main(["probe", "--context", "kind-demo"], runner=runner) == 1
    assert len(diagnosed) == 6
    assert 120 <= clock[0] < 170


def fake_kubectl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> None:
    program = tmp_path / "kubectl"
    program.write_text(f"#!/bin/bash\n{body}\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")


def test_port_forward_reads_the_chosen_port_and_stops_the_child(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    arguments, stopped = tmp_path / "arguments", tmp_path / "stopped"
    fake_kubectl(
        tmp_path,
        monkeypatch,
        f"trap 'touch {shlex.quote(str(stopped))}; exit 0' TERM\n"
        f'printf "%s\\n" "$*" > {shlex.quote(str(arguments))}\n'
        'printf "Forwarding from 127.0.0.1:43210 -> 9001\\n"\n'
        "while true; do sleep 0.05; done",
    )
    with mock_tailnet.port_forward(mock_tailnet.Cluster("kind-demo"), 9001) as url:
        assert url == "http://127.0.0.1:43210"
    assert stopped.exists()
    assert arguments.read_text().split() == [
        "--context",
        "kind-demo",
        "port-forward",
        "--namespace",
        "mock-tailnet",
        "--address",
        "127.0.0.1",
        "deployment/tailnet-client",
        ":9001",
    ]


def test_port_forward_reports_a_child_that_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = synthetic_key(1)
    fake_kubectl(tmp_path, monkeypatch, f'printf "no such pod {key}\\n" >&2; exit 1')
    with (
        pytest.raises(MockTailnetError, match="no such pod") as caught,
        mock_tailnet.port_forward(mock_tailnet.Cluster("kind-demo"), 9001),
    ):
        pass
    assert key not in str(caught.value)


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_ends_the_script_without_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, signum: signal.Signals
) -> None:
    started = tmp_path / "started"
    fake_kubectl(
        tmp_path, monkeypatch, f"touch {shlex.quote(str(started))}; exec sleep 30"
    )
    process = subprocess.Popen(
        [sys.executable, mock_tailnet.__file__, "down", "--context", "kind-demo"],
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 60
    while not started.exists():
        assert time.monotonic() < deadline and process.poll() is None
        time.sleep(0.05)
    process.send_signal(signum)
    _, error = process.communicate(timeout=30)
    assert (process.returncode, error) == (128 + signum, "")


# The manifests


def test_images_lists_every_image_except_the_caddy_placeholder(
    fake: FakeCluster, capsys: pytest.CaptureFixture[str]
) -> None:
    assert mock_tailnet.main(["images"], runner=fake) == 0
    listed = capsys.readouterr().out.splitlines()
    assert fake.calls == []
    (headscale,) = manifest("headscale.yaml", "Deployment")["spec"]["template"]["spec"][
        "containers"
    ]
    assert listed == [headscale["image"]]
    for image in listed:
        assert re.fullmatch(
            r"[a-z0-9.-]+\.[a-z]+/[^:@]+:v[0-9.]+@sha256:[0-9a-f]{64}", image
        )


def test_host_and_tailnet_are_the_same_everywhere() -> None:
    config = yaml.safe_load((MANIFESTS / "config.yaml").read_text())
    caddyfile = (MANIFESTS / "client.Caddyfile").read_text()
    assert config["dns"]["base_domain"] == INGRESS["tailnet"]
    assert re.findall(r"reverse_proxy https://(\S+):443", caddyfile) == [HOST]
    assert re.findall(r"header_up Host (\S+)", caddyfile) == [HOST]


def test_every_node_uses_the_private_address_of_the_mock_control_server() -> None:
    config = yaml.safe_load((MANIFESTS / "config.yaml").read_text())
    caddyfile = (MANIFESTS / "client.Caddyfile").read_text()
    service = manifest("headscale.yaml", "Service")["spec"]
    (port,) = service["ports"]
    # Nodes reconnect to a plain-HTTP server only when its URL has a private address.
    assert ipaddress.ip_address(service["clusterIP"]) in ipaddress.ip_network(
        "10.96.0.0/16"
    )
    control_url = f"http://{service['clusterIP']}:{port['port']}"
    assert re.findall(r"(?m)^\s*control_url\s+(.+)$", caddyfile) == [control_url]
    assert INGRESS["controlUrl"] == control_url
    assert config["server_url"] == control_url


def test_the_mock_contacts_no_outside_service() -> None:
    config = yaml.safe_load((MANIFESTS / "config.yaml").read_text())
    assert config["logtail"] == {"enabled": False}
    assert config["disable_check_updates"] is True
    assert config["derp"]["urls"] == []
    assert config["derp"]["auto_update_enabled"] is False
    assert config["node"]["ephemeral"]["inactivity_timeout"] == "2m"


def test_client_nodes_are_ephemeral_and_other_listeners_use_no_tailnet() -> None:
    caddyfile = (MANIFESTS / "client.Caddyfile").read_text()
    # Options of every node are at the second level; blocks at that level are single nodes.
    options = re.findall(r"(?m)^\t\t([a-z_][^{\n]*)$", caddyfile.split("\n}\n")[0])
    assert options == [f"control_url {INGRESS['controlUrl']}", "ephemeral"]
    service = manifest("headscale.yaml", "Service")
    metadata = service["metadata"]
    headscale = (
        f"{metadata['name']}.{metadata['namespace']}.svc.cluster.local"
        f":{service['spec']['ports'][0]['port']}"
    )
    direct = re.findall(
        r"http://:(\d+) \{\n\treverse_proxy (\S+) \{\n"
        r"\t\ttransport http \{\n((?:\t\t\t.+\n)+)\t\t\}\n\t\}\n\}\n",
        caddyfile,
    )
    assert [(port, upstream, lines.split()) for port, upstream, lines in direct] == [
        (
            str(API_PORT),
            "{$API_ADDRESS}",
            ["dial_timeout", "5s", "keepalive", "off"],
        ),
        (str(HEADSCALE_PORT), headscale, ["dial_timeout", "5s"]),
    ]


def test_listeners_nodes_and_keys_match_the_identities() -> None:
    caddyfile = (MANIFESTS / "client.Caddyfile").read_text()
    listeners = re.findall(r"http://:(\d+) \{\n\timport ingress_as (\S+)\n", caddyfile)
    assert listeners == [
        (str(identity.port), name) for name, identity in IDENTITIES.items()
    ]
    nodes = re.findall(r"\t\t(\S+) \{\n\t\t\tauth_key \{env\.(\S+)\}", caddyfile)
    assert nodes == [(name, identity.key) for name, identity in IDENTITIES.items()]
    (container,) = manifest("client.yaml", "Deployment")["spec"]["template"]["spec"][
        "containers"
    ]
    references = {
        entry["name"]: entry["valueFrom"]["secretKeyRef"]
        for entry in container["env"]
        if "valueFrom" in entry
    }
    assert references == {
        identity.key: {"name": "tailnet-client-keys", "key": identity.key}
        for identity in IDENTITIES.values()
    }


def test_only_identities_without_access_are_missing_from_the_policy() -> None:
    policy = json.loads((MANIFESTS / "policy.hujson").read_text())

    def members(grant: Resource) -> set[str]:
        return {
            login
            for source in grant["src"]
            for login in policy["groups"].get(source, [source])
        }

    # Other grants give an application capability, not network access.
    (network,) = [grant for grant in policy["grants"] if "ip" in grant]
    identities = {
        identity.tag or identity.login: name for name, identity in IDENTITIES.items()
    }
    denied = {name for who, name in identities.items() if who not in members(network)}
    assert denied == WITHOUT_ACCESS and "outsider" in denied
    for grant in policy["grants"]:
        assert IDENTITIES["outsider"].login not in members(grant)
        assert members(grant) <= identities.keys()
    assert network["dst"] == ["tag:agent-director"] and network["ip"] == ["tcp:443"]
    assert set(policy["tagOwners"]) == {
        "tag:agent-director",
        *(identity.tag for identity in IDENTITIES.values() if identity.tag),
    }
    assert overlay()["adminAllowlist"] == [IDENTITIES["admin"].login]


def test_the_client_sets_both_state_directories_on_a_writable_volume() -> None:
    pod = manifest("client.yaml", "Deployment")["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    environment = {entry["name"]: entry.get("value") for entry in container["env"]}
    assert environment["XDG_CONFIG_HOME"] == "/data/config"
    assert environment["XDG_DATA_HOME"] == "/data/data"
    (volume,) = [
        mount["name"]
        for mount in container["volumeMounts"]
        if mount["mountPath"] == "/data"
    ]
    assert "emptyDir" in {entry["name"]: entry for entry in pod["volumes"]}[volume]


def test_the_client_trusts_only_the_mock_ca() -> None:
    pod = manifest("client.yaml", "Deployment")["spec"]["template"]["spec"]
    (container,) = pod["containers"]
    environment = {entry["name"]: entry.get("value") for entry in container["env"]}
    (volume,) = [
        mount["name"]
        for mount in container["volumeMounts"]
        if environment["SSL_CERT_FILE"] == f"{mount['mountPath']}/ca.crt"
    ]
    source = {entry["name"]: entry for entry in pod["volumes"]}[volume]
    assert source["configMap"] == {"name": "mock-tailnet-ca"}


@pytest.mark.parametrize("name", ["headscale.yaml", "client.yaml"])
def test_pods_run_with_the_ingress_security_settings(name: str) -> None:
    pod = manifest(name, "Deployment")["spec"]["template"]["spec"]
    assert pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert pod["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    (container,) = pod["containers"]
    assert container["securityContext"] == {
        "readOnlyRootFilesystem": True,
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }
    assert container["resources"].keys() == {"requests", "limits"}
    # Every deploy waits for these pods; the default interval is 10 s.
    assert container["readinessProbe"]["periodSeconds"] == 2


def pods(app: str) -> Resource:
    return {"podSelector": {"matchLabels": {"app": app}}}


def in_namespace(name: str) -> Resource:
    return {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": name}}}


ANY_NAMESPACE: Resource = {"namespaceSelector": {}}
HTTP: Resource = {"protocol": "TCP", "port": 8080}
UDP: Resource = {"protocol": "UDP"}


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (
            "headscale.yaml",
            # Without an egress rule everything is blocked. The API server drops an empty list, so
            # with one an unchanged apply would write the object again.
            {
                **pods("headscale"),
                "ingress": [
                    {
                        "from": [
                            pods("tailnet-client"),
                            {**ANY_NAMESPACE, **pods("caddy-tailscale")},
                        ],
                        "ports": [HTTP],
                    }
                ],
            },
        ),
        (
            "client.yaml",
            {
                **pods("tailnet-client"),
                "ingress": [
                    {
                        "from": [{**ANY_NAMESPACE, **pods("caddy-tailscale")}],
                        "ports": [UDP],
                    }
                ],
                "egress": [
                    {
                        "to": [in_namespace("kube-system")],
                        "ports": [
                            {"protocol": "UDP", "port": 53},
                            {"protocol": "TCP", "port": 53},
                        ],
                    },
                    {"to": [pods("headscale")], "ports": [HTTP]},
                    {
                        "to": [{**ANY_NAMESPACE, **pods("caddy-tailscale")}],
                        "ports": [UDP],
                    },
                    # The API's own policy must be what blocks the way around the ingress.
                    {
                        "to": [{**ANY_NAMESPACE, **pods("unified-api")}],
                        "ports": [{"protocol": "TCP", "port": 8000}],
                    },
                ],
            },
        ),
        (
            "peer-policy.yaml",
            {
                "podSelector": {
                    "matchLabels": {
                        "app": "caddy-tailscale",
                        "app.kubernetes.io/instance": "platform",
                    }
                },
                "ingress": [
                    {
                        "from": [
                            {**in_namespace("mock-tailnet"), **pods("tailnet-client")}
                        ],
                        "ports": [UDP],
                    }
                ],
                "egress": [
                    {
                        "to": [{**in_namespace("mock-tailnet"), **pods("headscale")}],
                        "ports": [HTTP],
                    },
                    {
                        "to": [
                            {**in_namespace("mock-tailnet"), **pods("tailnet-client")}
                        ],
                        "ports": [UDP],
                    },
                ],
            },
        ),
    ],
)
def test_network_policies_allow_exactly_what_the_mock_needs(
    name: str, expected: Resource
) -> None:
    spec = manifest(name, "NetworkPolicy")["spec"]
    assert spec == {**expected, "policyTypes": ["Ingress", "Egress"]}


@pytest.mark.parametrize("name", ["headscale.yaml", "client.yaml"])
def test_pods_carry_the_labels_that_the_policies_select(name: str) -> None:
    deployment = manifest(name, "Deployment")
    labels = deployment["spec"]["template"]["metadata"]["labels"]
    policy = manifest(name, "NetworkPolicy")["spec"]["podSelector"]["matchLabels"]
    assert labels == policy == deployment["spec"]["selector"]["matchLabels"]


def test_up_finds_the_ingress_that_the_chart_renders(fake: FakeCluster) -> None:
    documents = render(
        ROOT / "charts/platform",
        release=TARGET.release,
        namespace=TARGET.namespace,
        values_files=[MANIFESTS / "values.yaml"],
    )
    ingress = [
        document
        for document in documents
        if document["metadata"].get("labels", {}).get("app") == "caddy-tailscale"
    ]
    (claim,) = [item for item in ingress if item["kind"] == "PersistentVolumeClaim"]
    (deployment,) = [item for item in ingress if item["kind"] == "Deployment"]
    for item in (claim, deployment):
        item["metadata"]["namespace"] = TARGET.namespace
    peer = manifest("peer-policy.yaml", "NetworkPolicy")["spec"]["podSelector"]
    pod_labels = deployment["spec"]["template"]["metadata"]["labels"]
    assert pod_labels == {
        **peer["matchLabels"],
        "app.kubernetes.io/instance": TARGET.release,
    }

    fake.apply(claim)
    with pytest.raises(MockTailnetError, match=claim["metadata"]["name"]):
        run_up(fake)
    del fake.objects[("persistentvolumeclaim", "apps", claim["metadata"]["name"])]
    run_up(fake)
    fake.apply(deployment)
    del fake.auth_keys[0]
    run_up(fake)
    name = deployment["metadata"]["name"]
    assert (
        f"rollout restart deployment/{name} --namespace {TARGET.namespace}"
        in fake.commands()
    )

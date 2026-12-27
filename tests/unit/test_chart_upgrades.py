"""What an upgrade keeps and restarts; rendered against a fake API server, never deployed."""

import base64
import hashlib
import json
from pathlib import Path

import pytest

from tests.unit.test_chart_contracts import (
    FULLNAME,
    SUBSTRATE,
    FakeCluster,
    Setting,
    chart_path,
    cluster,
    pod_template,
    render,
    resource,
    workload,
)

__all__ = ["cluster"]

DATA_CLAIM = f"{FULLNAME}-rustfs-data"
KEEP = "helm.sh/resource-policy"
ATEAPI = "raven-agent-substrate-ateapi"
DATABASE_SECRET = "agent-substrate.platform-db.credentials.postgresql.acid.zalan.do"


def encoded(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def store_secret(
    cluster: FakeCluster, name: str, data: dict[str, str], version: str
) -> None:
    cluster.objects["Secret", name] = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "resourceVersion": version},
        "data": {key: encoded(value) for key, value in data.items()},
    }


def test_the_data_volume_claim_is_kept(chart_dir: str) -> None:
    claim = resource(render(Path(chart_dir)), "PersistentVolumeClaim", DATA_CLAIM)
    assert claim["metadata"]["annotations"][KEEP] == "keep"


def test_the_workload_namespace_is_kept(chart_dir: str) -> None:
    documents = render(chart_path(chart_dir, SUBSTRATE))
    namespace = resource(documents, "Namespace", "agent-workloads")
    assert namespace["metadata"]["annotations"][KEEP] == "keep"


@pytest.mark.parametrize(
    ("setting", "restarted"),
    [
        ("secrets.litellmMasterKey", "litellm"),
        ("secrets.langfuseNextauthSecret", "langfuse"),
        ("secrets.langfuseSalt", "langfuse"),
    ],
)
def test_only_the_readers_of_a_changed_secret_restart(
    chart_dir: str, cluster: FakeCluster, setting: str, restarted: str
) -> None:
    chart = Path(chart_dir)
    enabled: dict[str, Setting] = {"litellm.enabled": True}
    offline = render(chart, enabled)
    installed = cluster.upgrade(chart, enabled)
    unchanged = cluster.upgrade(chart, enabled)
    changed = cluster.upgrade(chart, {**enabled, setting: "rotated"})
    for name in ("litellm", "langfuse"):
        template = pod_template(installed, workload(name))
        assert pod_template(offline, workload(name)) == template
        assert pod_template(unchanged, workload(name)) == template
        differs = pod_template(changed, workload(name)) != template
        assert differs == (name == restarted), name


def test_a_provider_key_in_the_live_secret_does_not_split_the_litellm_checksum(
    chart_dir: str, cluster: FakeCluster
) -> None:
    """An offline render cannot see such a key, so it must not decide about a restart."""
    chart = Path(chart_dir)
    enabled: dict[str, Setting] = {"litellm.enabled": True}
    name = workload("litellm")
    cluster.upgrade(chart, enabled)
    live = cluster.objects["Secret", f"{FULLNAME}-secrets"]
    live["data"]["OPENAI_API_KEY"] = encoded("provider")
    backed = render(chart, enabled, kubeconfig=cluster.kubeconfig)
    assert pod_template(backed, name) == pod_template(render(chart, enabled), name)


@pytest.mark.parametrize("value", [None, True, False])
def test_node_eligibility_check_follows_its_value(
    chart_dir: str, value: bool | None
) -> None:
    settings: dict[str, Setting] = {"sandboxedContainers.enabled": True}
    if value is not None:
        settings["sandboxedContainers.checkNodeEligibility"] = value
    documents = render(Path(chart_dir), settings)
    config = resource(documents, "KataConfig", "cluster-kataconfig")
    assert config["spec"]["checkNodeEligibility"] is (value is not False)


def test_ateapi_restarts_only_when_the_database_password_changes(
    chart_dir: str, cluster: FakeCluster
) -> None:
    substrate = chart_path(chart_dir, SUBSTRATE)
    offline = pod_template(render(substrate), ATEAPI)
    assert "checksum/database" not in offline["metadata"]["annotations"]

    credential = {"username": "agent_substrate", "password": "old"}
    store_secret(cluster, DATABASE_SECRET, credential, "1")
    installed = cluster.upgrade(substrate, {})
    store_secret(cluster, DATABASE_SECRET, {**credential, "unrelated": "x"}, "2")
    unchanged = cluster.upgrade(substrate, {})
    assert pod_template(unchanged, ATEAPI) == pod_template(installed, ATEAPI)

    store_secret(cluster, DATABASE_SECRET, {**credential, "password": "new"}, "3")
    changed = cluster.upgrade(substrate, {})
    assert pod_template(changed, ATEAPI) != pod_template(installed, ATEAPI)
    controller = "raven-agent-substrate-atecontroller"
    assert pod_template(changed, controller) == pod_template(installed, controller)


def data_order(plain: dict[str, str]) -> list[str]:
    """The Langfuse values in the order in which its template lists them."""
    keys = ("nextauth-secret", "salt")
    return [plain[key] for key in keys if key in plain]


def test_the_new_checksums_are_not_fast_hashes(
    chart_dir: str, cluster: FakeCluster
) -> None:
    """Whoever reads a Deployment could otherwise test guesses of a weak secret offline."""
    credential = {"username": "agent_substrate", "password": "weak"}
    store_secret(cluster, DATABASE_SECRET, credential, "1")
    substrate = cluster.upgrade(chart_path(chart_dir, SUBSTRATE), {})
    platform = cluster.upgrade(Path(chart_dir), {"litellm.enabled": True})
    stored = cluster.objects
    assert data_order({"salt": "s", "nextauth-secret": "n"}) == ["n", "s"]
    for documents, deployment, annotation, secret in (
        (substrate, ATEAPI, "checksum/database", DATABASE_SECRET),
        (platform, workload("litellm"), "checksum/secrets", f"{FULLNAME}-secrets"),
        (
            platform,
            workload("langfuse"),
            "checksum/secrets",
            f"{FULLNAME}-langfuse-secret",
        ),
    ):
        annotations = pod_template(documents, deployment)["metadata"]["annotations"]
        data = stored["Secret", secret]["data"]
        plain = {key: base64.b64decode(value).decode() for key, value in data.items()}
        # Also the exact inputs of the platform templates: one string, and a list.
        inputs = (data, plain, *plain.values(), list(data_order(plain)))
        fast = {
            hashlib.sha256(
                json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
            ).hexdigest()
            for value in inputs
        }
        assert len(annotations[annotation]) == 64
        assert annotations[annotation] not in fast

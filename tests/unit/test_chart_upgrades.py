"""What an upgrade keeps and restarts; rendered against a fake API server, never deployed."""

import base64
import hashlib
import json
from pathlib import Path

import pytest

from tests.unit.test_chart_contracts import (
    FULLNAME,
    KATA_RESOURCES,
    SUBSTRATE,
    FakeCluster,
    Setting,
    chart_path,
    cluster,
    helm_template,
    pod_template,
    render,
    render_error,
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


KATA_ANNOTATE_TARGETS = (
    "namespace/openshift-sandboxed-containers-operator",
    "kataconfig.kataconfiguration.openshift.io/cluster-kataconfig",
    "operatorgroup.operators.coreos.com/openshift-sandboxed-containers-operator",
    "subscription.operators.coreos.com/sandboxed-containers-operator",
    f"{KEEP}=keep",
)


def test_fake_cluster_fails_lookup_on_unserved_kind(
    tmp_path: Path, cluster: FakeCluster
) -> None:
    probe_chart = tmp_path / "probe-chart"
    (probe_chart / "templates").mkdir(parents=True)
    (probe_chart / "Chart.yaml").write_text(
        "apiVersion: v2\nname: probe\nversion: 0.1.0\n", encoding="utf-8"
    )
    (probe_chart / "templates" / "lookup.yaml").write_text(
        '{{- $_ := lookup "kataconfiguration.openshift.io/v1" "KataConfig" "" "cluster-kataconfig" -}}\n',
        encoding="utf-8",
    )
    result = helm_template(
        probe_chart, without_recipients=True, kubeconfig=cluster.kubeconfig
    )
    assert result.returncode != 0


def test_default_render_succeeds_against_cluster_without_kata_apis(
    chart_dir: str, cluster: FakeCluster
) -> None:
    documents = cluster.upgrade(Path(chart_dir), {})
    rendered_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in documents}
    assert not (set(KATA_RESOURCES) & rendered_ids)
    assert ("kataconfiguration.openshift.io/v1", "KataConfig") not in cluster.kinds
    assert ("operators.coreos.com/v1", "OperatorGroup") not in cluster.kinds
    assert ("operators.coreos.com/v1alpha1", "Subscription") not in cluster.kinds


def test_upgrade_with_kata_off_refuses_unannotated_live_kata_objects(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {"sandboxedContainers.enabled": True})
    for identity in KATA_RESOURCES:
        cluster.objects[identity]["metadata"].get("annotations", {}).pop(KEEP, None)

    error = render_error(chart, kubeconfig=cluster.kubeconfig)
    assert "kubectl annotate" in error
    for token in KATA_ANNOTATE_TARGETS:
        assert token in error, token
    for kind, name in KATA_RESOURCES:
        assert f"{kind}/{name}" in error
    assert "stays in place" in error

    # Keeping Kata enabled still upgrades cleanly when live objects lack the keep annotation.
    enabled = render(
        chart, {"sandboxedContainers.enabled": True}, kubeconfig=cluster.kubeconfig
    )
    for kind, name in KATA_RESOURCES:
        assert resource(enabled, kind, name)["metadata"]["annotations"][KEEP] == "keep"


@pytest.mark.parametrize("missing", KATA_RESOURCES)
def test_upgrade_with_kata_off_refuses_when_only_one_object_lacks_keep(
    chart_dir: str, cluster: FakeCluster, missing: tuple[str, str]
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {"sandboxedContainers.enabled": True})
    for identity in KATA_RESOURCES:
        cluster.objects[identity]["metadata"].setdefault("annotations", {})[KEEP] = (
            "keep"
        )
    cluster.objects[missing]["metadata"]["annotations"].pop(KEEP)

    error = render_error(chart, kubeconfig=cluster.kubeconfig)
    assert "kubectl annotate" in error
    assert f"{missing[0]}/{missing[1]}" in error

    # A resource-policy value other than exact "keep" is also refused.
    cluster.objects[missing]["metadata"]["annotations"][KEEP] = "delete"
    error_wrong = render_error(chart, kubeconfig=cluster.kubeconfig)
    assert f"{missing[0]}/{missing[1]}" in error_wrong


def test_upgrade_with_kata_off_succeeds_when_all_four_objects_are_kept(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {"sandboxedContainers.enabled": True})
    for identity in KATA_RESOURCES:
        assert cluster.objects[identity]["metadata"]["annotations"][KEEP] == "keep"

    upgraded = cluster.upgrade(chart, {})
    rendered_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in upgraded}
    assert not (set(KATA_RESOURCES) & rendered_ids)
    for identity in KATA_RESOURCES:
        assert identity in cluster.objects


@pytest.mark.parametrize(
    "change",
    ["other-release", "other-namespace", "unmanaged", "other-manager"],
)
def test_upgrade_with_kata_off_ignores_kata_objects_of_another_release(
    chart_dir: str, cluster: FakeCluster, change: str
) -> None:
    chart = Path(chart_dir)
    cluster.upgrade(chart, {"sandboxedContainers.enabled": True})
    for identity in KATA_RESOURCES:
        meta = cluster.objects[identity]["metadata"]
        meta.get("annotations", {}).pop(KEEP, None)
        if change == "other-release":
            meta["annotations"]["meta.helm.sh/release-name"] = "other-release"
        elif change == "other-namespace":
            meta["annotations"]["meta.helm.sh/release-namespace"] = "other-ns"
        elif change == "other-manager":
            meta.setdefault("labels", {})["app.kubernetes.io/managed-by"] = "kustomize"
        else:
            meta.get("labels", {}).pop("app.kubernetes.io/managed-by", None)

    documents = render(chart, kubeconfig=cluster.kubeconfig)
    rendered_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in documents}
    assert not (set(KATA_RESOURCES) & rendered_ids)


def test_upgrade_with_kata_off_checks_partial_crds_without_failing_discovery(
    chart_dir: str, cluster: FakeCluster
) -> None:
    chart = Path(chart_dir)
    # Seed the non-Kata platform kinds, then plant only an unannotated Kata Namespace.
    cluster.upgrade(chart, {})
    cluster.store(
        [
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "openshift-sandboxed-containers-operator"},
            }
        ]
    )
    error = render_error(chart, kubeconfig=cluster.kubeconfig)
    assert "Namespace/openshift-sandboxed-containers-operator" in error

    # Once annotated keep, render succeeds even with no OLM/Kata CRDs served.
    cluster.objects["Namespace", "openshift-sandboxed-containers-operator"]["metadata"][
        "annotations"
    ][KEEP] = "keep"
    documents = render(chart, kubeconfig=cluster.kubeconfig)
    rendered_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in documents}
    assert not (set(KATA_RESOURCES) & rendered_ids)

    # Serving OLM CRDs without KataConfig CRD (standard OpenShift without Kata) works too.
    cluster.kinds.add(("operators.coreos.com/v1", "OperatorGroup"))
    cluster.kinds.add(("operators.coreos.com/v1alpha1", "Subscription"))
    for crd in (
        "operatorgroups.operators.coreos.com",
        "subscriptions.operators.coreos.com",
    ):
        cluster.objects["CustomResourceDefinition", crd] = {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": crd},
        }
    documents = render(chart, kubeconfig=cluster.kubeconfig)
    rendered_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in documents}
    assert not (set(KATA_RESOURCES) & rendered_ids)

    # Serving KataConfig CRD as well checks KataConfig without failing discovery.
    cluster.kinds.add(("kataconfiguration.openshift.io/v1", "KataConfig"))
    cluster.objects[
        "CustomResourceDefinition", "kataconfigs.kataconfiguration.openshift.io"
    ] = {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "kataconfigs.kataconfiguration.openshift.io"},
    }
    cluster.store(
        [
            {
                "apiVersion": "kataconfiguration.openshift.io/v1",
                "kind": "KataConfig",
                "metadata": {"name": "cluster-kataconfig"},
            }
        ]
    )
    error_kata = render_error(chart, kubeconfig=cluster.kubeconfig)
    assert "KataConfig/cluster-kataconfig" in error_kata
    cluster.objects["KataConfig", "cluster-kataconfig"]["metadata"]["annotations"][
        KEEP
    ] = "keep"
    documents = render(chart, kubeconfig=cluster.kubeconfig)
    rendered_ids = {(doc["kind"], doc["metadata"]["name"]) for doc in documents}
    assert not (set(KATA_RESOURCES) & rendered_ids)

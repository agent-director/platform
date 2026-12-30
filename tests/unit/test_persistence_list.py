"""Every store that the charts declare has a decided fate in ``persistence.toml``.

A database, volume, bucket or Secret that is not on the list could be missing from every
backup without anyone noticing. These tests render the charts and never deploy.
"""

import ast
import copy
import re
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from tests.integration.conftest import REPO_ROOT
from tests.integration.persistence import (
    CHART_KINDS,
    PROOF_DIRECTORY,
    STORES_FILE,
    Entry,
    Store,
    StoreListError,
    in_a_namespace,
    read_stores,
    runtime_stores_without_entry,
    undecided,
)
from tests.unit.test_chart_contracts import Manifest
from tests.unit.test_integration_coverage import (
    ci_profile,
    integration_commands,
    recorded_upgrade,
    render_charts,
)
from tests.unit.test_release_contracts import all_pod_templates

BUCKET_JOB = "rustfs-bucket-init"
# The operator makes one Secret per database role. They count as one store.
DATABASE_ROLE = re.compile(
    r"^[a-z0-9-]+(\..+\.credentials\.postgresql\.acid\.zalan\.do)$"
)
# Kinds of object that chart_stores reads.
STORING_KINDS = {
    *("CronJob", "DaemonSet", "Deployment", "Job", "Pod", "StatefulSet"),
    *("PersistentVolumeClaim", "Secret", "ServiceAccount", "postgresql"),
}
# Kinds that neither hold data nor create something that does.
STORELESS_KINDS = {
    *("ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"),
    *("ConfigMap", "Namespace", "NetworkPolicy", "Service"),
    *("KataConfig", "OperatorGroup", "Subscription"),
    *("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"),
}

# Types of pod volume that pod_stores reads, and those that hold nothing of their own.
KNOWN_VOLUMES = {
    *("hostPath", "persistentVolumeClaim", "secret", "projected"),
    *("configMap", "downwardAPI", "emptyDir"),
}


def secret_references(node: Any) -> Iterator[tuple[str, set[str], bool]]:
    """Each Secret that a pod names, the keys it reads, and whether the pod needs it."""
    if isinstance(node, list):
        for item in node:
            yield from secret_references(item)
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if key == "imagePullSecrets":
            yield from ((item["name"], set(), True) for item in value or [])
        elif key in ("secretKeyRef", "secretRef", "nodePublishSecretRef", "secret"):
            if value:
                items = [value, *(value.get("items") or [])]
                # A volume says secretName, everything else says name.
                yield (
                    value.get("secretName") or value["name"],
                    {item["key"] for item in items if "key" in item},
                    not value.get("optional"),
                )
        else:
            yield from secret_references(value)


def secret_stores(
    pod: Manifest, namespace: str, rendered: dict[Store, set[str]]
) -> Iterator[Store]:
    """The Secrets that a pod needs, and the keys that it reads and no chart writes.

    A missing optional Secret is not reported. A missing key of a Secret that a chart
    renders is, also an optional one: only a person can have added it.
    """
    for name, keys, needed in secret_references(pod):
        store = Store("secret", DATABASE_ROLE.sub(r"<role>\1", name), namespace)
        if store in rendered:
            yield from (
                replace(store, name=f"{name}/{key}") for key in keys - rendered[store]
            )
        elif needed:
            yield store


def database_stores(document: Manifest) -> Iterator[Store]:
    """What the operator makes from a ``postgresql`` object, and the Secret it needs."""
    metadata, spec = document["metadata"], document["spec"]
    for field in ("databases", "preparedDatabases"):
        yield from (Store("database", database) for database in spec.get(field) or {})
    if "volume" in spec:
        yield Store("volume", f"pgdata-{metadata['name']}-<n>", metadata["namespace"])
    if certificate := (spec.get("tls") or {}).get("secretName"):
        yield Store("secret", certificate, metadata["namespace"])


def pod_stores(
    pod: Manifest, namespace: str, rendered: dict[Store, set[str]]
) -> Iterator[Store]:
    yield from secret_stores(pod, namespace, rendered)
    for volume in pod.get("volumes") or []:
        if "hostPath" in volume:
            yield Store("volume", volume["hostPath"]["path"])
        if "persistentVolumeClaim" in volume:
            claim = volume["persistentVolumeClaim"]["claimName"]
            yield Store("volume", claim, namespace)


def unknown_types(documents: list[Manifest]) -> set[str]:
    """Kinds of object and of pod volume that may store something nobody reads."""
    volumes = {
        kind
        for template in all_pod_templates(documents)
        for volume in template["spec"].get("volumes") or []
        for kind in volume.keys() - {"name"} - KNOWN_VOLUMES
    }
    kinds = {item["kind"] for item in documents} - STORING_KINDS - STORELESS_KINDS
    return kinds | {f"volume type {kind}" for kind in volumes}


def chart_stores(documents: list[Manifest]) -> set[Store]:
    """Everything that holds data in the rendered ``documents``, or that they need."""
    rendered = {
        Store(
            "secret", document["metadata"]["name"], document["metadata"]["namespace"]
        ): {*document.get("data", {}), *document.get("stringData", {})}
        for document in documents
        if document["kind"] == "Secret"
    }
    stores = set(rendered)
    for document in documents:
        kind = document["kind"]
        name, namespace = (
            document["metadata"]["name"],
            document["metadata"]["namespace"],
        )
        if kind == "postgresql":
            stores.update(database_stores(document))
        elif kind == "PersistentVolumeClaim":
            stores.add(Store("volume", name, namespace))
        elif kind == "ServiceAccount":
            stores |= {
                Store("secret", item["name"], namespace)
                for item in document.get("imagePullSecrets") or []
            }
        elif kind == "StatefulSet":
            stores |= {
                Store("volume", f"{claim['metadata']['name']}-{name}-<n>", namespace)
                for claim in document["spec"].get("volumeClaimTemplates") or []
            }
        for template in all_pod_templates([document]):
            stores.update(pod_stores(template["spec"], namespace, rendered))
            if kind == "Job" and name.endswith(BUCKET_JOB):
                stores |= {
                    Store("bucket", variable["value"])
                    for container in template["spec"]["containers"]
                    for variable in container.get("env") or []
                    if variable["name"] == "BUCKET"
                    or variable["name"].endswith("_BUCKET")
                }
    return stores


def proof_tests(root: Path) -> set[str]:
    """The names of the test functions in the recovery directory."""
    return {
        node.name
        for path in (root / PROOF_DIRECTORY).glob("*.py")
        for node in ast.parse(path.read_text(encoding="utf-8")).body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    }


def problems(
    documents: list[Manifest], entries: list[Entry], proofs: set[str]
) -> list[str]:
    stores = chart_stores(documents)
    listed = {
        entry.store: entry for entry in entries if entry.store.kind in CHART_KINDS
    }
    found: list[str] = []
    found += [
        f"{kind}: this guard does not know whether it stores something or creates "
        "something that does. Teach chart_stores to read it, or add it to STORELESS_KINDS "
        "or KNOWN_VOLUMES, all in tests/unit/test_persistence_list.py."
        for kind in sorted(unknown_types(documents))
    ]
    if missing := stores - listed.keys():
        found.append(undecided(missing))
    found += [
        f"{store}: listed in {STORES_FILE}, but no chart declares it by default. Remove "
        "its [[store]] entry, or correct the name."
        for store in sorted(listed.keys() - stores)
    ]
    found += [
        f"{entry.store}: its proof {entry.proof} in {STORES_FILE} is not a test in "
        f"{PROOF_DIRECTORY}. Name the test function that restores the store."
        for entry in entries
        if entry.proof is not None and entry.proof not in proofs
    ]
    return found


@pytest.fixture(scope="module")
def production(tmp_path_factory: pytest.TempPathFactory) -> list[Manifest]:
    """Every chart, rendered with its defaults under the names that ``deploy.sh`` uses."""
    commands = integration_commands(tmp_path_factory.mktemp("recorded"), ci_profile())
    charts, never_installed = render_charts(REPO_ROOT, commands)
    assert not never_installed, never_installed
    documents: list[Manifest] = []
    for chart in charts:
        upgrade = recorded_upgrade(commands, chart.name)
        assert upgrade is not None
        for document in chart.production:
            # Helm puts an object that names no namespace into that of its release.
            document["metadata"].setdefault("namespace", upgrade.namespace)
            documents.append(document)
    return documents


def test_every_store_of_the_charts_has_a_decided_fate(
    production: list[Manifest],
) -> None:
    found = problems(production, read_stores(), proof_tests(REPO_ROOT))
    assert not found, "\n\n" + "\n\n".join(found)


# --- Positive controls: each change makes the guard fail, for its own reason ----------


def pod_with(**spec: Any) -> Manifest:
    return {
        "kind": "Deployment",
        "metadata": {"name": "new", "namespace": "platform"},
        "spec": {"template": {"spec": {"containers": [], **spec}}},
    }


@pytest.mark.parametrize(
    ("document", "store"),
    [
        (
            {
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": "new", "namespace": "platform"},
                "spec": {},
            },
            "volume/new",
        ),
        (
            {"kind": "Secret", "metadata": {"name": "new", "namespace": "platform"}},
            "secret/new",
        ),
        (
            {
                "kind": "Secret",
                "metadata": {"name": "platform-secrets", "namespace": "elsewhere"},
            },
            "secret/platform-secrets",
        ),
        (
            {
                "kind": "StatefulSet",
                "metadata": {"name": "queue", "namespace": "platform"},
                "spec": {
                    "volumeClaimTemplates": [{"metadata": {"name": "data"}}],
                    "template": {"spec": {"containers": []}},
                },
            },
            "volume/data-queue-<n>",
        ),
        (
            pod_with(volumes=[{"name": "host", "hostPath": {"path": "/var/new"}}]),
            "volume//var/new",
        ),
        (
            pod_with(volumes=[{"name": "key", "secret": {"secretName": "volume-key"}}]),
            "secret/volume-key",
        ),
        (
            pod_with(
                volumes=[
                    {
                        "name": "keys",
                        "projected": {
                            "sources": [{"secret": {"name": "projected-key"}}]
                        },
                    }
                ]
            ),
            "secret/projected-key",
        ),
        (
            pod_with(
                initContainers=[
                    {"env": [{"valueFrom": {"secretKeyRef": {"name": "env-key"}}}]}
                ]
            ),
            "secret/env-key",
        ),
        (
            pod_with(containers=[{"envFrom": [{"secretRef": {"name": "from-key"}}]}]),
            "secret/from-key",
        ),
        (pod_with(imagePullSecrets=[{"name": "pull-key"}]), "secret/pull-key"),
        (
            pod_with(
                volumes=[
                    {"name": "own", "persistentVolumeClaim": {"claimName": "by-hand"}}
                ]
            ),
            "volume/by-hand",
        ),
        (
            {
                "kind": "CronJob",
                "metadata": {"name": "nightly", "namespace": "platform"},
                "spec": {
                    "jobTemplate": {
                        "spec": {
                            "template": {
                                "spec": {
                                    "containers": [
                                        {
                                            "envFrom": [
                                                {"secretRef": {"name": "cron-key"}}
                                            ]
                                        }
                                    ]
                                }
                            }
                        }
                    }
                },
            },
            "secret/cron-key",
        ),
        (
            {
                "kind": "ServiceAccount",
                "metadata": {"name": "puller", "namespace": "platform"},
                "imagePullSecrets": [{"name": "account-key"}],
            },
            "secret/account-key",
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_a_new_object_that_stores_something_is_reported(
    production: list[Manifest], document: Manifest, store: str
) -> None:
    (problem,) = problems([*production, document], read_stores(), set())
    kind, _, name = store.partition("/")
    assert f'[[store]]\nkind = "{kind}"\nname = "{name}"\n' in problem
    namespace = document["metadata"]["namespace"]
    assert (f'namespace = "{namespace}"' in problem) is not name.startswith("/")
    assert STORES_FILE in problem


def test_a_new_database_and_bucket_are_reported(production: list[Manifest]) -> None:
    documents = copy.deepcopy(production)
    (cluster,) = (item for item in documents if item["kind"] == "postgresql")
    cluster["spec"]["databases"]["ledger"] = "platform"
    cluster["spec"]["preparedDatabases"] = {"prepared": {}}
    cluster["spec"]["tls"] = {"secretName": "own-certificate"}
    (job,) = (
        item
        for item in documents
        if item["kind"] == "Job" and item["metadata"]["name"].endswith(BUCKET_JOB)
    )
    job["spec"]["template"]["spec"]["containers"][0]["env"].append(
        {"name": "RESULTS_BUCKET", "value": "results"}
    )
    (problem,) = problems(documents, read_stores(), set())
    assert 'kind = "database"\nname = "ledger"' in problem
    assert 'kind = "database"\nname = "prepared"' in problem
    assert 'kind = "secret"\nname = "own-certificate"' in problem
    assert 'kind = "bucket"\nname = "results"' in problem


def test_an_optional_secret_needs_no_entry(production: list[Manifest]) -> None:
    reference = {"secretKeyRef": {"name": "maybe", "optional": True}}
    document = pod_with(containers=[{"env": [{"valueFrom": reference}]}])
    assert problems([*production, document], read_stores(), set()) == []


def test_a_key_that_no_chart_writes_is_reported(production: list[Manifest]) -> None:
    reference = {"name": "platform-secrets", "key": "MANUAL", "optional": True}
    document = pod_with(
        containers=[{"env": [{"valueFrom": {"secretKeyRef": reference}}]}]
    )
    (problem,) = problems([*production, document], read_stores(), set())
    assert 'name = "platform-secrets/MANUAL"' in problem


def test_a_kind_that_the_guard_does_not_know_is_reported(
    production: list[Manifest],
) -> None:
    metadata = {"name": "new", "namespace": "platform"}
    for kind in ("PersistentVolume", "ObjectBucketClaim", "ExternalSecret"):
        document = {"kind": kind, "metadata": metadata}
        (problem,) = problems([*production, document], read_stores(), set())
        assert problem.startswith(f"{kind}: this guard does not know")


@pytest.mark.parametrize("kind", ["nfs", "iscsi", "csi", "azureFile", "ephemeral"])
def test_a_volume_type_that_the_guard_does_not_know_is_reported(
    production: list[Manifest], kind: str
) -> None:
    document = pod_with(volumes=[{"name": "new", kind: {}}])
    (problem,) = problems([*production, document], read_stores(), set())
    assert problem.startswith(f"volume type {kind}: this guard does not know")


def test_the_secret_of_a_csi_driver_is_read() -> None:
    driver = {"driver": "d", "nodePublishSecretRef": {"name": "driver-key"}}
    document = pod_with(volumes=[{"name": "new", "csi": driver}])
    assert chart_stores([document]) == {Store("secret", "driver-key", "platform")}


def test_the_database_credentials_count_as_one_store() -> None:
    suffix = ".db.credentials.postgresql.acid.zalan.do"
    references = [
        {"secretKeyRef": {"name": f"{role}{suffix}"}} for role in ("reader", "writer")
    ]
    document = pod_with(
        containers=[{"env": [{"valueFrom": item} for item in references]}]
    )
    assert chart_stores([document]) == {Store("secret", f"<role>{suffix}", "platform")}


def write_entry(directory: Path, **changes: str | None) -> Path:
    """A list with one valid entry, changed by ``changes``. None removes a field."""
    kind, name = changes.get("kind", "bucket"), changes.get("name", "results")
    fields = {
        "namespace": "platform" if in_a_namespace(str(kind), str(name)) else None,
        "kind": "bucket",
        "name": "results",
        "fate": "lost",
        "reason": "r",
        "owner": "4.2",
        **changes,
    }
    path = directory / "persistence.toml"
    path.write_text(
        "[[store]]\n"
        + "".join(
            f'{name} = "{value}"\n'
            for name, value in fields.items()
            if value is not None
        ),
        encoding="utf-8",
    )
    return path


@pytest.mark.parametrize("kind", CHART_KINDS)
def test_a_stale_entry_is_reported(
    production: list[Manifest], tmp_path: Path, kind: str
) -> None:
    stale = read_stores(write_entry(tmp_path, kind=kind, name="gone"))
    (problem,) = problems(production, [*read_stores(), *stale], set())
    assert problem.startswith(f"{stale[0].store}: listed in {STORES_FILE}, but no")


def test_a_proof_must_be_a_test_of_the_recovery_directory(
    production: list[Manifest], tmp_path: Path
) -> None:
    directory = tmp_path / PROOF_DIRECTORY
    directory.mkdir(parents=True)
    (directory / "test_restore.py").write_text(
        "def test_restores():\n    pass\n\n\ndef helper():\n    pass\n",
        encoding="utf-8",
    )
    proofs = proof_tests(tmp_path)
    assert proofs == {"test_restores"}
    for proof, reported in (("test_restores", 0), ("test_gone", 1), ("helper", 1)):
        entry = read_stores(
            write_entry(tmp_path, kind="runtime-secret", fate="restored", proof=proof)
        )
        found = problems(production, [*read_stores(), *entry], proofs)
        assert len(found) == reported, proof
        assert all(proof in problem for problem in found)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"reason": None}, "missing reason"),
        ({"reason": " "}, "reason must be one line"),
        ({"owner": None}, "missing owner"),
        ({"owner": "someone"}, "owner is not a roadmap item"),
        ({"note": "n"}, "unknown field note"),
        ({"kind": "queue"}, "kind must be one of"),
        ({"fate": "maybe"}, "fate must be one of"),
        ({"fate": "restored"}, "needs either proof or proof_pending"),
        ({"proof": "test_x"}, "no other store may have one"),
        (
            {"fate": "restored", "proof": "test_x", "proof_pending": "recovery job"},
            "needs either proof or proof_pending",
        ),
        (
            {"fate": "restored", "proof_pending": "later"},
            "proof_pending must be 'recovery job'",
        ),
        ({"name": "result*"}, "may vary only in <n>"),
        ({"kind": "runtime-secret", "name": "cred-<any>"}, "may vary only in <n>"),
        ({"kind": "secret", "namespace": None}, "needs a namespace"),
        ({"namespace": "platform"}, "no other store has one"),
        (
            {"kind": "volume", "fate": "restored", "proof": "test_x"},
            "no backup holds a volume",
        ),
    ],
)
def test_a_malformed_entry_is_refused(
    tmp_path: Path, changes: dict[str, str | None], message: str
) -> None:
    with pytest.raises(StoreListError, match=message) as raised:
        read_stores(write_entry(tmp_path, **changes))
    assert "persistence.toml: [[store]] #1" in str(raised.value)


def test_a_store_listed_twice_is_refused(tmp_path: Path) -> None:
    path = write_entry(tmp_path)
    path.write_text(2 * path.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(StoreListError, match="listed twice"):
        read_stores(path)


def test_an_entry_covers_only_the_live_stores_of_its_kind_and_name(
    tmp_path: Path,
) -> None:
    (pattern,) = read_stores(
        write_entry(tmp_path, kind="runtime-secret", name="cred-<id>")
    )
    credential = Store("secret", "cred-" + "a" * 24, "platform")
    assert pattern.covers(credential)
    assert not pattern.covers(replace(credential, namespace="elsewhere"))
    assert not pattern.covers(replace(credential, kind="volume"))
    assert not pattern.covers(replace(credential, name="cred-unrelated-service"))
    (claim,) = read_stores(write_entry(tmp_path, kind="volume", name="data-<n>"))
    assert claim.covers(Store("volume", "data-0", "platform"))
    assert not claim.covers(Store("volume", "data", "platform"))
    assert not claim.covers(Store("volume", "data-new", "platform"))


def test_the_database_that_an_upgrade_leaves_behind_has_a_decided_fate() -> None:
    """The chart no longer declares it, but an upgraded cluster keeps it until it is dropped."""
    left_behind = {
        Store("database", "langfuse"),
        Store(
            "secret",
            "langfuse.platform-db.credentials.postgresql.acid.zalan.do",
            "platform",
        ),
    }
    assert runtime_stores_without_entry(left_behind, read_stores()) == set()


def test_a_live_store_without_an_entry_is_reported_as_a_runtime_store() -> None:
    listed = Store("secret", "platform-secrets", "platform")
    elsewhere, unknown = replace(listed, namespace="new"), Store("bucket", "unknown")
    missing = runtime_stores_without_entry([listed, elsewhere, unknown], read_stores())
    assert missing == {
        Store("runtime-secret", "platform-secrets", "new"),
        Store("runtime-bucket", "unknown"),
    }
    assert 'kind = "runtime-bucket"\nname = "unknown"' in undecided(missing)

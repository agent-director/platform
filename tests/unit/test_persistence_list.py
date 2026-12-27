"""Every store that the charts declare has a decided fate in ``persistence.toml``.

A database, volume, bucket or Secret that is not on the list could be missing from every
backup without anyone noticing. These tests render the charts and never deploy.
"""

import ast
import copy
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.integration.conftest import REPO_ROOT
from tests.integration.persistence import (
    CHART_KINDS,
    DATABASE_CREDENTIALS,
    NUMBERED,
    PROOF_DIRECTORY,
    STORES_FILE,
    Entry,
    Store,
    StoreListError,
    read_stores,
    runtime_stores_without_entry,
    undecided,
)
from tests.unit.test_chart_contracts import Manifest
from tests.unit.test_integration_coverage import (
    ci_profile,
    integration_commands,
    render_charts,
)
from tests.unit.test_release_contracts import all_pod_templates

BUCKET_JOB = "rustfs-bucket-init"


def secret_references(node: Any) -> Iterator[str]:
    """The Secrets that a pod cannot start without, in every way that a pod names one."""
    if isinstance(node, list):
        for item in node:
            yield from secret_references(item)
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        if key == "imagePullSecrets":
            yield from (item["name"] for item in value or [])
        elif key in ("secretKeyRef", "secretRef", "nodePublishSecretRef", "secret"):
            # A volume says secretName, everything else says name.
            if value and not value.get("optional"):
                yield value.get("secretName") or value["name"]
        else:
            yield from secret_references(value)


def database_stores(document: Manifest) -> Iterator[Store]:
    """What the operator makes from a ``postgresql`` object, and the Secret it needs."""
    name, spec = document["metadata"]["name"], document["spec"]
    for field in ("databases", "preparedDatabases"):
        yield from (Store("database", database) for database in spec.get(field) or {})
    if "volume" in spec:
        yield Store("volume", f"pgdata-{name}{NUMBERED}")
    if certificate := (spec.get("tls") or {}).get("secretName"):
        yield Store("secret", certificate)


def chart_stores(documents: list[Manifest]) -> set[Store]:
    """Everything that holds data in the rendered ``documents``, or that they need."""
    stores: set[Store] = set()
    for document in documents:
        kind, name = document["kind"], document["metadata"]["name"]
        if kind == "postgresql":
            stores.update(database_stores(document))
        elif kind == "PersistentVolumeClaim":
            stores.add(Store("volume", name))
        elif kind == "Secret":
            stores.add(Store("secret", name))
        elif kind == "ServiceAccount":
            stores |= {
                Store("secret", item["name"])
                for item in document.get("imagePullSecrets") or []
            }
        elif kind == "StatefulSet":
            stores |= {
                Store("volume", f"{claim['metadata']['name']}-{name}{NUMBERED}")
                for claim in document["spec"].get("volumeClaimTemplates") or []
            }
        for template in all_pod_templates([document]):
            pod = template["spec"]
            stores |= {
                Store("volume", volume["hostPath"]["path"])
                for volume in pod.get("volumes") or []
                if "hostPath" in volume
            }
            stores |= {
                Store("volume", volume["persistentVolumeClaim"]["claimName"])
                for volume in pod.get("volumes") or []
                if "persistentVolumeClaim" in volume
            }
            stores |= {
                Store(
                    "secret",
                    DATABASE_CREDENTIALS
                    if secret.endswith(DATABASE_CREDENTIALS[1:])
                    else secret,
                )
                for secret in secret_references(pod)
            }
            if kind == "Job" and name.endswith(BUCKET_JOB):
                stores |= {
                    Store("bucket", variable["value"])
                    for container in pod["containers"]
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
    return [document for chart in charts for document in chart.production]


def test_every_store_of_the_charts_has_a_decided_fate(
    production: list[Manifest],
) -> None:
    found = problems(production, read_stores(), proof_tests(REPO_ROOT))
    assert not found, "\n\n" + "\n\n".join(found)


# --- Positive controls: each change makes the guard fail, for its own reason ----------


def pod_with(**spec: Any) -> Manifest:
    return {
        "kind": "Deployment",
        "metadata": {"name": "new"},
        "spec": {"template": {"spec": {"containers": [], **spec}}},
    }


@pytest.mark.parametrize(
    ("document", "store"),
    [
        (
            {"kind": "PersistentVolumeClaim", "metadata": {"name": "new"}, "spec": {}},
            "volume/new",
        ),
        ({"kind": "Secret", "metadata": {"name": "new"}}, "secret/new"),
        (
            {
                "kind": "StatefulSet",
                "metadata": {"name": "queue"},
                "spec": {
                    "volumeClaimTemplates": [{"metadata": {"name": "data"}}],
                    "template": {"spec": {"containers": []}},
                },
            },
            "volume/data-queue-*",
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
                    {
                        "name": "csi",
                        "csi": {"nodePublishSecretRef": {"name": "driver-key"}},
                    }
                ]
            ),
            "secret/driver-key",
        ),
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
                "metadata": {"name": "nightly"},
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
                "metadata": {"name": "puller"},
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
    assert f'[[store]]\nkind = "{kind}"\nname = "{name}"\nfate = ""' in problem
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


def test_the_database_credentials_count_as_one_store() -> None:
    references = [
        {"secretKeyRef": {"name": f"{role}.db{DATABASE_CREDENTIALS[1:]}"}}
        for role in ("reader", "writer")
    ]
    document = pod_with(
        containers=[{"env": [{"valueFrom": item} for item in references]}]
    )
    assert chart_stores([document]) == {Store("secret", DATABASE_CREDENTIALS)}


def write_entry(directory: Path, **changes: str | None) -> Path:
    """A list with one valid entry, changed by ``changes``. None removes a field."""
    fields = {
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
    assert problem.startswith(f"{kind}/gone: listed in {STORES_FILE}, but no chart")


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
        ({"name": "result*"}, "may be a pattern"),
        ({"kind": "runtime-secret", "name": "*"}, "may be a pattern"),
        ({"kind": "runtime-secret", "name": "a*b"}, "may be a pattern"),
    ],
)
def test_a_malformed_entry_is_refused(
    tmp_path: Path, changes: dict[str, str | None], message: str
) -> None:
    with pytest.raises(StoreListError, match=message.replace("*", r"\*")) as raised:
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
        write_entry(tmp_path, kind="runtime-secret", name="cred-*")
    )
    assert pattern.covers(Store("secret", "cred-1"))
    assert not pattern.covers(Store("secret", "credential"))
    assert not pattern.covers(Store("volume", "cred-1"))
    (claim,) = read_stores(write_entry(tmp_path, kind="volume", name="data"))
    assert claim.covers(Store("volume", "data"))
    assert not claim.covers(Store("volume", "data-0"))
    (numbered,) = read_stores(write_entry(tmp_path, kind="volume", name="data-*"))
    assert numbered.covers(Store("volume", "data-0"))
    assert not numbered.covers(Store("volume", "data-new"))
    (bucket,) = read_stores(write_entry(tmp_path, kind="bucket", name="data"))
    assert not bucket.covers(Store("bucket", "data-0"))


def test_a_live_store_without_an_entry_is_reported_as_a_runtime_store() -> None:
    listed, unknown = Store("secret", "platform-secrets"), Store("bucket", "unknown")
    missing = runtime_stores_without_entry([listed, unknown], read_stores())
    assert missing == {Store("runtime-bucket", "unknown")}
    assert 'kind = "runtime-bucket"\nname = "unknown"' in undecided(missing)

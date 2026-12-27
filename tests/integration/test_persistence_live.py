"""Everything that a running platform stores has a decided fate in ``persistence.toml``.

``tests/unit/test_persistence_list.py`` checks what the charts declare. Only a cluster shows
what the platform and its operators create while they run.
"""

import json
import re
from pathlib import Path

import pytest

from tests.integration.conftest import DatabaseEndpoint, IntegrationEnvironment
from tests.integration.persistence import (
    Store,
    read_stores,
    runtime_stores_without_entry,
    undecided,
)
from tests.integration.test_smoke import (
    S3_CLIENT_PRELUDE,
    _run_python_in_migrator_image,
)

# The mock tailnet is a test tool that no chart installs and no production cluster has.
TEST_TOOLS = {"mock-tailnet"}
# Namespaces whose Secrets and host paths belong to Kubernetes and to kind.
CLUSTER_NAMESPACES = {
    "kube-node-lease",
    "kube-public",
    "kube-system",
    "local-path-storage",
}
# Helm's record of a release.
HELM_RELEASE = "helm.sh/release.v1"
# PostgreSQL creates this one for maintenance connections, in every cluster.
MAINTENANCE_DATABASE = "postgres"


@pytest.fixture(autouse=True)
def default_names(integration_env: IntegrationEnvironment) -> None:
    """The list has the names of a default installation, which CI always uses."""
    contract = integration_env.contract
    if (contract.release, contract.namespace) != ("platform", "platform") or (
        contract.substrate_release,
        contract.substrate_namespace,
    ) != ("agent-substrate", "agent-substrate"):
        pytest.skip("persistence.toml names the stores of a default installation")


def assert_decided(stores: set[Store]) -> None:
    missing = runtime_stores_without_entry(stores, read_stores())
    assert not missing, undecided(missing)


def listing(
    integration_env: IntegrationEnvironment, resource: str, *columns: str
) -> list[list[str]]:
    """The ``columns`` of every object, as kubectl prints them. Secrets keep their content."""
    output = integration_env.contract.kubectl(
        "get",
        resource,
        "--all-namespaces",
        "--no-headers",
        "--output",
        "custom-columns=" + ",".join(f"C{i}:{c}" for i, c in enumerate(columns)),
    ).stdout
    return [line.split() for line in output.splitlines() if line.strip()]


def test_every_live_secret_has_a_decided_fate(
    integration_env: IntegrationEnvironment,
) -> None:
    secrets = {
        Store("secret", name, namespace)
        for namespace, name, kind in listing(
            integration_env, "secrets", ".metadata.namespace", ".metadata.name", ".type"
        )
        if kind != HELM_RELEASE and namespace not in TEST_TOOLS | CLUSTER_NAMESPACES
    }
    # One of each chart, so that a listing without a namespace cannot pass.
    assert {
        Store("secret", "platform-secrets", "platform"),
        Store("secret", "agent-substrate-tls", "agent-substrate"),
    } <= secrets
    assert_decided(secrets)


def test_every_live_claim_has_a_decided_fate(
    integration_env: IntegrationEnvironment,
) -> None:
    claims = {
        Store("volume", name, namespace)
        for namespace, name in listing(
            integration_env,
            "persistentvolumeclaims",
            ".metadata.namespace",
            ".metadata.name",
        )
        if namespace not in TEST_TOOLS
    }
    assert Store("volume", "pgdata-platform-db-0", "platform") in claims
    assert_decided(claims)


def test_no_live_volume_hides_outside_a_claim(
    integration_env: IntegrationEnvironment,
) -> None:
    """A volume that is kept without a claim, or a path of the node that a pod mounts."""
    volumes = listing(
        integration_env,
        "persistentvolumes",
        ".metadata.name",
        ".spec.persistentVolumeReclaimPolicy",
        ".status.phase",
    )
    assert volumes
    # A volume with the policy Delete goes away soon after its claim.
    kept = {
        name
        for name, policy, phase in volumes
        if policy != "Delete" and phase != "Bound"
    }
    assert not kept, f"volumes that no claim uses and nothing deletes: {sorted(kept)}"
    pods = listing(
        integration_env, "pods", ".metadata.namespace", ".spec.volumes[*].hostPath.path"
    )
    assert "platform" in {namespace for namespace, _ in pods}
    assert_decided(
        {
            Store("volume", path)
            for namespace, paths in pods
            if namespace not in TEST_TOOLS | CLUSTER_NAMESPACES and paths != "<none>"
            for path in paths.split(",")
        }
    )


def test_every_live_database_has_a_decided_fate(
    database_endpoint: DatabaseEndpoint,
) -> None:
    with database_endpoint.connect() as connection:
        rows = connection.execute(
            "SELECT datname FROM pg_database WHERE NOT datistemplate"
        ).fetchall()
    databases = {Store("database", name) for (name,) in rows}
    assert Store("database", database_endpoint.database) in databases
    assert_decided(databases - {Store("database", MAINTENANCE_DATABASE)})


def test_every_live_bucket_has_a_decided_fate(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> None:
    output = _run_python_in_migrator_image(
        integration_env,
        tmp_path,
        "list-buckets",
        S3_CLIENT_PRELUDE
        + """
names = [item["Name"] for item in client.list_buckets()["Buckets"]]
print("RESULT " + json.dumps([bucket, names]))
""",
        root_key=True,
    )
    match = re.search(r"^RESULT (\[.*\])$", output, re.MULTILINE)
    assert match is not None, output
    backup_bucket, names = json.loads(match.group(1))
    assert backup_bucket in names
    assert_decided({Store("bucket", name) for name in names})

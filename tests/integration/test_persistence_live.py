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

# Namespaces of the kind cluster and of the test tools. Every other one is the platform's.
FOREIGN_NAMESPACES = {
    "kube-node-lease",
    "kube-public",
    "kube-system",
    "local-path-storage",
    "mock-tailnet",
}
# Helm's record of a release.
HELM_RELEASE = "helm.sh/release.v1"
# PostgreSQL creates this one for maintenance connections, in every cluster.
MAINTENANCE_DATABASE = "postgres"


@pytest.fixture(autouse=True)
def default_releases(integration_env: IntegrationEnvironment) -> None:
    """The list has the names that the default releases give, which CI always uses."""
    contract = integration_env.contract
    if (contract.release, contract.substrate_release) != (
        "platform",
        "agent-substrate",
    ):
        pytest.skip("persistence.toml names the stores of the default releases")


def assert_decided(stores: set[Store]) -> None:
    missing = runtime_stores_without_entry(stores, read_stores())
    assert not missing, undecided(missing)


def list_objects(
    integration_env: IntegrationEnvironment, resource: str
) -> list[list[str]]:
    """Namespace, name and type of every object. Never reads what a Secret holds."""
    listing = integration_env.contract.kubectl(
        "get",
        resource,
        "--all-namespaces",
        "--no-headers",
        "--output",
        "custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,TYPE:.type",
    ).stdout
    rows = [line.split() for line in listing.splitlines() if line.strip()]
    return [row for row in rows if row[0] not in FOREIGN_NAMESPACES]


def test_every_live_secret_has_a_decided_fate(
    integration_env: IntegrationEnvironment,
) -> None:
    secrets = {
        Store("secret", name)
        for _, name, kind in list_objects(integration_env, "secrets")
        if kind != HELM_RELEASE
    }
    # One of each chart, so that a listing without a namespace cannot pass.
    assert {
        Store("secret", "platform-secrets"),
        Store("secret", "agent-substrate-tls"),
    } <= secrets
    assert_decided(secrets)


def test_every_live_claim_has_a_decided_fate(
    integration_env: IntegrationEnvironment,
) -> None:
    claims = {
        Store("volume", name)
        for _, name, _ in list_objects(integration_env, "persistentvolumeclaims")
    }
    assert any(store.name.startswith("pgdata-") for store in claims), claims
    assert_decided(claims)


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

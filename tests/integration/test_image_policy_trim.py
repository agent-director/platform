"""The API server drops an image from a list, which the deploy of a fresh cluster never does."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from scripts import image_policy
from tests.integration.conftest import IntegrationEnvironment
from tests.integration.policy_release import (
    CURRENT,
    PREVIOUS,
    ScratchRelease,
    cluster_of,
    scratch_release,
)

# Every change of a policy waits for its own proof.
pytestmark = pytest.mark.timeout(600)


@pytest.fixture
def scratch(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> Iterator[ScratchRelease]:
    with scratch_release(integration_env.contract, tmp_path) as release:
        yield release


def test_an_image_is_admitted_until_an_upgrade_drops_it_from_the_list(
    scratch: ScratchRelease,
) -> None:
    cluster, namespace = scratch.cluster, scratch.name

    wide = scratch.install({"previousImages": [PREVIOUS]})
    assert {CURRENT, PREVIOUS} <= set(wide.approved)
    assert image_policy.live_list(cluster, namespace) == sorted(wide.approved)
    image_policy.check_approved(cluster, wide, namespace, PREVIOUS)

    final = scratch.install({"previousImages": []})
    assert set(wide.approved) - set(final.approved) == {PREVIOUS}
    assert image_policy.live_list(cluster, namespace) == sorted(final.approved)
    refused = image_policy.probe(cluster, namespace, PREVIOUS)
    assert refused.returncode != 0
    assert image_policy.refusal_text(
        final.name, final.revision, PREVIOUS
    ) in image_policy.squeeze(refused.stderr)


def test_the_images_in_use_are_read_from_pods_and_their_owners(
    integration_env: IntegrationEnvironment,
) -> None:
    """The last step of an upgrade depends on this read, and a fresh cluster never needs it."""
    contract = integration_env.contract
    cluster = cluster_of(contract)
    approved = image_policy.live_list(cluster, "image-policy")
    users = image_policy.image_users(cluster, contract.namespace, approved)
    assert {"Pod", "Deployment", "StatefulSet"} <= {user.split()[0] for user in users}

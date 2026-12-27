"""What the image policy refuses and admits on a real API server, and every way to repair it.

The first tests ask the policy that guards the platform, with server-side dry runs that change
nothing. The others change a policy, so they install a second release for a scratch namespace.
"""

import dataclasses
import json
import re
import shutil
import time
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any, NamedTuple

import pytest

from scripts import image_policy
from tests.integration.conftest import (
    ClusterContract,
    IntegrationEnvironment,
    migrator_pod_spec,
    required_value,
)
from tests.integration.policy_release import (
    CURRENT,
    PREVIOUS,
    Result,
    ScratchRelease,
    cluster_of,
    scratch_release,
)

# Every change of a policy waits for its own proof, and the tests with the most changes take over a
# minute on a busy machine.
pytestmark = pytest.mark.timeout(600)

RELEASE = "image-policy"
UNLISTED = image_policy.PROBE_IMAGE
ADMITTED = "the API server admitted it"
Pod = dict[str, Any]


@dataclasses.dataclass(frozen=True)
class Guard:
    """A live policy, and one namespace that it covers."""

    contract: ClusterContract
    policy: image_policy.Policy
    namespace: str

    @property
    def approved(self) -> str:
        return image_policy.approved_probe_image(self.policy)

    def pod(self, image: str, namespace: str | None = None) -> Pod:
        """A pod with one container that Pod Security and a quota accept."""
        return json.loads(
            image_policy.probe_pod(
                namespace or self.namespace, image, image_policy.PROBE_RESOURCES
            )
        )

    def container(self, name: str, image: str) -> dict[str, Any]:
        return {**self.pod(image)["spec"]["containers"][0], "name": name}

    def create(self, pod: Pod) -> Result:
        return self.contract.kubectl(
            *("create", "--dry-run=server", "--filename", "-", "--output", "name"),
            stdin=json.dumps(pod),
            check=False,
        )

    def patch(self, name: str, change: object, *options: str) -> Result:
        """Try a change of an existing pod."""
        return self.contract.kubectl(
            *("patch", "pod", name, "--namespace", self.namespace),
            *("--dry-run=server", "--patch", json.dumps(change), *options),
            check=False,
        )

    def assert_refused(self, result: Result, image: str) -> None:
        """This policy refused it, for this image and no other."""
        assert result.returncode != 0, f"{ADMITTED}: {result.stdout}"
        refusal = image_policy.refusal_text(
            self.policy.name, self.policy.revision, image
        )
        assert f"{refusal};" in image_policy.squeeze(result.stderr)

    def assert_admitted(self, result: Result) -> None:
        assert result.returncode == 0, result.stderr
        assert self.policy.name not in result.stderr


def status_of(cluster: image_policy.Cluster, release: str) -> image_policy.Report:
    today = image_policy.utc_today()
    return image_policy.policy_status(cluster, release, kind=True, today=today)


def until(condition: Callable[[], bool], missing: Callable[[], str]) -> None:
    """Wait up to a minute, then fail with what ``missing`` says."""
    deadline = time.monotonic() + 60
    while not condition():
        assert time.monotonic() < deadline, missing()
        time.sleep(1)


def live_objects(contract: ClusterContract, *arguments: str) -> list[dict[str, Any]]:
    result = contract.kubectl("get", *arguments, "--output", "json")
    return json.loads(result.stdout)["items"]


@pytest.fixture(scope="module")
def guard(integration_env: IntegrationEnvironment) -> Guard:
    """The policy of the platform. It must enforce, or none of these tests proves anything."""
    contract = integration_env.contract
    policy = image_policy.read_policy(cluster_of(contract), RELEASE)
    binding = json.loads(
        contract.kubectl(
            *("get", "validatingadmissionpolicybinding", policy.name),
            *("--output", "json"),
        ).stdout
    )
    actions = binding["spec"]["validationActions"]
    if sorted(actions) != ["Audit", "Deny"]:
        pytest.fail(f"{policy.name} does not enforce: its actions are {actions}")
    return Guard(contract, policy, contract.namespace)


@pytest.fixture
def scratch(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> Iterator[ScratchRelease]:
    with scratch_release(integration_env.contract, tmp_path) as release:
        yield release


# The platform's policy


def test_the_deployed_policy_is_clean(guard: Guard) -> None:
    reports: list[image_policy.Report] = []

    def clean() -> bool:
        reports.append(status_of(cluster_of(guard.contract), RELEASE))
        return reports[-1].code == image_policy.CLEAN

    # A pod of an earlier run on this cluster can still be going away.
    until(clean, lambda: "\n".join(reports[-1].lines))


def test_an_unlisted_image_is_refused_in_every_covered_namespace(guard: Guard) -> None:
    contract = guard.contract
    assert {
        contract.namespace,
        contract.substrate_namespace,
        contract.provider_namespace,
        "mock-tailnet",
    } <= set(guard.policy.namespaces)
    for namespace in guard.policy.namespaces:
        guard.assert_refused(guard.create(guard.pod(UNLISTED, namespace)), UNLISTED)


def test_an_unlisted_image_is_admitted_where_the_policy_does_not_apply(
    guard: Guard,
) -> None:
    assert "default" not in guard.policy.namespaces
    guard.assert_admitted(guard.create(guard.pod(UNLISTED, "default")))


def another_digest(image: str) -> str:
    return f"{image.split('@')[0]}@sha256:{'f' * 64}"


def tag_only(image: str) -> str:
    return f"{image.split('@')[0]}:latest"


def another_registry(image: str) -> str:
    return f"registry.invalid/{image.split('/', 1)[1]}"


@pytest.mark.parametrize("change", [another_digest, tag_only, another_registry])
def test_an_image_that_only_resembles_a_listed_one_is_refused(
    guard: Guard, change: Callable[[str], str]
) -> None:
    listed = next(
        image
        for image in guard.policy.approved
        if "@" in image and not image.startswith(image_policy.FIRST_PARTY)
    )
    guard.assert_admitted(guard.create(guard.pod(listed)))
    image = change(listed)
    guard.assert_refused(guard.create(guard.pod(image)), image)


def check_init_container(guard: Guard) -> None:
    pod = guard.pod(guard.approved)
    pod["spec"]["initContainers"] = [guard.container("init", UNLISTED)]
    guard.assert_refused(guard.create(pod), UNLISTED)


def check_image_volume(guard: Guard) -> None:
    pod = guard.pod(guard.approved)
    pod["spec"]["volumes"] = [{"name": "files", "image": {"reference": UNLISTED}}]
    guard.assert_refused(guard.create(pod), UNLISTED)


def check_label_change(guard: Guard, name: str) -> None:
    """A pod whose image is not on the list any more can still get a label."""
    result = guard.patch(name, {"metadata": {"labels": {"role": "primary"}}})
    guard.assert_admitted(result)


def test_an_init_container_beside_an_approved_container_is_refused(
    guard: Guard,
) -> None:
    check_init_container(guard)


def test_an_image_volume_is_refused(guard: Guard) -> None:
    check_image_volume(guard)


def test_an_image_with_two_digests_is_refused(guard: Guard) -> None:
    """The first digest is a listed one. A raw request, so that only the server can refuse it."""
    listed = next(image for image in guard.policy.approved if "@" in image)
    pod = guard.pod(f"{listed}@sha256:{'0' * 64}")
    result = guard.contract.kubectl(
        *("create", "--filename", "-", "--raw"),
        f"/api/v1/namespaces/{guard.namespace}/pods?dryRun=All",
        stdin=json.dumps(pod),
        check=False,
    )
    assert result.returncode != 0, ADMITTED
    assert image_policy.denied_by(
        guard.policy.name
    ) + image_policy.ONE_DIGEST_MESSAGE in image_policy.squeeze(result.stderr)


@pytest.fixture
def running_pod(guard: Guard) -> str:
    pods = live_objects(
        guard.contract,
        *("pods", "--namespace", guard.namespace),
        *("--field-selector", "status.phase=Running"),
    )
    names = [
        pod["metadata"]["name"]
        for pod in pods
        if "deletionTimestamp" not in pod["metadata"]
    ]
    return names[0]


def test_an_ephemeral_container_is_refused(guard: Guard, running_pod: str) -> None:
    def debug(image: str) -> Result:
        container = guard.container("debug", image)
        # The API server accepts no resources here.
        del container["resources"]
        return guard.patch(
            running_pod,
            {"spec": {"ephemeralContainers": [container]}},
            "--subresource=ephemeralcontainers",
        )

    guard.assert_admitted(debug(guard.approved))
    guard.assert_refused(debug(UNLISTED), UNLISTED)


def test_another_image_for_a_running_pod_is_refused(
    guard: Guard, running_pod: str
) -> None:
    def change(image: str) -> Result:
        path = "/spec/containers/0/image"
        return guard.patch(
            running_pod,
            [{"op": "replace", "path": path, "value": image}],
            "--type=json",
        )

    guard.assert_admitted(change(guard.approved))
    guard.assert_refused(change(UNLISTED), UNLISTED)


def test_every_image_that_runs_in_a_covered_namespace_is_admitted(
    guard: Guard,
) -> None:
    images = {
        str(image)
        for namespace in guard.policy.namespaces
        for pod in live_objects(guard.contract, "pods", "--namespace", namespace)
        if not image_policy.finished({"kind": "Pod", **pod})
        for image in image_policy.pod_images(pod["spec"])
    }
    assert len(images) > 5
    pod = guard.pod(guard.approved)
    pod["spec"]["containers"] = [
        guard.container(f"c{index}", image)
        for index, image in enumerate(sorted(images))
    ]
    guard.assert_admitted(guard.create(pod))


# Changes of a policy, on a scratch release


def emergency(review_in_days: int) -> dict[str, Any]:
    today = image_policy.utc_today()
    return {
        "emergencyImages": [
            {
                "image": PREVIOUS,
                "reason": "test of the emergency path",
                "added": today.isoformat(),
                "review_by": (today + timedelta(days=review_in_days)).isoformat(),
            }
        ]
    }


REPORT = {"enforcement": {"mode": "report", "reason": "test of the report mode"}}


def status_code(scratch: ScratchRelease) -> int:
    """The pods of the platform are outside this policy, so this is never the code of a clean one."""
    return status_of(scratch.cluster, scratch.name).code


def status_text(scratch: ScratchRelease) -> str:
    return "\n".join(status_of(scratch.cluster, scratch.name).lines)


def guard_of(scratch: ScratchRelease, policy: image_policy.Policy) -> Guard:
    return Guard(scratch.contract, policy, scratch.name)


def test_the_emergency_path(scratch: ScratchRelease) -> None:
    """``install`` waits until an unlisted image is refused, or in report mode admitted with the
    warning of this policy."""
    strict = guard_of(scratch, scratch.install({}))
    strict.assert_refused(strict.create(strict.pod(PREVIOUS)), PREVIOUS)

    listed = guard_of(scratch, scratch.install(emergency(30)))
    assert listed.policy.enforcing
    listed.assert_admitted(listed.create(listed.pod(PREVIOUS)))
    lines = status_text(scratch)
    assert "changed by hand" not in lines
    assert f"\nemergency image {PREVIOUS}, added " in lines

    # An overdue image stays approved, and the status asks for the review.
    overdue = guard_of(scratch, scratch.install(emergency(-1)))
    overdue.assert_admitted(overdue.create(overdue.pod(PREVIOUS)))
    assert f"PROBLEM: OVERDUE emergency image {PREVIOUS}, " in status_text(scratch)

    report = scratch.install(REPORT)
    assert not report.enforcing
    assert status_code(scratch) == image_policy.NOT_ENFORCING
    lines = status_text(scratch)
    assert 'reason: "test of the report mode"' in lines
    assert "changed by hand" not in lines

    strict = guard_of(scratch, scratch.install({}))
    assert strict.policy.enforcing
    strict.assert_refused(strict.create(strict.pod(PREVIOUS)), PREVIOUS)


def test_actions_that_were_patched_by_hand_are_repaired_through_audit(
    scratch: ScratchRelease,
) -> None:
    binding = "validatingadmissionpolicybinding"
    scratch.install({})
    scratch.patch(binding, {"spec": {"validationActions": ["Warn", "Audit"]}})
    assert status_code(scratch) == image_policy.NOT_ENFORCING
    lines = status_text(scratch)
    assert "changed by hand: the policy says that its mode is enforce" in lines
    failed = scratch.upgrade({}, check=False)
    assert failed.returncode != 0
    assert "validationActions" in failed.stderr

    scratch.patch(binding, {"spec": {"validationActions": ["Audit"]}})
    assert scratch.install({}).enforcing
    assert not scratch.install(REPORT).enforcing
    assert scratch.install({}).enforcing


def test_a_field_that_was_added_by_hand_is_repaired_by_a_new_install(
    scratch: ScratchRelease,
) -> None:
    scratch.install({})
    note = {"key": "added", "valueExpression": "'by hand'"}
    scratch.patch("validatingadmissionpolicy", {"spec": {"auditAnnotations": [note]}})
    # An upgrade keeps the field, so the deploy must not take it for a repair.
    scratch.upgrade({})
    with pytest.raises(image_policy.PolicyMismatch, match="other fields"):
        scratch.wait({})
    assert status_code(scratch) == image_policy.NEEDS_ATTENTION
    lines = status_text(scratch)
    assert "changed by hand: policy spec has other fields than expected" in lines
    repair_by_a_new_install(scratch)


def test_a_selector_that_was_added_by_hand_stops_the_upgrade(
    scratch: ScratchRelease,
) -> None:
    """The API server treats the whole ``matchConstraints`` as one value with one owner."""
    scratch.install({})
    selector = {"matchLabels": {"checked": "true"}}
    scratch.patch(
        "validatingadmissionpolicy",
        {"spec": {"matchConstraints": {"objectSelector": selector}}},
    )
    assert status_code(scratch) == image_policy.NEEDS_ATTENTION
    lines = status_text(scratch)
    assert "changed by hand: policy spec.matchConstraints.objectSelector" in lines
    failed = scratch.upgrade({}, check=False)
    assert failed.returncode != 0
    assert "matchConstraints" in failed.stderr
    repair_by_a_new_install(scratch)


def repair_by_a_new_install(scratch: ScratchRelease) -> None:
    """The repair of the chart's README: delete the policy and the binding, then upgrade."""
    scratch.remove_policy()
    assert status_code(scratch) == image_policy.NOT_ENFORCING
    assert scratch.install({}).enforcing


def test_a_running_pod_can_be_changed_after_its_image_left_the_list(
    scratch: ScratchRelease, integration_env: IntegrationEnvironment
) -> None:
    """The database operator labels its pods with their role, also after an upgrade."""
    image = required_value(integration_env.lifecycle, "migratorImage")
    kind = {"allowTagReferences": True}
    before = guard_of(scratch, scratch.install({**kind, "additionalImages": [image]}))
    spec = migrator_pod_spec(
        integration_env,
        required_value(integration_env.lifecycle, "unifiedApiDeployment"),
        "db-migrate",
        command=["python", "-c", "import time; time.sleep(3600)"],
        environment=False,
    )
    pod = before.pod(image)
    pod["metadata"] = {"name": "running", "namespace": scratch.name}
    pod["spec"] = {**spec, "terminationGracePeriodSeconds": 0}
    contract = scratch.contract
    contract.kubectl("create", "--filename", "-", stdin=json.dumps(pod))
    contract.kubectl(
        *("wait", "--for=condition=Ready", "pod/running"),
        *("--namespace", scratch.name, "--timeout=120s"),
    )

    after = guard_of(scratch, scratch.install(kind))
    after.assert_refused(after.create(after.pod(image)), image)
    check_label_change(after, "running")
    contract.kubectl(
        *("label", "pod", "running", "role=primary", "--namespace", scratch.name)
    )
    # The name in the pod, compared with the one of the policy: the status finds it.
    assert (
        f"pod running in namespace {scratch.name} runs an unapproved image: {image}"
        in (status_text(scratch))
    )


def test_status_names_a_deployment_whose_pods_are_refused_until_it_needs_none(
    scratch: ScratchRelease,
) -> None:
    guard = guard_of(scratch, scratch.install({}))
    labels = {"app": "refused"}
    template = guard.pod(PREVIOUS)
    template["metadata"] = {"labels": labels}
    deployment = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "refused", "namespace": scratch.name},
        "spec": {
            "replicas": 1,
            "selector": {"matchLabels": labels},
            "template": {"metadata": {"labels": labels}, "spec": template["spec"]},
        },
    }
    contract = scratch.contract
    contract.kubectl("create", "--filename", "-", stdin=json.dumps(deployment))
    blocked = re.compile(
        rf"ReplicaSet refused-\S+ of Deployment refused in namespace {scratch.name} lacks "
        rf"1 pods, because the policy refused its pods: .*{re.escape(PREVIOUS)}"
    )
    until(
        lambda: blocked.search(status_text(scratch)) is not None,
        lambda: status_text(scratch),
    )
    contract.kubectl(
        *("scale", "deployment/refused", "--replicas=0", "--namespace", scratch.name)
    )
    # The event stays, and does not count any more.
    until(
        lambda: image_policy.NO_REFUSED_POD in status_text(scratch),
        lambda: status_text(scratch),
    )


def create_rule(scratch: ScratchRelease, kind: str, spec: dict[str, Any]) -> None:
    rule = {
        "apiVersion": "v1",
        "kind": kind,
        "metadata": {"name": "rule", "namespace": scratch.name},
        "spec": spec,
    }
    scratch.contract.kubectl("create", "--filename", "-", stdin=json.dumps(rule))


def test_the_policy_is_proven_where_a_limit_range_asks_for_more_than_the_probe(
    scratch: ScratchRelease,
) -> None:
    limits = [
        {"type": "Container", "min": {"cpu": "20m", "memory": "32Mi"}},
        {"type": "Pod", "min": {"cpu": "0.05", "memory": "64Mi"}},
    ]
    create_rule(scratch, "LimitRange", {"limits": limits})
    refused = image_policy.dry_run(
        scratch.cluster, scratch.name, CURRENT, image_policy.PROBE_RESOURCES
    )
    assert "minimum cpu usage per" in refused.stderr
    assert scratch.install({}).enforcing


def test_the_probe_knows_a_quota_that_is_used_up(scratch: ScratchRelease) -> None:
    policy = scratch.install({})
    create_rule(scratch, "ResourceQuota", {"hard": {"pods": "0"}})

    def used_up() -> bool:
        try:
            image_policy.probe(scratch.cluster, scratch.name, CURRENT)
        except image_policy.QuotaUsedUp:
            return True
        return False

    until(used_up, lambda: "the quota still has room for a pod")
    # The policy refuses first, so a full quota does not hide a missing refusal.
    image_policy.check_unapproved(scratch.cluster, policy, scratch.name)


# Each part of the policy that a test above depends on, taken out of a copy of the chart. The
# check of that test must fail then, or it would prove nothing.


def check_waiting_pod(guard: Guard) -> None:
    check_label_change(guard, "waiting")


class Part(NamedTuple):
    # The first text of the part, and the first text after it.
    start: str
    end: str
    check: Callable[[Guard], None]
    failure: str


WITHOUT = {
    "init-containers": Part(
        "        object.spec.?initContainers.orValue([]).map(c, c.image) +\n",
        "        object.spec.?ephemeralContainers.orValue([]).map(c, c.image) +\n",
        check_init_container,
        ADMITTED,
    ),
    "image-volumes": Part(
        " +\n        object.spec.?volumes.",
        "\n    - name: refs\n",
        check_image_volume,
        ADMITTED,
    ),
    "images-changed": Part(
        "  matchConditions:\n",
        "  variables:\n",
        check_waiting_pod,
        "denied request: image not approved",
    ),
}


@pytest.mark.parametrize("part", WITHOUT)
def test_the_check_fails_without_its_part_of_the_policy(
    scratch: ScratchRelease, tmp_path: Path, part: str
) -> None:
    start, end, check, failure = WITHOUT[part]
    chart = tmp_path / "chart"
    shutil.copytree(image_policy.CHART, chart)
    template = chart / "templates/policy.yaml"
    text = template.read_text()
    assert text.count(start) == text.count(end) == 1
    before, after = text.index(start), text.index(end)
    assert before < after
    template.write_text(text[:before] + text[after:])

    # A pod from before the policy. No scheduler takes it, so nothing pulls its image.
    waiting = Guard(
        scratch.contract,
        image_policy.Policy("", True, "", (), (scratch.name,)),
        scratch.name,
    ).pod(PREVIOUS)
    waiting["metadata"] = {"name": "waiting", "namespace": scratch.name}
    waiting["spec"]["schedulerName"] = "none"
    scratch.contract.kubectl("create", "--filename", "-", stdin=json.dumps(waiting))

    changed = dataclasses.replace(scratch, chart=chart)
    changed.upgrade({})
    # ``parse_policy`` accepts only the real policy, so its proof cannot be used here.
    approved = tuple(image_policy.live_list(scratch.cluster, scratch.name))
    guard = guard_of(
        scratch,
        image_policy.Policy(
            image_policy.policy_name(scratch.name),
            True,
            image_policy.list_revision(approved),
            approved,
            (scratch.name,),
        ),
    )
    until(
        lambda: all(
            guard.create(guard.pod(UNLISTED)).returncode != 0
            for _ in range(image_policy.ROUNDS)
        ),
        lambda: "the changed policy does not refuse an unlisted image",
    )
    guard.assert_refused(guard.create(guard.pod(UNLISTED)), UNLISTED)
    guard.assert_admitted(guard.create(guard.pod(CURRENT)))
    with pytest.raises(AssertionError, match=failure):
        check(guard)

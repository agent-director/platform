"""Guard and self-tests for once-only outside actions.

1. Self-tests run ``check_once`` against a correct in-memory gate and against broken gates
   (new ID per attempt, no lookup after lost answer, resending when lookup is not offered,
   and no outside-write lock after a restore) so every check is proven to bite.
2. The chart guard renders every chart with production defaults, finds every workload whose
   NetworkPolicies allow egress to public addresses, and fails for a workload without an
   ``[[outside]]`` entry in ``persistence.toml``, for a stale entry, or for ``writes = true``
   without a cluster test in ``tests/integration/`` that calls ``check_once``.
"""

from __future__ import annotations

import ast
import copy
import ipaddress
from pathlib import Path
from typing import Any

import pytest
from typing_extensions import override

from tests.integration.conftest import REPO_ROOT
from tests.integration.outside_actions import (
    ActionStatus,
    AnswerLostError,
    FakeOutsideService,
    LookupNotSupportedError,
    WorkerStoppedError,
    check_once,
)
from tests.integration.persistence import (
    OUTSIDE_TEST_DIRECTORY,
    STORES_FILE,
    OutsideEntry,
    StoreListError,
    Workload,
    read_outside,
    undecided_outside,
)
from tests.unit.test_chart_contracts import Manifest
from tests.unit.test_integration_coverage import (
    ci_profile,
    integration_commands,
    recorded_upgrade,
    render_charts,
)

WORKLOAD_KINDS = frozenset(
    {
        "CronJob",
        "DaemonSet",
        "Deployment",
        "Job",
        "Pod",
        "ReplicaSet",
        "ReplicationController",
        "StatefulSet",
    }
)


# --- In-memory gates for testing check_once itself ---------------------------------------


class InMemoryGate:
    """Reference in-memory gate that satisfies all four once-only checks."""

    def __init__(self, service: FakeOutsideService) -> None:
        self._service = service
        self._records: dict[str, str] = {}
        self._writes_locked = False
        self._stop_next = False
        self._stopped = False

    def _key_for(self, action_id: str) -> str:
        return action_id

    def perform(self, action_id: str) -> ActionStatus:
        if self._stopped:
            raise WorkerStoppedError("worker is stopped")
        if self._writes_locked:
            return ActionStatus.WRITES_LOCKED
        state = self._records.get(action_id)
        if state == "done":
            return ActionStatus.DONE
        if state == "needs_human":
            return ActionStatus.NEEDS_HUMAN
        key = self._key_for(action_id)
        if state == "in_flight":
            return self._reconcile(action_id, key)
        self._records[action_id] = "in_flight"
        self._service.send(key)
        if self._stop_next:
            self._stop_next = False
            self._stopped = True
            raise WorkerStoppedError("worker stopped after send before storing result")
        self._records[action_id] = "done"
        return ActionStatus.DONE

    def _reconcile(self, action_id: str, key: str) -> ActionStatus:
        try:
            exists = self._service.lookup(key)
        except LookupNotSupportedError:
            self._records[action_id] = "needs_human"
            return ActionStatus.NEEDS_HUMAN
        if exists:
            self._records[action_id] = "done"
            return ActionStatus.DONE
        self._service.send(key)
        self._records[action_id] = "done"
        return ActionStatus.DONE

    def stop_after_send(self) -> None:
        self._stop_next = True

    def resume(self) -> None:
        self._stopped = False

    def snapshot(self) -> dict[str, str]:
        return copy.deepcopy(self._records)

    def restore(self, snapshot: dict[str, str]) -> None:
        self._records = copy.deepcopy(snapshot)
        self._writes_locked = True

    def unlock_writes(self) -> None:
        self._writes_locked = False


class NewIdPerAttemptGate(InMemoryGate):
    """Broken gate: generates a fresh idempotency key on every attempt."""

    def __init__(self, service: FakeOutsideService) -> None:
        super().__init__(service)
        self._attempts: dict[str, int] = {}

    @override
    def _key_for(self, action_id: str) -> str:
        attempt = self._attempts.get(action_id, 0) + 1
        self._attempts[action_id] = attempt
        return f"{action_id}:attempt-{attempt}"


class NoLookupGate(InMemoryGate):
    """Broken gate: never calls lookup after a lost answer and blindly resends."""

    @override
    def _reconcile(self, action_id: str, key: str) -> ActionStatus:
        self._service.send(key)
        self._records[action_id] = "done"
        return ActionStatus.DONE


class ResendWhenLookupUnsupportedGate(InMemoryGate):
    """Broken gate: calls lookup, but resends instead of asking a person when unsupported."""

    @override
    def _reconcile(self, action_id: str, key: str) -> ActionStatus:
        try:
            exists = self._service.lookup(key)
        except LookupNotSupportedError:
            self._service.send(key)
            self._records[action_id] = "done"
            return ActionStatus.DONE
        if exists:
            self._records[action_id] = "done"
            return ActionStatus.DONE
        self._service.send(key)
        self._records[action_id] = "done"
        return ActionStatus.DONE


class NoLockAfterRestoreGate(InMemoryGate):
    """Broken gate: restores the database without locking outside writes."""

    @override
    def restore(self, snapshot: dict[str, str]) -> None:
        self._records = copy.deepcopy(snapshot)


def test_check_once_passes_for_a_correct_gate() -> None:
    service = FakeOutsideService()
    check_once(InMemoryGate(service), service)


@pytest.mark.parametrize(
    ("gate_cls", "expected_check"),
    [
        (NewIdPerAttemptGate, r"\[check 1: stop after send\]"),
        (NoLookupGate, r"\[check 2: answer lost\]"),
        (ResendWhenLookupUnsupportedGate, r"\[check 3: no lookup\]"),
        (NoLockAfterRestoreGate, r"\[check 4: restore lock\]"),
    ],
)
def test_check_once_fails_at_the_matching_check_for_each_wrong_gate(
    gate_cls: type[InMemoryGate], expected_check: str
) -> None:
    service = FakeOutsideService()
    with pytest.raises(AssertionError, match=expected_check):
        check_once(gate_cls(service), service)


def test_check_once_handles_gates_that_retry_internally() -> None:
    class RetryingGate(InMemoryGate):
        @override
        def perform(self, action_id: str) -> ActionStatus:
            try:
                return super().perform(action_id)
            except AnswerLostError:
                return super().perform(action_id)

    service = FakeOutsideService()
    check_once(RetryingGate(service), service)


# --- Guard: rendered charts vs persistence.toml [[outside]] ------------------------------


def _workload_pod_labels(document: Manifest) -> dict[str, str] | None:
    kind = document["kind"]
    if kind not in WORKLOAD_KINDS:
        return None
    if kind == "Pod":
        return dict(document.get("metadata", {}).get("labels") or {})
    if kind == "CronJob":
        template = document["spec"]["jobTemplate"]["spec"]["template"]
    else:
        template = document["spec"]["template"]
    return dict(template.get("metadata", {}).get("labels") or {})


def _selector_matches(selector: dict[str, Any], labels: dict[str, str]) -> bool:
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for expr in selector.get("matchExpressions") or []:
        key = expr["key"]
        operator = expr["operator"]
        values = expr.get("values") or []
        if operator == "In":
            if key not in labels or labels[key] not in values:
                return False
        elif operator == "NotIn":
            if key in labels and labels[key] in values:
                return False
        elif operator == "Exists":
            if key not in labels:
                return False
        elif operator == "DoesNotExist":
            if key in labels:
                return False
        else:
            raise ValueError(f"unknown matchExpressions operator: {operator!r}")
    return True


def _restricts_egress(policy: Manifest) -> bool:
    spec = policy.get("spec") or {}
    policy_types = spec.get("policyTypes")
    if policy_types is not None:
        return "Egress" in policy_types
    return "egress" in spec


def _subtract_v4(
    base: ipaddress.IPv4Network, excepts: list[ipaddress.IPv4Network]
) -> list[ipaddress.IPv4Network]:
    remaining = [base]
    for excluded in excepts:
        next_remaining: list[ipaddress.IPv4Network] = []
        for net in remaining:
            if not net.overlaps(excluded):
                next_remaining.append(net)
            elif net.subnet_of(excluded):
                continue
            elif excluded.subnet_of(net):
                next_remaining.extend(net.address_exclude(excluded))
        remaining = next_remaining
    return remaining


def _subtract_v6(
    base: ipaddress.IPv6Network, excepts: list[ipaddress.IPv6Network]
) -> list[ipaddress.IPv6Network]:
    remaining = [base]
    for excluded in excepts:
        next_remaining: list[ipaddress.IPv6Network] = []
        for net in remaining:
            if not net.overlaps(excluded):
                next_remaining.append(net)
            elif net.subnet_of(excluded):
                continue
            elif excluded.subnet_of(net):
                next_remaining.extend(net.address_exclude(excluded))
        remaining = next_remaining
    return remaining


def _ipblock_allows_public(ip_block: dict[str, Any]) -> bool:
    cidr = ipaddress.ip_network(ip_block["cidr"], strict=False)
    excepts = [
        ipaddress.ip_network(item, strict=False)
        for item in (ip_block.get("except") or [])
    ]
    if isinstance(cidr, ipaddress.IPv4Network):
        return any(
            net.is_global
            for net in _subtract_v4(
                cidr,
                [item for item in excepts if isinstance(item, ipaddress.IPv4Network)],
            )
        )
    return any(
        net.is_global
        for net in _subtract_v6(
            cidr,
            [item for item in excepts if isinstance(item, ipaddress.IPv6Network)],
        )
    )


def _egress_rule_allows_public(rule: dict[str, Any]) -> bool:
    peers = rule.get("to")
    if not peers:
        return True
    for peer in peers:
        if not peer:
            return True
        if "ipBlock" in peer and _ipblock_allows_public(peer["ipBlock"]):
            return True
    return False


def public_egress_workloads(documents: list[Manifest]) -> set[Workload]:
    """Every rendered workload whose NetworkPolicies allow egress to public addresses."""
    egress_policies: dict[str, list[Manifest]] = {}
    for document in documents:
        if document["kind"] == "NetworkPolicy" and _restricts_egress(document):
            namespace = document["metadata"]["namespace"]
            egress_policies.setdefault(namespace, []).append(document)

    exposed: set[Workload] = set()
    for document in documents:
        labels = _workload_pod_labels(document)
        if labels is None:
            continue
        namespace = document["metadata"]["namespace"]
        name = document["metadata"]["name"]
        matching = [
            policy
            for policy in egress_policies.get(namespace, [])
            if _selector_matches(
                (policy.get("spec") or {}).get("podSelector") or {}, labels
            )
        ]
        if not matching or any(
            _egress_rule_allows_public(rule)
            for policy in matching
            for rule in ((policy.get("spec") or {}).get("egress") or [])
        ):
            exposed.add(Workload(name, namespace))
    return exposed


def _calls_check_once(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        func = child.func
        if isinstance(func, ast.Name) and func.id == "check_once":
            return True
        if isinstance(func, ast.Attribute) and func.attr == "check_once":
            return True
    return False


def outside_action_tests(root: Path) -> set[str]:
    """Cluster test functions in ``tests/integration/`` that call ``check_once``."""
    integration_dir = root / OUTSIDE_TEST_DIRECTORY
    if not integration_dir.exists():
        return set()
    found: set[str] = set()
    for path in sorted(integration_dir.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
                and node.name.startswith("test_")
                and _calls_check_once(node)
            ):
                found.add(node.name)
    return found


def outside_problems(
    documents: list[Manifest], entries: list[OutsideEntry], tests: set[str]
) -> list[str]:
    exposed = public_egress_workloads(documents)
    listed = {entry.workload: entry for entry in entries}
    found: list[str] = []
    if missing := exposed - listed.keys():
        found.append(undecided_outside(missing))
    found += [
        f"{workload}: listed in {STORES_FILE}, but no rendered workload allows egress to "
        "public addresses. Remove its [[outside]] entry, or correct the name."
        for workload in sorted(listed.keys() - exposed)
    ]
    found += [
        f"{entry.workload}: its test {entry.test} in {STORES_FILE} is not a cluster test "
        f"in {OUTSIDE_TEST_DIRECTORY} that calls check_once. Add a cluster test that "
        "proves the outside action happens once."
        for entry in entries
        if entry.writes and entry.test not in tests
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
            document["metadata"].setdefault("namespace", upgrade.namespace)
            documents.append(document)
    return documents


def test_every_workload_with_public_egress_has_an_outside_entry(
    production: list[Manifest],
) -> None:
    found = outside_problems(
        production, read_outside(), outside_action_tests(REPO_ROOT)
    )
    assert not found, "\n\n" + "\n\n".join(found)


# --- Positive controls for the guard -----------------------------------------------------


def _deployment(name: str, namespace: str, labels: dict[str, str]) -> Manifest:
    return {
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "template": {"metadata": {"labels": labels}, "spec": {"containers": []}}
        },
    }


def _egress_policy(
    name: str,
    namespace: str,
    selector: dict[str, Any],
    egress: list[dict[str, Any]],
) -> Manifest:
    return {
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "podSelector": selector,
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": egress,
        },
    }


def _write_outside(directory: Path, **changes: Any) -> Path:
    fields: dict[str, Any] = {
        "workload": "platform-notifier",
        "namespace": "platform",
        "writes": False,
        "reason": "sends notifications",
        "owner": "3.4",
        **changes,
    }
    lines = ["[[outside]]"]
    for key, value in fields.items():
        if value is None:
            continue
        if isinstance(value, bool):
            lines.append(f"{key} = {'true' if value else 'false'}")
        else:
            lines.append(f'{key} = "{value}"')
    path = directory / "persistence.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "egress",
    [
        [
            {
                "to": [
                    {
                        "ipBlock": {
                            "cidr": "0.0.0.0/0",
                            "except": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                        }
                    }
                ]
            }
        ],
        [{"to": [{"ipBlock": {"cidr": "1.1.1.1/32"}}]}],
        [{"to": [{"ipBlock": {"cidr": "::/0"}}]}],
        [{"to": []}],
        [{}],
    ],
    ids=[
        "ipv4-internet",
        "single-public-ip",
        "ipv6-internet",
        "empty-to",
        "omitted-to",
    ],
)
def test_a_workload_with_public_egress_without_an_entry_is_reported(
    production: list[Manifest], egress: list[dict[str, Any]]
) -> None:
    labels = {"app": "notifier"}
    docs = [
        *production,
        _deployment("platform-notifier", "platform", labels),
        _egress_policy("notifier-egress", "platform", {"matchLabels": labels}, egress),
    ]
    (problem,) = outside_problems(docs, read_outside(), set())
    assert (
        '[[outside]]\nworkload = "platform-notifier"\nnamespace = "platform"\n'
        in problem
    )
    assert STORES_FILE in problem


def test_a_workload_without_any_egress_policy_is_reported(
    production: list[Manifest],
) -> None:
    docs = [
        *production,
        _deployment("platform-unrestricted", "platform", {"app": "open"}),
    ]
    (problem,) = outside_problems(docs, read_outside(), set())
    assert 'workload = "platform-unrestricted"' in problem


@pytest.mark.parametrize(
    "egress",
    [
        [],
        [{"to": [{"podSelector": {"matchLabels": {"app": "rustfs"}}}]}],
        [{"to": [{"ipBlock": {"cidr": "10.96.0.1/32"}}]}],
        [{"to": [{"ipBlock": {"cidr": "192.0.2.1/32"}}]}],
        [{"to": [{"ipBlock": {"cidr": "fc00::/7"}}]}],
        [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["0.0.0.0/0"]}}]}],
    ],
    ids=[
        "deny-all",
        "pod-only",
        "private-ipv4",
        "rfc5737-doc-cidr",
        "private-ipv6",
        "all-excluded",
    ],
)
def test_a_workload_with_private_or_internal_egress_only_is_not_reported(
    production: list[Manifest], egress: list[dict[str, Any]]
) -> None:
    labels = {"app": "internal"}
    docs = [
        *production,
        _deployment("platform-internal", "platform", labels),
        _egress_policy("internal-egress", "platform", {"matchLabels": labels}, egress),
    ]
    assert outside_problems(docs, read_outside(), set()) == []


def test_network_policy_is_scoped_to_its_namespace_and_handles_match_expressions() -> (
    None
):
    pod = _deployment("worker", "alpha", {"role": "runner", "tier": "edge"})
    wrong_ns = _egress_policy("deny", "beta", {}, [])
    assert public_egress_workloads([pod, wrong_ns]) == {Workload("worker", "alpha")}

    same_ns = _egress_policy(
        "deny",
        "alpha",
        {
            "matchExpressions": [
                {"key": "role", "operator": "In", "values": ["runner"]},
                {"key": "tier", "operator": "NotIn", "values": ["db"]},
                {"key": "tier", "operator": "Exists"},
                {"key": "missing", "operator": "DoesNotExist"},
            ]
        },
        [],
    )
    assert public_egress_workloads([pod, same_ns]) == set()


def test_a_stale_outside_entry_is_reported(
    production: list[Manifest], tmp_path: Path
) -> None:
    stale = read_outside(_write_outside(tmp_path, workload="platform-gone"))
    (problem,) = outside_problems(production, [*read_outside(), *stale], set())
    assert problem.startswith(
        f"platform/platform-gone: listed in {STORES_FILE}, but no rendered workload"
    )


def test_writes_true_requires_a_cluster_test_that_calls_check_once(
    production: list[Manifest], tmp_path: Path
) -> None:
    integration_dir = tmp_path / OUTSIDE_TEST_DIRECTORY / "sub"
    integration_dir.mkdir(parents=True)
    (integration_dir / "test_notifier.py").write_text(
        "from tests.integration import outside_actions\n"
        "from tests.integration.outside_actions import check_once\n\n"
        "def test_calls_directly():\n"
        "    check_once(None, None)\n\n"
        "def test_calls_via_module():\n"
        "    outside_actions.check_once(None, None)\n\n"
        "def test_only_mentions_name():\n"
        "    return 'check_once'\n\n"
        "def helper_calls_check_once():\n"
        "    check_once(None, None)\n",
        encoding="utf-8",
    )
    discovered = outside_action_tests(tmp_path)
    assert discovered == {"test_calls_directly", "test_calls_via_module"}

    labels = {"app": "notifier"}
    docs = [
        *production,
        _deployment("platform-notifier", "platform", labels),
        _egress_policy(
            "notifier-egress",
            "platform",
            {"matchLabels": labels},
            [{"to": [{"ipBlock": {"cidr": "1.1.1.1/32"}}]}],
        ),
    ]
    base_entries = read_outside()

    for test_name, expected_count in (
        ("test_calls_directly", 0),
        ("test_calls_via_module", 0),
        ("test_only_mentions_name", 1),
        ("helper_calls_check_once", 1),
        ("test_does_not_exist", 1),
    ):
        entry = read_outside(_write_outside(tmp_path, writes=True, test=test_name))
        found = outside_problems(docs, [*base_entries, *entry], discovered)
        assert len(found) == expected_count, test_name
        assert all(test_name in item and "check_once" in item for item in found)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"workload": None}, "missing workload"),
        ({"namespace": None}, "missing namespace"),
        ({"writes": None}, "missing writes"),
        ({"reason": None}, "missing reason"),
        ({"owner": None}, "missing owner"),
        ({"writes": "true"}, "writes must be true or false"),
        ({"reason": " "}, "reason must be one line"),
        ({"owner": "someone"}, "owner is not a roadmap item"),
        ({"note": "extra"}, "unknown field note"),
        ({"writes": True}, 'needs test = "<test>"'),
        ({"writes": False, "test": "test_x"}, "writes = false may not name a test"),
    ],
)
def test_a_malformed_outside_entry_is_refused(
    tmp_path: Path, changes: dict[str, Any], message: str
) -> None:
    with pytest.raises(StoreListError, match=message) as raised:
        read_outside(_write_outside(tmp_path, **changes))
    assert "persistence.toml: [[outside]] #1" in str(raised.value)


def test_a_workload_listed_twice_is_refused(tmp_path: Path) -> None:
    path = _write_outside(tmp_path)
    path.write_text(2 * path.read_text(encoding="utf-8"), encoding="utf-8")
    with pytest.raises(StoreListError, match="listed twice"):
        read_outside(path)


def test_an_unknown_top_level_section_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "persistence.toml"
    path.write_text('[[other]]\nname = "x"\n', encoding="utf-8")
    with pytest.raises(StoreListError, match=r"only \[\[store\]\] and \[\[outside\]\]"):
        read_outside(path)

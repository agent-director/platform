"""Guard and self-tests for once-only outside actions.

1. Self-tests run ``check_once`` against a correct in-memory gate and against broken gates
   so every check and failure branch is proven to bite.
2. The chart guard renders every chart with production defaults, finds every workload whose
   NetworkPolicies allow egress to public addresses, and fails for a workload without an
   ``[[outside]]`` entry in ``persistence.toml``, for a stale entry, or for ``writes = true``
   without a collected cluster test in ``tests/integration/`` that calls ``check_once``.
"""

import ast
import copy
import ipaddress
import textwrap
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Protocol, Self, TypeVar, override

import pytest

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
    read_stores,
    undecided_outside,
)
from tests.unit.test_chart_contracts import Manifest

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
_IPV4_MAPPED_V6 = ipaddress.IPv6Network("::ffff:0:0/96")
_6TO4_V6 = ipaddress.IPv6Network("2002::/16")
_TEREDO_V6 = ipaddress.IPv6Network("2001::/32")
# RFC 6890 globally reachable subnets inside otherwise private/special-purpose prefixes.
_GLOBAL_V4_EXCEPTIONS = (
    ipaddress.IPv4Network("192.0.0.9/32"),
    ipaddress.IPv4Network("192.0.0.10/32"),
)
_GLOBAL_V6_EXCEPTIONS = (
    ipaddress.IPv6Network("2001:1::1/128"),
    ipaddress.IPv6Network("2001:1::2/128"),
    ipaddress.IPv6Network("2001:3::/32"),
    ipaddress.IPv6Network("2001:4:112::/48"),
    ipaddress.IPv6Network("2001:20::/28"),
    ipaddress.IPv6Network("2001:30::/28"),
)


# --- In-memory gates for testing check_once itself ---------------------------------------


class InMemoryGate:
    """Reference in-memory gate that satisfies all four once-only checks."""

    def __init__(self, service: FakeOutsideService) -> None:
        self._service = service
        self._records: dict[str, str] = {}
        self._writes_locked = False
        self._reconcile_needed = False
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
        if state == "in_flight" or self._reconcile_needed:
            return self._reconcile(action_id, key)
        self._records[action_id] = "in_flight"
        self._service.send(key)
        if self._stop_next:
            self._stop_next = False
            self._stopped = True
            raise WorkerStoppedError("worker stopped after send before storing result")
        self._records[action_id] = "done"
        return ActionStatus.DONE

    def _on_lookup_unsupported(self, action_id: str, key: str) -> ActionStatus:
        del key
        self._records[action_id] = "needs_human"
        return ActionStatus.NEEDS_HUMAN

    def _reconcile(self, action_id: str, key: str) -> ActionStatus:
        try:
            exists = self._service.lookup(key)
        except LookupNotSupportedError:
            return self._on_lookup_unsupported(action_id, key)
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
        self._reconcile_needed = True

    def unlock_writes(self) -> None:
        self._writes_locked = False


class NeverStopsGate(InMemoryGate):
    """Broken gate: ignores stop_after_send."""

    @override
    def stop_after_send(self) -> None:
        return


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


class WrongLookupKeyGate(InMemoryGate):
    """Broken gate: looks up under the wrong key and treats False as DONE."""

    @override
    def _reconcile(self, action_id: str, key: str) -> ActionStatus:
        try:
            self._service.lookup(f"wrong:{key}")
        except LookupNotSupportedError:
            return self._on_lookup_unsupported(action_id, key)
        self._records[action_id] = "done"
        return ActionStatus.DONE


class ResendWhenLookupUnsupportedGate(InMemoryGate):
    """Broken gate: calls lookup, but resends instead of asking a person when unsupported."""

    @override
    def _on_lookup_unsupported(self, action_id: str, key: str) -> ActionStatus:
        self._service.send(key)
        self._records[action_id] = "done"
        return ActionStatus.DONE


class ResendThenAskHumanGate(InMemoryGate):
    """Broken gate: resends even when lookup is unsupported, then asks a person."""

    @override
    def _on_lookup_unsupported(self, action_id: str, key: str) -> ActionStatus:
        self._service.send(key)
        self._records[action_id] = "needs_human"
        return ActionStatus.NEEDS_HUMAN


class NoLockAfterRestoreGate(InMemoryGate):
    """Broken gate: restores the database without locking outside writes."""

    @override
    def restore(self, snapshot: dict[str, str]) -> None:
        self._records = copy.deepcopy(snapshot)
        self._reconcile_needed = True


class SendWhileLockedGate(InMemoryGate):
    """Broken gate: sends while locked and still reports WRITES_LOCKED."""

    @override
    def perform(self, action_id: str) -> ActionStatus:
        if self._writes_locked:
            self._service.send(self._key_for(action_id))
            return ActionStatus.WRITES_LOCKED
        return super().perform(action_id)


class StaleMemoryAfterRestoreGate(InMemoryGate):
    """Broken gate: locks writes on restore but keeps stale in-memory completion records."""

    @override
    def restore(self, snapshot: dict[str, str]) -> None:
        del snapshot
        self._writes_locked = True


class ResendAfterRestoreGate(InMemoryGate):
    """Broken gate: restores and locks, then blindly resends after unlock instead of looking up."""

    @override
    def restore(self, snapshot: dict[str, str]) -> None:
        self._records = copy.deepcopy(snapshot)
        self._writes_locked = True
        self._reconcile_needed = False


class ForgetNeedsHumanGate(InMemoryGate):
    """Broken gate: returns NEEDS_HUMAN once but forgets to persist it and resends on retry."""

    @override
    def _on_lookup_unsupported(self, action_id: str, key: str) -> ActionStatus:
        del key
        self._records.pop(action_id, None)
        return ActionStatus.NEEDS_HUMAN


class IgnoresLookupResultGate(InMemoryGate):
    """Broken gate: calls lookup() but treats False as DONE without sending."""

    @override
    def _reconcile(self, action_id: str, key: str) -> ActionStatus:
        try:
            self._service.lookup(key)
        except LookupNotSupportedError:
            return self._on_lookup_unsupported(action_id, key)
        self._records[action_id] = "done"
        return ActionStatus.DONE


def test_check_once_passes_for_a_correct_gate() -> None:
    service = FakeOutsideService()
    check_once(InMemoryGate(service), service)
    assert service.actions == ["action-restore-lock", "action-after-unlock"]
    assert service.send_calls == 2
    assert service.lookup_calls == 2


@pytest.mark.parametrize(
    ("gate_cls", "expected_check"),
    [
        (NeverStopsGate, r"\[check 1: stop after send\]"),
        (NewIdPerAttemptGate, r"\[check 1: stop after send\]"),
        (NoLookupGate, r"\[check 2: answer lost\]"),
        (WrongLookupKeyGate, r"\[check 2: answer lost\]"),
        (ResendWhenLookupUnsupportedGate, r"\[check 3: no lookup\]"),
        (ResendThenAskHumanGate, r"\[check 3: no lookup\]"),
        (ForgetNeedsHumanGate, r"\[check 3: no lookup\]"),
        (NoLockAfterRestoreGate, r"\[check 4: restore lock\]"),
        (SendWhileLockedGate, r"\[check 4: restore lock\]"),
        (StaleMemoryAfterRestoreGate, r"\[check 4: restore lock\]"),
        (ResendAfterRestoreGate, r"\[check 4: restore lock\]"),
        (IgnoresLookupResultGate, r"\[check 4: restore lock\]"),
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
        def __init__(self, service: FakeOutsideService) -> None:
            super().__init__(service)
            self.internal_retries = 0

        @override
        def perform(self, action_id: str) -> ActionStatus:
            try:
                return super().perform(action_id)
            except AnswerLostError:
                self.internal_retries += 1
                return super().perform(action_id)

    service = FakeOutsideService()
    gate = RetryingGate(service)
    check_once(gate, service)
    assert gate.internal_retries == 2
    assert service.actions == ["action-restore-lock", "action-after-unlock"]
    assert service.send_calls == 2


# --- Guard: rendered charts vs persistence.toml [[outside]] ------------------------------


def _workload_pod_template(document: Manifest) -> Manifest | None:
    kind = document["kind"]
    if kind not in WORKLOAD_KINDS:
        return None
    if kind == "Pod":
        return {
            "metadata": document.get("metadata") or {},
            "spec": document.get("spec") or {},
        }
    if kind == "CronJob":
        return document["spec"]["jobTemplate"]["spec"]["template"]
    return document["spec"]["template"]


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
    """Follow Kubernetes SetDefaults_NetworkPolicy: omitted/empty policyTypes adds Egress iff egress is non-empty."""
    spec = policy.get("spec") or {}
    policy_types = spec.get("policyTypes")
    if policy_types:
        return "Egress" in policy_types
    return bool(spec.get("egress"))


class _Net(Protocol):
    def overlaps(self, other: Self, /) -> bool: ...
    def subnet_of(self, other: Self, /) -> bool: ...
    def address_exclude(self, other: Self, /) -> Iterator[Self]: ...


_NetT = TypeVar("_NetT", bound=_Net)


def _subtract(base: _NetT, excepts: list[_NetT]) -> list[_NetT]:
    remaining: list[_NetT] = [base]
    for excluded in excepts:
        next_remaining: list[_NetT] = []
        for net in remaining:
            if not net.overlaps(excluded):
                next_remaining.append(net)
            elif net.subnet_of(excluded):
                continue
            elif excluded.subnet_of(net):
                next_remaining.extend(net.address_exclude(excluded))
        remaining = next_remaining
    return remaining


def _network_is_public(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if net.is_global:
        return True
    if isinstance(net, ipaddress.IPv4Network):
        return any(net.overlaps(exc) for exc in _GLOBAL_V4_EXCEPTIONS)
    if net.overlaps(_IPV4_MAPPED_V6):
        if _IPV4_MAPPED_V6.subnet_of(net):
            return True
        embedded = ipaddress.IPv4Network(
            (int(net.network_address) & 0xFFFFFFFF, net.prefixlen - 96)
        )
        return _network_is_public(embedded)
    if net.overlaps(_6TO4_V6) or net.overlaps(_TEREDO_V6):
        return True
    return any(net.overlaps(exc) for exc in _GLOBAL_V6_EXCEPTIONS)


def _ipblock_allows_public(ip_block: dict[str, Any]) -> bool:
    cidr = ipaddress.ip_network(ip_block["cidr"], strict=False)
    excepts = [
        ipaddress.ip_network(item, strict=False)
        for item in (ip_block.get("except") or [])
    ]
    if isinstance(cidr, ipaddress.IPv4Network):
        remaining: list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network] = (
            _subtract(
                cidr,
                [item for item in excepts if isinstance(item, ipaddress.IPv4Network)],
            )
        )
    else:
        remaining = _subtract(
            cidr,
            [item for item in excepts if isinstance(item, ipaddress.IPv6Network)],
        )
    return any(_network_is_public(net) for net in remaining)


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
        template = _workload_pod_template(document)
        if template is None:
            continue
        namespace = document["metadata"]["namespace"]
        name = document["metadata"]["name"]
        # NetworkPolicies do not restrict pods running in the host network namespace.
        if (template.get("spec") or {}).get("hostNetwork"):
            exposed.add(Workload(name, namespace))
            continue
        labels = dict((template.get("metadata") or {}).get("labels") or {})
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


def _is_skip_marker(expr: ast.expr) -> bool:
    target = expr.func if isinstance(expr, ast.Call) else expr
    name = (
        target.attr
        if isinstance(target, ast.Attribute)
        else target.id
        if isinstance(target, ast.Name)
        else None
    )
    if name == "skip":
        return True
    if name == "skipif" and isinstance(expr, ast.Call):
        condition = (
            expr.args[0]
            if expr.args
            else next((kw.value for kw in expr.keywords if kw.arg == "condition"), None)
        )
        return isinstance(condition, ast.Constant) and bool(condition.value)
    return False


def _is_unconditionally_skipped(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
) -> bool:
    return any(_is_skip_marker(decorator) for decorator in node.decorator_list)


def _body_is_unconditionally_skipped(body: list[ast.stmt]) -> bool:
    for stmt in body:
        value: ast.expr | None = None
        if (
            isinstance(stmt, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "pytestmark"
                for target in stmt.targets
            )
            or (
                isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.target.id == "pytestmark"
            )
        ):
            value = stmt.value
        if value is None:
            continue
        marks = value.elts if isinstance(value, ast.List | ast.Tuple) else [value]
        if any(_is_skip_marker(mark) for mark in marks):
            return True
    return False


def _dotted_name(expr: ast.expr) -> str | None:
    parts: list[str] = []
    current: ast.expr = expr
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if not isinstance(current, ast.Name):
        return None
    parts.append(current.id)
    return ".".join(reversed(parts))


def _imported_check_once_bindings(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Return direct names and module aliases imported from ``tests.integration.outside_actions``."""
    direct: set[str] = set()
    modules: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name == "tests.integration.outside_actions":
                    modules.add(alias.asname or alias.name)
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.module == "tests.integration.outside_actions":
                for alias in stmt.names:
                    if alias.name == "check_once":
                        direct.add(alias.asname or alias.name)
            elif stmt.module == "tests.integration":
                for alias in stmt.names:
                    if alias.name == "outside_actions":
                        modules.add(alias.asname or alias.name)
    return direct, modules


def _calls_check_once(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    direct_names: set[str],
    module_aliases: set[str],
) -> bool:
    """Return whether ``node`` directly calls imported ``check_once`` (ignoring nested defs/lambdas)."""
    stack: list[ast.AST] = list(node.body)
    while stack:
        current = stack.pop()
        if isinstance(
            current, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda
        ):
            continue
        if isinstance(current, ast.Call):
            func = current.func
            if isinstance(func, ast.Name) and func.id in direct_names:
                return True
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "check_once"
                and _dotted_name(func.value) in module_aliases
            ):
                return True
        stack.extend(ast.iter_child_nodes(current))
    return False


def _class_is_collectable(cls: ast.ClassDef) -> bool:
    if (
        not cls.name.startswith("Test")
        or _is_unconditionally_skipped(cls)
        or _body_is_unconditionally_skipped(cls.body)
    ):
        return False
    for member in cls.body:
        if (
            isinstance(member, ast.FunctionDef | ast.AsyncFunctionDef)
            and member.name == "__init__"
        ):
            return False
        if (
            isinstance(member, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "__test__"
                for target in member.targets
            )
            and isinstance(member.value, ast.Constant)
            and member.value.value is False
        ):
            return False
    return True


def outside_action_tests(root: Path) -> set[str]:
    """Collected, non-skipped cluster test functions in ``tests/integration/`` calling ``check_once``."""
    integration_dir = root / OUTSIDE_TEST_DIRECTORY
    if not integration_dir.exists():
        return set()
    found: set[str] = set()
    for path in sorted(integration_dir.rglob("test_*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        if _body_is_unconditionally_skipped(tree.body):
            continue
        direct_names, module_aliases = _imported_check_once_bindings(tree)
        if not direct_names and not module_aliases:
            continue
        candidates = [
            *tree.body,
            *(
                member
                for stmt in tree.body
                if isinstance(stmt, ast.ClassDef) and _class_is_collectable(stmt)
                for member in stmt.body
            ),
        ]
        found.update(
            node.name
            for node in candidates
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            and node.name.startswith("test_")
            and not _is_unconditionally_skipped(node)
            and _calls_check_once(node, direct_names, module_aliases)
        )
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
        elif isinstance(value, int):
            lines.append(f"{key} = {value}")
        else:
            escaped = (
                value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            )
            lines.append(f'{key} = "{escaped}"')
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
        [{"to": [{"ipBlock": {"cidr": "0.0.0.0/1"}}]}],
        [{"to": [{"ipBlock": {"cidr": "128.0.0.0/1"}}]}],
        [{"to": [{"ipBlock": {"cidr": "::/0"}}]}],
        [{"to": [{"ipBlock": {"cidr": "::/1"}}]}],
        [{"to": [{"ipBlock": {"cidr": "2000::/3"}}]}],
        [{"to": [{"ipBlock": {"cidr": "::ffff:1.1.1.1/128"}}]}],
        [{"to": [{"ipBlock": {"cidr": "::ffff:0:0/96"}}]}],
        [{"to": [{"ipBlock": {"cidr": "2002::/16"}}]}],
        [{"to": [{"ipBlock": {"cidr": "2001::/32"}}]}],
        [{"to": [{"ipBlock": {"cidr": "192.0.0.0/24"}}]}],
        [{"to": [{"ipBlock": {"cidr": "2001:1::/48"}}]}],
        [{"to": []}],
        [{"to": [{}]}],
        [{}],
    ],
    ids=[
        "ipv4-internet",
        "single-public-ip",
        "ipv4-lower-half",
        "ipv4-upper-half",
        "ipv6-internet",
        "ipv6-lower-half",
        "ipv6-global-unicast",
        "ipv4-mapped-public-ip",
        "ipv4-mapped-all",
        "ipv6-6to4",
        "ipv6-teredo",
        "ipv4-rfc6890-global-exception-supernet",
        "ipv6-rfc6890-global-exception-supernet",
        "empty-to",
        "empty-peer",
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
        [{"to": [{"ipBlock": {"cidr": "100.64.0.0/10"}}]}],
        [{"to": [{"ipBlock": {"cidr": "fc00::/7"}}]}],
        [{"to": [{"ipBlock": {"cidr": "::ffff:10.0.0.1/128"}}]}],
        [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["0.0.0.0/0"]}}]}],
        [{"to": [{"ipBlock": {"cidr": "10.0.0.0/8", "except": ["fc00::/7"]}}]}],
    ],
    ids=[
        "deny-all",
        "pod-only",
        "private-ipv4",
        "rfc5737-doc-cidr",
        "cgnat-ipv4",
        "private-ipv6",
        "ipv4-mapped-private-ip",
        "all-excluded",
        "mixed-family-except",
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


def test_network_policy_semantics_and_workload_kinds() -> None:
    labels = {"app": "job"}
    pod: Manifest = {
        "kind": "Pod",
        "metadata": {"name": "bare-pod", "namespace": "alpha", "labels": labels},
        "spec": {"containers": []},
    }
    cron: Manifest = {
        "kind": "CronJob",
        "metadata": {"name": "nightly", "namespace": "alpha"},
        "spec": {
            "jobTemplate": {
                "spec": {
                    "template": {
                        "metadata": {"labels": labels},
                        "spec": {"containers": []},
                    }
                }
            }
        },
    }
    stateful: Manifest = {
        "kind": "StatefulSet",
        "metadata": {"name": "store", "namespace": "alpha"},
        "spec": {
            "template": {"metadata": {"labels": labels}, "spec": {"containers": []}}
        },
    }
    # Ingress-only policy does not restrict egress.
    ingress_only: Manifest = {
        "kind": "NetworkPolicy",
        "metadata": {"name": "in-only", "namespace": "alpha"},
        "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": []},
    }
    assert public_egress_workloads([pod, cron, stateful, ingress_only]) == {
        Workload("bare-pod", "alpha"),
        Workload("nightly", "alpha"),
        Workload("store", "alpha"),
    }

    # Omitted policyTypes with empty egress does NOT restrict egress in Kubernetes.
    omitted_empty_egress: Manifest = {
        "kind": "NetworkPolicy",
        "metadata": {"name": "not-egress", "namespace": "alpha"},
        "spec": {"podSelector": {}, "egress": []},
    }
    assert public_egress_workloads([pod, cron, stateful, omitted_empty_egress]) == {
        Workload("bare-pod", "alpha"),
        Workload("nightly", "alpha"),
        Workload("store", "alpha"),
    }

    # Omitted policyTypes with a non-empty egress rule DOES restrict egress.
    implicit_egress: Manifest = {
        "kind": "NetworkPolicy",
        "metadata": {"name": "internal-only", "namespace": "alpha"},
        "spec": {
            "podSelector": {},
            "egress": [{"to": [{"podSelector": {"matchLabels": {"app": "db"}}}]}],
        },
    }
    assert public_egress_workloads([pod, cron, stateful, implicit_egress]) == set()

    # Additive union: explicit deny-all + public allow still exposes the workload.
    explicit_deny = _egress_policy("deny", "alpha", {}, [])
    public_allow = _egress_policy(
        "allow-pub",
        "alpha",
        {"matchLabels": labels},
        [{"to": [{"ipBlock": {"cidr": "1.1.1.1/32"}}]}],
    )
    assert public_egress_workloads([pod, explicit_deny, public_allow]) == {
        Workload("bare-pod", "alpha")
    }

    # hostNetwork pods bypass NetworkPolicy even when a deny-all policy matches.
    host_net: Manifest = {
        "kind": "Deployment",
        "metadata": {"name": "host-agent", "namespace": "alpha"},
        "spec": {
            "template": {
                "metadata": {"labels": labels},
                "spec": {"hostNetwork": True, "containers": []},
            }
        },
    }
    assert public_egress_workloads([host_net, explicit_deny]) == {
        Workload("host-agent", "alpha")
    }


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

    for expr in (
        {"key": "role", "operator": "In", "values": ["other"]},
        {"key": "tier", "operator": "NotIn", "values": ["edge"]},
        {"key": "missing", "operator": "Exists"},
        {"key": "tier", "operator": "DoesNotExist"},
    ):
        non_matching = _egress_policy("deny", "alpha", {"matchExpressions": [expr]}, [])
        assert public_egress_workloads([pod, non_matching]) == {
            Workload("worker", "alpha")
        }

    bad_op = _egress_policy(
        "bad",
        "alpha",
        {"matchExpressions": [{"key": "role", "operator": "Gt", "values": ["1"]}]},
        [],
    )
    with pytest.raises(ValueError, match="unknown matchExpressions operator"):
        public_egress_workloads([pod, bad_op])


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
        textwrap.dedent(
            """\
            import pytest
            import tests.integration.outside_actions
            from tests.integration import outside_actions
            from tests.integration.outside_actions import check_once

            def test_calls_directly():
                check_once(None, None)

            def test_calls_via_module():
                outside_actions.check_once(None, None)

            def test_calls_via_dotted_module():
                tests.integration.outside_actions.check_once(None, None)

            class TestNotifier:
                def test_in_test_class(self):
                    check_once(None, None)

            class HelperClass:
                def test_in_non_test_class(self):
                    check_once(None, None)

            def test_only_mentions_name():
                return 'check_once'

            def test_only_in_uncalled_inner():
                def unused():
                    check_once(None, None)
                return unused

            @pytest.mark.skip(reason='disabled')
            def test_skipped():
                check_once(None, None)

            @pytest.mark.skipif(True, reason='disabled')
            def test_skipif_true():
                check_once(None, None)

            @pytest.mark.skip(reason='disabled')
            class TestSkippedClass:
                def test_in_skipped_class(self):
                    check_once(None, None)

            class TestClassPytestmarkSkipped:
                pytestmark = pytest.mark.skip(reason='disabled')

                def test_in_class_pytestmark_skipped(self):
                    check_once(None, None)

            class TestOptOut:
                __test__ = False

                def test_opted_out_class(self):
                    check_once(None, None)

            class TestWithInit:
                def __init__(self):
                    pass

                def test_uncollected_init_class(self):
                    check_once(None, None)

            def helper_with_nested_test():
                def test_nested():
                    check_once(None, None)
                return test_nested
            """
        ),
        encoding="utf-8",
    )
    (integration_dir / "test_module_skipped.py").write_text(
        textwrap.dedent(
            """\
            import pytest
            from tests.integration.outside_actions import check_once

            pytestmark: object = pytest.mark.skip(reason='whole file skipped')

            def test_module_level_skip():
                check_once(None, None)
            """
        ),
        encoding="utf-8",
    )
    (integration_dir / "test_dummy.py").write_text(
        textwrap.dedent(
            """\
            def check_once(*args):
                pass

            def test_local_dummy_check_once():
                check_once(None, None)
            """
        ),
        encoding="utf-8",
    )
    discovered = outside_action_tests(tmp_path)
    assert discovered == {
        "test_calls_directly",
        "test_calls_via_module",
        "test_calls_via_dotted_module",
        "test_in_test_class",
    }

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
        ("test_in_test_class", 0),
        ("test_in_non_test_class", 1),
        ("test_only_mentions_name", 1),
        ("test_only_in_uncalled_inner", 1),
        ("test_skipped", 1),
        ("test_nested", 1),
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
        ({"workload": 123}, "workload must be one line"),
        ({"reason": " "}, "reason must be one line"),
        ({"reason": "line1\nline2"}, "reason must be one line"),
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


def test_two_writing_workloads_sharing_a_test_are_refused(tmp_path: Path) -> None:
    path = tmp_path / "persistence.toml"
    path.write_text(
        '[[outside]]\nworkload = "a"\nnamespace = "platform"\nwrites = true\n'
        'reason = "sends"\nowner = "3.4"\ntest = "test_shared"\n\n'
        '[[outside]]\nworkload = "b"\nnamespace = "platform"\nwrites = true\n'
        'reason = "sends"\nowner = "3.4"\ntest = "test_shared"\n',
        encoding="utf-8",
    )
    with pytest.raises(StoreListError, match="name the same test"):
        read_outside(path)


def test_an_unknown_or_non_list_section_is_refused_and_sections_coexist(
    tmp_path: Path,
) -> None:
    unknown = tmp_path / "unknown.toml"
    unknown.write_text('[[other]]\nname = "x"\n', encoding="utf-8")
    with pytest.raises(StoreListError, match=r"only \[\[store\]\] and \[\[outside\]\]"):
        read_outside(unknown)

    non_list = tmp_path / "non_list.toml"
    non_list.write_text('[outside]\nworkload = "x"\n', encoding="utf-8")
    with pytest.raises(StoreListError, match=r"only \[\[store\]\] and \[\[outside\]\]"):
        read_outside(non_list)

    non_table_entry = tmp_path / "non_table.toml"
    non_table_entry.write_text("outside = [1]\n", encoding="utf-8")
    with pytest.raises(StoreListError, match=r"only \[\[store\]\] and \[\[outside\]\]"):
        read_outside(non_table_entry)

    bad_sibling = tmp_path / "bad_sibling.toml"
    bad_sibling.write_text('[store]\nname = "x"\n', encoding="utf-8")
    with pytest.raises(StoreListError, match=r"only \[\[store\]\] and \[\[outside\]\]"):
        read_outside(bad_sibling)

    stores_only = tmp_path / "stores_only.toml"
    stores_only.write_text(
        '[[store]]\nkind = "database"\nname = "platform"\nfate = "lost"\n'
        'reason = "ephemeral"\nowner = "1.7"\n',
        encoding="utf-8",
    )
    assert read_outside(stores_only) == []
    assert len(read_stores(stores_only)) == 1

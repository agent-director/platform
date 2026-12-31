"""Reads ``persistence.toml``, the fate of everything the platform stores and outside egress.

Guards compare the list with what exists: ``tests/unit/test_persistence_list.py`` and
``tests/unit/test_outside_actions.py`` with the rendered charts, and
``test_persistence_live.py`` with a running cluster.
"""

import re
import tomllib
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

from contracts.uids import CUID2_BODY_PATTERN
from scripts.release import OWNER, one_line
from tests.integration.conftest import REPO_ROOT

STORES_FILE = "tests/integration/persistence.toml"
# The directory whose tests prove that a store is restored.
PROOF_DIRECTORY = "tests/integration/recovery"
PROOF_PENDING = "recovery job"
# The directory whose cluster tests prove that an outside action happens once.
OUTSIDE_TEST_DIRECTORY = "tests/integration"
ALLOWED_SECTIONS = frozenset({"store", "outside"})

# What the charts declare.
CHART_KINDS = ("database", "volume", "bucket", "secret")
# Before a kind: no chart declares the store. Something creates it while the platform runs.
RUNTIME = "runtime-"
KINDS = (*CHART_KINDS, *(f"{RUNTIME}{kind}" for kind in CHART_KINDS))
FATES = ("restored", "lost", "outside")

# The parts of a name that differ between stores of the same entry.
PLACEHOLDERS = {
    "<n>": r"[0-9]+",  # the number of the pod, at the end of a StatefulSet's claim
    "<role>": r"[a-z0-9-]+",  # a database role; the operator makes a Secret for each
    "<id>": CUID2_BODY_PATTERN,  # the body of a first-party id
}

REQUIRED_FIELDS = ("kind", "name", "fate", "reason", "owner")
PROOF_FIELDS = ("proof", "proof_pending")
OUTSIDE_REQUIRED_FIELDS = ("workload", "namespace", "writes", "reason", "owner")


class StoreListError(ValueError):
    """``persistence.toml`` has an entry that says too little or too much."""


@dataclass(frozen=True, order=True)
class Store:
    """Something that holds data. A store outside the namespaces has none."""

    kind: str
    name: str
    namespace: str = ""

    def __str__(self) -> str:
        where = f" in namespace {self.namespace}" if self.namespace else ""
        return f"{self.kind}/{self.name}{where}"


@dataclass(frozen=True)
class Entry:
    store: Store
    fate: str
    reason: str
    owner: str
    proof: str | None

    def covers(self, store: Store) -> bool:
        """Whether this entry decides about ``store``, found in a cluster."""
        pattern = re.escape(self.store.name)
        for placeholder, values in PLACEHOLDERS.items():
            pattern = pattern.replace(placeholder, values)
        return (
            store.kind == self.store.kind.removeprefix(RUNTIME)
            and store.namespace == self.store.namespace
            and re.fullmatch(pattern, store.name) is not None
        )


def in_a_namespace(kind: str, name: str) -> bool:
    """Whether such a store belongs to one namespace: a Secret or a claim, not a path."""
    kind = kind.removeprefix(RUNTIME)
    return kind == "secret" or (kind == "volume" and not name.startswith("/"))


def _validate_fields(
    where: str,
    item: dict[str, Any],
    required: tuple[str, ...],
    allowed: tuple[str, ...],
    *,
    bool_fields: frozenset[str] = frozenset(),
) -> None:
    for name in required:
        if name not in item:
            raise StoreListError(f"{where}: missing {name}")
    for name, value in item.items():
        if name not in allowed:
            raise StoreListError(f"{where}: unknown field {one_line(name)}")
        if name in bool_fields:
            if not isinstance(value, bool):
                raise StoreListError(f"{where}: {name} must be true or false")
            continue
        if not isinstance(value, str) or not value.strip() or one_line(value) != value:
            raise StoreListError(f"{where}: {name} must be one line of text")
    if OWNER.fullmatch(item["owner"]) is None:
        raise StoreListError(f"{where}: owner is not a roadmap item id")


_EntryT = TypeVar("_EntryT")


def _read_section(
    path: Path,
    section: str,
    label_field: str,
    parse: Callable[[str, dict[str, Any]], _EntryT],
    key_of: Callable[[_EntryT], Any],
    duplicate_noun: str,
) -> list[_EntryT]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    if set(data) - ALLOWED_SECTIONS or any(
        not isinstance(value, list) or not all(isinstance(item, dict) for item in value)
        for value in data.values()
    ):
        raise StoreListError(
            f"{path.name}: only [[store]] and [[outside]] entries are allowed"
        )
    items: list[dict[str, Any]] = data.get(section, [])
    entries = [
        parse(
            f"{path.name}: [[{section}]] #{index} ({item.get(label_field, f'no {label_field}')})",
            item,
        )
        for index, item in enumerate(items, start=1)
    ]
    if len({key_of(entry) for entry in entries}) != len(entries):
        raise StoreListError(f"{path.name}: a {duplicate_noun} is listed twice")
    return entries


def _entry(where: str, item: dict[str, Any]) -> Entry:
    _validate_fields(
        where,
        item,
        REQUIRED_FIELDS,
        (*REQUIRED_FIELDS, "namespace", *PROOF_FIELDS),
    )
    store = Store(item["kind"], item["name"], item.get("namespace", ""))
    if store.kind not in KINDS:
        raise StoreListError(f"{where}: kind must be one of {', '.join(KINDS)}")
    if bool(store.namespace) != in_a_namespace(store.kind, store.name):
        raise StoreListError(
            f"{where}: a Secret or a claim needs a namespace, and no other store has one"
        )
    if re.search(r"[*?\[\]]", store.name) or not set(
        re.findall(r"<.*?>", store.name)
    ) <= set(PLACEHOLDERS):
        raise StoreListError(
            f"{where}: a name may vary only in {', '.join(PLACEHOLDERS)}"
        )
    if item["fate"] not in FATES:
        raise StoreListError(f"{where}: fate must be one of {', '.join(FATES)}")
    if store.kind.endswith("volume") and item["fate"] == "restored":
        raise StoreListError(
            f"{where}: no backup holds a volume. What comes back is a database or a "
            "bucket, so say restored there, and lost here"
        )
    proofs = [name for name in PROOF_FIELDS if name in item]
    if len(proofs) != (1 if item["fate"] == "restored" else 0):
        raise StoreListError(
            f"{where}: a restored store needs either {' or '.join(PROOF_FIELDS)}, and no "
            "other store may have one"
        )
    if item.get("proof_pending", PROOF_PENDING) != PROOF_PENDING:
        raise StoreListError(f"{where}: proof_pending must be {PROOF_PENDING!r}")
    return Entry(store, item["fate"], item["reason"], item["owner"], item.get("proof"))


def read_stores(path: Path = REPO_ROOT / STORES_FILE) -> list[Entry]:
    return _read_section(path, "store", "name", _entry, lambda e: e.store, "store")


@dataclass(frozen=True, order=True)
class Workload:
    """A workload in a namespace."""

    name: str
    namespace: str

    def __str__(self) -> str:
        return f"{self.namespace}/{self.name}"


@dataclass(frozen=True)
class OutsideEntry:
    """A decision about a workload whose NetworkPolicies allow egress to public addresses."""

    workload: Workload
    writes: bool
    reason: str
    owner: str
    test: str | None


def _outside_entry(where: str, item: dict[str, Any]) -> OutsideEntry:
    _validate_fields(
        where,
        item,
        OUTSIDE_REQUIRED_FIELDS,
        (*OUTSIDE_REQUIRED_FIELDS, "test"),
        bool_fields=frozenset({"writes"}),
    )
    writes: bool = item["writes"]
    test: str | None = item.get("test")
    if writes and test is None:
        raise StoreListError(
            f'{where}: a workload with writes = true needs test = "<test>"'
        )
    if not writes and test is not None:
        raise StoreListError(
            f"{where}: a workload with writes = false may not name a test"
        )
    return OutsideEntry(
        Workload(item["workload"], item["namespace"]),
        writes,
        item["reason"],
        item["owner"],
        test,
    )


def read_outside(path: Path = REPO_ROOT / STORES_FILE) -> list[OutsideEntry]:
    entries = _read_section(
        path, "outside", "workload", _outside_entry, lambda e: e.workload, "workload"
    )
    tests = [entry.test for entry in entries if entry.test is not None]
    if len(set(tests)) != len(tests):
        raise StoreListError(
            f"{path.name}: two [[outside]] entries name the same test; each writing "
            "workload needs its own check_once test"
        )
    return entries


def undecided_outside(workloads: Iterable[Workload]) -> str:
    """What to do about workloads with public egress and no entry, with the lines to add."""
    lines = [
        f'[[outside]]\nworkload = "{workload.name}"\n'
        f'namespace = "{workload.namespace}"\n'
        'writes = false\nreason = ""\nowner = ""\n'
        for workload in sorted(workloads)
    ]
    return (
        "Decide whether these workloads with public egress write to the outside, "
        f"and add to {STORES_FILE}:\n\n" + "\n".join(lines) + "\n"
        'When writes = true, also add test = "<test>", a cluster test in '
        f"{OUTSIDE_TEST_DIRECTORY} that calls check_once. "
        "See tests/README.md, Outside actions."
    )


def runtime_stores_without_entry(
    stores: Iterable[Store], entries: list[Entry]
) -> set[Store]:
    """The live ``stores`` that no entry covers, under the kind that their entry needs.

    The unit guard finds what the charts declare, so these were created at run time.
    """
    return {
        Store(f"{RUNTIME}{store.kind}", store.name, store.namespace)
        for store in stores
        if not any(entry.covers(store) for entry in entries)
    }


def undecided(stores: Iterable[Store]) -> str:
    """What to do about stores without an entry, with the lines to add."""
    lines = [
        f'[[store]]\nkind = "{store.kind}"\nname = "{store.name}"\n'
        + (f'namespace = "{store.namespace}"\n' if store.namespace else "")
        + 'fate = ""\nreason = ""\nowner = ""\n'
        for store in sorted(stores)
    ]
    return (
        "Decide what becomes of these stores when the machine is lost, and add to "
        f"{STORES_FILE}:\n\n" + "\n".join(lines) + "\n"
        f'fate is one of {", ".join(FATES)}. A restored store also needs proof = "<test>", '
        f"a test in {PROOF_DIRECTORY}. See tests/README.md, Persistence list."
    )

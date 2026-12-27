"""Reads ``persistence.toml``, the fate of everything the platform stores.

Two guards compare the list with what exists: ``tests/unit/test_persistence_list.py`` with
the rendered charts, and ``test_persistence_live.py`` with a running cluster.
"""

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from scripts.release import OWNER, one_line
from tests.integration.conftest import REPO_ROOT

STORES_FILE = "tests/integration/persistence.toml"
# The directory whose tests prove that a store is restored.
PROOF_DIRECTORY = "tests/integration/recovery"
PROOF_PENDING = "recovery job"

# What the charts declare.
CHART_KINDS = ("database", "volume", "bucket", "secret")
# Before a kind: no chart declares the store. Something creates it while the platform runs.
RUNTIME = "runtime-"
KINDS = (*CHART_KINDS, *(f"{RUNTIME}{kind}" for kind in CHART_KINDS))
FATES = ("restored", "lost", "outside")

# The operator makes one Secret per database role. They count as one store.
DATABASE_CREDENTIALS = "*.credentials.postgresql.acid.zalan.do"

# The end of a claim's name that a StatefulSet makes: the number of the pod.
NUMBERED = "-*"

REQUIRED_FIELDS = ("kind", "name", "fate", "reason", "owner")
PROOF_FIELDS = ("proof", "proof_pending")


class StoreListError(ValueError):
    """``persistence.toml`` has an entry that says too little or too much."""


@dataclass(frozen=True, order=True)
class Store:
    """Something that holds data. Its name is the same in every namespace."""

    kind: str
    name: str

    def __str__(self) -> str:
        return f"{self.kind}/{self.name}"


@dataclass(frozen=True)
class Entry:
    store: Store
    fate: str
    reason: str
    owner: str
    proof: str | None

    def covers(self, store: Store) -> bool:
        """Whether this entry decides about ``store``, found in a cluster."""
        if store.kind != self.store.kind.removeprefix(RUNTIME):
            return False
        if self.store.kind == "volume" and self.store.name.endswith(NUMBERED):
            stem = re.escape(self.store.name.removesuffix("*"))
            return re.fullmatch(rf"{stem}\d+", store.name) is not None
        return fnmatchcase(store.name, self.store.name)


def _entry(where: str, item: dict[str, Any]) -> Entry:
    for name in REQUIRED_FIELDS:
        if name not in item:
            raise StoreListError(f"{where}: missing {name}")
    for name, value in item.items():
        if name not in (*REQUIRED_FIELDS, *PROOF_FIELDS):
            raise StoreListError(f"{where}: unknown field {one_line(name)}")
        if not isinstance(value, str) or not value.strip() or one_line(value) != value:
            raise StoreListError(f"{where}: {name} must be one line of text")
    store = Store(item["kind"], item["name"])
    if store.kind not in KINDS:
        raise StoreListError(f"{where}: kind must be one of {', '.join(KINDS)}")
    if re.search(r"[*?\[]", store.name) and not (
        store == Store("secret", DATABASE_CREDENTIALS)
        or (store.kind == "volume" and re.fullmatch(r"[a-z0-9.-]+-\*", store.name))
        or (
            store.kind.startswith(RUNTIME)
            and re.fullmatch(r"[a-z0-9][a-z0-9._-]*\*", store.name)
        )
    ):
        raise StoreListError(
            f"{where}: only the name of a {RUNTIME} store or of a numbered claim may be "
            "a pattern, and only with a * at its end"
        )
    if item["fate"] not in FATES:
        raise StoreListError(f"{where}: fate must be one of {', '.join(FATES)}")
    if OWNER.fullmatch(item["owner"]) is None:
        raise StoreListError(f"{where}: owner is not a roadmap item id")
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
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    items = data.get("store", [])
    if set(data) - {"store"} or not isinstance(items, list):
        raise StoreListError(f"{path.name}: only [[store]] entries are allowed")
    entries = [
        _entry(f"{path.name}: [[store]] #{index} ({item.get('name', 'no name')})", item)
        for index, item in enumerate(items, start=1)
    ]
    if len({entry.store for entry in entries}) != len(entries):
        raise StoreListError(f"{path.name}: a store is listed twice")
    return entries


def runtime_stores_without_entry(
    stores: Iterable[Store], entries: list[Entry]
) -> set[Store]:
    """The live ``stores`` that no entry covers, under the kind that their entry needs.

    The unit guard finds what the charts declare, so these were created at run time.
    """
    return {
        Store(f"{RUNTIME}{store.kind}", store.name)
        for store in stores
        if not any(entry.covers(store) for entry in entries)
    }


def undecided(stores: Iterable[Store]) -> str:
    """What to do about stores without an entry, with the lines to add."""
    lines = [
        f'[[store]]\nkind = "{store.kind}"\nname = "{store.name}"\n'
        'fate = ""\nreason = ""\nowner = ""\n'
        for store in sorted(stores)
    ]
    return (
        "Decide what becomes of these stores when the machine is lost, and add to "
        f"{STORES_FILE}:\n\n" + "\n".join(lines) + "\n"
        f'fate is one of {", ".join(FATES)}. A restored store also needs proof = "<test>", '
        f"a test in {PROOF_DIRECTORY}. See tests/README.md, Persistence list."
    )

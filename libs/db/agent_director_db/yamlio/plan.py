"""From validated bundle rows to the rows an import would insert.

The plan resolves every natural-key reference to an id, gives each new row its id
(a credential and an outside account keep the id they were exported with), checks
each row with the same ``validate_row`` the write path uses, and orders the
inserts. It also lists the conflicts with what the target already holds. Building a
plan reads no database state beyond the snapshot it is given, so a dry run and an
apply see the same plan for the same snapshot.
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Final

from pydantic import BaseModel

from agent_director_db.ids import make_id, prefix_for
from agent_director_db.models.config_schemas import RowValidationError, validate_row
from agent_director_db.yamlio.errors import ImportRejectCode, ImportRejected
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    DEFINITIONS_SCOPE,
    ChildKind,
    Col,
    ExportKind,
    Scope,
    allowlist,
    writes_id,
)
from agent_director_db.yamlio.snapshot import Snapshot, key_text, render_kind

__all__ = [
    "Plan",
    "PlannedRow",
    "Resolver",
    "build_plan",
    "conflict_error",
    "find_conflicts",
    "resolve_column",
    "target_index",
]

Key = tuple[object, ...]
_PASSED_THROUGH: Final = frozenset({"json", "plain", "time", "numeric"})


def target_index(snapshot: Snapshot) -> dict[tuple[str, Key], str]:
    """Map ``(kind, natural key)`` to the id of every row the target holds.

    A row of a table without an id (such as ``project_members``) is in the map with
    an empty id, as in the bundle's own index, so the keys are all the target's rows.
    """
    index: dict[tuple[str, Key], str] = {}
    for kind in DEFINITION_KINDS:
        for row in render_kind(kind, snapshot):
            index[(kind.name, row.key)] = row.id
    return index


@dataclass
class Resolver:
    """Resolves a natural-key reference to an id: first in the bundle, then, when
    allowed, in the target."""

    bundle: dict[tuple[str, Key], str] = field(default_factory=dict)
    target: Mapping[tuple[str, Key], str] | None = None

    def lookup(self, kind: str, key: Key) -> str | None:
        found = self.bundle.get((kind, key))
        if found is None and self.target is not None:
            found = self.target.get((kind, key))
        return found


@dataclass
class PlannedRow:
    """One top-level row to insert, with its nested rows."""

    kind: ExportKind
    model: BaseModel
    label: str
    key: Key
    id: str
    values: dict[str, Any]
    children: list[tuple[ChildKind, list[dict[str, Any]]]]
    owner: str | None
    project: str | None


@dataclass
class Plan:
    rows: dict[str, list[PlannedRow]]
    resolver: Resolver

    def counts(self) -> dict[str, int]:
        return {
            kind.name: len(self.rows.get(kind.name, [])) for kind in DEFINITION_KINDS
        }

    def ordered(self, kind: ExportKind) -> list[PlannedRow]:
        """Rows in insert order: with a sequence column, by its number; with an
        override column, the rows with no override first."""
        rows = self.rows.get(kind.name, [])
        if kind.sequence_column is not None:
            number = kind.sequence_column
            rows = sorted(rows, key=lambda row: row.values[number])
        if kind.override_column is None:
            return rows
        column = kind.override_column
        return [row for row in rows if row.values[column] is None] + [
            row for row in rows if row.values[column] is not None
        ]


def _refuse(message: str) -> ImportRejected:
    return ImportRejected(message)


def _key_of(kind: ExportKind, dumped: Mapping[str, Any]) -> Key:
    return tuple(dumped[name] for name in kind.natural_key)


def _target_key(
    col: Col, value: object, owner: str | None, project: str | None
) -> tuple[str, Key]:
    """The kind and natural key a reference column names."""
    assert col.target is not None
    if col.render == "login":
        return "users", (value,)
    if col.render == "credential_ref":
        assert isinstance(value, Mapping)
        scoped = project if value["scope"] == "project" else None
        return "credentials", (owner, scoped, value["slug"])
    if col.render == "credential":
        return "credentials", (owner, None, value)
    if col.render == "binding_name":
        return "project_integration_bindings", (owner, project, value)
    if col.target == "projects":
        return "projects", (owner, value)
    if col.target == "repo_bindings":
        return "repo_bindings", (owner, project, value)
    if col.target == "credentials":
        return "credentials", (owner, project, value)
    return col.target, (owner, value)


def _resolve(
    col: Col,
    value: object,
    owner: str | None,
    project: str | None,
    resolver: Resolver,
    label: str,
) -> object:
    if value is None:
        return None
    if col.render in _PASSED_THROUGH:
        return value.value if isinstance(value, Enum) else value
    kind, key = _target_key(col, value, owner, project)
    found = resolver.lookup(kind, key)
    if found is None:
        raise _refuse(f"{label}: unresolved reference {col.bundle}")
    return found


resolve_column = _resolve
"""Resolve one exported value of ``col`` to the value the database stores."""


def _canonical(model: Any, values: dict[str, Any], label: str) -> dict[str, Any]:
    """Run the write path's own checks and take its canonical JSONB values."""
    try:
        return validate_row(model, values)
    except RowValidationError as error:
        failure = f"{label}: {error}"
    raise ImportRejected(failure)


def _child_rows(
    child: ChildKind,
    items: Sequence[Any],
    parent: dict[str, Any],
    parent_label: str,
    resolver: Resolver,
    owner: str | None,
    project: str | None,
    node_ids: Mapping[str, str],
    scope: Scope,
) -> list[dict[str, Any]]:
    cols = allowlist(child, scope)
    rows: list[dict[str, Any]] = []
    counters: dict[object, int] = defaultdict(int)
    # A child whose id the bundle carries keeps it; any other gets a new one.
    has_id = "id" in child.model.__table__.c and not writes_id(child.id_policy, scope)
    for index, item in enumerate(items):
        label = f"{parent_label}.{child.field}[{index}]"
        dumped = {cols[0].bundle: item} if child.scalar else item
        values: dict[str, Any] = {
            child.parent_column: parent["id"],
            "owner_id": parent["owner_id"],
        }
        if "project_id" in child.model.__table__.c:
            values["project_id"] = parent["project_id"]
        if has_id:
            values["id"] = make_id(prefix_for(child.table))
        for col in cols:
            if col.render == "node_key":
                node = node_ids.get(dumped[col.bundle])
                if node is None:
                    raise _refuse(f"{label}: unresolved reference {col.bundle}")
                values[col.column] = node
            else:
                values[col.column] = _resolve(
                    col, dumped[col.bundle], owner, project, resolver, label
                )
        if child.position_column is not None:
            group = dumped[child.position_group] if child.position_group else None
            values[child.position_column] = counters[group]
            counters[group] += 1
        rows.append(_canonical(child.model, values, label))
    return rows


def _node_ids(
    child_rows: Mapping[str, list[dict[str, Any]]],
) -> dict[str, str]:
    return {row["node_key"]: row["id"] for row in child_rows.get("nodes", [])}


def _plan_children(
    kind: ExportKind,
    dumped: Mapping[str, Any],
    parent: dict[str, Any],
    label: str,
    resolver: Resolver,
    owner: str | None,
    project: str | None,
    scope: Scope,
) -> list[tuple[ChildKind, list[dict[str, Any]]]]:
    planned: list[tuple[ChildKind, list[dict[str, Any]]]] = []
    by_field: dict[str, list[dict[str, Any]]] = {}
    for child in kind.children:
        node_ids = _node_ids(by_field) if child.field == "edges" else {}
        rows = _child_rows(
            child,
            dumped[child.field],
            parent,
            label,
            resolver,
            owner,
            project,
            node_ids,
            scope,
        )
        by_field[child.field] = rows
        planned.append((child, rows))
    return planned


def _id_not_allowed(scope: Scope) -> str:
    if scope == DEFINITIONS_SCOPE:
        return "id is not allowed in the definitions scope"
    return "id is not allowed for this kind"


def _require_id_rule(
    kind: ExportKind, model: BaseModel, label: str, scope: Scope
) -> None:
    """A row carries its id exactly when the kind writes it in ``scope``."""
    identifier = getattr(model, "id", None)
    if writes_id(kind.id_policy, scope):
        if identifier is None:
            raise _refuse(f"{label}: id is required")
    elif identifier is not None:
        raise _refuse(f"{label}: {_id_not_allowed(scope)}")
    for child in kind.children:
        if child.scalar:
            continue
        for position, item in enumerate(getattr(model, child.field, [])):
            carried = getattr(item, "id", None)
            if writes_id(child.id_policy, scope):
                if carried is None:
                    raise _refuse(f"{label}.{child.field}[{position}]: id is required")
            elif carried is not None:
                raise _refuse(f"{label}.{child.field}: {_id_not_allowed(scope)}")


def _assign_ids(
    parsed: Mapping[str, Sequence[BaseModel]], scope: Scope
) -> dict[tuple[str, Key], str]:
    index: dict[tuple[str, Key], str] = {}
    seen_child_ids: dict[str, set[str]] = defaultdict(set)
    for kind in DEFINITION_KINDS:
        seen_ids: set[str] = set()
        for position, model in enumerate(parsed.get(kind.name, ())):
            label = f"{kind.name}[{position}]"
            _require_id_rule(kind, model, label, scope)
            dumped = model.model_dump(by_alias=True)
            key = _key_of(kind, dumped)
            if (kind.name, key) in index:
                raise _refuse(f"{label}: the natural key repeats an earlier row")
            if writes_id(kind.id_policy, scope):
                identifier = str(dumped["id"])
                if identifier in seen_ids:
                    raise _refuse(f"{label}: the id repeats an earlier row")
                seen_ids.add(identifier)
            elif "id" in kind.model.__table__.c:
                identifier = make_id(prefix_for(kind.table))
            else:
                identifier = ""
            for child in kind.children:
                if child.scalar or not writes_id(child.id_policy, scope):
                    continue
                for item in dumped[child.field]:
                    child_id = str(item["id"])
                    if child_id in seen_child_ids[child.table]:
                        raise _refuse(
                            f"{label}.{child.field}: the id repeats an earlier row"
                        )
                    seen_child_ids[child.table].add(child_id)
            index[(kind.name, key)] = identifier
    return index


def build_plan(
    parsed: Mapping[str, Sequence[BaseModel]],
    target: Mapping[tuple[str, Key], str] | None,
    scope: Scope = DEFINITIONS_SCOPE,
) -> Plan:
    """Resolve and check every row; ``target`` (when given) resolves references the
    bundle does not define.

    In the records scope every row that has an id keeps the one the bundle
    carries (a deployment, node or edge gets a new one, as they have no id in a
    bundle); in the definitions scope only credentials and outside accounts do.
    """
    resolver = Resolver(_assign_ids(parsed, scope), target)
    rows: dict[str, list[PlannedRow]] = {}
    for kind in DEFINITION_KINDS:
        planned: list[PlannedRow] = []
        columns = allowlist(kind, scope)
        for position, model in enumerate(parsed.get(kind.name, ())):
            label = f"{kind.name}[{position}]"
            dumped = model.model_dump(by_alias=True)
            key = _key_of(kind, dumped)
            identifier = resolver.bundle[(kind.name, key)]
            owner = dumped.get("owner")
            project = dumped.get("project")
            values: dict[str, Any] = {}
            if identifier:
                values["id"] = identifier
            for col in columns:
                if col.bundle == "id":
                    continue
                values[col.column] = _resolve(
                    col, dumped[col.bundle], owner, project, resolver, label
                )
            values = _canonical(kind.model, values, label)
            children = _plan_children(
                kind, dumped, values, label, resolver, owner, project, scope
            )
            planned.append(
                PlannedRow(
                    kind,
                    model,
                    label,
                    key,
                    identifier,
                    values,
                    children,
                    owner,
                    project,
                )
            )
        rows[kind.name] = planned
    _check_repo_positions(rows.get("repo_bindings", []))
    return Plan(rows, resolver)


def _check_repo_positions(rows: Sequence[PlannedRow]) -> None:
    seen: set[tuple[object, object, object]] = set()
    for row in rows:
        place = (row.owner, row.project, row.values["position"])
        if place in seen:
            raise _refuse(f"{row.label}: the position repeats an earlier row")
        seen.add(place)


def find_conflicts(plan: Plan, target: Snapshot, merge: bool) -> list[str]:
    """Every way the plan collides with the target, sorted.

    Natural keys (a null part matches a null part), preserved ids (of credentials
    and outside accounts) and the ``(project, position)`` of repository bindings are
    always checked; without ``merge``, a table the plan writes to that already holds
    rows is a conflict too.
    """
    conflicts: set[str] = set()
    for kind in DEFINITION_KINDS:
        rows = plan.rows.get(kind.name, [])
        if not rows:
            continue
        existing = render_kind(kind, target)
        if not merge and existing:
            conflicts.add(f"{kind.name}: target not empty")
        keys = {row.key for row in existing}
        for row in rows:
            if row.key in keys:
                conflicts.add(f"{kind.name}: {key_text(row.key)}")
        if kind.id_policy == "always":
            ids = {row.id for row in existing}
            conflicts.update(
                f"{kind.name}: id={row.id}" for row in rows if row.id in ids
            )
        if kind.name == "repo_bindings":
            positions = {
                (row.fields["owner"], row.fields["project"], row.fields["position"])
                for row in existing
            }
            conflicts.update(
                f"repo_bindings: {row.owner}/{row.project}#position={row.values['position']}"
                for row in rows
                if (row.owner, row.project, row.values["position"]) in positions
            )
    return sorted(conflicts)


def conflict_error(conflicts: Sequence[str]) -> ImportRejected:
    """The refusal for the first conflict; ``target not empty: <kind>`` for a table."""
    first = conflicts[0]
    if first.endswith(": target not empty"):
        message = f"target not empty: {first.removesuffix(': target not empty')}"
    else:
        message = f"conflict: {first}"
    return ImportRejected(message, ImportRejectCode.CONFLICT)

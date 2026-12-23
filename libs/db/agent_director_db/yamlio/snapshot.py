"""A read of every registered table, and how its rows are written as bundle rows.

Export renders a snapshot into files; import renders the target's snapshot to find
existing natural keys, ids and the state a role grant depends on. Both go through
the same rendering, so what the importer calls an existing key is exactly what the
exporter would write for it.
"""

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import Connection, select

from agent_director_db.yamlio.emit import Fields
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    DEFINITIONS_SCOPE,
    RECORDS_SCOPE,
    ChildKind,
    Col,
    ExportKind,
    RecordKind,
    Scope,
    allowlist,
)

__all__ = [
    "KeyedRow",
    "Snapshot",
    "format_time",
    "key_text",
    "natural_key",
    "read_snapshot",
    "render_kind",
    "render_record",
    "sort_bytes",
]

Row = dict[str, Any]


def format_time(value: datetime) -> str:
    """A UTC ``YYYY-MM-DDTHH:MM:SS.ffffffZ``; a naive value is taken as UTC."""
    moment = value.replace(tzinfo=UTC) if value.tzinfo is None else value
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class Snapshot:
    """Every row of every registered table, with the indexes rendering needs."""

    rows: dict[str, list[Row]] = field(default_factory=dict)
    by_id: dict[str, dict[str, Row]] = field(default_factory=dict)
    children: dict[str, dict[str, list[Row]]] = field(default_factory=dict)

    def table(self, name: str) -> list[Row]:
        return self.rows.get(name, [])

    def row(self, table: str, identifier: str) -> Row:
        return self.by_id[table][identifier]


def read_snapshot(connection: Connection) -> Snapshot:
    """Read every registered table inside the caller's transaction."""
    snapshot = Snapshot()
    for kind in DEFINITION_KINDS:
        _read(connection, snapshot, kind.model.__table__, None)
        for child in kind.children:
            _read(connection, snapshot, child.model.__table__, child.parent_column)
    return snapshot


def _read(
    connection: Connection, snapshot: Snapshot, table: Any, parent_column: str | None
) -> None:
    rows: list[Row] = [
        {str(name): value for name, value in row.items()}
        for row in connection.execute(select(table)).mappings()
    ]
    snapshot.rows[table.name] = rows
    if "id" in table.c:
        snapshot.by_id[table.name] = {row["id"]: row for row in rows}
    if parent_column is not None:
        grouped: dict[str, list[Row]] = defaultdict(list)
        for row in rows:
            grouped[row[parent_column]].append(row)
        snapshot.children[table.name] = grouped


def sort_bytes(value: object) -> tuple[int, bytes]:
    """The sort key of one key part: null first, then its canonical bytes."""
    if value is None:
        return (0, b"")
    if isinstance(value, bool):
        return (1, b"1" if value else b"0")
    if isinstance(value, int):
        return (1, f"{value:020d}".encode("ascii"))
    return (1, str(value).encode("utf-8"))


def natural_key(kind: ExportKind, fields: Mapping[str, object]) -> tuple[object, ...]:
    return tuple(fields[name] for name in kind.natural_key)


def key_text(parts: Iterable[object]) -> str:
    """Key parts joined by ``/``, with a null written ``-``."""
    return "/".join("-" if part is None else str(part) for part in parts)


# --- Rendering ---------------------------------------------------------------------


def _render_value(col: Col, value: object, snapshot: Snapshot) -> object:
    if value is None:
        return None
    match col.render:
        case "plain" | "json":
            return value
        case "time":
            assert isinstance(value, datetime)
            return format_time(value)
        case "numeric":
            assert isinstance(value, Decimal)
            return format(value, "f")
        case "login":
            assert col.target is not None
            return snapshot.row("users", str(value))["login"]
        case "slug" | "credential":
            assert col.target is not None
            return snapshot.row(col.target, str(value))["slug"]
        case "credential_ref":
            credential = snapshot.row("credentials", str(value))
            return Fields(scope=credential["scope"], slug=credential["slug"])
        case "node_key":
            return snapshot.row("workflow_nodes", str(value))["node_key"]
    raise AssertionError(col.render)  # pragma: no cover - the match is exhaustive


def _render_cols(
    cols: Sequence[Col], row: Row, snapshot: Snapshot
) -> dict[str, object]:
    return {col.bundle: _render_value(col, row[col.column], snapshot) for col in cols}


def _order_key(
    child: ChildKind, rendered: Mapping[str, object], row: Row
) -> tuple[tuple[int, bytes], ...]:
    parts: list[tuple[int, bytes]] = []
    for name in child.order:
        if name == "@position":
            parts.append(sort_bytes(row[child.position_column or "position"]))
        elif name == "@value":
            parts.append(sort_bytes(next(iter(rendered.values()))))
        else:
            parts.append(sort_bytes(rendered[name]))
    return tuple(parts)


def _render_children(
    kind: ExportKind, row: Row, snapshot: Snapshot, scope: Scope
) -> dict[str, object]:
    written: dict[str, object] = {}
    for child in kind.children:
        group = snapshot.children.get(child.table, {}).get(row["id"], [])
        cols = allowlist(child, scope)
        items = []
        for child_row in group:
            rendered = _render_cols(cols, child_row, snapshot)
            items.append((_order_key(child, rendered, child_row), rendered))
        items.sort(key=lambda item: item[0])
        if child.scalar:
            written[child.field] = [next(iter(item.values())) for _, item in items]
        else:
            written[child.field] = [Fields(item) for _, item in items]
    return written


def render_record(
    kind: RecordKind, row: Row, children: Sequence[Row], snapshot: Snapshot
) -> Fields:
    """Render one record row, with its nested rows, in the records scope.

    ``children`` are the rows of the kind's one nested table that belong to
    ``row``. References to definitions resolve against ``snapshot``.
    """
    fields = Fields(_render_cols(allowlist(kind, RECORDS_SCOPE), row, snapshot))
    for child in kind.children:
        cols = allowlist(child, RECORDS_SCOPE)
        items = []
        for child_row in children:
            rendered = _render_cols(cols, child_row, snapshot)
            items.append((_order_key(child, rendered, child_row), rendered))
        items.sort(key=lambda item: item[0])
        fields[child.field] = [Fields(item) for _, item in items]
    return fields


@dataclass(frozen=True)
class KeyedRow:
    """A rendered top-level row with its natural key and the database id."""

    key: tuple[object, ...]
    id: str
    fields: Fields


def render_kind(
    kind: ExportKind, snapshot: Snapshot, scope: Scope = DEFINITIONS_SCOPE
) -> list[KeyedRow]:
    """Render every row of ``kind``, sorted by natural key (null first, then bytes)."""
    cols = allowlist(kind, scope)
    keyed: list[KeyedRow] = []
    for row in snapshot.table(kind.table):
        fields = Fields(_render_cols(cols, row, snapshot))
        fields.update(_render_children(kind, row, snapshot, scope))
        keyed.append(KeyedRow(natural_key(kind, fields), row.get("id", ""), fields))
    keyed.sort(key=_row_sort_key)
    return keyed


def _row_sort_key(keyed: KeyedRow) -> tuple[tuple[int, bytes], ...]:
    return tuple(sort_bytes(part) for part in keyed.key)


def render_all(
    snapshot: Snapshot,
    kinds: Iterable[ExportKind] = DEFINITION_KINDS,
    scope: Scope = DEFINITIONS_SCOPE,
    *,
    only: Callable[[ExportKind], bool] | None = None,
) -> dict[str, list[KeyedRow]]:
    """Render every kind (or the ones ``only`` accepts) by kind name."""
    return {
        kind.name: render_kind(kind, snapshot, scope)
        for kind in kinds
        if only is None or only(kind)
    }

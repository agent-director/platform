"""A read of every registered table, and how its rows are written as bundle rows.

Export renders a snapshot into files; import renders the target's snapshot to find
existing natural keys, ids and the state a role grant depends on. Both go through
the same rendering, so what the importer calls an existing key is exactly what the
exporter would write for it.

JSON numbers. PostgreSQL stores a JSONB number as an exact decimal, while a bundle
number is an integer or a float, as it is in the models that validate it. JSONB is
therefore read as text, and a number that a float cannot hold is marked while it is
parsed (``InexactNumber``). A snapshot read for an export (``exact_numbers``)
refuses to render such a value, so a bundle never holds a rounded one.
"""

import json
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from sqlalchemy import Connection, Table, Text, cast, select
from sqlalchemy.dialects.postgresql import JSONB

from agent_director_db.yamlio.emit import Fields
from agent_director_db.yamlio.errors import ExportRefused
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
    "IncompleteSnapshot",
    "InexactNumber",
    "KeyedRow",
    "Snapshot",
    "format_time",
    "json_columns",
    "key_text",
    "natural_key",
    "parse_json",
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


class IncompleteSnapshot(Exception):
    """A row names a row the snapshot does not hold.

    Under ``READ COMMITTED`` each table is read by a statement of its own, so a
    transaction that commits between two reads can leave a reference whose target
    was read too early. Reading again sees both.
    """


class InexactNumber(float):
    """A stored JSON number whose value a float, or a bundle, cannot hold."""


def _float(literal: str) -> float:
    value = float(literal)
    # ``repr`` is what a bundle and the importing database get.
    if Decimal(repr(value)) == Decimal(literal):
        return value
    return InexactNumber(value)


def _int(literal: str) -> int | float:
    try:
        return int(literal)
    except ValueError:
        # Longer than the interpreter's decimal conversion limit.
        return InexactNumber(literal)


def json_columns(table: Table) -> list[Any]:
    """``table``'s columns to select, each JSONB column as its stored text."""
    return [
        cast(column, Text).label(column.name)
        if isinstance(column.type, JSONB)
        else column
        for column in table.c
    ]


def parse_json(table: Table, row: Row) -> Row:
    """``row``, selected with ``json_columns``, with its JSONB values parsed."""
    for column in table.c:
        if isinstance(column.type, JSONB) and row[column.name] is not None:
            row[column.name] = json.loads(
                row[column.name], parse_float=_float, parse_int=_int
            )
    return row


def _holds_inexact_number(value: object) -> bool:
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, InexactNumber):
            return True
        if isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


@dataclass
class Snapshot:
    """Every row of every registered table, with the indexes rendering needs.

    ``project_only`` marks the snapshot of a project export: its ``withheld``
    columns are written as their fixed value.
    """

    rows: dict[str, list[Row]] = field(default_factory=dict)
    by_id: dict[str, dict[str, Row]] = field(default_factory=dict)
    children: dict[str, dict[str, list[Row]]] = field(default_factory=dict)
    exact_numbers: bool = False
    project_only: bool = False

    def table(self, name: str) -> list[Row]:
        return self.rows.get(name, [])

    def row(self, table: str, identifier: str) -> Row:
        """The row with that id, or ``IncompleteSnapshot`` when it was not read."""
        try:
            return self.by_id[table][identifier]
        except KeyError:
            raise IncompleteSnapshot(
                f"a row names a row of {table} that is absent"
            ) from None


def read_snapshot(connection: Connection, *, exact_numbers: bool = False) -> Snapshot:
    """Read every registered table inside the caller's transaction.

    With ``exact_numbers`` (an export) rendering a JSON number that a bundle cannot
    hold raises ``ExportRefused``.
    """
    snapshot = Snapshot(exact_numbers=exact_numbers)
    for kind in DEFINITION_KINDS:
        _read(connection, snapshot, kind.model.__table__, None)
        for child in kind.children:
            _read(connection, snapshot, child.model.__table__, child.parent_column)
    return snapshot


def _read(
    connection: Connection, snapshot: Snapshot, table: Any, parent_column: str | None
) -> None:
    rows: list[Row] = [
        parse_json(table, {str(name): value for name, value in row.items()})
        for row in connection.execute(select(*json_columns(table))).mappings()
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
        case "binding_name":
            return snapshot.row("project_integration_bindings", str(value))["name"]
        case "node_key":
            return snapshot.row("workflow_nodes", str(value))["node_key"]
    raise AssertionError(col.render)  # pragma: no cover - the match is exhaustive


def _render_cols(
    table: str, cols: Sequence[Col], row: Row, snapshot: Snapshot
) -> dict[str, object]:
    if snapshot.exact_numbers:
        for col in cols:
            if col.render == "json" and _holds_inexact_number(row[col.column]):
                raise ExportRefused(
                    f"{table}.{col.column} holds a number that a bundle cannot carry "
                    "without rounding it; use pg_dump to copy this database"
                )
    return {
        col.bundle: col.withheld.value
        if snapshot.project_only and col.withheld is not None
        else _render_value(col, row[col.column], snapshot)
        for col in cols
    }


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
            rendered = _render_cols(child.table, cols, child_row, snapshot)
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
    fields = Fields(
        _render_cols(kind.table, allowlist(kind, RECORDS_SCOPE), row, snapshot)
    )
    for child in kind.children:
        cols = allowlist(child, RECORDS_SCOPE)
        items = []
        for child_row in children:
            rendered = _render_cols(child.table, cols, child_row, snapshot)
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
        fields = Fields(_render_cols(kind.table, cols, row, snapshot))
        fields.update(_render_children(kind, row, snapshot, scope))
        keyed.append(KeyedRow(natural_key(kind, fields), row.get("id", ""), fields))
    keyed.sort(key=_row_sort_key)
    return keyed


def _row_sort_key(keyed: KeyedRow) -> tuple[tuple[int, bytes], ...]:
    return tuple(sort_bytes(part) for part in keyed.key)

"""The records scope: streamed export to numbered files, and the two-pass import.

Export. Each record kind is read through a server-side cursor in the caller's
``REPEATABLE READ READ ONLY`` transaction, ordered by its id (``COLLATE "C"``, so
the order never depends on the server collation; ``run_events`` by
``run_id COLLATE "C", seq``). Rows are written to ``<kind>.0001.yaml``,
``<kind>.0002.yaml`` and so on. A new file starts before the row that would take
the current one past ``RECORD_FILE_BYTES`` or ``RECORD_FILE_NODES``; the boundary
depends only on the data and those two numbers, so the same data always gives the
same files. A kind with no rows still has one file, empty.

Import, pass one. Every record file is read once, hashed against the signed
manifest, parsed and validated, and then forgotten, so a file is the most that is
in memory. The pass checks the claims the manifest makes, keeps each kind's rows
in ascending order, counts rows, and keeps for ``tasks``, ``runs`` and
``pr_operator_grades`` (the kinds that point at their own kind) only a compact index of ``id -> parent`` that ends
as ``id -> level``. Those two maps (``id -> parent`` and ``id -> file``) are the
exception to the one-file memory bound: they are linear in the number of rows of
a self-referencing kind, about 165 MB per million rows.

Import, pass two. Every file is read again from the bundle on disk, hashed
again against the same manifest hash, and its rows are inserted. A file that
changed between the passes fails with ``hash_mismatch`` and the transaction
rolls back. Those kinds need a parent to exist before its child (the
lineage trigger and the foreign key), so a file is read once per *read*: each read
inserts, file by file in ascending order, every row whose parent is already in,
the rows of one file level by level. Pass one works out which read each row
belongs to. Parents usually precede their children, so one read does it; a chain
that runs against the file order needs one more read per few links. A read opens
only the files that hold its rows, and what is bounded is the bytes the reads open
together (``LINEAGE_REREAD_FACTOR`` times the kind, plus ``LINEAGE_REREAD_FLOOR``);
export applies the same check and refuses what import would.

Restoring history. A record is inserted exactly as the bundle carries it, in its
final state, with ``origin = 'import'``. Triggers that guard ``UPDATE`` never
see it. The triggers that read other rows or the clock on ``INSERT`` are met in
this order and with these results:

* the lineage trigger of ``tasks`` needs the parent visible, hence the levels;
* the human-decision triggers of ``module_review_checkpoints`` and
  ``stratum_calibration_state`` need the cited decision visible, so decisions are
  inserted in an earlier statement; the cited decision's subject must be the
  stratum row's own id, which is why ids are kept; and the decision must lie
  within the same window before ``graduated_at`` as when it was written, which
  holds because both times are kept;
* the recency triggers (``graded_at``, ``graduated_at``) bound a native row
  only, and an imported row carries the time it had;
* the parent-first trigger of ``runs`` and of ``pr_operator_grades`` (a grade and
  the one it replaces) needs the parent visible, hence the levels there too;
* the not-in-future triggers (``FUTURE_COLUMNS``, and the attestation times of a
  risk profile and its zones) apply to every origin: a bundle made on a machine
  whose clock ran ahead of this database's is refused with the trigger's error.

Imported approvals and grades are never fresh attestations (the effective and
matured views leave out ``origin = 'import'``), and an imported risk override
never applies. A restored stratum graduation and a restored module-review
checkpoint do keep their effect: they are the earned state of the platform, and a
disaster-recovery restore that dropped them would reset it.
"""

import itertools
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final, Protocol, cast

from pydantic import BaseModel
from sqlalchemy import Connection, Table, Text, collate, insert, select

from agent_director_db.models.config_schemas import RowValidationError, validate_row
from agent_director_db.yamlio.closure import RecordSelection, record_filter
from agent_director_db.yamlio.emit import Dumper, Fields, tree_stats
from agent_director_db.yamlio.errors import (
    ExportRefused,
    ImportRejectCode,
    ImportRejected,
)
from agent_director_db.yamlio.load import (
    Budget,
    Caps,
    load_document,
    read_members,
    sha256_hex,
)
from agent_director_db.yamlio.manifest import Manifest
from agent_director_db.yamlio.plan import Plan, resolve_column
from agent_director_db.yamlio.registry import (
    IMPORT_EVENT_TYPE,
    RECORD_KINDS,
    RECORDS_SCOPE,
    RecordKind,
    allowlist,
)
from agent_director_db.yamlio.schemas import validate_rows
from agent_director_db.yamlio.snapshot import (
    Row,
    Snapshot,
    json_columns,
    parse_json,
    render_record,
)

__all__ = [
    "RECORD_FILE_BYTES",
    "RECORD_FILE_NODES",
    "RecordImport",
    "RecordSink",
    "export_records",
]

RECORD_FILE_BYTES: int = 32 * 1024 * 1024
"""A record file never grows past this many bytes, unless one row alone does."""

RECORD_FILE_NODES: int = 500_000
"""A record file never holds more YAML nodes than this, unless one row alone does."""

LINEAGE_REREAD_FACTOR: Final = 4
"""Tasks or runs may make an import read their files this many times over in all."""

LINEAGE_REREAD_FLOOR: Final = 64 * 1024 * 1024
"""Bytes of re-reading allowed on top of the factor, so a small kind is never refused.

Each read of the files inserts every row whose parent is already in. A chain whose
parents sit in later files than their children costs one read per few links, and a
read touches only the files that hold its rows, so what grows is the bytes read
again, not the number of reads. The bound is on those bytes: a deep chain that
touches one file per read stays within a few sweeps of the kind, while a bundle
built so that every read touches most files is refused rather than read over and
over. Export applies the same check and refuses what import would."""

_TOO_MUCH_REREADING = "the lineage needs too much re-reading of the files"

FUTURE_COLUMNS: Final = {
    "spec_artifact_approvals": "decided_at",
    "run_events": "occurred_at",
    "phase_transitions": "occurred_at",
    "decisions": "occurred_at",
    "pr_risk_evaluations": "evaluated_at",
    "module_review_checkpoints": "reviewed_at",
    "dormant_symbol_registry": "cleared_at",
    "pr_grade_outcomes": "observed_at",
    "stratum_calibration_state": "graduated_at",
    "permission_grants": "created_at",
    "permission_grant_uses": "used_at",
    "outside_actions": "started_at",
    "audit_events": "occurred_at",
    "integration_revisions": "scanned_at",
    "integration_tools": "created_at",
    "integration_tool_approvals": "created_at",
    "integration_activations": "created_at",
}
"""The record columns the database refuses to hold a time in its own future for."""

_LEVEL_BITS: Final = 32


def _rank(read: int, level: int) -> int:
    """``read`` and ``level`` in one integer, ordered by read and then level."""
    return read << _LEVEL_BITS | level


def _lineage(
    parents: Mapping[str, str | None], file_of: Mapping[str, int], *, strict: bool
) -> tuple[dict[str, int], dict[str, int]]:
    """Each row's level (roots are 0) and the read in which it is inserted.

    A row waits for the read after its parent's when the parent sits in a later
    file, and goes with its parent's read otherwise (an earlier file of the same
    read, or a lower level of the same file, is inserted first). A parent that is
    not among ``parents`` or a cycle raises ``ValueError`` when ``strict``; when
    not, a row with an unknown parent counts as a root.
    """
    levels: dict[str, int] = {}
    reads: dict[str, int] = {}
    for start in parents:
        if start in levels:
            continue
        path: list[str] = []
        seen: set[str] = set()
        cursor: str | None = start
        while cursor is not None and cursor not in levels:
            if cursor in seen or (cursor not in parents and strict):
                raise ValueError(cursor)
            seen.add(cursor)
            path.append(cursor)
            cursor = parents[cursor]
            if cursor is not None and cursor not in parents and not strict:
                cursor = None
        # The last element of ``path`` is the one nearest the root.
        for identifier in reversed(path):
            parent = parents[identifier]
            if parent is None or parent not in levels:
                levels[identifier] = 0
                reads[identifier] = 1
            else:
                levels[identifier] = levels[parent] + 1
                reads[identifier] = reads[parent] + (
                    1 if file_of[parent] > file_of[identifier] else 0
                )
    return levels, reads


def _reads_of(
    kind: RecordKind, parents: Mapping[str, str | None], file_of: Mapping[str, int]
) -> dict[str, int]:
    """The read each row of an export or a pack is inserted in; a cycle is refused."""
    try:
        _levels, reads = _lineage(parents, file_of, strict=False)
    except ValueError:
        raise ExportRefused(
            f"the parents of some rows of {kind.name} form a cycle, so an import "
            "could not insert them; repair the rows first"
        ) from None
    return reads


def _read_files(
    reads: Mapping[str, int], file_of: Mapping[str, int]
) -> dict[int, set[int]]:
    """The files each read has to open, by read number."""
    read_files: dict[int, set[int]] = defaultdict(set)
    for identifier, read in reads.items():
        read_files[read].add(file_of[identifier])
    return read_files


def _rereads_too_much(
    read_files: Mapping[int, set[int]],
    sizes: Mapping[int, int],
    archive_size: int | None = None,
) -> bool:
    """Whether the reads together open more bytes than the bound allows.

    From a directory a read opens only the files that hold its rows. From an
    archive (``archive_size`` is its decompressed size) every read decompresses
    the archive to its end and starts again from the beginning, so each read after
    the first costs the whole archive again. The first read is the one a bundle
    in file order needs anyway, so it is not counted: an archive that needs one
    read is never refused, whatever its size.
    """
    total = sum(sizes.values())
    if archive_size is None:
        opened = sum(sizes[number] for files in read_files.values() for number in files)
    else:
        opened = (len(read_files) - 1) * archive_size
    return opened > LINEAGE_REREAD_FACTOR * total + LINEAGE_REREAD_FLOOR


def archive_stream_size(member_sizes: Iterable[int]) -> int:
    """The decompressed size of the ``.tar.gz`` that ``pack`` writes for members
    of these sizes: a header and padded body each, the end blocks, and the
    record padding ``tarfile`` adds."""
    size = _TAR_END
    for member in member_sizes:
        size += _TAR_BLOCK + member + -member % _TAR_BLOCK
    return size + -size % _TAR_RECORD


_TAR_BLOCK: Final = 512
_TAR_END: Final = 2 * _TAR_BLOCK
_TAR_RECORD: Final = 20 * _TAR_BLOCK


class ArchiveLineage:
    """The lineage of tasks and runs as ``pack`` sees it, to judge an archive.

    Fed the record files of a bundle directory, it gathers each row's parent and
    file, and says whether importing the bundle as an archive would re-read it too
    much: the same check an import makes, so ``pack`` can refuse what an import
    would.
    """

    def __init__(self, files: Mapping[str, Sequence[str]], caps: Caps) -> None:
        self._caps = caps
        self._kinds = {
            name: kind
            for kind in RECORD_KINDS
            if kind.self_reference is not None
            for name in files[kind.name]
        }
        self._parents: dict[str, dict[str, str | None]] = defaultdict(dict)
        self._file_of: dict[str, dict[str, int]] = defaultdict(dict)
        self._sizes: dict[str, dict[int, int]] = defaultdict(dict)

    def add(self, name: str, data: bytes) -> None:
        kind = self._kinds.get(name)
        if kind is None or kind.self_reference is None:
            return
        number = int(name.split(".")[-2])
        self._sizes[kind.name][number] = len(data)
        document = load_document(data, self._caps)
        if not isinstance(document, list):
            return
        for row in document:
            if isinstance(row, dict) and isinstance(row.get("id"), str):
                parent = row.get(kind.self_reference)
                self._parents[kind.name][row["id"]] = (
                    parent if isinstance(parent, str) else None
                )
                self._file_of[kind.name][row["id"]] = number

    def check(self, archive_size: int) -> None:
        """Raise ``ExportRefused`` for a kind an archive would re-read too much."""
        for kind in RECORD_KINDS:
            if kind.self_reference is None or kind.name not in self._parents:
                continue
            reads = _reads_of(kind, self._parents[kind.name], self._file_of[kind.name])
            if _rereads_too_much(
                _read_files(reads, self._file_of[kind.name]),
                self._sizes[kind.name],
                archive_size,
            ):
                raise ExportRefused(
                    f"the lineage of {kind.name} would need too much re-reading to "
                    "import from an archive; import the directory instead, or "
                    f"{PG_DUMP}"
                )


INSERT_BATCH: Final = 2000
_STREAM_ROWS: Final = 1000
PG_DUMP = "use pg_dump to copy a database of this size"


def _between_passes() -> None:
    """Called after pass one and before pass two; a seam for tests that change a file."""


# --- Export ----------------------------------------------------------------------------


class RecordSink(Protocol):
    """Where an export writes a file: exclusively, once per name."""

    def write(self, name: str, data: bytes) -> None: ...


@dataclass
class _Totals:
    """What an export has written so far, against the bundle's own limits."""

    caps: Caps
    members: int
    total_bytes: int
    reserved_members: int = 2  # manifest.yaml and manifest.yaml.sig

    def add(self, size: int) -> None:
        self.members += 1
        self.total_bytes += size
        if (
            self.members + self.reserved_members > self.caps.max_members
            or self.total_bytes > self.caps.max_total_bytes
        ):
            raise ExportRefused(
                f"the records are larger than one bundle can hold; {PG_DUMP}"
            )


class _Splitter:
    """Cuts a kind's row stream into numbered files at the size boundaries."""

    def __init__(
        self,
        kind: RecordKind,
        sink: RecordSink,
        dumper: Dumper,
        totals: _Totals,
        files: dict[str, str],
    ) -> None:
        self.kind = kind
        self.sink = sink
        self.dumper = dumper
        self.totals = totals
        self.files = files
        self.parts: list[bytes] = []
        self.size = 0
        self.nodes = 1  # the list that holds the rows
        self.number = 0
        # For a kind that points at its own kind: each row's parent and file, and
        # each file's size, to check what an import would have to re-read.
        self.parents: dict[str, str | None] = {}
        self.file_of: dict[str, int] = {}
        self.sizes: dict[int, int] = {}

    def add(self, fields: Fields) -> None:
        data = self.dumper.dump([fields])
        stats = tree_stats([fields])
        caps = self.totals.caps
        if (
            len(data) > caps.max_file_bytes
            or stats.nodes > caps.max_nodes
            or stats.depth > caps.max_depth
        ):
            raise ExportRefused(
                f"a row of {self.kind.name} is larger than one bundle file can "
                f"hold; {PG_DUMP}"
            )
        row_nodes = stats.nodes - 1
        if self.parts and (
            self.size + len(data) > RECORD_FILE_BYTES
            or self.nodes + row_nodes > RECORD_FILE_NODES
        ):
            self.flush()
        self.parts.append(data)
        self.size += len(data)
        self.nodes += row_nodes
        if self.kind.self_reference is not None:
            identifier = str(fields["id"])
            parent = fields[self.kind.self_reference]
            self.parents[identifier] = None if parent is None else str(parent)
            self.file_of[identifier] = self.number + 1

    def flush(self) -> None:
        self.number += 1
        data = b"".join(self.parts) if self.parts else self.dumper.dump([])
        name = self.kind.file_name(self.number)
        self.sizes[self.number] = len(data)
        self.totals.add(len(data))
        self.sink.write(name, data)
        self.files[name] = sha256_hex(data)
        self.parts = []
        self.size = 0
        self.nodes = 1

    def finish(self) -> None:
        if self.parts or self.number == 0:
            self.flush()
        if self.kind.self_reference is not None:
            # The importer's own check: refuse here what it would refuse there.
            reads = _reads_of(self.kind, self.parents, self.file_of)
            if _rereads_too_much(_read_files(reads, self.file_of), self.sizes):
                raise ExportRefused(
                    f"the lineage of {self.kind.name} would need too much "
                    f"re-reading to import; {PG_DUMP}"
                )


def _collated(table: Table, name: str) -> Any:
    column = table.c[name]
    return collate(column, "C") if isinstance(column.type, Text) else column


def _stream(
    connection: Connection, kind: RecordKind, selection: RecordSelection
) -> Iterator[tuple[Row, list[Row]]]:
    """Each row of ``kind`` in file order, with its nested rows, through a server-side cursor."""
    table = cast("Table", kind.model.__table__)
    columns = json_columns(table)
    order = [_collated(table, name) for name in kind.order_by]
    statement: Any
    labels: dict[str, str] = {}
    present = ""
    if kind.children:
        (child,) = kind.children
        child_table = cast("Table", child.model.__table__)
        child_cols = {col.column: col for col in allowlist(child, RECORDS_SCOPE)}
        for name in child_cols:
            label = f"child__{name}"
            labels[name] = label
            columns.append(child_table.c[name].label(label))
        # The child's key column tells a parent with no nested row from one with.
        present = f"child__{child.parent_column}"
        columns.append(child_table.c[child.parent_column].label(present))
        order.extend(child_table.c[child_cols[name].column] for name in child.order)
        source: Any = table.outerjoin(
            child_table, child_table.c[child.parent_column] == table.c.id
        )
        statement = select(*columns).select_from(source)
    else:
        statement = select(*columns)
    statement = statement.where(record_filter(kind, selection)).order_by(*order)
    result = connection.execute(
        statement.execution_options(stream_results=True, yield_per=_STREAM_ROWS)
    )
    current: Row | None = None
    nested: list[Row] = []
    for mapping in result.mappings():
        identifier = mapping["id"]
        if current is None or current["id"] != identifier:
            if current is not None:
                yield current, nested
            current = parse_json(
                table, {column.name: mapping[column.name] for column in table.c}
            )
            nested = []
        if present and mapping[present] is not None:
            nested.append({name: mapping[label] for name, label in labels.items()})
    if current is not None:
        yield current, nested


def _check_export_row(kind: RecordKind, row: Row, nested: Sequence[Row]) -> None:
    """Refuse to export a record row that import's write-time validation would reject."""
    try:
        validate_row(kind.model, dict(row))
    except RowValidationError as error:
        raise ExportRefused(
            f"{kind.name} holds a row that import would refuse ({error}); "
            "use pg_dump to copy this database"
        ) from None
    for child in kind.children:
        for item in nested:
            child_values = {
                child.parent_column: row["id"],
                "owner_id": row["owner_id"],
                "project_id": row["project_id"],
                **item,
            }
            try:
                validate_row(child.model, child_values)
            except RowValidationError as error:
                raise ExportRefused(
                    f"{kind.name}.{child.field} holds a row that import would refuse ({error}); "
                    "use pg_dump to copy this database"
                ) from None


def export_records(
    connection: Connection,
    snapshot: Snapshot,
    selection: RecordSelection,
    sink: RecordSink,
    caps: Caps,
    *,
    written_members: int,
    written_bytes: int,
) -> dict[str, str]:
    """Write every record kind to ``sink`` and return each file's SHA-256, by name.

    ``snapshot`` resolves the definitions the records name (logins and slugs);
    ``selection`` limits the rows to a project when one is named. ``caps`` are
    the bundle limits the export must stay within, counted together with the
    ``written_members`` and ``written_bytes`` of the definition files already
    written; an export that cannot fit is refused rather than written.

    A project's records need a project's snapshot (``closure.restrict``), and only
    they do: with any other one the withheld columns would be written as stored, or
    withheld from a whole export. A mismatch raises ``ValueError``.
    """
    if snapshot.project_only != (selection.project is not None):
        raise ValueError("the snapshot and the record selection differ in scope")
    dumper = Dumper()
    totals = _Totals(caps, written_members, written_bytes)
    files: dict[str, str] = {}
    for kind in RECORD_KINDS:
        splitter = _Splitter(kind, sink, dumper, totals, files)
        for row, nested in _stream(connection, kind, selection):
            rendered = render_record(kind, row, nested, snapshot)
            _check_export_row(kind, row, nested)
            splitter.add(rendered)
        splitter.finish()
    return files


# --- Import: converting a validated row to the row the database stores -----------------


def _label(name: str, index: int) -> str:
    return f"{name.removesuffix('.yaml')}[{index}]"


def _dumped(model: BaseModel) -> dict[str, Any]:
    return model.model_dump(by_alias=True)


def _row_values(
    kind: RecordKind, model: BaseModel, label: str, plan: Plan
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """The database row for ``model`` and its nested rows, checked as the write path checks them."""
    dumped = _dumped(model)
    owner = dumped.get("owner")
    project = dumped.get("project")
    values: dict[str, Any] = {}
    for col in allowlist(kind, RECORDS_SCOPE):
        values[col.column] = resolve_column(
            col, dumped[col.bundle], owner, project, plan.resolver, label
        )
    checked = _canonical(kind.model, values, label)
    nested: list[dict[str, Any]] = []
    for child in kind.children:
        for position, item in enumerate(dumped[child.field]):
            child_label = f"{label}.{child.field}[{position}]"
            child_values: dict[str, Any] = {
                child.parent_column: checked["id"],
                "owner_id": checked["owner_id"],
                "project_id": checked["project_id"],
            }
            for col in allowlist(child, RECORDS_SCOPE):
                child_values[col.column] = item[col.bundle]
            nested.append(_canonical(child.model, child_values, child_label))
    return checked, nested


def _canonical(model: Any, values: dict[str, Any], label: str) -> dict[str, Any]:
    try:
        return validate_row(model, values)
    except RowValidationError as error:
        failure = f"{label}: {error}"
    raise ImportRejected(failure)


def _order_key(kind: RecordKind, dumped: Mapping[str, Any]) -> tuple[Any, ...]:
    """The sort key of a row: its ``order_by`` columns (ids are ASCII, so Python's
    order is the bytewise order the export used)."""
    return tuple(dumped[name] for name in kind.order_by)


# --- Import: the two passes ---------------------------------------------------------------


@dataclass
class _KindScan:
    """What pass one learned about one record kind."""

    rows: int = 0
    last_key: tuple[Any, ...] | None = None
    # While the files are read: id -> parent id and id -> file number. Afterwards
    # only id -> level and level -> the files that hold it remain.
    parents: dict[str, str | None] = field(default_factory=dict)
    file_of: dict[str, int] = field(default_factory=dict)
    sizes: dict[int, int] = field(default_factory=dict)
    # id -> ``read << _LEVEL_BITS | level``: the read of the files in which the
    # row is inserted, and its depth below its root (see ``_rank``).
    ranks: dict[str, int] = field(default_factory=dict)
    read_files: dict[int, set[int]] = field(default_factory=lambda: defaultdict(set))


@dataclass(frozen=True)
class _Step:
    kind: RecordKind
    name: str
    number: int
    read: int | None


class RecordImport:
    """Reads a records bundle's record files twice and inserts them once.

    ``files`` lists each record kind's numbered files in order (the manifest has
    already been checked for gaps). ``plan`` is the definitions plan, whose
    resolver turns the logins, slugs and ids the records name into ids.
    """

    def __init__(
        self,
        source: Path,
        caps: Caps,
        manifest: Manifest,
        manifest_sha256: str,
        files: Mapping[str, Sequence[str]],
        plan: Plan,
    ) -> None:
        self.source = source
        self.caps = caps
        self.manifest = manifest
        self.manifest_sha256 = manifest_sha256
        self.files = files
        self.plan = plan
        self.scans: dict[str, _KindScan] = {
            kind.name: _KindScan() for kind in RECORD_KINDS
        }
        self._project_id: str | None = None
        self._owner = ""
        self._slug = ""
        # The latest time of each column the database refuses to see in its future.
        self.latest: dict[str, datetime] = {}
        # The login of every user who owns a record.
        self.owners: set[str] = set()
        self._global_decisions: set[str] = set()
        self._pointed_decisions: set[str] = set()
        self._integration_ids: set[str] = set()
        self._revision_integrations: dict[str, str] = {}
        self._tool_ids: set[str] = set()
        if manifest.project is not None:
            self._owner, self._slug = manifest.project.split("/")
            self._project_id = plan.resolver.lookup(
                "projects", (self._owner, self._slug)
            )
            if self._project_id is None:
                raise ImportRejected("manifest: the named project is not in the bundle")
            self._integration_ids = {
                row.values["integration_id"]
                for row in plan.rows.get("project_integration_bindings", ())
                if row.owner == self._owner and row.project == self._slug
            }

    @property
    def counts(self) -> dict[str, int]:
        return {kind.name: self.scans[kind.name].rows for kind in RECORD_KINDS}

    # -- reading ------------------------------------------------------------------------

    def _rows(self, kind: RecordKind, name: str, data: bytes) -> list[BaseModel]:
        if sha256_hex(data) != self.manifest.files[name]:
            raise ImportRejected(
                f"sha256 mismatch: {name}", ImportRejectCode.HASH_MISMATCH
            )
        document = load_document(data, self.caps)
        if not isinstance(document, list):
            raise ImportRejected(f"{name}: a file must be a list of rows")
        return list(validate_rows(name.removesuffix(".yaml"), kind.schema, document))

    def _check_row(
        self, kind: RecordKind, model: BaseModel, label: str, scan: _KindScan
    ) -> None:
        dumped = _dumped(model)
        if dumped["id"] is None:
            raise ImportRejected(f"{label}: id is required")
        key = _order_key(kind, dumped)
        if scan.last_key is not None and key <= scan.last_key:
            raise ImportRejected(f"{label}: rows are not in strictly ascending order")
        scan.last_key = key
        column = FUTURE_COLUMNS.get(kind.name)
        if column is not None and dumped[column] is not None:
            latest = self.latest.get(kind.name)
            if latest is None or dumped[column] > latest:
                self.latest[kind.name] = dumped[column]
        self.owners.add(dumped["owner"])
        if kind.name == "audit_events" and dumped["event_type"] == IMPORT_EVENT_TYPE:
            raise ImportRejected(
                f"{label}: a bundle never carries the audit row of an import"
            )
        if self._project_id is not None:
            self._check_project(kind, dumped, label)

    def _check_tool_registry(
        self, kind: RecordKind, dumped: Mapping[str, Any], outside: ImportRejected
    ) -> bool:
        if kind.name == "integration_revisions":
            if dumped["integration_id"] not in self._integration_ids:
                raise outside
            self._revision_integrations[dumped["id"]] = dumped["integration_id"]
            return True
        if kind.name == "integration_tools":
            if dumped["integration_revision_id"] not in self._revision_integrations:
                raise outside
            self._tool_ids.add(dumped["id"])
            return True
        if kind.name == "integration_tool_approvals":
            if dumped["integration_tool_id"] not in self._tool_ids:
                raise outside
            return True
        if kind.name == "integration_activations":
            if (
                dumped["integration_id"] not in self._integration_ids
                or self._revision_integrations.get(dumped["integration_revision_id"])
                != dumped["integration_id"]
            ):
                raise outside
            return True
        return False

    def _check_project(
        self, kind: RecordKind, dumped: Mapping[str, Any], label: str
    ) -> None:
        outside = ImportRejected(f"{kind.name}: a row is outside the named project")
        # No foreign key ties the owner of an audit row or of a project-less decision
        # to the project, so the owner is compared for every kind.
        if dumped["owner"] != self._owner:
            raise outside
        if self._check_tool_registry(kind, dumped, outside):
            return
        if kind.name in ("audit_events", "outside_actions"):
            if dumped["project_id"] != self._project_id:
                raise outside
        elif dumped["project"] is None:
            if kind.name != "decisions":
                raise outside
            # Export leaves a project-less decision out. One in a bundle is accepted
            # only when a row of the named project points at it; what it points at
            # does not widen the set.
            self._global_decisions.add(dumped["id"])
            return
        elif dumped["project"] != self._slug:
            raise outside
        if kind.pointer is not None and dumped[kind.pointer[0]] == "decisions":
            pointed = dumped[kind.pointer[1]]
            if pointed is not None:
                self._pointed_decisions.add(pointed)

    def scan(self, budget: Budget, order: Sequence[str]) -> None:
        """Pass one: read, hash, validate and count every record file.

        ``budget`` is the one the definitions read of this pass already counts
        against, and ``order`` the archive order an archive must keep. This is the
        last read of the pass, so it also looks at the rest of the source and
        refuses a member the manifest does not list.
        """
        wanted = [name for kind in RECORD_KINDS for name in self.files[kind.name]]
        kinds = {name: kind for kind in RECORD_KINDS for name in self.files[kind.name]}
        for name, data in read_members(
            self.source,
            self.caps,
            wanted,
            manifest_sha256=self.manifest_sha256,
            allowed=self.manifest.files,
            budget=budget,
            order=order,
        ):
            kind = kinds[name]
            number = int(name.split(".")[-2])
            scan = self.scans[kind.name]
            models = self._rows(kind, name, data)
            scan.sizes[number] = len(data)
            del data
            for index, model in enumerate(models):
                label = _label(name, index)
                self._check_row(kind, model, label, scan)
                _row_values(kind, model, label, self.plan)
                scan.rows += 1
                if kind.self_reference is not None:
                    dumped = _dumped(model)
                    scan.parents[dumped["id"]] = dumped[kind.self_reference]
                    scan.file_of[dumped["id"]] = number
            del models
        # The scan has read an archive to its end, so the budget holds its whole
        # decompressed size: what each further read of it would cost.
        archive = None if self.source.is_dir() else budget.total
        self._close_kinds(archive)

    def _close_kinds(self, archive_size: int | None) -> None:
        if self._project_id is not None and not (
            self._global_decisions <= self._pointed_decisions
        ):
            raise ImportRejected("decisions: a row is outside the named project")
        for kind in RECORD_KINDS:
            if kind.self_reference is not None:
                self._level(kind, self.scans[kind.name], archive_size)

    @staticmethod
    def _level(
        kind: RecordKind, scan: _KindScan, archive_size: int | None = None
    ) -> None:
        """Turn ``id -> parent`` into ``id -> rank`` and ``read -> files``.

        A row's level is its depth below its root (roots are level 0). Its read is
        the pass over the kind's files in which it is inserted: a file is read
        once per read, in ascending file order, and each read inserts every row
        whose parent is already inserted (by an earlier read, by an earlier file
        of the same read, or by a lower level of the same file). A row whose parent
        sits in a later file waits for the next read. A missing parent, a cycle and
        re-reading beyond ``LINEAGE_REREAD_FACTOR`` are refused.
        """
        try:
            levels, reads = _lineage(scan.parents, scan.file_of, strict=True)
        except ValueError:
            raise ImportRejected(
                f"{kind.name}: a parent row is missing or the rows form a cycle"
            ) from None
        read_files = _read_files(reads, scan.file_of)
        if _rereads_too_much(read_files, scan.sizes, archive_size):
            if archive_size is not None:
                raise ImportRejected(
                    f"{kind.name}: the lineage needs too much re-reading of the "
                    "archive; unpack it to a directory first"
                )
            raise ImportRejected(f"{kind.name}: {_TOO_MUCH_REREADING}")
        scan.read_files = read_files
        scan.ranks = {
            identifier: _rank(reads[identifier], level)
            for identifier, level in levels.items()
        }
        scan.parents = {}
        scan.file_of = {}

    # -- inserting ---------------------------------------------------------------------

    def _steps(self) -> list[_Step]:
        steps: list[_Step] = []
        for kind in RECORD_KINDS:
            names = self.files[kind.name]
            scan = self.scans[kind.name]
            if kind.self_reference is None:
                steps.extend(
                    _Step(kind, name, number, None)
                    for number, name in enumerate(names, start=1)
                )
                continue
            for read in sorted(scan.read_files):
                steps.extend(
                    _Step(kind, names[number - 1], number, read)
                    for number in sorted(scan.read_files[read])
                )
        return steps

    def insert(self, connection: Connection, provenance: Mapping[str, Any]) -> None:
        """Pass two: read each file again, check its hash, and insert its rows."""
        _between_passes()
        steps = self._steps()
        wanted = [step.name for step in steps]
        for step, (name, data) in zip(
            steps,
            read_members(
                self.source,
                self.caps,
                wanted,
                manifest_sha256=self.manifest_sha256,
            ),
            strict=True,
        ):
            assert name == step.name
            models = self._rows(step.kind, name, data)
            del data
            indexed = list(enumerate(models))
            del models
            if step.read is None:
                self._insert_rows(connection, step, indexed, provenance)
            else:
                # Only this read's rows, a parent before its children: one
                # statement per level, so the lineage trigger and the foreign key
                # see every parent.
                ranks = self.scans[step.kind.name].ranks
                chosen = sorted(
                    (
                        (ranks[_dumped(model)["id"]], index, model)
                        for index, model in indexed
                        if ranks[_dumped(model)["id"]] >> _LEVEL_BITS == step.read
                    ),
                    key=lambda item: item[0],
                )
                for _rank_value, group in itertools.groupby(
                    chosen, key=lambda item: item[0]
                ):
                    self._insert_rows(
                        connection,
                        step,
                        [(index, model) for _, index, model in group],
                        provenance,
                    )
                del chosen
            del indexed

    def _insert_rows(
        self,
        connection: Connection,
        step: _Step,
        indexed: Sequence[tuple[int, BaseModel]],
        provenance: Mapping[str, Any],
    ) -> None:
        kind = step.kind
        table = cast("Table", kind.model.__table__)
        for start in range(0, len(indexed), INSERT_BATCH):
            rows: list[dict[str, Any]] = []
            nested: list[dict[str, Any]] = []
            for index, model in indexed[start : start + INSERT_BATCH]:
                values, children = _row_values(
                    kind, model, _label(step.name, index), self.plan
                )
                rows.append({**values, **provenance})
                nested.extend({**child, **provenance} for child in children)
            if rows:
                connection.execute(insert(table), rows)
            if nested:
                (child,) = kind.children
                connection.execute(insert(cast("Table", child.model.__table__)), nested)

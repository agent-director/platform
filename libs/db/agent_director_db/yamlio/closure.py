"""The rows a project-scoped export carries: the project and everything it needs.

``--project`` names one project by its slug (``<slug>`` or ``<owner login>/<slug>``,
because slugs are unique only per owner). The bundle holds the project and the
rows that belong to it (its members, areas, repository bindings, risk profiles,
bindings and project-scoped credentials), and then whatever those rows refer to,
so the bundle imports on its own. The tool references in an agent's tool list are
the exception: they are text, and neither export nor import resolves or follows
them.

The closure is a fixed point over the registry's own column renderers: every
column that names another definition (``Col.target``) adds that row, whether it
is rendered as a login, a slug or a credential reference, and so does every
column of a nested child. A new kind or column therefore takes part as soon as
it is registered, until nothing is added (a visited set ends cycles such as a
workflow that nests another). With records, the users and workflows that the
project's records name are added the same way; the records of other projects and of
no project are not. A record counts as the project's only when the project's owner
owns it too: an audit row names a project without a foreign key, so a row of another
owner can point at it, and that owner's text must not travel in this bundle. A
pointer to a row that is left out stays as the id it is.

A ``withheld`` column is not followed and is written as its fixed value. So every
user is a viewer, no linked account (``user_identities``) is carried, and an audit
row does not name the one its actor used.

An outside account is carried when a binding or a project credential of the project
names it, with its area and the user it represents. The database gives such an
account only to a project that has its area.

A shared definition comes along whole, with what it refers to, also when only another
project binds that.
"""

from collections import defaultdict
from collections.abc import Hashable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import cast

from sqlalchemy import (
    ColumnElement,
    Connection,
    Table,
    and_,
    false,
    select,
    true,
)

from agent_director_db.models.bindings import ProjectIntegrationBinding
from agent_director_db.models.tools import IntegrationRevision, IntegrationTool
from agent_director_db.yamlio.errors import ExportRefused
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    RECORD_KINDS,
    RECORDS_SCOPE,
    ChildKind,
    Col,
    ExportKind,
    RecordKind,
    allowlist,
)
from agent_director_db.yamlio.snapshot import Row, Snapshot
from contracts.uids import is_registered_id

__all__ = [
    "Closure",
    "ProjectRef",
    "RecordSelection",
    "compute_closure",
    "record_filter",
    "record_references",
    "resolve_project",
    "restrict",
]

_TOP_TABLES = {kind.table: kind for kind in DEFINITION_KINDS}


@dataclass(frozen=True)
class ProjectRef:
    """A project named on the command line, in the qualified form the manifest records."""

    id: str
    owner_id: str
    owner: str
    slug: str

    @property
    def qualified(self) -> str:
        return f"{self.owner}/{self.slug}"


def resolve_project(snapshot: Snapshot, argument: str) -> ProjectRef:
    """Find the project ``argument`` names, or raise ``ExportRefused``.

    ``argument`` is ``<slug>`` or ``<owner login>/<slug>``. A bare slug that more
    than one owner has is refused, naming the owners. An id is never accepted: a
    slug is not id-shaped, so an id names no project. The message never repeats
    the argument.
    """
    owner_login, separator, slug = argument.rpartition("/")
    if separator and (not owner_login or not slug or "/" in owner_login):
        raise ExportRefused("--project takes <slug> or <owner login>/<slug>")
    if not separator:
        owner_login = ""
    if is_registered_id(slug):
        raise ExportRefused("--project takes a project slug, never a project id")
    matches: list[ProjectRef] = []
    for row in snapshot.table("projects"):
        if row["slug"] != slug:
            continue
        login = snapshot.row("users", row["owner_id"])["login"]
        if owner_login and login != owner_login:
            continue
        matches.append(ProjectRef(row["id"], row["owner_id"], login, row["slug"]))
    if not matches:
        raise ExportRefused("no project matches --project")
    if len(matches) > 1:
        owners = ", ".join(sorted(match.owner for match in matches))
        raise ExportRefused(
            "more than one project has that slug; name it as <owner login>/<slug> "
            f"with one of the owners: {owners}"
        )
    return matches[0]


@dataclass
class Closure:
    """The included rows of every definition table, by primary key."""

    keys: dict[str, set[Hashable]] = field(default_factory=lambda: defaultdict(set))

    def includes(self, table: str, key: Hashable) -> bool:
        return key in self.keys[table]


def _primary_key(table: Table, row: Row) -> Hashable:
    names = [column.name for column in table.primary_key.columns]
    if len(names) == 1:
        return row[names[0]]
    return tuple(row[name] for name in names)


def _references(items: Iterable[Col]) -> tuple[Col, ...]:
    return tuple(
        col for col in items if col.target in _TOP_TABLES and col.withheld is None
    )


def _reference_columns(kind: ExportKind) -> tuple[Col, ...]:
    return _references(allowlist(kind, RECORDS_SCOPE))


def _child_reference_columns(child: ChildKind) -> tuple[Col, ...]:
    return _references(allowlist(child, RECORDS_SCOPE))


def compute_closure(
    snapshot: Snapshot,
    project_id: str,
    extra: Mapping[str, Iterable[str]] | None = None,
) -> Closure:
    """The fixed point described in the module docstring.

    ``extra`` maps a definition table to ids that must be included as well (the
    rows the project's records name).
    """
    closure = Closure()
    queue: list[tuple[str, Hashable]] = []
    by_key: dict[str, dict[Hashable, Row]] = {}
    for table, kind in _TOP_TABLES.items():
        by_key[table] = {
            _primary_key(_model_table(kind), row): row for row in snapshot.table(table)
        }

    def add(table: str, key: Hashable) -> None:
        if key not in closure.keys[table]:
            closure.keys[table].add(key)
            queue.append((table, key))

    add("projects", project_id)
    for table, kind in _TOP_TABLES.items():
        if "project_id" not in kind.model.__table__.c or table == "projects":
            continue
        for key, row in by_key[table].items():
            if row["project_id"] == project_id:
                add(table, key)
    for table, ids in (extra or {}).items():
        for identifier in ids:
            add(table, identifier)

    while queue:
        table, key = queue.pop()
        kind = _TOP_TABLES[table]
        row = by_key[table][key]
        for col in _reference_columns(kind):
            value = row[col.column]
            if value is not None:
                assert col.target is not None
                add(col.target, value)
        for child in kind.children:
            for child_row in snapshot.children.get(child.table, {}).get(row["id"], []):
                for col in _child_reference_columns(child):
                    value = child_row[col.column]
                    if value is not None:
                        assert col.target is not None
                        add(col.target, value)
    return closure


def restrict(snapshot: Snapshot, closure: Closure) -> Snapshot:
    """A project's snapshot, holding only the included rows (lookups still see every row)."""
    restricted = Snapshot(
        by_id=snapshot.by_id,
        children=snapshot.children,
        exact_numbers=snapshot.exact_numbers,
        project_only=True,
    )
    for table, rows in snapshot.rows.items():
        kind = _TOP_TABLES.get(table)
        if kind is None:
            restricted.rows[table] = rows
            continue
        model_table = _model_table(kind)
        restricted.rows[table] = [
            row
            for row in rows
            if closure.includes(table, _primary_key(model_table, row))
        ]
    return restricted


# --- The project's records -------------------------------------------------------------


@dataclass(frozen=True)
class RecordSelection:
    """Which record rows an export writes.

    ``project`` limits every kind to that project's rows of its own owner. The
    tool registry tables have no ``project_id`` and follow ``integration_ids``
    (the integrations bound to ``project``). Without a project every row is
    written, apart from each kind's omitted rows.
    """

    project: ProjectRef | None = None
    integration_ids: frozenset[str] = frozenset()


def _tool_registry_filter(
    kind: RecordKind, project: ProjectRef, integration_ids: frozenset[str]
) -> ColumnElement[bool]:
    if not integration_ids:
        return false()
    table = kind.model.__table__
    revs = IntegrationRevision.__table__
    tools = IntegrationTool.__table__
    if kind.name in ("integration_revisions", "integration_activations"):
        return and_(
            table.c.owner_id == project.owner_id,
            table.c.integration_id.in_(integration_ids),
        )
    if kind.name == "integration_tools":
        bound_revisions = select(revs.c.id).where(
            revs.c.owner_id == project.owner_id,
            revs.c.integration_id.in_(integration_ids),
        )
        return and_(
            table.c.owner_id == project.owner_id,
            table.c.integration_revision_id.in_(bound_revisions),
        )
    bound_tools = (
        select(tools.c.id)
        .join(
            revs,
            and_(
                tools.c.owner_id == revs.c.owner_id,
                tools.c.integration_revision_id == revs.c.id,
            ),
        )
        .where(
            tools.c.owner_id == project.owner_id,
            revs.c.integration_id.in_(integration_ids),
        )
    )
    return and_(
        table.c.owner_id == project.owner_id,
        table.c.integration_tool_id.in_(bound_tools),
    )


_TOOL_REGISTRY_TABLES = frozenset(
    {
        "integration_revisions",
        "integration_tools",
        "integration_tool_approvals",
        "integration_activations",
    }
)


def record_filter(kind: RecordKind, selection: RecordSelection) -> ColumnElement[bool]:
    """The ``WHERE`` clause of ``kind``'s rows under ``selection``."""
    table = kind.model.__table__
    clauses: list[ColumnElement[bool]] = [
        table.c[column] != value for column, value in kind.omitted
    ]
    if selection.project is not None:
        if kind.name in _TOOL_REGISTRY_TABLES:
            clauses.append(
                _tool_registry_filter(
                    kind, selection.project, selection.integration_ids
                )
            )
        else:
            clauses.extend(
                [
                    table.c.owner_id == selection.project.owner_id,
                    table.c.project_id == selection.project.id,
                ]
            )
    return and_(*clauses) if clauses else true()


def _model_table(kind: ExportKind) -> Table:
    return cast(Table, kind.model.__table__)


def record_references(
    connection: Connection, project: ProjectRef
) -> tuple[RecordSelection, dict[str, set[str]]]:
    """The selection of the project's records and the definitions they refer to.

    Each record kind is asked, by a ``SELECT DISTINCT`` over the project's rows,
    for the values of every column that names a definition, so no record is
    loaded. The result feeds ``compute_closure`` as its ``extra`` argument.
    """
    bindings = ProjectIntegrationBinding.__table__
    integration_ids = frozenset(
        str(row[0])
        for row in connection.execute(
            select(bindings.c.integration_id)
            .where(
                bindings.c.owner_id == project.owner_id,
                bindings.c.project_id == project.id,
            )
            .distinct()
        )
    )
    selection = RecordSelection(project, integration_ids)
    found: dict[str, set[str]] = defaultdict(set)
    for kind in RECORD_KINDS:
        table = kind.model.__table__
        where = record_filter(kind, selection)
        for col in _reference_columns(kind):
            assert col.target is not None
            values = connection.execute(
                select(table.c[col.column])
                .where(where, table.c[col.column].isnot(None))
                .distinct()
            )
            found[col.target].update(str(row[0]) for row in values)
    return selection, found

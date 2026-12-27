"""The seed holds every column and every allowed value at least once.

The round-trip and restore tests judge the schema by the rows of ``seed_records``. They
prove nothing about a column that is NULL or has its default in every row, or about an
allowed value that no row has. A value that no valid row can hold is listed in
``fixtures/unseeded.toml`` with the reason.
"""

import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from _import_support import owner_engine
from _migration_support import DbEnv
from fixtures.seed_records import seed_records
from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    Column,
    DefaultClause,
    Enum,
    Integer,
    MetaData,
    Table,
    Text,
    cast,
    select,
    text,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError

from agent_director_db.base import Base
from agent_director_db.enums import TextEnum
from agent_director_db.models.bindings import BINDING_ENTITIES
from agent_director_db.yamlio.registry import PROVENANCE

EXCEPTIONS_FILE = Path(__file__).parent / "fixtures" / "unseeded.toml"
ADVICE = (
    "Add a row or a value to seed_definitions.py or seed_records.py in "
    "libs/db/tests/unit/fixtures. If no valid row can hold an allowed value, add a [[gap]] "
    f"entry with table, column, value and reason to {EXCEPTIONS_FILE.name} there."
)
EXCEPTION_FIELDS = {"table", "column", "value", "reason"}
# What stands before a list of values in SQL. For a plain column that is its name.
VALUE_LIST = re.compile(r'(\w+|\S)"?\s*(?:\bIN\s*\(|=\s*ANY\s*\()', re.IGNORECASE)
# The same list, spelled as comparisons of one column.
VALUE_CHAIN = re.compile(
    r"""(\w+)"?(?:::\w+|\s*->>\s*'\w+')?\s*=\s*'[^']*'(?:::\w+)?[\s)]+
    OR[\s(]+(?:\w+\.)?"?\1"?(?:::\w+|\s*->>\s*'\w+')?\s*=\s*'""",
    re.IGNORECASE | re.VERBOSE,
)
# A default that is one literal, with or without a cast.
LITERAL_DEFAULT = re.compile(r"'(?P<text>[^']*)'(?:::\w+)?|(?P<bare>[\w.]+)")
# The binding tables whose config accepts only the default ``{}``.
EMPTY_CONFIGS = {
    binding.__tablename__
    for entity, binding in BINDING_ENTITIES.items()
    if entity != "integrations"
}

# The values that each column of each table holds, as PostgreSQL's text, without NULL.
Stored = dict[str, dict[str, set[str]]]


@dataclass(frozen=True, order=True)
class Gap:
    """A column that is never set, or with ``value`` an allowed value that no row has."""

    table: str
    column: str
    value: str | None = None

    def __str__(self) -> str:
        if self.value is None:
            return f"{self.table}.{self.column}: NULL or the default in every row"
        return f"{self.table}.{self.column}: no row has {self.value!r}"


def read_exceptions(path: Path) -> set[Gap]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert set(data) <= {"gap"}, f"{path.name}: only [[gap]] entries are allowed"
    entries: list[dict[str, Any]] = data.get("gap", [])
    exceptions: list[Gap] = []
    for entry in entries:
        assert set(entry) == EXCEPTION_FIELDS, (
            f"{path.name}: {entry} needs exactly {sorted(EXCEPTION_FIELDS)}"
        )
        assert all(isinstance(text, str) and text.strip() for text in entry.values()), (
            f"{path.name}: every field of {entry} must be text"
        )
        exceptions.append(Gap(entry["table"], entry["column"], entry["value"]))
    assert len(set(exceptions)) == len(exceptions), f"{path.name}: an entry is repeated"
    return set(exceptions)


def stored_values(env: DbEnv) -> Stored:
    stored: Stored = {}
    with owner_engine(env.owner).connect() as connection:
        for table in Base.metadata.sorted_tables:
            columns = [cast(column, Text).label(column.name) for column in table.c]
            rows = connection.execute(select(*columns)).mappings().all()
            stored[table.name] = {
                column.name: {
                    row[column.name] for row in rows if row[column.name] is not None
                }
                for column in table.c
            }
    return stored


def provenance(table: Table) -> set[str]:
    """The provenance columns of ``table``. Only an import fills them, so no seed can."""
    return set(PROVENANCE) if set(PROVENANCE) <= set(table.c.keys()) else set()


def allowed_values(table: Table) -> Iterator[tuple[str, str]]:
    """Each column of ``table`` that has a list of values, with each value."""
    for column in table.c:
        if isinstance(column.type, Boolean):
            yield from ((column.name, value) for value in ("true", "false"))
        elif isinstance(column.type, Enum):
            yield from ((column.name, value) for value in column.type.enums)
    for constraint in table.constraints:
        for value in constraint.info.get("values", ()):
            yield constraint.info["column"], value


def meaningless(column: Column[Any]) -> set[str]:
    """Values that a column also has when nobody sets it: its default, and JSON null."""
    values = {"null"} if isinstance(column.type, JSON) else set[str]()
    if column.name == "config" and column.table.name in EMPTY_CONFIGS:
        return values
    if isinstance(column.server_default, DefaultClause):
        default = LITERAL_DEFAULT.fullmatch(str(column.server_default.arg))
        if default:
            values.add(default["bare"] or default["text"] or "")
    return values


def find_gaps(metadata: MetaData, stored: Stored) -> set[Gap]:
    """What the rows of ``stored`` leave untested, apart from the provenance columns."""
    gaps: set[Gap] = set()
    for table in metadata.tables.values():
        held = stored.get(table.name, {})
        skipped = provenance(table)
        gaps |= {
            Gap(table.name, column.name)
            for column in table.c
            if column.name not in skipped
            and not held.get(column.name, set()) - meaningless(column)
        }
        gaps |= {
            Gap(table.name, column, value)
            for column, value in allowed_values(table)
            if column not in skipped and value not in held.get(column, set())
        }
    return gaps


def report(gaps: set[Gap], exceptions: set[Gap]) -> list[str]:
    """A line for every gap without an exception and every exception without a gap."""
    return [
        *sorted(map(str, gaps - exceptions)),
        *(
            f"{gap.table}.{gap.column} value {gap.value!r}: listed in "
            f"{EXCEPTIONS_FILE.name}, but the seed has it or the schema does not. "
            "Remove the entry"
            for gap in sorted(exceptions - gaps, key=str)
        ),
    ]


def unreadable_value_lists(metadata: MetaData) -> list[str]:
    """CHECKs that list values in plain SQL for a column whose values nothing can read.

    A rule across columns may name some values of a column that has a readable list. Values
    in a regular expression or behind a function are not found.
    """
    found: list[str] = []
    for table in metadata.tables.values():
        known = {"not", *provenance(table)}
        known |= {column for column, _ in allowed_values(table)}
        for constraint in table.constraints:
            if isinstance(constraint, CheckConstraint) and not constraint.info:
                sql = str(constraint.sqltext)
                named = [*VALUE_LIST.findall(sql), *VALUE_CHAIN.findall(sql)]
                if any(name.lower() not in known for name in named):
                    found.append(f"{table.name}: {constraint.name}")
    return sorted(found)


@pytest.fixture
def stored(migrated_db: DbEnv) -> Stored:
    seed_records(owner_engine(migrated_db.owner), 0)
    return stored_values(migrated_db)


@pytest.fixture
def metadata() -> MetaData:
    """A copy of the schema that a test may change."""
    copy = MetaData(naming_convention=Base.metadata.naming_convention)
    for table in Base.metadata.sorted_tables:
        table.to_metadata(copy)
    return copy


def test_the_seed_uses_every_column_and_allowed_value(stored: Stored) -> None:
    problems = report(
        find_gaps(Base.metadata, stored), read_exceptions(EXCEPTIONS_FILE)
    )
    assert not problems, "\n".join(["", *problems, "", ADVICE])


def test_the_database_refuses_every_exception(migrated_db: DbEnv) -> None:
    """An entry holds only while the schema makes the value impossible.

    No row of the seed can be changed to the value. Triggers are off, because an append-only
    table refuses every change.
    """
    seed_records(owner_engine(migrated_db.owner), 0)
    with owner_engine(migrated_db.superuser).connect() as connection:
        connection.execute(text("SET session_replication_role = replica"))
        for gap in read_exceptions(EXCEPTIONS_FILE):
            target = Base.metadata.tables[gap.table]
            rows = connection.execute(select(target.c.id)).scalars().all()
            assert rows, gap.table
            for identifier in rows:
                change = update(target).where(target.c.id == identifier)
                with (
                    pytest.raises(IntegrityError, match="violates check constraint"),
                    connection.begin_nested(),
                ):
                    connection.execute(change.values({gap.column: gap.value}))


def test_every_value_list_is_readable() -> None:
    found = unreadable_value_lists(Base.metadata)
    assert not found, (
        f"{found}: build the CHECK with TextEnum.check or enum_check from "
        "agent_director_db.enums, so that this test sees the values"
    )


# --- Positive controls: each change is reported by table and column -------------------


def seeded(metadata: MetaData) -> Stored:
    """Rows that leave no gap in ``metadata``."""
    stored: Stored = {
        table.name: {column.name: {"x"} for column in table.c}
        for table in metadata.tables.values()
    }
    for gap in find_gaps(metadata, stored):
        assert gap.value is not None
        stored[gap.table][gap.column].add(gap.value)
    return stored


def test_a_new_nullable_column_is_reported(metadata: MetaData) -> None:
    stored = seeded(metadata)
    metadata.tables["tasks"].append_column(Column("estimate", Text, nullable=True))
    (problem,) = report(find_gaps(metadata, stored), set())
    assert problem == "tasks.estimate: NULL or the default in every row"


@pytest.mark.parametrize(
    ("column", "held"),
    [
        (Column("rank", Text, server_default="normal"), {"normal"}),
        (Column("rank", Text, server_default=text("'normal'::text")), {"normal"}),
        (Column("rank", Integer, server_default=text("1")), {"1"}),
        (Column("rank", JSONB), {"null"}),
        (Column("rank", JSONB, server_default=text("'{}'::jsonb")), {"{}", "null"}),
    ],
    ids=["text", "cast", "number", "json-null", "json"],
)
def test_a_column_that_only_has_its_default_is_reported(
    metadata: MetaData, column: Column[Any], held: set[str]
) -> None:
    stored = seeded(metadata)
    metadata.tables["tasks"].append_column(column)
    stored["tasks"]["rank"] = held
    (problem,) = report(find_gaps(metadata, stored), set())
    assert problem == "tasks.rank: NULL or the default in every row"
    stored["tasks"]["rank"] = {*held, "other"}
    assert report(find_gaps(metadata, stored), set()) == []


def test_a_provenance_name_is_skipped_only_beside_the_other_provenance_columns(
    metadata: MetaData,
) -> None:
    stored = seeded(metadata)
    metadata.tables["workflow_nodes"].append_column(Column("origin", Text))
    (problem,) = report(find_gaps(metadata, stored), set())
    assert problem.startswith("workflow_nodes.origin: ")


@pytest.mark.parametrize(
    ("column", "missing"),
    [
        (Column("flag", Boolean), "false"),
        (Column("flag", Enum("true", "gone", name="flag_kind")), "gone"),
    ],
    ids=["boolean", "native-enum"],
)
def test_a_missing_value_of_a_type_is_reported(
    metadata: MetaData, column: Column[Any], missing: str
) -> None:
    stored = seeded(metadata)
    metadata.tables["tasks"].append_column(column)
    stored["tasks"]["flag"] = {"true"}
    (problem,) = report(find_gaps(metadata, stored), set())
    assert problem == f"tasks.flag: no row has {missing!r}"


def test_a_new_allowed_value_is_reported(metadata: MetaData) -> None:
    stored = seeded(metadata)
    metadata.tables["tasks"].append_constraint(
        TextEnum("Extra", ["operator", "new_origin"]).check("task_origin", name="extra")
    )
    (problem,) = report(find_gaps(metadata, stored), set())
    assert problem == "tasks.task_origin: no row has 'new_origin'"


@pytest.mark.parametrize(
    ("stale", "named"),
    [
        (Gap("tasks", "task_origin", "agent"), "tasks.task_origin value 'agent': "),
        (Gap("tasks", "gone", "x"), "tasks.gone value 'x': "),
        (Gap("gone", "id", "x"), "gone.id value 'x': "),
    ],
)
def test_a_stale_exception_is_reported(
    metadata: MetaData, stale: Gap, named: str
) -> None:
    (problem,) = report(find_gaps(metadata, seeded(metadata)), {stale})
    assert problem.startswith(f"{named}listed in unseeded.toml")


def test_an_exception_covers_its_gap_only(metadata: MetaData) -> None:
    stored = seeded(metadata)
    stored["tasks"]["task_origin"] -= {"agent", "supervisor"}
    exceptions = {Gap("tasks", "task_origin", "agent")}
    (problem,) = report(find_gaps(metadata, stored), exceptions)
    assert problem == "tasks.task_origin: no row has 'supervisor'"


@pytest.mark.parametrize(
    "sql",
    [
        "title IN ('a', 'b')",
        "(title in ('a'))",
        "\"title\" IN ('a')",
        "title IS NULL OR title IN ('a')",
        "(title IS NULL OR (title IN ('a')))",
        "tasks.title IN ('a')",
        "title::text IN ('a')",
        "title COLLATE \"C\" IN ('a')",
        "title = ANY (ARRAY['a', 'b'])",
        # What ``column.in_(...)`` turns into.
        "tasks.title IN (__[POSTCOMPILE_title_1])",
        "CAST(title AS text) IN ('a')",
        "title IN ('a') AND title <> ''",
        "title IN ('a') OR task_origin = 'agent'",
        "(auto_note ->> 'kind') IN ('a')",
        "title = 'a' OR title = 'b'",
        "(title = 'a') OR (title = 'b')",
        "\"title\" = 'a' OR \"title\" = 'b'",
        "tasks.title::text = 'a' OR tasks.title::text = 'b'",
        "title = 'a'::text OR title = 'b'::text",
        "auto_note ->> 'kind' = 'a' OR auto_note ->> 'kind' = 'b'",
    ],
)
def test_a_value_list_in_plain_sql_is_reported(metadata: MetaData, sql: str) -> None:
    metadata.tables["tasks"].append_constraint(CheckConstraint(sql, name="plain"))
    (found,) = unreadable_value_lists(metadata)
    assert found == "tasks: ck_tasks_plain"


@pytest.mark.parametrize(
    "sql",
    [
        "title NOT IN ('a')",
        "title = 'a' OR task_origin = 'agent'",
        "task_origin IN ('agent', 'operator') OR title <> ''",
        "task_origin = 'agent' OR task_origin = 'operator'",
    ],
)
def test_a_check_that_is_no_value_list_is_not_reported(
    metadata: MetaData, sql: str
) -> None:
    metadata.tables["tasks"].append_constraint(CheckConstraint(sql, name="plain"))
    assert unreadable_value_lists(metadata) == []


@pytest.mark.parametrize(
    "text",
    [
        '[[gap]]\ntable = "tasks"\ncolumn = "title"\nvalue = "v"\n',
        '[[gap]]\ntable = "tasks"\ncolumn = "title"\nvalue = "v"\nreason = " "\n',
        '[[gap]]\ntable = "tasks"\ncolumn = "title"\nvalue = "v"\nreason = "r"\nowner = "1.1"\n',
        '[[other]]\ntable = "tasks"\n',
        2 * '[[gap]]\ntable = "tasks"\ncolumn = "title"\nvalue = "v"\nreason = "r"\n',
    ],
    ids=["no-reason", "blank-reason", "unknown-field", "unknown-table", "repeated"],
)
def test_a_malformed_exception_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "unseeded.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(AssertionError, match=re.escape(path.name)):
        read_exceptions(path)

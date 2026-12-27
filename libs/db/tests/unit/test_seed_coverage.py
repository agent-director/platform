"""The seed holds every column and every allowed value at least once.

The round-trip and restore tests judge the schema by the rows of
``seed_records``. A column that is NULL in all of them, or an allowed value that none of
them has, is not tested by any of these. A gap that no valid row can close is listed in
``fixtures/unseeded.toml`` with the reason.
"""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from _import_support import owner_engine
from _migration_support import DbEnv
from fixtures.seed_records import seed_records
from sqlalchemy import CheckConstraint, Column, MetaData, Text, cast, select

from agent_director_db.base import Base
from agent_director_db.enums import TextEnum
from agent_director_db.yamlio.registry import PROVENANCE

EXCEPTIONS_FILE = Path(__file__).parent / "fixtures" / "unseeded.toml"
ADVICE = (
    "Add a row or a value to seed_definitions.py or seed_records.py in "
    "libs/db/tests/unit/fixtures. If no valid row can hold it, add a [[gap]] entry with "
    f"table, column, value (for an allowed value) and reason to {EXCEPTIONS_FILE.name} there."
)
EXCEPTION_FIELDS = {"table", "column", "value", "reason"}
# A CHECK that is only a list of values: IN or = ANY, with or without parentheses, quotes,
# a table name, a cast, a collation, or a NULL that is allowed in words.
VALUE_LIST = re.compile(
    r"""[\s(]*(?:(?:\w+\.)?"?\w+"?\s+IS\s+NULL\s+OR[\s(]+)?
    (?:\w+\.)?"?(\w+)"?(?:::\w+|\s+COLLATE\s+"\w+")?
    (?:\s+IN\s*\(|\s*=\s*ANY\s*\()[^()]*[\s)]*""",
    re.IGNORECASE | re.VERBOSE,
)

# The values that each column of each table holds, as PostgreSQL's text, without NULL.
Stored = dict[str, dict[str, set[str]]]


@dataclass(frozen=True, order=True)
class Gap:
    """A column without a value, or with ``value`` an allowed value that no row has."""

    table: str
    column: str
    value: str | None = None

    def __str__(self) -> str:
        if self.value is None:
            return f"{self.table}.{self.column}: NULL in every row"
        return f"{self.table}.{self.column}: no row has {self.value!r}"


def read_exceptions(path: Path) -> set[Gap]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    assert set(data) <= {"gap"}, f"{path.name}: only [[gap]] entries are allowed"
    entries: list[dict[str, Any]] = data.get("gap", [])
    exceptions: list[Gap] = []
    for entry in entries:
        fields = set(entry)
        assert EXCEPTION_FIELDS - {"value"} <= fields <= EXCEPTION_FIELDS, (
            f"{path.name}: {entry} needs table, column and reason, and may have value"
        )
        assert all(isinstance(text, str) and text.strip() for text in entry.values()), (
            f"{path.name}: every field of {entry} must be text"
        )
        exceptions.append(Gap(entry["table"], entry["column"], entry.get("value")))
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


def find_gaps(metadata: MetaData, stored: Stored) -> set[Gap]:
    """What the rows of ``stored`` leave untested, apart from the provenance columns.

    Only an import fills those, so a seed cannot.
    """
    gaps: set[Gap] = set()
    for table in metadata.tables.values():
        held = stored.get(table.name, {})
        for column in table.c:
            if column.name not in PROVENANCE and not held.get(column.name):
                gaps.add(Gap(table.name, column.name))
        for constraint in table.constraints:
            column_name = constraint.info.get("column")
            if column_name is not None and column_name not in PROVENANCE:
                gaps |= {
                    Gap(table.name, column_name, value)
                    for value in constraint.info["values"]
                    if value not in held.get(column_name, set())
                }
    return gaps


def report(gaps: set[Gap], exceptions: set[Gap]) -> list[str]:
    """A line for every gap without an exception and every exception without a gap."""
    # An excepted column is empty, so none of its values can be there either.
    empty = {(gap.table, gap.column) for gap in exceptions if gap.value is None}
    missing = {gap for gap in gaps - exceptions if (gap.table, gap.column) not in empty}
    return [
        *sorted(map(str, missing)),
        *(
            f"{gap.table}.{gap.column}"
            f"{'' if gap.value is None else f' value {gap.value!r}'}: listed in "
            f"{EXCEPTIONS_FILE.name}, but the seed has it or the schema does not. "
            "Remove the entry"
            for gap in sorted(exceptions - gaps, key=str)
        ),
    ]


def unreadable_value_lists(metadata: MetaData) -> list[str]:
    """CHECKs that list the values of a column in plain SQL, where nothing can read them."""
    return sorted(
        f"{table.name}.{match.group(1)}: {constraint.name}"
        for table in metadata.tables.values()
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint) and "values" not in constraint.info
        if (match := VALUE_LIST.fullmatch(str(constraint.sqltext)))
        and match.group(1) not in PROVENANCE
    )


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
    assert problem == "tasks.estimate: NULL in every row"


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
        (Gap("tasks", "title"), "tasks.title: "),
        (Gap("tasks", "task_origin", "agent"), "tasks.task_origin value 'agent': "),
        (Gap("tasks", "gone"), "tasks.gone: "),
        (Gap("gone", "id"), "gone.id: "),
    ],
)
def test_a_stale_exception_is_reported(
    metadata: MetaData, stale: Gap, named: str
) -> None:
    (problem,) = report(find_gaps(metadata, seeded(metadata)), {stale})
    assert problem.startswith(f"{named}listed in unseeded.toml")


def test_an_exception_covers_its_gap_and_an_empty_columns_values(
    metadata: MetaData,
) -> None:
    stored = seeded(metadata)
    stored["tasks"]["change_class"] = set()
    stored["tasks"]["task_origin"].discard("agent")
    gaps = find_gaps(metadata, stored)
    exceptions = {Gap("tasks", "change_class"), Gap("tasks", "task_origin", "agent")}
    assert report(gaps, exceptions) == []
    assert len(report(gaps, set())) == len(gaps) > len(exceptions)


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
    ],
)
def test_a_value_list_in_plain_sql_is_reported(metadata: MetaData, sql: str) -> None:
    metadata.tables["tasks"].append_constraint(CheckConstraint(sql, name="plain"))
    (found,) = unreadable_value_lists(metadata)
    assert found.startswith("tasks.title: ")


@pytest.mark.parametrize(
    "sql", ["title NOT IN ('a')", "title IN ('a') OR task_origin = 'agent'"]
)
def test_a_check_that_is_no_value_list_is_not_reported(
    metadata: MetaData, sql: str
) -> None:
    metadata.tables["tasks"].append_constraint(CheckConstraint(sql, name="plain"))
    assert unreadable_value_lists(metadata) == []


@pytest.mark.parametrize(
    "text",
    [
        '[[gap]]\ntable = "tasks"\ncolumn = "title"\n',
        '[[gap]]\ntable = "tasks"\ncolumn = "title"\nreason = " "\n',
        '[[gap]]\ntable = "tasks"\ncolumn = "title"\nreason = "r"\nowner = "1.1"\n',
        '[[other]]\ntable = "tasks"\n',
        2 * '[[gap]]\ntable = "tasks"\ncolumn = "title"\nreason = "r"\n',
    ],
    ids=["no-reason", "blank-reason", "unknown-field", "unknown-table", "repeated"],
)
def test_a_malformed_exception_is_refused(tmp_path: Path, text: str) -> None:
    path = tmp_path / "unseeded.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(AssertionError, match=re.escape(path.name)):
        read_exceptions(path)

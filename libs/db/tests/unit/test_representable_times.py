"""No column of any table stores a time that Python cannot read.

PostgreSQL stores ``infinity`` and years outside 1 to 9999. psycopg raises on such a
value, so one row holding it breaks the export and every other read of the row. The
tests read the columns and the CHECKs from the migrated database, so a column added
later is covered without being listed here.
"""

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from _import_support import app_engine
from _migration_support import DbEnv, connect, run_sql, scalar
from pydantic import TypeAdapter, ValidationError
from schema_asserts import assert_check_rejects

from agent_director_db.ids import make_id
from agent_director_db.yamlio.export import export_definitions
from agent_director_db.yamlio.schemas import Timestamp

FIRST = "0002-01-01 00:00:00+00"
LAST = "9998-12-31 23:59:59.999999+00"
REFUSED = (
    "infinity",
    "-infinity",
    "0044-03-15 00:00:00+00 BC",
    "0001-12-31 23:59:59.999999+00",
    "9999-01-01 00:00:00+00",
    "20000-01-01 00:00:00+00",
)

# The date, time and interval columns of every table, also those inside an array, a
# range, a multirange or a domain.
_TEMPORAL_COLUMNS = """
SELECT c.relname, a.attname, format_type(a.atttypid, a.atttypmod)
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
JOIN pg_type t ON t.oid = a.atttypid
LEFT JOIN pg_range r ON t.oid IN (r.rngtypid, r.rngmultitypid)
JOIN pg_type e ON e.oid = coalesce(
  r.rngsubtype, CASE WHEN t.typcategory = 'A' THEN t.typelem END, t.oid)
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
  AND a.attnum > 0 AND NOT a.attisdropped AND e.typcategory IN ('D', 'T')
ORDER BY 1, 2
"""


def _temporal_columns(env: Mapping[str, str]) -> list[tuple[str, str, str]]:
    with connect(env) as connection:
        return [
            (row[0], row[1], row[2])
            for row in run_sql(connection, _TEMPORAL_COLUMNS).fetchall()
        ]


def _uncovered(env: Mapping[str, str]) -> list[str]:
    """Every temporal column that can hold a time Python cannot, with the reason."""
    problems: list[str] = []
    columns = _temporal_columns(env)
    by_table: dict[str, list[str]] = {}
    for table, column, kind in columns:
        if kind == "timestamp with time zone":
            by_table.setdefault(table, []).append(column)
        else:
            problems.append(f"{table}.{column}: {kind} has no rule")
    with connect(env) as connection:
        for table, names in by_table.items():
            row = run_sql(
                connection,
                "SELECT pg_get_expr(conbin, conrelid) FROM pg_constraint"
                " WHERE conrelid = %s::regclass AND conname = %s"
                " AND convalidated AND conenforced",
                (f"public.{table}", f"ck_{table}_times_representable"),
            ).fetchone()
            if row is None:
                problems.append(f"{table}: no times_representable CHECK")
                continue
            for name in names:
                # The CHECK itself, over a row in which only ``name`` has a value.
                values = ", ".join(
                    f"{'%s' if other == name else 'NULL'}::timestamptz AS {other}"
                    for other in names
                )
                for value in (*REFUSED, FIRST, LAST):
                    verdict = run_sql(
                        connection,
                        f"SELECT ({row[0]}) IS NOT FALSE FROM (SELECT {values}) AS r",
                        (value,),
                    ).fetchone()
                    if verdict != (value in (FIRST, LAST),):
                        problems.append(f"{table}.{name}: wrong verdict on {value}")
    return problems


def test_every_time_column_refuses_what_python_cannot_hold(migrated_db: DbEnv) -> None:
    assert len(_temporal_columns(migrated_db.owner)) > 100
    assert _uncovered(migrated_db.owner) == []


def test_a_time_column_added_without_the_rule_is_reported(migrated_db: DbEnv) -> None:
    with connect(migrated_db.owner) as connection:
        for statement in (
            "ALTER TABLE users ADD COLUMN seen_at timestamptz",
            "ALTER TABLE users ADD COLUMN born date",
            "ALTER TABLE users ADD COLUMN away tstzrange",
            "ALTER TABLE users ADD COLUMN visits timestamptz[]",
            "ALTER TABLE users ADD COLUMN naive timestamp",
            "ALTER TABLE users ADD COLUMN pause interval",
            "CREATE TABLE late (at timestamptz)",
        ):
            run_sql(connection, statement)
    problems = _uncovered(migrated_db.owner)
    for expected in (
        "users.born: date",
        "users.away: tstzrange",
        "users.visits: timestamp with time zone[]",
        "users.naive: timestamp without time zone",
        "users.pause: interval",
        "users.seen_at: wrong verdict on infinity",
        "late: no times_representable CHECK",
    ):
        assert any(problem.startswith(expected) for problem in problems), expected


@pytest.mark.parametrize("value", REFUSED)
def test_a_row_with_such_a_time_is_refused(migrated_db: DbEnv, value: str) -> None:
    assert_check_rejects(
        migrated_db.owner,
        "INSERT INTO users (id, login, display_name, created_at)"
        " VALUES (%s, 'alice', 'x', %s)",
        (make_id("user"), value),
        "ck_users_times_representable",
    )


@pytest.mark.parametrize("zone", ["UTC", "America/New_York", "Pacific/Kiritimati"])
def test_the_first_and_last_time_can_be_exported_in_any_time_zone(
    migrated_db: DbEnv, tmp_path: Path, zone: str
) -> None:
    with connect(migrated_db.owner) as connection:
        run_sql(
            connection,
            f"ALTER DATABASE \"{migrated_db.database}\" SET timezone = '{zone}'",
        )
        run_sql(
            connection,
            "INSERT INTO users (id, login, display_name, created_at, updated_at)"
            " VALUES (%s, 'alice', 'x', %s, %s)",
            (make_id("user"), FIRST, LAST),
        )
    assert scalar(migrated_db.app, "SHOW timezone") == zone
    engine = app_engine(migrated_db)
    try:
        export_definitions(engine, tmp_path / "bundle")
    finally:
        engine.dispose()
    written = (tmp_path / "bundle" / "users.yaml").read_text(encoding="utf-8")
    assert "0002-01-01T00:00:00.000000Z" in written
    assert "9998-12-31T23:59:59.999999Z" in written


def test_a_bundle_time_has_the_limits_of_the_database() -> None:
    adapter = TypeAdapter(Timestamp)
    for good in ("0002-01-01T00:00:00Z", "9998-12-31T23:59:59.999999Z"):
        assert adapter.validate_python(good)
    for bad in (
        "0001-12-31T23:59:59.999999Z",
        "9999-01-01T00:00:00Z",
        # Inside the years as written, outside them in UTC.
        "0002-01-01T00:00:00+01:00",
        "9998-12-31T23:59:59-01:00",
        datetime.max.replace(tzinfo=timezone(timedelta(hours=-5))),
        datetime.min.replace(tzinfo=UTC),
    ):
        with pytest.raises(ValidationError, match="value_error"):
            adapter.validate_python(bad)

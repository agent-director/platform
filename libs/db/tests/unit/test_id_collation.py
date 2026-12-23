"""Every first-party id, and every column that holds one, is ``COLLATE "C"``.

The records export orders rows by ``id COLLATE "C"`` (``run_events`` by
``run_id COLLATE "C", seq``). The planner matches an index to an ``ORDER BY``
only when the collations agree, so the primary keys and foreign-key indexes
serve the export's order only when the columns themselves are ``C``.
"""

from collections.abc import Mapping
from typing import Any

import pytest
from _migration_support import DbEnv, connect, run_sql

# Text columns named ``*_id`` that hold something other than a first-party id.
NOT_FIRST_PARTY_IDS = frozenset(
    {
        ("user_identities", "external_id"),
        ("runs", "temporal_workflow_id"),
        ("runs", "temporal_run_id"),
    }
)

# Columns that hold a first-party id without ``id`` in their name.
NAMED_OTHERWISE = frozenset({("credentials", "secret_name")})

_TEXT_COLUMNS = """
SELECT c.relname, a.attname, co.collname
FROM pg_attribute a
JOIN pg_class c ON c.oid = a.attrelid
LEFT JOIN pg_collation co ON co.oid = a.attcollation
WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'
  AND a.attnum > 0 AND NOT a.attisdropped AND a.atttypid = 'text'::regtype
"""

_FOREIGN_KEY_COLUMNS = """
SELECT c.relname, a.attname
FROM pg_constraint k
JOIN pg_class c ON c.oid = k.conrelid
JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = ANY(k.conkey)
WHERE k.contype = 'f' AND c.relnamespace = 'public'::regnamespace
UNION
SELECT c.relname, a.attname
FROM pg_constraint k
JOIN pg_class c ON c.oid = k.confrelid
JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = ANY(k.confkey)
WHERE k.contype = 'f' AND c.relnamespace = 'public'::regnamespace
"""

# A positive id pattern, as ``id_check_sql`` and ``first_party_id_sql`` render it.
_ID_FORMAT_COLUMNS = """
SELECT c.relname, a.attname
FROM pg_constraint k
JOIN pg_class c ON c.oid = k.conrelid
JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = ANY(k.conkey)
WHERE k.contype = 'c' AND c.relnamespace = 'public'::regnamespace
  AND pg_get_constraintdef(k.oid) LIKE '%[a-z][a-z0-9]{23}%'
  AND pg_get_constraintdef(k.oid) NOT LIKE '%!~%'
"""


def _pairs(env: Mapping[str, str], query: str) -> set[tuple[str, str]]:
    with connect(env) as connection:
        return {(table, column) for table, column in run_sql(connection, query)}


def _collations(env: Mapping[str, str]) -> dict[tuple[str, str], str | None]:
    with connect(env) as connection:
        return {
            (table, column): collation
            for table, column, collation in run_sql(connection, _TEXT_COLUMNS)
        }


def id_columns(env: Mapping[str, str]) -> set[tuple[str, str]]:
    """Every text column that holds a first-party id, found from the catalog."""
    named = {
        pair
        for pair in _collations(env)
        if (pair[1] == "id" or pair[1].endswith("_id"))
        and pair not in NOT_FIRST_PARTY_IDS
    }
    return (
        named
        | _pairs(env, _FOREIGN_KEY_COLUMNS)
        | _pairs(env, _ID_FORMAT_COLUMNS)
        | set(NAMED_OTHERWISE)
    )


def test_every_id_column_is_c_collated(migrated_db: DbEnv) -> None:
    collations = _collations(migrated_db.owner)
    columns = id_columns(migrated_db.owner)
    assert len(columns) > 200
    wrong = sorted(
        (pair, collations.get(pair)) for pair in columns if collations.get(pair) != "C"
    )
    assert not wrong, f'id columns that are not COLLATE "C": {wrong}'


def test_a_column_that_is_not_an_id_keeps_the_default_collation(
    migrated_db: DbEnv,
) -> None:
    collations = _collations(migrated_db.owner)
    for pair in NOT_FIRST_PARTY_IDS:
        assert collations[pair] != "C", pair


def _plan_nodes(plan: dict[str, Any]) -> list[dict[str, Any]]:
    nodes = [plan]
    for child in plan.get("Plans", []):
        nodes.extend(_plan_nodes(child))
    return nodes


def _node_types(env: Mapping[str, str], query: str) -> list[str]:
    with connect(env, autocommit=False) as connection:
        run_sql(connection, "SET LOCAL enable_seqscan = off")
        row = run_sql(connection, f"EXPLAIN (FORMAT JSON) {query}").fetchone()
    assert row is not None
    return [node["Node Type"] for node in _plan_nodes(row[0][0]["Plan"])]


@pytest.fixture
def events(migrated_db: DbEnv) -> DbEnv:
    """A few thousand ``run_events`` over a few hundred runs, and their parents."""
    with connect(migrated_db.owner, autocommit=False) as connection:
        run_sql(
            connection,
            "INSERT INTO users (id, login, display_name) "
            "VALUES ('user-a' || repeat('0', 23), 'owner', 'owner')",
        )
        run_sql(
            connection,
            "INSERT INTO projects (id, owner_id, slug, name) VALUES "
            "('project-a' || repeat('0', 23), 'user-a' || repeat('0', 23), 'p', 'p')",
        )
        run_sql(
            connection,
            "INSERT INTO runs (id, owner_id, project_id, temporal_workflow_id,"
            " temporal_run_id, status) "
            "SELECT 'run-a' || lpad(i::text, 23, '0'), 'user-a' || repeat('0', 23),"
            " 'project-a' || repeat('0', 23), 'wf' || i, 'tr' || i, 'running' "
            "FROM generate_series(1, 300) AS i",
        )
        run_sql(
            connection,
            "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
            " event_type, payload) "
            "SELECT 'event-a' || lpad(n::text, 23, '0'), 'user-a' || repeat('0', 23),"
            " 'project-a' || repeat('0', 23),"
            " 'run-a' || lpad((n % 300 + 1)::text, 23, '0'), n / 300 + 1,"
            " 'node.started', '{}'::jsonb FROM generate_series(1, 4000) AS n",
        )
        run_sql(connection, "ANALYZE")
        connection.commit()
    return migrated_db


@pytest.mark.parametrize(
    "query",
    [
        'SELECT * FROM run_events ORDER BY run_id COLLATE "C", seq',
        'SELECT * FROM run_events ORDER BY id COLLATE "C"',
        'SELECT * FROM runs ORDER BY id COLLATE "C"',
        'SELECT * FROM tasks ORDER BY id COLLATE "C"',
        'SELECT * FROM decisions ORDER BY id COLLATE "C"',
    ],
)
def test_the_records_stream_order_needs_no_sort(events: DbEnv, query: str) -> None:
    assert "Sort" not in _node_types(events.owner, query)

"""Every first-party id, and every column that holds one, is ``COLLATE "C"``.

The records export orders rows by ``id COLLATE "C"`` (``run_events`` by
``run_id COLLATE "C", seq``). The planner matches an index to an ``ORDER BY``
only when the collations agree, so the primary keys and foreign-key indexes
serve the export's order only when the columns themselves are ``C``.
"""

from collections.abc import Mapping

from _migration_support import DbEnv, connect, run_sql

# Text columns named ``*_id`` that hold something other than a first-party id.
NOT_FIRST_PARTY_IDS = frozenset(
    {
        ("user_identities", "external_id"),
        ("runs", "temporal_workflow_id"),
        ("runs", "temporal_run_id"),
    }
)

# Foreign-key columns that hold no id: the origin that a correction and the grade
# it replaces share, and the tool SHA-256 fingerprint pinned by an approval.
NOT_IDS_IN_A_FOREIGN_KEY = frozenset(
    {
        ("pr_operator_grades", "origin"),
        ("integration_tools", "fingerprint"),
        ("integration_tool_approvals", "tool_fingerprint"),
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
        | (_pairs(env, _FOREIGN_KEY_COLUMNS) - NOT_IDS_IN_A_FOREIGN_KEY)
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

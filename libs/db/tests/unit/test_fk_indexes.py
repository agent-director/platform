"""Foreign keys into purged tables are index-covered.

A delete on a parent row makes PostgreSQL look up the referencing rows through
the foreign key's columns. Without an index that lookup scans the child table
once per deleted parent row, so a purge is quadratic in the project's row count.
The catalog tests below are the guard: a purge's duration on a loaded host is
not.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import psycopg
import pytest
from _migration_support import (
    DbEnv,
    connect,
    last_revision_with,
    run_sql,
)
from test_purge_completeness import (
    seed_project,
    seed_shared,
)

from agent_director_db.migrations import helpers

# The columns every foreign key shares with its owner or project scope. A
# foreign key counts as covered when an index leads with the columns that name
# the referenced row, so ``(project_id, task_id)`` is covered by ``(task_id, seq)``.
_SCOPE_COLUMNS = frozenset({"owner_id", "project_id"})

# A foreign key allowed to stay unindexed. Each entry gives the reason: the
# referencing table holds a handful of rows per project or owner, so the lookup
# a delete triggers is cheap and an index would cost every insert.
ALLOWED_UNCOVERED: dict[tuple[str, tuple[str, ...]], str] = {
    ("model_deployments", ("owner_id", "credential_id")): (
        "a deployment names a credential of its owner; a handful of rows per"
        " owner, and a credential is deleted once per purge"
    ),
    ("project_integration_bindings", ("owner_id", "credential_id")): (
        "an integration binding names a project credential; a handful of bindings"
        " per project, and a credential is deleted once per purge"
    ),
    ("path_zone_overrides", ("project_id", "repo_binding_id")): (
        "zone overrides are risk-profile configuration, a handful per repository,"
        " and a repository binding is deleted once per purge"
    ),
    ("runs", ("owner_id", "workflow_id")): (
        "a workflow is deleted by hand and one at a time, and the run purge bounds"
        " the runs"
    ),
}

# A purged table without an index on its project, with the reason.
ALLOWED_PROJECT_SCANS: dict[str, str] = {
    "credentials": "a handful of rows per owner, so the scan is cheap",
}

_FOREIGN_KEYS = """
SELECT c.relname, k.conname, ref.relname,
       ARRAY(SELECT a.attname FROM unnest(k.conkey) WITH ORDINALITY AS u(n, o)
             JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n
             ORDER BY u.o)
FROM pg_constraint k
JOIN pg_class c ON c.oid = k.conrelid
JOIN pg_class ref ON ref.oid = k.confrelid
WHERE k.contype = 'f' AND c.relnamespace = 'public'::regnamespace
ORDER BY c.relname, k.conname
"""

# Key columns of every full (non-partial, non-expression) index, in order.
_INDEXES = """
SELECT t.relname, i.relname, x.indisunique,
       ARRAY(SELECT a.attname FROM unnest(x.indkey::int2[]) WITH ORDINALITY AS u(n, o)
             JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = u.n
             WHERE u.o <= x.indnkeyatts ORDER BY u.o)
FROM pg_index x
JOIN pg_class i ON i.oid = x.indexrelid
JOIN pg_class t ON t.oid = x.indrelid
WHERE t.relnamespace = 'public'::regnamespace AND x.indisvalid
  AND x.indpred IS NULL AND x.indexprs IS NULL
"""


@dataclass(frozen=True)
class ForeignKey:
    table: str
    name: str
    referenced: str
    columns: tuple[str, ...]


def read_foreign_keys(env: Mapping[str, str]) -> list[ForeignKey]:
    with connect(env) as connection:
        return [
            ForeignKey(table, name, referenced, tuple(columns))
            for table, name, referenced, columns in run_sql(
                connection, _FOREIGN_KEYS
            ).fetchall()
        ]


def read_indexes(
    env: Mapping[str, str], *, unique: bool | None = None
) -> dict[str, list[tuple[str, ...]]]:
    indexes: dict[str, list[tuple[str, ...]]] = {}
    with connect(env) as connection:
        for table, _name, is_unique, columns in run_sql(
            connection, _INDEXES
        ).fetchall():
            if unique is None or unique == is_unique:
                indexes.setdefault(table, []).append(tuple(columns))
    return indexes


def is_covered(
    foreign_key: ForeignKey,
    indexes: list[tuple[str, ...]],
    unique: Sequence[tuple[str, ...]] = (),
) -> bool:
    """Some index leads with the key's columns, or with the columns naming the row.

    A unique index over some of the key's columns covers it too: it finds the one
    row a value can have.
    """
    columns = set(foreign_key.columns)
    named = columns - _SCOPE_COLUMNS or columns
    for index in indexes:
        if set(index[: len(columns)]) == columns:
            return True
        if set(index[: len(named)]) == named:
            return True
    return any(set(index) <= columns for index in unique)


def purged_tables() -> set[str]:
    """The tables the project purge deletes from, apart from ``projects`` itself."""
    frozen = last_revision_with("_PURGE_TABLES")._PURGE_TABLES
    return set(frozen) - {"projects"}


def uncovered(env: Mapping[str, str]) -> list[ForeignKey]:
    indexes = read_indexes(env)
    unique = read_indexes(env, unique=True)
    purged = purged_tables()
    return [
        foreign_key
        for foreign_key in read_foreign_keys(env)
        if foreign_key.referenced in purged
        and not is_covered(
            foreign_key,
            indexes.get(foreign_key.table, []),
            unique.get(foreign_key.table, []),
        )
    ]


def test_every_foreign_key_into_a_purged_table_has_a_covering_index(
    migrated_db: DbEnv,
) -> None:
    missing = [
        foreign_key
        for foreign_key in uncovered(migrated_db.owner)
        if (foreign_key.table, foreign_key.columns) not in ALLOWED_UNCOVERED
    ]
    assert not missing, "foreign keys with no covering index:\n" + "\n".join(
        f"  {fk.table}{fk.columns} -> {fk.referenced}  ({fk.name})" for fk in missing
    )


def record_foreign_keys_without_an_index(env: Mapping[str, str]) -> list[ForeignKey]:
    """Uncovered foreign keys of the tables that grow with use.

    A row of any other table can be deleted too (a user identity, a definition),
    and the lookup then scans the whole history. The owner, the project and the
    users a record names are left out: a user with records is never deleted.
    """
    indexes = read_indexes(env)
    unique = read_indexes(env, unique=True)
    growing = {*helpers.APPEND_ONLY_TABLES, "runs", "tasks"}
    return [
        foreign_key
        for foreign_key in read_foreign_keys(env)
        if foreign_key.table in growing
        and foreign_key.referenced not in {"users", "projects"}
        and not is_covered(
            foreign_key,
            indexes.get(foreign_key.table, []),
            unique.get(foreign_key.table, []),
        )
    ]


def test_every_foreign_key_of_a_record_table_has_a_covering_index(
    migrated_db: DbEnv,
) -> None:
    missing = [
        foreign_key
        for foreign_key in record_foreign_keys_without_an_index(migrated_db.owner)
        if (foreign_key.table, foreign_key.columns) not in ALLOWED_UNCOVERED
    ]
    assert not missing, "foreign keys with no covering index:\n" + "\n".join(
        f"  {fk.table}{fk.columns} -> {fk.referenced}  ({fk.name})" for fk in missing
    )


def test_every_purged_table_has_an_index_that_leads_with_its_project(
    migrated_db: DbEnv,
) -> None:
    """The project purge deletes ``WHERE project_id = ...`` from each of them."""
    indexes = read_indexes(migrated_db.owner)
    missing = sorted(
        table
        for table in purged_tables()
        if not any(index[0] == "project_id" for index in indexes.get(table, []))
        and table not in ALLOWED_PROJECT_SCANS
    )
    assert not missing, f"a project purge scans the whole of: {missing}"


def test_the_allowlist_names_only_uncovered_foreign_keys(migrated_db: DbEnv) -> None:
    uncovered_keys = {
        (fk.table, fk.columns)
        for fk in (
            *uncovered(migrated_db.owner),
            *record_foreign_keys_without_an_index(migrated_db.owner),
        )
    }
    stale = sorted(set(ALLOWED_UNCOVERED) - uncovered_keys)
    assert not stale, f"allowlisted foreign keys that are covered or gone: {stale}"
    assert all(reason.strip() for reason in ALLOWED_UNCOVERED.values())


def test_the_coverage_rule_accepts_leading_columns_only() -> None:
    foreign_key = ForeignKey("t", "fk", "p", ("project_id", "task_id"))
    assert is_covered(foreign_key, [("project_id", "task_id", "seq")])
    assert is_covered(foreign_key, [("task_id", "seq")])
    assert is_covered(foreign_key, [("task_id", "project_id")])
    assert not is_covered(foreign_key, [("seq", "task_id")])
    assert not is_covered(foreign_key, [("project_id", "seq", "task_id")])
    assert not is_covered(foreign_key, [("project_id",)])
    assert is_covered(foreign_key, [], [("task_id",)])
    assert not is_covered(foreign_key, [], [("task_id", "seq")])
    assert not is_covered(foreign_key, [])


def test_no_index_is_a_strict_prefix_of_a_unique_constraint(migrated_db: DbEnv) -> None:
    unique = read_indexes(migrated_db.owner, unique=True)
    redundant = [
        (table, index)
        for table, indexes in read_indexes(migrated_db.owner, unique=False).items()
        for index in indexes
        if any(
            len(other) > len(index) and other[: len(index)] == index
            for other in unique.get(table, [])
        )
    ]
    assert not redundant, f"indexes a unique constraint already serves: {redundant}"


def test_owner_indexes_exist_only_on_tables_without_an_owner_unique(
    migrated_db: DbEnv,
) -> None:
    indexes = read_indexes(migrated_db.owner)
    unique = read_indexes(migrated_db.owner, unique=True)
    with_owner_index = {
        table for table, found in indexes.items() if ("owner_id",) in found
    }
    assert with_owner_index == {
        "agent_instruction_profiles",
        "agent_variants",
        "block_integration_requirements",
        "project_areas",
        "project_members",
        "spec_artifact_phases",
    }
    for table in with_owner_index:
        assert not any(index[:1] == ("owner_id",) for index in unique.get(table, []))


def _plan_nodes(plan: dict[str, Any]) -> list[dict[str, Any]]:
    nodes = [plan]
    for child in plan.get("Plans", []):
        nodes.extend(_plan_nodes(child))
    return nodes


def _explain(env: Mapping[str, str], query: str) -> list[dict[str, Any]]:
    with connect(env, autocommit=False) as connection:
        run_sql(connection, "SET LOCAL enable_seqscan = off")
        row = run_sql(connection, f"EXPLAIN (FORMAT JSON) {query}").fetchone()
    assert row is not None
    return _plan_nodes(row[0][0]["Plan"])


# --- Plans -----------------------------------------------------------------

_GRADES = 2000


def _seed_bulk(connection: "psycopg.Connection[Any]", seed: Any, rows: int) -> None:
    """Add ``rows`` evaluations with a matured grade each, one in eight with an outcome."""
    suffix = "lpad(i::text, 23, '0')"
    run_sql(
        connection,
        "INSERT INTO pr_risk_evaluations (id, owner_id, project_id, repo_binding_id,"
        " pr_number, base_sha, head_sha, change_stratum, routing_mode, stage_facts,"
        " verdict, verdict_rule_version, lineage_root_id) "
        f"SELECT 'riskeval-b' || {suffix}, %(owner)s, %(project)s, %(repo)s, i + 100,"
        " repeat('a', 40), repeat('b', 64), 'behavioral', 'SHADOW', '{}'::jsonb,"
        " 'review', 'v1', %(task)s FROM generate_series(1, %(rows)s) AS i",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "repo": seed.repo,
            "task": seed.task,
            "rows": rows,
        },
    )
    # A native grade must be current, so backdating one to mature it needs the
    # table's triggers off for this statement.
    run_sql(connection, "ALTER TABLE pr_operator_grades DISABLE TRIGGER USER")
    run_sql(
        connection,
        "INSERT INTO pr_operator_grades (id, owner_id, project_id, evaluation_id,"
        " verdict, severity, miss_tag, grader_user_id, graded_at) "
        f"SELECT 'grade-b' || {suffix}, %(owner)s, %(project)s,"
        " 'riskeval-b' || lpad(i::text, 23, '0'), 'REVIEW_IN_FUTURE', 'tweak',"
        " 'subtle_bug', %(human)s, now() - interval '90 days' FROM generate_series(1, %(rows)s) AS i",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "human": seed.shared.human,
            "rows": rows,
        },
    )
    run_sql(connection, "ALTER TABLE pr_operator_grades ENABLE TRIGGER USER")
    run_sql(
        connection,
        "INSERT INTO pr_grade_outcomes (id, owner_id, project_id, grade_id, outcome,"
        " evidence_ref) "
        f"SELECT 'outcome-b' || {suffix}, %(owner)s, %(project)s,"
        " 'grade-b' || lpad(i::text, 23, '0'), 'revert', 'revert of the change' "
        "FROM generate_series(1, %(rows)s) AS i WHERE i %% 8 = 0",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "rows": rows,
        },
    )


@pytest.fixture
def populated(migrated_db: DbEnv) -> Any:
    with connect(migrated_db.owner, autocommit=False) as connection:
        shared = seed_shared(connection, "bulk")
        seed = seed_project(connection, shared, "bulk")
        _seed_bulk(connection, seed, _GRADES)
        run_sql(connection, "ANALYZE")
        connection.commit()
    return seed


def test_a_project_scoped_run_events_lookup_uses_an_index(migrated_db: DbEnv) -> None:
    """The purge and the project-scoped export filter ``run_events`` by project."""
    for query in (
        "DELETE FROM run_events WHERE project_id = 'project-x'",
        "SELECT * FROM run_events WHERE project_id = 'project-x'",
    ):
        scans = [
            node
            for node in _explain(migrated_db.owner, query)
            if node.get("Relation Name") == "run_events"
            and node["Node Type"] != "ModifyTable"
        ]
        assert scans, query
        for node in scans:
            assert node["Node Type"] != "Seq Scan", (query, node)
            assert "project_id" in node.get("Index Cond", ""), (query, node)


def test_the_grade_loss_view_looks_up_outcomes_through_their_index(
    migrated_db: DbEnv, populated: Any
) -> None:
    nodes = _explain(
        migrated_db.owner,
        "SELECT sum(loss) FROM pr_grade_losses"
        f" WHERE project_id = '{populated.project}'",
    )
    outcome_scans = [
        node for node in nodes if node.get("Relation Name") == "pr_grade_outcomes"
    ]
    assert outcome_scans
    for node in outcome_scans:
        assert node["Node Type"] != "Seq Scan", node
        condition = node.get("Index Cond", "")
        assert "project_id" in condition and "grade_id" in condition, node

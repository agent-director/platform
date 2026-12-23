"""Foreign keys into purged tables are index-covered, and the purge stays fast.

A delete on a parent row makes PostgreSQL look up the referencing rows through
the foreign key's columns. Without an index that lookup scans the child table
once per deleted parent row, so a purge is quadratic in the project's row count.
"""

import os
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import psycopg
import pytest
from _migration_support import (
    DbEnv,
    connect,
    last_revision_with,
    run_sql,
    scalar,
)
from test_purge_completeness import (
    PURGE_PROJECT,
    PURGE_RUNS,
    archive,
    seed_project,
    seed_shared,
)

from agent_director_db.ids import make_id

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
        "an integration binding names a project credential; one binding per"
        " integration per project, and a credential is deleted once per purge"
    ),
    ("path_zone_overrides", ("project_id", "repo_binding_id")): (
        "zone overrides are risk-profile configuration, a handful per repository,"
        " and a repository binding is deleted once per purge"
    ),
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


def is_covered(foreign_key: ForeignKey, indexes: list[tuple[str, ...]]) -> bool:
    """Some index leads with the key's columns, or with the columns naming the row."""
    columns = set(foreign_key.columns)
    named = columns - _SCOPE_COLUMNS or columns
    for index in indexes:
        if set(index[: len(columns)]) == columns:
            return True
        if set(index[: len(named)]) == named:
            return True
    return False


def purged_tables() -> set[str]:
    """The tables the project purge deletes from, apart from ``projects`` itself."""
    frozen = last_revision_with("_PURGE_TABLES")._PURGE_TABLES
    return set(frozen) - {"projects"}


def uncovered(env: Mapping[str, str]) -> list[ForeignKey]:
    indexes = read_indexes(env)
    purged = purged_tables()
    return [
        foreign_key
        for foreign_key in read_foreign_keys(env)
        if foreign_key.referenced in purged
        and not is_covered(foreign_key, indexes.get(foreign_key.table, []))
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


def test_the_allowlist_names_only_uncovered_foreign_keys(migrated_db: DbEnv) -> None:
    uncovered_keys = {(fk.table, fk.columns) for fk in uncovered(migrated_db.owner)}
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


# --- Plans and purge -------------------------------------------------------

_RUNS = int(os.environ.get("PURGE_TRIPWIRE_RUNS", "2000"))
_PURGE_BOUND_SECONDS = 30.0


def _seed_bulk(connection: "psycopg.Connection[Any]", seed: Any, runs: int) -> None:
    """Add ``runs`` runs, half of them forks, each with children that point at it."""
    suffix = "lpad(i::text, 23, '0')"
    run_sql(
        connection,
        "INSERT INTO runs (id, owner_id, project_id, task_id, temporal_workflow_id,"
        " temporal_run_id, status, ended_at, parent_run_id) "
        f"SELECT 'run-b' || {suffix}, %(owner)s, %(project)s, %(task)s,"
        " 'wf-b' || i, 'tr-b' || i, 'succeeded', now() - interval '3 days',"
        f" CASE WHEN i %% 2 = 0 THEN 'run-b' || lpad((i - 1)::text, 23, '0') END "
        "FROM generate_series(1, %(runs)s) AS i",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "task": seed.task,
            "runs": runs,
        },
    )
    run_sql(
        connection,
        "INSERT INTO phase_transitions (id, owner_id, project_id, task_id, run_id,"
        " from_phase, to_phase, actor_kind) "
        f"SELECT 'transition-b' || {suffix}, %(owner)s, %(project)s, %(task)s,"
        " 'run-b' || lpad(i::text, 23, '0'), 'questions', 'research', 'system' "
        "FROM generate_series(1, %(runs)s) AS i WHERE i %% 2 = 1",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "task": seed.task,
            "runs": runs,
        },
    )
    run_sql(
        connection,
        "INSERT INTO pr_risk_evaluations (id, owner_id, project_id, repo_binding_id,"
        " pr_number, base_sha, head_sha, change_stratum, routing_mode, stage_facts,"
        " verdict, verdict_rule_version, lineage_root_id) "
        f"SELECT 'riskeval-b' || {suffix}, %(owner)s, %(project)s, %(repo)s, i + 100,"
        " repeat('a', 40), repeat('b', 64), 'behavioral', 'SHADOW', '{}'::jsonb,"
        " 'review', 'v1', %(task)s FROM generate_series(1, %(runs)s) AS i",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "repo": seed.repo,
            "task": seed.task,
            "runs": runs,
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
        " 'subtle_bug', %(human)s, now() - interval '90 days' FROM generate_series(1, %(runs)s) AS i",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "human": seed.shared.human,
            "runs": runs,
        },
    )
    run_sql(connection, "ALTER TABLE pr_operator_grades ENABLE TRIGGER USER")
    run_sql(
        connection,
        "INSERT INTO pr_grade_outcomes (id, owner_id, project_id, grade_id, outcome,"
        " evidence_ref) "
        f"SELECT 'outcome-b' || {suffix}, %(owner)s, %(project)s,"
        " 'grade-b' || lpad(i::text, 23, '0'), 'revert', 'revert of the change' "
        "FROM generate_series(1, %(runs)s) AS i WHERE i %% 8 = 0",
        {
            "owner": seed.shared.owner,
            "project": seed.project,
            "runs": runs,
        },
    )


@pytest.fixture
def populated(migrated_db: DbEnv) -> Any:
    with connect(migrated_db.owner, autocommit=False) as connection:
        shared = seed_shared(connection, "bulk")
        seed = seed_project(connection, shared, "bulk")
        _seed_bulk(connection, seed, _RUNS)
        run_sql(connection, "ANALYZE")
        connection.commit()
    return seed


def test_purging_a_project_with_thousands_of_runs_stays_within_bound(
    migrated_db: DbEnv, populated: Any
) -> None:
    archive(migrated_db.owner, populated.project)
    started = time.monotonic()
    with connect(migrated_db.owner) as connection:
        run_sql(
            connection,
            f"SELECT public.{PURGE_PROJECT}(%s, 'tripwire', %s)",
            (populated.project, make_id("audit")),
        )
    elapsed = time.monotonic() - started
    print(f"purge_project over {_RUNS} runs: {elapsed:.2f}s")
    assert elapsed < _PURGE_BOUND_SECONDS
    assert (
        scalar(
            migrated_db.owner,
            f"SELECT count(*) FROM runs WHERE project_id = '{populated.project}'",
        )
        == 0
    )


def test_purging_old_runs_of_a_project_with_thousands_of_runs_stays_within_bound(
    migrated_db: DbEnv, populated: Any
) -> None:
    before = _run_count(migrated_db.owner, populated.project)
    started = time.monotonic()
    with connect(migrated_db.owner) as connection:
        run_sql(
            connection,
            f"SELECT public.{PURGE_RUNS}(%s, now(), 'tripwire', %s)",
            (populated.project, make_id("audit")),
        )
    elapsed = time.monotonic() - started
    print(f"purge_runs_before over {_RUNS} runs: {elapsed:.2f}s")
    assert elapsed < _PURGE_BOUND_SECONDS
    assert _run_count(migrated_db.owner, populated.project) < before


def _run_count(env: Mapping[str, str], project: str) -> int:
    return int(scalar(env, f"SELECT count(*) FROM runs WHERE project_id = '{project}'"))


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

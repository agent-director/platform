"""A round trip judged by the rows: what the target stores equals what the source stores.

Byte-identical bundles prove that export and import agree with each other; a column
that both leave out would pass. These tests read both databases with SQL instead and
compare every column of every registered table, except the ones listed here with the
reason they may differ.
"""

from pathlib import Path
from typing import Any

import pytest
from _import_support import Signer, app_engine, export_signed, owner_engine
from _migration_support import DbEnv, connect, run_sql
from fixtures.seed_definitions import seed_definitions
from fixtures.seed_records import seed_records

from agent_director_db.base import Base
from agent_director_db.yamlio.errors import ExportRefused
from agent_director_db.yamlio.export import export_definitions
from agent_director_db.yamlio.import_ import import_bundle
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    PROVENANCE,
    registered_tables,
)

ACTOR = "tests@host"

# Rows without an id in a bundle get a new one.
NEW_IDS = {"model_deployments", "workflow_nodes", "workflow_edges"}
# The stored positions of these lists may have gaps, and an import numbers them from
# 0: the order within each list is compared, not the number.
LIST_ORDER = {
    "model_deployments": ("logical_model_id",),
    "agent_instruction_profiles": ("agent_id",),
    "workflow_edges": ("workflow_id", "from_node_id"),
    "path_zone_overrides": ("risk_profile_id",),
}
# How a row that another row points at is named, in place of an id that a
# definitions import regenerates. A credential and an outside
# account keep theirs in every scope.
NAMES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("users", ("login",)),
    ("data_areas", ("owner_id", "slug")),
    ("projects", ("owner_id", "slug")),
    ("repo_bindings", ("project_id", "slug")),
    ("user_identities", ("surface", "tailnet", "external_id")),
    ("integrations", ("owner_id", "slug")),
    ("logical_models", ("owner_id", "slug")),
    ("instruction_profiles", ("owner_id", "slug")),
    ("variants", ("owner_id", "slug")),
    ("agents", ("owner_id", "slug")),
    ("blocks", ("owner_id", "slug")),
    ("workflows", ("owner_id", "slug")),
    ("workflow_nodes", ("workflow_id", "node_key")),
    ("openappa_batteries", ("owner_id", "slug")),
    ("openappa_policies", ("owner_id", "slug")),
    ("project_risk_profiles", ("project_id", "profile_version")),
)


def _stored(env: DbEnv, table: str) -> list[dict[str, Any]]:
    """The rows of ``table`` with each value as PostgreSQL's own text."""
    names = [column.name for column in Base.metadata.tables[table].c]
    where = " WHERE event_type <> 'db.import'" if table == "audit_events" else ""
    selected = ", ".join(f'"{name}"::text' for name in names)
    with connect(env.owner) as connection:
        rows = run_sql(connection, f"SELECT {selected} FROM {table}{where}").fetchall()
    return [dict(zip(names, row, strict=True)) for row in rows]


def _comparable(env: DbEnv, *, ids_kept: bool) -> dict[str, list[str]]:
    """Every registered table's rows, ready to compare with another database's."""
    tables = {name: _stored(env, name) for name in sorted(registered_tables())}
    for name, group in LIST_ORDER.items():
        counters: dict[tuple[Any, ...], int] = {}
        for row in sorted(tables[name], key=lambda row: int(row["position"])):
            key = tuple(row[column] for column in group)
            row["position"] = counters[key] = counters.get(key, -1) + 1
    named: dict[str, str] = {}
    for name, columns in NAMES:
        for row in tables[name]:
            parts = [str(named.get(row[column], row[column])) for column in columns]
            named[row["id"]] = f"<{name}:{'/'.join(parts)}>"
    result: dict[str, list[str]] = {}
    for name, rows in tables.items():
        left_out = set(PROVENANCE)
        if not ids_kept or name in NEW_IDS:
            left_out.add("id")
        result[name] = sorted(
            str(
                {
                    column: value if column == "id" else named.get(value, value)
                    for column, value in row.items()
                    if column not in left_out
                }
            )
            for row in rows
        )
    return result


def _apply(target: DbEnv, bundle: Path, signer: Signer) -> None:
    import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )


def test_a_records_round_trip_stores_the_same_rows(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    seed_records(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    _apply(
        target,
        export_signed(app_engine(source), signer, tmp_path / "b", include_records=True),
        signer,
    )
    before = _comparable(source, ids_kept=True)
    after = _comparable(target, ids_kept=True)
    for name, rows in before.items():
        assert rows, f"the seed has no row in {name}"
        assert after[name] == rows, name


def test_a_definitions_round_trip_stores_the_same_rows(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    _apply(target, export_signed(app_engine(source), signer, tmp_path / "b"), signer)
    before = _comparable(source, ids_kept=False)
    after = _comparable(target, ids_kept=False)
    for kind in DEFINITION_KINDS:
        for name in (kind.table, *(child.table for child in kind.children)):
            assert before[name], f"the seed has no row in {name}"
            assert after[name] == before[name], name


# --- Numbers a bundle cannot hold -------------------------------------------------------

LONG_NUMBER = "0.123456789012345678901234567890"


def _set_payload_number(env: DbEnv, table: str, column: str, number: str) -> None:
    with connect(env.superuser) as connection:
        run_sql(connection, "SET session_replication_role = replica")
        run_sql(
            connection,
            f"UPDATE {table} SET {column} = jsonb_build_object("
            f"'deep', jsonb_build_array('{number}'::jsonb)) "
            f"WHERE id = (SELECT min(id) FROM {table} WHERE {column} IS NOT NULL)",
        )


@pytest.mark.parametrize(
    "number", [LONG_NUMBER, "12345678901234567890.5", "1e-400", "9" * 4400]
)
def test_a_number_a_bundle_would_round_is_refused_by_table_and_column(
    number: str, pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    cases: tuple[tuple[str, str, dict[str, Any]], ...] = (
        ("run_events", "payload", {"include_records": True}),
        ("model_deployments", "extra_body", {}),
    )
    for table, column, options in cases:
        _set_payload_number(source, table, column, number)
        out = tmp_path / table
        with pytest.raises(ExportRefused) as error:
            export_definitions(app_engine(source), out, **options)
        assert str(error.value) == (
            f"{table}.{column} holds a number that a bundle cannot carry without "
            "rounding it; use pg_dump to copy this database"
        )
        assert number[:12] not in str(error.value)
        assert not out.exists()


def test_a_number_outside_the_exported_project_does_not_refuse_the_export(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 0)
    _set_payload_number(source, "model_deployments", "extra_body", LONG_NUMBER)
    signer = Signer(tmp_path)
    export_signed(app_engine(source), signer, tmp_path / "beta", project="beta")
    # A target that holds such a number can still be read by an import.
    bundle = tmp_path / "beta"
    report = import_bundle(
        app_engine(source), bundle, merge=True, actor=ACTOR, trusted_keys=signer.trusted
    )
    assert "projects: alice/beta" in report.conflicts
    _apply(target, bundle, signer)


@pytest.mark.parametrize("number", ["0.1", "1e20", "1.50", "-2.5e-7", "9" * 40])
def test_a_number_a_bundle_can_hold_keeps_its_value(
    number: str, pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_records(owner_engine(source.owner), 0)
    _set_payload_number(source, "audit_events", "details", number)
    signer = Signer(tmp_path)
    _apply(
        target,
        export_signed(app_engine(source), signer, tmp_path / "b", include_records=True),
        signer,
    )
    with connect(target.owner) as connection:
        found = run_sql(
            connection,
            "SELECT details #> '{deep,0}' = %s::jsonb FROM audit_events "
            "WHERE details ? 'deep'",
            (number,),
        ).fetchall()
    assert found == [(True,)]

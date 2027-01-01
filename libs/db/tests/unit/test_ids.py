"""Id generation, the table-to-prefix mapping, and the id CHECK predicate."""

import re
from typing import Any

import pytest
from sqlalchemy import CheckConstraint, Column, MetaData, Table, Text, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import IntegrityError
from sqlalchemy.schema import CreateTable

from agent_director_db import ids
from agent_director_db.base import NAMING_CONVENTION
from agent_director_db.engine import create_sync
from agent_director_db.ids import entity_for, id_check_sql, make_id, prefix_for
from contracts import uids

DRAWS = 10_000


@pytest.mark.parametrize("prefix", sorted(uids.FIRST_PARTY_PREFIXES.values()))
def test_make_id_matches_the_registry_pattern(prefix: str) -> None:
    value = make_id(prefix)
    assert re.fullmatch(uids.id_pattern(prefix), value)
    assert uids.is_registered_id(value)


def test_make_id_bodies_are_24_characters_and_start_with_a_letter() -> None:
    for _ in range(DRAWS):
        body = make_id("task").split("-", 1)[1]
        assert len(body) == 24
        assert body[0].isalpha()
        assert body == body.lower()


def test_make_id_is_unique_over_many_draws() -> None:
    assert len({make_id("run") for _ in range(DRAWS)}) == DRAWS


def test_make_id_refuses_an_unregistered_prefix() -> None:
    for prefix in ("nope", "", "User", "user-", "task-x"):
        with pytest.raises(ValueError, match="unregistered id prefix"):
            make_id(prefix)


def test_make_id_refuses_a_generator_value_outside_the_format(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(ids, "create_id", lambda: "SHORT")
    with pytest.raises(RuntimeError, match="outside the id format"):
        make_id("task")


def test_every_mapped_table_resolves_to_a_registered_first_party_entity() -> None:
    for table, entity in ids.TABLE_ENTITY.items():
        assert entity in uids.FIRST_PARTY_PREFIXES, table
        assert entity_for(table) == entity
        assert prefix_for(table) == uids.FIRST_PARTY_PREFIXES[entity]


EXPECTED_TABLE_PREFIXES = {
    "users": "user",
    "user_identities": "ident",
    "projects": "project",
    "repo_bindings": "repo",
    "integrations": "integ",
    "credentials": "cred",
    "data_areas": "area",
    "outside_accounts": "acct",
    "logical_models": "model",
    "model_deployments": "deploy",
    "instruction_profiles": "profile",
    "variants": "variant",
    "agents": "agent",
    "blocks": "block",
    "workflows": "workflow",
    "workflow_nodes": "wnode",
    "workflow_edges": "wedge",
    "tasks": "task",
    "spec_artifacts": "artifact",
    "spec_artifact_approvals": "approval",
    "phase_transitions": "transition",
    "runs": "run",
    "run_events": "event",
    "decisions": "decision",
    "audit_events": "audit",
    "project_risk_profiles": "riskprof",
    "path_zone_overrides": "zone",
    "pr_risk_evaluations": "riskeval",
    "module_review_checkpoints": "chkpt",
    "dormant_symbol_registry": "symbol",
    "pr_operator_grades": "grade",
    "pr_grade_outcomes": "outcome",
    "stratum_calibration_state": "stratum",
    "openappa_policies": "policy",
    "openappa_policy_revisions": "polrev",
    "openappa_batteries": "battery",
    "openappa_battery_revisions": "batrev",
    "permission_grants": "grant",
    "permission_grant_uses": "guse",
    "permission_requests": "permreq",
    "outside_actions": "outact",
    "integration_revisions": "integrev",
    "integration_tools": "tool",
    "integration_tool_approvals": "toolok",
    "integration_activations": "toolact",
}

UNMAPPED_ENTITIES = {
    "binding",
    "import_batch",
    "memory",
    "job",
    "instance",
    "workspace",
    "attestation",
    "bundle",
    "break_glass_token",
    "break_glass_session",
}


def test_the_table_to_prefix_mapping_is_pinned() -> None:
    assert {table: prefix_for(table) for table in ids.TABLE_ENTITY} == (
        EXPECTED_TABLE_PREFIXES
    )


def test_the_unmapped_entities_are_exactly_the_expected_ones() -> None:
    unmapped = set(uids.FIRST_PARTY_PREFIXES) - set(ids.TABLE_ENTITY.values())
    assert unmapped == UNMAPPED_ENTITIES


def test_mapped_tables_use_distinct_prefixes() -> None:
    mapped = [prefix_for(table) for table in ids.TABLE_ENTITY]
    assert len(mapped) == len(set(mapped))


def test_not_an_id_sql_covers_every_registered_prefix() -> None:
    predicate = ids.not_an_id_sql("slug")
    registered = {
        *uids.FIRST_PARTY_PREFIXES.values(),
        *uids.EXTERNAL_PROXY_PREFIXES.values(),
    }
    match = re.fullmatch(
        r"slug !~ '\^\(([a-z0-9|]+)\)-" + re.escape(uids.CUID2_BODY_PATTERN) + r"\$'",
        predicate,
    )
    assert match
    listed = match.group(1).split("|")
    assert listed == sorted(registered)
    assert set(uids.EXTERNAL_PROXY_PREFIXES.values()) <= set(listed)
    with pytest.raises(ValueError, match="invalid column"):
        ids.not_an_id_sql("slug; DROP")


def test_not_an_id_check_in_postgresql(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    probe = Table(
        "slug_probe",
        metadata,
        Column("slug", Text),
        CheckConstraint(ids.not_an_id_sql("slug"), name="not_an_id"),
    )
    ddl = str(CreateTable(probe).compile(dialect=postgresql.dialect()))
    for prefix in (
        *uids.FIRST_PARTY_PREFIXES.values(),
        *uids.EXTERNAL_PROXY_PREFIXES.values(),
    ):
        assert prefix in ddl
    body = make_id("task").split("-", 1)[1]
    cases = {
        f"user-{body}": False,
        f"gh-{body}": False,
        f"agent-{body}": False,
        "user-abc": True,
        "my-project": True,
        f"user-{body}\n": True,
    }
    try:
        metadata.create_all(engine)
        for value, accepted in cases.items():
            if accepted:
                with engine.begin() as connection:
                    connection.execute(probe.insert().values(slug=value))
            else:
                with pytest.raises(IntegrityError), engine.begin() as connection:
                    connection.execute(probe.insert().values(slug=value))
    finally:
        metadata.drop_all(engine)
        engine.dispose()


def test_every_binding_table_uses_the_binding_prefix() -> None:
    for table in (
        "project_integration_bindings",
        "project_agent_bindings",
        "project_openappa_policy_bindings",
    ):
        assert entity_for(table) == "binding"
        assert prefix_for(table) == uids.FIRST_PARTY_PREFIXES["binding"]


def test_an_unmapped_table_has_no_prefix() -> None:
    for table in ("project_members", "project_areas", "nonexistent", "bindings"):
        with pytest.raises(ValueError, match="no id prefix"):
            prefix_for(table)


def test_id_check_sql_is_built_from_the_registry_pattern() -> None:
    assert id_check_sql("id", "task") == f"id ~ '{uids.id_pattern('task')}'"
    with pytest.raises(ValueError, match="unregistered id prefix"):
        id_check_sql("id", "nope")
    with pytest.raises(ValueError, match="invalid column"):
        id_check_sql("id; DROP", "task")


def test_the_id_check_enforces_the_format_in_postgresql(db_env: Any) -> None:
    engine = create_sync(db_env.owner)
    valid = make_id("task")
    body = valid.split("-", 1)[1]
    cases = {
        valid: True,
        "task-" + body.upper(): False,
        "run-" + body: False,
        "task-" + body[:-1]: False,
        "task-" + body + "a": False,
        "task-1" + body[1:]: False,
        "00000000-0000-7000-8000-000000000000": False,
        "task-" + body + "\n": False,
    }
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    f"CREATE TABLE id_probe (id text CHECK ({id_check_sql('id', 'task')}))"
                )
            )
        for value, accepted in cases.items():
            if accepted:
                with engine.begin() as connection:
                    connection.execute(
                        text("INSERT INTO id_probe VALUES (:v)"), {"v": value}
                    )
            else:
                with pytest.raises(IntegrityError), engine.begin() as connection:
                    connection.execute(
                        text("INSERT INTO id_probe VALUES (:v)"), {"v": value}
                    )
    finally:
        with engine.begin() as connection:
            connection.execute(text("DROP TABLE IF EXISTS id_probe"))
        engine.dispose()

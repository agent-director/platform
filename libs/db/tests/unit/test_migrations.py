"""Alembic environment, helpers, baseline revision, and the drift gates."""

import argparse
import re
import warnings
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import alembic.command
import psycopg
import psycopg.errors
import psycopg.sql
import pytest
from _migration_support import (
    ConnectionOp,
    DbEnv,
    RecordingOp,
    connect,
    outside_public,
    packaged_head,
    run_sql,
    scalar,
)
from alembic.runtime.environment import EnvironmentContext
from alembic.script import ScriptDirectory
from sqlalchemy import (
    CheckConstraint,
    Column,
    Computed,
    Index,
    Integer,
    MetaData,
    Table,
    Text,
    text,
)

import agent_director_db.models  # noqa: F401
from agent_director_db import migrate
from agent_director_db.base import NAMING_CONVENTION, Base
from agent_director_db.engine import create_sync, require_head
from agent_director_db.ids import make_id
from agent_director_db.migrations import helpers
from contracts import uids


def _error_of(env: Mapping[str, str], statement: str) -> psycopg.Error:
    with connect(env) as connection, pytest.raises(psycopg.Error) as excinfo:
        run_sql(connection, statement)
    return excinfo.value


# --- Alembic environment -------------------------------------------------


def test_offline_mode_refused() -> None:
    config = migrate.alembic_config([])
    with pytest.raises(RuntimeError, match="offline migrations are not supported"):
        alembic.command.upgrade(config, "head", sql=True)


def test_every_revision_is_forward_only_and_the_chain_is_linear() -> None:
    script = ScriptDirectory.from_config(migrate.alembic_config([]))
    assert len(script.get_heads()) == 1
    revisions = list(script.walk_revisions())
    assert revisions
    for revision in revisions:
        with pytest.raises(RuntimeError, match="forward-only"):
            revision.module.downgrade()


def test_new_revisions_render_a_raising_downgrade() -> None:
    template = (migrate.PACKAGE_DIR / "migrations" / "script.py.mako").read_text(
        encoding="utf-8"
    )
    assert (
        'raise RuntimeError("forward-only: restore from the pre-migration dump")'
        in template
    )


def test_upgrade_head_then_check_reports_no_drift(migrated_db: DbEnv) -> None:
    config = migrate.alembic_config([])
    config.attributes["environ"] = migrated_db.owner
    with warnings.catch_warnings():
        warnings.simplefilter("error", UserWarning)
        alembic.command.check(config)


# --- Baseline revision ---------------------------------------------------


def test_head_grants_app_and_probe_roles_and_locks_down_public(
    migrated_db: DbEnv,
) -> None:
    head = packaged_head()
    app_engine = create_sync(migrated_db.app)
    try:
        assert require_head(app_engine, head) is True
        with (
            app_engine.connect() as connection,
            pytest.raises(Exception, match="permission denied for schema public"),
        ):
            connection.execute(text("CREATE TABLE x ()"))
    finally:
        app_engine.dispose()
    probe_engine = create_sync(migrated_db.probe)
    try:
        assert require_head(probe_engine, head) is True
    finally:
        probe_engine.dispose()


def test_append_only_helper_blocks_the_app_role_and_the_owner(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(
            text("CREATE TABLE public.ledger (id int primary key, note text)")
        )
        connection.execute(text("INSERT INTO public.ledger VALUES (1, 'first')"))
        helpers.make_append_only(ConnectionOp(connection), "ledger")
    engine.dispose()

    with connect(migrated_db.app) as connection:
        connection.execute("INSERT INTO public.ledger VALUES (2, 'second')")
    for statement in (
        "UPDATE public.ledger SET note = 'x'",
        "DELETE FROM public.ledger",
        "TRUNCATE public.ledger",
    ):
        error = _error_of(migrated_db.app, statement)
        assert isinstance(error, psycopg.errors.InsufficientPrivilege), statement

    update = _error_of(migrated_db.owner, "UPDATE public.ledger SET note = 'x'")
    assert update.sqlstate == "P0001"
    assert "append-only" in str(update)
    truncate = _error_of(migrated_db.owner, "TRUNCATE public.ledger")
    assert truncate.sqlstate == "P0001"
    delete = _error_of(migrated_db.owner, "DELETE FROM public.ledger")
    assert delete.sqlstate == "P0001"


def test_allowed_update_permits_only_the_listed_column_under_the_condition(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE public.docs (id int primary key, state text NOT NULL, "
                "body text NOT NULL, body_len int GENERATED ALWAYS AS (length(body)) STORED)"
            )
        )
        connection.execute(
            text("INSERT INTO public.docs (id, state, body) VALUES (1, 'open', 'abc')")
        )
        connection.execute(
            text(
                "INSERT INTO public.docs (id, state, body) VALUES (2, 'closed', 'abc')"
            )
        )
        helpers.make_append_only(
            ConnectionOp(connection),
            "docs",
            allowed_update=helpers.AllowedUpdate(
                columns=["state"], condition_sql="OLD.state = 'open'"
            ),
        )
    engine.dispose()

    with connect(migrated_db.app) as connection:
        connection.execute("UPDATE public.docs SET state = 'closed' WHERE id = 1")
        assert connection.execute(
            "SELECT state, body_len FROM public.docs WHERE id = 1"
        ).fetchone() == ("closed", 3)

    changed_body = _error_of(
        migrated_db.app, "UPDATE public.docs SET body = 'z' WHERE id = 2"
    )
    assert isinstance(changed_body, psycopg.errors.InsufficientPrivilege)
    reopened = _error_of(
        migrated_db.app, "UPDATE public.docs SET state = 'open' WHERE id = 2"
    )
    assert reopened.sqlstate == "P0001"
    deleted = _error_of(migrated_db.app, "DELETE FROM public.docs WHERE id = 1")
    assert isinstance(deleted, psycopg.errors.InsufficientPrivilege)
    owner_body = _error_of(
        migrated_db.owner, "UPDATE public.docs SET body = 'z' WHERE id = 1"
    )
    assert owner_body.sqlstate == "P0001"
    owner_delete = _error_of(migrated_db.owner, "DELETE FROM public.docs WHERE id = 1")
    assert owner_delete.sqlstate == "P0001"


def test_immutable_columns_reject_changes_and_allow_the_rest(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE public.stamped (id int primary key, owner_ref text, note text)"
            )
        )
        connection.execute(text("INSERT INTO public.stamped VALUES (1, NULL, 'a')"))
        helpers.make_immutable_columns(
            ConnectionOp(connection), "stamped", ["owner_ref"]
        )
    engine.dispose()

    with connect(migrated_db.app) as connection:
        connection.execute("UPDATE public.stamped SET note = 'b'")
        connection.execute("UPDATE public.stamped SET owner_ref = NULL")
    error = _error_of(migrated_db.app, "UPDATE public.stamped SET owner_ref = 'x'")
    assert error.sqlstate == "P0001"


def test_every_function_helper_renders_create_or_replace() -> None:
    op = RecordingOp()
    helpers.create_check_function(op, "scratch_ok", "v integer", "SELECT v > 0")
    helpers.make_immutable_columns(op, "scratch_t", ["a"])
    helpers.make_append_only(
        op,
        "scratch_u",
        allowed_update=helpers.AllowedUpdate(columns=["a"], condition_sql="true"),
    )
    helpers.create_not_in_future_trigger(op, "scratch_v", "at")
    op.statements.append(helpers.reject_mutation_function_sql("platform"))
    created = [
        s for s in op.statements if re.search(r"CREATE\s+(OR REPLACE\s+)?FUNCTION", s)
    ]
    assert len(created) == 5
    for statement in created:
        assert "CREATE OR REPLACE FUNCTION public." in statement, statement


def test_a_function_helper_called_again_replaces_the_body_in_place(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE public.versioned (a int, b int)"))
        op = ConnectionOp(connection)
        helpers.make_immutable_columns(op, "versioned", ["a"])
        helpers.drop_derived_trigger(op, "versioned", "_immutable_columns")
        helpers.make_immutable_columns(op, "versioned", ["a", "b"])
        connection.execute(text("INSERT INTO public.versioned VALUES (1, 1)"))
    engine.dispose()

    error = _error_of(migrated_db.owner, "UPDATE public.versioned SET b = 2")
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            migrated_db.owner,
            "SELECT count(*) FROM pg_proc "
            "WHERE proname = 'agent_director_versioned_immutable'",
        )
        == 1
    )


def test_drop_derived_trigger_unregisters_and_fails_for_an_absent_trigger(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE public.dropped (a int)"))
        op = ConnectionOp(connection)
        helpers.make_immutable_columns(op, "dropped", ["a"])
        assert ("dropped", "dropped_immutable_columns") in helpers.REGISTERED_TRIGGERS
        helpers.drop_derived_trigger(op, "dropped", "_immutable_columns")
    assert ("dropped", "dropped_immutable_columns") not in helpers.REGISTERED_TRIGGERS
    assert (
        scalar(
            migrated_db.owner,
            "SELECT count(*) FROM pg_trigger WHERE tgname = 'dropped_immutable_columns'",
        )
        == 0
    )
    with (
        pytest.raises(Exception, match="dropped_immutable_columns"),
        engine.begin() as connection,
    ):
        helpers.drop_derived_trigger(
            ConnectionOp(connection), "dropped", "_immutable_columns"
        )
    engine.dispose()


def test_replace_trigger_recreates_the_trigger_with_the_new_event(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE public.retimed (a int, b int)"))
        op = ConnectionOp(connection)
        helpers.make_immutable_columns(op, "retimed", ["a"])
        helpers.replace_trigger(
            op,
            "retimed",
            "_immutable_columns",
            "BEFORE UPDATE OF a",
            "agent_director_retimed_immutable",
        )
    engine.dispose()

    definition = scalar(
        migrated_db.owner,
        "SELECT pg_get_triggerdef(oid) FROM pg_trigger "
        "WHERE tgname = 'retimed_immutable_columns'",
    )
    assert "BEFORE UPDATE OF a ON public.retimed" in definition
    assert ("retimed", "retimed_immutable_columns") in helpers.REGISTERED_TRIGGERS
    with pytest.raises(ValueError):
        helpers.replace_trigger(
            RecordingOp(), "retimed", "_x", "BEFORE UPDATE", "f; DROP"
        )


def test_postgresql_refuses_to_replace_a_constraint_trigger(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE public.deferred (a int)"))
        connection.execute(
            text(
                "CREATE FUNCTION public.deferred_fn() RETURNS trigger "
                "LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'"
            )
        )
    with (
        pytest.raises(Exception, match="CREATE OR REPLACE CONSTRAINT TRIGGER"),
        engine.begin() as connection,
    ):
        connection.execute(
            text(
                "CREATE OR REPLACE CONSTRAINT TRIGGER deferred_trg AFTER INSERT "
                "ON public.deferred DEFERRABLE INITIALLY DEFERRED "
                "FOR EACH ROW EXECUTE FUNCTION public.deferred_fn()"
            )
        )
    engine.dispose()


def test_replace_check_renders_drop_add_not_valid_then_validate() -> None:
    op = RecordingOp()
    helpers.replace_check(op, "things", "ck_things_size", "size > 0")
    assert op.statements == [
        "ALTER TABLE public.things DROP CONSTRAINT ck_things_size",
        (
            "ALTER TABLE public.things ADD CONSTRAINT ck_things_size "
            "CHECK (size > 0) NOT VALID"
        ),
        "ALTER TABLE public.things VALIDATE CONSTRAINT ck_things_size",
    ]
    with pytest.raises(ValueError):
        helpers.replace_check(op, "things", "bad; name", "true")


def test_replace_check_validates_existing_rows_and_rolls_back_on_failure(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE public.sized (size int, "
                "CONSTRAINT ck_sized_size CHECK (size >= 0))"
            )
        )
        connection.execute(text("INSERT INTO public.sized VALUES (0), (5)"))
    with pytest.raises(Exception, match="ck_sized_size"), engine.begin() as connection:
        helpers.replace_check(
            ConnectionOp(connection), "sized", "ck_sized_size", "size > 0"
        )
    definition = scalar(
        migrated_db.owner,
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conname = 'ck_sized_size'",
    )
    assert definition == "CHECK ((size >= 0))"

    with engine.begin() as connection:
        connection.execute(text("DELETE FROM public.sized WHERE size = 0"))
        helpers.replace_check(
            ConnectionOp(connection), "sized", "ck_sized_size", "size > 0"
        )
    engine.dispose()
    assert (
        scalar(
            migrated_db.owner,
            "SELECT pg_get_constraintdef(oid) || ' ' || convalidated "
            "FROM pg_constraint WHERE conname = 'ck_sized_size'",
        )
        == "CHECK ((size > 0)) true"
    )


def test_prefix_addition_precheck_passes_on_a_clean_database(
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        helpers.prefix_addition_precheck(ConnectionOp(connection), "zebra")
    engine.dispose()


def test_prefix_addition_precheck_names_every_offending_column(
    migrated_db: DbEnv,
) -> None:
    clash = "zebra-" + "a" * 24
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        for table in ("clash_a", "clash_b"):
            connection.execute(
                text(
                    f"CREATE TABLE public.{table} (slug text, CONSTRAINT "
                    f"ck_{table}_slug_not_an_id CHECK (slug !~ '^user-[a-z]'))"
                )
            )
        connection.execute(text(f"INSERT INTO public.clash_a VALUES ('{clash}')"))
        connection.execute(text("INSERT INTO public.clash_b VALUES ('zebra-short')"))
    with (
        pytest.raises(ValueError, match="clash_a.slug: 1 row") as excinfo,
        engine.begin() as connection,
    ):
        helpers.prefix_addition_precheck(ConnectionOp(connection), "zebra")
    engine.dispose()
    assert "clash_b" not in str(excinfo.value)
    assert "zebra" in str(excinfo.value)


@pytest.mark.parametrize("prefix", ["", "Zebra", "ze-bra", "zebra'", "1zebra"])
def test_prefix_addition_precheck_rejects_a_malformed_prefix(prefix: str) -> None:
    op = RecordingOp()
    with pytest.raises(ValueError, match="unsafe id prefix"):
        helpers.prefix_addition_precheck(op, prefix)
    assert op.statements == []


def test_create_view_is_security_invoker_and_select_only(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(
            text("CREATE TABLE public.base_t (id int primary key, v int)")
        )
        helpers.create_view(
            ConnectionOp(connection), "base_v", "SELECT id, v FROM public.base_t"
        )
    engine.dispose()

    assert (
        scalar(
            migrated_db.owner,
            "SELECT reloptions::text FROM pg_class WHERE relname = 'base_v'",
        )
        == "{security_invoker=true}"
    )
    assert scalar(
        migrated_db.owner,
        "SELECT has_table_privilege('platform_app', 'public.base_v', 'SELECT')",
    )
    assert not scalar(
        migrated_db.owner,
        "SELECT has_table_privilege('platform_app', 'public.base_v', 'INSERT')",
    )
    assert not scalar(
        migrated_db.owner,
        "SELECT has_table_privilege('platform_app', 'public.base_v', 'UPDATE')",
    )


def test_check_function_is_executable_by_the_app_role_only(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        helpers.create_check_function(
            ConnectionOp(connection),
            "agent_director_even_ok",
            "n integer",
            "SELECT n % 2 = 0",
        )
        connection.execute(
            text(
                "CREATE TABLE public.evens (n int, "
                "CONSTRAINT ck_evens_even CHECK (public.agent_director_even_ok(n)))"
            )
        )
    engine.dispose()
    with connect(migrated_db.app) as connection:
        connection.execute("INSERT INTO public.evens VALUES (2)")
    error = _error_of(migrated_db.app, "INSERT INTO public.evens VALUES (3)")
    assert isinstance(error, psycopg.errors.CheckViolation)
    assert not scalar(
        migrated_db.owner,
        "SELECT has_function_privilege('platform_probe', "
        "'public.agent_director_even_ok(integer)', 'EXECUTE')",
    )


# --- Helpers without a database ------------------------------------------


@pytest.mark.parametrize("bad", ["a'b", 'a"b', "a;b", "a b", "A", "", "a" * 64, "1a"])
def test_helpers_reject_unsafe_identifiers(bad: str) -> None:
    op = RecordingOp()
    calls = [
        lambda: helpers.make_append_only(op, bad),
        lambda: helpers.make_immutable_columns(op, "good_table", [bad]),
        lambda: helpers.make_append_only(
            op, "good_table", allowed_update=helpers.AllowedUpdate([bad], "true")
        ),
        lambda: helpers.create_view(op, bad, "SELECT 1"),
        lambda: helpers.create_check_function(op, bad, "n integer", "SELECT true"),
        lambda: helpers.create_purge_project_function(
            op, [bad, "projects"], AUDIT_PATTERN
        ),
        lambda: helpers.quote_literal(bad),
        lambda: helpers.create_override_triggers(
            op, bad, "project_thing_bindings", "thing_id"
        ),
        lambda: helpers.create_override_triggers(op, "things", bad, "thing_id"),
        lambda: helpers.create_override_triggers(
            op, "things", "project_thing_bindings", bad
        ),
        lambda: helpers.create_single_override_trigger(op, bad, "agents", "agent_id"),
        lambda: helpers.create_single_override_trigger(
            op, "project_agent_bindings", bad, "agent_id"
        ),
        lambda: helpers.create_single_override_trigger(
            op, "project_agent_bindings", "agents", bad
        ),
        lambda: helpers.create_credential_scope_trigger(op, bad, rule="global_only"),
        lambda: helpers.make_min_children(op, bad, "children", "parent_id"),
        lambda: helpers.make_min_children(op, "parents", bad, "parent_id"),
        lambda: helpers.make_min_children(op, "parents", "children", bad),
        lambda: helpers.create_lineage_parent_trigger(op, bad),
    ]
    for call in calls:
        with pytest.raises(ValueError, match="unsafe|too long"):
            call()
    assert op.statements == []


def test_an_unknown_credential_rule_is_refused_before_any_sql() -> None:
    op = RecordingOp()
    with pytest.raises(ValueError, match="unknown credential rule"):
        helpers.create_credential_scope_trigger(op, "things", rule="anyone")
    assert op.statements == []


def test_trigger_helpers_name_every_trigger_they_register() -> None:
    op = RecordingOp()
    before = set(helpers.REGISTERED_TRIGGERS)
    helpers.create_override_triggers(op, "things", "project_thing_bindings", "thing_id")
    helpers.create_single_override_trigger(
        op, "project_thing_bindings", "things", "thing_id"
    )
    helpers.create_credential_scope_trigger(
        op, "project_thing_bindings", rule="global_only"
    )
    helpers.make_min_children(op, "parents", "children", "parent_id")
    assert set(helpers.REGISTERED_TRIGGERS) - before == {
        ("things", "things_override_target"),
        ("things", "things_override_pinned"),
        ("project_thing_bindings", "project_thing_bindings_single_override"),
        ("project_thing_bindings", "project_thing_bindings_credential_scope"),
        ("parents", "parents_min_children"),
        ("children", "children_keeps_parent"),
    }
    created = [s for s in op.statements if "CREATE TRIGGER" in s or "CONSTRAINT" in s]
    assert len(created) == 6
    assert sum("DEFERRABLE INITIALLY DEFERRED" in s for s in created) == 2


def test_the_risk_trigger_helpers_register_and_render_one_function_each() -> None:
    op = RecordingOp()
    before = set(helpers.REGISTERED_TRIGGERS)
    helpers.create_not_in_future_trigger(op, "stamped", "attested_at")
    helpers.create_human_decision_trigger(
        op, "reviews", "decision_id", decision_kind="review"
    )
    assert set(helpers.REGISTERED_TRIGGERS) - before == {
        ("stamped", "stamped_not_in_future"),
        ("reviews", "reviews_decision_check"),
    }
    functions = [
        s for s in op.statements if s.lstrip().startswith("CREATE OR REPLACE FUNCTION")
    ]
    assert len(functions) == 2
    for statement in functions:
        assert "SET search_path = pg_catalog, pg_temp" in statement
        assert "SECURITY DEFINER" not in statement
        # A bind-style token or a non-capturing group would be read as a parameter.
        assert not re.search(r"(?<![:\w]):[A-Za-z_]", statement)
        assert "(?:" not in statement
    decision = functions[1]
    assert "FOR KEY SHARE" not in decision
    assert "FOR UPDATE" not in decision
    assert "public.decisions" in decision


@pytest.mark.parametrize(
    "arguments",
    [
        {"table": "t; DROP", "column": "c"},
        {"table": "t", "column": "c'c"},
        {"table": "x" * 60, "column": "c"},
    ],
)
def test_the_not_in_future_helper_rejects_unsafe_names(
    arguments: dict[str, str],
) -> None:
    op = RecordingOp()
    with pytest.raises(ValueError):
        helpers.create_not_in_future_trigger(
            op, arguments["table"], arguments["column"]
        )
    assert op.statements == []


def test_the_event_and_recency_helpers_render_and_validate() -> None:
    op = RecordingOp()
    before = set(helpers.REGISTERED_TRIGGERS)
    helpers.create_not_in_future_trigger(op, "stamped", "at", events="INSERT OR UPDATE")
    helpers.create_native_recency_trigger(op, "graded", "at", tolerance_seconds=300)
    assert set(helpers.REGISTERED_TRIGGERS) - before == {
        ("stamped", "stamped_not_in_future"),
        ("graded", "graded_recent"),
    }
    created = [s for s in op.statements if s.lstrip().startswith("CREATE TRIGGER")]
    assert any("BEFORE INSERT OR UPDATE ON" in s for s in created)
    assert any("interval '300 seconds'" in s for s in op.statements)
    default = RecordingOp()
    helpers.create_not_in_future_trigger(default, "stamped", "at")
    assert any("BEFORE INSERT ON" in s for s in default.statements)
    for bad in ("UPDATE", "INSERT; DROP", ""):
        with pytest.raises(ValueError, match="events"):
            helpers.create_not_in_future_trigger(op, "stamped", "at", events=bad)
    with pytest.raises(ValueError, match="tolerance"):
        helpers.create_native_recency_trigger(op, "graded", "at", tolerance_seconds=-1)


def test_the_recency_lower_bound_is_the_transaction_time_in_the_rendered_sql() -> None:
    op = RecordingOp()
    helpers.create_native_recency_trigger(op, "graded", "at", tolerance_seconds=300)
    body = next(s for s in op.statements if "CREATE OR REPLACE FUNCTION" in s)
    assert "< now() - interval '300 seconds'" in body
    assert "> statement_timestamp()" in body


def test_the_delete_guard_helper_registers_and_renders() -> None:
    op = RecordingOp()
    before = set(helpers.REGISTERED_TRIGGERS)
    helpers.make_delete_guarded(op, "ledger")
    assert set(helpers.REGISTERED_TRIGGERS) - before == {
        ("ledger", "ledger_delete_guard"),
        ("ledger", "ledger_delete_guard_truncate"),
    }
    text = "\n".join(op.statements)
    assert "REVOKE DELETE" in text
    assert "TRUNCATE" in text
    assert "agent_director_reject_mutation" in text
    assert all("public." in s for s in op.statements)
    with pytest.raises(ValueError):
        helpers.make_delete_guarded(op, "t; DROP")


def test_the_decision_window_and_clearing_rule_render_and_validate() -> None:
    op = RecordingOp()
    helpers.create_human_decision_trigger(
        op,
        "reviews",
        "decision_id",
        decision_kind="review",
        at_column="at",
        at_window_seconds=604800,
    )
    body = next(s for s in op.statements if "CREATE OR REPLACE FUNCTION" in s)
    assert "interval '604800 seconds'" in body
    assert "cannot be cleared" in body
    for bad in (0, -1):
        with pytest.raises(ValueError, match="at_window_seconds"):
            helpers.create_human_decision_trigger(
                op,
                "reviews",
                "decision_id",
                decision_kind="review",
                at_column="at",
                at_window_seconds=bad,
            )
    with pytest.raises(ValueError, match="at_window_seconds"):
        helpers.create_human_decision_trigger(
            op, "reviews", "decision_id", decision_kind="review", at_window_seconds=60
        )


def test_the_decision_trigger_helper_rejects_unsafe_names_before_any_sql() -> None:
    op = RecordingOp()
    for keywords in (
        {"decision_kind": "bad'kind"},
        {"decision_kind": "ok", "user_column": "u; DROP"},
        {"decision_kind": "ok", "subject_table": "T"},
        {"decision_kind": "ok", "outcome": "a b"},
    ):
        with pytest.raises(ValueError):
            helpers.create_human_decision_trigger(op, "t", "decision_id", **keywords)  # type: ignore[arg-type]  # pyrefly: ignore[bad-argument-type]
    with pytest.raises(ValueError):
        helpers.create_human_decision_trigger(
            op, "t", "decision id", decision_kind="ok"
        )
    assert op.statements == []


def test_roles_are_validated_before_any_sql(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLATFORM_APP_ROLE", "bad'role")
    with pytest.raises(ValueError, match="unsafe"):
        helpers.app_role()
    monkeypatch.setenv("PLATFORM_PROBE_ROLE", "bad role")
    with pytest.raises(ValueError, match="unsafe"):
        helpers.probe_role()


def test_roles_default_and_allow_a_hyphen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PLATFORM_APP_ROLE", raising=False)
    monkeypatch.delenv("PLATFORM_PROBE_ROLE", raising=False)
    assert helpers.app_role() == "platform_app"
    assert helpers.probe_role() == "platform_probe"
    monkeypatch.setenv("PLATFORM_APP_ROLE", "platform-app")
    assert helpers.app_role() == "platform-app"
    assert helpers.quote_identifier("platform-app") == '"platform-app"'


_EXTRA_ROLE = helpers.RuntimeRole("extra_role", "PLATFORM_EXTRA_ROLE", "platform_extra")


def _with_extra_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helpers, "RUNTIME_ROLES", (*helpers.RUNTIME_ROLES, _EXTRA_ROLE))


def test_runtime_roles_default_to_the_app_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("PLATFORM_APP_ROLE", raising=False)
    assert [role.x_key for role in helpers.RUNTIME_ROLES] == ["app_role"]
    assert helpers.runtime_roles() == ("platform_app",)
    assert helpers.app_role() == helpers.runtime_roles()[0]


def test_runtime_roles_resolve_from_x_arguments_then_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_extra_role(monkeypatch)
    monkeypatch.delenv("PLATFORM_APP_ROLE", raising=False)
    monkeypatch.delenv("PLATFORM_EXTRA_ROLE", raising=False)
    assert helpers.runtime_roles() == ("platform_app", "platform_extra")
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "env_extra")
    assert helpers.runtime_roles() == ("platform_app", "env_extra")
    with _x_arguments("extra_role=x_extra", "app_role=x_app"):
        assert helpers.runtime_roles() == ("x_app", "x_extra")
        assert helpers.app_role() == "x_app"


def test_runtime_roles_refuse_duplicates_and_the_probe_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_extra_role(monkeypatch)
    monkeypatch.delenv("PLATFORM_APP_ROLE", raising=False)
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "platform_app")
    with pytest.raises(ValueError, match="same name"):
        helpers.runtime_roles()
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", helpers.probe_role())
    with pytest.raises(ValueError, match="probe role"):
        helpers.runtime_roles()
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "bad'role")
    with pytest.raises(ValueError, match="unsafe"):
        helpers.runtime_roles()


def test_every_grant_and_revoke_names_every_runtime_role_in_one_statement() -> None:
    roles = ("platform_app", "platform_extra")
    one = helpers.baseline_grant_statements(
        "platform", roles[:1], "platform_probe", alembic_version_exists=True
    )
    two = helpers.baseline_grant_statements(
        "platform", roles, "platform_probe", alembic_version_exists=True
    )
    assert len(one) == len(two)
    assert (
        "GRANT USAGE ON SCHEMA public TO platform_app, platform_extra, platform_probe"
        in two
    )
    assert (
        "GRANT SELECT ON public.alembic_version TO "
        "platform_app, platform_extra, platform_probe"
    ) in two
    defaults = helpers.default_privilege_statements("platform", roles)
    assert len(defaults) == 2
    assert all(
        statement.endswith("platform_app, platform_extra") for statement in defaults
    )


def test_helpers_render_every_runtime_role_once_per_statement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def render(extra: bool) -> list[str]:
        with monkeypatch.context() as patch:
            if extra:
                _with_extra_role(patch)
            patch.delenv("PLATFORM_APP_ROLE", raising=False)
            patch.delenv("PLATFORM_EXTRA_ROLE", raising=False)
            op = RecordingOp()
            helpers.make_append_only(op, "ledger")
            helpers.make_append_only(
                op, "docs", allowed_update=helpers.AllowedUpdate(["state"], "true")
            )
            helpers.make_delete_guarded(op, "guarded")
            helpers.create_view(op, "v", "SELECT 1")
            helpers.create_check_function(
                op, "agent_director_ok", "n integer", "SELECT true"
            )
            helpers.create_purge_runs_function(
                op, ("decisions",), "^audit-[a-z][a-z0-9]{23}$"
            )
            return op.statements

    single, double = render(False), render(True)
    assert len(single) == len(double)
    for statement in double:
        if statement.lstrip().startswith(("REVOKE", "GRANT")):
            assert "platform_app" in statement and "platform_extra" in statement
    revokes = [s for s in double if s.lstrip().startswith("REVOKE EXECUTE ON FUNCTION")]
    assert revokes and all("platform_probe" in s for s in revokes)


def _x_arguments(*pairs: str) -> EnvironmentContext:
    config = migrate.alembic_config([])
    config.cmd_opts = argparse.Namespace(x=list(pairs))
    return EnvironmentContext(config, ScriptDirectory.from_config(config))


def test_x_arguments_override_the_environment_and_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PLATFORM_APP_ROLE", "env_app")
    monkeypatch.setenv("PLATFORM_PROBE_ROLE", "env_probe")
    with _x_arguments("app_role=x-app", "probe_role=x_probe"):
        assert helpers.app_role() == "x-app"
        assert helpers.probe_role() == "x_probe"
    with _x_arguments("unrelated=1"):
        assert helpers.app_role() == "env_app"
        assert helpers.probe_role() == "env_probe"
    monkeypatch.delenv("PLATFORM_APP_ROLE")
    monkeypatch.delenv("PLATFORM_PROBE_ROLE")
    with _x_arguments():
        assert helpers.app_role() == "platform_app"
        assert helpers.probe_role() == "platform_probe"


def test_x_argument_roles_are_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PLATFORM_APP_ROLE", raising=False)
    with _x_arguments("app_role=bad'role"), pytest.raises(ValueError, match="unsafe"):
        helpers.app_role()
    with _x_arguments("probe_role=Bad"), pytest.raises(ValueError, match="unsafe"):
        helpers.probe_role()


def test_generated_statements_qualify_every_object_with_public() -> None:
    op = RecordingOp()
    helpers.make_append_only(op, "ledger")
    helpers.make_append_only(
        op, "docs", allowed_update=helpers.AllowedUpdate(["state"], "true")
    )
    helpers.make_immutable_columns(op, "stamped", ["created_at"])
    helpers.create_view(op, "v", "SELECT 1")
    helpers.create_check_function(op, "fn_ok", "n integer", "SELECT true")
    helpers.create_override_triggers(op, "things", "project_thing_bindings", "thing_id")
    helpers.create_single_override_trigger(
        op, "project_thing_bindings", "things", "thing_id"
    )
    helpers.create_credential_scope_trigger(
        op, "project_thing_bindings", rule="same_project"
    )
    helpers.make_min_children(op, "parents", "children", "parent_id")
    helpers.create_not_in_future_trigger(op, "stamped", "attested_at")
    helpers.create_human_decision_trigger(
        op,
        "reviews",
        "decision_id",
        decision_kind="review",
        user_column="reviewed_by",
        subject_table="reviews",
        outcome="accept",
        at_column="reviewed_at",
        at_window_seconds=60,
    )
    helpers.create_native_recency_trigger(
        op, "stamped", "attested_at", tolerance_seconds=60, events="INSERT OR UPDATE"
    )
    helpers.make_delete_guarded(op, "reviews")
    for statement in op.statements:
        assert "public." in statement
    assert not any(
        re.search(r"\bON ledger\b", statement) for statement in op.statements
    )


# --- Purge function rendering and behaviour ------------------------------


def test_purge_functions_share_one_renderer_with_the_same_invariants() -> None:
    project_op, runs_op = RecordingOp(), RecordingOp()
    helpers.create_purge_project_function(
        project_op, ["child", "projects"], AUDIT_PATTERN
    )
    helpers.create_purge_runs_function(runs_op, RUN_REFERENCES, AUDIT_PATTERN)
    for op in (project_op, runs_op):
        create, revoke = op.statements
        assert "SECURITY DEFINER" in create
        assert "SET search_path = pg_catalog, public, pg_temp" in create
        assert create.index(
            "set_config('agent_director.purge', 'on', true)"
        ) < create.index("set_config('agent_director.purge', 'off', true)")
        assert "CREATE OR REPLACE FUNCTION public." in create
        assert revoke.startswith("REVOKE EXECUTE ON FUNCTION public.")
        assert "FROM PUBLIC" in revoke
    assert "agent_director_purge_project(" in project_op.statements[0]
    assert "agent_director_purge_runs_before(" in runs_op.statements[0]


def test_purge_project_requires_the_projects_table_last() -> None:
    op = RecordingOp()
    with pytest.raises(ValueError, match="end with 'projects'"):
        helpers.create_purge_project_function(op, ["projects", "child"], AUDIT_PATTERN)
    with pytest.raises(ValueError, match="repeat"):
        helpers.create_purge_project_function(
            op, ["child", "child", "projects"], AUDIT_PATTERN
        )
    assert op.statements == []


AUDIT_PATTERN = uids.id_pattern("audit")
RUN_REFERENCES = ("phase_transitions", "decisions")
OWNER = "user-c" + "0" * 23


def _create_purge_fixture_tables(connection: "psycopg.Connection[Any]") -> None:
    # The fixture builds minimal tables of its own, so it clears the real ones
    # first; the head template holds no rows.
    connection.execute(
        "DROP TABLE public.audit_events, public.repo_bindings, "
        "public.project_members, public.user_identities, public.projects, "
        "public.users CASCADE"
    )
    connection.execute(
        "CREATE TABLE public.projects (id text primary key, "
        "owner_id text NOT NULL, state text NOT NULL)"
    )
    connection.execute(
        "CREATE TABLE public.child (id serial primary key, "
        "project_id text NOT NULL REFERENCES public.projects (id))"
    )
    connection.execute(
        psycopg.sql.SQL(
            "CREATE TABLE public.audit_events (id text primary key "
            "CHECK (id ~ {pattern}), "
            "owner_id text NOT NULL, event_type text, "
            "actor_kind text, surface text, project_id text, details jsonb)"
        ).format(pattern=psycopg.sql.Literal(uids.id_pattern("audit")))
    )


def test_purge_project_deletes_append_only_rows_only_through_the_owner_function(
    migrated_db: DbEnv,
) -> None:
    with connect(migrated_db.owner) as setup:
        _create_purge_fixture_tables(setup)
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        op = ConnectionOp(connection)
        helpers.make_append_only(op, "child")
        helpers.create_purge_project_function(op, ["child", "projects"], AUDIT_PATTERN)
    engine.dispose()

    archived, active = "project-a" + "0" * 23, "project-b" + "0" * 23
    audit_id = make_id("audit")
    with connect(migrated_db.owner) as connection:
        connection.execute(
            "INSERT INTO public.projects VALUES "
            "(%s, %s, 'archived'), (%s, %s, 'active')",
            (archived, OWNER, active, OWNER),
        )
        connection.execute(
            "INSERT INTO public.child (project_id) VALUES (%s), (%s)",
            (archived, active),
        )

    denied = _error_of(
        migrated_db.app,
        f"SELECT public.agent_director_purge_project('{archived}', 'cleanup', '{audit_id}')",
    )
    assert isinstance(denied, psycopg.errors.InsufficientPrivilege)
    probe_denied = _error_of(
        migrated_db.probe,
        f"SELECT public.agent_director_purge_project('{archived}', 'cleanup', '{audit_id}')",
    )
    assert isinstance(probe_denied, psycopg.errors.InsufficientPrivilege)

    on_active = _error_of(
        migrated_db.owner,
        f"SELECT public.agent_director_purge_project('{active}', 'cleanup', '{audit_id}')",
    )
    assert "project must be archived" in str(on_active)
    no_reason = _error_of(
        migrated_db.owner,
        f"SELECT public.agent_director_purge_project('{archived}', ' ', '{audit_id}')",
    )
    assert "reason is required" in str(no_reason)

    wrong_prefix = "user-" + audit_id.split("-", 1)[1]
    for bad_audit_id in (wrong_prefix, "audit-short", ""):
        rejected = _error_of(
            migrated_db.owner,
            "SELECT public.agent_director_purge_project("
            f"'{archived}', 'cleanup', '{bad_audit_id}')",
        )
        assert isinstance(rejected, psycopg.errors.CheckViolation)
    assert scalar(migrated_db.owner, "SELECT count(*) FROM public.child") == 2
    assert scalar(migrated_db.owner, "SELECT count(*) FROM public.projects") == 2
    assert scalar(migrated_db.owner, "SELECT count(*) FROM public.audit_events") == 0

    with connect(migrated_db.owner, autocommit=False) as connection:
        deleted = connection.execute(
            "SELECT public.agent_director_purge_project(%s, 'cleanup', %s)",
            (archived, audit_id),
        ).fetchone()
        assert deleted is not None
        assert deleted[0] == [
            {"table": "child", "rows": 1},
            {"table": "projects", "rows": 1},
        ]
        assert connection.execute(
            "SELECT current_setting('agent_director.purge', true)"
        ).fetchone() == ("off",)
        details = connection.execute(
            "SELECT details->>'reason', details->>'session_user', owner_id, id "
            "FROM public.audit_events WHERE event_type = 'db.purge_project'"
        ).fetchone()
        assert details == ("cleanup", "platform", OWNER, audit_id)
        connection.commit()
    assert scalar(migrated_db.owner, "SELECT count(*) FROM public.child") == 1
    assert scalar(migrated_db.owner, "SELECT count(*) FROM public.projects") == 1


def test_a_leaked_purge_setting_is_inert_for_the_app_role(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE public.ledger (id int primary key)"))
        connection.execute(text("INSERT INTO public.ledger VALUES (1)"))
        helpers.make_append_only(ConnectionOp(connection), "ledger")
    engine.dispose()
    with connect(migrated_db.app, autocommit=False) as connection:
        connection.execute("SELECT set_config('agent_director.purge', 'on', true)")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("DELETE FROM public.ledger")


def test_purge_functions_have_the_audit_id_signatures(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        op = ConnectionOp(connection)
        helpers.create_purge_project_function(op, ["projects"], AUDIT_PATTERN)
        helpers.create_purge_runs_function(op, RUN_REFERENCES, AUDIT_PATTERN)
    engine.dispose()
    signatures = {
        name: scalar(
            migrated_db.owner,
            "SELECT pg_get_function_identity_arguments(oid) FROM pg_proc "
            f"WHERE proname = '{name}'",
        )
        for name in (
            "agent_director_purge_project",
            "agent_director_purge_runs_before",
        )
    }
    assert signatures == {
        "agent_director_purge_project": "p_project_id text, p_reason text, p_audit_id text",
        "agent_director_purge_runs_before": (
            "p_project_id text, p_before timestamp with time zone, "
            "p_reason text, p_audit_id text"
        ),
    }


def test_purge_functions_parse(migrated_db: DbEnv) -> None:
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        helpers.create_purge_runs_function(
            ConnectionOp(connection), RUN_REFERENCES, AUDIT_PATTERN
        )
    engine.dispose()
    assert scalar(
        migrated_db.owner,
        "SELECT prosecdef AND proconfig::text LIKE '%search_path=pg_catalog, public, pg_temp%' "
        "FROM pg_proc WHERE proname = 'agent_director_purge_runs_before'",
    )


# --- Catalog drift beyond `alembic check` --------------------------------


@dataclass
class CatalogReading:
    checks: dict[str, str] = field(default_factory=dict)
    predicates: dict[str, str | None] = field(default_factory=dict)
    generated: dict[str, tuple[str, str]] = field(default_factory=dict)
    collations: dict[str, str] = field(default_factory=dict)


_INDEX_PREDICATE = re.compile(r" WHERE (.*)$")


def read_catalog(env: Mapping[str, str], tables: set[str]) -> CatalogReading:
    """Read CHECK bodies, index predicates and generated columns back from PostgreSQL."""
    reading = CatalogReading()
    if not tables:
        return reading
    names = sorted(tables)
    with connect(env) as connection:
        for table, name, definition in connection.execute(
            "SELECT c.relname, k.conname, pg_get_constraintdef(k.oid) "
            "FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid "
            "WHERE k.contype = 'c' AND c.relnamespace = 'public'::regnamespace "
            "AND c.relname = ANY(%s)",
            (names,),
        ):
            reading.checks[f"{table}.{name}"] = definition
        for table, name, definition, has_predicate in connection.execute(
            "SELECT t.relname, i.relname, pg_get_indexdef(x.indexrelid), x.indpred IS NOT NULL "
            "FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid "
            "JOIN pg_class t ON t.oid = x.indrelid "
            "WHERE t.relnamespace = 'public'::regnamespace AND t.relname = ANY(%s) "
            "AND NOT x.indisprimary",
            (names,),
        ):
            match = _INDEX_PREDICATE.search(definition)
            predicate = match.group(1) if match else None
            assert (predicate is not None) == has_predicate
            reading.predicates[f"{table}.{name}"] = predicate
        for table, column, kind, expression in connection.execute(
            "SELECT c.relname, a.attname, a.attgenerated, "
            "pg_get_expr(d.adbin, d.adrelid) "
            "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
            "LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum "
            "WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY(%s) "
            "AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated <> ''",
            (names,),
        ):
            reading.generated[f"{table}.{column}"] = (kind, expression)
        for table, column, collation in connection.execute(
            "SELECT c.relname, a.attname, co.collname "
            "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
            "JOIN pg_collation co ON co.oid = a.attcollation "
            "WHERE c.relnamespace = 'public'::regnamespace AND c.relname = ANY(%s) "
            "AND a.attnum > 0 AND NOT a.attisdropped AND a.attcollation <> 0 "
            "AND co.collname <> 'default'",
            (names,),
        ):
            reading.collations[f"{table}.{column}"] = collation
    return reading


def _diff(
    label: str, migrated: Mapping[str, object], modelled: Mapping[str, object]
) -> list[str]:
    problems: list[str] = []
    for key in sorted(set(migrated) | set(modelled)):
        if key not in modelled:
            problems.append(f"{label} {key} exists only in the migrated database")
        elif key not in migrated:
            problems.append(f"{label} {key} exists only in the models")
        elif migrated[key] != modelled[key]:
            problems.append(
                f"{label} {key} differs: migrated {migrated[key]!r} vs models {modelled[key]!r}"
            )
    return problems


def compare_catalog(
    migrated: Mapping[str, str],
    scratch: Mapping[str, str],
    metadata: MetaData,
    check_functions: Mapping[str, str],
) -> tuple[list[str], int]:
    """Build ``metadata`` in the scratch database and diff its catalog text with ``migrated``.

    ``check_functions`` maps each CHECK function a revision registered to its
    ``CREATE`` statement; they are created in the scratch database first.
    Returns the differences and the number of CHECK constraints compared, so a
    caller can refuse to pass when nothing was compared.
    """
    from sqlalchemy import create_engine

    from agent_director_db.engine import database_url

    for sql in check_functions.values():
        with connect(scratch) as connection:
            run_sql(connection, sql)
    engine = create_engine(database_url(scratch))
    try:
        metadata.create_all(engine)
    finally:
        engine.dispose()

    tables = set(metadata.tables)
    migrated_reading = read_catalog(migrated, tables)
    model_reading = read_catalog(scratch, tables)
    problems = [
        *_diff("check", migrated_reading.checks, model_reading.checks),
        *_diff(
            "index predicate", migrated_reading.predicates, model_reading.predicates
        ),
        *_diff("generated column", migrated_reading.generated, model_reading.generated),
        *_diff("collation", migrated_reading.collations, model_reading.collations),
    ]
    for table in metadata.tables.values():
        for index in table.indexes:
            if index.dialect_options["postgresql"]["where"] is not None:
                key = f"{table.name}.{index.name}"
                assert model_reading.predicates[key] is not None, key
    return problems, len(model_reading.checks)


def _widgets(
    *, check: str = "qty > 0", where: str | None = "qty > 5", persisted: bool = True
) -> MetaData:
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    Table(
        "widgets",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("qty", Integer, nullable=False),
        Column("label", Text),
        Column("double_qty", Integer, Computed("qty * 2", persisted=persisted)),
        CheckConstraint(check, name="qty_positive"),
        Index(
            "ix_widgets_label", "label", postgresql_where=text(where) if where else None
        ),
    )
    return metadata


@pytest.fixture
def widgets_db(fresh_db: DbEnv) -> DbEnv:
    engine = create_sync(fresh_db.owner)
    try:
        _widgets().create_all(engine)
    finally:
        engine.dispose()
    return fresh_db


def test_catalog_comparison_passes_matching_models_and_counts_what_it_compared(
    widgets_db: DbEnv, scratch_db: DbEnv
) -> None:
    problems, compared = compare_catalog(
        widgets_db.owner, scratch_db.owner, _widgets(), {}
    )
    assert problems == []
    assert compared >= 1


@pytest.mark.parametrize(
    ("label", "broken", "expected"),
    [
        (
            "check body",
            {"check": "qty > 1"},
            "check widgets.ck_widgets_qty_positive differs",
        ),
        (
            "partial index without predicate",
            {"where": None},
            "index predicate widgets.ix_widgets_label differs",
        ),
        (
            "computed without persisted",
            {"persisted": False},
            "generated column widgets.double_qty differs",
        ),
    ],
)
def test_catalog_comparison_flags_each_kind_of_drift(
    widgets_db: DbEnv,
    scratch_db: DbEnv,
    label: str,
    broken: dict[str, Any],
    expected: str,
) -> None:
    problems, _ = compare_catalog(
        widgets_db.owner, scratch_db.owner, _widgets(**broken), {}
    )
    assert any(problem.startswith(expected) for problem in problems), (label, problems)


def test_catalog_matches_models(
    migrated_db: DbEnv, scratch_db: DbEnv, frozen_registries: Any
) -> None:
    """The migrated head and a database built straight from the models agree.

    Both sides are read back from PostgreSQL, which rewrites expressions, so no
    Python-side expression text is ever compared. With no model tables yet the
    comparison is empty; once models exist it must compare at least one CHECK.
    """
    problems, compared = compare_catalog(
        migrated_db.owner,
        scratch_db.owner,
        Base.metadata,
        frozen_registries.check_functions,
    )
    assert problems == []
    if Base.metadata.tables:
        assert compared >= 1, "no CHECK constraint was compared"


def test_registered_triggers_and_views_exist_at_head(
    migrated_db: DbEnv, frozen_registries: Any
) -> None:
    for table, trigger in sorted(frozen_registries.triggers):
        assert scalar(
            migrated_db.owner,
            f"SELECT EXISTS (SELECT 1 FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid "
            f"WHERE c.relname = '{table}' AND t.tgname = '{trigger}')",
        ), (table, trigger)
    for view in sorted(frozen_registries.views):
        assert scalar(
            migrated_db.owner,
            f"SELECT EXISTS (SELECT 1 FROM pg_class WHERE relname = '{view}' AND relkind = 'v')",
        ), view


def test_nothing_is_created_outside_public(migrated_db: DbEnv) -> None:
    assert outside_public(migrated_db.owner) == []


def test_the_outside_public_guard_sees_schemas_types_and_sequences(
    migrated_db: DbEnv,
) -> None:
    with connect(migrated_db.owner) as connection:
        run_sql(connection, "CREATE SCHEMA stray")
        run_sql(connection, "CREATE TYPE stray.shape AS ENUM ('a')")
        run_sql(connection, "CREATE SEQUENCE stray.counter")
    assert outside_public(migrated_db.owner) == [
        ("relation", "stray.counter"),
        ("schema", "stray"),
        ("type", "stray._shape"),
        ("type", "stray.shape"),
    ]

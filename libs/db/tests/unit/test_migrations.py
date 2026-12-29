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
from _error_support import error_of_sql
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
    UniqueConstraint,
    text,
)

import agent_director_db.models  # noqa: F401
from agent_director_db import migrate
from agent_director_db.base import NAMING_CONVENTION, Base
from agent_director_db.engine import create_sync, require_head
from agent_director_db.ids import make_id
from agent_director_db.migrations import helpers
from contracts import uids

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


def test_head_grants_runtime_and_probe_roles_and_locks_down_public(
    migrated_db: DbEnv,
) -> None:
    head = packaged_head()
    for runtime in (migrated_db.app, migrated_db.worker):
        runtime_engine = create_sync(runtime)
        try:
            assert require_head(runtime_engine, head) is True
            with (
                runtime_engine.connect() as connection,
                pytest.raises(Exception, match="permission denied for schema public"),
            ):
                connection.execute(text("CREATE TABLE x ()"))
        finally:
            runtime_engine.dispose()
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
        error = error_of_sql(migrated_db.app, statement)
        assert isinstance(error, psycopg.errors.InsufficientPrivilege), statement

    update = error_of_sql(migrated_db.owner, "UPDATE public.ledger SET note = 'x'")
    assert update.sqlstate == "P0001"
    assert "append-only" in str(update)
    truncate = error_of_sql(migrated_db.owner, "TRUNCATE public.ledger")
    assert truncate.sqlstate == "P0001"
    delete = error_of_sql(migrated_db.owner, "DELETE FROM public.ledger")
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

    changed_body = error_of_sql(
        migrated_db.app, "UPDATE public.docs SET body = 'z' WHERE id = 2"
    )
    assert isinstance(changed_body, psycopg.errors.InsufficientPrivilege)
    reopened = error_of_sql(
        migrated_db.app, "UPDATE public.docs SET state = 'open' WHERE id = 2"
    )
    assert reopened.sqlstate == "P0001"
    deleted = error_of_sql(migrated_db.app, "DELETE FROM public.docs WHERE id = 1")
    assert isinstance(deleted, psycopg.errors.InsufficientPrivilege)
    owner_body = error_of_sql(
        migrated_db.owner, "UPDATE public.docs SET body = 'z' WHERE id = 1"
    )
    assert owner_body.sqlstate == "P0001"
    owner_delete = error_of_sql(
        migrated_db.owner, "DELETE FROM public.docs WHERE id = 1"
    )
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
    error = error_of_sql(migrated_db.app, "UPDATE public.stamped SET owner_ref = 'x'")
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
        connection.execute(
            text("DROP TRIGGER versioned_immutable_columns ON public.versioned")
        )
        helpers.make_immutable_columns(op, "versioned", ["a", "b"])
        connection.execute(text("INSERT INTO public.versioned VALUES (1, 1)"))
    engine.dispose()

    error = error_of_sql(migrated_db.owner, "UPDATE public.versioned SET b = 2")
    assert error.sqlstate == "P0001"
    assert (
        scalar(
            migrated_db.owner,
            "SELECT count(*) FROM pg_proc "
            "WHERE proname = 'agent_director_versioned_immutable'",
        )
        == 1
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
    # A narrowed role is granted nothing on a view or on a table made later.
    for privilege in ("SELECT", "INSERT", "UPDATE"):
        assert not scalar(
            migrated_db.owner,
            f"SELECT has_table_privilege('platform_worker', 'public.base_v', '{privilege}')",
        )
        assert not scalar(
            migrated_db.owner,
            f"SELECT has_table_privilege('platform_worker', 'public.base_t', '{privilege}')",
        )


def test_check_function_is_executable_by_every_runtime_role_and_not_the_probe(
    migrated_db: DbEnv,
) -> None:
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
    error = error_of_sql(migrated_db.app, "INSERT INTO public.evens VALUES (3)")
    assert isinstance(error, psycopg.errors.CheckViolation)
    for role, executes in (
        ("platform_app", True),
        ("platform_worker", True),
        ("platform_probe", False),
    ):
        assert (
            scalar(
                migrated_db.owner,
                f"SELECT has_function_privilege('{role}', "
                "'public.agent_director_even_ok(integer)', 'EXECUTE')",
            )
            is executes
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
        lambda: helpers.create_parent_first_trigger(op, bad, "parent_id"),
        lambda: helpers.create_parent_first_trigger(op, "things", bad),
        lambda: helpers.create_run_task_trigger(op, bad),
        lambda: helpers.create_revocation_trigger(op, bad),
        lambda: helpers.create_no_extension_trigger(op, bad, "starts_at", "ends_at"),
        lambda: helpers.create_no_extension_trigger(op, "things", bad, "ends_at"),
        lambda: helpers.create_no_extension_trigger(op, "things", "starts_at", bad),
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


def _narrowed_role(
    monkeypatch: pytest.MonkeyPatch,
    tables: helpers.TableListing,
    *,
    revision: str = helpers.BASELINE_REVISION,
) -> None:
    """Replace the runtime roles with the app role and one narrowed role."""
    _narrowed_role_revisions(monkeypatch, {revision: tables}, revision=revision)


def _narrowed_role_revisions(
    monkeypatch: pytest.MonkeyPatch,
    tables: helpers.RevisionTableListing,
    *,
    revision: str = helpers.BASELINE_REVISION,
) -> None:
    """Replace the runtime roles with the app role and one per-revision narrowed role."""
    role = helpers.RuntimeRole(
        "narrow_role",
        "PLATFORM_NARROW_ROLE",
        "platform_narrow",
        revision=revision,
        tables=tables,
    )
    monkeypatch.setattr(helpers, "RUNTIME_ROLES", (helpers.RUNTIME_ROLES[0], role))
    monkeypatch.delenv("PLATFORM_APP_ROLE", raising=False)
    monkeypatch.delenv("PLATFORM_NARROW_ROLE", raising=False)
    monkeypatch.delenv("PLATFORM_PROBE_ROLE", raising=False)


def test_grant_narrowed_roles_grants_each_listed_table_to_its_role_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _narrowed_role(
        monkeypatch,
        {
            "runs": ("SELECT", "INSERT", "UPDATE"),
            "run_events": ("SELECT", "INSERT"),
            "workflows": ("SELECT",),
        },
    )
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    *grants, execute = op.statements
    assert grants == [
        "GRANT SELECT, INSERT, UPDATE ON public.runs TO platform_narrow",
        "GRANT SELECT, INSERT ON public.run_events TO platform_narrow",
        "GRANT SELECT ON public.workflows TO platform_narrow",
    ]
    # One statement, with no bind, grants EXECUTE on the CHECK functions.
    assert execute.lstrip().startswith("DO $narrowed_execute$")
    assert "ARRAY['platform_narrow']::text[]" in execute
    assert "GRANT EXECUTE ON FUNCTION %s TO %I" in execute
    later = RecordingOp()
    helpers.grant_narrowed_roles(later, "9002_other")
    assert later.statements == []


def test_a_narrowed_role_is_granted_by_the_revision_that_introduces_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _narrowed_role(monkeypatch, {"runs": ("SELECT",)}, revision="9002_other")
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    assert op.statements == []
    helpers.grant_narrowed_roles(op, "9002_other")
    grant, execute = op.statements
    assert grant == "GRANT SELECT ON public.runs TO platform_narrow"
    assert "DO $narrowed_execute$" in execute


def test_the_worker_role_is_granted_its_listing_and_nothing_else(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for variable in ("PLATFORM_APP_ROLE", "PLATFORM_WORKER_ROLE"):
        monkeypatch.delenv(variable, raising=False)
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    *grants, execute = op.statements
    assert len(grants) == len(helpers.WORKER_TABLES[helpers.BASELINE_REVISION])
    assert all(s.endswith(" TO platform_worker") for s in grants)
    # The columns are listed in test_db_privileges.py; here only the shape of the
    # statements: one per table, the whole-table privilege first.
    by_table = {s.split(" ON public.")[1].split(" TO ")[0]: s for s in grants}
    assert by_table["run_events"].startswith("GRANT SELECT, INSERT (id, ")
    assert by_table["runs"].startswith("GRANT SELECT, INSERT (id, ")
    assert ", UPDATE (" in by_table["runs"]
    assert by_table["project_integration_bindings"].startswith("GRANT SELECT (id, ")
    assert "credential_id" not in by_table["project_integration_bindings"]
    assert "GRANT SELECT ON public.workflow_nodes TO platform_worker" in grants
    assert "ARRAY['platform_worker']::text[]" in execute
    assert not any("platform_app" in s for s in op.statements)


@pytest.mark.parametrize(
    ("listing", "message"),
    [
        ({"runs": ()}, "no privilege"),
        ({"runs": ("TRUNCATE",)}, "not a privilege"),
        ({"runs": ("REFERENCES",)}, "not a privilege"),
        ({"runs": ("select",)}, "not a privilege"),
        ({"runs": ("SELECT; DROP TABLE runs",)}, "not a privilege"),
        ({"audit_events": ("UPDATE",)}, "taken away"),
        ({"audit_events": ("SELECT", "DELETE")}, "taken away"),
        ({"decisions": ("UPDATE",)}, "taken away"),
        ({"run_events": ("SELECT", "INSERT", "UPDATE")}, "taken away"),
        ({"stratum_calibration_state": ("DELETE",)}, "taken away"),
        ({"bad table": ("SELECT",)}, "unsafe"),
    ],
)
def test_a_bad_listing_is_refused_before_any_sql(
    monkeypatch: pytest.MonkeyPatch,
    listing: Mapping[str, tuple[str, ...]],
    message: str,
) -> None:
    # A valid entry first: it must not be granted when a later one is refused.
    _narrowed_role(monkeypatch, {"workflows": ("SELECT",), **listing})
    op = RecordingOp()
    with pytest.raises(ValueError, match=message):
        helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    assert op.statements == []


def test_a_listing_names_columns_for_a_privilege(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _narrowed_role(
        monkeypatch,
        {
            "runs": (
                "SELECT",
                helpers.ColumnPrivilege("INSERT", ("id", "status")),
                helpers.ColumnPrivilege("UPDATE", ("status",)),
            ),
            "run_events": (helpers.ColumnPrivilege("SELECT", ("id", "payload")),),
            "workflows": ("SELECT",),
        },
    )
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    *grants, _execute = op.statements
    assert grants == [
        (
            "GRANT SELECT, INSERT (id, status), UPDATE (status)"
            " ON public.runs TO platform_narrow"
        ),
        "GRANT SELECT (id, payload) ON public.run_events TO platform_narrow",
        "GRANT SELECT ON public.workflows TO platform_narrow",
    ]


@pytest.mark.parametrize(
    ("listing", "message"),
    [
        ({"runs": (helpers.ColumnPrivilege("SELECT", ()),)}, "no column"),
        ({"runs": (helpers.ColumnPrivilege("SELECT", ("id", "id")),)}, "twice"),
        ({"runs": (helpers.ColumnPrivilege("DELETE", ("id",)),)}, "limited to columns"),
        ({"runs": (helpers.ColumnPrivilege("TRUNCATE", ("id",)),)}, "not a privilege"),
        ({"runs": (helpers.ColumnPrivilege("select", ("id",)),)}, "not a privilege"),
        ({"runs": (helpers.ColumnPrivilege("SELECT", ("a column",)),)}, "unsafe"),
        ({"runs": (helpers.ColumnPrivilege("SELECT", ("id; DROP",)),)}, "unsafe"),
        ({"runs": ("SELECT", "SELECT")}, "more than once"),
        (
            {"runs": ("SELECT", helpers.ColumnPrivilege("SELECT", ("id",)))},
            "more than once",
        ),
        (
            {"runs": (helpers.ColumnPrivilege("SELECT", ("id",)), "SELECT")},
            "more than once",
        ),
        (
            {
                "runs": (
                    helpers.ColumnPrivilege("UPDATE", ("status",)),
                    helpers.ColumnPrivilege("UPDATE", ("ended_at",)),
                )
            },
            "more than once",
        ),
        (
            {"run_events": (helpers.ColumnPrivilege("UPDATE", ("event_type",)),)},
            "taken away",
        ),
        (
            {"audit_events": (helpers.ColumnPrivilege("UPDATE", ("event_type",)),)},
            "taken away",
        ),
        ({"runs": ()}, "no privilege"),
    ],
)
def test_a_bad_column_listing_is_refused_before_any_sql(
    monkeypatch: pytest.MonkeyPatch,
    listing: helpers.TableListing,
    message: str,
) -> None:
    _narrowed_role(monkeypatch, {"workflows": ("SELECT",), **listing})
    op = RecordingOp()
    with pytest.raises(ValueError, match=message):
        helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    assert op.statements == []


def test_a_listing_may_grant_what_the_protection_leaves(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _narrowed_role(
        monkeypatch,
        {
            "audit_events": ("SELECT", "INSERT"),
            "stratum_calibration_state": ("SELECT", "INSERT", "UPDATE"),
        },
    )
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    *grants, _execute = op.statements
    assert len(grants) == 2


def test_a_later_revision_grants_only_its_own_narrowed_privileges_and_merges(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    later = "9002_add_note"
    _narrowed_role_revisions(
        monkeypatch,
        {
            helpers.BASELINE_REVISION: {
                "runs": (
                    "SELECT",
                    helpers.ColumnPrivilege("INSERT", ("id", "status")),
                    helpers.ColumnPrivilege("UPDATE", ("status",)),
                ),
                "workflows": ("SELECT",),
            },
            later: {
                "runs": (
                    helpers.ColumnPrivilege("INSERT", ("note",)),
                    helpers.ColumnPrivilege("UPDATE", ("note",)),
                ),
                "tasks": ("SELECT",),
            },
        },
    )
    baseline_op = RecordingOp()
    helpers.grant_narrowed_roles(baseline_op, helpers.BASELINE_REVISION)
    *baseline_grants, execute = baseline_op.statements
    assert baseline_grants == [
        "GRANT SELECT, INSERT (id, status), UPDATE (status) ON public.runs TO platform_narrow",
        "GRANT SELECT ON public.workflows TO platform_narrow",
    ]
    assert "DO $narrowed_execute$" in execute

    later_op = RecordingOp()
    helpers.grant_narrowed_roles(later_op, later)
    assert later_op.statements == [
        "GRANT INSERT (note), UPDATE (note) ON public.runs TO platform_narrow",
        "GRANT SELECT ON public.tasks TO platform_narrow",
    ]

    baseline_only = helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION])
    assert baseline_only == {
        "platform_narrow": {
            "runs": (
                "SELECT",
                helpers.ColumnPrivilege("INSERT", ("id", "status")),
                helpers.ColumnPrivilege("UPDATE", ("status",)),
            ),
            "workflows": ("SELECT",),
        }
    }
    expected_merged = {
        "platform_narrow": {
            "runs": (
                "SELECT",
                helpers.ColumnPrivilege("INSERT", ("id", "status", "note")),
                helpers.ColumnPrivilege("UPDATE", ("status", "note")),
            ),
            "workflows": ("SELECT",),
            "tasks": ("SELECT",),
        }
    }
    assert (
        helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION, later])
        == expected_merged
    )
    assert helpers.narrowed_runtime_roles() == expected_merged


@pytest.mark.parametrize(
    ("first", "second", "message"),
    [
        ({"runs": ("SELECT",)}, {"runs": ("SELECT",)}, "more than once"),
        (
            {"runs": ("SELECT",)},
            {"runs": (helpers.ColumnPrivilege("SELECT", ("id",)),)},
            "more than once",
        ),
        (
            {"runs": (helpers.ColumnPrivilege("SELECT", ("id",)),)},
            {"runs": ("SELECT",)},
            "more than once",
        ),
        (
            {"runs": (helpers.ColumnPrivilege("INSERT", ("id", "status")),)},
            {"runs": (helpers.ColumnPrivilege("INSERT", ("status",)),)},
            "twice",
        ),
    ],
)
def test_cross_revision_conflicts_in_narrowed_tables_are_refused(
    monkeypatch: pytest.MonkeyPatch,
    first: helpers.TableListing,
    second: helpers.TableListing,
    message: str,
) -> None:
    later = "9002_conflict"
    _narrowed_role_revisions(
        monkeypatch, {helpers.BASELINE_REVISION: first, later: second}
    )
    for target in (helpers.BASELINE_REVISION, later):
        op = RecordingOp()
        with pytest.raises(ValueError, match=message):
            helpers.grant_narrowed_roles(op, target)
        assert op.statements == []
    with pytest.raises(ValueError, match=message):
        helpers.narrowed_runtime_roles()


@pytest.mark.parametrize(
    ("tables", "message"),
    [
        ({helpers.BASELINE_REVISION: {}}, "no table is listed"),
        ({helpers.BASELINE_REVISION: {"runs": ()}}, "no privilege is listed"),
        (
            {helpers.BASELINE_REVISION: {"runs": ("SELECT", "SELECT")}},
            "more than once",
        ),
        (
            {
                helpers.BASELINE_REVISION: {
                    "runs": (helpers.ColumnPrivilege("INSERT", ()),)
                }
            },
            "no column is listed",
        ),
        (
            {
                helpers.BASELINE_REVISION: {
                    "runs": (helpers.ColumnPrivilege("INSERT", ("id", "id")),)
                }
            },
            "twice",
        ),
        (
            {helpers.BASELINE_REVISION: {"BAD TABLE": ("SELECT",)}},
            "unsafe table name",
        ),
        (
            {helpers.BASELINE_REVISION: {"runs": ("TRUNCATE",)}},
            "not a privilege",
        ),
        (
            {
                helpers.BASELINE_REVISION: {
                    "runs": (helpers.ColumnPrivilege("DELETE", ("id",)),)
                }
            },
            "cannot be limited to columns",
        ),
    ],
)
def test_merged_tables_validates_directly(
    tables: helpers.RevisionTableListing, message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        helpers.merged_tables(tables)


def test_merged_tables_with_empty_revisions_returns_empty() -> None:
    assert helpers.merged_tables(helpers.WORKER_TABLES, []) == {}


def test_revoke_privilege_removes_and_narrows_rights_across_revisions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rev2 = "9002_narrow"
    rev3 = "9003_drop_update"
    _narrowed_role_revisions(
        monkeypatch,
        {
            helpers.BASELINE_REVISION: {
                "workflows": ("SELECT",),
                "runs": (
                    "SELECT",
                    helpers.ColumnPrivilege("UPDATE", ("status", "ended_at")),
                ),
            },
            rev2: {
                "workflows": (
                    helpers.RevokePrivilege("SELECT"),
                    helpers.ColumnPrivilege("SELECT", ("id", "name")),
                ),
                "runs": (helpers.RevokePrivilege("UPDATE", ("ended_at",)),),
            },
            rev3: {
                "runs": (helpers.RevokePrivilege("UPDATE"),),
            },
        },
    )
    op2 = RecordingOp()
    helpers.grant_narrowed_roles(op2, rev2)
    assert op2.statements == [
        "REVOKE SELECT ON public.workflows FROM platform_narrow",
        "GRANT SELECT (id, name) ON public.workflows TO platform_narrow",
        "REVOKE UPDATE (ended_at) ON public.runs FROM platform_narrow",
    ]
    assert helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION, rev2]) == {
        "platform_narrow": {
            "workflows": (helpers.ColumnPrivilege("SELECT", ("id", "name")),),
            "runs": ("SELECT", helpers.ColumnPrivilege("UPDATE", ("status",))),
        }
    }
    op3 = RecordingOp()
    helpers.grant_narrowed_roles(op3, rev3)
    assert op3.statements == ["REVOKE UPDATE ON public.runs FROM platform_narrow"]
    assert helpers.narrowed_runtime_roles() == {
        "platform_narrow": {
            "workflows": (helpers.ColumnPrivilege("SELECT", ("id", "name")),),
            "runs": ("SELECT",),
        }
    }


@pytest.mark.parametrize(
    ("tables", "message"),
    [
        (
            {
                helpers.BASELINE_REVISION: {"runs": ("SELECT",)},
                "9002_bad": {"runs": (helpers.RevokePrivilege("UPDATE"),)},
            },
            "not granted by an earlier revision",
        ),
        (
            {
                helpers.BASELINE_REVISION: {"runs": ("SELECT",)},
                "9002_bad": {"runs": (helpers.RevokePrivilege("SELECT", ("id",)),)},
            },
            "whole-table SELECT",
        ),
        (
            {
                helpers.BASELINE_REVISION: {
                    "runs": (helpers.ColumnPrivilege("UPDATE", ("status",)),)
                },
                "9002_bad": {
                    "runs": (helpers.RevokePrivilege("UPDATE", ("ended_at",)),)
                },
            },
            "not granted by an earlier revision",
        ),
        (
            {
                helpers.BASELINE_REVISION: {"runs": ("SELECT",)},
                "9002_bad": {
                    "runs": (
                        helpers.RevokePrivilege("SELECT"),
                        helpers.RevokePrivilege("SELECT"),
                    )
                },
            },
            "revoked more than once",
        ),
        (
            {
                helpers.BASELINE_REVISION: {"runs": ("DELETE",)},
                "9002_bad": {"runs": (helpers.RevokePrivilege("DELETE", ("id",)),)},
            },
            "cannot be limited to columns",
        ),
    ],
)
def test_invalid_revokes_are_refused(
    monkeypatch: pytest.MonkeyPatch,
    tables: helpers.RevisionTableListing,
    message: str,
) -> None:
    _narrowed_role_revisions(monkeypatch, tables)
    op = RecordingOp()
    with pytest.raises(ValueError, match=message):
        helpers.grant_narrowed_roles(op, "9002_bad")
    assert op.statements == []


def test_cross_revision_protection_requires_revoke(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rev2 = "9002_protect_runs"
    monkeypatch.setattr(
        helpers,
        "APPEND_ONLY_TABLES",
        {**helpers.APPEND_ONLY_TABLES, "runs": rev2},
    )
    _narrowed_role_revisions(
        monkeypatch,
        {helpers.BASELINE_REVISION: {"runs": ("SELECT", "UPDATE")}},
    )
    op = RecordingOp()
    with pytest.raises(ValueError, match="taken away from every runtime role"):
        helpers.grant_narrowed_roles(op, helpers.BASELINE_REVISION)
    assert op.statements == []
    with pytest.raises(ValueError, match="taken away from every runtime role"):
        helpers.narrowed_runtime_roles()
    assert helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION]) == {
        "platform_narrow": {"runs": ("SELECT", "UPDATE")}
    }

    # Revoking UPDATE in rev2 makes the listing valid.
    _narrowed_role_revisions(
        monkeypatch,
        {
            helpers.BASELINE_REVISION: {"runs": ("SELECT", "UPDATE")},
            rev2: {"runs": (helpers.RevokePrivilege("UPDATE"),)},
        },
    )
    op2 = RecordingOp()
    helpers.grant_narrowed_roles(op2, rev2)
    assert op2.statements == ["REVOKE UPDATE ON public.runs FROM platform_narrow"]


def test_later_narrowed_role_across_revisions_and_order_guard(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rev1 = "9002_intro"
    rev2 = "9003_expand"
    _narrowed_role_revisions(
        monkeypatch,
        {rev1: {"runs": ("SELECT",)}, rev2: {"tasks": ("SELECT",)}},
        revision=rev1,
    )
    assert helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION]) == {}
    assert helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION, rev1]) == {
        "platform_narrow": {"runs": ("SELECT",)}
    }
    assert helpers.narrowed_runtime_roles([helpers.BASELINE_REVISION, rev1, rev2]) == {
        "platform_narrow": {"runs": ("SELECT",), "tasks": ("SELECT",)}
    }

    # A narrowed role introduced with no tables yet still gets CHECK execute SQL.
    _narrowed_role_revisions(monkeypatch, {}, revision=rev1)
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, rev1)
    assert len(op.statements) == 1
    assert "DO $narrowed_execute$" in op.statements[0]

    # A listing before the role's introducing revision is refused.
    _narrowed_role_revisions(
        monkeypatch,
        {
            helpers.BASELINE_REVISION: {"runs": ("SELECT",)},
            rev1: {"tasks": ("SELECT",)},
        },
        revision=rev1,
    )
    bad_op = RecordingOp()
    with pytest.raises(ValueError, match="before its introducing revision"):
        helpers.grant_narrowed_roles(bad_op, helpers.BASELINE_REVISION)
    assert bad_op.statements == []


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


_EXTRA_ROLE = helpers.RuntimeRole(
    "extra_role",
    "PLATFORM_EXTRA_ROLE",
    "platform_extra",
    revision=helpers.BASELINE_REVISION,
)


def _with_extra_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(helpers, "RUNTIME_ROLES", (*helpers.RUNTIME_ROLES, _EXTRA_ROLE))


def _default_role_names(monkeypatch: pytest.MonkeyPatch) -> None:
    for variable in (
        "PLATFORM_APP_ROLE",
        "PLATFORM_WORKER_ROLE",
        "PLATFORM_EXTRA_ROLE",
        "PLATFORM_PROBE_ROLE",
    ):
        monkeypatch.delenv(variable, raising=False)


def test_runtime_roles_default_to_the_app_and_worker_roles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _default_role_names(monkeypatch)
    assert [role.x_key for role in helpers.RUNTIME_ROLES] == ["app_role", "worker_role"]
    assert helpers.runtime_roles() == ("platform_app", "platform_worker")
    assert helpers.app_role() == helpers.runtime_roles()[0]
    assert helpers.wide_runtime_roles() == ("platform_app",)
    assert helpers.narrowed_runtime_roles() == {
        "platform_worker": helpers.WORKER_TABLES[helpers.BASELINE_REVISION]
    }
    assert [role.revision for role in helpers.RUNTIME_ROLES] == [
        helpers.BASELINE_REVISION
    ] * 2


def test_the_worker_role_lists_what_it_reads_and_what_it_writes() -> None:
    tables = helpers.narrowed_runtime_roles()["platform_worker"]
    import_columns = {"origin", "import_batch_id", "imported_at"}

    def columns(table: str) -> dict[str, tuple[str, ...]]:
        return {
            entry.privilege: entry.columns
            for entry in tables[table]
            if isinstance(entry, helpers.ColumnPrivilege)
        }

    assert tables["runs"][0] == tables["run_events"][0] == "SELECT"
    assert list(columns("runs")) == ["INSERT", "UPDATE"]
    assert list(columns("run_events")) == ["INSERT"]
    assert set(columns("runs")["INSERT"]).isdisjoint(import_columns)
    assert set(columns("run_events")["INSERT"]).isdisjoint(import_columns)
    updated = set(columns("runs")["UPDATE"])
    assert updated < set(columns("runs")["INSERT"])
    assert updated.isdisjoint({"id", "owner_id", "project_id", "task_id", "created_at"})
    assert list(columns("project_integration_bindings")) == ["SELECT"]
    bindings = columns("project_integration_bindings")["SELECT"]
    assert {"account_id", "credential_id"}.isdisjoint(bindings)
    assert "credential_set" in bindings
    assert import_columns <= set(bindings)
    reads = {table for table, privileges in tables.items() if privileges == ("SELECT",)}
    assert reads == set(tables) - {"runs", "run_events", "project_integration_bindings"}
    assert {
        "workflows",
        "workflow_nodes",
        "tasks",
        "project_workflow_bindings",
    } <= reads
    # Nothing on the tables that hold identities, accounts, areas, credentials,
    # deployments and records.
    assert not {
        "users",
        "user_identities",
        "data_areas",
        "outside_accounts",
        "project_areas",
        "credentials",
        "model_deployments",
        "audit_events",
        "decisions",
    } & set(tables)


def test_runtime_roles_resolve_from_x_arguments_then_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_extra_role(monkeypatch)
    _default_role_names(monkeypatch)
    assert helpers.runtime_roles() == (
        "platform_app",
        "platform_worker",
        "platform_extra",
    )
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "env_extra")
    monkeypatch.setenv("PLATFORM_WORKER_ROLE", "env_worker")
    assert helpers.runtime_roles() == ("platform_app", "env_worker", "env_extra")
    assert helpers.wide_runtime_roles() == ("platform_app", "env_extra")
    assert list(helpers.narrowed_runtime_roles()) == ["env_worker"]
    with _x_arguments("extra_role=x_extra", "app_role=x_app", "worker_role=x_worker"):
        assert helpers.runtime_roles() == ("x_app", "x_worker", "x_extra")
        assert helpers.wide_runtime_roles() == ("x_app", "x_extra")
        assert list(helpers.narrowed_runtime_roles()) == ["x_worker"]
        assert helpers.app_role() == "x_app"


def test_runtime_roles_refuse_duplicates_and_the_probe_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _with_extra_role(monkeypatch)
    _default_role_names(monkeypatch)
    # The wide and narrowed lists are built on ``runtime_roles`` and refuse alike.
    for names in (
        helpers.runtime_roles,
        helpers.wide_runtime_roles,
        helpers.narrowed_runtime_roles,
    ):
        monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "platform_app")
        with pytest.raises(ValueError, match="same name"):
            names()
        monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "platform_worker")
        with pytest.raises(ValueError, match="same name"):
            names()
        monkeypatch.setenv("PLATFORM_EXTRA_ROLE", helpers.probe_role())
        with pytest.raises(ValueError, match="probe role"):
            names()
        monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "bad'role")
        with pytest.raises(ValueError, match="unsafe"):
            names()
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", "platform_extra")
    monkeypatch.setenv("PLATFORM_WORKER_ROLE", helpers.probe_role())
    with pytest.raises(ValueError, match="probe role"):
        helpers.narrowed_runtime_roles()


def test_the_wide_and_narrowed_lists_follow_the_revision_that_introduced_a_role(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    later = helpers.RuntimeRole(
        "later_role",
        "PLATFORM_LATER_ROLE",
        "platform_later",
        revision="9001_later",
        tables={"9001_later": {"runs": ("SELECT",)}},
    )
    monkeypatch.setattr(helpers, "RUNTIME_ROLES", (*helpers.RUNTIME_ROLES, later))
    _default_role_names(monkeypatch)
    monkeypatch.delenv("PLATFORM_LATER_ROLE", raising=False)
    baseline, next_one = [helpers.BASELINE_REVISION], ["9001_later"]
    assert helpers.runtime_roles(baseline) == ("platform_app", "platform_worker")
    assert helpers.runtime_roles(next_one) == ("platform_later",)
    assert helpers.wide_runtime_roles(baseline) == ("platform_app",)
    assert helpers.wide_runtime_roles(next_one) == ()
    assert list(helpers.narrowed_runtime_roles(baseline)) == ["platform_worker"]
    assert helpers.narrowed_runtime_roles(next_one) == {
        "platform_later": {"runs": ("SELECT",)}
    }
    assert list(helpers.narrowed_runtime_roles()) == [
        "platform_worker",
        "platform_later",
    ]
    assert helpers.runtime_roles([]) == ()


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
            _default_role_names(patch)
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
    # The privileges only a wide role gets (the column ``UPDATE`` of an
    # append-only table and ``SELECT`` on a view) are not granted to the narrowed
    # worker role; every other statement names every role.
    wide_only = ("GRANT UPDATE (", "GRANT SELECT ON public.v ")
    seen_wide_only = 0
    for statement in double:
        text = statement.lstrip()
        if text.startswith(("REVOKE", "GRANT")):
            assert "platform_app" in statement and "platform_extra" in statement
            if text.startswith(wide_only):
                seen_wide_only += 1
                assert "platform_worker" not in statement
            else:
                assert "platform_worker" in statement
    assert seen_wide_only == 2
    for statement in single:
        if statement.lstrip().startswith(wide_only):
            assert "platform_extra" not in statement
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
        op, "project_thing_bindings", rule="integration_binding"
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
    helpers.create_parent_first_trigger(op, "things", "parent_id")
    helpers.create_no_extension_trigger(op, "periods", "starts_at", "ends_at")
    helpers.create_run_task_trigger(op, "moves")
    helpers.create_revocation_trigger(op, "approvals")
    helpers.create_zone_sign_off_trigger(op)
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

    denied = error_of_sql(
        migrated_db.app,
        f"SELECT public.agent_director_purge_project('{archived}', 'cleanup', '{audit_id}')",
    )
    assert isinstance(denied, psycopg.errors.InsufficientPrivilege)
    probe_denied = error_of_sql(
        migrated_db.probe,
        f"SELECT public.agent_director_purge_project('{archived}', 'cleanup', '{audit_id}')",
    )
    assert isinstance(probe_denied, psycopg.errors.InsufficientPrivilege)

    on_active = error_of_sql(
        migrated_db.owner,
        f"SELECT public.agent_director_purge_project('{active}', 'cleanup', '{audit_id}')",
    )
    assert "project must be archived" in str(on_active)
    no_reason = error_of_sql(
        migrated_db.owner,
        f"SELECT public.agent_director_purge_project('{archived}', ' ', '{audit_id}')",
    )
    assert "reason is required" in str(no_reason)

    wrong_prefix = "user-" + audit_id.split("-", 1)[1]
    for bad_audit_id in (wrong_prefix, "audit-short", ""):
        rejected = error_of_sql(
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
    keys: dict[str, str] = field(default_factory=dict)
    predicates: dict[str, str | None] = field(default_factory=dict)
    generated: dict[str, tuple[str, str]] = field(default_factory=dict)
    collations: dict[str, str] = field(default_factory=dict)


_INDEX_PREDICATE = re.compile(r" WHERE (.*)$")


def read_catalog(env: Mapping[str, str], tables: set[str]) -> CatalogReading:
    """Read constraints, index predicates and generated columns back from PostgreSQL."""
    reading = CatalogReading()
    if not tables:
        return reading
    names = sorted(tables)
    with connect(env) as connection:
        for table, name, kind, definition in connection.execute(
            "SELECT c.relname, k.conname, k.contype, pg_get_constraintdef(k.oid) "
            "FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid "
            "WHERE k.contype IN ('c', 'p', 'u', 'f', 'x') "
            "AND c.relnamespace = 'public'::regnamespace AND c.relname = ANY(%s)",
            (names,),
        ):
            kept = reading.checks if kind == "c" else reading.keys
            kept[f"{table}.{name}"] = definition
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
        *_diff("key", migrated_reading.keys, model_reading.keys),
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
    *,
    check: str = "qty > 0",
    where: str | None = "qty > 5",
    persisted: bool = True,
    deferrable: bool = True,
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
        UniqueConstraint("qty", deferrable=deferrable),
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
        (
            "unique constraint not deferrable",
            {"deferrable": False},
            "key widgets.uq_widgets_qty differs",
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

"""The runner refuses a runtime role, the probe role or PUBLIC that differs from the baseline."""

import subprocess
import uuid
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import alembic.command
import pytest
from _migration_support import (
    DbEnv,
    NoopHook,
    PgServer,
    RecordingHook,
    RecordingOp,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from alembic.script import ScriptDirectory
from psycopg import sql
from sqlalchemy import text
from test_db_privileges import (
    EXPECTED_WORKER_COLUMN_PRIVILEGES,
    EXPECTED_WORKER_RELATION_PRIVILEGES,
    role_acl_snapshot,
)

from agent_director_db import cli, migrate, runtime_grants
from agent_director_db.engine import create_sync
from agent_director_db.migrate import UpgradeOutcome
from agent_director_db.migrations import helpers
from agent_director_db.runtime_grants import RuntimeGrantsError

APP = "platform_app"
WORKER = "platform_worker"
PROBE = "platform_probe"
BASELINE = helpers.BASELINE_REVISION
TABLE_KIND = runtime_grants.RELATIONS
DEFAULT_TABLES_KIND = runtime_grants.DEFAULT_TABLES


def _upgrade(env: DbEnv) -> migrate.UpgradeResult:
    return migrate.upgrade(env.owner, lock_timeout_s=30, backup=NoopHook())


def _gaps(env: DbEnv, *, stored: bool = False) -> list[runtime_grants.GrantGap]:
    """The gaps; with ``stored`` the check of the runner, which knows only the
    revisions the database holds, so a role of a later revision is pending."""
    engine = create_sync(env.owner)
    try:
        with engine.connect() as connection:
            revisions = migrate.stored_revisions(connection) if stored else None
            return runtime_grants.find_gaps(connection, revisions)
    finally:
        engine.dispose()


def _owner_executes(env: DbEnv, *statements: str) -> None:
    with connect(env.owner) as connection:
        for statement in statements:
            run_sql(connection, statement)


def _has(env: DbEnv, role: str, relation: str, privilege: str) -> bool:
    return bool(
        scalar(
            env.owner,
            f"SELECT has_table_privilege('{role}', 'public.{relation}', '{privilege}')",
        )
    )


@contextmanager
def _renamed_role(
    env: DbEnv, monkeypatch: pytest.MonkeyPatch, variable: str, prefix: str
) -> Generator[str]:
    """A role whose name this test owns, so it can be dropped and created again."""
    role = f"{prefix}_{uuid.uuid4().hex[:8]}"
    with connect(env.superuser) as admin:
        run_sql(admin, f'CREATE ROLE "{role}" LOGIN')
    monkeypatch.setenv(variable, role)
    try:
        yield role
    finally:
        with connect(env.superuser) as admin:
            run_sql(admin, f'DROP OWNED BY "{role}"')
            run_sql(admin, f'DROP ROLE "{role}"')


@pytest.fixture
def renamed_app_role(fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    with _renamed_role(
        fresh_db, monkeypatch, "PLATFORM_APP_ROLE", "grants_app"
    ) as role:
        yield role


@pytest.fixture
def renamed_worker_role(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> Iterator[str]:
    with _renamed_role(
        fresh_db, monkeypatch, "PLATFORM_WORKER_ROLE", "grants_worker"
    ) as role:
        yield role


def _recreate(env: DbEnv, role: str) -> None:
    with connect(env.superuser) as admin:
        run_sql(admin, f'DROP OWNED BY "{role}"')
        run_sql(admin, f'DROP ROLE "{role}"')
        run_sql(admin, f'CREATE ROLE "{role}" LOGIN')


def test_a_migrated_database_has_no_gap(migrated_db: DbEnv) -> None:
    assert _gaps(migrated_db) == []


def test_a_fresh_install_and_the_next_run_pass_the_check(fresh_db: DbEnv) -> None:
    assert _upgrade(fresh_db).outcome is UpgradeOutcome.FRESH_INSTALL
    assert _gaps(fresh_db) == []
    assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_a_recreated_runtime_role_is_refused_not_repaired(
    fresh_db: DbEnv, renamed_app_role: str
) -> None:
    role = renamed_app_role
    _upgrade(fresh_db)
    assert _has(fresh_db, role, "users", "SELECT")
    _recreate(fresh_db, role)

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(fresh_db)

    message = str(refused.value)
    assert role in message
    assert DEFAULT_TABLES_KIND in message
    assert TABLE_KIND in message
    # CONNECT is re-asserted, the table privileges are not.
    assert scalar(
        fresh_db.owner,
        f"SELECT has_database_privilege('{role}', current_database(), 'CONNECT')",
    )
    assert not _has(fresh_db, role, "users", "SELECT")


def test_the_refusal_comes_before_the_backup_and_the_ddl(
    fresh_db: DbEnv, renamed_app_role: str, tmp_path: Path
) -> None:
    head = packaged_head()
    _upgrade(fresh_db)
    _recreate(fresh_db, renamed_app_role)
    write_test_revision(
        tmp_path, "9101_pending", head, ["CREATE TABLE public.pending_marker (id int)"]
    )
    hook = RecordingHook()

    with pytest.raises(RuntimeGrantsError):
        migrate.upgrade(
            fresh_db.owner,
            lock_timeout_s=30,
            backup=hook,
            version_locations=[str(tmp_path)],
        )

    assert hook.calls == []
    assert scalar(fresh_db.owner, "SELECT to_regclass('public.pending_marker')") is None


def test_the_cli_exits_one_and_names_the_role(
    fresh_db: DbEnv,
    renamed_app_role: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _upgrade(fresh_db)
    _recreate(fresh_db, renamed_app_role)
    for key, value in fresh_db.owner.items():
        monkeypatch.setenv(key, value)

    assert cli.main(["upgrade", "--lock-timeout", "30"]) == cli.EXIT_ERROR == 1

    err = capsys.readouterr().err
    assert (
        "RuntimeGrantsError: the privileges of the runtime roles, the probe role or PUBLIC differ"
        in err.splitlines()[-1]
    )
    assert renamed_app_role in err


def test_the_printed_statements_restore_a_recreated_role_exactly(
    fresh_db: DbEnv, renamed_app_role: str
) -> None:
    role = renamed_app_role
    _upgrade(fresh_db)
    _recreate(fresh_db, role)
    engine = create_sync(fresh_db.owner)
    try:
        with engine.connect() as connection:
            statements = runtime_grants.repair_statements(connection)
    finally:
        engine.dispose()
    assert statements
    assert not any("ALL TABLES" in statement for statement in statements)

    _owner_executes(fresh_db, *statements)

    assert _gaps(fresh_db) == []
    assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE
    assert _has(fresh_db, role, "users", "UPDATE")
    for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
        assert not _has(fresh_db, role, "audit_events", privilege)
    assert scalar(
        fresh_db.owner,
        f"SELECT has_column_privilege('{role}', 'public.spec_artifacts', "
        "'auto_advanced', 'UPDATE')",
    )
    # A table created after the repair is granted through the default privileges.
    _owner_executes(fresh_db, "CREATE TABLE public.after_repair (id int)")
    assert _has(fresh_db, role, "after_repair", "INSERT")


@pytest.mark.parametrize(
    ("statement", "kind"),
    [
        ("REVOKE SELECT ON public.users FROM platform_app", TABLE_KIND),
        ("REVOKE INSERT ON public.users FROM platform_app", TABLE_KIND),
        ("GRANT TRUNCATE ON public.users TO platform_app", TABLE_KIND),
        ("GRANT UPDATE ON public.audit_events TO platform_app", TABLE_KIND),
        ("GRANT DELETE ON public.audit_events TO platform_app", TABLE_KIND),
        (
            "GRANT DELETE ON public.stratum_calibration_state TO platform_app",
            TABLE_KIND,
        ),
        ("GRANT INSERT ON public.alembic_version TO platform_app", TABLE_KIND),
        (
            "GRANT UPDATE ON public.effective_project_risk_tier TO platform_app",
            TABLE_KIND,
        ),
        (
            "REVOKE UPDATE (auto_advanced) ON public.spec_artifacts FROM platform_app",
            runtime_grants.COLUMNS,
        ),
        (
            "GRANT UPDATE (id) ON public.audit_events TO platform_app",
            runtime_grants.COLUMNS,
        ),
        (
            (
                "REVOKE EXECUTE ON FUNCTION public.agent_director_command_ok(jsonb) "
                "FROM platform_app"
            ),
            runtime_grants.FUNCTIONS,
        ),
        (
            (
                "GRANT EXECUTE ON FUNCTION public.agent_director_reject_mutation() "
                "TO platform_app"
            ),
            runtime_grants.FUNCTIONS,
        ),
    ],
)
def test_one_changed_privilege_is_refused(
    migrated_db: DbEnv, statement: str, kind: str
) -> None:
    _owner_executes(migrated_db, statement)

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(migrated_db)

    assert kind in str(refused.value)
    assert APP in str(refused.value)
    assert [gap.kind for gap in _gaps(migrated_db)] == [kind]


def test_a_revoked_table_privilege_is_the_only_statement_printed(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(migrated_db, "REVOKE SELECT ON public.users FROM platform_app")
    engine = create_sync(migrated_db.owner)
    try:
        with engine.connect() as connection:
            statements = runtime_grants.repair_statements(connection)
    finally:
        engine.dispose()
    assert statements == ["GRANT SELECT ON TABLE public.users TO platform_app"]


@pytest.mark.parametrize("table", sorted(helpers.APPEND_ONLY_UPDATE_COLUMNS))
def test_a_table_update_is_revoked_without_losing_the_column_grants(
    migrated_db: DbEnv, table: str
) -> None:
    """``REVOKE UPDATE ON TABLE`` also takes the column privileges away."""
    _owner_executes(migrated_db, f"GRANT UPDATE ON public.{table} TO platform_app")

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _gaps(migrated_db) == []
    assert not _has(migrated_db, APP, table, "UPDATE")
    for column in helpers.APPEND_ONLY_UPDATE_COLUMNS[table]:
        assert scalar(
            migrated_db.owner,
            f"SELECT has_column_privilege('{APP}', 'public.{table}', "
            f"'{column}', 'UPDATE')",
        )
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


_DEFAULTS = "ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA public"


@pytest.mark.parametrize(
    ("grant", "kind", "repair"),
    [
        (
            "GRANT SELECT ON public.users TO platform_app WITH GRANT OPTION",
            TABLE_KIND,
            [
                (
                    "REVOKE GRANT OPTION FOR SELECT ON TABLE public.users "
                    "FROM platform_app CASCADE"
                )
            ],
        ),
        (
            "GRANT TRUNCATE ON public.users TO platform_app WITH GRANT OPTION",
            TABLE_KIND,
            ["REVOKE TRUNCATE ON TABLE public.users FROM platform_app CASCADE"],
        ),
        (
            (
                "GRANT UPDATE (cleared_at) ON public.dormant_symbol_registry "
                "TO platform_app WITH GRANT OPTION"
            ),
            runtime_grants.COLUMNS,
            [
                (
                    "REVOKE GRANT OPTION FOR UPDATE (cleared_at) ON TABLE "
                    "public.dormant_symbol_registry FROM platform_app CASCADE"
                )
            ],
        ),
        (
            (
                "GRANT EXECUTE ON FUNCTION public.agent_director_command_ok(jsonb) "
                "TO platform_app WITH GRANT OPTION"
            ),
            runtime_grants.FUNCTIONS,
            [
                (
                    "REVOKE GRANT OPTION FOR EXECUTE ON ROUTINE "
                    "public.agent_director_command_ok(IN pg_catalog.jsonb) "
                    "FROM platform_app CASCADE"
                )
            ],
        ),
        (
            f"{_DEFAULTS} GRANT SELECT ON TABLES TO platform_app WITH GRANT OPTION",
            DEFAULT_TABLES_KIND,
            [
                (
                    f"{_DEFAULTS} REVOKE GRANT OPTION FOR SELECT ON TABLES "
                    "FROM platform_app CASCADE"
                )
            ],
        ),
    ],
)
def test_a_grant_option_is_refused_and_repaired(
    migrated_db: DbEnv, grant: str, kind: str, repair: list[str]
) -> None:
    _owner_executes(migrated_db, grant)

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(migrated_db)

    assert kind in str(refused.value)
    assert _repair(migrated_db) == repair
    _owner_executes(migrated_db, *repair)
    assert _gaps(migrated_db) == []


def test_a_privilege_passed_on_through_a_grant_option_goes_with_it(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db, "GRANT SELECT ON public.users TO platform_app WITH GRANT OPTION"
    )
    with connect(migrated_db.app) as connection:
        run_sql(connection, "GRANT SELECT ON public.users TO platform_probe")

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _gaps(migrated_db) == []
    assert not _has(migrated_db, PROBE, "users", "SELECT")
    assert _has(migrated_db, APP, "users", "SELECT")


@pytest.mark.parametrize(
    ("statement", "kind"),
    [
        ("GRANT SELECT ON public.users TO platform_probe", TABLE_KIND),
        ("GRANT INSERT ON public.alembic_version TO platform_probe", TABLE_KIND),
        ("GRANT SELECT ON public.pr_grade_losses TO platform_probe", TABLE_KIND),
        (
            "GRANT SELECT ON public.alembic_version TO platform_probe WITH GRANT OPTION",
            TABLE_KIND,
        ),
        (
            (
                "CREATE SEQUENCE public.counter; "
                "GRANT USAGE ON SEQUENCE public.counter TO platform_probe"
            ),
            TABLE_KIND,
        ),
        (
            "GRANT SELECT (login) ON public.users TO platform_probe",
            runtime_grants.COLUMNS,
        ),
        (
            (
                "GRANT SELECT (effective_tier) ON public.effective_project_risk_tier "
                "TO platform_probe"
            ),
            runtime_grants.COLUMNS,
        ),
        (
            (
                "GRANT EXECUTE ON FUNCTION public.agent_director_command_ok(jsonb) "
                "TO platform_probe"
            ),
            runtime_grants.FUNCTIONS,
        ),
        (
            (
                "GRANT EXECUTE ON FUNCTION "
                "public.agent_director_purge_project(text, text, text) TO platform_probe"
            ),
            runtime_grants.FUNCTIONS,
        ),
        (
            f"{_DEFAULTS} GRANT SELECT ON TABLES TO platform_probe",
            DEFAULT_TABLES_KIND,
        ),
        (
            f"{_DEFAULTS} GRANT USAGE ON SEQUENCES TO platform_probe",
            runtime_grants.DEFAULT_SEQUENCES,
        ),
    ],
)
def test_a_privilege_of_the_probe_role_is_refused_and_repaired(
    migrated_db: DbEnv, statement: str, kind: str
) -> None:
    _owner_executes(migrated_db, *statement.split("; "))

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(migrated_db)

    message = str(refused.value)
    assert kind in message
    assert PROBE in message
    assert APP not in message
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [(PROBE, kind)]

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _gaps(migrated_db) == []
    assert _has(migrated_db, PROBE, "alembic_version", "SELECT")
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


@pytest.mark.parametrize(
    ("statement", "kind"),
    [
        (
            (
                "ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA public "
                "REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM platform_app"
            ),
            DEFAULT_TABLES_KIND,
        ),
        (
            (
                "ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA public "
                "REVOKE UPDATE ON TABLES FROM platform_app"
            ),
            DEFAULT_TABLES_KIND,
        ),
        (
            (
                "ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA public "
                "REVOKE USAGE, SELECT ON SEQUENCES FROM platform_app"
            ),
            runtime_grants.DEFAULT_SEQUENCES,
        ),
    ],
)
def test_a_missing_default_privilege_is_refused(
    migrated_db: DbEnv, statement: str, kind: str
) -> None:
    _owner_executes(migrated_db, statement)

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(migrated_db)

    assert kind in str(refused.value)
    assert [gap.kind for gap in _gaps(migrated_db)] == [kind]


def _acl_snapshot(env: DbEnv, role: str) -> dict[str, set[tuple[Any, ...]]]:
    with connect(env.owner) as connection:
        return role_acl_snapshot(connection, role)


def _assert_the_listed_privileges_only(
    snapshot: dict[str, set[tuple[Any, ...]]],
) -> None:
    assert {(name, privilege) for name, privilege, _ in snapshot["relations"]} == (
        EXPECTED_WORKER_RELATION_PRIVILEGES
    )
    assert {
        (table, column, privilege)
        for table, column, privilege, _ in snapshot["columns"]
    } == EXPECTED_WORKER_COLUMN_PRIVILEGES
    assert snapshot["defaults"] == set()


def _listed_columns(table: str, privilege: str) -> str:
    """The columns the worker's listing names for a privilege, as a repair prints them."""
    (columns,) = (
        entry.columns
        for entry in helpers.merged_tables(helpers.WORKER_TABLES)[table]
        if isinstance(entry, helpers.ColumnPrivilege) and entry.privilege == privilege
    )
    return ", ".join(sorted(columns))


@pytest.mark.parametrize(
    ("statements", "kind", "repair"),
    [
        # A privilege of the listing that is missing.
        (
            ["REVOKE SELECT ON public.workflows FROM platform_worker"],
            TABLE_KIND,
            ["GRANT SELECT ON TABLE public.workflows TO platform_worker"],
        ),
        # A whole-table revoke takes the column privileges of that kind too.
        (
            ["REVOKE INSERT ON public.run_events FROM platform_worker"],
            runtime_grants.COLUMNS,
            [
                "GRANT INSERT ("
                + _listed_columns("run_events", "INSERT")
                + ") ON TABLE public.run_events TO platform_worker"
            ],
        ),
        (
            ["REVOKE UPDATE ON public.runs FROM platform_worker"],
            runtime_grants.COLUMNS,
            [
                "GRANT UPDATE ("
                + _listed_columns("runs", "UPDATE")
                + ") ON TABLE public.runs TO platform_worker"
            ],
        ),
        (
            ["REVOKE INSERT (payload) ON public.run_events FROM platform_worker"],
            runtime_grants.COLUMNS,
            ["GRANT INSERT (payload) ON TABLE public.run_events TO platform_worker"],
        ),
        (
            ["REVOKE UPDATE (status) ON public.runs FROM platform_worker"],
            runtime_grants.COLUMNS,
            ["GRANT UPDATE (status) ON TABLE public.runs TO platform_worker"],
        ),
        (
            [
                (
                    "REVOKE SELECT (config) ON public.project_integration_bindings "
                    "FROM platform_worker"
                )
            ],
            runtime_grants.COLUMNS,
            [
                (
                    "GRANT SELECT (config) ON TABLE public.project_integration_bindings "
                    "TO platform_worker"
                )
            ],
        ),
        # A privilege of the listing, held on the whole table: the repair takes it
        # away and grants the columns of the listing again, which the revoke took.
        (
            ["GRANT INSERT ON public.runs TO platform_worker"],
            TABLE_KIND,
            [
                "REVOKE INSERT ON TABLE public.runs FROM platform_worker",
                "GRANT INSERT (" + _listed_columns("runs", "INSERT") + ") "
                "ON TABLE public.runs TO platform_worker",
            ],
        ),
        (
            ["GRANT UPDATE ON public.runs TO platform_worker"],
            TABLE_KIND,
            [
                "REVOKE UPDATE ON TABLE public.runs FROM platform_worker",
                "GRANT UPDATE (" + _listed_columns("runs", "UPDATE") + ") "
                "ON TABLE public.runs TO platform_worker",
            ],
        ),
        (
            ["GRANT INSERT ON public.run_events TO platform_worker"],
            TABLE_KIND,
            [
                "REVOKE INSERT ON TABLE public.run_events FROM platform_worker",
                "GRANT INSERT (" + _listed_columns("run_events", "INSERT") + ") "
                "ON TABLE public.run_events TO platform_worker",
            ],
        ),
        (
            ["GRANT SELECT ON public.project_integration_bindings TO platform_worker"],
            TABLE_KIND,
            [
                (
                    "REVOKE SELECT ON TABLE public.project_integration_bindings "
                    "FROM platform_worker"
                ),
                "GRANT SELECT ("
                + _listed_columns("project_integration_bindings", "SELECT")
                + ") ON TABLE public.project_integration_bindings TO platform_worker",
            ],
        ),
        # A column the listing leaves out.
        (
            ["GRANT INSERT (origin) ON public.run_events TO platform_worker"],
            runtime_grants.COLUMNS,
            ["REVOKE INSERT (origin) ON TABLE public.run_events FROM platform_worker"],
        ),
        (
            ["GRANT INSERT (imported_at) ON public.runs TO platform_worker"],
            runtime_grants.COLUMNS,
            ["REVOKE INSERT (imported_at) ON TABLE public.runs FROM platform_worker"],
        ),
        (
            ["GRANT UPDATE (owner_id) ON public.runs TO platform_worker"],
            runtime_grants.COLUMNS,
            ["REVOKE UPDATE (owner_id) ON TABLE public.runs FROM platform_worker"],
        ),
        (
            [
                (
                    "GRANT SELECT (credential_id) ON public.project_integration_bindings "
                    "TO platform_worker"
                )
            ],
            runtime_grants.COLUMNS,
            [
                (
                    "REVOKE SELECT (credential_id) ON TABLE "
                    "public.project_integration_bindings FROM platform_worker"
                )
            ],
        ),
        (
            [
                (
                    "REVOKE EXECUTE ON FUNCTION public.agent_director_command_ok(jsonb) "
                    "FROM platform_worker"
                )
            ],
            runtime_grants.FUNCTIONS,
            [
                (
                    "GRANT EXECUTE ON ROUTINE "
                    "public.agent_director_command_ok(IN pg_catalog.jsonb) "
                    "TO platform_worker"
                )
            ],
        ),
        # A privilege the listing does not name.
        (
            ["GRANT DELETE ON public.runs TO platform_worker"],
            TABLE_KIND,
            ["REVOKE DELETE ON TABLE public.runs FROM platform_worker"],
        ),
        (
            ["GRANT UPDATE ON public.run_events TO platform_worker"],
            TABLE_KIND,
            ["REVOKE UPDATE ON TABLE public.run_events FROM platform_worker"],
        ),
        (
            ["GRANT INSERT ON public.workflows TO platform_worker"],
            TABLE_KIND,
            ["REVOKE INSERT ON TABLE public.workflows FROM platform_worker"],
        ),
        (
            ["GRANT SELECT ON public.users TO platform_worker"],
            TABLE_KIND,
            ["REVOKE SELECT ON TABLE public.users FROM platform_worker"],
        ),
        (
            ["GRANT SELECT ON public.audit_events TO platform_worker"],
            TABLE_KIND,
            ["REVOKE SELECT ON TABLE public.audit_events FROM platform_worker"],
        ),
        (
            ["GRANT INSERT ON public.alembic_version TO platform_worker"],
            TABLE_KIND,
            ["REVOKE INSERT ON TABLE public.alembic_version FROM platform_worker"],
        ),
        # Table ``UPDATE`` on an append-only table with updatable columns: the
        # repair of a wide role grants the columns again, the worker's does not.
        (
            ["GRANT UPDATE ON public.spec_artifacts TO platform_worker"],
            TABLE_KIND,
            ["REVOKE UPDATE ON TABLE public.spec_artifacts FROM platform_worker"],
        ),
        (
            ["GRANT SELECT ON public.effective_project_risk_tier TO platform_worker"],
            TABLE_KIND,
            [
                (
                    "REVOKE SELECT ON TABLE public.effective_project_risk_tier "
                    "FROM platform_worker"
                )
            ],
        ),
        (
            [
                "CREATE SEQUENCE public.counter",
                "GRANT USAGE ON SEQUENCE public.counter TO platform_worker",
            ],
            TABLE_KIND,
            ["REVOKE USAGE ON SEQUENCE public.counter FROM platform_worker"],
        ),
        (
            ["GRANT UPDATE (title) ON public.tasks TO platform_worker"],
            runtime_grants.COLUMNS,
            ["REVOKE UPDATE (title) ON TABLE public.tasks FROM platform_worker"],
        ),
        (
            ["GRANT SELECT (login) ON public.users TO platform_worker"],
            runtime_grants.COLUMNS,
            ["REVOKE SELECT (login) ON TABLE public.users FROM platform_worker"],
        ),
        (
            # A wide role holds this one; the worker's listing names no column
            # of this table.
            [
                "GRANT UPDATE (auto_advanced) ON public.spec_artifacts TO platform_worker"
            ],
            runtime_grants.COLUMNS,
            [
                (
                    "REVOKE UPDATE (auto_advanced) ON TABLE public.spec_artifacts "
                    "FROM platform_worker"
                )
            ],
        ),
        (
            [f"{_DEFAULTS} GRANT SELECT ON TABLES TO platform_worker"],
            DEFAULT_TABLES_KIND,
            [f"{_DEFAULTS} REVOKE SELECT ON TABLES FROM platform_worker"],
        ),
        (
            [f"{_DEFAULTS} GRANT USAGE ON SEQUENCES TO platform_worker"],
            runtime_grants.DEFAULT_SEQUENCES,
            [f"{_DEFAULTS} REVOKE USAGE ON SEQUENCES FROM platform_worker"],
        ),
        (
            [
                (
                    "GRANT EXECUTE ON FUNCTION "
                    "public.agent_director_purge_project(text, text, text) "
                    "TO platform_worker"
                )
            ],
            runtime_grants.FUNCTIONS,
            [
                (
                    "REVOKE EXECUTE ON ROUTINE "
                    "public.agent_director_purge_project("
                    "IN pg_catalog.text, IN pg_catalog.text, IN pg_catalog.text) "
                    "FROM platform_worker"
                )
            ],
        ),
    ],
)
def test_a_changed_privilege_of_the_worker_role_is_refused_and_repaired_exactly(
    migrated_db: DbEnv,
    statements: list[str],
    kind: str,
    repair: list[str],
) -> None:
    _owner_executes(migrated_db, *statements)

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(migrated_db)

    message = str(refused.value)
    assert kind in message
    assert WORKER in message
    assert APP not in message
    assert PROBE not in message
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [(WORKER, kind)]
    printed = _repair(migrated_db)
    assert printed == repair

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE
    _assert_the_listed_privileges_only(_acl_snapshot(migrated_db, WORKER))


def test_a_recreated_worker_role_is_refused_and_repaired_exactly(
    fresh_db: DbEnv, renamed_worker_role: str
) -> None:
    role = renamed_worker_role
    _upgrade(fresh_db)
    before = _acl_snapshot(fresh_db, role)
    _assert_the_listed_privileges_only(before)
    _recreate(fresh_db, role)
    assert _acl_snapshot(fresh_db, role)["relations"] == set()

    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(fresh_db)

    message = str(refused.value)
    assert role in message
    assert APP not in message
    assert TABLE_KIND in message
    assert runtime_grants.FUNCTIONS in message
    # A narrowed role has no default privilege to lose, and loses the column
    # privileges its listing names.
    assert DEFAULT_TABLES_KIND not in message
    assert runtime_grants.COLUMNS in message
    printed = _repair(fresh_db)
    assert printed
    assert not any("ALL TABLES" in statement for statement in printed)
    assert not any("ALTER DEFAULT PRIVILEGES" in statement for statement in printed)
    # The only column ``UPDATE`` printed names the five columns of the listing.
    assert [statement for statement in printed if "UPDATE (" in statement] == [
        (
            f"GRANT UPDATE ({_listed_columns('runs', 'UPDATE')}) "
            f"ON TABLE public.runs TO {role}"
        )
    ]

    _owner_executes(fresh_db, *printed)

    assert _gaps(fresh_db) == []
    assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE
    assert _acl_snapshot(fresh_db, role) == before
    assert scalar(
        fresh_db.owner,
        f"SELECT has_column_privilege('{role}', 'public.runs', 'status', 'INSERT')",
    )
    assert not _has(fresh_db, role, "runs", "INSERT")
    assert not _has(fresh_db, role, "runs", "DELETE")
    assert not _has(fresh_db, role, "users", "SELECT")
    # A table created after the repair is out of reach, as it was before.
    _owner_executes(fresh_db, "CREATE TABLE public.after_repair (id int)")
    assert not _has(fresh_db, role, "after_repair", "SELECT")
    assert _gaps(fresh_db) == []


def test_a_table_privilege_over_missing_column_privileges_is_repaired_in_one_run(
    migrated_db: DbEnv,
) -> None:
    """The column privileges of the table revoke are granted again, the missing one too."""
    _owner_executes(
        migrated_db,
        "REVOKE INSERT (id) ON public.runs FROM platform_worker",
        "GRANT INSERT ON public.runs TO platform_worker",
        "REVOKE SELECT (id) ON public.project_integration_bindings FROM platform_worker",
        "GRANT SELECT ON public.project_integration_bindings TO platform_worker",
    )
    assert {gap.kind for gap in _gaps(migrated_db)} == {
        TABLE_KIND,
        runtime_grants.COLUMNS,
    }

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _gaps(migrated_db) == []
    _assert_the_listed_privileges_only(_acl_snapshot(migrated_db, WORKER))
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


# --- Access that no direct grant shows ------------------------------------------------

_VIEW = (
    "CREATE VIEW public.access_v WITH (security_invoker = true) AS SELECT 1 AS one",
    "REVOKE INSERT, UPDATE, DELETE ON public.access_v FROM platform_app",
)
_MATVIEW = "CREATE MATERIALIZED VIEW public.access_m AS SELECT 1 AS one"
_FUNCTION = "CREATE FUNCTION public.access_f() RETURNS int LANGUAGE sql AS 'SELECT 1'"
_PROCEDURE = "CREATE PROCEDURE public.access_p(a int) LANGUAGE sql AS 'SELECT 1'"
_GLOBAL = "ALTER DEFAULT PRIVILEGES FOR ROLE platform"
_PUBLIC = runtime_grants.PUBLIC


def _superuser_executes(env: DbEnv, *statements: str) -> None:
    with connect(env.superuser) as connection:
        for statement in statements:
            run_sql(connection, statement)


def _refused(env: DbEnv, role: str, kind: str) -> str:
    """The message of the run that is refused, after checking it names role and kind."""
    with pytest.raises(RuntimeGrantsError) as refused:
        _upgrade(env)
    message = str(refused.value)
    assert f"role {role!r}" in message
    assert kind in message
    return message


def _checked_roles(cases: list[tuple[list[str], str, list[str]]]) -> list[Any]:
    """Each case for the worker role and for the probe role, which share a code path."""
    return [
        pytest.param(
            [statement.format(role=role) for statement in setup],
            role,
            kind,
            [statement.format(role=role) for statement in repair],
            id=f"{role}-{index}",
        )
        for role in (WORKER, PROBE)
        for index, (setup, kind, repair) in enumerate(cases)
    ]


_PUBLIC_CASES = [
    (
        ["GRANT SELECT ON public.workflows TO PUBLIC"],
        TABLE_KIND,
        ["REVOKE SELECT ON TABLE public.workflows FROM PUBLIC"],
    ),
    (
        [*_VIEW, "GRANT SELECT ON public.access_v TO PUBLIC"],
        TABLE_KIND,
        ["REVOKE SELECT ON TABLE public.access_v FROM PUBLIC"],
    ),
    (
        [_MATVIEW, "GRANT SELECT ON public.access_m TO PUBLIC"],
        TABLE_KIND,
        ["REVOKE SELECT ON TABLE public.access_m FROM PUBLIC"],
    ),
    (
        [
            "CREATE SEQUENCE public.access_s",
            "GRANT USAGE ON SEQUENCE public.access_s TO PUBLIC",
        ],
        TABLE_KIND,
        ["REVOKE USAGE ON SEQUENCE public.access_s FROM PUBLIC"],
    ),
    (
        ["GRANT SELECT (id) ON public.workflows TO PUBLIC"],
        runtime_grants.COLUMNS,
        ["REVOKE SELECT (id) ON TABLE public.workflows FROM PUBLIC"],
    ),
    (
        [_MATVIEW, "GRANT SELECT (one) ON public.access_m TO PUBLIC"],
        runtime_grants.COLUMNS,
        ["REVOKE SELECT (one) ON TABLE public.access_m FROM PUBLIC"],
    ),
    (
        [_PROCEDURE, "GRANT EXECUTE ON PROCEDURE public.access_p(int) TO PUBLIC"],
        runtime_grants.FUNCTIONS,
        ["REVOKE EXECUTE ON ROUTINE public.access_p(IN pg_catalog.int4) FROM PUBLIC"],
    ),
    (
        [_FUNCTION, "GRANT EXECUTE ON FUNCTION public.access_f() TO PUBLIC"],
        runtime_grants.FUNCTIONS,
        ["REVOKE EXECUTE ON ROUTINE public.access_f() FROM PUBLIC"],
    ),
    (
        # A function whose ACL is unset is executable by PUBLIC.
        [f"{_GLOBAL} GRANT EXECUTE ON FUNCTIONS TO PUBLIC", _FUNCTION],
        runtime_grants.FUNCTIONS,
        ["REVOKE EXECUTE ON ROUTINE public.access_f() FROM PUBLIC"],
    ),
    (
        [f"{_GLOBAL} IN SCHEMA public GRANT SELECT ON TABLES TO PUBLIC"],
        DEFAULT_TABLES_KIND,
        [f"{_GLOBAL} IN SCHEMA public REVOKE SELECT ON TABLES FROM PUBLIC"],
    ),
    (
        [f"{_GLOBAL} IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO PUBLIC"],
        runtime_grants.DEFAULT_FUNCTIONS,
        [f"{_GLOBAL} IN SCHEMA public REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"],
    ),
    (
        [f"{_GLOBAL} GRANT SELECT ON TABLES TO PUBLIC"],
        DEFAULT_TABLES_KIND,
        [f"{_GLOBAL} REVOKE SELECT ON TABLES FROM PUBLIC"],
    ),
    (
        [f"{_GLOBAL} GRANT USAGE ON SEQUENCES TO PUBLIC"],
        runtime_grants.DEFAULT_SEQUENCES,
        [f"{_GLOBAL} REVOKE USAGE ON SEQUENCES FROM PUBLIC"],
    ),
]


@pytest.mark.parametrize(
    ("setup", "role", "kind", "repair"),
    [
        pytest.param(setup, _PUBLIC, kind, repair, id=f"public-{index}")
        for index, (setup, kind, repair) in enumerate(_PUBLIC_CASES)
    ]
    + _checked_roles(
        [
            (
                [
                    _PROCEDURE,
                    "GRANT EXECUTE ON PROCEDURE public.access_p(int) TO {role}",
                ],
                runtime_grants.FUNCTIONS,
                [
                    (
                        "REVOKE EXECUTE ON ROUTINE "
                        "public.access_p(IN pg_catalog.int4) FROM {role}"
                    )
                ],
            ),
            (
                [_MATVIEW, "GRANT SELECT ON public.access_m TO {role}"],
                TABLE_KIND,
                ["REVOKE SELECT ON TABLE public.access_m FROM {role}"],
            ),
            (
                [_MATVIEW, "GRANT SELECT (one) ON public.access_m TO {role}"],
                runtime_grants.COLUMNS,
                ["REVOKE SELECT (one) ON TABLE public.access_m FROM {role}"],
            ),
            (
                [f"{_GLOBAL} GRANT SELECT ON TABLES TO {{role}}"],
                DEFAULT_TABLES_KIND,
                [f"{_GLOBAL} REVOKE SELECT ON TABLES FROM {{role}}"],
            ),
            (
                [f"{_GLOBAL} GRANT USAGE ON SEQUENCES TO {{role}}"],
                runtime_grants.DEFAULT_SEQUENCES,
                [f"{_GLOBAL} REVOKE USAGE ON SEQUENCES FROM {{role}}"],
            ),
            (
                [f"{_GLOBAL} GRANT EXECUTE ON FUNCTIONS TO {{role}}"],
                runtime_grants.DEFAULT_FUNCTIONS,
                [f"{_GLOBAL} REVOKE EXECUTE ON FUNCTIONS FROM {{role}}"],
            ),
            (
                [f"{_GLOBAL} IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO {{role}}"],
                runtime_grants.DEFAULT_FUNCTIONS,
                [
                    (
                        f"{_GLOBAL} IN SCHEMA public "
                        "REVOKE EXECUTE ON FUNCTIONS FROM {role}"
                    )
                ],
            ),
        ]
    ),
)
def test_access_that_no_grant_by_name_shows_is_refused_and_repaired_exactly(
    migrated_db: DbEnv, setup: list[str], role: str, kind: str, repair: list[str]
) -> None:
    _owner_executes(migrated_db, *setup)

    message = _refused(migrated_db, role, kind)

    assert "differ from what the baseline gives them" in message
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [(role, kind)]
    printed = _repair(migrated_db)
    assert printed == repair

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE
    _assert_the_listed_privileges_only(_acl_snapshot(migrated_db, WORKER))


def test_public_is_reported_once_for_every_role_it_serves(migrated_db: DbEnv) -> None:
    _owner_executes(migrated_db, "GRANT SELECT ON public.workflows TO PUBLIC")

    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (_PUBLIC, TABLE_KIND)
    ]
    message = _refused(migrated_db, _PUBLIC, TABLE_KIND)
    assert message.startswith(
        "the privileges of the runtime roles, the probe role or PUBLIC differ from "
        "what the baseline gives them (role 'PUBLIC': "
    )
    assert "does not hold" not in message
    assert message.count("role '") == 1
    assert WORKER not in message
    assert PROBE not in message
    assert APP not in message


@pytest.mark.parametrize(
    ("setup", "revoke"),
    [
        (
            [
                "CREATE TABLE public.access_t (id int)",
                "GRANT SELECT ON public.access_t TO PUBLIC",
            ],
            "REVOKE SELECT ON public.access_t FROM PUBLIC",
        ),
        (
            # A function of the superuser has no ACL, so PUBLIC may execute it.
            [_FUNCTION],
            "REVOKE EXECUTE ON FUNCTION public.access_f() FROM PUBLIC",
        ),
    ],
)
def test_a_grant_to_public_on_an_object_another_role_owns_is_named_and_not_printed(
    migrated_db: DbEnv, setup: list[str], revoke: str
) -> None:
    # One object of the owner and one of the superuser: only the first is printed.
    _owner_executes(migrated_db, "GRANT SELECT ON public.workflows TO PUBLIC")
    _superuser_executes(migrated_db, *setup)
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (_PUBLIC, TABLE_KIND),
        (_PUBLIC, runtime_grants.OTHER_OWNERS),
    ]

    message = _refused(migrated_db, _PUBLIC, runtime_grants.OTHER_OWNERS)

    assert (
        f"repair_statements prints no statement for {runtime_grants.OTHER_OWNERS}"
        in message
    )
    assert _repair(migrated_db) == [
        "REVOKE SELECT ON TABLE public.workflows FROM PUBLIC"
    ]

    _owner_executes(migrated_db, *_repair(migrated_db))
    _superuser_executes(migrated_db, revoke)

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


# The objects below belong to the superuser, not to the owner who runs the migrator.
@pytest.mark.parametrize("role", [WORKER, PROBE])
@pytest.mark.parametrize(
    ("setup", "grant", "revoke"),
    [
        (
            ["CREATE TABLE public.access_t (id int)"],
            "GRANT SELECT ON public.access_t TO {role}",
            "REVOKE SELECT ON public.access_t FROM {role}",
        ),
        (
            ["CREATE VIEW public.access_v AS SELECT 1 AS one"],
            "GRANT SELECT ON public.access_v TO {role}",
            "REVOKE SELECT ON public.access_v FROM {role}",
        ),
        (
            ["CREATE SEQUENCE public.access_s"],
            "GRANT USAGE ON SEQUENCE public.access_s TO {role}",
            "REVOKE USAGE ON SEQUENCE public.access_s FROM {role}",
        ),
        (
            ["CREATE TABLE public.access_t (id int)"],
            "GRANT SELECT (id) ON public.access_t TO {role}",
            "REVOKE SELECT (id) ON public.access_t FROM {role}",
        ),
        (
            # A function of the superuser has no ACL, so PUBLIC may execute it.
            [_FUNCTION, "REVOKE EXECUTE ON FUNCTION public.access_f() FROM PUBLIC"],
            "GRANT EXECUTE ON FUNCTION public.access_f() TO {role}",
            "REVOKE EXECUTE ON FUNCTION public.access_f() FROM {role}",
        ),
        (
            [_MATVIEW],
            "GRANT SELECT ON public.access_m TO {role}",
            "REVOKE SELECT ON public.access_m FROM {role}",
        ),
    ],
)
def test_a_privilege_on_an_object_another_role_owns_is_named_and_not_printed(
    migrated_db: DbEnv, role: str, setup: list[str], grant: str, revoke: str
) -> None:
    kind = runtime_grants.OTHER_OWNERS
    _superuser_executes(migrated_db, *setup, grant.format(role=role))

    message = _refused(migrated_db, role, kind)

    assert "repair_statements prints no statement" in message
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [(role, kind)]
    assert _repair(migrated_db) == []

    _superuser_executes(migrated_db, revoke.format(role=role))

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


@pytest.fixture(params=["worker", "probe"])
def checked_role(
    request: pytest.FixtureRequest, fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> Iterator[str]:
    """A uniquely named worker or probe role of a database no other test uses."""
    variable, prefix = (
        ("PLATFORM_WORKER_ROLE", "grants_worker")
        if request.param == "worker"
        else ("PLATFORM_PROBE_ROLE", "grants_probe")
    )
    with _renamed_role(fresh_db, monkeypatch, variable, prefix) as role:
        yield role


@contextmanager
def _group(env: DbEnv) -> Generator[str]:
    group = f"grants_group_{uuid.uuid4().hex[:8]}"
    with connect(env.superuser) as admin:
        run_sql(admin, f'CREATE ROLE "{group}" NOLOGIN')
    try:
        yield group
    finally:
        with connect(env.superuser) as admin:
            run_sql(admin, f'DROP ROLE "{group}"')


@pytest.mark.parametrize(
    "options",
    ["", "WITH INHERIT FALSE, SET FALSE", "WITH ADMIN OPTION", "WITH SET FALSE"],
)
def test_membership_of_another_role_is_refused_and_named(
    fresh_db: DbEnv, checked_role: str, options: str
) -> None:
    _upgrade(fresh_db)
    with _group(fresh_db) as group:
        _superuser_executes(fresh_db, f'GRANT "{group}" TO "{checked_role}" {options}')

        message = _refused(fresh_db, checked_role, runtime_grants.MEMBERSHIP)

        assert "repair_statements prints no statement" in message
        assert [(gap.role, gap.kind) for gap in _gaps(fresh_db)] == [
            (checked_role, runtime_grants.MEMBERSHIP)
        ]
        assert _repair(fresh_db) == []

        _superuser_executes(fresh_db, f'REVOKE "{group}" FROM "{checked_role}"')

        assert _gaps(fresh_db) == []
        assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE


@pytest.mark.parametrize(
    ("setup", "revert"),
    [
        ("CREATE SCHEMA access_s AUTHORIZATION {role}", "DROP SCHEMA access_s"),
        (
            (
                "CREATE TABLE public.access_t (id int); "
                "ALTER TABLE public.access_t OWNER TO {role}"
            ),
            "DROP TABLE public.access_t",
        ),
        (
            (
                "CREATE FUNCTION public.access_f() RETURNS int LANGUAGE sql AS 'SELECT 1'; "
                "REVOKE EXECUTE ON FUNCTION public.access_f() FROM PUBLIC; "
                "ALTER FUNCTION public.access_f() OWNER TO {role}"
            ),
            "DROP FUNCTION public.access_f()",
        ),
        (
            (
                "CREATE TYPE public.access_ty AS ENUM ('a'); "
                "ALTER TYPE public.access_ty OWNER TO {role}"
            ),
            "DROP TYPE public.access_ty",
        ),
    ],
)
def test_ownership_of_an_object_is_refused_and_named(
    fresh_db: DbEnv, checked_role: str, setup: str, revert: str
) -> None:
    _upgrade(fresh_db)
    _superuser_executes(fresh_db, *setup.format(role=f'"{checked_role}"').split("; "))

    message = _refused(fresh_db, checked_role, runtime_grants.OWNERSHIP)

    assert "repair_statements prints no statement" in message
    assert [(gap.role, gap.kind) for gap in _gaps(fresh_db)] == [
        (checked_role, runtime_grants.OWNERSHIP)
    ]
    assert _repair(fresh_db) == []

    _superuser_executes(fresh_db, revert)

    assert _gaps(fresh_db) == []


def test_ownership_of_the_database_is_refused_and_named(
    fresh_db: DbEnv, checked_role: str
) -> None:
    _upgrade(fresh_db)
    # The new owner takes the old owner's database privileges with it.
    _superuser_executes(
        fresh_db,
        f'ALTER DATABASE "{fresh_db.database}" OWNER TO "{checked_role}"',
        f'GRANT CONNECT ON DATABASE "{fresh_db.database}" TO platform',
    )
    try:
        assert [(gap.role, gap.kind) for gap in _gaps(fresh_db)] == [
            (checked_role, runtime_grants.OWNERSHIP)
        ]
        assert _repair(fresh_db) == []
    finally:
        _superuser_executes(
            fresh_db,
            f'ALTER DATABASE "{fresh_db.database}" OWNER TO platform',
            # Its CONNECT went into the owner's entry and left with the ownership.
            f'GRANT CONNECT ON DATABASE "{fresh_db.database}" TO "{checked_role}"',
        )
    assert _gaps(fresh_db) == []


def test_the_wide_role_is_compared_only_on_what_it_holds_by_name(
    fresh_db: DbEnv, renamed_app_role: str
) -> None:
    """Nothing that a narrowed role is refused for counts against the app role."""
    role = f'"{renamed_app_role}"'
    _upgrade(fresh_db)
    with _group(fresh_db) as group:
        _owner_executes(
            fresh_db, _MATVIEW, f"GRANT SELECT ON public.access_m TO {role}"
        )
        _superuser_executes(
            fresh_db,
            f'GRANT "{group}" TO {role}',
            "CREATE TABLE public.access_t (id int)",
            f"GRANT SELECT ON public.access_t TO {role}",
            f"CREATE SCHEMA access_s AUTHORIZATION {role}",
        )
        # Default privileges of the owner that are not limited to a schema, and
        # those on functions, which a narrowed role is refused.
        _owner_executes(
            fresh_db,
            f"{_GLOBAL} GRANT SELECT ON TABLES TO {role}",
            f"{_GLOBAL} GRANT EXECUTE ON FUNCTIONS TO {role}",
            f"{_GLOBAL} IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO {role}",
        )

        assert _gaps(fresh_db) == []
        assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE


def _installable(env: DbEnv, *extensions: str) -> list[str]:
    """The extensions of ``extensions`` that the test server offers."""
    with connect(env.superuser) as connection:
        rows = run_sql(
            connection,
            "SELECT name FROM pg_available_extensions WHERE name = ANY(%s)",
            (list(extensions),),
        ).fetchall()
    return sorted(row[0] for row in rows)


def test_extension_members_granted_to_public_are_not_reported(
    migrated_db: DbEnv,
) -> None:
    """A Spilo database holds such objects in ``public``: pg_stat_statements, set_user."""
    available = _installable(migrated_db, "pg_stat_statements", "pg_trgm")
    if not available:
        pytest.skip("the test server offers neither pg_stat_statements nor pg_trgm")
    for extension in available:
        _superuser_executes(migrated_db, f"CREATE EXTENSION {extension} SCHEMA public")
    # PUBLIC does hold privileges on their objects, which is what makes this a test.
    public_holds = scalar(
        migrated_db.owner,
        "SELECT count(*) FROM pg_depend d JOIN pg_proc p ON p.oid = d.objid "
        "WHERE d.classid = 'pg_proc'::regclass AND d.deptype = 'e' "
        "AND p.pronamespace = 'public'::regnamespace AND p.proacl IS NULL",
    )
    assert public_holds
    if "pg_stat_statements" in available:
        assert _has(migrated_db, PROBE, "pg_stat_statements", "SELECT")

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_a_foreign_table_of_the_owner_is_checked_like_a_table(
    migrated_db: DbEnv,
) -> None:
    if not _installable(migrated_db, "file_fdw"):
        pytest.skip("the test server does not offer file_fdw")
    _superuser_executes(
        migrated_db,
        "CREATE EXTENSION file_fdw SCHEMA public",
        "CREATE SERVER access_server FOREIGN DATA WRAPPER file_fdw",
        "CREATE FOREIGN TABLE public.access_ft (a int) SERVER access_server "
        "OPTIONS (filename '/dev/null', format 'csv')",
        "ALTER FOREIGN TABLE public.access_ft OWNER TO platform",
        "GRANT SELECT ON public.access_ft TO PUBLIC",
        "GRANT SELECT ON public.access_ft TO platform_worker",
    )

    assert {(gap.role, gap.kind) for gap in _gaps(migrated_db)} == {
        (_PUBLIC, TABLE_KIND),
        (WORKER, TABLE_KIND),
    }

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _gaps(migrated_db) == []


def test_a_materialized_view_of_the_owner_and_of_another_role_are_two_kinds(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db, _MATVIEW, "GRANT SELECT ON public.access_m TO platform_worker"
    )
    _superuser_executes(
        migrated_db,
        "CREATE MATERIALIZED VIEW public.access_other AS SELECT 1 AS one",
        "GRANT SELECT ON public.access_other TO platform_worker",
    )

    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (WORKER, TABLE_KIND),
        (WORKER, runtime_grants.OTHER_OWNERS),
    ]
    message = _refused(migrated_db, WORKER, TABLE_KIND)
    assert runtime_grants.OTHER_OWNERS in message
    unprinted = message.split("prints no statement for")[1]
    assert unprinted.startswith(f" {runtime_grants.OTHER_OWNERS}:")
    assert TABLE_KIND not in unprinted
    assert _repair(migrated_db) == [
        "REVOKE SELECT ON TABLE public.access_m FROM platform_worker"
    ]


@pytest.mark.parametrize("role", [WORKER, PROBE])
@pytest.mark.parametrize(
    ("setup", "grant"),
    [
        (
            ["CREATE EXTENSION pg_trgm SCHEMA public"],
            "GRANT EXECUTE ON FUNCTION public.show_trgm(text) TO {role}",
        ),
        (
            ["CREATE EXTENSION pg_stat_statements SCHEMA public"],
            "GRANT SELECT ON public.pg_stat_statements TO {role}",
        ),
    ],
)
def test_a_grant_by_name_on_an_extension_member_is_named_and_not_printed(
    migrated_db: DbEnv, role: str, setup: list[str], grant: str
) -> None:
    extension = setup[0].split()[2]
    if not _installable(migrated_db, extension):
        pytest.skip(f"the test server does not offer {extension}")
    _superuser_executes(migrated_db, *setup)
    # The extension's objects are granted to PUBLIC, which is not reported.
    assert _gaps(migrated_db) == []
    _superuser_executes(migrated_db, grant.format(role=role))

    message = _refused(migrated_db, role, runtime_grants.OTHER_OWNERS)

    assert "repair_statements prints no statement" in message
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (role, runtime_grants.OTHER_OWNERS)
    ]
    assert _repair(migrated_db) == []

    _superuser_executes(
        migrated_db,
        grant.format(role=role).replace("GRANT", "REVOKE").replace(" TO ", " FROM "),
    )
    assert _gaps(migrated_db) == []


@pytest.mark.parametrize("target", [WORKER, PROBE, _PUBLIC])
def test_create_on_the_database_is_refused_and_revoked(
    migrated_db: DbEnv, target: str
) -> None:
    database = migrated_db.database
    _owner_executes(migrated_db, f"GRANT CREATE ON DATABASE {database} TO {target}")

    _refused(migrated_db, target, runtime_grants.DATABASE)

    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (target, runtime_grants.DATABASE)
    ]
    printed = _repair(migrated_db)
    assert printed == [f"REVOKE CREATE ON DATABASE {database} FROM {target}"]

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_create_on_the_database_is_not_held_against_the_wide_role(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db, f"GRANT CREATE ON DATABASE {migrated_db.database} TO platform_app"
    )

    assert _gaps(migrated_db) == []


def test_a_table_revoke_that_a_passed_on_column_grant_would_block_is_repaired_in_order(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        "GRANT INSERT (status) ON public.runs TO platform_worker WITH GRANT OPTION",
    )
    with connect(migrated_db.worker) as connection:
        run_sql(connection, "GRANT INSERT (status) ON public.runs TO platform_probe")
    _owner_executes(migrated_db, "GRANT INSERT ON public.runs TO platform_worker")

    # Run once and in order, as they are printed: none may be refused.
    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _gaps(migrated_db) == []
    _assert_the_listed_privileges_only(_acl_snapshot(migrated_db, WORKER))
    assert not scalar(
        migrated_db.owner,
        "SELECT has_column_privilege('platform_probe', 'public.runs', 'status', 'INSERT')",
    )


def test_create_on_the_database_with_a_grant_option_is_revoked_with_what_it_passed_on(
    migrated_db: DbEnv,
) -> None:
    database = migrated_db.database
    _owner_executes(
        migrated_db,
        f"GRANT CREATE ON DATABASE {database} TO platform_worker WITH GRANT OPTION",
    )
    with connect(migrated_db.worker) as connection:
        run_sql(connection, f"GRANT CREATE ON DATABASE {database} TO platform_probe")

    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (WORKER, runtime_grants.DATABASE),
        (PROBE, runtime_grants.OTHER_GRANTORS),
    ]
    printed = _repair(migrated_db)
    assert printed == [f"REVOKE CREATE ON DATABASE {database} FROM {WORKER} CASCADE"]

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []


def test_create_on_a_database_of_another_owner_is_named_and_not_printed(
    migrated_db: DbEnv,
) -> None:
    database = migrated_db.database
    with _other_role(migrated_db) as other:
        # The new owner takes the old owner's database privileges with it.
        _superuser_executes(
            migrated_db,
            f'ALTER DATABASE "{database}" OWNER TO "{other}"',
            f'GRANT CONNECT ON DATABASE "{database}" TO platform',
            f'GRANT CREATE ON DATABASE "{database}" TO {WORKER}',
        )
        try:
            assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
                (WORKER, runtime_grants.OTHER_OWNERS)
            ]
            assert _repair(migrated_db) == []
        finally:
            _superuser_executes(
                migrated_db, f'ALTER DATABASE "{database}" OWNER TO platform'
            )
    _owner_executes(migrated_db, f"REVOKE CREATE ON DATABASE {database} FROM {WORKER}")
    assert _gaps(migrated_db) == []


@pytest.fixture
def pending_role(migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """A role that a revision the database lacks introduces, and that exists."""
    with _renamed_role(
        migrated_db, monkeypatch, "PLATFORM_EXTRA_ROLE", "grants_pending"
    ) as role:
        monkeypatch.setattr(
            helpers,
            "RUNTIME_ROLES",
            (
                *helpers.RUNTIME_ROLES,
                helpers.RuntimeRole(
                    "extra_role", "PLATFORM_EXTRA_ROLE", role, revision=NEXT
                ),
            ),
        )
        yield role


@pytest.mark.parametrize(
    ("setup", "revert", "kind"),
    [
        (
            'GRANT "{group}" TO "{role}"',
            'REVOKE "{group}" FROM "{role}"',
            runtime_grants.MEMBERSHIP,
        ),
        (
            'CREATE SCHEMA access_s AUTHORIZATION "{role}"',
            "DROP SCHEMA access_s",
            runtime_grants.OWNERSHIP,
        ),
        (
            'GRANT CREATE ON DATABASE "{database}" TO "{role}"',
            'REVOKE CREATE ON DATABASE "{database}" FROM "{role}"',
            runtime_grants.DATABASE,
        ),
    ],
)
def test_a_role_that_a_later_revision_introduces_is_held_to_what_the_probe_role_gets(
    migrated_db: DbEnv, pending_role: str, setup: str, revert: str, kind: str
) -> None:
    with _group(migrated_db) as group:
        names = {"role": pending_role, "group": group, "database": migrated_db.database}
        assert _gaps(migrated_db, stored=True) == []
        _superuser_executes(migrated_db, setup.format(**names))

        assert [(gap.role, gap.kind) for gap in _gaps(migrated_db, stored=True)] == [
            (pending_role, kind)
        ]

        _superuser_executes(migrated_db, revert.format(**names))

        assert _gaps(migrated_db, stored=True) == []


@contextmanager
def _other_role(env: DbEnv) -> Generator[str]:
    """A login role that no check looks at and that may use ``public``."""
    role = f"grants_other_{uuid.uuid4().hex[:8]}"
    _superuser_executes(
        env,
        f'CREATE ROLE "{role}" LOGIN',
        f'GRANT CONNECT ON DATABASE "{env.database}" TO "{role}"',
        f'GRANT USAGE ON SCHEMA public TO "{role}"',
    )
    try:
        yield role
    finally:
        _superuser_executes(env, f'DROP OWNED BY "{role}"', f'DROP ROLE "{role}"')


def test_a_grant_option_passed_on_from_a_table_to_a_column_is_removed_as_the_readme_says(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db, f"GRANT SELECT ON public.users TO {WORKER} WITH GRANT OPTION"
    )
    with connect(migrated_db.worker) as connection:
        run_sql(connection, f"GRANT SELECT (login) ON public.users TO {PROBE}")
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (WORKER, TABLE_KIND),
        (PROBE, runtime_grants.OTHER_GRANTORS),
    ]
    message = _refused(migrated_db, PROBE, runtime_grants.OTHER_GRANTORS)
    assert "run any printed statements first" in message
    printed = _repair(migrated_db)
    assert printed == [f"REVOKE SELECT ON TABLE public.users FROM {WORKER} CASCADE"]

    _owner_executes(migrated_db, *printed)

    # What the worker passed on for a column does not go with the table option.
    assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
        (PROBE, runtime_grants.OTHER_GRANTORS)
    ]
    assert _repair(migrated_db) == []

    _owner_executes(
        migrated_db,
        f"GRANT SELECT (login) ON public.users TO {WORKER} WITH GRANT OPTION",
        f"REVOKE SELECT (login) ON public.users FROM {WORKER} CASCADE",
    )

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_a_grant_of_a_role_that_no_check_looks_at_is_named_and_not_printed(
    migrated_db: DbEnv,
) -> None:
    with _other_role(migrated_db) as other:
        _owner_executes(
            migrated_db, f'GRANT SELECT ON public.users TO "{other}" WITH GRANT OPTION'
        )
        with connect(migrated_db.owner, user=other) as connection:
            run_sql(connection, f"GRANT SELECT ON public.users TO {WORKER}")

        message = _refused(migrated_db, WORKER, runtime_grants.OTHER_GRANTORS)

        assert "run any printed statements first" in message
        assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
            (WORKER, runtime_grants.OTHER_GRANTORS)
        ]
        assert _repair(migrated_db) == []

        _owner_executes(
            migrated_db, f'REVOKE SELECT ON public.users FROM "{other}" CASCADE'
        )

        assert _gaps(migrated_db) == []
        assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


@pytest.mark.parametrize(
    ("privilege", "option"),
    [
        ("EXECUTE ON FUNCTION public.access_f()", ""),
        # The worker is owed the privilege, but not the grant option.
        ("SELECT ON public.runs", " WITH GRANT OPTION"),
    ],
)
def test_what_another_role_granted_is_refused_for_every_kind_of_privilege(
    migrated_db: DbEnv, privilege: str, option: str
) -> None:
    with _other_role(migrated_db) as other:
        _owner_executes(
            migrated_db,
            "CREATE FUNCTION public.access_f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
            "REVOKE EXECUTE ON FUNCTION public.access_f() FROM PUBLIC",
            f'GRANT {privilege} TO "{other}" WITH GRANT OPTION',
        )
        assert _gaps(migrated_db) == []
        with connect(migrated_db.owner, user=other) as connection:
            run_sql(connection, f"GRANT {privilege} TO {WORKER}{option}")

        assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
            (WORKER, runtime_grants.OTHER_GRANTORS)
        ]
        assert _repair(migrated_db) == []


def test_only_the_part_the_owner_granted_is_revoked(migrated_db: DbEnv) -> None:
    """One privilege, granted by the owner and by another role."""
    with _other_role(migrated_db) as other:
        _owner_executes(
            migrated_db,
            f'GRANT SELECT ON public.users TO "{other}" WITH GRANT OPTION',
            f"GRANT SELECT ON public.users TO {WORKER}",
        )
        with connect(migrated_db.owner, user=other) as connection:
            run_sql(connection, f"GRANT SELECT ON public.users TO {WORKER}")
        assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
            (WORKER, TABLE_KIND),
            (WORKER, runtime_grants.OTHER_GRANTORS),
        ]
        printed = _repair(migrated_db)
        assert printed == [f"REVOKE SELECT ON TABLE public.users FROM {WORKER}"]

        _owner_executes(migrated_db, *printed)

        # The grant of the other role keeps the worker's access.
        assert _has(migrated_db, WORKER, "users", "SELECT")
        assert [(gap.role, gap.kind) for gap in _gaps(migrated_db)] == [
            (WORKER, runtime_grants.OTHER_GRANTORS)
        ]
        assert _repair(migrated_db) == []


def test_a_probe_role_creates_a_large_object_and_default_privileges_freely(
    migrated_db: DbEnv,
) -> None:
    """Any login can create both, so neither counts as an object the probe owns."""
    with connect(migrated_db.probe) as connection:
        run_sql(connection, "SELECT lo_create(0)")
        run_sql(
            connection,
            f"ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO {APP}",
        )
    assert (
        scalar(
            migrated_db.owner,
            "SELECT count(*) FROM pg_shdepend d WHERE d.deptype = 'o' AND d.refobjid = "
            f"'{PROBE}'::regrole AND d.classid IN ('pg_largeobject'::regclass, "
            "'pg_default_acl'::regclass)",
        )
        == 2
    )

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_names_with_a_percent_sign_are_printed_as_they_are(migrated_db: DbEnv) -> None:
    _owner_executes(
        migrated_db,
        'CREATE TABLE public."Odd%t" ("c%d" int, "Select" int)',
        f'GRANT SELECT ON public."Odd%t" TO {WORKER}',
        f'GRANT UPDATE ("c%d") ON public."Odd%t" TO {WORKER}',
    )

    printed = _repair(migrated_db)

    assert printed == [
        f'REVOKE UPDATE ("c%d") ON TABLE public."Odd%t" FROM {WORKER}',
        f'REVOKE SELECT ON TABLE public."Odd%t" FROM {WORKER}',
    ]
    _owner_executes(migrated_db, *printed)
    assert _gaps(migrated_db) == []


@pytest.mark.parametrize(
    ("setup", "grant", "revoke"),
    [
        (
            [
                (
                    "CREATE FUNCTION public.access_sf(int, int) RETURNS int "
                    "LANGUAGE sql AS 'SELECT 1'"
                ),
                (
                    "CREATE FUNCTION public.access_ff(int, float8) RETURNS int "
                    "LANGUAGE sql AS 'SELECT 1'"
                ),
                (
                    "CREATE AGGREGATE public.access_osa(float8 ORDER BY int) "
                    "(sfunc = public.access_sf, stype = int, finalfunc = public.access_ff)"
                ),
            ],
            "GRANT EXECUTE ON FUNCTION public.access_osa(float8, int) TO {role}",
            (
                "REVOKE EXECUTE ON ROUTINE "
                "public.access_osa(IN pg_catalog.float8, IN pg_catalog.int4)"
                " FROM {role}"
            ),
        ),
        (
            [
                (
                    "CREATE PROCEDURE public.access_po(a int, OUT b int) "
                    "LANGUAGE plpgsql AS 'BEGIN b := a; END'"
                )
            ],
            "GRANT EXECUTE ON PROCEDURE public.access_po(int) TO {role}",
            (
                "REVOKE EXECUTE ON ROUTINE "
                "public.access_po(IN pg_catalog.int4, OUT pg_catalog.int4) FROM {role}"
            ),
        ),
    ],
)
def test_a_signature_is_printed_the_way_revoke_reads_it(
    migrated_db: DbEnv, setup: list[str], grant: str, revoke: str
) -> None:
    _owner_executes(migrated_db, *setup, grant.format(role=WORKER))

    printed = _repair(migrated_db)

    assert printed == [revoke.format(role=WORKER)]
    _owner_executes(migrated_db, *printed)
    assert _gaps(migrated_db) == []


def _gaps_uncommitted(env: DbEnv, *statements: str) -> list[runtime_grants.GrantGap]:
    """The gaps while ``statements`` are not committed.

    For what a superuser sets for the whole cluster: no other test sees it.
    """
    engine = create_sync(env.superuser)
    try:
        with engine.connect() as connection:
            for statement in statements:
                connection.execute(text(statement))
            connection.execute(text(f'SET LOCAL ROLE "{env.owner["PGUSER"]}"'))
            gaps = runtime_grants.find_gaps(connection)
            connection.rollback()
            return gaps
    finally:
        engine.dispose()


def _kinds(gaps: list[runtime_grants.GrantGap]) -> list[tuple[str, str]]:
    return [(gap.role, gap.kind) for gap in gaps]


# --- Role attributes ------------------------------------------------------------------

_ATTRIBUTES = ["SUPERUSER", "BYPASSRLS", "CREATEROLE", "CREATEDB", "REPLICATION"]


@pytest.mark.parametrize("attribute", _ATTRIBUTES)
def test_a_role_attribute_that_reaches_beyond_the_grants_is_refused(
    fresh_db: DbEnv, checked_role: str, attribute: str
) -> None:
    _upgrade(fresh_db)
    _superuser_executes(fresh_db, f'ALTER ROLE "{checked_role}" {attribute}')

    message = _refused(fresh_db, checked_role, runtime_grants.ATTRIBUTES)

    assert "repair_statements prints no statement" in message
    assert _kinds(_gaps(fresh_db)) == [(checked_role, runtime_grants.ATTRIBUTES)]
    assert _repair(fresh_db) == []

    _superuser_executes(fresh_db, f'ALTER ROLE "{checked_role}" NO{attribute}')

    assert _gaps(fresh_db) == []
    assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_several_attributes_of_one_role_are_one_difference_each(
    fresh_db: DbEnv, checked_role: str
) -> None:
    _upgrade(fresh_db)
    _superuser_executes(fresh_db, f'ALTER ROLE "{checked_role}" CREATEDB CREATEROLE')

    (gap,) = _gaps(fresh_db)

    assert (gap.role, gap.kind, gap.count) == (
        checked_role,
        runtime_grants.ATTRIBUTES,
        2,
    )


def test_a_role_that_cannot_log_in_has_no_extra_access(
    fresh_db: DbEnv, checked_role: str
) -> None:
    _upgrade(fresh_db)
    _superuser_executes(fresh_db, f'ALTER ROLE "{checked_role}" NOLOGIN')

    assert _gaps(fresh_db) == []


def test_the_wide_role_is_not_held_to_its_attributes(
    fresh_db: DbEnv, renamed_app_role: str
) -> None:
    _upgrade(fresh_db)
    _superuser_executes(fresh_db, f'ALTER ROLE "{renamed_app_role}" CREATEDB')

    assert _gaps(fresh_db) == []


def test_a_role_of_a_later_revision_is_refused_for_an_attribute(
    migrated_db: DbEnv, pending_role: str
) -> None:
    _superuser_executes(migrated_db, f'ALTER ROLE "{pending_role}" CREATEROLE')

    assert _kinds(_gaps(migrated_db, stored=True)) == [
        (pending_role, runtime_grants.ATTRIBUTES)
    ]


# --- Settings that switch triggers off -------------------------------------------------


@pytest.mark.parametrize(
    "setting",
    [
        "ALTER ROLE {role} SET session_replication_role = replica",
        "ALTER ROLE {role} IN DATABASE {database} SET session_replication_role = replica",
        "ALTER ROLE {role} SET session_replication_role = local",
        "ALTER ROLE ALL IN DATABASE {database} SET session_replication_role = replica",
        "ALTER DATABASE {database} SET session_replication_role = replica",
    ],
)
def test_a_startup_setting_that_switches_triggers_off_is_refused(
    fresh_db: DbEnv, checked_role: str, setting: str
) -> None:
    _upgrade(fresh_db)
    names = {"role": f'"{checked_role}"', "database": f'"{fresh_db.database}"'}
    _superuser_executes(fresh_db, setting.format(**names))
    # A session of the role really starts with it.
    assert scalar(
        fresh_db.owner, "SHOW session_replication_role", user=checked_role
    ) in {
        "replica",
        "local",
    }

    message = _refused(fresh_db, checked_role, runtime_grants.SETTINGS)

    assert "repair_statements prints no statement" in message
    kinds = _kinds(_gaps(fresh_db))
    # A setting for every role of the database reaches the probe role too.
    assert (checked_role, runtime_grants.SETTINGS) in kinds
    assert {kind for _, kind in kinds} == {runtime_grants.SETTINGS}
    assert _repair(fresh_db) == []

    _superuser_executes(
        fresh_db, setting.format(**names).replace(" SET ", " RESET ").split(" = ")[0]
    )

    assert _gaps(fresh_db) == []


@pytest.mark.parametrize(
    "setting",
    [
        "ALTER ROLE {role} SET session_replication_role = origin",
        "ALTER ROLE {role} SET work_mem = '8MB'",
        "ALTER ROLE {role} IN DATABASE {other} SET session_replication_role = replica",
    ],
)
def test_a_setting_that_leaves_the_triggers_on_is_not_refused(
    fresh_db: DbEnv, scratch_db: DbEnv, checked_role: str, setting: str
) -> None:
    _upgrade(fresh_db)
    names = {"role": f'"{checked_role}"', "other": f'"{scratch_db.database}"'}

    _superuser_executes(fresh_db, setting.format(**names))

    assert _gaps(fresh_db) == []


def test_a_setting_for_every_role_of_the_cluster_is_refused_for_each_checked_role(
    migrated_db: DbEnv,
) -> None:
    gaps = _gaps_uncommitted(
        migrated_db, "ALTER ROLE ALL SET session_replication_role = replica"
    )

    assert _kinds(gaps) == [
        (WORKER, runtime_grants.SETTINGS),
        (PROBE, runtime_grants.SETTINGS),
    ]


def test_a_parameter_that_public_may_set_is_refused_once(migrated_db: DbEnv) -> None:
    gaps = _gaps_uncommitted(
        migrated_db, "GRANT SET ON PARAMETER session_replication_role TO PUBLIC"
    )

    assert _kinds(gaps) == [(_PUBLIC, runtime_grants.UNCOMPARED)]


# --- A grant by name that no other query compares --------------------------------------

_OUTSIDE = [
    (
        "CREATE SCHEMA out_s",
        "GRANT USAGE ON SCHEMA out_s TO {role}",
        "REVOKE USAGE ON SCHEMA out_s FROM {role}",
    ),
    (
        "CREATE SCHEMA out_s; CREATE TABLE out_s.t (a int)",
        "GRANT SELECT ON out_s.t TO {role}",
        "REVOKE SELECT ON out_s.t FROM {role}",
    ),
    (
        "CREATE SCHEMA out_s; CREATE TABLE out_s.t (a int)",
        "GRANT SELECT (a) ON out_s.t TO {role}",
        "REVOKE SELECT (a) ON out_s.t FROM {role}",
    ),
    (
        (
            "CREATE SCHEMA out_s; "
            "CREATE FUNCTION out_s.f() RETURNS int LANGUAGE sql AS 'SELECT 1'"
        ),
        "GRANT EXECUTE ON FUNCTION out_s.f() TO {role}",
        "REVOKE EXECUTE ON FUNCTION out_s.f() FROM {role}",
    ),
    (
        "SELECT 1",
        "GRANT EXECUTE ON FUNCTION pg_catalog.pg_ls_dir(text) TO {role}",
        "REVOKE EXECUTE ON FUNCTION pg_catalog.pg_ls_dir(text) FROM {role}",
    ),
    (
        "SELECT 1",
        "GRANT USAGE ON SCHEMA pg_catalog TO {role}",
        "REVOKE USAGE ON SCHEMA pg_catalog FROM {role}",
    ),
    (
        "CREATE TYPE public.out_ty AS ENUM ('a')",
        "GRANT USAGE ON TYPE public.out_ty TO {role}",
        "REVOKE USAGE ON TYPE public.out_ty FROM {role}",
    ),
    (
        "SELECT 1",
        "GRANT USAGE ON LANGUAGE plpgsql TO {role}",
        "REVOKE USAGE ON LANGUAGE plpgsql FROM {role}",
    ),
    (
        "CREATE SCHEMA out_s",
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA out_s "
            "GRANT SELECT ON TABLES TO {role}"
        ),
        (
            "ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA out_s "
            "REVOKE SELECT ON TABLES FROM {role}"
        ),
    ),
    (
        "SELECT 1",
        "ALTER DEFAULT PRIVILEGES FOR ROLE platform GRANT USAGE ON TYPES TO {role}",
        "ALTER DEFAULT PRIVILEGES FOR ROLE platform REVOKE USAGE ON TYPES FROM {role}",
    ),
]


@pytest.mark.parametrize(("setup", "grant", "revoke"), _OUTSIDE)
def test_a_grant_by_name_that_nothing_else_compares_is_refused(
    fresh_db: DbEnv, checked_role: str, setup: str, grant: str, revoke: str
) -> None:
    _upgrade(fresh_db)
    role = f'"{checked_role}"'
    _superuser_executes(fresh_db, *setup.split("; "), grant.format(role=role))
    # The server records the grant, which is what the check reads.
    assert scalar(
        fresh_db.superuser,
        "SELECT count(*) FROM pg_shdepend AS d WHERE d.deptype = 'a' "
        f"AND d.refobjid = '{role}'::regrole "
        "AND d.dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))",
    )

    message = _refused(fresh_db, checked_role, runtime_grants.UNCOMPARED)

    assert "repair_statements prints no statement" in message
    assert _kinds(_gaps(fresh_db)) == [(checked_role, runtime_grants.UNCOMPARED)]
    assert _repair(fresh_db) == []

    _superuser_executes(fresh_db, revoke.format(role=role))

    assert _gaps(fresh_db) == []


@pytest.mark.parametrize("role", [WORKER, PROBE])
@pytest.mark.parametrize(
    "target", ["SET ON PARAMETER work_mem", "CREATE ON TABLESPACE pg_default"]
)
def test_a_grant_on_a_parameter_or_a_tablespace_is_refused(
    migrated_db: DbEnv, role: str, target: str
) -> None:
    gaps = _gaps_uncommitted(migrated_db, f"GRANT {target} TO {role}")

    assert _kinds(gaps) == [(role, runtime_grants.UNCOMPARED)]


@pytest.mark.parametrize("role", [WORKER, PROBE])
def test_a_grant_on_a_large_object_of_the_owner_is_refused(
    migrated_db: DbEnv, role: str
) -> None:
    with connect(migrated_db.owner) as connection:
        (oid,) = run_sql(connection, "SELECT lo_create(0)").fetchone() or (0,)
        run_sql(connection, f"GRANT SELECT ON LARGE OBJECT {oid} TO {role}")

    assert _kinds(_gaps(migrated_db)) == [(role, runtime_grants.UNCOMPARED)]


def test_a_grant_by_name_that_nothing_else_compares_counts_each_object(
    fresh_db: DbEnv, checked_role: str
) -> None:
    _upgrade(fresh_db)
    role = f'"{checked_role}"'
    _superuser_executes(
        fresh_db,
        "CREATE SCHEMA out_s",
        "CREATE TYPE out_s.ty AS ENUM ('a')",
        f"GRANT USAGE ON SCHEMA out_s TO {role}",
        f"GRANT USAGE ON LANGUAGE plpgsql TO {role}",
        f"GRANT USAGE ON TYPE out_s.ty TO {role}",
    )

    (gap,) = _gaps(fresh_db)

    assert (gap.kind, gap.count) == (runtime_grants.UNCOMPARED, 3)


def test_a_grant_by_name_that_nothing_else_compares_is_refused_for_a_later_role(
    migrated_db: DbEnv, pending_role: str
) -> None:
    _superuser_executes(
        migrated_db, f'GRANT USAGE ON LANGUAGE plpgsql TO "{pending_role}"'
    )

    assert _kinds(_gaps(migrated_db, stored=True)) == [
        (pending_role, runtime_grants.UNCOMPARED)
    ]


def test_the_wide_role_is_not_held_to_a_grant_that_nothing_else_compares(
    fresh_db: DbEnv, renamed_app_role: str
) -> None:
    _upgrade(fresh_db)
    _superuser_executes(
        fresh_db, f'GRANT USAGE ON LANGUAGE plpgsql TO "{renamed_app_role}"'
    )

    assert _gaps(fresh_db) == []


def test_a_large_object_and_default_privileges_of_a_login_do_not_block_a_deploy(
    migrated_db: DbEnv,
) -> None:
    """Any login can create them and name the worker or the probe role in them."""
    with connect(migrated_db.probe) as connection:
        (oid,) = run_sql(connection, "SELECT lo_create(0)").fetchone() or (0,)
        run_sql(connection, f"GRANT SELECT ON LARGE OBJECT {oid} TO {WORKER}")
        run_sql(
            connection, f"ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO {WORKER}"
        )
        # Kinds of object that the check of the owner's default privileges does not read.
        run_sql(
            connection, f"ALTER DEFAULT PRIVILEGES GRANT USAGE ON TYPES TO {WORKER}"
        )
        run_sql(
            connection, f"ALTER DEFAULT PRIVILEGES GRANT USAGE ON SCHEMAS TO {WORKER}"
        )
    with connect(migrated_db.worker) as connection:
        (oid,) = run_sql(connection, "SELECT lo_create(0)").fetchone() or (0,)
        run_sql(connection, f"GRANT SELECT ON LARGE OBJECT {oid} TO {PROBE}")
        run_sql(
            connection, f"ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO {PROBE}"
        )
    # The server does record them as grants to the two roles.
    assert (
        scalar(
            migrated_db.superuser,
            "SELECT count(DISTINCT d.classid::regclass::text) FROM pg_shdepend AS d "
            "WHERE d.deptype = 'a' AND d.refobjid IN ('platform_worker'::regrole, "
            "'platform_probe'::regrole) AND d.classid IN "
            "('pg_largeobject'::regclass, 'pg_default_acl'::regclass)",
        )
        == 2
    )

    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


# --- The database and the schema public ------------------------------------------------


@pytest.mark.parametrize("role", [WORKER, PROBE])
@pytest.mark.parametrize(
    ("revoke", "restore"),
    [
        (
            "REVOKE CONNECT ON DATABASE {database} FROM {role}",
            "GRANT CONNECT ON DATABASE {database} TO {role}",
        ),
        (
            "REVOKE USAGE ON SCHEMA public FROM {role}",
            "GRANT USAGE ON SCHEMA public TO {role}",
        ),
    ],
)
def test_connect_on_the_database_and_usage_on_the_schema_are_expected(
    migrated_db: DbEnv, role: str, revoke: str, restore: str
) -> None:
    names = {"role": role, "database": migrated_db.database}
    _owner_executes(migrated_db, revoke.format(**names))

    assert _kinds(_gaps(migrated_db)) == [(role, runtime_grants.DATABASE)]
    printed = _repair(migrated_db)
    assert printed == [restore.format(**names)]

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []


_EXTRA = [
    (
        (WORKER, PROBE, _PUBLIC),
        "GRANT TEMPORARY ON DATABASE {database} TO {role}",
        "REVOKE TEMPORARY ON DATABASE {database} FROM {role}",
    ),
    (
        (WORKER, PROBE, _PUBLIC),
        "GRANT CREATE ON SCHEMA public TO {role}",
        "REVOKE CREATE ON SCHEMA public FROM {role}",
    ),
    (
        (WORKER, PROBE),
        "GRANT USAGE ON SCHEMA public TO {role} WITH GRANT OPTION",
        "REVOKE GRANT OPTION FOR USAGE ON SCHEMA public FROM {role} CASCADE",
    ),
    (
        (WORKER, PROBE),
        "GRANT CONNECT ON DATABASE {database} TO {role} WITH GRANT OPTION",
        "REVOKE GRANT OPTION FOR CONNECT ON DATABASE {database} FROM {role} CASCADE",
    ),
    (
        (_PUBLIC,),
        "GRANT CONNECT ON DATABASE {database} TO {role}",
        "REVOKE CONNECT ON DATABASE {database} FROM {role}",
    ),
]


@pytest.mark.parametrize(
    ("role", "grant", "revoke"),
    [
        pytest.param(role, grant, revoke, id=f"{role}-{index}")
        for index, (roles, grant, revoke) in enumerate(_EXTRA)
        for role in roles
    ],
)
def test_any_other_privilege_on_the_database_or_the_schema_is_revoked(
    migrated_db: DbEnv, role: str, grant: str, revoke: str
) -> None:
    names = {"role": role, "database": migrated_db.database}
    _owner_executes(migrated_db, grant.format(**names))

    assert _kinds(_gaps(migrated_db)) == [(role, runtime_grants.DATABASE)]
    printed = _repair(migrated_db)
    assert printed == [revoke.format(**names)]

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []


def test_public_may_use_the_schema_but_is_not_owed_it(migrated_db: DbEnv) -> None:
    _owner_executes(migrated_db, "REVOKE USAGE ON SCHEMA public FROM PUBLIC")
    assert _gaps(migrated_db) == []

    _owner_executes(migrated_db, "GRANT USAGE ON SCHEMA public TO PUBLIC")
    assert _gaps(migrated_db) == []


def test_the_owner_grants_on_the_schema_public_through_the_role_that_owns_it(
    migrated_db: DbEnv,
) -> None:
    """The schema belongs to pg_database_owner, and the grantor recorded is that role."""
    _owner_executes(migrated_db, f"GRANT CREATE ON SCHEMA public TO {WORKER}")
    grantor = scalar(
        migrated_db.owner,
        "SELECT a.grantor::regrole::text FROM pg_namespace AS n, "
        "aclexplode(n.nspacl) AS a WHERE n.nspname = 'public' "
        f"AND a.grantee = '{WORKER}'::regrole AND a.privilege_type = 'CREATE'",
    )

    assert grantor == "pg_database_owner"
    assert _repair(migrated_db) == [f"REVOKE CREATE ON SCHEMA public FROM {WORKER}"]


def test_a_privilege_on_the_database_that_another_role_granted_is_named_and_not_printed(
    migrated_db: DbEnv,
) -> None:
    database = migrated_db.database
    with _other_role(migrated_db) as other:
        _owner_executes(
            migrated_db,
            f'GRANT TEMPORARY ON DATABASE {database} TO "{other}" WITH GRANT OPTION',
        )
        with connect(migrated_db.owner, user=other) as connection:
            run_sql(connection, f"GRANT TEMPORARY ON DATABASE {database} TO {WORKER}")

        # The run revokes what the owner granted and leaves this.
        message = _refused(migrated_db, WORKER, runtime_grants.OTHER_GRANTORS)

        assert "run any printed statements first" in message
        assert _kinds(_gaps(migrated_db)) == [(WORKER, runtime_grants.OTHER_GRANTORS)]
        assert _repair(migrated_db) == []

        _owner_executes(
            migrated_db,
            f'REVOKE TEMPORARY ON DATABASE {database} FROM "{other}" CASCADE',
        )

        assert _gaps(migrated_db) == []


def test_a_role_of_a_later_revision_may_lack_connect_and_usage_but_not_hold_more(
    migrated_db: DbEnv, pending_role: str
) -> None:
    assert _gaps(migrated_db, stored=True) == []
    _owner_executes(
        migrated_db,
        f'GRANT TEMPORARY ON DATABASE {migrated_db.database} TO "{pending_role}"',
    )

    assert _kinds(_gaps(migrated_db, stored=True)) == [
        (pending_role, runtime_grants.DATABASE)
    ]


def test_the_runner_revokes_what_a_runtime_role_passed_on(migrated_db: DbEnv) -> None:
    database = migrated_db.database
    _owner_executes(
        migrated_db,
        f"GRANT TEMPORARY ON DATABASE {database} TO {WORKER} WITH GRANT OPTION",
        f"GRANT CREATE ON SCHEMA public TO {WORKER} WITH GRANT OPTION",
    )
    with connect(migrated_db.worker) as connection:
        run_sql(connection, f"GRANT TEMPORARY ON DATABASE {database} TO {PROBE}")
        run_sql(connection, f"GRANT CREATE ON SCHEMA public TO {PROBE}")

    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE

    for role in (WORKER, PROBE):
        assert not scalar(
            migrated_db.owner,
            f"SELECT has_database_privilege('{role}', current_database(), 'TEMPORARY')",
        )
        assert not scalar(
            migrated_db.owner,
            f"SELECT has_schema_privilege('{role}', 'public', 'CREATE')",
        )


# --- System columns ---------------------------------------------------------------------


@pytest.mark.parametrize("role", [WORKER, PROBE])
def test_a_grant_on_a_system_column_is_refused_and_revoked(
    migrated_db: DbEnv, role: str
) -> None:
    _owner_executes(migrated_db, f"GRANT SELECT (ctid) ON public.credentials TO {role}")

    assert _kinds(_gaps(migrated_db)) == [(role, runtime_grants.COLUMNS)]
    printed = _repair(migrated_db)
    assert printed == [f"REVOKE SELECT (ctid) ON TABLE public.credentials FROM {role}"]

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []


# --- A CHECK function that belongs to an extension -------------------------------------


def test_a_check_function_of_an_extension_is_expected_for_nobody(
    migrated_db: DbEnv,
) -> None:
    if not _installable(migrated_db, "pg_trgm"):
        pytest.skip("the test server does not offer pg_trgm")
    # A trusted extension belongs to the superuser; the owner takes the function.
    _superuser_executes(
        migrated_db,
        "CREATE EXTENSION pg_trgm SCHEMA public",
        "ALTER FUNCTION public.similarity(text, text) OWNER TO platform",
    )
    _owner_executes(
        migrated_db,
        "CREATE TABLE public.access_chk "
        "(a text CHECK (public.similarity(a, 'x') >= 0))",
    )
    assert _gaps(migrated_db) == []
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE

    _owner_executes(
        migrated_db,
        f"GRANT EXECUTE ON FUNCTION public.similarity(text, text) TO {WORKER}",
    )

    assert _kinds(_gaps(migrated_db)) == [(WORKER, runtime_grants.FUNCTIONS)]
    assert _repair(migrated_db) == [
        (
            "REVOKE EXECUTE ON ROUTINE "
            f"public.similarity(IN pg_catalog.text, IN pg_catalog.text) FROM {WORKER}"
        )
    ]


# --- The last revision is rolled back with a refused check ------------------------------


def _stored(env: DbEnv) -> str | None:
    return scalar(env.owner, "SELECT version_num FROM public.alembic_version")


def test_a_refused_pending_revision_is_rolled_back_and_applies_after_the_repair(
    migrated_db: DbEnv, tmp_path: Path
) -> None:
    marker = "CREATE TABLE public.pending_marker (id int)"
    grant = f"GRANT SELECT ON public.pending_marker TO {WORKER}"

    result, hook = _upgrade_to_next(migrated_db, tmp_path, [marker, grant])

    assert isinstance(result, RuntimeGrantsError), result
    assert hook.calls == [(BASELINE, NEXT)]
    assert _stored(migrated_db) == BASELINE
    assert (
        scalar(migrated_db.owner, "SELECT to_regclass('public.pending_marker')") is None
    )

    result, _ = _upgrade_to_next(migrated_db, tmp_path, [marker])

    assert isinstance(result, migrate.UpgradeResult), result
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert _stored(migrated_db) == NEXT
    assert scalar(migrated_db.owner, "SELECT to_regclass('public.pending_marker')")


def _drift_for_a_fresh_install(env: DbEnv, role: str, verb: str) -> None:
    """Default privileges that only the check after the DDL sees, for a new database."""
    _owner_executes(
        env,
        f"ALTER DEFAULT PRIVILEGES FOR ROLE platform IN SCHEMA public {verb} SELECT "
        f'ON TABLES {"TO" if verb == "GRANT" else "FROM"} "{role}"',
    )


def test_a_refused_fresh_install_leaves_nothing_behind_and_installs_after_the_repair(
    fresh_db: DbEnv, renamed_worker_role: str
) -> None:
    _drift_for_a_fresh_install(fresh_db, renamed_worker_role, "GRANT")

    with pytest.raises(RuntimeGrantsError):
        _upgrade(fresh_db)

    assert not scalar(
        fresh_db.owner,
        "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace "
        "AND relkind = 'r'",
    )

    _drift_for_a_fresh_install(fresh_db, renamed_worker_role, "REVOKE")

    assert _upgrade(fresh_db).outcome is UpgradeOutcome.FRESH_INSTALL
    assert _stored(fresh_db) == packaged_head()


def test_a_direct_alembic_upgrade_is_refused_in_its_last_revision_too(
    fresh_db: DbEnv, renamed_worker_role: str
) -> None:
    _drift_for_a_fresh_install(fresh_db, renamed_worker_role, "GRANT")
    config = migrate.alembic_config()
    config.attributes["environ"] = fresh_db.owner

    with pytest.raises(RuntimeGrantsError):
        alembic.command.upgrade(config, "head")

    assert not scalar(
        fresh_db.owner,
        "SELECT count(*) FROM pg_class WHERE relnamespace = 'public'::regnamespace "
        "AND relkind = 'r' AND relname <> 'alembic_version'",
    )


# --- Routine signatures ------------------------------------------------------------------


def test_a_signature_is_printed_without_the_search_path(migrated_db: DbEnv) -> None:
    """Two overloads whose argument types have one name in two schemas."""
    _owner_executes(
        migrated_db,
        "CREATE SCHEMA ov",
        "CREATE TYPE ov.dup AS ENUM ('a')",
        "CREATE TYPE public.dup AS ENUM ('a')",
        "CREATE FUNCTION public.access_ov(x public.dup) RETURNS int "
        "LANGUAGE sql AS 'SELECT 1'",
        "CREATE FUNCTION public.access_ov(x ov.dup) RETURNS int "
        "LANGUAGE sql AS 'SELECT 1'",
        "REVOKE EXECUTE ON FUNCTION public.access_ov(public.dup) FROM PUBLIC",
        "REVOKE EXECUTE ON FUNCTION public.access_ov(ov.dup) FROM PUBLIC",
        f"GRANT EXECUTE ON FUNCTION public.access_ov(public.dup) TO {WORKER}",
        f"GRANT EXECUTE ON FUNCTION public.access_ov(ov.dup) TO {WORKER}",
    )

    assert _repair(migrated_db) == [
        f"REVOKE EXECUTE ON ROUTINE public.access_ov(IN ov.dup) FROM {WORKER}",
        f"REVOKE EXECUTE ON ROUTINE public.access_ov(IN public.dup) FROM {WORKER}",
    ]


def test_the_check_leaves_the_search_path_of_its_caller_alone(
    migrated_db: DbEnv,
) -> None:
    """A value that the caller set for one transaction still ends with it."""
    engine = create_sync(migrated_db.owner)
    show = text("SHOW search_path")
    try:
        with engine.connect() as connection:
            before = connection.execute(show).scalar_one()
            connection.commit()
            connection.execute(text("SET LOCAL search_path = pg_catalog, public"))

            runtime_grants.repair_statements(connection)

            assert connection.execute(show).scalar_one() == "pg_catalog, public"
            connection.commit()
            assert connection.execute(show).scalar_one() == before
    finally:
        engine.dispose()


def test_a_procedure_that_differs_from_another_in_an_out_argument_is_named_exactly(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        "CREATE PROCEDURE public.access_q(a int, b int) LANGUAGE sql AS 'SELECT 1'",
        "CREATE PROCEDURE public.access_q(a int, OUT b int) LANGUAGE sql AS 'SELECT 1'",
        "REVOKE EXECUTE ON PROCEDURE public.access_q(IN int, IN int) FROM PUBLIC",
        "REVOKE EXECUTE ON PROCEDURE public.access_q(IN int, OUT int) FROM PUBLIC",
        f"GRANT EXECUTE ON PROCEDURE public.access_q(IN int, OUT int) TO {WORKER}",
    )
    printed = _repair(migrated_db)
    assert printed == [
        (
            "REVOKE EXECUTE ON ROUTINE "
            "public.access_q(IN pg_catalog.int4, OUT pg_catalog.int4) "
            f"FROM {WORKER}"
        )
    ]

    _owner_executes(migrated_db, *printed)

    assert _gaps(migrated_db) == []


def test_repair_qualifies_pg_catalog_types_under_shadowing_search_path(
    migrated_db: DbEnv,
) -> None:
    """With ``search_path = shadow, pg_catalog``, a ``REVOKE`` for
    ``public.s(pg_catalog.text)`` must not resolve to ``shadow.text``."""
    _owner_executes(
        migrated_db,
        "CREATE SCHEMA shadow",
        "CREATE TYPE shadow.text AS ENUM ('a')",
        "CREATE FUNCTION public.access_s(x pg_catalog.text) RETURNS int "
        "LANGUAGE sql AS 'SELECT 1'",
        "CREATE FUNCTION public.access_s(x shadow.text) RETURNS int "
        "LANGUAGE sql AS 'SELECT 2'",
        "REVOKE EXECUTE ON FUNCTION public.access_s(pg_catalog.text) FROM PUBLIC",
        "REVOKE EXECUTE ON FUNCTION public.access_s(shadow.text) FROM PUBLIC",
        f"GRANT EXECUTE ON FUNCTION public.access_s(pg_catalog.text) TO {WORKER}",
    )

    printed = _repair(migrated_db)
    assert printed == [
        f"REVOKE EXECUTE ON ROUTINE public.access_s(IN pg_catalog.text) FROM {WORKER}"
    ]

    _owner_executes(migrated_db, "SET search_path = shadow, pg_catalog", *printed)
    assert _gaps(migrated_db) == []


def test_repair_disambiguates_function_from_out_parameter_procedure(
    migrated_db: DbEnv,
) -> None:
    """A function ``am(int)`` beside ``PROCEDURE am(OUT int)`` requires ``IN`` on
    the function signature so ``REVOKE ... ON ROUTINE`` is unambiguous."""
    _owner_executes(
        migrated_db,
        "CREATE FUNCTION public.access_am(x int) RETURNS int "
        "LANGUAGE sql AS 'SELECT x'",
        "CREATE PROCEDURE public.access_am(OUT x int) "
        "LANGUAGE plpgsql AS 'BEGIN x := 1; END'",
        "REVOKE EXECUTE ON FUNCTION public.access_am(IN int) FROM PUBLIC",
        "REVOKE EXECUTE ON PROCEDURE public.access_am(OUT int) FROM PUBLIC",
        f"GRANT EXECUTE ON FUNCTION public.access_am(IN int) TO {WORKER}",
    )

    printed = _repair(migrated_db)
    assert printed == [
        f"REVOKE EXECUTE ON ROUTINE public.access_am(IN pg_catalog.int4) FROM {WORKER}"
    ]

    _owner_executes(migrated_db, *printed)
    assert _gaps(migrated_db) == []


def test_a_revision_applied_over_a_healthy_role_keeps_passing(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    head = packaged_head()
    _upgrade(fresh_db)
    write_test_revision(
        tmp_path,
        "9102_ledger",
        head,
        [
            "CREATE TABLE public.ledger (id int)",
            "REVOKE UPDATE, DELETE, TRUNCATE ON public.ledger FROM platform_app",
            (
                "CREATE TRIGGER ledger_append_only BEFORE UPDATE OR DELETE ON public.ledger "
                "FOR EACH ROW EXECUTE FUNCTION public.agent_director_reject_mutation()"
            ),
        ],
    )

    result = migrate.upgrade(
        fresh_db.owner,
        lock_timeout_s=30,
        backup=NoopHook(),
        version_locations=[str(tmp_path)],
    )

    assert result.outcome is UpgradeOutcome.UPGRADED
    assert not _has(fresh_db, APP, "ledger", "DELETE")


def _repair(env: DbEnv) -> list[str]:
    engine = create_sync(env.owner)
    try:
        with engine.connect() as connection:
            return runtime_grants.repair_statements(connection)
    finally:
        engine.dispose()


def _trigger_state(env: DbEnv, table: str, trigger: str) -> str | None:
    return scalar(
        env.owner,
        "SELECT t.tgenabled::text FROM pg_trigger AS t "
        f"WHERE t.tgrelid = 'public.{table}'::regclass AND t.tgname = '{trigger}'",
    )


def test_the_lists_match_what_the_baseline_protected(
    frozen_registries: Any,
) -> None:
    assert set(helpers.APPEND_ONLY_TABLES) == set(frozen_registries.append_only_tables)
    delete_guarded = {
        table
        for table, trigger in frozen_registries.triggers
        if trigger == helpers.delete_guard_trigger(table)
    }
    assert set(helpers.DELETE_GUARDED_TABLES) == delete_guarded
    assert set(helpers.APPEND_ONLY_UPDATE_COLUMNS) <= set(helpers.APPEND_ONLY_TABLES)
    for table in (*helpers.APPEND_ONLY_TABLES, *helpers.DELETE_GUARDED_TABLES):
        for trigger in helpers.protection_triggers(table):
            assert (table, trigger) in frozen_registries.triggers


def test_a_table_outside_the_lists_has_no_protection_triggers() -> None:
    with pytest.raises(ValueError, match="neither append-only nor delete-guarded"):
        helpers.protection_triggers("users")


def test_a_dropped_trigger_with_update_and_delete_granted_is_refused(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        "DROP TRIGGER audit_events_append_only ON public.audit_events",
        "GRANT UPDATE, DELETE ON public.audit_events TO platform_app",
    )

    with pytest.raises(runtime_grants.ProtectionTriggerError) as refused:
        _upgrade(migrated_db)

    assert isinstance(refused.value, RuntimeGrantsError)
    message = str(refused.value)
    assert "audit_events" in message
    assert "audit_events_append_only" in message
    assert "missing" in message
    assert "A missing append-only trigger" in message
    # The listed table is append-only whichever triggers it has, so the grant
    # is a gap on its own too.
    assert [gap.kind for gap in _gaps(migrated_db)] == [TABLE_KIND]

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert (
        _trigger_state(migrated_db, "audit_events", "audit_events_append_only") == "O"
    )
    for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
        assert not _has(migrated_db, APP, "audit_events", privilege)
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


@pytest.mark.parametrize(
    ("table", "trigger"),
    [
        ("audit_events", "audit_events_append_only"),
        ("audit_events", "audit_events_append_only_truncate"),
        ("spec_artifacts", "spec_artifacts_append_only"),
        ("stratum_calibration_state", "stratum_calibration_state_delete_guard"),
        (
            "stratum_calibration_state",
            "stratum_calibration_state_delete_guard_truncate",
        ),
    ],
)
def test_a_missing_trigger_alone_is_refused_and_recreated_by_the_printed_statement(
    migrated_db: DbEnv, table: str, trigger: str
) -> None:
    _owner_executes(migrated_db, f"DROP TRIGGER {trigger} ON public.{table}")

    with pytest.raises(runtime_grants.ProtectionTriggerError) as refused:
        _upgrade(migrated_db)

    assert table in str(refused.value)
    assert trigger in str(refused.value)
    statements = _repair(migrated_db)
    assert len(statements) == 1
    assert statements[0].startswith(f"CREATE TRIGGER {trigger} ")

    _owner_executes(migrated_db, *statements)

    assert _trigger_state(migrated_db, table, trigger) == "O"
    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_a_recreated_update_guard_trigger_calls_the_table_guard_function(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db, "DROP TRIGGER spec_artifacts_append_only ON public.spec_artifacts"
    )

    (statement,) = _repair(migrated_db)

    assert "public.agent_director_spec_artifacts_guard()" in statement
    assert "BEFORE UPDATE OR DELETE" in statement


def test_a_disabled_trigger_is_refused_and_enabled_by_the_printed_statement(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        "ALTER TABLE public.decisions DISABLE TRIGGER decisions_append_only",
    )

    with pytest.raises(runtime_grants.ProtectionTriggerError) as refused:
        _upgrade(migrated_db)

    assert "decisions_append_only" in str(refused.value)
    assert "disabled" in str(refused.value)
    assert _repair(migrated_db) == [
        "ALTER TABLE public.decisions ENABLE TRIGGER decisions_append_only"
    ]

    _owner_executes(migrated_db, *_repair(migrated_db))

    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE


def test_a_trigger_enabled_for_replica_sessions_only_is_refused(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        "ALTER TABLE public.decisions ENABLE REPLICA TRIGGER decisions_append_only",
    )

    with pytest.raises(runtime_grants.ProtectionTriggerError):
        _upgrade(migrated_db)


def test_the_trigger_refusal_comes_before_the_backup(migrated_db: DbEnv) -> None:
    _owner_executes(
        migrated_db, "DROP TRIGGER run_events_append_only ON public.run_events"
    )
    hook = RecordingHook()

    with pytest.raises(runtime_grants.ProtectionTriggerError):
        migrate.upgrade(migrated_db.owner, lock_timeout_s=30, backup=hook)

    assert hook.calls == []


def test_a_table_outside_the_lists_keeps_the_protection_its_trigger_gives(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        "CREATE TABLE public.ledger (id int)",
        "REVOKE UPDATE, DELETE, TRUNCATE ON public.ledger FROM platform_app",
        (
            "CREATE TRIGGER ledger_append_only BEFORE UPDATE OR DELETE ON public.ledger "
            "FOR EACH ROW EXECUTE FUNCTION public.agent_director_reject_mutation()"
        ),
    )

    assert _gaps(migrated_db) == []


def test_the_runner_revokes_temporary_and_create_from_every_runtime_and_the_probe_role(
    migrated_db: DbEnv,
) -> None:
    roles = (APP, WORKER, PROBE)
    _owner_executes(
        migrated_db,
        f'GRANT TEMPORARY ON DATABASE "{migrated_db.database}" TO {", ".join(roles)}',
        f"GRANT CREATE ON SCHEMA public TO {', '.join(roles)}",
    )
    for role in roles:
        assert scalar(
            migrated_db.owner,
            f"SELECT has_database_privilege('{role}', current_database(), 'TEMPORARY')",
        )
        assert scalar(
            migrated_db.owner,
            f"SELECT has_schema_privilege('{role}', 'public', 'CREATE')",
        )

    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE

    for role in roles:
        assert not scalar(
            migrated_db.owner,
            f"SELECT has_database_privilege('{role}', current_database(), 'TEMPORARY')",
        )
        assert not scalar(
            migrated_db.owner,
            f"SELECT has_schema_privilege('{role}', 'public', 'CREATE')",
        )


def test_the_revokes_skip_a_role_that_does_not_exist(migrated_db: DbEnv) -> None:
    _owner_executes(
        migrated_db,
        f"GRANT CREATE ON SCHEMA public TO {APP}",
        f"GRANT TEMPORARY ON DATABASE {migrated_db.database} TO {APP}",
    )
    assert scalar(
        migrated_db.owner, f"SELECT has_schema_privilege('{APP}', 'public', 'CREATE')"
    )
    assert scalar(
        migrated_db.owner,
        f"SELECT has_database_privilege('{APP}', current_database(), 'TEMPORARY')",
    )
    statements = helpers.runtime_revoke_statements(["no_such_role_here", APP])

    _owner_executes(migrated_db, *statements)

    assert not scalar(
        migrated_db.owner, f"SELECT has_schema_privilege('{APP}', 'public', 'CREATE')"
    )
    assert not scalar(
        migrated_db.owner,
        f"SELECT has_database_privilege('{APP}', current_database(), 'TEMPORARY')",
    )


def test_a_second_runtime_role_is_checked_too(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    extra = f"grants_extra_{uuid.uuid4().hex[:8]}"
    with connect(fresh_db.superuser) as admin:
        run_sql(admin, f'CREATE ROLE "{extra}" LOGIN')
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", extra)
    monkeypatch.setattr(
        helpers,
        "RUNTIME_ROLES",
        (
            *helpers.RUNTIME_ROLES,
            helpers.RuntimeRole(
                "extra_role", "PLATFORM_EXTRA_ROLE", extra, revision=BASELINE
            ),
        ),
    )
    try:
        _upgrade(fresh_db)
        _recreate(fresh_db, extra)
        with pytest.raises(RuntimeGrantsError) as refused:
            _upgrade(fresh_db)
        assert extra in str(refused.value)
        assert APP not in str(refused.value)
    finally:
        with connect(fresh_db.superuser) as admin:
            run_sql(admin, f'DROP OWNED BY "{extra}"')
            run_sql(admin, f'DROP ROLE "{extra}"')


# --- A release that changes the rules --------------------------------------------------

NEXT = "9110_next"


@dataclass
class Release:
    """A pending revision and the entry the new image lists for it."""

    statements: list[str]
    # Privilege changes made by hand that the old rules refuse.
    drift: tuple[str, ...]
    # What the new rules expect, as a query that is true after the upgrade.
    holds: str


def _with_worker_revisions(
    monkeypatch: pytest.MonkeyPatch,
    extra: helpers.RevisionTableListing,
) -> helpers.RevisionTableListing:
    updated: helpers.RevisionTableListing = {**helpers.WORKER_TABLES, **extra}
    monkeypatch.setattr(helpers, "WORKER_TABLES", updated)
    monkeypatch.setattr(
        helpers,
        "RUNTIME_ROLES",
        tuple(
            helpers.RuntimeRole(
                role.x_key,
                role.env_key,
                role.default,
                revision=role.revision,
                tables=updated,
            )
            if role.x_key == "worker_role"
            else role
            for role in helpers.RUNTIME_ROLES
        ),
    )
    return updated


def _prepare_worker_note_revision(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> list[str]:
    _with_worker_revisions(
        monkeypatch,
        {
            NEXT: {
                "runs": (
                    helpers.ColumnPrivilege("INSERT", ("worker_note",)),
                    helpers.ColumnPrivilege("UPDATE", ("worker_note",)),
                )
            }
        },
    )
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(tmp_path)])
    op = RecordingOp()
    helpers.grant_narrowed_roles(op, NEXT)
    return ["ALTER TABLE public.runs ADD COLUMN worker_note text", *op.statements]


@pytest.fixture(
    params=[
        "role",
        "narrowed role",
        "worker column",
        "append-only table",
        "guarded table",
        "updatable column",
    ]
)
def release(
    request: pytest.FixtureRequest, migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Release]:
    if request.param == "worker column":
        _with_worker_revisions(
            monkeypatch,
            {
                NEXT: {
                    "runs": (
                        helpers.ColumnPrivilege("INSERT", ("worker_note",)),
                        helpers.ColumnPrivilege("UPDATE", ("worker_note",)),
                    )
                }
            },
        )
        op = RecordingOp()
        helpers.grant_narrowed_roles(op, NEXT)
        yield Release(
            ["ALTER TABLE public.runs ADD COLUMN worker_note text", *op.statements],
            (
                "REVOKE UPDATE (status) ON public.runs FROM platform_worker",
                "GRANT INSERT (origin) ON public.runs TO platform_worker",
            ),
            "SELECT CASE WHEN EXISTS ("
            "  SELECT 1 FROM pg_attribute"
            "  WHERE attrelid = 'public.runs'::regclass"
            "    AND attname = 'worker_note' AND NOT attisdropped"
            ") THEN has_column_privilege('platform_worker', 'public.runs', 'worker_note', 'INSERT')"
            "  AND has_column_privilege('platform_worker', 'public.runs', 'worker_note', 'UPDATE')"
            " ELSE false END",
        )
        return
    if request.param == "append-only table":
        monkeypatch.setattr(
            helpers,
            "APPEND_ONLY_TABLES",
            {**helpers.APPEND_ONLY_TABLES, "project_members": NEXT},
        )
        op = RecordingOp()
        helpers.make_append_only(op, "project_members")
        yield Release(
            op.statements,
            (
                "REVOKE UPDATE ON public.project_members FROM platform_app",
                "GRANT DELETE ON public.audit_events TO platform_app",
            ),
            "SELECT NOT has_table_privilege('platform_app', 'public.project_members',"
            " 'DELETE')",
        )
        return
    if request.param == "guarded table":
        table = "stratum_calibration_state"
        monkeypatch.setattr(
            helpers, "APPEND_ONLY_TABLES", {**helpers.APPEND_ONLY_TABLES, table: NEXT}
        )
        op = RecordingOp()
        helpers.make_append_only(op, table)
        yield Release(
            op.statements,
            (
                f"ALTER TABLE public.{table} DISABLE TRIGGER {table}_delete_guard",
                f"DROP TRIGGER {table}_delete_guard ON public.{table}",
                f"GRANT DELETE ON public.{table} TO platform_app",
            ),
            f"SELECT NOT has_table_privilege('platform_app', 'public.{table}',"
            " 'UPDATE')",
        )
        return
    if request.param == "updatable column":
        monkeypatch.setattr(
            helpers,
            "APPEND_ONLY_UPDATE_COLUMNS",
            {
                **helpers.APPEND_ONLY_UPDATE_COLUMNS,
                "spec_artifacts": {
                    **helpers.APPEND_ONLY_UPDATE_COLUMNS["spec_artifacts"],
                    "blob_object_key": NEXT,
                },
                "decisions": {"reasoning": NEXT},
            },
        )
        yield Release(
            [
                "GRANT UPDATE (blob_object_key) ON public.spec_artifacts TO platform_app",
                "GRANT UPDATE (reasoning) ON public.decisions TO platform_app",
            ],
            (
                "GRANT UPDATE (reasoning) ON public.decisions TO platform_app",
                "GRANT UPDATE ON public.spec_artifacts TO platform_app",
            ),
            "SELECT has_column_privilege('platform_app', 'public.decisions',"
            " 'reasoning', 'UPDATE')",
        )
        return
    extra = f"grants_next_{uuid.uuid4().hex[:8]}"
    narrowed = request.param == "narrowed role"
    listing: helpers.RevisionTableListing = {
        NEXT: {"workflows": ("SELECT",), "runs": ("SELECT", "INSERT")}
    }
    with connect(migrated_db.superuser) as admin:
        run_sql(admin, f'CREATE ROLE "{extra}" LOGIN')
    monkeypatch.setattr(
        helpers,
        "RUNTIME_ROLES",
        (
            *helpers.RUNTIME_ROLES,
            helpers.RuntimeRole(
                "next_role",
                "PLATFORM_NEXT_ROLE",
                extra,
                revision=NEXT,
                tables=listing if narrowed else None,
            ),
        ),
    )
    try:
        if narrowed:
            # A narrowed role is granted by the helper its revision calls.
            op = RecordingOp()
            helpers.grant_narrowed_roles(op, NEXT)
            statements = op.statements
        else:
            # The statements that would complete the role are what its revision runs.
            statements = [
                statement
                for gap in _gaps(migrated_db)
                for statement in gap.statements
                if "alembic_version" not in statement
            ]
        yield Release(
            statements,
            (
                "REVOKE SELECT ON public.users FROM platform_app",
                "GRANT SELECT ON public.users TO platform_probe",
                # The role exists before its revision, which alone gives it access.
                f'GRANT UPDATE ON public.alembic_version TO "{extra}"',
                (
                    f'GRANT SELECT ON public.workflows TO "{extra}"'
                    if narrowed
                    else f'GRANT SELECT ON public.users TO "{extra}"'
                ),
            ),
            (
                f"SELECT has_table_privilege('{extra}', 'public.workflows', 'SELECT')"
                f" AND has_table_privilege('{extra}', 'public.runs', 'INSERT')"
                f" AND NOT has_table_privilege('{extra}', 'public.users', 'SELECT')"
                f" AND NOT has_table_privilege('{extra}', 'public.runs', 'UPDATE')"
                if narrowed
                else f"SELECT has_table_privilege('{extra}', 'public.users', 'SELECT')"
            ),
        )
    finally:
        with connect(migrated_db.superuser) as admin:
            run_sql(admin, f'DROP OWNED BY "{extra}"')
            run_sql(admin, f'DROP ROLE "{extra}"')


def _upgrade_to_next(
    env: DbEnv, directory: Path, statements: list[str]
) -> tuple[migrate.UpgradeResult | RuntimeGrantsError, RecordingHook]:
    write_test_revision(directory, NEXT, packaged_head(), statements)
    hook = RecordingHook()
    try:
        return (
            migrate.upgrade(
                env.owner,
                lock_timeout_s=30,
                backup=hook,
                version_locations=[str(directory)],
            ),
            hook,
        )
    except RuntimeGrantsError as error:
        return error, hook


def test_a_release_may_change_the_rules_of_an_existing_database(
    migrated_db: DbEnv, release: Release, tmp_path: Path
) -> None:
    assert not scalar(migrated_db.owner, release.holds)
    # The new image finds nothing to repair before its revision ran.
    assert _repair(migrated_db) == []

    result, hook = _upgrade_to_next(migrated_db, tmp_path, release.statements)

    assert isinstance(result, migrate.UpgradeResult), result
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert hook.calls == [(BASELINE, NEXT)]
    assert scalar(migrated_db.owner, release.holds)
    again, hook = _upgrade_to_next(migrated_db, tmp_path, release.statements)
    assert isinstance(again, migrate.UpgradeResult)
    assert again.outcome is UpgradeOutcome.UP_TO_DATE


def test_drift_is_refused_before_the_backup_of_such_a_release(
    migrated_db: DbEnv, release: Release, tmp_path: Path
) -> None:
    for drift in (*release.drift, "DROP TRIGGER decisions_append_only ON decisions"):
        _owner_executes(migrated_db, drift)

        result, hook = _upgrade_to_next(migrated_db, tmp_path, release.statements)

        assert isinstance(result, RuntimeGrantsError), drift
        assert hook.calls == []
        assert not scalar(
            migrated_db.owner,
            f"SELECT count(*) FROM alembic_version WHERE version_num = '{NEXT}'",
        )
        # The printed statements restore the old rules and nothing of the new ones.
        _owner_executes(migrated_db, *_repair(migrated_db))
        assert _repair(migrated_db) == []
    result, _ = _upgrade_to_next(migrated_db, tmp_path, release.statements)
    assert isinstance(result, migrate.UpgradeResult), result


def test_a_revision_that_does_not_do_what_its_entry_says_is_refused_after_the_ddl(
    migrated_db: DbEnv, release: Release, tmp_path: Path
) -> None:
    result, hook = _upgrade_to_next(migrated_db, tmp_path, [])

    assert isinstance(result, RuntimeGrantsError)
    assert hook.calls == [(BASELINE, NEXT)]


def test_a_role_that_is_new_in_a_release_is_waited_for_before_the_lock(
    migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator creates it from the same deploy, and the revision needs it."""
    monkeypatch.setattr(
        helpers,
        "RUNTIME_ROLES",
        (
            *helpers.RUNTIME_ROLES,
            helpers.RuntimeRole(
                "next_role", "PLATFORM_NEXT_ROLE", "no_such_role_yet", revision=NEXT
            ),
        ),
    )
    hook = RecordingHook()
    with pytest.raises(migrate.ReadinessTimeout, match="no_such_role_yet"):
        migrate.upgrade(migrated_db.owner, lock_timeout_s=1, backup=hook)
    assert hook.calls == []


def test_every_entry_names_a_packaged_revision() -> None:
    script = ScriptDirectory.from_config(migrate.alembic_config([]))
    known = {revision.revision for revision in script.walk_revisions()}
    named = {
        *(role.revision for role in helpers.RUNTIME_ROLES),
        *(
            revision
            for role in helpers.RUNTIME_ROLES
            if role.tables is not None
            for revision in role.tables
        ),
        *helpers.APPEND_ONLY_TABLES.values(),
        *helpers.DELETE_GUARDED_TABLES.values(),
        *(
            revision
            for columns in helpers.APPEND_ONLY_UPDATE_COLUMNS.values()
            for revision in columns.values()
        ),
    }
    assert named <= known
    chain = list(reversed([revision.revision for revision in script.walk_revisions()]))
    for role in helpers.RUNTIME_ROLES:
        if role.tables is None:
            continue
        indices = [chain.index(revision) for revision in role.tables]
        assert indices == sorted(indices)
        for revision in role.tables:
            assert role.revision in migrate.applied_revisions(script, revision)


def test_a_column_added_later_does_not_change_what_an_older_revision_renders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    before = helpers.update_columns("spec_artifacts", [BASELINE])
    monkeypatch.setattr(
        helpers,
        "APPEND_ONLY_UPDATE_COLUMNS",
        {
            "spec_artifacts": {
                **helpers.APPEND_ONLY_UPDATE_COLUMNS["spec_artifacts"],
                "slug": NEXT,
            }
        },
    )
    assert helpers.update_columns("spec_artifacts", [BASELINE]) == before
    assert helpers.update_columns("spec_artifacts") == (*before, "slug")
    assert helpers.update_columns("users") == ()


def test_worker_column_upgrade_refuses_missing_extra_and_unknown_revision(
    migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    valid_statements = _prepare_worker_note_revision(monkeypatch, tmp_path)

    # Extra right granted by the revision is refused and rolled back.
    extra_result, _ = _upgrade_to_next(
        migrated_db,
        tmp_path,
        [*valid_statements, "GRANT INSERT (origin) ON public.runs TO platform_worker"],
    )
    assert isinstance(extra_result, RuntimeGrantsError)
    assert (
        scalar(migrated_db.owner, "SELECT version_num FROM alembic_version") == BASELINE
    )
    assert not scalar(
        migrated_db.owner,
        "SELECT EXISTS (SELECT 1 FROM pg_attribute "
        "WHERE attrelid = 'public.runs'::regclass AND attname = 'worker_note')",
    )

    # Clean upgrade succeeds.
    upgraded, _ = _upgrade_to_next(migrated_db, tmp_path, valid_statements)
    assert isinstance(upgraded, migrate.UpgradeResult)
    assert upgraded.outcome is UpgradeOutcome.UPGRADED

    # Missing right after upgrade is refused before backup, and repair prints the exact grant.
    _owner_executes(
        migrated_db, "REVOKE UPDATE (worker_note) ON public.runs FROM platform_worker"
    )
    missing_result, missing_hook = _upgrade_to_next(
        migrated_db, tmp_path, valid_statements
    )
    assert isinstance(missing_result, RuntimeGrantsError)
    assert missing_hook.calls == []
    repair = _repair(migrated_db)
    assert repair == [
        "GRANT UPDATE (worker_note) ON TABLE public.runs TO platform_worker"
    ]
    _owner_executes(migrated_db, *repair)
    assert _repair(migrated_db) == []

    # Multiple rows in alembic_version are refused with a clear message.
    _owner_executes(
        migrated_db,
        f"INSERT INTO public.alembic_version (version_num) VALUES ('{BASELINE}')",
    )
    with pytest.raises(migrate.SchemaAheadError, match="holds 2 revisions"):
        migrate.upgrade(
            migrated_db.owner,
            lock_timeout_s=30,
            backup=NoopHook(),
            version_locations=[str(tmp_path)],
        )
    with pytest.raises(migrate.SchemaAheadError, match="holds 2 revisions"):
        _repair(migrated_db)
    _owner_executes(
        migrated_db,
        f"DELETE FROM public.alembic_version WHERE version_num = '{BASELINE}'",
    )

    # Unknown revision in alembic_version is refused by both upgrade and repair.
    _owner_executes(
        migrated_db, "UPDATE public.alembic_version SET version_num = '9999_unknown'"
    )
    with pytest.raises(migrate.SchemaAheadError, match="9999_unknown"):
        migrate.upgrade(
            migrated_db.owner,
            lock_timeout_s=30,
            backup=NoopHook(),
            version_locations=[str(tmp_path)],
        )
    with pytest.raises(migrate.SchemaAheadError, match="9999_unknown"):
        _repair(migrated_db)

    # Unapplied/unknown revision in WORKER_TABLES fails the head check (revisions=None),
    # both for a missing column on an existing table and for a non-existent table.
    _owner_executes(
        migrated_db, f"UPDATE public.alembic_version SET version_num = '{NEXT}'"
    )
    for ghost_tables, expected_kind in (
        (
            {
                "9999_ghost": {
                    "runs": (helpers.ColumnPrivilege("INSERT", ("ghost_col",)),)
                }
            },
            runtime_grants.COLUMNS,
        ),
        (
            {"9999_ghost": {"ghost_table": ("SELECT",)}},
            runtime_grants.MISSING_TABLES,
        ),
    ):
        _with_worker_revisions(monkeypatch, ghost_tables)
        engine = create_sync(migrated_db.owner)
        try:
            with (
                engine.connect() as connection,
                pytest.raises(RuntimeGrantsError, match=expected_kind),
            ):
                runtime_grants.verify_runtime_role_grants(connection)
        finally:
            engine.dispose()


def test_worker_column_interrupted_upgrade_resumes_cleanly(
    migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rev1 = "9002_add_worker_note"
    rev2 = "9003_add_worker_tag"
    _with_worker_revisions(
        monkeypatch,
        {
            rev1: {
                "runs": (
                    helpers.ColumnPrivilege("INSERT", ("worker_note",)),
                    helpers.ColumnPrivilege("UPDATE", ("worker_note",)),
                )
            },
            rev2: {
                "runs": (
                    helpers.ColumnPrivilege("INSERT", ("worker_tag",)),
                    helpers.ColumnPrivilege("UPDATE", ("worker_tag",)),
                )
            },
        },
    )
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(tmp_path)])
    op1 = RecordingOp()
    helpers.grant_narrowed_roles(op1, rev1)
    op2 = RecordingOp()
    helpers.grant_narrowed_roles(op2, rev2)
    write_test_revision(
        tmp_path,
        rev1,
        packaged_head(),
        ["ALTER TABLE public.runs ADD COLUMN worker_note text", *op1.statements],
    )
    write_test_revision(
        tmp_path,
        rev2,
        rev1,
        ["ALTER TABLE public.runs ADD COLUMN worker_tag text", *op2.statements],
        raise_after=True,
    )

    # First attempt commits rev1, then fails and rolls back rev2.
    with pytest.raises(RuntimeError, match="test revision failure"):
        migrate.upgrade(
            migrated_db.owner,
            lock_timeout_s=30,
            backup=NoopHook(),
            version_locations=[str(tmp_path)],
        )
    assert scalar(migrated_db.owner, "SELECT version_num FROM alembic_version") == rev1
    # At rev1 the database has no drift against rev1's rules (rev2 is not required yet).
    assert _repair(migrated_db) == []

    # Both missing and extra rights at rev1 are caught before retry.
    for drift, expected_repair in (
        (
            "REVOKE UPDATE (worker_note) ON public.runs FROM platform_worker",
            ["GRANT UPDATE (worker_note) ON TABLE public.runs TO platform_worker"],
        ),
        (
            "GRANT INSERT (origin) ON public.runs TO platform_worker",
            ["REVOKE INSERT (origin) ON TABLE public.runs FROM platform_worker"],
        ),
    ):
        _owner_executes(migrated_db, drift)
        hook = RecordingHook()
        with pytest.raises(RuntimeGrantsError):
            migrate.upgrade(
                migrated_db.owner,
                lock_timeout_s=30,
                backup=hook,
                version_locations=[str(tmp_path)],
            )
        assert hook.calls == []
        repair = _repair(migrated_db)
        assert repair == expected_repair
        _owner_executes(migrated_db, *repair)
        assert _repair(migrated_db) == []

    # Fix rev2 and resume: upgrades cleanly from rev1 to rev2.
    write_test_revision(
        tmp_path,
        rev2,
        rev1,
        ["ALTER TABLE public.runs ADD COLUMN worker_tag text", *op2.statements],
    )
    result = migrate.upgrade(
        migrated_db.owner,
        lock_timeout_s=30,
        backup=hook,
        version_locations=[str(tmp_path)],
    )
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert result.from_rev == rev1
    assert result.to_rev == rev2
    assert hook.calls == [(rev1, rev2)]
    assert scalar(
        migrated_db.owner,
        "SELECT has_column_privilege('platform_worker', 'public.runs', 'worker_note', 'UPDATE')"
        " AND has_column_privilege('platform_worker', 'public.runs', 'worker_tag', 'UPDATE')",
    )


def test_worker_column_restore_of_older_backup_is_accepted_and_upgrades(
    pg_server: PgServer,
    migrated_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # Dump the database while it is still at 0001_baseline.
    dump_file = tmp_path / "baseline.dump"
    dump = subprocess.run(
        [
            str(pg_server.bin_dir / "pg_dump"),
            "--format=custom",
            "--schema=public",
            "--file",
            str(dump_file),
        ],
        env={**migrated_db.owner, "PGSSLMODE": "disable"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert dump.returncode == 0, dump.stderr

    # Now the newer release adds a worker column in NEXT.
    statements = _prepare_worker_note_revision(monkeypatch, tmp_path)

    # Upgrade the original database to NEXT.
    upgraded, _ = _upgrade_to_next(migrated_db, tmp_path, statements)
    assert isinstance(upgraded, migrate.UpgradeResult)
    assert upgraded.outcome is UpgradeOutcome.UPGRADED

    # Restore the older 0001_baseline backup into a fresh database.
    restored_name = f"restore_worker_{uuid.uuid4().hex[:10]}"
    restored_owner = {**migrated_db.owner, "PGDATABASE": restored_name}
    try:
        with connect(migrated_db.superuser) as admin:
            admin.execute(
                sql.SQL("CREATE DATABASE {} OWNER platform").format(
                    sql.Identifier(restored_name)
                )
            )
        toc = subprocess.run(
            [str(pg_server.bin_dir / "pg_restore"), "--list", str(dump_file)],
            capture_output=True,
            text=True,
            check=True,
        )
        toc_file = tmp_path / "restore.list"
        toc_file.write_text(
            "\n".join(
                line
                for line in toc.stdout.splitlines()
                if not any(
                    skip in line
                    for skip in (
                        " SCHEMA - public",
                        " COMMENT - SCHEMA public",
                        " ACL - SCHEMA public",
                        " EXTENSION - ",
                        " COMMENT - EXTENSION ",
                    )
                )
            )
            + "\n",
            encoding="utf-8",
        )
        restore = subprocess.run(
            [
                str(pg_server.bin_dir / "pg_restore"),
                "--no-owner",
                "--exit-on-error",
                "--use-list",
                str(toc_file),
                "--dbname",
                restored_name,
                str(dump_file),
            ],
            env={**restored_owner, "PGSSLMODE": "disable"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert restore.returncode == 0, restore.stderr

        # Under the newer image, the restored 0001_baseline DB is accepted with no
        # repair needed (after baseline grant re-assertion, just like the runner).
        engine = create_sync(restored_owner)
        try:
            with engine.connect() as connection:
                migrate.reassert_baseline_grants(connection)
                connection.commit()
                revisions = migrate.stored_revisions(connection)
                assert revisions == frozenset({BASELINE})
                runtime_grants.verify_runtime_role_grants(connection, revisions)
                assert runtime_grants.repair_statements(connection) == []
        finally:
            engine.dispose()

        # And upgrading the restored DB to NEXT succeeds cleanly.
        hook = RecordingHook()
        result = migrate.upgrade(
            restored_owner,
            lock_timeout_s=30,
            backup=hook,
            version_locations=[str(tmp_path)],
        )
        assert result.outcome is UpgradeOutcome.UPGRADED
        assert result.from_rev == BASELINE
        assert result.to_rev == NEXT
        assert hook.calls == [(BASELINE, NEXT)]
        assert scalar(
            restored_owner,
            "SELECT has_column_privilege('platform_worker', 'public.runs', 'worker_note', 'INSERT')"
            " AND has_column_privilege('platform_worker', 'public.runs', 'worker_note', 'UPDATE')",
        )
    finally:
        with connect(migrated_db.superuser) as admin:
            admin.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(restored_name)
                )
            )


def test_worker_new_table_noop_revision_and_revoke_on_postgres(
    migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rev1 = "9002_add_scratch"
    rev2 = "9003_noop_for_worker"
    rev3 = "9004_revoke_scratch"
    _with_worker_revisions(
        monkeypatch,
        {
            rev1: {
                "worker_scratch": (
                    "SELECT",
                    helpers.ColumnPrivilege("INSERT", ("id", "note")),
                )
            },
            rev3: {"worker_scratch": (helpers.RevokePrivilege("INSERT", ("note",)),)},
        },
    )
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(tmp_path)])
    op1 = RecordingOp()
    helpers.grant_narrowed_roles(op1, rev1)
    op2 = RecordingOp()
    helpers.grant_narrowed_roles(op2, rev2)
    assert op2.statements == []
    op3 = RecordingOp()
    helpers.grant_narrowed_roles(op3, rev3)

    write_test_revision(
        tmp_path,
        rev1,
        packaged_head(),
        [
            "CREATE TABLE public.worker_scratch (id text PRIMARY KEY, note text)",
            *op1.statements,
        ],
    )
    write_test_revision(tmp_path, rev2, rev1, [])
    write_test_revision(tmp_path, rev3, rev2, op3.statements)

    result = migrate.upgrade(
        migrated_db.owner,
        lock_timeout_s=30,
        backup=NoopHook(),
        version_locations=[str(tmp_path)],
    )
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert result.to_rev == rev3
    assert scalar(
        migrated_db.owner,
        "SELECT has_table_privilege('platform_worker', 'public.worker_scratch', 'SELECT')"
        " AND has_column_privilege('platform_worker', 'public.worker_scratch', 'id', 'INSERT')"
        " AND NOT has_column_privilege('platform_worker', 'public.worker_scratch', 'note', 'INSERT')",
    )
    assert _repair(migrated_db) == []

    # Re-granting the revoked column is refused as an extra right.
    _owner_executes(
        migrated_db,
        "GRANT INSERT (note) ON public.worker_scratch TO platform_worker",
    )
    with pytest.raises(RuntimeGrantsError):
        migrate.upgrade(
            migrated_db.owner,
            lock_timeout_s=30,
            backup=NoopHook(),
            version_locations=[str(tmp_path)],
        )
    assert _repair(migrated_db) == [
        "REVOKE INSERT (note) ON TABLE public.worker_scratch FROM platform_worker"
    ]


def test_intermediate_revision_with_extra_right_rolls_back_in_its_own_transaction(
    migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    rev1 = "9002_bad_intermediate"
    rev2 = "9003_final"
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(tmp_path)])
    write_test_revision(
        tmp_path,
        rev1,
        packaged_head(),
        [
            "ALTER TABLE public.runs ADD COLUMN scratch_col text",
            "GRANT INSERT (origin) ON public.runs TO platform_worker",
        ],
    )
    write_test_revision(tmp_path, rev2, rev1, [])

    with pytest.raises(RuntimeGrantsError):
        migrate.upgrade(
            migrated_db.owner,
            lock_timeout_s=30,
            backup=NoopHook(),
            version_locations=[str(tmp_path)],
        )
    assert (
        scalar(migrated_db.owner, "SELECT version_num FROM alembic_version") == BASELINE
    )
    assert not scalar(
        migrated_db.owner,
        "SELECT EXISTS (SELECT 1 FROM pg_attribute "
        "WHERE attrelid = 'public.runs'::regclass AND attname = 'scratch_col')",
    )
    assert not scalar(
        migrated_db.owner,
        "SELECT has_column_privilege('platform_worker', 'public.runs', 'origin', 'INSERT')",
    )

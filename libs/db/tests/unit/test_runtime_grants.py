"""The runner refuses a runtime role that does not hold the privileges of the baseline."""

import uuid
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from _migration_support import (
    DbEnv,
    NoopHook,
    RecordingHook,
    RecordingOp,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from alembic.script import ScriptDirectory
from test_db_privileges import EXPECTED_WORKER_RELATION_PRIVILEGES, role_acl_snapshot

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


def _gaps(env: DbEnv) -> list[runtime_grants.GrantGap]:
    engine = create_sync(env.owner)
    try:
        with engine.connect() as connection:
            return runtime_grants.find_gaps(connection)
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
    assert "RuntimeGrantsError: a runtime role does not hold" in err.splitlines()[-1]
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
                    "REVOKE GRANT OPTION FOR EXECUTE ON FUNCTION "
                    "public.agent_director_command_ok(c jsonb) "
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
    assert snapshot["columns"] == set()
    assert snapshot["defaults"] == set()


@pytest.mark.parametrize(
    ("statements", "kind", "repair"),
    [
        # A privilege of the listing that is missing.
        (
            ["REVOKE SELECT ON public.workflows FROM platform_worker"],
            TABLE_KIND,
            ["GRANT SELECT ON TABLE public.workflows TO platform_worker"],
        ),
        (
            ["REVOKE INSERT ON public.run_events FROM platform_worker"],
            TABLE_KIND,
            ["GRANT INSERT ON TABLE public.run_events TO platform_worker"],
        ),
        (
            ["REVOKE UPDATE ON public.runs FROM platform_worker"],
            TABLE_KIND,
            ["GRANT UPDATE ON TABLE public.runs TO platform_worker"],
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
                    "GRANT EXECUTE ON FUNCTION public.agent_director_command_ok(c jsonb) "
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
            # A wide role holds this one; the worker role holds no column privilege.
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
                    "REVOKE EXECUTE ON FUNCTION public.agent_director_purge_project("
                    "p_project_id text, p_reason text, p_audit_id text) "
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
    # A narrowed role has no default or column privilege to lose.
    assert DEFAULT_TABLES_KIND not in message
    assert runtime_grants.COLUMNS not in message
    printed = _repair(fresh_db)
    assert printed
    assert not any("ALL TABLES" in statement for statement in printed)
    assert not any("ALTER DEFAULT PRIVILEGES" in statement for statement in printed)
    assert not any("UPDATE (" in statement for statement in printed)

    _owner_executes(fresh_db, *printed)

    assert _gaps(fresh_db) == []
    assert _upgrade(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE
    assert _acl_snapshot(fresh_db, role) == before
    assert _has(fresh_db, role, "runs", "INSERT")
    assert not _has(fresh_db, role, "runs", "DELETE")
    assert not _has(fresh_db, role, "users", "SELECT")
    # A table created after the repair is out of reach, as it was before.
    _owner_executes(fresh_db, "CREATE TABLE public.after_repair (id int)")
    assert not _has(fresh_db, role, "after_repair", "SELECT")
    assert _gaps(fresh_db) == []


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
    statements = helpers.runtime_revoke_statements(["no_such_role_here", APP])

    _owner_executes(migrated_db, *statements)

    assert not scalar(
        migrated_db.owner,
        "SELECT has_schema_privilege('platform_app', 'public', 'CREATE')",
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


@pytest.fixture(
    params=[
        "role",
        "narrowed role",
        "append-only table",
        "guarded table",
        "updatable column",
    ]
)
def release(
    request: pytest.FixtureRequest, migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Release]:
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
    listing = {"workflows": ("SELECT",), "runs": ("SELECT", "INSERT")}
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
        *helpers.APPEND_ONLY_TABLES.values(),
        *helpers.DELETE_GUARDED_TABLES.values(),
        *(
            revision
            for columns in helpers.APPEND_ONLY_UPDATE_COLUMNS.values()
            for revision in columns.values()
        ),
    }
    assert named <= known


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

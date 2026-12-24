"""The runner refuses a runtime role that does not hold the privileges of the baseline."""

import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from _migration_support import (
    DbEnv,
    NoopHook,
    RecordingHook,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)

from agent_director_db import cli, migrate, runtime_grants
from agent_director_db.engine import create_sync
from agent_director_db.migrate import UpgradeOutcome
from agent_director_db.migrations import helpers
from agent_director_db.runtime_grants import RuntimeGrantsError

APP = "platform_app"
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


@pytest.fixture
def renamed_app_role(fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    """An app role whose name this test owns, so it can be dropped and created again."""
    role = f"grants_app_{uuid.uuid4().hex[:8]}"
    with connect(fresh_db.superuser) as admin:
        run_sql(admin, f'CREATE ROLE "{role}" LOGIN')
    monkeypatch.setenv("PLATFORM_APP_ROLE", role)
    try:
        yield role
    finally:
        with connect(fresh_db.superuser) as admin:
            run_sql(admin, f'DROP OWNED BY "{role}"')
            run_sql(admin, f'DROP ROLE "{role}"')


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


def test_the_runner_revokes_temporary_and_create_from_runtime_and_probe_roles(
    migrated_db: DbEnv,
) -> None:
    _owner_executes(
        migrated_db,
        f'GRANT TEMPORARY ON DATABASE "{migrated_db.database}" TO platform_app, platform_probe',
        "GRANT CREATE ON SCHEMA public TO platform_app, platform_probe",
    )
    for role in (APP, "platform_probe"):
        assert scalar(
            migrated_db.owner,
            f"SELECT has_database_privilege('{role}', current_database(), 'TEMPORARY')",
        )
        assert scalar(
            migrated_db.owner,
            f"SELECT has_schema_privilege('{role}', 'public', 'CREATE')",
        )

    assert _upgrade(migrated_db).outcome is UpgradeOutcome.UP_TO_DATE

    for role in (APP, "platform_probe"):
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
            helpers.RuntimeRole("extra_role", "PLATFORM_EXTRA_ROLE", extra),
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

"""The runner refuses a runtime role that does not hold the privileges of the baseline."""

import uuid
from collections.abc import Iterator
from pathlib import Path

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

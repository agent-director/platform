"""The advisory-lock runner: fresh install, upgrades, contention, and refusals."""

import logging
import os
import queue
import re
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
import pytest
from _concurrency_support import wait_until
from _migration_support import (
    DbEnv,
    NoopHook,
    PgServer,
    RecordingHook,
    connect,
    packaged_head,
    read_mark,
    run_sql,
    scalar,
    set_comment,
    write_test_revision,
)
from sqlalchemy import Connection, text

from agent_director_db import database_mark, migrate
from agent_director_db.backup_types import BackupHook
from agent_director_db.database_mark import DatabaseMarkError, Loading, Locked, Open
from agent_director_db.locks import (
    MIGRATION_LOCK_KEY,
    LockTimeout,
    lock_halves,
    lock_held_by_session,
)
from agent_director_db.migrate import (
    ReadinessTimeout,
    UnmanagedSchemaError,
    UpgradeOutcome,
)
from agent_director_db.runtime_grants import RuntimeGrantsError

HARNESS = Path(__file__).with_name("_runner_harness.py")
SENTINEL = "s3cr3t@:/%"
LOCK_WAIT_LINE = "waiting for migration lock"
EOF = ""  # a real stderr line always ends with a newline
COMMENT_SQL = (
    "SELECT shobj_description(oid, 'pg_database') FROM pg_database "
    "WHERE datname = current_database()"
)
KEPT_MARKS = [
    Open(restored=datetime(2026, 12, 27, 11, 44, tzinfo=UTC)),
    Locked(since=datetime(2026, 12, 27, 11, 44, tzinfo=UTC), cause="restore"),
]


def _run(
    env: DbEnv,
    *,
    lock_timeout_s: float = 30,
    backup: BackupHook | None = None,
    version_locations: Sequence[str] | None = None,
    before_migrate: Callable[[Connection], None] | None = None,
) -> migrate.UpgradeResult:
    return migrate.upgrade(
        env.owner,
        lock_timeout_s=lock_timeout_s,
        backup=backup or NoopHook(),
        version_locations=version_locations,
        before_migrate=before_migrate,
    )


def _revision(env: DbEnv) -> str | None:
    if scalar(env.owner, "SELECT to_regclass('public.alembic_version')") is None:
        return None
    return scalar(env.owner, "SELECT version_num FROM public.alembic_version")


def _table_exists(env: DbEnv, name: str) -> bool:
    return scalar(env.owner, f"SELECT to_regclass('public.{name}')") is not None


def test_a_empty_database_is_a_fresh_install(fresh_db: DbEnv) -> None:
    hook = RecordingHook()
    result = _run(fresh_db, backup=hook)
    assert result.outcome is UpgradeOutcome.FRESH_INSTALL
    assert result.to_rev == packaged_head()
    assert _revision(fresh_db) == packaged_head()
    assert hook.calls == []


def test_b_second_run_is_up_to_date(fresh_db: DbEnv) -> None:
    _run(fresh_db)
    hook = RecordingHook()
    result = _run(fresh_db, backup=hook)
    assert result.outcome is UpgradeOutcome.UP_TO_DATE
    assert result.from_rev == result.to_rev == packaged_head()
    assert hook.calls == []


def test_c_pending_revision_calls_the_backup_hook_before_ddl(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    head = packaged_head()
    _run(fresh_db)
    write_test_revision(
        tmp_path, "9001_pending", head, ["CREATE TABLE public.pending_marker (id int)"]
    )

    hook = RecordingHook(observe=lambda: _table_exists(fresh_db, "pending_marker"))
    result = _run(fresh_db, backup=hook, version_locations=[str(tmp_path)])
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert hook.calls == [(head, "9001_pending")]
    assert hook.observed == [False]
    assert _table_exists(fresh_db, "pending_marker")
    assert _revision(fresh_db) == "9001_pending"


def test_c_raising_hook_leaves_the_revision_unchanged(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    head = packaged_head()
    _run(fresh_db)
    write_test_revision(
        tmp_path, "9002_blocked", head, ["CREATE TABLE public.blocked_marker (id int)"]
    )

    hook = RecordingHook(raises=RuntimeError("backup refused"))
    with pytest.raises(RuntimeError, match="backup refused"):
        _run(fresh_db, backup=hook, version_locations=[str(tmp_path)])
    assert _revision(fresh_db) == head
    assert not _table_exists(fresh_db, "blocked_marker")


def test_c_default_hook_refuses_a_managed_upgrade(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    from agent_director_db.backup_types import NoBackupConfigured

    head = packaged_head()
    _run(fresh_db)
    write_test_revision(tmp_path, "9003_refused", head, ["SELECT 1"])
    with pytest.raises(RuntimeError, match="no pre-migration backup"):
        _run(fresh_db, backup=NoBackupConfigured(), version_locations=[str(tmp_path)])
    assert _revision(fresh_db) == head


def _spawn_harness(
    env: DbEnv, version_location: Path, lock_timeout: float
) -> tuple[subprocess.Popen[str], "queue.Queue[str]"]:
    process_env = {
        "PATH": os.environ.get("PATH", ""),
        **env.owner,
        "PGCONNECT_TIMEOUT": "20",
    }
    process = subprocess.Popen(
        [
            sys.executable,
            "-I",
            str(HARNESS),
            "--lock-timeout",
            str(lock_timeout),
            "--version-location",
            str(version_location),
        ],
        env=process_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    lines: queue.Queue[str] = queue.Queue()

    def pump() -> None:
        assert process.stderr is not None
        for line in process.stderr:
            lines.put(line)
        lines.put(EOF)

    threading.Thread(target=pump, daemon=True).start()
    return process, lines


def _wait_for_line(lines: "queue.Queue[str]", needle: str, seconds: float) -> list[str]:
    seen: list[str] = []
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            line = lines.get(timeout=0.5)
        except queue.Empty:
            continue
        seen.append(line)
        if needle in line:
            return seen
    raise AssertionError(f"no {needle!r} line within {seconds}s; saw {seen!r}")


@pytest.fixture
def side_lock(fresh_db: DbEnv) -> Iterator["psycopg.Connection[Any]"]:
    connection = psycopg.connect(
        host=fresh_db.owner["PGHOST"],
        port=int(fresh_db.owner["PGPORT"]),
        dbname=fresh_db.owner["PGDATABASE"],
        user="platform",
        sslmode="disable",
        autocommit=True,
        application_name="lock-holder-test",
    )
    try:
        yield connection
    finally:
        connection.close()


def test_d_two_runners_contend_and_exactly_one_applies_the_chain(
    fresh_db: DbEnv, tmp_path: Path, side_lock: "psycopg.Connection[Any]"
) -> None:
    write_test_revision(
        tmp_path,
        "9004_slow",
        packaged_head(),
        [
            "CREATE TABLE public.applied_log (id int)",
            "INSERT INTO public.applied_log VALUES (1)",
            "SELECT pg_sleep(3)",
        ],
    )
    side_lock.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
    side_row = side_lock.execute("SELECT pg_backend_pid()").fetchone()
    assert side_row is not None
    side_pid = side_row[0]

    runners: list[tuple[subprocess.Popen[str], queue.Queue[str]]] = []
    stderr_after_release: list[str] = []
    try:
        first = _spawn_harness(fresh_db, tmp_path, lock_timeout=90)
        runners.append(first)
        _wait_for_line(first[1], LOCK_WAIT_LINE, 60)
        second = _spawn_harness(fresh_db, tmp_path, lock_timeout=90)
        runners.append(second)
        _wait_for_line(second[1], LOCK_WAIT_LINE, 60)

        side_lock.execute("SELECT pg_advisory_unlock(%s)", (MIGRATION_LOCK_KEY,))

        outcomes: list[str] = []
        for process, lines in runners:
            process.wait(timeout=90)
            assert process.returncode == 0
            assert process.stdout is not None
            outcomes.append(process.stdout.read().strip())
            while (line := lines.get(timeout=30)) != EOF:
                stderr_after_release.append(line)
    finally:
        for process, _ in runners:
            if process.poll() is None:
                process.kill()
                process.wait()

    assert sorted(outcomes) == ["FRESH_INSTALL", "UP_TO_DATE"]
    # The runner that lost the race saw the other runner, not the side
    # connection, holding the lock.
    holder_pids = [
        int(match.group(1))
        for line in stderr_after_release
        if (match := re.search(rf"{LOCK_WAIT_LINE} held by pid (\d+)", line))
    ]
    assert holder_pids, stderr_after_release
    assert all(pid != side_pid for pid in holder_pids)
    assert _revision(fresh_db) == "9004_slow"
    assert scalar(fresh_db.owner, "SELECT count(*) FROM public.applied_log") == 1


def test_e_lock_held_past_the_timeout_raises_without_ddl(
    pg_server: PgServer,
    fresh_db: DbEnv,
    side_lock: "psycopg.Connection[Any]",
    caplog: pytest.LogCaptureFixture,
) -> None:
    side_lock.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
    holder_pid = side_lock.execute("SELECT pg_backend_pid()").fetchone()
    assert holder_pid is not None

    with (
        caplog.at_level(logging.WARNING, logger="agent_director_db.locks"),
        pytest.raises(LockTimeout),
    ):
        _run(fresh_db, lock_timeout_s=3)

    assert _revision(fresh_db) is None
    waiting = [
        r.getMessage() for r in caplog.records if LOCK_WAIT_LINE in r.getMessage()
    ]
    assert waiting, "expected a lock-wait log line"
    message = waiting[0]
    assert f"pid {holder_pid[0]}" in message
    assert "usename=platform" in message
    assert "application_name=lock-holder-test" in message
    assert f"client_addr={pg_server.client_addr}" in message


def test_e_unreachable_database_times_out_as_a_readiness_failure(
    fresh_db: DbEnv,
) -> None:
    closed = {**fresh_db.owner, "PGPORT": "1", "PGPASSWORD": SENTINEL}
    with pytest.raises(ReadinessTimeout, match="database not reachable") as excinfo:
        migrate.upgrade(closed, lock_timeout_s=1, backup=NoopHook())
    assert SENTINEL not in str(excinfo.value)
    assert excinfo.value.__cause__ is None


def test_e_missing_role_waits_for_the_operator(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PLATFORM_APP_ROLE", "role_the_operator_has_not_made")
    with pytest.raises(
        ReadinessTimeout,
        match="waiting for operator to create role role_the_operator_has_not_made",
    ):
        _run(fresh_db, lock_timeout_s=1)
    assert _revision(fresh_db) is None


@pytest.mark.parametrize(
    ("kind", "ddl"),
    [
        ("table", "CREATE TABLE public.stray (id int)"),
        (
            "function",
            "CREATE FUNCTION public.stray() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        ),
        ("enum type", "CREATE TYPE public.stray AS ENUM ('a')"),
        ("composite type", "CREATE TYPE public.stray AS (a int)"),
        ("view", "CREATE VIEW public.stray AS SELECT 1 AS a"),
        ("sequence", "CREATE SEQUENCE public.stray"),
    ],
)
def test_f_h_foreign_object_without_alembic_version_is_unmanaged(
    fresh_db: DbEnv, kind: str, ddl: str
) -> None:
    with connect(fresh_db.owner) as connection:
        run_sql(connection, ddl)
    with pytest.raises(UnmanagedSchemaError, match="refusing to migrate"):
        _run(fresh_db)
    assert _revision(fresh_db) is None, kind
    assert not _table_exists(fresh_db, "alembic_version")


@pytest.mark.parametrize("extension", ["hstore", "pg_stat_statements"])
def test_g_extension_objects_in_public_do_not_block_a_fresh_install(
    fresh_db: DbEnv, extension: str
) -> None:
    admin = {**fresh_db.owner, "PGUSER": "postgres"}
    with connect(admin) as connection:
        run_sql(connection, f"CREATE EXTENSION {extension} SCHEMA public")
    result = _run(fresh_db)
    assert result.outcome is UpgradeOutcome.FRESH_INSTALL
    assert _revision(fresh_db) == packaged_head()


def test_empty_version_table_on_an_empty_schema_is_a_fresh_install(
    fresh_db: DbEnv,
) -> None:
    with connect(fresh_db.owner) as connection:
        connection.execute(
            "CREATE TABLE public.alembic_version "
            "(version_num varchar(32) NOT NULL PRIMARY KEY)"
        )
    assert _run(fresh_db).outcome is UpgradeOutcome.FRESH_INSTALL


def test_empty_version_table_beside_a_foreign_table_is_unmanaged(
    fresh_db: DbEnv,
) -> None:
    with connect(fresh_db.owner) as connection:
        connection.execute(
            "CREATE TABLE public.alembic_version "
            "(version_num varchar(32) NOT NULL PRIMARY KEY)"
        )
        connection.execute("CREATE TABLE public.stray (id int)")
    with pytest.raises(UnmanagedSchemaError):
        _run(fresh_db)


def test_i_a_failing_revision_keeps_the_earlier_ones(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    head = packaged_head()
    write_test_revision(
        tmp_path, "9011_first", head, ["CREATE TABLE public.first_t (id int)"]
    )
    write_test_revision(
        tmp_path,
        "9012_second",
        "9011_first",
        ["CREATE TABLE public.second_t (id int)"],
        raise_after=True,
    )
    write_test_revision(
        tmp_path, "9013_third", "9012_second", ["CREATE TABLE public.third_t (id int)"]
    )
    with pytest.raises(RuntimeError, match="test revision failure"):
        _run(fresh_db, version_locations=[str(tmp_path)])
    assert _revision(fresh_db) == "9011_first"
    assert _table_exists(fresh_db, "first_t")
    assert not _table_exists(fresh_db, "second_t")
    assert not _table_exists(fresh_db, "third_t")


def test_j_a_statement_on_the_migration_connection_fails_loudly(
    fresh_db: DbEnv,
) -> None:
    def poke(connection: Connection) -> None:
        connection.execute(text("SELECT 1"))

    with pytest.raises(RuntimeError, match="must not be in a transaction"):
        _run(fresh_db, before_migrate=poke)
    assert _revision(fresh_db) is None


def test_k_every_run_reasserts_the_baseline_grants(fresh_db: DbEnv) -> None:
    _run(fresh_db)
    admin = {**fresh_db.owner, "PGUSER": "postgres"}
    with connect(admin) as connection:
        for statement in (
            "GRANT CREATE ON SCHEMA public TO PUBLIC",
            "REVOKE USAGE ON SCHEMA public FROM platform_app",
            "REVOKE SELECT ON public.alembic_version FROM platform_probe",
            (
                "ALTER DEFAULT PRIVILEGES FOR ROLE platform "
                "GRANT EXECUTE ON FUNCTIONS TO PUBLIC"
            ),
        ):
            connection.execute(statement)

    assert _run(fresh_db).outcome is UpgradeOutcome.UP_TO_DATE

    assert not scalar(
        fresh_db.owner,
        "SELECT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a "
        "WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE')",
    )
    assert scalar(
        fresh_db.owner, "SELECT has_schema_privilege('platform_app', 'public', 'USAGE')"
    )
    assert scalar(
        fresh_db.owner,
        "SELECT has_table_privilege('platform_probe', 'public.alembic_version', 'SELECT')",
    )
    assert not scalar(
        fresh_db.owner,
        "SELECT EXISTS (SELECT 1 FROM pg_default_acl d, aclexplode(d.defaclacl) a "
        "WHERE d.defaclobjtype = 'f' AND a.grantee = 0)",
    )


def test_the_migration_lock_lives_on_the_session_that_runs_the_ddl(
    fresh_db: DbEnv,
) -> None:
    seen: dict[str, Any] = {}

    def inspect(connection: Connection) -> None:
        seen["idle"] = not connection.in_transaction()
        seen["isolation"] = connection.get_isolation_level()
        seen["pid"] = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        seen["held"] = lock_held_by_session(connection)
        for setting in (
            "client_connection_check_interval",
            "search_path",
            "lock_timeout",
            "statement_timeout",
        ):
            seen[setting] = connection.execute(text(f"SHOW {setting}")).scalar_one()
        connection.rollback()

    _run(fresh_db, before_migrate=inspect)

    assert seen["held"] is True, "the migration connection does not hold the lock"
    assert seen["idle"] is True
    assert seen["isolation"] == "READ COMMITTED"
    assert seen["client_connection_check_interval"] == "10s"
    assert seen["search_path"] == "public"
    assert seen["lock_timeout"] == "10s"
    assert seen["statement_timeout"] == "0"
    assert _revision(fresh_db) == packaged_head()
    assert (
        scalar(
            fresh_db.superuser,
            "SELECT count(*) FROM pg_locks WHERE locktype = "
            "'advisory' AND granted AND objsubid = 1 "
            f"AND pid = {seen['pid']}",
        )
        == 0
    )


def test_a_revision_that_releases_the_migration_lock_is_an_error(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    write_test_revision(
        tmp_path,
        "9005_unlocks",
        packaged_head(),
        [f"SELECT pg_advisory_unlock({MIGRATION_LOCK_KEY})"],
    )
    with pytest.raises(RuntimeError, match="the migration lock was lost"):
        _run(fresh_db, version_locations=[str(tmp_path)])


def test_a_stored_revision_that_is_not_the_head_after_the_upgrade_is_an_error(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    write_test_revision(
        tmp_path,
        "9006_rewritten",
        packaged_head(),
        [
            (
                "CREATE FUNCTION public.rewrite_version() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN NEW.version_num := 'elsewhere'; "
                "RETURN NEW; END $$"
            ),
            (
                "CREATE TRIGGER rewrite_version BEFORE UPDATE ON "
                "public.alembic_version FOR EACH ROW "
                "EXECUTE FUNCTION public.rewrite_version()"
            ),
        ],
    )
    with pytest.raises(
        RuntimeError,
        match="expected revision 9006_rewritten after upgrade, found elsewhere",
    ):
        _run(fresh_db, version_locations=[str(tmp_path)])


def test_losing_the_lock_session_rolls_the_ddl_back_before_a_second_runner_starts(
    migrated_db: DbEnv, tmp_path: Path
) -> None:
    head = packaged_head()
    write_test_revision(
        tmp_path,
        "9101_slow",
        head,
        ["CREATE TABLE public.slow_marker (id int)", "SELECT pg_sleep(6)"],
    )
    first: dict[str, BaseException] = {}

    def run_first() -> None:
        try:
            _run(migrated_db, version_locations=[str(tmp_path)])
        except BaseException as error:  # noqa: BLE001
            first["error"] = error

    sleeping = (
        "SELECT pid FROM pg_stat_activity WHERE datname = current_database() "
        "AND state = 'active' AND query LIKE 'SELECT pg_sleep(6)%'"
    )
    runner = threading.Thread(target=run_first)
    runner.start()
    try:
        assert wait_until(lambda: scalar(migrated_db.superuser, sleeping) is not None)
        ddl_pid = scalar(migrated_db.superuser, sleeping)
        holder = scalar(
            migrated_db.superuser,
            "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted "
            "AND database = (SELECT oid FROM pg_database "
            "WHERE datname = current_database()) "
            f"AND classid::bigint = {lock_halves()[0]} "
            f"AND objid::bigint = {lock_halves()[1]} AND objsubid = 1",
        )
        assert holder == ddl_pid, (
            f"the migration lock is held by pid {holder}, not the DDL session {ddl_pid}"
        )
        assert scalar(migrated_db.superuser, f"SELECT pg_terminate_backend({holder})")

        hook = RecordingHook(
            observe=lambda: (
                scalar(
                    migrated_db.superuser,
                    f"SELECT state FROM pg_stat_activity WHERE pid = {ddl_pid}",
                ),
                _revision(migrated_db),
                _table_exists(migrated_db, "slow_marker"),
            )
        )
        _run(migrated_db, backup=hook, version_locations=[str(tmp_path)])
    finally:
        runner.join(60)

    assert hook.calls == [(head, "9101_slow")]
    assert hook.observed == [(None, head, False)]
    assert isinstance(first.get("error"), Exception)
    assert _revision(migrated_db) == "9101_slow"
    assert _table_exists(migrated_db, "slow_marker")


def test_the_baseline_grants_are_reasserted_before_the_revisions_run(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _run(fresh_db)
    admin = {**fresh_db.owner, "PGUSER": "postgres"}
    with connect(admin) as connection:
        connection.execute(
            "ALTER DEFAULT PRIVILEGES FOR ROLE platform "
            "GRANT EXECUTE ON FUNCTIONS TO PUBLIC"
        )
    write_test_revision(
        tmp_path,
        "9201_function",
        packaged_head(),
        ["CREATE FUNCTION public.born_after() RETURNS int LANGUAGE sql AS 'SELECT 1'"],
    )

    _run(fresh_db, backup=NoopHook(), version_locations=[str(tmp_path)])

    for grantee in ("public", "platform_probe"):
        assert (
            scalar(
                fresh_db.owner,
                f"SELECT has_function_privilege('{grantee}', "
                "'public.born_after()', 'EXECUTE')",
            )
            is False
        ), grantee


def test_a_same_named_schema_does_not_receive_the_version_table(
    fresh_db: DbEnv,
) -> None:
    with connect(fresh_db.owner) as connection:
        connection.execute("CREATE SCHEMA platform AUTHORIZATION platform")

    result = _run(fresh_db)

    assert result.outcome is UpgradeOutcome.FRESH_INSTALL
    assert scalar(fresh_db.owner, "SELECT to_regclass('public.alembic_version')")
    assert (
        scalar(fresh_db.owner, "SELECT to_regclass('platform.alembic_version')") is None
    )
    assert _revision(fresh_db) == packaged_head()
    assert (
        scalar(
            fresh_db.owner,
            "SELECT count(*) FROM pg_class WHERE relnamespace = 'platform'::regnamespace",
        )
        == 0
    )


@pytest.mark.parametrize("stored", ["9100_newer_release", "0007_openappa"])
def test_a_database_ahead_of_the_image_is_refused_before_any_backup(
    fresh_db: DbEnv, stored: str
) -> None:
    _run(fresh_db)
    with connect(fresh_db.owner) as connection:
        connection.execute(
            "UPDATE public.alembic_version SET version_num = %s", (stored,)
        )
    hook = RecordingHook()

    with pytest.raises(migrate.SchemaAheadError) as excinfo:
        _run(fresh_db, backup=hook)

    assert str(excinfo.value) == (
        f"the database is at {stored}, which this image does not know "
        f"(its head is {packaged_head()}): the image is older than the schema; "
        f"roll forward to the release that wrote {stored}, or restore"
    )
    assert hook.calls == []
    assert _revision(fresh_db) == stored


def test_lock_connection_halves_match_pg_locks(fresh_db: DbEnv) -> None:
    classid, objid = lock_halves()
    with connect(fresh_db.owner) as connection:
        connection.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
        row = connection.execute(
            "SELECT classid::bigint, objid::bigint FROM pg_locks "
            "WHERE locktype = 'advisory' AND pid = pg_backend_pid()"
        ).fetchone()
    assert row == (classid, objid)


def test_environment_mapping_is_never_mutated(fresh_db: DbEnv) -> None:
    env: Mapping[str, str] = dict(fresh_db.owner)
    before = dict(env)
    _run(fresh_db)
    assert dict(env) == before


def test_a_fresh_install_is_marked_before_its_first_revision(
    fresh_db: DbEnv, caplog: pytest.LogCaptureFixture
) -> None:
    seen: list[object] = []
    with caplog.at_level(logging.INFO, logger="agent_director_db.migrate"):
        _run(fresh_db, before_migrate=lambda _: seen.append(read_mark(fresh_db.owner)))
    assert seen == [Open()]
    assert read_mark(fresh_db.owner) == Open()
    assert "no mark" not in caplog.text


def test_an_install_that_died_before_its_first_revision_starts_again(
    fresh_db: DbEnv, caplog: pytest.LogCaptureFixture
) -> None:
    def die(_: Connection) -> None:
        raise RuntimeError("died")

    with pytest.raises(RuntimeError, match="died"):
        _run(fresh_db, before_migrate=die)
    assert _revision(fresh_db) is None
    assert read_mark(fresh_db.owner) == Open()

    with caplog.at_level(logging.INFO, logger="agent_director_db.migrate"):
        assert _run(fresh_db).outcome is UpgradeOutcome.FRESH_INSTALL
    assert read_mark(fresh_db.owner) == Open()
    assert "no mark" not in caplog.text


def test_an_install_that_died_half_way_is_marked_and_goes_on(
    fresh_db: DbEnv, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    broken, fixed = tmp_path / "broken", tmp_path / "fixed"
    for directory, fails in ((broken, True), (fixed, False)):
        directory.mkdir()
        write_test_revision(
            directory, "9301_second", packaged_head(), ["SELECT 1"], raise_after=fails
        )
    with pytest.raises(RuntimeError, match="test revision failure"):
        _run(fresh_db, version_locations=[str(broken)])
    assert _revision(fresh_db) == packaged_head()
    assert read_mark(fresh_db.owner) == Open()

    with caplog.at_level(logging.INFO, logger="agent_director_db.migrate"):
        result = _run(fresh_db, version_locations=[str(fixed)])
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert read_mark(fresh_db.owner) == Open()
    assert "no mark" not in caplog.text


@pytest.mark.parametrize("pending", [False, True])
def test_a_schema_without_a_mark_is_marked_once(
    migrated_db: DbEnv,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    pending: bool,
) -> None:
    if pending:
        write_test_revision(tmp_path, "9302_next", packaged_head(), ["SELECT 1"])
    assert read_mark(migrated_db.owner) == database_mark.Missing()

    with caplog.at_level(logging.INFO, logger="agent_director_db.migrate"):
        result = _run(migrated_db, version_locations=[str(tmp_path)])
        assert read_mark(migrated_db.owner) == Open()
        assert caplog.text.count("had a schema and no mark") == 1
        _run(migrated_db, version_locations=[str(tmp_path)])
    assert result.outcome is (
        UpgradeOutcome.UPGRADED if pending else UpgradeOutcome.UP_TO_DATE
    )
    assert caplog.text.count("had a schema and no mark") == 1


@pytest.mark.parametrize("during", [database_mark.render(Loading()), "somebody's note"])
def test_a_comment_made_during_the_run_is_not_overwritten(
    migrated_db: DbEnv, tmp_path: Path, during: str
) -> None:
    write_test_revision(tmp_path, "9306_next", packaged_head(), ["SELECT 1"])
    result = _run(
        migrated_db,
        version_locations=[str(tmp_path)],
        before_migrate=lambda _: set_comment(migrated_db.owner, during),
    )
    assert result.outcome is UpgradeOutcome.UPGRADED
    assert scalar(migrated_db.owner, COMMENT_SQL) == during


def test_a_run_that_lost_the_lock_does_not_mark_the_database(
    migrated_db: DbEnv, tmp_path: Path
) -> None:
    write_test_revision(
        tmp_path,
        "9307_unlocks",
        packaged_head(),
        [f"SELECT pg_advisory_unlock({MIGRATION_LOCK_KEY})"],
    )
    with pytest.raises(RuntimeError, match="the migration lock was lost"):
        _run(migrated_db, version_locations=[str(tmp_path)])
    assert read_mark(migrated_db.owner) == database_mark.Missing()


def test_a_failed_upgrade_leaves_a_missing_mark_missing(
    migrated_db: DbEnv, tmp_path: Path
) -> None:
    write_test_revision(
        tmp_path, "9303_fails", packaged_head(), ["SELECT 1"], raise_after=True
    )
    with pytest.raises(RuntimeError, match="test revision failure"):
        _run(migrated_db, version_locations=[str(tmp_path)])
    assert read_mark(migrated_db.owner) == database_mark.Missing()


@pytest.mark.parametrize("mark", KEPT_MARKS)
def test_an_upgrade_keeps_the_mark_it_finds(
    migrated_db: DbEnv, tmp_path: Path, mark: database_mark.Mark
) -> None:
    write_test_revision(tmp_path, "9304_next", packaged_head(), ["SELECT 1"])
    set_comment(migrated_db.owner, database_mark.render(mark))
    for expected in (UpgradeOutcome.UPGRADED, UpgradeOutcome.UP_TO_DATE):
        assert _run(migrated_db, version_locations=[str(tmp_path)]).outcome is expected
        assert read_mark(migrated_db.owner) == mark


@pytest.mark.parametrize("schema", ["empty", "at head", "pending"])
@pytest.mark.parametrize(
    ("comment", "message"),
    [
        (database_mark.render(Loading()), "a restore into this database has not"),
        ("somebody's note", "a comment that this release cannot read"),
    ],
)
def test_a_loading_or_unreadable_mark_is_refused_before_anything_changes(
    request: pytest.FixtureRequest,
    tmp_path: Path,
    schema: str,
    comment: str,
    message: str,
) -> None:
    env: DbEnv = request.getfixturevalue(
        "fresh_db" if schema == "empty" else "migrated_db"
    )
    if schema == "pending":
        write_test_revision(tmp_path, "9305_next", packaged_head(), ["SELECT 1"])
    set_comment(env.owner, comment)
    with connect(env.owner) as connection:
        run_sql(connection, "GRANT CREATE ON SCHEMA public TO platform_app")
    before = _revision(env)
    hook = RecordingHook()

    with pytest.raises(DatabaseMarkError, match=message):
        _run(env, backup=hook, version_locations=[str(tmp_path)])

    assert hook.calls == []
    assert _revision(env) == before
    assert scalar(
        env.owner, "SELECT has_schema_privilege('platform_app', 'public', 'CREATE')"
    ), "the runner changed privileges before it refused"
    assert scalar(env.owner, COMMENT_SQL) == comment


@pytest.mark.parametrize("mark", KEPT_MARKS)
def test_a_fresh_install_keeps_the_mark_it_finds(
    fresh_db: DbEnv, mark: database_mark.Mark
) -> None:
    set_comment(fresh_db.owner, database_mark.render(mark))
    assert _run(fresh_db).outcome is UpgradeOutcome.FRESH_INSTALL
    assert read_mark(fresh_db.owner) == mark


@pytest.mark.parametrize("mark", [None, *KEPT_MARKS])
def test_an_unmanaged_schema_is_refused_and_its_mark_does_not_change(
    fresh_db: DbEnv, mark: database_mark.Mark | None
) -> None:
    set_comment(fresh_db.owner, None if mark is None else database_mark.render(mark))
    with connect(fresh_db.owner) as connection:
        run_sql(connection, "CREATE TABLE public.stray (id int)")
    with pytest.raises(UnmanagedSchemaError):
        _run(fresh_db)
    assert read_mark(fresh_db.owner) == (mark or database_mark.Missing())


@pytest.mark.parametrize("mark", [None, Loading()])
def test_a_schema_ahead_of_the_image_is_reported_before_the_mark(
    migrated_db: DbEnv, mark: database_mark.Mark | None
) -> None:
    set_comment(migrated_db.owner, None if mark is None else database_mark.render(mark))
    with connect(migrated_db.owner) as connection:
        run_sql(connection, "UPDATE alembic_version SET version_num = '9100_newer'")
    with pytest.raises(migrate.SchemaAheadError):
        _run(migrated_db)
    assert read_mark(migrated_db.owner) == (mark or database_mark.Missing())


def test_a_database_with_wrong_grants_is_not_marked(migrated_db: DbEnv) -> None:
    with connect(migrated_db.owner) as connection:
        run_sql(connection, "REVOKE SELECT ON public.projects FROM platform_app")
    with pytest.raises(RuntimeGrantsError):
        _run(migrated_db)
    assert read_mark(migrated_db.owner) == database_mark.Missing()

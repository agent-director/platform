"""Tests for ``restore_load``: archive loading and scratch-database restore checks."""

import json
import os
import shutil
import signal
import threading
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psycopg
import pytest
from _backup_support import new_identity
from _concurrency_support import background
from _migration_support import NoopHook, PgServer, connect, run_sql
from fixtures.seed_records import seed_records
from psycopg import sql

from agent_director_db import (
    backup_set,
    cli,
    database_mark,
    digests,
    migrate,
    restore_load,
)
from agent_director_db.backup_types import (
    RestoreLoadError,
    RestorePreflightError,
    RestoreVerificationError,
)
from agent_director_db.engine import create_sync
from agent_director_db.locks import LockTimeout

pytestmark = pytest.mark.usefixtures("stray_signals")


def _pg_env(server: PgServer, database: str, user: str) -> dict[str, str]:
    return {
        "PGHOST": server.host,
        "PGPORT": str(server.port),
        "PGDATABASE": database,
        "PGUSER": user,
        "PGSSLMODE": "disable",
    }


def _drop_database(server: PgServer, name: str) -> None:
    with server.admin_connection() as conn:
        conn.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                sql.Identifier(name)
            )
        )


@dataclass(frozen=True)
class ScratchEnv:
    """An isolated ``restore_check_*`` role and database on ``pg_server``."""

    database: str
    role: str
    env: dict[str, str]
    superuser: dict[str, str]


@pytest.fixture
def scratch_target(pg_server: PgServer) -> Iterator[ScratchEnv]:
    """A dedicated non-superuser ``restore_check_*`` role owning its scratch DB."""
    suffix = uuid.uuid4().hex[:12]
    name = f"restore_check_{suffix}"
    with pg_server.admin_connection() as conn:
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(name)))
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(name)
            )
        )
    env = {
        **_pg_env(pg_server, name, name),
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
    }
    superuser = _pg_env(pg_server, name, "postgres")
    try:
        yield ScratchEnv(database=name, role=name, env=env, superuser=superuser)
    finally:
        _drop_database(pg_server, name)
        with pg_server.admin_connection() as conn:
            conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


@dataclass(frozen=True)
class SeededBackup:
    """A dumped and sealed (``--keep-plain``) backup set of seeded platform + Vikunja."""

    work: Path
    out: Path
    platform_owner: dict[str, str]
    vikunja_db: str
    vikunja_role: str


@pytest.fixture(scope="module")
def _seeded_backup_template(
    pg_server: PgServer, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[SeededBackup]:
    """Seed platform (every table) + Vikunja once per module, dump, and seal --keep-plain."""
    base = tmp_path_factory.mktemp("seeded_backup")
    suffix = uuid.uuid4().hex[:12]
    plat_name = f"platform_src_{suffix}"
    vik_name = f"vikunja_{suffix}"
    vik_role = f"vikunja_owner_{suffix}"
    with pg_server.admin_connection() as conn:
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER platform").format(
                sql.Identifier(plat_name)
            )
        )
        conn.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(vik_role)))
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(vik_name), sql.Identifier(vik_role)
            )
        )
    plat_owner = _pg_env(pg_server, plat_name, "platform")
    migrate.upgrade(plat_owner, lock_timeout_s=60, backup=NoopHook())
    engine = create_sync(plat_owner)
    try:
        seed_records(engine, 0)
    finally:
        engine.dispose()

    vik_env = _pg_env(pg_server, vik_name, vik_role)
    with connect(vik_env) as conn:
        run_sql(
            conn,
            "CREATE TABLE public.migration (id text PRIMARY KEY); "
            "INSERT INTO public.migration VALUES ('SCHEMA_INIT'), ('20260101000001'); "
            "CREATE TABLE public.tasks (id bigserial PRIMARY KEY, title text NOT NULL); "
            "INSERT INTO public.tasks (title) VALUES ('one'), ('two'), ('three');",
        )

    creds = base / "vikunja-creds"
    creds.mkdir()
    (creds / "username").write_text(f"{vik_role}\n", encoding="utf-8")
    (creds / "password").write_text("unused-under-trust\n", encoding="utf-8")

    work = base / "work"
    out = base / "out"
    dump_env = {
        **plat_owner,
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
        "PLATFORM_RELEASE": "v0.0.1-test",
    }
    with backup_set.Folder(work) as work_folder:
        backup_set.dump_set(
            dump_env,
            work_folder,
            installation="home",
            vikunja_credentials=creds,
            vikunja_database=vik_name,
            lock_timeout_s=60,
        )

    r1, r2 = str(new_identity().to_public()), str(new_identity().to_public())
    seal_env = {
        "PATH": dump_env["PATH"],
        "DB_BACKUP_AGE_RECIPIENTS": f"{r1},{r2}",
    }
    with backup_set.Folder(work) as work_folder, backup_set.Folder(out) as out_folder:
        backup_set.seal_set(seal_env, work_folder, out_folder, keep_plain=True)

    try:
        yield SeededBackup(
            work=work,
            out=out,
            platform_owner=plat_owner,
            vikunja_db=vik_name,
            vikunja_role=vik_role,
        )
    finally:
        _drop_database(pg_server, plat_name)
        _drop_database(pg_server, vik_name)
        with pg_server.admin_connection() as conn:
            conn.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(vik_role))
            )


@pytest.fixture
def seeded_backup(
    _seeded_backup_template: SeededBackup, tmp_path: Path
) -> SeededBackup:
    """Per-test copy of the dumped work/ and out/ folders."""
    work = tmp_path / "work"
    out = tmp_path / "out"
    shutil.copytree(_seeded_backup_template.work, work)
    shutil.copytree(_seeded_backup_template.out, out)
    work.chmod(0o700)
    out.chmod(0o700)
    return SeededBackup(
        work=work,
        out=out,
        platform_owner=_seeded_backup_template.platform_owner,
        vikunja_db=_seeded_backup_template.vikunja_db,
        vikunja_role=_seeded_backup_template.vikunja_role,
    )


def _foreign_objects(env: Mapping[str, str]) -> list[tuple[str, str]]:
    engine = create_sync(env)
    try:
        with engine.connect() as conn:
            return migrate.foreign_objects(conn, ignore=())
    finally:
        engine.dispose()


def _work_names(work: Path) -> set[str]:
    return {entry.name for entry in work.iterdir()} if work.is_dir() else set()


# ---------------------------------------------------------------------------
# Step 1: restore_load.load()
# ---------------------------------------------------------------------------


def test_load_refuses_a_database_with_existing_objects(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    with connect(scratch_target.env) as conn:
        run_sql(conn, "CREATE TABLE public.already_here (id int)")

    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            with pytest.raises(RestorePreflightError, match="not empty"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )
    finally:
        engine.dispose()
    assert _foreign_objects(scratch_target.env) == [("relation", "already_here")]


def test_load_refuses_a_database_with_only_alembic_version(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    with connect(scratch_target.env) as conn:
        run_sql(conn, "CREATE TABLE public.alembic_version (version_num varchar(32))")

    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            with pytest.raises(RestorePreflightError, match="alembic_version"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )
    finally:
        engine.dispose()


def test_load_refuses_a_superuser_login(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv, pg_server: PgServer
) -> None:
    super_env = {
        **scratch_target.superuser,
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
    }
    engine = create_sync(super_env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            with pytest.raises(RestorePreflightError, match="superuser"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ=super_env,
                    privileges=False,
                )
    finally:
        engine.dispose()


def test_load_refuses_mismatched_environ_and_connection(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            wrong_db = {**scratch_target.env, "PGDATABASE": "platform"}
            with pytest.raises(RestorePreflightError, match="must match"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ=wrong_db,
                    privileges=False,
                )
    finally:
        engine.dispose()


def _corrupt_garbage(_raw: bytes) -> bytes:
    return b"not a pg_dump archive"


def _corrupt_truncated_head(raw: bytes) -> bytes:
    return raw[:128]


def _corrupt_truncated_tail(raw: bytes) -> bytes:
    return raw[:-64]


def _corrupt_body(raw: bytes) -> bytes:
    return raw[: len(raw) // 2] + bytes([0xFF] * 64) + raw[len(raw) // 2 + 64 :]


@pytest.mark.parametrize(
    "corrupt_fn",
    [
        pytest.param(_corrupt_garbage, id="garbage"),
        pytest.param(_corrupt_truncated_head, id="truncated-header"),
        pytest.param(_corrupt_truncated_tail, id="truncated-tail"),
        pytest.param(_corrupt_body, id="corrupted-body"),
    ],
)
def test_load_refuses_a_damaged_or_truncated_archive(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    tmp_path: Path,
    corrupt_fn: Any,
) -> None:
    original = (seeded_backup.work / "platform.dump").read_bytes()
    damaged = tmp_path / "damaged.dump"
    damaged.write_bytes(corrupt_fn(original))

    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            with pytest.raises(RestoreLoadError):
                restore_load.load(
                    damaged,
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )
    finally:
        engine.dispose()


def test_load_with_no_privileges_loads_a_platform_dump_as_another_role(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            restore_load.load(
                seeded_backup.work / "platform.dump",
                conn,
                environ=scratch_target.env,
                privileges=False,
            )
            objects = migrate.foreign_objects(conn, ignore=())
            assert ("relation", "alembic_version") in objects
            assert ("relation", "users") in objects
            assert ("relation", "projects") in objects
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# Step 2: Safety guards (scratch target can never be the live database)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_db", "bad_user"),
    [
        ("platform", "platform"),
        ("platform", "restore_check"),
        ("vikunja", "vikunja"),
        ("vikunja", "restore_check"),
        ("postgres", "postgres"),
        ("template1", "restore_check"),
        ("restore_check", "platform"),
        ("restore_check", "vikunja"),
        ("restore_check", "postgres"),
        ("restore_check", "platform_app"),
        ("", "restore_check"),
        ("restore_check", ""),
        ("restore_check-evil", "restore_check"),
        ("not_restore_check", "restore_check"),
    ],
)
def test_check_refuses_live_database_names_and_roles(
    seeded_backup: SeededBackup,
    pg_server: PgServer,
    bad_db: str,
    bad_user: str,
) -> None:
    live_env = {
        **seeded_backup.platform_owner,
        "PGDATABASE": bad_db,
        "PGUSER": bad_user,
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
    }
    before_live = _foreign_objects(seeded_backup.platform_owner)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestorePreflightError),
    ):
        restore_load.check_set(live_env, folder)

    # The live platform database was never touched.
    assert _foreign_objects(seeded_backup.platform_owner) == before_live
    # Plain files were cleaned up on failure.
    assert _work_names(seeded_backup.work) == set()


def test_check_refuses_a_marked_database_even_named_restore_check(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    engine = create_sync(scratch_target.env)
    try:
        with engine.begin() as conn:
            database_mark.write(conn, database_mark.Open())
            conn.exec_driver_sql("CREATE TABLE public.keep_me (id int)")
    finally:
        engine.dispose()

    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestorePreflightError, match="database mark"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    # Neither the table nor the mark was touched.
    assert _foreign_objects(scratch_target.env) == [("relation", "keep_me")]


def test_check_refuses_privileged_scratch_role(
    seeded_backup: SeededBackup, pg_server: PgServer
) -> None:
    suffix = uuid.uuid4().hex[:12]
    name = f"restore_check_{suffix}"
    with pg_server.admin_connection() as conn:
        conn.execute(
            sql.SQL("CREATE ROLE {} LOGIN CREATEDB").format(sql.Identifier(name))
        )
        conn.execute(
            sql.SQL("CREATE DATABASE {} OWNER {}").format(
                sql.Identifier(name), sql.Identifier(name)
            )
        )
    priv_env = {
        **_pg_env(pg_server, name, name),
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
    }
    try:
        with (
            backup_set.Folder(seeded_backup.work) as folder,
            pytest.raises(RestorePreflightError, match="CREATEDB"),
        ):
            restore_load.check_set(priv_env, folder)
    finally:
        _drop_database(pg_server, name)
        with pg_server.admin_connection() as conn:
            conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(name)))


def test_restore_check_role_cannot_connect_to_live_platform_database(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    live_as_scratch = {
        **seeded_backup.platform_owner,
        "PGUSER": scratch_target.role,
    }
    with (
        pytest.raises(psycopg.OperationalError, match="permission denied"),
        connect(live_as_scratch),
    ):
        pass


# ---------------------------------------------------------------------------
# Step 2: End-to-end check, diff detection, corruption, size limit, signals, lock
# ---------------------------------------------------------------------------


def test_check_restores_seeded_platform_and_vikunja_and_cleans_up(
    seeded_backup: SeededBackup,
    _seeded_backup_template: SeededBackup,
    scratch_target: ScratchEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key, value in scratch_target.env.items():
        monkeypatch.setenv(key, value)

    exit_code = cli.main(["backup", "check", "--work", str(seeded_backup.work)])
    assert exit_code == 0

    # Scratch database is completely empty afterwards.
    assert _foreign_objects(scratch_target.env) == []
    # PUBLIC cannot connect to the scratch database after check ran REVOKE ALL ... FROM PUBLIC.
    with connect(scratch_target.env) as conn:
        public_connect = conn.execute(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')"
        ).fetchone()
    assert public_connect == (False,)

    # The last successful check is readable cluster-wide from the platform connection
    # without connecting to restore_check.
    plat_engine = create_sync(seeded_backup.platform_owner)
    try:
        with plat_engine.connect() as conn:
            record = restore_load.read_last_check(
                conn, database=scratch_target.database
            )
    finally:
        plat_engine.dispose()
    assert record is not None
    assert record.databases == ("platform", "vikunja")
    assert record.checked_at >= record.taken_at

    # All plain files are deleted; sealed set in out/ is untouched.
    assert _work_names(seeded_backup.work) == set()
    assert _work_names(seeded_backup.out) == {
        "platform.dump.age",
        "vikunja.dump.age",
        "set.json.age",
        "upload.json",
    }

    # A second check succeeds on the database that now carries the restore-check v1 comment.
    second_work = tmp_path / "work_second"
    shutil.copytree(_seeded_backup_template.work, second_work)
    second_work.chmod(0o700)
    assert cli.main(["backup", "check", "--work", str(second_work)]) == 0
    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(second_work) == set()


def _mutate_facts(work: Path, mutator: Any) -> None:
    facts_path = work / backup_set.FACTS_FILE
    data = json.loads(facts_path.read_text(encoding="utf-8"))
    mutator(data)
    facts_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def test_check_names_missing_table_and_cleans_up(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    def add_phantom_table(data: dict[str, Any]) -> None:
        data["databases"]["platform"]["tables"]["phantom_table"] = {
            "rows": 1,
            "digest": "42",
        }

    _mutate_facts(seeded_backup.work, add_phantom_table)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestoreVerificationError, match="table phantom_table: missing"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


def test_check_names_changed_row_and_cleans_up(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    def corrupt_digest(data: dict[str, Any]) -> None:
        users = data["databases"]["platform"]["tables"]["users"]
        users["digest"] = str(int(users["digest"]) + 1)

    _mutate_facts(seeded_backup.work, corrupt_digest)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestoreVerificationError, match="table users: content differs"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


def test_check_names_sequence_set_back_and_cleans_up(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    def advance_expected_sequence(data: dict[str, Any]) -> None:
        seqs = data["databases"]["vikunja"]["sequences"]
        assert "tasks_id_seq" in seqs
        seqs["tasks_id_seq"]["last_value"] += 10

    _mutate_facts(seeded_backup.work, advance_expected_sequence)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(
            RestoreVerificationError,
            match="sequence tasks_id_seq: behind the expected value",
        ),
    ):
        restore_load.check_set(scratch_target.env, folder)

    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


@pytest.mark.parametrize(
    "corrupt_fn",
    [
        pytest.param(_corrupt_truncated_head, id="truncated-head"),
        pytest.param(_corrupt_truncated_tail, id="truncated-tail"),
        pytest.param(_corrupt_garbage, id="broken"),
        pytest.param(_corrupt_body, id="corrupted-body"),
    ],
)
def test_check_fails_on_broken_and_truncated_dump_and_cleans_up(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    corrupt_fn: Any,
) -> None:
    dump_path = seeded_backup.work / "platform.dump"
    dump_path.write_bytes(corrupt_fn(dump_path.read_bytes()))

    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestoreLoadError),
    ):
        restore_load.check_set(scratch_target.env, folder)

    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


def test_check_refuses_database_above_max_bytes_and_names_setting(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestorePreflightError, match="--max-bytes"),
    ):
        restore_load.check_set(scratch_target.env, folder, max_bytes=1024)

    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


def test_check_cleans_scratch_and_plain_files_on_signal_interruption(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for key, value in scratch_target.env.items():
        monkeypatch.setenv(key, value)

    real_snapshot = digests.snapshot_digests

    def interrupt_after_load(*args: Any, **kwargs: Any) -> Any:
        # Objects have just been loaded into the scratch DB; interrupt before digests finish.
        signal.raise_signal(signal.SIGTERM)
        return real_snapshot(*args, **kwargs)

    monkeypatch.setattr(digests, "snapshot_digests", interrupt_after_load)

    with pytest.raises(SystemExit) as caught:
        cli.main(["backup", "check", "--work", str(seeded_backup.work)])
    assert caught.value.code == 143

    # Scratch database is emptied and plain files are removed even after SIGTERM.
    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


def test_a_killed_check_leaving_objects_does_not_disturb_the_next_check(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    # Simulate a previous check killed with SIGKILL mid-restore.
    with connect(scratch_target.env) as conn:
        run_sql(
            conn,
            "CREATE TABLE public.leftover (id serial PRIMARY KEY, note text); "
            "INSERT INTO public.leftover (note) VALUES ('stale');",
        )
    assert _foreign_objects(scratch_target.env) != []

    with backup_set.Folder(seeded_backup.work) as folder:
        checked = restore_load.check_set(scratch_target.env, folder)

    assert set(checked) == {"platform", "vikunja"}
    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()


def test_two_checks_at_once_wait_on_advisory_lock_and_second_fails_cleanly(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Copy the plain work folder so both checks have their own folder but target
    # the same scratch database.
    second_work = tmp_path / "work2"
    shutil.copytree(seeded_backup.work, second_work)
    second_work.chmod(0o700)

    first_loaded = threading.Event()
    release_first = threading.Event()
    real_snapshot = digests.snapshot_digests

    def pause_first(*args: Any, **kwargs: Any) -> Any:
        if not first_loaded.is_set():
            first_loaded.set()
            assert release_first.wait(timeout=30)
        return real_snapshot(*args, **kwargs)

    monkeypatch.setattr(digests, "snapshot_digests", pause_first)

    first_result: list[dict[backup_set.DatabaseName, digests.DatabaseDigests]] = []
    first_error: list[BaseException] = []

    def run_first() -> None:
        try:
            with backup_set.Folder(seeded_backup.work) as folder:
                first_result.append(
                    restore_load.check_set(
                        scratch_target.env, folder, lock_timeout_s=30.0
                    )
                )
        except BaseException as exc:  # noqa: BLE001
            first_error.append(exc)
            first_loaded.set()

    with background(run_first) as thread:
        thread.start()
        try:
            assert first_loaded.wait(timeout=30)
            assert not first_error, first_error
            # Second check waits on the advisory lock and fails cleanly with LockTimeout.
            with (
                backup_set.Folder(second_work) as folder2,
                pytest.raises(LockTimeout, match="restore-check lock"),
            ):
                restore_load.check_set(scratch_target.env, folder2, lock_timeout_s=0.3)
            # First check's objects in the scratch database were NOT touched by the second check.
            assert _foreign_objects(scratch_target.env) != []
        finally:
            release_first.set()

    assert not first_error, first_error
    assert len(first_result) == 1
    assert set(first_result[0]) == {"platform", "vikunja"}
    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()
    assert _work_names(second_work) == set()

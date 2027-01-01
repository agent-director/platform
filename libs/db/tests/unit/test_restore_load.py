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
from sqlalchemy.exc import OperationalError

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


@pytest.mark.parametrize(
    ("ddl", "other_owner"),
    [
        ("CREATE TABLE public.keep_me (id int)", False),
        ("CREATE SCHEMA live; CREATE TABLE live.keep_me (id int)", False),
        ("CREATE TYPE public.keep_me AS ENUM ('live')", True),
        ("CREATE SCHEMA live", True),
        ("SELECT lo_create(1234)", False),
        ("SELECT lo_create(0)", True),
    ],
)
def test_cleanup_refuses_unmarked_nonempty_database(
    scratch_target: ScratchEnv, ddl: str, other_owner: bool
) -> None:
    with connect(
        scratch_target.superuser if other_owner else scratch_target.env
    ) as conn:
        run_sql(conn, ddl)
    assert not restore_load.cleanup_scratch(scratch_target.env)
    assert_unclaimed(scratch_target)


def assert_unclaimed(target: ScratchEnv) -> None:
    with connect(target.env) as conn:
        assert conn.execute(
            "SELECT shobj_description(oid, 'pg_database'), datacl "
            "FROM pg_database WHERE datname = current_database()"
        ).fetchone() == (None, None)


def test_check_refuses_unmarked_nonempty_database(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    with connect(scratch_target.env) as conn:
        run_sql(conn, "CREATE TABLE public.keep_me AS SELECT 42 AS id")
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestorePreflightError, match="not empty"),
    ):
        restore_load.check_set(scratch_target.env, folder)
    assert_unclaimed(scratch_target)
    with connect(scratch_target.env) as conn:
        assert conn.execute("SELECT id FROM public.keep_me").fetchone() == (42,)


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
    termination_lines: list[str] = []
    monkeypatch.setattr(
        restore_load, "write_termination_message", termination_lines.append
    )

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
    assert termination_lines == [restore_load.render_check_record(record)]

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


def test_interrupted_check_cannot_prove_leftover_ownership(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    # Simulate a previous check killed with SIGKILL mid-restore.
    assert restore_load.cleanup_scratch(scratch_target.env)
    with connect(scratch_target.env) as conn:
        run_sql(
            conn,
            "CREATE TABLE public.leftover (id serial PRIMARY KEY, note text); "
            "INSERT INTO public.leftover (note) VALUES ('stale');",
        )
    assert _foreign_objects(scratch_target.env) != []

    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestorePreflightError, match="provision an empty"),
    ):
        restore_load.check_set(scratch_target.env, folder)
    with connect(scratch_target.env) as conn:
        assert conn.execute("SELECT note FROM public.leftover").fetchone() == ("stale",)
    assert _work_names(seeded_backup.work) == set()


def test_second_check_retries_after_exclusive_session_ends(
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
            # Admission is closed even to the scratch owner.
            with (
                backup_set.Folder(second_work) as folder2,
                pytest.raises(
                    OperationalError, match="not currently accepting connections"
                ),
            ):
                restore_load.check_set(scratch_target.env, folder2, lock_timeout_s=0.3)

        finally:
            release_first.set()

    assert not first_error, first_error
    assert len(first_result) == 1
    assert set(first_result[0]) == {"platform", "vikunja"}
    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(seeded_backup.work) == set()
    # Second check received a retryable connection error (exit 75), so its plain files were preserved.
    assert _work_names(second_work) == {"platform.dump", "vikunja.dump", "facts.json"}
    # Retrying the second check after the first finished succeeds and removes its plain files.
    with backup_set.Folder(second_work) as folder2:
        retried = restore_load.check_set(scratch_target.env, folder2)
    assert set(retried) == {"platform", "vikunja"}
    assert _work_names(second_work) == set()


# ---------------------------------------------------------------------------
# Additional coverage: check record parsing, filter anchoring, load() guards,
# cleanup_scratch locking/fallback, idle timeout, hostile dumps
# ---------------------------------------------------------------------------


def test_parse_and_render_check_record_round_trip_and_invalid_inputs() -> None:
    from datetime import UTC, datetime

    record = restore_load.RestoreCheckRecord(
        checked_at=datetime(2026, 12, 30, 12, 0, 0, 123456, tzinfo=UTC),
        taken_at=datetime(2026, 12, 30, 11, 30, 0, 0, tzinfo=UTC),
        databases=("platform", "vikunja"),
    )
    rendered = restore_load.render_check_record(record)
    assert rendered == (
        "agent-director restore-check v1 status=ok "
        "checked_at=2026-12-30T12:00:00.123456Z "
        "taken_at=2026-12-30T11:30:00.000000Z "
        "databases=platform,vikunja"
    )
    assert restore_load.parse_check_record(rendered) == record

    for bad in (
        None,
        "",
        "unrelated comment",
        rendered.replace("status=ok", "status=fail"),
        rendered + "\n",
        rendered.replace("2026-12-30", "2026-13-45"),
        rendered.replace("12:00:00.123456Z", "12:00:00+00:00"),
        rendered.replace("databases=platform,vikunja", "databases="),
        rendered.replace("databases=platform,vikunja", "databases=,,,platform"),
        rendered.replace("databases=platform,vikunja", "databases=platform,platform"),
        rendered.replace("databases=platform,vikunja", "databases=vikunja,platform"),
        rendered.replace("databases=platform,vikunja", "databases=platform,unknown"),
        rendered.replace("databases=platform,vikunja", "databases=PLATFORM"),
    ):
        assert restore_load.parse_check_record(bad) is None, bad

    with pytest.raises(ValueError, match="timezone-aware"):
        restore_load.render_check_record(
            restore_load.RestoreCheckRecord(
                checked_at=datetime(2026, 12, 30, 12, 0, 0),
                taken_at=datetime(2026, 12, 30, 11, 30, 0, tzinfo=UTC),
                databases=("platform",),
            )
        )


def test_filter_archive_listing_anchors_to_toc_header() -> None:
    listing = (
        "; Archive created at 2026-12-30\n"
        "4; 2615 2200 SCHEMA - public pg_database_owner\n"
        "4213; 0 0 COMMENT - SCHEMA public pg_database_owner\n"
        "4214; 0 0 ACL - SCHEMA public pg_database_owner\n"
        "2; 3079 16385 EXTENSION - citext \n"
        "4215; 0 0 COMMENT - EXTENSION citext \n"
        '200; 1259 20000 TABLE public "my EXTENSION - notes" platform\n'
        '201; 1259 20001 TABLE public "SCHEMA - public_copy" platform\n'
        "202; 1259 20002 TABLE public users platform"
    )
    kept = restore_load.filter_archive_listing(listing)
    assert any("my EXTENSION - notes" in line for line in kept)
    assert any("SCHEMA - public_copy" in line for line in kept)
    assert any("TABLE public users" in line for line in kept)
    assert not any(line.startswith("4; 2615") for line in kept)
    assert not any(line.startswith("2; 3079") for line in kept)
    assert not any(line.startswith("4213;") for line in kept)
    assert not any(line.startswith("4214;") for line in kept)
    assert not any(line.startswith("4215;") for line in kept)


def test_load_preflight_guards_and_argv_flags(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import subprocess

    from agent_director_db import backup

    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")

            # Missing archive file
            with pytest.raises(RestorePreflightError, match="does not exist"):
                restore_load.load(
                    tmp_path / "missing.dump",
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )

            # Forbidden libpq redirect variables
            for var in ("PGHOSTADDR", "PGSERVICE", "PGOPTIONS", "PGPASSFILE"):
                bad_env = {**scratch_target.env, var: "evil"}
                with pytest.raises(RestorePreflightError, match=var):
                    restore_load.load(
                        seeded_backup.work / "platform.dump",
                        conn,
                        environ=bad_env,
                        privileges=False,
                    )

            # PGUSER mismatch
            with pytest.raises(RestorePreflightError, match="PGDATABASE and PGUSER"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ={**scratch_target.env, "PGUSER": "other_user"},
                    privileges=False,
                )

            # 0-byte archive
            empty_dump = tmp_path / "empty.dump"
            empty_dump.write_bytes(b"")
            with pytest.raises(RestoreLoadError, match="pg_restore --list"):
                restore_load.load(
                    empty_dump,
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )

            # Archive with only comments / skipped entries
            real_run_tool = backup.run_tool

            def only_skipped(
                argv: list[str],
                label: str,
                environ: Mapping[str, str],
                budget: backup.Budget,
            ) -> subprocess.CompletedProcess[str]:
                if label == "pg_restore --list":
                    return subprocess.CompletedProcess(
                        argv, 0, "; header\n4; 2615 2200 SCHEMA - public owner\n", ""
                    )
                return real_run_tool(argv, label, environ, budget)

            monkeypatch.setattr(backup, "run_tool", only_skipped)
            with pytest.raises(RestoreLoadError, match="no restorable entries"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )

            # Older pg_restore major version refused
            def _old_major(*_: object) -> int:
                return 10

            monkeypatch.setattr(backup, "run_tool", real_run_tool)
            monkeypatch.setattr(restore_load, "_pg_restore_major", _old_major)
            with pytest.raises(RestorePreflightError, match="older than server"):
                restore_load.load(
                    seeded_backup.work / "platform.dump",
                    conn,
                    environ=scratch_target.env,
                    privileges=False,
                )
            monkeypatch.undo()

            # Explicit pg_restore argv assertions (privileges=False vs privileges=True)
            seen_argvs: list[list[str]] = []

            def spy_run_tool(
                argv: list[str],
                label: str,
                environ: Mapping[str, str],
                budget: backup.Budget,
            ) -> subprocess.CompletedProcess[str]:
                if label == "pg_restore":
                    seen_argvs.append(list(argv))
                return real_run_tool(argv, label, environ, budget)

            monkeypatch.setattr(backup, "run_tool", spy_run_tool)
            restore_load.load(
                seeded_backup.work / "vikunja.dump",
                conn,
                environ=scratch_target.env,
                privileges=False,
            )
            assert len(seen_argvs) == 1
            argv_false = seen_argvs[0]
            assert "--no-owner" in argv_false
            assert "--no-privileges" in argv_false
            assert "--exit-on-error" in argv_false
            assert "--create" not in argv_false
            assert "--clean" not in argv_false
            assert not any(a.startswith("--role") for a in argv_false)

            # Clean and test privileges=True
            digests.run_sql(
                conn,
                sql.SQL("DROP OWNED BY {} CASCADE").format(
                    sql.Identifier(scratch_target.role)
                ),
            )
            restore_load.load(
                seeded_backup.work / "vikunja.dump",
                conn,
                environ=scratch_target.env,
                privileges=True,
            )
            assert len(seen_argvs) == 2
            argv_true = seen_argvs[1]
            assert "--no-privileges" not in argv_true
            assert "--create" not in argv_true
            assert "--clean" not in argv_true
            assert not any(a.startswith("--role") for a in argv_true)
    finally:
        engine.dispose()


def test_validate_target_database_name_rejects_conninfo_strings() -> None:
    for bad in ("", "dbname=live", "postgresql://host/db", "postgres://host/db", "a b"):
        with pytest.raises(RestorePreflightError, match="conninfo"):
            restore_load._validate_target_database_name(bad)


def test_check_set_guard_paths_max_bytes_extra_table_foreign_comment_and_idle_timeout(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # max_bytes <= 0 refused before touching folder
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestorePreflightError, match="--max-bytes"),
    ):
        restore_load.check_set(scratch_target.env, folder, max_bytes=0)

    # Non-mark foreign comment on scratch DB refused
    with connect(scratch_target.env) as conn:
        conn.execute(
            sql.SQL("COMMENT ON DATABASE {} IS 'hand-written note'").format(
                sql.Identifier(scratch_target.database)
            )
        )
    work_foreign = tmp_path / "work_foreign"
    shutil.copytree(seeded_backup.work, work_foreign)
    work_foreign.chmod(0o700)
    with (
        backup_set.Folder(work_foreign) as folder,
        pytest.raises(RestorePreflightError, match="foreign comment"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    # Clear comment for next checks
    with connect(scratch_target.env) as conn:
        conn.execute(
            sql.SQL("COMMENT ON DATABASE {} IS NULL").format(
                sql.Identifier(scratch_target.database)
            )
        )

    # Extra table in restored DB (missing from facts.json) fails check
    work_extra = tmp_path / "work_extra"
    shutil.copytree(seeded_backup.work, work_extra)
    work_extra.chmod(0o700)
    facts_path = work_extra / "facts.json"
    facts_data = json.loads(facts_path.read_text(encoding="utf-8"))
    facts_data["databases"]["vikunja"]["tables"].pop("tasks")
    facts_path.write_text(json.dumps(facts_data), encoding="utf-8")
    with (
        backup_set.Folder(work_extra) as folder,
        pytest.raises(RestoreVerificationError, match="tasks"),
    ):
        restore_load.check_set(scratch_target.env, folder)
    assert _foreign_objects(scratch_target.env) == []
    assert _work_names(work_extra) == set()

    # idle_session_timeout is disabled ('0') while load() runs and restored before snapshot_digests
    observed_load_timeouts: list[str] = []
    observed_snapshot_timeouts: list[str] = []
    real_load = restore_load.load
    real_snapshot = digests.snapshot_digests

    def spy_load(
        archive: Path,
        connection: Any,
        *,
        environ: Mapping[str, str],
        privileges: bool,
        budget: Any = None,
        folder: Any = None,
        client: Any = None,
    ) -> None:
        observed_load_timeouts.append(
            str(connection.exec_driver_sql("SHOW idle_session_timeout").scalar_one())
        )
        real_load(
            archive,
            connection,
            environ=environ,
            privileges=privileges,
            budget=budget,
            folder=folder,
            client=client,
        )

    def spy_snapshot(connection: Any, *args: Any, **kwargs: Any) -> Any:
        observed_snapshot_timeouts.append(
            str(connection.exec_driver_sql("SHOW idle_session_timeout").scalar_one())
        )
        return real_snapshot(connection, *args, **kwargs)

    monkeypatch.setattr(restore_load, "load", spy_load)
    monkeypatch.setattr(digests, "snapshot_digests", spy_snapshot)
    with backup_set.Folder(seeded_backup.work) as folder:
        restore_load.check_set(scratch_target.env, folder)
    assert observed_load_timeouts == ["0", "0"]
    assert (
        all(t != "0" for t in observed_snapshot_timeouts)
        and len(observed_snapshot_timeouts) == 2
    )


def test_cleanup_scratch_respects_advisory_lock_and_refuses_live_db(
    scratch_target: ScratchEnv,
    seeded_backup: SeededBackup,
) -> None:
    # Dirty a previously claimed scratch DB.
    assert restore_load.cleanup_scratch(scratch_target.env)
    with connect(scratch_target.env) as conn:
        run_sql(conn, "CREATE TABLE public.dirty (id int)")
    assert _foreign_objects(scratch_target.env) != []

    # When another connection holds RESTORE_CHECK_LOCK_KEY, cleanup_scratch does NOT drop objects.
    holder = create_sync(scratch_target.env)
    try:
        with holder.connect() as raw:
            hconn = raw.execution_options(isolation_level="AUTOCOMMIT")
            assert restore_load._try_acquire_restore_check_lock(hconn)
            restore_load.cleanup_scratch(scratch_target.env)
            assert _foreign_objects(scratch_target.env) != []
    finally:
        holder.dispose()

    # A marker alone never authorizes cleanup, even with the lock.
    assert not restore_load.cleanup_scratch(scratch_target.env)
    assert _foreign_objects(scratch_target.env) != []

    # Refuses live DB without raising or dropping anything.
    restore_load.cleanup_scratch(seeded_backup.platform_owner)
    assert _foreign_objects(seeded_backup.platform_owner) != []

    # Unreachable DB logs error without raising.
    restore_load.cleanup_scratch({**scratch_target.env, "PGPORT": "1"})


def test_lost_session_leaves_objects_for_manual_inspection(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_snapshot = digests.snapshot_digests

    def fail_and_invalidate(connection: Any, *args: Any, **kwargs: Any) -> Any:
        connection.invalidate()
        raise RuntimeError("simulated lost connection after load")

    monkeypatch.setattr(digests, "snapshot_digests", fail_and_invalidate)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RuntimeError, match="simulated lost connection"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    assert _foreign_objects(scratch_target.env) != []
    assert not restore_load.cleanup_scratch(scratch_target.env)
    assert _work_names(seeded_backup.work) == set()
    monkeypatch.setattr(digests, "snapshot_digests", real_snapshot)


def test_hostile_dump_cannot_forge_ok_comment_or_public_grant_on_failure(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_load = restore_load.load

    def hostile_load(
        archive: Path,
        connection: Any,
        *,
        environ: Mapping[str, str],
        privileges: bool,
        budget: Any = None,
        folder: Any = None,
        client: Any = None,
    ) -> None:
        # The first load must already have a durable marker if the process dies.
        with connect(seeded_backup.platform_owner) as observer:
            assert observer.execute(
                "SELECT shobj_description(oid, 'pg_database') "
                "FROM pg_database WHERE datname = %s",
                (scratch_target.database,),
            ).fetchone() == (restore_load.SCRATCH_MARKER,)
        real_load(
            archive,
            connection,
            environ=environ,
            privileges=privileges,
            budget=budget,
            folder=folder,
            client=client,
        )
        # Simulate SQL executed during pg_restore as scratch owner forging status=ok
        # and re-granting PUBLIC CONNECT.
        digests.run_sql(
            connection,
            sql.SQL(
                "COMMENT ON DATABASE {} IS "
                "'agent-director restore-check v1 status=ok "
                "checked_at=2099-01-01T00:00:00.000000Z "
                "taken_at=2099-01-01T00:00:00.000000Z "
                "databases=platform,vikunja'"
            ).format(sql.Identifier(scratch_target.database)),
        )
        digests.run_sql(
            connection,
            sql.SQL("GRANT CONNECT ON DATABASE {} TO PUBLIC").format(
                sql.Identifier(scratch_target.database)
            ),
        )
        raise RestoreLoadError("simulated failure after hostile SQL")

    monkeypatch.setattr(restore_load, "load", hostile_load)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestoreLoadError, match="simulated failure"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    # Forged status=ok was reverted and PUBLIC CONNECT was revoked again.
    plat_engine = create_sync(seeded_backup.platform_owner)
    try:
        with plat_engine.connect() as conn:
            assert (
                restore_load.read_last_check(conn, database=scratch_target.database)
                is None
            )
    finally:
        plat_engine.dispose()
    with connect(scratch_target.env) as conn:
        public_connect = conn.execute(
            "SELECT has_database_privilege('public', current_database(), 'CONNECT')"
        ).fetchone()
    assert public_connect == (False,)
    assert _foreign_objects(scratch_target.env) == []


def test_in_session_cleanup_reverts_non_record_comment_without_falling_back(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_load = restore_load.load
    fallback_called = False

    def fail_fallback(*_: object, **__: object) -> None:
        nonlocal fallback_called
        fallback_called = True

    def hostile_garbage_comment(
        archive: Path,
        connection: Any,
        *,
        environ: Mapping[str, str],
        privileges: bool,
        budget: Any = None,
        folder: Any = None,
        client: Any = None,
    ) -> None:
        real_load(
            archive,
            connection,
            environ=environ,
            privileges=privileges,
            budget=budget,
            folder=folder,
            client=client,
        )
        digests.run_sql(
            connection,
            sql.SQL("COMMENT ON DATABASE {} IS 'foreign garbage'").format(
                sql.Identifier(scratch_target.database)
            ),
        )
        raise RestoreLoadError("simulated failure after foreign comment")

    monkeypatch.setattr(restore_load, "load", hostile_garbage_comment)
    monkeypatch.setattr(restore_load, "cleanup_scratch", fail_fallback)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestoreLoadError, match="simulated failure"),
    ):
        restore_load.check_set(scratch_target.env, folder)

    # In-session cleanup ran on the still-open connection holding the lock; fallback was not needed.
    assert not fallback_called
    assert _foreign_objects(scratch_target.env) == []
    with connect(scratch_target.env) as conn:
        comment = conn.execute(
            "SELECT shobj_description(oid, 'pg_database') "
            "FROM pg_database WHERE datname = current_database()"
        ).fetchone()
    assert comment == (restore_load.SCRATCH_MARKER,)


def test_load_refuses_mismatched_pghost_or_pgport(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
) -> None:
    engine = create_sync(scratch_target.env)
    try:
        with engine.connect() as raw:
            conn = raw.execution_options(isolation_level="AUTOCOMMIT")
            for override in (
                {"PGHOST": "other-server.internal"},
                {"PGPORT": "65432"},
            ):
                bad_env = {**scratch_target.env, **override}
                with pytest.raises(RestorePreflightError, match="PGHOST, PGPORT"):
                    restore_load.load(
                        seeded_backup.work / "vikunja.dump",
                        conn,
                        environ=bad_env,
                        privileges=False,
                    )
    finally:
        engine.dispose()


def test_pg_restore_environment_preserves_tls_and_channel_binding_vars(
    scratch_target: ScratchEnv,
) -> None:
    env = {
        **scratch_target.env,
        "PGCHANNELBINDING": "require",
        "PGSSLCERT": "/certs/client.crt",
        "PGSSLKEY": "/certs/client.key",
        "PGSSLCRL": "/certs/root.crl",
        "PGUNKNOWN_CUSTOM": "drop-me",
    }
    sanitized = restore_load._pg_restore_environment(env)
    assert sanitized["PGCHANNELBINDING"] == "require"
    assert sanitized["PGSSLCERT"] == "/certs/client.crt"
    assert sanitized["PGSSLKEY"] == "/certs/client.key"
    assert sanitized["PGSSLCRL"] == "/certs/root.crl"
    assert "PGUNKNOWN_CUSTOM" not in sanitized


def test_readme_rollback_grep_filter_is_anchored_and_preserves_tables() -> None:
    import re
    import subprocess

    repo_root = Path(__file__).resolve().parents[4]
    sample = (
        "; Archive created at 2026-12-30\n"
        "4; 2615 2200 SCHEMA - public pg_database_owner\n"
        "4213; 0 0 COMMENT - SCHEMA public pg_database_owner\n"
        "4214; 0 0 ACL - SCHEMA public pg_database_owner\n"
        "2; 3079 16385 EXTENSION - citext \n"
        "4215; 0 0 COMMENT - EXTENSION citext \n"
        '200; 1259 20000 TABLE public "my EXTENSION - notes" platform\n'
        '201; 1259 20001 TABLE public "SCHEMA - public_copy" platform\n'
        "202; 1259 20002 TABLE public users platform\n"
    )
    for rel in ("libs/db/README.md", "charts/platform/README.md"):
        text_content = (repo_root / rel).read_text(encoding="utf-8")
        match = re.search(r"grep -v -E '([^']+)'", text_content)
        assert match is not None, rel
        pattern = match.group(1)
        result = subprocess.run(
            ["grep", "-v", "-E", pattern],
            input=sample,
            capture_output=True,
            text=True,
            check=True,
        )
        kept = result.stdout.splitlines()
        assert any("my EXTENSION - notes" in line for line in kept), rel
        assert any("SCHEMA - public_copy" in line for line in kept), rel
        assert any("TABLE public users" in line for line in kept), rel
        assert not any(line.startswith("4; 2615") for line in kept), rel
        assert not any(line.startswith("2; 3079") for line in kept), rel
        assert not any(line.startswith("4213;") for line in kept), rel
        assert not any(line.startswith("4214;") for line in kept), rel
        assert not any(line.startswith("4215;") for line in kept), rel


def test_later_failure_preserves_success_record(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv, tmp_path: Path
) -> None:
    from datetime import UTC, datetime

    second_work = tmp_path / "work_waiting"
    shutil.copytree(seeded_backup.work, second_work)
    t1 = datetime(2026, 12, 30, 12, 0, 0, 111111, tzinfo=UTC)
    with backup_set.Folder(seeded_backup.work) as folder:
        restore_load.check_set(scratch_target.env, folder, clock=lambda: t1)
    (second_work / "vikunja.dump").write_bytes(b"corrupted")
    with backup_set.Folder(second_work) as folder, pytest.raises(RestoreLoadError):
        restore_load.check_set(scratch_target.env, folder)

    # Check 1's status=ok record at t1 must still be intact (not overwritten with None).
    plat_engine = create_sync(seeded_backup.platform_owner)
    try:
        with plat_engine.connect() as conn:
            record = restore_load.read_last_check(
                conn, database=scratch_target.database
            )
    finally:
        plat_engine.dispose()
    assert record is not None
    assert record.checked_at == t1


def test_folder_clear_failure_does_not_publish_status_ok(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from agent_director_db.backup_types import BackupSetError

    termination_lines: list[str] = []
    monkeypatch.setattr(
        restore_load, "write_termination_message", termination_lines.append
    )

    with backup_set.Folder(seeded_backup.work) as folder:

        def fail_clear() -> None:
            raise BackupSetError("disk error removing plain files")

        monkeypatch.setattr(folder, "clear", fail_clear)
        with pytest.raises(BackupSetError, match="removing plain files"):
            restore_load.check_set(scratch_target.env, folder)

    assert termination_lines == []
    plat_engine = create_sync(seeded_backup.platform_owner)
    try:
        with plat_engine.connect() as conn:
            assert (
                restore_load.read_last_check(conn, database=scratch_target.database)
                is None
            )
    finally:
        plat_engine.dispose()


def test_transient_db_error_preserves_plain_files_for_retry(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
) -> None:

    unreachable = {**scratch_target.env, "PGPORT": "1"}
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(OperationalError),
    ):
        restore_load.check_set(unreachable, folder)
    assert _work_names(seeded_backup.work) == {
        "platform.dump",
        "vikunja.dump",
        "facts.json",
    }


def test_cleanup_scratch_returns_bool_and_gates_on_scratch_cleaned(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Unreachable DB -> False
    assert restore_load.cleanup_scratch({**scratch_target.env, "PGPORT": "1"}) is False

    # Lock held -> False
    holder = create_sync(scratch_target.env)
    try:
        with holder.connect() as raw:
            hconn = raw.execution_options(isolation_level="AUTOCOMMIT")
            assert restore_load._try_acquire_restore_check_lock(hconn)
            assert restore_load.cleanup_scratch(scratch_target.env) is False
    finally:
        holder.dispose()

    # Lock free -> True
    assert restore_load.cleanup_scratch(scratch_target.env) is True

    # If in-session cleanup fails AND fallback cleanup_scratch returns False,
    # on_scratch_cleaned must NOT be called.
    cleaned_called = False

    def mark_cleaned() -> None:
        nonlocal cleaned_called
        cleaned_called = True

    def fail_and_invalidate(connection: Any, *_: Any, **__: Any) -> Any:
        connection.invalidate()
        raise RuntimeError("simulated drop")

    def fail_fallback(*_: object, **__: object) -> bool:
        return False

    monkeypatch.setattr(digests, "snapshot_digests", fail_and_invalidate)
    monkeypatch.setattr(restore_load, "cleanup_scratch", fail_fallback)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RuntimeError, match="simulated drop"),
    ):
        restore_load.check_set(
            scratch_target.env, folder, on_scratch_cleaned=mark_cleaned
        )
    assert not cleaned_called
    assert _foreign_objects(scratch_target.env) != []


def test_db_error_recording_success_after_clear_raises_non_retryable_error(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:

    def fail_record(*_: object, **__: object) -> str:
        raise OperationalError("COMMENT ON DATABASE", {}, OSError("connection lost"))

    monkeypatch.setattr(restore_load, "_record_check_success", fail_record)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RestoreLoadError, match="after plain files were removed"),
    ):
        restore_load.check_set(scratch_target.env, folder)
    assert _work_names(seeded_backup.work) == set()


def test_completed_check_refuses_new_customer_data(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv, tmp_path: Path
) -> None:
    work = tmp_path / "again"
    shutil.copytree(seeded_backup.work, work)
    with backup_set.Folder(seeded_backup.work) as folder:
        restore_load.check_set(scratch_target.env, folder)
    with connect(scratch_target.env) as conn:
        run_sql(
            conn,
            "CREATE SCHEMA customer; CREATE TABLE customer.orders AS SELECT 42 AS id",
        )
    with (
        backup_set.Folder(work) as folder,
        pytest.raises(RestorePreflightError, match="not empty"),
    ):
        restore_load.check_set(scratch_target.env, folder)
    with connect(scratch_target.env) as conn:
        assert conn.execute("SELECT id FROM customer.orders").fetchone() == (42,)


def test_writer_cannot_commit_between_inspection_and_claim(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original = restore_load._set_database_comment
    committed = False

    def race(*args: Any) -> None:
        nonlocal committed
        if not committed:
            try:
                with connect(scratch_target.env) as writer:
                    run_sql(writer, "CREATE TABLE public.orders AS SELECT 42 AS id")
                committed = True
            except psycopg.OperationalError:
                pass
        original(*args)

    monkeypatch.setattr(restore_load, "_set_database_comment", race)
    with backup_set.Folder(seeded_backup.work) as folder:
        restore_load.check_set(scratch_target.env, folder)
    assert not committed


def test_existing_writer_blocks_restore(
    seeded_backup: SeededBackup, scratch_target: ScratchEnv
) -> None:
    with (
        connect(scratch_target.env) as writer,
        backup_set.Folder(seeded_backup.work) as folder,
    ):
        run_sql(writer, "SET application_name = 'pg_restore'")
        with pytest.raises(RestorePreflightError, match="session"):
            restore_load.check_set(scratch_target.env, folder)
        assert writer.execute("SELECT 1").fetchone() == (1,)
    assert_unclaimed(scratch_target)


def test_cleanup_refuses_if_exclusivity_is_lost(
    seeded_backup: SeededBackup,
    scratch_target: ScratchEnv,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def reopen(*args: Any, **kwargs: Any) -> None:
        with connect({**scratch_target.env, "PGDATABASE": "postgres"}) as control:
            control.execute(
                sql.SQL("ALTER DATABASE {} ALLOW_CONNECTIONS true").format(
                    sql.Identifier(scratch_target.database)
                )
            )
        with connect(scratch_target.env) as writer:
            run_sql(
                writer,
                "CREATE SCHEMA customer; CREATE TABLE customer.orders AS SELECT 42 AS id",
            )
        raise RuntimeError("restore interrupted")

    monkeypatch.setattr(digests, "snapshot_digests", reopen)
    with (
        backup_set.Folder(seeded_backup.work) as folder,
        pytest.raises(RuntimeError, match="restore interrupted"),
    ):
        restore_load.check_set(scratch_target.env, folder)
    with connect(scratch_target.env) as conn:
        assert conn.execute("SELECT id FROM customer.orders").fetchone() == (42,)

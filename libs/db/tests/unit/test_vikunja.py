"""Tests for Vikunja pre-migration inspection, backup coordination, and restore."""

import hashlib
import logging
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import psycopg
import pytest
from _backup_support import (
    MemoryWriter,
    backup_config,
    backup_environment,
    decrypt_file,
    new_identity,
)
from _migration_support import DbEnv, PgServer, RecordingHook, connect, run_sql
from psycopg import sql
from sqlalchemy.exc import DBAPIError

from agent_director_db import backup, cli, migrate, vikunja
from agent_director_db.engine import create_sync
from agent_director_db.vikunja import MigrationStatus, VikunjaState

_FIXTURE = Path(__file__).parent / "fixtures" / "vikunja_schema.sql"
_ARCHIVE_ENTRIES_TO_SKIP = re.compile(
    r" SCHEMA - public| COMMENT - SCHEMA public| ACL - SCHEMA public"
    r"| EXTENSION - | COMMENT - EXTENSION "
)
_OLDER_HEAD = "20260906180128"
_EXPECTED_HEAD = "20261217124829"
_NEWER_HEAD = "20261231235959"
_EXPECTED_COUNT = 2
_OPS_MODULES = (
    "ruamel",
    "ruamel.yaml",
    "pyrage",
    "cryptography",
    "boto3",
    "botocore",
    "s3transfer",
)


def _load_fixture(env: Mapping[str, str]) -> None:
    ddl = _FIXTURE.read_text(encoding="utf-8")
    with connect(env) as connection:
        run_sql(connection, ddl)


def _insert_migrations(env: Mapping[str, str], *ids: str) -> None:
    with connect(env) as connection:
        for migration_id in ids:
            connection.execute(
                "INSERT INTO public.migration (id, description) VALUES (%s, %s)",
                (migration_id, f"desc {migration_id}"),
            )


def _apply_env(monkeypatch: pytest.MonkeyPatch, environ: Mapping[str, str]) -> None:
    for name in list(os.environ):
        if name.startswith(("PG", "DB_BACKUP_", "AWS_")):
            monkeypatch.delenv(name)
    for name, value in environ.items():
        monkeypatch.setenv(name, value)


def _use_writer(monkeypatch: pytest.MonkeyPatch, writer: MemoryWriter) -> None:
    def build(_config: backup.BackupConfig) -> MemoryWriter:
        return writer

    monkeypatch.setattr(backup, "S3ObjectWriter", build)


def _table_names(env: Mapping[str, str]) -> set[str]:
    with connect(env) as connection:
        rows = run_sql(
            connection,
            """
            SELECT c.relname FROM pg_class c
            WHERE c.relnamespace = 'public'::regnamespace
              AND c.relkind IN ('r', 'p')
            """,
        ).fetchall()
    return {str(row[0]) for row in rows}


def _contents(env: Mapping[str, str], tables: tuple[str, ...]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    with connect(env) as connection:
        for table in tables:
            query = sql.SQL("SELECT t::text FROM public.{} AS t").format(
                sql.Identifier(table)
            )
            result[table] = sorted(row[0] for row in connection.execute(query))
    return result


# --- schema fixture -----------------------------------------------------------


def test_vikunja_schema_fixture_loads_as_plain_owner_role(fresh_db: DbEnv) -> None:
    with connect(fresh_db.owner) as connection:
        flags = run_sql(
            connection,
            """
            SELECT rolsuper, rolcreatedb, rolcreaterole
            FROM pg_roles WHERE rolname = current_user
            """,
        ).fetchone()
    assert flags == (False, False, False)

    _load_fixture(fresh_db.owner)

    assert {"migration", "users", "api_tokens"} <= _table_names(fresh_db.owner)


# --- read_state and classify --------------------------------------------------


def test_read_state_returns_none_without_migration_table(fresh_db: DbEnv) -> None:
    engine = create_sync(fresh_db.owner)
    try:
        with engine.connect() as conn:
            assert vikunja.read_state(conn) is None
    finally:
        engine.dispose()


def test_read_state_tracks_only_14_digit_ids_and_schema_init(fresh_db: DbEnv) -> None:
    _load_fixture(fresh_db.owner)
    engine = create_sync(fresh_db.owner)
    try:
        with engine.connect() as conn:
            assert vikunja.read_state(conn) == VikunjaState(
                head="", count=0, has_schema_init=False
            )

        _insert_migrations(fresh_db.owner, "SCHEMA_INIT")
        with engine.connect() as conn:
            assert vikunja.read_state(conn) == VikunjaState(
                head="", count=0, has_schema_init=True
            )

        _insert_migrations(fresh_db.owner, "custom_marker", _OLDER_HEAD, _EXPECTED_HEAD)
        with engine.connect() as conn:
            assert vikunja.read_state(conn) == VikunjaState(
                head=_EXPECTED_HEAD, count=2, has_schema_init=True
            )
    finally:
        engine.dispose()


@pytest.mark.parametrize(
    ("state", "has_other_objects", "expected_head", "expected_count", "expected"),
    [
        (None, False, _EXPECTED_HEAD, _EXPECTED_COUNT, MigrationStatus.FRESH),
        (None, True, _EXPECTED_HEAD, _EXPECTED_COUNT, MigrationStatus.UNMANAGED),
        (
            VikunjaState(_EXPECTED_HEAD, _EXPECTED_COUNT, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.CURRENT,
        ),
        (
            VikunjaState(_EXPECTED_HEAD, _EXPECTED_COUNT, True),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.CURRENT,
        ),
        (
            VikunjaState(_NEWER_HEAD, _EXPECTED_COUNT, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.AHEAD,
        ),
        (
            VikunjaState(_NEWER_HEAD, 1, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.AHEAD,
        ),
        (
            VikunjaState(_EXPECTED_HEAD, _EXPECTED_COUNT + 1, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.AHEAD,
        ),
        (
            VikunjaState(_OLDER_HEAD, _EXPECTED_COUNT, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.BEHIND,
        ),
        (
            VikunjaState(_OLDER_HEAD, _EXPECTED_COUNT + 3, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.BEHIND,
        ),
        (
            VikunjaState(_EXPECTED_HEAD, _EXPECTED_COUNT - 1, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.BEHIND,
        ),
        (
            VikunjaState("", 0, False),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.BEHIND,
        ),
        (
            VikunjaState("", 0, True),
            False,
            _EXPECTED_HEAD,
            _EXPECTED_COUNT,
            MigrationStatus.BEHIND,
        ),
    ],
)
def test_classify_covers_every_row(
    state: VikunjaState | None,
    has_other_objects: bool,
    expected_head: str,
    expected_count: int,
    expected: MigrationStatus,
) -> None:
    assert (
        vikunja.classify(state, has_other_objects, expected_head, expected_count)
        == expected
    )


def test_alembic_version_alone_is_classified_as_unmanaged(fresh_db: DbEnv) -> None:
    with connect(fresh_db.owner) as connection:
        run_sql(
            connection,
            "CREATE TABLE public.alembic_version (version_num VARCHAR(32) PRIMARY KEY)",
        )
    engine = create_sync(fresh_db.owner)
    try:
        with engine.connect() as conn:
            state = vikunja.read_state(conn)
            foreign = migrate.foreign_objects(conn, ignore=())
            status = vikunja.classify(
                state, bool(foreign), _EXPECTED_HEAD, _EXPECTED_COUNT
            )
    finally:
        engine.dispose()
    assert state is None
    assert foreign == [("relation", "alembic_version")]
    assert status == MigrationStatus.UNMANAGED


# --- prepare and CLI branches -------------------------------------------------


def test_prepare_behind_backs_up_once_with_expected_key_prefix(
    fresh_db: DbEnv,
    pg_server: PgServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _load_fixture(fresh_db.owner)
    _insert_migrations(fresh_db.owner, "20260901000000", _OLDER_HEAD)
    identity = new_identity()
    env = backup_environment(
        tmp_path, [str(identity.to_public())], fresh_db.owner, pg_server.bin_dir
    )
    _apply_env(monkeypatch, env)
    writer = MemoryWriter()
    _use_writer(monkeypatch, writer)

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "3",
        ]
    )

    assert code == cli.EXIT_OK
    assert len(writer.puts) == 1
    assert writer.puts[0].key.startswith(
        f"{fresh_db.database}/{_OLDER_HEAD}_to_{_EXPECTED_HEAD}/"
    )
    out = capsys.readouterr().out
    assert "status=BEHIND" in out
    assert f"backup s3://platform-db-backups/{writer.puts[0].key}" in out


@pytest.mark.parametrize("ids", [(), ("SCHEMA_INIT",)])
def test_prepare_behind_without_numeric_ids_uses_none_in_key(
    fresh_db: DbEnv,
    pg_server: PgServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ids: tuple[str, ...],
) -> None:
    _load_fixture(fresh_db.owner)
    _insert_migrations(fresh_db.owner, *ids)
    identity = new_identity()
    env = backup_environment(
        tmp_path, [str(identity.to_public())], fresh_db.owner, pg_server.bin_dir
    )
    _apply_env(monkeypatch, env)
    writer = MemoryWriter()
    _use_writer(monkeypatch, writer)

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            str(_EXPECTED_COUNT),
        ]
    )

    assert code == cli.EXIT_OK
    assert len(writer.puts) == 1
    assert writer.puts[0].key.startswith(
        f"{fresh_db.database}/none_to_{_EXPECTED_HEAD}/"
    )


@pytest.mark.parametrize("mode", ["FRESH", "CURRENT"])
def test_prepare_fresh_and_current_need_no_backup_env_or_import(
    fresh_db: DbEnv, mode: str
) -> None:
    if mode == "CURRENT":
        _load_fixture(fresh_db.owner)
        _insert_migrations(fresh_db.owner, "SCHEMA_INIT", _OLDER_HEAD, _EXPECTED_HEAD)
    program = f"""
import sys
for name in {_OPS_MODULES!r}:
    sys.modules[name] = None
from agent_director_db import cli
code = cli.main([
    "vikunja",
    "prepare",
    "--expected-head", "{_EXPECTED_HEAD}",
    "--expected-count", "{_EXPECTED_COUNT}",
])
assert code == 0, code
assert "agent_director_db.backup" not in sys.modules
"""
    process_env = {"PATH": os.environ.get("PATH", ""), **fresh_db.owner}
    result = subprocess.run(
        [sys.executable, "-I", "-c", program],
        env=process_env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert f"status={mode}" in result.stdout


def test_prepare_ahead_exits_one_without_calling_writer(
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _load_fixture(fresh_db.owner)
    _insert_migrations(fresh_db.owner, _OLDER_HEAD, _EXPECTED_HEAD, _NEWER_HEAD)
    _apply_env(monkeypatch, fresh_db.owner)
    writer = MemoryWriter()
    _use_writer(monkeypatch, writer)

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            str(_EXPECTED_COUNT),
        ]
    )

    assert code == cli.EXIT_ERROR
    assert writer.puts == []
    err = capsys.readouterr().err
    assert "image is older than the database" in err
    assert "newer chart" in err
    assert "restore procedure" in err


@pytest.mark.parametrize("foreign_table", ["stray_notes", "alembic_version"])
def test_prepare_unmanaged_exits_one_and_names_object(
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    foreign_table: str,
) -> None:
    with connect(fresh_db.owner) as connection:
        connection.execute(
            sql.SQL("CREATE TABLE public.{} (id int)").format(
                sql.Identifier(foreign_table)
            )
        )
    _apply_env(monkeypatch, fresh_db.owner)
    writer = MemoryWriter()
    _use_writer(monkeypatch, writer)

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            str(_EXPECTED_COUNT),
        ]
    )

    assert code == cli.EXIT_ERROR
    assert writer.puts == []
    err = capsys.readouterr().err
    assert foreign_table in err


def test_prepare_behind_without_backup_config_exits_one(
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _load_fixture(fresh_db.owner)
    _insert_migrations(fresh_db.owner, _OLDER_HEAD)
    _apply_env(monkeypatch, fresh_db.owner)

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            str(_EXPECTED_COUNT),
        ]
    )

    assert code == cli.EXIT_ERROR
    assert "BackupNotConfigured" in capsys.readouterr().err


def test_prepare_unreachable_database_exits_75(
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _apply_env(monkeypatch, {**fresh_db.owner, "PGPORT": "1"})

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            str(_EXPECTED_COUNT),
            "--lock-timeout",
            "1",
        ]
    )

    assert code == cli.EXIT_TEMPFAIL
    assert "database not reachable" in capsys.readouterr().err


def test_prepare_mid_run_dbapi_error_exits_75_with_retry_message(
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _apply_env(monkeypatch, fresh_db.owner)

    def lost_connection(_conn: object) -> VikunjaState | None:
        raise DBAPIError(
            "SELECT id FROM public.migration",
            {},
            psycopg.OperationalError("connection lost"),
        )

    monkeypatch.setattr(vikunja, "read_state", lost_connection)

    code = cli.main(
        [
            "vikunja",
            "prepare",
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            str(_EXPECTED_COUNT),
        ]
    )

    assert code == cli.EXIT_TEMPFAIL
    assert "retry the vikunja prepare" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [
        ["--expected-head", "2026", "--expected-count", "2"],
        ["--expected-head", "2026121712482a", "--expected-count", "2"],
        ["--expected-head", _EXPECTED_HEAD, "--expected-count", "0"],
        ["--expected-head", _EXPECTED_HEAD, "--expected-count", "-1"],
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--lock-timeout",
            "0",
        ],
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--lock-timeout",
            "-1",
        ],
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--lock-timeout",
            "nan",
        ],
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--dump-timeout",
            "0",
        ],
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--dump-timeout",
            "-1",
        ],
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--dump-timeout",
            "nan",
        ],
    ],
)
def test_prepare_rejects_invalid_arguments(args: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["vikunja", "prepare", *args])
    assert excinfo.value.code == 2


@pytest.mark.parametrize(
    ("users_state", "expect_hint"),
    [
        ("missing", True),
        ("empty", True),
        ("populated", False),
    ],
)
def test_interrupted_install_hint_depends_on_users_table(
    fresh_db: DbEnv,
    caplog: pytest.LogCaptureFixture,
    users_state: str,
    expect_hint: bool,
) -> None:
    if users_state == "missing":
        with connect(fresh_db.owner) as connection:
            run_sql(
                connection,
                """
                CREATE TABLE public.migration (
                    id VARCHAR(255) PRIMARY KEY,
                    description VARCHAR(255)
                )
                """,
            )
    else:
        _load_fixture(fresh_db.owner)
    _insert_migrations(fresh_db.owner, "SCHEMA_INIT")
    if users_state == "populated":
        with connect(fresh_db.owner) as connection:
            run_sql(
                connection,
                """
                INSERT INTO public.users (username, created, updated)
                VALUES ('platform-owner', '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
            )
    hook = RecordingHook()
    with caplog.at_level(logging.WARNING, logger="agent_director_db.vikunja"):
        result = vikunja.prepare(
            fresh_db.owner,
            expected_head=_EXPECTED_HEAD,
            expected_count=_EXPECTED_COUNT,
            lock_timeout_s=30,
            backup=hook,
        )

    assert result.status == MigrationStatus.BEHIND
    assert hook.calls == [("none", _EXPECTED_HEAD)]
    warnings = "\n".join(
        record.getMessage()
        for record in caplog.records
        if record.levelno == logging.WARNING
    )
    if expect_hint:
        assert "SCHEMA_INIT" in warnings
        assert "interrupted" in warnings
        assert "recreating" in warnings
    else:
        assert "SCHEMA_INIT" not in warnings
        assert "interrupted" not in warnings


# --- restore drill ------------------------------------------------------------


def test_vikunja_backup_restores_into_empty_database(
    fresh_db: DbEnv,
    scratch_db: DbEnv,
    pg_server: PgServer,
    tmp_path: Path,
) -> None:
    tables = ("migration", "users", "api_tokens")
    _load_fixture(fresh_db.owner)
    _insert_migrations(fresh_db.owner, "SCHEMA_INIT", _OLDER_HEAD)
    synthetic_hash = hashlib.sha256(b"synthetic-vikunja-verifier-1").hexdigest()
    synthetic_sha256 = hashlib.sha256(b"synthetic-vikunja-digest-1").hexdigest()
    with connect(fresh_db.owner) as connection:
        owner_id_row = run_sql(
            connection,
            """
            INSERT INTO public.users (name, username, status, is_admin, created, updated)
            VALUES ('Platform Owner', 'platform-owner', 0, false,
                    '2026-01-01 00:00:00', '2026-01-01 00:00:00')
            RETURNING id
            """,
        ).fetchone()
        assert owner_id_row is not None
        owner_id = int(owner_id_row[0])
        connection.execute(
            """
            INSERT INTO public.api_tokens (
                title, token_salt, token_hash, token_last_eight, token_sha256,
                permissions, expires_at, created, owner_id
            ) VALUES (
                'platform-managed:dashboard', 'synthetic-salt', %s, '0123abcd', %s,
                '{"tasks":["read_all","read_one"]}'::json,
                '2099-01-01 00:00:00', '2026-01-01 00:00:00', %s
            )
            """,
            (synthetic_hash, synthetic_sha256, owner_id),
        )
    rows_at_dump = _contents(fresh_db.owner, tables)
    assert all(rows_at_dump[name] for name in tables)

    identity = new_identity()
    config_env = backup_environment(
        tmp_path, [str(identity.to_public())], fresh_db.owner, pg_server.bin_dir
    )
    writer = MemoryWriter()
    receipt = backup.PgDumpBackup(
        backup_config(config_env),
        writer=writer,
        environ=config_env,
        version_table="migration",
    ).before_upgrade(_OLDER_HEAD, _EXPECTED_HEAD)

    cipher = tmp_path / "vikunja.dump.age"
    cipher.write_bytes(writer.puts[0].data)
    assert hashlib.sha256(cipher.read_bytes()).hexdigest() == receipt.cipher_sha256
    restore = tmp_path / "vikunja.dump"
    decrypt_file(cipher, restore, identity)
    assert hashlib.sha256(restore.read_bytes()).hexdigest() == receipt.plain_sha256

    tools = pg_server.bin_dir
    listing = subprocess.run(
        [str(tools / "pg_restore"), "-l", str(restore)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    kept = [
        line
        for line in listing.splitlines()
        if not _ARCHIVE_ENTRIES_TO_SKIP.search(line)
    ]
    assert any("TABLE public migration" in line for line in kept)
    restore_list = tmp_path / "restore.list"
    restore_list.write_text("\n".join(kept) + "\n", encoding="utf-8")

    restore_env = backup.child_environment({**scratch_db.owner, "PATH": str(tools)})
    assert restore_env["PGUSER"] == "platform"
    done = subprocess.run(
        [
            str(tools / "pg_restore"),
            "-L",
            str(restore_list),
            "--no-owner",
            "--exit-on-error",
            "-d",
            scratch_db.database,
            str(restore),
        ],
        env=restore_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr

    assert _contents(scratch_db.owner, tables) == rows_at_dump

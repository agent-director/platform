"""Tests for Vikunja pre-migration inspection, backup coordination, and restore."""

import hashlib
import json
import logging
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import TypedDict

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
from agent_director_db.locks import VIKUNJA_PROVISION_LOCK_KEY
from agent_director_db.vikunja import (
    MigrationStatus,
    VikunjaProvisionError,
    VikunjaSchemaError,
    VikunjaState,
)

_FIXTURE = Path(__file__).parent / "fixtures" / "vikunja_schema.sql"
_ARCHIVE_ENTRIES_TO_SKIP = re.compile(
    r" SCHEMA - public| COMMENT - SCHEMA public| ACL - SCHEMA public"
    r"| EXTENSION - | COMMENT - EXTENSION "
)
_OLDER_HEAD = "20260906180128"
_EXPECTED_HEAD = "20261217124829"
_NEWER_HEAD = "20261231235959"
_EXPECTED_COUNT = 2
_TOKEN_PREFIX = "t" + "k_"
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
        f"migration-backups/{fresh_db.database}/{_OLDER_HEAD}_to_{_EXPECTED_HEAD}/"
    )
    out = capsys.readouterr().out
    assert "status=BEHIND" in out
    assert f"backup s3://platform-db-backups/{writer.puts[0].key}" in out
    assert out.count("backup s3://") == 1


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
        f"migration-backups/{fresh_db.database}/none_to_{_EXPECTED_HEAD}/"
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
        ["--expected-head", _EXPECTED_HEAD, "--expected-count", "abc"],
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
            "--lock-timeout",
            "inf",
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
        [
            "--expected-head",
            _EXPECTED_HEAD,
            "--expected-count",
            "2",
            "--dump-timeout",
            "inf",
        ],
    ],
)
def test_prepare_rejects_invalid_arguments(args: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["vikunja", "prepare", *args])
    assert excinfo.value.code == 2


@pytest.mark.parametrize(
    ("users_state", "migration_ids", "expect_hint"),
    [
        ("missing", ("SCHEMA_INIT",), True),
        ("empty", ("SCHEMA_INIT",), True),
        ("populated", ("SCHEMA_INIT",), False),
        # The pod was replaced while the schema was created: the table exists, no row yet.
        ("missing", (), True),
        ("empty", (), True),
        ("populated", (), False),
        # No account, but another table holds data that a recreated database would lose.
        ("empty, tasks populated", ("SCHEMA_INIT",), False),
        ("empty, tasks populated", (), False),
        ("missing, tasks populated", (), False),
    ],
)
def test_interrupted_install_hint_needs_a_database_without_data(
    fresh_db: DbEnv,
    caplog: pytest.LogCaptureFixture,
    users_state: str,
    migration_ids: tuple[str, ...],
    expect_hint: bool,
) -> None:
    if users_state.startswith("missing"):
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
    _insert_migrations(fresh_db.owner, *migration_ids)
    if users_state == "populated":
        with connect(fresh_db.owner) as connection:
            run_sql(
                connection,
                """
                INSERT INTO public.users (username, created, updated)
                VALUES ('platform-owner', '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
            )
    with connect(fresh_db.owner) as connection:
        # An empty table whose name needs quotes is not data.
        run_sql(connection, 'CREATE TABLE public."Odd "":name %s" (id BIGINT)')
        if users_state.endswith("tasks populated"):
            run_sql(connection, "CREATE TABLE public.tasks (id BIGINT)")
            run_sql(connection, "INSERT INTO public.tasks VALUES (1)")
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
            INSERT INTO public.users (name, username, status, issuer, is_admin, created, updated)
            VALUES ('Platform Owner', 'platform-owner', 0, 'local', false,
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

    engine = create_sync(scratch_db.owner)
    try:
        with engine.connect() as conn:
            assert vikunja.read_state(conn) == VikunjaState(
                head=_OLDER_HEAD, count=1, has_schema_init=True
            )
    finally:
        engine.dispose()

    token_dir = tmp_path / "restore-tokens"
    orch, dash = _write_valid_tokens(token_dir)
    result = vikunja.provision(scratch_db.owner, token_dir=token_dir, lock_timeout_s=30)
    assert result == vikunja.ProvisionResult(
        users_created=2,
        users_updated=0,
        tokens_created=2,
        tokens_updated=0,
        tokens_deleted=1,
    )
    restored_tokens = {row["title"]: row for row in _fetch_tokens(scratch_db.owner)}
    assert restored_tokens["platform-managed:orchestrator"]["token_sha256"] == (
        _sha256_hex(orch)
    )
    assert restored_tokens["platform-managed:dashboard"]["token_sha256"] == (
        _sha256_hex(dash)
    )


# --- provisioning helpers -----------------------------------------------------


def _new_token() -> str:
    return f"{_TOKEN_PREFIX}{secrets.token_hex(20)}"


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _write_valid_tokens(token_dir: Path) -> tuple[str, str]:
    token_dir.mkdir(parents=True, exist_ok=True)
    orch = _new_token()
    dash = _new_token()
    (token_dir / "orchestrator").write_text(f"{orch}\n", encoding="utf-8")
    (token_dir / "dashboard").write_text(f"{dash}\n", encoding="utf-8")
    return orch, dash


class _UserRow(TypedDict):
    id: int
    username: str
    password: object
    status: int
    issuer: object
    bot_owner_id: int | None
    is_admin: bool
    xmin: str


class _TokenRow(TypedDict):
    id: int
    title: str
    owner_id: int
    token_sha256: object
    token_salt: object
    token_hash: object
    token_last_eight: object
    permissions: object
    expires_at: object
    xmin: str


def _fetch_users(env: Mapping[str, str]) -> dict[str, _UserRow]:
    with connect(env) as connection:
        rows = run_sql(
            connection,
            """
            SELECT id, username, password, status, issuer, bot_owner_id, is_admin,
                   xmin::text
            FROM public.users
            ORDER BY id ASC
            """,
        ).fetchall()
    return {
        str(row[1]): {
            "id": int(row[0]),
            "username": str(row[1]),
            "password": row[2],
            "status": int(row[3]),
            "issuer": row[4],
            "bot_owner_id": None if row[5] is None else int(row[5]),
            "is_admin": bool(row[6]),
            "xmin": str(row[7]),
        }
        for row in rows
    }


def _fetch_tokens(env: Mapping[str, str]) -> list[_TokenRow]:
    with connect(env) as connection:
        rows = run_sql(
            connection,
            """
            SELECT id, title, owner_id, token_sha256, token_salt, token_hash,
                   token_last_eight, permissions, expires_at, xmin::text
            FROM public.api_tokens
            ORDER BY id ASC
            """,
        ).fetchall()
    return [
        {
            "id": int(row[0]),
            "title": str(row[1]),
            "owner_id": int(row[2]),
            "token_sha256": row[3],
            "token_salt": row[4],
            "token_hash": row[5],
            "token_last_eight": row[6],
            "permissions": row[7],
            "expires_at": row[8],
            "xmin": str(row[9]),
        }
        for row in rows
    ]


def _fail_wait_for_readiness(*_: object, **__: object) -> object:
    raise AssertionError("wait_for_readiness must not be called")


def _capture_output_and_logs(
    capsys: pytest.CaptureFixture[str], caplog: pytest.LogCaptureFixture
) -> str:
    captured = capsys.readouterr()
    log_text = "\n".join(record.getMessage() for record in caplog.records)
    return f"{captured.out}\n{captured.err}\n{log_text}"


# --- permission pins ----------------------------------------------------------


def test_vikunja_bot_permissions_and_specs_are_pinned() -> None:
    expected_orchestrator = {
        "projects": ("read_all", "read_one", "create", "update"),
        "projects_users": ("read_all", "create"),
        "tasks": ("read_all", "read_one", "create", "update"),
        "tasks_relations": ("create", "delete"),
        "tasks_comments": ("read_all", "create"),
    }
    expected_dashboard = {
        "projects": ("read_all", "read_one"),
        "tasks": ("read_all", "read_one"),
        "tasks_comments": ("read_all",),
    }

    assert vikunja.OWNER_USERNAME == "platform-owner"
    assert vikunja.TOKEN_EXPIRY == datetime(2099, 1, 1, 0, 0, 0)
    assert vikunja.ORCHESTRATOR_PERMISSIONS == expected_orchestrator
    assert vikunja.DASHBOARD_PERMISSIONS == expected_dashboard
    assert [
        (spec.username, spec.token_file, spec.token_title, spec.permissions)
        for spec in vikunja.BOT_SPECS
    ] == [
        (
            "bot-orchestrator",
            "orchestrator",
            "platform-managed:orchestrator",
            expected_orchestrator,
        ),
        (
            "bot-dashboard",
            "dashboard",
            "platform-managed:dashboard",
            expected_dashboard,
        ),
    ]
    for perms in (vikunja.ORCHESTRATOR_PERMISSIONS, vikunja.DASHBOARD_PERMISSIONS):
        assert "delete" not in perms.get("projects", ())
        assert "delete" not in perms.get("tasks", ())


# --- token reading ------------------------------------------------------------


@pytest.mark.parametrize("missing", ["orchestrator", "dashboard"])
def test_provision_missing_token_file_exits_1_without_leaking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    missing: str,
) -> None:
    token_dir = tmp_path / "tokens"
    orch, dash = _write_valid_tokens(token_dir)
    (token_dir / missing).unlink()
    present_token = dash if missing == "orchestrator" else orch
    monkeypatch.setattr(migrate, "wait_for_readiness", _fail_wait_for_readiness)

    with caplog.at_level(logging.DEBUG):
        code = cli.main(["vikunja", "provision", "--token-dir", str(token_dir)])

    assert code == cli.EXIT_ERROR
    combined = _capture_output_and_logs(capsys, caplog)
    assert missing in combined
    assert present_token not in combined
    assert _sha256_hex(present_token) not in combined


@pytest.mark.parametrize(
    "case",
    [
        "wrong_prefix",
        "too_short",
        "uppercase_hex",
        "trailing_space",
        "double_newline",
        "crlf",
        "oversized",
        "non_utf8",
    ],
)
def test_provision_malformed_token_exits_1_without_leaking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    case: str,
) -> None:
    token_dir = tmp_path / "tokens"
    valid_orch, valid_dash = _write_valid_tokens(token_dir)
    base = _new_token()
    secrets_to_hide = [valid_orch, valid_dash, base]

    if case == "wrong_prefix":
        bad_raw = f"xx_{secrets.token_hex(20)}"
        secrets_to_hide.append(bad_raw)
        (token_dir / "orchestrator").write_text(f"{bad_raw}\n", encoding="utf-8")
    elif case == "too_short":
        bad_raw = f"{_TOKEN_PREFIX}{secrets.token_hex(19)}"
        secrets_to_hide.append(bad_raw)
        (token_dir / "orchestrator").write_text(f"{bad_raw}\n", encoding="utf-8")
    elif case == "uppercase_hex":
        bad_raw = f"{_TOKEN_PREFIX}{secrets.token_hex(20).upper()}"
        secrets_to_hide.append(bad_raw)
        (token_dir / "orchestrator").write_text(f"{bad_raw}\n", encoding="utf-8")
    elif case == "trailing_space":
        (token_dir / "orchestrator").write_text(f"{base} \n", encoding="utf-8")
    elif case == "double_newline":
        (token_dir / "orchestrator").write_text(f"{base}\n\n", encoding="utf-8")
    elif case == "crlf":
        (token_dir / "orchestrator").write_bytes(f"{base}\r\n".encode("ascii"))
    elif case == "oversized":
        bad_raw = f"{base}{'a' * 128}"
        secrets_to_hide.append(bad_raw)
        (token_dir / "orchestrator").write_text(bad_raw, encoding="utf-8")
    elif case == "non_utf8":
        (token_dir / "orchestrator").write_bytes(f"{base}\n".encode("ascii") + b"\xff")

    monkeypatch.setattr(migrate, "wait_for_readiness", _fail_wait_for_readiness)

    with caplog.at_level(logging.DEBUG):
        code = cli.main(["vikunja", "provision", "--token-dir", str(token_dir)])

    assert code == cli.EXIT_ERROR
    combined = _capture_output_and_logs(capsys, caplog)
    assert "orchestrator" in combined
    for value in secrets_to_hide:
        assert value not in combined
        assert _sha256_hex(value) not in combined


@pytest.mark.parametrize("kind", ["directory", "fifo"])
def test_provision_non_regular_token_file_exits_1_without_leaking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
    kind: str,
) -> None:
    token_dir = tmp_path / "tokens"
    valid_orch, valid_dash = _write_valid_tokens(token_dir)
    target = token_dir / "orchestrator"
    target.unlink()
    if kind == "directory":
        target.mkdir()
    else:
        os.mkfifo(target)
    monkeypatch.setattr(migrate, "wait_for_readiness", _fail_wait_for_readiness)

    with caplog.at_level(logging.DEBUG):
        code = cli.main(["vikunja", "provision", "--token-dir", str(token_dir)])

    assert code == cli.EXIT_ERROR
    combined = _capture_output_and_logs(capsys, caplog)
    assert "orchestrator" in combined
    assert "not a regular file" in combined
    for value in (valid_orch, valid_dash):
        assert value not in combined
        assert _sha256_hex(value) not in combined


def test_read_tokens_accepts_token_without_trailing_newline(tmp_path: Path) -> None:
    token_dir = tmp_path / "tokens"
    token_dir.mkdir()
    orch = _new_token()
    dash = _new_token()
    (token_dir / "orchestrator").write_text(orch, encoding="utf-8")
    (token_dir / "dashboard").write_text(dash, encoding="utf-8")

    assert vikunja.read_tokens(token_dir) == {
        "orchestrator": _sha256_hex(orch),
        "dashboard": _sha256_hex(dash),
    }


def test_provision_equal_tokens_exits_1_without_leaking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    token_dir = tmp_path / "tokens"
    token_dir.mkdir()
    shared = _new_token()
    (token_dir / "orchestrator").write_text(f"{shared}\n", encoding="utf-8")
    (token_dir / "dashboard").write_text(f"{shared}\n", encoding="utf-8")
    monkeypatch.setattr(migrate, "wait_for_readiness", _fail_wait_for_readiness)

    with caplog.at_level(logging.DEBUG):
        code = cli.main(["vikunja", "provision", "--token-dir", str(token_dir)])

    assert code == cli.EXIT_ERROR
    combined = _capture_output_and_logs(capsys, caplog)
    assert shared not in combined
    assert _sha256_hex(shared) not in combined


def test_read_tokens_accepts_kubernetes_secret_symlinks(tmp_path: Path) -> None:
    mount_dir = tmp_path / "secret-mount"
    backing_dir = mount_dir / "..2026_12_25_00_00_00"
    backing_dir.mkdir(parents=True)
    orch = _new_token()
    dash = _new_token()
    (backing_dir / "orchestrator").write_text(f"{orch}\n", encoding="utf-8")
    (backing_dir / "dashboard").write_text(f"{dash}\n", encoding="utf-8")
    data_link = mount_dir / "..data"
    data_link.symlink_to(backing_dir.name)
    (mount_dir / "orchestrator").symlink_to("..data/orchestrator")
    (mount_dir / "dashboard").symlink_to("..data/dashboard")

    hashes = vikunja.read_tokens(mount_dir)

    assert hashes == {
        "orchestrator": _sha256_hex(orch),
        "dashboard": _sha256_hex(dash),
    }


def test_provision_validates_tokens_before_database_readiness_wait(
    fresh_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token_dir = tmp_path / "bad-tokens"
    token_dir.mkdir()
    _apply_env(monkeypatch, {**fresh_db.owner, "PGPORT": "1"})

    monkeypatch.setattr(migrate, "wait_for_readiness", _fail_wait_for_readiness)

    code = cli.main(
        [
            "vikunja",
            "provision",
            "--token-dir",
            str(token_dir),
            "--lock-timeout",
            "30",
        ]
    )

    assert code == cli.EXIT_ERROR


# --- provisioning against PostgreSQL 18 ---------------------------------------


def test_provision_first_run_and_idempotent_second_run(
    fresh_db: DbEnv,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, dash = _write_valid_tokens(token_dir)

    with caplog.at_level(logging.DEBUG):
        first = vikunja.provision(
            fresh_db.owner, token_dir=token_dir, lock_timeout_s=30
        )

    assert first == vikunja.ProvisionResult(
        users_created=3,
        users_updated=0,
        tokens_created=2,
        tokens_updated=0,
        tokens_deleted=0,
    )
    users_after_first = _fetch_users(fresh_db.owner)
    assert set(users_after_first) == {
        "platform-owner",
        "bot-orchestrator",
        "bot-dashboard",
    }
    owner = users_after_first["platform-owner"]
    assert owner["issuer"] == "local"
    assert owner["status"] == 0
    assert owner["password"] == ""
    assert owner["bot_owner_id"] is None
    for bot_name in ("bot-orchestrator", "bot-dashboard"):
        bot = users_after_first[bot_name]
        assert bot["issuer"] == "local"
        assert bot["status"] == 0
        assert bot["password"] == ""
        assert bot["bot_owner_id"] == owner["id"]

    tokens_after_first = _fetch_tokens(fresh_db.owner)
    tokens_by_title = {row["title"]: row for row in tokens_after_first}
    assert set(tokens_by_title) == {
        "platform-managed:orchestrator",
        "platform-managed:dashboard",
    }
    expected_expiry = datetime(2099, 1, 1, 0, 0, 0)
    for spec, raw in (
        (vikunja.BOT_SPECS[0], orch),
        (vikunja.BOT_SPECS[1], dash),
    ):
        row = tokens_by_title[spec.token_title]
        assert row["owner_id"] == users_after_first[spec.username]["id"]
        assert row["token_salt"] is None
        assert row["token_hash"] is None
        assert row["token_last_eight"] is None
        assert row["token_sha256"] == _sha256_hex(raw)
        assert row["expires_at"] == expected_expiry
        assert row["permissions"] == {
            key: list(values) for key, values in spec.permissions.items()
        }

    log_text = "\n".join(record.getMessage() for record in caplog.records)
    for secret in (orch, dash, _sha256_hex(orch), _sha256_hex(dash)):
        assert secret not in log_text

    second = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert second == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=0,
        tokens_deleted=0,
    )
    users_after_second = _fetch_users(fresh_db.owner)
    tokens_by_title_second = {
        row["title"]: row for row in _fetch_tokens(fresh_db.owner)
    }
    for username in ("platform-owner", "bot-orchestrator", "bot-dashboard"):
        assert (
            users_after_second[username]["xmin"] == users_after_first[username]["xmin"]
        )
    for title in ("platform-managed:orchestrator", "platform-managed:dashboard"):
        assert tokens_by_title_second[title]["xmin"] == tokens_by_title[title]["xmin"]


def test_provision_rotating_one_token_updates_only_that_row(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _, dash = _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    users_before = _fetch_users(fresh_db.owner)
    tokens_before = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}

    rotated_orch = _new_token()
    (token_dir / "orchestrator").write_text(f"{rotated_orch}\n", encoding="utf-8")

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=1,
        tokens_deleted=0,
    )
    users_after = _fetch_users(fresh_db.owner)
    tokens_after = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}
    for username in ("platform-owner", "bot-orchestrator", "bot-dashboard"):
        assert users_after[username]["xmin"] == users_before[username]["xmin"]
    orch_after = tokens_after["platform-managed:orchestrator"]
    dash_after = tokens_after["platform-managed:dashboard"]
    assert orch_after["token_sha256"] == _sha256_hex(rotated_orch)
    assert orch_after["xmin"] != tokens_before["platform-managed:orchestrator"]["xmin"]
    assert dash_after["token_sha256"] == _sha256_hex(dash)
    assert dash_after["xmin"] == tokens_before["platform-managed:dashboard"]["xmin"]


def test_provision_clears_legacy_token_columns(fresh_db: DbEnv, tmp_path: Path) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, _ = _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    with connect(fresh_db.owner) as connection:
        connection.execute(
            """
            UPDATE public.api_tokens
            SET token_salt = 'legacy-salt',
                token_hash = 'legacy-hash',
                token_last_eight = 'deadbeef'
            WHERE title = 'platform-managed:orchestrator'
            """
        )

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result.tokens_updated == 1
    tokens = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}
    orch_row = tokens["platform-managed:orchestrator"]
    assert orch_row["token_sha256"] == _sha256_hex(orch)
    assert orch_row["token_salt"] is None
    assert orch_row["token_hash"] is None
    assert orch_row["token_last_eight"] is None


def test_provision_deletes_unmanaged_and_duplicate_tokens_only_for_managed_users(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    users = _fetch_users(fresh_db.owner)
    original_tokens = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}
    orig_orch_id = original_tokens["platform-managed:orchestrator"]["id"]
    orig_dash_id = original_tokens["platform-managed:dashboard"]["id"]

    with connect(fresh_db.owner) as connection:
        other_row = run_sql(
            connection,
            """
            INSERT INTO public.users (username, password, status, issuer, created, updated)
            VALUES ('other-human', '', 0, 'local',
                    '2026-01-01 00:00:00', '2026-01-01 00:00:00')
            RETURNING id
            """,
        ).fetchone()
        assert other_row is not None
        other_id = int(other_row[0])
        other_token_id: int | None = None
        for title, owner_id, digest in (
            (
                "manual-owner-token",
                users["platform-owner"]["id"],
                _sha256_hex(_new_token()),
            ),
            (
                "manual-orchestrator-token",
                users["bot-orchestrator"]["id"],
                _sha256_hex(_new_token()),
            ),
            (
                "platform-managed:dashboard",
                users["bot-dashboard"]["id"],
                _sha256_hex(_new_token()),
            ),
            (
                "other-user-token",
                other_id,
                _sha256_hex(_new_token()),
            ),
        ):
            inserted = connection.execute(
                """
                INSERT INTO public.api_tokens
                    (title, owner_id, token_sha256, permissions, expires_at, created)
                VALUES (%s, %s, %s, '{}'::json,
                        '2099-01-01 00:00:00', '2026-01-01 00:00:00')
                RETURNING id
                """,
                (title, owner_id, digest),
            ).fetchone()
            assert inserted is not None
            if title == "other-user-token":
                other_token_id = int(inserted[0])
        assert other_token_id is not None

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result.tokens_deleted == 3
    remaining = _fetch_tokens(fresh_db.owner)
    assert {(row["id"], row["title"]) for row in remaining} == {
        (orig_orch_id, "platform-managed:orchestrator"),
        (orig_dash_id, "platform-managed:dashboard"),
        (other_token_id, "other-user-token"),
    }
    assert any(
        row["id"] == other_token_id and row["owner_id"] == other_id for row in remaining
    )


def test_provision_resets_nonzero_status_and_clears_owner_password(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    with connect(fresh_db.owner) as connection:
        connection.execute(
            """
            UPDATE public.users
            SET status = 1
            WHERE username IN ('platform-owner', 'bot-orchestrator', 'bot-dashboard')
            """
        )
        connection.execute(
            """
            UPDATE public.users
            SET password = %s
            WHERE username = 'platform-owner'
            """,
            (secrets.token_hex(16),),
        )

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result.users_updated == 3
    users = _fetch_users(fresh_db.owner)
    for username in ("platform-owner", "bot-orchestrator", "bot-dashboard"):
        assert users[username]["status"] == 0
        assert users[username]["password"] == ""


def test_provision_resets_is_admin_on_managed_accounts(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    with connect(fresh_db.owner) as connection:
        connection.execute(
            """
            UPDATE public.users
            SET is_admin = TRUE
            WHERE username IN ('platform-owner', 'bot-orchestrator', 'bot-dashboard')
            """
        )

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result == vikunja.ProvisionResult(
        users_created=0,
        users_updated=3,
        tokens_created=0,
        tokens_updated=0,
        tokens_deleted=0,
    )
    users_after_reset = _fetch_users(fresh_db.owner)
    for username in ("platform-owner", "bot-orchestrator", "bot-dashboard"):
        assert users_after_reset[username]["is_admin"] is False

    rerun = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert rerun == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=0,
        tokens_deleted=0,
    )
    users_after_rerun = _fetch_users(fresh_db.owner)
    for username in ("platform-owner", "bot-orchestrator", "bot-dashboard"):
        assert (
            users_after_rerun[username]["xmin"] == users_after_reset[username]["xmin"]
        )


def test_provision_reconciles_non_ascii_token_sha256(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, _ = _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    with connect(fresh_db.owner) as connection:
        connection.execute(
            """
            UPDATE public.api_tokens
            SET token_sha256 = 'café'
            WHERE title = 'platform-managed:orchestrator'
            """
        )
    # Rotate dashboard alongside so changing_hashes has both bots and
    # exercises the clear_ids comparison path against the non-ASCII value.
    rotated_dash = _new_token()
    (token_dir / "dashboard").write_text(f"{rotated_dash}\n", encoding="utf-8")

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=2,
        tokens_deleted=0,
    )
    tokens = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}
    assert tokens["platform-managed:orchestrator"]["token_sha256"] == _sha256_hex(orch)
    assert tokens["platform-managed:dashboard"]["token_sha256"] == _sha256_hex(
        rotated_dash
    )


@pytest.mark.parametrize(
    ("scenario", "expected_message"),
    [
        ("human_named_bot_dashboard", "does not belong to"),
        ("bot_orchestrator_wrong_owner", "does not belong to"),
        ("owner_is_bot", "must not have a bot_owner_id"),
        ("owner_bad_issuer", "issuer"),
        ("bot_orchestrator_bad_issuer", "issuer"),
        ("bot_dashboard_bad_issuer", "issuer"),
    ],
)
def test_provision_refusals_roll_back_entire_transaction(
    fresh_db: DbEnv,
    tmp_path: Path,
    scenario: str,
    expected_message: str,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)

    with connect(fresh_db.owner) as connection:
        if scenario == "human_named_bot_dashboard":
            connection.execute(
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('bot-dashboard', '', 0, 'local', NULL,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """
            )
        elif scenario == "bot_orchestrator_wrong_owner":
            other = run_sql(
                connection,
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('other-human', '', 0, 'local', NULL,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                RETURNING id
                """,
            ).fetchone()
            assert other is not None
            connection.execute(
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('bot-orchestrator', '', 0, 'local', %s,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
                (int(other[0]),),
            )
        elif scenario == "owner_is_bot":
            other = run_sql(
                connection,
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('other-human', '', 0, 'local', NULL,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                RETURNING id
                """,
            ).fetchone()
            assert other is not None
            connection.execute(
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('platform-owner', '', 0, 'local', %s,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
                (int(other[0]),),
            )
        elif scenario == "owner_bad_issuer":
            connection.execute(
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('platform-owner', '', 0, 'openid', NULL,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """
            )
        elif scenario in ("bot_orchestrator_bad_issuer", "bot_dashboard_bad_issuer"):
            owner = run_sql(
                connection,
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES ('platform-owner', '', 1, 'local', NULL,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                RETURNING id
                """,
            ).fetchone()
            assert owner is not None
            bot_name = (
                "bot-orchestrator"
                if scenario == "bot_orchestrator_bad_issuer"
                else "bot-dashboard"
            )
            connection.execute(
                """
                INSERT INTO public.users
                    (username, password, status, issuer, bot_owner_id, created, updated)
                VALUES (%s, '', 0, 'openid', %s,
                        '2026-01-01 00:00:00', '2026-01-01 00:00:00')
                """,
                (bot_name, int(owner[0])),
            )

    before = _contents(fresh_db.owner, ("users", "api_tokens"))

    with pytest.raises(VikunjaProvisionError, match=expected_message):
        vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert _contents(fresh_db.owner, ("users", "api_tokens")) == before


def test_provision_preflight_reports_dropped_token_sha256(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    with connect(fresh_db.owner) as connection:
        connection.execute("ALTER TABLE public.api_tokens DROP COLUMN token_sha256")

    with pytest.raises(VikunjaSchemaError) as excinfo:
        vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    message = str(excinfo.value)
    assert "api_tokens.token_sha256" in message
    assert "Vikunja's schema changed; update vikunja.py" in message


@pytest.mark.parametrize("table", ["users", "api_tokens"])
def test_provision_preflight_reports_unexpected_required_column(
    fresh_db: DbEnv, tmp_path: Path, table: str
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    with connect(fresh_db.owner) as connection:
        connection.execute(
            sql.SQL(
                "ALTER TABLE public.{} ADD COLUMN unexpected_req TEXT NOT NULL"
            ).format(sql.Identifier(table))
        )

    with pytest.raises(VikunjaSchemaError) as excinfo:
        vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    message = str(excinfo.value)
    assert f"{table}.unexpected_req" in message
    assert "Vikunja's schema changed; update vikunja.py" in message


def test_provision_unique_violation_logs_no_token_or_hash(
    fresh_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, dash = _write_valid_tokens(token_dir)
    orch_sha = _sha256_hex(orch)
    dash_sha = _sha256_hex(dash)

    with connect(fresh_db.owner) as connection:
        other = run_sql(
            connection,
            """
            INSERT INTO public.users
                (username, password, status, issuer, bot_owner_id, created, updated)
            VALUES ('other-human', '', 0, 'local', NULL,
                    '2026-01-01 00:00:00', '2026-01-01 00:00:00')
            RETURNING id
            """,
        ).fetchone()
        assert other is not None
        connection.execute(
            """
            INSERT INTO public.api_tokens
                (title, owner_id, token_sha256, permissions, expires_at, created)
            VALUES ('existing-token', %s, %s, '{}'::json,
                    '2099-01-01 00:00:00', '2026-01-01 00:00:00')
            """,
            (int(other[0]), orch_sha),
        )

    before = _contents(fresh_db.owner, ("users", "api_tokens"))
    _apply_env(monkeypatch, fresh_db.owner)

    with caplog.at_level(logging.DEBUG):
        code = cli.main(["vikunja", "provision", "--token-dir", str(token_dir)])

    assert code == cli.EXIT_ERROR
    combined = _capture_output_and_logs(capsys, caplog)
    assert "VikunjaProvisionError" in combined
    assert "constraint:" in combined
    for secret in (orch, dash, orch_sha, dash_sha):
        assert secret not in combined
    assert _contents(fresh_db.owner, ("users", "api_tokens")) == before


def test_provision_update_unique_violation_logs_no_token_or_hash(
    fresh_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    new_orch = _new_token()
    new_orch_sha = _sha256_hex(new_orch)
    (token_dir / "orchestrator").write_text(f"{new_orch}\n", encoding="utf-8")

    with connect(fresh_db.owner) as connection:
        other = run_sql(
            connection,
            """
            INSERT INTO public.users
                (username, password, status, issuer, bot_owner_id, created, updated)
            VALUES ('other-human', '', 0, 'local', NULL,
                    '2026-01-01 00:00:00', '2026-01-01 00:00:00')
            RETURNING id
            """,
        ).fetchone()
        assert other is not None
        connection.execute(
            """
            INSERT INTO public.api_tokens
                (title, owner_id, token_sha256, permissions, expires_at, created)
            VALUES ('existing-token', %s, %s, '{}'::json,
                    '2099-01-01 00:00:00', '2026-01-01 00:00:00')
            """,
            (int(other[0]), new_orch_sha),
        )

    before = _contents(fresh_db.owner, ("users", "api_tokens"))
    _apply_env(monkeypatch, fresh_db.owner)

    with caplog.at_level(logging.DEBUG):
        code = cli.main(["vikunja", "provision", "--token-dir", str(token_dir)])

    assert code == cli.EXIT_ERROR
    combined = _capture_output_and_logs(capsys, caplog)
    assert "VikunjaProvisionError" in combined
    assert "constraint:" in combined
    for secret in (new_orch, new_orch_sha):
        assert secret not in combined
    assert _contents(fresh_db.owner, ("users", "api_tokens")) == before


@pytest.mark.parametrize(
    "drift",
    [
        "permissions",
        "permissions_json_string",
        "permissions_double_encoded",
        "expires_at",
    ],
)
def test_provision_reconciles_drifted_permissions_and_expiry(
    fresh_db: DbEnv,
    tmp_path: Path,
    drift: str,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    with connect(fresh_db.owner) as connection:
        if drift == "permissions":
            connection.execute(
                """
                UPDATE public.api_tokens
                SET permissions = '{"projects":["read_all","delete"]}'::json
                WHERE title = 'platform-managed:dashboard'
                """
            )
        elif drift == "permissions_json_string":
            connection.execute(
                """
                UPDATE public.api_tokens
                SET permissions = '"corrupt"'::json
                WHERE title = 'platform-managed:dashboard'
                """
            )
        elif drift == "permissions_double_encoded":
            double_encoded = json.dumps(
                json.dumps(
                    {
                        key: list(values)
                        for key, values in vikunja.DASHBOARD_PERMISSIONS.items()
                    },
                    sort_keys=True,
                )
            )
            connection.execute(
                """
                UPDATE public.api_tokens
                SET permissions = CAST(%s AS json)
                WHERE title = 'platform-managed:dashboard'
                """,
                (double_encoded,),
            )
        else:
            connection.execute(
                """
                UPDATE public.api_tokens
                SET expires_at = '2030-06-15 00:00:00'
                WHERE title = 'platform-managed:dashboard'
                """
            )

    result = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert result == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=1,
        tokens_deleted=0,
    )
    dash_row = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}[
        "platform-managed:dashboard"
    ]
    assert dash_row["permissions"] == {
        key: list(values) for key, values in vikunja.DASHBOARD_PERMISSIONS.items()
    }
    assert dash_row["expires_at"] == vikunja.TOKEN_EXPIRY


def test_provision_swaps_tokens_and_clears_duplicate_holding_incoming_hash(
    fresh_db: DbEnv,
    tmp_path: Path,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, dash = _write_valid_tokens(token_dir)
    vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)
    users_before = _fetch_users(fresh_db.owner)

    (token_dir / "orchestrator").write_text(f"{dash}\n", encoding="utf-8")
    (token_dir / "dashboard").write_text(f"{orch}\n", encoding="utf-8")

    swapped = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert swapped == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=2,
        tokens_deleted=0,
    )
    tokens_after_swap = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}
    assert tokens_after_swap["platform-managed:orchestrator"]["token_sha256"] == (
        _sha256_hex(dash)
    )
    assert tokens_after_swap["platform-managed:dashboard"]["token_sha256"] == (
        _sha256_hex(orch)
    )
    users_after_swap = _fetch_users(fresh_db.owner)
    for username in ("platform-owner", "bot-orchestrator", "bot-dashboard"):
        assert users_after_swap[username]["xmin"] == users_before[username]["xmin"]

    incoming_orch = _new_token()
    with connect(fresh_db.owner) as connection:
        connection.execute(
            """
            INSERT INTO public.api_tokens
                (title, owner_id, token_sha256, permissions, expires_at, created)
            VALUES ('platform-managed:dashboard', %s, %s, '{}'::json,
                    '2099-01-01 00:00:00', '2026-01-01 00:00:00')
            """,
            (users_before["bot-dashboard"]["id"], _sha256_hex(incoming_orch)),
        )
    (token_dir / "orchestrator").write_text(f"{incoming_orch}\n", encoding="utf-8")

    deduped = vikunja.provision(fresh_db.owner, token_dir=token_dir, lock_timeout_s=30)

    assert deduped == vikunja.ProvisionResult(
        users_created=0,
        users_updated=0,
        tokens_created=0,
        tokens_updated=1,
        tokens_deleted=1,
    )
    tokens_after_dedup = {row["title"]: row for row in _fetch_tokens(fresh_db.owner)}
    assert tokens_after_dedup["platform-managed:orchestrator"]["token_sha256"] == (
        _sha256_hex(incoming_orch)
    )


def test_provision_held_advisory_lock_exits_75_without_writes(
    fresh_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, dash = _write_valid_tokens(token_dir)
    _apply_env(monkeypatch, fresh_db.owner)

    with (
        connect(fresh_db.owner) as holder,
        caplog.at_level(logging.DEBUG),
    ):
        holder.execute("SELECT pg_advisory_lock(%s)", (VIKUNJA_PROVISION_LOCK_KEY,))
        code = cli.main(
            [
                "vikunja",
                "provision",
                "--token-dir",
                str(token_dir),
                "--lock-timeout",
                "0.5",
            ]
        )

    assert code == cli.EXIT_TEMPFAIL
    combined = _capture_output_and_logs(capsys, caplog)
    assert "vikunja provision lock" in combined
    for secret in (orch, dash, _sha256_hex(orch), _sha256_hex(dash)):
        assert secret not in combined
    assert _fetch_users(fresh_db.owner) == {}
    assert _fetch_tokens(fresh_db.owner) == []


def test_provision_subprocess_needs_no_ops_modules_and_leaks_nothing(
    fresh_db: DbEnv,
    tmp_path: Path,
) -> None:
    _load_fixture(fresh_db.owner)
    token_dir = tmp_path / "tokens"
    orch, dash = _write_valid_tokens(token_dir)
    program = f"""
import sys
for name in {_OPS_MODULES!r}:
    sys.modules[name] = None
from agent_director_db import cli
code = cli.main([
    "vikunja",
    "provision",
    "--token-dir", {str(token_dir)!r},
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
    assert (
        result.stdout.strip()
        == "users_created=3 users_updated=0 tokens_created=2 tokens_updated=0 tokens_deleted=0"
    )
    combined = result.stdout + result.stderr
    for secret in (orch, dash, _sha256_hex(orch), _sha256_hex(dash)):
        assert secret not in combined

"""The ``director-db`` console script: exit codes, redaction, and revision creation."""

import dataclasses
import json
import os
import secrets
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest
from _migration_support import DbEnv, PgServer, connect, packaged_head

from agent_director_db import cli, migrate, vikunja
from agent_director_db.locks import MIGRATION_LOCK_KEY, LockTimeout

SENTINEL = "s3cr3t@:/%pw"
DIRECTOR_DB = Path(sys.executable).parent / "director-db"


def _run(
    args: list[str], env: Mapping[str, str] | None, *, timeout: float = 90
) -> subprocess.CompletedProcess[str]:
    process_env = {"PATH": os.environ.get("PATH", "")}
    process_env.update(env or {})
    return subprocess.run(
        [str(DIRECTOR_DB), *args],
        env=process_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _with_sentinel(env: Mapping[str, str]) -> dict[str, str]:
    return {**env, "PGPASSWORD": SENTINEL}


def test_upgrade_current_check_succeed_and_never_print_the_password(
    fresh_db: DbEnv,
) -> None:
    env = _with_sentinel(fresh_db.owner)
    results = [
        _run(["upgrade", "--lock-timeout", "30"], env),
        _run(["current"], env),
        _run(["check"], env),
    ]
    assert [r.returncode for r in results] == [0, 0, 0]
    assert "outcome=FRESH_INSTALL" in results[0].stdout
    assert results[1].stdout.strip() == packaged_head()
    for result in results:
        assert SENTINEL not in result.stdout + result.stderr


def test_second_upgrade_reports_up_to_date(fresh_db: DbEnv) -> None:
    env = _with_sentinel(fresh_db.owner)
    assert _run(["upgrade"], env).returncode == 0
    second = _run(["upgrade"], env)
    assert second.returncode == 0
    assert "outcome=UP_TO_DATE" in second.stdout


def test_current_and_check_on_an_unmigrated_database(fresh_db: DbEnv) -> None:
    env = _with_sentinel(fresh_db.owner)
    current = _run(["current"], env)
    assert (current.returncode, current.stdout.strip()) == (0, "none")
    check = _run(["check"], env)
    assert check.returncode == 1
    assert "expected" in check.stderr


def test_connection_failures_exit_75_without_leaking_the_password(
    fresh_db: DbEnv,
) -> None:
    env = {**_with_sentinel(fresh_db.owner), "PGPORT": "1"}
    for args in (["current"], ["check"]):
        result = _run(args, env)
        assert result.returncode == 75, args
        assert SENTINEL not in result.stdout + result.stderr


def test_an_unreachable_database_exits_75_when_upgrading(fresh_db: DbEnv) -> None:
    env = {**_with_sentinel(fresh_db.owner), "PGPORT": "1"}
    result = _run(["upgrade", "--lock-timeout", "1"], env)
    assert result.returncode == 75
    assert "database not reachable" in result.stderr
    assert SENTINEL not in result.stdout + result.stderr


def test_a_held_migration_lock_exits_75_without_ddl(fresh_db: DbEnv) -> None:
    with connect(fresh_db.owner) as holder:
        holder.execute("SELECT pg_advisory_lock(%s)", (MIGRATION_LOCK_KEY,))
        result = _run(
            ["upgrade", "--lock-timeout", "3"], _with_sentinel(fresh_db.owner)
        )
    assert result.returncode == 75
    assert "waiting for migration lock" in result.stderr
    assert SENTINEL not in result.stdout + result.stderr
    with connect(fresh_db.owner) as connection:
        row = connection.execute(
            "SELECT to_regclass('public.alembic_version')"
        ).fetchone()
    assert row == (None,)


def test_an_unmanaged_schema_exits_one(fresh_db: DbEnv) -> None:
    with connect(fresh_db.owner) as connection:
        connection.execute("CREATE TABLE public.stray (id int)")
    result = _run(["upgrade", "--lock-timeout", "5"], _with_sentinel(fresh_db.owner))
    assert result.returncode == 1
    assert "UnmanagedSchemaError" in result.stderr


def test_heads_and_help_open_no_database_connection() -> None:
    heads = _run(["heads"], {})
    assert heads.returncode == 0
    assert heads.stdout.split() == [packaged_head()]
    helped = _run(["--help"], {})
    assert helped.returncode == 0
    assert "usage: director-db" in helped.stdout
    for argv in (
        *([c, "--help"] for c in ("upgrade", "current", "check", "heads", "revision")),
        ["backup", "--help"],
        ["backup", "dump", "--help"],
        ["backup", "seal", "--help"],
        ["backup", "check", "--help"],
        ["backup", "upload", "--help"],
        ["backup", "probe-target", "--help"],
        ["vikunja", "--help"],
        ["vikunja", "prepare", "--help"],
        ["vikunja", "provision", "--help"],
    ):
        assert _run(argv, {}).returncode == 0


def test_settle_stderr_keeps_exit_code_when_fd_2_is_closed() -> None:
    script = (
        "import os, sys; "
        "from agent_director_db import cli; "
        "os.close(2); "
        "sys.stderr.write('buffered'); "
        "cli._settle_stderr()"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0


def test_vikunja_help_lists_prepare_and_provision() -> None:
    result = _run(["vikunja", "--help"], {})
    assert result.returncode == 0
    assert "prepare" in result.stdout
    assert "provision" in result.stdout


def test_the_module_entrypoint_matches_the_console_script() -> None:
    result = subprocess.run(
        [sys.executable, "-I", "-m", "agent_director_db.cli", "heads"],
        env={"PATH": os.environ.get("PATH", "")},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert result.stdout.strip() == packaged_head()


# --- revision --------------------------------------------------------------


@pytest.mark.parametrize(
    ("message", "existing", "expected"),
    [
        ("Add users table", ["0001_baseline"], "0002_add_users_table"),
        ("x", [], "0001_x"),
        ("!!!", ["0009_a"], "0010_revision"),
        ("a" * 80, ["0001_a"], "0002_" + "a" * 27),
    ],
)
def test_revision_ids_are_sequential_and_fit_the_version_column(
    message: str, existing: list[str], expected: str
) -> None:
    rev_id = cli.next_revision_id(message, existing)
    assert rev_id == expected
    assert len(rev_id) <= 32


def test_revision_writes_the_new_head_without_touching_the_package(
    migrated_db: DbEnv, tmp_path: Path
) -> None:
    schema_head = tmp_path / "SCHEMA_HEAD"
    schema_head.write_text(f"{packaged_head()}\n", encoding="utf-8")
    package_head_before = migrate.SCHEMA_HEAD_FILE.read_text(encoding="utf-8")
    versions_before = sorted(p.name for p in migrate.VERSIONS_DIR.iterdir())

    rev_id = cli.create_revision(
        "add widgets",
        autogenerate=False,
        environ=migrated_db.owner,
        version_path=tmp_path,
        schema_head_file=schema_head,
    )

    expected = f"{int(package_head_before.split('_', 1)[0]) + 1:04d}_add_widgets"
    assert rev_id == expected
    assert schema_head.read_text(encoding="utf-8") == f"{expected}\n"
    written = (tmp_path / f"{expected}.py").read_text(encoding="utf-8")
    assert f"down_revision: str | Sequence[str] | None = {packaged_head()!r}" in written
    assert (
        'raise RuntimeError("forward-only: restore from the pre-migration dump")'
        in written
    )
    assert migrate.SCHEMA_HEAD_FILE.read_text(encoding="utf-8") == package_head_before
    assert sorted(p.name for p in migrate.VERSIONS_DIR.iterdir()) == versions_before


def test_autogenerate_at_head_writes_an_empty_revision(
    migrated_db: DbEnv, tmp_path: Path
) -> None:
    schema_head = tmp_path / "SCHEMA_HEAD"
    versions = tmp_path / "versions"
    versions.mkdir()
    rev_id = cli.create_revision(
        "drift check",
        autogenerate=True,
        environ=migrated_db.owner,
        version_path=versions,
        schema_head_file=schema_head,
    )
    written = (versions / f"{rev_id}.py").read_text(encoding="utf-8")
    body = written.split("def upgrade() -> None:", 1)[1].split("def downgrade", 1)[0]
    assert "op." not in body
    assert "pass" in body
    assert schema_head.read_text(encoding="utf-8") == f"{rev_id}\n"


def test_autogenerate_refuses_a_database_that_is_not_at_head(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    with pytest.raises(RuntimeError, match="refusing to create a revision"):
        cli.create_revision(
            "nope",
            autogenerate=True,
            environ=fresh_db.owner,
            version_path=tmp_path,
            schema_head_file=tmp_path / "SCHEMA_HEAD",
        )
    assert list(tmp_path.iterdir()) == []


def test_check_exits_nonzero_when_the_schema_is_behind_head(
    migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key, value in migrated_db.owner.items():
        monkeypatch.setenv(key, value)
    assert cli.main(["check"]) == 0
    monkeypatch.setattr(migrate, "schema_head", lambda config=None: "9999_ahead")
    assert cli.main(["check"]) == 1


def test_check_reports_a_database_ahead_of_the_image_with_the_typed_message(
    migrated_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for key, value in migrated_db.owner.items():
        monkeypatch.setenv(key, value)
    with connect(migrated_db.owner) as connection:
        connection.execute(
            "UPDATE public.alembic_version SET version_num = '0007_openappa'"
        )

    assert cli.main(["check"]) == cli.EXIT_ERROR == 1

    lines = capsys.readouterr().err.splitlines()
    assert lines[-1] == (
        "SchemaAheadError: the database is at 0007_openappa, which this image does "
        f"not know (its head is {packaged_head()}): the image is older than the "
        "schema; roll forward to the release that wrote 0007_openappa, or restore"
    )
    assert not any(line.startswith("schema is at") for line in lines)


def test_check_reports_a_known_revision_behind_head_with_the_plain_message(
    migrated_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for key, value in migrated_db.owner.items():
        monkeypatch.setenv(key, value)
    stored = packaged_head()
    monkeypatch.setattr(migrate, "schema_head", lambda config=None: "9999_ahead")

    assert cli.main(["check"]) == cli.EXIT_ERROR

    lines = capsys.readouterr().err.splitlines()
    assert lines[-1] == f"schema is at {stored}, expected 9999_ahead"


def test_the_dump_timeout_help_says_it_covers_the_whole_backup(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit):
        cli.main(["upgrade", "--help"])
    help_text = " ".join(capsys.readouterr().out.split())
    assert (
        "one time budget for the whole backup: the version check, pg_dump, "
        "pg_restore --list, encryption and the upload" in help_text
    )


def test_upgrade_refuses_a_database_ahead_of_the_image_with_exit_1(
    migrated_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    for key, value in migrated_db.owner.items():
        monkeypatch.setenv(key, value)
    with connect(migrated_db.owner) as connection:
        connection.execute(
            "UPDATE public.alembic_version SET version_num = '0007_openappa'"
        )

    assert cli.main(["upgrade"]) == cli.EXIT_ERROR == 1

    err = capsys.readouterr().err
    assert (
        "SchemaAheadError: the database is at 0007_openappa, which this image does not know"
        in err
    )
    assert f"(its head is {packaged_head()})" in err
    assert "ResolutionError" not in err


def _no_connections(*_: object, **__: object) -> None:
    raise AssertionError("a database connection was opened")


def test_heads_and_help_never_create_an_engine(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "create_sync", _no_connections)
    monkeypatch.setattr(migrate, "create_sync", _no_connections)
    monkeypatch.setattr(migrate, "create_migration_engine", _no_connections)
    assert cli.main(["heads"]) == 0
    assert capsys.readouterr().out.split() == [packaged_head()]
    for argv in (
        ["--help"],
        *([c, "--help"] for c in ("upgrade", "current", "check", "heads", "revision")),
        ["backup", "--help"],
        ["backup", "dump", "--help"],
        ["backup", "seal", "--help"],
        ["backup", "check", "--help"],
        ["backup", "upload", "--help"],
        ["backup", "probe-target", "--help"],
        ["vikunja", "--help"],
        ["vikunja", "prepare", "--help"],
        ["vikunja", "provision", "--help"],
    ):
        with pytest.raises(SystemExit) as excinfo:
            cli.main(argv)
        assert excinfo.value.code == 0


def test_lock_timeout_maps_to_exit_75(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def timed_out(*_: object, **__: object) -> None:
        raise LockTimeout("waiting for migration lock")

    monkeypatch.setattr(migrate, "upgrade", timed_out)
    assert cli.main(["upgrade"]) == cli.EXIT_TEMPFAIL == 75
    assert "waiting for migration lock" in capsys.readouterr().err


def test_other_failures_map_to_exit_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(migrate, "upgrade", broken)
    assert cli.main(["upgrade"]) == 1
    assert "RuntimeError: boom" in capsys.readouterr().err


def test_revision_refuses_a_database_that_is_not_at_head(
    fresh_db: DbEnv, tmp_path: Path
) -> None:
    schema_head = tmp_path / "SCHEMA_HEAD"
    with pytest.raises(RuntimeError, match="refusing to create a revision"):
        cli.create_revision(
            "nope",
            autogenerate=False,
            environ=fresh_db.owner,
            version_path=tmp_path,
            schema_head_file=schema_head,
        )
    assert not schema_head.exists()
    assert list(tmp_path.iterdir()) == []


# --- vikunja provision exit codes ------------------------------------------


def _write_provision_tokens(token_dir: Path) -> Path:
    prefix = "t" + "k_"
    token_dir.mkdir(parents=True, exist_ok=True)
    for name in ("orchestrator", "dashboard"):
        (token_dir / name).write_text(
            f"{prefix}{secrets.token_hex(20)}\n", encoding="utf-8"
        )
    return token_dir


def test_vikunja_provision_succeeds_with_exit_0(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def provisioned(*_: object, **__: object) -> vikunja.ProvisionResult:
        return vikunja.ProvisionResult(
            users_created=3,
            users_updated=0,
            tokens_created=2,
            tokens_updated=0,
            tokens_deleted=0,
        )

    monkeypatch.setattr(vikunja, "provision", provisioned)
    code = cli.main(["vikunja", "provision", "--token-dir", str(tmp_path)])
    assert code == cli.EXIT_OK == 0
    assert (
        capsys.readouterr().out.strip()
        == "users_created=3 users_updated=0 tokens_created=2 tokens_updated=0 tokens_deleted=0"
    )


def test_vikunja_provision_missing_and_malformed_token_exit_1(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert cli.main(["vikunja", "provision", "--token-dir", str(empty_dir)]) == 1

    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    (bad_dir / "orchestrator").write_text("not-a-valid-token\n", encoding="utf-8")
    (bad_dir / "dashboard").write_text("also-not-valid\n", encoding="utf-8")
    assert cli.main(["vikunja", "provision", "--token-dir", str(bad_dir)]) == 1


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--token-dir", "/nonexistent", "--lock-timeout", "0"],
        ["--token-dir", "/nonexistent", "--lock-timeout", "-1"],
        ["--token-dir", "/nonexistent", "--lock-timeout", "nan"],
        ["--token-dir", "/nonexistent", "--lock-timeout", "inf"],
        ["--token-dir", "/nonexistent", "--lock-timeout", "abc"],
    ],
)
def test_vikunja_provision_invalid_arguments_exit_2(args: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["vikunja", "provision", *args])
    assert excinfo.value.code == 2


def test_vikunja_provision_lock_timeout_exits_75(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def timed_out(*_: object, **__: object) -> None:
        raise LockTimeout("timed out waiting for the vikunja provision lock")

    monkeypatch.setattr(vikunja, "provision", timed_out)
    code = cli.main(["vikunja", "provision", "--token-dir", str(tmp_path)])
    assert code == cli.EXIT_TEMPFAIL == 75
    assert "vikunja provision lock" in capsys.readouterr().err


def test_vikunja_provision_unreachable_database_exits_75(
    fresh_db: DbEnv,
    tmp_path: Path,
) -> None:
    token_dir = _write_provision_tokens(tmp_path / "tokens")
    env = {**_with_sentinel(fresh_db.owner), "PGPORT": "1"}
    result = _run(
        ["vikunja", "provision", "--token-dir", str(token_dir), "--lock-timeout", "1"],
        env,
    )
    assert result.returncode == 75
    assert "database not reachable" in result.stderr
    assert SENTINEL not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["dump", "--work", "/w", "--installation", "home"],
        ["dump", "--work", "/w", "--no-vikunja"],
        [
            *("dump", "--work", "/w", "--installation", "home", "--no-vikunja"),
            *("--vikunja-credentials", "/c"),
        ],
        [
            *("dump", "--work", "/w", "--installation", "home", "--no-vikunja"),
            *("--lock-timeout", "0"),
        ],
        [
            *("dump", "--work", "/w", "--installation", "home", "--no-vikunja"),
            *("--dump-timeout", "0"),
        ],
        ["dump", "--installation", "home", "--no-vikunja"],
        ["dump", "--work", "", "--installation", "home", "--no-vikunja"],
        [
            *("dump", "--work", "/w", "--installation", "home"),
            *("--vikunja-credentials", ""),
        ],
        [
            *("dump", "--work", "/w", "--installation", "home"),
            *("--vikunja-credentials", "/c", "--vikunja-database", ""),
        ],
        ["seal", "--work", "/w"],
        ["seal", "--out", "/o"],
        ["seal", "--work", "", "--out", "/o"],
        ["seal", "--work", "/w", "--out", ""],
        ["check"],
        ["check", "--work", ""],
        ["check", "--work", "/w", "--max-bytes", "0"],
        ["check", "--work", "/w", "--max-bytes", "-5"],
        ["check", "--work", "/w", "--max-bytes", "not-a-number"],
        ["check", "--work", "/w", "--lock-timeout", "0"],
        ["check", "--work", "/w", "--timeout", "inf"],
    ],
)
def test_backup_invalid_arguments_exit_2(args: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["backup", *args])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("name", ["Bad Name", "", "Home", "a" * 41, "a/b", "home\n"])
def test_backup_dump_with_a_bad_installation_name_keeps_the_work_folder(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    files = {"platform.dump": b"PGDMP", "vikunja.dump": b"PGDMP", "facts.json": b"{}"}
    for file, content in files.items():
        (tmp_path / file).write_bytes(content)
    with pytest.raises(SystemExit) as excinfo:
        cli.main(
            [
                *("backup", "dump", "--work", str(tmp_path)),
                *("--installation", name, "--no-vikunja"),
            ]
        )
    assert excinfo.value.code == 2
    assert "argument --installation: expected 1 to 40" in capsys.readouterr().err
    assert {path.name: path.read_bytes() for path in tmp_path.iterdir()} == files


@pytest.mark.parametrize("option", ["--lock-timeout", "--dump-timeout"])
@pytest.mark.parametrize("value", ["inf", "nan", "-1"])
def test_backup_dump_always_has_a_time_limit(option: str, value: str) -> None:
    args = ["dump", "--work", "/w", "--installation", "home", "--no-vikunja"]
    args.append(f"{option}={value}")
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["backup", *args])
    assert excinfo.value.code == 2


def test_backup_dump_has_the_documented_defaults() -> None:
    args = cli.build_parser().parse_args(
        ["backup", "dump", "--work", "/w", "--installation", "home", "--no-vikunja"]
    )
    assert args.lock_timeout == 300
    assert args.dump_timeout == 600
    # The database that the platform chart creates for the task tracker.
    assert args.vikunja_database == "vikunja"


def test_backup_check_has_the_documented_defaults() -> None:
    args = cli.build_parser().parse_args(["backup", "check", "--work", "/w"])
    assert args.max_bytes == 2 * 1024**3
    assert args.lock_timeout == 300
    assert args.timeout == 1200


def test_backup_dump_with_an_unreachable_database_exits_75(
    fresh_db: DbEnv, pg_server: PgServer, tmp_path: Path
) -> None:
    env = {
        **_with_sentinel(fresh_db.owner),
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
        "PGPORT": "1",
        "PLATFORM_RELEASE": "1.2.3",
    }
    result = _run(
        [
            *("backup", "dump", "--work", str(tmp_path / "work")),
            *("--installation", "home", "--no-vikunja"),
        ],
        env,
    )
    assert result.returncode == 75
    assert "retry the backup dump" in result.stderr
    assert SENTINEL not in result.stdout + result.stderr


def test_backup_check_with_an_unreachable_database_exits_75(
    fresh_db: DbEnv, pg_server: PgServer, tmp_path: Path
) -> None:
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    (work / "facts.json").write_text(
        '{"version":1,"installation":"home","system_identifier":"1",'
        '"taken_at":"2026-12-30T00:00:00Z","platform_release":"1.2.3",'
        '"postgresql_version_num":180000,'
        '"databases":{"platform":{"revision":"0001_baseline","database_bytes":10,'
        '"tables":{},"sequences":{}}}}',
        encoding="utf-8",
    )
    (work / "platform.dump").write_bytes(b"PGDMP")
    env = {
        **_with_sentinel(fresh_db.owner),
        "PGDATABASE": "restore_check",
        "PGUSER": "restore_check",
        "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
        "PGPORT": "1",
    }
    result = _run(["backup", "check", "--work", str(work)], env)
    assert result.returncode == 75
    assert "retry the backup check" in result.stderr
    assert SENTINEL not in result.stdout + result.stderr


@pytest.mark.parametrize(
    ("exc", "expected_exit"),
    [
        (LockTimeout("waiting for restore-check lock"), 75),
    ],
)
def test_backup_check_maps_lock_timeout_to_exit_75(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    exc: Exception,
    expected_exit: int,
) -> None:
    from agent_director_db import restore_load

    def fail(*_: object, **__: object) -> object:
        raise exc

    monkeypatch.setattr(restore_load, "check_set", fail)
    assert cli.main(["backup", "check", "--work", str(tmp_path)]) == expected_exit


def test_backup_check_maps_restore_and_timeout_errors_to_exit_1(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from agent_director_db import restore_load
    from agent_director_db.backup_types import (
        BackupTimeoutError,
        RestoreLoadError,
        RestorePreflightError,
        RestoreVerificationError,
    )

    for exc in (
        RestorePreflightError("bad target"),
        RestoreLoadError("corrupt dump"),
        RestoreVerificationError("table mismatch"),
        BackupTimeoutError("budget exhausted"),
    ):

        def _raise(*_: object, _exc: Exception = exc, **__: object) -> object:
            raise _exc

        monkeypatch.setattr(restore_load, "check_set", _raise)
        assert cli.main(["backup", "check", "--work", str(tmp_path)]) == 1


def test_write_stderr_suppresses_broken_pipe() -> None:
    script = (
        "import os; "
        "from agent_director_db import cli; "
        "os.close(2); "
        "cli._write_stderr('notice\\n'); "
        "cli._settle_stderr()"
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", script],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0


@pytest.mark.parametrize(
    "args",
    [
        ["upload"],
        ["upload", "--from", "/s", "--tier", "invalid", "--credentials", "/c"],
        ["upload", "--from", "/s", "--tier", "recent"],
        [
            "upload",
            "--from",
            "/s",
            "--tier",
            "recent",
            "--credentials",
            "/c",
            "--timeout",
            "0",
        ],
        [
            "upload",
            "--from",
            "/s",
            "--tier",
            "recent",
            "--credentials",
            "/c",
            "--proof",
            "bogus",
        ],
        ["probe-target"],
        ["probe-target", "--credentials", "/c"],
        ["probe-target", "--credentials", "/c", "--bucket", "b", "--timeout", "inf"],
    ],
)
def test_backup_upload_and_probe_invalid_arguments_exit_2(args: list[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["backup", *args])
    assert excinfo.value.code == 2


def _cred_dir(path: Path, access: str, secret: str) -> Path:
    path.mkdir(mode=0o700)
    (path / "accessKey").write_text(f"{access}\n", encoding="utf-8")
    (path / "secretKey").write_text(f"{secret}\n", encoding="utf-8")
    return path


def test_backup_upload_daily_requires_monthly_bucket_and_credentials(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    creds = _cred_dir(tmp_path / "creds", "ak", "sk")
    src = tmp_path / "src"
    src.mkdir(mode=0o700)
    monkeypatch.setenv("DB_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("DB_BACKUP_BUCKET", "daily-bucket")
    monkeypatch.delenv("DB_BACKUP_MONTHLY_BUCKET", raising=False)
    base = [
        "backup",
        "upload",
        "--from",
        str(src),
        "--tier",
        "daily",
        "--credentials",
        str(creds),
    ]
    assert cli.main(base) == 1
    assert "monthly bucket" in capsys.readouterr().err

    assert cli.main([*base, "--monthly-bucket", "monthly-bucket"]) == 1
    assert "monthly credentials" in capsys.readouterr().err


def test_backup_upload_cli_and_env_precedence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from agent_director_db import offsite
    from agent_director_db.backup_types import UploadProof

    creds = _cred_dir(tmp_path / "creds", "ak", "sk")
    mcreds = _cred_dir(tmp_path / "mcreds", "mak", "msk")
    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("dummy\n", encoding="utf-8")
    other_ca = tmp_path / "other-ca.pem"
    other_ca.write_text("dummy\n", encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir(mode=0o700)

    captured: list[offsite.OffsiteConfig] = []

    def capture(_folder: object, config: offsite.OffsiteConfig) -> offsite.UploadReport:
        captured.append(config)
        return offsite.UploadReport(
            tier=config.tier.value,
            prefix="home/1/20261230T000000Z-abcdef12/",
            uploads=(),
        )

    monkeypatch.setattr(offsite, "upload_set", capture)
    monkeypatch.setenv("DB_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("DB_BACKUP_BUCKET", "daily-bucket")
    monkeypatch.setenv("DB_BACKUP_MONTHLY_BUCKET", "monthly-bucket")
    monkeypatch.setenv("AWS_CA_BUNDLE", str(ca_file))
    monkeypatch.setenv("DB_BACKUP_OFFSITE_PROOF", "sha256-echo")
    monkeypatch.setenv("DB_BACKUP_OFFSITE_STORAGE_CLASS", "STANDARD_IA")
    monkeypatch.setenv("AWS_REGION", "us-west-2")

    # Env vars apply when CLI flags are omitted.
    daily = [
        "backup",
        "upload",
        "--from",
        str(src),
        "--tier",
        "daily",
        "--credentials",
        str(creds),
        "--monthly-credentials",
        str(mcreds),
    ]
    assert cli.main(daily) == 0
    cfg = captured[-1]
    assert cfg.bucket == "daily-bucket"
    assert cfg.monthly_bucket == "monthly-bucket"
    assert cfg.ca_bundle == ca_file
    assert cfg.region == "us-west-2"
    assert cfg.profile.proof is UploadProof.SHA256_ECHO
    assert cfg.profile.storage_class == "STANDARD_IA"

    # CLI flags override env vars, and recent ignores DB_BACKUP_MONTHLY_BUCKET.
    assert (
        cli.main(
            [
                "backup",
                "upload",
                "--from",
                str(src),
                "--tier",
                "recent",
                "--credentials",
                str(creds),
                "--proof",
                "content-md5-only",
                "--storage-class",
                "GLACIER",
                "--endpoint",
                "https://other.example.test",
                "--region",
                "eu-central-1",
                "--bucket",
                "other-bucket",
                "--ca-bundle",
                str(other_ca),
                "--timeout",
                "42",
            ]
        )
        == 0
    )
    cfg2 = captured[-1]
    assert cfg2.monthly_bucket is None
    assert cfg2.profile.proof is UploadProof.CONTENT_MD5_ONLY
    assert cfg2.profile.storage_class == "GLACIER"
    assert cfg2.endpoint == "https://other.example.test"
    assert cfg2.region == "eu-central-1"
    assert cfg2.bucket == "other-bucket"
    assert cfg2.ca_bundle == other_ca
    assert cfg2.profile.timeout_s == 42

    assert cli.main([*daily, "--monthly-bucket", "other-monthly"]) == 0
    assert captured[-1].monthly_bucket == "other-monthly"

    # Invalid env values exit 1 with clear error messages.
    monkeypatch.setenv("DB_BACKUP_OFFSITE_PROOF", "bogus")
    assert (
        cli.main(
            [
                "backup",
                "upload",
                "--from",
                str(src),
                "--tier",
                "recent",
                "--credentials",
                str(creds),
            ]
        )
        == 1
    )
    assert "DB_BACKUP_OFFSITE_PROOF" in capsys.readouterr().err


def test_backup_upload_happy_path_and_error_mappings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_director_db import offsite
    from agent_director_db.backup_types import BackupUploadError

    creds = _cred_dir(tmp_path / "creds", "ak", "sk")
    src = tmp_path / "src"
    src.mkdir(mode=0o700)
    monkeypatch.setenv("DB_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("DB_BACKUP_BUCKET", "recent-bucket")

    def ok(_folder: object, _config: object) -> offsite.UploadReport:
        return offsite.UploadReport(
            tier="recent",
            prefix="home/1/20261230T000000Z-abcdef12/",
            uploads=(
                offsite.TargetUpload(
                    role="recent",
                    bucket="recent-bucket",
                    keys=("home/1/20261230T000000Z-abcdef12/platform.dump.age",),
                ),
            ),
        )

    base = [
        "backup",
        "upload",
        "--from",
        str(src),
        "--tier",
        "recent",
        "--credentials",
        str(creds),
    ]
    monkeypatch.setattr(offsite, "upload_set", ok)
    assert cli.main(base) == 0

    def upload_fail(_folder: object, _config: object) -> offsite.UploadReport:
        raise BackupUploadError("boom")

    monkeypatch.setattr(offsite, "upload_set", upload_fail)
    assert cli.main(base) == 1

    def lock_fail(_folder: object, _config: object) -> offsite.UploadReport:
        raise LockTimeout("locked")

    monkeypatch.setattr(offsite, "upload_set", lock_fail)
    assert cli.main(base) == 75


def test_backup_probe_target_requires_explicit_bucket_and_emits_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from agent_director_db import offsite
    from agent_director_db.backup_types import UploadProof

    creds = _cred_dir(tmp_path / "creds", "ak", "sk")
    monkeypatch.setenv("DB_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("DB_BACKUP_BUCKET", "must-be-ignored")

    with pytest.raises(SystemExit) as excinfo:
        cli.main(["backup", "probe-target", "--credentials", str(creds)])
    assert excinfo.value.code == 2

    seen: dict[str, object] = {}

    def fake_probe(**kwargs: object) -> offsite.ProbeReport:
        seen.update(kwargs)
        step = offsite.ProbeStep(offsite.StepStatus.OK, 200)
        return offsite.ProbeReport(
            bucket="throwaway-probe",
            prefix="probe-20261230T000000Z-12345678/",
            versioning_enabled=True,
            etag_matches_md5=True,
            valid_md5_put=step,
            bad_md5_put=offsite.ProbeStep(offsite.StepStatus.REFUSED, 400),
            checksum_sha256_put=offsite.ProbeStep(offsite.StepStatus.REFUSED, 400),
            if_none_match=offsite.ProbeStep(offsite.StepStatus.OVERWROTE, 200),
            write_key_list=offsite.ProbeStep(offsite.StepStatus.DENIED, 403),
            write_key_get=offsite.ProbeStep(offsite.StepStatus.DENIED, 403),
            write_key_delete_version=offsite.ProbeStep(offsite.StepStatus.DENIED, 403),
            overwrite_put=step,
            delete_by_name=offsite.ProbeStep(offsite.StepStatus.ACCEPTED, 204),
            read_key_list_versions=step,
            read_key_get_v1=step,
            read_key_get_v2=step,
            read_key_get_retention=step,
            object_lock=offsite.ObjectLock.COMPLIANCE,
            recommended_proof=UploadProof.ETAG_MD5,
            passed=True,
        )

    monkeypatch.setattr(offsite, "probe_target", fake_probe)
    read_creds = _cred_dir(tmp_path / "read-creds", "rak", "rsk")
    code = cli.main(
        [
            "backup",
            "probe-target",
            "--credentials",
            str(creds),
            "--bucket",
            "throwaway-probe",
            "--read-credentials",
            str(read_creds),
            "--timeout",
            "42",
            "--region",
            "eu-central-1",
            "--ca-bundle",
            "/ca.pem",
        ]
    )
    assert code == 0
    assert seen["endpoint"] == "https://s3.example.test"
    assert seen["region"] == "eu-central-1"
    assert seen["ca_bundle"] == Path("/ca.pem")
    assert seen["bucket"] == "throwaway-probe"
    assert seen["credentials"] == offsite.S3Credentials("ak", "sk")
    assert seen["read_credentials"] == offsite.S3Credentials("rak", "rsk")
    assert seen["timeout_s"] == 42
    payload = json.loads(capsys.readouterr().out)
    assert payload["bucket"] == "throwaway-probe"
    assert payload["passed"] is True
    assert payload["recommended_proof"] == "etag-md5"

    def fake_probe_fail(**kwargs: object) -> offsite.ProbeReport:
        report = fake_probe(**kwargs)
        return dataclasses.replace(report, passed=False)

    monkeypatch.setattr(offsite, "probe_target", fake_probe_fail)
    code_fail = cli.main(
        [
            "backup",
            "probe-target",
            "--credentials",
            str(creds),
            "--bucket",
            "throwaway-probe",
        ]
    )
    assert code_fail == 1


@pytest.mark.parametrize(
    ("command", "missing"),
    [
        (["upload", "--from", "/s", "--tier", "recent"], "DB_BACKUP_S3_ENDPOINT"),
        (["upload", "--from", "/s", "--tier", "recent"], "DB_BACKUP_BUCKET"),
        (["probe-target", "--bucket", "throwaway"], "DB_BACKUP_S3_ENDPOINT"),
    ],
)
def test_off_site_commands_name_the_missing_setting(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: list[str],
    missing: str,
) -> None:
    monkeypatch.setenv("DB_BACKUP_S3_ENDPOINT", "https://s3.example.test")
    monkeypatch.setenv("DB_BACKUP_BUCKET", "recent-bucket")
    monkeypatch.delenv(missing)
    assert cli.main(["backup", *command, "--credentials", "/c"]) == 1
    assert f"{missing} is required" in capsys.readouterr().err

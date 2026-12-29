"""Backup sets: what is dumped, sealed, described, refused, and left on disk."""

import base64
import contextlib
import dataclasses
import errno
import hashlib
import json
import logging
import os
import signal
import stat
import subprocess
import sys
import threading
import time
import types
from collections.abc import Callable, Generator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from _backup_support import (
    AGE_HEADER,
    SENTINEL,
    Identity,
    decrypt,
    new_identity,
    restore_archive,
)
from _concurrency_support import background, wait_until
from _migration_support import (
    DbEnv,
    NoopHook,
    PgServer,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from fixtures.seed_records import seed_records
from psycopg import sql
from sqlalchemy.exc import DBAPIError

from agent_director_db import (
    backup,
    backup_crypto,
    backup_set,
    cli,
    digests,
    locks,
    migrate,
    termination,
)
from agent_director_db.backup_types import (
    BackupConfigError,
    BackupError,
    BackupPreflightError,
    BackupSetError,
    BackupTimeoutError,
    BackupVerificationError,
    DumpBlockedError,
)
from agent_director_db.engine import create_sync

_SCHEMA = (Path(__file__).parent / "fixtures" / "vikunja_schema.sql").read_text(
    encoding="utf-8"
)
_HEAD = "20260101120000"
_NOW = datetime(2026, 12, 27, 3, 4, 5, tzinfo=UTC)
_PLAIN = {"platform.dump", "vikunja.dump", "facts.json"}
_SEALED = {"platform.dump.age", "vikunja.dump.age", "set.json.age", "upload.json"}


class _NoDatabase:
    """For a case that never connects."""

    database = ""
    owner: Mapping[str, str] = {}
    app: Mapping[str, str] = {}
    worker: Mapping[str, str] = {}
    probe: Mapping[str, str] = {}
    superuser: Mapping[str, str] = {}


@dataclass(frozen=True)
class _Case:
    """A migrated platform database beside a Vikunja one, and the two folders."""

    environ: dict[str, str]
    credentials: Path
    vikunja: DbEnv
    work: Path
    out: Path
    identities: tuple[Identity, Identity]

    @property
    def superuser(self) -> dict[str, str]:
        """The superuser's settings for the platform database."""
        return {**self.vikunja.superuser, "PGDATABASE": self.environ["PGDATABASE"]}

    def dump(self, **options: Any) -> backup_set.SetFacts:
        arguments: dict[str, Any] = {
            "installation": "home",
            "vikunja_credentials": self.credentials,
            "vikunja_database": self.vikunja.database,
            "lock_timeout_s": 30,
            "dump_timeout_s": 120,
            "clock": lambda: _NOW,
        }
        environ = options.pop("environ", self.environ)
        return _dump_set(environ, self.work, **{**arguments, **options})

    def dump_command(self, monkeypatch: pytest.MonkeyPatch, *extra: str) -> int:
        """``backup dump`` of the platform only, with this case's environment."""
        for name, value in self.environ.items():
            monkeypatch.setenv(name, value)
        return cli.main(
            [
                *("backup", "dump", "--work", str(self.work)),
                *("--installation", "home", "--no-vikunja"),
                *extra,
            ]
        )

    def seal(self, **options: Any) -> backup_set.UploadManifest:
        return _seal_set(self.sealing(), self.work, self.out, **options)

    def sealing(self) -> dict[str, str]:
        """Only what the sealing step may know: the public recipients."""
        name = "DB_BACKUP_AGE_RECIPIENTS"
        return {name: self.environ[name]}


def _dump_set(
    environ: Mapping[str, str], work: Path, **options: Any
) -> backup_set.SetFacts:
    with backup_set.Folder(work) as folder:
        return backup_set.dump_set(environ, folder, **options)


def _seal_set(
    environ: Mapping[str, str], work: Path, out: Path, **options: Any
) -> backup_set.UploadManifest:
    with backup_set.Folder(work) as plain, backup_set.Folder(out) as sealed:
        return backup_set.seal_set(environ, plain, sealed, **options)


def _needed(dumped: _Case, recipients: tuple[str, ...]) -> int:
    """What ``seal`` wants to be free: the set, its plain description, and a reserve."""
    dumps = sum(
        backup_crypto.max_cipher_bytes(
            (dumped.work / f"{name}.dump").stat().st_size, recipients
        )
        for name in ("platform", "vikunja")
    )
    return dumps + 2 * (dumped.work / "facts.json").stat().st_size + 65536


def _left_over(work: Path) -> Path:
    """A folder with the dump of a killed run, which goes although a run is refused."""
    work.mkdir()
    (work / "platform.dump").write_bytes(b"PGDMP")
    return work


def _is_held(directory: Path) -> bool:
    with backup_set.Folder(directory) as folder:
        try:
            folder.hold()
        except locks.LockTimeout:
            return True
    return False


def _contents(directory: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in directory.iterdir()}


def _names(directory: Path) -> set[str]:
    return {path.name for path in directory.iterdir()} if directory.exists() else set()


def _ignore_mode(fd: int, mode: int) -> None:
    """Stand in for ``fchmod`` on a mount that keeps no permissions."""


def _refuse_mode(fd: int, mode: int) -> None:
    raise PermissionError(errno.EPERM, "Operation not permitted")


@pytest.fixture(autouse=True)
def _isolated_commands(monkeypatch: pytest.MonkeyPatch) -> Generator[None]:
    """The commands read the environment of this process and configure its logging."""
    for name in list(os.environ):
        if name.startswith(("PG", "DB_BACKUP_", "PLATFORM_")):
            monkeypatch.delenv(name)
    root = logging.getLogger()
    level = root.level
    yield
    root.setLevel(level)
    for handler in list(root.handlers):
        # Bound to the captured stderr of this test. Those of pytest are subclasses.
        if type(handler) is logging.StreamHandler:
            root.removeHandler(handler)


@pytest.fixture
def case(
    migrated_db: DbEnv, fresh_db: DbEnv, pg_server: PgServer, tmp_path: Path
) -> _Case:
    with connect(fresh_db.owner) as connection:
        run_sql(connection, _SCHEMA)
        connection.execute(
            "INSERT INTO public.migration (id, description) VALUES (%s, 'newest')",
            (_HEAD,),
        )
    credentials = tmp_path / "credentials"
    credentials.mkdir()
    (credentials / "username").write_text(fresh_db.owner["PGUSER"], encoding="utf-8")
    (credentials / "password").write_text(f"{SENTINEL}\n", encoding="utf-8")
    identities = (new_identity(), new_identity())
    return _Case(
        environ={
            **migrated_db.owner,
            "PATH": f"{pg_server.bin_dir}{os.pathsep}{os.defpath}",
            "PLATFORM_RELEASE": "1.2.3",
            "DB_BACKUP_AGE_RECIPIENTS": ",".join(
                str(identity.to_public()) for identity in identities
            ),
        },
        credentials=credentials,
        vikunja=fresh_db,
        work=tmp_path / "work",
        out=tmp_path / "out",
        identities=identities,
    )


@pytest.fixture
def dumped(tmp_path: Path) -> _Case:
    """A finished ``dump`` made without a database, for the tests of ``seal``."""
    identities = (new_identity(), new_identity())
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    for name in ("platform", "vikunja"):
        (work / f"{name}.dump").write_bytes(b"PGDMP plaintext of " + name.encode())
    (work / "facts.json").write_text(json.dumps(_facts()), encoding="utf-8")
    return _Case(
        environ={
            "DB_BACKUP_AGE_RECIPIENTS": "\n".join(
                str(identity.to_public()) for identity in identities
            )
        },
        credentials=tmp_path,
        vikunja=_NoDatabase(),
        work=work,
        out=tmp_path / "out",
        identities=identities,
    )


def _facts() -> dict[str, Any]:
    database = {
        "revision": "0001_baseline",
        "database_bytes": 10,
        "tables": {"secret_table": {"rows": 2, "digest": "-7"}},
        "sequences": {"a_seq": {"last_value": 3, "is_called": True}},
    }
    return {
        "version": 1,
        "installation": "home",
        "system_identifier": "7412345678901234567",
        "taken_at": "2026-12-27T03:04:05Z",
        "platform_release": "1.2.3",
        "postgresql_version_num": 180007,
        "databases": {"platform": database, "vikunja": database},
    }


# --- the whole path ------------------------------------------------------------------


def test_a_set_describes_both_databases_and_opens_with_either_key(case: _Case) -> None:
    facts = case.dump()

    assert _names(case.work) == _PLAIN
    assert stat.S_IMODE(case.work.stat().st_mode) == 0o700
    for name in _PLAIN:
        assert stat.S_IMODE((case.work / name).stat().st_mode) == 0o600
    plain = {
        name: (case.work / f"{name}.dump").read_bytes()
        for name in backup_set.DATABASE_NAMES
    }
    assert all(data.startswith(b"PGDMP") for data in plain.values())
    assert facts.databases["platform"].revision == packaged_head()
    assert facts.databases["vikunja"].revision == _HEAD
    assert facts.databases["vikunja"].tables["migration"].rows == 1
    assert "alembic_version" in facts.databases["platform"].tables
    header = {
        "version": 1,
        "installation": "home",
        "system_identifier": scalar(
            case.vikunja.superuser,
            "SELECT system_identifier::text FROM pg_control_system()",
        ),
        "taken_at": _NOW,
        "platform_release": "1.2.3",
        "postgresql_version_num": scalar(
            case.environ, "SELECT current_setting('server_version_num')::int"
        ),
    }
    assert facts.model_dump(include=set(header)) == header
    for name, env in (("platform", case.environ), ("vikunja", case.vikunja.owner)):
        size = scalar(env, "SELECT pg_database_size(current_database())")
        assert facts.databases[name].database_bytes == pytest.approx(size, rel=0.2)
    assert backup_set.parse_facts((case.work / "facts.json").read_bytes()) == facts

    manifest = case.seal()

    assert _names(case.work) == set()
    assert _names(case.out) == _SEALED
    assert stat.S_IMODE(case.out.stat().st_mode) == 0o700
    for name in _SEALED:
        assert stat.S_IMODE((case.out / name).stat().st_mode) == 0o600
    assert [file.name for file in manifest.files] == [
        "platform.dump.age",
        "vikunja.dump.age",
        "set.json.age",
    ]
    for file in manifest.files:
        data = (case.out / file.name).read_bytes()
        assert data.startswith(AGE_HEADER)
        assert file.sha256 == hashlib.sha256(data).hexdigest()
        md5 = hashlib.md5(data, usedforsecurity=False).digest()
        assert file.md5 == base64.b64encode(md5).decode()
    for identity in case.identities:
        described = backup_set.parse_set(
            decrypt((case.out / "set.json.age").read_bytes(), identity)
        )
        assert described.model_dump(include=set(header)) == header
        for name, data in plain.items():
            cipher = (case.out / f"{name}.dump.age").read_bytes()
            assert decrypt(cipher, identity) == data
            database = described.databases[name]
            assert database.plain_sha256 == hashlib.sha256(data).hexdigest()
            assert database.cipher_sha256 == hashlib.sha256(cipher).hexdigest()
            assert (database.plain_bytes, database.cipher_bytes) == (
                len(data),
                len(cipher),
            )
            fields = set(backup_set.DatabaseFacts.model_fields)
            assert database.model_dump(include=fields) == (
                facts.databases[name].model_dump()
            )
    upload = (case.out / "upload.json").read_bytes()
    assert backup_set.parse_upload(upload) == manifest
    assert manifest.taken_at == _NOW
    prefix = f"home/{facts.system_identifier}/20261227T030405Z-"
    assert manifest.prefix.startswith(prefix)
    assert b"alembic_version" not in upload


def test_a_restored_set_holds_what_it_describes_despite_later_writes(
    case: _Case,
    scratch_db: DbEnv,
    pg_server: PgServer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole platform schema with a row in every table, and a write meanwhile."""
    engine = create_sync(case.environ)
    seed_records(engine, 0)
    engine.dispose()
    with connect(case.environ) as connection:
        run_sql(connection, "CREATE TABLE public.written (id serial, note text)")
        run_sql(connection, "INSERT INTO public.written (note) VALUES ('before')")
    real = backup.dump_database

    def dump(*args: Any, **options: Any) -> None:
        with connect(case.environ) as connection:
            run_sql(connection, "INSERT INTO public.written (note) VALUES ('late')")
        real(*args, **options)

    monkeypatch.setattr(backup, "dump_database", dump)
    facts = case.dump(vikunja_credentials=None).databases["platform"]
    empty = [name for name, table in facts.tables.items() if not table.rows]
    assert empty == []
    assert scalar(case.environ, "SELECT count(*) FROM public.written") == 2

    restore_archive(case.work / "platform.dump", scratch_db.owner, pg_server.bin_dir)
    engine = create_sync(scratch_db.owner)
    with engine.connect() as raw:
        restored = digests.snapshot_digests(
            raw.execution_options(isolation_level="AUTOCOMMIT"), lock_timeout_s=30
        )
    engine.dispose()
    assert digests.compare(facts, restored) == []
    assert restored.tables["written"].rows == 1


def test_a_restored_vikunja_dump_matches_its_recorded_digests(
    case: _Case, scratch_db: DbEnv, pg_server: PgServer
) -> None:
    facts = case.dump().databases["vikunja"]
    restore_archive(case.work / "vikunja.dump", scratch_db.owner, pg_server.bin_dir)
    engine = create_sync(scratch_db.owner)
    with engine.connect() as raw:
        restored = digests.snapshot_digests(
            raw.execution_options(isolation_level="AUTOCOMMIT"), lock_timeout_s=30
        )
    engine.dispose()
    assert digests.compare(facts, restored) == []


def test_a_migration_of_vikunja_during_its_dump_is_not_in_the_facts(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup.dump_database
    late = "INSERT INTO public.migration (id) VALUES ('20270101000000')"

    def dump(pg_dump: str, target: Path, *args: Any, **options: Any) -> None:
        if target.name == "vikunja.dump":
            with connect(case.vikunja.owner) as connection:
                run_sql(connection, late)
        real(pg_dump, target, *args, **options)

    monkeypatch.setattr(backup, "dump_database", dump)
    facts = case.dump()
    newest = scalar(case.vikunja.owner, "SELECT max(id) FROM public.migration")
    assert newest == "20270101000000"
    assert facts.databases["vikunja"].revision == _HEAD


def test_a_migration_of_vikunja_before_the_snapshot_is_in_the_facts(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = digests._lock_tables

    def lock(connection: Any, names: list[str]) -> None:
        if "migration" in names:
            with connect(case.vikunja.owner) as other:
                run_sql(other, "INSERT INTO public.migration VALUES ('20270101000000')")
        real(connection, names)

    monkeypatch.setattr(digests, "_lock_tables", lock)
    facts = case.dump()
    assert facts.databases["vikunja"].revision == "20270101000000"


def test_without_vikunja_the_set_holds_the_platform_only(case: _Case) -> None:
    facts = case.dump(vikunja_credentials=None)
    assert set(facts.databases) == {"platform"}
    manifest = case.seal()
    assert [file.name for file in manifest.files] == [
        "platform.dump.age",
        "set.json.age",
    ]
    assert _names(case.out) == _SEALED - {"vikunja.dump.age"}


def test_a_smaller_set_replaces_a_larger_one_and_leaves_other_files(
    case: _Case,
) -> None:
    for folder in (case.work, case.out):
        folder.mkdir(mode=0o700)
        (folder / "keep.txt").touch()
    case.dump()
    case.seal()
    assert _names(case.out) == _SEALED | {"keep.txt"}
    case.dump(vikunja_credentials=None)
    case.seal()
    assert _names(case.out) == _SEALED - {"vikunja.dump.age"} | {"keep.txt"}
    assert _names(case.work) == {"keep.txt"}


def test_the_commands_never_print_a_password(
    case: _Case, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    for name, value in {**case.environ, "PGPASSWORD": SENTINEL}.items():
        monkeypatch.setenv(name, value)
    work, out = str(case.work), str(case.out)
    dump = [
        *("backup", "dump", "--work", work, "--installation", "home"),
        *("--vikunja-credentials", str(case.credentials)),
        *("--vikunja-database", case.vikunja.database),
    ]
    assert cli.main(dump) == 0
    seal = ["backup", "seal", "--work", work, "--out", out]
    assert cli.main([*seal, "--keep-plain"]) == 0
    assert _names(case.work) == _PLAIN
    assert cli.main(seal) == 0
    assert _names(case.work) == set()
    printed = capfd.readouterr()
    assert f"dumped vikunja at {_HEAD}: " in printed.err
    assert "sealed 3 files for home/" in printed.err
    for key in case.environ["DB_BACKUP_AGE_RECIPIENTS"].split(","):
        assert backup_crypto.recipient_fingerprint(key.strip()) in printed.err
    assert printed.out == ""
    assert SENTINEL not in printed.err
    assert _names(case.out) == _SEALED


# --- the migration lock --------------------------------------------------------------


def test_a_migrator_waits_for_the_dump_and_the_digests_and_then_migrates(
    case: _Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    versions = tmp_path / "versions"
    versions.mkdir()
    write_test_revision(
        versions,
        "9001_after_the_backup",
        packaged_head(),
        ["ALTER TABLE public.users ADD COLUMN after_backup int"],
    )
    outcome: list[migrate.UpgradeResult] = []

    def upgrade() -> None:
        outcome.append(
            migrate.upgrade(
                case.environ,
                lock_timeout_s=60,
                backup=NoopHook(),
                version_locations=[str(versions)],
            )
        )

    waiting = threading.Event()
    real_holders = locks.lock_holders

    def holders(connection: Any, key: int = locks.MIGRATION_LOCK_KEY) -> Any:
        waiting.set()
        return real_holders(connection, key)

    monkeypatch.setattr(locks, "lock_holders", holders)
    real_dump = backup.dump_database
    real_digest = digests._table_digest

    with background(upgrade) as migrator:

        def dump(*args: Any, **options: Any) -> None:
            migrator.start()
            assert waiting.wait(20), "the migrator did not meet the lock"
            real_dump(*args, **options)

        def digest(connection: Any, name: str) -> digests.TableDigest:
            assert outcome == [], "the migration ran before the digests were read"
            assert locks.lock_held_by_session(connection), "the lock was given up early"
            return real_digest(connection, name)

        monkeypatch.setattr(backup, "dump_database", dump)
        monkeypatch.setattr(digests, "_table_digest", digest)
        facts = case.dump(vikunja_credentials=None)

    assert facts.databases["platform"].revision == packaged_head()
    assert [result.outcome for result in outcome] == [migrate.UpgradeOutcome.UPGRADED]


def test_a_backup_waits_for_a_migration_and_gives_up_with_exit_75(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    results: list[backup_set.SetFacts] = []
    waiting = threading.Event()
    real_holders = locks.lock_holders

    def holders(connection: Any, key: int = locks.MIGRATION_LOCK_KEY) -> Any:
        waiting.set()
        return real_holders(connection, key)

    def back_up() -> None:
        results.append(case.dump(vikunja_credentials=None))

    # The thread is joined after the connection that holds the lock is closed.
    with background(back_up) as thread, connect(case.environ) as migration:
        migration.execute("SELECT pg_advisory_lock(%s)", (locks.MIGRATION_LOCK_KEY,))
        code = case.dump_command(monkeypatch, "--lock-timeout", "0.5")
        assert code == 75
        assert _names(case.work) == set()
        monkeypatch.setattr(locks, "lock_holders", holders)
        thread.start()
        assert waiting.wait(20)
    assert len(results) == 1


def test_waiting_for_a_migration_costs_no_dump_time(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 0.0
    real = backup_set.acquire_migration_shared_lock

    def acquire(connection: Any, *, timeout_s: float) -> None:
        nonlocal now
        real(connection, timeout_s=timeout_s)
        now += 100

    monkeypatch.setattr(backup, "_monotonic", lambda: now)
    monkeypatch.setattr(backup_set, "acquire_migration_shared_lock", acquire)
    case.dump(vikunja_credentials=None, dump_timeout_s=90)
    assert now == 100


def test_two_backups_can_run_at_the_same_time(
    case: _Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    both_hold_their_locks = threading.Barrier(2, timeout=30)
    real = backup.dump_database

    def dump(*args: Any, **options: Any) -> None:
        both_hold_their_locks.wait()
        real(*args, **options)

    monkeypatch.setattr(backup, "dump_database", dump)
    other = dataclasses.replace(case, work=tmp_path / "other")
    results: list[backup_set.SetFacts] = []
    with background(
        lambda: results.append(other.dump(vikunja_credentials=None))
    ) as thread:
        thread.start()
        facts = case.dump(vikunja_credentials=None)
    assert [result.databases["platform"].tables for result in results] == [
        facts.databases["platform"].tables
    ]
    for work in (case.work, other.work):
        assert _names(work) == {"platform.dump", "facts.json"}


@pytest.mark.parametrize("release_fails", [False, True])
def test_the_migration_lock_ends_with_its_block(
    case: _Case, monkeypatch: pytest.MonkeyPatch, release_fails: bool
) -> None:
    def broken(_connection: object) -> None:
        raise RuntimeError("the connection is gone")

    if release_fails:
        monkeypatch.setattr(backup_set, "release_migration_shared_lock", broken)
    engine = create_sync(case.environ)
    try:
        with engine.connect() as raw:
            connection = raw.execution_options(isolation_level="AUTOCOMMIT")
            with (
                pytest.raises(BackupVerificationError),
                backup_set._shared_migration_lock(connection, 5),
            ):
                assert locks.lock_holders(connection)
                raise BackupVerificationError("no")
            assert connection.invalidated is release_fails
            if not release_fails:
                assert locks.lock_holders(connection) == []
    finally:
        engine.dispose()


def test_the_client_notices_a_server_that_is_gone(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A limit of the database, which the session has to switch off.
    with connect(case.superuser) as connection:
        connection.execute(
            sql.SQL("ALTER DATABASE {} SET transaction_timeout = '30s'").format(
                sql.Identifier(case.environ["PGDATABASE"])
            )
        )
    assert scalar(case.environ, "SHOW transaction_timeout") == "30s"
    real = backup_set.snapshot_digests
    sessions: list[dict[str, str]] = []

    def snapshot(connection: Any, **arguments: Any) -> digests.DatabaseDigests:
        options: dict[str, str] = {}
        sessions.append(options)
        raw = connection.connection.driver_connection
        options.update(raw.info.get_parameters())
        for name in (
            "idle_session_timeout",
            "idle_in_transaction_session_timeout",
            "transaction_timeout",
        ):
            options[name] = connection.exec_driver_sql(f"SHOW {name}").scalar_one()
        return real(connection, **arguments)

    monkeypatch.setattr(backup_set, "snapshot_digests", snapshot)
    case.dump()
    assert [options["dbname"] for options in sessions] == [
        case.environ["PGDATABASE"],
        case.vikunja.database,
    ]
    for options in sessions:
        assert options["keepalives_idle"] == "30"
        assert options["keepalives_interval"] == "10"
        assert options["keepalives_count"] == "5"
        assert options["tcp_user_timeout"] == "80000"
        assert options["idle_session_timeout"] == "1min"
        assert options["idle_in_transaction_session_timeout"] == "1min"
        assert options["transaction_timeout"] == "0"


@pytest.mark.parametrize(
    ("moment", "code"),
    [
        ("before the transaction", 75),
        ("after its start", 75),
        ("after a failed statement", 1),
    ],
)
def test_the_server_frees_the_migration_lock_of_a_frozen_dump(
    case: _Case, monkeypatch: pytest.MonkeyPatch, moment: str, code: int
) -> None:
    monkeypatch.setattr(backup_set, "_IDLE_LIMIT", "5s")
    engine = create_sync(case.environ)
    frozen: list[bool] = []

    def holders() -> int:
        with engine.connect() as connection:
            return len(locks.lock_holders(connection))

    def freeze() -> None:
        assert holders() == 1
        frozen.append(wait_until(lambda: holders() == 0))

    if moment == "before the transaction":
        real_snapshot = backup_set.snapshot_digests

        def snapshot(*arguments: Any, **options: Any) -> digests.DatabaseDigests:
            freeze()
            return real_snapshot(*arguments, **options)

        monkeypatch.setattr(backup_set, "snapshot_digests", snapshot)
    elif moment == "after its start":
        run = digests._run

        def begin(connection: Any, statement: sql.Composable) -> Any:
            result = run(connection, statement)
            if "BEGIN" in repr(statement):
                freeze()
            return result

        monkeypatch.setattr(digests, "_run", begin)
    else:

        def fail(connection: Any, _name: str) -> digests.TableDigest:
            try:
                connection.exec_driver_sql("SELECT 1 / 0")
            except DBAPIError:
                freeze()
                raise
            raise AssertionError("the statement did not fail")

        monkeypatch.setattr(digests, "_table_digest", fail)
    try:
        assert case.dump_command(monkeypatch) == code
    finally:
        engine.dispose()
    assert frozen == [True]
    assert _names(case.work) == set()


def test_databases_on_two_servers_are_refused(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup_set._Dumper.dump

    def dump(self: Any, source: Any) -> Any:
        dumped = real(self, source)
        if source.name != "vikunja":
            return dumped
        other = dataclasses.replace(dumped.server, system_identifier="1")
        return dataclasses.replace(dumped, server=other)

    monkeypatch.setattr(backup_set._Dumper, "dump", dump)
    with pytest.raises(BackupSetError, match="not on the same server"):
        case.dump()
    assert _names(case.work) == set()


def test_a_minor_update_between_the_dumps_is_not_a_second_server(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup_set._Dumper.dump
    versions: dict[str, int] = {}

    def dump(self: Any, source: Any) -> Any:
        dumped = real(self, source)
        version = dumped.server.version_num + len(versions)
        versions[source.name] = version
        server = dataclasses.replace(dumped.server, version_num=version)
        return dataclasses.replace(dumped, server=server)

    monkeypatch.setattr(backup_set._Dumper, "dump", dump)
    facts = case.dump()
    assert versions["vikunja"] == versions["platform"] + 1
    assert facts.postgresql_version_num == versions["platform"]


def test_both_databases_share_one_budget(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 0.0
    real = backup.verify_archive

    def slow(*args: Any) -> None:
        nonlocal now
        real(*args)
        now += 100

    monkeypatch.setattr(backup, "_monotonic", lambda: now)
    monkeypatch.setattr(backup, "verify_archive", slow)
    case.dump(dump_timeout_s=150)
    assert _names(case.work) == _PLAIN
    with pytest.raises(BackupTimeoutError, match="limited to 90 seconds"):
        case.dump(dump_timeout_s=90)
    assert _names(case.work) == set()


@pytest.mark.parametrize(
    ("module", "slow_step", "next_step"),
    [
        (backup, "check_server", "pg_dump"),
        (backup, "dump_database", "the table digests"),
        (backup_set, "snapshot_digests", "pg_restore --list"),
    ],
)
def test_the_budget_covers_every_step(
    case: _Case,
    monkeypatch: pytest.MonkeyPatch,
    module: types.ModuleType,
    slow_step: str,
    next_step: str,
) -> None:
    now = 0.0
    real = getattr(module, slow_step)

    def slow(*args: Any, **options: Any) -> Any:
        nonlocal now
        result = real(*args, **options)
        now += 100
        return result

    monkeypatch.setattr(backup, "_monotonic", lambda: now)
    monkeypatch.setattr(module, slow_step, slow)
    with pytest.raises(BackupTimeoutError, match=f"before {next_step};"):
        case.dump(vikunja_credentials=None, dump_timeout_s=90)
    assert _names(case.work) == set()


def test_the_set_has_the_time_of_the_platform_snapshot(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    times = [_NOW + timedelta(seconds=second) for second in range(3)]
    calls = iter(times)
    real = backup.dump_database
    blocked = [True]

    def dump(*args: Any, **options: Any) -> None:
        if blocked:
            blocked.clear()
            raise DumpBlockedError("another session waits")
        real(*args, **options)

    monkeypatch.setattr(backup, "dump_database", dump)
    # The first is of an attempt that was given up, the last is Vikunja's.
    assert case.dump(clock=lambda: next(calls)).taken_at == times[1]
    assert next(calls, None) is None


@pytest.mark.parametrize("server_lost", [False, True])
def test_a_failing_pg_dump_exits_75_only_when_the_server_is_gone(
    case: _Case,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    server_lost: bool,
) -> None:
    def fail(*_: object, **__: object) -> None:
        if server_lost:
            query = (
                "SELECT count(pg_terminate_backend(pid, 5000)) FROM pg_stat_activity "
                "WHERE datname = current_database() AND pid <> pg_backend_pid() "
                "AND backend_type = 'client backend'"
            )
            assert scalar(case.superuser, query) >= 1
        raise BackupVerificationError("pg_dump exited 1")

    monkeypatch.setattr(backup, "dump_database", fail)
    code = case.dump_command(monkeypatch)
    assert code == (75 if server_lost else 1)
    assert ("pg_dump exited 1" in capsys.readouterr().err) is not server_lost
    assert _names(case.work) == set()


def test_a_spent_budget_exits_1_and_leaves_nothing(
    case: _Case, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    code = case.dump_command(monkeypatch, "--dump-timeout", "0.001")
    assert code == 1
    assert "BackupTimeoutError" in capsys.readouterr().err
    assert _names(case.work) == set()


def test_a_relative_folder_that_looks_like_an_option_is_a_folder(
    case: _Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert case.dump_command(monkeypatch, "--work=-fx") == 0
    assert _names(tmp_path / "-fx") == {"platform.dump", "facts.json"}


def test_the_archive_is_checked_after_the_migration_lock_is_free(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup.verify_archive
    holders: list[object] = []

    def verify(*args: Any) -> None:
        engine = create_sync(case.environ)
        with engine.connect() as connection:
            holders.extend(locks.lock_holders(connection))
        engine.dispose()
        real(*args)

    monkeypatch.setattr(backup, "verify_archive", verify)
    case.dump(vikunja_credentials=None)
    assert holders == []


def test_an_archive_without_the_version_table_leaves_nothing(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: object) -> None:
        raise BackupVerificationError("no entry")

    monkeypatch.setattr(backup, "verify_archive", refuse)
    with pytest.raises(BackupVerificationError):
        case.dump()
    assert _names(case.work) == set()


@pytest.mark.usefixtures("stray_signals")
def test_a_signal_during_a_query_exits_143(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    went_on: list[str] = []

    def slow(connection: Any, name: str) -> digests.TableDigest:
        pid = connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()

        def stop_when_it_sleeps() -> None:
            query = f"SELECT wait_event FROM pg_stat_activity WHERE pid = {pid}"
            if wait_until(lambda: scalar(case.environ, query) == "PgSleep"):
                os.kill(os.getpid(), signal.SIGTERM)

        with background(stop_when_it_sleeps) as stopper:
            stopper.start()
            connection.exec_driver_sql("SELECT pg_sleep(30)")
        went_on.append(name)
        return digests.TableDigest(rows=0, digest="0")

    monkeypatch.setattr(digests, "_table_digest", slow)
    started = time.monotonic()
    with pytest.raises(SystemExit) as caught:
        case.dump_command(monkeypatch)
    assert time.monotonic() - started < 25  # it did not wait for the query
    assert caught.value.code == 143
    assert went_on == []
    assert _names(case.work) == set()


@pytest.mark.usefixtures("stray_signals")
def test_a_signal_during_the_removal_leaves_nothing(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.unlink
    seen: list[str] = []

    def unlink(name: Any, *, dir_fd: int | None = None) -> None:
        if not seen:
            os.kill(os.getpid(), signal.SIGTERM)
        seen.append(name)
        real(name, dir_fd=dir_fd)

    folder = backup_set.Folder(dumped.work)

    def action() -> None:
        folder.hold(backup_set._PLAIN_FILES)
        folder.discard()

    with folder:
        monkeypatch.setattr(backup_set.os, "unlink", unlink)
        with pytest.raises(SystemExit) as caught:
            termination.run_until_signal(action, cleanup=folder.discard)
    assert caught.value.code == 143
    assert set(seen) == {*_PLAIN, "set.json"}
    assert _names(dumped.work) == set()


@pytest.mark.parametrize("database", ["platform", "vikunja"])
def test_a_table_lock_that_stays_held_ends_the_dump(case: _Case, database: str) -> None:
    env = case.environ if database == "platform" else case.vikunja.owner
    table = "users" if database == "platform" else "migration"
    with connect(env, autocommit=False) as holder:
        run_sql(holder, f"LOCK TABLE public.{table} IN ACCESS EXCLUSIVE MODE")
        with pytest.raises(locks.LockConflict):
            case.dump(lock_timeout_s=0.5)
    assert _names(case.work) == set()


@pytest.mark.usefixtures("stray_signals")
def test_a_stopped_command_deletes_the_plain_files(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stopped(_tool: str, target: Path, *_: object, **__: object) -> None:
        target.write_bytes(b"PGDMP partial")
        os.kill(os.getpid(), signal.SIGTERM)

    monkeypatch.setattr(backup, "dump_database", stopped)
    with pytest.raises(SystemExit) as caught:
        case.dump_command(monkeypatch)
    assert caught.value.code == 143
    assert _names(case.work) == set()


# --- failures of the dump ------------------------------------------------------------


def test_a_failing_second_database_leaves_nothing(case: _Case) -> None:
    with connect(case.vikunja.owner) as connection:
        run_sql(connection, "DROP TABLE public.migration")
    case.work.mkdir(mode=0o700)
    (case.work / "keep.txt").touch()
    with pytest.raises(BackupPreflightError, match="the vikunja database"):
        case.dump()
    assert _names(case.work) == {"keep.txt"}
    with pytest.raises(BackupSetError, match="facts.json"):
        case.seal()
    assert _names(case.out) == set()


@pytest.mark.parametrize(
    ("database", "statement"),
    [
        ("platform", "DROP TABLE public.alembic_version"),
        ("platform", "DELETE FROM public.alembic_version"),
        ("vikunja", "DELETE FROM public.migration"),
    ],
)
def test_a_database_without_a_finished_schema_is_refused(
    case: _Case, database: str, statement: str
) -> None:
    env = case.environ if database == "platform" else case.vikunja.owner
    with connect(env) as connection:
        run_sql(connection, statement)
    message = f"the {database} database holds no finished schema"
    with pytest.raises(BackupPreflightError, match=message):
        case.dump()
    assert _names(case.work) == set()


def test_an_older_schema_that_this_image_knows_is_backed_up(
    case: _Case, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    versions = tmp_path / "versions"
    versions.mkdir()
    write_test_revision(versions, "0002_newer", packaged_head())
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(versions)])
    assert migrate.schema_head() == "0002_newer"
    facts = case.dump(vikunja_credentials=None)
    assert facts.databases["platform"].revision == packaged_head()


def test_a_schema_that_this_image_does_not_know_is_refused(case: _Case) -> None:
    with connect(case.environ) as connection:
        run_sql(connection, "UPDATE public.alembic_version SET version_num = 'newer'")
    message = "at newer, which this image does not know; .* release that migrated it"
    with pytest.raises(BackupPreflightError, match=message):
        case.dump()
    assert _names(case.work) == set()


@pytest.mark.parametrize("wrong", ["user", "database"])
def test_a_refused_vikunja_login_exits_75_and_leaves_nothing(
    case: _Case,
    monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
    wrong: str,
) -> None:
    for name, value in case.environ.items():
        monkeypatch.setenv(name, value)
    database = case.vikunja.database
    if wrong == "user":
        (case.credentials / "username").write_text("nobody_here", encoding="utf-8")
    else:
        database = "no_such_database"
    code = cli.main(
        [
            *("backup", "dump", "--work", str(case.work), "--installation", "home"),
            *("--vikunja-credentials", str(case.credentials)),
            *("--vikunja-database", database),
        ]
    )
    printed = capfd.readouterr()
    assert code == 75
    assert ("nobody_here" if wrong == "user" else database) in printed.err
    assert SENTINEL not in printed.out + printed.err
    assert _names(case.work) == set()


def test_a_vikunja_login_without_rights_exits_1_and_leaves_nothing(
    case: _Case, monkeypatch: pytest.MonkeyPatch, capfd: pytest.CaptureFixture[str]
) -> None:
    """The Secret of another role is mounted: it can log in and may not read."""
    login = case.vikunja.app["PGUSER"]
    (case.credentials / "username").write_text(login, encoding="utf-8")
    for name, value in case.environ.items():
        monkeypatch.setenv(name, value)
    code = cli.main(
        [
            *("backup", "dump", "--work", str(case.work), "--installation", "home"),
            *("--vikunja-credentials", str(case.credentials)),
            *("--vikunja-database", case.vikunja.database),
        ]
    )
    printed = capfd.readouterr()
    assert code == 1
    assert "permission denied" in printed.err
    assert SENTINEL not in printed.out + printed.err
    assert _names(case.work) == set()


@pytest.mark.parametrize("tool", ["pg_dump", "pg_restore"])
def test_a_missing_tool_is_noticed_before_any_connection(
    case: _Case, monkeypatch: pytest.MonkeyPatch, tool: str
) -> None:
    real = backup.resolve_tool

    def connect_anyway(_environ: Mapping[str, str]) -> None:
        raise AssertionError("connected without the tool")

    monkeypatch.setattr(backup_set, "_create_engine", connect_anyway)

    def resolve(name: str, path: str | None) -> str:
        return real(name, "/nowhere" if name == tool else path)

    monkeypatch.setattr(backup, "resolve_tool", resolve)
    with pytest.raises(BackupPreflightError, match=f"{tool} was not found on PATH"):
        case.dump()
    assert _names(case.work) == set()


def test_plain_files_of_a_killed_run_are_replaced(case: _Case) -> None:
    case.work.mkdir(mode=0o755)
    for name in _PLAIN | {"set.json"}:
        (case.work / name).write_text("left over", encoding="utf-8")
    case.dump(vikunja_credentials=None)
    assert _names(case.work) == {"platform.dump", "facts.json"}
    assert stat.S_IMODE(case.work.stat().st_mode) == 0o700


@pytest.mark.parametrize("command", ["dump", "seal"])
def test_a_left_over_file_that_cannot_be_deleted_ends_the_run(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    folder, left = dumped.work, "vikunja.dump"
    if command == "seal":
        folder, left = dumped.out, "vikunja.dump.age"
        folder.mkdir(mode=0o700)
        (folder / left).touch()
    real = os.unlink

    def unlink(name: str, *, dir_fd: int) -> None:
        if name == left:
            raise PermissionError(errno.EACCES, "Permission denied")
        real(name, dir_fd=dir_fd)

    def go_on(*_: object) -> None:
        raise AssertionError("went on beside a file of an earlier run")

    monkeypatch.setattr(os, "unlink", unlink)
    monkeypatch.setattr(backup_set._Dumper, "dump", go_on)
    monkeypatch.setattr(backup_crypto, "encrypt_file", go_on)
    with pytest.raises(BackupSetError, match=f"cannot remove a file from {folder}:"):
        if command == "dump":
            _dump_set(
                {"PLATFORM_RELEASE": "1.2.3"},
                dumped.work,
                installation="home",
                vikunja_credentials=None,
                lock_timeout_s=1,
            )
        else:
            dumped.seal()
    monkeypatch.undo()


def test_the_size_limit_counts_the_first_dump(case: _Case) -> None:
    platform = scalar(case.environ, backup._RELATION_BYTES)
    with connect(case.vikunja.owner) as connection:
        run_sql(connection, "CREATE TABLE public.bulk (body text STORAGE EXTERNAL)")
        connection.execute(
            "INSERT INTO public.bulk SELECT repeat('x', 1000000) "
            "FROM generate_series(1, %s)",
            (platform // 1_000_000 + 1,),
        )
    vikunja = scalar(case.vikunja.owner, backup._RELATION_BYTES)
    assert vikunja > platform

    def limited(limit: int) -> dict[str, str]:
        return {**case.environ, "DB_BACKUP_SCRATCH_LIMIT_BYTES": str(limit)}

    case.dump()
    first = (case.work / "platform.dump").stat().st_size
    with pytest.raises(BackupPreflightError, match="more space"):
        case.dump(environ=limited(vikunja + first // 2))
    assert _names(case.work) == set()
    case.dump(environ=limited(vikunja + 2 * first))


def test_the_free_space_already_excludes_the_first_dump(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup.dump_database
    free = 10**12

    def dump(*args: Any, **options: Any) -> None:
        nonlocal free
        real(*args, **options)
        # Exactly enough for the second database.
        free = scalar(case.vikunja.owner, backup._RELATION_BYTES)

    def usage(path: Path) -> types.SimpleNamespace:
        assert path == case.work
        return types.SimpleNamespace(free=free)

    monkeypatch.setattr(backup, "dump_database", dump)
    monkeypatch.setattr(backup.shutil, "disk_usage", usage)
    case.dump()
    assert _names(case.work) == _PLAIN


@pytest.mark.parametrize("name", ["", "Home", "a" * 41, "a/b", "..", "home\n"])
def test_an_unsafe_installation_name_is_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(BackupConfigError, match="installation name"):
        _dump_set(
            {"PLATFORM_RELEASE": "1.2.3"},
            _left_over(tmp_path / "work"),
            installation=name,
            vikunja_credentials=None,
            lock_timeout_s=1,
        )
    assert _names(tmp_path / "work") == set()


@pytest.mark.parametrize("release", [None, "", "1.2 3", "v1\n", ".1", "-1", "x" * 129])
def test_a_missing_or_malformed_release_is_refused(
    tmp_path: Path, release: str | None
) -> None:
    environ = {} if release is None else {"PLATFORM_RELEASE": release}
    with pytest.raises(BackupConfigError, match="PLATFORM_RELEASE"):
        _dump_set(
            environ,
            _left_over(tmp_path / "work"),
            installation="home",
            vikunja_credentials=None,
            lock_timeout_s=1,
        )
    assert _names(tmp_path / "work") == set()


def test_each_database_is_read_with_its_own_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The databases of the other tests share one owner, which would hide a mix-up."""
    # As the kubelet mounts a Secret: links to a folder that it swaps at once.
    (tmp_path / "..2026").mkdir()
    (tmp_path / "..2026" / "username").write_bytes(b"vikunja")
    (tmp_path / "..2026" / "password").write_text(f"{SENTINEL}\n", encoding="utf-8")
    (tmp_path / "..data").symlink_to("..2026")
    for name in ("username", "password"):
        (tmp_path / name).symlink_to(f"..data/{name}")
    platform = {
        "PGHOST": "db.internal",
        "PGSSLROOTCERT": "/etc/db-trust/ca.crt",
        "PGUSER": "platform",
        "PGPASSWORD": SENTINEL[::-1],
        "PGDATABASE": "platform",
        "PLATFORM_RELEASE": "1.2.3",
    }
    facts = backup_set.parse_facts(json.dumps(_facts()).encode())
    used: list[Mapping[str, str]] = []

    def dump(_self: object, source: Any) -> backup_set._Dumped:
        assert SENTINEL not in repr(source)
        assert SENTINEL[::-1] not in repr(source)
        used.append(source.environ)
        return backup_set._Dumped(
            facts.databases["platform"], backup_set._ServerFacts("1", 180007), _NOW
        )

    monkeypatch.setattr(backup_set._Dumper, "dump", dump)
    _dump_set(
        platform,
        tmp_path / "work",
        installation="home",
        vikunja_credentials=tmp_path,
        vikunja_database="tasks",
        lock_timeout_s=1,
    )
    own = {"PGUSER": "vikunja", "PGPASSWORD": SENTINEL, "PGDATABASE": "tasks"}
    assert used == [platform, {**platform, **own}]


def test_a_pg_dump_older_than_the_server_is_refused(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    def older(*_: Any) -> int:
        return 17

    monkeypatch.setattr(backup, "client_major", older)
    with pytest.raises(BackupPreflightError, match="older than server 18"):
        case.dump()
    assert _names(case.work) == set()


def test_the_longest_names_that_are_allowed_reach_the_set(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    installation, release = "home-1" + "9" * 34, "_v1.2.3-RC.1" + "x" * 116
    assert (len(installation), len(release)) == (40, 128)
    facts = backup_set.parse_facts((dumped.work / "facts.json").read_bytes())

    def dump(_self: object, source: Any) -> backup_set._Dumped:
        (dumped.work / f"{source.name}.dump").write_bytes(b"PGDMP")
        return backup_set._Dumped(
            facts.databases["platform"], backup_set._ServerFacts("1", 180007), _NOW
        )

    monkeypatch.setattr(backup_set._Dumper, "dump", dump)
    taken = _dump_set(
        {"PLATFORM_RELEASE": release},
        dumped.work,
        installation=installation,
        vikunja_credentials=None,
        lock_timeout_s=1,
    )
    assert taken.platform_release == release
    assert dumped.seal().prefix.startswith(f"{installation}/1/")


@pytest.mark.parametrize("linked", [False, True])
def test_a_description_never_replaces_or_follows_what_is_there(
    tmp_path: Path, linked: bool
) -> None:
    facts = backup_set.parse_facts(json.dumps(_facts()).encode())
    target, path = tmp_path / "other", tmp_path / "facts.json"
    target.write_text("kept", encoding="utf-8")
    path.symlink_to(target) if linked else target.rename(path)
    with pytest.raises(FileExistsError):
        backup_set._write_private(path, facts)
    assert path.read_text(encoding="utf-8") == "kept"


def test_facts_that_cannot_be_written_leave_nothing(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    facts = backup_set.parse_facts((dumped.work / "facts.json").read_bytes())
    real = backup_set._write_private

    def dump(_self: object, source: Any) -> backup_set._Dumped:
        (dumped.work / f"{source.name}.dump").write_bytes(b"PGDMP")
        return backup_set._Dumped(
            facts.databases["platform"], backup_set._ServerFacts("1", 180007), _NOW
        )

    def write(path: Path, model: Any, **options: Any) -> None:
        real(path, model, **options)
        raise OSError("disk full")

    monkeypatch.setattr(backup_set._Dumper, "dump", dump)
    monkeypatch.setattr(backup_set, "_write_private", write)
    with pytest.raises(OSError, match="disk full"):
        _dump_set(
            {"PLATFORM_RELEASE": "1.2.3"},
            dumped.work,
            installation="home",
            vikunja_credentials=None,
            lock_timeout_s=1,
        )
    assert _names(dumped.work) == set()


@pytest.mark.parametrize(
    ("content", "value"),
    [
        (b"pw", "pw"),
        (b"pw\n", "pw"),
        (b" pw \n", " pw "),
        (b"x" * 1024, "x" * 1024),
    ],
)
def test_a_credential_loses_one_line_end_and_nothing_else(
    tmp_path: Path, content: bytes, value: str
) -> None:
    (tmp_path / "password").write_bytes(content)
    assert backup_set._credential(tmp_path, "password") == value


@pytest.mark.parametrize("file", ["username", "password"])
@pytest.mark.parametrize(
    "content",
    [None, b"", b"two\nlines", b"pw\n\n", b"pw\r\n", b"\xff", b"x" * 1025],
)
def test_an_unusable_credential_file_is_named_and_not_shown(
    tmp_path: Path, file: str, content: bytes | None
) -> None:
    for name in ("username", "password"):
        (tmp_path / name).write_bytes(b"usable")
    (tmp_path / file).unlink()
    if content is not None:
        (tmp_path / file).write_bytes(content)
    with pytest.raises(BackupConfigError, match=file) as caught:
        _dump_set(
            {"PLATFORM_RELEASE": "1.2.3"},
            _left_over(tmp_path / "work"),
            installation="home",
            vikunja_credentials=tmp_path,
            lock_timeout_s=1,
        )
    assert "lines" not in str(caught.value)
    assert "xxx" not in str(caught.value)
    assert _names(tmp_path / "work") == set()


@pytest.mark.parametrize("kind", ["fifo", "dir"])
def test_a_non_regular_credential_file_is_refused_without_blocking(
    tmp_path: Path, kind: str
) -> None:
    (tmp_path / "username").write_bytes(b"usable")
    target = tmp_path / "password"
    if kind == "fifo":
        os.mkfifo(target)
    else:
        target.mkdir()
    with pytest.raises(BackupConfigError, match=r"password: not a regular file"):
        backup_set._credential(tmp_path, "password")


def test_a_work_folder_that_is_a_link_or_a_file_is_refused(tmp_path: Path) -> None:
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    (tmp_path / "file").write_text("x", encoding="utf-8")
    for name in ("link", "file"):
        with pytest.raises(BackupSetError, match="not a directory"):
            _dump_set(
                {"PLATFORM_RELEASE": "1.2.3"},
                tmp_path / name,
                installation="home",
                vikunja_credentials=None,
                lock_timeout_s=1,
            )


def _run_with_a_signal_at(position: int, command: list[str]) -> tuple[int, bool]:
    """Run ``command`` and send SIGTERM at the given line or call of its own code.

    Returns the exit code and whether the command got that far.
    """
    ours = {backup_set.__file__, termination.__file__}
    stray = signal.getsignal(signal.SIGTERM)
    seen = 0

    def trace(frame: Any, _event: str, _argument: object) -> Any:
        nonlocal seen
        if frame.f_code.co_filename not in ours:
            return None
        # Before the first handler is set the work has not begun, and after it is
        # reset the work is finished.
        if signal.getsignal(signal.SIGTERM) is not stray:
            seen += 1
            if seen == position:
                signal.raise_signal(signal.SIGTERM)
        return trace

    def run() -> Generator[int]:
        yield cli.main(command)

    before = sys.gettrace()
    sys.settrace(trace)
    try:
        # An error out of a trace function can leave an older one marked as being
        # handled. A generator has a state of its own for that, which ends with it.
        code = next(run())
    except SystemExit as exc:
        assert isinstance(exc.code, int)
        code = exc.code
    finally:
        sys.settrace(before)
    assert sys.exception() is None
    return code, seen >= position


@pytest.mark.usefixtures("stray_signals")
@pytest.mark.parametrize("fails", [False, True])
@pytest.mark.parametrize("command", ["dump", "seal"])
def test_a_signal_at_any_moment_leaves_nothing_or_a_finished_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, command: str, fails: bool
) -> None:
    """No plain file outlives a command that is stopped after it took its folder.

    A stopped ``seal`` also leaves an earlier set whole or not at all.
    """
    work, out = tmp_path / "work", tmp_path / "out"
    facts = json.dumps(_facts())
    described = backup_set.parse_facts(facts.encode())

    def dump(_self: object, source: Any) -> backup_set._Dumped:
        (work / f"{source.name}.dump").write_bytes(b"PGDMP")
        if fails:
            raise BackupVerificationError("no")
        return backup_set._Dumped(
            described.databases["platform"], backup_set._ServerFacts("1", 180007), _NOW
        )

    def encrypt(
        _source: Path, target: Path, _recipients: object, **_options: Any
    ) -> backup_crypto.EncryptedFile:
        target.write_bytes(b"cipher")
        if fails:
            raise BackupVerificationError("no")
        return backup_crypto.EncryptedFile(
            plain_sha256="0" * 64,
            plain_bytes=5,
            cipher=backup_crypto.digest_file(target),
            cipher_bytes=6,
        )

    monkeypatch.setattr(backup_set._Dumper, "dump", dump)
    monkeypatch.setattr(backup_crypto, "encrypt_file", encrypt)
    monkeypatch.setenv("PLATFORM_RELEASE", "1.2.3")
    recipients = ",".join(str(new_identity().to_public()) for _ in range(2))
    monkeypatch.setenv("DB_BACKUP_AGE_RECIPIENTS", recipients)
    arguments = ["backup", command, "--work", str(work)]
    if command == "dump":
        arguments += ["--installation", "home", "--no-vikunja"]
        finished = (work, {"platform.dump", "facts.json"})
    else:
        arguments += ["--out", str(out)]
        finished = (out, _SEALED)

    earlier = dict.fromkeys(_SEALED, b"earlier")
    codes: list[int] = []
    # The folders that a run at an earlier position had already begun to change.
    begun: set[Path] = set()
    reached = True
    while reached:
        given: dict[Path, dict[str, bytes]] = {work: {}, out: {}}
        if command == "seal":
            given[work] = {
                "platform.dump": b"PGDMP",
                "vikunja.dump": b"PGDMP",
                "facts.json": facts.encode(),
            }
            given[out] = earlier
        for folder, files in given.items():
            folder.mkdir(mode=0o700, exist_ok=True)
            for name in _names(folder):
                (folder / name).unlink()
            for name, content in files.items():
                (folder / name).write_bytes(content)
        code, reached = _run_with_a_signal_at(len(codes) + 1, arguments)
        codes.append(code)
        left = {folder: _contents(folder) for folder in (work, out)}
        if code == 0:
            begun.add(finished[0])
            assert left.pop(finished[0]).keys() == finished[1]
        for folder, files in left.items():
            where = f"{folder.name} at position {len(codes)}"
            if files != given[folder]:
                begun.add(folder)
            if folder in begun:
                assert files == {}, where
        assert not _is_held(work)
        assert not _is_held(out)
    assert len(codes) > 50
    assert set(codes) == {143, 1 if fails else 0}
    if command == "seal":
        assert begun == {work, out}


@pytest.mark.usefixtures("stray_signals")
@pytest.mark.parametrize(
    ("command", "option", "why"),
    [
        ("dump", "--work", "another user"),
        ("dump", "--work", "a link"),
        ("dump", "--work", "its mode cannot be changed"),
        ("seal", "--work", "another user"),
        ("seal", "--work", "a link"),
        ("seal", "--out", "another user"),
        ("seal", "--out", "a link"),
        ("seal", "--out", "it holds the work folder"),
    ],
)
def test_a_refused_folder_is_left_alone_whenever_a_signal_arrives(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: str,
    option: str,
    why: str,
) -> None:
    real = tmp_path / "real"
    folders = {"--work": tmp_path / "work", "--out": tmp_path / "out", option: real}
    if why == "a link":
        folders[option] = tmp_path / "link"
        folders[option].symlink_to(real)
    elif why == "another user":
        open_own = backup_set._open_own_directory

        def refuse(path: Path) -> int:
            if path == real:
                raise BackupSetError("belongs to another user")
            return open_own(path)

        monkeypatch.setattr(backup_set, "_open_own_directory", refuse)
    elif why == "its mode cannot be changed":
        monkeypatch.setattr(backup_set.os, "fchmod", _ignore_mode)
    else:
        folders["--work"] = real / "work"
    real.mkdir()
    os.chmod(real, 0o755)
    folders["--work"].mkdir(exist_ok=True)
    monkeypatch.setenv("PLATFORM_RELEASE", "1.2.3")
    arguments = ["backup", command, "--work", str(folders["--work"])]
    if command == "dump":
        arguments += ["--installation", "home", "--no-vikunja"]
    else:
        arguments += ["--out", str(folders["--out"])]
    for name in _PLAIN if option == "--work" else _SEALED:
        (real / name).write_text("kept", encoding="utf-8")
    kept = _names(real)

    codes: list[int] = []
    begun = False
    reached = True
    while reached:
        if option == "--out":
            for name in _PLAIN:
                (folders["--work"] / name).write_text("plain", encoding="utf-8")
        code, reached = _run_with_a_signal_at(len(codes) + 1, arguments)
        codes.append(code)
        assert _names(real) == kept, f"at position {len(codes)}"
        if option == "--out":
            # What seal was given goes, whatever is wrong with the output folder.
            left = _names(folders["--work"])
            begun = begun or left != _PLAIN
            assert not begun or left == set(), f"at position {len(codes)}"
    assert begun is (option == "--out")
    assert set(codes) == {143, 1}


def test_a_folder_that_cannot_be_created_is_refused(tmp_path: Path) -> None:
    with pytest.raises(BackupSetError, match="cannot use .*: No such file"):
        os.close(backup_set._open_private_directory(tmp_path / "missing" / "work"))


def test_a_folder_of_another_user_is_refused_with_the_cure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    other = os.geteuid() + 1
    monkeypatch.setattr(backup_set.os, "geteuid", lambda: other)
    with pytest.raises(BackupSetError, match="such as one below it"):
        os.close(backup_set._open_private_directory(tmp_path))


@pytest.mark.parametrize("chmod", [_ignore_mode, _refuse_mode])
@pytest.mark.parametrize("mode", [0o710, 0o701, 0o2700])
def test_a_mount_that_keeps_no_modes_must_not_hold_plain_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: int,
    chmod: Callable[[int, int], None],
) -> None:
    folder = tmp_path / "work"
    folder.mkdir()
    folder.chmod(mode)
    monkeypatch.setattr(backup_set.os, "fchmod", chmod)
    os.close(backup_set._open_private_directory(folder))
    refused = (
        pytest.raises(BackupSetError, match="cannot be made private")
        if mode & 0o077
        else contextlib.nullcontext()
    )
    with refused:
        os.close(backup_set._open_private_directory(folder, for_plain_data=True))


# --- one run at a time ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    ["dump", "seal", "seal, output folder", "seal, output folder, bad setting"],
)
def test_a_folder_that_another_run_uses_is_left_alone(
    dumped: _Case,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    command: str,
) -> None:
    dumped.seal(keep_plain=True)
    before = (_contents(dumped.work), _contents(dumped.out))
    monkeypatch.setenv("PLATFORM_RELEASE", "1.2.3")
    for name, value in dumped.sealing().items():
        monkeypatch.setenv(name, value)
    arguments = ["backup", command.split(",")[0], "--work", str(dumped.work)]
    if command == "dump":
        arguments += ["--installation", "home", "--no-vikunja"]
    else:
        arguments += ["--out", str(dumped.out)]
    if "bad setting" in command:
        monkeypatch.setenv("DB_BACKUP_AGE_RECIPIENTS", "")
    used = dumped.out if "output" in command else dumped.work
    with backup_set.Folder(used) as other:
        other.hold()
        assert cli.main(arguments) == 75
    assert (
        f"another run of 'director-db backup' is using {used}"
        in capsys.readouterr().err
    )
    assert (_contents(dumped.work), _contents(dumped.out)) == before


@pytest.mark.usefixtures("stray_signals")
@pytest.mark.parametrize("stopped", [False, True])
@pytest.mark.parametrize("command", ["dump", "seal"])
def test_a_run_holds_its_folders_until_it_has_cleaned_up(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, command: str, stopped: bool
) -> None:
    folders = [dumped.work] if command == "dump" else [dumped.work, dumped.out]
    held: list[bool] = []
    real = backup_set.Folder.discard

    def check() -> None:
        held.extend(map(_is_held, folders))

    def fail(*_: object, **__: object) -> None:
        check()
        if stopped:
            signal.raise_signal(signal.SIGTERM)
        raise BackupVerificationError("no")

    def discard(folder: backup_set.Folder) -> None:
        check()
        real(folder)

    monkeypatch.setattr(backup_set._Dumper, "dump", fail)
    monkeypatch.setattr(backup_set, "_seal", fail)
    monkeypatch.setattr(backup_set.Folder, "discard", discard)
    monkeypatch.setenv("PLATFORM_RELEASE", "1.2.3")
    for name, value in dumped.sealing().items():
        monkeypatch.setenv(name, value)
    arguments = ["backup", command, "--work", str(dumped.work)]
    if command == "dump":
        arguments += ["--installation", "home", "--no-vikunja"]
    else:
        arguments += ["--out", str(dumped.out)]
    if stopped:
        with pytest.raises(SystemExit):
            cli.main(arguments)
    else:
        assert cli.main(arguments) == 1
    # During the work, and at each removal.
    assert len(held) >= 2 * len(folders)
    assert all(held)
    assert not any(map(_is_held, folders))


@pytest.mark.usefixtures("stray_signals")
@pytest.mark.parametrize("busy", [False, True])
def test_a_signal_while_a_folder_is_locked_deletes_only_what_the_run_holds(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, busy: bool
) -> None:
    real = backup_set.fcntl.flock

    def flock(descriptor: int, operation: int) -> None:
        signal.raise_signal(signal.SIGTERM)
        real(descriptor, operation)

    with backup_set.Folder(dumped.work) as other:
        if busy:
            other.hold()
        monkeypatch.setattr(backup_set.fcntl, "flock", flock)
        with pytest.raises(SystemExit) as caught:
            cli.main(
                ["backup", "seal", "--work", str(dumped.work), "--out", str(dumped.out)]
            )
    assert caught.value.code == 143
    assert _names(dumped.work) == (_PLAIN if busy else set())


def test_an_output_folder_that_cannot_be_locked_keeps_the_finished_set(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    dumped.seal(keep_plain=True)
    before = _contents(dumped.out)
    real = backup_set.fcntl.flock
    calls: list[int] = []

    def flock(descriptor: int, operation: int) -> None:
        calls.append(descriptor)
        if len(calls) == 2:
            raise OSError(errno.EBADF, "Bad file descriptor")
        real(descriptor, operation)

    monkeypatch.setattr(backup_set.fcntl, "flock", flock)
    with pytest.raises(BackupSetError, match="cannot use .*/out: Bad file descriptor"):
        dumped.seal()
    assert _contents(dumped.out) == before
    assert _names(dumped.work) == set()


def _replace(folder: Path) -> Path:
    """Move ``folder`` away and let another run fill a new one. Returns the old one."""
    moved = folder.with_name(f"{folder.name}-moved")
    folder.rename(moved)
    folder.mkdir(mode=0o700)
    for name in _PLAIN | _SEALED:
        (folder / name).write_bytes(b"of another run")
    return moved


@pytest.mark.parametrize("step", ["check_server", "dump_database", "verify_archive"])
def test_a_dump_whose_folder_was_replaced_touches_only_its_own_files(
    case: _Case, monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    real = getattr(backup, step)
    moved: list[Path] = []

    def replaced(*args: Any, **options: Any) -> None:
        real(*args, **options)
        moved.append(_replace(case.work))

    monkeypatch.setattr(backup, step, replaced)
    with pytest.raises(BackupSetError, match="was moved, deleted or replaced"):
        case.dump(vikunja_credentials=None)
    assert len(moved) == 1
    assert _names(moved[0]) == set()
    assert _names(case.work) == _PLAIN | _SEALED
    assert set(_contents(case.work).values()) == {b"of another run"}


def test_a_blocked_dump_whose_folder_was_replaced_touches_only_its_own_files(
    case: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup._run_process
    moved: list[Path] = []

    def run(argv: list[str], **options: Any) -> "subprocess.CompletedProcess[str]":
        if not any(argument.startswith("--snapshot=") for argument in argv):
            return real(argv, **options)
        moved.append(_replace(case.work))
        return subprocess.CompletedProcess(argv, 1, "", "timeout\nLOCK TABLE")

    monkeypatch.setattr(backup, "_run_process", run)
    with pytest.raises(BackupSetError, match="was moved, deleted or replaced"):
        case.dump(vikunja_credentials=None)
    assert len(moved) == 1
    assert _names(case.work) == _PLAIN | _SEALED
    assert set(_contents(case.work).values()) == {b"of another run"}


def test_a_failed_encryption_in_a_replaced_folder_touches_only_its_own_files(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    moved: list[Path] = []

    def read(_self: object, _size: int = -1, /) -> bytes:
        moved.append(_replace(dumped.out))
        raise OSError("disk full")

    monkeypatch.setattr(backup_crypto._HashingReader, "read", read)
    # The library makes an error of its own out of it.
    with pytest.raises(Exception, match="disk full"):
        dumped.seal()
    assert len(moved) == 1
    assert _names(moved[0]) == set()
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == _PLAIN | _SEALED
    assert set(_contents(dumped.out).values()) == {b"of another run"}


@pytest.mark.parametrize(
    ("option", "files"),
    [("work", 1), ("work", 2), ("work", 3), ("out", 1), ("out", 2), ("out", 3)],
)
def test_a_seal_whose_folder_was_replaced_touches_only_its_own_files(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, option: str, files: int
) -> None:
    """``files`` is how many were encrypted before."""
    real = backup_crypto.encrypt_file
    folder = dumped.work if option == "work" else dumped.out
    calls: list[str] = []
    moved: list[Path] = []

    def encrypt(
        source: Path, *arguments: Any, **options: Any
    ) -> backup_crypto.EncryptedFile:
        result = real(source, *arguments, **options)
        calls.append(source.name)
        if len(calls) == files:
            # Only the check of the next step may notice.
            size = source.stat().st_size
            cipher = (dumped.out / f"{source.name}.age").read_bytes()
            moved.append(_replace(folder))
            if option == "work":
                (folder / source.name).write_bytes(b"x" * size)
            else:
                (folder / f"{source.name}.age").write_bytes(cipher)
        return result

    monkeypatch.setattr(backup_crypto, "encrypt_file", encrypt)
    with pytest.raises(BackupSetError, match="was moved, deleted or replaced"):
        dumped.seal()
    assert len(calls) == files
    assert _names(moved[0]) == set()
    written = {"set.json"} if (option, files) == ("work", 3) else set()
    assert _names(folder) == _PLAIN | _SEALED | written
    other = dumped.out if option == "work" else dumped.work
    assert _names(other) == set()


def test_a_seal_whose_work_folder_is_gone_reports_no_success(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup_crypto.encrypt_file
    moved = dumped.work.with_name("moved")

    def encrypt(
        source: Path, *arguments: Any, **options: Any
    ) -> backup_crypto.EncryptedFile:
        result = real(source, *arguments, **options)
        if source.name == "set.json":
            dumped.work.rename(moved)
        return result

    monkeypatch.setattr(backup_crypto, "encrypt_file", encrypt)
    with pytest.raises(BackupSetError, match="was moved, deleted or replaced"):
        dumped.seal()
    assert _names(moved) == set()
    assert _names(dumped.out) == set()


def test_a_folder_that_is_replaced_while_it_is_locked_is_refused(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = backup_set.fcntl.flock

    def flock(descriptor: int, operation: int) -> None:
        _replace(dumped.work)
        real(descriptor, operation)

    monkeypatch.setattr(backup_set.fcntl, "flock", flock)
    with pytest.raises(BackupSetError, match="was moved, deleted or replaced"):
        dumped.seal()
    assert _names(dumped.work) == _PLAIN | _SEALED


@pytest.mark.parametrize("command", ["dump", "seal"])
def test_a_folder_that_cannot_be_locked_is_refused(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    def flock(_descriptor: int, _operation: int) -> None:
        raise OSError(errno.EBADF, "Bad file descriptor")

    monkeypatch.setattr(backup_set.fcntl, "flock", flock)
    with pytest.raises(BackupSetError, match="cannot use .*: Bad file descriptor"):
        dumped.dump() if command == "dump" else dumped.seal()
    assert _names(dumped.work) == _PLAIN


# --- sealing -------------------------------------------------------------------------


def test_a_second_seal_without_new_dumps_keeps_the_finished_set(dumped: _Case) -> None:
    dumped.seal()
    before = _contents(dumped.out)
    with pytest.raises(BackupSetError, match="cannot read facts.json"):
        dumped.seal()
    assert _contents(dumped.out) == before


@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("DB_BACKUP_AGE_RECIPIENTS", "", "DB_BACKUP_AGE_RECIPIENTS"),
        ("DB_BACKUP_SCRATCH_LIMIT_BYTES", "many", "positive integer"),
        (
            "DB_BACKUP_SCRATCH_LIMIT_BYTES",
            "1",
            "more space, and raise DB_BACKUP_SCRATCH_LIMIT_BYTES",
        ),
    ],
)
def test_a_refused_setting_keeps_the_finished_set(
    dumped: _Case, name: str, value: str, error: str
) -> None:
    dumped.seal(keep_plain=True)
    before = _contents(dumped.out)
    with pytest.raises(BackupError, match=error):
        _seal_set({**dumped.sealing(), name: value}, dumped.work, dumped.out)
    assert _contents(dumped.out) == before
    assert _names(dumped.work) == set()


@pytest.mark.parametrize(
    ("incomplete", "error"),
    [
        ("vikunja.dump", "vikunja.dump is missing"),
        ("facts.json", "facts.json is not valid"),
    ],
)
def test_incomplete_dumps_keep_the_finished_set(
    dumped: _Case, incomplete: str, error: str
) -> None:
    dumped.seal(keep_plain=True)
    before = _contents(dumped.out)
    if incomplete == "facts.json":
        (dumped.work / incomplete).write_bytes(b"{")
    else:
        (dumped.work / incomplete).unlink()
    with pytest.raises(BackupSetError, match=error):
        dumped.seal()
    assert _contents(dumped.out) == before
    assert _names(dumped.work) == set()


@pytest.mark.parametrize(("missing", "configured"), [(0, False), (1, False), (1, True)])
def test_a_new_set_may_need_the_space_of_the_earlier_one(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, missing: int, configured: bool
) -> None:
    environ = dumped.sealing()
    recipients = backup_crypto.parse_recipients(environ["DB_BACKUP_AGE_RECIPIENTS"])
    needed = _needed(dumped, recipients)
    dumped.out.mkdir()
    for name in _SEALED:
        (dumped.out / name).write_bytes(b"earlier")
    free = needed - len(_SEALED) * len(b"earlier") - missing

    def usage(_path: Path) -> types.SimpleNamespace:
        return types.SimpleNamespace(free=free)

    monkeypatch.setattr(backup.shutil, "disk_usage", usage)
    if configured:
        # This limit is for the new set alone.
        environ["DB_BACKUP_SCRATCH_LIMIT_BYTES"] = str(needed - missing)
    if missing:
        with pytest.raises(BackupPreflightError, match="more space"):
            _seal_set(environ, dumped.work, dumped.out)
        assert set(_contents(dumped.out).values()) == {b"earlier"}
    else:
        _seal_set(environ, dumped.work, dumped.out)
        assert b"earlier" not in _contents(dumped.out).values()


def test_only_the_encrypted_files_and_last_the_manifest_enter_the_output_folder(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[str] = []

    def watch(module: Any, name: str) -> None:
        real = getattr(module, name)

        def watched(*arguments: Any, **options: Any) -> Any:
            result = real(*arguments, **options)
            created.extend(_names(dumped.out) - set(created))
            return result

        monkeypatch.setattr(module, name, watched)

    watch(backup_crypto, "encrypt_file")
    watch(backup_set, "_write_private")
    dumped.seal()
    assert created == [
        "platform.dump.age",
        "vikunja.dump.age",
        "set.json.age",
        "upload.json",
    ]


def test_the_readable_file_of_an_earlier_set_goes_first(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    dumped.seal(keep_plain=True)
    real = os.unlink
    removed: list[str] = []

    def unlink(name: Any, *, dir_fd: int | None = None) -> None:
        removed.append(name)
        real(name, dir_fd=dir_fd)

    monkeypatch.setattr(backup_set.os, "unlink", unlink)
    dumped.seal()
    assert removed[0] == "upload.json"
    assert set(removed[:4]) == _SEALED


@pytest.mark.parametrize("stderr", ["a broken pipe", "closed"])
@pytest.mark.parametrize("code", [0, 1, 2])
def test_a_log_that_cannot_be_written_does_not_change_the_exit_code(
    dumped: _Case, code: int, stderr: str
) -> None:
    if code == 1:
        (dumped.work / "facts.json").unlink()
    reader, writer = os.pipe()
    os.close(reader)
    folders = ["--work", str(dumped.work), "--out", str(dumped.out)]
    if code == 2:
        folders = folders[:2]
    seal = [sys.executable, "-m", "agent_director_db.cli", "backup", "seal"]
    if stderr == "closed":
        seal = ["/bin/sh", "-c", 'exec "$@" 2>&-', "sh", *seal]
    try:
        ended = subprocess.run(
            [*seal, *folders],
            env=dumped.sealing(),
            stderr=writer,
            timeout=60,
            check=False,
        )
    finally:
        os.close(writer)
    assert ended.returncode == code
    assert _names(dumped.out) == (_SEALED if code == 0 else set())


def test_an_open_output_folder_becomes_private(dumped: _Case) -> None:
    dumped.out.mkdir()
    dumped.out.chmod(0o755)
    dumped.seal()
    assert stat.S_IMODE(dumped.out.stat().st_mode) == 0o700


@pytest.mark.parametrize("chmod", [_ignore_mode, _refuse_mode])
def test_the_output_folder_may_be_on_a_mount_that_keeps_no_modes(
    dumped: _Case,
    monkeypatch: pytest.MonkeyPatch,
    chmod: Callable[[Path, int], None],
) -> None:
    dumped.out.mkdir()
    dumped.out.chmod(0o755)
    monkeypatch.setattr(backup_set.os, "fchmod", chmod)
    dumped.seal()
    assert _names(dumped.out) == _SEALED


def test_keep_plain_leaves_the_dumps_and_the_facts_only(dumped: _Case) -> None:
    dumped.seal(keep_plain=True)
    assert _names(dumped.work) == _PLAIN
    assert _names(dumped.out) == _SEALED


def test_a_killed_seal_that_kept_the_dumps_can_be_repeated(dumped: _Case) -> None:
    (dumped.work / "set.json").write_text("left over", encoding="utf-8")
    dumped.out.mkdir()
    (dumped.out / "platform.dump.age").write_text("left over", encoding="utf-8")
    dumped.seal(keep_plain=True)
    assert _names(dumped.work) == _PLAIN
    assert _names(dumped.out) == _SEALED


def test_a_repeated_seal_replaces_the_files_and_makes_a_new_prefix(
    dumped: _Case,
) -> None:
    first = dumped.seal(keep_plain=True)
    second = dumped.seal()
    assert first.prefix != second.prefix
    assert _names(dumped.out) == _SEALED
    assert _names(dumped.work) == set()


@pytest.mark.parametrize("keep_plain", [False, True])
@pytest.mark.parametrize("failing", [1, 2, 3])
def test_a_failure_in_any_encryption_leaves_nothing(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, failing: int, keep_plain: bool
) -> None:
    real = backup_crypto.encrypt_file
    calls: list[Path] = []

    def encrypt(
        plain: Path, cipher: Path, recipients: tuple[str, ...], **options: Any
    ) -> backup_crypto.EncryptedFile:
        calls.append(plain)
        if len(calls) == failing:
            raise OSError("disk full")
        return real(plain, cipher, recipients, **options)

    monkeypatch.setattr(backup_crypto, "encrypt_file", encrypt)
    dumped.out.mkdir(mode=0o700)
    for folder in (dumped.work, dumped.out):
        (folder / "keep.txt").touch()
    with pytest.raises(OSError, match="disk full"):
        dumped.seal(keep_plain=keep_plain)
    assert _names(dumped.work) == {"keep.txt"}
    assert _names(dumped.out) == {"keep.txt"}


def test_a_failing_cleanup_does_not_hide_the_first_error(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    (dumped.work / "platform.dump").unlink()
    real = os.unlink

    def unlink(name: Any, *, dir_fd: int | None = None) -> None:
        if name == "vikunja.dump":
            raise PermissionError(1, "Operation not permitted")
        real(name, dir_fd=dir_fd)

    monkeypatch.setattr(backup_set.os, "unlink", unlink)
    with pytest.raises(BackupSetError, match="platform.dump is missing"):
        dumped.seal()
    assert "cleaning up after an error failed" in caplog.text
    assert _names(dumped.work) == {"vikunja.dump"}


def test_plain_files_that_cannot_be_deleted_are_an_error(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.unlink

    def unlink(name: Any, *, dir_fd: int | None = None) -> None:
        if name == "facts.json":
            raise PermissionError(1, "Operation not permitted")
        real(name, dir_fd=dir_fd)

    monkeypatch.setattr(backup_set.os, "unlink", unlink)
    with pytest.raises(BackupSetError, match="cannot remove"):
        dumped.seal()
    assert _names(dumped.out) == set()


@pytest.mark.parametrize("failing", ["set.json", "upload.json"])
def test_a_failure_while_describing_the_set_leaves_nothing(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    real = backup_set._write_private

    def write(path: Path, model: Any, **options: Any) -> None:
        real(path, model, **options)
        if path.name == failing:
            raise OSError("disk full")

    monkeypatch.setattr(backup_set, "_write_private", write)
    with pytest.raises(OSError, match="disk full"):
        dumped.seal(keep_plain=True)
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()


def test_a_single_recipient_is_refused_and_the_plain_files_are_deleted(
    dumped: _Case,
) -> None:
    only = str(dumped.identities[0].to_public())
    for value in (only, f"{only},{only}"):
        with pytest.raises(BackupConfigError, match="at least 2 different"):
            _seal_set({"DB_BACKUP_AGE_RECIPIENTS": value}, dumped.work, dumped.out)
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()


def test_a_description_that_is_too_large_is_refused(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup_set, "_MAX_FACTS_BYTES", 10)
    with pytest.raises(BackupSetError, match="facts.json is larger than 10 bytes"):
        dumped.seal()
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()


def test_a_file_in_place_of_the_work_folder_is_refused_and_kept(
    dumped: _Case, tmp_path: Path
) -> None:
    file = tmp_path / "file"
    file.write_text("x", encoding="utf-8")
    with pytest.raises(BackupSetError, match="is not a directory"):
        _seal_set(dumped.sealing(), file, dumped.out)
    assert file.read_text(encoding="utf-8") == "x"
    assert _names(dumped.out) == set()


@pytest.mark.parametrize("configured", [False, True])
@pytest.mark.parametrize("missing", [0, 1])
def test_the_encrypted_files_must_fit(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, configured: bool, missing: int
) -> None:
    environ = dumped.sealing()
    recipients = backup_crypto.parse_recipients(environ["DB_BACKUP_AGE_RECIPIENTS"])
    needed = _needed(dumped, recipients)

    def usage(path: Path) -> types.SimpleNamespace:
        assert path == dumped.out
        return types.SimpleNamespace(free=needed - missing)

    if configured:
        environ["DB_BACKUP_SCRATCH_LIMIT_BYTES"] = str(needed - missing)
    else:
        monkeypatch.setattr(backup.shutil, "disk_usage", usage)
    if missing:
        with pytest.raises(BackupPreflightError, match="more space"):
            _seal_set(environ, dumped.work, dumped.out)
        assert _names(dumped.out) == set()
    else:
        _seal_set(environ, dumped.work, dumped.out)
        assert _names(dumped.out) == _SEALED
    assert _names(dumped.work) == set()


@pytest.mark.parametrize("keep_plain", [False, True])
def test_a_plain_dump_goes_as_soon_as_it_is_encrypted(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, keep_plain: bool
) -> None:
    real = backup_crypto.encrypt_file
    before: dict[str, set[str]] = {}

    def encrypt(
        source: Path, *arguments: Any, **options: Any
    ) -> backup_crypto.EncryptedFile:
        before[source.name] = _names(dumped.work)
        return real(source, *arguments, **options)

    monkeypatch.setattr(backup_crypto, "encrypt_file", encrypt)
    dumped.seal(keep_plain=keep_plain)
    assert ("platform.dump" in before["vikunja.dump"]) is keep_plain
    assert ("vikunja.dump" in before["set.json"]) is keep_plain


def test_what_a_file_replaces_goes_only_when_the_file_is_on_the_disk(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch
) -> None:
    done: list[str] = []
    real_sync, real_unlink = os.fsync, os.unlink

    def sync(descriptor: int) -> None:
        inode = os.fstat(descriptor).st_ino
        paths = [dumped.out, *dumped.out.iterdir()]
        done.extend(path.name for path in paths if path.stat().st_ino == inode)
        real_sync(descriptor)

    def unlink(name: str, *, dir_fd: int) -> None:
        real_unlink(name, dir_fd=dir_fd)
        done.append(f"no {name}")

    monkeypatch.setattr(os, "fsync", sync)
    monkeypatch.setattr(os, "unlink", unlink)
    dumped.seal()
    monkeypatch.undo()
    assert done == [
        *("platform.dump.age", "out", "no platform.dump"),
        *("vikunja.dump.age", "out", "no vikunja.dump"),
        *("set.json.age", "out", "upload.json", "out"),
        *("no facts.json", "no set.json"),
    ]


@pytest.mark.parametrize("failing", [1, 2, 7, 8])
def test_a_file_that_does_not_reach_the_disk_is_an_error(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, failing: int
) -> None:
    calls: list[int] = []

    def sync(descriptor: int) -> None:
        calls.append(descriptor)
        if len(calls) == failing:
            raise OSError(errno.EIO, "Input/output error")

    monkeypatch.setattr(os, "fsync", sync)
    name = "platform.dump.age" if failing < 3 else "upload.json"
    message = f"cannot write {name} to .*: Input/output error"
    with pytest.raises(BackupSetError, match=message):
        dumped.seal()
    assert len(calls) == failing
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()


def test_the_time_in_the_prefix_is_utc(dumped: _Case) -> None:
    facts = {**_facts(), "taken_at": "2026-12-27T05:04:05+02:00"}
    (dumped.work / "facts.json").write_text(json.dumps(facts), encoding="utf-8")
    assert "/20261227T030405Z-" in dumped.seal().prefix


@pytest.mark.parametrize(
    "how", ["the same", "its parent", "work through a link", "out through a link"]
)
def test_the_output_folder_must_not_hold_the_work_folder(
    dumped: _Case, tmp_path_factory: pytest.TempPathFactory, how: str
) -> None:
    work = dumped.work
    out = work if how == "the same" else work.parent
    link = tmp_path_factory.mktemp("elsewhere") / "link"
    if how == "work through a link":
        link.symlink_to(work.parent)
        work = link / work.name
    elif how == "out through a link":
        link.symlink_to(out.parent)
        out = link / out.name
    out.chmod(0o755)
    with pytest.raises(BackupSetError, match="must not hold the work folder"):
        _seal_set(dumped.sealing(), work, out)
    assert _names(dumped.work) == set()
    assert stat.S_IMODE(out.stat().st_mode) == 0o755


def test_the_work_folder_must_not_hold_the_output_folder(dumped: _Case) -> None:
    nested = dumped.work / "sealed"
    with pytest.raises(BackupSetError, match="must not hold the output folder"):
        _seal_set(dumped.sealing(), dumped.work, nested)
    assert _names(dumped.work) == set()
    assert not nested.exists()


@pytest.mark.parametrize("name", ["facts.json", "platform.dump"])
def test_a_symlinked_plain_file_inside_work_is_refused(
    dumped: _Case, tmp_path_factory: pytest.TempPathFactory, name: str
) -> None:
    outside = tmp_path_factory.mktemp("outside") / name
    outside.write_bytes((dumped.work / name).read_bytes())
    target = dumped.work / name
    target.unlink()
    target.symlink_to(outside)
    with pytest.raises(BackupSetError):
        dumped.seal()
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()
    assert outside.exists()


@pytest.mark.usefixtures("stray_signals")
@pytest.mark.parametrize("number", termination.STOP_SIGNALS)
def test_a_signal_during_the_encryption_deletes_everything(
    dumped: _Case, monkeypatch: pytest.MonkeyPatch, number: signal.Signals
) -> None:
    real = backup_crypto._HashingReader.read

    def read(self: Any, size: int = -1, /) -> bytes:
        os.kill(os.getpid(), number)
        return real(self, size)

    monkeypatch.setattr(backup_crypto._HashingReader, "read", read)
    for name, value in dumped.sealing().items():
        monkeypatch.setenv(name, value)
    with pytest.raises(SystemExit) as caught:
        cli.main(
            ["backup", "seal", "--work", str(dumped.work), "--out", str(dumped.out)]
        )
    assert caught.value.code == 128 + number
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()


# --- the file formats ----------------------------------------------------------------


def test_the_readable_file_holds_no_name_or_count(dumped: _Case) -> None:
    dumped.seal()
    upload = json.loads((dumped.out / "upload.json").read_text(encoding="utf-8"))
    assert set(upload) == {"version", "prefix", "taken_at", "files"}
    assert all(set(file) == {"name", "sha256", "md5"} for file in upload["files"])


def _changed(document: dict[str, Any], *path: str | int, value: Any) -> bytes:
    copy = json.loads(json.dumps(document))
    target = copy
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return json.dumps(copy).encode()


def test_unknown_fields_and_wrong_types_are_refused(dumped: _Case) -> None:
    dumped.seal()
    described = json.loads(
        decrypt((dumped.out / "set.json.age").read_bytes(), dumped.identities[0])
    )
    backup_set.parse_set(json.dumps(described).encode())
    for path, value in (
        (("surprise",), 1),
        (("databases", "platform", "surprise"), 1),
        (("databases", "platform", "tables", "secret_table", "surprise"), 1),
        (("databases", "platform", "sequences", "a_seq", "surprise"), 1),
        (("databases", "other"), described["databases"]["platform"]),
        (("version",), 2),
        (("installation",), "No Good"),
        (("platform_release",), "No Good"),
        (("databases", "platform", "tables", "secret_table", "rows"), -1),
        (("databases", "platform", "tables", "secret_table", "digest"), "x"),
        (("postgresql_version_num",), "180007"),
        (("databases", "platform", "plain_sha256"), "A" * 64),
        (("databases", "platform", "cipher_sha256"), "a" * 63),
        (("databases", "platform", "plain_bytes"), -1),
        (("databases", "platform", "cipher_bytes"), -1),
        (("taken_at",), "2026-12-27T03:04:05"),
    ):
        with pytest.raises(BackupSetError, match="set.json is not valid") as caught:
            backup_set.parse_set(_changed(described, *path, value=value))
        assert "No Good" not in str(caught.value)
        assert "secret_table" not in str(caught.value)
        assert "a_seq" not in str(caught.value)
        if path[-1] == "surprise" and len(path) == 5:
            where = f"databases.platform.{path[2]}.<name>.surprise"
            assert f"set.json is not valid: {where}: " in str(caught.value)
    del described["databases"]["platform"]
    with pytest.raises(BackupSetError, match="platform database is missing"):
        backup_set.parse_set(json.dumps(described).encode())


def test_changed_facts_are_refused() -> None:
    facts = _facts()
    backup_set.parse_facts(json.dumps(facts).encode())
    for path, value in (
        (("surprise",), 1),
        (("version",), 2),
        (("taken_at",), "2026-12-27T03:04:05"),
        (("databases", "platform", "surprise"), 1),
        (("databases", "platform", "database_bytes"), -1),
        (("databases", "platform", "revision"), ""),
    ):
        with pytest.raises(BackupSetError, match="facts.json is not valid"):
            backup_set.parse_facts(_changed(facts, *path, value=value))


def test_a_changed_upload_file_is_refused(dumped: _Case) -> None:
    dumped.seal()
    upload = json.loads((dumped.out / "upload.json").read_text(encoding="utf-8"))
    files = upload["files"]
    for path, value in (
        (("surprise",), 1),
        (("files", 0, "surprise"), 1),
        (("files", 0, "name"), "../platform.dump.age"),
        (("files", 0, "sha256"), "A" * 64),
        (("files", 0, "md5"), "no"),
        (("files",), [files[2], files[0], files[1]]),
        (("files",), [files[0], files[0], files[2]]),
        (("files",), [files[2], files[0]]),
        (("files",), [files[1], files[2]]),
        (("files",), [files[2]]),
        (("files",), [files[0], *files]),
        (("taken_at",), "2026-12-27T03:04:05"),
        (("version",), 2),
    ):
        with pytest.raises(BackupSetError, match="upload.json is not valid"):
            backup_set.parse_upload(_changed(upload, *path, value=value))


@pytest.mark.parametrize(
    "prefix",
    [
        "home/1/../20261227T030405Z-00000000/",
        "../1/20261227T030405Z-00000000/",
        "home/1/20261227T030405Z-00000000",
        "home/x/20261227T030405Z-00000000/",
        "home//20261227T030405Z-00000000/",
        f"home/{'1' * 21}/20261227T030405Z-00000000/",
        "HOME/1/20261227T030405Z-00000000/",
        f"{'a' * 41}/1/20261227T030405Z-00000000/",
        "home/1/20261227T030405Z-0000000/",
        "home/1/20261227T030405Z-0000000G/",
        "home/1/2026-12-27-00000000/",
    ],
)
def test_an_unsafe_upload_prefix_is_refused(dumped: _Case, prefix: str) -> None:
    dumped.seal()
    upload = json.loads((dumped.out / "upload.json").read_text(encoding="utf-8"))
    valid = "home/1/20261227T030405Z-0000000f/"
    changed = _changed(upload, "prefix", value=valid)
    assert backup_set.parse_upload(changed).prefix == valid
    with pytest.raises(BackupSetError, match="upload.json is not valid: prefix"):
        backup_set.parse_upload(_changed(upload, "prefix", value=prefix))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("system_identifier", "12a"),
        ("system_identifier", ""),
        ("system_identifier", "1" * 21),
        ("installation", "../home"),
    ],
)
def test_facts_that_would_make_an_unsafe_prefix_are_refused(
    field: str, value: str
) -> None:
    with pytest.raises(BackupSetError, match=f"facts.json is not valid: {field}"):
        backup_set.parse_facts(_changed(_facts(), field, value=value))


def test_facts_without_the_platform_database_are_refused(dumped: _Case) -> None:
    facts = _facts()
    del facts["databases"]["platform"]
    (dumped.work / "facts.json").write_text(json.dumps(facts), encoding="utf-8")
    with pytest.raises(
        BackupSetError, match="facts.json is not valid: .*platform database is missing"
    ):
        dumped.seal()
    assert _names(dumped.work) == set()
    assert _names(dumped.out) == set()

"""Digests: one snapshot for the dump and the hashes, and what a comparison reports."""

import math
import time
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest
from _backup_support import restore_archive
from _concurrency_support import background, wait_until
from _migration_support import DbEnv, PgServer, connect, run_sql, scalar
from psycopg import sql
from pydantic import ValidationError
from sqlalchemy import Connection
from sqlalchemy.exc import DBAPIError

from agent_director_db import backup, digests
from agent_director_db.backup_types import BackupTimeoutError, DumpBlockedError
from agent_director_db.digests import (
    DatabaseDigests,
    SequenceState,
    TableDigest,
    compare,
    snapshot_digests,
)
from agent_director_db.engine import create_sync
from agent_director_db.locks import (
    SERVER_KEEPALIVES,
    DatabaseUnavailable,
    LockConflict,
    LockTimeout,
    transient_error,
)


@contextmanager
def _autocommit(env: Mapping[str, str]) -> Generator[Connection]:
    engine = create_sync(env)
    try:
        with engine.connect() as connection:
            yield connection.execution_options(isolation_level="AUTOCOMMIT")
    finally:
        engine.dispose()


def _read(
    env: Mapping[str, str], during: Callable[[str], None] | None = None
) -> DatabaseDigests:
    with _autocommit(env) as connection:
        return snapshot_digests(connection, lock_timeout_s=30, during=during)


def _execute(env: Mapping[str, str], *statements: str) -> None:
    with connect(env) as connection:
        for statement in statements:
            run_sql(connection, statement)


def _notes(env: Mapping[str, str]) -> None:
    _execute(
        env,
        "CREATE TABLE public.notes (id serial PRIMARY KEY, a text, b text)",
        "INSERT INTO public.notes (a, b) VALUES ('one', 'two'), ('three', 'four')",
    )


def _alter_waits(env: Mapping[str, str]) -> bool:
    waiting = scalar(
        env,
        "SELECT count(*) FROM pg_locks "
        "WHERE NOT granted AND mode = 'AccessExclusiveLock' "
        "AND relation = 'public.notes'::regclass AND database = "
        "(SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    return waiting == 1


def _is_locked(env: Mapping[str, str]) -> bool:
    """Whether a session holds the lock that a backup takes on ``notes``."""
    held = scalar(
        env,
        "SELECT count(*) FROM pg_locks WHERE granted AND mode = 'AccessShareLock' "
        "AND relation = 'public.notes'::regclass AND database = "
        "(SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    return held > 0


def _tools(env: Mapping[str, str], server: PgServer) -> dict[str, str]:
    return {**env, "PATH": str(server.bin_dir)}


def test_a_row_written_after_the_snapshot_is_in_neither_the_dump_nor_the_digest(
    fresh_db: DbEnv, scratch_db: DbEnv, pg_server: PgServer, tmp_path: Path
) -> None:
    _notes(fresh_db.owner)
    before = _read(fresh_db.owner)
    dump = tmp_path / "notes.dump"

    def take(snapshot: str) -> None:
        _execute(
            fresh_db.owner, "INSERT INTO public.notes (a, b) VALUES ('late', 'row')"
        )
        backup.dump_database(
            str(pg_server.bin_dir / "pg_dump"),
            dump,
            _tools(fresh_db.owner, pg_server),
            backup.Budget(60),
            snapshot=snapshot,
        )

    taken = _read(fresh_db.owner, take)

    assert scalar(fresh_db.owner, "SELECT count(*) FROM public.notes") == 3
    assert taken.tables == before.tables
    restore_archive(dump, scratch_db.owner, pg_server.bin_dir)
    restored = _read(scratch_db.owner)
    assert restored.tables == taken.tables
    # The late row took a number, which the dump holds and the digests do not.
    assert restored.sequences["notes_id_seq"].last_value == 3
    assert taken.sequences["notes_id_seq"].last_value == 2
    assert compare(taken, restored) == []
    assert compare(taken, _read(fresh_db.owner)) == ["table notes: 3 rows, expected 2"]


def test_an_alter_table_waits_until_the_digests_are_done(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    expected = _read(fresh_db.owner)

    def alter() -> None:
        _execute(fresh_db.owner, "ALTER TABLE public.notes ADD COLUMN c int DEFAULT 1")

    with background(alter) as thread:

        def during(_snapshot: str) -> None:
            thread.start()
            assert wait_until(lambda: _alter_waits(fresh_db.owner))

        taken = _read(fresh_db.owner, during)

    assert taken == expected
    assert _read(fresh_db.owner).tables["notes"] != expected.tables["notes"]


def test_a_dump_blocked_behind_a_waiting_alter_starts_again(
    fresh_db: DbEnv,
    pg_server: PgServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ALTER waits for the digests' locks, and pg_dump waits for the ALTER."""
    monkeypatch.setattr(backup, "SNAPSHOT_LOCK_WAIT_MS", 500)
    _notes(fresh_db.owner)
    dump = tmp_path / "notes.dump"
    attempts: list[str] = []

    def alter() -> None:
        _execute(fresh_db.owner, "ALTER TABLE public.notes ADD COLUMN c int DEFAULT 1")

    with background(alter) as thread:

        def during(snapshot: str) -> None:
            attempts.append(snapshot)
            if len(attempts) == 1:
                thread.start()
                assert wait_until(lambda: _alter_waits(fresh_db.owner))
            backup.dump_database(
                str(pg_server.bin_dir / "pg_dump"),
                dump,
                _tools(fresh_db.owner, pg_server),
                backup.Budget(60),
                snapshot=snapshot,
            )

        taken = _read(fresh_db.owner, during)

    assert len(attempts) == 2
    assert taken == _read(fresh_db.owner)


@pytest.mark.parametrize(
    ("change", "tables"),
    [
        ("CREATE TABLE public.late (id int)", ["late", "notes"]),
        ("ALTER TABLE public.notes RENAME TO late", ["late"]),
    ],
)
def test_tables_that_change_before_the_locks_are_held_are_listed_again(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch, change: str, tables: list[str]
) -> None:
    _notes(fresh_db.owner)
    real = digests._lock_tables
    calls: list[list[str]] = []

    def lock(connection: Connection, names: list[str]) -> None:
        if not calls:
            _execute(fresh_db.owner, change)
        calls.append(names)
        real(connection, names)

    monkeypatch.setattr(digests, "_lock_tables", lock)
    assert list(_read(fresh_db.owner).tables) == tables
    assert calls == [["notes"], tables]


def test_a_table_rewritten_before_the_locks_are_held_is_read_whole(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With a snapshot from before the rewrite, the table would look empty."""
    _notes(fresh_db.owner)
    real = digests._lock_tables

    def lock(connection: Connection, names: list[str]) -> None:
        _execute(fresh_db.owner, "ALTER TABLE public.notes ALTER COLUMN id TYPE bigint")
        real(connection, names)

    monkeypatch.setattr(digests, "_lock_tables", lock)
    assert _read(fresh_db.owner).tables["notes"].rows == 2


def test_a_structure_that_never_settles_ends_in_a_retryable_error(
    fresh_db: DbEnv,
) -> None:
    calls: list[str] = []

    def blocked(snapshot: str) -> None:
        calls.append(snapshot)
        raise DumpBlockedError("busy")

    with pytest.raises(LockTimeout):
        _read(fresh_db.owner, blocked)
    assert len(calls) == 5


def test_the_transaction_and_its_locks_end_after_an_error(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)

    def fail(_snapshot: str) -> None:
        raise ValueError("stop")

    with _autocommit(fresh_db.owner) as connection:
        with pytest.raises(ValueError, match="stop"):
            snapshot_digests(connection, lock_timeout_s=5, during=fail)
        assert (
            connection.exec_driver_sql(
                "SELECT count(*) FROM pg_locks "
                "WHERE relation = 'public.notes'::regclass"
            ).scalar_one()
            == 0
        )
        assert snapshot_digests(connection, lock_timeout_s=5).tables


@pytest.mark.parametrize("stopped_by", [SystemExit(143), KeyboardInterrupt()])
def test_a_stop_drops_the_connection_without_waiting_for_the_server(
    fresh_db: DbEnv, stopped_by: BaseException
) -> None:
    _notes(fresh_db.owner)

    def stop(_snapshot: str) -> None:
        raise stopped_by

    with _autocommit(fresh_db.owner) as connection:
        with pytest.raises(type(stopped_by)):
            snapshot_digests(connection, lock_timeout_s=5, during=stop)
        assert connection.invalidated
    assert wait_until(lambda: not _is_locked(fresh_db.owner))


def test_a_spent_budget_stops_a_slow_statement(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    with (
        connect(fresh_db.owner, autocommit=False) as holder,
        _autocommit(fresh_db.owner) as connection,
    ):
        run_sql(holder, "LOCK TABLE public.notes IN ACCESS EXCLUSIVE MODE")
        with pytest.raises(BackupTimeoutError):
            snapshot_digests(connection, lock_timeout_s=30, remaining=lambda _: 0.2)


def test_a_budget_spent_by_the_dump_stops_the_digests(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    steps: list[str] = []

    def remaining(step: str) -> float:
        steps.append(step)
        if step == "the table digests":
            raise BackupTimeoutError("spent")
        return 30

    with (
        _autocommit(fresh_db.owner) as connection,
        pytest.raises(BackupTimeoutError, match="spent"),
    ):
        snapshot_digests(
            connection,
            lock_timeout_s=5,
            during=lambda _snapshot: steps.append("dumped"),
            remaining=remaining,
        )
    assert steps == ["locking the tables", "the dump", "dumped", "the table digests"]


def test_each_step_limits_its_statements_to_what_is_left(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _notes(fresh_db.owner)
    left = {"locking the tables": 50, "the dump": 30, "the table digests": 7}
    found: list[str] = []
    real = digests._table_digest

    def show(connection: Connection, name: str = "statement_timeout") -> None:
        found.append(connection.exec_driver_sql(f"SHOW {name}").scalar_one())

    def digest(connection: Connection, name: str) -> TableDigest:
        show(connection)
        return real(connection, name)

    monkeypatch.setattr(digests, "_table_digest", digest)
    with _autocommit(fresh_db.owner) as connection:

        def during(_snapshot: str) -> None:
            show(connection)
            # A minute more than was left when the transaction began.
            show(connection, "transaction_timeout")

        snapshot_digests(
            connection,
            lock_timeout_s=5,
            during=during,
            remaining=lambda step: left[step],
        )
    assert found == ["30s", "110s", "7s"]


def test_the_server_probes_the_client_while_the_tables_are_locked(
    fresh_db: DbEnv,
) -> None:
    found: dict[str, str] = {}
    with _autocommit(fresh_db.owner) as connection:

        def during(_snapshot: str) -> None:
            for name in ("client_connection_check_interval", *SERVER_KEEPALIVES):
                found[name] = connection.exec_driver_sql(f"SHOW {name}").scalar_one()

        snapshot_digests(connection, lock_timeout_s=5, during=during)
    assert found == {"client_connection_check_interval": "10s", **SERVER_KEEPALIVES}


def test_a_statement_that_somebody_cancelled_can_be_retried(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def cancelled(connection: Connection, _name: str) -> TableDigest:
        connection.exec_driver_sql("SELECT pg_cancel_backend(pg_backend_pid())")
        raise AssertionError("the statement was not cancelled")

    _notes(fresh_db.owner)
    monkeypatch.setattr(digests, "_table_digest", cancelled)
    with _autocommit(fresh_db.owner) as connection, pytest.raises(DBAPIError) as caught:
        snapshot_digests(connection, lock_timeout_s=5, remaining=lambda _: 60)
    assert isinstance(transient_error(caught.value, "backup"), DatabaseUnavailable)


def test_a_deadlock_can_be_retried(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deadlocked(connection: Connection, _name: str) -> TableDigest:
        connection.exec_driver_sql(
            "DO $$ BEGIN RAISE EXCEPTION USING ERRCODE = 'deadlock_detected'; END $$"
        )
        raise AssertionError("the statement did not fail")

    _notes(fresh_db.owner)
    monkeypatch.setattr(digests, "_table_digest", deadlocked)
    with _autocommit(fresh_db.owner) as connection, pytest.raises(LockConflict):
        snapshot_digests(connection, lock_timeout_s=5)


@pytest.mark.parametrize("left", [math.inf, 100])
def test_the_session_survives_a_long_dump_whatever_the_database_sets(
    fresh_db: DbEnv, left: float
) -> None:
    _notes(fresh_db.owner)
    with connect(fresh_db.owner) as connection:
        for name in (
            "idle_in_transaction_session_timeout",
            "transaction_timeout",
            "statement_timeout",
        ):
            connection.execute(
                sql.SQL("ALTER DATABASE {} SET {} = '2s'").format(
                    sql.Identifier(fresh_db.database), sql.Identifier(name)
                )
            )
    assert scalar(fresh_db.owner, "SHOW transaction_timeout") == "2s"
    assert scalar(fresh_db.owner, "SHOW statement_timeout") == "2s"
    with _autocommit(fresh_db.owner) as connection:

        def slow_dump(_snapshot: str) -> None:
            time.sleep(2.1)
            connection.exec_driver_sql("SELECT pg_sleep(2.1)")

        taken = snapshot_digests(
            connection,
            lock_timeout_s=30,
            during=slow_dump,
            remaining=lambda _: left,
        )
    assert taken.tables["notes"].rows == 2


def test_the_server_ends_the_session_of_a_frozen_backup(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(digests, "_FROZEN_MARGIN_S", 0.5)
    _notes(fresh_db.owner)

    def frozen(_snapshot: str) -> None:
        assert _is_locked(fresh_db.owner)
        # Our clock says that there is time left, as after the machine slept.
        assert wait_until(lambda: not _is_locked(fresh_db.owner))

    with (
        _autocommit(fresh_db.owner) as connection,
        pytest.raises(BackupTimeoutError, match="exceeded the time budget"),
    ):
        snapshot_digests(
            connection, lock_timeout_s=5, during=frozen, remaining=lambda _: 4
        )


def test_rows_that_a_policy_hides_are_an_error_and_not_left_out(
    fresh_db: DbEnv,
) -> None:
    _notes(fresh_db.owner)
    _execute(
        fresh_db.owner,
        "ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE public.notes FORCE ROW LEVEL SECURITY",
    )
    assert scalar(fresh_db.owner, "SELECT count(*) FROM public.notes") == 0
    with pytest.raises(DBAPIError, match="row-level security"):
        _read(fresh_db.owner)


def test_a_table_does_not_count_the_rows_of_its_children(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    _execute(
        fresh_db.owner,
        "CREATE TABLE public.child () INHERITS (public.notes)",
        "INSERT INTO public.child (id, a) VALUES (9, 'nine')",
    )
    tables = _read(fresh_db.owner).tables
    assert (tables["notes"].rows, tables["child"].rows) == (2, 1)


def test_a_lost_connection_is_reported_as_what_it_is(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _notes(fresh_db.owner)
    real = digests._table_digest

    def digest(connection: Connection, name: str) -> TableDigest:
        pid = connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()
        _execute(fresh_db.superuser, f"SELECT pg_terminate_backend({pid}, 5000)")
        return real(connection, name)

    monkeypatch.setattr(digests, "_table_digest", digest)
    with pytest.raises(DBAPIError) as caught:
        _read(fresh_db.owner)
    assert isinstance(transient_error(caught.value, "backup"), DatabaseUnavailable)


@pytest.mark.parametrize("lost", ["while the dump waits", "before the rollback"])
def test_a_connection_lost_between_two_statements_can_be_retried(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch, lost: str
) -> None:
    _notes(fresh_db.owner)
    real = digests._run
    snapshots: list[str] = []

    with _autocommit(fresh_db.owner) as connection:
        pid = connection.exec_driver_sql("SELECT pg_backend_pid()").scalar_one()

        def end() -> None:
            _execute(fresh_db.superuser, f"SELECT pg_terminate_backend({pid}, 5000)")

        def during(snapshot: str) -> None:
            snapshots.append(snapshot)
            if lost == "while the dump waits":
                end()
                raise DumpBlockedError("busy")

        def run(connection: Connection, statement: sql.Composable) -> Any:
            if lost == "before the rollback" and statement == sql.SQL("ROLLBACK"):
                end()
            return real(connection, statement)

        monkeypatch.setattr(digests, "_run", run)
        with pytest.raises(DatabaseUnavailable, match="the connection was lost"):
            snapshot_digests(connection, lock_timeout_s=5, during=during)
    assert len(snapshots) == 1


def test_timeouts_beyond_the_range_of_the_settings_are_accepted(
    fresh_db: DbEnv,
) -> None:
    found: list[object] = []
    with _autocommit(fresh_db.owner) as connection:

        def during(_snapshot: str) -> None:
            for name in ("lock_timeout", "statement_timeout"):
                found.append(connection.exec_driver_sql(f"SHOW {name}").scalar_one())

        snapshot_digests(
            connection, lock_timeout_s=1e10, during=during, remaining=lambda _: 1e10
        )
    assert found == ["2147483647ms", "2147483647ms"]


@pytest.mark.parametrize(
    ("seconds", "setting"),
    [(0.0004, "1"), (0.3, "300"), (1e10, "2147483647"), (1e306, "2147483647")],
)
def test_a_timeout_is_never_switched_off_or_out_of_range(
    seconds: float, setting: str
) -> None:
    assert digests._milliseconds(seconds) == setting


def test_a_table_lock_that_stays_held_is_a_retryable_error(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    with (
        connect(fresh_db.owner, autocommit=False) as holder,
        _autocommit(fresh_db.owner) as connection,
    ):
        run_sql(holder, "LOCK TABLE public.notes IN ACCESS EXCLUSIVE MODE")
        with pytest.raises(LockConflict, match="retry the backup"):
            snapshot_digests(connection, lock_timeout_s=0.3)
        holder.rollback()
        assert snapshot_digests(connection, lock_timeout_s=5).tables["notes"].rows == 2


@pytest.mark.parametrize(
    ("change", "difference"),
    [
        ("UPDATE public.notes SET a = 'uno' WHERE id = 1", "content differs"),
        ("DELETE FROM public.notes WHERE id = 2", "1 rows, expected 2"),
        ("UPDATE public.notes SET a = b, b = a WHERE id = 1", "content differs"),
        (
            (
                "UPDATE public.notes AS n SET a = o.a FROM public.notes AS o "
                "WHERE o.id <> n.id"
            ),
            "content differs",
        ),
    ],
    ids=["changed value", "missing row", "swapped columns", "swapped rows"],
)
def test_every_change_of_the_content_is_found(
    fresh_db: DbEnv, change: str, difference: str
) -> None:
    _notes(fresh_db.owner)
    before = _read(fresh_db.owner)
    _execute(fresh_db.owner, change)
    assert compare(before, _read(fresh_db.owner)) == [f"table notes: {difference}"]


def test_an_empty_text_is_not_the_same_as_none(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    _execute(fresh_db.owner, "UPDATE public.notes SET a = '' WHERE id = 1")
    before = _read(fresh_db.owner)
    _execute(fresh_db.owner, "UPDATE public.notes SET a = NULL WHERE id = 1")
    assert compare(before, _read(fresh_db.owner)) == ["table notes: content differs"]


def test_the_settings_of_the_role_do_not_change_a_digest(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _execute(
        fresh_db.owner,
        "CREATE TABLE public.typed "
        "(at timestamptz, span interval, ratio float8, raw bytea, kind regclass)",
        "INSERT INTO public.typed VALUES ('2026-01-02 03:04:05+00', '1 day 2 hours', "
        "0.1::float8 + 0.2::float8, '\\x00ff', 'public.typed')",
    )
    before = _read(fresh_db.owner)
    # Sets that exist are compared with this. Another value needs a new set version.
    assert before.tables["typed"].digest == "7594472576534593877"
    with connect(fresh_db.owner) as connection:
        for name, value in {
            "TimeZone": "Asia/Tokyo",
            "DateStyle": "German",
            "IntervalStyle": "iso_8601",
            "extra_float_digits": "0",
            "bytea_output": "escape",
            "lc_monetary": "POSIX",
            "quote_all_identifiers": "on",
            "search_path": "public",
        }.items():
            connection.execute(
                sql.SQL("ALTER DATABASE {} SET {} = {}").format(
                    sql.Identifier(fresh_db.database),
                    sql.Identifier(name),
                    sql.Literal(value),
                )
            )
    assert scalar(fresh_db.owner, "SHOW TimeZone") == "Asia/Tokyo"
    real = digests._table_digest
    monetary: list[object] = []

    def digest(connection: Connection, name: str) -> TableDigest:
        # Not every server has a locale that writes an amount in another way.
        monetary.append(connection.exec_driver_sql("SHOW lc_monetary").scalar_one())
        return real(connection, name)

    monkeypatch.setattr(digests, "_table_digest", digest)
    assert _read(fresh_db.owner) == before
    assert monetary == ["C"]


def test_odd_names_and_empty_tables_are_read(fresh_db: DbEnv) -> None:
    odd = 'Odd ".%s"; name'
    quoted = odd.replace('"', '""')
    _execute(
        fresh_db.owner,
        f'CREATE TABLE public."{quoted}" (t int, "{quoted}" text)',
        f"INSERT INTO public.\"{quoted}\" VALUES (1, 'x')",
        "CREATE TABLE public.empty (id int)",
        "CREATE VIEW public.seen AS SELECT 1",
    )
    before = _read(fresh_db.owner)
    assert before.tables.keys() == {odd, "empty"}
    assert before.tables["empty"] == TableDigest(rows=0, digest="0")
    # A column that is called like the alias must not stand for the whole row.
    _execute(fresh_db.owner, f'UPDATE public."{quoted}" SET "{quoted}" = \'y\'')
    assert compare(before, _read(fresh_db.owner)) == [f"table {odd}: content differs"]


def test_a_table_of_an_extension_is_left_out_as_in_a_dump(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    _execute(
        fresh_db.superuser,
        "CREATE TABLE public.of_extension (id serial)",
        "ALTER EXTENSION plpgsql ADD TABLE public.of_extension",
        "ALTER EXTENSION plpgsql ADD SEQUENCE public.of_extension_id_seq",
    )
    found = _read(fresh_db.owner)
    assert found.tables.keys() == {"notes"}
    assert found.sequences.keys() == {"notes_id_seq"}


def test_a_sequence_is_read_with_and_without_a_call(fresh_db: DbEnv) -> None:
    _execute(
        fresh_db.owner,
        "CREATE SEQUENCE public.unused",
        "CREATE SEQUENCE public.used",
        "SELECT nextval('public.used')",
    )
    assert _read(fresh_db.owner).sequences == {
        "unused": SequenceState(last_value=1, is_called=False),
        "used": SequenceState(last_value=1, is_called=True),
    }


def test_the_digest_of_several_rows_is_their_sum(fresh_db: DbEnv) -> None:
    _notes(fresh_db.owner)
    # Sets that exist are compared with this. Another value needs a new set version.
    assert _read(fresh_db.owner).tables["notes"].digest == "12533620365338237950"


def test_a_database_without_tables_has_empty_digests(fresh_db: DbEnv) -> None:
    assert _read(fresh_db.owner) == DatabaseDigests(tables={}, sequences={})


def _facts(
    tables: dict[str, tuple[int, str]], sequences: dict[str, tuple[int, bool]]
) -> DatabaseDigests:
    return DatabaseDigests(
        tables={k: TableDigest(rows=r, digest=d) for k, (r, d) in tables.items()},
        sequences={
            k: SequenceState(last_value=v, is_called=c)
            for k, (v, c) in sequences.items()
        },
    )


def test_an_error_does_not_repeat_the_bad_value() -> None:
    with pytest.raises(ValidationError) as caught:
        TableDigest(rows=1, digest="secret")
    assert "secret" not in str(caught.value)


def test_a_comparison_names_each_difference_and_no_value() -> None:
    expected = _facts(
        {"gone": (1, "1"), "fewer": (2, "2"), "changed": (3, "33"), "same": (0, "0")},
        {"back": (5, True), "unused": (1, True), "ahead": (5, True), "lost": (1, True)},
    )
    actual = _facts(
        {"extra": (1, "1"), "fewer": (1, "2"), "changed": (3, "44"), "same": (0, "0")},
        {"back": (4, True), "unused": (1, False), "ahead": (6, True), "new": (1, True)},
    )
    assert compare(expected, actual) == [
        "table gone: missing",
        "table extra: not expected",
        "table changed: content differs",
        "table fewer: 1 rows, expected 2",
        "sequence lost: missing",
        "sequence new: not expected",
        "sequence back: behind the expected value",
        "sequence unused: behind the expected value",
    ]
    assert compare(expected, expected) == []

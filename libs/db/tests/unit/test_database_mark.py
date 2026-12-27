"""The mark of a database: its text, who may read and change it, what keeps it."""

import uuid
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta, timezone

import pytest
from _migration_support import DbEnv, PgServer, read_mark, set_comment
from psycopg import sql
from sqlalchemy import Connection
from sqlalchemy.exc import ProgrammingError

from agent_director_db import cli, database_mark
from agent_director_db.database_mark import (
    DatabaseMarkError,
    Loading,
    Locked,
    Mark,
    Missing,
    Open,
    Unreadable,
)
from agent_director_db.engine import create_sync

SINCE = datetime(2026, 12, 27, 11, 44, 3, 120, tzinfo=UTC)
TAKEN = datetime(2026, 12, 27, 11, 7, tzinfo=UTC)

MARKS: list[tuple[Mark, str]] = [
    (Open(), "agent-director v1 state=open"),
    (
        Open(restored=SINCE),
        "agent-director v1 state=open restored=2026-12-27T11:44:03.000120Z",
    ),
    (Loading(), "agent-director v1 state=loading"),
    (
        Locked(since=SINCE, cause="restore", backup=TAKEN),
        (
            "agent-director v1 state=locked since=2026-12-27T11:44:03.000120Z "
            "cause=restore backup=2026-12-27T11:07:00.000000Z"
        ),
    ),
    (
        Locked(since=SINCE, cause="records_import"),
        (
            "agent-director v1 state=locked since=2026-12-27T11:44:03.000120Z "
            "cause=records_import backup=unknown"
        ),
    ),
]


@contextmanager
def _connection(env: Mapping[str, str]) -> Generator[Connection]:
    engine = create_sync(env)
    try:
        with engine.connect() as connection:
            yield connection
    finally:
        engine.dispose()


def _write(env: Mapping[str, str], mark: Mark) -> None:
    with _connection(env) as connection:
        database_mark.write(connection, mark)
        connection.commit()


@pytest.mark.parametrize(("mark", "comment"), MARKS)
def test_a_mark_and_its_comment_stand_for_each_other(mark: Mark, comment: str) -> None:
    assert database_mark.render(mark) == comment
    assert database_mark.parse(comment) == mark


def test_a_time_is_written_in_utc() -> None:
    local = SINCE.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert database_mark.render(Open(restored=local)) == MARKS[1][1]


@pytest.mark.parametrize(
    "comment",
    [
        "",
        "the platform database",
        "agent-director v2 state=open",
        "agent-director v1",
        "agent-director v1 state=closed",
        "agent-director v1 state=open ",
        "agent-director v1 state=open\n",
        "agent-director v1 state=open restored=",
        "agent-director v1 state=open restored=unknown",
        "agent-director v1 state=open restored=2026-12-27",
        "agent-director v1 state=open restored=2026-12-27T11:44:03Z",
        "agent-director v1 state=open restored=2026-12-27T11:44:03.000000",
        "agent-director v1 state=open restored=2026-13-27T11:44:03.000000Z",
        "agent-director v1 state=open restored=0001-01-01T00:00:00.000000-01:00",
        "agent-director v1 state=loading since=2026-12-27T11:44:03.000000Z",
        "agent-director v1 state=locked",
        (
            "agent-director v1 state=locked since=2026-12-27T11:44:03.000000Z "
            "cause=restore"
        ),
        (
            "agent-director v1 state=locked since=2026-12-27T11:44:03.000000Z "
            "cause=two words backup=unknown"
        ),
    ],
)
def test_any_other_comment_is_unreadable(comment: str) -> None:
    assert database_mark.parse(comment) == Unreadable()


@pytest.mark.parametrize(
    "cause", ["", "Restore", "two words", "a=b", "it's", "x\n", "1x", "_x", "x" * 33]
)
def test_a_cause_is_one_plain_word(cause: str) -> None:
    with pytest.raises(ValueError, match="cause must match"):
        Locked(since=SINCE, cause=cause)


def test_the_longest_cause_is_read_back() -> None:
    mark = Locked(since=SINCE, cause="r" + "0" * 30 + "_")
    assert database_mark.parse(database_mark.render(mark)) == mark


def test_a_time_without_a_zone_is_refused() -> None:
    naive = datetime(2026, 12, 27)
    with pytest.raises(ValueError, match="restored needs a time zone"):
        Open(restored=naive)
    with pytest.raises(ValueError, match="since needs a time zone"):
        Locked(since=naive, cause="restore")
    with pytest.raises(ValueError, match="backup needs a time zone"):
        Locked(since=SINCE, cause="restore", backup=naive)


def test_every_mark_survives_the_database(fresh_db: DbEnv) -> None:
    for mark, _ in MARKS:
        _write(fresh_db.owner, mark)
        assert read_mark(fresh_db.owner) == mark


def test_a_rolled_back_transaction_leaves_the_old_mark(fresh_db: DbEnv) -> None:
    _write(fresh_db.owner, Open())
    with _connection(fresh_db.owner) as connection:
        database_mark.write(connection, Loading())
        assert database_mark.read(connection) == Loading()
        connection.rollback()
    assert read_mark(fresh_db.owner) == Open()


def test_every_role_reads_the_mark_and_only_the_owner_changes_it(
    migrated_db: DbEnv,
) -> None:
    locked = Locked(since=SINCE, cause="restore", backup=TAKEN)
    _write(migrated_db.owner, locked)
    for env in (migrated_db.app, migrated_db.worker, migrated_db.probe):
        assert read_mark(env) == locked
        with pytest.raises(ProgrammingError, match="must be owner of database"):
            _write(env, Open())
    assert read_mark(migrated_db.owner) == locked


def test_a_rename_keeps_the_mark_and_a_copy_has_none(
    pg_server: PgServer, fresh_db: DbEnv
) -> None:
    _write(fresh_db.owner, Loading())
    # A name that the server must quote and that the driver must not interpret.
    renamed = f'renamed "x" 100% %s :mark {uuid.uuid4().hex[:8]}'
    copy = f"copy_{uuid.uuid4().hex[:16]}"
    original = sql.Identifier(fresh_db.database)
    with pg_server.admin_connection() as admin:
        try:
            admin.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER platform").format(
                    sql.Identifier(copy), original
                )
            )
            assert read_mark({**fresh_db.owner, "PGDATABASE": copy}) == Missing()

            admin.execute(
                sql.SQL("ALTER DATABASE {} RENAME TO {}").format(
                    original, sql.Identifier(renamed)
                )
            )
            env = {**fresh_db.owner, "PGDATABASE": renamed}
            assert read_mark(env) == Loading()
            _write(env, Open(restored=SINCE))
            assert read_mark(env) == Open(restored=SINCE)
        finally:
            for name in (copy, renamed):
                admin.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                        sql.Identifier(name)
                    )
                )


@pytest.mark.parametrize("mark", [Open(), Locked(since=SINCE, cause="restore")])
def test_the_migrator_may_change_an_open_or_locked_database(
    fresh_db: DbEnv, mark: Mark
) -> None:
    _write(fresh_db.owner, mark)
    with _connection(fresh_db.owner) as connection:
        assert database_mark.require_migratable(connection) == mark


def test_a_refusal_never_shows_the_comment(fresh_db: DbEnv) -> None:
    set_comment(fresh_db.owner, "call 555-0100")
    with (
        _connection(fresh_db.owner) as connection,
        pytest.raises(DatabaseMarkError, match="cannot read") as excinfo,
    ):
        database_mark.require_migratable(connection)
    assert "555" not in str(excinfo.value)
    assert "If a newer release has run on this database" in str(excinfo.value)
    assert "If none has, save the text elsewhere" in str(excinfo.value)
    assert "IS NULL" in str(excinfo.value)


def test_a_refused_upgrade_exits_one_and_is_not_retried_as_temporary(
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _write(fresh_db.owner, Loading())
    for key, value in fresh_db.owner.items():
        monkeypatch.setenv(key, value)
    assert cli.main(["upgrade"]) == cli.EXIT_ERROR == 1
    assert "DatabaseMarkError: a restore into this database" in capsys.readouterr().err

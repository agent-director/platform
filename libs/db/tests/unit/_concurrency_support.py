"""Helpers for tests that hold one transaction open while another session waits."""

import threading
import time
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from typing import Any

import psycopg
from _migration_support import DbEnv, connect, run_sql, scalar
from sqlalchemy import Connection, text

from agent_director_db.yamlio.import_ import ImportReport


@contextmanager
def background(target: Callable[[], object]) -> Generator[threading.Thread]:
    """A thread that the body starts, and that has ended before a fixture cleans up."""
    thread = threading.Thread(target=target, daemon=True)
    try:
        yield thread
    finally:
        if thread.ident is not None:
            thread.join(60)
            assert not thread.is_alive()


def wait_until(condition: Callable[[], bool], timeout: float = 20) -> bool:
    """Poll ``condition`` until it holds or ``timeout`` seconds have passed."""
    deadline = time.monotonic() + timeout
    while True:
        if condition():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def lock_waiters(env: Mapping[str, str], holder_pid: int | None = None) -> int:
    """How many sessions on ``env``'s database wait on a lock.

    With ``holder_pid``, only sessions that backend blocks directly are counted.
    """
    blocked_by_holder = (
        "" if holder_pid is None else f" AND {holder_pid} = ANY (pg_blocking_pids(pid))"
    )
    return int(
        scalar(
            env,
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND wait_event_type = 'Lock'"
            + blocked_by_holder,
        )
    )


def is_blocked_by(env: Mapping[str, str], holder_pid: int, blocked_pid: int) -> bool:
    """Whether backend ``blocked_pid`` waits on a lock backend ``holder_pid`` holds."""
    return bool(
        scalar(env, f"SELECT {holder_pid} = ANY (pg_blocking_pids({blocked_pid}))")
    )


def race(
    holder_env: Mapping[str, str],
    hold: Callable[["psycopg.Connection[Any]"], object],
    blocked: Callable[["psycopg.Connection[Any]"], object],
    *,
    blocked_env: Mapping[str, str] | None = None,
) -> psycopg.Error | None:
    """Run ``blocked`` while ``hold``'s transaction is open, then commit ``hold``.

    ``blocked`` must wait for a lock held by the holder's backend: the test polls
    ``pg_blocking_pids`` until it names the holder, and fails if it never does.
    ``blocked`` connects with ``blocked_env`` when given, otherwise with
    ``holder_env``. Returns the error ``blocked`` ended with, if any.
    """
    outcome: dict[str, psycopg.Error] = {}
    blocked_pid: list[int] = []

    def run() -> None:
        with connect(blocked_env or holder_env) as other:
            run_sql(other, "SET lock_timeout = '30s'")
            blocked_pid.append(other.info.backend_pid)
            try:
                blocked(other)
            except psycopg.Error as error:
                outcome["error"] = error

    with connect(holder_env, autocommit=False) as holder:
        hold(holder)
        holder_pid = holder.info.backend_pid
        thread = threading.Thread(target=run)
        thread.start()
        waiting = wait_until(
            lambda: (
                bool(blocked_pid)
                and is_blocked_by(holder_env, holder_pid, blocked_pid[0])
            )
        )
        assert waiting, "the second statement was not blocked by the first"
        holder.commit()
        thread.join(30)
        assert not thread.is_alive()
    return outcome.get("error")


class Waiter:
    """Runs one statement in a thread while the import holds its locks."""

    def __init__(
        self, env: Mapping[str, str], statement: Callable[[Any], object]
    ) -> None:
        self.env = env
        self.statement = statement
        self.blocked = False
        self.error: psycopg.Error | None = None
        self.finished_at: float | None = None
        self._pid: list[int] = []
        self._thread = threading.Thread(target=self._run)

    def _run(self) -> None:
        with connect(self.env) as other:
            run_sql(other, "SET lock_timeout = '30s'")
            self._pid.append(other.info.backend_pid)
            try:
                self.statement(other)
            except psycopg.Error as error:
                self.error = error
            self.finished_at = time.monotonic()

    def start_and_wait_for(self, holder_pid: int, *, expect_block: bool = True) -> None:
        """Start the statement and wait until it is blocked by ``holder_pid``.

        With ``expect_block=False`` the wait ends when the statement has finished
        instead, and a statement that has not finished by the deadline fails here.
        """
        self._thread.start()

        def settled() -> bool:
            if not self._pid:
                return False
            self.blocked = is_blocked_by(self.env, holder_pid, self._pid[0])
            return self.blocked or (not expect_block and self.finished_at is not None)

        wait_until(settled)
        if not expect_block:
            assert self.finished_at is not None, (
                "the statement did not finish while the import held its locks"
            )

    def join(self) -> None:
        self._thread.join(30)
        assert not self._thread.is_alive()


def pause(
    waiter: Waiter, *, expect_block: bool = True
) -> Callable[[Connection, ImportReport], None]:
    """An import ``before_commit`` hook that starts ``waiter`` while locks are held."""

    def hook(connection: Connection, report: ImportReport) -> None:
        pid = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        waiter.start_and_wait_for(pid, expect_block=expect_block)

    return hook


def blocked_by(env: DbEnv, holder_pid: int, timeout: float = 20) -> bool:
    """Whether a session on ``env``'s database waits on a lock ``holder_pid`` holds."""
    return wait_until(lambda: lock_waiters(env.superuser, holder_pid) > 0, timeout)

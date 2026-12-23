"""Helpers for tests that hold one transaction open while another session waits."""

import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import psycopg
from _migration_support import DbEnv, connect, run_sql, scalar
from sqlalchemy import Connection, text

from agent_director_db.yamlio.import_ import ImportReport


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
        deadline = time.monotonic() + 20
        waiting = False
        while time.monotonic() < deadline and not waiting:
            if blocked_pid:
                waiting = bool(
                    scalar(
                        holder_env,
                        f"SELECT {holder_pid} = ANY (pg_blocking_pids({blocked_pid[0]}))",
                    )
                )
            time.sleep(0.05)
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
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if self._pid:
                self.blocked = bool(
                    scalar(
                        self.env,
                        f"SELECT {holder_pid} = ANY (pg_blocking_pids({self._pid[0]}))",
                    )
                )
                if self.blocked or (not expect_block and self.finished_at is not None):
                    break
            time.sleep(0.05)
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
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        waiting = scalar(
            env.superuser,
            "SELECT count(*) FROM pg_stat_activity WHERE datname = "
            f"'{env.database}' AND wait_event_type = 'Lock' "
            f"AND {holder_pid} = ANY (pg_blocking_pids(pid))",
        )
        if waiting:
            return True
        time.sleep(0.05)
    return False

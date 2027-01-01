"""``agent_director_db.permissions`` calls that meet other sessions.

Most tests hold a real PostgreSQL lock, prove with ``pg_blocking_pids`` that the call
under test waits for it, change something from another session, and release the lock.
The rest check which transactions the store accepts.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import pytest
from _concurrency_support import background, is_blocked_by, wait_until
from _migration_support import DbEnv, connect, run_sql, scalar
from sqlalchemy import Connection, text
from test_permissions_store import (  # noqa: F401 - ``store_world`` is a fixture
    _ALLOW_POLICY,
    _ASK_POLICY,
    _DEFAULT_TARGET,
    _OTHER_TARGET,
    StoreWorld,
    _create_default_grant,
    _human_actor,
    _make_pair,
    _tool_active,
    _unlocked,
    store_world,
)

from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.permissions import (
    AuthorizationResult,
    PermissionConflictError,
    PermissionDeniedError,
    PermissionGrantRecord,
    PermissionValidationError,
    authorize_outside_action,
    decide_permission_request,
    inherit_parent_taint,
    mark_run_tainted,
    record_outside_action_outcome,
    revoke_grant,
    widen_grant,
)
from contracts.permissions import GrantLimits, PermissionVerdict

# ruff: noqa: F811 - tests take the imported fixture ``store_world``

_T = TypeVar("_T")
_PAIR_FIELDS = ("run_id", "target", "binding_id", "account_id", "credential_id")


def _authorize(
    conn: Connection, w: StoreWorld, key: str, **overrides: Any
) -> AuthorizationResult:
    pair = {k: overrides.pop(k) for k in _PAIR_FIELDS if k in overrides}
    proposal, envelope, digest, object_key = _make_pair(w, idempotency_key=key, **pair)
    kwargs: dict[str, Any] = {
        "policy_engine": _ALLOW_POLICY,
        "require_unlocked": _unlocked,
        "tool_checker": _tool_active,
        "proposal": proposal,
        "envelope": envelope,
        "envelope_sha256": digest,
        "envelope_object_key": object_key,
        **overrides,
    }
    return authorize_outside_action(conn, **kwargs)


def _in_tx(w: StoreWorld, action: Callable[[Connection], _T]) -> _T:
    engine = create_sync(w.app_env)
    try:
        with engine.begin() as conn:
            return action(conn)
    finally:
        engine.dispose()


def _pid(conn: Connection) -> int:
    return int(conn.execute(text("SELECT pg_backend_pid()")).scalar_one())


def _call_while_waiting(
    w: StoreWorld,
    db: DbEnv,
    *,
    hold: Callable[[Connection], object],
    call: Callable[[Connection], object],
    meanwhile: Callable[[], object] = lambda: None,
    commit_holder: bool = True,
) -> object:
    """Run ``call`` until it waits for ``hold``, run ``meanwhile``, release the lock.

    Returns what ``call`` returned, or the exception it raised.
    """
    outcome: list[object] = []
    waiter_pid: list[int] = []

    def run() -> None:
        def body(conn: Connection) -> object:
            conn.execute(text("SET LOCAL lock_timeout = '30s'"))
            waiter_pid.append(_pid(conn))
            return call(conn)

        try:
            outcome.append(_in_tx(w, body))
        except Exception as error:  # noqa: BLE001 - handed to the test
            outcome.append(error)

    engine = create_sync(w.app_env)
    try:
        with background(run) as thread, engine.connect() as holder:
            hold(holder)
            holder_pid = _pid(holder)
            thread.start()
            assert wait_until(
                lambda: (
                    bool(waiter_pid)
                    and is_blocked_by(db.superuser, holder_pid, waiter_pid[0])
                )
            ), "the call did not wait for the holder"
            meanwhile()
            if commit_holder:
                holder.commit()
            else:
                holder.rollback()
    finally:
        engine.dispose()
    assert len(outcome) == 1
    return outcome[0]


def _owner_sql(db: DbEnv, sql: str, params: list[object]) -> None:
    with connect(db.owner) as conn:
        run_sql(conn, "SET lock_timeout = '10s'")
        run_sql(conn, sql, params)


def _replica_sql(db: DbEnv, sql: str, params: list[object]) -> None:
    """Write what the triggers would reject."""
    with connect(db.superuser, autocommit=False) as conn:
        run_sql(conn, "SET LOCAL session_replication_role = 'replica'")
        run_sql(conn, sql, params)
        conn.commit()


def _advisory(key: str) -> Callable[[Connection], object]:
    return lambda conn: conn.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": key}
    )


def _lock_request(request_id: str) -> Callable[[Connection], object]:
    return lambda conn: conn.execute(
        text("SELECT id FROM permission_requests WHERE id = :id FOR UPDATE"),
        {"id": request_id},
    )


def _revoke_credential(w: StoreWorld, db: DbEnv) -> None:
    _owner_sql(
        db,
        "UPDATE public.credentials SET revoked_at = now() WHERE id = %s",
        [w.credential_id],
    )


def test_credential_revoked_while_waiting_for_the_grant_refuses(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    grant = _in_tx(store_world, lambda c: _create_default_grant(c, store_world))

    result = _call_while_waiting(
        store_world,
        migrated_db,
        hold=_advisory(f"perm_grant:{grant.id}"),
        call=lambda c: _authorize(c, store_world, "waited"),
        meanwhile=lambda: _revoke_credential(store_world, migrated_db),
    )

    assert isinstance(result, AuthorizationResult)
    assert result.verdict == PermissionVerdict.refuse
    assert result.reason == "credential_invalid_or_revoked"
    uses = _in_tx(
        store_world,
        lambda c: c.execute(
            text("SELECT count(*) FROM permission_grant_uses")
        ).scalar_one(),
    )
    assert uses == 0


def _wait_past(db: DbEnv, table: str, row_id: str) -> None:
    """Return once ``expires_at`` of a row has passed.

    The waiting call must have begun before that, or it would not test the wait.
    """
    expires_at = f"(SELECT expires_at FROM public.{table} WHERE id = '{row_id}')"
    assert scalar(
        db.superuser,
        "SELECT bool_and(xact_start < " + expires_at + ") FROM pg_stat_activity"
        " WHERE datname = current_database() AND wait_event_type = 'Lock'",
    )
    assert wait_until(
        lambda: bool(scalar(db.superuser, f"SELECT {expires_at} <= clock_timestamp()"))
    )


def test_a_grant_that_expires_while_waiting_asks(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    grant = _in_tx(
        w,
        lambda c: _create_default_grant(
            c, w, expires_at=datetime.now(UTC) + timedelta(seconds=5)
        ),
    )

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=_advisory(f"perm_grant:{grant.id}"),
        call=lambda c: _authorize(c, w, "waited"),
        meanwhile=lambda: _wait_past(migrated_db, "permission_grants", grant.id),
    )

    assert isinstance(result, AuthorizationResult)
    assert result.verdict == PermissionVerdict.ask
    assert result.reason == "no_matching_grant"


def test_an_approval_that_expires_while_waiting_refuses(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    request_id = _approved_request(w, "approved", request_ttl=timedelta(seconds=5))

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: _authorize(c, w, "approved"),
        call=lambda c: _authorize(c, w, "approved"),
        meanwhile=lambda: _wait_past(migrated_db, "permission_requests", request_id),
        commit_holder=False,
    )

    assert isinstance(result, AuthorizationResult)
    assert result.verdict == PermissionVerdict.refuse
    assert result.reason == "permission_request_expired"


def test_a_request_that_expires_while_the_decision_waits_is_not_approved(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    asked = _in_tx(
        w, lambda c: _authorize(c, w, "pending", request_ttl=timedelta(seconds=5))
    ).permission_request_id
    assert asked is not None

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=_lock_request(asked),
        call=lambda c: decide_permission_request(
            c,
            actor=_human_actor(w.owner_id),
            request_id=asked,
            outcome="approved",
            reason="late",
        ),
        meanwhile=lambda: _wait_past(migrated_db, "permission_requests", asked),
    )

    assert isinstance(result, PermissionConflictError)


def test_tool_deactivated_while_waiting_for_the_grant_refuses(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    grant = _in_tx(store_world, lambda c: _create_default_grant(c, store_world))
    active = [True]

    def check_tool(_conn: Connection, **_arguments: str) -> bool:
        return active[0]

    result = _call_while_waiting(
        store_world,
        migrated_db,
        hold=_advisory(f"perm_grant:{grant.id}"),
        call=lambda c: _authorize(c, store_world, "waited", tool_checker=check_tool),
        meanwhile=lambda: active.__setitem__(0, False),
    )

    assert isinstance(result, AuthorizationResult)
    assert result.verdict == PermissionVerdict.refuse
    assert result.reason == "tool_not_active"


def _approved_request(w: StoreWorld, key: str, **overrides: Any) -> str:
    def ask_and_approve(conn: Connection) -> str:
        asked = _authorize(conn, w, key, **overrides)
        assert asked.permission_request_id is not None
        decide_permission_request(
            conn,
            actor=_human_actor(w.owner_id),
            request_id=asked.permission_request_id,
            outcome="approved",
            reason="once",
        )
        return asked.permission_request_id

    return _in_tx(w, ask_and_approve)


def test_credential_revoked_while_waiting_for_the_approval_refuses(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    _approved_request(store_world, "approved")

    result = _call_while_waiting(
        store_world,
        migrated_db,
        hold=lambda c: _authorize(c, store_world, "approved"),
        call=lambda c: _authorize(c, store_world, "approved"),
        meanwhile=lambda: _revoke_credential(store_world, migrated_db),
        commit_holder=False,
    )

    assert isinstance(result, AuthorizationResult)
    assert result.verdict == PermissionVerdict.refuse
    assert result.reason == "credential_invalid_or_revoked"


@pytest.mark.parametrize("permission", ["approval", "grant"])
def test_the_second_caller_replays_the_first(
    store_world: StoreWorld, migrated_db: DbEnv, permission: str
) -> None:
    w = store_world
    if permission == "approval":
        _approved_request(w, "same")
    else:
        _in_tx(w, lambda c: _create_default_grant(c, w))
    first: list[AuthorizationResult] = []

    second = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: first.append(_authorize(c, w, "same")),
        call=lambda c: _authorize(c, w, "same"),
    )

    assert isinstance(second, AuthorizationResult)
    assert (first[0].verdict, first[0].replayed) == (PermissionVerdict.allow, False)
    assert (second.verdict, second.replayed) == (PermissionVerdict.allow, True)
    assert second.outside_action_id == first[0].outside_action_id


def test_a_grant_replaced_while_waiting_is_used_in_its_new_form(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    grant = _in_tx(store_world, lambda c: _create_default_grant(c, store_world))
    replacement: list[str] = []

    result = _call_while_waiting(
        store_world,
        migrated_db,
        hold=lambda c: replacement.append(
            widen_grant(
                c,
                actor=_human_actor(store_world.owner_id),
                grant_id=grant.id,
                targets=(_DEFAULT_TARGET, _OTHER_TARGET),
                reason="wider",
                limits=None,
                expires_at=None,
            ).id
        ),
        call=lambda c: _authorize(c, store_world, "waited", target=_OTHER_TARGET),
    )

    assert isinstance(result, AuthorizationResult)
    assert (result.verdict, result.reason) == (
        PermissionVerdict.allow,
        "grant_authorized",
    )
    assert result.grant_id == replacement[0]


def test_a_grant_revoked_while_waiting_asks(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    grant = _in_tx(store_world, lambda c: _create_default_grant(c, store_world))

    result = _call_while_waiting(
        store_world,
        migrated_db,
        hold=lambda c: revoke_grant(
            c,
            actor=_human_actor(store_world.owner_id),
            grant_id=grant.id,
            reason="stop",
        ),
        call=lambda c: _authorize(c, store_world, "waited"),
    )

    assert isinstance(result, AuthorizationResult)
    assert result.verdict == PermissionVerdict.ask
    assert result.reason == "no_matching_grant"


@pytest.mark.parametrize("operation", ["create", "widen", "revoke", "decide"])
def test_an_actor_removed_while_waiting_is_denied(
    store_world: StoreWorld, migrated_db: DbEnv, operation: str
) -> None:
    w = store_world
    actor = _human_actor(w.other_user_id)
    hold: Callable[[Connection], object]
    call: Callable[[Connection], object]
    if operation == "create":
        hold = _advisory(
            f"perm_grant_scope:{w.project_id}:{w.bot_binding_id}:ci_rerun:github/rerun@1"
        )
        call = lambda c: _create_default_grant(c, w, actor=actor)
    elif operation == "decide":
        asked = _in_tx(w, lambda c: _authorize(c, w, "pending")).permission_request_id
        assert asked is not None
        hold = _lock_request(asked)
        call = lambda c: decide_permission_request(
            c, actor=actor, request_id=asked, outcome="approved", reason="late"
        )
    else:
        grant = _in_tx(w, lambda c: _create_default_grant(c, w))
        hold = _advisory(f"perm_grant:{grant.id}")
        if operation == "widen":
            call = lambda c: widen_grant(
                c,
                actor=actor,
                grant_id=grant.id,
                targets=(_DEFAULT_TARGET,),
                reason="late",
                limits=None,
                expires_at=None,
            )
        else:
            call = lambda c: revoke_grant(
                c, actor=actor, grant_id=grant.id, reason="late"
            )

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=hold,
        call=call,
        meanwhile=lambda: _owner_sql(
            migrated_db,
            "DELETE FROM public.project_members WHERE project_id = %s AND user_id = %s",
            [w.project_id, w.other_user_id],
        ),
    )

    assert isinstance(result, PermissionDeniedError)


@pytest.mark.parametrize("level", ["REPEATABLE READ", "SERIALIZABLE"])
def test_the_gate_refuses_a_transaction_snapshot_that_hides_grant_uses(
    store_world: StoreWorld, level: str
) -> None:
    _in_tx(
        store_world,
        lambda c: _create_default_grant(
            c, store_world, limits=GrantLimits(total_max=1)
        ),
    )
    engine = create_sync(store_world.app_env)
    try:
        with engine.connect().execution_options(isolation_level=level) as conn:
            conn.execute(text("SELECT count(*) FROM permission_grant_uses"))
            used = _in_tx(store_world, lambda c: _authorize(c, store_world, "first"))
            assert used.verdict == PermissionVerdict.allow

            result = _authorize(conn, store_world, "second")

            assert result.verdict == PermissionVerdict.refuse
            assert result.reason == "unsupported_isolation_level"
    finally:
        engine.dispose()


def test_the_gate_refuses_an_autocommit_connection(store_world: StoreWorld) -> None:
    _in_tx(store_world, lambda c: _create_default_grant(c, store_world))
    engine = create_sync(store_world.app_env)
    try:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            result = _authorize(conn, store_world, "auto")
            assert result.verdict == PermissionVerdict.refuse
            assert result.reason == "unsupported_isolation_level"
            uses = conn.execute(text("SELECT count(*) FROM permission_grant_uses"))
            assert uses.scalar_one() == 0
    finally:
        engine.dispose()


@pytest.mark.parametrize("level", ["AUTOCOMMIT", "REPEATABLE READ"])
def test_store_changes_need_a_read_committed_transaction(
    store_world: StoreWorld, level: str
) -> None:
    w = store_world
    actor = _human_actor(w.owner_id)
    calls: list[Callable[[Connection], object]] = [
        lambda c: _create_default_grant(c, w),
        lambda c: widen_grant(
            c,
            actor=actor,
            grant_id=make_id("grant"),
            targets=(_DEFAULT_TARGET,),
            reason="r",
            limits=None,
            expires_at=None,
        ),
        lambda c: revoke_grant(c, actor=actor, grant_id=make_id("grant"), reason="r"),
        lambda c: decide_permission_request(
            c,
            actor=actor,
            request_id=make_id("permreq"),
            outcome="denied",
            reason="r",
        ),
        lambda c: mark_run_tainted(c, project_id=w.project_id, run_id=w.open_run_id),
        lambda c: inherit_parent_taint(
            c,
            project_id=w.project_id,
            child_run_id=w.open_run_id,
            parent_run_id=w.closed_run_id,
        ),
        lambda c: record_outside_action_outcome(
            c,
            project_id=w.project_id,
            outside_action_id=make_id("outact"),
            status="failed",
        ),
    ]
    engine = create_sync(w.app_env)
    try:
        for call in calls:
            with (
                engine.connect().execution_options(isolation_level=level) as conn,
                pytest.raises(RuntimeError, match="READ COMMITTED"),
            ):
                call(conn)
        with engine.begin() as conn:
            for table in ("permission_grants", "decisions", "audit_events"):
                count = conn.execute(text(f"SELECT count(*) FROM {table}"))
                assert count.scalar_one() == 0, table
    finally:
        engine.dispose()


def test_a_run_tainted_while_the_gate_waits_asks(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: mark_run_tainted(
            c, project_id=w.project_id, run_id=w.open_run_id
        ),
        call=lambda c: _authorize(c, w, "waited"),
    )

    assert isinstance(result, AuthorizationResult)
    assert (result.verdict, result.reason) == (PermissionVerdict.ask, "tainted_session")


def test_the_last_use_of_a_grant_goes_to_one_caller(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w, limits=GrantLimits(total_max=1)))

    second = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: _authorize(c, w, "first"),
        call=lambda c: _authorize(c, w, "second"),
    )

    assert isinstance(second, AuthorizationResult)
    assert (second.verdict, second.reason) == (
        PermissionVerdict.ask,
        "grant_limit_reached",
    )


@pytest.mark.parametrize("policy", [_ALLOW_POLICY, _ASK_POLICY])
def test_two_first_asks_share_one_request(
    store_world: StoreWorld, migrated_db: DbEnv, policy: object
) -> None:
    w = store_world
    first: list[AuthorizationResult] = []

    second = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: first.append(_authorize(c, w, "same", policy_engine=policy)),
        call=lambda c: _authorize(c, w, "same", policy_engine=policy),
    )

    assert isinstance(second, AuthorizationResult)
    assert first[0].verdict == second.verdict == PermissionVerdict.ask
    assert first[0].permission_request_id is not None
    assert second.permission_request_id == first[0].permission_request_id


def test_two_first_grants_of_a_scope_leave_one(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world

    second = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: _create_default_grant(c, w),
        call=lambda c: _create_default_grant(c, w),
    )

    assert isinstance(second, PermissionConflictError)


def test_a_use_is_dated_after_the_wait_for_the_grant(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    released: list[datetime] = []

    def note_time() -> None:
        with connect(migrated_db.superuser) as conn:
            row = conn.execute("SELECT clock_timestamp()").fetchone()
            assert row is not None
            released.append(row[0])

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=_advisory(f"perm_grant:{grant.id}"),
        call=lambda c: _authorize(c, w, "waited"),
        meanwhile=note_time,
    )

    assert isinstance(result, AuthorizationResult)
    used_at = _in_tx(
        w,
        lambda c: c.execute(
            text("SELECT used_at FROM permission_grant_uses")
        ).scalar_one(),
    )
    assert used_at >= released[0]


def test_a_revocation_waits_for_an_authorization_and_then_holds(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))

    revoked = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: _authorize(c, w, "before"),
        call=lambda c: revoke_grant(
            c, actor=_human_actor(w.owner_id), grant_id=grant.id, reason="stop"
        ),
    )

    assert isinstance(revoked, PermissionGrantRecord)
    after = _in_tx(w, lambda c: _authorize(c, w, "after"))
    assert (after.verdict, after.reason) == (PermissionVerdict.ask, "no_matching_grant")


@pytest.mark.parametrize("operation", ["authorize", "create", "widen", "approve"])
def test_a_binding_changed_while_waiting_stops_the_call(
    store_world: StoreWorld, migrated_db: DbEnv, operation: str
) -> None:
    w = store_world
    actor = _human_actor(w.owner_id)
    call: Callable[[Connection], object]
    if operation == "authorize":
        _in_tx(w, lambda c: _create_default_grant(c, w))
        call = lambda c: _authorize(c, w, "waited")
    elif operation == "create":
        call = lambda c: _create_default_grant(c, w)
    elif operation == "widen":
        grant = _in_tx(w, lambda c: _create_default_grant(c, w))
        call = lambda c: widen_grant(
            c,
            actor=actor,
            grant_id=grant.id,
            targets=(_OTHER_TARGET,),
            reason="late",
            limits=None,
            expires_at=None,
        )
    else:
        asked = _in_tx(w, lambda c: _authorize(c, w, "pending")).permission_request_id
        assert asked is not None
        call = lambda c: decide_permission_request(
            c, actor=actor, request_id=asked, outcome="approved", reason="late"
        )

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=lambda c: c.execute(
            text(
                "UPDATE project_integration_bindings SET access = 'read' WHERE id = :id"
            ),
            {"id": w.bot_binding_id},
        ),
        call=call,
    )

    if operation == "authorize":
        assert isinstance(result, AuthorizationResult)
        assert (result.verdict, result.reason) == (
            PermissionVerdict.refuse,
            "binding_read_only",
        )
    elif operation == "create":
        assert isinstance(result, PermissionValidationError)
    else:
        assert isinstance(result, PermissionConflictError)
        assert "no longer matches" in str(result)


@pytest.mark.parametrize("permission", ["grant", "approval"])
def test_outside_writes_locked_while_waiting_refuse(
    store_world: StoreWorld, migrated_db: DbEnv, permission: str
) -> None:
    w = store_world
    unlocked = [True]
    hold: Callable[[Connection], object]
    if permission == "grant":
        grant = _in_tx(w, lambda c: _create_default_grant(c, w))
        hold = _advisory(f"perm_grant:{grant.id}")
    else:
        hold = _lock_request(_approved_request(w, "waited"))

    def is_unlocked(_conn: Connection) -> bool:
        return unlocked[0]

    result = _call_while_waiting(
        w,
        migrated_db,
        hold=hold,
        call=lambda c: _authorize(c, w, "waited", require_unlocked=is_unlocked),
        meanwhile=lambda: unlocked.__setitem__(0, False),
    )

    assert isinstance(result, AuthorizationResult)
    assert (result.verdict, result.reason) == (
        PermissionVerdict.refuse,
        "restore_write_lock_active",
    )
    later = _in_tx(w, lambda c: _authorize(c, w, "waited"))
    assert (later.verdict, later.replayed) == (PermissionVerdict.allow, False)


@pytest.mark.parametrize("when", ["before", "while waiting"])
def test_nobody_acts_as_a_deactivated_person(
    store_world: StoreWorld, migrated_db: DbEnv, when: str
) -> None:
    w = store_world
    person = {
        "binding_id": w.person_binding_id,
        "account_id": w.person_account_id,
        "credential_id": w.person_credential_id,
    }
    grant = _in_tx(
        w,
        lambda c: _create_default_grant(
            c, w, actor=_human_actor(w.other_user_id), binding_id=w.person_binding_id
        ),
    )
    allowed = _in_tx(w, lambda c: _authorize(c, w, "active", **person))
    assert allowed.verdict == PermissionVerdict.allow

    def deactivate() -> None:
        _owner_sql(
            migrated_db,
            "UPDATE public.users SET is_active = false WHERE id = %s",
            [w.other_user_id],
        )

    result: object
    if when == "before":
        deactivate()
        result = _in_tx(w, lambda c: _authorize(c, w, "inactive", **person))
    else:
        result = _call_while_waiting(
            w,
            migrated_db,
            hold=_advisory(f"perm_grant:{grant.id}"),
            call=lambda c: _authorize(c, w, "inactive", **person),
            meanwhile=deactivate,
        )

    assert isinstance(result, AuthorizationResult)
    assert (result.verdict, result.reason) == (
        PermissionVerdict.refuse,
        "represented_user_inactive",
    )
    assert result.outside_action_status == "refused"


def test_a_revocation_is_dated_after_earlier_uses(
    store_world: StoreWorld,
) -> None:
    w = store_world
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))

    def revoke(conn: Connection) -> object:
        conn.execute(text("SELECT now()"))
        _in_tx(w, lambda c: _authorize(c, w, "before"))
        return revoke_grant(
            conn, actor=_human_actor(w.owner_id), grant_id=grant.id, reason="stop"
        )

    _in_tx(w, revoke)

    assert _in_tx(
        w,
        lambda c: c.execute(
            text(
                "SELECT g.revoked_at > u.used_at FROM permission_grants g"
                " JOIN permission_grant_uses u ON u.grant_id = g.id"
            )
        ).scalar_one(),
    )

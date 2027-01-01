"""Who may decide, what the gate compares, and what it hands to its hooks."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, override

import pytest
from _migration_support import DbEnv, connect
from psycopg.types.json import Jsonb
from sqlalchemy import Connection, text
from test_permissions_races import (
    _approved_request,
    _authorize,
    _in_tx,
    _owner_sql,
    _replica_sql,
    _revoke_credential,
)
from test_permissions_store import (  # noqa: F401 - ``store_world`` is a fixture
    _ALLOW_POLICY,
    _ASK_POLICY,
    _DEFAULT_TARGET,
    _DENY_POLICY,
    _OTHER_TARGET,
    _TOOL_FINGERPRINT,
    _TOOL_REF,
    StoreWorld,
    _bad_actors,
    _create_default_grant,
    _envelope_key,
    _human_actor,
    _ins,
    _make_pair,
    store_world,
)

from agent_director_db.ids import make_id
from agent_director_db.permissions import (
    MAX_GRANT_TARGETS,
    AuthorizationResult,
    GrantSpec,
    PermissionActor,
    PermissionConflictError,
    PermissionDeniedError,
    PermissionNotFoundError,
    PermissionValidationError,
    create_grant,
    decide_permission_request,
    inherit_parent_taint,
    mark_run_tainted,
    record_outside_action_outcome,
    revoke_grant,
    widen_grant,
)
from contracts.identity import (
    CapabilityCeiling,
    IdentitySurface,
    PlatformRole,
    ProjectRole,
)
from contracts.permissions import (
    ActionClass,
    CallerKind,
    GrantLimits,
    PermissionVerdict,
    PolicyDecision,
    PolicyEvaluationRequest,
    PolicyValidationResult,
    PolicyVerdict,
    SubjectKind,
    SuggestedGrantHint,
)

# ruff: noqa: F811 - tests take the imported fixture ``store_world``

_OBSERVER_CEILING = CapabilityCeiling(
    max_platform_role=PlatformRole.viewer, max_project_role=ProjectRole.observer
)


def _count(w: StoreWorld, table: str) -> int:
    return _in_tx(
        w, lambda c: c.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
    )


def _audit_types(w: StoreWorld, subject_id: str) -> list[str]:
    return _in_tx(
        w,
        lambda c: list(
            c.execute(
                text("SELECT event_type FROM audit_events WHERE subject_id = :id"),
                {"id": subject_id},
            ).scalars()
        ),
    )


def _ask(w: StoreWorld, key: str = "asked") -> str:
    asked = _in_tx(w, lambda c: _authorize(c, w, key, policy_engine=_ASK_POLICY))
    assert asked.permission_request_id is not None
    return asked.permission_request_id


def _expire(db: DbEnv, table: str, row_id: str) -> None:
    _replica_sql(
        db,
        f"UPDATE public.{table} SET created_at = now() - interval '2 hours',"
        " expires_at = now() - interval '1 hour' WHERE id = %s",
        [row_id],
    )


_ACTORS: dict[str, Callable[[StoreWorld], PermissionActor]] = {
    "member": lambda w: _human_actor(w.member_user_id),
    "observer": lambda w: _human_actor(w.observer_user_id),
    "low ceiling": lambda w: _human_actor(
        w.owner_id,
        surface=IdentitySurface.tailscale,
        ceiling=_OBSERVER_CEILING,
        identity_id=w.owner_identity_id,
    ),
    "identity of another user": lambda w: _human_actor(
        w.other_user_id, identity_id=w.cli_identity_id
    ),
}


@pytest.mark.parametrize("who", list(_ACTORS))
def test_actors_without_the_right_cannot_create_widen_or_decide(
    store_world: StoreWorld, who: str
) -> None:
    w = store_world
    actor = _ACTORS[who](w)
    request_id = _ask(w)
    with pytest.raises(PermissionDeniedError):
        _in_tx(w, lambda c: _create_default_grant(c, w, actor=actor))
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    with pytest.raises(PermissionDeniedError):
        _in_tx(
            w,
            lambda c: widen_grant(
                c,
                actor=actor,
                grant_id=grant.id,
                targets=(_OTHER_TARGET,),
                reason="r",
                limits=None,
                expires_at=None,
            ),
        )
    for outcome in ("approved", "denied"):
        with pytest.raises(PermissionDeniedError):
            _in_tx(
                w,
                partial(
                    decide_permission_request,
                    actor=actor,
                    request_id=request_id,
                    outcome=outcome,
                    reason="r",
                ),
            )
    assert _count(w, "permission_grants") == 1


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"arguments": {"job": "other"}}, "proposal_envelope_mismatch"),
        ({"target": _OTHER_TARGET}, "proposal_envelope_mismatch"),
        ({"tool_ref": "github/other@1"}, "proposal_envelope_mismatch"),
        ({"action_class": ActionClass.tracker_write}, "proposal_envelope_mismatch"),
        ({"run_id": "closed_run_id"}, "proposal_envelope_mismatch"),
        ({"binding_id": "person_binding_id"}, "proposal_envelope_mismatch"),
        ({"project_id": "other_project_id"}, "proposal_envelope_mismatch"),
        ({"caller_kind": CallerKind.agent}, "proposal_envelope_mismatch"),
        ({"account_id": "person_account_id"}, "account_mismatch"),
        ({"credential_id": "person_credential_id"}, "credential_mismatch"),
    ],
)
def test_an_envelope_that_differs_is_refused(
    store_world: StoreWorld, overrides: dict[str, Any], reason: str
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    overrides = {
        name: getattr(w, value) if name.endswith("_id") else value
        for name, value in overrides.items()
    }
    _, envelope, digest, _ = _make_pair(w, idempotency_key="differs", **overrides)

    result = _in_tx(
        w,
        lambda c: _authorize(
            c, w, "differs", envelope=envelope, envelope_sha256=digest
        ),
    )

    assert (result.verdict, result.reason) == (PermissionVerdict.refuse, reason)
    assert _count(w, "permission_grant_uses") == _count(w, "outside_actions") == 0


def test_an_envelope_stored_under_another_project_is_refused(
    store_world: StoreWorld,
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))

    result = _in_tx(
        w,
        lambda c: _authorize(
            c, w, "key", envelope_object_key=_envelope_key(w.other_project_id)
        ),
    )

    assert (result.verdict, result.reason) == (
        PermissionVerdict.refuse,
        "invalid_envelope_object_key",
    )


class _RecordingPolicy:
    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        self.calls: list[tuple[PolicyEvaluationRequest, bool]] = []

    def evaluate(
        self, request: PolicyEvaluationRequest, *, tainted: bool
    ) -> PolicyVerdict:
        self.calls.append((request, tainted))
        return PolicyVerdict(
            decision=self.decision, reason="because", remedy_notice={"hint": "ask Ann"}
        )

    def validate_toml(self, toml_source: str) -> PolicyValidationResult:
        return PolicyValidationResult(valid=True)


@pytest.mark.parametrize("tainted", [False, True])
@pytest.mark.parametrize("decision", list(PolicyDecision))
def test_the_hooks_see_the_action_and_the_notice_comes_back(
    store_world: StoreWorld, decision: PolicyDecision, tainted: bool
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    if tainted:
        _in_tx(
            w,
            lambda c: mark_run_tainted(
                c, project_id=w.project_id, run_id=w.open_run_id
            ),
        )
    policy = _RecordingPolicy(decision)
    seen: list[dict[str, str]] = []

    def checker(_conn: Connection, **kwargs: str) -> bool:
        seen.append(kwargs)
        return True

    result = _in_tx(
        w,
        lambda c: _authorize(c, w, "key", policy_engine=policy, tool_checker=checker),
    )

    request, saw_taint = policy.calls[0]
    assert len(policy.calls) == 1
    assert saw_taint is tainted
    assert request.run_id == w.open_run_id
    assert request.binding_id == w.bot_binding_id
    assert request.target == _DEFAULT_TARGET
    assert request.arguments == {"job": "build"}
    assert seen
    assert all(
        call
        == {
            "project_id": w.project_id,
            "binding_id": w.bot_binding_id,
            "tool_ref": _TOOL_REF,
            "tool_fingerprint": _TOOL_FINGERPRINT,
        }
        for call in seen
    )
    assert result.policy_remedy_notice == {"hint": "ask Ann"}
    expected = {
        PolicyDecision.deny: PermissionVerdict.refuse,
        PolicyDecision.ask: PermissionVerdict.ask,
        PolicyDecision.allow: (
            PermissionVerdict.ask if tainted else PermissionVerdict.allow
        ),
    }
    assert result.verdict == expected[decision]


def _fail(*_args: object, **_kwargs: object) -> bool:
    raise RuntimeError("unavailable")


class _FailingPolicy(_RecordingPolicy):
    @override
    def evaluate(
        self, request: PolicyEvaluationRequest, *, tainted: bool
    ) -> PolicyVerdict:
        raise RuntimeError("unavailable")


@pytest.mark.parametrize(
    ("broken", "reason"),
    [
        ({"tool_checker": _fail}, "tool_check_failed"),
        ({"tool_checker": None}, "tool_checker_missing"),
        ({"policy_engine": None}, "policy_engine_not_configured"),
        (
            {"policy_engine": _FailingPolicy(PolicyDecision.allow)},
            "policy_engine_error",
        ),
    ],
)
def test_an_approval_survives_a_hook_that_fails_once(
    store_world: StoreWorld, broken: dict[str, Any], reason: str
) -> None:
    w = store_world
    _approved_request(w, "approved")

    failed = _in_tx(w, lambda c: _authorize(c, w, "approved", **broken))
    retried = _in_tx(w, lambda c: _authorize(c, w, "approved"))

    assert (failed.verdict, failed.reason) == (PermissionVerdict.refuse, reason)
    assert (retried.verdict, retried.reason) == (
        PermissionVerdict.allow,
        "permission_request_consumed",
    )


def test_an_expired_grant_does_not_authorize_and_cannot_be_widened(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    grant = _in_tx(
        w,
        lambda c: _create_default_grant(
            c, w, expires_at=datetime.now(UTC) + timedelta(hours=1)
        ),
    )
    _expire(migrated_db, "permission_grants", grant.id)

    result = _in_tx(w, lambda c: _authorize(c, w, "late"))
    assert (result.verdict, result.reason) == (
        PermissionVerdict.ask,
        "no_matching_grant",
    )
    with pytest.raises(PermissionConflictError, match="expired"):
        _in_tx(w, lambda c: _widen(c, w, grant.id))

    _in_tx(w, lambda c: _create_default_grant(c, w))
    assert "permission_grant.expired_auto_revoked" in _audit_types(w, grant.id)


def _widen(conn: Connection, w: StoreWorld, grant_id: str, **overrides: Any) -> object:
    kwargs: dict[str, Any] = {
        "targets": (_OTHER_TARGET,),
        "limits": None,
        "expires_at": None,
        "reason": "r",
        **overrides,
    }
    return widen_grant(
        conn, actor=_human_actor(w.owner_id), grant_id=grant_id, **kwargs
    )


def _revoke(conn: Connection, w: StoreWorld, grant_id: str) -> object:
    return revoke_grant(
        conn, actor=_human_actor(w.owner_id), grant_id=grant_id, reason="r"
    )


def _decide(
    conn: Connection, w: StoreWorld, request_id: str, outcome: Any = "approved"
) -> object:
    return decide_permission_request(
        conn,
        actor=_human_actor(w.owner_id),
        request_id=request_id,
        outcome=outcome,
        reason="r",
    )


def test_revoked_and_imported_grants_cannot_change(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    _in_tx(w, lambda c: _revoke(c, w, grant.id))
    for change in (_widen, _revoke):
        with pytest.raises(PermissionConflictError, match="already revoked"):
            _in_tx(w, lambda c, change=change: change(c, w, grant.id))

    _mark_imported(migrated_db, "permission_grants", grant.id)
    for change in (_widen, _revoke):
        with pytest.raises(PermissionConflictError, match="imported"):
            _in_tx(w, lambda c, change=change: change(c, w, grant.id))
        with pytest.raises(PermissionNotFoundError):
            _in_tx(w, lambda c, change=change: change(c, w, make_id("grant")))


def test_requests_that_are_decided_expired_or_lost_their_credential_stay_closed(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    decided = _ask(w, "decided")
    _in_tx(w, lambda c: _decide(c, w, decided, "denied"))
    assert "permission_request.decided" in _audit_types(w, decided)
    with pytest.raises(PermissionConflictError, match="not pending"):
        _in_tx(w, lambda c: _decide(c, w, decided))

    expired = _ask(w, "expired")
    _expire(migrated_db, "permission_requests", expired)
    with pytest.raises(PermissionConflictError, match="expired"):
        _in_tx(w, lambda c: _decide(c, w, expired))

    orphaned = _ask(w, "orphaned")
    _revoke_credential(w, migrated_db)
    with pytest.raises(PermissionConflictError, match="credential"):
        _in_tx(w, lambda c: _decide(c, w, orphaned))
    _in_tx(w, lambda c: _decide(c, w, orphaned, "denied"))


@pytest.mark.parametrize(
    "overrides",
    [
        {"reason": ""},
        {"reason": "nul\x00"},
        {"targets": ()},
        {"targets": ("not a target",)},
        {"targets": (_DEFAULT_TARGET,) * (MAX_GRANT_TARGETS + 1)},
        {"expires_at": datetime(2020, 1, 1, tzinfo=UTC)},
        {"expires_at": datetime(2999, 1, 1)},
        {"allow_when_tainted": 1},
        {"limits": {"total_max": 1}},
    ],
)
def test_create_and_widen_reject_bad_input(
    store_world: StoreWorld, overrides: dict[str, Any]
) -> None:
    w = store_world
    with pytest.raises(PermissionValidationError):
        _in_tx(w, lambda c: _create_default_grant(c, w, **overrides))
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    with pytest.raises(PermissionValidationError):
        _in_tx(w, lambda c: _widen(c, w, grant.id, **overrides))
    assert _count(w, "permission_grants") == 1


@pytest.mark.parametrize(
    "overrides",
    [
        {"action_class": "no_such_class"},
        {"tool_ref": "no-version"},
        {"project_id": "nope"},
        {"binding_id": "nope"},
        {"binding_id": "read_binding_id"},
    ],
)
def test_create_rejects_a_bad_scope(
    store_world: StoreWorld, overrides: dict[str, Any]
) -> None:
    w = store_world
    scope: dict[str, Any] = {
        "project_id": w.project_id,
        "binding_id": w.bot_binding_id,
        "action_class": ActionClass.ci_rerun,
        "tool_ref": _TOOL_REF,
        **{name: getattr(w, str(value), value) for name, value in overrides.items()},
    }
    with pytest.raises(PermissionValidationError):
        _in_tx(
            w,
            lambda c: create_grant(
                c,
                actor=_human_actor(w.owner_id),
                targets=(_DEFAULT_TARGET,),
                reason="r",
                **scope,
            ),
        )


def test_a_grant_cannot_be_made_for_the_binding_of_another_project(
    store_world: StoreWorld,
) -> None:
    w = store_world
    with pytest.raises(PermissionNotFoundError):
        _in_tx(
            w,
            lambda c: create_grant(
                c,
                actor=_human_actor(w.platform_admin_id),
                project_id=w.other_project_id,
                binding_id=w.bot_binding_id,
                action_class=ActionClass.ci_rerun,
                tool_ref=_TOOL_REF,
                targets=(_DEFAULT_TARGET,),
                reason="r",
            ),
        )


def test_the_grant_of_one_project_does_not_serve_another(
    store_world: StoreWorld,
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    proposal, envelope, digest, object_key = _make_pair(
        w,
        project_id=w.other_project_id,
        run_id=w.other_project_run_id,
        idempotency_key="foreign",
    )

    result = _in_tx(
        w,
        lambda c: _authorize(
            c,
            w,
            "foreign",
            proposal=proposal,
            envelope=envelope,
            envelope_sha256=digest,
            envelope_object_key=object_key,
        ),
    )

    assert (result.verdict, result.reason) == (
        PermissionVerdict.refuse,
        "binding_not_found",
    )


@pytest.mark.parametrize("subject_ids", [None, {}, {"check_id": 7}, {"pr_id": "1"}])
def test_a_missing_or_bad_subject_id_is_refused_and_can_be_corrected(
    store_world: StoreWorld, subject_ids: Any
) -> None:
    w = store_world
    _in_tx(
        w,
        lambda c: _create_default_grant(
            c,
            w,
            limits=GrantLimits(per_subject_max=1, per_subject_kind=SubjectKind.check),
        ),
    )

    bad = _in_tx(w, lambda c: _authorize(c, w, "key", subject_ids=subject_ids))
    good = _in_tx(w, lambda c: _authorize(c, w, "key", subject_ids={"check_id": "7"}))

    assert (bad.verdict, bad.reason) == (PermissionVerdict.refuse, "invalid_subject_id")
    assert good.verdict == PermissionVerdict.allow


def test_taint_is_audited_and_needs_an_event_of_the_same_run(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    event_id = make_id("event")
    with connect(migrated_db.owner) as conn:
        _ins(
            conn,
            "run_events",
            {
                "id": event_id,
                "owner_id": w.owner_id,
                "project_id": w.project_id,
                "run_id": w.closed_run_id,
                "seq": 1,
                "event_type": "step_started",
                "payload": {},
            },
        )
    with pytest.raises(PermissionNotFoundError, match="source event"):
        _in_tx(
            w,
            lambda c: mark_run_tainted(
                c,
                project_id=w.project_id,
                run_id=w.open_run_id,
                source_event_id=event_id,
            ),
        )
    _in_tx(
        w, lambda c: mark_run_tainted(c, project_id=w.project_id, run_id=w.open_run_id)
    )
    assert _audit_types(w, w.open_run_id) == ["run.tainted"]


def test_taint_never_moves_the_last_change_of_a_run_back(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    _replica_sql(
        migrated_db,
        "UPDATE public.runs SET updated_at = now() + interval '1 hour' WHERE id = %s",
        [w.open_run_id],
    )

    def updated_at(conn: Connection) -> datetime:
        return conn.execute(
            text("SELECT updated_at FROM runs WHERE id = :id"), {"id": w.open_run_id}
        ).scalar_one()

    before = _in_tx(w, updated_at)
    _in_tx(
        w, lambda c: mark_run_tainted(c, project_id=w.project_id, run_id=w.open_run_id)
    )
    assert _in_tx(w, updated_at) == before


@pytest.mark.parametrize(
    "changed", [{"step_key": "step-2"}, {"envelope_object_key": "other.json"}]
)
def test_a_changed_call_does_not_replay_an_allowed_one(
    store_world: StoreWorld, changed: dict[str, str]
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    assert _in_tx(w, lambda c: _authorize(c, w, "key")).verdict == "allow"

    def again(conn: Connection) -> AuthorizationResult:
        if "step_key" in changed:
            proposal, *_ = _make_pair(
                w, idempotency_key="key", step_key=changed["step_key"]
            )
            return _authorize(conn, w, "key", proposal=proposal)
        object_key = _envelope_key(w.project_id, changed["envelope_object_key"])
        return _authorize(conn, w, "key", envelope_object_key=object_key)

    result = _in_tx(w, again)

    assert (result.verdict, result.reason) == (
        PermissionVerdict.refuse,
        "idempotency_key_conflict",
    )


def test_a_pending_request_covers_one_stored_envelope(store_world: StoreWorld) -> None:
    w = store_world
    _ask(w, "key")

    result = _in_tx(
        w,
        lambda c: _authorize(
            c,
            w,
            "key",
            envelope_object_key=_envelope_key(w.project_id, "other.json"),
        ),
    )

    assert (result.verdict, result.reason) == (
        PermissionVerdict.refuse,
        "permission_request_mismatch",
    )


def _bad_sql(conn: Connection, /, **_arguments: str) -> bool:
    conn.execute(text("SELECT 1 / 0"))
    return True


@pytest.mark.parametrize(
    ("hook", "reason"),
    [
        ("tool_checker", "tool_check_failed"),
        ("require_unlocked", "restore_lock_check_failed"),
    ],
)
def test_a_database_error_in_a_hook_leaves_the_transaction_usable(
    store_world: StoreWorld, hook: str, reason: str
) -> None:
    w = store_world

    def call(conn: Connection) -> tuple[AuthorizationResult, int]:
        result = _authorize(conn, w, "key", **{hook: _bad_sql})
        return result, conn.execute(text("SELECT 1")).scalar_one()

    result, usable = _in_tx(w, call)

    assert (result.verdict, result.reason) == (PermissionVerdict.refuse, reason)
    assert usable == 1


def test_break_glass_does_not_let_a_project_admin_revoke(
    store_world: StoreWorld,
) -> None:
    w = store_world
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    actor = _human_actor(w.owner_id, surface=IdentitySurface.break_glass)
    with pytest.raises(PermissionDeniedError):
        _in_tx(w, lambda c: revoke_grant(c, actor=actor, grant_id=grant.id, reason="r"))
    assert _in_tx(w, lambda c: _authorize(c, w, "key")).verdict == "allow"


def test_an_account_outside_the_areas_of_the_project_gets_no_permission(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    request_id = _ask(w)
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    _replica_sql(
        migrated_db,
        "DELETE FROM public.project_areas WHERE project_id = %s AND area_id = %s",
        [w.project_id, w.area_id],
    )
    attempts: list[Callable[[Connection], object]] = [
        lambda c: _create_default_grant(c, w),
        lambda c: _widen(c, w, grant.id),
        lambda c: _decide(c, w, request_id),
    ]
    for attempt in attempts:
        with pytest.raises(PermissionDeniedError):
            _in_tx(w, attempt)
    _in_tx(w, lambda c: _decide(c, w, request_id, "denied"))


def test_an_approval_replaces_an_expired_grant(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    request_id = _ask(w)
    old = _in_tx(
        w,
        lambda c: _create_default_grant(
            c, w, expires_at=datetime.now(UTC) + timedelta(hours=1)
        ),
    )
    _expire(migrated_db, "permission_grants", old.id)

    decided = _in_tx(
        w,
        lambda c: decide_permission_request(
            c,
            actor=_human_actor(w.owner_id),
            request_id=request_id,
            outcome="approved",
            reason="always",
            create_ongoing_grant=GrantSpec(
                targets=(_DEFAULT_TARGET,),
                limits=None,
                expires_at=None,
            ),
        ),
    )

    assert decided.grant is not None
    assert decided.grant.supersedes_grant_id is None
    reason = _in_tx(
        w,
        lambda c: c.execute(
            text("SELECT revoke_reason FROM permission_grants WHERE id = :id"),
            {"id": old.id},
        ).scalar_one(),
    )
    assert reason == "expired"


def _mark_imported(db: DbEnv, table: str, row_id: str) -> None:
    _replica_sql(
        db,
        f"UPDATE public.{table} SET origin = 'import', import_batch_id = %s,"
        " imported_at = now() WHERE id = %s",
        [make_id("import"), row_id],
    )


def test_imported_rows_authorize_nothing_and_cannot_change(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    request_id = _ask(w, "asked")
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    action_id = _in_tx(w, lambda c: _authorize(c, w, "used")).outside_action_id
    assert action_id is not None
    _mark_imported(migrated_db, "permission_requests", request_id)
    _mark_imported(migrated_db, "permission_grants", grant.id)
    _mark_imported(migrated_db, "outside_actions", action_id)

    result = _in_tx(w, lambda c: _authorize(c, w, "new"))

    assert (result.verdict, result.reason) == (
        PermissionVerdict.ask,
        "no_matching_grant",
    )
    with pytest.raises(PermissionConflictError, match="imported"):
        _in_tx(w, lambda c: _decide(c, w, request_id))
    with pytest.raises(PermissionConflictError, match="imported"):
        _in_tx(
            w,
            lambda c: record_outside_action_outcome(
                c,
                project_id=w.project_id,
                outside_action_id=action_id,
                status="succeeded",
            ),
        )


def test_taint_is_not_inherited_from_another_project(store_world: StoreWorld) -> None:
    w = store_world
    with pytest.raises(PermissionNotFoundError, match="parent run"):
        _in_tx(
            w,
            lambda c: inherit_parent_taint(
                c,
                project_id=w.project_id,
                child_run_id=w.open_run_id,
                parent_run_id=w.other_project_run_id,
            ),
        )


def test_a_grant_with_unreadable_targets_can_still_be_revoked(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    grant = _in_tx(store_world, lambda c: _create_default_grant(c, store_world))
    _replica_sql(
        migrated_db,
        "UPDATE public.permission_grants SET targets = %s WHERE id = %s",
        [Jsonb([{"bad": "shape"}]), grant.id],
    )

    revoked = _in_tx(
        store_world,
        lambda c: revoke_grant(
            c,
            actor=_human_actor(store_world.owner_id),
            grant_id=grant.id,
            reason="stop",
        ),
    )

    assert revoked.revoke_reason == "user_revoked"
    assert revoked.targets == ()


def test_another_run_with_the_same_key_cannot_use_the_grant_use(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    other_run = make_id("run")
    _owner_sql(
        migrated_db,
        "INSERT INTO public.runs (id, owner_id, project_id, temporal_workflow_id,"
        " temporal_run_id, status) VALUES (%s, %s, %s, 'wf-b', 'tr-b', 'running')",
        [other_run, w.owner_id, w.project_id],
    )
    first = _in_tx(w, lambda c: _authorize(c, w, "shared"))
    second = _in_tx(w, lambda c: _authorize(c, w, "shared", run_id=other_run))

    assert first.verdict == PermissionVerdict.allow
    assert second.verdict == PermissionVerdict.refuse
    assert second.reason == "idempotency_key_conflict"
    assert second.grant_use_id is None


def _ledger(w: StoreWorld, key: str) -> tuple[str, str | None, str | None] | None:
    def read(conn: Connection) -> tuple[str, str | None, str | None] | None:
        row = conn.execute(
            text(
                "SELECT status, error_code, permission_request_id FROM outside_actions"
                " WHERE idempotency_key = :key"
            ),
            {"key": key},
        ).first()
        return None if row is None else (row[0], row[1], row[2])

    return _in_tx(w, read)


def _request_status(w: StoreWorld, request_id: str) -> str:
    return _in_tx(
        w,
        lambda c: c.execute(
            text("SELECT status FROM permission_requests WHERE id = :id"),
            {"id": request_id},
        ).scalar_one(),
    )


_FINAL_REFUSALS: list[tuple[dict[str, Any], str]] = [
    ({"policy_engine": _DENY_POLICY}, "policy_denied"),
    ({"tool_checker": lambda _conn, **_: False}, "tool_not_active"),
]


@pytest.mark.parametrize(("refusing", "error_code"), _FINAL_REFUSALS)
def test_a_refusal_for_another_envelope_leaves_the_approval_usable(
    store_world: StoreWorld, refusing: dict[str, Any], error_code: str
) -> None:
    w = store_world
    _approved_request(w, "key")

    other = _in_tx(
        w, lambda c: _authorize(c, w, "key", target=_OTHER_TARGET, **refusing)
    )
    assert other.verdict == PermissionVerdict.refuse
    assert _ledger(w, "key") is None, error_code

    assert _in_tx(w, lambda c: _authorize(c, w, "key")).verdict == "allow"


@pytest.mark.parametrize(
    ("approved", "closed"), [(False, "cancelled"), (True, "expired")]
)
@pytest.mark.parametrize(("refusing", "error_code"), _FINAL_REFUSALS)
def test_a_final_refusal_closes_the_request_of_the_action(
    store_world: StoreWorld,
    refusing: dict[str, Any],
    error_code: str,
    approved: bool,
    closed: str,
) -> None:
    w = store_world
    request_id = _approved_request(w, "key") if approved else _ask(w, "key")

    refused = _in_tx(w, lambda c: _authorize(c, w, "key", **refusing))

    assert refused.permission_request_id == request_id
    assert _ledger(w, "key") == ("refused", error_code, request_id)
    assert _request_status(w, request_id) == closed
    with pytest.raises(PermissionConflictError, match="not pending"):
        _in_tx(w, lambda c: _decide(c, w, request_id))


def test_every_other_final_refusal_is_recorded(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world

    def refused(key: str, error_code: str) -> None:
        result = _in_tx(w, lambda c: _authorize(c, w, key))
        assert result.outside_action_status == "refused", error_code
        row = _ledger(w, key)
        assert row is not None
        assert row[:2] == ("refused", error_code)

    for status in ("denied", "cancelled"):
        request_id = _ask(w, status)
        if status == "denied":
            _in_tx(w, partial(_decide, w=w, request_id=request_id, outcome="denied"))
        else:
            _replica_sql(
                migrated_db,
                "UPDATE public.permission_requests SET status = %s WHERE id = %s",
                [status, request_id],
            )
        refused(status, f"request_{status}")
    _expire(migrated_db, "permission_requests", _ask(w, "expired"))
    refused("expired", "request_expired")
    _mark_imported(migrated_db, "permission_requests", _ask(w, "imported"))
    refused("imported", "request_imported")

    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    _replica_sql(
        migrated_db,
        "UPDATE public.permission_grants SET targets = %s WHERE id = %s",
        [Jsonb([{"bad": "shape"}]), grant.id],
    )
    refused("targets", "invalid_grant_targets")
    _replica_sql(
        migrated_db,
        "DELETE FROM public.project_areas WHERE project_id = %s AND area_id = %s",
        [w.project_id, w.area_id],
    )
    refused("area", "area_not_allowed")
    _revoke_credential(w, migrated_db)
    refused("credential", "credential_revoked")


def test_an_archived_project_acts_again_after_it_is_restored(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    _owner_sql(
        migrated_db,
        "UPDATE public.projects SET state = 'archived', archived_at = now()"
        " WHERE id = %s",
        [w.project_id],
    )
    archived = _in_tx(w, lambda c: _authorize(c, w, "key"))
    _owner_sql(
        migrated_db,
        "UPDATE public.projects SET state = 'active', archived_at = NULL WHERE id = %s",
        [w.project_id],
    )

    assert (archived.verdict, archived.reason) == (
        PermissionVerdict.refuse,
        "project_archived",
    )
    assert _in_tx(w, lambda c: _authorize(c, w, "key")).verdict == "allow"


def test_failures_are_logged_without_their_message(
    store_world: StoreWorld, caplog: pytest.LogCaptureFixture
) -> None:
    w = store_world

    def secret_error(*_args: object, **_kwargs: object) -> bool:
        raise LookupError("secret-value")

    with caplog.at_level("WARNING", logger="agent_director_db.permissions"):
        _in_tx(w, lambda c: _authorize(c, w, "a", tool_checker=secret_error))
        _in_tx(w, lambda c: _authorize(c, w, "b", require_unlocked=_bad_sql))

    assert "tool_check_failed (LookupError, SQLSTATE None)" in caplog.text
    assert "restore_lock_check_failed (DataError, SQLSTATE 22012)" in caplog.text
    assert "secret-value" not in caplog.text


def test_prose_cannot_be_allowed_for_a_tainted_run(store_world: StoreWorld) -> None:
    w = store_world
    with pytest.raises(PermissionValidationError):
        _in_tx(
            w,
            lambda c: _create_default_grant(
                c, w, action_class=ActionClass.tracker_write, allow_when_tainted=True
            ),
        )


def test_decide_rejects_bad_input(store_world: StoreWorld) -> None:
    w = store_world
    request_id = _ask(w)
    spec = GrantSpec(targets=(_DEFAULT_TARGET,), limits=None, expires_at=None)
    with pytest.raises(PermissionValidationError):
        _in_tx(w, lambda c: _decide(c, w, request_id, "maybe"))
    with pytest.raises(PermissionValidationError):
        _in_tx(
            w,
            lambda c: decide_permission_request(
                c,
                actor=_human_actor(w.owner_id),
                request_id=request_id,
                outcome="denied",
                reason="r",
                create_ongoing_grant=spec,
            ),
        )
    with pytest.raises(PermissionNotFoundError):
        _in_tx(w, lambda c: _decide(c, w, make_id("permreq")))


def test_the_suggestion_of_an_agent_reaches_the_request(
    store_world: StoreWorld,
) -> None:
    w = store_world
    proposal, *_ = _make_pair(w, idempotency_key="key")
    hint = SuggestedGrantHint(
        action_class=ActionClass.ci_rerun,
        tool_ref=_TOOL_REF,
        targets=(_DEFAULT_TARGET,),
        rationale="flaky job",
    )
    proposal = proposal.model_copy(update={"suggested_grant": hint})

    asked = _in_tx(w, lambda c: _authorize(c, w, "key", proposal=proposal))

    stored = _in_tx(
        w,
        lambda c: c.execute(
            text("SELECT suggested_grant FROM permission_requests WHERE id = :id"),
            {"id": asked.permission_request_id},
        ).scalar_one(),
    )
    assert stored["rationale"] == "flaky job"


def test_actors_that_are_not_verified_humans_cannot_revoke(
    store_world: StoreWorld,
) -> None:
    w = store_world
    grant = _in_tx(w, lambda c: _create_default_grant(c, w))
    for actor in _bad_actors(w):
        with pytest.raises(PermissionDeniedError):
            _in_tx(
                w,
                partial(revoke_grant, actor=actor, grant_id=grant.id, reason="r"),
            )


def test_a_binding_that_waits_for_its_account_or_credential_cannot_be_used(
    store_world: StoreWorld, migrated_db: DbEnv
) -> None:
    w = store_world
    _in_tx(w, lambda c: _create_default_grant(c, w))
    for missing in ("credential_id = NULL", "account_id = NULL"):
        _owner_sql(
            migrated_db,
            f"UPDATE public.project_integration_bindings SET {missing} WHERE id = %s",
            [w.bot_binding_id],
        )
        result = _in_tx(w, lambda c: _authorize(c, w, "key"))
        assert (result.verdict, result.reason) == (
            PermissionVerdict.refuse,
            "binding_account_missing",
        )
    with pytest.raises(PermissionValidationError, match="no outside account"):
        _in_tx(w, lambda c: _create_default_grant(c, w))

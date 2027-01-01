"""Who may decide, what the gate compares, and what it hands to its hooks."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, override

import pytest
from _migration_support import DbEnv, connect, run_sql
from sqlalchemy import Connection, text
from test_permissions_races import _approved_request, _authorize, _in_tx
from test_permissions_store import (  # noqa: F401 - ``store_world`` is a fixture
    _ALLOW_POLICY,
    _ASK_POLICY,
    _DEFAULT_TARGET,
    _OTHER_TARGET,
    _TOOL_FINGERPRINT,
    _TOOL_REF,
    StoreWorld,
    _create_default_grant,
    _envelope_key,
    _human_actor,
    _ins,
    _make_pair,
    store_world,
)

from agent_director_db.ids import make_id
from agent_director_db.permissions import (
    PermissionActor,
    PermissionConflictError,
    PermissionDeniedError,
    PermissionNotFoundError,
    PermissionValidationError,
    create_grant,
    decide_permission_request,
    mark_run_tainted,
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
    GrantLimits,
    PermissionVerdict,
    PolicyDecision,
    PolicyEvaluationRequest,
    PolicyValidationResult,
    PolicyVerdict,
    SubjectKind,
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
    with connect(db.superuser, autocommit=False) as conn:
        run_sql(conn, "SET LOCAL session_replication_role = 'replica'")
        run_sql(
            conn,
            f"UPDATE public.{table} SET created_at = now() - interval '2 hours',"
            " expires_at = now() - interval '1 hour' WHERE id = %s",
            [row_id],
        )
        conn.commit()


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
                c, actor=actor, grant_id=grant.id, targets=(_OTHER_TARGET,), reason="r"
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
        name: getattr(w, value) if name in ("account_id", "credential_id") else value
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
    kwargs: dict[str, Any] = {"targets": (_OTHER_TARGET,), "reason": "r", **overrides}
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

    with connect(migrated_db.superuser, autocommit=False) as conn:
        run_sql(conn, "SET LOCAL session_replication_role = 'replica'")
        run_sql(
            conn,
            "UPDATE public.permission_grants SET origin = 'import',"
            " import_batch_id = %s, imported_at = now() WHERE id = %s",
            [make_id("import"), grant.id],
        )
        conn.commit()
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
    with connect(migrated_db.owner) as conn:
        run_sql(
            conn,
            "UPDATE public.credentials SET revoked_at = now() WHERE id = %s",
            [w.credential_id],
        )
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
    with connect(migrated_db.superuser, autocommit=False) as conn:
        run_sql(conn, "SET LOCAL session_replication_role = 'replica'")
        run_sql(
            conn,
            "UPDATE public.runs SET updated_at = now() + interval '1 hour'"
            " WHERE id = %s",
            [w.open_run_id],
        )
        conn.commit()

    def updated_at(conn: Connection) -> datetime:
        return conn.execute(
            text("SELECT updated_at FROM runs WHERE id = :id"), {"id": w.open_run_id}
        ).scalar_one()

    before = _in_tx(w, updated_at)
    _in_tx(
        w, lambda c: mark_run_tainted(c, project_id=w.project_id, run_id=w.open_run_id)
    )
    assert _in_tx(w, updated_at) == before

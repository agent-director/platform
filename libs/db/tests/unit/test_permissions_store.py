"""Tests for ``agent_director_db.permissions`` store and atomic gate.

Every permission store operation executes through the real ``platform_app`` role
(``migrated_db.app``), and negative/taint-inheritance checks also exercise
``platform_worker`` (``migrated_db.worker``). The database owner role
(``migrated_db.owner``) is used only to seed test fixtures and to plant corrupt
or imported rows that ``platform_app`` triggers intentionally reject.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from _migration_support import DbEnv, connect, run_sql
from psycopg.types.json import Jsonb
from sqlalchemy import Connection, text
from sqlalchemy.exc import ProgrammingError

from agent_director_db import permissions as perm_mod
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.permissions import (
    GrantSpec,
    PermissionActor,
    PermissionConflictError,
    PermissionDeniedError,
    PermissionNotFoundError,
    PermissionValidationError,
    authorize_outside_action,
    create_grant,
    decide_permission_request,
    inherit_parent_taint,
    mark_run_tainted,
    record_outside_action_outcome,
    revoke_grant,
    target_matches,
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
    ActionProposal,
    CallerKind,
    FrozenActionEnvelope,
    GrantLimits,
    PermissionVerdict,
    PolicyDecision,
    PolicyEvaluationRequest,
    PolicyValidationResult,
    PolicyVerdict,
    SubjectKind,
    TargetRef,
    hash_action_envelope,
)

_TOOL_REF = "github/rerun@1"
_TOOL_FINGERPRINT = "a" * 64
_DEFAULT_TARGET = TargetRef(
    provider="github",
    resource_kind="repo",
    external_resource_id="agent-director/platform",
)
_OTHER_TARGET = TargetRef(
    provider="github",
    resource_kind="repo",
    external_resource_id="agent-director/other",
)
_ADMIN_CEILING = CapabilityCeiling(
    max_platform_role=PlatformRole.admin,
    max_project_role=ProjectRole.admin,
)


class _StaticPolicyEngine:
    """Test PolicyEngine returning a fixed decision."""

    def __init__(self, decision: PolicyDecision, reason: str = "policy_result") -> None:
        self._decision = decision
        self._reason = reason

    def evaluate(
        self, request: PolicyEvaluationRequest, *, tainted: bool
    ) -> PolicyVerdict:
        return PolicyVerdict(decision=self._decision, reason=self._reason)

    def validate_toml(self, toml_source: str) -> PolicyValidationResult:
        return PolicyValidationResult(valid=True)


_ALLOW_POLICY = _StaticPolicyEngine(PolicyDecision.allow, "allowed")
_ASK_POLICY = _StaticPolicyEngine(PolicyDecision.ask, "needs_human")
_DENY_POLICY = _StaticPolicyEngine(PolicyDecision.deny, "blocked")


def _unlocked(_conn: Connection) -> bool:
    return True


def _tool_active(
    _conn: Connection,
    *,
    project_id: str,
    binding_id: str,
    tool_ref: str,
    tool_fingerprint: str,
) -> bool:
    return True


@dataclass(frozen=True)
class StoreWorld:
    owner_env: Mapping[str, str]
    app_env: Mapping[str, str]
    worker_env: Mapping[str, str]
    owner_id: str
    other_user_id: str
    member_user_id: str
    observer_user_id: str
    platform_admin_id: str
    inactive_user_id: str
    owner_identity_id: str
    unverified_identity_id: str
    cli_identity_id: str
    project_id: str
    other_project_id: str
    area_id: str
    other_area_id: str
    bot_account_id: str
    person_account_id: str
    other_area_account_id: str
    credential_id: str
    person_credential_id: str
    other_area_credential_id: str
    bot_binding_id: str
    read_binding_id: str
    person_binding_id: str
    other_area_binding_id: str
    open_run_id: str
    closed_run_id: str
    other_project_run_id: str


def _ins(conn: Any, table: str, row: Mapping[str, object]) -> str:
    cols = ", ".join(f'"{c}"' for c in row)
    marks = ", ".join(["%s"] * len(row))
    vals = [Jsonb(v) if isinstance(v, (dict, list)) else v for v in row.values()]
    run_sql(conn, f'INSERT INTO public."{table}" ({cols}) VALUES ({marks})', vals)
    return str(row.get("id", ""))


def _envelope_key(project_id: str, name: str = "env-1.json") -> str:
    return f"envelopes/{project_id}/{name}"


def _make_pair(
    w: StoreWorld,
    *,
    project_id: str | None = None,
    run_id: str | None = None,
    binding_id: str | None = None,
    account_id: str | None = None,
    credential_id: str | None = None,
    action_class: ActionClass = ActionClass.ci_rerun,
    tool_ref: str = _TOOL_REF,
    target: TargetRef = _DEFAULT_TARGET,
    arguments: Mapping[str, Any] | None = None,
    idempotency_key: str = "idem-1",
    step_key: str | None = "step-1",
    caller_kind: CallerKind = CallerKind.workflow_step,
    tool_fingerprint: str = _TOOL_FINGERPRINT,
) -> tuple[ActionProposal, FrozenActionEnvelope, str, str]:
    pid = w.project_id if project_id is None else project_id
    rid = w.open_run_id if run_id is None else run_id
    bid = w.bot_binding_id if binding_id is None else binding_id
    aid = w.bot_account_id if account_id is None else account_id
    cid = w.credential_id if credential_id is None else credential_id
    args = dict(arguments) if arguments is not None else {"job": "build"}
    proposal = ActionProposal(
        project_id=pid,
        run_id=rid,
        binding_id=bid,
        caller_kind=caller_kind,
        action_class=action_class,
        tool_ref=tool_ref,
        target=target,
        arguments=args,
        idempotency_key=idempotency_key,
        step_key=step_key,
    )
    envelope = FrozenActionEnvelope(
        project_id=pid,
        run_id=rid,
        binding_id=bid,
        account_id=aid,
        credential_id=cid,
        caller_kind=caller_kind,
        action_class=action_class,
        tool_ref=tool_ref,
        tool_fingerprint=tool_fingerprint,
        target=target,
        arguments=args,
    )
    digest = hash_action_envelope(envelope)
    return proposal, envelope, digest, _envelope_key(pid, f"{idempotency_key}.json")


def _human_actor(
    user_id: str,
    *,
    surface: IdentitySurface = IdentitySurface.cli,
    verified: bool = True,
    ceiling: CapabilityCeiling | None = None,
    identity_id: str | None = None,
) -> PermissionActor:
    return PermissionActor(
        actor_kind="human",
        user_id=user_id,
        surface=surface,
        verified=verified,
        capability_ceiling=ceiling,
        identity_id=identity_id,
    )


@pytest.fixture
def store_world(migrated_db: DbEnv) -> StoreWorld:
    now = datetime.now(UTC)
    with connect(migrated_db.owner, autocommit=False) as conn:
        owner_id = _ins(
            conn,
            "users",
            {
                "id": make_id("user"),
                "login": "alice",
                "display_name": "Alice",
                "platform_role": "viewer",
            },
        )
        other_user_id = _ins(
            conn,
            "users",
            {
                "id": make_id("user"),
                "login": "bob",
                "display_name": "Bob",
                "platform_role": "viewer",
            },
        )
        member_user_id = _ins(
            conn,
            "users",
            {
                "id": make_id("user"),
                "login": "carol",
                "display_name": "Carol",
                "platform_role": "viewer",
            },
        )
        observer_user_id = _ins(
            conn,
            "users",
            {
                "id": make_id("user"),
                "login": "dave",
                "display_name": "Dave",
                "platform_role": "viewer",
            },
        )
        platform_admin_id = _ins(
            conn,
            "users",
            {
                "id": make_id("user"),
                "login": "eve",
                "display_name": "Eve",
                "platform_role": "admin",
            },
        )
        inactive_user_id = _ins(
            conn,
            "users",
            {
                "id": make_id("user"),
                "login": "frank",
                "display_name": "Frank",
                "is_active": False,
                "platform_role": "admin",
            },
        )
        owner_identity_id = _ins(
            conn,
            "user_identities",
            {
                "id": make_id("ident"),
                "owner_id": owner_id,
                "user_id": owner_id,
                "surface": "tailscale",
                "external_id": "alice@example.ts.net",
                "tailnet": "example.ts.net",
                "verified_at": now - timedelta(hours=1),
            },
        )
        unverified_identity_id = _ins(
            conn,
            "user_identities",
            {
                "id": make_id("ident"),
                "owner_id": owner_id,
                "user_id": owner_id,
                "surface": "cli",
                "external_id": "alice-unverified",
                "verified_at": None,
            },
        )
        cli_identity_id = _ins(
            conn,
            "user_identities",
            {
                "id": make_id("ident"),
                "owner_id": owner_id,
                "user_id": owner_id,
                "surface": "cli",
                "external_id": "alice-cli",
                "verified_at": now - timedelta(hours=1),
            },
        )
        project_id = _ins(
            conn,
            "projects",
            {
                "id": make_id("project"),
                "owner_id": owner_id,
                "slug": "alpha",
                "name": "Alpha",
            },
        )
        other_project_id = _ins(
            conn,
            "projects",
            {
                "id": make_id("project"),
                "owner_id": owner_id,
                "slug": "beta",
                "name": "Beta",
            },
        )
        for uid, role in (
            (owner_id, "admin"),
            (other_user_id, "admin"),
            (member_user_id, "member"),
            (observer_user_id, "observer"),
            (inactive_user_id, "admin"),
        ):
            _ins(
                conn,
                "project_members",
                {
                    "owner_id": owner_id,
                    "project_id": project_id,
                    "user_id": uid,
                    "role": role,
                },
            )
        integration_id = _ins(
            conn,
            "integrations",
            {
                "id": make_id("integ"),
                "owner_id": owner_id,
                "slug": "github",
                "name": "GitHub",
                "kind": "platform_mcp",
                "provider": "github",
                "transport": {"kind": "http", "url": "https://api.github.test/"},
            },
        )
        area_id = _ins(
            conn,
            "data_areas",
            {
                "id": make_id("area"),
                "owner_id": owner_id,
                "slug": "work",
                "name": "Work",
            },
        )
        other_area_id = _ins(
            conn,
            "data_areas",
            {
                "id": make_id("area"),
                "owner_id": owner_id,
                "slug": "secret-area",
                "name": "Secret",
            },
        )
        _ins(
            conn,
            "project_areas",
            {"owner_id": owner_id, "project_id": project_id, "area_id": area_id},
        )
        _ins(
            conn,
            "project_areas",
            {"owner_id": owner_id, "project_id": project_id, "area_id": other_area_id},
        )
        _ins(
            conn,
            "project_areas",
            {"owner_id": owner_id, "project_id": other_project_id, "area_id": area_id},
        )
        bot_account_id = _ins(
            conn,
            "outside_accounts",
            {
                "id": make_id("acct"),
                "owner_id": owner_id,
                "slug": "gh-bot",
                "name": "GH Bot",
                "provider": "github",
                "kind": "bot",
                "area_id": area_id,
            },
        )
        person_account_id = _ins(
            conn,
            "outside_accounts",
            {
                "id": make_id("acct"),
                "owner_id": owner_id,
                "slug": "gh-bob",
                "name": "GH Bob",
                "provider": "github",
                "kind": "person",
                "represents_user_id": other_user_id,
                "area_id": area_id,
            },
        )
        other_area_account_id = _ins(
            conn,
            "outside_accounts",
            {
                "id": make_id("acct"),
                "owner_id": owner_id,
                "slug": "gh-other-area",
                "name": "GH Other Area",
                "provider": "github",
                "kind": "bot",
                "area_id": other_area_id,
            },
        )
        credential_id = _ins(
            conn,
            "credentials",
            {
                "id": make_id("cred"),
                "owner_id": owner_id,
                "project_id": project_id,
                "slug": "bot-cred",
                "scope": "project",
                "credential_type": "api_token",
                "account_id": bot_account_id,
            },
        )
        person_credential_id = _ins(
            conn,
            "credentials",
            {
                "id": make_id("cred"),
                "owner_id": owner_id,
                "project_id": project_id,
                "slug": "person-cred",
                "scope": "project",
                "credential_type": "api_token",
                "account_id": person_account_id,
            },
        )
        other_area_credential_id = _ins(
            conn,
            "credentials",
            {
                "id": make_id("cred"),
                "owner_id": owner_id,
                "project_id": project_id,
                "slug": "other-area-cred",
                "scope": "project",
                "credential_type": "api_token",
                "account_id": other_area_account_id,
            },
        )
        bot_binding_id = _ins(
            conn,
            "project_integration_bindings",
            {
                "id": make_id("binding"),
                "owner_id": owner_id,
                "project_id": project_id,
                "integration_id": integration_id,
                "name": "gh-change",
                "access": "change",
                "account_id": bot_account_id,
                "credential_id": credential_id,
            },
        )
        read_binding_id = _ins(
            conn,
            "project_integration_bindings",
            {
                "id": make_id("binding"),
                "owner_id": owner_id,
                "project_id": project_id,
                "integration_id": integration_id,
                "name": "gh-read",
                "access": "read",
                "account_id": bot_account_id,
                "credential_id": credential_id,
            },
        )
        person_binding_id = _ins(
            conn,
            "project_integration_bindings",
            {
                "id": make_id("binding"),
                "owner_id": owner_id,
                "project_id": project_id,
                "integration_id": integration_id,
                "name": "gh-person",
                "access": "change",
                "account_id": person_account_id,
                "credential_id": person_credential_id,
            },
        )
        other_area_binding_id = _ins(
            conn,
            "project_integration_bindings",
            {
                "id": make_id("binding"),
                "owner_id": owner_id,
                "project_id": project_id,
                "integration_id": integration_id,
                "name": "gh-other-area",
                "access": "change",
                "account_id": other_area_account_id,
                "credential_id": other_area_credential_id,
            },
        )
        open_run_id = _ins(
            conn,
            "runs",
            {
                "id": make_id("run"),
                "owner_id": owner_id,
                "project_id": project_id,
                "temporal_workflow_id": "wf-open",
                "temporal_run_id": "tr-open",
                "status": "running",
            },
        )
        closed_run_id = _ins(
            conn,
            "runs",
            {
                "id": make_id("run"),
                "owner_id": owner_id,
                "project_id": project_id,
                "temporal_workflow_id": "wf-closed",
                "temporal_run_id": "tr-closed",
                "status": "succeeded",
                "ended_at": now - timedelta(minutes=5),
            },
        )
        other_project_run_id = _ins(
            conn,
            "runs",
            {
                "id": make_id("run"),
                "owner_id": owner_id,
                "project_id": other_project_id,
                "temporal_workflow_id": "wf-other",
                "temporal_run_id": "tr-other",
                "status": "running",
            },
        )
        conn.commit()
    return StoreWorld(
        owner_env=migrated_db.owner,
        app_env=migrated_db.app,
        worker_env=migrated_db.worker,
        owner_id=owner_id,
        other_user_id=other_user_id,
        member_user_id=member_user_id,
        observer_user_id=observer_user_id,
        platform_admin_id=platform_admin_id,
        inactive_user_id=inactive_user_id,
        owner_identity_id=owner_identity_id,
        unverified_identity_id=unverified_identity_id,
        cli_identity_id=cli_identity_id,
        project_id=project_id,
        other_project_id=other_project_id,
        area_id=area_id,
        other_area_id=other_area_id,
        bot_account_id=bot_account_id,
        person_account_id=person_account_id,
        other_area_account_id=other_area_account_id,
        credential_id=credential_id,
        person_credential_id=person_credential_id,
        other_area_credential_id=other_area_credential_id,
        bot_binding_id=bot_binding_id,
        read_binding_id=read_binding_id,
        person_binding_id=person_binding_id,
        other_area_binding_id=other_area_binding_id,
        open_run_id=open_run_id,
        closed_run_id=closed_run_id,
        other_project_run_id=other_project_run_id,
    )


def _create_default_grant(
    conn: Connection,
    w: StoreWorld,
    *,
    actor: PermissionActor | None = None,
    binding_id: str | None = None,
    action_class: ActionClass = ActionClass.ci_rerun,
    targets: tuple[TargetRef, ...] = (_DEFAULT_TARGET,),
    allow_when_tainted: bool = False,
    limits: GrantLimits | None = None,
    expires_at: datetime | None = None,
    reason: str = "allow ci reruns",
) -> perm_mod.PermissionGrantRecord:
    return create_grant(
        conn,
        actor=actor or _human_actor(w.owner_id, identity_id=w.cli_identity_id),
        project_id=w.project_id,
        binding_id=w.bot_binding_id if binding_id is None else binding_id,
        action_class=action_class,
        tool_ref=_TOOL_REF,
        targets=targets,
        allow_when_tainted=allow_when_tainted,
        limits=limits,
        expires_at=expires_at,
        reason=reason,
    )


# ---------------------------------------------------------------------------
# 1. Grant lifecycle tests
# ---------------------------------------------------------------------------


def test_grant_lifecycle_create_happy_path_and_immutable_audit(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            grant = _create_default_grant(conn, store_world)
            assert grant.account_id == store_world.bot_account_id
            assert grant.origin == "native"
            assert grant.revoked_at is None
            assert grant.targets == (_DEFAULT_TARGET,)

            decision_row = (
                conn.execute(
                    text(
                        "SELECT outcome, decision_kind, actor_user_id FROM decisions WHERE id = :id"
                    ),
                    {"id": grant.grant_decision_id},
                )
                .mappings()
                .one()
            )
            assert decision_row["outcome"] == "approved"
            assert decision_row["decision_kind"] == "permission"
            assert decision_row["actor_user_id"] == store_world.owner_id

            audit_row = (
                conn.execute(
                    text(
                        "SELECT event_type, actor_identity_id, details FROM audit_events WHERE subject_id = :id"
                    ),
                    {"id": grant.id},
                )
                .mappings()
                .one()
            )
            assert audit_row["event_type"] == "permission_grant.created"
            assert audit_row["actor_identity_id"] == store_world.cli_identity_id
            assert audit_row["details"]["decision_id"] == grant.grant_decision_id

        with engine.begin() as conn, pytest.raises(ProgrammingError):
            conn.execute(
                text("UPDATE decisions SET reason = 'tampered' WHERE id = :id"),
                {"id": grant.grant_decision_id},
            )
    finally:
        engine.dispose()


def test_grant_lifecycle_duplicate_active_raises_conflict(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(conn, store_world)
        with engine.begin() as conn, pytest.raises(PermissionConflictError):
            _create_default_grant(conn, store_world)
    finally:
        engine.dispose()


def test_grant_lifecycle_create_auto_revokes_expired_grant(
    store_world: StoreWorld,
) -> None:
    old_gid = make_id("grant")
    old_did = make_id("decision")
    past_created = datetime.now(UTC) - timedelta(hours=2)
    past_expires = datetime.now(UTC) - timedelta(hours=1)
    with connect(store_world.owner_env, autocommit=False) as conn:
        _ins(
            conn,
            "decisions",
            {
                "id": old_did,
                "owner_id": store_world.owner_id,
                "project_id": store_world.project_id,
                "decision_kind": "permission",
                "subject_type": "permission_grants",
                "subject_id": old_gid,
                "outcome": "approved",
                "reason": "expired grant",
                "actor_kind": "human",
                "actor_user_id": store_world.owner_id,
                "surface": "cli",
            },
        )
        _ins(
            conn,
            "permission_grants",
            {
                "id": old_gid,
                "owner_id": store_world.owner_id,
                "project_id": store_world.project_id,
                "binding_id": store_world.bot_binding_id,
                "account_id": store_world.bot_account_id,
                "action_class": "ci_rerun",
                "tool_ref": _TOOL_REF,
                "targets": [_DEFAULT_TARGET.model_dump(mode="json")],
                "allow_when_tainted": False,
                "expires_at": past_expires,
                "granted_by_user_id": store_world.owner_id,
                "grant_decision_id": old_did,
                "created_at": past_created,
            },
        )
        conn.commit()

    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            new_grant = _create_default_grant(conn, store_world)
            old_row = (
                conn.execute(
                    text(
                        "SELECT revoked_at, revoke_reason FROM permission_grants WHERE id = :id"
                    ),
                    {"id": old_gid},
                )
                .mappings()
                .one()
            )
            assert old_row["revoked_at"] is not None
            assert old_row["revoke_reason"] == "expired"
            assert new_grant.id != old_gid
            assert new_grant.revoked_at is None
    finally:
        engine.dispose()


def test_grant_lifecycle_widen_supersedes_atomically(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            original = _create_default_grant(conn, store_world)
            new_expiry = datetime.now(UTC) + timedelta(days=7)
            widened = widen_grant(
                conn,
                actor=_human_actor(store_world.owner_id),
                grant_id=original.id,
                targets=(_DEFAULT_TARGET, _OTHER_TARGET),
                limits=GrantLimits(total_max=10),
                expires_at=new_expiry,
                reason="add second repo",
            )
            assert widened.supersedes_grant_id == original.id
            assert widened.targets == (_DEFAULT_TARGET, _OTHER_TARGET)
            assert widened.total_max == 10
            assert widened.expires_at is not None

            old_row = (
                conn.execute(
                    text(
                        "SELECT revoked_at, revoke_reason FROM permission_grants WHERE id = :id"
                    ),
                    {"id": original.id},
                )
                .mappings()
                .one()
            )
            assert old_row["revoked_at"] is not None
            assert old_row["revoke_reason"] == "superseded"

            audit_types = set(
                conn.execute(
                    text(
                        "SELECT event_type FROM audit_events WHERE subject_id IN (:old, :new)"
                    ),
                    {"old": original.id, "new": widened.id},
                )
                .scalars()
                .all()
            )
            assert {
                "permission_grant.widened",
                "permission_grant.revoked",
            } <= audit_types
    finally:
        engine.dispose()


def test_grant_lifecycle_revoke_takes_effect_immediately(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            grant = _create_default_grant(conn, store_world)
        with engine.begin() as conn:
            p1, e1, h1, k1 = _make_pair(store_world, idempotency_key="before-revoke")
            r1 = authorize_outside_action(
                conn,
                proposal=p1,
                envelope=e1,
                envelope_sha256=h1,
                envelope_object_key=k1,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r1.verdict == PermissionVerdict.allow

        with engine.begin() as conn:
            revoked = revoke_grant(
                conn,
                actor=_human_actor(store_world.owner_id),
                grant_id=grant.id,
                reason="no longer needed",
            )
            assert revoked.revoked_at is not None
            assert revoked.revoke_reason == "user_revoked"

        with engine.begin() as conn:
            p2, e2, h2, k2 = _make_pair(store_world, idempotency_key="after-revoke")
            r2 = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r2.verdict == PermissionVerdict.ask
            assert r2.reason == "no_matching_grant"
    finally:
        engine.dispose()


def test_grant_lifecycle_person_account_rules(store_world: StoreWorld) -> None:
    engine = create_sync(store_world.app_env)
    try:
        # Other project admin cannot grant on bob's person account.
        with engine.begin() as conn, pytest.raises(PermissionDeniedError):
            _create_default_grant(
                conn,
                store_world,
                actor=_human_actor(store_world.owner_id),
                binding_id=store_world.person_binding_id,
            )
        # Represented user (bob) cannot set allow_when_tainted=True on person account.
        with engine.begin() as conn, pytest.raises(PermissionDeniedError):
            _create_default_grant(
                conn,
                store_world,
                actor=_human_actor(store_world.other_user_id),
                binding_id=store_world.person_binding_id,
                allow_when_tainted=True,
            )
        # Represented user succeeds with expires_at=None.
        with engine.begin() as conn:
            grant = _create_default_grant(
                conn,
                store_world,
                actor=_human_actor(store_world.other_user_id),
                binding_id=store_world.person_binding_id,
                expires_at=None,
            )
            assert grant.account_id == store_world.person_account_id
            assert grant.expires_at is None
    finally:
        engine.dispose()


def test_grant_lifecycle_decide_permission_request_approve_deny_and_ongoing(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            p1, e1, h1, k1 = _make_pair(store_world, idempotency_key="req-deny")
            ask1 = authorize_outside_action(
                conn,
                proposal=p1,
                envelope=e1,
                envelope_sha256=h1,
                envelope_object_key=k1,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask1.verdict == PermissionVerdict.ask
            assert ask1.permission_request_id is not None

            denied = decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=ask1.permission_request_id,
                outcome="denied",
                reason="nope",
            )
            assert denied.request.status == "denied"
            assert denied.grant is None

        with engine.begin() as conn:
            p2, e2, h2, k2 = _make_pair(store_world, idempotency_key="req-grant-fresh")
            ask2 = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask2.permission_request_id is not None
            res2 = decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=ask2.permission_request_id,
                outcome="approved",
                reason="grant it",
                create_ongoing_grant=GrantSpec(targets=(_DEFAULT_TARGET,)),
            )
            assert res2.request.status == "approved"
            assert res2.grant is not None
            first_grant_id = res2.grant.id

        with engine.begin() as conn:
            p3, e3, h3, k3 = _make_pair(
                store_world, target=_OTHER_TARGET, idempotency_key="req-grant-super"
            )
            ask3 = authorize_outside_action(
                conn,
                proposal=p3,
                envelope=e3,
                envelope_sha256=h3,
                envelope_object_key=k3,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask3.permission_request_id is not None
            res3 = decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=ask3.permission_request_id,
                outcome="approved",
                reason="widen via request",
                create_ongoing_grant=GrantSpec(
                    targets=(_DEFAULT_TARGET, _OTHER_TARGET)
                ),
            )
            assert res3.grant is not None
            assert res3.grant.supersedes_grant_id == first_grant_id

        with engine.begin() as conn:
            pp, ep, hp, kp = _make_pair(
                store_world,
                binding_id=store_world.person_binding_id,
                account_id=store_world.person_account_id,
                credential_id=store_world.person_credential_id,
                idempotency_key="req-person",
            )
            ask_p = authorize_outside_action(
                conn,
                proposal=pp,
                envelope=ep,
                envelope_sha256=hp,
                envelope_object_key=kp,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask_p.permission_request_id is not None
            with pytest.raises(PermissionDeniedError):
                decide_permission_request(
                    conn,
                    actor=_human_actor(store_world.owner_id),
                    request_id=ask_p.permission_request_id,
                    outcome="approved",
                    reason="not bob",
                )

        strict_req_id = make_id("permreq")
        with connect(store_world.owner_env, autocommit=False) as oconn:
            _ins(
                oconn,
                "permission_requests",
                {
                    "id": strict_req_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "run_id": store_world.open_run_id,
                    "binding_id": store_world.bot_binding_id,
                    "account_id": store_world.bot_account_id,
                    "credential_id": store_world.credential_id,
                    "action_class": "code_publish",
                    "tool_ref": _TOOL_REF,
                    "target": _DEFAULT_TARGET.model_dump(mode="json"),
                    "envelope_sha256": "b" * 64,
                    "envelope_object_key": _envelope_key(
                        store_world.project_id, "strict.json"
                    ),
                    "idempotency_key": "req-strict",
                    "reason": "no_matching_grant",
                    "status": "pending",
                    "expires_at": datetime.now(UTC) + timedelta(hours=1),
                },
            )
            oconn.commit()
        with engine.begin() as conn, pytest.raises(PermissionValidationError):
            decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=strict_req_id,
                outcome="approved",
                reason="cannot grant strictly gated",
                create_ongoing_grant=GrantSpec(targets=(_DEFAULT_TARGET,)),
            )
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 2. Actor authority tests
# ---------------------------------------------------------------------------


def _bad_actors(w: StoreWorld) -> list[PermissionActor]:
    return [
        PermissionActor(
            "virtual_developer", w.owner_id, IdentitySurface.cli, verified=True
        ),
        PermissionActor("agent", w.owner_id, IdentitySurface.cli, verified=True),
        PermissionActor("system", w.owner_id, IdentitySurface.cli, verified=True),
        PermissionActor("human", w.owner_id, "api", verified=True),
        PermissionActor("human", w.owner_id, IdentitySurface.cli, verified=False),
        PermissionActor(
            "human", w.inactive_user_id, IdentitySurface.cli, verified=True
        ),
        PermissionActor(
            "human",
            w.owner_id,
            IdentitySurface.cli,
            verified=True,
            identity_id=w.unverified_identity_id,
        ),
        PermissionActor(
            "human",
            w.owner_id,
            IdentitySurface.cli,
            verified=True,
            identity_id=w.owner_identity_id,
        ),
        PermissionActor("human", w.owner_id, IdentitySurface.tailscale, verified=True),
        PermissionActor(
            "human", w.owner_id, IdentitySurface.break_glass, verified=True
        ),
    ]


def test_authority_rejects_invalid_actors_on_create_widen_decide(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            grant = _create_default_grant(conn, store_world)
            p, e, h, k = _make_pair(
                store_world, target=_OTHER_TARGET, idempotency_key="auth-req"
            )
            ask = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask.permission_request_id is not None
            req_id = ask.permission_request_id

        for bad_actor in _bad_actors(store_world):
            with engine.begin() as conn, pytest.raises(PermissionDeniedError):
                create_grant(
                    conn,
                    actor=bad_actor,
                    project_id=store_world.project_id,
                    binding_id=store_world.bot_binding_id,
                    action_class=ActionClass.tracker_write,
                    tool_ref="github/comment@1",
                    targets=(_DEFAULT_TARGET,),
                    reason="should fail",
                )
            with engine.begin() as conn, pytest.raises(PermissionDeniedError):
                widen_grant(
                    conn,
                    actor=bad_actor,
                    grant_id=grant.id,
                    targets=(_DEFAULT_TARGET, _OTHER_TARGET),
                    reason="should fail",
                )
            with engine.begin() as conn, pytest.raises(PermissionDeniedError):
                decide_permission_request(
                    conn,
                    actor=bad_actor,
                    request_id=req_id,
                    outcome="approved",
                    reason="should fail",
                )
    finally:
        engine.dispose()


def test_authority_revoke_grant_rules(store_world: StoreWorld) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            g_member = _create_default_grant(conn, store_world)
        with connect(store_world.owner_env, autocommit=False) as oconn:
            gid_by_member = make_id("grant")
            did = make_id("decision")
            _ins(
                oconn,
                "decisions",
                {
                    "id": did,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "decision_kind": "permission",
                    "subject_type": "permission_grants",
                    "subject_id": gid_by_member,
                    "outcome": "approved",
                    "reason": "seeded",
                    "actor_kind": "human",
                    "actor_user_id": store_world.member_user_id,
                    "surface": "cli",
                },
            )
            _ins(
                oconn,
                "permission_grants",
                {
                    "id": gid_by_member,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "binding_id": store_world.bot_binding_id,
                    "account_id": store_world.bot_account_id,
                    "action_class": "tracker_write",
                    "tool_ref": "github/issue@1",
                    "targets": [_DEFAULT_TARGET.model_dump(mode="json")],
                    "allow_when_tainted": False,
                    "granted_by_user_id": store_world.member_user_id,
                    "grant_decision_id": did,
                },
            )
            oconn.commit()

        # Unrelated member cannot revoke owner's grant.
        with engine.begin() as conn, pytest.raises(PermissionDeniedError):
            revoke_grant(
                conn,
                actor=_human_actor(store_world.member_user_id),
                grant_id=g_member.id,
                reason="not mine",
            )
        # Member who is granted_by_user_id succeeds.
        with engine.begin() as conn:
            res = revoke_grant(
                conn,
                actor=_human_actor(store_world.member_user_id),
                grant_id=gid_by_member,
                reason="my grant",
            )
            assert res.revoked_at is not None

        # Observer who is granted_by_user_id is rejected.
        gid_by_obs = make_id("grant")
        did_obs = make_id("decision")
        with connect(store_world.owner_env, autocommit=False) as oconn:
            _ins(
                oconn,
                "decisions",
                {
                    "id": did_obs,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "decision_kind": "permission",
                    "subject_type": "permission_grants",
                    "subject_id": gid_by_obs,
                    "outcome": "approved",
                    "reason": "seeded",
                    "actor_kind": "human",
                    "actor_user_id": store_world.observer_user_id,
                    "surface": "cli",
                },
            )
            _ins(
                oconn,
                "permission_grants",
                {
                    "id": gid_by_obs,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "binding_id": store_world.bot_binding_id,
                    "account_id": store_world.bot_account_id,
                    "action_class": "tracker_write",
                    "tool_ref": "github/issue@2",
                    "targets": [_DEFAULT_TARGET.model_dump(mode="json")],
                    "allow_when_tainted": False,
                    "granted_by_user_id": store_world.observer_user_id,
                    "grant_decision_id": did_obs,
                },
            )
            oconn.commit()
        with engine.begin() as conn, pytest.raises(PermissionDeniedError):
            revoke_grant(
                conn,
                actor=_human_actor(store_world.observer_user_id),
                grant_id=gid_by_obs,
                reason="observer",
            )

        # Removed non-member who is represents_user_id is rejected.
        with engine.begin() as conn:
            g_person = _create_default_grant(
                conn,
                store_world,
                actor=_human_actor(store_world.other_user_id),
                binding_id=store_world.person_binding_id,
            )
        with connect(store_world.owner_env, autocommit=False) as oconn:
            run_sql(
                oconn,
                "DELETE FROM project_members WHERE project_id = %s AND user_id = %s",
                [store_world.project_id, store_world.other_user_id],
            )
            oconn.commit()
        with engine.begin() as conn, pytest.raises(PermissionDeniedError):
            revoke_grant(
                conn,
                actor=_human_actor(store_world.other_user_id),
                grant_id=g_person.id,
                reason="removed member",
            )
        with connect(store_world.owner_env, autocommit=False) as oconn:
            _ins(
                oconn,
                "project_members",
                {
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "user_id": store_world.other_user_id,
                    "role": "member",
                },
            )
            oconn.commit()
        with engine.begin() as conn:
            rev_person = revoke_grant(
                conn,
                actor=_human_actor(store_world.other_user_id),
                grant_id=g_person.id,
                reason="represented member",
            )
            assert rev_person.revoked_at is not None

        # Platform admin via break_glass succeeds.
        with engine.begin() as conn:
            rev_bg = revoke_grant(
                conn,
                actor=_human_actor(
                    store_world.platform_admin_id,
                    surface=IdentitySurface.break_glass,
                ),
                grant_id=g_member.id,
                reason="emergency revoke",
            )
            assert rev_bg.revoked_at is not None

        # Project admin via tailscale with valid ceiling succeeds.
        with engine.begin() as conn:
            rev_ts = revoke_grant(
                conn,
                actor=_human_actor(
                    store_world.owner_id,
                    surface=IdentitySurface.tailscale,
                    ceiling=_ADMIN_CEILING,
                    identity_id=store_world.owner_identity_id,
                ),
                grant_id=gid_by_obs,
                reason="admin cleanup",
            )
            assert rev_ts.revoked_at is not None
    finally:
        engine.dispose()


# ---------------------------------------------------------------------------
# 3. Taint tracking tests
# ---------------------------------------------------------------------------


def test_taint_mark_monotonic_and_cross_project_validation(
    store_world: StoreWorld,
) -> None:
    good_event_id = make_id("event")
    other_event_id = make_id("event")
    with connect(store_world.owner_env, autocommit=False) as oconn:
        _ins(
            oconn,
            "run_events",
            {
                "id": good_event_id,
                "owner_id": store_world.owner_id,
                "project_id": store_world.project_id,
                "run_id": store_world.open_run_id,
                "seq": 1,
                "event_type": "step_started",
                "payload": {},
            },
        )
        _ins(
            oconn,
            "run_events",
            {
                "id": other_event_id,
                "owner_id": store_world.owner_id,
                "project_id": store_world.other_project_id,
                "run_id": store_world.other_project_run_id,
                "seq": 1,
                "event_type": "step_started",
                "payload": {},
            },
        )
        oconn.commit()

    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn, pytest.raises(PermissionNotFoundError):
            mark_run_tainted(
                conn,
                project_id=store_world.project_id,
                run_id=store_world.open_run_id,
                source_event_id=other_event_id,
            )
        with engine.begin() as conn, pytest.raises(PermissionNotFoundError):
            mark_run_tainted(
                conn,
                project_id=store_world.other_project_id,
                run_id=store_world.open_run_id,
            )
        with engine.begin() as conn:
            first_ts = mark_run_tainted(
                conn,
                project_id=store_world.project_id,
                run_id=store_world.open_run_id,
                source_event_id=good_event_id,
            )
            second_ts = mark_run_tainted(
                conn,
                project_id=store_world.project_id,
                run_id=store_world.open_run_id,
            )
            assert second_ts == first_ts
    finally:
        engine.dispose()


def test_taint_child_inheritance_via_worker_and_gate_behavior(
    store_world: StoreWorld,
) -> None:
    app_engine = create_sync(store_world.app_env)
    worker_engine = create_sync(store_world.worker_env)
    try:
        # Insert child run as platform_worker BEFORE tainting parent to exercise
        # inherit_parent_taint's UPDATE + run.taint_inherited audit path.
        early_child_id = make_id("run")
        with worker_engine.begin() as wconn:
            wconn.execute(
                text(
                    "INSERT INTO runs "
                    "(id, owner_id, project_id, parent_run_id, temporal_workflow_id, temporal_run_id, status) "
                    "VALUES (:id, :owner_id, :project_id, :parent_id, 'wf-early', 'tr-early', 'running')"
                ),
                {
                    "id": early_child_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "parent_id": store_world.open_run_id,
                },
            )

        with app_engine.begin() as conn:
            # Untainted parent returns None and does not write audit event.
            assert (
                inherit_parent_taint(
                    conn,
                    project_id=store_world.project_id,
                    child_run_id=early_child_id,
                    parent_run_id=store_world.open_run_id,
                )
                is None
            )
            with pytest.raises(PermissionValidationError):
                inherit_parent_taint(
                    conn,
                    project_id=store_world.project_id,
                    child_run_id=early_child_id,
                    parent_run_id=early_child_id,
                )
            parent_taint = mark_run_tainted(
                conn,
                project_id=store_world.project_id,
                run_id=store_world.open_run_id,
            )
            inherited_taint = inherit_parent_taint(
                conn,
                project_id=store_world.project_id,
                child_run_id=early_child_id,
                parent_run_id=store_world.open_run_id,
            )
            assert inherited_taint == parent_taint
            audit_count = conn.execute(
                text(
                    "SELECT count(*) FROM audit_events"
                    " WHERE event_type = 'run.taint_inherited'"
                    " AND subject_id = :cid"
                ),
                {"cid": early_child_id},
            ).scalar_one()
            assert audit_count == 1
            grant = _create_default_grant(conn, store_world, allow_when_tainted=False)

        # Insert child run as platform_worker AFTER parent taint; trigger auto-inherits.
        child_run_id = make_id("run")
        with worker_engine.begin() as wconn:
            wconn.execute(
                text(
                    "INSERT INTO runs "
                    "(id, owner_id, project_id, parent_run_id, temporal_workflow_id, temporal_run_id, status) "
                    "VALUES (:id, :owner_id, :project_id, :parent_id, 'wf-child', 'tr-child', 'running')"
                ),
                {
                    "id": child_run_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "parent_id": store_world.open_run_id,
                },
            )
            child_taint = wconn.execute(
                text("SELECT tainted_at FROM runs WHERE id = :id"),
                {"id": child_run_id},
            ).scalar_one()
            assert child_taint == parent_taint

        with app_engine.begin() as conn:
            assert (
                inherit_parent_taint(
                    conn,
                    project_id=store_world.project_id,
                    child_run_id=child_run_id,
                    parent_run_id=store_world.open_run_id,
                )
                == parent_taint
            )
            with pytest.raises(PermissionValidationError):
                inherit_parent_taint(
                    conn,
                    project_id=store_world.project_id,
                    child_run_id=child_run_id,
                    parent_run_id=store_world.closed_run_id,
                )

            p1, e1, h1, k1 = _make_pair(
                store_world, run_id=child_run_id, idempotency_key="tainted-deny"
            )
            r1 = authorize_outside_action(
                conn,
                proposal=p1,
                envelope=e1,
                envelope_sha256=h1,
                envelope_object_key=k1,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r1.verdict == PermissionVerdict.ask
            assert r1.reason == "tainted_session"

            widen_grant(
                conn,
                actor=_human_actor(store_world.owner_id),
                grant_id=grant.id,
                targets=(_DEFAULT_TARGET,),
                allow_when_tainted=True,
                reason="ci_rerun is safe when tainted",
            )
            p2, e2, h2, k2 = _make_pair(
                store_world, run_id=child_run_id, idempotency_key="tainted-allow"
            )
            r2 = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r2.verdict == PermissionVerdict.allow
    finally:
        app_engine.dispose()
        worker_engine.dispose()


# ---------------------------------------------------------------------------
# 4. Atomic gate & fail-closed tests
# ---------------------------------------------------------------------------


def test_authorize_target_matches_is_strict_and_ignores_display_label() -> None:
    base = TargetRef(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/repo",
        display_label="Old Label",
        path_segments=("a", "b"),
    )
    same_diff_label = TargetRef(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/repo",
        display_label="New Label",
        path_segments=("a", "b"),
    )
    diff_provider = TargetRef(
        provider="gitlab",
        resource_kind="repo",
        external_resource_id="org/repo",
        path_segments=("a", "b"),
    )
    diff_kind = TargetRef(
        provider="github",
        resource_kind="issue",
        external_resource_id="org/repo",
        path_segments=("a", "b"),
    )
    diff_id = TargetRef(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/other",
        path_segments=("a", "b"),
    )
    wildcard_glob = TargetRef.model_construct(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/*",
        display_label=None,
        path_segments=("a", "b"),
    )
    wildcard_like = TargetRef.model_construct(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/%",
        display_label=None,
        path_segments=("a", "b"),
    )
    diff_path_prefix = TargetRef(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/repo",
        path_segments=("a",),
    )
    diff_path_order = TargetRef(
        provider="github",
        resource_kind="repo",
        external_resource_id="org/repo",
        path_segments=("b", "a"),
    )
    assert target_matches(base, same_diff_label) is True
    for other in (
        diff_provider,
        diff_kind,
        diff_id,
        wildcard_glob,
        wildcard_like,
        diff_path_prefix,
        diff_path_order,
    ):
        assert target_matches(base, other) is False
        assert target_matches(other, base) is False
    bad_val: Any = "not-a-target"
    assert target_matches(base, bad_val) is False
    assert target_matches(bad_val, base) is False


def test_authorize_missing_or_failing_hooks_fail_closed(
    store_world: StoreWorld,
) -> None:
    def _boom(*_args: Any, **_kwargs: Any) -> bool:
        raise RuntimeError("hook failed")

    def _ret(val: Any) -> Any:
        def _fn(*_args: Any, **_kwargs: Any) -> Any:
            return val

        return _fn

    engine = create_sync(store_world.app_env)
    try:
        p, e, h, k = _make_pair(store_world, idempotency_key="hook-check")
        lock_cases: list[tuple[Any, str]] = [
            (None, "restore_lock_hook_missing"),
            (_boom, "restore_lock_check_failed"),
            (_ret(False), "restore_write_lock_active"),
            (_ret("yes"), "restore_write_lock_active"),
            (_ret(1), "restore_write_lock_active"),
            (_ret(0), "restore_write_lock_active"),
            (_ret(None), "restore_write_lock_active"),
            (_ret(object()), "restore_write_lock_active"),
        ]
        for hook, expected_reason in lock_cases:
            with engine.begin() as conn:
                res = authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=hook,
                    tool_checker=_tool_active,
                )
                assert res.verdict == PermissionVerdict.refuse
                assert res.reason == expected_reason
                assert res.outside_action_id is None
                count = conn.execute(
                    text("SELECT count(*) FROM outside_actions")
                ).scalar_one()
                assert count == 0

        tool_cases: list[tuple[Any, str]] = [
            (None, "tool_checker_missing"),
            (_boom, "tool_check_failed"),
            (_ret(False), "tool_not_active"),
            (_ret("yes"), "tool_not_active"),
            (_ret(1), "tool_not_active"),
            (_ret(0), "tool_not_active"),
            (_ret(None), "tool_not_active"),
            (_ret(object()), "tool_not_active"),
        ]
        for idx, (checker, expected_reason) in enumerate(tool_cases):
            with engine.begin() as conn:
                pi, ei, hi, ki = _make_pair(store_world, idempotency_key=f"tool-{idx}")
                res = authorize_outside_action(
                    conn,
                    proposal=pi,
                    envelope=ei,
                    envelope_sha256=hi,
                    envelope_object_key=ki,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=checker,
                )
                assert res.verdict == PermissionVerdict.refuse
                assert res.reason == expected_reason
                assert res.outside_action_status == "refused"
    finally:
        engine.dispose()


def test_authorize_policy_default_deny_and_ask_flow(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(conn, store_world)

        with engine.begin() as conn:
            p0, e0, h0, k0 = _make_pair(store_world, idempotency_key="pol-none")
            r0 = authorize_outside_action(
                conn,
                proposal=p0,
                envelope=e0,
                envelope_sha256=h0,
                envelope_object_key=k0,
                policy_engine=None,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r0.verdict == PermissionVerdict.refuse
            assert r0.reason != ""
            assert r0.outside_action_status == "refused"
            assert r0.outside_action_id is not None
            assert (
                conn.execute(
                    text("SELECT error_code FROM outside_actions WHERE id = :id"),
                    {"id": r0.outside_action_id},
                ).scalar_one()
                == "policy_denied"
            )

        with engine.begin() as conn:
            p1, e1, h1, k1 = _make_pair(store_world, idempotency_key="pol-deny")
            r1 = authorize_outside_action(
                conn,
                proposal=p1,
                envelope=e1,
                envelope_sha256=h1,
                envelope_object_key=k1,
                policy_engine=_DENY_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r1.verdict == PermissionVerdict.refuse
            assert r1.reason == "blocked"
            assert r1.outside_action_status == "refused"

        with engine.begin() as conn:
            p2, e2, h2, k2 = _make_pair(store_world, idempotency_key="pol-ask")
            r2 = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ASK_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r2.verdict == PermissionVerdict.ask
            assert r2.reason == "policy_ask"
            assert r2.permission_request_id is not None

            # Re-asking while pending reuses the same request row.
            r2_pending = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ASK_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r2_pending.verdict == PermissionVerdict.ask
            assert r2_pending.reason == "policy_ask"
            assert r2_pending.permission_request_id == r2.permission_request_id

            decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=r2.permission_request_id,
                outcome="approved",
                reason="approved ask",
            )
            r2_after = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ASK_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r2_after.verdict == PermissionVerdict.allow
            assert r2_after.reason == "permission_request_consumed"
            assert r2_after.permission_request_id == r2.permission_request_id
            assert r2_after.grant_use_id is None
            assert r2_after.replayed is False
            assert (
                conn.execute(
                    text("SELECT count(*) FROM permission_grant_uses")
                ).scalar_one()
                == 0
            )
    finally:
        engine.dispose()


def test_authorize_strictly_gated_closed_run_binding_area_and_parity_refuse(
    store_world: StoreWorld,
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        cases = [
            (
                _make_pair(
                    store_world,
                    action_class=ActionClass.code_publish,
                    idempotency_key="strict-1",
                ),
                "strictly_gated_action_class",
            ),
            (
                _make_pair(
                    store_world,
                    action_class=ActionClass.pr_auto_merge,
                    idempotency_key="strict-2",
                ),
                "strictly_gated_action_class",
            ),
            (
                _make_pair(
                    store_world,
                    run_id=store_world.closed_run_id,
                    idempotency_key="closed-run",
                ),
                "run_closed",
            ),
            (
                _make_pair(
                    store_world,
                    run_id=store_world.other_project_run_id,
                    idempotency_key="cross-proj",
                ),
                "run_not_found",
            ),
            (
                _make_pair(
                    store_world,
                    binding_id=store_world.read_binding_id,
                    idempotency_key="read-only",
                ),
                "binding_read_only",
            ),
        ]
        for (p, e, h, k), expected_reason in cases:
            with engine.begin() as conn:
                res = authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                )
                assert res.verdict == PermissionVerdict.refuse
                assert res.reason == expected_reason
                assert res.outside_action_id is None

        # Simulate a missing project_areas link (defense-in-depth check).
        with connect(migrated_db.superuser, autocommit=False) as sconn:
            run_sql(sconn, "SET LOCAL session_replication_role = 'replica'")
            run_sql(
                sconn,
                "DELETE FROM public.project_areas"
                " WHERE project_id = %s AND area_id = %s",
                [store_world.project_id, store_world.other_area_id],
            )
            sconn.commit()
        with engine.begin() as conn:
            p, e, h, k = _make_pair(
                store_world,
                binding_id=store_world.other_area_binding_id,
                account_id=store_world.other_area_account_id,
                credential_id=store_world.other_area_credential_id,
                idempotency_key="bad-area",
            )
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.verdict == PermissionVerdict.refuse
            assert res.reason == "area_not_allowed"

        with engine.begin() as conn:
            p, e, _h, k = _make_pair(store_world, idempotency_key="hash-bad")
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256="0" * 64,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.verdict == PermissionVerdict.refuse
            assert res.reason == "envelope_hash_mismatch"

        with connect(store_world.owner_env, autocommit=False) as oconn:
            run_sql(
                oconn,
                "UPDATE credentials SET revoked_at = now() WHERE id = %s",
                [store_world.credential_id],
            )
            oconn.commit()
        with engine.begin() as conn:
            p, e, h, k = _make_pair(store_world, idempotency_key="cred-revoked")
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.verdict == PermissionVerdict.refuse
            assert res.reason == "credential_invalid_or_revoked"
    finally:
        engine.dispose()


def test_authorize_corrupt_grant_targets_refuses(store_world: StoreWorld) -> None:
    corrupt_gid = make_id("grant")
    corrupt_did = make_id("decision")
    with connect(store_world.owner_env, autocommit=False) as oconn:
        _ins(
            oconn,
            "decisions",
            {
                "id": corrupt_did,
                "owner_id": store_world.owner_id,
                "project_id": store_world.project_id,
                "decision_kind": "permission",
                "subject_type": "permission_grants",
                "subject_id": corrupt_gid,
                "outcome": "approved",
                "reason": "seeded corrupt",
                "actor_kind": "human",
                "actor_user_id": store_world.owner_id,
                "surface": "cli",
            },
        )
        _ins(
            oconn,
            "permission_grants",
            {
                "id": corrupt_gid,
                "owner_id": store_world.owner_id,
                "project_id": store_world.project_id,
                "binding_id": store_world.bot_binding_id,
                "account_id": store_world.bot_account_id,
                "action_class": "ci_rerun",
                "tool_ref": _TOOL_REF,
                "targets": [{"corrupt": True}],
                "allow_when_tainted": False,
                "granted_by_user_id": store_world.owner_id,
                "grant_decision_id": corrupt_did,
            },
        )
        oconn.commit()

    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            p, e, h, k = _make_pair(store_world, idempotency_key="corrupt-targets")
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.verdict == PermissionVerdict.refuse
            assert res.reason == "invalid_grant_targets"
    finally:
        engine.dispose()


def test_authorize_database_error_rolls_back_savepoint(
    store_world: StoreWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _broken_lookup(conn: Connection, **_kwargs: Any) -> Any:
        conn.execute(text("SELECT 1 / 0"))
        return None

    monkeypatch.setattr(perm_mod, "_lookup_outside_action", _broken_lookup)

    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            p, e, h, k = _make_pair(store_world, idempotency_key="db-err")
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.verdict == PermissionVerdict.refuse
            assert res.reason == "database_error"
            assert conn.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        engine.dispose()


def test_authorize_request_terminal_mismatch_expired_and_imported(
    store_world: StoreWorld,
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(conn, store_world)

        p_den, e_den, h_den, k_den = _make_pair(
            store_world, idempotency_key="denied-no-fallthrough"
        )
        req_den_id = make_id("permreq")
        dec_den_id = make_id("decision")
        with connect(store_world.owner_env, autocommit=False) as oconn:
            _ins(
                oconn,
                "decisions",
                {
                    "id": dec_den_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "decision_kind": "permission",
                    "subject_type": "permission_requests",
                    "subject_id": req_den_id,
                    "outcome": "denied",
                    "reason": "no",
                    "actor_kind": "human",
                    "actor_user_id": store_world.owner_id,
                    "surface": "cli",
                    "run_id": store_world.open_run_id,
                },
            )
            _ins(
                oconn,
                "permission_requests",
                {
                    "id": req_den_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "run_id": store_world.open_run_id,
                    "binding_id": store_world.bot_binding_id,
                    "account_id": store_world.bot_account_id,
                    "credential_id": store_world.credential_id,
                    "action_class": "ci_rerun",
                    "tool_ref": _TOOL_REF,
                    "target": _DEFAULT_TARGET.model_dump(mode="json"),
                    "envelope_sha256": h_den,
                    "envelope_object_key": k_den,
                    "idempotency_key": "denied-no-fallthrough",
                    "reason": "policy_ask",
                    "status": "pending",
                    "created_at": datetime.now(UTC) - timedelta(minutes=2),
                    "expires_at": datetime.now(UTC) + timedelta(hours=1),
                },
            )
            run_sql(
                oconn,
                "UPDATE public.permission_requests"
                " SET status = 'denied', decision_id = %s,"
                " decided_by_user_id = %s, decided_at = %s"
                " WHERE id = %s",
                [
                    dec_den_id,
                    store_world.owner_id,
                    datetime.now(UTC) - timedelta(minutes=1),
                    req_den_id,
                ],
            )
            _p_imp, _e_imp, h_imp, k_imp = _make_pair(
                store_world, idempotency_key="imported-req"
            )
            _ins(
                oconn,
                "permission_requests",
                {
                    "id": make_id("permreq"),
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "run_id": store_world.open_run_id,
                    "binding_id": store_world.bot_binding_id,
                    "account_id": store_world.bot_account_id,
                    "credential_id": store_world.credential_id,
                    "action_class": "ci_rerun",
                    "tool_ref": _TOOL_REF,
                    "target": _DEFAULT_TARGET.model_dump(mode="json"),
                    "envelope_sha256": h_imp,
                    "envelope_object_key": k_imp,
                    "idempotency_key": "imported-req",
                    "reason": "policy_ask",
                    "status": "pending",
                    "expires_at": datetime.now(UTC) + timedelta(hours=1),
                    "origin": "import",
                    "import_batch_id": make_id("import"),
                    "imported_at": datetime.now(UTC),
                },
            )
            _p_exp, _e_exp, h_exp, k_exp = _make_pair(
                store_world, idempotency_key="expired-approved"
            )
            req_exp_id = make_id("permreq")
            dec_exp_id = make_id("decision")
            _ins(
                oconn,
                "decisions",
                {
                    "id": dec_exp_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "decision_kind": "permission",
                    "subject_type": "permission_requests",
                    "subject_id": req_exp_id,
                    "outcome": "approved",
                    "reason": "late",
                    "actor_kind": "human",
                    "actor_user_id": store_world.owner_id,
                    "surface": "cli",
                    "run_id": store_world.open_run_id,
                },
            )
            oconn.commit()

        with connect(migrated_db.superuser, autocommit=False) as sconn:
            run_sql(sconn, "SET LOCAL session_replication_role = 'replica'")
            _ins(
                sconn,
                "permission_requests",
                {
                    "id": req_exp_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "run_id": store_world.open_run_id,
                    "binding_id": store_world.bot_binding_id,
                    "account_id": store_world.bot_account_id,
                    "credential_id": store_world.credential_id,
                    "action_class": "ci_rerun",
                    "tool_ref": _TOOL_REF,
                    "target": _DEFAULT_TARGET.model_dump(mode="json"),
                    "envelope_sha256": h_exp,
                    "envelope_object_key": k_exp,
                    "idempotency_key": "expired-approved",
                    "reason": "policy_ask",
                    "status": "approved",
                    "decision_id": dec_exp_id,
                    "decided_by_user_id": store_world.owner_id,
                    "decided_at": datetime.now(UTC) - timedelta(hours=2),
                    "created_at": datetime.now(UTC) - timedelta(hours=3),
                    "expires_at": datetime.now(UTC) - timedelta(minutes=5),
                },
            )
            sconn.commit()

        with engine.begin() as conn:
            r_den = authorize_outside_action(
                conn,
                proposal=p_den,
                envelope=e_den,
                envelope_sha256=h_den,
                envelope_object_key=k_den,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_den.verdict == PermissionVerdict.refuse
            assert r_den.reason == "permission_request_denied"

            p_imp, e_imp, h_imp, k_imp = _make_pair(
                store_world, idempotency_key="imported-req"
            )
            r_imp = authorize_outside_action(
                conn,
                proposal=p_imp,
                envelope=e_imp,
                envelope_sha256=h_imp,
                envelope_object_key=k_imp,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_imp.verdict == PermissionVerdict.refuse
            assert r_imp.reason == "permission_request_imported"

            p_exp, e_exp, h_exp, k_exp = _make_pair(
                store_world, idempotency_key="expired-approved"
            )
            r_exp = authorize_outside_action(
                conn,
                proposal=p_exp,
                envelope=e_exp,
                envelope_sha256=h_exp,
                envelope_object_key=k_exp,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_exp.verdict == PermissionVerdict.refuse
            assert r_exp.reason == "permission_request_expired"
            assert (
                conn.execute(
                    text("SELECT status FROM permission_requests WHERE id = :id"),
                    {"id": req_exp_id},
                ).scalar_one()
                == "expired"
            )

        # Expired pending permission request transitions to status='expired'.
        p_ep, e_ep, h_ep, k_ep = _make_pair(
            store_world, idempotency_key="expired-pending"
        )
        with engine.begin() as conn:
            ask_ep = authorize_outside_action(
                conn,
                proposal=p_ep,
                envelope=e_ep,
                envelope_sha256=h_ep,
                envelope_object_key=k_ep,
                policy_engine=_ASK_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask_ep.permission_request_id is not None
        with connect(migrated_db.superuser, autocommit=False) as sconn:
            run_sql(sconn, "SET LOCAL session_replication_role = 'replica'")
            run_sql(
                sconn,
                "UPDATE public.permission_requests"
                " SET created_at = now() - interval '2 minutes',"
                " expires_at = now() - interval '1 second'"
                " WHERE id = %s",
                [ask_ep.permission_request_id],
            )
            sconn.commit()
        with engine.begin() as conn:
            r_ep = authorize_outside_action(
                conn,
                proposal=p_ep,
                envelope=e_ep,
                envelope_sha256=h_ep,
                envelope_object_key=k_ep,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_ep.verdict == PermissionVerdict.refuse
            assert r_ep.reason == "permission_request_expired"
            assert (
                conn.execute(
                    text("SELECT status FROM permission_requests WHERE id = :id"),
                    {"id": ask_ep.permission_request_id},
                ).scalar_one()
                == "expired"
            )

        with engine.begin() as conn:
            # Tampered arguments on an already-refused idempotency key hit
            # outside_actions first (idempotency_key_conflict).
            p_m, e_m, _h_m, k_m = _make_pair(
                store_world,
                arguments={"job": "tampered"},
                idempotency_key="denied-no-fallthrough",
            )
            h_m = hash_action_envelope(e_m)
            r_m = authorize_outside_action(
                conn,
                proposal=p_m,
                envelope=e_m,
                envelope_sha256=h_m,
                envelope_object_key=k_m,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_m.verdict == PermissionVerdict.refuse
            assert r_m.reason == "idempotency_key_conflict"
            assert r_m.permission_request_id is None

            # Tampered arguments against a pending permission_request (no
            # outside_actions row yet) hit permission_request_mismatch and
            # record outside_actions with permission_request_id=NULL.
            p_p1, e_p1, h_p1, k_p1 = _make_pair(
                store_world, idempotency_key="pending-mismatch-key"
            )
            r_p1 = authorize_outside_action(
                conn,
                proposal=p_p1,
                envelope=e_p1,
                envelope_sha256=h_p1,
                envelope_object_key=k_p1,
                policy_engine=_ASK_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_p1.verdict == PermissionVerdict.ask
            p_p2, e_p2, h_p2, k_p2 = _make_pair(
                store_world,
                arguments={"job": "tampered-pending"},
                idempotency_key="pending-mismatch-key",
            )
            r_p2 = authorize_outside_action(
                conn,
                proposal=p_p2,
                envelope=e_p2,
                envelope_sha256=h_p2,
                envelope_object_key=k_p2,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_p2.verdict == PermissionVerdict.refuse
            assert r_p2.reason == "permission_request_mismatch"
            assert r_p2.permission_request_id is None
            assert r_p2.outside_action_id is not None
            assert (
                conn.execute(
                    text(
                        "SELECT permission_request_id FROM outside_actions WHERE id = :id"
                    ),
                    {"id": r_p2.outside_action_id},
                ).scalar_one()
                is None
            )
    finally:
        engine.dispose()


def test_authorize_idempotency_replay_and_refused_replay(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(conn, store_world, limits=GrantLimits(total_max=1))
            p, e, h, k = _make_pair(store_world, idempotency_key="replay-ok")
            r1 = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r1.verdict == PermissionVerdict.allow
            assert r1.replayed is False

            r2 = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r2.verdict == PermissionVerdict.allow
            assert r2.replayed is True
            assert r2.outside_action_id == r1.outside_action_id
            assert (
                conn.execute(
                    text("SELECT count(*) FROM permission_grant_uses")
                ).scalar_one()
                == 1
            )

            pm, em, _hm, km = _make_pair(
                store_world, arguments={"job": "other"}, idempotency_key="replay-ok"
            )
            rm = authorize_outside_action(
                conn,
                proposal=pm,
                envelope=em,
                envelope_sha256=hash_action_envelope(em),
                envelope_object_key=km,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert rm.verdict == PermissionVerdict.refuse
            assert rm.reason == "idempotency_key_conflict"

            pr, er, hr, kr = _make_pair(store_world, idempotency_key="replay-refused")
            rr1 = authorize_outside_action(
                conn,
                proposal=pr,
                envelope=er,
                envelope_sha256=hr,
                envelope_object_key=kr,
                policy_engine=_DENY_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert rr1.verdict == PermissionVerdict.refuse
            rr2 = authorize_outside_action(
                conn,
                proposal=pr,
                envelope=er,
                envelope_sha256=hr,
                envelope_object_key=kr,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert rr2.verdict == PermissionVerdict.refuse
            assert rr2.reason == "action_previously_refused"
            assert rr2.replayed is True
            assert rr2.outside_action_status == "refused"
    finally:
        engine.dispose()


def test_authorize_limits_per_subject_window_and_total(
    store_world: StoreWorld,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(
                conn,
                store_world,
                limits=GrantLimits(
                    per_subject_max=3,
                    per_subject_kind=SubjectKind.check,
                    per_window_max=4,
                    window_seconds=3600,
                    total_max=4,
                ),
            )
            for i in range(3):
                label = f"Label {i}"
                t = TargetRef(
                    provider="github",
                    resource_kind="repo",
                    external_resource_id="agent-director/platform",
                    display_label=label,
                )
                p, e, h, k = _make_pair(
                    store_world, target=t, idempotency_key=f"chk1-{i}"
                )
                r = authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                    subject_ids={"check_id": "chk-1"},
                )
                assert r.verdict == PermissionVerdict.allow

            p4, e4, h4, k4 = _make_pair(store_world, idempotency_key="chk1-3")
            r4 = authorize_outside_action(
                conn,
                proposal=p4,
                envelope=e4,
                envelope_sha256=h4,
                envelope_object_key=k4,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
                subject_ids={"check_id": "chk-1"},
            )
            assert r4.verdict == PermissionVerdict.ask
            assert r4.reason == "grant_limit_reached"

            p_other, e_other, h_other, k_other = _make_pair(
                store_world, idempotency_key="chk2-0"
            )
            r_other = authorize_outside_action(
                conn,
                proposal=p_other,
                envelope=e_other,
                envelope_sha256=h_other,
                envelope_object_key=k_other,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
                subject_ids={"check_id": "chk-2"},
            )
            assert r_other.verdict == PermissionVerdict.allow

            p_tot, e_tot, h_tot, k_tot = _make_pair(
                store_world, idempotency_key="chk3-0"
            )
            r_tot = authorize_outside_action(
                conn,
                proposal=p_tot,
                envelope=e_tot,
                envelope_sha256=h_tot,
                envelope_object_key=k_tot,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
                subject_ids={"check_id": "chk-3"},
            )
            assert r_tot.verdict == PermissionVerdict.ask
            assert r_tot.reason == "grant_limit_reached"
    finally:
        engine.dispose()


def test_authorize_outcome_validation_and_secret_hygiene(
    store_world: StoreWorld,
) -> None:
    secret_marker = "SUPER_SECRET_TOKEN_XYZ987"
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(conn, store_world)
            p, e, h, k = _make_pair(
                store_world,
                arguments={"token": secret_marker},
                idempotency_key="outcome-1",
            )
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.outside_action_id is not None
            oa_id = res.outside_action_id

            for bad_ref in (
                "https://user:pass@example.com/run/1",
                "https://example.com/run/1?token=abc",
                "bad\nref",
            ):
                with pytest.raises(PermissionValidationError):
                    record_outside_action_outcome(
                        conn,
                        project_id=store_world.project_id,
                        outside_action_id=oa_id,
                        status="succeeded",
                        external_ref=bad_ref,
                    )
            with pytest.raises(PermissionValidationError):
                record_outside_action_outcome(
                    conn,
                    project_id=store_world.project_id,
                    outside_action_id=oa_id,
                    status="failed",
                    error_code="BAD CODE!",
                )

            rec = record_outside_action_outcome(
                conn,
                project_id=store_world.project_id,
                outside_action_id=oa_id,
                status="outcome_unknown",
                external_ref="https://github.com/agent-director/platform/actions/runs/1",
                error_code="network_timeout",
            )
            assert rec.status == "outcome_unknown"
            assert rec.finished_at is not None

            with pytest.raises(PermissionConflictError):
                record_outside_action_outcome(
                    conn,
                    project_id=store_world.project_id,
                    outside_action_id=oa_id,
                    status="succeeded",
                )
            with pytest.raises(PermissionNotFoundError):
                record_outside_action_outcome(
                    conn,
                    project_id=store_world.other_project_id,
                    outside_action_id=oa_id,
                    status="succeeded",
                )
            bad_status: Any = "dispatched"
            with pytest.raises(PermissionValidationError):
                record_outside_action_outcome(
                    conn,
                    project_id=store_world.project_id,
                    outside_action_id=oa_id,
                    status=bad_status,
                )

            # Retrying with the same idempotency_key after outcome_unknown replays
            # the existing row without consuming a second grant use.
            replay = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert replay.verdict == PermissionVerdict.allow
            assert replay.replayed is True
            assert replay.outside_action_id == oa_id
            assert replay.outside_action_status == "outcome_unknown"
            assert (
                conn.execute(
                    text("SELECT count(*) FROM permission_grant_uses")
                ).scalar_one()
                == 1
            )

            # Stage 2 refusal on an already-dispatched/terminal key must NOT return
            # a contradictory refuse + outside_action_status="outcome_unknown".
            refused_after = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_DENY_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert refused_after.verdict == PermissionVerdict.refuse
            assert refused_after.reason == "blocked"
            assert refused_after.outside_action_id is None
            assert refused_after.outside_action_status is None

            for tbl in ("decisions", "audit_events", "outside_actions"):
                blob = str(
                    conn.execute(text(f"SELECT row_to_json(t)::text FROM {tbl} t"))
                    .scalars()
                    .all()
                )
                assert secret_marker not in blob
    finally:
        engine.dispose()


def test_authorize_worker_role_denied_store_writes(
    store_world: StoreWorld,
) -> None:
    app_engine = create_sync(store_world.app_env)
    worker_engine = create_sync(store_world.worker_env)
    try:
        with app_engine.begin() as aconn:
            grant = _create_default_grant(aconn, store_world)
            p_req, e_req, h_req, k_req = _make_pair(
                store_world, idempotency_key="worker-req"
            )
            ask = authorize_outside_action(
                aconn,
                proposal=p_req,
                envelope=e_req,
                envelope_sha256=h_req,
                envelope_object_key=k_req,
                policy_engine=_ASK_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask.permission_request_id is not None
            p_ok, e_ok, h_ok, k_ok = _make_pair(
                store_world, idempotency_key="worker-oa"
            )
            allowed = authorize_outside_action(
                aconn,
                proposal=p_ok,
                envelope=e_ok,
                envelope_sha256=h_ok,
                envelope_object_key=k_ok,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert allowed.outside_action_id is not None

        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            _create_default_grant(conn, store_world)
        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            widen_grant(
                conn,
                actor=_human_actor(store_world.owner_id),
                grant_id=grant.id,
                targets=(_DEFAULT_TARGET,),
                reason="worker cannot widen",
            )
        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            revoke_grant(
                conn,
                actor=_human_actor(store_world.owner_id),
                grant_id=grant.id,
                reason="worker cannot revoke",
            )
        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=ask.permission_request_id,
                outcome="approved",
                reason="worker cannot decide",
            )
        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            record_outside_action_outcome(
                conn,
                project_id=store_world.project_id,
                outside_action_id=allowed.outside_action_id,
                status="succeeded",
            )
        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            mark_run_tainted(
                conn,
                project_id=store_world.project_id,
                run_id=store_world.open_run_id,
            )
        # Worker cannot execute inherit_parent_taint's UPDATE runs SET tainted_at.
        worker_child_id = make_id("run")
        with worker_engine.begin() as wconn:
            wconn.execute(
                text(
                    "INSERT INTO runs "
                    "(id, owner_id, project_id, parent_run_id, temporal_workflow_id, temporal_run_id, status) "
                    "VALUES (:id, :owner_id, :project_id, :parent_id, 'wf-wchild', 'tr-wchild', 'running')"
                ),
                {
                    "id": worker_child_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                    "parent_id": store_world.open_run_id,
                },
            )
        with app_engine.begin() as aconn:
            mark_run_tainted(
                aconn,
                project_id=store_world.project_id,
                run_id=store_world.open_run_id,
            )
        with worker_engine.begin() as conn, pytest.raises(ProgrammingError):
            inherit_parent_taint(
                conn,
                project_id=store_world.project_id,
                child_run_id=worker_child_id,
                parent_run_id=store_world.open_run_id,
            )
        with worker_engine.begin() as conn:
            p, e, h, k = _make_pair(store_world, idempotency_key="worker-denied")
            res = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res.verdict == PermissionVerdict.refuse
            assert res.reason == "database_error"
    finally:
        app_engine.dispose()
        worker_engine.dispose()


# ---------------------------------------------------------------------------
# 5. Real parallel PostgreSQL concurrency tests
# ---------------------------------------------------------------------------


def test_concurrency_single_use_approval_race(store_world: StoreWorld) -> None:
    setup_engine = create_sync(store_world.app_env)
    p, e, h, k = _make_pair(store_world, idempotency_key="race-single-use")
    try:
        with setup_engine.begin() as conn:
            ask = authorize_outside_action(
                conn,
                proposal=p,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask.permission_request_id is not None
            decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=ask.permission_request_id,
                outcome="approved",
                reason="one time",
            )
    finally:
        setup_engine.dispose()

    barrier = threading.Barrier(2)

    def _attempt() -> perm_mod.AuthorizationResult:
        eng = create_sync(store_world.app_env)
        try:
            with eng.begin() as conn:
                barrier.wait(timeout=15)
                return authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                )
        finally:
            eng.dispose()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_attempt) for _ in range(2)]
        results = [f.result(timeout=30) for f in futures]

    fresh_allows = [
        r for r in results if r.verdict == PermissionVerdict.allow and not r.replayed
    ]
    others = [r for r in results if r not in fresh_allows]
    assert len(fresh_allows) == 1
    assert len(others) == 1
    winner = fresh_allows[0]
    loser = others[0]
    if loser.verdict == PermissionVerdict.allow:
        assert loser.replayed is True
        assert loser.outside_action_id == winner.outside_action_id
    else:
        assert loser.verdict == PermissionVerdict.refuse
        assert loser.reason in (
            "permission_request_consumed",
            "permission_request_already_consumed",
        )
    verify_engine = create_sync(store_world.app_env)
    try:
        with verify_engine.begin() as conn:
            oa_count = conn.execute(
                text(
                    "SELECT count(*) FROM outside_actions WHERE idempotency_key = 'race-single-use'"
                )
            ).scalar_one()
            assert oa_count == 1
    finally:
        verify_engine.dispose()


def test_concurrency_three_try_grant_limit_race(store_world: StoreWorld) -> None:
    setup_engine = create_sync(store_world.app_env)
    try:
        with setup_engine.begin() as conn:
            _create_default_grant(
                conn,
                store_world,
                limits=GrantLimits(
                    per_subject_max=3,
                    per_subject_kind=SubjectKind.check,
                ),
            )
    finally:
        setup_engine.dispose()

    barrier = threading.Barrier(5)

    def _attempt(idx: int) -> perm_mod.AuthorizationResult:
        eng = create_sync(store_world.app_env)
        try:
            p, e, h, k = _make_pair(store_world, idempotency_key=f"race-limit-{idx}")
            with eng.begin() as conn:
                barrier.wait(timeout=15)
                return authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                    subject_ids={"check_id": "chk-race"},
                )
        finally:
            eng.dispose()

    with ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(_attempt, i) for i in range(5)]
        results = [f.result(timeout=30) for f in futures]

    allows = [r for r in results if r.verdict == PermissionVerdict.allow]
    asks = [r for r in results if r.verdict == PermissionVerdict.ask]
    assert len(allows) == 3
    assert len(asks) == 2
    assert all(r.reason == "grant_limit_reached" for r in asks)

    verify_engine = create_sync(store_world.app_env)
    try:
        with verify_engine.begin() as conn:
            assert (
                conn.execute(
                    text("SELECT count(*) FROM permission_grant_uses")
                ).scalar_one()
                == 3
            )
            assert (
                conn.execute(text("SELECT count(*) FROM outside_actions")).scalar_one()
                == 3
            )
    finally:
        verify_engine.dispose()


def test_concurrency_revoke_vs_authorize_no_deadlock(store_world: StoreWorld) -> None:
    setup_engine = create_sync(store_world.app_env)
    try:
        with setup_engine.begin() as conn:
            grant = _create_default_grant(conn, store_world)
    finally:
        setup_engine.dispose()

    barrier = threading.Barrier(2)

    def _revoke() -> perm_mod.PermissionGrantRecord:
        eng = create_sync(store_world.app_env)
        try:
            with eng.begin() as conn:
                barrier.wait(timeout=15)
                return revoke_grant(
                    conn,
                    actor=_human_actor(store_world.owner_id),
                    grant_id=grant.id,
                    reason="race revoke",
                )
        finally:
            eng.dispose()

    def _authorize() -> perm_mod.AuthorizationResult:
        eng = create_sync(store_world.app_env)
        try:
            p, e, h, k = _make_pair(store_world, idempotency_key="race-revoke-auth")
            with eng.begin() as conn:
                barrier.wait(timeout=15)
                return authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                )
        finally:
            eng.dispose()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_rev = pool.submit(_revoke)
        f_auth = pool.submit(_authorize)
        rev_res = f_rev.result(timeout=30)
        auth_res = f_auth.result(timeout=30)

    assert rev_res.revoked_at is not None
    assert auth_res.verdict in (PermissionVerdict.allow, PermissionVerdict.ask)
    if auth_res.verdict == PermissionVerdict.ask:
        assert auth_res.reason == "no_matching_grant"
        assert auth_res.permission_request_id is not None

    verify_engine = create_sync(store_world.app_env)
    try:
        with verify_engine.begin() as conn:
            if auth_res.verdict == PermissionVerdict.allow:
                assert auth_res.grant_use_id is not None
                use_exists = conn.execute(
                    text("SELECT count(*) FROM permission_grant_uses WHERE id = :id"),
                    {"id": auth_res.grant_use_id},
                ).scalar_one()
                assert use_exists == 1

            p_after, e_after, h_after, k_after = _make_pair(
                store_world, idempotency_key="after-race-revoke"
            )
            r_after = authorize_outside_action(
                conn,
                proposal=p_after,
                envelope=e_after,
                envelope_sha256=h_after,
                envelope_object_key=k_after,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_after.verdict == PermissionVerdict.ask
            assert r_after.reason == "no_matching_grant"
    finally:
        verify_engine.dispose()


def test_authorize_subject_kind_run_anti_spoofing(store_world: StoreWorld) -> None:
    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            _create_default_grant(
                conn,
                store_world,
                limits=GrantLimits(
                    per_subject_max=1,
                    per_subject_kind=SubjectKind.run,
                ),
            )
            p1, e1, h1, k1 = _make_pair(store_world, idempotency_key="run-subj-1")
            r1 = authorize_outside_action(
                conn,
                proposal=p1,
                envelope=e1,
                envelope_sha256=h1,
                envelope_object_key=k1,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
                subject_ids={"run_id": make_id("run")},
            )
            assert r1.verdict == PermissionVerdict.allow

            # Spoofing a different run_id in subject_ids must still hit the 1-use
            # per-run limit because SubjectKind.run overrides run_id from proposal.
            p2, e2, h2, k2 = _make_pair(store_world, idempotency_key="run-subj-2")
            r2 = authorize_outside_action(
                conn,
                proposal=p2,
                envelope=e2,
                envelope_sha256=h2,
                envelope_object_key=k2,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
                subject_ids={"run_id": make_id("run")},
            )
            assert r2.verdict == PermissionVerdict.ask
            assert r2.reason == "grant_limit_reached"
    finally:
        engine.dispose()


def test_authorize_total_max_and_window_rollover(
    store_world: StoreWorld,
    migrated_db: DbEnv,
) -> None:
    engine = create_sync(store_world.app_env)
    try:
        # 1. Window limit rolls over once aged uses fall outside window_seconds,
        # while total_max=3 still blocks the 4th total use.
        with engine.begin() as conn:
            grant = _create_default_grant(
                conn,
                store_world,
                limits=GrantLimits(
                    per_window_max=2,
                    window_seconds=60,
                    total_max=3,
                ),
            )
            for idx in range(2):
                p, e, h, k = _make_pair(store_world, idempotency_key=f"win-{idx}")
                r = authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                )
                assert r.verdict == PermissionVerdict.allow

            p_blk, e_blk, h_blk, k_blk = _make_pair(
                store_world, idempotency_key="win-blocked"
            )
            r_blk = authorize_outside_action(
                conn,
                proposal=p_blk,
                envelope=e_blk,
                envelope_sha256=h_blk,
                envelope_object_key=k_blk,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_blk.verdict == PermissionVerdict.ask
            assert r_blk.reason == "grant_limit_reached"

        # Age existing uses beyond the 60s window so window_count drops to 0.
        with connect(migrated_db.superuser, autocommit=False) as sconn:
            run_sql(sconn, "SET LOCAL session_replication_role = 'replica'")
            run_sql(
                sconn,
                "UPDATE public.permission_grant_uses"
                " SET used_at = now() - interval '120 seconds'"
                " WHERE grant_id = %s",
                [grant.id],
            )
            sconn.commit()

        with engine.begin() as conn:
            p3, e3, h3, k3 = _make_pair(store_world, idempotency_key="win-after-roll")
            r3 = authorize_outside_action(
                conn,
                proposal=p3,
                envelope=e3,
                envelope_sha256=h3,
                envelope_object_key=k3,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r3.verdict == PermissionVerdict.allow

            # Now window_count == 1 (< 2) but total_count == 3 (== total_max).
            p4, e4, h4, k4 = _make_pair(store_world, idempotency_key="total-max-hit")
            r4 = authorize_outside_action(
                conn,
                proposal=p4,
                envelope=e4,
                envelope_sha256=h4,
                envelope_object_key=k4,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r4.verdict == PermissionVerdict.ask
            assert r4.reason == "grant_limit_reached"
    finally:
        engine.dispose()


def test_authorize_cross_run_request_isolation(store_world: StoreWorld) -> None:
    app_engine = create_sync(store_world.app_env)
    worker_engine = create_sync(store_world.worker_env)
    try:
        second_run_id = make_id("run")
        with worker_engine.begin() as wconn:
            wconn.execute(
                text(
                    "INSERT INTO runs "
                    "(id, owner_id, project_id, temporal_workflow_id, temporal_run_id, status) "
                    "VALUES (:id, :owner_id, :project_id, 'wf-run-b', 'tr-run-b', 'running')"
                ),
                {
                    "id": second_run_id,
                    "owner_id": store_world.owner_id,
                    "project_id": store_world.project_id,
                },
            )

        with app_engine.begin() as conn:
            p_a, e_a, h_a, k_a = _make_pair(
                store_world, run_id=store_world.open_run_id, idempotency_key="shared-ik"
            )
            ask_a = authorize_outside_action(
                conn,
                proposal=p_a,
                envelope=e_a,
                envelope_sha256=h_a,
                envelope_object_key=k_a,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert ask_a.permission_request_id is not None
            decide_permission_request(
                conn,
                actor=_human_actor(store_world.owner_id),
                request_id=ask_a.permission_request_id,
                outcome="approved",
                reason="approved for run A only",
            )

            # Run B in the same project with the same idempotency_key must NOT
            # consume Run A's approval.
            p_b, e_b, h_b, k_b = _make_pair(
                store_world, run_id=second_run_id, idempotency_key="shared-ik"
            )
            res_b = authorize_outside_action(
                conn,
                proposal=p_b,
                envelope=e_b,
                envelope_sha256=h_b,
                envelope_object_key=k_b,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert res_b.verdict == PermissionVerdict.ask
            assert res_b.reason == "no_matching_grant"
            assert res_b.permission_request_id is not None
            assert res_b.permission_request_id != ask_a.permission_request_id

            status_a = conn.execute(
                text("SELECT status FROM permission_requests WHERE id = :id"),
                {"id": ask_a.permission_request_id},
            ).scalar_one()
            assert status_a == "approved"
    finally:
        app_engine.dispose()
        worker_engine.dispose()


def test_authorize_input_validation_policy_edge_cases_and_model_construct(
    store_world: StoreWorld,
    migrated_db: DbEnv,
) -> None:
    class _RaisingPolicy:
        def evaluate(self, request: Any, *, tainted: bool) -> Any:
            raise RuntimeError("policy crash")

        def validate_toml(self, toml_source: str) -> Any:
            return PolicyValidationResult(valid=True)

    class _BadVerdictPolicy:
        def __init__(self, verdict: Any) -> None:
            self._verdict = verdict

        def evaluate(self, request: Any, *, tainted: bool) -> Any:
            return self._verdict

        def validate_toml(self, toml_source: str) -> Any:
            return PolicyValidationResult(valid=True)

    engine = create_sync(store_world.app_env)
    try:
        with engine.begin() as conn:
            p, e, h, k = _make_pair(store_world, idempotency_key="edge-valid")

            # Invalid request_ttl, sha256, object key, proposal/envelope mismatch.
            bad_input_cases: list[tuple[dict[str, Any], str]] = [
                ({"request_ttl": timedelta(seconds=0)}, "invalid_request_ttl"),
                ({"request_ttl": timedelta(days=31)}, "invalid_request_ttl"),
                ({"envelope_sha256": "not-a-sha"}, "invalid_envelope_sha256"),
                (
                    {"envelope_object_key": "envelopes/wrong/../x"},
                    "invalid_envelope_object_key",
                ),
            ]
            for kwargs, expected_reason in bad_input_cases:
                res = authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=kwargs.get("envelope_sha256", h),
                    envelope_object_key=kwargs.get("envelope_object_key", k),
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                    request_ttl=kwargs.get("request_ttl", perm_mod.DEFAULT_REQUEST_TTL),
                )
                assert res.verdict == PermissionVerdict.refuse
                assert res.reason == expected_reason

            # model_construct bypasses on proposal, envelope, __pydantic_extra__, and
            # PolicyVerdict all fail closed instead of raising.
            bad_proposal = ActionProposal.model_construct(
                project_id="not-a-project-id",
                run_id=store_world.open_run_id,
                binding_id=store_world.bot_binding_id,
                caller_kind=p.caller_kind,
                action_class=ActionClass.ci_rerun,
                tool_ref="github.rerun",
                target=_DEFAULT_TARGET,
                arguments={"k": "v"},
                idempotency_key="bad-construct",
            )
            r_mc = authorize_outside_action(
                conn,
                proposal=bad_proposal,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_mc.verdict == PermissionVerdict.refuse
            assert r_mc.reason == "invalid_proposal_or_envelope"

            bad_extra_proposal = p.model_copy()
            object.__setattr__(
                bad_extra_proposal,
                "__pydantic_extra__",
                {"unexpected_extra": "injected"},
            )
            r_extra = authorize_outside_action(
                conn,
                proposal=bad_extra_proposal,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_extra.verdict == PermissionVerdict.refuse
            assert r_extra.reason == "invalid_proposal_or_envelope"

            bad_envelope = FrozenActionEnvelope.model_construct(
                project_id="not-a-project-id",
                run_id=store_world.open_run_id,
                binding_id=store_world.bot_binding_id,
                account_id=store_world.bot_account_id,
                credential_id=store_world.credential_id,
                caller_kind=p.caller_kind,
                action_class=ActionClass.ci_rerun,
                tool_ref=p.tool_ref,
                tool_fingerprint="not-a-sha",
                target=_DEFAULT_TARGET,
                arguments={"k": "v"},
            )
            r_env_mc = authorize_outside_action(
                conn,
                proposal=p,
                envelope=bad_envelope,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_env_mc.verdict == PermissionVerdict.refuse
            assert r_env_mc.reason == "invalid_proposal_or_envelope"

            # Display label difference between proposal and envelope refuses.
            diff_label_target = TargetRef(
                provider=_DEFAULT_TARGET.provider,
                resource_kind=_DEFAULT_TARGET.resource_kind,
                external_resource_id=_DEFAULT_TARGET.external_resource_id,
                display_label="Different Label",
            )
            p_lbl, _e_lbl, _h_lbl, _k_lbl = _make_pair(
                store_world, target=diff_label_target, idempotency_key="label-mismatch"
            )
            r_lbl = authorize_outside_action(
                conn,
                proposal=p_lbl,
                envelope=e,
                envelope_sha256=h,
                envelope_object_key=k,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_lbl.verdict == PermissionVerdict.refuse
            assert r_lbl.reason == "proposal_envelope_mismatch"

            # Policy engine exception, invalid verdict, and contradictory
            # taint_downgraded=True + allow all fail closed.
            bad_notice: Any = "bad-notice"
            for idx, (pol, expected_reason) in enumerate(
                [
                    (_RaisingPolicy(), "policy_engine_error"),
                    (_BadVerdictPolicy("not-a-verdict"), "invalid_policy_verdict"),
                    (
                        _BadVerdictPolicy(
                            PolicyVerdict(
                                decision=PolicyDecision.allow,
                                reason="contradictory",
                                taint_downgraded=True,
                            )
                        ),
                        "invalid_policy_verdict",
                    ),
                    (
                        _BadVerdictPolicy(
                            PolicyVerdict.model_construct(
                                decision=PolicyDecision.allow,
                                reason="",
                                taint_downgraded=False,
                                remedy_notice=bad_notice,
                            )
                        ),
                        "invalid_policy_verdict",
                    ),
                ]
            ):
                pi, ei, hi, ki = _make_pair(
                    store_world, idempotency_key=f"pol-err-{idx}"
                )
                r_pol = authorize_outside_action(
                    conn,
                    proposal=pi,
                    envelope=ei,
                    envelope_sha256=hi,
                    envelope_object_key=ki,
                    policy_engine=pol,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                )
                assert r_pol.verdict == PermissionVerdict.refuse
                assert r_pol.reason == expected_reason

            # Imported outside_actions row must refuse replay rather than returning allow.
            p_imp, e_imp, h_imp, k_imp = _make_pair(
                store_world, idempotency_key="imported-oa-replay"
            )
        with connect(migrated_db.superuser, autocommit=False) as sconn:
            run_sql(
                sconn,
                "INSERT INTO public.outside_actions "
                "(id, owner_id, project_id, run_id, step_key, idempotency_key, caller_kind, "
                "action_class, tool_ref, binding_id, account_id, credential_id, "
                "envelope_sha256, envelope_object_key, grant_use_id, status, origin, "
                "import_batch_id, imported_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'dispatched', 'import', %s, %s)",
                [
                    make_id("outact"),
                    store_world.owner_id,
                    store_world.project_id,
                    store_world.open_run_id,
                    p_imp.step_key,
                    "imported-oa-replay",
                    p_imp.caller_kind.value,
                    p_imp.action_class.value,
                    p_imp.tool_ref,
                    p_imp.binding_id,
                    store_world.bot_account_id,
                    store_world.credential_id,
                    h_imp,
                    k_imp,
                    make_id("guse"),
                    make_id("import"),
                    datetime.now(UTC),
                ],
            )
            sconn.commit()
        with engine.begin() as conn:
            r_imp = authorize_outside_action(
                conn,
                proposal=p_imp,
                envelope=e_imp,
                envelope_sha256=h_imp,
                envelope_object_key=k_imp,
                policy_engine=_ALLOW_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_imp.verdict == PermissionVerdict.refuse
            assert r_imp.reason == "outside_action_imported"
            assert r_imp.replayed is False

            # Stage 2 refusal on a key occupied by an imported row must not return
            # the imported row's outside_action_id.
            r_imp_deny = authorize_outside_action(
                conn,
                proposal=p_imp,
                envelope=e_imp,
                envelope_sha256=h_imp,
                envelope_object_key=k_imp,
                policy_engine=_DENY_POLICY,
                require_unlocked=_unlocked,
                tool_checker=_tool_active,
            )
            assert r_imp_deny.verdict == PermissionVerdict.refuse
            assert r_imp_deny.reason == "blocked"
            assert r_imp_deny.outside_action_id is None
            assert r_imp_deny.outside_action_status is None
    finally:
        engine.dispose()


def test_concurrency_taint_vs_authorize_serialized_by_run_lock(
    store_world: StoreWorld,
    migrated_db: DbEnv,
) -> None:
    setup_engine = create_sync(store_world.app_env)
    try:
        with setup_engine.begin() as conn:
            _create_default_grant(conn, store_world, allow_when_tainted=False)
    finally:
        setup_engine.dispose()

    taint_locked = threading.Event()
    auth_pid_ready = threading.Event()
    release_taint = threading.Event()
    auth_pid_box: list[int] = []

    def _taint() -> datetime:
        eng = create_sync(store_world.app_env)
        try:
            with eng.begin() as conn:
                stamped = mark_run_tainted(
                    conn,
                    project_id=store_world.project_id,
                    run_id=store_world.open_run_id,
                )
                taint_locked.set()
                assert release_taint.wait(timeout=15)
                return stamped
        finally:
            eng.dispose()

    def _authorize() -> perm_mod.AuthorizationResult:
        eng = create_sync(store_world.app_env)
        try:
            p, e, h, k = _make_pair(store_world, idempotency_key="race-taint-auth")
            assert taint_locked.wait(timeout=15)
            with eng.begin() as conn:
                pid = int(conn.execute(text("SELECT pg_backend_pid()")).scalar_one())
                auth_pid_box.append(pid)
                auth_pid_ready.set()
                return authorize_outside_action(
                    conn,
                    proposal=p,
                    envelope=e,
                    envelope_sha256=h,
                    envelope_object_key=k,
                    policy_engine=_ALLOW_POLICY,
                    require_unlocked=_unlocked,
                    tool_checker=_tool_active,
                )
        finally:
            eng.dispose()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_taint = pool.submit(_taint)
        f_auth = pool.submit(_authorize)
        try:
            assert auth_pid_ready.wait(timeout=15)
            auth_pid = auth_pid_box[0]
            # Confirm PostgreSQL actually reports _authorize blocked on a Lock
            # while mark_run_tainted holds FOR UPDATE on runs.
            blocked_on_lock = False
            with connect(migrated_db.superuser, autocommit=True) as sconn:
                for _ in range(100):
                    row = sconn.execute(
                        "SELECT wait_event_type FROM pg_stat_activity WHERE pid = %s",
                        [auth_pid],
                    ).fetchone()
                    if row is not None and row[0] == "Lock":
                        blocked_on_lock = True
                        break
                    threading.Event().wait(0.05)
            assert blocked_on_lock, (
                "authorize_outside_action did not block on runs lock"
            )
        finally:
            release_taint.set()
        tainted_at = f_taint.result(timeout=30)
        auth_res = f_auth.result(timeout=30)

    assert tainted_at is not None
    assert auth_res.verdict == PermissionVerdict.ask
    assert auth_res.reason == "tainted_session"

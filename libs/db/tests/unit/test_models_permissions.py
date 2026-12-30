"""Database-enforced invariants for unified permissions, taint, and outside actions.

Every rule is exercised against PostgreSQL 18 as the role that would attempt the
operation (``platform_worker`` and ``platform_app``), proving that triggers,
CHECK constraints, unique indexes, and column/relation grants fail closed.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _concurrency_support import race
from _error_support import error_of_sql
from _migration_support import DbEnv, connect, run_sql, scalar
from psycopg.types.json import Jsonb

from agent_director_db.ids import make_id

TARGET = {
    "provider": "github",
    "resource_kind": "repo",
    "external_resource_id": "agent-director/platform",
    "display_label": None,
    "path_segments": None,
}


@dataclass(frozen=True)
class PermWorld:
    owner_env: Mapping[str, str]
    app_env: Mapping[str, str]
    worker_env: Mapping[str, str]
    owner_id: str
    other_user_id: str
    project_id: str
    other_project_id: str
    bot_account_id: str
    person_account_id: str
    credential_id: str
    alt_credential_id: str
    person_credential_id: str
    bot_binding_id: str
    person_binding_id: str
    open_run_id: str
    closed_run_id: str


def _ins(conn: "psycopg.Connection[Any]", table: str, row: Mapping[str, object]) -> str:
    cols = ", ".join(f'"{c}"' for c in row)
    marks = ", ".join(["%s"] * len(row))
    vals = [Jsonb(v) if isinstance(v, (dict, list)) else v for v in row.values()]
    run_sql(conn, f'INSERT INTO public."{table}" ({cols}) VALUES ({marks})', vals)
    return str(row.get("id", ""))


@pytest.fixture
def perm_world(migrated_db: DbEnv) -> PermWorld:
    with connect(migrated_db.owner, autocommit=False) as conn:
        owner_id = _ins(
            conn,
            "users",
            {"id": make_id("user"), "login": "alice", "display_name": "Alice"},
        )
        other_user_id = _ins(
            conn,
            "users",
            {"id": make_id("user"), "login": "bob", "display_name": "Bob"},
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
        _ins(
            conn,
            "project_areas",
            {"owner_id": owner_id, "project_id": project_id, "area_id": area_id},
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
        alt_credential_id = _ins(
            conn,
            "credentials",
            {
                "id": make_id("cred"),
                "owner_id": owner_id,
                "project_id": project_id,
                "slug": "bot-cred-2",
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
                "ended_at": datetime.now(UTC) - timedelta(minutes=5),
            },
        )
        conn.commit()
    return PermWorld(
        owner_env=migrated_db.owner,
        app_env=migrated_db.app,
        worker_env=migrated_db.worker,
        owner_id=owner_id,
        other_user_id=other_user_id,
        project_id=project_id,
        other_project_id=other_project_id,
        bot_account_id=bot_account_id,
        person_account_id=person_account_id,
        credential_id=credential_id,
        alt_credential_id=alt_credential_id,
        person_credential_id=person_credential_id,
        bot_binding_id=bot_binding_id,
        person_binding_id=person_binding_id,
        open_run_id=open_run_id,
        closed_run_id=closed_run_id,
    )


def _decision(
    env: Mapping[str, str],
    w: PermWorld,
    *,
    subject_type: str,
    subject_id: str,
    outcome: str = "approved",
    actor_kind: str = "human",
    actor_user_id: str | None = None,
    surface: str = "ui",
    project_id: str | None = None,
    origin: str = "native",
    decision_kind: str = "permission",
) -> str:
    did = make_id("decision")
    row: dict[str, object] = {
        "id": did,
        "owner_id": w.owner_id,
        "project_id": w.project_id if project_id is None else project_id,
        "decision_kind": decision_kind,
        "subject_type": subject_type,
        "subject_id": subject_id,
        "outcome": outcome,
        "reason": "test decision",
        "actor_kind": actor_kind,
        "actor_user_id": (
            (w.owner_id if actor_user_id is None else actor_user_id)
            if actor_kind == "human"
            else None
        ),
        "surface": surface,
    }
    if origin == "import":
        row["origin"] = "import"
        row["import_batch_id"] = make_id("import")
        row["imported_at"] = datetime.now(UTC)
    with connect(env) as conn:
        _ins(conn, "decisions", row)
    return did


def _create_grant(
    env: Mapping[str, str],
    w: PermWorld,
    *,
    action_class: str = "ci_rerun",
    tool_ref: str = "github/rerun@1",
    binding_id: str | None = None,
    account_id: str | None = None,
    granted_by: str | None = None,
    allow_when_tainted: bool = False,
    expires_at: datetime | None = None,
    created_at: datetime | None = None,
    decision_id: str | None = None,
    origin: str = "native",
) -> str:
    gid = make_id("grant")
    actor = w.owner_id if granted_by is None else granted_by
    if decision_id is None:
        decision_id = _decision(
            env,
            w,
            subject_type="permission_grants",
            subject_id=gid,
            outcome="approved",
            actor_user_id=actor,
            origin=origin,
        )
    row: dict[str, object] = {
        "id": gid,
        "owner_id": w.owner_id,
        "project_id": w.project_id,
        "binding_id": w.bot_binding_id if binding_id is None else binding_id,
        "account_id": w.bot_account_id if account_id is None else account_id,
        "action_class": action_class,
        "tool_ref": tool_ref,
        "targets": [TARGET],
        "allow_when_tainted": allow_when_tainted,
        "expires_at": expires_at,
        "granted_by_user_id": actor,
        "grant_decision_id": decision_id,
    }
    if created_at is not None:
        row["created_at"] = created_at
    if origin == "import":
        row["origin"] = "import"
        row["import_batch_id"] = make_id("import")
        row["imported_at"] = datetime.now(UTC)
    with connect(env) as conn:
        _ins(conn, "permission_grants", row)
    return gid


def _create_request(
    env: Mapping[str, str],
    w: PermWorld,
    *,
    idempotency_key: str = "idem-1",
    binding_id: str | None = None,
    account_id: str | None = None,
    credential_id: str | None = None,
    run_id: str | None = None,
    action_class: str = "tracker_write",
    expires_at: datetime | None = None,
    created_at: datetime | None = None,
    status: str = "pending",
    origin: str = "native",
    decision_id: str | None = None,
    decided_by: str | None = None,
    decided_at: datetime | None = None,
) -> str:
    rid = make_id("permreq")
    row: dict[str, object] = {
        "id": rid,
        "owner_id": w.owner_id,
        "project_id": w.project_id,
        "run_id": w.open_run_id if run_id is None else run_id,
        "binding_id": w.bot_binding_id if binding_id is None else binding_id,
        "account_id": w.bot_account_id if account_id is None else account_id,
        "credential_id": w.credential_id if credential_id is None else credential_id,
        "action_class": action_class,
        "tool_ref": "github/comment@1",
        "target": TARGET,
        "envelope_sha256": "a" * 64,
        "envelope_object_key": f"envelopes/{w.project_id}/env-{idempotency_key}.bin",
        "idempotency_key": idempotency_key,
        "reason": "no_matching_grant",
        "status": status,
        "expires_at": (
            datetime.now(UTC) + timedelta(hours=1) if expires_at is None else expires_at
        ),
    }
    if created_at is not None:
        row["created_at"] = created_at
    if decision_id is not None:
        row["decision_id"] = decision_id
        row["decided_by_user_id"] = decided_by
        row["decided_at"] = decided_at
    if origin == "import":
        row["origin"] = "import"
        row["import_batch_id"] = make_id("import")
        row["imported_at"] = datetime.now(UTC)
    with connect(env) as conn:
        _ins(conn, "permission_requests", row)
    return rid


# --- Worker role isolation & runs.tainted_at ------------------------------------------


def test_worker_cannot_touch_permission_tables_or_views(perm_world: PermWorld) -> None:
    w = perm_world
    mutable_updates = {
        "permission_grants": "UPDATE public.permission_grants SET revoked_at = now()",
        "permission_grant_uses": "UPDATE public.permission_grant_uses SET id = id",
        "permission_requests": "UPDATE public.permission_requests SET status = 'cancelled'",
        "outside_actions": "UPDATE public.outside_actions SET status = 'failed'",
    }
    for table, update_stmt in mutable_updates.items():
        for stmt in (
            f"SELECT * FROM public.{table}",
            f"INSERT INTO public.{table} DEFAULT VALUES",
            f"DELETE FROM public.{table}",
            f"TRUNCATE public.{table}",
            update_stmt,
        ):
            err = error_of_sql(w.worker_env, stmt)
            assert isinstance(err, psycopg.errors.InsufficientPrivilege), (table, stmt)
            assert err.sqlstate == "42501"
    for view in (
        "active_permission_grants",
        "openappa_policy_current_revisions",
        "openappa_battery_current_revisions",
    ):
        err = error_of_sql(w.worker_env, f"SELECT * FROM public.{view}")
        assert isinstance(err, psycopg.errors.InsufficientPrivilege), view
        assert err.sqlstate == "42501"
    for col in ("credential_id", "account_id"):
        err = error_of_sql(
            w.worker_env, f"SELECT {col} FROM public.project_integration_bindings"
        )
        assert isinstance(err, psycopg.errors.InsufficientPrivilege), col
        assert err.sqlstate == "42501"


def test_worker_can_read_openappa_base_tables_only(perm_world: PermWorld) -> None:
    w = perm_world
    openappa_tables = (
        "openappa_batteries",
        "openappa_policies",
        "openappa_policy_revisions",
        "openappa_battery_revisions",
        "project_openappa_policy_bindings",
        "project_openappa_battery_bindings",
    )
    with connect(w.worker_env) as conn:
        for table in openappa_tables:
            assert run_sql(conn, f"SELECT count(*) FROM public.{table}").fetchone() == (
                0,
            )
    for table in openappa_tables:
        for stmt in (
            f"INSERT INTO public.{table} DEFAULT VALUES",
            f"DELETE FROM public.{table}",
            f"TRUNCATE public.{table}",
            f"UPDATE public.{table} SET id = id",
        ):
            err = error_of_sql(w.worker_env, stmt)
            assert isinstance(err, psycopg.errors.InsufficientPrivilege), (table, stmt)
            assert err.sqlstate == "42501"


def test_tainted_at_is_monotonic_and_inherited_by_worker_child_runs(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    taint_time = datetime.now(UTC) - timedelta(seconds=10)
    # Worker cannot set or update tainted_at directly.
    err = error_of_sql(
        w.worker_env,
        "UPDATE public.runs SET tainted_at = %s WHERE id = %s",
        (taint_time, w.open_run_id),
    )
    assert isinstance(err, psycopg.errors.InsufficientPrivilege)
    err = error_of_sql(
        w.worker_env,
        "INSERT INTO public.runs (id, owner_id, project_id, temporal_workflow_id,"
        " temporal_run_id, status, tainted_at) VALUES (%s, %s, %s, 'w', 'r', 'running', %s)",
        (make_id("run"), w.owner_id, w.project_id, taint_time),
    )
    assert isinstance(err, psycopg.errors.InsufficientPrivilege)

    # App role stamps tainted_at once; clearing or changing it fails with P0001.
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.runs SET tainted_at = %s WHERE id = %s",
            (taint_time, w.open_run_id),
        )
    for new_val in (None, taint_time + timedelta(seconds=5)):
        err = error_of_sql(
            w.app_env,
            "UPDATE public.runs SET tainted_at = %s WHERE id = %s",
            (new_val, w.open_run_id),
        )
        assert err is not None and err.sqlstate == "P0001"

    # Worker inserts a child run without mentioning tainted_at; trigger inherits it.
    child_id = make_id("run")
    with connect(w.worker_env) as conn:
        run_sql(
            conn,
            "INSERT INTO public.runs (id, owner_id, project_id, parent_run_id,"
            " temporal_workflow_id, temporal_run_id, status)"
            " VALUES (%s, %s, %s, %s, 'wf-child', 'tr-child', 'running')",
            (child_id, w.owner_id, w.project_id, w.open_run_id),
        )
    inherited = scalar(
        w.app_env, f"SELECT tainted_at FROM public.runs WHERE id = '{child_id}'"
    )
    assert inherited == taint_time

    # Deleting a tainted run (to shed taint via DELETE + re-INSERT) fails (P0001),
    # for both platform_app (even with purge GUC set) and a fresh owner session
    # without agent_director.purge.
    err = error_of_sql(w.app_env, "DELETE FROM public.runs WHERE id = %s", (child_id,))
    assert err is not None and err.sqlstate == "P0001"
    err = error_of_sql(
        w.owner_env, "DELETE FROM public.runs WHERE id = %s", (child_id,)
    )
    assert err is not None and err.sqlstate == "P0001"
    with (
        pytest.raises(psycopg.Error) as exc,
        connect(w.app_env, autocommit=False) as conn,
    ):
        run_sql(conn, "SET LOCAL agent_director.purge = 'on'")
        run_sql(conn, "DELETE FROM public.runs WHERE id = %s", (child_id,))
    assert exc.value.sqlstate == "P0001"

    # Provenance columns on runs are immutable, so platform_app cannot insert an
    # untainted child with origin='import' and flip it to origin='native'.
    imp_child = make_id("run")
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "INSERT INTO public.runs (id, owner_id, project_id, parent_run_id,"
            " temporal_workflow_id, temporal_run_id, status, origin,"
            " import_batch_id, imported_at)"
            " VALUES (%s, %s, %s, %s, 'wf-imp', 'tr-imp', 'running', 'import',"
            " %s, now())",
            (imp_child, w.owner_id, w.project_id, w.open_run_id, make_id("import")),
        )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.runs SET origin = 'native', import_batch_id = NULL,"
        " imported_at = NULL WHERE id = %s",
        (imp_child,),
    )
    assert err is not None and err.sqlstate == "P0001"


# --- Decision attribution triggers ----------------------------------------------------


@pytest.mark.parametrize(
    ("label", "kwargs"),
    [
        ("agent_actor", {"actor_kind": "agent"}),
        ("virtual_developer", {"actor_kind": "virtual_developer"}),
        ("system_actor", {"actor_kind": "system"}),
        ("api_surface", {"surface": "api"}),
        ("break_glass_on_grant", {"surface": "break_glass"}),
        ("wrong_outcome", {"outcome": "denied"}),
        ("wrong_kind", {"decision_kind": "task_arbitration"}),
        ("imported_decision", {"origin": "import"}),
    ],
)
def test_grant_decision_rejects_invalid_attribution(
    perm_world: PermWorld, label: str, kwargs: dict[str, Any]
) -> None:
    w = perm_world
    gid = make_id("grant")
    did = _decision(
        w.owner_env,
        w,
        subject_type="permission_grants",
        subject_id=gid,
        **kwargs,
    )
    with connect(w.app_env) as conn:
        with pytest.raises(psycopg.Error) as exc:
            _ins(
                conn,
                "permission_grants",
                {
                    "id": gid,
                    "owner_id": w.owner_id,
                    "project_id": w.project_id,
                    "binding_id": w.bot_binding_id,
                    "account_id": w.bot_account_id,
                    "action_class": "ci_rerun",
                    "tool_ref": f"github/{label}@1",
                    "targets": [TARGET],
                    "granted_by_user_id": w.owner_id,
                    "grant_decision_id": did,
                },
            )
        assert exc.value.sqlstate == "P0001", label


def test_cross_subject_decision_replay_fails(perm_world: PermWorld) -> None:
    w = perm_world
    gid = make_id("grant")
    req_id = make_id("permreq")
    did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_id,
        outcome="approved",
    )
    with connect(w.app_env) as conn:
        with pytest.raises(psycopg.Error) as exc:
            _ins(
                conn,
                "permission_grants",
                {
                    "id": gid,
                    "owner_id": w.owner_id,
                    "project_id": w.project_id,
                    "binding_id": w.bot_binding_id,
                    "account_id": w.bot_account_id,
                    "action_class": "ci_rerun",
                    "tool_ref": "github/replay@1",
                    "targets": [TARGET],
                    "granted_by_user_id": w.owner_id,
                    "grant_decision_id": did,
                },
            )
        assert exc.value.sqlstate == "P0001"


def test_break_glass_succeeds_for_grant_revoke_but_fails_for_request_decide(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    gid = _create_grant(w.app_env, w)
    bg_revoke = _decision(
        w.app_env,
        w,
        subject_type="permission_grants",
        subject_id=gid,
        outcome="revoked",
        surface="break_glass",
    )
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_grants"
            " SET revoked_at = now(), revoked_by_user_id = %s,"
            " revoke_decision_id = %s, revoke_reason = 'user_revoked'"
            " WHERE id = %s",
            (w.owner_id, bg_revoke, gid),
        )
    assert (
        scalar(
            w.app_env,
            f"SELECT revoke_reason FROM public.permission_grants WHERE id = '{gid}'",
        )
        == "user_revoked"
    )

    req_id = _create_request(w.app_env, w, idempotency_key="bg-req")
    bg_approve = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_id,
        outcome="approved",
        surface="break_glass",
    )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_requests"
        " SET status = 'approved', decision_id = %s,"
        " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
        (bg_approve, w.owner_id, req_id),
    )
    assert err is not None and err.sqlstate == "P0001"


# --- Person-account rules & CHECK constraints -----------------------------------------


def test_person_account_grant_and_request_require_represented_user(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    # Wrong user (owner_id instead of other_user_id) fails on grant.
    with pytest.raises(psycopg.Error) as exc:
        _create_grant(
            w.app_env,
            w,
            binding_id=w.person_binding_id,
            account_id=w.person_account_id,
            granted_by=w.owner_id,
        )
    assert exc.value.sqlstate == "P0001"

    # Represented user cannot opt in to allow_when_tainted on person account.
    with pytest.raises(psycopg.Error) as exc:
        _create_grant(
            w.app_env,
            w,
            binding_id=w.person_binding_id,
            account_id=w.person_account_id,
            granted_by=w.other_user_id,
            allow_when_tainted=True,
        )
    assert exc.value.sqlstate == "P0001"

    # Represented user succeeds with expires_at=None (optional end date for person accounts).
    gid = _create_grant(
        w.app_env,
        w,
        binding_id=w.person_binding_id,
        account_id=w.person_account_id,
        granted_by=w.other_user_id,
        expires_at=None,
    )
    assert gid.startswith("grant-")

    # Wrong user cannot approve a person-account request; represented user can.
    req_id = _create_request(
        w.app_env,
        w,
        idempotency_key="person-req",
        binding_id=w.person_binding_id,
        account_id=w.person_account_id,
        credential_id=w.person_credential_id,
    )
    wrong_did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_id,
        outcome="approved",
        actor_user_id=w.owner_id,
    )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_requests"
        " SET status = 'approved', decision_id = %s,"
        " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
        (wrong_did, w.owner_id, req_id),
    )
    assert err is not None and err.sqlstate == "P0001"

    right_did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_id,
        outcome="approved",
        actor_user_id=w.other_user_id,
    )
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_requests"
            " SET status = 'approved', decision_id = %s,"
            " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
            (right_did, w.other_user_id, req_id),
        )


def test_check_constraints_reject_strictly_gated_empty_targets_and_unsafe_fields(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    # Strictly gated action_class in permission_grants fails (23514).
    for strict_class in (
        "code_publish",
        "pr_auto_merge",
        "outbound_voice",
        "host_exec",
        "capability_proposal",
    ):
        with pytest.raises(psycopg.errors.CheckViolation):
            _create_grant(w.app_env, w, action_class=strict_class)

    # Prose/code classes cannot opt in to allow_when_tainted (23514).
    for prose_class in (
        "message_send",
        "tracker_write",
        "browser_submit",
        "external_api_write",
    ):
        with pytest.raises(psycopg.errors.CheckViolation):
            _create_grant(
                w.app_env, w, action_class=prose_class, allow_when_tainted=True
            )

    # Empty targets array fails (23514).
    gid = make_id("grant")
    did = _decision(w.app_env, w, subject_type="permission_grants", subject_id=gid)
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.permission_grants (id, owner_id, project_id, binding_id,"
        " account_id, action_class, tool_ref, targets, granted_by_user_id,"
        " grant_decision_id) VALUES (%s, %s, %s, %s, %s, 'ci_rerun', 't/a@1',"
        " '[]'::jsonb, %s, %s)",
        (
            gid,
            w.owner_id,
            w.project_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.owner_id,
            did,
        ),
    )
    assert isinstance(err, psycopg.errors.CheckViolation)

    # Malformed / cross-project envelope_object_key and unsafe external_ref fail (23514).
    for bad_key in (
        f"envelopes/{w.other_project_id}/x.bin",
        f"envelopes/{w.project_id}/../x.bin",
        "other/x.bin",
    ):
        err = error_of_sql(
            w.app_env,
            "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
            " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
            " account_id, envelope_sha256, envelope_object_key, status)"
            " VALUES (%s, %s, %s, %s, %s, 'agent', 'ci_rerun', 't/a@1', %s, %s,"
            " %s, %s, 'refused')",
            (
                make_id("outact"),
                w.owner_id,
                w.project_id,
                w.open_run_id,
                f"bad-key-{bad_key}",
                w.bot_binding_id,
                w.bot_account_id,
                "c" * 64,
                bad_key,
            ),
        )
        assert isinstance(err, psycopg.errors.CheckViolation), bad_key

    for bad_ref in (
        "https://" + "alice" + "@" + "github.com/org/repo",
        "https://github.com/org/repo?token=abc",
        "https://github.com/org/repo#frag",
        "https://github.com/org/repo\nline",
    ):
        err = error_of_sql(
            w.app_env,
            "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
            " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
            " account_id, envelope_sha256, envelope_object_key, status, external_ref)"
            " VALUES (%s, %s, %s, %s, %s, 'agent', 'ci_rerun', 't/a@1', %s, %s,"
            " %s, %s, 'refused', %s)",
            (
                make_id("outact"),
                w.owner_id,
                w.project_id,
                w.open_run_id,
                f"bad-ref-{bad_ref}",
                w.bot_binding_id,
                w.bot_account_id,
                "d" * 64,
                f"envelopes/{w.project_id}/ok.bin",
                bad_ref,
            ),
        )
        assert isinstance(err, psycopg.errors.CheckViolation), bad_ref


# --- Immutability, uniqueness, revocation guard, binding rotation, and imports --------


def test_grant_immutability_uniqueness_and_spoof_guards(perm_world: PermWorld) -> None:
    w = perm_world
    gid = _create_grant(w.app_env, w)

    # Duplicate active native grant for same (project_id, binding_id, action_class, tool_ref) fails (23505).
    with pytest.raises(psycopg.errors.UniqueViolation):
        _create_grant(w.app_env, w)

    # Updating scope columns as platform_app fails (42501).
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_grants SET tool_ref = 'github/other@1' WHERE id = %s",
        (gid,),
    )
    assert isinstance(err, psycopg.errors.InsufficientPrivilege)

    # Direct platform_app spoofing of system binding-change revoke_reason fails (P0001).
    for spoof_reason in (
        "binding_account_changed",
        "binding_credential_changed",
        "expired",
    ):
        err = error_of_sql(
            w.app_env,
            "UPDATE public.permission_grants"
            " SET revoked_at = now(), revoke_reason = %s WHERE id = %s",
            (spoof_reason, gid),
        )
        assert err is not None and err.sqlstate == "P0001", spoof_reason

    # DELETE fails as platform_app (42501).
    for table in (
        "permission_grants",
        "permission_grant_uses",
        "permission_requests",
        "outside_actions",
    ):
        err = error_of_sql(w.app_env, f"DELETE FROM public.{table}")
        assert isinstance(err, psycopg.errors.InsufficientPrivilege), table


def test_binding_rotation_auto_revokes_grants_and_expires_requests(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    gid = _create_grant(w.app_env, w)
    req_pending = _create_request(w.app_env, w, idempotency_key="rot-pending")
    req_approved = _create_request(w.app_env, w, idempotency_key="rot-approved")
    did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_approved,
        outcome="approved",
    )
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_requests"
            " SET status = 'approved', decision_id = %s,"
            " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
            (did, w.owner_id, req_approved),
        )
        # Rotate credential_id on the binding.
        run_sql(
            conn,
            "UPDATE public.project_integration_bindings"
            " SET credential_id = %s WHERE id = %s",
            (w.alt_credential_id, w.bot_binding_id),
        )

    assert (
        scalar(
            w.app_env,
            f"SELECT revoke_reason FROM public.permission_grants WHERE id = '{gid}'",
        )
        == "binding_credential_changed"
    )
    for rid in (req_pending, req_approved):
        assert (
            scalar(
                w.app_env,
                f"SELECT status FROM public.permission_requests WHERE id = '{rid}'",
            )
            == "expired"
        )
    # Subsequent grant use on the auto-revoked grant fails (P0001).
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.permission_grant_uses (id, owner_id, project_id, grant_id,"
        " run_id, idempotency_key, subject_key) VALUES (%s, %s, %s, %s, %s, 'u1', 'k1')",
        (make_id("guse"), w.owner_id, w.project_id, gid, w.open_run_id),
    )
    assert err is not None and err.sqlstate == "P0001"


def test_request_lifecycle_and_outside_actions_enforcement(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    # Native insert with status != 'pending' or closed run fails (P0001).
    with pytest.raises(psycopg.Error) as exc:
        _create_request(
            w.app_env, w, idempotency_key="closed-run", run_id=w.closed_run_id
        )
    assert exc.value.sqlstate == "P0001"
    with pytest.raises(psycopg.Error) as exc:
        _create_request(w.app_env, w, idempotency_key="non-pending", status="expired")
    assert exc.value.sqlstate == "P0001"

    req_id = _create_request(w.app_env, w, idempotency_key="lifecycle-1")
    # Extending expires_at fails (P0001).
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_requests SET expires_at = expires_at + interval '1 day'"
        " WHERE id = %s",
        (req_id,),
    )
    assert err is not None and err.sqlstate == "P0001"

    # Referencing a non-consumed request from a dispatched outside_action fails (P0001).
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
        " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
        " account_id, credential_id, envelope_sha256, envelope_object_key,"
        " permission_request_id, status)"
        " VALUES (%s, %s, %s, %s, 'lifecycle-1', 'agent', 'tracker_write',"
        " 'github/comment@1', %s, %s, %s, %s, %s, %s, 'dispatched')",
        (
            make_id("outact"),
            w.owner_id,
            w.project_id,
            w.open_run_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.credential_id,
            "a" * 64,
            f"envelopes/{w.project_id}/env-lifecycle-1.bin",
            req_id,
        ),
    )
    assert err is not None and err.sqlstate == "P0001"

    # Approve -> consume -> dispatch -> succeed!
    did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_id,
        outcome="approved",
    )
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_requests SET status = 'approved', decision_id = %s,"
            " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
            (did, w.owner_id, req_id),
        )
        run_sql(
            conn,
            "UPDATE public.permission_requests SET status = 'consumed', consumed_at = now()"
            " WHERE id = %s",
            (req_id,),
        )

    # Moving the consumed approval to a different action_class, envelope, or tool fails (P0001).
    for field, bad_val in (
        ("action_class", "host_exec"),
        ("tool_ref", "github/other@1"),
        ("envelope_sha256", "b" * 64),
        ("idempotency_key", "other-idem"),
        ("credential_id", w.alt_credential_id),
    ):
        bad_row: dict[str, object] = {
            "id": make_id("outact"),
            "owner_id": w.owner_id,
            "project_id": w.project_id,
            "run_id": w.open_run_id,
            "idempotency_key": "lifecycle-1",
            "caller_kind": "agent",
            "action_class": "tracker_write",
            "tool_ref": "github/comment@1",
            "binding_id": w.bot_binding_id,
            "account_id": w.bot_account_id,
            "credential_id": w.credential_id,
            "envelope_sha256": "a" * 64,
            "envelope_object_key": f"envelopes/{w.project_id}/env-lifecycle-1.bin",
            "permission_request_id": req_id,
            "status": "dispatched",
        }
        bad_row[field] = bad_val
        with pytest.raises(psycopg.Error) as exc, connect(w.app_env) as conn:
            _ins(conn, "outside_actions", bad_row)
        assert exc.value.sqlstate == "P0001", field

    with connect(w.app_env) as conn:
        act_id = _ins(
            conn,
            "outside_actions",
            {
                "id": make_id("outact"),
                "owner_id": w.owner_id,
                "project_id": w.project_id,
                "run_id": w.open_run_id,
                "idempotency_key": "lifecycle-1",
                "caller_kind": "agent",
                "action_class": "tracker_write",
                "tool_ref": "github/comment@1",
                "binding_id": w.bot_binding_id,
                "account_id": w.bot_account_id,
                "credential_id": w.credential_id,
                "envelope_sha256": "a" * 64,
                "envelope_object_key": f"envelopes/{w.project_id}/env-lifecycle-1.bin",
                "permission_request_id": req_id,
                "status": "dispatched",
            },
        )
    # Reusing the same permission_request_id on a second outside_actions row fails (23505).
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
        " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
        " account_id, credential_id, envelope_sha256, envelope_object_key,"
        " permission_request_id, status)"
        " VALUES (%s, %s, %s, %s, 'lifecycle-1', 'agent', 'tracker_write',"
        " 'github/comment@1', %s, %s, %s, %s, %s, %s, 'dispatched')",
        (
            make_id("outact"),
            w.owner_id,
            w.project_id,
            w.open_run_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.credential_id,
            "a" * 64,
            f"envelopes/{w.project_id}/env-lifecycle-1.bin",
            req_id,
        ),
    )
    assert err is not None and err.sqlstate == "23505"
    # Updating dispatched -> refused fails (P0001).
    err = error_of_sql(
        w.app_env,
        "UPDATE public.outside_actions SET status = 'refused' WHERE id = %s",
        (act_id,),
    )
    assert err is not None and err.sqlstate == "P0001"
    # Updating dispatched -> succeeded with finished_at succeeds; second update fails.
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.outside_actions SET status = 'succeeded', finished_at = now(),"
            " external_ref = 'https://github.com/org/repo/issues/1' WHERE id = %s",
            (act_id,),
        )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.outside_actions SET status = 'failed', finished_at = now()"
        " WHERE id = %s",
        (act_id,),
    )
    assert err is not None and err.sqlstate == "P0001"
    # DELETE on permission_requests is blocked even for the owner (delete-guarded).
    err = error_of_sql(
        w.owner_env,
        "DELETE FROM public.permission_requests WHERE id = %s",
        (req_id,),
    )
    assert err is not None and err.sqlstate == "P0001"


def test_imported_grants_and_requests_are_never_executable(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    imp_grant = _create_grant(w.owner_env, w, origin="import")
    # Native grant for the same tuple succeeds (partial unique excludes origin='import').
    native_grant = _create_grant(w.app_env, w, origin="native")
    # active_permission_grants view includes only native_grant, never imp_grant.
    with connect(w.app_env) as conn:
        visible = {
            row[0]
            for row in run_sql(
                conn, "SELECT id FROM public.active_permission_grants"
            ).fetchall()
        }
    assert visible == {native_grant}

    # Imported grant cannot be revoked/mutated by platform_app (OLD.origin = 'native').
    imp_rev_did = _decision(
        w.app_env,
        w,
        subject_type="permission_grants",
        subject_id=imp_grant,
        outcome="revoked",
    )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_grants SET revoked_at = now(), revoked_by_user_id = %s,"
        " revoke_decision_id = %s, revoke_reason = 'user_revoked' WHERE id = %s",
        (w.owner_id, imp_rev_did, imp_grant),
    )
    assert err is not None and err.sqlstate == "P0001"

    # Native grant_use referencing imported grant fails (P0001).
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.permission_grant_uses (id, owner_id, project_id, grant_id,"
        " run_id, idempotency_key, subject_key) VALUES (%s, %s, %s, %s, %s, 'imp-u', 'k')",
        (make_id("guse"), w.owner_id, w.project_id, imp_grant, w.open_run_id),
    )
    assert err is not None and err.sqlstate == "P0001"

    # Imported permission_request cannot change status at all (approved, expired, cancelled).
    imp_req = _create_request(
        w.owner_env, w, idempotency_key="imp-req", origin="import"
    )
    did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=imp_req,
        outcome="approved",
    )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_requests SET status = 'approved', decision_id = %s,"
        " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
        (did, w.owner_id, imp_req),
    )
    assert err is not None and err.sqlstate == "P0001"
    for next_status in ("expired", "cancelled"):
        err = error_of_sql(
            w.app_env,
            "UPDATE public.permission_requests SET status = %s WHERE id = %s",
            (next_status, imp_req),
        )
        assert err is not None and err.sqlstate == "P0001"


def test_native_grant_cannot_be_inserted_revoked_and_restored_is_owner_only(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    # Direct native INSERT already revoked with binding_account_changed or expired fails.
    gid = make_id("grant")
    did = _decision(
        w.app_env,
        w,
        subject_type="permission_grants",
        subject_id=gid,
        outcome="approved",
    )
    now = datetime.now(UTC)
    with pytest.raises(psycopg.Error) as exc, connect(w.app_env) as conn:
        _ins(
            conn,
            "permission_grants",
            {
                "id": gid,
                "owner_id": w.owner_id,
                "project_id": w.project_id,
                "binding_id": w.bot_binding_id,
                "account_id": w.bot_account_id,
                "action_class": "ci_rerun",
                "tool_ref": "github/pre-revoked@1",
                "targets": [TARGET],
                "granted_by_user_id": w.owner_id,
                "grant_decision_id": did,
                "created_at": now - timedelta(minutes=5),
                "revoked_at": now,
                "revoke_reason": "binding_account_changed",
            },
        )
    assert exc.value.sqlstate == "P0001"

    # platform_app cannot set revoke_reason = 'restored'; table owner can (1.7 disaster recovery).
    live_gid = _create_grant(w.app_env, w, tool_ref="github/restore-check@1")
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_grants SET revoked_at = now(), revoke_reason = 'restored'"
        " WHERE id = %s",
        (live_gid,),
    )
    assert err is not None and err.sqlstate == "P0001"
    with connect(w.owner_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_grants SET revoked_at = now(), revoke_reason = 'restored'"
            " WHERE id = %s",
            (live_gid,),
        )
    assert (
        scalar(
            w.app_env,
            f"SELECT revoke_reason FROM public.permission_grants WHERE id = '{live_gid}'",
        )
        == "restored"
    )


def test_binding_access_downgrade_revokes_native_and_leaves_imports_intact(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    imp_grant = _create_grant(
        w.owner_env, w, tool_ref="github/access-imp@1", origin="import"
    )
    native_grant = _create_grant(w.app_env, w, tool_ref="github/access-nat@1")
    imp_req = _create_request(
        w.owner_env, w, idempotency_key="acc-imp", origin="import"
    )
    native_req = _create_request(w.app_env, w, idempotency_key="acc-nat")

    # Downgrading access from 'change' to 'read' revokes native grants and expires native requests only.
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.project_integration_bindings SET access = 'read' WHERE id = %s",
            (w.bot_binding_id,),
        )
    assert (
        scalar(
            w.app_env,
            f"SELECT revoke_reason FROM public.permission_grants WHERE id = '{native_grant}'",
        )
        == "binding_access_changed"
    )
    assert (
        scalar(
            w.app_env,
            f"SELECT revoked_at FROM public.permission_grants WHERE id = '{imp_grant}'",
        )
        is None
    )
    assert (
        scalar(
            w.app_env,
            f"SELECT status FROM public.permission_requests WHERE id = '{native_req}'",
        )
        == "expired"
    )
    assert (
        scalar(
            w.app_env,
            f"SELECT status FROM public.permission_requests WHERE id = '{imp_req}'",
        )
        == "pending"
    )
    # Direct spoofing of binding_access_changed by platform_app fails (P0001).
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.project_integration_bindings SET access = 'change' WHERE id = %s",
            (w.bot_binding_id,),
        )
    fresh_grant = _create_grant(w.app_env, w, tool_ref="github/spoof-access@1")
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_grants SET revoked_at = now(),"
        " revoke_reason = 'binding_access_changed' WHERE id = %s",
        (fresh_grant,),
    )
    assert err is not None and err.sqlstate == "P0001"


def test_grant_use_parity_and_missing_references_raise_23503(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    gid = _create_grant(w.app_env, w, tool_ref="github/guse-parity@1")
    guse_id = make_id("guse")
    with connect(w.app_env) as conn:
        _ins(
            conn,
            "permission_grant_uses",
            {
                "id": guse_id,
                "owner_id": w.owner_id,
                "project_id": w.project_id,
                "grant_id": gid,
                "run_id": w.open_run_id,
                "idempotency_key": "guse-idem-1",
                "subject_key": "check:github:repo:agent-director/platform:c1",
            },
        )
    # Duplicate (grant_id, idempotency_key) fails with 23505.
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.permission_grant_uses (id, owner_id, project_id, grant_id,"
        " run_id, idempotency_key, subject_key) VALUES (%s, %s, %s, %s, %s, 'guse-idem-1', 'k')",
        (make_id("guse"), w.owner_id, w.project_id, gid, w.open_run_id),
    )
    assert err is not None and err.sqlstate == "23505"

    # Mismatched tool_ref on outside_actions citing grant_use_id fails (P0001).
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
        " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
        " account_id, credential_id, envelope_sha256, envelope_object_key,"
        " grant_use_id, status)"
        " VALUES (%s, %s, %s, %s, 'guse-idem-1', 'workflow_step', 'ci_rerun',"
        " 'github/wrong-tool@1', %s, %s, %s, %s, %s, %s, 'dispatched')",
        (
            make_id("outact"),
            w.owner_id,
            w.project_id,
            w.open_run_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.credential_id,
            "c" * 64,
            f"envelopes/{w.project_id}/guse-1.bin",
            guse_id,
        ),
    )
    assert err is not None and err.sqlstate == "P0001"

    # Matching outside_actions insert succeeds; reusing grant_use_id fails (23505).
    with connect(w.app_env) as conn:
        _ins(
            conn,
            "outside_actions",
            {
                "id": make_id("outact"),
                "owner_id": w.owner_id,
                "project_id": w.project_id,
                "run_id": w.open_run_id,
                "idempotency_key": "guse-idem-1",
                "caller_kind": "workflow_step",
                "action_class": "ci_rerun",
                "tool_ref": "github/guse-parity@1",
                "binding_id": w.bot_binding_id,
                "account_id": w.bot_account_id,
                "credential_id": w.credential_id,
                "envelope_sha256": "c" * 64,
                "envelope_object_key": f"envelopes/{w.project_id}/guse-1.bin",
                "grant_use_id": guse_id,
                "status": "dispatched",
            },
        )
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
        " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
        " account_id, credential_id, envelope_sha256, envelope_object_key,"
        " grant_use_id, status)"
        " VALUES (%s, %s, %s, %s, 'guse-idem-1', 'workflow_step', 'ci_rerun',"
        " 'github/guse-parity@1', %s, %s, %s, %s, %s, %s, 'dispatched')",
        (
            make_id("outact"),
            w.owner_id,
            w.project_id,
            w.open_run_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.credential_id,
            "c" * 64,
            f"envelopes/{w.project_id}/guse-1b.bin",
            guse_id,
        ),
    )
    assert err is not None and err.sqlstate == "23505"
    # Missing referenced permission_request_id and grant_use_id both raise 23503.
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
        " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
        " account_id, credential_id, envelope_sha256, envelope_object_key,"
        " permission_request_id, status)"
        " VALUES (%s, %s, %s, %s, 'missing-req', 'agent', 'tracker_write',"
        " 'github/comment@1', %s, %s, %s, %s, %s, %s, 'dispatched')",
        (
            make_id("outact"),
            w.owner_id,
            w.project_id,
            w.open_run_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.credential_id,
            "e" * 64,
            f"envelopes/{w.project_id}/missing-req.bin",
            make_id("permreq"),
        ),
    )
    assert err is not None and err.sqlstate == "23503"
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.outside_actions (id, owner_id, project_id, run_id,"
        " idempotency_key, caller_kind, action_class, tool_ref, binding_id,"
        " account_id, credential_id, envelope_sha256, envelope_object_key,"
        " grant_use_id, status)"
        " VALUES (%s, %s, %s, %s, 'missing-guse', 'workflow_step', 'ci_rerun',"
        " 'github/guse-parity@1', %s, %s, %s, %s, %s, %s, 'dispatched')",
        (
            make_id("outact"),
            w.owner_id,
            w.project_id,
            w.open_run_id,
            w.bot_binding_id,
            w.bot_account_id,
            w.credential_id,
            "d" * 64,
            f"envelopes/{w.project_id}/missing.bin",
            make_id("guse"),
        ),
    )
    assert err is not None and err.sqlstate == "23503"


def test_concurrent_grant_revocation_blocks_grant_use(perm_world: PermWorld) -> None:
    w = perm_world
    gid = _create_grant(w.app_env, w, tool_ref="github/race-revoke@1")
    rev_did = _decision(
        w.app_env,
        w,
        subject_type="permission_grants",
        subject_id=gid,
        outcome="revoked",
    )
    err = race(
        w.app_env,
        lambda c: run_sql(
            c,
            "UPDATE public.permission_grants SET revoked_at = now(),"
            " revoked_by_user_id = %s, revoke_decision_id = %s,"
            " revoke_reason = 'user_revoked' WHERE id = %s",
            (w.owner_id, rev_did, gid),
        ),
        lambda c: run_sql(
            c,
            "INSERT INTO public.permission_grant_uses (id, owner_id, project_id,"
            " grant_id, run_id, idempotency_key, subject_key)"
            " VALUES (%s, %s, %s, %s, %s, 'race-u1', 'k1')",
            (make_id("guse"), w.owner_id, w.project_id, gid, w.open_run_id),
        ),
    )
    assert err is not None and err.sqlstate == "P0001"


def test_concurrent_binding_rotation_blocks_grant_use(perm_world: PermWorld) -> None:
    w = perm_world
    gid = _create_grant(w.app_env, w, tool_ref="github/race-rot@1")
    err = race(
        w.app_env,
        lambda c: run_sql(
            c,
            "UPDATE public.project_integration_bindings SET credential_id = %s"
            " WHERE id = %s",
            (w.alt_credential_id, w.bot_binding_id),
        ),
        lambda c: run_sql(
            c,
            "INSERT INTO public.permission_grant_uses (id, owner_id, project_id,"
            " grant_id, run_id, idempotency_key, subject_key)"
            " VALUES (%s, %s, %s, %s, %s, 'race-rot-u1', 'k1')",
            (make_id("guse"), w.owner_id, w.project_id, gid, w.open_run_id),
        ),
    )
    assert err is not None and err.sqlstate == "P0001"


def test_concurrent_parent_taint_is_inherited_by_worker_child(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    taint_time = datetime.now(UTC) - timedelta(seconds=5)
    child_id = make_id("run")
    err = race(
        w.app_env,
        lambda c: run_sql(
            c,
            "UPDATE public.runs SET tainted_at = %s WHERE id = %s",
            (taint_time, w.open_run_id),
        ),
        lambda c: run_sql(
            c,
            "INSERT INTO public.runs (id, owner_id, project_id, parent_run_id,"
            " temporal_workflow_id, temporal_run_id, status)"
            " VALUES (%s, %s, %s, %s, 'wf-race-child', 'tr-race-child', 'running')",
            (child_id, w.owner_id, w.project_id, w.open_run_id),
        ),
        blocked_env=w.worker_env,
    )
    assert err is None
    assert (
        scalar(w.app_env, f"SELECT tainted_at FROM public.runs WHERE id = '{child_id}'")
        == taint_time
    )


def test_concurrent_binding_rotation_blocks_request_consume(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    req_id = _create_request(w.app_env, w, idempotency_key="race-consume-1")
    did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=req_id,
        outcome="approved",
    )
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_requests SET status = 'approved', decision_id = %s,"
            " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
            (did, w.owner_id, req_id),
        )
    # Lock binding FOR SHARE first (matching binding-rotation lock order) before consuming.
    err = race(
        w.app_env,
        lambda c: run_sql(
            c,
            "UPDATE public.project_integration_bindings SET credential_id = %s"
            " WHERE id = %s",
            (w.alt_credential_id, w.bot_binding_id),
        ),
        lambda c: (
            run_sql(
                c,
                "SELECT 1 FROM public.project_integration_bindings"
                " WHERE id = %s FOR SHARE",
                (w.bot_binding_id,),
            ),
            run_sql(
                c,
                "UPDATE public.permission_requests SET status = 'consumed',"
                " consumed_at = now() WHERE id = %s",
                (req_id,),
            ),
        ),
    )
    assert err is not None and err.sqlstate == "P0001"


def test_expired_grants_and_requests_and_attribution_mismatches(
    perm_world: PermWorld,
) -> None:
    w = perm_world
    now = datetime.now(UTC)
    # Expired grant is hidden from active_permission_grants, rejected by grant_uses,
    # and can be revoked by platform_app with revoke_reason = 'expired'.
    exp_gid = _create_grant(
        w.app_env,
        w,
        tool_ref="github/expired-grant@1",
        created_at=now - timedelta(hours=2),
        expires_at=now - timedelta(hours=1),
    )
    assert (
        scalar(
            w.app_env,
            f"SELECT count(*) FROM public.active_permission_grants WHERE id = '{exp_gid}'",
        )
        == 0
    )
    err = error_of_sql(
        w.app_env,
        "INSERT INTO public.permission_grant_uses (id, owner_id, project_id, grant_id,"
        " run_id, idempotency_key, subject_key) VALUES (%s, %s, %s, %s, %s, 'exp-u', 'k')",
        (make_id("guse"), w.owner_id, w.project_id, exp_gid, w.open_run_id),
    )
    assert err is not None and err.sqlstate == "P0001"
    with connect(w.app_env) as conn:
        run_sql(
            conn,
            "UPDATE public.permission_grants SET revoked_at = now(),"
            " revoke_reason = 'expired' WHERE id = %s",
            (exp_gid,),
        )

    # Expired pending permission_requests cannot be approved (P0001).
    exp_req = _create_request(
        w.app_env,
        w,
        idempotency_key="exp-req-1",
        created_at=now - timedelta(hours=2),
        expires_at=now - timedelta(hours=1),
    )
    exp_did = _decision(
        w.app_env,
        w,
        subject_type="permission_requests",
        subject_id=exp_req,
        outcome="approved",
    )
    err = error_of_sql(
        w.app_env,
        "UPDATE public.permission_requests SET status = 'approved', decision_id = %s,"
        " decided_by_user_id = %s, decided_at = now() WHERE id = %s",
        (exp_did, w.owner_id, exp_req),
    )
    assert err is not None and err.sqlstate == "P0001"

    # Grant decision with wrong actor_user_id or mismatched binding account_id fails.
    gid = make_id("grant")
    other_user_did = _decision(
        w.app_env,
        w,
        subject_type="permission_grants",
        subject_id=gid,
        actor_user_id=w.other_user_id,
    )
    with pytest.raises(psycopg.Error) as exc, connect(w.app_env) as conn:
        _ins(
            conn,
            "permission_grants",
            {
                "id": gid,
                "owner_id": w.owner_id,
                "project_id": w.project_id,
                "binding_id": w.bot_binding_id,
                "account_id": w.bot_account_id,
                "action_class": "ci_rerun",
                "tool_ref": "github/wrong-actor@1",
                "targets": [TARGET],
                "granted_by_user_id": w.owner_id,
                "grant_decision_id": other_user_did,
            },
        )
    assert exc.value.sqlstate == "P0001"

    # Binding account_id mismatch on grant insert fails (P0001).
    with pytest.raises(psycopg.Error) as exc:
        _create_grant(
            w.app_env,
            w,
            binding_id=w.bot_binding_id,
            account_id=w.person_account_id,
            tool_ref="github/mismatch-acct@1",
        )
    assert exc.value.sqlstate == "P0001"

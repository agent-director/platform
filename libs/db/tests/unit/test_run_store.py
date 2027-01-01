"""Tests for ``agent_director_db.run_store`` and strict ``run_events`` validation.

Every ``run_store`` call in this file executes through the real, narrowed
``platform_worker`` database role (``migrated_db.worker``), never as the table
owner or superuser.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from _catalogue_support import GOOD_CONTRACT
from _import_support import Signer, app_engine, clones, export_signed, rewrite_rows
from _migration_support import DbEnv, connect, run_sql
from psycopg.types.json import Jsonb
from sqlalchemy import Engine, event, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session

from agent_director_db.engine import create_async, create_sync
from agent_director_db.ids import make_id, prefix_for
from agent_director_db.models.config_schemas import RowValidationError
from agent_director_db.models.runs import PAYLOAD_MAX_BYTES, RunEvent
from agent_director_db.run_store import (
    MAX_EVENT_LIST_LIMIT,
    MAX_RUN_LIST_LIMIT,
    MAX_SNAPSHOT_EDGES,
    MAX_SNAPSHOT_STEPS,
    Closed,
    Refused,
    RunEventConflict,
    RunIdentity,
    RunIdentityConflict,
    RunNotRecordable,
    Snapshot,
    Written,
    append_events,
    close_run,
    ensure_run,
    get_run,
    interrupt_open_runs,
    list_events,
    list_runs,
    load_snapshot,
)
from agent_director_db.yamlio import ExportRefused, ImportRejectCode, ImportRejected
from agent_director_db.yamlio.import_ import import_bundle
from agent_director_db.yamlio.records import _canonical as validate_record_row
from contracts.run_events import (
    MAX_RUN_DEFINITIONS,
    RUN_EVENT_PAYLOADS,
    RunErrorCode,
    RunEventRecord,
    RunEventType,
    RunStartedPayload,
    StepStartedPayload,
    StepSucceededPayload,
)
from contracts.run_types import RunRequest

_MAC = "key-1:" + "0123456789abcdef" * 4
_EVENT_ERROR: dict[str, Any] = {
    "code": "step_failed",
    "definitions": [],
    "nodes": ["step-a"],
    "exit_code": 1,
}
_PAUSE: dict[str, object] = {"pause_id": "pause-a" + "1" * 23, "kind": "question"}
_OBJECT_REF: dict[str, object] = {
    "key": "runs/run-a" + "1" * 23 + "/pause-0",
    "mac": _MAC,
    "size": 7,
}
_EVENT_EXAMPLES: dict[RunEventType, dict[str, Any]] = {
    RunEventType.run_started: {
        "request_mac": _MAC,
        "definitions": [
            {
                "kind": "workflows",
                "slug": "main-flow",
                "id": "workflow-a" + "1" * 23,
                "version": 1,
            }
        ],
    },
    RunEventType.run_refused: {
        "error": {"code": "invalid_reference", "definitions": [], "nodes": []},
        "fields": ["task_id"],
    },
    RunEventType.run_succeeded: {},
    RunEventType.run_failed: {"error": _EVENT_ERROR},
    RunEventType.run_cancelled: {"request_mac": _MAC},
    RunEventType.run_paused: _PAUSE | {"prompt_ref": _OBJECT_REF},
    RunEventType.run_resumed: _PAUSE
    | {"verdict": "answered", "answer_ref": _OBJECT_REF},
    RunEventType.run_pause_expired: _PAUSE,
    RunEventType.run_pause_cancelled: _PAUSE,
    RunEventType.run_killed: {
        "error": {"code": "killed", "definitions": [], "nodes": ["a"]}
    },
    RunEventType.step_started: {},
    RunEventType.step_succeeded: {"attempts": 1, "output_bytes": 42},
    RunEventType.step_failed: {
        "attempts": 1,
        "output_bytes": 0,
        "error": _EVENT_ERROR,
    },
    RunEventType.step_skipped: {},
    RunEventType.turn_finished: {"turn": 1, "tool_calls": 2},
}


def _adapt(value: object) -> object:
    return Jsonb(value) if isinstance(value, (dict, list)) else value


class _Seeder:
    """Seeds catalogue, bindings, projects, tasks and accounts using the owner role."""

    def __init__(self, db: DbEnv) -> None:
        self.db = db
        self.owner_id = make_id("user")
        self.project_id = make_id("project")
        self.other_project_id = make_id("project")
        with connect(db.owner) as conn:
            self._put(
                conn,
                "users",
                {
                    "id": self.owner_id,
                    "login": "alice",
                    "display_name": "Alice",
                },
            )
            self._put(
                conn,
                "projects",
                {
                    "id": self.project_id,
                    "owner_id": self.owner_id,
                    "slug": "alpha",
                    "name": "Alpha",
                },
            )
            self._put(
                conn,
                "projects",
                {
                    "id": self.other_project_id,
                    "owner_id": self.owner_id,
                    "slug": "beta",
                    "name": "Beta",
                },
            )
            conn.commit()

    def _put(self, conn: Any, table: str, row: dict[str, Any]) -> str:
        cols = ", ".join(f'"{k}"' for k in row)
        marks = ", ".join(["%s"] * len(row))
        run_sql(
            conn,
            f'INSERT INTO public."{table}" ({cols}) VALUES ({marks})',
            [_adapt(v) for v in row.values()],
        )
        return str(row.get("id", ""))

    def insert(self, table: str, row: dict[str, Any]) -> str:
        with connect(self.db.owner) as conn:
            rid = self._put(conn, table, row)
            conn.commit()
        return rid

    def exec(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        with connect(self.db.owner) as conn:
            run_sql(conn, sql, params)
            conn.commit()

    def model(
        self,
        slug: str,
        *,
        name: str | None = None,
        is_global: bool = True,
        overrides_id: str | None = None,
        bind_to: str | None = None,
        version: int = 1,
    ) -> str:
        mid = make_id("model")
        with connect(self.db.owner, autocommit=False) as conn:
            self._put(
                conn,
                "logical_models",
                {
                    "id": mid,
                    "owner_id": self.owner_id,
                    "slug": slug,
                    "name": name or f"Model {slug}",
                    "is_global": is_global,
                    "overrides_id": overrides_id,
                    "version": version,
                },
            )
            self._put(
                conn,
                "model_deployments",
                {
                    "id": make_id("deploy"),
                    "owner_id": self.owner_id,
                    "logical_model_id": mid,
                    "position": 0,
                    "provider": "anthropic",
                    "upstream_model": "claude-sonnet-4",
                },
            )
            if bind_to is not None:
                self._put(
                    conn,
                    "project_logical_model_bindings",
                    {
                        "id": make_id("binding"),
                        "owner_id": self.owner_id,
                        "project_id": bind_to,
                        "logical_model_id": mid,
                    },
                )
            conn.commit()
        return mid

    def profile(
        self,
        slug: str,
        *,
        body: str = "Follow rules.",
        is_global: bool = True,
        overrides_id: str | None = None,
        bind_to: str | None = None,
        version: int = 1,
    ) -> str:
        pid = make_id("profile")
        self.insert(
            "instruction_profiles",
            {
                "id": pid,
                "owner_id": self.owner_id,
                "slug": slug,
                "name": f"Profile {slug}",
                "category": "behaviors",
                "body": body,
                "is_global": is_global,
                "overrides_id": overrides_id,
                "version": version,
            },
        )
        if bind_to is not None:
            self.insert(
                "project_instruction_profile_bindings",
                {
                    "id": make_id("binding"),
                    "owner_id": self.owner_id,
                    "project_id": bind_to,
                    "instruction_profile_id": pid,
                },
            )
        return pid

    def variant(
        self,
        slug: str,
        *,
        prefix: str = "Be concise.",
        is_global: bool = True,
        overrides_id: str | None = None,
        bind_to: str | None = None,
        version: int = 1,
    ) -> str:
        vid = make_id("variant")
        self.insert(
            "variants",
            {
                "id": vid,
                "owner_id": self.owner_id,
                "slug": slug,
                "name": f"Variant {slug}",
                "prompt_prefix": prefix,
                "is_global": is_global,
                "overrides_id": overrides_id,
                "version": version,
            },
        )
        if bind_to is not None:
            self.insert(
                "project_variant_bindings",
                {
                    "id": make_id("binding"),
                    "owner_id": self.owner_id,
                    "project_id": bind_to,
                    "variant_id": vid,
                },
            )
        return vid

    def agent(
        self,
        slug: str,
        model_id: str,
        *,
        is_global: bool = True,
        overrides_id: str | None = None,
        bind_to: str | None = None,
        profiles: list[tuple[str, int, int]] | None = None,
        variants: list[str] | None = None,
        version: int = 1,
    ) -> str:
        aid = make_id("agent")
        self.insert(
            "agents",
            {
                "id": aid,
                "owner_id": self.owner_id,
                "slug": slug,
                "name": f"Agent {slug}",
                "logical_model_id": model_id,
                "default_tool_scope": {"allowed": [], "denied": []},
                "is_global": is_global,
                "overrides_id": overrides_id,
                "version": version,
            },
        )
        for pid, priority, position in profiles or []:
            self.insert(
                "agent_instruction_profiles",
                {
                    "owner_id": self.owner_id,
                    "agent_id": aid,
                    "instruction_profile_id": pid,
                    "priority": priority,
                    "position": position,
                },
            )
        for vid in variants or []:
            self.insert(
                "agent_variants",
                {
                    "owner_id": self.owner_id,
                    "agent_id": aid,
                    "variant_id": vid,
                },
            )
        if bind_to is not None:
            self.insert(
                "project_agent_bindings",
                {
                    "id": make_id("binding"),
                    "owner_id": self.owner_id,
                    "project_id": bind_to,
                    "agent_id": aid,
                },
            )
        return aid

    def integration(
        self,
        slug: str,
        *,
        name: str | None = None,
        is_global: bool = True,
        overrides_id: str | None = None,
        provider: str | None = None,
        version: int = 1,
    ) -> str:
        iid = make_id("integ")
        self.insert(
            "integrations",
            {
                "id": iid,
                "owner_id": self.owner_id,
                "slug": slug,
                "name": name or f"Integration {slug}",
                "kind": "platform_mcp",
                "transport": {"kind": "http", "url": f"https://{slug}.example.com/mcp"},
                "provider": provider,
                "is_global": is_global,
                "overrides_id": overrides_id,
                "version": version,
            },
        )
        return iid

    def bind_integration(
        self,
        project_id: str,
        integration_id: str,
        name: str,
        *,
        access: str = "read",
        provider_for_cred: str | None = None,
    ) -> str:
        account_id: str | None = None
        cred_id: str | None = None
        if provider_for_cred is not None:
            area_id = make_id("area")
            self.insert(
                "data_areas",
                {
                    "id": area_id,
                    "owner_id": self.owner_id,
                    "slug": f"area-{area_id[-6:]}",
                    "name": "Area",
                },
            )
            self.insert(
                "project_areas",
                {
                    "owner_id": self.owner_id,
                    "project_id": project_id,
                    "area_id": area_id,
                },
            )
            account_id = make_id(prefix_for("outside_accounts"))
            self.insert(
                "outside_accounts",
                {
                    "id": account_id,
                    "owner_id": self.owner_id,
                    "area_id": area_id,
                    "provider": provider_for_cred,
                    "slug": f"acct-{account_id[-6:]}",
                    "name": "Bot Account",
                    "kind": "bot",
                },
            )
            cred_id = make_id(prefix_for("credentials"))
            self.insert(
                "credentials",
                {
                    "id": cred_id,
                    "owner_id": self.owner_id,
                    "slug": f"cred-{cred_id[-6:]}",
                    "scope": "project",
                    "project_id": project_id,
                    "credential_type": "api_token",
                    "integration_id": integration_id,
                    "account_id": account_id,
                },
            )
        bid = make_id("binding")
        self.insert(
            "project_integration_bindings",
            {
                "id": bid,
                "owner_id": self.owner_id,
                "project_id": project_id,
                "integration_id": integration_id,
                "name": name,
                "access": access,
                "account_id": account_id,
                "credential_id": cred_id,
            },
        )
        return bid

    def block(
        self,
        slug: str,
        *,
        block_kind: str = "deterministic",
        agent_id: str | None = None,
        command: list[str] | None = None,
        is_global: bool = True,
        overrides_id: str | None = None,
        bind_to: str | None = None,
        requirements: list[tuple[str, str, str]] | None = None,
        override_logical_model_id: str | None = None,
        version: int = 1,
    ) -> str:
        bid = make_id("block")
        self.insert(
            "blocks",
            {
                "id": bid,
                "owner_id": self.owner_id,
                "slug": slug,
                "name": f"Block {slug}",
                "block_kind": block_kind,
                "agent_id": agent_id,
                "contract": GOOD_CONTRACT,
                "command": (
                    command
                    if command is not None
                    else (["echo", "ok"] if block_kind == "deterministic" else None)
                ),
                "override_logical_model_id": override_logical_model_id,
                "is_global": is_global,
                "overrides_id": overrides_id,
                "version": version,
            },
        )
        for req_name, integ_id, access in requirements or []:
            self.insert(
                "block_integration_requirements",
                {
                    "owner_id": self.owner_id,
                    "block_id": bid,
                    "name": req_name,
                    "integration_id": integ_id,
                    "access": access,
                },
            )
        if bind_to is not None:
            self.insert(
                "project_block_bindings",
                {
                    "id": make_id("binding"),
                    "owner_id": self.owner_id,
                    "project_id": bind_to,
                    "block_id": bid,
                },
            )
        return bid

    def workflow(
        self,
        slug: str,
        *,
        nodes: list[dict[str, Any]],
        edges: list[tuple[str, str, int, str | None]] | None = None,
        name: str | None = None,
        is_global: bool = True,
        overrides_id: str | None = None,
        bind_to: str | None = None,
        version: int = 1,
    ) -> str:
        wid = make_id("workflow")
        with connect(self.db.owner, autocommit=False) as conn:
            self._put(
                conn,
                "workflows",
                {
                    "id": wid,
                    "owner_id": self.owner_id,
                    "slug": slug,
                    "name": name or f"Workflow {slug}",
                    "is_global": is_global,
                    "overrides_id": overrides_id,
                    "version": version,
                },
            )
            node_id_by_key: dict[str, str] = {}
            node_prefix = prefix_for("workflow_nodes")
            edge_prefix = prefix_for("workflow_edges")
            for spec in nodes:
                nid = make_id(node_prefix)
                row = {
                    "id": nid,
                    "owner_id": self.owner_id,
                    "workflow_id": wid,
                    **spec,
                }
                self._put(conn, "workflow_nodes", row)
                node_id_by_key[spec["node_key"]] = nid
            for from_key, to_key, position, condition in edges or []:
                self._put(
                    conn,
                    "workflow_edges",
                    {
                        "id": make_id(edge_prefix),
                        "owner_id": self.owner_id,
                        "workflow_id": wid,
                        "from_node_id": node_id_by_key[from_key],
                        "to_node_id": node_id_by_key[to_key],
                        "position": position,
                        "condition": condition,
                    },
                )
            if bind_to is not None:
                self._put(
                    conn,
                    "project_workflow_bindings",
                    {
                        "id": make_id("binding"),
                        "owner_id": self.owner_id,
                        "project_id": bind_to,
                        "workflow_id": wid,
                    },
                )
            conn.commit()
        return wid

    def task(self, project_id: str, title: str = "T") -> str:
        tid = make_id("task")
        self.insert(
            "tasks",
            {
                "id": tid,
                "owner_id": self.owner_id,
                "project_id": project_id,
                "title": title,
                "task_origin": "operator",
                "workflow_profile": "full",
                "lineage_root_id": tid,
            },
        )
        return tid

    def request(
        self,
        workflow_id: str,
        *,
        workflow_version: int = 1,
        project_id: str | None = None,
        owner_id: str | None = None,
        task_id: str | None = None,
        parent_run_id: str | None = None,
        run_id: str | None = None,
    ) -> RunRequest:
        return RunRequest(
            run_id=run_id or make_id("run"),
            owner_id=owner_id or self.owner_id,
            project_id=project_id or self.project_id,
            workflow_id=workflow_id,
            workflow_version=workflow_version,
            task_id=task_id,
            parent_run_id=parent_run_id,
        )


@contextmanager
def _worker_engine(db: DbEnv) -> Generator[Engine]:
    engine = create_sync(db.worker)
    try:
        yield engine
    finally:
        engine.dispose()


def _make_identity(
    seeder: _Seeder,
    *,
    run_id: str | None = None,
    project_id: str | None = None,
    workflow_id: str | None = None,
    workflow_version: int | None = None,
    task_id: str | None = None,
    parent_run_id: str | None = None,
    temporal_workflow_id: str | None = None,
    temporal_run_id: str | None = None,
) -> RunIdentity:
    rid = run_id or make_id("run")
    return RunIdentity(
        run_id=rid,
        owner_id=seeder.owner_id,
        project_id=project_id or seeder.project_id,
        temporal_workflow_id=temporal_workflow_id or f"wf-{rid}",
        temporal_run_id=temporal_run_id or f"tr-{rid}",
        workflow_id=workflow_id,
        workflow_version=workflow_version,
        task_id=task_id,
        parent_run_id=parent_run_id,
    )


# --- Strict RunEvent validation across ORM, append_events, and records import ----------


@pytest.mark.parametrize("event_type", sorted(RUN_EVENT_PAYLOADS))
@pytest.mark.parametrize(
    "forbidden_field", ["message", "response_body", "traceback", "tool_output"]
)
def test_run_event_free_text_fields_are_refused_by_orm_append_events_and_import(
    migrated_db: DbEnv,
    event_type: RunEventType,
    forbidden_field: str,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    with _worker_engine(migrated_db) as engine, engine.begin() as conn:
        ensure_run(conn, identity)

    bad_payload = _event_example(event_type, identity.run_id) | {
        forbidden_field: "secret-text"
    }

    # 1. ORM insert refuses it.
    app = app_engine(migrated_db)
    try:
        with Session(app) as session:
            session.add(
                RunEvent(
                    owner_id=seeder.owner_id,
                    project_id=seeder.project_id,
                    run_id=identity.run_id,
                    seq=1,
                    event_type=event_type.value,
                    payload=bad_payload,
                )
            )
            with pytest.raises(RowValidationError) as exc:
                session.flush()
            assert "secret-text" not in str(exc.value)
    finally:
        app.dispose()

    # 2. Core insert via append_events (even bypassing RunEventRecord via model_construct).
    forged_event = RunEventRecord.model_construct(
        seq=1,
        event_type=event_type,
        node_key=None,
        payload=cast("Any", bad_payload),
        payload_object_key=None,
    )
    with _worker_engine(migrated_db) as engine, engine.begin() as conn:
        with pytest.raises(RowValidationError) as exc:
            append_events(conn, identity.run_id, [forged_event])
        assert "secret-text" not in str(exc.value)

    # 3. Records import validation refuses it without leaking the secret value.
    with pytest.raises(ImportRejected) as imp_exc:
        validate_record_row(
            RunEvent,
            {
                "id": make_id(prefix_for("run_events")),
                "owner_id": seeder.owner_id,
                "project_id": seeder.project_id,
                "run_id": identity.run_id,
                "seq": 1,
                "event_type": event_type.value,
                "node_key": None,
                "payload": bad_payload,
                "payload_object_key": None,
            },
            "run_events[0]",
        )
    assert imp_exc.value.code is ImportRejectCode.INVALID
    assert "secret-text" not in str(imp_exc.value)


def _event_example(event_type: RunEventType, run_id: str) -> dict[str, Any]:
    """The example of ``event_type`` whose stored objects belong to ``run_id``."""
    ref = _OBJECT_REF | {"key": f"runs/{run_id}/pause-0"}
    return {
        name: ref if name in {"prompt_ref", "answer_ref"} else value
        for name, value in _EVENT_EXAMPLES[event_type].items()
    }


def test_run_event_all_types_pass_orm_append_events_and_records_roundtrip(
    pg_server: Any,
    _migrated_template: Any,
    tmp_path: Path,
) -> None:
    import shutil

    with clones(pg_server, _migrated_template, 2) as (source, target):
        seeder = _Seeder(source)
        run_orm = _make_identity(seeder)
        run_core = _make_identity(seeder)
        with _worker_engine(source) as engine, engine.begin() as conn:
            ensure_run(conn, run_orm)
            ensure_run(conn, run_core)

        # ORM insert of all event types.
        app = app_engine(source)
        try:
            with Session(app) as session:
                for seq, et in enumerate(sorted(RUN_EVENT_PAYLOADS), start=1):
                    session.add(
                        RunEvent(
                            owner_id=seeder.owner_id,
                            project_id=seeder.project_id,
                            run_id=run_orm.run_id,
                            seq=seq,
                            event_type=et.value,
                            node_key="step-a/sub-1",
                            payload=_event_example(et, run_orm.run_id),
                            payload_object_key=f"runs/{run_orm.run_id}/detail-{seq:064x}",
                        )
                    )
                session.commit()
        finally:
            app.dispose()

        # Core insert via append_events of all event types as worker role
        # (ending with run.succeeded so the terminal status matches the final event).
        ordered_types = [
            *(
                et
                for et in sorted(RUN_EVENT_PAYLOADS)
                if et != RunEventType.run_succeeded
            ),
            RunEventType.run_succeeded,
        ]
        records = [
            RunEventRecord(
                seq=seq,
                event_type=et,
                node_key="step-a/sub-1",
                payload=RUN_EVENT_PAYLOADS[et].model_validate(
                    _event_example(et, run_core.run_id)
                ),
                payload_object_key=f"runs/{run_core.run_id}/detail-{seq:064x}",
            )
            for seq, et in enumerate(ordered_types, start=1)
        ]
        with _worker_engine(source) as engine, engine.begin() as conn:
            res = append_events(conn, run_core.run_id, records, status="succeeded")
            assert res == Written(inserted=len(records), last_seq=len(records))

        # Export from source and import into target.
        signer = Signer(tmp_path)
        bundle = export_signed(
            app_engine(source), signer, tmp_path / "bundle", include_records=True
        )
        import_bundle(
            app_engine(target),
            bundle,
            merge=False,
            actor="alice",
            trusted_keys=signer.trusted,
        )

        # Tampering the bundle with any forbidden free-text field or invalid field is refused
        # when reading run_events.0001.yaml (merge=False so record files are actually validated).
        bad_updates: tuple[tuple[Callable[[list[dict[str, Any]]], None], str], ...] = (
            (
                lambda rows: rows[0].update(
                    payload=rows[0]["payload"] | {"message": "x"}
                ),
                "payload",
            ),
            (
                lambda rows: rows[1].update(
                    payload=rows[1]["payload"] | {"response_body": "x"}
                ),
                "payload",
            ),
            (
                lambda rows: rows[2].update(
                    payload=rows[2]["payload"] | {"traceback": "x"}
                ),
                "payload",
            ),
            (
                lambda rows: rows[3].update(
                    payload=rows[3]["payload"] | {"tool_output": "x"}
                ),
                "payload",
            ),
            (lambda rows: rows[0].update(event_type="unknown.event"), "event_type"),
            (lambda rows: rows[0].update(node_key="a/b/c/d/e/f"), "node_key"),
            (
                lambda rows: rows[0].update(
                    payload_object_key=f"runs/{make_id('run')}/detail-{'0' * 64}"
                ),
                "payload",
            ),
            (lambda rows: rows[0].update(seq=0), "seq"),
        )
        for bad_update, expected_field in bad_updates:
            tampered = tmp_path / f"tampered-{id(bad_update)}"
            shutil.copytree(bundle, tampered)
            rewrite_rows(tampered, signer, "run_events.0001.yaml", bad_update)
            with pytest.raises(ImportRejected) as err:
                import_bundle(
                    app_engine(target),
                    tampered,
                    merge=False,
                    actor="alice",
                    trusted_keys=signer.trusted,
                )
            assert err.value.code is ImportRejectCode.INVALID
            assert "run_events.0001" in str(err.value)
            assert expected_field in str(err.value)


@pytest.mark.parametrize("bad_seq", [0, -1, True, False, 1.5, "1"])
def test_run_event_seq_below_one_is_refused_by_orm_and_import(
    migrated_db: DbEnv, bad_seq: Any
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    with _worker_engine(migrated_db) as engine, engine.begin() as conn:
        ensure_run(conn, identity)
    values: dict[str, Any] = {
        "id": make_id(prefix_for("run_events")),
        "owner_id": seeder.owner_id,
        "project_id": seeder.project_id,
        "run_id": identity.run_id,
        "seq": bad_seq,
        "event_type": RunEventType.step_started.value,
        "payload": {},
    }

    app = app_engine(migrated_db)
    try:
        with Session(app) as session:
            session.add(RunEvent(**values))
            with pytest.raises(RowValidationError, match="seq"):
                session.flush()
    finally:
        app.dispose()

    with pytest.raises(ImportRejected, match="seq"):
        validate_record_row(RunEvent, values, "run_events[0]")


def test_run_event_unknown_type_and_model_construct_refused_by_append_events(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    with _worker_engine(migrated_db) as engine, engine.begin() as conn:
        ensure_run(conn, identity)

        # Unknown event type.
        bad_type = RunEventRecord.model_construct(
            seq=1,
            event_type=cast("Any", "custom.event"),
            node_key=None,
            payload=StepStartedPayload(),
            payload_object_key=None,
        )
        with pytest.raises(RowValidationError):
            append_events(conn, identity.run_id, [bad_type])

        # model_construct payload with invalid field values.
        bad_payload = StepSucceededPayload.model_construct(
            attempts=-5, output_bytes=cast("Any", "nope")
        )
        forged = RunEventRecord.model_construct(
            seq=1,
            event_type=RunEventType.step_succeeded,
            node_key=None,
            payload=bad_payload,
            payload_object_key=None,
        )
        with pytest.raises(RowValidationError):
            append_events(conn, identity.run_id, [forged])

        # Object key belonging to a different run is refused.
        other_run_key = f"runs/{make_id('run')}/detail-{'0' * 64}"
        wrong_key = RunEventRecord(
            seq=1,
            event_type=RunEventType.step_started,
            payload=StepStartedPayload(),
            payload_object_key=other_run_key,
        )
        with pytest.raises(RowValidationError):
            append_events(conn, identity.run_id, [wrong_key])


# --- load_snapshot (all run as platform_worker) ----------------------------------------


def test_snapshot_freezes_full_graph_overrides_and_profile_order(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    m_global = seeder.model("m-global", name="Shared Model", is_global=True)
    m_override = seeder.model(
        "m-override",
        name="Shared Model",
        is_global=False,
        overrides_id=m_global,
        bind_to=seeder.project_id,
    )
    p_low = seeder.profile("p-low", body="Low priority")
    p_high_2 = seeder.profile("p-high-2", body="High pos 2")
    p_high_1 = seeder.profile("p-high-1", body="High pos 1")
    v1 = seeder.variant("v-concise", prefix="Be brief.")
    a_id = seeder.agent(
        "a-main",
        m_global,
        profiles=[(p_low, 10, 0), (p_high_2, 1, 2), (p_high_1, 1, 1)],
        variants=[v1],
    )
    integ_id = seeder.integration("github", provider="github")
    seeder.bind_integration(
        seeder.project_id,
        integ_id,
        "github",
        access="change",
        provider_for_cred="github",
    )
    b1 = seeder.block(
        "b-llm",
        block_kind="llm",
        agent_id=a_id,
        requirements=[("github", integ_id, "read")],
    )
    b2 = seeder.block("b-det", block_kind="deterministic", command=["echo", "hi"])
    child_wf = seeder.workflow(
        "child-wf",
        nodes=[{"node_key": "leaf", "node_kind": "block", "block_id": b2}],
    )
    root_wf = seeder.workflow(
        "root-wf",
        nodes=[
            {
                "node_key": "first",
                "node_kind": "block",
                "block_id": b1,
                "parameter_overrides": {"temp": 0.2},
            },
            {
                "node_key": "nested",
                "node_kind": "workflow",
                "child_workflow_id": child_wf,
            },
        ],
        edges=[("first", "nested", 1, "status == 'succeeded'")],
    )

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        snap = load_snapshot(conn, seeder.request(root_wf))

    assert isinstance(snap, Snapshot)
    assert snap.project_id == seeder.project_id
    assert snap.root_workflow_id == root_wf
    assert set(snap.workflows) == {root_wf, child_wf}
    # Logical model override won.
    assert snap.agents[a_id].logical_model_id == m_override
    assert snap.agents[a_id].logical_model_slug == "m-override"
    # Profiles ordered by (priority, position).
    assert [p.slug for p in snap.agents[a_id].instruction_profiles] == [
        "p-high-1",
        "p-high-2",
        "p-low",
    ]
    assert [v.slug for v in snap.agents[a_id].variants] == ["v-concise"]
    # Integration binding frozen without credential_id or account_id.
    bindings = snap.blocks[b1].integration_bindings
    assert len(bindings) == 1
    assert bindings[0].binding_name == "github"
    assert bindings[0].integration_slug == "github"
    assert bindings[0].access == "change"
    # Edges carry node keys and condition.
    assert len(snap.workflows[root_wf].edges) == 1
    assert snap.workflows[root_wf].edges[0].from_node_key == "first"
    assert snap.workflows[root_wf].edges[0].to_node_key == "nested"


def test_snapshot_refuses_archived_changed_invalid_ref_and_missing(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    b = seeder.block("b1")
    wf = seeder.workflow(
        "wf1",
        version=2,
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b}],
    )

    other_task = seeder.task(seeder.other_project_id, "Other")
    other_run = _make_identity(seeder, project_id=seeder.other_project_id)
    with _worker_engine(migrated_db) as engine, engine.begin() as conn:
        ensure_run(conn, other_run)

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        # Missing project -> RunNotRecordable.
        with pytest.raises(RunNotRecordable):
            load_snapshot(conn, seeder.request(wf, project_id=make_id("project")))
        # Missing workflow -> RunNotRecordable.
        with pytest.raises(RunNotRecordable):
            load_snapshot(conn, seeder.request(make_id("workflow")))
        # Wrong version -> definition_changed.
        res = load_snapshot(conn, seeder.request(wf, workflow_version=1))
        assert isinstance(res, Refused)
        assert res.error.code is RunErrorCode.definition_changed
        assert [(d.kind, d.slug) for d in res.error.definitions] == [
            ("workflows", "wf1")
        ]
        # Invalid task_id and parent_run_id (cross-project + missing) together.
        res2 = load_snapshot(
            conn,
            seeder.request(
                wf,
                workflow_version=2,
                task_id=other_task,
                parent_run_id=other_run.run_id,
            ),
        )
        assert isinstance(res2, Refused)
        assert res2.error.code is RunErrorCode.invalid_reference
        assert res2.fields == ("task_id", "parent_run_id")

    # Archived project -> project_archived.
    seeder.exec(
        "UPDATE projects SET state = 'archived', archived_at = now() WHERE id = %s",
        (seeder.project_id,),
    )
    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        res3 = load_snapshot(conn, seeder.request(wf, workflow_version=2))
        assert isinstance(res3, Refused)
        assert res3.error.code is RunErrorCode.project_archived


@pytest.mark.parametrize(
    "unbound_kind",
    [
        "workflows",
        "blocks",
        "agents",
        "logical_models",
        "instruction_profiles",
        "variants",
        "integrations",
    ],
)
def test_snapshot_not_bound_for_each_of_the_seven_kinds(
    migrated_db: DbEnv, unbound_kind: str
) -> None:
    seeder = _Seeder(migrated_db)
    m_id = seeder.model("m1", is_global=(unbound_kind != "logical_models"))
    p_id = seeder.profile("p1", is_global=(unbound_kind != "instruction_profiles"))
    v_id = seeder.variant("v1", is_global=(unbound_kind != "variants"))
    a_id = seeder.agent(
        "a1",
        m_id,
        is_global=(unbound_kind != "agents"),
        profiles=[(p_id, 1, 0)],
        variants=[v_id],
    )
    integ_id = seeder.integration("i1", is_global=True)
    if unbound_kind != "integrations":
        seeder.bind_integration(seeder.project_id, integ_id, "i1", access="read")
    b_id = seeder.block(
        "b1",
        block_kind="llm",
        agent_id=a_id,
        is_global=(unbound_kind != "blocks"),
        requirements=[("i1", integ_id, "read")],
    )
    wf_id = seeder.workflow(
        "wf1",
        is_global=(unbound_kind != "workflows"),
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_id}],
    )

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        res = load_snapshot(conn, seeder.request(wf_id))

    assert isinstance(res, Refused)
    assert res.error.code is RunErrorCode.not_bound
    assert any(d.kind == unbound_kind for d in res.error.definitions)


def test_snapshot_integration_binding_five_rules_and_ambiguity(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)

    # Rule (1): fallback to default_binding_name ONLY when req.name == integration.slug.
    g_jira = seeder.integration("jira", name="Jira", is_global=True)
    o_jira = seeder.integration(
        "jira-local", name="Jira", is_global=False, overrides_id=g_jira
    )
    # Binding named default_binding_name(o_jira.slug, g_jira.slug) == "jira".
    seeder.bind_integration(seeder.project_id, o_jira, "jira", access="read")

    # Block requiring o_jira under name="jira-local" (its own slug) finds "jira" via fallback.
    b_fallback = seeder.block(
        "b-fallback", requirements=[("jira-local", o_jira, "read")]
    )
    wf_fallback = seeder.workflow(
        "wf-fallback",
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_fallback}],
    )

    # Block requiring o_jira under custom alias "work-tracker" does NOT fall back to "jira".
    b_alias = seeder.block("b-alias", requirements=[("work-tracker", o_jira, "read")])
    wf_alias = seeder.workflow(
        "wf-alias",
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_alias}],
    )

    # Rule (2): binding with matching name but DIFFERENT integration is refused.
    other_integ = seeder.integration("slack", is_global=True)
    b_wrong_integ = seeder.block(
        "b-wrong", requirements=[("jira", other_integ, "read")]
    )
    wf_wrong = seeder.workflow(
        "wf-wrong",
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_wrong_integ}],
    )

    # Rule (4): binding has access="read", requirement asks for access="change" -> refused.
    b_access = seeder.block("b-access", requirements=[("jira", o_jira, "change")])
    wf_access = seeder.workflow(
        "wf-access",
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_access}],
    )

    # Rule (5): tool with provider needs credential_set=True.
    gh_integ = seeder.integration("github", is_global=True, provider="github")
    seeder.bind_integration(
        seeder.project_id, gh_integ, "github", access="read", provider_for_cred=None
    )
    b_no_cred = seeder.block("b-nocred", requirements=[("github", gh_integ, "read")])
    wf_nocred = seeder.workflow(
        "wf-nocred",
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_no_cred}],
    )

    # Rule (3): ambiguity — binding binds global AND project also binds an override of it.
    g_linear = seeder.integration("linear", name="Linear", is_global=True)
    o_linear = seeder.integration(
        "linear-custom", name="Linear", is_global=False, overrides_id=g_linear
    )
    seeder.bind_integration(seeder.project_id, g_linear, "linear", access="read")
    seeder.bind_integration(seeder.project_id, o_linear, "linear-alt", access="read")
    b_ambig = seeder.block("b-ambig", requirements=[("linear", g_linear, "read")])
    wf_ambig = seeder.workflow(
        "wf-ambig",
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_ambig}],
    )

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        ok = load_snapshot(conn, seeder.request(wf_fallback))
        assert isinstance(ok, Snapshot)
        assert ok.blocks[b_fallback].integration_bindings[0].binding_name == "jira"

        for bad_wf, expected_slug in (
            (wf_alias, "jira-local"),
            (wf_wrong, "slack"),
            (wf_access, "jira-local"),
            (wf_nocred, "github"),
            (wf_ambig, "linear"),
        ):
            res = load_snapshot(conn, seeder.request(bad_wf))
            assert isinstance(res, Refused), bad_wf
            assert res.error.code is RunErrorCode.not_bound
            assert any(
                d.kind == "integrations" and d.slug == expected_slug
                for d in res.error.definitions
            ), (bad_wf, res.error.definitions)


def test_snapshot_consistent_when_definition_edited_between_reads(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    b = seeder.block("b-edit", command=["echo", "v1"])
    wf = seeder.workflow(
        "wf-edit",
        version=1,
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b}],
    )

    edited = False

    with _worker_engine(migrated_db) as engine:

        def _edit_mid_snapshot(
            _conn: Any,
            _cursor: Any,
            statement: str,
            _params: Any,
            _context: Any,
            _executemany: bool,
        ) -> None:
            nonlocal edited
            # After workflows has been read, edit the block on a second connection.
            if not edited and "FROM blocks" in statement:
                edited = True
                seeder.exec(
                    "UPDATE blocks SET command = %s, version = 2 WHERE id = %s",
                    (Jsonb(["echo", "v2"]), b),
                )
                seeder.exec("UPDATE workflows SET version = 2 WHERE id = %s", (wf,))

        event.listen(engine, "before_cursor_execute", _edit_mid_snapshot)
        try:
            with engine.connect() as conn:
                snap = load_snapshot(conn, seeder.request(wf, workflow_version=1))
        finally:
            event.remove(engine, "before_cursor_execute", _edit_mid_snapshot)

    assert edited
    assert isinstance(snap, Snapshot)
    # REPEATABLE READ saw the pre-edit block version and command.
    assert snap.blocks[b].version == 1
    assert snap.blocks[b].command == ("echo", "v1")

    # A subsequent snapshot at version=1 now sees version=2 and refuses.
    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        refused = load_snapshot(conn, seeder.request(wf, workflow_version=1))
    assert isinstance(refused, Refused)
    assert refused.error.code is RunErrorCode.definition_changed


def test_snapshot_exponential_fanout_refused_in_under_one_second(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    b = seeder.block("b-leaf")
    # Build bottom-up so each workflow satisfies min-1-node at commit time.
    wf_leaf = seeder.workflow(
        "wf-lvl-4",
        nodes=[
            {"node_key": f"leaf-{k:03d}", "node_kind": "block", "block_id": b}
            for k in range(100)
        ],
    )
    child = wf_leaf
    for level in (3, 2, 1, 0):
        child = seeder.workflow(
            f"wf-lvl-{level}",
            nodes=[
                {
                    "node_key": f"n-{k:03d}",
                    "node_kind": "workflow",
                    "child_workflow_id": child,
                }
                for k in range(100)
            ],
        )

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        start = time.monotonic()
        res = load_snapshot(conn, seeder.request(child))
        elapsed = time.monotonic() - start

    assert isinstance(res, Refused)
    assert res.error.code is RunErrorCode.too_large
    assert elapsed < 1.0, f"exponential fanout took {elapsed:.3f}s"


def test_snapshot_refuses_depth_above_five_and_bad_stored_condition(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    b = seeder.block("b1")
    child = seeder.workflow(
        "d-5",
        nodes=[{"node_key": "leaf", "node_kind": "block", "block_id": b}],
    )
    for i in (4, 3, 2, 1, 0):
        child = seeder.workflow(
            f"d-{i}",
            nodes=[
                {
                    "node_key": "next",
                    "node_kind": "workflow",
                    "child_workflow_id": child,
                }
            ],
        )

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        res = load_snapshot(conn, seeder.request(child))
    assert isinstance(res, Refused)
    assert res.error.code is RunErrorCode.too_deep
    assert res.error.nodes == ()

    # Stored legacy free-text condition (bypassed ORM via raw SQL) -> refused, not crash.
    wf_bad = seeder.workflow(
        "wf-bad-cond",
        nodes=[
            {"node_key": "s1", "node_kind": "block", "block_id": b},
            {"node_key": "s2", "node_kind": "block", "block_id": b},
        ],
        edges=[("s1", "s2", 0, "not a valid cel condition !!!")],
    )

    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        res_bad = load_snapshot(conn, seeder.request(wf_bad))
    assert isinstance(res_bad, Refused)
    assert res_bad.error.code is RunErrorCode.engine_error
    assert [(d.kind, d.slug) for d in res_bad.error.definitions] == [
        ("workflows", "wf-bad-cond")
    ]


def test_snapshot_350_max_length_definitions_fit_one_event_and_351_refused(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    m_id = seeder.model("m" * 63, version=9999)
    # 346 instruction_profiles + 1 model + 1 agent + 1 block + 1 workflow = 350 definitions.
    profile_ids: list[str] = []
    with connect(migrated_db.owner) as conn:
        for i in range(346):
            pid = make_id("profile")
            slug = f"p{i:03d}-" + "x" * 58  # 63 chars
            seeder._put(
                conn,
                "instruction_profiles",
                {
                    "id": pid,
                    "owner_id": seeder.owner_id,
                    "slug": slug,
                    "name": "P",
                    "category": "behaviors",
                    "body": "Rule",
                    "is_global": True,
                    "version": 9999,
                },
            )
            profile_ids.append(pid)
        conn.commit()

    a_id = seeder.agent(
        "a" * 63,
        m_id,
        profiles=[(pid, 1, idx) for idx, pid in enumerate(profile_ids)],
        version=9999,
    )
    b_id = seeder.block("b" * 63, block_kind="llm", agent_id=a_id, version=9999)
    wf_id = seeder.workflow(
        "w" * 63,
        version=9999,
        nodes=[{"node_key": "s1", "node_kind": "block", "block_id": b_id}],
    )

    with _worker_engine(migrated_db) as engine:
        with engine.connect() as conn:
            snap = load_snapshot(conn, seeder.request(wf_id, workflow_version=9999))
        assert isinstance(snap, Snapshot)
        assert len(snap.definitions) == MAX_RUN_DEFINITIONS

        # Verify the RunStartedPayload fits PAYLOAD_MAX_BYTES and stores in run_events.
        payload = RunStartedPayload(request_mac=_MAC, definitions=snap.definitions)
        identity = _make_identity(seeder, workflow_id=wf_id, workflow_version=9999)
        with engine.begin() as conn:
            ensure_run(conn, identity)
            res = append_events(
                conn,
                identity.run_id,
                [
                    RunEventRecord(
                        seq=1, event_type=RunEventType.run_started, payload=payload
                    )
                ],
                status="running",
            )
            assert res == Written(inserted=1, last_seq=1)
            size = conn.execute(
                text(
                    "SELECT octet_length(payload::text) FROM run_events WHERE run_id = :r"
                ),
                {"r": identity.run_id},
            ).scalar_one()
            assert size <= PAYLOAD_MAX_BYTES

    # Adding 1 more profile (351 distinct definitions) -> refused as too_large.
    extra_pid = seeder.profile("extra-p", version=9999)
    seeder.insert(
        "agent_instruction_profiles",
        {
            "owner_id": seeder.owner_id,
            "agent_id": a_id,
            "instruction_profile_id": extra_pid,
            "priority": 1,
            "position": 999,
        },
    )
    with _worker_engine(migrated_db) as engine, engine.connect() as conn:
        refused = load_snapshot(conn, seeder.request(wf_id, workflow_version=9999))
    assert isinstance(refused, Refused)
    assert refused.error.code is RunErrorCode.too_large


def test_snapshot_statement_count_does_not_grow_with_node_count(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    b = seeder.block("b-shared")
    wf_small = seeder.workflow(
        "wf-small",
        nodes=[
            {"node_key": f"s-{i}", "node_kind": "block", "block_id": b}
            for i in range(2)
        ],
    )
    wf_big = seeder.workflow(
        "wf-big",
        nodes=[
            {"node_key": f"s-{i:02d}", "node_kind": "block", "block_id": b}
            for i in range(40)
        ],
    )

    counts: list[int] = []
    with _worker_engine(migrated_db) as engine:
        for wf_id in (wf_small, wf_big):
            stmts = 0

            def _count(*_args: Any) -> None:
                nonlocal stmts
                stmts += 1

            event.listen(engine, "before_cursor_execute", _count)
            try:
                with engine.connect() as conn:
                    snap = load_snapshot(conn, seeder.request(wf_id))
                    assert isinstance(snap, Snapshot)
            finally:
                event.remove(engine, "before_cursor_execute", _count)
            counts.append(stmts)

    assert counts[0] == counts[1], f"statement count grew: {counts}"


@pytest.mark.parametrize("isolation_level", [None, "SERIALIZABLE", "AUTOCOMMIT"])
@pytest.mark.parametrize("fails", [False, True])
def test_load_snapshot_leaves_the_connection_writable(
    migrated_db: DbEnv, isolation_level: str | None, fails: bool
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-restore")
    wf = seeder.workflow(
        "w-restore",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )
    identity = _make_identity(seeder)
    seen: set[tuple[str, str]] = set()

    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        if isolation_level is not None:
            conn.execution_options(isolation_level=isolation_level)
        options_before = dict(conn.get_execution_options())
        level_before = conn.get_isolation_level()
        conn.rollback()

        def _record_mode(
            _conn: Any, cursor: Any, statement: str, *_args: object
        ) -> None:
            if statement.startswith("SELECT"):
                raw = cursor.connection
                seen.add(
                    (
                        raw.execute("SHOW transaction_isolation").fetchone()[0],
                        raw.execute("SHOW transaction_read_only").fetchone()[0],
                    )
                )

        event.listen(conn, "before_cursor_execute", _record_mode)
        try:
            if fails:
                with pytest.raises(RunNotRecordable):
                    load_snapshot(conn, seeder.request(make_id("workflow")))
            else:
                assert isinstance(load_snapshot(conn, seeder.request(wf)), Snapshot)
        finally:
            event.remove(conn, "before_cursor_execute", _record_mode)

        # The snapshot itself still ran isolated and read-only.
        assert seen == {("repeatable read", "on")}
        assert not conn.in_transaction()
        assert conn.get_isolation_level() == level_before
        conn.rollback()
        assert conn.get_execution_options().get(
            "isolation_level"
        ) == options_before.get("isolation_level")
        if isolation_level == "AUTOCOMMIT":
            assert (
                conn.execute(text("SHOW transaction_read_only")).scalar_one() == "off"
            )
            conn.rollback()
            conn.execution_options(isolation_level="READ COMMITTED")
        with conn.begin():
            ensure_run(conn, identity)
        assert get_run(conn, seeder.project_id, identity.run_id) is not None


@pytest.mark.parametrize("isolation_level", [None, "SERIALIZABLE", "AUTOCOMMIT"])
@pytest.mark.parametrize("hook_fails", [False, True])
def test_load_snapshot_allows_a_begin_hook_that_runs_sql(
    migrated_db: DbEnv, isolation_level: str | None, hook_fails: bool
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-hook")
    wf = seeder.workflow(
        "w-hook",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )
    modes: list[tuple[str, str]] = []

    def _on_begin(conn: Any) -> None:
        conn.execute(text("SELECT 1"))
        modes.append(
            (
                conn.execute(text("SHOW transaction_isolation")).scalar_one(),
                conn.execute(text("SHOW transaction_read_only")).scalar_one(),
            )
        )
        if hook_fails:
            raise LookupError("hook failed")

    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        if isolation_level is not None:
            conn.execution_options(isolation_level=isolation_level)
        driver: Any = conn.connection.driver_connection
        before = (driver.autocommit, driver.isolation_level, driver.read_only)

        event.listen(conn, "begin", _on_begin)
        try:
            if hook_fails:
                with pytest.raises(LookupError, match="hook failed"):
                    load_snapshot(conn, seeder.request(wf))
            else:
                assert isinstance(load_snapshot(conn, seeder.request(wf)), Snapshot)
        finally:
            event.remove(conn, "begin", _on_begin)

        assert modes == [("repeatable read", "on")]
        assert (driver.autocommit, driver.isolation_level, driver.read_only) == before
        if isolation_level == "AUTOCOMMIT":
            assert (
                conn.execute(text("SHOW transaction_read_only")).scalar_one() == "off"
            )
            conn.rollback()
            conn.execution_options(isolation_level="READ COMMITTED")
        with conn.begin():
            ensure_run(conn, _make_identity(seeder))


@pytest.mark.parametrize("isolation_level", [None, "SERIALIZABLE", "AUTOCOMMIT"])
@pytest.mark.parametrize("fails", [False, True])
def test_load_snapshot_restores_an_async_connection(
    migrated_db: DbEnv, isolation_level: str | None, fails: bool
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-async")
    wf = seeder.workflow(
        "w-async",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )
    modes: list[tuple[str, str]] = []

    def _on_begin(conn: Any) -> None:
        modes.append(
            (
                conn.execute(text("SHOW transaction_isolation")).scalar_one(),
                conn.execute(text("SHOW transaction_read_only")).scalar_one(),
            )
        )

    async def _run() -> None:
        engine = create_async(migrated_db.worker)
        try:
            async with engine.connect() as conn:
                if isolation_level is not None:
                    await conn.execution_options(isolation_level=isolation_level)
                driver: Any = (await conn.get_raw_connection()).driver_connection
                before = (driver.autocommit, driver.isolation_level, driver.read_only)
                event.listen(conn.sync_connection, "begin", _on_begin)
                try:
                    if fails:
                        with pytest.raises(RunNotRecordable):
                            await conn.run_sync(
                                load_snapshot, seeder.request(make_id("workflow"))
                            )
                    else:
                        snap = await conn.run_sync(load_snapshot, seeder.request(wf))
                        assert isinstance(snap, Snapshot)
                finally:
                    event.remove(conn.sync_connection, "begin", _on_begin)
                assert modes == [("repeatable read", "on")]
                assert (
                    driver.autocommit,
                    driver.isolation_level,
                    driver.read_only,
                ) == before
                if isolation_level == "AUTOCOMMIT":
                    assert (
                        await conn.execute(text("SHOW transaction_read_only"))
                    ).scalar_one() == "off"
                    await conn.rollback()
                    await conn.execution_options(isolation_level="READ COMMITTED")
                async with conn.begin():
                    await conn.run_sync(ensure_run, _make_identity(seeder))
        finally:
            await engine.dispose()

    asyncio.run(_run())


def test_load_snapshot_handles_setup_restore_errors_and_invalidated_connection(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-err")
    wf = seeder.workflow(
        "w-err",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )

    # 1. Error mid-setup (set_read_only fails after set_autocommit/set_isolation_level)
    #    still restores the earlier driver mutations.
    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        dbapi = cast("Any", conn.connection.dbapi_connection)
        driver = cast("Any", conn.connection.driver_connection)
        before = (driver.autocommit, driver.isolation_level, driver.read_only)
        orig_set_ro = dbapi.set_read_only

        def _boom_on_true(value: Any) -> Any:
            if value is True:
                raise RuntimeError("set_read_only failed")
            return orig_set_ro(value)

        dbapi.set_read_only = _boom_on_true
        try:
            with pytest.raises(RuntimeError, match="set_read_only failed"):
                load_snapshot(conn, seeder.request(wf))
        finally:
            dbapi.set_read_only = orig_set_ro
        assert not conn.invalidated
        assert (driver.autocommit, driver.isolation_level, driver.read_only) == before

    # 2. Failure (including BaseException such as asyncio.CancelledError) during
    #    finally restoration invalidates the connection so a read-only connection
    #    is never returned to the pool.
    for exc_type in (RuntimeError, asyncio.CancelledError):
        with _worker_engine(migrated_db) as eng, eng.connect() as conn:
            dbapi = cast("Any", conn.connection.dbapi_connection)
            orig_rollback = dbapi.rollback

            def _boom_rollback(err_cls: type[BaseException] = exc_type) -> Any:
                raise err_cls("rollback failed")

            dbapi.rollback = _boom_rollback
            try:
                with pytest.raises(exc_type, match="rollback failed"):
                    load_snapshot(conn, seeder.request(wf))
            finally:
                dbapi.rollback = orig_rollback
            assert conn.invalidated

    # 3. Connection invalidated inside the snapshot transaction skips restore cleanly.
    with _worker_engine(migrated_db) as eng, eng.connect() as conn:

        def _invalidate(c: Any) -> None:
            c.invalidate()
            raise RuntimeError("connection lost")

        event.listen(conn, "begin", _invalidate)
        try:
            with pytest.raises(RuntimeError, match="connection lost"):
                load_snapshot(conn, seeder.request(wf))
        finally:
            event.remove(conn, "begin", _invalidate)
        assert conn.invalidated


# --- ensure_run, append_events, close_run, interrupt_open_runs -------------------------


def test_ensure_run_idempotent_concurrent_and_conflict(migrated_db: DbEnv) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)

    # Two workers racing ensure_run with the same identity leave one row.
    barrier = threading.Barrier(2)
    results: list[Any] = []
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            with _worker_engine(migrated_db) as eng, eng.begin() as conn:
                barrier.wait(timeout=5)
                results.append(ensure_run(conn, identity))
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    assert not errors
    assert len(results) == 2
    assert results[0].id == results[1].id == identity.run_id

    # Repeating with a different project_id under the same run_id raises RunIdentityConflict.
    wrong_project = _make_identity(
        seeder,
        run_id=identity.run_id,
        project_id=seeder.other_project_id,
        temporal_workflow_id=identity.temporal_workflow_id,
        temporal_run_id=identity.temporal_run_id,
    )
    with (
        _worker_engine(migrated_db) as eng,
        eng.begin() as conn,
        pytest.raises(RunIdentityConflict),
    ):
        ensure_run(conn, wrong_project)

    # Same (temporal_workflow_id, temporal_run_id) with different run_id raises RunIdentityConflict.
    wrong_id = _make_identity(
        seeder,
        run_id=make_id("run"),
        temporal_workflow_id=identity.temporal_workflow_id,
        temporal_run_id=identity.temporal_run_id,
    )
    with (
        _worker_engine(migrated_db) as eng,
        eng.begin() as conn,
        pytest.raises(RunIdentityConflict),
    ):
        ensure_run(conn, wrong_id)


def test_append_events_idempotent_crash_recovery_and_concurrent_workers(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    ev1 = RunEventRecord(
        seq=1,
        event_type=RunEventType.run_started,
        payload=RunStartedPayload(request_mac=_MAC, definitions=()),
    )
    ev2 = RunEventRecord(
        seq=2,
        event_type=RunEventType.step_started,
        node_key="step-a",
        payload=StepStartedPayload(),
    )
    ev3 = RunEventRecord(
        seq=3,
        event_type=RunEventType.step_succeeded,
        node_key="step-a",
        payload=StepSucceededPayload(attempts=1, output_bytes=128),
    )
    ev4 = RunEventRecord(
        seq=4,
        event_type=RunEventType.run_succeeded,
        payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
    )

    with _worker_engine(migrated_db) as eng:
        # Worker 1 writes ensure_run + events 1..2 and commits.
        with eng.begin() as conn:
            ensure_run(conn, identity)
            w1 = append_events(
                conn,
                identity.run_id,
                [ev1, ev2],
                status="running",
                current_node_key="step-a",
            )
            assert w1 == Written(inserted=2, last_seq=2)

        # Simulated crash between two writes: transaction appends ev3..ev4 and rolls back.
        conn_crash = eng.connect()
        tx = conn_crash.begin()
        try:
            append_events(conn_crash, identity.run_id, [ev3, ev4], status="succeeded")
            tx.rollback()
        finally:
            conn_crash.close()

        # Worker 2 recovers and replays ev2 + ev3 + ev4 concurrently with another worker.
        barrier = threading.Barrier(2)
        outcomes: list[Written | Closed] = []
        errs: list[BaseException] = []

        def _replay() -> None:
            try:
                with _worker_engine(migrated_db) as e2, e2.begin() as c2:
                    barrier.wait(timeout=5)
                    outcomes.append(
                        append_events(
                            c2,
                            identity.run_id,
                            [ev2, ev3, ev4],
                            status="succeeded",
                            current_node_key="step-a",  # must be cleared on terminal status
                            state_object_key=f"runs/{identity.run_id}/state-{'a' * 64}",
                        )
                    )
            except Exception as exc:  # noqa: BLE001  # pragma: no cover
                errs.append(exc)

        ts = [threading.Thread(target=_replay) for _ in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=10)

        assert not errs
        # Exactly one worker wrote ev3..ev4 and closed the run; the second got Closed.
        written = [o for o in outcomes if isinstance(o, Written)]
        closed = [o for o in outcomes if isinstance(o, Closed)]
        assert len(written) == 1
        assert written[0] == Written(inserted=2, last_seq=4)
        assert closed == [Closed(status="succeeded")]

        with eng.connect() as conn:
            run = get_run(conn, seeder.project_id, identity.run_id)
            assert run is not None
            assert run.status == "succeeded"
            assert run.ended_at is not None
            assert run.current_node_key is None
            assert run.state_object_key == f"runs/{identity.run_id}/state-{'a' * 64}"
            events = list_events(conn, seeder.project_id, identity.run_id)
            assert [e.seq for e in events] == [1, 2, 3, 4]


def test_append_events_stale_replay_never_rolls_back_the_run(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id

    def _ev(seq: int) -> RunEventRecord:
        return RunEventRecord(
            seq=seq,
            event_type=RunEventType.step_started,
            node_key=f"step-{seq}",
            payload=StepStartedPayload(),
        )

    def _state(seq: int) -> str:
        return f"runs/{run_id}/state-{seq:064x}"

    with _worker_engine(migrated_db) as eng, eng.connect() as conn:

        def _append(
            seqs: list[int], at: int, status: str | None = "running"
        ) -> Written | Closed:
            with conn.begin():
                return append_events(
                    conn,
                    run_id,
                    [_ev(seq) for seq in seqs],
                    status=status,
                    current_node_key=f"step-{at}",
                    state_object_key=_state(at),
                )

        def _stored() -> tuple[str, str | None, str | None]:
            with conn.begin():
                run = get_run(conn, seeder.project_id, run_id)
            assert run is not None
            return run.status, run.current_node_key, run.state_object_key

        with conn.begin():
            ensure_run(conn, identity)
        assert _append([1, 2], 2) == Written(inserted=2, last_seq=2)
        assert _append([3, 4], 4, "paused") == Written(inserted=2, last_seq=4)
        newest = ("paused", "step-4", _state(4))
        assert _stored() == newest

        # An older batch, whole or in part, never rolls back run state.
        assert _append([1, 2], 2) == Written(inserted=0, last_seq=2)
        assert _stored() == newest
        assert _append([2, 3], 3) == Written(inserted=0, last_seq=3)
        assert _stored() == newest
        # A retry of the newest non-terminal batch changes nothing.
        assert _append([4], 4, "running") == Written(inserted=0, last_seq=4)
        assert _stored() == newest

        # A retry that overlaps stored events identically and reaches past them does apply.
        assert _append([4, 5], 5) == Written(inserted=1, last_seq=5)
        assert _stored() == ("running", "step-5", _state(5))
        # A call without events is an explicit non-terminal state change and applies ...
        assert _append([], 6, "paused") == Written(inserted=0, last_seq=None)
        newest = ("paused", "step-6", _state(6))
        assert _stored() == newest
        # ... and a replay of the newest events does not undo it.
        assert _append([4, 5], 5) == Written(inserted=0, last_seq=5)
        assert _stored() == newest

        with conn.begin():
            events = list_events(conn, seeder.project_id, run_id)
        assert [e.seq for e in events] == [1, 2, 3, 4, 5]


def test_append_events_requires_matching_terminal_event(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id
    step_ev = RunEventRecord(
        seq=1,
        event_type=RunEventType.step_started,
        node_key="step-1",
        payload=StepStartedPayload(),
    )
    cancel_ev = RunEventRecord(
        seq=2,
        event_type=RunEventType.run_cancelled,
        payload=RUN_EVENT_PAYLOADS[RunEventType.run_cancelled](),
    )

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
            assert append_events(conn, run_id, [step_ev], status="running") == Written(
                inserted=1, last_seq=1
            )

        # Empty batch cannot transition to a terminal status.
        for terminal in ("succeeded", "failed", "cancelled"):
            with eng.begin() as conn, pytest.raises(ValueError, match="terminal event"):
                append_events(conn, run_id, [], status=terminal)

        # Non-terminal event batch cannot transition to a terminal status.
        step2 = RunEventRecord(
            seq=2,
            event_type=RunEventType.step_succeeded,
            node_key="step-1",
            payload=StepSucceededPayload(attempts=1, output_bytes=16),
        )
        with eng.begin() as conn, pytest.raises(ValueError, match="terminal event"):
            append_events(conn, run_id, [step2], status="succeeded")

        # Mismatched terminal event type (run.cancelled with status='succeeded') is refused.
        with eng.begin() as conn, pytest.raises(ValueError, match="terminal event"):
            append_events(conn, run_id, [cancel_ev], status="succeeded")

        # A killed run is not a failed one, and a cancelled pause ends no run.
        for wrong_status, wrong_type in (
            ("failed", RunEventType.run_killed),
            ("cancelled", RunEventType.run_pause_cancelled),
        ):
            wrong_ev = RunEventRecord(
                seq=2,
                event_type=wrong_type,
                payload=RUN_EVENT_PAYLOADS[wrong_type].model_validate(
                    _event_example(wrong_type, run_id)
                ),
            )
            with eng.begin() as conn, pytest.raises(ValueError, match="terminal event"):
                append_events(conn, run_id, [wrong_ev], status=wrong_status)

        # Trailing non-terminal event after a matching terminal event is refused.
        trailing_after_terminal = [
            RunEventRecord(
                seq=2,
                event_type=RunEventType.run_succeeded,
                payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
            ),
            RunEventRecord(
                seq=3,
                event_type=RunEventType.step_started,
                node_key="step-2",
                payload=StepStartedPayload(),
            ),
        ]
        with eng.begin() as conn, pytest.raises(ValueError, match="terminal event"):
            append_events(conn, run_id, trailing_after_terminal, status="succeeded")

        # Colliding seq on the terminal event is refused before writing.
        bad_terminal_overlap = [
            RunEventRecord(
                seq=1,
                event_type=RunEventType.run_succeeded,
                payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
            ),
        ]
        with eng.begin() as conn, pytest.raises(RunEventConflict):
            append_events(conn, run_id, bad_terminal_overlap, status="succeeded")

        with eng.connect() as conn:
            run = get_run(conn, seeder.project_id, run_id)
            assert run is not None
            assert run.status == "running"
            assert run.ended_at is None
            assert [e.seq for e in list_events(conn, seeder.project_id, run_id)] == [1]

        # Valid alternate terminal mappings: run.refused -> failed,
        # run.cancelled and run.killed -> cancelled.
        for terminal_status, terminal_type in (
            ("failed", RunEventType.run_refused),
            ("cancelled", RunEventType.run_cancelled),
            ("cancelled", RunEventType.run_killed),
        ):
            alt = _make_identity(seeder)
            with eng.begin() as conn:
                ensure_run(conn, alt)
                ev = RunEventRecord(
                    seq=1,
                    event_type=terminal_type,
                    payload=RUN_EVENT_PAYLOADS[terminal_type].model_validate(
                        _event_example(terminal_type, alt.run_id)
                    ),
                )
                assert append_events(
                    conn, alt.run_id, [ev], status=terminal_status
                ) == Written(inserted=1, last_seq=1)
            with eng.connect() as conn:
                closed_run = get_run(conn, seeder.project_id, alt.run_id)
                assert closed_run is not None
                assert closed_run.status == terminal_status
                assert closed_run.ended_at is not None


def test_append_events_rejects_conflicting_overlapping_batches_atomically(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id
    ev1 = RunEventRecord(
        seq=1,
        event_type=RunEventType.step_started,
        node_key="step-a",
        payload=StepStartedPayload(),
    )
    ev2 = RunEventRecord(
        seq=2,
        event_type=RunEventType.step_succeeded,
        node_key="step-a",
        payload=StepSucceededPayload(attempts=1, output_bytes=64),
    )

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
            assert append_events(
                conn, run_id, [ev1, ev2], status="running", current_node_key="step-a"
            ) == Written(inserted=2, last_seq=2)

        conflicting_variants = [
            # Different event_type at seq=2
            RunEventRecord(
                seq=2,
                event_type=RunEventType.step_started,
                node_key="step-a",
                payload=StepStartedPayload(),
            ),
            # Different node_key at seq=2
            RunEventRecord(
                seq=2,
                event_type=RunEventType.step_succeeded,
                node_key="step-b",
                payload=StepSucceededPayload(attempts=1, output_bytes=64),
            ),
            # Different payload at seq=2
            RunEventRecord(
                seq=2,
                event_type=RunEventType.step_succeeded,
                node_key="step-a",
                payload=StepSucceededPayload(attempts=2, output_bytes=64),
            ),
            # Different payload_object_key at seq=2
            RunEventRecord(
                seq=2,
                event_type=RunEventType.step_succeeded,
                node_key="step-a",
                payload=StepSucceededPayload(attempts=1, output_bytes=64),
                payload_object_key=f"runs/{run_id}/other-{'b' * 64}",
            ),
        ]
        ev3 = RunEventRecord(
            seq=3,
            event_type=RunEventType.step_started,
            node_key="step-b",
            payload=StepStartedPayload(),
        )

        for bad_ev2 in conflicting_variants:
            # Pure overlap conflict raises RunEventConflict.
            with eng.begin() as conn, pytest.raises(RunEventConflict):
                append_events(conn, run_id, [bad_ev2], status="paused")
            # Partial overlap with newer seq=3 raises RunEventConflict and writes nothing.
            with eng.begin() as conn, pytest.raises(RunEventConflict):
                append_events(
                    conn,
                    run_id,
                    [bad_ev2, ev3],
                    status="paused",
                    current_node_key="step-b",
                )

        with eng.connect() as conn:
            run = get_run(conn, seeder.project_id, run_id)
            assert run is not None
            assert run.status == "running"
            assert run.current_node_key == "step-a"
            assert [e.seq for e in list_events(conn, seeder.project_id, run_id)] == [
                1,
                2,
            ]


def test_append_events_rejects_gaps_and_gap_filling_for_forward_readers(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id

    def _ev(seq: int) -> RunEventRecord:
        return RunEventRecord(
            seq=seq,
            event_type=RunEventType.step_started,
            node_key=f"step-{seq}",
            payload=StepStartedPayload(),
        )

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)

        # Initial gap on an empty run (starting at seq=2 instead of 1) is refused.
        with eng.begin() as conn, pytest.raises(ValueError, match="contiguous"):
            append_events(conn, run_id, [_ev(2)], status="running")

        # Unsorted contiguous batch ([2, 1]) is sorted, accepted, and returns last_seq=2.
        with eng.begin() as conn:
            assert append_events(
                conn, run_id, [_ev(2), _ev(1)], status="running"
            ) == Written(inserted=2, last_seq=2)

        # Creating a gap above stored_seq (skipping seq=3) is refused.
        with eng.begin() as conn, pytest.raises(ValueError, match="contiguous"):
            append_events(conn, run_id, [_ev(4)], status="paused")

        # Internal gap inside a new batch ([3, 5]) is refused.
        with eng.begin() as conn, pytest.raises(ValueError, match="contiguous"):
            append_events(conn, run_id, [_ev(3), _ev(5)], status="paused")

        # Even if a gap already exists via direct SQL, gap-filling below stored_seq is refused.
        with connect(migrated_db.owner) as owner:
            owner.execute(
                "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
                " event_type, node_key, payload) VALUES (%s, %s, %s, %s, %s, %s, %s, '{}'::jsonb)",
                (
                    make_id(prefix_for("run_events")),
                    seeder.owner_id,
                    seeder.project_id,
                    run_id,
                    4,
                    RunEventType.step_started.value,
                    "step-4",
                ),
            )
        with eng.begin() as conn, pytest.raises(ValueError, match="gap"):
            append_events(conn, run_id, [_ev(2), _ev(3)], status="running")

        # Forward-only reader paging from after_seq=2 sees seq=4 and never misses backfills.
        with eng.connect() as conn:
            assert [
                e.seq for e in list_events(conn, seeder.project_id, run_id, after_seq=2)
            ] == [4]


def test_append_events_refuses_succeeded_when_history_has_gap(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id
    ev1 = RunEventRecord(
        seq=1,
        event_type=RunEventType.step_started,
        node_key="step-1",
        payload=StepStartedPayload(),
    )
    done4 = RunEventRecord(
        seq=4,
        event_type=RunEventType.run_succeeded,
        payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
    )

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
            assert append_events(conn, run_id, [ev1], status="running") == Written(
                inserted=1, last_seq=1
            )
        # Plant a gap [1, 3] (missing seq=2) via direct SQL.
        with connect(migrated_db.owner) as owner:
            owner.execute(
                "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
                " event_type, node_key, payload) VALUES (%s, %s, %s, %s, %s, %s, %s, '{}'::jsonb)",
                (
                    make_id(prefix_for("run_events")),
                    seeder.owner_id,
                    seeder.project_id,
                    run_id,
                    3,
                    RunEventType.step_started.value,
                    "step-3",
                ),
            )

        # Appending seq=4 (run.succeeded) with status='succeeded' is refused.
        with eng.begin() as conn, pytest.raises(RunEventConflict, match="gaps"):
            append_events(conn, run_id, [done4], status="succeeded")

        with eng.connect() as conn:
            run = get_run(conn, seeder.project_id, run_id)
            assert run is not None
            assert run.status == "running"
            assert run.ended_at is None
            assert [e.seq for e in list_events(conn, seeder.project_id, run_id)] == [
                1,
                3,
            ]

        # A gapped run can still be closed as failed.
        with eng.begin() as conn:
            assert close_run(conn, run_id, code=RunErrorCode.engine_error) is True
        with eng.connect() as conn:
            closed = get_run(conn, seeder.project_id, run_id)
            assert closed is not None
            assert closed.status == "failed"

        # Replay-repair of an already-stored run.succeeded at seq=3 with a gap [1, 3] is also refused.
        replay_gap = _make_identity(seeder)
        done3 = RunEventRecord(
            seq=3,
            event_type=RunEventType.run_succeeded,
            payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
        )
        with eng.begin() as conn:
            ensure_run(conn, replay_gap)
            append_events(conn, replay_gap.run_id, [ev1], status="running")
        with connect(migrated_db.owner) as owner:
            owner.execute(
                "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
                " event_type, payload) VALUES (%s, %s, %s, %s, %s, %s, '{}'::jsonb)",
                (
                    make_id(prefix_for("run_events")),
                    seeder.owner_id,
                    seeder.project_id,
                    replay_gap.run_id,
                    3,
                    RunEventType.run_succeeded.value,
                ),
            )
        with eng.begin() as conn, pytest.raises(RunEventConflict, match="gaps"):
            append_events(conn, replay_gap.run_id, [done3], status="succeeded")
        with eng.connect() as conn:
            still_open = get_run(conn, seeder.project_id, replay_gap.run_id)
            assert still_open is not None
            assert still_open.status == "running"


@pytest.mark.parametrize("bad_seq", [0, -1])
def test_export_records_refuses_run_event_with_non_positive_seq(
    migrated_db: DbEnv, tmp_path: Path, bad_seq: int
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    with _worker_engine(migrated_db) as eng, eng.begin() as conn:
        ensure_run(conn, identity)
    with connect(migrated_db.owner) as owner:
        owner.execute(
            "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
            " event_type, payload) VALUES (%s, %s, %s, %s, %s, %s, '{}'::jsonb)",
            (
                make_id(prefix_for("run_events")),
                seeder.owner_id,
                seeder.project_id,
                identity.run_id,
                bad_seq,
                RunEventType.step_started.value,
            ),
        )

    signer = Signer(tmp_path)
    app = app_engine(migrated_db)
    try:
        with pytest.raises(ExportRefused) as err:
            export_signed(app, signer, tmp_path / "bundle", include_records=True)
    finally:
        app.dispose()
    message = str(err.value)
    assert "run_events" in message
    assert "seq" in message
    assert "pg_dump" in message


def test_append_events_replaying_stored_terminal_event_repairs_open_run(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id
    ev1 = RunEventRecord(
        seq=1,
        event_type=RunEventType.step_started,
        node_key="step-1",
        payload=StepStartedPayload(),
    )
    ev2 = RunEventRecord(
        seq=2,
        event_type=RunEventType.run_succeeded,
        payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
    )
    state_key = f"runs/{run_id}/state-{'c' * 64}"

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
            # Store ev1 and ev2 while leaving the run open (status='running').
            assert append_events(
                conn, run_id, [ev1, ev2], status="running", current_node_key="step-1"
            ) == Written(inserted=2, last_seq=2)

        # Replaying the matching terminal event at stored_seq closes/repairs the open run.
        with eng.begin() as conn:
            res = append_events(
                conn,
                run_id,
                [ev2],
                status="succeeded",
                state_object_key=state_key,
            )
            assert res == Written(inserted=0, last_seq=2)

        with eng.connect() as conn:
            run = get_run(conn, seeder.project_id, run_id)
            assert run is not None
            assert run.status == "succeeded"
            assert run.ended_at is not None
            assert run.current_node_key is None
            assert run.state_object_key == state_key

        # Replaying a terminal event below stored_seq (last_seq < stored_seq) does NOT close.
        stale = _make_identity(seeder)
        ev3 = RunEventRecord(
            seq=3,
            event_type=RunEventType.step_started,
            node_key="step-3",
            payload=StepStartedPayload(),
        )
        with eng.begin() as conn:
            ensure_run(conn, stale)
            assert append_events(
                conn, stale.run_id, [ev1, ev2, ev3], status="running"
            ) == Written(inserted=3, last_seq=3)
            assert append_events(
                conn, stale.run_id, [ev2], status="succeeded"
            ) == Written(inserted=0, last_seq=2)
        with eng.connect() as conn:
            still_open = get_run(conn, seeder.project_id, stale.run_id)
            assert still_open is not None
            assert still_open.status == "running"
            assert still_open.ended_at is None


def test_append_events_replayed_run_cancelled_with_request_mac_roundtrips(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id
    cancelled_ev = RunEventRecord(
        seq=1,
        event_type=RunEventType.run_cancelled,
        payload=RUN_EVENT_PAYLOADS[RunEventType.run_cancelled].model_validate(
            {"request_mac": _MAC}
        ),
    )
    # Round-trip through JSON as Temporal's payload converter does on activity retry.
    replayed_ev = RunEventRecord.model_validate_json(cancelled_ev.model_dump_json())

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
            assert append_events(
                conn, run_id, [cancelled_ev], status="running"
            ) == Written(inserted=1, last_seq=1)

        with eng.begin() as conn:
            assert append_events(
                conn, run_id, [replayed_ev], status="cancelled"
            ) == Written(inserted=0, last_seq=1)

        with eng.begin() as conn:
            assert append_events(
                conn, run_id, [replayed_ev], status="cancelled"
            ) == Closed(status="cancelled")

        with eng.connect() as conn:
            run = get_run(conn, seeder.project_id, run_id)
            assert run is not None
            assert run.status == "cancelled"
            assert run.ended_at is not None
            events = list_events(conn, seeder.project_id, run_id)
            assert len(events) == 1
            assert events[0].payload == {"request_mac": _MAC}


def test_write_functions_refuse_autocommit_connection(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    existing = _make_identity(seeder)
    fresh = _make_identity(seeder)
    ev = RunEventRecord(
        seq=1,
        event_type=RunEventType.step_started,
        node_key="step-1",
        payload=StepStartedPayload(),
    )

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, existing)

        with eng.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            with pytest.raises(RuntimeError, match="AUTOCOMMIT"):
                ensure_run(conn, fresh)
            with pytest.raises(RuntimeError, match="AUTOCOMMIT"):
                append_events(conn, existing.run_id, [ev], status="running")
            with pytest.raises(RuntimeError, match="AUTOCOMMIT"):
                close_run(conn, existing.run_id, code=RunErrorCode.terminated)
            with pytest.raises(RuntimeError, match="AUTOCOMMIT"):
                interrupt_open_runs(conn)

        # Also catch raw driver autocommit even without SQLAlchemy execution_options.
        with eng.connect() as conn:
            dbapi = cast("Any", conn.connection.dbapi_connection)
            dbapi.set_autocommit(True)
            try:
                with pytest.raises(RuntimeError, match="AUTOCOMMIT"):
                    append_events(conn, existing.run_id, [ev], status="running")
            finally:
                dbapi.set_autocommit(False)

        with eng.connect() as conn:
            assert get_run(conn, seeder.project_id, fresh.run_id) is None
            run = get_run(conn, seeder.project_id, existing.run_id)
            assert run is not None
            assert run.status == "pending"
            assert list_events(conn, seeder.project_id, existing.run_id) == ()


@pytest.mark.parametrize(
    "closer", ["append_events", "close_run", "interrupt_open_runs"]
)
def test_closing_from_older_transaction_never_sets_ended_at_before_started_at(
    migrated_db: DbEnv, closer: str
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id
    step_ev = RunEventRecord(
        seq=1,
        event_type=RunEventType.step_started,
        node_key="step-1",
        payload=StepStartedPayload(),
    )
    done_ev = RunEventRecord(
        seq=2,
        event_type=RunEventType.run_succeeded,
        payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
    )

    with (
        _worker_engine(migrated_db) as eng,
        eng.connect() as older,
        eng.connect() as newer,
    ):
        # Start older transaction BEFORE the run even exists.
        with older.begin():
            older_now = older.execute(text("SELECT now()")).scalar_one()
            with newer.begin():
                ensure_run(newer, identity)
                append_events(newer, run_id, [step_ev], status="running")
            with newer.begin():
                before = get_run(newer, seeder.project_id, run_id)
            assert before is not None
            assert before.started_at > older_now
            assert before.updated_at > older_now

            if closer == "append_events":
                res = append_events(older, run_id, [done_ev], status="succeeded")
                assert res == Written(inserted=1, last_seq=2)
            elif closer == "close_run":
                assert close_run(older, run_id, code=RunErrorCode.terminated) is True
            else:
                assert interrupt_open_runs(older) >= 1

        with newer.begin():
            after = get_run(newer, seeder.project_id, run_id)
    assert after is not None
    assert after.ended_at is not None
    assert after.ended_at >= after.started_at
    assert after.updated_at >= before.updated_at
    assert after.ended_at >= before.updated_at


@pytest.mark.parametrize("bad_seq", [0, -5])
@pytest.mark.parametrize("closer", ["close_run", "interrupt_open_runs"])
def test_close_run_and_interrupt_open_runs_floor_non_positive_seq_to_one(
    migrated_db: DbEnv, bad_seq: int, closer: str
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    run_id = identity.run_id

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
        with connect(migrated_db.owner) as owner:
            owner.execute(
                "INSERT INTO run_events (id, owner_id, project_id, run_id, seq,"
                " event_type, payload) VALUES (%s, %s, %s, %s, %s, %s, '{}'::jsonb)",
                (
                    make_id(prefix_for("run_events")),
                    seeder.owner_id,
                    seeder.project_id,
                    run_id,
                    bad_seq,
                    RunEventType.step_started.value,
                ),
            )
        with eng.begin() as conn:
            if closer == "close_run":
                assert close_run(conn, run_id, code=RunErrorCode.terminated) is True
            else:
                assert interrupt_open_runs(conn) == 1
        with eng.connect() as conn:
            events = list_events(conn, seeder.project_id, run_id)
            assert len(events) == 1
            assert events[0].seq == 1
            assert events[0].event_type == RunEventType.run_failed.value


@pytest.mark.parametrize("late_seq", [1, 3])
def test_append_events_from_an_older_transaction_keeps_updated_at(
    migrated_db: DbEnv, late_seq: int
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)

    def _append(conn: Any, seq: int) -> Written | Closed:
        return append_events(
            conn,
            identity.run_id,
            [
                RunEventRecord(
                    seq=seq,
                    event_type=RunEventType.step_started,
                    node_key=f"step-{seq}",
                    payload=StepStartedPayload(),
                )
            ],
        )

    with (
        _worker_engine(migrated_db) as eng,
        eng.connect() as older,
        eng.connect() as newer,
    ):
        with newer.begin():
            ensure_run(newer, identity)
            _append(newer, 1)
        with older.begin():
            older_now = older.execute(text("SELECT now()")).scalar_one()
            with newer.begin():
                _append(newer, 2)
            with newer.begin():
                stored = get_run(newer, seeder.project_id, identity.run_id)
            assert stored is not None
            assert stored.updated_at > older_now
            # Seq 1 is a replay; seq 3 is new, but its transaction began earlier.
            assert _append(older, late_seq) == Written(
                inserted=int(late_seq == 3), last_seq=late_seq
            )
        with newer.begin():
            after = get_run(newer, seeder.project_id, identity.run_id)
    assert after is not None
    assert after.updated_at == stored.updated_at


def test_close_run_racing_append_events_leaves_one_final_event(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    with _worker_engine(migrated_db) as eng, eng.begin() as conn:
        ensure_run(conn, identity)
        append_events(
            conn,
            identity.run_id,
            [
                RunEventRecord(
                    seq=1,
                    event_type=RunEventType.run_started,
                    payload=RunStartedPayload(request_mac=_MAC, definitions=()),
                )
            ],
            status="running",
        )

    barrier = threading.Barrier(2)
    append_out: list[Written | Closed] = []
    close_out: list[bool] = []
    errs: list[BaseException] = []

    def _do_append() -> None:
        try:
            with _worker_engine(migrated_db) as eng, eng.begin() as conn:
                barrier.wait(timeout=5)
                append_out.append(
                    append_events(
                        conn,
                        identity.run_id,
                        [
                            RunEventRecord(
                                seq=2,
                                event_type=RunEventType.run_succeeded,
                                payload=RUN_EVENT_PAYLOADS[
                                    RunEventType.run_succeeded
                                ](),
                            )
                        ],
                        status="succeeded",
                    )
                )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errs.append(exc)

    def _do_close() -> None:
        try:
            with _worker_engine(migrated_db) as eng, eng.begin() as conn:
                barrier.wait(timeout=5)
                close_out.append(
                    close_run(conn, identity.run_id, code=RunErrorCode.terminated)
                )
        except Exception as exc:  # noqa: BLE001  # pragma: no cover
            errs.append(exc)

    t1 = threading.Thread(target=_do_append)
    t2 = threading.Thread(target=_do_close)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert not errs
    assert len(append_out) == 1
    assert len(close_out) == 1
    # Exactly one of the two won.
    if isinstance(append_out[0], Written):
        assert close_out[0] is False
    else:
        assert isinstance(append_out[0], Closed)
        assert close_out[0] is True

    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        events = list_events(conn, seeder.project_id, identity.run_id)
        assert len(events) == 2
        assert events[1].event_type in {"run.succeeded", "run.failed"}
        # Calling close_run again does nothing.
        assert close_run(conn, identity.run_id, code=RunErrorCode.interrupted) is False
        # Missing run returns Closed / False.
        assert append_events(conn, make_id("run"), [], status="running") == Closed(
            status=None
        )
        assert close_run(conn, make_id("run"), code=RunErrorCode.interrupted) is False


def test_interrupt_open_runs_closes_only_open_runs(migrated_db: DbEnv) -> None:
    seeder = _Seeder(migrated_db)
    r_pending = _make_identity(seeder)
    r_running = _make_identity(seeder)
    r_done = _make_identity(seeder)

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, r_pending)
            ensure_run(conn, r_running)
            ensure_run(conn, r_done)
            append_events(
                conn,
                r_running.run_id,
                [
                    RunEventRecord(
                        seq=1,
                        event_type=RunEventType.step_started,
                        node_key="s1",
                        payload=StepStartedPayload(),
                    )
                ],
                status="running",
                current_node_key="s1",
            )
            append_events(
                conn,
                r_done.run_id,
                [
                    RunEventRecord(
                        seq=1,
                        event_type=RunEventType.run_succeeded,
                        payload=RUN_EVENT_PAYLOADS[RunEventType.run_succeeded](),
                    )
                ],
                status="succeeded",
            )

        with eng.begin() as conn:
            closed_count = interrupt_open_runs(conn)
        assert closed_count == 2

        with eng.connect() as conn:
            for rid, expected_seq in ((r_pending.run_id, 1), (r_running.run_id, 2)):
                run = get_run(conn, seeder.project_id, rid)
                assert run is not None
                assert run.status == "failed"
                assert run.ended_at is not None
                assert run.current_node_key is None
                evs = list_events(conn, seeder.project_id, rid)
                assert evs[-1].seq == expected_seq
                assert evs[-1].event_type == "run.failed"
                assert evs[-1].payload["error"]["code"] == "interrupted"

            done_run = get_run(conn, seeder.project_id, r_done.run_id)
            assert done_run is not None
            assert done_run.status == "succeeded"


def test_interrupt_open_runs_bounds_the_parameters_of_every_statement(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    total = 4_001  # two full chunks and one run more
    run_ids = [make_id("run") for _ in range(total)]
    with connect(migrated_db.owner) as owner:
        owner.execute(
            "INSERT INTO runs (id, owner_id, project_id, temporal_workflow_id,"
            " temporal_run_id) SELECT id, %s, %s, id, id FROM unnest(%s::text[]) AS id",
            (seeder.owner_id, seeder.project_id, run_ids),
        )
    # One run in the first chunk and the one in the last chunk already have an event.
    with_event = {min(run_ids), max(run_ids)}
    counts: list[tuple[bool, int]] = []

    def _count(
        _conn: Any, _cursor: Any, statement: str, parameters: Any, *_args: object
    ) -> None:
        counts.append((statement.startswith("INSERT"), len(parameters)))

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            for run_id in with_event:
                append_events(
                    conn,
                    run_id,
                    [
                        RunEventRecord(
                            seq=1,
                            event_type=RunEventType.step_started,
                            node_key="s1",
                            payload=StepStartedPayload(),
                        )
                    ],
                )
        event.listen(eng, "before_cursor_execute", _count)
        try:
            with eng.begin() as conn:
                assert interrupt_open_runs(conn) == total
        finally:
            event.remove(eng, "before_cursor_execute", _count)

        # At most 2,000 runs per statement: 9 columns for each event of an insert,
        # and one id each (plus the few values set) for the other statements.
        assert counts
        for is_insert, count in counts:
            assert count <= (2_000 * 9 if is_insert else 2_010)

        with eng.connect() as conn:
            assert conn.execute(
                text("SELECT DISTINCT status, ended_at IS NOT NULL FROM runs")
            ).all() == [("failed", True)]
            finals: dict[str, int] = {
                row.run_id: row.seq
                for row in conn.execute(
                    text(
                        "SELECT run_id, seq FROM run_events"
                        " WHERE event_type = 'run.failed'"
                    )
                )
            }
        assert finals == {rid: 2 if rid in with_event else 1 for rid in run_ids}


# --- get_run, list_runs, list_events ---------------------------------------------------


def test_list_runs_paging_while_new_rows_arrive_and_project_isolation(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    base = datetime(2026, 12, 29, 12, 0, 0, tzinfo=UTC)
    created_ids: list[str] = []
    # Seed 5 runs with distinct started_at timestamps in alpha, plus 1 in beta.
    for i in range(5):
        rid = make_id("run")
        created_ids.append(rid)
        seeder.insert(
            "runs",
            {
                "id": rid,
                "owner_id": seeder.owner_id,
                "project_id": seeder.project_id,
                "temporal_workflow_id": f"wf-{rid}",
                "temporal_run_id": f"tr-{rid}",
                "started_at": base + timedelta(seconds=i),
            },
        )
    other_rid = make_id("run")
    seeder.insert(
        "runs",
        {
            "id": other_rid,
            "owner_id": seeder.owner_id,
            "project_id": seeder.other_project_id,
            "temporal_workflow_id": f"wf-{other_rid}",
            "temporal_run_id": f"tr-{other_rid}",
            "started_at": base + timedelta(seconds=10),
        },
    )

    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        # Cross-project isolation.
        assert get_run(conn, seeder.project_id, other_rid) is None
        assert list_events(conn, seeder.project_id, other_rid) == ()

        # Page 1 (limit=2).
        p1 = list_runs(conn, seeder.project_id, limit=2)
        assert len(p1.items) == 2
        assert p1.next_cursor is not None

        # A newer run arrives while paging!
        newer_rid = make_id("run")
        seeder.insert(
            "runs",
            {
                "id": newer_rid,
                "owner_id": seeder.owner_id,
                "project_id": seeder.project_id,
                "temporal_workflow_id": f"wf-{newer_rid}",
                "temporal_run_id": f"tr-{newer_rid}",
                "started_at": base + timedelta(seconds=100),
            },
        )

        seen = [r.id for r in p1.items]
        cursor = p1.next_cursor
        while cursor is not None:
            page = list_runs(conn, seeder.project_id, cursor=cursor, limit=2)
            seen.extend(r.id for r in page.items)
            cursor = page.next_cursor

        # Every original row in alpha was returned exactly once in descending order.
        assert seen == list(reversed(created_ids))
        assert other_rid not in seen
        assert newer_rid not in seen

        # Status filter.
        assert len(list_runs(conn, seeder.project_id, status="pending").items) == 6
        assert len(list_runs(conn, seeder.project_id, status="running").items) == 0

        # list_events after_seq + limit.
        with eng.begin() as wconn:
            append_events(
                wconn,
                created_ids[0],
                [
                    RunEventRecord(
                        seq=s,
                        event_type=RunEventType.step_started,
                        node_key=f"s-{s}",
                        payload=StepStartedPayload(),
                    )
                    for s in (1, 2, 3, 4)
                ],
            )
        ev_page1 = list_events(
            conn, seeder.project_id, created_ids[0], after_seq=0, limit=2
        )
        assert [e.seq for e in ev_page1] == [1, 2]
        ev_page2 = list_events(
            conn, seeder.project_id, created_ids[0], after_seq=2, limit=2
        )
        assert [e.seq for e in ev_page2] == [3, 4]
        assert (
            list_events(
                conn, seeder.other_project_id, created_ids[0], after_seq=0, limit=10
            )
            == ()
        )


def test_snapshot_is_deeply_immutable_and_json_round_trips(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    integ = seeder.integration("gh")
    binding_id = seeder.bind_integration(seeder.project_id, integ, name="gh")
    seeder.exec(
        "UPDATE project_integration_bindings SET config = %s WHERE id = %s",
        (Jsonb({"nested": {"flag": True}, "items": [1, 2]}), binding_id),
    )
    blk = seeder.block("b-deep", requirements=[("gh", integ, "read")])
    wf = seeder.workflow(
        "w-deep",
        nodes=[
            {
                "node_key": "s1",
                "node_kind": "block",
                "block_id": blk,
                "parameter_overrides": {"nested": {"k": "v"}, "list": [1, 2]},
            }
        ],
    )

    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        snap = load_snapshot(conn, seeder.request(wf))

    assert isinstance(snap, Snapshot)
    with pytest.raises(TypeError):
        cast("Any", snap.workflows)["x"] = None
    with pytest.raises(TypeError):
        cast("Any", snap.blocks)["x"] = None
    node = snap.workflows[wf].nodes[0]
    with pytest.raises(TypeError):
        cast("Any", node.parameter_overrides)["nested"] = {}
    with pytest.raises(TypeError):
        cast("Any", node.parameter_overrides["nested"])["k"] = "mutated"
    assert isinstance(node.parameter_overrides["list"], tuple)
    binding = snap.blocks[blk].integration_bindings[0]
    with pytest.raises(TypeError):
        cast("Any", binding.config["nested"])["flag"] = False
    with pytest.raises(TypeError):
        cast("Any", binding.transport)["kind"] = "mutated"

    # JSON serialization thaws deep-frozen structures cleanly.
    dumped = snap.model_dump(mode="json")
    assert dumped["workflows"][wf]["nodes"][0]["parameter_overrides"] == {
        "nested": {"k": "v"},
        "list": [1, 2],
    }
    assert dumped["blocks"][blk]["integration_bindings"][0]["config"] == {
        "nested": {"flag": True},
        "items": [1, 2],
    }
    assert Snapshot.model_validate_json(snap.model_dump_json()) == snap


def test_snapshot_enforces_size_caps_before_condition_parsing_and_allows_depth_five(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-cap")

    # 1. Exact depth == 5 succeeds.
    leaf = seeder.workflow(
        "d5",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )
    curr = leaf
    for lvl in (4, 3, 2, 1):
        curr = seeder.workflow(
            f"d{lvl}",
            nodes=[
                {"node_key": "c", "node_kind": "workflow", "child_workflow_id": curr}
            ],
        )
    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        snap = load_snapshot(conn, seeder.request(curr))
    assert isinstance(snap, Snapshot)
    assert len(snap.workflows) == 5

    # 2. Flat workflow with MAX_SNAPSHOT_STEPS + 1 nodes and a bad stored condition
    #    is refused as too_large before condition parsing runs.
    many_nodes = [
        {"node_key": f"n-{i}", "node_kind": "block", "block_id": blk}
        for i in range(MAX_SNAPSHOT_STEPS + 1)
    ]
    wf_steps = seeder.workflow("w-too-many-steps", nodes=many_nodes)
    edge_prefix = prefix_for("workflow_edges")
    seeder.exec(
        "INSERT INTO workflow_edges (id, owner_id, workflow_id, from_node_id, to_node_id, position, condition) "
        "SELECT %s, owner_id, workflow_id, id, id, 0, 'not valid (((' FROM workflow_nodes "
        "WHERE workflow_id = %s LIMIT 1",
        (make_id(edge_prefix), wf_steps),
    )
    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        res_steps = load_snapshot(conn, seeder.request(wf_steps))
    assert isinstance(res_steps, Refused)
    assert res_steps.error.code == RunErrorCode.too_large

    # 3. Flat workflow with MAX_SNAPSHOT_EDGES + 1 edges (and bad condition) is refused as too_large.
    wf_edges = seeder.workflow(
        "w-too-many-edges",
        nodes=[
            {"node_key": "a", "node_kind": "block", "block_id": blk},
            {"node_key": "b", "node_kind": "block", "block_id": blk},
        ],
    )
    with connect(migrated_db.owner) as conn:
        rows = conn.execute(
            "SELECT id, node_key FROM workflow_nodes WHERE workflow_id = %s",
            (wf_edges,),
        ).fetchall()
        by_key = {k: nid for nid, k in rows}
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO workflow_edges (id, owner_id, workflow_id, from_node_id, to_node_id, position, condition) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                [
                    (
                        make_id(edge_prefix),
                        seeder.owner_id,
                        wf_edges,
                        by_key["a"],
                        by_key["b"],
                        pos,
                        "not valid (((",
                    )
                    for pos in range(MAX_SNAPSHOT_EDGES + 1)
                ],
            )
        conn.commit()
    with _worker_engine(migrated_db) as eng, eng.connect() as conn:
        res_edges = load_snapshot(conn, seeder.request(wf_edges))
    assert isinstance(res_edges, Refused)
    assert res_edges.error.code == RunErrorCode.too_large


def test_cross_account_isolation_and_worker_privilege_refusals(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-own")
    wf = seeder.workflow(
        "w-own",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )
    alice_run = _make_identity(seeder, workflow_id=wf, workflow_version=1)

    # Seed a second independent account (Bob) with its own project, block, and workflow.
    bob_owner = make_id("user")
    bob_project = make_id("project")
    bob_blk = make_id("block")
    bob_wf = make_id("workflow")
    with connect(migrated_db.owner, autocommit=False) as conn:
        seeder._put(
            conn, "users", {"id": bob_owner, "login": "bob", "display_name": "Bob"}
        )
        seeder._put(
            conn,
            "projects",
            {
                "id": bob_project,
                "owner_id": bob_owner,
                "slug": "bob-proj",
                "name": "Bob",
            },
        )
        seeder._put(
            conn,
            "blocks",
            {
                "id": bob_blk,
                "owner_id": bob_owner,
                "slug": "bob-blk",
                "name": "Bob Block",
                "block_kind": "deterministic",
                "contract": GOOD_CONTRACT,
                "command": ["echo", "ok"],
                "is_global": True,
                "version": 1,
            },
        )
        seeder._put(
            conn,
            "workflows",
            {
                "id": bob_wf,
                "owner_id": bob_owner,
                "slug": "bob-wf",
                "name": "Bob WF",
                "is_global": True,
                "version": 1,
            },
        )
        seeder._put(
            conn,
            "workflow_nodes",
            {
                "id": make_id(prefix_for("workflow_nodes")),
                "owner_id": bob_owner,
                "workflow_id": bob_wf,
                "node_key": "s",
                "node_kind": "block",
                "block_id": bob_blk,
                "parameter_overrides": {},
            },
        )
        conn.commit()

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, alice_run)
            append_events(
                conn,
                alice_run.run_id,
                [
                    RunEventRecord(
                        seq=1,
                        event_type=RunEventType.step_started,
                        node_key="s",
                        payload=StepStartedPayload(),
                    )
                ],
            )

        with eng.connect() as conn:
            # Bob cannot freeze Alice's project or workflow.
            with pytest.raises(RunNotRecordable):
                load_snapshot(
                    conn,
                    seeder.request(
                        wf, owner_id=bob_owner, project_id=seeder.project_id
                    ),
                )
            with pytest.raises(RunNotRecordable):
                load_snapshot(
                    conn,
                    seeder.request(wf, owner_id=bob_owner, project_id=bob_project),
                )
            # Alice cannot freeze Bob's workflow.
            with pytest.raises(RunNotRecordable):
                load_snapshot(conn, seeder.request(bob_wf))

            # Bob cannot read Alice's run or events under his project.
            assert get_run(conn, bob_project, alice_run.run_id) is None
            assert list_runs(conn, bob_project).items == ()
            assert list_events(conn, bob_project, alice_run.run_id) == ()

        # Bob cannot hijack Alice's run_id via ensure_run.
        with eng.begin() as conn, pytest.raises(RunIdentityConflict):
            ensure_run(
                conn,
                RunIdentity(
                    run_id=alice_run.run_id,
                    owner_id=bob_owner,
                    project_id=bob_project,
                    temporal_workflow_id=f"wf-bob-{alice_run.run_id}",
                    temporal_run_id=f"tr-bob-{alice_run.run_id}",
                ),
            )

        # Negative privilege checks: platform_worker is refused sensitive tables and columns.
        forbidden_queries = (
            "SELECT id FROM credentials",
            "SELECT id FROM outside_accounts",
            "SELECT credential_id FROM project_integration_bindings",
            "SELECT account_id FROM project_integration_bindings",
        )
        for sql in forbidden_queries:
            with eng.connect() as conn, pytest.raises(ProgrammingError) as exc_info:
                conn.execute(text(sql))
            assert getattr(exc_info.value.orig, "sqlstate", None) == "42501"


def test_run_store_input_guards_partial_batch_atomicity_and_cursor_tiebreaker(
    migrated_db: DbEnv,
) -> None:
    seeder = _Seeder(migrated_db)
    blk = seeder.block("b-guard")
    wf = seeder.workflow(
        "w-guard",
        nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
    )
    identity = _make_identity(seeder, workflow_id=wf, workflow_version=1)

    with _worker_engine(migrated_db) as eng:
        # load_snapshot refuses an already-open transaction.
        with (
            eng.begin() as conn,
            pytest.raises(RuntimeError, match="open transaction|own its"),
        ):
            load_snapshot(conn, seeder.request(wf))

        with eng.begin() as conn:
            ensure_run(conn, identity)

        # Partial batch atomicity: valid event 1 + invalid event 2 writes zero rows.
        valid_ev = RunEventRecord(
            seq=1,
            event_type=RunEventType.step_started,
            node_key="s",
            payload=StepStartedPayload(),
        )
        invalid_ev = RunEventRecord.model_construct(
            seq=2,
            event_type=RunEventType.step_started,
            node_key="s",
            payload=cast("Any", {"message": "forbidden"}),
            payload_object_key=None,
        )
        with eng.begin() as conn, pytest.raises(RowValidationError):
            append_events(conn, identity.run_id, [valid_ev, invalid_ev])
        with eng.connect() as conn:
            assert list_events(conn, seeder.project_id, identity.run_id) == ()

        # Empty batch on open run succeeds and returns inserted=0, last_seq=None.
        with eng.begin() as conn:
            res = append_events(conn, identity.run_id, [], status="running")
            assert res == Written(inserted=0, last_seq=None)

        # append_events input guards.
        with eng.begin() as conn:
            with pytest.raises(ValueError, match="status"):
                append_events(conn, identity.run_id, [], status="bogus")
            with pytest.raises(ValueError, match="current_node_key"):
                append_events(conn, identity.run_id, [], current_node_key="a/b/c/d/e/f")
            with pytest.raises(ValueError, match="state_object_key"):
                append_events(
                    conn,
                    identity.run_id,
                    [],
                    state_object_key=f"runs/{make_id('run')}/state-{'0' * 64}",
                )
            for bad_seq in (0, -1, True):
                forged = RunEventRecord.model_construct(
                    seq=cast("Any", bad_seq),
                    event_type=RunEventType.step_started,
                    node_key=None,
                    payload=StepStartedPayload(),
                    payload_object_key=None,
                )
                with pytest.raises(ValueError, match="seq"):
                    append_events(conn, identity.run_id, [forged])

        # list_runs and list_events input guards.
        with eng.connect() as conn:
            for bad_limit in (0, MAX_RUN_LIST_LIMIT + 1, True):
                with pytest.raises(ValueError, match="limit"):
                    list_runs(conn, seeder.project_id, limit=cast("Any", bad_limit))
            with pytest.raises(ValueError, match="status"):
                list_runs(conn, seeder.project_id, status="bogus")
            for bad_after in (-1, True):
                with pytest.raises(ValueError, match="after_seq"):
                    list_events(
                        conn,
                        seeder.project_id,
                        identity.run_id,
                        after_seq=cast("Any", bad_after),
                    )
            for bad_limit in (0, MAX_EVENT_LIST_LIMIT + 1, True):
                with pytest.raises(ValueError, match="limit"):
                    list_events(
                        conn,
                        seeder.project_id,
                        identity.run_id,
                        limit=cast("Any", bad_limit),
                    )

        # Tie-breaking when two runs share identical started_at.
        same_ts = datetime(2026, 12, 29, 15, 0, 0, tzinfo=UTC)
        tie_ids = sorted([make_id("run"), make_id("run"), make_id("run")])
        for rid in tie_ids:
            seeder.insert(
                "runs",
                {
                    "id": rid,
                    "owner_id": seeder.owner_id,
                    "project_id": seeder.other_project_id,
                    "temporal_workflow_id": f"wf-{rid}",
                    "temporal_run_id": f"tr-{rid}",
                    "started_at": same_ts,
                },
            )
        with eng.connect() as conn:
            seen: list[str] = []
            cursor = None
            while True:
                page = list_runs(conn, seeder.other_project_id, cursor=cursor, limit=1)
                seen.extend(r.id for r in page.items)
                if page.next_cursor is None:
                    break
                cursor = page.next_cursor
            assert seen == list(reversed(tie_ids))

        # Duplicate seq inside one append_events batch is refused without writing.
        dup_run = _make_identity(seeder, workflow_id=wf, workflow_version=1)
        with eng.begin() as conn:
            ensure_run(conn, dup_run)
        dup_events = [
            RunEventRecord(
                seq=1,
                event_type=RunEventType.step_started,
                node_key="s",
                payload=StepStartedPayload(),
            ),
            RunEventRecord(
                seq=1,
                event_type=RunEventType.step_started,
                node_key="s",
                payload=StepStartedPayload(),
            ),
        ]
        with eng.begin() as conn, pytest.raises(ValueError, match="duplicate"):
            append_events(conn, dup_run.run_id, dup_events)
        with eng.connect() as conn:
            assert list_events(conn, seeder.project_id, dup_run.run_id) == ()

        # Root workflow override version is checked against request.workflow_version.
        wf_global = seeder.workflow(
            "w-ver-global",
            name="Shared WF",
            nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
            is_global=True,
            version=1,
        )
        seeder.workflow(
            "w-ver-override",
            name="Shared WF",
            nodes=[{"node_key": "s", "node_kind": "block", "block_id": blk}],
            is_global=False,
            overrides_id=wf_global,
            bind_to=seeder.project_id,
            version=3,
        )
        with eng.connect() as conn:
            res_ver = load_snapshot(conn, seeder.request(wf_global, workflow_version=1))
            assert isinstance(res_ver, Refused)
            assert res_ver.error.code == RunErrorCode.definition_changed
            snap_ver = load_snapshot(
                conn, seeder.request(wf_global, workflow_version=3)
            )
            assert isinstance(snap_ver, Snapshot)

    # Omitting payload on ORM RunEvent still enforces RunEventRow (required fields and object-key run_id).
    app = app_engine(migrated_db)
    try:
        with Session(app) as session:
            session.add(
                RunEvent(
                    owner_id=seeder.owner_id,
                    project_id=seeder.project_id,
                    run_id=identity.run_id,
                    seq=1,
                    event_type=RunEventType.run_failed.value,
                )
            )
            with pytest.raises(RowValidationError):
                session.flush()
            session.rollback()

            session.add(
                RunEvent(
                    owner_id=seeder.owner_id,
                    project_id=seeder.project_id,
                    run_id=identity.run_id,
                    seq=1,
                    event_type=RunEventType.step_started.value,
                    payload_object_key=f"runs/{make_id('run')}/detail-{'0' * 64}",
                )
            )
            with pytest.raises(RowValidationError):
                session.flush()
            session.rollback()
    finally:
        app.dispose()


@pytest.mark.parametrize(
    "event_type", [RunEventType.run_paused, RunEventType.run_resumed]
)
def test_append_events_rejects_cross_run_object_ref_on_pause_events(
    migrated_db: DbEnv, event_type: RunEventType
) -> None:
    seeder = _Seeder(migrated_db)
    identity = _make_identity(seeder)
    other_run_id = make_id("run")
    record = RunEventRecord(
        seq=1,
        event_type=event_type,
        node_key="step-a",
        payload=RUN_EVENT_PAYLOADS[event_type].model_validate(
            _event_example(event_type, other_run_id)
        ),
    )

    with _worker_engine(migrated_db) as eng:
        with eng.begin() as conn:
            ensure_run(conn, identity)
        with eng.begin() as conn, pytest.raises(RowValidationError) as info:
            append_events(conn, identity.run_id, [record])
        assert other_run_id not in str(info.value)

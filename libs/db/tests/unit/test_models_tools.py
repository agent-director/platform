"""Database invariants, row validators, role isolation, and view tests for the tool registry.

Exercises all four append-only tables (``integration_revisions``, ``integration_tools``,
``integration_tool_approvals``, ``integration_activations``) and the
``active_integration_tools`` view against PostgreSQL 18 using real runtime roles
(``platform_app``, ``platform_worker``, ``platform_probe``).
"""

from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _error_support import error_of_sql
from _migration_support import DbEnv, connect, run_sql, scalar
from psycopg.types.json import Jsonb
from pydantic import TypeAdapter, ValidationError
from schema_asserts import (
    assert_check_rejects,
    assert_composite_fk,
    assert_enum_matches_check,
    assert_id_format,
    assert_owner_scoped,
    assert_unique,
)
from sqlalchemy import Table
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

import agent_director_db.models  # noqa: F401
from agent_director_db import enums
from agent_director_db.base import Base
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.models.config_schemas import (
    RowValidationError,
    registered_json_columns,
    validate_row,
)
from agent_director_db.models.tools import (
    MAX_PROSE_FIELDS,
    MAX_SELECTOR_LENGTH,
    OPERATOR_MAX,
    REASON_MAX,
    SIGNER_WORKFLOW_MAX,
    SOURCE_REF_MAX,
    SOURCE_REPOSITORY_MAX,
    IntegrationActivation,
    IntegrationRevision,
    IntegrationTool,
    IntegrationToolApproval,
    IntegrationToolApprovalRow,
    IntegrationToolRow,
    approval_hash,
)
from contracts.definitions import (
    IMAGE_REPOSITORY_PATTERN,
    MAX_IMAGE_REPOSITORY,
    TOOL_NAME_PATTERN,
    ImageRepository,
)
from contracts.tools import (
    MAX_DESCRIPTION,
    MAX_TITLE,
    DiscoveredTool,
    LockedPublisher,
    LockedSource,
    PublisherStatus,
)
from contracts.tools import fingerprint as tool_fingerprint

TOOL_REGISTRY_TABLES = (
    "integration_revisions",
    "integration_tools",
    "integration_tool_approvals",
    "integration_activations",
)
ACTOR_TABLES = (
    "integration_revisions",
    "integration_tool_approvals",
    "integration_activations",
)
GOOD_IMAGE_REPO = "ghcr.io/agent-director/toolkit-core-mcp"
GOOD_DIGEST = "sha256:" + "a" * 64
GOOD_COMMIT_40 = "b" * 40
GOOD_COMMIT_64 = "c" * 64
GOOD_LOCK_SHA = "d" * 64
GOOD_WORKFLOW = "agent-director/toolkit-core/.github/workflows/ci.yml"
GOOD_SOURCE_REPO = "agent-director/toolkit-core"
GOOD_DEFINITION: dict[str, Any] = {
    "slug": "core-mcp",
    "name": "Core MCP",
    "kind": "sandbox_mcp",
    "transport": {
        "kind": "stdio",
        "command": ["toolkit-core-mcp"],
        "image": GOOD_IMAGE_REPO,
    },
}
GOOD_INPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "path": {"type": "string"},
        "token": {"type": "string"},
    },
    "required": ["path"],
    "additionalProperties": False,
}
GOOD_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"content": {"type": "string"}},
}
GOOD_ANNOTATIONS: dict[str, Any] = {"readOnlyHint": True}
SECRET_VALUE = "ghp_" + "a" * 36
PAST_TIME = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
LATER_PAST_TIME = datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)


def _discovered(
    *,
    name: str = "read_file",
    title: str | None = "Read file",
    description: str | None = "Reads a file.",
    input_schema: dict[str, Any] | None = None,
    output_schema: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
    version: str = "1.0.0",
) -> DiscoveredTool:
    return DiscoveredTool(
        name=name,
        title=title,
        description=description,
        input_schema=GOOD_INPUT_SCHEMA if input_schema is None else input_schema,
        output_schema=output_schema,
        annotations=annotations,
        version=version,
    )


def _adapt(value: object) -> object:
    return Jsonb(value) if isinstance(value, (dict, list)) else value


def _ins(conn: "psycopg.Connection[Any]", table: str, row: Mapping[str, object]) -> str:
    cols = ", ".join(f'"{col}"' for col in row)
    marks = ", ".join(["%s"] * len(row))
    run_sql(
        conn,
        f'INSERT INTO public."{table}" ({cols}) VALUES ({marks})',
        [_adapt(v) for v in row.values()],
    )
    return str(row["id"])


def _table(name: str) -> Table:
    return Base.metadata.tables[name]


@dataclass(frozen=True)
class ToolWorld:
    db: DbEnv
    owner_a: str
    owner_b: str
    integ_a1: str
    integ_a2: str
    integ_b1: str


def _rev_row(
    owner: str,
    integ: str,
    revision: int = 1,
    **overrides: object,
) -> dict[str, object]:
    release = str(overrides.get("source_release", f"v{revision}.0.0"))
    row: dict[str, object] = {
        "id": make_id("integrev"),
        "owner_id": owner,
        "integration_id": integ,
        "revision": revision,
        "definition": GOOD_DEFINITION,
        "source_repository": GOOD_SOURCE_REPO,
        "source_release": release,
        "source_commit": GOOD_COMMIT_40,
        "image_repository": GOOD_IMAGE_REPO,
        "image_digest": GOOD_DIGEST,
        "image_platform": "linux/amd64",
        "publisher_status": "verified",
        "publisher_reason": None,
        "signer_workflow": GOOD_WORKFLOW,
        "source_ref": f"refs/tags/{release}",
        "lock_sha256": GOOD_LOCK_SHA,
        "scanned_at": PAST_TIME,
        "actor_kind": "system",
        "actor_user_id": None,
        "surface": "cli",
        "operator": "alice@host",
    }
    row.update(overrides)
    return row


def _tool_row(
    owner: str,
    rev_id: str,
    *,
    name: str = "read_file",
    version: str = "1.0.0",
    title: str | None = "Read file",
    description: str | None = "Reads a file.",
    input_schema: dict[str, Any] | None = None,
    output_schema: dict[str, Any] | None = None,
    annotations: dict[str, Any] | None = None,
    **overrides: object,
) -> dict[str, object]:
    schema = GOOD_INPUT_SCHEMA if input_schema is None else input_schema
    fp = (
        overrides["fingerprint"]
        if "fingerprint" in overrides
        else tool_fingerprint(
            _discovered(
                name=name,
                title=title,
                description=description,
                input_schema=schema,
                output_schema=output_schema,
                annotations=annotations,
                version=version,
            )
        )
    )
    row: dict[str, object] = {
        "id": make_id("tool"),
        "owner_id": owner,
        "integration_revision_id": rev_id,
        "name": name,
        "title": title,
        "description": description,
        "input_schema": schema,
        "output_schema": output_schema,
        "annotations": annotations,
        "version": version,
        "fingerprint": fp,
    }
    row.update(overrides)
    return row


def _approval_row(
    owner: str,
    tool_id: str,
    fingerprint: str,
    sequence: int = 1,
    *,
    action: str = "approve",
    effect: str | None = "read_only",
    replay: str | None = "safe",
    external_prose_fields: list[str] | None = None,
    reason: str | None = None,
    carried_from_id: str | None = None,
    **overrides: object,
) -> dict[str, object]:
    digest = (
        approval_hash(fingerprint, effect, replay, external_prose_fields)
        if action == "approve" and effect is not None and replay is not None
        else None
    )
    row: dict[str, object] = {
        "id": make_id("toolok"),
        "owner_id": owner,
        "integration_tool_id": tool_id,
        "tool_fingerprint": fingerprint,
        "sequence": sequence,
        "action": action,
        "effect": effect,
        "replay": replay,
        "external_prose_fields": external_prose_fields,
        "approval_sha256": digest,
        "reason": reason,
        "carried_from_id": carried_from_id,
        "actor_kind": "system",
        "actor_user_id": None,
        "surface": "cli",
        "operator": "alice@host",
    }
    row.update(overrides)
    return row


def _activation_row(
    owner: str,
    integ_id: str,
    rev_id: str,
    sequence: int = 1,
    *,
    routine: bool = False,
    **overrides: object,
) -> dict[str, object]:
    row: dict[str, object] = {
        "id": make_id("toolact"),
        "owner_id": owner,
        "integration_id": integ_id,
        "integration_revision_id": rev_id,
        "sequence": sequence,
        "routine": routine,
        "actor_kind": "system",
        "actor_user_id": None,
        "surface": "cli",
        "operator": "alice@host",
    }
    row.update(overrides)
    return row


def _insert_stmt(table: str, row: Mapping[str, object]) -> tuple[str, list[object]]:
    cols = ", ".join(f'"{col}"' for col in row)
    marks = ", ".join(["%s"] * len(row))
    return (
        f'INSERT INTO public."{table}" ({cols}) VALUES ({marks})',
        [_adapt(v) for v in row.values()],
    )


@contextmanager
def _savepoints(
    env: Mapping[str, str],
) -> Generator["psycopg.Connection[Any]"]:
    with (
        connect(env, autocommit=False) as conn,
        conn.transaction(force_rollback=True),
    ):
        yield conn


def _accepts(conn: "psycopg.Connection[Any]", action: Callable[[], object]) -> bool:
    try:
        # Roll back even accepted inserts so each probe runs against the same state
        # (e.g., sequential revision=1 triggers do not collide across cases).
        with conn.transaction(force_rollback=True):
            action()
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError):
        return False
    return True


def _contracts_accepts(action: Callable[[], object]) -> bool:
    try:
        action()
    except (ValidationError, ValueError):
        return False
    return True


@pytest.fixture
def tool_world(migrated_db: DbEnv) -> ToolWorld:
    with connect(migrated_db.owner, autocommit=False) as conn:
        owner_a = _ins(
            conn,
            "users",
            {"id": make_id("user"), "login": "alice", "display_name": "Alice"},
        )
        owner_b = _ins(
            conn,
            "users",
            {"id": make_id("user"), "login": "bob", "display_name": "Bob"},
        )
        integ_a1 = _ins(
            conn,
            "integrations",
            {
                "id": make_id("integ"),
                "owner_id": owner_a,
                "slug": "core-mcp",
                "name": "Core MCP",
                "kind": "sandbox_mcp",
                "transport": {
                    "kind": "stdio",
                    "command": ["toolkit-core-mcp"],
                    "image": GOOD_IMAGE_REPO,
                },
            },
        )
        integ_a2 = _ins(
            conn,
            "integrations",
            {
                "id": make_id("integ"),
                "owner_id": owner_a,
                "slug": "other-mcp",
                "name": "Other MCP",
                "kind": "sandbox_mcp",
                "transport": {
                    "kind": "stdio",
                    "command": ["other-mcp"],
                    "image": "ghcr.io/agent-director/other-mcp",
                },
            },
        )
        integ_b1 = _ins(
            conn,
            "integrations",
            {
                "id": make_id("integ"),
                "owner_id": owner_b,
                "slug": "core-mcp",
                "name": "Bob Core MCP",
                "kind": "sandbox_mcp",
                "transport": {
                    "kind": "stdio",
                    "command": ["toolkit-core-mcp"],
                    "image": GOOD_IMAGE_REPO,
                },
            },
        )
        conn.commit()
    return ToolWorld(migrated_db, owner_a, owner_b, integ_a1, integ_a2, integ_b1)


# --- Structure, metadata, prefixes, enums -----------------------------------------


def test_tool_registry_tables_structure_and_fks() -> None:
    assert set(TOOL_REGISTRY_TABLES) <= set(Base.metadata.tables)
    for name in TOOL_REGISTRY_TABLES:
        table = _table(name)
        assert_owner_scoped(table)
        assert_id_format(table)
        assert_unique(table, ("owner_id", "id"))
        assert "project_id" not in table.c
        for col in ("origin", "import_batch_id", "imported_at"):
            assert col in table.c, (name, col)

    assert_composite_fk(
        _table("integration_revisions"),
        ("owner_id", "integration_id"),
        "integrations",
        ("owner_id", "id"),
    )
    assert_composite_fk(
        _table("integration_tools"),
        ("owner_id", "integration_revision_id"),
        "integration_revisions",
        ("owner_id", "id"),
    )
    assert_composite_fk(
        _table("integration_tool_approvals"),
        ("owner_id", "integration_tool_id", "tool_fingerprint"),
        "integration_tools",
        ("owner_id", "id", "fingerprint"),
    )
    assert_composite_fk(
        _table("integration_activations"),
        ("owner_id", "integration_id"),
        "integrations",
        ("owner_id", "id"),
    )
    assert_composite_fk(
        _table("integration_activations"),
        ("owner_id", "integration_revision_id"),
        "integration_revisions",
        ("owner_id", "id"),
    )
    assert_composite_fk(
        _table("integration_activations"),
        ("integration_id", "integration_revision_id"),
        "integration_revisions",
        ("integration_id", "id"),
    )
    # carried_from_id intentionally has no FK so sequence-ordered restore works.
    assert not any(
        "carried_from_id" in [c.name for c in fk.columns]
        for fk in _table("integration_tool_approvals").foreign_key_constraints
    )
    assert_unique(_table("integration_revisions"), ("integration_id", "revision"))
    assert_unique(_table("integration_revisions"), ("integration_id", "id"))
    assert_unique(_table("integration_revisions"), ("integration_id", "source_version"))
    assert_unique(_table("integration_tools"), ("integration_revision_id", "name"))
    assert_unique(_table("integration_tools"), ("owner_id", "id", "fingerprint"))
    assert_unique(
        _table("integration_tool_approvals"), ("integration_tool_id", "sequence")
    )
    assert_unique(_table("integration_activations"), ("integration_id", "sequence"))

    # Covering index for activations composite FK.
    act_indexes = {
        str(idx.name): [c.name for c in idx.columns]
        for idx in _table("integration_activations").indexes
    }
    assert act_indexes["ix_integration_activations_revision_id_integration_id"] == [
        "integration_revision_id",
        "integration_id",
    ]


def test_tool_registry_json_columns_and_generated_columns() -> None:
    expected = {
        ("integration_revisions", "definition"),
        ("integration_tools", "input_schema"),
        ("integration_tools", "output_schema"),
        ("integration_tools", "annotations"),
        ("integration_tool_approvals", "external_prose_fields"),
    }
    registered = registered_json_columns()
    assert expected <= registered
    for table_name, col_name in expected:
        col = _table(table_name).c[col_name]
        assert isinstance(col.type, JSONB)
        assert col.type.none_as_null is True

    source_version = _table("integration_revisions").c.source_version
    assert source_version.computed is not None
    assert source_version.computed.persisted is True

    major = _table("integration_tools").c.major
    assert major.computed is not None
    assert major.computed.persisted is True


def test_tool_registry_enum_checks_match_database(migrated_db: DbEnv) -> None:
    for table, col, enum in (
        ("integration_revisions", "publisher_status", PublisherStatus),
        ("integration_revisions", "actor_kind", enums.ACTOR_KIND.enum),
        ("integration_revisions", "surface", enums.CLIENT_SURFACE.enum),
        ("integration_tool_approvals", "action", enums.ToolApprovalAction),
        ("integration_tool_approvals", "effect", enums.ToolEffect),
        ("integration_tool_approvals", "replay", enums.ToolReplay),
        ("integration_tool_approvals", "actor_kind", enums.ACTOR_KIND.enum),
        ("integration_tool_approvals", "surface", enums.CLIENT_SURFACE.enum),
        ("integration_activations", "actor_kind", enums.ACTOR_KIND.enum),
        ("integration_activations", "surface", enums.CLIENT_SURFACE.enum),
    ):
        assert_enum_matches_check(migrated_db.owner, table, col, enum)


def test_check_bounds_match_contracts_constants() -> None:
    assert MAX_TITLE == 256
    assert MAX_DESCRIPTION == 16_384
    assert MAX_IMAGE_REPOSITORY == 255
    assert TOOL_NAME_PATTERN == r"[A-Za-z0-9_.-]{1,128}"
    assert IMAGE_REPOSITORY_PATTERN.startswith(
        "^"
    ) and IMAGE_REPOSITORY_PATTERN.endswith("$")
    assert OPERATOR_MAX == 256
    assert REASON_MAX == 2048
    assert SOURCE_REPOSITORY_MAX == 256
    assert SIGNER_WORKFLOW_MAX == 512
    assert SOURCE_REF_MAX == 256
    assert MAX_PROSE_FIELDS == 256
    assert MAX_SELECTOR_LENGTH == 256


# --- CHECK parity with contracts/tools.py & contracts/definitions.py --------------


def test_revision_checks_and_contracts_parity(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    source_repo_adapter = LockedSource.model_fields["repository"]
    assert source_repo_adapter is not None

    repo_cases = [
        ("agent-director/toolkit-core", True),
        ("org-1/repo.name_2-x", True),
        ("a/" + "b" * (SOURCE_REPOSITORY_MAX - 2), True),
        ("a/" + "b" * (SOURCE_REPOSITORY_MAX - 1), False),
        ("owner/.", False),
        ("owner/..", False),
        ("agent-director/toolkit-core\n", False),
        ("no-slash", False),
        ("a/b/c", False),
        ("-bad/repo", False),
        ("owner/", False),
        ("/repo", False),
    ]
    workflow_cases = [
        (GOOD_WORKFLOW, True),
        ("org/repo/.github/workflows/build.yaml", True),
        ("owner/./.github/workflows/ci.yml", False),
        ("owner/../.github/workflows/ci.yml", False),
        (GOOD_WORKFLOW + "\n", False),
        ("org/repo/.github/workflows/ci.txt", False),
        ("org/repo/ci.yml", False),
        (
            "org/repo/.github/workflows/"
            + "a" * (SIGNER_WORKFLOW_MAX - len("org/repo/.github/workflows/.yml"))
            + ".yml",
            True,
        ),
        (
            "org/repo/.github/workflows/"
            + "a" * (SIGNER_WORKFLOW_MAX - len("org/repo/.github/workflows/.yml") + 1)
            + ".yml",
            False,
        ),
    ]
    image_repo_adapter = TypeAdapter(ImageRepository)
    image_cases = [
        (GOOD_IMAGE_REPO, True),
        ("ghcr.io/a/" + "b" * (MAX_IMAGE_REPOSITORY - 10), True),
        ("ghcr.io/a/" + "b" * (MAX_IMAGE_REPOSITORY - 9), False),
        ("GHCR.io/org/app", False),
        ("ghcr.io/org/app:v1", False),
        (f"ghcr.io/org/app@{GOOD_DIGEST}", False),
        ("ghcr.io:5000/org/app", False),
        ("https://ghcr.io/org/app", False),
        ("org/app", False),
        ("ghcr.io/org/app\n", False),
    ]

    with _savepoints(env) as conn:
        for repo, expected in repo_cases:
            row = _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                source_repository=repo,
                signer_workflow=f"{repo}/.github/workflows/ci.yml",
            )
            sql, params = _insert_stmt("integration_revisions", row)
            db_ok = _accepts(conn, lambda s=sql, p=params: run_sql(conn, s, p))
            c_ok = _contracts_accepts(
                lambda r=repo: LockedSource(
                    repository=r, release="v1.0.0", commit=GOOD_COMMIT_40
                )
            )
            assert db_ok == c_ok == expected, (
                f"source_repository={repo!r}: db={db_ok} c={c_ok}"
            )

        for wf, expected in workflow_cases:
            wf_repo = (
                wf.split("/.github/workflows/", 1)[0]
                if "/.github/workflows/" in wf
                else GOOD_SOURCE_REPO
            )
            if wf_repo in ("owner/.", "owner/.."):
                wf_repo = GOOD_SOURCE_REPO
            row = _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                source_repository=wf_repo,
                signer_workflow=wf,
            )
            sql, params = _insert_stmt("integration_revisions", row)
            db_ok = _accepts(conn, lambda s=sql, p=params: run_sql(conn, s, p))
            c_ok = _contracts_accepts(
                lambda w=wf: LockedPublisher(
                    status=PublisherStatus.verified,
                    signer_workflow=w,
                    source_ref="refs/tags/v1.0.0",
                )
            )
            assert db_ok == c_ok == expected, (
                f"signer_workflow={wf!r}: db={db_ok} c={c_ok}"
            )

        for img, expected in image_cases:
            defn = {
                **GOOD_DEFINITION,
                "transport": {**GOOD_DEFINITION["transport"], "image": img},
            }
            row = _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                definition=defn,
                image_repository=img,
            )
            sql, params = _insert_stmt("integration_revisions", row)
            db_ok = _accepts(conn, lambda s=sql, p=params: run_sql(conn, s, p))
            c_ok = _contracts_accepts(
                lambda i=img: image_repo_adapter.validate_python(i)
            )
            assert db_ok == c_ok == expected, (
                f"image_repository={img!r}: db={db_ok} c={c_ok}"
            )

    # Cross-column bindings: signer_workflow must belong to source_repository, and
    # definition.transport.image must equal image_repository.
    assert_check_rejects(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                source_repository="org-a/toolkit",
                signer_workflow="org-b/other/.github/workflows/ci.yml",
            ),
        ),
        "ck_integration_revisions_signer_workflow_matches_repo",
    )
    assert_check_rejects(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                image_repository="ghcr.io/other/different-image",
            ),
        ),
        "ck_integration_revisions_image_matches_definition",
    )
    assert_check_rejects(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                definition={
                    **GOOD_DEFINITION,
                    "kind": "platform_mcp",
                    "transport": {"kind": "http", "url": "https://mcp.example.com"},
                },
            ),
        ),
        "ck_integration_revisions_image_matches_definition",
    )

    # Format checks on release, commit, digest, platform, lock_sha256, operator, definition.
    for value in ("01.0.0", "1.02.0", "1.0.03", "1.2.3-rc1", "v1.2.3\n", "1.2"):
        row = _rev_row(
            tool_world.owner_a,
            tool_world.integ_a1,
            source_release=value,
            source_ref=f"refs/tags/{value}",
        )
        sql, params = _insert_stmt("integration_revisions", row)
        assert_check_rejects(
            env, sql, params, "ck_integration_revisions_source_release_format"
        )

    for value in (
        "a" * 39,
        "a" * 41,
        "a" * 63,
        "a" * 65,
        "A" * 40,
        GOOD_COMMIT_40 + "\n",
    ):
        sql, params = _insert_stmt(
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, source_commit=value),
        )
        assert_check_rejects(
            env, sql, params, "ck_integration_revisions_source_commit_format"
        )

    # 64-char commit is accepted.
    with connect(env) as conn:
        _ins(
            conn,
            "integration_revisions",
            _rev_row(
                tool_world.owner_a, tool_world.integ_a1, source_commit=GOOD_COMMIT_64
            ),
        )

    # The BEFORE INSERT sequential trigger fires before CHECK constraints, so
    # revision=0 raises P0001; confirm both the trigger and the CHECK exist.
    sql, params = _insert_stmt(
        "integration_revisions",
        _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=0),
    )
    err = error_of_sql(env, sql, params)
    assert isinstance(err, psycopg.errors.RaiseException)
    assert err.sqlstate == "P0001"
    assert (
        scalar(
            env,
            "SELECT 1 FROM pg_constraint WHERE conrelid = 'public.integration_revisions'::regclass"
            " AND contype = 'c' AND conname = 'ck_integration_revisions_revision_positive'",
        )
        == 1
    )

    for bad_field, bad_value, constraint in (
        (
            "definition",
            ["not-an-object"],
            "ck_integration_revisions_definition_is_object",
        ),
        (
            "image_digest",
            "sha512:" + "a" * 64,
            "ck_integration_revisions_image_digest_format",
        ),
        (
            "image_digest",
            "sha256:" + "a" * 63,
            "ck_integration_revisions_image_digest_format",
        ),
        (
            "image_digest",
            "sha256:" + "A" * 64,
            "ck_integration_revisions_image_digest_format",
        ),
        (
            "image_digest",
            GOOD_DIGEST + "\n",
            "ck_integration_revisions_image_digest_format",
        ),
        (
            "image_platform",
            "linux/arm64",
            "ck_integration_revisions_image_platform_linux_amd64",
        ),
        ("lock_sha256", "d" * 63, "ck_integration_revisions_lock_sha256_format"),
        ("lock_sha256", "D" * 64, "ck_integration_revisions_lock_sha256_format"),
        (
            "lock_sha256",
            GOOD_LOCK_SHA + "\n",
            "ck_integration_revisions_lock_sha256_format",
        ),
        ("operator", "", "ck_integration_revisions_operator_valid"),
        ("operator", "   \t", "ck_integration_revisions_operator_valid"),
        (
            "operator",
            "x" * (OPERATOR_MAX + 1),
            "ck_integration_revisions_operator_valid",
        ),
    ):
        row = _rev_row(
            tool_world.owner_a,
            tool_world.integ_a1,
            revision=2,
            **{bad_field: bad_value},
        )
        sql, params = _insert_stmt("integration_revisions", row)
        assert_check_rejects(env, sql, params, constraint)

    # Max-length operator (256 chars) is accepted.
    with connect(env) as conn:
        _ins(
            conn,
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                revision=2,
                operator="x" * OPERATOR_MAX,
            ),
        )


def test_source_version_is_generated_and_collides_with_and_without_v(
    tool_world: ToolWorld,
) -> None:
    env = tool_world.db.owner
    with connect(env) as conn:
        rev_id = _ins(
            conn,
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                revision=1,
                source_release="v1.2.3",
            ),
        )
    assert (
        scalar(
            env,
            f"SELECT source_version FROM integration_revisions WHERE id = '{rev_id}'",
        )
        == "1.2.3"
    )
    # 1.2.3 collides with v1.2.3 via UNIQUE (integration_id, source_version).
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                revision=2,
                source_release="1.2.3",
            ),
        ),
    )
    assert isinstance(err, psycopg.errors.UniqueViolation)
    assert (
        err.diag.constraint_name
        == "uq_integration_revisions_integration_id_source_version"
    )

    # Generated column cannot be written explicitly.
    row = _rev_row(
        tool_world.owner_a, tool_world.integ_a1, revision=2, source_release="v2.0.0"
    )
    row["source_version"] = "2.0.0"
    err = error_of_sql(env, *_insert_stmt("integration_revisions", row))
    assert err.sqlstate == "428C9"


def test_tool_checks_and_generated_major(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    with connect(env) as conn:
        rev_id = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1),
        )

    # Name parity with DiscoveredTool / TOOL_NAME_PATTERN.
    name_cases = [
        ("read_file", True),
        ("a.b-c_1", True),
        ("a" * 128, True),
        ("a" * 129, False),
        ("", False),
        ("read file", False),
        ("read\nfile", False),
        ("read_file\n", False),
        ("café", False),
    ]
    with _savepoints(env) as conn:
        for name, expected in name_cases:
            row = _tool_row(tool_world.owner_a, rev_id, name=name, fingerprint="e" * 64)
            sql, params = _insert_stmt("integration_tools", row)
            db_ok = _accepts(conn, lambda s=sql, p=params: run_sql(conn, s, p))
            c_ok = _contracts_accepts(lambda n=name: _discovered(name=n))
            assert db_ok == c_ok == expected, f"name={name!r}: db={db_ok} c={c_ok}"

    # Bounds on title, description, JSONB object checks, version, fingerprint.
    for field, value, constraint in (
        ("title", "t" * (MAX_TITLE + 1), "ck_integration_tools_title_max_length"),
        (
            "description",
            "d" * (MAX_DESCRIPTION + 1),
            "ck_integration_tools_description_max_length",
        ),
        ("input_schema", ["not-obj"], "ck_integration_tools_input_schema_is_object"),
        ("output_schema", ["not-obj"], "ck_integration_tools_output_schema_is_object"),
        ("annotations", ["not-obj"], "ck_integration_tools_annotations_is_object"),
        ("version", "0.1.0", "ck_integration_tools_version_format"),
        ("version", "01.0.0", "ck_integration_tools_version_format"),
        ("version", "1.01.0", "ck_integration_tools_version_format"),
        ("version", "1.0.01", "ck_integration_tools_version_format"),
        ("version", "1000000.0.0", "ck_integration_tools_version_format"),
        ("version", "1.0.1000000", "ck_integration_tools_version_format"),
        ("version", "1.0", "ck_integration_tools_version_format"),
        ("version", "1.0.0\n", "ck_integration_tools_version_format"),
        ("fingerprint", "f" * 63, "ck_integration_tools_fingerprint_format"),
        ("fingerprint", "F" * 64, "ck_integration_tools_fingerprint_format"),
        ("fingerprint", "f" * 64 + "\n", "ck_integration_tools_fingerprint_format"),
    ):
        row = _tool_row(tool_world.owner_a, rev_id, fingerprint="e" * 64)
        row[field] = value
        sql, params = _insert_stmt("integration_tools", row)
        assert_check_rejects(env, sql, params, constraint)

    # PostgreSQL evaluates generated column split_part(version, '.', 1)::integer
    # before CHECK constraints, so non-integer-leading versions fail with
    # InvalidTextRepresentation rather than ck_integration_tools_version_format.
    for bad_version in ("v1.0.0", "abc.0.0"):
        row = _tool_row(tool_world.owner_a, rev_id, fingerprint="e" * 64)
        row["version"] = bad_version
        err = error_of_sql(env, *_insert_stmt("integration_tools", row))
        assert isinstance(err, psycopg.errors.InvalidTextRepresentation), bad_version

    # Empty strings and exact max lengths accepted; generated major computed and read-only.
    with connect(env) as conn:
        t1 = _ins(
            conn,
            "integration_tools",
            _tool_row(
                tool_world.owner_a,
                rev_id,
                name="empty_text",
                title="",
                description="",
                version="1.0.0",
            ),
        )
        t2 = _ins(
            conn,
            "integration_tools",
            _tool_row(
                tool_world.owner_a,
                rev_id,
                name="max_text",
                title="t" * MAX_TITLE,
                description="d" * MAX_DESCRIPTION,
                version="999999.999999.999999",
            ),
        )
    assert scalar(env, f"SELECT major FROM integration_tools WHERE id = '{t1}'") == 1
    assert (
        scalar(env, f"SELECT major FROM integration_tools WHERE id = '{t2}'") == 999999
    )

    row = _tool_row(tool_world.owner_a, rev_id, name="gen_write")
    row["major"] = 1
    err = error_of_sql(env, *_insert_stmt("integration_tools", row))
    assert err.sqlstate == "428C9"


# --- "Exactly when" CHECK constraints (every direction) ---------------------------


def test_publisher_status_exactly_when_checks(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    cases: list[tuple[str, dict[str, Any], str]] = [
        (
            "verified missing signer_workflow",
            {"signer_workflow": None},
            "ck_integration_revisions_publisher_fields_match_status",
        ),
        (
            "verified missing source_ref",
            {"source_ref": None},
            "ck_integration_revisions_publisher_fields_match_status",
        ),
        (
            "verified with publisher_reason",
            {"publisher_reason": "should not be set"},
            "ck_integration_revisions_publisher_fields_match_status",
        ),
        (
            "verified mismatched source_ref",
            {"source_release": "v1.0.0", "source_ref": "refs/tags/v9.9.9"},
            "ck_integration_revisions_source_ref_matches_release",
        ),
        (
            "verified source_ref missing v prefix from release",
            {"source_release": "v1.0.0", "source_ref": "refs/tags/1.0.0"},
            "ck_integration_revisions_source_ref_matches_release",
        ),
        (
            "exception missing publisher_reason",
            {
                "publisher_status": "exception",
                "publisher_reason": None,
                "signer_workflow": None,
                "source_ref": None,
            },
            "ck_integration_revisions_publisher_fields_match_status",
        ),
        (
            "exception blank publisher_reason",
            {
                "publisher_status": "exception",
                "publisher_reason": "   ",
                "signer_workflow": None,
                "source_ref": None,
            },
            "ck_integration_revisions_publisher_reason_valid",
        ),
        (
            "exception too long publisher_reason",
            {
                "publisher_status": "exception",
                "publisher_reason": "r" * (REASON_MAX + 1),
                "signer_workflow": None,
                "source_ref": None,
            },
            "ck_integration_revisions_publisher_reason_valid",
        ),
        (
            "exception with signer_workflow",
            {
                "publisher_status": "exception",
                "publisher_reason": "unsigned",
                "signer_workflow": GOOD_WORKFLOW,
                "source_ref": None,
            },
            "ck_integration_revisions_publisher_fields_match_status",
        ),
        (
            "exception with source_ref",
            {
                "publisher_status": "exception",
                "publisher_reason": "unsigned",
                "signer_workflow": None,
                "source_ref": "refs/tags/v1.0.0",
            },
            "ck_integration_revisions_publisher_fields_match_status",
        ),
    ]
    for label, overrides, constraint in cases:
        row = _rev_row(tool_world.owner_a, tool_world.integ_a1, **overrides)
        sql, params = _insert_stmt("integration_revisions", row)
        assert_check_rejects(env, sql, params, constraint), label

    # Valid verified and valid exception both accepted.
    with connect(env) as conn:
        _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=1),
        )
        _ins(
            conn,
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                revision=2,
                publisher_status="exception",
                publisher_reason="approved unsigned",
                signer_workflow=None,
                source_ref=None,
            ),
        )


def test_actor_kind_human_has_user_on_all_three_tables(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    with connect(env) as conn:
        rev_id = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1),
        )
        tr = _tool_row(tool_world.owner_a, rev_id)
        tool_id = _ins(conn, "integration_tools", tr)
        fp = str(tr["fingerprint"])

    def _build_rev(**kw: Any) -> dict[str, object]:
        return _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=2, **kw)

    def _build_approval(**kw: Any) -> dict[str, object]:
        return _approval_row(tool_world.owner_a, tool_id, fp, sequence=1, **kw)

    def _build_activation(**kw: Any) -> dict[str, object]:
        return _activation_row(
            tool_world.owner_a, tool_world.integ_a1, rev_id, sequence=1, **kw
        )

    builders: list[tuple[str, Callable[..., dict[str, object]]]] = [
        ("integration_revisions", _build_rev),
        ("integration_tool_approvals", _build_approval),
        ("integration_activations", _build_activation),
    ]
    for table, make_row in builders:
        # human without actor_user_id -> rejected
        sql, params = _insert_stmt(
            table, make_row(actor_kind="human", actor_user_id=None)
        )
        assert_check_rejects(env, sql, params, f"ck_{table}_human_has_user")
        # non-human with actor_user_id -> rejected
        for kind in ("system", "agent", "virtual_developer"):
            sql, params = _insert_stmt(
                table, make_row(actor_kind=kind, actor_user_id=tool_world.owner_a)
            )
            assert_check_rejects(env, sql, params, f"ck_{table}_human_has_user")
        # human with actor_user_id -> accepted
        with connect(env) as conn:
            _ins(
                conn,
                table,
                make_row(actor_kind="human", actor_user_id=tool_world.owner_a),
            )


def test_approval_exactly_when_checks_and_carried_from(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    with connect(env) as conn:
        rev_id = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1),
        )
        tr = _tool_row(tool_world.owner_a, rev_id)
        tool_id = _ins(conn, "integration_tools", tr)
        fp = str(tr["fingerprint"])

    valid_sha = approval_hash(fp, "read_only", "safe", None)
    bad_cases: list[tuple[str, dict[str, object], str]] = [
        (
            "approve missing effect",
            {
                "action": "approve",
                "effect": None,
                "replay": "safe",
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "approve missing replay",
            {
                "action": "approve",
                "effect": "read_only",
                "replay": None,
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "approve missing sha",
            {
                "action": "approve",
                "effect": "read_only",
                "replay": "safe",
                "approval_sha256": None,
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "reject with effect",
            {
                "action": "reject",
                "effect": "read_only",
                "replay": None,
                "approval_sha256": None,
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "reject with replay",
            {
                "action": "reject",
                "effect": None,
                "replay": "safe",
                "approval_sha256": None,
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "reject with sha",
            {
                "action": "reject",
                "effect": None,
                "replay": None,
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "reject with prose fields",
            {
                "action": "reject",
                "effect": None,
                "replay": None,
                "external_prose_fields": [],
                "approval_sha256": None,
            },
            "ck_integration_tool_approvals_prose_fields_match_effect",
        ),
        (
            "revoke with effect",
            {
                "action": "revoke",
                "effect": "read_only",
                "replay": None,
                "approval_sha256": None,
                "reason": "r",
            },
            "ck_integration_tool_approvals_approve_fields_match_action",
        ),
        (
            "revoke with prose fields",
            {
                "action": "revoke",
                "effect": None,
                "replay": None,
                "external_prose_fields": ["body"],
                "approval_sha256": None,
                "reason": "r",
            },
            "ck_integration_tool_approvals_prose_fields_match_effect",
        ),
        (
            "revoke without reason",
            {
                "action": "revoke",
                "effect": None,
                "replay": None,
                "approval_sha256": None,
                "reason": None,
            },
            "ck_integration_tool_approvals_revoke_has_reason",
        ),
        (
            "external missing prose fields",
            {
                "action": "approve",
                "effect": "external",
                "replay": "safe",
                "external_prose_fields": None,
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_prose_fields_match_effect",
        ),
        (
            "read_only with prose fields",
            {
                "action": "approve",
                "effect": "read_only",
                "replay": "safe",
                "external_prose_fields": [],
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_prose_fields_match_effect",
        ),
        (
            "workspace with prose fields",
            {
                "action": "approve",
                "effect": "workspace",
                "replay": "safe",
                "external_prose_fields": ["body"],
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_prose_fields_match_effect",
        ),
        (
            "prose fields not array",
            {
                "action": "approve",
                "effect": "external",
                "replay": "safe",
                "external_prose_fields": {"a": 1},
                "approval_sha256": valid_sha,
            },
            "ck_integration_tool_approvals_external_prose_fields_is_array",
        ),
        (
            "carried_from bad prefix",
            {"carried_from_id": make_id("approval")},
            "ck_integration_tool_approvals_carried_from_id_format",
        ),
        (
            "carried_from trailing newline",
            {"carried_from_id": make_id("toolok") + "\n"},
            "ck_integration_tool_approvals_carried_from_id_format",
        ),
        (
            "blank reason",
            {"reason": "  "},
            "ck_integration_tool_approvals_reason_valid",
        ),
        (
            "too long reason",
            {"reason": "r" * (REASON_MAX + 1)},
            "ck_integration_tool_approvals_reason_valid",
        ),
        (
            "blank operator",
            {"operator": " "},
            "ck_integration_tool_approvals_operator_valid",
        ),
        (
            "too long operator",
            {"operator": "x" * (OPERATOR_MAX + 1)},
            "ck_integration_tool_approvals_operator_valid",
        ),
        (
            "uppercase approval_sha256",
            {"approval_sha256": "A" * 64},
            "ck_integration_tool_approvals_approval_sha256_format",
        ),
        (
            "short approval_sha256",
            {"approval_sha256": "a" * 63},
            "ck_integration_tool_approvals_approval_sha256_format",
        ),
        (
            "newline approval_sha256",
            {"approval_sha256": "a" * 64 + "\n"},
            "ck_integration_tool_approvals_approval_sha256_format",
        ),
        (
            "malformed tool_fingerprint",
            {"tool_fingerprint": "NOT-HEX"},
            "ck_integration_tool_approvals_tool_fingerprint_format",
        ),
    ]
    for label, overrides, constraint in bad_cases:
        row = _approval_row(tool_world.owner_a, tool_id, fp)
        row.update(overrides)
        sql, params = _insert_stmt("integration_tool_approvals", row)
        assert_check_rejects(env, sql, params, constraint), label

    # Activation operator and sequence=0 checks.
    for bad_op in (" ", "x" * (OPERATOR_MAX + 1)):
        assert_check_rejects(
            env,
            *_insert_stmt(
                "integration_activations",
                _activation_row(
                    tool_world.owner_a, tool_world.integ_a1, rev_id, operator=bad_op
                ),
            ),
            "ck_integration_activations_operator_valid",
        )
    act_err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_activations",
            _activation_row(
                tool_world.owner_a, tool_world.integ_a1, rev_id, sequence=0
            ),
        ),
    )
    assert isinstance(act_err, psycopg.errors.RaiseException)
    assert act_err.sqlstate == "P0001"
    assert (
        scalar(
            env,
            "SELECT 1 FROM pg_constraint"
            " WHERE conrelid = 'public.integration_activations'::regclass"
            " AND contype = 'c'"
            " AND conname = 'ck_integration_activations_sequence_positive'",
        )
        == 1
    )

    # The BEFORE INSERT sequential trigger fires before CHECK constraints, so
    # sequence=0 raises P0001; confirm both the trigger and the CHECK exist.
    sql, params = _insert_stmt(
        "integration_tool_approvals",
        _approval_row(tool_world.owner_a, tool_id, fp, sequence=0),
    )
    err = error_of_sql(env, sql, params)
    assert isinstance(err, psycopg.errors.RaiseException)
    assert err.sqlstate == "P0001"
    assert (
        scalar(
            env,
            "SELECT 1 FROM pg_constraint"
            " WHERE conrelid = 'public.integration_tool_approvals'::regclass"
            " AND contype = 'c'"
            " AND conname = 'ck_integration_tool_approvals_sequence_positive'",
        )
        == 1
    )

    # Self-referencing carried_from_id is rejected.
    self_id = make_id("toolok")
    row = _approval_row(
        tool_world.owner_a, tool_id, fp, id=self_id, carried_from_id=self_id
    )
    sql, params = _insert_stmt("integration_tool_approvals", row)
    assert_check_rejects(
        env, sql, params, "ck_integration_tool_approvals_carried_from_not_self"
    )

    # external with empty list [] is allowed.
    with connect(env) as conn:
        _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(
                tool_world.owner_a,
                tool_id,
                fp,
                sequence=1,
                effect="external",
                replay="unsafe",
                external_prose_fields=[],
            ),
        )


# --- Row validators & PostgreSQL jsonb round-trip fingerprint ---------------------


def test_integration_tool_row_validator() -> None:
    tool = _discovered()
    fp = tool_fingerprint(tool)
    good = {
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "input_schema": tool.input_schema,
        "output_schema": tool.output_schema,
        "annotations": tool.annotations,
        "version": tool.version,
        "fingerprint": fp,
    }
    # token property inside input_schema and output_schema is allowed.
    output_with_token = {"type": "object", "properties": {"token": {"type": "string"}}}
    tool_out = _discovered(output_schema=output_with_token)
    validated = validate_row(
        IntegrationTool,
        {
            **good,
            "output_schema": output_with_token,
            "fingerprint": tool_fingerprint(tool_out),
        },
    )
    input_schema = validated["input_schema"]
    output_schema = validated["output_schema"]
    assert isinstance(input_schema, dict)
    assert isinstance(output_schema, dict)
    assert input_schema["properties"]["token"] == {"type": "string"}
    assert output_schema["properties"]["token"] == {"type": "string"}

    # Tampered fingerprint or altered description refused.
    with pytest.raises(RowValidationError):
        validate_row(IntegrationTool, {**good, "fingerprint": "0" * 64})
    with pytest.raises(RowValidationError):
        validate_row(IntegrationTool, {**good, "description": "Altered description."})

    # Secret-shaped value refused even inside schemas (with matching fingerprint so
    # rejection comes from the credential guard, not a stale fingerprint mismatch).
    secret_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"x": {"default": SECRET_VALUE}},
    }
    secret_schema_fp = tool_fingerprint(
        DiscoveredTool.model_construct(
            name=good["name"],
            title=good["title"],
            description=good["description"],
            input_schema=secret_schema,
            output_schema=good["output_schema"],
            annotations=good["annotations"],
            version=good["version"],
        )
    )
    with pytest.raises(ValidationError, match=r"credential|secret") as exc_info:
        IntegrationToolRow.model_validate(
            {
                **good,
                "input_schema": secret_schema,
                "fingerprint": secret_schema_fp,
            }
        )
    assert "fingerprint" not in str(exc_info.value)

    secret_output_fp = tool_fingerprint(
        DiscoveredTool.model_construct(
            name=good["name"],
            title=good["title"],
            description=good["description"],
            input_schema=good["input_schema"],
            output_schema=secret_schema,
            annotations=good["annotations"],
            version=good["version"],
        )
    )
    with pytest.raises(ValidationError, match=r"credential|secret") as exc_info:
        IntegrationToolRow.model_validate(
            {
                **good,
                "output_schema": secret_schema,
                "fingerprint": secret_output_fp,
            }
        )
    assert "fingerprint" not in str(exc_info.value)

    secret_annotations: dict[str, Any] = {"note": SECRET_VALUE}
    secret_annotations_fp = tool_fingerprint(
        DiscoveredTool.model_construct(
            name=good["name"],
            title=good["title"],
            description=good["description"],
            input_schema=good["input_schema"],
            output_schema=good["output_schema"],
            annotations=secret_annotations,
            version=good["version"],
        )
    )
    with pytest.raises(ValidationError, match=r"credential|secret") as exc_info:
        IntegrationToolRow.model_validate(
            {
                **good,
                "annotations": secret_annotations,
                "fingerprint": secret_annotations_fp,
            }
        )
    assert "fingerprint" not in str(exc_info.value)


def test_integration_tool_fingerprint_survives_postgres_jsonb_round_trip(
    tool_world: ToolWorld,
) -> None:
    """Boundary numbers round-trip through real PostgreSQL ``jsonb`` with unchanged fingerprints."""
    numeric_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "a": {"const": 1e2},
            "b": {"const": 1e23},
            "c": {"const": 1e30},
            "d": {"const": 1.7976931348623157e308},
        },
        "additionalProperties": False,
    }
    discovered = _discovered(
        name="numeric_tool",
        input_schema=numeric_schema,
        output_schema=GOOD_OUTPUT_SCHEMA,
        annotations=GOOD_ANNOTATIONS,
        version="1.2.3",
    )
    expected_fp = tool_fingerprint(discovered)

    engine = create_sync(tool_world.db.owner)
    try:
        with Session(engine) as session:
            rev = IntegrationRevision(
                **_rev_row(tool_world.owner_a, tool_world.integ_a1)
            )
            session.add(rev)
            session.flush()
            tool = IntegrationTool(
                owner_id=tool_world.owner_a,
                integration_revision_id=rev.id,
                name=discovered.name,
                title=discovered.title,
                description=discovered.description,
                input_schema=discovered.input_schema,
                output_schema=discovered.output_schema,
                annotations=discovered.annotations,
                version=discovered.version,
                fingerprint=expected_fp,
            )
            session.add(tool)
            session.commit()
            tool_id = tool.id

        with Session(engine) as session:
            loaded = session.get(IntegrationTool, tool_id)
            assert loaded is not None
            rebuilt = DiscoveredTool(
                name=loaded.name,
                title=loaded.title,
                description=loaded.description,
                input_schema=loaded.input_schema,
                output_schema=loaded.output_schema,
                annotations=loaded.annotations,
                version=loaded.version,
            )
            assert tool_fingerprint(rebuilt) == expected_fp
            assert tool_fingerprint(rebuilt) == loaded.fingerprint
            # validate_row on round-tripped values also passes.
            validate_row(
                IntegrationTool,
                {
                    "name": loaded.name,
                    "title": loaded.title,
                    "description": loaded.description,
                    "input_schema": loaded.input_schema,
                    "output_schema": loaded.output_schema,
                    "annotations": loaded.annotations,
                    "version": loaded.version,
                    "fingerprint": loaded.fingerprint,
                },
            )
    finally:
        engine.dispose()


def test_integration_tool_approval_row_validator() -> None:
    fp = "a" * 64
    empty_hash = approval_hash(fp, "external", "safe", [])
    none_hash = approval_hash(fp, "read_only", "safe", None)
    assert empty_hash != none_hash
    assert empty_hash != approval_hash(fp, "external", "safe", None)

    # Valid external with [] and with selectors.
    validate_row(
        IntegrationToolApproval,
        {
            "action": "approve",
            "effect": "external",
            "replay": "safe",
            "tool_fingerprint": fp,
            "external_prose_fields": [],
            "approval_sha256": empty_hash,
        },
    )
    selectors = ["body", "comments[*].body", "meta.author_name"]
    validate_row(
        IntegrationToolApproval,
        {
            "action": "approve",
            "effect": "external",
            "replay": "unsafe",
            "tool_fingerprint": fp,
            "external_prose_fields": selectors,
            "approval_sha256": approval_hash(fp, "external", "unsafe", selectors),
        },
    )
    # Tampered hash refused.
    with pytest.raises(RowValidationError):
        validate_row(
            IntegrationToolApproval,
            {
                "action": "approve",
                "effect": "external",
                "replay": "safe",
                "tool_fingerprint": fp,
                "external_prose_fields": [],
                "approval_sha256": none_hash,
            },
        )
    # external with None refused even when validate_on_inputs runs with None JSONB.
    with pytest.raises(RowValidationError):
        validate_row(
            IntegrationToolApproval,
            {
                "action": "approve",
                "effect": "external",
                "replay": "safe",
                "tool_fingerprint": fp,
                "external_prose_fields": None,
                "approval_sha256": approval_hash(fp, "external", "safe", None),
            },
        )
    # Malformed, duplicate, newline, and oversized selectors refused.
    for bad_fields in (
        [""],
        ["1bad"],
        [" body"],
        ["body "],
        ["body\n"],
        ["a..b"],
        ["comments[0].body"],
        ["body", "body"],
        ["a" * (MAX_SELECTOR_LENGTH + 1)],
        [f"f{i}" for i in range(MAX_PROSE_FIELDS + 1)],
    ):
        with pytest.raises(ValidationError):
            IntegrationToolApprovalRow.model_validate(
                {
                    "action": "approve",
                    "effect": "external",
                    "replay": "safe",
                    "tool_fingerprint": fp,
                    "external_prose_fields": bad_fields,
                    "approval_sha256": approval_hash(
                        fp, "external", "safe", bad_fields
                    ),
                }
            )
    # Approve missing required fields and non-external with prose fields refused.
    good_digest = approval_hash(fp, "read_only", "safe", None)
    empty_fields: list[str] = []
    for bad_approve in (
        {
            "action": "approve",
            "effect": None,
            "replay": "safe",
            "tool_fingerprint": fp,
            "approval_sha256": good_digest,
        },
        {
            "action": "approve",
            "effect": "read_only",
            "replay": None,
            "tool_fingerprint": fp,
            "approval_sha256": good_digest,
        },
        {
            "action": "approve",
            "effect": "read_only",
            "replay": "safe",
            "tool_fingerprint": fp,
            "approval_sha256": None,
        },
        {
            "action": "approve",
            "effect": "read_only",
            "replay": "safe",
            "tool_fingerprint": fp,
            "external_prose_fields": ["body"],
            "approval_sha256": approval_hash(fp, "read_only", "safe", ["body"]),
        },
        {
            "action": "approve",
            "effect": "workspace",
            "replay": "unsafe",
            "tool_fingerprint": fp,
            "external_prose_fields": empty_fields,
            "approval_sha256": approval_hash(fp, "workspace", "unsafe", empty_fields),
        },
    ):
        with pytest.raises(RowValidationError):
            validate_row(IntegrationToolApproval, bad_approve)

    # Valid reject and revoke rows accepted; any approval field on them refused.
    for action in ("reject", "revoke"):
        valid_non_approve = {
            "action": action,
            "effect": None,
            "replay": None,
            "tool_fingerprint": fp,
            "external_prose_fields": None,
            "approval_sha256": None,
        }
        assert (
            validate_row(IntegrationToolApproval, valid_non_approve)["action"] == action
        )
        for field_name, bad_val in (
            ("effect", "read_only"),
            ("replay", "safe"),
            ("external_prose_fields", empty_fields),
            ("approval_sha256", good_digest),
        ):
            with pytest.raises(RowValidationError):
                validate_row(
                    IntegrationToolApproval, {**valid_non_approve, field_name: bad_val}
                )

    # IntegrationRevisionRow validates definition and provenance cross-checks.
    rev_validated = validate_row(
        IntegrationRevision,
        {
            "definition": GOOD_DEFINITION,
            "source_repository": GOOD_SOURCE_REPO,
            "image_repository": GOOD_IMAGE_REPO,
            "signer_workflow": GOOD_WORKFLOW,
        },
    )
    rev_def = rev_validated["definition"]
    assert isinstance(rev_def, dict)
    assert rev_def["slug"] == GOOD_DEFINITION["slug"]
    for bad_rev in (
        {"definition": {**GOOD_DEFINITION, "slug": "platform"}},
        {
            "definition": {
                **GOOD_DEFINITION,
                "transport": {"kind": "stdio", "command": ["run", SECRET_VALUE]},
            }
        },
        {
            "definition": GOOD_DEFINITION,
            "image_repository": "ghcr.io/other/wrong-image",
        },
        {
            "definition": GOOD_DEFINITION,
            "source_repository": GOOD_SOURCE_REPO,
            "image_repository": GOOD_IMAGE_REPO,
            "signer_workflow": "attacker/evil/.github/workflows/ci.yml",
        },
    ):
        with pytest.raises(RowValidationError) as rev_err:
            validate_row(IntegrationRevision, bad_rev)
        assert SECRET_VALUE not in str(rev_err.value)

    # Text guard on free-text columns.
    hostile_url = "ssh://" + "git@github.com/org/repo.git"
    with pytest.raises(RowValidationError):
        validate_row(IntegrationRevision, {"operator": hostile_url})
    with pytest.raises(RowValidationError):
        validate_row(IntegrationRevision, {"publisher_reason": hostile_url})
    with pytest.raises(RowValidationError):
        validate_row(IntegrationToolApproval, {"reason": hostile_url})
    with pytest.raises(RowValidationError):
        validate_row(IntegrationActivation, {"operator": hostile_url})


# --- Cross-owner isolation & composite FKs ----------------------------------------


def test_cross_owner_isolation_and_composite_fks(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    with connect(env, autocommit=False) as conn:
        rev_a1 = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1),
        )
        rev_a2 = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a2),
        )
        rev_b1 = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_b, tool_world.integ_b1),
        )
        tool_a_row = _tool_row(tool_world.owner_a, rev_a1)
        tool_a = _ins(conn, "integration_tools", tool_a_row)
        fp_a = str(tool_a_row["fingerprint"])
        conn.commit()

    cross_cases = [
        (
            "revision for other owner's integration",
            "integration_revisions",
            # Use revision=2 so the row passes the sequential trigger (integ_a1 already
            # has revision=1) and is rejected by the composite owner/integration FK.
            _rev_row(tool_world.owner_b, tool_world.integ_a1, revision=2),
            "fk_integration_revisions_owner_id_integration_id_integrations",
        ),
        (
            "tool for other owner's revision",
            "integration_tools",
            # Distinct name so the row passes UNIQUE (integration_revision_id, name)
            # and hits the composite owner/revision foreign key.
            _tool_row(tool_world.owner_b, rev_a1, name="other_tool"),
            "fk_integration_tools_owner_revision_id",
        ),
        (
            "approval for other owner's tool",
            "integration_tool_approvals",
            _approval_row(tool_world.owner_b, tool_a, fp_a),
            "fk_integration_tool_approvals_owner_tool_fingerprint",
        ),
        (
            "activation for other owner's integration",
            "integration_activations",
            _activation_row(tool_world.owner_b, tool_world.integ_a1, rev_b1),
            "fk_integration_activations_owner_id_integration_id_integrations",
        ),
        (
            "activation for other owner's revision",
            "integration_activations",
            _activation_row(tool_world.owner_b, tool_world.integ_b1, rev_a1),
            "fk_integration_activations_owner_revision_id",
        ),
        (
            "activation cross-integration revision same owner",
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev_a2),
            "fk_integration_activations_integ_revision_id",
        ),
        (
            "approval mismatched tool_fingerprint",
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, tool_a, "0" * 64),
            "fk_integration_tool_approvals_owner_tool_fingerprint",
        ),
    ]
    for label, table, row, expected_constraint in cross_cases:
        err = error_of_sql(env, *_insert_stmt(table, row))
        assert isinstance(err, psycopg.errors.ForeignKeyViolation), label
        assert err.diag.constraint_name == expected_constraint, label


# --- Real database roles & append-only --------------------------------------------


def test_real_database_roles_and_append_only_enforcement(
    tool_world: ToolWorld,
) -> None:
    db = tool_world.db
    with connect(db.app, autocommit=False) as conn:
        rev_id = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1),
        )
        tr = _tool_row(tool_world.owner_a, rev_id)
        tool_id = _ins(conn, "integration_tools", tr)
        fp = str(tr["fingerprint"])
        app_id = _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, tool_id, fp),
        )
        act_id = _ins(
            conn,
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev_id),
        )
        assert scalar_in(conn, "SELECT count(*) FROM active_integration_tools") == 1
        conn.commit()

    # platform_app may UPDATE scanned_at to a strictly later non-future timestamp.
    with connect(db.app) as conn:
        run_sql(
            conn,
            "UPDATE integration_revisions SET scanned_at = %s WHERE id = %s",
            (LATER_PAST_TIME, rev_id),
        )
    # Equal or earlier scanned_at refused by append-only trigger.
    for ts in (LATER_PAST_TIME, PAST_TIME):
        err = error_of_sql(
            db.app,
            "UPDATE integration_revisions SET scanned_at = %s WHERE id = %s",
            (ts, rev_id),
        )
        assert err.sqlstate == "P0001"
    # Future scanned_at refused by not-in-future trigger.
    err = error_of_sql(
        db.app,
        "UPDATE integration_revisions SET scanned_at = now() + interval '1 day' WHERE id = %s",
        (rev_id,),
    )
    assert err.sqlstate == "P0001"

    # platform_app cannot update any other column on integration_revisions.
    for stmt in (
        f"UPDATE integration_revisions SET operator = 'bob' WHERE id = '{rev_id}'",
        f"UPDATE integration_revisions SET scanned_at = now(), operator = 'bob' WHERE id = '{rev_id}'",
        f"UPDATE integration_revisions SET lock_sha256 = '{'0' * 64}' WHERE id = '{rev_id}'",
        f"UPDATE integration_tools SET description = 'x' WHERE id = '{tool_id}'",
        f"UPDATE integration_tool_approvals SET reason = 'x' WHERE id = '{app_id}'",
        f"UPDATE integration_activations SET routine = true WHERE id = '{act_id}'",
    ):
        err = error_of_sql(db.app, stmt)
        assert isinstance(err, psycopg.errors.InsufficientPrivilege), stmt

    # platform_app cannot DELETE from any of the 4 tables.
    for table, row_id in (
        ("integration_revisions", rev_id),
        ("integration_tools", tool_id),
        ("integration_tool_approvals", app_id),
        ("integration_activations", act_id),
    ):
        err = error_of_sql(db.app, f"DELETE FROM {table} WHERE id = '{row_id}'")
        assert isinstance(err, psycopg.errors.InsufficientPrivilege), table

    # platform_app cannot INSERT/UPDATE/DELETE on active_integration_tools.
    for priv in ("INSERT", "UPDATE", "DELETE"):
        assert not scalar(
            db.owner,
            f"SELECT has_table_privilege('platform_app', 'public.active_integration_tools', '{priv}')",
        ), priv

    # platform_worker and platform_probe have NO privileges on any of the 4 tables or view.
    for role_name, role_env in (
        ("platform_worker", db.worker),
        ("platform_probe", db.probe),
    ):
        for rel in (*TOOL_REGISTRY_TABLES, "active_integration_tools"):
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                assert not scalar(
                    db.owner,
                    f"SELECT has_table_privilege('{role_name}', 'public.{rel}', '{priv}')",
                ), (role_name, rel, priv)
            err = error_of_sql(role_env, f"SELECT 1 FROM public.{rel}")
            assert isinstance(err, psycopg.errors.InsufficientPrivilege), (
                role_name,
                rel,
            )


def scalar_in(conn: "psycopg.Connection[Any]", sql: str) -> Any:
    row = run_sql(conn, sql).fetchone()
    assert row is not None
    return row[0]


# --- Triggers: sequential numbering & not-in-future -------------------------------


def test_sequential_numbering_triggers(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    # integration_revisions.revision starts at 1, rejects gaps & duplicates.
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=2),
        ),
    )
    assert err.sqlstate == "P0001"
    with connect(env) as conn:
        rev1 = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=1),
        )
        tr = _tool_row(tool_world.owner_a, rev1)
        tool1 = _ins(conn, "integration_tools", tr)
        fp1 = str(tr["fingerprint"])
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=3),
        ),
    )
    assert err.sqlstate == "P0001"
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                revision=1,
                source_release="v2.0.0",
            ),
        ),
    )
    assert isinstance(
        err, (psycopg.errors.RaiseException, psycopg.errors.UniqueViolation)
    )

    # integration_tool_approvals.sequence starts at 1, rejects gaps & duplicates.
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, tool1, fp1, sequence=2),
        ),
    )
    assert err.sqlstate == "P0001"
    with connect(env) as conn:
        _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, tool1, fp1, sequence=1),
        )
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, tool1, fp1, sequence=3),
        ),
    )
    assert err.sqlstate == "P0001"

    # integration_activations.sequence starts at 1, rejects gaps & duplicates.
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev1, sequence=2),
        ),
    )
    assert err.sqlstate == "P0001"
    with connect(env) as conn:
        _ins(
            conn,
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev1, sequence=1),
        )
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev1, sequence=3),
        ),
    )
    assert err.sqlstate == "P0001"


def test_not_in_future_triggers_on_insert(tool_world: ToolWorld) -> None:
    env = tool_world.db.owner
    future = datetime.now(UTC) + timedelta(days=2)
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, scanned_at=future),
        ),
    )
    assert err.sqlstate == "P0001"
    with connect(env) as conn:
        rev1 = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1),
        )
        tr = _tool_row(tool_world.owner_a, rev1)
    err = error_of_sql(
        env,
        *_insert_stmt("integration_tools", {**tr, "created_at": future}),
    )
    assert err.sqlstate == "P0001"
    with connect(env) as conn:
        tool1 = _ins(conn, "integration_tools", tr)
        fp1 = str(tr["fingerprint"])
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, tool1, fp1, created_at=future),
        ),
    )
    assert err.sqlstate == "P0001"
    err = error_of_sql(
        env,
        *_insert_stmt(
            "integration_activations",
            _activation_row(
                tool_world.owner_a, tool_world.integ_a1, rev1, created_at=future
            ),
        ),
    )
    assert err.sqlstate == "P0001"


# --- View active_integration_tools ------------------------------------------------


def test_active_integration_tools_view_lifecycle_and_imported_rows(
    tool_world: ToolWorld,
) -> None:
    env = tool_world.db.owner

    # View uses security_invoker = true.
    reloptions = scalar(
        env,
        "SELECT reloptions FROM pg_class WHERE relname = 'active_integration_tools'",
    )
    assert reloptions and "security_invoker=true" in reloptions

    def active_rows() -> list[dict[str, Any]]:
        with connect(env) as conn:
            cur = conn.execute(
                "SELECT * FROM public.active_integration_tools ORDER BY name"
            )
            cols = [desc.name for desc in cur.description or ()]
            return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]

    # No activation -> no rows.
    assert active_rows() == []

    with connect(env) as conn:
        rev1 = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_a, tool_world.integ_a1, revision=1),
        )
        t1_read = _tool_row(tool_world.owner_a, rev1, name="read_file", version="1.0.0")
        t1_write = _tool_row(
            tool_world.owner_a, rev1, name="write_file", version="1.0.0"
        )
        t1_read_id = _ins(conn, "integration_tools", t1_read)
        t1_write_id = _ins(conn, "integration_tools", t1_write)
        fp_read = str(t1_read["fingerprint"])
        fp_write = str(t1_write["fingerprint"])
        app_read_1 = _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(tool_world.owner_a, t1_read_id, fp_read, sequence=1),
        )
        _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(
                tool_world.owner_a,
                t1_write_id,
                fp_write,
                sequence=1,
                action="reject",
                effect=None,
                replay=None,
            ),
        )

    # Staged and approved, but inactive -> no rows.
    assert active_rows() == []

    # Activate rev1 -> returns read_file only (write_file is rejected).
    with connect(env) as conn:
        act1 = _ins(
            conn,
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev1, sequence=1),
        )
    rows = active_rows()
    assert len(rows) == 1
    assert rows[0] == {
        "owner_id": tool_world.owner_a,
        "integration_id": tool_world.integ_a1,
        "integration_slug": "core-mcp",
        "integration_revision_id": rev1,
        "integration_activation_id": act1,
        "integration_tool_id": t1_read_id,
        "integration_tool_approval_id": app_read_1,
        "image_repository": GOOD_IMAGE_REPO,
        "image_digest": GOOD_DIGEST,
        "name": "read_file",
        "major": 1,
        "version": "1.0.0",
        "fingerprint": fp_read,
        "effect": "read_only",
        "replay": "safe",
        "external_prose_fields": None,
    }

    # Revoke read_file -> excluded.
    with connect(env) as conn:
        _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(
                tool_world.owner_a,
                t1_read_id,
                fp_read,
                sequence=2,
                action="revoke",
                effect=None,
                replay=None,
                reason="security issue",
            ),
        )
    assert active_rows() == []

    # Re-approve read_file with new fields -> included with newest approval id.
    with connect(env) as conn:
        app_read_3 = _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(
                tool_world.owner_a,
                t1_read_id,
                fp_read,
                sequence=3,
                effect="external",
                replay="unsafe",
                external_prose_fields=[],
            ),
        )
    rows = active_rows()
    assert len(rows) == 1
    assert rows[0]["integration_tool_approval_id"] == app_read_3
    assert rows[0]["effect"] == "external"
    assert rows[0]["replay"] == "unsafe"
    assert rows[0]["external_prose_fields"] == []

    # Stage and activate rev2 (with imported approval & activation) -> rev2 wins immediately.
    batch_id = make_id("import")
    with connect(env) as conn:
        rev2 = _ins(
            conn,
            "integration_revisions",
            _rev_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                revision=2,
                origin="import",
                import_batch_id=batch_id,
                imported_at=PAST_TIME,
            ),
        )
        t2_new = _tool_row(tool_world.owner_a, rev2, name="list_files", version="2.0.0")
        t2_new_id = _ins(
            conn,
            "integration_tools",
            {
                **t2_new,
                "origin": "import",
                "import_batch_id": batch_id,
                "imported_at": PAST_TIME,
            },
        )
        fp_new = str(t2_new["fingerprint"])
        app_new = _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(
                tool_world.owner_a,
                t2_new_id,
                fp_new,
                sequence=1,
                origin="import",
                import_batch_id=batch_id,
                imported_at=PAST_TIME,
            ),
        )
        act2 = _ins(
            conn,
            "integration_activations",
            _activation_row(
                tool_world.owner_a,
                tool_world.integ_a1,
                rev2,
                sequence=2,
                routine=True,
                origin="import",
                import_batch_id=batch_id,
                imported_at=PAST_TIME,
            ),
        )
    rows = active_rows()
    assert len(rows) == 1
    assert rows[0]["integration_revision_id"] == rev2
    assert rows[0]["integration_activation_id"] == act2
    assert rows[0]["integration_tool_approval_id"] == app_new
    assert rows[0]["name"] == "list_files"
    assert rows[0]["major"] == 2

    # Roll back to rev1 via activation seq 3 -> rev1's approved tool is back.
    with connect(env) as conn:
        act3 = _ins(
            conn,
            "integration_activations",
            _activation_row(tool_world.owner_a, tool_world.integ_a1, rev1, sequence=3),
        )
    rows = active_rows()
    assert len(rows) == 1
    assert rows[0]["integration_revision_id"] == rev1
    assert rows[0]["integration_activation_id"] == act3
    assert rows[0]["name"] == "read_file"

    # Multi-owner isolation: activating an approved tool for owner_b keeps owner_a
    # and owner_b rows cleanly separated in active_integration_tools.
    with connect(env) as conn:
        rev_b = _ins(
            conn,
            "integration_revisions",
            _rev_row(tool_world.owner_b, tool_world.integ_b1, revision=1),
        )
        t_b_row = _tool_row(tool_world.owner_b, rev_b, name="other_owner_tool")
        t_b_id = _ins(conn, "integration_tools", t_b_row)
        fp_b = str(t_b_row["fingerprint"])
        app_b = _ins(
            conn,
            "integration_tool_approvals",
            _approval_row(tool_world.owner_b, t_b_id, fp_b, sequence=1),
        )
        act_b = _ins(
            conn,
            "integration_activations",
            _activation_row(tool_world.owner_b, tool_world.integ_b1, rev_b, sequence=1),
        )
    rows = active_rows()
    by_owner = {row["owner_id"]: row for row in rows}
    assert set(by_owner) == {tool_world.owner_a, tool_world.owner_b}
    assert by_owner[tool_world.owner_a]["integration_id"] == tool_world.integ_a1
    assert by_owner[tool_world.owner_a]["integration_activation_id"] == act3
    assert by_owner[tool_world.owner_a]["name"] == "read_file"
    assert by_owner[tool_world.owner_b]["integration_id"] == tool_world.integ_b1
    assert by_owner[tool_world.owner_b]["integration_revision_id"] == rev_b
    assert by_owner[tool_world.owner_b]["integration_activation_id"] == act_b
    assert by_owner[tool_world.owner_b]["integration_tool_approval_id"] == app_b
    assert by_owner[tool_world.owner_b]["name"] == "other_owner_tool"

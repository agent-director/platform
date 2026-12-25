"""Pre-migration inspection, backup coordination, and account provisioning for Vikunja.

``prepare`` waits for PostgreSQL, reads ``public.migration`` and classifies the
database relative to the image's expected migration head and count. It refuses
an unmanaged database and a database that is ahead of the image, skips backup on
a fresh or current database, and invokes the backup hook before pending
migrations.

``provision`` reads API token files, validates the Vikunja schema, and reconciles
the platform-owned owner and bot service accounts and their token hashes in a
single locked transaction. It never logs token values or hashes and never imports
``contracts`` or the ``[ops]`` extra.
"""

import hashlib
import hmac
import json
import logging
import math
import os
import re
import stat
import time
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Final, NoReturn

from sqlalchemy import Connection, text
from sqlalchemy.exc import IntegrityError

from agent_director_db import migrate
from agent_director_db.backup_types import BackupHook, BackupReceipt
from agent_director_db.engine import create_sync
from agent_director_db.locks import (
    VIKUNJA_PROVISION_LOCK_KEY,
    acquire_migration_xact_lock,
)

MIGRATION_ID_PATTERN = re.compile(r"[0-9]{14}")
TOKEN_PATTERN = re.compile(r"tk_[0-9a-f]{40}")
_MAX_TOKEN_BYTES = 128

OWNER_USERNAME = "platform-owner"
TOKEN_EXPIRY = datetime(2099, 1, 1, 0, 0, 0)

ORCHESTRATOR_PERMISSIONS: Final[dict[str, tuple[str, ...]]] = {
    "projects": ("read_all", "read_one", "create", "update"),
    "projects_users": ("read_all", "create"),
    "tasks": ("read_all", "read_one", "create", "update"),
    "tasks_relations": ("create", "delete"),
    "tasks_comments": ("read_all", "create"),
}
DASHBOARD_PERMISSIONS: Final[dict[str, tuple[str, ...]]] = {
    "projects": ("read_all", "read_one"),
    "tasks": ("read_all", "read_one"),
    "tasks_comments": ("read_all",),
}


@dataclass(frozen=True)
class BotSpec:
    username: str
    token_file: str
    token_title: str
    permissions: dict[str, tuple[str, ...]]


BOT_SPECS: Final[tuple[BotSpec, ...]] = (
    BotSpec(
        username="bot-orchestrator",
        token_file="orchestrator",
        token_title="platform-managed:orchestrator",
        permissions=ORCHESTRATOR_PERMISSIONS,
    ),
    BotSpec(
        username="bot-dashboard",
        token_file="dashboard",
        token_title="platform-managed:dashboard",
        permissions=DASHBOARD_PERMISSIONS,
    ),
)

_REQUIRED_COLUMNS: Final[dict[str, frozenset[str]]] = {
    "users": frozenset(
        {
            "id",
            "username",
            "password",
            "status",
            "issuer",
            "bot_owner_id",
            "created",
            "updated",
        }
    ),
    "api_tokens": frozenset(
        {
            "id",
            "title",
            "owner_id",
            "token_sha256",
            "token_salt",
            "token_hash",
            "token_last_eight",
            "permissions",
            "expires_at",
            "created",
        }
    ),
}

_logger = logging.getLogger("agent_director_db.vikunja")


@dataclass(frozen=True)
class VikunjaState:
    head: str
    count: int
    has_schema_init: bool = False


class MigrationStatus(StrEnum):
    FRESH = "FRESH"
    UNMANAGED = "UNMANAGED"
    CURRENT = "CURRENT"
    AHEAD = "AHEAD"
    BEHIND = "BEHIND"


@dataclass(frozen=True)
class PrepareResult:
    status: MigrationStatus
    db_head: str
    db_count: int
    expected_head: str
    expected_count: int
    backup: BackupReceipt | None = None


class VikunjaSchemaAheadError(Exception):
    """The Vikunja database holds migrations newer than this image expects."""


class VikunjaProvisionError(Exception):
    """Provisioning failed without exposing token material."""


class VikunjaSchemaError(VikunjaProvisionError):
    """The Vikunja database schema does not match what provisioning expects."""


@dataclass(frozen=True)
class ProvisionResult:
    users_created: int
    users_updated: int
    tokens_created: int
    tokens_updated: int
    tokens_deleted: int


def read_state(conn: Connection) -> VikunjaState | None:
    """Return the recorded Vikunja migration state, or ``None`` if absent."""
    exists = conn.execute(text("SELECT to_regclass('public.migration')")).scalar_one()
    if exists is None:
        return None
    ids = [
        str(row[0])
        for row in conn.execute(text("SELECT id FROM public.migration")).all()
    ]
    numeric = [row_id for row_id in ids if MIGRATION_ID_PATTERN.fullmatch(row_id)]
    return VikunjaState(
        head=max(numeric, default=""),
        count=len(numeric),
        has_schema_init="SCHEMA_INIT" in ids,
    )


def classify(
    state: VikunjaState | None,
    has_other_objects: bool,
    expected_head: str,
    expected_count: int,
) -> MigrationStatus:
    """Classify the Vikunja database relative to the image's expected state."""
    if state is None and not has_other_objects:
        return MigrationStatus.FRESH
    if state is None and has_other_objects:
        return MigrationStatus.UNMANAGED
    assert state is not None
    if state.head == expected_head and state.count == expected_count:
        return MigrationStatus.CURRENT
    if state.head > expected_head or (
        state.head == expected_head and state.count > expected_count
    ):
        return MigrationStatus.AHEAD
    return MigrationStatus.BEHIND


def _users_missing_or_empty(conn: Connection) -> bool:
    if conn.execute(text("SELECT to_regclass('public.users')")).scalar_one() is None:
        return True
    return conn.execute(text("SELECT 1 FROM public.users LIMIT 1")).first() is None


def prepare(
    environ: Mapping[str, str],
    *,
    expected_head: str,
    expected_count: int,
    lock_timeout_s: float,
    backup: BackupHook,
) -> PrepareResult:
    """Inspect the Vikunja database and take a backup when migrations are pending."""
    if (
        not isinstance(expected_head, str)
        or MIGRATION_ID_PATTERN.fullmatch(expected_head) is None
    ):
        raise ValueError("expected_head must be exactly 14 digits")
    if (
        not isinstance(expected_count, int)
        or isinstance(expected_count, bool)
        or expected_count <= 0
    ):
        raise ValueError("expected_count must be a positive integer")
    if not math.isfinite(lock_timeout_s) or lock_timeout_s <= 0:
        raise ValueError("lock_timeout_s must be a positive finite number")

    migrate.wait_for_readiness(
        environ, roles=(), deadline=time.monotonic() + lock_timeout_s
    ).dispose()

    interrupted_install = False
    engine = create_sync(environ)
    try:
        with engine.connect() as conn:
            state = read_state(conn)
            other_objects = (
                migrate.foreign_objects(conn, ignore=()) if state is None else []
            )
            status = classify(state, bool(other_objects), expected_head, expected_count)
            db_head = "" if state is None else state.head
            db_count = 0 if state is None else state.count
            if (
                status == MigrationStatus.BEHIND
                and state is not None
                and state.has_schema_init
            ):
                interrupted_install = _users_missing_or_empty(conn)
    finally:
        engine.dispose()

    _logger.info(
        "vikunja schema state: db_head=%s db_count=%d expected_head=%s expected_count=%d status=%s",
        db_head or "none",
        db_count,
        expected_head,
        expected_count,
        status,
    )

    if status == MigrationStatus.UNMANAGED:
        names = ", ".join(f"{kind} {name}" for kind, name in other_objects)
        raise migrate.UnmanagedSchemaError(
            "public holds unmanaged object(s) and public.migration is missing: "
            f"{names}; refusing to continue without a backup"
        )
    if status in (MigrationStatus.FRESH, MigrationStatus.CURRENT):
        return PrepareResult(
            status=status,
            db_head=db_head,
            db_count=db_count,
            expected_head=expected_head,
            expected_count=expected_count,
        )
    if status == MigrationStatus.AHEAD:
        raise VikunjaSchemaAheadError(
            f"the Vikunja database is at head={db_head or 'none'} count={db_count}, "
            f"which is ahead of this image (head={expected_head} count={expected_count}): "
            "the image is older than the database; deploy the newer chart to fix this, "
            "and going back requires the restore procedure in the chart README"
        )

    if interrupted_install:
        _logger.warning(
            "SCHEMA_INIT is present in public.migration and public.users is missing or "
            "empty: the first installation was probably interrupted, the database holds "
            "no data, and recreating it is the fix"
        )
    receipt = backup.before_upgrade(db_head or "none", expected_head)
    return PrepareResult(
        status=status,
        db_head=db_head,
        db_count=db_count,
        expected_head=expected_head,
        expected_count=expected_count,
        backup=receipt,
    )


def _read_single_token(path: Path) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        raise VikunjaProvisionError(
            f"cannot read token file {path}: {reason}"
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise VikunjaProvisionError(f"token file {path} is not a regular file")
        chunks: list[bytes] = []
        total = 0
        while total < _MAX_TOKEN_BYTES:
            chunk = os.read(fd, _MAX_TOKEN_BYTES - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        value = data.decode("utf-8")
    except UnicodeDecodeError:
        raise VikunjaProvisionError(f"token file {path} is not valid UTF-8") from None
    value = value.removesuffix("\n")
    if TOKEN_PATTERN.fullmatch(value) is None:
        raise VikunjaProvisionError(f"token file {path} has an invalid token format")
    return value


def read_tokens(token_dir: Path) -> dict[str, str]:
    """Read, validate, and SHA-256 hash the managed Vikunja API tokens."""
    raw = {
        spec.token_file: _read_single_token(token_dir / spec.token_file)
        for spec in BOT_SPECS
    }
    if hmac.compare_digest(raw["orchestrator"], raw["dashboard"]):
        raise VikunjaProvisionError(
            f"token files in {token_dir} must hold distinct tokens"
        )
    return {
        name: hashlib.sha256(value.encode("ascii")).hexdigest()
        for name, value in raw.items()
    }


def preflight_schema(conn: Connection) -> None:
    """Verify ``public.users`` and ``public.api_tokens`` match provisioning assumptions."""
    rows = conn.execute(
        text(
            """
            SELECT table_name, column_name, is_nullable, column_default,
                   is_identity, is_generated
            FROM information_schema.columns
            WHERE table_schema = 'public'
              AND table_name IN ('users', 'api_tokens')
            """
        )
    ).all()
    present: dict[str, set[str]] = {table: set() for table in _REQUIRED_COLUMNS}
    unexpected_required: list[str] = []
    for (
        table_name,
        column_name,
        is_nullable,
        column_default,
        is_identity,
        is_generated,
    ) in rows:
        present[table_name].add(column_name)
        if (
            column_name not in _REQUIRED_COLUMNS[table_name]
            and is_nullable == "NO"
            and column_default is None
            and is_identity == "NO"
            and is_generated == "NEVER"
        ):
            unexpected_required.append(f"{table_name}.{column_name}")

    missing = sorted(
        f"{table}.{column}"
        for table, required in _REQUIRED_COLUMNS.items()
        for column in required - present[table]
    )
    unexpected_required.sort()
    if missing or unexpected_required:
        details: list[str] = []
        if missing:
            details.append(f"missing columns: {', '.join(missing)}")
        if unexpected_required:
            details.append(
                f"unexpected required columns: {', '.join(unexpected_required)}"
            )
        raise VikunjaSchemaError(
            f"{'; '.join(details)}; Vikunja's schema changed; update vikunja.py"
        )


def _ensure_owner(conn: Connection, *, now: datetime) -> tuple[int, bool, bool]:
    row = conn.execute(
        text(
            """
            SELECT id, status, password, issuer, bot_owner_id
            FROM public.users
            WHERE username = :username
            """
        ),
        {"username": OWNER_USERNAME},
    ).first()
    if row is None:
        owner_id = int(
            conn.execute(
                text(
                    """
                    INSERT INTO public.users
                        (username, password, status, issuer, bot_owner_id, created, updated)
                    VALUES (:username, '', 0, 'local', NULL, :now, :now)
                    RETURNING id
                    """
                ),
                {"username": OWNER_USERNAME, "now": now},
            ).scalar_one()
        )
        return owner_id, True, False
    if row.bot_owner_id is not None:
        raise VikunjaProvisionError(
            f"account {OWNER_USERNAME!r} must not have a bot_owner_id"
        )
    if row.issuer != "local":
        raise VikunjaProvisionError(
            f"account {OWNER_USERNAME!r} has issuer {row.issuer!r}, expected 'local'"
        )
    if row.status != 0 or (row.password or "") != "":
        conn.execute(
            text(
                """
                UPDATE public.users
                SET status = 0, password = '', updated = :now
                WHERE id = :id
                """
            ),
            {"id": row.id, "now": now},
        )
        return int(row.id), False, True
    return int(row.id), False, False


def _ensure_bot(
    conn: Connection, spec: BotSpec, *, owner_id: int, now: datetime
) -> tuple[int, bool, bool]:
    row = conn.execute(
        text(
            """
            SELECT id, status, password, issuer, bot_owner_id
            FROM public.users
            WHERE username = :username
            """
        ),
        {"username": spec.username},
    ).first()
    if row is None:
        bot_id = int(
            conn.execute(
                text(
                    """
                    INSERT INTO public.users
                        (username, password, status, issuer, bot_owner_id, created, updated)
                    VALUES (:username, '', 0, 'local', :owner_id, :now, :now)
                    RETURNING id
                    """
                ),
                {"username": spec.username, "owner_id": owner_id, "now": now},
            ).scalar_one()
        )
        return bot_id, True, False
    if row.bot_owner_id != owner_id:
        raise VikunjaProvisionError(
            f"account {spec.username!r} does not belong to {OWNER_USERNAME!r}"
        )
    if row.issuer != "local":
        raise VikunjaProvisionError(
            f"account {spec.username!r} has issuer {row.issuer!r}, expected 'local'"
        )
    if row.status != 0 or (row.password or "") != "":
        conn.execute(
            text(
                """
                UPDATE public.users
                SET status = 0, password = '', updated = :now
                WHERE id = :id
                """
            ),
            {"id": row.id, "now": now},
        )
        return int(row.id), False, True
    return int(row.id), False, False


def _raise_sanitized_token_integrity_error(
    username: str, exc: IntegrityError
) -> NoReturn:
    constraint = (
        getattr(getattr(exc.orig, "diag", None), "constraint_name", None)
        or "unique constraint"
    )
    raise VikunjaProvisionError(
        f"failed to store managed token for {username} (constraint: {constraint})"
    ) from None


def _ensure_token(
    conn: Connection,
    spec: BotSpec,
    *,
    owner_id: int,
    token_sha256: str,
    now: datetime,
) -> tuple[int, bool, bool]:
    desired_perms = {key: list(values) for key, values in spec.permissions.items()}
    desired_perms_json = json.dumps(
        desired_perms, sort_keys=True, separators=(",", ":")
    )
    rows = conn.execute(
        text(
            """
            SELECT id, token_sha256, token_salt, token_hash, token_last_eight,
                   permissions, expires_at
            FROM public.api_tokens
            WHERE owner_id = :owner_id AND title = :title
            ORDER BY id ASC
            """
        ),
        {"owner_id": owner_id, "title": spec.token_title},
    ).all()
    if not rows:
        try:
            token_id = int(
                conn.execute(
                    text(
                        """
                        INSERT INTO public.api_tokens
                            (title, owner_id, token_sha256, token_salt, token_hash,
                             token_last_eight, permissions, expires_at, created)
                        VALUES (:title, :owner_id, :token_sha256, NULL, NULL,
                                NULL, CAST(:permissions AS json), :expires_at, :now)
                        RETURNING id
                        """
                    ),
                    {
                        "title": spec.token_title,
                        "owner_id": owner_id,
                        "token_sha256": token_sha256,
                        "permissions": desired_perms_json,
                        "expires_at": TOKEN_EXPIRY,
                        "now": now,
                    },
                ).scalar_one()
            )
        except IntegrityError as exc:
            _raise_sanitized_token_integrity_error(spec.username, exc)
        return token_id, True, False

    row = rows[0]
    stored_sha = row.token_sha256
    same_hash = isinstance(stored_sha, str) and hmac.compare_digest(
        stored_sha, token_sha256
    )
    legacy_clean = (
        row.token_salt is None
        and row.token_hash is None
        and row.token_last_eight is None
    )
    stored_perms = (
        json.loads(row.permissions)
        if isinstance(row.permissions, str)
        else row.permissions
    )
    same_perms = stored_perms == desired_perms
    same_expiry = row.expires_at == TOKEN_EXPIRY
    if same_hash and legacy_clean and same_perms and same_expiry:
        return int(row.id), False, False

    try:
        conn.execute(
            text(
                """
                UPDATE public.api_tokens
                SET token_sha256 = :token_sha256,
                    token_salt = NULL,
                    token_hash = NULL,
                    token_last_eight = NULL,
                    permissions = CAST(:permissions AS json),
                    expires_at = :expires_at
                WHERE id = :id
                """
            ),
            {
                "id": row.id,
                "token_sha256": token_sha256,
                "permissions": desired_perms_json,
                "expires_at": TOKEN_EXPIRY,
            },
        )
    except IntegrityError as exc:
        _raise_sanitized_token_integrity_error(spec.username, exc)
    return int(row.id), False, True


def provision(
    environ: Mapping[str, str],
    *,
    token_dir: Path,
    lock_timeout_s: float,
) -> ProvisionResult:
    """Reconcile Vikunja service accounts and token hashes in one transaction."""
    if not math.isfinite(lock_timeout_s) or lock_timeout_s <= 0:
        raise ValueError("lock_timeout_s must be a positive finite number")

    token_hashes = read_tokens(token_dir)
    deadline = time.monotonic() + lock_timeout_s
    migrate.wait_for_readiness(environ, roles=(), deadline=deadline).dispose()

    now = datetime.now(UTC).replace(tzinfo=None)
    users_created = 0
    users_updated = 0
    tokens_created = 0
    tokens_updated = 0

    engine = create_sync(environ)
    try:
        with engine.begin() as conn:
            conn.execute(text("SET LOCAL search_path = public"))
            acquire_migration_xact_lock(
                conn,
                timeout_s=lock_timeout_s,
                deadline=deadline,
                key=VIKUNJA_PROVISION_LOCK_KEY,
                label="vikunja provision lock",
            )
            preflight_schema(conn)

            owner_id, created, updated = _ensure_owner(conn, now=now)
            users_created += int(created)
            users_updated += int(updated)

            managed_ids = [owner_id]
            kept_token_ids: list[int] = []
            for spec in BOT_SPECS:
                bot_id, created, updated = _ensure_bot(
                    conn, spec, owner_id=owner_id, now=now
                )
                users_created += int(created)
                users_updated += int(updated)
                managed_ids.append(bot_id)

                token_id, tok_created, tok_updated = _ensure_token(
                    conn,
                    spec,
                    owner_id=bot_id,
                    token_sha256=token_hashes[spec.token_file],
                    now=now,
                )
                tokens_created += int(tok_created)
                tokens_updated += int(tok_updated)
                kept_token_ids.append(token_id)

            deleted = conn.execute(
                text(
                    """
                    DELETE FROM public.api_tokens
                    WHERE owner_id = ANY(:managed_ids)
                      AND NOT (id = ANY(:kept_ids))
                    """
                ),
                {"managed_ids": managed_ids, "kept_ids": kept_token_ids},
            ).rowcount
    finally:
        engine.dispose()

    tokens_deleted = max(deleted, 0)
    _logger.info(
        "vikunja provision complete: users_created=%d users_updated=%d "
        "tokens_created=%d tokens_updated=%d tokens_deleted=%d",
        users_created,
        users_updated,
        tokens_created,
        tokens_updated,
        tokens_deleted,
    )
    return ProvisionResult(
        users_created=users_created,
        users_updated=users_updated,
        tokens_created=tokens_created,
        tokens_updated=tokens_updated,
        tokens_deleted=tokens_deleted,
    )

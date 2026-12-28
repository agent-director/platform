"""Restore a signed records bundle into a database that holds nothing yet.

``restore_if_empty`` runs once per deploy, after the migration and before the
API starts, as the application role. When a database already holds a row it
reports ``SKIPPED`` only if a records import wrote its ``db.import`` audit row
and that row's ``manifest_sha256`` is the digest the operator pinned. It never
opens the bundle, so a deploy that follows a restore costs one read-only
transaction. A database that holds rows but was never restored from a bundle is
refused, because reporting success would let the rollout go green without the
records. So is a restored database whose audit row names another manifest, or
none, because the pinned bundle is then not the one that was restored. When
every table is empty the bundle goes to the records
import, which verifies the signature against the trusted keys, checks the
manifest against the digest the operator pinned, re-checks emptiness under the
migration lock and commits in one transaction: a failure leaves the database
empty and the next attempt retries.

The outcome line names counts, hashes and a signer fingerprint. It never
carries the import report, whose role grants name credential targets, outside
accounts and the people they represent.
"""

import os
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError

from agent_director_db import migrate
from agent_director_db.engine import create_sync
from agent_director_db.locks import DatabaseUnavailable, LockConflict
from agent_director_db.yamlio.errors import ImportRejectCode, ImportRejected
from agent_director_db.yamlio.guards import (
    non_empty_tables,
    principal_problem,
    records_import_manifests,
    translate_database_error,
)

__all__ = ["Outcome", "RestoreResult", "restore_if_empty"]


class Outcome(StrEnum):
    APPLIED = "APPLIED"
    SKIPPED = "SKIPPED"


@dataclass(frozen=True)
class RestoreResult:
    outcome: Outcome
    message: str


def _database_state(engine: Engine) -> tuple[list[str], list[str | None]]:
    """The tables that hold a row and the manifest digests of the records imports
    that filled this database (empty when none did).

    Both are read in one read-only transaction. The connecting role and the
    schema revision are checked first, so a database that ``db-migrate`` has not
    brought to head is refused, and so is the owner.
    """
    try:
        with engine.connect() as raw:
            connection = raw.execution_options(
                isolation_level="REPEATABLE READ", postgresql_readonly=True
            )
            problem = principal_problem(connection)
            if problem is not None:
                raise ImportRejected(f"principal: {problem}")
            stored = migrate.current_revision(connection)
            head = migrate.schema_head()
            if stored != head:
                raise ImportRejected(
                    f"revision mismatch: the database is at {stored or 'none'}, "
                    f"expected {head}; db-migrate must run first",
                    ImportRejectCode.REVISION_MISMATCH,
                )
            tables = non_empty_tables(connection)
            manifests = records_import_manifests(connection) if tables else []
            connection.rollback()
            return tables, manifests
    except DBAPIError as error:
        translated = translate_database_error(error)
        if isinstance(translated, (LockConflict, DatabaseUnavailable)):
            raise translated from None
        raise


def _require_inside(source: Path, root: Path) -> None:
    """Refuse a source whose real path is not under ``root``, links followed."""
    real_root = os.path.realpath(root)
    real_source = os.path.realpath(source)
    if os.path.commonpath([real_root, real_source]) != real_root:
        raise ImportRejected("the bundle path leaves the claim mount")


def _require_pinned_bundle(manifests: list[str | None], pinned: str) -> None:
    """Refuse a restored database unless the pin names the bundle it was restored from.

    The messages name the condition only: neither the pinned digest nor the
    recorded one is echoed.
    """
    if None in manifests:
        raise ImportRejected(
            "the database was restored by an import whose audit row records no "
            "bundle manifest digest, so the pinned digest cannot be checked; "
            "nothing was imported",
            ImportRejectCode.CONFLICT,
        )
    if manifests != [pinned.lower()]:
        raise ImportRejected(
            "the database was restored from a different bundle than the pinned "
            "manifest digest names; nothing was imported",
            ImportRejectCode.HASH_MISMATCH,
        )


def restore_if_empty(
    environ: Mapping[str, str],
    source: Path,
    trusted_keys: Path,
    bundle_manifest_sha256: str,
    role_grants_sha256: str | None = None,
    source_root: Path | None = None,
) -> RestoreResult:
    """Import ``source`` when every platform table is empty; otherwise do nothing.

    ``bundle_manifest_sha256`` and ``role_grants_sha256`` are what
    ``director-db import --offline`` printed for the bundle the operator
    reviewed. A bundle with another manifest is refused, and so is one that holds
    role grants without the matching grant hash. A database that holds rows is
    skipped only when it was restored from the pinned manifest. With ``source_root`` the source
    must resolve inside it. Every refusal raises and leaves the database empty;
    ``LockTimeout`` and its subclasses are retryable.
    """
    engine = create_sync(environ)
    try:
        populated, manifests = _database_state(engine)
        if populated:
            if not manifests:
                raise ImportRejected(
                    f"the database is not empty ({len(populated)} tables hold rows) "
                    "and was not restored from a bundle; nothing was imported and "
                    "the bundle is kept",
                    ImportRejectCode.CONFLICT,
                )
            _require_pinned_bundle(manifests, bundle_manifest_sha256)
            return RestoreResult(
                Outcome.SKIPPED,
                "first-run-restore outcome=SKIPPED reason=already_restored "
                f"non_empty_tables={len(populated)}",
            )
        if not os.path.lexists(source):
            raise ImportRejected(
                f"the database is empty and the bundle {source} is missing"
            )
        if source_root is not None:
            _require_inside(source, source_root)
        # Imported here: a database that is not empty never loads the YAML engine.
        from agent_director_db.yamlio.import_ import run_import

        identity: list[tuple[str, str | None]] = []
        host = environ.get("HOSTNAME") or socket.gethostname()
        report = run_import(
            engine,
            source,
            apply=True,
            merge=False,
            allow_role_grants=role_grants_sha256 is not None,
            role_grants_sha256=role_grants_sha256,
            actor=f"first-run-restore@{host}",
            trusted_keys=trusted_keys,
            first_run=True,
            expected_manifest_sha256=bundle_manifest_sha256.lower(),
            on_verified=lambda manifest, signer: identity.append((manifest, signer)),
        )
    finally:
        engine.dispose()
    manifest, signer = identity[0]
    return RestoreResult(
        Outcome.APPLIED,
        f"first-run-restore outcome=APPLIED rows={sum(report.counts.values())} "
        f"role_grants={len(report.role_grants)} "
        f"role_grants_sha256={report.role_grants_sha256} "
        f"manifest_sha256={manifest} signer={signer or 'unknown'}",
    )

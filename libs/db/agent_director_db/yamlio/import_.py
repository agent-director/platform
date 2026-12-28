"""Hardened, insert-only import of a definitions bundle.

The entry point is ``import_bundle``, which the API calls in process. The
order of checks is fixed:

1. the manifest and its signature are read first; under ``--apply`` a missing or
   invalid signature is refused before any database connection is opened;
2. every file is read once, hashed against the signed manifest, parsed from those
   same bytes and validated;
3. the connecting role must be an application role;
4. a dry run reads one ``REPEATABLE READ READ ONLY`` snapshot, takes no lock and
   writes nothing; an apply takes the migration advisory lock, then row locks,
   in a documented order, then re-checks everything under them and inserts in one
   transaction.

A bundle in the records scope takes ``_read_records_bundle``: it is read in two
passes (see ``records``), imports only into an empty database, and an apply takes
``LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`` right after the advisory lock so
no row can arrive while the emptiness check and the inserts run.

Lock order of an apply (every row lock is taken after ``SET LOCAL lock_timeout``
with a finite value, so a wait ends in ``LockConflict`` and never hangs):

1. the migration advisory lock, held for the apply transaction
   (``locks.acquire_migration_xact_lock``);
2. ``users`` rows that receive an inserted identity, ``FOR UPDATE``, in id order;
3. those users' ``project_members`` rows, ``FOR SHARE``, in ``(project_id, user_id)``
   order;
4. ``users`` rows that an account in the grant list represents, ``FOR SHARE``, in id
   order: a login cannot change, and an audited write by the user does not wait;
5. target ``credentials`` rows that an inserted deployment or binding uses,
   ``FOR SHARE``, in id order;
6. target ``outside_accounts`` rows that an inserted binding or credential uses, then
   the ``data_areas`` rows whose slugs the grant list shows, ``FOR SHARE``, in id order;
7. target ``integrations`` rows that an inserted binding with an account uses,
   ``FOR SHARE``, in id order;
8. target ``logical_models`` rows that an inserted binding gives to a project,
   ``FOR UPDATE``, in id order, so that no deployment can be added to them;
9. those models' ``model_deployments`` rows, ``FOR SHARE``, in id order;
10. the target's global definitions that an inserted override, or an inserted binding
    of an override, refers to, ``FOR NO KEY UPDATE``, table by table and in id order.
    The triggers take the same locks during the inserts;
11. target ``projects`` rows that receive an area, ``FOR UPDATE``, in id order, so that
    no other session can add one. They come last, because a session that binds a
    definition locks that and its global first, and the project, through the foreign
    key, at the end.

Users that the bundle names only as an owner or a member are not locked: a
``FOR UPDATE`` on the installation's owner would block every audited API write
until the import ended. Table emptiness and natural-key absence are checked under
the advisory lock, which does not stop a running API from writing; a concurrent
insert of the same key is caught by the unique constraint and reported as a
conflict.
"""

import copy
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, cast

from pydantic import BaseModel
from sqlalchemy import Connection, Engine, Table, insert, text
from sqlalchemy.exc import DBAPIError

from agent_director_db import migrate
from agent_director_db.ids import make_id
from agent_director_db.locks import (
    DatabaseUnavailable,
    LockConflict,
    acquire_migration_xact_lock,
)
from agent_director_db.models.audit import AuditEvent
from agent_director_db.models.config_schemas import RowValidationError, validate_row
from agent_director_db.yamlio.errors import (
    ImportRejectCode,
    ImportRejected,
    SignatureRejected,
)
from agent_director_db.yamlio.grants import (
    LockTargets,
    RoleGrantEntry,
    audit_view,
    compute_role_grants,
    lock_targets,
    role_grants_by_owner,
    role_grants_sha256,
)
from agent_director_db.yamlio.guards import (
    FUTURE_TIME_MESSAGE,
    non_empty_tables,
    principal_problem,
    read_revision,
    translate_database_error,
)
from agent_director_db.yamlio.load import (
    DEFINITIONS_CAPS,
    RECORDS_CAPS,
    Budget,
    Caps,
    load_document,
    open_bundle,
    read_members,
    sha256_hex,
)
from agent_director_db.yamlio.manifest import (
    Manifest,
    check_claims,
    check_manifest,
    check_project_claim,
    definition_files,
    member_order,
    parse_manifest,
    record_files,
)
from agent_director_db.yamlio.plan import (
    Plan,
    build_plan,
    conflict_error,
    find_conflicts,
    target_index,
)
from agent_director_db.yamlio.records import RecordImport
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    RECORDS_SCOPE,
)
from agent_director_db.yamlio.schemas import validate_rows
from agent_director_db.yamlio.signing import (
    SignerInfo,
    load_trusted_keys,
    verify_manifest_signature,
)
from agent_director_db.yamlio.snapshot import (
    IncompleteSnapshot,
    Snapshot,
    read_snapshot,
)

__all__ = [
    "LOCK_TIMEOUT_S",
    "ROW_LOCK_TIMEOUT_MS",
    "ImportReport",
    "OfflinePlan",
    "RoleGrantEntry",
    "SignatureState",
    "import_bundle",
    "non_empty_tables",
    "plan_records_offline",
    "read_records_plan",
    "run_import",
]

LOCK_TIMEOUT_S: float = 120.0
"""How long an apply waits for the migration advisory lock before ``LockTimeout``."""

ROW_LOCK_TIMEOUT_MS: int = 5000
"""``lock_timeout`` of an apply: a row-lock wait longer than this is a ``LockConflict``."""

_LOCK_PASSES: Final = 5
RECORDS_REVISION_ADVICE: Final = (
    "a records bundle imports only at the schema it was exported at: restore the "
    "bundle with the release whose SCHEMA_HEAD is {revision} (find it with "
    "`git log -- libs/db/agent_director_db/SCHEMA_HEAD`) into a scratch database, "
    "then upgrade that database forward, or use the pg_dump route"
)
SignatureState = Literal["valid", "absent", "invalid"]


@dataclass(frozen=True)
class ImportReport:
    """What an import inserted or, in a dry run, would insert."""

    counts: dict[str, int]
    conflicts: list[str]
    role_grants: list[RoleGrantEntry]
    role_grants_sha256: str
    signature: SignatureState
    applied: bool


class _HookFailure(Exception):
    """Carries an exception raised by ``before_commit`` past the error translation."""

    def __init__(self, original: BaseException) -> None:
        super().__init__()
        self.original = original


@dataclass(frozen=True)
class _Options:
    apply: bool
    merge: bool
    allow_role_grants: bool
    before_commit: Callable[[Connection, ImportReport], None] | None
    actor: str
    trusted_keys: Path | None
    expected_grants_sha256: str | None = None
    first_run: bool = False
    expected_manifest_sha256: str | None = None
    on_verified: Callable[[str, str | None], None] | None = None


@dataclass(frozen=True)
class _Bundle:
    manifest: Manifest
    manifest_sha256: str
    signature: SignatureState
    signer: SignerInfo | None
    models: dict[str, list[BaseModel]]
    # Set for a records bundle: the definitions plan (every id kept, nothing
    # resolved against the target) and the record files, already read once.
    plan: Plan | None = None
    records: RecordImport | None = None


def import_bundle(
    engine: Engine,
    source: Path,
    *,
    apply: bool = False,
    merge: bool = False,
    allow_role_grants: bool = False,
    before_commit: Callable[[Connection, ImportReport], None] | None = None,
    actor: str,
    trusted_keys: Path | None,
) -> ImportReport:
    """Import a definitions bundle (a directory or a ``.tar.gz``).

    Without ``apply`` this is a dry run: it writes and locks nothing and reports
    what would happen. With ``apply`` the bundle must carry a valid signature
    from a trusted key, and everything is inserted in one transaction or nothing
    is. ``before_commit(connection, report)`` runs after the last insert and
    after deferred constraints are checked, with the open transaction, and a
    report whose ``applied`` is already true; an exception from it rolls
    everything back. It must do no network I/O. A grant needs
    ``allow_role_grants``. This function does not compare the grant list with a
    hash the caller saw earlier: a caller that needs that must compare
    ``report.role_grants_sha256`` inside ``before_commit`` and raise to roll back.
    An exception from the hook is re-raised unchanged.

    What can escape: ``ImportRejected`` (and its ``SignatureRejected``) carries a
    typed code and means the bundle or the target was refused. A wait for the
    migration lock that runs out raises ``locks.LockTimeout``; a row-lock timeout
    or a deadlock raises ``locks.LockConflict``; a refused or lost connection, a
    shutdown, a resource shortage or a statement timeout (no SQLSTATE, or class
    08, 40, 53, 57 or 58) raises ``locks.DatabaseUnavailable``. All three are
    retryable and nothing was written, with one exception: a connection lost
    during ``COMMIT`` is ambiguous because the import may already have committed, so run a dry run
    before retrying. A database error of any other kind is re-raised as
    ``DBAPIError`` unchanged.

    The containers of ``ImportReport`` (``counts``, ``conflicts``,
    ``role_grants``) are plain lists and dicts inside a frozen dataclass: the
    report cannot be reassigned, but a caller must not mutate them.
    """
    return _import(
        engine,
        source,
        _Options(apply, merge, allow_role_grants, before_commit, actor, trusted_keys),
    )


def run_import(
    engine: Engine,
    source: Path,
    *,
    apply: bool,
    merge: bool,
    allow_role_grants: bool,
    role_grants_sha256: str | None,
    actor: str,
    trusted_keys: Path | None,
    first_run: bool = False,
    expected_manifest_sha256: str | None = None,
    on_verified: Callable[[str, str | None], None] | None = None,
) -> ImportReport:
    """``import_bundle`` for the command line: it also compares the grant list's
    SHA-256 with the one the operator read in a dry run, before the first insert.

    With ``first_run`` the bundle must be a records bundle that holds users, and
    anything else is refused before the database is touched; the emptiness check
    of an apply is the same one every records import makes.

    ``expected_manifest_sha256`` pins the bundle itself: once the signature has
    verified, a manifest with another digest is refused (``hash_mismatch``,
    naming neither digest) before the database is touched. Every later read of
    a member is checked against the verified manifest, so the digest binds every
    byte. ``on_verified(manifest_sha256, signer_fingerprint)`` is called with
    the verified bundle's identity before any database work.
    """
    return _import(
        engine,
        source,
        _Options(
            apply,
            merge,
            allow_role_grants,
            None,
            actor,
            trusted_keys,
            None if role_grants_sha256 is None else role_grants_sha256.lower(),
            first_run,
            expected_manifest_sha256,
            on_verified,
        ),
    )


@dataclass(frozen=True)
class OfflinePlan:
    """A records bundle's dry-run report and the digest of its manifest."""

    report: ImportReport
    manifest_sha256: str


def read_records_plan(source: Path, *, trusted_keys: Path | None) -> OfflinePlan:
    """What a records bundle would insert and grant, read without a database.

    The grants of a records bundle depend only on the bundle, because it goes
    into an empty database. The report is a dry run's: ``conflicts`` is empty
    and ``applied`` is false, so its ``role_grants_sha256`` is the hash an apply
    must be given, and ``manifest_sha256`` is the digest that pins the bundle.
    Anything but a records bundle is refused.
    """
    bundle = _read_bundle(
        source, _Options(False, False, False, None, "offline", trusted_keys)
    )
    if bundle.records is None:
        raise ImportRejected("offline planning needs a records bundle")
    _plan, grants, counts = _records_plan(bundle)
    report = ImportReport(
        counts, [], grants, role_grants_sha256(grants), bundle.signature, False
    )
    return OfflinePlan(report, bundle.manifest_sha256)


def plan_records_offline(source: Path, *, trusted_keys: Path | None) -> ImportReport:
    """The report of ``read_records_plan``."""
    return read_records_plan(source, trusted_keys=trusted_keys).report


def _require_first_run_bundle(bundle: _Bundle) -> None:
    if bundle.records is None or not bundle.models.get("users"):
        raise ImportRejected("a first-run restore needs a records bundle with users")


def _require_pinned_manifest(bundle: _Bundle, options: _Options) -> None:
    expected = options.expected_manifest_sha256
    if expected is not None and expected != bundle.manifest_sha256:
        raise ImportRejected(
            "bundle: the manifest is not the one the operator pinned",
            ImportRejectCode.HASH_MISMATCH,
        )


def _import(engine: Engine, source: Path, options: _Options) -> ImportReport:
    bundle = _read_bundle(source, options)
    _require_pinned_manifest(bundle, options)
    if options.first_run:
        _require_first_run_bundle(bundle)
    if options.on_verified is not None:
        options.on_verified(
            bundle.manifest_sha256,
            bundle.signer.fingerprint if bundle.signer else None,
        )
    try:
        if options.apply:
            return _apply(engine, bundle, options)
        return _dry_run(engine, bundle, options)
    except _HookFailure as failure:
        # The caller's own failure is re-raised unchanged, a database error included.
        raise failure.original from None
    except DBAPIError as error:
        # A database error outside the apply transaction (the principal check,
        # the dry run, the lock wait, a failed rollback) is translated only when
        # it is transient; any other reaches the caller unchanged.
        translated = translate_database_error(error)
        if isinstance(translated, (LockConflict, DatabaseUnavailable)):
            raise translated from None
        raise


# --- Reading and checking the bundle (no database) -----------------------------------


def _check_signature(
    manifest: bytes, signature: bytes | None, options: _Options
) -> tuple[SignatureState, SignerInfo | None]:
    if signature is None:
        if options.apply:
            raise SignatureRejected(
                "signature: manifest.yaml.sig is absent",
                ImportRejectCode.SIGNATURE_ABSENT,
            )
        return "absent", None
    if options.trusted_keys is None:
        if options.apply:
            raise SignatureRejected("signature: no trusted keys were given")
        return "invalid", None
    try:
        trusted = load_trusted_keys(options.trusted_keys)
        signer = verify_manifest_signature(manifest, signature, trusted)
    except SignatureRejected:
        if options.apply:
            raise
        return "invalid", None
    return "valid", signer


def _rows_of(document: Any, name: str) -> list[Any]:
    if not isinstance(document, list):
        raise ImportRejected(f"{name}: a file must be a list of rows")
    return document


def _read_records_bundle(
    source: Path,
    options: _Options,
    manifest: Manifest,
    manifest_bytes: bytes,
    state: SignatureState,
    signer: SignerInfo | None,
) -> _Bundle:
    """Pass one over a records bundle: the definitions, then every record file.

    The manifest alone is checked first: a merge, a file set with a gap and a
    narrowed records bundle are refused before a member is read. The records
    limits (2,000 members, 20 GiB) apply only when the signature verified against
    a trusted key; an unverified bundle is held to the definitions limits, a dry
    run included.
    """
    if options.merge:
        raise ImportRejected(
            "a records bundle imports only into an empty database; --merge is not "
            "allowed with it"
        )
    check_manifest(manifest)
    files = record_files(manifest)
    caps: Caps = RECORDS_CAPS if state == "valid" else DEFINITIONS_CAPS
    digest = sha256_hex(manifest_bytes)
    # One budget for every read of this pass, rescans included, and one required
    # archive order, so the whole of pass one decompresses an archive a bounded
    # number of times and never more than the caps allow in total.
    budget = Budget(caps)
    order = member_order(manifest)
    documents: dict[str, list[Any]] = {}
    for name, data in read_members(
        source,
        caps,
        sorted(definition_files()),
        manifest_sha256=digest,
        budget=budget,
        order=order,
    ):
        if sha256_hex(data) != manifest.files[name]:
            raise ImportRejected(
                f"sha256 mismatch: {name}", ImportRejectCode.HASH_MISMATCH
            )
        documents[name] = _rows_of(load_document(data, caps), name)
    check_claims(manifest, documents)
    models: dict[str, list[BaseModel]] = {}
    for kind in DEFINITION_KINDS:
        models[kind.name] = list(
            validate_rows(kind.name, kind.schema, documents[kind.file])
        )
    check_project_claim(manifest, models)
    plan = build_plan(models, None, RECORDS_SCOPE)
    records = RecordImport(source, caps, manifest, digest, files, plan)
    records.scan(budget, order)
    return _Bundle(manifest, digest, state, signer, models, plan, records)


def _read_bundle(source: Path, options: _Options) -> _Bundle:
    reader = open_bundle(source, DEFINITIONS_CAPS)
    try:
        manifest_bytes, signature_bytes = reader.head()
        state, signer = _check_signature(manifest_bytes, signature_bytes, options)
        manifest = parse_manifest(manifest_bytes)
        if manifest.scope == RECORDS_SCOPE:
            return _read_records_bundle(
                source, options, manifest, manifest_bytes, state, signer
            )
        documents: dict[str, list[Any]] = {}
        for name, data in reader.members():
            expected = manifest.files.get(name)
            if expected is None:
                raise ImportRejected("bundle: a file is not listed in the manifest")
            if sha256_hex(data) != expected:
                raise ImportRejected(
                    f"sha256 mismatch: {name}", ImportRejectCode.HASH_MISMATCH
                )
            documents[name] = _rows_of(load_document(data, DEFINITIONS_CAPS), name)
    finally:
        reader.close()
    absent = sorted(set(manifest.files) - set(documents))
    if absent:
        raise ImportRejected(f"bundle: {absent[0]} is listed but absent")
    check_claims(manifest, documents)
    models: dict[str, list[BaseModel]] = {}
    for kind in DEFINITION_KINDS:
        models[kind.name] = list(
            validate_rows(kind.name, kind.schema, documents[kind.file])
        )
    check_project_claim(manifest, models)
    return _Bundle(manifest, sha256_hex(manifest_bytes), state, signer, models)


# --- Database checks shared by both modes ---------------------------------------------


def _require_principal(connection: Connection) -> None:
    problem = principal_problem(connection)
    if problem is not None:
        raise ImportRejected(f"principal: {problem}")


def _require_head(connection: Connection, manifest: Manifest) -> None:
    stored = read_revision(connection)
    if stored != manifest.alembic_revision:
        advice = (
            "migrate the source or the target first"
            if manifest.scope != RECORDS_SCOPE
            else RECORDS_REVISION_ADVICE.format(revision=manifest.alembic_revision)
        )
        raise ImportRejected(
            f"revision mismatch: the bundle is at {manifest.alembic_revision}, "
            f"the database at {stored or 'none'}; {advice}",
            ImportRejectCode.REVISION_MISMATCH,
        )
    if stored != migrate.schema_head():
        raise ImportRejected(
            "revision mismatch: the database is not at the schema head",
            ImportRejectCode.REVISION_MISMATCH,
        )


def _plan_and_grants(
    bundle: _Bundle, options: _Options, snapshot: Snapshot
) -> tuple[Plan, list[str], list[RoleGrantEntry], frozenset[Any]]:
    index = target_index(snapshot)
    resolvable: dict[Any, str] | None = None
    if options.merge:
        resolvable = dict(index)
    elif bundle.manifest.references_only_users:
        # Only the users the bundle leaves out may come from the target.
        resolvable = {key: value for key, value in index.items() if key[0] == "users"}
    plan = build_plan(bundle.models, resolvable)
    conflicts = find_conflicts(plan, snapshot, options.merge)
    existing = frozenset(index)
    grants = compute_role_grants(plan, snapshot, existing)
    return plan, conflicts, grants, existing


def _empty_target_conflicts(connection: Connection) -> list[str]:
    return [f"{name}: target not empty" for name in non_empty_tables(connection)]


def _future_time_conflicts(connection: Connection, bundle: _Bundle) -> list[str]:
    """The tables whose latest recorded time is later than this database's clock.

    The write path refuses such a time (a trigger on each of these columns), so a
    dry run says so too. It compares the latest time of each of those columns in
    the bundle with the target's ``now()`` and names only the table.
    """
    latest: dict[str, datetime] = (
        {} if bundle.records is None else dict(bundle.records.latest)
    )
    attested = [
        row.override_attested_at
        for row in bundle.models.get("project_risk_profiles", [])
        if getattr(row, "override_attested_at", None) is not None
    ]
    if attested:
        latest["project_risk_profiles"] = max(attested)
    zones = [
        zone.attested_at
        for row in bundle.models.get("project_risk_profiles", [])
        for zone in getattr(row, "path_zone_overrides", [])
        if zone.attested_at is not None
    ]
    if zones:
        latest["path_zone_overrides"] = max(zones)
    if not latest:
        return []
    now = connection.execute(text("SELECT now()")).scalar_one()
    return [
        f"{table}: {FUTURE_TIME_MESSAGE}"
        for table, newest in sorted(latest.items())
        if newest > now
    ]


def _records_plan(
    bundle: _Bundle,
) -> tuple[Plan, list[RoleGrantEntry], dict[str, int]]:
    """The plan, the role grants and the row counts of a records bundle.

    A records bundle goes only into an empty database, so its grants are those of
    the whole bundle: nothing in the target changes what a row confers.
    """
    assert bundle.plan is not None and bundle.records is not None
    grants = compute_role_grants(bundle.plan, Snapshot(), frozenset())
    return bundle.plan, grants, {**bundle.plan.counts(), **bundle.records.counts}


def _dry_run(engine: Engine, bundle: _Bundle, options: _Options) -> ImportReport:
    with engine.connect() as raw:
        connection = raw.execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        _require_principal(connection)
        _require_head(connection, bundle.manifest)
        if bundle.records is not None:
            conflicts = _empty_target_conflicts(connection)
            conflicts += _future_time_conflicts(connection, bundle)
            connection.rollback()
            _plan, grants, counts = _records_plan(bundle)
            return ImportReport(
                counts,
                conflicts,
                grants,
                role_grants_sha256(grants),
                bundle.signature,
                False,
            )
        snapshot = read_snapshot(connection)
        future = _future_time_conflicts(connection, bundle)
        connection.rollback()
    plan, conflicts, grants, _ = _plan_and_grants(bundle, options, snapshot)
    conflicts = [*conflicts, *future]
    return ImportReport(
        plan.counts(),
        conflicts,
        grants,
        role_grants_sha256(grants),
        bundle.signature,
        False,
    )


# --- Apply ---------------------------------------------------------------------------


def _apply(engine: Engine, bundle: _Bundle, options: _Options) -> ImportReport:
    connection = engine.connect().execution_options(isolation_level="READ COMMITTED")
    try:
        _require_principal(connection)
        connection.rollback()
        # Held by the apply transaction itself: COMMIT and ROLLBACK release it.
        acquire_migration_xact_lock(connection, timeout_s=LOCK_TIMEOUT_S)
        try:
            report = _apply_locked(connection, bundle, options)
            connection.commit()
        except _HookFailure:
            connection.rollback()
            raise
        except DBAPIError as error:
            connection.rollback()
            raise translate_database_error(error) from None
        except BaseException:
            connection.rollback()
            raise
        return report
    finally:
        connection.close()


def _lock_rows(connection: Connection, targets: LockTargets, held: set[str]) -> bool:
    """Lock what ``targets`` names and has not been locked yet; report whether anything was."""
    users = [item for item in targets.users if item not in held]
    # A user can need both locks, so a shared one is remembered under a name of its own.
    represented = [
        item
        for item in targets.represented_users
        if item not in held and item not in users and f"share:{item}" not in held
    ]
    shared = {
        table: [item for item in wanted if item not in held]
        for table, wanted in (
            ("credentials", targets.credentials),
            ("outside_accounts", targets.accounts),
            ("data_areas", targets.areas),
            ("integrations", targets.integrations),
        )
    }
    models = [item for item in targets.models if item not in held]
    # Also remembered under names of their own: a global can be locked ``FOR SHARE``
    # as an integration that a binding uses.
    overridden = [
        (table, [item for item in wanted if f"override:{item}" not in held])
        for table, wanted in targets.overridden
    ]
    projects = [item for item in targets.projects if item not in held]
    if users:
        connection.execute(
            text(
                'SELECT id FROM users WHERE id = ANY(:ids) ORDER BY id COLLATE "C" '
                "FOR UPDATE"
            ),
            {"ids": users},
        )
        connection.execute(
            text(
                "SELECT 1 FROM project_members WHERE user_id = ANY(:ids) "
                'ORDER BY project_id COLLATE "C", user_id COLLATE "C" FOR SHARE'
            ),
            {"ids": users},
        )
    for table, wanted in (("users", represented), *shared.items()):
        if wanted:
            connection.execute(
                text(
                    f"SELECT id FROM {table} WHERE id = ANY(:ids) "
                    'ORDER BY id COLLATE "C" FOR SHARE'
                ),
                {"ids": wanted},
            )
    if models:
        connection.execute(
            text(
                "SELECT id FROM logical_models WHERE id = ANY(:ids) "
                'ORDER BY id COLLATE "C" FOR UPDATE'
            ),
            {"ids": models},
        )
        connection.execute(
            text(
                "SELECT id FROM model_deployments WHERE logical_model_id = ANY(:ids) "
                'ORDER BY id COLLATE "C" FOR SHARE'
            ),
            {"ids": models},
        )
    for table, wanted in overridden:
        if wanted:
            connection.execute(
                text(
                    f"SELECT id FROM {table} WHERE id = ANY(:ids) "
                    'ORDER BY id COLLATE "C" FOR NO KEY UPDATE'
                ),
                {"ids": wanted},
            )
    if projects:
        connection.execute(
            text(
                'SELECT id FROM projects WHERE id = ANY(:ids) ORDER BY id COLLATE "C" '
                "FOR UPDATE"
            ),
            {"ids": projects},
        )
    held.update(users, *shared.values(), models, projects)
    held.update(f"share:{item}" for item in represented)
    held.update(f"override:{item}" for _table, wanted in overridden for item in wanted)
    return any(
        (
            users,
            represented,
            *shared.values(),
            models,
            *(wanted for _table, wanted in overridden),
            projects,
        )
    )


def _lock_empty_target(connection: Connection) -> list[str]:
    """Hold off every writer, then report the tables that are not empty.

    "The database is empty" is checked, so it must be true until the commit. Every
    table has an ``owner_id`` that references ``users`` (a registry self-test
    asserts it), so a row can reach an empty database only after a user row is
    inserted, and ``SHARE ROW EXCLUSIVE`` on ``users`` makes that insert wait: a
    writer that holds an uncommitted user makes this lock wait for it, and the
    check that follows sees its row. The migration advisory lock is already
    held, so no migration or second import runs.
    """
    connection.execute(text("LOCK TABLE public.users IN SHARE ROW EXCLUSIVE MODE"))
    return _empty_target_conflicts(connection)


def _apply_locked(
    connection: Connection, bundle: _Bundle, options: _Options
) -> ImportReport:
    connection.execute(
        text("SELECT set_config('lock_timeout', :value, true)"),
        {"value": f"{ROW_LOCK_TIMEOUT_MS}ms"},
    )
    _require_head(connection, bundle.manifest)

    if bundle.records is not None:
        plan, grants, _counts = _records_plan(bundle)
        snapshot, existing = Snapshot(), frozenset[Any]()
        conflicts = _lock_empty_target(connection)
    else:
        held: set[str] = set()
        for _ in range(_LOCK_PASSES):
            try:
                snapshot = read_snapshot(connection)
                plan, conflicts, grants, existing = _plan_and_grants(
                    bundle, options, snapshot
                )
                targets = lock_targets(plan, snapshot, existing)
            except IncompleteSnapshot:
                # Another session committed between two of the reads: read again.
                continue
            if not _lock_rows(connection, targets, held):
                break
        else:
            raise LockConflict(
                "the rows to lock kept changing; nothing was written, retry"
            )

    if conflicts:
        raise conflict_error(conflicts)
    digest = role_grants_sha256(grants)
    if grants and not options.allow_role_grants:
        raise ImportRejected(
            f"role grants: the bundle holds {len(grants)} grant(s) and "
            "--allow-role-grants was not given",
            ImportRejectCode.ROLE_GRANTS_REFUSED,
        )
    if (
        options.expected_grants_sha256 is not None
        and options.expected_grants_sha256 != digest
    ):
        raise ImportRejected(
            "role grants: the grant list changed since the hash was taken",
            ImportRejectCode.ROLE_GRANTS_REFUSED,
        )

    batch = make_id("import")
    now = datetime.now(UTC)
    provenance = {"origin": "import", "import_batch_id": batch, "imported_at": now}
    _insert_plan(connection, plan, provenance)
    counts = plan.counts()
    if bundle.records is not None:
        bundle.records.insert(connection, provenance)
        counts = {**counts, **bundle.records.counts}
    _write_audit(
        connection,
        plan,
        bundle,
        options,
        batch,
        role_grants_by_owner(plan, snapshot, existing),
        digest,
    )
    connection.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
    report = ImportReport(counts, [], grants, digest, bundle.signature, True)
    if options.before_commit is not None:
        try:
            options.before_commit(connection, copy.deepcopy(report))
        except BaseException as error:  # noqa: BLE001 - re-raised by the caller
            # The caller's own failure, a database error included, is not a
            # statement about the bundle: it is re-raised unchanged.
            raise _HookFailure(error) from None
    return report


def _insert_plan(
    connection: Connection, plan: Plan, provenance: Mapping[str, Any]
) -> None:
    for kind in DEFINITION_KINDS:
        planned = plan.ordered(kind)
        if not planned:
            continue
        table = cast("Table", kind.model.__table__)
        stamp = provenance if "origin" in table.c else {}
        if kind.override_column is not None:
            first = [row for row in planned if row.values[kind.override_column] is None]
            later = [
                row for row in planned if row.values[kind.override_column] is not None
            ]
            batches = [batch for batch in (first, later) if batch]
        else:
            batches = [planned]
        for batch in batches:
            connection.execute(
                insert(table), [{**row.values, **stamp} for row in batch]
            )
        for child in kind.children:
            rows = [
                {**item, **(provenance if "origin" in child.model.__table__.c else {})}
                for row in planned
                for candidate, items in row.children
                if candidate is child
                for item in items
            ]
            if rows:
                connection.execute(insert(cast("Table", child.model.__table__)), rows)


def _write_audit(
    connection: Connection,
    plan: Plan,
    bundle: _Bundle,
    options: _Options,
    batch: str,
    grants: Mapping[str, Sequence[Mapping[str, Any]]],
    grants_sha256: str,
) -> None:
    """One ``db.import`` row per owner that received definitions, records or a grant.

    ``grants`` holds the batch's grants by owner login, and a row lists only its own
    owner's: the row is permanent and belongs to that tenant. The number and the
    hash of the whole batch's grants are in every row, so a reader sees that there
    are others. A user is no one's row; when only users without a grant were
    inserted, the first of them gets the row.
    """
    users = {
        str(row.key[0]): row.id
        for row in sorted(plan.rows.get("users", []), key=lambda row: str(row.key[0]))
    }
    owners: dict[str, str] = {}
    for kind in DEFINITION_KINDS:
        for row in plan.rows.get(kind.name, []):
            if row.owner is not None and "owner_id" in row.values:
                owners[row.owner] = row.values["owner_id"]
    # Every other grant's owner owns a planned row; a platform role's is its user.
    owners.update({login: users[login] for login in grants if login not in owners})
    if bundle.records is not None:
        owners.update({login: users[login] for login in bundle.records.owners})
    if not owners:
        if not users:
            return
        owners = dict([next(iter(users.items()))])
    session_user = connection.execute(text("SELECT session_user")).scalar_one()
    for login in sorted(owners):
        details: dict[str, Any] = {
            "batch_id": batch,
            "manifest_sha256": bundle.manifest_sha256,
            "scope": bundle.manifest.scope,
            "signer": bundle.signer.fingerprint if bundle.signer else None,
            "role_grants": audit_view(grants.get(login, ())),
            "role_grants_total": sum(len(entries) for entries in grants.values()),
            "role_grants_sha256": grants_sha256,
            "session_user": session_user,
            "actor": options.actor,
        }
        values: dict[str, Any] = {
            "id": make_id("audit"),
            "owner_id": owners[login],
            "event_type": "db.import",
            "actor_kind": "system",
            "surface": "cli",
            "details": details,
        }
        try:
            checked = validate_row(AuditEvent, values)
        except RowValidationError as error:
            failure = f"audit: {error}"
        else:
            connection.execute(insert(cast("Table", AuditEvent.__table__)), [checked])
            continue
        raise ImportRejected(failure)

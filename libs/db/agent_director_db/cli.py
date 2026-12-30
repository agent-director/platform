"""``director-db``: migration, export/import, first-run restore, backup sets.

Exit codes: 0 success, 1 error, 2 invalid arguments, 75 lock, row-lock,
readiness or database availability failure that a retry can clear
(``EX_TEMPFAIL``). When Ctrl-C, ``SIGHUP``, ``SIGQUIT`` or ``SIGTERM`` stops a
``backup`` command, it cleans up and exits 130, 129, 131 or 143.
Optional operational dependencies are imported only by the subcommands that
need them. Logging goes to stderr; neither the connection URL nor the
environment is ever logged.
"""

import argparse
import dataclasses
import getpass
import json
import logging
import math
import os
import re
import socket
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import alembic.command
from sqlalchemy.exc import DBAPIError

from agent_director_db import migrate, vikunja
from agent_director_db.backup_types import (
    DEFAULT_BACKUP_LOCK_TIMEOUT_S,
    DEFAULT_CHECK_MAX_BYTES,
    DEFAULT_CHECK_TIMEOUT_S,
    DEFAULT_DUMP_TIMEOUT_S,
    DEFAULT_UPLOAD_TIMEOUT_S,
    DEFAULT_VIKUNJA_DATABASE,
    BackupConfigError,
    BackupHook,
    BackupNotConfigured,
    LazyBackupHook,
    UploadProof,
)
from agent_director_db.engine import create_sync
from agent_director_db.locks import LockTimeout, transient_error
from agent_director_db.termination import run_until_signal
from agent_director_db.yamlio.errors import OUTPUT_EXISTS_MESSAGE, ImportRejected

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_TEMPFAIL = 75
DEFAULT_LOCK_TIMEOUT_S = 120

_VERSION_COLUMN_LENGTH = 32
_REVISION_NUMBER = re.compile(r"^(\d{4})_")

_logger = logging.getLogger("agent_director_db.cli")


def _configure_logging() -> None:
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="level=%(levelname)s logger=%(name)s msg=%(message)r",
        force=True,
    )


def _write_stderr(text: str) -> None:
    try:
        sys.stderr.write(text)
        sys.stderr.flush()
    except OSError:
        pass


def _settle_stderr() -> None:
    """Keep the exit code when the log cannot be written.

    Python flushes ``stderr`` when it ends, and exits 120 when that fails.
    """
    if sys.stderr is None:
        return
    try:
        sys.stderr.flush()
    except OSError:
        target = sys.stderr.fileno()
        devnull = os.open(os.devnull, os.O_WRONLY)
        if devnull != target:
            try:
                os.dup2(devnull, target)
            finally:
                os.close(devnull)


def _describe(exc: BaseException) -> str:
    if isinstance(exc, DBAPIError):
        first = str(exc.orig).strip().splitlines()
        return f"{type(exc).__name__}: {first[0] if first else 'database error'}"
    if isinstance(exc, ImportRejected):
        return f"{type(exc).__name__}[{exc.code.value}]: {exc}"
    return f"{type(exc).__name__}: {exc}"


def _current_revision(environ: Mapping[str, str]) -> str | None:
    engine = create_sync(environ)
    try:
        with engine.connect() as connection:
            return migrate.current_revision(connection)
    finally:
        engine.dispose()


def _summary(result: migrate.UpgradeResult, bucket: str | None) -> str:
    if result.outcome == migrate.UpgradeOutcome.FRESH_INSTALL:
        return "fresh install; no backup"
    if result.outcome == migrate.UpgradeOutcome.UP_TO_DATE:
        return "up to date"
    receipt = result.backup
    if receipt is None or bucket is None:
        return f"migrated {result.from_rev} -> {result.to_rev}; no backup receipt"
    return (
        f"migrated {result.from_rev} -> {result.to_rev}; "
        f"backup s3://{bucket}/{receipt.key} "
        f"sha256(cipher)={receipt.cipher_sha256} sha256(plain)={receipt.plain_sha256}"
    )


def _cmd_upgrade(args: argparse.Namespace) -> int:
    bucket: list[str] = []

    def build_backup() -> BackupHook:
        # Imported here so runs that need no backup never load the ops extra.
        from agent_director_db import backup

        hook, config = backup.build_hook(os.environ, dump_timeout_s=args.dump_timeout)
        bucket.append(config.bucket)
        return hook

    result = migrate.upgrade(
        os.environ,
        lock_timeout_s=args.lock_timeout,
        backup=LazyBackupHook(build_backup),
    )
    sys.stdout.write(
        f"outcome={result.outcome} from={result.from_rev or 'none'} to={result.to_rev}\n"
    )
    sys.stdout.write(f"{_summary(result, bucket[0] if bucket else None)}\n")
    return EXIT_OK


def _cmd_current(_: argparse.Namespace) -> int:
    revision = _current_revision(os.environ)
    sys.stdout.write(f"{revision or 'none'}\n")
    return EXIT_OK


def _cmd_check(_: argparse.Namespace) -> int:
    revision = _current_revision(os.environ)
    head = migrate.schema_head()
    if revision != head:
        if revision is not None:
            try:
                migrate.require_known_revision(revision)
            except migrate.SchemaAheadError as ahead:
                sys.stderr.write(f"{_describe(ahead)}\n")
                return EXIT_ERROR
        sys.stderr.write(f"schema is at {revision or 'none'}, expected {head}\n")
        return EXIT_ERROR
    return EXIT_OK


def _cmd_heads(_: argparse.Namespace) -> int:
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(migrate.alembic_config())
    for head in script.get_heads():
        sys.stdout.write(f"{head}\n")
    return EXIT_OK


def _slug(message: str, limit: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", message.lower()).strip("_")[:limit].strip("_")
    return slug or "revision"


def next_revision_id(message: str, existing: Sequence[str]) -> str:
    """``NNNN_<slug>`` after the highest numbered id in ``existing``."""
    numbers = [
        int(m.group(1)) for rev in existing if (m := _REVISION_NUMBER.match(rev))
    ]
    prefix = f"{max(numbers, default=0) + 1:04d}_"
    return prefix + _slug(message, _VERSION_COLUMN_LENGTH - len(prefix))


def create_revision(
    message: str,
    *,
    autogenerate: bool,
    environ: Mapping[str, str],
    version_path: Path = migrate.VERSIONS_DIR,
    schema_head_file: Path = migrate.SCHEMA_HEAD_FILE,
) -> str:
    """Generate a revision on a database that is at head and record it in SCHEMA_HEAD."""
    from alembic.script import ScriptDirectory

    extra = [] if version_path == migrate.VERSIONS_DIR else [str(version_path)]
    config = migrate.alembic_config(extra)
    config.attributes["environ"] = environ
    script = ScriptDirectory.from_config(config)
    head = migrate.schema_head(config)
    revision = _current_revision(environ)
    if revision != head:
        raise RuntimeError(
            f"refusing to create a revision: the database is at {revision or 'none'}, "
            f"head is {head}; run `director-db upgrade` first"
        )
    existing = [rev.revision for rev in script.walk_revisions()]
    rev_id = next_revision_id(message, existing)
    alembic.command.revision(
        config,
        message=message,
        autogenerate=autogenerate,
        rev_id=rev_id,
        version_path=str(version_path),
    )
    schema_head_file.write_text(f"{rev_id}\n", encoding="utf-8")
    return rev_id


def _cmd_revision(args: argparse.Namespace) -> int:
    rev_id = create_revision(
        args.message, autogenerate=args.autogenerate, environ=os.environ
    )
    sys.stdout.write(f"{rev_id}\n")
    return EXIT_OK


TRUSTED_KEYS_ENV = "DB_IMPORT_TRUSTED_KEYS_FILE"
_HEX_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
RECORDS_WARNING = (
    "warning: a records bundle holds personal data, the audit trail and whatever a "
    "run event's payload leaked; keep it private, sign it and delete it when done\n"
)


def _actor() -> str:
    """``<OS user>@<host>``: who ran the command, recorded in the import's audit row."""
    try:
        user = getpass.getuser()
    except (KeyError, OSError):
        user = "unknown"
    return f"{user}@{os.environ.get('HOSTNAME') or socket.gethostname()}"


def _cmd_export(args: argparse.Namespace) -> int:
    # Imported here so the other commands never load the ops extra.
    from agent_director_db.yamlio.errors import ExportRefused
    from agent_director_db.yamlio.export import export_definitions, pack_bundle

    kinds = (
        None if args.kinds is None else [name for name in args.kinds.split(",") if name]
    )
    if args.tar is not None and os.path.lexists(args.tar):
        raise ExportRefused(OUTPUT_EXISTS_MESSAGE)
    if args.include_records:
        if not args.i_understand_records_contain_sensitive_data:
            raise ExportRefused(
                "--include-records needs --i-understand-records-contain-sensitive-data"
            )
        _write_stderr(RECORDS_WARNING)
    engine = create_sync(os.environ)
    try:
        digest = export_definitions(
            engine,
            Path(args.out),
            project=args.project,
            references_only_users=args.references_only_users,
            kinds=kinds,
            include_records=args.include_records,
            lock_timeout_s=args.lock_timeout,
        )
    finally:
        engine.dispose()
    if args.tar is not None:
        pack_bundle(Path(args.out), Path(args.tar))
    sys.stdout.write(f"manifest sha256 {digest}\n")
    return EXIT_OK


def _cmd_pack(args: argparse.Namespace) -> int:
    from agent_director_db.yamlio.export import pack_bundle

    sys.stdout.write(f"manifest sha256 {pack_bundle(Path(args.dir), Path(args.tar))}\n")
    return EXIT_OK


def _cmd_import(args: argparse.Namespace) -> int:
    if args.allow_role_grants and args.role_grants_sha256 is None:
        _logger.error(
            "--allow-role-grants needs --role-grants-sha256, the hash a dry run printed"
        )
        return EXIT_ERROR
    if args.role_grants_sha256 is not None and not _HEX_SHA256.match(
        args.role_grants_sha256
    ):
        _logger.error("--role-grants-sha256 must be 64 hexadecimal characters")
        return EXIT_ERROR
    keys_file = args.trusted_keys or os.environ.get(TRUSTED_KEYS_ENV)
    if args.apply and not keys_file:
        _logger.error(
            "--apply needs trusted keys: pass --trusted-keys or set %s",
            TRUSTED_KEYS_ENV,
        )
        return EXIT_ERROR
    if not keys_file:
        _write_stderr(
            "note: no trusted keys were given; the signature was not checked\n"
        )
    if args.offline:
        from agent_director_db.yamlio.import_ import read_records_plan

        plan = read_records_plan(
            Path(args.dir or args.tar),
            trusted_keys=Path(keys_file) if keys_file else None,
        )
        # The report is a dry run's; the manifest digest is what pins the bundle.
        sys.stdout.write(
            json.dumps(
                {
                    **dataclasses.asdict(plan.report),
                    "manifest_sha256": plan.manifest_sha256,
                },
                indent=2,
                sort_keys=True,
            )
        )
        sys.stdout.write("\n")
        return EXIT_OK
    from agent_director_db.yamlio.import_ import run_import

    engine = create_sync(os.environ)
    try:
        report = run_import(
            engine,
            Path(args.dir or args.tar),
            apply=args.apply,
            merge=args.merge,
            allow_role_grants=args.allow_role_grants,
            role_grants_sha256=args.role_grants_sha256,
            actor=_actor(),
            trusted_keys=Path(keys_file) if keys_file else None,
        )
    finally:
        engine.dispose()
    sys.stdout.write(json.dumps(dataclasses.asdict(report), indent=2, sort_keys=True))
    sys.stdout.write("\n")
    return EXIT_OK


def _cmd_first_run_restore(args: argparse.Namespace) -> int:
    # Imported here so the other commands never load the import machinery.
    from agent_director_db import first_run
    from agent_director_db.termination import write_termination_message

    digest = args.role_grants_sha256
    for name, value in (
        ("--role-grants-sha256", digest),
        ("--bundle-manifest-sha256", args.bundle_manifest_sha256),
    ):
        if value is not None and not _HEX_SHA256.match(value):
            _logger.error("%s must be 64 hexadecimal characters", name)
            return EXIT_ERROR
    result = first_run.restore_if_empty(
        os.environ,
        Path(args.source),
        Path(args.trusted_keys),
        args.bundle_manifest_sha256,
        digest,
        Path(args.source_root) if args.source_root else None,
    )
    sys.stdout.write(f"{result.message}\n")
    write_termination_message(result.message)
    return EXIT_OK


def _parse_expected_head(value: str) -> str:
    if vikunja.MIGRATION_ID_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("expected exactly 14 digits")
    return value


def _parse_expected_count(value: str) -> int:
    if re.fullmatch(r"[0-9]+", value) is None:
        raise argparse.ArgumentTypeError("expected a positive integer")
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return parsed


def _parse_positive_seconds(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "expected a positive number of seconds"
        ) from None
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("expected a positive number of seconds")
    return parsed


def _parse_folder(value: str) -> Path:
    if not value:
        # An unset shell variable. As a path it would mean the current folder.
        raise argparse.ArgumentTypeError("expected the path of a folder")
    # A relative path can start with "-", which pg_restore would take for an option.
    return Path(value).absolute()


def _parse_name(value: str) -> str:
    if not value:
        raise argparse.ArgumentTypeError("expected a name")
    return value


def _cmd_vikunja_prepare(args: argparse.Namespace) -> int:
    def build_backup() -> BackupHook:
        # Imported here so runs that need no backup never load the ops extra.
        from agent_director_db import backup

        hook, _ = backup.build_hook(
            os.environ,
            dump_timeout_s=args.dump_timeout,
            version_table="migration",
        )
        return hook

    result = vikunja.prepare(
        os.environ,
        expected_head=args.expected_head,
        expected_count=args.expected_count,
        lock_timeout_s=args.lock_timeout,
        backup=LazyBackupHook(build_backup),
    )
    sys.stdout.write(
        f"status={result.status} db_head={result.db_head or 'none'} "
        f"db_count={result.db_count} expected_head={result.expected_head} "
        f"expected_count={result.expected_count}\n"
    )
    return EXIT_OK


def _cmd_vikunja_provision(args: argparse.Namespace) -> int:
    result = vikunja.provision(
        os.environ,
        token_dir=Path(args.token_dir),
        lock_timeout_s=args.lock_timeout,
    )
    sys.stdout.write(
        f"users_created={result.users_created} users_updated={result.users_updated} "
        f"tokens_created={result.tokens_created} tokens_updated={result.tokens_updated} "
        f"tokens_deleted={result.tokens_deleted}\n"
    )
    return EXIT_OK


def _cmd_backup_dump(args: argparse.Namespace) -> int:
    # Imported here so the other commands never load the ops extra.
    from agent_director_db import backup_set

    with backup_set.Folder(args.work) as work:
        facts = run_until_signal(
            lambda: backup_set.dump_set(
                os.environ,
                work,
                installation=args.installation,
                vikunja_credentials=args.vikunja_credentials,
                vikunja_database=args.vikunja_database,
                lock_timeout_s=args.lock_timeout,
                dump_timeout_s=args.dump_timeout,
            ),
            cleanup=work.discard,
        )
    # Logged, not printed: a line that cannot be written must not fail a finished run.
    for name, database in facts.databases.items():
        _logger.info(
            "dumped %s at %s: %d tables", name, database.revision, len(database.tables)
        )
    return EXIT_OK


def _cmd_backup_seal(args: argparse.Namespace) -> int:
    from agent_director_db import backup_set

    with backup_set.Folder(args.work) as work, backup_set.Folder(args.out) as out:

        def discard() -> None:
            out.discard()
            work.discard()

        manifest = run_until_signal(
            lambda: backup_set.seal_set(
                os.environ, work, out, keep_plain=args.keep_plain
            ),
            cleanup=discard,
        )
    _logger.info("sealed %d files for %s", len(manifest.files), manifest.prefix)
    return EXIT_OK


def _cmd_backup_check(args: argparse.Namespace) -> int:
    from agent_director_db import backup_set, restore_load

    scratch_needs_cleanup = False

    def mark_locked() -> None:
        nonlocal scratch_needs_cleanup
        scratch_needs_cleanup = True

    def mark_cleaned() -> None:
        nonlocal scratch_needs_cleanup
        scratch_needs_cleanup = False

    with backup_set.Folder(args.work) as work:

        def cleanup() -> None:
            if scratch_needs_cleanup:
                restore_load.cleanup_scratch(os.environ)
            work.discard()

        checked = run_until_signal(
            lambda: restore_load.check_set(
                os.environ,
                work,
                max_bytes=args.max_bytes,
                lock_timeout_s=args.lock_timeout,
                timeout_s=args.timeout,
                on_scratch_locked=mark_locked,
                on_scratch_cleaned=mark_cleaned,
            ),
            cleanup=cleanup,
        )
    for name, db_digests in checked.items():
        _logger.info("checked %s: %d tables", name, len(db_digests.tables))
    return EXIT_OK


def _cmd_backup_upload(args: argparse.Namespace) -> int:
    # Imported here so the other commands never load the ops extra.
    from agent_director_db import backup_set, offsite

    endpoint = args.endpoint or os.environ.get("DB_BACKUP_S3_ENDPOINT", "")
    if not endpoint:
        raise BackupNotConfigured("DB_BACKUP_S3_ENDPOINT")
    region = args.region or os.environ.get("AWS_REGION") or "us-east-1"
    bucket = args.bucket or os.environ.get("DB_BACKUP_BUCKET", "")
    if not bucket:
        raise BackupNotConfigured("DB_BACKUP_BUCKET")
    tier = offsite.Tier(args.tier)
    monthly_bucket: str | None
    if args.monthly_bucket is not None:
        monthly_bucket = args.monthly_bucket
    elif tier is offsite.Tier.DAILY:
        monthly_bucket = os.environ.get("DB_BACKUP_MONTHLY_BUCKET") or None
    else:
        monthly_bucket = None
    ca_bundle_raw = args.ca_bundle or os.environ.get("AWS_CA_BUNDLE") or None
    ca_bundle = Path(ca_bundle_raw) if ca_bundle_raw else None

    env_proof = os.environ.get("DB_BACKUP_OFFSITE_PROOF")
    if args.proof is not None:
        proof = UploadProof(args.proof)
    elif env_proof:
        try:
            proof = UploadProof(env_proof)
        except ValueError:
            raise BackupConfigError(
                "DB_BACKUP_OFFSITE_PROOF must be one of "
                + ", ".join(mode.value for mode in UploadProof)
            ) from None
    else:
        proof = offsite.B2_DEFAULT_PROFILE.proof

    env_inm = os.environ.get("DB_BACKUP_OFFSITE_IF_NONE_MATCH")
    if args.if_none_match is not None:
        if_none_match = bool(args.if_none_match)
    elif env_inm:
        if_none_match = offsite.parse_bool(
            env_inm, label="DB_BACKUP_OFFSITE_IF_NONE_MATCH"
        )
    else:
        if_none_match = offsite.B2_DEFAULT_PROFILE.if_none_match

    storage_class = (
        args.storage_class
        if args.storage_class is not None
        else (os.environ.get("DB_BACKUP_OFFSITE_STORAGE_CLASS") or None)
    )
    profile = dataclasses.replace(
        offsite.B2_DEFAULT_PROFILE,
        proof=proof,
        if_none_match=if_none_match,
        storage_class=storage_class,
        timeout_s=args.timeout,
    )
    credentials = offsite.load_credentials(args.credentials)
    monthly_credentials = (
        offsite.load_credentials(args.monthly_credentials)
        if args.monthly_credentials is not None
        else None
    )
    config = offsite.OffsiteConfig(
        endpoint=endpoint,
        bucket=bucket,
        credentials=credentials,
        tier=tier,
        region=region,
        ca_bundle=ca_bundle,
        monthly_bucket=monthly_bucket,
        monthly_credentials=monthly_credentials,
        profile=profile,
    )
    with backup_set.Folder(args.source) as source:
        report = run_until_signal(
            lambda: offsite.upload_set(source, config),
            cleanup=lambda: None,
        )
    for item in report.uploads:
        _logger.info(
            "uploaded role=%s bucket=%s prefix=%s files=%d skipped_existing=%s",
            item.role,
            item.bucket,
            item.prefix,
            len(item.keys),
            item.skipped_existing,
        )
    return EXIT_OK


def _cmd_backup_probe_target(args: argparse.Namespace) -> int:
    # Imported here so the other commands never load the ops extra.
    from agent_director_db import offsite

    endpoint = args.endpoint or os.environ.get("DB_BACKUP_S3_ENDPOINT", "")
    if not endpoint:
        raise BackupNotConfigured("DB_BACKUP_S3_ENDPOINT")
    region = args.region or os.environ.get("AWS_REGION") or "us-east-1"
    ca_bundle_raw = args.ca_bundle or os.environ.get("AWS_CA_BUNDLE") or None
    ca_bundle = Path(ca_bundle_raw) if ca_bundle_raw else None
    credentials = offsite.load_credentials(args.credentials)
    read_credentials = (
        offsite.load_credentials(args.read_credentials)
        if args.read_credentials is not None
        else None
    )
    report = run_until_signal(
        lambda: offsite.probe_target(
            endpoint=endpoint,
            bucket=args.bucket,
            credentials=credentials,
            read_credentials=read_credentials,
            region=region,
            ca_bundle=ca_bundle,
            timeout_s=args.timeout,
        ),
        cleanup=lambda: None,
    )
    sys.stdout.write(json.dumps(dataclasses.asdict(report), indent=2, sort_keys=True))
    sys.stdout.write("\n")
    return EXIT_OK if report.passed else EXIT_ERROR


def _add_backup_parser(
    commands: "argparse._SubParsersAction[argparse.ArgumentParser]",
) -> None:
    backup_parser = commands.add_parser(
        "backup", help="back up the platform and Vikunja databases as one set"
    )
    backup_commands = backup_parser.add_subparsers(dest="backup_command", required=True)

    dump = backup_commands.add_parser(
        "dump",
        help="dump both databases and count and hash every table; writes plain files",
    )
    dump.add_argument(
        "--work",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="private folder for the plain dumps; created with, or set to, mode 0700",
    )
    dump.add_argument(
        "--installation",
        required=True,
        metavar="NAME",
        help="name of this installation: 1 to 40 lowercase letters, digits or '-'",
    )
    vikunja_source = dump.add_mutually_exclusive_group(required=True)
    vikunja_source.add_argument(
        "--vikunja-credentials",
        type=_parse_folder,
        metavar="DIR",
        help="folder with the files 'username' and 'password' of Vikunja's owner",
    )
    vikunja_source.add_argument(
        "--no-vikunja", action="store_true", help="back up the platform database only"
    )
    dump.add_argument(
        "--vikunja-database",
        type=_parse_name,
        default=DEFAULT_VIKUNJA_DATABASE,
        metavar="NAME",
        help="name of Vikunja's database, on the platform's server "
        f"(default {DEFAULT_VIKUNJA_DATABASE}); without effect with --no-vikunja",
    )
    dump.add_argument(
        "--lock-timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_BACKUP_LOCK_TIMEOUT_S,
        metavar="SECONDS",
        help="how long to wait for a running migration, and for a table lock "
        f"(default {DEFAULT_BACKUP_LOCK_TIMEOUT_S}); exits 75 on expiry",
    )
    dump.add_argument(
        "--dump-timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_DUMP_TIMEOUT_S,
        metavar="SECONDS",
        help="one time budget for both databases: pg_dump, the digests and "
        f"pg_restore --list (default {DEFAULT_DUMP_TIMEOUT_S:g}); exits 1 on expiry",
    )
    dump.set_defaults(handler=_cmd_backup_dump, action="backup dump")

    seal = backup_commands.add_parser(
        "seal",
        help="encrypt the dumped files and, without --keep-plain, delete them; "
        "needs no database",
    )
    seal.add_argument(
        "--work",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="the folder 'backup dump' wrote",
    )
    seal.add_argument(
        "--out",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="private folder for the encrypted files and upload.json; created "
        "with, or set to, mode 0700 where the file system allows that",
    )
    seal.add_argument(
        "--keep-plain",
        action="store_true",
        help="leave the plain dumps and facts.json in the work folder on success",
    )
    seal.set_defaults(handler=_cmd_backup_seal, action="backup seal")

    check = backup_commands.add_parser(
        "check",
        help="restore the plain dumps into the scratch database, compare every "
        "table and sequence with facts.json, empty it and delete the plain files",
    )
    check.add_argument(
        "--work",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="the folder 'backup dump' wrote and 'backup seal --keep-plain' left",
    )
    check.add_argument(
        "--max-bytes",
        type=_parse_expected_count,
        default=DEFAULT_CHECK_MAX_BYTES,
        metavar="BYTES",
        help="maximum size of a database or dump that the check will load into "
        f"the scratch database (default {DEFAULT_CHECK_MAX_BYTES}); exits 1 above it",
    )
    check.add_argument(
        "--lock-timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_BACKUP_LOCK_TIMEOUT_S,
        metavar="SECONDS",
        help="how long to wait for another restore check on the scratch database "
        f"(default {DEFAULT_BACKUP_LOCK_TIMEOUT_S}); exits 75 on expiry",
    )
    check.add_argument(
        "--timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_CHECK_TIMEOUT_S,
        metavar="SECONDS",
        help="one time budget for restoring and hashing all databases "
        f"(default {DEFAULT_CHECK_TIMEOUT_S:g}); exits 1 on expiry",
    )
    check.set_defaults(handler=_cmd_backup_check, action="backup check")

    upload = backup_commands.add_parser(
        "upload",
        help="verify a sealed backup folder and upload it to object storage; "
        "needs no database",
    )
    upload.add_argument(
        "--from",
        dest="source",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="the sealed folder 'backup seal' wrote (may be mounted read-only)",
    )
    upload.add_argument(
        "--tier",
        choices=("recent", "daily"),
        required=True,
        help="retention tier; 'daily' also copies UTC days 1-3 to --monthly-bucket",
    )
    upload.add_argument(
        "--credentials",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="folder holding 'accessKey' and 'secretKey' for the primary bucket",
    )
    upload.add_argument(
        "--monthly-credentials",
        type=_parse_folder,
        metavar="DIR",
        help="folder holding 'accessKey' and 'secretKey' for the monthly bucket "
        "(required on every 'daily' run)",
    )
    upload.add_argument(
        "--endpoint",
        metavar="URL",
        help="S3 https:// endpoint URL (default: $DB_BACKUP_S3_ENDPOINT)",
    )
    upload.add_argument(
        "--region",
        metavar="REGION",
        help="S3 signing region (default: $AWS_REGION or us-east-1)",
    )
    upload.add_argument(
        "--bucket",
        metavar="NAME",
        help="destination bucket name (default: $DB_BACKUP_BUCKET)",
    )
    upload.add_argument(
        "--monthly-bucket",
        metavar="NAME",
        help="monthly destination bucket name (default: $DB_BACKUP_MONTHLY_BUCKET; "
        "required on every 'daily' run)",
    )
    upload.add_argument(
        "--ca-bundle",
        metavar="PATH",
        help="absolute path to a custom CA bundle (default: $AWS_CA_BUNDLE, "
        "or system trust store when unset)",
    )
    upload.add_argument(
        "--proof",
        choices=tuple(mode.value for mode in UploadProof),
        help="upload verification mode (default: $DB_BACKUP_OFFSITE_PROOF or "
        "the B2 profile default)",
    )
    inm_group = upload.add_mutually_exclusive_group()
    inm_group.add_argument(
        "--if-none-match",
        dest="if_none_match",
        action="store_const",
        const=True,
        default=None,
        help="send If-None-Match: * on PutObject (default: "
        "$DB_BACKUP_OFFSITE_IF_NONE_MATCH or profile default)",
    )
    inm_group.add_argument(
        "--no-if-none-match",
        dest="if_none_match",
        action="store_const",
        const=False,
        default=None,
        help="do not send If-None-Match: * on PutObject",
    )
    upload.add_argument(
        "--storage-class",
        metavar="CLASS",
        help="optional S3 StorageClass (default: $DB_BACKUP_OFFSITE_STORAGE_CLASS)",
    )
    upload.add_argument(
        "--timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_UPLOAD_TIMEOUT_S,
        metavar="SECONDS",
        help="one time budget shared by all files and targets "
        f"(default {DEFAULT_UPLOAD_TIMEOUT_S:g}); exits 1 on expiry",
    )
    upload.set_defaults(handler=_cmd_backup_upload, action="backup upload")

    probe = backup_commands.add_parser(
        "probe-target",
        help="measure an S3 target's checksum, ETag, If-None-Match, versioning, "
        "and write-key permissions against a throwaway bucket",
    )
    probe.add_argument(
        "--credentials",
        type=_parse_folder,
        required=True,
        metavar="DIR",
        help="folder holding 'accessKey' and 'secretKey' for the write-only key",
    )
    probe.add_argument(
        "--read-credentials",
        type=_parse_folder,
        metavar="DIR",
        help="optional folder holding 'accessKey' and 'secretKey' for a read key "
        "to verify the original object version survived overwrite and delete",
    )
    probe.add_argument(
        "--endpoint",
        metavar="URL",
        help="S3 https:// endpoint URL (default: $DB_BACKUP_S3_ENDPOINT)",
    )
    probe.add_argument(
        "--bucket",
        required=True,
        metavar="NAME",
        help="throwaway bucket name (required explicitly; never falls back to "
        "$DB_BACKUP_BUCKET)",
    )
    probe.add_argument(
        "--region",
        metavar="REGION",
        help="S3 signing region (default: $AWS_REGION or us-east-1)",
    )
    probe.add_argument(
        "--ca-bundle",
        metavar="PATH",
        help="absolute path to a custom CA bundle (default: $AWS_CA_BUNDLE, "
        "or system trust store when unset)",
    )
    probe.add_argument(
        "--timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_UPLOAD_TIMEOUT_S,
        metavar="SECONDS",
        help="one time budget shared by all probe requests "
        f"(default {DEFAULT_UPLOAD_TIMEOUT_S:g}); exits 1 on expiry",
    )
    probe.set_defaults(handler=_cmd_backup_probe_target, action="backup probe-target")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="director-db", description="Agent Director database operations."
    )
    commands = parser.add_subparsers(dest="command", required=True)

    upgrade = commands.add_parser("upgrade", help="apply pending revisions")
    upgrade.add_argument(
        "--lock-timeout",
        type=float,
        default=DEFAULT_LOCK_TIMEOUT_S,
        metavar="SECONDS",
        help="how long to wait for the database and the migration lock "
        f"(default {DEFAULT_LOCK_TIMEOUT_S}); exits 75 on expiry",
    )
    upgrade.add_argument(
        "--dump-timeout",
        type=float,
        default=DEFAULT_DUMP_TIMEOUT_S,
        metavar="SECONDS",
        help="one time budget for the whole backup: the version check, pg_dump, "
        "pg_restore --list, encryption and the upload "
        f"(default {DEFAULT_DUMP_TIMEOUT_S:g}); exits 1 on expiry, before any DDL",
    )
    upgrade.set_defaults(handler=_cmd_upgrade)

    current = commands.add_parser("current", help="print the stored revision or 'none'")
    current.set_defaults(handler=_cmd_current)

    check = commands.add_parser("check", help="exit 0 only when the schema is at head")
    check.set_defaults(handler=_cmd_check)

    heads = commands.add_parser("heads", help="print the revision heads (no database)")
    heads.set_defaults(handler=_cmd_heads)

    revision = commands.add_parser(
        "revision", help="developer only: create a revision on a database at head"
    )
    revision.add_argument("-m", "--message", required=True)
    revision.add_argument("--autogenerate", action="store_true")
    revision.set_defaults(handler=_cmd_revision)

    export = commands.add_parser(
        "export",
        help="write the definitions bundle (and optionally records) to a new directory",
    )
    export.add_argument("--out", required=True, metavar="DIR")
    export.add_argument(
        "--tar",
        metavar="FILE",
        help="also pack the directory as a .tar.gz (unsigned: sign the directory "
        "and use 'pack' for a bundle that can be applied)",
    )
    export.add_argument(
        "--references-only-users",
        action="store_true",
        help="write no users or identities; login references must resolve in the target",
    )
    export.add_argument(
        "--kinds", metavar="A,B", help="export only these kinds; the rest are empty"
    )
    export.add_argument(
        "--project",
        metavar="SLUG",
        help="export one project and what it needs: <slug> or <owner login>/<slug> "
        "(a slug, never an id)",
    )
    export.add_argument(
        "--include-records",
        action="store_true",
        help="also export the records (tasks, runs, decisions, audit rows, ...); "
        "needs --i-understand-records-contain-sensitive-data and cannot be "
        "combined with --references-only-users or --kinds",
    )
    export.add_argument(
        "--i-understand-records-contain-sensitive-data",
        action="store_true",
        help="acknowledge that a records bundle holds personal data and audit rows",
    )
    export.add_argument(
        "--lock-timeout",
        type=float,
        default=DEFAULT_LOCK_TIMEOUT_S,
        metavar="SECONDS",
        help="how long to wait for the migration lock, which an export holds in "
        f"shared mode (default {DEFAULT_LOCK_TIMEOUT_S}); exits 75 on expiry",
    )
    export.set_defaults(handler=_cmd_export)

    pack = commands.add_parser(
        "pack", help="pack a signed bundle directory as a deterministic .tar.gz"
    )
    pack.add_argument("--dir", required=True, metavar="DIR")
    pack.add_argument("--tar", required=True, metavar="FILE")
    pack.set_defaults(handler=_cmd_pack)

    import_ = commands.add_parser(
        "import",
        help="dry-run (default) or apply a definitions or records bundle",
    )
    source = import_.add_mutually_exclusive_group(required=True)
    source.add_argument("--dir", metavar="DIR")
    source.add_argument("--tar", metavar="FILE")
    import_.add_argument(
        "--trusted-keys",
        metavar="FILE",
        help=f"allowed signers file (default: ${TRUSTED_KEYS_ENV}); required to apply",
    )
    import_.add_argument("--apply", action="store_true", help="write the rows")
    import_.add_argument(
        "--merge",
        action="store_true",
        help="add to non-empty tables; keys still unique",
    )
    import_.add_argument(
        "--allow-role-grants",
        action="store_true",
        help="accept the grants a dry run listed; needs --role-grants-sha256",
    )
    import_.add_argument(
        "--role-grants-sha256",
        metavar="HEX",
        help="the grant list hash a dry run printed; the apply refuses a changed list",
    )
    import_.add_argument(
        "--offline",
        action="store_true",
        help="read a records bundle and print the report a dry run would, with "
        "no database; the role_grants_sha256 is the one an apply needs. "
        "Cannot be combined with --apply or --merge",
    )
    import_.set_defaults(handler=_cmd_import)

    restore = commands.add_parser(
        "first-run-restore",
        help="import a signed records bundle only when every table is empty",
    )
    restore.add_argument(
        "--source",
        required=True,
        metavar="PATH",
        help="a packed .tar.gz or a bundle directory; never opened when the "
        "database already holds a row",
    )
    restore.add_argument(
        "--trusted-keys", required=True, metavar="FILE", help="allowed signers file"
    )
    restore.add_argument(
        "--bundle-manifest-sha256",
        required=True,
        metavar="HEX",
        help="the manifest_sha256 `import --offline` printed for the reviewed "
        "bundle; any other bundle is refused",
    )
    restore.add_argument(
        "--source-root",
        metavar="DIR",
        help="the mount that holds the bundle; a source whose real path leaves it "
        "is refused",
    )
    restore.add_argument(
        "--role-grants-sha256",
        metavar="HEX",
        help="the role_grants_sha256 `import --offline` printed; needed when the "
        "bundle holds role grants",
    )
    restore.set_defaults(handler=_cmd_first_run_restore)

    _add_backup_parser(commands)

    vikunja_parser = commands.add_parser(
        "vikunja", help="Vikunja task tracker database operations"
    )
    vikunja_commands = vikunja_parser.add_subparsers(
        dest="vikunja_command", required=True
    )
    vikunja_prepare = vikunja_commands.add_parser(
        "prepare", help="check Vikunja migration state and back up before upgrading"
    )
    vikunja_prepare.add_argument(
        "--expected-head",
        required=True,
        type=_parse_expected_head,
        metavar="ID",
        help="expected newest 14-digit migration ID in the Vikunja image",
    )
    vikunja_prepare.add_argument(
        "--expected-count",
        required=True,
        type=_parse_expected_count,
        metavar="N",
        help="expected number of 14-digit migration IDs in the Vikunja image",
    )
    vikunja_prepare.add_argument(
        "--lock-timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_LOCK_TIMEOUT_S,
        metavar="SECONDS",
        help="how long to wait for the database to become reachable "
        f"(default {DEFAULT_LOCK_TIMEOUT_S}); exits 75 on expiry",
    )
    vikunja_prepare.add_argument(
        "--dump-timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_DUMP_TIMEOUT_S,
        metavar="SECONDS",
        help="one time budget for the whole backup: the version check, pg_dump, "
        "pg_restore --list, encryption and the upload "
        f"(default {DEFAULT_DUMP_TIMEOUT_S:g}); exits 1 on expiry",
    )
    vikunja_prepare.set_defaults(handler=_cmd_vikunja_prepare, action="vikunja prepare")
    vikunja_provision = vikunja_commands.add_parser(
        "provision",
        help="provision Vikunja service accounts and token hashes from token files",
    )
    vikunja_provision.add_argument(
        "--token-dir",
        required=True,
        metavar="DIR",
        help="directory holding the 'orchestrator' and 'dashboard' token files",
    )
    vikunja_provision.add_argument(
        "--lock-timeout",
        type=_parse_positive_seconds,
        default=DEFAULT_LOCK_TIMEOUT_S,
        metavar="SECONDS",
        help="how long to wait for the database and the provision lock "
        f"(default {DEFAULT_LOCK_TIMEOUT_S}); exits 75 on expiry",
    )
    vikunja_provision.set_defaults(
        handler=_cmd_vikunja_provision, action="vikunja provision"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _main(argv)
    finally:
        _settle_stderr()


def _main(argv: Sequence[str] | None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "offline", False) and (args.apply or args.merge):
        parser.error("--offline cannot be combined with --apply or --merge")
    _configure_logging()
    try:
        return int(args.handler(args))
    except LockTimeout as exc:
        _logger.error("%s", exc)
        return EXIT_TEMPFAIL
    except DBAPIError as exc:
        transient = transient_error(exc, getattr(args, "action", args.command))
        _logger.error("%s", _describe(exc) if transient is None else transient)
        return EXIT_ERROR if transient is None else EXIT_TEMPFAIL
    except Exception as exc:  # noqa: BLE001 - every failure maps to exit code 1
        _logger.error("%s", _describe(exc))
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

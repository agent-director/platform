"""``director-db``: migration commands.

Exit codes: 0 success, 1 error, 75 lock or readiness timeout (``EX_TEMPFAIL``).
Optional operational dependencies are imported only by the subcommands that
need them. Logging goes to stderr; neither the connection URL nor the
environment is ever logged.
"""

import argparse
import logging
import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

import alembic.command
from sqlalchemy.exc import DBAPIError

from agent_director_db import migrate
from agent_director_db.backup_types import (
    DEFAULT_DUMP_TIMEOUT_S,
    BackupHook,
    LazyBackupHook,
)
from agent_director_db.engine import create_sync
from agent_director_db.locks import LockTimeout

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


def _describe(exc: BaseException) -> str:
    if isinstance(exc, DBAPIError):
        first = str(exc.orig).strip().splitlines()
        return f"{type(exc).__name__}: {first[0] if first else 'database error'}"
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="director-db", description="Agent Director database migrations."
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
        help="time budget for pg_dump and for pg_restore --list "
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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    _configure_logging()
    try:
        return int(args.handler(args))
    except LockTimeout as exc:
        _logger.error("%s", exc)
        return EXIT_TEMPFAIL
    except Exception as exc:  # noqa: BLE001 - every failure maps to exit code 1
        _logger.error("%s", _describe(exc))
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())

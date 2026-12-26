"""Helpers for the export and import tests: databases, signing, bundle files."""

import contextlib
import dataclasses
import uuid
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import psycopg
import yaml
from _migration_support import DbEnv, PgServer
from psycopg import sql
from sqlalchemy import Engine
from sshsig_signer import authorized_key_line, generate_key, sign

from agent_director_db.engine import create_sync
from agent_director_db.yamlio.export import export_definitions, pack_bundle
from agent_director_db.yamlio.load import sha256_hex
from agent_director_db.yamlio.manifest import emit_manifest, parse_manifest

MANIFEST = "manifest.yaml"
SIGNATURE = "manifest.yaml.sig"


def _admin(server: PgServer) -> "psycopg.Connection[Any]":
    return psycopg.connect(
        host=server.host,
        port=server.port,
        user="postgres",
        dbname="postgres",
        sslmode="disable",
        autocommit=True,
        connect_timeout=10,
    )


def _env(server: PgServer, database: str, user: str) -> dict[str, str]:
    return {
        "PGHOST": server.host,
        "PGPORT": str(server.port),
        "PGDATABASE": database,
        "PGUSER": user,
        "PGSSLMODE": "disable",
    }


def clone_database(server: PgServer, template: str) -> DbEnv:
    """A new head-migrated database cloned from the session template."""
    name = f"clone_{uuid.uuid4().hex[:16]}"
    with _admin(server) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER platform").format(
                sql.Identifier(name), sql.Identifier(template)
            )
        )
    return _Clone(
        name,
        _env(server, name, "platform"),
        _env(server, name, "platform_app"),
        _env(server, name, "platform_worker"),
        _env(server, name, "platform_probe"),
        _env(server, name, "postgres"),
    )


def drop_database(server: PgServer, name: str) -> None:
    with _admin(server) as connection:
        connection.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                sql.Identifier(name)
            )
        )


class _Clone:
    def __init__(
        self,
        database: str,
        owner: Mapping[str, str],
        app: Mapping[str, str],
        worker: Mapping[str, str],
        probe: Mapping[str, str],
        superuser: Mapping[str, str],
    ) -> None:
        self.database = database
        self.owner = owner
        self.app = app
        self.worker = worker
        self.probe = probe
        self.superuser = superuser


def owner_engine(env: Mapping[str, str]) -> Engine:
    return create_sync(env)


def app_engine(db: DbEnv) -> Engine:
    return create_sync(db.app)


class Signer:
    """A key made for one test, its trusted-keys file and a way to sign a bundle."""

    def __init__(self, directory: Path) -> None:
        self.key = generate_key()
        self.trusted = directory / "trusted-keys"
        self.trusted.write_text(authorized_key_line(self.key), encoding="utf-8")
        self.trusted.chmod(0o600)

    def sign_directory(self, bundle: Path) -> None:
        signature = bundle / SIGNATURE
        signature.write_bytes(sign(self.key, (bundle / MANIFEST).read_bytes()))
        signature.chmod(0o600)

    def pack(self, bundle: Path, tar: Path) -> None:
        pack_bundle(bundle, tar)


def export_signed(
    engine: Engine, signer: Signer, directory: Path, **options: Any
) -> Path:
    """Export, sign and return the bundle directory."""
    export_definitions(engine, directory, **options)
    signer.sign_directory(directory)
    return directory


@contextlib.contextmanager
def clones(server: PgServer, template: Any, count: int = 1) -> Iterator[list[DbEnv]]:
    """``count`` extra head-migrated databases, dropped on exit."""
    made = [clone_database(server, template.name) for _ in range(count)]
    try:
        yield list(made)
    finally:
        for env in made:
            drop_database(server, env.database)


def rewrite_bytes(bundle: Path, signer: Signer, name: str, data: bytes) -> None:
    """Replace one bundle file, fix the manifest's hash of it and sign again."""
    manifest = parse_manifest((bundle / MANIFEST).read_bytes())
    files = {**manifest.files, name: sha256_hex(data)}
    (bundle / name).write_bytes(data)
    (bundle / MANIFEST).write_bytes(
        emit_manifest(dataclasses.replace(manifest, files=files))
    )
    signer.sign_directory(bundle)


def rewrite_rows(
    bundle: Path, signer: Signer, name: str, edit: Callable[[list[Any]], None]
) -> None:
    """Load a bundle file's rows, let ``edit`` change them and write them back."""
    rows = yaml.safe_load((bundle / name).read_bytes())
    edit(rows)
    rewrite_bytes(
        bundle,
        signer,
        name,
        yaml.safe_dump(rows, allow_unicode=True, sort_keys=False).encode("utf-8"),
    )


def read_tree(directory: Path) -> dict[str, bytes]:
    """Every file in a bundle directory, by name."""
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}

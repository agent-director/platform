"""The documented rollback: restore an uploaded dump into a recreated database.

The procedure never runs ``pg_restore --clean`` over the live database. It
recreates the database from a template that carries an extension in ``public``
(standing in for Spilo's), filters the extension and schema entries out of the
archive, and restores as the owner role: the superuser only drops and creates
the database.
"""

import hashlib
import re
import subprocess
import uuid
from collections.abc import Iterator, Mapping
from pathlib import Path

import pytest
from _backup_support import (
    MemoryWriter,
    backup_config,
    backup_environment,
    decrypt_file,
    new_identity,
)
from _migration_support import (
    DbEnv,
    NoopHook,
    PgServer,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from fixtures.seed_records import seed_records
from psycopg import sql
from test_db_privileges import privilege_violations

from agent_director_db import backup, database_mark, migrate
from agent_director_db.engine import create_sync

_EXTENSIONS = ("pg_stat_statements", "citext", "hstore")
_ARCHIVE_ENTRIES_TO_SKIP = re.compile(
    r" SCHEMA - public| COMMENT - SCHEMA public| ACL - SCHEMA public"
    r"| EXTENSION - | COMMENT - EXTENSION "
)
_NEXT_REVISION = "9002_after_the_dump"


def _database_env(db: DbEnv, role: str, database: str) -> dict[str, str]:
    source = {"owner": db.owner, "superuser": db.superuser}[role]
    return {**source, "PGDATABASE": database}


def _drop(superuser: Mapping[str, str], name: str) -> None:
    with connect(superuser) as connection:
        connection.execute(
            sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                sql.Identifier(name)
            )
        )


def _create(superuser: Mapping[str, str], name: str, template: str) -> None:
    with connect(superuser) as connection:
        connection.execute(
            sql.SQL("CREATE DATABASE {} TEMPLATE {} OWNER platform").format(
                sql.Identifier(name), sql.Identifier(template)
            )
        )


def _tables(env: Mapping[str, str]) -> list[str]:
    query = """
        SELECT c.relname FROM pg_class c
        WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
          AND NOT EXISTS (
            SELECT 1 FROM pg_depend d
            WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
              AND d.deptype = 'e')
        ORDER BY 1"""
    with connect(env) as connection:
        return [row[0] for row in run_sql(connection, query).fetchall()]


def _contents(env: Mapping[str, str]) -> dict[str, list[str]]:
    """Every row of every table as PostgreSQL's own text, sorted."""
    contents: dict[str, list[str]] = {}
    with connect(env) as connection:
        for table in _tables(env):
            query = sql.SQL("SELECT t::text FROM public.{} AS t").format(
                sql.Identifier(table)
            )
            contents[table] = sorted(row[0] for row in connection.execute(query))
    return contents


def _mark(env: Mapping[str, str]) -> object:
    engine = create_sync(env)
    try:
        with engine.connect() as connection:
            return database_mark.read(connection)
    finally:
        engine.dispose()


def _app_grants(env: Mapping[str, str]) -> dict[str, bool]:
    return {
        table: bool(
            scalar(
                env,
                f"SELECT has_table_privilege('platform_app', 'public.\"{table}\"', "
                "'SELECT,INSERT,UPDATE,DELETE')",
            )
        )
        for table in _tables(env)
    }


@pytest.fixture
def drill_databases(
    pg_server: PgServer, migrated_db: DbEnv
) -> Iterator[tuple[str, str]]:
    """A drill-only template carrying a contrib extension, and the source database."""
    suffix = uuid.uuid4().hex[:12]
    template, source = f"drill_tpl_{suffix}", f"drill_src_{suffix}"
    superuser = migrated_db.superuser
    try:
        with connect(superuser) as connection:
            connection.execute(
                sql.SQL("CREATE DATABASE {}").format(sql.Identifier(template))
            )
        with connect({**superuser, "PGDATABASE": template}) as connection:
            available = {
                row[0]
                for row in run_sql(
                    connection, "SELECT name FROM pg_available_extensions"
                ).fetchall()
            }
            chosen = next((name for name in _EXTENSIONS if name in available), None)
            if chosen is None:
                pytest.skip(
                    "this PostgreSQL build ships no contrib extension to simulate Spilo"
                )
            connection.execute(
                sql.SQL("CREATE EXTENSION {} SCHEMA public").format(
                    sql.Identifier(chosen)
                )
            )
        _create(superuser, source, template)
        yield template, source
    finally:
        _drop(superuser, source)
        _drop(superuser, template)


def test_restore_into_a_recreated_database_rolls_back_one_revision(
    drill_databases: tuple[str, str],
    migrated_db: DbEnv,
    pg_server: PgServer,
    tmp_path: Path,
) -> None:
    template, source = drill_databases
    owner = _database_env(migrated_db, "owner", source)
    superuser = migrated_db.superuser
    identity = new_identity()
    head = packaged_head()

    migrate.upgrade(owner, lock_timeout_s=60, backup=NoopHook())
    with connect(owner) as connection:
        run_sql(
            connection, "CREATE TABLE public.drill_rows (id int PRIMARY KEY, note text)"
        )
        run_sql(
            connection,
            "INSERT INTO public.drill_rows VALUES (1, 'a'), (2, 'b'), (3, 'c')",
        )
    engine = create_sync(owner)
    seed_records(engine, 0)
    engine.dispose()
    assert _mark(owner) == database_mark.Open()
    rows_at_dump = _contents(owner)
    empty = [table for table, rows in rows_at_dump.items() if not rows]
    assert empty == [], "every platform table holds a row to restore"
    assert scalar(owner, "SELECT count(*) FROM blocks WHERE command IS NOT NULL") > 0
    grants_at_dump = _app_grants(owner)
    extensions_before = scalar(
        owner, "SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql'"
    )
    assert extensions_before >= 1

    config_env = backup_environment(
        tmp_path, [str(identity.to_public())], owner, pg_server.bin_dir
    )
    writer = MemoryWriter()
    receipt = backup.PgDumpBackup(
        backup_config(config_env), writer=writer, environ=config_env
    ).before_upgrade(head, _NEXT_REVISION)

    versions = tmp_path / "versions"
    versions.mkdir()
    write_test_revision(
        versions,
        _NEXT_REVISION,
        head,
        [
            "CREATE TABLE public.after_dump (id int)",
            "INSERT INTO public.drill_rows VALUES (4, 'later')",
            (
                "CREATE FUNCTION public.drill_after_dump() RETURNS int "
                "LANGUAGE sql AS 'SELECT 1'"
            ),
        ],
    )
    migrate.upgrade(
        owner, lock_timeout_s=60, backup=NoopHook(), version_locations=[str(versions)]
    )
    assert "after_dump" in _tables(owner)

    # 1. Decrypt to a file, never a pipe, and check the logged digests.
    cipher = tmp_path / "object.dump.age"
    cipher.write_bytes(writer.puts[0].data)
    assert hashlib.sha256(cipher.read_bytes()).hexdigest() == receipt.cipher_sha256
    restore = tmp_path / "restore.dump"
    decrypt_file(cipher, restore, identity)
    assert hashlib.sha256(restore.read_bytes()).hexdigest() == receipt.plain_sha256

    # 3. The superuser only drops and creates the database.
    _drop(superuser, source)
    _create(superuser, source, template)

    # 4. Filter the archive so the extension and schema entries do not collide.
    tools = pg_server.bin_dir
    listing = subprocess.run(
        [str(tools / "pg_restore"), "-l", str(restore)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    kept = [
        line
        for line in listing.splitlines()
        if not _ARCHIVE_ENTRIES_TO_SKIP.search(line)
    ]
    assert any("TABLE public alembic_version" in line for line in kept)
    restore_list = tmp_path / "restore.list"
    restore_list.write_text("\n".join(kept) + "\n", encoding="utf-8")

    # 5. Restore as the owner: PGUSER=platform and no --role.
    restore_env = backup.child_environment({**owner, "PATH": str(tools)})
    assert restore_env["PGUSER"] == "platform"
    argv = [
        str(tools / "pg_restore"),
        "-L",
        str(restore_list),
        "--no-owner",
        "--exit-on-error",
        "-d",
        source,
        str(restore),
    ]
    assert not any(arg.startswith("--role") for arg in argv)
    assert "--clean" not in argv
    assert "--no-privileges" not in argv
    assert "--create" not in argv
    done = subprocess.run(
        argv, env=restore_env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr

    assert _contents(owner) == rows_at_dump
    assert "after_dump" not in _tables(owner)
    assert scalar(owner, "SELECT version_num FROM alembic_version") == head
    assert _app_grants(owner) == grants_at_dump
    assert all(grants_at_dump.values())
    assert scalar(
        owner, "SELECT count(*) FROM pg_extension WHERE extname <> 'plpgsql'"
    ) == (extensions_before)

    # Without --create the mark stays behind, which is how a restore is noticed.
    assert _mark(owner) == database_mark.Missing()
    with_create = subprocess.run(
        [str(tools / "pg_restore"), "--create", "-f", "-", str(restore)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert f"IS '{database_mark.render(database_mark.Open())}';" in with_create

    # 6. The migrator re-asserts the baseline and applies the newer revision.
    outcome = migrate.upgrade(
        owner, lock_timeout_s=60, backup=NoopHook(), version_locations=[str(versions)]
    )
    assert outcome.outcome == migrate.UpgradeOutcome.UPGRADED
    assert _mark(owner) == database_mark.Open()
    assert scalar(owner, "SELECT version_num FROM alembic_version") == _NEXT_REVISION
    assert "after_dump" in _tables(owner)

    # The restored database lost its default privileges, so the function the
    # revision created must still not be executable by PUBLIC or the probe.
    with connect(owner) as connection:
        assert privilege_violations(connection) == []
    for grantee in ("public", "platform_probe"):
        assert (
            scalar(
                owner,
                f"SELECT has_function_privilege('{grantee}', "
                "'public.drill_after_dump()', 'EXECUTE')",
            )
            is False
        ), grantee

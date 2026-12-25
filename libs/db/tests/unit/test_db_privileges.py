"""Privilege hygiene at head: views, SECURITY DEFINER functions, grants, triggers."""

import uuid
from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any, LiteralString, cast

import psycopg
import psycopg.sql
import pytest
from _migration_support import ConnectionOp, DbEnv, connect, run_sql
from sqlalchemy import text

from agent_director_db import migrate
from agent_director_db.backup_types import NoBackupConfigured
from agent_director_db.engine import create_sync
from agent_director_db.migrations import helpers

APP = "platform_app"
PROBE = "platform_probe"
TABLE_PRIVILEGES = (
    "SELECT",
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "REFERENCES",
    "TRIGGER",
)
SEQUENCE_PRIVILEGES = ("USAGE", "SELECT", "UPDATE")
APPEND_ONLY_TABLE = [
    "CREATE TABLE public.led (id int, note text)",
    "REVOKE UPDATE, DELETE, TRUNCATE ON public.led FROM platform_app",
    (
        "CREATE TRIGGER led_append_only BEFORE UPDATE OR DELETE ON public.led "
        "FOR EACH ROW EXECUTE FUNCTION public.agent_director_reject_mutation()"
    ),
    (
        "CREATE TRIGGER led_append_only_truncate BEFORE TRUNCATE ON public.led "
        "FOR EACH STATEMENT EXECUTE FUNCTION public.agent_director_reject_mutation()"
    ),
]
PURGE_FUNCTIONS = {helpers.PURGE_PROJECT_FUNCTION, helpers.PURGE_RUNS_FUNCTION}

_PLATFORM_FUNCTIONS = """
    SELECT p.oid, p.proname, p.prosecdef, p.proconfig, p.prorettype = 'trigger'::regtype
    FROM pg_proc p
    WHERE p.pronamespace = 'public'::regnamespace
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                      AND d.objid = p.oid AND d.deptype = 'e')
"""

_CHECK_FUNCTIONS = """
    SELECT DISTINCT p.proname
    FROM pg_constraint k
    JOIN pg_depend d ON d.classid = 'pg_constraint'::regclass AND d.objid = k.oid
         AND d.refclassid = 'pg_proc'::regclass
    JOIN pg_proc p ON p.oid = d.refobjid
    WHERE k.contype = 'c' AND p.pronamespace = 'public'::regnamespace
"""

_PUBLIC_EXECUTE = """
    SELECT EXISTS (
      SELECT 1 FROM pg_proc p,
           aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
      WHERE p.oid = %s AND a.grantee = 0 AND a.privilege_type = 'EXECUTE')
"""


def privilege_violations(connection: "psycopg.Connection[Any]") -> list[str]:
    """Every breach of the privilege model found in the connected database."""
    problems: list[str] = []

    def rows(query: str, params: Sequence[object] = ()) -> list[tuple[Any, ...]]:
        return run_sql(connection, query, params).fetchall()

    def flag(query: str, message: str) -> None:
        for row in rows(query):
            problems.append(f"{message}: {row[0]}")

    # Views are security_invoker and give the app role SELECT only.
    flag(
        "SELECT c.relname FROM pg_class c WHERE c.relkind = 'v' "
        "AND c.relnamespace = 'public'::regnamespace "
        "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass "
        "AND d.objid = c.oid AND d.deptype = 'e') "
        "AND NOT coalesce(c.reloptions @> ARRAY['security_invoker=true'], false)",
        "view is not security_invoker",
    )
    for privilege in (
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
    ):
        flag(
            "SELECT c.relname FROM pg_class c WHERE c.relkind = 'v' "
            "AND c.relnamespace = 'public'::regnamespace "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            f"AND has_table_privilege('{APP}', c.oid, '{privilege}')",
            f"view grants the app role {privilege}",
        )

    functions = rows(_PLATFORM_FUNCTIONS)
    check_functions = {row[0] for row in rows(_CHECK_FUNCTIONS)}
    for oid, name, secdef, config, is_trigger in functions:
        if rows(_PUBLIC_EXECUTE, (oid,))[0][0]:
            problems.append(f"function {name} is executable by PUBLIC")
        if secdef:
            if name not in PURGE_FUNCTIONS:
                problems.append(f"unexpected SECURITY DEFINER function {name}")
            if not any(str(item).startswith("search_path=") for item in (config or [])):
                problems.append(
                    f"SECURITY DEFINER function {name} does not pin search_path"
                )
            for role in (APP, PROBE):
                if scalar_in(
                    connection,
                    f"SELECT has_function_privilege('{role}', {oid}, 'EXECUTE')",
                ):
                    problems.append(
                        f"{role} can execute SECURITY DEFINER function {name}"
                    )
        app_can = scalar_in(
            connection, f"SELECT has_function_privilege('{APP}', {oid}, 'EXECUTE')"
        )
        if app_can != (name in check_functions) and not secdef:
            problems.append(
                f"app EXECUTE on {name} is {app_can} but it is "
                f"{'' if name in check_functions else 'not '}a CHECK function"
            )
        if scalar_in(
            connection, f"SELECT has_function_privilege('{PROBE}', {oid}, 'EXECUTE')"
        ):
            problems.append(f"{PROBE} can execute {name}")
        if is_trigger:
            definition = str(rows("SELECT pg_get_functiondef(%s)", (oid,))[0][0])
            for _, other, *_ in functions:
                if other != name and f"{other}(" in definition:
                    problems.append(f"trigger function {name} calls {other}")
        if name in check_functions:
            attributes = rows(
                "SELECT prolang = (SELECT oid FROM pg_language WHERE lanname = 'sql'), "
                "provolatile = 'i', NOT prosecdef, "
                "proconfig = ARRAY['search_path=pg_catalog, pg_temp'] "
                "FROM pg_proc WHERE oid = %s",
                (oid,),
            )[0]
            if not all(attributes):
                problems.append(
                    f"CHECK function {name} is not sql/immutable/invoker/pinned"
                )

    # The probe holds no privilege on any relation except alembic_version.
    not_extension = (
        "AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_class'::regclass "
        "AND d.objid = c.oid AND d.deptype = 'e') "
    )
    for privilege in TABLE_PRIVILEGES:
        flag(
            "SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace "
            "AND c.relkind IN ('r', 'p', 'v', 'm', 'f') AND c.relname <> 'alembic_version' "
            + not_extension
            + f"AND has_table_privilege('{PROBE}', c.oid, '{privilege}')",
            f"probe has {privilege} on",
        )
    for privilege in SEQUENCE_PRIVILEGES:
        flag(
            "SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace "
            "AND c.relkind = 'S' "
            + not_extension
            + "AND CASE WHEN c.relkind = 'S' THEN "
            + f"has_sequence_privilege('{PROBE}', c.oid, '{privilege}') END",
            f"probe has sequence {privilege} on",
        )

    # Append-only tables: no table-level UPDATE/DELETE/TRUNCATE for the app role,
    # both triggers present, and column-level UPDATE only behind a guard trigger.
    for oid, table in rows(
        "SELECT DISTINCT c.oid, c.relname FROM pg_trigger t "
        "JOIN pg_class c ON c.oid = t.tgrelid "
        "WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace "
        "AND t.tgname ~ '_append_only(_truncate)?$' ORDER BY 2"
    ):
        triggers = rows(
            "SELECT t.tgtype, p.proname FROM pg_trigger t "
            "JOIN pg_proc p ON p.oid = t.tgfoid "
            "WHERE t.tgrelid = %s AND NOT t.tgisinternal",
            (oid,),
        )
        # tgtype bits: ROW 1, BEFORE 2, DELETE 8, UPDATE 16, TRUNCATE 32
        row_guards = [
            proname
            for tgtype, proname in triggers
            if tgtype & 1 and tgtype & 2 and tgtype & 8 and tgtype & 16
        ]
        if not row_guards:
            problems.append(
                f"append-only table {table} lacks its BEFORE UPDATE OR DELETE row trigger"
            )
        if not any(
            tgtype & 2 and tgtype & 32 and not tgtype & 1 for tgtype, _ in triggers
        ):
            problems.append(
                f"append-only table {table} lacks its BEFORE TRUNCATE statement trigger"
            )
        for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
            if scalar_in(
                connection, f"SELECT has_table_privilege('{APP}', {oid}, '{privilege}')"
            ):
                problems.append(
                    f"app role has table-level {privilege} on append-only table {table}"
                )
        granted_columns = rows(
            "SELECT a.attname FROM pg_attribute a WHERE a.attrelid = %s AND a.attnum > 0 "
            "AND NOT a.attisdropped AND a.attacl IS NOT NULL "
            f"AND has_column_privilege('{APP}', a.attrelid, a.attnum, 'UPDATE')",
            (oid,),
        )
        if granted_columns and f"agent_director_{table}_guard" not in row_guards:
            problems.append(
                f"app role can update columns of append-only table {table} without a guard trigger"
            )
    for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
        if scalar_in(
            connection,
            f"SELECT has_table_privilege('{APP}', 'public.alembic_version', '{privilege}')",
        ):
            problems.append(f"app role has {privilege} on alembic_version")
        if scalar_in(
            connection,
            f"SELECT has_table_privilege('{PROBE}', 'public.alembic_version', '{privilege}')",
        ):
            problems.append(f"probe role has {privilege} on alembic_version")
    for role in (APP, PROBE):
        if not scalar_in(
            connection,
            f"SELECT has_table_privilege('{role}', 'public.alembic_version', 'SELECT')",
        ):
            problems.append(f"{role} cannot read alembic_version")
        if not scalar_in(
            connection, f"SELECT has_schema_privilege('{role}', 'public', 'USAGE')"
        ):
            problems.append(f"{role} lacks USAGE on public")

    # The public schema keeps USAGE for PUBLIC (Spilo's monitoring roles need it) but not CREATE.
    for privilege, expected in (("CREATE", False), ("USAGE", True)):
        present = scalar_in(
            connection,
            "SELECT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(n.nspacl) a "
            f"WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = '{privilege}')",
        )
        if present != expected:
            problems.append(f"PUBLIC {privilege} on schema public is {present}")
    return problems


def scalar_in(connection: "psycopg.Connection[Any]", query: str) -> Any:
    row = run_sql(connection, query).fetchone()
    assert row is not None
    return row[0]


def test_head_has_no_privilege_violations(migrated_db: DbEnv) -> None:
    with connect(migrated_db.owner) as connection:
        assert privilege_violations(connection) == []


def test_only_registered_functions_exist(
    migrated_db: DbEnv, frozen_registries: Any
) -> None:
    """Every platform function is the reject function, a registered CHECK
    function, or the function of a trigger a revision created.

    Their privileges are checked by ``test_head_has_no_privilege_violations``.
    """
    with connect(migrated_db.owner) as connection:
        names = {
            row[0]
            for row in connection.execute(
                _PLATFORM_FUNCTIONS.replace(
                    "SELECT p.oid, p.proname, p.prosecdef, p.proconfig, "
                    "p.prorettype = 'trigger'::regtype",
                    "SELECT p.proname",
                )
            ).fetchall()
        }
        triggers = {
            (row[0], row[1], row[2])
            for row in connection.execute(
                "SELECT c.relname, t.tgname, p.proname FROM pg_trigger t "
                "JOIN pg_class c ON c.oid = t.tgrelid "
                "JOIN pg_proc p ON p.oid = t.tgfoid "
                "WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace"
            ).fetchall()
        }
    # Every trigger in the schema was registered by a helper, and no other exists.
    assert {(table, trigger) for table, trigger, _ in triggers} == set(
        frozen_registries.triggers
    )
    registered = set(frozen_registries.triggers)
    trigger_functions = {
        function
        for table, trigger, function in triggers
        if (table, trigger) in registered
    }
    assert set(frozen_registries.purge_functions) == PURGE_FUNCTIONS
    assert names == {
        helpers.REJECT_MUTATION_FUNCTION,
        *frozen_registries.check_functions,
        *trigger_functions,
        *frozen_registries.purge_functions,
    }
    assert helpers.REJECT_MUTATION_FUNCTION in names
    assert "agent_director_command_ok" in frozen_registries.check_functions


def test_new_functions_are_born_without_public_execute(migrated_db: DbEnv) -> None:
    with connect(migrated_db.owner) as connection:
        connection.execute(
            "CREATE FUNCTION public.fresh_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'"
        )
        assert privilege_violations(connection) == []
    with (
        connect(migrated_db.app) as connection,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        connection.execute("SELECT public.fresh_fn()")


def test_probe_cannot_read_anything_but_alembic_version(migrated_db: DbEnv) -> None:
    with connect(migrated_db.owner) as connection:
        connection.execute("CREATE TABLE public.private_t (id int)")
        connection.execute("INSERT INTO public.private_t VALUES (1)")
    with connect(migrated_db.probe) as connection:
        assert connection.execute(
            "SELECT count(*) FROM public.alembic_version"
        ).fetchone() == (1,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("SELECT * FROM public.private_t")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("INSERT INTO public.alembic_version VALUES ('x')")


# --- The checker itself must be able to fail -----------------------------


@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        (
            [
                "CREATE TABLE public.t (id int)",
                "CREATE VIEW public.bad AS SELECT id FROM public.t",
            ],
            "view is not security_invoker: bad",
        ),
        (
            [
                "CREATE TABLE public.t (id int)",
                (
                    "CREATE VIEW public.bad WITH (security_invoker = true) "
                    "AS SELECT id FROM public.t"
                ),
            ],
            "view grants the app role INSERT: bad",
        ),
        (
            [
                (
                    "CREATE FUNCTION public.definer() RETURNS int LANGUAGE sql "
                    "SECURITY DEFINER AS 'SELECT 1'"
                )
            ],
            "unexpected SECURITY DEFINER function definer",
        ),
        (
            [
                "CREATE FUNCTION public.open_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                "GRANT EXECUTE ON FUNCTION public.open_fn() TO PUBLIC",
            ],
            "function open_fn is executable by PUBLIC",
        ),
        (
            [
                "CREATE FUNCTION public.app_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                "GRANT EXECUTE ON FUNCTION public.app_fn() TO platform_app",
            ],
            "app EXECUTE on app_fn is True but it is not a CHECK function",
        ),
        (
            [
                "CREATE TABLE public.t (id int)",
                "GRANT SELECT ON public.t TO platform_probe",
            ],
            "probe has SELECT on: t",
        ),
        (
            [
                "CREATE TABLE public.t (id int)",
                "GRANT TRIGGER ON public.t TO platform_probe",
            ],
            "probe has TRIGGER on: t",
        ),
        (
            [
                "CREATE SEQUENCE public.s",
                "GRANT USAGE ON SEQUENCE public.s TO platform_probe",
            ],
            "probe has sequence USAGE on: s",
        ),
        (
            [*APPEND_ONLY_TABLE, "GRANT DELETE ON public.led TO platform_app"],
            "app role has table-level DELETE on append-only table led",
        ),
        (
            [*APPEND_ONLY_TABLE, "GRANT UPDATE (note) ON public.led TO platform_app"],
            "app role can update columns of append-only table led without a guard trigger",
        ),
        (
            [
                *APPEND_ONLY_TABLE,
                "DROP TRIGGER led_append_only_truncate ON public.led",
            ],
            "append-only table led lacks its BEFORE TRUNCATE statement trigger",
        ),
        (
            [*APPEND_ONLY_TABLE, "DROP TRIGGER led_append_only ON public.led"],
            "append-only table led lacks its BEFORE UPDATE OR DELETE row trigger",
        ),
        (
            [
                "CREATE FUNCTION public.helper() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                (
                    "CREATE FUNCTION public.trg() RETURNS trigger LANGUAGE plpgsql AS "
                    "$$ BEGIN PERFORM public.helper(); RETURN NEW; END $$"
                ),
            ],
            "trigger function trg calls helper",
        ),
        (
            ["GRANT CREATE ON SCHEMA public TO PUBLIC"],
            "PUBLIC CREATE on schema public is True",
        ),
    ],
)
def test_checker_flags_each_violation(
    migrated_db: DbEnv, setup: list[str], expected: str
) -> None:
    with connect(migrated_db.owner) as connection:
        for statement in setup:
            run_sql(connection, statement)
        assert any(
            expected in problem for problem in privilege_violations(connection)
        ), privilege_violations(connection)


_PRIVILEGE_MATRIX = """
    SELECT 'table', c.relname, a.privilege
    FROM pg_class c
    CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE',
                            'REFERENCES', 'TRIGGER']) AS a(privilege)
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v')
      AND has_table_privilege(%(role)s, c.oid, a.privilege)
    UNION ALL
    SELECT 'sequence', c.relname, a.privilege
    FROM pg_class c
    CROSS JOIN unnest(ARRAY['USAGE', 'SELECT', 'UPDATE']) AS a(privilege)
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'S'
      AND has_sequence_privilege(%(role)s, c.oid, a.privilege)
    UNION ALL
    SELECT 'column', c.relname || '.' || t.attname, 'UPDATE'
    FROM pg_class c JOIN pg_attribute t ON t.attrelid = c.oid
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
      AND t.attnum > 0 AND NOT t.attisdropped
      AND has_column_privilege(%(role)s, c.oid, t.attnum, 'UPDATE')
    UNION ALL
    SELECT 'function', p.oid::regprocedure::text, 'EXECUTE'
    FROM pg_proc p
    WHERE p.pronamespace = 'public'::regnamespace
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                      AND d.objid = p.oid AND d.deptype = 'e')
      AND has_function_privilege(%(role)s, p.oid, 'EXECUTE')
    UNION ALL
    SELECT 'schema', 'public', 'USAGE'
    WHERE has_schema_privilege(%(role)s, 'public', 'USAGE')
"""


def _matrix(connection: "psycopg.Connection[Any]", role: str) -> set[tuple[Any, ...]]:
    return set(
        connection.execute(
            cast("LiteralString", _PRIVILEGE_MATRIX), {"role": role}
        ).fetchall()
    )


@pytest.fixture
def extra_runtime_role(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> Generator[str]:
    """A login role that ``RUNTIME_ROLES`` names as a second runtime role.

    The role is created before the test and dropped, with every privilege the
    migration granted it, afterwards.
    """
    extra = f"platform_extra_{uuid.uuid4().hex[:8]}"
    with connect(fresh_db.superuser) as admin:
        run_sql(admin, f'CREATE ROLE "{extra}" LOGIN')
    monkeypatch.setenv("PLATFORM_EXTRA_ROLE", extra)
    monkeypatch.setattr(
        helpers,
        "RUNTIME_ROLES",
        (
            *helpers.RUNTIME_ROLES,
            helpers.RuntimeRole(
                "extra_role",
                "PLATFORM_EXTRA_ROLE",
                extra,
                revision=helpers.BASELINE_REVISION,
            ),
        ),
    )
    try:
        yield extra
    finally:
        with connect(fresh_db.superuser) as admin:
            run_sql(admin, f'DROP OWNED BY "{extra}"')
            run_sql(admin, f'DROP ROLE "{extra}"')


def test_a_second_runtime_role_gets_what_the_app_role_gets(
    fresh_db: DbEnv, extra_runtime_role: str
) -> None:
    extra = extra_runtime_role
    migrate.upgrade(fresh_db.owner, lock_timeout_s=60, backup=NoBackupConfigured())

    with connect(fresh_db.owner) as connection:
        app_matrix = _matrix(connection, APP)
        assert app_matrix == _matrix(connection, extra)
        assert {kind for kind, *_ in app_matrix} == {
            "table",
            "column",
            "function",
            "schema",
        }
        assert privilege_violations(connection) == []
        for table in sorted(helpers.REGISTERED_APPEND_ONLY_TABLES):
            for privilege in ("DELETE", "TRUNCATE"):
                assert not scalar_in(
                    connection,
                    f"SELECT has_table_privilege('{extra}', 'public.{table}', '{privilege}')",
                )
        for function in PURGE_FUNCTIONS:
            assert not scalar_in(
                connection,
                f"SELECT bool_or(has_function_privilege('{extra}', p.oid, 'EXECUTE')) "
                f"FROM pg_proc p WHERE p.proname = '{function}'",
            )
        run_sql(connection, f'REVOKE USAGE ON SCHEMA public FROM "{extra}"')
        run_sql(connection, f'REVOKE SELECT ON public.alembic_version FROM "{extra}"')

    engine = create_sync(fresh_db.owner)
    with engine.begin() as connection:
        migrate.reassert_baseline_grants(connection)
    engine.dispose()
    with connect(fresh_db.owner) as connection:
        assert _matrix(connection, extra) == app_matrix
        assert scalar_in(
            connection,
            f"SELECT has_table_privilege('{extra}', 'public.alembic_version', 'SELECT')",
        )


# --- Database-level privileges ---------------------------------------------

_DATABASE_ACL = """
    SELECT coalesce(r.rolname, 'PUBLIC'), a.privilege_type
    FROM pg_database d
    CROSS JOIN LATERAL aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a
    LEFT JOIN pg_roles r ON r.oid = a.grantee
    WHERE d.datname = current_database()
"""


def _database_acl(env: Mapping[str, str]) -> set[tuple[str, str]]:
    with connect(env, user="postgres") as connection:
        return {
            (str(row[0]), str(row[1]))
            for row in run_sql(connection, _DATABASE_ACL).fetchall()
        }


EXPECTED_DATABASE_ACL = {
    ("platform", "CONNECT"),
    ("platform", "CREATE"),
    ("platform", "TEMPORARY"),
    (APP, "CONNECT"),
    (PROBE, "CONNECT"),
}


@contextmanager
def _flagless_role(env: Mapping[str, str]) -> Generator[str]:
    name = f"flagless_{uuid.uuid4().hex[:8]}"
    with connect(env, user="postgres") as connection:
        run_sql(connection, f'CREATE ROLE "{name}" LOGIN')
    try:
        yield name
    finally:
        with connect(env, user="postgres") as connection:
            run_sql(connection, f'DROP ROLE "{name}"')


def _connect_error(env: Mapping[str, str], role: str) -> psycopg.Error:
    with pytest.raises(psycopg.Error) as caught, connect(env, user=role):
        pass
    return caught.value


def _denied(error: psycopg.Error, database: str) -> bool:
    return (
        f'FATAL:  permission denied for database "{database}"\n'
        "DETAIL:  User does not have CONNECT privilege." in str(error)
    )


def test_a_cloned_head_database_holds_exactly_the_expected_database_privileges(
    migrated_db: DbEnv,
) -> None:
    assert _database_acl(migrated_db.owner) == EXPECTED_DATABASE_ACL


def test_a_role_the_baseline_does_not_name_cannot_connect(migrated_db: DbEnv) -> None:
    with _flagless_role(migrated_db.owner) as role:
        # A refused login has no SQLSTATE in the driver's error; the server's
        # FATAL text is the contract.
        assert _denied(_connect_error(migrated_db.owner, role), migrated_db.database)


def test_the_database_privileges_of_every_named_role(migrated_db: DbEnv) -> None:
    with _flagless_role(migrated_db.owner) as role:
        for name, connect_ok, temp_ok in (
            ("platform", True, True),
            (APP, True, False),
            (PROBE, True, False),
            (role, False, False),
        ):
            query = (
                f"SELECT has_database_privilege('{name}', current_database(), 'CONNECT'),"
                f" has_database_privilege('{name}', current_database(), 'TEMPORARY')"
            )
            with connect(migrated_db.owner) as connection:
                assert run_sql(connection, query).fetchone() == (connect_ok, temp_ok)
    for env in (migrated_db.owner, migrated_db.app, migrated_db.probe):
        with connect(env) as connection:
            assert scalar_in(connection, "SELECT 1") == 1
    for env in (migrated_db.app, migrated_db.probe):
        with connect(env) as connection:
            with pytest.raises(psycopg.errors.InsufficientPrivilege) as caught:
                connection.execute("CREATE TEMP TABLE scratch (id int)")
            assert caught.value.sqlstate == "42501"
            assert "permission denied to create temporary tables in database" in str(
                caught.value
            )


def test_the_baseline_reasserts_the_database_privileges_a_restore_loses(
    migrated_db: DbEnv,
) -> None:
    with connect(migrated_db.owner, user="postgres") as connection:
        run_sql(
            connection,
            f'GRANT CONNECT, TEMPORARY ON DATABASE "{migrated_db.database}" TO PUBLIC',
        )
        run_sql(
            connection,
            f'REVOKE CONNECT ON DATABASE "{migrated_db.database}" FROM "{APP}"',
        )
    assert ("PUBLIC", "CONNECT") in _database_acl(migrated_db.owner)
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        migrate.reassert_baseline_grants(connection)
    engine.dispose()
    assert _database_acl(migrated_db.owner) == EXPECTED_DATABASE_ACL


def test_the_grants_do_not_depend_on_the_database_name(fresh_db: DbEnv) -> None:
    name = f"hyphen-{uuid.uuid4().hex[:8]}"
    env = {**fresh_db.owner, "PGDATABASE": name}
    with connect(fresh_db.superuser) as connection:
        run_sql(connection, f'CREATE DATABASE "{name}" OWNER platform')
    try:
        migrate.upgrade(env, lock_timeout_s=60, backup=NoBackupConfigured())
        assert _database_acl(env) == EXPECTED_DATABASE_ACL
        with _flagless_role(env) as role:
            assert _denied(_connect_error(env, role), name)
    finally:
        with connect(fresh_db.superuser) as connection:
            run_sql(connection, f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


def test_a_second_runtime_role_can_connect_but_not_create_temporary_objects(
    fresh_db: DbEnv, extra_runtime_role: str
) -> None:
    extra = extra_runtime_role
    migrate.upgrade(fresh_db.owner, lock_timeout_s=60, backup=NoBackupConfigured())
    assert _database_acl(fresh_db.owner) == {
        *EXPECTED_DATABASE_ACL,
        (extra, "CONNECT"),
    }
    with (
        connect(fresh_db.owner, user=extra) as connection,
        pytest.raises(psycopg.errors.InsufficientPrivilege),
    ):
        connection.execute("CREATE TEMP TABLE scratch (id int)")


def test_helper_made_objects_pass_the_checker(migrated_db: DbEnv) -> None:
    with connect(migrated_db.owner) as setup:
        setup.execute("CREATE TABLE public.base_t (id int primary key, v int)")
        setup.execute("CREATE TABLE public.ledger (id int primary key)")
        setup.execute("CREATE TABLE public.docs (id int primary key, state text)")
    engine = create_sync(migrated_db.owner)
    with engine.begin() as connection:
        op = ConnectionOp(connection)
        helpers.create_view(op, "base_v", "SELECT id, v FROM public.base_t")
        helpers.make_append_only(op, "ledger")
        helpers.make_append_only(
            op,
            "docs",
            allowed_update=helpers.AllowedUpdate(["state"], "OLD.state = 'open'"),
        )
        helpers.make_immutable_columns(op, "base_t", ["id"])
        helpers.create_check_function(
            op, "agent_director_pos_ok", "n integer", "SELECT n > 0"
        )
        connection.execute(
            text(
                "ALTER TABLE public.base_t ADD CONSTRAINT ck_base_t_pos "
                "CHECK (public.agent_director_pos_ok(v))"
            )
        )
        helpers.create_purge_runs_function(
            op, ("phase_transitions", "decisions"), "^audit-[a-z][a-z0-9]{23}$"
        )
    engine.dispose()
    with connect(migrated_db.owner) as connection:
        assert privilege_violations(connection) == []

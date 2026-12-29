"""Assertions shared by the schema tests.

Each helper takes the table, or the database, that it inspects and raises
``AssertionError`` with a message naming what differs. Every schema test module
uses them for its own tables, so a convention is checked the same way
everywhere.
"""

import re
from collections.abc import Collection, Mapping, Sequence
from enum import Enum
from typing import Any

import psycopg
import psycopg.errors
import pytest
from _migration_support import connect, run_sql
from sqlalchemy import (
    CheckConstraint,
    ForeignKeyConstraint,
    MetaData,
    Table,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB

from agent_director_db import ids
from contracts.definitions import is_forbidden_key


def _constraint_columns(constraint: Any) -> tuple[str, ...]:
    return tuple(column.name for column in constraint.columns)


def assert_owner_scoped(table: Table) -> None:
    """``owner_id`` is ``NOT NULL`` and references ``users.id`` ``ON DELETE RESTRICT``."""
    assert "owner_id" in table.c, f"{table.name} has no owner_id"
    column = table.c.owner_id
    assert column.nullable is False, f"{table.name}.owner_id is nullable"
    owners = [
        foreign_key
        for foreign_key in column.foreign_keys
        if foreign_key.target_fullname == "users.id"
    ]
    assert owners, f"{table.name}.owner_id does not reference users.id"
    assert all(foreign_key.ondelete == "RESTRICT" for foreign_key in owners), (
        f"{table.name}.owner_id is not ON DELETE RESTRICT"
    )


def assert_composite_fk(
    table: Table,
    columns: Sequence[str],
    target: str,
    target_columns: Sequence[str],
    *,
    ondelete: str = "RESTRICT",
) -> None:
    """``table`` has a foreign key ``columns`` -> ``target(target_columns)``."""
    for constraint in table.constraints:
        if not isinstance(constraint, ForeignKeyConstraint):
            continue
        if _constraint_columns(constraint) != tuple(columns):
            continue
        referred = tuple(element.column.name for element in constraint.elements)
        if constraint.referred_table.name == target and referred == tuple(
            target_columns
        ):
            assert constraint.ondelete == ondelete, (
                f"{table.name}: {columns} -> {target} is ON DELETE "
                f"{constraint.ondelete}, expected {ondelete}"
            )
            return
    raise AssertionError(
        f"{table.name} has no foreign key {tuple(columns)} -> "
        f"{target}{tuple(target_columns)}"
    )


def assert_unique(table: Table, columns: Sequence[str]) -> None:
    """``table`` declares a unique constraint over exactly ``columns``."""
    found = {
        _constraint_columns(constraint)
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    assert tuple(columns) in found, f"{table.name} has no UNIQUE {tuple(columns)}"


def assert_owner_project_fk(child: Table) -> None:
    """``(owner_id, project_id)`` references ``projects (owner_id, id)``.

    The composite ``(project_id, <parent>_id) -> parent(project_id, id)`` shape is
    ``assert_composite_fk(child, ('project_id', '<parent>_id'), '<parent>',
    ('project_id', 'id'))``.
    """
    assert_composite_fk(
        child, ("owner_id", "project_id"), "projects", ("owner_id", "id")
    )


def assert_id_format(table: Table) -> None:
    """The ``id_format`` CHECK uses the registry prefix of the table."""
    expected = ids.prefix_for(table.name)
    checks = [
        constraint
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
        and constraint.name == f"ck_{table.name}_id_format"
    ]
    assert len(checks) == 1, f"{table.name} has no id_format CHECK"
    assert str(checks[0].sqltext) == ids.id_check_sql("id", expected), table.name
    assert table.c.id.server_default is None, f"{table.name}.id has a server default"


def assert_check_rejects(
    env: Mapping[str, str],
    statement: str,
    params: Sequence[object],
    constraint: str,
) -> None:
    """``statement`` fails the named CHECK constraint (and so changes nothing)."""
    with connect(env) as connection:
        try:
            run_sql(connection, statement, params)
        except psycopg.errors.CheckViolation as error:
            assert error.diag.constraint_name == constraint, (
                f"rejected by {error.diag.constraint_name}, expected {constraint}"
            )
            return
        except psycopg.Error as error:
            raise AssertionError(
                f"expected {constraint}, got {type(error).__name__}"
            ) from None
    raise AssertionError(f"statement was accepted; expected {constraint} to reject it")


def assert_append_only(
    owner: Mapping[str, str],
    app: Mapping[str, str],
    table: str,
    column: str,
) -> None:
    """The app role cannot change or remove rows, and a trigger stops the owner.

    The table must already hold at least one row: row triggers do not fire on an
    empty table. A plain ``TRUNCATE`` of a table that another table references is
    refused by PostgreSQL (``0A000``) before any trigger runs, so for such a table
    the owner's ``TRUNCATE`` is accepted as refused for that reason, and a
    ``TRUNCATE ... CASCADE`` (which includes the referencing tables) must reach the
    trigger and fail with ``P0001``.
    """
    with connect(owner) as connection:
        referenced = bool(
            run_sql(
                connection,
                "SELECT EXISTS (SELECT 1 FROM pg_constraint WHERE contype = 'f'"
                " AND confrelid = %s::regclass AND conrelid <> confrelid)",
                (f'public."{table}"',),
            ).fetchone()
            == (True,)
        )
    statements = [
        f'UPDATE public."{table}" SET "{column}" = "{column}"',
        f'DELETE FROM public."{table}"',
        f'TRUNCATE public."{table}"',
    ]
    if referenced:
        statements.append(f'TRUNCATE public."{table}" CASCADE')
    for statement in statements:
        with (
            connect(app) as connection,
            pytest.raises(psycopg.errors.InsufficientPrivilege),
        ):
            run_sql(connection, statement)
        expected = "P0001"
        if referenced and statement == f'TRUNCATE public."{table}"':
            expected = "0A000"
        with connect(owner) as connection:
            try:
                run_sql(connection, statement)
            except psycopg.Error as error:
                assert error.sqlstate == expected, f"{statement}: {error.sqlstate}"
                if statement.endswith("CASCADE"):
                    assert f"table {table} is append-only" in str(error), str(error)
            else:
                raise AssertionError(f"owner could run: {statement}")


def assert_immutable(
    owner: Mapping[str, str],
    table: str,
    column: str,
    key_column: str,
    key: object,
    new_value: object,
) -> None:
    """Changing ``column`` of the row is rejected by the immutability trigger."""
    with connect(owner) as connection:
        try:
            run_sql(
                connection,
                f'UPDATE public."{table}" SET "{column}" = %s WHERE "{key_column}" = %s',
                (new_value, key),
            )
        except psycopg.Error as error:
            assert error.sqlstate == "P0001", error.sqlstate
            # Another trigger of the table can refuse the same update.
            assert "immutable column" in str(error), str(error)
        else:
            raise AssertionError(f"{table}.{column} was changed")


def secret_column_names(metadata: MetaData) -> list[str]:
    """Return ``table.column`` for every column that could hold a secret."""
    return sorted(
        f"{table.name}.{column.name}"
        for table in metadata.tables.values()
        for column in table.c
        if column.name == "value" or is_forbidden_key(column.name)
    )


def assert_no_secret_columns(metadata: MetaData) -> None:
    """No column is named ``value`` or names a credential.

    ``credentials.secret_name`` names a Kubernetes Secret and holds no bytes, so it
    passes by the rule and not through an allowlist.
    """
    assert secret_column_names(metadata) == []


def assert_enum_matches_check(
    env: Mapping[str, str], table: str, column: str, enum: type[Enum]
) -> None:
    """The database's CHECK on ``table.column`` allows exactly the enum's values."""
    with connect(env) as connection:
        rows = run_sql(
            connection,
            "SELECT pg_get_constraintdef(k.oid) FROM pg_constraint k "
            "JOIN pg_class c ON c.oid = k.conrelid "
            "WHERE k.contype = 'c' AND c.relnamespace = 'public'::regnamespace "
            "AND c.relname = %s",
            (table,),
        ).fetchall()
    # Match only standalone enum CHECKs, not cross-column CHECKs that also use
    # ``column IN (...)`` alongside another predicate.
    col = re.escape(column)
    pattern = re.compile(
        rf'^CHECK \(\((?:"{col}"|{col}) = ANY '
        rf"\(ARRAY\['[^']*'::text(?:, '[^']*'::text)*\]\)\)\)$"
    )
    allowed: set[str] | None = None
    for (definition,) in rows:
        if pattern.fullmatch(definition):
            assert allowed is None, f"{table}.{column} has two value lists"
            allowed = set(re.findall(r"'([^']*)'::text", definition))
    assert allowed is not None, f"{table}.{column} has no enum CHECK"
    expected = {str(member.value) for member in enum}
    assert allowed == expected, f"{table}.{column}: CHECK {allowed} != enum {expected}"


def jsonb_column_problems(
    metadata: MetaData,
    registered: Collection[tuple[str, str]],
    exceptions: Collection[tuple[str, str]] = (),
) -> list[str]:
    """List every JSONB column that breaks the JSONB conventions.

    Each one must be ``none_as_null``, carry a ``jsonb_typeof`` CHECK, and be
    registered with a validator unless it is listed in ``exceptions``.
    """
    problems: list[str] = []
    for table in metadata.tables.values():
        checks = [
            str(constraint.sqltext)
            for constraint in table.constraints
            if isinstance(constraint, CheckConstraint)
        ]
        for column in table.c:
            if not isinstance(column.type, JSONB):
                continue
            key = (table.name, column.name)
            label = f"{table.name}.{column.name}"
            if column.type.none_as_null is not True:
                problems.append(f"{label} is not JSONB(none_as_null=True)")
            if not any(f"jsonb_typeof({column.name})" in check for check in checks):
                problems.append(f"{label} has no jsonb_typeof CHECK")
            if key not in registered and key not in exceptions:
                problems.append(f"{label} has no registered validator")
    return problems

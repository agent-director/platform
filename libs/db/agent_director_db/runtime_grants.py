"""What every runtime role holds in ``public``, compared with what the baseline gives it.

A runtime role that was dropped together with its owned objects and created
again keeps its name and ``CONNECT`` (the runner re-asserts that) but loses its
default privileges and every table, sequence, column and function privilege.
The runner does not repair that: re-granting by name could widen an
append-only table, and a role that lost its grants is a sign that something
else changed the roles of the cluster. ``verify_runtime_role_grants`` refuses
the run instead, and ``repair_statements`` prints the exact statements that
bring a role back to what the baseline gives it, for an operator to review and
run as the owner.

The expected privileges come from the constants and helpers that the baseline
grants with (``migrations/helpers.py``): the default privileges, the revokes of
an append-only or delete-guarded table, the privileges of a view and the
columns an append-only table may still update. The tables the helpers protect
are the ones listed in ``APPEND_ONLY_TABLES`` and ``DELETE_GUARDED_TABLES``,
whichever triggers they still have, and a table made append-only or
delete-guarded outside those lists counts as protected while it has the trigger
the helper creates.

The privileges only restrict what a runtime role may ask for; the triggers
refuse the rest. ``verify_runtime_role_grants`` therefore also refuses a listed
table whose row or ``TRUNCATE`` trigger is missing or disabled, with
``ProtectionTriggerError``, and ``repair_statements`` prints the statements that
bring those triggers back.

The compared privileges are those granted to the role by name, in ``public``:
the default privileges of the owner, the privileges on tables, views and
sequences, column ``UPDATE`` and function ``EXECUTE``. Privileges the role
inherits through membership, grants to ``PUBLIC`` on the platform's objects,
materialized views and default ``EXECUTE`` grants are not compared. A
superuser or a member of a wider role is judged like any other.
"""

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy import Connection, text
from sqlalchemy.dialects import postgresql

from agent_director_db.migrations import helpers

_PREPARER = postgresql.dialect().identifier_preparer

DEFAULT_TABLES = "default privileges on tables"
DEFAULT_SEQUENCES = "default privileges on sequences"
RELATIONS = "table, view and sequence privileges"
COLUMNS = "column privileges"
FUNCTIONS = "function privileges"


class RuntimeGrantsError(Exception):
    """A runtime role does not hold the privileges the baseline gives it."""


class ProtectionTriggerError(RuntimeGrantsError):
    """An append-only or delete-guarded table lost a trigger, or the trigger is disabled."""


@dataclass(frozen=True)
class TriggerProblem:
    """One trigger of a protected table that is missing or disabled.

    ``statement`` is the ``CREATE TRIGGER`` or ``ALTER TABLE ... ENABLE
    TRIGGER`` statement that brings it back.
    """

    table: str
    trigger: str
    state: str
    statement: str


@dataclass(frozen=True)
class GrantGap:
    """One kind of difference for one runtime role.

    ``count`` is the number of objects that differ and ``statements`` are the
    ``GRANT`` and ``REVOKE`` statements that remove the difference.
    """

    role: str
    kind: str
    count: int
    statements: tuple[str, ...]


_ROLE_EXISTS = text("SELECT 1 FROM pg_roles WHERE rolname = :role")

_DEFAULT_ACL = text(
    """
    SELECT d.defaclobjtype AS objtype, a.privilege_type AS privilege
    FROM pg_default_acl AS d
    CROSS JOIN LATERAL aclexplode(d.defaclacl) AS a
    WHERE d.defaclrole = (SELECT oid FROM pg_roles WHERE rolname = current_user)
      AND d.defaclnamespace = 'public'::regnamespace
      AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :role)
    """
)

_NOT_AN_EXTENSION_MEMBER = """
      AND NOT EXISTS (
        SELECT 1 FROM pg_depend AS d
        WHERE d.classid = '{catalog}'::regclass AND d.objid = {alias}.oid
          AND d.deptype = 'e')
"""

_RELATIONS = text(
    """
    SELECT c.relname AS name, c.relkind AS kind,
           coalesce((
             SELECT array_agg(DISTINCT a.privilege_type)
             FROM aclexplode(coalesce(
               c.relacl,
               acldefault(
                 (CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END)::"char", c.relowner)
             )) AS a
             WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :role)
           ), ARRAY[]::text[]) AS held
    FROM pg_class AS c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
      AND c.relkind IN ('r', 'p', 'v', 'S')
    """
    + _NOT_AN_EXTENSION_MEMBER.format(catalog="pg_class", alias="c")
    + " ORDER BY c.relname"
)

_TRIGGERS = text(
    """
    SELECT c.relname AS table_name, t.tgname AS trigger_name, t.tgenabled AS enabled
    FROM pg_trigger AS t
    JOIN pg_class AS c ON c.oid = t.tgrelid
    WHERE NOT t.tgisinternal AND c.relnamespace = 'public'::regnamespace
    """
)

_TABLES = text(
    """
    SELECT c.relname
    FROM pg_class AS c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
      AND c.relkind IN ('r', 'p')
    """
)

# ``tgenabled`` of a trigger that fires in an ordinary session: enabled
# (``O``) or enabled always (``A``). ``D`` is disabled and ``R`` fires only in
# a replica session.
_FIRING = frozenset({"O", "A"})

_COLUMNS = text(
    """
    SELECT c.relname AS table_name, a.attname AS column_name, x.privilege_type AS privilege
    FROM pg_class AS c
    JOIN pg_attribute AS a
      ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
         AND a.attacl IS NOT NULL
    CROSS JOIN LATERAL aclexplode(a.attacl) AS x
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
      AND c.relkind IN ('r', 'p')
      AND x.grantee = (SELECT oid FROM pg_roles WHERE rolname = :role)
    """
    + _NOT_AN_EXTENSION_MEMBER.format(catalog="pg_class", alias="c")
)

_FUNCTIONS = text(
    """
    SELECT quote_ident(n.nspname) || '.' || quote_ident(p.proname)
             || '(' || pg_get_function_identity_arguments(p.oid) || ')' AS signature,
           EXISTS (
             SELECT 1 FROM pg_constraint AS k
             JOIN pg_depend AS d
               ON d.classid = 'pg_constraint'::regclass AND d.objid = k.oid
                  AND d.refclassid = 'pg_proc'::regclass
             WHERE k.contype = 'c' AND d.refobjid = p.oid
           ) AS is_check,
           EXISTS (
             SELECT 1
             FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
             WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :role)
               AND a.privilege_type = 'EXECUTE'
           ) AS held
    FROM pg_proc AS p
    JOIN pg_namespace AS n ON n.oid = p.pronamespace
    WHERE p.pronamespace = 'public'::regnamespace
      AND p.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
    """
    + _NOT_AN_EXTENSION_MEMBER.format(catalog="pg_proc", alias="p")
    + " ORDER BY 1"
)


def _qualified(name: str) -> str:
    return f"public.{_PREPARER.quote(name)}"


def _difference(
    held: set[str],
    expected: frozenset[str],
    grant: Callable[[str], str],
    revoke: Callable[[str], str],
) -> list[str]:
    statements: list[str] = []
    missing = sorted(expected - held)
    extra = sorted(held - expected)
    if missing:
        statements.append(grant(", ".join(missing)))
    if extra:
        statements.append(revoke(", ".join(extra)))
    return statements


def _protected_by(
    table: str, listed: tuple[str, ...], trigger: Callable[[str], str], names: set[str]
) -> bool:
    """Whether ``table`` is on ``listed`` or has the trigger the helper creates."""
    if table in listed:
        return True
    try:
        return trigger(table) in names
    except ValueError:
        # A name the helpers refuse was never protected by them.
        return False


def _default_gaps(conn: Connection, owner: str, role: str) -> list[GrantGap]:
    held: dict[str, set[str]] = defaultdict(set)
    for objtype, privilege in conn.execute(_DEFAULT_ACL, {"role": role}).all():
        held[objtype].add(privilege)
    owner_q = helpers.quote_identifier(owner, "owner role name")
    role_q = helpers.quote_identifier(role, "runtime role name")
    prefix = f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} IN SCHEMA public"
    gaps: list[GrantGap] = []
    for objtype, kind, noun, expected in (
        ("r", DEFAULT_TABLES, "TABLES", frozenset(helpers.TABLE_DEFAULT_PRIVILEGES)),
        (
            "S",
            DEFAULT_SEQUENCES,
            "SEQUENCES",
            frozenset(helpers.SEQUENCE_DEFAULT_PRIVILEGES),
        ),
    ):
        statements = _difference(
            held[objtype],
            expected,
            lambda privileges, noun=noun: (
                f"{prefix} GRANT {privileges} ON {noun} TO {role_q}"
            ),
            lambda privileges, noun=noun: (
                f"{prefix} REVOKE {privileges} ON {noun} FROM {role_q}"
            ),
        )
        if statements:
            gaps.append(GrantGap(role, kind, 1, tuple(statements)))
    return gaps


def _relation_gaps(
    conn: Connection, role: str, role_q: str
) -> tuple[list[GrantGap], set[str]]:
    """The relation and column gaps, and the tables whose columns are expected."""
    triggers: dict[str, set[str]] = defaultdict(set)
    for table, trigger, _enabled in conn.execute(_TRIGGERS).all():
        triggers[table].add(trigger)

    statements: list[str] = []
    differing = 0
    tables: set[str] = set()
    for name, kind, held in conn.execute(_RELATIONS, {"role": role}).all():
        if kind in ("r", "p"):
            tables.add(name)
        if name == "alembic_version":
            expected = frozenset(helpers.ALEMBIC_VERSION_PRIVILEGES)
        else:
            expected = helpers.expected_relation_privileges(
                kind,
                append_only=_protected_by(
                    name,
                    helpers.APPEND_ONLY_TABLES,
                    helpers.append_only_trigger,
                    triggers[name],
                ),
                delete_guarded=_protected_by(
                    name,
                    helpers.DELETE_GUARDED_TABLES,
                    helpers.delete_guard_trigger,
                    triggers[name],
                ),
            )
        noun = "SEQUENCE" if kind == "S" else "TABLE"
        target = f"{noun} {_qualified(name)}"
        difference = _difference(
            set(held),
            expected,
            lambda privileges, target=target: (
                f"GRANT {privileges} ON {target} TO {role_q}"
            ),
            lambda privileges, target=target: (
                f"REVOKE {privileges} ON {target} FROM {role_q}"
            ),
        )
        if difference:
            differing += 1
            statements.extend(difference)
    gaps: list[GrantGap] = []
    if statements:
        gaps.append(GrantGap(role, RELATIONS, differing, tuple(statements)))
    return gaps, tables


def _column_gaps(
    conn: Connection, role: str, role_q: str, tables: set[str]
) -> list[GrantGap]:
    held: dict[tuple[str, str], set[str]] = defaultdict(set)
    for table, column, privilege in conn.execute(_COLUMNS, {"role": role}).all():
        held[(table, privilege)].add(column)
    expected: dict[tuple[str, str], set[str]] = {
        (table, "UPDATE"): set(columns)
        for table, columns in helpers.APPEND_ONLY_UPDATE_COLUMNS.items()
        if table in tables
    }
    statements: list[str] = []
    differing: set[str] = set()
    for table, privilege in sorted(held.keys() | expected.keys()):
        have = held.get((table, privilege), set())
        want = expected.get((table, privilege), set())
        target = _qualified(table)
        for verb, columns, direction in (
            ("GRANT", want - have, "TO"),
            ("REVOKE", have - want, "FROM"),
        ):
            if columns:
                column_list = ", ".join(
                    _PREPARER.quote(column) for column in sorted(columns)
                )
                statements.append(
                    f"{verb} {privilege} ({column_list}) ON TABLE {target} "
                    f"{direction} {role_q}"
                )
                differing.add(table)
    if not statements:
        return []
    return [GrantGap(role, COLUMNS, len(differing), tuple(statements))]


def _function_gaps(conn: Connection, role: str, role_q: str) -> list[GrantGap]:
    statements: list[str] = []
    for signature, is_check, held in conn.execute(_FUNCTIONS, {"role": role}).all():
        if is_check and not held:
            statements.append(f"GRANT EXECUTE ON FUNCTION {signature} TO {role_q}")
        elif held and not is_check:
            statements.append(f"REVOKE EXECUTE ON FUNCTION {signature} FROM {role_q}")
    if not statements:
        return []
    return [GrantGap(role, FUNCTIONS, len(statements), tuple(statements))]


def _trigger_statement(table: str, trigger: str, state: str) -> str:
    table_q = _qualified(table)
    trigger_q = _PREPARER.quote(trigger)
    if state == "disabled":
        return f"ALTER TABLE {table_q} ENABLE TRIGGER {trigger_q}"
    row, _truncate = helpers.protection_triggers(table)
    if trigger != row:
        return (
            f"CREATE TRIGGER {trigger_q} BEFORE TRUNCATE ON {table_q} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION public.{helpers.REJECT_MUTATION_FUNCTION}()"
        )
    if table in helpers.DELETE_GUARDED_TABLES:
        event, function = "DELETE", helpers.REJECT_MUTATION_FUNCTION
    elif table in helpers.APPEND_ONLY_UPDATE_COLUMNS:
        event = "UPDATE OR DELETE"
        function = helpers.append_only_guard_function(table)
    else:
        event, function = "UPDATE OR DELETE", helpers.REJECT_MUTATION_FUNCTION
    return (
        f"CREATE TRIGGER {trigger_q} BEFORE {event} ON {table_q} "
        f"FOR EACH ROW EXECUTE FUNCTION public.{_PREPARER.quote(function)}()"
    )


def find_trigger_problems(conn: Connection) -> list[TriggerProblem]:
    """Every trigger of a listed table that is missing or does not fire.

    A listed table that does not exist is skipped: it holds no rows to protect.
    ``conn`` is the owner's connection.
    """
    present = {table for (table,) in conn.execute(_TABLES).all()}
    enabled = {
        (table, trigger): flag for table, trigger, flag in conn.execute(_TRIGGERS).all()
    }
    problems: list[TriggerProblem] = []
    for table in (*helpers.APPEND_ONLY_TABLES, *helpers.DELETE_GUARDED_TABLES):
        if table not in present:
            continue
        for trigger in helpers.protection_triggers(table):
            flag = enabled.get((table, trigger))
            if flag is None:
                state = "missing"
            elif flag not in _FIRING:
                state = "disabled"
            else:
                continue
            problems.append(
                TriggerProblem(
                    table, trigger, state, _trigger_statement(table, trigger, state)
                )
            )
    return problems


def find_gaps(conn: Connection) -> list[GrantGap]:
    """Every difference between a runtime role and what the baseline gives it.

    ``conn`` is the owner's connection. Raises ``RuntimeGrantsError`` when a
    runtime role does not exist.
    """
    owner = conn.execute(text("SELECT current_user")).scalar_one()
    gaps: list[GrantGap] = []
    for role in helpers.runtime_roles():
        if conn.execute(_ROLE_EXISTS, {"role": role}).first() is None:
            raise RuntimeGrantsError(f"runtime role {role!r} does not exist")
        role_q = helpers.quote_identifier(role, "runtime role name")
        gaps.extend(_default_gaps(conn, owner, role))
        relation_gaps, tables = _relation_gaps(conn, role, role_q)
        gaps.extend(relation_gaps)
        gaps.extend(_column_gaps(conn, role, role_q, tables))
        gaps.extend(_function_gaps(conn, role, role_q))
    return gaps


def verify_runtime_role_grants(conn: Connection) -> None:
    """Raise ``RuntimeGrantsError`` unless every runtime role holds its baseline grants.

    ``ProtectionTriggerError``, a ``RuntimeGrantsError``, comes first when a
    listed table lost a trigger. The message names each role and the kinds of
    difference, or each table and trigger, never a value.
    """
    problems = find_trigger_problems(conn)
    if problems:
        described = "; ".join(
            f"table {problem.table!r}: trigger {problem.trigger!r} is {problem.state}"
            for problem in problems
        )
        raise ProtectionTriggerError(
            f"an append-only or delete-guarded table is not protected by its triggers "
            f"({described}). The migrator does not change it: find out how the trigger "
            "was lost, print the statements with "
            "agent_director_db.runtime_grants.repair_statements, review them, run them "
            "as the owner and run the upgrade again "
            "(libs/db/README.md, 'A missing append-only trigger')"
        )
    gaps = find_gaps(conn)
    if not gaps:
        return
    by_role: dict[str, list[str]] = defaultdict(list)
    for gap in gaps:
        by_role[gap.role].append(f"{gap.kind} ({gap.count} differ)")
    described = "; ".join(
        f"role {role!r}: {', '.join(kinds)}" for role, kinds in by_role.items()
    )
    raise RuntimeGrantsError(
        f"a runtime role does not hold the privileges the baseline gives it ({described}); "
        "the role was probably dropped and created again. The migrator does not repair "
        "it: print the statements with agent_director_db.runtime_grants.repair_statements, "
        "review them, run them as the owner and run the upgrade again "
        "(libs/db/README.md, 'A recreated runtime role')"
    )


def repair_statements(conn: Connection) -> list[str]:
    """The statements that remove every difference.

    The trigger statements come first, then the ``GRANT`` and ``REVOKE``
    statements. They name each object that differs and no other, so an
    append-only table keeps the privileges it was never meant to give. Nothing
    is executed.
    """
    return [
        *(problem.statement for problem in find_trigger_problems(conn)),
        *(statement for gap in find_gaps(conn) for statement in gap.statements),
    ]

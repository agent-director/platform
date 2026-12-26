"""What the runtime and probe roles hold in ``public``, compared with what the baseline gives.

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
columns an append-only table may still update. A narrowed role (one whose
``RuntimeRole`` lists ``tables``) is held to something else: no default
privileges, no column privileges, and on each table, view or sequence exactly
the privileges its listing names, or none for an object it does not list. It is
checked like any runtime role for ``alembic_version`` and for ``EXECUTE`` on the
CHECK functions, and ``repair_statements`` never prints a column ``UPDATE`` for
it. The listing carries no revision per privilege, so the check holds the role to
it as it stands, and changing a released role's listing needs a revision per
privilege first (``RuntimeRole``).

The tables the helpers protect are the ones listed in ``APPEND_ONLY_TABLES`` and
``DELETE_GUARDED_TABLES``, whichever triggers they still have, and a table made
append-only or delete-guarded outside those lists counts as protected while it
has the trigger the helper creates. Every entry of those lists names the revision
that introduced it, and before a pending revision is applied only the entries of
the applied ones count.

The privileges only restrict what a runtime role may ask for; the triggers
refuse the rest. ``verify_runtime_role_grants`` therefore also refuses a listed
table whose row or ``TRUNCATE`` trigger is missing or disabled, with
``ProtectionTriggerError``, and ``repair_statements`` prints the statements that
bring those triggers back.

The compared privileges are those granted to the role by name, in ``public``:
the default privileges of the owner, the privileges on tables, views and
sequences, column privileges and function ``EXECUTE``, each with its grant
option, which the baseline gives to nobody. Privileges the role
inherits through membership, grants to ``PUBLIC`` on the platform's objects,
materialized views and default ``EXECUTE`` grants are not compared. A
superuser or a member of a wider role is judged like any other.

The probe role, whose credential every worker holds, is compared in the same
way: it holds ``SELECT`` on ``alembic_version`` and nothing else.
"""

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field

from sqlalchemy import Connection, text
from sqlalchemy.dialects import postgresql

from agent_director_db.migrations import helpers

_PREPARER = postgresql.dialect().identifier_preparer

DEFAULT_TABLES = "default privileges on tables"
DEFAULT_SEQUENCES = "default privileges on sequences"
RELATIONS = "table, view and sequence privileges"
COLUMNS = "column privileges"
FUNCTIONS = "function privileges"

# The revisions whose entries of the ``helpers`` lists apply; ``None`` is all.
Revisions = Collection[str] | None


class RuntimeGrantsError(Exception):
    """A runtime role or the probe role does not hold what the baseline gives it."""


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
    """One kind of difference for one runtime role or the probe role.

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
    SELECT d.defaclobjtype AS objtype, a.privilege_type AS privilege,
           a.is_grantable AS grantable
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
           coalesce(acl.held, ARRAY[]::text[]) AS held,
           coalesce(acl.grantable, ARRAY[]::text[]) AS grantable
    FROM pg_class AS c
    CROSS JOIN LATERAL (
      SELECT array_agg(DISTINCT a.privilege_type) AS held,
             array_agg(DISTINCT a.privilege_type) FILTER (WHERE a.is_grantable)
               AS grantable
      FROM aclexplode(coalesce(
        c.relacl,
        acldefault(
          (CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END)::"char", c.relowner)
      )) AS a
      WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :role)
    ) AS acl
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
    SELECT c.relname AS table_name, a.attname AS column_name,
           x.privilege_type AS privilege, x.is_grantable AS grantable
    FROM pg_class AS c
    JOIN pg_attribute AS a
      ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
         AND a.attacl IS NOT NULL
    CROSS JOIN LATERAL aclexplode(a.attacl) AS x
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
      AND c.relkind IN ('r', 'p', 'v')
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
           coalesce(acl.held, false) AS held,
           coalesce(acl.grantable, false) AS grantable
    FROM pg_proc AS p
    JOIN pg_namespace AS n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL (
      SELECT count(*) > 0 AS held, bool_or(a.is_grantable) AS grantable
      FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
      WHERE a.grantee = (SELECT oid FROM pg_roles WHERE rolname = :role)
        AND a.privilege_type = 'EXECUTE'
    ) AS acl
    WHERE p.pronamespace = 'public'::regnamespace
      AND p.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
    """
    + _NOT_AN_EXTENSION_MEMBER.format(catalog="pg_proc", alias="p")
    + " ORDER BY 1"
)


def _qualified(name: str) -> str:
    return f"public.{_PREPARER.quote(name)}"


@dataclass(frozen=True)
class _Role:
    """A checked role. ``runtime`` is false for the probe role and for a runtime
    role that no applied revision has introduced (``pending``). ``tables`` is the
    listing of a narrowed runtime role and ``None`` for every other role."""

    name: str
    runtime: bool
    pending: bool = False
    tables: Mapping[str, tuple[str, ...]] | None = field(default=None, hash=False)

    @property
    def quoted(self) -> str:
        return helpers.quote_identifier(self.name, "runtime or probe role name")

    @property
    def wide(self) -> bool:
        """Whether the role gets what the default privileges and the views give."""
        return self.runtime and self.tables is None

    def expects(self, runtime_privileges: Iterable[str]) -> frozenset[str]:
        """``runtime_privileges`` for a runtime role, nothing for another one."""
        return frozenset(runtime_privileges) if self.runtime else frozenset()

    def expects_wide(self, wide_privileges: Iterable[str]) -> frozenset[str]:
        """``wide_privileges`` for a wide runtime role, nothing for another one."""
        return frozenset(wide_privileges) if self.wide else frozenset()


def _difference(
    held: set[str],
    grantable: set[str],
    expected: frozenset[str],
    target: str,
    role: _Role,
    *,
    prefix: str = "",
) -> list[str]:
    """The statements that turn ``held`` into ``expected``, without a grant option.

    ``target`` is what follows ``ON``. A revoke of a grantable privilege says
    ``CASCADE``: what the role passed on with it depends on it, and PostgreSQL
    refuses the revoke otherwise.
    """
    statements: list[str] = []
    extra = held - expected
    for verb, privileges, end in (
        ("GRANT", expected - held, f"TO {role.quoted}"),
        ("REVOKE", extra - grantable, f"FROM {role.quoted}"),
        ("REVOKE", extra & grantable, f"FROM {role.quoted} CASCADE"),
        (
            "REVOKE GRANT OPTION FOR",
            expected & grantable,
            f"FROM {role.quoted} CASCADE",
        ),
    ):
        if privileges:
            listed = ", ".join(sorted(privileges))
            statements.append(f"{prefix}{verb} {listed} ON {target} {end}")
    return statements


def _protected_by(
    table: str, listed: Collection[str], trigger: Callable[[str], str], names: set[str]
) -> bool:
    """Whether ``table`` is on ``listed`` or has the trigger the helper creates."""
    if table in listed:
        return True
    try:
        return trigger(table) in names
    except ValueError:
        # A name the helpers refuse was never protected by them.
        return False


def _default_gaps(conn: Connection, owner: str, role: _Role) -> list[GrantGap]:
    held: dict[str, set[str]] = defaultdict(set)
    options: dict[str, set[str]] = defaultdict(set)
    for objtype, privilege, grantable in conn.execute(
        _DEFAULT_ACL, {"role": role.name}
    ).all():
        held[objtype].add(privilege)
        if grantable:
            options[objtype].add(privilege)
    owner_q = helpers.quote_identifier(owner, "owner role name")
    prefix = f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} IN SCHEMA public "
    gaps: list[GrantGap] = []
    for objtype, kind, noun, expected in (
        ("r", DEFAULT_TABLES, "TABLES", helpers.TABLE_DEFAULT_PRIVILEGES),
        ("S", DEFAULT_SEQUENCES, "SEQUENCES", helpers.SEQUENCE_DEFAULT_PRIVILEGES),
    ):
        statements = _difference(
            held[objtype],
            options[objtype],
            role.expects_wide(expected),
            noun,
            role,
            prefix=prefix,
        )
        if statements:
            gaps.append(GrantGap(role.name, kind, 1, tuple(statements)))
    return gaps


def _column_list(columns: Iterable[str]) -> str:
    return ", ".join(_PREPARER.quote(column) for column in sorted(columns))


def _relation_gaps(
    conn: Connection, role: _Role, revisions: Revisions
) -> tuple[list[GrantGap], set[str]]:
    """The relation gaps, and the tables that exist."""
    triggers: dict[str, set[str]] = defaultdict(set)
    for table, trigger, _enabled in conn.execute(_TRIGGERS).all():
        triggers[table].add(trigger)

    statements: list[str] = []
    differing = 0
    tables: set[str] = set()
    for name, kind, held, grantable in conn.execute(
        _RELATIONS, {"role": role.name}
    ).all():
        if kind in ("r", "p"):
            tables.add(name)
        if name == "alembic_version":
            expected = frozenset(helpers.ALEMBIC_VERSION_PRIVILEGES)
            if role.pending:
                # The next upgrade grants it before the check; nothing else is owed.
                expected &= set(held)
        elif role.tables is not None:
            expected = frozenset(role.tables.get(name, ()))
        else:
            expected = role.expects(
                helpers.expected_relation_privileges(
                    kind,
                    append_only=_protected_by(
                        name,
                        helpers.append_only_tables(revisions),
                        helpers.append_only_trigger,
                        triggers[name],
                    ),
                    delete_guarded=_protected_by(
                        name,
                        helpers.delete_guarded_tables(revisions),
                        helpers.delete_guard_trigger,
                        triggers[name],
                    ),
                )
            )
        noun = "SEQUENCE" if kind == "S" else "TABLE"
        target = f"{noun} {_qualified(name)}"
        difference = _difference(set(held), set(grantable), expected, target, role)
        if not difference:
            continue
        differing += 1
        statements.extend(difference)
        columns = helpers.update_columns(name, revisions)
        if role.wide and columns and "UPDATE" in set(held) - expected:
            # Revoking a table privilege revokes it on every column too, so the
            # expected column privileges of a wide role are granted again.
            statements.append(
                f"GRANT UPDATE ({_column_list(columns)}) ON {target} TO {role.quoted}"
            )
    gaps: list[GrantGap] = []
    if statements:
        gaps.append(GrantGap(role.name, RELATIONS, differing, tuple(statements)))
    return gaps, tables


def _column_gaps(
    conn: Connection, role: _Role, tables: set[str], revisions: Revisions
) -> list[GrantGap]:
    held: dict[tuple[str, str], set[str]] = defaultdict(set)
    options: dict[tuple[str, str], set[str]] = defaultdict(set)
    for table, column, privilege, grantable in conn.execute(
        _COLUMNS, {"role": role.name}
    ).all():
        held[(table, privilege)].add(column)
        if grantable:
            options[(table, privilege)].add(column)
    expected: dict[tuple[str, str], set[str]] = {
        (table, "UPDATE"): set(columns)
        for table in helpers.APPEND_ONLY_UPDATE_COLUMNS
        if role.wide
        and table in tables
        and (columns := helpers.update_columns(table, revisions))
    }
    statements: list[str] = []
    differing: set[str] = set()
    for table, privilege in sorted(held.keys() | expected.keys()):
        have = held.get((table, privilege), set())
        want = expected.get((table, privilege), set())
        option = options.get((table, privilege), set())
        extra = have - want
        for verb, columns, end in (
            ("GRANT", want - have, f"TO {role.quoted}"),
            ("REVOKE", extra - option, f"FROM {role.quoted}"),
            ("REVOKE", extra & option, f"FROM {role.quoted} CASCADE"),
            (
                "REVOKE GRANT OPTION FOR",
                want & option,
                f"FROM {role.quoted} CASCADE",
            ),
        ):
            if columns:
                statements.append(
                    f"{verb} {privilege} ({_column_list(columns)}) ON TABLE "
                    f"{_qualified(table)} {end}"
                )
                differing.add(table)
    if not statements:
        return []
    return [GrantGap(role.name, COLUMNS, len(differing), tuple(statements))]


def _function_gaps(conn: Connection, role: _Role) -> list[GrantGap]:
    statements: list[str] = []
    differing = 0
    for signature, is_check, held, grantable in conn.execute(
        _FUNCTIONS, {"role": role.name}
    ).all():
        difference = _difference(
            {"EXECUTE"} if held else set(),
            {"EXECUTE"} if grantable else set(),
            role.expects(["EXECUTE"] if is_check else []),
            f"FUNCTION {signature}",
            role,
        )
        if difference:
            differing += 1
            statements.extend(difference)
    if not statements:
        return []
    return [GrantGap(role.name, FUNCTIONS, differing, tuple(statements))]


def _trigger_statement(
    table: str, trigger: str, state: str, revisions: Revisions
) -> str:
    table_q = _qualified(table)
    trigger_q = _PREPARER.quote(trigger)
    if state == "disabled":
        return f"ALTER TABLE {table_q} ENABLE TRIGGER {trigger_q}"
    row, _truncate = helpers.protection_triggers(table, revisions)
    if trigger != row:
        return (
            f"CREATE TRIGGER {trigger_q} BEFORE TRUNCATE ON {table_q} "
            f"FOR EACH STATEMENT EXECUTE FUNCTION public.{helpers.REJECT_MUTATION_FUNCTION}()"
        )
    if table not in helpers.append_only_tables(revisions):
        event, function = "DELETE", helpers.REJECT_MUTATION_FUNCTION
    elif helpers.update_columns(table, revisions):
        event = "UPDATE OR DELETE"
        function = helpers.append_only_guard_function(table)
    else:
        event, function = "UPDATE OR DELETE", helpers.REJECT_MUTATION_FUNCTION
    return (
        f"CREATE TRIGGER {trigger_q} BEFORE {event} ON {table_q} "
        f"FOR EACH ROW EXECUTE FUNCTION public.{_PREPARER.quote(function)}()"
    )


def find_trigger_problems(
    conn: Connection, revisions: Revisions = None
) -> list[TriggerProblem]:
    """Every trigger of a listed table that is missing or does not fire.

    A listed table that does not exist is skipped: it holds no rows to protect.
    ``conn`` is the owner's connection. ``revisions`` limits the lists to what
    those revisions introduced.
    """
    present = {table for (table,) in conn.execute(_TABLES).all()}
    enabled = {
        (table, trigger): flag for table, trigger, flag in conn.execute(_TRIGGERS).all()
    }
    problems: list[TriggerProblem] = []
    # A table on both lists is checked once, as append-only.
    for table in dict.fromkeys(
        (
            *helpers.append_only_tables(revisions),
            *helpers.delete_guarded_tables(revisions),
        )
    ):
        if table not in present:
            continue
        for trigger in helpers.protection_triggers(table, revisions):
            flag = enabled.get((table, trigger))
            if flag is None:
                state = "missing"
            elif flag not in _FIRING:
                state = "disabled"
            else:
                continue
            problems.append(
                TriggerProblem(
                    table,
                    trigger,
                    state,
                    _trigger_statement(table, trigger, state, revisions),
                )
            )
    return problems


def find_gaps(conn: Connection, revisions: Revisions = None) -> list[GrantGap]:
    """Every difference between a runtime role or the probe role and the baseline.

    ``conn`` is the owner's connection. ``revisions`` limits the roles, protected
    tables and updatable columns to what those revisions introduced. A runtime
    role that a later revision introduces may exist already; it is held to what
    the probe role gets, because only its own revision gives it more. Raises
    ``RuntimeGrantsError`` when one of the other roles does not exist.
    """
    owner = conn.execute(text("SELECT current_user")).scalar_one()
    gaps: list[GrantGap] = []
    introduced = helpers.runtime_roles(revisions)
    pending = [name for name in helpers.runtime_roles() if name not in introduced]
    narrowed = helpers.narrowed_runtime_roles(revisions)
    roles = [
        *(_Role(name, runtime=True, tables=narrowed.get(name)) for name in introduced),
        _Role(helpers.probe_role(), runtime=False),
        *(_Role(name, runtime=False, pending=True) for name in pending),
    ]
    for role in roles:
        if conn.execute(_ROLE_EXISTS, {"role": role.name}).first() is None:
            if role.pending:
                continue
            kind = "runtime" if role.runtime else "probe"
            raise RuntimeGrantsError(f"{kind} role {role.name!r} does not exist")
        gaps.extend(_default_gaps(conn, owner, role))
        relation_gaps, tables = _relation_gaps(conn, role, revisions)
        gaps.extend(relation_gaps)
        gaps.extend(_column_gaps(conn, role, tables, revisions))
        gaps.extend(_function_gaps(conn, role))
    return gaps


def verify_runtime_role_grants(conn: Connection, revisions: Revisions = None) -> None:
    """Raise ``RuntimeGrantsError`` unless every runtime role and the probe role hold
    exactly their baseline grants.

    ``ProtectionTriggerError``, a ``RuntimeGrantsError``, comes first when a
    listed table lost a trigger. The message names each role and the kinds of
    difference, or each table and trigger, never a value.

    ``revisions`` are the revisions the database holds. The runner passes them
    before it applies a pending one, so an entry the release adds is not held
    against a database that has not got it yet. Without them every entry counts.
    """
    problems = find_trigger_problems(conn, revisions)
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
    gaps = find_gaps(conn, revisions)
    if not gaps:
        return
    by_role: dict[str, list[str]] = defaultdict(list)
    for gap in gaps:
        by_role[gap.role].append(f"{gap.kind} ({gap.count} differ)")
    described = "; ".join(
        f"role {role!r}: {', '.join(kinds)}" for role, kinds in by_role.items()
    )
    subject = (
        "a runtime role"
        if set(by_role) & set(helpers.runtime_roles())
        else ("the probe role")
    )
    raise RuntimeGrantsError(
        f"{subject} does not hold the privileges the baseline gives it ({described}); "
        "the role was dropped and created again, or a privilege was granted or revoked "
        "by hand. The migrator does not repair it: print the statements with agent_director_db.runtime_grants.repair_statements, "
        "review them, run them as the owner and run the upgrade again "
        "(libs/db/README.md, 'A recreated runtime role')"
    )


def repair_statements(conn: Connection, revisions: Revisions = None) -> list[str]:
    """The statements that remove every difference.

    The trigger statements come first, then the ``GRANT`` and ``REVOKE``
    statements. They name each object that differs and no other, so an
    append-only table never gives a privilege it was not meant to give. Run
    in order, they leave no difference, with one exception: a privilege that a
    role passed on through a grant option goes with that option (``CASCADE``), and
    if another checked role is owed it, the next call prints its ``GRANT``.
    Nothing is executed.

    ``revisions`` defaults to the revisions the database holds, so an image that
    is newer than the database prints nothing a pending revision will do itself.
    """
    if revisions is None:
        from agent_director_db import migrate

        revisions = migrate.stored_revisions(conn)
    return [
        *(problem.statement for problem in find_trigger_problems(conn, revisions)),
        *(
            statement
            for gap in find_gaps(conn, revisions)
            for statement in gap.statements
        ),
    ]

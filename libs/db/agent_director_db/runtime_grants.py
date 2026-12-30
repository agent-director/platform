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
privileges, and on each table, view or sequence exactly the privileges its
per-revision ``tables`` listings name for the applied revisions, on the whole
table or on the columns they name, or none for an object or a column they do
not list. It is checked like any runtime role for ``alembic_version`` and for
``EXECUTE`` on the CHECK functions.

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
option, which the baseline gives to nobody. What a role holds is the union over
all grantors. The wide role is compared in nothing else, and not on extension
members, materialized views or foreign tables of the owner. A superuser or a
member of a wider role is judged like any other; what a wide role inherits
through membership, grants to ``PUBLIC``, objects another role owns, extension
members and default privileges outside ``public`` are not compared for it.

The probe role, whose credential every worker holds, is compared in the same
way: it holds ``SELECT`` on ``alembic_version`` and nothing else. A narrowed
role, the probe role and a runtime role that no applied revision has introduced
(the checked roles) are also held to what no grant by their name shows,
extension members, materialized views and foreign tables included (the kinds of
the relation, column and function privileges cover them). Each of these is a
kind of difference of its own:

- ``PUBLIC``, reported once under that name: a privilege on a relation, column,
  sequence or function of ``public`` that is not an extension member, whoever
  owns it (a function whose ACL is unset is executable by ``PUBLIC``), the
  default privileges of the owner granted to ``PUBLIC``, any privilege on the
  database, any on the schema ``public`` but ``USAGE``, and a parameter it may
  set;
- membership of the role in any role;
- ownership by the role of any object of the database, or of the database,
  apart from large objects and default privilege entries, which a login can
  create without a privilege and which reach no platform data;
- the attributes ``SUPERUSER``, ``BYPASSRLS``, ``CREATEROLE``, ``CREATEDB`` and
  ``REPLICATION``;
- a startup setting of ``session_replication_role`` other than ``origin`` that
  applies to the role in this database, because ``replica`` switches triggers
  off;
- the database and the schema ``public``: ``CONNECT`` and ``USAGE`` and nothing
  else, without a grant option. A role of a later revision may lack the two;
- a privilege of the role on an object of ``public`` that another role owns, an
  extension member included, and on a database that another role owns;
- default privileges of the owner that are not limited to a schema, for tables,
  sequences or functions, granted to the role, and default privileges on
  functions in ``public`` granted to the role;
- every other ACL that names the role, from ``pg_shdepend``: other schemas and
  what they hold, ``pg_catalog``, types, languages, foreign servers and
  wrappers, parameters, tablespaces and the owner's default privileges for
  another schema or other objects. Large objects and default privileges of a
  role other than the owner are left out: any login creates them and can name
  the role in them.

A CHECK function that is an extension member is expected for nobody, because
the migrator grants ``EXECUTE`` on the others only.

``repair_statements`` prints the ``REVOKE`` of what the owner can revoke: the
part of a privilege or grant option on an object the owner owns that the owner
granted (an owner's ``REVOKE`` removes only its own grants), what a checked role
holds on the database or the schema ``public`` beyond ``CONNECT`` and ``USAGE``
(and the ``GRANT`` of those two when it lacks one), and the owner's default
privileges. A routine is named with every type outside ``pg_catalog``
qualified, whatever the ``search_path``. What another role granted is reported
as "privileges that another role granted" without a statement; most of it goes
with the grant option it came from when the printed statements have run.
Membership, ownership, attributes, settings, a grant that no other query
compares and an object of another role print nothing either. No kind mixes
printable and unprintable objects: the error names the role and the kind, and
the rest is removed by a superuser or by the role that owns or granted it.
"""

from collections import defaultdict
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, field

from sqlalchemy import Connection, text
from sqlalchemy.dialects import postgresql

from agent_director_db.migrations import helpers

# The statements are printed, not bound: a ``%`` in a name must stay single.
_PREPARER = postgresql.dialect(paramstyle="named").identifier_preparer

DEFAULT_TABLES = "default privileges on tables"
DEFAULT_SEQUENCES = "default privileges on sequences"
DEFAULT_FUNCTIONS = "default privileges on functions"
RELATIONS = "table, view and sequence privileges"
COLUMNS = "column privileges"
FUNCTIONS = "function privileges"
DATABASE = "database and schema privileges"
OTHER_OWNERS = "privileges on objects that another role owns"
OTHER_GRANTORS = "privileges that another role granted"
UNCOMPARED = "privileges outside what is compared one by one"
MEMBERSHIP = "membership in another role"
OWNERSHIP = "ownership of objects"
ATTRIBUTES = "role attributes"
SETTINGS = "settings that can switch off triggers"
MISSING_TABLES = "missing listed tables"
PUBLIC = "PUBLIC"

# The order of the kinds in the gaps, and so of the statements: the default
# privileges first, then the column statements before the table statements (a
# table ``REVOKE`` without ``CASCADE`` is refused while a column privilege of that
# kind was passed on, and the column statement takes the grant option with its
# dependents), and what has no statement last.
_KIND_ORDER = (
    DEFAULT_TABLES,
    DEFAULT_SEQUENCES,
    DEFAULT_FUNCTIONS,
    COLUMNS,
    RELATIONS,
    FUNCTIONS,
    DATABASE,
    OTHER_OWNERS,
    OTHER_GRANTORS,
    MEMBERSHIP,
    OWNERSHIP,
    ATTRIBUTES,
    SETTINGS,
    UNCOMPARED,
    MISSING_TABLES,
)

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
    """One kind of difference for one runtime role, the probe role or ``PUBLIC``.

    ``count`` is the number of objects that differ and ``statements`` are the
    ``GRANT`` and ``REVOKE`` statements the owner can run for it. They are empty
    when the owner cannot remove the difference: membership, ownership, role
    attributes, settings, a grant that no other query compares, a privilege on
    an object that another role owns and a privilege that another role granted.
    """

    role: str
    kind: str
    count: int
    statements: tuple[str, ...]


_ROLE_EXISTS = text("SELECT 1 FROM pg_roles WHERE rolname = :role")

# The queries below take ``:role``, the name of a checked role. ``NULL`` stands for
# ``PUBLIC``, whose oid in an ACL is 0.
_GRANTEE = "coalesce((SELECT oid FROM pg_roles WHERE rolname = :role), 0::oid)"
_NOT_OWNED_BY_THE_ROLE = (
    "IS DISTINCT FROM (SELECT oid FROM pg_roles WHERE rolname = :role)"
)
_OWNER = "(SELECT oid FROM pg_roles WHERE rolname = current_user)"
_OWNED_BY_THE_OWNER = f"= {_OWNER}"


def _by_grantor(item: str, owner: str = _OWNER) -> str:
    """Four arrays of ``item`` out of the ACL entries ``a``: those the owner granted
    and the part of them with a grant option, then the same for any other grantor.
    An owner's ``REVOKE`` removes only the entries the owner granted. ``owner`` is
    the role the entries of the owner name as grantor: the owner who runs the
    migrator, or the role that owns the object the ACL belongs to."""
    return ", ".join(
        f"coalesce(array_agg(DISTINCT {item}) FILTER (WHERE a.grantor {grantor}"
        f"{' AND a.is_grantable' if option else ''}), ARRAY[]::text[]) AS {name}"
        for grantor, option, name in (
            (f"= {owner}", False, "own"),
            (f"= {owner}", True, "own_option"),
            (f"<> {owner}", False, "other"),
            (f"<> {owner}", True, "other_option"),
        )
    )


_DEFAULT_ACL = text(
    f"""
    SELECT d.defaclobjtype AS objtype, d.defaclnamespace = 0 AS everywhere,
           a.privilege_type AS privilege, a.is_grantable AS grantable
    FROM pg_default_acl AS d
    CROSS JOIN LATERAL aclexplode(d.defaclacl) AS a
    WHERE d.defaclrole {_OWNED_BY_THE_OWNER}
      AND (d.defaclnamespace = 0 OR d.defaclnamespace = 'public'::regnamespace)
      AND d.defaclobjtype IN ('r', 'S', 'f')
      AND a.grantee = {_GRANTEE}
    """
)

_MEMBERSHIPS = text(
    """
    SELECT roleid FROM pg_auth_members
    WHERE member = (SELECT oid FROM pg_roles WHERE rolname = :role)
    """
)

# Every object of the database that the role owns, from the shared dependencies
# of kind ``o``, which every class of object records, and the database itself.
# Large objects and default privilege entries are left out: any login can create
# them with no privilege, and neither reaches platform data.
_OWNED_OBJECTS = text(
    """
    SELECT d.classid, d.objid
    FROM pg_shdepend AS d
    CROSS JOIN (
      SELECT oid FROM pg_database WHERE datname = current_database()
    ) AS db
    WHERE d.refclassid = 'pg_authid'::regclass
      AND d.refobjid = (SELECT oid FROM pg_roles WHERE rolname = :role)
      AND d.deptype = 'o'
      AND d.classid NOT IN ('pg_largeobject'::regclass, 'pg_default_acl'::regclass)
      AND (
        d.dbid = db.oid
        OR (d.classid = 'pg_database'::regclass AND d.objid = db.oid))
    """
)

# ``:skip_extensions`` is true for ``PUBLIC`` and the wide role, which are not held
# to the members of an extension (Spilo grants some of them to ``PUBLIC``). A
# narrowed, probe or pending role is: a grant to it by name on a member counts.
_NOT_AN_EXTENSION_MEMBER = """
      AND (NOT :skip_extensions OR NOT EXISTS (
        SELECT 1 FROM pg_depend AS d
        WHERE d.classid = '{catalog}'::regclass AND d.objid = {alias}.oid
          AND d.deptype = 'e'))
"""

# The privileges on the database and on the schema public. ``owned`` says whether the
# owner can revoke them: it owns the database, or it has the privileges of the role
# that owns the schema (``pg_database_owner`` for ``public``), whose entries then
# name that role as grantor, as the owner's own grants do.
_DATABASE_ACL = text(
    f"""
    SELECT quote_ident(d.datname) AS name,
           d.datdba {_OWNED_BY_THE_OWNER} AS owned,
           acl.own, acl.own_option, acl.other, acl.other_option
    FROM pg_database AS d
    CROSS JOIN LATERAL (
      SELECT {_by_grantor("a.privilege_type")}
      FROM aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) AS a
      WHERE a.grantee = {_GRANTEE}
    ) AS acl
    WHERE d.datname = current_database()
      AND d.datdba {_NOT_OWNED_BY_THE_ROLE}
    """
)

_SCHEMA_ACL = text(
    f"""
    SELECT quote_ident(n.nspname) AS name,
           pg_has_role(current_user, n.nspowner, 'USAGE') AS owned,
           acl.own, acl.own_option, acl.other, acl.other_option
    FROM pg_namespace AS n
    CROSS JOIN LATERAL (
      SELECT {_by_grantor("a.privilege_type", "n.nspowner")}
      FROM aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) AS a
      WHERE a.grantee = {_GRANTEE}
    ) AS acl
    WHERE n.nspname = 'public'
      AND n.nspowner {_NOT_OWNED_BY_THE_ROLE}
    """
)

_ATTRIBUTES_QUERY = text(
    """
    SELECT a.name
    FROM pg_roles AS r
    CROSS JOIN LATERAL (VALUES
      ('SUPERUSER', r.rolsuper), ('BYPASSRLS', r.rolbypassrls),
      ('CREATEROLE', r.rolcreaterole), ('CREATEDB', r.rolcreatedb),
      ('REPLICATION', r.rolreplication)
    ) AS a(name, held)
    WHERE r.rolname = :role AND a.held
    """
)

# A startup setting of ``session_replication_role`` that applies to the role in this
# database: for the role or for every role (``setrole`` 0), in this database or in
# every database (``setdatabase`` 0). ``origin`` leaves every trigger on.
_SETTINGS_QUERY = text(
    """
    SELECT s.setdatabase, s.setrole
    FROM pg_db_role_setting AS s
    CROSS JOIN LATERAL unnest(s.setconfig) AS c
    WHERE s.setrole IN (0, (SELECT oid FROM pg_roles WHERE rolname = :role))
      AND s.setdatabase IN (
        0, (SELECT oid FROM pg_database WHERE datname = current_database()))
      AND split_part(c, '=', 1) = 'session_replication_role'
      AND lower(split_part(c, '=', 2)) <> 'origin'
    """
)

# Every ACL that names the role, on every class of object, from ``pg_shdepend``
# (``deptype`` ``a``; ``PUBLIC`` is not recorded there). Local objects have this
# database as ``dbid``; the shared ones that count have 0: tablespaces and
# parameters. What the other queries compare is left out: relations, columns and
# routines of ``public``, the schema ``public`` and the default privileges of the
# owner that they read. Large objects and default privilege entries of any role other
# than the owner are left out because any login creates them and can name the role in
# them.
_UNCOMPARED_ACLS = text(
    f"""
    SELECT d.classid::regclass::text AS class, d.objid, d.objsubid
    FROM pg_shdepend AS d
    CROSS JOIN (
      SELECT oid FROM pg_database WHERE datname = current_database()
    ) AS db
    WHERE d.refclassid = 'pg_authid'::regclass
      AND d.refobjid = (SELECT oid FROM pg_roles WHERE rolname = :role)
      AND d.deptype = 'a'
      AND (
        d.dbid = db.oid
        OR (d.dbid = 0
            AND d.classid IN ('pg_tablespace'::regclass, 'pg_parameter_acl'::regclass)))
      AND NOT (d.classid = 'pg_largeobject'::regclass AND EXISTS (
        SELECT 1 FROM pg_largeobject_metadata AS l
        WHERE l.oid = d.objid AND l.lomowner <> {_OWNER}))
      AND NOT (d.classid = 'pg_namespace'::regclass
               AND d.objid = 'public'::regnamespace)
      AND NOT (d.classid = 'pg_class'::regclass AND EXISTS (
        SELECT 1 FROM pg_class AS c
        WHERE c.oid = d.objid AND c.relnamespace = 'public'::regnamespace
          AND c.relkind IN ('r', 'p', 'v', 'S', 'm', 'f')))
      AND NOT (d.classid = 'pg_proc'::regclass AND EXISTS (
        SELECT 1 FROM pg_proc AS p
        WHERE p.oid = d.objid AND p.pronamespace = 'public'::regnamespace))
      AND NOT (d.classid = 'pg_default_acl'::regclass AND EXISTS (
        SELECT 1 FROM pg_default_acl AS x
        WHERE x.oid = d.objid
          AND (x.defaclrole <> {_OWNER}
               OR (x.defaclobjtype IN ('r', 'S', 'f')
                   AND x.defaclnamespace IN (0, 'public'::regnamespace)))))
    """
)

# What ``PUBLIC`` may set: no shared dependency records it.
_PUBLIC_PARAMETERS = text(
    """
    SELECT p.oid
    FROM pg_parameter_acl AS p
    CROSS JOIN LATERAL aclexplode(p.paracl) AS a
    WHERE a.grantee = 0
    """
)

# Every relation of ``public`` that the role does not own, with whether the owner
# owns it. A wide role is compared on the relations the owner owns, apart from
# materialized views and foreign tables; the other roles and ``PUBLIC`` on all of
# them. Extension members: see above.
_RELATIONS = text(
    f"""
    SELECT c.relname AS name, c.relkind AS kind,
           c.relowner {_OWNED_BY_THE_OWNER} AS owned,
           acl.own, acl.own_option, acl.other, acl.other_option
    FROM pg_class AS c
    CROSS JOIN LATERAL (
      SELECT {_by_grantor("a.privilege_type")}
      FROM aclexplode(coalesce(
        c.relacl,
        acldefault(
          (CASE WHEN c.relkind = 'S' THEN 's' ELSE 'r' END)::"char", c.relowner)
      )) AS a
      WHERE a.grantee = {_GRANTEE}
    ) AS acl
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner {_NOT_OWNED_BY_THE_ROLE}
      AND c.relkind IN ('r', 'p', 'v', 'S', 'm', 'f')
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
    f"""
    SELECT c.relname
    FROM pg_class AS c
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner {_OWNED_BY_THE_OWNER}
      AND c.relkind IN ('r', 'p')
    """
)

# ``tgenabled`` of a trigger that fires in an ordinary session: enabled
# (``O``) or enabled always (``A``). ``D`` is disabled and ``R`` fires only in
# a replica session.
_FIRING = frozenset({"O", "A"})

_COLUMNS = text(
    f"""
    SELECT c.relname AS table_name, a.attname AS column_name, c.relkind AS kind,
           c.relowner {_OWNED_BY_THE_OWNER} AS owned,
           x.grantor {_OWNED_BY_THE_OWNER} AS by_owner,
           x.privilege_type AS privilege, x.is_grantable AS grantable
    FROM pg_class AS c
    JOIN pg_attribute AS a
      ON a.attrelid = c.oid AND a.attnum <> 0 AND NOT a.attisdropped
         AND a.attacl IS NOT NULL
    CROSS JOIN LATERAL aclexplode(a.attacl) AS x
    WHERE c.relnamespace = 'public'::regnamespace
      AND c.relowner {_NOT_OWNED_BY_THE_ROLE}
      AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
      AND x.grantee = {_GRANTEE}
    """
    + _NOT_AN_EXTENSION_MEMBER.format(catalog="pg_class", alias="c")
)

# The signature spells out the schema of every type outside ``pg_catalog``, so the
# statement names the same routine whatever the ``search_path`` of whoever runs it.
_FUNCTIONS = text(
    f"""
    SELECT quote_ident(n.nspname) || '.' || quote_ident(p.proname)
             || '(' || coalesce(args.list, '') || ')' AS signature,
           p.proowner {_OWNED_BY_THE_OWNER} AS owned,
           (EXISTS (
             SELECT 1 FROM pg_constraint AS k
             JOIN pg_depend AS d
               ON d.classid = 'pg_constraint'::regclass AND d.objid = k.oid
                  AND d.refclassid = 'pg_proc'::regclass
             WHERE k.contype = 'c' AND d.refobjid = p.oid
           ) AND NOT EXISTS (
             SELECT 1 FROM pg_depend AS e
             WHERE e.classid = 'pg_proc'::regclass AND e.objid = p.oid
               AND e.deptype = 'e'
           )) AS is_check,
           acl.own, acl.own_option, acl.other, acl.other_option
    FROM pg_proc AS p
    JOIN pg_namespace AS n ON n.oid = p.pronamespace
    CROSS JOIN LATERAL (
      SELECT string_agg(
        CASE WHEN p.prokind <> 'p' THEN ''
             WHEN p.proargmodes[a.n] = 'o' THEN 'OUT '
             WHEN p.proargmodes[a.n] = 'b' THEN 'INOUT '
             WHEN p.proargmodes[a.n] = 'v' THEN 'VARIADIC '
             ELSE 'IN ' END
        || CASE WHEN s.nspname = 'pg_catalog' THEN format_type(t.oid, NULL)
                ELSE quote_ident(s.nspname) || '.' || quote_ident(t.typname) END,
        ', ' ORDER BY a.n) AS list
      FROM unnest(coalesce(
        CASE WHEN p.prokind = 'p' THEN p.proallargtypes END, p.proargtypes::oid[]
      )) WITH ORDINALITY AS a(type, n)
      JOIN pg_type AS t ON t.oid = a.type
      JOIN pg_namespace AS s ON s.oid = t.typnamespace
    ) AS args
    CROSS JOIN LATERAL (
      SELECT {_by_grantor("a.privilege_type")}
      FROM aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
      WHERE a.grantee = {_GRANTEE}
        AND a.privilege_type = 'EXECUTE'
    ) AS acl
    WHERE p.pronamespace = 'public'::regnamespace
      AND p.proowner {_NOT_OWNED_BY_THE_ROLE}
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
    listing of a narrowed runtime role and ``None`` for every other role.
    ``PUBLIC`` is checked like a role, with ``public`` set; no query finds it by
    name."""

    name: str
    runtime: bool
    pending: bool = False
    tables: helpers.TableListing | None = None
    public: bool = False

    @property
    def quoted(self) -> str:
        if self.public:
            return PUBLIC
        return helpers.quote_identifier(self.name, "runtime or probe role name")

    @property
    def query_name(self) -> str | None:
        """The ``:role`` of the queries: ``None`` for ``PUBLIC``."""
        return None if self.public else self.name

    @property
    def params(self) -> dict[str, object]:
        """The binds of the queries that list objects."""
        return {"role": self.query_name, "skip_extensions": self.public or self.wide}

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


@dataclass
class _Held:
    """What a role holds on one object, as privileges or as the columns of one
    privilege, by who granted it: ``own`` is what the owner granted and
    ``own_option`` the part of it with a grant option, the others are for any
    other grantor. What the role holds is the union."""

    own: set[str] = field(default_factory=set)
    own_option: set[str] = field(default_factory=set)
    other: set[str] = field(default_factory=set)
    other_option: set[str] = field(default_factory=set)

    def add(self, item: str, *, by_owner: bool, grantable: bool) -> None:
        (self.own if by_owner else self.other).add(item)
        if grantable:
            (self.own_option if by_owner else self.other_option).add(item)


def _plan(
    held: _Held, expected: Collection[str], role: _Role
) -> tuple[list[tuple[str, set[str], str]], bool]:
    """The ``GRANT`` and ``REVOKE`` steps that turn ``held`` into ``expected``, and
    whether another grantor keeps something the owner cannot remove.

    Each step is the verb, the privileges or columns and what follows them. The
    owner's ``REVOKE`` removes only what the owner granted, so a revoke covers the
    owner's part of the extra privileges and grant options; the rest is the
    second result. A revoke of a grantable privilege says ``CASCADE``: what the
    role passed on with it depends on it, and PostgreSQL refuses the revoke
    otherwise.
    """
    wanted = set(expected)
    have = held.own | held.other
    extra = have - wanted
    steps = (
        ("GRANT", wanted - have, f"TO {role.quoted}"),
        ("REVOKE", (extra & held.own) - held.own_option, f"FROM {role.quoted}"),
        ("REVOKE", extra & held.own_option, f"FROM {role.quoted} CASCADE"),
        (
            "REVOKE GRANT OPTION FOR",
            wanted & held.own_option,
            f"FROM {role.quoted} CASCADE",
        ),
    )
    kept = bool((extra & held.other) | (wanted & held.other_option))
    return [step for step in steps if step[1]], kept


def _statements(
    steps: list[tuple[str, set[str], str]], target: str, prefix: str = ""
) -> list[str]:
    """The statements of ``_plan`` for one object; ``target`` follows ``ON``."""
    return [
        f"{prefix}{verb} {', '.join(sorted(items))} ON {target} {tail}"
        for verb, items, tail in steps
    ]


class _Findings:
    """The differences of one role, by kind: the objects and the statements."""

    def __init__(self, role: str) -> None:
        self.role = role
        self._objects: dict[str, set[object]] = defaultdict(set)
        self._statements: dict[str, list[str]] = defaultdict(list)

    def add(self, kind: str, obj: object, statements: Iterable[str] = ()) -> None:
        self._objects[kind].add(obj)
        self._statements[kind].extend(statements)

    def gaps(self) -> list[GrantGap]:
        return [
            GrantGap(
                self.role,
                kind,
                len(self._objects[kind]),
                tuple(self._statements[kind]),
            )
            for kind in _KIND_ORDER
            if self._objects[kind]
        ]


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


def _kind(role: _Role, kind: str, *, owned: bool, relkind: str = "") -> str | None:
    """The kind of difference a privilege on one object belongs to, or ``None``.

    ``kind`` is the kind of the privilege when the owner owns the object.
    ``owned`` says whether it does; ``relkind`` is the ``pg_class`` kind of a
    relation. The check of a wide role leaves out an object of another owner and a
    materialized view or foreign table (``None``). For every other role and for
    ``PUBLIC`` an object the owner does not own is ``OTHER_OWNERS``, whose
    statements are always empty, so no kind mixes objects the owner can revoke
    from and objects it cannot.
    """
    if role.wide:
        return kind if owned and relkind not in ("m", "f") else None
    return kind if owned else OTHER_OWNERS


def _default_gaps(conn: Connection, owner: str, role: _Role, found: _Findings) -> None:
    held: dict[tuple[str, bool], _Held] = defaultdict(_Held)
    for objtype, everywhere, privilege, grantable in conn.execute(
        _DEFAULT_ACL, {"role": role.query_name}
    ).all():
        # The wide role is compared on the default privileges of ``public`` for
        # tables and sequences only; it may hold more than the baseline elsewhere.
        if role.wide and (everywhere or objtype == "f"):
            continue
        # Only the owner defines them, so only the owner granted them.
        held[(objtype, everywhere)].add(privilege, by_owner=True, grantable=grantable)
    owner_q = helpers.quote_identifier(owner, "owner role name")
    for objtype, kind, noun, expected in (
        ("r", DEFAULT_TABLES, "TABLES", helpers.TABLE_DEFAULT_PRIVILEGES),
        ("S", DEFAULT_SEQUENCES, "SEQUENCES", helpers.SEQUENCE_DEFAULT_PRIVILEGES),
        ("f", DEFAULT_FUNCTIONS, "FUNCTIONS", ()),
    ):
        for everywhere in (False, True):
            # Default privileges that are not limited to a schema, and those of
            # functions, are expected to be held by nobody.
            scoped = frozenset() if everywhere else role.expects_wide(expected)
            steps, _ = _plan(held[(objtype, everywhere)], scoped, role)
            if steps:
                prefix = f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} " + (
                    "" if everywhere else "IN SCHEMA public "
                )
                found.add(kind, everywhere, _statements(steps, noun, prefix))


def _column_list(columns: Iterable[str]) -> str:
    return ", ".join(_PREPARER.quote(column) for column in sorted(columns))


def _expected_columns(
    role: _Role, table: str, revisions: Revisions
) -> dict[str, tuple[str, ...]]:
    """The columns of ``table`` that ``role`` is to hold each privilege on."""
    if role.tables is not None:
        return {
            entry.privilege: entry.columns
            for entry in role.tables.get(table, ())
            if isinstance(entry, helpers.ColumnPrivilege)
        }
    columns = helpers.update_columns(table, revisions) if role.wide else ()
    return {"UPDATE": columns} if columns else {}


def _held(
    owned: bool,
    own: list[str],
    own_option: list[str],
    other: list[str],
    other_option: list[str],
) -> _Held:
    """The ACL arrays of a query as ``_Held``. On an object the owner does not own
    nothing is the owner's to revoke, but the difference counts all the same, so
    there everything counts as granted by the owner."""
    if not owned:
        return _Held(set(own + other), set(own_option + other_option), set(), set())
    return _Held(set(own), set(own_option), set(other), set(other_option))


def _relation_gaps(
    conn: Connection, role: _Role, revisions: Revisions, found: _Findings
) -> set[str]:
    """Add the relation gaps; return the tables of the owner that exist."""
    triggers: dict[str, set[str]] = defaultdict(set)
    for table, trigger, _enabled in conn.execute(_TRIGGERS).all():
        triggers[table].add(trigger)

    tables: set[str] = set()
    for name, relkind, owned, *held in conn.execute(_RELATIONS, role.params).all():
        kind = _kind(role, RELATIONS, owned=owned, relkind=relkind)
        if kind is None:
            continue
        if owned and relkind in ("r", "p"):
            tables.add(name)
        privileges = _held(owned, *held)
        if kind != RELATIONS:
            expected = frozenset[str]()
        elif name == "alembic_version" and not role.public:
            expected = frozenset(helpers.ALEMBIC_VERSION_PRIVILEGES)
            if role.pending:
                # The next upgrade grants it before the check; nothing else is owed.
                expected &= privileges.own | privileges.other
        elif role.tables is not None:
            expected = frozenset(
                entry for entry in role.tables.get(name, ()) if isinstance(entry, str)
            )
        else:
            expected = role.expects(
                helpers.expected_relation_privileges(
                    relkind,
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
        steps, kept = _plan(privileges, expected, role)
        if kept and owned:
            found.add(OTHER_GRANTORS, ("relation", name))
        if not steps:
            continue
        noun = "SEQUENCE" if relkind == "S" else "TABLE"
        target = f"{noun} {_qualified(name)}"
        statements = _statements(steps, target) if owned else []
        if kind == RELATIONS and owned:
            for privilege, columns in _expected_columns(role, name, revisions).items():
                if privilege in privileges.own - expected:
                    # Revoking a table privilege revokes it on every column too, so
                    # the expected column privileges are granted again.
                    statements.append(
                        f"GRANT {privilege} ({_column_list(columns)}) ON {target} "
                        f"TO {role.quoted}"
                    )
        found.add(kind, ("relation", name), statements)
    if role.tables is not None:
        for missing_table in sorted(set(role.tables) - tables):
            found.add(MISSING_TABLES, ("relation", missing_table))
    return tables


def _column_gaps(
    conn: Connection,
    role: _Role,
    tables: set[str],
    revisions: Revisions,
    found: _Findings,
) -> None:
    # By the kind of difference, whether the owner owns the table (only then are
    # statements printed), the table and the privilege.
    held: dict[tuple[str, bool, str, str], _Held] = defaultdict(_Held)
    for table, column, relkind, owned, by_owner, privilege, grantable in conn.execute(
        _COLUMNS, role.params
    ).all():
        kind = _kind(role, COLUMNS, owned=owned, relkind=relkind)
        if kind is not None:
            held[(kind, owned, table, privilege)].add(
                column, by_owner=by_owner or not owned, grantable=grantable
            )
    expected: dict[tuple[str, bool, str, str], set[str]] = {
        (COLUMNS, True, table, privilege): set(columns)
        for table in tables
        for privilege, columns in _expected_columns(role, table, revisions).items()
    }
    for key in sorted(held.keys() | expected.keys()):
        kind, owned, table, privilege = key
        steps, kept = _plan(held.get(key, _Held()), expected.get(key, set()), role)
        if kept and owned:
            found.add(OTHER_GRANTORS, ("column", table))
        if steps:
            statements = [
                f"{verb} {privilege} ({_column_list(columns)}) ON TABLE "
                f"{_qualified(table)} {tail}"
                for verb, columns, tail in steps
            ]
            found.add(kind, ("column", table), statements if owned else [])


def _function_gaps(conn: Connection, role: _Role, found: _Findings) -> None:
    for signature, owned, is_check, *held in conn.execute(
        _FUNCTIONS, role.params
    ).all():
        kind = _kind(role, FUNCTIONS, owned=owned)
        if kind is None:
            continue
        expected = role.expects(["EXECUTE"] if is_check and kind == FUNCTIONS else [])
        # ROUTINE names a function, a procedure or an aggregate alike.
        steps, kept = _plan(_held(owned, *held), expected, role)
        if kept and owned:
            found.add(OTHER_GRANTORS, ("function", signature))
        if steps:
            statements = _statements(steps, f"ROUTINE {signature}")
            found.add(kind, ("function", signature), statements if owned else [])


def _database_gaps(conn: Connection, role: _Role, found: _Findings) -> None:
    """The privileges on the database and on the schema ``public``.

    A role holds ``CONNECT`` on the database and ``USAGE`` on the schema and nothing
    else, ``PUBLIC`` nothing on the database and at most ``USAGE`` on the schema. A
    role that a later revision introduces may lack the two it is granted first.
    """
    for query, target, owed in (
        (_DATABASE_ACL, "DATABASE", "CONNECT"),
        (_SCHEMA_ACL, "SCHEMA", "USAGE"),
    ):
        for name, owned, *held in conn.execute(query, {"role": role.query_name}).all():
            privileges = _held(owned, *held)
            expected = (
                frozenset[str]() if role.public and target == "DATABASE" else {owed}
            )
            if role.public or role.pending:
                expected = frozenset(expected) & (privileges.own | privileges.other)
            steps, kept = _plan(privileges, expected, role)
            if kept and owned:
                found.add(OTHER_GRANTORS, target)
            if steps:
                statements = _statements(steps, f"{target} {name}")
                found.add(
                    DATABASE if owned else OTHER_OWNERS,
                    target,
                    statements if owned else [],
                )


_LISTED = (
    (MEMBERSHIP, _MEMBERSHIPS),
    (OWNERSHIP, _OWNED_OBJECTS),
    (ATTRIBUTES, _ATTRIBUTES_QUERY),
    (SETTINGS, _SETTINGS_QUERY),
    (UNCOMPARED, _UNCOMPARED_ACLS),
)


def _listed_gaps(conn: Connection, role: _Role, found: _Findings) -> None:
    """What no statement can print: membership, ownership, attributes, settings and
    a grant that nothing else compares. ``PUBLIC`` has no row in these catalogs, but
    for the parameters it may set."""
    if role.public:
        for (oid,) in conn.execute(_PUBLIC_PARAMETERS).all():
            found.add(UNCOMPARED, ("pg_parameter_acl", oid))
        return
    for kind, query in _LISTED:
        for row in conn.execute(query, {"role": role.name}).all():
            found.add(kind, tuple(row))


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


def _access_gaps(
    conn: Connection, owner: str, role: _Role, revisions: Revisions
) -> list[GrantGap]:
    """The differences in what ``role`` holds, one gap for each kind."""
    found = _Findings(role.name)
    _default_gaps(conn, owner, role, found)
    tables = _relation_gaps(conn, role, revisions, found)
    _column_gaps(conn, role, tables, revisions, found)
    _function_gaps(conn, role, found)
    if not role.wide:
        _database_gaps(conn, role, found)
        _listed_gaps(conn, role, found)
    return found.gaps()


def find_gaps(conn: Connection, revisions: Revisions = None) -> list[GrantGap]:
    """Every difference between a runtime role or the probe role and the baseline.

    ``conn`` is the owner's connection. ``revisions`` limits the roles, protected
    tables and updatable columns to what those revisions introduced. A runtime
    role that a later revision introduces may exist already; it is held to what
    the probe role gets, because only its own revision gives it more. A role that
    is not wide is also held to what no grant by its name shows, and so is
    ``PUBLIC``, once, after the roles. Raises ``RuntimeGrantsError`` when one of
    the other roles does not exist.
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
        gaps.extend(_access_gaps(conn, owner, role, revisions))
    gaps.extend(
        _access_gaps(conn, owner, _Role(PUBLIC, runtime=False, public=True), revisions)
    )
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
    unprinted = sorted({gap.kind for gap in gaps if not gap.statements})
    manual = ""
    if OTHER_GRANTORS in unprinted:
        unprinted.remove(OTHER_GRANTORS)
        manual += (
            " repair_statements prints no statement for a privilege that another role "
            "granted: run any printed statements first, because most of these "
            "go with the grant option they came from. The README says how to find "
            "and remove one that stays."
        )
    if unprinted:
        manual += (
            f" repair_statements prints no statement for {', '.join(unprinted)}: "
            "remove that access as a superuser or as the role that owns the object."
        )
    raise RuntimeGrantsError(
        f"the privileges of the runtime roles, the probe role or PUBLIC differ from "
        f"what the baseline gives them ({described}); a role was dropped and created "
        "again, a privilege was granted or revoked by hand, or a role gets access "
        "that no grant to it shows (through PUBLIC, membership in another role, "
        "ownership of an object, a role attribute, a setting that switches triggers "
        "off, an object or a grant of another role, or a grant that no query "
        "compares). The migrator does not repair it: print the statements with "
        "agent_director_db.runtime_grants.repair_statements, review them, run them "
        "as the owner and run the upgrade again "
        f"(libs/db/README.md, 'A recreated runtime role').{manual}"
    )


def repair_statements(conn: Connection, revisions: Revisions = None) -> list[str]:
    """The statements the owner can run to remove the differences.

    The trigger statements come first, then the ``GRANT`` and ``REVOKE``
    statements, in the order of ``_KIND_ORDER``. They name each object that
    differs and no other, so an append-only table never gives a privilege it was
    not meant to give. A revoke covers what the owner granted: an owner's
    ``REVOKE`` removes only its own grants. Run in order, the statements leave the
    differences that print nothing, and the ones below, which the next call shows:
    a privilege that a role passed on through a grant option usually goes with
    that option (``CASCADE``), but one passed on from a table grant option to a
    column may stay (see ``libs/db/README.md``), and if another checked role is
    owed a privilege, the next call prints its ``GRANT``. Membership, ownership,
    an object that another role owns and a privilege that another role granted
    print nothing: a superuser or that role removes them, and
    ``verify_runtime_role_grants`` names them. Nothing is executed.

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

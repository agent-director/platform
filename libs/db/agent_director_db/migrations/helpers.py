"""Helpers that revisions call to emit privilege-safe DDL.

Every identifier is validated against ``IDENTIFIER_PATTERN`` and rendered
through the PostgreSQL identifier preparer; role names embedded in plpgsql
bodies are rendered as quoted literals. Arguments named ``condition_sql``,
``body``, ``select_sql`` and ``ordered_tables`` are developer-authored
constants in revision files and are never derived from the environment, an
``-x`` argument or CLI input.

Trigger functions call no other user-defined function: a nested call inside a
trigger body is privilege-checked against the invoking role, and new functions
are not executable by ``PUBLIC``.

The helpers render the DDL of every revision that calls them, so editing one
changes what a fresh install of an old revision produces while databases that
already ran it keep the old DDL. ``test_revision_fingerprints.py`` pins the
catalog each revision produces and fails on such an edit. A change to a helper
either adds a keyword whose default renders what every existing call rendered,
or ships as a new revision. Functions are created with ``CREATE OR REPLACE`` so
a later revision can re-render a body in place; triggers use plain
``CREATE TRIGGER`` (a constraint trigger cannot be replaced, and a plain create
keeps an accidental name collision an error).
"""

import os
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql.elements import conv
from sqlalchemy.sql.sqltypes import String

from agent_director_db.locks import MIGRATION_LOCK_KEY

IDENTIFIER_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,62}$")
DEFAULT_APP_ROLE = "platform_app"
DEFAULT_WORKER_ROLE = "platform_worker"
DEFAULT_PROBE_ROLE = "platform_probe"
PURGE_GUC = "agent_director.purge"
PURGE_PROJECT_FUNCTION = "agent_director_purge_project"
PURGE_RUNS_FUNCTION = "agent_director_purge_runs_before"
REJECT_MUTATION_FUNCTION = "agent_director_reject_mutation"

_DIALECT = postgresql.dialect()
_PREPARER = _DIALECT.identifier_preparer
_STRING_LITERAL = String().literal_processor(_DIALECT)
_MAX_IDENTIFIER_LENGTH = 63


class Operations(Protocol):
    """The slice of ``alembic.operations.Operations`` the helpers use."""

    def execute(self, sqltext: Any, /) -> object: ...


@dataclass(frozen=True)
class AllowedUpdate:
    """Columns an append-only table may still update, and when."""

    columns: Sequence[str]
    condition_sql: str


@dataclass(frozen=True)
class ColumnPrivilege:
    """A privilege on some columns of a table, in a ``tables`` listing.

    ``privilege`` is ``SELECT``, ``INSERT`` or ``UPDATE``; ``DELETE`` cannot be
    limited to columns. A plain string in a listing is the same privilege on the
    whole table.
    """

    privilege: str
    columns: tuple[str, ...]


@dataclass(frozen=True)
class RevokePrivilege:
    """A privilege taken away from a narrowed role by a later revision.

    ``privilege`` is one of ``TABLE_DEFAULT_PRIVILEGES``. With ``columns``
    empty, revokes the privilege on the whole table (or all remaining column
    grants of it). With ``columns`` non-empty, revokes those columns from an
    earlier ``ColumnPrivilege`` of the same ``privilege`` (``COLUMN_PRIVILEGES``
    only).
    """

    privilege: str
    columns: tuple[str, ...] = ()


# What a merged ``tables`` listing holds per table: a privilege on the whole
# table (a string) or on some columns (a ``ColumnPrivilege``).
TableListing = Mapping[str, tuple[str | ColumnPrivilege, ...]]
# What one revision's entry in a narrowed role's ``tables`` mapping may name:
# a grant (string or ``ColumnPrivilege``) or a revoke (``RevokePrivilege``).
RevisionEntry = str | ColumnPrivilege | RevokePrivilege
RevisionTableDelta = Mapping[str, tuple[RevisionEntry, ...]]
# Per-revision ``tables`` listings for a narrowed role, in revision order: each
# revision id maps to the grants and revokes that revision applies.
RevisionTableListing = Mapping[str, RevisionTableDelta]


@dataclass(frozen=True)
class RuntimeRole:
    """One runtime database role and where its name comes from.

    The name resolves from ``-x <x_key>=``, then the ``env_key`` environment
    variable, then ``default``. ``revision`` is the revision that first grants
    the role its privileges on the existing objects.

    A role without ``tables`` is wide: it gets the default privileges, so every
    table the owner creates, ``SELECT`` on every view and the column ``UPDATE``
    of every append-only table. A role with ``tables`` is narrowed: it gets no
    default privileges and no view privilege, and exactly the privileges that
    ``tables`` lists for each applied revision, on the whole table or on named
    columns, which ``grant_narrowed_roles`` grants. A table that is not listed
    is out of its reach, also one that a later revision creates. A privilege
    that an entry gives for named columns only (a ``ColumnPrivilege``) does not
    reach a column that no entry names, one added later included; a privilege on
    the whole table does reach it. Both kinds get schema ``USAGE``,
    ``SELECT`` on ``alembic_version``, ``CONNECT`` on the database and
    ``EXECUTE`` on every CHECK function.

    ``tables`` maps each revision id (in revision order) to the
    ``RevisionTableDelta`` of grants and revokes that revision applies;
    ``narrowed_runtime_roles`` merges the deltas of the applied revisions.
    """

    x_key: str
    env_key: str
    default: str
    revision: str = field(kw_only=True)
    tables: RevisionTableListing | None = field(default=None, kw_only=True)


# The rules below hold from the revision each entry names. Before the runner
# applies a pending revision it judges the database by the entries of the
# revisions already applied (``runtime_roles``, ``narrowed_runtime_roles``,
# ``update_columns``, ``append_only_tables`` and ``delete_guarded_tables`` take
# them), so a release may add an entry; afterwards it applies them all.
BASELINE_REVISION = "0001_baseline"

# What the worker role may do, keyed by the revision that grants each entry:
# read the definitions a run executes and write its runs and their events. It
# holds nothing on identities, credentials, outside accounts, areas,
# deployments, audit events or decisions. The listing is the whole grant: the
# role gets no default privileges, so a table added later is out of its reach
# until a revision lists it here and calls ``grant_narrowed_roles(op, revision)``.
#
# The column lists are allow-lists, written out and never computed as "every
# column but": a column that nobody lists stays out of the worker's reach for the
# privilege that is limited to columns, one that a later change adds included.
# Imported rows are trusted differently from native ones, so the worker neither
# writes ``origin``, ``import_batch_id`` and ``imported_at`` nor chooses a
# credential or an account: it reads every column of a project's integration binding
# but ``credential_id`` and ``account_id``, and ``credential_set`` tells it only
# whether the binding has a credential. ``SELECT`` on the whole of ``runs`` and
# ``run_events`` reaches a column added later; their ``INSERT`` and ``UPDATE`` do not.
WORKER_TABLES: RevisionTableListing = {
    BASELINE_REVISION: {
        **dict.fromkeys(
            (
                "projects",
                "tasks",
                "workflows",
                "workflow_nodes",
                "workflow_edges",
                "blocks",
                "block_integration_requirements",
                "integrations",
                "agents",
                "agent_instruction_profiles",
                "agent_variants",
                "instruction_profiles",
                "variants",
                "logical_models",
                "project_agent_bindings",
                "project_block_bindings",
                "project_logical_model_bindings",
                "project_instruction_profile_bindings",
                "project_variant_bindings",
                "project_workflow_bindings",
                "openappa_batteries",
                "openappa_policies",
                "openappa_policy_revisions",
                "openappa_battery_revisions",
                "project_openappa_policy_bindings",
                "project_openappa_battery_bindings",
            ),
            ("SELECT",),
        ),
        "project_integration_bindings": (
            ColumnPrivilege(
                "SELECT",
                (
                    "id",
                    "owner_id",
                    "project_id",
                    "integration_id",
                    "name",
                    "access",
                    "credential_set",
                    "auto_created",
                    "config",
                    "version",
                    "created_at",
                    "updated_at",
                    "origin",
                    "import_batch_id",
                    "imported_at",
                ),
            ),
        ),
        "runs": (
            "SELECT",
            ColumnPrivilege(
                "INSERT",
                (
                    "id",
                    "owner_id",
                    "project_id",
                    "task_id",
                    "temporal_workflow_id",
                    "temporal_run_id",
                    "parent_run_id",
                    "workflow_id",
                    "workflow_version",
                    "workflow_profile",
                    "status",
                    "current_node_key",
                    "state_object_key",
                    "started_at",
                    "ended_at",
                    "created_at",
                    "updated_at",
                ),
            ),
            ColumnPrivilege(
                "UPDATE",
                (
                    "status",
                    "current_node_key",
                    "state_object_key",
                    "ended_at",
                    "updated_at",
                ),
            ),
        ),
        "run_events": (
            "SELECT",
            ColumnPrivilege(
                "INSERT",
                (
                    "id",
                    "owner_id",
                    "project_id",
                    "run_id",
                    "seq",
                    "event_type",
                    "node_key",
                    "payload",
                    "payload_object_key",
                    "occurred_at",
                ),
            ),
        ),
    },
}

# A role without ``tables`` receives the default table and sequence privileges,
# schema ``USAGE``, ``SELECT`` on ``alembic_version``, ``EXECUTE`` on every CHECK
# function, ``SELECT`` on every view and the column ``UPDATE`` of every
# append-only table. A role with ``tables`` receives its listed privileges
# instead of the default and view ones and no append-only column ``UPDATE``, and the rest
# unchanged. Every ``REVOKE`` and every CHECK function grant names every role of
# either kind. A change that needs another runtime role appends an entry here,
# with ``tables`` for one that needs less than the app role.
RUNTIME_ROLES: tuple[RuntimeRole, ...] = (
    RuntimeRole(
        "app_role", "PLATFORM_APP_ROLE", DEFAULT_APP_ROLE, revision=BASELINE_REVISION
    ),
    RuntimeRole(
        "worker_role",
        "PLATFORM_WORKER_ROLE",
        DEFAULT_WORKER_ROLE,
        revision=BASELINE_REVISION,
        tables=WORKER_TABLES,
    ),
)

# The privileges the baseline gives a wide runtime role; a narrowed one holds
# the privileges its ``tables`` list, drawn from ``TABLE_DEFAULT_PRIVILEGES``.
# The grants and revokes the helpers emit and the runner's check of what a
# runtime role holds (``runtime_grants``) both read these, so a change here
# changes both.
#
# Default privileges (and so every ordinary table and sequence the owner
# creates) give a wide runtime role these:
TABLE_DEFAULT_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE")
# The table privileges a ``tables`` listing may limit to columns.
COLUMN_PRIVILEGES = ("SELECT", "INSERT", "UPDATE")
SEQUENCE_DEFAULT_PRIVILEGES = ("USAGE", "SELECT")
# A wide runtime role loses these on an append-only table, and these on a
# delete-guarded one; a view gives it ``SELECT`` only.
APPEND_ONLY_REVOKED_PRIVILEGES = ("UPDATE", "DELETE", "TRUNCATE")
DELETE_GUARDED_REVOKED_PRIVILEGES = ("DELETE", "TRUNCATE")
VIEW_PRIVILEGES = ("SELECT",)
ALEMBIC_VERSION_PRIVILEGES = ("SELECT",)
# The columns a wide runtime role may still ``UPDATE`` on an append-only table
# that has an ``AllowedUpdate``, each with the revision that granted it. A revision
# that passes ``allowed_update`` to ``make_append_only`` for a table lists that
# table's columns here with its own id and reads them back through
# ``update_columns``, naming the revisions it means, so the grant and the runner's
# check cannot differ and a column added later does not change what an older
# revision renders.
APPEND_ONLY_UPDATE_COLUMNS: Mapping[str, Mapping[str, str]] = {
    "spec_artifacts": {
        "auto_advanced": BASELINE_REVISION,
        "auto_advanced_actor_kind": BASELINE_REVISION,
    },
    "dormant_symbol_registry": {
        "cleared_by_checkpoint_id": BASELINE_REVISION,
        "cleared_at": BASELINE_REVISION,
    },
    "openappa_policy_revisions": {
        "published_by_user_id": BASELINE_REVISION,
        "published_at": BASELINE_REVISION,
    },
    "openappa_battery_revisions": {
        "published_by_user_id": BASELINE_REVISION,
        "published_at": BASELINE_REVISION,
    },
    "permission_grants": {
        "revoked_at": BASELINE_REVISION,
        "revoked_by_user_id": BASELINE_REVISION,
        "revoke_decision_id": BASELINE_REVISION,
        "revoke_reason": BASELINE_REVISION,
    },
    "outside_actions": {
        "status": BASELINE_REVISION,
        "finished_at": BASELINE_REVISION,
        "external_ref": BASELINE_REVISION,
        "error_code": BASELINE_REVISION,
    },
    "integration_revisions": {
        "scanned_at": BASELINE_REVISION,
    },
}
# Every table a revision made append-only or delete-guarded, with that revision.
# The runner's check treats these as protected whichever triggers a table still
# has, and refuses one whose triggers (named by ``protection_triggers``) are
# missing or disabled. A revision that calls ``make_append_only`` or
# ``make_delete_guarded`` for a table adds it here with its own id.
APPEND_ONLY_TABLES: Mapping[str, str] = dict.fromkeys(
    (
        "audit_events",
        "decisions",
        "dormant_symbol_registry",
        "module_review_checkpoints",
        "openappa_battery_revisions",
        "openappa_policy_revisions",
        "outside_actions",
        "path_zone_overrides",
        "permission_grant_uses",
        "permission_grants",
        "phase_transitions",
        "pr_grade_outcomes",
        "pr_operator_grades",
        "pr_risk_evaluations",
        "project_risk_profiles",
        "run_events",
        "spec_artifact_approvals",
        "spec_artifact_phases",
        "spec_artifacts",
        "integration_activations",
        "integration_revisions",
        "integration_tool_approvals",
        "integration_tools",
    ),
    BASELINE_REVISION,
)
DELETE_GUARDED_TABLES: Mapping[str, str] = {
    "permission_requests": BASELINE_REVISION,
    "stratum_calibration_state": BASELINE_REVISION,
}


# Objects emitted by the helpers in this process, read by the catalog tests.
REGISTERED_APPEND_ONLY_TABLES: set[str] = set()
REGISTERED_TRIGGERS: set[tuple[str, str]] = set()
REGISTERED_VIEWS: set[str] = set()
REGISTERED_CHECK_FUNCTIONS: dict[str, str] = {}
REGISTERED_PURGE_FUNCTIONS: set[str] = set()


def validate_identifier(name: str, what: str = "identifier") -> str:
    if not isinstance(name, str) or not IDENTIFIER_PATTERN.fullmatch(name):
        raise ValueError(
            f"unsafe {what}: must match {IDENTIFIER_PATTERN.pattern} "
            "(lowercase letters, digits, underscore, hyphen)"
        )
    return name


def quote_identifier(name: str, what: str = "identifier") -> str:
    return _PREPARER.quote(validate_identifier(name, what))


def quote_literal(value: str, what: str = "value") -> str:
    """Render a validated identifier-shaped value as a SQL string literal."""
    validate_identifier(value, what)
    assert _STRING_LITERAL is not None
    return _STRING_LITERAL(value)


def _constraint_literal(name: str) -> str:
    """A constraint's stored name as a literal: a long name is stored shortened."""
    if re.fullmatch(r"[a-z][a-z0-9_]*", name) is None:
        raise ValueError("unsafe constraint name")
    stored = _PREPARER.truncate_and_render_constraint_name(conv(name))
    assert stored is not None
    return quote_literal(stored, "constraint name")


def qualified_table(table: str) -> str:
    return f"public.{quote_identifier(table, 'table name')}"


def _derived_name(table: str, prefix: str, suffix: str) -> str:
    validate_identifier(table, "table name")
    name = f"{prefix}{table}{suffix}"
    if len(name) > _MAX_IDENTIFIER_LENGTH:
        raise ValueError(f"table name is too long to derive {name[:20]}... names")
    return name


def _role_from_environment(x_key: str, env_key: str, default: str) -> str:
    role: str | None = None
    try:
        from alembic import context

        role = context.get_x_argument(as_dictionary=True).get(x_key)
    except (NameError, AttributeError):
        # No Alembic environment is running (for example the runner's grant
        # re-assertion), so only the environment variable applies.
        role = None
    return validate_identifier(
        role or os.environ.get(env_key) or default, f"{x_key} name"
    )


def _resolve(role: RuntimeRole) -> str:
    return _role_from_environment(role.x_key, role.env_key, role.default)


def app_role() -> str:
    """Name of the app role, the first entry of ``RUNTIME_ROLES``."""
    return _resolve(RUNTIME_ROLES[0])


def probe_role() -> str:
    """Name of the readiness-probe role (``-x probe_role=``, ``PLATFORM_PROBE_ROLE``)."""
    return _role_from_environment(
        "probe_role", "PLATFORM_PROBE_ROLE", DEFAULT_PROBE_ROLE
    )


def _introduced(
    entries: Mapping[str, str], revisions: Collection[str] | None
) -> tuple[str, ...]:
    """The keys of ``entries`` whose revision is in ``revisions``, or all of them."""
    return tuple(
        name
        for name, revision in entries.items()
        if revisions is None or revision in revisions
    )


def append_only_tables(revisions: Collection[str] | None = None) -> tuple[str, ...]:
    """The append-only tables, or those ``revisions`` made append-only."""
    return _introduced(APPEND_ONLY_TABLES, revisions)


def delete_guarded_tables(revisions: Collection[str] | None = None) -> tuple[str, ...]:
    """The delete-guarded tables, or those ``revisions`` guarded."""
    return _introduced(DELETE_GUARDED_TABLES, revisions)


def update_columns(
    table: str, revisions: Collection[str] | None = None
) -> tuple[str, ...]:
    """The updatable columns of an append-only table, or those ``revisions`` granted."""
    return _introduced(APPEND_ONLY_UPDATE_COLUMNS.get(table, {}), revisions)


def _resolved_roles(
    revisions: Collection[str] | None,
) -> tuple[tuple[str, RuntimeRole], ...]:
    """The resolved name and entry of each role of ``RUNTIME_ROLES``, in list order.

    With ``revisions``, only the roles those revisions introduced. Raises
    ``ValueError`` when two entries resolve to one name or an entry resolves to
    the probe role, which is not a runtime role.
    """
    names = tuple(_resolve(role) for role in RUNTIME_ROLES)
    if len(set(names)) != len(names):
        raise ValueError("two runtime roles resolve to the same name")
    if probe_role() in names:
        raise ValueError("a runtime role resolves to the probe role name")
    return tuple(
        (name, role)
        for name, role in zip(names, RUNTIME_ROLES, strict=True)
        if revisions is None or role.revision in revisions
    )


def runtime_roles(revisions: Collection[str] | None = None) -> tuple[str, ...]:
    """The resolved name of every role in ``RUNTIME_ROLES``, in list order.

    With ``revisions``, only the roles those revisions introduced. Raises ``ValueError`` when two entries resolve to one name or an entry
    resolves to the probe role, which is not a runtime role.
    """
    return tuple(name for name, _ in _resolved_roles(revisions))


def wide_runtime_roles(revisions: Collection[str] | None = None) -> tuple[str, ...]:
    """The resolved names of the runtime roles without ``tables``, in list order.

    These are the roles that get default privileges, ``SELECT`` on views and
    the column ``UPDATE`` of an append-only table. ``revisions`` and the
    refusals are those of ``runtime_roles``.
    """
    return tuple(
        name for name, role in _resolved_roles(revisions) if role.tables is None
    )


def _validate_columns(privilege: str, table: str, columns: tuple[str, ...]) -> None:
    if privilege not in COLUMN_PRIVILEGES:
        raise ValueError(
            f"{privilege} cannot be limited to columns "
            f"({', '.join(COLUMN_PRIVILEGES)}), table {table!r}"
        )
    if len(set(columns)) != len(columns):
        raise ValueError(f"a column is listed twice for {privilege} on table {table!r}")
    for column in columns:
        validate_identifier(column, "column name")


def _validate_privilege_entry(table: str, entry: RevisionEntry) -> str:
    privilege = (
        entry.privilege
        if isinstance(entry, (ColumnPrivilege, RevokePrivilege))
        else entry
    )
    if privilege not in TABLE_DEFAULT_PRIVILEGES:
        raise ValueError(
            f"{privilege!r} is not a privilege a runtime role is granted "
            f"on a table ({', '.join(TABLE_DEFAULT_PRIVILEGES)})"
        )
    if isinstance(entry, ColumnPrivilege):
        if not entry.columns:
            raise ValueError(f"no column is listed for {privilege} on table {table!r}")
        _validate_columns(privilege, table, entry.columns)
    elif isinstance(entry, RevokePrivilege) and entry.columns:
        _validate_columns(privilege, table, entry.columns)
    return privilege


def _apply_revoke(
    table_privs: dict[str, list[str] | None], table: str, entry: RevokePrivilege
) -> None:
    if entry.privilege not in table_privs:
        raise ValueError(
            f"cannot revoke {entry.privilege} on table {table!r}: "
            "not granted by an earlier revision"
        )
    if not entry.columns:
        del table_privs[entry.privilege]
        return
    existing = table_privs[entry.privilege]
    if existing is None:
        raise ValueError(
            f"cannot revoke columns of whole-table {entry.privilege} on table {table!r}; "
            f"revoke {entry.privilege} on the whole table first"
        )
    for column in entry.columns:
        if column not in existing:
            raise ValueError(
                f"cannot revoke {entry.privilege} on column {column!r} of table {table!r}: "
                "not granted by an earlier revision"
            )
    remaining = [c for c in existing if c not in entry.columns]
    if remaining:
        table_privs[entry.privilege] = remaining
    else:
        del table_privs[entry.privilege]


def _apply_grant(
    table_privs: dict[str, list[str] | None], table: str, entry: str | ColumnPrivilege
) -> None:
    if isinstance(entry, ColumnPrivilege):
        existing = table_privs.get(entry.privilege)
        if entry.privilege in table_privs and existing is None:
            raise ValueError(
                f"{entry.privilege} is listed more than once for table {table!r}"
            )
        if existing is None:
            table_privs[entry.privilege] = list(entry.columns)
            return
        if set(existing) & set(entry.columns):
            raise ValueError(
                f"a column is listed twice for {entry.privilege} on table {table!r}"
            )
        existing.extend(entry.columns)
        return
    if entry in table_privs:
        raise ValueError(f"{entry} is listed more than once for table {table!r}")
    table_privs[entry] = None


def _merge_table_entries(
    merged: dict[str, dict[str, list[str] | None]],
    table: str,
    entries: tuple[RevisionEntry, ...],
) -> None:
    validate_identifier(table, "table name")
    if not entries:
        raise ValueError(f"no privilege is listed for table {table!r}")
    revokes: list[RevokePrivilege] = []
    grants: list[str | ColumnPrivilege] = []
    seen_revokes: set[str] = set()
    seen_grants: set[str] = set()
    for entry in entries:
        privilege = _validate_privilege_entry(table, entry)
        if isinstance(entry, RevokePrivilege):
            if privilege in seen_revokes:
                raise ValueError(
                    f"{privilege} is revoked more than once for table {table!r}"
                )
            seen_revokes.add(privilege)
            revokes.append(entry)
        else:
            if privilege in seen_grants:
                raise ValueError(
                    f"{privilege} is listed more than once for table {table!r}"
                )
            seen_grants.add(privilege)
            grants.append(entry)
    table_privs = merged.setdefault(table, {})
    for revoke in revokes:
        _apply_revoke(table_privs, table, revoke)
    for grant in grants:
        _apply_grant(table_privs, table, grant)
    if not table_privs:
        del merged[table]


def merged_tables(
    tables: RevisionTableListing,
    revisions: Collection[str] | None = None,
) -> dict[str, tuple[str | ColumnPrivilege, ...]]:
    """Merge the per-revision listings of a narrowed role for ``revisions``.

    When ``revisions`` is ``None``, every revision's listing is included. Each
    revision's revokes apply before its grants, so a later revision may revoke
    a privilege or narrow a whole-table privilege to specific columns. A
    whole-table privilege cannot be repeated or combined with an active
    ``ColumnPrivilege`` for the same privilege on the same table, and a column
    cannot be listed twice for the same privilege on the same table.
    """
    merged: dict[str, dict[str, list[str] | None]] = {}
    for rev, listing in tables.items():
        if not listing:
            raise ValueError(f"no table is listed for revision {rev!r}")
        if revisions is not None and rev not in revisions:
            continue
        for table, entries in listing.items():
            _merge_table_entries(merged, table, entries)
    return {
        table: tuple(
            privilege if columns is None else ColumnPrivilege(privilege, tuple(columns))
            for privilege, columns in table_privs.items()
        )
        for table, table_privs in merged.items()
    }


def narrowed_runtime_roles(
    revisions: Collection[str] | None = None,
) -> dict[str, TableListing]:
    """The resolved name of each runtime role with ``tables``, with its merged listing.

    With ``revisions``, only the roles those revisions introduced, and for each
    role only the privileges listed under those revisions. Validates that no
    merged privilege is revoked by a protected table active in ``revisions``.
    The order and the refusals are those of ``runtime_roles``.
    """
    result: dict[str, TableListing] = {}
    for name, role in _resolved_roles(revisions):
        if role.tables is None:
            continue
        merged = merged_tables(role.tables, revisions)
        _check_protected_tables(merged, revisions)
        result[name] = merged
    return result


def _grantees(roles: Sequence[str], what: str = "runtime role name") -> str:
    """Quote ``roles`` as one grantee list."""
    return ", ".join(quote_identifier(role, what) for role in roles)


def _execute(op: Operations, sql: str) -> None:
    op.execute(sa.text(sql))


def _owner_literal(op_bind: Any) -> str:
    owner = op_bind.execute(sa.text("SELECT current_user")).scalar_one()
    return quote_literal(owner, "owner role name")


def _bind(op: Any) -> Any:
    return op.get_bind()


def append_only_trigger(table: str) -> str:
    """Name of the row trigger ``make_append_only`` creates on ``table``."""
    return _derived_name(table, "", "_append_only")


def append_only_truncate_trigger(table: str) -> str:
    """Name of the statement trigger ``make_append_only`` creates on ``table``."""
    return _derived_name(table, "", "_append_only_truncate")


def append_only_guard_function(table: str) -> str:
    """Name of the trigger function ``make_append_only`` creates for an ``AllowedUpdate``."""
    return _derived_name(table, "agent_director_", "_guard")


def delete_guard_trigger(table: str) -> str:
    """Name of the row trigger ``make_delete_guarded`` creates on ``table``."""
    return _derived_name(table, "", "_delete_guard")


def delete_guard_truncate_trigger(table: str) -> str:
    """Name of the statement trigger ``make_delete_guarded`` creates on ``table``."""
    return _derived_name(table, "", "_delete_guard_truncate")


def protection_triggers(
    table: str, revisions: Collection[str] | None = None
) -> tuple[str, str]:
    """The row and the ``TRUNCATE`` trigger that keep ``table`` protected.

    With ``revisions``, as those revisions protected it: a later one may make a
    delete-guarded table append-only. Raises ``ValueError`` for a table that is
    neither append-only nor delete-guarded.
    """
    if table in append_only_tables(revisions):
        return append_only_trigger(table), append_only_truncate_trigger(table)
    if table in delete_guarded_tables(revisions):
        return delete_guard_trigger(table), delete_guard_truncate_trigger(table)
    raise ValueError("table is neither append-only nor delete-guarded")


def expected_relation_privileges(
    relkind: str, *, append_only: bool = False, delete_guarded: bool = False
) -> frozenset[str]:
    """The privileges a wide runtime role holds on one relation of ``public``.

    ``relkind`` is the ``pg_class`` kind: ``v`` for a view, ``S`` for a
    sequence, anything else for a table. ``append_only`` and ``delete_guarded``
    say which helper protected the table.
    """
    if relkind == "S":
        return frozenset(SEQUENCE_DEFAULT_PRIVILEGES)
    if relkind == "v":
        return frozenset(VIEW_PRIVILEGES)
    privileges = set(TABLE_DEFAULT_PRIVILEGES)
    if append_only:
        privileges -= set(APPEND_ONLY_REVOKED_PRIVILEGES)
    if delete_guarded:
        privileges -= set(DELETE_GUARDED_REVOKED_PRIVILEGES)
    return frozenset(privileges)


def baseline_grant_statements(
    owner: str,
    runtime_roles: Sequence[str],
    probe: str,
    *,
    alembic_version_exists: bool,
) -> list[str]:
    """The grants that a filtered restore can lose and that carry no table data.

    These are the database, schema and ``alembic_version`` grants, the
    ``PUBLIC`` revokes and the default ``EXECUTE`` revoke. They do not include
    the table, sequence, column and function privileges or the default
    privileges of a runtime role: a role dropped together with its owned
    objects loses those, ``runtime_grants`` refuses it, and nothing here
    restores them.

    Callers execute them in order; the revision that first establishes the
    baseline and the runner that re-asserts it on every run share this list.
    Every runtime role and the probe role are granted in one statement.

    The database itself loses ``CONNECT`` and ``TEMPORARY`` for ``PUBLIC``, so a
    role of the cluster that this list does not name cannot connect, read the
    catalogue or create temporary objects. ``CONNECT`` goes to the owner, every
    runtime role and the probe role; ``TEMPORARY`` goes to nobody but the owner,
    who holds it through ownership. The statement reads the database name from
    ``current_database()``, so its text does not depend on that name. A database
    created from a template starts without these privileges, which is why the
    runner re-issues them on every run.
    """
    owner_q = quote_identifier(owner, "owner role name")
    grantees = _grantees([*runtime_roles, probe], "runtime or probe role name")
    connect_grantees = _grantees(
        [owner, *runtime_roles, probe], "owner, runtime or probe role name"
    )
    statements = [
        f"""
DO $database_privileges$
BEGIN
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC',
                 current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO {connect_grantees}',
                 current_database());
END
$database_privileges$
""",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        f"GRANT USAGE ON SCHEMA public TO {grantees}",
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} "
            "REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
        ),
    ]
    if alembic_version_exists:
        statements.append(
            f"GRANT {', '.join(ALEMBIC_VERSION_PRIVILEGES)} "
            f"ON public.alembic_version TO {grantees}"
        )
    return statements


def runtime_revoke_statements(roles: Sequence[str]) -> list[str]:
    """Revoke ``TEMPORARY`` on the database and ``CREATE`` on ``public`` from ``roles`` by name.

    The ``PUBLIC`` revokes of ``baseline_grant_statements`` do not touch a
    grant to a role by name. ``roles`` is every runtime role and the probe
    role; a role that does not exist is skipped, so the statement is safe to
    run before the operator has created it. Revoking a privilege a role does not
    hold changes nothing, and ``CASCADE`` takes what a role passed on with a grant
    option: without it PostgreSQL refuses the revoke.
    """
    names = ", ".join(
        quote_literal(role, "runtime or probe role name") for role in roles
    )
    return [
        f"""
DO $runtime_revokes$
DECLARE
  role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[{names}]::text[] LOOP
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
      EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I CASCADE',
                     current_database(), role_name);
      EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I CASCADE', role_name);
    END IF;
  END LOOP;
END
$runtime_revokes$
"""
    ]


def default_privilege_statements(owner: str, runtime_roles: Sequence[str]) -> list[str]:
    """Default privileges that give ``runtime_roles`` the tables the owner creates.

    The caller passes the wide runtime roles (``wide_runtime_roles``): a
    narrowed role gets no default privileges.
    """
    owner_q = quote_identifier(owner, "owner role name")
    grantees = _grantees(runtime_roles)
    return [
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} IN SCHEMA public "
            f"GRANT {', '.join(TABLE_DEFAULT_PRIVILEGES)} ON TABLES TO {grantees}"
        ),
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} IN SCHEMA public "
            f"GRANT {', '.join(SEQUENCE_DEFAULT_PRIVILEGES)} ON SEQUENCES TO {grantees}"
        ),
    ]


def _check_protected_tables(
    tables: TableListing,
    revisions: Collection[str] | None,
) -> None:
    """Refuse any privilege in ``tables`` that a protection helper revokes."""
    protected = (
        (set(append_only_tables(revisions)), set(APPEND_ONLY_REVOKED_PRIVILEGES)),
        (set(delete_guarded_tables(revisions)), set(DELETE_GUARDED_REVOKED_PRIVILEGES)),
    )
    for table, entries in tables.items():
        for entry in entries:
            privilege = entry.privilege if isinstance(entry, ColumnPrivilege) else entry
            for listed, revoked in protected:
                if table in listed and privilege in revoked:
                    raise ValueError(
                        f"{privilege} on table {table!r} is taken away from "
                        "every runtime role by its triggers"
                    )


def _format_privilege_spec(entry: RevisionEntry) -> str:
    if isinstance(entry, (ColumnPrivilege, RevokePrivilege)) and entry.columns:
        columns = ", ".join(
            quote_identifier(column, "column name") for column in entry.columns
        )
        return f"{entry.privilege} ({columns})"
    return entry.privilege if isinstance(entry, RevokePrivilege) else str(entry)


def _narrowed_grant_statements(revision: str) -> list[str]:
    """The statements ``grant_narrowed_roles`` runs, checked but not executed."""
    statements: list[str] = []
    introduced: list[str] = []
    for role_name, role in _resolved_roles(None):
        if role.tables is None:
            continue
        rev_keys = list(role.tables)
        if role.revision in rev_keys:
            intro_index = rev_keys.index(role.revision)
            if intro_index > 0:
                raise ValueError(
                    f"narrowed role {role_name!r} lists privileges for "
                    f"{rev_keys[0]!r} before its introducing revision {role.revision!r}"
                )
        merged: dict[str, dict[str, list[str] | None]] = {}
        seen_revs: set[str] = set()
        effective: dict[str, tuple[str | ColumnPrivilege, ...]] = {}
        for rev, listing in role.tables.items():
            if not listing:
                raise ValueError(f"no table is listed for revision {rev!r}")
            for table, entries in listing.items():
                _merge_table_entries(merged, table, entries)
            seen_revs.add(rev)
            effective = {
                table: tuple(
                    privilege
                    if columns is None
                    else ColumnPrivilege(privilege, tuple(columns))
                    for privilege, columns in table_privs.items()
                )
                for table, table_privs in merged.items()
            }
            _check_protected_tables(effective, seen_revs)
        _check_protected_tables(effective, None)
        if role.revision == revision:
            introduced.append(role_name)
        tables = role.tables.get(revision)
        if not tables:
            continue
        role_q = quote_identifier(role_name, "runtime role name")
        for table, entries in tables.items():
            table_q = qualified_table(table)
            revokes = [
                _format_privilege_spec(entry)
                for entry in entries
                if isinstance(entry, RevokePrivilege)
            ]
            grants = [
                _format_privilege_spec(entry)
                for entry in entries
                if not isinstance(entry, RevokePrivilege)
            ]
            if revokes:
                statements.append(
                    f"REVOKE {', '.join(revokes)} ON {table_q} FROM {role_q}"
                )
            if grants:
                statements.append(f"GRANT {', '.join(grants)} ON {table_q} TO {role_q}")
    if introduced:
        names = ", ".join(
            quote_literal(role_name, "runtime role name") for role_name in introduced
        )
        statements.append(_check_function_execute_sql(names))
    return statements


def _check_function_execute_sql(role_literals: str) -> str:
    """One statement granting ``EXECUTE`` on every existing CHECK function.

    A CHECK function is a function of ``public`` that the current role owns, is
    not a member of an extension and that a ``CHECK`` constraint depends on:
    the definition ``runtime_grants`` compares. ``role_literals`` are the quoted
    name literals of the roles.
    """
    return f"""
DO $narrowed_execute$
DECLARE
  function_signature text;
  role_name text;
BEGIN
  FOR function_signature IN
    SELECT p.oid::pg_catalog.regprocedure::text
    FROM pg_catalog.pg_proc AS p
    WHERE p.pronamespace = 'public'::pg_catalog.regnamespace
      AND p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)
      AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_depend AS d
        WHERE d.classid = 'pg_catalog.pg_proc'::pg_catalog.regclass
          AND d.objid = p.oid AND d.deptype = 'e')
      AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_constraint AS k
        JOIN pg_catalog.pg_depend AS d
          ON d.classid = 'pg_catalog.pg_constraint'::pg_catalog.regclass
             AND d.objid = k.oid
             AND d.refclassid = 'pg_catalog.pg_proc'::pg_catalog.regclass
        WHERE k.contype = 'c' AND d.refobjid = p.oid)
  LOOP
    FOREACH role_name IN ARRAY ARRAY[{role_literals}]::text[] LOOP
      EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', function_signature, role_name);
    END LOOP;
  END LOOP;
END
$narrowed_execute$
"""


def grant_narrowed_roles(op: Operations, revision: str) -> None:
    """Apply each narrowed runtime role's grants and revokes listed for ``revision``.

    ``revision`` is the id of the calling revision. For every narrowed role
    whose ``tables`` mapping has an entry for ``revision``, it runs ``REVOKE``
    for any ``RevokePrivilege`` entries and then ``GRANT`` for any table or
    ``ColumnPrivilege`` entries, per listed table. For every narrowed role
    whose ``RuntimeRole.revision`` equals ``revision``, it also grants
    ``EXECUTE`` on every CHECK function that exists then, in one more
    statement. A revision calls this last, once its tables, columns and
    functions exist (or before dropping a column or table whose privileges it
    revokes in the same revision); a later revision that adds a narrowed role
    or changes a narrowed role's privileges calls it too. A revision that neither introduces
    a narrowed role nor lists changes for one executes nothing. Nothing is
    executed before every listing is checked: ``ValueError`` for an empty
    revision or table listing, for a privilege outside
    ``TABLE_DEFAULT_PRIVILEGES``, for one granted or revoked twice for a table
    (within a revision or across active revisions), for a revoke of a privilege
    or column not granted by an earlier revision, for a privilege that
    ``APPEND_ONLY_REVOKED_PRIVILEGES`` or ``DELETE_GUARDED_REVOKED_PRIVILEGES``
    take away on a protected table, for a ``ColumnPrivilege`` with no column,
    for a column listed twice (within a revision or across active revisions),
    for a column-scoped entry outside ``COLUMN_PRIVILEGES``, or for a revision
    entry listed before its role's introducing revision in ``tables``.
    """
    for statement in _narrowed_grant_statements(revision):
        _execute(op, statement)


def reject_mutation_function_sql(owner: str) -> str:
    """``agent_director_reject_mutation``: rejects every update, delete and truncate.

    The one exception is a delete issued by the owner role while the
    transaction-local purge setting is on. The function never dereferences
    ``OLD`` or ``NEW``, so it serves both row and statement triggers.
    """
    owner_literal = quote_literal(owner, "owner role name")
    return f"""
CREATE OR REPLACE FUNCTION public.{REJECT_MUTATION_FUNCTION}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
BEGIN
  IF TG_OP = 'DELETE'
     AND current_setting('{PURGE_GUC}', true) = 'on'
     AND current_user = {owner_literal} THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'table % is append-only (% rejected)', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'P0001';
END
$body$
"""


def make_append_only(
    op: Any, table: str, *, allowed_update: AllowedUpdate | None = None
) -> None:
    """Make ``table`` append-only for every runtime role, with trigger defence in depth.

    The ``REVOKE`` names every runtime role. The column ``UPDATE`` of an
    ``allowed_update`` goes to the wide roles only: a narrowed role holds the
    privileges its ``tables`` list.
    """
    roles_q = _grantees(runtime_roles())
    table_q = qualified_table(table)
    trigger = append_only_trigger(table)
    truncate_trigger = append_only_truncate_trigger(table)
    trigger_q = quote_identifier(trigger, "trigger name")
    truncate_trigger_q = quote_identifier(truncate_trigger, "trigger name")
    revoked = ", ".join(APPEND_ONLY_REVOKED_PRIVILEGES)

    if allowed_update is None:
        _execute(op, f"REVOKE {revoked} ON {table_q} FROM {roles_q}")
        _execute(
            op,
            f"CREATE TRIGGER {trigger_q} BEFORE UPDATE OR DELETE ON {table_q} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{REJECT_MUTATION_FUNCTION}()",
        )
    else:
        columns = list(allowed_update.columns)
        if not columns:
            raise ValueError("allowed_update needs at least one column")
        column_list = ", ".join(
            quote_identifier(column, "column name") for column in columns
        )
        column_array = ", ".join(
            quote_literal(column, "column name") for column in columns
        )
        function = append_only_guard_function(table)
        function_q = quote_identifier(function, "function name")
        owner_literal = _owner_literal(_bind(op))
        _execute(
            op,
            f"""
CREATE OR REPLACE FUNCTION public.{function_q}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE
  excluded text[];
BEGIN
  IF TG_OP = 'DELETE' THEN
    IF current_setting('{PURGE_GUC}', true) = 'on'
       AND current_user = {owner_literal} THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'table % is append-only (% rejected)', TG_TABLE_NAME, TG_OP
      USING ERRCODE = 'P0001';
  END IF;
  SELECT array_agg(attname::text) INTO excluded
    FROM pg_attribute
    WHERE attrelid = TG_RELID AND attnum > 0 AND NOT attisdropped AND attgenerated <> '';
  excluded := coalesce(excluded, ARRAY[]::text[]) || ARRAY[{column_array}]::text[];
  IF ({allowed_update.condition_sql})
     AND (to_jsonb(NEW) - excluded) = (to_jsonb(OLD) - excluded) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'table % is append-only (% rejected)', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'P0001';
END
$body$
""",
        )
        _execute(op, f"REVOKE {revoked} ON {table_q} FROM {roles_q}")
        wide_q = _grantees(wide_runtime_roles())
        _execute(op, f"GRANT UPDATE ({column_list}) ON {table_q} TO {wide_q}")
        _execute(
            op,
            f"CREATE TRIGGER {trigger_q} BEFORE UPDATE OR DELETE ON {table_q} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function_q}()",
        )
    _execute(
        op,
        f"CREATE TRIGGER {truncate_trigger_q} BEFORE TRUNCATE ON {table_q} "
        f"FOR EACH STATEMENT EXECUTE FUNCTION public.{REJECT_MUTATION_FUNCTION}()",
    )
    REGISTERED_APPEND_ONLY_TABLES.add(table)
    REGISTERED_TRIGGERS.add((table, trigger))
    REGISTERED_TRIGGERS.add((table, truncate_trigger))


def make_immutable_columns(
    op: Any, table: str, columns: Sequence[str], *, set_once: Sequence[str] = ()
) -> None:
    """Reject any ``UPDATE`` that changes one of ``columns`` (null-safe).

    A ``set_once`` column may go from ``NULL`` to a value, and then never changes.
    The trigger is named after the table, so one call names every column. A later
    revision that adds one drops the trigger first and names them all again.
    """
    column_names = list(columns)
    if not column_names:
        raise ValueError("make_immutable_columns needs at least one column")
    quoted = [quote_identifier(column, "column name") for column in column_names]
    quoted_once = [quote_identifier(column, "column name") for column in set_once]
    comparisons = " OR ".join(
        [
            *(f"NEW.{column} IS DISTINCT FROM OLD.{column}" for column in quoted),
            *(
                f"(OLD.{column} IS NOT NULL"
                f" AND NEW.{column} IS DISTINCT FROM OLD.{column})"
                for column in quoted_once
            ),
        ]
    )
    table_q = qualified_table(table)
    trigger = _derived_name(table, "", "_immutable_columns")
    function = _derived_name(table, "agent_director_", "_immutable")
    function_q = quote_identifier(function, "function name")
    trigger_q = quote_identifier(trigger, "trigger name")
    _execute(
        op,
        f"""
CREATE OR REPLACE FUNCTION public.{function_q}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
BEGIN
  IF {comparisons} THEN
    RAISE EXCEPTION 'immutable column of % cannot change', TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;
END
$body$
""",
    )
    _execute(
        op,
        f"CREATE TRIGGER {trigger_q} BEFORE UPDATE ON {table_q} "
        f"FOR EACH ROW EXECUTE FUNCTION public.{function_q}()",
    )
    REGISTERED_TRIGGERS.add((table, trigger))


def create_check_function(
    op: Any, name: str, arguments: str, body: str, *, returns: str = "boolean"
) -> None:
    """Create a function for a ``CHECK`` constraint and grant it to every runtime role.

    New functions are not executable by ``PUBLIC``, so without the grant every
    app-role insert into a table whose constraint calls it would fail.
    """
    function_q = quote_identifier(name, "function name")
    roles_q = _grantees(runtime_roles())
    if "$agent_director_body$" in body:
        raise ValueError("function body must not contain its own dollar-quote tag")
    create_sql = f"""
CREATE OR REPLACE FUNCTION public.{function_q}({arguments}) RETURNS {returns}
LANGUAGE sql IMMUTABLE PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $agent_director_body$
{body}
$agent_director_body$
"""
    _execute(op, create_sql)
    _execute(
        op, f"GRANT EXECUTE ON FUNCTION public.{function_q}({arguments}) TO {roles_q}"
    )
    REGISTERED_CHECK_FUNCTIONS[name] = create_sql


def _create_trigger_function(op: Any, name: str, declarations: str, body: str) -> str:
    """Create a plpgsql trigger function that calls no other platform function."""
    function_q = quote_identifier(name, "function name")
    _execute(
        op,
        f"""
CREATE OR REPLACE FUNCTION public.{function_q}() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $body$
DECLARE
{declarations}
BEGIN
{body}
END
$body$
""",
    )
    return function_q


def _create_trigger(
    op: Any, table: str, trigger: str, timing_and_event: str, function_q: str
) -> None:
    _execute(
        op,
        f"CREATE TRIGGER {quote_identifier(trigger, 'trigger name')} "
        f"{timing_and_event} ON {qualified_table(table)} "
        f"FOR EACH ROW EXECUTE FUNCTION public.{function_q}()",
    )
    REGISTERED_TRIGGERS.add((table, trigger))


def create_override_triggers(
    op: Any, table: str, binding_table: str, binding_column: str
) -> None:
    """Enforce the override rule on a catalogue definition table.

    A definition may override a global definition of the same name, and nothing
    else. Two triggers keep that true under concurrency, always locking the
    target row before its dependants:

    * ``<table>_override_target`` checks the target of ``overrides_id`` on insert
      and on any change of ``overrides_id``, ``name`` or ``is_global``. When an
      existing definition gains or changes its target, it first locks that
      definition ``FOR UPDATE``, which conflicts with a binder's ``FOR KEY SHARE``
      (the binding trigger's read and the foreign key check), so a retarget and a
      bind of the same definition always serialize. It then locks the target
      ``FOR NO KEY UPDATE``, which conflicts with a rename of the target, another
      retarget and a binder's ``FOR NO KEY UPDATE`` but not with the
      ``FOR KEY SHARE`` of an ordinary foreign key reference.
      When an existing definition gains or changes its target, it also rejects
      the write if a project that binds this definition (``binding_table``, with
      the definition in ``binding_column``) binds a different definition that
      already overrides the new target;
    * ``<table>_override_pinned`` locks the row itself (``FOR NO KEY UPDATE``,
      which waits out an uncommitted overrider) and then refuses to change
      ``name`` or ``is_global`` while another row overrides it.
    """
    table_q = qualified_table(table)
    binding_q = qualified_table(binding_table)
    column_q = quote_identifier(binding_column, "column name")
    target_function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_override_target"),
        "  target_name text;\n  target_global boolean;",
        f"""
  IF NEW.overrides_id IS NULL THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF NEW.overrides_id IS DISTINCT FROM OLD.overrides_id THEN
      PERFORM 1 FROM {table_q} AS me WHERE me.id = NEW.id FOR UPDATE;
    END IF;
  END IF;
  SELECT t.name, t.is_global INTO target_name, target_global
    FROM {table_q} AS t WHERE t.id = NEW.overrides_id FOR NO KEY UPDATE;
  IF NOT FOUND OR NOT target_global OR target_name IS DISTINCT FROM NEW.name THEN
    RAISE EXCEPTION 'overrides_id of % must name a global definition with the same name',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;
  IF TG_OP = 'UPDATE' THEN
    IF NEW.overrides_id IS DISTINCT FROM OLD.overrides_id THEN
      IF EXISTS (
        SELECT 1 FROM {binding_q} AS mine
        JOIN {binding_q} AS other
          ON other.project_id = mine.project_id AND other.{column_q} <> mine.{column_q}
        JOIN {table_q} AS d ON d.id = other.{column_q}
        WHERE mine.{column_q} = NEW.id AND d.overrides_id = NEW.overrides_id
      ) THEN
        RAISE EXCEPTION 'a project cannot bind two different overrides of one global definition'
          USING ERRCODE = 'P0001';
      END IF;
    END IF;
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_override_target"),
        "BEFORE INSERT OR UPDATE OF overrides_id, name, is_global",
        target_function,
    )
    pinned_function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_override_pinned"),
        "",
        f"""
  IF NEW.name IS DISTINCT FROM OLD.name OR NEW.is_global IS DISTINCT FROM OLD.is_global THEN
    PERFORM 1 FROM {table_q} AS t WHERE t.id = OLD.id FOR NO KEY UPDATE;
    IF EXISTS (SELECT 1 FROM {table_q} AS o WHERE o.overrides_id = OLD.id) THEN
      RAISE EXCEPTION 'a definition that is overridden cannot change name or is_global'
        USING ERRCODE = 'P0001';
    END IF;
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_override_pinned"),
        "BEFORE UPDATE OF name, is_global",
        pinned_function,
    )


def create_single_override_trigger(
    op: Any, binding_table: str, definition_table: str, definition_column: str
) -> None:
    """Refuse two different overrides of one global in a project's bindings.

    The trigger first reads the bound definition ``FOR KEY SHARE``, which conflicts
    with the ``FOR UPDATE`` that a retarget takes on its own row (so the binder
    waits, then re-reads the new target). It then locks the global row
    ``FOR NO KEY UPDATE``, which serializes concurrent binders under
    ``READ COMMITTED`` without conflicting with the ``FOR KEY SHARE`` that every
    binding of the global itself holds, and rejects the write if the project
    already binds another definition that overrides the same global. Weaker locks
    than ``FOR SHARE`` and ``FOR UPDATE`` matter: two transactions that each hold
    a share lock on the global cannot both upgrade to an exclusive one. The lock
    order, definition and then global, is the same as in the definition's own
    override trigger.

    A missing definition raises ``23503`` here rather than passing: the foreign
    key is checked at the end of the statement, so a data-modifying CTE that wrote
    the binding before the definition would otherwise bind a second override
    unseen. A row without a definition is left for the ``NOT NULL`` constraint.
    """
    binding_q = qualified_table(binding_table)
    definition_q = qualified_table(definition_table)
    column_q = quote_identifier(definition_column, "column name")
    stem = re.sub(r"^project_|_bindings$", "", binding_table)
    function = _create_trigger_function(
        op,
        _derived_name(stem, "agent_director_", "_binding_single_override"),
        "  global_id text;",
        f"""
  IF NEW.{column_q} IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT d.overrides_id INTO global_id FROM {definition_q} AS d
    WHERE d.id = NEW.{column_q} FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the definition bound by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;
  IF global_id IS NULL THEN
    RETURN NEW;
  END IF;
  PERFORM 1 FROM {definition_q} AS g WHERE g.id = global_id FOR NO KEY UPDATE;
  IF EXISTS (
    SELECT 1 FROM {binding_q} AS b JOIN {definition_q} AS d ON d.id = b.{column_q}
    WHERE b.project_id = NEW.project_id AND d.overrides_id = global_id
      AND b.{column_q} <> NEW.{column_q} AND b.id <> NEW.id
  ) THEN
    RAISE EXCEPTION 'a project cannot bind two different overrides of one global definition'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        binding_table,
        _derived_name(binding_table, "", "_single_override"),
        "BEFORE INSERT OR UPDATE",
        function,
    )


def create_credential_scope_trigger(op: Any, table: str, *, rule: str) -> None:
    """Restrict which credential a row's ``credential_id`` may name.

    ``rule`` is ``"integration_binding"`` (a project-scoped credential must belong
    to the row's own ``project_id``, a global one is allowed in every project, and a
    credential made for an integration may be used only with that
    ``integration_id``) or ``"global_only"`` (for a row that is shared across
    projects: only a global credential that does not belong to an outside account,
    because one person's account would serve every project; one that was made for an
    integration always belongs to an account). A credential made for a definition is
    not accepted for an override of it, nor the other way round: an override has a
    transport of its own, so the secret would go to another address. A missing
    credential raises ``23503`` here rather than passing: the foreign key is checked
    at the end of the statement, so a data-modifying CTE that wrote the row before
    the credential would otherwise skip the rule. The compared columns and the id of
    a credential never change (``make_immutable_columns``), and the read takes ``FOR
    KEY SHARE``, the lock of the foreign key check, so another session cannot delete
    the credential and store a different one under its id before that check.
    """
    conditions = {
        "integration_binding": (
            "c_scope = 'project' AND c_project IS DISTINCT FROM NEW.project_id",
            "a project credential can be used only in its own project",
            "BEFORE INSERT OR UPDATE OF credential_id, project_id, integration_id",
        ),
        "global_only": (
            "c_scope <> 'global'",
            "only a global credential can be used here",
            "BEFORE INSERT OR UPDATE OF credential_id",
        ),
    }
    if rule not in conditions:
        raise ValueError(f"unknown credential rule: {rule!r}")
    condition, message, event = conditions[rule]
    if rule == "integration_binding":
        extra_checks_sql = """
  IF c_integration IS NOT NULL
     AND c_integration IS DISTINCT FROM NEW.integration_id THEN
    RAISE EXCEPTION 'the credential was made for another integration'
      USING ERRCODE = 'P0001';
  END IF;"""
    else:
        extra_checks_sql = """
  IF c_account IS NOT NULL THEN
    RAISE EXCEPTION 'a credential of an outside account cannot be used here'
      USING ERRCODE = 'P0001';
  END IF;"""
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_credential_scope"),
        "  c_scope text;\n  c_project text;\n  c_integration text;\n  c_account text;",
        f"""
  IF NEW.credential_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT c.scope, c.project_id, c.integration_id, c.account_id
    INTO c_scope, c_project, c_integration, c_account
    FROM public.credentials AS c WHERE c.id = NEW.credential_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the credential named by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;
  IF {condition} THEN
    RAISE EXCEPTION '{message}' USING ERRCODE = 'P0001';
  END IF;{extra_checks_sql}
  RETURN NEW;""",
    )
    _create_trigger(
        op, table, _derived_name(table, "", "_credential_scope"), event, function
    )


# Shared by the triggers that check an account, in the order of their locks: the first
# sets ``a_provider`` and ``a_area``, which the others need.
_READ_ACCOUNT = """
  SELECT a.provider, a.area_id INTO a_provider, a_area
    FROM public.outside_accounts AS a WHERE a.id = NEW.account_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the account named by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;"""
_SAME_PROVIDER = """
  SELECT i.provider INTO i_provider
    FROM public.integrations AS i WHERE i.id = NEW.integration_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the integration named by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;
  IF i_provider IS DISTINCT FROM a_provider THEN
    RAISE EXCEPTION 'the account and the integration have different providers'
      USING ERRCODE = 'P0001';
  END IF;"""
_PROJECT_HAS_AREA = """
  PERFORM 1 FROM public.project_areas AS p
    WHERE p.project_id = NEW.project_id AND p.area_id = a_area FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the project does not have the area of the account'
      USING ERRCODE = 'P0001';
  END IF;"""


def create_binding_account_trigger(op: Any, table: str) -> None:
    """Restrict which account and credential an integration binding may name.

    A binding without an account has no credential. Otherwise the integration's
    provider is the account's, the credential (if any) belongs to the account, and
    the project has the account's area.

    The rows are read in the order credential, account, integration, project area,
    each ``FOR KEY SHARE``. That is enough: a compared column never changes once it is
    set, except the project and area of a ``project_areas`` row, which are its primary
    key, so a change of them waits. It must not be stronger: the single-override
    trigger locks an integration ``FOR NO KEY UPDATE`` afterwards, so two binders that
    both held a ``FOR SHARE`` lock would wait for each other. A credential, account or
    integration that does not exist raises ``23503`` here, because the foreign keys are
    checked at the end of the statement. A project without the area breaks a rule
    (``P0001``).
    """
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_account"),
        "  c_account text;\n  a_provider text;\n  a_area text;\n  i_provider text;",
        f"""
  IF NEW.account_id IS NULL THEN
    IF NEW.credential_id IS NOT NULL THEN
      RAISE EXCEPTION 'a binding without an account cannot have a credential'
        USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
  END IF;
  IF NEW.credential_id IS NOT NULL THEN
    SELECT c.account_id INTO c_account
      FROM public.credentials AS c WHERE c.id = NEW.credential_id FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'the credential named by % must exist first', TG_TABLE_NAME
        USING ERRCODE = '23503';
    END IF;
  END IF;{_READ_ACCOUNT}{_SAME_PROVIDER}
  IF NEW.credential_id IS NOT NULL
     AND c_account IS DISTINCT FROM NEW.account_id THEN
    RAISE EXCEPTION 'the credential does not belong to the account'
      USING ERRCODE = 'P0001';
  END IF;{_PROJECT_HAS_AREA}
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_account"),
        "BEFORE INSERT OR UPDATE OF account_id, credential_id, integration_id, project_id",
        function,
    )


def create_credential_account_trigger(op: Any) -> None:
    """Restrict which account a credential may name.

    A credential of a project, or one made for an integration, has an account (two
    CHECKs). For an integration it must be one of its provider, or no binding could
    ever use the credential. For a project, the project needs the area of the
    account, or a project export would carry an account of an area that the project
    does not have. The trigger fires on ``INSERT`` only, because the compared
    columns of a credential never change, and it reads the rows in the order of the
    binding's trigger.
    """
    function = _create_trigger_function(
        op,
        "agent_director_credentials_account",
        "  a_provider text;\n  a_area text;\n  i_provider text;",
        f"""
  IF NEW.account_id IS NULL THEN
    RETURN NEW;
  END IF;{_READ_ACCOUNT}
  IF NEW.integration_id IS NOT NULL THEN{_SAME_PROVIDER}
  END IF;
  IF NEW.project_id IS NOT NULL THEN{_PROJECT_HAS_AREA}
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(op, "credentials", "credentials_account", "BEFORE INSERT", function)


def create_area_in_use_trigger(op: Any) -> None:
    """Refuse to take an area from a project that uses an account of it.

    The trigger first locks its own row ``FOR UPDATE``, which waits for a binder
    that has read the row ``FOR KEY SHARE`` and has not committed, and then looks
    for bindings and project credentials with an account of the area. They all have
    the owner of the row (composite foreign keys). The lookups of accounts and
    credentials name it, so that they can use the indexes that start with it; the
    lookup of bindings starts with the project.
    """
    function = _create_trigger_function(
        op,
        "agent_director_project_areas_in_use",
        "",
        """
  IF TG_OP = 'UPDATE' THEN
    IF NEW.project_id = OLD.project_id AND NEW.area_id = OLD.area_id THEN
      RETURN NEW;
    END IF;
  END IF;
  PERFORM 1 FROM public.project_areas AS mine
    WHERE mine.project_id = OLD.project_id AND mine.area_id = OLD.area_id FOR UPDATE;
  IF EXISTS (
    SELECT 1 FROM public.outside_accounts AS a
    WHERE a.owner_id = OLD.owner_id AND a.area_id = OLD.area_id AND (
      EXISTS (SELECT 1 FROM public.project_integration_bindings AS b
              WHERE b.project_id = OLD.project_id AND b.account_id = a.id)
      OR EXISTS (SELECT 1 FROM public.credentials AS c
                 WHERE c.owner_id = OLD.owner_id
                   AND c.project_id = OLD.project_id AND c.account_id = a.id))
  ) THEN
    RAISE EXCEPTION 'the project uses an account of this area'
      USING ERRCODE = 'P0001';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "project_areas",
        "project_areas_in_use",
        "BEFORE DELETE OR UPDATE OF project_id, area_id",
        function,
    )


def create_lineage_parent_trigger(op: Any, table: str) -> None:
    """Require a new child row's ``lineage_root_id`` to equal its parent's.

    ``table`` has ``id``, ``project_id``, ``parent_task_id`` and
    ``lineage_root_id``. The trigger fires on ``INSERT`` only, because the parent
    pointer and the root are immutable afterwards (``make_immutable_columns``), so
    the compared value can never change under a stored row. It reads the parent
    ``FOR KEY SHARE``, the same lock the foreign key check takes: a concurrent
    delete of the parent (``FOR UPDATE``) makes the insert wait, and the insert
    then finds no parent. The row it locks is the parent's and it takes no
    other, so no lock order can invert.

    A missing parent raises ``23503`` (foreign key violation) here rather than
    passing: the foreign key is checked at the end of the statement, so a
    multi-row ``INSERT`` that listed a child before its parent would otherwise
    skip the root comparison and could store a wrong root or a cycle. A parent
    listed earlier in the same statement is visible to this read, so a
    parent-first multi-row ``INSERT`` is accepted. A root mismatch raises
    ``P0001``.
    """
    table_q = qualified_table(table)
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_lineage_parent"),
        "  parent_root text;",
        f"""
  IF NEW.parent_task_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT p.lineage_root_id INTO parent_root FROM {table_q} AS p
    WHERE p.project_id = NEW.project_id AND p.id = NEW.parent_task_id
    FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the parent task of a child task must exist first'
      USING ERRCODE = '23503';
  END IF;
  IF parent_root IS DISTINCT FROM NEW.lineage_root_id THEN
    RAISE EXCEPTION 'a child task must keep the lineage root of its parent'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_lineage_parent"),
        "BEFORE INSERT",
        function,
    )


def create_workflow_profile_no_downgrade_trigger(op: Any, table: str) -> None:
    """Reject downgrading ``workflow_profile`` from ``full`` on automated tasks.

    An ``external_event`` or ``schedule`` task at ``full`` may not be updated to
    a lighter profile; a light task may still escalate to ``full`` when it
    outgrows its profile. ``operator`` tasks retain profile override flexibility,
    and ``supervisor`` and ``agent`` tasks are already restricted to ``full`` by
    ``ck_tasks_light_profile_allowed_origin``.
    """
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_workflow_profile_no_downgrade"),
        "",
        """
  IF OLD.task_origin IN ('external_event', 'schedule')
    AND OLD.workflow_profile = 'full'
    AND NEW.workflow_profile <> 'full'
  THEN
    RAISE EXCEPTION 'external_event and schedule tasks cannot be downgraded from full'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_workflow_profile_no_downgrade"),
        "BEFORE UPDATE OF workflow_profile",
        function,
    )


def create_parent_first_trigger(
    op: Any,
    table: str,
    parent_column: str,
    *,
    key_columns: Sequence[str] = ("project_id",),
    lock: bool = True,
) -> None:
    """Require the parent a new row names to be stored already.

    ``table`` has ``id``, ``project_id`` and ``parent_column``, a self-reference
    whose foreign key is on ``key_columns`` and ``parent_column`` and named by the
    convention. That key is checked at the end of the statement, so rows of one
    multi-row ``INSERT`` could name each other and form a cycle. The trigger
    raises the key's own ``23503`` for a parent that is not visible yet; a parent
    listed earlier in the same statement is. It fires on ``INSERT`` only, because
    the parent pointer, the project and the id are immutable afterwards
    (``make_immutable_columns`` or ``make_append_only``). It reads the parent
    ``FOR KEY SHARE``, the lock the foreign key check takes; an append-only table
    passes ``lock=False``, because the app role cannot lock a row it cannot
    update, and the foreign key check then waits for a concurrent delete. A row
    that names itself is left for the ``CHECK``.
    """
    table_q = qualified_table(table)
    parent_q = quote_identifier(parent_column, "column name")
    constraint = _constraint_literal(
        f"fk_{table}_{'_'.join([*key_columns, parent_column])}_{table}"
    )
    lock_sql = "\n    FOR KEY SHARE" if lock else ""
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_parent_first"),
        "",
        f"""
  IF NEW.{parent_q} IS NULL OR NEW.{parent_q} = NEW.id THEN
    RETURN NEW;
  END IF;
  PERFORM 1 FROM {table_q} AS p
    WHERE p.project_id = NEW.project_id AND p.id = NEW.{parent_q}{lock_sql};
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the parent row named by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503', CONSTRAINT = {constraint};
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_parent_first"),
        "BEFORE INSERT",
        function,
    )


def create_run_task_trigger(op: Any, table: str) -> None:
    """Require the run a new row names to be a run of the row's own task.

    ``table`` is append-only and has ``project_id``, ``task_id`` and a nullable
    ``run_id`` with the foreign key ``fk_<table>_project_id_run_id_runs``. A run
    may have no task (an interactive run), and such a run may be named by a row
    of any task of its project, which no foreign key can express. The task, the
    project and the id of a run are immutable, so the check on ``INSERT`` holds
    for good. The run is read ``FOR KEY SHARE``, the lock of the foreign key check,
    so another session cannot delete it and store a run of another task under its
    id before that check. A run that is not visible yet raises that key's
    ``23503``, a run of another task ``P0001``.
    """
    constraint = _constraint_literal(f"fk_{table}_project_id_run_id_runs")
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_run_task"),
        "  run_task text;",
        f"""
  IF NEW.run_id IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT r.task_id INTO run_task FROM public.runs AS r
    WHERE r.project_id = NEW.project_id AND r.id = NEW.run_id
    FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the run named by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503', CONSTRAINT = {constraint};
  END IF;
  IF run_task IS NOT NULL AND run_task IS DISTINCT FROM NEW.task_id THEN
    RAISE EXCEPTION 'the run named by % belongs to another task', TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op, table, _derived_name(table, "", "_run_task"), "BEFORE INSERT", function
    )


def create_revocation_trigger(op: Any, table: str) -> None:
    """Refuse a native revoke that has no earlier approval by the same approver.

    ``table`` is append-only and records approvals of an artifact: ``project_id``,
    ``artifact_id``, ``action`` (``approve`` or ``revoke``), the approver
    (``actor_kind`` and ``user_id``) and ``decided_at``. The approver of a human
    row is its user; a virtual developer has no identity here, so all of them
    are one approver. The approval may be an imported one, and one decided at the
    same time counts. An imported row is not checked: a restore writes rows in
    the order of their ids, and an imported revoke has no effect anyway. It
    takes no lock; an approval that is not committed yet is not found.
    """
    table_q = qualified_table(table)
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_revocation"),
        "",
        f"""
  IF NEW.action IS DISTINCT FROM 'revoke' OR NEW.origin = 'import' THEN
    RETURN NEW;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM {table_q} AS a
    WHERE a.project_id = NEW.project_id AND a.artifact_id = NEW.artifact_id
      AND a.action = 'approve' AND a.actor_kind = NEW.actor_kind
      AND a.user_id IS NOT DISTINCT FROM NEW.user_id
      AND a.decided_at <= NEW.decided_at
  ) THEN
    RAISE EXCEPTION 'a revoke in % has no earlier approval by its approver',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op, table, _derived_name(table, "", "_revocation"), "BEFORE INSERT", function
    )


def create_zone_sign_off_trigger(op: Any) -> None:
    """Tie a ``path_zone_overrides`` row to its profile and require a sign-off.

    Both tables are append-only, so an ``INSERT`` trigger is enough.

    * The profile must have been written by the current transaction, so nobody
      adds a zone to a stored profile. A visible row whose inserting transaction
      is still in progress was written by the current one, in it or in one of
      its savepoints: any other transaction's row is visible only once that
      transaction has committed. ``xmin`` holds the low 32 bits of the
      transaction id, which are extended to the full id nearest the current one.
      A row too old for that maps to a recent id that shares those bits. It is
      refused as well unless that very transaction is running at this moment, one
      id in four billion.
    * A tier below ``inferred_floor_tier`` needs the sign-off (``attested_at``;
      a ``CHECK`` keeps its columns together). The floor is what the project's
      own override is measured against. It is stored with the profile and never
      changes, unlike the effective tier, which moves when an override lapses.

    A profile that is not visible yet raises the foreign key's ``23503``.
    """
    constraint = _constraint_literal(
        "fk_path_zone_overrides_project_id_risk_profile_id_project_risk_profiles"
    )
    function = _create_trigger_function(
        op,
        "agent_director_path_zone_overrides_sign_off",
        "  floor_tier text;\n  written bigint;\n  current_xact bigint;",
        f"""
  SELECT p.inferred_floor_tier, p.xmin::text::bigint INTO floor_tier, written
    FROM public.project_risk_profiles AS p
    WHERE p.project_id = NEW.project_id AND p.id = NEW.risk_profile_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the risk profile of a zone override must exist first'
      USING ERRCODE = '23503', CONSTRAINT = {constraint};
  END IF;
  current_xact := pg_current_xact_id()::text::bigint;
  written := current_xact - 2147483648
    + ((written - current_xact + 2147483648) & 4294967295);
  IF written < 0
     OR pg_xact_status(written::text::xid8) IS DISTINCT FROM 'in progress' THEN
    RAISE EXCEPTION 'a zone override must be written together with its risk profile'
      USING ERRCODE = 'P0001';
  END IF;
  IF NEW.tier COLLATE "C" < floor_tier COLLATE "C" AND NEW.attested_at IS NULL THEN
    RAISE EXCEPTION 'a zone override below the inferred floor needs a sign-off'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "path_zone_overrides",
        "path_zone_overrides_sign_off",
        "BEFORE INSERT",
        function,
    )


def create_sequential_revision_trigger(
    op: Any, table: str, parent_column: str, *, number_column: str = "revision"
) -> None:
    """Require a new row's ``number_column`` to be its parent's highest number plus one.

    ``table`` is append-only and has ``UNIQUE (<parent_column>, <number_column>)``.
    The trigger fires on ``INSERT`` only: a row's parent and number never change
    afterwards. It reads the highest stored number of the parent without a lock,
    which is sound because the unique constraint is the serializer. The app role
    can never delete a row, and the owner can delete only through a deliberate
    manual bypass of the purge setting, so a read can only be at or below the
    true maximum: a stale read
    expects a number that a concurrent writer already holds, and the unique index
    makes the later writer wait and then fail with ``23505``, while a number that
    skips ahead is refused here with ``P0001``. A gap is therefore impossible. A
    parent without rows expects ``1``. The rows of one multi-row ``INSERT`` are
    visible to each other, so they must be listed in number order. A row without a
    parent or a number is left for the ``NOT NULL`` constraints.
    """
    table_q = qualified_table(table)
    parent_q = quote_identifier(parent_column, "column name")
    number_q = quote_identifier(number_column, "column name")
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_sequential"),
        "  expected_number integer;",
        f"""
  IF NEW.{parent_q} IS NULL OR NEW.{number_q} IS NULL THEN
    RETURN NEW;
  END IF;
  SELECT coalesce(max(r.{number_q}), 0) + 1 INTO expected_number
    FROM {table_q} AS r WHERE r.{parent_q} = NEW.{parent_q};
  IF NEW.{number_q} <> expected_number THEN
    RAISE EXCEPTION 'a new row of % must take the next number after the highest one',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_sequential"),
        "BEFORE INSERT",
        function,
    )


_TRIGGER_EVENTS = ("INSERT", "INSERT OR UPDATE")


def create_not_in_future_trigger(
    op: Any, table: str, column: str, *, events: str = "INSERT"
) -> None:
    """Reject a write whose ``column`` (a timestamp) is later than ``statement_timestamp()``.

    ``events`` is ``INSERT`` or ``INSERT OR UPDATE``. A CHECK cannot call a
    clock function: it would be re-evaluated against a stored row it never sees
    again. One clock rule holds for every time trigger: an upper bound uses
    ``statement_timestamp()``, so a value stamped earlier in the same
    transaction (``clock_timestamp()`` or a client clock) passes, and a recency
    lower bound uses ``now()``, so a value that defaults to ``now()`` passes
    however long the transaction runs. It reads no other row and takes no lock.
    """
    if events not in _TRIGGER_EVENTS:
        raise ValueError(f"events must be one of {_TRIGGER_EVENTS}")
    column_q = quote_identifier(column, "column name")
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_not_in_future"),
        "",
        f"""
  IF NEW.{column_q} IS NOT NULL AND NEW.{column_q} > statement_timestamp() THEN
    RAISE EXCEPTION 'a time recorded in % cannot be in the future', TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_not_in_future"),
        f"BEFORE {events}",
        function,
    )


def create_native_recency_trigger(
    op: Any,
    table: str,
    column: str,
    *,
    tolerance_seconds: int,
    events: str = "INSERT",
    check_updates_for_all_origins: bool = False,
) -> None:
    """Bound a native row's ``column`` (a timestamp) to the moment it is written.

    On a write of a row with ``origin = 'native'``, ``column`` may not be later
    than ``statement_timestamp()`` nor more than ``tolerance_seconds`` before
    ``now()``. The upper bound follows the clock rule of
    ``create_not_in_future_trigger``; the lower bound uses the transaction time,
    so a value that defaults to ``now()`` passes however long the transaction
    runs. ``events`` is
    ``INSERT`` or ``INSERT OR UPDATE``; an update that leaves ``column`` unchanged
    is not checked. A row with another origin keeps the time it carries on
    ``INSERT``. With ``check_updates_for_all_origins`` the bound also applies to
    every ``UPDATE`` that sets ``column``, whatever the row's origin, so a row
    inserted without a time cannot be stamped with an old one later. Without
    the bound a native row could be backdated to look older than it is. It reads
    no other row and takes no lock.
    """
    if events not in _TRIGGER_EVENTS:
        raise ValueError(f"events must be one of {_TRIGGER_EVENTS}")
    column_q = quote_identifier(column, "column name")
    seconds = int(tolerance_seconds)
    if seconds < 0:
        raise ValueError("tolerance_seconds must not be negative")
    unchanged_sql = ""
    if events == "INSERT OR UPDATE":
        unchanged_sql = f"""
  IF TG_OP = 'UPDATE' AND NEW.{column_q} IS NOT DISTINCT FROM OLD.{column_q} THEN
    RETURN NEW;
  END IF;"""
    origin_sql = "NEW.origin = 'native'"
    if check_updates_for_all_origins:
        if events != "INSERT OR UPDATE":
            raise ValueError("check_updates_for_all_origins needs INSERT OR UPDATE")
        origin_sql = f"(TG_OP = 'UPDATE' OR {origin_sql})"
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_recent"),
        "",
        f"""{unchanged_sql}
  IF {origin_sql} AND NEW.{column_q} IS NOT NULL
     AND (NEW.{column_q} > statement_timestamp()
          OR NEW.{column_q} < now() - interval '{seconds} seconds') THEN
    RAISE EXCEPTION 'a native time recorded in % must be current', TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op, table, _derived_name(table, "", "_recent"), f"BEFORE {events}", function
    )


def create_no_extension_trigger(
    op: Any, table: str, start_column: str, end_column: str
) -> None:
    """Refuse an ``UPDATE`` that moves the end of a period without starting a new one.

    While ``start_column`` is unchanged, ``end_column`` may keep its value or be
    set earlier. A later end, or none, would revive a period that had expired or
    prolong one without what a new start requires. It reads no other row and
    takes no lock.
    """
    start_q = quote_identifier(start_column, "column name")
    end_q = quote_identifier(end_column, "column name")
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_no_extension"),
        "",
        f"""
  IF NEW.{start_q} IS NOT DISTINCT FROM OLD.{start_q}
     AND OLD.{end_q} IS NOT NULL
     AND (NEW.{end_q} IS NULL OR NEW.{end_q} > OLD.{end_q}) THEN
    RAISE EXCEPTION 'the period of a % cannot be extended without a new start',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_no_extension"),
        "BEFORE UPDATE",
        function,
    )


def make_delete_guarded(op: Any, table: str) -> None:
    """Allow rows of ``table`` to be removed only by the purge functions.

    Every runtime role loses ``DELETE`` and ``TRUNCATE``, and triggers reject both for
    every other writer, exactly as for an append-only table: the owner role may
    delete only while the transaction-local purge setting is on. Updates stay
    allowed. A row therefore cannot be deleted and inserted again under the same
    key to shed what its constraints remember.
    """
    roles_q = _grantees(runtime_roles())
    table_q = qualified_table(table)
    delete_trigger = delete_guard_trigger(table)
    truncate_trigger = delete_guard_truncate_trigger(table)
    revoked = ", ".join(DELETE_GUARDED_REVOKED_PRIVILEGES)
    _execute(op, f"REVOKE {revoked} ON {table_q} FROM {roles_q}")
    _execute(
        op,
        f"CREATE TRIGGER {quote_identifier(delete_trigger, 'trigger name')} "
        f"BEFORE DELETE ON {table_q} FOR EACH ROW "
        f"EXECUTE FUNCTION public.{REJECT_MUTATION_FUNCTION}()",
    )
    _execute(
        op,
        f"CREATE TRIGGER {quote_identifier(truncate_trigger, 'trigger name')} "
        f"BEFORE TRUNCATE ON {table_q} FOR EACH STATEMENT "
        f"EXECUTE FUNCTION public.{REJECT_MUTATION_FUNCTION}()",
    )
    REGISTERED_TRIGGERS.add((table, delete_trigger))
    REGISTERED_TRIGGERS.add((table, truncate_trigger))


def create_human_decision_trigger(
    op: Any,
    table: str,
    decision_column: str,
    *,
    decision_kind: str,
    user_column: str | None = None,
    subject_table: str | None = None,
    outcome: str | None = None,
    at_column: str | None = None,
    at_window_seconds: int | None = None,
) -> None:
    """Require the decision a row cites to be a human decision of one kind.

    With ``at_column`` (the time the row takes effect) the decision must also
    have occurred at or before it, and, with ``at_window_seconds``, no more than
    that long before it, so an old decision can never back a new period whatever
    the history of the row. An ``UPDATE`` cannot set ``at_column`` back to
    ``NULL``. When an ``UPDATE`` moves ``at_column`` to a new
    non-null time, the row is renewed and must cite a different decision that was
    made after the previous ``at_column``, so a decision backs one period only.

    The cited ``decisions`` row must belong to the row's own project, have
    ``decision_kind`` and ``actor_kind = 'human'``, be native when the citing row
    is native or the write is an ``UPDATE`` (an imported attestation never counts
    for a native row or for a later change of any row, while a row may be
    inserted as an import with the imported decision it was restored with), and,
    when given, be made by
    the user in ``user_column``, name the row itself as its subject
    (``subject_type = subject_table`` and ``subject_id`` equal to the row's
    ``id``) and carry ``outcome``. A violation raises ``P0001``. A missing
    decision raises ``23503`` here rather than passing: the foreign key is
    checked only at the end of the statement, so letting a row through would
    leave its attribution unchecked until then. A decision written by a
    data-modifying CTE of the same statement is read like any other.

    The decision is read without a row lock. A decision is append-only, so the
    attributes read cannot change, and the app role cannot lock a row it cannot
    update. The composite foreign key to the decision takes the ``FOR KEY SHARE``
    lock itself, so a purge deleting the decision concurrently makes the
    insert wait at the end of the statement and then fail with ``23503``. On
    ``UPDATE`` the check is skipped when the decision, the project, the id and
    the user column are unchanged, because the same decision then passes again.
    A row without a decision, a project, an id or a user returns unchecked, for
    the ``NOT NULL`` and ``CHECK`` constraints to reject.
    """
    if at_window_seconds is not None and (at_column is None or at_window_seconds <= 0):
        raise ValueError("at_window_seconds must be positive and needs at_column")
    decision_q = quote_identifier(decision_column, "column name")
    user_q = (
        None if user_column is None else quote_identifier(user_column, "column name")
    )
    kind_literal = quote_literal(decision_kind, "decision kind")
    conditions = [
        f"d_kind IS DISTINCT FROM {kind_literal}",
        "d_actor IS DISTINCT FROM 'human'",
        "d_project IS DISTINCT FROM NEW.project_id",
        (
            "((TG_OP = 'UPDATE' OR NEW.origin = 'native')"
            " AND d_origin IS DISTINCT FROM 'native')"
        ),
    ]
    unchanged = [
        f"NEW.{decision_q} IS NOT DISTINCT FROM OLD.{decision_q}",
        "NEW.project_id IS NOT DISTINCT FROM OLD.project_id",
        "NEW.id IS NOT DISTINCT FROM OLD.id",
    ]
    guards = [f"NEW.{decision_q} IS NULL", "NEW.project_id IS NULL"]
    if user_q is not None:
        conditions.append(f"d_user IS DISTINCT FROM NEW.{user_q}")
        unchanged.append(f"NEW.{user_q} IS NOT DISTINCT FROM OLD.{user_q}")
        guards.append(f"NEW.{user_q} IS NULL")
    if subject_table is not None:
        table_literal = quote_literal(subject_table, "subject table")
        conditions.append(f"d_subject_type IS DISTINCT FROM {table_literal}")
        conditions.append("d_subject_id IS DISTINCT FROM NEW.id")
        guards.append("NEW.id IS NULL")
    if outcome is not None:
        conditions.append(
            f"d_outcome IS DISTINCT FROM {quote_literal(outcome, 'decision outcome')}"
        )
    renewal_sql = ""
    clearing_sql = ""
    if at_column is not None:
        at_q = quote_identifier(at_column, "column name")
        window = ""
        if at_window_seconds is not None:
            window = (
                f" OR d_occurred < NEW.{at_q} - interval '{at_window_seconds} seconds'"
            )
        conditions.append(
            f"(NEW.{at_q} IS NOT NULL AND (d_occurred > NEW.{at_q}{window}))"
        )
        unchanged.append(f"NEW.{at_q} IS NOT DISTINCT FROM OLD.{at_q}")
        clearing_sql = f"""
  IF TG_OP = 'UPDATE' AND OLD.{at_q} IS NOT NULL AND NEW.{at_q} IS NULL THEN
    RAISE EXCEPTION 'the time of a % cannot be cleared', TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;"""
        renewal_sql = f"""
  IF TG_OP = 'UPDATE' AND NEW.{at_q} IS NOT NULL
     AND NEW.{at_q} IS DISTINCT FROM OLD.{at_q}
     AND (NEW.{decision_q} IS NOT DISTINCT FROM OLD.{decision_q}
          OR (OLD.{at_q} IS NOT NULL AND d_occurred <= OLD.{at_q})) THEN
    RAISE EXCEPTION 'a renewed % needs a decision made after the previous one',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;"""
    guard_sql = " OR ".join(guards)
    unchanged_sql = " AND ".join(unchanged)
    violation_sql = " OR ".join(conditions)
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", "_decision_check"),
        "  d_kind text;\n  d_actor text;\n  d_project text;\n  d_user text;\n"
        "  d_subject_type text;\n  d_subject_id text;\n  d_outcome text;\n"
        "  d_occurred timestamptz;\n  d_origin text;",
        f"""{clearing_sql}
  IF {guard_sql} THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' AND {unchanged_sql} THEN
    RETURN NEW;
  END IF;
  SELECT d.decision_kind, d.actor_kind, d.project_id, d.actor_user_id,
         d.subject_type, d.subject_id, d.outcome, d.occurred_at,
         d.origin
    INTO d_kind, d_actor, d_project, d_user, d_subject_type, d_subject_id,
         d_outcome, d_occurred, d_origin
    FROM public.decisions AS d WHERE d.id = NEW.{decision_q};
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the decision cited by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;
  IF {violation_sql} THEN
    RAISE EXCEPTION 'the decision cited by % does not satisfy its attribution rule',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;{renewal_sql}
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", "_decision_check"),
        "BEFORE INSERT OR UPDATE",
        function,
    )


def create_permission_decision_trigger(
    op: Any,
    table: str,
    decision_column: str,
    *,
    name_suffix: str,
    user_column: str,
    subject_table: str,
    allow_break_glass: bool = False,
    outcome: str | None = None,
    outcome_column: str | None = None,
) -> None:
    """Require a cited permission decision to be a surface-checked human decision.

    Reads ``public.decisions`` without ``FOR KEY SHARE`` (matching
    ``create_human_decision_trigger``: ``decisions`` is append-only and the
    composite FK handles delete locking). Enforces ``decision_kind = 'permission'``,
    ``actor_kind = 'human'``, project/user/subject match, interactive surface
    (``ui``, ``cli``, ``acp``, ``slack``; adding ``break_glass`` strictly when
    ``allow_break_glass=True``), native origin on native inserts or any update,
    and expected outcome (either fixed ``outcome`` or derived from
    ``outcome_column`` on ``permission_requests``).
    """
    if (outcome is None) == (outcome_column is None):
        raise ValueError("exactly one of outcome or outcome_column must be set")
    suffix = validate_identifier(name_suffix, "trigger suffix")
    decision_q = quote_identifier(decision_column, "column name")
    user_q = quote_identifier(user_column, "column name")
    table_literal = quote_literal(subject_table, "subject table")
    surfaces = (
        "'ui', 'cli', 'acp', 'slack', 'break_glass'"
        if allow_break_glass
        else "'ui', 'cli', 'acp', 'slack'"
    )
    conditions = [
        "d_kind IS DISTINCT FROM 'permission'",
        "d_actor IS DISTINCT FROM 'human'",
        "d_project IS DISTINCT FROM NEW.project_id",
        f"d_user IS DISTINCT FROM NEW.{user_q}",
        f"d_subject_type IS DISTINCT FROM {table_literal}",
        "d_subject_id IS DISTINCT FROM NEW.id",
        f"(d_surface IS NULL OR d_surface NOT IN ({surfaces}))",
        (
            "((TG_OP = 'UPDATE' OR NEW.origin = 'native')"
            " AND d_origin IS DISTINCT FROM 'native')"
        ),
    ]
    unchanged = [
        f"NEW.{decision_q} IS NOT DISTINCT FROM OLD.{decision_q}",
        "NEW.project_id IS NOT DISTINCT FROM OLD.project_id",
        "NEW.id IS NOT DISTINCT FROM OLD.id",
        f"NEW.{user_q} IS NOT DISTINCT FROM OLD.{user_q}",
    ]
    if outcome is not None:
        conditions.append(
            f"d_outcome IS DISTINCT FROM {quote_literal(outcome, 'decision outcome')}"
        )
    else:
        assert outcome_column is not None
        outcome_q = quote_identifier(outcome_column, "column name")
        # On ``permission_requests``: approved/denied match the status directly;
        # imported consumed/expired rows with a decision must cite an approved
        # decision; any other status introducing a decision is rejected.
        conditions.append(
            f"NOT ("
            f"(NEW.{outcome_q} IN ('approved', 'denied')"
            f" AND d_outcome IS NOT DISTINCT FROM NEW.{outcome_q})"
            f" OR (TG_OP = 'INSERT' AND NEW.origin = 'import'"
            f" AND NEW.{outcome_q} IN ('consumed', 'expired')"
            f" AND d_outcome IS NOT DISTINCT FROM 'approved'))"
        )
        # Skip re-check on ``approved -> consumed | expired`` when the decision
        # attribution columns are unchanged, while still checking if status
        # changes to ``approved`` or ``denied``.
        unchanged.append(
            f"(NEW.{outcome_q} IS NOT DISTINCT FROM OLD.{outcome_q}"
            f" OR NEW.{outcome_q} IN ('consumed', 'expired'))"
        )
    guards = [
        f"NEW.{decision_q} IS NULL",
        "NEW.project_id IS NULL",
        f"NEW.{user_q} IS NULL",
        "NEW.id IS NULL",
    ]
    guard_sql = " OR ".join(guards)
    unchanged_sql = " AND ".join(unchanged)
    violation_sql = " OR ".join(conditions)
    function = _create_trigger_function(
        op,
        _derived_name(table, "agent_director_", f"_{suffix}_decision_check"),
        "  d_kind text;\n  d_actor text;\n  d_project text;\n  d_user text;\n"
        "  d_subject_type text;\n  d_subject_id text;\n  d_outcome text;\n"
        "  d_surface text;\n  d_origin text;",
        f"""  IF {guard_sql} THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'UPDATE' AND {unchanged_sql} THEN
    RETURN NEW;
  END IF;
  SELECT d.decision_kind, d.actor_kind, d.project_id, d.actor_user_id,
         d.subject_type, d.subject_id, d.outcome, d.surface, d.origin
    INTO d_kind, d_actor, d_project, d_user, d_subject_type, d_subject_id,
         d_outcome, d_surface, d_origin
    FROM public.decisions AS d WHERE d.id = NEW.{decision_q};
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the decision cited by % must exist first', TG_TABLE_NAME
      USING ERRCODE = '23503';
  END IF;
  IF {violation_sql} THEN
    RAISE EXCEPTION 'the decision cited by % does not satisfy its permission attribution rule',
      TG_TABLE_NAME USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        table,
        _derived_name(table, "", f"_{suffix}_decision_check"),
        "BEFORE INSERT OR UPDATE",
        function,
    )


def create_run_taint_triggers(op: Any) -> None:
    """Enforce monotonic ``runs.tainted_at`` and parent-to-child taint inheritance."""
    monotonic_fn = _create_trigger_function(
        op,
        "agent_director_runs_tainted_at_monotonic",
        "",
        """  IF OLD.tainted_at IS NOT NULL
     AND NEW.tainted_at IS DISTINCT FROM OLD.tainted_at THEN
    RAISE EXCEPTION 'runs.tainted_at is monotonic and cannot be cleared or changed'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "runs",
        "runs_tainted_at_monotonic",
        "BEFORE UPDATE",
        monotonic_fn,
    )
    inherit_fn = _create_trigger_function(
        op,
        "agent_director_runs_inherit_parent_taint",
        "  parent_tainted timestamptz;",
        """  IF NEW.origin <> 'import'
     AND NEW.parent_run_id IS NOT NULL
     AND NEW.parent_run_id IS DISTINCT FROM NEW.id
     AND NEW.tainted_at IS NULL THEN
    SELECT r.tainted_at INTO parent_tainted
      FROM public.runs AS r
     WHERE r.project_id = NEW.project_id AND r.id = NEW.parent_run_id
       FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'parent run cited by runs must exist first'
        USING ERRCODE = '23503',
              CONSTRAINT = 'fk_runs_project_id_parent_run_id_runs';
    END IF;
    IF parent_tainted IS NOT NULL THEN
      NEW.tainted_at := parent_tainted;
    END IF;
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "runs",
        "runs_inherit_parent_taint",
        "BEFORE INSERT",
        inherit_fn,
    )
    no_delete_tainted_fn = _create_trigger_function(
        op,
        "agent_director_runs_tainted_no_delete",
        "",
        f"""  IF OLD.tainted_at IS NOT NULL THEN
    IF current_setting('{PURGE_GUC}', true) = 'on'
       AND pg_has_role(
         current_user,
         (SELECT c.relowner FROM pg_catalog.pg_class AS c WHERE c.oid = TG_RELID),
         'MEMBER'
       ) THEN
      RETURN OLD;
    END IF;
    RAISE EXCEPTION 'tainted runs cannot be deleted outside a purge'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN OLD;""",
    )
    _create_trigger(
        op,
        "runs",
        "runs_tainted_no_delete",
        "BEFORE DELETE",
        no_delete_tainted_fn,
    )


def create_permission_grant_triggers(op: Any) -> None:
    """Enforce binding, person-account, revocation-guard, and rotation rules on grants."""
    binding_fn = _create_trigger_function(
        op,
        "agent_director_permission_grants_binding_check",
        "  b_access text;\n  b_account_id text;\n  a_kind text;\n  a_represents text;",
        """  IF NEW.origin = 'import' THEN
    RETURN NEW;
  END IF;
  IF NEW.revoked_at IS NOT NULL
     OR NEW.revoked_by_user_id IS NOT NULL
     OR NEW.revoke_decision_id IS NOT NULL
     OR NEW.revoke_reason IS NOT NULL THEN
    RAISE EXCEPTION 'native permission_grants must be inserted unrevoked'
      USING ERRCODE = 'P0001';
  END IF;
  SELECT b.access, b.account_id
    INTO b_access, b_account_id
    FROM public.project_integration_bindings AS b
   WHERE b.project_id = NEW.project_id AND b.id = NEW.binding_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'binding cited by permission_grants must exist first'
      USING ERRCODE = '23503';
  END IF;
  IF b_access IS DISTINCT FROM 'change'
     OR b_account_id IS DISTINCT FROM NEW.account_id THEN
    RAISE EXCEPTION 'permission_grants requires a change binding matching account_id'
      USING ERRCODE = 'P0001';
  END IF;
  SELECT a.kind, a.represents_user_id
    INTO a_kind, a_represents
    FROM public.outside_accounts AS a
   WHERE a.owner_id = NEW.owner_id AND a.id = NEW.account_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'outside account cited by permission_grants must exist first'
      USING ERRCODE = '23503';
  END IF;
  IF a_kind = 'person' THEN
    IF NEW.granted_by_user_id IS DISTINCT FROM a_represents THEN
      RAISE EXCEPTION 'only the represented user may grant on a person account'
        USING ERRCODE = 'P0001';
    END IF;
    IF NEW.allow_when_tainted THEN
      RAISE EXCEPTION 'person-account grants cannot opt in to allow_when_tainted'
        USING ERRCODE = 'P0001';
    END IF;
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "permission_grants",
        "permission_grants_binding_check",
        "BEFORE INSERT",
        binding_fn,
    )

    revoke_guard_fn = _create_trigger_function(
        op,
        "agent_director_permission_grants_revoke_guard",
        "",
        """  IF NEW.revoke_reason IN (
       'binding_account_changed',
       'binding_credential_changed',
       'binding_access_changed'
     ) AND pg_trigger_depth() <= 1 THEN
    RAISE EXCEPTION 'binding-change revoke_reason may only be set by binding rotation trigger'
      USING ERRCODE = 'P0001';
  END IF;
  IF NEW.revoke_reason = 'expired'
     AND (OLD.expires_at IS NULL OR OLD.expires_at > now()) THEN
    RAISE EXCEPTION 'cannot mark an unexpired grant as expired'
      USING ERRCODE = 'P0001';
  END IF;
  IF NEW.revoke_reason = 'restored'
     AND NOT pg_has_role(
       current_user,
       (SELECT c.relowner FROM pg_catalog.pg_class AS c WHERE c.oid = TG_RELID),
       'MEMBER'
     ) THEN
    RAISE EXCEPTION 'restored revoke_reason may only be set by the table owner'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "permission_grants",
        "permission_grants_revoke_guard",
        "BEFORE UPDATE",
        revoke_guard_fn,
    )

    binding_rotation_fn = _create_trigger_function(
        op,
        "agent_director_binding_revoke_permissions",
        "  v_reason text;",
        """  IF NEW.account_id IS NOT DISTINCT FROM OLD.account_id
     AND NEW.credential_id IS NOT DISTINCT FROM OLD.credential_id
     AND NOT (OLD.access = 'change' AND NEW.access IS DISTINCT FROM 'change') THEN
    RETURN NEW;
  END IF;
  IF NEW.account_id IS DISTINCT FROM OLD.account_id THEN
    v_reason := 'binding_account_changed';
  ELSIF NEW.credential_id IS DISTINCT FROM OLD.credential_id THEN
    v_reason := 'binding_credential_changed';
  ELSE
    v_reason := 'binding_access_changed';
  END IF;
  UPDATE public.permission_grants
     SET revoked_at = GREATEST(now(), created_at),
         revoked_by_user_id = NULL,
         revoke_decision_id = NULL,
         revoke_reason = v_reason
   WHERE project_id = NEW.project_id
     AND binding_id = NEW.id
     AND origin = 'native'
     AND revoked_at IS NULL;
  UPDATE public.permission_requests
     SET status = 'expired'
   WHERE project_id = NEW.project_id
     AND binding_id = NEW.id
     AND origin = 'native'
     AND status IN ('pending', 'approved');
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "project_integration_bindings",
        "project_integration_bindings_revoke_permissions",
        "AFTER UPDATE OF account_id, credential_id, access",
        binding_rotation_fn,
    )


def create_permission_grant_use_trigger(op: Any) -> None:
    """Verify native, active, unexpired grant and matching change binding on grant use."""
    fn = _create_trigger_function(
        op,
        "agent_director_permission_grant_uses_active_check",
        "  g_origin text;\n  g_binding_id text;\n  g_account_id text;\n"
        "  g_revoked_at timestamptz;\n  g_expires_at timestamptz;\n"
        "  b_access text;\n  b_account_id text;",
        """  IF NEW.origin = 'import' THEN
    RETURN NEW;
  END IF;
  -- Read immutable binding_id first so locks are acquired in the same order as
  -- binding rotation (project_integration_bindings -> permission_grants).
  SELECT g.binding_id
    INTO g_binding_id
    FROM public.permission_grants AS g
   WHERE g.project_id = NEW.project_id AND g.id = NEW.grant_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'grant cited by permission_grant_uses must exist first'
      USING ERRCODE = '23503';
  END IF;
  SELECT b.access, b.account_id
    INTO b_access, b_account_id
    FROM public.project_integration_bindings AS b
   WHERE b.project_id = NEW.project_id AND b.id = g_binding_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'binding cited by permission_grant_uses must exist first'
      USING ERRCODE = '23503';
  END IF;
  SELECT g.origin, g.account_id, g.revoked_at, g.expires_at
    INTO g_origin, g_account_id, g_revoked_at, g_expires_at
    FROM public.permission_grants AS g
   WHERE g.project_id = NEW.project_id AND g.id = NEW.grant_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'grant cited by permission_grant_uses must exist first'
      USING ERRCODE = '23503';
  END IF;
  IF g_origin IS DISTINCT FROM 'native'
     OR g_revoked_at IS NOT NULL
     OR (g_expires_at IS NOT NULL AND g_expires_at <= now()) THEN
    RAISE EXCEPTION 'permission_grant_uses requires a native, unrevoked, unexpired grant'
      USING ERRCODE = 'P0001';
  END IF;
  IF b_access IS DISTINCT FROM 'change'
     OR b_account_id IS DISTINCT FROM g_account_id THEN
    RAISE EXCEPTION 'permission_grant_uses requires a change binding matching account_id'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "permission_grant_uses",
        "permission_grant_uses_active_check",
        "BEFORE INSERT",
        fn,
    )


def create_permission_request_triggers(op: Any) -> None:
    """Enforce native pending insert checks and monotonic status transitions on requests.

    Callers transitioning ``approved -> consumed`` must lock the referenced
    ``project_integration_bindings`` row ``FOR SHARE`` before updating
    ``permission_requests`` so lock acquisition matches binding-rotation order
    (``project_integration_bindings`` -> ``permission_grants`` -> ``permission_requests``)
    and avoids AB-BA deadlocks.
    """
    insert_fn = _create_trigger_function(
        op,
        "agent_director_permission_requests_insert_check",
        "  b_access text;\n  b_account_id text;\n  b_credential_id text;\n"
        "  r_status text;",
        """  IF NEW.origin = 'import' THEN
    RETURN NEW;
  END IF;
  IF NEW.status IS DISTINCT FROM 'pending'
     OR NEW.decision_id IS NOT NULL
     OR NEW.decided_by_user_id IS NOT NULL
     OR NEW.decided_at IS NOT NULL
     OR NEW.consumed_at IS NOT NULL THEN
    RAISE EXCEPTION 'native permission_requests must be inserted as undecided pending'
      USING ERRCODE = 'P0001';
  END IF;
  SELECT b.access, b.account_id, b.credential_id
    INTO b_access, b_account_id, b_credential_id
    FROM public.project_integration_bindings AS b
   WHERE b.project_id = NEW.project_id AND b.id = NEW.binding_id
     FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'binding cited by permission_requests must exist first'
      USING ERRCODE = '23503';
  END IF;
  IF b_access IS DISTINCT FROM 'change'
     OR b_account_id IS DISTINCT FROM NEW.account_id
     OR b_credential_id IS DISTINCT FROM NEW.credential_id THEN
    RAISE EXCEPTION 'permission_requests requires a change binding matching account and credential'
      USING ERRCODE = 'P0001';
  END IF;
  SELECT r.status INTO r_status
    FROM public.runs AS r
   WHERE r.project_id = NEW.project_id AND r.id = NEW.run_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'run cited by permission_requests must exist first'
      USING ERRCODE = '23503';
  END IF;
  IF r_status NOT IN ('pending', 'running', 'paused') THEN
    RAISE EXCEPTION 'permission_requests requires an open run in the same project'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "permission_requests",
        "permission_requests_insert_check",
        "BEFORE INSERT",
        insert_fn,
    )

    transition_fn = _create_trigger_function(
        op,
        "agent_director_permission_requests_status_transition",
        "  a_kind text;\n  a_represents text;\n"
        "  b_access text;\n  b_account_id text;\n  b_credential_id text;",
        """  IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
    RETURN NEW;
  END IF;
  IF OLD.origin IS DISTINCT FROM 'native' THEN
    RAISE EXCEPTION 'imported permission_requests cannot change status'
      USING ERRCODE = 'P0001';
  END IF;
  IF OLD.status = 'pending'
     AND NEW.status IN ('approved', 'denied', 'expired', 'cancelled') THEN
    IF NEW.status = 'approved' AND OLD.expires_at <= now() THEN
      RAISE EXCEPTION 'expired permission_requests cannot be approved'
        USING ERRCODE = 'P0001';
    END IF;
    IF NEW.status IN ('approved', 'denied') THEN
      SELECT a.kind, a.represents_user_id
        INTO a_kind, a_represents
        FROM public.outside_accounts AS a
       WHERE a.owner_id = NEW.owner_id AND a.id = NEW.account_id;
      IF NOT FOUND THEN
        RAISE EXCEPTION 'outside account cited by permission_requests must exist first'
          USING ERRCODE = '23503';
      END IF;
      IF a_kind = 'person'
         AND NEW.decided_by_user_id IS DISTINCT FROM a_represents THEN
        RAISE EXCEPTION 'only the represented user may decide a person-account request'
          USING ERRCODE = 'P0001';
      END IF;
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status = 'approved' AND NEW.status = 'consumed' THEN
    IF OLD.consumed_at IS NOT NULL
       OR NEW.consumed_at IS NULL
       OR OLD.expires_at <= now() THEN
      RAISE EXCEPTION 'permission_requests cannot be consumed in this state'
        USING ERRCODE = 'P0001';
    END IF;
    SELECT b.access, b.account_id, b.credential_id
      INTO b_access, b_account_id, b_credential_id
      FROM public.project_integration_bindings AS b
     WHERE b.project_id = NEW.project_id AND b.id = NEW.binding_id
       FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'binding cited by permission_requests must exist first'
        USING ERRCODE = '23503';
    END IF;
    IF b_access IS DISTINCT FROM 'change'
       OR b_account_id IS DISTINCT FROM NEW.account_id
       OR b_credential_id IS DISTINCT FROM NEW.credential_id THEN
      RAISE EXCEPTION 'binding no longer matches approved permission_requests'
        USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.status = 'approved' AND NEW.status = 'expired' THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'invalid permission_requests status transition from % to %',
    OLD.status, NEW.status USING ERRCODE = 'P0001';""",
    )
    _create_trigger(
        op,
        "permission_requests",
        "permission_requests_status_transition",
        "BEFORE UPDATE",
        transition_fn,
    )


def create_outside_action_trigger(op: Any) -> None:
    """Verify native authorization pointer existence, consumption, and parity."""
    fn = _create_trigger_function(
        op,
        "agent_director_outside_actions_auth_check",
        "  pr_origin text;\n  pr_owner_id text;\n  pr_project_id text;\n"
        "  pr_run_id text;\n  pr_idempotency_key text;\n  pr_binding_id text;\n"
        "  pr_account_id text;\n  pr_credential_id text;\n"
        "  pr_action_class text;\n  pr_tool_ref text;\n"
        "  pr_envelope_sha256 text;\n  pr_envelope_object_key text;\n"
        "  pr_status text;\n"
        "  gu_origin text;\n  gu_owner_id text;\n  gu_project_id text;\n"
        "  gu_run_id text;\n  gu_idempotency_key text;\n"
        "  g_binding_id text;\n  g_account_id text;\n"
        "  g_action_class text;\n  g_tool_ref text;",
        """  IF NEW.origin = 'import' THEN
    RETURN NEW;
  END IF;
  IF NEW.permission_request_id IS NOT NULL THEN
    SELECT pr.origin, pr.owner_id, pr.project_id, pr.run_id, pr.idempotency_key,
           pr.binding_id, pr.account_id, pr.credential_id, pr.action_class,
           pr.tool_ref, pr.envelope_sha256, pr.envelope_object_key, pr.status
      INTO pr_origin, pr_owner_id, pr_project_id, pr_run_id, pr_idempotency_key,
           pr_binding_id, pr_account_id, pr_credential_id, pr_action_class,
           pr_tool_ref, pr_envelope_sha256, pr_envelope_object_key, pr_status
      FROM public.permission_requests AS pr
     WHERE pr.id = NEW.permission_request_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'permission_request cited by outside_actions must exist first'
        USING ERRCODE = '23503';
    END IF;
    IF pr_origin IS DISTINCT FROM 'native'
       OR pr_owner_id IS DISTINCT FROM NEW.owner_id
       OR pr_project_id IS DISTINCT FROM NEW.project_id
       OR pr_run_id IS DISTINCT FROM NEW.run_id
       OR pr_idempotency_key IS DISTINCT FROM NEW.idempotency_key
       OR pr_binding_id IS DISTINCT FROM NEW.binding_id
       OR pr_account_id IS DISTINCT FROM NEW.account_id
       OR pr_action_class IS DISTINCT FROM NEW.action_class
       OR pr_tool_ref IS DISTINCT FROM NEW.tool_ref
       OR pr_envelope_sha256 IS DISTINCT FROM NEW.envelope_sha256
       OR pr_envelope_object_key IS DISTINCT FROM NEW.envelope_object_key
       OR (NEW.credential_id IS NOT NULL
           AND pr_credential_id IS DISTINCT FROM NEW.credential_id) THEN
      RAISE EXCEPTION 'outside_actions must match its cited native permission_request'
        USING ERRCODE = 'P0001';
    END IF;
    IF NEW.status <> 'refused'
       AND (pr_status IS DISTINCT FROM 'consumed'
            OR pr_credential_id IS DISTINCT FROM NEW.credential_id) THEN
      RAISE EXCEPTION 'non-refused outside_actions requires a consumed matching permission_request'
        USING ERRCODE = 'P0001';
    END IF;
  END IF;
  IF NEW.grant_use_id IS NOT NULL THEN
    SELECT gu.origin, gu.owner_id, gu.project_id, gu.run_id, gu.idempotency_key,
           g.binding_id, g.account_id, g.action_class, g.tool_ref
      INTO gu_origin, gu_owner_id, gu_project_id, gu_run_id, gu_idempotency_key,
           g_binding_id, g_account_id, g_action_class, g_tool_ref
      FROM public.permission_grant_uses AS gu
      JOIN public.permission_grants AS g
        ON g.project_id = gu.project_id AND g.id = gu.grant_id
     WHERE gu.id = NEW.grant_use_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'permission_grant_use cited by outside_actions must exist first'
        USING ERRCODE = '23503';
    END IF;
    IF gu_origin IS DISTINCT FROM 'native'
       OR gu_owner_id IS DISTINCT FROM NEW.owner_id
       OR gu_project_id IS DISTINCT FROM NEW.project_id
       OR gu_run_id IS DISTINCT FROM NEW.run_id
       OR gu_idempotency_key IS DISTINCT FROM NEW.idempotency_key
       OR g_binding_id IS DISTINCT FROM NEW.binding_id
       OR g_account_id IS DISTINCT FROM NEW.account_id
       OR g_action_class IS DISTINCT FROM NEW.action_class
       OR g_tool_ref IS DISTINCT FROM NEW.tool_ref THEN
      RAISE EXCEPTION 'outside_actions must match its cited native permission_grant_use'
        USING ERRCODE = 'P0001';
    END IF;
  END IF;
  RETURN NEW;""",
    )
    _create_trigger(
        op,
        "outside_actions",
        "outside_actions_auth_check",
        "BEFORE INSERT",
        fn,
    )


def make_min_children(op: Any, parent: str, child: str, parent_fk: str) -> None:
    """Require at least one ``child`` row for every ``parent`` row, at commit.

    A CHECK cannot count rows, so two ``DEFERRABLE INITIALLY DEFERRED``
    constraint triggers do: one after ``INSERT`` on the parent, one after
    ``DELETE`` or ``UPDATE OF <parent_fk>`` on the child. The child trigger
    locks the parent row ``FOR NO KEY UPDATE`` (so two transactions removing the
    last two children serialize, and a delete of the parent still conflicts),
    returns if the parent is gone, and raises ``P0001`` if no child remains. The
    lock does not conflict with the ``FOR KEY SHARE`` that a foreign key to the
    parent takes, so a removal never waits for an uncommitted insert of a row
    that references the parent. Inserting a parent with its children, replacing
    every child, and deleting both together all pass.

    Both triggers look the parent up by its id at commit, so the id must not
    change: the revision also passes ``id`` of ``parent`` to
    ``make_immutable_columns``.
    """
    parent_q = qualified_table(parent)
    child_q = qualified_table(child)
    fk_q = quote_identifier(parent_fk, "column name")
    parent_function = _create_trigger_function(
        op,
        _derived_name(parent, "agent_director_", "_min_children"),
        "",
        f"""
  PERFORM 1 FROM {parent_q} AS p WHERE p.id = NEW.id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM {child_q} AS c WHERE c.{fk_q} = NEW.id) THEN
    RAISE EXCEPTION '% needs at least one row in {child}', TG_TABLE_NAME
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NULL;""",
    )
    child_function = _create_trigger_function(
        op,
        _derived_name(child, "agent_director_", "_keeps_parent"),
        "  parent_id text;",
        f"""
  IF TG_OP = 'UPDATE' THEN
    IF NEW.{fk_q} IS NOT DISTINCT FROM OLD.{fk_q} THEN
      RETURN NULL;
    END IF;
  END IF;
  parent_id := OLD.{fk_q};
  PERFORM 1 FROM {parent_q} AS p WHERE p.id = parent_id FOR NO KEY UPDATE;
  IF NOT FOUND THEN
    RETURN NULL;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM {child_q} AS c WHERE c.{fk_q} = parent_id) THEN
    RAISE EXCEPTION '% needs at least one row in {child}', '{parent}'
      USING ERRCODE = 'P0001';
  END IF;
  RETURN NULL;""",
    )
    for table, trigger, event, function in (
        (
            parent,
            _derived_name(parent, "", "_min_children"),
            "AFTER INSERT",
            parent_function,
        ),
        (
            child,
            _derived_name(child, "", "_keeps_parent"),
            f"AFTER DELETE OR UPDATE OF {fk_q}",
            child_function,
        ),
    ):
        _execute(
            op,
            f"CREATE CONSTRAINT TRIGGER {quote_identifier(trigger, 'trigger name')} "
            f"{event} ON {qualified_table(table)} DEFERRABLE INITIALLY DEFERRED "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()",
        )
        REGISTERED_TRIGGERS.add((table, trigger))


def create_view(op: Any, name: str, select_sql: str) -> None:
    """Create a ``security_invoker`` view the wide runtime roles can only ``SELECT`` from.

    The ``REVOKE`` names every runtime role; a narrowed role is granted nothing
    on the view.
    """
    view_q = f"public.{quote_identifier(name, 'view name')}"
    roles_q = _grantees(runtime_roles())
    _execute(op, f"CREATE VIEW {view_q} WITH (security_invoker = true) AS {select_sql}")
    _execute(op, f"REVOKE ALL ON {view_q} FROM {roles_q}")
    wide_q = _grantees(wide_runtime_roles())
    _execute(op, f"GRANT {', '.join(VIEW_PRIVILEGES)} ON {view_q} TO {wide_q}")
    REGISTERED_VIEWS.add(name)


def _render_purge_function(
    op: Any,
    *,
    name: str,
    parameters: str,
    declarations: str,
    statements: str,
    result: str,
) -> None:
    """Emit one owner-only ``SECURITY DEFINER`` purge function.

    Every function this renders first takes the migration lock shared, so it
    waits for a running migration or import (bounded by the caller's
    ``lock_timeout``) and a migrator waits for it. It pins ``search_path``,
    brackets its work with the transaction-local purge setting,
    schema-qualifies what it touches, and has
    ``EXECUTE`` revoked from ``PUBLIC``, every runtime role and the probe role. Restating
    all of it on every ``CREATE OR REPLACE`` matters: a replacement without
    its ``SET`` clause silently drops the pinned ``search_path``.
    """
    function_q = quote_identifier(name, "function name")
    roles = _grantees([*runtime_roles(), probe_role()], "runtime or probe role name")
    _execute(
        op,
        f"""
CREATE OR REPLACE FUNCTION public.{function_q}({parameters}) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $body$
DECLARE
{declarations}
BEGIN
{_MIGRATION_LOCK_SHARED}
  PERFORM set_config('{PURGE_GUC}', 'on', true);
{statements}
  PERFORM set_config('{PURGE_GUC}', 'off', true);
  RETURN {result};
END
$body$
""",
    )
    _execute(
        op,
        f"REVOKE EXECUTE ON FUNCTION public.{function_q}({parameters}) FROM PUBLIC, {roles}",
    )
    REGISTERED_PURGE_FUNCTIONS.add(name)


# The purge bodies name columns of tables that other revisions create (projects,
# runs, run_events, phase_transitions, decisions, audit_events); a revision that
# renders them must reconcile these column names with the schema it builds.
_AUDIT_INSERT = """
  INSERT INTO public.audit_events
    (id, owner_id, event_type, actor_kind, surface, project_id, details)
  VALUES (p_audit_id, v_owner, {event}, 'system', 'cli', p_project_id,
          jsonb_build_object({details}, 'reason', p_reason, 'session_user', session_user,
                             'client_addr', host(inet_client_addr())));
"""

# The runner's exclusive try-lock and the importer's hold of the migration key
# conflict with this shared transaction lock, so a purge never runs across a
# schema change and the runner polls for a running purge before it dumps.
_MIGRATION_LOCK_SHARED = (
    f"  PERFORM pg_advisory_xact_lock_shared({MIGRATION_LOCK_KEY});"
)

# The project row is read with a lock before anything else is read or deleted,
# so every purge takes its locks project first, then the project's rows. Writers
# of a project's rows take the opposite order: they lock a child row (an update
# of a run, a task or a binding) and then insert a row that references the
# project, which takes ``FOR KEY SHARE`` on it. A purge and such a writer can
# therefore deadlock, and the detector may pick the purge. The purge then fails
# with ``40P01`` and everything it did is rolled back, so the failure is
# retryable and nothing is left half purged; the caller stops the writers of a
# project before purging it. The project purge needs ``FOR UPDATE`` (a
# concurrent un-archive or insert of a child waits for it); the run purge needs
# only ``FOR KEY SHARE``, which still conflicts with that and with a delete of
# the project.
_PROJECT_LOCK_ARCHIVED = """
  SELECT owner_id, state INTO v_owner, v_state
    FROM public.projects WHERE id = p_project_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'project not found';
  END IF;
  IF v_state <> 'archived' THEN
    RAISE EXCEPTION 'project must be archived';
  END IF;
"""

_PROJECT_LOCK_SHARED = """
  SELECT owner_id INTO v_owner
    FROM public.projects WHERE id = p_project_id FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'project not found';
  END IF;
"""

# The characters ``str.isspace`` calls whitespace, for a bracket expression.
_WHITESPACE = (
    r"\u0009-\u000D\u001C-\u0020\u0085\u00A0\u1680\u2000-\u200A"
    r"\u2028\u2029\u202F\u205F\u3000"
)

_REASON_GUARD = f"""
  IF p_reason IS NULL OR p_reason !~ '[^{_WHITESPACE}]' THEN
    RAISE EXCEPTION 'a purge reason is required';
  END IF;
"""

_CUTOFF_GUARD = """
  IF p_before IS NULL THEN
    RAISE EXCEPTION 'a purge cutoff is required';
  END IF;
"""


def _audit_id_guard(audit_id_pattern: str) -> str:
    """Reject a malformed or already used ``p_audit_id`` before any delete.

    It raises what the ``audit_events`` ``CHECK`` and primary key would raise
    later, so the caller sees the same error either way; those constraints stay
    the authority. ``audit_id_pattern`` is the revision's frozen copy of the
    ``audit_events.id`` pattern.
    """
    assert _STRING_LITERAL is not None
    pattern = _STRING_LITERAL(audit_id_pattern)
    return f"""
  IF p_audit_id IS NULL OR p_audit_id !~ {pattern} THEN
    RAISE EXCEPTION 'p_audit_id is not a valid audit id'
      USING ERRCODE = '23514', CONSTRAINT = 'ck_audit_events_id_format';
  END IF;
  IF EXISTS (SELECT 1 FROM public.audit_events WHERE id = p_audit_id) THEN
    RAISE EXCEPTION 'p_audit_id is already used'
      USING ERRCODE = '23505', CONSTRAINT = 'pk_audit_events';
  END IF;
"""


def create_purge_project_function(
    op: Any, ordered_tables: Sequence[str], audit_id_pattern: str
) -> None:
    """(Re)create ``agent_director_purge_project(p_project_id, p_reason, p_audit_id)``.

    ``ordered_tables`` is an explicit, foreign-key-safe list (children before
    parents, ending with ``projects``) that each revision freezes as a literal,
    so an old revision always re-renders identically. Every table except
    ``projects`` is filtered by ``project_id``; ``projects`` by ``id``. The audit
    row takes its ``owner_id`` from the project, read before anything is deleted,
    and its ``id`` from the caller's ``p_audit_id`` (the ``audit_events.id``
    CHECK rejects a malformed one, which rolls the whole purge back). A guard
    before the first delete raises the same errors early.

    The project row is locked ``FOR UPDATE`` and checked for ``archived`` in one
    read before any delete, so a concurrent un-archive cannot interleave.

    The body names columns of tables that later revisions create (``projects``
    with ``owner_id`` and ``state``, and ``audit_events``); the revision that
    creates them must reconcile those names with this body.
    """
    tables = list(ordered_tables)
    if not tables or tables[-1] != "projects":
        raise ValueError("ordered_tables must end with 'projects'")
    if len(set(tables)) != len(tables):
        raise ValueError("ordered_tables must not repeat a table")
    deletes: list[str] = []
    for table in tables:
        column = "id" if table == "projects" else "project_id"
        deletes.append(
            f"""
  DELETE FROM {qualified_table(table)} WHERE {column} = p_project_id;
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_deleted := v_deleted || jsonb_build_array(
    jsonb_build_object('table', {quote_literal(table, "table name")}, 'rows', v_rows));"""
        )
    statements = (
        _REASON_GUARD
        + _audit_id_guard(audit_id_pattern)
        + _PROJECT_LOCK_ARCHIVED
        + "".join(deletes)
        + _AUDIT_INSERT.format(
            event="'db.purge_project'", details="'deleted', v_deleted"
        )
    )
    _render_purge_function(
        op,
        name=PURGE_PROJECT_FUNCTION,
        parameters="p_project_id text, p_reason text, p_audit_id text",
        declarations=(
            "  v_deleted jsonb := '[]'::jsonb;\n  v_rows bigint;\n  v_owner text;\n"
            "  v_state text;"
        ),
        statements=statements,
        result="v_deleted",
    )


def create_purge_runs_function(
    op: Any, referencing_tables: Sequence[str], audit_id_pattern: str
) -> None:
    """(Re)create ``agent_director_purge_runs_before``.

    The signature is ``(p_project_id, p_before, p_reason, p_audit_id)``.

    Deletes the project's runs that ended before ``p_before`` together with
    their events. A run is kept when a row of one of ``referencing_tables`` (each
    has ``project_id`` and ``run_id`` columns, the pair a composite foreign key
    to the run; a revision freezes the list) names it, or when it is
    the parent of a run that is kept. ``kept_runs`` counts every run of the
    project that ended before ``p_before`` and still exists afterwards. The
    candidates are selected ``FOR UPDATE``, so a run reopened concurrently is
    re-checked after the wait and dropped. ``p_before`` is required. The audit
    row takes its ``owner_id`` from the project and its ``id`` from the caller's
    ``p_audit_id``, which is checked up front as in the project purge, and
    records the cutoff.

    The runs to keep are found from the bottom up: the parent of every run that
    is not a candidate, and every ancestor of it. Candidates are held in arrays,
    whose length a cached generic plan does not know, so they are only ever
    removed with ``EXCEPT`` (which hashes or sorts) and never compared with a run
    one by one: the time stays near linear in the number of runs.

    The body names columns of tables that other revisions create (``runs``,
    ``run_events``, ``projects``, ``audit_events`` and every referencing table);
    the revision that renders it must reconcile those names with its schema.
    """
    tables = list(referencing_tables)
    if len(set(tables)) != len(tables):
        raise ValueError("referencing_tables must not repeat a table")
    references = "".join(
        f"\n      AND NOT EXISTS (SELECT 1 FROM {qualified_table(table)} AS x"
        " WHERE x.project_id = p_project_id AND x.run_id = r.id)"
        for table in tables
    )
    statements = (
        _REASON_GUARD
        + _CUTOFF_GUARD
        + _audit_id_guard(audit_id_pattern)
        + _PROJECT_LOCK_SHARED
        + f"""
  SELECT coalesce(array_agg(c.id), ARRAY[]::text[]),
         coalesce(array_agg(c.parent_run_id), ARRAY[]::text[])
    INTO v_ids, v_parents FROM (
    SELECT r.id, r.parent_run_id FROM public.runs AS r
    WHERE r.project_id = p_project_id
      AND r.ended_at IS NOT NULL
      AND r.ended_at < p_before{references}
    ORDER BY r.id
    FOR UPDATE OF r
  ) AS c;
  WITH RECURSIVE kept(id) AS (
    SELECT f.parent_run_id FROM (
      SELECT r.id, r.parent_run_id FROM public.runs AS r
      WHERE r.project_id = p_project_id AND r.parent_run_id IS NOT NULL
      EXCEPT
      SELECT c.id, c.parent_run_id FROM unnest(v_ids, v_parents) AS c(id, parent_run_id)
    ) AS f
    UNION
    SELECT r.parent_run_id FROM kept AS k
      JOIN public.runs AS r ON r.project_id = p_project_id AND r.id = k.id
      WHERE r.parent_run_id IS NOT NULL
  )
  SELECT coalesce(array_agg(x.id), ARRAY[]::text[]) INTO v_ids FROM (
    SELECT c.id FROM unnest(v_ids) AS c(id)
    EXCEPT
    SELECT k.id FROM kept AS k
  ) AS x;
  DELETE FROM public.run_events WHERE run_id = ANY (v_ids);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_deleted := v_deleted || jsonb_build_array(
    jsonb_build_object('table', 'run_events', 'rows', v_rows));
  DELETE FROM public.runs WHERE id = ANY (v_ids);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_deleted := v_deleted || jsonb_build_array(
    jsonb_build_object('table', 'runs', 'rows', v_rows));
  SELECT count(*) INTO v_kept FROM public.runs AS r
    WHERE r.project_id = p_project_id AND r.ended_at IS NOT NULL
      AND r.ended_at < p_before;
"""
        + _AUDIT_INSERT.format(
            event="'db.purge_runs'",
            details="'deleted', v_deleted, 'kept_runs', v_kept, 'before', p_before",
        )
    )
    _render_purge_function(
        op,
        name=PURGE_RUNS_FUNCTION,
        parameters=(
            "p_project_id text, p_before timestamptz, p_reason text, p_audit_id text"
        ),
        declarations=(
            "  v_deleted jsonb := '[]'::jsonb;\n  v_rows bigint;\n"
            "  v_ids text[];\n  v_parents text[];\n  v_kept bigint;\n"
            "  v_owner text;"
        ),
        statements=statements,
        result="jsonb_build_object('deleted', v_deleted, 'kept_runs', v_kept)",
    )

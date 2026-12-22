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
"""

import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.sql.sqltypes import String

IDENTIFIER_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,62}$")
DEFAULT_APP_ROLE = "platform_app"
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


def app_role() -> str:
    """Name of the runtime role: ``-x app_role=``, ``PLATFORM_APP_ROLE``, or default."""
    return _role_from_environment("app_role", "PLATFORM_APP_ROLE", DEFAULT_APP_ROLE)


def probe_role() -> str:
    """Name of the readiness-probe role (``-x probe_role=``, ``PLATFORM_PROBE_ROLE``)."""
    return _role_from_environment(
        "probe_role", "PLATFORM_PROBE_ROLE", DEFAULT_PROBE_ROLE
    )


def _execute(op: Operations, sql: str) -> None:
    op.execute(sa.text(sql))


def _owner_literal(op_bind: Any) -> str:
    owner = op_bind.execute(sa.text("SELECT current_user")).scalar_one()
    return quote_literal(owner, "owner role name")


def _bind(op: Any) -> Any:
    return op.get_bind()


def baseline_grant_statements(
    owner: str, app: str, probe: str, *, alembic_version_exists: bool
) -> list[str]:
    """The grants that a filtered restore or a recreated role can lose.

    Callers execute them in order; the revision that first establishes the
    baseline and the runner that re-asserts it on every run share this list.
    """
    owner_q = quote_identifier(owner, "owner role name")
    app_q = quote_identifier(app, "app role name")
    probe_q = quote_identifier(probe, "probe role name")
    statements = [
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        f"GRANT USAGE ON SCHEMA public TO {app_q}, {probe_q}",
        (
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} "
            "REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
        ),
    ]
    if alembic_version_exists:
        statements.append(
            f"GRANT SELECT ON public.alembic_version TO {app_q}, {probe_q}"
        )
    return statements


def reject_mutation_function_sql(owner: str) -> str:
    """``agent_director_reject_mutation``: rejects every update, delete and truncate.

    The one exception is a delete issued by the owner role while the
    transaction-local purge setting is on. The function never dereferences
    ``OLD`` or ``NEW``, so it serves both row and statement triggers.
    """
    owner_literal = quote_literal(owner, "owner role name")
    return f"""
CREATE FUNCTION public.{REJECT_MUTATION_FUNCTION}() RETURNS trigger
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
    """Make ``table`` append-only for the app role, with trigger defence in depth."""
    app_q = quote_identifier(app_role(), "app role name")
    table_q = qualified_table(table)
    trigger = _derived_name(table, "", "_append_only")
    truncate_trigger = _derived_name(table, "", "_append_only_truncate")
    trigger_q = quote_identifier(trigger, "trigger name")
    truncate_trigger_q = quote_identifier(truncate_trigger, "trigger name")

    if allowed_update is None:
        _execute(op, f"REVOKE UPDATE, DELETE, TRUNCATE ON {table_q} FROM {app_q}")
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
        function = _derived_name(table, "agent_director_", "_guard")
        function_q = quote_identifier(function, "function name")
        owner_literal = _owner_literal(_bind(op))
        _execute(
            op,
            f"""
CREATE FUNCTION public.{function_q}() RETURNS trigger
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
        _execute(op, f"REVOKE UPDATE, DELETE, TRUNCATE ON {table_q} FROM {app_q}")
        _execute(op, f"GRANT UPDATE ({column_list}) ON {table_q} TO {app_q}")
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


def make_immutable_columns(op: Any, table: str, columns: Sequence[str]) -> None:
    """Reject any ``UPDATE`` that changes one of ``columns`` (null-safe)."""
    column_names = list(columns)
    if not column_names:
        raise ValueError("make_immutable_columns needs at least one column")
    comparisons = " OR ".join(
        f"NEW.{quote_identifier(column, 'column name')} "
        f"IS DISTINCT FROM OLD.{quote_identifier(column, 'column name')}"
        for column in column_names
    )
    table_q = qualified_table(table)
    trigger = _derived_name(table, "", "_immutable_columns")
    function = _derived_name(table, "agent_director_", "_immutable")
    function_q = quote_identifier(function, "function name")
    trigger_q = quote_identifier(trigger, "trigger name")
    _execute(
        op,
        f"""
CREATE FUNCTION public.{function_q}() RETURNS trigger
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
    """Create a function for a ``CHECK`` constraint and grant it to the app role.

    New functions are not executable by ``PUBLIC``, so without the grant every
    app-role insert into a table whose constraint calls it would fail.
    """
    function_q = quote_identifier(name, "function name")
    app_q = quote_identifier(app_role(), "app role name")
    if "$agent_director_body$" in body:
        raise ValueError("function body must not contain its own dollar-quote tag")
    create_sql = f"""
CREATE FUNCTION public.{function_q}({arguments}) RETURNS {returns}
LANGUAGE sql IMMUTABLE PARALLEL SAFE SECURITY INVOKER
SET search_path = pg_catalog, pg_temp
AS $agent_director_body$
{body}
$agent_director_body$
"""
    _execute(op, create_sql)
    _execute(
        op, f"GRANT EXECUTE ON FUNCTION public.{function_q}({arguments}) TO {app_q}"
    )
    REGISTERED_CHECK_FUNCTIONS[name] = create_sql


def create_view(op: Any, name: str, select_sql: str) -> None:
    """Create a ``security_invoker`` view the app role can only ``SELECT`` from."""
    view_q = f"public.{quote_identifier(name, 'view name')}"
    app_q = quote_identifier(app_role(), "app role name")
    _execute(op, f"CREATE VIEW {view_q} WITH (security_invoker = true) AS {select_sql}")
    _execute(op, f"REVOKE ALL ON {view_q} FROM {app_q}")
    _execute(op, f"GRANT SELECT ON {view_q} TO {app_q}")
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

    Every function this renders pins ``search_path``, brackets its work with the
    transaction-local purge setting, schema-qualifies what it touches, and has
    ``EXECUTE`` revoked from ``PUBLIC`` and the app and probe roles. Restating
    all of it on every ``CREATE OR REPLACE`` matters: a replacement without
    its ``SET`` clause silently drops the pinned ``search_path``.
    """
    function_q = quote_identifier(name, "function name")
    roles = ", ".join(
        quote_identifier(role, "role name") for role in (app_role(), probe_role())
    )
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


# The purge bodies name columns of tables that later revisions create
# (projects, runs, run_events, phase_transitions, decisions, audit_events); the
# revision that creates them must reconcile these column names with its schema.
_AUDIT_INSERT = """
  INSERT INTO public.audit_events
    (id, owner_id, event_type, actor_kind, surface, project_id, details)
  VALUES (p_audit_id, v_owner, {event}, 'system', 'cli', p_project_id,
          jsonb_build_object({details}, 'reason', p_reason, 'session_user', session_user));
"""

_OWNER_LOOKUP = """
  SELECT owner_id INTO v_owner FROM public.projects WHERE id = p_project_id;
  IF v_owner IS NULL THEN
    RAISE EXCEPTION 'project not found';
  END IF;
"""

_REASON_GUARD = """
  IF p_reason IS NULL OR btrim(p_reason) = '' THEN
    RAISE EXCEPTION 'a purge reason is required';
  END IF;
"""


def create_purge_project_function(op: Any, ordered_tables: Sequence[str]) -> None:
    """(Re)create ``agent_director_purge_project(p_project_id, p_reason, p_audit_id)``.

    ``ordered_tables`` is an explicit, foreign-key-safe list (children before
    parents, ending with ``projects``) that each revision freezes as a literal,
    so an old revision always re-renders identically. Every table except
    ``projects`` is filtered by ``project_id``; ``projects`` by ``id``. The audit
    row takes its ``owner_id`` from the project, read before anything is deleted,
    and its ``id`` from the caller's ``p_audit_id`` (the ``audit_events.id``
    CHECK rejects a malformed one, which rolls the whole purge back).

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
        + """
  IF NOT EXISTS (
    SELECT 1 FROM public.projects WHERE id = p_project_id AND state = 'archived'
  ) THEN
    RAISE EXCEPTION 'project must be archived';
  END IF;
"""
        + _OWNER_LOOKUP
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
            "  v_deleted jsonb := '[]'::jsonb;\n  v_rows bigint;\n  v_owner text;"
        ),
        statements=statements,
        result="v_deleted",
    )


def create_purge_runs_function(op: Any) -> None:
    """(Re)create ``agent_director_purge_runs_before``.

    The signature is ``(p_project_id, p_before, p_reason, p_audit_id)``.

    Deletes the project's runs that ended before ``p_before`` together with
    their events. A run referenced by a phase transition or a decision, or that
    is the parent of a run that is kept, is kept as well, and the count of kept
    candidates is reported. The audit row takes its ``owner_id`` from the project
    and its ``id`` from the caller's ``p_audit_id``.

    The body names columns of tables that later revisions create (``runs``,
    ``run_events``, ``phase_transitions``, ``decisions``, ``projects``,
    ``audit_events``); the revision that creates them must reconcile those names
    with this body.
    """
    statements = (
        _REASON_GUARD
        + _OWNER_LOOKUP
        + """
  SELECT coalesce(array_agg(r.id), ARRAY[]::text[]) INTO v_ids
    FROM public.runs AS r
    WHERE r.project_id = p_project_id
      AND r.ended_at IS NOT NULL
      AND r.ended_at < p_before
      AND NOT EXISTS (SELECT 1 FROM public.phase_transitions AS t WHERE t.run_id = r.id)
      AND NOT EXISTS (SELECT 1 FROM public.decisions AS d WHERE d.run_id = r.id);
  v_candidates := cardinality(v_ids);
  LOOP
    SELECT coalesce(array_agg(x.id), ARRAY[]::text[]) INTO v_next
      FROM unnest(v_ids) AS x(id)
      WHERE NOT EXISTS (
        SELECT 1 FROM public.runs AS c
        WHERE c.parent_run_id = x.id AND c.id <> ALL (v_ids)
      );
    EXIT WHEN cardinality(v_next) = cardinality(v_ids);
    v_ids := v_next;
  END LOOP;
  DELETE FROM public.run_events WHERE run_id = ANY (v_ids);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_deleted := v_deleted || jsonb_build_array(
    jsonb_build_object('table', 'run_events', 'rows', v_rows));
  DELETE FROM public.runs WHERE id = ANY (v_ids);
  GET DIAGNOSTICS v_rows = ROW_COUNT;
  v_deleted := v_deleted || jsonb_build_array(
    jsonb_build_object('table', 'runs', 'rows', v_rows));
"""
        + _AUDIT_INSERT.format(
            event="'db.purge_runs'",
            details="'deleted', v_deleted, 'kept_runs', v_candidates - cardinality(v_ids)",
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
            "  v_ids text[];\n  v_next text[];\n  v_candidates integer;\n"
            "  v_owner text;"
        ),
        statements=statements,
        result=(
            "jsonb_build_object('deleted', v_deleted, "
            "'kept_runs', v_candidates - cardinality(v_ids))"
        ),
    )

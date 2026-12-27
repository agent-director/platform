"""Each revision must keep producing the catalog it produced when it was recorded.

Revisions render most of their DDL through ``migrations/helpers.py``, so editing
a helper changes what a fresh install of an old revision creates while every
database that already ran the revision keeps the old DDL. This test upgrades a
fresh database one revision at a time, reads what the revision added to or
removed from the catalog, and compares a hash of that delta with the line the
fixture holds for the revision.

The hash covers the catalog (functions and their privileges, triggers,
constraints, indexes, views, columns, grants and default privileges), never the
statements a revision sends, so a SQLAlchemy or Alembic upgrade that renders the
same objects differently does not change it. The owner role is normalised to
``<owner>``; the runtime and probe role names stay, because they are part of the
privilege model. Editing ``RUNTIME_ROLES`` or a default role name therefore
changes the baseline line on purpose.
"""

import hashlib
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import alembic.command
import pytest
from _migration_support import DbEnv, connect, run_sql
from alembic.script import ScriptDirectory

from agent_director_db import migrate
from agent_director_db.migrations import helpers

FIXTURE = Path(__file__).parent / "fixtures" / "revision_fingerprints.txt"
OWNER = "platform"
UPDATE_OPTION = "--update-revision-fingerprints"

# Every revision a release has shipped. The fingerprint of a listed revision
# never changes: a change ships as a new revision. A revision that is not listed
# may still have its line regenerated, which is allowed only until the first
# release; the release procedure in CONTRIBUTING lists every revision it ships.
RELEASED_REVISIONS: frozenset[str] = frozenset()


def _sorted_acl(column: str) -> str:
    return (
        f"coalesce((SELECT string_agg(a::text, ',' ORDER BY a::text) "
        f"FROM unnest({column}) AS a), 'default')"
    )


_SNAPSHOT_QUERIES: tuple[str, ...] = (
    # Function definitions and their privileges.
    """
    SELECT 'function ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid)
           || E')\\n' || pg_get_functiondef(p.oid)
    FROM pg_proc p
    WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p')
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                      AND d.objid = p.oid AND d.deptype = 'e')
    """,
    """
    SELECT 'function-acl ' || p.proname || '(' || pg_get_function_identity_arguments(p.oid)
           || ') ' || coalesce((SELECT string_agg(a::text, ',' ORDER BY a::text)
                                FROM unnest(p.proacl) AS a), 'default')
    FROM pg_proc p
    WHERE p.pronamespace = 'public'::regnamespace AND p.prokind IN ('f', 'p')
      AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                      AND d.objid = p.oid AND d.deptype = 'e')
    """,
    # Triggers, constraints and indexes.
    """
    SELECT 'trigger ' || pg_get_triggerdef(t.oid) || ' enabled=' || t.tgenabled::text
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
    WHERE c.relnamespace = 'public'::regnamespace AND NOT t.tgisinternal
    """,
    """
    SELECT 'constraint ' || c.relname || ' ' || k.conname || ' '
           || pg_get_constraintdef(k.oid) || ' validated=' || k.convalidated
    FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid
    WHERE c.relnamespace = 'public'::regnamespace
    """,
    "SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public'",
    # Relations: the table or view itself, views' definitions, columns, grants.
    """
    SELECT 'relation ' || c.relkind::text || ' ' || c.relname || ' persistence='
           || c.relpersistence::text || ' rls=' || c.relrowsecurity || ' options='
           || coalesce(c.reloptions::text, '')
    FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
    """,
    """
    SELECT 'view ' || c.relname || E'\\n' || pg_get_viewdef(c.oid, true)
    FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('v', 'm')
    """,
    """
    SELECT 'column ' || c.relname || '.' || a.attname || ' '
           || format_type(a.atttypid, a.atttypmod)
           || ' collation=' || coalesce(co.collname, '-')
           || ' not_null=' || a.attnotnull
           || ' default=' || coalesce(pg_get_expr(d.adbin, d.adrelid), '-')
           || ' generated=' || a.attgenerated::text || ' identity=' || a.attidentity::text
    FROM pg_attribute a
    JOIN pg_class c ON c.oid = a.attrelid
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    LEFT JOIN pg_collation co ON co.oid = a.attcollation AND a.attcollation <> 0
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p')
      AND a.attnum > 0 AND NOT a.attisdropped
    """,
    f"""
    SELECT 'relation-acl ' || c.relkind::text || ' ' || c.relname || ' ' || {_sorted_acl("c.relacl")}
    FROM pg_class c
    WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
    """,
    f"""
    SELECT 'column-acl ' || c.relname || '.' || a.attname || ' ' || {_sorted_acl("a.attacl")}
    FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
    WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL
      AND NOT a.attisdropped
    """,
    # Default privileges, the schema's privileges and installed extensions.
    f"""
    SELECT 'default-acl role=' || pg_get_userbyid(d.defaclrole) || ' schema='
           || coalesce(n.nspname, '-') || ' type=' || d.defaclobjtype::text || ' '
           || {_sorted_acl("d.defaclacl")}
    FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
    """,
    f"""
    SELECT 'schema-acl public ' || {_sorted_acl("nspacl")}
    FROM pg_namespace WHERE nspname = 'public'
    """,
    "SELECT 'extension ' || extname FROM pg_extension",
)

_OWNER_NAME = re.compile(rf"(?<![\w-]){OWNER}(?![\w-])")


def catalog_snapshot(env: Mapping[str, str]) -> frozenset[str]:
    """What the catalog of ``env``'s database holds, one string per object fact."""
    rows: set[str] = set()
    with connect(env) as connection:
        for query in _SNAPSHOT_QUERIES:
            for (row,) in run_sql(connection, query).fetchall():
                rows.add(_OWNER_NAME.sub("<owner>", row))
    return frozenset(rows)


def delta_digest(before: frozenset[str], after: frozenset[str]) -> str:
    """The SHA-256 of what a revision added to and removed from the catalog."""
    lines = [f"+ {row}" for row in sorted(after - before)]
    lines += [f"- {row}" for row in sorted(before - after)]
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def compute_fingerprints(env: Mapping[str, str]) -> dict[str, str]:
    """Upgrade ``env``'s empty database revision by revision; hash each step."""
    config = migrate.alembic_config([])
    script = ScriptDirectory.from_config(config)
    revisions = [revision.revision for revision in script.walk_revisions()][::-1]
    engine = migrate.create_migration_engine(env)
    fingerprints: dict[str, str] = {}
    before = catalog_snapshot(env)
    try:
        for revision in revisions:
            with engine.connect() as connection:
                config.attributes["connection"] = connection
                alembic.command.upgrade(config, revision)
                if connection.in_transaction():
                    connection.commit()
            after = catalog_snapshot(env)
            fingerprints[revision] = delta_digest(before, after)
            before = after
    finally:
        config.attributes.pop("connection", None)
        engine.dispose()
    return fingerprints


def parse_fixture(text: str) -> dict[str, str]:
    recorded: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        match = re.fullmatch(r"(\S+) ([0-9a-f]{64})", line)
        if match is None:
            raise ValueError(f"{FIXTURE.name}:{number}: expected '<revision> <sha256>'")
        if match[1] in recorded:
            raise ValueError(f"{FIXTURE.name}:{number}: duplicate revision {match[1]}")
        recorded[match[1]] = match[2]
    return recorded


def render_fixture(lines: Mapping[str, str]) -> str:
    return "".join(f"{revision} {digest}\n" for revision, digest in lines.items())


def reconcile(
    computed: Mapping[str, str],
    recorded: Mapping[str, str],
    released: frozenset[str],
    *,
    update: bool,
) -> tuple[dict[str, str], list[str]]:
    """Compare the computed fingerprints with the recorded lines.

    Returns the lines the fixture should hold and the problems found. With
    ``update`` an unreleased revision's changed, missing or stale line is
    rewritten and no longer a problem; a released revision's line is never
    rewritten and a change to it is always a problem.
    """
    lines: dict[str, str] = {}
    problems: list[str] = []
    for revision, digest in computed.items():
        old = recorded.get(revision)
        if old == digest:
            lines[revision] = digest
        elif revision in released:
            assert old is not None, f"released revision {revision} has no line"
            lines[revision] = old
            problems.append(
                f"helper output for revision {revision} changed: add a keyword "
                "that defaults to the old render, or ship the change as a new "
                "revision"
            )
        elif old is None:
            lines[revision] = digest
            if not update:
                problems.append(
                    f"revision {revision} has no fingerprint line: append "
                    f"'{revision} {digest}' to {FIXTURE.name}, or run with {UPDATE_OPTION}"
                )
        else:
            lines[revision] = digest if update else old
            if not update:
                problems.append(
                    f"unreleased revision {revision} changed: regenerate its line "
                    f"with {UPDATE_OPTION} (allowed only before the first release; "
                    "see CONTRIBUTING)"
                )
    for revision, old in recorded.items():
        if revision in computed:
            continue
        if revision in released or not update:
            lines[revision] = old
            problems.append(
                f"{FIXTURE.name} names revision {revision}, which no longer exists"
            )
    return lines, problems


def _released_must_exist(computed: Sequence[str], released: frozenset[str]) -> None:
    missing = sorted(released - set(computed))
    assert not missing, f"RELEASED_REVISIONS names unknown revisions: {missing}"


def test_every_revision_matches_its_recorded_fingerprint(
    fresh_db: DbEnv, request: pytest.FixtureRequest
) -> None:
    computed = compute_fingerprints(fresh_db.owner)
    _released_must_exist(list(computed), RELEASED_REVISIONS)
    recorded = parse_fixture(FIXTURE.read_text(encoding="utf-8"))
    lines, problems = reconcile(
        computed,
        recorded,
        RELEASED_REVISIONS,
        update=bool(request.config.getoption(UPDATE_OPTION)),
    )
    if lines != recorded:
        FIXTURE.write_text(render_fixture(lines), encoding="utf-8")
    assert not problems, "\n".join(problems)


def test_two_fresh_databases_give_identical_fingerprints(
    fresh_db: DbEnv, scratch_db: DbEnv
) -> None:
    first = compute_fingerprints(fresh_db.owner)
    second = compute_fingerprints(scratch_db.owner)
    assert first == second
    assert first


def test_a_helper_edit_changes_the_line_of_the_revision_that_calls_it(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    recorded = parse_fixture(FIXTURE.read_text(encoding="utf-8"))
    original = helpers.make_immutable_columns

    def widened(op: Any, table: str, columns: Sequence[str], **options: Any) -> None:
        extra = ["created_at"] if table == "tasks" else []
        original(op, table, [*columns, *extra], **options)

    monkeypatch.setattr(helpers, "make_immutable_columns", widened)
    computed = compute_fingerprints(fresh_db.owner)
    # The first revision creates ``tasks``, so it is the one the helper edit changes.
    first = next(iter(computed))
    changed = sorted(r for r in computed if computed[r] != recorded.get(r))
    assert changed == [first]
    _, problems = reconcile(computed, recorded, frozenset(), update=False)
    assert len(problems) == 1
    assert problems[0].startswith(f"unreleased revision {first} changed")
    _, problems = reconcile(computed, recorded, frozenset(changed), update=True)
    assert len(problems) == 1
    assert f"helper output for revision {first} changed" in problems[0]
    assert "ship the change as a new revision" in problems[0]


def test_a_revision_in_the_released_set_is_never_regenerated() -> None:
    old, new = "a" * 64, "b" * 64
    for update in (False, True):
        lines, problems = reconcile(
            {"0001_x": new}, {"0001_x": old}, frozenset({"0001_x"}), update=update
        )
        assert lines == {"0001_x": old}
        assert len(problems) == 1
        assert "defaults to the old render" in problems[0]


def test_an_unreleased_revision_is_rewritten_only_on_request() -> None:
    old, new = "a" * 64, "b" * 64
    lines, problems = reconcile(
        {"0001_x": new}, {"0001_x": old}, frozenset(), update=False
    )
    assert lines == {"0001_x": old}
    assert len(problems) == 1
    assert UPDATE_OPTION in problems[0]
    assert "allowed only before the first release" in problems[0]
    lines, problems = reconcile(
        {"0001_x": new}, {"0001_x": old}, frozenset(), update=True
    )
    assert lines == {"0001_x": new}
    assert problems == []


def test_a_revision_without_a_line_gets_the_line_to_append() -> None:
    digest = "c" * 64
    lines, problems = reconcile({"0002_y": digest}, {}, frozenset(), update=False)
    expected = (
        f"revision 0002_y has no fingerprint line: append '0002_y {digest}' to "
        f"{FIXTURE.name}, or run with {UPDATE_OPTION}"
    )
    assert problems == [expected]
    lines, problems = reconcile({"0002_y": digest}, {}, frozenset(), update=True)
    assert lines == {"0002_y": digest}
    assert problems == []


def test_a_line_for_a_vanished_revision_is_a_problem_unless_unreleased_and_updating() -> (
    None
):
    old = "a" * 64
    _, problems = reconcile({}, {"0009_gone": old}, frozenset(), update=False)
    assert len(problems) == 1
    assert "no longer exists" in problems[0]
    _, problems = reconcile(
        {}, {"0009_gone": old}, frozenset({"0009_gone"}), update=True
    )
    assert len(problems) == 1
    lines, problems = reconcile({}, {"0009_gone": old}, frozenset(), update=True)
    assert lines == {}
    assert problems == []


def test_the_fixture_parser_rejects_malformed_and_duplicate_lines() -> None:
    digest = "d" * 64
    assert parse_fixture(f"0001_x {digest}\n\n") == {"0001_x": digest}
    with pytest.raises(ValueError, match="expected"):
        parse_fixture("0001_x not-a-digest\n")
    with pytest.raises(ValueError, match="duplicate"):
        parse_fixture(f"0001_x {digest}\n0001_x {digest}\n")


def test_the_digest_covers_removals_and_ignores_row_order() -> None:
    first = frozenset({"a", "b"})
    assert delta_digest(frozenset(), first) == delta_digest(frozenset(), first)
    assert delta_digest(first, frozenset({"a"})) != delta_digest(first, first)
    assert delta_digest(frozenset({"a"}), first) != delta_digest(
        frozenset({"b"}), first
    )


def test_the_snapshot_normalises_the_owner_role(fresh_db: DbEnv) -> None:
    compute_fingerprints(fresh_db.owner)
    snapshot = catalog_snapshot(fresh_db.owner)
    assert any("<owner>" in row for row in snapshot)
    assert not any(_OWNER_NAME.search(row) for row in snapshot)
    assert any("platform_app" in row for row in snapshot)

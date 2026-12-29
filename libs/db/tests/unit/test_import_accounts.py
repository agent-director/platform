"""Outside accounts and data areas in a bundle: ids, role grants, closure and locks."""

import json
import threading
from collections.abc import Callable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest
import yaml
from _concurrency_support import Waiter, blocked_by, pause
from _import_support import (
    Signer,
    app_engine,
    export_signed,
    owner_engine,
    rewrite_rows,
)
from _migration_support import DbEnv, connect, run_sql, scalar
from fixtures.seed_definitions import seed_definitions
from pydantic import TypeAdapter
from sqlalchemy import Connection, text
from test_import_plan_cases import _grants_and_locks

from agent_director_db.ids import make_id
from agent_director_db.models.bindings import BINDING_ENTITIES, entity_column
from agent_director_db.yamlio import ImportRejectCode, ImportRejected
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio.grants import (
    DefinitionLocks,
    audit_view,
    role_grants_sha256,
)
from agent_director_db.yamlio.import_ import ImportReport, import_bundle, run_import
from agent_director_db.yamlio.registry import DEFINITION_KINDS
from contracts.admin_jobs import RoleGrant

ACTOR = "tests@host"
BINDINGS = "project_integration_bindings"
PERSONAL_BINDING = f"{BINDINGS}:alice/alpha/gh-personal"
Edit = Callable[[list[Any]], None]


def _load(bundle: Path, kind: str) -> list[Any]:
    rows = yaml.safe_load((bundle / f"{kind}.yaml").read_bytes())
    assert isinstance(rows, list)
    return rows


def _slugs(bundle: Path, kind: str) -> list[str]:
    return sorted(row["slug"] for row in _load(bundle, kind))


def _run(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> ImportReport:
    return import_bundle(
        app_engine(target), bundle, actor=ACTOR, trusted_keys=signer.trusted, **options
    )


def _apply(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> ImportReport:
    return _run(target, bundle, signer, apply=True, allow_role_grants=True, **options)


def _whole(source: DbEnv, tmp_path: Path) -> tuple[Path, Signer]:
    seed_definitions(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    return export_signed(app_engine(source), signer, tmp_path / "whole"), signer


def _merge_bundle(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path, edits: Mapping[str, Edit]
) -> tuple[Path, Signer, DbEnv]:
    """A bundle of the edited kinds, for a target with the seed but no tool binding."""
    source, target = pair
    seed_definitions(owner_engine(source.owner), 1)
    seed_definitions(owner_engine(target.owner), 2)
    with connect(target.owner) as connection:
        run_sql(connection, f"DELETE FROM {BINDINGS}")
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "b", kinds=list(edits)
    )
    for kind, edit in edits.items():
        rewrite_rows(bundle, signer, f"{kind}.yaml", edit)
    return bundle, signer, target


def _binding(name: str) -> Edit:
    def edit(rows: list[Any]) -> None:
        rows[:] = [row for row in rows if row["name"] == name]

    return edit


_only_personal = _binding("gh-personal")


def _as_exported(rows: list[Any]) -> None:
    del rows


def _areas_of(project: str, *areas: str) -> Edit:
    def edit(rows: list[Any]) -> None:
        rows[:] = [{**rows[0], "project": project, "area": area} for area in areas]

    return edit


def _account_grants(report: ImportReport) -> list[Any]:
    return [entry for entry in report.role_grants if entry["scope"] == "account"]


def _account_id(env: DbEnv, slug: str) -> str:
    return str(
        scalar(env.owner, f"SELECT id FROM outside_accounts WHERE slug = '{slug}'")
    )


# --- Ids -----------------------------------------------------------------------------


def test_an_account_keeps_its_id_and_an_area_gets_a_new_one(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)
    _apply(target, bundle, signer)

    def ids(env: DbEnv, table: str) -> set[str]:
        with connect(env.owner) as connection:
            return {
                row[0]
                for row in run_sql(connection, f"SELECT id FROM {table}").fetchall()
            }

    assert len(ids(source, "outside_accounts")) == 3
    assert ids(target, "outside_accounts") == ids(source, "outside_accounts")
    assert len(ids(target, "data_areas")) == 2
    assert ids(target, "data_areas").isdisjoint(ids(source, "data_areas"))


@pytest.mark.parametrize(
    ("slug", "accepted"),
    [
        ("sk-" + "a1b2c3d4e5f6" * 3, False),
        ("redacted-slug", False),
        ("sk-platform-inference-gateway", True),
    ],
)
def test_a_model_slug_that_looks_like_a_key_is_not_imported(
    slug: str, accepted: bool, pair: Any, tmp_path: Path
) -> None:
    def rename(rows: list[Any]) -> None:
        rows[:] = [row for row in rows if row["slug"] == "base-model"]
        rows[0]["slug"] = slug

    bundle, signer, target = _merge_bundle(pair, tmp_path, {"logical_models": rename})
    if accepted:
        assert _run(target, bundle, signer, merge=True).conflicts == []
        return
    with pytest.raises(ImportRejected) as error:
        _run(target, bundle, signer, merge=True)
    assert str(error.value).startswith("logical_models[0]: ")
    assert "slug" in str(error.value)
    assert slug not in str(error.value)


def test_an_account_without_its_id_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)
    rewrite_rows(
        bundle, signer, "outside_accounts.yaml", lambda rows: rows[0].pop("id")
    )
    with pytest.raises(ImportRejected) as error:
        _run(target, bundle, signer)
    assert str(error.value) == "outside_accounts[0]: id is required"


# --- Role grants -----------------------------------------------------------------------


def test_the_grants_show_who_a_tool_acts_as(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)
    report = _run(target, bundle, signer)
    bot = {
        "id": _account_id(source, "gh-bot"),
        "slug": "gh-bot",
        "provider": "github",
        "kind": "bot",
        "represents": None,
        "area": "work",
    }
    bob = {
        "id": _account_id(source, "gh-bob"),
        "slug": "gh-bob",
        "provider": "github",
        "kind": "person",
        "represents": "bob",
        "area": "personal",
    }

    entries = {
        (entry["credential_ref"], entry["used_by"]): entry
        for entry in report.role_grants
        if entry["scope"] == "credential"
    }
    # The credential itself, one that is nobody's account, and a use of the first.
    assert entries["alice/gh-token", None]["target"] == {"account": bot}
    assert entries["alice/model-key", None]["target"] is None
    used = entries["alice/gh-token", f"{BINDINGS}:alice/alpha/gh-http"]["target"]
    assert used is not None
    assert used["account"] == bot

    # A binding of an account that has no credential yet, and the mixed project once.
    # ``beta`` has one area, and ``omega`` binds a tool without an account.
    binding, mixed = sorted(
        _account_grants(report), key=lambda entry: entry["used_by"] is None
    )
    unset = dict.fromkeys(binding)
    assert binding == {
        **unset,
        "scope": "account",
        "login": "bob",
        "break_glass": False,
        "used_by": PERSONAL_BINDING,
        "target": {
            "integration": "gh-http",
            "transport": {
                "kind": "http",
                "url": "https://mcp.example.com/gh",
                "command": None,
                "query_params": {"z": "1", "a": "2"},
            },
            "config": {"settings": {}},
            "access": "read",
            "account": bob,
        },
    }
    assert mixed == {
        **unset,
        "scope": "account",
        "break_glass": False,
        "project_owner": "alice",
        "project_slug": "alpha",
        "target": {"areas": ["personal", "work"]},
    }

    # The API returns the list, and a client computes the hash from what it gets.
    read = TypeAdapter(list[RoleGrant]).validate_python(report.role_grants)
    sent = [json.loads(entry.model_dump_json()) for entry in read]
    assert role_grants_sha256(sent) == report.role_grants_sha256


def test_the_account_of_a_credential_that_nothing_uses_is_part_of_the_hash(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)
    before = _run(target, bundle, signer).role_grants_sha256

    def edit(rows: list[Any]) -> None:
        (row,) = [row for row in rows if row["slug"] == "login-client"]
        row["account"] = "gh-bob"

    rewrite_rows(bundle, signer, "credentials.yaml", edit)
    assert _run(target, bundle, signer).role_grants_sha256 != before


def test_binding_an_existing_account_without_a_credential_needs_the_flag(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(pair, tmp_path, {BINDINGS: _only_personal})
    report = _run(target, bundle, signer, merge=True)
    (entry,) = report.role_grants
    assert (entry["scope"], entry["login"]) == ("account", "bob")
    assert entry["used_by"] == PERSONAL_BINDING
    assert entry["target"] is not None
    assert entry["target"]["account"] == {
        "id": _account_id(target, "gh-bob"),
        "slug": "gh-bob",
        "provider": "github",
        "kind": "person",
        "represents": "bob",
        "area": "personal",
    }
    with pytest.raises(ImportRejected) as error:
        _run(target, bundle, signer, merge=True, apply=True)
    assert error.value.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert scalar(target.owner, f"SELECT count(*) FROM {BINDINGS}") == 0
    assert _apply(target, bundle, signer, merge=True).applied is True


def test_the_grant_of_a_bot_without_a_credential_names_no_login(
    pair: Any, tmp_path: Path
) -> None:
    def as_bot(rows: list[Any]) -> None:
        _only_personal(rows)
        rows[0]["account"] = "gh-bot"

    bundle, signer, target = _merge_bundle(pair, tmp_path, {BINDINGS: as_bot})
    (entry,) = _run(target, bundle, signer, merge=True).role_grants
    assert (entry["scope"], entry["login"]) == ("account", None)
    assert (entry["used_by"], entry["credential_ref"]) == (PERSONAL_BINDING, None)
    assert entry["target"] is not None
    assert entry["target"]["account"]["slug"] == "gh-bot"
    assert _apply(target, bundle, signer, merge=True).applied is True


def test_a_grant_says_that_an_account_represents_the_break_glass_user(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)

    def marked() -> set[tuple[str, str | None]]:
        """The scope and the use of every marked grant that names an account."""
        return {
            (entry["scope"], entry["used_by"])
            for entry in _run(target, bundle, signer).role_grants
            if entry["break_glass"] and "account" in (entry["target"] or {})
        }

    assert marked() == set()

    def of_glass(rows: list[Any]) -> None:
        for row in rows:
            if row["slug"] == "gh-bot":
                row.update(kind="person", represents="glass")

    rewrite_rows(bundle, signer, "outside_accounts.yaml", of_glass)
    uses = {
        (entry["scope"], entry["used_by"])
        for entry in _run(target, bundle, signer).role_grants
        if ((entry["target"] or {}).get("account") or {}).get("slug") == "gh-bot"
    }
    assert ("credential", None) in uses
    assert ("credential", f"{BINDINGS}:alice/alpha/a-tracker") in uses
    assert marked() == uses

    def without_credentials(rows: list[Any]) -> None:
        for row in rows:
            row["credential_ref"] = None

    rewrite_rows(bundle, signer, f"{BINDINGS}.yaml", without_credentials)
    expected = marked()
    assert ("account", f"{BINDINGS}:alice/alpha/a-tracker") in expected
    # The permanent row keeps the mark, in both scopes.
    _apply(target, bundle, signer)
    kept = scalar(
        target.owner,
        "SELECT a.details -> 'role_grants' FROM audit_events a"
        " JOIN users u ON u.id = a.owner_id"
        " WHERE a.event_type = 'db.import' AND u.login = 'alice'",
    )
    assert {scope for scope, _used_by in expected} == {"account", "credential"}
    assert {
        (entry["scope"], entry["used_by"])
        for entry in kept
        if entry["break_glass"] and "account" in (entry["target"] or {})
    } == expected


def test_a_grant_is_marked_for_a_break_glass_user_of_the_target(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(pair, tmp_path, {BINDINGS: _only_personal})
    for value in (False, True):
        with connect(target.owner) as connection:
            run_sql(
                connection,
                "UPDATE users SET is_break_glass = %s WHERE login = 'bob'",
                (value,),
            )
        (entry,) = _run(target, bundle, signer, merge=True).role_grants
        assert (entry["login"], entry["break_glass"]) == ("bob", value)


def test_a_tool_without_an_account_is_no_grant_whatever_its_access(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)
    before = _run(target, bundle, signer)

    def change(rows: list[Any]) -> None:
        (row,) = [row for row in rows if row["name"] == "local-stdio"]
        assert (row["account"], row["access"]) == (None, "read")
        row["access"] = "change"

    rewrite_rows(bundle, signer, f"{BINDINGS}.yaml", change)
    after = _run(target, bundle, signer)
    assert after.role_grants == before.role_grants
    assert after.role_grants_sha256 == before.role_grants_sha256


def _in_a_project_without_the_area(rows: list[Any]) -> None:
    _only_personal(rows)
    rows[0]["project"] = "omega"


def _with_an_account_of_another_provider(rows: list[Any]) -> None:
    _only_personal(rows)
    rows[0]["account"] = "sheets-robot"


def _with_a_credential_and_no_account(rows: list[Any]) -> None:
    rows[:] = [
        row for row in rows if (row["project"], row["name"]) == ("alpha", "gh-http")
    ]
    rows[0]["account"] = None


def _with_a_credential_of_another_account(rows: list[Any]) -> None:
    (bot,) = [
        row for row in rows if (row["project"], row["name"]) == ("alpha", "gh-http")
    ]
    _only_personal(rows)
    rows[0]["credential_ref"] = bot["credential_ref"]


@pytest.mark.parametrize(
    "edit",
    [
        _in_a_project_without_the_area,
        _with_an_account_of_another_provider,
        _with_a_credential_of_another_account,
        _with_a_credential_and_no_account,
    ],
)
def test_a_binding_that_breaks_an_account_rule_is_refused_whole(
    edit: Edit, pair: Any, tmp_path: Path
) -> None:
    def beside_a_valid_one(rows: list[Any]) -> None:
        (valid,) = [row for row in rows if row["name"] == "gh-personal"]
        valid = {**deepcopy(valid), "name": "valid"}
        edit(rows)
        rows.append(valid)

    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {BINDINGS: beside_a_valid_one}
    )
    # Only the triggers know these rules, so a dry run cannot see them.
    assert _run(target, bundle, signer, merge=True).conflicts == []
    with pytest.raises(ImportRejected) as error:
        _apply(target, bundle, signer, merge=True)
    assert error.value.code is ImportRejectCode.INVALID
    assert "SQLSTATE P0001" in str(error.value)
    assert scalar(target.owner, f"SELECT count(*) FROM {BINDINGS}") == 0


def test_a_second_area_for_an_existing_project_is_one_grant(
    pair: Any, tmp_path: Path
) -> None:
    # ``beta`` has ``personal`` already.
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {"project_areas": _areas_of("beta", "work")}
    )
    (entry,) = _run(target, bundle, signer, merge=True).role_grants
    assert (entry["project_owner"], entry["project_slug"]) == ("alice", "beta")
    assert entry["target"] == {"areas": ["personal", "work"]}
    stored = "SELECT count(*) FROM project_areas"
    before = scalar(target.owner, stored)
    with pytest.raises(ImportRejected) as error:
        _run(target, bundle, signer, merge=True, apply=True)
    assert error.value.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert scalar(target.owner, stored) == before


def test_a_further_area_for_a_mixed_project_is_a_grant(
    pair: Any, tmp_path: Path
) -> None:
    # ``alpha`` has ``personal`` and ``work`` already.
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {"project_areas": _areas_of("alpha", "other")}
    )
    with connect(target.owner) as connection:
        run_sql(
            connection,
            "INSERT INTO data_areas (id, owner_id, slug, name)"
            " SELECT %s, owner_id, 'other', 'Other' FROM data_areas"
            " WHERE slug = 'personal'",
            (make_id("area"),),
        )
    (entry,) = _run(target, bundle, signer, merge=True).role_grants
    assert entry["project_slug"] == "alpha"
    assert entry["target"] == {"areas": ["other", "personal", "work"]}


def test_two_new_areas_are_one_grant_and_a_first_one_is_none(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {"project_areas": _areas_of("omega", "work")}
    )
    assert _run(target, bundle, signer, merge=True).role_grants == []

    def both(rows: list[Any]) -> None:
        rows.append({**rows[0], "area": "personal"})

    rewrite_rows(bundle, signer, "project_areas.yaml", both)
    (entry,) = _run(target, bundle, signer, merge=True).role_grants
    assert entry["target"] == {"areas": ["personal", "work"]}


def test_the_areas_of_two_owners_with_one_project_slug_are_kept_apart(
    pair: Any, tmp_path: Path
) -> None:
    def one_each(rows: list[Any]) -> None:
        rows[:] = [
            {**rows[0], "owner": owner, "project": "omega", "area": area}
            for owner, area in (("alice", "work"), ("bob", "home"))
        ]

    bundle, signer, target = _merge_bundle(pair, tmp_path, {"project_areas": one_each})
    with connect(target.owner) as connection:
        for table, prefix, slug in (
            ("projects", "project", "omega"),
            ("data_areas", "area", "home"),
        ):
            run_sql(
                connection,
                f"INSERT INTO {table} (id, owner_id, slug, name)"
                " SELECT %s, id, %s, 'Of Bob' FROM users WHERE login = 'bob'",
                (make_id(prefix), slug),
            )
    assert _run(target, bundle, signer, merge=True).role_grants == []
    # Also when Bob's project has its area already.
    with connect(target.owner) as connection:
        run_sql(
            connection,
            "INSERT INTO project_areas (owner_id, project_id, area_id)"
            " SELECT p.owner_id, p.id, a.id FROM projects AS p"
            " JOIN data_areas AS a ON a.owner_id = p.owner_id"
            " WHERE p.slug = 'omega' AND a.slug = 'home'",
        )
    rewrite_rows(bundle, signer, "project_areas.yaml", lambda rows: rows.pop())
    assert _run(target, bundle, signer, merge=True).role_grants == []


def test_a_bundle_cannot_name_an_account_of_another_owner(
    pair: Any, tmp_path: Path
) -> None:
    def steal(rows: list[Any]) -> None:
        _only_personal(rows)
        rows[0].update(owner="bob", project="gamma", integration="gh-http")

    bundle, signer, target = _merge_bundle(pair, tmp_path, {BINDINGS: steal})
    with connect(target.owner) as connection:
        # The tool resolves, so only the account can be the reason.
        run_sql(
            connection,
            "INSERT INTO integrations (id, owner_id, slug, name, kind, transport,"
            " provider) SELECT %s, u.id, i.slug, i.name, i.kind, i.transport, i.provider"
            " FROM integrations AS i, users AS u"
            " WHERE i.slug = 'gh-http' AND u.login = 'bob'",
            (make_id("integ"),),
        )
    with pytest.raises(ImportRejected) as error:
        _run(target, bundle, signer, merge=True)
    assert str(error.value) == f"{BINDINGS}[0]: unresolved reference account"


@pytest.mark.parametrize(
    "changes",
    [
        # The bundle finds the account by its slug, so another one takes it over.
        (
            "UPDATE outside_accounts SET slug = 'old' WHERE slug = 'gh-bob'",
            (
                "INSERT INTO outside_accounts (id, owner_id, slug, name, provider,"
                " kind, area_id) SELECT 'acct-' || repeat('b', 24), owner_id, 'gh-bob',"
                " 'Other', 'github', 'bot', area_id FROM outside_accounts"
                " WHERE slug = 'old'"
            ),
        ),
        ("UPDATE data_areas SET slug = 'other' WHERE slug = 'personal'",),
        ("UPDATE users SET login = 'robert' WHERE login = 'bob'",),
    ],
)
def test_a_rename_after_the_dry_run_is_refused_by_the_apply(
    changes: tuple[str, ...], pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(pair, tmp_path, {BINDINGS: _only_personal})
    seen = _run(target, bundle, signer, merge=True).role_grants_sha256
    with connect(target.owner) as connection:
        for statement in changes:
            run_sql(connection, statement)
    with pytest.raises(ImportRejected, match="the grant list changed"):
        run_import(
            app_engine(target),
            bundle,
            apply=True,
            merge=True,
            allow_role_grants=True,
            role_grants_sha256=seen,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )


def test_the_audit_row_keeps_only_the_id_of_an_account(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _whole(source, tmp_path)
    report = _apply(target, bundle, signer)
    details = scalar(
        target.owner,
        "SELECT a.details FROM audit_events a JOIN users u ON u.id = a.owner_id"
        " WHERE a.event_type = 'db.import' AND u.login = 'alice'",
    )
    kept = [entry for entry in details["role_grants"] if entry["scope"] == "account"]
    assert kept == audit_view(_account_grants(report))
    binding, mixed = sorted(kept, key=lambda entry: entry["used_by"] is None)
    # The login says whom the tool acts as; no hash of a guessable field is kept.
    assert binding["login"] == "bob"
    assert binding["target"]["account"] == {"id": _account_id(target, "gh-bob")}
    assert mixed["target"] == {"areas_total": 2}
    assert mixed["project_slug"] == "alpha"
    # The entries of the scope ``credential``: a credential itself, and its uses.
    credentials = [
        entry
        for entry in details["role_grants"]
        if entry["scope"] == "credential" and "account" in (entry["target"] or {})
    ]
    assert {entry["used_by"] is None for entry in credentials} == {True, False}
    for entry in credentials:
        assert entry["target"]["account"].keys() == {"id"}


# --- A project export ---------------------------------------------------------------------


def test_a_project_export_holds_its_areas_and_only_their_accounts(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    info = seed_definitions(owner_engine(source.owner), 1)
    with connect(source.owner) as connection:
        # Its area is one of alpha's, but nothing in alpha uses it.
        run_sql(
            connection,
            "INSERT INTO outside_accounts (id, owner_id, slug, name, provider, kind,"
            " area_id) VALUES (%s, %s, 'unused', 'Unused', 'github', 'bot', %s)",
            (make_id("acct"), info.users["alice"], info.areas["work"]),
        )
        # Only a credential of alpha names this one; no tool is bound to it yet.
        waiting = make_id("acct")
        run_sql(
            connection,
            "INSERT INTO outside_accounts (id, owner_id, slug, name, provider, kind,"
            " area_id) VALUES (%s, %s, 'waiting', 'Waiting', 'github', 'bot', %s)",
            (waiting, info.users["alice"], info.areas["work"]),
        )
        run_sql(
            connection,
            "INSERT INTO credentials (id, owner_id, slug, scope, project_id,"
            " credential_type, account_id)"
            " VALUES (%s, %s, 'waiting', 'project', %s, 'generic', %s)",
            (make_id("cred"), info.users["alice"], info.projects["alpha"], waiting),
        )
        # Bob is a member of alpha; the user an account represents need not be one.
        run_sql(connection, "DELETE FROM project_members")
    signer = Signer(tmp_path)

    alpha = export_signed(app_engine(source), signer, tmp_path / "a", project="alpha")
    assert _slugs(alpha, "data_areas") == ["personal", "work"]
    assert _slugs(alpha, "outside_accounts") == [
        "gh-bob",
        "gh-bot",
        "sheets-robot",
        "waiting",
    ]
    assert sorted(row["login"] for row in _load(alpha, "users")) == [
        "alice",
        "bob",
        "carol",
    ]
    assert {row["platform_role"] for row in _load(alpha, "users")} == {"viewer"}
    assert {row["project"] for row in _load(alpha, "project_areas")} == {"alpha"}
    assert _apply(target, alpha, signer).applied is True

    beta = export_signed(app_engine(source), signer, tmp_path / "b", project="beta")
    assert _slugs(beta, "data_areas") == ["personal"]
    assert _slugs(beta, "outside_accounts") == []


def test_only_three_kinds_of_a_bundle_name_an_account() -> None:
    """The kinds that the README says to leave out, so that no reader learns of one."""
    naming = {
        kind.name
        for kind in DEFINITION_KINDS
        for part in (kind, *kind.children)
        for column in part.cols
        if column.target == "outside_accounts"
    }
    assert naming | {"outside_accounts"} == {
        "outside_accounts",
        "credentials",
        "project_integration_bindings",
    }


def test_a_narrowed_project_export_still_names_people_and_areas(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    seed_definitions(owner_engine(source.owner), 1)
    with connect(source.owner) as connection:
        # Now only his account brings Bob into the export.
        run_sql(connection, "DELETE FROM project_members")
    signer = Signer(tmp_path)
    accounts = {"outside_accounts", "credentials", BINDINGS}
    traces = {"users", "data_areas", "project_areas"}

    def export(name: str, left_out: set[str]) -> Path:
        kinds = [kind.name for kind in DEFINITION_KINDS if kind.name not in left_out]
        return export_signed(
            app_engine(source), signer, tmp_path / name, project="alpha", kinds=kinds
        )

    narrowed = export("narrowed", accounts)
    assert "bob" in {row["login"] for row in _load(narrowed, "users")}
    assert _slugs(narrowed, "data_areas") == ["personal", "work"]
    assert len(_load(narrowed, "project_areas")) == 2
    bare = export("bare", accounts | traces)
    for kind in accounts | traces:
        assert _load(bare, kind) == []


# --- What an apply locks -------------------------------------------------------------------


def _new_credential_of_bob(rows: list[Any]) -> None:
    rows[:] = [row for row in rows if row["slug"] == "login-client"]
    rows[0].update(
        id="cred-" + "n" * 24, slug="bobs-client", account="gh-bob", integration=None
    )


def _new_account_of_bob(rows: list[Any]) -> None:
    rows[:] = [row for row in rows if row["slug"] == "gh-bob"]
    rows[0].update(id="acct-" + "n" * 24, slug="bobs-second")


def _bound_to_the_new_account(rows: list[Any]) -> None:
    _only_personal(rows)
    rows[0]["account"] = "bobs-second"


_NEW_CREDENTIAL: Mapping[str, Edit] = {"credentials": _new_credential_of_bob}
_NEW_ACCOUNT: Mapping[str, Edit] = {
    "outside_accounts": _new_account_of_bob,
    BINDINGS: _bound_to_the_new_account,
}


@pytest.mark.parametrize(
    ("edits", "expected"),
    [
        # An account without a credential, one with a credential, and none.
        (
            {BINDINGS: _only_personal},
            {
                "accounts": ["gh-bob"],
                "areas": ["personal"],
                "represented_users": ["bob"],
                "integrations": ["gh-http"],
            },
        ),
        (
            {BINDINGS: _binding("a-tracker")},
            {
                "accounts": ["gh-bot"],
                "areas": ["work"],
                "integrations": ["gh-http"],
                "credentials": 1,
            },
        ),
        ({BINDINGS: _binding("local-stdio")}, {}),
        (
            _NEW_CREDENTIAL,
            {
                "accounts": ["gh-bob"],
                "areas": ["personal"],
                "represented_users": ["bob"],
            },
        ),
        # The account comes with the bundle, its area and its user are the target's.
        (
            _NEW_ACCOUNT,
            {
                "areas": ["personal"],
                "represented_users": ["bob"],
                "integrations": ["gh-http"],
            },
        ),
        # The area that the project gets, and the one that it has.
        (
            {"project_areas": _areas_of("beta", "work")},
            {"areas": ["personal", "work"], "projects": ["beta"]},
        ),
    ],
)
def test_an_import_locks_what_its_accounts_and_areas_depend_on(
    edits: Mapping[str, Edit],
    expected: Mapping[str, object],
    pair: Any,
    tmp_path: Path,
) -> None:
    bundle, signer, target = _merge_bundle(pair, tmp_path, edits)
    _grants, targets = _grants_and_locks(target, bundle, signer)

    def names(table: str, ids: tuple[str, ...], column: str = "slug") -> list[str]:
        with connect(target.owner) as connection:
            rows = run_sql(
                connection,
                f"SELECT {column} FROM {table} WHERE id = ANY(%s) ORDER BY {column}",
                (list(ids),),
            ).fetchall()
        assert len(rows) == len(ids)
        return [row[0] for row in rows]

    assert {
        "accounts": names("outside_accounts", targets.accounts),
        "areas": names("data_areas", targets.areas),
        "represented_users": names("users", targets.represented_users, "login"),
        "integrations": names("integrations", targets.integrations),
        "projects": names("projects", targets.projects),
        "credentials": len(targets.credentials),
    } == {
        "accounts": [],
        "areas": [],
        "represented_users": [],
        "integrations": [],
        "projects": [],
        "credentials": 0,
        **expected,
    }


@pytest.mark.parametrize(
    ("statement", "waits"),
    [
        ("UPDATE outside_accounts SET slug = 'renamed' WHERE slug = 'gh-bob'", True),
        # The lock of a non-key update, which the new foreign key alone lets through.
        (
            "SELECT 1 FROM outside_accounts WHERE slug = 'gh-bob' FOR NO KEY UPDATE",
            True,
        ),
        ("UPDATE data_areas SET slug = 'renamed' WHERE slug = 'personal'", True),
        ("UPDATE integrations SET name = 'renamed' WHERE slug = 'gh-http'", True),
        ("UPDATE users SET login = 'renamed' WHERE login = 'bob'", True),
        # What the represented user does meanwhile, and what the import does not use.
        (
            (
                "INSERT INTO audit_events (id, owner_id, event_type, actor_kind,"
                " actor_user_id, surface, details)"
                " SELECT 'audit-' || repeat('a', 24), id, 'tests.note', 'human', id, 'api',"
                " '{}'::jsonb FROM users WHERE login = 'bob'"
            ),
            False,
        ),
        ("UPDATE outside_accounts SET slug = 'renamed' WHERE slug = 'gh-bot'", False),
    ],
)
def test_what_an_account_grant_shows_is_locked_until_the_commit(
    statement: str, waits: bool, pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(pair, tmp_path, {BINDINGS: _only_personal})
    waiter = Waiter(target.owner, lambda other: run_sql(other, statement))
    _apply(
        target,
        bundle,
        signer,
        merge=True,
        before_commit=pause(waiter, expect_block=waits),
    )
    waiter.join()
    assert waiter.blocked is waits
    assert waiter.error is None


@pytest.mark.parametrize(
    ("edits", "account", "statement"),
    [
        (
            _NEW_CREDENTIAL,
            "gh-bob",
            "SELECT 1 FROM outside_accounts WHERE slug = 'gh-bob' FOR NO KEY UPDATE",
        ),
        (
            _NEW_CREDENTIAL,
            "gh-bob",
            "UPDATE data_areas SET slug = 'renamed' WHERE slug = 'personal'",
        ),
        (
            _NEW_CREDENTIAL,
            "gh-bob",
            "UPDATE users SET login = 'renamed' WHERE login = 'bob'",
        ),
        # The lock of a non-key update, which the foreign keys of a new account let
        # through.
        (
            _NEW_ACCOUNT,
            "bobs-second",
            "SELECT 1 FROM data_areas WHERE slug = 'personal' FOR NO KEY UPDATE",
        ),
        (
            _NEW_ACCOUNT,
            "bobs-second",
            "SELECT 1 FROM users WHERE login = 'bob' FOR NO KEY UPDATE",
        ),
    ],
)
def test_what_a_new_credential_or_account_depends_on_is_locked_until_the_commit(
    edits: Mapping[str, Edit], account: str, statement: str, pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(pair, tmp_path, edits)
    waiter = Waiter(target.owner, lambda other: run_sql(other, statement))
    report = _apply(target, bundle, signer, merge=True, before_commit=pause(waiter))
    waiter.join()
    (entry,) = report.role_grants
    assert entry["target"] is not None
    assert entry["target"]["account"]["slug"] == account
    assert waiter.blocked is True
    assert waiter.error is None


def _override_in(target: DbEnv, table: str) -> tuple[tuple[str, str], tuple[str, str]]:
    """The id and slug of an override in ``table``, and of its global."""
    pair = (
        f"SELECT o.id, o.slug, g.id, g.slug FROM {table} AS o"
        f" JOIN {table} AS g ON g.id = o.overrides_id ORDER BY o.slug LIMIT 1"
    )
    with connect(target.owner) as connection:
        row = run_sql(connection, pair).fetchone()
        if row is None:
            run_sql(
                connection,
                f"UPDATE {table} SET is_global = true"
                f" WHERE slug = (SELECT min(slug) FROM {table})",
            )
            run_sql(
                connection,
                f"UPDATE {table} AS o SET overrides_id = g.id, name = g.name,"
                f" is_global = false FROM {table} AS g"
                f" WHERE g.slug = (SELECT min(slug) FROM {table})"
                f" AND o.slug = (SELECT max(slug) FROM {table})",
            )
            row = run_sql(connection, pair).fetchone()
    assert row is not None
    return (row[0], row[1]), (row[2], row[3])


@pytest.mark.parametrize("table", sorted(BINDING_ENTITIES))
def test_an_import_locks_the_definitions_that_it_binds_or_overrides(
    table: str, pair: Any, tmp_path: Path
) -> None:
    binding = BINDING_ENTITIES[table].__tablename__
    reference = entity_column(binding).removesuffix("_id")
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {binding: _as_exported, table: _as_exported}
    )
    (override_id, override), (global_id, overridden) = _override_in(target, table)
    bindings, definitions = _load(bundle, binding), _load(bundle, table)

    def locks(binds: str | None, overrides: str | None) -> tuple[DefinitionLocks, ...]:
        def bind(rows: list[Any]) -> None:
            row = {**bindings[0], "project": "beta", reference: binds}
            if table == "integrations":
                row.update(account=None, credential_ref=None)
            rows[:] = [] if binds is None else [row]

        def define(rows: list[Any]) -> None:
            row = {**definitions[0], "slug": "a-new-one", "is_global": False}
            row["overrides"] = overrides
            rows[:] = [] if overrides is None else [row]

        rewrite_rows(bundle, signer, f"{binding}.yaml", bind)
        rewrite_rows(bundle, signer, f"{table}.yaml", define)
        _grants, targets = _grants_and_locks(target, bundle, signer)
        return targets.definitions

    assert locks(override, None) == (
        DefinitionLocks(table, (override_id,), (global_id,)),
    )
    assert locks(overridden, None) == (DefinitionLocks(table, (global_id,), ()),)
    assert locks(None, overridden) == (DefinitionLocks(table, (), (global_id,)),)
    # The bundle's own override is locked by nobody, but the global of the target is.
    assert locks("a-new-one", overridden) == (DefinitionLocks(table, (), (global_id,)),)


def test_an_area_added_by_another_session_waits_for_the_import(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {"project_areas": _areas_of("omega", "work")}
    )
    waiter = Waiter(
        target.owner,
        lambda other: run_sql(
            other,
            "INSERT INTO project_areas (owner_id, project_id, area_id)"
            " SELECT p.owner_id, p.id, a.id FROM projects AS p, data_areas AS a"
            " WHERE p.slug = 'omega' AND a.slug = 'personal'",
        ),
    )
    # The import saw one area, which is no grant.
    report = _run(
        target, bundle, signer, merge=True, apply=True, before_commit=pause(waiter)
    )
    waiter.join()
    assert report.role_grants == []
    assert waiter.blocked is True
    assert waiter.error is None


@pytest.mark.parametrize(
    "change",
    [
        (
            "UPDATE project_areas SET area_id ="
            " (SELECT id FROM data_areas WHERE slug = 'other')"
        ),
        "DELETE FROM project_areas",
    ],
)
def test_an_area_that_a_project_has_stays_until_the_import_commits(
    change: str, pair: Any, tmp_path: Path
) -> None:
    # ``beta`` has ``personal``, and nothing there uses an account of it.
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {"project_areas": _areas_of("beta", "work")}
    )
    with connect(target.owner) as connection:
        run_sql(
            connection,
            "INSERT INTO data_areas (id, owner_id, slug, name)"
            " SELECT %s, owner_id, 'other', 'Other' FROM data_areas"
            " WHERE slug = 'personal'",
            (make_id("area"),),
        )
    old = (
        " WHERE project_id = (SELECT id FROM projects WHERE slug = 'beta')"
        " AND area_id = (SELECT id FROM data_areas WHERE slug = 'personal')"
    )
    waiter = Waiter(target.owner, lambda other: run_sql(other, change + old))
    report = _apply(target, bundle, signer, merge=True, before_commit=pause(waiter))
    waiter.join()
    (entry,) = report.role_grants
    assert entry["target"] == {"areas": ["personal", "work"]}
    assert waiter.blocked is True
    assert waiter.error is None


def _bind_an_override(rows: list[Any]) -> None:
    rows[:] = [row for row in rows if row["name"] == "local-stdio"]
    rows[0].update(project="beta", name="mine", integration="custom-tool")


def _add_an_override(rows: list[Any]) -> None:
    rows[:] = [row for row in rows if row["slug"] == "custom-tool"]
    rows[0]["slug"] = "another-custom-tool"


_BIND = (
    f"INSERT INTO {BINDINGS} (id, owner_id, project_id, name, integration_id)"
    " SELECT 'binding-' || repeat('b', 24), p.owner_id, p.id, 'theirs', i.id"
    " FROM projects AS p, integrations AS i"
    " WHERE p.slug = 'beta' AND i.slug = 'custom-tool'"
)
# It locks the override, whose slug is part of a key, and then checks its global.
_RENAME = (
    "UPDATE integrations SET slug = 'renamed', name = name WHERE slug = 'custom-tool'"
)


@pytest.mark.parametrize(
    ("kind", "edit", "statement"),
    [
        (BINDINGS, _bind_an_override, _BIND),
        ("integrations", _add_an_override, _BIND),
        (BINDINGS, _bind_an_override, _RENAME),
    ],
)
def test_an_import_that_adds_an_area_and_an_override_does_not_deadlock(
    kind: str,
    edit: Edit,
    statement: str,
    pair: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Another session binds or renames an override between the locks and the inserts.

    A binder locks the overridden global and then waits for the project, so the import
    has to hold the global already. A rename locks the override and then its global, so
    the import has to hold the override already.
    """
    bundle, signer, target = _merge_bundle(
        pair, tmp_path, {"project_areas": _areas_of("beta", "work"), kind: edit}
    )
    waiter = Waiter(target.owner, lambda other: run_sql(other, statement))
    insert_plan = importer._insert_plan

    def bind_first(connection: Connection, *args: Any) -> None:
        pid = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        waiter.start_and_wait_for(pid)
        insert_plan(connection, *args)

    monkeypatch.setattr(importer, "_insert_plan", bind_first)
    report = _apply(target, bundle, signer, merge=True)
    waiter.join()
    assert report.applied is True
    assert waiter.blocked is True
    assert waiter.error is None


def test_an_import_locks_an_overridden_tool_before_the_project(
    pair: Any, tmp_path: Path
) -> None:
    """The other session holds the global already and asks for the project next.

    An import that held the project while it waits for the global would deadlock.
    """
    bundle, signer, target = _merge_bundle(
        pair,
        tmp_path,
        {"project_areas": _areas_of("beta", "work"), BINDINGS: _bind_an_override},
    )
    outcomes: list[bool | ImportRejected] = []

    def apply() -> None:
        try:
            outcomes.append(_apply(target, bundle, signer, merge=True).applied)
        except ImportRejected as error:
            outcomes.append(error)

    thread = threading.Thread(target=apply)
    with connect(target.owner, autocommit=False) as other:
        run_sql(
            other,
            "SELECT id FROM integrations WHERE slug = 'shared-tool' FOR NO KEY UPDATE",
        )
        thread.start()
        try:
            assert blocked_by(target, other.info.backend_pid)
            run_sql(other, _BIND)
        finally:
            other.commit()
            thread.join(30)
    assert not thread.is_alive()
    assert outcomes == [True]
    assert scalar(target.owner, f"SELECT count(*) FROM {BINDINGS}") == 2

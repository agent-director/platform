"""Import hardening: signature first, principal, conflicts, grants, atomicity, locks."""

import copy
import dataclasses
import hashlib
import json
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, cast

import psycopg
import pytest
from _concurrency_support import Waiter, blocked_by, pause, wait_until
from _import_support import (
    Signer,
    app_engine,
    export_signed,
    owner_engine,
    rewrite_rows,
)
from _migration_support import DbEnv, connect, run_sql
from fixtures.seed_definitions import seed_definitions
from sqlalchemy import Connection, text
from sqlalchemy.engine import Engine

from agent_director_db import locks
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.locks import LockConflict, LockTimeout
from agent_director_db.yamlio import ImportRejectCode, ImportRejected, SignatureRejected
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio import snapshot as snapshot_module
from agent_director_db.yamlio.grants import ENTRY_KEYS, role_grants_sha256
from agent_director_db.yamlio.import_ import ImportReport, import_bundle, run_import
from agent_director_db.yamlio.manifest import emit_manifest, parse_manifest

ACTOR = "tests@host"
EMPTY_GRANTS_SHA256 = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
PRINCIPAL_OWNER = (
    "principal: the connected role owns the database or is a member of the owner role"
)
PRINCIPAL_SUPER = (
    "principal: the connected role is a superuser or bypasses row security"
)


def _bundle(
    source: DbEnv, tmp_path: Path, seed: int = 1, **options: Any
) -> tuple[Path, Signer]:
    seed_definitions(owner_engine(source.owner), seed)
    signer = Signer(tmp_path)
    return export_signed(
        app_engine(source), signer, tmp_path / "bundle", **options
    ), signer


def _run(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> ImportReport:
    return import_bundle(
        app_engine(target),
        bundle,
        actor=ACTOR,
        trusted_keys=signer.trusted,
        **options,
    )


def _apply(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> ImportReport:
    return _run(target, bundle, signer, apply=True, **options)


def _rows(env: Mapping[str, str], query: str) -> list[tuple[Any, ...]]:
    with connect(env) as connection:
        return [tuple(row) for row in run_sql(connection, query).fetchall()]


def _rejected(call: Callable[[], object]) -> ImportRejected:
    with pytest.raises(ImportRejected) as error:
        call()
    return error.value


class _NeverConnect:
    """An engine stand-in: any attempt to connect fails the test."""

    def connect(self) -> Connection:
        raise AssertionError("the importer connected before it checked the signature")


# --- Signature first ------------------------------------------------------------------


def test_apply_without_a_signature_is_refused_before_any_connection(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _bundle(pair[0], tmp_path)
    (bundle / "manifest.yaml.sig").unlink()
    with pytest.raises(SignatureRejected) as error:
        import_bundle(
            cast("Engine", _NeverConnect()),
            bundle,
            apply=True,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )
    assert error.value.code is ImportRejectCode.SIGNATURE_ABSENT
    assert str(error.value) == "signature: manifest.yaml.sig is absent"


def test_apply_with_an_untrusted_signature_stops_before_reading_a_data_file(
    pair: Any, tmp_path: Path
) -> None:
    bundle, _signer = _bundle(pair[0], tmp_path)
    (tmp_path / "other-keys").mkdir()
    other = Signer(tmp_path / "other-keys")
    # The data file no longer matches the manifest: the hash check would refuse it,
    # but the signature is checked first.
    (bundle / "agents.yaml").write_bytes(b"[]\n")
    with pytest.raises(SignatureRejected) as error:
        import_bundle(
            cast("Engine", _NeverConnect()),
            bundle,
            apply=True,
            actor=ACTOR,
            trusted_keys=other.trusted,
        )
    assert error.value.code is ImportRejectCode.SIGNATURE_INVALID


def test_apply_without_trusted_keys_is_refused(pair: Any, tmp_path: Path) -> None:
    bundle, _signer = _bundle(pair[0], tmp_path)
    with pytest.raises(SignatureRejected) as error:
        import_bundle(
            cast("Engine", _NeverConnect()),
            bundle,
            apply=True,
            actor=ACTOR,
            trusted_keys=None,
        )
    assert str(error.value) == "signature: no trusted keys were given"


def test_a_dry_run_reports_each_signature_state(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    assert _run(target, bundle, signer).signature == "valid"
    assert (
        import_bundle(
            app_engine(target), bundle, actor=ACTOR, trusted_keys=None
        ).signature
        == "invalid"
    )
    (bundle / "manifest.yaml.sig").unlink()
    assert _run(target, bundle, signer).signature == "absent"


# --- Principal ------------------------------------------------------------------------


@contextmanager
def _role(
    env: Mapping[str, str], name: str, grant: str | None
) -> Iterator[Mapping[str, str]]:
    admin = dict(env)
    with connect(admin, user="postgres") as connection:
        run_sql(connection, f'CREATE ROLE "{name}" LOGIN')
        run_sql(
            connection, f'GRANT CONNECT ON DATABASE "{env["PGDATABASE"]}" TO "{name}"'
        )
        if grant is not None:
            run_sql(connection, f'GRANT platform TO "{name}" {grant}')
    try:
        yield {**env, "PGUSER": name}
    finally:
        with connect(admin, user="postgres") as connection:
            with suppress(psycopg.Error):
                run_sql(connection, f'DROP OWNED BY "{name}"')
            run_sql(connection, f'DROP ROLE IF EXISTS "{name}"')


def test_the_principal_is_checked_in_both_modes_and_before_any_lock(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)

    def no_lock(*_: Any, **__: Any) -> None:
        raise AssertionError("the migration lock was taken before the principal check")

    monkeypatch.setattr(importer, "acquire_migration_xact_lock", no_lock)
    suffix = uuid.uuid4().hex[:8]
    cases: list[tuple[str, Mapping[str, str], str]] = [
        ("owner", target.owner, PRINCIPAL_OWNER),
        ("superuser", target.superuser, PRINCIPAL_SUPER),
    ]
    with (
        _role(target.owner, f"member_inherit_{suffix}", "WITH INHERIT TRUE") as inherit,
        _role(
            target.owner, f"member_noinherit_{suffix}", "WITH INHERIT FALSE"
        ) as plain,
    ):
        cases.append(("member with inherit", inherit, PRINCIPAL_OWNER))
        cases.append(("member without inherit", plain, PRINCIPAL_OWNER))
        for label, env, message in cases:
            for apply in (False, True):
                error = _rejected(
                    lambda env=env, apply=apply: import_bundle(
                        create_sync(env),
                        bundle,
                        apply=apply,
                        allow_role_grants=True,
                        actor=ACTOR,
                        trusted_keys=signer.trusted,
                    )
                )
                assert str(error) == message, (label, apply)
                assert error.code is ImportRejectCode.INVALID


def test_the_application_role_is_accepted(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    assert _run(target, bundle, signer).applied is False


# --- Bundle integrity -----------------------------------------------------------------


def test_a_changed_data_file_is_a_hash_mismatch(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    (bundle / "agents.yaml").write_bytes(b"[]\n")
    error = _rejected(lambda: _run(target, bundle, signer))
    assert error.code is ImportRejectCode.HASH_MISMATCH
    assert str(error) == "sha256 mismatch: agents.yaml"


def test_an_extra_file_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    (bundle / "extra.yaml").write_bytes(b"[]\n")
    error = _rejected(lambda: _run(target, bundle, signer))
    assert str(error) == "bundle: a file is not listed in the manifest"


def test_a_missing_file_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    (bundle / "blocks.yaml").unlink()
    error = _rejected(lambda: _run(target, bundle, signer))
    assert str(error) == "bundle: blocks.yaml is listed but absent"


def test_a_bundle_from_another_revision_is_refused_in_both_modes(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    (bundle / "manifest.yaml").write_bytes(
        emit_manifest(
            dataclasses.replace(manifest, alembic_revision="0000_not_a_revision")
        )
    )
    signer.sign_directory(bundle)
    for apply in (False, True):
        error = _rejected(lambda apply=apply: _run(target, bundle, signer, apply=apply))
        assert error.code is ImportRejectCode.REVISION_MISMATCH
        assert str(error) == (
            f"revision mismatch: the bundle is at 0000_not_a_revision, the database at "
            f"{manifest.alembic_revision}; migrate the source or the target first"
        )


def test_an_unmigrated_target_is_a_revision_mismatch_in_both_modes(
    migrated_db: DbEnv, fresh_db: DbEnv, tmp_path: Path
) -> None:
    bundle, signer = _bundle(migrated_db, tmp_path)
    revision = parse_manifest((bundle / "manifest.yaml").read_bytes()).alembic_revision
    for apply in (False, True):
        error = _rejected(
            lambda apply=apply: _run(fresh_db, bundle, signer, apply=apply)
        )
        assert error.code is ImportRejectCode.REVISION_MISMATCH
        assert str(error) == (
            f"revision mismatch: the bundle is at {revision}, the database at none; "
            "migrate the source or the target first"
        )


def test_nothing_is_written_when_a_dry_run_or_a_refusal_happens(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    _run(target, bundle, signer)
    (bundle / "agents.yaml").write_bytes(b"[]\n")
    _rejected(lambda: _apply(target, bundle, signer, allow_role_grants=True))
    assert _rows(target.owner, "SELECT count(*) FROM users") == [(0,)]


# --- Conflicts ------------------------------------------------------------------------


def _blocks_only(source: DbEnv, target: DbEnv, tmp_path: Path) -> tuple[Path, Signer]:
    """Blocks with new slugs, owned by a user that only the target has."""
    seed_definitions(owner_engine(source.owner), 1)
    seed_definitions(owner_engine(target.owner), 2)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source),
        signer,
        tmp_path / "blocks",
        kinds=["blocks"],
        references_only_users=True,
    )

    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] = row["slug"] + "-new"

    rewrite_rows(bundle, signer, "blocks.yaml", rename)
    return bundle, signer


def test_a_non_empty_target_table_is_a_conflict_without_merge(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 1)
    seed_definitions(owner_engine(target.owner), 2)
    signer = Signer(tmp_path)
    # Variants reference only each other and their owner, whom the target has too.
    bundle = export_signed(
        app_engine(source),
        signer,
        tmp_path / "variants",
        kinds=["variants"],
        references_only_users=True,
    )

    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] = row["slug"] + "-new"
            if row["overrides"] is not None:
                row["overrides"] += "-new"

    rewrite_rows(bundle, signer, "variants.yaml", rename)
    report = _run(target, bundle, signer)
    assert report.conflicts == ["variants: target not empty"]
    error = _rejected(lambda: _apply(target, bundle, signer))
    assert error.code is ImportRejectCode.CONFLICT
    assert str(error) == "target not empty: variants"
    assert _rows(target.owner, "SELECT count(*) FROM variants") == [(4,)]


def test_merge_adds_rows_with_new_keys_to_a_non_empty_table(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _blocks_only(source, target, tmp_path)
    report = _apply(target, bundle, signer, merge=True)
    assert report.conflicts == []
    assert report.counts["blocks"] == 5
    assert _rows(target.owner, "SELECT count(*) FROM blocks") == [(10,)]
    assert _rows(
        target.owner, "SELECT count(*) FROM blocks WHERE origin = 'import'"
    ) == [(5,)]


def test_merge_conflicts_name_the_natural_key_and_the_credential_id(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    bundle, signer = _bundle(source, tmp_path)
    report = import_bundle(
        app_engine(source), bundle, merge=True, actor=ACTOR, trusted_keys=signer.trusted
    )
    conflicts = set(report.conflicts)
    assert "user_identities: slack/-/U0BOB" in conflicts  # a null tailnet matches
    assert "credentials: alice/-/gh-token" in conflicts  # a global credential
    assert "credentials: alice/alpha/gh-token" in conflicts  # a project credential
    assert any(item.startswith("credentials: id=cred-") for item in conflicts)
    assert any(item.startswith("outside_accounts: id=acct-") for item in conflicts)
    assert "project_areas: alice/alpha/work" in conflicts
    assert "repo_bindings: alice/alpha#position=0" in conflicts
    assert "repo_bindings: alice/alpha/app" in conflicts
    # A tool binding is named by its own name, not by the tool it binds.
    assert {
        item for item in conflicts if item.startswith("project_integration_bindings:")
    } == {
        "project_integration_bindings: alice/alpha/a-tracker",
        "project_integration_bindings: alice/alpha/gh-http",
        "project_integration_bindings: alice/alpha/gh-personal",
        "project_integration_bindings: alice/alpha/local-stdio",
        "project_integration_bindings: alice/alpha/sheets-stdio",
        "project_integration_bindings: alice/omega/gh-http",
    }
    error = _rejected(
        lambda: import_bundle(
            app_engine(source),
            bundle,
            apply=True,
            merge=True,
            allow_role_grants=True,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )
    )
    assert error.code is ImportRejectCode.CONFLICT
    assert str(error) == "conflict: agents: alice/base-agent"


def test_a_second_override_of_the_same_definition_is_refused_on_apply(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)

    def edit(rows: list[Any]) -> None:
        for row in rows:
            if row["overrides"] is None and not row["is_global"]:
                row["overrides"] = "base-agent"

    rewrite_rows(bundle, signer, "agents.yaml", edit)
    # The dry run cannot see a rule that only the write path enforces.
    assert _run(target, bundle, signer).conflicts == []
    error = _rejected(lambda: _apply(target, bundle, signer, allow_role_grants=True))
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == "the database refused the data with SQLSTATE P0001"
    assert _rows(target.owner, "SELECT count(*) FROM users") == [(0,)]


def test_risk_profile_versions_listed_out_of_order_are_inserted_in_sequence(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)

    def newest_first(rows: list[Any]) -> None:
        (first,) = (row for row in rows if row["project"] == "alpha")
        rows.insert(0, {**copy.deepcopy(first), "profile_version": 2})

    rewrite_rows(bundle, signer, "project_risk_profiles.yaml", newest_first)
    assert _run(target, bundle, signer).conflicts == []
    _apply(target, bundle, signer, allow_role_grants=True)
    assert _rows(
        target.owner,
        "SELECT p.profile_version, count(*) FROM project_risk_profiles AS p "
        "JOIN path_zone_overrides AS z ON z.risk_profile_id = p.id "
        "JOIN projects ON projects.id = p.project_id AND projects.slug = 'alpha' "
        "GROUP BY p.profile_version ORDER BY p.profile_version",
    ) == [(1, 2), (2, 2)]


# --- Role grants ----------------------------------------------------------------------


def test_a_merge_does_not_list_an_existing_membership_as_a_grant(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(target.owner), 2)
    bundle, signer = _bundle(source, tmp_path, kinds=["project_members"])
    report = _run(target, bundle, signer, merge=True)
    assert "project_members: alice/alpha/alice" in report.conflicts
    assert report.role_grants == []
    assert report.role_grants_sha256 == EMPTY_GRANTS_SHA256

    def add_an_admin(rows: list[Any]) -> None:
        rows.append({**rows[0], "user": "carol", "role": "admin"})

    rewrite_rows(bundle, signer, "project_members.yaml", add_an_admin)
    grants = _run(target, bundle, signer, merge=True).role_grants
    assert [(grant["scope"], grant["login"]) for grant in grants] == [
        ("project", "carol")
    ]


def test_the_empty_grant_list_has_a_fixed_hash() -> None:
    assert role_grants_sha256([]) == EMPTY_GRANTS_SHA256
    assert hashlib.sha256(b"[]").hexdigest() == EMPTY_GRANTS_SHA256


def test_a_dry_run_lists_every_grant_with_every_key(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    report = _run(target, bundle, signer)
    assert report.role_grants
    for entry in report.role_grants:
        assert set(entry) == set(ENTRY_KEYS)
    scopes = {entry["scope"] for entry in report.role_grants}
    assert scopes == {"platform", "project", "identity", "credential", "account"}
    uses = {
        entry["used_by"]
        for entry in report.role_grants
        if entry["scope"] == "credential"
    }
    assert any(str(item).startswith("model_deployments:") for item in uses)
    assert any(str(item).startswith("project_integration_bindings:") for item in uses)
    assert None in uses
    # Only alice becomes a project admin; bob's membership is not a grant.
    assert [
        (entry["login"], entry["role"], entry["project_owner"], entry["project_slug"])
        for entry in report.role_grants
        if entry["scope"] == "project"
    ] == [("alice", "admin", "alice", "alpha")]
    expected = hashlib.sha256(
        json.dumps(
            sorted(
                report.role_grants,
                key=lambda e: json.dumps(
                    e, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ),
            ),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    assert report.role_grants_sha256 == expected


def test_apply_refuses_grants_without_the_flag_and_writes_nothing(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    count = len(_run(target, bundle, signer).role_grants)
    error = _rejected(lambda: _apply(target, bundle, signer))
    assert error.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert str(error) == (
        f"role grants: the bundle holds {count} grant(s) and --allow-role-grants "
        "was not given"
    )
    assert _rows(target.owner, "SELECT count(*) FROM users") == [(0,)]


def test_a_bundle_without_grants_needs_no_flag(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source),
        signer,
        tmp_path / "b",
        kinds=["logical_models"],
        references_only_users=True,
    )
    seed_definitions(owner_engine(target.owner), 2)

    def edit(rows: list[Any]) -> None:
        # A deployment that uses a credential is a grant: drop the credential and
        # use new slugs so nothing collides with the target's own rows.
        for row in rows:
            row["slug"] = row["slug"] + "-n"
            for deployment in row["deployments"]:
                deployment["credential_ref"] = None

    rewrite_rows(bundle, signer, "logical_models.yaml", edit)
    report = _run(target, bundle, signer, merge=True)
    assert report.role_grants == []
    assert report.role_grants_sha256 == EMPTY_GRANTS_SHA256
    assert _apply(target, bundle, signer, merge=True).applied is True


def test_two_tailnet_identities_are_two_grants(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)

    def verify(rows: list[Any]) -> None:
        for row in rows:
            if row["surface"] == "tailscale":
                row["verified_at"] = "2026-01-01T00:00:00.000000Z"

    rewrite_rows(bundle, signer, "user_identities.yaml", verify)
    report = _run(target, bundle, signer)
    tailnets = sorted(
        entry["tailnet"]
        for entry in report.role_grants
        if entry["scope"] == "identity" and entry["tailnet"]
    )
    assert tailnets == ["tail-a.example.ts.net", "tail-b.example.ts.net"]


def _hash_after(
    source: DbEnv,
    target: DbEnv,
    tmp_path: Path,
    name: str,
    edit: Callable[[list[Any]], None],
) -> tuple[str, str]:
    bundle, signer = _bundle(source, tmp_path)
    before = _run(target, bundle, signer).role_grants_sha256
    rewrite_rows(bundle, signer, name, edit)
    return before, _run(target, bundle, signer).role_grants_sha256


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("command", ["python", "-m", "other"]),
        ("image", "ghcr.io/example/other"),
    ],
)
def test_a_changed_integration_command_or_image_changes_the_hash(
    pair: Any, tmp_path: Path, field: str, value: Any
) -> None:
    def edit(rows: list[Any]) -> None:
        for row in rows:
            if row["transport"]["kind"] == "stdio":
                # A copy per row: a list shared by two rows is written as a YAML anchor.
                row["transport"][field] = copy.deepcopy(value)

    before, after = _hash_after(pair[0], pair[1], tmp_path, "integrations.yaml", edit)
    assert before != after


def test_a_changed_deployment_extra_body_changes_the_hash(
    pair: Any, tmp_path: Path
) -> None:
    def edit(rows: list[Any]) -> None:
        for row in rows:
            for deployment in row["deployments"]:
                if deployment["credential_ref"] is not None:
                    deployment["extra_body"] = {"changed": 1}

    before, after = _hash_after(pair[0], pair[1], tmp_path, "logical_models.yaml", edit)
    assert before != after


def test_a_changed_binding_config_changes_the_hash(pair: Any, tmp_path: Path) -> None:
    def edit(rows: list[Any]) -> None:
        for row in rows:
            if row["credential_ref"] is not None:
                row["config"] = {"settings": {"changed": True}}

    before, after = _hash_after(
        pair[0], pair[1], tmp_path, "project_integration_bindings.yaml", edit
    )
    assert before != after


def test_a_changed_binding_access_changes_the_hash(pair: Any, tmp_path: Path) -> None:
    def edit(rows: list[Any]) -> None:
        (row,) = [
            row for row in rows if (row["project"], row["name"]) == ("alpha", "gh-http")
        ]
        assert row["access"] == "read"
        row["access"] = "change"

    before, after = _hash_after(
        pair[0], pair[1], tmp_path, "project_integration_bindings.yaml", edit
    )
    assert before != after


def test_a_binding_name_that_moves_to_another_tool_changes_the_hash(
    pair: Any, tmp_path: Path
) -> None:
    """The name says nothing about the tool, so the grant shows the tool's slug,
    also when both tools are reached in the same way."""
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)

    def same_transport(rows: list[Any]) -> None:
        tools = {row["slug"]: row for row in rows}
        for field in ("kind", "provider", "transport"):
            tools["shared-tool"][field] = copy.deepcopy(tools["gh-http"][field])

    def rebind(rows: list[Any]) -> None:
        (row,) = [row for row in rows if row["name"] == "a-tracker"]
        row["integration"] = "shared-tool"

    def grant() -> tuple[Any, str | None]:
        report = _run(target, bundle, signer)
        used_by = "project_integration_bindings:alice/alpha/a-tracker"
        (entry,) = [e for e in report.role_grants if e["used_by"] == used_by]
        return cast("dict[str, Any]", entry["target"]), report.role_grants_sha256

    rewrite_rows(bundle, signer, "integrations.yaml", same_transport)
    before, before_hash = grant()
    rewrite_rows(bundle, signer, "project_integration_bindings.yaml", rebind)
    after, after_hash = grant()
    assert before["integration"] == "gh-http"
    assert after == {**before, "integration": "shared-tool"}
    assert before_hash != after_hash


def test_a_stale_hash_is_refused_and_a_current_one_applies(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    digest = _run(target, bundle, signer).role_grants_sha256

    def cli(sha: str | None) -> ImportReport:
        return run_import(
            app_engine(target),
            bundle,
            apply=True,
            merge=False,
            allow_role_grants=True,
            role_grants_sha256=sha,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )

    error = _rejected(lambda: cli("0" * 64))
    assert error.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert str(error) == "role grants: the grant list changed since the hash was taken"
    assert _rows(target.owner, "SELECT count(*) FROM users") == [(0,)]
    assert cli(digest.upper()).applied is True


# --- before_commit and atomicity ------------------------------------------------------


def test_before_commit_sees_the_rows_a_copy_of_the_report_and_can_roll_back(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    seen: list[Any] = []

    def hook(connection: Connection, report: ImportReport) -> None:
        seen.append(
            connection.execute(text("SELECT count(*) FROM agents")).scalar_one()
        )
        seen.append(report.applied)
        report.counts["agents"] = -1
        report.role_grants.clear()

    report = _apply(target, bundle, signer, allow_role_grants=True, before_commit=hook)
    assert seen == [3, True]
    assert report.counts["agents"] == 3
    assert report.role_grants


def test_an_exception_in_before_commit_rolls_everything_back(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)

    def failing(connection: Connection, report: ImportReport) -> None:
        raise RuntimeError("stop")

    with pytest.raises(RuntimeError, match="^stop$"):
        _apply(target, bundle, signer, allow_role_grants=True, before_commit=failing)
    assert _rows(target.owner, "SELECT count(*) FROM users") == [(0,)]
    assert _rows(target.owner, "SELECT count(*) FROM audit_events") == [(0,)]


def test_the_apply_runs_at_read_committed_whatever_the_role_default(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    with connect(target.superuser) as connection:
        run_sql(
            connection,
            f'ALTER ROLE platform_app IN DATABASE "{target.database}" '
            "SET default_transaction_isolation = 'repeatable read'",
        )
    levels: list[str] = []

    def hook(connection: Connection, report: ImportReport) -> None:
        levels.append(
            connection.execute(text("SHOW transaction_isolation")).scalar_one()
        )

    _apply(target, bundle, signer, allow_role_grants=True, before_commit=hook)
    assert levels == ["read committed"]


def test_before_commit_does_not_run_in_a_dry_run(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    calls: list[int] = []

    def hook(connection: Connection, report: ImportReport) -> None:
        calls.append(1)

    _run(target, bundle, signer, before_commit=hook)
    assert calls == []


def test_the_audit_row_names_the_batch_signer_and_grants(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    report = _apply(target, bundle, signer, allow_role_grants=True)
    rows = _rows(
        target.owner,
        "SELECT details->>'actor', details->>'session_user', "
        "(details->>'role_grants_total')::int, details->>'signer', "
        "details->>'manifest_sha256' FROM audit_events WHERE event_type = 'db.import'",
    )
    # Alice and bob own the imported projects; carol and glass hold a platform grant.
    assert len(rows) == 4
    assert len(set(rows)) == 1, "every owner's row describes the same batch"
    actor, session_user, grants, fingerprint, manifest_sha = rows[0]
    assert actor == ACTOR
    assert session_user == "platform_app"
    assert grants == len(report.role_grants)
    assert fingerprint.startswith("SHA256:")
    assert len(manifest_sha) == 64


def test_an_imported_risk_override_never_counts_as_a_fresh_attestation(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    query = "SELECT override_applied FROM effective_project_risk_tier"
    # One row per project with a profile.
    assert _rows(source.owner, query) == [(True,), (True,)]
    _apply(target, bundle, signer, allow_role_grants=True)
    assert _rows(target.owner, query) == [(False,), (False,)]
    assert _rows(
        target.owner,
        "SELECT count(*) FROM project_risk_profiles WHERE override_tier IS NOT NULL "
        "AND origin = 'import'",
    ) == [(3,)]


# --- Concurrency ----------------------------------------------------------------------


def _identity_bundle(
    source: DbEnv, target: DbEnv, tmp_path: Path
) -> tuple[Path, Signer]:
    """Identities with new external ids for users the target already has."""
    seed_definitions(owner_engine(source.owner), 1)
    seed_definitions(owner_engine(target.owner), 2)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "identities", kinds=["user_identities"]
    )

    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["external_id"] = row["external_id"] + "-new"

    rewrite_rows(bundle, signer, "user_identities.yaml", rename)
    return bundle, signer


def test_a_concurrent_role_change_waits_for_the_import(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _identity_bundle(source, target, tmp_path)
    waiter = Waiter(
        target.owner,
        lambda other: run_sql(
            other, "UPDATE users SET platform_role = 'operator' WHERE login = 'bob'"
        ),
    )
    report = _apply(
        target,
        bundle,
        signer,
        merge=True,
        allow_role_grants=True,
        before_commit=pause(waiter),
    )
    waiter.join()
    assert waiter.blocked is True
    assert waiter.error is None
    assert report.applied is True
    assert _rows(
        target.owner, "SELECT platform_role FROM users WHERE login = 'bob'"
    ) == [("operator",)]


def test_a_concurrent_new_membership_waits_for_the_import(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _identity_bundle(source, target, tmp_path)
    waiter = Waiter(
        target.owner,
        lambda other: run_sql(
            other,
            "INSERT INTO project_members (owner_id, project_id, user_id, role, "
            "created_at, updated_at) SELECT p.owner_id, p.id, u.id, 'admin', now(), "
            "now() FROM projects p, users u WHERE p.slug = 'beta' AND u.login = 'bob'",
        ),
    )
    _apply(
        target,
        bundle,
        signer,
        merge=True,
        allow_role_grants=True,
        before_commit=pause(waiter),
    )
    waiter.join()
    assert waiter.blocked is True
    assert waiter.error is None


def _integration_binding(rows: list[Any]) -> None:
    rows[:] = [row for row in rows if row["name"] == "gh-http"]


def _credentialed_model(rows: list[Any]) -> None:
    rows[:] = [row for row in rows if row["slug"] == "code-writer"]
    rows[0]["slug"] += "-n"


def _keep_all(rows: list[Any]) -> None:
    del rows


def _bind_a_model_without_a_credential(rows: list[Any]) -> None:
    rows[0]["logical_model"] = "base-model"


@pytest.mark.parametrize(
    ("kind", "edit", "update"),
    [
        (
            "project_integration_bindings",
            _integration_binding,
            # The lock of a non-key update, which the new foreign key alone lets through.
            "SELECT 1 FROM credentials WHERE slug = 'gh-token' FOR NO KEY UPDATE",
        ),
        (
            "project_integration_bindings",
            _integration_binding,
            "UPDATE integrations SET description = 'changed' WHERE slug = 'gh-http'",
        ),
        (
            "logical_models",
            _credentialed_model,
            "SELECT id FROM credentials WHERE slug = 'model-key' FOR NO KEY UPDATE",
        ),
        (
            "project_logical_model_bindings",
            _keep_all,
            "UPDATE credentials SET rotated_at = now() WHERE slug = 'model-key'",
        ),
        (
            "project_logical_model_bindings",
            _keep_all,
            "UPDATE model_deployments SET version = 2 WHERE credential_id IS NOT NULL",
        ),
        (
            "project_logical_model_bindings",
            _bind_a_model_without_a_credential,
            # Any deployment that gets a credential would make the binding a grant.
            (
                "UPDATE model_deployments AS d SET credential_id = c.id "
                "FROM credentials AS c, logical_models AS m WHERE c.slug = 'model-key' "
                "AND m.id = d.logical_model_id AND m.slug = 'base-model'"
            ),
        ),
        (
            "project_logical_model_bindings",
            _bind_a_model_without_a_credential,
            (
                "INSERT INTO model_deployments (id, owner_id, logical_model_id, position, "
                "provider, upstream_model, credential_id) "
                "SELECT 'deploy-' || repeat('z', 24), m.owner_id, m.id, 99, 'provider-z', "
                "'model-z', c.id FROM logical_models AS m, credentials AS c "
                "WHERE m.slug = 'base-model' AND c.slug = 'model-key'"
            ),
        ),
    ],
)
def test_a_concurrent_change_of_what_a_credential_grant_uses_waits_for_the_import(
    kind: str,
    edit: Callable[[list[Any]], None],
    update: str,
    pair: Any,
    tmp_path: Path,
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 1)
    seed_definitions(owner_engine(target.owner), 2)
    with connect(target.owner) as connection:
        run_sql(connection, "DELETE FROM project_integration_bindings")
        run_sql(connection, "DELETE FROM project_logical_model_bindings")
    signer = Signer(tmp_path)
    bundle = export_signed(app_engine(source), signer, tmp_path / "b", kinds=[kind])
    rewrite_rows(bundle, signer, f"{kind}.yaml", edit)
    waiter = Waiter(target.owner, lambda other: run_sql(other, update))
    _apply(
        target,
        bundle,
        signer,
        merge=True,
        allow_role_grants=True,
        before_commit=pause(waiter),
    )
    waiter.join()
    assert waiter.blocked is True
    assert waiter.error is None


def _commit_a_project_between_two_reads(
    target: DbEnv, monkeypatch: pytest.MonkeyPatch, times: int
) -> list[str]:
    """Commit a new user with a project after each of the first ``times`` reads of
    ``users``, so the read of ``projects`` that follows sees an owner it does not know."""
    real = snapshot_module._read
    committed: list[str] = []

    def read(connection: Any, snapshot: Any, table: Any, parent: str | None) -> None:
        real(connection, snapshot, table, parent)
        if table.name == "users" and len(committed) < times:
            login = f"late{len(committed)}"
            committed.append(login)
            user = make_id("user")
            with connect(target.owner) as other:
                run_sql(
                    other,
                    "INSERT INTO users (id, login, display_name) VALUES (%s, %s, 'L')",
                    (user, login),
                )
                run_sql(
                    other,
                    "INSERT INTO projects (id, owner_id, slug, name) "
                    "VALUES (%s, %s, 'late', 'Late')",
                    (make_id("project"), user),
                )

    monkeypatch.setattr(snapshot_module, "_read", read)
    return committed


def test_a_commit_between_two_table_reads_makes_the_apply_read_again(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    bundle, signer = _blocks_only(source, target, tmp_path)
    committed = _commit_a_project_between_two_reads(target, monkeypatch, 1)
    assert _apply(target, bundle, signer, merge=True).applied is True
    assert committed == ["late0"]


def test_commits_that_never_stop_end_in_a_lock_conflict(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    bundle, signer = _blocks_only(source, target, tmp_path)
    _commit_a_project_between_two_reads(target, monkeypatch, 100)
    with pytest.raises(LockConflict, match="kept changing; nothing was written, retry"):
        _apply(target, bundle, signer, merge=True)
    assert _rows(
        target.owner, "SELECT count(*) FROM blocks WHERE origin = 'import'"
    ) == [(0,)]


def test_an_audit_insert_for_an_owner_only_user_does_not_wait(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _blocks_only(source, target, tmp_path)
    identifier = make_id("audit")
    waiter = Waiter(
        target.owner,
        lambda other: run_sql(
            other,
            "INSERT INTO audit_events (id, owner_id, event_type, actor_kind, surface, "
            "details) SELECT %s, id, 'tests.note', 'system', 'cli', '{}'::jsonb "
            "FROM users WHERE login = 'alice'",
            (identifier,),
        ),
    )
    _apply(
        target,
        bundle,
        signer,
        merge=True,
        before_commit=pause(waiter, expect_block=False),
    )
    waiter.join()
    assert waiter.blocked is False
    assert waiter.error is None
    assert waiter.finished_at is not None


def test_a_row_lock_held_by_another_session_ends_in_a_lock_conflict(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    bundle, signer = _identity_bundle(source, target, tmp_path)
    monkeypatch.setattr(importer, "ROW_LOCK_TIMEOUT_MS", 300)
    with connect(target.owner, autocommit=False) as holder:
        run_sql(holder, "SELECT id FROM users WHERE login = 'bob' FOR UPDATE")
        with pytest.raises(LockConflict) as error:
            _apply(target, bundle, signer, merge=True, allow_role_grants=True)
        holder.rollback()
    assert str(error.value) == (
        "a row lock timed out or a deadlock was detected; nothing was written, "
        "retry the import"
    )
    assert _rows(
        target.owner, "SELECT count(*) FROM user_identities WHERE origin = 'import'"
    ) == [(0,)]


def test_a_deadlock_with_another_session_ends_in_a_lock_conflict(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _identity_bundle(source, target, tmp_path)
    ids = sorted(
        row[0]
        for row in _rows(
            target.owner,
            "SELECT id FROM users WHERE login IN ('alice', 'bob')",
        )
    )
    low, high = ids
    outcome: dict[str, Any] = {}

    def other_session() -> None:
        with connect(target.superuser, autocommit=False) as other:
            run_sql(other, "SET deadlock_timeout = '60s'")
            run_sql(other, "SELECT id FROM users WHERE id = %s FOR UPDATE", (high,))
            outcome["holding"] = True
            outcome["import_waiting"] = blocked_by(target, other.info.backend_pid)
            try:
                run_sql(other, "SELECT id FROM users WHERE id = %s FOR UPDATE", (low,))
                outcome["second_lock"] = True
            except psycopg.Error as error:
                outcome["error"] = error
            other.rollback()

    thread = threading.Thread(target=other_session)
    thread.start()
    wait_until(lambda: "holding" in outcome)
    with pytest.raises(LockConflict):
        _apply(target, bundle, signer, merge=True, allow_role_grants=True)
    thread.join(60)
    assert not thread.is_alive()
    assert outcome["import_waiting"] is True
    assert outcome.get("second_lock") is True
    assert _rows(
        target.owner, "SELECT count(*) FROM user_identities WHERE origin = 'import'"
    ) == [(0,)]


def _lock_holder_pids(env: DbEnv) -> list[int]:
    rows = _rows(
        env.superuser,
        "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND granted "
        f"AND database = (SELECT oid FROM pg_database WHERE datname = '{env.database}') "
        f"AND objsubid = 1 AND classid::bigint = {locks.lock_halves()[0]} "
        f"AND objid::bigint = {locks.lock_halves()[1]} ORDER BY pid",
    )
    return [row[0] for row in rows]


def _lock_is_free(env: DbEnv) -> bool:
    with connect(env.owner) as other:
        row = run_sql(
            other, "SELECT pg_try_advisory_lock(%s)", (locks.MIGRATION_LOCK_KEY,)
        ).fetchone()
        assert row is not None
        if row[0]:
            run_sql(other, "SELECT pg_advisory_unlock(%s)", (locks.MIGRATION_LOCK_KEY,))
        return bool(row[0])


def test_an_apply_holds_the_migration_lock_on_its_own_transaction(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _blocks_only(source, target, tmp_path)
    seen: dict[str, Any] = {}

    def inspect(connection: Connection, report: ImportReport) -> None:
        pid = connection.execute(text("SELECT pg_backend_pid()")).scalar_one()
        seen["apply_pid"] = pid
        seen["holders"] = _lock_holder_pids(target)
        seen["free"] = _lock_is_free(target)

    _apply(target, bundle, signer, merge=True, before_commit=inspect)

    assert seen["holders"] == [seen["apply_pid"]], (
        f"the migration lock is held by {seen['holders']}, "
        f"not the apply transaction's backend {seen['apply_pid']}"
    )
    assert seen["free"] is False
    assert _lock_holder_pids(target) == []
    assert _lock_is_free(target) is True


def test_a_rolled_back_apply_releases_the_migration_lock(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _blocks_only(source, target, tmp_path)

    def refuse(connection: Connection, report: ImportReport) -> None:
        raise RuntimeError("hook refused")

    with pytest.raises(RuntimeError, match="hook refused"):
        _apply(target, bundle, signer, merge=True, before_commit=refuse)

    assert _lock_holder_pids(target) == []
    assert _lock_is_free(target) is True


def test_a_held_migration_lock_ends_in_a_lock_timeout(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    bundle, signer = _bundle(source, tmp_path)
    monkeypatch.setattr(importer, "LOCK_TIMEOUT_S", 0.3)
    holder: Engine = create_sync(target.owner)
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        locks.acquire_migration_lock(connection, timeout_s=5)
        with pytest.raises(LockTimeout) as error:
            _apply(target, bundle, signer, allow_role_grants=True)
    assert type(error.value) is LockTimeout
    assert _rows(target.owner, "SELECT count(*) FROM users") == [(0,)]

"""Import cases that need a bundle rewritten or a hook: claims, grants, rules, hooks."""

import copy
import dataclasses
import hashlib
import json
import re
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import psycopg.errors
import pytest
import yaml
from _catalogue_support import (
    GOOD_CONTRACT,
    condition_text,
    contracts_accepts,
    text_cases,
)
from _import_support import (
    Signer,
    app_engine,
    export_signed,
    owner_engine,
    read_tree,
    rewrite_bytes,
    rewrite_rows,
)
from _migration_support import DbEnv, connect, run_sql, scalar
from fixtures.seed_definitions import seed_definitions
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

import agent_director_db.yamlio as yamlio_package
from agent_director_db.engine import create_sync
from agent_director_db.locks import DatabaseUnavailable, LockConflict, LockTimeout
from agent_director_db.models.identity import Project, ProjectMember, User
from agent_director_db.yamlio import ImportRejectCode, ImportRejected
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio import snapshot as snapshot_module
from agent_director_db.yamlio.export import export_definitions
from agent_director_db.yamlio.grants import (
    ENTRY_KEYS,
    DefinitionLocks,
    LockTargets,
    RoleGrantEntry,
    audit_view,
    lock_targets,
    role_grants_sha256,
)
from agent_director_db.yamlio.guards import translate_database_error
from agent_director_db.yamlio.import_ import ImportReport, import_bundle, run_import
from agent_director_db.yamlio.manifest import emit_manifest, parse_manifest
from agent_director_db.yamlio.registry import DEFINITION_KINDS, kind_by_name
from agent_director_db.yamlio.schemas import validate_rows
from agent_director_db.yamlio.snapshot import read_snapshot
from contracts.definitions import (
    BlockDefinition,
    InstructionProfileDefinition,
    VariantDefinition,
)
from contracts.definitions import ModelDeployment as ContractDeployment
from contracts.definitions import WorkflowEdge as ContractEdge

ACTOR = "tests@host"
LEAK_SENTINEL = "SENTINEL-" + "leak-" + "7c41"


def _dry(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> ImportReport:
    return import_bundle(
        app_engine(target), bundle, actor=ACTOR, trusted_keys=signer.trusted, **options
    )


def _rejection(
    target: DbEnv, bundle: Path, signer: Signer, **options: Any
) -> ImportRejected:
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer, **options)
    return error.value


def _count(env: Any, query: str) -> Any:
    return scalar(env, query)


# --- Manifest claims ------------------------------------------------------------------


@pytest.fixture
def exported(pair: Any, tmp_path: Path) -> tuple[Path, Signer, DbEnv, DbEnv]:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    full = export_signed(app_engine(source), signer, tmp_path / "full")
    return full, signer, source, target


def _claim(error: ImportRejected, message: str) -> None:
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == message


def test_rows_in_a_file_outside_the_declared_kinds_are_refused(
    exported: Any, tmp_path: Path
) -> None:
    full, signer, source, target = exported
    narrow = export_signed(app_engine(source), signer, tmp_path / "n", kinds=["blocks"])
    rewrite_bytes(narrow, signer, "agents.yaml", (full / "agents.yaml").read_bytes())
    _claim(
        _rejection(target, narrow, signer),
        "manifest: agents.yaml must be empty for the declared options",
    )


def test_user_rows_under_references_only_users_are_refused(
    exported: Any, tmp_path: Path
) -> None:
    full, signer, source, target = exported
    ref = export_signed(
        app_engine(source), signer, tmp_path / "r", references_only_users=True
    )
    rewrite_bytes(ref, signer, "users.yaml", (full / "users.yaml").read_bytes())
    _claim(
        _rejection(target, ref, signer),
        "manifest: users.yaml must be empty for the declared options",
    )


def test_an_extra_record_file_is_refused(exported: Any) -> None:
    full, signer, _source, target = exported
    rewrite_bytes(full, signer, "audit_events.yaml", b"[]\n")
    _claim(
        _rejection(target, full, signer),
        "manifest: the listed files are not the file set of the declared scope",
    )


def test_a_named_project_with_rows_of_another_project_is_refused(exported: Any) -> None:
    full, signer, _source, target = exported
    manifest = parse_manifest((full / "manifest.yaml").read_bytes())
    (full / "manifest.yaml").write_bytes(
        emit_manifest(dataclasses.replace(manifest, project="alice/alpha"))
    )
    signer.sign_directory(full)
    _claim(
        _rejection(target, full, signer),
        "manifest: a row of projects is outside the named project",
    )


def test_a_records_manifest_over_a_definitions_file_set_is_refused(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    manifest = parse_manifest((full / "manifest.yaml").read_bytes())
    (full / "manifest.yaml").write_bytes(
        emit_manifest(dataclasses.replace(manifest, scope="definitions+records"))
    )
    signer.sign_directory(full)
    _claim(
        _rejection(target, full, signer),
        "manifest: the tasks files are not numbered from 0001 without a gap",
    )


def test_a_revision_that_is_not_a_revision_id_is_refused_without_echo(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    manifest = parse_manifest((full / "manifest.yaml").read_bytes())
    hostile = "Bad Rev " + LEAK_SENTINEL + "\x1b[31m"
    (full / "manifest.yaml").write_bytes(
        emit_manifest(dataclasses.replace(manifest, alembic_revision=hostile))
    )
    signer.sign_directory(full)
    error = _rejection(target, full, signer)
    _claim(error, "manifest: alembic_revision is not a revision id")
    assert LEAK_SENTINEL not in str(error)


# --- References, mixin columns and numbers --------------------------------------------


def test_a_login_the_target_does_not_have_is_an_unresolved_reference(
    exported: Any, tmp_path: Path
) -> None:
    full, signer, source, target = exported
    ref = export_signed(
        app_engine(source), signer, tmp_path / "r", references_only_users=True
    )
    _claim(_rejection(target, ref, signer), "data_areas[0]: unresolved reference owner")
    rewrite_rows(
        full, signer, "agents.yaml", lambda rows: rows[0].update(owner="ghost")
    )
    _claim(_rejection(target, full, signer), "agents[0]: unresolved reference owner")


def test_references_only_users_resolves_only_logins_from_the_target(
    exported: Any, tmp_path: Path
) -> None:
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    ref = export_signed(
        app_engine(source),
        signer,
        tmp_path / "r",
        references_only_users=True,
        kinds=["agents"],
    )

    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] += "-n"
            # The logical model exists only in the target, not in the bundle.
            row["logical_model"] = "code-writer"

    rewrite_rows(ref, signer, "agents.yaml", rename)
    error = _rejection(target, ref, signer)
    _claim(error, "agents[0]: unresolved reference logical_model")
    # With --merge every reference resolves against the target.
    assert _dry(target, ref, signer, merge=True).counts["agents"] == 3


@pytest.mark.parametrize(
    ("kind", "path"),
    [("agents", None), ("logical_models", "deployments")],
    ids=["row", "nested-row"],
)
def test_a_row_missing_a_mixin_column_is_refused(
    kind: str, path: str | None, exported: Any
) -> None:
    full, signer, _source, target = exported

    def edit(rows: list[Any]) -> None:
        holder = rows[0] if path is None else rows[0][path][0]
        holder.pop("created_at")

    rewrite_rows(full, signer, f"{kind}.yaml", edit)
    expected = (
        "agents[0]: created_at: a required field is missing (missing)"
        if path is None
        else "logical_models[0]: deployments[0].created_at: a required field is "
        "missing (missing)"
    )
    error = _rejection(target, full, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == expected


def test_an_integer_too_large_to_convert_is_refused_by_the_import(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    digits = "9" * 5000
    rewrite_bytes(full, signer, "agents.yaml", ("- " + digits + "\n").encode())
    error = _rejection(target, full, signer)
    _claim(error, "yaml: a number is too large")
    assert digits[:30] not in str(error)


def test_a_huge_hex_number_in_a_binding_config_is_refused_in_both_modes(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    marker = "hugevalue"

    def edit(rows: list[Any]) -> None:
        rows[0]["config"] = {"settings": {marker: 1}}

    rewrite_rows(full, signer, "project_integration_bindings.yaml", edit)
    path = full / "project_integration_bindings.yaml"
    data = path.read_bytes().decode("utf-8")
    assert f"{marker}: 1" in data or f'"{marker}": 1' in data
    patched = data.replace(f'{marker}": 1', f'{marker}": 0x' + "f" * 5000).replace(
        f"{marker}: 1", f"{marker}: 0x" + "f" * 5000
    )
    rewrite_bytes(
        full, signer, "project_integration_bindings.yaml", patched.encode("utf-8")
    )
    modes: list[dict[str, Any]] = [{}, {"apply": True, "allow_role_grants": True}]
    for options in modes:
        error = _rejection(target, full, signer, **options)
        _claim(error, "yaml: a number is too large")
    assert _count(target.owner, "SELECT count(*) FROM users") == 0


# --- Value rules at the bundle boundary ----------------------------------------


def _rows(directory: Path) -> dict[str, list[Any]]:
    return {
        kind.name: yaml.safe_load((directory / kind.file).read_bytes())
        for kind in DEFINITION_KINDS
    }


def _verdict(kind: str, rows: list[Any]) -> str:
    try:
        list(validate_rows(kind, kind_by_name(kind).schema, rows))
    except ImportRejected as error:
        assert error.code is ImportRejectCode.INVALID
        return str(error)
    return "accepted"


def test_credential_shaped_text_is_refused_only_where_the_write_path_scans(
    exported: Any,
) -> None:
    full, _signer, _source, _target = exported
    rows = _rows(full)
    token = "ghp_" + "a" * 36

    def with_(kind: str, index: int, edit: Callable[[Any], None]) -> str:
        changed = copy.deepcopy(rows[kind])
        edit(changed[index])
        return _verdict(kind, changed)

    refused = "the value was rejected by a validation rule (value_error)"
    assert with_("agents", 0, lambda r: r.update(description=token)) == "accepted"
    assert (
        with_(
            "workflows",
            0,
            lambda r: r["nodes"][0].update(parameter_overrides={"a": token}),
        )
        == "accepted"
    )
    assert (
        with_(
            "integrations", 2, lambda r: r["transport"].update(command=["run", token])
        )
        == f"integrations[2]: {refused}"
    )
    # The same reference with a harmless tool name is accepted, so the scan refuses
    # the token and not the shape of the reference.
    assert (
        with_(
            "agents",
            0,
            lambda r: r.update(default_tool_scope={"tools": ["x/harmless@1"]}),
        )
        == "accepted"
    )
    assert (
        with_(
            "agents",
            0,
            lambda r: r.update(default_tool_scope={"tools": [f"x/{token}@1"]}),
        )
        == f"agents[0]: {refused}"
    )
    assert (
        with_(
            "blocks",
            0,
            lambda r: r.update(contract={"inputs": {"a": token}, "outputs": {}}),
        )
        == f"blocks[0]: {refused}"
    )
    assert (
        with_(
            "logical_models",
            1,
            lambda r: r["deployments"][1].update(query_params={"k": token}),
        )
        == f"logical_models[1]: deployments[1]: {refused}"
    )
    assert (
        with_(
            "logical_models",
            1,
            lambda r: r["deployments"][1].update(extra_body={"k": token}),
        )
        == "accepted"
    )


def test_a_bundle_integration_cannot_use_the_reserved_slug(exported: Any) -> None:
    full, _signer, _source, _target = exported
    changed = copy.deepcopy(_rows(full)["integrations"])
    changed[0]["slug"] = "platform"
    assert _verdict("integrations", changed) == (
        "integrations[0]: slug: the value was rejected by a validation rule "
        "(value_error)"
    )


def test_empty_lists_and_blank_names_are_refused(exported: Any) -> None:
    full, _signer, _source, _target = exported
    rows = _rows(full)

    def with_(kind: str, edit: Callable[[Any], None]) -> str:
        changed = copy.deepcopy(rows[kind])
        edit(changed[0])
        return _verdict(kind, changed)

    pattern = "a string does not match the required pattern (string_pattern_mismatch)"
    short = "a list is too short (too_short)"
    assert with_("logical_models", lambda r: r.update(deployments=[])) == (
        f"logical_models[0]: deployments: {short}"
    )
    assert with_("workflows", lambda r: r.update(nodes=[])) == (
        f"workflows[0]: nodes: {short}"
    )
    assert with_("blocks", lambda r: r.update(command=[])) == (
        f"blocks[0]: command: {short}"
    )
    assert (
        with_("blocks", lambda r: r.update(name=" ")) == f"blocks[0]: name: {pattern}"
    )
    assert with_("variants", lambda r: r.update(slug="Bad Slug")) == (
        f"variants[0]: slug: {pattern}"
    )


def test_an_unknown_enum_value_is_refused_for_every_enum_field(exported: Any) -> None:
    full, _signer, _source, _target = exported
    rows = _rows(full)
    enum = "the value is not allowed (enum)"
    rule = "the value was rejected by a validation rule (value_error)"
    cases: list[tuple[str, Callable[[Any], None], str]] = [
        (
            "blocks",
            lambda r: r.update(block_kind="x"),
            f"blocks[0]: block_kind: {enum}",
        ),
        (
            "integrations",
            lambda r: r.update(kind="x"),
            f"integrations[0]: kind: {enum}",
        ),
        (
            "instruction_profiles",
            lambda r: r.update(category="x"),
            f"instruction_profiles[0]: category: {enum}",
        ),
        (
            "workflows",
            lambda r: r["nodes"][0].update(kind="x"),
            f"workflows[0]: nodes[0].kind: {enum}",
        ),
        (
            "users",
            lambda r: r.update(platform_role="x"),
            f"users[0]: platform_role: {rule}",
        ),
        (
            "credentials",
            lambda r: r.update(credential_type="x"),
            f"credentials[0]: credential_type: {rule}",
        ),
        (
            "credentials",
            lambda r: r.update(scope="x"),
            f"credentials[0]: scope: {rule}",
        ),
        (
            "user_identities",
            lambda r: r.update(surface="x"),
            f"user_identities[0]: surface: {rule}",
        ),
        (
            "outside_accounts",
            lambda r: r.update(kind="x"),
            f"outside_accounts[0]: kind: {rule}",
        ),
        (
            "project_integration_bindings",
            lambda r: r.update(access="x"),
            f"project_integration_bindings[0]: access: {enum}",
        ),
    ]
    for kind, edit, expected in cases:
        changed = copy.deepcopy(rows[kind])
        edit(changed[0])
        assert _verdict(kind, changed) == expected, kind


@pytest.mark.parametrize(
    ("kind", "field", "value"),
    [
        ("data_areas", "id", "acct-" + "a" * 24),
        ("outside_accounts", "id", "area-" + "a" * 24),
        ("outside_accounts", "area", "Not a slug"),
        ("project_areas", "area", "Not a slug"),
        ("credentials", "account", "Not a slug"),
        ("project_integration_bindings", "account", "Not a slug"),
    ],
)
def test_the_ids_and_slugs_of_accounts_and_areas_have_their_shape(
    kind: str, field: str, value: str, exported: Any
) -> None:
    rows = copy.deepcopy(_rows(exported[0])[kind])
    rows[0][field] = value
    assert _verdict(kind, rows) == (
        f"{kind}[0]: {field}: a string does not match the required pattern"
        " (string_pattern_mismatch)"
    )


@pytest.mark.parametrize("kind", ["credentials", "project_integration_bindings"])
def test_a_row_that_does_not_say_whether_it_has_an_account_is_refused(
    kind: str, exported: Any
) -> None:
    rows = copy.deepcopy(_rows(exported[0])[kind])
    del rows[0]["account"]
    verdict = _verdict(kind, rows)
    assert verdict.startswith(f"{kind}[0]: account: ")
    assert verdict.endswith("(missing)")


def test_a_sentinel_in_a_rejected_field_is_never_echoed(exported: Any) -> None:
    full, _signer, _source, _target = exported
    rows = _rows(full)
    attempts: list[tuple[str, Callable[[Any], None]]] = [
        ("blocks", lambda r: r.update(block_kind=LEAK_SENTINEL)),
        ("integrations", lambda r: r.update(kind=LEAK_SENTINEL)),
        ("variants", lambda r: r.update(slug=LEAK_SENTINEL)),
        ("agents", lambda r: r.update(version=LEAK_SENTINEL)),
        ("agents", lambda r: r.update({LEAK_SENTINEL: 1})),
        ("users", lambda r: r.update(platform_role=LEAK_SENTINEL)),
        ("credentials", lambda r: r.update(id=LEAK_SENTINEL)),
        ("outside_accounts", lambda r: r.update(id=LEAK_SENTINEL)),
        ("outside_accounts", lambda r: r.update(kind=LEAK_SENTINEL)),
        ("outside_accounts", lambda r: r.update(provider=LEAK_SENTINEL)),
        ("data_areas", lambda r: r.update(slug=LEAK_SENTINEL)),
        ("project_areas", lambda r: r.update(area=LEAK_SENTINEL)),
        ("workflows", lambda r: r["nodes"][0].update(kind=LEAK_SENTINEL)),
        ("integrations", lambda r: r["transport"].update(command=[LEAK_SENTINEL])),
        (
            "agents",
            lambda r: r.update(
                default_tool_scope={"tools": [], "api_key": LEAK_SENTINEL}
            ),
        ),
    ]
    for kind, edit in attempts:
        changed = copy.deepcopy(rows[kind])
        edit(changed[1] if kind == "integrations" else changed[0])
        verdict = _verdict(kind, changed)
        assert LEAK_SENTINEL not in verdict, (kind, verdict)


# --- Symmetry with the write path's boundary table ------------------------------------


def test_bundle_models_agree_with_the_contracts_on_the_text_boundaries(
    exported: Any,
) -> None:
    """The cases of the catalogue boundary table, run through the bundle models."""
    full, _signer, _source, _target = exported
    rows = _rows(full)

    def variant(**fields: object) -> object:
        return VariantDefinition.model_validate(
            {"slug": "s", "name": "n", "prompt_prefix": "p", **fields}
        )

    def profile(**fields: object) -> object:
        return InstructionProfileDefinition.model_validate(
            {"slug": "s", "name": "n", "category": "identity", "body": "b", **fields}
        )

    def block(**fields: object) -> object:
        return BlockDefinition.model_validate(
            {
                "slug": "s",
                "name": "n",
                "block_kind": "deterministic",
                "contract": GOOD_CONTRACT,
                "command": ["make"],
                **fields,
            }
        )

    def deployment(**fields: object) -> object:
        return ContractDeployment.model_validate(
            {"provider": "p", "upstream_model": "m", **fields}
        )

    deterministic = next(
        index
        for index, row in enumerate(rows["blocks"])
        if row["block_kind"] == "deterministic"
    )

    def bundle_rows(
        kind: str, index: int, edit: Callable[[Any, str], None], value: str
    ) -> list[Any]:
        changed = copy.deepcopy(rows[kind])
        edit(changed[index], value)
        return changed

    specs: list[
        tuple[
            str,
            int,
            str,
            int,
            bool,
            Callable[[Any, str], None],
            Callable[[str], object],
        ]
    ] = [
        (
            "variants",
            0,
            "name",
            256,
            True,
            lambda r, v: r.update(name=v),
            lambda v: variant(name=v),
        ),
        (
            "variants",
            0,
            "description",
            2048,
            False,
            lambda r, v: r.update(description=v),
            lambda v: variant(description=v),
        ),
        (
            "variants",
            0,
            "prompt_prefix",
            65536,
            True,
            lambda r, v: r.update(prompt_prefix=v),
            lambda v: variant(prompt_prefix=v),
        ),
        (
            "instruction_profiles",
            0,
            "body",
            65536,
            True,
            lambda r, v: r.update(body=v),
            lambda v: profile(body=v),
        ),
        (
            "blocks",
            deterministic,
            "inline_script",
            65536,
            False,
            lambda r, v: r.update(inline_script=v),
            lambda v: block(inline_script=v),
        ),
        (
            "blocks",
            deterministic,
            "override_instructions",
            65536,
            False,
            lambda r, v: r.update(override_instructions=v),
            lambda v: block(override_instructions=v),
        ),
        (
            "blocks",
            deterministic,
            "workspace_mode",
            256,
            False,
            lambda r, v: r.update(workspace_mode=v),
            lambda v: block(workspace_mode=v),
        ),
        (
            "logical_models",
            0,
            "provider",
            256,
            True,
            lambda r, v: r["deployments"][0].update(provider=v),
            lambda v: deployment(provider=v),
        ),
        (
            "logical_models",
            0,
            "upstream_model",
            256,
            True,
            lambda r, v: r["deployments"][0].update(upstream_model=v),
            lambda v: deployment(upstream_model=v),
        ),
        (
            "workflows",
            0,
            "condition",
            4096,
            False,
            lambda r, v: r["edges"][1].update(condition=condition_text(v)),
            lambda v: ContractEdge.model_validate(
                {"from": "a", "to": "b", "condition": condition_text(v)}
            ),
        ),
    ]
    expected_checks = sum(
        len(text_cases(limit, non_blank=non_blank))
        for _kind, _index, _column, limit, non_blank, _edit, _contract in specs
    )
    checked = 0
    for kind, index, column, limit, non_blank, edit, contract in specs:
        for label, value, expected in text_cases(limit, non_blank=non_blank):
            accepted = (
                _verdict(kind, bundle_rows(kind, index, edit, value)) == "accepted"
            )
            assert accepted is contracts_accepts(
                lambda contract=contract, value=value: contract(value)
            ), (
                kind,
                column,
                label,
            )
            assert accepted is expected, (kind, column, label)
            checked += 1
    assert checked == expected_checks > 0


# --- before_commit --------------------------------------------------------------------


def test_a_database_error_in_before_commit_is_reraised_unchanged(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    seen: list[BaseException] = []

    def hook(connection: Connection, report: ImportReport) -> None:
        try:
            connection.execute(text("SELECT 1/0"))
        except BaseException as error:
            seen.append(error)
            raise

    with pytest.raises(DBAPIError) as error:
        _dry(
            target, full, signer, apply=True, allow_role_grants=True, before_commit=hook
        )
    assert error.value is seen[0]
    assert isinstance(error.value.orig, psycopg.errors.DivisionByZero)
    assert _count(target.owner, "SELECT count(*) FROM users") == 0
    assert _count(target.owner, "SELECT count(*) FROM audit_events") == 0


def test_any_exception_in_before_commit_keeps_its_type(exported: Any) -> None:
    full, signer, _source, target = exported

    class HookStop(Exception):
        pass

    def hook(connection: Connection, report: ImportReport) -> None:
        raise HookStop("stop")

    with pytest.raises(HookStop, match="^stop$"):
        _dry(
            target, full, signer, apply=True, allow_role_grants=True, before_commit=hook
        )
    assert _count(target.owner, "SELECT count(*) FROM users") == 0


def test_a_deferred_constraint_fails_before_the_hook_runs(
    exported: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    full, signer, _source, target = exported
    real = importer._insert_plan

    def insert_then_orphan(connection: Connection, plan: Any, provenance: Any) -> None:
        real(connection, plan, provenance)
        # A workflow with no node: the deferred minimum-children check refuses it.
        connection.execute(text("DELETE FROM workflow_edges"))
        connection.execute(text("DELETE FROM workflow_nodes"))

    monkeypatch.setattr(importer, "_insert_plan", insert_then_orphan)
    calls: list[int] = []

    def hook(connection: Connection, report: ImportReport) -> None:
        calls.append(1)

    error = _rejection(
        target, full, signer, apply=True, allow_role_grants=True, before_commit=hook
    )
    assert calls == []
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == "the database refused the data with SQLSTATE P0001"
    assert _count(target.owner, "SELECT count(*) FROM users") == 0


# --- Database errors become typed outcomes -------------------------------------------


class _Driver(Exception):
    """A driver error with a SQLSTATE, as psycopg raises it."""

    def __init__(
        self, sqlstate: str | None, *, table: str | None = None, name: str | None = None
    ) -> None:
        super().__init__(f"driver message DETAIL: Key (x)=({LEAK_SENTINEL})")
        self.sqlstate = sqlstate
        self.diag = SimpleNamespace(
            table_name=table, constraint_name=name, message_primary=None
        )


def _db_error(sqlstate: str | None, **place: str) -> DBAPIError:
    return DBAPIError("SELECT 1", {}, _Driver(sqlstate, **place))


_UNAVAILABLE = (
    "the database was unavailable or interrupted the work (SQLSTATE class {}); "
    "retry the import"
)


@pytest.mark.parametrize("state", ["55P03", "40P01"])
def test_a_lock_timeout_and_a_deadlock_are_a_lock_conflict(state: str) -> None:
    result = translate_database_error(_db_error(state))
    assert type(result) is LockConflict
    assert str(result) == (
        "a row lock timed out or a deadlock was detected; nothing was written, "
        "retry the import"
    )


@pytest.mark.parametrize(
    "state",
    [
        "08000",
        "08003",
        "08006",
        "40001",
        "40002",
        "40003",
        "53100",
        "53200",
        "53300",
        "57014",
        "57P01",
        "57P03",
        "58030",
    ],
)
def test_a_connection_resource_or_system_error_is_database_unavailable(
    state: str,
) -> None:
    result = translate_database_error(_db_error(state))
    assert type(result) is DatabaseUnavailable
    assert isinstance(result, LockTimeout)
    assert str(result) == _UNAVAILABLE.format(state[:2])
    assert LEAK_SENTINEL not in str(result)


@pytest.mark.parametrize(
    "state", ["22P02", "22012", "23502", "23503", "23514", "P0001"]
)
def test_a_data_integrity_or_trigger_error_is_invalid(state: str) -> None:
    result = translate_database_error(_db_error(state))
    assert isinstance(result, ImportRejected)
    assert result.code is ImportRejectCode.INVALID
    assert str(result) == f"the database refused the data with SQLSTATE {state}"


def test_an_invalid_verdict_names_the_table_and_constraint_only() -> None:
    result = translate_database_error(
        _db_error("23503", table="tasks", name="tasks_project_fk")
    )
    assert isinstance(result, ImportRejected)
    assert str(result) == (
        "the database refused the data with SQLSTATE 23503 "
        "(table tasks constraint tasks_project_fk)"
    )


def test_a_unique_violation_is_a_conflict() -> None:
    result = translate_database_error(_db_error("23505", table="users"))
    assert isinstance(result, ImportRejected)
    assert result.code is ImportRejectCode.CONFLICT
    assert str(result) == "conflict: the database refused a duplicate key (table users)"


@pytest.mark.parametrize("state", ["42501", "XX000", "0A000", "25P02", None])
def test_any_other_database_error_is_returned_unchanged(state: str | None) -> None:
    error = _db_error(state)
    assert translate_database_error(error) is error


def test_database_unavailable_is_a_lock_timeout_that_exits_75() -> None:
    assert issubclass(DatabaseUnavailable, LockTimeout)
    assert not issubclass(DatabaseUnavailable, LockConflict)
    assert yamlio_package.DatabaseUnavailable is DatabaseUnavailable


@pytest.mark.parametrize("apply", [False, True])
def test_a_transient_error_outside_the_apply_transaction_is_database_unavailable(
    exported: Any, monkeypatch: pytest.MonkeyPatch, apply: bool
) -> None:
    full, signer, _source, target = exported

    def broken(connection: Connection) -> str:
        raise _db_error("08006")

    monkeypatch.setattr(importer, "principal_problem", broken)
    with pytest.raises(DatabaseUnavailable) as error:
        _dry(target, full, signer, apply=apply, allow_role_grants=True)
    assert str(error.value) == _UNAVAILABLE.format("08")
    assert _count(target.owner, "SELECT count(*) FROM users") == 0


@pytest.mark.parametrize("apply", [False, True])
def test_a_database_error_that_is_not_transient_outside_the_transaction_is_unchanged(
    exported: Any, monkeypatch: pytest.MonkeyPatch, apply: bool
) -> None:
    full, signer, _source, target = exported
    raised = _db_error("42501")

    def broken(connection: Connection) -> str:
        raise raised

    monkeypatch.setattr(importer, "principal_problem", broken)
    with pytest.raises(DBAPIError) as error:
        _dry(target, full, signer, apply=apply, allow_role_grants=True)
    assert error.value is raised


@pytest.mark.parametrize("state", ["57P01", "40001", "08006"])
def test_a_transient_error_inside_the_apply_transaction_rolls_back_and_is_retryable(
    exported: Any, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    full, signer, _source, target = exported
    real = importer._insert_plan
    inserted: list[int] = []

    def broken(connection: Connection, plan: Any, provenance: Any) -> None:
        real(connection, plan, provenance)
        inserted.append(
            connection.execute(text("SELECT count(*) FROM users")).scalar_one()
        )
        raise _db_error(state)

    monkeypatch.setattr(importer, "_insert_plan", broken)
    with pytest.raises(DatabaseUnavailable) as error:
        _dry(target, full, signer, apply=True, allow_role_grants=True)
    assert str(error.value) == _UNAVAILABLE.format(state[:2])
    assert inserted == [4]
    assert _count(target.owner, "SELECT count(*) FROM users") == 0


def test_a_transient_database_error_in_before_commit_is_still_reraised_unchanged(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    raised = _db_error("08006")

    def hook(connection: Connection, report: ImportReport) -> None:
        raise raised

    with pytest.raises(DBAPIError) as error:
        _dry(
            target, full, signer, apply=True, allow_role_grants=True, before_commit=hook
        )
    assert error.value is raised
    assert _count(target.owner, "SELECT count(*) FROM users") == 0


# --- The package path and the report's types -----------------------------------------


def test_import_bundle_is_importable_from_the_package() -> None:
    assert yamlio_package.import_bundle is import_bundle
    assert yamlio_package.ImportReport is ImportReport
    assert yamlio_package.RoleGrantEntry is RoleGrantEntry
    assert yamlio_package.SignatureState is importer.SignatureState


def test_a_role_grant_entry_has_exactly_the_fourteen_contracted_keys(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    assert tuple(RoleGrantEntry.__annotations__) == ENTRY_KEYS
    report = _dry(target, full, signer)
    assert report.role_grants
    for entry in report.role_grants:
        assert set(entry) == set(ENTRY_KEYS)


def test_the_report_fields_and_reject_codes_are_unchanged() -> None:
    assert [field.name for field in dataclasses.fields(ImportReport)] == [
        "counts",
        "conflicts",
        "role_grants",
        "role_grants_sha256",
        "signature",
        "applied",
    ]
    assert [code.value for code in ImportRejectCode] == [
        "signature_absent",
        "signature_invalid",
        "revision_mismatch",
        "hash_mismatch",
        "role_grants_refused",
        "conflict",
        "invalid",
    ]


# --- The audit row holds digests of credential targets -------------------------------

TOKEN = "sk-" + "Q" * 8 + "wp" + "Z" * 12  # synthetic and secret-shaped
CLEAR_DEPLOYMENT_FIELDS = {"provider", "upstream_model", "api_base"}


def _canonical_sha256(value: object) -> str:
    text_form = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(text_form.encode("utf-8")).hexdigest()


def test_a_secret_shaped_extra_body_is_in_the_row_and_only_digested_in_the_audit(
    exported: Any,
) -> None:
    full, signer, _source, target = exported

    def edit(rows: list[Any]) -> None:
        for row in rows:
            for deployment in row["deployments"]:
                if deployment["credential_ref"] is not None:
                    deployment["extra_body"] = {"metadata": {"note": TOKEN}}

    rewrite_rows(full, signer, "logical_models.yaml", edit)
    dry = _dry(target, full, signer)
    assert TOKEN in json.dumps(dry.role_grants)
    report = _dry(target, full, signer, apply=True, allow_role_grants=True)
    assert report.role_grants_sha256 == dry.role_grants_sha256
    assert report.role_grants_sha256 == role_grants_sha256(report.role_grants)

    assert (
        _count(
            target.owner,
            f"SELECT count(*) FROM model_deployments WHERE extra_body::text LIKE '%{TOKEN}%'",
        )
        >= 1
    )
    with connect(target.owner) as connection:
        audits = [
            row[0]
            for row in run_sql(
                connection,
                "SELECT details FROM audit_events WHERE event_type = 'db.import'",
            ).fetchall()
        ]
    assert audits
    assert all(TOKEN not in json.dumps(details) for details in audits)

    full_targets: dict[tuple[str | None, str | None], dict[str, Any]] = {}
    for granted in report.role_grants:
        if granted["target"] is not None:
            full_targets[(granted["credential_ref"], granted["used_by"])] = granted[
                "target"
            ]
    seen_deployment = seen_binding = False
    for details in audits:
        for entry in details["role_grants"]:
            # A credential's own entry and a mixed project have tests of their own in
            # test_import_accounts.py.
            if entry["used_by"] is None:
                continue
            original = full_targets[(entry["credential_ref"], entry["used_by"])]
            if "provider" in original:
                seen_deployment = True
                assert entry["target"] == {
                    "provider": original["provider"],
                    "upstream_model": original["upstream_model"],
                    "api_base": original["api_base"],
                    "query_params_sha256": _canonical_sha256(original["query_params"]),
                    "extra_body_sha256": _canonical_sha256(original["extra_body"]),
                }
            else:
                seen_binding = True
                transport = original["transport"]
                assert entry["target"] == {
                    "transport": {"kind": transport["kind"]}
                    | {
                        f"{name}_sha256": _canonical_sha256(value)
                        for name, value in transport.items()
                        if name != "kind"
                    },
                    "config_sha256": _canonical_sha256(original["config"]),
                    "integration": original["integration"],
                    "access": original["access"],
                    "account": {"id": original["account"]["id"]},
                }
                assert original["access"] in {"read", "change"}
                assert set(transport) - {"kind"}
    assert seen_deployment and seen_binding


def test_the_audit_view_keeps_only_the_transport_kind_in_clear() -> None:
    transport = {
        "kind": "http",
        "url": "https://integration.example/mcp",
        "command": ["serve", TOKEN],
        "image": "registry.example/private/tool",
        "query_params": {"key": TOKEN},
    }
    entry: dict[str, Any] = {
        "scope": "credential",
        "target": {"transport": transport, "config": {}},
    }
    (shown,) = audit_view([entry])
    assert shown["target"]["transport"] == {"kind": "http"} | {
        f"{name}_sha256": _canonical_sha256(transport[name])
        for name in ("url", "command", "image", "query_params")
    }
    assert TOKEN not in json.dumps(shown)
    assert "integration.example" not in json.dumps(shown)
    assert "registry.example" not in json.dumps(shown)


# --- Every granting kind is locked --------------------------------------------------


def _grants_and_locks(
    target: DbEnv, bundle: Path, signer: Signer
) -> tuple[list[Any], Any]:
    options = importer._Options(False, True, False, None, ACTOR, signer.trusted)
    parsed = importer._read_bundle(bundle, options)
    engine = app_engine(target)
    with engine.connect() as connection:
        snapshot = read_snapshot(connection)
        connection.rollback()
    plan, _conflicts, grants, existing = importer._plan_and_grants(
        parsed, options, snapshot
    )
    return grants, lock_targets(plan, snapshot, existing)


def test_lock_targets_cover_every_kind_with_a_credential_grant(
    exported: Any, tmp_path: Path
) -> None:
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    with connect(target.owner) as connection:
        run_sql(connection, "DELETE FROM project_integration_bindings")
        run_sql(connection, "DELETE FROM project_logical_model_bindings")
    uses: set[str] = set()

    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] += "-n"

    def keep(rows: list[Any]) -> None:
        del rows

    for kind, edit in (
        ("logical_models", rename),
        ("project_integration_bindings", keep),
        ("project_logical_model_bindings", keep),
    ):
        bundle = export_signed(
            app_engine(source), signer, tmp_path / kind, kinds=[kind]
        )
        rewrite_rows(bundle, signer, f"{kind}.yaml", edit)
        grants, targets = _grants_and_locks(target, bundle, signer)
        credential_grants = [g for g in grants if g["scope"] == "credential"]
        assert credential_grants, kind
        for grant in credential_grants:
            uses.add(str(grant["used_by"]).split(":")[0])
            assert grant["credential_id"] in targets.credentials, grant["used_by"]
            if str(grant["used_by"]).startswith("project_integration_bindings:"):
                assert targets.integrations
            if str(grant["used_by"]).startswith("project_logical_model_bindings:"):
                assert len(targets.models) == 2
    assert uses == {
        "model_deployments",
        "project_integration_bindings",
        "project_logical_model_bindings",
    }


class _RecordingConnection:
    """Stands in for a connection, keeps the locks and checks the order of their rows."""

    def __init__(self) -> None:
        self.locks: list[tuple[str, str, list[str]]] = []

    def execute(self, statement: Any, parameters: dict[str, list[str]]) -> None:
        found = re.search(r"FROM (\w+) .* ORDER BY (.+) FOR ([A-Z ]+)$", str(statement))
        assert found is not None, str(statement)
        order = {
            "project_members": 'project_id COLLATE "C", user_id COLLATE "C"',
            "project_areas": 'project_id COLLATE "C", area_id COLLATE "C"',
        }.get(found[1], 'id COLLATE "C"')
        assert found[2] == order, str(statement)
        self.locks.append((found[1], found[3], parameters["ids"]))


def test_an_apply_takes_its_row_locks_in_the_documented_order_and_once() -> None:
    targets = LockTargets(
        users=("u1",),
        represented_users=("u1", "u2"),
        credentials=("c1",),
        accounts=("a1",),
        areas=("d1",),
        integrations=("i1",),
        models=("m1",),
        definitions=(
            DefinitionLocks("integrations", ("i1", "i2"), ("i3",)),
            DefinitionLocks("agents", (), ("g1",)),
        ),
        projects=("p1",),
    )
    held: set[tuple[str, str, str]] = set()
    first = _RecordingConnection()
    assert importer._lock_rows(cast("Any", first), targets, held) is True
    # The order of the list in the docstring of ``yamlio/import_.py``.
    assert first.locks == [
        ("users", "UPDATE", ["u1"]),
        ("project_members", "SHARE", ["u1"]),
        ("users", "SHARE", ["u1", "u2"]),
        ("credentials", "SHARE", ["c1"]),
        ("outside_accounts", "SHARE", ["a1"]),
        ("data_areas", "SHARE", ["d1"]),
        ("integrations", "SHARE", ["i1"]),
        ("logical_models", "UPDATE", ["m1"]),
        ("model_deployments", "SHARE", ["m1"]),
        ("integrations", "KEY SHARE", ["i1", "i2"]),
        ("integrations", "NO KEY UPDATE", ["i3"]),
        ("agents", "NO KEY UPDATE", ["g1"]),
        ("projects", "UPDATE", ["p1"]),
        ("project_areas", "SHARE", ["p1"]),
    ]
    again = _RecordingConnection()
    assert importer._lock_rows(cast("Any", again), targets, held) is False
    assert again.locks == []
    # A later pass locks only what is new.
    more = dataclasses.replace(targets, accounts=("a1", "a2"))
    assert importer._lock_rows(cast("Any", again), more, held) is True
    assert again.locks == [("outside_accounts", "SHARE", ["a2"])]


def test_render_all_is_gone_because_export_renders_through_render_kind() -> None:
    assert not hasattr(snapshot_module, "render_all")
    assert hasattr(snapshot_module, "render_kind")


# --- Role grants: each type alone is refused without the flag -------------------------


def _grant_scopes(report: ImportReport) -> list[str]:
    return sorted(entry["scope"] for entry in report.role_grants)


def _refused_then_nothing_written(
    target: DbEnv, bundle: Path, signer: Signer, table: str, **options: Any
) -> None:
    error = _rejection(target, bundle, signer, apply=True, **options)
    assert error.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert str(error).endswith("--allow-role-grants was not given")
    assert (
        _count(target.owner, f"SELECT count(*) FROM {table} WHERE origin = 'import'")
        == 0
    )


def test_a_break_glass_viewer_alone_is_a_platform_grant(
    exported: Any, tmp_path: Path
) -> None:
    _full, signer, source, target = exported
    bundle = export_signed(app_engine(source), signer, tmp_path / "u", kinds=["users"])
    rewrite_rows(
        bundle,
        signer,
        "users.yaml",
        lambda rows: rows.__setitem__(
            slice(None), [row for row in rows if row["login"] == "glass"]
        ),
    )
    report = _dry(target, bundle, signer)
    assert [
        (e["scope"], e["login"], e["role"], e["break_glass"])
        for e in report.role_grants
    ] == [("platform", "glass", "viewer", True)]
    _refused_then_nothing_written(target, bundle, signer, "users")


@pytest.mark.parametrize("with_break_glass", [False, True])
def test_a_project_bundle_grants_no_identity_and_no_platform_role(
    with_break_glass: bool, exported: Any, tmp_path: Path
) -> None:
    full, signer, source, target = exported
    if with_break_glass:
        with Session(owner_engine(source.owner)) as session:
            alpha = session.query(Project).filter_by(slug="alpha").one()
            glass = session.query(User).filter_by(login="glass").one()
            glass.platform_role = "admin"
            session.add(
                ProjectMember(
                    owner_id=alpha.owner_id,
                    project_id=alpha.id,
                    user_id=glass.id,
                    role="observer",
                )
            )
            session.commit()
    # A whole bundle of the same database grants both kinds.
    assert {"identity", "platform"} <= set(_grant_scopes(_dry(target, full, signer)))
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "alpha", project="alpha"
    )
    granted = [
        (entry["scope"], entry["login"], entry["role"], entry["break_glass"])
        for entry in _dry(target, bundle, signer).role_grants
        if entry["scope"] in ("identity", "platform")
    ]
    # An import must not turn a break-glass user into an ordinary one.
    assert granted == (
        [("platform", "glass", "viewer", True)] if with_break_glass else []
    )


def _identity_bundle(
    exported: Any, tmp_path: Path, keep: Callable[[dict[str, Any]], bool]
) -> tuple[Path, Signer, DbEnv]:
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "i", kinds=["user_identities"]
    )

    def edit(rows: list[Any]) -> None:
        kept = [row for row in rows if keep(row)]
        for row in kept:
            row["external_id"] += "-new"
        rows[:] = kept

    rewrite_rows(bundle, signer, "user_identities.yaml", edit)
    return bundle, signer, target


def test_an_unverified_identity_on_an_existing_member_is_an_identity_grant(
    exported: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _identity_bundle(
        exported, tmp_path, lambda row: row["user"] == "bob"
    )
    report = _dry(target, bundle, signer, merge=True)
    assert _grant_scopes(report) == ["identity"]
    assert report.role_grants[0]["login"] == "bob"
    _refused_then_nothing_written(target, bundle, signer, "user_identities", merge=True)


def test_a_break_glass_identity_is_an_identity_grant(
    exported: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _identity_bundle(
        exported, tmp_path, lambda row: row["surface"] == "break_glass"
    )
    report = _dry(target, bundle, signer, merge=True)
    assert _grant_scopes(report) == ["identity"]
    assert report.role_grants[0]["break_glass"] is True
    _refused_then_nothing_written(target, bundle, signer, "user_identities", merge=True)


def _renamed(
    exported: Any, tmp_path: Path, kind: str, edit: Callable[[list[Any]], None]
) -> tuple[Path, Signer, DbEnv]:
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    bundle = export_signed(app_engine(source), signer, tmp_path / kind, kinds=[kind])
    rewrite_rows(bundle, signer, f"{kind}.yaml", edit)
    return bundle, signer, target


def test_a_credentials_row_is_a_credential_grant(exported: Any, tmp_path: Path) -> None:
    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] += "-n"

    bundle, signer, target = _renamed(exported, tmp_path, "credentials", rename)
    report = _dry(target, bundle, signer, merge=True)
    assert _grant_scopes(report) == ["credential"] * 5
    assert {entry["used_by"] for entry in report.role_grants} == {None}
    _refused_then_nothing_written(target, bundle, signer, "credentials", merge=True)


def test_a_stdio_binding_that_uses_an_existing_credential_is_a_grant(
    exported: Any, tmp_path: Path
) -> None:
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    with connect(target.owner) as connection:
        run_sql(connection, "DELETE FROM project_integration_bindings")
    bundle = export_signed(
        app_engine(source),
        signer,
        tmp_path / "b",
        kinds=["project_integration_bindings"],
    )
    report = _dry(target, bundle, signer, merge=True)
    uses = sorted(str(entry["used_by"]) for entry in report.role_grants)
    assert uses == [
        "project_integration_bindings:alice/alpha/a-tracker",
        "project_integration_bindings:alice/alpha/gh-http",
        "project_integration_bindings:alice/alpha/gh-personal",
        "project_integration_bindings:alice/alpha/sheets-stdio",
    ]
    stdio = next(
        e for e in report.role_grants if str(e["used_by"]).endswith("sheets-stdio")
    )
    assert cast("dict[str, Any]", stdio["target"])["transport"]["kind"] == "stdio"
    _refused_then_nothing_written(
        target, bundle, signer, "project_integration_bindings", merge=True
    )


def test_a_deployment_that_uses_an_existing_credential_is_a_grant(
    exported: Any, tmp_path: Path
) -> None:
    def edit(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] += "-n"

    bundle, signer, target = _renamed(exported, tmp_path, "logical_models", edit)
    report = _dry(target, bundle, signer, merge=True)
    assert len(report.role_grants) == 1
    entry = report.role_grants[0]
    assert entry["scope"] == "credential"
    assert str(entry["used_by"]).startswith("model_deployments:alice/code-writer-n/")
    assert (
        cast("dict[str, Any]", entry["target"])["api_base"]
        == "https://llm.example.com/v1"
    )
    _refused_then_nothing_written(target, bundle, signer, "logical_models", merge=True)


def _model_binding(
    exported: Any, tmp_path: Path, model: str
) -> tuple[Path, Signer, DbEnv]:
    """A bundle that only binds ``model``, which the target has, to alice's ``beta``."""
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    bundle = export_signed(
        app_engine(source),
        signer,
        tmp_path / "m",
        kinds=["project_logical_model_bindings"],
    )

    def bind(rows: list[Any]) -> None:
        del rows[1:]
        rows[0].update(project="beta", logical_model=model)

    rewrite_rows(bundle, signer, "project_logical_model_bindings.yaml", bind)
    return bundle, signer, target


def test_binding_a_model_that_uses_a_credential_is_a_grant(
    exported: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _model_binding(exported, tmp_path, "code-writer")
    report = _dry(target, bundle, signer, merge=True)
    (entry,) = report.role_grants
    assert entry["scope"] == "credential"
    assert entry["credential_ref"] == "alice/model-key"
    # The second of the model's three deployments is the one with a credential.
    assert entry["used_by"] == "project_logical_model_bindings:alice/beta/code-writer/1"
    assert entry["target"] == {
        "provider": "provider-b",
        "upstream_model": "model-2",
        "api_base": "https://llm.example.com/v1",
        "query_params": {"api-version": "2024-01", "b": "on"},
        "extra_body": {"zeta": 1, "alpha": {"y": [3, 2], "x": None}},
    }
    _refused_then_nothing_written(
        target, bundle, signer, "project_logical_model_bindings", merge=True
    )

    # The endpoint of the target's model is part of what the operator approves.
    with connect(target.owner) as connection:
        run_sql(
            connection,
            "UPDATE model_deployments SET api_base = 'https://other.example.com/v1' "
            "WHERE credential_id IS NOT NULL",
        )
    changed = _dry(target, bundle, signer, merge=True)
    assert changed.role_grants_sha256 != report.role_grants_sha256
    with pytest.raises(ImportRejected, match="the grant list changed"):
        run_import(
            app_engine(target),
            bundle,
            apply=True,
            merge=True,
            allow_role_grants=True,
            role_grants_sha256=report.role_grants_sha256,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )
    applied = _dry(
        target, bundle, signer, merge=True, apply=True, allow_role_grants=True
    )
    assert applied.role_grants_sha256 == changed.role_grants_sha256


def test_binding_a_model_without_a_credential_needs_no_flag(
    exported: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _model_binding(exported, tmp_path, "base-model")
    report = _dry(target, bundle, signer, merge=True, apply=True)
    assert report.applied is True
    assert report.role_grants == []


def test_binding_a_model_of_the_same_bundle_is_a_grant_and_other_bindings_are_not(
    exported: Any,
) -> None:
    full, signer, _source, target = exported
    report = _dry(target, full, signer)
    uses = {str(entry["used_by"]).split(":")[0] for entry in report.role_grants}
    # The bundle also binds an agent, a block and a workflow that reach the model.
    assert uses == {
        "None",
        "model_deployments",
        "project_integration_bindings",
        "project_logical_model_bindings",
    }
    assert [
        entry["used_by"]
        for entry in report.role_grants
        if str(entry["used_by"]).startswith("project_logical_model_bindings:")
    ] == ["project_logical_model_bindings:alice/alpha/code-writer/1"]


def test_a_credential_without_an_api_base_is_refused_as_a_deployment(
    exported: Any,
) -> None:
    full, _signer, _source, _target = exported
    rows = _rows(full)["logical_models"]
    for deployment in rows[1]["deployments"]:
        if deployment["credential_ref"] is not None:
            deployment["api_base"] = None
    assert _verdict("logical_models", rows) == (
        "logical_models[1]: deployments[1]: the value was rejected by a validation "
        "rule (value_error)"
    )


# --- Grant hash -----------------------------------------------------------------------


def _entry(**values: Any) -> dict[str, Any]:
    entry: dict[str, Any] = dict.fromkeys(ENTRY_KEYS)
    entry["break_glass"] = False
    entry.update(values)
    return entry


def test_a_fixed_non_empty_grant_list_has_a_committed_hash() -> None:
    grants = [
        _entry(scope="platform", login="alice", role="admin"),
        _entry(
            scope="credential",
            credential_ref="alice/alpha/gh-token",
            credential_id="cred-" + "a" * 24,
            used_by="project_integration_bindings:alice/alpha/gh",
            target={"transport": {"kind": "stdio", "command": ["x"]}, "config": {}},
        ),
    ]
    assert role_grants_sha256(grants) == role_grants_sha256(list(reversed(grants)))
    assert role_grants_sha256(grants) == COMMITTED_GRANTS_SHA256


COMMITTED_GRANTS_SHA256 = (
    "b5f4e6409e21721c0582e82af84edfac4037015213743c596c4506e01bb6be20"
)


def test_promoting_a_user_between_the_dry_run_and_the_apply_changes_the_hash(
    exported: Any, tmp_path: Path
) -> None:
    bundle, signer, target = _identity_bundle(
        exported, tmp_path, lambda row: row["user"] == "bob"
    )
    report = _dry(target, bundle, signer, merge=True)
    with connect(target.owner) as connection:
        run_sql(
            connection, "UPDATE users SET platform_role = 'admin' WHERE login = 'bob'"
        )
    changed = _dry(target, bundle, signer, merge=True)
    assert changed.role_grants_sha256 != report.role_grants_sha256
    with pytest.raises(ImportRejected) as error:
        run_import(
            app_engine(target),
            bundle,
            apply=True,
            merge=True,
            allow_role_grants=True,
            role_grants_sha256=report.role_grants_sha256,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )
    assert error.value.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert (
        str(error.value)
        == "role grants: the grant list changed since the hash was taken"
    )
    assert (
        _count(
            target.owner,
            "SELECT count(*) FROM user_identities WHERE external_id LIKE '%-new'",
        )
        == 0
    )


def test_a_credentials_only_bundle_merges_into_a_populated_target(
    exported: Any, tmp_path: Path
) -> None:
    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] += "-n"

    bundle, signer, target = _renamed(exported, tmp_path, "credentials", rename)
    before = _count(target.owner, "SELECT count(*) FROM credentials")
    report = import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        merge=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    assert report.applied is True
    assert {kind: n for kind, n in report.counts.items() if n} == {"credentials": 5}
    assert _count(target.owner, "SELECT count(*) FROM credentials") == before + 5


def test_a_merge_bundle_for_an_existing_user_needs_the_flag_only_when_it_grants(
    exported: Any, tmp_path: Path
) -> None:
    # An owner-only reference to an existing user is not a grant.
    _full, signer, source, target = exported
    seed_definitions(owner_engine(target.owner), 2)
    bundle = export_signed(
        app_engine(source),
        signer,
        tmp_path / "v",
        kinds=["variants"],
        references_only_users=True,
    )

    def rename(rows: list[Any]) -> None:
        for row in rows:
            row["slug"] += "-n"

    rewrite_rows(bundle, signer, "variants.yaml", rename)
    report = import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        merge=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    assert report.applied is True
    assert report.role_grants == []


# --- Output never carries the environment ---------------------------------------------


def test_environment_secrets_never_reach_an_export(
    exported: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _full, _signer, source, _target = exported
    values = {
        "AWS_SECRET_ACCESS_KEY": "SENTINEL-" + "aws-" + "5e2a",
        "AWS_ACCESS_KEY_ID": "SENTINEL-" + "akid-" + "5e2a",
        "SENTINEL_API_TOKEN": "SENTINEL-" + "api-" + "5e2a",
        "DB_IMPORT_TRUSTED_KEYS_FILE": "/sentinel/" + "keys-5e2a",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    planted = "SENTINEL-" + "pgpw-" + "5e2a"
    engine = create_sync({**source.app, "PGPASSWORD": planted})
    export_definitions(engine, tmp_path / "out")
    blob = b"".join(read_tree(tmp_path / "out").values()).decode("utf-8")
    for value in (*values.values(), planted):
        assert value not in blob
    for needle in ("postgresql://", "pgpassword", "secret_access_key"):
        assert needle not in blob.lower()

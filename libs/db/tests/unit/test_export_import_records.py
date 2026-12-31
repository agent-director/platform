"""The records scope: numbered files, the byte-identical restore and the empty-target rule."""

import dataclasses
import gc
import gzip
import io
import re
import tarfile
import threading
import tracemalloc
from pathlib import Path
from typing import Any

import pytest
import yaml
from _concurrency_support import Waiter, blocked_by, pause
from _import_support import (
    Signer,
    app_engine,
    clones,
    export_signed,
    owner_engine,
    read_tree,
    rewrite_bytes,
    rewrite_rows,
)
from _migration_support import DbEnv, connect, run_sql, scalar
from fixtures.seed_records import PURGE_REASON, seed_records
from sqlalchemy import insert

from agent_director_db.base import Base
from agent_director_db.ids import make_id
from agent_director_db.locks import LockConflict
from agent_director_db.yamlio import ImportRejectCode, ImportRejected, load, records
from agent_director_db.yamlio import export as exporter
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio.emit import tree_stats
from agent_director_db.yamlio.errors import ExportRefused
from agent_director_db.yamlio.export import export_definitions, pack_bundle
from agent_director_db.yamlio.import_ import import_bundle
from agent_director_db.yamlio.load import ARCHIVE_ORDER_MESSAGE, Caps
from agent_director_db.yamlio.manifest import (
    emit_manifest,
    member_order,
    parse_manifest,
)
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    RECORD_KINDS,
    registered_tables,
)

ACTOR = "tests@host"
APPLY_GROWTH_FILES = 3
SEEDS = (0, 1, 2, 3, 4)
NEVER_EXPORTED_IDS = ("model_deployments", "workflow_nodes", "workflow_edges")


def _bundle(
    source: DbEnv, tmp_path: Path, signer: Signer, seed: int = 0, name: str = "one"
) -> Path:
    seed_records(owner_engine(source.owner), seed)
    return export_signed(
        app_engine(source), signer, tmp_path / name, include_records=True
    )


def _apply(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> Any:
    options.setdefault("allow_role_grants", True)
    return import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
        **options,
    )


def _dry(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> Any:
    return import_bundle(
        app_engine(target),
        bundle,
        actor=ACTOR,
        trusted_keys=signer.trusted,
        **options,
    )


def _rows(env: Any, query: str) -> list[Any]:
    with connect(env) as connection:
        return list(run_sql(connection, query).fetchall())


def _unsigned_tree(bundle: Path) -> dict[str, bytes]:
    tree = read_tree(bundle)
    tree.pop("manifest.yaml.sig", None)
    return tree


def _record_files(bundle: Path, kind: str) -> list[Path]:
    return sorted(bundle.glob(f"{kind}.[0-9][0-9][0-9][0-9].yaml"))


def _count_rows(bundle: Path, kind: str) -> list[int]:
    return [
        len(yaml.safe_load(path.read_bytes())) for path in _record_files(bundle, kind)
    ]


# --- Files and byte identity ----------------------------------------------------------


def test_a_records_export_writes_numbered_record_files(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    bundle = _bundle(source, tmp_path, Signer(tmp_path))
    names = {path.name for path in bundle.iterdir()}
    for kind in RECORD_KINDS:
        assert f"{kind.name}.0001.yaml" in names
        assert f"{kind.name}.yaml" not in names
    for kind in DEFINITION_KINDS:
        assert f"{kind.name}.yaml" in names
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    assert manifest.scope == "definitions+records"
    assert manifest.kinds is None
    assert manifest.references_only_users is False
    assert manifest.project is None
    assert set(manifest.files) == names - {"manifest.yaml", "manifest.yaml.sig"}


def test_a_kind_with_no_rows_still_has_one_empty_file(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    from fixtures.seed_definitions import seed_definitions

    seed_definitions(owner_engine(source.owner), 0)
    out = tmp_path / "out"
    export_definitions(app_engine(source), out, include_records=True)
    for kind in RECORD_KINDS:
        assert (out / f"{kind.name}.0001.yaml").read_bytes() == b"[]\n"
        assert not (out / f"{kind.name}.0002.yaml").exists()


@pytest.mark.parametrize("seed", SEEDS)
def test_export_import_export_with_records_is_byte_identical(
    seed: int, pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    first = _bundle(source, tmp_path, signer, seed)
    report = _apply(target, first, signer)
    assert report.applied is True
    second = tmp_path / "two"
    export_definitions(app_engine(target), second, include_records=True)
    assert _unsigned_tree(first) == read_tree(second)
    assert "db.import" not in (second / "audit_events.0001.yaml").read_text("utf-8")


def test_a_records_bundle_survives_pack_and_a_tarball_import(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    pack_bundle(bundle, tmp_path / "one.tar.gz")
    pack_bundle(bundle, tmp_path / "two.tar.gz")
    assert (tmp_path / "one.tar.gz").read_bytes() == (
        tmp_path / "two.tar.gz"
    ).read_bytes()
    with tarfile.open(tmp_path / "one.tar.gz") as archive:
        names = archive.getnames()
    assert names[:2] == ["manifest.yaml", "manifest.yaml.sig"]
    definitions = [name for name in names[2:] if name.count(".") == 1]
    numbered = [name for name in names[2:] if name.count(".") == 2]
    assert definitions == sorted(definitions)
    assert names[2:] == definitions + numbered
    expected = [
        file.name for kind in RECORD_KINDS for file in _record_files(bundle, kind.name)
    ]
    assert numbered == expected
    report = _apply(target, tmp_path / "one.tar.gz", signer)
    assert report.applied is True
    export_definitions(app_engine(target), tmp_path / "again", include_records=True)
    assert _unsigned_tree(bundle) == read_tree(tmp_path / "again")


def test_the_record_kinds_are_in_the_order_pack_writes_them() -> None:
    # The order is part of the bytes of a packed archive and of the order an
    # importer requires: changing it needs a new format_version.
    assert [kind.name for kind in RECORD_KINDS] == [
        "tasks",
        "spec_artifacts",
        "spec_artifact_approvals",
        "runs",
        "run_events",
        "phase_transitions",
        "decisions",
        "permission_grants",
        "permission_grant_uses",
        "permission_requests",
        "pr_risk_evaluations",
        "module_review_checkpoints",
        "dormant_symbol_registry",
        "pr_operator_grades",
        "pr_grade_outcomes",
        "stratum_calibration_state",
        "outside_actions",
        "audit_events",
        "integration_revisions",
        "integration_tools",
        "integration_tool_approvals",
        "integration_activations",
    ]


def _repack(bundle: Path, target: Path, order: list[str]) -> None:
    """A tarball with the same members as ``bundle`` in ``order``."""
    with tarfile.open(target, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for name in order:
            data = (bundle / name).read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            archive.addfile(info, io.BytesIO(data))


def test_an_archive_not_in_the_order_pack_writes_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    listed = [
        name
        for name in read_tree(bundle)
        if name not in ("manifest.yaml", "manifest.yaml.sig")
    ]
    definitions = sorted(name for name in listed if name.count(".") == 1)
    numbered = sorted(name for name in listed if name.count(".") == 2)
    head = ["manifest.yaml", "manifest.yaml.sig"]
    orders = {
        "reversed": [*head, *reversed(definitions + numbered)],
        "records first": [*head, *numbered, *definitions],
        "definitions unsorted": [*head, *reversed(definitions), *numbered],
        "two record kinds swapped": [
            *head,
            *definitions,
            *numbered[-1:],
            *numbered[1:-1],
            *numbered[:1],
        ],
    }
    for label, order in orders.items():
        archive = tmp_path / f"{label.replace(' ', '-')}.tar.gz"
        _repack(bundle, archive, order)
        for apply in (False, True):
            with pytest.raises(ImportRejected) as error:
                _dry(target, archive, signer, apply=apply, allow_role_grants=True)
            assert error.value.code is ImportRejectCode.INVALID, label
            assert str(error.value) == ARCHIVE_ORDER_MESSAGE, label
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


def test_an_archive_in_pack_order_is_opened_once_per_read_in_pass_one(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    archive = tmp_path / "one.tar.gz"
    pack_bundle(bundle, archive)
    opened: list[Path] = []
    original = load.open_bundle

    def counting(*args: Any, **kwargs: Any) -> Any:
        opened.append(args[0])
        return original(*args, **kwargs)

    monkeypatch.setattr(load, "open_bundle", counting)
    report = _dry(target, archive, signer)
    assert report.conflicts == []
    # The definitions and then the record files: two scans, never one per file.
    assert len(opened) == 2


# --- What the import writes -----------------------------------------------------------


def test_every_id_is_kept_except_the_nested_definition_rows(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    _apply(target, bundle, signer)
    for name in sorted(registered_tables()):
        table = Base.metadata.tables[name]
        if "id" not in table.c:
            continue
        before = {row[0] for row in _rows(source.owner, f"SELECT id FROM {name}")}
        after = {row[0] for row in _rows(target.owner, f"SELECT id FROM {name}")}
        # The target also holds the audit row of the import itself.
        if name == "audit_events":
            assert before <= after
            continue
        if name in NEVER_EXPORTED_IDS:
            assert len(before) == len(after) > 0
            assert before.isdisjoint(after), name
        else:
            assert before == after, name


def test_imported_rows_carry_import_provenance_and_one_batch(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    _apply(target, bundle, signer)
    batches: set[str] = set()
    for name in sorted(registered_tables()):
        table = Base.metadata.tables[name]
        if "origin" not in table.c:
            continue
        found = _rows(
            target.owner,
            f"SELECT origin, import_batch_id, count(*) FROM {name} "
            "GROUP BY origin, import_batch_id",
        )
        if name == "audit_events":
            # The import's own rows are native: they describe this database.
            found = [row for row in found if row[0] == "import"]
        assert found, name
        assert {row[0] for row in found} == {"import"}, name
        batches |= {row[1] for row in found}
    assert len(batches) == 1
    audit = _rows(
        target.owner,
        "SELECT origin, details->>'batch_id' FROM audit_events "
        "WHERE event_type = 'db.import'",
    )
    assert audit
    assert {row[0] for row in audit} == {"native"}
    assert {row[1] for row in audit} == batches


def test_an_imported_attestation_never_counts_as_fresh(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    # Age one native grade past the 60-day horizon, with the triggers off (the
    # database refuses a native grade that is backdated).
    with connect(source.superuser) as connection:
        run_sql(connection, "SET session_replication_role = replica")
        run_sql(
            connection,
            "UPDATE pr_operator_grades SET graded_at = now() - interval '90 days' "
            "WHERE verdict = 'ASK_AGAIN'",
        )
    assert scalar(source.owner, "SELECT count(*) FROM matured_pr_operator_grades") > 0
    assert (
        scalar(source.owner, "SELECT count(*) FROM effective_spec_artifact_approvals")
        > 0
    )
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "aged", include_records=True
    )
    _apply(target, bundle, signer)
    assert scalar(target.owner, "SELECT count(*) FROM matured_pr_operator_grades") == 0
    assert (
        scalar(target.owner, "SELECT count(*) FROM effective_spec_artifact_approvals")
        == 0
    )
    assert scalar(target.owner, "SELECT count(*) FROM pr_operator_grades") == scalar(
        source.owner, "SELECT count(*) FROM pr_operator_grades"
    )
    assert scalar(
        target.owner, "SELECT count(*) FROM spec_artifact_approvals"
    ) == scalar(source.owner, "SELECT count(*) FROM spec_artifact_approvals")
    # The aged grade kept its time: a native row could not.
    assert (
        scalar(
            target.owner,
            "SELECT count(*) FROM pr_operator_grades "
            "WHERE graded_at < now() - interval '80 days' AND origin = 'import'",
        )
        > 0
    )
    # An imported permission grant never appears in active_permission_grants.
    assert scalar(source.owner, "SELECT count(*) FROM active_permission_grants") > 0
    assert scalar(target.owner, "SELECT count(*) FROM active_permission_grants") == 0
    # An imported risk override never applies; the source's native one does.
    assert (
        scalar(
            source.owner,
            "SELECT count(*) FROM effective_project_risk_tier WHERE override_applied",
        )
        > 0
    )
    assert (
        scalar(
            target.owner,
            "SELECT count(*) FROM effective_project_risk_tier WHERE override_applied",
        )
        == 0
    )


def test_a_restore_keeps_the_graduations_and_checkpoints_it_was_given(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    _apply(target, bundle, signer)
    modes = "SELECT mode, graduated_at IS NOT NULL FROM stratum_calibration_state ORDER BY id"
    assert _rows(target.owner, modes) == _rows(source.owner, modes)
    assert any(row[0] != "SHADOW" for row in _rows(target.owner, modes))
    checkpoints = "SELECT id FROM current_module_review_checkpoints ORDER BY id"
    assert _rows(target.owner, checkpoints) == _rows(source.owner, checkpoints)
    assert _rows(target.owner, checkpoints)
    cleared = (
        "SELECT count(*) FROM dormant_symbol_registry WHERE cleared_at IS NOT NULL"
    )
    assert scalar(target.owner, cleared) == scalar(source.owner, cleared) > 0


def test_a_restore_keeps_active_integration_tools_immediately(
    pair: Any, tmp_path: Path
) -> None:
    """Unlike spec_artifact_approvals, restored tool approvals and activations take
    effect right away, preserving reversed-ID revisions, three activations, and the
    carried approval -> revoke -> re-approval chain."""
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    active_query = (
        "SELECT integration_slug, name, major, version, fingerprint, effect, replay,"
        " external_prose_fields FROM active_integration_tools ORDER BY 1, 2"
    )
    source_active = _rows(source.owner, active_query)
    assert len(source_active) >= 2
    # Dry run reports counts for all four tool registry tables.
    dry = _dry(target, bundle, signer)
    for table in (
        "integration_revisions",
        "integration_tools",
        "integration_tool_approvals",
        "integration_activations",
    ):
        assert dry.counts[table] > 0, table
    # Apply restores active_integration_tools immediately with origin = 'import'.
    _apply(target, bundle, signer)
    assert _rows(target.owner, active_query) == source_active
    assert (
        scalar(
            target.owner,
            "SELECT count(*) FROM integration_tool_approvals WHERE origin = 'import'",
        )
        == dry.counts["integration_tool_approvals"]
    )
    assert (
        scalar(
            target.owner,
            "SELECT count(*) FROM integration_activations WHERE origin = 'import'",
        )
        == dry.counts["integration_activations"]
    )


def test_a_definitions_only_bundle_carries_no_tool_registry_rows(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    seed_records(owner_engine(source.owner), 0)
    bundle = export_signed(app_engine(source), signer, tmp_path / "defs")
    names = {path.name for path in bundle.iterdir()}
    for table in (
        "integration_revisions",
        "integration_tools",
        "integration_tool_approvals",
        "integration_activations",
    ):
        assert not any(name.startswith(f"{table}.") for name in names), table
    _apply(target, bundle, signer)
    assert scalar(target.owner, "SELECT count(*) FROM active_integration_tools") == 0


def _tamper_tool_description(rows: list[dict[str, Any]]) -> None:
    rows[0].update(description="tampered description")


def _tamper_tool_fingerprint(rows: list[dict[str, Any]]) -> None:
    rows[0].update(fingerprint="0" * 64)


def _tamper_approval_sha256(rows: list[dict[str, Any]]) -> None:
    next(row for row in rows if row["action"] == "approve").update(
        approval_sha256="0" * 64
    )


def _tamper_revision_image(rows: list[Any]) -> None:
    rows[0]["image_repository"] = "ghcr.io/other/wrong-image"


def _tamper_revision_signer_workflow(rows: list[Any]) -> None:
    verified = next(r for r in rows if r["publisher_status"] == "verified")
    verified["signer_workflow"] = "attacker/evil/.github/workflows/ci.yml"


def _tamper_revision_definition(rows: list[Any]) -> None:
    rows[0]["definition"]["slug"] = "platform"


def _tamper_approval_missing_prose_fields(rows: list[Any]) -> None:
    ext = next(r for r in rows if r["effect"] == "external")
    ext["external_prose_fields"] = None


def _tamper_approval_reject_with_effect(rows: list[Any]) -> None:
    rej = next(r for r in rows if r["action"] == "reject")
    rej["effect"] = "read_only"


def _tamper_activation_bad_routine(rows: list[Any]) -> None:
    rows[0]["routine"] = "yes"


@pytest.mark.parametrize(
    ("file_name", "mutator", "message_pattern"),
    [
        (
            "integration_tools.0001.yaml",
            _tamper_tool_description,
            r"integration_tools\.0001\[0\]: input_schema, output_schema, annotations: .*value_error",
        ),
        (
            "integration_tools.0001.yaml",
            _tamper_tool_fingerprint,
            r"integration_tools\.0001\[0\]: input_schema, output_schema, annotations: .*value_error",
        ),
        (
            "integration_tool_approvals.0001.yaml",
            _tamper_approval_sha256,
            r"integration_tool_approvals\.0001\[\d+\]: external_prose_fields: .*value_error",
        ),
        (
            "integration_revisions.0001.yaml",
            _tamper_revision_image,
            r"integration_revisions\.0001\[0\]: definition: .*value_error",
        ),
        (
            "integration_revisions.0001.yaml",
            _tamper_revision_signer_workflow,
            r"integration_revisions\.0001\[\d+\]: definition: .*value_error",
        ),
        (
            "integration_revisions.0001.yaml",
            _tamper_revision_definition,
            r"integration_revisions\.0001\[0\]: definition at definition\.slug:",
        ),
        (
            "integration_tool_approvals.0001.yaml",
            _tamper_approval_missing_prose_fields,
            r"integration_tool_approvals\.0001\[\d+\]: external_prose_fields: .*value_error",
        ),
        (
            "integration_tool_approvals.0001.yaml",
            _tamper_approval_reject_with_effect,
            r"integration_tool_approvals\.0001\[\d+\]: external_prose_fields: .*value_error",
        ),
        (
            "integration_activations.0001.yaml",
            _tamper_activation_bad_routine,
            r"integration_activations\.0001\[0\]: routine: a boolean is required",
        ),
    ],
    ids=[
        "tampered-description",
        "tampered-fingerprint",
        "tampered-approval-sha256",
        "mismatched-revision-image",
        "mismatched-signer-workflow",
        "bad-revision-definition",
        "approval-missing-prose-fields",
        "approval-reject-with-effect",
        "activation-bad-routine",
    ],
)
def test_a_tampered_tool_registry_bundle_is_refused_on_dry_run_and_apply(
    file_name: str,
    mutator: Any,
    message_pattern: str,
    pair: Any,
    tmp_path: Path,
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_rows(bundle, signer, file_name, mutator)
    for apply in (False, True):
        with pytest.raises(ImportRejected, match=message_pattern) as error:
            _dry(target, bundle, signer, apply=apply, allow_role_grants=True)
        assert error.value.code is ImportRejectCode.INVALID
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


def test_phases_keep_their_positions(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    _apply(target, bundle, signer)
    query = "SELECT artifact_id, position FROM spec_artifact_phases ORDER BY 1, 2"
    assert _rows(target.owner, query) == _rows(source.owner, query)
    positions: dict[str, list[int]] = {}
    for artifact, position in _rows(target.owner, query):
        positions.setdefault(artifact, []).append(position)
    assert [0, 3] in positions.values(), "no artifact has a gap between its phases"


def test_a_records_apply_without_permission_for_its_grants_leaves_the_target_empty(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    grants = _dry(target, bundle, signer).role_grants
    assert [
        (entry["login"], entry["project_owner"], entry["project_slug"])
        for entry in grants
        if entry["scope"] == "project"
    ] == [("alice", "alice", "alpha")]
    with pytest.raises(ImportRejected) as error:
        _apply(target, bundle, signer, allow_role_grants=False)
    assert error.value.code is ImportRejectCode.ROLE_GRANTS_REFUSED
    assert str(error.value) == (
        f"role grants: the bundle holds {len(grants)} grant(s) and "
        "--allow-role-grants was not given"
    )
    for name in sorted(registered_tables()):
        assert scalar(target.owner, f"SELECT count(*) FROM {name}") == 0, name


def test_a_dry_run_reports_the_records_and_writes_nothing(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    report = _dry(target, bundle, signer)
    assert report.applied is False
    assert report.signature == "valid"
    assert report.conflicts == []
    for kind in RECORD_KINDS:
        stored = scalar(source.owner, f"SELECT count(*) FROM {kind.table}")
        if kind.name == "audit_events":
            stored = scalar(
                source.owner,
                "SELECT count(*) FROM audit_events WHERE event_type <> 'db.import'",
            )
        assert report.counts[kind.name] == stored, kind.name
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


# --- The empty-target rule ------------------------------------------------------------


def _one_user(env: Any) -> None:
    with connect(env) as connection:
        run_sql(
            connection,
            "INSERT INTO users (id, login, display_name) VALUES (%s, 'early', 'Early')",
            (make_id("user"),),
        )


def test_a_records_bundle_is_refused_by_a_database_with_one_user(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    _one_user(target.owner)
    report = _dry(target, bundle, signer)
    assert report.conflicts == ["users: target not empty"]
    with pytest.raises(ImportRejected) as error:
        _apply(target, bundle, signer)
    assert error.value.code is ImportRejectCode.CONFLICT
    assert str(error.value) == "target not empty: users"
    assert scalar(target.owner, "SELECT count(*) FROM tasks") == 0
    assert scalar(target.owner, "SELECT count(*) FROM users") == 1


def test_merge_is_refused_for_a_records_bundle_before_any_connection(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    engine = app_engine(target)

    def refuse(*_arguments: object, **_options: object) -> None:
        raise AssertionError("a connection was opened")

    monkeypatch.setattr(engine, "connect", refuse)
    for apply in (False, True):
        with pytest.raises(ImportRejected) as error:
            import_bundle(
                engine,
                bundle,
                apply=apply,
                merge=True,
                allow_role_grants=True,
                actor=ACTOR,
                trusted_keys=signer.trusted,
            )
        assert error.value.code is ImportRejectCode.INVALID
        assert str(error.value) == (
            "a records bundle imports only into an empty database; --merge is not "
            "allowed with it"
        )


def test_a_records_bundle_from_another_revision_names_the_restore_route(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    (bundle / "manifest.yaml").write_bytes(
        emit_manifest(
            dataclasses.replace(manifest, alembic_revision="0000_not_a_revision")
        )
    )
    signer.sign_directory(bundle)
    for apply in (False, True):
        with pytest.raises(ImportRejected) as error:
            _dry(target, bundle, signer, apply=apply, allow_role_grants=True)
        assert error.value.code is ImportRejectCode.REVISION_MISMATCH
        assert str(error.value) == (
            f"revision mismatch: the bundle is at 0000_not_a_revision, the database "
            f"at {manifest.alembic_revision}; a records bundle imports only at the "
            "schema it was exported at: restore the bundle with the release whose "
            "SCHEMA_HEAD is 0000_not_a_revision (find it with "
            "`git log -- libs/db/agent_director_db/SCHEMA_HEAD`) into a scratch "
            "database, then upgrade that database forward, or use the pg_dump route"
        )
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


def test_a_concurrent_user_insert_waits_for_the_records_import(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    waiter = Waiter(
        target.owner,
        lambda other: run_sql(
            other,
            "INSERT INTO users (id, login, display_name) VALUES (%s, 'late', 'Late')",
            (make_id("user"),),
        ),
    )
    report = _apply(target, bundle, signer, before_commit=pause(waiter))
    waiter.join()
    assert waiter.blocked is True
    assert waiter.error is None
    assert report.applied is True
    assert scalar(target.owner, "SELECT count(*) FROM users WHERE login = 'late'") == 1


def test_an_uncommitted_user_makes_the_import_wait_and_then_refuse(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    monkeypatch.setattr(importer, "ROW_LOCK_TIMEOUT_MS", 60_000)
    outcome: dict[str, BaseException] = {}

    def run() -> None:
        try:
            _apply(target, bundle, signer)
        except BaseException as error:  # noqa: BLE001 - reported to the test
            outcome["error"] = error

    with connect(target.owner, autocommit=False) as holder:
        run_sql(
            holder,
            "INSERT INTO users (id, login, display_name) VALUES (%s, 'held', 'Held')",
            (make_id("user"),),
        )
        thread = threading.Thread(target=run)
        thread.start()
        assert blocked_by(target, holder.info.backend_pid)
        holder.commit()
    thread.join(60)
    assert not thread.is_alive()
    error = outcome["error"]
    assert isinstance(error, ImportRejected)
    assert error.code is ImportRejectCode.CONFLICT
    assert str(error) == "target not empty: users"
    assert scalar(target.owner, "SELECT count(*) FROM tasks") == 0


def test_a_writer_that_holds_a_user_past_the_lock_timeout_is_a_lock_conflict(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    monkeypatch.setattr(importer, "ROW_LOCK_TIMEOUT_MS", 300)
    with connect(target.owner, autocommit=False) as holder:
        run_sql(
            holder,
            "INSERT INTO users (id, login, display_name) VALUES (%s, 'held', 'Held')",
            (make_id("user"),),
        )
        with pytest.raises(LockConflict) as error:
            _apply(target, bundle, signer)
        holder.rollback()
    assert str(error.value) == (
        "a row lock timed out or a deadlock was detected; nothing was written, "
        "retry the import"
    )
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


def test_a_raising_before_commit_leaves_no_record(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)

    class Marker(Exception):
        pass

    def hook(_connection: Any, _report: Any) -> None:
        raise Marker

    with pytest.raises(Marker):
        _apply(target, bundle, signer, before_commit=hook)
    for table in ("users", "tasks", "run_events", "audit_events"):
        assert scalar(target.owner, f"SELECT count(*) FROM {table}") == 0


# --- Refusals at the bundle boundary --------------------------------------------------


def _rejection(target: DbEnv, bundle: Path, signer: Signer, **options: Any) -> Any:
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer, **options)
    return error.value


def test_a_tampered_record_file_is_refused_before_any_write(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    path = bundle / "tasks.0001.yaml"
    data = path.read_bytes()
    assert b" root" in data
    path.write_bytes(data.replace(b" root", b" toot", 1))
    for apply in (False, True):
        with pytest.raises(ImportRejected) as error:
            _dry(target, bundle, signer, apply=apply, allow_role_grants=True)
        assert error.value.code is ImportRejectCode.HASH_MISMATCH
        assert str(error.value) == "sha256 mismatch: tasks.0001.yaml"
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


def test_a_missing_middle_file_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    files = dict(manifest.files)
    files["run_events.0003.yaml"] = files["run_events.0001.yaml"]
    (bundle / "run_events.0003.yaml").write_bytes(
        (bundle / "run_events.0001.yaml").read_bytes()
    )
    (bundle / "manifest.yaml").write_bytes(
        emit_manifest(dataclasses.replace(manifest, files=files))
    )
    signer.sign_directory(bundle)
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == (
        "manifest: the run_events files are not numbered from 0001 without a gap"
    )


def test_an_unnumbered_record_file_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_bytes(bundle, signer, "tasks.yaml", b"[]\n")
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == (
        "manifest: the listed files are not the file set of the declared scope"
    )


def test_a_numbered_definition_file_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_bytes(bundle, signer, "agents.0001.yaml", b"[]\n")
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == (
        "manifest: the listed files are not the file set of the declared scope"
    )


def test_a_file_in_the_directory_that_the_manifest_does_not_list_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    (bundle / "extra.0001.yaml").write_bytes(b"[]\n")
    error = _rejection(target, bundle, signer)
    assert str(error) == "bundle: a file is not listed in the manifest"


def test_a_narrowed_records_manifest_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    (bundle / "manifest.yaml").write_bytes(
        emit_manifest(dataclasses.replace(manifest, references_only_users=True))
    )
    signer.sign_directory(bundle)
    error = _rejection(target, bundle, signer)
    assert str(error) == "manifest: a records bundle cannot be narrowed"


def test_a_bundle_never_carries_the_audit_row_of_an_import(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_rows(
        bundle,
        signer,
        "audit_events.0001.yaml",
        lambda rows: rows[0].update(event_type="db.import"),
    )
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == (
        "audit_events.0001[0]: a bundle never carries the audit row of an import"
    )


@pytest.mark.parametrize("key", ["origin", "import_batch_id", "imported_at"])
def test_a_record_row_cannot_set_its_own_provenance(
    key: str, pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_rows(
        bundle, signer, "tasks.0001.yaml", lambda rows: rows[0].update({key: "x"})
    )
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == (
        "tasks.0001[0]: *: an unknown field is not allowed (extra_forbidden)"
    )


def test_a_nested_phase_cannot_set_its_own_provenance(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)

    def edit(rows: list[Any]) -> None:
        next(row for row in rows if row["phases"])["phases"][0]["origin"] = "native"

    rewrite_rows(bundle, signer, "spec_artifacts.0001.yaml", edit)
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert re.fullmatch(
        r"spec_artifacts\.0001\[\d+\]: phases\[0\]\.\*: an unknown field is not "
        r"allowed \(extra_forbidden\)",
        str(error),
    )


def test_a_record_row_needs_its_id(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_rows(bundle, signer, "tasks.0001.yaml", lambda rows: rows[0].pop("id"))
    error = _rejection(target, bundle, signer)
    assert str(error) == "tasks.0001[0]: id is required"


def test_a_record_id_of_another_kind_is_refused_without_echo(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    hostile = "run-" + "z" * 24
    rewrite_rows(
        bundle, signer, "tasks.0001.yaml", lambda rows: rows[0].update(id=hostile)
    )
    error = _rejection(target, bundle, signer)
    assert str(error) == (
        "tasks.0001[0]: id: a string does not match the required pattern "
        "(string_pattern_mismatch)"
    )
    assert hostile not in str(error)


def test_rows_out_of_order_are_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    rewrite_rows(bundle, signer, "tasks.0001.yaml", lambda rows: rows.reverse())
    error = _rejection(target, bundle, signer)
    assert str(error) == "tasks.0001[1]: rows are not in strictly ascending order"


def test_a_task_whose_parent_is_missing_is_refused(pair: Any, tmp_path: Path) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)

    def edit(rows: list[Any]) -> None:
        row = next(row for row in rows if row["parent_task_id"] is not None)
        row["parent_task_id"] = make_id("task")

    rewrite_rows(bundle, signer, "tasks.0001.yaml", edit)
    error = _rejection(target, bundle, signer)
    assert str(error) == ("tasks: a parent row is missing or the rows form a cycle")


def test_a_login_the_bundle_does_not_define_is_an_unresolved_reference(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    hostile = "nobody-" + "SENTINEL"
    rewrite_rows(
        bundle,
        signer,
        "spec_artifact_approvals.0001.yaml",
        lambda rows: rows[0].update(user=hostile),
    )
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == "spec_artifact_approvals.0001[0]: unresolved reference user"
    assert hostile not in str(error)


def test_a_secret_shaped_key_in_a_run_event_payload_is_refused(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    secret = "SENTINEL-" + "value-1234"
    rewrite_rows(
        bundle,
        signer,
        "run_events.0001.yaml",
        lambda rows: rows[0].update(payload={"api_key": secret}),
    )
    error = _rejection(target, bundle, signer)
    assert error.code is ImportRejectCode.INVALID
    assert str(error) == (
        "run_events.0001[0]: payload: the value was rejected by a validation rule "
        "(value_error)"
    )
    assert secret not in str(error)


# --- Two passes -----------------------------------------------------------------------


def test_a_file_changed_between_the_passes_is_refused_and_leaves_no_row(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    swapped = bundle / "run_events.0001.yaml"

    def swap() -> None:
        swapped.write_bytes(swapped.read_bytes() + b"\n# changed\n")

    monkeypatch.setattr(records, "_between_passes", swap)
    with pytest.raises(ImportRejected) as error:
        _apply(target, bundle, signer)
    assert error.value.code is ImportRejectCode.HASH_MISMATCH
    assert str(error.value) == "sha256 mismatch: run_events.0001.yaml"
    for table in ("users", "projects", "tasks", "run_events", "audit_events"):
        assert scalar(target.owner, f"SELECT count(*) FROM {table}") == 0


def test_the_manifest_changed_between_the_passes_is_refused(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)

    def swap() -> None:
        path = bundle / "manifest.yaml"
        path.write_bytes(path.read_bytes() + b"\n")

    monkeypatch.setattr(records, "_between_passes", swap)
    with pytest.raises(ImportRejected) as error:
        _apply(target, bundle, signer)
    assert error.value.code is ImportRejectCode.HASH_MISMATCH
    assert str(error.value) == "sha256 mismatch: manifest.yaml"
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


def test_the_records_limits_apply_only_to_a_signed_bundle(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    signed_total = _size(bundle)
    signed_tar = tmp_path / "signed.tar.gz"
    pack_bundle(bundle, signed_tar)
    # A signed bundle gets the records caps, and exactly the cap is allowed: the
    # dry run and the apply (which reads the files again) both pass at it.
    monkeypatch.setattr(importer, "DEFINITIONS_CAPS", Caps(200, signed_total // 2))
    monkeypatch.setattr(importer, "RECORDS_CAPS", Caps(2000, signed_total))
    signed = _dry(target, bundle, signer)
    assert signed.signature == "valid"
    stream = _stream_size(signed_tar)
    # (The archive's first read, of the manifest, uses the definitions caps; a
    # buffered read of a small test archive would exceed a cap this low.)
    monkeypatch.setattr(importer, "DEFINITIONS_CAPS", Caps(200, stream))
    monkeypatch.setattr(importer, "RECORDS_CAPS", Caps(2000, stream))
    assert _dry(target, signed_tar, signer).signature == "valid"
    monkeypatch.setattr(importer, "DEFINITIONS_CAPS", Caps(200, signed_total // 2))
    monkeypatch.setattr(importer, "RECORDS_CAPS", Caps(2000, signed_total))
    assert _apply(target, bundle, signer).applied is True
    # Without the signature the definitions caps hold, whole to the bundle.
    (bundle / "manifest.yaml.sig").unlink()
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    assert (
        str(error.value) == f"bundle: more than {signed_total // 2} bytes uncompressed"
    )
    assert error.value.code is ImportRejectCode.INVALID


def _size(directory: Path) -> int:
    return sum(path.stat().st_size for path in directory.iterdir())


def _stream_size(archive: Path) -> int:
    return len(gzip.decompress(archive.read_bytes()))


def test_an_unsigned_bundle_exactly_at_the_cap_passes_and_one_byte_less_is_refused(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    (bundle / "manifest.yaml.sig").unlink()
    archive = tmp_path / "unsigned.tar.gz"
    pack_bundle(bundle, archive)
    for path, size in ((bundle, _size(bundle)), (archive, _stream_size(archive))):
        monkeypatch.setattr(importer, "DEFINITIONS_CAPS", Caps(200, size))
        report = _dry(target, path, signer)
        assert report.signature == "absent"
        assert report.conflicts == []
        monkeypatch.setattr(importer, "DEFINITIONS_CAPS", Caps(200, size - 1))
        with pytest.raises(ImportRejected) as error:
            _dry(target, path, signer)
        assert str(error.value) == f"bundle: more than {size - 1} bytes uncompressed"
        assert error.value.code is ImportRejectCode.INVALID


def test_pack_refuses_an_archive_its_own_importer_would_refuse(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    probe = tmp_path / "probe.tar.gz"
    pack_bundle(bundle, probe)
    stream = _stream_size(probe)
    assert _size(bundle) < stream - 1
    archive = tmp_path / "one.tar.gz"
    # The files alone fit; with their headers and padding they are a byte too many.
    monkeypatch.setattr(exporter, "RECORDS_CAPS", Caps(2000, stream - 1))
    with pytest.raises(ExportRefused) as error:
        pack_bundle(bundle, archive)
    assert str(error.value) == (
        f"the archive would hold more than {stream - 1} bytes uncompressed, which an "
        "import refuses; import the directory instead, or use pg_dump to copy a "
        "database of this size"
    )
    assert not archive.exists()
    monkeypatch.setattr(exporter, "RECORDS_CAPS", Caps(2000, stream))
    pack_bundle(bundle, archive)
    monkeypatch.setattr(importer, "RECORDS_CAPS", Caps(2000, stream))
    assert _dry(target, archive, signer).conflicts == []


@pytest.mark.parametrize("include_records", [True, False])
def test_an_export_counts_its_manifest_and_leaves_room_for_the_signature(
    include_records: bool, pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    engine = app_engine(source)
    export_definitions(engine, tmp_path / "probe", include_records=include_records)
    whole = _size(tmp_path / "probe") + load.SIGNATURE_MAX_BYTES
    caps = "RECORDS_CAPS" if include_records else "DEFINITIONS_CAPS"
    monkeypatch.setattr(exporter, caps, Caps(2000, whole - 1))
    out = tmp_path / "out"
    with pytest.raises(ExportRefused) as error:
        export_definitions(engine, out, include_records=include_records)
    assert str(error.value) == (
        "the export is larger than one bundle can hold; use pg_dump to copy a "
        "database of this size"
    )
    assert not out.exists()
    monkeypatch.setattr(exporter, caps, Caps(2000, whole))
    export_definitions(engine, out, include_records=include_records)
    assert read_tree(out) == read_tree(tmp_path / "probe")


def test_packed_members_are_private(pair: Any, tmp_path: Path) -> None:
    source, _target = pair
    bundle = _bundle(source, tmp_path, Signer(tmp_path))
    pack_bundle(bundle, tmp_path / "one.tar.gz")
    with tarfile.open(tmp_path / "one.tar.gz") as archive:
        assert {member.mode for member in archive.getmembers()} == {0o600}


def test_the_member_cap_of_an_unsigned_bundle_counts_every_read(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)
    (bundle / "manifest.yaml.sig").unlink()
    members = len(read_tree(bundle))
    recorded = len(read_tree(bundle)) - len(DEFINITION_KINDS) - 1
    assert recorded > 0
    # Each segment alone fits; all of it does not.
    cap = members - 3
    assert cap > max(len(DEFINITION_KINDS) + 1, recorded + 1)
    monkeypatch.setattr(importer, "DEFINITIONS_CAPS", Caps(cap, 1 << 30))
    with pytest.raises(ImportRejected) as error:
        _dry(target, bundle, signer)
    assert str(error.value) == f"bundle: more than {cap} members"
    assert error.value.code is ImportRejectCode.INVALID


# --- A source clock ahead of the target's -----------------------------------------------

FUTURE_TIME_MESSAGE = "a record time is later than this database's clock"
FUTURE_TIMES = {
    "decisions": "UPDATE decisions SET occurred_at = now() + interval '2 days'",
    "module_review_checkpoints": (
        "UPDATE module_review_checkpoints SET reviewed_at = now() + interval '2 days'"
    ),
    "stratum_calibration_state": (
        "UPDATE stratum_calibration_state SET graduated_at = now() + interval '2 days', "
        "graduation_expires_at = now() + interval '32 days' "
        "WHERE graduated_at IS NOT NULL"
    ),
    "project_risk_profiles": (
        "UPDATE project_risk_profiles SET override_attested_at = now() + interval '2 days', "
        "override_expires_at = now() + interval '30 days' "
        "WHERE override_attested_at IS NOT NULL"
    ),
    "path_zone_overrides": (
        "UPDATE path_zone_overrides SET attested_at = now() + interval '2 days', "
        "expires_at = now() + interval '30 days' WHERE attested_at IS NOT NULL"
    ),
    "spec_artifact_approvals": (
        "UPDATE spec_artifact_approvals SET decided_at = now() + interval '2 days'"
    ),
    "run_events": "UPDATE run_events SET occurred_at = now() + interval '2 days'",
    "phase_transitions": (
        "UPDATE phase_transitions SET occurred_at = now() + interval '2 days'"
    ),
    "pr_risk_evaluations": (
        "UPDATE pr_risk_evaluations SET evaluated_at = now() + interval '2 days'"
    ),
    "dormant_symbol_registry": (
        "UPDATE dormant_symbol_registry SET cleared_at = now() + interval '2 days' "
        "WHERE cleared_at IS NOT NULL"
    ),
    "pr_grade_outcomes": (
        "UPDATE pr_grade_outcomes SET observed_at = now() + interval '2 days'"
    ),
    "permission_grants": (
        "UPDATE permission_grants SET created_at = now() + interval '2 days', "
        "expires_at = CASE WHEN expires_at IS NOT NULL THEN now() + interval '30 days' END, "
        "revoked_at = CASE WHEN revoked_at IS NOT NULL THEN now() + interval '3 days' END"
    ),
    "permission_grant_uses": (
        "UPDATE permission_grant_uses SET used_at = now() + interval '2 days'"
    ),
    "outside_actions": (
        "UPDATE outside_actions SET started_at = now() + interval '2 days', "
        "finished_at = CASE WHEN finished_at IS NOT NULL THEN now() + interval '3 days' END"
    ),
    "audit_events": "UPDATE audit_events SET occurred_at = now() + interval '2 days'",
    "integration_revisions": (
        "UPDATE integration_revisions SET scanned_at = now() + interval '2 days'"
    ),
    "integration_tools": (
        "UPDATE integration_tools SET created_at = now() + interval '2 days'"
    ),
    "integration_tool_approvals": (
        "UPDATE integration_tool_approvals SET created_at = now() + interval '2 days'"
    ),
    "integration_activations": (
        "UPDATE integration_activations SET created_at = now() + interval '2 days'"
    ),
}


def test_the_future_time_columns_are_the_ones_the_database_guards(pair: Any) -> None:
    source, _target = pair
    guarded: set[tuple[str, str]] = set()
    for table, body in _rows(
        source.owner,
        "SELECT c.relname, p.prosrc FROM pg_trigger t "
        "JOIN pg_class c ON c.oid = t.tgrelid "
        "JOIN pg_proc p ON p.oid = t.tgfoid "
        "WHERE NOT t.tgisinternal AND t.tgname LIKE '%\\_not\\_in\\_future'",
    ):
        found = re.search(r'NEW\."?([a-z0-9_]+)"?', body)
        assert found is not None
        guarded.add((table, found.group(1)))
    named = {
        *records.FUTURE_COLUMNS.items(),
        ("project_risk_profiles", "override_attested_at"),
        ("path_zone_overrides", "attested_at"),
    }
    assert guarded == named


@pytest.mark.parametrize("table", sorted(FUTURE_TIMES))
def test_a_record_time_ahead_of_the_target_clock_is_reported_and_refused(
    table: str, pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    seed_records(owner_engine(source.owner), 0)
    with connect(source.superuser) as connection:
        run_sql(connection, "SET session_replication_role = replica")
        run_sql(connection, FUTURE_TIMES[table])
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "skewed", include_records=True
    )
    report = _dry(target, bundle, signer)
    assert report.conflicts == [f"{table}: {FUTURE_TIME_MESSAGE}"]
    with pytest.raises(ImportRejected) as error:
        _apply(target, bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID
    assert str(error.value) == f"{FUTURE_TIME_MESSAGE} (table {table})"
    assert scalar(target.owner, "SELECT count(*) FROM users") == 0


# --- Lineage that runs against the file order -----------------------------------------


def _scan_of(parents: dict[str, str | None], files: dict[str, int]) -> Any:
    scan = records._KindScan()
    scan.parents = dict(parents)
    scan.file_of = dict(files)
    scan.sizes = {number: 100 for number in set(files.values())}
    return scan


def _kind(name: str) -> Any:
    return next(kind for kind in RECORD_KINDS if kind.name == name)


def test_a_parent_in_a_later_file_costs_one_more_read_per_link() -> None:
    scan = _scan_of(
        {"a": None, "b": "a", "c": "b", "d": "c", "e": "a"},
        {"a": 3, "b": 2, "c": 1, "d": 1, "e": 3},
    )
    records.RecordImport._level(_kind("tasks"), scan)
    reads = {name: rank >> records._LEVEL_BITS for name, rank in scan.ranks.items()}
    levels = {
        name: rank & (2**records._LEVEL_BITS - 1) for name, rank in scan.ranks.items()
    }
    # a is a root; b sits before it, c before b, d with c; e follows a in its file.
    assert reads == {"a": 1, "b": 2, "c": 3, "d": 3, "e": 1}
    assert levels == {"a": 0, "b": 1, "c": 2, "d": 3, "e": 1}
    assert {read: sorted(files) for read, files in scan.read_files.items()} == {
        1: [3],
        2: [2],
        3: [1],
    }


def test_a_lineage_in_file_order_is_one_read_whatever_its_depth() -> None:
    depth = 200
    parents: dict[str, str | None] = {"n0": None}
    parents.update({f"n{index}": f"n{index - 1}" for index in range(1, depth)})
    scan = _scan_of(
        parents, {name: 1 + index // 50 for index, name in enumerate(parents)}
    )
    records.RecordImport._level(_kind("runs"), scan)
    assert set(scan.read_files) == {1}
    assert sorted(scan.read_files[1]) == [1, 2, 3, 4]


def test_a_chain_that_touches_one_file_per_read_stays_within_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(records, "LINEAGE_REREAD_FLOOR", 0)
    # Every parent is in a later file than its child: one read per link, but each
    # read opens one file, so the files are opened once each.
    parents: dict[str, str | None] = {"n0": None}
    parents.update({f"n{index}": f"n{index - 1}" for index in range(1, 60)})
    files = {name: 60 - index for index, name in enumerate(parents)}
    scan = _scan_of(parents, files)
    records.RecordImport._level(_kind("tasks"), scan)
    assert len(scan.read_files) == 60
    assert all(len(opened) == 1 for opened in scan.read_files.values())


def test_a_lineage_that_makes_every_read_open_many_files_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # File 1 holds two rows that are inserted in different reads, so the reads
    # open it twice; with no allowance on top of the factor, that is too much.
    parents: dict[str, str | None] = {"x": None, "z": "y", "y": None}
    files = {"x": 1, "z": 1, "y": 2}
    records.RecordImport._level(_kind("tasks"), _scan_of(parents, files))
    monkeypatch.setattr(records, "LINEAGE_REREAD_FLOOR", 0)
    monkeypatch.setattr(records, "LINEAGE_REREAD_FACTOR", 1)
    with pytest.raises(ImportRejected) as error:
        records.RecordImport._level(_kind("tasks"), _scan_of(parents, files))
    assert error.value.code is ImportRejectCode.INVALID
    assert str(error.value) == (
        "tasks: the lineage needs too much re-reading of the files"
    )


def _add_runs(env: Any, alpha: Any, rows: list[tuple[str, str | None]]) -> None:
    with owner_engine(env.owner).begin() as connection:
        for identifier, parent in rows:
            connection.execute(
                insert(Base.metadata.tables["runs"]),
                [
                    {
                        "id": identifier,
                        "owner_id": alpha.owner,
                        "project_id": alpha.project,
                        "temporal_workflow_id": f"wf-{identifier}",
                        "temporal_run_id": f"tr-{identifier}",
                        "status": "running",
                        "parent_run_id": parent,
                    }
                ],
            )


def _early_run(number: int) -> str:
    # Ids that sort before every generated one, so their place in the files is known.
    return "run-a" + "0" * 21 + f"{number:02d}"


def test_a_lineage_that_would_be_refused_on_import_is_refused_on_export(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    info = seed_records(owner_engine(source.owner), 0)
    alpha = info.projects["alpha"]
    x, z, y = _early_run(1), _early_run(2), _early_run(3)
    _add_runs(source, alpha, [(x, None), (y, None), (z, y)])
    probe = tmp_path / "probe"
    export_definitions(app_engine(source), probe, include_records=True)
    data = _record_files(probe, "runs")[0].read_bytes()
    chunks = [chunk for chunk in re.split(rb"(?m)^(?=  - id:)", data) if chunk]
    assert [yaml.safe_load(chunk)[0]["id"] for chunk in chunks[:3]] == [x, z, y]
    # x and z share the first file, and z waits for y in the second.
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", len(chunks[0]) + len(chunks[1]))
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "bundle", include_records=True
    )
    assert _count_rows(bundle, "runs")[0] == 2
    monkeypatch.setattr(records, "LINEAGE_REREAD_FLOOR", 0)
    monkeypatch.setattr(records, "LINEAGE_REREAD_FACTOR", 1)
    with pytest.raises(ImportRejected) as rejected:
        _dry(target, bundle, signer)
    assert rejected.value.code is ImportRejectCode.INVALID
    assert str(rejected.value) == (
        "runs: the lineage needs too much re-reading of the files"
    )
    out = tmp_path / "refused"
    with pytest.raises(ExportRefused) as refused:
        export_definitions(app_engine(source), out, include_records=True)
    assert str(refused.value) == (
        "the lineage of runs would need too much re-reading to import; use pg_dump "
        "to copy a database of this size"
    )
    assert not out.exists()


def _early_runs(source: Any) -> tuple[str, str]:
    """Seed the records and add three runs that sort first: ``x`` and ``z`` (which
    waits for ``y``) are neighbours and ``y`` follows. Returns ``x`` and ``z``."""
    info = seed_records(owner_engine(source.owner), 0)
    x, z, y = _early_run(1), _early_run(2), _early_run(3)
    _add_runs(source, info.projects["alpha"], [(x, None), (y, None), (z, y)])
    return x, z


def _split_runs_bundle(
    source: Any,
    signer: Signer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
) -> Path:
    """A signed bundle whose runs sit in two files, the second holding a parent
    that a row of the first one waits for (so tasks of that kind need two reads)."""
    _early_runs(source)
    probe = tmp_path / f"{name}-probe"
    export_definitions(app_engine(source), probe, include_records=True)
    data = _record_files(probe, "runs")[0].read_bytes()
    chunks = [chunk for chunk in re.split(rb"(?m)^(?=  - id:)", data) if chunk]
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", len(chunks[0]) + len(chunks[1]))
    return export_signed(
        app_engine(source), signer, tmp_path / name, include_records=True
    )


def _packed_order(bundle: Path) -> list[str]:
    manifest = parse_manifest((bundle / "manifest.yaml").read_bytes())
    return ["manifest.yaml", "manifest.yaml.sig", *member_order(manifest)]


def test_a_chain_that_a_directory_accepts_is_refused_as_an_archive(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = _split_runs_bundle(source, signer, tmp_path, monkeypatch, "split")
    assert _count_rows(bundle, "runs")[0] == 2
    runs_total = sum(path.stat().st_size for path in _record_files(bundle, "runs"))
    whole = records.archive_stream_size(
        path.stat().st_size for path in bundle.iterdir()
    )
    # The second read of an archive costs the whole archive again, the second
    # read of a directory only the files that hold its rows.
    assert whole > 4 * runs_total
    monkeypatch.setattr(records, "LINEAGE_REREAD_FLOOR", 0)
    assert _dry(target, bundle, signer).conflicts == []
    with pytest.raises(ExportRefused) as refused:
        pack_bundle(bundle, tmp_path / "split.tar.gz")
    # Whichever of tasks and runs the (random) ids put against the file order first.
    assert re.fullmatch(
        r"the lineage of (tasks|runs) would need too much re-reading to import "
        r"from an archive; import the directory instead, or use pg_dump to copy a "
        r"database of this size",
        str(refused.value),
    )
    assert not (tmp_path / "split.tar.gz").exists()
    archive = tmp_path / "forced.tar.gz"
    _repack(bundle, archive, _packed_order(bundle))
    with pytest.raises(ImportRejected) as rejected:
        _dry(target, archive, signer)
    assert rejected.value.code is ImportRejectCode.INVALID
    assert re.fullmatch(
        r"(tasks|runs): the lineage needs too much re-reading of the archive; "
        r"unpack it to a directory first",
        str(rejected.value),
    )


def test_the_same_runs_in_fewer_files_pass_as_an_archive(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    _early_runs(source)
    one = export_signed(
        app_engine(source), signer, tmp_path / "one", include_records=True
    )
    assert len(_record_files(one, "runs")) == 1
    whole = records.archive_stream_size(path.stat().st_size for path in one.iterdir())
    runs_total = _record_files(one, "runs")[0].stat().st_size
    assert whole > 4 * runs_total
    # With no floor at all, the one read these rows need is still accepted, where
    # the two reads that the same rows need in two files are not.
    monkeypatch.setattr(records, "LINEAGE_REREAD_FLOOR", 0)
    archive = tmp_path / "one.tar.gz"
    pack_bundle(one, archive)
    assert _dry(target, archive, signer).conflicts == []


def test_an_archive_read_once_is_accepted_however_large_it_is() -> None:
    kind_sizes = {1: 10 * 1024 * 1024}
    bound = records.LINEAGE_REREAD_FACTOR * kind_sizes[1] + records.LINEAGE_REREAD_FLOOR
    for archive_size in (bound, 10 * bound, 10_000 * bound):
        assert not records._rereads_too_much({1: {1}}, kind_sizes, archive_size)
    # Each read after the first costs the whole archive again.
    assert not records._rereads_too_much({1: {1}, 2: {1}}, kind_sizes, bound)
    assert records._rereads_too_much({1: {1}, 2: {1}}, kind_sizes, bound + 1)


def test_an_archive_member_larger_than_the_remaining_budget_is_refused_at_its_header(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "big.tar.gz"
    with tarfile.open(archive, "w:gz", format=tarfile.USTAR_FORMAT) as handle:
        info = tarfile.TarInfo("manifest.yaml")
        info.size = 4 * 1024 * 1024
        handle.addfile(info, io.BytesIO(bytes(info.size)))
    caps = Caps(200, 64 * 1024)
    budget = load.Budget(caps)
    reader = load.open_bundle(archive, caps, budget)
    try:
        with pytest.raises(ImportRejected) as error:
            reader.head()
    finally:
        reader.close()
    assert str(error.value) == "bundle: more than 65536 bytes uncompressed"
    assert error.value.code is ImportRejectCode.INVALID
    # Only the header and what the buffered reader took with it were decompressed.
    assert budget.total <= 16 * 1024 < 4 * 1024 * 1024


def _tie_two_rows(env: Any, table: str, column: str) -> None:
    """Make two rows of ``table`` each other's parent, past the triggers that refuse it."""
    with connect(env.superuser) as connection:
        run_sql(connection, "SET session_replication_role = replica")
        ids = [
            row[0]
            for row in run_sql(
                connection, f"SELECT id FROM {table} ORDER BY id LIMIT 2"
            ).fetchall()
        ]
        for identifier, parent in (ids, reversed(ids)):
            run_sql(
                connection,
                f"UPDATE {table} SET {column} = %s WHERE id = %s",
                (parent, identifier),
            )


@pytest.mark.parametrize(
    ("table", "column"), [("runs", "parent_run_id"), ("tasks", "parent_task_id")]
)
def test_a_parent_cycle_is_a_readable_export_refusal(
    table: str, column: str, pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    _tie_two_rows(source, table, column)
    out = tmp_path / "out"
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(source), out, include_records=True)
    assert str(error.value) == (
        f"the parents of some rows of {table} form a cycle, so an import could not "
        "insert them; repair the rows first"
    )
    assert not out.exists()


def test_pack_refuses_a_parent_cycle(pair: Any, tmp_path: Path) -> None:
    source, _target = pair
    signer = Signer(tmp_path)
    bundle = _bundle(source, tmp_path, signer)

    def tie(rows: list[Any]) -> None:
        rows[0]["parent_run_id"] = rows[1]["id"]
        rows[1]["parent_run_id"] = rows[0]["id"]

    rewrite_rows(bundle, signer, "runs.0001.yaml", tie)
    with pytest.raises(ExportRefused, match="the parents of some rows of runs form"):
        pack_bundle(bundle, tmp_path / "one.tar.gz")
    assert not (tmp_path / "one.tar.gz").exists()


def test_a_deep_fork_chain_over_several_files_round_trips(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    info = seed_records(owner_engine(source.owner), 0)
    alpha = info.projects["alpha"]
    parent: str = alpha.runs[0]
    chain: list[tuple[str, str | None]] = []
    for _ in range(41):
        identifier = make_id("run")
        chain.append((identifier, parent))
        parent = identifier
    _add_runs(source, alpha, chain)
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", 4096)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "deep", include_records=True
    )
    assert len(_record_files(bundle, "runs")) >= 4
    assert _apply(target, bundle, signer).applied is True
    again = tmp_path / "again"
    export_definitions(app_engine(target), again, include_records=True)
    assert _unsigned_tree(bundle) == read_tree(again)


def test_tasks_spread_over_files_against_their_order_round_trip(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    probe = tmp_path / "probe"
    export_definitions(app_engine(source), probe, include_records=True)
    nodes = min(tree_stats([row]).nodes for row in _all_rows(probe, "tasks"))
    # One row to a file: ids ascend with the files, so parents often come later.
    monkeypatch.setattr(records, "RECORD_FILE_NODES", nodes)
    bundle, again, _signer = _round_trip(pair, tmp_path)
    assert len(_record_files(bundle, "tasks")) == len(_all_rows(bundle, "tasks")) > 3
    assert _unsigned_tree(bundle) == read_tree(again)


def _all_rows(bundle: Path, kind: str) -> list[Any]:
    return [
        row
        for path in _record_files(bundle, kind)
        for row in yaml.safe_load(path.read_bytes())
    ]


# --- Lowered file limits --------------------------------------------------------------


def _row_nodes(bundle: Path, kind: str) -> int:
    rows = yaml.safe_load(_record_files(bundle, kind)[0].read_bytes())
    return tree_stats([rows[0]]).nodes - 1


def _round_trip(pair: Any, tmp_path: Path, seed: int = 0) -> tuple[Path, Path, Signer]:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "limited", include_records=True
    )
    _apply(target, bundle, signer)
    again = tmp_path / "again"
    export_definitions(app_engine(target), again, include_records=True)
    return bundle, again, signer


def test_a_kind_that_needs_three_files_round_trips_byte_identically(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    probe = tmp_path / "probe"
    export_definitions(app_engine(source), probe, include_records=True)
    total = sum(_count_rows(probe, "run_events"))
    assert total == 12
    nodes = _row_nodes(probe, "run_events")
    monkeypatch.setattr(records, "RECORD_FILE_NODES", 1 + 5 * nodes)
    bundle, again, _signer = _round_trip(pair, tmp_path)
    assert _count_rows(bundle, "run_events") == [5, 5, 2]
    assert [path.name for path in _record_files(bundle, "run_events")] == [
        "run_events.0001.yaml",
        "run_events.0002.yaml",
        "run_events.0003.yaml",
    ]
    assert _unsigned_tree(bundle) == read_tree(again)


def test_a_row_exactly_at_the_node_limit_stays_and_one_past_it_moves(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    probe = tmp_path / "probe"
    export_definitions(app_engine(source), probe, include_records=True)
    nodes = _row_nodes(probe, "run_events")
    monkeypatch.setattr(records, "RECORD_FILE_NODES", 1 + 4 * nodes)
    exact = tmp_path / "exact"
    export_definitions(app_engine(source), exact, include_records=True)
    assert _count_rows(exact, "run_events") == [4, 4, 4]
    monkeypatch.setattr(records, "RECORD_FILE_NODES", 4 * nodes)
    past = tmp_path / "past"
    export_definitions(app_engine(source), past, include_records=True)
    assert _count_rows(past, "run_events") == [3, 3, 3, 3]


def test_a_row_exactly_at_the_byte_limit_stays_and_one_past_it_moves(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    probe = tmp_path / "probe"
    export_definitions(app_engine(source), probe, include_records=True)
    data = _record_files(probe, "run_events")[0].read_bytes()
    chunks = [chunk for chunk in re.split(rb"(?m)^(?=  - id:)", data) if chunk]
    assert len(chunks) == 12
    four = sum(len(chunk) for chunk in chunks[:4])
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", four)
    exact = tmp_path / "exact"
    export_definitions(app_engine(source), exact, include_records=True)
    assert _count_rows(exact, "run_events")[0] == 4
    assert len(_record_files(exact, "run_events")[0].read_bytes()) == four
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", four - 1)
    past = tmp_path / "past"
    export_definitions(app_engine(source), past, include_records=True)
    assert _count_rows(past, "run_events")[0] == 3


def test_a_row_larger_than_the_limit_goes_alone_in_its_file(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", 10)
    out = tmp_path / "out"
    export_definitions(app_engine(source), out, include_records=True)
    assert _count_rows(out, "run_events") == [1] * 12


def test_a_row_larger_than_a_bundle_file_can_hold_is_refused_naming_pg_dump(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    monkeypatch.setattr(
        exporter, "RECORDS_CAPS", Caps(2000, 1 << 30, max_file_bytes=300)
    )
    out = tmp_path / "out"
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(source), out, include_records=True)
    assert str(error.value) == (
        "a row of tasks is larger than one bundle file can hold; use pg_dump to "
        "copy a database of this size"
    )
    assert not out.exists()


def test_a_bundle_with_too_many_files_is_refused_naming_pg_dump(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    monkeypatch.setattr(exporter, "RECORDS_CAPS", Caps(60, 1 << 30))
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", 10)
    out = tmp_path / "out"
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(source), out, include_records=True)
    assert str(error.value) == (
        "the records are larger than one bundle can hold; use pg_dump to copy a "
        "database of this size"
    )
    assert not out.exists()


def _add_events(env: Any, run_id: str, owner: str, project: str, count: int) -> None:
    # A record file is limited in bytes, but the YAML reader steps one character at a
    # time, which tracemalloc makes slow. A long text of characters that take four
    # bytes in UTF-8 fills a file with few steps: 4,700 bytes, about 19 rows to 96 KiB.
    # Uses audit_events because its free-form details column accepts arbitrary text.
    payload = "\N{GRINNING FACE}" * 1175
    rows = [
        {
            "id": make_id("audit"),
            "owner_id": owner,
            "project_id": project,
            "run_id": run_id,
            "event_type": "bulk",
            "actor_kind": "system",
            "surface": "api",
            "details": {"text": payload, "n": number},
        }
        for number in range(count)
    ]
    with owner_engine(env).begin() as connection:
        connection.execute(insert(Base.metadata.tables["audit_events"]), rows)


def _peak(target: DbEnv, bundle: Path, signer: Signer, *, apply: bool = False) -> int:
    gc.collect()
    engine = app_engine(target)
    tracemalloc.start()
    try:
        if apply:
            import_bundle(
                engine,
                bundle,
                apply=True,
                actor=ACTOR,
                trusted_keys=signer.trusted,
                allow_role_grants=True,
            )
        else:
            import_bundle(
                engine,
                bundle,
                actor=ACTOR,
                trusted_keys=signer.trusted,
            )
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
        engine.dispose()


def test_peak_memory_does_not_grow_with_the_number_of_files(
    pg_server: Any,
    _migrated_template: Any,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(records, "RECORD_FILE_BYTES", 96 * 1024)
    signer = Signer(tmp_path)
    peaks: dict[int, int] = {}
    applied: dict[int, int] = {}
    sizes: dict[int, int] = {}
    with clones(pg_server, _migrated_template, 5) as (
        small,
        large,
        empty,
        empty_small,
        empty_large,
    ):
        for name, env, count, into in (
            ("small", small, 40, empty_small),
            ("large", large, 400, empty_large),
        ):
            info = seed_records(owner_engine(env.owner), 0)
            alpha = info.projects["alpha"]
            _add_events(env.owner, alpha.runs[0], alpha.owner, alpha.project, count)
            bundle = export_signed(
                app_engine(env), signer, tmp_path / name, include_records=True
            )
            files = len(_record_files(bundle, "audit_events"))
            sizes[files] = len(_record_files(bundle, "audit_events")[0].read_bytes())
            peaks[files] = _peak(empty, bundle, signer)
            # Both passes and the inserts, into a database of its own.
            applied[files] = _peak(into, bundle, signer, apply=True)
            assert scalar(into.owner, "SELECT count(*) FROM audit_events") > count
    few, many = sorted(peaks)
    assert few <= 4 and many >= 20, (few, many)
    # Twenty files cost no more than three more files' worth over three files.
    assert peaks[many] - peaks[few] < 3 * max(sizes.values())
    # An apply holds one file's rows and their insert batch at a time, so its peak
    # grows with the file size and not with the number of files.
    assert applied[many] - applied[few] < APPLY_GROWTH_FILES * max(sizes.values())


# --- Purge regression -----------------------------------------------------------------


def test_the_purge_leaves_nothing_of_a_project_but_its_audit_trail(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    info = seed_records(owner_engine(source.owner), 0)
    alpha, beta = info.projects["alpha"].project, info.projects["beta"].project
    project_tables = [
        name for name, table in Base.metadata.tables.items() if "project_id" in table.c
    ]
    assert project_tables
    for name in project_tables:
        assert scalar(
            source.owner, f"SELECT count(*) FROM {name} WHERE project_id = '{alpha}'"
        ), name
    others = {
        name: scalar(
            source.owner, f"SELECT count(*) FROM {name} WHERE project_id = '{beta}'"
        )
        for name in project_tables
    }
    with connect(source.owner) as connection:
        run_sql(
            connection,
            "UPDATE projects SET state = 'archived', archived_at = now() WHERE id = %s",
            (alpha,),
        )
        run_sql(
            connection,
            "SELECT public.agent_director_purge_project(%s, %s, %s)",
            (alpha, "regression", make_id("audit")),
        )
    for name in project_tables:
        if name in ("audit_events", "outside_actions"):
            continue
        assert (
            scalar(
                source.owner,
                f"SELECT count(*) FROM {name} WHERE project_id = '{alpha}'",
            )
            == 0
        ), name
    assert (
        scalar(source.owner, f"SELECT count(*) FROM projects WHERE id = '{alpha}'") == 0
    )
    for kept in ("audit_events", "outside_actions"):
        assert (
            scalar(
                source.owner,
                f"SELECT count(*) FROM {kept} WHERE project_id = '{alpha}'",
            )
            > 0
        ), kept
    for name in project_tables:
        assert (
            scalar(
                source.owner,
                f"SELECT count(*) FROM {name} WHERE project_id = '{beta}'",
            )
            == others[name]
        ), name


def test_a_purge_row_that_outlives_its_project_is_exported_and_restored(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    info = seed_records(owner_engine(source.owner), 0)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "one", include_records=True
    )
    purge = [
        row
        for path in _record_files(bundle, "audit_events")
        for row in yaml.safe_load(path.read_bytes())
        if row["event_type"] == "db.purge_project"
    ]
    assert [row["project_id"] for row in purge] == [info.purged_project]
    assert purge[0]["details"]
    _apply(target, bundle, signer)
    assert (
        scalar(
            target.owner,
            f"SELECT count(*) FROM audit_events WHERE project_id = '{info.purged_project}'",
        )
        == 1
    )
    restored = scalar(
        target.owner,
        "SELECT details::text FROM audit_events "
        f"WHERE project_id = '{info.purged_project}'",
    )
    assert PURGE_REASON in restored


# --- Export options -------------------------------------------------------------------


def test_include_records_is_refused_with_either_narrowing_option(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    engine = app_engine(source)
    with pytest.raises(ExportRefused) as error:
        export_definitions(
            engine, tmp_path / "a", include_records=True, references_only_users=True
        )
    expected = (
        "--include-records cannot be combined with --references-only-users or "
        "--kinds: a records bundle is whole"
    )
    assert str(error.value) == expected
    with pytest.raises(ExportRefused) as error:
        export_definitions(
            engine, tmp_path / "b", include_records=True, kinds=["agents"]
        )
    assert str(error.value) == expected
    assert not (tmp_path / "a").exists()
    assert not (tmp_path / "b").exists()


def test_a_refused_records_export_leaves_no_directory(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    with pytest.raises(ExportRefused):
        export_definitions(
            owner_engine(source.owner), tmp_path / "out", include_records=True
        )
    assert not (tmp_path / "out").exists()


def test_export_records_files_are_private(pair: Any, tmp_path: Path) -> None:
    import stat

    source, _target = pair
    seed_records(owner_engine(source.owner), 0)
    out = tmp_path / "out"
    export_definitions(app_engine(source), out, include_records=True)
    assert stat.S_IMODE(out.stat().st_mode) == 0o700
    assert {stat.S_IMODE(path.stat().st_mode) for path in out.iterdir()} == {0o600}

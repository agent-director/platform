"""The definitions export and import: registry coverage and the byte-identical round trip."""

import os
import re
import stat
from pathlib import Path
from typing import Any

import pytest
import yaml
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
from fixtures.seed_definitions import seed_definitions
from sqlalchemy import MetaData, text

from agent_director_db import models  # noqa: F401  (registers every table)
from agent_director_db.base import Base
from agent_director_db.ids import make_id
from agent_director_db.locks import (
    LockTimeout,
    acquire_migration_lock,
    acquire_migration_shared_lock,
)
from agent_director_db.yamlio import ImportRejectCode, ImportRejected
from agent_director_db.yamlio import export as export_module
from agent_director_db.yamlio.errors import OUTPUT_EXISTS_MESSAGE, ExportRefused
from agent_director_db.yamlio.export import export_definitions, pack_bundle
from agent_director_db.yamlio.import_ import import_bundle
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    DEFINITIONS_SCOPE,
    NOT_EXPORTED,
    RECORD_KINDS,
    RECORD_PENDING,
    ChildKind,
    ExportKind,
    Scope,
    allowlist,
    excluded_columns,
    registered_tables,
)

ACTOR = "tests@host"
SEEDS = (0, 1, 2, 3, 4)
UNEXPORTED_SENTINEL = "SENTINEL-NOT-EXPORTED-" + "9f3c"


def uncovered_tables(metadata: MetaData) -> set[str]:
    """The tables of ``metadata`` that no kind, nested child or list covers."""
    covered = registered_tables() | RECORD_PENDING | set(NOT_EXPORTED)
    return set(metadata.tables) - covered


def kind_and_children() -> list[ExportKind | ChildKind]:
    """Every definition and record kind, each followed by its nested children."""
    items: list[ExportKind | ChildKind] = []
    for kind in (*DEFINITION_KINDS, *RECORD_KINDS):
        items.append(kind)
        items.extend(kind.children)
    return items


# --- Registry self-tests --------------------------------------------------------------


def test_every_table_is_registered_pending_or_not_exported() -> None:
    assert uncovered_tables(Base.metadata) == set()


def test_no_record_table_is_left_pending_and_every_exclusion_has_a_reason() -> None:
    assert RECORD_PENDING == frozenset()
    assert all(NOT_EXPORTED.values()), "a table is not exported without a reason"
    record_tables = {kind.table for kind in RECORD_KINDS}
    record_tables |= {child.table for kind in RECORD_KINDS for child in kind.children}
    assert record_tables <= registered_tables()
    assert record_tables.isdisjoint(kind.table for kind in DEFINITION_KINDS)


def test_every_table_with_a_project_is_a_registered_kind() -> None:
    """A table that carries a ``project_id`` holds project data: it must be exported,
    in one scope or the other, or listed as not exported with a reason."""
    projected = {
        name for name, table in Base.metadata.tables.items() if "project_id" in table.c
    }
    assert projected <= registered_tables() | set(NOT_EXPORTED)


def test_every_table_but_users_is_owned_by_a_user() -> None:
    """The records import locks ``users`` to keep writers out of an empty database;
    that holds only while no row can exist without a user, so every other table
    has an ``owner_id`` that references ``users.id``."""
    for name, table in Base.metadata.tables.items():
        if name == "users":
            continue
        owner = table.c.get("owner_id")
        assert owner is not None, f"{name} has no owner_id"
        targets = {fk.column.table.name for fk in owner.foreign_keys}
        assert "users" in targets, name


def test_record_kinds_load_after_what_they_reference() -> None:
    """Each record kind's foreign keys to other record tables point at a table that
    loads earlier (or, for tasks and runs, at the kind itself)."""
    position = {kind.table: number for number, kind in enumerate(RECORD_KINDS)}
    for kind in RECORD_KINDS:
        for column in kind.model.__table__.columns:
            for key in column.foreign_keys:
                target = key.column.table.name
                if target in position and target != kind.table:
                    assert position[target] < position[kind.table], (kind.table, target)
        if kind.self_reference is not None:
            assert kind.self_reference in kind.model.__table__.c


def test_a_table_added_to_the_metadata_fails_the_coverage_test() -> None:
    copy = MetaData()
    for table in Base.metadata.tables.values():
        table.to_metadata(copy)
    from sqlalchemy import Column, Integer, Table

    Table("a_table_nobody_registered", copy, Column("id", Integer, primary_key=True))
    assert uncovered_tables(copy) == {"a_table_nobody_registered"}


def test_the_lists_do_not_overlap_the_registered_tables() -> None:
    assert not (registered_tables() & RECORD_PENDING)
    assert not (registered_tables() & set(NOT_EXPORTED))
    assert not (RECORD_PENDING & set(NOT_EXPORTED))
    assert (RECORD_PENDING | registered_tables()) <= set(Base.metadata.tables)


@pytest.mark.parametrize(
    "item", kind_and_children(), ids=lambda i: getattr(i, "name", None) or i.table
)
def unaccounted_columns(
    item: ExportKind | ChildKind, scope: Scope, columns: set[str] | None = None
) -> set[str]:
    """The columns that are neither written nor excluded in ``scope``."""
    actual = columns or {column.name for column in item.model.__table__.columns}
    written = {col.column for col in allowlist(item, scope)}
    excluded = excluded_columns(item, scope)
    assert not (written & set(excluded)), "a column is both written and excluded"
    assert all(reason for reason in excluded.values())
    return actual - written - set(excluded)


@pytest.mark.parametrize(
    "item",
    kind_and_children(),
    ids=lambda i: getattr(i, "name", None) or i.table,
)
def test_every_column_is_exported_or_excluded_with_a_reason(
    item: ExportKind | ChildKind,
) -> None:
    actual = {column.name for column in item.model.__table__.columns}
    for scope in ("definitions", "definitions+records"):
        assert unaccounted_columns(item, scope) == set()
        written = {col.column for col in allowlist(item, scope)}
        assert written <= actual, "an exported column the table does not have"


def test_a_column_added_to_a_table_fails_the_column_self_test() -> None:
    item = kind_and_children()[0]
    actual = {column.name for column in item.model.__table__.columns}
    assert unaccounted_columns(item, "definitions", actual | {"throwaway"}) == {
        "throwaway"
    }


@pytest.mark.parametrize(
    "item",
    [i for i in kind_and_children() if i.schema is not None],
    ids=lambda i: getattr(i, "name", None) or i.table,
)
def test_the_bundle_model_has_exactly_the_exported_fields(
    item: ExportKind | ChildKind,
) -> None:
    """Every kind and every nested child: a model field the exporter drops, or an
    exported column the model lacks, fails here."""
    assert item.schema is not None
    fields = {field.alias or name for name, field in item.schema.model_fields.items()}
    written = {col.bundle for col in allowlist(item, DEFINITIONS_SCOPE)}
    if isinstance(item, ExportKind):
        written |= {child.field for child in item.children}
        # ``id`` is compared on its own: a record-scope id is optional in the model.
        assert ("id" in fields) == (item.id_policy != "never")
    assert fields - {"id"} == written - {"id"}


def test_foreign_key_columns_name_their_target_table() -> None:
    for item in kind_and_children():
        table = item.model.__table__
        for col in allowlist(item, DEFINITIONS_SCOPE):
            foreign = table.columns[col.column].foreign_keys
            if col.render in {"slug", "login", "credential", "credential_ref"}:
                assert col.target is not None or foreign, col
            if col.target is not None and foreign:
                assert col.target in {fk.column.table.name for fk in foreign}, col


def test_binding_kinds_follow_the_binding_entities() -> None:
    from agent_director_db.models.bindings import BINDING_ENTITIES

    names = {kind.name for kind in DEFINITION_KINDS}
    assert {cls.__tablename__ for cls in BINDING_ENTITIES.values()} <= names


# --- Byte identity --------------------------------------------------------------------


@pytest.mark.parametrize("seed", SEEDS)
def test_export_import_export_is_byte_identical(
    seed: int, pg_server: Any, _migrated_template: Any, tmp_path: Path
) -> None:
    with clones(pg_server, _migrated_template, 2) as (source, target):
        seed_definitions(owner_engine(source.owner), seed)
        signer = Signer(tmp_path)
        first = export_signed(app_engine(source), signer, tmp_path / "one")
        report = import_bundle(
            app_engine(target),
            first,
            apply=True,
            allow_role_grants=True,
            actor=ACTOR,
            trusted_keys=signer.trusted,
        )
        assert report.applied is True
        second = tmp_path / "two"
        export_definitions(app_engine(target), second)
        a, b = read_tree(first), read_tree(second)
        a.pop("manifest.yaml.sig")
        assert a == b


def test_the_export_does_not_depend_on_physical_row_order(
    pg_server: Any, _migrated_template: Any, tmp_path: Path
) -> None:
    with clones(pg_server, _migrated_template, 2) as (one, two):
        seed_definitions(owner_engine(one.owner), 11)
        seed_definitions(owner_engine(two.owner), 23)
        export_definitions(app_engine(one), tmp_path / "a")
        export_definitions(app_engine(two), tmp_path / "b")
        a, b = read_tree(tmp_path / "a"), read_tree(tmp_path / "b")
        for name in a:
            if name in {"manifest.yaml", "credentials.yaml", "outside_accounts.yaml"}:
                continue
            # created_at / updated_at differ between two seedings; compare the rest
            assert re.sub(rb'_at: "[^"]*"', b"", a[name]) == re.sub(
                rb'_at: "[^"]*"', b"", b[name]
            ), name


def test_pack_twice_gives_identical_bytes_and_round_trips(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 3)
    signer = Signer(tmp_path)
    bundle = export_signed(app_engine(source), signer, tmp_path / "dir")
    pack_bundle(bundle, tmp_path / "one.tar.gz")
    pack_bundle(bundle, tmp_path / "two.tar.gz")
    assert (tmp_path / "one.tar.gz").read_bytes() == (
        tmp_path / "two.tar.gz"
    ).read_bytes()
    report = import_bundle(
        app_engine(target),
        tmp_path / "one.tar.gz",
        apply=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    assert report.applied is True
    export_definitions(app_engine(target), tmp_path / "again")
    first = read_tree(bundle)
    first.pop("manifest.yaml.sig")
    assert first == read_tree(tmp_path / "again")


def _packable(pair: Any, tmp_path: Path) -> Path:
    source, _target = pair
    seed_definitions(owner_engine(source.owner), 3)
    return export_signed(app_engine(source), Signer(tmp_path), tmp_path / "dir")


def test_pack_refuses_a_source_that_is_not_a_directory_with_export_refused(
    pair: Any, tmp_path: Path
) -> None:
    archive = tmp_path / "first.tar.gz"
    pack_bundle(_packable(pair, tmp_path), archive)
    with pytest.raises(ExportRefused) as error:
        pack_bundle(archive, tmp_path / "second.tar.gz")
    assert str(error.value) == "pack: the source is not a directory"
    assert not (tmp_path / "second.tar.gz").exists()


def test_pack_refuses_an_unlisted_file_with_export_refused(
    pair: Any, tmp_path: Path
) -> None:
    bundle = _packable(pair, tmp_path)
    (bundle / "extra.yaml").write_bytes(b"[]\n")
    with pytest.raises(ExportRefused) as error:
        pack_bundle(bundle, tmp_path / "out.tar.gz")
    assert str(error.value) == "pack: a file is not listed in the manifest"
    assert not (tmp_path / "out.tar.gz").exists()


def test_pack_refuses_a_changed_file_with_export_refused(
    pair: Any, tmp_path: Path
) -> None:
    bundle = _packable(pair, tmp_path)
    (bundle / "blocks.yaml").write_bytes(b"[]\n")
    with pytest.raises(ExportRefused) as error:
        pack_bundle(bundle, tmp_path / "out.tar.gz")
    assert str(error.value) == "sha256 mismatch: blocks.yaml"
    assert not (tmp_path / "out.tar.gz").exists()


def test_pack_refuses_an_existing_output_with_the_shared_message(
    pair: Any, tmp_path: Path
) -> None:
    bundle = _packable(pair, tmp_path)
    taken = tmp_path / "taken.tar.gz"
    taken.write_bytes(b"keep")
    with pytest.raises(ExportRefused) as error:
        pack_bundle(bundle, taken)
    assert str(error.value) == OUTPUT_EXISTS_MESSAGE == "the output file already exists"
    assert taken.read_bytes() == b"keep"


def test_imported_rows_carry_import_provenance_and_one_batch(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    bundle = export_signed(app_engine(source), signer, tmp_path / "one")
    import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    with owner_engine(target.owner).connect() as connection:
        for kind in DEFINITION_KINDS:
            table = kind.model.__tablename__
            rows = connection.execute(
                text(
                    f"SELECT count(*) AS total, "
                    f"count(*) FILTER (WHERE origin = 'import') AS imported, "
                    f"count(DISTINCT import_batch_id) AS batches FROM {table}"
                )
            ).one()
            assert rows.total == rows.imported, table
            assert rows.batches <= 1, table
    with owner_engine(source.owner).connect() as connection:
        native = connection.execute(
            text("SELECT count(*) FROM agents WHERE origin = 'import'")
        ).scalar_one()
        assert native == 0


# --- What a bundle must never carry ---------------------------------------------------


def test_no_secret_shaped_text_reaches_a_bundle(pair: Any, tmp_path: Path) -> None:
    source, _target = pair
    seed_definitions(owner_engine(source.owner), 0)
    bundle = tmp_path / "one"
    export_definitions(app_engine(source), bundle)
    blob = b"".join(read_tree(bundle).values()).decode("utf-8")
    for needle in (
        "postgresql://",
        "PGPASSWORD",
        "AKIA",
        "BEGIN PRIVATE",
        "secret_key",
    ):
        assert needle not in blob
    credentials = yaml.safe_load((bundle / "credentials.yaml").read_bytes())
    assert credentials
    for row in credentials:
        assert set(row) == {
            "id",
            "owner",
            "project",
            "slug",
            "scope",
            "credential_type",
            "integration",
            "account",
            "rotated_at",
            "revoked_at",
            "created_at",
            "updated_at",
            "version",
        }


def test_every_exported_row_validates_against_its_own_model(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    seed_definitions(owner_engine(source.owner), 2)
    export_definitions(app_engine(source), tmp_path / "one")
    from agent_director_db.yamlio.schemas import validate_rows

    for kind in DEFINITION_KINDS:
        rows = yaml.safe_load((tmp_path / "one" / f"{kind.name}.yaml").read_bytes())
        assert rows, f"the seed has no {kind.name} row"
        validated = list(validate_rows(kind.name, kind.schema, rows))
        assert len(validated) == len(rows)


# --- Rejections at the bundle boundary ------------------------------------------------


def _signed(pair_env: Any, tmp_path: Path) -> tuple[Path, Signer]:
    source, _target = pair_env
    seed_definitions(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    return export_signed(app_engine(source), signer, tmp_path / "bundle"), signer


def _dry(target: Any, bundle: Path, signer: Signer, **options: Any) -> Any:
    return import_bundle(
        app_engine(target),
        bundle,
        actor=ACTOR,
        trusted_keys=signer.trusted,
        **options,
    )


def _message(error: pytest.ExceptionInfo[ImportRejected]) -> str:
    return str(error.value)


def test_an_id_on_an_agent_is_rejected(pair: Any, tmp_path: Path) -> None:
    bundle, signer = _signed(pair, tmp_path)
    identifier = make_id("agent")
    rewrite_rows(
        bundle, signer, "agents.yaml", lambda rows: rows[0].update(id=identifier)
    )
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID
    assert _message(error) == "agents[0]: id is not allowed in the definitions scope"


def test_a_malformed_id_on_an_agent_is_rejected_without_echoing_it(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)
    rewrite_rows(
        bundle,
        signer,
        "agents.yaml",
        lambda rows: rows[0].update(id=UNEXPORTED_SENTINEL),
    )
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert _message(error) == (
        "agents[0]: id: a string does not match the required pattern "
        "(string_pattern_mismatch)"
    )


def test_a_credential_without_an_id_is_rejected(pair: Any, tmp_path: Path) -> None:
    bundle, signer = _signed(pair, tmp_path)
    rewrite_rows(bundle, signer, "credentials.yaml", lambda rows: rows[0].pop("id"))
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID


def test_a_credential_id_with_the_wrong_prefix_is_rejected(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)
    rewrite_rows(
        bundle,
        signer,
        "credentials.yaml",
        lambda rows: rows[0].update(id="agent-" + "0" * 24),
    )
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID
    assert "agent-" not in _message(error)


@pytest.mark.parametrize("key", ["origin", "import_batch_id", "imported_at"])
def test_provenance_keys_are_rejected(key: str, pair: Any, tmp_path: Path) -> None:
    bundle, signer = _signed(pair, tmp_path)
    rewrite_rows(bundle, signer, "agents.yaml", lambda rows: rows[0].update({key: "x"}))
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID


def test_provenance_keys_are_rejected_inside_a_nested_row(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)

    def edit(rows: list[Any]) -> None:
        target = next(row for row in rows if row["revisions"])
        target["revisions"][0]["origin"] = "import"

    rewrite_rows(bundle, signer, "openappa_policies.yaml", edit)
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID


def test_an_unknown_key_is_rejected_without_echoing_it(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)
    rewrite_rows(
        bundle,
        signer,
        "agents.yaml",
        lambda rows: rows[0].update({UNEXPORTED_SENTINEL: "x"}),
    )
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert UNEXPORTED_SENTINEL not in _message(error)


def test_the_python_keyword_alias_is_not_accepted_as_a_field_name(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)
    text_ = (bundle / "workflows.yaml").read_text(encoding="utf-8")
    assert "from:" in text_
    rewritten = text_.replace("from:", "from_:")
    rewrite_bytes(bundle, signer, "workflows.yaml", rewritten.encode("utf-8"))
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert error.value.code is ImportRejectCode.INVALID


@pytest.mark.parametrize(
    "escape", ['"\\u0000"', '"\\ud800"'], ids=["nul", "lone-surrogate"]
)
def test_nul_and_lone_surrogates_are_rejected_in_dry_run_and_apply(
    escape: str, pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)
    data = (bundle / "users.yaml").read_bytes()
    marker = b'display_name: "Alice \xc3\x84"'
    assert marker in data
    rewrite_bytes(
        bundle,
        signer,
        "users.yaml",
        data.replace(marker, b"display_name: " + escape.encode()),
    )
    for apply in (False, True):
        with pytest.raises(ImportRejected) as error:
            _dry(pair[1], bundle, signer, apply=apply, allow_role_grants=True)
        assert error.value.code is ImportRejectCode.INVALID


def test_a_secret_shaped_config_key_is_rejected(pair: Any, tmp_path: Path) -> None:
    bundle, signer = _signed(pair, tmp_path)
    secret = "SENTINEL-" + "value-" + "1234"

    def edit(rows: list[Any]) -> None:
        for row in rows:
            if row.get("config"):
                row["config"] = {"api_key": secret}
                return
        raise AssertionError("no integration binding with a config")

    rewrite_rows(bundle, signer, "project_integration_bindings.yaml", edit)
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert secret not in _message(error)


def test_two_tool_bindings_of_a_project_cannot_share_a_name(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)

    def edit(rows: list[Any]) -> None:
        (row,) = [row for row in rows if row["name"] == "local-stdio"]
        row["name"] = "gh-http"

    rewrite_rows(bundle, signer, "project_integration_bindings.yaml", edit)
    with pytest.raises(ImportRejected) as error:
        _dry(pair[1], bundle, signer)
    assert _message(error) == (
        "project_integration_bindings[3]: the natural key repeats an earlier row"
    )


def test_an_export_writes_the_long_form_and_an_import_reads_both(
    pair: Any, tmp_path: Path
) -> None:
    bundle, signer = _signed(pair, tmp_path)
    written: list[Any] = []

    def edit(rows: list[Any]) -> None:
        (row,) = [row for row in rows if row["slug"] == "ask"]
        written.extend(row["integrations"])
        row["integrations"] = ["gh-http", row["integrations"][0]]

    rewrite_rows(bundle, signer, "blocks.yaml", edit)
    assert written == [
        {"name": "a-tracker", "integration": "gh-http", "access": "change"},
        {"name": "gh-http", "integration": "gh-http", "access": "read"},
        {"name": "local-stdio", "integration": "local-stdio", "access": "read"},
    ]
    _dry(pair[1], bundle, signer, apply=True, allow_role_grants=True)
    export_definitions(app_engine(pair[1]), tmp_path / "again", kinds=["blocks"])
    rows = yaml.safe_load((tmp_path / "again" / "blocks.yaml").read_bytes())
    (block,) = [row for row in rows if row["slug"] == "ask"]
    assert block["integrations"] == written[:2]


# --- Export options and output hygiene -----------------------------------------------


def test_export_refuses_an_unknown_kind(pair: Any, tmp_path: Path) -> None:
    with pytest.raises(ExportRefused):
        export_definitions(app_engine(pair[0]), tmp_path / "out", kinds=["nope"])


def test_export_refuses_a_non_empty_output_directory(pair: Any, tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep").write_text("x", encoding="utf-8")
    with pytest.raises(ExportRefused):
        export_definitions(app_engine(pair[0]), out)
    assert [path.name for path in out.iterdir()] == ["keep"]


def test_export_refuses_the_database_owner(pair: Any, tmp_path: Path) -> None:
    with pytest.raises(ExportRefused) as error:
        export_definitions(owner_engine(pair[0].owner), tmp_path / "out")
    assert str(error.value) == (
        "principal: the connected role owns the database or is a member of the "
        "owner role"
    )
    assert not (tmp_path / "out").exists()


def test_export_refuses_an_unmigrated_database(fresh_db: Any, tmp_path: Path) -> None:
    with pytest.raises(ExportRefused) as error:
        export_definitions(app_engine(fresh_db), tmp_path / "out")
    assert str(error.value) == "the database is not at the schema head"
    assert not (tmp_path / "out").exists()


def test_export_times_out_on_a_held_migration_lock_and_writes_nothing(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    holder = owner_engine(source.owner)
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as held:
        acquire_migration_lock(held, timeout_s=5)
        with pytest.raises(LockTimeout) as error:
            export_definitions(app_engine(source), tmp_path / "out", lock_timeout_s=0.3)
    holder.dispose()
    assert type(error.value) is LockTimeout
    assert str(error.value) == "timed out waiting for the migration lock"
    assert not (tmp_path / "out").exists()


def test_export_shares_the_migration_lock_with_other_readers(
    pair: Any, tmp_path: Path
) -> None:
    source, _target = pair
    holder = owner_engine(source.owner)
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as other:
        acquire_migration_shared_lock(other, timeout_s=5)
        export_definitions(app_engine(source), tmp_path / "out", lock_timeout_s=0.3)
    holder.dispose()
    assert (tmp_path / "out" / "manifest.yaml").is_file()


def test_export_holds_the_lock_while_it_runs_and_releases_it_after(
    pair: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    seed_definitions(owner_engine(source.owner), 1)
    holder = owner_engine(source.owner)
    outcomes: list[str] = []
    real = export_module._render_files

    def render_while_a_migration_waits(*args: Any, **kwargs: Any) -> Any:
        with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as other:
            try:
                acquire_migration_lock(other, timeout_s=0.2)
            except LockTimeout:
                outcomes.append("held")
            else:
                outcomes.append("free")
        return real(*args, **kwargs)

    monkeypatch.setattr(export_module, "_render_files", render_while_a_migration_waits)
    exporter = app_engine(source)
    export_definitions(exporter, tmp_path / "out")
    assert outcomes == ["held"]
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as after:
        acquire_migration_lock(after, timeout_s=0.2)
    holder.dispose()
    exporter.dispose()


def test_export_writes_private_files_in_a_private_directory(
    pair: Any, tmp_path: Path
) -> None:
    seed_definitions(owner_engine(pair[0].owner), 0)
    out = tmp_path / "out"
    export_definitions(app_engine(pair[0]), out)
    assert stat.S_IMODE(out.stat().st_mode) == 0o700
    assert {stat.S_IMODE(p.stat().st_mode) for p in out.iterdir()} == {0o600}


def test_export_does_not_follow_a_planted_symlink(pair: Any, tmp_path: Path) -> None:
    out = tmp_path / "out"
    out.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("keep", encoding="utf-8")
    os.symlink(elsewhere, out / "agents.yaml")
    with pytest.raises(ExportRefused):
        export_definitions(app_engine(pair[0]), out)
    assert elsewhere.read_text(encoding="utf-8") == "keep"


def test_references_only_users_writes_empty_user_files(
    pair: Any, tmp_path: Path
) -> None:
    seed_definitions(owner_engine(pair[0].owner), 0)
    out = tmp_path / "out"
    export_definitions(app_engine(pair[0]), out, references_only_users=True)
    assert yaml.safe_load((out / "users.yaml").read_bytes()) == []
    assert yaml.safe_load((out / "user_identities.yaml").read_bytes()) == []
    assert yaml.safe_load((out / "agents.yaml").read_bytes())
    manifest = yaml.safe_load((out / "manifest.yaml").read_bytes())
    assert manifest["references_only_users"] is True


def test_kinds_narrows_the_export_and_the_manifest_records_it(
    pair: Any, tmp_path: Path
) -> None:
    seed_definitions(owner_engine(pair[0].owner), 0)
    out = tmp_path / "out"
    export_definitions(app_engine(pair[0]), out, kinds=["users", "agents"])
    assert yaml.safe_load((out / "users.yaml").read_bytes())
    assert yaml.safe_load((out / "agents.yaml").read_bytes())
    assert yaml.safe_load((out / "blocks.yaml").read_bytes()) == []
    manifest = yaml.safe_load((out / "manifest.yaml").read_bytes())
    assert sorted(manifest["kinds"]) == ["agents", "users"]


def test_a_users_only_bundle_writes_an_audit_row_for_each_user_with_a_grant(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    seed_definitions(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    out = tmp_path / "out"
    export_definitions(app_engine(source), out, kinds=["users"])
    signer.sign_directory(out)
    report = import_bundle(
        app_engine(target),
        out,
        apply=True,
        allow_role_grants=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    assert report.applied is True
    with owner_engine(target.owner).connect() as connection:
        rows = connection.execute(
            text(
                "SELECT u.login FROM audit_events a JOIN users u ON u.id = a.owner_id "
                "WHERE a.event_type = 'db.import' ORDER BY u.login"
            )
        ).scalars()
        assert list(rows) == ["alice", "carol", "glass"]


def test_a_bundle_of_plain_users_writes_one_audit_row(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    with owner_engine(source.owner).begin() as connection:
        for login in ("yan", "zoe"):
            connection.execute(
                text("INSERT INTO users (id, login, display_name) VALUES (:i, :l, :l)"),
                {"i": make_id("user"), "l": login},
            )
    signer = Signer(tmp_path)
    bundle = export_signed(app_engine(source), signer, tmp_path / "out")
    import_bundle(
        app_engine(target),
        bundle,
        apply=True,
        actor=ACTOR,
        trusted_keys=signer.trusted,
    )
    with owner_engine(target.owner).connect() as connection:
        rows = connection.execute(
            text(
                "SELECT u.login FROM audit_events a JOIN users u ON u.id = a.owner_id "
                "WHERE a.event_type = 'db.import'"
            )
        ).scalars()
        assert list(rows) == ["yan"]


def test_the_dry_run_reports_counts_and_changes_nothing(
    pair: Any, tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _signed(pair, tmp_path)
    report = _dry(target, bundle, signer)
    assert report.applied is False
    assert report.signature == "valid"
    with owner_engine(source.owner).connect() as connection:
        stored = connection.execute(text("SELECT count(*) FROM agents")).scalar_one()
    assert report.counts["agents"] == stored
    with owner_engine(target.owner).connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM users")).scalar_one() == 0

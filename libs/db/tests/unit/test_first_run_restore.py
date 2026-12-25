"""``director-db first-run-restore``: a records bundle goes into an empty database once."""

import dataclasses
import os
import re
import shutil
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from _import_support import (
    MANIFEST,
    Signer,
    app_engine,
    export_signed,
    owner_engine,
    rewrite_rows,
)
from _migration_support import DbEnv, connect, run_sql, scalar
from fixtures.seed_definitions import seed_definitions
from fixtures.seed_records import seed_records

from agent_director_db import cli, first_run, locks, termination
from agent_director_db.engine import create_sync
from agent_director_db.ids import make_id
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio import load
from agent_director_db.yamlio.errors import ImportRejected
from agent_director_db.yamlio.export import pack_bundle
from agent_director_db.yamlio.guards import non_empty_tables
from agent_director_db.yamlio.load import sha256_hex
from agent_director_db.yamlio.manifest import emit_manifest, parse_manifest

TOKEN = "sk-" + "Q" * 8 + "fr" + "Z" * 12  # synthetic and secret-shaped
WRONG_HASH = "ab" * 32
COUNTED_TABLES = ("users", "projects", "tasks", "runs", "audit_events")
PG_NAMES = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGSSLMODE")


@dataclass
class Prepared:
    source: DbEnv
    target: DbEnv
    signer: Signer
    bundle: Path
    tar: Path
    digest: str


@pytest.fixture
def prepared(pair: tuple[DbEnv, DbEnv], tmp_path: Path) -> Prepared:
    source, target = pair
    seed_records(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "bundle", include_records=True
    )
    tar = tmp_path / "bundle.tar.gz"
    pack_bundle(bundle, tar)
    offline = importer.plan_records_offline(tar, trusted_keys=signer.trusted)
    assert offline.role_grants, "the seed must hold role grants"
    return Prepared(source, target, signer, bundle, tar, offline.role_grants_sha256)


def _use(monkeypatch: pytest.MonkeyPatch, env: Mapping[str, str]) -> None:
    for name in PG_NAMES:
        monkeypatch.setenv(name, env[name])
    monkeypatch.delenv("PGPASSWORD", raising=False)


def _capture_termination(monkeypatch: pytest.MonkeyPatch, log: Path) -> None:
    """Send the termination message to ``log`` instead of ``/dev/termination-log``."""

    def write(line: str) -> None:
        log.write_text(line + "\n", encoding="utf-8")

    monkeypatch.setattr(termination, "write_termination_message", write)


def _manifest_digest(source: Path) -> str:
    """The digest of ``source``'s manifest, or a digest nothing has when it has none."""
    try:
        reader = load.open_bundle(source)
        try:
            return sha256_hex(reader.head()[0])
        finally:
            reader.close()
    except (OSError, ImportRejected):
        return WRONG_HASH


def _restore(
    monkeypatch: pytest.MonkeyPatch,
    env: Mapping[str, str],
    source: Path,
    keys: Path,
    digest: str | None = None,
    manifest: str | None = None,
    root: Path | None = None,
) -> int:
    """Run the command pinned to ``source``'s own manifest unless ``manifest`` says otherwise."""
    _use(monkeypatch, env)
    argv = [
        "first-run-restore",
        "--source",
        str(source),
        "--trusted-keys",
        str(keys),
        "--bundle-manifest-sha256",
        _manifest_digest(source) if manifest is None else manifest,
    ]
    if digest is not None:
        argv += ["--role-grants-sha256", digest]
    if root is not None:
        argv += ["--source-root", str(root)]
    return cli.main(argv)


def _tables(env: Mapping[str, str]) -> list[str]:
    engine = create_sync(env)
    try:
        with engine.connect() as connection:
            return non_empty_tables(connection)
    finally:
        engine.dispose()


def _counts(env: Mapping[str, str]) -> dict[str, int]:
    return {
        name: scalar(env, f"SELECT count(*) FROM {name}") for name in COUNTED_TABLES
    }


def _batches(env: Mapping[str, str]) -> int:
    return scalar(env, "SELECT count(DISTINCT import_batch_id) FROM users")


def _imports(env: Mapping[str, str]) -> int:
    return scalar(
        env, "SELECT count(*) FROM audit_events WHERE event_type = 'db.import'"
    )


def _refused(
    capsys: pytest.CaptureFixture[str], code: int, env: Mapping[str, str], fragment: str
) -> None:
    assert code == 1
    captured = capsys.readouterr()
    assert fragment in captured.err
    assert "outcome=" not in captured.out
    assert _tables(env) == []


def test_an_empty_database_is_restored_once_and_every_later_run_is_skipped(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = prepared.target
    assert _tables(target.app) == []
    first = _restore(
        monkeypatch, target.app, prepared.tar, prepared.signer.trusted, prepared.digest
    )
    assert first == 0
    line = capsys.readouterr().out.strip()
    assert re.fullmatch(
        r"first-run-restore outcome=APPLIED rows=[1-9][0-9]* role_grants=[1-9][0-9]* "
        rf"role_grants_sha256={prepared.digest} "
        rf"manifest_sha256={_manifest_digest(prepared.tar)} signer=SHA256:\S+",
        line,
    ), line
    assert _counts(target.owner) == {
        **_counts(prepared.source.owner),
        "audit_events": _counts(target.owner)["audit_events"],
    }
    assert _counts(target.owner)["users"] > 0
    assert _imports(target.owner) >= 1
    assert _batches(target.owner) == 1
    before = (_counts(target.owner), _imports(target.owner), _batches(target.owner))

    again = _restore(
        monkeypatch, target.app, prepared.tar, prepared.signer.trusted, prepared.digest
    )
    assert again == 0
    skipped = capsys.readouterr().out.strip()
    assert re.fullmatch(
        r"first-run-restore outcome=SKIPPED reason=already_restored "
        r"non_empty_tables=\d+",
        skipped,
    )
    assert (
        _counts(target.owner),
        _imports(target.owner),
        _batches(target.owner),
    ) == before


def test_a_restored_database_is_skipped_without_opening_the_bundle(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = prepared.target
    assert (
        _restore(
            monkeypatch,
            target.app,
            prepared.tar,
            prepared.signer.trusted,
            prepared.digest,
        )
        == 0
    )
    capsys.readouterr()
    users = scalar(target.owner, "SELECT count(*) FROM users")
    imports = _imports(target.owner)
    missing = tmp_path / "nowhere" / "bundle.tar.gz"
    code = _restore(
        monkeypatch,
        target.app,
        missing,
        tmp_path / "no-keys",
        manifest=_manifest_digest(prepared.tar),
    )
    assert code == 0
    assert "outcome=SKIPPED reason=already_restored" in capsys.readouterr().out
    assert scalar(target.owner, "SELECT count(*) FROM users") == users
    assert _imports(target.owner) == imports


def test_a_restored_database_is_skipped_when_the_pin_matches_in_either_case(
    prepared: Prepared,
) -> None:
    pinned = _manifest_digest(prepared.tar)
    assert (
        first_run.restore_if_empty(
            prepared.target.app,
            prepared.tar,
            prepared.signer.trusted,
            pinned,
            prepared.digest,
        ).outcome
        is first_run.Outcome.APPLIED
    )
    stored = scalar(
        prepared.target.owner,
        "SELECT details ->> 'manifest_sha256' FROM audit_events "
        "WHERE event_type = 'db.import' LIMIT 1",
    )
    assert stored == pinned
    for spelling in (pinned, pinned.upper()):
        skipped = first_run.restore_if_empty(
            prepared.target.app,
            prepared.tar,
            prepared.signer.trusted,
            spelling,
        )
        assert skipped.outcome is first_run.Outcome.SKIPPED


def test_a_restored_database_is_refused_when_the_pin_names_another_bundle(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = prepared.target
    assert (
        _restore(
            monkeypatch,
            target.app,
            prepared.tar,
            prepared.signer.trusted,
            prepared.digest,
        )
        == 0
    )
    capsys.readouterr()
    before = (_counts(target.owner), _imports(target.owner))
    code = _restore(
        monkeypatch,
        target.app,
        tmp_path / "nowhere" / "bundle.tar.gz",
        tmp_path / "no-keys",
        manifest=WRONG_HASH,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "outcome=" not in captured.out
    assert "restored from a different bundle than the pinned manifest" in captured.err
    for value in (WRONG_HASH, _manifest_digest(prepared.tar)):
        assert value not in captured.err
    assert (_counts(target.owner), _imports(target.owner)) == before


def test_a_restored_database_whose_audit_row_has_no_digest_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The row that marks the restore records no manifest, so the pin cannot be checked."""
    target = prepared.target
    seed_definitions(owner_engine(target.owner), 0)
    with connect(target.owner) as connection:
        run_sql(
            connection,
            "INSERT INTO audit_events (id, owner_id, event_type, actor_kind, surface, "
            "details) SELECT %s, id, 'db.import', 'system', 'cli', "
            '\'{"scope": "definitions+records"}\'::jsonb '
            "FROM users WHERE login = 'alice'",
            (make_id("audit"),),
        )
    code = _restore(
        monkeypatch,
        target.app,
        tmp_path / "nowhere" / "bundle.tar.gz",
        tmp_path / "no-keys",
        manifest=_manifest_digest(prepared.tar),
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "outcome=" not in captured.out
    assert "records no bundle manifest digest" in captured.err
    assert _manifest_digest(prepared.tar) not in captured.err


def test_a_database_with_rows_that_was_never_restored_is_refused(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = prepared.target
    seed_definitions(owner_engine(target.owner), 0)
    users = scalar(target.owner, "SELECT count(*) FROM users")
    code = _restore(
        monkeypatch,
        target.app,
        prepared.tar,
        prepared.signer.trusted,
        prepared.digest,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "outcome=" not in captured.out
    assert "was not restored from a bundle" in captured.err
    assert "the bundle is kept" in captured.err
    assert "not empty (" in captured.err
    assert scalar(target.owner, "SELECT count(*) FROM users") == users
    assert _imports(target.owner) == 0


def test_a_definitions_import_does_not_count_as_a_restore(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only a records import marks a database restored."""
    target = prepared.target
    definitions = export_signed(
        app_engine(prepared.source), prepared.signer, tmp_path / "definitions"
    )
    importer.import_bundle(
        app_engine(target),
        definitions,
        apply=True,
        allow_role_grants=True,
        actor="tests@host",
        trusted_keys=prepared.signer.trusted,
    )
    assert _imports(target.owner) >= 1
    code = _restore(
        monkeypatch,
        target.app,
        prepared.tar,
        prepared.signer.trusted,
        prepared.digest,
    )
    assert code == 1
    assert "was not restored from a bundle" in capsys.readouterr().err


def test_the_outcome_is_also_the_termination_message(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    log = tmp_path / "termination-log"
    _capture_termination(monkeypatch, log)
    code = _restore(
        monkeypatch,
        prepared.target.app,
        prepared.tar,
        prepared.signer.trusted,
        prepared.digest,
    )
    assert code == 0
    printed = capsys.readouterr().out
    assert log.read_text(encoding="utf-8") == printed
    assert printed.count("\n") == 1


def test_a_bundle_directory_restores_like_an_archive(
    prepared: Prepared, monkeypatch: pytest.MonkeyPatch
) -> None:
    code = _restore(
        monkeypatch,
        prepared.target.app,
        prepared.bundle,
        prepared.signer.trusted,
        prepared.digest,
    )
    assert code == 0
    assert _counts(prepared.target.owner)["users"] > 0


def test_a_missing_source_is_refused_and_the_database_stays_empty(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "absent.tar.gz"
    code = _restore(monkeypatch, prepared.target.app, missing, prepared.signer.trusted)
    _refused(
        capsys,
        code,
        prepared.target.app,
        f"the database is empty and the bundle {missing} is missing",
    )


def test_an_unsigned_bundle_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (prepared.bundle / "manifest.yaml.sig").unlink()
    unsigned = tmp_path / "unsigned.tar.gz"
    pack_bundle(prepared.bundle, unsigned)
    code = _restore(
        monkeypatch,
        prepared.target.app,
        unsigned,
        prepared.signer.trusted,
        prepared.digest,
    )
    _refused(capsys, code, prepared.target.app, "signature_absent")


def test_a_bundle_signed_by_an_untrusted_key_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    (tmp_path / "other").mkdir()
    other = Signer(tmp_path / "other")
    other.sign_directory(prepared.bundle)
    resigned = tmp_path / "resigned.tar.gz"
    pack_bundle(prepared.bundle, resigned)
    code = _restore(
        monkeypatch,
        prepared.target.app,
        resigned,
        prepared.signer.trusted,
        prepared.digest,
    )
    _refused(capsys, code, prepared.target.app, "signature_invalid")


def test_a_definitions_bundle_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    definitions = export_signed(
        app_engine(prepared.source), prepared.signer, tmp_path / "definitions"
    )
    code = _restore(
        monkeypatch, prepared.target.app, definitions, prepared.signer.trusted
    )
    _refused(
        capsys,
        code,
        prepared.target.app,
        "a first-run restore needs a records bundle with users",
    )


def test_a_records_bundle_without_users_is_refused(
    pair: tuple[DbEnv, DbEnv],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    empty = export_signed(
        app_engine(source), signer, tmp_path / "empty", include_records=True
    )
    code = _restore(monkeypatch, target.app, empty, signer.trusted)
    _refused(
        capsys,
        code,
        target.app,
        "a first-run restore needs a records bundle with users",
    )


def test_role_grants_need_their_hash(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _restore(
        monkeypatch, prepared.target.app, prepared.tar, prepared.signer.trusted
    )
    _refused(capsys, code, prepared.target.app, "role_grants_refused")


def test_a_wrong_role_grants_hash_is_refused(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _restore(
        monkeypatch,
        prepared.target.app,
        prepared.tar,
        prepared.signer.trusted,
        WRONG_HASH,
    )
    _refused(capsys, code, prepared.target.app, "role_grants_refused")


def test_a_malformed_hash_is_refused_before_the_database_is_read(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _restore(
        monkeypatch,
        prepared.target.app,
        prepared.tar,
        prepared.signer.trusted,
        "ABC",
    )
    _refused(
        capsys,
        code,
        prepared.target.app,
        "--role-grants-sha256 must be 64 hexadecimal characters",
    )


def test_a_bundle_at_another_revision_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest = parse_manifest((prepared.bundle / MANIFEST).read_bytes())
    older = dataclasses.replace(manifest, alembic_revision="0000_older")
    (prepared.bundle / MANIFEST).write_bytes(emit_manifest(older))
    prepared.signer.sign_directory(prepared.bundle)
    code = _restore(
        monkeypatch,
        prepared.target.app,
        prepared.bundle,
        prepared.signer.trusted,
        prepared.digest,
    )
    _refused(capsys, code, prepared.target.app, "revision_mismatch")


def test_a_database_that_is_not_at_head_is_refused(
    prepared: Prepared,
    fresh_db: DbEnv,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _restore(
        monkeypatch,
        fresh_db.app,
        prepared.tar,
        prepared.signer.trusted,
        prepared.digest,
    )
    assert code == 1
    captured = capsys.readouterr()
    assert "db-migrate must run first" in captured.err
    assert "outcome=" not in captured.out


def test_the_owner_role_is_refused(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _restore(
        monkeypatch,
        prepared.target.owner,
        prepared.tar,
        prepared.signer.trusted,
        prepared.digest,
    )
    _refused(capsys, code, prepared.target.owner, "principal:")


@pytest.mark.parametrize("kind", ["link-to-file", "link-to-directory", "fifo"])
def test_a_symlinked_or_non_regular_source_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    source = tmp_path / "restore-source"
    if kind == "link-to-file":
        source.symlink_to(prepared.tar)
    elif kind == "link-to-directory":
        source.symlink_to(prepared.bundle, target_is_directory=True)
    else:
        os.mkfifo(source)
    code = _restore(
        monkeypatch,
        prepared.target.app,
        source,
        prepared.signer.trusted,
        prepared.digest,
    )
    _refused(capsys, code, prepared.target.app, "bundle: ")


def test_a_failure_after_the_first_insert_rolls_everything_back_and_a_rerun_applies(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = prepared.target

    def fail(*_args: Any, **_kwargs: Any) -> None:
        raise RuntimeError("injected failure")

    with monkeypatch.context() as patch:
        patch.setattr(importer, "_write_audit", fail)
        code = _restore(
            monkeypatch,
            target.app,
            prepared.tar,
            prepared.signer.trusted,
            prepared.digest,
        )
    _refused(capsys, code, target.app, "injected failure")
    assert _tables(target.app) == []
    assert (
        _restore(
            monkeypatch,
            target.app,
            prepared.tar,
            prepared.signer.trusted,
            prepared.digest,
        )
        == 0
    )
    assert "outcome=APPLIED" in capsys.readouterr().out
    assert _counts(target.owner)["users"] > 0


def test_a_held_migration_lock_exits_75_and_writes_nothing(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = prepared.target
    monkeypatch.setattr(importer, "LOCK_TIMEOUT_S", 0.3)
    holder = create_sync(target.owner)
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as held:
        locks.acquire_migration_lock(held, timeout_s=5)
        code = _restore(
            monkeypatch,
            target.app,
            prepared.tar,
            prepared.signer.trusted,
            prepared.digest,
        )
    holder.dispose()
    assert code == cli.EXIT_TEMPFAIL == 75
    assert "outcome=" not in capsys.readouterr().out
    assert _tables(target.app) == []


def test_a_secret_shaped_value_in_the_bundle_is_never_printed(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def edit(rows: list[Any]) -> None:
        for row in rows:
            for deployment in row["deployments"]:
                if deployment["credential_ref"] is not None:
                    deployment["extra_body"] = {"metadata": {"note": TOKEN}}

    rewrite_rows(prepared.bundle, prepared.signer, "logical_models.yaml", edit)
    tar = tmp_path / "token.tar.gz"
    pack_bundle(prepared.bundle, tar)
    digest = importer.plan_records_offline(
        tar, trusted_keys=prepared.signer.trusted
    ).role_grants_sha256
    log = tmp_path / "termination-log"
    _capture_termination(monkeypatch, log)
    code = _restore(
        monkeypatch, prepared.target.app, tar, prepared.signer.trusted, digest
    )
    captured = capsys.readouterr()
    assert code == 0
    assert TOKEN not in captured.out + captured.err
    assert TOKEN not in log.read_text(encoding="utf-8")
    assert (
        scalar(
            prepared.target.owner,
            f"SELECT count(*) FROM model_deployments WHERE extra_body::text LIKE '%{TOKEN}%'",
        )
        >= 1
    )


def test_both_paths_are_arguments_the_command_requires(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for argv in (
        ["first-run-restore"],
        ["first-run-restore", "--source", "x"],
        ["first-run-restore", "--trusted-keys", "x"],
    ):
        with pytest.raises(SystemExit) as raised:
            cli.main(argv)
        assert raised.value.code == 2
    capsys.readouterr()


def test_restore_if_empty_returns_the_outcome_it_reports(
    prepared: Prepared,
) -> None:
    manifest = _manifest_digest(prepared.tar)
    result = first_run.restore_if_empty(
        prepared.target.app,
        prepared.tar,
        prepared.signer.trusted,
        manifest,
        prepared.digest,
    )
    assert result.outcome is first_run.Outcome.APPLIED
    # The signer is the verified bundle's, and it matches what the audit row recorded.
    signer = re.search(r"signer=(\S+)$", result.message)
    assert signer is not None and signer.group(1).startswith("SHA256:")
    assert scalar(
        prepared.target.owner,
        "SELECT details ->> 'signer' FROM audit_events "
        "WHERE event_type = 'db.import' LIMIT 1",
    ) == signer.group(1)
    again = first_run.restore_if_empty(
        prepared.target.app,
        prepared.tar,
        prepared.signer.trusted,
        manifest,
        prepared.digest,
    )
    assert again.outcome is first_run.Outcome.SKIPPED
    assert again.message.startswith("first-run-restore outcome=SKIPPED ")


def test_a_second_validly_signed_bundle_is_refused_when_the_first_was_pinned(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bundle B, re-signed by the same key, has A's role grants but not A's manifest."""
    other = tmp_path / "other"
    shutil.copytree(prepared.bundle, other)
    names = sorted(parse_manifest((other / MANIFEST).read_bytes()).files)
    task_file = next(name for name in names if name.startswith("tasks"))

    def edit(rows: list[Any]) -> None:
        for row in rows:
            if "title" in row:
                row["title"] = "SWAPPED " + str(row["title"])

    rewrite_rows(other, prepared.signer, task_file, edit)
    swapped = tmp_path / "other.tar.gz"
    pack_bundle(other, swapped)
    offline_other = importer.plan_records_offline(
        swapped, trusted_keys=prepared.signer.trusted
    )
    assert offline_other.role_grants_sha256 == prepared.digest
    pinned = _manifest_digest(prepared.tar)
    assert _manifest_digest(swapped) != pinned
    code = _restore(
        monkeypatch,
        prepared.target.app,
        swapped,
        prepared.signer.trusted,
        prepared.digest,
        manifest=pinned,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "hash_mismatch" in captured.err
    assert "not the one the operator pinned" in captured.err
    for digest in (pinned, _manifest_digest(swapped)):
        assert digest not in captured.out + captured.err
    assert "outcome=" not in captured.out
    assert _tables(prepared.target.app) == []
    # The reviewed bundle itself still restores.
    assert (
        _restore(
            monkeypatch,
            prepared.target.app,
            prepared.tar,
            prepared.signer.trusted,
            prepared.digest,
            manifest=pinned,
        )
        == 0
    )


def test_the_pin_is_checked_before_the_bundle_is_judged_on_its_content(
    pair: tuple[DbEnv, DbEnv],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    source, target = pair
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "bundle", include_records=True
    )
    # An empty source has no users, which the first-run rule would refuse, but the pin fails first.
    code = _restore(monkeypatch, target.app, bundle, signer.trusted, manifest="ab" * 32)
    assert code == 1
    assert "not the one the operator pinned" in capsys.readouterr().err
    assert _tables(target.app) == []


def test_a_malformed_manifest_digest_is_refused_before_the_database_is_read(
    prepared: Prepared,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = _restore(
        monkeypatch,
        prepared.target.app,
        prepared.tar,
        prepared.signer.trusted,
        prepared.digest,
        manifest="XYZ",
    )
    _refused(
        capsys,
        code,
        prepared.target.app,
        "--bundle-manifest-sha256 must be 64 hexadecimal characters",
    )


def test_the_manifest_digest_is_required(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        cli.main(
            [
                "first-run-restore",
                "--source",
                "x",
                "--trusted-keys",
                "y",
            ]
        )
    assert raised.value.code == 2
    assert "--bundle-manifest-sha256" in capsys.readouterr().err


def test_a_path_through_a_linked_directory_that_leaves_the_claim_is_refused(
    prepared: Prepared,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    shutil.copy(prepared.tar, outside / "bundle.tar.gz")
    claim = tmp_path / "claim"
    (claim / "inside").mkdir(parents=True)
    shutil.copy(prepared.tar, claim / "inside" / "bundle.tar.gz")
    (claim / "sub").symlink_to(outside)
    (claim / "alias").symlink_to(claim / "inside")
    leaving = claim / "sub" / "bundle.tar.gz"
    code = _restore(
        monkeypatch,
        prepared.target.app,
        leaving,
        prepared.signer.trusted,
        prepared.digest,
        manifest=_manifest_digest(prepared.tar),
        root=claim,
    )
    _refused(
        capsys, code, prepared.target.app, "the bundle path leaves the claim mount"
    )
    # A linked directory that stays inside the claim is fine.
    staying = claim / "alias" / "bundle.tar.gz"
    assert (
        _restore(
            monkeypatch,
            prepared.target.app,
            staying,
            prepared.signer.trusted,
            prepared.digest,
            root=claim,
        )
        == 0
    )

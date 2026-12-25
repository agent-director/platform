"""``director-db export``, ``pack`` and ``import``: arguments, output and exit codes."""

import json
import os
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest
from _import_support import Signer, owner_engine, read_tree
from _migration_support import DbEnv
from fixtures.seed_definitions import seed_definitions
from fixtures.seed_records import seed_records

from agent_director_db import cli, locks
from agent_director_db.engine import create_sync
from agent_director_db.yamlio import import_ as importer
from agent_director_db.yamlio import load
from agent_director_db.yamlio.errors import (
    ExportRefused,
    ImportRejectCode,
    ImportRejected,
    SignatureRejected,
)
from agent_director_db.yamlio.load import sha256_hex

DIRECTOR_DB = Path(sys.executable).parent / "director-db"
SENTINEL_VALUE = "s3cr3t" + "@:/%pw"


def _run(
    args: list[str], env: Mapping[str, str], *, timeout: float = 120
) -> subprocess.CompletedProcess[str]:
    process_env = {"PATH": os.environ.get("PATH", ""), **env}
    return subprocess.run(
        [str(DIRECTOR_DB), *args],
        env=process_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _with_secret(env: Mapping[str, str]) -> dict[str, str]:
    return {**env, "PGPASSWORD": SENTINEL_VALUE}


def _exported(source: DbEnv, tmp_path: Path) -> tuple[Path, Signer]:
    seed_definitions(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    bundle = tmp_path / "bundle"
    result = _run(["export", "--out", str(bundle)], _with_secret(source.app))
    assert result.returncode == 0, result.stderr
    signer.sign_directory(bundle)
    return bundle, signer


def test_export_pack_dry_run_and_apply_round_trip(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _exported(source, tmp_path)
    tar = tmp_path / "bundle.tar.gz"
    packed = _run(["pack", "--dir", str(bundle), "--tar", str(tar)], {})
    assert packed.returncode == 0, packed.stderr
    assert packed.stdout.startswith("manifest sha256 ")
    env = _with_secret(target.app)

    dry = _run(["import", "--tar", str(tar)], env)
    assert dry.returncode == 0, dry.stderr
    assert (
        "note: no trusted keys were given; the signature was not checked" in dry.stderr
    )
    report = json.loads(dry.stdout)
    assert set(report) == {
        "applied",
        "conflicts",
        "counts",
        "role_grants",
        "role_grants_sha256",
        "signature",
    }
    assert report["applied"] is False
    assert report["signature"] == "invalid"
    assert report["conflicts"] == []

    keyed = _run(
        ["import", "--tar", str(tar), "--trusted-keys", str(signer.trusted)], env
    )
    assert json.loads(keyed.stdout)["signature"] == "valid"
    assert "note:" not in keyed.stderr
    digest = json.loads(keyed.stdout)["role_grants_sha256"]

    applied = _run(
        [
            "import",
            "--tar",
            str(tar),
            "--trusted-keys",
            str(signer.trusted),
            "--apply",
            "--allow-role-grants",
            "--role-grants-sha256",
            digest,
        ],
        env,
    )
    assert applied.returncode == 0, applied.stderr
    assert json.loads(applied.stdout)["applied"] is True
    for result in (dry, keyed, applied):
        assert SENTINEL_VALUE not in result.stdout + result.stderr

    again = tmp_path / "again"
    assert _run(["export", "--out", str(again)], env).returncode == 0
    first = read_tree(bundle)
    first.pop("manifest.yaml.sig")
    assert first == read_tree(again)


def test_trusted_keys_can_come_from_the_environment(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _exported(source, tmp_path)
    result = _run(
        ["import", "--dir", str(bundle)],
        {**target.app, "DB_IMPORT_TRUSTED_KEYS_FILE": str(signer.trusted)},
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["signature"] == "valid"


def test_apply_without_trusted_keys_exits_one(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    bundle, _signer = _exported(source, tmp_path)
    result = _run(["import", "--dir", str(bundle), "--apply"], target.app)
    assert result.returncode == 1
    assert "--apply needs trusted keys" in result.stderr


def test_allow_role_grants_needs_the_hash(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _exported(source, tmp_path)
    result = _run(
        [
            "import",
            "--dir",
            str(bundle),
            "--trusted-keys",
            str(signer.trusted),
            "--apply",
            "--allow-role-grants",
        ],
        target.app,
    )
    assert result.returncode == 1
    assert "--allow-role-grants needs --role-grants-sha256" in result.stderr


def test_a_malformed_hash_exits_one(pair: tuple[DbEnv, DbEnv], tmp_path: Path) -> None:
    source, target = pair
    bundle, _signer = _exported(source, tmp_path)
    result = _run(
        ["import", "--dir", str(bundle), "--role-grants-sha256", "xyz"], target.app
    )
    assert result.returncode == 1
    assert "--role-grants-sha256 must be 64 hexadecimal characters" in result.stderr


def test_a_stale_hash_exits_one_and_writes_nothing(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _exported(source, tmp_path)
    result = _run(
        [
            "import",
            "--dir",
            str(bundle),
            "--trusted-keys",
            str(signer.trusted),
            "--apply",
            "--allow-role-grants",
            "--role-grants-sha256",
            "0" * 64,
        ],
        target.app,
    )
    assert result.returncode == 1
    assert (
        "ImportRejected[role_grants_refused]: role grants: the grant list changed "
        "since the hash was taken" in result.stderr
    )
    with owner_engine(target.owner).connect() as connection:
        assert (
            connection.exec_driver_sql("SELECT count(*) FROM users").scalar_one() == 0
        )


def test_a_held_migration_lock_exits_75(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, target = pair
    bundle, signer = _exported(source, tmp_path)
    digest = _run(
        ["import", "--dir", str(bundle), "--trusted-keys", str(signer.trusted)],
        target.app,
    )
    sha = json.loads(digest.stdout)["role_grants_sha256"]
    for name, value in target.app.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(importer, "LOCK_TIMEOUT_S", 0.3)
    holder = create_sync(target.owner)
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        locks.acquire_migration_lock(connection, timeout_s=5)
        code = cli.main(
            [
                "import",
                "--dir",
                str(bundle),
                "--trusted-keys",
                str(signer.trusted),
                "--apply",
                "--allow-role-grants",
                "--role-grants-sha256",
                sha,
            ]
        )
    assert code == cli.EXIT_TEMPFAIL == 75


def test_a_refusal_line_carries_the_reject_code(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    bundle, signer = _exported(source, tmp_path)
    (bundle / "manifest.yaml.sig").unlink()
    result = _run(
        [
            "import",
            "--dir",
            str(bundle),
            "--trusted-keys",
            str(signer.trusted),
            "--apply",
        ],
        target.app,
    )
    assert result.returncode == 1
    assert (
        "SignatureRejected[signature_absent]: signature: manifest.yaml.sig is absent"
        in result.stderr
    )


def test_the_describe_line_names_the_code_of_every_import_refusal() -> None:
    for code in ImportRejectCode:
        assert cli._describe(ImportRejected("a message", code)) == (
            f"ImportRejected[{code.value}]: a message"
        )
    assert cli._describe(SignatureRejected("a message")) == (
        "SignatureRejected[signature_invalid]: a message"
    )
    assert cli._describe(ExportRefused("a message")) == "ExportRefused: a message"


def test_pack_refusals_exit_one_as_export_refused(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    bundle, _signer = _exported(source, tmp_path)
    (bundle / "extra.yaml").write_bytes(b"[]\n")
    tar = tmp_path / "bundle.tar.gz"
    result = _run(["pack", "--dir", str(bundle), "--tar", str(tar)], {})
    assert result.returncode == 1
    assert "ExportRefused: pack: a file is not listed in the manifest" in result.stderr
    assert not tar.exists()


def test_a_held_migration_lock_makes_an_export_exit_75(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source, _target = pair
    for name, value in source.app.items():
        monkeypatch.setenv(name, value)
    holder = create_sync(source.owner)
    out = tmp_path / "out"
    with holder.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        locks.acquire_migration_lock(connection, timeout_s=5)
        code = cli.main(["export", "--out", str(out), "--lock-timeout", "0.3"])
    holder.dispose()
    assert code == cli.EXIT_TEMPFAIL == 75
    assert not out.exists()


def test_export_options_reach_the_exporter(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    seed_definitions(owner_engine(source.owner), 1)
    out = tmp_path / "narrow"
    tar = tmp_path / "narrow.tar.gz"
    result = _run(
        [
            "export",
            "--out",
            str(out),
            "--tar",
            str(tar),
            "--kinds",
            "blocks",
            "--references-only-users",
        ],
        source.app,
    )
    assert result.returncode == 0, result.stderr
    assert tar.is_file()
    assert (out / "users.yaml").read_bytes() == b"[]\n"
    assert (out / "agents.yaml").read_bytes() == b"[]\n"
    assert (out / "blocks.yaml").read_bytes() != b"[]\n"


def test_export_as_the_owner_exits_one(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    result = _run(["export", "--out", str(tmp_path / "out")], source.owner)
    assert result.returncode == 1
    assert "principal: the connected role owns the database" in result.stderr


def test_an_empty_kinds_list_is_refused(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    for index, value in enumerate(("", ",")):
        out = tmp_path / f"out{index}"
        result = _run(["export", "--out", str(out), "--kinds", value], source.app)
        assert result.returncode == 1
        assert "kinds must name at least one kind" in result.stderr
        assert not out.exists()


def test_an_existing_tar_target_is_refused_before_anything_is_written(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    tar = tmp_path / "taken.tar.gz"
    tar.write_bytes(b"keep")
    out = tmp_path / "out"
    result = _run(["export", "--out", str(out), "--tar", str(tar)], source.app)
    assert result.returncode == 1
    assert "ExportRefused: the output file already exists" in result.stderr
    assert not out.exists()
    assert tar.read_bytes() == b"keep"


def test_include_records_needs_the_acknowledgement(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    out = tmp_path / "out"
    result = _run(["export", "--out", str(out), "--include-records"], source.app)
    assert result.returncode == 1
    assert (
        "ExportRefused: --include-records needs "
        "--i-understand-records-contain-sensitive-data" in result.stderr
    )
    assert not out.exists()


def test_a_records_bundle_warns_and_round_trips_through_the_binary(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    seed_records(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    bundle = tmp_path / "bundle"
    ack = ["--include-records", "--i-understand-records-contain-sensitive-data"]
    exported = _run(["export", "--out", str(bundle), *ack], _with_secret(source.app))
    assert exported.returncode == 0, exported.stderr
    assert cli.RECORDS_WARNING in exported.stderr
    assert (bundle / "tasks.0001.yaml").is_file()
    signer.sign_directory(bundle)
    env = _with_secret(target.app)
    keys = ["--trusted-keys", str(signer.trusted)]
    dry = _run(["import", "--dir", str(bundle), *keys], env)
    assert dry.returncode == 0, dry.stderr
    digest = json.loads(dry.stdout)["role_grants_sha256"]
    applied = _run(
        [
            "import",
            "--dir",
            str(bundle),
            *keys,
            "--apply",
            "--allow-role-grants",
            "--role-grants-sha256",
            digest,
        ],
        env,
    )
    assert applied.returncode == 0, applied.stderr
    assert json.loads(applied.stdout)["applied"] is True
    again = tmp_path / "again"
    second = _run(["export", "--out", str(again), *ack], env)
    assert second.returncode == 0, second.stderr
    first = read_tree(bundle)
    first.pop("manifest.yaml.sig")
    assert first == read_tree(again)
    for result in (exported, dry, applied, second):
        assert SENTINEL_VALUE not in result.stdout + result.stderr


def _records_tar(source: DbEnv, tmp_path: Path) -> tuple[Path, Signer]:
    seed_records(owner_engine(source.owner), 1)
    signer = Signer(tmp_path)
    bundle = tmp_path / "bundle"
    ack = ["--include-records", "--i-understand-records-contain-sensitive-data"]
    exported = _run(["export", "--out", str(bundle), *ack], source.app)
    assert exported.returncode == 0, exported.stderr
    signer.sign_directory(bundle)
    tar = tmp_path / "bundle.tar.gz"
    assert _run(["pack", "--dir", str(bundle), "--tar", str(tar)], {}).returncode == 0
    return tar, signer


def test_offline_prints_the_hash_a_dry_run_against_an_empty_database_prints(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    tar, signer = _records_tar(source, tmp_path)
    keys = ["--trusted-keys", str(signer.trusted)]
    # No PG* variable at all: the report is read from the bundle alone.
    offline = _run(["import", "--tar", str(tar), *keys, "--offline"], {})
    assert offline.returncode == 0, offline.stderr
    dry = _run(["import", "--tar", str(tar), *keys], target.app)
    assert dry.returncode == 0, dry.stderr
    planned, dry_run = json.loads(offline.stdout), json.loads(dry.stdout)
    # The offline report adds the digest that pins the bundle: the manifest's SHA-256.
    manifest = planned.pop("manifest_sha256")
    reader = load.open_bundle(tar)
    try:
        assert manifest == sha256_hex(reader.head()[0])
    finally:
        reader.close()
    assert planned == dry_run
    assert planned["role_grants"]
    assert planned["applied"] is False and planned["conflicts"] == []
    assert planned["signature"] == "valid"


def test_offline_refuses_a_definitions_bundle(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, _target = pair
    bundle, signer = _exported(source, tmp_path)
    result = _run(
        [
            "import",
            "--dir",
            str(bundle),
            "--trusted-keys",
            str(signer.trusted),
            "--offline",
        ],
        {},
    )
    assert result.returncode == 1
    assert "offline planning needs a records bundle" in result.stderr
    assert result.stdout == ""


@pytest.mark.parametrize("flag", ["--apply", "--merge"])
def test_offline_cannot_be_combined_with_apply_or_merge(
    tmp_path: Path, flag: str
) -> None:
    result = _run(["import", "--dir", str(tmp_path), "--offline", flag], {})
    assert result.returncode == 2
    assert "--offline cannot be combined with --apply or --merge" in result.stderr

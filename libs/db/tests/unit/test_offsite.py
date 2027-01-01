"""Tests for off-site backup upload and S3 target probing over HTTPS."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import logging
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from _fake_s3 import (
    FakeS3Behavior,
    FakeS3Request,
    FakeS3Server,
    b2_etag_behavior,
    rustfs_behavior,
)

from agent_director_db import backup, backup_set, offsite
from agent_director_db.backup_types import (
    BackupConfigError,
    BackupSetError,
    BackupTimeoutError,
    BackupUploadError,
    BackupVerificationError,
    Tier,
    UploadProof,
)
from agent_director_db.locks import LockTimeout

WRITE_ACCESS = "write-key"
WRITE_SECRET = "SUPER_SECRET_WRITE_VALUE_98765"
READ_ACCESS = "read-key"
READ_SECRET = "SUPER_SECRET_READ_VALUE_54321"
MONTHLY_ACCESS = "monthly-write-key"
MONTHLY_SECRET = "SUPER_SECRET_MONTHLY_VALUE_11111"

_RECENT_BUCKET = "platform-recent"
_DAILY_BUCKET = "platform-daily"
_MONTHLY_BUCKET = "platform-monthly"
_SECRETS = (WRITE_SECRET, READ_SECRET, MONTHLY_SECRET)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    def _noop(_seconds: float) -> None:
        return

    monkeypatch.setattr(backup, "_sleep", _noop)


def _age_bytes(tag: bytes) -> bytes:
    return offsite.AGE_HEADER_MAGIC + b"-> X25519 stub\n--- stub\n" + tag


def _file_entry(name: str, data: bytes) -> dict[str, str]:
    sha = hashlib.sha256(data).hexdigest()
    md5 = base64.b64encode(hashlib.md5(data, usedforsecurity=False).digest()).decode(
        "ascii"
    )
    return {"name": name, "sha256": sha, "md5": md5}


def _make_sealed_folder(
    tmp_path: Path,
    *,
    name: str = "sealed",
    installation: str = "home",
    taken_at: str = "2026-12-01T03:15:00Z",
    stamp: str = "20261201T031500Z-abcdef12",
    include_vikunja: bool = True,
    file_contents: dict[str, bytes] | None = None,
) -> tuple[Path, backup_set.UploadManifest]:
    folder = tmp_path / name
    folder.mkdir(mode=0o700, exist_ok=True)
    contents = file_contents or {
        "platform.dump.age": _age_bytes(b"platform-payload"),
        **(
            {"vikunja.dump.age": _age_bytes(b"vikunja-payload")}
            if include_vikunja
            else {}
        ),
        "set.json.age": _age_bytes(b"set-manifest-payload"),
    }
    entries: list[dict[str, str]] = []
    for filename, payload in contents.items():
        (folder / filename).write_bytes(payload)
        entries.append(_file_entry(filename, payload))
    prefix = f"{installation}/1234567890/{stamp}/"
    raw_manifest = json.dumps(
        {
            "version": 1,
            "prefix": prefix,
            "taken_at": taken_at,
            "files": entries,
        }
    ).encode("utf-8")
    (folder / backup_set.UPLOAD_FILE).write_bytes(raw_manifest)
    return folder, backup_set.parse_upload(raw_manifest)


def _contents(tag: bytes) -> dict[str, bytes]:
    return {
        name: _age_bytes(name.encode() + tag)
        for name in ("platform.dump.age", "vikunja.dump.age", "set.json.age")
    }


def _assert_stored_set(
    server: FakeS3Server, bucket: str, manifest: backup_set.UploadManifest
) -> None:
    """The current objects under the prefix are exactly the files of ``manifest``."""
    for entry in manifest.files:
        body = server.current_body(bucket, f"{manifest.prefix}{entry.name}")
        assert hashlib.sha256(body).hexdigest() == entry.sha256


def _creds(
    access: str = WRITE_ACCESS, secret: str = WRITE_SECRET
) -> offsite.S3Credentials:
    return offsite.S3Credentials(access_key_id=access, secret_access_key=secret)


def _config(
    server: FakeS3Server,
    *,
    bucket: str = _DAILY_BUCKET,
    tier: Tier = Tier.RECENT,
    monthly_bucket: str | None = None,
    monthly_credentials: offsite.S3Credentials | None = None,
    profile: offsite.OffsiteProfile | None = None,
) -> offsite.OffsiteConfig:
    return offsite.OffsiteConfig(
        endpoint=server.endpoint,
        bucket=bucket,
        credentials=_creds(),
        tier=tier,
        ca_bundle=server.ca_bundle,
        monthly_bucket=monthly_bucket,
        monthly_credentials=monthly_credentials,
        profile=profile or offsite.B2_DEFAULT_PROFILE,
    )


def _daily_config(server: FakeS3Server) -> offsite.OffsiteConfig:
    return _config(
        server,
        tier=Tier.DAILY,
        monthly_bucket=_MONTHLY_BUCKET,
        monthly_credentials=_creds(MONTHLY_ACCESS, MONTHLY_SECRET),
    )


def _run_upload(
    folder_path: Path, config: offsite.OffsiteConfig
) -> offsite.UploadReport:
    with backup_set.Folder(folder_path) as folder:
        return offsite.upload_set(folder, config)


def _assert_no_secrets(text: str) -> None:
    for secret in _SECRETS:
        assert secret not in text


# --- Upload order, failure atomicity, retries -------------------------------


def test_upload_order_sends_dumps_first_and_set_json_age_last(tmp_path: Path) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, rustfs_behavior()) as server:
        report = _run_upload(
            sealed,
            _config(
                server,
                bucket=_RECENT_BUCKET,
                tier=Tier.RECENT,
                profile=replace(
                    offsite.B2_DEFAULT_PROFILE, proof=UploadProof.SHA256_ECHO
                ),
            ),
        )
        expected = [
            f"{manifest.prefix}platform.dump.age",
            f"{manifest.prefix}vikunja.dump.age",
            f"{manifest.prefix}set.json.age",
        ]
        assert server.put_order(_RECENT_BUCKET) == expected
        assert report.uploads[0].keys == tuple(expected)


def test_mid_upload_failure_leaves_no_set_json_age_in_bucket(tmp_path: Path) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.fail_key_suffix("vikunja.dump.age", status=500, code="InternalError")
        with pytest.raises(BackupUploadError, match="InternalError"):
            _run_upload(
                sealed,
                _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
            )
        stored = server.keys(_RECENT_BUCKET)
        assert f"{manifest.prefix}platform.dump.age" in stored
        assert f"{manifest.prefix}vikunja.dump.age" not in stored
        assert f"{manifest.prefix}set.json.age" not in stored
        vikunja_puts = [
            req
            for req in server.requests
            if req.method == "PUT" and req.key.endswith("vikunja.dump.age")
        ]
        assert len(vikunja_puts) == 3


def test_retry_run_uses_exact_same_object_names(tmp_path: Path) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.fail_key_suffix(
            "vikunja.dump.age", status=500, code="InternalError", count=3
        )
        with pytest.raises(BackupUploadError):
            _run_upload(
                sealed,
                _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
            )
        server.reset_requests()
        report = _run_upload(
            sealed,
            _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
        )
        expected = tuple(
            f"{manifest.prefix}{name}"
            for name in ("platform.dump.age", "vikunja.dump.age", "set.json.age")
        )
        assert report.uploads[0].keys == expected
        assert set(expected).issubset(set(server.keys(_RECENT_BUCKET)))


# --- Tiering and monthly copy rules ----------------------------------------


@pytest.mark.parametrize("day", [1, 2, 3])
def test_daily_copies_to_monthly_on_utc_days_1_to_3(tmp_path: Path, day: int) -> None:
    taken_at = f"2026-12-0{day}T04:00:00Z"
    stamp = f"2026120{day}T040000Z-1234abcd"
    sealed, manifest = _make_sealed_folder(tmp_path, taken_at=taken_at, stamp=stamp)
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        report = _run_upload(
            sealed,
            _daily_config(server),
        )
        assert [u.role for u in report.uploads] == ["daily", "monthly"]
        assert report.prefix == manifest.prefix
        assert len(server.keys(_DAILY_BUCKET)) == 3
        assert len(server.keys(_MONTHLY_BUCKET)) == 3
        assert {
            req.access_key for req in server.requests if req.bucket == _DAILY_BUCKET
        } == {WRITE_ACCESS}
        assert {
            req.access_key for req in server.requests if req.bucket == _MONTHLY_BUCKET
        } == {MONTHLY_ACCESS}


@pytest.mark.parametrize("day", [4, 31])
def test_daily_skips_monthly_on_utc_days_4_and_31(tmp_path: Path, day: int) -> None:
    taken_at = f"2026-12-{day:02d}T04:00:00Z"
    stamp = f"202612{day:02d}T040000Z-1234abcd"
    sealed, _ = _make_sealed_folder(tmp_path, taken_at=taken_at, stamp=stamp)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        report = _run_upload(
            sealed,
            _daily_config(server),
        )
        assert [u.role for u in report.uploads] == ["daily"]
        assert server.keys(_MONTHLY_BUCKET) == []


def test_daily_validates_monthly_bucket_and_credentials_eagerly_on_day_4(
    tmp_path: Path,
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        with pytest.raises(BackupConfigError, match="monthly bucket"):
            _config(server, bucket=_DAILY_BUCKET, tier=Tier.DAILY)
        with pytest.raises(BackupConfigError, match="monthly credentials"):
            _config(
                server,
                bucket=_DAILY_BUCKET,
                tier=Tier.DAILY,
                monthly_bucket=_MONTHLY_BUCKET,
                monthly_credentials=None,
            )


def test_monthly_days_1_and_2_keep_separate_prefixes_without_overwriting(
    tmp_path: Path,
) -> None:
    sealed_d1, m1 = _make_sealed_folder(
        tmp_path,
        name="day1",
        file_contents=_contents(b"day1"),
        taken_at="2026-12-01T04:00:00Z",
        stamp="20261201T040000Z-11111111",
    )
    sealed_d2, m2 = _make_sealed_folder(
        tmp_path,
        name="day2",
        file_contents=_contents(b"day2"),
        taken_at="2026-12-02T04:00:00Z",
        stamp="20261202T040000Z-22222222",
    )
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        cfg = _daily_config(server)
        r1 = _run_upload(sealed_d1, cfg)
        assert r1.prefix == m1.prefix

        server.reset_requests()
        r2 = _run_upload(sealed_d2, cfg)
        assert r2.prefix == m2.prefix
        monthly_puts = [req for req in server.requests if req.bucket == _MONTHLY_BUCKET]
        assert {req.access_key for req in monthly_puts} == {MONTHLY_ACCESS}
        assert {
            req.access_key for req in server.requests if req.bucket == _DAILY_BUCKET
        } == {WRITE_ACCESS}
        assert all(req.headers.get("if-none-match") is None for req in monthly_puts)
        # The later day left the earlier set as it was.
        _assert_stored_set(server, _MONTHLY_BUCKET, m1)
        _assert_stored_set(server, _MONTHLY_BUCKET, m2)


def test_interrupted_upload_retry_seals_daily_and_monthly_cleanly(
    tmp_path: Path,
) -> None:
    sealed, manifest = _make_sealed_folder(
        tmp_path,
        taken_at="2026-12-01T04:00:00Z",
        stamp="20261201T040000Z-11111111",
    )
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        cfg = _daily_config(server)
        # First run: platform.dump.age uploads, vikunja.dump.age fails all 3 attempts.
        server.fail_key_suffix(
            "vikunja.dump.age", status=500, code="InternalError", count=3
        )
        with pytest.raises(BackupUploadError):
            _run_upload(sealed, cfg)
        assert f"{manifest.prefix}set.json.age" not in server.keys(_DAILY_BUCKET)
        assert f"{manifest.prefix}set.json.age" not in server.keys(_MONTHLY_BUCKET)

        # Second run with identical command succeeds and seals both daily and monthly.
        report = _run_upload(sealed, cfg)
        assert report.prefix == manifest.prefix
        assert f"{manifest.prefix}set.json.age" in server.keys(_DAILY_BUCKET)
        assert f"{manifest.prefix}set.json.age" in server.keys(_MONTHLY_BUCKET)
        _assert_stored_set(server, _DAILY_BUCKET, manifest)
        _assert_stored_set(server, _MONTHLY_BUCKET, manifest)


def test_monthly_failure_after_a_sealed_daily_copy_fails_the_run(
    tmp_path: Path,
) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        server.add_failure(
            lambda req: (
                req.bucket == _MONTHLY_BUCKET and req.key.endswith("vikunja.dump.age")
            )
        )
        with pytest.raises(BackupUploadError, match="InternalError"):
            _run_upload(
                sealed,
                _daily_config(server),
            )
        _assert_stored_set(server, _DAILY_BUCKET, manifest)
        assert server.keys(_MONTHLY_BUCKET) == [f"{manifest.prefix}platform.dump.age"]


# --- Backblaze B2 differences ----------------------------------------------


def test_server_rejecting_checksum_sha256_fails_sha256_echo_and_passes_etag_md5(
    tmp_path: Path,
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        with pytest.raises(BackupUploadError, match="UnsupportedHeader"):
            _run_upload(
                sealed,
                _config(
                    server,
                    bucket=_RECENT_BUCKET,
                    tier=Tier.RECENT,
                    profile=replace(
                        offsite.B2_DEFAULT_PROFILE, proof=UploadProof.SHA256_ECHO
                    ),
                ),
            )
        report = _run_upload(
            sealed,
            _config(
                server,
                bucket=_RECENT_BUCKET,
                tier=Tier.RECENT,
                profile=replace(offsite.B2_DEFAULT_PROFILE, proof=UploadProof.ETAG_MD5),
            ),
        )
        assert len(report.uploads[0].keys) == 3


def test_content_md5_mismatch_is_rejected_with_bad_digest(tmp_path: Path) -> None:
    data = _age_bytes(b"real-bytes")
    path = tmp_path / "obj.age"
    path.write_bytes(data)
    sha_hex = hashlib.sha256(data).hexdigest()
    wrong_md5_b64 = base64.b64encode(b"\x00" * 16).decode("ascii")
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        conn = backup.S3ConnectionConfig(
            endpoint=server.endpoint,
            bucket=_RECENT_BUCKET,
            access_key_id=WRITE_ACCESS,
            secret_access_key=WRITE_SECRET,
            ca_bundle=server.ca_bundle,
        )
        writer = backup.S3ObjectWriter(conn, proof=UploadProof.ETAG_MD5)
        with pytest.raises(BackupUploadError, match="BadDigest"):
            writer.put(path, "k/obj.age", sha_hex, wrong_md5_b64)


def test_write_only_upload_issues_only_put_requests_without_tagging(
    tmp_path: Path,
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        _run_upload(
            sealed,
            _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
        )
        assert server.requests
        assert all(req.method == "PUT" for req in server.requests)
        assert all("x-amz-tagging" not in req.headers for req in server.requests)
        assert all("tagging" not in req.query for req in server.requests)


def test_storage_class_forwarded_and_max_single_put_bytes_enforced(
    tmp_path: Path,
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        _run_upload(
            sealed,
            _config(
                server,
                bucket=_RECENT_BUCKET,
                tier=Tier.RECENT,
                profile=replace(
                    offsite.B2_DEFAULT_PROFILE, storage_class="STANDARD_IA"
                ),
            ),
        )
        assert server.requests
        assert all(
            req.headers.get("x-amz-storage-class") == "STANDARD_IA"
            for req in server.requests
        )
        server.reset_requests()
        with pytest.raises(BackupVerificationError, match="single-request"):
            _run_upload(
                sealed,
                _config(
                    server,
                    bucket=_RECENT_BUCKET,
                    tier=Tier.RECENT,
                    profile=replace(offsite.B2_DEFAULT_PROFILE, max_single_put_bytes=8),
                ),
            )
        assert server.requests == []


# --- Security and integrity refusals ---------------------------------------


def test_extra_or_unencrypted_file_in_source_is_refused_before_network(
    tmp_path: Path,
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    (sealed / "facts.json").write_text("{}", encoding="utf-8")
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        with pytest.raises(BackupSetError, match="unexpected file"):
            _run_upload(
                sealed,
                _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
            )
        assert server.requests == []


def test_missing_file_symlink_and_non_age_magic_refused_before_network(
    tmp_path: Path,
) -> None:
    # Missing file
    missing_dir, _ = _make_sealed_folder(tmp_path, name="missing")
    (missing_dir / "vikunja.dump.age").unlink()
    # Symlink
    symlink_dir, _ = _make_sealed_folder(tmp_path, name="symlink")
    target = tmp_path / "external.age"
    target.write_bytes((symlink_dir / "platform.dump.age").read_bytes())
    (symlink_dir / "platform.dump.age").unlink()
    (symlink_dir / "platform.dump.age").symlink_to(target)
    # Lacking age v1 magic
    bad_magic_dir, _ = _make_sealed_folder(
        tmp_path,
        name="bad_magic",
        file_contents={
            "platform.dump.age": b"PGDMP not encrypted at all",
            "set.json.age": _age_bytes(b"set-manifest"),
        },
    )
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        cfg = _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT)
        with pytest.raises(BackupSetError, match="missing expected file"):
            _run_upload(missing_dir, cfg)
        with pytest.raises(BackupSetError, match="cannot read"):
            _run_upload(symlink_dir, cfg)
        with pytest.raises(BackupVerificationError, match="age v1 header"):
            _run_upload(bad_magic_dir, cfg)
        assert server.requests == []


def test_tampered_file_sha256_and_md5_mismatch_refused_before_network(
    tmp_path: Path,
) -> None:
    sha_dir, _ = _make_sealed_folder(tmp_path, name="bad_sha")
    manifest = json.loads((sha_dir / backup_set.UPLOAD_FILE).read_text())
    manifest["files"][0]["sha256"] = "0" * 64
    (sha_dir / backup_set.UPLOAD_FILE).write_text(json.dumps(manifest))

    md5_dir, _ = _make_sealed_folder(tmp_path, name="bad_md5")
    manifest2 = json.loads((md5_dir / backup_set.UPLOAD_FILE).read_text())
    manifest2["files"][0]["md5"] = base64.b64encode(b"\x00" * 16).decode("ascii")
    (md5_dir / backup_set.UPLOAD_FILE).write_text(json.dumps(manifest2))

    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        cfg = _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT)
        with pytest.raises(BackupVerificationError, match="SHA-256"):
            _run_upload(sha_dir, cfg)
        with pytest.raises(BackupVerificationError, match="MD5"):
            _run_upload(md5_dir, cfg)
        assert server.requests == []


def test_secrets_never_appear_in_repr_logs_or_errors(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    creds = _creds()
    _assert_no_secrets(repr(creds))
    assert WRITE_ACCESS not in repr(creds)

    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        cfg = _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT)
        _assert_no_secrets(repr(cfg))

        for status, code in ((403, "AccessDenied"), (500, "InternalError")):
            server.fail_key_suffix(
                "platform.dump.age",
                status=status,
                code=code,
                message=f"leak {WRITE_SECRET} {READ_SECRET}",
                count=3,
            )
            with (
                caplog.at_level(logging.INFO),
                caplog.at_level(logging.DEBUG, logger="agent_director_db"),
                pytest.raises(BackupUploadError) as excinfo,
            ):
                _run_upload(sealed, cfg)
            _assert_no_secrets(str(excinfo.value))
            _assert_no_secrets(caplog.text)
            caplog.clear()

        # Config error path
        userinfo_endpoint = "https://" + WRITE_SECRET + "@127.0.0.1:9000"
        with pytest.raises(BackupConfigError) as cfg_err:
            offsite.OffsiteConfig(
                endpoint=userinfo_endpoint,
                bucket=_RECENT_BUCKET,
                credentials=creds,
                tier=Tier.RECENT,
            )
        _assert_no_secrets(str(cfg_err.value))


def test_read_only_source_directory_uploads_cleanly(tmp_path: Path) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    sealed.chmod(0o500)
    try:
        with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
            report = _run_upload(
                sealed,
                _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
            )
            assert len(report.uploads[0].keys) == 3
    finally:
        sealed.chmod(0o700)


def test_installation_name_starting_with_dash_uploads_cleanly(tmp_path: Path) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path, installation="-prod")
    assert manifest.prefix.startswith("-prod/")
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        report = _run_upload(
            sealed,
            _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
        )
        assert report.prefix.startswith("-prod/")
        assert len(report.uploads[0].keys) == 3
        assert all(key.startswith("-prod/") for key in report.uploads[0].keys)


def test_concurrent_upload_on_same_locked_folder_raises_lock_timeout(
    tmp_path: Path,
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        with backup_set.Folder(sealed) as holder:
            holder.hold(opener=backup_set.open_own_directory)
            with pytest.raises(LockTimeout):
                _run_upload(
                    sealed,
                    _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
                )
        assert server.requests == []


def test_b2_default_profile_has_expected_configurable_defaults() -> None:
    profile = offsite.B2_DEFAULT_PROFILE
    assert profile.proof is UploadProof.ETAG_MD5
    assert profile.max_single_put_bytes == 5 * 1024**3
    assert profile.timeout_s > 0
    assert profile.connect_timeout_s > 0
    assert profile.upload_attempts >= 1
    assert profile.storage_class is None

    with pytest.raises(BackupConfigError):
        offsite.OffsiteProfile(timeout_s=0)
    with pytest.raises(BackupConfigError):
        offsite.OffsiteProfile(storage_class="bad class")


def test_load_credentials_reads_regular_and_symlinked_files_without_leaking(
    tmp_path: Path,
) -> None:
    cred_dir = tmp_path / "creds"
    cred_dir.mkdir(mode=0o700)
    real_access = tmp_path / "real_access"
    real_secret = tmp_path / "real_secret"
    real_access.write_text(f"{WRITE_ACCESS}\n", encoding="utf-8")
    real_secret.write_text(f"{WRITE_SECRET}\n", encoding="utf-8")
    (cred_dir / offsite.ACCESS_KEY_FILE).symlink_to(real_access)
    (cred_dir / offsite.SECRET_KEY_FILE).symlink_to(real_secret)

    loaded = offsite.load_credentials(cred_dir)
    assert loaded.access_key_id == WRITE_ACCESS
    assert loaded.secret_access_key == WRITE_SECRET
    _assert_no_secrets(repr(loaded))

    real_secret.write_text("\n", encoding="utf-8")
    with pytest.raises(BackupConfigError) as excinfo:
        offsite.load_credentials(cred_dir)
    _assert_no_secrets(str(excinfo.value))


def test_upload_ignores_pg_and_ambient_aws_env_vars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PGHOST", "127.0.0.1")
    monkeypatch.setenv("PGPASSWORD", "unrelated-db-password")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "unrelated-ambient-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "unrelated-ambient-secret")
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        report = _run_upload(sealed, _config(server))
        assert report.prefix == manifest.prefix
        assert all(req.access_key == WRITE_ACCESS for req in server.requests)


def test_upload_timeout_bounds_local_folder_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    monkeypatch.setattr(offsite, "_HASH_CHUNK_BYTES", 8)
    clock_calls = 0

    def advancing_monotonic() -> float:
        nonlocal clock_calls
        clock_calls += 1
        # Calls 1-4: Budget.__init__, reading manifest, folder verification,
        # and file-entry start; call 5 expires inside the chunk-hashing loop.
        return 100.0 if clock_calls <= 4 else 120.0

    monkeypatch.setattr(backup, "_monotonic", advancing_monotonic)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        profile = replace(offsite.B2_DEFAULT_PROFILE, timeout_s=5.0)
        with pytest.raises(BackupTimeoutError, match="verifying platform"):
            _run_upload(sealed, _config(server, profile=profile))
        assert server.requests == []


@pytest.mark.parametrize(
    ("taken_at", "copied"),
    [("2026-12-01T01:00:00+02:00", False), ("2026-11-30T23:00:00-02:00", True)],
)
def test_the_monthly_copy_depends_on_the_utc_day(
    tmp_path: Path, taken_at: str, copied: bool
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path, taken_at=taken_at)
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        report = _run_upload(sealed, _daily_config(server))
    assert [u.role for u in report.uploads] == ["daily", "monthly"][: 1 + copied]


def test_a_file_replaced_during_the_run_is_not_uploaded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        original = server._handle_put

        def replace_next(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            new = tmp_path / "new.age"
            new.write_bytes((sealed / "vikunja.dump.age").read_bytes())
            new.replace(sealed / "vikunja.dump.age")
            return original(req)

        monkeypatch.setattr(server, "_handle_put", replace_next)
        with pytest.raises(BackupUploadError, match="changed after verification"):
            _run_upload(sealed, _config(server, bucket=_RECENT_BUCKET))
        assert server.keys(_RECENT_BUCKET) == [f"{manifest.prefix}platform.dump.age"]


def test_all_files_and_targets_share_one_deadline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    now = 100.0
    monkeypatch.setattr(backup, "_monotonic", lambda: now)
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        original = server._handle_put

        def slow(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            nonlocal now
            now += 150.0
            return original(req)

        monkeypatch.setattr(server, "_handle_put", slow)
        with pytest.raises(BackupTimeoutError):
            _run_upload(sealed, _daily_config(server))
        # Four uploads of 150 seconds use up 600: the daily set and one monthly dump.
        _assert_stored_set(server, _DAILY_BUCKET, manifest)
        assert server.keys(_MONTHLY_BUCKET) == [f"{manifest.prefix}platform.dump.age"]


def test_an_upload_without_proof_is_not_sent_again(tmp_path: Path) -> None:
    """In a locked bucket each further try would leave a copy nobody can delete."""
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior(etag_mode="omit")) as server:
        with pytest.raises(BackupUploadError, match="not confirmed"):
            _run_upload(sealed, _config(server, bucket=_RECENT_BUCKET))
        assert [req.key for req in server.requests] == [
            f"{manifest.prefix}platform.dump.age"
        ]


def test_an_upload_tolerates_a_stall_up_to_the_connect_timeout_of_the_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """urllib3 applies the connect timeout to every write of the body."""
    sealed, _ = _make_sealed_folder(tmp_path)
    limits: set[float] = set()
    original = backup.S3ObjectWriter._put_handle

    def put(self: backup.S3ObjectWriter, client: Any, *args: Any) -> None:
        limits.add(client._client_config.connect_timeout)
        original(self, client, *args)

    monkeypatch.setattr(backup.S3ObjectWriter, "_put_handle", put)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        _run_upload(sealed, _config(server))
    assert limits == {60.0}


def _record_connections(
    monkeypatch: pytest.MonkeyPatch,
) -> list[backup.S3Target]:
    seen: list[backup.S3Target] = []
    original = backup.build_s3_client

    def build(
        config: backup.S3Target,
        *,
        timeout_s: float | None = None,
        connect_timeout_s: float = backup.DEFAULT_CONNECT_TIMEOUT_S,
    ) -> object:
        seen.append(config)
        return original(
            config, timeout_s=timeout_s, connect_timeout_s=connect_timeout_s
        )

    monkeypatch.setattr(backup, "build_s3_client", build)
    return seen


def test_each_bucket_gets_its_own_key_pair_and_the_region(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sealed, _ = _make_sealed_folder(tmp_path)
    seen = _record_connections(monkeypatch)
    with FakeS3Server(
        tmp_path,
        b2_etag_behavior(write_keys=frozenset({WRITE_ACCESS, MONTHLY_ACCESS})),
    ) as server:
        _run_upload(sealed, replace(_daily_config(server), region="eu-central-1"))
    assert {
        (c.bucket, c.access_key_id, c.secret_access_key, c.region) for c in seen
    } == {
        (_DAILY_BUCKET, WRITE_ACCESS, WRITE_SECRET, "eu-central-1"),
        (_MONTHLY_BUCKET, MONTHLY_ACCESS, MONTHLY_SECRET, "eu-central-1"),
    }


def test_a_folder_moved_during_the_run_stops_the_upload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        original = server._handle_put

        def move(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            sealed.rename(tmp_path / "moved")
            return original(req)

        monkeypatch.setattr(server, "_handle_put", move)
        with pytest.raises(BackupSetError, match="moved, deleted or replaced"):
            _run_upload(sealed, _config(server, bucket=_RECENT_BUCKET))
        assert server.keys(_RECENT_BUCKET) == [f"{manifest.prefix}platform.dump.age"]


def test_a_fifo_or_an_oversized_manifest_is_refused_before_network(
    tmp_path: Path,
) -> None:
    fifo, _ = _make_sealed_folder(tmp_path, name="fifo")
    (fifo / "platform.dump.age").unlink()
    os.mkfifo(fifo / "platform.dump.age")
    big, _ = _make_sealed_folder(tmp_path, name="big")
    with (big / backup_set.UPLOAD_FILE).open("ab") as manifest:
        manifest.write(b" " * offsite._MAX_UPLOAD_MANIFEST_BYTES)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        cfg = _config(server, bucket=_RECENT_BUCKET)
        with pytest.raises(BackupSetError, match="not a regular file"):
            _run_upload(fifo, cfg)
        with pytest.raises(BackupSetError, match="larger than"):
            _run_upload(big, cfg)
        assert server.requests == []


def test_a_file_of_exactly_the_upload_limit_is_uploaded(tmp_path: Path) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path)
    largest = max((sealed / entry.name).stat().st_size for entry in manifest.files)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        profile = replace(offsite.B2_DEFAULT_PROFILE, max_single_put_bytes=largest)
        _run_upload(sealed, _config(server, profile=profile))
        _assert_stored_set(server, _DAILY_BUCKET, manifest)


@pytest.mark.parametrize(
    ("endpoint", "bucket"),
    [
        ("http://s3.example.test", "good-bucket"),
        ("https://user@s3.example.test", "good-bucket"),
        ("https://s3.example.test/?a=b", "good-bucket"),
        ("https://s3.example.test", "Bad_Bucket"),
        ("https://s3.example.test", "a/b"),
    ],
)
def test_bad_endpoints_and_buckets_are_refused(
    monkeypatch: pytest.MonkeyPatch, endpoint: str, bucket: str
) -> None:
    seen = _record_connections(monkeypatch)
    with pytest.raises(BackupConfigError):
        offsite.probe_target(endpoint=endpoint, bucket=bucket, credentials=_creds())
    with pytest.raises(BackupConfigError):
        offsite.OffsiteConfig(
            endpoint=endpoint, bucket=bucket, credentials=_creds(), tier=Tier.RECENT
        )
    with pytest.raises(BackupConfigError):
        offsite.OffsiteConfig(
            endpoint=endpoint,
            bucket="daily-bucket",
            credentials=_creds(),
            tier=Tier.DAILY,
            monthly_bucket=bucket,
            monthly_credentials=_creds(),
        )
    assert seen == []


# --- probe_target tests ----------------------------------------------------


def _probe(server: FakeS3Server) -> offsite.ProbeReport:
    return offsite.probe_target(
        endpoint=server.endpoint,
        bucket="probe-throwaway",
        credentials=_creds(),
        read_credentials=_creds(READ_ACCESS, READ_SECRET),
        ca_bundle=server.ca_bundle,
    )


def test_probe_target_b2_like_server_with_read_key_passes_and_recommends_etag_md5(
    tmp_path: Path,
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        report = _probe(server)
    assert report.passed is True
    assert report.versioning_enabled is True
    assert report.etag_matches_md5 is True
    assert report.object_lock == "compliance"
    assert report.recommended_proof == UploadProof.ETAG_MD5.value
    assert report.read_key_get_v1 is not None
    assert report.read_key_get_v1.status == "ok"
    assert report.bad_md5_put.status == "refused"
    assert report.checksum_sha256_put.status == "refused"
    assert report.if_none_match.status == "overwrote"
    assert report.write_key_list.status == "denied"
    assert report.write_key_get.status == "denied"
    assert report.write_key_delete_version.status == "denied"
    _assert_no_secrets(json.dumps(dataclasses.asdict(report)))


def test_probe_target_rustfs_like_server_recommends_sha256_echo(tmp_path: Path) -> None:
    with FakeS3Server(tmp_path, rustfs_behavior()) as server:
        report = _probe(server)
    assert report.passed is True
    assert report.object_lock == "compliance"
    assert report.recommended_proof == UploadProof.SHA256_ECHO.value
    assert report.if_none_match.status == "honoured"


def test_probe_target_fails_when_object_lock_disabled_even_with_write_only_key(
    tmp_path: Path,
) -> None:
    behavior = b2_etag_behavior(object_lock=False, enforce_key_permissions=True)
    with FakeS3Server(tmp_path, behavior) as server:
        report = _probe(server)
    assert report.versioning_enabled is True
    assert report.write_key_delete_version.status == "denied"
    assert report.read_key_get_v1 is not None
    assert report.read_key_get_v1.status == "ok"
    assert report.object_lock == "missing"
    assert report.passed is False


@pytest.mark.parametrize(
    ("overrides", "expected_lock"),
    [
        ({"object_lock_mode": "GOVERNANCE"}, "governance"),
        ({"object_lock_retain_seconds": -60}, "expired"),
        ({"retention_readable": False}, "not_measured"),
    ],
)
def test_probe_target_rejects_weak_expired_or_hidden_object_lock(
    tmp_path: Path,
    overrides: dict[str, object],
    expected_lock: str,
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior(**overrides)) as server:
        report = _probe(server)
    assert report.object_lock == expected_lock
    assert report.passed is False


def test_probe_target_without_read_credentials_reports_not_measured_and_fails(
    tmp_path: Path,
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        report = offsite.probe_target(
            endpoint=server.endpoint,
            bucket="probe-throwaway",
            credentials=_creds(WRITE_ACCESS, WRITE_SECRET),
            ca_bundle=server.ca_bundle,
        )
    assert report.object_lock == "not_measured"
    assert report.read_key_get_v1 is None
    assert report.passed is False


def test_probe_target_fails_when_server_accepts_bad_content_md5(tmp_path: Path) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior(accept_bad_md5=True)) as server:
        report = _probe(server)
    assert report.bad_md5_put.status == "accepted"
    assert report.passed is False


@pytest.mark.parametrize("allowed", ["list", "get", "delete-version"])
def test_probe_target_fails_when_write_key_can_do_one_thing_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allowed: str
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        handlers = {
            "list": "_handle_list_v2",
            "get": "_handle_get",
            "delete-version": "_handle_delete",
        }
        handler = getattr(server, handlers[allowed])

        def permissive(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            if allowed == "delete-version" and "versionId" in req.query:
                # Reports success and keeps the version, so only this check can fail.
                return 204, {}, b""
            strict = server.behavior
            server.behavior = replace(strict, enforce_key_permissions=False)
            try:
                return handler(req)
            finally:
                server.behavior = strict

        monkeypatch.setattr(server, handlers[allowed], permissive)
        report = _probe(server)
    steps = {
        "list": report.write_key_list.status,
        "get": report.write_key_get.status,
        "delete-version": report.write_key_delete_version.status,
    }
    assert steps.pop(allowed) == "allowed"
    assert set(steps.values()) == {"denied"}
    assert report.object_lock == "compliance"
    assert report.passed is False


@pytest.mark.parametrize(
    "step",
    ["bad_md5_put", "write_key_list", "write_key_get", "write_key_delete_version"],
)
def test_probe_target_treats_500_as_error_not_refused_or_denied(
    tmp_path: Path, step: str
) -> None:
    def hits(req: FakeS3Request) -> bool:
        if req.access_key != WRITE_ACCESS:
            return False
        return {
            "bad_md5_put": req.method == "PUT" and req.key.endswith("bad-md5.bin"),
            "write_key_list": req.method == "GET" and not req.key,
            "write_key_get": req.method == "GET" and bool(req.key),
            "write_key_delete_version": req.method == "DELETE"
            and "versionId" in req.query,
        }[step]

    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.add_failure(hits, status=500, code="InternalError")
        report = _probe(server)
    assert getattr(report, step).status == "error"
    assert report.object_lock == "compliance"
    assert report.passed is False


def test_probe_target_raises_backup_timeout_when_budget_expires(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _ExpiredBudget:
        def __init__(self, seconds: float) -> None:
            self.seconds = seconds

        def remaining(self, step: str) -> float:
            raise BackupTimeoutError(f"expired before {step}")

    monkeypatch.setattr(backup, "Budget", _ExpiredBudget)
    with (
        FakeS3Server(tmp_path, b2_etag_behavior()) as server,
        pytest.raises(BackupTimeoutError, match="expired"),
    ):
        _probe(server)


@pytest.mark.parametrize("last", range(1, 14))
def test_probe_target_raises_when_the_budget_ends_before_any_later_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, last: int
) -> None:
    calls = 0

    original = backup.Budget.remaining

    def remaining(self: backup.Budget, step: str) -> float:
        nonlocal calls
        calls += 1
        if calls > last:
            raise BackupTimeoutError(f"expired before {step}")
        return original(self, step)

    monkeypatch.setattr(backup.Budget, "remaining", remaining)
    with (
        FakeS3Server(tmp_path, b2_etag_behavior()) as server,
        pytest.raises(BackupTimeoutError, match="expired"),
    ):
        _probe(server)


@pytest.mark.parametrize("event", ["overwrite", "delete"])
def test_probe_target_fails_when_an_earlier_version_is_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, event: str
) -> None:
    """A server that returns version ids but keeps only some of the versions."""
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        original_put, original_delete = server._handle_put, server._handle_delete

        def put(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            result = original_put(req)
            if event == "overwrite":
                del server._store[req.bucket][req.key][:-1]
            return result

        def delete(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            if event == "delete" and "versionId" not in req.query:
                server._store[req.bucket][req.key].pop()
                return 204, {}, b""
            return original_delete(req)

        monkeypatch.setattr(server, "_handle_put", put)
        monkeypatch.setattr(server, "_handle_delete", delete)
        report = _probe(server)
    lost, kept = report.read_key_get_v1, report.read_key_get_v2
    if event == "delete":
        lost, kept = kept, lost
    assert lost is not None and lost.status == "error"
    assert kept is not None and kept.status == "ok"
    assert report.read_key_list_versions is not None
    assert report.read_key_list_versions.status == "missing_version"
    assert report.passed is False


def test_probe_target_report_never_repeats_what_the_server_says(tmp_path: Path) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.add_failure(
            lambda _req: True,
            status=403,
            code="AccessDenied",
            message=f"leak {WRITE_SECRET} {READ_SECRET}",
        )
        report = _probe(server)
    text = json.dumps(dataclasses.asdict(report))
    _assert_no_secrets(text)
    assert "leak" not in text
    assert report.recommended_proof is None
    assert report.object_lock == "not_measured"


def test_probe_target_touches_nothing_outside_its_prefix(tmp_path: Path) -> None:
    with FakeS3Server(
        tmp_path, b2_etag_behavior(object_lock=False, enforce_key_permissions=False)
    ) as server:
        conn = backup.S3ConnectionConfig(
            endpoint=server.endpoint,
            bucket="probe-throwaway",
            access_key_id=WRITE_ACCESS,
            secret_access_key=WRITE_SECRET,
            ca_bundle=server.ca_bundle,
        )
        client = backup.build_s3_client(conn)
        client.put_object(Bucket="probe-throwaway", Key="live/set.json.age", Body=b"x")
        client.close()
        server.reset_requests()
        report = _probe(server)
        assert server.current_body("probe-throwaway", "live/set.json.age") == b"x"
        assert all(
            req.key.startswith(report.prefix) for req in server.requests if req.key
        )


def test_probe_target_recommends_no_proof_when_a_wrong_md5_is_accepted(
    tmp_path: Path,
) -> None:
    behavior = b2_etag_behavior(accept_bad_md5=True, etag_mode="omit")
    with FakeS3Server(tmp_path, behavior) as server:
        assert _probe(server).recommended_proof is None


def test_probe_target_429_on_bad_md5_is_error_not_refused(tmp_path: Path) -> None:
    behavior = replace(
        b2_etag_behavior(),
        accept_bad_md5=True,
        etag_mode="omit",
    )
    with FakeS3Server(tmp_path, behavior) as server:
        server.fail_key_suffix(
            "bad-md5.bin", status=429, code="TooManyRequests", count=1
        )
        report = _probe(server)
    assert report.bad_md5_put.status == "error"
    assert report.passed is False


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
def test_probe_target_500_on_overwrite_or_delete_by_name_fails_passed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    method: str,
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        if method == "PUT":
            # The first PUT to step1.bin is valid_md5_put; fail only overwrite_put (the 2nd PUT).
            original_put = server._handle_put
            v1_puts = 0

            def fail_second_v1_put(
                req: FakeS3Request,
            ) -> tuple[int, dict[str, str], bytes]:
                nonlocal v1_puts
                if req.key.endswith("step1.bin"):
                    v1_puts += 1
                    if v1_puts == 2:
                        return 500, {}, b"<Error><Code>InternalError</Code></Error>"
                return original_put(req)

            monkeypatch.setattr(server, "_handle_put", fail_second_v1_put)
        else:
            original_delete = server._handle_delete
            v1_deletes = 0

            def fail_second_delete(
                req: FakeS3Request,
            ) -> tuple[int, dict[str, str], bytes]:
                nonlocal v1_deletes
                if req.key.endswith("step1.bin"):
                    v1_deletes += 1
                    if v1_deletes == 2:
                        return 500, {}, b"<Error><Code>InternalError</Code></Error>"
                return original_delete(req)

            monkeypatch.setattr(server, "_handle_delete", fail_second_delete)

        report = _probe(server)
    assert report.passed is False
    if method == "PUT":
        assert report.overwrite_put.status == "error"
    else:
        assert report.delete_by_name.status == "error"


def test_offsite_config_monthly_validation_boundaries() -> None:
    creds = _creds()
    with pytest.raises(BackupConfigError, match="must differ"):
        offsite.OffsiteConfig(
            endpoint="https://s3.example.test",
            bucket="same-bucket",
            credentials=creds,
            tier=Tier.DAILY,
            monthly_bucket="same-bucket",
            monthly_credentials=creds,
        )
    with pytest.raises(BackupConfigError, match="recent"):
        offsite.OffsiteConfig(
            endpoint="https://s3.example.test",
            bucket="recent-bucket",
            credentials=creds,
            tier=Tier.RECENT,
            monthly_bucket="monthly-bucket",
        )
    with pytest.raises(BackupConfigError, match="recent"):
        offsite.OffsiteConfig(
            endpoint="https://s3.example.test",
            bucket="recent-bucket",
            credentials=creds,
            tier=Tier.RECENT,
            monthly_credentials=creds,
        )


def test_load_credentials_rejects_oversize_non_utf8_non_printable_and_dir(
    tmp_path: Path,
) -> None:
    bad_dir = tmp_path / "creds"
    bad_dir.mkdir(mode=0o700)
    (bad_dir / "secretKey").write_text("ok\n", encoding="utf-8")

    # Oversize (> 1024 bytes)
    (bad_dir / "accessKey").write_bytes(b"a" * 1025)
    with pytest.raises(BackupConfigError, match="printable text"):
        offsite.load_credentials(bad_dir)

    # Invalid UTF-8
    (bad_dir / "accessKey").write_bytes(b"\xff\xfe")
    with pytest.raises(BackupConfigError, match="printable text"):
        offsite.load_credentials(bad_dir)

    # A header cannot carry it, and the error would name the character.
    (bad_dir / "accessKey").write_text("key\u2026\n", encoding="utf-8")
    with pytest.raises(BackupConfigError, match="ASCII") as excinfo:
        offsite.load_credentials(bad_dir)
    assert "2026" not in ascii(str(excinfo.value))

    # Embedded newline / non-printable
    (bad_dir / "accessKey").write_text("line1\nline2\n", encoding="utf-8")
    with pytest.raises(BackupConfigError, match="printable text"):
        offsite.load_credentials(bad_dir)

    # Non-regular file (directory)
    (bad_dir / "accessKey").unlink()
    (bad_dir / "accessKey").mkdir()
    with pytest.raises(BackupConfigError, match="not a regular file"):
        offsite.load_credentials(bad_dir)


def test_upload_two_file_set_without_vikunja_and_termination_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sealed, manifest = _make_sealed_folder(tmp_path, include_vikunja=False)
    messages: list[str] = []
    monkeypatch.setattr(offsite, "write_termination_message", messages.append)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        report = _run_upload(
            sealed,
            _config(server, bucket=_RECENT_BUCKET, tier=Tier.RECENT),
        )
    assert report.uploads[0].keys == (
        f"{manifest.prefix}platform.dump.age",
        f"{manifest.prefix}set.json.age",
    )
    assert len(messages) == 1
    assert f"recent:s3://{_RECENT_BUCKET}/{manifest.prefix}(2)" in messages[0]


def test_probe_target_unversioned_and_content_md5_only_and_list_scoping(
    tmp_path: Path,
) -> None:
    behavior = FakeS3Behavior(
        versioned=False,
        etag_mode="omit",
        checksum_sha256_mode="omit",
        if_none_match_mode="reject",
    )
    with FakeS3Server(tmp_path, behavior) as server:
        report = _probe(server)
        list_reqs = [
            req
            for req in server.requests
            if req.method == "GET"
            and ("list-type" in req.query or "versions" in req.query)
        ]
    assert report.passed is False
    assert report.versioning_enabled is False
    assert report.write_key_delete_version.status == "skipped_no_version_id"
    assert report.read_key_get_v1 is not None
    assert report.read_key_get_v1.status == "skipped_no_version_id"
    assert report.read_key_list_versions is not None
    assert report.read_key_list_versions.status == "missing_version"
    assert report.object_lock == "not_measured"
    assert report.checksum_sha256_put.status == "ignored"
    assert report.recommended_proof == "content-md5-only"
    assert report.if_none_match.status == "refused"
    assert list_reqs
    for req in list_reqs:
        assert req.query.get("prefix") == [report.prefix]
        assert req.query.get("max-keys") == ["10"]


def test_probe_target_read_key_mismatch_and_bounded_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    closed_clients = 0
    limits: list[float] = []
    original_build = backup.build_s3_client

    def tracking_build(
        config: backup.S3Target,
        *,
        timeout_s: float | None = None,
        connect_timeout_s: float = backup.DEFAULT_CONNECT_TIMEOUT_S,
    ) -> object:
        assert timeout_s is not None
        limits.append(timeout_s)
        client = original_build(
            config, timeout_s=timeout_s, connect_timeout_s=connect_timeout_s
        )
        orig_close = client.close

        def tracked_close() -> None:
            nonlocal closed_clients
            closed_clients += 1
            orig_close()

        client.close = tracked_close
        return client

    monkeypatch.setattr(backup, "build_s3_client", tracking_build)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        orig_get = server._handle_get

        def corrupt_read_v1(
            req: FakeS3Request,
        ) -> tuple[int, dict[str, str], bytes]:
            status, headers, body = orig_get(req)
            if status == 200 and req.access_key == READ_ACCESS:
                return status, headers, b"corrupted" * 100
            return status, headers, body

        monkeypatch.setattr(server, "_handle_get", corrupt_read_v1)
        report = _probe(server)
    assert report.read_key_get_v1 is not None
    assert report.read_key_get_v1.status == "mismatch"
    assert report.passed is False
    assert closed_clients == 14
    assert all(0 < limit <= 600 for limit in limits)


@pytest.mark.parametrize("failing_suffix", ["sha256.bin", "if-none-match.bin"])
def test_probe_target_500_on_feature_probe_marks_error_and_fails_passed(
    tmp_path: Path, failing_suffix: str
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.fail_key_suffix(failing_suffix, status=500, code="InternalError")
        report = _probe(server)
    assert report.passed is False
    if failing_suffix == "sha256.bin":
        assert report.checksum_sha256_put.status == "error"
    else:
        assert report.if_none_match.status == "error"


@pytest.mark.parametrize(
    "broken", ["read_key_list_versions", "read_key_get_v1", "read_key_get_v2"]
)
def test_probe_target_fails_when_one_read_back_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        original = server._handle_get

        def corrupt(req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
            status, headers, body = original(req)
            wanted = b"probe-v1" if broken == "read_key_get_v1" else b"probe-v2"
            return status, headers, b"corrupted" if wanted in body else body

        if broken == "read_key_list_versions":
            server.add_failure(lambda req: "versions" in req.query)
        else:
            monkeypatch.setattr(server, "_handle_get", corrupt)
        report = _probe(server)
    steps = {
        "read_key_list_versions": report.read_key_list_versions,
        "read_key_get_v1": report.read_key_get_v1,
        "read_key_get_v2": report.read_key_get_v2,
    }
    assert [n for n, step in steps.items() if step and step.status != "ok"] == [broken]
    assert report.object_lock == "compliance"
    assert report.passed is False


def test_probe_target_passes_when_the_write_key_cannot_delete_by_name(
    tmp_path: Path,
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.add_failure(
            lambda req: req.method == "DELETE" and "versionId" not in req.query,
            status=403,
            code="AccessDenied",
        )
        report = _probe(server)
    assert report.delete_by_name.status == "denied"
    assert report.passed is True


def test_probe_target_counts_501_as_an_unsupported_feature(tmp_path: Path) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        for name in ("sha256.bin", "if-none-match.bin"):
            server.fail_key_suffix(name, status=501, code="NotImplemented")
        report = _probe(server)
    assert report.checksum_sha256_put.status == "refused"
    assert report.if_none_match.status == "refused"
    assert report.passed is True


@pytest.mark.parametrize("code", sorted(offsite._NO_LOCK_CODES))
def test_probe_target_reports_a_missing_lock_for_each_server_answer(
    tmp_path: Path, code: str
) -> None:
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        server.add_failure(lambda req: "retention" in req.query, status=400, code=code)
        report = _probe(server)
    assert report.object_lock == "missing"
    assert report.passed is False


def test_probe_target_uses_the_right_key_pair_and_region(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen = _record_connections(monkeypatch)
    with FakeS3Server(tmp_path, b2_etag_behavior()) as server:
        offsite.probe_target(
            endpoint=server.endpoint,
            bucket="probe-throwaway",
            credentials=_creds(),
            read_credentials=_creds(READ_ACCESS, READ_SECRET),
            region="eu-central-1",
            ca_bundle=server.ca_bundle,
        )
    assert [(c.access_key_id, c.secret_access_key, c.region) for c in seen] == [
        *[(WRITE_ACCESS, WRITE_SECRET, "eu-central-1")] * 10,
        *[(READ_ACCESS, READ_SECRET, "eu-central-1")] * 4,
    ]

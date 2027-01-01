"""The pre-migration backup: configuration, dump, verification, upload, and CLI wiring."""

import base64
import hashlib
import json
import logging
import os
import re
import shutil
import signal
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
import pytest
from _backup_support import (
    AGE_HEADER,
    SENTINEL,
    DecryptError,
    Identity,
    MemoryWriter,
    RejectingWriter,
    backup_config,
    backup_environment,
    decrypt,
    new_identity,
)
from _migration_support import (
    DbEnv,
    PgServer,
    connect,
    packaged_head,
    run_sql,
    scalar,
    write_test_revision,
)
from botocore.exceptions import EndpointConnectionError
from botocore.stub import ANY, Stubber

from agent_director_db import (
    backup,
    backup_crypto,
    backup_types,
    cli,
    migrate,
    termination,
)
from agent_director_db.backup_types import (
    BackupConfigError,
    BackupNotConfigured,
    BackupPreflightError,
    BackupTimeoutError,
    BackupUploadError,
    BackupVerificationError,
    DumpBlockedError,
    LazyBackupHook,
)
from agent_director_db.locks import SERVER_KEEPALIVES

_BACKUP_VARIABLES = (
    "DB_BACKUP_S3_ENDPOINT",
    "AWS_CA_BUNDLE",
    "DB_BACKUP_AGE_RECIPIENTS",
    "DB_BACKUP_BUCKET",
    "DB_BACKUP_SCRATCH_DIR",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
)
_NEXT_REVISION = "9001_backup_probe"


@pytest.fixture
def identity() -> Identity:
    return new_identity()


@pytest.fixture
def environ(
    tmp_path: Path,
    migrated_db: DbEnv,
    pg_server: PgServer,
    identity: Identity,
) -> dict[str, str]:
    return backup_environment(
        tmp_path, [str(identity.to_public())], migrated_db.owner, pg_server.bin_dir
    )


def _scratch(environ: Mapping[str, str]) -> Path:
    return Path(environ["DB_BACKUP_SCRATCH_DIR"])


class RunSpy:
    """Delegates to the real ``_run_process`` and records every call."""

    def __init__(
        self,
        override: Callable[[list[str]], "subprocess.CompletedProcess[str] | None"]
        | None = None,
    ) -> None:
        self._real = backup._run_process
        self._override = override
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.dump_modes: list[int] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> Any:
        self.calls.append((list(argv), kwargs))
        if self._override is not None:
            replaced = self._override(list(argv))
            if replaced is not None:
                return replaced
        result = self._real(argv, **kwargs)
        for arg in argv:
            if arg.startswith("--file="):
                self.dump_modes.append(stat.S_IMODE(Path(arg[7:]).stat().st_mode))
        return result

    def tool_calls(self, name: str) -> list[list[str]]:
        return [argv for argv, _ in self.calls if Path(argv[0]).name == name]


def _spy(monkeypatch: pytest.MonkeyPatch, **kwargs: Any) -> RunSpy:
    spy = RunSpy(**kwargs)
    monkeypatch.setattr(backup, "_run_process", spy)
    return spy


def _completed(
    argv: list[str], returncode: int = 0, stdout: str = "", stderr: str = ""
) -> "subprocess.CompletedProcess[str]":
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def _fake_tool(directory: Path, command: str) -> str:
    tool = directory / "pg_dump"
    tool.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
    tool.chmod(0o700)
    return str(tool)


def _hook(
    environ: Mapping[str, str], writer: MemoryWriter | RejectingWriter | None = None
) -> backup.PgDumpBackup:
    return backup.PgDumpBackup(
        backup_config(environ),
        writer=writer if writer is not None else MemoryWriter(),
        environ=environ,
    )


def _stored_revision(env: Mapping[str, str]) -> str:
    return str(scalar(env, "SELECT version_num FROM alembic_version"))


def _apply_environment(
    monkeypatch: pytest.MonkeyPatch, environ: Mapping[str, str]
) -> None:
    for name in list(os.environ):
        if name.startswith(("PG", "DB_BACKUP_", "AWS_")):
            monkeypatch.delenv(name)
    for name, value in environ.items():
        monkeypatch.setenv(name, value)


def _use_writer(
    monkeypatch: pytest.MonkeyPatch, writer: MemoryWriter | RejectingWriter
) -> None:
    """Make the CLI factory build ``writer`` instead of a real S3 client."""

    def build(_config: backup.BackupConfig) -> MemoryWriter | RejectingWriter:
        return writer

    monkeypatch.setattr(backup, "S3ObjectWriter", build)


def _pending_revision(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, statement: str
) -> None:
    versions = tmp_path / "versions"
    versions.mkdir()
    write_test_revision(versions, _NEXT_REVISION, packaged_head(), [statement])
    monkeypatch.setattr(migrate, "EXTRA_VERSION_LOCATIONS", [str(versions)])


# --- configuration -----------------------------------------------------------


def test_missing_recipients_refuses(environ: dict[str, str]) -> None:
    for blank in ("", "  \n "):
        with pytest.raises(BackupNotConfigured) as caught:
            backup.BackupConfig.from_environment(
                {**environ, "DB_BACKUP_AGE_RECIPIENTS": blank}
            )
        assert caught.value.variable == "DB_BACKUP_AGE_RECIPIENTS"
    without = {k: v for k, v in environ.items() if k != "DB_BACKUP_AGE_RECIPIENTS"}
    with pytest.raises(BackupNotConfigured, match="DB_BACKUP_AGE_RECIPIENTS"):
        backup.BackupConfig.from_environment(without)


@pytest.mark.parametrize("variable", _BACKUP_VARIABLES)
def test_each_missing_variable_is_named_and_its_value_never_is(
    environ: dict[str, str], variable: str
) -> None:
    without = {k: v for k, v in environ.items() if k != variable}
    with pytest.raises(BackupNotConfigured) as caught:
        backup.BackupConfig.from_environment(without)
    assert caught.value.variable == variable
    assert "writer-secret" not in str(caught.value)


def test_a_valid_environment_builds_a_config_with_the_default_region(
    environ: dict[str, str],
) -> None:
    config = backup.BackupConfig.from_environment(environ)
    assert config.region == "us-east-1"
    assert config.bucket == "platform-db-backups"
    assert config.endpoint == "https://rustfs.test:9000"
    assert "writer-secret" not in repr(config)
    region = backup.BackupConfig.from_environment(
        {**environ, "AWS_REGION": "eu-west-1"}
    )
    assert region.region == "eu-west-1"


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://rustfs.test:9000",
        "rustfs.test:9000",
        "https://" + "user:pw@rustfs.test:9000",
        "https://rustfs.test:9000/prefix",
        "https://rustfs.test:9000?x=1",
        "https://rustfs.test:9000#frag",
        "https://",
        "https://rustfs.test:99999",
        "https://rustfs.test:9000/?",
        "https://rustfs .test:9000",
        "https://rustfs.test:9000\n",
    ],
)
def test_unsafe_endpoints_are_rejected(environ: dict[str, str], endpoint: str) -> None:
    with pytest.raises(BackupConfigError) as caught:
        backup.BackupConfig.from_environment(
            {**environ, "DB_BACKUP_S3_ENDPOINT": endpoint}
        )
    assert "pw" not in str(caught.value)


@pytest.mark.parametrize(
    "bucket",
    ["ab", "UPPER-case", "has_underscore", "a..b", "10.0.0.1", "-lead", "x" * 64],
)
def test_invalid_bucket_names_are_rejected(
    environ: dict[str, str], bucket: str
) -> None:
    with pytest.raises(BackupConfigError, match="DB_BACKUP_BUCKET"):
        backup.BackupConfig.from_environment({**environ, "DB_BACKUP_BUCKET": bucket})


def test_scratch_and_ca_bundle_paths_are_validated(
    environ: dict[str, str], tmp_path: Path
) -> None:
    for name, value in (
        ("DB_BACKUP_SCRATCH_DIR", "relative/dir"),
        ("DB_BACKUP_SCRATCH_DIR", str(tmp_path / "absent")),
        ("DB_BACKUP_SCRATCH_DIR", str(tmp_path / "ca.pem")),
        ("AWS_CA_BUNDLE", "relative.pem"),
        ("AWS_CA_BUNDLE", str(tmp_path / "absent.pem")),
    ):
        with pytest.raises(BackupConfigError, match=name):
            backup.BackupConfig.from_environment({**environ, name: value})


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
def test_a_read_only_scratch_directory_is_rejected(
    environ: dict[str, str], tmp_path: Path
) -> None:
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    with pytest.raises(BackupConfigError, match="writable"):
        backup.BackupConfig.from_environment(
            {**environ, "DB_BACKUP_SCRATCH_DIR": str(locked)}
        )


def test_missing_config_refuses(
    migrated_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pending_revision(tmp_path, monkeypatch, "CREATE TABLE public.never_made (id int)")
    _apply_environment(monkeypatch, migrated_db.owner)
    before = _stored_revision(migrated_db.owner)

    assert cli.main(["upgrade", "--lock-timeout", "30"]) == 1

    assert _stored_revision(migrated_db.owner) == before
    assert scalar(migrated_db.owner, "SELECT to_regclass('public.never_made')") is None
    assert "DB_BACKUP_S3_ENDPOINT" in capsys.readouterr().err


def test_no_backup_env_needed_when_not_pending(
    fresh_db: DbEnv, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _apply_environment(monkeypatch, fresh_db.owner)

    assert cli.main(["upgrade", "--lock-timeout", "60"]) == 0
    assert "fresh install; no backup" in capsys.readouterr().out
    assert cli.main(["upgrade", "--lock-timeout", "60"]) == 0
    assert "up to date" in capsys.readouterr().out


def test_the_lazy_hook_builds_nothing_until_a_backup_is_needed() -> None:
    built: list[str] = []

    class Inner:
        def before_upgrade(self, from_rev: str, to_rev: str) -> None:
            built.append(f"{from_rev}>{to_rev}")

    def factory() -> Inner:
        built.append("factory")
        return Inner()

    hook = LazyBackupHook(factory)
    assert built == []
    hook.before_upgrade("a", "b")
    assert built == ["factory", "a>b"]


# --- the S3 writer -----------------------------------------------------------


def test_the_s3_client_is_path_style_with_explicit_credentials_and_verified_tls(
    environ: dict[str, str],
) -> None:
    config = backup_config(environ)
    client = backup.build_s3_client(config)
    meta = client.meta
    assert meta.endpoint_url == "https://rustfs.test:9000"
    assert meta.config.s3["addressing_style"] == "path"
    assert meta.config.request_checksum_calculation == "when_required"
    assert meta.config.response_checksum_validation == "when_required"
    assert client._request_signer._credentials.access_key == "writer-key"
    assert client._endpoint.http_session._verify == environ["AWS_CA_BUNDLE"]


def _plain_and_digests(tmp_path: Path) -> tuple[Path, str, str, str]:
    path = tmp_path / "x.dump.age"
    path.write_bytes(b"ciphertext bytes")
    digests = backup_crypto.digest_file(path)
    expected = base64.b64encode(bytes.fromhex(digests.sha256_hex)).decode()
    return path, digests.sha256_hex, digests.md5_b64, expected


def test_put_sends_one_put_object_with_both_digests_and_accepts_the_echo(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, expected = _plain_and_digests(tmp_path)
    client = backup.build_s3_client(backup_config(environ))
    writer = backup.S3ObjectWriter(backup_config(environ), client=client)
    with Stubber(client) as stubber:
        stubber.add_response(
            "put_object",
            {"ChecksumSHA256": expected, "ETag": '"abc"'},
            {
                "Bucket": "platform-db-backups",
                "Key": "db/a_to_b/k.dump.age",
                "Body": ANY,
                "ContentLength": path.stat().st_size,
                "ContentMD5": md5_b64,
                "ChecksumSHA256": expected,
            },
        )
        writer.put(path, "db/a_to_b/k.dump.age", sha_hex, md5_b64)
        stubber.assert_no_pending_responses()


@pytest.mark.parametrize("echo", [None, "AAAA", ""])
def test_a_missing_or_different_echoed_checksum_is_an_upload_error(
    environ: dict[str, str], tmp_path: Path, echo: str | None
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    client = backup.build_s3_client(backup_config(environ))
    writer = backup.S3ObjectWriter(backup_config(environ), client=client)
    response: dict[str, Any] = {"ETag": '"abc"'}
    if echo is not None:
        response["ChecksumSHA256"] = echo
    with Stubber(client) as stubber:
        stubber.add_response("put_object", response)
        with pytest.raises(BackupUploadError, match="not confirmed"):
            writer.put(path, "k.dump.age", sha_hex, md5_b64)


def test_a_server_refusal_and_a_network_failure_are_upload_errors(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    client = backup.build_s3_client(backup_config(environ))
    writer = backup.S3ObjectWriter(backup_config(environ), client=client)
    with Stubber(client) as stubber:
        stubber.add_client_error("put_object", "BadDigest", http_status_code=400)
        with pytest.raises(BackupUploadError, match="BadDigest"):
            writer.put(path, "k.dump.age", sha_hex, md5_b64)

    class Broken:
        def put_object(self, **_: Any) -> None:
            raise EndpointConnectionError(endpoint_url="https://rustfs.test:9000")

    with pytest.raises(BackupUploadError, match="EndpointConnectionError"):
        backup.S3ObjectWriter(backup_config(environ), client=Broken()).put(
            path, "k.dump.age", sha_hex, md5_b64
        )


def test_the_writer_only_ever_calls_put_object(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, expected = _plain_and_digests(tmp_path)
    calls: list[str] = []

    class Recording:
        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            calls.append("put_object")
            assert kwargs["Body"].read() == b"ciphertext bytes"
            return {
                "ResponseMetadata": {"HTTPStatusCode": 200},
                "ChecksumSHA256": expected,
            }

        def __getattr__(self, name: str) -> Any:
            calls.append(name)
            raise AssertionError(f"unexpected client call {name}")

    backup.S3ObjectWriter(backup_config(environ), client=Recording()).put(
        path, "k.dump.age", sha_hex, md5_b64
    )
    assert calls == ["put_object"]


def test_dumps_above_the_single_request_limit_are_refused(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    monkeypatch.setattr(backup, "MAX_SINGLE_PUT_BYTES", 4)

    class Never:
        def put_object(self, **_: Any) -> None:
            raise AssertionError("must not upload")

    with pytest.raises(BackupUploadError, match="single-request"):
        backup.S3ObjectWriter(backup_config(environ), client=Never()).put(
            path, "k.dump.age", sha_hex, md5_b64
        )


def test_the_backup_module_never_uses_managed_transfers_or_listing() -> None:
    source = Path(backup.__file__).read_text(encoding="utf-8")
    code = "\n".join(
        line for line in source.splitlines() if not line.lstrip().startswith("#")
    )
    for forbidden in (
        "upload_file",
        "upload_fileobj",
        "head_bucket",
        "list_objects",
        "get_object",
        "verify=False",
        "set_stream_logger",
        "os.environ[",
    ):
        assert forbidden not in code, forbidden


def test_build_s3_client_verifies_tls_without_a_ca_bundle() -> None:
    conn = backup.S3ConnectionConfig(
        endpoint="https://s3.example.test",
        bucket="platform-db-backups",
        access_key_id="writer-key",
        secret_access_key="writer-secret",
        ca_bundle=None,
    )
    client = backup.build_s3_client(conn)
    assert client._endpoint.http_session._verify is True


@pytest.mark.parametrize("etag_style", ["quoted", "unquoted"])
def test_put_etag_md5_accepts_quoted_and_unquoted_matching_etag(
    environ: dict[str, str], tmp_path: Path, etag_style: str
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    md5_hex = base64.b64decode(md5_b64).hex().lower()
    etag = f'"{md5_hex}"' if etag_style == "quoted" else md5_hex
    client = backup.build_s3_client(backup_config(environ))
    writer = backup.S3ObjectWriter(
        backup_config(environ), client=client, proof=backup_types.UploadProof.ETAG_MD5
    )
    with Stubber(client) as stubber:
        stubber.add_response(
            "put_object",
            {"ETag": etag},
            {
                "Bucket": "platform-db-backups",
                "Key": "k.dump.age",
                "Body": ANY,
                "ContentLength": path.stat().st_size,
                "ContentMD5": md5_b64,
            },
        )
        writer.put(path, "k.dump.age", sha_hex, md5_b64)
        stubber.assert_no_pending_responses()


@pytest.mark.parametrize(
    "etag",
    [None, "", '"00000000000000000000000000000000"', '"deadbeef-2"'],
)
def test_put_etag_md5_rejects_missing_wrong_or_multipart_etag(
    environ: dict[str, str], tmp_path: Path, etag: str | None
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    client = backup.build_s3_client(backup_config(environ))
    writer = backup.S3ObjectWriter(
        backup_config(environ), client=client, proof=backup_types.UploadProof.ETAG_MD5
    )
    response: dict[str, Any] = {} if etag is None else {"ETag": etag}
    with Stubber(client) as stubber:
        stubber.add_response("put_object", response)
        with pytest.raises(BackupUploadError, match="not confirmed"):
            writer.put(path, "k.dump.age", sha_hex, md5_b64)


def test_put_content_md5_only_accepts_2xx_without_echo_or_etag(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    client = backup.build_s3_client(backup_config(environ))
    writer = backup.S3ObjectWriter(
        backup_config(environ),
        client=client,
        proof=backup_types.UploadProof.CONTENT_MD5_ONLY,
    )
    with Stubber(client) as stubber:
        stubber.add_response(
            "put_object",
            {},
            {
                "Bucket": "platform-db-backups",
                "Key": "k.dump.age",
                "Body": ANY,
                "ContentLength": path.stat().st_size,
                "ContentMD5": md5_b64,
            },
        )
        writer.put(path, "k.dump.age", sha_hex, md5_b64)
        stubber.assert_no_pending_responses()


def test_put_within_never_reports_a_dead_worker_as_an_upload(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)

    class DyingClient:
        def put_object(self, **_kwargs: object) -> dict[str, str]:
            raise SystemExit(3)

    writer = backup.S3ObjectWriter(backup_config(environ), client=DyingClient())
    with pytest.raises(SystemExit):
        writer.put_within(
            path, "k.dump.age", sha_hex, md5_b64, timeout_s=5.0, stall_s=5.0
        )


def test_put_within_timeout_bounds_slow_client_construction(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    release = threading.Event()

    def slow_build(*_args: object, **_kwargs: object) -> object:
        release.wait(5.0)
        return object()

    monkeypatch.setattr(backup, "build_s3_client", slow_build)
    writer = backup.S3ObjectWriter(backup_config(environ))
    try:
        with pytest.raises(BackupTimeoutError):
            writer.put_within(
                path, "k.dump.age", sha_hex, md5_b64, timeout_s=0.05, stall_s=0.05
            )
    finally:
        release.set()


@pytest.mark.parametrize("bad_class", ["", "has space", "bad\nclass", "caf\xe9"])
def test_validate_storage_class_rejects_invalid_tokens(bad_class: str) -> None:
    with pytest.raises(BackupConfigError, match="storage_class"):
        backup.validate_storage_class(bad_class)


def test_upload_with_retries_stops_at_the_first_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(backup, "_sleep", _no_sleep)
    path = tmp_path / "f.age"
    path.write_bytes(b"data")
    calls = 0

    class FlakyWriter:
        def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
            raise AssertionError("put_within should be used")

        def put_within(
            self,
            _path: Path,
            _key: str,
            _sha: str,
            _md5: str,
            *,
            timeout_s: float,
            stall_s: float,
        ) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise BackupUploadError("transient 500")

    backup.upload_with_retries(
        FlakyWriter(),
        path,
        "k.age",
        "0" * 64,
        base64.b64encode(b"\x00" * 16).decode(),
        backup.Budget(30.0),
        attempts=3,
        backoff_s=0.1,
    )
    assert calls == 2


def test_expected_file_mismatch_fails_immediately_without_retries(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    sleeps: list[float] = []
    monkeypatch.setattr(backup, "_sleep", sleeps.append)
    built = 0

    def fail_if_called(*_args: object, **_kwargs: object) -> object:
        nonlocal built
        built += 1
        raise AssertionError("S3 client must not be constructed on local stat mismatch")

    monkeypatch.setattr(backup, "build_s3_client", fail_if_called)
    writer = backup.S3ObjectWriter(backup_config(environ))
    with pytest.raises(BackupUploadError, match="file changed after verification"):
        backup.upload_with_retries(
            writer,
            path,
            "k.dump.age",
            sha_hex,
            md5_b64,
            backup.Budget(30.0),
            attempts=3,
            backoff_s=1.0,
            expected_file=backup.FileIdentity(0, 0, 999_999),
        )
    assert built == 0
    assert sleeps == []


def test_a_signal_stops_an_upload_that_is_still_sending(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    stopped = threading.Event()
    main_thread = threading.get_ident()

    class EndlessClient:
        def put_object(self, *, Body: Any, **_kwargs: object) -> dict[str, str]:
            # Only a signal to the main thread interrupts its wait for the worker.
            signal.pthread_kill(main_thread, signal.SIGTERM)
            deadline = time.monotonic() + 10
            try:
                while time.monotonic() < deadline:
                    Body.read(1)
            except Exception:
                stopped.set()
                raise
            return {}

    writer = backup.S3ObjectWriter(backup_config(environ), client=EndlessClient())
    with pytest.raises(SystemExit) as excinfo:
        termination.run_until_signal(
            lambda: writer.put_within(
                path, "k.dump.age", sha_hex, md5_b64, timeout_s=10.0, stall_s=10.0
            ),
            cleanup=lambda: None,
        )
    assert excinfo.value.code == 143
    assert stopped.wait(5.0)


def test_a_signal_while_the_upload_thread_starts_abandons_the_upload(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    connecting = threading.Event()
    interrupted = threading.Event()
    workers: list[threading.Thread] = []
    requests: list[str] = []
    real_start = threading.Thread.start

    class RecordingClient:
        def put_object(self, *, Key: str, **_kwargs: object) -> dict[str, str]:
            requests.append(Key)
            return {}

        def close(self) -> None:
            pass

    def connect(*_args: object, **_kwargs: object) -> RecordingClient:
        connecting.set()
        assert interrupted.wait(5.0)
        return RecordingClient()

    def interrupted_start(thread: threading.Thread) -> None:
        real_start(thread)
        workers.append(thread)
        assert connecting.wait(5.0)
        raise SystemExit(143)

    monkeypatch.setattr(backup, "build_s3_client", connect)
    monkeypatch.setattr(threading.Thread, "start", interrupted_start)
    writer = backup.S3ObjectWriter(backup_config(environ))
    with pytest.raises(SystemExit):
        writer.put_within(
            path, "k.dump.age", sha_hex, md5_b64, timeout_s=10.0, stall_s=10.0
        )
    interrupted.set()
    workers[0].join(5.0)
    assert not workers[0].is_alive()
    assert requests == []


def test_a_writer_that_cannot_check_its_file_is_refused(tmp_path: Path) -> None:
    writer = MemoryWriter()
    with pytest.raises(BackupConfigError, match="cannot check"):
        backup.upload_with_retries(
            writer,
            tmp_path / "f.age",
            "k.age",
            "0" * 64,
            base64.b64encode(b"\x00" * 16).decode(),
            backup.Budget(30.0),
            expected_file=backup.FileIdentity(1, 2, 3),
        )
    assert writer.puts == []


def test_s3_object_writer_closes_internally_built_clients(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, sha_b64 = _plain_and_digests(tmp_path)
    closed = 0

    class FakeClient:
        def put_object(self, **_kwargs: object) -> dict[str, str]:
            return {"ChecksumSHA256": sha_b64}

        def close(self) -> None:
            nonlocal closed
            closed += 1

    def fake_build(*_args: object, **_kwargs: object) -> FakeClient:
        return FakeClient()

    monkeypatch.setattr(backup, "build_s3_client", fake_build)
    writer = backup.S3ObjectWriter(backup_config(environ))
    writer.put(path, "k1.dump.age", sha_hex, md5_b64)
    writer.put_within(path, "k2.dump.age", sha_hex, md5_b64, timeout_s=5.0, stall_s=5.0)
    assert closed == 2


@pytest.mark.parametrize("bad_connect", [0.0, -1.0, float("nan"), float("inf")])
def test_connect_timeout_s_rejects_non_positive_or_non_finite(
    environ: dict[str, str], bad_connect: float
) -> None:
    cfg = backup_config(environ)
    with pytest.raises(BackupConfigError, match="connect_timeout_s"):
        backup.build_s3_client(cfg, connect_timeout_s=bad_connect)
    with pytest.raises(BackupConfigError, match="connect_timeout_s"):
        backup.S3ObjectWriter(cfg, connect_timeout_s=bad_connect)


def test_connect_timeout_s_forwarded_and_clamped_by_timeout_s(
    environ: dict[str, str],
) -> None:
    cfg = backup_config(environ)
    writer = backup.S3ObjectWriter(cfg, connect_timeout_s=2.5)
    with writer._connected(10.0) as client:
        assert client._client_config.connect_timeout == 2.5
        assert client._client_config.read_timeout == 10.0
    with writer._connected(1.0) as clamped:
        assert clamped._client_config.connect_timeout == 1.0
        assert clamped._client_config.read_timeout == 1.0


# --- client/server preflight -------------------------------------------------


def test_an_older_pg_dump_than_the_server_is_refused(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def older(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if argv[1:] == ["--version"]:
            return _completed(argv, stdout="pg_dump (PostgreSQL) 17.6\n")
        return None

    spy = _spy(monkeypatch, override=older)
    writer = MemoryWriter()
    with pytest.raises(BackupPreflightError, match="older than server 18"):
        _hook(environ, writer).before_upgrade("a", "b")
    assert spy.tool_calls("pg_dump") == [[spy.calls[0][0][0], "--version"]]
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


@pytest.mark.parametrize("database", ["a/b", "..", "a..b", "-x", "", "x" * 64])
def test_a_database_name_that_is_not_key_safe_is_refused(
    environ: dict[str, str], database: str
) -> None:
    writer = MemoryWriter()
    with pytest.raises(BackupNotConfigured) as caught:
        _hook({**environ, "PGDATABASE": database}, writer).before_upgrade("a", "b")
    assert caught.value.variable == "PGDATABASE"
    assert database not in str(caught.value) or database == ""
    assert writer.puts == []


def test_a_plain_database_name_is_accepted(environ: dict[str, str]) -> None:
    writer = MemoryWriter()
    env = {**environ, "PGDATABASE": environ["PGDATABASE"]}
    _hook(env, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert writer.puts[0].key.startswith(f"migration-backups/{environ['PGDATABASE']}/")


def test_a_missing_pg_dump_is_a_preflight_error(
    environ: dict[str, str], tmp_path: Path
) -> None:
    broken = {**environ, "PATH": str(tmp_path / "nowhere")}
    with pytest.raises(BackupPreflightError, match="pg_dump was not found"):
        _hook(broken).before_upgrade("a", "b")


# --- dump, verification, encryption, upload ----------------------------------


def _seed(env: Mapping[str, str]) -> None:
    with connect(env) as connection:
        run_sql(connection, "CREATE TABLE public.seed_rows (id int, note text)")
        run_sql(
            connection, "INSERT INTO public.seed_rows VALUES (1, 'one'), (2, 'two')"
        )


def _decrypt(data: bytes, identity: Identity) -> bytes:
    return decrypt(data, identity)


def test_the_dump_is_verified_encrypted_and_uploaded(
    environ: dict[str, str],
    migrated_db: DbEnv,
    identity: Identity,
    pg_server: PgServer,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _seed(migrated_db.owner)
    spy = _spy(monkeypatch)
    writer = MemoryWriter()
    head = packaged_head()

    receipt = _hook(environ, writer).before_upgrade(head, _NEXT_REVISION)

    (put,) = writer.puts
    assert put.key.startswith(
        f"migration-backups/{migrated_db.database}/{head}_to_{_NEXT_REVISION}/"
    )
    assert put.key.endswith(".dump.age")
    assert re.search(r"/\d{8}T\d{6}Z-[0-9a-f]{12}\.dump\.age$", put.key)
    assert put.data.startswith(AGE_HEADER)
    assert b"PGDMP" not in put.data

    plain = _decrypt(put.data, identity)
    assert plain.startswith(b"PGDMP")
    assert hashlib.sha256(plain).hexdigest() == receipt.plain_sha256
    assert (
        hashlib.sha256(put.data).hexdigest() == receipt.cipher_sha256 == put.sha256_hex
    )
    assert receipt.key == put.key
    assert receipt.recipient_fingerprints == (
        backup_crypto.recipient_fingerprint(str(identity.to_public())),
    )
    with pytest.raises(DecryptError):
        _decrypt(put.data, new_identity())

    dump_path = tmp_path / "check.dump"
    dump_path.write_bytes(plain)
    listing = subprocess.run(
        [str(pg_server.bin_dir / "pg_restore"), "--list", str(dump_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "TABLE public alembic_version" in listing.stdout
    assert "TABLE public seed_rows" in listing.stdout

    assert spy.dump_modes == [0o600]
    assert [p.name for p in _scratch(environ).iterdir()] == ["receipt.json"]


def test_subprocess_calls_use_an_absolute_tool_a_list_argv_and_a_clean_environment(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    spy = _spy(monkeypatch)
    noisy = {**environ, "AWS_SECRET_ACCESS_KEY": "writer-secret", "HOME": "/home/x"}
    _hook(noisy).before_upgrade(packaged_head(), _NEXT_REVISION)

    assert len(spy.tool_calls("pg_dump")) == 2  # --version, then the dump
    assert len(spy.tool_calls("pg_restore")) == 1
    for argv, kwargs in spy.calls:
        assert isinstance(argv, list)
        assert Path(argv[0]).is_absolute()
        assert SENTINEL not in " ".join(argv)
        assert not kwargs.get("shell", False)
        assert kwargs["umask"] == 0o077
        env = kwargs["env"]
        assert all(name == "PATH" or name.startswith("PG") for name in env)
        assert env["PGPASSWORD"] == SENTINEL
        assert "AWS_SECRET_ACCESS_KEY" not in env
        assert "DB_BACKUP_BUCKET" not in env
    (dump_argv,) = [a for a in spy.tool_calls("pg_dump") if a[1:2] != ["--version"]]
    assert "--format=custom" in dump_argv
    assert "--schema=public" in dump_argv
    assert "--compress=zstd:3" in dump_argv
    assert dump_argv.count("--schema=public") == 1
    assert not any(arg.startswith(("--exclude", "--dbname", "-d")) for arg in dump_argv)


@pytest.mark.usefixtures("stray_signals")
@pytest.mark.parametrize("moment", ["__init__", "communicate"])
def test_a_signal_never_leaves_a_tool_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, moment: str
) -> None:
    started: list[subprocess.Popen[str]] = []
    real = getattr(subprocess.Popen, moment)

    def interrupted(
        process: "subprocess.Popen[str]", *args: Any, **options: Any
    ) -> Any:
        if moment == "__init__":
            real(process, *args, **options)
        started.append(process)
        signal.raise_signal(signal.SIGTERM)
        return None if moment == "__init__" else real(process, *args, **options)

    monkeypatch.setattr(subprocess.Popen, moment, interrupted)
    with pytest.raises(SystemExit) as caught:
        termination.run_until_signal(
            lambda: backup.dump_database(
                _fake_tool(tmp_path, "exec /bin/sleep 30"),
                tmp_path / "x.dump",
                {},
                backup.Budget(60),
            ),
            cleanup=lambda: None,
        )
    assert caught.value.code == 143
    assert [process.returncode for process in started] == [-signal.SIGKILL]


def test_a_pg_dump_that_cannot_tell_its_version_is_refused(tmp_path: Path) -> None:
    with pytest.raises(BackupPreflightError, match="pg_dump --version failed"):
        backup.client_major(_fake_tool(tmp_path, "exit 1"), {}, backup.Budget(60))


def test_a_tool_that_exceeds_the_budget_is_killed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[subprocess.Popen[str]] = []
    real = subprocess.Popen.communicate

    def communicate(
        process: "subprocess.Popen[str]", *args: Any, **options: Any
    ) -> Any:
        started.append(process)
        return real(process, *args, **options)

    monkeypatch.setattr(subprocess.Popen, "communicate", communicate)
    with pytest.raises(BackupTimeoutError, match="pg_dump exceeded"):
        backup.dump_database(
            _fake_tool(tmp_path, "exec /bin/sleep 30"),
            tmp_path / "x.dump",
            {},
            backup.Budget(0.5),
        )
    assert [process.returncode for process in started] == [-signal.SIGKILL]


def test_a_non_local_host_defaults_to_verify_full_for_the_child_processes() -> None:
    env = backup.child_environment(
        {"PATH": "/bin", "PGHOST": "db.internal", "PGUSER": "platform", "HOME": "/x"}
    )
    assert env == {
        "PATH": "/bin",
        "PGHOST": "db.internal",
        "PGUSER": "platform",
        "PGSSLMODE": "verify-full",
    }
    local = backup.child_environment({"PGHOST": "127.0.0.1"})
    assert "PGSSLMODE" not in local
    explicit = backup.child_environment(
        {"PGHOST": "db.internal", "PGSSLMODE": "require"}
    )
    assert explicit["PGSSLMODE"] == "require"


def test_two_consecutive_backups_use_distinct_keys(
    environ: dict[str, str],
) -> None:
    writer = MemoryWriter()
    hook = _hook(environ, writer)
    first = hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    second = hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert first.key != second.key
    assert [put.key for put in writer.puts] == [first.key, second.key]
    assert first.cipher_sha256 != second.cipher_sha256


def test_content_md5_matches_the_uploaded_bytes(environ: dict[str, str]) -> None:
    writer = MemoryWriter()
    _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    (put,) = writer.puts
    expected = hashlib.md5(put.data, usedforsecurity=False).digest()
    assert put.md5_b64 == base64.b64encode(expected).decode()


def test_stale_run_directories_are_removed_before_dumping(
    environ: dict[str, str],
) -> None:
    scratch = _scratch(environ)
    stale = scratch / ("backup-" + "a" * 32)
    stale.mkdir(mode=0o700)
    (stale / "platform.dump").write_bytes(b"PGDMP leftover plaintext")
    bystander = scratch / "keep.txt"
    bystander.write_text("not ours", encoding="utf-8")

    _hook(environ).before_upgrade(packaged_head(), _NEXT_REVISION)

    assert not stale.exists()
    assert bystander.read_text(encoding="utf-8") == "not ours"
    assert sorted(p.name for p in scratch.iterdir()) == ["keep.txt", "receipt.json"]


def test_a_failed_listing_encrypts_and_uploads_nothing(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def bad_listing(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if "--list" in argv:
            return _completed(argv, returncode=1, stderr="pg_restore: error: corrupt")
        return None

    _spy(monkeypatch, override=bad_listing)

    def never(*_: object, **__: object) -> str:
        raise AssertionError("a dump that failed --list must never be encrypted")

    monkeypatch.setattr(backup_crypto, "encrypt_file", never)
    writer = MemoryWriter()
    with pytest.raises(BackupVerificationError, match="corrupt"):
        _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


@pytest.mark.parametrize("damage", ["truncated_header", "corrupt_bytes"])
def test_verify_archive_rejects_a_real_damaged_dump(
    environ: dict[str, str], tmp_path: Path, damage: str
) -> None:
    pg_dump = backup.resolve_tool("pg_dump", environ.get("PATH"))
    pg_restore = backup.resolve_tool("pg_restore", environ.get("PATH"))
    dump = tmp_path / "platform.dump"
    backup.dump_database(pg_dump, dump, environ, backup.Budget(60))
    raw = dump.read_bytes()
    assert raw.startswith(b"PGDMP")
    damaged = tmp_path / f"{damage}.dump"
    if damage == "truncated_header":
        damaged.write_bytes(raw[:16])
    else:
        damaged.write_bytes(b"PGDMP" + b"\xff" * 64)
    with pytest.raises(BackupVerificationError, match="pg_restore --list exited"):
        backup.verify_archive(
            pg_restore, damaged, "alembic_version", environ, backup.Budget(60)
        )


def test_a_toc_without_alembic_version_is_refused(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def empty_toc(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if "--list" in argv:
            return _completed(argv, stdout=";\n; Archive created\n")
        return None

    _spy(monkeypatch, override=empty_toc)
    writer = MemoryWriter()
    with pytest.raises(BackupVerificationError, match="alembic_version"):
        _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


def test_a_toc_without_a_configured_version_table_is_refused(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def wrong_table_toc(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if "--list" in argv:
            return _completed(
                argv, stdout=";\n; Archive created\nTABLE public alembic_version\n"
            )
        return None

    _spy(monkeypatch, override=wrong_table_toc)
    writer = MemoryWriter()
    hook = backup.PgDumpBackup(
        backup_config(environ),
        writer=writer,
        environ=environ,
        version_table="migration",
    )
    with pytest.raises(BackupVerificationError) as excinfo:
        hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert "migration" in str(excinfo.value)
    assert "alembic_version" not in str(excinfo.value)
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


def test_a_toc_with_a_configured_version_table_is_accepted(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def migration_toc(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if "--list" in argv:
            return _completed(
                argv, stdout=";\n; Archive created\nTABLE public migration\n"
            )
        return None

    _spy(monkeypatch, override=migration_toc)
    writer = MemoryWriter()
    hook = backup.PgDumpBackup(
        backup_config(environ),
        writer=writer,
        environ=environ,
        version_table="migration",
    )
    hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert len(writer.puts) == 1


@pytest.mark.parametrize(
    "bad_table",
    [
        "",
        "Migration",
        "migration1",
        "public.migration",
        "migration\n",
        "a" * 64,
        "migration; DROP TABLE users",
    ],
)
def test_invalid_version_table_is_refused(
    environ: dict[str, str], bad_table: str
) -> None:
    with pytest.raises(ValueError, match="version_table"):
        backup.PgDumpBackup(
            backup_config(environ),
            writer=MemoryWriter(),
            environ=environ,
            version_table=bad_table,
        )
    with pytest.raises(ValueError, match="version_table"):
        backup.build_hook(environ, writer=MemoryWriter(), version_table=bad_table)


def test_a_failed_pg_dump_reports_one_line_and_leaves_no_files(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if any(a.startswith("--file=") for a in argv):
            return _completed(argv, returncode=1, stderr="pg_dump: error: boom\nmore\n")
        return None

    _spy(monkeypatch, override=failing)
    with pytest.raises(BackupVerificationError, match="exited 1: pg_dump: error: boom"):
        _hook(environ).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert list(_scratch(environ).iterdir()) == []


def test_only_a_dump_of_a_snapshot_can_be_blocked_by_a_waiting_session(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocked = (
        "pg_dump: error: query failed: ERROR:  canceling statement due to statement "
        "timeout\npg_dump: detail: Query was: LOCK TABLE public.tasks IN ACCESS SHARE "
        "MODE\n"
    )

    def lock_wait_ends(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        Path(argv[-1].removeprefix("--file=")).write_bytes(b"partial")
        return _completed(argv, returncode=1, stderr=blocked)

    spy = _spy(monkeypatch, override=lock_wait_ends)
    target = tmp_path / "platform.dump"
    budget = backup.Budget(60)
    with pytest.raises(DumpBlockedError):
        backup.dump_database(
            "/bin/pg_dump", target, environ, budget, snapshot="00000003-1"
        )
    with pytest.raises(BackupVerificationError, match="statement timeout"):
        backup.dump_database("/bin/pg_dump", target, environ, budget)
    with_snapshot, without = spy.tool_calls("pg_dump")
    assert "--snapshot=00000003-1" in with_snapshot
    assert "--lock-wait-timeout=10000" in with_snapshot
    assert not any(a.startswith(("--snapshot", "--lock-wait")) for a in without)


def test_the_server_probes_a_pg_dump_that_reads_a_snapshot(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_zstd(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        failed = "--compress=zstd:3" in argv
        return _completed(argv, returncode=int(failed), stderr="no zstd")

    spy = _spy(monkeypatch, override=no_zstd)
    environ["PGOPTIONS"] = "-c work_mem=5MB"
    target, budget = tmp_path / "platform.dump", backup.Budget(60)
    backup.dump_database("/bin/pg_dump", target, environ, budget)
    backup.dump_database("/bin/pg_dump", target, environ, budget, snapshot="00000003-1")
    plain, plain_again, first, second = (
        options["env"]["PGOPTIONS"] for _, options in spy.calls
    )
    assert plain == plain_again == "-c work_mem=5MB"
    assert first == second
    # That limit would also end a healthy dump that waits for a slow disk.
    assert "tcp_user_timeout" not in first
    expected = {"work_mem": "5MB", **SERVER_KEEPALIVES}
    with psycopg.connect(
        host=environ["PGHOST"],
        port=int(environ["PGPORT"]),
        dbname=environ["PGDATABASE"],
        user=environ["PGUSER"],
        sslmode="disable",
        options=first,
    ) as connection:
        found = {}
        for name in expected:
            row = connection.execute("SELECT current_setting(%s)", (name,)).fetchone()
            assert row is not None
            found[name] = row[0]
    assert found == expected


def test_a_budget_may_be_longer_than_python_can_wait(
    environ: dict[str, str], tmp_path: Path
) -> None:
    tool = _fake_tool(tmp_path, "exit 0")
    backup.dump_database(tool, tmp_path / "x.dump", environ, backup.Budget(1e10))


def test_a_tool_sees_no_other_variable_of_this_process(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "of-this-process")
    seen = tmp_path / "seen"
    tool = _fake_tool(tmp_path, f'/usr/bin/env > "{seen}"')
    backup.dump_database(tool, tmp_path / "x.dump", environ, backup.Budget(60))
    found = seen.read_text(encoding="utf-8")
    assert f"PGDATABASE={environ['PGDATABASE']}" in found
    assert "AWS_" not in found
    assert "DB_BACKUP_" not in found


@pytest.mark.parametrize(
    "stderr",
    [
        (
            "pg_dump: error: query failed: ERROR:  permission denied for table tasks\n"
            "pg_dump: detail: Query was: LOCK TABLE public.tasks IN ACCESS SHARE MODE\n"
        ),
        'pg_dump: error: connection to server at "db" failed: timeout expired\n',
    ],
)
def test_another_error_of_a_dump_of_a_snapshot_is_not_a_lock_wait(
    environ: dict[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    stderr: str,
) -> None:
    def fail(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        return _completed(argv, returncode=1, stderr=stderr)

    _spy(monkeypatch, override=fail)
    with pytest.raises(BackupVerificationError):
        backup.dump_database(
            "/bin/pg_dump",
            tmp_path / "platform.dump",
            environ,
            backup.Budget(60),
            snapshot="00000003-1",
        )


def test_a_client_without_zstd_falls_back_to_default_compression(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts: list[list[str]] = []
    left_over = 16 * 1024**2  # far more than the dump of an almost empty database

    def no_zstd(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if "--compress=zstd:3" in argv:
            attempts.append(argv)
            # The second attempt must write over what the first one left.
            Path(argv[-1].removeprefix("--file=")).write_bytes(b"x" * left_over)
            return _completed(
                argv,
                returncode=1,
                stderr="pg_dump: error: compression ZSTD unsupported",
            )
        return None

    spy = _spy(monkeypatch, override=no_zstd)
    writer = MemoryWriter()
    _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert len(attempts) == 1
    assert len(writer.puts) == 1
    assert len(writer.puts[0].data) < left_over
    final = [a for a in spy.tool_calls("pg_dump") if a[1:2] != ["--version"]][-1]
    assert not any(arg.startswith("--compress") for arg in final)
    assert "--schema=public" in final


def test_the_fallback_without_zstd_dumps_the_same_snapshot(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_zstd(argv: list[str]) -> "subprocess.CompletedProcess[str]":
        if any(a.startswith("--compress") for a in argv):
            return _completed(argv, returncode=1, stderr="ZSTD unsupported")
        Path(argv[-1].removeprefix("--file=")).write_bytes(b"PGDMP")
        return _completed(argv)

    spy = _spy(monkeypatch, override=no_zstd)
    backup.dump_database(
        "/bin/pg_dump",
        tmp_path / "platform.dump",
        environ,
        backup.Budget(60),
        snapshot="00000003-1",
    )
    calls = spy.tool_calls("pg_dump")
    assert len(calls) == 2
    assert all("--snapshot=00000003-1" in argv for argv in calls)
    assert all("--lock-wait-timeout=10000" in argv for argv in calls)


def test_an_expired_dump_budget_is_a_timeout_error_before_any_upload(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def slow(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if any(a.startswith("--file=") for a in argv):
            raise subprocess.TimeoutExpired(argv, 1)
        return None

    spy = _spy(monkeypatch, override=slow)
    writer = MemoryWriter()
    hook = backup.PgDumpBackup(
        backup_config(environ), writer=writer, environ=environ, dump_timeout_s=7
    )
    with pytest.raises(BackupTimeoutError, match="7 second"):
        hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert writer.puts == []
    assert all(0 < kwargs["timeout"] <= 7 for _, kwargs in spy.calls)
    assert list(_scratch(environ).iterdir()) == []


def test_a_writer_that_raises_leaves_the_scratch_directory_empty(
    environ: dict[str, str],
) -> None:
    writer = MemoryWriter(raises=BackupUploadError("refused"))
    with pytest.raises(BackupUploadError, match="refused"):
        _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert list(_scratch(environ).iterdir()) == []


def test_the_stock_age_cli_decrypts_the_upload(
    environ: dict[str, str], tmp_path: Path
) -> None:
    age = shutil.which("age")
    if age is None:
        pytest.skip("the stock age CLI is not installed")
    identity_file = tmp_path / "key.txt"
    identity = new_identity()
    identity_file.write_text(str(identity) + "\n", encoding="utf-8")
    writer = MemoryWriter()
    env = {**environ, "DB_BACKUP_AGE_RECIPIENTS": str(identity.to_public())}
    receipt = _hook(env, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    cipher = tmp_path / "x.dump.age"
    cipher.write_bytes(writer.puts[0].data)
    out = tmp_path / "restore.dump"
    subprocess.run(
        [age, "-d", "-i", str(identity_file), "-o", str(out), str(cipher)], check=True
    )
    assert hashlib.sha256(out.read_bytes()).hexdigest() == receipt.plain_sha256


# --- dump scope guard ---------------------------------------------------------

_OUTSIDE_PUBLIC_SQL = """
SELECT kind, name FROM (
  SELECT 'relation' AS kind, n.nspname || '.' || c.relname AS name, c.oid AS oid,
         'pg_class' AS cat
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relowner = 'platform'::regrole
  UNION ALL
  SELECT 'function', n.nspname || '.' || p.proname, p.oid, 'pg_proc'
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE p.proowner = 'platform'::regrole
  UNION ALL
  SELECT 'type', n.nspname || '.' || t.typname, t.oid, 'pg_type'
  FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace
  WHERE t.typowner = 'platform'::regrole
) AS owned
WHERE split_part(name, '.', 1) <> 'public'
  AND left(split_part(name, '.', 1), 3) <> 'pg_'
  AND split_part(name, '.', 1) <> 'information_schema'
  AND NOT EXISTS (
    SELECT 1 FROM pg_depend d
    WHERE d.classid = owned.cat::regclass AND d.objid = owned.oid AND d.deptype = 'e')
UNION ALL
SELECT 'schema', nspname FROM pg_namespace
WHERE nspowner = 'platform'::regrole AND nspname <> 'public'
  AND left(nspname, 3) <> 'pg_' AND nspname <> 'information_schema'
ORDER BY 1, 2
"""


def _outside_public(env: Mapping[str, str]) -> list[tuple[str, str]]:
    with connect(env) as connection:
        return [
            (r[0], r[1]) for r in run_sql(connection, _OUTSIDE_PUBLIC_SQL).fetchall()
        ]


def test_the_head_schema_keeps_every_platform_object_inside_public(
    migrated_db: DbEnv,
) -> None:
    assert _outside_public(migrated_db.owner) == []
    assert (
        scalar(migrated_db.owner, "SELECT count(*) FROM pg_largeobject_metadata") == 0
    )


def test_run_process_replaces_non_utf8_bytes_on_stderr() -> None:
    import sys

    result = backup._run_process(
        [
            sys.executable,
            "-c",
            "import sys; sys.stderr.buffer.write(b'err:\\xff\\xfe\\n')",
        ],
        timeout=10.0,
    )
    assert result.returncode == 0
    assert result.stderr.startswith("err:")
    assert "\ufffd" in result.stderr


def test_the_outside_public_guard_detects_a_stray_schema_object(
    migrated_db: DbEnv,
) -> None:
    with connect(migrated_db.owner) as connection:
        run_sql(connection, "CREATE SCHEMA stray")
        run_sql(connection, "CREATE TABLE stray.leak (id int)")
    found = _outside_public(migrated_db.owner)
    assert ("relation", "stray.leak") in found
    assert ("schema", "stray") in found


# --- through the CLI -----------------------------------------------------------


def test_upgrade_through_the_cli_backs_up_before_applying_the_revision(
    environ: dict[str, str],
    migrated_db: DbEnv,
    identity: Identity,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pending_revision(tmp_path, monkeypatch, "CREATE TABLE public.after_dump (id int)")
    _apply_environment(monkeypatch, environ)
    writer = MemoryWriter()
    _use_writer(monkeypatch, writer)
    head = packaged_head()

    assert cli.main(["upgrade", "--lock-timeout", "60"]) == 0

    assert _stored_revision(migrated_db.owner) == _NEXT_REVISION
    (put,) = writer.puts
    plain = _decrypt(put.data, identity)
    assert b"after_dump" not in plain
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == (
        f"backup s3://platform-db-backups/{put.key} "
        f"sha256(cipher)={put.sha256_hex} "
        f"sha256(plain)={hashlib.sha256(plain).hexdigest()}"
    )
    assert lines[1] == f"outcome=UPGRADED from={head} to={_NEXT_REVISION}"
    assert lines[2] == (
        f"migrated {head} -> {_NEXT_REVISION}; "
        f"backup s3://platform-db-backups/{put.key} "
        f"sha256(cipher)={put.sha256_hex} "
        f"sha256(plain)={hashlib.sha256(plain).hexdigest()}"
    )
    assert SENTINEL not in "\n".join(lines)


def test_a_checksum_mismatch_aborts_the_migration_with_exit_one(
    environ: dict[str, str],
    migrated_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pending_revision(tmp_path, monkeypatch, "CREATE TABLE public.never_made (id int)")
    _apply_environment(monkeypatch, environ)
    _use_writer(monkeypatch, RejectingWriter())
    before = _stored_revision(migrated_db.owner)

    assert cli.main(["upgrade", "--lock-timeout", "60"]) == 1

    assert _stored_revision(migrated_db.owner) == before
    assert scalar(migrated_db.owner, "SELECT to_regclass('public.never_made')") is None
    assert "BackupUploadError" in capsys.readouterr().err
    assert list(_scratch(environ).iterdir()) == []


def test_a_real_s3_writer_with_a_mismatched_echo_aborts_the_migration(
    environ: dict[str, str],
    migrated_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pending_revision(tmp_path, monkeypatch, "CREATE TABLE public.never_made (id int)")
    _apply_environment(monkeypatch, environ)
    client = backup.build_s3_client(backup_config(environ))
    stubber = Stubber(client)
    for _ in range(backup.UPLOAD_ATTEMPTS):
        stubber.add_response("put_object", {"ChecksumSHA256": "AAAA", "ETag": '"abc"'})
    stubber.activate()
    monkeypatch.setattr(backup, "_sleep", _no_sleep)

    def stubbed_client(_config: backup.BackupConfig, **_: object) -> Any:
        return client

    monkeypatch.setattr(backup, "build_s3_client", stubbed_client)
    before = _stored_revision(migrated_db.owner)

    assert cli.main(["upgrade", "--lock-timeout", "60"]) == 1

    stubber.assert_no_pending_responses()
    assert _stored_revision(migrated_db.owner) == before
    assert scalar(migrated_db.owner, "SELECT to_regclass('public.never_made')") is None
    assert "not confirmed" in capsys.readouterr().err
    assert list(_scratch(environ).iterdir()) == []


def test_a_relative_tool_path_is_refused(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:

    def relative(*_args: object, **_kwargs: object) -> str:
        return "bin/pg_dump"

    monkeypatch.setattr(backup.shutil, "which", relative)
    with pytest.raises(BackupPreflightError, match="relative path"):
        _hook(environ).before_upgrade("a", "b")


def test_the_dump_timeout_flag_reaches_pg_dump_and_aborts_before_ddl(
    environ: dict[str, str],
    migrated_db: DbEnv,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _pending_revision(tmp_path, monkeypatch, "CREATE TABLE public.never_made (id int)")
    _apply_environment(monkeypatch, environ)
    _use_writer(monkeypatch, MemoryWriter())

    def slow(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if any(a.startswith("--file=") for a in argv):
            raise subprocess.TimeoutExpired(argv, 3)
        return None

    spy = _spy(monkeypatch, override=slow)
    before = _stored_revision(migrated_db.owner)

    code = cli.main(["upgrade", "--lock-timeout", "60", "--dump-timeout", "3"])

    assert code == 1
    assert _stored_revision(migrated_db.owner) == before
    assert "BackupTimeoutError" in capsys.readouterr().err
    assert all(0 < kwargs["timeout"] <= 3.0 for _, kwargs in spy.calls)


def test_run_backup_selftest_uploads_one_dump_labelled_current_to_current(
    environ: dict[str, str],
    migrated_db: DbEnv,
    identity: Identity,
    capsys: pytest.CaptureFixture[str],
) -> None:
    writer = MemoryWriter()
    head = packaged_head()

    receipt = backup.run_backup_selftest(environ, writer=writer)

    (put,) = writer.puts
    assert put.key == receipt.key
    assert f"/{head}_to_{head}/" in put.key
    out = capsys.readouterr().out
    assert receipt.key in out
    assert receipt.cipher_sha256 in out
    assert receipt.plain_sha256 in out
    assert _decrypt(put.data, identity).startswith(b"PGDMP")


def test_run_backup_selftest_takes_a_new_dump_even_when_receipts_are_reused(
    environ: dict[str, str],
) -> None:
    writer = MemoryWriter()
    first = backup.run_backup_selftest(_reusing(environ), writer=writer)
    second = backup.run_backup_selftest(_reusing(environ), writer=writer)
    assert [put.key for put in writer.puts] == [first.key, second.key]


def test_run_backup_selftest_refuses_an_unmigrated_database(
    tmp_path: Path, fresh_db: DbEnv, pg_server: PgServer, identity: Identity
) -> None:
    env = backup_environment(
        tmp_path, [str(identity.to_public())], fresh_db.owner, pg_server.bin_dir
    )
    with pytest.raises(BackupPreflightError, match="alembic_version"):
        backup.run_backup_selftest(env, writer=MemoryWriter())


# --- plaintext lifetime, key shape, limits, summary lines ---------------------


def test_the_plaintext_is_gone_before_the_upload_begins(
    environ: dict[str, str],
) -> None:
    seen: list[list[str]] = []

    writer = MemoryWriter()

    class Inspecting:
        def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
            seen.append(sorted(entry.name for entry in path.parent.iterdir()))
            writer.put(path, key, sha256_hex, md5_b64)

    hook = backup.PgDumpBackup(
        backup_config(environ), writer=Inspecting(), environ=environ
    )
    hook.before_upgrade(packaged_head(), _NEXT_REVISION)

    assert seen == [["platform.dump.age"]]
    assert len(writer.puts) == 1


def test_the_plaintext_is_removed_when_encryption_raises(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dirs: list[Path] = []

    def failing(plain: Path, cipher: Path, recipients: tuple[str, ...]) -> str:
        assert plain.read_bytes().startswith(b"PGDMP")
        run_dirs.append(plain.parent)
        cipher.write_bytes(b"partial")
        raise RuntimeError("encryption failed")

    monkeypatch.setattr(backup_crypto, "encrypt_file", failing)
    writer = MemoryWriter()

    with pytest.raises(RuntimeError, match="encryption failed"):
        _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)

    (run_dir,) = run_dirs
    assert not run_dir.exists()
    assert list(_scratch(environ).iterdir()) == []
    assert writer.puts == []


def test_the_upload_key_has_the_documented_shape(
    environ: dict[str, str], migrated_db: DbEnv
) -> None:
    writer = MemoryWriter()
    head = packaged_head()
    moment = datetime(2026, 12, 22, 15, 4, 5, tzinfo=UTC)
    hook = backup.PgDumpBackup(
        backup_config(environ),
        writer=writer,
        environ=environ,
        clock=lambda: moment,
    )

    receipt = hook.before_upgrade(head, _NEXT_REVISION)

    pattern = (
        rf"migration-backups/{re.escape(migrated_db.database)}/{re.escape(head)}_to_"
        rf"{re.escape(_NEXT_REVISION)}/20261222T150405Z-"
        rf"{receipt.cipher_sha256[:12]}\.dump\.age"
    )
    assert re.fullmatch(pattern, receipt.key)
    assert ".." not in receipt.key.split("/")
    assert receipt.key.count("/") == 3


def test_a_dump_exactly_at_the_single_request_limit_is_uploaded(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, expected = _plain_and_digests(tmp_path)
    monkeypatch.setattr(backup, "MAX_SINGLE_PUT_BYTES", path.stat().st_size)
    sent: list[int] = []

    class Accepting:
        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            sent.append(kwargs["ContentLength"])
            return {"ChecksumSHA256": expected}

    backup.S3ObjectWriter(backup_config(environ), client=Accepting()).put(
        path, "k.dump.age", sha_hex, md5_b64
    )
    assert sent == [path.stat().st_size]


def test_the_single_request_limit_is_five_gibibytes() -> None:
    assert backup.MAX_SINGLE_PUT_BYTES == 5 * 1024**3


def test_an_empty_region_falls_back_to_the_default(environ: dict[str, str]) -> None:
    config = backup.BackupConfig.from_environment({**environ, "AWS_REGION": ""})
    assert config.region == "us-east-1"


def _receipt() -> backup_types.BackupReceipt:
    return backup_types.BackupReceipt(
        key="db/a_to_b/stamp-abc.dump.age",
        cipher_sha256="c" * 64,
        plain_sha256="p" * 64,
        recipient_fingerprints=("fp",),
    )


def test_the_summary_line_for_each_upgrade_outcome() -> None:
    fresh = migrate.UpgradeResult(migrate.UpgradeOutcome.FRESH_INSTALL, None, "b")
    current = migrate.UpgradeResult(migrate.UpgradeOutcome.UP_TO_DATE, "b", "b")
    upgraded = migrate.UpgradeResult(
        migrate.UpgradeOutcome.UPGRADED, "a", "b", _receipt()
    )
    unreceipted = migrate.UpgradeResult(migrate.UpgradeOutcome.UPGRADED, "a", "b")

    assert cli._summary(fresh, None) == "fresh install; no backup"
    assert cli._summary(current, None) == "up to date"
    assert cli._summary(upgraded, "bkt") == (
        "migrated a -> b; backup s3://bkt/db/a_to_b/stamp-abc.dump.age "
        f"sha256(cipher)={'c' * 64} sha256(plain)={'p' * 64}"
    )
    assert cli._summary(unreceipted, None) == "migrated a -> b; no backup receipt"
    assert cli._summary(upgraded, None) == "migrated a -> b; no backup receipt"


# --- one budget, scratch preflight, pod receipt ------------------------------


def _no_sleep(seconds: float) -> None:
    return None


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _timeouts(spy: RunSpy) -> list[float]:
    return [kwargs["timeout"] for _, kwargs in spy.calls]


def _budget_hook(
    environ: Mapping[str, str], writer: Any, budget: float
) -> backup.PgDumpBackup:
    return backup.PgDumpBackup(
        backup_config(environ), writer=writer, environ=environ, dump_timeout_s=budget
    )


def test_one_deadline_covers_every_step_and_each_process_gets_the_remainder(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock()
    monkeypatch.setattr(backup, "_monotonic", clock)

    def slow(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        if any(a.startswith("--file=") for a in argv) or "--list" in argv:
            clock.advance(100)
        return None

    spy = _spy(monkeypatch, override=slow)
    writer = MemoryWriter()
    with pytest.raises(BackupTimeoutError, match="budget exhausted"):
        _budget_hook(environ, writer, 150).before_upgrade(
            packaged_head(), _NEXT_REVISION
        )
    assert _timeouts(spy) == [150, 150, 50]
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


class _TimedWriter:
    """Each attempt spends ``cost`` seconds of the shared clock and then fails.

    With ``stall_bounded`` an attempt never spends more than its stall bound, as
    a client whose socket timeout is that bound. The first ``succeed_after``
    attempts fail; later ones store the object.
    """

    def __init__(
        self,
        clock: _Clock,
        cost: float,
        *,
        stall_bounded: bool = False,
        succeed_after: int | None = None,
    ) -> None:
        self.clock = clock
        self.cost = cost
        self.stall_bounded = stall_bounded
        self.succeed_after = succeed_after
        self.timeouts: list[float] = []
        self.stalls: list[float] = []

    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        raise AssertionError("a budgeted writer must be called through put_within")

    def put_within(
        self,
        path: Path,
        key: str,
        sha256_hex: str,
        md5_b64: str,
        *,
        timeout_s: float,
        stall_s: float,
    ) -> None:
        self.timeouts.append(timeout_s)
        self.stalls.append(stall_s)
        if self.succeed_after is not None and len(self.timeouts) > self.succeed_after:
            return
        self.clock.advance(min(self.cost, stall_s) if self.stall_bounded else self.cost)
        raise BackupUploadError("refused")


def test_the_removal_of_old_runs_counts_against_the_budget(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock()
    monkeypatch.setattr(backup, "_monotonic", clock)

    def slow(_self: object) -> None:
        clock.advance(100)

    monkeypatch.setattr(backup.PgDumpBackup, "_clear_stale_runs", slow)
    spy = _spy(monkeypatch)
    _budget_hook(environ, MemoryWriter(), 150).before_upgrade(
        packaged_head(), _NEXT_REVISION
    )
    assert _timeouts(spy)[0] == 50


def test_upload_attempts_share_the_remaining_budget_and_stop_when_it_is_spent(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock()
    monkeypatch.setattr(backup, "_monotonic", clock)
    monkeypatch.setattr(backup, "_sleep", _no_sleep)
    writer = _TimedWriter(clock, cost=6)
    with pytest.raises(BackupTimeoutError, match="budget exhausted"):
        _budget_hook(environ, writer, 10).before_upgrade(
            packaged_head(), _NEXT_REVISION
        )
    assert writer.timeouts == [10, 4]
    assert writer.stalls == [10 / 3, 2]
    assert list(_scratch(environ).iterdir()) == []


def test_a_stalled_attempt_gives_up_early_and_leaves_room_for_the_retries(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = _Clock()
    monkeypatch.setattr(backup, "_monotonic", clock)
    monkeypatch.setattr(backup, "_sleep", _no_sleep)
    # Each failing attempt would stall for 1000 s, but gives up at its stall bound.
    writer = _TimedWriter(clock, cost=1000, stall_bounded=True, succeed_after=2)
    receipt = _budget_hook(environ, writer, 30).before_upgrade(
        packaged_head(), _NEXT_REVISION
    )
    assert receipt.key.endswith(".dump.age")
    assert writer.timeouts == [30, 20, 10]
    assert writer.stalls == [10, 10, 10]
    assert [entry.name for entry in _scratch(environ).iterdir()] == ["receipt.json"]


def test_the_s3_writer_abandons_an_attempt_that_outlasts_the_budget(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)
    reading = threading.Event()
    stopped = threading.Event()

    class Trickling:
        """Accepts the body one byte at a time and never finishes."""

        def put_object(self, **kwargs: Any) -> None:
            body = kwargs["Body"]
            try:
                while True:
                    body.read(1)
                    reading.set()
                    time.sleep(0.01)
            finally:
                stopped.set()

    writer = backup.S3ObjectWriter(backup_config(environ), client=Trickling())
    with pytest.raises(BackupTimeoutError, match="did not finish"):
        writer.put_within(
            path, "k.dump.age", sha_hex, md5_b64, timeout_s=0.3, stall_s=0.1
        )
    assert reading.is_set()
    # The abandoned attempt stops at its next read of the file.
    assert stopped.wait(timeout=10)


def test_a_failure_inside_the_budget_reaches_the_caller_unchanged(
    environ: dict[str, str], tmp_path: Path
) -> None:
    path, sha_hex, md5_b64, _ = _plain_and_digests(tmp_path)

    class Refusing:
        def put_object(self, **_: Any) -> None:
            raise EndpointConnectionError(endpoint_url="https://rustfs.test:9000")

    writer = backup.S3ObjectWriter(backup_config(environ), client=Refusing())
    with pytest.raises(BackupUploadError, match="EndpointConnectionError"):
        writer.put_within(
            path, "k.dump.age", sha_hex, md5_b64, timeout_s=30, stall_s=10
        )


class _FlakyWriter:
    def __init__(self, failures: int) -> None:
        self.failures = failures
        self.calls = 0
        self.inner = MemoryWriter()

    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        self.calls += 1
        if self.calls <= self.failures:
            raise BackupUploadError("refused")
        self.inner.put(path, key, sha256_hex, md5_b64)


def test_the_upload_is_retried_at_most_three_times(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    sleeps: list[float] = []
    monkeypatch.setattr(backup, "_sleep", sleeps.append)
    recovering = _FlakyWriter(failures=2)
    receipt = _budget_hook(environ, recovering, 60).before_upgrade(
        packaged_head(), _NEXT_REVISION
    )
    assert recovering.calls == 3
    assert [put.key for put in recovering.inner.puts] == [receipt.key]
    assert sleeps == [1.0, 2.0]

    failing = _FlakyWriter(failures=99)
    with pytest.raises(BackupUploadError, match="refused"):
        _budget_hook(environ, failing, 60).before_upgrade(
            packaged_head(), _NEXT_REVISION
        )
    assert failing.calls == backup.UPLOAD_ATTEMPTS == 3


def test_the_s3_writer_builds_its_client_with_the_stall_bound(
    environ: dict[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, sha_hex, md5_b64, expected = _plain_and_digests(tmp_path)
    requested: list[float | None] = []

    class Accepting:
        def put_object(self, **_: Any) -> dict[str, Any]:
            return {"ChecksumSHA256": expected}

    def build(
        _config: backup.BackupConfig, *, timeout_s: float | None = None, **_: object
    ) -> Any:
        requested.append(timeout_s)
        return Accepting()

    monkeypatch.setattr(backup, "build_s3_client", build)
    backup.S3ObjectWriter(backup_config(environ)).put_within(
        path, "k.dump.age", sha_hex, md5_b64, timeout_s=12.5, stall_s=4.0
    )
    assert requested == [4.0]

    monkeypatch.undo()
    bounded = backup.build_s3_client(backup_config(environ), timeout_s=5).meta.config
    assert bounded.read_timeout == 5
    assert bounded.connect_timeout == 5
    assert bounded.retries["total_max_attempts"] == 1
    generous = backup.build_s3_client(backup_config(environ)).meta.config
    assert generous.read_timeout == 600


def test_relations_over_the_scratch_limit_are_refused_before_pg_dump(
    environ: dict[str, str], migrated_db: DbEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed(migrated_db.owner)
    spy = _spy(monkeypatch)
    writer = MemoryWriter()
    limited = {**environ, "DB_BACKUP_SCRATCH_LIMIT_BYTES": "1"}
    with pytest.raises(BackupPreflightError, match="dbMigrator.scratchSizeLimit"):
        _hook(limited, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert [argv[1:] for argv in spy.tool_calls("pg_dump")] == [["--version"]]
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


def _fake_large_dump(size: int) -> Callable[[list[str]], Any]:
    def respond(argv: list[str]) -> "subprocess.CompletedProcess[str] | None":
        for arg in argv:
            if arg.startswith("--file="):
                Path(arg[7:]).write_bytes(b"\0" * size)
                return _completed(argv)
        if "--list" in argv:
            return _completed(argv, stdout="1; 1 1 TABLE public alembic_version x\n")
        return None

    return respond


def test_a_dump_whose_ciphertext_cannot_fit_is_refused_before_encryption(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    _spy(monkeypatch, override=_fake_large_dump(1024 * 1024))

    def never(*_: object, **__: object) -> str:
        raise AssertionError("nothing may be encrypted when it cannot fit")

    monkeypatch.setattr(backup_crypto, "encrypt_file", never)
    writer = MemoryWriter()
    limited = {**environ, "DB_BACKUP_SCRATCH_LIMIT_BYTES": str(1536 * 1024)}
    with pytest.raises(BackupPreflightError, match="dbMigrator.scratchSizeLimit"):
        _hook(limited, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert writer.puts == []
    assert list(_scratch(environ).iterdir()) == []


@pytest.mark.parametrize("room_for_overhead", [False, True])
def test_the_ciphertext_check_counts_what_encryption_adds(
    room_for_overhead: bool, environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    dump = 1024 * 1024
    _spy(monkeypatch, override=_fake_large_dump(dump))
    recipients = backup_config(environ).recipients
    needed = dump + backup_crypto.max_cipher_bytes(dump, recipients)
    assert needed > 2 * dump
    limit = needed if room_for_overhead else needed - 1
    limited = {**environ, "DB_BACKUP_SCRATCH_LIMIT_BYTES": str(limit)}
    writer = MemoryWriter()
    hook = _hook(limited, writer)
    if room_for_overhead:
        hook.before_upgrade(packaged_head(), _NEXT_REVISION)
        assert dump + len(writer.puts[0].data) <= limit
        return
    with pytest.raises(BackupPreflightError, match=f"needs {needed} bytes"):
        hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert writer.puts == []


class _Usage:
    def __init__(self, free: int) -> None:
        self.free = free


def test_without_a_limit_variable_the_free_scratch_space_is_the_limit(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    probed: list[Path] = []

    def tiny(path: Path) -> _Usage:
        probed.append(Path(path))
        return _Usage(1)

    monkeypatch.setattr(backup.shutil, "disk_usage", tiny)
    with pytest.raises(BackupPreflightError, match="scratch limit"):
        _hook(environ).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert probed == [_scratch(environ)]

    free = iter([10**9, 100])

    def shrinking(path: Path) -> _Usage:
        return _Usage(next(free))

    monkeypatch.setattr(backup.shutil, "disk_usage", shrinking)
    _spy(monkeypatch, override=_fake_large_dump(4096))
    # The free space already excludes the dump, so only the ciphertext must fit.
    cipher = backup_crypto.max_cipher_bytes(4096, backup_config(environ).recipients)
    with pytest.raises(BackupPreflightError, match=f"needs {cipher} bytes"):
        _hook(environ).before_upgrade(packaged_head(), _NEXT_REVISION)


@pytest.mark.parametrize("value", ["abc", "0", "-5"])
def test_an_invalid_scratch_limit_is_a_configuration_error(
    environ: dict[str, str], value: str
) -> None:
    broken = {**environ, "DB_BACKUP_SCRATCH_LIMIT_BYTES": value}
    with pytest.raises(BackupConfigError, match="DB_BACKUP_SCRATCH_LIMIT_BYTES"):
        _hook(broken).before_upgrade(packaged_head(), _NEXT_REVISION)


def _reusing(environ: Mapping[str, str]) -> dict[str, str]:
    return {**environ, "DB_BACKUP_REUSE_POD_RECEIPT": "1"}


def test_a_receipt_is_kept_in_scratch_with_private_permissions(
    environ: dict[str, str],
) -> None:
    moment = datetime(2026, 12, 22, 15, 4, 5, tzinfo=UTC)
    hook = backup.PgDumpBackup(
        backup_config(environ),
        writer=MemoryWriter(),
        environ=environ,
        clock=lambda: moment,
    )
    receipt = hook.before_upgrade("a", _NEXT_REVISION)
    stored_path = _scratch(environ) / "receipt.json"
    assert stat.S_IMODE(stored_path.stat().st_mode) == 0o600
    stored = json.loads(stored_path.read_text(encoding="utf-8"))
    assert stored == {
        "from_rev": "a",
        "to_rev": _NEXT_REVISION,
        "key": receipt.key,
        "cipher_sha256": receipt.cipher_sha256,
        "plain_sha256": receipt.plain_sha256,
        "recipient_fingerprints": list(receipt.recipient_fingerprints),
        "taken_at": moment.isoformat(),
    }


def test_the_flag_reuses_the_pods_first_backup_for_the_same_target(
    environ: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    spy = _spy(monkeypatch)
    writer = MemoryWriter()
    hook = _hook(_reusing(environ), writer)
    first = hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    dumps = len(spy.tool_calls("pg_dump"))
    capsys.readouterr()

    with caplog.at_level(logging.INFO, logger="agent_director_db.backup"):
        again = hook.before_upgrade("0099_partly_applied", _NEXT_REVISION)

    assert again == first
    assert len(writer.puts) == 1
    assert len(spy.tool_calls("pg_dump")) == dumps
    assert "reusing backup taken at" in caplog.text
    assert first.key in caplog.text
    assert first.key in capsys.readouterr().out


def test_without_the_flag_or_for_another_target_the_backup_runs_again(
    environ: dict[str, str],
) -> None:
    plain_writer = MemoryWriter()
    plain = _hook(environ, plain_writer)
    plain.before_upgrade(packaged_head(), _NEXT_REVISION)
    plain.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert len(plain_writer.puts) == 2

    reusing_writer = MemoryWriter()
    reusing = _hook(_reusing(environ), reusing_writer)
    reusing.before_upgrade(packaged_head(), "9003_first_target")
    reusing.before_upgrade(packaged_head(), "9002_other_target")
    assert len(reusing_writer.puts) == 2


def test_a_receipt_of_another_database_is_not_reused(environ: dict[str, str]) -> None:
    writer = MemoryWriter()
    hook = _hook(_reusing(environ), writer)
    hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    path = _scratch(environ) / "receipt.json"
    stored = json.loads(path.read_text(encoding="utf-8"))
    prefix, database, rest = stored["key"].split("/", 2)
    stored["key"] = f"{prefix}/{database}_other/{rest}"
    path.write_text(json.dumps(stored), encoding="utf-8")

    receipt = hook.before_upgrade(packaged_head(), _NEXT_REVISION)

    assert len(writer.puts) == 2
    assert receipt.key.startswith(f"migration-backups/{database}/")


def test_an_unreadable_receipt_is_ignored(environ: dict[str, str]) -> None:
    (_scratch(environ) / "receipt.json").write_text("{not json", encoding="utf-8")
    writer = MemoryWriter()
    _hook(_reusing(environ), writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert len(writer.puts) == 1


def test_stale_run_cleanup_keeps_the_receipt(environ: dict[str, str]) -> None:
    scratch = _scratch(environ)
    (scratch / "receipt.json").write_text("{}", encoding="utf-8")
    stale = scratch / ("backup-" + "b" * 32)
    stale.mkdir(mode=0o700)
    _hook(environ)._clear_stale_runs()
    assert [p.name for p in scratch.iterdir()] == ["receipt.json"]


def _killed_run(environ: Mapping[str, str]) -> Path:
    """The directory a killed run leaves behind, with its plaintext dump."""
    stale = _scratch(environ) / ("backup-" + "c" * 32)
    stale.mkdir(mode=0o700)
    (stale / "platform.dump").write_bytes(b"PGDMP plaintext")
    return stale


def test_a_killed_runs_dump_is_removed_even_when_the_preflight_refuses(
    environ: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    stale = _killed_run(environ)
    present: list[bool] = []

    def tiny(path: Path) -> _Usage:
        present.append(stale.exists())
        return _Usage(1)

    monkeypatch.setattr(backup.shutil, "disk_usage", tiny)
    with pytest.raises(BackupPreflightError, match="scratch limit"):
        _hook(environ).before_upgrade(packaged_head(), _NEXT_REVISION)
    # It is gone before the free space is measured, so it does not count against it.
    assert present == [False]
    assert list(_scratch(environ).iterdir()) == []


def test_a_killed_runs_dump_is_removed_when_an_earlier_receipt_is_reused(
    environ: dict[str, str],
) -> None:
    writer = MemoryWriter()
    hook = _hook(_reusing(environ), writer)
    hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    stale = _killed_run(environ)
    hook.before_upgrade(packaged_head(), _NEXT_REVISION)
    assert len(writer.puts) == 1
    assert not stale.exists()


def test_the_summary_line_is_printed_and_recorded_right_after_the_upload(
    environ: dict[str, str],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    recorded: list[str] = []
    monkeypatch.setattr(backup, "write_termination_message", recorded.append)

    def fail(*_: object, **__: object) -> None:
        raise RuntimeError("later step failed")

    monkeypatch.setattr(backup.PgDumpBackup, "_remember", fail)
    writer = MemoryWriter()
    with pytest.raises(RuntimeError, match="later step failed"):
        _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    (put,) = writer.puts
    expected = (
        f"backup s3://platform-db-backups/{put.key} "
        f"sha256(cipher)={put.sha256_hex} sha256(plain)="
    )
    assert capsys.readouterr().out.startswith(expected)
    assert len(recorded) == 1
    assert recorded[0].startswith(expected)


def test_a_failed_upload_prints_no_summary_line(
    environ: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    writer = MemoryWriter(raises=BackupUploadError("refused"))
    with pytest.raises(BackupUploadError):
        _hook(environ, writer).before_upgrade(packaged_head(), _NEXT_REVISION)
    assert "backup s3://" not in capsys.readouterr().out


def test_the_termination_message_is_appended_and_an_unwritable_path_is_ignored(
    tmp_path: Path,
) -> None:
    log = tmp_path / "termination-log"
    termination.write_termination_message("first", log)
    termination.write_termination_message("second\n", log)
    assert log.read_text(encoding="utf-8") == "first\nsecond\n"
    termination.write_termination_message("lost", tmp_path / "missing" / "log")

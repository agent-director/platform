"""Tests for encrypted run-state storage, payload codec, and Temporal client factory."""

from __future__ import annotations

import base64
import datetime
import json
import ssl
from collections.abc import Mapping
from datetime import timedelta
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from botocore.exceptions import (
    ClientError,
    ConnectTimeoutError,
    EndpointConnectionError,
    ParamValidationError,
)
from botocore.exceptions import SSLError as BotoSSLError
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber
from temporalio import activity, workflow
from temporalio.api.common.v1 import Payload
from temporalio.client import WorkflowFailureError
from temporalio.contrib.aws.s3driver import S3StorageDriver, S3StorageDriverClient
from temporalio.contrib.pydantic import PydanticPayloadConverter
from temporalio.converter import (
    ActivitySerializationContext,
    WorkflowSerializationContext,
)
from temporalio.exceptions import ApplicationError
from temporalio.service import TLSConfig
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from contracts.run_events import RunStartedPayload
from contracts.run_types import ObjectRef, RunRequest
from orchestrator.failures import WITHHELD, WithheldFailureConverter
from run_state import (
    CONNECT_TIMEOUT_SECONDS,
    ENCODING_METADATA,
    EXTERNAL_STORAGE_THRESHOLD_BYTES,
    MAX_OBJECT_BYTES,
    READ_TIMEOUT_SECONDS,
    KeyRing,
    KeyRingError,
    ObjectAccessDenied,
    ObjectIntegrityError,
    ObjectNotFound,
    OpenError,
    OutputTooLarge,
    RedactedFailureConverter,
    RunObjectError,
    RunObjects,
    RunObjectSummary,
    RunStateCodec,
    connect,
    create_s3_client,
    data_converter,
    default_s3_config,
)

_KEY_A = bytes(range(32))
_KEY_B = bytes(range(32, 64))


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _ring_json(active: str, keys: Mapping[str, bytes]) -> str:
    return json.dumps({"active": active, "keys": {k: _b64(v) for k, v in keys.items()}})


def _make_s3_client() -> Any:
    return create_s3_client(
        endpoint_url="http://127.0.0.1:9000",
        access_key="test-access",
        secret_key="test-secret",
    )


def _unchecked_ref(key: str, mac: str, size: int) -> ObjectRef:
    """Build an ObjectRef bypassing __init__ validation to test RunObjects.get guards."""
    ref = object.__new__(ObjectRef)
    object.__setattr__(ref, "key", key)
    object.__setattr__(ref, "mac", mac)
    object.__setattr__(ref, "size", size)
    return ref


# Module-scoped Temporal definitions (temporalio rejects function-local classes).


@activity.defn
async def _secret_echo_activity(secret_in: str) -> str:
    return f"activity-saw:{secret_in}"


@activity.defn
async def _secret_failing_activity(secret_in: str) -> str:
    raise ApplicationError(
        f"boom with {secret_in}",
        type="SecretFailure",
        non_retryable=True,
    )


@workflow.defn(sandboxed=False)
class _EchoRunWorkflow:
    @workflow.run
    async def run(self, payload: str) -> str:
        return await workflow.execute_activity(
            _secret_echo_activity,
            payload,
            start_to_close_timeout=timedelta(seconds=30),
        )


@workflow.defn(sandboxed=False)
class _FailingRunWorkflow:
    @workflow.run
    async def run(self, payload: str) -> str:
        return await workflow.execute_activity(
            _secret_failing_activity,
            payload,
            start_to_close_timeout=timedelta(seconds=30),
        )


class _InMemoryBotoS3:
    """Minimal boto3 S3 double for end-to-end RunObjects + Temporal tests."""

    def __init__(self, bucket: str) -> None:
        self.bucket = bucket
        self.stored: dict[str, bytes] = {}

    def put_object(self, *, Bucket: str, Key: str, Body: bytes) -> dict[str, Any]:
        assert Bucket == self.bucket
        self.stored[Key] = Body
        return {}

    def head_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        assert Bucket == self.bucket
        if Key not in self.stored:
            raise ClientError(
                {
                    "Error": {"Code": "404"},
                    "ResponseMetadata": {
                        "RequestId": "req-1",
                        "HostId": "host-1",
                        "HTTPStatusCode": 404,
                        "HTTPHeaders": {},
                        "RetryAttempts": 0,
                    },
                },
                "HeadObject",
            )
        return {}

    def get_object(self, *, Bucket: str, Key: str) -> dict[str, Any]:
        assert Bucket == self.bucket
        if Key not in self.stored:
            raise ClientError(
                {
                    "Error": {"Code": "NoSuchKey"},
                    "ResponseMetadata": {
                        "RequestId": "req-2",
                        "HostId": "host-1",
                        "HTTPStatusCode": 404,
                        "HTTPHeaders": {},
                        "RetryAttempts": 0,
                    },
                },
                "GetObject",
            )
        return {"Body": BytesIO(self.stored[Key])}

    def list_objects_v2(
        self,
        *,
        Bucket: str,
        Prefix: str = "",
        Delimiter: str | None = None,
        StartAfter: str | None = None,
    ) -> dict[str, Any]:
        assert Bucket == self.bucket
        now = datetime.datetime(2026, 12, 29, 12, 0, tzinfo=datetime.UTC)
        matching = sorted(
            k
            for k in self.stored
            if k.startswith(Prefix) and (StartAfter is None or k > StartAfter)
        )
        if not Delimiter:
            return {
                "IsTruncated": False,
                "Contents": [{"Key": k, "LastModified": now} for k in matching],
            }
        contents: list[dict[str, Any]] = []
        common: set[str] = set()
        for k in matching:
            rest = k[len(Prefix) :]
            idx = rest.find(Delimiter)
            if idx >= 0:
                common.add(Prefix + rest[: idx + len(Delimiter)])
            else:
                contents.append({"Key": k, "LastModified": now})
        return {
            "IsTruncated": False,
            "Contents": contents,
            "CommonPrefixes": [{"Prefix": p} for p in sorted(common)],
        }

    def delete_objects(
        self, *, Bucket: str, Delete: Mapping[str, Any]
    ) -> dict[str, Any]:
        assert Bucket == self.bucket
        deleted: list[dict[str, str]] = []
        for obj in Delete["Objects"]:
            key = obj["Key"]
            self.stored.pop(key, None)
            deleted.append({"Key": key})
        return {"Deleted": deleted}


def _iter_proto_payloads(msg: Any) -> list[Payload]:
    """Recursively collect every temporalio Payload message inside a protobuf object."""
    found: list[Payload] = []
    if isinstance(msg, Payload):
        found.append(msg)
        return found
    list_fields = getattr(msg, "ListFields", None)
    if not callable(list_fields):
        return found
    for _field, value in list_fields():
        if isinstance(value, Payload):
            found.append(value)
        elif hasattr(value, "ListFields"):
            found.extend(_iter_proto_payloads(value))
        elif hasattr(value, "values") and callable(value.values):
            for v in value.values():
                found.extend(_iter_proto_payloads(v))
        elif not isinstance(value, (str, bytes, bytearray)):
            try:
                it = iter(value)
            except TypeError:
                continue
            for item in it:
                found.extend(_iter_proto_payloads(item))
    return found


# --- KeyRing loading, validation, and non-leakage ---


class TestKeyRing:
    def test_load_from_file_and_repr_hides_key_material(self, tmp_path: Path) -> None:
        key_file = tmp_path / "keys.json"
        key_file.write_text(_ring_json("k1", {"k1": _KEY_A, "k0": _KEY_B}), "utf-8")

        ring = KeyRing.from_file(key_file)
        assert ring.active_key_id == "k1"
        assert ring.key_ids == frozenset({"k0", "k1"})

        rendered = repr(ring) + str(ring)
        assert "k1" in rendered
        assert "k0" in rendered
        assert _b64(_KEY_A) not in rendered
        assert _b64(_KEY_B) not in rendered
        assert _KEY_A.hex() not in rendered

    def test_missing_file_directory_and_oversized_file_fail_closed(
        self, tmp_path: Path
    ) -> None:
        from run_state.crypto import MAX_KEY_FILE_BYTES

        with pytest.raises(KeyRingError):
            KeyRing.from_file(tmp_path / "does-not-exist.json")
        with pytest.raises(KeyRingError):
            KeyRing.from_file(tmp_path)
        oversized = tmp_path / "huge.json"
        oversized.write_bytes(b" " * (MAX_KEY_FILE_BYTES + 1))
        with pytest.raises(KeyRingError):
            KeyRing.from_file(oversized)

    def test_malformed_json_never_echoes_secret_content(self) -> None:
        planted = "SUPER_SECRET_KEY_MATERIAL_987654321"
        with pytest.raises(KeyRingError) as exc_info:
            KeyRing.from_json(f"{{not-json {planted}")
        assert planted not in str(exc_info.value)
        assert exc_info.value.__cause__ is None

    @pytest.mark.parametrize(
        "payload",
        [
            "[]",
            '{"active": "k1"}',
            '{"keys": {"k1": "' + _b64(_KEY_A) + '"}}',
            '{"active": "k1", "keys": {}}',
            '{"active": "missing", "keys": {"k1": "' + _b64(_KEY_A) + '"}}',
            '{"active": "k1", "keys": {"k1": "' + _b64(_KEY_A) + '"}, "extra": 1}',
            '{"active": 123, "keys": {"k1": "' + _b64(_KEY_A) + '"}}',
            '{"active": "k1", "keys": {"k1": 123}}',
            '{"active": "k1", "keys": {"k1": "'
            + _b64(_KEY_A)
            + '", "k1": "'
            + _b64(_KEY_B)
            + '"}}',
        ],
    )
    def test_invalid_structure_rejected(self, payload: str) -> None:
        with pytest.raises(KeyRingError):
            KeyRing.from_json(payload)

    @pytest.mark.parametrize(
        "bad_key_b64",
        [
            _b64(b"short-key"),
            _b64(b"x" * 31),
            _b64(b"x" * 33),
            "not-valid-base64!!!",
            "",
        ],
    )
    def test_wrong_key_length_or_bad_base64_rejected_without_leaking(
        self, bad_key_b64: str
    ) -> None:
        raw = json.dumps({"active": "k1", "keys": {"k1": bad_key_b64}})
        with pytest.raises(KeyRingError) as exc_info:
            KeyRing.from_json(raw)
        if bad_key_b64:
            assert bad_key_b64 not in str(exc_info.value)

    @pytest.mark.parametrize(
        "bad_id",
        [
            "",
            "a" * 65,
            "k:1",
            "k/1",
            "k 1",
            "k1\n",
            "k$1",
            "k\u00e9",
        ],
    )
    def test_invalid_key_id_rejected(self, bad_id: str) -> None:
        with pytest.raises(KeyRingError):
            KeyRing.from_mapping(bad_id, {bad_id: _KEY_A})
        with pytest.raises(KeyRingError):
            KeyRing.from_mapping("k1", {"k1": _KEY_A, bad_id: _KEY_B})

    @pytest.mark.parametrize(
        "good_id",
        [
            "k1",
            "a" * 64,
            "key.2026-12-29_prod",
            "A-Z_0.9",
        ],
    )
    def test_valid_key_id_produces_mac_accepted_by_run_events(
        self, good_id: str
    ) -> None:
        ring = KeyRing.from_mapping(good_id, {good_id: _KEY_A})
        mac = ring.mac(b"run-request-bytes")
        event = RunStartedPayload(definitions=[], request_mac=mac)
        assert event.request_mac == mac


# --- Seal / open / MAC / key rotation ---


class TestCryptoOperations:
    def test_seal_open_round_trip_and_random_nonce(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        secret = b"SENSITIVE_RUN_PAYLOAD_ABC123"
        aad = b"runs/run-1/step-1"

        sealed1 = ring.seal(secret, aad=aad)
        sealed2 = ring.seal(secret, aad=aad)

        assert sealed1 != sealed2
        assert secret not in sealed1
        assert ring.open(sealed1, aad=aad) == secret
        assert ring.open(sealed2, aad=aad) == secret
        assert ring.open(ring.seal(b"", aad=aad), aad=aad) == b""

    def test_tampered_bytes_and_swapped_aad_refused(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        secret = b"TOP_SECRET_DATA_42"
        sealed = ring.seal(secret, aad=b"aad-1")

        # Flip every byte position one at a time across header, nonce, body, tag.
        for idx in range(len(sealed)):
            mutated = bytearray(sealed)
            mutated[idx] ^= 0x01
            with pytest.raises(OpenError) as exc_info:
                ring.open(bytes(mutated), aad=b"aad-1")
            assert "TOP_SECRET_DATA_42" not in str(exc_info.value)

        # Swapped AAD is refused.
        with pytest.raises(OpenError):
            ring.open(sealed, aad=b"aad-2")
        with pytest.raises(OpenError):
            ring.open(sealed, aad=b"")

    def test_unknown_key_id_and_truncated_or_bad_version_refused(self) -> None:
        ring_old = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        ring_other = KeyRing.from_mapping("k2", {"k2": _KEY_B})
        sealed = ring_old.seal(b"hello", aad=b"a")

        with pytest.raises(OpenError):
            ring_other.open(sealed, aad=b"a")
        with pytest.raises(OpenError):
            ring_old.open(b"", aad=b"a")
        with pytest.raises(OpenError):
            ring_old.open(sealed[:10], aad=b"a")
        with pytest.raises(OpenError):
            ring_old.open(b"\x02" + sealed[1:], aad=b"a")

    def test_key_rotation_opens_and_verifies_old_key_and_fails_after_retirement(
        self,
    ) -> None:
        ring_v1 = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        old_data = b"made-with-k1"
        old_sealed = ring_v1.seal(old_data, aad=b"ctx")
        old_mac = ring_v1.mac(old_data)
        assert old_mac.startswith("k1:")

        # Rotate: k2 is active, k1 remains for reading.
        ring_v2 = KeyRing.from_mapping("k2", {"k1": _KEY_A, "k2": _KEY_B})
        assert ring_v2.open(old_sealed, aad=b"ctx") == old_data
        assert ring_v2.mac_matches(old_data, old_mac) is True

        new_sealed = ring_v2.seal(b"made-with-k2", aad=b"ctx")
        new_mac = ring_v2.mac(b"made-with-k2")
        assert new_mac.startswith("k2:")
        assert ring_v2.open(new_sealed, aad=b"ctx") == b"made-with-k2"
        assert ring_v2.mac_matches(b"made-with-k2", new_mac) is True

        # Retire k1: old data and MAC fail closed.
        ring_v3 = KeyRing.from_mapping("k2", {"k2": _KEY_B})
        with pytest.raises(OpenError):
            ring_v3.open(old_sealed, aad=b"ctx")
        assert ring_v3.mac_matches(old_data, old_mac) is False

    def test_wrong_key_material_under_same_key_id_fails_closed(self) -> None:
        ring_a = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        ring_b = KeyRing.from_mapping("k1", {"k1": _KEY_B})
        secret = b"SAME_KID_DIFFERENT_MATERIAL"
        sealed = ring_a.seal(secret, aad=b"ctx")
        mac = ring_a.mac(secret)

        with pytest.raises(OpenError) as exc_info:
            ring_b.open(sealed, aad=b"ctx")
        assert "SAME_KID_DIFFERENT_MATERIAL" not in str(exc_info.value)
        assert ring_b.mac_matches(secret, mac) is False

    def test_mac_rejects_tampered_or_malformed_values(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        mac = ring.mac(b"payload")
        assert ring.mac_matches(b"payload", mac) is True
        assert ring.mac_matches(b"tampered", mac) is False
        assert ring.mac_matches(b"payload", mac.upper()) is False
        assert ring.mac_matches(b"payload", "no-colon") is False
        assert ring.mac_matches(b"payload", "k1:" + "0" * 63) is False
        assert ring.mac_matches(b"payload", "k2:" + mac.split(":", 1)[1]) is False


# --- RunStateCodec ---


class TestRunStateCodec:
    @pytest.mark.asyncio
    async def test_codec_round_trip_and_refuses_unsealed_payload(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        codec = RunStateCodec(ring)
        secret = b'{"token": "SECRET_CODEC_VALUE_777"}'
        plain = Payload(metadata={"encoding": b"json/plain"}, data=secret)

        encoded = await codec.encode([plain])
        assert len(encoded) == 1
        assert secret not in encoded[0].data
        assert encoded[0].metadata["encoding"] != b"json/plain"
        # Input payload was not mutated.
        assert plain.data == secret

        decoded = await codec.decode(encoded)
        assert decoded == [plain]

        # Unsealed payload must be refused (fail closed).
        with pytest.raises(OpenError):
            await codec.decode([plain])
        with pytest.raises(OpenError):
            await codec.decode([Payload(metadata={}, data=b"raw")])

        # Sealed with object AAD cannot be decoded by Temporal codec (domain separation).
        wrong_domain = Payload(
            metadata={"encoding": encoded[0].metadata["encoding"]},
            data=ring.seal(plain.SerializeToString(), aad=b"run-object-v1:runs/r1/x"),
        )
        with pytest.raises(OpenError):
            await codec.decode([wrong_domain])

        # Decrypted bytes that are not valid protobuf fail closed with OpenError.
        bad_proto = Payload(
            metadata={"encoding": ENCODING_METADATA},
            data=ring.seal(b"\xff\xff\xff\xff\xff", aad=b"temporal-payload-v1"),
        )
        with pytest.raises(OpenError):
            await codec.decode([bad_proto])

    @pytest.mark.asyncio
    async def test_codec_binds_workflow_context_and_supports_rotation(self) -> None:
        ring_v1 = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        ring_v2 = KeyRing.from_mapping("k2", {"k1": _KEY_A, "k2": _KEY_B})
        plain = Payload(metadata={"encoding": b"json/plain"}, data=b'"hello"')

        wf_a = WorkflowSerializationContext(namespace="prod", workflow_id="run-a")
        wf_b = WorkflowSerializationContext(namespace="prod", workflow_id="run-b")
        wf_other_ns = WorkflowSerializationContext(
            namespace="staging", workflow_id="run-a"
        )
        act_a = ActivitySerializationContext(
            namespace="prod",
            workflow_id="run-a",
            workflow_type="RunWorkflow",
            activity_type="step",
            activity_id="1",
            activity_task_queue="q",
            is_local=False,
        )

        codec_v1 = RunStateCodec(ring_v1)
        sealed_a = await codec_v1.with_context(wf_a).encode([plain])

        # Matching workflow or activity context decodes cleanly (including after key rotation).
        codec_v2 = RunStateCodec(ring_v2)
        assert await codec_v2.with_context(wf_a).decode(sealed_a) == [plain]
        assert await codec_v2.with_context(act_a).decode(sealed_a) == [plain]

        # Cross-workflow, cross-namespace, and context-free decode are all refused.
        with pytest.raises(OpenError):
            await codec_v2.with_context(wf_b).decode(sealed_a)
        with pytest.raises(OpenError):
            await codec_v2.with_context(wf_other_ns).decode(sealed_a)
        with pytest.raises(OpenError):
            await codec_v2.decode(sealed_a)

        # Large payload (>64 KiB offload path) round-trips cleanly.
        big = Payload(metadata={"encoding": b"json/plain"}, data=b"X" * (80 * 1024))
        sealed_big = await codec_v2.with_context(wf_a).encode([big])
        assert await codec_v2.with_context(wf_a).decode(sealed_big) == [big]


# --- RunObjects with botocore.stub.Stubber ---


class TestRunObjects:
    def test_default_s3_config_timeouts(self) -> None:
        cfg: Any = default_s3_config()
        assert cfg.connect_timeout == CONNECT_TIMEOUT_SECONDS == 5
        assert cfg.read_timeout == READ_TIMEOUT_SECONDS == 30
        assert cfg.retries == {"total_max_attempts": 1, "mode": "standard"}

        client = create_s3_client(
            endpoint_url="http://127.0.0.1:9000",
            access_key="ak",
            secret_key="sk",
        )
        assert client._client_config.connect_timeout == 5
        assert client._client_config.read_timeout == 30
        assert client._client_config.retries == {
            "total_max_attempts": 1,
            "mode": "standard",
        }

    @pytest.mark.asyncio
    async def test_put_get_round_trip_key_format_rotation_and_no_plaintext_stored(
        self,
    ) -> None:
        ring_v1 = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring_v1)
        secret = b"PLANTED_OBJECT_SECRET_XYZ999"

        captured: list[bytes] = []

        def _capture_put(params: dict[str, Any], **_kwargs: Any) -> None:
            captured.append(params["Body"])

        s3.meta.events.register("provide-client-params.s3.PutObject", _capture_put)

        with Stubber(s3) as stubber:
            from run_state.objects import _key_suffix_prefix

            expected_mac = ring_v1.mac(secret)
            expected_suffix = ring_v1.mac_parts(
                _key_suffix_prefix("run-1", "step/out"), secret
            ).split(":", 1)[1]
            expected_key = f"runs/run-1/step/out-{expected_suffix}"
            stubber.add_response(
                "put_object",
                {},
                {"Bucket": "run-state", "Key": expected_key, "Body": ANY},
            )
            ref = await objects.put("run-1", "step/out", secret)
            assert ref == ObjectRef(
                key=expected_key, mac=expected_mac, size=len(secret)
            )
            # Same plaintext stored under a different run gets a distinct S3 key suffix.
            other_suffix = ring_v1.mac_parts(
                _key_suffix_prefix("run-2", "step/out"), secret
            ).split(":", 1)[1]
            assert other_suffix != expected_suffix

        assert len(captured) == 1
        stored_ciphertext = captured[0]
        assert secret not in stored_ciphertext

        # Feed the exact ciphertext produced by put() back into get() under a rotated keyring.
        ring_v2 = KeyRing.from_mapping("k2", {"k1": _KEY_A, "k2": _KEY_B})
        s3_2 = _make_s3_client()
        objects_v2 = RunObjects(s3_2, "run-state", ring_v2)
        with Stubber(s3_2) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(stored_ciphertext)},
                {"Bucket": "run-state", "Key": expected_key},
            )
            got = await objects_v2.get(ref, "run-1")
            assert got == secret

    @pytest.mark.asyncio
    async def test_put_refuses_oversized_payload_and_bad_names(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, max_bytes=1024)

        # Exact max_bytes boundary succeeds.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "put_object",
                {},
                {"Bucket": "run-state", "Key": ANY, "Body": ANY},
            )
            exact_ref = await objects.put("run-1", "out", b"x" * 1024)
            assert exact_ref.size == 1024

        with pytest.raises(OutputTooLarge):
            await objects.put("run-1", "out", b"x" * 1025)

        # Default limit is 10 MiB.
        default_objects = RunObjects(s3, "run-state", ring)
        assert default_objects.max_bytes == MAX_OBJECT_BYTES == 10 * 1024 * 1024
        with pytest.raises(OutputTooLarge):
            await default_objects.put("run-1", "out", b"x" * (MAX_OBJECT_BYTES + 1))

        for bad_name in (
            "",
            ".",
            "./a",
            "a/.",
            "../escape",
            "a/../b",
            "/leading",
            "trailing/",
            "a//b",
            "UPPER",
            "a b",
        ):
            with pytest.raises(ValueError):
                await objects.put("run-1", bad_name, b"ok")

        for bad_run in ("", "../x", "run/1", "run 1", "..", "."):
            with pytest.raises(ValueError):
                await objects.put(bad_run, "out", b"ok")

    @pytest.mark.asyncio
    async def test_get_refuses_other_run_key_and_tampered_mac_or_ciphertext(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring)

        # Key belonging to another run is refused before any S3 call.
        other_ref = ObjectRef(key="runs/run-other/out-0", mac=ring.mac(b"x"), size=1)
        with Stubber(s3):
            with pytest.raises(ObjectIntegrityError):
                await objects.get(other_ref, "run-mine")
            # Prefix-tricky run id: runs/run-mine-2/ does not start with runs/run-mine/
            tricky_ref = ObjectRef(
                key="runs/run-mine-2/out-0", mac=ring.mac(b"x"), size=1
            )
            with pytest.raises(ObjectIntegrityError):
                await objects.get(tricky_ref, "run-mine")

        # MAC mismatch fails at once.
        good_key = "runs/run-1/out-abc"
        sealed = ring.seal(b"hello", aad=f"run-object-v1:{good_key}".encode())
        bad_mac_ref = ObjectRef(key=good_key, mac=ring.mac(b"different"), size=5)
        with Stubber(s3) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(sealed)},
                {"Bucket": "run-state", "Key": good_key},
            )
            with pytest.raises(ObjectIntegrityError):
                await objects.get(bad_mac_ref, "run-1")

        # Swapped object (sealed under another key's AAD) fails at once.
        swapped_sealed = ring.seal(b"hello", aad=b"run-object-v1:runs/run-1/other-abc")
        good_ref = ObjectRef(key=good_key, mac=ring.mac(b"hello"), size=5)
        with Stubber(s3) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(swapped_sealed)},
                {"Bucket": "run-state", "Key": good_key},
            )
            with pytest.raises(ObjectIntegrityError):
                await objects.get(good_ref, "run-1")

        # Size mismatch fails at once.
        wrong_size_ref = ObjectRef(key=good_key, mac=ring.mac(b"hello"), size=999)
        with Stubber(s3) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(sealed)},
                {"Bucket": "run-state", "Key": good_key},
            )
            with pytest.raises(ObjectIntegrityError):
                await objects.get(wrong_size_ref, "run-1")

    @pytest.mark.asyncio
    async def test_404_and_403_fail_immediately_without_retry(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, initial_backoff=0.001)
        ref = ObjectRef(key="runs/run-1/out-abc", mac=ring.mac(b"x"), size=1)
        waits: list[int] = []

        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "get_object",
                service_error_code="NoSuchKey",
                http_status_code=404,
            )
            with pytest.raises(ObjectNotFound):
                await objects.get(ref, "run-1", waiting=lambda: waits.append(1))
        assert waits == []

        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "get_object",
                service_error_code="AccessDenied",
                http_status_code=403,
            )
            with pytest.raises(ObjectAccessDenied):
                await objects.get(ref, "run-1", waiting=lambda: waits.append(1))
        assert waits == []

    @pytest.mark.asyncio
    async def test_outage_retries_with_waiting_callback_until_recovery_or_deadline(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(
            s3, "run-state", ring, initial_backoff=0.001, max_backoff=0.005
        )
        key = "runs/run-1/out-abc"
        sealed = ring.seal(b"recovered", aad=f"run-object-v1:{key}".encode())
        ref = ObjectRef(key=key, mac=ring.mac(b"recovered"), size=9)

        waits = 0

        async def _heartbeat() -> None:
            nonlocal waits
            waits += 1

        # Two 503s followed by success.
        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "get_object",
                service_error_code="ServiceUnavailable",
                http_status_code=503,
            )
            stubber.add_client_error(
                "get_object",
                service_error_code="InternalError",
                http_status_code=500,
            )
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(sealed)},
                {"Bucket": "run-state", "Key": key},
            )
            got = await objects.get(ref, "run-1", deadline=5.0, waiting=_heartbeat)
            assert got == b"recovered"
        assert waits == 2

        # Connection errors also retry and fail with RunObjectError at deadline.
        calls = 0

        def _always_fail(**_kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise EndpointConnectionError(endpoint_url="http://127.0.0.1:9000")
            raise ConnectTimeoutError(endpoint_url="http://127.0.0.1:9000")

        waits = 0
        with (
            patch.object(s3, "get_object", side_effect=_always_fail),
            pytest.raises(RunObjectError),
        ):
            await objects.get(ref, "run-1", deadline=0.02, waiting=_heartbeat)
        assert calls >= 2
        assert waits >= 1

    @pytest.mark.asyncio
    async def test_delete_run_paginates_over_1000_keys_and_isolates_prefix_collisions(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(
            s3,
            "run-state",
            ring,
            temporal_namespace="default",
            temporal_workflow_type="RunWorkflow",
        )

        page1_keys = [f"runs/run-abc/k-{i:04d}" for i in range(700)]
        page2_keys = [f"runs/run-abc/k-{i:04d}" for i in range(700, 1250)]
        temporal_keys = [
            "v0/ns/default/wt/RunWorkflow/wi/run-abc/ri/r1/d/sha256/deadbeef"
        ]
        now = datetime.datetime(2026, 12, 29, 12, 0, tzinfo=datetime.UTC)

        with Stubber(s3) as stubber:
            # First prefix: runs/run-abc/ (trailing slash prevents hitting runs/run-abcdef/)
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "tok-2",
                    "Contents": [{"Key": k, "LastModified": now} for k in page1_keys],
                },
                {"Bucket": "run-state", "Prefix": "runs/run-abc/"},
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [{"Key": k, "LastModified": now} for k in page2_keys],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/run-abc/",
                    "ContinuationToken": "tok-2",
                },
            )
            # Batch 1: 1000 keys, Batch 2: 250 keys
            all_run_keys = page1_keys + page2_keys
            stubber.add_response(
                "delete_objects",
                {"Deleted": [{"Key": k} for k in all_run_keys[:1000]]},
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": k} for k in all_run_keys[:1000]],
                        "Quiet": True,
                    },
                },
            )
            stubber.add_response(
                "delete_objects",
                {"Deleted": [{"Key": k} for k in all_run_keys[1000:]]},
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": k} for k in all_run_keys[1000:]],
                        "Quiet": True,
                    },
                },
            )
            # Second prefix: Temporal external storage (workflow type + wt/null)
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [
                        {"Key": k, "LastModified": now} for k in temporal_keys
                    ],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "v0/ns/default/wt/RunWorkflow/wi/run-abc/",
                },
            )
            stubber.add_response(
                "delete_objects",
                {"Deleted": [{"Key": k} for k in temporal_keys]},
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": k} for k in temporal_keys],
                        "Quiet": True,
                    },
                },
            )
            null_wt_keys = ["v0/ns/default/wt/null/wi/run-abc/ri/r1/d/sha256/cafebabe"]
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [{"Key": k, "LastModified": now} for k in null_wt_keys],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "v0/ns/default/wt/null/wi/run-abc/",
                },
            )
            stubber.add_response(
                "delete_objects",
                {"Deleted": [{"Key": k} for k in null_wt_keys]},
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": k} for k in null_wt_keys],
                        "Quiet": True,
                    },
                },
            )

            deleted = await objects.delete_run("run-abc")
            assert deleted == 1252

    @pytest.mark.asyncio
    async def test_list_runs_paginates_and_tracks_newest_time_and_after_cursor(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring)

        t1 = datetime.datetime(2026, 12, 28, 10, 0, tzinfo=datetime.UTC)
        t2 = datetime.datetime(2026, 12, 28, 12, 0, tzinfo=datetime.UTC)
        t3 = datetime.datetime(2026, 12, 29, 9, 0, tzinfo=datetime.UTC)

        with Stubber(s3) as stubber:
            # Emit newer timestamp (t2) BEFORE older (t1) across pages to prove max() logic.
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "page-2",
                    "Contents": [
                        {"Key": "runs/run-a/s2", "LastModified": t2},
                        {"Key": "runs/", "LastModified": t3},
                        {"Key": "runs/run-a", "LastModified": t3},
                        {"Key": "runs//bad", "LastModified": t3},
                    ],
                },
                {"Bucket": "run-state", "Prefix": "runs/"},
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [
                        {"Key": "runs/run-a/s1", "LastModified": t1},
                        {"Key": "runs/run-b/s1", "LastModified": t3},
                    ],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "ContinuationToken": "page-2",
                },
            )
            runs = await objects.list_runs()
            assert runs == [
                RunObjectSummary(run_id="run-a", newest_modified=t2),
                RunObjectSummary(run_id="run-b", newest_modified=t3),
            ]

        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [
                        {"Key": "runs/run-a/s2", "LastModified": t2},
                        {"Key": "runs/run-a-1/s1", "LastModified": t3},
                        {"Key": "runs/run-b/s1", "LastModified": t3},
                    ],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "StartAfter": "runs/run-a",
                },
            )
            after_a = await objects.list_runs(after="run-a")
            assert after_a == [
                RunObjectSummary(run_id="run-a-1", newest_modified=t3),
                RunObjectSummary(run_id="run-b", newest_modified=t3),
            ]

    @pytest.mark.asyncio
    async def test_s3_storage_driver_client_interface_and_bucket_isolation(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring)
        assert isinstance(objects, S3StorageDriverClient)
        assert objects.describe() == {}

        # Wrong bucket refused before any S3 call.
        with Stubber(s3):
            with pytest.raises(ObjectAccessDenied):
                await objects.put_object(bucket="other-bucket", key="k", data=b"1")
            with pytest.raises(ObjectAccessDenied):
                await objects.object_exists(bucket="other-bucket", key="k")
            with pytest.raises(ObjectAccessDenied):
                await objects.get_object(bucket="other-bucket", key="k")

        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "head_object",
                service_error_code="404",
                http_status_code=404,
            )
            assert await objects.object_exists(bucket="run-state", key="v0/k") is False

            stubber.add_response(
                "put_object",
                {},
                {"Bucket": "run-state", "Key": "v0/k", "Body": b"sealed-bytes"},
            )
            await objects.put_object(
                bucket="run-state", key="v0/k", data=b"sealed-bytes"
            )

            stubber.add_response(
                "head_object",
                {},
                {"Bucket": "run-state", "Key": "v0/k"},
            )
            assert await objects.object_exists(bucket="run-state", key="v0/k") is True

            stubber.add_response(
                "get_object",
                {"Body": BytesIO(b"sealed-bytes")},
                {"Bucket": "run-state", "Key": "v0/k"},
            )
            assert (
                await objects.get_object(bucket="run-state", key="v0/k")
                == b"sealed-bytes"
            )

            # 403 on object_exists propagates ObjectAccessDenied rather than False.
            stubber.add_client_error(
                "head_object",
                service_error_code="AccessDenied",
                http_status_code=403,
            )
            with pytest.raises(ObjectAccessDenied):
                await objects.object_exists(bucket="run-state", key="v0/k")

        # External storage refuses non-v0/ keys and path traversal before calling S3.
        with Stubber(s3):
            for bad_ext_key in ("runs/run-1/out", "v0/../runs/run-1/out", "other"):
                with pytest.raises(ObjectIntegrityError):
                    await objects.put_object(
                        bucket="run-state", key=bad_ext_key, data=b"x"
                    )
                with pytest.raises(ObjectIntegrityError):
                    await objects.object_exists(bucket="run-state", key=bad_ext_key)
                with pytest.raises(ObjectIntegrityError):
                    await objects.get_object(bucket="run-state", key=bad_ext_key)

    @pytest.mark.asyncio
    async def test_oversized_downloads_and_external_payloads_refused_and_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import run_state.objects as objects_mod

        class _ClosingSpy(BytesIO):
            def __init__(self, initial: bytes) -> None:
                super().__init__(initial)
                self.was_closed = False

            def close(self) -> None:  # pyrefly: ignore[missing-override-decorator]
                self.was_closed = True
                super().close()

        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, max_bytes=64)

        # ref.size > max_bytes fails closed before any S3 call.
        too_big_ref = ObjectRef(key="runs/run-1/out-1", mac=ring.mac(b"x"), size=65)
        with Stubber(s3), pytest.raises(ObjectIntegrityError):
            await objects.get(too_big_ref, "run-1")

        # Path traversal under a valid prefix fails closed before any S3 call.
        traversal_ref = _unchecked_ref(
            key="runs/run-1/../run-2/out-1", mac=ring.mac(b"x"), size=1
        )
        with Stubber(s3), pytest.raises(ObjectIntegrityError):
            await objects.get(traversal_ref, "run-1")

        # put() validates ObjectRef (e.g. >1024-char key) before issuing put_object.
        with Stubber(s3), pytest.raises(ValueError):
            await objects.put("run-1", "a" * 1000, b"x")

        # Oversized S3 body in get() raises ObjectIntegrityError and closes stream.
        spy = _ClosingSpy(b"X" * (64 + objects_mod._MAX_ENVELOPE_OVERHEAD + 1))
        ok_ref = ObjectRef(key="runs/run-1/out-1", mac=ring.mac(b"x"), size=1)
        with Stubber(s3) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": spy},
                {"Bucket": "run-state", "Key": "runs/run-1/out-1"},
            )
            with pytest.raises(ObjectIntegrityError):
                await objects.get(ok_ref, "run-1")
        assert spy.was_closed is True

        # External storage put_object / get_object enforce MAX_EXTERNAL_PAYLOAD_BYTES.
        monkeypatch.setattr(objects_mod, "MAX_EXTERNAL_PAYLOAD_BYTES", 32)
        with pytest.raises(OutputTooLarge):
            await objects.put_object(bucket="run-state", key="v0/big", data=b"Y" * 33)

        ext_spy = _ClosingSpy(b"Z" * 33)
        with Stubber(s3) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": ext_spy},
                {"Bucket": "run-state", "Key": "v0/big"},
            )
            with pytest.raises(ObjectIntegrityError):
                await objects.get_object(bucket="run-state", key="v0/big")
        assert ext_spy.was_closed is True

    @pytest.mark.asyncio
    async def test_partial_delete_errors_and_client_prefix_guard(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring)
        now = datetime.datetime(2026, 12, 29, 12, 0, tzinfo=datetime.UTC)

        # Colliding key returned by S3 is ignored by client-side startswith guard,
        # and AccessDenied in Errors raises ObjectAccessDenied.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [
                        {"Key": "runs/run-abc/k-1", "LastModified": now},
                        {"Key": "runs/run-abcdef/k-2", "LastModified": now},
                    ],
                },
                {"Bucket": "run-state", "Prefix": "runs/run-abc/"},
            )
            stubber.add_response(
                "delete_objects",
                {
                    "Errors": [
                        {
                            "Key": "runs/run-abc/k-1",
                            "Code": "AccessDenied",
                            "Message": "denied",
                        }
                    ]
                },
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": "runs/run-abc/k-1"}],
                        "Quiet": True,
                    },
                },
            )
            with pytest.raises(ObjectAccessDenied):
                await objects.delete_run("run-abc")

        # Non-retryable partial delete error raises RunObjectError immediately.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [{"Key": "runs/run-abc/k-1", "LastModified": now}],
                },
                {"Bucket": "run-state", "Prefix": "runs/run-abc/"},
            )
            stubber.add_response(
                "delete_objects",
                {
                    "Errors": [
                        {
                            "Key": "runs/run-abc/k-1",
                            "Code": "InvalidRequest",
                            "Message": "boom",
                        }
                    ]
                },
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": "runs/run-abc/k-1"}],
                        "Quiet": True,
                    },
                },
            )
            with pytest.raises(RunObjectError):
                await objects.delete_run("run-abc")

        # Retryable per-key SlowDown in DeleteObjects retries only the failed key.
        retry_objects = RunObjects(s3, "run-state", ring, initial_backoff=0.001)
        waits: list[int] = []
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [
                        {"Key": "runs/run-abc/k-1", "LastModified": now},
                        {"Key": "runs/run-abc/k-2", "LastModified": now},
                    ],
                },
                {"Bucket": "run-state", "Prefix": "runs/run-abc/"},
            )
            stubber.add_response(
                "delete_objects",
                {
                    "Errors": [
                        {
                            "Key": "runs/run-abc/k-2",
                            "Code": "SlowDown",
                            "Message": "slow down",
                        }
                    ]
                },
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [
                            {"Key": "runs/run-abc/k-1"},
                            {"Key": "runs/run-abc/k-2"},
                        ],
                        "Quiet": True,
                    },
                },
            )
            stubber.add_response(
                "delete_objects",
                {"Deleted": [{"Key": "runs/run-abc/k-2"}]},
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": "runs/run-abc/k-2"}],
                        "Quiet": True,
                    },
                },
            )
            assert (
                await retry_objects.delete_run(
                    "run-abc", deadline=5.0, waiting=lambda: waits.append(1)
                )
                == 2
            )
        assert waits == [1]

    @pytest.mark.asyncio
    async def test_botocore_and_ssl_errors_sanitized_without_leaking_or_retrying_tls(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, initial_backoff=0.001)
        ref = ObjectRef(key="runs/run-1/out-1", mac=ring.mac(b"x"), size=1)

        planted = "RAW_PROXY_HTML_SECRET_TOKEN_999"
        waits: list[int] = []

        with (
            patch.object(
                s3,
                "get_object",
                side_effect=ParamValidationError(report=planted),
            ),
            pytest.raises(RunObjectError) as exc_info,
        ):
            await objects.get(ref, "run-1", waiting=lambda: waits.append(1))
        assert planted not in str(exc_info.value)
        assert exc_info.value.__cause__ is None
        assert waits == []

        with (
            patch.object(
                s3,
                "get_object",
                side_effect=BotoSSLError(
                    endpoint_url="https://rustfs", error=ValueError(planted)
                ),
            ),
            pytest.raises(RunObjectError) as ssl_exc,
        ):
            await objects.get(ref, "run-1", waiting=lambda: waits.append(1))
        assert planted not in str(ssl_exc.value)
        assert ssl_exc.value.__cause__ is None
        assert waits == []

        # Sync waiting callback works on a retryable 503.
        sealed = ring.seal(b"ok", aad=b"run-object-v1:runs/run-1/out-1")
        sync_ref = ObjectRef(key="runs/run-1/out-1", mac=ring.mac(b"ok"), size=2)
        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "get_object",
                service_error_code="ServiceUnavailable",
                http_status_code=503,
            )
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(sealed)},
                {"Bucket": "run-state", "Key": "runs/run-1/out-1"},
            )
            assert (
                await objects.get(
                    sync_ref, "run-1", deadline=5.0, waiting=lambda: waits.append(1)
                )
                == b"ok"
            )
        assert waits == [1]

    @pytest.mark.asyncio
    async def test_truncated_listing_without_new_token_and_bad_config_fail_closed(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring)

        # IsTruncated=True with missing NextContinuationToken fails closed.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": True, "Contents": []},
                {"Bucket": "run-state", "Prefix": "runs/"},
            )
            with pytest.raises(RunObjectError):
                await objects.list_runs()

        # IsTruncated=True with repeated NextContinuationToken fails closed.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "same-tok",
                    "Contents": [],
                },
                {"Bucket": "run-state", "Prefix": "runs/"},
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "same-tok",
                    "Contents": [],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "ContinuationToken": "same-tok",
                },
            )
            with pytest.raises(RunObjectError):
                await objects.list_runs()

        # Non-finite / invalid backoff and deadline values fail closed.
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, default_deadline=float("nan"))
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, initial_backoff=float("nan"))
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, max_backoff=float("inf"))
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, initial_backoff=5.0, max_backoff=1.0)

        with Stubber(s3), pytest.raises(ValueError):
            await objects.delete_run("run-1", workflow_type="RunWorkflow")


# --- Client factory and Temporal end-to-end encryption ---


class TestClientFactory:
    def test_data_converter_wiring_with_and_without_objects(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring)

        api_conv = data_converter(ring, objects=None)
        assert api_conv.payload_converter_class is PydanticPayloadConverter
        assert isinstance(api_conv.payload_codec, RunStateCodec)
        assert api_conv.failure_converter_class is RedactedFailureConverter
        assert api_conv.external_storage is None

        explicit_conv = data_converter(
            ring, objects=None, failure_converter_class=WithheldFailureConverter
        )
        assert explicit_conv.failure_converter_class is WithheldFailureConverter

        worker_conv = data_converter(ring, objects=objects)
        assert worker_conv.external_storage is not None
        assert (
            worker_conv.external_storage.payload_size_threshold
            == EXTERNAL_STORAGE_THRESHOLD_BYTES
            == 32 * 1024
        )
        assert len(worker_conv.external_storage.drivers) == 1
        assert isinstance(worker_conv.external_storage.drivers[0], S3StorageDriver)

    @pytest.mark.asyncio
    async def test_data_converter_handles_negative_64bit_int_in_run_request(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        conv = data_converter(ring, objects=None)
        req = RunRequest(
            run_id="run-a123456789abcdefghij0123",
            owner_id="user-a123456789abcdefghij0123",
            project_id="project-a123456789abcdefghij0123",
            workflow_id="workflow-a123456789abcdefghij0123",
            workflow_version=1,
            input={"min_i64_neg": -(2**64 - 1)},
        )
        encoded = await conv.encode([req])
        decoded = await conv.decode(encoded, [RunRequest])
        assert decoded == [req]

    @pytest.mark.asyncio
    async def test_connect_forwards_tls_timeout_and_enforces_tls_for_api_key(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        conv = data_converter(ring, objects=None)
        fake_client = object()

        # Refuses api_key without TLS (fail closed).
        sample_bearer = "bearer-placeholder-value"
        with pytest.raises(ValueError) as exc_info:
            await connect(
                "temporal:7233", "default", conv, tls=False, api_key=sample_bearer
            )
        assert sample_bearer not in str(exc_info.value)

        with pytest.raises(ValueError):
            await connect(
                "temporal:7233", "default", conv, tls=None, api_key=sample_bearer
            )

        with pytest.raises(ValueError):
            await connect("temporal:7233", "default", conv, tls=True, api_key="   ")

        bad_tls: Any = "false"
        with pytest.raises(ValueError):
            await connect(
                "temporal:7233",
                "default",
                conv,
                tls=bad_tls,
                api_key=sample_bearer,
            )

        with pytest.raises(ValueError):
            await connect("", "default", conv)

        with pytest.raises(ValueError):
            await connect("   ", "default", conv)

        with pytest.raises(ValueError):
            await connect("temporal:7233", "", conv)

        with pytest.raises(ValueError):
            await connect("temporal:7233", "   ", conv)

        # Reject scheme-prefixed URLs so Temporal cannot silently downgrade TLS.
        for bad_url in ("http://temporal:7233", "https://temporal:7233"):
            with pytest.raises(ValueError):
                await connect(bad_url, "default", conv, tls=True, api_key=sample_bearer)
            with pytest.raises(ValueError):
                await connect(bad_url, "default", conv, tls=False)

        with pytest.raises(ValueError):
            await connect("temporal:7233", "default", conv, tls=bad_tls)

        # Without api_key: tls=None maps to tls=False; tls=True forwards tls=True.
        with patch(
            "run_state.client.Client.connect", new=AsyncMock(return_value=fake_client)
        ) as mock_plain:
            assert await connect("temporal:7233", "default", conv) is fake_client
            mock_plain.assert_awaited_once_with(
                "temporal:7233",
                namespace="default",
                data_converter=conv,
                tls=False,
                connect_timeout=None,
                api_key=None,
            )

        with patch(
            "run_state.client.Client.connect", new=AsyncMock(return_value=fake_client)
        ) as mock_tls:
            assert (
                await connect("temporal:7233", "default", conv, tls=True) is fake_client
            )
            mock_tls.assert_awaited_once_with(
                "temporal:7233",
                namespace="default",
                data_converter=conv,
                tls=True,
                connect_timeout=None,
                api_key=None,
            )

        tls_cfg = TLSConfig()
        with patch(
            "run_state.client.Client.connect", new=AsyncMock(return_value=fake_client)
        ) as mock_connect:
            result = await connect(
                "temporal:7233",
                "prod",
                conv,
                tls=tls_cfg,
                connect_timeout=timedelta(seconds=5),
                api_key=sample_bearer,
            )
            assert result is fake_client
            mock_connect.assert_awaited_once_with(
                "temporal:7233",
                namespace="prod",
                data_converter=conv,
                tls=tls_cfg,
                connect_timeout=timedelta(seconds=5),
                api_key=sample_bearer,
            )

    @pytest.mark.asyncio
    async def test_workflow_history_memo_error_and_external_storage_hide_secrets(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        mem_s3 = _InMemoryBotoS3("run-state")
        objects = RunObjects(mem_s3, "run-state", ring)
        conv = data_converter(ring, objects=objects)

        input_secret = "PLANTED_INPUT_SECRET_ALPHA"
        memo_secret = "PLANTED_MEMO_SECRET_BETA"
        error_secret = "PLANTED_ERROR_SECRET_GAMMA"
        large_secret = "PLANTED_LARGE_SECRET_DELTA_" + ("Z" * (40 * 1024))

        async with (
            await WorkflowEnvironment.start_time_skipping(data_converter=conv) as env,
            Worker(
                env.client,
                task_queue="run-state-test",
                workflows=[_EchoRunWorkflow, _FailingRunWorkflow],
                activities=[_secret_echo_activity, _secret_failing_activity],
            ),
        ):
            # 1) Normal workflow with secret in input, output, and memo.
            handle = await env.client.start_workflow(
                _EchoRunWorkflow.run,
                input_secret,
                id="run-echo-1",
                task_queue="run-state-test",
                memo={"note": memo_secret},
            )
            result = await handle.result()
            assert result == f"activity-saw:{input_secret}"

            # Inspect raw protobuf Payload objects in history (not just base64 JSON).
            history = await handle.fetch_history()
            history_payloads = [
                p for ev in history.events for p in _iter_proto_payloads(ev)
            ]
            assert len(history_payloads) >= 2
            for p in history_payloads:
                assert p.metadata.get("encoding") == ENCODING_METADATA
                raw_p = p.SerializeToString()
                assert input_secret.encode() not in raw_p
                assert memo_secret.encode() not in raw_p

            desc = await handle.describe()
            raw_memo_bytes = b"".join(
                p.SerializeToString()
                for p in desc.raw_description.workflow_execution_info.memo.fields.values()
            )
            assert memo_secret.encode() not in raw_memo_bytes
            # Decoded memo still works for authorized client.
            assert (await desc.memo())["note"] == memo_secret

            # 2) Large payload (> 32 KiB) offloads to external storage, still encrypted.
            large_handle = await env.client.start_workflow(
                _EchoRunWorkflow.run,
                large_secret,
                id="run-large-1",
                task_queue="run-state-test",
            )
            large_result = await large_handle.result()
            assert large_result == f"activity-saw:{large_secret}"
            assert len(mem_s3.stored) >= 1
            for stored_bytes in mem_s3.stored.values():
                assert b"PLANTED_LARGE_SECRET_DELTA_" not in stored_bytes
            large_history = await large_handle.fetch_history()
            large_payloads = [
                p for ev in large_history.events for p in _iter_proto_payloads(ev)
            ]
            assert len(large_payloads) >= 2
            for p in large_payloads:
                assert b"PLANTED_LARGE_SECRET_DELTA_" not in p.SerializeToString()

            # Real S3StorageDriver keys are deleted by delete_run via wt/ discovery,
            # while another run's objects remain untouched.
            mem_s3.stored["runs/run-other/keep-1"] = b"keep"
            deleted = await objects.delete_run(
                "run-large-1", namespace=env.client.namespace
            )
            assert deleted >= 1
            assert not any("run-large-1" in k for k in mem_s3.stored)
            assert "runs/run-other/keep-1" in mem_s3.stored

            # 3) Failing workflow with secret in error message: withheld from history.
            fail_handle = await env.client.start_workflow(
                _FailingRunWorkflow.run,
                error_secret,
                id="run-fail-1",
                task_queue="run-state-test",
            )
            with pytest.raises(WorkflowFailureError) as wf_exc:
                await fail_handle.result()
            assert error_secret not in str(wf_exc.value)
            fail_history = (await fail_handle.fetch_history()).to_json()
            assert error_secret not in fail_history
            assert WITHHELD in fail_history


class TestEdgeCasesAndHardening:
    def test_keyring_header_and_from_file_oserror_edge_cases(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        # key_id_len == 0, key_id_len == 65 (> MAX_KEY_ID_LEN), non-ASCII key_id, invalid regex key_id.
        for bad_token in (
            bytes((1, 0)) + b"\x00" * 30,
            bytes((1, 65)) + b"a" * 65 + b"\x00" * 28,
            bytes((1, 2)) + b"\xff\xfe" + b"\x00" * 28,
            bytes((1, 2)) + b"k:" + b"\x00" * 28,
        ):
            with pytest.raises(OpenError):
                ring.open(bad_token)

        # Wrong key length / non-bytes in from_mapping.
        with pytest.raises(KeyRingError):
            KeyRing.from_mapping("k1", {"k1": b"short"})
        bad_val: Any = "not-bytes"
        with pytest.raises(KeyRingError):
            KeyRing.from_mapping("k1", {"k1": bad_val})

        # OSError during from_file fails closed with KeyRingError.
        key_file = tmp_path / "unreadable.json"
        key_file.write_text("{}", "utf-8")

        def _boom(*_args: Any, **_kwargs: Any) -> Any:
            raise PermissionError("denied")

        monkeypatch.setattr(Path, "open", _boom)
        with pytest.raises(KeyRingError) as exc_info:
            KeyRing.from_file(key_file)
        assert "denied" not in str(exc_info.value)

    def test_s3_percent_encode_special_and_utf8_chars(self) -> None:
        from run_state.objects import _s3_percent_encode

        assert _s3_percent_encode("ns/with:space%20") == "ns%2Fwith%3Aspace%2520"
        assert _s3_percent_encode("caf\u00e9") == "caf%C3%A9"
        assert _s3_percent_encode("safe-Name_1.0!*'()") == "safe-Name_1.0!*'()"

    @pytest.mark.asyncio
    async def test_truncated_streaming_body_retries_as_incomplete_read(self) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, initial_backoff=0.001)
        key = "runs/run-1/out-1"
        sealed = ring.seal(
            b"recovered-after-truncation", aad=f"run-object-v1:{key}".encode()
        )
        ref = ObjectRef(
            key=key,
            mac=ring.mac(b"recovered-after-truncation"),
            size=len(b"recovered-after-truncation"),
        )
        # First response declares Content-Length=100 but only yields 10 bytes -> IncompleteReadError -> retry.
        truncated_body = StreamingBody(BytesIO(b"0123456789"), content_length=100)
        full_body = StreamingBody(BytesIO(sealed), content_length=len(sealed))
        waits: list[int] = []
        with Stubber(s3) as stubber:
            stubber.add_response(
                "get_object",
                {"Body": truncated_body},
                {"Bucket": "run-state", "Key": key},
            )
            stubber.add_response(
                "get_object",
                {"Body": full_body},
                {"Bucket": "run-state", "Key": key},
            )
            got = await objects.get(
                ref, "run-1", deadline=5.0, waiting=lambda: waits.append(1)
            )
        assert got == b"recovered-after-truncation"
        assert waits == [1]

    @pytest.mark.asyncio
    async def test_objects_error_classification_init_bounds_and_non_bytes_body(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()

        # __init__ validation bounds.
        with pytest.raises(ValueError):
            RunObjects(s3, "   ", ring)
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, max_bytes=0)
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, default_deadline=-1.0)
        with pytest.raises(ValueError):
            RunObjects(s3, "run-state", ring, initial_backoff=0.0)

        objects = RunObjects(s3, "run-state", ring, initial_backoff=0.001)
        # Negative ObjectRef.size rejected before S3 call.
        neg_ref = _unchecked_ref(key="runs/run-1/out-1", mac=ring.mac(b"x"), size=-1)
        with Stubber(s3), pytest.raises(ObjectIntegrityError):
            await objects.get(neg_ref, "run-1")

        # HTTP 400 fails immediately without retry.
        ref = ObjectRef(key="runs/run-1/out-1", mac=ring.mac(b"x"), size=1)
        waits: list[int] = []
        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "get_object", service_error_code="InvalidRequest", http_status_code=400
            )
            with pytest.raises(RunObjectError):
                await objects.get(ref, "run-1", waiting=lambda: waits.append(1))
        assert waits == []

        # HTTP 429 / SlowDown retries and succeeds.
        sealed = ring.seal(b"x", aad=b"run-object-v1:runs/run-1/out-1")
        with Stubber(s3) as stubber:
            stubber.add_client_error(
                "get_object", service_error_code="SlowDown", http_status_code=429
            )
            stubber.add_response(
                "get_object",
                {"Body": BytesIO(sealed)},
                {"Bucket": "run-state", "Key": "runs/run-1/out-1"},
            )
            assert (
                await objects.get(
                    ref, "run-1", deadline=5.0, waiting=lambda: waits.append(1)
                )
                == b"x"
            )
        assert waits == [1]

        # Stdlib ssl.SSLError fails immediately without retry.
        waits.clear()
        with (
            patch.object(s3, "get_object", side_effect=ssl.SSLError("tls fail")),
            pytest.raises(RunObjectError),
        ):
            await objects.get(ref, "run-1", waiting=lambda: waits.append(1))
        assert waits == []

        # Non-bytes body rejected.
        class _BadBody:
            def read(self, _n: int = -1) -> Any:
                return "not-bytes"

            def close(self) -> None:
                pass

        with (
            patch.object(s3, "get_object", return_value={"Body": _BadBody()}),
            pytest.raises(ObjectIntegrityError),
        ):
            await objects.get(ref, "run-1")

        # Empty bucket returns [].
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": False},
                {"Bucket": "run-state", "Prefix": "runs/"},
            )
            assert await objects.list_runs() == []

    @pytest.mark.asyncio
    async def test_delete_run_discovers_workflow_types_and_deduplicates_null(
        self,
    ) -> None:
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, temporal_namespace="ns/1")
        now = datetime.datetime(2026, 12, 29, 12, 0, tzinfo=datetime.UTC)

        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": False},
                {"Bucket": "run-state", "Prefix": "runs/run-1/"},
            )
            # Delimiter discovery returns two workflow types; wt/null/ is appended automatically.
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "CommonPrefixes": [
                        {"Prefix": "v0/ns/ns%2F1/wt/RunWorkflow/"},
                        {"Prefix": "v0/ns/ns%2F1/wt/AgentWorkflow/"},
                    ],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "v0/ns/ns%2F1/wt/",
                    "Delimiter": "/",
                },
            )
            for wt in ("RunWorkflow", "AgentWorkflow", "null"):
                key = f"v0/ns/ns%2F1/wt/{wt}/wi/run-1/ri/r1/d/sha256/aa"
                stubber.add_response(
                    "list_objects_v2",
                    {
                        "IsTruncated": False,
                        "Contents": [{"Key": key, "LastModified": now}],
                    },
                    {
                        "Bucket": "run-state",
                        "Prefix": f"v0/ns/ns%2F1/wt/{wt}/wi/run-1/",
                    },
                )
                stubber.add_response(
                    "delete_objects",
                    {"Deleted": [{"Key": key}]},
                    {
                        "Bucket": "run-state",
                        "Delete": {"Objects": [{"Key": key}], "Quiet": True},
                    },
                )
            assert await objects.delete_run("run-1") == 3

        # Explicit workflow_type="null" deduplicates so wt/null/ is only listed once.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": False},
                {"Bucket": "run-state", "Prefix": "runs/run-1/"},
            )
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": False},
                {
                    "Bucket": "run-state",
                    "Prefix": "v0/ns/ns%2F1/wt/null/wi/run-1/",
                },
            )
            assert await objects.delete_run("run-1", workflow_type="null") == 0

    @pytest.mark.asyncio
    async def test_shared_deadline_bounds_multi_page_and_validates_per_call_deadline(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import asyncio

        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(
            s3, "run-state", ring, initial_backoff=0.05, max_backoff=0.1
        )
        now = datetime.datetime(2026, 12, 29, 12, 0, tzinfo=datetime.UTC)

        # Invalid per-call deadlines fail closed.
        for bad_deadline in (float("inf"), float("nan"), -1.0, True):
            with pytest.raises(ValueError):
                await objects.list_runs(deadline=bad_deadline)

        # Controlled clock: positive deadline=1.0; page 1 advances clock past end_time,
        # so page 2 is aborted before even issuing a second S3 call.
        clock = [100.0]
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "time", lambda: clock[0])

        def _page1_advances_clock(**_kwargs: Any) -> dict[str, Any]:
            clock[0] = 102.0
            return {
                "IsTruncated": True,
                "NextContinuationToken": "p2",
                "Contents": [{"Key": "runs/run-1/a", "LastModified": now}],
            }

        with (
            patch.object(s3, "list_objects_v2", side_effect=_page1_advances_clock),
            pytest.raises(RunObjectError, match="exceeded deadline"),
        ):
            await objects.list_runs(deadline=1.0)

        # Oscillating continuation tokens (tok-a -> tok-b -> tok-a) fail closed.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "tok-a",
                    "Contents": [],
                },
                {"Bucket": "run-state", "Prefix": "runs/"},
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "tok-b",
                    "Contents": [],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "ContinuationToken": "tok-a",
                },
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "tok-a",
                    "Contents": [],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "ContinuationToken": "tok-b",
                },
            )
            with pytest.raises(RunObjectError, match="continuation token"):
                await objects.list_runs(deadline=10.0)

        # Post-waiting() deadline exhaustion and post-deadline sleep avoidance:
        # remaining <= jittered raises immediately without firing a post-deadline attempt.
        clock[0] = 200.0
        calls = 0

        def _fail_503(**_kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            raise ClientError(
                {
                    "Error": {"Code": "ServiceUnavailable"},
                    "ResponseMetadata": {
                        "RequestId": "req-503",
                        "HostId": "host-1",
                        "HTTPStatusCode": 503,
                        "HTTPHeaders": {},
                        "RetryAttempts": 0,
                    },
                },
                "ListObjectsV2",
            )

        def _advance_clock() -> None:
            clock[0] = 200.98  # remaining=0.02 <= delay/2 (0.025)

        with (
            patch.object(s3, "list_objects_v2", side_effect=_fail_503),
            pytest.raises(RunObjectError),
        ):
            await objects.list_runs(deadline=1.0, waiting=_advance_clock)
        assert calls == 1

        # delete_run enforces expired shared deadline before issuing delete_objects or wt/ discovery.
        clock[0] = 300.0
        delete_calls = 0

        def _list_advances_past_deadline(**_kwargs: Any) -> dict[str, Any]:
            clock[0] = 305.0
            return {
                "IsTruncated": False,
                "Contents": [{"Key": "runs/run-1/a", "LastModified": now}],
            }

        def _record_delete(**_kwargs: Any) -> dict[str, Any]:
            nonlocal delete_calls
            delete_calls += 1
            return {}

        with (
            patch.object(
                s3, "list_objects_v2", side_effect=_list_advances_past_deadline
            ),
            patch.object(s3, "delete_objects", side_effect=_record_delete),
            pytest.raises(RunObjectError, match="exceeded deadline"),
        ):
            await objects.delete_run("run-1", namespace="default", deadline=1.0)
        assert delete_calls == 0

    def test_redacted_failure_converter_preserves_control_exceptions_and_withholds_text(
        self,
    ) -> None:
        from temporalio.api.failure.v1 import Failure
        from temporalio.converter import PayloadConverter
        from temporalio.exceptions import (
            ApplicationErrorCategory,
            CancelledError,
            TimeoutType,
            is_cancelled_exception,
        )
        from temporalio.exceptions import TimeoutError as TemporalTimeoutError

        conv = RedactedFailureConverter()
        secret = "SECRET_FAILURE_DETAIL_42"

        # CancelledError stays canceled_failure_info and satisfies is_cancelled_exception.
        cancel_failure = Failure(message="stale", stack_trace="stale", source="stale")
        conv.to_failure(
            CancelledError(secret), PayloadConverter.default, cancel_failure
        )
        assert cancel_failure.WhichOneof("failure_info") == "canceled_failure_info"
        assert cancel_failure.message == WITHHELD
        assert cancel_failure.stack_trace == ""
        assert secret not in cancel_failure.SerializeToString().decode(
            "utf-8", errors="ignore"
        )
        decoded_cancel = conv.from_failure(cancel_failure, PayloadConverter.default)
        assert is_cancelled_exception(decoded_cancel)

        # TimeoutError stays timeout_failure_info with text stripped.
        timeout_failure = Failure()
        conv.to_failure(
            TemporalTimeoutError(
                secret, type=TimeoutType.START_TO_CLOSE, last_heartbeat_details=[secret]
            ),
            PayloadConverter.default,
            timeout_failure,
        )
        assert timeout_failure.WhichOneof("failure_info") == "timeout_failure_info"
        assert timeout_failure.message == WITHHELD
        assert timeout_failure.stack_trace == ""
        assert secret not in timeout_failure.SerializeToString().decode(
            "utf-8", errors="ignore"
        )
        assert not timeout_failure.timeout_failure_info.HasField(
            "last_heartbeat_details"
        )

        # Deep cause chain (>10) with unsafe nested application_failure_info.type is scrubbed and truncated.
        from run_state.client import _MAX_FAILURE_CAUSES, _scrub_failure_tree

        root_failure = Failure(message=secret, stack_trace=secret, source=secret)
        cursor = root_failure
        for i in range(_MAX_FAILURE_CAUSES + 3):
            cursor.cause.message = f"{secret}-{i}"
            cursor.cause.stack_trace = f"trace-{secret}-{i}"
            cursor.cause.source = "PythonSDK"
            cursor.cause.application_failure_info.type = (
                "bad nested type" if i == 1 else f"SafeType{i}"
            )
            cursor = cursor.cause
        _scrub_failure_tree(root_failure)
        assert secret not in root_failure.SerializeToString().decode(
            "utf-8", errors="ignore"
        )
        depth = 0
        node: Failure | None = root_failure
        while node is not None:
            depth += 1
            assert node.message == WITHHELD
            assert node.stack_trace == ""
            assert node.source == ""
            if depth == 3:
                assert node.application_failure_info.type == "ApplicationError"
            node = node.cause if node.HasField("cause") else None
        assert depth == _MAX_FAILURE_CAUSES

        # ApplicationError preserves safe type, non_retryable, category, and next_retry_delay.
        app_failure = Failure()
        conv.to_failure(
            ApplicationError(
                secret,
                type="RateLimited",
                non_retryable=True,
                category=ApplicationErrorCategory.BENIGN,
                next_retry_delay=timedelta(seconds=7),
            ),
            PayloadConverter.default,
            app_failure,
        )
        assert app_failure.message == WITHHELD
        assert app_failure.application_failure_info.type == "RateLimited"
        assert app_failure.application_failure_info.non_retryable is True
        assert (
            app_failure.application_failure_info.category
            == ApplicationErrorCategory.BENIGN
        )
        assert app_failure.application_failure_info.next_retry_delay.seconds == 7

        # Unsafe or >200-char ApplicationError.type falls back to ApplicationError.
        for bad_type in ("bad type with space", "x" * 201):
            bad_failure = Failure()
            conv.to_failure(
                ApplicationError(secret, type=bad_type),
                PayloadConverter.default,
                bad_failure,
            )
            assert bad_failure.application_failure_info.type == "ApplicationError"

        # Plain ValueError uses its class name and withholds message.
        val_failure = Failure()
        conv.to_failure(ValueError(secret), PayloadConverter.default, val_failure)
        assert val_failure.message == WITHHELD
        assert val_failure.application_failure_info.type == "ValueError"
        assert val_failure.application_failure_info.non_retryable is False

    @pytest.mark.asyncio
    async def test_framing_boundaries_multichunk_body_and_paginated_discovery(
        self,
    ) -> None:
        from run_state.crypto import _TEMPORAL_PAYLOAD_AAD, _temporal_payload_aad
        from run_state.objects import (
            _READ_CHUNK_BYTES,
            _key_suffix_prefix,
            _read_body_bounded,
        )

        # Length-prefix framing prevents boundary-shift collisions.
        aad_1 = _temporal_payload_aad(
            WorkflowSerializationContext(namespace="a", workflow_id="bc")
        )
        aad_2 = _temporal_payload_aad(
            WorkflowSerializationContext(namespace="ab", workflow_id="c")
        )
        assert aad_1 != aad_2
        assert (
            _temporal_payload_aad(
                WorkflowSerializationContext(namespace="a", workflow_id="")
            )
            == _TEMPORAL_PAYLOAD_AAD
        )
        assert _key_suffix_prefix("r1", "ab") != _key_suffix_prefix("r1a", "b")

        # Multi-chunk _read_body_bounded exact boundary and max+1 overflow.
        exact_size = _READ_CHUNK_BYTES + 17
        payload = b"A" * exact_size
        assert _read_body_bounded(BytesIO(payload), exact_size) == payload
        with pytest.raises(ObjectIntegrityError):
            _read_body_bounded(BytesIO(payload + b"B"), exact_size)

        # Multi-page list_runs(after=...) omits StartAfter on page 2 and validates after.
        ring = KeyRing.from_mapping("k1", {"k1": _KEY_A})
        s3 = _make_s3_client()
        objects = RunObjects(s3, "run-state", ring, temporal_namespace="prod")
        now = datetime.datetime(2026, 12, 29, 12, 0, tzinfo=datetime.UTC)
        with pytest.raises(ValueError):
            await objects.list_runs(after="../bad")

        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "p2",
                    "Contents": [{"Key": "runs/run-b/1", "LastModified": now}],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "StartAfter": "runs/run-a",
                },
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [{"Key": "runs/run-c/1", "LastModified": now}],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "runs/",
                    "ContinuationToken": "p2",
                },
            )
            got_runs = await objects.list_runs(after="run-a")
            assert [r.run_id for r in got_runs] == ["run-b", "run-c"]

        # Paginated CommonPrefixes discovery deduplicates wt/null/ and filters out-of-prefix entries.
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {"IsTruncated": False},
                {"Bucket": "run-state", "Prefix": "runs/run-1/"},
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": True,
                    "NextContinuationToken": "cp-2",
                    "CommonPrefixes": [
                        {"Prefix": "v0/ns/prod/wt/WfA/"},
                        {"Prefix": "v0/ns/other/wt/Ignored/"},
                    ],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "v0/ns/prod/wt/",
                    "Delimiter": "/",
                },
            )
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "CommonPrefixes": [{"Prefix": "v0/ns/prod/wt/null/"}],
                },
                {
                    "Bucket": "run-state",
                    "Prefix": "v0/ns/prod/wt/",
                    "Delimiter": "/",
                    "ContinuationToken": "cp-2",
                },
            )
            for wt in ("WfA", "null"):
                stubber.add_response(
                    "list_objects_v2",
                    {"IsTruncated": False},
                    {
                        "Bucket": "run-state",
                        "Prefix": f"v0/ns/prod/wt/{wt}/wi/run-1/",
                    },
                )
            assert await objects.delete_run("run-1") == 0

        # Out-of-scope Errors[].Key in DeleteObjects is refused (never re-sent to delete_objects).
        with Stubber(s3) as stubber:
            stubber.add_response(
                "list_objects_v2",
                {
                    "IsTruncated": False,
                    "Contents": [{"Key": "runs/run-1/k-1", "LastModified": now}],
                },
                {"Bucket": "run-state", "Prefix": "runs/run-1/"},
            )
            stubber.add_response(
                "delete_objects",
                {
                    "Errors": [
                        {
                            "Key": "runs/run-other/victim",
                            "Code": "SlowDown",
                            "Message": "slow",
                        }
                    ]
                },
                {
                    "Bucket": "run-state",
                    "Delete": {
                        "Objects": [{"Key": "runs/run-1/k-1"}],
                        "Quiet": True,
                    },
                },
            )
            with pytest.raises(RunObjectError):
                await objects.delete_run("run-1", namespace="")

        # Large (>= 64 KiB) RunObjects.put()/get() round-trip exercises asyncio.to_thread offload.
        mem_s3 = _InMemoryBotoS3("run-state")
        mem_objects = RunObjects(mem_s3, "run-state", ring)
        big_data = b"L" * (70 * 1024)
        big_ref = await mem_objects.put("run-big", "blob", big_data)
        assert await mem_objects.get(big_ref, "run-big") == big_data

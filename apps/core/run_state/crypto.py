"""Authenticated encryption, keyed MACs, and Temporal payload codec for run state.

All cryptographic primitives come from ``cryptography`` (HKDF-SHA-256 and AES-256-GCM)
and Python's standard ``hmac``/``hashlib`` modules. No error message or string
representation ever includes key material or payload content.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from temporalio.api.common.v1 import Payload
from temporalio.converter import (
    ActivitySerializationContext,
    PayloadCodec,
    SerializationContext,
    WithSerializationContext,
    WorkflowSerializationContext,
)

KEY_BYTES: Final = 32
NONCE_BYTES: Final = 12
TAG_BYTES: Final = 16
FORMAT_VERSION: Final = 1
MAX_KEY_FILE_BYTES: Final = 1024 * 1024
MAX_KEY_ID_LEN: Final = 64
_OFFLOAD_THRESHOLD_BYTES: Final = 64 * 1024

ENCODING_METADATA: Final = b"binary/agent-director-run-state-v1"
_TEMPORAL_PAYLOAD_AAD: Final = b"temporal-payload-v1"
_ENC_INFO_PREFIX: Final = b"agent-director:run-state:aes256gcm:v1:"
_MAC_INFO_PREFIX: Final = b"agent-director:run-state:hmac-sha256:v1:"

_KEY_ID_RE: Final = re.compile(rf"[A-Za-z0-9._-]{{1,{MAX_KEY_ID_LEN}}}")
_HEX_DIGEST_RE: Final = re.compile(r"[0-9a-f]{64}")


class RunStateCryptoError(ValueError):
    """Base error for run-state key loading, encryption, decryption, and codec failures."""


class KeyRingError(RunStateCryptoError):
    """Raised when a run-state key ring is missing, unreadable, or invalid."""


class SealError(RunStateCryptoError):
    """Raised when sealing a run-state payload fails."""


class OpenError(RunStateCryptoError):
    """Raised when opening or authenticating a run-state payload fails."""


@dataclass(frozen=True, repr=False)
class _DerivedKey:
    aesgcm: AESGCM
    mac_key: bytes

    def __repr__(self) -> str:
        return "_DerivedKey(<hidden>)"


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise KeyRingError("run-state key document contains duplicate keys")
        result[key] = value
    return result


def _validate_key_id(key_id: object) -> str:
    if not isinstance(key_id, str) or _KEY_ID_RE.fullmatch(key_id) is None:
        raise KeyRingError(
            f"run-state key id must match [A-Za-z0-9._-]{{1,{MAX_KEY_ID_LEN}}}"
        )
    return key_id


def _derive_keys(key_id: str, master_key: bytes) -> _DerivedKey:
    if not isinstance(master_key, bytes) or len(master_key) != KEY_BYTES:
        raise KeyRingError(f"run-state key must be exactly {KEY_BYTES} bytes")
    key_id_bytes = key_id.encode("ascii")
    enc_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=None,
        info=_ENC_INFO_PREFIX + key_id_bytes,
    ).derive(master_key)
    mac_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=None,
        info=_MAC_INFO_PREFIX + key_id_bytes,
    ).derive(master_key)
    return _DerivedKey(aesgcm=AESGCM(enc_key), mac_key=mac_key)


class KeyRing:
    """Versioned symmetric key ring for run-state encryption and keyed MACs.

    The active key seals new data and creates new MACs. Older keys retained in the ring
    continue to open and verify previously produced ciphertexts and MACs during rotation.
    """

    __slots__ = ("_active", "_keys")

    def __init__(self, active: str, derived_keys: Mapping[str, _DerivedKey]) -> None:
        if not derived_keys:
            raise KeyRingError("run-state key ring must contain at least one key")
        active_id = _validate_key_id(active)
        if active_id not in derived_keys:
            raise KeyRingError("run-state active key id is not present in keys")
        self._active: str = active_id
        self._keys: dict[str, _DerivedKey] = dict(derived_keys)

    @classmethod
    def from_mapping(cls, active: str, keys: Mapping[str, bytes]) -> KeyRing:
        """Build a key ring from raw 32-byte keys."""
        derived: dict[str, _DerivedKey] = {}
        for raw_id, master_key in keys.items():
            key_id = _validate_key_id(raw_id)
            derived[key_id] = _derive_keys(key_id, master_key)
        return cls(active, derived)

    @classmethod
    def from_json(cls, raw: str | bytes) -> KeyRing:
        """Parse a key ring JSON document ``{"active": "...", "keys": {"...": "<b64>"}}``."""
        try:
            doc = json.loads(raw, object_pairs_hook=_reject_duplicate_keys)
        except KeyRingError:
            raise
        except (TypeError, ValueError):
            raise KeyRingError("run-state key data is not valid JSON") from None

        if not isinstance(doc, dict):
            raise KeyRingError("run-state key document must be a JSON object")
        if set(doc.keys()) != {"active", "keys"}:
            raise KeyRingError(
                "run-state key document must contain only 'active' and 'keys'"
            )

        active = _validate_key_id(doc["active"])
        raw_keys = doc["keys"]
        if not isinstance(raw_keys, dict) or not raw_keys:
            raise KeyRingError("run-state 'keys' must be a non-empty JSON object")

        decoded_keys: dict[str, bytes] = {}
        for raw_id, encoded in raw_keys.items():
            key_id = _validate_key_id(raw_id)
            if not isinstance(encoded, str) or not encoded:
                raise KeyRingError("run-state key entry must be a base64 string")
            try:
                encoded_ascii = encoded.encode("ascii")
                raw_bytes = base64.b64decode(encoded_ascii, validate=True)
            except (UnicodeEncodeError, binascii.Error, ValueError):
                raise KeyRingError("run-state key entry is not valid base64") from None
            if len(raw_bytes) != KEY_BYTES:
                raise KeyRingError(f"run-state key must be exactly {KEY_BYTES} bytes")
            decoded_keys[key_id] = raw_bytes

        return cls.from_mapping(active, decoded_keys)

    @classmethod
    def from_file(cls, path: Path | str) -> KeyRing:
        """Load a key ring from a regular file on disk."""
        file_path = Path(path)
        try:
            if not file_path.is_file():
                raise KeyRingError("run-state key file does not exist or is not a file")
            with file_path.open("rb") as fh:
                content = fh.read(MAX_KEY_FILE_BYTES + 1)
        except OSError:
            raise KeyRingError("run-state key file cannot be read") from None
        if len(content) > MAX_KEY_FILE_BYTES:
            raise KeyRingError("run-state key file exceeds maximum allowed size")
        return cls.from_json(content)

    @property
    def active_key_id(self) -> str:
        """The key id used for new seals and MACs."""
        return self._active

    @property
    def key_ids(self) -> frozenset[str]:
        """All key ids currently loaded in this ring."""
        return frozenset(self._keys)

    def __repr__(self) -> str:
        ids = tuple(sorted(self._keys))
        return f"KeyRing(active={self._active!r}, key_ids={ids!r})"

    def seal(self, data: bytes, aad: bytes = b"") -> bytes:
        """Encrypt ``data`` with AES-256-GCM under the active key.

        The binary envelope is ``[version:1][key_id_len:1][key_id][nonce:12][ct+tag]``.
        The entire header and caller ``aad`` are authenticated together.
        """
        if not isinstance(data, bytes) or not isinstance(aad, bytes):
            raise SealError("seal requires bytes for data and aad")
        key_id_bytes = self._active.encode("ascii")
        nonce = os.urandom(NONCE_BYTES)
        header = bytes((FORMAT_VERSION, len(key_id_bytes))) + key_id_bytes + nonce
        derived = self._keys[self._active]
        try:
            ciphertext = derived.aesgcm.encrypt(nonce, data, header + aad)
        except (OverflowError, TypeError, ValueError):
            raise SealError("failed to seal run-state payload") from None
        return header + ciphertext

    def open(self, token: bytes, aad: bytes = b"") -> bytes:
        """Decrypt and authenticate ``token`` with the key id recorded in its header."""
        if not isinstance(token, bytes) or not isinstance(aad, bytes):
            raise OpenError("open requires bytes for token and aad")
        min_len = 2 + 1 + NONCE_BYTES + TAG_BYTES
        if len(token) < min_len:
            raise OpenError("run-state payload is truncated or malformed")
        version = token[0]
        if version != FORMAT_VERSION:
            raise OpenError("unsupported run-state payload format version")
        key_id_len = token[1]
        header_len = 2 + key_id_len + NONCE_BYTES
        if (
            not (1 <= key_id_len <= MAX_KEY_ID_LEN)
            or len(token) < header_len + TAG_BYTES
        ):
            raise OpenError("run-state payload header is malformed")

        raw_key_id = token[2 : 2 + key_id_len]
        try:
            key_id = raw_key_id.decode("ascii")
        except UnicodeDecodeError:
            raise OpenError("run-state payload key id is malformed") from None
        if _KEY_ID_RE.fullmatch(key_id) is None:
            raise OpenError("run-state payload key id is invalid")

        derived = self._keys.get(key_id)
        if derived is None:
            raise OpenError("unknown run-state key id")

        header = token[:header_len]
        nonce = token[2 + key_id_len : header_len]
        ciphertext = memoryview(token)[header_len:]
        try:
            return derived.aesgcm.decrypt(nonce, ciphertext, header + aad)
        except InvalidTag:
            raise OpenError("run-state payload authentication failed") from None
        except (OverflowError, TypeError, ValueError):
            raise OpenError("run-state payload could not be opened") from None

    def mac(self, data: bytes) -> str:
        """Compute ``<active_key_id>:<hex-hmac-sha256>`` over ``data``."""
        return self.mac_parts(data)

    def mac_parts(self, *chunks: bytes) -> str:
        """Compute ``<active_key_id>:<hex-hmac-sha256>`` incrementally over ``chunks``."""
        derived = self._keys[self._active]
        mac = hmac.new(derived.mac_key, digestmod=hashlib.sha256)
        for chunk in chunks:
            if not isinstance(chunk, bytes):
                raise SealError("mac requires bytes")
            mac.update(chunk)
        return f"{self._active}:{mac.hexdigest()}"

    def mac_matches(self, data: bytes, expected: str) -> bool:
        """Return True iff ``expected`` is a valid MAC for ``data`` under any loaded key."""
        if not isinstance(data, bytes) or not isinstance(expected, str):
            return False
        key_id, sep, digest = expected.partition(":")
        if not sep or _KEY_ID_RE.fullmatch(key_id) is None:
            return False
        if _HEX_DIGEST_RE.fullmatch(digest) is None:
            return False
        derived = self._keys.get(key_id)
        if derived is None:
            return False
        actual = hmac.new(derived.mac_key, data, hashlib.sha256).hexdigest()
        return hmac.compare_digest(actual, digest)


def _temporal_payload_aad(context: SerializationContext | None) -> bytes:
    """Derive unambiguous AAD binding Temporal payloads to ``(namespace, workflow_id)``."""
    if isinstance(
        context, (WorkflowSerializationContext, ActivitySerializationContext)
    ):
        ns = context.namespace
        wf_id = context.workflow_id or ""
        if ns and wf_id:
            ns_bytes = ns.encode("utf-8")
            wf_bytes = wf_id.encode("utf-8")
            return (
                _TEMPORAL_PAYLOAD_AAD
                + b":wf:"
                + len(ns_bytes).to_bytes(4, "big")
                + ns_bytes
                + len(wf_bytes).to_bytes(4, "big")
                + wf_bytes
            )
    return _TEMPORAL_PAYLOAD_AAD


class RunStateCodec(PayloadCodec, WithSerializationContext):
    """Temporal PayloadCodec that seals every payload and refuses unsealed payloads.

    Implements ``WithSerializationContext`` so workflow and activity payloads are bound
    to ``(namespace, workflow_id)`` via AES-GCM associated data, preventing cross-run
    ciphertext substitution.
    """

    def __init__(
        self,
        keys: KeyRing,
        *,
        context: SerializationContext | None = None,
    ) -> None:
        self._keys = keys
        self._aad = _temporal_payload_aad(context)

    def with_context(self, context: SerializationContext) -> RunStateCodec:  # pyrefly: ignore[missing-override-decorator]
        """Return a codec bound to ``context``'s ``(namespace, workflow_id)`` AAD."""
        return RunStateCodec(self._keys, context=context)

    def _encode_sync(self, payloads: Sequence[Payload]) -> list[Payload]:
        encoded: list[Payload] = []
        for payload in payloads:
            raw = payload.SerializeToString()
            sealed = self._keys.seal(raw, aad=self._aad)
            encoded.append(
                Payload(metadata={"encoding": ENCODING_METADATA}, data=sealed)
            )
        return encoded

    def _decode_sync(self, payloads: Sequence[Payload]) -> list[Payload]:
        decoded: list[Payload] = []
        for payload in payloads:
            if payload.metadata.get("encoding") != ENCODING_METADATA:
                raise OpenError("unsealed Temporal payload refused")
            raw = self._keys.open(payload.data, aad=self._aad)
            inner = Payload()
            try:
                inner.ParseFromString(raw)
            except Exception:  # noqa: BLE001 -- protobuf DecodeError and any malformed payload fail closed
                raise OpenError("malformed decrypted Temporal payload") from None
            decoded.append(inner)
        return decoded

    async def encode(self, payloads: Sequence[Payload]) -> list[Payload]:
        total_bytes = sum(len(p.data) for p in payloads)
        if total_bytes >= _OFFLOAD_THRESHOLD_BYTES:
            return await asyncio.to_thread(self._encode_sync, payloads)
        return self._encode_sync(payloads)

    async def decode(self, payloads: Sequence[Payload]) -> list[Payload]:
        total_bytes = sum(len(p.data) for p in payloads)
        if total_bytes >= _OFFLOAD_THRESHOLD_BYTES:
            return await asyncio.to_thread(self._decode_sync, payloads)
        return self._decode_sync(payloads)

"""Parameterized in-process HTTPS fake S3 server for offsite upload tests.

Uses a single ``FakeS3Behavior`` dataclass with small preset constructors
(RustFS-like and Backblaze B2-like) rather than a class hierarchy.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import re
import ssl
import sys
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Literal, Self, TypeVar
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

if sys.version_info >= (3, 12):
    from typing import override
else:  # pragma: no cover
    _FuncT = TypeVar("_FuncT", bound=Callable[..., Any])

    def override(func: _FuncT, /) -> _FuncT:
        return func


_CREDENTIAL_RE = re.compile(r"Credential=([^/,]+)/")


@dataclass(frozen=True)
class FakeS3Behavior:
    """Knobs controlling how the fake S3 server behaves across providers."""

    versioned: bool = True
    object_lock: bool = True
    object_lock_mode: Literal["COMPLIANCE", "GOVERNANCE"] = "COMPLIANCE"
    object_lock_retain_seconds: int = 86_400
    retention_readable: bool = True
    verify_content_md5: bool = True
    accept_bad_md5: bool = False
    checksum_sha256_mode: Literal["echo", "omit", "reject"] = "echo"
    etag_mode: Literal["md5", "md5_unquoted", "wrong", "multipart", "omit"] = "md5"
    if_none_match_mode: Literal["honour", "ignore", "reject"] = "honour"
    enforce_key_permissions: bool = True
    write_keys: frozenset[str] = frozenset({"write-key"})
    read_keys: frozenset[str] = frozenset({"read-key"})
    reject_tagging: bool = True


def rustfs_behavior(**overrides: Any) -> FakeS3Behavior:
    """RustFS-like server: versioned, echoes SHA-256, honours If-None-Match."""
    return replace(
        FakeS3Behavior(
            versioned=True,
            object_lock=True,
            checksum_sha256_mode="echo",
            etag_mode="md5",
            if_none_match_mode="honour",
        ),
        **overrides,
    )


def b2_etag_behavior(**overrides: Any) -> FakeS3Behavior:
    """Backblaze B2-like server: rejects ChecksumSHA256, returns MD5 ETag."""
    return replace(
        FakeS3Behavior(
            versioned=True,
            object_lock=True,
            checksum_sha256_mode="reject",
            etag_mode="md5",
            if_none_match_mode="ignore",
        ),
        **overrides,
    )


@dataclass(frozen=True)
class FakeS3Request:
    """Recorded HTTP request seen by the fake S3 server."""

    method: str
    bucket: str
    key: str
    headers: dict[str, str]
    query: dict[str, list[str]]
    body: bytes
    access_key: str | None


@dataclass(frozen=True)
class StoredObject:
    """One stored object version (or delete marker) in the fake bucket."""

    key: str
    version_id: str
    body: bytes
    etag: str
    sha256_b64: str | None
    storage_class: str | None
    is_delete_marker: bool = False
    locked: bool = False


@dataclass
class _FailureRule:
    predicate: Callable[[FakeS3Request], bool]
    status: int
    code: str
    message: str
    remaining: int | None = None
    triggered: int = field(default=0)


def _generate_self_signed_tls(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                    x509.DNSName("localhost"),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "fake-s3-ca.pem"
    key_path = directory / "fake-s3-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return cert_path, key_path


def _extract_access_key(headers: dict[str, str]) -> str | None:
    auth = headers.get("authorization", "")
    match = _CREDENTIAL_RE.search(auth)
    return match.group(1) if match else None


def _xml_error(code: str, message: str, resource: str = "") -> bytes:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f"<Error><Code>{escape(code)}</Code>"
        f"<Message>{escape(message)}</Message>"
        f"<Resource>{escape(resource)}</Resource></Error>"
    ).encode()


class FakeS3Server:
    """In-process TLS-enabled fake S3 server usable with real boto3 clients."""

    def __init__(self, tmp_path: Path, behavior: FakeS3Behavior | None = None) -> None:
        self.behavior = behavior or rustfs_behavior()
        self.ca_bundle, self._key_path = _generate_self_signed_tls(tmp_path)
        self._lock = threading.Lock()
        self._requests: list[FakeS3Request] = []
        # bucket -> key -> list[StoredObject] (oldest first)
        self._store: dict[str, dict[str, list[StoredObject]]] = {}
        self._put_order: dict[str, list[str]] = {}
        self._failures: list[_FailureRule] = []
        self._server = self._build_server()
        self._thread = threading.Thread(
            target=self._server.serve_forever, name="fake-s3", daemon=True
        )

    @property
    def port(self) -> int:
        return self._server.server_address[1]

    @property
    def endpoint(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    @property
    def requests(self) -> list[FakeS3Request]:
        with self._lock:
            return list(self._requests)

    def reset_requests(self) -> None:
        with self._lock:
            self._requests.clear()

    def put_order(self, bucket: str) -> list[str]:
        with self._lock:
            return list(self._put_order.get(bucket, ()))

    def keys(self, bucket: str) -> list[str]:
        with self._lock:
            bucket_store = self._store.get(bucket, {})
            return [
                key
                for key, versions in bucket_store.items()
                if versions and not versions[-1].is_delete_marker
            ]

    def current_body(self, bucket: str, key: str) -> bytes:
        with self._lock:
            return self._store[bucket][key][-1].body

    def add_failure(
        self,
        predicate: Callable[[FakeS3Request], bool],
        *,
        status: int = 500,
        code: str = "InternalError",
        message: str = "injected failure",
        count: int | None = None,
    ) -> None:
        with self._lock:
            self._failures.append(
                _FailureRule(
                    predicate=predicate,
                    status=status,
                    code=code,
                    message=message,
                    remaining=count,
                )
            )

    def fail_key_suffix(
        self,
        suffix: str,
        *,
        status: int = 500,
        code: str = "InternalError",
        message: str = "injected failure",
        count: int | None = None,
    ) -> None:
        self.add_failure(
            lambda req: req.method == "PUT" and req.key.endswith(suffix),
            status=status,
            code=code,
            message=message,
            count=count,
        )

    def __enter__(self) -> Self:
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._thread.join(timeout=5)
        self._server.server_close()

    def _next_failure(self, req: FakeS3Request) -> tuple[int, str, str] | None:
        with self._lock:
            for rule in self._failures:
                if rule.remaining is not None and rule.remaining <= 0:
                    continue
                if rule.predicate(req):
                    rule.triggered += 1
                    if rule.remaining is not None:
                        rule.remaining -= 1
                    return rule.status, rule.code, rule.message
        return None

    def _record(self, req: FakeS3Request) -> None:
        with self._lock:
            self._requests.append(req)

    def _compute_etag(self, md5_hex: str) -> str | None:
        mode = self.behavior.etag_mode
        if mode == "md5":
            return f'"{md5_hex}"'
        if mode == "md5_unquoted":
            return md5_hex
        if mode == "wrong":
            return f'"{"0" * 32}"'
        if mode == "multipart":
            return f'"{md5_hex}-2"'
        return None

    def _handle_request(
        self,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, dict[str, str], bytes]:
        parts = urlsplit(raw_path)
        query = parse_qs(parts.query, keep_blank_values=True)
        path_trimmed = parts.path.lstrip("/")
        if "/" in path_trimmed:
            bucket, raw_key = path_trimmed.split("/", 1)
            key = unquote(raw_key)
        else:
            bucket, key = unquote(path_trimmed), ""
        bucket = unquote(bucket)
        access_key = _extract_access_key(headers)
        req = FakeS3Request(
            method=method,
            bucket=bucket,
            key=key,
            headers=headers,
            query=query,
            body=body,
            access_key=access_key,
        )
        self._record(req)

        injected = self._next_failure(req)
        if injected is not None:
            status, code, message = injected
            return (
                status,
                {"Content-Type": "application/xml"},
                _xml_error(code, message, f"/{bucket}/{key}"),
            )

        if method == "PUT" and key:
            return self._handle_put(req)
        if method == "GET" and not key:
            if "versions" in query:
                return self._handle_list_versions(req)
            if query.get("list-type") == ["2"] or "list-type" not in query:
                return self._handle_list_v2(req)
        if method == "GET" and key and "retention" in query:
            return self._handle_get_retention(req)
        if method == "GET" and key:
            return self._handle_get(req)
        if method == "DELETE" and key:
            return self._handle_delete(req)

        return (
            403,
            {"Content-Type": "application/xml"},
            _xml_error("AccessDenied", f"unexpected {method}", f"/{bucket}/{key}"),
        )

    def _is_write_only(self, access_key: str | None) -> bool:
        return (
            self.behavior.enforce_key_permissions
            and access_key is not None
            and access_key in self.behavior.write_keys
        )

    def _is_read_only(self, access_key: str | None) -> bool:
        return (
            self.behavior.enforce_key_permissions
            and access_key is not None
            and access_key in self.behavior.read_keys
        )

    def _handle_put(self, req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
        if self._is_read_only(req.access_key):
            return (
                403,
                {"Content-Type": "application/xml"},
                _xml_error("AccessDenied", "read-only key cannot put", req.key),
            )
        if self.behavior.reject_tagging and (
            "x-amz-tagging" in req.headers or "tagging" in req.query
        ):
            return (
                403,
                {"Content-Type": "application/xml"},
                _xml_error("AccessDenied", "tagging is forbidden", req.key),
            )
        if req.headers.get("if-none-match") == "*":
            if self.behavior.if_none_match_mode == "reject":
                return (
                    400,
                    {"Content-Type": "application/xml"},
                    _xml_error("InvalidArgument", "If-None-Match unsupported", req.key),
                )
            if self.behavior.if_none_match_mode == "honour":
                with self._lock:
                    existing = self._store.get(req.bucket, {}).get(req.key, ())
                    if existing and not existing[-1].is_delete_marker:
                        return (
                            412,
                            {"Content-Type": "application/xml"},
                            _xml_error(
                                "PreconditionFailed",
                                "object already exists",
                                req.key,
                            ),
                        )

        sent_sha = req.headers.get("x-amz-checksum-sha256")
        if sent_sha is not None and self.behavior.checksum_sha256_mode == "reject":
            return (
                400,
                {"Content-Type": "application/xml"},
                _xml_error(
                    "UnsupportedHeader",
                    "x-amz-checksum-sha256 is not supported",
                    req.key,
                ),
            )

        md5_digest = hashlib.md5(req.body, usedforsecurity=False).digest()
        md5_b64 = base64.b64encode(md5_digest).decode("ascii")
        md5_hex = md5_digest.hex().lower()
        sent_md5 = req.headers.get("content-md5")
        if (
            self.behavior.verify_content_md5
            and not self.behavior.accept_bad_md5
            and sent_md5 is not None
            and sent_md5 != md5_b64
        ):
            return (
                400,
                {"Content-Type": "application/xml"},
                _xml_error("BadDigest", "Content-MD5 mismatch", req.key),
            )

        sha256_b64 = base64.b64encode(hashlib.sha256(req.body).digest()).decode("ascii")
        if sent_sha is not None and sent_sha != sha256_b64:
            return (
                400,
                {"Content-Type": "application/xml"},
                _xml_error("BadDigest", "ChecksumSHA256 mismatch", req.key),
            )

        etag = self._compute_etag(md5_hex)
        version_id = uuid.uuid4().hex if self.behavior.versioned else "null"
        stored = StoredObject(
            key=req.key,
            version_id=version_id,
            body=req.body,
            etag=etag or "",
            sha256_b64=sha256_b64 if sent_sha is not None else None,
            storage_class=req.headers.get("x-amz-storage-class"),
            is_delete_marker=False,
            locked=self.behavior.object_lock,
        )
        with self._lock:
            bucket_store = self._store.setdefault(req.bucket, {})
            if self.behavior.versioned:
                bucket_store.setdefault(req.key, []).append(stored)
            else:
                bucket_store[req.key] = [stored]
            self._put_order.setdefault(req.bucket, []).append(req.key)

        resp_headers: dict[str, str] = {}
        if etag is not None:
            resp_headers["ETag"] = etag
        if self.behavior.versioned:
            resp_headers["x-amz-version-id"] = version_id
        if sent_sha is not None and self.behavior.checksum_sha256_mode == "echo":
            resp_headers["x-amz-checksum-sha256"] = sha256_b64
        return 200, resp_headers, b""

    def _handle_list_v2(self, req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
        if self._is_write_only(req.access_key):
            return (
                403,
                {"Content-Type": "application/xml"},
                _xml_error("AccessDenied", "write-only key cannot list", req.bucket),
            )
        prefix = req.query.get("prefix", [""])[0]
        max_keys = int(req.query.get("max-keys", ["1000"])[0])
        contents: list[str] = []
        with self._lock:
            bucket_store = self._store.get(req.bucket, {})
            for key in sorted(bucket_store):
                if not key.startswith(prefix):
                    continue
                versions = bucket_store[key]
                if not versions or versions[-1].is_delete_marker:
                    continue
                latest = versions[-1]
                contents.append(
                    f"<Contents><Key>{escape(key)}</Key>"
                    f"<ETag>{escape(latest.etag)}</ETag>"
                    f"<Size>{len(latest.body)}</Size></Contents>"
                )
                if len(contents) >= max_keys:
                    break
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Name>{escape(req.bucket)}</Name>"
            f"<Prefix>{escape(prefix)}</Prefix>"
            f"<KeyCount>{len(contents)}</KeyCount>"
            f"<MaxKeys>{max_keys}</MaxKeys>"
            "<IsTruncated>false</IsTruncated>"
            + "".join(contents)
            + "</ListBucketResult>"
        ).encode()
        return 200, {"Content-Type": "application/xml"}, xml

    def _handle_list_versions(
        self, req: FakeS3Request
    ) -> tuple[int, dict[str, str], bytes]:
        if self._is_write_only(req.access_key):
            return (
                403,
                {"Content-Type": "application/xml"},
                _xml_error(
                    "AccessDenied", "write-only key cannot list versions", req.bucket
                ),
            )
        prefix = req.query.get("prefix", [""])[0]
        max_keys = int(req.query.get("max-keys", ["1000"])[0])
        entries: list[str] = []
        with self._lock:
            bucket_store = self._store.get(req.bucket, {})
            for key in sorted(bucket_store):
                if not key.startswith(prefix):
                    continue
                versions = bucket_store[key]
                for idx, obj in enumerate(reversed(versions)):
                    is_latest = "true" if idx == 0 else "false"
                    if obj.is_delete_marker:
                        entries.append(
                            f"<DeleteMarker><Key>{escape(key)}</Key>"
                            f"<VersionId>{escape(obj.version_id)}</VersionId>"
                            f"<IsLatest>{is_latest}</IsLatest></DeleteMarker>"
                        )
                    else:
                        entries.append(
                            f"<Version><Key>{escape(key)}</Key>"
                            f"<VersionId>{escape(obj.version_id)}</VersionId>"
                            f"<IsLatest>{is_latest}</IsLatest>"
                            f"<ETag>{escape(obj.etag)}</ETag>"
                            f"<Size>{len(obj.body)}</Size></Version>"
                        )
                    if len(entries) >= max_keys:
                        break
                if len(entries) >= max_keys:
                    break
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Name>{escape(req.bucket)}</Name>"
            f"<Prefix>{escape(prefix)}</Prefix>"
            f"<MaxKeys>{max_keys}</MaxKeys>"
            "<IsTruncated>false</IsTruncated>"
            + "".join(entries)
            + "</ListVersionsResult>"
        ).encode()
        return 200, {"Content-Type": "application/xml"}, xml

    def _handle_get(self, req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
        if self._is_write_only(req.access_key):
            return (
                403,
                {"Content-Type": "application/xml"},
                _xml_error("AccessDenied", "write-only key cannot get", req.key),
            )
        version_id = req.query.get("versionId", [None])[0]
        with self._lock:
            versions = self._store.get(req.bucket, {}).get(req.key, ())
            target: StoredObject | None = None
            if version_id is not None:
                for obj in versions:
                    if obj.version_id == version_id and not obj.is_delete_marker:
                        target = obj
                        break
            elif versions and not versions[-1].is_delete_marker:
                target = versions[-1]
        if target is None:
            return (
                404,
                {"Content-Type": "application/xml"},
                _xml_error("NoSuchKey", "not found", req.key),
            )
        headers: dict[str, str] = {"Content-Type": "application/octet-stream"}
        if target.etag:
            headers["ETag"] = target.etag
        if self.behavior.versioned:
            headers["x-amz-version-id"] = target.version_id
        return 200, headers, target.body

    def _handle_get_retention(
        self, req: FakeS3Request
    ) -> tuple[int, dict[str, str], bytes]:
        xml = {"Content-Type": "application/xml"}
        if self._is_write_only(req.access_key) or not self.behavior.retention_readable:
            return 403, xml, _xml_error("AccessDenied", "no retention right", req.key)
        version_id = req.query.get("versionId", [None])[0]
        with self._lock:
            locked = any(
                obj.locked and obj.version_id == version_id
                for obj in self._store.get(req.bucket, {}).get(req.key, ())
            )
        if not locked:
            return (
                404,
                xml,
                _xml_error("NoSuchObjectLockConfiguration", "no lock", req.key),
            )
        retain_until = dt.datetime.now(dt.UTC) + dt.timedelta(
            seconds=self.behavior.object_lock_retain_seconds
        )
        body = (
            '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            f"<Mode>{self.behavior.object_lock_mode}</Mode>"
            f"<RetainUntilDate>{retain_until:%Y-%m-%dT%H:%M:%SZ}</RetainUntilDate>"
            "</Retention>"
        ).encode()
        return 200, xml, body

    def _handle_delete(self, req: FakeS3Request) -> tuple[int, dict[str, str], bytes]:
        version_id = req.query.get("versionId", [None])[0]
        if version_id is not None:
            if self._is_write_only(req.access_key):
                return (
                    403,
                    {"Content-Type": "application/xml"},
                    _xml_error(
                        "AccessDenied",
                        "write-only key cannot delete version",
                        req.key,
                    ),
                )
            with self._lock:
                versions = self._store.get(req.bucket, {}).get(req.key, [])
                for idx, obj in enumerate(versions):
                    if obj.version_id == version_id:
                        if obj.locked:
                            return (
                                403,
                                {"Content-Type": "application/xml"},
                                _xml_error(
                                    "AccessDenied",
                                    "object is locked by Object Lock",
                                    req.key,
                                ),
                            )
                        versions.pop(idx)
                        return 204, {}, b""
            return (
                404,
                {"Content-Type": "application/xml"},
                _xml_error("NoSuchVersion", "version not found", req.key),
            )

        if self.behavior.versioned:
            marker_id = uuid.uuid4().hex
            with self._lock:
                bucket_store = self._store.setdefault(req.bucket, {})
                bucket_store.setdefault(req.key, []).append(
                    StoredObject(
                        key=req.key,
                        version_id=marker_id,
                        body=b"",
                        etag="",
                        sha256_b64=None,
                        storage_class=None,
                        is_delete_marker=True,
                        locked=False,
                    )
                )
            return (
                204,
                {"x-amz-delete-marker": "true", "x-amz-version-id": marker_id},
                b"",
            )
        with self._lock:
            self._store.get(req.bucket, {}).pop(req.key, None)
        return 204, {}, b""

    def _build_server(self) -> ThreadingHTTPServer:
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            @override
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _read_body(self) -> bytes:
                if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                    chunks: list[bytes] = []
                    while True:
                        line = self.rfile.readline().strip()
                        size = int(line.split(b";", 1)[0], 16)
                        if size == 0:
                            # Consume trailing headers up to blank line.
                            while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                                pass
                            break
                        chunks.append(self.rfile.read(size))
                        self.rfile.read(2)  # CRLF after chunk
                    return b"".join(chunks)
                raw_len = self.headers.get("Content-Length")
                length = int(raw_len) if raw_len is not None else 0
                return self.rfile.read(length) if length > 0 else b""

            def _dispatch(self) -> None:
                body = self._read_body()
                headers = {k.lower(): v for k, v in self.headers.items()}
                status, resp_headers, resp_body = owner._handle_request(
                    self.command, self.path, headers, body
                )
                self.send_response(status)
                for name, value in resp_headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if resp_body and self.command != "HEAD":
                    self.wfile.write(resp_body)

            def do_PUT(self) -> None:
                self._dispatch()

            def do_GET(self) -> None:
                self._dispatch()

            def do_HEAD(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(
            certfile=str(self.ca_bundle), keyfile=str(self._key_path)
        )
        server.socket = context.wrap_socket(server.socket, server_side=True)
        return server

import asyncio
import os
import ssl
import traceback
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from temporalio.client import Client
from temporalio.service import ConnectConfig

from temporal_access import CA_FILE, CERT_FILE, KEY_FILE, tls_from_environment

PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey


def key_pem(
    key: PrivateKey,
    encryption: serialization.KeySerializationEncryption | None = None,
) -> bytes:
    # The format of Helm's genSignedCert: "RSA PRIVATE KEY" or "EC PRIVATE KEY".
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        encryption or serialization.NoEncryption(),
    )


def broken_pem(label: str) -> bytes:
    """A PEM block with the right header and a body that is not a certificate or key."""
    return f"-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n".encode()


class Authority:
    def __init__(self, name: str) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.pem = self._sign(self.name, self.key.public_key(), None)

    def _sign(
        self,
        subject: x509.Name,
        public_key: ec.EllipticCurvePublicKey | rsa.RSAPublicKey,
        host: str | None,
    ) -> bytes:
        now = datetime.now(UTC)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=subject == self.name, path_length=None),
                critical=True,
            )
        )
        if host is not None:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False
            )
        certificate = builder.sign(self.key, hashes.SHA256())
        return certificate.public_bytes(serialization.Encoding.PEM)

    def issue(self, name: str, key: PrivateKey, host: str | None = None) -> bytes:
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        return self._sign(subject, key.public_key(), host)


@dataclass
class Files:
    ca: Path
    cert: Path
    key: Path

    @property
    def environ(self) -> dict[str, str]:
        return {
            CA_FILE: str(self.ca),
            CERT_FILE: str(self.cert),
            KEY_FILE: str(self.key),
        }


@pytest.fixture(scope="module")
def authority() -> Authority:
    return Authority("test-ca")


@pytest.fixture
def files(tmp_path: Path, authority: Authority) -> Files:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    result = Files(tmp_path / "ca.crt", tmp_path / "tls.crt", tmp_path / "tls.key")
    result.ca.write_bytes(authority.pem)
    result.cert.write_bytes(authority.issue("workers", key))
    result.key.write_bytes(key_pem(key))
    return result


def test_no_variable_means_no_tls() -> None:
    assert tls_from_environment({"TEMPORAL_URL": "temporal.test:7233"}) is None


def test_all_variables_give_the_file_contents(files: Files) -> None:
    config = tls_from_environment(files.environ)
    assert config is not None
    assert config.server_root_ca_cert == files.ca.read_bytes()
    assert config.client_cert == files.cert.read_bytes()
    assert config.client_private_key == files.key.read_bytes()
    assert config.domain is None
    assert config.verification_server_name is None


def test_the_settings_never_print_the_certificate_or_key(files: Files) -> None:
    config = tls_from_environment(files.environ)
    # The SDK keeps the settings in its own object, which prints them too.
    for text in (repr(config), str(config), repr(ConnectConfig("host:1", tls=config))):
        assert "hidden" in text
        assert "BEGIN" not in text


@pytest.mark.timeout(10)
def test_a_pipe_is_refused_without_reading_it(files: Files) -> None:
    files.key.unlink()
    os.mkfifo(files.key)
    with pytest.raises(ValueError, match=KEY_FILE):
        tls_from_environment(files.environ)


def test_a_symbolic_link_is_followed(files: Files) -> None:
    # Kubernetes mounts the files of a Secret as symbolic links.
    target = files.key.rename(files.key.with_name("data"))
    files.key.symlink_to(target)
    assert tls_from_environment(files.environ) is not None


@pytest.mark.parametrize(
    "present",
    [
        {CA_FILE},
        {CERT_FILE},
        {KEY_FILE},
        {CA_FILE, CERT_FILE},
        {CA_FILE, KEY_FILE},
        {CERT_FILE, KEY_FILE},
    ],
)
def test_a_partial_set_names_what_is_missing(files: Files, present: set[str]) -> None:
    environ = {name: path for name, path in files.environ.items() if name in present}
    with pytest.raises(ValueError, match="must be set too") as error:
        tls_from_environment(environ)
    named = str(error.value).split(" must be set too")[0].split(", ")
    assert set(named) == set(files.environ) - present


def test_empty_values_never_fall_back_to_plaintext() -> None:
    with pytest.raises(ValueError, match=CA_FILE):
        tls_from_environment({CA_FILE: "", CERT_FILE: "", KEY_FILE: ""})


@pytest.mark.parametrize("variable", [CA_FILE, CERT_FILE, KEY_FILE])
@pytest.mark.parametrize(
    "content",
    [
        None,
        b"",
        b"not a pem file",
        b"\xff\xfe\x00",
        broken_pem("CERTIFICATE"),
        broken_pem("PRIVATE KEY"),
    ],
)
def test_an_unusable_file_is_named_by_its_variable(
    files: Files, variable: str, content: bytes | None
) -> None:
    path = Path(files.environ[variable])
    path.unlink()
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(ValueError, match=variable):
        tls_from_environment(files.environ)


def test_a_key_of_another_certificate_is_refused(files: Files) -> None:
    files.key.write_bytes(key_pem(ec.generate_private_key(ec.SECP256R1())))
    with pytest.raises(ValueError, match=f"{CERT_FILE} and {KEY_FILE}"):
        tls_from_environment(files.environ)


def test_a_key_that_only_python_can_use_is_refused(
    files: Files, authority: Authority
) -> None:
    key = ec.generate_private_key(ec.SECP256K1())
    files.cert.write_bytes(authority.issue("workers", key))
    files.key.write_bytes(key_pem(key))
    with pytest.raises(ValueError, match=f"{CERT_FILE} and {KEY_FILE}"):
        tls_from_environment(files.environ)


@pytest.mark.parametrize("variable", [CA_FILE, CERT_FILE])
def test_every_certificate_in_a_file_is_checked(files: Files, variable: str) -> None:
    path = Path(files.environ[variable])
    valid = path.read_bytes()
    path.write_bytes("# Autorité\n".encode() + valid)
    assert tls_from_environment(files.environ) is not None
    path.write_bytes(valid + broken_pem("CERTIFICATE"))
    with pytest.raises(ValueError, match=variable):
        tls_from_environment(files.environ)


def test_an_encrypted_key_is_refused_without_a_prompt(
    files: Files, authority: Authority
) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    files.cert.write_bytes(authority.issue("workers", key))
    files.key.write_bytes(
        key_pem(key, serialization.BestAvailableEncryption(b"secret"))
    )
    with pytest.raises(ValueError, match=KEY_FILE):
        tls_from_environment(files.environ)


@pytest.mark.parametrize("mistake", ["key as value", "key in the certificate file"])
def test_errors_contain_no_key_material(files: Files, mistake: str) -> None:
    environ = files.environ
    key = files.key.read_text(encoding="ascii")
    if mistake == "key as value":
        environ[KEY_FILE] = key
    else:
        files.cert.write_text(key, encoding="ascii")
    with pytest.raises(ValueError) as error:
        tls_from_environment(environ)
    report = "".join(traceback.format_exception(error.value))
    for line in key.splitlines():
        assert line not in report


@asynccontextmanager
async def mtls_server(
    tmp_path: Path, authority: Authority, host: str
) -> AsyncGenerator[tuple[str, asyncio.Queue[str]]]:
    """Accept TLS connections and queue the common name of each accepted client.

    The queue stays empty for a refused connection: the callback of the server runs only
    after a complete handshake.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "server.crt").write_bytes(authority.issue("server", key, host))
    (tmp_path / "server.key").write_bytes(key_pem(key))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "server.crt", tmp_path / "server.key")
    context.load_verify_locations(cadata=authority.pem.decode("ascii"))
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_alpn_protocols(["h2"])
    accepted: asyncio.Queue[str] = asyncio.Queue()

    async def accept(_: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        certificate = writer.get_extra_info("peercert")
        accepted.put_nowait(certificate["subject"][0][0][1])
        writer.close()

    async with await asyncio.start_server(
        accept, "127.0.0.1", 0, ssl=context
    ) as server:
        port = server.sockets[0].getsockname()[1]
        yield f"localhost:{port}", accepted


async def connect(address: str, files: Files) -> None:
    tls = tls_from_environment(files.environ)
    assert tls is not None
    await asyncio.wait_for(
        Client.connect(address, tls=tls, connect_timeout=timedelta(seconds=5)), 20
    )


@pytest.mark.asyncio
async def test_the_client_certificate_is_accepted(
    tmp_path: Path, authority: Authority, files: Files
) -> None:
    async with mtls_server(tmp_path, authority, "localhost") as (address, accepted):
        attempt = asyncio.create_task(connect(address, files))
        assert await asyncio.wait_for(accepted.get(), 20) == "workers"
        # The server speaks no gRPC, so the connection itself cannot succeed.
        attempt.cancel()
        await asyncio.gather(attempt, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("wrong", "reason"), [("ca", "UnknownIssuer"), ("host", "NotValidForName")]
)
async def test_a_server_that_cannot_prove_its_name_is_refused(
    tmp_path: Path, authority: Authority, files: Files, wrong: str, reason: str
) -> None:
    host = "localhost"
    if wrong == "ca":
        # The client trusts another CA; its own certificate would be accepted.
        files.ca.write_bytes(Authority("other-ca").pem)
    else:
        host = "other.test"
    async with mtls_server(tmp_path, authority, host) as (address, accepted):
        with pytest.raises(RuntimeError, match=reason):
            await connect(address, files)
        assert accepted.empty()

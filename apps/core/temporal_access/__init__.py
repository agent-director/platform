"""TLS settings for connections to Temporal, read from the environment."""

import re
import ssl
from collections.abc import Mapping
from pathlib import Path

from temporalio.bridge.temporal_sdk_bridge import tls_client_key_matches_cert
from temporalio.service import TLSConfig

CA_FILE = "TEMPORAL_TLS_CA_FILE"
CERT_FILE = "TEMPORAL_TLS_CERT_FILE"
KEY_FILE = "TEMPORAL_TLS_KEY_FILE"

_CERTIFICATE = re.compile(rb"^-----BEGIN CERTIFICATE-----\s*$", re.MULTILINE)
_PRIVATE_KEY = re.compile(
    rb"^-----BEGIN (?:RSA |EC )?PRIVATE KEY-----\s*$", re.MULTILINE
)


class _TLSConfig(TLSConfig):
    """TLS settings that can be printed or logged without revealing the private key."""

    def __repr__(self) -> str:
        return "TLSConfig(<contents hidden>)"


def _read_pem(
    environ: Mapping[str, str], variable: str, marker: re.Pattern[bytes]
) -> bytes:
    # Errors name the variable only. Its value is left out as well, because someone may
    # have put the key itself there instead of a path.
    path = Path(environ[variable])
    try:
        # Reading a pipe or a device could block forever.
        content = path.read_bytes() if path.is_file() else None
    except (OSError, ValueError):
        content = None
    if content is None:
        raise ValueError(f"{variable} does not name a readable file")
    if not marker.search(content):
        raise ValueError(f"{variable} names a file without the expected PEM block")
    return content


def _certificates_are_valid(content: bytes) -> bool:
    # PEM allows any text between the blocks, so only the blocks have to be ASCII.
    text = content.decode("ascii", errors="ignore")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=text)
    except (ssl.SSLError, ValueError):
        return False
    return True


def _key_matches(cert: bytes, key: bytes) -> bool:
    # The SDK's own check: its TLS library accepts fewer kinds of keys than Python's.
    try:
        return tls_client_key_matches_cert(cert, key)
    except ValueError:
        return False


def tls_from_environment(environ: Mapping[str, str]) -> TLSConfig | None:
    """Build the TLS settings from three file paths, or return None if none is set.

    A variable that is set but empty counts as set, so a broken configuration never
    falls back to a plaintext connection. The server's name is always checked against
    the address that the client connects to.
    """
    variables = (CA_FILE, CERT_FILE, KEY_FILE)
    missing = [name for name in variables if name not in environ]
    if len(missing) == len(variables):
        return None
    if missing:
        raise ValueError(
            f"{', '.join(missing)} must be set too: "
            f"{', '.join(variables)} are only valid together"
        )

    ca = _read_pem(environ, CA_FILE, _CERTIFICATE)
    cert = _read_pem(environ, CERT_FILE, _CERTIFICATE)
    key = _read_pem(environ, KEY_FILE, _PRIVATE_KEY)

    # The SDK reports unusable files with the same error as an unreachable server, so
    # they are checked here, where the difference is still visible.
    for variable, content in ((CA_FILE, ca), (CERT_FILE, cert)):
        if not _certificates_are_valid(content):
            raise ValueError(f"{variable} names a file with an invalid certificate")
    if not _key_matches(cert, key):
        raise ValueError(
            f"{CERT_FILE} and {KEY_FILE} are not a usable certificate and its private key"
        )

    return _TLSConfig(server_root_ca_cert=ca, client_cert=cert, client_private_key=key)

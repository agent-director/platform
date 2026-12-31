"""Validated, injectable configuration for the Unified API."""

import os
from collections.abc import Mapping
from ipaddress import IPv6Address
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, field_validator

_DEFAULT_PORTS = {"http": 80, "https": 443}
OriginTriple = tuple[str, str, int]


def has_forbidden_url_chars(value: str) -> bool:
    return any(
        char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in value
    )


def _canonical_host(host: str) -> str:
    """Return the spelling of an IPv6 address that browsers send; keep other hosts.

    Raises ``ValueError`` for a malformed IPv6 address.
    """
    if ":" not in host:
        return host
    address = IPv6Address(host)
    if address.ipv4_mapped is None or address.scope_id is not None:
        return str(address)
    # Python 3.13+ writes the IPv4 part with dots; browsers write it in hexadecimal.
    high, low = divmod(int(address.ipv4_mapped), 0x10000)
    return f"::ffff:{high:x}:{low:x}"


def parse_origin_triple(value: str, *, allow_path: bool) -> OriginTriple | None:
    """Parse an Origin or Referer URL into a normalized ``(scheme, host, port)`` triple.

    Returns ``None`` on any malformed input, unsupported scheme, missing host,
    invalid/zero port, or embedded userinfo. When ``allow_path`` is ``False``
    (for ``Origin`` headers), any path, query, or fragment is also rejected.
    """
    if not value or has_forbidden_url_chars(value):
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    try:
        host = _canonical_host(hostname.lower())
        port = parsed.port
    except ValueError:
        return None
    if port == 0:
        return None
    if not allow_path and (
        parsed.path != ""
        or parsed.query != ""
        or parsed.fragment != ""
        or "?" in value
        or "#" in value
    ):
        return None
    return (scheme, host, _DEFAULT_PORTS[scheme] if port is None else port)


def _canonicalize_http_url(
    value: str,
    *,
    env_name: str,
    allowed_paths: frozenset[str],
    invalid_message: str,
) -> str:
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        raise ValueError(invalid_message) from exc
    if (
        has_forbidden_url_chars(value)
        or parsed.scheme.lower() not in _DEFAULT_PORTS
        or not parsed.hostname
        or parsed.path not in allowed_paths
        or "?" in value
        or "#" in value
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        raise ValueError(invalid_message)
    # Accessing port also validates malformed/out-of-range ports.
    if parsed.port == 0:
        raise ValueError(f"{env_name} port must be greater than zero")
    try:
        url = httpx.URL(value).copy_with(path="")
        if ":" in parsed.hostname:
            url = url.copy_with(host=_canonical_host(url.host.lower()))
        return str(url)
    except (httpx.InvalidURL, ValueError) as exc:
        raise ValueError(invalid_message) from exc


def _canonicalize_origin(value: str, env_name: str) -> str:
    return _canonicalize_http_url(
        value,
        env_name=env_name,
        allowed_paths=frozenset({"", "/"}),
        invalid_message=f"{env_name} must contain explicit HTTP(S) origins",
    )


class Settings(BaseModel):
    model_config = ConfigDict(frozen=True)

    litellm_url: str
    litellm_config_path: Path = Path("/app/unified_api/litellm_config.yaml")
    admin_allowlist_path: Path = Path("/etc/unified-api/allowlist.yaml")
    public_origin: str | None = None
    allowed_origins: tuple[str, ...] = ()
    environment: str = "production"
    internal_service_user: str = "orchestrator@internal"
    internal_token: str | None = None
    github_token: str | None = None
    github_repo: str = "agent-director/platform"
    github_config_path: str = "charts/platform/files/litellm_config.yaml"

    @field_validator("litellm_url")
    @classmethod
    def validate_litellm_url(cls, value: str) -> str:
        return _canonicalize_http_url(
            value.strip().rstrip("/"),
            env_name="LITELLM_URL",
            allowed_paths=frozenset({"", "/v1"}),
            invalid_message=(
                "LITELLM_URL must be an HTTP(S) service URL, optionally ending in /v1"
            ),
        )

    @field_validator("public_origin")
    @classmethod
    def validate_public_origin(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            return None
        return _canonicalize_origin(stripped, "PUBLIC_ORIGIN")

    @field_validator("allowed_origins")
    @classmethod
    def validate_origins(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_canonicalize_origin(value, "ALLOWED_ORIGINS") for value in values)

    @classmethod
    def public_origin_from_environment(
        cls, environ: Mapping[str, str] | None = None
    ) -> str | None:
        env = os.environ if environ is None else environ
        return cls.validate_public_origin(env.get("PUBLIC_ORIGIN"))

    @classmethod
    def origins_from_environment(
        cls, environ: Mapping[str, str] | None = None
    ) -> tuple[str, ...]:
        env = os.environ if environ is None else environ
        return cls.validate_origins(
            tuple(
                value.strip()
                for value in env.get("ALLOWED_ORIGINS", "").split(",")
                if value.strip()
            )
        )

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env = os.environ if environ is None else environ
        endpoint = env.get("LITELLM_URL")
        if not endpoint:
            raise ValueError("LITELLM_URL is required")
        public_origin = cls.public_origin_from_environment(env)
        origins = cls.origins_from_environment(env)
        return cls(
            litellm_url=endpoint,
            litellm_config_path=Path(
                env.get("LITELLM_CONFIG_PATH", "/app/unified_api/litellm_config.yaml")
            ),
            admin_allowlist_path=Path(
                env.get("ADMIN_ALLOWLIST_PATH", "/etc/unified-api/allowlist.yaml")
            ),
            public_origin=public_origin,
            allowed_origins=origins,
            environment=env.get("ENV", "production"),
            internal_service_user=env.get(
                "INTERNAL_SERVICE_USER", "orchestrator@internal"
            ),
            internal_token=env.get("INTERNAL_TOKEN")
            or env.get("CHECKPOINT_AUTH_TOKEN"),
            github_token=env.get("GITHUB_TOKEN"),
            github_repo=env.get("GITHUB_REPO", "agent-director/platform"),
            github_config_path=env.get(
                "GITHUB_CONFIG_PATH", "charts/platform/files/litellm_config.yaml"
            ),
        )

"""Unified API BFF; workflow endpoints currently return placeholder responses."""

import asyncio
import base64
import hmac
import os
import re
import socket
import sys
import uuid
from collections.abc import AsyncGenerator, AsyncIterator
from contextlib import asynccontextmanager
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Annotated, cast, override

import httpx
import yaml
from cachetools.func import ttl_cache
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, JsonValue, TypeAdapter, ValidationError
from starlette.types import ASGIApp
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from contracts import (
    ApiHealthResponse,
    ConfigUpdateRequest,
    ConfigUpdateResponse,
    fastapi_responses,
)
from unified_api.csrf import CsrfOriginMiddleware
from unified_api.errors import BodySizeLimitMiddleware, register_error_handlers
from unified_api.settings import Settings

MALICIOUS_REGEX = re.compile(r"\.\./|<script>|system\(|exec\(", re.IGNORECASE)
MAX_BODY_SIZE = 10 * 1024 * 1024
MAX_YAML_NODES = 10_000
MAX_YAML_DEPTH = 64
JSON_VALUE = TypeAdapter(JsonValue)
# The only caller headers LiteLLM receives. It accepts a key in either of the last two.
FORWARDED_CHAT_HEADERS = (
    "accept",
    "accept-encoding",
    "content-type",
    "authorization",
    "x-litellm-api-key",
)
# Before it sends a byte, LiteLLM may spend request_timeout on every retry of every
# fallback model and sleep up to a minute after each, when a provider's Retry-After asks
# for it. A shorter read timeout would cut off an answer that is still coming.
CHAT_TIMEOUT = httpx.Timeout(30.0, read=1980.0)
# Finds a LiteLLM node that vanished without closing the connection in about a minute,
# instead of after CHAT_TIMEOUT.
CHAT_KEEPALIVE = (
    (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
    (
        socket.IPPROTO_TCP,
        socket.TCP_KEEPIDLE if sys.platform == "linux" else socket.TCP_KEEPALIVE,
        30,
    ),
    (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10),
    (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3),
)
router = APIRouter()


def get_settings() -> Settings:
    return Settings.from_environment()


def get_http_client(request: Request) -> httpx.AsyncClient:
    return cast(httpx.AsyncClient, request.app.state.http_client)


def get_current_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    tailscale_user_login: Annotated[str | None, Header()] = None,
) -> str:
    if tailscale_user_login == settings.internal_service_user:
        auth_header = request.headers.get("Authorization", "")
        internal_token = (settings.internal_token or "").strip()
        if (
            not internal_token
            or not auth_header
            or not hmac.compare_digest(
                auth_header.encode("utf-8"),
                f"Bearer {internal_token}".encode(),
            )
        ) and settings.environment != "dev":
            raise HTTPException(
                status_code=401, detail="Invalid internal service token"
            )
        return settings.internal_service_user
    if not tailscale_user_login:
        if settings.environment == "dev":
            return "dev@example.com"
        raise HTTPException(
            status_code=401, detail="Missing Tailscale-User-Login header"
        )
    return tailscale_user_login


class ConfigYamlError(ValueError):
    """Static, client-safe YAML validation error raised by ``parse_config_yaml``."""


def parse_config_yaml(source: str) -> JsonValue:
    """Bound the composed alias graph before merge construction or JSON conversion."""
    memo: dict[int, tuple[int, int]] = {}
    active: set[int] = set()

    def measure(node: Node, depth: int) -> tuple[int, int]:
        if depth > MAX_YAML_DEPTH:
            raise ConfigYamlError("YAML nesting limit exceeded")
        if isinstance(node, ScalarNode):
            return 1, 0
        identity = id(node)
        if identity in active:
            raise ConfigYamlError("Recursive YAML aliases are not supported")
        if identity in memo:
            count, height = memo[identity]
            if depth + height > MAX_YAML_DEPTH:
                raise ConfigYamlError("YAML nesting limit exceeded")
            return count, height
        if isinstance(node, MappingNode):
            if len(node.value) * 2 > MAX_YAML_NODES:
                raise ConfigYamlError("YAML expanded-node limit exceeded")
            children = [child for pair in node.value for child in pair]
        elif isinstance(node, SequenceNode):
            children = node.value
        else:
            raise ConfigYamlError("Unsupported YAML node")
        if len(children) > MAX_YAML_NODES:
            raise ConfigYamlError("YAML expanded-node limit exceeded")
        active.add(identity)
        count = 1
        height = 0
        for child in children:
            child_count, child_height = measure(child, depth + 1)
            count += child_count
            height = max(height, child_height + 1)
            if count > MAX_YAML_NODES:
                raise ConfigYamlError("YAML expanded-node limit exceeded")
        active.remove(identity)
        memo[identity] = count, height
        return count, height

    loader = yaml.SafeLoader(source)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        measure(node, 0)
        return JSON_VALUE.validate_python(loader.construct_document(node), strict=True)
    except RecursionError as exc:
        raise ConfigYamlError("YAML nesting limit exceeded") from exc
    finally:
        loader.dispose()


@ttl_cache(maxsize=10, ttl=300.0)
def _load_cached_yaml(
    path: str, dev: int, ino: int, mtime_ns: int, size: int
) -> JsonValue:
    with open(path) as file:
        return parse_config_yaml(file.read())


def get_cached_yaml(path: str) -> JsonValue:
    stat = os.stat(path)
    return _load_cached_yaml(
        path, stat.st_dev, stat.st_ino, stat.st_mtime_ns, stat.st_size
    )


def clear_yaml_cache() -> None:
    _load_cached_yaml.cache_clear()


def get_admin_allowlist(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, JsonValue]:
    try:
        allowlist = get_cached_yaml(str(settings.admin_allowlist_path))
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=500, detail="Admin allowlist not found"
        ) from exc
    except (yaml.YAMLError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=500, detail="Malformed Admin allowlist"
        ) from exc
    if not isinstance(allowlist, dict) or not isinstance(allowlist.get("admins"), list):
        raise HTTPException(status_code=500, detail="Malformed Admin allowlist")
    return allowlist


def verify_admin(
    allowlist: Annotated[dict[str, JsonValue], Depends(get_admin_allowlist)],
    user: Annotated[str, Depends(get_current_user)],
) -> str:
    admins = allowlist.get("admins", [])
    if not isinstance(admins, list) or user not in admins:
        raise HTTPException(status_code=403, detail="Admin privileges required")
    return user


def chat_headers(request: Request, user: str, settings: Settings) -> dict[str, str]:
    headers = {
        name: value
        for name in FORWARDED_CHAT_HEADERS
        if (value := request.headers.get(name)) is not None
    }
    if user == settings.internal_service_user:
        # This caller's bearer authenticates it to this API, not to LiteLLM.
        headers.pop("authorization", None)
    internal_token = (settings.internal_token or "").strip()
    if internal_token:
        for name in ("authorization", "x-litellm-api-key"):
            if internal_token in headers.get(name, ""):
                del headers[name]
    # Without this the HTTP client would offer encodings that the caller did not accept.
    headers.setdefault("accept-encoding", "identity")
    headers["x-litellm-user"] = user
    return headers


@router.post("/v1/chat/completions")
async def chat_proxy(
    request: Request,
    user: Annotated[str, Depends(get_current_user)],
    settings: Annotated[Settings, Depends(get_settings)],
    client: Annotated[httpx.AsyncClient, Depends(get_http_client)],
) -> StreamingResponse:
    body_read = asyncio.Event()

    async def validated_stream() -> AsyncIterator[bytes]:
        buffer = ""
        async for chunk in request.stream():
            buffer += chunk.decode("utf-8", errors="ignore")
            if MALICIOUS_REGEX.search(buffer):
                raise HTTPException(status_code=400, detail="Malicious input detected.")
            buffer = buffer[-20:]
            yield chunk
        body_read.set()

    async def caller_left() -> None:
        # Every message before that is a part of the body, which validated_stream reads.
        await body_read.wait()
        while (await request.receive())["type"] != "http.disconnect":
            pass

    upstream_request = client.build_request(
        method="POST",
        url=f"{settings.litellm_url}/v1/chat/completions",
        content=validated_stream(),
        headers=chat_headers(request, user, settings),
    )
    # Nothing else notices a caller who gives up before the answer starts, and each one
    # would hold a connection of the shared client until CHAT_TIMEOUT.
    sending = asyncio.create_task(client.send(upstream_request, stream=True))
    leaving = asyncio.create_task(caller_left())
    try:
        await asyncio.wait({sending, leaving}, return_when=asyncio.FIRST_COMPLETED)
        if not sending.done():
            raise HTTPException(status_code=499, detail="Client closed request")
        response = sending.result()
    finally:
        leaving.cancel()
        if sending.cancel():
            await asyncio.wait({sending})

    if response.status_code >= 400:
        await response.aclose()
        retry_after = response.headers.get("retry-after")
        # The blank detail selects the fixed text of the code; LiteLLM's own error body
        # must not reach the caller.
        raise HTTPException(
            status_code=response.status_code,
            detail="",
            headers={"Retry-After": retry_after} if retry_after else None,
        )

    async def stream_generator() -> AsyncIterator[bytes]:
        try:
            async for chunk in response.aiter_raw():
                yield chunk
        finally:
            await response.aclose()

    return StreamingResponse(
        stream_generator(),
        status_code=response.status_code,
        headers={
            key: value
            for key, value in response.headers.items()
            if key.lower() not in ["content-length", "transfer-encoding"]
        },
    )


class WorkflowRequest(BaseModel):
    name: str
    args: dict[str, JsonValue]


@router.post("/api/workflows")
async def create_workflow(
    req: WorkflowRequest, user: Annotated[str, Depends(get_current_user)]
) -> dict[str, str]:
    # Placeholder only: this does not submit a Temporal workflow.
    return {"id": "wf_12345", "status": "started", "user": user}


@router.get("/api/workflows/{workflow_id}/state")
async def get_workflow_state(
    workflow_id: str, user: Annotated[str, Depends(get_current_user)]
) -> dict[str, str]:
    return {"id": workflow_id, "state": "running"}


@router.post("/api/workflows/{workflow_id}/signal")
async def signal_workflow(
    workflow_id: str,
    payload: dict[str, JsonValue],
    user: Annotated[str, Depends(get_current_user)],
) -> dict[str, str | bool]:
    return {"id": workflow_id, "signaled": True}


@router.get("/api/config")
def get_config(
    user: Annotated[str, Depends(verify_admin)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JsonValue:
    try:
        return get_cached_yaml(str(settings.litellm_config_path)) or {}
    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=500, detail="LiteLLM configuration not found"
        ) from exc
    except (yaml.YAMLError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=500, detail="Malformed LiteLLM configuration"
        ) from exc


class PullHead(BaseModel):
    ref: str = ""


class PullInfo(BaseModel):
    head: PullHead


class RepoInfo(BaseModel):
    default_branch: str = "main"


class GitObject(BaseModel):
    sha: str


class GitRef(BaseModel):
    object: GitObject


class PullCreated(BaseModel):
    html_url: str


@router.post("/api/config")
async def update_config(
    req: ConfigUpdateRequest,
    user: Annotated[str, Depends(verify_admin)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ConfigUpdateResponse:
    try:
        data = parse_config_yaml(req.config_yaml)
        if not isinstance(data, dict):
            raise ConfigYamlError("YAML must be a dictionary")
        if "model_list" not in data or not isinstance(data["model_list"], list):
            raise ConfigYamlError("Configuration must contain a valid 'model_list'")
    except ConfigYamlError as exc:
        raise HTTPException(
            status_code=400, detail=f"Invalid YAML provided: {exc!s}"
        ) from exc
    except ValidationError as exc:
        raise HTTPException(
            status_code=400,
            detail="Invalid YAML provided: configuration must contain only JSON-compatible values",
        ) from exc
    except (yaml.YAMLError, ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Invalid YAML provided") from exc
    if not settings.github_token:
        raise HTTPException(status_code=500, detail="GITHUB_TOKEN not configured")
    repo = settings.github_repo
    async with httpx.AsyncClient() as client:
        headers = {
            "Authorization": f"Bearer {settings.github_token}",
            "Accept": "application/vnd.github.v3+json",
        }
        for page in range(1, 10):
            page_url = f"https://api.github.com/repos/{repo}/pulls?state=open&per_page=100&page={page}"
            page_resp = await client.get(page_url, headers=headers)
            if page_resp.status_code != 200:
                raise HTTPException(
                    status_code=500, detail="Failed to fetch open configuration PRs"
                )
            page_prs = TypeAdapter(list[PullInfo]).validate_python(page_resp.json())
            if any(pr.head.ref.startswith("config-update-") for pr in page_prs):
                raise HTTPException(
                    status_code=409, detail="A configuration PR is already open"
                )
            if len(page_prs) < 100:
                break
        branch_name = f"config-update-{uuid.uuid4().hex[:8]}"
        repo_url = f"https://api.github.com/repos/{repo}"
        repo_info = await client.get(repo_url, headers=headers)
        if repo_info.status_code != 200:
            raise HTTPException(status_code=500, detail="Failed to fetch repo info")
        default_branch = RepoInfo.model_validate(repo_info.json()).default_branch
        ref_url = f"https://api.github.com/repos/{repo}/git/refs/heads/{default_branch}"
        ref_resp = await client.get(ref_url, headers=headers)
        if ref_resp.status_code != 200:
            raise HTTPException(
                status_code=500, detail="Failed to fetch default branch"
            )
        base_sha = GitRef.model_validate(ref_resp.json()).object.sha
        create_ref_url = f"https://api.github.com/repos/{repo}/git/refs"
        create_ref_resp = await client.post(
            create_ref_url,
            headers=headers,
            json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
        )
        if create_ref_resp.status_code != 201:
            raise HTTPException(
                status_code=500, detail="Failed to create configuration branch"
            )
        content_url = f"https://api.github.com/repos/{repo}/contents/{settings.github_config_path}?ref={branch_name}"
        content_resp = await client.get(content_url, headers=headers)
        update_data = {
            "message": "chore(config): update litellm configuration via Unified API",
            "content": base64.b64encode(req.config_yaml.encode()).decode(),
            "branch": branch_name,
        }
        if content_resp.status_code == 200:
            update_data["sha"] = GitObject.model_validate(content_resp.json()).sha
        elif content_resp.status_code != 404:
            raise HTTPException(
                status_code=500, detail="Failed to fetch configuration file"
            )
        update_resp = await client.put(content_url, headers=headers, json=update_data)
        if update_resp.status_code not in [200, 201]:
            raise HTTPException(status_code=500, detail="Failed to commit file update")
        pr_resp = await client.post(
            f"https://api.github.com/repos/{repo}/pulls",
            headers=headers,
            json={
                "title": "Config: Update LiteLLM Configuration",
                "body": "Automated configuration update generated from the Unified API dashboard.",
                "head": branch_name,
                "base": default_branch,
            },
        )
        if pr_resp.status_code != 201:
            raise HTTPException(status_code=500, detail="Failed to create Pull Request")
        return ConfigUpdateResponse(
            url=PullCreated.model_validate(pr_resp.json()).html_url,
        )


@router.get(
    "/health",
    response_model=ApiHealthResponse,
    responses=fastapi_responses("getHealth"),
)
async def health() -> ApiHealthResponse:
    return ApiHealthResponse(status="ok")


def configured_cors(application: ASGIApp, settings: Settings | None) -> ASGIApp:
    # Starlette constructs middleware at ASGI startup, not module import.
    origins = (
        settings.allowed_origins
        if settings is not None
        else Settings.origins_from_environment()
    )
    return CORSMiddleware(
        application,
        allow_origins=list(origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-LiteLLM-API-Key",
            "X-Platform-CSRF",
        ],
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
        # Fail startup for missing/invalid endpoints rather than inventing cluster names.
        if settings is None:
            Settings.from_environment()
        async with httpx.AsyncClient(
            timeout=CHAT_TIMEOUT,
            transport=httpx.AsyncHTTPTransport(socket_options=CHAT_KEEPALIVE),
            # All callers share this client, so it must not store an upstream's cookies.
            cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
        ) as client:
            application.state.http_client = client
            yield

    class UnifiedApi(FastAPI):
        @override
        def build_middleware_stack(self) -> ASGIApp:
            # add_middleware() would leave CORS inside the catch-all error handler and
            # any middleware added later, so browsers could not read their errors.
            return configured_cors(super().build_middleware_stack(), settings)

    application = UnifiedApi(title="Unified API BFF", lifespan=lifespan)
    if settings is not None:
        application.dependency_overrides[get_settings] = lambda: settings
    register_error_handlers(application)
    application.add_middleware(BodySizeLimitMiddleware, max_bytes=MAX_BODY_SIZE)
    application.add_middleware(CsrfOriginMiddleware, settings=settings)
    application.include_router(router)
    return application


app = create_app()

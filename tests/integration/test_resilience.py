import asyncio

import httpx
import pytest

from tests.integration.conftest import IntegrationEnvironment


def _api_public_origin(integration_env: IntegrationEnvironment) -> str:
    for resource in integration_env.platform_manifest:
        if resource.get("kind") != "Deployment":
            continue
        labels = resource.get("spec", {}).get("selector", {}).get("matchLabels", {})
        if labels.get("app") != "unified-api":
            continue
        containers = resource["spec"]["template"]["spec"]["containers"]
        api = next((c for c in containers if c.get("name") == "unified-api"), None)
        if api is None:
            continue
        origin = next(
            (
                e.get("value")
                for e in api.get("env", [])
                if e.get("name") == "PUBLIC_ORIGIN"
            ),
            None,
        )
        if origin is not None:
            return str(origin)
    pytest.fail("Deployed unified-api Deployment does not define PUBLIC_ORIGIN")


@pytest.mark.asyncio
async def test_concurrent_api_workflow_stub_requests(
    api_url: str, integration_env: IntegrationEnvironment
) -> None:
    """The deployed API stub handles concurrent HTTP requests; this is not Temporal execution."""
    headers = {
        "X-Platform-CSRF": "1",
        "Origin": _api_public_origin(integration_env),
        "Tailscale-User-Login": "load-tester@example.com",
    }
    async with httpx.AsyncClient(base_url=api_url, timeout=10.0) as client:
        requests = [
            client.post(
                "/api/workflows",
                json={"name": f"test_workflow_{index}", "args": {"iteration": index}},
                headers=headers,
            )
            for index in range(50)
        ]
        responses = await asyncio.gather(*requests, return_exceptions=True)
        assert len(responses) == 50
        for response in responses:
            if not isinstance(response, httpx.Response):
                pytest.fail(f"HTTP stub request failed: {response}")
            assert response.status_code == 200
            assert response.json()["id"] == "wf_12345"
            assert response.json()["status"] == "started"


@pytest.mark.asyncio
async def test_missing_security_headers_are_rejected(
    api_url: str, integration_env: IntegrationEnvironment
) -> None:
    """Missing auth/CSRF/Origin headers fail predictably on the real deployed API."""
    origin = _api_public_origin(integration_env)
    async with httpx.AsyncClient(base_url=api_url, timeout=5.0) as client:
        response = await client.post(
            "/api/workflows",
            json={"name": "test", "args": {}},
            headers={"Tailscale-User-Login": "user@example.com", "Origin": origin},
        )
        assert response.status_code == 403
        assert response.json()["code"] == "csrf_failed"
        response = await client.post(
            "/api/workflows",
            json={"name": "test", "args": {}},
            headers={
                "Tailscale-User-Login": "user@example.com",
                "X-Platform-CSRF": "1",
            },
        )
        assert response.status_code == 403
        assert response.json()["code"] == "csrf_failed"
        response = await client.post(
            "/api/workflows",
            json={"name": "test", "args": {}},
            headers={"X-Platform-CSRF": "1", "Origin": origin},
        )
        assert response.status_code == 401
        assert response.json()["code"] == "unauthenticated"
        response = await client.post(
            "/api/workflows", json={"name": "test", "args": {}}
        )
        assert response.status_code == 403  # CSRF is evaluated before auth.
        assert response.json()["code"] == "csrf_failed"


@pytest.mark.asyncio
async def test_admin_endpoint_has_no_auth_bypass(api_url: str) -> None:
    """Non-admin users and unauthenticated requests cannot read deployed configuration."""
    headers = {
        "Tailscale-User-Login": "hacker@example.com",
    }
    async with httpx.AsyncClient(base_url=api_url, timeout=5.0) as client:
        response = await client.get("/api/config", headers=headers)
        assert response.status_code == 403
        assert response.json()["code"] == "forbidden"
        assert "Admin privileges required" in response.json()["detail"]
        response = await client.get("/api/config")
        assert response.status_code == 401
        assert response.json()["code"] == "unauthenticated"

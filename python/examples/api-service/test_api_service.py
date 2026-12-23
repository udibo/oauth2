"""Issues real tokens from an in-memory authorization server and calls each route."""

from __future__ import annotations

from collections.abc import AsyncIterator

import httpx
import pytest
from api_service import Config, create_app

from udibo.oauth2 import Client, User
from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import TokenTypeHint
from udibo.oauth2.testing import (
    MemoryAuthorizationServerClientSeed,
    MemoryAuthorizationServerHarness,
    create_memory_authorization_server,
)

ISSUER = "https://issuer.example"


@pytest.fixture
async def issuer() -> MemoryAuthorizationServerHarness[Client, User]:
    return await create_memory_authorization_server(
        issuer=ISSUER,
        endpoints={"introspection": f"{ISSUER}/introspect"},
        scopes_supported=("read", "write", "admin"),
        clients=[
            MemoryAuthorizationServerClientSeed(
                client=Client(id=client_id, grants=("client_credentials",)), secret=secret
            )
            for client_id, secret in (("api-service", "api-secret"), ("worker", "worker-secret"))
        ],
    )


@pytest.fixture
async def api(
    issuer: MemoryAuthorizationServerHarness[Client, User],
) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(
        Config(auth_server_url=ISSUER, client_id="api-service", client_secret=Secret("api-secret")),
        transport=issuer.transport,
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://api.example"
    ) as client:
        yield client


async def _worker_token(issuer: MemoryAuthorizationServerHarness[Client, User], scope: str) -> str:
    async with DirectClient(
        client_id="worker",
        client_secret="worker-secret",
        endpoints=AuthorizationServerEndpoints(token=f"{ISSUER}/oauth2/token"),
        transport=issuer.transport,
    ) as worker:
        bundle = await worker.get_client_credentials_token(scope=scope)
    return bundle.access_token.expose()


async def test_each_route_enforces_its_scope(
    issuer: MemoryAuthorizationServerHarness[Client, User], api: httpx.AsyncClient
) -> None:
    token = await _worker_token(issuer, "read write")
    bearer = {"authorization": f"Bearer {token}"}

    assert (await api.get("/api/public")).status_code == 200
    assert (await api.get("/api/private")).status_code == 401
    assert (
        await api.get("/api/private", headers={"authorization": "Bearer not-a-token"})
    ).status_code == 401

    private = await api.get("/api/private", headers=bearer)
    assert private.status_code == 200
    assert private.json() == {"client": "worker", "user": None, "scope": "read write"}
    assert (await api.get("/api/write", headers=bearer)).status_code == 200
    reader = {"authorization": f"Bearer {await _worker_token(issuer, 'read')}"}
    assert (await api.get("/api/write", headers=reader)).status_code == 403

    admin = await api.get("/api/admin", headers=bearer)
    assert admin.status_code == 403
    challenge = admin.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in challenge
    assert "admin" in challenge


async def test_a_revoked_token_is_refused(
    issuer: MemoryAuthorizationServerHarness[Client, User], api: httpx.AsyncClient
) -> None:
    token = await _worker_token(issuer, "read")
    await issuer.services.token_service.revoke(token, TokenTypeHint.ACCESS_TOKEN)
    response = await api.get("/api/private", headers={"authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_config_defaults_and_refusals() -> None:
    config = Config.from_env({})
    assert (config.host, config.port, config.auth_server_url) == (
        "127.0.0.1",
        8002,
        "http://127.0.0.1:9000",
    )
    assert config.client_id == "api-service"
    for env in (
        {"PORT": "http"},
        {"PORT": "70000"},
        {"HOST": "localhost"},
        {"AUTH_SERVER_URL": "issuer.example"},
        {"AUTH_SERVER_URL": "http://issuer.example"},
        {"CLIENT_SECRET": ""},
    ):
        with pytest.raises(ValueError, match="must be"):
            Config.from_env(env)

"""Signs a browser in against an in-memory OpenID provider and checks each route."""

import json
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field

import httpx
import pytest
from app_with_external_auth import SCOPE, Config, create_app

from udibo.oauth2 import Client, User
from udibo.oauth2.http import Request, Response
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    ClientCredentialsGrant,
    LocalAuthServerTransport,
    RefreshTokenGrant,
    StaticSigningKeyProvider,
    default_token_policy,
    generate_signing_key,
    opaque_token_generator,
)
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.transport import HttpLimits

ISSUER = "https://issuer.example"
ORIGIN = "https://app.example"
CSRF = {"x-csrf": "1"}


@dataclass
class Issuer:
    server: AuthorizationServer[Client, User]
    clients: MemoryClientService[Client, User]
    user: User | None = None

    async def authorize(self, url: str) -> str:
        """The browser's visit to the authorize URL: where it is sent back to."""

        async def signed_in(
            _request: Request, _authentication: AuthorizeAuthenticationRequest[Client], /
        ) -> AuthenticatedUser[User] | None:
            return AuthenticatedUser(user=self.user) if self.user else None

        response = await self.server.handle_authorize_request(
            Request(method="GET", url=url), signed_in
        )
        return dict(response.headers)["location"]


@dataclass
class RemoteApi:
    """Stands in for the api-service example: echoes what reached it."""

    seen: list[Request] = field(default_factory=list[Request])

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.seen.append(request)
        headers: Mapping[str, str] = dict(request.headers)
        body = {"url": request.url, "authorization": headers.get("authorization")}
        return Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps(body).encode(),
        )


@pytest.fixture
async def issuer() -> Issuer:
    users = MemoryUserService[User]()
    await users.add(User(id="user-alice", username="alice"), "password")
    clients = MemoryClientService[Client, User](user_service=users)
    await clients.add(
        Client(
            id="web-app",
            grants=("authorization_code", "refresh_token"),
            redirect_uris=(f"{ORIGIN}/auth/callback",),
        ),
        "web-secret",
    )
    codes = MemoryAuthorizationCodeService[Client, User](client_service=clients, user_service=users)
    tokens = MemoryTokenStore[Client, User](
        client_service=clients, user_service=users, authorization_code_service=codes
    )
    server = AuthorizationServer[Client, User](
        issuer=ISSUER,
        scopes_supported=tuple(SCOPE.split()),
        signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
        services=AuthorizationServerServices(
            client_service=clients,
            token_service=tokens,
            token_policy=default_token_policy(),
            token_generator=opaque_token_generator(),
            authorization_code_service=codes,
        ),
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(),
            refresh_token=RefreshTokenGrant(),
            client_credentials=ClientCredentialsGrant(),
        ),
    )
    return Issuer(server=server, clients=clients, user=await users.get("user-alice"))


@pytest.fixture
def remote_api() -> RemoteApi:
    return RemoteApi()


@pytest.fixture
async def browser(issuer: Issuer, remote_api: RemoteApi) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(
        Config(
            origin=ORIGIN,
            auth_server_url=ISSUER,
            client_secret=Secret("web-secret"),
            remote_api_url="https://api.example/api",
        ),
        transport=LocalAuthServerTransport(issuer.server),
        remote_api_transport=remote_api,
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ORIGIN) as client:
        yield client


def _location(response: httpx.Response) -> str:
    assert response.status_code in (302, 303), (response.status_code, response.text)
    return response.headers["location"]


async def _sign_in(browser: httpx.AsyncClient, issuer: Issuer) -> None:
    authorize = _location(await browser.get("/auth/login"))
    assert authorize.startswith(f"{ISSUER}/authorize?")
    callback = await issuer.authorize(authorize)
    assert callback.startswith(f"{ORIGIN}/auth/callback?")
    assert _location(await browser.get(callback)) == "/"


async def test_each_route_checks_the_session_token(
    browser: httpx.AsyncClient, issuer: Issuer
) -> None:
    assert (await browser.get("/")).status_code == 200
    assert (await browser.get("/api/me", headers=CSRF)).status_code == 401

    await _sign_in(browser, issuer)
    session = await browser.get("/auth/session", headers=CSRF)
    assert session.status_code == 200
    assert session.json()["user"]["sub"] == "user-alice"

    me = await browser.get("/api/me", headers=CSRF)
    assert me.status_code == 200
    assert me.json()["user"] == "user-alice"
    assert Scope(me.json()["scope"]) == Scope(SCOPE)
    assert (await browser.get("/api/admin", headers=CSRF)).status_code == 200


async def test_csrf_header_is_required(browser: httpx.AsyncClient, issuer: Issuer) -> None:
    await _sign_in(browser, issuer)
    assert (await browser.get("/api/me")).status_code in (401, 403)
    assert (await browser.get("/auth/session")).status_code in (401, 403)
    assert (await browser.get("/remote-api/write")).status_code in (401, 403)
    cross_site = await browser.post("/auth/logout", headers={"origin": "https://evil.example"})
    assert cross_site.status_code == 403
    assert (await browser.get("/api/me", headers=CSRF)).status_code == 200


async def test_a_token_issued_to_another_client_is_refused(
    browser: httpx.AsyncClient, issuer: Issuer
) -> None:
    await issuer.clients.add(Client(id="other", grants=("client_credentials",)), "other-secret")
    issued = await issuer.server.handle_token_request(
        Request(
            method="POST",
            url=f"{ISSUER}/token",
            headers=(
                ("content-type", "application/x-www-form-urlencoded"),
                ("authorization", "Basic b3RoZXI6b3RoZXItc2VjcmV0"),
            ),
            body=b"grant_type=client_credentials&scope=read",
        )
    )
    token = json.loads(issued.body)["access_token"]
    response = await browser.get("/api/me", headers={"authorization": f"Bearer {token}"})
    assert response.status_code == 401


async def test_sign_out_ends_the_session(browser: httpx.AsyncClient, issuer: Issuer) -> None:
    await _sign_in(browser, issuer)
    assert (await browser.post("/auth/logout", headers={**CSRF, "origin": ORIGIN})).status_code in (
        302,
        303,
    )
    assert (await browser.get("/api/me", headers=CSRF)).status_code == 401


async def test_the_proxy_attaches_the_access_token(
    browser: httpx.AsyncClient, issuer: Issuer, remote_api: RemoteApi
) -> None:
    await _sign_in(browser, issuer)
    response = await browser.get("/remote-api/write", headers=CSRF)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["url"] == "https://api.example/api/write"
    assert body["authorization"].startswith("Bearer ")
    assert all("cookie" not in dict(seen.headers) for seen in remote_api.seen)


def test_config_defaults_and_refusals() -> None:
    config = Config.from_env({})
    assert (config.origin, config.auth_server_url, config.client_id) == (
        "http://127.0.0.1:3000",
        "http://127.0.0.1:9000",
        "web-app",
    )
    assert Config.from_env({"REMOTE_API_URL": ""}).remote_api_url == ""
    for env in (
        {"ORIGIN": "app.example"},
        {"ORIGIN": "https://app.example/app"},
        {"AUTH_SERVER_URL": "ftp://issuer.example"},
        {"AUTH_SERVER_URL": "http://issuer.example"},
        {"ORIGIN": "http://app.example"},
        {"REMOTE_API_URL": "http://api.example/api"},
        {"CLIENT_SECRET": ""},
    ):
        with pytest.raises(ValueError, match="must be"):
            Config.from_env(env)

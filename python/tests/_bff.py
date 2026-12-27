"""Shared fixtures for the BFF tests.

Ported from the helpers at the top of
``typescript/src/adapters/hono/bff/bff.test.ts``: a DirectClient signs in
against the package's own authorization server through
:class:`~udibo.oauth2.server.LocalAuthServerTransport`, and the BFF is driven
with :class:`App`, which plays the browser's side of each request.
"""

from __future__ import annotations

import base64
import json
import os
import re
import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal
from urllib.parse import unquote

from ada_url import URL, URLSearchParams

from tests._fake_auth_server import ID_TOKEN_JWKS
from udibo.oauth2 import Client, Scope, Secret, User
from udibo.oauth2.asgi import ASGIApp, request_from_asgi, send_asgi_response
from udibo.oauth2.bff import (
    Bff,
    BffCookieOptions,
    BffCsrfOptions,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
    SessionData,
)
from udibo.oauth2.bff.testing import create_authenticated_test_session
from udibo.oauth2.client import (
    AuthorizationServerEndpoints,
    AuthRequestRecord,
    DirectClient,
    UserInfoClaims,
)
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    ASGI_CONTEXT_KEY,
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    LocalAuthServerTransport,
    RefreshTokenGrant,
    ResourceServer,
    ResourceServerServices,
    TokenReuseEvent,
    default_token_policy,
)
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import TestServices, create_test_services

ISSUER = "http://localhost"
TOKEN_URL = f"{ISSUER}/token"
AUTHORIZE_URL = f"{ISSUER}/authorize"
REVOKE_URL = f"{ISSUER}/revoke"
REDIRECT_URI = f"{ISSUER}/auth/callback"
CLIENT_SECRET = "shh"

BASE_AUTHORIZE_PARAMS = (
    "client_id",
    "code_challenge",
    "code_challenge_method",
    "redirect_uri",
    "response_type",
    "state",
)
"""The parameters DirectClient puts on every authorize URL for this fixture, sorted."""

RESERVED_AUTHORIZE_PARAMS = (
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "nonce",
    "request",
    "request_uri",
)
"""Restated rather than imported, so shrinking the BFF's list cannot shrink the tests'."""

TEST_USER = User(id="user-1", username="demo")
TEST_CLIENT = Client(
    id="bff-client",
    grants=("authorization_code", "refresh_token"),
    redirect_uris=(REDIRECT_URI,),
)


@dataclass(frozen=True)
class SignatureSize:
    alg: str
    signature_bytes: int


ML_DSA_44 = SignatureSize("ML-DSA-44", 2420)
ES256 = SignatureSize("ES256", 64)


@dataclass(frozen=True)
class SizedTokens:
    access_token: str
    id_token: str


def _b64url_json(value: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def sized_jwt(algorithm: SignatureSize, claims: Mapping[str, object]) -> str:
    """A JWT with a random signature of the algorithm's length, sized like a signed one."""
    signature = base64.urlsafe_b64encode(os.urandom(algorithm.signature_bytes)).rstrip(b"=")
    return ".".join(
        (
            _b64url_json({"alg": algorithm.alg, "typ": "JWT", "kid": "2026-12-signing"}),
            _b64url_json(claims),
            signature.decode(),
        )
    )


def sized_tokens(algorithm: SignatureSize, iat: int = 1_765_000_000) -> SizedTokens:
    common = {
        "iss": "https://auth.example.com",
        "sub": "9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79",
        "iat": iat,
        "exp": iat + 3600,
    }
    return SizedTokens(
        access_token=sized_jwt(
            algorithm,
            {
                **common,
                "aud": "https://api.example.com",
                "client_id": TEST_CLIENT.id,
                "scope": "openid profile email offline_access",
                "jti": str(uuid.uuid4()),
            },
        ),
        id_token=sized_jwt(
            algorithm,
            {
                **common,
                "aud": TEST_CLIENT.id,
                "auth_time": iat,
                "nonce": str(uuid.uuid4()),
                "sid": str(uuid.uuid4()),
                "email": "alex.rivera@example.com",
                "email_verified": True,
                "name": "Alex Rivera",
            },
        ),
    )


@dataclass
class Fixture:
    server: AuthorizationServer[Client, User]
    services: TestServices
    client: DirectClient

    @property
    def clock(self) -> ManualClock:
        return self.services.clock

    def direct_client(self, **options: Any) -> DirectClient:
        """Another client on the same server, as a separate instance would build it."""
        settings: dict[str, Any] = {
            "client_id": TEST_CLIENT.id,
            "client_secret": CLIENT_SECRET,
            "redirect_uri": REDIRECT_URI,
            "endpoints": AuthorizationServerEndpoints(
                authorization=AUTHORIZE_URL, token=TOKEN_URL, revocation=REVOKE_URL
            ),
            "transport": LocalAuthServerTransport(self.server),
            "clock": self.clock,
            "expected_issuer": ISSUER,
            "id_token_keys": ID_TOKEN_JWKS,
        }
        settings.update(options)
        if settings.get("issuer") is not None:
            settings.pop("expected_issuer", None)
        return DirectClient(**settings)

    def proxied_client(
        self, redirect_uri: str | None = "https://app.example/auth/callback"
    ) -> DirectClient:
        """A client registered on ``https://app.example``, behind a TLS-terminating proxy."""
        return self.direct_client(
            redirect_uri=redirect_uri,
            endpoints=AuthorizationServerEndpoints(
                authorization=AUTHORIZE_URL,
                token=TOKEN_URL,
                revocation=REVOKE_URL,
                end_session="https://idp.example/end_session",
            ),
        )

    def make_bff(self, **extra: Any) -> Bff:
        """A BFF on memory stores, plain-HTTP cookies and CSRF off."""
        settings: dict[str, Any] = {
            "client": self.client,
            "session_store": MemorySessionStore(clock=self.clock),
            "auth_request_storage": MemoryAuthRequestStorageFactory(clock=self.clock),
            "default_return_to": "/home",
            "cookie": BffCookieOptions(secure=False),
            "csrf": BffCsrfOptions(enabled=False),
            "clock": self.clock,
        }
        settings.update(extra)
        return Bff(**settings)

    def make_csrf_bff(self, **extra: Any) -> Bff:
        """Like :meth:`make_bff` with CSRF on, the package default."""
        extra.setdefault("csrf", BffCsrfOptions())
        return self.make_bff(**extra)

    def resource_server(self, **options: Any) -> ResourceServer[Client, User]:
        """A resource server reading this fixture's token store."""
        options.setdefault("clock", self.clock)
        return ResourceServer(
            services=ResourceServerServices(token_service=self.services.token_service), **options
        )

    def short_lived_access_tokens(self, seconds: int = 1) -> None:
        """Issue access tokens that last ``seconds``, so the next API call refreshes them."""
        self.services.token_policy = default_token_policy(
            access_token_lifetime=timedelta(seconds=seconds), clock=self.clock
        )

    async def protected_session(self, bff: Bff, *, scope: Scope | None = None) -> str:
        """A ``name=value`` session cookie the fixture's resource server accepts."""
        return await create_authenticated_test_session(
            bff,
            token_service=self.services.token_service,
            client=TEST_CLIENT,
            user=TEST_USER,
            scope=scope,
        )

    async def authorize(self, authorize_url: str) -> str:
        """Approve ``authorize_url`` for the test user; returns the callback URL."""

        async def sign_in(_request: Request, _authentication: Any) -> AuthenticatedUser[User]:
            return AuthenticatedUser(user=TEST_USER)

        response = await self.server.handle_authorize_request(
            Request(method="GET", url=URL(authorize_url, ISSUER).href), sign_in
        )
        assert response.status == 302, response.body
        location = header(response, "location")
        assert location is not None
        return location


class RecordingStorage:
    def __init__(self) -> None:
        self.by_state: dict[str, AuthRequestRecord] = {}
        self.records: list[AuthRequestRecord] = []

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        return self.by_state.get(state)

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        self.by_state[state] = record
        self.records.append(record)

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        return self.by_state.pop(state, None)

    async def delete(self, state: str, /) -> None:
        self.by_state.pop(state, None)

    async def clear(self) -> None:
        self.by_state.clear()

    def for_request(self, cookies: object) -> RecordingStorage:
        return self


async def build_fixture(
    *,
    on_token_reuse: Callable[[TokenReuseEvent[Client, User]], Awaitable[None] | None] | None = None,
    replay_grace: timedelta = timedelta(0),
    **server_options: Any,
) -> Fixture:
    services = create_test_services()
    await services.user_service.add(TEST_USER, "password")
    await services.client_service.add(TEST_CLIENT, CLIENT_SECRET, TEST_USER.id)
    clock = services.clock

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=services.services(),
            issuer=ISSUER,
            token_endpoint=TOKEN_URL,
            authorization_endpoint=AUTHORIZE_URL,
            revocation_endpoint=REVOKE_URL,
        )

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(allow_refresh_token=True, clock=clock),
            refresh_token=RefreshTokenGrant(
                on_token_reuse=on_token_reuse, replay_grace=replay_grace, clock=clock
            ),
        ),
        clock=clock,
        **server_options,
    )
    fixture = Fixture(server=server, services=services, client=None)  # type: ignore[arg-type]
    fixture.client = fixture.direct_client()
    return fixture


def header(response: Response, name: str) -> str | None:
    for key, value in response.headers:
        if key.lower() == name:
            return value
    return None


def set_cookies(response: Response) -> list[str]:
    return [value for key, value in response.headers if key.lower() == "set-cookie"]


def jar(response: Response) -> list[str]:
    """The ``name=value`` pairs a browser would keep from a response."""
    return [cookie.split(";", 1)[0] for cookie in set_cookies(response)]


def cookie_value(response: Response, name: str) -> str | None:
    for cookie in set_cookies(response):
        match = re.match(rf"{re.escape(name)}=([^;]+)", cookie)
        if match is not None:
            return match.group(1)
    return None


def body_json(response: Response) -> Any:
    return json.loads(response.body)


def query_of(url: str) -> URLSearchParams:
    return URLSearchParams(URL(url, ISSUER).search)


async def call_asgi(app: ASGIApp, request: Request) -> Response:
    """Send ``request`` through an ASGI app and collect its response."""
    url = URL(request.url)
    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": request.method,
        "scheme": url.protocol.removesuffix(":"),
        "path": unquote(url.pathname),
        "raw_path": url.pathname.encode("latin-1"),
        "query_string": url.search.removeprefix("?").encode("latin-1"),
        "root_path": "",
        "headers": [
            (b"host", url.host.encode("latin-1")),
            *((name.encode("latin-1"), value.encode("latin-1")) for name, value in request.headers),
        ],
        "server": None,
    }
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": request.body, "more_body": False}

    status = 0
    headers: list[tuple[str, str]] = []
    body = bytearray()

    async def send(message: Any) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            headers.extend(
                (bytes(name).decode("latin-1"), bytes(value).decode("latin-1"))
                for name, value in message.get("headers", ())
            )
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    await app(scope, receive, send)
    return Response(status=status, headers=tuple(headers), body=bytes(body))


@dataclass
class Echo:
    """An API that answers what reached it: the user, the Authorization header, the body."""

    seen: list[Request] = field(default_factory=list[Request])

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        request = await request_from_asgi(scope, receive, max_body_bytes=1_000_000)
        self.seen.append(request)
        context = scope.get(ASGI_CONTEXT_KEY)
        user = getattr(getattr(context, "user", None), "id", None)
        await send_asgi_response(
            send,
            Response(
                status=200,
                headers=(("content-type", "application/json"),),
                body=json.dumps(
                    {
                        "user": user,
                        "authorization": request.header("authorization"),
                        "method": request.method,
                        "url": request.url,
                        "body": request.body.decode(),
                    }
                ).encode(),
            ),
        )


@dataclass
class App:
    """Plays the browser's side of requests to one BFF; unclaimed paths answer 404.

    With ``asgi``, requests go through that ASGI app instead of ``bff.handle``.
    """

    bff: Bff
    asgi: ASGIApp | None = None

    async def request(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        cookies: Iterable[str] = (),
        body: bytes = b"",
        origin: str = ISSUER,
    ) -> Response:
        pairs = [(name.lower(), value) for name, value in (headers or {}).items()]
        cookie_pairs = list(cookies)
        if cookie_pairs:
            existing = [value for name, value in pairs if name == "cookie"]
            pairs = [(name, value) for name, value in pairs if name != "cookie"]
            pairs.append(("cookie", "; ".join([*existing, *cookie_pairs])))
        request = Request(
            method=method,
            url=path if path.startswith(("http://", "https://")) else origin + path,
            headers=tuple(pairs),
            body=body,
        )
        if self.asgi is not None:
            return await call_asgi(self.asgi, request)
        response = await self.bff.handle(request)
        return Response(status=404) if response is None else response


@dataclass(frozen=True)
class BegunLogin:
    callback_path: str
    state: str
    cookies: list[str]


async def begin_login(fixture: Fixture, app: App, login_path: str = "/auth/login") -> BegunLogin:
    """Drive the login route and the authorize redirect, stopping at the callback."""
    login = await app.request(login_path)
    assert login.status == 302, login.body
    location = header(login, "location")
    assert location is not None
    callback = await fixture.authorize(location)
    state = query_of(callback).get("state")
    assert state is not None
    return BegunLogin(callback_path=callback.removeprefix(ISSUER), state=state, cookies=jar(login))


async def complete_login(
    fixture: Fixture,
    app: App,
    login_path: str = "/auth/login",
    *,
    headers: Mapping[str, str] | None = None,
    cookies: Iterable[str] = (),
) -> Response:
    """Drive the whole sign-in and return the callback response."""
    begun = await begin_login(fixture, app, login_path)
    return await app.request(
        begun.callback_path, headers=headers, cookies=[*cookies, *begun.cookies]
    )


async def login_cookie(fixture: Fixture, app: App, name: str = "oauth2_session") -> str:
    """A ``name=value`` session cookie minted by the real sign-in."""
    response = await complete_login(fixture, app)
    value = cookie_value(response, name)
    assert value is not None, set_cookies(response)
    return f"{name}={value}"


def secret_of(value: Secret | None) -> str | None:
    return None if value is None else value.expose()


async def seed_session(
    bff: Bff,
    *,
    expires_at: datetime | None | Literal["default"] = "default",
    refresh_token: str | None = None,
    user: UserInfoClaims | None = None,
    created_at: datetime | None = None,
) -> str:
    """Store a session the way ``createTestSession`` does; returns ``name=value``."""
    now = bff.clock.now()
    data = SessionData(
        tokens=TokenBundle(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=now + timedelta(hours=1)
            if expires_at == "default"
            else expires_at,
        ),
        refresh_token=None if refresh_token is None else Secret(refresh_token),
        user=user,
        created_at=created_at or now,
        updated_at=created_at or now,
    )
    return f"{bff.cookie_name}={await bff.session_store.create(data)}"


async def read_session(bff: Bff, cookie: str) -> SessionData | None:
    """The stored session a ``name=value`` cookie names."""
    name, _, value = cookie.partition("=")
    assert name == bff.cookie_name
    return await bff.session_store.read(value)

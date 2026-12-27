"""Shared fixtures for the authorization server and grant tests.

Ported from ``typescript/src/testing/_test_fixtures.ts`` and the helpers at
the top of ``authorization-server.test.ts``.
"""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from udibo.oauth2 import Client, Scope, Token, User, encode_basic_auth
from udibo.oauth2.http import Request, Response
from udibo.oauth2.pkce import s256_challenge
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    RefreshTokenGrant,
    TokenPolicy,
    TokenRequest,
    TokenRequestBinding,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.client_authentication import extract_client_credentials
from udibo.oauth2.server.public_suffix import is_public_suffix
from udibo.oauth2.testing import (
    ManualClock,
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.transport import HttpLimits

VERIFIER = "a" * 43
CHALLENGE = s256_challenge(VERIFIER)

ISSUER = "https://auth.example.com"
TOKEN_ENDPOINT = "http://localhost/token"
DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"

TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(
    id="client-1",
    grants=("client_credentials", "authorization_code", "refresh_token"),
    redirect_uris=("https://example.com/callback",),
)

Fields = Mapping[str, str] | list[tuple[str, str]]


def form_request(
    url: str,
    fields: Fields | None = None,
    headers: Mapping[str, str] | None = None,
    *,
    method: str = "POST",
) -> Request:
    """A form-encoded ``POST``; ``headers`` may override the content type."""
    merged = {"content-type": "application/x-www-form-urlencoded"}
    merged.update({name.lower(): value for name, value in (headers or {}).items()})
    pairs = list(fields.items()) if isinstance(fields, Mapping) else list(fields or [])
    return Request(
        method=method,
        url=url,
        headers=tuple(merged.items()),
        body=urlencode(pairs).encode("utf-8"),
    )


def token_request(
    fields: Fields | None = None, headers: Mapping[str, str] | None = None
) -> Request:
    """A form-encoded request to :data:`TOKEN_ENDPOINT`."""
    return form_request(TOKEN_ENDPOINT, fields, headers)


def get_request(url: str, headers: Mapping[str, str] | None = None) -> Request:
    """A ``GET`` with ``headers``."""
    return Request(
        method="GET",
        url=url,
        headers=tuple((name.lower(), value) for name, value in (headers or {}).items()),
    )


def basic_auth_header(client_id: str, client_secret: str) -> dict[str, str]:
    """An ``Authorization: Basic`` header, encoded by the shipped encoder."""
    return {"authorization": encode_basic_auth(client_id, client_secret)}


def body_of(response: Response) -> Any:
    """The JSON body of ``response``."""
    return json.loads(response.body)


def header(response: Response, name: str) -> str | None:
    """The first value of the header ``name``, if any."""
    return next((value for key, value in response.headers if key == name.lower()), None)


@dataclass
class TestServices:
    """The memory services a test server runs on."""

    __test__ = False

    clock: ManualClock
    user_service: MemoryUserService[User]
    client_service: MemoryClientService[Client, User]
    authorization_code_service: MemoryAuthorizationCodeService[Client, User]
    token_service: MemoryTokenStore[Client, User]
    token_policy: Any
    token_generator: Any = field(default_factory=opaque_token_generator)

    def services(self, **extra: Any) -> AuthorizationServerServices[Client, User]:
        """The services for an authorization server, plus ``extra``."""
        settings: dict[str, Any] = {
            "client_service": self.client_service,
            "token_service": self.token_service,
            "authorization_code_service": self.authorization_code_service,
            "token_policy": self.token_policy,
            "token_generator": self.token_generator,
        }
        settings.update(extra)
        return AuthorizationServerServices(**settings)

    async def add_test_data(self) -> None:
        """Add the test user, and the test client with secret ``secret`` owned by it."""
        await self.user_service.add(TEST_USER, "password")
        await self.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)


def create_test_services(clock: ManualClock | None = None) -> TestServices:
    """Memory services on one manual clock."""
    clock = clock or ManualClock()
    users: MemoryUserService[User] = MemoryUserService()
    clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
    codes: MemoryAuthorizationCodeService[Client, User] = MemoryAuthorizationCodeService(
        client_service=clients, user_service=users, clock=clock
    )
    tokens: MemoryTokenStore[Client, User] = MemoryTokenStore(
        client_service=clients, user_service=users, authorization_code_service=codes, clock=clock
    )
    return TestServices(
        clock=clock,
        user_service=users,
        client_service=clients,
        authorization_code_service=codes,
        token_service=tokens,
        token_policy=default_token_policy(clock=clock),
    )


@dataclass
class TestServer:
    """A server with the client credentials, refresh token and code grants."""

    __test__ = False

    server: AuthorizationServer[Client, User]
    services: TestServices
    authorization_code_grant: AuthorizationCodeGrant[Client, User]


def create_test_server(
    *,
    resolve_extra: Mapping[str, Any] | Callable[[], Mapping[str, Any]] | None = None,
    services: TestServices | None = None,
    require_pkce: bool = False,
    **options: Any,
) -> TestServer:
    """The authorization server most tests run against."""
    test_services = services or create_test_services()
    clock = test_services.clock
    code_grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
        allow_refresh_token=True, require_pkce=require_pkce, clock=clock
    )
    grants: AuthorizationServerGrants[Client, User] = AuthorizationServerGrants(
        client_credentials=ClientCredentialsGrant(clock=clock),
        refresh_token=RefreshTokenGrant(clock=clock),
        authorization_code=code_grant,
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        extra = resolve_extra() if callable(resolve_extra) else resolve_extra
        return AuthorizationServerContext(
            services=test_services.services(), issuer=ISSUER, **dict(extra or {})
        )

    options.setdefault("clock", clock)
    options.setdefault("is_public_suffix", is_public_suffix)
    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve, grants=grants, **options
    )
    return TestServer(server=server, services=test_services, authorization_code_grant=code_grant)


def create_device_server(
    *, verification_uri: str | None = "https://auth.example.com/device"
) -> tuple[
    AuthorizationServer[Client, User], TestServices, MemoryDeviceAuthorizationService[Client, User]
]:
    """A server with only the device code grant."""
    test_services = create_test_services()
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=test_services.client_service,
        user_service=test_services.user_service,
        clock=test_services.clock,
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=test_services.services(device_authorization_service=devices),
            issuer=ISSUER,
            verification_uri=verification_uri,
        )

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(
            device_code=DeviceAuthorizationGrant(clock=test_services.clock)
        ),
        clock=test_services.clock,
    )
    return server, test_services, devices


class TokenOnlyGrant:
    """An extension grant that authenticates every client as the test client."""

    issues_id_token = True
    issued_token_type = None
    singleton_parameters: tuple[str, ...] = ()

    def __init__(
        self, grant_type: str, required_services: Mapping[str, tuple[str, ...]] | None = None
    ) -> None:
        self.grant_type = grant_type
        self.required_services: Mapping[str, tuple[str, ...]] = required_services or {}

    async def authenticate_client(
        self, token_request: TokenRequest, services: object, /
    ) -> AuthenticatedClient[Client]:
        return AuthenticatedClient(client=TEST_CLIENT, method="none")

    async def token(
        self,
        token_request: TokenRequest,
        services: object,
        client: AuthenticatedClient[Client],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[Client, Any]:
        raise NotImplementedError


def presented_method(request: Request, body: Form) -> str:
    """The client authentication method ``request`` presents, or ``none``."""
    try:
        return extract_client_credentials(request, body).method
    except Exception:  # noqa: BLE001 - mirrors the TS fixture
        return "none"


async def exchange_token(
    grant: Any,
    services: AuthorizationServerServices[Client, User],
    request: Request,
    client: Client,
) -> Any:
    """Run a grant's token exchange as the token endpoint does."""
    body = Form.decode(request.body.decode("utf-8"))
    return await grant.token(
        TokenRequest(request=request, body=body),
        services,
        AuthenticatedClient(client=client, method=presented_method(request, body)),
        None,
    )


class DelegatingPolicy:
    """A token policy forwarding every question to ``_default``, which a subclass sets."""

    _default: TokenPolicy[Any, Any]

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> Any:
        return await self._default.accepted_scope(client, user, scope)

    async def access_token_expires_at(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: Client, user: User, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: datetime, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


class PassThrough:
    """Delegates to ``target`` except for the attributes in ``overrides``."""

    def __init__(self, target: object, **overrides: object) -> None:
        self._target = target
        self._overrides = overrides

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._target, name)


def returning(value: object) -> Callable[..., Any]:
    """A plain function that ignores its arguments and returns ``value``."""

    def answer(*_args: object) -> Any:
        return value

    return answer


class JwksTransport:
    def __init__(self, jwks: object) -> None:
        self.jwks = jwks

    async def send(self, _request: Request, _limits: HttpLimits, /) -> Response:
        return Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps(self.jwks).encode(),
        )


Handle = Callable[[AuthorizationServer[Client, User], Request], Awaitable[Response]]


@dataclass(frozen=True)
class Endpoint:
    name: str
    url: str
    body: dict[str, str]
    handle: Handle


ENDPOINTS = [
    Endpoint(
        "token",
        "http://localhost/token",
        {"grant_type": "client_credentials"},
        lambda server, request: server.handle_token_request(request),
    ),
    Endpoint(
        "revocation",
        "http://localhost/revoke",
        {"token": "unknown-token"},
        lambda server, request: server.handle_revocation_request(request),
    ),
    Endpoint(
        "introspection",
        "http://localhost/introspect",
        {"token": "unknown-token"},
        lambda server, request: server.handle_introspection_request(request),
    ),
    Endpoint(
        "device authorization",
        "http://localhost/device_authorization",
        {},
        lambda server, request: server.handle_device_authorization_request(request),
    ),
]

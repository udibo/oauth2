"""A real :class:`AuthorizationServer` on the in-memory services, for tests.

The responses come from the same server code production runs, dispatched in
process through :class:`~udibo.oauth2.server.LocalAuthServerTransport`
instead of over a socket. Pass the harness's ``transport`` to the
:class:`~udibo.oauth2.client.DirectClient` under test; nothing else the
application sends is captured.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final, Generic, TypedDict, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_REALM
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthenticateUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    HandleConsent,
    LocalAuthServerTransport,
    PasswordGrant,
    RefreshTokenGrant,
    TokenGenerator,
    TokenPolicy,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.testing._memory import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)

__all__ = [
    "MemoryAuthorizationServerClientSeed",
    "MemoryAuthorizationServerEndpoints",
    "MemoryAuthorizationServerGrants",
    "MemoryAuthorizationServerHarness",
    "MemoryAuthorizationServerServices",
    "MemoryAuthorizationServerUserSeed",
    "create_memory_authorization_server",
]


class MemoryAuthorizationServerEndpoints(TypedDict, total=False):
    """Endpoint URLs for :func:`create_memory_authorization_server`.

    A name left out takes the issuer plus ``/oauth2/<name>``; ``None`` leaves
    the endpoint to the server's own default path.
    """

    token: str | None
    """The token endpoint URL."""
    authorization: str | None
    """The authorization endpoint URL."""
    revocation: str | None
    """The revocation endpoint URL."""
    introspection: str | None
    """The introspection endpoint URL."""
    device_authorization: str | None
    """The device authorization endpoint URL."""


_DEFAULT_PATHS: Final = {
    "token": "/oauth2/token",
    "authorization": "/oauth2/authorize",
    "revocation": "/oauth2/revoke",
    "introspection": "/oauth2/introspect",
    "device_authorization": "/oauth2/device_authorization",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class MemoryAuthorizationServerGrants:
    """Which grants :func:`create_memory_authorization_server` enables.

    The authorization code grant always requires PKCE (OAuth 2.1); there is
    no opt-out. The password grant is off by default.
    """

    authorization_code: bool = True
    """Authorization code grant. Default ``True``. PKCE is required (OAuth 2.1) and this factory
    exposes no opt-out: a hand-rolled authorize URL must carry ``code_challenge``, and the token
    exchange the matching ``code_verifier``.
    """
    client_credentials: bool = True
    """Client credentials grant (M2M). Default ``True``."""
    refresh_token: bool = True
    """Refresh token grant. Default ``True``."""
    password: bool = False
    """Resource owner password credentials grant. Default ``False`` (legacy / discouraged)."""
    device_code: bool = True
    """Device authorization grant (RFC 8628). Default ``True``."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MemoryAuthorizationServerUserSeed(Generic[UserT]):
    """A user to seed, with the plaintext password the password grant checks."""

    user: UserT
    """The user record to seed into the memory user service."""
    password: str = field(repr=False)
    """Plaintext password registered for the user; used by the password grant and login."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MemoryAuthorizationServerClientSeed(Generic[ClientT]):
    """A client to seed.

    Attributes:
        client: The client to register.
        secret: Its secret; ``None`` registers a public client.
        owner_user_id: The user a client credentials token carries; ``None``
            for a machine token with no user.

    """

    client: ClientT
    secret: str | None = field(default=None, repr=False)
    owner_user_id: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class MemoryAuthorizationServerServices(Generic[ClientT, UserT]):
    """The in-memory services behind the harness, for seeding mid-test."""

    user_service: MemoryUserService[UserT]
    """The users."""
    client_service: MemoryClientService[ClientT, UserT]
    """The registered clients."""
    token_service: MemoryTokenStore[ClientT, UserT]
    """The issued tokens."""
    token_policy: TokenPolicy[ClientT, UserT]
    """Lifetimes and scope rules for issued tokens."""
    token_generator: TokenGenerator[ClientT, UserT]
    """Mints access and refresh tokens."""
    authorization_code_service: MemoryAuthorizationCodeService[ClientT, UserT]
    """The pending authorization codes."""
    device_authorization_service: MemoryDeviceAuthorizationService[ClientT, UserT]
    """The pending device authorizations."""


class MemoryAuthorizationServerHarness(Generic[ClientT, UserT]):
    """What :func:`create_memory_authorization_server` returns.

    Attributes:
        server: The composed authorization server.
        services: The in-memory services, for seeding mid-test.
        transport: Dispatches requests into :attr:`server` in process; pass
            it as a client's ``transport``.

    """

    __slots__ = ("_default_user", "server", "services", "transport")

    def __init__(
        self,
        *,
        server: AuthorizationServer[ClientT, UserT],
        services: MemoryAuthorizationServerServices[ClientT, UserT],
        default_user: UserT | None,
    ) -> None:
        self.server: Final = server
        self.services: Final = services
        self.transport: Final = LocalAuthServerTransport(server)
        self._default_user = default_user

    async def authorize(
        self,
        url: str,
        /,
        *,
        user: UserT | None = None,
        authenticate_user: AuthenticateUser[ClientT, UserT] | None = None,
        handle_consent: HandleConsent[ClientT, UserT] | None = None,
    ) -> Response:
        """Drive ``GET`` on the authorization endpoint and return its response.

        A success is a redirect whose ``location`` carries the ``code``. With
        no options it signs in as the first seeded user; pass ``user`` for
        another, or ``authenticate_user`` and ``handle_consent`` for full
        control. The transport does not dispatch this endpoint, since it
        needs those callbacks.

        Raises:
            LookupError: When there is no user to sign in as. This is checked
                before the request is, so it comes first even for a request
                the server would refuse.
            ValueError: When both ``user`` and ``authenticate_user`` are given.

        """
        if user is not None and authenticate_user is not None:
            raise ValueError("give user or authenticate_user, not both")
        signed_in = user if user is not None else self._default_user
        if authenticate_user is None:
            if signed_in is None:
                raise LookupError(
                    "authorize() has no user to authenticate as: seed a user, or pass "
                    "user or authenticate_user"
                )
            as_user = signed_in

            async def default(
                _request: Request, _authentication: AuthorizeAuthenticationRequest[ClientT], /
            ) -> AuthenticatedUser[UserT]:
                return AuthenticatedUser(user=as_user)

            authenticate_user = default
        return await self.server.handle_authorize_request(
            Request(method="GET", url=url), authenticate_user, handle_consent
        )

    async def add_user(self, user: UserT, password: str) -> None:
        """Add a user; the first one added becomes :meth:`authorize`'s default."""
        await self.services.user_service.add(user, password)
        if self._default_user is None:
            self._default_user = user

    async def add_client(
        self, client: ClientT, secret: str | None = None, owner_user_id: str | None = None
    ) -> None:
        """Register a client, as ``services.client_service.add`` does.

        A ``secret`` makes it a confidential client; ``None`` a public one.
        """
        await self.services.client_service.add(client, secret, owner_user_id)


def _endpoints(
    issuer: str, overrides: Mapping[str, object], *, device_code: bool
) -> dict[str, str | None]:
    unknown = set(overrides) - set(_DEFAULT_PATHS)
    if unknown:
        raise ValueError(
            f"unknown endpoints {sorted(unknown)}; expected some of {sorted(_DEFAULT_PATHS)}"
        )
    empty = sorted(name for name, url in overrides.items() if url == "")
    if empty:
        raise ValueError(
            f"endpoints {empty} are empty; give a URL, or None for the server's default"
        )
    resolved: dict[str, str | None] = {}
    for name, path in _DEFAULT_PATHS.items():
        if name in overrides:
            url = overrides[name]
            if url is not None and not isinstance(url, str):
                raise TypeError(f"endpoint {name} must be a URL string or None")
            resolved[name] = url
        elif name == "device_authorization" and not device_code:
            resolved[name] = None
        else:
            resolved[name] = f"{issuer}{path}"
    return resolved


async def create_memory_authorization_server(
    *,
    issuer: str = "http://localhost",
    clock: Clock = SYSTEM_CLOCK,
    endpoints: MemoryAuthorizationServerEndpoints | None = None,
    verification_uri: str | None = None,
    scopes_supported: Sequence[str] | None = None,
    realm: str | None = None,
    grants: MemoryAuthorizationServerGrants | None = None,
    users: Sequence[MemoryAuthorizationServerUserSeed[UserT]] | None = None,
    clients: Sequence[MemoryAuthorizationServerClientSeed[ClientT]] | None = None,
    token_policy: TokenPolicy[ClientT, UserT] | None = None,
    token_generator: TokenGenerator[ClientT, UserT] | None = None,
) -> MemoryAuthorizationServerHarness[ClientT, UserT]:
    """Build an :class:`AuthorizationServer` on the in-memory services and seed it.

    >>> import asyncio
    >>> from udibo.oauth2 import Client
    >>> from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
    >>> async def main() -> str:
    ...     oauth = await create_memory_authorization_server(
    ...         clients=[MemoryAuthorizationServerClientSeed(
    ...             client=Client(id="m2m", grants=("client_credentials",)), secret="s"
    ...         )]
    ...     )
    ...     async with DirectClient(
    ...         client_id="m2m",
    ...         client_secret="s",
    ...         endpoints=AuthorizationServerEndpoints(token="http://localhost/oauth2/token"),
    ...         transport=oauth.transport,
    ...     ) as client:
    ...         return (await client.get_client_credentials_token()).token_type
    >>> asyncio.run(main())
    'Bearer'

    Args:
        issuer: The issuer identifier.
        clock: The time source every service, grant and the server use, so a
            test can cross expiries with a :class:`ManualClock`.
        endpoints: Endpoint URLs by name (``token``, ``authorization``,
            ``revocation``, ``introspection``, ``device_authorization``). Each
            defaults to the issuer plus ``/oauth2/<name>``; ``None`` leaves it
            to the server's own default path (``/revoke`` and so on, as
            :class:`AuthorizationServerContext` documents). While the device
            grant is off, ``device_authorization`` is not advertised whether
            it is left out or ``None``. An empty URL is refused.
        verification_uri: Where users enter a device code; the issuer plus
            ``/device`` by default.
        scopes_supported: The scope vocabulary advertised in metadata.
        realm: The realm on ``WWW-Authenticate`` headers.
        grants: Which grants to enable.
        users: Users to seed; the first is :meth:`~MemoryAuthorizationServerHarness.authorize`'s
            default.
        clients: Clients to seed.
        token_policy: The token policy; ``default_token_policy(clock=clock)``
            by default.
        token_generator: The token generator; opaque tokens by default.

    Raises:
        ValueError: For an unknown endpoint name or an empty endpoint URL.
        TypeError: For an endpoint URL that is neither a string nor ``None``.

    """
    enabled = grants or MemoryAuthorizationServerGrants()
    urls = _endpoints(issuer, endpoints or {}, device_code=enabled.device_code)
    user_service: MemoryUserService[UserT] = MemoryUserService()
    client_service: MemoryClientService[ClientT, UserT] = MemoryClientService(
        user_service=user_service
    )
    code_service: MemoryAuthorizationCodeService[ClientT, UserT] = MemoryAuthorizationCodeService(
        client_service=client_service, user_service=user_service, clock=clock
    )
    device_service: MemoryDeviceAuthorizationService[ClientT, UserT] = (
        MemoryDeviceAuthorizationService(
            client_service=client_service, user_service=user_service, clock=clock
        )
    )
    token_service: MemoryTokenStore[ClientT, UserT] = MemoryTokenStore(
        client_service=client_service,
        user_service=user_service,
        authorization_code_service=code_service,
        device_authorization_service=device_service,
        clock=clock,
    )
    policy = (
        token_policy
        if token_policy is not None
        else cast("TokenPolicy[ClientT, UserT]", default_token_policy(clock=clock))
    )
    generator = (
        token_generator
        if token_generator is not None
        else cast("TokenGenerator[ClientT, UserT]", opaque_token_generator())
    )
    services = MemoryAuthorizationServerServices(
        user_service=user_service,
        client_service=client_service,
        token_service=token_service,
        token_policy=policy,
        token_generator=generator,
        authorization_code_service=code_service,
        device_authorization_service=device_service,
    )
    server_services: AuthorizationServerServices[ClientT, UserT] = AuthorizationServerServices(
        client_service=client_service,
        token_service=token_service,
        token_policy=policy,
        token_generator=generator,
        user_service=user_service,
        authorization_code_service=code_service,
        device_authorization_service=device_service,
    )
    refresh = enabled.refresh_token
    server_grants: AuthorizationServerGrants[ClientT, UserT] = AuthorizationServerGrants(
        authorization_code=AuthorizationCodeGrant(allow_refresh_token=refresh, clock=clock)
        if enabled.authorization_code
        else None,
        client_credentials=ClientCredentialsGrant(clock=clock)
        if enabled.client_credentials
        else None,
        refresh_token=RefreshTokenGrant(clock=clock) if refresh else None,
        password=PasswordGrant(allow_refresh_token=refresh, clock=clock)
        if enabled.password
        else None,
        device_code=DeviceAuthorizationGrant(allow_refresh_token=refresh, clock=clock)
        if enabled.device_code
        else None,
    )
    context = AuthorizationServerContext(
        services=server_services,
        issuer=issuer,
        token_endpoint=urls["token"],
        authorization_endpoint=urls["authorization"],
        revocation_endpoint=urls["revocation"],
        introspection_endpoint=urls["introspection"],
        device_authorization_endpoint=urls["device_authorization"],
        verification_uri=verification_uri if verification_uri is not None else f"{issuer}/device",
    )

    def resolve(_request: Request) -> AuthorizationServerContext[ClientT, UserT]:
        return context

    server: AuthorizationServer[ClientT, UserT] = AuthorizationServer(
        resolve=resolve,
        grants=server_grants,
        clock=clock,
        scopes_supported=scopes_supported,
        realm=realm if realm is not None else DEFAULT_REALM,
    )
    user_seeds = tuple(users or ())
    for user_seed in user_seeds:
        await user_service.add(user_seed.user, user_seed.password)
    for client_seed in clients or ():
        await client_service.add(client_seed.client, client_seed.secret, client_seed.owner_user_id)
    return MemoryAuthorizationServerHarness(
        server=server,
        services=services,
        default_user=user_seeds[0].user if user_seeds else None,
    )

"""The OAuth 2.0 and OpenID Connect client that talks to an authorization server itself.

A :class:`DirectClient` signs in with the authorization code flow and PKCE,
refreshes, runs the client credentials and device flows, revokes,
introspects and reads UserInfo, and sends API requests with the current
access token, bound to a DPoP key when asked.

Every OAuth 2.0 error it raises carries the upstream mark
(:attr:`~udibo.oauth2.OAuth2Error.is_upstream`), so an endpoint that lets one
escape answers ``server_error`` instead of relaying it.

.. code-block:: python

    from udibo.oauth2.client import DirectClient, MemoryAuthRequestStorage

    client = DirectClient(
        client_id="app",
        issuer="https://auth.example.com",
        redirect_uri="https://app.example.com/callback",
        auth_request_storage=MemoryAuthRequestStorage(),
        refresh_token_storage=my_refresh_token_storage,
    )
    redirect = await client.login(return_to="/notes")
    # ...send the browser to redirect.url; on the callback:
    result = await client.handle_authorization_callback(query_string)
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import inspect
import logging
import math
import re
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Literal, Self, TypeVar, cast

from ada_url import URLSearchParams

from udibo.oauth2 import _json
from udibo.oauth2._challenge import reports_challenge_error
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2._duration import check_duration
from udibo.oauth2._id_token_claims import OriginalClaims, id_token_claims_problem
from udibo.oauth2._id_token_keys import (
    DEFAULT_ID_TOKEN_ALGORITHMS,
    IdTokenKeySet,
    JwksUri,
    id_token_algorithms_problem,
    static_keys,
)
from udibo.oauth2._url import parse_url
from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.client import _http
from udibo.oauth2.client._checks import (
    CLIENT_OWNED_AUTHORIZE_PARAMS,
    authorization_response_issuer_problem,
    authorize_param_name_refusal,
    decode_jwt_payload,
    is_client_owned_authorize_param,
    is_private_network_host,
    issuer_refusal,
)
from udibo.oauth2.client._http import upstream
from udibo.oauth2.client._id_token import caller_verifies_id_tokens
from udibo.oauth2.client.base import (
    SIGNED_OUT,
    LoginRedirect,
    LogoutRedirect,
    SessionState,
    UserInfoClaims,
)
from udibo.oauth2.client.discovery_cache import DEFAULT_DISCOVERY_TTL, DiscoveryCache
from udibo.oauth2.client.dpop import DpopKey, DpopProofClaims, create_dpop_proof, generate_dpop_key
from udibo.oauth2.client.events import (
    AuthenticatedEvent,
    ErrorEvent,
    EventBus,
    LoggedOutEvent,
    OAuth2ClientEvent,
    OAuth2ClientEventListener,
    Subscription,
    TokenRefreshedEvent,
)
from udibo.oauth2.client.storage import (
    DEFAULT_AUTH_REQUEST_TTL,
    AuthRequestRecord,
    AuthRequestStorage,
    MemoryTokenStorage,
    RefreshTokenStorage,
    TokenBundle,
    TokenStorage,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.errors import InvalidGrantError, OAuth2Error, ServerError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.pkce import generate_code_verifier, generate_state, s256_challenge
from udibo.oauth2.presence import ABSENT, RecordedMaxAge
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.transport import DEFAULT_HTTP_TIMEOUT, AiohttpTransport, HttpLimits, HttpTransport
from udibo.oauth2.url import safe_return_to

if TYPE_CHECKING:
    from types import TracebackType

    from udibo.oauth2.models import (
        AuthorizationServerMetadata,
        DeviceAuthorizationResponse,
        IntrospectionResponse,
    )

__all__ = [
    "AuthorizationCallbackResult",
    "AuthorizationRedirect",
    "AuthorizationServerEndpoints",
    "CallbackParams",
    "DirectClient",
    "ExchangeResult",
    "LogoutTokenSubject",
    "PrivateNetworkRefusedError",
]

_T = TypeVar("_T")

_REFRESH_SKEW: Final = timedelta(seconds=30)
_MAX_DPOP_NONCE_ORIGINS: Final = 32
_MAX_DISCOVERY_REDIRECTS: Final = 10
_DEFAULT_DEVICE_POLL_LIFETIME: Final = timedelta(minutes=30)
_FORM: Final = "application/x-www-form-urlencoded"
_JSON: Final = "application/json"
_LOOPBACK_V4: Final = re.compile(r"127(?:\.\d{1,3}){3}")

CallbackParams = str | Sequence[tuple[str, str]]
"""An authorization response: its query string (with or without ``?``) or its pairs in order."""

EndpointName = Literal[
    "authorization",
    "token",
    "revocation",
    "introspection",
    "device_authorization",
    "user_info",
    "end_session",
    "jwks",
]

_METADATA_FIELDS: Final[Mapping[EndpointName, str]] = {
    "authorization": "authorization_endpoint",
    "token": "token_endpoint",
    "revocation": "revocation_endpoint",
    "introspection": "introspection_endpoint",
    "device_authorization": "device_authorization_endpoint",
    "user_info": "userinfo_endpoint",
    "end_session": "end_session_endpoint",
    "jwks": "jwks_uri",
}

_MISSING_AUTH_REQUEST_STORAGE: Final = (
    "DirectClient requires auth_request_storage to start or complete a sign-in. Pass an "
    "AuthRequestStorage over storage every instance shares, pass one to login() and "
    "exchange_authorization_code() for each call, or pass MemoryAuthRequestStorage for a "
    "single process, tests and local development."
)
_MISSING_REFRESH_TOKEN_STORAGE: Final = (
    "DirectClient requires refresh_token_storage to keep the refresh token a sign-in "
    "returns. Pass a RefreshTokenStorage over storage that outlives the process, such as a "
    "database or the operating system's keychain, or MemoryRefreshTokenStorage for a single "
    "process, tests and local development. Client-credentials use needs neither."
)


class PrivateNetworkRefusedError(Exception):
    """A client built with ``allow_private_network=False`` refused a request; nothing was sent.

    The request was for a host on a private network, or for a URL whose host
    could not be read.
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationServerEndpoints:
    """Endpoints given explicitly, in place of discovery."""

    authorization: str | None = None
    """URL of the authorization endpoint (required for the auth-code flow)."""
    token: str | None = None
    """URL of the token endpoint. Required by every grant; methods that need it raise a clear error
    if it is missing both here and from the server's discovery metadata.
    """
    revocation: str | None = None
    """URL of the revocation endpoint (RFC 7009)."""
    introspection: str | None = None
    """URL of the introspection endpoint (RFC 7662)."""
    device_authorization: str | None = None
    """URL of the device authorization endpoint (RFC 8628)."""
    user_info: str | None = None
    """URL of the OIDC userinfo endpoint."""
    end_session: str | None = None
    """URL of the OIDC end-session endpoint (for logout redirect)."""
    jwks: str | None = None
    """The issuer's JWKS (``jwks_uri``), the keys every ``id_token`` must be signed with.

    Required, or ``id_token_keys``, when ``authorization`` or
    ``device_authorization`` is set, since those flows return ID tokens.
    """


@dataclass(frozen=True, slots=True)
class AuthorizationRedirect(LoginRedirect):
    """Where to send the browser to sign in, and the ``state`` the callback must carry."""

    state: str
    """Opaque ``state`` value the callback will echo back."""


@dataclass(frozen=True, slots=True)
class AuthorizationCallbackResult:
    """A completed sign-in: the tokens, and the in-app path to return to, if one was given."""

    tokens: TokenBundle
    """Token bundle saved on the client."""
    return_to: str | None = None
    """``return_to`` that was recorded when ``login`` ran."""


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class ExchangeResult:
    """What a code or refresh token exchange returned, for a caller that stores it itself.

    Attributes:
        tokens: The tokens as a bundle.
        refresh_token: The refresh token, if one was issued.
        return_to: The ``return_to`` the authorization request recorded.
        max_age: The ``max_age`` the authorization request recorded.
        scope_forwarded: Whether the request sent its scope to the server.
        replaces_session: The session the sign-in replaces, if recorded.
        raw: The token endpoint's JSON response.

    """

    tokens: TokenBundle
    refresh_token: Secret | None = None
    return_to: str | None = None
    max_age: RecordedMaxAge = ABSENT
    scope_forwarded: bool = True
    replaces_session: Secret | None = None
    raw: dict[str, object] = field(default_factory=dict[str, object], repr=False)


@dataclass(slots=True)
class _Snapshot:
    version: int | None = None


def _mark_client_errors(cls: type[_T]) -> type[_T]:
    """Mark every OAuth 2.0 error a public method raises as upstream."""
    for name, member in list(vars(cls).items()):
        if name.startswith("_") or not inspect.isfunction(member):
            continue
        setattr(cls, name, _marking(member))
    return cls


def _marking(method: Callable[..., Any]) -> Callable[..., Any]:
    if inspect.iscoroutinefunction(method):

        @functools.wraps(method)
        async def marked_async(*args: Any, **kwargs: Any) -> Any:
            try:
                return await method(*args, **kwargs)
            except OAuth2Error as error:
                raise upstream(error)  # noqa: B904 - the same error, re-raised

        return marked_async

    @functools.wraps(method)
    def marked(*args: Any, **kwargs: Any) -> Any:
        try:
            return method(*args, **kwargs)
        except OAuth2Error as error:
            raise upstream(error)  # noqa: B904 - the same error, re-raised

    return marked


@_mark_client_errors
class DirectClient:
    """An OAuth 2.0 client that sends its own requests to the authorization server.

    Construct it with keyword arguments; :meth:`aclose` (or ``async with``)
    closes the HTTP transport it created.

    Example:
        >>> import asyncio
        >>> from udibo.oauth2 import Client
        >>> from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
        >>> from udibo.oauth2.testing import (
        ...     MemoryAuthorizationServerClientSeed, create_memory_authorization_server,
        ... )
        >>> async def main() -> str:
        ...     oauth = await create_memory_authorization_server(clients=[
        ...         MemoryAuthorizationServerClientSeed(
        ...             client=Client(id="worker", grants=("client_credentials",)), secret="s"
        ...         )
        ...     ])
        ...     async with DirectClient(
        ...         client_id="worker",
        ...         client_secret="s",
        ...         endpoints=AuthorizationServerEndpoints(token="http://localhost/oauth2/token"),
        ...         transport=oauth.transport,  # omit it to send real HTTP requests
        ...     ) as client:
        ...         token = await client.get_client_credentials_token()
        ...     return token.token_type
        >>> asyncio.run(main())
        'Bearer'

    """

    __slots__ = (
        "_allow_insecure_endpoints",
        "_allow_private_network",
        "_auth_request_storage",
        "_auth_request_ttl",
        "_authorization_params",
        "_callbacks",
        "_caller_verifies_id_tokens",
        "_client_id",
        "_client_secret",
        "_clock",
        "_closed",
        "_discovery",
        "_discovery_cache",
        "_dpop",
        "_dpop_key",
        "_dpop_nonces",
        "_endpoints",
        "_events",
        "_expected_issuer",
        "_has_id_token_key_source",
        "_id_token_algorithms",
        "_id_token_keys",
        "_issuer",
        "_metadata",
        "_metadata_expires_at",
        "_owned_transport",
        "_posts_client_secret",
        "_redirect_uri",
        "_refresh",
        "_refresh_snapshot",
        "_refresh_token_storage",
        "_scope",
        "_session_lock",
        "_session_version",
        "_timeout",
        "_token_storage",
        "_transport",
    )

    def __init__(
        self,
        *,
        client_id: str,
        client_secret: str | Secret | None = None,
        token_endpoint_auth_method: Literal["client_secret_basic", "client_secret_post"]
        | None = None,
        timeout: timedelta | None = None,
        allow_private_network: bool = True,
        redirect_uri: str | None = None,
        scope: str | None = None,
        authorization_params: Mapping[str, str] | None = None,
        issuer: str | None = None,
        endpoints: AuthorizationServerEndpoints | None = None,
        expected_issuer: str | None = None,
        id_token_keys: Mapping[str, object] | None = None,
        id_token_algorithms: Sequence[str] | None = None,
        allow_insecure_endpoints: bool = False,
        discovery_cache: DiscoveryCache | None = None,
        token_storage: TokenStorage | None = None,
        refresh_token_storage: RefreshTokenStorage | None = None,
        auth_request_storage: AuthRequestStorage | None = None,
        auth_request_ttl: timedelta | None = DEFAULT_AUTH_REQUEST_TTL,
        dpop: bool | DpopKey = False,
        clock: Clock = SYSTEM_CLOCK,
        transport: HttpTransport | None = None,
    ) -> None:
        """Create a client.

        Args:
            client_id: The client's registered id.
            client_secret: The secret of a confidential client; omit for a
                public client, which PKCE protects.
            token_endpoint_auth_method: ``client_secret_basic`` (HTTP Basic,
                the default) or ``client_secret_post``; needs ``client_secret``.
            timeout: How long each authorization server request may take;
                10 seconds by default. Also the default for :meth:`fetch`.
            allow_private_network: Set ``False`` when the issuer or endpoints
                can come from untrusted input: the client then refuses, with
                :class:`PrivateNetworkRefusedError` and before sending, a
                request to ``localhost``, a ``*.localhost`` name, an IP
                literal that is not publicly routable, or a URL whose host it
                cannot read, and its default transport refuses names that
                resolve to such addresses.
            redirect_uri: The registered redirect URI, for the code flow.
            scope: The scope to request when a call names none.
            authorization_params: Extra authorize parameters for every sign-in.
                A parameter the client owns (``state``, ``redirect_uri``,
                ``code_challenge`` and the like) is refused.
            issuer: The issuer, whose discovery document names the endpoints.
            endpoints: The endpoints, in place of ``issuer``.
            expected_issuer: The issuer an ``id_token``'s ``iss``, and an
                ``iss`` on the authorization response (RFC 9207), must equal
                when ``endpoints`` are given; compared only, never fetched.
                Required with endpoints that include ``authorization`` or
                ``device_authorization``. Leave it out with ``issuer``, whose
                discovered issuer is checked.
            id_token_keys: A JWKS document (``{"keys": [...]}``) every
                ``id_token`` must be signed with, in place of fetching
                ``endpoints.jwks`` or the discovered ``jwks_uri``: for an
                in-process issuer, tests, or a deployment that cannot reach
                the issuer's JWKS. Rotation is then the application's job.
            id_token_algorithms: The ``alg`` values an ``id_token`` may be
                signed with; ES256 and RS256 by default. Name ``ML-DSA-44``,
                ``ML-DSA-65`` or ``ML-DSA-87`` to accept post-quantum ID
                tokens with a backend that supports ML-DSA. With ``issuer``,
                only those the discovery document also lists in
                ``id_token_signing_alg_values_supported`` (when it lists any)
                are accepted. Symmetric algorithms and ``none`` never are.
            allow_insecure_endpoints: Accept plain ``http`` endpoints on any
                host, for a private development or CI network. Loopback
                hosts are accepted without it.
            discovery_cache: Shares discovery documents between clients.
            token_storage: Where the access token lives; memory by default.
            refresh_token_storage: Where the refresh token lives. Needed for
                sign-in and the device flow.
            auth_request_storage: Where authorization requests wait for their
                callback. Needed for sign-in. Its ``take`` must be atomic.
            auth_request_ttl: How old an authorization request may be when
                its callback arrives; ``None`` for no limit.
            dpop: ``True`` to bind tokens to a key generated on first use, or
                the :class:`DpopKey` to bind them to.
            clock: The clock token expiry and proofs are measured on.
            transport: Sends the client's HTTP requests. Without one the
                client creates an :class:`~udibo.oauth2.AiohttpTransport` and
                closes it in :meth:`aclose`.

        Raises:
            TypeError: For an option of the wrong type, or both ``issuer``
                and ``endpoints``.
            ValueError: For an unusable option: an empty secret, an endpoint
                that is not https, a client-owned authorize parameter, an ID
                token algorithm this package cannot verify, or endpoints that
                return ID tokens without a key source and ``expected_issuer``.

        """
        if endpoints is not None and issuer is not None:
            raise TypeError("pass either `endpoints` or `issuer`, not both")
        secret = None if client_secret is None else Secret.of(client_secret)
        if secret is not None and secret.is_empty:
            raise ValueError(
                "`client_secret` is an empty string — a confidential client cannot "
                "authenticate with a blank secret. Omit it for a public client, or fix the "
                "value (a variable that resolved to blank is the usual cause)."
            )
        self._posts_client_secret = _client_secret_posted(token_endpoint_auth_method, secret)
        self._timeout = (
            DEFAULT_HTTP_TIMEOUT.total_seconds()
            if timeout is None
            else _check_timeout(timeout, "timeout")
        )
        if auth_request_ttl is not None and auth_request_ttl <= timedelta(0):
            raise ValueError("auth_request_ttl must be positive, or None for no limit")
        _assert_no_client_owned_authorize_params(authorization_params, "authorization_params")
        self._allow_insecure_endpoints = allow_insecure_endpoints is True
        configured = {} if endpoints is None else _endpoint_map(endpoints)
        _assert_safe_configured_urls(issuer, configured, allow=self._allow_insecure_endpoints)
        self._allow_private_network = allow_private_network is not False
        self._authorization_params = dict(authorization_params or {})
        self._client_id = client_id
        self._client_secret = secret
        self._redirect_uri = redirect_uri
        self._scope = scope
        self._issuer = issuer
        self._discovery_cache = discovery_cache
        self._endpoints: dict[EndpointName, str] = configured
        self._token_storage: TokenStorage = token_storage or MemoryTokenStorage()
        self._refresh_token_storage = refresh_token_storage
        self._auth_request_storage = _with_take(auth_request_storage)
        self._auth_request_ttl = auth_request_ttl
        self._dpop = dpop is not False
        self._dpop_key: DpopKey | None = dpop if isinstance(dpop, DpopKey) else None
        self._dpop_nonces: OrderedDict[str, str] = OrderedDict()
        self._clock = clock
        self._transport = transport
        self._owned_transport: AiohttpTransport | None = None
        self._closed = False
        self._events = EventBus()
        self._metadata: AuthorizationServerMetadata | None = None
        self._metadata_expires_at: datetime | None = None
        self._discovery: asyncio.Future[AuthorizationServerMetadata] | None = None
        self._refresh: asyncio.Future[Secret] | None = None
        self._refresh_snapshot = _Snapshot()
        self._session_version = 0
        self._session_lock = asyncio.Lock()
        self._callbacks: dict[str, asyncio.Future[AuthorizationCallbackResult]] = {}
        _assert_id_token_settings(
            issuer=issuer,
            endpoints=endpoints,
            expected_issuer=expected_issuer,
            id_token_keys=id_token_keys,
            id_token_algorithms=id_token_algorithms,
        )
        self._caller_verifies_id_tokens = caller_verifies_id_tokens()
        self._expected_issuer = expected_issuer
        self._id_token_algorithms = (
            DEFAULT_ID_TOKEN_ALGORITHMS
            if id_token_algorithms is None
            else tuple(id_token_algorithms)
        )
        self._has_id_token_key_source = (
            id_token_keys is not None or issuer is not None or "jwks" in configured
        )
        self._id_token_keys = IdTokenKeySet(
            label="the authorization server",
            source=JwksUri(
                resolve=self._jwks_uri,
                transport=self._http,
                timeout=lambda: self._timeout,
            )
            if id_token_keys is None
            else static_keys(id_token_keys),
            clock=clock,
            fail=lambda message, _cause: _token_refused(_ID_TOKEN_REFUSED, message),
            algorithms=self._id_token_algorithms,
        )

    # Lifetime ---------------------------------------------------------------

    async def aclose(self) -> None:
        """Let shared exchanges in flight finish, then close the transport this client created.

        A transport the client was given stays open.
        """
        flights: list[asyncio.Future[Any]] = [
            flight
            for flight in (
                self._discovery,
                self._refresh,
                self._id_token_keys.fetching,
                *self._callbacks.values(),
            )
            if flight is not None
        ]
        if flights:
            await asyncio.gather(*flights, return_exceptions=True)
        self._closed = True
        owned, self._owned_transport = self._owned_transport, None
        if owned is not None:
            await owned.aclose()

    async def __aenter__(self) -> Self:
        """Return the client; leaving the block closes what it owns."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the HTTP transport this client created."""
        await self.aclose()

    def _http(self) -> HttpTransport:
        if self._closed:
            raise RuntimeError("the client was closed")
        if self._transport is not None:
            return self._transport
        if self._owned_transport is None:
            self._owned_transport = AiohttpTransport(
                allow_private_network=self._allow_private_network
            )
        return self._owned_transport

    # Events and properties --------------------------------------------------

    def subscribe(self, listener: OAuth2ClientEventListener, /) -> Subscription:
        """Call ``listener`` with each event until the returned subscription ends."""
        return self._events.subscribe(listener)

    def _emit(self, event: OAuth2ClientEvent) -> None:
        self._events.emit(event)

    @property
    def is_confidential(self) -> bool:
        """Whether the client has a secret."""
        return self._client_secret is not None

    @property
    def verifies_id_tokens(self) -> bool:
        """Whether the client has a key source to verify ID tokens with.

        ``issuer``, ``endpoints.jwks`` or ``id_token_keys``; the BFF refuses a
        client without one.
        """
        return self._has_id_token_key_source

    @property
    def uses_dpop(self) -> bool:
        """Whether the client binds its tokens to a DPoP key."""
        return self._dpop

    @property
    def metadata(self) -> AuthorizationServerMetadata | None:
        """The discovery document last adopted, if any."""
        return self._metadata

    @property
    def authorization_endpoint(self) -> str | None:
        """The authorization endpoint, once configured or discovered."""
        return self._endpoints.get("authorization")

    @property
    def end_session_endpoint(self) -> str | None:
        """The end-session endpoint, once configured or discovered."""
        return self._endpoints.get("end_session")

    @property
    def client_id(self) -> str:
        """The client's id."""
        return self._client_id

    @property
    def redirect_uri(self) -> str | None:
        """The configured redirect URI."""
        return self._redirect_uri

    # Discovery --------------------------------------------------------------

    async def discover(self) -> AuthorizationServerMetadata:
        """Fetch and adopt the issuer's discovery document, or return the fresh one held.

        Concurrent calls share one fetch, which runs to completion even when
        every caller is cancelled.

        Raises:
            RuntimeError: When the client was built with ``endpoints``.
            OAuth2Error: ``server_error`` for a document that names another
                issuer or an unsafe endpoint, ``temporarily_unavailable`` when
                the issuer cannot be reached.

        """
        if self._has_fresh_metadata():
            assert self._metadata is not None
            return self._metadata
        flight = self._discovery
        if flight is None:
            issuer = self._issuer
            if not issuer:
                raise RuntimeError(
                    "discovery requires `issuer`; pass explicit `endpoints` to skip discovery."
                )
            flight = asyncio.ensure_future(self._load_discovery(issuer))
            self._discovery = flight

            def settle(done: asyncio.Future[AuthorizationServerMetadata]) -> None:
                if self._discovery is done:
                    self._discovery = None
                if not done.cancelled():
                    done.exception()

            flight.add_done_callback(settle)
        return await asyncio.shield(flight)

    async def _load_discovery(self, issuer: str) -> AuthorizationServerMetadata:
        cache = self._discovery_cache
        if cache is not None:
            entry = await cache.resolve(issuer, lambda: self._fetch_metadata(issuer))
            return self._adopt_metadata(entry.metadata, entry.expires_at)
        metadata = await self._fetch_metadata(issuer)
        return self._adopt_metadata(metadata, self._clock.now() + DEFAULT_DISCOVERY_TTL)

    def _adopt_metadata(
        self, metadata: AuthorizationServerMetadata, expires_at: datetime | None
    ) -> AuthorizationServerMetadata:
        _assert_safe_discovered_endpoints(metadata, allow=self._allow_insecure_endpoints)
        self._metadata = metadata
        self._metadata_expires_at = expires_at
        for name, member in _METADATA_FIELDS.items():
            value = cast("Mapping[str, object]", metadata).get(member)
            if isinstance(value, str) and value:
                self._endpoints[name] = value
        return metadata

    def _has_fresh_metadata(self) -> bool:
        return self._metadata is not None and (
            self._metadata_expires_at is None or self._clock.now() < self._metadata_expires_at
        )

    async def _fetch_metadata(self, issuer: str) -> AuthorizationServerMetadata:
        self._assert_network_allowed(issuer)
        base = issuer if issuer.endswith("/") else f"{issuer}/"
        last_error: BaseException | None = None
        for path in (".well-known/oauth-authorization-server", ".well-known/openid-configuration"):
            url = parse_url(path, base)
            if url is None:
                last_error = upstream(ServerError("could not build the discovery URL"))
                continue
            try:
                document = await self._fetch_document(url.href, issuer)
            except OAuth2Error as error:
                last_error = error
                continue
            _assert_safe_discovered_endpoints(document, allow=self._allow_insecure_endpoints)
            return document
        raise last_error or upstream(ServerError("discovery failed"))

    async def _fetch_document(self, url: str, issuer: str) -> AuthorizationServerMetadata:
        what = "discovery endpoint"
        parsed = parse_url(url)
        assert parsed is not None
        origin = parsed.origin
        target = url
        for redirects in range(_MAX_DISCOVERY_REDIRECTS + 1):
            response = await _http.send(
                self._http(),
                Request(method="GET", url=target, headers=(("accept", _JSON),)),
                what,
                timeout=self._timeout,
            )
            if not 300 <= response.status < 400:
                document = _http.receive_json(response, what)
                _assert_issuer(document, issuer)
                return cast("AuthorizationServerMetadata", document)
            location = response.header("location")
            following = None if location is None else parse_url(location, target)
            if (
                following is None
                or following.origin != origin
                or redirects == _MAX_DISCOVERY_REDIRECTS
            ):
                raise upstream(
                    ServerError(
                        f"the {what} answered with a redirect (HTTP {response.status}) the "
                        "client could not follow: it follows a redirect only within the "
                        "issuer's origin"
                    )
                )
            target = following.href
        raise AssertionError("unreachable")  # pragma: no cover

    async def _endpoint(self, name: EndpointName) -> str | None:
        if self._issuer and not self._has_fresh_metadata():
            await self.discover()
        value = self._endpoints.get(name)
        if value is not None:
            self._assert_network_allowed(value)
        return value

    async def _require_endpoint(self, name: EndpointName) -> str:
        value = await self._endpoint(name)
        if value is None:
            raise RuntimeError(f"{name} endpoint is not configured")
        return value

    def _assert_network_allowed(self, url: str) -> None:
        if self._allow_private_network:
            return
        parsed = parse_url(url)
        if parsed is None:
            raise PrivateNetworkRefusedError(
                f"refusing a request to {url}: it is not an absolute URL, so its host cannot "
                "be checked, and the client was built with `allow_private_network=False`"
            )
        if is_private_network_host(parsed.hostname):
            raise PrivateNetworkRefusedError(
                f"refusing a request to {parsed.hostname}: it is on a private network and the "
                "client was built with `allow_private_network=False`"
            )

    def _resolve_redirect_uri(self, origin: str | None, redirect_uri: str | None) -> str | None:
        if redirect_uri:
            return redirect_uri
        if self._redirect_uri and origin:
            return _with_origin(self._redirect_uri, origin)
        return self._redirect_uri

    # Sign-in ----------------------------------------------------------------

    async def login(
        self,
        *,
        return_to: str | None = None,
        scope: str | None = None,
        prompt: str | None = None,
        extra_params: Mapping[str, str] | None = None,
        origin: str | None = None,
        auth_request_storage: AuthRequestStorage | None = None,
        redirect_uri: str | None = None,
    ) -> AuthorizationRedirect:
        """Start an authorization code sign-in with PKCE and return where to send the browser.

        Args:
            return_to: Where the callback sends the user; only an in-app path
                is returned from :meth:`handle_authorization_callback`.
            scope: The scope to request; the client's ``scope`` by default.
            prompt: The OpenID Connect ``prompt``.
            extra_params: More authorize parameters. One the client owns is refused.
            origin: Serve the sign-in from this origin: the authorize URL and
                the redirect URI move to it.
            auth_request_storage: Where this request waits, in place of the client's.
            redirect_uri: The redirect URI for this request.

        Raises:
            ValueError: For a client-owned parameter or an unsafe ``origin``.
            TypeError: When no authorization request storage is configured.

        """
        _assert_no_client_owned_authorize_params(extra_params, "extra_params")
        if origin is not None:
            reason = _unsafe_endpoint_reason(origin, allow=self._allow_insecure_endpoints)
            if reason:
                raise ValueError(
                    f"login origin {origin!r} {reason}. The authorize URL the browser navigates "
                    "to is moved to this origin."
                )
        storage = _with_take(auth_request_storage) or self._require_auth_request_storage()
        base_endpoint = await self._require_endpoint("authorization")
        endpoint = _with_origin(base_endpoint, origin) if origin else base_endpoint
        resolved_redirect = self._resolve_redirect_uri(origin, redirect_uri)
        state = generate_state()
        code_verifier = generate_code_verifier()
        chosen_scope = scope if scope is not None else self._scope
        await storage.set(
            state,
            AuthRequestRecord(
                code_verifier=Secret(code_verifier),
                return_to=return_to,
                scope=chosen_scope,
                created_at=self._clock.now(),
            ),
        )
        url = parse_url(endpoint)
        assert url is not None
        params = URLSearchParams(url.search)
        for name in dict.fromkeys(params.keys()):
            if is_client_owned_authorize_param(name):
                params.delete(name)
        params.set("response_type", "code")
        params.set("client_id", self._client_id)
        params.set("state", state)
        params.set("code_challenge", s256_challenge(code_verifier))
        params.set("code_challenge_method", "S256")
        if resolved_redirect:
            params.set("redirect_uri", resolved_redirect)
        if chosen_scope:
            params.set("scope", chosen_scope)
        extra = dict(self._authorization_params)
        if prompt:
            extra["prompt"] = prompt
        extra.update(extra_params or {})
        for name, value in extra.items():
            params.set(name, value)
        url.search = str(params)
        return AuthorizationRedirect(url.href, state)

    async def handle_authorization_callback(
        self, params: CallbackParams, /, *, origin: str | None = None
    ) -> AuthorizationCallbackResult:
        """Complete a sign-in from the authorization response, store its tokens and return.

        A repeated call with the same ``code`` shares the first exchange.

        Args:
            params: The callback's query string or pairs.
            origin: The origin the sign-in was served from, as given to
                :meth:`login`; its issuer is accepted in ``iss`` too.

        Raises:
            OAuth2Error: The error the server sent back, ``invalid_request``
                for an ``iss`` that does not match, or the exchange's error.
            TypeError: For a callback without ``code`` or ``state``, or a
                client without the storage a sign-in needs.

        """
        pairs = _callback_pairs(params)
        error = _first(pairs, "error")
        if error:
            failure = await self._issuer_refusal(pairs, origin) or _authorization_response_error(
                error, pairs
            )
            self._emit(ErrorEvent(failure))
            raise failure
        self._require_auth_request_storage()
        self._require_refresh_token_storage()
        code = _first(pairs, "code")
        state = _first(pairs, "state")
        if not code:
            raise TypeError("callback missing `code`")
        if not state:
            raise TypeError("callback missing `state`")
        flight = self._callbacks.get(code)
        if flight is None:
            flight = asyncio.ensure_future(self._exchange_code(code, state, pairs, origin))
            self._callbacks[code] = flight

            def settle(done: asyncio.Future[AuthorizationCallbackResult]) -> None:
                if self._callbacks.get(code) is done:
                    del self._callbacks[code]
                if not done.cancelled():
                    done.exception()

            flight.add_done_callback(settle)
        return await asyncio.shield(flight)

    async def _exchange_code(
        self, code: str, state: str, pairs: list[tuple[str, str]], origin: str | None
    ) -> AuthorizationCallbackResult:
        self._session_version += 1
        version = self._session_version
        refusal = await self._issuer_refusal(pairs, origin)
        if refusal is not None:
            self._emit(ErrorEvent(refusal))
            raise refusal
        result = await self.exchange_authorization_code(code, state, origin=origin)
        tokens = await self._save_tokens(result.raw, version)
        self._emit(AuthenticatedEvent(tokens))
        return AuthorizationCallbackResult(tokens, _in_app_return_to(result.return_to))

    async def verify_authorization_response_issuer(
        self, params: CallbackParams, /, *, origin: str | None = None
    ) -> None:
        """Check an authorization response's ``iss`` (RFC 9207) without exchanging its code.

        A client with fixed ``endpoints`` compares a given ``iss`` with its
        ``expected_issuer``, and accepts every response when it has none.

        Raises:
            OAuth2Error: ``invalid_request`` when ``iss`` is repeated, missing
                where the issuer advertises it, or names another issuer.

        """
        refusal = await self._issuer_refusal(_callback_pairs(params), origin)
        if refusal is not None:
            raise refusal

    async def _issuer_refusal(
        self, pairs: list[tuple[str, str]], origin: str | None
    ) -> OAuth2Error | None:
        required = False
        issuer = self._expected_issuer
        if self._issuer:
            metadata = await self.discover()
            issuer = metadata["issuer"]
            required = metadata.get("authorization_response_iss_parameter_supported") is True
        if issuer is None:
            return None
        accepted = [issuer]
        if origin:
            accepted.append(_issuer_at_origin(issuer, origin))
        problem = authorization_response_issuer_problem(
            [value for name, value in pairs if name == "iss"],
            accepted,
            required=required,
        )
        return None if problem is None else issuer_refusal(problem)

    async def exchange_authorization_code(
        self,
        code: str,
        state: str,
        *,
        origin: str | None = None,
        redirect_uri: str | None = None,
        auth_request_storage: AuthRequestStorage | None = None,
    ) -> ExchangeResult:
        """Redeem an authorization code with the verifier its request recorded; store nothing.

        Raises:
            OAuth2Error: ``invalid_grant`` for an unknown or expired
                ``state``, or the token endpoint's error.

        """
        storage = _with_take(auth_request_storage) or self._require_auth_request_storage()
        record = await storage.take(state)
        if record is None:
            raise upstream(InvalidGrantError("unknown state parameter"))
        if (
            self._auth_request_ttl is not None
            and self._clock.now() - record.created_at > self._auth_request_ttl
        ):
            raise upstream(InvalidGrantError("authorization request expired"))
        body = URLSearchParams("")
        body.set("grant_type", "authorization_code")
        body.set("code", code)
        body.set("code_verifier", record.code_verifier.expose())
        resolved_redirect = self._resolve_redirect_uri(origin, redirect_uri)
        if resolved_redirect:
            body.set("redirect_uri", resolved_redirect)
        raw = await self._post_token(body, origin)
        return ExchangeResult(
            tokens=_response_to_bundle(raw, self._clock.now()),
            refresh_token=_refresh_token_of(raw),
            return_to=record.return_to,
            max_age=record.max_age,
            scope_forwarded=record.scope_forwarded,
            replaces_session=record.replaces_session,
            raw=raw,
        )

    async def exchange_refresh_token(
        self,
        refresh_token: str | Secret,
        /,
        *,
        origin: str | None = None,
        id_token: str | Secret | None = None,
    ) -> ExchangeResult:
        """Redeem a refresh token the caller holds; store nothing.

        ``id_token`` is the session's current ID token: a refreshed one must
        keep its ``iss`` and ``sub`` (OpenID Connect Core 1.0 section 12.2).

        Raises:
            OAuth2Error: The token endpoint's error.
            ServerError: When the response carries an ``id_token`` that does
                not verify (:meth:`verify_id_token`) or does not keep
                ``id_token``'s ``iss`` and ``sub``.

        """
        body = URLSearchParams("")
        body.set("grant_type", "refresh_token")
        body.set("refresh_token", Secret.of(refresh_token).expose())
        original = None if id_token is None else Secret.of(id_token)
        raw = await self._post_token(body, origin, original)
        return ExchangeResult(
            tokens=_response_to_bundle(raw, self._clock.now()),
            refresh_token=_refresh_token_of(raw),
            raw=raw,
        )

    async def get_client_credentials_token(self, *, scope: str | None = None) -> TokenBundle:
        """Get and store a token for the client itself (``client_credentials``).

        Raises:
            RuntimeError: For a public client.
            OAuth2Error: The token endpoint's error.

        """
        if not self.is_confidential:
            raise RuntimeError(
                "client_credentials requires a confidential client; construct the "
                "DirectClient with a `client_secret`."
            )
        body = URLSearchParams("")
        body.set("grant_type", "client_credentials")
        chosen = scope if scope is not None else self._scope
        if chosen:
            body.set("scope", chosen)
        self._session_version += 1
        version = self._session_version
        tokens = await self._save_tokens(await self._post_token(body), version)
        self._emit(AuthenticatedEvent(tokens))
        return tokens

    # Refresh ----------------------------------------------------------------

    async def refresh(self) -> Secret:
        """Refresh the session with the stored refresh token and return the new access token.

        Concurrent calls share one refresh, which runs to completion even when
        every caller is cancelled, so a rotated refresh token is never lost.

        Raises:
            OAuth2Error: ``invalid_grant`` when there is no refresh token, the
                session changed meanwhile, or the server refused it (the
                session is then cleared); the token endpoint's other errors.

        """
        return await asyncio.shield(self._shared_refresh(report_transient=True))

    def _shared_refresh(self, *, report_transient: bool) -> asyncio.Future[Secret]:
        flight = self._refresh
        snapshot = self._refresh_snapshot
        if flight is not None and (
            snapshot.version is None or snapshot.version == self._session_version
        ):
            return flight
        snapshot = _Snapshot()
        flight = asyncio.ensure_future(self._do_refresh(report_transient, snapshot))
        self._refresh = flight
        self._refresh_snapshot = snapshot

        def settle(done: asyncio.Future[Secret]) -> None:
            if self._refresh is done:
                self._refresh = None
            if not done.cancelled():
                done.exception()

        flight.add_done_callback(settle)
        return flight

    async def _do_refresh(self, report_transient: bool, snapshot: _Snapshot) -> Secret:
        async with self._session_lock:
            version = snapshot.version = self._session_version
            refresh_token = await self._read_refresh_token(report_transient=report_transient)
            try:
                bundle = await self._token_storage.get()
                revives_empty_bundle = bundle is None or bundle.access_token.is_empty
                held_id_token = None if bundle is None else bundle.id_token
            except Exception:  # noqa: BLE001 - an unreadable bundle revives nothing
                revives_empty_bundle = False
                held_id_token = None
        if version != self._session_version:
            raise upstream(InvalidGrantError("session changed during refresh"))
        if refresh_token is None:
            raise upstream(InvalidGrantError("no refresh token available"))
        presented = refresh_token
        attempt = 0
        while True:
            try:
                body = URLSearchParams("")
                body.set("grant_type", "refresh_token")
                body.set("refresh_token", presented.expose())
                response = await self._post_token(body, None, held_id_token)
                tokens = await self._save_tokens(response, version, preserve_refresh_token=True)
                self._emit(TokenRefreshedEvent(tokens))
                if revives_empty_bundle:
                    self._emit(AuthenticatedEvent(tokens))
                return tokens.access_token  # noqa: TRY300 - the loop retries in except
            except Exception as error:
                if version != self._session_version:
                    raise upstream(InvalidGrantError("session changed during refresh")) from None
                if _has_code(error, "invalid_grant"):
                    superseded, replacement = await self._clear_session_unless_replaced(
                        presented, version
                    )
                    if superseded:
                        raise upstream(
                            InvalidGrantError("session changed during refresh")
                        ) from None
                    if replacement is None:
                        self._emit(LoggedOutEvent("invalid_grant"))
                    elif attempt == 0:
                        presented = replacement
                        attempt += 1
                        continue
                elif report_transient:
                    self._emit(ErrorEvent(error))
                raise

    async def _read_refresh_token(self, *, report_transient: bool) -> Secret | None:
        if self._refresh_token_storage is None:
            return None
        try:
            return await self._refresh_token_storage.get()
        except Exception as error:
            if report_transient:
                self._emit(ErrorEvent(error))
            raise

    # Device authorization (RFC 8628) ----------------------------------------

    async def start_device_authorization(
        self, *, scope: str | None = None
    ) -> DeviceAuthorizationResponse:
        """Start the device flow and return the codes to show the user.

        Raises:
            TypeError: When no refresh token storage is configured.
            OAuth2Error: The device authorization endpoint's error.

        """
        self._require_refresh_token_storage()
        endpoint = await self._require_endpoint("device_authorization")
        body = URLSearchParams("")
        body.set("client_id", self._client_id)
        chosen = scope if scope is not None else self._scope
        if chosen:
            body.set("scope", chosen)
        headers = {"content-type": _FORM}
        self._apply_client_auth(headers, body)
        what = "device authorization endpoint"
        grant = await self._post_form(endpoint, headers, body, what)
        _http.assert_field(grant, "device_code", what)
        return cast("DeviceAuthorizationResponse", grant)

    async def poll_device_token(
        self,
        device_code: str,
        /,
        *,
        interval: timedelta | None = None,
        expires_at: datetime | None = None,
        sleep: Callable[[float], Awaitable[object]] = asyncio.sleep,
    ) -> TokenBundle:
        """Poll the token endpoint until the user approves the device, then store the tokens.

        Cancel the task awaiting it to stop polling.

        Args:
            device_code: The ``device_code`` from :meth:`start_device_authorization`.
            interval: Use ``timedelta(seconds=response.get("interval", 5))``.
                At least one second between polls, five by default, and
                5 more after each ``slow_down``.
            expires_at: When to give up; 30 minutes from now by default.
            sleep: Waits between polls; :func:`asyncio.sleep` by default.

        Raises:
            OAuth2Error: ``invalid_grant`` once ``expires_at`` passes, or the
                token endpoint's error other than ``authorization_pending``
                and ``slow_down``.

        """
        self._require_refresh_token_storage()
        if interval is not None:
            check_duration("interval", interval)
        self._session_version += 1
        version = self._session_version
        wait = max(1, interval.total_seconds() if interval is not None else 5)
        deadline = expires_at or self._clock.now() + _DEFAULT_DEVICE_POLL_LIFETIME
        while True:
            if self._clock.now() >= deadline:
                raise upstream(InvalidGrantError("device code expired before authorization"))
            body = URLSearchParams("")
            body.set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
            body.set("device_code", device_code)
            body.set("client_id", self._client_id)
            try:
                response = await self._post_token(body)
            except OAuth2Error as error:
                if _has_code(error, "authorization_pending"):
                    await sleep(wait)
                    continue
                if _has_code(error, "slow_down"):
                    wait += 5
                    await sleep(wait)
                    continue
                raise
            tokens = await self._save_tokens(response, version)
            self._emit(AuthenticatedEvent(tokens))
            return tokens

    # Token management (RFC 7662, RFC 7009) ----------------------------------

    async def introspect(
        self,
        token: str | Secret,
        /,
        *,
        token_type_hint: Literal["access_token", "refresh_token"] | None = None,
    ) -> IntrospectionResponse:
        """Ask the introspection endpoint about a token (RFC 7662).

        Raises:
            RuntimeError: For a public client.
            OAuth2Error: The introspection endpoint's error.

        """
        if not self.is_confidential:
            raise RuntimeError(
                "introspection requires a confidential client per RFC 7662; construct the "
                "DirectClient with a `client_secret`."
            )
        endpoint = await self._require_endpoint("introspection")
        body = URLSearchParams("")
        body.set("token", Secret.of(token).expose())
        if token_type_hint:
            body.set("token_type_hint", token_type_hint)
        headers = {"content-type": _FORM}
        self._apply_client_auth(headers, body)
        result = await self._post_form(endpoint, headers, body, "introspection endpoint")
        return cast("IntrospectionResponse", result)

    async def revoke(
        self,
        token: str | Secret,
        /,
        *,
        token_type_hint: Literal["access_token", "refresh_token"] | None = None,
    ) -> None:
        """Revoke a token (RFC 7009).

        Raises:
            OAuth2Error: The revocation endpoint's error.

        """
        endpoint = await self._require_endpoint("revocation")
        body = URLSearchParams("")
        body.set("token", Secret.of(token).expose())
        if token_type_hint:
            body.set("token_type_hint", token_type_hint)
        headers = {"content-type": _FORM}
        self._apply_client_auth(headers, body)
        what = "revocation endpoint"
        response = await _http.send_guarded(
            self._http(),
            Request(
                method="POST",
                url=endpoint,
                headers=tuple(headers.items()),
                body=str(body).encode("ascii"),
            ),
            what,
            timeout=self._timeout,
        )
        if not response.ok:
            raise _http.error_from_response(response, what)

    # User -------------------------------------------------------------------

    async def get_user_info(self) -> UserInfoClaims:
        """Read the UserInfo endpoint with the current access token.

        Raises:
            OAuth2Error: The endpoint's error, or ``server_error`` when its
                ``sub`` differs from the ID token's.

        """
        return await self._fetch_user_info(quiet=False)

    async def _fetch_user_info(self, *, quiet: bool) -> UserInfoClaims:
        endpoint = await self._require_endpoint("user_info")
        tokens = await self._current_tokens(quiet=quiet)
        what = "userinfo endpoint"

        async def send() -> Response:
            headers = (("accept", _JSON), *self._authorization_headers(tokens, "GET", endpoint))
            response = await _http.send_guarded(
                self._http(),
                Request(method="GET", url=endpoint, headers=headers),
                what,
                timeout=self._timeout,
            )
            self._record_dpop_nonce(endpoint, response)
            return response

        response = await send()
        if tokens.token_type == "DPoP" and _asks_for_dpop_nonce(response):
            response = await send()
        claims = _http.receive_json(response, what)
        if tokens.id_token is not None:
            expected = self.decode_id_token(tokens.id_token.expose()).get("sub")
            if expected is None or claims.get("sub") != expected:
                raise upstream(
                    ServerError("the userinfo response's sub does not match the ID token's")
                )
        return claims

    async def _jwks_uri(self) -> str:
        url = await self._endpoint("jwks")
        if url is None:
            raise _token_refused(
                _ID_TOKEN_REFUSED, "the authorization server publishes no jwks_uri"
            )
        return url

    async def _allowed_algorithms(self) -> tuple[str, ...]:
        with contextlib.suppress(Exception):  # discovery's own failure surfaces on the fetch
            await self._endpoint("token")
        offered = (
            None
            if self._metadata is None
            else cast("Mapping[str, object]", self._metadata).get(
                "id_token_signing_alg_values_supported"
            )
        )
        if isinstance(offered, list):
            listed = cast("list[object]", offered)
            return tuple(alg for alg in self._id_token_algorithms if alg in listed)
        return self._id_token_algorithms

    def _known_issuer(self) -> str | None:
        if self._metadata is not None:
            return self._metadata["issuer"]
        return self._issuer if self._issuer is not None else self._expected_issuer

    async def verify_id_token(self, id_token: str, /) -> UserInfoClaims:
        """Verify an ``id_token`` and return its claims.

        Checks its signature against the issuer's keys, then ``iss``, ``aud``,
        ``azp``, ``exp``, ``iat`` and ``nbf`` (OpenID Connect Core 1.0
        section 3.1.3.7, with 120 seconds of clock tolerance). Every token
        response this client accepts has already passed this; call it on an
        ``id_token`` obtained any other way before trusting its claims.

        Raises:
            ServerError: Marked upstream, with one stable message, when the
                token does not verify, a claim fails a rule, or the keys
                cannot be fetched. Nothing from the token or the key
                response is in the message; the reason is its ``__cause__``.

        """
        return await self._verify_id_token(id_token)

    async def _verify_id_token(
        self, id_token: object, *, origin: str | None = None, original: Secret | None = None
    ) -> dict[str, object]:
        if not self._has_id_token_key_source:
            raise _token_refused(
                _ID_TOKEN_REFUSED,
                "this client has no key source for ID tokens; set endpoints.jwks or id_token_keys",
            )
        if not isinstance(id_token, str):
            raise _token_refused(_ID_TOKEN_REFUSED, "the id_token is not a string")
        allowed = await self._allowed_algorithms()
        if _jws_header_alg(id_token) not in allowed:
            raise _token_refused(_ID_TOKEN_REFUSED, "the id_token's alg is not allowed")
        claims = (await self._id_token_keys.verify(id_token)).claims
        issuer = self._known_issuer()
        if issuer is None:
            raise _token_refused(
                _ID_TOKEN_REFUSED, "no issuer is known to check the id_token against"
            )
        issuers = [issuer]
        if origin:
            issuers.append(_issuer_at_origin(issuer, origin))
        original_claims = None
        if original is not None:
            decoded = decode_jwt_payload(original.expose())
            original_claims = (
                OriginalClaims(ABSENT, ABSENT)
                if decoded is None
                else OriginalClaims(decoded.get("iss", ABSENT), decoded.get("sub", ABSENT))
            )
        problem = id_token_claims_problem(
            claims,
            issuers=issuers,
            client_id=self._client_id,
            leeway_seconds=DEFAULT_ID_TOKEN_CLOCK_TOLERANCE.total_seconds(),
            now=self._clock.now(),
            original=original_claims,
        )
        if problem is not None:
            raise _token_refused(_ID_TOKEN_REFUSED, problem.message)
        return claims

    async def verify_logout_token(  # noqa: PLR0912 - one refusal per rule
        self, logout_token: str, /
    ) -> LogoutTokenSubject:
        """Verify an OpenID Connect Back-Channel Logout ``logout_token``.

        Uses the keys and algorithms this client verifies ID tokens with: the
        signature (a ``typ`` of ``JWT`` or ``logout+jwt`` when present), then
        ``iss``, ``aud``, ``iat``, ``exp`` and ``nbf`` with 120 seconds of
        tolerance, the back-channel logout ``events`` member, a ``jti``, no
        ``nonce``, and a ``sub`` or ``sid`` (section 2.6). It does not detect
        replay: record each ``jti`` after it verifies when a repeat must be
        refused.

        Raises:
            ServerError: Marked upstream, with one stable message, when the
                token does not verify, a rule fails, or the keys cannot be
                fetched. Nothing from the token is in the message.

        """
        if not self._has_id_token_key_source:
            raise _token_refused(
                _LOGOUT_TOKEN_REFUSED,
                "this client has no key source; set endpoints.jwks or id_token_keys",
            )
        if not isinstance(logout_token, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise _token_refused(_LOGOUT_TOKEN_REFUSED, "the logout_token is not a string")
        allowed = await self._allowed_algorithms()
        if _jws_header_alg(logout_token) not in allowed:
            raise _token_refused(_LOGOUT_TOKEN_REFUSED, "the logout_token's alg is not allowed")
        try:
            verified = await self._id_token_keys.verify(logout_token, types=_LOGOUT_TOKEN_TYPES)
        except Exception as error:  # noqa: BLE001 - every failure is the one stable refusal
            cause = error.__cause__ if isinstance(error, OAuth2Error) else None
            refusal = _token_refused(
                _LOGOUT_TOKEN_REFUSED, str(cause) if cause is not None else str(error)
            )
            raise refusal from refusal.__cause__
        claims = verified.claims
        issuer = self._known_issuer()
        if issuer is None:
            raise _token_refused(
                _LOGOUT_TOKEN_REFUSED, "no issuer is known to check the token against"
            )
        problem = id_token_claims_problem(
            claims,
            issuers=[issuer],
            client_id=self._client_id,
            azp="ignore",
            leeway_seconds=DEFAULT_ID_TOKEN_CLOCK_TOLERANCE.total_seconds(),
            now=self._clock.now(),
        )
        if problem is not None:
            raise _token_refused(_LOGOUT_TOKEN_REFUSED, problem.message)
        events = claims.get("events")
        if not isinstance(events, dict) or _BACKCHANNEL_LOGOUT_EVENT not in events:
            raise _token_refused(
                _LOGOUT_TOKEN_REFUSED, "the events claim has no back-channel logout member"
            )
        if not isinstance(cast("dict[str, object]", events)[_BACKCHANNEL_LOGOUT_EVENT], dict):
            raise _token_refused(
                _LOGOUT_TOKEN_REFUSED, "the back-channel logout event is not an object"
            )
        if "nonce" in claims:
            raise _token_refused(_LOGOUT_TOKEN_REFUSED, "a logout_token carries no nonce")
        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            raise _token_refused(_LOGOUT_TOKEN_REFUSED, "the logout_token has no jti")
        named: dict[str, str] = {}
        for name in ("sub", "sid"):
            value = claims.get(name, ABSENT)
            if value is ABSENT:
                continue
            if not isinstance(value, str) or not value:
                raise _token_refused(
                    _LOGOUT_TOKEN_REFUSED, f"the {name} claim is not a non-empty string"
                )
            named[name] = value
        if not named:
            raise _token_refused(
                _LOGOUT_TOKEN_REFUSED, "the logout_token names neither sub nor sid"
            )
        sid = named.get("sid")
        if is_secret_placeholder(sid):
            raise _token_refused(_LOGOUT_TOKEN_REFUSED, "invalid session id")
        return LogoutTokenSubject(sub=named.get("sub"), sid=None if sid is None else Secret(sid))

    def decode_id_token(self, id_token: str, /) -> UserInfoClaims:
        """Return an ``id_token``'s claims without verifying anything.

        Use it only on an ``id_token`` this client already accepted from its
        own token endpoint, such as one held in a session: every token
        response is refused unless its ``id_token`` passes
        :meth:`verify_id_token`. For a token from any other source, call
        :meth:`verify_id_token` instead.

        Raises:
            ValueError: When ``id_token`` is not a JWT with a JSON object payload.

        """
        claims = decode_jwt_payload(id_token)
        if claims is None:
            raise ValueError("malformed id_token")
        return claims

    async def get_user(self) -> UserInfoClaims | None:
        """Return the user's claims: the ID token's, else UserInfo's; ``None`` when signed out."""
        return await self._resolve_user(quiet=False)

    async def _resolve_user(self, *, quiet: bool) -> UserInfoClaims | None:
        tokens = await self._token_storage.get()
        if tokens is None:
            return None
        if tokens.id_token is not None:
            return self.decode_id_token(tokens.id_token.expose())
        if "user_info" in self._endpoints:
            return await self._fetch_user_info(quiet=quiet)
        return None

    # Resource requests ------------------------------------------------------

    async def fetch(self, request: Request, /, *, limits: HttpLimits | None = None) -> Response:
        """Send ``request`` with the current access token.

        A DPoP-bound token goes as ``Authorization: DPoP`` with a proof for
        this request, and a ``401`` asking for a DPoP nonce is retried once
        with it. A ``401`` whose challenge says ``error="invalid_token"`` is
        retried once after a :meth:`refresh`; the first ``401`` is returned
        when the refresh fails. A request that already has an
        ``Authorization`` header, or a client with no stored token, is sent
        unchanged. The stored token is sent even when it has expired, so send
        only requests meant for the APIs it is for.

        Args:
            request: The request, with an absolute URL.
            limits: The deadline and body size; the client's ``timeout`` and
                the transport's default size by default.

        Raises:
            PrivateNetworkRefusedError: For a private host when the client refuses those.
            OAuth2Error: ``temporarily_unavailable`` when the request cannot
                be sent, ``server_error`` when it is refused or its response
                is too large.

        """
        stored = await self._token_storage.get()
        first = await self._fetch_with_token(request, limits, stored)
        if first.status != 401:
            return first
        scheme = stored.token_type if stored is not None else "Bearer"
        if not reports_challenge_error(
            first.header_values("www-authenticate"), scheme, "invalid_token"
        ):
            return first
        try:
            access_token = await self.refresh()
            refreshed = await self._token_storage.get() or TokenBundle(access_token=access_token)
        except Exception:  # noqa: BLE001 - the first answer stands when the refresh fails
            return first
        return await self._fetch_with_token(request, limits, refreshed)

    async def _fetch_with_token(
        self, request: Request, limits: HttpLimits | None, tokens: TokenBundle | None
    ) -> Response:
        self._assert_network_allowed(request.url)
        chosen = limits or HttpLimits(timeout=timedelta(seconds=self._timeout))
        what = "resource server"

        async def send(target: Request) -> Response:
            return await _http.send(
                self._http(),
                target,
                what,
                timeout=chosen.timeout.total_seconds(),
                max_response_bytes=chosen.max_response_bytes,
            )

        if tokens is None or request.header("authorization") is not None:
            return await send(request)

        async def authorized() -> Response:
            added = self._authorization_headers(tokens, request.method.upper(), request.url)
            names = {name for name, _ in added}
            headers = (*((n, v) for n, v in request.headers if n.lower() not in names), *added)
            response = await send(
                Request(method=request.method, url=request.url, headers=headers, body=request.body)
            )
            self._record_dpop_nonce(request.url, response)
            return response

        first = await authorized()
        if tokens.token_type != "DPoP" or not _asks_for_dpop_nonce(first):
            return first
        return await authorized()

    # Sign-out and session ---------------------------------------------------

    async def logout(self, *, return_to: str | None = None) -> LogoutRedirect:
        """Clear the session, revoke its refresh token (best effort), return the end-session URL.

        Storage that cannot be read skips the revocation or the
        ``id_token_hint`` rather than failing the sign-out.

        Args:
            return_to: Sent as ``post_logout_redirect_uri``.

        Raises:
            Exception: The error clearing the storage raised; nothing is emitted then.

        """
        self._session_version += 1
        version = self._session_version
        try:
            refresh_token = await self._read_refresh_token(report_transient=False)
        except Exception:  # noqa: BLE001 - an unreadable token is not revoked
            refresh_token = None
        try:
            stored = await self._token_storage.get()
            id_token = None if stored is None else stored.id_token
        except Exception:  # noqa: BLE001 - an unreadable bundle gives no hint
            id_token = None
        if version != self._session_version:
            return LogoutRedirect()
        try:
            await self._clear_session()
            self._emit(LoggedOutEvent("user"))
        finally:
            if refresh_token is not None:
                with contextlib.suppress(Exception):  # revocation is best effort
                    if await self._endpoint("revocation"):
                        await self.revoke(refresh_token, token_type_hint="refresh_token")  # noqa: S106
                    else:
                        logging.getLogger(__name__).warning(
                            "Sign-out skipped refresh token revocation: no revocation endpoint"
                        )
        try:
            end_session = await self._endpoint("end_session")
        except Exception:  # noqa: BLE001 - no end-session URL when discovery fails
            return LogoutRedirect()
        if not end_session:
            return LogoutRedirect()
        url = parse_url(end_session)
        assert url is not None
        params = URLSearchParams(url.search)
        if id_token is not None:
            params.set("id_token_hint", id_token.expose())
        if return_to:
            params.set("post_logout_redirect_uri", return_to)
        url.search = str(params)
        return LogoutRedirect(url.href)

    async def get_session(self) -> SessionState:
        """Return the current session; a storage error is emitted and reads as signed out."""
        return await self._session(quiet=False)

    async def _session(self, *, quiet: bool) -> SessionState:
        try:
            tokens = await self._token_storage.get()
            if tokens is None or tokens.access_token.is_empty:
                if await self._read_refresh_token(report_transient=False) is None:
                    return SIGNED_OUT
                return SessionState(is_authenticated=True, session_expires_in=0)
            expires_in: int | None = None
            if tokens.access_token_expires_at is not None:
                seconds = (tokens.access_token_expires_at - self._clock.now()).total_seconds()
                expires_in = math.floor(seconds + 0.5)
            if (
                expires_in is not None
                and expires_in <= 0
                and await self._read_refresh_token(report_transient=False) is None
            ):
                return SIGNED_OUT
            return SessionState(
                is_authenticated=True,
                user=await self._resolve_user(quiet=quiet),
                session_expires_in=None if expires_in is None else max(0, expires_in),
            )
        except Exception as error:  # noqa: BLE001 - reported as an event, read as signed out
            if not quiet:
                self._emit(ErrorEvent(error))
            return SIGNED_OUT

    async def renew_session(self) -> SessionState:
        """Refresh if possible, quietly, and return the session."""
        with contextlib.suppress(Exception):  # a failed renewal shows in the session
            await asyncio.shield(self._shared_refresh(report_transient=False))
        return await self._session(quiet=True)

    async def get_access_token(self) -> Secret:
        """Return the current access token, refreshing it within 30 seconds of expiry.

        Raises:
            OAuth2Error: ``invalid_grant`` when it cannot be refreshed.

        """
        return (await self._current_tokens(quiet=False)).access_token

    async def get_authorization_headers(
        self, url: str, /, *, method: str = "GET"
    ) -> dict[str, str]:
        """Return the headers authorizing ``method url``: ``Authorization``, and ``DPoP`` if bound.

        Raises:
            OAuth2Error: ``invalid_grant`` when the token cannot be refreshed.

        """
        tokens = await self._current_tokens(quiet=False)
        return dict(self._authorization_headers(tokens, method.upper(), url))

    async def _current_tokens(self, *, quiet: bool) -> TokenBundle:
        tokens = await self._token_storage.get()
        if tokens is not None and (
            tokens.access_token_expires_at is None
            or tokens.access_token_expires_at - _REFRESH_SKEW > self._clock.now()
        ):
            return tokens
        access_token = await asyncio.shield(self._shared_refresh(report_transient=not quiet))
        return await self._token_storage.get() or TokenBundle(access_token=access_token)

    def _authorization_headers(
        self, tokens: TokenBundle, method: str, url: str
    ) -> list[tuple[str, str]]:
        token = tokens.access_token.expose()
        if tokens.token_type != "DPoP":
            return [("authorization", f"Bearer {token}")]
        return [
            ("authorization", f"DPoP {token}"),
            ("dpop", self._dpop_proof(method, url, token)),
        ]

    def _dpop_proof(self, method: str, url: str, access_token: str | None = None) -> str:
        if not self._dpop:
            raise upstream(
                ServerError(
                    "the stored access token is DPoP-bound but this client has no `dpop` option"
                )
            )
        if self._dpop_key is None:
            self._dpop_key = generate_dpop_key()
        parsed = parse_url(url)
        nonce = None if parsed is None else self._dpop_nonces.get(parsed.origin)
        return create_dpop_proof(
            self._dpop_key,
            DpopProofClaims(method=method, url=url, access_token=access_token, nonce=nonce),
            clock=self._clock,
        )

    def _record_dpop_nonce(self, url: str, response: Response) -> None:
        nonce = response.header("dpop-nonce")
        if not self._dpop or not nonce:
            return
        parsed = parse_url(url)
        if parsed is None:
            return
        self._dpop_nonces.pop(parsed.origin, None)
        self._dpop_nonces[parsed.origin] = nonce
        while len(self._dpop_nonces) > _MAX_DPOP_NONCE_ORIGINS:
            self._dpop_nonces.popitem(last=False)

    # Requests to the token endpoint -----------------------------------------

    def _require_auth_request_storage(self) -> AuthRequestStorage:
        if self._auth_request_storage is None:
            raise TypeError(_MISSING_AUTH_REQUEST_STORAGE)
        return self._auth_request_storage

    def _require_refresh_token_storage(self) -> RefreshTokenStorage:
        if self._refresh_token_storage is None:
            raise TypeError(_MISSING_REFRESH_TOKEN_STORAGE)
        return self._refresh_token_storage

    def _apply_client_auth(self, headers: dict[str, str], body: URLSearchParams) -> None:
        secret = self._client_secret
        if secret is not None and self._posts_client_secret:
            body.set("client_id", self._client_id)
            body.set("client_secret", secret.expose())
        elif secret is not None:
            headers["authorization"] = encode_basic_auth(self._client_id, secret.expose())
            body.delete("client_id")
        elif not body.has("client_id"):
            body.set("client_id", self._client_id)

    async def _post_token(
        self, body: URLSearchParams, origin: str | None = None, original: Secret | None = None
    ) -> dict[str, object]:
        endpoint = await self._require_endpoint("token")
        headers = {"content-type": _FORM}
        self._apply_client_auth(headers, body)

        async def post() -> dict[str, object]:
            if self._dpop:
                headers["dpop"] = self._dpop_proof("POST", endpoint)
            return await self._post_form(endpoint, headers, body, "token endpoint")

        try:
            response = await post()
        except OAuth2Error as error:
            if not self._dpop or not _has_code(error, "use_dpop_nonce"):
                raise
            response = await post()
        _http.assert_token_response(response, "token endpoint")
        if "id_token" in response and not self._caller_verifies_id_tokens:
            await self._verify_id_token(response["id_token"], origin=origin, original=original)
        return response

    async def _post_form(
        self, endpoint: str, headers: dict[str, str], body: URLSearchParams, what: str
    ) -> dict[str, object]:
        response = await _http.send_guarded(
            self._http(),
            Request(
                method="POST",
                url=endpoint,
                headers=(("accept", _JSON), *headers.items()),
                body=str(body).encode("ascii"),
            ),
            what,
            timeout=self._timeout,
        )
        self._record_dpop_nonce(endpoint, response)
        return _http.receive_json(response, what)

    # Session storage --------------------------------------------------------

    async def _save_tokens(
        self, response: dict[str, object], version: int, *, preserve_refresh_token: bool = False
    ) -> TokenBundle:
        async with self._session_lock:
            if version != self._session_version:
                raise upstream(InvalidGrantError("session changed during token exchange"))
            bundle = _response_to_bundle(response, self._clock.now())
            await self._token_storage.set(bundle)
            refresh_token = _refresh_token_of(response)
            if refresh_token is not None:
                if self._refresh_token_storage is not None:
                    await self._refresh_token_storage.set(refresh_token)
            elif not preserve_refresh_token and self._refresh_token_storage is not None:
                await self._refresh_token_storage.clear()
            if version != self._session_version:
                raise upstream(InvalidGrantError("session changed during token exchange"))
            if not preserve_refresh_token:
                self._session_version += 1
            return bundle

    async def _clear_session(self) -> None:
        self._session_version += 1
        async with self._session_lock:
            await self._clear_stores()

    async def _clear_session_unless_replaced(
        self, presented: Secret, version: int
    ) -> tuple[bool, Secret | None]:
        async with self._session_lock:
            try:
                stored = await self._read_refresh_token(report_transient=False)
            except Exception:  # noqa: BLE001 - unreadable reads as no replacement
                stored = None
            if version != self._session_version:
                return True, None
            if stored is not None and not stored.equals(presented):
                return False, stored
            self._session_version += 1
            await self._clear_stores()
            return False, None

    async def _clear_stores(self) -> None:
        await self._token_storage.clear()
        if self._refresh_token_storage is not None:
            await self._refresh_token_storage.clear()
        if self._auth_request_storage is not None:
            await self._auth_request_storage.clear()


# Helpers ----------------------------------------------------------------------


def _check_timeout(value: timedelta, option: str) -> float:
    if not isinstance(value, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(f"{option} must be a timedelta")
    seconds = value.total_seconds()
    if not seconds > 0:
        raise ValueError(f"{option} must be positive")
    return seconds


def _client_secret_posted(method: object, secret: Secret | None) -> bool:
    if method is None:
        return False
    if method not in ("client_secret_basic", "client_secret_post"):
        raise ValueError(
            'token_endpoint_auth_method must be "client_secret_basic" or "client_secret_post", '
            f"not {method!r}"
        )
    if secret is None:
        raise ValueError(
            "token_endpoint_auth_method needs a `client_secret`: a public client sends only "
            "its client_id"
        )
    return method == "client_secret_post"


def _with_take(storage: AuthRequestStorage | None) -> AuthRequestStorage | None:
    if storage is not None and not callable(getattr(storage, "take", None)):
        raise TypeError(
            "auth_request_storage must implement take(state), which returns the record and "
            "removes it in one atomic step"
        )
    return storage


def _endpoint_map(endpoints: AuthorizationServerEndpoints) -> dict[EndpointName, str]:
    names: tuple[EndpointName, ...] = tuple(_METADATA_FIELDS)
    return {name: value for name in names if (value := getattr(endpoints, name)) is not None}


def _is_loopback_host(hostname: str) -> bool:
    return (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or hostname == "[::1]"
        or _LOOPBACK_V4.fullmatch(hostname) is not None
    )


def _unsafe_endpoint_reason(value: object, *, allow: bool) -> str | None:
    url = parse_url(value) if isinstance(value, str) else None
    if url is None:
        return "is not an absolute URL"
    if url.protocol == "https:":
        return None
    if url.protocol == "http:":
        if allow or _is_loopback_host(url.hostname):
            return None
        return (
            "must use https; plain http is accepted for a loopback host only, or on a private "
            "development or CI network with `allow_insecure_endpoints=True`"
        )
    return "must use https (or plain http where the client accepts it)"


def _assert_safe_configured_urls(
    issuer: str | None, endpoints: Mapping[EndpointName, str], *, allow: bool
) -> None:
    if issuer is not None and (reason := _unsafe_endpoint_reason(issuer, allow=allow)):
        raise ValueError(
            f"issuer {issuer!r} {reason}. The client fetches its discovery document, which "
            "names every endpoint, from the issuer."
        )
    for name, value in endpoints.items():
        if reason := _unsafe_endpoint_reason(value, allow=allow):
            raise ValueError(
                f"endpoints.{name} {value!r} {reason}. The client sends credentials to its "
                "endpoints and navigates the browser to two of them."
            )


def _assert_safe_discovered_endpoints(metadata: object, *, allow: bool) -> None:
    document = cast("Mapping[str, object]", metadata)
    for member in _METADATA_FIELDS.values():
        value = document.get(member)
        if value is None or value == "":
            continue
        if reason := _unsafe_endpoint_reason(value, allow=allow):
            shown = (
                _http.sanitize_provider_text(value) if isinstance(value, str) else "a non-string"
            )
            raise upstream(
                ServerError(
                    f'the discovery document\'s {member} "{shown}" {reason}. None of the '
                    "document was adopted."
                )
            )


def _assert_issuer(document: Mapping[str, object], issuer: str) -> None:
    reported = document.get("issuer")
    if not isinstance(reported, str) or not reported:
        raise upstream(ServerError("the discovery document reported no `issuer` (RFC 8414 §3.3)"))
    if reported.removesuffix("/") != issuer.removesuffix("/"):
        raise upstream(
            ServerError(
                "the discovery document reported issuer "
                f'"{_http.sanitize_provider_text(reported)}" '
                f'but was fetched from "{issuer}" (RFC 8414 §3.3); refusing metadata that names '
                "another provider's endpoints"
            )
        )


def _assert_no_client_owned_authorize_params(params: Mapping[str, str] | None, option: str) -> None:
    for name in params or {}:
        refusal = authorize_param_name_refusal(name)
        if refusal == "malformed":
            raise ValueError(
                f"{option} may not use {name!r} as an authorize-parameter name: a name is "
                "letters, digits, `_` and `-` only. An authorization server may fold a dot, a "
                "space or a bracket onto `_`, or trim padding, and read the name as one the "
                "client owns."
            )
        if refusal == "owned":
            raise ValueError(
                f"{option} may not set the authorize parameter {name!r}. The client owns "
                f"{', '.join(CLIENT_OWNED_AUTHORIZE_PARAMS)}: it mints or derives them for each "
                "sign-in, and a value supplied beside them could redirect the authorization "
                "code, break the PKCE binding or replace the state the callback is matched on. "
                "Use the `scope` and `redirect_uri` options for those two."
            )


def _with_origin(url: str, origin: str) -> str:
    parsed = parse_url(url)
    assert parsed is not None
    moved = parse_url(f"{parsed.pathname}{parsed.search}{parsed.hash}", origin)
    if moved is None:
        raise ValueError(f"{origin!r} is not an origin a URL can move to")
    return moved.href


_ID_TOKEN_REFUSED: Final = (
    "the authorization server returned an id_token that did not verify "
    "(OpenID Connect Core 1.0 §3.1.3.7)"
)
_LOGOUT_TOKEN_REFUSED: Final = (
    "the logout_token did not verify (OpenID Connect Back-Channel Logout 1.0 §2.6)"
)
_BACKCHANNEL_LOGOUT_EVENT: Final = "http://schemas.openid.net/event/backchannel-logout"
_LOGOUT_TOKEN_TYPES: Final = ("jwt", "application/jwt", "logout+jwt", "application/logout+jwt")


@dataclass(frozen=True, slots=True, kw_only=True)
class LogoutTokenSubject:
    """Who a verified back-channel ``logout_token`` says to sign out; at least one is set.

    Attributes:
        sub: The ``sub`` claim: every session of this subject when no ``sid``.
        sid: The ``sid`` claim: only the session with this provider session id.

    """

    sub: str | None = None
    sid: Secret | None = None

    def __post_init__(self) -> None:
        """Require a wrapped session id.

        Raises:
            TypeError: When ``sid`` is set without a ``Secret``.

        """
        sid = cast("object", self.sid)
        if sid is not None and not isinstance(sid, Secret):
            raise TypeError("LogoutTokenSubject.sid must be a Secret")


def _token_refused(message: str, detail: str) -> OAuth2Error:
    """A refused ID or logout token: one stable message, the reason as the cause."""
    return upstream(ServerError(message, cause=_TokenRefusal(detail)))


class _TokenRefusal(Exception):  # noqa: N818 - a reason, never raised
    """Why an ID or logout token was refused."""


def _jws_header_alg(token: str) -> str | None:
    header = token.split(".", 1)[0]
    try:
        parsed = _json.loads(decode_base64url(header).decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    alg = cast("dict[str, object]", parsed).get("alg") if isinstance(parsed, dict) else None
    return alg if isinstance(alg, str) else None


def _assert_id_token_settings(
    *,
    issuer: str | None,
    endpoints: AuthorizationServerEndpoints | None,
    expected_issuer: str | None,
    id_token_keys: Mapping[str, object] | None,
    id_token_algorithms: Sequence[str] | None,
) -> None:
    """Refuse ID token settings that would leave a token unverifiable."""
    jwks = None if endpoints is None else endpoints.jwks
    if issuer is not None and expected_issuer is not None:
        raise TypeError(
            "pass `expected_issuer` only with `endpoints`; with `issuer` the discovered issuer "
            "is checked"
        )
    if id_token_keys is not None and jwks is not None:
        raise TypeError("pass either `endpoints.jwks` or `id_token_keys`, not both")
    if expected_issuer is not None and (
        not isinstance(expected_issuer, str) or not expected_issuer  # pyright: ignore[reportUnnecessaryIsInstance]
    ):
        raise ValueError("expected_issuer must be a non-empty issuer identifier")
    if isinstance(id_token_algorithms, str):
        raise TypeError("id_token_algorithms is a sequence of algorithm names, not one string")
    problem = id_token_algorithms_problem(id_token_algorithms or ())
    if problem is not None:
        raise ValueError(f"id_token_algorithms: {problem}")
    if (
        issuer is None
        and expected_issuer is None
        and (id_token_keys is not None or jwks is not None)
    ):
        raise ValueError(
            "an ID token key source without `issuer` needs `expected_issuer`, the issuer an "
            "ID token's `iss` must equal"
        )
    if id_token_algorithms is not None and len(id_token_algorithms) == 0:
        raise ValueError("id_token_algorithms must name at least one algorithm")
    if endpoints is not None and (
        endpoints.authorization is not None or endpoints.device_authorization is not None
    ):
        if jwks is None and id_token_keys is None:
            raise ValueError(
                "endpoints with `authorization` or `device_authorization` return ID tokens, "
                "which must be verified: set `endpoints.jwks` (the issuer's jwks_uri) or "
                "`id_token_keys`"
            )
        if expected_issuer is None:
            raise ValueError(
                "endpoints with `authorization` or `device_authorization` need "
                "`expected_issuer`, the issuer an ID token's `iss` must equal"
            )


def _issuer_at_origin(issuer: str, origin: str) -> str:
    target = parse_url(origin)
    source = parse_url(issuer)
    if target is None or source is None:
        raise ValueError("the issuer and the origin must be absolute URLs")
    return f"{target.origin}{issuer[len(source.origin) :]}"


def _in_app_return_to(value: str | None) -> str | None:
    return None if value is None else safe_return_to(value)


def _callback_pairs(params: CallbackParams) -> list[tuple[str, str]]:
    if isinstance(params, str):
        if _URL_LIKE.match(params):
            raise TypeError(
                "pass the callback's query string or its (name, value) pairs, not its URL"
            )
        return list(URLSearchParams(params).items())
    if isinstance(params, Mapping):
        raise TypeError(
            "pass the callback's query string or its (name, value) pairs; a mapping loses "
            "repeated parameters such as a second `iss`"
        )
    pairs = list(params)
    for pair in pairs:
        if (
            not isinstance(pair, tuple)  # pyright: ignore[reportUnnecessaryIsInstance]
            or len(pair) != 2
            or not all(isinstance(part, str) for part in pair)  # pyright: ignore[reportUnnecessaryIsInstance]
        ):
            raise TypeError("callback parameters must be (name, value) string pairs")
    return pairs


def _first(pairs: list[tuple[str, str]], name: str) -> str | None:
    return next((value for key, value in pairs if key == name), None)


def _authorization_response_error(code: str, pairs: list[tuple[str, str]]) -> OAuth2Error:
    description = _first(pairs, "error_description")
    if description is not None:
        return _http.build_reported_error(code, description, _first(pairs, "error_uri"))
    error = _http.build_reported_error(code, None, _first(pairs, "error_uri"))
    return upstream(OAuth2Error("authorization error", code=error.code, error_uri=error.error_uri))


def _has_code(error: BaseException, code: str) -> bool:
    return isinstance(error, OAuth2Error) and str(error.code) == code


def _asks_for_dpop_nonce(response: Response) -> bool:
    return (
        response.status == 401
        and response.header("dpop-nonce") is not None
        and reports_challenge_error(
            response.header_values("www-authenticate"), "DPoP", "use_dpop_nonce"
        )
    )


def _refresh_token_of(response: Mapping[str, object]) -> Secret | None:
    value = response.get("refresh_token")
    return Secret(value) if isinstance(value, str) and value else None


def _response_to_bundle(response: Mapping[str, object], now: datetime) -> TokenBundle:
    token_type = response.get("token_type")
    expires_at = _expires_at(response.get("expires_in"), now)
    scope = response.get("scope")
    id_token = response.get("id_token")
    return TokenBundle(
        access_token=Secret(cast("str", response["access_token"])),
        token_type="DPoP"
        if isinstance(token_type, str) and token_type.isascii() and token_type.lower() == "dpop"
        else "Bearer",
        access_token_expires_at=expires_at,
        scope=scope if isinstance(scope, str) else None,
        id_token=Secret(id_token) if isinstance(id_token, str) else None,
    )


_URL_LIKE: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://|/")


def _expires_at(expires_in: object, now: datetime) -> datetime | None:
    """When a token expires; ``None`` for no ``expires_in`` or an overflow. Zero is now."""
    if not isinstance(expires_in, int) or isinstance(expires_in, bool) or expires_in < 0:
        return None
    try:
        return now + timedelta(seconds=expires_in)
    except OverflowError:
        return None

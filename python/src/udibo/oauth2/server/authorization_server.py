"""The OAuth 2.0 authorization server: authorize, token, revocation, introspection, metadata.

Ported from ``typescript/src/server/authorization-server.ts``, OpenID Connect
(ID tokens, JWKS, UserInfo and RP-initiated end session) included.
"""

from __future__ import annotations

import inspect
import logging
import math
import re
from collections.abc import Awaitable, Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any, Final, Generic, Protocol, TypedDict, cast

from ada_url import URLSearchParams
from typing_extensions import TypeVar

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2._crypto.jose import sign_jwt, verify_jwt
from udibo.oauth2._url import URL, parse_url
from udibo.oauth2.asgi import Receive, Send
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_seconds, is_past
from udibo.oauth2.defaults import (
    DEFAULT_DISCOVERY_CACHE_CONTROL,
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    DEFAULT_MAX_TOKEN_BODY_BYTES,
    DEFAULT_REALM,
    DEFAULT_RESOURCE_SERVER_CLOCK_SKEW,
)
from udibo.oauth2.endpoints import ENDPOINTS, Endpoint
from udibo.oauth2.errors import (
    AccessDeniedError,
    ConsentRequiredError,
    InvalidClientError,
    InvalidDpopProofError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    InvalidTargetError,
    InvalidTokenError,
    LoginRequiredError,
    OAuth2Error,
    RequestNotSupportedError,
    RequestUriNotSupportedError,
    ServerError,
    UnauthorizedClientError,
    UnsupportedGrantTypeError,
    UnsupportedResponseTypeError,
    is_local_oauth2_error,
    to_oauth2_error,
    with_headers,
)
from udibo.oauth2.grant_types import BUILT_IN_GRANT_TYPES, GrantType, is_grant_type
from udibo.oauth2.http import HeadersInput, Request, Response, normalize_headers
from udibo.oauth2.models import (
    ActorClaim,
    AuthenticationContext,
    AuthenticationRequest,
    AuthorizationServerMetadata,
    AuthorizeParameters,
    Client,
    ClientT,
    DeviceAuthorization,
    DeviceAuthorizationResponse,
    IntrospectionResponse,
    RefreshToken,
    Token,
    TokenConfirmation,
    TokenResponse,
    User,
    UserT,
)
from udibo.oauth2.pkce import validate_code_challenge
from udibo.oauth2.scope import Scope, ScopePredicate
from udibo.oauth2.secret import is_secret_placeholder
from udibo.oauth2.server._asgi_routes import AuthorizationServerApp
from udibo.oauth2.server._claims import actor_json, check_clock_skew, copy_actor, resolve
from udibo.oauth2.server._endpoint import (
    NO_STORE,
    fixed_answer,
    json_response,
    oauth2_error_response,
)
from udibo.oauth2.server._fetch import check_max_bytes
from udibo.oauth2.server._form import Form
from udibo.oauth2.server._resource_indicator import resource_indicator_of
from udibo.oauth2.server._signing import client_signing_key, signing_algorithms_of
from udibo.oauth2.server._token_budget import (
    assert_token_within_budget,
    check_token_budget,
    format_bytes,
)
from udibo.oauth2.server.authentication_request import (
    DEFAULT_PROMPT_VALUES_SUPPORTED,
    AuthenticationOutcome,
    authentication_shortfall,
    check_supported_values,
    parse_authentication_request,
)
from udibo.oauth2.server.authorization_services import AuthorizationServerServices
from udibo.oauth2.server.client_authentication import (
    AuthenticatedClient,
    authenticate_request_client,
)
from udibo.oauth2.server.dpop import (
    DPOP_SIGNING_ALGORITHMS,
    DpopOptions,
    DpopProofTarget,
    verify_dpop_proof,
)
from udibo.oauth2.server.grants.authorization_code import AuthorizationCodeGrant
from udibo.oauth2.server.grants.grant import (
    Grant,
    TokenRequest,
    TokenRequestBinding,
    parse_scope,
    subject_of,
)
from udibo.oauth2.server.redirect_uri import (
    IsPublicSuffix,
    is_redirect_uri_pattern,
    match_redirect_uri,
)
from udibo.oauth2.server.resource_server import (
    ErrorFormat,
    ResourceServer,
    ResourceServerContext,
    ResourceServerServices,
)
from udibo.oauth2.server.services import ResourcePolicyContext, TokenStore, TokenTypeHint
from udibo.oauth2.server.signing_keys import DEFAULT_MAX_ID_TOKEN_BYTES, SigningKeyProvider

__all__ = [
    "AuthenticateUser",
    "AuthenticatedUser",
    "AuthorizationServer",
    "AuthorizationServerContext",
    "AuthorizationServerGrants",
    "AuthorizeAuthenticationRequest",
    "ConsentDecision",
    "DeviceAuthorizationInitiator",
    "EndSession",
    "EndSessionContext",
    "EndSessionResult",
    "HandleConsent",
    "OidcUserClaims",
    "ResolvedEndpoints",
    "RotatedOutRevocationEvent",
]

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")
_FORM_CONTENT_TYPE: Final = re.compile(
    r"\s*application/x-www-form-urlencoded\s*(?:;|$)", re.IGNORECASE | re.ASCII
)
_BODY_FRAMING_HEADERS: Final = frozenset(
    {"content-type", "content-length", "transfer-encoding", "content-encoding"}
)
_SINGLE_VALUED_AUTHORIZE_PARAMETERS: Final = (
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "nonce",
)
_SLOT_GRANT_TYPES: Final = {
    "authorization_code": GrantType.AUTHORIZATION_CODE,
    "device_code": GrantType.DEVICE_CODE,
    "refresh_token": GrantType.REFRESH_TOKEN,
    "client_credentials": GrantType.CLIENT_CREDENTIALS,
    "password": GrantType.PASSWORD,
    "token_exchange": GrantType.TOKEN_EXCHANGE,
}
_TOKEN_AUTH_METHODS: Final = ("client_secret_basic", "client_secret_post", "none")
_VERIFIER_SYNTAX: Final = (
    "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~"
)

# The advertised endpoints: key, context attribute, and whether it is OpenID Connect.
_ADVERTISED: Final = (
    (Endpoint.AUTHORIZATION, "authorization_endpoint", False),
    (Endpoint.TOKEN, "token_endpoint", False),
    (Endpoint.REVOCATION, "revocation_endpoint", False),
    (Endpoint.INTROSPECTION, "introspection_endpoint", False),
    (Endpoint.DEVICE_AUTHORIZATION, "device_authorization_endpoint", False),
    (Endpoint.JWKS, "jwks_endpoint", True),
    (Endpoint.USERINFO, "userinfo_endpoint", True),
    (Endpoint.END_SESSION, "end_session_endpoint", True),
)


class DeviceAuthorizationInitiator(Protocol[ClientT, UserT]):
    """What the device authorization endpoint asks of the device code grant."""

    @property
    def grant_type(self) -> str:
        """The device code grant type."""
        ...

    async def initiate_device_authorization(
        self,
        client: ClientT,
        services: AuthorizationServerServices[ClientT, UserT],
        scope: Scope | None,
        /,
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Start a device authorization for ``client``."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationServerGrants(Generic[ClientT, UserT]):
    """The grants the token endpoint serves, one per slot, plus extension grants.

    Each slot serves its own grant type; an extension grant (``extra``) uses
    a grant type of its own.
    """

    authorization_code: AuthorizationCodeGrant[ClientT, UserT] | None = None
    """Serves ``authorization_code``."""
    device_code: Grant[ClientT, Any] | None = None
    """A ``DeviceAuthorizationGrant``, or a grant that is also a ``DeviceAuthorizationInitiator``
    (checked when the server is built)."""
    refresh_token: Grant[ClientT, Any] | None = None
    """Serves ``refresh_token``, usually a ``RefreshTokenGrant``."""
    client_credentials: Grant[ClientT, Any] | None = None
    """Serves ``client_credentials``."""
    password: Grant[ClientT, Any] | None = None
    """Serves ``password``."""
    token_exchange: Grant[ClientT, Any] | None = None
    """Serves token exchange (RFC 8693)."""
    extra: tuple[Grant[ClientT, Any], ...] = ()
    """Extension grants, each with a grant type of its own."""

    def __post_init__(self) -> None:
        """Copy ``extra`` to a tuple."""
        object.__setattr__(self, "extra", tuple(self.extra))


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AuthorizationServerContext(Generic[ClientT, UserT]):
    """The services, issuer and endpoint URLs for one request.

    Each ``*_endpoint`` left unset is the issuer plus the endpoint's default path.
    """

    services: AuthorizationServerServices[ClientT, UserT]
    """The services the request runs against."""
    issuer: str | None = None
    """The issuer identifier; ``None`` uses the server's own."""
    scopes_supported: tuple[str, ...] | None = None
    """Scopes advertised in metadata; ``None`` uses the server's own."""
    claims_supported: tuple[str, ...] | None = None
    """Claims advertised in metadata; ``None`` uses the server's own."""
    authorization_endpoint: str | None = None
    """The authorization endpoint URL."""
    token_endpoint: str | None = None
    """The token endpoint URL."""
    revocation_endpoint: str | None = None
    """The revocation endpoint URL (RFC 7009)."""
    introspection_endpoint: str | None = None
    """The introspection endpoint URL (RFC 7662)."""
    device_authorization_endpoint: str | None = None
    """The device authorization endpoint URL (RFC 8628)."""
    verification_uri: str | None = None
    """Where the user enters a device's user code (RFC 8628)."""
    jwks_endpoint: str | None = None
    """The JWKS URL."""
    userinfo_endpoint: str | None = None
    """The OpenID Connect UserInfo endpoint URL."""
    end_session_endpoint: str | None = None
    """The OpenID Connect end-session endpoint URL."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ResolvedEndpoints:
    """The absolute URL of each endpoint for a request, where one is known."""

    authorization: str | None = None
    """Authorization endpoint URL, if resolved."""
    token: str | None = None
    """Token endpoint URL, if resolved."""
    revocation: str | None = None
    """Token revocation endpoint URL, if resolved."""
    introspection: str | None = None
    """Token introspection endpoint URL, if resolved."""
    device_authorization: str | None = None
    """Device authorization endpoint URL, if resolved."""
    jwks: str | None = None
    """JWKS endpoint URL, if resolved."""
    userinfo: str | None = None
    """OIDC UserInfo endpoint URL, if resolved."""
    end_session: str | None = None
    """OIDC RP-Initiated Logout end-session endpoint URL, if resolved."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RotatedOutRevocationEvent(Generic[ClientT, UserT]):
    """A rotated-out refresh token presented for revocation revoked its family."""

    family_id: str
    """The rotation family the presented token belonged to."""
    client: ClientT
    """The client the presented token was issued to, which authenticated."""
    user: UserT | None
    """The user the presented token was issued for, if any."""
    family_revoked: bool
    """Whether ``TokenStore.revoke_family`` revoked anything."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizeAuthenticationRequest(AuthenticationRequest, Generic[ClientT]):
    """What an authorization request asks of the user's sign-in, and for whom."""

    client: ClientT
    """The client asking."""
    redirect_uri: str
    """The redirect URI the response goes to."""
    requested_scope: Scope | None = None
    """The scope the client asked for, ``None`` when it asked for none."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticatedUser(Generic[UserT]):
    """The signed-in user ``authenticate_user`` returns.

    Attributes:
        user: The user.
        authorized_scope: The scope the user already consented to; consent
            is asked for whenever the code's scope goes beyond it.
        authentication_context: When and how the user authenticated.
        reauthenticated: Whether the user signed in again for this request
            (``prompt=login`` and ``max_age=0`` need it).
        actor: The party acting for the user, if any.

    """

    user: UserT
    authorized_scope: Scope | None = None
    authentication_context: AuthenticationContext | None = None
    reauthenticated: bool = False
    actor: ActorClaim | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class ConsentDecision:
    """The user's consent: approved or not, and the scope they approved."""

    approved: bool
    """Whether the user approved."""
    scope: Scope | None = None
    """The scope the user approved; ``None`` keeps the requested scope."""


_UserT_contra = TypeVar("_UserT_contra", bound=User, contravariant=True, default=User)


class AuthenticateUser(Protocol[ClientT, UserT]):
    """Signs the user in: the user, a response (such as a login page), or ``None`` to deny.

    Read session or framework state from ``request.extensions`` (``"asgi.scope"``
    under ASGI).
    """

    def __call__(
        self,
        request: Request,
        authentication: AuthorizeAuthenticationRequest[ClientT],
        /,
    ) -> Awaitable[AuthenticatedUser[UserT] | Response | None]:
        """Sign the user in for ``authentication``."""
        ...


class HandleConsent(Protocol[ClientT, _UserT_contra]):
    """Asks for consent: ``(client, scope, user, authentication)`` to a decision or a page."""

    def __call__(
        self,
        client: ClientT,
        scope: Scope | None,
        user: _UserT_contra,
        authentication: AuthorizeAuthenticationRequest[ClientT],
        /,
    ) -> Awaitable[ConsentDecision | Response]:
        """Decide on consent, or answer a consent page."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class EndSessionContext(Generic[ClientT]):
    """What :meth:`AuthorizationServer.handle_end_session_request` tells the app.

    Attributes:
        request: The end-session request.
        client: The registered client named by ``client_id`` or the ID token
            hint's audience; ``None`` when there is none or it is unknown.
        subject: The ``sub`` of a valid ``id_token_hint`` this server
            signed (expired hints count); ``None`` otherwise.
        logout_hint: The ``logout_hint`` parameter, unverified.

    """

    request: Request
    client: ClientT | None
    subject: str | None
    logout_hint: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class EndSessionResult:
    """What an :class:`EndSession` function may ask the server to do afterwards.

    Attributes:
        refused: Do not redirect to the ``post_logout_redirect_uri``, and
            drop ``headers``; ``fallback`` still applies.
        headers: Extra response headers, such as ``Set-Cookie`` clearing
            the session: pairs or a mapping, kept as lowercase pairs.
        fallback: Where to redirect when no registered
            ``post_logout_redirect_uri`` applies; a 204 answers otherwise.
            The server does not validate it, so it must come from the app's
            configuration, never from request data.

    Raises:
        TypeError: When a header name or value is not a ``str``.
        ValueError: When a header name or value is not valid HTTP.

    """

    refused: bool = False
    headers: HeadersInput = ()
    fallback: str | None = None

    def __post_init__(self) -> None:
        """Normalize the headers into lowercase pairs so the result stays immutable."""
        object.__setattr__(self, "headers", normalize_headers(self.headers))


class EndSession(Protocol[ClientT]):
    """Ends the user's session for RP-initiated logout: plain or coroutine function."""

    def __call__(
        self, context: EndSessionContext[ClientT], /
    ) -> EndSessionResult | None | Awaitable[EndSessionResult | None]:
        """End the session ``context`` describes."""
        ...


class OidcUserClaims(Protocol[_UserT_contra]):
    """Extra OpenID Connect claims for the ID token and UserInfo: plain or coroutine function.

    ``sub`` always comes from the user.
    """

    def __call__(
        self,
        user: _UserT_contra,
        scope: Scope | None,
        authentication_context: AuthenticationContext | None,
        /,
    ) -> Mapping[str, object] | Awaitable[Mapping[str, object]]:
        """The claims to release for ``user`` under ``scope``."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class _UserInfoContext(ResourceServerContext[ClientT, UserT]):
    userinfo_url: str | None = None


_T = TypeVar("_T")


class _Once(Generic[_T]):
    """Awaits a coroutine function at most once, on first use, and replays its outcome."""

    __slots__ = ("_error", "_factory", "_ran", "_value")

    def __init__(self, factory: Callable[[], Awaitable[_T]]) -> None:
        self._factory = factory
        self._ran = False
        self._value: _T | None = None
        self._error: Exception | None = None

    async def __call__(self) -> _T:
        if not self._ran:
            self._ran = True
            try:
                self._value = await self._factory()
            except Exception as error:  # noqa: BLE001 - replayed to every caller
                self._error = error
        if self._error is not None:
            raise self._error
        return cast("_T", self._value)


@dataclass(frozen=True, slots=True, kw_only=True)
class _EndSessionParameters:
    client_id: str | None
    subject: str | None
    post_logout_redirect_uri: str | None
    state: str | None
    logout_hint: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class _IdTokenHint:
    subject: str | None
    audiences: tuple[str, ...]


class _CodeBinding(TypedDict, total=False):
    dpop_jkt: str


@dataclass(slots=True)
class _RedirectTarget:
    url: URL | None = None
    issuer: str | None = None


@dataclass(frozen=True, slots=True)
class _ResolvedToken:
    token_type: TokenTypeHint
    token: Token[Any, Any]


@dataclass(frozen=True, slots=True)
class _Begun(Generic[ClientT, UserT]):
    context: AuthorizationServerContext[ClientT, UserT]
    body: Form
    client: AuthenticatedClient[ClientT]
    grant: Grant[ClientT, Any] | None


async def _maybe_await(value: object) -> object:
    return await value if inspect.isawaitable(value) else value


def _authorization_response_redirect(url: URL, issuer: str | None) -> Response:
    if issuer:
        _set_query(url, "iss", issuer)
    return Response(status=302, headers=(("location", url.href), ("cache-control", "no-store")))


def _round_seconds(value: float) -> int:
    return math.floor(value + 0.5)


class AuthorizationServer(Generic[ClientT, UserT]):
    """An OAuth 2.0 authorization server.

    Give it ``services`` (and ``issuer`` and endpoint URLs) for one server, or
    ``resolve`` to pick them per request; giving both is refused. Its
    ``handle_*`` methods take a :class:`~udibo.oauth2.http.Request` and return
    a :class:`~udibo.oauth2.http.Response`; an adapter routes requests to them.

    Example:
        >>> import asyncio, json
        >>> from udibo.oauth2 import Client, User
        >>> from udibo.oauth2.http import Request
        >>> from udibo.oauth2.server import (
        ...     AuthorizationServer, AuthorizationServerGrants, AuthorizationServerServices,
        ...     ClientCredentialsGrant, default_token_policy, opaque_token_generator,
        ... )
        >>> from udibo.oauth2.testing import (
        ...     MemoryClientService, MemoryTokenStore, MemoryUserService,
        ... )
        >>> users = MemoryUserService[User]()
        >>> clients = MemoryClientService[Client, User](user_service=users)
        >>> server = AuthorizationServer[Client, User](
        ...     issuer="https://auth.example.com",
        ...     services=AuthorizationServerServices(
        ...         client_service=clients,
        ...         token_service=MemoryTokenStore(client_service=clients, user_service=users),
        ...         token_policy=default_token_policy(),
        ...         token_generator=opaque_token_generator(),
        ...     ),
        ...     grants=AuthorizationServerGrants(client_credentials=ClientCredentialsGrant()),
        ... )
        >>> metadata_url = "https://auth.example.com/.well-known/oauth-authorization-server"
        >>> response = asyncio.run(
        ...     server.handle_metadata_request(Request(method="GET", url=metadata_url))
        ... )
        >>> json.loads(response.body)["grant_types_supported"]
        ['client_credentials']

    """

    def __init__(
        self,
        *,
        grants: AuthorizationServerGrants[ClientT, UserT],
        services: AuthorizationServerServices[ClientT, UserT] | None = None,
        resolve: Callable[
            [Request],
            AuthorizationServerContext[ClientT, UserT]
            | Awaitable[AuthorizationServerContext[ClientT, UserT]],
        ]
        | None = None,
        issuer: str | None = None,
        authorization_endpoint: str | None = None,
        token_endpoint: str | None = None,
        revocation_endpoint: str | None = None,
        introspection_endpoint: str | None = None,
        device_authorization_endpoint: str | None = None,
        verification_uri: str | None = None,
        jwks_endpoint: str | None = None,
        userinfo_endpoint: str | None = None,
        end_session_endpoint: str | None = None,
        scopes_supported: Sequence[str] | None = None,
        claims_supported: Sequence[str] | None = None,
        discovery_cache_control: str = DEFAULT_DISCOVERY_CACHE_CONTROL,
        signing_keys: SigningKeyProvider | None = None,
        max_id_token_bytes: int | float = DEFAULT_MAX_ID_TOKEN_BYTES,
        require_oidc: bool = False,
        end_session: EndSession[ClientT] | None = None,
        user_claims: OidcUserClaims[UserT] | None = None,
        acr_values_supported: Sequence[str] | None = None,
        introspection_claims: Callable[
            [Token[ClientT, UserT]], Mapping[str, object] | Awaitable[Mapping[str, object]]
        ]
        | None = None,
        can_introspect_token: Callable[
            [ClientT, Token[ClientT, UserT], TokenTypeHint], bool | Awaitable[bool]
        ]
        | None = None,
        on_rotated_out_revocation: Callable[
            [RotatedOutRevocationEvent[ClientT, UserT]], Awaitable[None] | None
        ]
        | None = None,
        is_public_suffix: IsPublicSuffix | None = None,
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
        prompt_values_supported: Sequence[str] = DEFAULT_PROMPT_VALUES_SUPPORTED,
        dpop: DpopOptions | None = None,
        realm: str = DEFAULT_REALM,
        clock_skew: timedelta = DEFAULT_RESOURCE_SERVER_CLOCK_SKEW,
        clock: Clock = SYSTEM_CLOCK,
        max_token_body_bytes: int = DEFAULT_MAX_TOKEN_BODY_BYTES,
        error_format: ErrorFormat = "oauth2",
        scope_satisfies: ScopePredicate | None = None,
        throw_on_error: bool = False,
    ) -> None:
        """Create an authorization server.

        Args:
            grants: The grants the token endpoint serves.
            services: The services, for a server with one configuration.
            resolve: Returns the context (services, issuer, endpoints) for a
                request, in place of ``services`` and the static options; a
                plain or coroutine function.
            issuer: The issuer identifier, beside ``services``; metadata
                needs it, and endpoint URLs default to it plus their paths.
            authorization_endpoint: The authorize endpoint's URL.
            token_endpoint: The token endpoint's URL; DPoP proofs name it.
            revocation_endpoint: The revocation endpoint's URL.
            introspection_endpoint: The introspection endpoint's URL.
            device_authorization_endpoint: The device authorization endpoint's URL.
            verification_uri: Where users enter a device's user code.
            jwks_endpoint: The JWKS URL (OpenID Connect).
            userinfo_endpoint: The UserInfo URL (OpenID Connect).
            end_session_endpoint: The end-session URL (OpenID Connect).
            scopes_supported: The scope vocabulary; any other scope is refused.
            claims_supported: Advertised in metadata.
            discovery_cache_control: The metadata response's ``Cache-Control``.
            signing_keys: Turns OpenID Connect on: ``id_token`` issuance for
                the ``openid`` scope, ``/jwks``, ``/userinfo`` and the
                ``openid-configuration`` document.
            max_id_token_bytes: The largest ID token issued (``math.inf``
                turns the check off); a larger one is a ``ServerError``, or
                left out of a refresh response and logged.
            require_oidc: Refuse to construct without ``signing_keys``, so a
                deployment missing its key fails at boot.
            end_session: Ends the app's session for RP-initiated logout; the
                end-session endpoint answers 404 without it.
            user_claims: Extra claims for the ID token and UserInfo, such as
                ``name`` or ``email``; release only what the scope allows.
            acr_values_supported: Advertised in OpenID Connect metadata.
            introspection_claims: Extension members for an active token's
                introspection response; registered members win.
            can_introspect_token: Whether an authenticated client may see a
                token's details; only ``True`` lets it.
            on_rotated_out_revocation: Told when revoking a rotated-out
                refresh token revoked its family; failures are logged.
            is_public_suffix: Enables wildcard redirect URI patterns.
            max_body_bytes: The largest form body read.
            prompt_values_supported: The ``prompt`` values accepted.
            dpop: Bind tokens to DPoP keys (RFC 9449) with these options.
            realm: The ``realm`` of ``WWW-Authenticate`` challenges.
            clock_skew: Leeway for the resource server's token expiry checks.
            clock: The clock every expiry is judged on.
            max_token_body_bytes: The resource server's form body cap.
            error_format: The resource server's error body format.
            scope_satisfies: The resource server's scope hierarchy predicate.
            throw_on_error: Raise endpoint errors instead of answering them.

        Raises:
            ValueError: For both or neither of ``services`` and ``resolve``,
                static options beside ``resolve``, grants in the wrong slot or
                sharing a grant type, ``require_oidc`` without
                ``signing_keys``, or an option out of range.
            TypeError: For services that lack what a grant needs.

        """
        statics: dict[str, Any] = {
            "issuer": issuer,
            "authorization_endpoint": authorization_endpoint,
            "token_endpoint": token_endpoint,
            "revocation_endpoint": revocation_endpoint,
            "introspection_endpoint": introspection_endpoint,
            "device_authorization_endpoint": device_authorization_endpoint,
            "verification_uri": verification_uri,
            "jwks_endpoint": jwks_endpoint,
            "userinfo_endpoint": userinfo_endpoint,
            "end_session_endpoint": end_session_endpoint,
        }
        given = [name for name, value in statics.items() if value is not None]
        if resolve is not None and services is not None:
            raise ValueError("give either services or resolve, not both")
        if resolve is not None:
            if not callable(resolve):
                raise TypeError("resolve must be a function")
            if given:
                raise ValueError(f"with resolve, return {', '.join(given)} from resolve")
            self._resolve: Callable[[Request], object] = resolve
        elif services is None:
            raise ValueError("give services or resolve")
        else:
            static_context: AuthorizationServerContext[ClientT, UserT] = AuthorizationServerContext(
                services=services, **statics
            )
            self._resolve = lambda _request: static_context
        self.grants: Final = grants
        """The grants, by slot."""
        self._grants_by_type = _grants_by_type(grants)
        if services is not None:
            missing = self._missing_grant_service(services)
            if missing is not None:
                raise TypeError(missing)
        self.scopes_supported: Final[tuple[str, ...] | None] = (
            None if scopes_supported is None else tuple(scopes_supported)
        )
        """The scope vocabulary, when the context gives none."""
        self.claims_supported: Final[tuple[str, ...] | None] = (
            None if claims_supported is None else tuple(claims_supported)
        )
        """The claims advertised in metadata, when the context gives none."""
        self.discovery_cache_control: Final = discovery_cache_control
        """The metadata response's ``Cache-Control``."""
        self.signing_keys: Final = signing_keys
        """The signing key provider; OpenID Connect is on when it is set."""
        self._max_id_token_bytes = check_token_budget(max_id_token_bytes, "max_id_token_bytes")
        _check_oidc_options(
            signing_keys=signing_keys,
            require_oidc=require_oidc,
            end_session=end_session,
            user_claims=user_claims,
        )
        self._end_session = end_session
        self._user_claims = user_claims
        self._acr_values_supported = (
            None
            if acr_values_supported is None
            else check_supported_values("acr_values_supported", acr_values_supported)
        )
        self._introspection_claims = introspection_claims
        self._can_introspect_token = can_introspect_token
        self._on_rotated_out_revocation = on_rotated_out_revocation
        self._is_public_suffix = is_public_suffix
        self._max_body_bytes = check_max_bytes(max_body_bytes, "max_body_bytes")
        self._prompt_values_supported = check_supported_values(
            "prompt_values_supported", prompt_values_supported
        )
        self._dpop = dpop
        self._clock = clock
        check_clock_skew(clock_skew)
        self.resource_server: Final[ResourceServer[ClientT, UserT]] = ResourceServer(
            resolve=self._resource_context,
            scope_satisfies=scope_satisfies,
            realm=realm,
            clock_skew=clock_skew,
            clock=clock,
            max_token_body_bytes=max_token_body_bytes,
            error_format=error_format,
            dpop=dpop,
            dpop_url=self._resource_dpop_url,
            throw_on_error=throw_on_error,
        )
        """Protects APIs with this server's tokens."""
        self._userinfo_resource_server: ResourceServer[ClientT, UserT] = ResourceServer(
            resolve=self._userinfo_context,
            realm=realm,
            clock_skew=clock_skew,
            clock=clock,
            max_token_body_bytes=max_token_body_bytes,
            error_format=error_format,
            dpop=dpop,
            dpop_url=self._userinfo_dpop_url,
            throw_on_error=throw_on_error,
        )

    # Configuration --------------------------------------------------------

    @property
    def throw_on_error(self) -> bool:
        """Whether endpoints raise their errors instead of answering them."""
        return self.resource_server.throw_on_error

    @throw_on_error.setter
    def throw_on_error(self, value: bool) -> None:
        self.resource_server.throw_on_error = value
        self._userinfo_resource_server.throw_on_error = value

    @property
    def max_body_bytes(self) -> int:
        """The largest form body an endpoint reads; a larger one is answered ``413``."""
        return self._max_body_bytes

    @property
    def oidc_enabled(self) -> bool:
        """Whether OpenID Connect is on: ``signing_keys`` is set."""
        return self.signing_keys is not None

    async def authorization_context(
        self, request: Request
    ) -> AuthorizationServerContext[ClientT, UserT]:
        """Resolve the context for ``request`` and check its services serve every grant.

        Raises:
            ServerError: When the services lack what a grant needs.

        """
        context = cast(
            "AuthorizationServerContext[ClientT, UserT]",
            await _maybe_await(self._resolve(request)),
        )
        missing = self._missing_grant_service(context.services)
        if missing is not None:
            raise ServerError(missing)
        return context

    async def _resource_context(self, request: Request) -> ResourceServerContext[ClientT, UserT]:
        context = await self.authorization_context(request)
        return ResourceServerContext(
            services=ResourceServerServices(token_service=context.services.token_service),
            origin=_origin_of(context.issuer),
        )

    async def _userinfo_context(self, request: Request) -> _UserInfoContext[ClientT, UserT]:
        context = await self.authorization_context(request)
        return _UserInfoContext(
            services=ResourceServerServices(token_service=context.services.token_service),
            origin=_origin_of(context.issuer),
            userinfo_url=self._resolved_endpoints(context).userinfo,
        )

    @staticmethod
    def _userinfo_dpop_url(
        _request: Request, context: ResourceServerContext[ClientT, UserT]
    ) -> str | None:
        return context.userinfo_url if isinstance(context, _UserInfoContext) else None

    @staticmethod
    def _resource_dpop_url(
        request: Request, context: ResourceServerContext[ClientT, UserT]
    ) -> str | None:
        url = parse_url(request.url)
        if context.origin is None or url is None:
            return None
        return f"{context.origin}{url.pathname}"

    def _missing_grant_service(
        self, services: AuthorizationServerServices[ClientT, UserT]
    ) -> str | None:
        for grant in self._grants_by_type.values():
            for name, methods in grant.required_services.items():
                service = getattr(services, name, None)
                if service is None:
                    missing: str | None = name
                else:
                    missing = next(
                        (
                            f"{name}.{method}"
                            for method in methods
                            if not callable(getattr(service, method, None))
                        ),
                        None,
                    )
                if missing is not None:
                    return (
                        f"the {grant.grant_type} grant needs {missing}, "
                        "which the services do not provide"
                    )
        return None

    def _resolved_endpoints(
        self, context: AuthorizationServerContext[ClientT, UserT]
    ) -> ResolvedEndpoints:
        issuer = context.issuer
        values: dict[str, str | None] = {}
        for key, option, _ in _ADVERTISED:
            given = cast("str | None", getattr(context, option))
            path = ENDPOINTS[key].path
            values[_endpoint_field(key)] = given or (f"{issuer}{path}" if issuer else None)
        return ResolvedEndpoints(**values)

    async def resolve_endpoints(self, request: Request) -> ResolvedEndpoints:
        """The endpoint URLs for ``request``."""
        return self._resolved_endpoints(await self.authorization_context(request))

    # Errors ---------------------------------------------------------------

    def _endpoint_error(
        self,
        error: Exception,
        prepare: Callable[[OAuth2Error], OAuth2Error] | None = None,
    ) -> Response:
        oauth2_error = to_oauth2_error(error)
        if prepare is not None:
            oauth2_error = prepare(oauth2_error)
        if self.throw_on_error:
            raise oauth2_error
        return oauth2_error_response(oauth2_error)

    def _prepare_client_auth_error(self, request: Request) -> Callable[[OAuth2Error], OAuth2Error]:
        def prepare(error: OAuth2Error) -> OAuth2Error:
            headers = [
                (name, value)
                for name, value in error.headers
                if name not in ("cache-control", "pragma", "www-authenticate")
            ]
            headers += NO_STORE
            if error.status == 401 and request.header("authorization"):
                realm = self.resource_server.realm
                quoted = '"' + re.sub(r'(["\\])', r"\\\1", realm) + '"'
                headers.append(("www-authenticate", f"Basic realm={quoted}"))
            return with_headers(error, tuple(headers))

        return prepare

    # Token responses ------------------------------------------------------

    def bearer_token(self, token: Token[ClientT, UserT]) -> TokenResponse:
        """The token endpoint's JSON body for ``token``."""
        body: TokenResponse = {
            "token_type": "DPoP" if token.confirmation else "Bearer",
            "access_token": token.access_token.expose(),
        }
        if token.access_token_expires_at is not None:
            body["expires_in"] = _round_seconds(
                (token.access_token_expires_at - self._clock.now()).total_seconds()
            )
        if isinstance(token, RefreshToken) and not token.refresh_token.is_empty:
            body["refresh_token"] = token.refresh_token.expose()
        if token.scope is not None:
            body["scope"] = str(token.scope)
        return body

    async def create_token_response(
        self,
        token: Token[ClientT, UserT],
        context: AuthorizationServerContext[ClientT, UserT],
        *,
        grant: Grant[ClientT, Any] | None = None,
    ) -> Response:
        """Answer the token endpoint with ``token``, ``no-store``.

        With OpenID Connect on, a token for the ``openid`` scope with a user
        carries an ``id_token`` unless ``grant`` issues none. On refresh, an
        ID token over ``max_id_token_bytes`` is left out and logged.

        Raises:
            ServerError: When the ID token is over ``max_id_token_bytes``
                (outside refresh), or no key signs the client's algorithm.

        """
        return self._token_response(
            token, grant, await self._response_id_token(token, context, grant)
        )

    def _token_response(
        self,
        token: Token[ClientT, UserT],
        grant: Grant[ClientT, Any] | None,
        id_token: str | None,
    ) -> Response:
        body = dict(self.bearer_token(token))
        if grant is not None and grant.issued_token_type:
            body["issued_token_type"] = grant.issued_token_type
        if id_token:
            body["id_token"] = id_token
        return json_response(body, headers=NO_STORE)

    async def _response_id_token(
        self,
        token: Token[ClientT, UserT],
        context: AuthorizationServerContext[ClientT, UserT],
        grant: Grant[ClientT, Any] | None,
        *,
        require_nonce: bool = False,
    ) -> str | None:
        if grant is not None and not grant.issues_id_token:
            return None
        if grant is not None and grant.grant_type == GrantType.REFRESH_TOKEN:
            return await self._refreshed_id_token(token, context)
        signed = await self.mint_id_token(token, context)
        if require_nonce and (not signed or not token.nonce):
            raise InvalidGrantError("ID token with nonce required without PKCE")
        return signed

    # OpenID Connect -------------------------------------------------------

    async def mint_id_token(
        self,
        token: Token[ClientT, UserT],
        context: AuthorizationServerContext[ClientT, UserT],
    ) -> str | None:
        """Sign the ID token for ``token``, or ``None`` when it gets none.

        A token gets one when OpenID Connect is on, it has a user and the
        ``openid`` scope, and the context names an issuer.

        Raises:
            ServerError: When the ID token is over ``max_id_token_bytes``, no
                key signs the client's algorithm, or ``user_claims`` returns
                something other than a mapping.

        """
        signed = await self._sign_id_token(token, context)
        if signed is None:
            return None
        id_token, alg = signed
        assert_token_within_budget(
            id_token,
            self._max_id_token_bytes,
            kind="ID token",
            alg=alg,
            client_id=token.client.id,
            option="max_id_token_bytes",
            advice="raise max_id_token_bytes for clients that keep ID tokens out of cookies",
        )
        return id_token

    async def _refreshed_id_token(
        self,
        token: Token[ClientT, UserT],
        context: AuthorizationServerContext[ClientT, UserT],
    ) -> str | None:
        signed = await self._sign_id_token(token, context)
        if signed is None:
            return None
        id_token, alg = signed
        if len(id_token) <= self._max_id_token_bytes:
            return id_token
        _LOGGER.error(
            "left the %s ID token for client %s out of a refresh response: it is %d bytes, "
            "over the %s-byte max_id_token_bytes budget",
            alg,
            token.client.id,
            len(id_token),
            format_bytes(self._max_id_token_bytes),
        )
        return None

    async def _sign_id_token(
        self,
        token: Token[ClientT, UserT],
        context: AuthorizationServerContext[ClientT, UserT],
    ) -> tuple[str, str] | None:
        signing_keys = self.signing_keys
        if signing_keys is None or token.user is None or not context.issuer:
            return None
        if token.scope is None or "openid" not in token.scope:
            return None
        key = await client_signing_key(
            signing_keys, token.client, token.client.id_token_signed_response_alg, kind="ID tokens"
        )
        now = epoch_seconds(self._clock.now())
        claims: dict[str, object] = {
            **await self._oidc_claims(token.user, token.scope, token.authentication_context),
            "iss": context.issuer,
            "aud": token.client.id,
            "iat": now,
            "exp": now + 3600,
        }
        _set_or_drop(claims, "nonce", token.nonce or None)
        event = token.authentication_context
        _set_or_drop(claims, "auth_time", None if event is None else event.auth_time)
        _set_or_drop(claims, "acr", None if event is None else event.acr)
        _set_or_drop(claims, "act", None if token.actor is None else actor_json(token.actor))
        return sign_jwt(key, claims), key.alg

    async def _oidc_claims(
        self,
        user: UserT,
        scope: Scope | None,
        authentication_context: AuthenticationContext | None,
    ) -> dict[str, object]:
        extra: dict[str, object] = {}
        if self._user_claims is not None:
            answer = await resolve(self._user_claims(user, scope, authentication_context))
            if not isinstance(answer, Mapping):
                raise ServerError("user_claims must return a mapping of claims")
            extra = {str(name): value for name, value in answer.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
        return {**extra, "sub": subject_of(user)}

    def _assert_scope_supported(
        self, scope: Scope | None, scopes_supported: tuple[str, ...] | None
    ) -> None:
        supported = scopes_supported if scopes_supported is not None else self.scopes_supported
        if scope is None or supported is None:
            return
        vocabulary = set(supported)
        for token in scope:
            if token not in vocabulary:
                raise InvalidScopeError(f"unsupported scope: {token}")

    # Client-authenticated requests ---------------------------------------

    @staticmethod
    def _assert_grant_authorized(client: ClientT, grant_type: str) -> None:
        if grant_type not in client.grants:
            raise UnauthorizedClientError(
                f"client is not authorized to use the {grant_type} grant type"
            )

    def _grant_from_body(self, body: Form) -> Grant[ClientT, Any]:
        grant_type = body.get("grant_type")
        if grant_type is None:
            raise InvalidRequestError("grant_type parameter required")
        grant = self._grants_by_type.get(grant_type) if is_grant_type(grant_type) else None
        if grant is None:
            raise UnsupportedGrantTypeError("invalid grant_type")
        return grant

    @staticmethod
    def _assert_singletons(body: Form, parameters: Sequence[str]) -> None:
        for parameter in parameters:
            if len(body.get_all(parameter)) > 1:
                raise InvalidRequestError(f"{parameter} parameter must not be repeated")

    def _assert_token_singletons(self, body: Form) -> None:
        self._assert_singletons(body, ("grant_type",))
        grant_type = body.get("grant_type")
        grant = None if grant_type is None else self._grants_by_type.get(grant_type)
        self._assert_singletons(body, () if grant is None else grant.singleton_parameters)

    def _read_body(self, request: Request) -> bytes:
        if len(request.body) > self._max_body_bytes:
            raise InvalidRequestError(
                f"request body exceeds {self._max_body_bytes} bytes", status=413
            )
        return request.body

    async def _begin_client_authenticated_request(
        self,
        request: Request,
        *,
        grant_from_body: Callable[[Form], Grant[ClientT, Any]] | None = None,
        required_grant_type: str | None = None,
        validate_body: Callable[[Form], None] | None = None,
    ) -> _Begun[ClientT, UserT]:
        if request.method != "POST":
            raise InvalidRequestError("method must be POST")
        content_type = request.header("content-type")
        if content_type is None or "application/x-www-form-urlencoded" not in content_type:
            raise InvalidRequestError(
                "content-type header must be application/x-www-form-urlencoded"
            )
        if not _FORM_CONTENT_TYPE.match(content_type):
            # TypeScript hands such a body to a form parser that fails on it;
            # a multipart body it could parse is refused here too.
            raise InvalidRequestError("body must be application/x-www-form-urlencoded")
        body = Form.decode(self._read_body(request).decode("utf-8", "replace"))
        self._assert_singletons(body, ("client_id", "client_secret"))
        if validate_body is not None:
            validate_body(body)
        context = await self.authorization_context(request)
        grant = None if grant_from_body is None else grant_from_body(body)
        if grant is not None:
            client = await grant.authenticate_client(
                TokenRequest(request=request, body=body), context.services
            )
        else:
            client = await self.authenticate_client(request, body, context.services)
        method: object = getattr(client, "method", None)
        if not isinstance(method, str) or not method:
            owner = "server" if grant is None else grant.grant_type
            raise ServerError(f"the {owner} client authentication returned no method")
        grant_type = grant.grant_type if grant is not None else required_grant_type
        if grant_type:
            self._assert_grant_authorized(client.client, grant_type)
        return _Begun(context, body, client, grant)

    async def authenticate_client(
        self,
        request: Request,
        body: Form,
        services: AuthorizationServerServices[ClientT, UserT],
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client of a revocation, introspection or device request."""
        return await authenticate_request_client(request, body, services.client_service)

    # Token endpoint -------------------------------------------------------

    async def handle_token_request(self, request: Request) -> Response:
        """Answer a token request (RFC 6749 section 3.2)."""
        try:
            begun = await self._begin_client_authenticated_request(
                request,
                grant_from_body=self._grant_from_body,
                validate_body=self._assert_token_singletons,
            )
            context, body, client = begun.context, begun.body, begun.client
            grant = cast("Grant[ClientT, Any]", begun.grant)
            self._assert_scope_supported(parse_scope(body.get("scope")), context.scopes_supported)
            binding = await self._token_request_binding(request, client.client, context)
            needs_id_token = (
                grant.grant_type == GrantType.AUTHORIZATION_CODE
                and body.get("code_verifier") is None
            )
            prepared: list[tuple[object, str | None]] = []

            async def prepare_response(issued: Token[Any, Any]) -> None:
                # Sign the ID token before the grant commits, so a failure
                # (user_claims, the budget, a missing key) leaves nothing saved.
                prepared.clear()
                typed = cast("Token[ClientT, UserT]", issued)
                id_token = await self._response_id_token(
                    typed, context, grant, require_nonce=needs_id_token
                )
                prepared.append((_id_token_basis(typed), id_token))

            token = await grant.token(
                TokenRequest(request=request, body=body, prepare_response=prepare_response),
                context.services,
                client,
                binding,
            )
            await self._assert_bound(token, client.client, binding, context, grant.grant_type)
            if prepared and prepared[0][0] == _id_token_basis(token):
                id_token = prepared[0][1]
            else:
                id_token = await self._response_id_token(
                    token, context, grant, require_nonce=needs_id_token
                )
            return self._token_response(token, grant, id_token)
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error, self._prepare_client_auth_error(request))

    async def _token_request_binding(
        self,
        request: Request,
        client: ClientT,
        context: AuthorizationServerContext[ClientT, UserT],
    ) -> TokenRequestBinding | None:
        dpop = self._dpop
        if dpop is None:
            if client.dpop_bound_access_tokens:
                raise ServerError("client requires DPoP but the server has no dpop option")
            return None
        url = self._resolved_endpoints(context).token
        if not url:
            raise ServerError("DPoP needs a resolved token endpoint URL")
        nonce_required = False
        if dpop.nonce is not None:
            required = (
                True
                if dpop.nonce.required is None
                else await _maybe_await(dpop.nonce.required(client))
            )
            nonce_required = required is not False
        options = dpop if dpop.clock is not None else _with_clock(dpop, self._clock)
        proof = await verify_dpop_proof(
            request.headers,
            DpopProofTarget(method="POST", url=url, nonce_required=nonce_required),
            options,
        )
        if proof is not None:
            return TokenRequestBinding(confirmation=TokenConfirmation(jkt=proof.jkt))
        if client.dpop_bound_access_tokens:
            raise InvalidDpopProofError("DPoP proof required")
        return None

    async def _assert_bound(
        self,
        token: Token[ClientT, UserT],
        client: ClientT,
        binding: TokenRequestBinding | None,
        context: AuthorizationServerContext[ClientT, UserT],
        grant_type: str,
    ) -> None:
        jkt = None if binding is None or binding.confirmation is None else binding.confirmation.jkt
        if token.confirmation is None:
            if jkt is None or not client.dpop_bound_access_tokens:
                return
            await self._revoke_unbound(token, context)
            raise ServerError("grant did not bind the token to the DPoP key")
        token_service = context.services.token_service
        stored = await token_service.get_token(token.access_token.expose())
        stored_refresh = (
            await token_service.get_refresh_token(token.refresh_token.expose())
            if isinstance(token, RefreshToken)
            else None
        )
        missing = stored is None or (isinstance(token, RefreshToken) and stored_refresh is None)
        changed = token.confirmation.jkt != jkt or any(
            read is not None and (read.confirmation is None or read.confirmation.jkt != jkt)
            for read in (stored, stored_refresh)
        )
        if missing or changed:
            await self._revoke_unbound(token, context)
            if not changed and grant_type in (
                "authorization_code",
                "refresh_token",
                GrantType.TOKEN_EXCHANGE,
            ):
                _LOGGER.warning(
                    "a new DPoP-bound token was gone when read back: "
                    "it was revoked, as a replay does, or the token store lost it"
                )
                raise InvalidGrantError("grant was revoked")
            raise ServerError("token storage did not preserve the DPoP binding")

    @staticmethod
    async def _revoke_unbound(
        token: Token[ClientT, UserT], context: AuthorizationServerContext[ClientT, UserT]
    ) -> None:
        try:
            await context.services.token_service.revoke(
                token.access_token.expose(), TokenTypeHint.ACCESS_TOKEN
            )
        except Exception:
            _LOGGER.exception("could not revoke a token refused for its DPoP binding")

    # Authorization endpoint ----------------------------------------------

    async def authorize_request_as_get(self, request: Request) -> Request:
        """Turn a form-posted authorization request into the equivalent GET.

        A POST whose query already names ``client_id`` is left as it is.

        Raises:
            InvalidRequestError: For a POST that is not a form.

        """
        url = parse_url(request.url)
        if url is None:
            raise InvalidRequestError("invalid request URL")
        query = Form.decode(url.search.removeprefix("?"))
        if request.method != "POST" or query.has("client_id"):
            return request
        if not _FORM_CONTENT_TYPE.match(request.header("content-type") or ""):
            raise InvalidRequestError(
                "content-type header must be application/x-www-form-urlencoded"
            )
        body = Form.decode(self._read_body(request).decode("utf-8", "replace"))
        params = URLSearchParams(url.search)
        for name, value in body:
            params.append(name, value)
        url.search = str(params)
        headers = tuple(
            (name, value) for name, value in request.headers if name not in _BODY_FRAMING_HEADERS
        )
        return Request(method="GET", url=url.href, headers=headers, extensions=request.extensions)

    def parse_authorize_parameters(self, request: Request) -> AuthorizeParameters:
        """Read the authorization request's parameters from its query.

        Raises:
            InvalidRequestError: For a repeated single-valued parameter.

        """
        params = _query_of(request)
        for parameter in _SINGLE_VALUED_AUTHORIZE_PARAMETERS:
            if len(params.get_all(parameter)) > 1:
                raise InvalidRequestError(f"{parameter} parameter must not be repeated")
        return AuthorizeParameters(
            response_type=params.get("response_type"),
            client_id=params.get("client_id"),
            redirect_uri=params.get("redirect_uri"),
            state=params.get("state"),
            scope=params.get("scope"),
            challenge=params.get("code_challenge"),
            challenge_method=params.get("code_challenge_method"),
            nonce=params.get("nonce"),
            acr_values=params.get("acr_values"),
            max_age=params.get("max_age"),
            prompt=params.get("prompt"),
        )

    async def handle_authorize_request(
        self,
        request: Request,
        authenticate_user: AuthenticateUser[ClientT, UserT],
        handle_consent: HandleConsent[ClientT, UserT] | None = None,
    ) -> Response:
        """Answer an authorization request (RFC 6749 section 4.1.1).

        Errors after the redirect URI is known go back to the client by
        redirect, with ``iss`` (RFC 9207); earlier ones are answered here.
        """
        target = _RedirectTarget()
        try:
            return await self._authorize(
                await self.authorize_request_as_get(request),
                target,
                authenticate_user,
                handle_consent,
            )
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._authorize_error_response(error, target)

    async def _authorize(  # noqa: PLR0912, PLR0915 - the steps of RFC 6749 section 4.1.1
        self,
        request: Request,
        target: _RedirectTarget,
        authenticate_user: AuthenticateUser[ClientT, UserT],
        handle_consent: HandleConsent[ClientT, UserT] | None,
    ) -> Response:
        params = self.parse_authorize_parameters(request)
        grant = self._authorization_code_grant()
        context = await self.authorization_context(request)
        services = context.services
        client = await self._resolve_authorize_client(grant, params.client_id, services)
        redirect_uri = self._resolve_redirect_uri(client, params.redirect_uri)
        redirect_url = parse_url(redirect_uri)
        if redirect_url is None:
            raise InvalidRequestError("redirect_uri is not a URL")
        target.url = redirect_url
        target.issuer = context.issuer
        if params.state:
            _set_query(redirect_url, "state", params.state)
        query = _query_of(request)
        if query.has("request"):
            raise RequestNotSupportedError("request objects are not supported")
        if query.has("request_uri"):
            raise RequestUriNotSupportedError("request_uri is not supported")
        if not params.state:
            raise InvalidRequestError("state required")
        if not params.response_type:
            raise InvalidRequestError("response_type required")
        if params.response_type != "code":
            raise UnsupportedResponseTypeError("response_type not supported")
        requested_scope = parse_scope(params.scope)
        self._assert_scope_supported(requested_scope, context.scopes_supported)
        self._validate_challenge(grant, params)
        if not params.challenge:
            if (
                not params.nonce
                or requested_scope is None
                or "openid" not in requested_scope
                or not self.oidc_enabled
                or not context.issuer
            ):
                raise InvalidRequestError("PKCE or a confidential OpenID Connect request required")
            public = await fixed_answer(
                lambda: services.client_service.get_authenticated(client.id, None)
            )
            if public is None or public[0] is not None:
                raise InvalidRequestError("public clients require PKCE")
        dpop_jkt = query.get("dpop_jkt") if self._dpop is not None else None
        if dpop_jkt is not None and (
            len(query.get_all("dpop_jkt")) != 1
            or not re.fullmatch(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]", dpop_jkt)
        ):
            raise InvalidRequestError("invalid dpop_jkt")
        resource_policy = grant.resource_policy
        resource = (
            resource_indicator_of(query.get_all("resource"))
            if resource_policy is not None
            else None
        )
        requested = parse_authentication_request(query, self._prompt_values_supported)
        authentication: AuthorizeAuthenticationRequest[ClientT] = AuthorizeAuthenticationRequest(
            prompt=requested.prompt,
            max_age=requested.max_age,
            acr_values=requested.acr_values,
            resource=resource,
            client=client,
            requested_scope=requested_scope,
            redirect_uri=redirect_uri,
        )
        silent = "none" in authentication.prompt
        result = await authenticate_user(request, authentication)
        if isinstance(result, Response):
            if not silent:
                return result
            raise LoginRequiredError("the user must sign in")
        if result is None:
            raise AccessDeniedError("authentication required")
        shortfall = authentication_shortfall(
            authentication,
            AuthenticationOutcome(
                authentication_context=result.authentication_context,
                reauthenticated=result.reauthenticated,
            ),
            self._clock.now(),
        )
        if shortfall is not None:
            raise LoginRequiredError(shortfall)
        user = result.user
        actor = None if result.actor is None else copy_actor(result.actor)
        if result.actor is not None and actor is None:
            raise ServerError("authorization code actor is malformed")
        consented = await self._resolve_scope_and_consent(
            grant=grant,
            services=services,
            client=client,
            user=user,
            requested_scope=requested_scope,
            authorized_scope=result.authorized_scope,
            handle_consent=handle_consent,
            authentication=(
                authentication if actor is None else _with_actor(authentication, actor)
            ),
        )
        if isinstance(consented, Response):
            return consented
        scope = consented[0]
        if not params.challenge and (scope is None or "openid" not in scope):
            raise InvalidRequestError("openid scope required without PKCE")
        if resource_policy is not None:
            accepted = await resource_policy.accepted_resource(
                client,
                user,
                resource,
                scope,
                ResourcePolicyContext(grant_type=GrantType.AUTHORIZATION_CODE),
            )
            if accepted is not True:
                raise InvalidTargetError("invalid resource")
        binding: _CodeBinding = {} if dpop_jkt is None else {"dpop_jkt": dpop_jkt}
        authorization_code = await grant.generate_authorization_code(
            services,
            client=client,
            user=user,
            scope=scope,
            redirect_uri=params.redirect_uri,
            challenge=params.challenge,
            challenge_method=params.challenge_method,
            nonce=params.nonce,
            resource=resource,
            authentication_context=result.authentication_context,
            actor=actor,
            **binding,
        )
        if dpop_jkt is not None and authorization_code.dpop_jkt != dpop_jkt:
            raise ServerError("authorization code did not keep its DPoP key")
        if resource_policy is not None and authorization_code.resource != resource:
            raise ServerError("authorization code did not keep its resource")
        _set_query(redirect_url, "code", authorization_code.code.expose())
        return _authorization_response_redirect(redirect_url, context.issuer)

    def _authorize_error_response(self, error: Exception, target: _RedirectTarget) -> Response:
        url = target.url
        if url is None or not isinstance(error, OAuth2Error) or not is_local_oauth2_error(error):
            return self._endpoint_error(error)
        _set_query(url, "error", str(error.code))
        if error.detail:
            _set_query(url, "error_description", error.detail)
        error_uri = error.error_uri or error.type
        if error_uri:
            _set_query(url, "error_uri", error_uri)
        return _authorization_response_redirect(url, target.issuer)

    def _authorization_code_grant(self) -> AuthorizationCodeGrant[ClientT, UserT]:
        grant = self.grants.authorization_code
        if grant is None:
            raise ServerError("missing authorization code grant")
        return grant

    async def _resolve_authorize_client(
        self,
        grant: AuthorizationCodeGrant[ClientT, UserT],
        client_id: str | None,
        services: AuthorizationServerServices[ClientT, UserT],
    ) -> ClientT:
        if not client_id:
            raise InvalidRequestError("client_id parameter required")
        client = await grant.get_client(client_id, services.client_service)
        self._assert_grant_authorized(client, GrantType.AUTHORIZATION_CODE)
        return client

    def _resolve_redirect_uri(self, client: ClientT, redirect_uri: str | None) -> str:
        registered = client.redirect_uris
        if len(registered) == 0:
            raise UnauthorizedClientError("no authorized redirect_uri")
        if (
            redirect_uri
            and match_redirect_uri(registered, redirect_uri, self._is_public_suffix) is None
        ):
            raise UnauthorizedClientError("redirect_uri not authorized")
        if redirect_uri:
            return redirect_uri
        if len(registered) > 1:
            raise InvalidRequestError(
                "redirect_uri required when more than one redirect_uri is registered"
            )
        only = registered[0]
        if is_redirect_uri_pattern(only):
            raise InvalidRequestError(
                "redirect_uri required when every registered redirect_uri is a pattern"
            )
        return only

    @staticmethod
    def _validate_challenge(
        grant: AuthorizationCodeGrant[ClientT, UserT], params: AuthorizeParameters
    ) -> None:
        challenge, method = params.challenge, params.challenge_method
        if grant.require_pkce and not challenge:
            raise InvalidRequestError("code_challenge required (PKCE is required for this grant)")
        if method and not challenge:
            raise InvalidRequestError("code_challenge required when code_challenge_method is set")
        if challenge and not grant.validate_challenge_method(method):
            raise InvalidRequestError("unsupported code_challenge_method")
        if challenge and not validate_code_challenge(challenge, method):
            raise InvalidRequestError(_VERIFIER_SYNTAX)

    async def _resolve_scope_and_consent(
        self,
        *,
        grant: AuthorizationCodeGrant[ClientT, UserT],
        services: AuthorizationServerServices[ClientT, UserT],
        client: ClientT,
        user: UserT,
        requested_scope: Scope | None,
        authorized_scope: Scope | None,
        handle_consent: HandleConsent[ClientT, UserT] | None,
        authentication: AuthorizeAuthenticationRequest[ClientT],
    ) -> tuple[Scope | None] | Response:
        scope = await grant.accept_scope(client, user, requested_scope, services)
        force_consent = "consent" in authentication.prompt
        if force_consent and handle_consent is None:
            raise ConsentRequiredError("prompt=consent requires a consent handler")
        needs_consent = (
            force_consent
            or authorized_scope is None
            or (scope is not None and not authorized_scope.issuperset(scope))
        )
        if needs_consent and handle_consent is not None:
            consent = await handle_consent(client, scope, user, authentication)
            if isinstance(consent, Response):
                if "none" not in authentication.prompt:
                    return consent
                raise ConsentRequiredError("the user must consent")
            if not consent.approved:
                raise AccessDeniedError("user denied consent")
            if consent.scope is not None:
                scope = consent.scope
        return (scope,)

    # Revocation endpoint --------------------------------------------------

    async def handle_revocation_request(self, request: Request) -> Response:
        """Answer a revocation request (RFC 7009): ``200`` whatever the token was."""
        try:
            begun = await self._begin_client_authenticated_request(
                request,
                validate_body=lambda body: self._assert_singletons(
                    body, ("token", "token_type_hint")
                ),
            )
            token = _required_parameter(begun.body, "token")
            hint = begun.body.get("token_type_hint")
            client = begun.client.client
            token_service = begun.context.services.token_service

            async def revoke() -> None:
                resolved = await self._resolve_token(token_service, token, hint)
                if resolved is None:
                    await self._revoke_rotated_out_family(token_service, token, client)
                elif str(resolved.token.client.id) == str(client.id):
                    revoked = await token_service.revoke(token, resolved.token_type)
                    if not revoked and resolved.token_type == TokenTypeHint.REFRESH_TOKEN:
                        await self._revoke_rotated_out_family(token_service, token, client)

            await fixed_answer(revoke)
            return Response(status=200)
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error, self._prepare_client_auth_error(request))

    async def _revoke_rotated_out_family(
        self, token_service: TokenStore[ClientT, UserT], value: str, client: ClientT
    ) -> None:
        if is_secret_placeholder(value):
            return
        rotated_out = await token_service.get_revoked_refresh_token(value)
        if (
            rotated_out is not None
            and rotated_out.rotated_at is not None
            and rotated_out.family_id
            and str(rotated_out.client.id) == str(client.id)
        ):
            family_revoked = await token_service.revoke_family(rotated_out.family_id)
            await self._notify_rotated_out_revocation(
                RotatedOutRevocationEvent(
                    family_id=rotated_out.family_id,
                    client=rotated_out.client,
                    user=rotated_out.user,
                    family_revoked=family_revoked,
                )
            )

    async def _notify_rotated_out_revocation(
        self, event: RotatedOutRevocationEvent[ClientT, UserT]
    ) -> None:
        if self._on_rotated_out_revocation is None:
            return
        try:
            await _maybe_await(self._on_rotated_out_revocation(event))
        except Exception:
            _LOGGER.exception("on_rotated_out_revocation hook failed")

    @staticmethod
    async def _resolve_token(
        token_service: TokenStore[ClientT, UserT], value: str, hint: str | None
    ) -> _ResolvedToken | None:
        if is_secret_placeholder(value):
            return None
        refresh_first = hint == "refresh_token"
        if refresh_first:
            refresh = await token_service.get_refresh_token(value)
            if refresh is not None:
                return _ResolvedToken(TokenTypeHint.REFRESH_TOKEN, refresh)
        token = await token_service.get_token(value)
        if token is not None:
            return _ResolvedToken(TokenTypeHint.ACCESS_TOKEN, token)
        if refresh_first:
            return None
        refresh = await token_service.get_refresh_token(value)
        return None if refresh is None else _ResolvedToken(TokenTypeHint.REFRESH_TOKEN, refresh)

    # Introspection endpoint -----------------------------------------------

    async def handle_introspection_request(self, request: Request) -> Response:
        """Answer an introspection request (RFC 7662); public clients are refused."""
        try:
            begun = await self._begin_client_authenticated_request(
                request,
                validate_body=lambda body: self._assert_singletons(
                    body, ("token", "token_type_hint")
                ),
            )
            _assert_confidential(begun.client)
            value = _required_parameter(begun.body, "token")
            hint = begun.body.get("token_type_hint")
            client = begun.client.client

            async def introspect() -> dict[str, object]:
                return await self._introspect(client, value, hint, begun.context)

            answered = await fixed_answer(introspect)
            body: object = {"active": False} if answered is None else answered[0]
            return json_response(body, headers=NO_STORE)
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error, self._prepare_client_auth_error(request))

    async def _introspect(
        self,
        client: ClientT,
        value: str,
        hint: str | None,
        context: AuthorizationServerContext[ClientT, UserT],
    ) -> dict[str, object]:
        resolved = await self._resolve_token(context.services.token_service, value, hint)
        if resolved is None:
            return {"active": False}
        token = resolved.token
        expires_at: datetime | None = (
            token.refresh_token_expires_at
            if resolved.token_type == TokenTypeHint.REFRESH_TOKEN
            and isinstance(token, RefreshToken)
            else token.access_token_expires_at
        )
        if expires_at is not None and is_past(expires_at, self._clock.now()):
            return {"active": False}
        if (
            self._can_introspect_token is not None
            and (await _maybe_await(self._can_introspect_token(client, token, resolved.token_type)))
            is not True
        ):
            return {"active": False}
        response: IntrospectionResponse = {"active": True, "client_id": token.client.id}
        if resolved.token_type == TokenTypeHint.ACCESS_TOKEN:
            response["token_type"] = "DPoP" if token.confirmation else "Bearer"
        if token.resource is not None:
            response["aud"] = token.resource
        if token.actor is not None:
            response["act"] = cast("Any", actor_json(token.actor))
        if token.confirmation is not None:
            response["cnf"] = {"jkt": token.confirmation.jkt}
        if token.scope is not None:
            response["scope"] = str(token.scope)
        if expires_at is not None:
            response["exp"] = math.floor(expires_at.timestamp())
        if context.issuer:
            response["iss"] = context.issuer
        if token.user is not None:
            response["sub"] = subject_of(token.user)
            username: object = getattr(token.user, "username", None)
            if isinstance(username, str) and username:
                response["username"] = username
        return await self._with_introspection_claims(token, response)

    async def _with_introspection_claims(
        self, token: Token[ClientT, UserT], response: IntrospectionResponse
    ) -> dict[str, object]:
        merged: dict[str, object] = dict(response)
        if self._introspection_claims is None:
            return merged
        extensions = dict(
            cast("Mapping[str, object]", await _maybe_await(self._introspection_claims(token)))
        )
        hidden = ("act", "cnf") if token.user is not None else ("sub", "username", "act", "cnf")
        for name in hidden:
            extensions.pop(name, None)
        return {**extensions, **merged}

    # Metadata -------------------------------------------------------------

    def get_metadata(
        self, context: AuthorizationServerContext[ClientT, UserT]
    ) -> AuthorizationServerMetadata:
        """The RFC 8414 metadata for ``context``.

        Raises:
            ServerError: When no issuer is configured.

        """
        grants = list(self._grants_by_type)
        has_code_grant = GrantType.AUTHORIZATION_CODE in grants
        if not context.issuer:
            raise ServerError(
                "issuer must be configured to serve authorization server metadata (RFC 8414)"
            )
        endpoints = self._resolved_endpoints(context)
        metadata: dict[str, object] = {"issuer": context.issuer}
        for key, _, oidc in _ADVERTISED:
            if oidc:
                continue
            if (
                key == Endpoint.DEVICE_AUTHORIZATION
                and not context.device_authorization_endpoint
                and GrantType.DEVICE_CODE not in grants
            ):
                continue
            url = getattr(endpoints, _endpoint_field(key))
            metadata_field = ENDPOINTS[key].metadata_field
            if url and metadata_field:
                metadata[metadata_field] = url
        metadata["grant_types_supported"] = grants
        metadata["token_endpoint_auth_methods_supported"] = list(_TOKEN_AUTH_METHODS)
        challenge_methods = self._supported_challenge_methods()
        if challenge_methods:
            metadata["code_challenge_methods_supported"] = challenge_methods
        metadata["response_types_supported"] = ["code"] if has_code_grant else []
        if has_code_grant:
            metadata["authorization_response_iss_parameter_supported"] = True
            metadata["prompt_values_supported"] = list(self._prompt_values_supported)
            metadata["request_parameter_supported"] = False
            metadata["request_uri_parameter_supported"] = False
        scopes = (
            context.scopes_supported
            if context.scopes_supported is not None
            else self.scopes_supported
        )
        if scopes is not None:
            metadata["scopes_supported"] = list(scopes)
        claims = (
            context.claims_supported
            if context.claims_supported is not None
            else self.claims_supported
        )
        if claims is not None:
            metadata["claims_supported"] = list(claims)
        if self._dpop is not None:
            metadata["dpop_signing_alg_values_supported"] = list(DPOP_SIGNING_ALGORITHMS)
        if self.signing_keys is not None:
            self._add_oidc_metadata(metadata, self.signing_keys, endpoints, has_code_grant)
        metadata = {
            key: value
            for key, value in metadata.items()
            if key == "response_types_supported" or value != []
        }
        return cast("AuthorizationServerMetadata", metadata)

    def _add_oidc_metadata(
        self,
        metadata: dict[str, object],
        signing_keys: SigningKeyProvider,
        endpoints: ResolvedEndpoints,
        has_code_grant: bool,
    ) -> None:
        for key, _, oidc in _ADVERTISED:
            if not oidc or (key == Endpoint.END_SESSION and self._end_session is None):
                continue
            url = getattr(endpoints, _endpoint_field(key))
            metadata_field = ENDPOINTS[key].metadata_field
            if url and metadata_field:
                metadata[metadata_field] = url
        metadata["id_token_signing_alg_values_supported"] = list(
            signing_algorithms_of(signing_keys)
        )
        metadata["subject_types_supported"] = ["public"]
        if has_code_grant and self._acr_values_supported:
            metadata["acr_values_supported"] = list(self._acr_values_supported)

    def _supported_challenge_methods(self) -> list[str]:
        grant = self.grants.authorization_code
        if grant is None:
            return []
        return [name for name, method in grant.challenge_methods.items() if callable(method)]

    async def handle_metadata_request(self, request: Request) -> Response:
        """Answer ``/.well-known/oauth-authorization-server``."""
        try:
            context = await self.authorization_context(request)
            return json_response(
                self.get_metadata(context),
                headers=(("cache-control", self.discovery_cache_control),),
            )
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error)

    def asgi_app(
        self,
        *,
        authenticate_user: AuthenticateUser[ClientT, UserT],
        handle_consent: HandleConsent[ClientT, UserT] | None = None,
    ) -> Callable[[MutableMapping[str, Any], Receive, Send], Awaitable[None]]:
        """Serve every endpoint at its default path (``spec/endpoints.yaml``) as one ASGI app.

        ``GET``/``POST /authorize`` (with ``authenticate_user`` and
        ``handle_consent``), ``POST /token``, ``/revoke``, ``/introspect`` and
        ``/device_authorization``, ``GET /jwks``, ``GET``/``POST /userinfo``
        and ``/end_session``, and the two discovery documents. Paths are
        relative to the ASGI ``root_path``, so the app can be mounted under a
        prefix; the advertised URLs match the mount only
        when the issuer (or each ``*_endpoint`` option) points there.

        A method an endpoint does not serve answers 405 with ``Allow``; a
        ``GET`` endpoint answers ``HEAD`` too. A body past ``max_body_bytes``
        is refused with 413 ``invalid_request`` before it is read further.

        RFC 8414 puts the metadata of an issuer with a path at
        ``/.well-known/oauth-authorization-server{issuer path}`` on the host;
        this app serves it under its own mount, so route that URL to it when
        the issuer has a path.

        Raises:
            ValueError: When the server has ``throw_on_error`` set, since the
                app must answer every error itself.

        """
        if self.throw_on_error:
            raise ValueError("asgi_app answers every error itself; unset throw_on_error")
        return AuthorizationServerApp(self, authenticate_user, handle_consent, self._max_body_bytes)

    async def handle_oidc_metadata_request(self, request: Request) -> Response:
        """Answer ``/.well-known/openid-configuration``: 404 while OpenID Connect is off.

        A relying party then fails fast instead of reading a document missing
        its required OpenID Connect members.
        """
        if not self.oidc_enabled:
            return self._endpoint_error(_oidc_not_enabled())
        return await self.handle_metadata_request(request)

    async def handle_jwks_request(self, request: Request) -> Response:
        """Answer ``GET /jwks`` with the public signing keys; 404 while OpenID Connect is off."""
        if self.signing_keys is None:
            return self._endpoint_error(_oidc_not_enabled())
        try:
            jwks = await self.signing_keys.get_public_jwks()
            return json_response(jwks, headers=(("cache-control", "public, max-age=300"),))
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error)

    async def handle_userinfo_request(self, request: Request) -> Response:
        """Answer ``GET``/``POST /userinfo`` (OpenID Connect Core section 5.3).

        The access token must carry ``openid`` and a user; the claims are
        ``sub``, ``user_claims`` and ``act``. Refusals carry a
        ``WWW-Authenticate`` challenge as a resource server's do, and
        DPoP-bound tokens need a proof naming the UserInfo URL.
        """
        try:
            # Cache-Control alone, as TypeScript answers: Pragma is for the
            # token endpoint's HTTP/1.0 caches (RFC 6749 section 5.1).
            return json_response(
                await self._userinfo_claims(request), headers=(("cache-control", "no-store"),)
            )
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._userinfo_resource_server.handle_auth_error(error)

    async def _userinfo_claims(self, request: Request) -> dict[str, object]:
        authenticated = await self._userinfo_resource_server.authenticate(request)
        self._userinfo_resource_server.assert_scope(authenticated.scope, Scope("openid"))
        if authenticated.user is None:
            raise InvalidTokenError("access token has no resource owner")
        claims = await self._oidc_claims(
            authenticated.user, authenticated.scope, authenticated.token.authentication_context
        )
        actor = authenticated.token.actor
        _set_or_drop(claims, "act", None if actor is None else actor_json(actor))
        return claims

    async def handle_end_session_request(self, request: Request) -> Response:
        """Answer RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0).

        ``end_session`` ends the app's session and this method does the
        protocol around it: it reads ``id_token_hint`` (a JWT this server
        signed for this issuer; an expired one still names its subject),
        ``client_id``, ``post_logout_redirect_uri``, ``state`` and
        ``logout_hint`` from the query or a POSTed form, calls
        ``end_session``, and redirects to the URI only when the client
        registered it exactly, adding ``state``. Otherwise it redirects to
        the result's ``fallback`` or answers 204. ``end_session`` is always
        called, even when the hint or client is unknown. A ``client_id``
        outside the hint's audience is ``invalid_request``, refused before
        ``end_session`` runs. Without ``end_session`` this answers 404.
        """
        end_session = self._end_session
        if end_session is None:
            return Response(status=404)
        try:
            return await self._end_session_response(request, end_session)
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error)

    async def _end_session_response(
        self, request: Request, end_session: EndSession[ClientT]
    ) -> Response:
        resolve_context = _Once(lambda: self.authorization_context(request))
        params = await self._end_session_parameters(request, resolve_context)
        client = await self._end_session_client(params, resolve_context)
        answer = await resolve(
            end_session(
                EndSessionContext(
                    request=request,
                    client=client,
                    subject=params.subject,
                    logout_hint=params.logout_hint,
                )
            )
        )
        if answer is not None and not isinstance(answer, EndSessionResult):
            raise ServerError("end_session must return an EndSessionResult or None")
        result = answer or EndSessionResult()
        headers = [
            pair
            for pair in (() if result.refused else normalize_headers(result.headers))
            if pair[0] not in ("cache-control", "location")
        ]
        headers.append(("cache-control", "no-store"))
        authorized = None if result.refused else _post_logout_redirect(client, params)
        target = authorized or result.fallback
        if not target:
            return Response(status=204, headers=tuple(headers))
        headers.append(("location", target))
        return Response(status=302, headers=tuple(headers))

    async def _end_session_parameters(
        self,
        request: Request,
        resolve_context: Callable[[], Awaitable[AuthorizationServerContext[ClientT, UserT]]],
    ) -> _EndSessionParameters:
        if request.method == "POST":
            params = Form.decode(self._read_body(request).decode("utf-8", "replace"))
        else:
            params = _query_of(request)
        id_token_hint = params.get("id_token_hint")
        hint = (
            await self._read_id_token_hint(id_token_hint, resolve_context)
            if id_token_hint
            else None
        )
        client_id = params.get("client_id")
        if client_id and hint is not None and hint.audiences and client_id not in hint.audiences:
            raise InvalidRequestError("client_id does not match the audience of id_token_hint")
        if client_id is None and hint is not None and hint.audiences:
            client_id = hint.audiences[0]
        return _EndSessionParameters(
            client_id=client_id,
            subject=None if hint is None else hint.subject,
            post_logout_redirect_uri=params.get("post_logout_redirect_uri"),
            state=params.get("state"),
            logout_hint=params.get("logout_hint"),
        )

    async def _read_id_token_hint(
        self,
        id_token_hint: str,
        resolve_context: Callable[[], Awaitable[AuthorizationServerContext[ClientT, UserT]]],
    ) -> _IdTokenHint | None:
        header = _jwt_header(id_token_hint)
        if header is None or ("typ" in header and not _is_id_token_type(header["typ"])):
            return None
        public_jwk = await self._hint_verification_key(header.get("kid"))
        if public_jwk is None:
            return None
        payload = verify_jwt(id_token_hint, public_jwk, ignore_expiration=True, clock=self._clock)
        if payload is None:
            return None
        try:
            issuer = (await resolve_context()).issuer
        except Exception:  # noqa: BLE001 - an unresolvable issuer matches no hint
            issuer = None
        if not issuer or payload.get("iss") != issuer:
            return None
        aud = payload.get("aud")
        if isinstance(aud, str):
            audiences: tuple[str, ...] = (aud,)
        elif isinstance(aud, list):
            audiences = tuple(
                value for value in cast("list[object]", aud) if isinstance(value, str)
            )
        else:
            audiences = ()
        sub = payload.get("sub")
        return _IdTokenHint(subject=sub if isinstance(sub, str) else None, audiences=audiences)

    async def _hint_verification_key(self, kid: object) -> Mapping[str, object] | None:
        if self.signing_keys is None:
            return None
        if not isinstance(kid, str):
            return (await self.signing_keys.get_signing_key()).public_jwk
        jwks = await self.signing_keys.get_public_jwks()
        return next((key for key in jwks.get("keys", ()) if key.get("kid") == kid), None)

    @staticmethod
    async def _end_session_client(
        params: _EndSessionParameters,
        resolve_context: Callable[[], Awaitable[AuthorizationServerContext[ClientT, UserT]]],
    ) -> ClientT | None:
        if not params.client_id:
            return None
        services = (await resolve_context()).services
        try:
            return await services.client_service.get(params.client_id)
        except Exception:  # noqa: BLE001 - an unknown client is no client
            return None

    # Device authorization endpoint ----------------------------------------

    def _device_initiator(self) -> DeviceAuthorizationInitiator[ClientT, UserT]:
        grant = self.grants.device_code
        if grant is None or not hasattr(grant, "initiate_device_authorization"):
            raise ServerError("device authorization grant not configured")
        return cast("DeviceAuthorizationInitiator[ClientT, UserT]", grant)

    async def handle_device_authorization_request(self, request: Request) -> Response:
        """Answer a device authorization request (RFC 8628 section 3.1)."""
        try:
            begun = await self._begin_client_authenticated_request(
                request,
                required_grant_type=GrantType.DEVICE_CODE,
                validate_body=lambda body: self._assert_singletons(body, ("scope",)),
            )
            initiator = self._device_initiator()
            scope = parse_scope(begun.body.get("scope"))
            self._assert_scope_supported(scope, begun.context.scopes_supported)
            verification_uri = _verification_uri(begun.context)
            authorization = await initiator.initiate_device_authorization(
                begun.client.client, begun.context.services, scope
            )
            response: DeviceAuthorizationResponse = {
                "device_code": authorization.device_code.expose(),
                "user_code": authorization.user_code.expose(),
                "verification_uri": verification_uri,
                "expires_in": math.floor(
                    (authorization.expires_at - self._clock.now()).total_seconds()
                ),
                "interval": authorization.interval,
            }
            return json_response(response, headers=NO_STORE)
        except Exception as error:  # noqa: BLE001 - every failure is answered
            return self._endpoint_error(error, self._prepare_client_auth_error(request))


# Helpers ------------------------------------------------------------------


def _oidc_not_enabled() -> OAuth2Error:
    return OAuth2Error("OIDC issuance is not enabled", code="not_found")


def _check_oidc_options(
    *,
    signing_keys: SigningKeyProvider | None,
    require_oidc: bool,
    end_session: object,
    user_claims: object,
) -> None:
    if require_oidc and signing_keys is None:
        raise ValueError(
            "require_oidc is set but no signing_keys provider was configured, so OpenID "
            "Connect issuance is off: this server would mint no id_token and answer 404 "
            "from /.well-known/openid-configuration and /jwks. Load the signing "
            "key (import_signing_key_jwk) and pass it as signing_keys, or unset "
            "require_oidc if this server is plain OAuth 2.0"
        )
    if end_session is not None and not callable(end_session):
        raise TypeError("end_session must be a function")
    if user_claims is not None and not callable(user_claims):
        raise TypeError("user_claims must be a function")


def _set_or_drop(claims: dict[str, object], name: str, value: object) -> None:
    if value is None:
        claims.pop(name, None)
    else:
        claims[name] = value


def _id_token_basis(token: Token[Any, Any]) -> object:
    # Every token field the ID token reads: a prepared ID token is answered
    # only for the token it was signed for.
    user_id: object = getattr(token.user, "id", None)
    return (
        token.client.id,
        user_id,
        None if token.scope is None else tuple(sorted(token.scope)),
        token.nonce,
        token.authentication_context,
        token.actor,
    )


def _jwt_header(jwt: str) -> dict[str, object] | None:
    try:
        header: object = _json.loads(
            decode_base64url(jwt.split(".", maxsplit=1)[0]).decode("utf-8")
        )
    except Exception:  # noqa: BLE001 - an unreadable header is no header
        return None
    return cast("dict[str, object]", header) if isinstance(header, dict) else None


def _is_id_token_type(typ: object) -> bool:
    return isinstance(typ, str) and typ.lower() == "jwt"


def _post_logout_redirect(client: Client | None, params: _EndSessionParameters) -> str | None:
    requested = params.post_logout_redirect_uri
    if not requested or client is None or requested not in client.post_logout_redirect_uris:
        return None
    if not params.state:
        return requested
    url = parse_url(requested)
    if url is None:
        return None
    _set_query(url, "state", params.state)
    return url.href


def _set_query(url: URL, name: str, value: str) -> None:
    params = URLSearchParams(url.search)
    params.set(name, value)
    url.search = str(params)


def _required_parameter(body: Form, name: str) -> str:
    value = body.get(name)
    if value is None:
        raise InvalidRequestError(f"{name} parameter required")
    return value


def _assert_confidential(client: AuthenticatedClient[Any]) -> None:
    if client.method == "none":
        raise InvalidClientError("a public client cannot introspect tokens")


def _verification_uri(context: AuthorizationServerContext[Any, Any]) -> str:
    if not context.verification_uri:
        raise ServerError(
            "verification_uri must be configured for the device authorization endpoint (RFC 8628)"
        )
    return context.verification_uri


def _endpoint_field(key: Endpoint) -> str:
    return (
        "device_authorization"
        if key == Endpoint.DEVICE_AUTHORIZATION
        else ("end_session" if key == Endpoint.END_SESSION else str(key))
    )


def _origin_of(issuer: str | None) -> str | None:
    if not issuer:
        return None
    url = parse_url(issuer)
    return None if url is None else url.origin


def _query_of(request: Request) -> Form:
    url = parse_url(request.url)
    if url is None:
        raise InvalidRequestError("invalid request URL")
    return Form.decode(url.search.removeprefix("?"))


def _with_actor(
    authentication: AuthorizeAuthenticationRequest[ClientT], actor: ActorClaim
) -> AuthorizeAuthenticationRequest[ClientT]:

    return replace(authentication, actor=actor)


def _with_clock(options: DpopOptions, clock: Clock) -> DpopOptions:

    return replace(options, clock=clock)


def _grants_by_type(
    grants: AuthorizationServerGrants[ClientT, UserT],
) -> dict[str, Grant[ClientT, Any]]:
    by_type: dict[str, Grant[ClientT, Any]] = {}

    def register(grant: Grant[ClientT, Any]) -> None:
        if grant.grant_type in by_type:
            raise ValueError(f'two grants use the grant type "{grant.grant_type}"; register one')
        by_type[grant.grant_type] = grant

    for slot, expected in _SLOT_GRANT_TYPES.items():
        grant = cast("Grant[ClientT, Any] | None", getattr(grants, slot))
        if grant is None:
            continue
        if grant.grant_type != expected:
            raise ValueError(
                f'the {slot} slot serves "{expected}" but its grant uses "{grant.grant_type}"'
            )
        if slot == "device_code" and not callable(
            getattr(grant, "initiate_device_authorization", None)
        ):
            raise TypeError("the device_code slot needs a grant with initiate_device_authorization")
        register(grant)
    for grant in grants.extra:
        if not is_grant_type(grant.grant_type):
            raise ValueError(
                f"the extra grant's grant type {grant.grant_type!r} is not a non-empty string "
                "of visible ASCII"
            )
        if grant.grant_type in BUILT_IN_GRANT_TYPES:
            raise ValueError(
                f'the extra grant "{grant.grant_type}" uses a built-in grant type; '
                "register it in its own slot"
            )
        register(grant)
    order = [str(grant_type) for grant_type in BUILT_IN_GRANT_TYPES]
    return dict(
        sorted(
            by_type.items(),
            key=lambda item: order.index(item[0]) if item[0] in order else len(order),
        )
    )

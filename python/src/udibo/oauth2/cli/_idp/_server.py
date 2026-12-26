"""The development identity provider: a real authorization server on a socket.

The server is a real :class:`~udibo.oauth2.server.AuthorizationServer` over
the in-memory services. Around it sit a sign-in page, an optional consent
screen, RP-initiated logout, CORS for the configured clients' origins, and
a test-control surface under ``/__admin/``. The protocol behaviour is the
same code an application runs in production; what makes this a development
tool is the storage (memory, dropped on exit) and the admin endpoints,
which mint tokens for any seeded user without their password.

Guardrails enforced rather than documented:

- The admin endpoints require a startup token in a custom header, so a
  browser must preflight and a drive-by page cannot.
- A non-loopback bind needs an explicit opt-in, and turns one-click
  sign-in off.
- On loopback, a request whose ``Host`` is not this server is refused
  (DNS rebinding).
- The issuer is pinned at startup instead of read from ``Host``.
- The sign-in and consent forms carry single-use tokens.
- The pages forbid framing and scripts.
"""

from __future__ import annotations

import asyncio
import ipaddress
import math
import socket
import sys
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal, cast
from urllib.parse import quote, unquote

from ada_url import URLSearchParams
from aiohttp import StreamReader, web

from udibo.oauth2 import _json
from udibo.oauth2._crypto.jose import SigningKey
from udibo.oauth2._url import parse_url
from udibo.oauth2.cli._idp._claims import claims_for_scope, claims_supported_by
from udibo.oauth2.cli._idp._config import (
    DevIdpConfig,
    cors_origins_of,
    jwt_audience_of,
    post_logout_redirect_uris_of,
)
from udibo.oauth2.cli._idp._pages import (
    PAGE_SECURITY_HEADERS,
    consent_page,
    html_response,
    login_page,
    message_page,
    status_page,
)
from udibo.oauth2.crypto import random_token, timing_safe_equal_string
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import AccessTokenFormat, AuthenticationContext, Client, User
from udibo.oauth2.pkce import generate_code_verifier, generate_state, s256_challenge
from udibo.oauth2.scope import Scope
from udibo.oauth2.server import (
    AccessTokenRequest,
    AuthenticatedUser,
    AuthenticationOutcome,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    AuthorizeAuthenticationRequest,
    ClientCredentialsGrant,
    ConsentDecision,
    EndSessionContext,
    EndSessionResult,
    Form,
    PasswordGrant,
    RefreshTokenGrant,
    RefreshTokenRequest,
    StaticSigningKeyProvider,
    check_client_token_sizes,
    default_token_policy,
    jwt_token_generator,
    opaque_token_generator,
    satisfies_authentication_request,
)
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.url import safe_return_to

__all__ = [
    "ADMIN_TOKEN_HEADER",
    "MIN_ADMIN_TOKEN_LENGTH",
    "DevIdentityProvider",
    "is_loopback_hostname",
    "start_dev_identity_provider",
]

_SESSION_COOKIE: Final = "dev_idp_session"
_CONSENT_COOKIE: Final = "dev_idp_consent"
_CONSENT_LIFETIME: Final = 120
_FORM_TOKEN_LIFETIME: Final = 600
_MAX_FORM_TOKENS: Final = 1000
_REAUTHENTICATION_WINDOW_SECONDS: Final = 600
_MAX_BODY_BYTES: Final = 64 * 1024
_FORM_CONTENT_TYPE: Final = "application/x-www-form-urlencoded"

MIN_ADMIN_TOKEN_LENGTH: Final = 16
"""The shortest admin token a caller may choose."""

ADMIN_TOKEN_HEADER: Final = "x-admin-token"
"""The header the admin endpoints require, carrying the token printed at startup."""

_LOOPBACK_HOSTNAMES: Final = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})
_WILDCARD_HOSTNAMES: Final = frozenset({"0.0.0.0", "::", "[::]"})  # noqa: S104 - names, not binds
_CORS_PATHS: Final = frozenset(
    {
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/token",
        "/revoke",
        "/userinfo",
        "/jwks",
    }
)
_CORS_PREFLIGHT_MAX_AGE: Final = 600


def is_loopback_hostname(hostname: str) -> bool:
    """Whether a bind address only accepts connections from this machine."""
    if hostname in _LOOPBACK_HOSTNAMES:
        return True
    try:
        address = ipaddress.IPv4Address(hostname)
    except ValueError:
        return False
    return str(address) == hostname and hostname.startswith("127.")


@dataclass(frozen=True, slots=True, kw_only=True)
class DevIdpUser(User):
    """A seeded user: its id, login name and OpenID Connect claims."""

    claims: Mapping[str, object] = field(default_factory=lambda: {})


@dataclass(frozen=True, slots=True, kw_only=True)
class _ConsentDecision:
    user_id: str
    client_id: str
    return_to: str
    created_at: int
    approved: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class _FormToken:
    purpose: Literal["login", "consent"]
    created_at: int
    session_id: str | None = None
    return_to: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class _Session:
    user_id: str
    auth_time: int
    signed_in_for: str | None = None


def _now_seconds() -> int:
    return math.floor(time.time())


def _new_session(user_id: str, signed_in_for: str | None = None) -> _Session:
    return _Session(user_id=user_id, auth_time=_now_seconds(), signed_in_for=signed_in_for)


@dataclass(slots=True, kw_only=True)
class _State:
    server: AuthorizationServer[Client, DevIdpUser]
    users: MemoryUserService[DevIdpUser]
    clients: MemoryClientService[Client, DevIdpUser]
    sessions: dict[str, _Session] = field(default_factory=lambda: {})
    consents: dict[str, _ConsentDecision] = field(default_factory=lambda: {})
    form_tokens: dict[str, _FormToken] = field(default_factory=lambda: {})
    secrets: dict[str, str] = field(default_factory=lambda: {})


def _issue_form_token(state: _State, token: _FormToken) -> str:
    oldest = token.created_at - _FORM_TOKEN_LIFETIME
    for token_id, entry in list(state.form_tokens.items()):
        if entry.created_at >= oldest and len(state.form_tokens) < _MAX_FORM_TOKENS:
            break
        del state.form_tokens[token_id]
    token_id = random_token(16)
    state.form_tokens[token_id] = token
    return token_id


def _take_form_token(state: _State, token_id: str | None) -> _FormToken | None:
    if not token_id:
        return None
    token = state.form_tokens.pop(token_id, None)
    if token is None:
        return None
    return token if _now_seconds() - token.created_at <= _FORM_TOKEN_LIFETIME else None


class _IssuerRef:
    """The issuer, pinned once the socket is bound."""

    __slots__ = ("value",)

    def __init__(self, value: str) -> None:
        self.value = value


class _DevIdpTokenGenerator:
    """Opaque tokens, or RFC 9068 JWT access tokens for a client with an audience."""

    __slots__ = ("_audiences", "_issuer", "_lifetime", "_opaque", "_signing_keys")

    def __init__(
        self,
        *,
        audiences: Mapping[str, str],
        signing_keys: StaticSigningKeyProvider,
        issuer: _IssuerRef,
        lifetime_seconds: int,
    ) -> None:
        self._audiences = audiences
        self._signing_keys = signing_keys
        self._issuer = issuer
        self._lifetime = timedelta(seconds=lifetime_seconds)
        self._opaque = opaque_token_generator()

    async def generate_access_token(
        self, request: AccessTokenRequest[Client, DevIdpUser], /
    ) -> Any:
        audience = self._audiences.get(request.client.id)
        if audience is None:
            return await self._opaque.generate_access_token(request)
        generator = jwt_token_generator(
            signing_keys=self._signing_keys,
            issuer=self._issuer.value,
            audience=audience,
            lifetime=self._lifetime,
        )
        return await generator.generate_access_token(request)

    async def generate_refresh_token(
        self, request: RefreshTokenRequest[Client, DevIdpUser], /
    ) -> Any:
        return await self._opaque.generate_refresh_token(request)


def _user_claims(user: DevIdpUser) -> dict[str, object]:
    return {"preferred_username": user.username, **user.claims}


async def _assert_clients_can_be_signed(
    config: DevIdpConfig, signing_keys: StaticSigningKeyProvider
) -> None:
    for client in config.clients:
        for alg, kind in (
            (client.id_token_signed_response_alg, "ID tokens"),
            (client.access_token_signed_response_alg, "access tokens"),
        ):
            if alg and alg not in signing_keys.signing_algorithms:
                raise ValueError(
                    f"client {client.id} asks for {alg} {kind}, but the provider has no {alg} "
                    'signing key; add one to "signingKey" or "signingAlgorithms"'
                )
        audience = jwt_audience_of(client)
        for user in config.users:
            claims = {"preferred_username": user.username, **user.claims}
            try:
                await check_client_token_sizes(
                    Client(
                        id=client.id,
                        grants=client.grants,
                        id_token_signed_response_alg=client.id_token_signed_response_alg,
                        access_token_signed_response_alg=client.access_token_signed_response_alg,
                        access_token_format=AccessTokenFormat(
                            "opaque" if audience is None else "jwt"
                        ),
                    ),
                    signing_keys=signing_keys,
                    issuer=config.issuer or f"http://{config.hostname}:65535",
                    subject=user.id,
                    id_token=any(grant != "client_credentials" for grant in client.grants),
                    id_token_claims=claims,
                    audience=audience,
                )
            except Exception as error:
                raise ValueError(f"{error} for user {user.id}") from error


async def _create_state(
    config: DevIdpConfig, signing_keys: StaticSigningKeyProvider, issuer: _IssuerRef
) -> _State:
    users: MemoryUserService[DevIdpUser] = MemoryUserService()
    clients: MemoryClientService[Client, DevIdpUser] = MemoryClientService(user_service=users)
    codes: MemoryAuthorizationCodeService[Client, DevIdpUser] = MemoryAuthorizationCodeService(
        client_service=clients, user_service=users
    )
    tokens: MemoryTokenStore[Client, DevIdpUser] = MemoryTokenStore(
        client_service=clients, user_service=users, authorization_code_service=codes
    )
    audiences = {
        client.id: audience
        for client in config.clients
        if (audience := jwt_audience_of(client)) is not None
    }
    services = AuthorizationServerServices(
        client_service=clients,
        token_service=tokens,
        token_policy=default_token_policy(
            access_token_lifetime=timedelta(seconds=config.access_token_lifetime)
        ),
        token_generator=cast(
            "Any",
            _DevIdpTokenGenerator(
                audiences=audiences,
                signing_keys=signing_keys,
                issuer=issuer,
                lifetime_seconds=config.access_token_lifetime,
            ),
        ),
        authorization_code_service=codes,
        user_service=users,
    )
    grants: dict[str, Any] = {}
    if config.grants.authorization_code:
        grants["authorization_code"] = AuthorizationCodeGrant(
            allow_refresh_token=config.grants.refresh_token, require_pkce=config.require_pkce
        )
    if config.grants.client_credentials:
        grants["client_credentials"] = ClientCredentialsGrant()
    if config.grants.refresh_token:
        grants["refresh_token"] = RefreshTokenGrant()
    if config.grants.password:
        grants["password"] = PasswordGrant(allow_refresh_token=config.grants.refresh_token)

    sessions: dict[str, _Session] = {}

    def resolve(_request: Request) -> AuthorizationServerContext[Client, DevIdpUser]:
        return AuthorizationServerContext(services=services, issuer=issuer.value)

    def user_claims(user: DevIdpUser, scope: Scope | None, *_context: object) -> dict[str, object]:
        return claims_for_scope(_user_claims(user), scope)

    def end_session(context: EndSessionContext[Client]) -> EndSessionResult:
        session_id = _read_cookie(context.request, _SESSION_COOKIE)
        if session_id:
            sessions.pop(session_id, None)
        return EndSessionResult(headers=(("set-cookie", _cookie(_SESSION_COOKIE, "", max_age=0)),))

    server: AuthorizationServer[Client, DevIdpUser] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(**grants),
        scopes_supported=config.scopes_supported,
        claims_supported=claims_supported_by(
            {"preferred_username": user.username, **user.claims} for user in config.users
        ),
        signing_keys=signing_keys,
        user_claims=user_claims,
        end_session=end_session,
    )
    state = _State(server=server, users=users, clients=clients, sessions=sessions)
    for user in config.users:
        await users.add(
            DevIdpUser(id=user.id, username=user.username, claims=dict(user.claims)),
            user.password,
        )
    for client in config.clients:
        await clients.add(
            Client(
                id=client.id,
                grants=client.grants,
                redirect_uris=client.redirect_uris,
                post_logout_redirect_uris=post_logout_redirect_uris_of(client),
                id_token_signed_response_alg=client.id_token_signed_response_alg,
                access_token_signed_response_alg=client.access_token_signed_response_alg,
                access_token_format=AccessTokenFormat(client.access_token_format),
            ),
            client.secret,
            client.owner_user_id,
        )
        if client.secret:
            state.secrets[client.id] = client.secret
    return state


_URI_COMPONENT_SAFE: Final = "-_.!~*'()"


def _read_cookie(request: Request, name: str) -> str | None:
    header = request.header("cookie")
    if not header:
        return None
    for entry in header.split(";"):
        key, separator, value = entry.partition("=")
        if separator and key.strip() == name:
            return unquote(value.strip())
    return None


def _cookie(name: str, value: str, *, max_age: int | None = None, path: str = "/") -> str:
    parts = [f"{name}={quote(value, safe=_URI_COMPONENT_SAFE)}", f"Path={path}", "HttpOnly"]
    parts.append("SameSite=Lax")
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    return "; ".join(parts)


def _redirect(location: str, *headers: tuple[str, str]) -> Response:
    return Response(status=303, headers=(*headers, ("location", location)))


def _with_security_headers(response: Response) -> Response:
    headers = [
        (name, value) for name, value in response.headers if name != "x-content-type-options"
    ]
    headers.append(("x-content-type-options", "nosniff"))
    content_type = response.header("content-type") or ""
    if content_type.startswith("text/html") and response.header("content-security-policy") is None:
        names = set(PAGE_SECURITY_HEADERS)
        headers = [(name, value) for name, value in headers if name not in names]
        headers.extend(PAGE_SECURITY_HEADERS.items())
    return replace(response, headers=tuple(headers))


def _host_authority(hostname: str, port: int) -> str:
    bare = hostname.removeprefix("[").removesuffix("]")
    return f"{f'[{bare}]' if ':' in bare else bare}:{port}"


def _served_hosts(issuer: str, names: Sequence[str], port: int) -> set[str]:
    hosts = {_host_authority(name, port) for name in names}
    url = parse_url(issuer)
    if url is not None:
        hosts.add(url.host)
        if not url.port:
            hosts.add(
                _host_authority(
                    url.hostname.removeprefix("[").removesuffix("]"),
                    443 if url.protocol == "https:" else 80,
                )
            )
    return {host.lower() for host in hosts}


def _json_response(body: object, status: int = 200, *headers: tuple[str, str]) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/json"), ("cache-control", "no-store"), *headers),
        body=_json.dumps(body).encode("utf-8"),
    )


def _json_error(status: int, message: str) -> Response:
    return _json_response({"error": message}, status)


def _reject_unauthorized_admin(request: Request, admin_token: str) -> Response | None:
    if request.header("origin") is not None:
        return _json_error(
            403,
            "the admin API refuses browser cross-origin requests; call it from your test runner",
        )
    presented = request.header(ADMIN_TOKEN_HEADER)
    if not presented or not timing_safe_equal_string(presented, admin_token):
        return _json_error(
            401,
            f"the admin API requires the {ADMIN_TOKEN_HEADER} header; its value is printed at "
            "startup",
        )
    if request.method == "POST":
        content_type = (request.header("content-type") or "").lower()
        if not content_type.startswith("application/json"):
            return _json_error(415, "the admin API requires content-type: application/json")
    return None


def _answer_preflight(origin: str, *, allowed: bool) -> Response:
    vary = (("vary", "Origin"),)
    if not allowed:
        return _json_response(
            {
                "error": f"origin {origin} is not allowed; register a redirect URI on it or list "
                'it in "corsOrigins"'
            },
            403,
            *vary,
        )
    return Response(
        status=204,
        headers=(
            ("cache-control", "no-store"),
            *vary,
            ("access-control-allow-origin", origin),
            ("access-control-allow-methods", "GET, POST"),
            ("access-control-allow-headers", "authorization, content-type"),
            ("access-control-max-age", str(_CORS_PREFLIGHT_MAX_AGE)),
        ),
    )


def _path_and_query(request: Request) -> str:
    url = parse_url(request.url)
    return "/" if url is None else f"{url.pathname}{url.search}"


def _query(request: Request) -> Form:
    url = parse_url(request.url)
    return Form.decode("" if url is None else url.search.removeprefix("?"))


def _read_form(request: Request) -> Form:
    content_type = (request.header("content-type") or "").split(";")[0].strip().lower()
    if content_type != _FORM_CONTENT_TYPE:
        raise ValueError(f"content-type must be {_FORM_CONTENT_TYPE}")
    return Form.decode(request.body.decode("utf-8", "replace"))


def _current_session(state: _State, request: Request) -> _Session | None:
    session_id = _read_cookie(request, _SESSION_COOKIE)
    return state.sessions.get(session_id) if session_id else None


async def _current_user(state: _State, request: Request) -> DevIdpUser | None:
    session = _current_session(state, request)
    return None if session is None else await state.users.get(session.user_id)


def _same_return_to(a: str, b: str) -> bool:
    base = "http://idp.invalid"
    left, right = parse_url(a, base), parse_url(b, base)
    return (
        left is not None
        and right is not None
        and left.origin == right.origin
        and left.pathname == right.pathname
        and left.search == right.search
    )


@dataclass(slots=True, kw_only=True)
class DevIdentityProvider:
    """A running development identity provider.

    Attributes:
        url: The base URL the server is reachable at.
        issuer: The issuer pinned at startup.
        admin_token: The token the ``/__admin/`` endpoints require.
        port: The port bound.
        hostname: The address bound.

    """

    url: str
    issuer: str
    admin_token: str
    port: int
    hostname: str
    _runner: web.AppRunner
    _closed: asyncio.Event
    _closing: bool

    async def wait_closed(self) -> None:
        """Return once the server has shut down."""
        await self._closed.wait()

    async def shutdown(self) -> None:
        """Stop accepting connections and drain in-flight requests."""
        if self._closing:
            await self._closed.wait()
            return
        self._closing = True
        try:
            await self._runner.cleanup()
        finally:
            self._closed.set()


class _Provider:
    """The routes, over a state that ``/__admin/reset`` replaces."""

    def __init__(
        self,
        *,
        config: DevIdpConfig,
        state: _State,
        signing_keys: StaticSigningKeyProvider,
        issuer: _IssuerRef,
        admin_token: str,
    ) -> None:
        self.config = config
        self.state = state
        self.signing_keys = signing_keys
        self.issuer = issuer
        self.admin_token = admin_token
        self.quick_sign_in = False
        self.allowed_hosts: set[str] | None = None
        self.cors_origins = cors_origins_of(config)

    async def handle(self, request: Request) -> Response:
        return _with_security_headers(await self._answer(request))

    def misdirected(self, hosts: Sequence[str]) -> Response | None:
        """The 421 answer for a Host this server does not serve (DNS rebinding), else None."""
        host = ", ".join(hosts).lower()
        if self.allowed_hosts is not None and host not in self.allowed_hosts:
            return _json_error(
                421,
                f"this server does not answer for host {_json.dumps(host)}; use its issuer or "
                "the address it is bound to",
            )
        return None

    async def _answer(self, request: Request) -> Response:
        misdirected = self.misdirected([request.header("host") or ""])
        if misdirected is not None:
            return misdirected
        url = parse_url(request.url)
        pathname = "/" if url is None else url.pathname
        if pathname not in _CORS_PATHS:
            return await self._route(request, pathname)
        origin = request.header("origin")
        allowed = origin is not None and origin in self.cors_origins
        if (
            origin is not None
            and request.method == "OPTIONS"
            and request.header("access-control-request-method") is not None
        ):
            return _answer_preflight(origin, allowed=allowed)
        routed = await self._route(request, pathname)
        headers = [*routed.headers, ("vary", "Origin")]
        if allowed and origin is not None:
            headers = [pair for pair in headers if pair[0] != "access-control-allow-origin"]
            headers.append(("access-control-allow-origin", origin))
        return replace(routed, headers=tuple(headers))

    async def _route(self, request: Request, pathname: str) -> Response:  # noqa: PLR0911, PLR0912 - one branch per route
        method = request.method
        if pathname.startswith("/__admin/"):
            rejected = _reject_unauthorized_admin(request, self.admin_token)
            if rejected is not None:
                return rejected
        state = self.state
        try:
            if pathname == "/":
                return html_response(
                    status_page(
                        issuer=self.issuer.value,
                        users=self.config.users,
                        clients=self.config.clients,
                    )
                )
            if pathname == "/authorize":
                return await self._authorize(request)
            handlers: dict[str, Callable[[Request], Awaitable[Response]]] = {
                "/token": state.server.handle_token_request,
                "/revoke": state.server.handle_revocation_request,
                "/introspect": state.server.handle_introspection_request,
                "/userinfo": state.server.handle_userinfo_request,
                "/jwks": state.server.handle_jwks_request,
                "/.well-known/openid-configuration": state.server.handle_oidc_metadata_request,
                "/.well-known/oauth-authorization-server": state.server.handle_metadata_request,
            }
            if pathname in handlers:
                return await handlers[pathname](request)
            if pathname == "/login":
                if method == "POST":
                    return await self._login_submission(request)
                return html_response(
                    self._login_page(safe_return_to(_query(request).get("return_to")))
                )
            if pathname == "/consent":
                if method != "POST":
                    return _json_error(405, "method must be POST")
                return await self._consent_submission(request)
            if pathname in ("/end_session", "/logout"):
                return await self._end_session(request)
            if pathname == "/__admin/state":
                return self._admin_state()
            if pathname in ("/__admin/reset", "/__admin/session", "/__admin/tokens"):
                if method != "POST":
                    return _json_error(405, "method must be POST")
                if pathname == "/__admin/reset":
                    self.state = await _create_state(self.config, self.signing_keys, self.issuer)
                    return _json_response({"reset": True})
                if pathname == "/__admin/session":
                    return await self._admin_session(request)
                return await self._admin_tokens(request)
            return _json_error(404, f"no route for {pathname}")
        except Exception as error:  # noqa: BLE001 - a dev tool answers every failure
            return _json_error(400, str(error))

    def _login_page(self, return_to: str, error: str | None = None) -> str:
        return login_page(
            return_to=return_to,
            users=self.config.users,
            quick_sign_in=self.quick_sign_in,
            form_token=_issue_form_token(
                self.state, _FormToken(purpose="login", created_at=_now_seconds())
            ),
            error=error,
        )

    async def _authorize(self, request: Request) -> Response:
        state = self.state
        try:
            as_get = await state.server.authorize_request_as_get(request)
        except Exception:  # noqa: BLE001 - the server answers the same failure below
            as_get = request
        return_to = _path_and_query(as_get)

        async def authenticate_user(
            _request: Request, authentication: AuthorizeAuthenticationRequest[Client]
        ) -> AuthenticatedUser[DevIdpUser] | Response:
            session = _current_session(state, request)
            user = None if session is None else await state.users.get(session.user_id)
            if session is not None and user is not None:
                context = AuthenticationContext(auth_time=session.auth_time)
                reauthenticated = (
                    session.signed_in_for == return_to
                    and _now_seconds() - session.auth_time <= _REAUTHENTICATION_WINDOW_SECONDS
                )
                outcome = AuthenticationOutcome(
                    authentication_context=context, reauthenticated=reauthenticated
                )
                if satisfies_authentication_request(authentication, outcome, datetime.now(UTC)):
                    return AuthenticatedUser(
                        user=user, authentication_context=context, reauthenticated=reauthenticated
                    )
            return html_response(self._login_page(return_to))

        async def grant_consent(*_args: object) -> ConsentDecision:
            return ConsentDecision(approved=True)

        async def handle_consent(
            client: Client, requested_scope: Scope | None, *_rest: object
        ) -> ConsentDecision | Response:
            session_id = _read_cookie(request, _SESSION_COOKIE)
            user = await _current_user(state, request)
            if user is None or not session_id:
                return ConsentDecision(approved=False)
            decision_id = _read_cookie(request, _CONSENT_COOKIE)
            decision = state.consents.pop(decision_id, None) if decision_id else None
            if (
                decision is not None
                and decision.user_id == user.id
                and decision.client_id == client.id
                and _same_return_to(decision.return_to, return_to)
                and _now_seconds() - decision.created_at <= _CONSENT_LIFETIME
            ):
                return ConsentDecision(approved=decision.approved)
            return html_response(
                consent_page(
                    client_id=client.id,
                    scope=str(requested_scope) if requested_scope else None,
                    username=user.username or user.id,
                    return_to=return_to,
                    form_token=_issue_form_token(
                        state,
                        _FormToken(
                            purpose="consent",
                            created_at=_now_seconds(),
                            session_id=session_id,
                            return_to=return_to,
                        ),
                    ),
                )
            )

        return await state.server.handle_authorize_request(
            as_get,
            authenticate_user,
            handle_consent if self.config.consent == "prompt" else grant_consent,
        )

    async def _login_submission(self, request: Request) -> Response:
        state = self.state
        form = _read_form(request)
        return_to = safe_return_to(form.get("return_to"))
        quick = form.get("as")
        token = _take_form_token(state, form.get("form_token"))
        if token is None or token.purpose != "login":
            return html_response(
                self._login_page(
                    return_to,
                    "This sign-in form expired or was not issued by this server. Sign in again.",
                ),
                403,
            )
        user: DevIdpUser | None = None
        error: str | None = None
        if quick:
            if not self.quick_sign_in:
                error = (
                    "One-click sign-in is off because this server is not bound to loopback. "
                    "Enter the password."
                )
            else:
                user = await state.users.find_by_username(quick)
                if user is None:
                    error = f'No seeded user named "{quick}".'
        else:
            username, password = form.get("username"), form.get("password")
            if username is not None and password is not None:
                user = await state.users.get_authenticated(username, password)
            if user is None:
                error = "Unknown username or password."
        if user is None:
            return html_response(self._login_page(return_to, error), 401)
        session_id = random_token(16)
        state.sessions[session_id] = _new_session(user.id, return_to)
        return _redirect(return_to, ("set-cookie", _cookie(_SESSION_COOKIE, session_id)))

    async def _consent_submission(self, request: Request) -> Response:
        state = self.state
        user = await _current_user(state, request)
        if user is None:
            return _redirect("/login")
        form = _read_form(request)
        return_to = safe_return_to(form.get("return_to"))
        target = parse_url(return_to, request.url)
        client_id = (
            None
            if target is None
            else Form.decode(target.search.removeprefix("?")).get("client_id")
        )
        if target is None or target.pathname != "/authorize" or not client_id:
            return html_response(
                message_page("Invalid consent request", "Start again from your app."), 400
            )
        token = _take_form_token(state, form.get("form_token"))
        session_id = _read_cookie(request, _SESSION_COOKIE)
        if (
            token is None
            or token.purpose != "consent"
            or not session_id
            or token.session_id != session_id
            or token.return_to is None
            or not _same_return_to(token.return_to, return_to)
        ):
            return html_response(
                message_page(
                    "Consent form expired",
                    "This consent form expired or was not issued for this request. Start again "
                    "from your app.",
                ),
                403,
            )
        decision_id = random_token(16)
        state.consents[decision_id] = _ConsentDecision(
            user_id=user.id,
            client_id=client_id,
            return_to=return_to,
            created_at=_now_seconds(),
            approved=form.get("decision") == "approve",
        )
        return _redirect(
            return_to,
            ("set-cookie", _cookie(_CONSENT_COOKIE, decision_id, max_age=_CONSENT_LIFETIME)),
        )

    async def _end_session(self, request: Request) -> Response:
        if request.method == "POST":
            params = Form.decode(request.body.decode("utf-8", "replace"))
            query = URLSearchParams("")
            for name, value in params:
                query.append(name, value)
            url = parse_url(request.url)
            if url is None:  # pragma: no cover - the socket layer builds the URL
                return _json_error(400, "invalid request URL")
            url.search = str(query)
            forwarded = Request(
                method="GET",
                url=url.href,
                headers=tuple(
                    pair
                    for pair in request.headers
                    if pair[0] not in ("content-length", "content-type", "transfer-encoding")
                ),
            )
        else:
            params, forwarded = _query(request), request
        requested = params.get("post_logout_redirect_uri")
        response = await self.state.server.handle_end_session_request(forwarded)
        if response.status == 302:
            return replace(response, status=303)
        if response.status != 204:
            return response
        kept = tuple(
            pair for pair in response.headers if pair[0] not in ("content-type", "cache-control")
        )
        headers = (
            *kept,
            ("content-type", "text/html; charset=utf-8"),
            ("cache-control", "no-store"),
        )
        if requested:
            page = message_page(
                "Invalid logout request",
                "The session was dropped, but post_logout_redirect_uri must exactly match a "
                "redirect URI or post-logout redirect URI registered by the client the request "
                "names by client_id or by a valid id_token_hint.",
            )
            return Response(status=400, headers=headers, body=page.encode("utf-8"))
        page = message_page("Signed out", "The session was dropped.")
        return Response(status=200, headers=headers, body=page.encode("utf-8"))

    @staticmethod
    def _read_json_body(request: Request) -> dict[str, object]:
        text = request.body.decode("utf-8", "replace")
        if not text.strip():
            return {}
        parsed = _json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("body must be a JSON object")
        return cast("dict[str, object]", parsed)

    async def _requested_user(self, body: Mapping[str, object]) -> DevIdpUser | None:
        user_id, username = body.get("userId"), body.get("username")
        if isinstance(user_id, str):
            return await self.state.users.get(user_id)
        if isinstance(username, str):
            return await self.state.users.find_by_username(username)
        return None

    async def _admin_session(self, request: Request) -> Response:
        user = await self._requested_user(self._read_json_body(request))
        if user is None:
            return _json_error(400, 'no seeded user matched "userId" or "username"')
        session_id = random_token(16)
        self.state.sessions[session_id] = _new_session(user.id)
        return _json_response(
            {
                "sessionId": session_id,
                "cookie": _SESSION_COOKIE,
                "user": {"id": user.id, "username": user.username},
            },
            200,
            ("set-cookie", _cookie(_SESSION_COOKIE, session_id)),
        )

    async def _admin_tokens(self, request: Request) -> Response:  # noqa: PLR0911 - one refusal each
        state = self.state
        body = self._read_json_body(request)
        user = await self._requested_user(body)
        if user is None:
            return _json_error(400, 'no seeded user matched "userId" or "username"')
        client_id = body.get("clientId")
        if not isinstance(client_id, str):
            return _json_error(400, '"clientId" is required')
        client = await state.clients.get(client_id)
        if client is None:
            return _json_error(400, f'unknown client "{client_id}"')
        if "authorization_code" not in client.grants:
            return _json_error(
                400, f'client "{client.id}" is not registered for the authorization_code grant'
            )
        requested_uri = body.get("redirectUri")
        redirect_uri = (
            requested_uri
            if isinstance(requested_uri, str)
            else (client.redirect_uris[0] if client.redirect_uris else None)
        )
        if not redirect_uri:
            return _json_error(400, f'client "{client.id}" has no redirect URI')
        requested_scope = body.get("scope")
        scope = (
            requested_scope
            if isinstance(requested_scope, str)
            else " ".join(self.config.scopes_supported)
        )
        verifier = generate_code_verifier()
        origin = parse_url(request.url)
        base = "http://idp.invalid" if origin is None else origin.origin
        query = URLSearchParams("")
        for name, value in (
            ("response_type", "code"),
            ("client_id", client.id),
            ("redirect_uri", redirect_uri),
            ("scope", scope),
            ("state", generate_state()),
            ("code_challenge", s256_challenge(verifier)),
            ("code_challenge_method", "S256"),
        ):
            query.append(name, value)

        async def signed_in(*_args: object) -> AuthenticatedUser[DevIdpUser]:
            return AuthenticatedUser(user=user)

        authorized = await state.server.handle_authorize_request(
            Request(method="GET", url=f"{base}/authorize?{query}"), signed_in
        )
        location = authorized.header("location")
        if not location:
            return _json_error(400, "the authorization request was rejected")
        answer = parse_url(location)
        params = Form.decode("" if answer is None else answer.search.removeprefix("?"))
        code = params.get("code")
        if not code:
            return _json_error(
                400,
                params.get("error_description")
                or params.get("error")
                or "the authorization request failed",
            )
        form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("client_id", client.id),
            ("code_verifier", verifier),
        ]
        secret = state.secrets.get(client.id)
        if secret:
            form.append(("client_secret", secret))
        encoded = URLSearchParams("")
        for name, value in form:
            encoded.append(name, value)
        return await state.server.handle_token_request(
            Request(
                method="POST",
                url=f"{base}/token",
                headers=(("content-type", _FORM_CONTENT_TYPE),),
                body=str(encoded).encode("utf-8"),
            )
        )

    def _admin_state(self) -> Response:
        return _json_response(
            {
                "issuer": self.issuer.value,
                "users": [{"id": user.id, "username": user.username} for user in self.config.users],
                "clients": [
                    {
                        "id": client.id,
                        "confidential": client.secret is not None,
                        "redirectUris": list(client.redirect_uris),
                        "grants": list(client.grants),
                        "accessTokenFormat": client.access_token_format,
                        **(
                            {}
                            if (audience := jwt_audience_of(client)) is None
                            else {"audience": audience}
                        ),
                    }
                    for client in self.config.clients
                ],
                "sessions": len(self.state.sessions),
            }
        )


async def _read_bounded(stream: StreamReader) -> bytes | None:
    """Read the whole body, or ``None`` once it passes the limit."""
    chunks: list[bytes] = []
    size = 0
    while chunk := await stream.read(_MAX_BODY_BYTES + 1 - size):
        chunks.append(chunk)
        size += len(chunk)
        if size > _MAX_BODY_BYTES:
            return None
    return b"".join(chunks)


def _socket_handler(
    provider: _Provider, base: Callable[[], str]
) -> Callable[[web.Request], Awaitable[web.StreamResponse]]:
    async def handle(incoming: web.Request) -> web.StreamResponse:
        misdirected = provider.misdirected(incoming.headers.getall("host", []))
        body = None if misdirected else await _read_bounded(incoming.content)
        if misdirected is not None:
            answer = _with_security_headers(misdirected)
        elif body is None:
            answer = _with_security_headers(
                _json_error(413, f"request body exceeds {_MAX_BODY_BYTES} bytes")
            )
        else:
            try:
                request = Request(
                    method=incoming.method,
                    url=f"{base()}{incoming.raw_path}",
                    headers=tuple(
                        (name.lower(), value) for name, value in incoming.headers.items()
                    ),
                    body=body,
                )
            except ValueError as error:
                answer = _with_security_headers(_json_error(400, str(error)))
            else:
                answer = await provider.handle(request)
        response = web.Response(status=answer.status, body=answer.body)
        for name, value in answer.headers:
            response.headers.add(name, value)
        return response

    return handle


def _bind_host(hostname: str) -> str:
    """``[::1]`` names the IPv6 address ``::1``, as in a URL."""
    if hostname.startswith("[") and hostname.endswith("]"):
        return hostname[1:-1]
    return hostname


async def _bind(hostname: str, port: int) -> socket.socket:
    """Bind one listening socket, to the first address the name resolves to that binds.

    One socket, as Node and Rust bind: a name with several addresses never gets
    a second listener that the loopback check and the banner would miss.
    """
    infos = await asyncio.get_running_loop().getaddrinfo(
        _bind_host(hostname), port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
    )
    last: OSError = OSError(f"{hostname} resolved to no address")
    for family, kind, proto, _, address in infos:
        listener = socket.socket(family, kind, proto)
        try:
            if sys.platform != "win32":
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(address)
            listener.listen(128)
        except OSError as error:
            listener.close()
            last = error
            continue
        listener.setblocking(False)
        return listener
    raise last


async def start_dev_identity_provider(
    *,
    config: DevIdpConfig,
    signing_keys: Sequence[SigningKey],
    admin_token: str | None = None,
    allow_remote_access: bool = False,
) -> DevIdentityProvider:
    """Start the development identity provider and return once it accepts connections.

    The caller owns the lifetime: call :meth:`DevIdentityProvider.shutdown`.
    This server is for development and CI only: its ``/__admin/``
    endpoints mint tokens for any seeded user without their password.

    Raises:
        ValueError: When the config binds a non-loopback address without
            ``allow_remote_access``, the admin token is too short, or a
            client's tokens cannot be signed.

    """
    if not is_loopback_hostname(config.hostname) and not allow_remote_access:
        raise ValueError(
            f"refusing to bind {config.hostname}: a non-loopback address exposes the admin "
            "endpoints, which mint tokens for any seeded user. Pass --unsafe-remote-access if "
            "the network really is one you control."
        )
    if admin_token is not None and len(admin_token) < MIN_ADMIN_TOKEN_LENGTH:
        raise ValueError(f"the admin token must be at least {MIN_ADMIN_TOKEN_LENGTH} characters")
    token = admin_token if admin_token is not None else random_token(16)
    issuer = _IssuerRef(config.issuer or "")
    keys = StaticSigningKeyProvider(signing_keys)
    await _assert_clients_can_be_signed(config, keys)
    provider = _Provider(
        config=config,
        state=await _create_state(config, keys, issuer),
        signing_keys=keys,
        issuer=issuer,
        admin_token=token,
    )
    bound = {"url": ""}
    app = web.Application(client_max_size=_MAX_BODY_BYTES + 1)
    app.router.add_route("*", "/{tail:.*}", _socket_handler(provider, lambda: bound["url"]))
    runner = web.AppRunner(app, access_log=None, handle_signals=False)
    await runner.setup()
    try:
        listener = await _bind(config.hostname, config.port)
    except OSError as error:
        await runner.cleanup()
        raise ValueError(
            f"could not listen on {config.hostname}:{config.port} ({error.strerror or error})"
        ) from None
    site = web.SockSite(runner, listener)
    try:
        await site.start()
    except BaseException:
        listener.close()
        await runner.cleanup()
        raise
    address = listener.getsockname()
    hostname, port = str(address[0]), int(address[1])
    provider.quick_sign_in = is_loopback_hostname(hostname)
    if not provider.quick_sign_in and not allow_remote_access:
        await runner.cleanup()
        raise ValueError(
            f"refusing to serve on {hostname}: {config.hostname} resolved to an address that is "
            "not loopback, which exposes the admin endpoints. Pass --unsafe-remote-access if the "
            "network really is one you control."
        )
    host = f"[{hostname}]" if ":" in hostname else hostname
    url = f"http://{host}:{port}"
    bound["url"] = url
    if not issuer.value:
        issuer.value = f"http://{'localhost' if hostname in _WILDCARD_HOSTNAMES else host}:{port}"
    if provider.quick_sign_in:
        provider.allowed_hosts = _served_hosts(
            issuer.value, [hostname, config.hostname, "localhost", "127.0.0.1", "::1"], port
        )
    elif hostname not in _WILDCARD_HOSTNAMES:
        provider.allowed_hosts = _served_hosts(issuer.value, [hostname, config.hostname], port)
    return DevIdentityProvider(
        url=url,
        issuer=issuer.value,
        admin_token=token,
        port=port,
        hostname=hostname,
        _runner=runner,
        _closed=asyncio.Event(),
        _closing=False,
    )

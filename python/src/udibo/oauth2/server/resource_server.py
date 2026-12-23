"""The resource server: authenticate requests by their access token, and answer refusals.

:class:`ResourceServer` reads the token a request presents (an RFC 6750
``Authorization: Bearer`` header, a form-encoded ``access_token`` in a POST
body, or a DPoP-bound token when DPoP is configured), resolves it with a
:class:`~udibo.oauth2.server.TokenReader`, checks its expiry, sender binding
and scope, and builds the RFC 6750 or RFC 9457 error response for a refusal.
:meth:`ResourceServer.asgi_middleware` and :mod:`udibo.oauth2.fastapi`
put it in front of an application.
"""

from __future__ import annotations

import inspect
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import TYPE_CHECKING, Final, Generic, Literal, cast

from udibo.oauth2 import _json
from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import (
    MalformedRequestError,
    request_from_asgi,
    send_asgi_response,
)
from udibo.oauth2.authorization import (
    Authorization,
    OrganizationRequirement,
    RequireConditions,
    authorization_from_claims,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.defaults import (
    DEFAULT_MAX_TOKEN_BODY_BYTES,
    DEFAULT_REALM,
    DEFAULT_RESOURCE_SERVER_CLOCK_SKEW,
)
from udibo.oauth2.errors import (
    _SPEC,  # pyright: ignore[reportPrivateUsage]
    AccessDeniedError,
    ErrorCode,
    InsufficientPermissionsError,
    InsufficientScopeError,
    InvalidDpopProofError,
    InvalidRequestError,
    InvalidTokenError,
    OAuth2Error,
    ServerError,
    UseDpopNonceError,
    is_local_oauth2_error,
    to_oauth2_error,
    with_headers,
)
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import ActorClaim, ClientT, Token, UserT
from udibo.oauth2.scope import Scope, ScopePredicate
from udibo.oauth2.server._claims import check_clock_skew, resolve
from udibo.oauth2.server._fetch import check_max_bytes
from udibo.oauth2.server.dpop import (
    DPOP_SIGNING_ALGORITHMS,
    DpopOptions,
    DpopProofTarget,
    verify_dpop_proof,
)
from udibo.oauth2.text import decode_form, utf8_decode

if TYPE_CHECKING:
    from udibo.oauth2.asgi import Message, Receive, Send
    from udibo.oauth2.asgi import Scope as AsgiScope
    from udibo.oauth2.server.services import TokenReader

__all__ = [
    "ASGI_CONTEXT_KEY",
    "ASGI_SERVER_KEY",
    "BEARER_TOKEN",
    "DPOP_TOKEN",
    "AuthenticatedContext",
    "ResourceServer",
    "ResourceServerContext",
    "ResourceServerServices",
]

BEARER_TOKEN: Final = re.compile(r" *(?:[Bb][Ee][Aa][Rr][Ee][Rr]) +([\w\-.~+/]+=*) *", re.ASCII)
"""An ``Authorization: Bearer`` value (RFC 6750 section 2.1); group 1 is the token."""

DPOP_TOKEN: Final = re.compile(r" *(?:[Dd][Pp][Oo][Pp]) +([\w\-.~+/]+=*) *", re.ASCII)
"""An ``Authorization: DPoP`` value (RFC 9449 section 7.1); group 1 is the token."""

ASGI_CONTEXT_KEY: Final = "udibo.oauth2"
"""The ASGI scope key :meth:`ResourceServer.asgi_middleware` stores the
:class:`AuthenticatedContext` under."""

ASGI_SERVER_KEY: Final = "udibo.oauth2.resource_server"
"""The ASGI scope key naming the :class:`ResourceServer` that stored the context."""

_MAX_REPLAYED: Final = 2**53 - 1

ErrorFormat = Literal["oauth2", "problem-details"]

_FAILURE_LABELS: Final = {
    "organization": "requires organization",
    "role": "requires role",
    "org_role": "requires organization role",
    "permission": "requires permission",
}
_PRINTABLE_ASCII: Final = re.compile(r"[\x20-\x7e]*")
_CONTROL_CHARACTERS: Final = re.compile(r"[\x00-\x1f\x7f]")
_OUTSIDE_DESCRIPTION_SET: Final = re.compile(r"[^\x20\x21\x23-\x5b\x5d-\x7e]")
_SCOPE_TOKEN: Final = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+")
_SURROGATE: Final = re.compile("[\ud800-\udfff]")
_OAUTH2_CONTENT_TYPE: Final = "application/json;charset=UTF-8"
_FORM_TYPE: Final = "application/x-www-form-urlencoded"


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourceServerServices(Generic[ClientT, UserT]):
    """What the resource server resolves tokens with.

    Attributes:
        token_service: Resolves an access token to its :class:`~udibo.oauth2.Token`.

    """

    token_service: TokenReader[ClientT, UserT]


@dataclass(frozen=True, slots=True, kw_only=True)
class ResourceServerContext(Generic[ClientT, UserT]):
    """The services and public origin for one request.

    Attributes:
        services: The services to resolve the token with.
        origin: The resource's public origin, such as ``https://api.example.com``;
            DPoP needs it to know the URL a proof must name.

    """

    services: ResourceServerServices[ClientT, UserT]
    origin: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthenticatedContext(Generic[ClientT, UserT]):
    """An authenticated request.

    Attributes:
        token: The token the request presented.
        client: The token's client.
        user: The token's user; ``None`` for a machine token.
        scope: The granted scope.
        authorization: Roles, permissions and organization, from the claims.
        actor: The party acting for the user (token exchange), if any.

    """

    token: Token[ClientT, UserT]
    client: ClientT
    user: UserT | None
    scope: Scope | None
    authorization: Authorization
    actor: ActorClaim | None = None


@dataclass(frozen=True, slots=True)
class _Presented:
    access_token: str = field(repr=False)
    scheme: Literal["Bearer", "DPoP"]


def _check_realm(realm: str) -> str:
    if not isinstance(realm, str) or _PRINTABLE_ASCII.fullmatch(realm) is None:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ValueError(
            f"realm must contain only printable ASCII characters (U+0020 to U+007E), got {realm!r}"
        )
    return realm


def _quote_realm(realm: str) -> str:
    return '"' + re.sub(r'(["\\])', r"\\\1", realm) + '"'


def _challenge_description(text: str) -> str:
    # One ? per code point; a lone surrogate is one code point, as in a USVString.
    text = _CONTROL_CHARACTERS.sub("", _SURROGATE.sub("�", text)).replace('"', "'")
    return _OUTSIDE_DESCRIPTION_SET.sub("?", text)


def _challenge_scope(scope: str) -> str | None:
    tokens = [token for token in scope.split(" ") if token]
    if tokens and all(_SCOPE_TOKEN.fullmatch(token) for token in tokens):
        return " ".join(tokens)
    return None


def _challenge_codes(*, dpop: bool) -> frozenset[str]:
    return frozenset(
        str(code)
        for code, spec in _SPEC.items()
        if (spec.dpop_challenge if dpop else spec.bearer_challenge)
    )


_BEARER_CHALLENGE_CODES: Final = _challenge_codes(dpop=False)
_DPOP_CHALLENGE_CODES: Final = _challenge_codes(dpop=True)


def _describe_organization(requirement: OrganizationRequirement) -> str:
    match = requirement.organization
    if match is None:
        return "an active organization"
    if match.id is not None:
        return match.id
    return f"slug {match.slug}"


def _as_unauthorized(error: Exception) -> Exception:
    if not is_local_oauth2_error(error):
        return error
    refusal = cast("OAuth2Error", error)
    if refusal.status != 400:
        return error
    cls = UseDpopNonceError if refusal.code == ErrorCode.USE_DPOP_NONCE else InvalidDpopProofError
    return cls(refusal.message, status=401, headers=refusal.headers, cause=refusal.__cause__)


class ResourceServer(Generic[ClientT, UserT]):
    """Protects an API with OAuth 2.0 access tokens.

    Give it ``services`` for one authorization server, or ``resolve`` to
    pick the services (and origin) per request; giving both is refused.

    Example:
        >>> import asyncio
        >>> from udibo.oauth2 import Client
        >>> from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
        >>> from udibo.oauth2.http import Request
        >>> from udibo.oauth2.server import ResourceServer, ResourceServerServices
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
        ...         transport=oauth.transport,
        ...     ) as client:
        ...         token = await client.get_client_credentials_token()
        ...     api = ResourceServer(
        ...         services=ResourceServerServices(token_service=oauth.services.token_service)
        ...     )
        ...     request = Request(
        ...         method="GET",
        ...         url="https://api.example.com/reports",
        ...         headers=(("authorization", f"Bearer {token.access_token.expose()}"),),
        ...     )
        ...     context = await api.authenticate(request)
        ...     return context.client.id
        >>> asyncio.run(main())
        'worker'

    """

    __slots__ = (
        "_accept_bound_tokens_as_bearer",
        "_clock",
        "_clock_skew",
        "_dpop",
        "_dpop_url",
        "_max_token_body_bytes",
        "_realm",
        "_resolve",
        "_scope_satisfies",
        "error_format",
        "throw_on_error",
    )

    def __init__(
        self,
        *,
        services: ResourceServerServices[ClientT, UserT] | None = None,
        origin: str | None = None,
        resolve: Callable[
            [Request],
            ResourceServerContext[ClientT, UserT]
            | Awaitable[ResourceServerContext[ClientT, UserT]],
        ]
        | None = None,
        scope_satisfies: ScopePredicate | None = None,
        realm: str = DEFAULT_REALM,
        clock_skew: timedelta = DEFAULT_RESOURCE_SERVER_CLOCK_SKEW,
        clock: Clock = SYSTEM_CLOCK,
        max_token_body_bytes: int = DEFAULT_MAX_TOKEN_BODY_BYTES,
        error_format: ErrorFormat = "oauth2",
        dpop: DpopOptions | None = None,
        dpop_url: Callable[[Request, ResourceServerContext[ClientT, UserT]], str | None]
        | None = None,
        throw_on_error: bool = False,
        accept_bound_tokens_as_bearer: bool = False,
    ) -> None:
        """Create a resource server.

        Args:
            services: The services, for a server that trusts one authorization server.
            origin: The resource's public origin, beside ``services``.
            resolve: Picks the services and origin for a request, in place of
                ``services``; it may be a plain or a coroutine function.
            scope_satisfies: Decides, synchronously, whether a granted scope
                satisfies a required one, for a scope hierarchy; only ``True``
                passes. It is never asked about an empty or absent grant.
            realm: The ``realm`` of the ``WWW-Authenticate`` challenge.
            clock_skew: Leeway for a token's stored expiry.
            clock: The clock expiry and DPoP proofs are judged on.
            max_token_body_bytes: The largest POST body searched for an
                ``access_token``; a larger body presents no token.
            error_format: ``"oauth2"`` (RFC 6749 body) or
                ``"problem-details"`` (RFC 9457).
            dpop: Accept DPoP-bound tokens (RFC 9449) with these options.
            dpop_url: Returns, synchronously, the URL a DPoP proof must name;
                by default the origin plus the request's path.
            throw_on_error: Raise the refusal from :meth:`handle_error`
                instead of answering it.
            accept_bound_tokens_as_bearer: Accept a DPoP-bound token (one
                with a ``confirmation``, the ``cnf.jkt`` claim) presented as
                ``Bearer`` when ``dpop`` is not set. Off by default: a bound
                token is meant to be used only with a proof of its key (RFC
                9449 section 7.1), so a stolen one must not work as a plain
                bearer token. Ignored with ``dpop``, which always refuses it.

        Raises:
            ValueError: For both or neither of ``services`` and ``resolve``,
                ``origin`` beside ``resolve``, a realm that is not printable
                ASCII, or an option out of range.
            TypeError: For a ``resolve`` or ``scope_satisfies`` that is not
                callable, or an ``accept_bound_tokens_as_bearer`` that is not a bool.

        """
        if scope_satisfies is not None and not callable(scope_satisfies):
            raise TypeError("scope_satisfies must be a function")
        self._scope_satisfies = scope_satisfies
        self._realm = _check_realm(realm)
        self._clock_skew = check_clock_skew(clock_skew)
        self._max_token_body_bytes = check_max_bytes(max_token_body_bytes, "max_token_body_bytes")
        if error_format not in ("oauth2", "problem-details"):
            raise ValueError('error_format must be "oauth2" or "problem-details"')
        self.error_format: ErrorFormat = error_format
        """The body format of error responses."""
        self.throw_on_error = throw_on_error
        """Whether :meth:`handle_error` raises the refusal instead of answering it."""
        self._resolve = self._resolver_of(services, origin, resolve)
        self._dpop = dpop
        if not isinstance(accept_bound_tokens_as_bearer, bool):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("accept_bound_tokens_as_bearer must be a bool")
        self._accept_bound_tokens_as_bearer = accept_bound_tokens_as_bearer
        self._dpop_url = dpop_url or self._request_dpop_url
        self._clock = clock

    @staticmethod
    def _resolver_of(
        services: ResourceServerServices[ClientT, UserT] | None,
        origin: str | None,
        resolve: Callable[[Request], object] | None,
    ) -> Callable[[Request], object]:
        if resolve is not None and services is not None:
            raise ValueError("give either services or resolve, not both")
        if resolve is not None:
            if not callable(resolve):
                raise TypeError("resolve must be a function")
            if origin is not None:
                raise ValueError("with resolve, return origin from resolve")
            return resolve
        if services is None:
            raise ValueError("give services or resolve")
        context = ResourceServerContext(services=services, origin=origin)
        return lambda _: context

    @property
    def realm(self) -> str:
        """The ``realm`` of the ``WWW-Authenticate`` challenge."""
        return self._realm

    @realm.setter
    def realm(self, value: str) -> None:
        self._realm = _check_realm(value)

    @property
    def max_token_body_bytes(self) -> int:
        """The largest POST body searched for an ``access_token``."""
        return self._max_token_body_bytes

    @property
    def clock_skew(self) -> timedelta:
        """Leeway for a token's stored expiry."""
        return timedelta(seconds=self._clock_skew)

    @clock_skew.setter
    def clock_skew(self, value: timedelta) -> None:
        self._clock_skew = check_clock_skew(value)

    # Challenges and error responses

    def build_www_authenticate(
        self, error: OAuth2Error | None = None, required_scope: str | None = None
    ) -> str:
        """The ``WWW-Authenticate`` value for ``error`` (RFC 6750 section 3).

        The error code is included only for the codes RFC 6750 (and, in the
        DPoP challenge, RFC 9449) register; the description is the public
        one, reduced to the characters a challenge may carry. The scope is
        ``required_scope``, or an :class:`~udibo.oauth2.InsufficientScopeError`'s
        ``requiredScope``.
        """
        parts = [f"realm={_quote_realm(self._realm)}"]
        parts += self._error_attributes(error, _BEARER_CHALLENGE_CODES)
        scope = required_scope
        if not scope and isinstance(error, InsufficientScopeError):
            named = error.extensions.get("requiredScope")
            scope = named if isinstance(named, str) else None
        challenge_scope = _challenge_scope(scope) if scope else None
        if challenge_scope:
            parts.append(f'scope="{challenge_scope}"')
        bearer = f"Bearer {', '.join(parts)}"
        if self._dpop is None:
            return bearer
        dpop = [
            f"realm={_quote_realm(self._realm)}",
            f'algs="{" ".join(DPOP_SIGNING_ALGORITHMS)}"',
            *self._error_attributes(error, _DPOP_CHALLENGE_CODES),
        ]
        if challenge_scope:
            dpop.append(f'scope="{challenge_scope}"')
        return f"{bearer}, DPoP {', '.join(dpop)}"

    @staticmethod
    def _error_attributes(error: OAuth2Error | None, codes: frozenset[str]) -> list[str]:
        if error is None or str(error.code) not in codes:
            return []
        attributes = [f'error="{error.code}"']
        description = _challenge_description(error.description)
        if description:
            attributes.append(f'error_description="{description}"')
        return attributes

    def create_error_response(self, error: BaseException) -> Response:
        """Answer ``error`` in :attr:`error_format`.

        It is converted by :func:`~udibo.oauth2.to_oauth2_error` first.
        """
        oauth2_error = to_oauth2_error(error)
        if self.error_format == "problem-details":
            body = oauth2_error.to_bytes()
            content_type = "application/problem+json"
        else:
            body = _json.dumps(oauth2_error.to_oauth2_dict()).encode("utf-8")
            content_type = _OAUTH2_CONTENT_TYPE
        headers = [("content-type", content_type)]
        headers += [(name, value) for name, value in oauth2_error.headers if name != "content-type"]
        return Response(status=oauth2_error.status, headers=tuple(headers), body=body)

    def handle_error(
        self,
        error: Exception,
        prepare: Callable[[OAuth2Error], OAuth2Error] | None = None,
    ) -> Response:
        """Answer ``error``, or raise it as an :class:`~udibo.oauth2.OAuth2Error`.

        It is raised when :attr:`throw_on_error` is set.

        ``prepare`` may return a changed copy of the converted error first.
        ``asyncio.CancelledError`` is not an ``Exception`` and never reaches here.
        """
        oauth2_error = to_oauth2_error(error)
        if prepare is not None:
            oauth2_error = prepare(oauth2_error)
        if self.throw_on_error:
            raise oauth2_error
        return self.create_error_response(oauth2_error)

    def handle_auth_error(self, error: Exception) -> Response:
        """Answer an authentication refusal, with a challenge on a 401 or 403."""

        def challenge(refusal: OAuth2Error) -> OAuth2Error:
            if refusal.status not in (401, 403):
                return refusal
            kept = tuple(pair for pair in refusal.headers if pair[0] != "www-authenticate")
            return with_headers(
                refusal, (*kept, ("www-authenticate", self.build_www_authenticate(refusal)))
            )

        return self.handle_error(error, challenge)

    # Authentication

    async def get_access_token(self, request: Request) -> str | None:
        """The access token ``request`` presents, or ``None``."""
        presented = self._presented_token(request)
        return None if presented is None else presented.access_token

    def _presented_token(self, request: Request) -> _Presented | None:
        authorization = request.header("authorization")
        if authorization:
            bearer = BEARER_TOKEN.fullmatch(authorization)
            if bearer:
                return _Presented(bearer[1], "Bearer")
            dpop = DPOP_TOKEN.fullmatch(authorization) if self._dpop is not None else None
            if dpop:
                return _Presented(dpop[1], "DPoP")
        form = self._form_access_token(request)
        return None if form is None else _Presented(form, "Bearer")

    def _form_access_token(self, request: Request) -> str | None:
        content_type = request.header("content-type")
        if request.method != "POST" or content_type is None or _FORM_TYPE not in content_type:
            return None
        if len(request.body) > self._max_token_body_bytes:
            return None
        for name, value in decode_form(utf8_decode(request.body)):
            if name == "access_token":
                return value
        return None

    async def get_token(
        self, access_token: str, services: ResourceServerServices[ClientT, UserT]
    ) -> Token[ClientT, UserT]:
        """Resolve ``access_token`` and check its stored expiry.

        Raises:
            InvalidTokenError: When it is unknown or has expired.

        """
        token = await services.token_service.get_token(access_token)
        if token is None:
            raise InvalidTokenError("invalid access token")
        expires_at = token.access_token_expires_at
        if expires_at is not None and is_past(
            expires_at, self._clock.now(), skew_seconds=self._clock_skew
        ):
            raise InvalidTokenError("access token has expired")
        return token

    async def authenticate(
        self, request: Request, required_scope: Scope | None = None
    ) -> AuthenticatedContext[ClientT, UserT]:
        """Authenticate ``request`` by its access token.

        Raises:
            AccessDeniedError: When it presents no token (401, a bare challenge).
            InvalidTokenError: When the token is unknown, expired, or not
                presented as its binding requires.
            InvalidDpopProofError: When a DPoP-bound token's proof fails.
            InsufficientScopeError: When ``required_scope`` is not granted.

        """
        if required_scope is not None and not isinstance(required_scope, Scope):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("required scope must be a Scope")
        presented = self._presented_token(request)
        if presented is None:
            raise AccessDeniedError("authentication required")
        context = cast(
            "ResourceServerContext[ClientT, UserT]", await resolve(self._resolve(request))
        )
        token = await self.get_token(presented.access_token, context.services)
        await self._assert_sender(request, presented, token, context)
        if required_scope is not None:
            self.assert_scope(token.scope, required_scope)
        return AuthenticatedContext(
            token=token,
            client=token.client,
            user=token.user,
            scope=token.scope,
            authorization=authorization_from_claims(token.claims, token.scope),
            actor=token.actor,
        )

    async def _assert_sender(
        self,
        request: Request,
        presented: _Presented,
        token: Token[ClientT, UserT],
        context: ResourceServerContext[ClientT, UserT],
    ) -> None:
        dpop = self._dpop
        if presented.scheme == "Bearer":
            if token.confirmation is not None and (
                dpop is not None or not self._accept_bound_tokens_as_bearer
            ):
                raise InvalidTokenError("DPoP-bound token presented as bearer")
            return
        if dpop is None:
            return
        if token.confirmation is None:
            raise InvalidTokenError("token is not DPoP-bound")
        url = self._dpop_url(request, context)
        if inspect.isawaitable(url):
            _close(url)
            raise TypeError("dpop_url must be a plain function, not a coroutine one")
        if not url:
            raise ServerError("DPoP needs the resource's origin")
        nonce_required = False
        if dpop.nonce is not None:
            nonce_required = (
                True
                if dpop.nonce.required is None
                else await resolve(dpop.nonce.required(None)) is not False
            )
        options = dpop if dpop.clock is not None else _with_clock(dpop, self._clock)
        try:
            proof = await verify_dpop_proof(
                request.headers,
                DpopProofTarget(
                    method=request.method,
                    url=url,
                    access_token=presented.access_token,
                    nonce_required=nonce_required,
                ),
                options,
            )
        except Exception as error:
            converted = _as_unauthorized(error)
            if converted is error:
                raise
            raise converted from error
        if proof is None:
            raise InvalidDpopProofError("DPoP proof required", status=401)
        if proof.jkt != token.confirmation.jkt:
            raise InvalidDpopProofError("DPoP proof key does not match the token", status=401)

    @staticmethod
    def _request_dpop_url(
        request: Request, context: ResourceServerContext[ClientT, UserT]
    ) -> str | None:
        if not context.origin:
            return None
        url = parse_url(request.url)
        return None if url is None else f"{context.origin}{url.pathname}"

    # Scope and conditions

    def assert_authorized(
        self, context: AuthenticatedContext[ClientT, UserT], conditions: RequireConditions
    ) -> None:
        """Check ``conditions`` against an authenticated request.

        Raises:
            InsufficientScopeError: When the scope condition fails.
            InsufficientPermissionsError: When an organization, role or
                permission condition fails, naming the first.

        """
        if not isinstance(conditions, RequireConditions):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("conditions must be RequireConditions")
        if conditions.scope is not None:
            self.assert_scope(context.scope, conditions.scope)
        failure = context.authorization.unmet(conditions)
        if failure is not None:
            required = (
                _describe_organization(failure.required)
                if isinstance(failure.required, OrganizationRequirement)
                else failure.required
            )
            raise InsufficientPermissionsError(f"{_FAILURE_LABELS[failure.kind]}: {required}")

    def scope_satisfies(self, granted: Scope | None, required: Scope) -> bool:
        """Whether ``granted`` satisfies ``required``, through ``scope_satisfies`` when given.

        An empty requirement is always met; an absent or empty grant never
        meets a non-empty one.
        """
        if not isinstance(required, Scope):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("required scope must be a Scope")
        if not required:
            return True
        if granted is None:
            return False
        if not isinstance(granted, Scope):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("granted scope must be a Scope")
        if not granted:
            return False
        if self._scope_satisfies is not None:
            answer = self._scope_satisfies(granted, required)
            if inspect.isawaitable(answer):
                _close(answer)
                raise TypeError(
                    "scope_satisfies must be a plain function, not a coroutine function"
                )
            return answer is True
        return granted >= required

    def has_scope(self, context: AuthenticatedContext[ClientT, UserT], required: Scope) -> bool:
        """Whether an authenticated request's scope satisfies ``required``."""
        return self.scope_satisfies(context.scope, required)

    def assert_scope(self, granted: Scope | None, required: Scope) -> None:
        """Raise :class:`~udibo.oauth2.InsufficientScopeError` unless ``granted`` suffices."""
        if not self.scope_satisfies(granted, required):
            raise InsufficientScopeError(
                "insufficient scope", extensions={"requiredScope": str(required)}
            )

    # ASGI

    def asgi_middleware(
        self,
        app: Callable[[AsgiScope, Receive, Send], Awaitable[None]],
        *,
        scope: Scope | None = None,
    ) -> Callable[[AsgiScope, Receive, Send], Awaitable[None]]:
        """Wrap an ASGI app so every HTTP request must authenticate first.

        A refused request is answered here with the challenge and never
        reaches ``app``. An accepted one reaches it with its
        :class:`AuthenticatedContext` in the ASGI scope under
        :data:`ASGI_CONTEXT_KEY` and its body replayed. Only a form POST's
        body is read here, up to ``max_token_body_bytes``. A WebSocket
        handshake must authenticate too: a refused one is answered with the
        challenge where the server supports the ASGI ``websocket.http.response``
        extension, and closed (code 1008) otherwise. Lifespan events pass
        through.
        """
        return _ProtectMiddleware(self, app, scope, self.max_token_body_bytes)


def _close(awaitable: object) -> None:
    close = getattr(awaitable, "close", None)
    if callable(close):
        close()


def _with_clock(options: DpopOptions, clock: Clock) -> DpopOptions:
    return DpopOptions(
        replay_store=options.replay_store,
        max_age=options.max_age,
        max_future=options.max_future,
        nonce=options.nonce,
        clock=clock,
    )


class _ProtectMiddleware(Generic[ClientT, UserT]):
    __slots__ = ("_app", "_limit", "_required_scope", "_server")

    def __init__(
        self,
        server: ResourceServer[ClientT, UserT],
        app: Callable[[AsgiScope, Receive, Send], Awaitable[None]],
        required_scope: Scope | None,
        limit: int,
    ) -> None:
        self._limit = limit
        self._server = server
        self._app = app
        self._required_scope = required_scope

    async def __call__(self, scope: AsgiScope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            await self._websocket(scope, receive, send)
            return
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        buffered, body, disconnected = await self._read_token_body(scope, receive)
        if disconnected:
            return

        async def once() -> Message:
            return {"type": "http.request", "body": body, "more_body": False}

        refusal = await self._authenticate(scope, once)
        if refusal is not None:
            await send_asgi_response(send, refusal)
            return
        pending = list(buffered)

        async def replay() -> Message:
            if pending:
                return pending.pop(0)
            return await receive()

        await self._app(scope, replay, send)

    async def _authenticate(self, scope: AsgiScope, receive: Receive) -> Response | None:
        try:
            try:
                request = await request_from_asgi(scope, receive, max_body_bytes=_MAX_REPLAYED)
            except MalformedRequestError as error:
                raise InvalidRequestError("malformed request") from error
            context = await self._server.authenticate(request, self._required_scope)
        except Exception as error:  # noqa: BLE001 - every refusal is answered
            return self._server.handle_auth_error(error)
        scope[ASGI_CONTEXT_KEY] = context
        scope[ASGI_SERVER_KEY] = self._server
        return None

    async def _websocket(self, scope: AsgiScope, receive: Receive, send: Send) -> None:
        connect = await receive()
        if connect.get("type") != "websocket.connect":
            return
        scheme = {"ws": "http", "wss": "https"}.get(str(scope.get("scheme", "ws")), "")
        handshake = {**scope, "type": "http", "method": "GET", "scheme": scheme}

        async def no_body() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        refusal = await self._authenticate(handshake, no_body)
        if refusal is not None:
            if "websocket.http.response" in scope.get("extensions", {}):
                await send(
                    {
                        "type": "websocket.http.response.start",
                        "status": refusal.status,
                        "headers": [
                            (name.encode("latin-1"), value.encode("latin-1"))
                            for name, value in refusal.headers
                        ],
                    }
                )
                await send({"type": "websocket.http.response.body", "body": refusal.body})
            else:
                await send({"type": "websocket.close", "code": 1008})
            return
        scope[ASGI_CONTEXT_KEY] = handshake[ASGI_CONTEXT_KEY]
        scope[ASGI_SERVER_KEY] = self._server
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return connect
            return await receive()

        await self._app(scope, replay, send)

    async def _read_token_body(
        self, scope: AsgiScope, receive: Receive
    ) -> tuple[list[Message], bytes, bool]:
        method = scope.get("method")
        content_type = next(
            (
                bytes(value).decode("latin-1")
                for name, value in scope.get("headers", ())
                if bytes(name).lower() == b"content-type"
            ),
            None,
        )
        if method != "POST" or content_type is None or _FORM_TYPE not in content_type:
            return [], b"", False
        limit = self._limit
        buffered: list[Message] = []
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            buffered.append(message)
            if message.get("type") != "http.request":
                return buffered, b"", True
            chunk = bytes(message.get("body", b""))
            size += len(chunk)
            if size > limit:
                # Too large to search: the request presents no form token.
                return buffered, b"", False
            chunks.append(chunk)
            if not message.get("more_body", False):
                return buffered, b"".join(chunks), False

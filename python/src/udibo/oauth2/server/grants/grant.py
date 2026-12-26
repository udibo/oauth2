"""What every grant shares: the protocol, scope parsing and token generation.

Ported from ``typescript/src/server/grants/grant.ts``.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import TYPE_CHECKING, Any, Generic, Protocol, TypeVar

from udibo.oauth2.clock import Clock
from udibo.oauth2.errors import InvalidScopeError, OAuth2Error, ServerError, is_local_oauth2_error
from udibo.oauth2.models import (
    AuthenticationContext,
    Client,
    ClientT,
    RefreshToken,
    Token,
    TokenConfirmation,
    User,
    UserT,
)
from udibo.oauth2.scope import Scope, ScopeSyntaxError
from udibo.oauth2.secret import Secret
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.services import (
    AcceptScope,
    AccessTokenExtensions,
    AccessTokenRequest,
    CodeClaimed,
    CodeExchange,
    CodeExchanged,
    CodeRefused,
    GrantScope,
    RefreshTokenRequest,
    TokenGenerator,
    TokenPolicy,
    TokenStore,
)

if TYPE_CHECKING:
    from udibo.oauth2.http import Request
    from udibo.oauth2.server.client_authentication import AuthenticatedClient

__all__ = [
    "GenerateTokenRequest",
    "Grant",
    "GrantServiceRequirements",
    "TokenRequest",
    "TokenRequestBinding",
    "accept_scope",
    "binding_extensions",
    "cap_at_family_expiry",
    "generate_token",
    "grant_service_requirements",
    "parse_scope",
    "save_issued_token",
    "settle_code_exchange",
    "subject_of",
]

_T = TypeVar("_T")
_ClientT = TypeVar("_ClientT", bound=Client)
_ServicesT_contra = TypeVar("_ServicesT_contra", contravariant=True)
_TokenT = TypeVar("_TokenT", bound=Token[Any, Any])

GrantServiceRequirements = Mapping[str, tuple[str, ...]]
"""Service attribute names a grant needs, each with the methods it calls on it."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenRequest:
    """A token request a grant answers.

    Attributes:
        request: The HTTP request.
        body: Its decoded form body.
        prepare_response: Lets the server start work on the response (such
            as signing an ID token) for a token about to be saved; a grant
            calls it before persisting, when it can.

    """

    request: Request
    body: Form
    prepare_response: Callable[[Token[Any, Any]], Awaitable[None]] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenRequestBinding:
    """The binding the server verified for a token request: the DPoP key, if any."""

    confirmation: TokenConfirmation | None = None
    """The key of the request's valid DPoP proof (RFC 9449). A grant that receives it binds the
    tokens it issues to that key by passing it to ``generate_token`` in ``extensions``. The token
    endpoint refuses a token that a client with ``dpop_bound_access_tokens`` receives unbound.
    """


class Grant(Protocol[_ClientT, _ServicesT_contra]):
    """A grant type the token endpoint dispatches ``grant_type`` to."""

    @property
    def grant_type(self) -> str:
        """The ``grant_type`` value this grant answers."""
        ...

    @property
    def issues_id_token(self) -> bool:
        """Whether a token response from this grant may carry an ID token."""
        ...

    @property
    def issued_token_type(self) -> str | None:
        """The ``issued_token_type`` of its responses (token exchange), if any."""
        ...

    @property
    def singleton_parameters(self) -> tuple[str, ...]:
        """Form parameters the server refuses to see repeated."""
        ...

    @property
    def required_services(self) -> GrantServiceRequirements:
        """The services and methods the grant calls, checked at construction."""
        ...

    async def authenticate_client(
        self, token_request: TokenRequest, services: _ServicesT_contra, /
    ) -> AuthenticatedClient[_ClientT]:
        """Authenticate the client of a token request."""
        ...

    async def token(
        self,
        token_request: TokenRequest,
        services: _ServicesT_contra,
        client: AuthenticatedClient[_ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[_ClientT, Any]:
        """Issue and persist the token, or raise the OAuth error that refuses it."""
        ...


def grant_service_requirements(
    allow_refresh_token: bool, extra: GrantServiceRequirements | None = None
) -> GrantServiceRequirements:
    """The services every grant that issues tokens needs, plus ``extra``."""
    required: dict[str, list[str]] = {
        "client_service": ["get_authenticated"],
        "token_service": ["save"],
        "token_policy": ["accepted_scope", "access_token_expires_at"],
        "token_generator": ["generate_access_token"],
    }
    if allow_refresh_token:
        required["token_service"].append("save_refresh_token")
        required["token_policy"] += ["refresh_token_expires_at", "refresh_token_family_expires_at"]
        required["token_generator"].append("generate_refresh_token")
    for service, methods in (extra or {}).items():
        required[service] = list(dict.fromkeys([*required.get(service, []), *methods]))
    return {service: tuple(methods) for service, methods in required.items()}


def parse_scope(scope_text: str | None) -> Scope | None:
    """Parse a ``scope`` parameter; empty or absent is ``None``.

    Raises:
        InvalidScopeError: For a scope that is not RFC 6749 syntax.

    """
    if not scope_text:
        return None
    try:
        return Scope(scope_text)
    except ScopeSyntaxError:
        raise InvalidScopeError("invalid scope") from None


def subject_of(user: User) -> str:
    """The ``sub`` for a user: its ``id``.

    Raises:
        ServerError: When the user's ``id`` is not a non-empty string.

    """
    subject: object = user.id
    if not isinstance(subject, str) or not subject:  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ServerError("the user has no id to state as its subject")
    return subject


async def accept_scope(
    client: ClientT,
    user: UserT | None,
    scope: Scope | None,
    token_policy: TokenPolicy[ClientT, UserT],
) -> Scope | None:
    """Ask the token policy which scope a token may carry.

    Raises:
        InvalidScopeError: When the policy rejects the scope.

    """
    decision = await token_policy.accepted_scope(client, user, scope)
    if isinstance(decision, AcceptScope):
        return scope
    if isinstance(decision, GrantScope):
        return decision.scope
    raise InvalidScopeError("invalid scope" if scope else "scope required")


def cap_at_family_expiry(token: _TokenT, family_expires_at: datetime) -> _TokenT:
    """Return ``token`` with its expiries capped at its rotation family's end."""
    changes: dict[str, datetime] = {}
    if token.access_token_expires_at is None or family_expires_at < token.access_token_expires_at:
        changes["access_token_expires_at"] = family_expires_at
    if isinstance(token, RefreshToken) and (
        token.refresh_token_expires_at is None or family_expires_at < token.refresh_token_expires_at
    ):
        changes["refresh_token_expires_at"] = family_expires_at
    return replace(token, **changes) if changes else token  # type: ignore[arg-type]


@dataclass(frozen=True, slots=True, kw_only=True)
class GenerateTokenRequest(Generic[ClientT, UserT]):
    """What :func:`generate_token` issues a token for."""

    client: ClientT
    """The client the token is issued to."""
    user: UserT | None = None
    """The resource owner. Omit it for a token the client holds as its own resource owner (client
    credentials, RFC 6749 §4.4); such a token is never issued a refresh token, whatever
    ``allow_refresh_token`` says.
    """
    scope: Scope | None = None
    """The granted scope."""
    authentication_context: AuthenticationContext | None = None
    """Verified authentication event evidence, snapshotted before generation and carried to storage.
    Omit it when unknown; it is discarded for tokens with no user.
    """
    family_expires_at: datetime | None = None
    """The ceiling of an existing rotation family the token joins (the refresh grant passes it). The
    expiries are clamped to it before the access token string is generated, so a signed token's
    ``exp`` matches the stored expiry.
    """
    resource: str | None = None
    """The exact URI accepted by the resource policy, retained in the token and passed to the
    generator.
    """
    extensions: AccessTokenExtensions | None = None
    """Claims the token states, such as token exchange's ``actor`` or a DPoP key's ``confirmation``;
    retained in the token and passed to the generator.
    """


async def generate_token(
    *,
    allow_refresh_token: bool,
    clock: Clock,
    token_policy: TokenPolicy[ClientT, UserT],
    token_generator: TokenGenerator[ClientT, UserT],
    request: GenerateTokenRequest[ClientT, UserT],
) -> Token[ClientT, UserT]:
    """Build a token, with a refresh token when allowed, for a user and no actor.

    The token is not saved; pass it to :func:`save_issued_token` or a store's
    exchange method.
    """
    return await generate_for_grant(
        allow_refresh_token=allow_refresh_token,
        clock=clock,
        token_policy=token_policy,
        token_generator=token_generator,
        request=request,
        refresh_scope=request.scope,
    )


async def generate_for_grant(
    *,
    refresh_scope: Scope | None,
    allow_refresh_token: bool,
    clock: Clock,
    token_policy: TokenPolicy[ClientT, UserT],
    token_generator: TokenGenerator[ClientT, UserT],
    request: GenerateTokenRequest[ClientT, UserT],
) -> Token[ClientT, UserT]:
    client, user, scope = request.client, request.user, request.scope
    extensions = request.extensions
    context = None if user is None else request.authentication_context
    if user is not None:
        subject_of(user)
    access_token_expires_at = await token_policy.access_token_expires_at(client, user, scope)
    common: dict[str, Any] = {
        "access_token": Secret(""),
        "client": client,
        "user": user,
        "scope": scope,
        "resource": request.resource,
        "actor": None if extensions is None else extensions.actor,
        "confirmation": (
            None
            if extensions is None or extensions.confirmation is None
            else TokenConfirmation(jkt=extensions.confirmation.jkt)
        ),
        "authentication_context": context,
        "access_token_expires_at": access_token_expires_at,
    }
    ceiling = request.family_expires_at
    token: Token[ClientT, UserT]
    if allow_refresh_token and user is not None and (extensions is None or not extensions.actor):
        family_created_at = clock.now()
        refresh_value = await token_generator.generate_refresh_token(
            RefreshTokenRequest(client=client, user=user, scope=refresh_scope)
        )
        token = RefreshToken(
            **common,
            refresh_token=Secret.of(refresh_value),
            refresh_token_expires_at=await token_policy.refresh_token_expires_at(
                client, user, refresh_scope
            ),
            family_id=str(uuid.uuid4()),
            family_created_at=family_created_at,
        )
        # Keep the issuance-time limit as an additional bound on the inherited family cap.
        family_expires_at = await token_policy.refresh_token_family_expires_at(
            client, user, family_created_at, refresh_scope
        )
        if family_expires_at is not None:
            ceiling = (
                ceiling
                if ceiling is not None and ceiling < family_expires_at
                else family_expires_at
            )
    else:
        token = Token(**common)
    if ceiling is not None:
        token = cap_at_family_expiry(token, ceiling)
    access_value = await token_generator.generate_access_token(
        AccessTokenRequest(
            client=client,
            user=user,
            scope=scope,
            authentication_context=context,
            expires_at=token.access_token_expires_at,
            resource=request.resource,
            extensions=extensions,
        )
    )
    return replace(token, access_token=Secret.of(access_value))


async def save_issued_token(
    token_service: TokenStore[ClientT, UserT], token: Token[ClientT, UserT]
) -> Token[ClientT, UserT]:
    """Persist ``token`` with ``save_refresh_token`` or ``save``, as it carries a refresh token."""
    if isinstance(token, RefreshToken):
        return await token_service.save_refresh_token(token)
    return await token_service.save(token)


def binding_extensions(binding: TokenRequestBinding | None) -> AccessTokenExtensions | None:
    """The access token extensions that carry a request's DPoP binding."""
    if binding is None or binding.confirmation is None:
        return None
    return AccessTokenExtensions(confirmation=binding.confirmation)


def _refuses_exchange(error: object) -> bool:
    return isinstance(error, OAuth2Error) and is_local_oauth2_error(error) and error.status < 500


async def settle_code_exchange(
    exchange: Callable[[], Awaitable[CodeExchange[_T]]],
) -> CodeExchange[_T]:
    """Run a store's atomic exchange and check it answered a :data:`CodeExchange`.

    An OAuth error below 500 raised by the store reads as a refusal.

    Raises:
        ServerError: When the store answers anything else.

    """
    try:
        result = await exchange()
    except asyncio.CancelledError:
        raise
    except Exception as error:
        if isinstance(error, OAuth2Error) and _refuses_exchange(error):
            return CodeRefused(error)
        raise
    settled: object = result
    if isinstance(settled, CodeClaimed):
        return result
    if isinstance(settled, CodeExchanged) and settled.token is not None:  # pyright: ignore[reportUnknownMemberType]
        return result
    reported: object = settled.error if isinstance(settled, CodeRefused) else None  # pyright: ignore[reportUnnecessaryIsInstance]
    if _refuses_exchange(reported):
        return result
    if isinstance(reported, OAuth2Error) and is_local_oauth2_error(reported):
        raise reported
    raise ServerError("the token store's code exchange did not resolve a CodeExchange")

"""The token exchange grant (RFC 8693) for delegation.

Ported from ``typescript/src/server/grants/token-exchange.ts``. Only access
tokens are exchanged, and the issued token names who acts in ``act``.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Final, Generic, Literal

from udibo.oauth2._crypto.jose import verify_jwt
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.errors import (
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    InvalidTargetError,
    ServerError,
)
from udibo.oauth2.models import ActorClaim, ClientT, Token, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import is_secret_placeholder
from udibo.oauth2.server._form import Form
from udibo.oauth2.server._resource_indicator import resource_indicator_of
from udibo.oauth2.server.authorization_services import (
    AuthorizationServerServices,
    require_service,
)
from udibo.oauth2.server.client_authentication import (
    AuthenticatedClient,
    authenticate_request_client,
)
from udibo.oauth2.server.grants.grant import (
    GenerateTokenRequest,
    GrantServiceRequirements,
    TokenRequest,
    TokenRequestBinding,
    accept_scope,
    generate_token,
    grant_service_requirements,
    parse_scope,
    save_issued_token,
    subject_of,
)
from udibo.oauth2.server.services import (
    AccessTokenExtensions,
    ResourcePolicy,
    ResourcePolicyContext,
    TokenPolicy,
    TokenStore,
    TokenTypeHint,
)
from udibo.oauth2.server.signing_keys import SigningKeyProvider
from udibo.oauth2.text import trim_text

__all__ = [
    "ACCESS_TOKEN_TYPE",
    "TOKEN_EXCHANGE_GRANT_TYPE",
    "TOKEN_EXCHANGE_PARAMETERS",
    "TokenExchangeContext",
    "TokenExchangeEvent",
    "TokenExchangeGrant",
]

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")

TOKEN_EXCHANGE_GRANT_TYPE: Final = "urn:ietf:params:oauth:grant-type:token-exchange"
"""The ``grant_type`` of a token exchange request."""
ACCESS_TOKEN_TYPE: Final = "urn:ietf:params:oauth:token-type:access_token"
"""The token type identifier of an access token, the only type exchanged."""
TOKEN_EXCHANGE_PARAMETERS: Final[tuple[str, ...]] = (
    "subject_token",
    "subject_token_type",
    "actor_token",
    "actor_token_type",
    "requested_token_type",
    "scope",
)
"""The token exchange parameters that may appear at most once."""

_DEFAULT_MAX_ACTOR_DEPTH: Final = 4
_MAX_ACTOR_DEPTH_LIMIT: Final = 8


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenExchangeContext(Generic[ClientT, UserT]):
    """What the ``may_act`` and ``impersonation`` policies decide on.

    Attributes:
        client: The authenticated client asking for the exchange.
        subject: The subject token's record.
        actor_token: The actor token's record, when one was sent.
        actor: The ``act`` claim the issued token would carry.
        scope: The scope the issued token would carry.
        resource: The resource the issued token would be bound to.

    """

    client: ClientT
    subject: Token[ClientT, UserT]
    actor: ActorClaim
    actor_token: Token[ClientT, UserT] | None = None
    scope: Scope | None = None
    resource: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenExchangeEvent(Generic[ClientT, UserT]):
    """An audit record of one exchange, issued or refused.

    Attributes:
        outcome: ``issued`` or ``refused``.
        client: The client that asked.
        user: The subject token's user, once known.
        subject_client_id: The client the subject token was issued to.
        actor: The ``act`` claim issued, or that would have been.
        scope: The scope issued, or that would have been.
        resource: The resource issued, or that would have been.
        exchanged_from: The lowercase hex SHA-256 of the subject token.
        expires_at: When the issued token expires.
        error: Why the exchange was refused.

    """

    outcome: Literal["issued", "refused"]
    client: ClientT
    user: UserT | None = None
    subject_client_id: str | None = None
    actor: ActorClaim | None = None
    scope: Scope | None = None
    resource: str | None = None
    exchanged_from: str | None = None
    expires_at: datetime | None = None
    error: BaseException | None = None


_Policy = Callable[[TokenExchangeContext[ClientT, UserT]], bool | Awaitable[bool]]


async def _answer(value: object) -> object:
    return await value if inspect.isawaitable(value) else value


def _actor_depth(actor: ActorClaim | None) -> int:
    depth = 0
    while actor is not None:
        depth += 1
        actor = actor.act
    return depth


def _single_string(body: Form, name: str) -> str | None:
    value = body.get(name)
    if value is None:
        return None
    if value == "":
        raise InvalidRequestError(f"invalid {name}")
    return value


def _is_active(token: Token[ClientT, UserT] | None, now: datetime) -> bool:
    return token is not None and (
        token.access_token_expires_at is None or token.access_token_expires_at > now
    )


def _earliest(*dates: datetime | None) -> datetime | None:
    present = [date for date in dates if date is not None]
    return min(present) if present else None


def _assert_proof_holder(token: Token[Any, Any], binding: TokenRequestBinding | None) -> None:
    if token.confirmation is not None and (
        binding is None
        or binding.confirmation is None
        or binding.confirmation.jkt != token.confirmation.jkt
    ):
        raise InvalidRequestError("invalid token exchange")


class TokenExchangeGrant(Generic[ClientT, UserT]):
    """Exchanges a user's access token for one an actor holds on their behalf.

    The issued token carries ``act`` naming the actor (the client, or the
    actor token's subject), nested over any ``act`` the subject token had.
    Its scope never exceeds the subject token's (nor the actor token's),
    and it expires no later than either.
    """

    allow_refresh_token: Final = False
    """Always ``False``: this grant never issues a refresh token."""

    __slots__ = (
        "_allow_missing_subject_expiry_for_issuer",
        "_allow_public_client",
        "_impersonation",
        "_issuer",
        "_may_act",
        "_on_exchange",
        "_signing_keys",
        "clock",
        "max_actor_depth",
        "required_services",
        "resource_policy",
    )

    @property
    def grant_type(self) -> str:
        """The ``grant_type`` value this grant answers."""
        return TOKEN_EXCHANGE_GRANT_TYPE

    @property
    def issues_id_token(self) -> bool:
        """Whether a token response from this grant may carry an ID token."""
        return False

    @property
    def issued_token_type(self) -> str:
        """The ``issued_token_type`` of its responses, if any."""
        return ACCESS_TOKEN_TYPE

    @property
    def singleton_parameters(self) -> tuple[str, ...]:
        """Form parameters the server refuses to see repeated."""
        return TOKEN_EXCHANGE_PARAMETERS

    def __init__(
        self,
        *,
        resource_indicators: ResourcePolicy[ClientT, UserT] | None = None,
        max_actor_depth: int = _DEFAULT_MAX_ACTOR_DEPTH,
        issuer: str | None = None,
        allow_missing_subject_expiry_for_issuer: str | None = None,
        may_act: _Policy[ClientT, UserT] | None = None,
        impersonation: _Policy[ClientT, UserT] | None = None,
        allow_public_client: Callable[[ClientT], bool | Awaitable[bool]] | None = None,
        signing_keys: SigningKeyProvider | None = None,
        on_exchange: Callable[[TokenExchangeEvent[ClientT, UserT]], Awaitable[None] | None]
        | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create the grant.

        Args:
            resource_indicators: Opt in to RFC 8707 ``resource`` and
                ``audience``. Without it the issued token keeps the subject
                token's resource and a requested target is refused.
            max_actor_depth: The deepest ``act`` chain issued, 1 to 8.
            issuer: This server's issuer, matched against ``may_act.iss``.
            allow_missing_subject_expiry_for_issuer: Permit an absent ``exp`` on a
                signed subject only for this exact nonblank verified issuer.
                A present ``exp`` must be valid and in the future.
            may_act: A policy every exchange must pass (``True`` to allow).
            impersonation: Return ``True`` to issue the token without the
                new ``act`` (the subject token's own ``act`` stays).
            allow_public_client: Return ``True`` to let a public client
                exchange; public clients are refused otherwise.
            signing_keys: Verify every signed subject token, including its
                ``exp`` and ``may_act``, even when the store returns claims.
            on_exchange: An audit hook called for every exchange; its
                failure is logged, never answered.
            clock: The clock token expiry is judged on.

        Raises:
            ValueError: When ``max_actor_depth`` is not an integer from 1 to 8.

        """
        depth: object = max_actor_depth
        if (
            isinstance(depth, bool)
            or not isinstance(depth, int)  # pyright: ignore[reportUnnecessaryIsInstance]
            or not 1 <= depth <= _MAX_ACTOR_DEPTH_LIMIT
        ):
            raise ValueError(
                f"max_actor_depth must be an integer from 1 to {_MAX_ACTOR_DEPTH_LIMIT}"
            )
        self.max_actor_depth: Final = depth
        """The deepest ``act`` chain issued."""
        self.resource_policy: Final = resource_indicators
        """The RFC 8707 policy, when resource indicators are on."""
        self.clock: Final = clock
        """The clock token expiry is judged on."""
        self._issuer = issuer
        self._allow_missing_subject_expiry_for_issuer = allow_missing_subject_expiry_for_issuer
        self._may_act = may_act
        self._impersonation = impersonation
        self._allow_public_client = allow_public_client
        self._signing_keys = signing_keys
        self._on_exchange = on_exchange
        self.required_services: Final[GrantServiceRequirements] = grant_service_requirements(
            False, {"token_service": ("get_token", "revoke")}
        )
        """The services and methods this grant calls."""

    async def authenticate_client(
        self, token_request: TokenRequest, services: AuthorizationServerServices[ClientT, UserT], /
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client; a public client needs ``allow_public_client``.

        Raises:
            InvalidClientError: For a public client the policy does not allow.

        """
        authenticated = await authenticate_request_client(
            token_request.request, token_request.body, services.client_service
        )
        if authenticated.method == "none" and (
            self._allow_public_client is None
            or await _answer(self._allow_public_client(authenticated.client)) is not True
        ):
            raise InvalidClientError("client authentication failed")
        return authenticated

    async def token(
        self,
        token_request: TokenRequest,
        services: AuthorizationServerServices[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[ClientT, UserT]:
        """Exchange the subject token, reporting the outcome to ``on_exchange``."""
        record: dict[str, Any] = {}
        try:
            token = await self._exchange(services, client.client, token_request, record, binding)
        except Exception as error:
            await self._emit(
                TokenExchangeEvent(outcome="refused", client=client.client, error=error, **record)
            )
            raise
        await self._emit(
            TokenExchangeEvent(
                outcome="issued",
                client=client.client,
                expires_at=token.access_token_expires_at,
                **record,
            )
        )
        return token

    async def _emit(self, event: TokenExchangeEvent[ClientT, UserT]) -> None:
        if self._on_exchange is None:
            return
        try:
            result = self._on_exchange(event)
            if result is not None:
                await result
        except Exception:
            _LOGGER.exception("token exchange audit hook failed")

    async def _exchange(  # noqa: PLR0912, PLR0915 - the checks of RFC 8693 section 2.2, in order
        self,
        services: AuthorizationServerServices[ClientT, UserT],
        client: ClientT,
        token_request: TokenRequest,
        record: dict[str, Any],
        binding: TokenRequestBinding | None,
    ) -> Token[ClientT, UserT]:
        body = token_request.body
        token_service = services.token_service
        subject_token = _single_string(body, "subject_token")
        subject_token_type = _single_string(body, "subject_token_type")
        if subject_token is None or subject_token_type is None:
            raise InvalidRequestError("subject_token and subject_token_type are required")
        if subject_token_type != ACCESS_TOKEN_TYPE:
            raise InvalidRequestError("unsupported subject_token_type")
        actor_token_value = _single_string(body, "actor_token")
        actor_token_type = _single_string(body, "actor_token_type")
        if (actor_token_value is None) != (actor_token_type is None):
            raise InvalidRequestError("actor_token and actor_token_type must be sent together")
        if actor_token_type is not None and actor_token_type != ACCESS_TOKEN_TYPE:
            raise InvalidRequestError("unsupported actor_token_type")
        requested_type = _single_string(body, "requested_token_type")
        if requested_type is not None and requested_type != ACCESS_TOKEN_TYPE:
            raise InvalidRequestError("unsupported requested_token_type")
        requested_resource = _requested_target(body)
        subject = (
            None
            if is_secret_placeholder(subject_token)
            else await token_service.get_token(subject_token)
        )
        if subject is None or not _is_active(subject, self.clock.now()):
            raise InvalidRequestError("invalid token exchange")
        record["subject_client_id"] = subject.client.id
        record["exchanged_from"] = sha256_hash(subject_token)
        if subject.user is None:
            raise InvalidRequestError("invalid token exchange")
        record["user"] = subject.user
        _assert_proof_holder(subject, binding)
        actor_token: Token[ClientT, UserT] | None = None
        if actor_token_value is not None:
            resolved = (
                None
                if is_secret_placeholder(actor_token_value)
                else await token_service.get_token(actor_token_value)
            )
            if resolved is None or not _is_active(resolved, self.clock.now()):
                raise InvalidRequestError("invalid token exchange")
            if resolved.client.id != client.id:
                raise InvalidRequestError("invalid token exchange")
            if resolved.actor is not None or resolved.exchanged_from is not None:
                raise InvalidRequestError("invalid token exchange")
            _assert_proof_holder(resolved, binding)
            actor_token = resolved
            sub = resolved.client.id if resolved.user is None else subject_of(resolved.user)
            actor = ActorClaim(sub=sub, client_id=client.id, act=subject.actor)
        else:
            actor = ActorClaim(sub=client.id, client_id=client.id, act=subject.actor)
        record["actor"] = actor
        if _actor_depth(actor) > self.max_actor_depth:
            raise InvalidRequestError("invalid token exchange")
        scope = await _attenuated_scope(
            body,
            client,
            subject,
            actor_token,
            require_service(services.token_policy, "token_policy"),
        )
        record["scope"] = scope
        resource = requested_resource if requested_resource is not None else subject.resource
        policy = self.resource_policy
        if policy is not None:
            accepted = await policy.accepted_resource(
                client,
                subject.user,
                resource,
                scope,
                ResourcePolicyContext(grant_type=self.grant_type),
            )
            if accepted is not True:
                raise InvalidTargetError("invalid resource")
        elif requested_resource is not None:
            raise InvalidTargetError("invalid resource")
        else:
            resource = subject.resource
        if resource is not None:
            record["resource"] = resource
        context = TokenExchangeContext(
            client=client,
            subject=subject,
            actor=actor,
            actor_token=actor_token,
            scope=scope,
            resource=resource,
        )
        self._assert_may_act(subject.claims, actor)
        if len(subject_token.split(".")) == 3:
            self._assert_may_act(await self._signed_subject_claims(subject_token), actor)
        if self._may_act is not None and await _answer(self._may_act(context)) is not True:
            raise InvalidRequestError("invalid token exchange")
        impersonate = (
            self._impersonation is not None and await _answer(self._impersonation(context)) is True
        )
        issued_actor = subject.actor if impersonate else actor
        record["actor"] = issued_actor
        confirmation = None if binding is None else binding.confirmation
        token = await generate_token(
            allow_refresh_token=False,
            clock=self.clock,
            token_policy=require_service(services.token_policy, "token_policy"),
            token_generator=require_service(services.token_generator, "token_generator"),
            request=GenerateTokenRequest(
                client=client,
                user=subject.user,
                scope=scope,
                authentication_context=subject.authentication_context,
                family_expires_at=_earliest(
                    subject.access_token_expires_at,
                    None if actor_token is None else actor_token.access_token_expires_at,
                ),
                resource=resource,
                extensions=(
                    AccessTokenExtensions(actor=issued_actor, confirmation=confirmation)
                    if issued_actor is not None or confirmation is not None
                    else None
                ),
            ),
        )
        token = replace(token, exchanged_from=record["exchanged_from"])
        if token_request.prepare_response is not None:
            await token_request.prepare_response(token)
        saved = await save_issued_token(token_service, token)
        await _assert_stored(token_service, saved, token, resource)
        return saved

    async def _signed_subject_claims(self, subject_token: str) -> Mapping[str, object]:
        if self._signing_keys is None:
            raise ServerError("a signed subject_token needs signing_keys to check may_act")
        jwks = await self._signing_keys.get_public_jwks()
        for key in jwks["keys"]:
            claims = verify_jwt(subject_token, key, clock=self.clock)
            if claims is not None:
                # verify_jwt has already checked the signature and any present exp.
                allowed = self._allow_missing_subject_expiry_for_issuer
                if "exp" not in claims and (
                    allowed is None or not trim_text(allowed) or claims.get("iss") != allowed
                ):
                    break
                return claims
        raise InvalidRequestError("invalid token exchange")

    def _assert_may_act(self, claims: Mapping[str, object] | None, actor: ActorClaim) -> None:
        if claims is None or "may_act" not in claims:
            return
        may_act = claims["may_act"]
        if not isinstance(may_act, Mapping):
            raise InvalidRequestError("invalid token exchange")
        entries: Mapping[object, object] = may_act  # pyright: ignore[reportUnknownVariableType]
        for name, value in entries.items():
            matches: bool
            if name == "sub":
                matches = value == actor.sub
            elif name == "client_id":
                matches = value == actor.client_id
            elif name == "iss":
                matches = self._issuer is not None and value == self._issuer
            else:
                matches = False
            if not matches:
                raise InvalidRequestError("invalid token exchange")


def _requested_target(body: Form) -> str | None:
    resource = resource_indicator_of(body.get_all("resource"))
    audiences = body.get_all("audience")
    if not audiences:
        return resource
    audience = resource_indicator_of(audiences)
    if resource is not None and resource != audience:
        raise InvalidTargetError("resource and audience disagree")
    return audience


async def _attenuated_scope(
    body: Form,
    client: ClientT,
    subject: Token[ClientT, UserT],
    actor_token: Token[ClientT, UserT] | None,
    token_policy: TokenPolicy[ClientT, UserT],
) -> Scope | None:
    requested = parse_scope(body.get("scope"))
    if requested is None and subject.scope:
        requested = parse_scope(str(subject.scope))

    def within(scope: Scope | None) -> bool:
        if not scope:
            return True
        if not subject.scope or not subject.scope.issuperset(scope):
            return False
        return actor_token is None or bool(
            actor_token.scope and actor_token.scope.issuperset(scope)
        )

    if not within(requested):
        raise InvalidScopeError("invalid scope")
    accepted = await accept_scope(client, subject.user, requested, token_policy)
    if not within(accepted):
        raise InvalidScopeError("invalid scope")
    return accepted


async def _assert_stored(
    token_service: TokenStore[ClientT, UserT],
    saved: Token[ClientT, UserT],
    issued: Token[ClientT, UserT],
    resource: str | None,
) -> None:
    def kept(token: Token[ClientT, UserT]) -> bool:
        return (
            token.actor == issued.actor
            and token.exchanged_from == issued.exchanged_from
            and (None if token.confirmation is None else token.confirmation.jkt)
            == (None if issued.confirmation is None else issued.confirmation.jkt)
            and token.resource == resource
        )

    if not kept(saved):
        await _revoke_refused(token_service, saved)
        raise ServerError("token storage did not preserve the exchange")
    read_back = await token_service.get_token(saved.access_token.expose())
    if read_back is None:
        raise InvalidGrantError("grant was revoked")
    if not kept(read_back):
        await _revoke_refused(token_service, saved)
        raise ServerError("token storage did not preserve the exchange")


async def _revoke_refused(token_service: TokenStore[Any, Any], token: Token[Any, Any]) -> None:
    try:
        await token_service.revoke(token.access_token.expose(), TokenTypeHint.ACCESS_TOKEN)
    except Exception:
        _LOGGER.exception("could not revoke a token refused at its exchange read-back")

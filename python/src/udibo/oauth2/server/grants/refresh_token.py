"""The refresh token grant (RFC 6749 section 6) with rotation and replay detection.

Ported from ``typescript/src/server/grants/refresh-token.ts``.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Final, Generic, Literal, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.errors import (
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    InvalidTargetError,
    ServerError,
)
from udibo.oauth2.models import ClientT, RefreshToken, Token, UserT
from udibo.oauth2.secret import is_secret_placeholder
from udibo.oauth2.server._resource_indicator import assert_stored_resource, resource_indicator_of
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
    binding_extensions,
    cap_at_family_expiry,
    generate_for_grant,
    grant_service_requirements,
    parse_scope,
)
from udibo.oauth2.server.services import RefreshTokenStore

__all__ = ["RefreshTokenGrant", "TokenReuseEvent"]

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")
_REPLAY_GRACE_CLOCK_TOLERANCE_SECONDS: Final = 300


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenReuseEvent(Generic[ClientT, UserT]):
    """A rotated-out refresh token presented again by its own client.

    Attributes:
        family_id: The rotation family the token belongs to.
        client: The client the family was issued to.
        user: The family's user, if any.
        family_revoked: Whether this replay revoked the family (``False``
            when it was already revoked).

    """

    family_id: str
    client: ClientT
    user: UserT | None
    family_revoked: bool


class RefreshTokenGrant(Generic[ClientT, UserT]):
    """Rotates a refresh token for a new access token and refresh token.

    Replaying a rotated-out token revokes its whole family (RFC 9700
    section 4.14.2), unless it arrives within ``replay_grace`` of
    its rotation while the family still has a live token.
    """

    allow_refresh_token: Final = True
    """Always ``True``: each rotation issues a new refresh token."""

    __slots__ = (
        "_on_token_reuse",
        "clock",
        "replay_grace",
        "required_services",
        "resource_indicators",
    )

    @property
    def grant_type(self) -> Literal["refresh_token"]:
        """The ``grant_type`` value this grant answers."""
        return "refresh_token"

    @property
    def issues_id_token(self) -> bool:
        """Whether a token response from this grant may carry an ID token."""
        return True

    @property
    def issued_token_type(self) -> None:
        """The ``issued_token_type`` of its responses, if any."""
        return None

    @property
    def singleton_parameters(self) -> tuple[str, ...]:
        """Form parameters the server refuses to see repeated."""
        return ("refresh_token", "scope")

    def __init__(
        self,
        *,
        on_token_reuse: Callable[[TokenReuseEvent[ClientT, UserT]], Awaitable[None] | None]
        | None = None,
        replay_grace: timedelta = timedelta(0),
        resource_indicators: bool = False,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create the grant.

        Args:
            on_token_reuse: Called after a replay is detected; its failure is
                logged, never answered.
            replay_grace: How long after a rotation a replay is taken for a
                lost response instead of theft. Zero (the default) treats
                every replay as theft.
            resource_indicators: Keep an RFC 8707 resource across rotations.
                Without it, a resource-bound refresh token is refused.
            clock: The clock expiry is judged on.

        Raises:
            ValueError: When ``replay_grace`` is negative.
            TypeError: When ``replay_grace`` is not a ``timedelta``.

        """
        grace: object = replay_grace
        if not isinstance(grace, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(f"replay_grace must be a timedelta, got {replay_grace!r}")
        if grace < timedelta(0):
            raise ValueError(f"replay_grace must not be negative, got {replay_grace!r}")
        self.replay_grace: Final = replay_grace
        """How long after a rotation a replay is forgiven."""
        self.resource_indicators: Final = resource_indicators
        """Whether RFC 8707 resources carry across rotations."""
        self.clock: Final = clock
        """The clock expiry is judged on."""
        self._on_token_reuse = on_token_reuse
        self.required_services: Final[GrantServiceRequirements] = grant_service_requirements(
            True,
            {
                "token_service": (
                    "get_refresh_token",
                    "get_revoked_refresh_token",
                    "has_live_refresh_token",
                    "is_within_replay_grace",
                    "revoke_family",
                    "rotate",
                ),
                "token_policy": ("refresh_token_family_expires_at",),
            },
        )
        """The services and methods this grant calls."""

    async def authenticate_client(
        self, token_request: TokenRequest, services: AuthorizationServerServices[ClientT, UserT], /
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client as the token endpoint does for any grant."""
        return await authenticate_request_client(
            token_request.request, token_request.body, services.client_service
        )

    async def token(  # noqa: PLR0912 - the checks of RFC 6749 section 6, in order
        self,
        token_request: TokenRequest,
        services: AuthorizationServerServices[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> RefreshToken[ClientT, UserT]:
        """Rotate the refresh token, once."""
        body = token_request.body
        token_service = cast("RefreshTokenStore[ClientT, UserT]", services.token_service)
        token_policy = require_service(services.token_policy, "token_policy")
        value = body.get("refresh_token")
        if value is None:
            raise InvalidRequestError("refresh_token parameter required")
        if is_secret_placeholder(value):
            raise InvalidGrantError("invalid refresh_token")
        current = await token_service.get_refresh_token(value)
        if current is None:
            await self._detect_replay(token_service, value, client.client)
            raise InvalidGrantError("invalid refresh_token")
        if current.refresh_token_expires_at is not None and is_past(
            current.refresh_token_expires_at, self.clock.now()
        ):
            raise InvalidGrantError("invalid refresh_token")
        user = current.user
        scope = current.refresh_scope if current.refresh_scope is not None else current.scope
        if client.client.id != current.client.id:
            raise InvalidGrantError("refresh_token was issued to another client")
        if (
            current.confirmation is not None
            and client.method == "none"
            and (
                binding is None
                or binding.confirmation is None
                or binding.confirmation.jkt != current.confirmation.jkt
            )
        ):
            raise InvalidGrantError("refresh_token is bound to another DPoP key")
        resource = current.resource if self.resource_indicators else None
        if self.resource_indicators:
            requested = resource_indicator_of(body.get_all("resource"))
            if requested is not None and requested != resource:
                raise InvalidTargetError("invalid resource")
        elif current.resource is not None:
            raise InvalidTargetError("resource-bound refresh is not supported")
        next_scope = parse_scope(body.get("scope"))
        if next_scope is None:
            next_scope = scope
        elif scope is None or not scope.issuperset(next_scope):
            raise InvalidScopeError("requested scope exceeds the scope of the original grant")
        accepted = await accept_scope(client.client, user, next_scope, token_policy)
        if accepted is not None and (next_scope is None or not next_scope.issuperset(accepted)):
            raise InvalidScopeError("policy exceeds the requested refresh scope")
        family_expires_at = (
            await token_policy.refresh_token_family_expires_at(
                client.client, user, current.family_created_at, scope
            )
            if current.family_created_at is not None
            else None
        )
        if family_expires_at is not None and is_past(family_expires_at, self.clock.now()):
            raise InvalidGrantError("refresh_token family expired")
        generated = await generate_for_grant(
            refresh_scope=scope,
            allow_refresh_token=True,
            clock=self.clock,
            token_policy=token_policy,
            token_generator=require_service(services.token_generator, "token_generator"),
            request=GenerateTokenRequest(
                client=client.client,
                user=user,
                scope=accepted,
                authentication_context=current.authentication_context,
                family_expires_at=family_expires_at,
                resource=resource,
                extensions=binding_extensions(binding),
            ),
        )
        successor = _successor(current, generated, family_expires_at)
        if token_request.prepare_response is not None:
            await token_request.prepare_response(successor)
        rotated = await token_service.rotate(current, successor)
        if rotated is None:
            raise InvalidGrantError("refresh_token was already consumed")
        await _verify_rotation(token_service, successor, rotated)
        if self.resource_indicators:
            await assert_stored_resource(token_service, rotated, resource)
        return rotated

    async def _detect_replay(
        self, token_service: RefreshTokenStore[ClientT, UserT], value: str, client: ClientT
    ) -> None:
        replayed = await token_service.get_revoked_refresh_token(value)
        if replayed is None:
            return
        replayed_client_id: object = replayed.client.id
        if not isinstance(replayed_client_id, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ServerError(
                "the token store returned a revoked refresh token whose client id is not a string"
            )
        if (
            replayed.family_id
            and replayed_client_id == client.id
            and not await self._within_replay_grace(token_service, replayed)
        ):
            family_revoked = await token_service.revoke_family(replayed.family_id)
            await self._notify_token_reuse(
                TokenReuseEvent(
                    family_id=replayed.family_id,
                    client=replayed.client,
                    user=replayed.user,
                    family_revoked=family_revoked,
                )
            )

    async def _within_replay_grace(
        self,
        token_service: RefreshTokenStore[ClientT, UserT],
        replayed: RefreshToken[ClientT, UserT],
    ) -> bool:
        grace = self.replay_grace.total_seconds()
        if grace == 0 or replayed.rotated_at is None or not replayed.family_id:
            return False
        elapsed = (self.clock.now() - replayed.rotated_at).total_seconds()
        tolerance = _REPLAY_GRACE_CLOCK_TOLERANCE_SECONDS
        if not -tolerance <= elapsed <= grace + tolerance:
            return False
        if not await token_service.is_within_replay_grace(replayed, grace):
            return False
        return await token_service.has_live_refresh_token(replayed.family_id)

    async def _notify_token_reuse(self, event: TokenReuseEvent[ClientT, UserT]) -> None:
        if self._on_token_reuse is None:
            return
        try:
            result = self._on_token_reuse(event)
            if result is not None:
                await result
        except Exception:
            _LOGGER.exception("on_token_reuse hook failed")


def _successor(
    current: RefreshToken[ClientT, UserT],
    generated: Token[ClientT, UserT],
    family_expires_at: datetime | None,
) -> RefreshToken[ClientT, UserT]:
    successor: RefreshToken[ClientT, UserT]
    if isinstance(generated, RefreshToken):
        successor = generated
    else:
        successor = RefreshToken(
            access_token=generated.access_token,
            client=generated.client,
            user=generated.user,
            scope=generated.scope,
            resource=generated.resource,
            actor=generated.actor,
            confirmation=generated.confirmation,
            authentication_context=generated.authentication_context,
            access_token_expires_at=generated.access_token_expires_at,
            refresh_token=current.refresh_token,
            refresh_token_expires_at=current.refresh_token_expires_at,
        )
    scope = current.refresh_scope if current.refresh_scope is not None else current.scope
    successor = replace(
        successor,
        refresh_scope=scope if scope != generated.scope else None,
        family_id=current.family_id or successor.family_id,
        family_created_at=current.family_created_at or successor.family_created_at,
    )
    if family_expires_at is not None:
        successor = cap_at_family_expiry(successor, family_expires_at)
    return successor


async def _verify_rotation(
    store: RefreshTokenStore[ClientT, UserT],
    expected: RefreshToken[ClientT, UserT],
    saved: RefreshToken[ClientT, UserT],
) -> None:
    scope = expected.refresh_scope if expected.refresh_scope is not None else expected.scope
    if saved.scope != expected.scope or (
        saved.refresh_scope is not None
        and (scope is None or not scope.issuperset(saved.refresh_scope))
    ):
        if expected.family_id:
            await store.revoke_family(expected.family_id)
        raise ServerError("stored token changed the approved scope")

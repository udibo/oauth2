"""The device authorization grant (RFC 8628).

Ported from ``typescript/src/server/grants/device-authorization.ts``.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Final, Generic, Literal, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.errors import (
    AccessDeniedError,
    AuthorizationPendingError,
    ExpiredTokenError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    SlowDownError,
)
from udibo.oauth2.models import ClientT, DeviceAuthorization, Token, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret, is_secret_placeholder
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
    generate_token,
    grant_service_requirements,
    settle_code_exchange,
)
from udibo.oauth2.server.services import (
    CodeClaimed,
    CodeRefused,
    DeviceAuthorizationService,
    DeviceCodeKey,
    DeviceCodeTokenStore,
    TokenPolicy,
)

__all__ = ["DeviceAuthorizationGrant"]

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")
_SLOW_DOWN: Final = timedelta(seconds=5)


class DeviceAuthorizationGrant(Generic[ClientT, UserT]):
    """Redeems approved device authorizations at the token endpoint.

    The device authorization endpoint asks it to start an authorization.
    """

    __slots__ = ("allow_refresh_token", "clock", "required_services")

    @property
    def grant_type(self) -> Literal["urn:ietf:params:oauth:grant-type:device_code"]:
        """The ``grant_type`` value this grant answers."""
        return "urn:ietf:params:oauth:grant-type:device_code"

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
        return ("device_code",)

    def __init__(self, *, allow_refresh_token: bool = True, clock: Clock = SYSTEM_CLOCK) -> None:
        """Create the grant.

        Args:
            allow_refresh_token: Issue a refresh token with each access token.
            clock: The clock expiry and polling are judged on.

        """
        self.allow_refresh_token: Final = allow_refresh_token
        """Whether tokens come with a refresh token."""
        self.clock: Final = clock
        """The clock expiry and polling are judged on."""
        self.required_services: Final[GrantServiceRequirements] = grant_service_requirements(
            allow_refresh_token,
            {
                "device_authorization_service": (
                    "expires_at",
                    "generate_device_code",
                    "generate_user_code",
                    "get_by_device_code",
                    "revoke",
                    "save",
                    "update_last_polled",
                ),
                "token_service": ("exchange_device_code",),
            },
        )
        """The services and methods this grant calls."""

    async def initiate_device_authorization(
        self,
        client: ClientT,
        services: AuthorizationServerServices[ClientT, UserT],
        scope: Scope | None = None,
    ) -> DeviceAuthorization[ClientT, UserT]:
        """Start and save a device authorization for ``client``."""
        service = require_service(
            services.device_authorization_service, "device_authorization_service"
        )
        authorization: DeviceAuthorization[ClientT, UserT] = DeviceAuthorization(
            device_code=Secret.of(await service.generate_device_code(client, scope)),
            user_code=Secret.of(await service.generate_user_code(client, scope)),
            expires_at=await service.expires_at(client, scope),
            client=client,
            scope=scope,
            interval=service.interval,
        )
        return await service.save(authorization)

    async def authenticate_client(
        self, token_request: TokenRequest, services: AuthorizationServerServices[ClientT, UserT], /
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client as the token endpoint does for any grant."""
        return await authenticate_request_client(
            token_request.request, token_request.body, services.client_service
        )

    async def token(  # noqa: PLR0912, PLR0915 - the polling answers of RFC 8628 section 3.5, in order
        self,
        token_request: TokenRequest,
        services: AuthorizationServerServices[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[ClientT, UserT]:
        """Answer a device's poll: pending, slow down, denied, expired, or the token."""
        service = require_service(
            services.device_authorization_service, "device_authorization_service"
        )
        token_service = cast("DeviceCodeTokenStore[ClientT, UserT]", services.token_service)
        device_code = token_request.body.get("device_code")
        if device_code is None:
            raise InvalidRequestError("device_code parameter required")
        if is_secret_placeholder(device_code):
            raise InvalidGrantError("invalid device_code")
        key = DeviceCodeKey(device_code)
        authorization = await service.get_by_device_code(device_code)
        if authorization is None:
            raise InvalidGrantError("invalid device_code")
        if authorization.client.id != client.client.id:
            raise InvalidGrantError("device_code was issued to another client")
        now = self.clock.now()
        if is_past(authorization.expires_at, now):
            await service.revoke(key)
            raise ExpiredTokenError("device_code has expired")
        if (
            authorization.last_polled is not None
            and (now - authorization.last_polled) < authorization.interval
        ):
            await _record_poll(service, device_code, authorization.interval + _SLOW_DOWN)
            raise SlowDownError("polling too frequently")
        if authorization.denied:
            await service.revoke(key)
            raise AccessDeniedError("authorization request was denied", status=400)
        user = authorization.user
        if not authorization.authorized or user is None:
            await _record_poll(service, device_code, authorization.interval)
            raise AuthorizationPendingError("authorization request is pending user approval")
        token_policy = require_service(services.token_policy, "token_policy")
        scope = await _accepted_scope_or_spend(
            service, authorization, user, client.client, token_policy, device_code=device_code
        )
        try:
            token = await generate_token(
                allow_refresh_token=self.allow_refresh_token,
                clock=self.clock,
                token_policy=token_policy,
                token_generator=require_service(services.token_generator, "token_generator"),
                request=GenerateTokenRequest(
                    client=client.client,
                    user=user,
                    scope=scope,
                    extensions=binding_extensions(binding),
                ),
            )
        except Exception:
            await service.revoke(key)
            raise
        if token_request.prepare_response is not None:
            await token_request.prepare_response(token)

        async def exchange() -> Any:
            return await token_service.exchange_device_code(device_code, authorization, token)

        try:
            settled = await settle_code_exchange(exchange)
        except Exception:
            await _record_poll_quietly(service, device_code, authorization.interval)
            raise
        if isinstance(settled, CodeClaimed):
            raise InvalidGrantError("device_code already used")
        if isinstance(settled, CodeRefused):
            try:
                await service.revoke(key)
            except Exception:
                _LOGGER.exception("could not consume the device code of a refused exchange")
            raise settled.error
        return cast("Token[ClientT, UserT]", settled.token)


async def _accepted_scope_or_spend(
    service: DeviceAuthorizationService[ClientT, UserT],
    authorization: DeviceAuthorization[ClientT, UserT],
    user: UserT,
    client: ClientT,
    token_policy: TokenPolicy[ClientT, UserT],
    *,
    device_code: str,
) -> Scope | None:
    try:
        accepted = await accept_scope(client, user, authorization.scope, token_policy)
    except InvalidScopeError:
        await service.revoke(DeviceCodeKey(device_code))
        raise
    except Exception:
        await _record_poll_quietly(service, device_code, authorization.interval)
        raise
    if not _within_approved_scope(accepted, authorization.scope):
        await service.revoke(DeviceCodeKey(device_code))
        raise InvalidScopeError("accepted scope exceeds the approved scope")
    return accepted


async def _record_poll(
    service: DeviceAuthorizationService[Any, Any], device_code: str, interval: timedelta
) -> None:
    try:
        await service.update_last_polled(DeviceCodeKey(device_code), interval)
    except Exception as error:
        if await _maybe_still_stored(service, device_code):
            raise
        raise InvalidGrantError("device_code already used") from error


async def _maybe_still_stored(
    service: DeviceAuthorizationService[Any, Any], device_code: str
) -> bool:
    try:
        return await service.get_by_device_code(device_code) is not None
    except Exception:  # noqa: BLE001 - unknown: the caller reports its own failure
        return True


async def _record_poll_quietly(
    service: DeviceAuthorizationService[Any, Any], device_code: str, interval: timedelta
) -> None:
    try:
        await _record_poll(service, device_code, interval)
    except Exception:
        _LOGGER.debug("could not record a device poll", exc_info=True)


def _within_approved_scope(accepted: Scope | None, approved: Scope | None) -> bool:
    if not accepted:
        return True
    return approved is not None and approved.issuperset(accepted)

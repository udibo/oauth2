"""The resource owner password credentials grant (RFC 6749 section 4.3).

Ported from ``typescript/src/server/grants/password.ts``. RFC 9700 says not
to use this grant; it is here for migrations from systems that already do.
"""

from __future__ import annotations

from typing import Final, Generic, Literal

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.errors import InvalidGrantError, InvalidRequestError
from udibo.oauth2.models import ClientT, Token, UserT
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
    parse_scope,
    save_issued_token,
)

__all__ = ["PasswordGrant"]


class PasswordGrant(Generic[ClientT, UserT]):
    """Issues a token for a user's username and password."""

    __slots__ = ("allow_refresh_token", "clock", "required_services")

    @property
    def grant_type(self) -> Literal["password"]:
        """The ``grant_type`` value this grant answers."""
        return "password"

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
        return ("username", "password", "scope")

    def __init__(self, *, allow_refresh_token: bool = True, clock: Clock = SYSTEM_CLOCK) -> None:
        """Create the grant.

        Args:
            allow_refresh_token: Issue a refresh token with each access token.
            clock: The clock token lifetimes start from.

        """
        self.allow_refresh_token: Final = allow_refresh_token
        """Whether tokens come with a refresh token."""
        self.clock: Final = clock
        """The clock token lifetimes start from."""
        self.required_services: Final[GrantServiceRequirements] = grant_service_requirements(
            allow_refresh_token, {"user_service": ("get_authenticated",)}
        )
        """The services and methods this grant calls."""

    async def authenticate_client(
        self, token_request: TokenRequest, services: AuthorizationServerServices[ClientT, UserT], /
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client as the token endpoint does for any grant."""
        return await authenticate_request_client(
            token_request.request, token_request.body, services.client_service
        )

    async def token(
        self,
        token_request: TokenRequest,
        services: AuthorizationServerServices[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[ClientT, UserT]:
        """Authenticate the user, then issue and save a token."""
        body = token_request.body
        user_service = require_service(services.user_service, "user_service")
        token_policy = require_service(services.token_policy, "token_policy")
        requested = parse_scope(body.get("scope"))
        username = body.get("username")
        if not username:
            raise InvalidRequestError("username parameter required")
        password = body.get("password")
        if not password:
            raise InvalidRequestError("password parameter required")
        user = await user_service.get_authenticated(username, password)
        if user is None:
            raise InvalidGrantError("user authentication failed")
        scope = await accept_scope(client.client, user, requested, token_policy)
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
        if token_request.prepare_response is not None:
            await token_request.prepare_response(token)
        return await save_issued_token(services.token_service, token)

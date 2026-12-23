"""The client credentials grant (RFC 6749 section 4.4).

Ported from ``typescript/src/server/grants/client_credentials.ts``.
"""

from __future__ import annotations

from typing import Final, Generic, Literal

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.errors import InvalidClientError, InvalidTargetError, ServerError
from udibo.oauth2.models import ClientT, Token, UserT
from udibo.oauth2.server._resource_indicator import resource_indicator_of
from udibo.oauth2.server.authorization_services import (
    AuthorizationServerServices,
    require_service,
)
from udibo.oauth2.server.client_authentication import (
    AuthenticatedClient,
    authenticate_client_credentials,
    extract_client_credentials,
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
from udibo.oauth2.server.services import ResourcePolicy, ResourcePolicyContext

__all__ = ["ClientCredentialsGrant"]


class ClientCredentialsGrant(Generic[ClientT, UserT]):
    """Issues a token to a confidential client acting for itself.

    The token's user is whatever ``client_service.get_user`` answers for the
    client (``None`` for a client with no owner). It never carries a
    refresh token.
    """

    allow_refresh_token: Final = False
    """Always ``False``: this grant never issues a refresh token."""

    __slots__ = ("clock", "required_services", "resource_policy")

    @property
    def grant_type(self) -> Literal["client_credentials"]:
        """The ``grant_type`` value this grant answers."""
        return "client_credentials"

    @property
    def issues_id_token(self) -> bool:
        """Whether a token response from this grant may carry an ID token."""
        return False

    @property
    def issued_token_type(self) -> None:
        """The ``issued_token_type`` of its responses, if any."""
        return None

    @property
    def singleton_parameters(self) -> tuple[str, ...]:
        """Form parameters the server refuses to see repeated."""
        return ("scope",)

    def __init__(
        self,
        *,
        resource_indicators: ResourcePolicy[ClientT, UserT] | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create the grant.

        Args:
            resource_indicators: Opt in to RFC 8707 resource-bound tokens.
            clock: The clock token lifetimes start from.

        """
        self.clock: Final = clock
        """The clock token lifetimes start from."""
        self.resource_policy: Final = resource_indicators
        """The RFC 8707 policy, when resource indicators are on."""
        self.required_services: Final[GrantServiceRequirements] = grant_service_requirements(
            False, {"client_service": ("get_user",)}
        )
        """The services and methods this grant calls."""

    async def authenticate_client(
        self, token_request: TokenRequest, services: AuthorizationServerServices[ClientT, UserT], /
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client; a client without a secret is refused.

        Raises:
            InvalidClientError: When no secret is presented or it is wrong.

        """
        credentials = extract_client_credentials(token_request.request, token_request.body)
        if credentials.client_secret is None or credentials.client_secret.is_empty:
            raise InvalidClientError("client authentication failed")
        return await authenticate_client_credentials(credentials, services.client_service)

    async def token(
        self,
        token_request: TokenRequest,
        services: AuthorizationServerServices[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[ClientT, UserT]:
        """Issue and save a token for the client."""
        body = token_request.body
        token_policy = require_service(services.token_policy, "token_policy")
        requested = parse_scope(body.get("scope"))
        user = await services.client_service.get_user(client.client)
        scope = await accept_scope(client.client, user, requested, token_policy)
        resource: str | None = None
        policy = self.resource_policy
        if policy is not None:
            resource = resource_indicator_of(body.get_all("resource"))
            accepted = await policy.accepted_resource(
                client.client,
                user,
                resource,
                scope,
                ResourcePolicyContext(grant_type=self.grant_type),
            )
            if accepted is not True:
                raise InvalidTargetError("invalid resource")
        token = await generate_token(
            allow_refresh_token=False,
            clock=self.clock,
            token_policy=token_policy,
            token_generator=require_service(services.token_generator, "token_generator"),
            request=GenerateTokenRequest(
                client=client.client,
                user=user,
                scope=scope,
                resource=resource,
                extensions=binding_extensions(binding),
            ),
        )
        if token_request.prepare_response is not None:
            await token_request.prepare_response(token)
        saved = await save_issued_token(services.token_service, token)
        if policy is not None and saved.resource != resource:
            raise ServerError("token storage did not preserve resource")
        return saved

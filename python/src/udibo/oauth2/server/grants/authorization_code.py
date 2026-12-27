"""The authorization code grant (RFC 6749 section 4.1) with PKCE (RFC 7636).

Ported from ``typescript/src/server/grants/authorization-code.ts``.
"""

from __future__ import annotations

import hmac
import logging
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Any, Final, Generic, Literal, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_past
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.errors import (
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidTargetError,
    OAuth2Error,
    ServerError,
)
from udibo.oauth2.models import (
    ActorClaim,
    AuthenticationContext,
    AuthorizationCode,
    ClientT,
    Token,
    UserT,
)
from udibo.oauth2.pkce import (
    CHALLENGE_METHODS,
    ChallengeMethod,
    get_challenge_method,
    validate_code_challenge,
    validate_code_verifier,
)
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.server._claims import copy_actor
from udibo.oauth2.server._endpoint import fixed_answer
from udibo.oauth2.server._resource_indicator import assert_stored_resource, resource_indicator_of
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
    settle_code_exchange,
)
from udibo.oauth2.server.services import (
    AccessTokenExtensions,
    AuthorizationCodeService,
    AuthorizationCodeTokenStore,
    ClientService,
    CodeClaimed,
    CodeRefused,
    ResourcePolicy,
    TokenTypeHint,
)

if TYPE_CHECKING:
    from udibo.oauth2.server._form import Form

__all__ = ["AuthorizationCodeGrant", "CodeReuseEvent"]

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")
_VERIFIER_SYNTAX: Final = (
    "code_verifier must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class CodeReuseEvent(Generic[ClientT]):
    """A replayed authorization code whose tokens were revoked.

    Attributes:
        code_hash: The lowercase hex SHA-256 of the replayed code.
        client: The client the code was issued to.

    """

    code_hash: str
    client: ClientT


@dataclass(frozen=True, slots=True)
class _CodeReplay(Generic[ClientT]):
    code: str = field(repr=False)
    client: AuthenticatedClient[ClientT]
    code_verifier: str | None = field(repr=False)


class AuthorizationCodeGrant(Generic[ClientT, UserT]):
    """Redeems authorization codes at the token endpoint.

    The authorize endpoint asks it for the client, the scope, the PKCE
    methods and a new code.
    """

    __slots__ = (
        "_on_code_reuse",
        "allow_refresh_token",
        "challenge_methods",
        "clock",
        "require_client_authentication",
        "require_pkce",
        "required_services",
        "resource_policy",
    )

    @property
    def grant_type(self) -> Literal["authorization_code"]:
        """The ``grant_type`` value this grant answers."""
        return "authorization_code"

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
        return ("code", "redirect_uri", "code_verifier")

    def __init__(
        self,
        *,
        allow_refresh_token: bool = True,
        challenge_methods: Mapping[str, ChallengeMethod] = CHALLENGE_METHODS,
        require_pkce: bool = True,
        require_client_authentication: bool = True,
        on_code_reuse: Callable[[CodeReuseEvent[ClientT]], Awaitable[None] | None] | None = None,
        resource_indicators: ResourcePolicy[ClientT, UserT] | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create the grant.

        Args:
            allow_refresh_token: Issue a refresh token with each access token.
            challenge_methods: The PKCE methods accepted; ``S256`` only by default.
            require_pkce: Require a challenge for all clients. When disabled, only a
                confidential OpenID Connect client may use a nonce instead. The client
                must verify it in the signed ID token before using any token.
            require_client_authentication: When ``False``, a client that sends
                a ``code_verifier`` needs no secret (a public client).
            on_code_reuse: Called after a replayed code's tokens are revoked;
                its failure is logged, never answered.
            resource_indicators: Opt in to RFC 8707 resource-bound codes.
            clock: The clock code expiry is judged on.

        """
        self.allow_refresh_token: Final = allow_refresh_token
        """Whether tokens come with a refresh token."""
        self.challenge_methods: Final[Mapping[str, ChallengeMethod]] = dict(challenge_methods)
        """The PKCE challenge methods accepted."""
        self.require_pkce: Final = require_pkce
        """Whether every authorization request needs a challenge."""
        self.require_client_authentication: Final = require_client_authentication
        """Whether a client with a verifier must still authenticate."""
        self.resource_policy: Final = resource_indicators
        """The RFC 8707 policy, when resource indicators are on."""
        self.clock: Final = clock
        """The clock code expiry is judged on."""
        self._on_code_reuse = on_code_reuse
        self.required_services: Final[GrantServiceRequirements] = grant_service_requirements(
            allow_refresh_token,
            {
                "authorization_code_service": (
                    "expires_at",
                    "generate_code",
                    "get",
                    "revoke",
                    "save",
                ),
                "client_service": ("get",),
                "token_service": ("exchange_code", "revoke_code"),
            },
        )
        """The services and methods this grant calls."""

    async def get_client(
        self, client_id: str, client_service: ClientService[ClientT, UserT]
    ) -> ClientT:
        """Find the client an authorization request names.

        Raises:
            InvalidClientError: When there is no such client.

        """

        async def look_up() -> ClientT | None:
            return await client_service.get(client_id)

        found = await fixed_answer(look_up)
        if found is None or found[0] is None:
            raise InvalidClientError("client not found")
        return found[0]

    async def authenticate_client(
        self, token_request: TokenRequest, services: AuthorizationServerServices[ClientT, UserT], /
    ) -> AuthenticatedClient[ClientT]:
        """Authenticate the client, or accept a public client with a verifier when allowed."""
        client_service = services.client_service
        credentials = extract_client_credentials(token_request.request, token_request.body)
        code_verifier = token_request.body.get("code_verifier")
        if code_verifier and not self.require_client_authentication:

            async def look_up() -> ClientT | None:
                return await client_service.get(credentials.client_id)

            found = await fixed_answer(look_up)
            if found is None or found[0] is None:
                raise InvalidClientError("client authentication failed")
            return AuthenticatedClient(client=found[0], method="none")
        return await authenticate_client_credentials(credentials, client_service)

    def get_challenge_method(self, challenge_method: str | None = None) -> ChallengeMethod | None:
        """The challenge method for ``challenge_method`` (``S256`` by default), if accepted."""
        return get_challenge_method(self.challenge_methods, challenge_method)

    def validate_challenge_method(self, challenge_method: str | None = None) -> bool:
        """Whether ``challenge_method`` is accepted."""
        return self.get_challenge_method(challenge_method) is not None

    async def verify_code(self, code: AuthorizationCode[ClientT, UserT], verifier: str) -> bool:
        """Whether ``verifier`` matches the code's challenge.

        Raises:
            ServerError: When the code names a method this grant does not implement.

        """
        if not code.challenge:
            return False
        method = self.get_challenge_method(code.challenge_method)
        if method is None:
            raise ServerError("code_challenge_method not implemented")
        return hmac.compare_digest(
            method(verifier).encode("utf-8", "surrogatepass"),
            code.challenge.encode("utf-8", "surrogatepass"),
        )

    async def accept_scope(
        self,
        client: ClientT,
        user: UserT,
        scope: Scope | None,
        services: AuthorizationServerServices[ClientT, UserT],
    ) -> Scope | None:
        """Ask the token policy which scope the code may carry."""
        return await accept_scope(
            client, user, scope, require_service(services.token_policy, "token_policy")
        )

    async def generate_authorization_code(
        self,
        services: AuthorizationServerServices[ClientT, UserT],
        *,
        client: ClientT,
        user: UserT,
        scope: Scope | None = None,
        redirect_uri: str | None = None,
        challenge: str | None = None,
        challenge_method: str | None = None,
        nonce: str | None = None,
        resource: str | None = None,
        authentication_context: AuthenticationContext | None = None,
        actor: ActorClaim | None = None,
        dpop_jkt: str | None = None,
    ) -> AuthorizationCode[ClientT, UserT]:
        """Issue and save a code.

        Raises:
            InvalidRequestError: When PKCE is invalid or the code lacks a permitted binding.
            ServerError: For a resource without resource indicators, a
                malformed actor, or a store that drops the resource, actor or DPoP key.

        """
        code_service = require_service(
            services.authorization_code_service, "authorization_code_service"
        )
        if resource is not None and self.resource_policy is None:
            raise ServerError("resource requires resource_indicators")
        copied = None if actor is None else copy_actor(actor)
        if actor is not None and copied is None:
            raise ServerError("authorization code actor is malformed")
        if copied is not None and scope is not None and "offline_access" in scope:
            scope = scope - Scope("offline_access")
        await _validate_code_request(
            self,
            services.client_service,
            client_id=client.id,
            scope=scope,
            challenge=challenge,
            method=challenge_method,
            nonce=nonce,
        )
        authorization_code: AuthorizationCode[ClientT, UserT] = AuthorizationCode(
            code=Secret.of(await code_service.generate_code(client, user, scope)),
            expires_at=await code_service.expires_at(client, user, scope),
            client=client,
            user=user,
            scope=scope,
            redirect_uri=redirect_uri or None,
            challenge=challenge or None,
            challenge_method=challenge_method or None,
            nonce=nonce or None,
            authentication_context=authentication_context,
            resource=resource,
            actor=copied,
            dpop_jkt=dpop_jkt,
        )
        saved = await code_service.save(authorization_code)
        read_back = (
            await code_service.get(authorization_code.code.expose())
            if resource is not None or copied is not None or dpop_jkt is not None
            else None
        )
        if dpop_jkt is not None and (
            saved.dpop_jkt != dpop_jkt or read_back is None or read_back.dpop_jkt != dpop_jkt
        ):
            await _revoke_quietly(code_service, authorization_code.code, "dpop_jkt")
            raise ServerError("authorization code storage did not preserve dpop_jkt")
        if copied is not None and (
            saved.actor != copied or read_back is None or read_back.actor != copied
        ):
            await _revoke_quietly(code_service, authorization_code.code, "actor")
            raise ServerError("authorization code storage did not preserve actor")
        if resource is not None and (
            saved.resource != resource or read_back is None or read_back.resource != resource
        ):
            await _revoke_quietly(code_service, authorization_code.code, "resource")
            raise ServerError("authorization code storage did not preserve resource")
        return saved

    async def token(
        self,
        token_request: TokenRequest,
        services: AuthorizationServerServices[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        binding: TokenRequestBinding | None,
        /,
    ) -> Token[ClientT, UserT]:
        """Redeem the code for a token, once."""
        body = token_request.body
        code_service = require_service(
            services.authorization_code_service, "authorization_code_service"
        )
        token_service = cast("AuthorizationCodeTokenStore[ClientT, UserT]", services.token_service)
        code = body.get("code")
        if code is None:
            raise InvalidRequestError("code parameter required")
        if is_secret_placeholder(code):
            raise InvalidGrantError("invalid code")
        replay = _CodeReplay(code, client, body.get("code_verifier"))
        authorization_code = await code_service.get(code)
        if authorization_code is None:
            raise await self._refuse_claimed_code(token_service, replay, "invalid code")
        if is_past(authorization_code.expires_at, self.clock.now()):
            raise InvalidGrantError("invalid code")
        resource = authorization_code.resource
        try:
            await self._check_exchange(authorization_code, client, body, binding)
            token = await generate_token(
                allow_refresh_token=self.allow_refresh_token,
                clock=self.clock,
                token_policy=require_service(services.token_policy, "token_policy"),
                token_generator=require_service(services.token_generator, "token_generator"),
                request=GenerateTokenRequest(
                    client=client.client,
                    user=authorization_code.user,
                    scope=authorization_code.scope,
                    authentication_context=authorization_code.authentication_context,
                    resource=resource,
                    extensions=_code_extensions(binding, authorization_code.actor),
                ),
            )
        except Exception:
            await self._consume_failed_exchange(code_service, token_service, replay)
            raise
        token = replace(
            token,
            code=Secret(code),
            code_verifier_hash=(
                None if replay.code_verifier is None else sha256_hash(replay.code_verifier)
            ),
        )
        if token_request.prepare_response is not None:
            await token_request.prepare_response(
                replace(token, nonce=authorization_code.nonce)
                if authorization_code.nonce
                else token
            )

        async def exchange() -> Any:
            return await token_service.exchange_code(code, authorization_code, token)

        settled = await settle_code_exchange(exchange)
        if isinstance(settled, CodeClaimed):
            raise await self._refuse_claimed_code(token_service, replay)
        if isinstance(settled, CodeRefused):
            await self._consume_failed_exchange(code_service, token_service, replay)
            raise settled.error
        saved: Token[ClientT, UserT] = settled.token
        if resource is not None or self.resource_policy is not None:
            await assert_stored_resource(token_service, saved, resource)
        if authorization_code.actor is not None:
            await _assert_stored_actor(token_service, saved, authorization_code.actor)
        if authorization_code.nonce:
            saved = replace(saved, nonce=authorization_code.nonce)
        return saved

    async def _check_exchange(
        self,
        authorization_code: AuthorizationCode[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        body: Form,
        binding: TokenRequestBinding | None,
    ) -> None:
        _check_dpop_jkt(authorization_code.dpop_jkt, binding)
        await self._check_code_binding(authorization_code, client, body.get("code_verifier"))
        if client.client.id != authorization_code.client.id:
            raise InvalidGrantError("code was issued to another client")
        redirect_uri = body.get("redirect_uri")
        expected = authorization_code.redirect_uri
        if expected:
            if redirect_uri is None:
                raise InvalidGrantError("redirect_uri parameter required")
            if redirect_uri != expected:
                raise InvalidGrantError("incorrect redirect_uri")
        elif redirect_uri:
            raise InvalidGrantError("did not expect redirect_uri parameter")
        if self.resource_policy is not None:
            requested = resource_indicator_of(body.get_all("resource"))
            if requested is not None and requested != authorization_code.resource:
                raise InvalidTargetError("invalid resource")

    async def _check_code_binding(
        self,
        authorization_code: AuthorizationCode[ClientT, UserT],
        client: AuthenticatedClient[ClientT],
        code_verifier: str | None,
    ) -> None:
        if code_verifier is not None:
            if not validate_code_verifier(code_verifier):
                raise InvalidRequestError(_VERIFIER_SYNTAX)
            if not await self.verify_code(authorization_code, code_verifier):
                raise InvalidGrantError("code_verifier verification failed")
        elif authorization_code.challenge:
            raise InvalidRequestError("code_verifier required")
        elif self.require_pkce:
            raise InvalidRequestError("PKCE is required for this grant")
        elif (
            client.method == "none"
            or not authorization_code.nonce
            or authorization_code.scope is None
            or "openid" not in authorization_code.scope
        ):
            raise InvalidGrantError("invalid OpenID Connect binding")

    async def _consume_failed_exchange(
        self,
        code_service: AuthorizationCodeService[ClientT, UserT],
        token_service: AuthorizationCodeTokenStore[ClientT, UserT],
        replay: _CodeReplay[ClientT],
    ) -> None:
        try:
            if not await code_service.revoke(replay.code):
                await self._refuse_claimed_code(token_service, replay)
        except Exception:
            _LOGGER.exception("could not consume the code of a failed exchange")

    async def _refuse_claimed_code(
        self,
        token_service: AuthorizationCodeTokenStore[ClientT, UserT],
        replay: _CodeReplay[ClientT],
        unrevoked_message: str = "code already used",
    ) -> OAuth2Error:
        client = replay.client.client
        revoked = False
        if replay.client.method != "none":
            revoked = await token_service.revoke_code(replay.code, client)
        elif replay.code_verifier is not None:
            revoked = await token_service.revoke_code(
                replay.code, client, sha256_hash(replay.code_verifier)
            )
        if not revoked:
            return InvalidGrantError(unrevoked_message)
        await self._notify_code_reuse(
            CodeReuseEvent(code_hash=sha256_hash(replay.code), client=client)
        )
        return InvalidGrantError("code already used")

    async def _notify_code_reuse(self, event: CodeReuseEvent[ClientT]) -> None:
        if self._on_code_reuse is None:
            return
        try:
            result = self._on_code_reuse(event)
            if result is not None:
                await result
        except Exception:
            _LOGGER.exception("on_code_reuse hook failed")


def _code_extensions(
    binding: TokenRequestBinding | None, actor: ActorClaim | None
) -> AccessTokenExtensions | None:
    extensions = binding_extensions(binding)
    if actor is None:
        return extensions
    return AccessTokenExtensions(
        actor=actor, confirmation=None if extensions is None else extensions.confirmation
    )


async def _revoke_quietly(
    code_service: AuthorizationCodeService[Any, Any], code: Secret, lost: str
) -> None:
    try:
        await code_service.revoke(code.expose())
    except Exception:
        _LOGGER.exception("could not revoke a code whose store dropped its %s", lost)


async def _assert_stored_actor(
    token_service: AuthorizationCodeTokenStore[Any, Any], saved: Token[Any, Any], actor: ActorClaim
) -> None:
    if saved.actor == actor:
        read_back = await token_service.get_token(saved.access_token.expose())
        if read_back is None:
            raise InvalidGrantError("grant was revoked")
        if read_back.actor == actor:
            return
    try:
        await token_service.revoke(saved.access_token.expose(), TokenTypeHint.ACCESS_TOKEN)
    except Exception:
        _LOGGER.exception("could not revoke a token whose store dropped its actor")
    raise ServerError("token storage did not preserve actor")


async def _validate_code_request(
    grant: AuthorizationCodeGrant[ClientT, UserT],
    client_service: ClientService[ClientT, UserT],
    *,
    client_id: str,
    scope: Scope | None,
    challenge: str | None,
    method: str | None,
    nonce: str | None,
) -> None:
    """Check PKCE or a confidential nonce binding before sign-in and before issuance."""
    if challenge:
        if not grant.validate_challenge_method(method):
            raise InvalidRequestError("unsupported code_challenge_method")
        if not validate_code_challenge(challenge, method):
            raise InvalidRequestError(
                "code_challenge must be 43-128 characters using "
                "[A-Z] / [a-z] / [0-9] / - / . / _ / ~"
            )
        return
    if grant.require_pkce:
        raise InvalidRequestError("code_challenge required (PKCE is required for this grant)")
    if method:
        raise InvalidRequestError("code_challenge required when code_challenge_method is set")
    if not nonce or scope is None or "openid" not in scope:
        raise InvalidRequestError("PKCE or a confidential OpenID Connect request required")
    registered = await fixed_answer(lambda: client_service.get(client_id))
    if registered is None or registered[0] is None or registered[0].id != client_id:
        raise InvalidRequestError("registered client required without PKCE")
    public = await fixed_answer(lambda: client_service.get_authenticated(client_id, None))
    if public is None or public[0] is not None:
        raise InvalidRequestError("public clients require PKCE")


def _check_dpop_jkt(expected: str | None, binding: TokenRequestBinding | None) -> None:
    if expected is not None and (
        binding is None or binding.confirmation is None or binding.confirmation.jkt != expected
    ):
        raise InvalidGrantError("authorization code requires a matching DPoP proof")

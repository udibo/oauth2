"""Code request validation shared by the endpoint and grant."""

from __future__ import annotations

from typing import TYPE_CHECKING

from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.pkce import validate_code_challenge
from udibo.oauth2.scope import Scope
from udibo.oauth2.server._endpoint import fixed_answer
from udibo.oauth2.server.services import ClientService

if TYPE_CHECKING:
    from udibo.oauth2.server.grants.authorization_code import AuthorizationCodeGrant


async def validate_code_request(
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

"""Client authentication at the token, revocation, introspection and device endpoints.

Ported from ``typescript/src/server/client-authentication.ts``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final, Generic

from udibo.oauth2.basic_auth import parse_basic_auth
from udibo.oauth2.errors import InvalidClientError, InvalidRequestError, ServerError
from udibo.oauth2.http import Request
from udibo.oauth2.models import ClientCredentials, ClientT, User
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.server._endpoint import fixed_answer
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.services import ClientService

__all__ = [
    "AuthenticatedClient",
    "ClientAuthenticationMethod",
    "PresentedClientCredentials",
    "authenticate_client_credentials",
    "authenticate_request_client",
    "extract_client_credentials",
]

ClientAuthenticationMethod = str
"""``client_secret_basic``, ``client_secret_post``, ``none``, or an extension grant's method."""

_BASIC_SCHEME: Final = re.compile(r"(?:^|,)[ \t]*basic(?:[ \t]|$)", re.IGNORECASE)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class PresentedClientCredentials(ClientCredentials):
    """The credentials a request presented and the method it presented them with."""

    method: ClientAuthenticationMethod
    """The method the credentials arrived by."""


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AuthenticatedClient(Generic[ClientT]):
    """A client the server authenticated and the method it actually checked."""

    client: ClientT
    """The authenticated client."""
    method: ClientAuthenticationMethod
    """The check that authenticated it."""


def _presented_secret(value: str) -> Secret:
    if is_secret_placeholder(value):
        raise InvalidClientError("client authentication failed")
    return Secret(value)


def extract_client_credentials(request: Request, body: Form) -> PresentedClientCredentials:
    """Read the client credentials a token-style request presented.

    Raises:
        InvalidRequestError: For more than one authentication method, or a
            ``client_id`` that differs from the Basic credentials.
        InvalidClientError: For no credentials, or an Authorization header
            of another scheme.

    """
    authorization = request.header("authorization")
    uses_basic = bool(authorization) and _BASIC_SCHEME.search(authorization or "") is not None
    client_id = body.get("client_id")
    client_secret = body.get("client_secret")
    methods = sum(
        (
            uses_basic,
            client_secret is not None,
            body.has("client_assertion") or body.has("client_assertion_type"),
        )
    )
    if methods > 1:
        raise InvalidRequestError("multiple client authentication methods")
    if uses_basic:
        basic = parse_basic_auth(authorization)
        if client_id is not None and client_id != basic.name:
            raise InvalidRequestError("client_id does not match the Basic credentials")
        return PresentedClientCredentials(
            client_id=basic.name,
            client_secret=basic.secret,
            method="none" if basic.secret.is_empty else "client_secret_basic",
        )
    if client_id is not None:
        if client_secret is not None:
            return PresentedClientCredentials(
                client_id=client_id,
                client_secret=_presented_secret(client_secret),
                method="client_secret_post" if client_secret else "none",
            )
        return PresentedClientCredentials(client_id=client_id, method="none")
    if authorization:
        raise InvalidClientError("unsupported authorization header")
    raise InvalidClientError("client authentication required")


async def authenticate_client_credentials(
    credentials: PresentedClientCredentials,
    client_service: ClientService[ClientT, User],
) -> AuthenticatedClient[ClientT]:
    """Authenticate ``credentials`` with the client service.

    Any refusal below 500 from the service reads as failed authentication.

    Raises:
        InvalidClientError: When the client does not authenticate.
        ServerError: When the service fails or returns a client without a string id.

    """
    secret = credentials.client_secret

    async def look_up() -> ClientT | None:
        return await client_service.get_authenticated(
            credentials.client_id, None if secret is None else secret.expose()
        )

    found = await fixed_answer(look_up)
    client = None if found is None else found[0]
    if client is None:
        raise InvalidClientError("client authentication failed")
    if not isinstance(client.id, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise ServerError("the client service returned a client whose id is not a string")
    return AuthenticatedClient(client=client, method=credentials.method)


async def authenticate_request_client(
    request: Request,
    body: Form,
    client_service: ClientService[ClientT, User],
) -> AuthenticatedClient[ClientT]:
    """Extract the request's client credentials and authenticate them."""
    return await authenticate_client_credentials(
        extract_client_credentials(request, body), client_service
    )

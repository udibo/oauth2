"""The services an authorization server and its grants call."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic, TypeVar

from udibo.oauth2.errors import ServerError
from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.server.services import (
    AuthorizationCodeService,
    ClientService,
    DeviceAuthorizationService,
    TokenGenerator,
    TokenPolicy,
    TokenStore,
    UserService,
)

__all__ = ["AuthorizationServerServices", "require_service"]

_S = TypeVar("_S")


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class AuthorizationServerServices(Generic[ClientT, UserT]):
    """The services one authorization server calls.

    ``client_service`` and ``token_service`` serve every endpoint; the others
    are needed only by the grants that call them, which the server checks
    when it is built (or, with ``resolve``, per request). Subclass it to add
    services an extension grant names in its ``required_services``.

    Attributes:
        client_service: Finds and authenticates clients.
        token_service: Saves, reads and revokes tokens. A grant may need a
            store with more methods, such as ``exchange_code``.
        token_policy: Decides scopes and lifetimes.
        token_generator: Generates token values.
        user_service: Finds users (the password grant authenticates them).
        authorization_code_service: Issues and claims authorization codes.
        device_authorization_service: Keeps device authorizations (RFC 8628).

    """

    client_service: ClientService[ClientT, UserT]
    token_service: TokenStore[ClientT, UserT]
    token_policy: TokenPolicy[ClientT, UserT] | None = None
    token_generator: TokenGenerator[ClientT, UserT] | None = None
    user_service: UserService[UserT] | None = None
    authorization_code_service: AuthorizationCodeService[ClientT, UserT] | None = None
    device_authorization_service: DeviceAuthorizationService[ClientT, UserT] | None = None


def require_service(service: _S | None, name: str) -> _S:
    """Return ``service``, or raise when the services lack it.

    The server checks every grant's ``required_services`` before a grant
    runs, so this only fails for a grant called outside the server.

    Raises:
        ServerError: When ``service`` is ``None``.

    """
    if service is None:
        raise ServerError(f"the services do not provide {name}")
    return service

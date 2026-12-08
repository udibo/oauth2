"""Resolving access tokens through RFC 7662 token introspection."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Final, Generic, cast
from urllib.parse import urlencode

from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.defaults import DEFAULT_MAX_RESPONSE_BYTES
from udibo.oauth2.errors import ServerError
from udibo.oauth2.http import Request
from udibo.oauth2.models import (
    ActorClaim,
    ClientT,
    IntrospectionResponse,
    Token,
    TokenConfirmation,
    UserT,
)
from udibo.oauth2.scope import Scope, ScopeSyntaxError
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.server._claims import (
    MALFORMED,
    actor_from_claims,
    confirmation_from_claims,
    expiry_of,
    is_number,
    resolve,
)
from udibo.oauth2.server._fetch import (
    ClosingReader,
    OwnedTransport,
    check_max_bytes,
    check_timeout,
    fetch_json,
)

if TYPE_CHECKING:
    from udibo.oauth2.transport import HttpTransport

__all__ = ["DEFAULT_INTROSPECTION_TIMEOUT", "IntrospectionTokenReader"]


DEFAULT_INTROSPECTION_TIMEOUT: Final = timedelta(seconds=5)
"""The deadline for one introspection request, body included."""

_ACCESS_TOKEN_TYPES: Final = frozenset({"bearer", "dpop"})


class IntrospectionTokenReader(ClosingReader, Generic[ClientT, UserT]):
    """A :class:`~udibo.oauth2.server.TokenReader` that asks the authorization server.

    Each call POSTs the token to the introspection endpoint, authenticated
    with HTTP Basic as the resource server's own client. Only an answer whose
    ``active`` is the boolean ``true`` and whose ``token_type`` is
    ``Bearer`` or ``DPoP`` (any case) yields a token; a DPoP token must carry
    a ``cnf.jkt``. Redirects are never followed, so the token is never sent
    elsewhere.

    Close the reader with :meth:`aclose` (or ``async with``) when it created
    its own HTTP transport.
    """

    __slots__ = (
        "_client_id",
        "_client_secret",
        "_endpoint",
        "_get_client",
        "_get_user",
        "_max_response_bytes",
        "_timeout",
        "_transport",
    )

    def __init__(
        self,
        *,
        introspection_endpoint: str,
        client_id: str,
        client_secret: str | Secret,
        get_client: Callable[[IntrospectionResponse], ClientT | Awaitable[ClientT]],
        get_user: Callable[[IntrospectionResponse], UserT | None | Awaitable[UserT | None]]
        | None = None,
        fetch_timeout: timedelta = DEFAULT_INTROSPECTION_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        transport: HttpTransport | None = None,
    ) -> None:
        """Create a reader.

        Args:
            introspection_endpoint: The authorization server's introspection URL.
            client_id: The resource server's client id there.
            client_secret: Its client secret.
            get_client: Maps the introspection answer to the application's client.
            get_user: Maps it to the user, or ``None`` for a machine token.
                Without it every token has no user.
            fetch_timeout: The deadline of one request, body included.
            max_response_bytes: The largest answer read.
            transport: Sends the requests; a default
                :class:`~udibo.oauth2.transport.AiohttpTransport` this reader
                owns when omitted.

        Raises:
            ValueError: For a timeout or size out of range.

        """
        self._endpoint = introspection_endpoint
        self._client_id = client_id
        self._client_secret = Secret.of(client_secret)
        self._get_client = get_client
        self._get_user = get_user
        self._timeout = check_timeout(fetch_timeout, "fetch_timeout")
        self._max_response_bytes = check_max_bytes(max_response_bytes, "max_response_bytes")
        self._transport = OwnedTransport(transport)

    async def get_token(self, access_token: str, /) -> Token[ClientT, UserT] | None:  # noqa: PLR0911 - one return per refusal
        """Introspect ``access_token`` and return its token, or ``None`` when it is not active.

        Raises:
            TemporarilyUnavailableError: When the endpoint is unreachable,
                times out or answers 5xx.
            ServerError: When it answers 4xx, or something that is not a JSON object.

        """
        if is_secret_placeholder(access_token):
            return None
        answer = await self._introspect(access_token)
        if not isinstance(answer, dict):
            raise ServerError("token introspection response is not a JSON object")
        data = cast("dict[str, object]", answer)
        if data.get("active") is not True:
            return None
        token_type = data.get("token_type")
        if not isinstance(token_type, str) or token_type.lower() not in _ACCESS_TOKEN_TYPES:
            return None
        expires_at: datetime | None = None
        if "exp" in data:
            if not is_number(data["exp"]):
                return None
            expires_at = expiry_of(cast("float", data["exp"]))
            if expires_at is None:
                return None
        actor = actor_from_claims(data)
        confirmation = confirmation_from_claims(data)
        if actor is MALFORMED or confirmation is MALFORMED:
            return None
        if token_type.lower() == "dpop" and confirmation is None:
            return None
        scope_text = data.get("scope")
        try:
            scope = Scope(scope_text) if isinstance(scope_text, str) and scope_text else None
        except ScopeSyntaxError:
            return None
        if "scope" in data and scope_text is not None and not isinstance(scope_text, str):
            return None
        typed = cast("IntrospectionResponse", data)
        client = cast("ClientT", await resolve(self._get_client(typed)))
        user = (
            None
            if self._get_user is None
            else cast("UserT | None", await resolve(self._get_user(typed)))
        )
        return Token(
            access_token=Secret(access_token),
            access_token_expires_at=expires_at,
            client=client,
            user=user,
            scope=scope,
            claims=cast("Mapping[str, object]", data),
            actor=None if actor is None else cast("ActorClaim", actor),
            confirmation=None if confirmation is None else cast("TokenConfirmation", confirmation),
        )

    async def _introspect(self, access_token: str) -> object:
        request = Request(
            method="POST",
            url=self._endpoint,
            headers=(
                ("content-type", "application/x-www-form-urlencoded"),
                (
                    "authorization",
                    encode_basic_auth(self._client_id, self._client_secret.expose()),
                ),
                ("accept", "application/json"),
            ),
            body=urlencode({"token": access_token}).encode("ascii"),
        )
        return await fetch_json(
            self._transport.get(),
            request,
            label="token introspection",
            timeout=self._timeout,
            max_response_bytes=self._max_response_bytes,
        )

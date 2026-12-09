"""Helpers the external-provider connectors share. Not public API."""

from __future__ import annotations

import asyncio
import enum
from collections.abc import Mapping
from datetime import datetime, timedelta
from types import TracebackType
from typing import Final, Self, cast

from ada_url import URLSearchParams

from udibo.oauth2 import _json
from udibo.oauth2._url import parse_url
from udibo.oauth2.client._checks import authorization_response_issuer_problem
from udibo.oauth2.client._http import sanitize_provider_text
from udibo.oauth2.clock import epoch_seconds, is_jwt_expired
from udibo.oauth2.crypto import timing_safe_equal_string
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.errors import OAuth2Error
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.provider import ExternalAuthorizationUrlInput
from udibo.oauth2.pkce import s256_challenge
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.text import utf8_decode
from udibo.oauth2.transport import (
    AiohttpTransport,
    HttpLimits,
    HttpTransport,
    ResponseTooLargeError,
    TransportTimeoutError,
)

ID_TOKEN_EXPIRY_LEEWAY_SECONDS: Final = int(DEFAULT_ID_TOKEN_CLOCK_TOLERANCE.total_seconds())
"""Clock tolerance on an id_token's ``exp``, ``nbf`` and ``iat``, in seconds."""

PROVIDER_REQUEST_TIMEOUT: Final = 10.0
"""Seconds each request to a provider may take: token, profile, UserInfo, key set."""

MAX_PROVIDER_RESPONSE_BYTES: Final = 64 * 1024
"""The largest provider response a connector reads."""

_PROVIDER_ERROR: Final = ExternalAuthErrorCode.PROVIDER_ERROR


class AzpPolicy(enum.StrEnum):
    """How an id_token's ``azp`` (authorized party) claim is checked.

    - ``CONDITIONAL``: OpenID Connect Core 1.0 section 3.1.3.7. When the
      token has several audiences or an ``azp`` claim, ``azp`` must be this
      client id.
    - ``IGNORE``: skip the check, for a provider that reports another
      authorized party than the client redeeming the code. Google's
      cross-client identity, where another client of the same project asks
      for a token for this client's audience, is the case for it. ``aud`` is
      then the only check binding the token to this registration, so use it
      only when a real provider needs it.
    """

    CONDITIONAL = "conditional"
    IGNORE = "ignore"


def id_token_clock_tolerance(provider: str, tolerance: timedelta) -> float:
    """Return ``tolerance`` in seconds.

    Raises:
        ExternalAuthError: ``CONFIGURATION`` when it is negative.

    """
    if tolerance < timedelta(0):
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.CONFIGURATION,
            f"clock_tolerance must not be negative (got {tolerance}).",
        )
    return tolerance.total_seconds()


def describe_error(error: BaseException) -> str:
    """Describe a caught error for a message, quoting an OAuth 2.0 error's code and message.

    An error a provider reported carries its ``error_description`` as the
    message; one the client raised carries its own reason, so a refused
    discovery document or id_token says why.
    """
    if isinstance(error, OAuth2Error):
        code = sanitize_provider_text(str(error.code))
        description = sanitize_provider_text(error.message)
        return f"{code}: {description}" if description and description != code else code
    if isinstance(error, (TransportTimeoutError, TimeoutError)):
        return "timed out"
    return sanitize_provider_text(str(error) or type(error).__name__)


def quote_provider_value(value: object) -> str:
    """Render a value a provider chose for a message: text as is, anything else as JSON."""
    if isinstance(value, str):
        return sanitize_provider_text(value)
    if value is ABSENT:
        return "undefined"
    try:
        return sanitize_provider_text(_json.dumps(value))
    except (TypeError, ValueError):
        return sanitize_provider_text(repr(value))


def _seconds_text(seconds: float) -> str:
    return str(int(seconds)) if float(seconds).is_integer() else str(seconds)


def strip_trailing_slash(value: str) -> str:
    """Drop one trailing ``/``, so ``https://x/`` and ``https://x`` compare equal."""
    return value.removesuffix("/")


def bearer_get(url: str, access_token: str, *, accept: str, provider: str, source: str) -> Request:
    """A ``GET`` of ``url`` with the provider's access token as a bearer credential.

    Raises:
        ExternalAuthError: ``PROVIDER_ERROR`` when the token cannot be sent
            in a header (control characters or text outside Latin-1).

    """
    try:
        return Request(
            method="GET",
            url=url,
            headers=(("authorization", f"Bearer {access_token}"), ("accept", accept)),
        )
    except ValueError as error:
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"could not send the access token to {source}: the provider issued one that "
            "is not valid in an HTTP header.",
        ) from error


class OwnedTransport:
    """The transport a connector sends with: the one it was given, or one it creates and closes."""

    __slots__ = ("_given", "_owned")

    def __init__(self, transport: HttpTransport | None) -> None:
        """Hold ``transport``, or create a default one on first use."""
        self._given = transport
        self._owned: AiohttpTransport | None = None

    def get(self) -> HttpTransport:
        """Return the transport to send with."""
        if self._given is not None:
            return self._given
        if self._owned is None:
            # The connector's endpoints are configured by the application,
            # so a private-network issuer (an internal SSO) is allowed.
            self._owned = AiohttpTransport(allow_private_network=True)
        return self._owned

    async def aclose(self) -> None:
        """Close the transport this holder created; one it was given stays open."""
        owned, self._owned = self._owned, None
        if owned is not None:
            await owned.aclose()


class ClosingConnector:
    """Mixin giving a connector ``aclose`` and ``async with`` over its transport."""

    __slots__ = ()

    _transport: OwnedTransport

    async def aclose(self) -> None:
        """Close the HTTP transport this connector created; one it was given stays open."""
        await self._transport.aclose()

    async def __aenter__(self) -> Self:
        """Return the connector; leaving the block closes what it owns."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the transport this connector created."""
        await self.aclose()


async def send_to_provider(
    transport: HttpTransport,
    request: Request,
    *,
    provider: str,
    source: str,
    timeout: float | None = None,  # noqa: ASYNC109 - applied around any transport
) -> Response:
    """Send ``request``, turning a failure into an ``ExternalAuthError``.

    ``source`` names the endpoint, such as ``"the Acme profile endpoint"``.
    ``timeout`` is in seconds, :data:`PROVIDER_REQUEST_TIMEOUT` by default.

    Raises:
        ExternalAuthError: ``PROVIDER_ERROR`` when the provider cannot be
            reached in time or its response is larger than the cap.

    """
    if timeout is None:
        timeout = PROVIDER_REQUEST_TIMEOUT
    limits = HttpLimits(timeout=timeout, max_response_bytes=MAX_PROVIDER_RESPONSE_BYTES)
    try:
        async with asyncio.timeout(timeout):
            response = await transport.send(request, limits)
    except ResponseTooLargeError as error:
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"{source} response exceeded {MAX_PROVIDER_RESPONSE_BYTES} bytes — refusing to "
            "parse a response this large.",
        ) from error
    except Exception as error:  # every other failure means unreachable
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"could not reach {source} ({describe_error(error)}). Try again.",
        ) from error
    if len(response.body) > MAX_PROVIDER_RESPONSE_BYTES:
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"{source} response exceeded {MAX_PROVIDER_RESPONSE_BYTES} bytes — refusing to "
            "parse a response this large.",
        )
    return response


def parse_provider_json(response: Response, *, provider: str, source: str) -> object:
    """Parse a provider response body as JSON.

    Raises:
        ExternalAuthError: ``PROVIDER_ERROR`` when it is not valid JSON.

    """
    try:
        return _json.loads(utf8_decode(response.body))
    except (ValueError, RecursionError) as error:
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"{source} returned a response that was not valid JSON ({describe_error(error)}).",
        ) from error


def json_object(value: object) -> dict[str, object] | None:
    """Return ``value`` when it is a JSON object, else ``None``."""
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def error_body_suffix(response: Response) -> str:
    """A bounded one-line ``": <text>"`` for a failed response's body, or ``""``."""
    snippet = sanitize_provider_text(utf8_decode(response.body))
    return f": {snippet}" if snippet else ""


def as_text(value: object) -> str | None:
    """Return ``value`` when it is a string, else ``None``."""
    return value if isinstance(value, str) else None


def assert_authorization_response_issuer(
    *, provider: str, iss: str | None, issuer: str, required: bool
) -> None:
    """Refuse a callback whose ``iss`` is not exactly ``issuer``, or is missing while ``required``.

    Call it before redeeming the code (RFC 9207 section 2.4).

    Raises:
        ExternalAuthError: ``INVALID_CALLBACK`` when the callback is refused.

    """
    problem = authorization_response_issuer_problem(
        [] if iss is None else [iss], [issuer], required=required
    )
    if problem is None:
        return
    raise ExternalAuthError(
        provider,
        ExternalAuthErrorCode.INVALID_CALLBACK,
        f'{problem}. The callback did not come from "{issuer}" — a response from another '
        "provider replayed here, or a provider that does not send the issuer it advertises. "
        "Ask the user to start again.",
    )


def assert_id_token_claims(
    *,
    provider: str,
    claims: Mapping[str, object],
    issuer: str,
    client_id: str,
    now: datetime,
    expected_nonce: str | None = None,
    azp: AzpPolicy = AzpPolicy.CONDITIONAL,
    leeway_seconds: float = ID_TOKEN_EXPIRY_LEEWAY_SECONDS,
) -> None:
    """Check ``iss``, ``aud``, ``azp``, ``exp`` and ``nonce`` (OpenID Connect Core 1.0, 3.1.3.7).

    A missing ``exp`` fails; an ``iat`` or ``nbf`` further ahead than the
    leeway fails; ``nonce`` is checked only when ``expected_nonce`` is given;
    ``acr`` and ``auth_time`` are not checked. The caller establishes the token's provenance first.

    Raises:
        ExternalAuthError: ``NONCE_MISMATCH`` for another nonce,
            ``PROVIDER_ERROR`` for every other rule.

    """
    if claims.get("iss", ABSENT) != issuer:
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f'id_token "iss" is "{quote_provider_value(claims.get("iss", ABSENT))}" but the '
            f'expected issuer is "{issuer}" — the token was issued by a different provider, or '
            "the configured issuer points at a proxy or the wrong tenant.",
        )
    aud: object = claims.get("aud", ABSENT)
    aud_text = quote_provider_value(aud)
    audiences = cast("list[object]", aud) if isinstance(aud, list) else None
    if not (aud == client_id or (audiences is not None and client_id in audiences)):
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f'id_token "aud" ({aud_text}) does not include client_id '
            f'"{client_id}" — the token was issued to a different client registration.',
        )
    audience_count = len(audiences) if audiences is not None else 1
    authorized_party = claims.get("azp", ABSENT)
    if (
        AzpPolicy(azp) is AzpPolicy.CONDITIONAL
        and (audience_count > 1 or authorized_party is not ABSENT)
        and authorized_party != client_id
    ):
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f'id_token "azp" ({quote_provider_value(authorized_party)}) is not this client_id '
            f'"{client_id}" — the token\'s authorized party is a different client (OpenID '
            "Connect Core §3.1.3.7).",
        )
    exp = claims.get("exp", ABSENT)
    if is_jwt_expired(exp, now, skew_seconds=leeway_seconds):
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f'id_token is expired or has no "exp" claim (exp={quote_provider_value(exp)}) — '
            "reject per OpenID Connect Core §3.1.3.7. Ask the user to start again.",
        )
    now_seconds = epoch_seconds(now)
    for name in ("iat", "nbf"):
        value = claims.get(name, ABSENT)
        if value is not ABSENT and not (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and value <= now_seconds + leeway_seconds
        ):
            raise ExternalAuthError(
                provider,
                _PROVIDER_ERROR,
                f'id_token "{name}" ({quote_provider_value(value)}) is not a time at or before now '
                f"plus {_seconds_text(leeway_seconds)}s of clock tolerance — the provider's clock "
                "is wrong, or the token is not valid yet.",
            )
    nonce = claims.get("nonce", ABSENT)
    if expected_nonce is not None and not (
        isinstance(nonce, str) and timing_safe_equal_string(nonce, expected_nonce)
    ):
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.NONCE_MISMATCH,
            'id_token "nonce" does not match this sign-in attempt — possible token replay or a '
            "mixed-up callback. Ask the user to start again.",
        )


def with_query(endpoint: str, params: list[tuple[str, str]]) -> str:
    """Return ``endpoint`` with each ``(name, value)`` set in its query, later pairs winning.

    Raises:
        ValueError: When ``endpoint`` is not an absolute URL.

    """
    url = parse_url(endpoint)
    if url is None:
        raise ValueError(f"{endpoint!r} is not an absolute URL")
    query = URLSearchParams(url.search)
    for name, value in params:
        query.set(name, value)
    url.search = str(query)
    return url.href


def authorization_params(
    request: ExternalAuthorizationUrlInput, *, client_id: str, scope: str
) -> list[tuple[str, str]]:
    """The protocol parameters an authorization URL carries, in TypeScript's order."""
    params = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", request.redirect_uri),
        ("scope", scope),
        ("state", request.state),
    ]
    if request.nonce:
        params.append(("nonce", request.nonce))
    if request.code_verifier:
        params.append(("code_challenge", s256_challenge(request.code_verifier)))
        params.append(("code_challenge_method", "S256"))
    if request.prompt:
        params.append(("prompt", request.prompt))
    return params

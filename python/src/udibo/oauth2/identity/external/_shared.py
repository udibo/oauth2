"""Helpers the external-provider connectors share. Not public API."""

from __future__ import annotations

import asyncio
import enum
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from types import TracebackType
from typing import Final, Self, cast
from urllib.parse import quote

from ada_url import URLSearchParams

from udibo.oauth2 import _json
from udibo.oauth2._id_token_claims import id_token_claims_problem
from udibo.oauth2._url import parse_url
from udibo.oauth2.basic_auth import try_parse_basic_auth
from udibo.oauth2.client._checks import authorization_response_issuer_problem
from udibo.oauth2.client._http import sanitize_provider_text
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
from udibo.oauth2.errors import OAuth2Error
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.identity.external.provider import ExternalAuthorizationUrlInput
from udibo.oauth2.pkce import s256_challenge
from udibo.oauth2.text import form_url_encode, utf8_decode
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


_MIN_REDACTED_LENGTH: Final = 8
"""Shorter values are left alone: replacing them would garble the message."""

_REDACTED: Final = "[REDACTED]"


def _spellings(credential: str) -> tuple[str, ...]:
    """Return the ways a provider may write back a credential it received."""
    form = form_url_encode(credential)
    percent = quote(credential, safe="!'()*~")
    python_repr = credential.replace("\\", "\\\\")
    return (
        credential,
        form,
        percent,
        *(
            re.sub(r"%[0-9A-F]{2}", lambda escape: escape[0].lower(), encoded)
            for encoded in (form, percent)
        ),
        credential.replace("/", "\\/"),
        python_repr,
        python_repr.replace("'", "\\'"),
    )


class SentCredentials:
    """The credentials one request carried, kept out of errors that quote the provider's answer."""

    __slots__ = ("_values",)

    def __init__(self, *credentials: str | None, authorization: str | None = None) -> None:
        """Hold ``credentials``, a ``Basic`` header's payload and the secret inside it."""
        basic = try_parse_basic_auth(authorization)
        values = [
            authorization.removeprefix("Basic ") if authorization is not None else None,
            basic.secret.expose() if basic is not None else None,
            *credentials,
        ]
        self._values = tuple(
            spelling
            for value in values
            if value is not None and len(value) >= _MIN_REDACTED_LENGTH
            for spelling in _spellings(value)
        )

    def redact(self, text: str) -> str:
        """Replace each credential in ``text``, plain or encoded.

        One the length cap cut short at the end of ``text`` is replaced too.
        """
        for value in self._values:
            text = text.replace(value, _REDACTED)
        cut = max(
            (
                length
                for value in self._values
                for length in range(_MIN_REDACTED_LENGTH, min(len(value), len(text) + 1))
                if text.endswith(value[:length])
            ),
            default=0,
        )
        return text[:-cut] + _REDACTED if cut else text

    def quoted_in(self, error: BaseException) -> bool:
        """Whether ``error``, or one that caused it, quotes a credential.

        Such an error is unfit to chain.
        """
        current: BaseException | None = error
        while current is not None:
            texts = [str(current), repr(current.args), repr(vars(current))]
            if isinstance(current, OAuth2Error):
                texts += [str(current.code), current.message, current.error_uri or ""]
            if any(self.redact(text) != text for text in texts):
                return True
            current = current.__cause__ or current.__context__
        return False


NO_CREDENTIALS: Final = SentCredentials()


def describe_error(error: BaseException, sent: SentCredentials = NO_CREDENTIALS) -> str:
    """Describe a caught error for a message, quoting an OAuth 2.0 error's code and message.

    An error a provider reported carries its ``error_description`` as the
    message; one the client raised carries its own reason, so a refused
    discovery document or id_token says why. The credentials in ``sent`` are
    replaced.
    """
    if isinstance(error, OAuth2Error):
        code = sanitize_provider_text(sent.redact(str(error.code)))
        description = sanitize_provider_text(sent.redact(error.message))
        return f"{code}: {description}" if description and description != code else code
    if isinstance(error, (TransportTimeoutError, TimeoutError)):
        return "timed out"
    return sanitize_provider_text(sent.redact(str(error)) or type(error).__name__)


_LOOPBACK_PREFIX: Final = re.compile(
    r"http://(localhost|127\.0\.0\.1|\[::1\])([:/?]|\Z)", re.IGNORECASE
)
_LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "[::1]"})


def is_provider_url(value: str) -> bool:
    """Whether ``value`` may be a provider endpoint, issuer or callback URI.

    An absolute ``https`` URL, or plain ``http`` only when the host is
    written exactly ``localhost``, ``127.0.0.1`` or ``[::1]`` (any letter
    case, any port), for development. A URL with user information, a
    fragment or a backslash is refused, so every language reads the same
    host from it.
    """
    if "#" in value or "\\" in value:
        return False
    url = parse_url(value)
    if url is None or url.username or url.password or not url.hostname:
        return False
    if url.protocol == "https:":
        return True
    return (
        url.protocol == "http:"
        and _LOOPBACK_PREFIX.match(value) is not None
        and url.hostname in _LOOPBACK_HOSTS
    )


_LOCALHOST_SUBDOMAIN: Final = re.compile(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+localhost")
_LOCALHOST_SUBDOMAIN_PREFIX: Final = re.compile(
    r"http://([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+localhost([:/?]|\Z)", re.IGNORECASE
)


def is_callback_url(value: str) -> bool:
    """Whether ``value`` may be the callback URI of an external sign-in.

    Any URL :func:`is_provider_url` accepts, or plain ``http`` on a subdomain
    of ``localhost`` written as dot-separated letters, digits and hyphens
    (such as ``http://tenant.localhost:8000/callback``), for development,
    since browsers resolve every ``*.localhost`` name to loopback.
    """
    if is_provider_url(value):
        return True
    if "#" in value or "\\" in value:
        return False
    url = parse_url(value)
    return (
        url is not None
        and url.protocol == "http:"
        and not url.username
        and not url.password
        and _LOCALHOST_SUBDOMAIN_PREFIX.match(value) is not None
        and _LOCALHOST_SUBDOMAIN.fullmatch(url.hostname) is not None
    )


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
    sent: SentCredentials = NO_CREDENTIALS,
) -> Response:
    """Send ``request``, turning a failure into an ``ExternalAuthError``.

    ``source`` names the endpoint, such as ``"the Acme profile endpoint"``, and
    ``sent`` holds the credentials ``request`` carries, kept out of the error.

    Raises:
        ExternalAuthError: ``PROVIDER_ERROR`` when the provider cannot be
            reached in time or its response is larger than the cap.

    """
    limits = HttpLimits(
        timeout=timedelta(seconds=PROVIDER_REQUEST_TIMEOUT),
        max_response_bytes=MAX_PROVIDER_RESPONSE_BYTES,
    )
    try:
        async with asyncio.timeout(PROVIDER_REQUEST_TIMEOUT):
            response = await transport.send(request, limits)
    except ResponseTooLargeError as error:
        raise ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"{source} response exceeded {MAX_PROVIDER_RESPONSE_BYTES} bytes — refusing to "
            "parse a response this large.",
        ) from error
    except Exception as error:  # every other failure means unreachable
        failure = ExternalAuthError(
            provider,
            _PROVIDER_ERROR,
            f"could not reach {source} ({describe_error(error, sent)}). Try again.",
        )
        if not sent.quoted_in(error):
            raise failure from error
    else:
        return _within_cap(response, provider=provider, source=source)
    # Raised outside the handler, which would chain the error that quotes a credential.
    raise failure


def _within_cap(response: Response, *, provider: str, source: str) -> Response:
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

    The error has no cause: a ``JSONDecodeError`` holds the whole body, which
    may echo a credential.

    Raises:
        ExternalAuthError: ``PROVIDER_ERROR`` when it is not valid JSON.

    """
    try:
        return _json.loads(utf8_decode(response.body))
    except (ValueError, RecursionError) as error:
        reason = describe_error(error)
    raise ExternalAuthError(
        provider,
        _PROVIDER_ERROR,
        f"{source} returned a response that was not valid JSON ({reason}).",
    )


def json_object(value: object) -> dict[str, object] | None:
    """Return ``value`` when it is a JSON object, else ``None``."""
    return cast("dict[str, object]", value) if isinstance(value, dict) else None


def error_body_suffix(response: Response, sent: SentCredentials) -> str:
    """A bounded one-line ``": <text>"`` for a failed response's body, or ``""``."""
    snippet = sanitize_provider_text(sent.redact(utf8_decode(response.body)))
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
    """Apply the shared ID token claim rules (OpenID Connect Core 1.0, 3.1.3.7).

    A missing ``exp`` or ``iat`` fails; an ``iat`` or ``nbf`` further ahead
    than the leeway fails; ``nonce`` is checked only when ``expected_nonce``
    is given; ``acr`` and ``auth_time`` are not checked. The caller
    establishes the token's provenance first.

    Raises:
        ExternalAuthError: ``NONCE_MISMATCH`` for another nonce,
            ``PROVIDER_ERROR`` for every other rule.

    """
    problem = id_token_claims_problem(
        claims,
        issuers=[issuer],
        client_id=client_id,
        leeway_seconds=leeway_seconds,
        now=now,
        expected_nonce=expected_nonce,
        azp="ignore" if AzpPolicy(azp) is AzpPolicy.IGNORE else "conditional",
    )
    if problem is not None:
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.NONCE_MISMATCH
            if problem.code == "nonce_mismatch"
            else _PROVIDER_ERROR,
            problem.message,
        )


def assert_client_auth_method(provider: str, method: object, *, has_secret: bool) -> None:
    """Refuse a ``token_endpoint_auth_method`` the connector cannot send.

    Raises:
        ExternalAuthError: ``CONFIGURATION`` for an unknown method, or one
            named without a client secret.

    """
    if method not in ("client_secret_basic", "client_secret_post"):
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.CONFIGURATION,
            'token_endpoint_auth_method must be "client_secret_basic" or "client_secret_post".',
        )
    if not has_secret:
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.CONFIGURATION,
            "token_endpoint_auth_method needs a client_secret: a public client sends only its "
            "client_id.",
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
        params.append(("code_challenge", s256_challenge(request.code_verifier.expose())))
        params.append(("code_challenge_method", "S256"))
    if request.prompt:
        params.append(("prompt", request.prompt))
    return params

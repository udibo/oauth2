"""Requests the client sends to an authorization server, and reading their answers.

Every failure becomes an OAuth 2.0 error with the upstream mark: an
unreachable or slow server is ``temporarily_unavailable``, and a response the
client refuses (a redirect, a body too large or not a JSON object) is
``server_error``. An error the server reported keeps its code.
"""

from __future__ import annotations

import asyncio
import re
from datetime import timedelta
from typing import TYPE_CHECKING, Final, TypeVar

from udibo.oauth2 import _json
from udibo.oauth2.errors import (
    OAuth2Error,
    ServerError,
    TemporarilyUnavailableError,
    _mark_upstream,  # pyright: ignore[reportPrivateUsage]
)
from udibo.oauth2.text import trim_text, utf8_decode
from udibo.oauth2.transport import (
    HttpLimits,
    HttpTransport,
    RequestRefusedError,
    ResponseTooLargeError,
    TransportTimeoutError,
)

if TYPE_CHECKING:
    from udibo.oauth2.http import Request, Response

MAX_RESPONSE_BYTES: Final = 64 * 1024
"""The largest authorization server response the client reads."""

REQUEST_TIMEOUT: Final = 10.0
"""Seconds an authorization server request may take by default."""

PROVIDER_TEXT_MAX_LENGTH: Final = 200

_CONTROL: Final = re.compile("[\x00-\x1f\x7f-\x9f]+")
_SURROGATE: Final = re.compile("[\ud800-\udfff]")
_SCANNED_CODE: Final = re.compile(r'"error"\s*:\s*"([a-z_]{1,64})"')

_E = TypeVar("_E", bound=BaseException)


def upstream(error: _E) -> _E:
    """Mark ``error`` as describing an upstream exchange and return it."""
    _mark_upstream(error)
    return error


def sanitize_provider_text(value: str) -> str:
    """Flatten control characters, trim, cap at 200 characters and drop lone surrogates."""
    flattened = trim_text(_CONTROL.sub(" ", value))
    return _SURROGATE.sub("�", flattened[:PROVIDER_TEXT_MAX_LENGTH])


def describe_error(error: BaseException) -> str:
    """Describe a transport failure for an error message."""
    if isinstance(error, (TransportTimeoutError, TimeoutError)):
        return "timed out"
    return sanitize_provider_text(str(error) or type(error).__name__)


async def send(
    transport: HttpTransport,
    request: Request,
    what: str,
    *,
    timeout: float,  # noqa: ASYNC109 - the deadline is applied here, around any transport
    max_response_bytes: int = MAX_RESPONSE_BYTES,
) -> Response:
    """Send ``request``, mapping transport failures to OAuth 2.0 errors.

    ``timeout`` bounds the whole exchange even for a transport that applies
    no deadline of its own.
    """
    limits = HttpLimits(timeout=timedelta(seconds=timeout), max_response_bytes=max_response_bytes)
    try:
        async with asyncio.timeout(timeout):
            return await transport.send(request, limits)
    except ResponseTooLargeError as error:
        raise upstream(
            ServerError(
                f"the {what} response exceeded {max_response_bytes} bytes — refusing to "
                "parse a response this large",
                cause=error,
            )
        ) from error
    except RequestRefusedError as error:
        raise upstream(
            ServerError(
                f"the request to the {what} was refused ({describe_error(error)})", cause=error
            )
        ) from error
    except Exception as error:  # every other failure means unreachable
        raise upstream(
            TemporarilyUnavailableError(
                f"could not reach the {what} ({describe_error(error)})", cause=error
            )
        ) from error


async def send_guarded(
    transport: HttpTransport,
    request: Request,
    what: str,
    *,
    timeout: float,  # noqa: ASYNC109 - passed to send, which applies it
) -> Response:
    """Send ``request`` and refuse a redirect, which would carry its credentials elsewhere."""
    response = await send(transport, request, what, timeout=timeout)
    if 300 <= response.status < 400:
        raise upstream(
            ServerError(
                f"the {what} answered with a redirect (HTTP {response.status}), which this "
                "client refuses to follow — replaying the request to another host would leak "
                "the credentials it carries"
            )
        )
    return response


def receive_json(response: Response, what: str) -> dict[str, object]:
    """Return a 2xx response's JSON object, or raise the error it reports."""
    if not response.ok:
        raise error_from_response(response, what)
    if len(response.body) > MAX_RESPONSE_BYTES:
        raise upstream(
            ServerError(
                f"the {what} response exceeded {MAX_RESPONSE_BYTES} bytes — refusing to parse "
                "a response this large"
            )
        )
    try:
        parsed = _json.loads(utf8_decode(response.body))
    except (ValueError, RecursionError) as error:
        raise upstream(
            ServerError(
                f"the {what} returned {_describe_media_type(response)} that was not valid "
                f"JSON ({sanitize_provider_text(str(error))})",
                cause=error,
            )
        ) from error
    if not isinstance(parsed, dict):
        raise upstream(
            ServerError(
                f"the {what} returned {_describe_json_value(parsed)} where a JSON object was "
                "required"
            )
        )
    return parsed  # pyright: ignore[reportUnknownVariableType]


def error_from_response(response: Response, what: str) -> OAuth2Error:
    """Build the error a non-2xx response reports, or ``server_error`` naming its status."""
    text = utf8_decode(response.body[:MAX_RESPONSE_BYTES])
    try:
        parsed: object = _json.loads(text)
    except (ValueError, RecursionError):
        parsed = None
    reported = _reported_error(parsed) or _scan_error_code(text)
    if reported is not None:
        return _build_error(reported, response.status)
    return upstream(
        ServerError(
            f"{what}: HTTP {response.status}",
            status=response.status if response.status >= 400 else None,
        )
    )


def assert_token_response(body: dict[str, object], what: str) -> None:
    """Refuse a success body that reports an error or is not a token response.

    It must carry a non-empty ``access_token``, and its members must have the
    shapes of RFC 6749 section 5.1: ``scope`` a string, ``refresh_token`` a
    non-empty string and ``expires_in`` a non-negative integer when present.
    The caller verifies any ``id_token``.
    """
    assert_field(body, "access_token", what)
    kind = body.get("token_type")
    if "token_type" in body and (
        not isinstance(kind, str) or not kind.isascii() or kind.lower() not in ("bearer", "dpop")
    ):
        raise upstream(ServerError(f'the {what} returned an invalid "token_type"'))
    refresh = body.get("refresh_token")
    expires_in = body.get("expires_in")
    for field, invalid in (
        (
            "refresh_token",
            "refresh_token" in body and (not isinstance(refresh, str) or not refresh),
        ),
        ("scope", "scope" in body and not isinstance(body["scope"], str)),
        (
            "expires_in",
            "expires_in" in body
            and (isinstance(expires_in, bool) or not isinstance(expires_in, int) or expires_in < 0),
        ),
    ):
        if invalid:
            raise upstream(ServerError(f'the {what} returned an invalid "{field}"'))


def assert_field(body: dict[str, object], field: str, what: str) -> None:
    """Refuse a success body that reports an error or lacks a non-empty string ``field``."""
    reported = _reported_error(body)
    if reported is not None:
        raise _build_error(reported, None)
    value = body.get(field)
    if not isinstance(value, str) or not value:
        raise upstream(ServerError(f'the {what} returned a success response with no "{field}"'))


def build_reported_error(
    error: str, description: str | None, uri: str | None, status: int | None = None
) -> OAuth2Error:
    """Build the upstream error for a code, description and URI a server sent."""
    return _build_error(
        (
            sanitize_provider_text(error),
            None if description is None else sanitize_provider_text(description),
            None if uri is None else sanitize_provider_text(uri),
        ),
        status,
    )


_Reported = tuple[str, str | None, str | None]


def _reported_error(value: object) -> _Reported | None:
    if not isinstance(value, dict):
        return None
    error = value.get("error")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    if not isinstance(error, str) or not error:
        return None
    description = value.get("error_description")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    uri = value.get("error_uri")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    return (
        sanitize_provider_text(error),
        sanitize_provider_text(description) if isinstance(description, str) else None,
        sanitize_provider_text(uri) if isinstance(uri, str) else None,
    )


def _scan_error_code(text: str) -> _Reported | None:
    match = _SCANNED_CODE.search(text)
    return None if match is None else (match.group(1), None, None)


def _build_error(reported: _Reported, status: int | None) -> OAuth2Error:
    code, description, uri = reported
    if not code:
        code = "server_error"
    return upstream(
        OAuth2Error(
            description if description is not None else code,
            code=code,
            status=status if status is not None and status >= 400 else None,
            detail=description,
            error_uri=uri or None,
        )
    )


def _describe_json_value(value: object) -> str:
    if value is None:
        return "JSON null"
    if isinstance(value, list):
        return "a JSON array"
    if isinstance(value, bool):
        return "a JSON boolean"
    if isinstance(value, (int, float)):
        return "a JSON number"
    return "a JSON string"


def _describe_media_type(response: Response) -> str:
    media_type = sanitize_provider_text((response.header("content-type") or "").split(";")[0])
    return f'a "{media_type}" response' if media_type else "a response"

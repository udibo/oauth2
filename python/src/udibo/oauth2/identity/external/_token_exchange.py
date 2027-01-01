"""The ``authorization_code`` exchange the plain OAuth 2.0 connectors post. Not public API.

GitHub, the generic OAuth 2.0 connector (and its Discord preset) and Apple
post through here; the OIDC connector exchanges through ``DirectClient``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ada_url import URLSearchParams

from udibo.oauth2 import _json
from udibo.oauth2.client._http import sanitize_provider_text
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity.external._shared import (
    SentCredentials,
    describe_error,
    error_body_suffix,
    json_object,
    send_to_provider,
)
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.text import utf8_decode, utf8_encode
from udibo.oauth2.transport import HttpTransport


@dataclass(frozen=True, slots=True)
class TokenExchangeResult:
    """A token response that passed every step of :func:`run_token_exchange`."""

    value: Secret
    raw: dict[str, object] = field(repr=False)


@dataclass(frozen=True, slots=True)
class _Reported:
    code: str
    description: str
    uri: str


def _reported(value: object, sent: SentCredentials) -> _Reported | None:
    body = json_object(value)
    if body is None:
        return None
    code_value = body.get("error")
    code = sanitize_provider_text(sent.redact(code_value if isinstance(code_value, str) else ""))
    if not code:
        return None
    description_value = body.get("error_description")
    description = sanitize_provider_text(
        sent.redact(description_value if isinstance(description_value, str) else "")
    )
    uri_value = body.get("error_uri")
    uri = sanitize_provider_text(sent.redact(uri_value if isinstance(uri_value, str) else ""))
    return _Reported(
        code=code,
        description=f" ({description})" if description else "",
        uri=f" [{uri}]" if uri else "",
    )


def _parsed_or_none(response: Response) -> object:
    try:
        return _json.loads(utf8_decode(response.body))
    except (ValueError, RecursionError):
        return None


def _describe_json(value: object) -> str:
    if value is None:
        return "JSON null"
    if isinstance(value, list):
        return "a JSON array"
    if isinstance(value, bool):
        return "a JSON boolean"
    if isinstance(value, (int, float)):
        return "a JSON number"
    return "a JSON string"


def _media_type(response: Response) -> str:
    content_type = sanitize_provider_text((response.header("content-type") or "").split(";")[0])
    return f'a "{content_type}" response' if content_type else "a response"


async def run_token_exchange(
    *,
    transport: HttpTransport,
    provider: str,
    display_name: str,
    endpoint: str,
    body: URLSearchParams,
    required_field: str,
    http_error_hint: str,
    token_error_hint: Callable[[str | None], str],
    authorization: str | None = None,
) -> TokenExchangeResult:
    """Post the code and return a token response object carrying ``required_field``.

    ``authorization`` is the header of a client that authenticates there
    rather than in ``body``. A redirect is refused rather than followed, so
    the client credentials never reach another host, and an error that quotes
    the provider leaves out the credentials this request carried.

    Raises:
        ExternalAuthError: ``PROVIDER_ERROR`` for every failure.

    """

    def fail(message: str) -> ExternalAuthError:
        return ExternalAuthError(provider, ExternalAuthErrorCode.PROVIDER_ERROR, message)

    headers = [
        ("accept", "application/json"),
        ("content-type", "application/x-www-form-urlencoded"),
    ]
    if authorization is not None:
        headers.append(("authorization", authorization))
    sent = SentCredentials(
        *(body.get(name) for name in ("client_secret", "code", "code_verifier")),
        authorization=authorization,
    )
    request = Request(
        method="POST",
        url=endpoint,
        headers=tuple(headers),
        body=utf8_encode(str(body)),
    )
    response = await send_to_provider(
        transport,
        request,
        provider=provider,
        source=f"the {display_name} token endpoint",
        sent=sent,
    )
    if 300 <= response.status < 400:
        raise fail(
            f"token endpoint answered with a redirect (HTTP {response.status}), which this "
            "exchange refuses to follow — replaying the client credentials to another host "
            f"would leak them. Point the connector at the {display_name} token endpoint directly."
        )
    if not response.ok:
        reported = _reported(_parsed_or_none(response), sent)
        if reported is not None:
            raise fail(
                f'token endpoint responded with HTTP {response.status}: "{reported.code}"'
                f"{reported.description}{reported.uri}. {token_error_hint(reported.code)} "
                f"{http_error_hint}"
            )
        raise fail(
            f"token endpoint responded with HTTP {response.status}"
            f"{error_body_suffix(response, sent)}. {http_error_hint}"
        )
    reason = None
    parsed: object = None
    try:
        parsed = _json.loads(utf8_decode(response.body))
    except (ValueError, RecursionError) as error:
        reason = describe_error(error)
    if reason is not None:
        # Raised outside the handler: a JSONDecodeError holds the whole body.
        raise fail(
            f"the {display_name} token endpoint returned {_media_type(response)} that was not "
            f"valid JSON ({reason})."
        )
    token_response = json_object(parsed)
    if token_response is None:
        raise fail(
            f"the {display_name} token endpoint returned {_describe_json(parsed)} where a JSON "
            "object was required."
        )
    reported = _reported(token_response, sent)
    value = token_response.get(required_field)
    if (
        reported is not None
        or not isinstance(value, str)
        or not value
        or is_secret_placeholder(value)
    ):
        code = reported.code if reported is not None else f"missing {required_field}"
        description = reported.description if reported is not None else ""
        uri = reported.uri if reported is not None else ""
        raise fail(
            f'token exchange failed: "{code}"{description}{uri}. '
            f"{token_error_hint(None if reported is None else reported.code)}"
        )
    return TokenExchangeResult(Secret(value), token_response)

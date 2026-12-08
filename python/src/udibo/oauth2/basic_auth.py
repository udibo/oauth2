"""HTTP Basic client credentials (RFC 6749 section 2.3.1, rule ``basic-credentials``).

>>> from udibo.oauth2 import encode_basic_auth, parse_basic_auth
>>> header = encode_basic_auth("my client", "p+ss word")
>>> header
'Basic bXkrY2xpZW50OnAlMkJzcyt3b3Jk'
>>> parse_basic_auth(header)
BasicAuth(name='my client', secret=Secret([REDACTED]))
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Final

from udibo.oauth2.errors import InvalidClientError
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.text import forgiving_base64_decode, form_url_decode_strict, form_url_encode

__all__ = ["BasicAuth", "encode_basic_auth", "parse_basic_auth", "try_parse_basic_auth"]

_CREDENTIALS: Final = re.compile(r" *[Bb][Aa][Ss][Ii][Cc] +([A-Za-z0-9+/]+=*) *")
_NAME_PASS: Final = re.compile(r"([^:]+):([^\n\r]*)", re.DOTALL)


@dataclass(frozen=True, slots=True, eq=False)
class BasicAuth:
    """A client id and secret read from an ``Authorization: Basic`` header."""

    name: str
    """The client id."""
    secret: Secret
    """The client secret, possibly empty. Never the placeholder ``[REDACTED]``."""


def _parse(authorization: str | None) -> BasicAuth | str:
    if not authorization:
        return "authorization header required"
    match = _CREDENTIALS.fullmatch(authorization)
    if match is None:
        return "unsupported authorization header"
    decoded = forgiving_base64_decode(match.group(1))
    if decoded is None:
        return "authorization header is not correctly encoded"
    pair = _NAME_PASS.fullmatch(decoded.decode("latin-1"))
    if pair is None:
        return "authorization header is malformed"
    secret = form_url_decode_strict(pair.group(2))
    if is_secret_placeholder(secret):
        return "authorization header is malformed"
    return BasicAuth(form_url_decode_strict(pair.group(1)), Secret(secret))


def parse_basic_auth(authorization: str | None) -> BasicAuth:
    """Read client credentials from an ``Authorization`` header value.

    Each part is form-url-decoded as a whole, and kept exactly as received if
    any escape in it is invalid, so a client that sends such characters
    un-encoded still authenticates.

    Raises:
        InvalidClientError: For a missing header, another scheme, base64 that
            is not forgiving-base64, no colon, an empty client id, a line
            break in the secret, or a secret that is the placeholder
            ``[REDACTED]``.

    """
    parsed = _parse(authorization)
    if isinstance(parsed, str):
        raise InvalidClientError(parsed)
    return parsed


def try_parse_basic_auth(authorization: str | None) -> BasicAuth | None:
    """Non-raising :func:`parse_basic_auth`: ``None`` wherever that would raise."""
    parsed = _parse(authorization)
    return None if isinstance(parsed, str) else parsed


def encode_basic_auth(client_id: str, client_secret: str) -> str:
    """Build the ``Authorization`` header value for client credentials.

    Raises:
        UnicodeEncodeError: When either value holds a lone surrogate, which
            cannot be encoded (TypeScript's ``encodeURIComponent`` throws too).

    """
    raw = f"{form_url_encode(client_id)}:{form_url_encode(client_secret)}"
    return "Basic " + base64.b64encode(raw.encode("ascii")).decode("ascii")

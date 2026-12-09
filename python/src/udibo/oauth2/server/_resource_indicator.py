"""Single resource indicator syntax (RFC 8707) for opted-in resource-bound issuance.

Everything except a bracketed host is checked as RFC 3986 syntax by pattern,
not by a URL library, so the value is kept exactly as spelled. A bracketed
host is an IPv6 literal as the WHATWG URL parser reads it, or an IPvFuture
literal checked by syntax alone. The patterns spell out both letter cases
instead of using ``re.IGNORECASE``, which would also match non-ASCII letters
such as the Kelvin sign.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from typing import Any, Final

from udibo.oauth2._url import parse_url
from udibo.oauth2.errors import InvalidGrantError, InvalidTargetError, ServerError
from udibo.oauth2.models import RefreshToken, Token
from udibo.oauth2.server.services import TokenStore, TokenTypeHint

_LOGGER: Final = logging.getLogger("udibo.oauth2.server")

_PATH: Final = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/-]|%[A-Fa-f0-9]{2})*")
_QUERY: Final = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[A-Fa-f0-9]{2})*")
_USER_INFO: Final = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=:-]|%[A-Fa-f0-9]{2})*")
_REG_NAME: Final = re.compile(r"(?:[A-Za-z0-9._~!$&'()*+,;=-]|%[A-Fa-f0-9]{2})*")
_IP_FUTURE: Final = re.compile(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+")
_LITERAL_PORT: Final = re.compile(r"(?::[0-9]*)?")
_PORT: Final = re.compile(r"[0-9]*")
_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:([^?#]*)(?:\?([^#]*))?")


def _valid_authority(authority: str) -> bool:  # noqa: PLR0911 - mirrors the TypeScript steps
    at = authority.find("@")
    if at != authority.rfind("@"):
        return False
    if at != -1 and not _USER_INFO.fullmatch(authority[:at]):
        return False
    host_port = authority[at + 1 :]
    if host_port.startswith("["):
        end = host_port.find("]")
        if end == -1 or not _LITERAL_PORT.fullmatch(host_port[end + 1 :]):
            return False
        literal = host_port[1:end]
        if _IP_FUTURE.fullmatch(literal):
            return True
        # The URL parser strips tab, LF and CR before parsing; refuse them here.
        if any(char in literal for char in "\t\n\r"):
            return False
        # The parser validates the IPv6 literal; no lookup or request occurs.
        url = parse_url(f"http://[{literal}]")
        return url is not None and url.hostname.startswith("[")
    colon = host_port.rfind(":")
    if colon == -1:
        return _REG_NAME.fullmatch(host_port) is not None
    return (
        _REG_NAME.fullmatch(host_port[:colon]) is not None
        and _PORT.fullmatch(host_port[colon + 1 :]) is not None
    )


def is_resource_indicator(value: str) -> bool:
    """Whether ``value`` is one absolute URI without a fragment, by RFC 3986 syntax."""
    uri = _ABSOLUTE_URI.fullmatch(value)
    if uri is None:
        return False
    query = uri.group(2)
    if query is not None and not _QUERY.fullmatch(query):
        return False
    path = uri.group(1)
    if path.startswith("//"):
        slash = path.find("/", 2)
        authority = path[2:] if slash == -1 else path[2:slash]
        if not _valid_authority(authority):
            return False
        path = "" if slash == -1 else path[slash:]
    return _PATH.fullmatch(path) is not None


def resource_indicator_of(values: Sequence[object]) -> str | None:
    """Read zero or one ``resource`` parameter value, preserving its exact spelling.

    Multiple values, including equal repeats, are refused. Call only after
    opting into the single-resource policy.

    Raises:
        InvalidTargetError: For an empty, repeated, non-string or malformed value.

    """
    if not values:
        return None
    resource = values[0]
    if len(values) != 1 or not isinstance(resource, str) or not is_resource_indicator(resource):
        raise InvalidTargetError("invalid resource")
    return resource


async def assert_stored_resource(
    token_service: TokenStore[Any, Any], saved: Token[Any, Any], resource: str | None
) -> None:
    """Check the store kept ``resource`` on ``saved`` and its read-back, or revoke it.

    Raises:
        InvalidGrantError: When the token is already gone.
        ServerError: When the store changed or dropped the resource.

    """
    stored = await _stored_resource(token_service, saved, resource)
    if stored == "kept":
        return
    try:
        await token_service.revoke(saved.access_token.expose(), TokenTypeHint.ACCESS_TOKEN)
    except Exception:
        _LOGGER.exception("could not revoke a token refused at its resource read-back")
    if stored == "gone":
        raise InvalidGrantError("grant was revoked")
    raise ServerError("token storage did not preserve resource")


async def _stored_resource(  # noqa: PLR0911
    token_service: TokenStore[Any, Any], saved: Token[Any, Any], resource: str | None
) -> str:
    if saved.resource != resource:
        return "changed"
    if resource is None:
        return "kept"
    access = await token_service.get_token(saved.access_token.expose())
    if access is None:
        return "gone"
    if access.resource != resource:
        return "changed"
    if not isinstance(saved, RefreshToken):
        return "kept"
    refresh = await token_service.get_refresh_token(saved.refresh_token.expose())
    if refresh is None:
        return "gone"
    return "kept" if refresh.resource == resource else "changed"

"""Read a request's URL and headers from a WSGI environ (PEP 3333).

Shared by the Django (under WSGI) and Flask adapters. The fail-closed rules
match ``request_from_asgi``: a non-http(s) scheme, an invalid ``Host``, a
target that is not an origin-form path, or a URL with userinfo is refused.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final
from urllib.parse import quote

from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import (
    _HOST,  # pyright: ignore[reportPrivateUsage]
    _SAFE_PATH,  # pyright: ignore[reportPrivateUsage]
    MalformedRequestError,
)

_BODY_HEADERS: Final = {"CONTENT_TYPE": "content-type", "CONTENT_LENGTH": "content-length"}


def _host(environ: Mapping[str, Any], scheme: str) -> str:
    host = environ.get("HTTP_HOST")
    if not host:
        name = str(environ.get("SERVER_NAME", "localhost"))
        port = str(environ.get("SERVER_PORT", ""))
        default = "443" if scheme == "https" else "80"
        host = name if port in {"", default} else f"{name}:{port}"
    host = str(host)
    if _HOST.fullmatch(host) is None:
        raise MalformedRequestError(f"{host!r} is not a valid Host")
    return host


def target_from_environ(environ: Mapping[str, Any]) -> str:
    """The origin-form request target (path and query), as sent where the server kept it.

    Raises:
        MalformedRequestError: When the target is not an origin-form path.

    """
    # RAW_URI (gunicorn) and REQUEST_URI (uWSGI, mod_wsgi) carry the target
    # as sent; without them the decoded path is encoded again.
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        target = str(raw)
        if not target.startswith("/"):
            raise MalformedRequestError("the request target is not an origin-form path")
        return target
    path = str(environ.get("SCRIPT_NAME", "")) + str(environ.get("PATH_INFO", ""))
    path = quote(path.encode("latin-1"), safe=_SAFE_PATH) or "/"
    if not path.startswith("/"):
        raise MalformedRequestError("the request target is not an origin-form path")
    query = str(environ.get("QUERY_STRING", ""))
    return path + (f"?{query}" if query else "")


def absolute_url(scheme: str, host: str, target: str) -> str:
    """``scheme://host`` and the origin-form ``target``, checked as ``request_from_asgi`` does.

    Raises:
        MalformedRequestError: When the scheme, host or target is malformed.

    """
    if scheme not in {"http", "https"}:
        raise MalformedRequestError(f"{scheme!r} is not an http scheme")
    if _HOST.fullmatch(host) is None:
        raise MalformedRequestError(f"{host!r} is not a valid Host")
    if not target.startswith("/"):
        raise MalformedRequestError("the request target is not an origin-form path")
    url = f"{scheme}://{host}{target}"
    parsed = parse_url(url)
    if parsed is None or parsed.username or parsed.password:
        raise MalformedRequestError("the request URL does not parse as it was sent")
    return url


def url_from_environ(environ: Mapping[str, Any]) -> str:
    """The request's absolute URL, as the client sent it where the server says.

    Raises:
        MalformedRequestError: When the scheme, host or target is malformed.

    """
    scheme = str(environ.get("wsgi.url_scheme", "http"))
    if scheme not in {"http", "https"}:
        raise MalformedRequestError(f"{scheme!r} is not an http scheme")
    return absolute_url(scheme, _host(environ, scheme), target_from_environ(environ))


def headers_from_environ(environ: Mapping[str, Any]) -> tuple[tuple[str, str], ...]:
    """The request's headers, lowercased, from the ``HTTP_*`` and body keys."""
    headers: list[tuple[str, str]] = []
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            headers.append((key[5:].lower().replace("_", "-"), str(value)))
        elif key in _BODY_HEADERS and value:
            headers.append((_BODY_HEADERS[key], str(value)))
    return tuple(headers)

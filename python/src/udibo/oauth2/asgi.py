"""A plain ASGI adapter: serve a :class:`~udibo.oauth2.http.Request` handler as an ASGI app.

It is the base every framework adapter builds on, and it runs the
conformance harnesses. :class:`AsgiApp` serves a handler on its own;
:class:`AsgiMiddleware` puts one in front of another ASGI app for the paths
it claims and passes every other request through untouched.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Final, TypeAlias
from urllib.parse import quote

from udibo.oauth2._url import parse_url
from udibo.oauth2.defaults import DEFAULT_MAX_REQUEST_BODY_BYTES
from udibo.oauth2.http import Request, Response

__all__ = [
    "AsgiApp",
    "AsgiMiddleware",
    "Handler",
    "MalformedRequestError",
    "Message",
    "OptionalHandler",
    "Receive",
    "RequestBodyTooLargeError",
    "Scope",
    "Send",
    "request_from_asgi",
    "send_asgi_response",
]

Scope: TypeAlias = MutableMapping[str, Any]
Message: TypeAlias = MutableMapping[str, Any]
Receive: TypeAlias = Callable[[], Awaitable[Message]]
Send: TypeAlias = Callable[[Message], Awaitable[None]]
ASGIApp: TypeAlias = Callable[[Scope, Receive, Send], Awaitable[None]]
Handler: TypeAlias = Callable[[Request], Awaitable[Response]]
OptionalHandler: TypeAlias = Callable[[Request], Awaitable[Response | None]]

_TOO_LARGE: Final = Response(
    status=413,
    headers=(("content-type", "text/plain;charset=UTF-8"),),
    body=b"request body too large",
)


_BAD_REQUEST: Final = Response(
    status=400,
    headers=(("content-type", "text/plain;charset=UTF-8"),),
    body=b"malformed request",
)
# What a WHATWG URL path leaves unencoded among the characters quote() would
# encode, so a re-encoded path matches the URL a client builds.
_SAFE_PATH: Final = "/!$&'()*+,;=:@-._~|^[]"
_HOST: Final = re.compile(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=%]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?")
_TRAILING_DOT: Final = re.compile(r"(?:\.|%2[Ee])(?::[0-9]*)?\Z")


class MalformedRequestError(ValueError):
    """The request cannot be read as one: a bad ``Host``, path, method or header."""


class RequestBodyTooLargeError(ValueError):
    """The request body was larger than the adapter reads."""

    def __init__(self, limit: int) -> None:
        """Record the limit the body passed."""
        super().__init__(f"request body exceeded {limit} bytes")
        self.limit = limit


class _Disconnected(Exception):  # noqa: N818 - control flow, never raised to callers
    pass


def _checked_host(host: str) -> str:
    if _HOST.fullmatch(host) is None:
        raise MalformedRequestError(f"{host!r} is not a valid Host")
    if _TRAILING_DOT.search(host) is not None:
        raise MalformedRequestError(f"{host!r} ends in a dot")
    return host


def _host(scope: Scope, scheme: str) -> str:
    hosts = [value for name, value in scope.get("headers", ()) if name == b"host"]
    if len(hosts) > 1:
        raise MalformedRequestError("the request has more than one Host header")
    if hosts:
        host = bytes(hosts[0]).decode("latin-1")
    else:
        server = scope.get("server")
        if server is None:
            return "localhost"
        name, port = str(server[0]), server[1]
        default = 443 if scheme == "https" else 80
        host = name if port in {None, default} else f"{name}:{port}"
        if ":" in name and not name.startswith("["):
            host = f"[{name}]" if port in {None, default} else f"[{name}]:{port}"
    return _checked_host(host)


def _path(scope: Scope) -> str:
    raw_path = scope.get("raw_path")
    if raw_path:
        path = bytes(raw_path).decode("latin-1")
    else:
        root, path = str(scope.get("root_path", "")), str(scope.get("path", "/"))
        if root and not path.startswith(root):
            path = root + path
        # Without raw_path the server hands over the decoded path; encode it
        # again, as the WSGI adapter does, so "%2F" or "?" cannot change meaning.
        try:
            path = quote(path.encode("utf-8"), safe=_SAFE_PATH)
        except UnicodeEncodeError as error:
            raise MalformedRequestError("the request path is not valid UTF-8") from error
    if not path.startswith("/"):
        raise MalformedRequestError("the request target is not an origin-form path")
    return path


def _url(scope: Scope) -> str:
    scheme = scope.get("scheme", "http")
    if scheme not in {"http", "https"}:
        raise MalformedRequestError(f"{scheme!r} is not an http scheme")
    host = _host(scope, scheme)
    path = _path(scope)
    query = scope.get("query_string", b"").decode("latin-1")
    url = f"{scheme}://{host}{path}" + (f"?{query}" if query else "")
    parsed = parse_url(url)
    if parsed is None or parsed.username or parsed.password:
        raise MalformedRequestError("the request URL does not parse as it was sent")
    return url


def _refuse_declared_length(scope: Scope, limit: int) -> None:
    """Refuse a ``Content-Length`` past ``limit`` before reading any of the body."""
    bound = str(limit).encode()
    for name, value in scope.get("headers", ()):
        if name.lower() != b"content-length" or not value.isdigit():
            continue
        # Compared as digit strings: int() refuses more than 4300 digits.
        digits = value.lstrip(b"0") or b"0"
        if len(digits) > len(bound) or (len(digits) == len(bound) and digits > bound):
            raise RequestBodyTooLargeError(limit)


async def _read_body(receive: Receive, limit: int) -> bytes:
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] != "http.request":
            raise _Disconnected
        body.extend(message.get("body", b""))
        if len(body) > limit:
            raise RequestBodyTooLargeError(limit)
        if not message.get("more_body", False):
            return bytes(body)


async def request_from_asgi(
    scope: Scope, receive: Receive, *, max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES
) -> Request:
    """Read an HTTP request from ASGI, its whole body included.

    The URL is rebuilt from the scheme, the ``Host`` header (or the server
    address) and ``raw_path``, so the handler sees what the client sent.
    Without ``raw_path``, the decoded ``root_path`` and ``path`` (as the ASGI
    spec requires them) are percent-encoded again; a server that puts the
    still-encoded path there has it encoded twice.

    The ``Host`` header must be one host and optional port: a value that
    would move the path, add userinfo or repeat is refused, and so is a host
    name that ends in a dot, so a handler sees one spelling of its host.

    Raises:
        RequestBodyTooLargeError: When the body passes ``max_body_bytes``.
        MalformedRequestError: When the host, path, method or a header is
            malformed, or the decoded path cannot be encoded as UTF-8.
        ValueError: When ``scope`` is not an HTTP scope.

    """
    if scope.get("type") != "http":
        raise ValueError("request_from_asgi needs an http scope")
    url = _url(scope)
    body = await _read_body(receive, max_body_bytes)
    try:
        return Request(
            method=scope["method"],
            url=url,
            headers=tuple(
                (name.decode("latin-1"), value.decode("latin-1"))
                for name, value in scope.get("headers", ())
            ),
            body=body,
            extensions={"asgi.scope": scope},
        )
    except ValueError as error:
        raise MalformedRequestError(str(error)) from error


async def send_asgi_response(send: Send, response: Response, /) -> None:
    """Send ``response`` through ASGI, each header pair as it is, ``Set-Cookie`` unjoined."""
    await send(
        {
            "type": "http.response.start",
            "status": response.status,
            "headers": [
                (name.encode("latin-1"), value.encode("latin-1"))
                for name, value in response.headers
            ],
        }
    )
    await send({"type": "http.response.body", "body": response.body, "more_body": False})


async def _lifespan(receive: Receive, send: Send) -> None:
    while True:
        message = await receive()
        if message["type"] == "lifespan.startup":
            await send({"type": "lifespan.startup.complete"})
        elif message["type"] == "lifespan.shutdown":
            await send({"type": "lifespan.shutdown.complete"})
            return


async def _serve(
    handler: OptionalHandler,
    scope: Scope,
    receive: Receive,
    limit: int,
    too_large: Response,
) -> tuple[Response | None, bytes]:
    try:
        _refuse_declared_length(scope, limit)
        request = await request_from_asgi(scope, receive, max_body_bytes=limit)
    except RequestBodyTooLargeError:
        return too_large, b""
    except MalformedRequestError:
        return _BAD_REQUEST, b""
    return await handler(request), request.body


class AsgiApp:
    """An ASGI app that answers every HTTP request with ``handler``.

    Lifespan events are acknowledged; other scope types are refused.
    """

    __slots__ = ("_handler", "_max_body_bytes", "_too_large")

    def __init__(
        self,
        handler: Handler,
        *,
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
        too_large: Response = _TOO_LARGE,
    ) -> None:
        """Serve ``handler``, reading request bodies up to ``max_body_bytes``.

        A larger body, or a ``Content-Length`` past the limit (refused before any
        of the body is read), is answered with ``too_large``, a plain-text
        ``413`` by default.
        """
        self._handler = handler
        self._max_body_bytes = max_body_bytes
        self._too_large = too_large

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI connection.

        Raises:
            ValueError: For a scope type other than ``http`` or ``lifespan``.

        """
        if scope["type"] == "lifespan":
            await _lifespan(receive, send)
            return
        if scope["type"] != "http":
            raise ValueError(f"AsgiApp does not serve {scope['type']!r} connections")
        try:
            response, _ = await _serve(
                self._handler, scope, receive, self._max_body_bytes, self._too_large
            )
        except _Disconnected:
            return
        assert response is not None
        await send_asgi_response(send, response)


def _claimed_path(scope: Scope) -> str:
    raw_path = scope.get("raw_path")
    return bytes(raw_path).decode("latin-1") if raw_path else str(scope.get("path", "/"))


class AsgiMiddleware:
    """Offer the requests ``claims`` accepts to ``handler``; pass the rest to ``app``.

    ``claims`` only decides which bodies the middleware reads: it gets the
    raw, still percent-encoded request path, the one the handler's URL has.
    The handler decides: when it answers ``None``, ``app`` gets the request
    with its body replayed. Requests outside the claimed paths reach ``app``
    without being read. A claimed request that is malformed or too large is
    answered 400 or 413 and never reaches ``app``.
    """

    __slots__ = ("_app", "_claims", "_handler", "_max_body_bytes", "_too_large")

    def __init__(
        self,
        app: ASGIApp,
        handler: OptionalHandler,
        *,
        claims: Callable[[str], bool],
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
        too_large: Response = _TOO_LARGE,
    ) -> None:
        """Put ``handler`` in front of ``app`` for the paths ``claims`` accepts.

        A claimed body or ``Content-Length`` past ``max_body_bytes`` is answered with ``too_large``,
        a plain-text ``413`` by default.
        """
        self._app = app
        self._handler = handler
        self._claims = claims
        self._max_body_bytes = max_body_bytes
        self._too_large = too_large

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI connection."""
        if scope["type"] != "http" or not self._claims(_claimed_path(scope)):
            await self._app(scope, receive, send)
            return
        try:
            response, body = await _serve(
                self._handler, scope, receive, self._max_body_bytes, self._too_large
            )
        except _Disconnected:
            return
        if response is not None:
            await send_asgi_response(send, response)
            return
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self._app(scope, replay, send)

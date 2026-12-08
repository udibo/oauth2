"""A plain ASGI adapter: serve a :class:`~udibo.oauth2.http.Request` handler as an ASGI app.

It is the base every framework adapter builds on, and it runs the
conformance harnesses. :class:`AsgiApp` serves a handler on its own;
:class:`AsgiMiddleware` puts one in front of another ASGI app for the paths
it claims and passes every other request through untouched.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Final, TypeAlias

from udibo.oauth2.defaults import DEFAULT_MAX_REQUEST_BODY_BYTES
from udibo.oauth2.http import Request, Response

__all__ = [
    "AsgiApp",
    "AsgiMiddleware",
    "Handler",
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


class RequestBodyTooLargeError(ValueError):
    """The request body was larger than the adapter reads."""

    def __init__(self, limit: int) -> None:
        """Record the limit the body passed."""
        super().__init__(f"request body exceeded {limit} bytes")
        self.limit = limit


class _Disconnected(Exception):  # noqa: N818 - control flow, never raised to callers
    pass


def _url(scope: Scope) -> str:
    scheme = scope.get("scheme", "http")
    host = next(
        (value.decode("latin-1") for name, value in scope.get("headers", ()) if name == b"host"),
        None,
    )
    if host is None:
        server = scope.get("server")
        default = 443 if scheme == "https" else 80
        if server is None:
            host = "localhost"
        else:
            name, port = server[0], server[1]
            host = name if port in {None, default} else f"{name}:{port}"
    raw_path = scope.get("raw_path")
    path = (
        raw_path.decode("latin-1")
        if raw_path
        else scope.get("root_path", "") + scope.get("path", "/")
    )
    query = scope.get("query_string", b"").decode("latin-1")
    return f"{scheme}://{host}{path}" + (f"?{query}" if query else "")


async def _read_body(receive: Receive, limit: int) -> bytes:
    body = bytearray()
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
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
    address) and the raw path, so the handler sees what the client sent.

    Raises:
        RequestBodyTooLargeError: When the body passes ``max_body_bytes``.
        ValueError: When ``scope`` is not an HTTP scope.

    """
    if scope.get("type") != "http":
        raise ValueError("request_from_asgi needs an http scope")
    body = await _read_body(receive, max_body_bytes)
    return Request(
        method=scope["method"],
        url=_url(scope),
        headers=tuple(
            (name.decode("latin-1"), value.decode("latin-1"))
            for name, value in scope.get("headers", ())
        ),
        body=body,
    )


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
    handler: OptionalHandler, scope: Scope, receive: Receive, send: Send, limit: int
) -> tuple[Response | None, bytes]:
    try:
        request = await request_from_asgi(scope, receive, max_body_bytes=limit)
    except RequestBodyTooLargeError:
        return _TOO_LARGE, b""
    return await handler(request), request.body


class AsgiApp:
    """An ASGI app that answers every HTTP request with ``handler``.

    Lifespan events are acknowledged; other scope types are refused.
    """

    __slots__ = ("_handler", "_max_body_bytes")

    def __init__(
        self, handler: Handler, *, max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES
    ) -> None:
        """Serve ``handler``, reading request bodies up to ``max_body_bytes`` (larger get 413)."""
        self._handler = handler
        self._max_body_bytes = max_body_bytes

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
            response, _ = await _serve(self._handler, scope, receive, send, self._max_body_bytes)
        except _Disconnected:
            return
        assert response is not None
        await send_asgi_response(send, response)


class AsgiMiddleware:
    """Answer the paths ``claims`` accepts with ``handler``; pass the rest to ``app``.

    A request the middleware claims has its body read; when ``handler``
    answers ``None``, ``app`` gets the request with that body replayed.
    Requests outside the claimed paths reach ``app`` without being read.
    """

    __slots__ = ("_app", "_claims", "_handler", "_max_body_bytes")

    def __init__(
        self,
        app: ASGIApp,
        handler: OptionalHandler,
        *,
        claims: Callable[[str], bool],
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
    ) -> None:
        """Put ``handler`` in front of ``app`` for the paths ``claims`` accepts."""
        self._app = app
        self._handler = handler
        self._claims = claims
        self._max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI connection."""
        if scope["type"] != "http" or not self._claims(scope.get("path", "/")):
            await self._app(scope, receive, send)
            return
        try:
            response, body = await _serve(self._handler, scope, receive, send, self._max_body_bytes)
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

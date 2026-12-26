"""The full-proxy BFF: forward API calls to a separate resource server with the session's token.

:meth:`Bff.proxy <udibo.oauth2.bff.Bff.proxy>` builds a :class:`BffProxy`.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import timedelta
from types import TracebackType
from typing import Final, Self

from udibo.oauth2.asgi import AsgiApp, Receive, Scope, Send
from udibo.oauth2.bff._proxy import DEFAULT_PROXY_FORWARD_HEADERS
from udibo.oauth2.bff.options import SessionCookieTooLargeError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import AiohttpTransport, HttpLimits

__all__ = [
    "DEFAULT_PROXY_FORWARD_HEADERS",
    "DEFAULT_PROXY_LIMITS",
    "DEFAULT_PROXY_MAX_REQUEST_BYTES",
    "BffProxy",
]

DEFAULT_PROXY_LIMITS: Final = HttpLimits(
    timeout=timedelta(seconds=30.0), max_response_bytes=10 * 1024 * 1024
)
"""The upstream deadline (30 seconds) and largest upstream body (10 MiB) a proxy reads.

The proxy buffers bodies in both directions, so both are bounded.
"""

DEFAULT_PROXY_MAX_REQUEST_BYTES: Final = 10 * 1024 * 1024
"""The largest request body (10 MiB) :class:`BffProxy` reads as an ASGI app; larger get ``413``."""

_INTERNAL_ERROR: Final = Response(
    status=500,
    headers=(("content-type", "text/plain;charset=UTF-8"),),
    body=b"internal error",
)


class BffProxy:
    """A mounted :meth:`Bff.proxy <udibo.oauth2.bff.Bff.proxy>`: an ASGI app, or :meth:`handle`.

    Mount it as an ASGI app on the prefix it strips, or call :meth:`handle`
    from a framework route. When the proxy made its own transport, close it
    with :meth:`aclose` (or ``async with``) at shutdown.
    """

    __slots__ = ("_handle", "_max_request_bytes", "_owned_transport")

    def __init__(
        self,
        handle: Callable[[Request], Awaitable[Response]],
        *,
        owned_transport: AiohttpTransport | None,
        max_request_bytes: int,
    ) -> None:
        """Wrap the request handler :meth:`Bff.proxy <udibo.oauth2.bff.Bff.proxy>` built.

        Build one with :meth:`Bff.proxy <udibo.oauth2.bff.Bff.proxy>`, not directly.
        """
        self._handle = handle
        self._owned_transport = owned_transport
        self._max_request_bytes = max_request_bytes

    @property
    def max_request_bytes(self) -> int:
        """The largest request body the proxy reads; a larger one is answered ``413``."""
        return self._max_request_bytes

    async def handle(self, request: Request, /) -> Response:
        """Forward ``request`` upstream and return the browser-facing answer.

        The answer carries any ``Set-Cookie`` header a refresh left.

        Raises:
            SessionCookieTooLargeError: When a refresh produced a session
                cookie no browser keeps; send its ``set_cookie_headers`` with
                the error response.

        """
        return await self._handle(request)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Serve the proxy as an ASGI app.

        A WebSocket handshake is refused (closed with code 1008): the proxy
        forwards HTTP only. Lifespan events are acknowledged.

        A refresh whose session cookie no browser keeps is answered ``500``
        with the cookie cleared before :class:`SessionCookieTooLargeError`
        propagates, so the server logs it.
        """
        if scope["type"] == "websocket":
            # The proxy forwards HTTP only: refuse the handshake rather than fail.
            await receive()
            await send({"type": "websocket.close", "code": 1008})
            return
        handle = self._handle
        failures: list[SessionCookieTooLargeError] = []

        async def answer(request: Request) -> Response:
            try:
                return await handle(request)
            except SessionCookieTooLargeError as error:
                failures.append(error)
                return Response(
                    status=_INTERNAL_ERROR.status,
                    headers=(
                        *_INTERNAL_ERROR.headers,
                        *(("set-cookie", value) for value in error.set_cookie_headers),
                    ),
                    body=_INTERNAL_ERROR.body,
                )

        await AsgiApp(answer, max_body_bytes=self._max_request_bytes)(scope, receive, send)
        if failures:
            raise failures[0]

    async def aclose(self) -> None:
        """Close the transport the proxy made; a transport passed in is the caller's to close."""
        if self._owned_transport is not None:
            await self._owned_transport.aclose()

    async def __aenter__(self) -> Self:
        """Return the proxy."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the transport the proxy made."""
        await self.aclose()

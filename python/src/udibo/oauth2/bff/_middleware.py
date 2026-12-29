"""The ASGI middleware behind ``Bff.attach_token`` and ``Bff.protect``."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Final

from udibo.oauth2.asgi import (
    ASGIApp,
    MalformedRequestError,
    Message,
    Receive,
    Scope,
    Send,
    request_from_asgi,
    send_asgi_response,
)
from udibo.oauth2.bff.options import BffAuthentication, SessionCookieTooLargeError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.scope import Scope as OAuthScope
from udibo.oauth2.server.resource_server import (
    ASGI_CONTEXT_KEY,
    ASGI_SERVER_KEY,
    AuthenticatedContext,
    ResourceServer,
)

__all__ = ["AttachTokenMiddleware", "ProtectMiddleware", "RequireScopeMiddleware"]

Attach = Callable[[Request], Awaitable[tuple[Request | Response, tuple[str, ...]]]]
Authenticate = Callable[[Request, bool], Awaitable[BffAuthentication]]
"""Authenticates a request; the flag marks a WebSocket handshake."""

_WEBSOCKET_SCHEMES: Final = {"ws": "http", "wss": "https"}


async def _no_body() -> Message:
    return {"type": "http.request", "body": b"", "more_body": False}


async def _read_head(scope: Scope) -> Request | None:
    """The request ``scope`` describes, without its body, or ``None`` when it is malformed."""
    try:
        return await request_from_asgi(scope, _no_body, max_body_bytes=0)
    except MalformedRequestError:
        return None


def _encoded(headers: tuple[str, ...]) -> list[tuple[bytes, bytes]]:
    return [(b"set-cookie", value.encode("latin-1")) for value in headers]


def _adding_cookies(send: Send, set_cookie_headers: tuple[str, ...], *starts: str) -> Send:
    """``send`` with ``set_cookie_headers`` added to the messages of the ``starts`` types."""
    if not set_cookie_headers:
        return send

    async def sending(message: Message) -> None:
        if message.get("type") in starts:
            message = {
                **message,
                "headers": [*message.get("headers", ()), *_encoded(set_cookie_headers)],
            }
        await send(message)

    return sending


def with_cookies(response: Response, set_cookie_headers: tuple[str, ...]) -> Response:
    """``response`` with ``set_cookie_headers`` added."""
    return Response(
        status=response.status,
        headers=(*response.headers, *(("set-cookie", value) for value in set_cookie_headers)),
        body=response.body,
    )


INTERNAL_ERROR: Final = Response(
    status=500,
    headers=(("content-type", "text/plain;charset=UTF-8"),),
    body=b"internal error",
)


async def _answer_too_large(send: Send, error: SessionCookieTooLargeError) -> None:
    """Answer ``500`` clearing the session cookie, so the browser stops sending it."""
    await send_asgi_response(send, with_cookies(INTERNAL_ERROR, error.set_cookie_headers))


def _with_headers(scope: Scope, request: Request) -> Scope:
    return {
        **scope,
        "headers": [
            (name.encode("latin-1"), value.encode("latin-1")) for name, value in request.headers
        ],
    }


class AttachTokenMiddleware:
    """Give a request with a session ``Authorization: Bearer`` before ``app`` sees it."""

    __slots__ = ("_app", "_attach", "_malformed")

    def __init__(self, app: ASGIApp, attach: Attach, malformed: Response) -> None:
        self._app = app
        self._attach = attach
        self._malformed = malformed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        request = await _read_head(scope)
        if request is None:
            await send_asgi_response(send, self._malformed)
            return
        try:
            outcome, set_cookie_headers = await self._attach(request)
        except SessionCookieTooLargeError as error:
            await _answer_too_large(send, error)
            raise
        if isinstance(outcome, Response):
            await send_asgi_response(send, with_cookies(outcome, set_cookie_headers))
            return
        if outcome is not request:
            scope = _with_headers(scope, outcome)
        await self._app(
            scope, receive, _adding_cookies(send, set_cookie_headers, "http.response.start")
        )


class ProtectMiddleware:
    """Let a request reach ``app`` only once it authenticates."""

    __slots__ = ("_app", "_authenticate", "_malformed", "_server")

    def __init__(
        self,
        app: ASGIApp,
        authenticate: Authenticate,
        server: ResourceServer[Any, Any],
        malformed: Response,
    ) -> None:
        self._app = app
        self._authenticate = authenticate
        self._server = server
        self._malformed = malformed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "websocket":
            await self._websocket(scope, receive, send)
            return
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        request = await _read_head(scope)
        if request is None:
            await send_asgi_response(send, self._malformed)
            return
        try:
            outcome = await self._authenticate(request, False)
        except SessionCookieTooLargeError as error:
            await _answer_too_large(send, error)
            raise
        if outcome.refusal is not None:
            await send_asgi_response(
                send, with_cookies(outcome.refusal, outcome.set_cookie_headers)
            )
            return
        scope[ASGI_CONTEXT_KEY] = outcome.context
        scope[ASGI_SERVER_KEY] = self._server
        await self._app(
            scope, receive, _adding_cookies(send, outcome.set_cookie_headers, "http.response.start")
        )

    async def _websocket(self, scope: Scope, receive: Receive, send: Send) -> None:
        connect = await receive()
        if connect.get("type") != "websocket.connect":
            return
        scheme = _WEBSOCKET_SCHEMES.get(str(scope.get("scheme", "ws")), "")
        request = await _read_head({**scope, "type": "http", "method": "GET", "scheme": scheme})
        if request is None:
            await _refuse_websocket(scope, send, self._malformed)
            return
        try:
            outcome = await self._authenticate(request, True)
        except SessionCookieTooLargeError:
            await send({"type": "websocket.close", "code": 1011})
            raise
        if outcome.refusal is not None:
            await _refuse_websocket(
                scope, send, with_cookies(outcome.refusal, outcome.set_cookie_headers)
            )
            return
        scope[ASGI_CONTEXT_KEY] = outcome.context
        scope[ASGI_SERVER_KEY] = self._server
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return connect
            return await receive()

        await self._app(
            scope,
            replay,
            _adding_cookies(
                send,
                outcome.set_cookie_headers,
                "websocket.accept",
                "websocket.http.response.start",
            ),
        )


async def _refuse_websocket(scope: Scope, send: Send, refusal: Response) -> None:
    """Answer a refused handshake over HTTP where the server can, else close it (1008)."""
    extensions: dict[str, Any] = scope.get("extensions") or {}
    if "websocket.http.response" not in extensions:
        await send({"type": "websocket.close", "code": 1008})
        return
    await send(
        {
            "type": "websocket.http.response.start",
            "status": refusal.status,
            "headers": [
                (name.encode("latin-1"), value.encode("latin-1")) for name, value in refusal.headers
            ],
        }
    )
    await send({"type": "websocket.http.response.body", "body": refusal.body})


class RequireScopeMiddleware:
    """Let an already-authenticated request reach ``app`` only when its token grants a scope."""

    __slots__ = ("_app", "_required", "_server")

    def __init__(
        self, app: ASGIApp, server: ResourceServer[Any, Any], required: OAuthScope
    ) -> None:
        self._app = app
        self._server = server
        self._required = required

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self._app(scope, receive, send)
            return
        context = scope.get(ASGI_CONTEXT_KEY)
        if not isinstance(context, AuthenticatedContext):
            raise RuntimeError(
                "Bff.require_scope() found no authenticated context: put it inside "
                "Bff.protect() (or ResourceServer.asgi_middleware())."
            )
        granted = context.scope  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
        try:
            self._server.assert_scope(granted, self._required)
        except Exception as error:  # noqa: BLE001 - every refusal is answered
            refusal = self._server.handle_auth_error(error)
            if scope["type"] == "websocket":
                await _refuse_websocket(scope, send, refusal)
                return
            await send_asgi_response(send, refusal)
            return
        await self._app(scope, receive, send)

"""The authorization server's endpoints as one ASGI app (``AuthorizationServer.asgi_app``)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
from typing import TYPE_CHECKING, Any, Final

from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import (
    MalformedRequestError,
    Receive,
    RequestBodyTooLargeError,
    Send,
    _lifespan,  # pyright: ignore[reportPrivateUsage]
    request_from_asgi,
    send_asgi_response,
)
from udibo.oauth2.endpoints import ENDPOINTS, Endpoint
from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server._endpoint import NO_STORE, oauth2_error_response

if TYPE_CHECKING:
    from udibo.oauth2.server.authorization_server import (
        AuthenticateUser,
        AuthorizationServer,
        HandleConsent,
    )

AsgiScope = MutableMapping[str, Any]
_Handler = Callable[[Request], Awaitable[Response]]

_NOT_FOUND: Final = Response(
    status=404, headers=(("content-type", "text/plain;charset=UTF-8"),), body=b"404 Not Found"
)


class AuthorizationServerApp:
    """Routes ASGI requests to an authorization server's ``handle_*_request`` methods."""

    __slots__ = ("_limit", "_routes")

    def __init__(
        self,
        server: AuthorizationServer[Any, Any],
        authenticate_user: AuthenticateUser[Any, Any],
        handle_consent: HandleConsent[Any, Any] | None,
        max_body_bytes: int,
    ) -> None:
        async def authorize(request: Request) -> Response:
            return await server.handle_authorize_request(request, authenticate_user, handle_consent)

        handlers: dict[Endpoint, _Handler] = {
            Endpoint.AUTHORIZATION: authorize,
            Endpoint.TOKEN: server.handle_token_request,
            Endpoint.REVOCATION: server.handle_revocation_request,
            Endpoint.INTROSPECTION: server.handle_introspection_request,
            Endpoint.DEVICE_AUTHORIZATION: server.handle_device_authorization_request,
            Endpoint.JWKS: server.handle_jwks_request,
            Endpoint.USERINFO: server.handle_userinfo_request,
            Endpoint.END_SESSION: server.handle_end_session_request,
            Endpoint.METADATA: server.handle_metadata_request,
            Endpoint.OIDC_METADATA: server.handle_oidc_metadata_request,
        }
        self._routes = {
            ENDPOINTS[key].path: (ENDPOINTS[key].methods, handler)
            for key, handler in handlers.items()
        }
        self._limit = max_body_bytes

    async def __call__(self, scope: AsgiScope, receive: Receive, send: Send) -> None:
        """Serve one ASGI connection: HTTP requests and lifespan events.

        Raises:
            ValueError: For a scope type other than ``http`` or ``lifespan``.

        """
        if scope["type"] == "lifespan":
            await _lifespan(receive, send)
            return
        if scope["type"] != "http":
            raise ValueError(f"unsupported ASGI scope type {scope['type']!r}")
        try:
            request = await request_from_asgi(scope, receive, max_body_bytes=self._limit)
        except RequestBodyTooLargeError:
            await send_asgi_response(
                send, _refusal(f"request body exceeds {self._limit} bytes", 413)
            )
            return
        except MalformedRequestError as error:
            await send_asgi_response(send, _refusal(str(error), 400))
            return
        await send_asgi_response(send, await self._answer(scope, request))

    async def _answer(self, scope: AsgiScope, request: Request) -> Response:
        url = parse_url(request.url)
        root = scope.get("root_path", "")
        path = "" if url is None else url.pathname
        if root and (path == root or path.startswith(root + "/")):
            path = path[len(root) :] or "/"
        route = self._routes.get(path)
        if route is None:
            return _NOT_FOUND
        methods, handler = route
        allowed = (*methods, "HEAD") if "GET" in methods else methods
        if request.method not in allowed:
            return Response(status=405, headers=(("allow", ", ".join(allowed)),))
        if request.method == "HEAD":
            answer = await handler(_as_get(request))
            return Response(status=answer.status, headers=answer.headers)
        return await handler(request)


def _as_get(request: Request) -> Request:
    return Request(
        method="GET", url=request.url, headers=request.headers, extensions=request.extensions
    )


def _refusal(message: str, status: int) -> Response:
    error = InvalidRequestError(message, status=status, headers=NO_STORE)
    return oauth2_error_response(error)

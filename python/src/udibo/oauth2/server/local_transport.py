"""An HTTP transport that calls an :class:`AuthorizationServer` in the same process."""

from __future__ import annotations

import asyncio
from typing import Any, Final

from udibo.oauth2._url import parse_url
from udibo.oauth2.endpoints import ENDPOINTS, Endpoint
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server.authorization_server import AuthorizationServer
from udibo.oauth2.transport import HttpLimits, ResponseTooLargeError, TransportTimeoutError

__all__ = ["LocalAuthServerTransport"]

_ROUTED: Final = (
    Endpoint.TOKEN,
    Endpoint.REVOCATION,
    Endpoint.INTROSPECTION,
    Endpoint.DEVICE_AUTHORIZATION,
    Endpoint.JWKS,
    Endpoint.USERINFO,
)


class LocalAuthServerTransport:
    """Sends a client's requests straight to an authorization server's handlers.

    Point a :class:`~udibo.oauth2.client.DirectClient` at a server in the
    same process with ``transport=LocalAuthServerTransport(server)``: each
    request becomes a method call, so token refresh and every other client
    call stay in-process.

    Requests are routed by path against the endpoints the server resolves
    for the request, so a per-request issuer is followed:

    - ``POST`` to the token, revocation, introspection and device
      authorization endpoints, ``GET /jwks`` and ``GET``/``POST`` to the
      UserInfo endpoint go to their ``handle_*_request`` methods;
    - ``GET`` of the two discovery documents goes to
      :meth:`~AuthorizationServer.handle_metadata_request` and
      :meth:`~AuthorizationServer.handle_oidc_metadata_request`.

    A request to an origin none of the resolved endpoints is on raises
    :class:`ValueError`, so a client pointed at the wrong host fails instead
    of reaching the server. The authorization and end-session endpoints are
    not routed: they are browser navigations; drive
    :meth:`~AuthorizationServer.handle_authorize_request` and
    :meth:`~AuthorizationServer.handle_end_session_request` directly. Any other
    path raises :class:`ValueError` rather than being forwarded.

    The response body is held to ``limits.max_response_bytes`` and the call
    to ``limits.timeout``, as a network transport would hold them.
    """

    __slots__ = ("_server",)

    def __init__(self, server: AuthorizationServer[Any, Any]) -> None:
        """Route requests to ``server``."""
        self._server = server

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        """Dispatch ``request`` to the server's handler for its path.

        Raises:
            ValueError: For an origin the server does not serve, the
                authorization endpoint, or a path with no handler.
            TransportTimeoutError: When the handler runs past ``limits.timeout``.
            ResponseTooLargeError: When the response passes
                ``limits.max_response_bytes``.

        """
        try:
            response = await asyncio.wait_for(
                self._dispatch(request), limits.timeout.total_seconds()
            )
        except TimeoutError as error:
            raise TransportTimeoutError(f"{request.method} {request.url} timed out") from error
        if len(response.body) > limits.max_response_bytes:
            raise ResponseTooLargeError(limits.max_response_bytes)
        return response

    async def _dispatch(self, request: Request) -> Response:
        server = self._server
        url = parse_url(request.url)
        if url is None:
            raise ValueError(f"LocalAuthServerTransport: {request.url!r} is not a URL")
        origin, path, method = url.origin, url.pathname, request.method.upper()
        endpoints = await server.resolve_endpoints(request)
        resolved = {
            Endpoint.AUTHORIZATION: endpoints.authorization,
            Endpoint.TOKEN: endpoints.token,
            Endpoint.REVOCATION: endpoints.revocation,
            Endpoint.INTROSPECTION: endpoints.introspection,
            Endpoint.DEVICE_AUTHORIZATION: endpoints.device_authorization,
            Endpoint.JWKS: endpoints.jwks,
            Endpoint.USERINFO: endpoints.userinfo,
            Endpoint.END_SESSION: endpoints.end_session,
        }
        parsed = {key: parse_url(value) for key, value in resolved.items() if value is not None}
        origins = {found.origin for found in parsed.values() if found is not None}
        if origins and origin not in origins:
            raise ValueError(
                f"LocalAuthServerTransport: {origin} is not an origin this authorization "
                f"server serves ({', '.join(sorted(origins))}); point the client at the "
                "server's issuer"
            )

        def path_of(key: Endpoint) -> str | None:
            found = parsed.get(key)
            return found.pathname if found is not None and found.origin == origin else None

        handlers = {
            Endpoint.TOKEN: server.handle_token_request,
            Endpoint.REVOCATION: server.handle_revocation_request,
            Endpoint.INTROSPECTION: server.handle_introspection_request,
            Endpoint.DEVICE_AUTHORIZATION: server.handle_device_authorization_request,
            Endpoint.JWKS: server.handle_jwks_request,
            Endpoint.USERINFO: server.handle_userinfo_request,
        }
        for key in _ROUTED:
            if method in ENDPOINTS[key].methods and path == path_of(key):
                return await handlers[key](request)
        if method == "GET" and path == ENDPOINTS[Endpoint.METADATA].path:
            return await server.handle_metadata_request(request)
        if method == "GET" and path == ENDPOINTS[Endpoint.OIDC_METADATA].path:
            return await server.handle_oidc_metadata_request(request)
        if path == path_of(Endpoint.END_SESSION):
            raise ValueError(
                f"LocalAuthServerTransport cannot dispatch the end-session endpoint "
                f"({method} {path}): RP-initiated logout is a browser navigation, not a "
                "client call; drive server.handle_end_session_request(request) directly"
            )
        if path == path_of(Endpoint.AUTHORIZATION):
            raise ValueError(
                f"LocalAuthServerTransport cannot dispatch the authorization endpoint "
                f"({method} {path}): it needs an authenticate_user callback and is a "
                "browser navigation, not a client call; drive "
                "server.handle_authorize_request(request, authenticate_user) directly"
            )
        raise ValueError(
            f"LocalAuthServerTransport: no handler for {method} {path}; configure the "
            "server with explicit endpoint URLs and point the client at the matching paths"
        )

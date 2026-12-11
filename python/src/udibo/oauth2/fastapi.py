"""FastAPI dependencies for the resource server (the ``fastapi`` extra).

.. code-block:: python

    from typing import Annotated
    from fastapi import Depends, FastAPI
    from udibo.oauth2.fastapi import install_error_handler, protect
    from udibo.oauth2.server import AuthenticatedContext

    app = FastAPI()
    install_error_handler(app)
    Reader = Annotated[AuthenticatedContext, Depends(protect(resource_server, "read"))]

    @app.get("/notes")
    async def notes(auth: Reader) -> list[str]: ...

A refusal raises :class:`OAuth2HTTPException`, a FastAPI ``HTTPException``
carrying the exact RFC 6750 or RFC 9457 response. Register
:func:`install_error_handler` so the response is sent as built; without it
FastAPI's default handler still answers with the right status and headers
(the ``WWW-Authenticate`` challenge, ``DPoP-Nonce``), in its own
``{"detail": ...}`` body.

A context the resource server's ASGI middleware stored is reused only by
dependencies of that same server. With ``throw_on_error`` the server raises
the bare :class:`~udibo.oauth2.OAuth2Error` instead, which FastAPI answers
500 unless the application handles it.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, Final, cast
from urllib.parse import urlencode

try:
    from fastapi import FastAPI, HTTPException
    from fastapi import Request as FastAPIRequest
    from fastapi.responses import Response as FastAPIResponse
    from starlette.requests import ClientDisconnect
except ImportError as _error:  # pragma: no cover - the test environment has the extra
    raise ImportError(
        "udibo.oauth2.fastapi needs FastAPI: install udibo-oauth2[fastapi]"
    ) from _error

from udibo.oauth2.asgi import MalformedRequestError, request_from_asgi
from udibo.oauth2.authorization import RequireConditions
from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.server.resource_server import (
    ASGI_CONTEXT_KEY,
    ASGI_SERVER_KEY,
    AuthenticatedContext,
    ResourceServer,
)

if TYPE_CHECKING:
    from udibo.oauth2.asgi import Message

__all__ = ["OAuth2HTTPException", "install_error_handler", "protect", "require"]

_FORM_TYPE: Final = "application/x-www-form-urlencoded"
_BODY_HEADERS: Final = frozenset({"content-type", "content-length"})


class OAuth2HTTPException(HTTPException):
    """A resource server refusal, with the response the resource server built for it."""

    def __init__(self, response: Response) -> None:
        """Carry ``response``; FastAPI's default handler keeps its status and headers.

        Every header but the body's own (such as ``WWW-Authenticate``,
        ``DPoP-Nonce`` and ``Cache-Control``) is passed to FastAPI; repeated
        names keep their last value there.
        """
        headers = {name: value for name, value in response.headers if name not in _BODY_HEADERS}
        super().__init__(
            status_code=response.status,
            detail=response.body.decode("utf-8", "replace"),
            headers=headers or None,
        )
        self.response = response


async def _send_refusal(_: FastAPIRequest, error: Exception) -> FastAPIResponse:
    response = cast("OAuth2HTTPException", error).response
    out = FastAPIResponse(content=response.body, status_code=response.status)
    for name, value in response.headers:
        if name != "content-length":
            out.headers.append(name, value)
    return out


def install_error_handler(app: FastAPI) -> None:
    """Send every :class:`OAuth2HTTPException` as the response the resource server built."""
    app.add_exception_handler(OAuth2HTTPException, _send_refusal)


async def _token_body(request: FastAPIRequest, limit: int) -> bytes:
    content_type = request.headers.get("content-type")
    if request.method != "POST" or content_type is None or _FORM_TYPE not in content_type:
        return b""
    length = request.headers.get("content-length")
    if length is None or not length.isdigit() or int(length) > limit:
        # Too large, or of unknown length: the request presents no form token.
        return b""
    try:
        return await request.body()
    except ClientDisconnect:
        return b""
    except RuntimeError:
        pass
    # FastAPI parsed the form for a Form() parameter first, consuming the
    # stream; Starlette keeps the parsed form, so read the first token from it.
    try:
        values = (await request.form()).getlist("access_token")
    except Exception:  # noqa: BLE001 - an unreadable form presents no token
        return b""
    first = values[0] if values else None
    return urlencode({"access_token": first}).encode() if isinstance(first, str) else b""


async def _authenticate(
    server: ResourceServer[Any, Any], request: FastAPIRequest, required_scope: Scope | None
) -> AuthenticatedContext[Any, Any]:
    if ASGI_CONTEXT_KEY in request.scope and request.scope.get(ASGI_SERVER_KEY) is server:
        context = cast("AuthenticatedContext[Any, Any]", request.scope[ASGI_CONTEXT_KEY])
        if required_scope is not None:
            try:
                server.assert_scope(context.scope, required_scope)
            except Exception as error:
                raise OAuth2HTTPException(server.handle_auth_error(error)) from error
        return context
    body = await _token_body(request, server.max_token_body_bytes)

    async def once() -> Message:
        return {"type": "http.request", "body": body, "more_body": False}

    try:
        converted: Request = await request_from_asgi(
            request.scope, once, max_body_bytes=max(len(body), 1)
        )
    except MalformedRequestError as error:
        refusal = InvalidRequestError("malformed request")
        raise OAuth2HTTPException(server.handle_auth_error(refusal)) from error
    try:
        context = await server.authenticate(converted, required_scope)
    except Exception as error:
        raise OAuth2HTTPException(server.handle_auth_error(error)) from error
    request.scope[ASGI_CONTEXT_KEY] = context
    request.scope[ASGI_SERVER_KEY] = server
    return context


def _scope_of(scope: str | Scope | None) -> Scope | None:
    if scope is None or isinstance(scope, Scope):
        return scope
    return Scope(scope)


def protect(
    server: ResourceServer[ClientT, UserT], scope: str | Scope | None = None
) -> Callable[[FastAPIRequest], Awaitable[AuthenticatedContext[ClientT, UserT]]]:
    """A dependency that authenticates the request, requiring ``scope`` when given.

    It resolves to the :class:`~udibo.oauth2.server.AuthenticatedContext`.
    A request the resource server's ASGI middleware already authenticated
    is not authenticated again.

    Raises:
        ScopeSyntaxError: When ``scope`` is a string that is not a valid scope.

    """
    required = _scope_of(scope)

    async def dependency(request: FastAPIRequest) -> AuthenticatedContext[ClientT, UserT]:
        return cast(
            "AuthenticatedContext[ClientT, UserT]",
            await _authenticate(cast("ResourceServer[Any, Any]", server), request, required),
        )

    return dependency


def require(
    server: ResourceServer[ClientT, UserT], conditions: RequireConditions
) -> Callable[[FastAPIRequest], Awaitable[AuthenticatedContext[ClientT, UserT]]]:
    """A dependency that authenticates the request and checks ``conditions``.

    Raises:
        TypeError: When ``conditions`` is not :class:`~udibo.oauth2.RequireConditions`.

    """
    if not isinstance(conditions, RequireConditions):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("conditions must be RequireConditions")

    async def dependency(request: FastAPIRequest) -> AuthenticatedContext[ClientT, UserT]:
        context = await _authenticate(cast("ResourceServer[Any, Any]", server), request, None)
        try:
            server.assert_authorized(context, conditions)
        except Exception as error:
            raise OAuth2HTTPException(server.handle_auth_error(error)) from error
        return cast("AuthenticatedContext[ClientT, UserT]", context)

    return dependency

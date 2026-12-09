"""What the Django and Flask adapters share: each converts its request, then calls these."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any, Final

from udibo.oauth2.authorization import RequireConditions
from udibo.oauth2.bff.bff import Bff
from udibo.oauth2.bff.options import SessionCookieTooLargeError
from udibo.oauth2.bff.proxy import BffProxy
from udibo.oauth2.http import Request, Response
from udibo.oauth2.scope import Scope
from udibo.oauth2.server.resource_server import AuthenticatedContext, ResourceServer

_LOGGER: Final = logging.getLogger("udibo.oauth2")
_FORM_TYPE: Final = "application/x-www-form-urlencoded"

INTERNAL_ERROR: Final = Response(
    status=500,
    headers=(("content-type", "text/plain;charset=UTF-8"),),
    body=b"internal error",
)


def scope_of(scope: str | Scope | None) -> Scope | None:
    """``scope`` as a :class:`Scope`.

    Raises:
        TypeError: When ``scope`` is neither a string nor a ``Scope``.
        ScopeSyntaxError: When ``scope`` is a string that is not a valid scope.

    """
    if scope is None or isinstance(scope, Scope):
        return scope
    if not isinstance(scope, str):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("scope must be a str or a Scope")
    return Scope(scope)


def check_conditions(conditions: object) -> RequireConditions:
    """``conditions``, checked.

    Raises:
        TypeError: When ``conditions`` is not :class:`RequireConditions`.

    """
    if not isinstance(conditions, RequireConditions):
        raise TypeError("conditions must be RequireConditions")
    return conditions


def reads_token_body(
    method: str, content_type: str | None, content_length: str | None, limit: int
) -> bool:
    """Whether the body may present a form ``access_token``.

    Only a form ``POST`` of known size within ``limit`` does.

    A body too large, or of unknown length, presents no form token, so the
    request is refused, never wrongly accepted.
    """
    if method != "POST" or content_type is None or _FORM_TYPE not in content_type:
        return False
    return content_length is not None and content_length.isdigit() and int(content_length) <= limit


async def authenticate_resource(
    server: ResourceServer[Any, Any],
    request: Request,
    required: Scope | None,
    conditions: RequireConditions | None,
) -> AuthenticatedContext[Any, Any] | Response:
    """The request's context, or the resource server's refusal."""
    try:
        context = await server.authenticate(request, required)
        if conditions is not None:
            server.assert_authorized(context, conditions)
    except Exception as error:  # noqa: BLE001 - every refusal is answered
        return server.handle_auth_error(error)
    return context


def check_cached(
    server: ResourceServer[Any, Any],
    context: AuthenticatedContext[Any, Any],
    required: Scope | None,
    conditions: RequireConditions | None,
) -> Response | None:
    """Check a context an earlier guard of the same server stored; the refusal, if any."""
    try:
        if required is not None:
            server.assert_scope(context.scope, required)
        if conditions is not None:
            server.assert_authorized(context, conditions)
    except Exception as error:  # noqa: BLE001 - every refusal is answered
        return server.handle_auth_error(error)
    return None


def _too_large_answer(error: SessionCookieTooLargeError) -> Response:
    _LOGGER.error("the refreshed session cookie is too large", exc_info=error)
    return with_cookies(INTERNAL_ERROR, error.set_cookie_headers)


def with_cookies(response: Response, set_cookie_headers: tuple[str, ...]) -> Response:
    """``response`` with ``set_cookie_headers`` added."""
    if not set_cookie_headers:
        return response
    return Response(
        status=response.status,
        headers=(*response.headers, *(("set-cookie", value) for value in set_cookie_headers)),
        body=response.body,
    )


async def authenticate_bff(
    bff: Bff, request: Request, scope: Scope | None
) -> tuple[AuthenticatedContext[Any, Any] | None, Response | None, tuple[str, ...]]:
    """The context or the refusal, and the ``Set-Cookie`` headers for the view's answer.

    A refusal already carries its cookies.

    A refresh whose cookie no browser keeps is logged and answered ``500``
    with the session cookie cleared.
    """
    try:
        outcome = await bff.authenticate(request, scope=scope)
    except SessionCookieTooLargeError as error:
        return None, _too_large_answer(error), ()
    if outcome.refusal is not None:
        return None, with_cookies(outcome.refusal, outcome.set_cookie_headers), ()
    return outcome.context, None, outcome.set_cookie_headers


async def proxy_answer(proxy: BffProxy, request: Request) -> Response:
    """The proxy's answer; a session cookie too large is logged and answered ``500``."""
    try:
        return await proxy.handle(request)
    except SessionCookieTooLargeError as error:
        return _too_large_answer(error)


Converter = Callable[[], Request]

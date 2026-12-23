"""Django views and view decorators (the ``django`` extra).

The authorization server, the resource server and the backend-for-frontend
each plug into a URLconf:

.. code-block:: python

    from django.urls import include, path, re_path
    from udibo.oauth2.django import authorization_server_urls, bff_proxy, bff_urls, protect

    @protect(resource_server, "notes:read")
    async def notes(request):
        auth = get_context(request)
        ...

    urlpatterns = [
        path("", include(authorization_server_urls(server, authenticate_user=sign_in))),
        path("notes", notes),
        *bff_urls(bff),
        re_path(r"^api/", bff_proxy(proxy)),
    ]

**Under ASGI** (recommended) the views run on the server's event loop. **Under
WSGI** Django runs an async view on a new event loop per request, but the
package's stores, caches and locks belong to one loop, so every adapter sends
its work to a :class:`~udibo.oauth2.sync.LoopRunner` (by default
:func:`~udibo.oauth2.sync.default_runner`). A decorated sync view is checked
on the server's loop through ``asgiref``'s ``async_to_sync`` under ASGI, and
on the runner under WSGI. Callbacks such as ``authenticate_user`` run on that
loop, so they use Django's async APIs (``await request.auser()``,
``Model.objects.aget``); the Django request is in
``Request.extensions["django.request"]``.

The views are exempt from Django's CSRF middleware: the token endpoints are
called by clients, not browsers, and the BFF checks CSRF itself; so are the
views the guards decorate, which authenticate by bearer token or by the BFF's
own CSRF check. The request URL is built from Django's
:attr:`HttpRequest.scheme` (which honors ``SECURE_PROXY_SSL_HEADER``), the
host :meth:`HttpRequest.get_host` validates against ``ALLOWED_HOSTS`` (from
``X-Forwarded-Host`` when ``USE_X_FORWARDED_HOST`` is on) and the path as
sent (ASGI ``raw_path``, or ``RAW_URI`` / ``REQUEST_URI`` under WSGI where the
server provides one).
"""

from __future__ import annotations

import functools
import io
from collections.abc import Callable, Container, Coroutine, MutableMapping
from dataclasses import dataclass
from http.cookies import Morsel
from inspect import iscoroutinefunction
from typing import Any, Final, Protocol, TypeVar, cast

try:
    from asgiref.sync import async_to_sync
    from django.core.handlers.asgi import ASGIRequest
    from django.http import HttpRequest, HttpResponse, HttpResponseBase
    from django.urls import URLPattern, path
    from django.views.decorators.csrf import csrf_exempt
except ImportError as _error:  # pragma: no cover - the test environment has the extra
    raise ImportError("udibo.oauth2.django needs Django: install udibo-oauth2[django]") from _error

from udibo.oauth2._adapter import (
    authenticate_bff,
    authenticate_resource,
    check_cached,
    check_conditions,
    proxy_answer,
    reads_token_body,
    scope_of,
)
from udibo.oauth2._wsgi import absolute_url, headers_from_environ, target_from_environ
from udibo.oauth2.asgi import (
    _BAD_REQUEST,  # pyright: ignore[reportPrivateUsage]
    _TOO_LARGE,  # pyright: ignore[reportPrivateUsage]
    MalformedRequestError,
    RequestBodyTooLargeError,
    _path,  # pyright: ignore[reportPrivateUsage]
)
from udibo.oauth2.authorization import RequireConditions
from udibo.oauth2.bff.bff import Bff, answer_route
from udibo.oauth2.bff.proxy import BffProxy
from udibo.oauth2.endpoints import Endpoint
from udibo.oauth2.errors import InvalidRequestError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity._route_answers import TOO_LARGE as _IDENTITY_TOO_LARGE
from udibo.oauth2.identity.routes import IdentityRoutes
from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.server._asgi_routes import (
    Route,
    body_refusal,
    endpoint_routes,
    malformed_refusal,
    route_table,
)
from udibo.oauth2.server._asgi_routes import answer_route as answer_endpoint
from udibo.oauth2.server.authorization_server import (
    AuthenticateUser,
    AuthorizationServer,
    HandleConsent,
)
from udibo.oauth2.server.resource_server import AuthenticatedContext, ResourceServer
from udibo.oauth2.sync import LoopRunner, default_runner

__all__ = [
    "ViewDecorator",
    "authorization_server_urls",
    "bff_protect",
    "bff_proxy",
    "bff_urls",
    "endpoint_view",
    "from_django_request",
    "get_context",
    "identity_urls",
    "protect",
    "require",
    "to_django_response",
]

T = TypeVar("T")
View = TypeVar("View", bound=Callable[..., Any])


class ViewDecorator(Protocol):
    """A view decorator: it returns a view of the same type."""

    def __call__(self, view: View, /) -> View:
        """Guard ``view``."""
        ...


_CONTEXT_ATTRIBUTE: Final = "_udibo_oauth2_context"
_NOT_FOUND: Final = Response(
    status=404, headers=(("content-type", "text/plain;charset=UTF-8"),), body=b"404 Not Found"
)


# Conversion ----------------------------------------------------------------------


def _read_body(request: HttpRequest, limit: int) -> bytes:
    length = request.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > limit:
        raise RequestBodyTooLargeError(limit)
    if getattr(request, "_read_started", False) or hasattr(request, "_body"):
        # Something read the body already: use what Django kept.
        body = request.body
    else:
        # Read at most one byte past the limit, whatever DATA_UPLOAD_MAX_MEMORY_SIZE
        # says, then keep it as HttpRequest.body keeps it so the view can read it.
        body = request.read(limit + 1)
        request._body = body
        request._stream = io.BytesIO(body)
    if len(body) > limit:
        raise RequestBodyTooLargeError(limit)
    return body


def _url_and_headers(request: HttpRequest) -> tuple[str, tuple[tuple[str, str], ...]]:
    # The URL takes Django's scheme (SECURE_PROXY_SSL_HEADER) and the host
    # get_host() checked against ALLOWED_HOSTS (and took from X-Forwarded-Host
    # when USE_X_FORWARDED_HOST is on), raising DisallowedHost (answered 400).
    host = request.get_host()
    if isinstance(request, ASGIRequest):
        scope = cast("MutableMapping[str, Any]", request.scope)
        headers = tuple(
            (bytes(name).decode("latin-1"), bytes(value).decode("latin-1"))
            for name, value in scope.get("headers", ())
        )
        query = scope.get("query_string", b"")
        if isinstance(query, bytes):
            query = query.decode("latin-1")
        # Django's AsyncClient sends the query as a str; servers send bytes.
        target = _path(scope) + (f"?{query}" if query else "")
    else:
        headers = headers_from_environ(request.META)
        target = target_from_environ(request.META)
    return absolute_url(request.scheme or "http", host, target), headers


def from_django_request(
    request: HttpRequest, /, *, max_body_bytes: int | None = None, body: bytes | None = None
) -> Request:
    """Convert a Django request, its body read up to ``max_body_bytes``.

    With ``body``, that body is used and the request's own is not read.
    Without ``max_body_bytes`` either, the body is left empty.

    Raises:
        RequestBodyTooLargeError: When the body passes ``max_body_bytes``.
        MalformedRequestError: When the URL or a header is malformed.
        django.core.exceptions.DisallowedHost: When the host is not in ``ALLOWED_HOSTS``.

    """
    url, headers = _url_and_headers(request)
    if body is None:
        body = b"" if max_body_bytes is None else _read_body(request, max_body_bytes)
    extensions: dict[str, Any] = {"django.request": request}
    if isinstance(request, ASGIRequest):
        extensions["asgi.scope"] = request.scope
    try:
        return Request(
            method=request.method or "GET",
            url=url,
            headers=headers,
            body=body,
            extensions=extensions,
        )
    except ValueError as error:
        raise MalformedRequestError(str(error)) from error


class _SetCookie(Morsel[str]):
    """A ``Set-Cookie`` header Django sends exactly as built.

    Django's handlers send ``OutputString()``; its test client reads the key
    and value. Setting the cookie again (``response.set_cookie`` or
    ``delete_cookie``) turns it back into an ordinary morsel.
    """

    _header: str | None = None

    def __init__(self, header: str = "") -> None:
        super().__init__()
        name, _, rest = header.partition("=")
        value = rest.partition(";")[0].strip()
        object.__setattr__(self, "_key", name.strip())
        object.__setattr__(self, "_value", value)
        object.__setattr__(self, "_coded_value", value)
        self._header = header

    def set(self, key: str, val: str, coded_val: str) -> None:
        """Set the cookie as Django does; it is no longer sent as first built."""
        super().set(key, val, coded_val)
        self._header = None

    def OutputString(self, attrs: Container[str] | None = None) -> str:  # noqa: N802 - Morsel's name
        """The header value as built."""
        if self._header is None:
            return super().OutputString(attrs)
        return self._header

    def copy(self) -> _SetCookie:
        """A copy that keeps the header."""
        twin = _SetCookie()
        twin.__setstate__(self.__getstate__())
        twin.update(self)
        return twin

    def __getstate__(self) -> dict[str, Any]:
        """Morsel's state, with the header."""
        state = cast("dict[str, Any]", super().__getstate__())  # pyright: ignore[reportUnknownMemberType]
        return {**state, "header": self._header}

    def __setstate__(self, state: dict[str, Any]) -> None:
        """Restore Morsel's state and the header."""
        self._header = state.pop("header", None)
        super().__setstate__(state)  # type: ignore[misc]


def _add_set_cookies(response: HttpResponseBase, values: tuple[str, ...] | list[str]) -> None:
    for value in values:
        morsel = _SetCookie(value)
        key = morsel.key
        index = 0
        while key in response.cookies:
            index += 1
            key = f"{morsel.key}\x00{index}"
        cast("dict[str, Morsel[str]]", response.cookies)[key] = morsel


def to_django_response(response: Response, /) -> HttpResponse:
    """Convert a response, each ``Set-Cookie`` sent as built.

    Other repeated headers are joined with ``", "``. Django's default
    ``Content-Type`` is removed when ``response`` has none.
    """
    out = HttpResponse(content=response.body, status=response.status)
    del out["Content-Type"]
    cookies: list[str] = []
    joined: dict[str, list[str]] = {}
    for name, value in response.headers:
        if name == "set-cookie":
            cookies.append(value)
        elif name != "content-length":
            joined.setdefault(name, []).append(value)
    for name, values in joined.items():
        out[name] = ", ".join(values)
    _add_set_cookies(out, cookies)
    return out


# Running on the right loop -----------------------------------------------------


def _runner(runner: LoopRunner | None) -> LoopRunner:
    return default_runner() if runner is None else runner


async def _on_loop(
    request: HttpRequest, coroutine: Coroutine[Any, Any, T], runner: LoopRunner | None
) -> T:
    """Await ``coroutine`` on the server's loop (ASGI) or the runner's (WSGI)."""
    if isinstance(request, ASGIRequest):
        return await coroutine
    return await _runner(runner).run_async(coroutine)


def _blocking(
    request: HttpRequest,
    work: Callable[[Request], Coroutine[Any, Any, T]],
    converted: Request,
    runner: LoopRunner | None,
) -> T:
    """Run ``work`` from a sync view on the server's loop (ASGI) or the runner's (WSGI)."""
    if isinstance(request, ASGIRequest):
        return async_to_sync(work)(converted)
    return _runner(runner).run(work(converted))


def _check_runner(runner: object) -> None:
    if runner is not None and not isinstance(runner, LoopRunner):
        raise TypeError("runner must be a LoopRunner")


# The authorization server ------------------------------------------------------


def _endpoint_view(
    route: Route, limit: int, runner: LoopRunner | None
) -> Callable[[HttpRequest], Coroutine[Any, Any, HttpResponse]]:
    async def view(request: HttpRequest) -> HttpResponse:
        try:
            converted = from_django_request(request, max_body_bytes=limit)
        except RequestBodyTooLargeError:
            return to_django_response(body_refusal(limit))
        except MalformedRequestError as error:
            return to_django_response(malformed_refusal(str(error)))
        return to_django_response(
            await _on_loop(request, answer_endpoint(route, converted), runner)
        )

    return csrf_exempt(view)


def authorization_server_urls(
    server: AuthorizationServer[ClientT, UserT],
    /,
    *,
    authenticate_user: AuthenticateUser[ClientT, UserT],
    handle_consent: HandleConsent[ClientT, UserT] | None = None,
    runner: LoopRunner | None = None,
) -> list[URLPattern]:
    """URL patterns for every endpoint at its default path, as ``asgi_app`` serves them.

    Include them at the root, or under the prefix the issuer (or each
    ``*_endpoint`` option) names. A method an endpoint does not serve answers
    405 with ``Allow``; a ``GET`` endpoint answers ``HEAD`` too; a body past
    ``max_body_bytes`` is refused 413 before it is read.

    Raises:
        ValueError: When the server has ``throw_on_error`` set.
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    if server.throw_on_error:
        raise ValueError(
            "authorization_server_urls answers every error itself; unset throw_on_error"
        )
    _check_runner(runner)
    routes = route_table(
        cast("AuthorizationServer[Any, Any]", server),
        cast("AuthenticateUser[Any, Any]", authenticate_user),
        cast("HandleConsent[Any, Any] | None", handle_consent),
    )
    return [
        path(route_path.removeprefix("/"), _endpoint_view(route, server.max_body_bytes, runner))
        for route_path, route in routes.items()
    ]


def endpoint_view(
    server: AuthorizationServer[ClientT, UserT],
    endpoint: Endpoint,
    /,
    *,
    authenticate_user: AuthenticateUser[ClientT, UserT] | None = None,
    handle_consent: HandleConsent[ClientT, UserT] | None = None,
    runner: LoopRunner | None = None,
) -> Callable[[HttpRequest], Coroutine[Any, Any, HttpResponse]]:
    """One endpoint's view, to route at a path of your own (Hono's ``tokenHandler()`` and the rest).

    Answered as :func:`authorization_server_urls` answers it. Point the
    matching ``*_endpoint`` option (or the issuer) at the path, so discovery
    advertises it.

    Raises:
        ValueError: When the server has ``throw_on_error`` set.
        TypeError: When ``endpoint`` is the authorization endpoint and
            ``authenticate_user`` is missing, or ``runner`` is not a
            :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    if server.throw_on_error:
        raise ValueError("endpoint_view answers every error itself; unset throw_on_error")
    _check_runner(runner)
    if not isinstance(endpoint, Endpoint):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("endpoint must be an Endpoint")
    if endpoint is Endpoint.AUTHORIZATION and authenticate_user is None:
        raise TypeError("the authorization endpoint needs authenticate_user")
    routes = endpoint_routes(
        cast("AuthorizationServer[Any, Any]", server),
        cast("AuthenticateUser[Any, Any] | None", authenticate_user),
        cast("HandleConsent[Any, Any] | None", handle_consent),
    )
    return _endpoint_view(routes[endpoint], server.max_body_bytes, runner)


# The resource server -----------------------------------------------------------


def _stored(request: HttpRequest) -> tuple[object, AuthenticatedContext[Any, Any]] | None:
    return cast(
        "tuple[object, AuthenticatedContext[Any, Any]] | None",
        getattr(request, _CONTEXT_ATTRIBUTE, None),
    )


def get_context(request: HttpRequest, /) -> AuthenticatedContext[Any, Any]:
    """The context a :func:`protect`, :func:`require` or :func:`bff_protect` guard stored.

    Raises:
        LookupError: When no guard authenticated ``request``.

    """
    stored = _stored(request)
    if stored is None:
        raise LookupError("no udibo.oauth2 guard authenticated this request")
    return stored[1]


@dataclass(frozen=True, slots=True)
class _Accepted:
    owner: object
    context: AuthenticatedContext[Any, Any]
    set_cookie_headers: tuple[str, ...] = ()


_Prepare = Callable[[HttpRequest], "HttpResponse | Request | None"]
_Authenticate = Callable[[Request], Coroutine[Any, Any, "Response | _Accepted"]]
_COOKIES_ATTRIBUTE: Final = "_udibo_oauth2_set_cookies"


def _accept(request: HttpRequest, outcome: Response | _Accepted) -> HttpResponse | None:
    if isinstance(outcome, Response):
        return to_django_response(outcome)
    setattr(request, _CONTEXT_ATTRIBUTE, (outcome.owner, outcome.context))
    if outcome.set_cookie_headers:
        setattr(request, _COOKIES_ATTRIBUTE, outcome.set_cookie_headers)
    return None


def _add_guard_cookies(request: HttpRequest, response: object) -> None:
    cookies = cast("tuple[str, ...]", getattr(request, _COOKIES_ATTRIBUTE, ()))
    if cookies and isinstance(response, HttpResponseBase):
        _add_set_cookies(response, cookies)


def _resource_guard(
    server: ResourceServer[Any, Any],
    required: Scope | None,
    conditions: RequireConditions | None,
) -> tuple[_Prepare, _Authenticate]:
    def prepare(request: HttpRequest) -> HttpResponse | Request | None:
        stored = _stored(request)
        if stored is not None and stored[0] is server:
            refusal = check_cached(server, stored[1], required, conditions)
            return None if refusal is None else to_django_response(refusal)
        content_type = request.headers.get("content-type")
        length = request.headers.get("content-length")
        limit = server.max_token_body_bytes
        try:
            if reads_token_body(request.method or "GET", content_type, length, limit):
                return from_django_request(request, max_body_bytes=limit)
            return from_django_request(request)
        except (MalformedRequestError, RequestBodyTooLargeError):
            malformed = InvalidRequestError("malformed request")
            return to_django_response(server.handle_auth_error(malformed))

    async def authenticate(converted: Request) -> Response | _Accepted:
        outcome = await authenticate_resource(server, converted, required, conditions)
        return outcome if isinstance(outcome, Response) else _Accepted(server, outcome)

    return prepare, authenticate


def _decorator(
    prepare: _Prepare, authenticate: _Authenticate, runner: LoopRunner | None
) -> ViewDecorator:
    # The request is read in the view's own thread; only the core's coroutine
    # goes to the loop, so a slow client never holds the shared loop.
    def decorate(view: View) -> View:
        if iscoroutinefunction(view):

            @functools.wraps(view)
            async def guarded(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
                prepared = prepare(request)
                if isinstance(prepared, Request):
                    prepared = _accept(
                        request, await _on_loop(request, authenticate(prepared), runner)
                    )
                if prepared is not None:
                    return prepared
                response = await view(request, *args, **kwargs)
                _add_guard_cookies(request, response)
                return response

            guarded.csrf_exempt = True  # type: ignore[attr-defined]
            return cast("View", guarded)

        @functools.wraps(view)
        def guarded_sync(request: HttpRequest, *args: Any, **kwargs: Any) -> Any:
            prepared = prepare(request)
            if isinstance(prepared, Request):
                prepared = _accept(request, _blocking(request, authenticate, prepared, runner))
            if prepared is not None:
                return prepared
            response = view(request, *args, **kwargs)
            _add_guard_cookies(request, response)
            return response

        guarded_sync.csrf_exempt = True  # type: ignore[attr-defined]
        return cast("View", guarded_sync)

    return decorate


def protect(
    server: ResourceServer[ClientT, UserT],
    scope: str | Scope | None = None,
    /,
    *,
    runner: LoopRunner | None = None,
) -> ViewDecorator:
    """Decorate a view so its requests must present a token, with ``scope`` when given.

    A refused request is answered with the resource server's response and
    never reaches the view. An accepted one reaches it with the context
    available from :func:`get_context`; an inner guard of the same server
    reuses it. A form ``POST`` body is searched for ``access_token`` only
    when its ``Content-Length`` is within ``max_token_body_bytes``. Works on
    async and sync views.

    Raises:
        ScopeSyntaxError: When ``scope`` is a string that is not a valid scope.
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    required = scope_of(scope)
    _check_runner(runner)
    rs = cast("ResourceServer[Any, Any]", server)

    return _decorator(*_resource_guard(rs, required, None), runner)


def require(
    server: ResourceServer[ClientT, UserT],
    conditions: RequireConditions,
    /,
    *,
    runner: LoopRunner | None = None,
) -> ViewDecorator:
    """Decorate a view so its requests must present a token meeting ``conditions``.

    As :func:`protect`, with :meth:`ResourceServer.assert_authorized
    <udibo.oauth2.server.ResourceServer.assert_authorized>`.

    Raises:
        TypeError: When ``conditions`` is not :class:`~udibo.oauth2.RequireConditions`,
            or ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    checked = check_conditions(conditions)
    _check_runner(runner)
    rs = cast("ResourceServer[Any, Any]", server)

    return _decorator(*_resource_guard(rs, None, checked), runner)


# The backend-for-frontend -------------------------------------------------------


def bff_urls(bff: Bff, /, *, runner: LoopRunner | None = None) -> list[URLPattern]:
    """URL patterns for the BFF's routes (login, callback, logout, session, back-channel).

    Include them at the root: the routes are the BFF's ``paths``. An
    :class:`~udibo.oauth2.OAuth2Error` a route raises is logged and answered
    as problem JSON, as ``Bff.asgi()`` answers it; a body past
    ``Bff.max_body_bytes`` is answered 413.

    Raises:
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    _check_runner(runner)
    limit = bff.max_body_bytes

    async def view(request: HttpRequest) -> HttpResponse:
        try:
            converted = from_django_request(request, max_body_bytes=limit)
        except RequestBodyTooLargeError:
            return to_django_response(_TOO_LARGE)
        except MalformedRequestError:
            return to_django_response(_BAD_REQUEST)
        answer = await _on_loop(request, answer_route(bff, converted), runner)
        return to_django_response(_NOT_FOUND if answer is None else answer)

    routed = csrf_exempt(view)
    paths = bff.paths
    routes = [paths.login, paths.callback, paths.logout, paths.session]
    if bff.owns_path(paths.backchannel):
        routes.append(paths.backchannel)
    return [path(route.removeprefix("/"), routed) for route in routes]


def bff_protect(
    bff: Bff,
    scope: str | Scope | None = None,
    /,
    *,
    runner: LoopRunner | None = None,
) -> ViewDecorator:
    """Decorate a view so its requests must pass :meth:`Bff.authenticate`.

    See :meth:`Bff.authenticate <udibo.oauth2.bff.Bff.authenticate>`. A
    refused request is answered with the refusal; an accepted one reaches the
    view with its context available from :func:`get_context`. The
    ``Set-Cookie`` headers a refresh leaves are added to the view's response.
    A refresh whose cookie no browser keeps is logged and answered ``500``
    with the session cookie cleared. Works on async and sync views; for a
    class-based view, use Django's ``method_decorator``.

    Raises:
        ScopeSyntaxError: When ``scope`` is a string that is not a valid scope.
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    required = scope_of(scope)
    _check_runner(runner)

    def prepare(request: HttpRequest) -> HttpResponse | Request:
        try:
            return from_django_request(request)
        except MalformedRequestError:
            return to_django_response(_BAD_REQUEST)

    async def authenticate(converted: Request) -> Response | _Accepted:
        context, refusal, cookies = await authenticate_bff(bff, converted, required)
        if refusal is not None:
            return refusal
        assert context is not None
        return _Accepted(bff, context, cookies)

    return _decorator(prepare, authenticate, runner)


def bff_proxy(
    proxy: BffProxy, /, *, runner: LoopRunner | None = None
) -> Callable[[HttpRequest], Coroutine[Any, Any, HttpResponse]]:
    """A view that forwards to the proxy; route it with ``re_path`` on the prefix it strips.

    A body past ``proxy.max_request_bytes`` is answered 413. A refresh whose
    cookie no browser keeps is logged and answered ``500`` with the session
    cookie cleared.

    Raises:
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    _check_runner(runner)
    limit = proxy.max_request_bytes

    async def view(request: HttpRequest, *_args: Any, **_kwargs: Any) -> HttpResponse:
        try:
            converted = from_django_request(request, max_body_bytes=limit)
        except RequestBodyTooLargeError:
            return to_django_response(_TOO_LARGE)
        except MalformedRequestError:
            return to_django_response(_BAD_REQUEST)
        return to_django_response(await _on_loop(request, proxy_answer(proxy, converted), runner))

    return csrf_exempt(view)


# Identity routes ------------------------------------------------------------------


def identity_urls(
    routes: IdentityRoutes[Any], /, *, runner: LoopRunner | None = None
) -> list[URLPattern]:
    """URL patterns for the mounted :class:`~udibo.oauth2.identity.routes.IdentityRoutes`.

    Include them at the root: give the routes their ``prefix`` instead, since
    they match the whole path the client sent. The views are exempt from
    Django's CSRF middleware, because the routes run their own same-origin
    guard. A body past ``routes.max_body_bytes`` is answered ``413``
    ``{"error": "invalid_request"}``; a method a route does not take is
    answered ``404``, after the same-origin guard for an unsafe one.
    ``on_authenticated`` and ``session_user_id`` run on the core's loop and
    find the Django request under ``Request.extensions["django.request"]``;
    use Django's async APIs there.

    Raises:
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    _check_runner(runner)
    limit = routes.max_body_bytes

    async def view(request: HttpRequest) -> HttpResponse:
        try:
            converted = from_django_request(request, max_body_bytes=limit)
        except RequestBodyTooLargeError:
            return to_django_response(_IDENTITY_TOO_LARGE)
        except MalformedRequestError:
            return to_django_response(_BAD_REQUEST)
        answer = await _on_loop(request, routes.handle(converted), runner)
        return to_django_response(_NOT_FOUND if answer is None else answer)

    routed = csrf_exempt(view)
    return [path(route.removeprefix("/"), routed) for route in routes.mounted_paths]

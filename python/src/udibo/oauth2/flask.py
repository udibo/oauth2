"""Flask blueprints, views and view decorators (the ``flask`` extra).

The authorization server, the resource server and the backend-for-frontend
each plug into a Flask app:

.. code-block:: python

    from flask import Flask
    from udibo.oauth2.flask import (
        authorization_server_blueprint, bff_blueprint, bff_proxy, get_context, protect,
    )

    app = Flask(__name__)
    app.register_blueprint(authorization_server_blueprint(server, authenticate_user=sign_in))
    app.register_blueprint(bff_blueprint(bff))
    app.add_url_rule("/api/<path:rest>", view_func=bff_proxy(proxy))

    @app.get("/notes")
    @protect(resource_server, "notes:read")
    def notes():
        auth = get_context()
        ...

Flask runs views in threads with no event loop, while the package's stores,
caches and locks belong to one loop. Every view and decorator here reads the
request in its own thread, then sends the core's work to a
:class:`~udibo.oauth2.sync.LoopRunner` (by default
:func:`~udibo.oauth2.sync.default_runner`) and waits for it. Callbacks such as
``authenticate_user`` therefore run on that loop, not in the request's thread:
read what they need from ``Request.extensions["flask.request"]`` without
blocking. A decorated ``async def`` view is still run by Flask itself.

The request URL is built from :attr:`flask.Request.scheme`, the host
:attr:`flask.Request.host` and the path as sent (``RAW_URI`` /
``REQUEST_URI`` where the WSGI server provides one). Flask accepts any
``Host`` until ``TRUSTED_HOSTS`` is set, and the BFF builds its redirect URI
from that host when none is configured, so set ``TRUSTED_HOSTS`` in
production (a host it does not list is answered 400). Put
``werkzeug.middleware.proxy_fix.ProxyFix`` in front when a proxy terminates
TLS.

Put each guard below the route decorator, as in the example: above it,
Flask routes the unguarded view. Exempt the blueprints and views from a CSRF
extension such as Flask-WTF's ``CSRFProtect`` (``csrf.exempt(blueprint)``):
clients call the token endpoints, and the BFF checks CSRF itself. A
``before_request`` hook that parses ``request.form`` first consumes the body,
which the views then read as empty.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, Final, Protocol, TypeVar, cast

try:
    from flask import Blueprint, after_this_request, current_app, has_request_context
    from flask import Request as FlaskRequest
    from flask import Response as FlaskResponse
    from flask import request as current_request
    from werkzeug.exceptions import RequestEntityTooLarge
except ImportError as _error:  # pragma: no cover - the test environment has the extra
    raise ImportError("udibo.oauth2.flask needs Flask: install udibo-oauth2[flask]") from _error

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
)
from udibo.oauth2.authorization import RequireConditions
from udibo.oauth2.bff.bff import Bff, answer_route
from udibo.oauth2.bff.proxy import BffProxy
from udibo.oauth2.endpoints import ENDPOINTS, Endpoint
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
)
from udibo.oauth2.server._asgi_routes import (
    answer_route as answer_endpoint,
)
from udibo.oauth2.server.authorization_server import (
    AuthenticateUser,
    AuthorizationServer,
    HandleConsent,
)
from udibo.oauth2.server.resource_server import AuthenticatedContext, ResourceServer
from udibo.oauth2.sync import LoopRunner, default_runner

__all__ = [
    "PROXIED_METHODS",
    "ViewDecorator",
    "authorization_server_blueprint",
    "bff_blueprint",
    "bff_protect",
    "bff_proxy",
    "endpoint_view",
    "from_flask_request",
    "get_context",
    "identity_blueprint",
    "protect",
    "require",
    "to_flask_response",
]

T = TypeVar("T")
View = TypeVar("View", bound=Callable[..., Any])

PROXIED_METHODS: Final = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
"""The methods :func:`bff_proxy`'s view is routed for; the proxy answers others 405 itself."""

_ALL_METHODS: Final = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
# Kept in the WSGI environ, which belongs to one request; flask.g belongs to
# the app context, which requests handled inside one shared context share.
_CONTEXT_KEY: Final = "udibo.oauth2.context"
_NOT_FOUND: Final = Response(
    status=404, headers=(("content-type", "text/plain;charset=UTF-8"),), body=b"404 Not Found"
)


class ViewDecorator(Protocol):
    """A view decorator: it returns a view of the same type."""

    def __call__(self, view: View, /) -> View:
        """Guard ``view``."""
        ...


# Conversion ----------------------------------------------------------------------


def _read_body(request: FlaskRequest, limit: int) -> bytes:
    length = request.content_length
    if length is not None and length > limit:
        raise RequestBodyTooLargeError(limit)
    configured = request.max_content_length
    request.max_content_length = limit if configured is None else min(configured, limit)
    try:
        # Cached, so the view can still read the body or its form.
        body = request.get_data(cache=True)
    except RequestEntityTooLarge as error:
        raise RequestBodyTooLargeError(limit) from error
    if len(body) > limit:
        raise RequestBodyTooLargeError(limit)
    return body


def from_flask_request(
    request: FlaskRequest | None = None, /, *, max_body_bytes: int | None = None
) -> Request:
    """Convert a Flask request (the current one by default), its body read up to ``max_body_bytes``.

    Without ``max_body_bytes`` the body is left empty. The body is cached on
    the Flask request, so the view can still read it.

    Raises:
        RequestBodyTooLargeError: When the body passes ``max_body_bytes``.
        MalformedRequestError: When the URL or a header is malformed.
        werkzeug.exceptions.SecurityError: When the host is not in ``TRUSTED_HOSTS``.

    """
    flask_request = current_request if request is None else request
    environ = flask_request.environ
    url = absolute_url(flask_request.scheme, flask_request.host, target_from_environ(environ))
    body = b"" if max_body_bytes is None else _read_body(flask_request, max_body_bytes)
    try:
        return Request(
            method=flask_request.method,
            url=url,
            headers=headers_from_environ(environ),
            body=body,
            extensions={"flask.request": flask_request, "wsgi.environ": environ},
        )
    except ValueError as error:
        raise MalformedRequestError(str(error)) from error


def to_flask_response(response: Response, /) -> FlaskResponse:
    """Convert a response, every header pair kept (``Set-Cookie`` unjoined).

    Flask's default ``Content-Type`` is removed when ``response`` has none;
    ``Content-Length`` is Flask's own.
    """
    out = FlaskResponse(response=response.body, status=response.status)
    del out.headers["Content-Type"]
    for name, value in response.headers:
        if name != "content-length":
            out.headers.add(name, value)
    return out


# Running on the loop -------------------------------------------------------------


def _runner(runner: LoopRunner | None) -> LoopRunner:
    return default_runner() if runner is None else runner


def _check_runner(runner: object) -> None:
    if runner is not None and not isinstance(runner, LoopRunner):
        raise TypeError("runner must be a LoopRunner")


def _serve(
    limit: int,
    answer: Callable[[Request], Any],
    runner: LoopRunner | None,
    *,
    oauth_refusals: bool,
    too_large: Response = _TOO_LARGE,
) -> FlaskResponse:
    try:
        converted = from_flask_request(max_body_bytes=limit)
    except RequestBodyTooLargeError:
        return to_flask_response(body_refusal(limit) if oauth_refusals else too_large)
    except MalformedRequestError as error:
        return to_flask_response(malformed_refusal(str(error)) if oauth_refusals else _BAD_REQUEST)
    result = cast("Response | None", _runner(runner).run(answer(converted)))
    return to_flask_response(_NOT_FOUND if result is None else result)


# The authorization server ------------------------------------------------------


def _routed(view: Callable[..., FlaskResponse], name: str) -> Callable[..., FlaskResponse]:
    # Flask reads these when the view is routed without methods= or endpoint=.
    view.__name__ = view.__qualname__ = name
    view.methods = list(_ALL_METHODS)  # type: ignore[attr-defined]
    view.provide_automatic_options = False  # type: ignore[attr-defined]
    return view


def _endpoint_view(
    route: Route, limit: int, runner: LoopRunner | None, name: str
) -> Callable[..., FlaskResponse]:
    def view(**_kwargs: Any) -> FlaskResponse:
        return _serve(
            limit, lambda converted: answer_endpoint(route, converted), runner, oauth_refusals=True
        )

    return _routed(view, name)


def _routes(
    server: AuthorizationServer[ClientT, UserT],
    authenticate_user: AuthenticateUser[ClientT, UserT] | None,
    handle_consent: HandleConsent[ClientT, UserT] | None,
    runner: LoopRunner | None,
    caller: str,
) -> dict[Endpoint, Route]:
    if server.throw_on_error:
        raise ValueError(f"{caller} answers every error itself; unset throw_on_error")
    _check_runner(runner)
    return endpoint_routes(
        cast("AuthorizationServer[Any, Any]", server),
        cast("AuthenticateUser[Any, Any] | None", authenticate_user),
        cast("HandleConsent[Any, Any] | None", handle_consent),
    )


def authorization_server_blueprint(
    server: AuthorizationServer[ClientT, UserT],
    /,
    *,
    authenticate_user: AuthenticateUser[ClientT, UserT],
    handle_consent: HandleConsent[ClientT, UserT] | None = None,
    runner: LoopRunner | None = None,
    name: str = "udibo_oauth2",
) -> Blueprint:
    """A blueprint serving every endpoint at its default path, as ``asgi_app`` serves it.

    Register it at the root, or with the ``url_prefix`` the issuer (or each
    ``*_endpoint`` option) names. A method an endpoint does not serve answers
    405 with ``Allow``; a ``GET`` endpoint answers ``HEAD`` too; a body past
    ``max_body_bytes`` is refused 413 before it is read.

    Raises:
        ValueError: When the server has ``throw_on_error`` set.
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    if authenticate_user is None:  # pyright: ignore[reportUnnecessaryComparison]
        raise TypeError("authorization_server_blueprint needs authenticate_user")
    routes = _routes(
        server, authenticate_user, handle_consent, runner, "authorization_server_blueprint"
    )
    blueprint = Blueprint(name, __name__)
    for endpoint, route in routes.items():
        # Every method reaches the view, which answers 405 with Allow itself.
        blueprint.add_url_rule(
            ENDPOINTS[endpoint].path,
            endpoint=endpoint.value,
            view_func=_endpoint_view(
                route, server.max_body_bytes, runner, f"udibo_oauth2_{endpoint.value}"
            ),
        )
    return blueprint


def endpoint_view(
    server: AuthorizationServer[ClientT, UserT],
    endpoint: Endpoint,
    /,
    *,
    authenticate_user: AuthenticateUser[ClientT, UserT] | None = None,
    handle_consent: HandleConsent[ClientT, UserT] | None = None,
    runner: LoopRunner | None = None,
) -> Callable[..., FlaskResponse]:
    """One endpoint's view, to route at a path of your own (Hono's ``tokenHandler()`` and the rest).

    The view carries its own ``methods`` (all of them: it answers 405 with
    ``Allow`` itself) and endpoint name (``udibo_oauth2_<endpoint>``), so
    ``app.add_url_rule(path, view_func=view)`` routes it. Point the matching
    ``*_endpoint`` option (or the issuer) at the path, so discovery
    advertises it.

    Raises:
        ValueError: When the server has ``throw_on_error`` set.
        TypeError: When ``endpoint`` is the authorization endpoint and
            ``authenticate_user`` is missing, or ``runner`` is not a
            :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    if not isinstance(endpoint, Endpoint):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("endpoint must be an Endpoint")
    if endpoint is Endpoint.AUTHORIZATION and authenticate_user is None:
        raise TypeError("the authorization endpoint needs authenticate_user")
    routes = _routes(server, authenticate_user, handle_consent, runner, "endpoint_view")
    return _endpoint_view(
        routes[endpoint], server.max_body_bytes, runner, f"udibo_oauth2_{endpoint.value}"
    )


# Guards ------------------------------------------------------------------------


def get_context() -> AuthenticatedContext[Any, Any]:
    """The context a :func:`protect`, :func:`require` or :func:`bff_protect` guard stored.

    Raises:
        LookupError: When no guard authenticated the current request.

    """
    if not has_request_context():
        raise LookupError("no request is being handled")
    stored = _stored()
    if stored is None:
        raise LookupError("no udibo.oauth2 guard authenticated this request")
    return stored[1]


def _stored() -> tuple[object, AuthenticatedContext[Any, Any]] | None:
    return cast(
        "tuple[object, AuthenticatedContext[Any, Any]] | None",
        current_request.environ.get(_CONTEXT_KEY),
    )


def _store(owner: object, context: AuthenticatedContext[Any, Any]) -> None:
    current_request.environ[_CONTEXT_KEY] = (owner, context)


def _add_cookies(cookies: tuple[str, ...]) -> None:
    if not cookies:
        return

    # Added however the response is made: by the view, an abort() or an
    # error handler, so a rotated refresh token always reaches the browser.
    @after_this_request
    def add(response: FlaskResponse) -> FlaskResponse:
        for value in cookies:
            response.headers.add("set-cookie", value)
        return response


def _guard(
    check: Callable[[], FlaskResponse | None],
) -> ViewDecorator:
    def decorate(view: View) -> View:
        @functools.wraps(view)
        def guarded(*args: Any, **kwargs: Any) -> Any:
            refusal = check()
            if refusal is not None:
                return refusal
            return current_app.ensure_sync(view)(*args, **kwargs)

        return cast("View", guarded)

    return decorate


def _resource_check(
    server: ResourceServer[Any, Any],
    required: Scope | None,
    conditions: RequireConditions | None,
    runner: LoopRunner | None,
) -> Callable[[], FlaskResponse | None]:
    def check() -> FlaskResponse | None:
        stored = _stored()
        if stored is not None and stored[0] is server:
            refusal = check_cached(server, stored[1], required, conditions)
            return None if refusal is None else to_flask_response(refusal)
        request = current_request
        limit = server.max_token_body_bytes
        length = request.headers.get("content-length")
        try:
            if reads_token_body(request.method, request.headers.get("content-type"), length, limit):
                converted = from_flask_request(max_body_bytes=limit)
            else:
                converted = from_flask_request()
        except (MalformedRequestError, RequestBodyTooLargeError):
            malformed = InvalidRequestError("malformed request")
            return to_flask_response(server.handle_auth_error(malformed))
        outcome = _runner(runner).run(
            authenticate_resource(server, converted, required, conditions)
        )
        if isinstance(outcome, Response):
            return to_flask_response(outcome)
        _store(server, outcome)
        return None

    return check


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
    when its ``Content-Length`` is within ``max_token_body_bytes``.

    Put it below the route decorator (``@app.get(...)`` first, then the
    guard): above it, Flask routes the undecorated view and nothing is
    guarded.

    Raises:
        ScopeSyntaxError: When ``scope`` is a string that is not a valid scope.
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    required = scope_of(scope)
    _check_runner(runner)
    return _guard(_resource_check(cast("ResourceServer[Any, Any]", server), required, None, runner))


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

    Put it below the route decorator (``@app.get(...)`` first, then the
    guard): above it, Flask routes the undecorated view and nothing is
    guarded.

    Raises:
        TypeError: When ``conditions`` is not :class:`~udibo.oauth2.RequireConditions`,
            or ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    checked = check_conditions(conditions)
    _check_runner(runner)
    return _guard(_resource_check(cast("ResourceServer[Any, Any]", server), None, checked, runner))


# The backend-for-frontend -------------------------------------------------------


def bff_blueprint(
    bff: Bff, /, *, runner: LoopRunner | None = None, name: str = "udibo_oauth2_bff"
) -> Blueprint:
    """A blueprint serving the BFF's routes (login, callback, logout, session, back-channel).

    Register it without a ``url_prefix``: the routes are the BFF's ``paths``,
    matched against the whole path the client sent, so an app mounted under
    a WSGI ``SCRIPT_NAME`` (``DispatcherMiddleware``, ``ProxyFix(x_prefix=...)``)
    must include the mount in ``paths``, or every route answers 404.
    An :class:`~udibo.oauth2.OAuth2Error` a route raises is logged and
    answered as problem JSON, as ``Bff.asgi()`` answers it; a body past
    ``Bff.max_body_bytes`` is answered 413.

    Raises:
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    _check_runner(runner)
    limit = bff.max_body_bytes

    def view() -> FlaskResponse:
        return _serve(
            limit, lambda converted: answer_route(bff, converted), runner, oauth_refusals=False
        )

    paths = bff.paths
    routes = [paths.login, paths.callback, paths.logout, paths.session]
    if bff.owns_path(paths.backchannel):
        routes.append(paths.backchannel)
    blueprint = Blueprint(name, __name__)
    for index, route in enumerate(routes):
        blueprint.add_url_rule(
            route,
            endpoint=f"route_{index}",
            view_func=view,
            methods=list(_ALL_METHODS),
            provide_automatic_options=False,
        )
    return blueprint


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
    ``Set-Cookie`` headers a refresh leaves are added to the response,
    including one an ``abort()`` or error handler makes. A refresh whose
    cookie no browser keeps is logged and answered ``500`` with the session
    cookie cleared.

    Put it below the route decorator (``@app.get(...)`` first, then the
    guard): above it, Flask routes the undecorated view and nothing is
    guarded.

    Raises:
        ScopeSyntaxError: When ``scope`` is a string that is not a valid scope.
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    required = scope_of(scope)
    _check_runner(runner)

    def check() -> FlaskResponse | None:
        try:
            converted = from_flask_request()
        except MalformedRequestError:
            return to_flask_response(_BAD_REQUEST)
        context, refusal, cookies = _runner(runner).run(authenticate_bff(bff, converted, required))
        if refusal is not None:
            return to_flask_response(refusal)
        assert context is not None
        _store(bff, context)
        _add_cookies(cookies)
        return None

    return _guard(check)


def bff_proxy(
    proxy: BffProxy, /, *, runner: LoopRunner | None = None
) -> Callable[..., FlaskResponse]:
    """A view that forwards to the proxy; route it on the prefix it strips.

    The view carries :data:`PROXIED_METHODS` as its ``methods`` and the
    endpoint name ``udibo_oauth2_bff_proxy``; pass ``endpoint=`` to route two
    proxies. ``strip_prefix`` is matched against the whole path the client
    sent, ``SCRIPT_NAME`` included.

    A body past ``proxy.max_request_bytes`` is answered 413. A refresh whose
    cookie no browser keeps is logged and answered ``500`` with the session
    cookie cleared.

    Raises:
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    _check_runner(runner)
    limit = proxy.max_request_bytes

    def view(**_kwargs: Any) -> FlaskResponse:
        return _serve(
            limit, lambda converted: proxy_answer(proxy, converted), runner, oauth_refusals=False
        )

    routed = _routed(view, "udibo_oauth2_bff_proxy")
    routed.methods = list(PROXIED_METHODS)  # type: ignore[attr-defined]
    return routed


# Identity routes ------------------------------------------------------------------


def identity_blueprint(
    routes: IdentityRoutes[Any],
    /,
    *,
    runner: LoopRunner | None = None,
    name: str = "udibo_oauth2_identity",
) -> Blueprint:
    """A blueprint serving the mounted :class:`~udibo.oauth2.identity.routes.IdentityRoutes`.

    Register it without a ``url_prefix``: give the routes their ``prefix``
    instead, since they match the whole path the client sent. A body past
    ``routes.max_body_bytes`` is answered ``413`` ``{"error":
    "invalid_request"}``; a method a route does not take is answered ``404``,
    after the same-origin guard for an unsafe one. ``on_authenticated`` and
    ``session_user_id`` run on the core's loop and find the Flask request
    under ``Request.extensions["flask.request"]``.

    Raises:
        TypeError: When ``runner`` is not a :class:`~udibo.oauth2.sync.LoopRunner`.

    """
    _check_runner(runner)
    limit = routes.max_body_bytes

    def view() -> FlaskResponse:
        return _serve(
            limit,
            routes.handle,
            runner,
            oauth_refusals=False,
            too_large=_IDENTITY_TOO_LARGE,
        )

    blueprint = Blueprint(name, __name__)
    for index, route in enumerate(routes.mounted_paths):
        blueprint.add_url_rule(
            route,
            endpoint=f"route_{index}",
            view_func=view,
            methods=list(_ALL_METHODS),
            provide_automatic_options=False,
        )
    return blueprint

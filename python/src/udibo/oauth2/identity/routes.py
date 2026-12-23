"""Routes for the password flows of an :class:`~udibo.oauth2.identity.IdentityService`.

:class:`IdentityRoutes` answers five ``POST`` routes by calling the service:
``/signup``, ``/signin``, ``/password/reset-request``, ``/password/reset`` and
``/email/verify``. It is TypeScript's ``honoIdentityRoutes`` without the
framework: :meth:`IdentityRoutes.handle` answers a :class:`~udibo.oauth2.http.Request`,
:meth:`IdentityRoutes.asgi` serves the routes as ASGI, and the Django and
Flask adapters mount them with ``identity_urls`` and ``identity_blueprint``.
The service stays the real API: call it from your own views for anything
these routes do not do.

Only the password path is mounted, by design. MFA, passwordless sign-in and
external (social or OIDC) sign-in carry policy the routes cannot guess, such
as when a challenge is due, how an enumeration-safe answer looks and how an
external account is linked: call their services from your own views.

Sessions stay in your app. ``/signup`` and ``/signin`` call your
``on_authenticated(request, user, action)`` hook on success, which signs the
user in and returns the response; without the hook those two routes are not
mounted. ``/email/verify`` reads the signed-in user through
``session_user_id(request)`` and is mounted only with it.

Bodies are JSON or ``application/x-www-form-urlencoded``; answers are small
JSON objects (``{"ok": true}`` or ``{"error": code}``). A form ``POST`` is what
a cross-site page can forge, so the routes refuse requests a browser reports
as cross-site; see :class:`IdentityCsrfOptions`.

.. code-block:: python

    from udibo.oauth2.http import Response
    from udibo.oauth2.identity.routes import IdentityRoutes

    async def signed_in(request, user, action):
        return Response(status=303, headers=(("location", "/"), session_cookie(user)))

    routes = IdentityRoutes(identity, on_authenticated=signed_in, prefix="/auth")
    app = routes.asgi(app)  # the five routes under /auth, every other request to app
"""

from __future__ import annotations

import enum
import inspect
import math
import re
from collections.abc import Awaitable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Final, Generic, Protocol, TypeVar, cast, overload

from udibo.oauth2 import _json
from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import ASGIApp, AsgiApp, AsgiMiddleware
from udibo.oauth2.defaults import DEFAULT_MAX_REQUEST_BODY_BYTES
from udibo.oauth2.http import Request, Response
from udibo.oauth2.identity._route_answers import TOO_LARGE as _TOO_LARGE
from udibo.oauth2.identity._route_answers import error, json_response
from udibo.oauth2.identity.errors import IdentityError, IdentityErrorCode, identity_error_status
from udibo.oauth2.identity.service import (
    EmailVerified,
    IdentityService,
    IdentityUser,
    U,
    VerifyEmailRefusal,
)
from udibo.oauth2.text import decode_form

__all__ = [
    "IdentityAction",
    "IdentityCsrfOptions",
    "IdentityPaths",
    "IdentityRoutes",
    "OnAuthenticated",
    "SessionUserId",
]

_STRING_FIELDS: Final = frozenset({"password", "identifier", "email", "token"})
_SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})
_FORM_TYPE: Final = "application/x-www-form-urlencoded"
_NOT_FOUND: Final = Response(
    status=404, headers=(("content-type", "text/plain;charset=UTF-8"),), body=b"404 Not Found"
)


class IdentityAction(enum.StrEnum):
    """Which route authenticated the user passed to ``on_authenticated``."""

    SIGN_UP = "signUp"
    SIGN_IN = "signIn"


U_contra = TypeVar("U_contra", bound=IdentityUser, contravariant=True)


class OnAuthenticated(Protocol[U_contra]):
    """Signs in a user ``/signup`` or ``/signin`` authenticated and answers the request."""

    def __call__(
        self, request: Request, user: U_contra, action: IdentityAction, /
    ) -> Response | Awaitable[Response]:
        """Create the app's session for ``user`` and return the response, such as a redirect."""
        ...


class SessionUserId(Protocol):
    """Reads the id of the user the app has signed in on ``request``, or ``None``."""

    def __call__(self, request: Request, /) -> str | None | Awaitable[str | None]:
        """The signed-in user's id, or ``None`` when the request has no session."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityPaths:
    """The paths :class:`IdentityRoutes` answers, each under its ``prefix``.

    Attributes:
        sign_up: ``POST`` sign-up.
        sign_in: ``POST`` sign-in.
        request_password_reset: ``POST`` password reset request (enumeration-safe).
        reset_password: ``POST`` password reset (spends the token).
        verify_email: ``POST`` email verification (spends the token); mounted
            only with ``session_user_id``.

    """

    sign_up: str = "/signup"
    sign_in: str = "/signin"
    request_password_reset: str = "/password/reset-request"
    reset_password: str = "/password/reset"
    verify_email: str = "/email/verify"

    def __post_init__(self) -> None:
        """Check that every path is absolute.

        Raises:
            ValueError: When a path does not start with ``/``.

        """
        for name in (
            "sign_up",
            "sign_in",
            "request_password_reset",
            "reset_password",
            "verify_email",
        ):
            _check_path(f"paths.{name}", getattr(self, name))


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityCsrfOptions:
    """The same-origin guard :class:`IdentityRoutes` puts in front of its routes.

    The routes carry no token of their own, so the guard reads what the
    browser says about the request. A ``Sec-Fetch-Site`` of ``same-origin`` or
    ``none`` passes; any other value is refused unless ``Origin`` is in
    ``allowed_origins``. A browser too old to send ``Sec-Fetch-Site`` falls
    back to ``Origin``: one in ``allowed_origins`` passes, and so does the
    routes' own origin, or an ``https`` page on their host when they see an
    ``http`` URL behind a TLS-terminating proxy (an ``http`` page is refused
    when they see ``https``). A request with neither header (curl, a server,
    a native app) passes, since forging a request needs a browser. A refusal
    is ``403`` ``{"error": "forbidden_origin"}`` before the body is used.

    Attributes:
        enabled: ``False`` turns the guard off, only for when something in
            front of the routes already stops cross-site requests.
        allowed_origins: More origins allowed to post, as exact
            ``scheme://host[:port]`` strings, for a sign-in page served from
            another origin than the routes.

    """

    enabled: bool = True
    allowed_origins: Sequence[str] = field(default=())

    def __post_init__(self) -> None:
        """Keep ``allowed_origins`` as a tuple.

        Raises:
            TypeError: When ``enabled`` is not a ``bool`` or an origin is not a string.
            ValueError: When an origin is not a serialized ``scheme://host[:port]``.

        """
        if not isinstance(self.enabled, bool):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("csrf.enabled must be True or False")
        if isinstance(self.allowed_origins, str):
            raise TypeError("csrf.allowed_origins must be a sequence of origins, not one string")
        origins = tuple(self.allowed_origins)
        if not all(isinstance(origin, str) for origin in origins):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("csrf.allowed_origins must hold strings")
        for origin in origins:
            parsed = parse_url(origin)
            if parsed is None or parsed.origin != origin or origin == "null":
                raise ValueError(
                    "csrf.allowed_origins entries must be serialized origins such as "
                    f"https://app.example.com, got {origin!r}"
                )
        object.__setattr__(self, "allowed_origins", origins)


# Characters a path matches as sent: no percent-encoding, and nothing Django
# or Flask would read as a converter.
_PATH: Final = re.compile(r"/[A-Za-z0-9\-._~!$&'()*+,;=:@/]*")


def _check_path(name: str, value: object) -> None:
    if not isinstance(value, str) or _PATH.fullmatch(value) is None:
        raise ValueError(
            f"{name} must be a path starting with / of unreserved characters, got {value!r}"
        )


_json_response = json_response
_error = error


def _js_string(value: object) -> str:
    """``String(value)`` for a value ``JSON.parse`` gives (never ``None`` at the top)."""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int | float):
        try:
            number = float(value)
        except OverflowError:
            number = math.inf if value > 0 else -math.inf
        if math.isinf(number):
            return "Infinity" if number > 0 else "-Infinity"
        return _json._float(number)  # pyright: ignore[reportPrivateUsage]
    if isinstance(value, list):
        items = cast("list[object]", value)
        return ",".join("" if item is None else _js_string(item) for item in items)
    return "[object Object]"


def _read_body(request: Request) -> dict[str, object]:
    """The body as TypeScript's ``readBody`` reads it; ``{}`` when it does not parse."""
    content_type = request.header("content-type") or ""
    text = request.body.decode("utf-8", "replace")
    if "application/json" in content_type:
        try:
            parsed = _json.loads(text.removeprefix("\ufeff"))
        except ValueError:
            return {}
        if not isinstance(parsed, dict):
            return {}
        fields = cast("dict[str, object]", parsed)
        return {
            key: _js_string(value) if key in _STRING_FIELDS and value is not None else value
            for key, value in fields.items()
            if key != "__proto__"
        }
    if content_type.split(";", 1)[0].strip(" \t").lower() != _FORM_TYPE:
        return {}
    return {key: value for key, value in decode_form(text) if key != "__proto__"}


def _text(body: dict[str, object], name: str) -> str:
    value = body.get(name)
    return value if isinstance(value, str) else ""


def _is_own_origin(origin: str, request_url: str) -> bool:
    origin_url = parse_url(origin)
    request = parse_url(request_url)
    if origin_url is None or request is None or origin_url.host != request.host:
        return False
    return origin_url.protocol == request.protocol or (
        origin_url.protocol == "https:" and request.protocol == "http:"
    )


def _is_trusted_origin(request: Request, allowed: frozenset[str]) -> bool:
    origin = request.header("origin")
    site = request.header("sec-fetch-site")
    if site:
        return site in ("same-origin", "none") or (origin is not None and origin in allowed)
    if not origin:
        return True
    return origin in allowed or _is_own_origin(origin, request.url)


class IdentityRoutes(Generic[U]):
    """The password-flow routes over an :class:`~udibo.oauth2.identity.IdentityService`.

    A JSON body keeps each field's type except ``password``, ``identifier``,
    ``email`` and ``token``, which become strings as JavaScript's ``String``
    makes them (``12345`` is ``"12345"``, so the length policy applies to
    it); on ``/signup`` every other field goes to ``sign_up`` as the profile.
    A JSON body that is not an object reads as empty. A form body is all
    strings; a multipart body reads as empty, where TypeScript's
    ``formData()`` also parses multipart. A body past ``max_body_bytes`` is
    answered ``413`` ``{"error": "invalid_request"}`` without calling the
    service. An :class:`~udibo.oauth2.identity.IdentityError` the service
    raises is answered ``{"error": code}`` with its status, and a
    ``Retry-After`` for a rate limit. Any other exception propagates.
    """

    __slots__ = (
        "_allowed_origins",
        "_csrf",
        "_max_body_bytes",
        "_on_authenticated",
        "_paths",
        "_prefix",
        "_routes",
        "_service",
        "_session_user_id",
    )

    def __init__(
        self,
        service: IdentityService[U],
        /,
        *,
        on_authenticated: OnAuthenticated[U] | None = None,
        session_user_id: SessionUserId | None = None,
        paths: IdentityPaths | None = None,
        prefix: str = "",
        csrf: IdentityCsrfOptions | None = None,
        max_body_bytes: int = DEFAULT_MAX_REQUEST_BODY_BYTES,
    ) -> None:
        """Mount the routes ``on_authenticated`` and ``session_user_id`` allow.

        Args:
            service: The identity service the routes call.
            on_authenticated: Signs in the user ``/signup`` or ``/signin``
                authenticated and returns the response; both routes are
                mounted only with it.
            session_user_id: Reads the signed-in user's id for
                ``/email/verify``, which is mounted only with it. A link
                verifies only for the account it was issued to: with no
                session the route answers ``401`` ``{"error":
                "sign_in_required"}``, with another account's ``403``
                ``{"error": "wrong_account"}``, and the link stays unspent.
            paths: The routes' paths; the defaults otherwise.
            prefix: Put before every path, such as ``"/auth"``.
            csrf: The same-origin guard, on by default.
            max_body_bytes: The most bytes a route reads, 64 KiB by default.
                Every route reads its body before anyone is authenticated,
                so this bounds what an anonymous request makes the server
                buffer.

        Raises:
            TypeError: When a hook is not callable, ``csrf`` or ``paths`` has
                the wrong type, or ``max_body_bytes`` is not an ``int``.
            ValueError: When ``max_body_bytes`` is not positive, ``prefix`` is
                neither empty nor a path without a trailing ``/``, or two
                mounted routes share a path.

        """
        for name, hook in (
            ("on_authenticated", on_authenticated),
            ("session_user_id", session_user_id),
        ):
            if hook is not None and not callable(hook):
                raise TypeError(f"{name} must be callable")
        if csrf is not None and not isinstance(csrf, IdentityCsrfOptions):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(
                "csrf must be an IdentityCsrfOptions; pass IdentityCsrfOptions(enabled=False) "
                "to turn the guard off"
            )
        if paths is not None and not isinstance(paths, IdentityPaths):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("paths must be an IdentityPaths")
        if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("max_body_bytes must be an int")
        if max_body_bytes <= 0:
            raise ValueError(f"max_body_bytes must be a positive integer, got {max_body_bytes}")
        if prefix:
            _check_path("prefix", prefix)
            if prefix.endswith("/"):
                raise ValueError(f"prefix must not end with /, got {prefix!r}")
        chosen = IdentityPaths() if paths is None else paths
        csrf = IdentityCsrfOptions() if csrf is None else csrf
        self._service = service
        self._on_authenticated = on_authenticated
        self._session_user_id = session_user_id
        self._csrf = csrf.enabled
        self._allowed_origins = frozenset(csrf.allowed_origins)
        self._max_body_bytes = max_body_bytes
        mounted: list[tuple[str, str]] = []
        if on_authenticated is not None:
            mounted += [("sign_up", chosen.sign_up), ("sign_in", chosen.sign_in)]
        mounted += [
            ("request_password_reset", chosen.request_password_reset),
            ("reset_password", chosen.reset_password),
        ]
        if session_user_id is not None:
            mounted.append(("verify_email", chosen.verify_email))
        routes: dict[str, str] = {}
        for route, route_path in mounted:
            full = prefix + route_path
            if full in routes:
                raise ValueError(f"paths.{route} repeats the path of paths.{routes[full]}: {full}")
            routes[full] = route
        self._paths = chosen
        self._prefix = prefix
        self._routes = routes

    @property
    def paths(self) -> IdentityPaths:
        """The routes' paths, without the prefix."""
        return self._paths

    @property
    def prefix(self) -> str:
        """What is put before every path."""
        return self._prefix

    @property
    def max_body_bytes(self) -> int:
        """The most bytes a route reads from a request body."""
        return self._max_body_bytes

    @property
    def mounted_paths(self) -> tuple[str, ...]:
        """The full paths of the routes mounted, prefix included."""
        return tuple(self._routes)

    def owns_path(self, path: str, /) -> bool:
        """Whether ``path`` is one of the mounted routes."""
        return path in self._routes

    @overload
    def asgi(self, /) -> AsgiApp: ...

    @overload
    def asgi(self, app: ASGIApp, /) -> AsgiMiddleware: ...

    def asgi(self, app: ASGIApp | None = None, /) -> AsgiMiddleware | AsgiApp:
        """Serve the routes as ASGI.

        With ``app``, the routes answer their own paths and every other
        request (and a method a route does not take) reaches ``app``.
        Without, every other request is answered ``404``. A body past
        ``max_body_bytes`` is answered ``413`` ``{"error": "invalid_request"}``.
        """
        limit = self._max_body_bytes
        if app is not None:
            return AsgiMiddleware(
                app, self.handle, claims=self.owns_path, max_body_bytes=limit, too_large=_TOO_LARGE
            )

        async def answer(request: Request) -> Response:
            response = await self.handle(request)
            return _NOT_FOUND if response is None else response

        return AsgiApp(answer, max_body_bytes=limit, too_large=_TOO_LARGE)

    async def handle(self, request: Request, /) -> Response | None:
        """Answer a request to a mounted route, or return ``None`` for any other.

        A request with an unsafe method to a mounted path is checked by the
        same-origin guard first, so a cross-site ``PUT`` is refused rather
        than passed on; ``GET``, ``HEAD`` and ``OPTIONS`` are left to the
        router.

        Raises:
            TypeError: When ``on_authenticated`` returns something other than
                a :class:`~udibo.oauth2.http.Response`, or ``session_user_id``
                something other than a string or ``None``.

        """
        parsed = parse_url(request.url)
        route = None if parsed is None else self._routes.get(parsed.pathname)
        if route is None:
            return None
        if (
            self._csrf
            and request.method not in _SAFE_METHODS
            and not _is_trusted_origin(request, self._allowed_origins)
        ):
            return _error(IdentityErrorCode.FORBIDDEN_ORIGIN)
        if request.method != "POST":
            return None
        if len(request.body) > self._max_body_bytes:
            return _TOO_LARGE
        answer = {
            "sign_up": self._sign_up,
            "sign_in": self._sign_in,
            "request_password_reset": self._request_password_reset,
            "reset_password": self._reset_password,
            "verify_email": self._verify_email,
        }[route]
        try:
            return await answer(request, _read_body(request))
        except IdentityError as error:
            return _identity_error(error)

    async def _request_password_reset(self, _request: Request, body: dict[str, object]) -> Response:
        await self._service.request_password_reset(_text(body, "email"))
        return _json_response(200, {"ok": True})

    async def _reset_password(self, _request: Request, body: dict[str, object]) -> Response:
        user_id = await self._service.reset_password(
            token=_text(body, "token"), password=_text(body, "password")
        )
        if user_id is None:
            return _error("invalid_token", 400)
        return _json_response(200, {"ok": True})

    async def _sign_up(self, request: Request, body: dict[str, object]) -> Response:
        password = body.pop("password", None)
        if not isinstance(password, str) or not password:
            return _error("invalid_request", 400)
        user = await self._service.sign_up(password=password, profile=body)
        return await self._authenticated(request, user, IdentityAction.SIGN_UP)

    async def _sign_in(self, request: Request, body: dict[str, object]) -> Response:
        user = await self._service.sign_in(
            identifier=_text(body, "identifier"), password=_text(body, "password")
        )
        if user is None:
            return _error("invalid_credentials", 401)
        return await self._authenticated(request, user, IdentityAction.SIGN_IN)

    async def _authenticated(self, request: Request, user: U, action: IdentityAction) -> Response:
        hook = self._on_authenticated
        assert hook is not None  # the route is mounted only with the hook
        answer = hook(request, user, action)
        response = await answer if inspect.isawaitable(answer) else answer
        if not isinstance(response, Response):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("on_authenticated must return a udibo.oauth2.http.Response")
        return response

    async def _verify_email(self, request: Request, body: dict[str, object]) -> Response:
        reader = self._session_user_id
        assert reader is not None  # the route is mounted only with the reader
        answer = reader(request)
        user_id = await answer if inspect.isawaitable(answer) else answer
        if user_id is not None and not isinstance(user_id, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("session_user_id must return a user id string or None")
        result = await self._service.verify_email(_text(body, "token"), session_user_id=user_id)
        if isinstance(result, EmailVerified):
            return _json_response(200, {"ok": True, "userId": result.user_id})
        if result is VerifyEmailRefusal.SIGN_IN_REQUIRED:
            return _error("sign_in_required", 401)
        if result is VerifyEmailRefusal.WRONG_ACCOUNT:
            return _error("wrong_account", 403)
        return _error(f"token_{result.value}", 400)


def _identity_error(error: IdentityError) -> Response:
    response = _error(str(error.code), identity_error_status(error.code))
    retry_after = error.retry_after
    if retry_after is None:
        return response
    seconds = math.ceil(retry_after / timedelta(seconds=1))
    return Response(
        status=response.status,
        headers=(*response.headers, ("retry-after", str(seconds))),
        body=response.body,
    )

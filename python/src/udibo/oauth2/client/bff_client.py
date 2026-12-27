"""A client for one user's session with a Backend-for-Frontend.

The BFF holds the tokens; this client only talks to the BFF's ``/auth/*``
routes and its proxied API with the user's session cookie, so it never sees
a token. In TypeScript, ``BffClient`` runs in the browser; in Python it is the
server-side caller of a BFF for one user, such as a server-rendered page
calling the BFF on the user's behalf, a command-line tool, or a test.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Final, Self

from ada_url import URLSearchParams
from aiohttp import CookieJar
from yarl import URL

from udibo.oauth2._url import URL as URL_
from udibo.oauth2._url import parse_url
from udibo.oauth2.client import _http
from udibo.oauth2.client.base import (
    SIGNED_OUT,
    LoginRedirect,
    LogoutRedirect,
    SessionState,
    UserInfoClaims,
)
from udibo.oauth2.client.events import (
    ErrorEvent,
    EventBus,
    LoggedOutEvent,
    OAuth2ClientEvent,
    OAuth2ClientEventListener,
    Subscription,
)
from udibo.oauth2.errors import OAuth2Error, ServerError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import (
    _FRAMING_HEADERS,  # pyright: ignore[reportPrivateUsage]
    DEFAULT_HTTP_TIMEOUT,
    AiohttpTransport,
    HttpLimits,
    HttpTransport,
)
from udibo.oauth2.url import login_continuation

__all__ = ["BffClient", "BffCsrfHeader", "BffEndpoints"]

_LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "[::1]"})
# The host as written, so 127.1 or 0x7f000001 is not taken for loopback.
_LOOPBACK_PREFIX: Final = re.compile(
    r"http://(localhost|127\.0\.0\.1|\[::1\])([:/]|\Z)", re.IGNORECASE
)
_SESSION: Final = "BFF session endpoint"
_LOGOUT: Final = "BFF logout route"
_SAFE_METHODS: Final = frozenset({"GET", "HEAD"})
_FETCH_METHODS: Final = frozenset({"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"})
# A route path: printable ASCII other than space, with no query or fragment.
_PATH: Final = re.compile(r"/(?!/)[!$%&'()*+,\-./0-9:;=@A-Z_a-z~]*\Z")
_QUERY: Final = re.compile(r"[!$%&'()*+,\-./0-9:;=?@A-Z_a-z~]*\Z")


@dataclass(frozen=True, slots=True, kw_only=True)
class BffEndpoints:
    """Where the BFF is and the paths of its session routes.

    Attributes:
        base_url: The absolute URL the BFF is mounted under, such as
            ``"https://app.example.com"`` or ``"https://app.example.com/bff"``:
            ``https``, or ``http`` on ``localhost``, ``127.0.0.1`` or
            ``[::1]``, with no user information, query or fragment. Required,
            since a server has no page origin to resolve paths against.
        login: The login route.
        logout: The logout route.
        session: The ``GET`` session route.

    Each path starts with a single ``/`` and has no query, fragment,
    whitespace or control character.

    """

    base_url: str
    login: str = "/auth/login"
    logout: str = "/auth/logout"
    session: str = "/auth/session"

    def __post_init__(self) -> None:
        """Check the base URL and paths.

        Raises:
            ValueError: When ``base_url`` is not a trusted absolute URL, or a
                path is not a plain path starting with a single ``/``.

        """
        url = parse_url(self.base_url) if isinstance(self.base_url, str) else None  # pyright: ignore[reportUnnecessaryIsInstance]
        if (
            url is None
            or url.username
            or url.password
            or url.search
            or url.hash
            or "#" in self.base_url
            or "?" in self.base_url
            or not url.hostname
            or not (
                url.protocol == "https:"
                or (
                    url.protocol == "http:"
                    and url.hostname in _LOOPBACK_HOSTS
                    and _LOOPBACK_PREFIX.match(self.base_url) is not None
                )
            )
        ):
            raise ValueError(
                "base_url must be an https URL (or http on localhost, 127.0.0.1 or [::1]) "
                "without user information, a query or a fragment"
            )
        for name in ("login", "logout", "session"):
            value = getattr(self, name)
            if not isinstance(value, str) or _PATH.match(value) is None:
                raise ValueError(
                    f"{name} must be a path starting with a single /, with no query or fragment"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class BffCsrfHeader:
    """The header sent on credentialed requests so the BFF's CSRF guard accepts them.

    Defaults to ``x-csrf: 1``, the BFF's default. Set ``enabled=False`` to
    send none, only when the BFF disables its check.
    """

    enabled: bool = True
    """Whether to send the header; turn it off only when the BFF disables its check."""
    name: str = "x-csrf"
    """The header name."""
    value: str = "1"
    """The header value."""

    def __post_init__(self) -> None:
        """Check the header.

        Raises:
            TypeError: When ``enabled`` is not a bool.
            ValueError: When the name or value cannot be sent as a header.

        """
        if not isinstance(self.enabled, bool):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("enabled must be a bool")
        if self.enabled:
            # Request checks the name and value as it would any header.
            Request(method="GET", url="https://x.invalid/", headers=((self.name, self.value),))


def _origin(url: str) -> str:
    parsed = parse_url(url)
    return "" if parsed is None else parsed.origin


class BffClient:
    """One user's client for a BFF's session routes and proxied API.

    Nothing here calls the authorization server. :meth:`get_session` and
    :meth:`fetch` send requests with the session cookie this client keeps
    from the BFF's answers, and :meth:`login` and :meth:`logout` only build
    BFF URLs. There is no token storage and no access token to read; for
    those, use :class:`~udibo.oauth2.client.DirectClient`.

    Keep one client per user: its cookie jar is that user's session. Use it
    from one event loop and thread, like its transport. Close it with
    :meth:`aclose` (or ``async with``) when it created its transport.
    """

    __slots__ = (
        "_authorize_path",
        "_base",
        "_csrf",
        "_endpoints",
        "_events",
        "_jar",
        "_origin",
        "_owned",
        "_timeout",
        "_transport",
    )

    def __init__(
        self,
        *,
        endpoints: BffEndpoints,
        authorize_path: str | None = None,
        csrf_header: BffCsrfHeader | None = None,
        transport: HttpTransport | None = None,
        timeout: timedelta | None = None,
    ) -> None:
        """Build a client against the BFF at ``endpoints.base_url``.

        Args:
            endpoints: Where the BFF is and its route paths.
            authorize_path: The authorization endpoint's path (or URL), so
                :meth:`login_continuation` resumes an in-flight authorize URL.
            csrf_header: The header for the BFF's CSRF guard; ``x-csrf: 1``
                by default.
            transport: Sends the requests; a default one, which may reach
                private addresses since the BFF is configured, when ``None``.
            timeout: The deadline for each request; 30 seconds by default.

        Raises:
            TypeError: When an option has the wrong type.
            ValueError: When ``timeout`` is not positive.

        """
        if not isinstance(endpoints, BffEndpoints):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("endpoints must be a BffEndpoints")
        if csrf_header is not None and not isinstance(csrf_header, BffCsrfHeader):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(
                "csrf_header must be a BffCsrfHeader; "
                "pass BffCsrfHeader(enabled=False) to send none"
            )
        if authorize_path is not None and not isinstance(authorize_path, str):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("authorize_path must be a str")
        if timeout is None:
            seconds = DEFAULT_HTTP_TIMEOUT.total_seconds()
        elif not isinstance(timeout, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("timeout must be a timedelta")
        else:
            seconds = timeout.total_seconds()
            if not seconds > 0:
                raise ValueError("timeout must be positive")
        self._endpoints = endpoints
        self._base = endpoints.base_url.removesuffix("/")
        self._origin = _origin(endpoints.base_url)
        self._authorize_path = authorize_path
        header = csrf_header or BffCsrfHeader()
        self._csrf: tuple[tuple[str, str], ...] = (
            ((header.name.lower(), header.value),) if header.enabled else ()
        )
        self._owned = transport is None
        self._transport: HttpTransport = (
            AiohttpTransport(allow_private_network=True) if transport is None else transport
        )
        self._timeout = seconds
        self._events = EventBus()
        self._jar: CookieJar | None = None

    async def aclose(self) -> None:
        """Close the transport this client created; one it was given stays open."""
        if self._owned and isinstance(self._transport, AiohttpTransport):
            await self._transport.aclose()

    async def __aenter__(self) -> Self:
        """Return the client; leaving the block closes what it owns."""
        return self

    async def __aexit__(self, *_exc: object) -> None:
        """Close the transport this client created."""
        await self.aclose()

    # Events -------------------------------------------------------------------

    def subscribe(self, listener: OAuth2ClientEventListener, /) -> Subscription:
        """Call ``listener`` with each ``logged_out`` and ``error`` event until unsubscribed."""
        return self._events.subscribe(listener)

    def _emit(self, event: OAuth2ClientEvent) -> None:
        self._events.emit(event)

    # URLs ---------------------------------------------------------------------

    def _url(self, path: str, return_to: str | None) -> str:
        url = f"{self._base}{path}"
        if return_to:
            query = URLSearchParams("")
            query.set("return_to", return_to)
            url = f"{url}?{query}"
        return url

    async def login(self, *, return_to: str | None = None) -> LoginRedirect:
        """Return the BFF login URL; ``return_to`` goes as ``return_to``, for the BFF to check."""
        return LoginRedirect(url=self._url(self._endpoints.login, return_to))

    async def logout(self, *, return_to: str | None = None) -> LogoutRedirect:
        """End the session and return where to send the browser next.

        This client holds the session cookie, so it ends the session itself:
        it ``POST``s to the BFF's logout route, keeps the cookie deletion the
        BFF answers with, and emits ``logged_out`` (reason ``"user"``). The
        returned URL is the BFF's redirect: ``return_to`` as the BFF checked
        it, or the identity provider's end-session URL.

        Raises:
            OAuth2Error: ``temporarily_unavailable`` when the BFF cannot be
                reached, ``server_error`` when it does not answer with a
                redirect. The session may still be live then.

        """
        request = Request(
            method="POST",
            url=self._url(self._endpoints.logout, return_to),
            headers=(*self._csrf, ("origin", self._origin)),
        )
        response = await self._send(request, _LOGOUT)
        location = response.header("location")
        target = (
            parse_url(location, request.url)
            if 300 <= response.status < 400 and location is not None
            else None
        )
        if target is None:
            raise _http.upstream(
                ServerError(
                    f"the {_LOGOUT} answered HTTP {response.status} without a redirect, so the "
                    "session may still be live"
                )
            )
        self._emit(LoggedOutEvent(reason="user"))
        return LogoutRedirect(url=target.href)

    def login_continuation(self, return_to: str | None) -> str:
        """The URL that resumes an in-flight authorize URL or starts a BFF login toward it."""
        return login_continuation(
            return_to,
            authorize_endpoint=self._authorize_path,
            login_path=f"{self._base}{self._endpoints.login}",
            default_return_to="/",
        )

    # Cookies ------------------------------------------------------------------

    def _cookie_jar(self) -> CookieJar:
        # Built on first use: aiohttp's jar needs the running loop.
        if self._jar is None:
            host = parse_url(self._origin)
            secure = [self._origin] if host is not None and host.protocol == "http:" else []
            # Browsers treat loopback http as a secure context, so a Secure or
            # __Host- session cookie still comes back to a development BFF.
            self._jar = CookieJar(unsafe=True, treat_as_secure_origin=secure)
        return self._jar

    def _with_cookies(self, request: Request) -> Request:
        """``request`` with the jar's cookies, unless the caller set a Cookie header."""
        cookies = self._cookie_jar().filter_cookies(URL(request.url, encoded=True))
        if not cookies or request.header("cookie") is not None:
            return request
        header = "; ".join(f"{name}={morsel.value}" for name, morsel in cookies.items())
        return Request(
            method=request.method,
            url=request.url,
            headers=(*request.headers, ("cookie", header)),
            body=request.body,
        )

    def _store_cookies(self, url: str, response: Response) -> None:
        # aiohttp reads each header as a browser would: unknown attributes
        # are ignored, and a Domain or Path for another place is refused.
        self._cookie_jar().update_cookies_from_headers(
            list(response.header_values("set-cookie")), URL(url, encoded=True)
        )

    async def _send(
        self, request: Request, what: str, limits: HttpLimits | None = None
    ) -> Response:
        limits = limits or HttpLimits(
            timeout=timedelta(seconds=self._timeout), max_response_bytes=_http.MAX_RESPONSE_BYTES
        )
        response = await _http.send(
            self._transport,
            self._with_cookies(request),
            what,
            timeout=limits.timeout.total_seconds(),
            max_response_bytes=limits.max_response_bytes,
        )
        self._store_cookies(request.url, response)
        return response

    # Session ------------------------------------------------------------------

    async def get_session(self) -> SessionState:
        """Probe the BFF's session route; never raises.

        A ``401`` is signed out. An unreachable BFF, another status, a
        redirect, or a body that is not a well-formed session object reads
        as signed out too, and emits an ``error`` event. Only a session with
        ``isAuthenticated: true`` carries ``user``, ``sessionExpiresIn`` and
        ``logoutUrl``.
        """
        return await self._probe(quiet=False)

    async def renew_session(self) -> SessionState:
        """Probe the session again without emitting ``error``; the BFF owns token renewal."""
        return await self._probe(quiet=True)

    async def get_user(self) -> UserInfoClaims | None:
        """The signed-in user's claims from the session probe, or ``None``."""
        return (await self.get_session()).user

    async def _probe(self, *, quiet: bool) -> SessionState:
        try:
            return await self._read_session()
        except Exception as error:  # noqa: BLE001 - the probe never raises
            if not quiet:
                self._emit(ErrorEvent(error))
            return SIGNED_OUT

    async def _read_session(self) -> SessionState:
        request = Request(
            method="GET",
            url=f"{self._base}{self._endpoints.session}",
            headers=(("accept", "application/json"), *self._csrf),
        )
        response = await self._send(request, _SESSION)
        if response.status == 401:
            return SIGNED_OUT
        if 300 <= response.status < 400:
            raise _http.upstream(
                ServerError(
                    f"the {_SESSION} answered with a redirect (HTTP {response.status}), which "
                    "this client refuses to follow"
                )
            )
        body = _http.receive_json(response, _SESSION)
        return self._session_of(body)

    def _session_of(self, body: Mapping[str, object]) -> SessionState:
        authenticated = body.get("isAuthenticated")
        if authenticated is False or authenticated is None:
            return SIGNED_OUT
        if authenticated is not True:
            raise _invalid("isAuthenticated is not a boolean")
        user = body.get("user")
        if user is not None and not isinstance(user, dict):
            raise _invalid("user is not an object")
        expires_in = body.get("sessionExpiresIn")
        if expires_in is not None and (
            isinstance(expires_in, bool) or not isinstance(expires_in, int)
        ):
            raise _invalid("sessionExpiresIn is not an integer")
        logout_url = body.get("logoutUrl")
        if logout_url is not None and not (
            isinstance(logout_url, str) and self._same_origin_path(logout_url)
        ):
            raise _invalid("logoutUrl is not a path or URL on the BFF's origin")
        return SessionState(
            is_authenticated=True,
            user=None if user is None else dict(user),  # pyright: ignore[reportUnknownArgumentType]
            session_expires_in=expires_in,
            logout_url=logout_url,
        )

    def _same_origin_path(self, value: str) -> bool:
        if value.startswith("/"):
            path, _, query = value.partition("?")
            return _PATH.match(path) is not None and _QUERY.match(query) is not None
        url = parse_url(value)
        return url is not None and url.origin == self._origin and _origin_url_ok(url, value)

    # Requests -----------------------------------------------------------------

    async def fetch(self, request: Request, /, *, limits: HttpLimits | None = None) -> Response:
        """Send ``request`` to the BFF with the session cookie and the CSRF header.

        The request must be for the BFF's origin, so the cookie and header
        never go elsewhere. A CSRF header the caller set is kept, and a
        request other than ``GET`` or ``HEAD`` carries the BFF's origin as
        ``Origin``. Redirects are returned, not followed. A ``401`` emits
        ``logged_out`` (reason ``"session_expired"``) and is returned as is.

        Args:
            request: The request, with an absolute URL on the BFF's origin.
            limits: The deadline and body size; the client's ``timeout`` and
                64 KiB by default, as ``DirectClient.fetch`` reads.

        Raises:
            ValueError: When the request is for another origin, its URL
                carries user information or a fragment, its method is not an
                upper-case Fetch method, or it sets ``Host`` or a framing
                header (``Content-Length``, ``Transfer-Encoding`` and the
                hop-by-hop ones).
            OAuth2Error: ``temporarily_unavailable`` when the BFF cannot be
                reached, ``server_error`` when its response is too large.

        """
        url = parse_url(request.url)
        if url is None or url.origin != self._origin or not _origin_url_ok(url, request.url):
            raise ValueError("BffClient sends requests only to the BFF's origin")
        if request.method not in _FETCH_METHODS:
            raise ValueError(
                "BffClient sends only DELETE, GET, HEAD, OPTIONS, PATCH, POST or PUT, in upper case"
            )
        names = {name for name, _ in request.headers}
        framing = sorted(names & _FRAMING_HEADERS)
        if framing:
            raise ValueError(f"BffClient sets these headers itself: {', '.join(framing)}")
        extra = [(name, value) for name, value in self._csrf if name not in names]
        if request.method not in _SAFE_METHODS and "origin" not in names:
            extra.append(("origin", self._origin))
        sent = Request(
            method=request.method,
            url=url.href,
            headers=(*request.headers, *extra),
            body=request.body,
        )
        response = await self._send(sent, "BFF", limits)
        if response.status == 401:
            self._emit(LoggedOutEvent(reason="session_expired"))
        return response


def _origin_url_ok(url: URL_, raw: str) -> bool:
    return not (url.username or url.password or url.hash or "#" in raw)


def _invalid(problem: str) -> OAuth2Error:
    return _http.upstream(ServerError(f"the {_SESSION} answered a malformed session: {problem}"))

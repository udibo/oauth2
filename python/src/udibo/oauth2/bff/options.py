"""The settings a :class:`~udibo.oauth2.bff.Bff` is built from."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from typing import Any, Final, Literal

from udibo.oauth2.bff.cookies import CookieOptions
from udibo.oauth2.client.base import SessionState
from udibo.oauth2.client.direct_client import LogoutTokenSubject
from udibo.oauth2.http import Response
from udibo.oauth2.server.dpop import DpopReplayStore
from udibo.oauth2.server.resource_server import AuthenticatedContext

__all__ = [
    "DEFAULT_BACKCHANNEL_MAX_BODY_BYTES",
    "DEFAULT_LOGIN_STATE_TTL",
    "DEFAULT_REFRESH_SKEW",
    "BackchannelLogoutOptions",
    "BackchannelLogoutSubject",
    "BffAuthentication",
    "BffCallbackError",
    "BffCookieOptions",
    "BffCsrfOptions",
    "BffPaths",
    "RotatedCookieGrace",
    "SessionCookieTooLargeError",
    "SessionMode",
    "SessionRead",
    "VerifyLogoutToken",
]

DEFAULT_LOGIN_STATE_TTL: Final = timedelta(minutes=10)
"""How long the login-state cookie binding a sign-in to its browser lives by default."""

DEFAULT_REFRESH_SKEW: Final = timedelta(seconds=30)
"""How long before the access token expires the BFF refreshes it by default."""

DEFAULT_BACKCHANNEL_MAX_BODY_BYTES: Final = 65_536
"""The largest back-channel logout request body read by default."""


class SessionMode(StrEnum):
    """Whether the BFF owns its sessions or shares a session cookie with the application."""

    OWN = "own"
    """The BFF owns its sessions: a sign-in replaces one, and ``session_max_age`` bounds it."""
    SHARED = "shared"
    """The application owns the session: a sign-in updates the session the cookie names."""


@dataclass(frozen=True, slots=True, kw_only=True)
class BffCookieOptions(CookieOptions):
    """Attribute overrides for the session cookie; the login-state cookie follows the attributes.

    Attributes:
        http_only: Whether the session cookie is ``HttpOnly``.
        max_age: The session cookie's ``Max-Age``: ``None`` takes it from
            ``session_max_age``; ``"session"`` makes a browser-session cookie.

    """

    http_only: bool = True
    max_age: timedelta | Literal["session"] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class BffCsrfOptions:
    """The CSRF header the BFF requires on credentialed requests.

    Attributes:
        enabled: Whether the header is required. Turn it off only when the
            application enforces CSRF protection itself.
        header_name: The header's name, matched case-insensitively.
        header_value: The exact value required; any non-empty value when ``None``.

    """

    enabled: bool = True
    header_name: str = "x-csrf"
    header_value: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class BffPaths:
    """Where the BFF's routes are served.

    Every path must sit under ``base_path``; set ``base_path`` to ``""`` to
    place them anywhere.
    """

    base_path: str = "/auth"
    """The prefix every BFF route sits under; ``""`` places them anywhere."""
    login: str = "/auth/login"
    """Starts a sign-in: redirects the browser to the authorization server."""
    callback: str = "/auth/callback"
    """Receives the authorization response and finishes the sign-in. Register it as the client's
    redirect URI.
    """
    logout: str = "/auth/logout"
    """Ends the session and redirects to the provider's end-session endpoint when it has one."""
    session: str = "/auth/session"
    """Answers the signed-in user and session state as JSON."""
    backchannel: str = "/auth/backchannel"
    """Receives OpenID Connect back-channel logout tokens from the provider."""


BackchannelLogoutSubject = LogoutTokenSubject
"""Whom a validated logout token signs out: :class:`~udibo.oauth2.client.LogoutTokenSubject`.

``sid`` names one identity provider session; ``sub`` alone, every session of that user.
"""


VerifyLogoutToken = Callable[
    [str], "Awaitable[BackchannelLogoutSubject | None] | BackchannelLogoutSubject | None"
]


@dataclass(frozen=True, slots=True, kw_only=True)
class BackchannelLogoutOptions:
    """The OpenID Connect Back-Channel Logout receiver.

    Attributes:
        verify_logout_token: Validates a logout token and returns whom it
            signs out, or ``None`` to refuse it. By default the BFF's client
            verifies it with the keys it verifies ID tokens with
            (:meth:`~udibo.oauth2.client.DirectClient.verify_logout_token`).
            A replacement must check the signature and every claim rule
            itself.
        max_body_bytes: The largest request body read.
        replay_store: Spends each verified token's ``jti`` (as
            ``logout-token:<jti>``, until its ``exp`` plus clock tolerance), so a replayed token
            is refused with ``400 invalid_request``. While it is set, a token
            without a ``jti`` or ``exp`` is refused. ``None`` (the default)
            does not detect replay. Share one store across instances behind
            a load balancer.

    """

    verify_logout_token: VerifyLogoutToken | None = None
    max_body_bytes: int = DEFAULT_BACKCHANNEL_MAX_BODY_BYTES
    replay_store: DpopReplayStore | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class RotatedCookieGrace:
    """How long a session cookie a refresh replaced still leads to its successor.

    A request that left the browser before the refresh answered still
    carries the old cookie; within ``ttl`` it is served with the new session
    rather than refreshing again.
    """

    ttl: timedelta = timedelta(seconds=10)
    """How long a replaced session cookie still leads to its successor."""
    max_entries: int = 1000
    """The most replaced cookies remembered at once; the oldest is forgotten first."""


@dataclass(frozen=True, slots=True, kw_only=True)
class BffCallbackError:
    """Why the callback refused a sign-in, for ``on_callback_error``.

    Attributes:
        error: The OAuth 2.0 error code.
        error_description: A description safe to show.
        cause: The exception behind it, for logging; never show it.

    """

    error: str
    error_description: str
    cause: BaseException | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionRead:
    """The session state of a request, with the cookies reading it set.

    Copy ``set_cookie_headers`` onto the response: reading can end an
    expired session and clear its cookie.
    """

    state: SessionState
    """The request's session state."""
    set_cookie_headers: tuple[str, ...] = ()
    """``Set-Cookie`` values to copy onto the response; reading can end an expired session and clear
    its cookie.
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class BffAuthentication:
    """The outcome of :meth:`Bff.authenticate <udibo.oauth2.bff.Bff.authenticate>`.

    Exactly one of ``context`` and ``refusal`` is set. Copy
    ``set_cookie_headers`` onto the response either way: authenticating can
    refresh the session and replace its cookie, or end it and clear the cookie.

    Attributes:
        context: The authenticated request's context.
        refusal: The response that refuses the request: the resource
            server's challenge, a ``403`` for a failed CSRF check, or a ``502``
            when the session's tokens could not be refreshed.
        set_cookie_headers: The ``Set-Cookie`` headers authenticating left.

    """

    context: AuthenticatedContext[Any, Any] | None = None
    refusal: Response | None = None
    set_cookie_headers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """Refuse an outcome that is not exactly one of a context and a refusal.

        Raises:
            ValueError: When both or neither are set.

        """
        if (self.context is None) == (self.refusal is None):
            raise ValueError("BffAuthentication holds exactly one of context and refusal")


class SessionCookieTooLargeError(Exception):
    """The session store produced a cookie no browser is required to keep."""

    def __init__(self, size: int, limit: int, *, set_cookie_headers: tuple[str, ...] = ()) -> None:
        """Describe a session cookie of ``size`` bytes over ``limit``.

        Args:
            size: The cookie's name and value in bytes.
            limit: The most every browser keeps.
            set_cookie_headers: The ``Set-Cookie`` headers that clear the
                session cookie, when a refresh raised it. Send them with the
                error response, or the browser keeps sending the old cookie.

        """
        super().__init__(
            f"The session cookie would be {size} bytes, over the {limit}-byte limit for a "
            "cookie's name and value that every browser stores (RFC 6265 section 6.1 "
            "guarantees 4096 bytes with its attributes), so the browser would drop it. The "
            "session store put the whole session in the cookie. Most often the access token "
            "is too large, such as one signed with ML-DSA: issue this client opaque access "
            "tokens, or use a stateful SessionStore that keeps tokens on the server and puts "
            "only a session id in the cookie."
        )
        self.size = size
        self.limit = limit
        self.set_cookie_headers = set_cookie_headers

    def __reduce__(self) -> tuple[Any, ...]:
        """Pickle with the size, limit and ``Set-Cookie`` headers."""
        return (
            _rebuild_too_large,
            (self.size, self.limit, self.set_cookie_headers),
        )


def _rebuild_too_large(
    size: int, limit: int, set_cookie_headers: tuple[str, ...]
) -> SessionCookieTooLargeError:
    return SessionCookieTooLargeError(size, limit, set_cookie_headers=set_cookie_headers)

"""The settings a :class:`~udibo.oauth2.bff.Bff` is built from."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from typing import Final, Literal

from udibo.oauth2.bff.cookies import CookieOptions
from udibo.oauth2.client.base import SessionState

__all__ = [
    "DEFAULT_BACKCHANNEL_MAX_BODY_BYTES",
    "DEFAULT_LOGIN_STATE_TTL",
    "DEFAULT_REFRESH_SKEW",
    "BackchannelLogoutOptions",
    "BackchannelLogoutSubject",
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
    login: str = "/auth/login"
    callback: str = "/auth/callback"
    logout: str = "/auth/logout"
    session: str = "/auth/session"
    backchannel: str = "/auth/backchannel"


@dataclass(frozen=True, slots=True, kw_only=True)
class BackchannelLogoutSubject:
    """Whom a validated logout token signs out.

    ``sid`` names one identity provider session; ``sub`` alone, every session of that user.
    """

    sub: str | None = None
    sid: str | None = None


VerifyLogoutToken = Callable[
    [str], "Awaitable[BackchannelLogoutSubject | None] | BackchannelLogoutSubject | None"
]


@dataclass(frozen=True, slots=True, kw_only=True)
class BackchannelLogoutOptions:
    """The OpenID Connect Back-Channel Logout receiver.

    Attributes:
        verify_logout_token: Validates a logout token (signature, ``iss``,
            ``aud``, ``iat``, ``exp``, the back-channel ``events`` member and
            no ``nonce``) and returns whom it signs out, or ``None`` to refuse it.
        max_body_bytes: The largest request body read.

    """

    verify_logout_token: VerifyLogoutToken
    max_body_bytes: int = DEFAULT_BACKCHANNEL_MAX_BODY_BYTES


@dataclass(frozen=True, slots=True, kw_only=True)
class RotatedCookieGrace:
    """How long a session cookie a refresh replaced still leads to its successor.

    A request that left the browser before the refresh answered still
    carries the old cookie; within ``ttl`` it is served with the new session
    rather than refreshing again.
    """

    ttl: timedelta = timedelta(seconds=10)
    max_entries: int = 1000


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
    set_cookie_headers: tuple[str, ...] = ()


class SessionCookieTooLargeError(Exception):
    """The session store produced a cookie no browser is required to keep."""

    def __init__(self, size: int, limit: int) -> None:
        """Describe a session cookie of ``size`` bytes over ``limit``."""
        super().__init__(
            f"The session cookie would be {size} bytes, over the {limit}-byte limit for a "
            "cookie's name and value that every browser stores (RFC 6265 section 6.1 "
            "guarantees 4096 bytes with its attributes), so the browser would drop it. The "
            "session store put the whole session in the cookie; tokens this large, such as "
            "tokens signed with ML-DSA, need a stateful SessionStore that keeps them on the "
            "server and puts only a session id in the cookie."
        )
        self.size = size
        self.limit = limit

    def __reduce__(self) -> tuple[type[SessionCookieTooLargeError], tuple[int, int]]:
        return (type(self), (self.size, self.limit))

"""What every OAuth 2.0 client offers an application."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Protocol, TypeAlias

if TYPE_CHECKING:
    from udibo.oauth2.client.events import OAuth2ClientEventListener, Subscription
    from udibo.oauth2.http import Request, Response

__all__ = [
    "SIGNED_OUT",
    "LoginRedirect",
    "LogoutRedirect",
    "OAuth2Client",
    "SessionState",
    "UserInfoClaims",
]

UserInfoClaims: TypeAlias = dict[str, Any]
"""OpenID Connect claims about the signed-in user, as JSON values."""


@dataclass(frozen=True, slots=True)
class LoginRedirect:
    """Where to send the browser to sign in."""

    url: str
    """Where to send the browser to start (or resume) sign-in."""


@dataclass(frozen=True, slots=True)
class LogoutRedirect:
    """Where to send the browser to finish signing out, when the server has an end-session URL."""

    url: str | None = None
    """The logout / end-session URL, when the flow needs a redirect."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionState:
    """What an application shows about the current session.

    Attributes:
        is_authenticated: Whether a session exists.
        user: The user's claims, when known.
        session_expires_in: Seconds until the access token expires; ``0``
            when only a refresh token remains; ``None`` when unknown.
        logout_url: Where to sign out, for a client that knows it up front.

    """

    is_authenticated: bool
    user: UserInfoClaims | None = field(default=None, hash=False)
    session_expires_in: int | None = None
    logout_url: str | None = None


SIGNED_OUT: Final = SessionState(is_authenticated=False)
"""The state of a client with no session."""


class OAuth2Client(Protocol):
    """The calls every client offers, whatever holds its tokens."""

    def subscribe(self, listener: OAuth2ClientEventListener, /) -> Subscription:
        """Call ``listener`` with each event until the subscription ends."""
        ...

    async def login(self, *, return_to: str | None = None) -> LoginRedirect:
        """Start a sign-in and return where to send the browser."""
        ...

    async def logout(self, *, return_to: str | None = None) -> LogoutRedirect:
        """End the session and return where to send the browser, if anywhere."""
        ...

    async def get_user(self) -> UserInfoClaims | None:
        """Return the signed-in user's claims, or ``None``."""
        ...

    async def get_session(self) -> SessionState:
        """Return the current session."""
        ...

    async def renew_session(self) -> SessionState:
        """Refresh the session if it can be, and return it."""
        ...

    async def fetch(self, request: Request, /) -> Response:
        """Send ``request`` with the session's credentials."""
        ...

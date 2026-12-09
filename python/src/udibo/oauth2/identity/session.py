"""What the identity service needs from the application's session store."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol, TypeGuard, runtime_checkable

__all__ = [
    "ListableSessionService",
    "RevocableSessionService",
    "SessionSummary",
    "is_recently_authenticated",
    "supports_session_listing",
]


@runtime_checkable
class RevocableSessionService(Protocol):
    """Ends a user's sessions, for password resets and "sign out everywhere"."""

    async def revoke_all_by_user(self, user_id: str, /) -> int:
        """End every session of ``user_id``; return how many ended."""
        ...

    async def revoke_others(self, user_id: str, keep_session_id: str, /) -> int:
        """End every session of ``user_id`` but ``keep_session_id``; return how many ended."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class SessionSummary:
    """One session, as a "your devices" page lists it.

    Attributes:
        id: The session's id.
        created_at: When the session began.
        last_seen_at: When the session was last used.
        user_agent: The browser's user agent, when recorded.
        location: A coarse location, when recorded.

    """

    id: str
    created_at: datetime
    last_seen_at: datetime
    user_agent: str | None = None
    location: str | None = None


@runtime_checkable
class ListableSessionService(Protocol):
    """Lists a user's sessions."""

    async def list_by_user(self, user_id: str, /) -> list[SessionSummary]:
        """Return the sessions of ``user_id``."""
        ...


class _ListableRevocable(RevocableSessionService, ListableSessionService, Protocol):
    pass


def supports_session_listing(
    service: RevocableSessionService,
) -> TypeGuard[_ListableRevocable]:
    """Whether ``service`` also lists sessions (has a callable ``list_by_user``)."""
    return callable(getattr(service, "list_by_user", None))


def is_recently_authenticated(
    authenticated_at: datetime | None, max_age: timedelta, now: datetime
) -> bool:
    """Whether ``authenticated_at`` is within ``max_age`` of ``now``, either side.

    ``None``, or a time at or before the Unix epoch (an unset timestamp), is
    never recent, so a session without an authentication time must
    re-authenticate before a sensitive step.
    """
    if authenticated_at is None or authenticated_at.timestamp() <= 0:
        return False
    return abs(now - authenticated_at) <= max_age

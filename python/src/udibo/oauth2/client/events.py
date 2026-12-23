"""Events a client emits as its session changes."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal, Self, TypeAlias

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import TracebackType

    from udibo.oauth2.client.storage import TokenBundle

__all__ = [
    "AuthenticatedEvent",
    "ErrorEvent",
    "LoggedOutEvent",
    "LoggedOutReason",
    "OAuth2ClientEvent",
    "OAuth2ClientEventListener",
    "Subscription",
    "TokenRefreshedEvent",
]

_LOGGER = logging.getLogger("udibo.oauth2.client")

LoggedOutReason: TypeAlias = Literal["user", "refresh_failed", "invalid_grant", "session_expired"]
"""Why a session ended."""


@dataclass(frozen=True, slots=True)
class AuthenticatedEvent:
    """A sign-in completed, or a refresh revived a session that had no access token."""

    tokens: TokenBundle
    """The token bundle that was just persisted for the session."""
    type: Literal["authenticated"] = "authenticated"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True)
class LoggedOutEvent:
    """The session ended."""

    reason: LoggedOutReason
    """Why the session ended: ``user`` when ``logout`` ran, ``invalid_grant`` when a
    ``DirectClient`` refresh found the grant dead (local tokens are already cleared),
    ``session_expired`` when a ``BffClient.fetch`` got a ``401``. ``refresh_failed`` is never
    emitted by the shipped clients.
    """
    type: Literal["logged_out"] = "logged_out"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True)
class TokenRefreshedEvent:
    """A refresh replaced the access token."""

    tokens: TokenBundle
    """The rotated token bundle now in effect."""
    type: Literal["token_refreshed"] = "token_refreshed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, eq=False)
class ErrorEvent:
    """A sign-in or refresh failed."""

    error: BaseException
    """The raised exception; an ``OAuth2Error`` when the failure was protocol-level."""
    type: Literal["error"] = "error"
    """Discriminant tag for this event variant."""


OAuth2ClientEvent: TypeAlias = (
    AuthenticatedEvent | LoggedOutEvent | TokenRefreshedEvent | ErrorEvent
)
"""Any event a client emits."""

OAuth2ClientEventListener: TypeAlias = "Callable[[OAuth2ClientEvent], object]"
"""A plain function called with each event. What it returns is ignored."""


class Subscription:
    """A listener's registration. ``unsubscribe()``, or leave the ``with`` block, to stop it."""

    __slots__ = ("_bus", "_listener")

    def __init__(self, bus: EventBus, listener: OAuth2ClientEventListener) -> None:
        self._bus: EventBus | None = bus
        self._listener = listener

    @property
    def listener(self) -> OAuth2ClientEventListener:
        """The function called with each event."""
        return self._listener

    def unsubscribe(self) -> None:
        """Stop calling the listener. Calling it again does nothing."""
        bus, self._bus = self._bus, None
        if bus is not None:
            bus.remove(self)

    def __enter__(self) -> Self:
        """Return the subscription; leaving the block unsubscribes."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Unsubscribe."""
        self.unsubscribe()


class EventBus:
    """Calls each listener with each event; a listener that raises is logged and skipped."""

    __slots__ = ("_subscriptions",)

    def __init__(self) -> None:
        self._subscriptions: dict[Subscription, None] = {}

    def subscribe(self, listener: OAuth2ClientEventListener) -> Subscription:
        subscription = Subscription(self, listener)
        self._subscriptions[subscription] = None
        return subscription

    def remove(self, subscription: Subscription) -> None:
        self._subscriptions.pop(subscription, None)

    def emit(self, event: OAuth2ClientEvent) -> None:
        for subscription in list(self._subscriptions):
            try:
                subscription.listener(event)
            except Exception:
                _LOGGER.exception("an OAuth2 client event listener raised")

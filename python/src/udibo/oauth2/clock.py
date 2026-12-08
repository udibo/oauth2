"""Clocks and expiry (root ``PORTING.md`` rule 13, ``spec/expiry.yaml``).

Every component that reads the time takes a :class:`Clock`, so tests can use
:class:`udibo.oauth2.testing.ManualClock`. Token and record times are wall
time in UTC; timeouts and rate-limit windows use :func:`time.monotonic`.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime
from typing import Final, Protocol, runtime_checkable

from udibo.oauth2.presence import ABSENT

__all__ = [
    "SYSTEM_CLOCK",
    "Clock",
    "SystemClock",
    "epoch_milliseconds",
    "epoch_seconds",
    "is_jwt_expired",
    "is_past",
]


@runtime_checkable
class Clock(Protocol):
    """A source of the current wall-clock time."""

    def now(self) -> datetime:
        """Return the current time as an aware ``datetime``."""
        ...


class SystemClock:
    """The system's wall clock, in UTC."""

    __slots__ = ()

    def now(self) -> datetime:
        """Return the current time in UTC."""
        return datetime.now(UTC)

    def __repr__(self) -> str:
        return "SystemClock()"


SYSTEM_CLOCK: Final = SystemClock()
"""The default clock."""


def epoch_milliseconds(moment: datetime) -> int:
    """Return whole milliseconds since the Unix epoch, truncating finer precision."""
    if moment.tzinfo is None:
        raise ValueError("times must be timezone-aware")
    delta = moment - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1000 + delta.microseconds // 1000


def epoch_seconds(moment: datetime) -> int:
    """Return whole seconds since the Unix epoch, rounding down."""
    return epoch_milliseconds(moment) // 1000


def is_jwt_expired(
    exp: object, now: datetime, *, skew_seconds: float = 0, required: bool = True
) -> bool:
    """Whether a JWT with ``exp`` has expired at ``now`` (rules ``jwt-exp-*``).

    The token has expired when ``floor(now_ms / 1000) >= exp + skew``. ``exp``
    may be fractional and is never rounded. A missing ``exp``
    (:data:`~udibo.oauth2.ABSENT`) has expired unless ``required`` is false;
    an ``exp`` that is not a number (``null`` included), or whose deadline is
    not finite, has expired.
    """
    if exp is ABSENT:
        return required
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return True
    # Compare as JavaScript numbers: an integer too large for a float is
    # Infinity there, and a non-finite deadline has expired.
    try:
        deadline = float(exp) + float(skew_seconds)
    except OverflowError:
        return True
    if not math.isfinite(deadline):
        return True
    return epoch_milliseconds(now) // 1000 >= deadline


def is_past(expires_at: datetime | int, now: datetime, *, skew_seconds: float = 0) -> bool:
    """Whether a stored expiry has passed (rule ``stored-expiry-inclusive``).

    ``expires_at`` is a ``datetime`` or whole milliseconds since the epoch;
    it has passed when ``now >= expires_at + skew``, compared in whole
    milliseconds. A naive ``datetime`` is not a valid time and counts as passed.
    """
    if isinstance(expires_at, datetime):
        if expires_at.tzinfo is None:
            return True
        deadline: float = epoch_milliseconds(expires_at)
    else:
        try:
            deadline = float(expires_at)
        except OverflowError:
            return True
    try:
        deadline += float(skew_seconds) * 1000
    except OverflowError:
        return True
    if not math.isfinite(deadline):
        return True
    return epoch_milliseconds(now) >= deadline

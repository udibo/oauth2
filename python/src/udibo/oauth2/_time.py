"""Time arithmetic that saturates instead of overflowing."""

from __future__ import annotations

from datetime import datetime, timedelta

__all__ = ["add_saturating"]


def add_saturating(moment: datetime, delta: timedelta) -> datetime:
    """``moment + delta``, clamped to the latest or earliest time Python has.

    A duration at the largest the language allows, such as a permanent lock,
    then ends at the end of time instead of raising ``OverflowError``.
    """
    try:
        return moment + delta
    except OverflowError:
        bound = datetime.max if delta > timedelta(0) else datetime.min
        return bound.replace(tzinfo=moment.tzinfo)

"""Saturating time arithmetic."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from udibo.oauth2._time import add_saturating


def test_add_saturating_clamps_at_the_ends_of_time() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    assert add_saturating(start, timedelta(days=1)) == datetime(2026, 1, 2, tzinfo=UTC)
    assert add_saturating(start, timedelta.max) == datetime.max.replace(tzinfo=UTC)
    assert add_saturating(start, timedelta.min) == datetime.min.replace(tzinfo=UTC)

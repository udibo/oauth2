"""MemoryRateLimitStore bounds its size."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from udibo.oauth2.identity import MemoryRateLimitStore

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_WINDOW = timedelta(minutes=1)


async def test_sweeps_lapsed_windows() -> None:
    store = MemoryRateLimitStore()
    for index in range(999):
        await store.increment(f"old-{index}", _WINDOW, _NOW)
    await store.increment("new", _WINDOW, _NOW + timedelta(minutes=2))
    assert len(store) == 1


async def test_evicts_the_coldest_keys_past_the_cap() -> None:
    store = MemoryRateLimitStore()
    await store.increment("hot", _WINDOW, _NOW)
    await store.increment("hot", _WINDOW, _NOW)
    for index in range(10_000):
        await store.increment(f"cold-{index}", _WINDOW, _NOW)
    assert len(store) <= 10_000
    assert (await store.increment("hot", _WINDOW, _NOW)).count == 3, "the hottest key stays"

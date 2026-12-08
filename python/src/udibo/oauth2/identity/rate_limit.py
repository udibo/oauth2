"""Fixed-window rate limiting: the store a limiter counts hits in."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Protocol

__all__ = ["MemoryRateLimitStore", "RateLimitStore", "RateLimitWindow"]

_MAX_BUCKETS: Final = 10_000
_SWEEP_INTERVAL: Final = 1_000
_EVICTION_TARGET: Final = 9_000


@dataclass(frozen=True, slots=True)
class RateLimitWindow:
    """A key's hit count in its current window, and when that window ends."""

    count: int
    reset_at: datetime


class RateLimitStore(Protocol):
    """Hit counters a rate limiter decides on, shared by every instance.

    ``increment`` must be atomic: concurrent hits on one key each get their
    own count, or a burst slips past the limit.
    """

    async def increment(self, key: str, window: timedelta, now: datetime, /) -> RateLimitWindow:
        """Count a hit on ``key``, opening a window of ``window`` at ``now`` if none is open.

        A window ends when it ends: hits inside it never move ``reset_at``.
        """
        ...

    async def reset(self, key: str, /) -> None:
        """Forget ``key``'s counter, so its next hit opens a fresh window."""
        ...


@dataclass(slots=True)
class _Bucket:
    count: int
    reset_at: datetime


class MemoryRateLimitStore:
    """Counters in memory, for one process, tests and local development.

    It holds at most 10,000 keys: lapsed windows go first, then the coldest
    keys, so a flood of distinct keys cannot grow it without limit.
    """

    __slots__ = ("_buckets", "_writes_since_sweep")

    def __init__(self) -> None:
        """Create an empty store."""
        self._buckets: dict[str, _Bucket] = {}
        self._writes_since_sweep = 0

    def __len__(self) -> int:
        """How many keys have a counter."""
        return len(self._buckets)

    async def increment(self, key: str, window: timedelta, now: datetime, /) -> RateLimitWindow:
        """Count a hit on ``key`` in one step."""
        bucket = self._buckets.get(key)
        if bucket is None or bucket.reset_at <= now:
            bucket = _Bucket(0, now + window)
            self._buckets[key] = bucket
        bucket.count += 1
        result = RateLimitWindow(bucket.count, bucket.reset_at)
        self._collect(now)
        return result

    async def reset(self, key: str, /) -> None:
        """Forget ``key``'s counter."""
        self._buckets.pop(key, None)

    def _collect(self, now: datetime) -> None:
        self._writes_since_sweep += 1
        if self._writes_since_sweep >= _SWEEP_INTERVAL:
            self._drop_lapsed(now)
        if len(self._buckets) <= _MAX_BUCKETS:
            return
        self._drop_lapsed(now)
        if len(self._buckets) <= _MAX_BUCKETS:
            return
        coldest = sorted(self._buckets.items(), key=lambda item: (item[1].count, item[1].reset_at))
        for key, _ in coldest[: len(self._buckets) - _EVICTION_TARGET]:
            del self._buckets[key]

    def _drop_lapsed(self, now: datetime) -> None:
        self._writes_since_sweep = 0
        for key in [k for k, bucket in self._buckets.items() if bucket.reset_at <= now]:
            del self._buckets[key]

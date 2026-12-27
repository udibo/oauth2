"""Fixed-window rate limiting: the limiter and the store it counts hits in."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from time import monotonic_ns
from typing import Final, Protocol

from udibo.oauth2._time import add_saturating
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, SystemClock

__all__ = [
    "DEFAULT_RATE_LIMIT",
    "DEFAULT_RATE_LIMIT_WINDOW",
    "DefaultRateLimiter",
    "MemoryRateLimitStore",
    "RateLimitResult",
    "RateLimitStore",
    "RateLimitWindow",
    "RateLimiter",
]

DEFAULT_RATE_LIMIT: Final = 10
"""How many hits :class:`DefaultRateLimiter` allows a key in one window."""

DEFAULT_RATE_LIMIT_WINDOW: Final = timedelta(minutes=15)
"""How long one :class:`DefaultRateLimiter` window lasts."""

_MISSING_STORE: Final = (
    "DefaultRateLimiter requires store. Pass a RateLimitStore over Redis or a "
    "database every instance shares, or MemoryRateLimitStore for a single "
    "process, tests and local development."
)

_MAX_BUCKETS: Final = 10_000
_SWEEP_INTERVAL: Final = 1_000
_EVICTION_TARGET: Final = 9_000


@dataclass(frozen=True, slots=True)
class RateLimitWindow:
    """A key's hit count in its current window, and when that window ends."""

    count: int
    """Hits counted in the current window, this one included."""
    reset_at: datetime
    """When the window ends."""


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
    deadline_ns: int | None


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
        return self._increment(key, window, now, None)

    def _increment(
        self, key: str, window: timedelta, now: datetime, tick: int | None
    ) -> RateLimitWindow:
        bucket = self._buckets.get(key)
        if bucket is None or self._expired(bucket, now, tick):
            deadline = None if tick is None else tick + (window // timedelta(microseconds=1)) * 1000
            bucket = _Bucket(0, add_saturating(now, window), deadline)
            self._buckets[key] = bucket
        bucket.count += 1
        reset_at = bucket.reset_at
        if tick is not None and bucket.deadline_ns is not None:
            remaining = timedelta(microseconds=(bucket.deadline_ns - tick + 999) // 1000)
            reset_at = add_saturating(now, remaining)
        self._collect(now, tick)
        return RateLimitWindow(bucket.count, reset_at)

    @staticmethod
    def _expired(bucket: _Bucket, now: datetime, tick: int | None) -> bool:
        if bucket.deadline_ns is not None:
            return bucket.deadline_ns <= (tick if tick is not None else monotonic_ns())
        return bucket.reset_at <= now

    async def reset(self, key: str, /) -> None:
        """Forget ``key``'s counter."""
        self._buckets.pop(key, None)

    def _collect(self, now: datetime, tick: int | None) -> None:
        self._writes_since_sweep += 1
        if self._writes_since_sweep >= _SWEEP_INTERVAL:
            self._drop_lapsed(now, tick)
        if len(self._buckets) <= _MAX_BUCKETS:
            return
        self._drop_lapsed(now, tick)
        if len(self._buckets) <= _MAX_BUCKETS:
            return
        coldest = sorted(self._buckets.items(), key=lambda item: (item[1].count, item[1].reset_at))
        for key, _ in coldest[: len(self._buckets) - _EVICTION_TARGET]:
            del self._buckets[key]

    def _drop_lapsed(self, now: datetime, tick: int | None) -> None:
        self._writes_since_sweep = 0
        for key in [k for k, bucket in self._buckets.items() if self._expired(bucket, now, tick)]:
            del self._buckets[key]


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    """What a rate limiter decided for one hit.

    Attributes:
        allowed: Whether the hit is within the limit.
        remaining: How many more hits the window allows.
        reset_at: When the key's window ends.
        retry_after: How long until a retry may succeed; zero when allowed.

    """

    allowed: bool
    remaining: int
    reset_at: datetime
    retry_after: timedelta


class RateLimiter(Protocol):
    """Decides whether a hit on a key is within its limit."""

    async def check(self, key: str, /) -> RateLimitResult:
        """Count a hit on ``key`` and decide whether it is allowed."""
        ...

    async def reset(self, key: str, /) -> None:
        """Forget ``key``'s hits."""
        ...


class DefaultRateLimiter:
    """A fixed-window limiter over a :class:`RateLimitStore`.

    Every instance that shares the store shares the limit, so in a
    deployment with more than one process the store must be shared too.
    """

    __slots__ = ("_clock", "_limit", "_store", "_window")

    def __init__(
        self,
        *,
        store: RateLimitStore,
        limit: int = DEFAULT_RATE_LIMIT,
        window: timedelta = DEFAULT_RATE_LIMIT_WINDOW,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a limiter.

        Args:
            store: Where hits are counted.
            limit: How many hits a key may make in one window.
            window: How long a window lasts.
            clock: The clock hits are timed by.

        Raises:
            TypeError: When ``store`` is ``None``.
            ValueError: When ``limit`` is below 1 or ``window`` is not positive.

        """
        if store is None:  # pyright: ignore[reportUnnecessaryComparison]
            raise TypeError(_MISSING_STORE)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("limit must be an int of at least 1")
        if not isinstance(window, timedelta) or window <= timedelta(0):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise ValueError("window must be a positive timedelta")
        self._store = store
        self._limit = limit
        self._window = window
        self._clock = clock

    async def check(self, key: str, /) -> RateLimitResult:
        """Count a hit on ``key``; it is allowed while the window's count is within the limit."""
        now = self._clock.now()
        # A shared store owns its portable wall-clock reset times. Only the
        # built-in local store and system clock share this process's time base.
        if type(self._store) is MemoryRateLimitStore and type(self._clock) is SystemClock:
            hit = self._store._increment(key, self._window, now, monotonic_ns())
        else:
            hit = await self._store.increment(key, self._window, now)
        allowed = hit.count <= self._limit
        return RateLimitResult(
            allowed=allowed,
            remaining=max(0, self._limit - hit.count),
            reset_at=hit.reset_at,
            retry_after=timedelta(0) if allowed else max(timedelta(0), hit.reset_at - now),
        )

    async def reset(self, key: str, /) -> None:
        """Forget ``key``'s hits."""
        await self._store.reset(key)

"""Caching authorization server metadata, with one shared load per issuer."""

from __future__ import annotations

import asyncio
import copy
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final, Protocol, TypeAlias

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.models import AuthorizationServerMetadata

__all__ = [
    "DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES",
    "DEFAULT_DISCOVERY_TTL",
    "DiscoveryCache",
    "DiscoveryCacheEntry",
    "DiscoveryLoader",
    "MemoryDiscoveryCache",
]

DEFAULT_DISCOVERY_TTL: Final = timedelta(hours=1)
"""How long :class:`MemoryDiscoveryCache` keeps a document fresh."""

DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES: Final = 100
"""How many issuers :class:`MemoryDiscoveryCache` holds."""

DiscoveryLoader: TypeAlias = Callable[[], Awaitable[AuthorizationServerMetadata]]
"""What :meth:`DiscoveryCache.resolve` calls to fetch a document it does not hold."""


@dataclass(frozen=True, slots=True)
class DiscoveryCacheEntry:
    """A cached discovery document.

    Attributes:
        metadata: The authorization server metadata; a copy the caller owns.
        expires_at: When the entry stops being fresh; ``None`` when it never
            does. A reader may skip :meth:`DiscoveryCache.resolve` until then,
            so it must not outlast the entry.

    """

    metadata: AuthorizationServerMetadata
    expires_at: datetime | None


class DiscoveryCache(Protocol):
    """Where a client keeps discovery documents between requests."""

    async def resolve(self, issuer: str, load: DiscoveryLoader, /) -> DiscoveryCacheEntry:
        """Return the fresh entry for ``issuer``, or await ``load`` and cache its result.

        Never call ``load`` while a fresh entry exists. Concurrent calls for
        one issuer should share one ``load``, and a caller that is cancelled
        while others wait must not cancel or restart it. Never cache a failed
        ``load``: its exception reaches every caller sharing it, and the next
        call loads again.
        """
        ...


@dataclass(slots=True, eq=False)
class _Flight:
    task: asyncio.Future[DiscoveryCacheEntry]
    waiters: int = field(default=0)


class MemoryDiscoveryCache:
    """Discovery documents in memory, least recently used dropped first.

    Concurrent callers for one issuer share one load. The load stops only
    when every caller waiting for it is cancelled.
    """

    __slots__ = ("_clock", "_entries", "_in_flight", "_max_entries", "_ttl")

    def __init__(
        self,
        *,
        ttl: timedelta | None = DEFAULT_DISCOVERY_TTL,
        max_entries: int | None = DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create an empty cache.

        Args:
            ttl: How long an entry stays fresh; ``None`` keeps it until it is
                evicted or deleted.
            max_entries: How many issuers it holds; ``None`` is unbounded.
                Expired entries go first, then the least recently used.
            clock: The clock freshness is measured on.

        Raises:
            ValueError: When ``ttl`` is not positive or ``max_entries`` is below 1.

        """
        if ttl is not None and ttl <= timedelta(0):
            raise ValueError("ttl must be positive, or None to never expire")
        if max_entries is not None and (isinstance(max_entries, bool) or max_entries < 1):
            raise ValueError("max_entries must be at least 1, or None for no bound")
        self._ttl = ttl
        self._max_entries = max_entries
        self._clock = clock
        self._entries: OrderedDict[str, DiscoveryCacheEntry] = OrderedDict()
        self._in_flight: dict[str, _Flight] = {}

    async def resolve(self, issuer: str, load: DiscoveryLoader, /) -> DiscoveryCacheEntry:
        """Return the fresh entry for ``issuer``, or share one ``load`` and cache it."""
        key = issuer.rstrip("/")
        entry = self._entries.get(key)
        if entry is not None:
            if self._fresh(entry, self._clock.now()):
                self._entries.move_to_end(key)
                return _copy(entry)
            del self._entries[key]
        flight = self._in_flight.get(key)
        if flight is None:
            flight = self._start(key, load())
        flight.waiters += 1
        try:
            return _copy(await asyncio.shield(flight.task))
        finally:
            flight.waiters -= 1
            if flight.waiters == 0 and not flight.task.done():
                if self._in_flight.get(key) is flight:
                    del self._in_flight[key]
                flight.task.cancel()

    def delete(self, issuer: str) -> None:
        """Drop the entry for ``issuer``."""
        self._entries.pop(issuer.rstrip("/"), None)

    def clear(self) -> None:
        """Drop every entry."""
        self._entries.clear()

    def _start(self, key: str, loading: Awaitable[AuthorizationServerMetadata]) -> _Flight:
        flight = _Flight(asyncio.ensure_future(self._load(key, loading)))
        self._in_flight[key] = flight

        def settle(task: asyncio.Future[DiscoveryCacheEntry]) -> None:
            if self._in_flight.get(key) is flight:
                del self._in_flight[key]
            if not task.cancelled():
                task.exception()  # retrieved: a load nobody awaits any more must not log

        flight.task.add_done_callback(settle)
        return flight

    async def _load(
        self, key: str, loading: Awaitable[AuthorizationServerMetadata]
    ) -> DiscoveryCacheEntry:
        metadata = await loading
        now = self._clock.now()
        entry = DiscoveryCacheEntry(
            copy.deepcopy(metadata), None if self._ttl is None else now + self._ttl
        )
        self._entries.pop(key, None)
        self._entries[key] = entry
        for stale in [k for k, e in self._entries.items() if not self._fresh(e, now)]:
            del self._entries[stale]
        if self._max_entries is not None:
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
        return entry

    @staticmethod
    def _fresh(entry: DiscoveryCacheEntry, now: datetime) -> bool:
        return entry.expires_at is None or entry.expires_at > now


def _copy(entry: DiscoveryCacheEntry) -> DiscoveryCacheEntry:
    return DiscoveryCacheEntry(copy.deepcopy(entry.metadata), entry.expires_at)

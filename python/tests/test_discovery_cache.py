"""MemoryDiscoveryCache beyond the shared contract: freshness, eviction, copies, cancellation."""

from __future__ import annotations

import asyncio
import gc
from datetime import timedelta

import pytest

from udibo.oauth2.client import (
    DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES,
    DEFAULT_DISCOVERY_TTL,
    MemoryDiscoveryCache,
)
from udibo.oauth2.models import AuthorizationServerMetadata
from udibo.oauth2.testing import ManualClock


class _Loader:
    def __init__(self, issuer: str = "https://as.example") -> None:
        self.issuer = issuer
        self.calls = 0

    async def __call__(self) -> AuthorizationServerMetadata:
        self.calls += 1
        return {"issuer": self.issuer, "token_endpoint": f"{self.issuer}/token"}


def test_defaults() -> None:
    assert timedelta(hours=1) == DEFAULT_DISCOVERY_TTL
    assert DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES == 100


@pytest.mark.parametrize(
    ("ttl", "max_entries"),
    [(timedelta(0), 1), (timedelta(seconds=-1), 1), (None, 0), (None, True)],
)
def test_refuses_invalid_options(ttl: timedelta | None, max_entries: int) -> None:
    with pytest.raises(ValueError, match="must"):
        MemoryDiscoveryCache(ttl=ttl, max_entries=max_entries)


async def test_loads_again_once_an_entry_expires() -> None:
    clock = ManualClock()
    cache = MemoryDiscoveryCache(ttl=timedelta(seconds=10), clock=clock)
    load = _Loader()
    entry = await cache.resolve("https://as.example", load)
    assert entry.expires_at == clock.now() + timedelta(seconds=10)
    clock.advance(timedelta(seconds=9))
    await cache.resolve("https://as.example", load)
    assert load.calls == 1
    clock.advance(timedelta(seconds=1))
    await cache.resolve("https://as.example", load)
    assert load.calls == 2, "an entry is stale once its expiry is reached"


async def test_keeps_an_entry_without_ttl() -> None:
    clock = ManualClock()
    cache = MemoryDiscoveryCache(ttl=None, clock=clock)
    load = _Loader()
    entry = await cache.resolve("https://as.example", load)
    assert entry.expires_at is None
    clock.advance(timedelta(days=3650))
    await cache.resolve("https://as.example", load)
    assert load.calls == 1


async def test_ignores_trailing_slashes_on_the_issuer() -> None:
    cache = MemoryDiscoveryCache()
    load = _Loader()
    await cache.resolve("https://as.example/", load)
    await cache.resolve("https://as.example", load)
    await cache.resolve("https://as.example//", load)
    assert load.calls == 1


async def test_evicts_the_least_recently_used_issuer() -> None:
    cache = MemoryDiscoveryCache(max_entries=2)
    loads = {name: _Loader(f"https://{name}.example") for name in ("a", "b", "c")}
    await cache.resolve("https://a.example", loads["a"])
    await cache.resolve("https://b.example", loads["b"])
    await cache.resolve("https://a.example", loads["a"])
    await cache.resolve("https://c.example", loads["c"])
    await cache.resolve("https://a.example", loads["a"])
    assert loads["a"].calls == 1, "a was used more recently than b"
    await cache.resolve("https://b.example", loads["b"])
    assert loads["b"].calls == 2, "b was evicted"


async def test_drops_expired_entries_before_used_ones() -> None:
    clock = ManualClock()
    cache = MemoryDiscoveryCache(ttl=timedelta(seconds=10), max_entries=2, clock=clock)
    old, fresh, newest = _Loader("https://old.example"), _Loader(), _Loader("https://new.example")
    await cache.resolve("https://old.example", old)
    clock.advance(timedelta(seconds=10))
    await cache.resolve("https://as.example", fresh)
    await cache.resolve("https://new.example", newest)
    await cache.resolve("https://as.example", fresh)
    assert fresh.calls == 1


async def test_hands_each_caller_its_own_copy() -> None:
    cache = MemoryDiscoveryCache()
    load = _Loader()
    first = await cache.resolve("https://as.example", load)
    first.metadata["token_endpoint"] = "https://attacker.example/token"
    second = await cache.resolve("https://as.example", load)
    assert second.metadata.get("token_endpoint") == "https://as.example/token"


async def test_delete_and_clear_drop_entries() -> None:
    cache = MemoryDiscoveryCache()
    load = _Loader()
    await cache.resolve("https://as.example", load)
    cache.delete("https://as.example/")
    await cache.resolve("https://as.example", load)
    cache.clear()
    await cache.resolve("https://as.example", load)
    assert load.calls == 3


async def test_cancelling_the_only_caller_cancels_the_load() -> None:
    cache = MemoryDiscoveryCache()
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def load() -> AuthorizationServerMetadata:
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise
        raise AssertionError("unreachable")

    caller = asyncio.ensure_future(cache.resolve("https://as.example", load))
    await started.wait()
    caller.cancel()
    with pytest.raises(asyncio.CancelledError):
        await caller
    await asyncio.wait_for(cancelled.wait(), 1)
    fresh = _Loader()
    await cache.resolve("https://as.example", fresh)
    assert fresh.calls == 1, "a cancelled load is not cached and is not joined"


async def test_the_owner_can_be_cancelled_while_a_follower_waits() -> None:
    cache = MemoryDiscoveryCache()
    started, gate = asyncio.Event(), asyncio.Event()
    calls = 0

    async def load() -> AuthorizationServerMetadata:
        nonlocal calls
        calls += 1
        started.set()
        await gate.wait()
        return {"issuer": "https://as.example"}

    owner = asyncio.ensure_future(cache.resolve("https://as.example", load))
    await started.wait()
    follower = asyncio.ensure_future(cache.resolve("https://as.example", load))
    for _ in range(4):
        await asyncio.sleep(0)
    owner.cancel()
    with pytest.raises(asyncio.CancelledError):
        await owner
    gate.set()
    assert (await follower).metadata == {"issuer": "https://as.example"}
    assert calls == 1


async def test_unbounded_when_max_entries_is_none() -> None:
    cache = MemoryDiscoveryCache(max_entries=None)
    loads = [_Loader(f"https://{index}.example") for index in range(150)]
    for load in loads:
        await cache.resolve(load.issuer, load)
    await cache.resolve(loads[0].issuer, loads[0])
    assert loads[0].calls == 1


async def test_a_load_failing_after_its_last_waiter_left_is_not_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    cache = MemoryDiscoveryCache()
    started = asyncio.Event()

    async def load() -> AuthorizationServerMetadata:
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            raise RuntimeError("cleanup failed") from None
        raise AssertionError("unreachable")

    caller = asyncio.ensure_future(cache.resolve("https://as.example", load))
    await started.wait()
    caller.cancel()
    with pytest.raises(asyncio.CancelledError):
        await caller
    for _ in range(4):
        await asyncio.sleep(0)
    gc.collect()
    assert "never retrieved" not in caplog.text

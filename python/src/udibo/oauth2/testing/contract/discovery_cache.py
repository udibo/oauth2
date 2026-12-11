"""The ``discovery-cache`` contract suite: ``DiscoveryCache.resolve``."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import ClassVar

import pytest

from udibo.oauth2.client.discovery_cache import DiscoveryCache
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.models import AuthorizationServerMetadata
from udibo.oauth2.testing.contract._base import contract_suite

__all__ = ["DiscoveryCacheContract"]

_ISSUER = "https://contract.example"


def _metadata() -> AuthorizationServerMetadata:
    return {
        "issuer": _ISSUER,
        "authorization_endpoint": f"{_ISSUER}/authorize",
        "token_endpoint": f"{_ISSUER}/token",
    }


class _UnreachableError(Exception):
    pass


class _HeldLoad:
    """A load that counts its calls and waits until the case releases it."""

    def __init__(self, outcome: Callable[[], AuthorizationServerMetadata]) -> None:
        self._outcome = outcome
        self.calls = 0
        self.started = asyncio.Event()
        self._gate = asyncio.Event()

    async def load(self) -> AuthorizationServerMetadata:
        self.calls += 1
        self.started.set()
        await self._gate.wait()
        return self._outcome()

    def release(self) -> None:
        self._gate.set()


async def _settle() -> None:
    for _ in range(8):
        await asyncio.sleep(0)


def _unreachable() -> AuthorizationServerMetadata:
    raise _UnreachableError("issuer unreachable")


@contract_suite
class DiscoveryCacheContract:
    """The shared ``discovery-cache`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_cache`, and set :attr:`clock` to the clock it reads. A cache that does not share one load among
    overlapping callers sets :attr:`coalesces_loads` to ``False``; the
    overlap cases then skip and the gap stays uncovered.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the cache reads."""
    coalesces_loads: ClassVar[bool] = True
    """Whether overlapping callers share one load; ``False`` skips the overlap cases."""

    async def make_cache(self) -> DiscoveryCache:
        """Return a fresh, empty cache."""
        raise NotImplementedError

    def _require_coalescing(self) -> None:
        if not self.coalesces_loads:
            pytest.skip("loads are not coalesced (coalesces_loads is False)")

    async def test_serves_a_fresh_entry_without_loading(self) -> None:
        """Serves a fresh entry without loading again [contract:discovery-cache/serves-fresh-entry-without-loading]."""
        cache = await self.make_cache()
        calls = 0

        async def load() -> AuthorizationServerMetadata:
            nonlocal calls
            calls += 1
            return _metadata()

        first = await cache.resolve(_ISSUER, load)
        second = await cache.resolve(_ISSUER, load)
        assert calls == 1
        for entry in (first, second):
            assert entry.expires_at is None or entry.expires_at > self.clock.now(), (
                "a served entry's expires_at must not be in the past"
            )
        assert first.metadata == _metadata()
        assert second.metadata == _metadata()

    async def test_does_not_keep_a_failed_load(self) -> None:
        """Does not keep a failed load, so the next call loads again [contract:discovery-cache/does-not-keep-failed-load]."""
        cache = await self.make_cache()
        calls = 0

        async def load() -> AuthorizationServerMetadata:
            nonlocal calls
            calls += 1
            return _unreachable() if calls == 1 else _metadata()

        with pytest.raises(_UnreachableError, match="issuer unreachable"):
            await cache.resolve(_ISSUER, load)
        recovered = await cache.resolve(_ISSUER, load)
        assert calls == 2
        assert recovered.metadata == _metadata()

    async def test_gives_an_overlapping_caller_the_loads_metadata(self) -> None:
        """Gives a caller that overlaps a load that load's metadata [contract:discovery-cache/gives-overlapping-caller-loads-metadata]."""
        self._require_coalescing()
        cache = await self.make_cache()
        held = _HeldLoad(_metadata)
        first = asyncio.ensure_future(cache.resolve(_ISSUER, held.load))
        await held.started.wait()
        second = asyncio.ensure_future(cache.resolve(_ISSUER, held.load))
        await _settle()
        held.release()
        results = await asyncio.gather(first, second)
        assert held.calls == 1
        assert [result.metadata for result in results] == [_metadata(), _metadata()]

    async def test_gives_an_overlapping_caller_the_loads_error(self) -> None:
        """Gives a caller that overlaps a failed load that load's error, and loads again for a later call [contract:discovery-cache/gives-overlapping-caller-failed-loads]."""
        self._require_coalescing()
        cache = await self.make_cache()
        held = _HeldLoad(_unreachable)
        first = asyncio.ensure_future(cache.resolve(_ISSUER, held.load))
        await held.started.wait()
        second = asyncio.ensure_future(cache.resolve(_ISSUER, held.load))
        await _settle()
        held.release()
        results = await asyncio.gather(first, second, return_exceptions=True)
        assert held.calls == 1
        for result in results:
            assert isinstance(result, _UnreachableError), (
                "every caller sharing a failed load gets its error, without loading again"
            )
            assert str(result) == "issuer unreachable"
        later_calls = 0

        async def later_load() -> AuthorizationServerMetadata:
            nonlocal later_calls
            later_calls += 1
            return _metadata()

        later = await cache.resolve(_ISSUER, later_load)
        assert later_calls == 1
        assert later.metadata == _metadata()

    async def test_keeps_the_shared_load_when_a_follower_is_cancelled(self) -> None:
        """Keeps the shared load for its first caller when a follower stops waiting [contract:discovery-cache/cancelling-follower-preserves-load]."""
        self._require_coalescing()
        cache = await self.make_cache()
        held = _HeldLoad(_metadata)
        first = asyncio.ensure_future(cache.resolve(_ISSUER, held.load))
        await held.started.wait()
        follower = asyncio.ensure_future(cache.resolve(_ISSUER, held.load))
        await _settle()
        assert held.calls == 1, "the follower must join the held load, not start its own"
        follower.cancel()
        with pytest.raises(asyncio.CancelledError):
            await follower
        held.release()
        owner = await first
        assert owner.metadata == _metadata(), (
            "a follower's cancellation must not cancel the load its first caller waits on"
        )
        later = await cache.resolve(_ISSUER, held.load)
        assert held.calls == 1, "a later lookup must hit the cache, leaving one load in total"
        assert later.metadata == _metadata()

    async def test_loads_not_coalesced(self) -> None:
        """Names the gap of a cache whose overlapping callers each load; never passes [contract:discovery-cache/loads-not-coalesced-overlapping-callers]."""
        if self.coalesces_loads:
            pytest.skip("the cache shares one load among overlapping callers, as it should")
        pytest.skip(
            "loads are not coalesced: callers overlapping one cold issuer each load, and can"
            " get different results (coalesces_loads is False)"
        )

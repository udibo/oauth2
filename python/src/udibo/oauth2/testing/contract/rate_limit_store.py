"""The ``rate-limit-store`` contract suite: ``RateLimitStore``."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import ClassVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity.rate_limit import RateLimitStore
from udibo.oauth2.testing.contract._base import contract_suite

__all__ = ["RateLimitStoreContract"]

_KEY = "signin:1.2.3.4"
_OTHER_KEY = "signin:5.6.7.8"
_WINDOW = timedelta(seconds=60)


@contract_suite
class RateLimitStoreContract:
    """The shared ``rate-limit-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. A store that rounds window ends (to whole
    seconds, say) sets :attr:`reset_at_tolerance`.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    reset_at_tolerance: ClassVar[timedelta] = timedelta(seconds=1)
    """How far ``reset_at`` may be from the exact window end, for a store that rounds."""

    async def make_store(self) -> RateLimitStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    def _near(self, actual: datetime, expected: datetime) -> bool:
        return abs(actual - expected) <= self.reset_at_tolerance

    async def test_opens_a_window_at_count_one(self) -> None:
        """Opens a window at count 1 that ends one window from now [contract:rate-limit-store/increment/opens-window-count-1-ends]."""
        store, now = await self.make_store(), self.clock.now()
        result = await store.increment(_KEY, _WINDOW, now)
        assert result.count == 1
        assert self._near(result.reset_at, now + _WINDOW)

    async def test_counts_up_without_moving_the_end(self) -> None:
        """Counts up within the window without moving its end [contract:rate-limit-store/increment/counts-up-within-window-without]."""
        store, now = await self.make_store(), self.clock.now()
        first = await store.increment(_KEY, _WINDOW, now)
        second = await store.increment(_KEY, _WINDOW, now + timedelta(milliseconds=10))
        third = await store.increment(_KEY, _WINDOW, now + timedelta(milliseconds=20))
        assert [second.count, third.count] == [2, 3]
        assert [second.reset_at, third.reset_at] == [first.reset_at, first.reset_at], (
            "a fixed window ends when it ends: hits inside it must not push the reset out"
        )

    async def test_opens_a_fresh_window_once_the_last_lapsed(self) -> None:
        """Opens a fresh window once the previous one has lapsed [contract:rate-limit-store/increment/opens-fresh-window-once-previous]."""
        store, now = await self.make_store(), self.clock.now()
        first = await store.increment(_KEY, _WINDOW, now)
        after = first.reset_at + timedelta(milliseconds=1)
        result = await store.increment(_KEY, _WINDOW, after)
        assert result.count == 1
        assert self._near(result.reset_at, after + _WINDOW)

    async def test_counts_each_key_on_its_own(self) -> None:
        """Counts each key on its own [contract:rate-limit-store/increment/counts-each-key-own]."""
        store, now = await self.make_store(), self.clock.now()
        await store.increment(_KEY, _WINDOW, now)
        await store.increment(_KEY, _WINDOW, now)
        assert (await store.increment(_OTHER_KEY, _WINDOW, now)).count == 1

    async def test_gives_every_concurrent_hit_its_own_count(self) -> None:
        """Gives every concurrent hit its own count [contract:rate-limit-store/increment/gives-every-concurrent-hit-own]."""
        store, now = await self.make_store(), self.clock.now()
        results = await asyncio.gather(*(store.increment(_KEY, _WINDOW, now) for _ in range(5)))
        assert sorted(result.count for result in results) == [1, 2, 3, 4, 5], (
            "the limiter decides on the returned count: concurrent hits sharing a count are"
            " exactly the burst that slips past the threshold"
        )
        assert (await store.increment(_KEY, _WINDOW, now)).count == 6, (
            "no hit may be lost to a stale read"
        )

    async def test_reset_opens_a_fresh_window(self) -> None:
        """Sends the key back to a fresh window [contract:rate-limit-store/reset/sends-key-back-fresh-window]."""
        store, now = await self.make_store(), self.clock.now()
        await store.increment(_KEY, _WINDOW, now)
        await store.increment(_KEY, _WINDOW, now)
        await store.reset(_KEY)
        result = await store.increment(_KEY, _WINDOW, now)
        assert result.count == 1
        assert self._near(result.reset_at, now + _WINDOW)

    async def test_reset_clears_only_its_key(self) -> None:
        """Clears only the key it is given [contract:rate-limit-store/reset/clears-only-key-given]."""
        store, now = await self.make_store(), self.clock.now()
        await store.increment(_KEY, _WINDOW, now)
        await store.increment(_OTHER_KEY, _WINDOW, now)
        await store.reset(_KEY)
        assert (await store.increment(_OTHER_KEY, _WINDOW, now)).count == 2

    async def test_reset_of_an_unknown_key_is_a_no_op(self) -> None:
        """Is a no-op for a key with no counter [contract:rate-limit-store/reset/no-op-key-no-counter]."""
        store, now = await self.make_store(), self.clock.now()
        await store.reset("never-seen")
        assert (await store.increment("never-seen", _WINDOW, now)).count == 1

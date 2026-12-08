"""MemoryDpopReplayStore expiry and pruning."""

from __future__ import annotations

from datetime import timedelta

from udibo.oauth2.server import MemoryDpopReplayStore
from udibo.oauth2.testing import ManualClock


async def test_refuses_until_the_record_expires() -> None:
    clock = ManualClock()
    store = MemoryDpopReplayStore(clock=clock)
    assert await store.spend("k", clock.now() + timedelta(seconds=30))
    clock.advance(timedelta(seconds=29))
    assert not await store.spend("k", clock.now() + timedelta(seconds=30))
    clock.advance(timedelta(seconds=1))
    assert await store.spend("k", clock.now() + timedelta(seconds=30)), (
        "a record is expired once its time is reached"
    )


async def test_prunes_expired_records() -> None:
    clock = ManualClock()
    store = MemoryDpopReplayStore(clock=clock)
    for index in range(10):
        await store.spend(str(index), clock.now() + timedelta(seconds=1))
    clock.advance(timedelta(seconds=2))
    await store.spend("next", clock.now() + timedelta(seconds=60))
    assert len(store._spent) == 1  # pyright: ignore[reportPrivateUsage]

"""MemoryDpopReplayStore expiry and pruning."""

from __future__ import annotations

from datetime import timedelta

import pytest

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


async def test_refuses_new_proofs_when_full_until_records_expire() -> None:
    clock = ManualClock()
    store = MemoryDpopReplayStore(clock=clock, max_entries=2)
    assert await store.spend("a", clock.now() + timedelta(seconds=30))
    assert await store.spend("b", clock.now() + timedelta(seconds=60))
    assert not await store.spend("c", clock.now() + timedelta(seconds=30)), "full: fail closed"
    assert not await store.spend("a", clock.now() + timedelta(seconds=30)), "still spent"
    clock.advance(timedelta(seconds=30))
    assert await store.spend("c", clock.now() + timedelta(seconds=30)), "room once one expires"
    assert not await store.spend("b", clock.now() + timedelta(seconds=30)), "never forgotten early"
    assert len(store._spent) == 2  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize("max_entries", [0, -1, 1.5, True])
def test_refuses_a_bad_max_entries(max_entries: object) -> None:
    with pytest.raises(ValueError, match="max_entries"):
        MemoryDpopReplayStore(max_entries=max_entries)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

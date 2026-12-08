"""MemoryLockoutStore ages out and bounds its records."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from udibo.oauth2.identity import LockoutRecord, MemoryLockoutStore
from udibo.oauth2.testing import ManualClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_DAY = timedelta(hours=24)


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1)])
def test_refuses_a_ttl_that_is_not_positive(ttl: timedelta) -> None:
    with pytest.raises(ValueError, match="ttl"):
        MemoryLockoutStore(ttl=ttl)


@pytest.mark.parametrize("max_entries", [0, -1, True])
def test_refuses_a_max_entries_below_one(max_entries: int) -> None:
    with pytest.raises(ValueError, match="max_entries"):
        MemoryLockoutStore(max_entries=max_entries)


async def test_lock_refuses_a_record_without_an_end() -> None:
    store = MemoryLockoutStore()
    await store.increment("user", _NOW)
    with pytest.raises(ValueError, match="locked_until"):
        await store.lock("user", LockoutRecord(1), _NOW)


async def test_forgets_an_unlocked_record_after_the_ttl() -> None:
    store = MemoryLockoutStore()
    await store.increment("user", _NOW)
    assert await store.get("user", _NOW + _DAY - timedelta(milliseconds=1)) == LockoutRecord(1)
    assert await store.get("user", _NOW + _DAY) is None
    assert len(store) == 0


async def test_keeps_a_record_while_its_lock_stands() -> None:
    store = MemoryLockoutStore()
    until = _NOW + 2 * _DAY
    await store.increment("user", _NOW)
    assert await store.lock("user", LockoutRecord(1, until), _NOW) == until
    assert await store.get("user", _NOW + _DAY) == LockoutRecord(1, until)
    assert await store.get("user", until) is None, "once the lock ends the old touch has aged out"


async def test_without_a_ttl_records_stay() -> None:
    store = MemoryLockoutStore(ttl=None)
    await store.increment("user", _NOW)
    assert await store.get("user", _NOW + 365 * _DAY) == LockoutRecord(1)


async def test_set_stamps_a_new_record_with_the_clock() -> None:
    clock = ManualClock(_NOW)
    store = MemoryLockoutStore(clock=clock)
    await store.set("user", LockoutRecord(2))
    assert await store.get("user", _NOW + _DAY) is None


async def test_set_keeps_an_existing_records_touch() -> None:
    clock = ManualClock(_NOW + _DAY)
    store = MemoryLockoutStore(clock=clock)
    await store.increment("user", _NOW)
    await store.set("user", LockoutRecord(5))
    assert await store.get("user", _NOW + _DAY) is None


async def test_sweeps_expired_records() -> None:
    store = MemoryLockoutStore()
    for index in range(999):
        await store.increment(f"old-{index}", _NOW)
    await store.increment("new", _NOW + _DAY)
    assert len(store) == 1


async def test_evicts_unlocked_light_records_before_locks() -> None:
    store = MemoryLockoutStore(max_entries=3)
    until = _NOW + timedelta(minutes=5)
    await store.increment("locked", _NOW)
    await store.lock("locked", LockoutRecord(1, until), _NOW)
    await store.increment("heavy", _NOW)
    await store.increment("heavy", _NOW)
    await store.increment("light", _NOW)
    await store.increment("newest", _NOW)
    assert len(store) == 3
    assert await store.get("light", _NOW) is None
    assert await store.get("locked", _NOW) == LockoutRecord(1, until)
    assert await store.get("heavy", _NOW) == LockoutRecord(2)
    assert await store.get("newest", _NOW) == LockoutRecord(1)


async def test_evicts_the_lock_that_ends_first_when_only_locks_remain() -> None:
    store = MemoryLockoutStore(max_entries=2, clock=ManualClock(_NOW))
    for name, minutes in (("soon", 1), ("late", 9)):
        await store.increment(name, _NOW)
        await store.lock(name, LockoutRecord(1, _NOW + timedelta(minutes=minutes)), _NOW)
    await store.set("written", LockoutRecord(3, _NOW + timedelta(minutes=5)))
    assert len(store) == 2
    assert await store.get("soon", _NOW) is None
    assert await store.get("late", _NOW) is not None
    assert await store.get("written", _NOW) is not None, "the record just written is never evicted"

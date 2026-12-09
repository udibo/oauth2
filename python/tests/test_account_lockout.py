"""DefaultAccountLockout counts attempts in one step and locks past the threshold."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

import pytest

from udibo.oauth2.identity import (
    AccountLockout,
    DefaultAccountLockout,
    LockoutFailureResult,
    LockoutRecord,
    LockoutStatus,
    LockoutStore,
    MemoryLockoutStore,
)
from udibo.oauth2.testing import ManualClock

T = TypeVar("T")

_NOW = datetime(2026, 1, 1, tzinfo=UTC)
_MINUTE = timedelta(minutes=1)
_MS = timedelta(milliseconds=1)


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(_NOW)


def _at(clock: ManualClock, now: datetime, call: Callable[[], Awaitable[T]]) -> Awaitable[T]:
    async def run() -> T:
        clock.set(now)
        return await call()

    return run()


def _lockout(
    clock: ManualClock,
    store: LockoutStore | None = None,
    *,
    max_attempts: int = 3,
    lock_duration: timedelta = _MINUTE,
) -> DefaultAccountLockout:
    return DefaultAccountLockout(
        store=MemoryLockoutStore() if store is None else store,
        max_attempts=max_attempts,
        lock_duration=lock_duration,
        clock=clock,
    )


class _Delegate:
    """A LockoutStore that forwards to a memory store, so tests can wrap one method."""

    def __init__(self, inner: MemoryLockoutStore) -> None:
        self.inner = inner

    async def get(self, user_id: str, now: datetime, /) -> LockoutRecord | None:
        return await self.inner.get(user_id, now)

    async def increment(self, user_id: str, now: datetime, /) -> LockoutRecord:
        return await self.inner.increment(user_id, now)

    async def set(self, user_id: str, record: LockoutRecord, /) -> None:
        await self.inner.set(user_id, record)

    async def lock(self, user_id: str, record: LockoutRecord, now: datetime, /) -> datetime | None:
        return await self.inner.lock(user_id, record, now)

    async def release(self, user_id: str, max_attempts: int, now: datetime, /) -> None:
        await self.inner.release(user_id, max_attempts, now)

    async def clear(self, user_id: str, /) -> None:
        await self.inner.clear(user_id)


class _HeldLocks(_Delegate):
    """Holds every ``set`` and ``lock`` write until ``release`` is set."""

    def __init__(self, inner: MemoryLockoutStore) -> None:
        super().__init__(inner)
        self.reached = asyncio.Event()
        self.release_writes = asyncio.Event()

    async def _hold(self) -> None:
        self.reached.set()
        await self.release_writes.wait()

    async def set(self, user_id: str, record: LockoutRecord, /) -> None:
        await self._hold()
        await super().set(user_id, record)

    async def lock(self, user_id: str, record: LockoutRecord, now: datetime, /) -> datetime | None:
        await self._hold()
        return await super().lock(user_id, record, now)


class _Yielding(_Delegate):
    """Suspends before every write, so concurrent attempts interleave between steps."""

    async def increment(self, user_id: str, now: datetime, /) -> LockoutRecord:
        await asyncio.sleep(0)
        return await super().increment(user_id, now)

    async def lock(self, user_id: str, record: LockoutRecord, now: datetime, /) -> datetime | None:
        await asyncio.sleep(0)
        return await super().lock(user_id, record, now)


def _memory() -> LockoutStore:
    return MemoryLockoutStore()


def _yielding() -> LockoutStore:
    return _Yielding(MemoryLockoutStore())


_STORES = pytest.mark.parametrize("make_store", [_memory, _yielding], ids=["memory", "yielding"])


def test_is_an_account_lockout(clock: ManualClock) -> None:
    lockout: AccountLockout = _lockout(clock)
    assert isinstance(lockout, DefaultAccountLockout)


async def test_locks_after_the_consecutive_failure_threshold(clock: ManualClock) -> None:
    lockout = _lockout(clock)
    assert not (await _at(clock, _NOW, lambda: lockout.record_failure("u1"))).locked
    assert not (await _at(clock, _NOW, lambda: lockout.record_failure("u1"))).locked
    third = await _at(clock, _NOW, lambda: lockout.record_failure("u1"))
    assert third == LockoutFailureResult(
        failures=3, locked=True, just_locked=True, locked_until=_NOW + _MINUTE
    )
    status = await _at(clock, _NOW + _MS, lambda: lockout.status("u1"))
    assert status == LockoutStatus(locked=True, failures=3, locked_until=_NOW + _MINUTE)


async def test_an_expired_lock_reads_unlocked_and_a_new_failure_starts_fresh(
    clock: ManualClock,
) -> None:
    lockout = _lockout(clock, max_attempts=2, lock_duration=timedelta(seconds=1))
    await _at(clock, _NOW, lambda: lockout.record_failure("u1"))
    await _at(clock, _NOW, lambda: lockout.record_failure("u1"))
    assert (await _at(clock, _NOW + 500 * _MS, lambda: lockout.status("u1"))).locked
    assert not (await _at(clock, _NOW + 1001 * _MS, lambda: lockout.status("u1"))).locked
    fresh = await _at(clock, _NOW + 2000 * _MS, lambda: lockout.record_failure("u1"))
    assert fresh == LockoutFailureResult(failures=1, locked=False, just_locked=False)


async def test_failures_during_an_active_lock_keep_it_without_re_triggering(
    clock: ManualClock,
) -> None:
    lockout = _lockout(clock, max_attempts=2)
    await _at(clock, _NOW, lambda: lockout.record_failure("u1"))
    await _at(clock, _NOW, lambda: lockout.record_failure("u1"))
    during = await _at(clock, _NOW + 10 * _MS, lambda: lockout.record_failure("u1"))
    assert during == LockoutFailureResult(
        failures=3, locked=True, just_locked=False, locked_until=_NOW + _MINUTE
    )


async def test_reset_clears_failures_and_any_lock(clock: ManualClock) -> None:
    lockout = _lockout(clock, max_attempts=2)
    await lockout.record_failure("u1")
    await lockout.record_failure("u1")
    await lockout.reset("u1")
    assert await lockout.status("u1") == LockoutStatus(locked=False, failures=0)


async def test_tracks_accounts_independently(clock: ManualClock) -> None:
    lockout = _lockout(clock, max_attempts=2)
    await lockout.record_failure("u1")
    await lockout.record_failure("u1")
    assert (await lockout.status("u1")).locked
    assert not (await lockout.status("u2")).locked


@_STORES
async def test_concurrent_failures_neither_lose_counts_nor_double_report(
    clock: ManualClock, make_store: Callable[[], LockoutStore]
) -> None:
    lockout = _lockout(clock, make_store(), max_attempts=5)
    results = await asyncio.gather(
        *(_at(clock, _NOW, lambda: lockout.record_failure("u1")) for _ in range(8))
    )
    assert sorted(r.failures for r in results) == [1, 2, 3, 4, 5, 6, 7, 8]
    assert sum(r.just_locked for r in results) == 1
    assert (await _at(clock, _NOW + _MS, lambda: lockout.status("u1"))).locked


@_STORES
async def test_admits_exactly_max_attempts_of_concurrent_reservations(
    clock: ManualClock, make_store: Callable[[], LockoutStore]
) -> None:
    lockout = _lockout(clock, make_store())
    results = await asyncio.gather(
        *(_at(clock, _NOW, lambda: lockout.reserve_attempt("u1")) for _ in range(10))
    )
    admitted = sorted(r.failures for r in results if not r.locked or r.just_locked)
    assert admitted == [1, 2, 3]
    assert sum(r.just_locked for r in results) == 1
    assert (await _at(clock, _NOW + _MS, lambda: lockout.status("u1"))).locked


async def test_refuses_a_reservation_against_an_active_lock_without_moving_it(
    clock: ManualClock,
) -> None:
    lockout = _lockout(clock, max_attempts=2)
    await _at(clock, _NOW, lambda: lockout.reserve_attempt("u1"))
    await _at(clock, _NOW, lambda: lockout.reserve_attempt("u1"))
    refused = await _at(
        clock, _NOW + 5 * timedelta(seconds=1), lambda: lockout.reserve_attempt("u1")
    )
    assert refused == LockoutFailureResult(
        failures=3, locked=True, just_locked=False, locked_until=_NOW + _MINUTE
    )


async def test_keeps_the_reported_lock_end_when_a_later_attempt_locks_too(
    clock: ManualClock,
) -> None:
    lockout = _lockout(clock)
    t1 = _NOW + timedelta(seconds=1)
    results = await asyncio.gather(
        *(
            _at(clock, moment, lambda: lockout.reserve_attempt("u1"))
            for moment in (t1, t1, t1, t1 + _MS)
        )
    )
    assert results[2] == LockoutFailureResult(
        failures=3, locked=True, just_locked=True, locked_until=t1 + _MINUTE
    )
    assert results[3] == LockoutFailureResult(
        failures=4, locked=True, just_locked=False, locked_until=t1 + _MINUTE
    )
    assert sum(r.just_locked for r in results) == 1
    assert await _at(clock, t1 + _MS, lambda: lockout.status("u1")) == LockoutStatus(
        locked=True, failures=4, locked_until=t1 + _MINUTE
    )


async def test_reports_the_stored_lock_end_when_a_later_lock_lands_first(
    clock: ManualClock,
) -> None:
    reached = asyncio.Event()
    released = asyncio.Event()

    class ThresholdHeld(_Delegate):
        async def lock(
            self, user_id: str, record: LockoutRecord, now: datetime, /
        ) -> datetime | None:
            if record.failures == 3:
                reached.set()
                await released.wait()
            return await super().lock(user_id, record, now)

    lockout = _lockout(clock, ThresholdHeld(MemoryLockoutStore()))
    t1 = _NOW + timedelta(seconds=1)
    await _at(clock, t1, lambda: lockout.reserve_attempt("u1"))
    await _at(clock, t1, lambda: lockout.reserve_attempt("u1"))
    threshold = asyncio.ensure_future(_at(clock, t1, lambda: lockout.reserve_attempt("u1")))
    await reached.wait()
    over_budget = await _at(clock, t1 + _MS, lambda: lockout.reserve_attempt("u1"))
    released.set()
    assert over_budget == LockoutFailureResult(
        failures=4, locked=True, just_locked=False, locked_until=t1 + _MS + _MINUTE
    )
    assert await threshold == LockoutFailureResult(
        failures=3, locked=True, just_locked=True, locked_until=t1 + _MS + _MINUTE
    )
    status = await _at(clock, t1 + _MS, lambda: lockout.status("u1"))
    assert status.locked_until == t1 + _MS + _MINUTE


async def test_starts_a_new_lock_reported_once_after_a_release_undid_the_last(
    clock: ManualClock,
) -> None:
    lockout = _lockout(clock, max_attempts=2)
    t1 = _NOW + timedelta(seconds=1)
    t5 = _NOW + timedelta(seconds=5)
    await _at(clock, t1, lambda: lockout.reserve_attempt("u1"))
    first = await _at(clock, t1, lambda: lockout.reserve_attempt("u1"))
    await _at(clock, t1, lambda: lockout.release_attempt("u1"))
    assert await _at(clock, t1, lambda: lockout.status("u1")) == LockoutStatus(
        locked=False, failures=1
    )
    second = await _at(clock, t5, lambda: lockout.reserve_attempt("u1"))
    assert first.locked_until == t1 + _MINUTE
    assert second == LockoutFailureResult(
        failures=2, locked=True, just_locked=True, locked_until=t5 + _MINUTE
    )
    assert (await _at(clock, t5, lambda: lockout.status("u1"))).locked_until == t5 + _MINUTE


async def test_does_not_re_lock_an_account_reset_while_an_attempt_was_locking_it(
    clock: ManualClock,
) -> None:
    inner = MemoryLockoutStore()
    store = _HeldLocks(inner)
    lockout = _lockout(clock, store)
    for _ in range(3):
        await inner.increment("u1", _NOW)
    over_budget = asyncio.ensure_future(_at(clock, _NOW, lambda: lockout.reserve_attempt("u1")))
    await store.reached.wait()
    await lockout.reset("u1")
    store.release_writes.set()
    # The attempt is counted again against the record the reset left.
    assert await over_budget == LockoutFailureResult(failures=1, locked=False, just_locked=False)
    # A lock computed before the reset must not land after it.
    assert await _at(clock, _NOW + _MS, lambda: lockout.status("u1")) == LockoutStatus(
        locked=False, failures=1
    )


async def test_reports_no_new_lock_when_a_reset_lands_before_the_threshold_lock(
    clock: ManualClock,
) -> None:
    inner = MemoryLockoutStore()
    store = _HeldLocks(inner)
    lockout = _lockout(clock, store)
    for _ in range(2):
        await inner.increment("u1", _NOW)
    threshold = asyncio.ensure_future(_at(clock, _NOW, lambda: lockout.reserve_attempt("u1")))
    await store.reached.wait()
    await lockout.reset("u1")
    store.release_writes.set()
    # The lockout event fires only for a lock that exists.
    assert not (await threshold).just_locked
    assert not (await _at(clock, _NOW + _MS, lambda: lockout.status("u1"))).locked


async def test_admits_the_attempt_unlocked_when_its_recounts_lock_is_refused_too(
    clock: ManualClock,
) -> None:
    increments = 0

    class Refusing(_Delegate):
        async def increment(self, user_id: str, now: datetime, /) -> LockoutRecord:
            nonlocal increments
            increments += 1
            return await super().increment(user_id, now)

        async def lock(
            self, user_id: str, record: LockoutRecord, now: datetime, /
        ) -> datetime | None:
            return None

    inner = MemoryLockoutStore()
    lockout = _lockout(clock, Refusing(inner), max_attempts=2)
    await inner.increment("u1", _NOW)
    attempt = await _at(clock, _NOW, lambda: lockout.reserve_attempt("u1"))
    # A refused lock is retried against one fresh count, never looped.
    assert increments == 2
    assert attempt == LockoutFailureResult(failures=3, locked=False, just_locked=False)
    assert not (await _at(clock, _NOW, lambda: lockout.status("u1"))).locked


async def test_two_instances_sharing_a_store_agree(clock: ManualClock) -> None:
    store = MemoryLockoutStore()
    first = _lockout(clock, store)
    second = _lockout(clock, store)
    await _at(clock, _NOW, lambda: first.record_failure("u1"))
    await _at(clock, _NOW, lambda: second.record_failure("u1"))
    third = await _at(clock, _NOW, lambda: first.record_failure("u1"))
    assert third.just_locked
    assert await _at(clock, _NOW + _MS, lambda: second.status("u1")) == LockoutStatus(
        locked=True, failures=3, locked_until=_NOW + _MINUTE
    )
    await second.reset("u1")
    assert await _at(clock, _NOW + _MS, lambda: first.status("u1")) == LockoutStatus(
        locked=False, failures=0
    )


def test_requires_a_store_naming_the_choices() -> None:
    none: Any = None
    with pytest.raises(TypeError) as caught:
        DefaultAccountLockout(store=none, max_attempts=3)
    assert str(caught.value) == (
        "DefaultAccountLockout requires store. Pass a LockoutStore over storage every "
        "instance shares, such as columns on your users table, or MemoryLockoutStore "
        "for a single process, tests and local development."
    )


def test_requires_store_as_a_keyword() -> None:
    build: Any = DefaultAccountLockout
    with pytest.raises(TypeError, match="store"):
        build()
    with pytest.raises(TypeError):
        build(MemoryLockoutStore())


@pytest.mark.parametrize("max_attempts", [0, -1, True, 1.5, "3"])
def test_refuses_a_max_attempts_that_is_not_a_positive_int(max_attempts: Any) -> None:
    with pytest.raises(ValueError, match="max_attempts"):
        DefaultAccountLockout(store=MemoryLockoutStore(), max_attempts=max_attempts)


@pytest.mark.parametrize("lock_duration", [timedelta(0), -_MS, 60, None])
def test_refuses_a_lock_duration_that_is_not_positive(lock_duration: Any) -> None:
    with pytest.raises(ValueError, match="lock_duration"):
        DefaultAccountLockout(store=MemoryLockoutStore(), lock_duration=lock_duration)


async def test_defaults_to_ten_attempts_and_fifteen_minutes(clock: ManualClock) -> None:
    lockout = DefaultAccountLockout(store=MemoryLockoutStore(), clock=clock)
    results = [await lockout.reserve_attempt("u1") for _ in range(10)]
    assert not any(r.locked for r in results[:9])
    assert results[9] == LockoutFailureResult(
        failures=10, locked=True, just_locked=True, locked_until=_NOW + timedelta(minutes=15)
    )


class TestReleaseAttempt:
    async def test_takes_back_one_reserved_attempt(self, clock: ManualClock) -> None:
        lockout = _lockout(clock)
        await lockout.reserve_attempt("u1")
        await lockout.reserve_attempt("u1")
        assert await lockout.release_attempt("u1") is True
        assert await lockout.status("u1") == LockoutStatus(locked=False, failures=1)

    async def test_drops_the_lock_the_released_attempts_count_created(
        self, clock: ManualClock
    ) -> None:
        lockout = _lockout(clock)
        for _ in range(3):
            await lockout.reserve_attempt("u1")
        assert (await lockout.status("u1")).locked
        await lockout.release_attempt("u1")
        assert await lockout.status("u1") == LockoutStatus(locked=False, failures=2)
        # The next counted attempt reaches the threshold again and announces it.
        assert (await lockout.reserve_attempt("u1")).just_locked

    async def test_keeps_a_lock_the_remaining_attempts_still_reach(
        self, clock: ManualClock
    ) -> None:
        lockout = _lockout(clock)
        for _ in range(4):
            await lockout.reserve_attempt("u1")
        await lockout.release_attempt("u1")
        assert await lockout.status("u1") == LockoutStatus(
            locked=True, failures=3, locked_until=_NOW + _MINUTE
        )

    async def test_leaves_an_account_with_no_record_untouched(self, clock: ManualClock) -> None:
        store = MemoryLockoutStore()
        lockout = _lockout(clock, store)
        assert await lockout.release_attempt("u1") is True
        assert await store.get("u1", _NOW) is None


async def test_release_after_the_lock_ended_leaves_the_record_and_the_next_count_starts_fresh(
    clock: ManualClock,
) -> None:
    store = MemoryLockoutStore()
    lockout = _lockout(clock, store, max_attempts=2)
    await lockout.reserve_attempt("u1")
    await lockout.reserve_attempt("u1")
    later = _NOW + _MINUTE + _MS
    assert await _at(clock, later, lambda: lockout.release_attempt("u1")) is True
    assert await store.get("u1", later) == LockoutRecord(2, _NOW + _MINUTE)
    fresh = await _at(clock, later, lambda: lockout.reserve_attempt("u1"))
    assert fresh == LockoutFailureResult(failures=1, locked=False, just_locked=False)

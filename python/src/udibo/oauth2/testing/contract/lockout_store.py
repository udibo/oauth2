"""The ``lockout-store`` contract suite: ``LockoutStore``."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import ClassVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.identity.lockout import LockoutRecord, LockoutStore
from udibo.oauth2.testing.contract._base import contract_suite, store_time

__all__ = ["LockoutStoreContract"]

_MINUTE = timedelta(minutes=1)
_MS = timedelta(milliseconds=1)
_MAX_ATTEMPTS = 3


@contract_suite
class LockoutStoreContract:
    """The shared ``lockout-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_store`. Override :attr:`user_id` and
    :attr:`other_user_id` when the store only holds accounts that exist.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    user_id: ClassVar[str] = "user-1"
    """A user id the store accepts; override it when the store only holds users that exist."""
    other_user_id: ClassVar[str] = "user-2"
    """A second user id, distinct from ``user_id``."""

    async def make_store(self) -> LockoutStore:
        """Return a fresh, empty store."""
        raise NotImplementedError

    async def _setup(self) -> tuple[LockoutStore, datetime]:
        return await self.make_store(), store_time(self.clock)

    async def _failures(self, store: LockoutStore, user_id: str, now: datetime) -> int | None:
        record = await store.get(user_id, now)
        return None if record is None else record.failures

    async def _count(self, store: LockoutStore, times: int, now: datetime) -> None:
        for _ in range(times):
            await store.increment(self.user_id, now)

    # get

    async def test_get_answers_none_without_a_record(self) -> None:
        """Returns nothing for an account with no record [contract:lockout-store/get/returns-undefined-account-no-record]."""
        store, now = await self._setup()
        assert await store.get(self.user_id, now) is None

    # increment

    async def test_increment_records_the_first_failure(self) -> None:
        """Records the first failure as one [contract:lockout-store/increment/records-first-failure]."""
        store, now = await self._setup()
        result = await store.increment(self.user_id, now)
        assert result.failures == 1
        assert result.locked_until is None
        assert await self._failures(store, self.user_id, now) == 1

    async def test_increment_adds_one_per_call(self) -> None:
        """Adds one failure per call [contract:lockout-store/increment/adds-failure-per-call]."""
        store, now = await self._setup()
        await self._count(store, 2, now)
        assert (await store.increment(self.user_id, now)).failures == 3

    async def test_increment_counts_each_account_on_its_own(self) -> None:
        """Counts each account on its own [contract:lockout-store/increment/counts-each-account-own]."""
        store, now = await self._setup()
        await self._count(store, 2, now)
        assert (await store.increment(self.other_user_id, now)).failures == 1

    async def test_increment_keeps_an_active_lock(self) -> None:
        """Keeps an active lock while counting the failure [contract:lockout-store/increment/keeps-active-lock-counting-failure]."""
        store, now = await self._setup()
        until = now + _MINUTE
        await store.set(self.user_id, LockoutRecord(10, until))
        result = await store.increment(self.user_id, now)
        assert result.failures == 11
        assert result.locked_until == until, (
            "a failed attempt against a locked account must not extend or drop the lock the"
            " store is holding"
        )

    async def test_increment_starts_fresh_once_the_lock_ended(self) -> None:
        """Starts a fresh count once the lock has expired [contract:lockout-store/increment/starts-fresh-count-once-lock]."""
        store, now = await self._setup()
        await store.set(self.user_id, LockoutRecord(10, now - _MS))
        result = await store.increment(self.user_id, now)
        assert result.failures == 1
        assert result.locked_until is None, (
            "an expired lock must be dropped, not carried into the next window"
        )

    async def test_increment_gives_concurrent_failures_their_own_count(self) -> None:
        """Gives every concurrent failure its own count [contract:lockout-store/increment/gives-every-concurrent-failure-own]."""
        store, now = await self._setup()
        results = await asyncio.gather(*(store.increment(self.user_id, now) for _ in range(5)))
        assert sorted(result.failures for result in results) == [1, 2, 3, 4, 5], (
            "sign-in is admitted on the returned count: concurrent attempts sharing a count each"
            " get another guess past the threshold"
        )
        assert await self._failures(store, self.user_id, now) == 5

    async def test_increment_gives_concurrent_attempts_on_a_lock_their_own_count(self) -> None:
        """Gives every concurrent attempt against an active lock its own count [contract:lockout-store/increment/gives-every-concurrent-attempt-against]."""
        store, now = await self._setup()
        until = now + _MINUTE
        await store.set(self.user_id, LockoutRecord(3, until))
        results = await asyncio.gather(*(store.increment(self.user_id, now) for _ in range(4)))
        assert sorted(result.failures for result in results) == [4, 5, 6, 7]
        assert [result.locked_until for result in results] == [until] * 4, (
            "every attempt counted during the lock must see it, or one is admitted to the"
            " password check"
        )

    # set

    async def test_set_persists_the_record(self) -> None:
        """Persists the record as given [contract:lockout-store/set/persists-record-given]."""
        store, now = await self._setup()
        until = now + _MINUTE
        await store.set(self.user_id, LockoutRecord(10, until))
        assert await store.get(self.user_id, now) == LockoutRecord(10, until)

    async def test_set_replaces_an_existing_record(self) -> None:
        """Replaces a record that was already there [contract:lockout-store/set/replaces-record-was-already-there]."""
        store, now = await self._setup()
        await store.increment(self.user_id, now)
        await store.set(self.user_id, LockoutRecord(4))
        assert await store.get(self.user_id, now) == LockoutRecord(4)

    # lock

    async def test_lock_locks_while_the_count_stands(self) -> None:
        """Locks the account while its count stands, keeping the count [contract:lockout-store/lock/locks-account-count-stands-keeping]."""
        store, now = await self._setup()
        await self._count(store, 3, now)
        until = now + _MINUTE
        assert await store.lock(self.user_id, LockoutRecord(3, until), now) == until
        assert await store.get(self.user_id, now) == LockoutRecord(3, until)

    async def test_lock_locks_when_the_count_moved_past_it(self) -> None:
        """Locks when later attempts counted past the lock's own count [contract:lockout-store/lock/locks-later-attempts-counted-past]."""
        store, now = await self._setup()
        await self._count(store, 5, now)
        until = now + _MINUTE
        assert await store.lock(self.user_id, LockoutRecord(3, until), now) == until
        assert await self._failures(store, self.user_id, now) == 5

    async def test_lock_keeps_an_active_locks_end(self) -> None:
        """Leaves an active lock's end alone and reports it [contract:lockout-store/lock/leaves-active-locks-end-alone]."""
        store, now = await self._setup()
        await self._count(store, 4, now)
        until = now + _MINUTE
        await store.lock(self.user_id, LockoutRecord(3, until), now)
        later = now + _MS
        assert await store.lock(self.user_id, LockoutRecord(4, until + _MS), later) == until, (
            "a later over-budget attempt must learn the end already in force, not move it past"
            " the one the lockout event reported"
        )
        record = await store.get(self.user_id, later)
        assert record is not None
        assert record.locked_until == until

    async def test_lock_gives_concurrent_locks_one_end(self) -> None:
        """Gives concurrent locks one end [contract:lockout-store/lock/gives-concurrent-locks-end]."""
        store, now = await self._setup()
        await self._count(store, 6, now)
        ends = await asyncio.gather(
            *(
                store.lock(
                    self.user_id,
                    LockoutRecord(3 + offset, now + _MINUTE + offset * _MS),
                    now + offset * _MS,
                )
                for offset in range(4)
            )
        )
        record = await store.get(self.user_id, now + 3 * _MS)
        assert record is not None
        assert record.locked_until is not None
        assert ends == [record.locked_until] * 4, (
            "a read then a write lets one lock overwrite another's end"
        )

    async def test_lock_replaces_an_ended_lock(self) -> None:
        """Replaces a lock that has expired [contract:lockout-store/lock/replaces-lock-has-expired]."""
        store, now = await self._setup()
        await store.set(self.user_id, LockoutRecord(3, now - _MS))
        until = now + _MINUTE
        assert await store.lock(self.user_id, LockoutRecord(3, until), now) == until
        record = await store.get(self.user_id, now)
        assert record is not None
        assert record.locked_until == until

    async def test_lock_refuses_once_cleared(self) -> None:
        """Refuses once the account was cleared [contract:lockout-store/lock/refuses-once-account-was-cleared]."""
        store, now = await self._setup()
        await self._count(store, 3, now)
        await store.clear(self.user_id)
        assert await store.lock(self.user_id, LockoutRecord(3, now + _MINUTE), now) is None, (
            "a lock computed before a successful sign-in must not land after it"
        )
        assert await store.get(self.user_id, now) is None

    async def test_lock_refuses_once_a_fresh_count_began(self) -> None:
        """Refuses once a fresh count started below the lock's count [contract:lockout-store/lock/refuses-once-fresh-count-started]."""
        store, now = await self._setup()
        await self._count(store, 3, now)
        await store.clear(self.user_id)
        await store.increment(self.user_id, now)
        assert await store.lock(self.user_id, LockoutRecord(3, now + _MINUTE), now) is None
        assert await store.get(self.user_id, now) == LockoutRecord(1)

    async def test_lock_locks_only_the_given_account(self) -> None:
        """Locks only the account it is given [contract:lockout-store/lock/locks-only-account-given]."""
        store, now = await self._setup()
        await self._count(store, 3, now)
        await store.increment(self.other_user_id, now)
        await store.lock(self.user_id, LockoutRecord(3, now + _MINUTE), now)
        record = await store.get(self.other_user_id, now)
        assert record is not None
        assert record.locked_until is None

    # release

    async def test_release_takes_back_one_attempt(self) -> None:
        """Takes back one counted attempt [contract:lockout-store/release/takes-back-counted-attempt]."""
        store, now = await self._setup()
        await self._count(store, 2, now)
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        assert await self._failures(store, self.user_id, now) == 1
        assert (await store.increment(self.user_id, now)).failures == 2

    async def test_release_leaves_no_count_for_the_last_attempt(self) -> None:
        """Leaves no count behind for the last attempt [contract:lockout-store/release/leaves-no-count-behind-last]."""
        store, now = await self._setup()
        await store.increment(self.user_id, now)
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        assert (await self._failures(store, self.user_id, now) or 0) == 0
        assert (await store.increment(self.user_id, now)).failures == 1

    async def test_release_never_goes_below_zero(self) -> None:
        """Never takes the count below zero [contract:lockout-store/release/never-takes-count-below-zero]."""
        store, now = await self._setup()
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        assert (await self._failures(store, self.user_id, now) or 0) == 0
        assert (await store.increment(self.user_id, now)).failures == 1

    async def test_release_drops_a_lock_below_max_attempts(self) -> None:
        """Drops the lock once the count falls below maxAttempts [contract:lockout-store/release/drops-lock-once-count-falls]."""
        store, now = await self._setup()
        await store.set(self.user_id, LockoutRecord(_MAX_ATTEMPTS, now + _MINUTE))
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        record = await store.get(self.user_id, now)
        assert record is not None
        assert record.failures == _MAX_ATTEMPTS - 1
        assert record.locked_until is None, (
            "a lock the counted attempts no longer reach must not stand"
        )

    async def test_release_keeps_a_lock_the_count_still_reaches(self) -> None:
        """Keeps the lock while the count still reaches maxAttempts [contract:lockout-store/release/keeps-lock-count-still-reaches]."""
        store, now = await self._setup()
        until = now + _MINUTE
        await store.set(self.user_id, LockoutRecord(_MAX_ATTEMPTS + 1, until))
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        assert await store.get(self.user_id, now) == LockoutRecord(_MAX_ATTEMPTS, until)

    async def test_release_takes_back_one_per_release_among_attempts(self) -> None:
        """Takes back exactly one attempt per release among concurrent attempts [contract:lockout-store/release/takes-back-exactly-attempt-per]."""
        store, now = await self._setup()
        await self._count(store, 5, now)
        await asyncio.gather(
            *(store.release(self.user_id, 100, now) for _ in range(3)),
            *(store.increment(self.user_id, now) for _ in range(3)),
        )
        assert await self._failures(store, self.user_id, now) == 5, (
            "a read-modify-write lets a release overwrite a concurrent attempt's count"
        )

    async def test_release_takes_back_one_per_concurrent_release(self) -> None:
        """Takes back one attempt per concurrent release [contract:lockout-store/release/takes-back-attempt-per-concurrent]."""
        store, now = await self._setup()
        await self._count(store, 5, now)
        await asyncio.gather(*(store.release(self.user_id, 100, now) for _ in range(3)))
        assert await self._failures(store, self.user_id, now) == 2, (
            "a read-modify-write lets concurrent releases share one decrement"
        )

    async def test_release_leaves_an_ended_lock_as_it_is(self) -> None:
        """Leaves a record whose lock has expired as it is [contract:lockout-store/release/leaves-record-whose-lock-has]."""
        store, now = await self._setup()
        await store.set(self.user_id, LockoutRecord(_MAX_ATTEMPTS, now - _MS))
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        assert (await store.increment(self.user_id, now)).failures == 1, (
            "the expired lock's window is over, so the next attempt starts a fresh count"
        )

    async def test_release_releases_only_the_given_account(self) -> None:
        """Releases only the account it is given [contract:lockout-store/release/releases-only-account-given]."""
        store, now = await self._setup()
        await store.increment(self.user_id, now)
        await store.increment(self.other_user_id, now)
        await store.release(self.user_id, _MAX_ATTEMPTS, now)
        assert await self._failures(store, self.other_user_id, now) == 1

    # clear

    async def test_clear_drops_failures_and_lock(self) -> None:
        """Drops the account's failures and lock [contract:lockout-store/clear/drops-accounts-failures-lock]."""
        store, now = await self._setup()
        await store.set(self.user_id, LockoutRecord(10, now + _MINUTE))
        await store.clear(self.user_id)
        assert await store.get(self.user_id, now) is None
        assert (await store.increment(self.user_id, now)).failures == 1

    async def test_clear_clears_only_the_given_account(self) -> None:
        """Clears only the account it is given [contract:lockout-store/clear/clears-only-account-given]."""
        store, now = await self._setup()
        await store.increment(self.user_id, now)
        await store.increment(self.other_user_id, now)
        await store.clear(self.user_id)
        assert await self._failures(store, self.other_user_id, now) == 1

    async def test_clear_is_a_no_op_without_a_record(self) -> None:
        """Is a no-op for an account with no record [contract:lockout-store/clear/no-op-account-no-record]."""
        store, now = await self._setup()
        await store.clear(self.user_id)
        assert await store.get(self.user_id, now) is None

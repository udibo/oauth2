"""Account lockout: the store failed sign-in attempts are counted in."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, Protocol

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock

__all__ = [
    "DEFAULT_LOCKOUT_TTL",
    "DEFAULT_MAX_LOCKOUT_RECORDS",
    "LockoutRecord",
    "LockoutStore",
    "MemoryLockoutStore",
]

DEFAULT_LOCKOUT_TTL: Final = timedelta(hours=24)
"""How long :class:`MemoryLockoutStore` keeps an unlocked record nobody touches."""

DEFAULT_MAX_LOCKOUT_RECORDS: Final = 10_000
"""How many accounts :class:`MemoryLockoutStore` holds records for."""

_SWEEP_INTERVAL: Final = 1_000


@dataclass(frozen=True, slots=True)
class LockoutRecord:
    """An account's counted failures, and the end of its lock while one stands."""

    failures: int
    locked_until: datetime | None = None


class LockoutStore(Protocol):
    """Failed-attempt counters and locks, shared by every instance.

    ``increment``, ``lock`` and ``release`` must each be atomic: sign-in is
    admitted on the count they return, so a read then a write gives
    concurrent attempts extra guesses past the threshold.
    """

    async def get(self, user_id: str, now: datetime, /) -> LockoutRecord | None:
        """Return the account's record, or ``None`` when it has none."""
        ...

    async def increment(self, user_id: str, now: datetime, /) -> LockoutRecord:
        """Count one failure in one step and return the record it leaves.

        An active lock stays as it is. A lock that has ended starts a fresh
        count at 1 with no lock.
        """
        ...

    async def set(self, user_id: str, record: LockoutRecord, /) -> None:
        """Replace the account's record with ``record``."""
        ...

    async def lock(self, user_id: str, record: LockoutRecord, now: datetime, /) -> datetime | None:
        """Lock the account until ``record.locked_until``, in one step.

        Return the end of the lock in force afterwards: an active lock keeps
        its end. Return ``None``, changing nothing, when the account has no
        record or its count is below ``record.failures`` (it was cleared or a
        fresh count began since), so a lock computed before a successful
        sign-in cannot land after it.

        Raises:
            ValueError: When ``record.locked_until`` is ``None``.

        """
        ...

    async def release(self, user_id: str, max_attempts: int, now: datetime, /) -> None:
        """Take back one counted attempt, in one step.

        The count never goes below zero, and a lock is dropped once the count
        falls below ``max_attempts``. A record whose lock has ended is left
        as it is.
        """
        ...

    async def clear(self, user_id: str, /) -> None:
        """Forget the account's failures and lock."""
        ...


@dataclass(slots=True)
class _Entry:
    record: LockoutRecord
    touched_at: datetime


def _lock_end(record: LockoutRecord, now: datetime) -> datetime | None:
    until = record.locked_until
    return until if until is not None and until > now else None


def _locked_until(record: LockoutRecord) -> datetime:
    if record.locked_until is None:
        raise ValueError("lock needs a record with locked_until set")
    return record.locked_until


class MemoryLockoutStore:
    """Records in memory, for one process, tests and local development.

    An unlocked record nobody touches for ``ttl`` is dropped. Past
    ``max_entries`` the store evicts unlocked records first, the fewest
    failures and the coldest first, then the locks that end soonest, so a
    flood of distinct accounts cannot grow it without limit.
    """

    __slots__ = ("_clock", "_entries", "_max_entries", "_ttl", "_writes_since_sweep")

    def __init__(
        self,
        *,
        ttl: timedelta | None = DEFAULT_LOCKOUT_TTL,
        max_entries: int | None = DEFAULT_MAX_LOCKOUT_RECORDS,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create an empty store.

        Args:
            ttl: How long an unlocked record lives untouched; ``None`` keeps it.
            max_entries: How many accounts it holds records for; ``None`` is unbounded.
            clock: The clock ``set`` stamps a new record with.

        Raises:
            ValueError: When ``ttl`` is not positive or ``max_entries`` is below 1.

        """
        if ttl is not None and ttl <= timedelta(0):
            raise ValueError("ttl must be positive, or None to keep records")
        if max_entries is not None and (isinstance(max_entries, bool) or max_entries < 1):
            raise ValueError("max_entries must be at least 1, or None for no bound")
        self._ttl = ttl
        self._max_entries = max_entries
        self._clock = clock
        self._entries: dict[str, _Entry] = {}
        self._writes_since_sweep = 0

    def __len__(self) -> int:
        """How many accounts have a record."""
        return len(self._entries)

    async def get(self, user_id: str, now: datetime, /) -> LockoutRecord | None:
        """Return the account's record, or ``None``."""
        entry = self._live(user_id, now)
        return None if entry is None else entry.record

    async def increment(self, user_id: str, now: datetime, /) -> LockoutRecord:
        """Count one failure in one step."""
        entry = self._live(user_id, now)
        record = None if entry is None else entry.record
        if record is None or (record.locked_until is not None and record.locked_until <= now):
            following = LockoutRecord(1)
        else:
            following = LockoutRecord(record.failures + 1, record.locked_until)
        self._entries[user_id] = _Entry(following, now)
        self._collect(user_id, now)
        return following

    async def set(self, user_id: str, record: LockoutRecord, /) -> None:
        """Replace the account's record."""
        entry = self._entries.get(user_id)
        touched_at = self._clock.now() if entry is None else entry.touched_at
        self._entries[user_id] = _Entry(record, touched_at)
        self._collect(user_id, touched_at)

    async def lock(self, user_id: str, record: LockoutRecord, now: datetime, /) -> datetime | None:
        """Lock the account in one step, keeping an active lock's end."""
        until = _locked_until(record)
        entry = self._live(user_id, now)
        if entry is None or entry.record.failures < record.failures:
            return None
        active = _lock_end(entry.record, now)
        if active is not None:
            return active
        entry.record = LockoutRecord(entry.record.failures, until)
        return until

    async def release(self, user_id: str, max_attempts: int, now: datetime, /) -> None:
        """Take back one counted attempt in one step."""
        entry = self._live(user_id, now)
        if entry is None:
            return
        until = entry.record.locked_until
        if until is not None and until <= now:
            return
        failures = entry.record.failures - 1
        if failures <= 0:
            del self._entries[user_id]
        elif until is not None and failures >= max_attempts:
            entry.record = LockoutRecord(failures, until)
        else:
            entry.record = LockoutRecord(failures)

    async def clear(self, user_id: str, /) -> None:
        """Forget the account's record."""
        self._entries.pop(user_id, None)

    def _live(self, user_id: str, now: datetime) -> _Entry | None:
        entry = self._entries.get(user_id)
        if entry is not None and self._expired(entry, now):
            del self._entries[user_id]
            return None
        return entry

    def _expired(self, entry: _Entry, now: datetime) -> bool:
        if _lock_end(entry.record, now) is not None or self._ttl is None:
            return False
        return now - entry.touched_at >= self._ttl

    def _collect(self, written: str, now: datetime) -> None:
        self._writes_since_sweep += 1
        if self._writes_since_sweep >= _SWEEP_INTERVAL:
            self._drop_expired(now)
        if self._max_entries is None or len(self._entries) <= self._max_entries:
            return
        self._drop_expired(now)
        excess = len(self._entries) - self._max_entries
        if excess <= 0:
            return
        candidates = sorted(
            (item for item in self._entries.items() if item[0] != written),
            key=lambda item: self._eviction_order(item[1], now),
        )
        for user_id, _ in candidates[:excess]:
            del self._entries[user_id]

    def _drop_expired(self, now: datetime) -> None:
        self._writes_since_sweep = 0
        for user_id in [u for u, entry in self._entries.items() if self._expired(entry, now)]:
            del self._entries[user_id]

    @staticmethod
    def _eviction_order(entry: _Entry, now: datetime) -> tuple[bool, datetime, int, datetime]:
        active = _lock_end(entry.record, now)
        return (active is not None, active or now, entry.record.failures, entry.touched_at)

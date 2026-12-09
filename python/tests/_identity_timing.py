"""Virtual time and costed hashers for the IdentityService timing tests."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from udibo.oauth2.identity import LockoutFailureResult, LockoutStatus, PasswordCredential

from ._identity_service import NOW

LOCK = timedelta(minutes=1)


class VirtualTime:
    """A monotonic clock that only the service's waits and the costed hashes move."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, duration: timedelta) -> None:
        self.now += duration.total_seconds()

    async def elapsed(self, run: Any) -> timedelta:
        started = self.now
        await run
        return timedelta(seconds=round(self.now - started, 9))


class CostedHasher:
    def __init__(self, clock: VirtualTime, cost: timedelta) -> None:
        self._clock = clock
        self._cost = cost

    async def hash(self, password: str, /) -> PasswordCredential:
        await self._clock.sleep(self._cost)
        return PasswordCredential(hash=f"costed:{password}", salt="salt")

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        await self._clock.sleep(self._cost)
        return credential.hash == f"costed:{password}"

    def needs_rehash(self, credential: PasswordCredential, /) -> bool:
        return False


class LockoutHolding:
    def __init__(self) -> None:
        self.user_id = ""
        self.over_budget_user_id = ""

    async def status(self, user_id: str, /) -> LockoutStatus:
        if user_id == self.user_id:
            return LockoutStatus(locked=True, failures=3, locked_until=NOW + LOCK)
        return LockoutStatus(locked=False, failures=0)

    async def reserve_attempt(self, user_id: str, /) -> LockoutFailureResult:
        if user_id == self.over_budget_user_id:
            return LockoutFailureResult(
                failures=4, locked=True, just_locked=False, locked_until=NOW + LOCK
            )
        return LockoutFailureResult(failures=1, locked=False, just_locked=False)

    async def release_attempt(self, user_id: str, /) -> bool:
        return True

    async def reset(self, user_id: str, /) -> None:
        pass

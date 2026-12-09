"""IdentityService account lockout, the sign-in throttle and the unlock link."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from udibo.oauth2.identity import (
    AccountUnlocked,
    DefaultAccountLockout,
    DeliveryHooks,
    DeliveryMessage,
    IdentityError,
    IdentityEvent,
    IdentityService,
    LockoutFailureResult,
    LockoutStatus,
    MemoryLockoutStore,
    PasswordCredential,
    ProtectionMode,
    UnlockAccountRefusal,
)
from udibo.oauth2.identity.events import (
    AccountUnlockCompletedEvent,
    AccountUnlockRequestedEvent,
    LockoutEvent,
    SignInFailedEvent,
    SignInLockedEvent,
    SignInRateLimitedEvent,
)
from udibo.oauth2.testing import ManualClock

from ._identity_service import (
    NOW,
    MemoryUserStore,
    TestUser,
    events_of,
    last_event,
    limiter,
    service_without_floor,
    tokens_for,
)

MAX_ATTEMPTS = 3
CONCURRENT_GUESSES = 10
LOCK_DURATION = timedelta(minutes=1)


async def _sign_up_alice(service: IdentityService[TestUser]) -> TestUser:
    return await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})


def _lockout(clock: ManualClock, max_attempts: int = MAX_ATTEMPTS) -> DefaultAccountLockout:
    return DefaultAccountLockout(
        max_attempts=max_attempts,
        lock_duration=LOCK_DURATION,
        store=MemoryLockoutStore(clock=clock),
        clock=clock,
    )


def _lockout_service(
    *,
    protection_mode: ProtectionMode = ProtectionMode.ENFORCE,
    delivery: DeliveryHooks | None = None,
) -> tuple[IdentityService[TestUser], list[IdentityEvent]]:
    clock = ManualClock(NOW)
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=tokens_for(clock),
        lockout=_lockout(clock),
        protection_mode=protection_mode,
        delivery=delivery,
        base_url="https://app.example",
        on_event=events.append,
        clock=clock,
    )
    return service, events


async def test_locks_after_repeated_failures_and_refuses_even_the_correct_password() -> None:
    service, events = _lockout_service()
    user = await _sign_up_alice(service)
    for _ in range(3):
        assert await service.sign_in(identifier="a@b.co", password="wrong") is None
    lock = last_event(events, LockoutEvent)
    assert lock.user_id == user.id
    assert lock.failures == 3
    assert lock.enforced is True
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None
    last_event(events, SignInLockedEvent)


async def test_resets_the_failure_count_on_success() -> None:
    service, events = _lockout_service()
    await _sign_up_alice(service)
    for _ in range(2):
        for _ in range(2):
            await service.sign_in(identifier="a@b.co", password="wrong")
        assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None
    assert events_of(events, LockoutEvent) == []


async def test_log_only_mode_records_lockout_events_but_never_blocks() -> None:
    service, events = _lockout_service(protection_mode=ProtectionMode.LOG_ONLY)
    await _sign_up_alice(service)
    for _ in range(4):
        await service.sign_in(identifier="a@b.co", password="wrong")
    assert last_event(events, LockoutEvent).enforced is False
    assert last_event(events, SignInLockedEvent).enforced is False
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None


async def test_log_only_mode_emits_rate_limited_without_raising() -> None:
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        rate_limiter=limiter(1),
        protection_mode=ProtectionMode.LOG_ONLY,
        on_event=events.append,
    )
    await service.sign_in(identifier="ghost@b.co", password="x")
    await service.sign_in(identifier="ghost@b.co", password="x")
    assert last_event(events, SignInRateLimitedEvent).enforced is False


async def test_unlock_account_clears_the_lock_through_the_mailed_single_use_token() -> None:
    messages: list[DeliveryMessage] = []
    service, events = _lockout_service(delivery=DeliveryHooks(send_account_unlock=messages.append))
    user = await _sign_up_alice(service)
    for _ in range(3):
        await service.sign_in(identifier="a@b.co", password="wrong")
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None

    await service.request_account_unlock(user_id=user.id, email="a@b.co")
    assert len(messages) == 1
    token = messages[0].token.expose()
    assert messages[0].url == f"https://app.example/unlock-account?token={token}"
    last_event(events, AccountUnlockRequestedEvent)

    assert await service.unlock_account(token) == AccountUnlocked(user.id)
    last_event(events, AccountUnlockCompletedEvent)
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None
    assert await service.unlock_account(token) is UnlockAccountRefusal.INVALID
    assert await service.unlock_account("garbage") is UnlockAccountRefusal.INVALID


async def test_reset_password_clears_an_active_lockout() -> None:
    clock = ManualClock(NOW)
    messages: list[DeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=tokens_for(clock),
        lockout=_lockout(clock),
        delivery=DeliveryHooks(send_password_reset=messages.append),
        clock=clock,
    )
    await _sign_up_alice(service)
    for _ in range(3):
        await service.sign_in(identifier="a@b.co", password="wrong")
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None
    await service.request_password_reset("a@b.co")
    assert await service.reset_password(
        token=messages[0].token.expose(), password="brand-new-pass-1"
    )
    assert await service.sign_in(identifier="a@b.co", password="brand-new-pass-1") is not None


async def test_reset_sign_in_throttle_clears_one_identifiers_window() -> None:
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=limiter(2))
    await _sign_up_alice(service)
    await service.sign_in(identifier="a@b.co", password="wrong")
    await service.sign_in(identifier="a@b.co", password="wrong")
    with pytest.raises(IdentityError):
        await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    await service.reset_sign_in_throttle("a@b.co")
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None


async def test_reset_sign_in_throttle_clears_the_window_an_untrimmed_identifier_filled() -> None:
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=limiter(2))
    await _sign_up_alice(service)
    await service.sign_in(identifier=" a@b.co ", password="wrong")
    await service.sign_in(identifier="a@b.co", password="wrong")
    with pytest.raises(IdentityError):
        await service.sign_in(identifier="a@b.co ", password="hunter2hunter2")
    await service.reset_sign_in_throttle("  a@b.co  ")
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None


# Lockout under concurrent sign-ins


class GatedHasher:
    """Holds every verify until released, and counts them."""

    def __init__(self) -> None:
        self.verify_calls = 0
        self._gate = asyncio.Event()

    def release(self) -> None:
        self._gate.set()

    async def hash(self, password: str, /) -> PasswordCredential:
        return PasswordCredential(hash=f"gated:{password}", salt="salt")

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        self.verify_calls += 1
        await self._gate.wait()
        return credential.hash == f"gated:{password}"

    def needs_rehash(self, credential: PasswordCredential, /) -> bool:
        return False


class _Concurrent:
    def __init__(self, protection_mode: ProtectionMode = ProtectionMode.ENFORCE) -> None:
        self.clock = ManualClock(NOW)
        self.events: list[IdentityEvent] = []
        self.hasher = GatedHasher()
        self.lockout = _lockout(self.clock)
        self.service = service_without_floor(
            users=MemoryUserStore(),
            passwords=self.hasher,
            lockout=self.lockout,
            protection_mode=protection_mode,
            on_event=self.events.append,
            clock=self.clock,
        )

    async def guess_concurrently(self) -> list[TestUser | None]:
        settled = 0

        async def guess() -> TestUser | None:
            nonlocal settled
            try:
                return await self.service.sign_in(identifier="a@b.co", password="wrong")
            finally:
                settled += 1

        tasks = [asyncio.create_task(guess()) for _ in range(CONCURRENT_GUESSES)]
        for _ in range(10_000):
            if self.hasher.verify_calls + settled == CONCURRENT_GUESSES:
                break
            await asyncio.sleep(0)
        assert self.hasher.verify_calls + settled == CONCURRENT_GUESSES
        self.hasher.release()
        return list(await asyncio.gather(*tasks))


async def test_lets_at_most_max_attempts_concurrent_guesses_reach_the_password_check() -> None:
    c = _Concurrent()
    user = await _sign_up_alice(c.service)
    results = await c.guess_concurrently()
    assert results == [None] * CONCURRENT_GUESSES
    assert c.hasher.verify_calls == MAX_ATTEMPTS, (
        "every guess past the budget must be refused before the password check"
    )
    assert events_of(c.events, LockoutEvent) == [
        LockoutEvent(
            user_id=user.id,
            identifier="a@b.co",
            failures=MAX_ATTEMPTS,
            locked_until=NOW + LOCK_DURATION,
            enforced=True,
        )
    ]
    assert [e.enforced for e in events_of(c.events, SignInLockedEvent)] == [True] * (
        CONCURRENT_GUESSES - MAX_ATTEMPTS
    )
    assert len(events_of(c.events, SignInFailedEvent)) == MAX_ATTEMPTS
    assert (await c.lockout.status(user.id)).locked_until == NOW + LOCK_DURATION


async def test_refuses_the_correct_password_once_concurrent_guesses_spent_the_budget() -> None:
    c = _Concurrent()
    await _sign_up_alice(c.service)
    await c.guess_concurrently()
    assert await c.service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None
    assert c.hasher.verify_calls == MAX_ATTEMPTS


async def test_log_only_mode_verifies_every_concurrent_guess_and_still_locks_once() -> None:
    c = _Concurrent(ProtectionMode.LOG_ONLY)
    user = await _sign_up_alice(c.service)
    await c.guess_concurrently()
    assert c.hasher.verify_calls == CONCURRENT_GUESSES
    assert [(e.failures, e.enforced) for e in events_of(c.events, LockoutEvent)] == [
        (MAX_ATTEMPTS, False)
    ]
    assert [e.enforced for e in events_of(c.events, SignInLockedEvent)] == [False] * (
        CONCURRENT_GUESSES - MAX_ATTEMPTS
    )
    assert (await c.lockout.status(user.id)).failures == CONCURRENT_GUESSES
    assert await c.service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None
    assert await c.lockout.status(user.id) == LockoutStatus(locked=False, failures=0)


async def test_log_only_mode_reports_a_lock_the_status_read_found_once_per_attempt() -> None:
    c = _Concurrent(ProtectionMode.LOG_ONLY)
    await _sign_up_alice(c.service)
    c.hasher.release()
    for _ in range(MAX_ATTEMPTS):
        await c.service.sign_in(identifier="a@b.co", password="wrong")
    assert events_of(c.events, SignInLockedEvent) == []
    for _ in range(2):
        await c.service.sign_in(identifier="a@b.co", password="wrong")
    assert [e.enforced for e in events_of(c.events, SignInLockedEvent)] == [False, False], (
        "the refused reservation must not report a lock the status read already reported"
    )


class _FailingOnThreshold:
    def __init__(self) -> None:
        self.verify_calls = 0

    async def hash(self, password: str, /) -> PasswordCredential:
        return PasswordCredential(hash=f"plain:{password}", salt="salt")

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        self.verify_calls += 1
        if self.verify_calls == MAX_ATTEMPTS:
            raise RuntimeError("verifier unavailable")
        return credential.hash == f"plain:{password}"

    def needs_rehash(self, credential: PasswordCredential, /) -> bool:
        return False


async def test_fires_the_lockout_event_when_the_threshold_attempt_raises() -> None:
    clock = ManualClock(NOW)
    events: list[IdentityEvent] = []
    lockout = _lockout(clock)
    service = service_without_floor(
        users=MemoryUserStore(),
        passwords=_FailingOnThreshold(),
        lockout=lockout,
        on_event=events.append,
        clock=clock,
    )
    user = await _sign_up_alice(service)
    for _ in range(MAX_ATTEMPTS - 1):
        await service.sign_in(identifier="a@b.co", password="wrong")
    with pytest.raises(RuntimeError, match="verifier unavailable"):
        await service.sign_in(identifier="a@b.co", password="wrong")
    await service.sign_in(identifier="a@b.co", password="wrong")
    assert [(e.user_id, e.failures) for e in events_of(events, LockoutEvent)] == [
        (user.id, MAX_ATTEMPTS)
    ], "the lock the raised attempt created must still announce itself"
    assert (await lockout.status(user.id)).locked is True


async def test_signs_in_with_the_correct_password_on_the_threshold_attempt() -> None:
    c = _Concurrent()
    user = await _sign_up_alice(c.service)
    c.hasher.release()
    for _ in range(MAX_ATTEMPTS - 1):
        await c.service.sign_in(identifier="a@b.co", password="wrong")
    signed_in = await c.service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert signed_in is not None
    assert signed_in.id == user.id
    assert events_of(c.events, LockoutEvent) == []
    assert await c.lockout.status(user.id) == LockoutStatus(locked=False, failures=0)


async def test_clears_the_reserved_attempt_when_the_sign_in_succeeds() -> None:
    c = _Concurrent()
    user = await _sign_up_alice(c.service)
    c.hasher.release()
    for _ in range(MAX_ATTEMPTS):
        assert await c.service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    for _ in range(MAX_ATTEMPTS - 1):
        await c.service.sign_in(identifier="a@b.co", password="wrong")
    status = await c.lockout.status(user.id)
    assert (status.locked, status.failures) == (False, MAX_ATTEMPTS - 1)


class _NoCredentials(MemoryUserStore):
    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        return None


async def test_reserves_no_attempt_for_an_account_without_a_password() -> None:
    clock = ManualClock(NOW)
    lockout_store = MemoryLockoutStore(clock=clock)
    service = service_without_floor(
        users=_NoCredentials(),
        lockout=DefaultAccountLockout(max_attempts=1, store=lockout_store, clock=clock),
        clock=clock,
    )
    user = await _sign_up_alice(service)
    for _ in range(3):
        await service.sign_in(identifier="a@b.co", password="anything")
    assert await lockout_store.get(user.id, clock.now()) is None


class _RefusingLockout:
    def __init__(self) -> None:
        self.calls: list[str] = []

    async def status(self, user_id: str, /) -> LockoutStatus:
        return LockoutStatus(locked=False, failures=0)

    async def reserve_attempt(self, user_id: str, /) -> LockoutFailureResult:
        self.calls.append("reserve_attempt")
        return LockoutFailureResult(
            failures=4, locked=True, just_locked=False, locked_until=NOW + LOCK_DURATION
        )

    async def release_attempt(self, user_id: str, /) -> bool:
        self.calls.append("release_attempt")
        return True

    async def reset(self, user_id: str, /) -> None:
        pass


async def test_refuses_through_a_custom_lockouts_reservation_before_the_password_check() -> None:
    hasher = GatedHasher()
    hasher.release()
    lockout = _RefusingLockout()
    service = service_without_floor(users=MemoryUserStore(), passwords=hasher, lockout=lockout)
    await _sign_up_alice(service)
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None, (
        "a refused reservation must refuse even the correct password"
    )
    assert hasher.verify_calls == 0
    assert lockout.calls == ["reserve_attempt", "release_attempt"]

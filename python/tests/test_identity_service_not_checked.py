"""IdentityService when a verifier could not check the password: refuse, never count it."""

from __future__ import annotations

import asyncio
import logging
import types
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2.identity import (
    DefaultAccountLockout,
    IdentityEvent,
    IdentityService,
    LockoutFailureResult,
    LockoutStatus,
    MemoryLockoutStore,
    ProtectionMode,
)
from udibo.oauth2.identity import service as service_module
from udibo.oauth2.identity.events import LockoutEvent, SignInFailedEvent
from udibo.oauth2.identity.migration import PasswordNotCheckedError

from ._identity_service import (
    CountingLockout,
    MemoryUserStore,
    TestUser,
    events_of,
    last_event,
    service_without_floor,
    wait_until,
)
from ._identity_timing import CostedHasher, VirtualTime

MAX_ATTEMPTS = 3
IMPORTED = "imported@b.co"
PASSWORD = "s3cret-pw"


class SwitchableVerifier:
    """Raises PasswordNotCheckedError until ``checking``; can hold every call at a gate."""

    def __init__(self) -> None:
        self.checking = False
        self.calls = 0
        self.entered = 0
        self.gate: asyncio.Event | None = None
        self.unchecked_password: str | None = None
        self.error: Exception | None = None

    @property
    def id(self) -> str:
        return "remote"

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith("remote$")

    def hold(self) -> asyncio.Event:
        self.gate = asyncio.Event()
        return self.gate

    async def verify(self, password: str, phc: str, /) -> bool:
        if self.error is not None:
            raise self.error
        if self.gate is not None:
            self.entered += 1
            await self.gate.wait()
        self.calls += 1
        if not self.checking:
            raise PasswordNotCheckedError("budget spent")
        result = phc == f"remote${password}"
        if password == self.unchecked_password:
            raise PasswordNotCheckedError
        return result


class ParkedStore(MemoryUserStore):
    """Holds the first ``parked_reads`` imported-hash reads until ``release``."""

    def __init__(self) -> None:
        super().__init__()
        self.parked: asyncio.Event | None = None
        self.parked_limit = 0
        self.parked_reads = 0

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        if self.parked is not None:
            self.parked_reads += 1
            if self.parked_reads <= self.parked_limit:
                await self.parked.wait()
        return await super().get_legacy_credential(user_id)


@dataclass
class NotChecked:
    service: IdentityService[TestUser]
    store: ParkedStore
    user_id: str
    remote: SwitchableVerifier
    lockout: Any
    events: list[IdentityEvent]

    async def sign_in(self, password: str = PASSWORD) -> TestUser | None:
        return await self.service.sign_in(identifier=IMPORTED, password=password)


def _lockout() -> DefaultAccountLockout:
    return DefaultAccountLockout(
        max_attempts=MAX_ATTEMPTS, lock_duration=timedelta(minutes=1), store=MemoryLockoutStore()
    )


def _not_checked(**options: Any) -> NotChecked:
    store = ParkedStore()
    user_id = store.import_user(IMPORTED, f"remote${PASSWORD}")
    remote = SwitchableVerifier()
    lockout = options.pop("lockout", None) or _lockout()
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store,
        legacy_verifiers=[remote],
        lockout=lockout,
        on_event=events.append,
        **options,
    )
    return NotChecked(service, store, user_id, remote, lockout, events)


async def test_leaves_the_account_unlocked_after_many_unchecked_attempts() -> None:
    n = _not_checked()
    for _ in range(MAX_ATTEMPTS + 2):
        assert await n.sign_in() is None
    assert n.remote.calls == MAX_ATTEMPTS + 2
    status = await n.lockout.status(n.user_id)
    assert status.failures == 0, "an unchecked attempt must not count toward the lockout"
    assert status.locked is False
    assert events_of(n.events, LockoutEvent) == []
    n.remote.checking = True
    signed_in = await n.sign_in()
    assert signed_in is not None
    assert signed_in.id == n.user_id


async def test_reports_a_distinct_failure_reason_for_an_unchecked_attempt() -> None:
    n = _not_checked()
    await n.sign_in()
    n.remote.checking = True
    await n.sign_in("wrong-pw")
    assert events_of(n.events, SignInFailedEvent) == [
        SignInFailedEvent(identifier=IMPORTED, reason="not_checked", user_id=n.user_id),
        SignInFailedEvent(identifier=IMPORTED, reason="wrong_password", user_id=n.user_id),
    ]


async def test_does_not_log_an_unchecked_attempt_as_a_raising_verifier(
    caplog: pytest.LogCaptureFixture,
) -> None:
    n = _not_checked()
    with caplog.at_level(logging.ERROR):
        await n.sign_in()
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []


async def test_keeps_counting_the_wrong_passwords_around_an_unchecked_attempt() -> None:
    n = _not_checked()
    n.remote.checking = True
    await n.sign_in("wrong-1")
    await n.sign_in("wrong-2")
    n.remote.checking = False
    await n.sign_in()
    assert (await n.lockout.status(n.user_id)).failures == 2
    n.remote.checking = True
    await n.sign_in("wrong-3")
    assert (await n.lockout.status(n.user_id)).locked is True
    assert last_event(n.events, LockoutEvent).failures == MAX_ATTEMPTS


async def test_leaves_the_account_unlocked_when_unchecked_attempts_overlap() -> None:
    n = _not_checked()
    gate = n.remote.hold()
    attempts = [asyncio.create_task(n.sign_in()) for _ in range(MAX_ATTEMPTS)]
    await wait_until(lambda: n.remote.entered == MAX_ATTEMPTS)
    assert (await n.lockout.status(n.user_id)).locked is True, (
        "the last overlapping reservation reaches the threshold before any is released"
    )
    gate.set()
    assert await asyncio.gather(*attempts) == [None] * MAX_ATTEMPTS
    status = await n.lockout.status(n.user_id)
    assert status.locked is False, "releasing the threshold attempt must drop its lock"
    assert status.failures == 0
    assert events_of(n.events, LockoutEvent) == []
    n.remote.checking = True
    assert await n.sign_in() is not None


async def test_drops_a_sign_in_that_reserved_after_an_unchecked_transient_lock_landed() -> None:
    n = _not_checked()
    n.store.parked = asyncio.Event()
    n.store.parked_limit = MAX_ATTEMPTS
    late = [asyncio.create_task(n.sign_in()) for _ in range(MAX_ATTEMPTS)]
    await wait_until(lambda: n.store.parked_reads == MAX_ATTEMPTS)
    gate = n.remote.hold()
    unchecked = [asyncio.create_task(n.sign_in()) for _ in range(MAX_ATTEMPTS)]
    await wait_until(lambda: n.remote.entered == MAX_ATTEMPTS)
    n.store.parked.set()
    assert await asyncio.gather(*late) == [None] * MAX_ATTEMPTS
    gate.set()
    await asyncio.gather(*unchecked)
    status = await n.lockout.status(n.user_id)
    assert status.locked is False, "no password was checked, so no lock may stand"
    assert status.failures == 0
    assert events_of(n.events, LockoutEvent) == []
    n.remote.gate = None
    n.remote.checking = True
    assert await n.sign_in() is not None


async def test_announces_once_a_lock_an_unchecked_attempt_reached_that_survives_release() -> None:
    n = _not_checked(protection_mode=ProtectionMode.LOG_ONLY)
    n.remote.checking = True
    await n.sign_in("wrong-1")
    await n.sign_in("wrong-2")
    gate = n.remote.hold()
    n.remote.unchecked_password = "not-checked"
    unchecked = asyncio.create_task(n.sign_in("not-checked"))
    await wait_until(lambda: n.remote.entered == 1)
    checked_while_held = asyncio.create_task(n.sign_in("wrong-3"))
    await wait_until(lambda: n.remote.entered == 2)
    gate.set()
    await asyncio.gather(unchecked, checked_while_held)
    assert (await n.lockout.status(n.user_id)).locked is True
    assert [e.failures for e in events_of(n.events, LockoutEvent)] == [MAX_ATTEMPTS], (
        "the lock that stands must be announced, or no unlock email goes out"
    )


async def test_does_not_announce_again_over_a_lock_another_attempt_announced() -> None:
    n = _not_checked(protection_mode=ProtectionMode.LOG_ONLY)
    n.remote.checking = True
    for _ in range(MAX_ATTEMPTS):
        await n.sign_in("wrong-pw")
    n.remote.checking = False
    await n.sign_in()
    assert (await n.lockout.status(n.user_id)).locked is True
    assert [e.failures for e in events_of(n.events, LockoutEvent)] == [MAX_ATTEMPTS]


class _Delegating:
    def __init__(self, inner: DefaultAccountLockout) -> None:
        self.inner = inner

    async def status(self, user_id: str, /) -> LockoutStatus:
        return await self.inner.status(user_id)

    async def reserve_attempt(self, user_id: str, /) -> LockoutFailureResult:
        return await self.inner.reserve_attempt(user_id)

    async def release_attempt(self, user_id: str, /) -> bool:
        raise RuntimeError("store down")

    async def reset(self, user_id: str, /) -> None:
        await self.inner.reset(user_id)


class _NoRelease(_Delegating):
    async def release_attempt(self, user_id: str, /) -> bool:
        return False


async def test_announces_the_lock_before_reraising_when_the_release_fails() -> None:
    n = _not_checked(lockout=_Delegating(_lockout()))
    for _ in range(MAX_ATTEMPTS):
        with pytest.raises(RuntimeError, match="store down"):
            await n.sign_in()
    assert [e.failures for e in events_of(n.events, LockoutEvent)] == [MAX_ATTEMPTS]


async def test_leaves_the_account_unlocked_when_a_flood_is_refused_by_the_transient_lock() -> None:
    n = _not_checked()
    gate = n.remote.hold()
    checked = [asyncio.create_task(n.sign_in()) for _ in range(MAX_ATTEMPTS)]
    await wait_until(lambda: n.remote.entered == MAX_ATTEMPTS)
    refused = await asyncio.gather(*(n.sign_in() for _ in range(MAX_ATTEMPTS * 2)))
    assert refused == [None] * (MAX_ATTEMPTS * 2)
    assert n.remote.entered == MAX_ATTEMPTS, "a refused attempt never reaches the verifier"
    gate.set()
    await asyncio.gather(*checked)
    status = await n.lockout.status(n.user_id)
    assert status.locked is False, "a lock no checked password created must not stay"
    assert status.failures == 0
    assert events_of(n.events, LockoutEvent) == []


async def test_never_records_a_failure_for_an_unchecked_attempt() -> None:
    lockout = CountingLockout()
    n = _not_checked(lockout=lockout)
    await n.sign_in()
    assert lockout.failures == []
    n.remote.checking = True
    await n.sign_in("wrong-pw")
    assert lockout.failures == [n.user_id]


async def test_keeps_the_attempt_counted_and_reports_the_lock_when_release_fails() -> None:
    inner = _lockout()
    n = _not_checked(lockout=_NoRelease(inner))
    for _ in range(MAX_ATTEMPTS):
        await n.sign_in()
    assert (await inner.status(n.user_id)).locked is True
    assert [e.failures for e in events_of(n.events, LockoutEvent)] == [MAX_ATTEMPTS], (
        "a lock that stands must announce itself once"
    )


async def test_still_counts_an_ordinary_verifier_raise_as_a_wrong_password(
    caplog: pytest.LogCaptureFixture,
) -> None:
    n = _not_checked()
    n.remote.error = RuntimeError("bad hash")
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        await n.sign_in()
    assert (await n.lockout.status(n.user_id)).failures == 1
    assert last_event(n.events, SignInFailedEvent).reason == "wrong_password"
    assert len([r for r in caplog.records if r.levelno >= logging.ERROR]) == 1


async def test_refuses_an_unchecked_attempt_with_the_wrong_password_result_and_floor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = VirtualTime()
    monkeypatch.setattr(service_module, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    floor = timedelta(milliseconds=150)
    n = _not_checked(
        passwords=CostedHasher(clock, timedelta(milliseconds=6)),
        failed_sign_in_floor=floor,
        sleep=clock.sleep,
    )
    results: list[object] = []

    async def attempt(password: str) -> None:
        results.append(await n.sign_in(password))

    unchecked = await clock.elapsed(attempt(PASSWORD))
    n.remote.checking = True
    wrong = await clock.elapsed(attempt("wrong-pw"))
    assert results == [None, None]
    assert (unchecked, wrong) == (floor, floor)


async def test_a_resolver_that_did_not_check_refuses_with_reason_not_checked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    events: list[IdentityEvent] = []

    async def resolve(identifier: str, password: str) -> None:
        raise PasswordNotCheckedError("circuit open")

    service = service_without_floor(
        users=MemoryUserStore(), resolve_unknown_identifier=resolve, on_event=events.append
    )
    with caplog.at_level(logging.ERROR):
        assert await service.sign_in(identifier="ghost@b.co", password="pw-ghost") is None
    assert events == [SignInFailedEvent(identifier="ghost@b.co", reason="not_checked")]
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []

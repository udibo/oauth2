"""MfaService runs TOTP enrollment, replay-guarded checks and recovery codes."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2.identity import (
    DefaultRateLimiter,
    IdentityError,
    IdentityErrorCode,
    IdentityEvent,
    MemoryRateLimitStore,
    ProtectionMode,
    RateLimitResult,
)
from udibo.oauth2.identity.events import (
    MfaVerifyFailedEvent,
    MfaVerifyRateLimitedEvent,
    MfaVerifySucceededEvent,
)
from udibo.oauth2.identity.mfa import (
    MemoryMfaStore,
    MfaEnrollmentConfirmed,
    MfaEnrollmentStatus,
    MfaMethod,
    MfaRejected,
    MfaService,
    MfaTotpOptions,
    MfaTotpRecord,
    MfaVerified,
    MfaVerifyFailureReason,
    generate_totp_code,
)
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing import ManualClock

_START = datetime(2023, 11, 14, 22, 13, 20, tzinfo=UTC)
_PERIOD = timedelta(seconds=30)
TOTP_OK = MfaVerified(MfaMethod.TOTP)
INVALID = MfaRejected(MfaVerifyFailureReason.INVALID)
REPLAYED = MfaRejected(MfaVerifyFailureReason.REPLAYED)


def _recovery_ok(remaining: int) -> MfaVerified:
    return MfaVerified(MfaMethod.RECOVERY, remaining)


@dataclass
class _Enrolled:
    base32: str
    recovery_codes: list[str]


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock(_START)


def _limiter(limit: int, window: timedelta = timedelta(minutes=1)) -> DefaultRateLimiter:
    return DefaultRateLimiter(store=MemoryRateLimitStore(), limit=limit, window=window)


def _service(clock: ManualClock, store: Any = None, **options: Any) -> MfaService:
    return MfaService(store=MemoryMfaStore() if store is None else store, clock=clock, **options)


def _code(clock: ManualClock, secret: str | Secret, **options: Any) -> str:
    return generate_totp_code(secret, at=clock.now(), **options)


async def _enroll(mfa: MfaService, clock: ManualClock, user_id: str) -> _Enrolled:
    start = await mfa.start_enrollment(
        user_id, issuer="Udibo", account_name=f"{user_id}@example.com"
    )
    confirmation = await mfa.confirm_enrollment(user_id, _code(clock, start.base32))
    assert confirmation is not None
    return _Enrolled(start.base32.expose(), [code.expose() for code in confirmation.recovery_codes])


class _Events:
    def __init__(self) -> None:
        self.events: list[IdentityEvent] = []

    def __call__(self, event: IdentityEvent) -> None:
        self.events.append(event)

    @property
    def types(self) -> list[str]:
        return [event.type for event in self.events]


async def test_runs_the_full_lifecycle(clock: ManualClock) -> None:
    mfa = _service(clock)
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert f"secret={start.base32.expose()}" in start.otpauth_uri.expose()
    assert "secret" not in repr(start)
    assert not await mfa.is_enrolled("u1")
    confirmation = await mfa.confirm_enrollment("u1", _code(clock, start.base32))
    assert isinstance(confirmation, MfaEnrollmentConfirmed)
    assert len(confirmation.recovery_codes) == 10
    assert await mfa.is_enrolled("u1")
    clock.advance(_PERIOD)
    code = _code(clock, start.base32)
    assert await mfa.verify("u1", code) == TOTP_OK
    assert await mfa.verify("u1", code) == REPLAYED
    clock.advance(_PERIOD)
    assert await mfa.verify("u1", _code(clock, start.base32)) == TOTP_OK
    recovery = confirmation.recovery_codes[0].expose()
    assert await mfa.verify("u1", recovery) == _recovery_ok(9)
    assert await mfa.verify("u1", recovery) == INVALID
    regenerated = await mfa.regenerate_recovery_codes("u1")
    assert len(regenerated) == 10
    assert await mfa.verify("u1", confirmation.recovery_codes[1].expose()) == INVALID
    assert await mfa.verify("u1", regenerated[0].expose()) == _recovery_ok(9)
    await mfa.disable("u1")
    assert not await mfa.is_enrolled("u1")
    clock.advance(_PERIOD)
    assert await mfa.verify("u1", _code(clock, start.base32)) == INVALID
    assert await mfa.verify("u1", regenerated[1].expose()) == INVALID


async def test_accepts_recovery_codes_in_any_case_and_without_separators(
    clock: ManualClock,
) -> None:
    mfa = _service(clock)
    enrolled = await _enroll(mfa, clock, "u1")
    submitted = enrolled.recovery_codes[0].lower().replace("-", "")
    assert await mfa.verify("u1", submitted) == _recovery_ok(9)


async def test_ignores_a_pending_secret_until_confirmed(clock: ManualClock) -> None:
    mfa = _service(clock)
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert await mfa.verify("u1", _code(clock, start.base32)) == INVALID


async def test_refuses_a_wrong_confirmation_code(clock: ManualClock) -> None:
    mfa = _service(clock)
    await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert await mfa.confirm_enrollment("u1", "000000") is None
    assert not await mfa.is_enrolled("u1")


async def test_refuses_confirmation_with_nothing_pending(clock: ManualClock) -> None:
    assert await _service(clock).confirm_enrollment("u1", "123456") is None


async def test_refuses_enrollment_while_a_credential_is_active(clock: ManualClock) -> None:
    mfa = _service(clock)
    await _enroll(mfa, clock, "u1")
    with pytest.raises(IdentityError) as started:
        await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert started.value.code == IdentityErrorCode.MFA_ALREADY_ENROLLED
    with pytest.raises(IdentityError) as confirmed:
        await mfa.confirm_enrollment("u1", "000000")
    assert confirmed.value.code == IdentityErrorCode.MFA_ALREADY_ENROLLED


async def test_allows_a_fresh_enrollment_after_disable(clock: ManualClock) -> None:
    mfa = _service(clock)
    old = await _enroll(mfa, clock, "u1")
    await mfa.disable("u1")
    clock.advance(_PERIOD)
    new = await _enroll(mfa, clock, "u1")
    assert new.base32 != old.base32
    clock.advance(_PERIOD)
    assert await mfa.verify("u1", _code(clock, new.base32)) == TOTP_OK
    assert await mfa.verify("u1", _code(clock, old.base32)) == INVALID


async def test_does_not_confirm_a_code_for_a_replaced_pending_secret(clock: ManualClock) -> None:
    mfa = _service(clock)
    first = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    first_code = _code(clock, first.base32)
    await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert await mfa.confirm_enrollment("u1", first_code) is None
    assert not await mfa.is_enrolled("u1")


async def test_refuses_the_confirmation_code_replayed_as_the_first_check(
    clock: ManualClock,
) -> None:
    mfa = _service(clock)
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    code = _code(clock, start.base32)
    assert await mfa.confirm_enrollment("u1", code) is not None
    assert await mfa.verify("u1", code) == REPLAYED


async def test_scopes_verification_to_the_requested_method(clock: ManualClock) -> None:
    mfa = _service(clock)
    enrolled = await _enroll(mfa, clock, "u1")
    assert await mfa.verify("u1", enrolled.recovery_codes[0], method=MfaMethod.TOTP) == INVALID
    assert await mfa.verify("u1", enrolled.recovery_codes[0]) == _recovery_ok(9)
    clock.advance(_PERIOD)
    code = _code(clock, enrolled.base32)
    # A TOTP code tried as a recovery code leaves the replay guard unspent.
    assert await mfa.verify("u1", code, method=MfaMethod.RECOVERY) == INVALID
    assert await mfa.verify("u1", code) == TOTP_OK


async def test_refuses_an_unknown_method(clock: ManualClock) -> None:
    mfa = _service(clock)
    method: Any = "sms"
    with pytest.raises(ValueError, match="sms"):
        await mfa.verify("u1", "000000", method=method)


async def test_does_not_burn_a_recovery_code_when_scoped_to_totp(clock: ManualClock) -> None:
    store = MemoryMfaStore()
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    assert await mfa.verify("u1", enrolled.recovery_codes[0], method=MfaMethod.TOTP) == INVALID
    assert len(await store.get_recovery_hashes("u1")) == 10


async def test_refuses_to_regenerate_without_an_active_enrollment(clock: ManualClock) -> None:
    with pytest.raises(IdentityError, match="not enrolled") as caught:
        await _service(clock).regenerate_recovery_codes("u1")
    assert caught.value.code == IdentityErrorCode.MFA_NOT_ENROLLED


class _FailingClear(MemoryMfaStore):
    async def clear_totp(self, user_id: str, /) -> None:
        raise RuntimeError("db down")


async def test_burns_recovery_codes_before_clearing_totp(clock: ManualClock) -> None:
    mfa = _service(clock, _FailingClear())
    enrolled = await _enroll(mfa, clock, "u1")
    with pytest.raises(RuntimeError, match="db down"):
        await mfa.disable("u1")
    assert await mfa.is_enrolled("u1")
    assert await mfa.verify("u1", enrolled.recovery_codes[0]) == INVALID
    clock.advance(_PERIOD)
    assert await mfa.verify("u1", _code(clock, enrolled.base32)) == TOTP_OK


async def test_rate_limits_verify_per_user(clock: ManualClock) -> None:
    mfa = _service(clock, rate_limiter=_limiter(1))
    enrolled = await _enroll(mfa, clock, "u1")
    assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
    with pytest.raises(IdentityError) as caught:
        await mfa.verify("u1", _code(clock, enrolled.base32))
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED
    assert caught.value.message == "too many MFA attempts"
    assert caught.value.retry_after is not None
    assert caught.value.retry_after > timedelta(0)
    # Another user has their own window.
    await mfa.start_enrollment("u2", issuer="Udibo", account_name="u2@example.com")


async def test_rate_limits_verify_by_default(clock: ManualClock) -> None:
    mfa = _service(clock)
    await _enroll(mfa, clock, "u1")
    for _ in range(10):
        assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
    with pytest.raises(IdentityError) as caught:
        await mfa.verify("u1", "000000")
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED


async def test_the_default_limiter_runs_on_the_service_clock(clock: ManualClock) -> None:
    mfa = _service(clock)
    await _enroll(mfa, clock, "u1")
    for _ in range(10):
        await mfa.verify("u1", "000000")
    clock.advance(timedelta(minutes=15))
    assert await mfa.verify("u1", "000000") == INVALID


async def test_lets_attempts_through_in_log_only_mode(clock: ManualClock) -> None:
    events = _Events()
    mfa = _service(
        clock, rate_limiter=_limiter(1), protection_mode=ProtectionMode.LOG_ONLY, on_event=events
    )
    enrolled = await _enroll(mfa, clock, "u1")
    assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
    clock.advance(_PERIOD)
    assert await mfa.verify("u1", _code(clock, enrolled.base32)) == TOTP_OK
    limited = [e for e in events.events if isinstance(e, MfaVerifyRateLimitedEvent)]
    assert limited
    assert limited[0].enforced is False
    assert limited[0].user_id == "u1"


async def test_emits_mfa_events(clock: ManualClock) -> None:
    events = _Events()
    mfa = _service(clock, on_event=events)
    enrolled = await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD)
    await mfa.verify("u1", _code(clock, enrolled.base32))
    await mfa.verify("u1", "000000")
    await mfa.verify("u1", enrolled.recovery_codes[0])
    await mfa.regenerate_recovery_codes("u1")
    await mfa.disable("u1")
    assert events.types == [
        "mfa.enrollment.confirmed",
        "mfa.verify.succeeded",
        "mfa.verify.failed",
        "mfa.verify.succeeded",
        "mfa.recovery_codes.regenerated",
        "mfa.disabled",
    ]
    assert events.events[1] == MfaVerifySucceededEvent(user_id="u1", method="totp")
    assert events.events[3] == MfaVerifySucceededEvent(
        user_id="u1", method="recovery", remaining_recovery_codes=9
    )


async def test_a_failing_event_hook_does_not_fail_the_check(
    clock: ManualClock, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(event: IdentityEvent) -> None:
        raise RuntimeError("audit down")

    mfa = _service(clock, on_event=broken)
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        enrolled = await _enroll(mfa, clock, "u1")
        clock.advance(_PERIOD)
        assert await mfa.verify("u1", _code(clock, enrolled.base32)) == TOTP_OK
    assert "mfa on_event hook failed" in caplog.text


async def test_applies_the_totp_options(clock: ManualClock) -> None:
    options = MfaTotpOptions(digits=8, period=timedelta(minutes=1), algorithm="SHA-256")
    mfa = _service(clock, totp=options, recovery_code_count=4)
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    uri = start.otpauth_uri.expose()
    assert "algorithm=SHA256" in uri
    assert "digits=8" in uri
    assert "period=60" in uri
    custom = {"digits": 8, "period": timedelta(minutes=1), "algorithm": "SHA-256"}
    confirmation = await mfa.confirm_enrollment("u1", _code(clock, start.base32, **custom))
    assert confirmation is not None
    assert len(confirmation.recovery_codes) == 4
    clock.advance(timedelta(minutes=1))
    assert await mfa.verify("u1", _code(clock, start.base32, **custom)) == TOTP_OK
    assert await mfa.verify("u1", _code(clock, start.base32)) == INVALID


async def test_applies_the_skew_window(clock: ManualClock) -> None:
    mfa = _service(clock, totp=MfaTotpOptions(windows=0))
    enrolled = await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD * 2)
    stale = generate_totp_code(enrolled.base32, at=clock.now() - _PERIOD)
    assert await mfa.verify("u1", stale) == INVALID


async def test_scopes_state_per_user(clock: ManualClock) -> None:
    mfa = _service(clock)
    await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD)
    u2 = await _enroll(mfa, clock, "u2")
    clock.advance(_PERIOD)
    assert await mfa.verify("u2", _code(clock, u2.base32)) == TOTP_OK
    assert await mfa.verify("u1", _code(clock, u2.base32)) == INVALID
    assert await mfa.verify("u1", u2.recovery_codes[0]) == INVALID


@pytest.mark.parametrize(
    "options",
    [
        {"digits": 6.5},
        {"digits": 0},
        {"period": timedelta(0)},
        {"period": timedelta(milliseconds=1500)},
        {"windows": -1},
        {"algorithm": "MD5"},
    ],
)
def test_refuses_unusable_totp_options(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="totp"):
        MfaTotpOptions(**options)


@pytest.mark.parametrize("count", [0, -1, True, 1.0])
def test_refuses_an_unusable_recovery_code_count(clock: ManualClock, count: Any) -> None:
    with pytest.raises(ValueError, match="recovery_code_count"):
        _service(clock, recovery_code_count=count)


def test_refuses_a_missing_store_and_an_unknown_protection_mode(clock: ManualClock) -> None:
    none: Any = None
    with pytest.raises(TypeError, match="MfaService requires store"):
        MfaService(store=none)
    mode: Any = "observe"
    with pytest.raises(ValueError, match="observe"):
        _service(clock, protection_mode=mode)


async def test_resets_the_window_on_a_successful_totp_check(clock: ManualClock) -> None:
    mfa = _service(clock, rate_limiter=_limiter(2, timedelta(hours=1)))
    enrolled = await _enroll(mfa, clock, "u1")
    for _ in range(3):
        clock.advance(_PERIOD)
        assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
        assert await mfa.verify("u1", _code(clock, enrolled.base32)) == TOTP_OK


async def test_resets_the_window_on_a_successful_recovery_check(clock: ManualClock) -> None:
    mfa = _service(clock, rate_limiter=_limiter(2, timedelta(hours=1)))
    enrolled = await _enroll(mfa, clock, "u1")
    for round_ in range(3):
        assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
        assert isinstance(await mfa.verify("u1", enrolled.recovery_codes[round_]), MfaVerified)


async def test_refuses_recovery_codes_without_an_active_credential(clock: ManualClock) -> None:
    store = MemoryMfaStore()
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    await store.clear_totp("u1")
    assert await mfa.verify("u1", enrolled.recovery_codes[0]) == INVALID
    assert len(await store.get_recovery_hashes("u1")) == 10


class _EmptySecret(MemoryMfaStore):
    async def get_totp(self, user_id: str, /) -> MfaTotpRecord | None:
        return MfaTotpRecord(secret_base32=Secret(""), last_step=0)


async def test_an_empty_secret_demands_mfa_and_refuses_every_code(clock: ManualClock) -> None:
    store = _EmptySecret()
    mfa = _service(clock, store)
    await store.set_recovery_hashes("u1", ["x"])
    assert await mfa.verify("u1", "000000") == INVALID
    assert await mfa.is_enrolled("u1")
    assert await mfa.enrollment_status("u1") is MfaEnrollmentStatus.ACTIVE
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert start.base32.expose()


class _CountingConsumes(MemoryMfaStore):
    def __init__(self) -> None:
        super().__init__()
        self.consumes = 0

    async def consume_recovery_hash(self, user_id: str, hash_: str, /) -> bool:
        self.consumes += 1
        return await super().consume_recovery_hash(user_id, hash_)


async def test_skips_the_recovery_lookup_for_codes_that_cannot_be_recovery_codes(
    clock: ManualClock,
) -> None:
    store = _CountingConsumes()
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
    assert store.consumes == 0
    assert isinstance(await mfa.verify("u1", enrolled.recovery_codes[0]), MfaVerified)
    assert store.consumes == 1


async def test_rate_limits_confirm_enrollment(clock: ManualClock) -> None:
    events = _Events()
    mfa = _service(clock, rate_limiter=_limiter(1), on_event=events)
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert await mfa.confirm_enrollment("u1", "000000") is None
    with pytest.raises(IdentityError) as caught:
        await mfa.confirm_enrollment("u1", _code(clock, start.base32))
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED
    assert not await mfa.is_enrolled("u1")
    assert "mfa.verify.rate_limited" in events.types


async def test_shares_the_window_with_confirm_and_resets_it_on_confirmation(
    clock: ManualClock,
) -> None:
    mfa = _service(clock, rate_limiter=_limiter(2))
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert await mfa.confirm_enrollment("u1", "000000") is None
    assert await mfa.confirm_enrollment("u1", _code(clock, start.base32)) is not None
    assert isinstance(await mfa.verify("u1", "000000"), MfaRejected)
    assert isinstance(await mfa.verify("u1", "000001"), MfaRejected)
    with pytest.raises(IdentityError) as caught:
        await mfa.verify("u1", "000002")
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED


class _BrokenReset:
    def __init__(self) -> None:
        self.inner = _limiter(5)
        self.broken = False

    async def check(self, key: str, /) -> RateLimitResult:
        return await self.inner.check(key)

    async def reset(self, key: str, /) -> None:
        if self.broken:
            raise RuntimeError("limiter down")
        await self.inner.reset(key)


@pytest.mark.parametrize("method", [MfaMethod.TOTP, MfaMethod.RECOVERY])
async def test_completes_a_check_when_the_limiter_reset_fails(
    clock: ManualClock, method: MfaMethod, caplog: pytest.LogCaptureFixture
) -> None:
    limiter = _BrokenReset()
    mfa = _service(clock, rate_limiter=limiter)
    enrolled = await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD)
    limiter.broken = True
    code = _code(clock, enrolled.base32) if method is MfaMethod.TOTP else enrolled.recovery_codes[0]
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        outcome = await mfa.verify("u1", code, method=method)
    assert outcome == (TOTP_OK if method is MfaMethod.TOTP else _recovery_ok(9))
    assert len([r for r in caplog.records if "rate-limit reset failed" in r.getMessage()]) == 1


class _FailingCount(MemoryMfaStore):
    def __init__(self) -> None:
        super().__init__()
        self.fail = False

    async def get_recovery_hashes(self, user_id: str, /) -> list[str]:
        if self.fail:
            raise RuntimeError("db down")
        return await super().get_recovery_hashes(user_id)


async def test_never_burns_a_recovery_code_it_cannot_report_on(clock: ManualClock) -> None:
    store = _FailingCount()
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    store.fail = True
    with pytest.raises(RuntimeError, match="db down"):
        await mfa.verify("u1", enrolled.recovery_codes[0], method=MfaMethod.RECOVERY)
    store.fail = False
    assert await mfa.verify(
        "u1", enrolled.recovery_codes[0], method=MfaMethod.RECOVERY
    ) == _recovery_ok(9)


class _BarrierRead(MemoryMfaStore):
    def __init__(self) -> None:
        super().__init__()
        self.slow = False
        self.reads = 0
        self.both_read = asyncio.Event()

    async def get_recovery_hashes(self, user_id: str, /) -> list[str]:
        hashes = await super().get_recovery_hashes(user_id)
        if self.slow:
            self.reads += 1
            if self.reads == 2:
                self.both_read.set()
            await self.both_read.wait()
        return hashes


async def test_accepts_one_of_two_concurrent_redemptions(clock: ManualClock) -> None:
    store = _BarrierRead()
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    store.slow = True
    results = await asyncio.gather(
        mfa.verify("u1", enrolled.recovery_codes[0], method=MfaMethod.RECOVERY),
        mfa.verify("u1", enrolled.recovery_codes[0], method=MfaMethod.RECOVERY),
    )
    # A recovery code is single-use under concurrent redemption.
    assert sum(isinstance(r, MfaVerified) for r in results) == 1


async def test_accepts_one_of_two_concurrent_totp_checks_of_one_code(clock: ManualClock) -> None:
    mfa = _service(clock)
    enrolled = await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD)
    code = _code(clock, enrolled.base32)
    results = await asyncio.gather(mfa.verify("u1", code), mfa.verify("u1", code))
    assert sorted(map(repr, results)) == sorted(map(repr, [TOTP_OK, REPLAYED]))


class _FailingReplace(MemoryMfaStore):
    def __init__(self, *, fail: bool) -> None:
        super().__init__()
        self.fail = fail

    async def set_recovery_hashes(self, user_id: str, hashes: Sequence[str], /) -> None:
        if self.fail:
            raise RuntimeError("db down")
        await super().set_recovery_hashes(user_id, hashes)


async def test_keeps_the_old_recovery_codes_when_regeneration_fails(clock: ManualClock) -> None:
    store = _FailingReplace(fail=False)
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    store.fail = True
    with pytest.raises(RuntimeError, match="db down"):
        await mfa.regenerate_recovery_codes("u1")
    assert await mfa.verify(
        "u1", enrolled.recovery_codes[0], method=MfaMethod.RECOVERY
    ) == _recovery_ok(9)


async def test_rolls_back_activation_when_storing_recovery_codes_fails(clock: ManualClock) -> None:
    store = _FailingReplace(fail=True)
    mfa = _service(clock, store)
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    with pytest.raises(RuntimeError, match="db down"):
        await mfa.confirm_enrollment("u1", _code(clock, start.base32))
    assert not await mfa.is_enrolled("u1")
    store.fail = False
    retry = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    clock.advance(_PERIOD)
    assert await mfa.confirm_enrollment("u1", _code(clock, retry.base32)) is not None
    assert await mfa.is_enrolled("u1")


async def test_labels_failures_with_replay_or_invalid(clock: ManualClock) -> None:
    events = _Events()
    mfa = _service(clock, on_event=events)
    enrolled = await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD)
    code = _code(clock, enrolled.base32)
    assert await mfa.verify("u1", code) == TOTP_OK
    assert await mfa.verify("u1", code) == REPLAYED
    assert await mfa.verify("u1", "000000") == INVALID
    reasons = [e.reason for e in events.events if isinstance(e, MfaVerifyFailedEvent)]
    assert reasons == ["replayed", "invalid"]


async def test_reports_a_no_credential_failure_as_invalid(clock: ManualClock) -> None:
    events = _Events()
    mfa = _service(clock, on_event=events)
    assert await mfa.verify("u1", "000000") == INVALID
    assert events.events == [MfaVerifyFailedEvent(user_id="u1", reason="invalid")]


async def test_reports_enrollment_status(clock: ManualClock) -> None:
    mfa = _service(clock)
    assert await mfa.enrollment_status("u1") is MfaEnrollmentStatus.NONE
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    assert await mfa.enrollment_status("u1") is MfaEnrollmentStatus.PENDING
    assert not await mfa.is_enrolled("u1")
    assert await mfa.confirm_enrollment("u1", _code(clock, start.base32)) is not None
    assert await mfa.enrollment_status("u1") is MfaEnrollmentStatus.ACTIVE
    await mfa.disable("u1")
    assert await mfa.enrollment_status("u1") is MfaEnrollmentStatus.NONE


class _TruthyStore(MemoryMfaStore):
    async def advance_last_step(self, user_id: str, step: int, /) -> bool:
        await super().advance_last_step(user_id, step)
        return cast("bool", 1)

    async def consume_recovery_hash(self, user_id: str, hash_: str, /) -> bool:
        await super().consume_recovery_hash(user_id, hash_)
        return cast("bool", 1)


async def test_counts_only_store_answers_of_true(clock: ManualClock) -> None:
    store = _TruthyStore()
    mfa = _service(clock, store)
    enrolled = await _enroll(mfa, clock, "u1")
    clock.advance(_PERIOD)
    assert await mfa.verify("u1", _code(clock, enrolled.base32)) == REPLAYED
    assert await mfa.verify("u1", enrolled.recovery_codes[0]) == INVALID


class _FailingRecoveryAndClear(MemoryMfaStore):
    async def set_recovery_hashes(self, user_id: str, hashes: Sequence[str], /) -> None:
        raise RuntimeError("recovery write down")

    async def clear_totp(self, user_id: str, /) -> None:
        raise RuntimeError("clear down")


async def test_raises_the_rollback_error_when_the_rollback_fails_too(clock: ManualClock) -> None:
    mfa = _service(clock, _FailingRecoveryAndClear())
    start = await mfa.start_enrollment("u1", issuer="Udibo", account_name="u1@example.com")
    with pytest.raises(RuntimeError, match="clear down"):
        await mfa.confirm_enrollment("u1", _code(clock, start.base32))
    assert await mfa.is_enrolled("u1")


async def test_stores_no_pending_secret_when_the_uri_cannot_be_built(clock: ManualClock) -> None:
    store = MemoryMfaStore()
    mfa = _service(clock, store)
    with pytest.raises(UnicodeEncodeError):
        await mfa.start_enrollment("u1", issuer="\ud800", account_name="u1@example.com")
    assert await store.get_totp("u1") is None

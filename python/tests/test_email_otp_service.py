"""EmailOtpService issues hashed numeric codes with a guess budget."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2.identity import (
    DefaultRateLimiter,
    EmailOtpService,
    IdentityError,
    IdentityErrorCode,
    MemoryOtpStore,
    MemoryRateLimitStore,
    OtpRecord,
    ProtectionMode,
    RateLimitResult,
    RequestedOtp,
    VerifyOtpResult,
)
from udibo.oauth2.identity.otp import otp_rate_key
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing import ManualClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass
class _Harness:
    service: EmailOtpService
    store: MemoryOtpStore
    delivered: list[tuple[str, datetime, str]] = field(
        default_factory=list[tuple[str, datetime, str]]
    )

    async def request(
        self, email: str, purpose: str = "signin", subject: str | None = None
    ) -> RequestedOtp:
        def deliver(code: Secret, expires_at: datetime, code_id: str) -> None:
            self.delivered.append((code.expose(), expires_at, code_id))

        return await self.service.request(
            email=email, purpose=purpose, on_deliver=deliver, subject=subject
        )

    def code(self, index: int = 0) -> str:
        return self.delivered[index][0]

    async def verify(
        self,
        code: str,
        email: str = "a@b.co",
        purpose: str = "signin",
        subject: str | None = None,
    ) -> VerifyOtpResult:
        return await self.service.verify(email=email, purpose=purpose, code=code, subject=subject)


def _harness(store: MemoryOtpStore | None = None, **options: Any) -> _Harness:
    memory = MemoryOtpStore() if store is None else store
    return _Harness(EmailOtpService(store=memory, **options), memory)


async def test_delivers_a_numeric_code_of_the_configured_length() -> None:
    h = _harness(digits=8)
    await h.request("a@b.co")
    assert len(h.delivered) == 1
    assert re.fullmatch(r"[0-9]{8}", h.code())


async def test_defaults_to_six_digits_and_a_ten_minute_lifetime() -> None:
    clock = ManualClock(_NOW)
    h = _harness(clock=clock)
    requested = await h.request("a@b.co")
    assert re.fullmatch(r"[0-9]{6}", h.code())
    assert requested.expires_at == _NOW + timedelta(minutes=10)
    assert h.delivered[0][1] == requested.expires_at


async def test_stores_only_a_hash_of_the_code() -> None:
    h = _harness()
    await h.request("a@b.co")
    record = await h.store.find_active("a@b.co", "signin")
    assert record is not None
    assert record.attempts == 0
    assert record.max_attempts == 5
    assert h.code() not in record.code_hash
    assert h.code() not in repr(record)


async def test_verifies_the_right_code_once() -> None:
    h = _harness()
    await h.request("a@b.co")
    assert await h.verify(h.code()) is VerifyOtpResult.SUCCESS
    assert await h.verify(h.code()) is VerifyOtpResult.INVALID


async def test_binds_an_account_code_to_its_issuance_time_subject() -> None:
    h = _harness()
    await h.request("a@b.co", subject="account-a")
    assert await h.verify(h.code(), subject="account-b") is VerifyOtpResult.INVALID
    assert await h.verify(h.code(), subject="account-a") is VerifyOtpResult.SUCCESS


async def test_tolerates_whitespace_in_the_submitted_code() -> None:
    h = _harness()
    await h.request("a@b.co")
    code = h.code()
    assert await h.verify(f" {code[:3]}\N{NO-BREAK SPACE}{code[3:]}\t") is VerifyOtpResult.SUCCESS


async def test_does_not_strip_characters_outside_the_whitespace_set() -> None:
    h = _harness()
    await h.request("a@b.co")
    code = h.code()
    assert await h.verify(f"{code[:3]}\u200b{code[3:]}") is VerifyOtpResult.INVALID


async def test_rejects_a_wrong_code_another_emails_code_and_an_unknown_email() -> None:
    h = _harness()
    await h.request("a@b.co")
    wrong = "000000" if h.code() != "000000" else "111111"
    assert await h.verify(wrong) is VerifyOtpResult.INVALID
    assert await h.verify(h.code(), email="x@b.co") is VerifyOtpResult.INVALID
    assert await h.verify("123456", email="ghost@b.co") is VerifyOtpResult.INVALID


class _RecordingAttempts(MemoryOtpStore):
    def __init__(self) -> None:
        super().__init__()
        self.attempted: list[str] = []

    async def record_attempt(self, code_id: str, /) -> int:
        self.attempted.append(code_id)
        return await super().record_attempt(code_id)


async def test_missing_and_live_records_each_reserve_one_store_attempt() -> None:
    store = _RecordingAttempts()
    h = _harness(store)
    requested = await h.request("a@b.co")

    assert await h.verify("123456", email="ghost@b.co") is VerifyOtpResult.INVALID
    assert len(store.attempted) == 1
    assert store.attempted[0] != requested.id
    record = await store.find_active("a@b.co", "signin")
    assert record is not None
    assert record.attempts == 0

    assert await h.verify(_wrong(h)) is VerifyOtpResult.INVALID
    assert len(store.attempted) == 2
    assert store.attempted[1] == requested.id
    record = await store.find_active("a@b.co", "signin")
    assert record is not None
    assert record.attempts == 1
    assert await h.verify(h.code()) is VerifyOtpResult.SUCCESS


async def test_scopes_codes_by_purpose() -> None:
    h = _harness()
    await h.request("a@b.co", "signin")
    assert await h.verify(h.code(), purpose="step-up") is VerifyOtpResult.INVALID
    assert await h.verify(h.code(), purpose="signin") is VerifyOtpResult.SUCCESS


def _wrong(h: _Harness) -> str:
    return "000000" if h.code() != "000000" else "111111"


async def test_locks_the_code_when_the_budget_is_spent_then_reports_invalid() -> None:
    h = _harness(max_attempts=3)
    await h.request("a@b.co")
    assert await h.verify(_wrong(h)) is VerifyOtpResult.INVALID
    assert await h.verify(_wrong(h)) is VerifyOtpResult.INVALID
    assert await h.verify(_wrong(h)) is VerifyOtpResult.LOCKED
    assert await h.verify(h.code()) is VerifyOtpResult.INVALID


async def test_accepts_the_right_code_on_the_last_budgeted_attempt() -> None:
    h = _harness(max_attempts=3)
    await h.request("a@b.co")
    assert await h.verify(_wrong(h)) is VerifyOtpResult.INVALID
    assert await h.verify(_wrong(h)) is VerifyOtpResult.INVALID
    assert await h.verify(h.code()) is VerifyOtpResult.SUCCESS


class _CountingCompares(MemoryOtpStore):
    """Counts how many guesses read the stored hash, suspending before each guess is counted."""

    def __init__(self) -> None:
        super().__init__()
        self.compared = 0

    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        record = await super().find_active(email, purpose)
        if record is None:
            return None
        outer = self

        @dataclass(frozen=True)
        class Watched:
            inner: OtpRecord

            def __getattr__(self, name: str) -> Any:
                if name == "code_hash":
                    outer.compared += 1
                return getattr(self.inner, name)

        return cast("OtpRecord", Watched(record))

    async def record_attempt(self, code_id: str, /) -> int:
        await asyncio.sleep(0)
        return await super().record_attempt(code_id)


async def test_bounds_concurrent_wrong_guesses_to_the_budget() -> None:
    store = _CountingCompares()
    h = _harness(store, max_attempts=3)
    await h.request("a@b.co")
    guesses = [f"90000{n}" for n in range(1, 9) if f"90000{n}" != h.code()]
    await asyncio.gather(*(h.verify(guess) for guess in guesses[:8]))
    # Exactly max_attempts guesses reach the compare.
    assert store.compared == 3
    # The budget is spent: the real code no longer works.
    assert await h.verify(h.code()) is VerifyOtpResult.INVALID


async def test_reports_expired_for_a_code_past_its_lifetime() -> None:
    clock = ManualClock(_NOW)
    h = _harness(ttl=timedelta(minutes=1), clock=clock)
    await h.request("a@b.co")
    clock.advance(timedelta(minutes=1))
    assert await h.verify(h.code()) is VerifyOtpResult.EXPIRED


async def test_an_expired_check_spends_no_guess() -> None:
    clock = ManualClock(_NOW)
    h = _harness(ttl=timedelta(minutes=1), clock=clock)
    await h.request("a@b.co")
    clock.advance(timedelta(minutes=2))
    assert await h.verify(_wrong(h)) is VerifyOtpResult.EXPIRED
    record = await h.store.find_active("a@b.co", "signin")
    assert record is not None
    assert record.attempts == 0


async def test_re_requesting_invalidates_the_prior_code() -> None:
    h = _harness()
    await h.request("a@b.co")
    await h.request("a@b.co")
    assert await h.verify(h.code(0)) is VerifyOtpResult.INVALID
    assert await h.verify(h.code(1)) is VerifyOtpResult.SUCCESS


async def test_invalidate_drops_the_pairs_code_only() -> None:
    h = _harness()
    await h.request("a@b.co")
    await h.request("a@b.co", "step-up")
    await h.service.invalidate("A@B.CO", "signin")
    assert await h.verify(h.code(0)) is VerifyOtpResult.INVALID
    assert await h.verify(h.code(1), purpose="step-up") is VerifyOtpResult.SUCCESS


async def test_invalidate_returns_when_nothing_is_active() -> None:
    h = _harness()
    await h.service.invalidate("ghost@b.co", "signin")
    await h.service.invalidate_code("missing")


async def test_invalidate_code_drops_one_code_and_spares_a_newer_one() -> None:
    h = _harness()
    first = await h.request("a@b.co")
    second = await h.request("a@b.co")
    await h.service.invalidate_code(first.id)
    assert await h.verify(h.code(1)) is VerifyOtpResult.SUCCESS
    assert second.id != first.id


class _NoInvalidate(MemoryOtpStore):
    async def invalidate(self, email: str, purpose: str, /) -> None:
        return None


async def test_a_successful_verify_retires_an_older_overlapping_code() -> None:
    store = _NoInvalidate()
    overlapping = _harness(store)
    await overlapping.request("a@b.co")
    await overlapping.request("a@b.co")
    service = EmailOtpService(store=store)
    assert await service.verify(email="a@b.co", purpose="signin", code=overlapping.code(1)) is (
        VerifyOtpResult.SUCCESS
    )
    # Signing in with the newest code ends the older code's window.
    assert await service.verify(email="a@b.co", purpose="signin", code=overlapping.code(0)) is (
        VerifyOtpResult.INVALID
    )


async def test_hands_on_deliver_the_stored_records_id() -> None:
    h = _harness()
    requested = await h.request("a@b.co")
    assert h.delivered[0][2] == requested.id
    record = await h.store.find_active("a@b.co", "signin")
    assert record is not None
    assert record.id == requested.id


async def test_awaits_an_async_on_deliver_and_propagates_its_failure() -> None:
    store = MemoryOtpStore()
    service = EmailOtpService(store=store)
    sent: list[str] = []

    async def deliver(code: Secret, expires_at: datetime, code_id: str) -> None:
        await asyncio.sleep(0)
        sent.append(code.expose())

    await service.request(email="a@b.co", purpose="signin", on_deliver=deliver)
    assert len(sent) == 1

    async def broken(code: Secret, expires_at: datetime, code_id: str) -> None:
        raise RuntimeError("mailer down")

    with pytest.raises(RuntimeError, match="mailer down"):
        await service.request(email="a@b.co", purpose="signin", on_deliver=broken)


async def test_issues_a_different_code_per_request() -> None:
    h = _harness(digits=10)
    await h.request("a@b.co")
    await h.request("a@b.co")
    assert h.code(0) != h.code(1)


def _limiter(limit: int) -> DefaultRateLimiter:
    return DefaultRateLimiter(
        store=MemoryRateLimitStore(), limit=limit, window=timedelta(minutes=1)
    )


async def test_throttles_requests_per_purpose_and_email() -> None:
    h = _harness(rate_limiter=_limiter(2))
    await h.request("a@b.co")
    await h.request("a@b.co")
    with pytest.raises(IdentityError) as caught:
        await h.request("a@b.co")
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED
    assert caught.value.message == "too many code requests"
    assert isinstance(caught.value.retry_after, timedelta)
    assert len(h.delivered) == 2
    # A refused request leaves the code already sent alive.
    assert await h.verify(h.code(1)) is VerifyOtpResult.SUCCESS
    await h.request("a@b.co", "step-up")
    await h.request("other@b.co")
    assert len(h.delivered) == 4


async def test_log_only_mode_never_blocks_a_throttled_request() -> None:
    h = _harness(rate_limiter=_limiter(1), protection_mode=ProtectionMode.LOG_ONLY)
    await h.request("a@b.co")
    await h.request("a@b.co")
    assert len(h.delivered) == 2


class _Recording:
    def __init__(self) -> None:
        self.keys: list[str] = []

    async def check(self, key: str, /) -> RateLimitResult:
        self.keys.append(key)
        return RateLimitResult(allowed=True, remaining=1, reset_at=_NOW, retry_after=timedelta(0))

    async def reset(self, key: str, /) -> None:
        pass


async def test_checks_the_limiter_under_the_shared_otp_rate_key() -> None:
    limiter = _Recording()
    h = _harness(rate_limiter=limiter)
    await h.request("A@b.co")
    await h.request("a@b.co", "step-up")
    assert limiter.keys == [otp_rate_key("signin", "a@b.co"), otp_rate_key("step-up", "a@b.co")]
    assert otp_rate_key("signin", " Foo@B.co ") == "otp:signin:foo@b.co"


async def test_treats_casing_variants_as_one_mailbox() -> None:
    h = _harness()
    await h.request("Foo@b.co")
    assert await h.verify(h.code(), email="foo@b.co") is VerifyOtpResult.SUCCESS


async def test_invalidates_a_prior_code_across_casing_variants() -> None:
    h = _harness()
    await h.request("Foo@b.co")
    await h.request("foo@b.co")
    assert await h.verify(h.code(0), email="FOO@B.CO") is VerifyOtpResult.INVALID
    assert await h.verify(h.code(1), email="foo@b.co") is VerifyOtpResult.SUCCESS


async def test_shares_one_throttle_window_across_casing_variants() -> None:
    h = _harness(rate_limiter=_limiter(2))
    await h.request("Foo@b.co")
    await h.request("foo@b.co")
    with pytest.raises(IdentityError) as caught:
        await h.request("FOO@B.CO")
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED
    assert len(h.delivered) == 2


class _Down:
    async def check(self, key: str, /) -> RateLimitResult:
        raise RuntimeError("limiter down")

    async def reset(self, key: str, /) -> None:
        pass


async def test_fails_closed_when_the_limiter_raises_under_enforcement() -> None:
    h = _harness(rate_limiter=_Down())
    with pytest.raises(IdentityError, match="too many code requests") as caught:
        await h.request("a@b.co")
    assert caught.value.code == IdentityErrorCode.RATE_LIMITED
    assert h.delivered == []
    assert await h.store.find_active("a@b.co", "signin") is None


async def test_lets_a_failing_limiter_through_in_log_only_mode() -> None:
    h = _harness(rate_limiter=_Down(), protection_mode=ProtectionMode.LOG_ONLY)
    await h.request("a@b.co")
    assert len(h.delivered) == 1


class _LosingClaim(MemoryOtpStore):
    async def consume(self, code_id: str, /) -> bool:
        await super().consume(code_id)
        return False


async def test_a_lost_claim_reports_invalid() -> None:
    h = _harness(_LosingClaim())
    await h.request("a@b.co")
    assert await h.verify(h.code()) is VerifyOtpResult.INVALID


class _TruthyClaim(MemoryOtpStore):
    async def consume(self, code_id: str, /) -> bool:
        await super().consume(code_id)
        return cast("bool", 1)


async def test_only_a_claim_of_true_succeeds() -> None:
    h = _harness(_TruthyClaim())
    await h.request("a@b.co")
    assert await h.verify(h.code()) is VerifyOtpResult.INVALID


class _Overspent(MemoryOtpStore):
    async def find_active(self, email: str, purpose: str, /) -> OtpRecord | None:
        record = await super().find_active(email, purpose)
        return None if record is None else replace(record, max_attempts=0)


async def test_a_guess_past_the_budget_is_locked_even_with_the_right_code() -> None:
    store = _Overspent()
    h = _harness(store)
    await h.request("a@b.co")
    assert await h.verify(h.code()) is VerifyOtpResult.LOCKED
    assert await store.find_active("a@b.co", "signin") is None


def test_requires_a_store_naming_the_choices() -> None:
    none: Any = None
    with pytest.raises(TypeError, match="EmailOtpService requires store"):
        EmailOtpService(store=none)


@pytest.mark.parametrize(
    ("option", "value"),
    [
        ("digits", 0),
        ("digits", 65),
        ("digits", True),
        ("digits", 6.0),
        ("max_attempts", 0),
        ("max_attempts", False),
        ("ttl", timedelta(0)),
        ("ttl", 600),
        ("protection_mode", "observe"),
    ],
)
def test_refuses_out_of_range_options(option: str, value: Any) -> None:
    with pytest.raises(ValueError, match=option if option != "protection_mode" else "observe"):
        EmailOtpService(store=MemoryOtpStore(), **{option: value})


async def test_accepts_the_protection_mode_by_its_value() -> None:
    mode: Any = "log-only"
    h = _harness(rate_limiter=_limiter(1), protection_mode=mode)
    await h.request("a@b.co")
    await h.request("a@b.co")
    assert len(h.delivered) == 2


async def test_strips_a_byte_order_mark_but_not_next_line() -> None:
    h = _harness()
    await h.request("a@b.co")
    code = h.code()
    assert await h.verify(f"{code[:3]}\x85{code[3:]}") is VerifyOtpResult.INVALID
    assert await h.verify(f"\ufeff{code}") is VerifyOtpResult.SUCCESS


class _CountsNothing(MemoryOtpStore):
    async def record_attempt(self, code_id: str, /) -> int:
        return 0


async def test_a_store_that_counts_no_guess_gets_no_compare() -> None:
    store = _CountsNothing()
    h = _harness(store)
    await h.request("a@b.co")
    assert await h.verify(h.code()) is VerifyOtpResult.INVALID
    assert await store.find_active("a@b.co", "signin") is not None

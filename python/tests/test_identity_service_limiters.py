"""IdentityService with application limiters and lockouts, per flow and shared."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

import pytest

from udibo.oauth2.identity import (
    CodeDeliveryMessage,
    DeliveryHooks,
    IdentityError,
    IdentityErrorCode,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityRateLimiters,
    IdentityService,
    LockoutFailureResult,
    LockoutStatus,
    MemoryOtpStore,
    RateLimiter,
    RateLimitResult,
    SignInCodeVerified,
)
from udibo.oauth2.identity.events import LockoutEvent, SignInLockedEvent

from ._identity_service import (
    NOW,
    MemoryUserStore,
    TestUser,
    last_event,
    limiter,
    service_without_floor,
    tokens_for,
)


async def _sign_up_alice(service: IdentityService[TestUser]) -> TestUser:
    return await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})


class RecordingLimiter:
    """A limiter that records the keys it checks and clears."""

    def __init__(self, *, allowed: bool = True, retry_after: timedelta | None = None) -> None:
        self.allowed = allowed
        self.retry_after = retry_after or timedelta(minutes=1)
        self.checked: list[str] = []
        self.cleared: list[str] = []

    async def check(self, key: str, /) -> RateLimitResult:
        self.checked.append(key)
        return RateLimitResult(
            allowed=self.allowed,
            remaining=0,
            reset_at=NOW,
            retry_after=timedelta(0) if self.allowed else self.retry_after,
        )

    async def reset(self, key: str, /) -> None:
        self.cleared.append(key)


class _SecondRefused(RecordingLimiter):
    async def check(self, key: str, /) -> RateLimitResult:
        self.allowed = len(self.checked) < 1
        return await super().check(key)


async def test_drives_an_application_rate_limiter_from_sign_in() -> None:
    rate_limiter = _SecondRefused(retry_after=timedelta(seconds=90))
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=rate_limiter)
    await _sign_up_alice(service)
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None
    assert rate_limiter.checked == ["signin:a@b.co"]
    assert rate_limiter.cleared == ["signin:a@b.co"]
    with pytest.raises(IdentityError) as caught:
        await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED
    assert caught.value.retry_after == timedelta(seconds=90)


class _TwoStrikeLockout:
    def __init__(self) -> None:
        self.failures = 0
        self.locked_until: datetime | None = None

    async def status(self, user_id: str, /) -> LockoutStatus:
        locked = self.locked_until is not None and self.locked_until > NOW
        return LockoutStatus(
            locked=locked,
            failures=self.failures,
            locked_until=self.locked_until if locked else None,
        )

    async def release_attempt(self, user_id: str, /) -> bool:
        self.failures -= 1
        return True

    async def reserve_attempt(self, user_id: str, /) -> LockoutFailureResult:
        self.failures += 1
        just_locked = self.failures == 2
        if just_locked:
            self.locked_until = NOW + timedelta(minutes=1)
        return LockoutFailureResult(
            failures=self.failures,
            locked=self.locked_until is not None,
            just_locked=just_locked,
            locked_until=self.locked_until,
        )

    async def reset(self, user_id: str, /) -> None:
        self.failures = 0
        self.locked_until = None


async def test_drives_an_application_lockout_from_sign_in() -> None:
    events: list[IdentityEvent] = []
    lockout = _TwoStrikeLockout()
    service = service_without_floor(
        users=MemoryUserStore(), lockout=lockout, on_event=events.append
    )
    await _sign_up_alice(service)
    for _ in range(2):
        assert await service.sign_in(identifier="a@b.co", password="wrong") is None
    assert lockout.failures == 2
    last_event(events, LockoutEvent)
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is None
    last_event(events, SignInLockedEvent)


@dataclass
class Limited:
    service: IdentityService[TestUser]
    codes: list[CodeDeliveryMessage] = field(default_factory=list[CodeDeliveryMessage])


def _limited(
    *, rate_limiter: RateLimiter | None = None, rate_limiters: IdentityRateLimiters | None = None
) -> Limited:
    codes: list[CodeDeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=tokens_for(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_code=codes.append),
        rate_limiter=rate_limiter,
        rate_limiters=rate_limiters,
    )
    return Limited(service, codes)


async def _run_every_flow(service: IdentityService[TestUser], user_id: str) -> None:
    await service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    await service.request_password_reset("a@b.co")
    await service.request_email_verification(user_id=user_id, email="a@b.co")
    await service.request_account_unlock(user_id=user_id, email="a@b.co")
    await service.request_sign_in_link("a@b.co")
    await service.request_sign_in_code("a@b.co")


async def test_routes_each_flow_to_its_own_limiter() -> None:
    shared = RecordingLimiter()
    flows = {
        name: RecordingLimiter()
        for name in (
            "sign_in",
            "password_reset",
            "email_verification",
            "account_unlock",
            "sign_in_link",
            "sign_in_code",
        )
    }
    limited = _limited(rate_limiter=shared, rate_limiters=IdentityRateLimiters(**flows))
    user = await _sign_up_alice(limited.service)
    await _run_every_flow(limited.service, user.id)
    assert shared.checked == []
    assert {name: flow.checked for name, flow in flows.items()} == {
        "sign_in": ["signin:a@b.co"],
        "password_reset": ["pwreset:a@b.co"],
        "email_verification": [f"verifyemail:{user.id}"],
        "account_unlock": [f"unlock:{user.id}"],
        "sign_in_link": ["pwless:a@b.co"],
        "sign_in_code": ["otp:signin:a@b.co"],
    }


async def test_falls_back_to_the_shared_limiter_for_every_unset_flow() -> None:
    shared = RecordingLimiter()
    limited = _limited(rate_limiter=shared)
    user = await _sign_up_alice(limited.service)
    await _run_every_flow(limited.service, user.id)
    assert shared.checked == [
        "signin:a@b.co",
        "pwreset:a@b.co",
        f"verifyemail:{user.id}",
        f"unlock:{user.id}",
        "pwless:a@b.co",
        "otp:signin:a@b.co",
    ]


async def test_case_folds_every_email_key() -> None:
    shared = RecordingLimiter()
    limited = _limited(rate_limiter=shared)
    user = await _sign_up_alice(limited.service)
    await limited.service.request_password_reset("A@B.co")
    await limited.service.request_sign_in_link("A@B.co")
    await limited.service.request_sign_in_code("A@B.co")
    await limited.service.request_email_verification(user_id=user.id, email="A@B.co")
    assert shared.checked == [
        "pwreset:a@b.co",
        "pwless:a@b.co",
        "otp:signin:a@b.co",
        f"verifyemail:{user.id}",
    ]


async def test_keys_the_sign_in_window_on_the_trimmed_lower_cased_identifier() -> None:
    shared = RecordingLimiter()
    limited = _limited(rate_limiter=shared)
    await _sign_up_alice(limited.service)
    await limited.service.sign_in(identifier="A@b.co", password="x")
    await limited.service.sign_in(identifier=" a@b.co ", password="x")
    assert shared.checked == ["signin:a@b.co", "signin:a@b.co"]


async def test_falls_back_per_flow_overriding_only_the_keys_set() -> None:
    shared = RecordingLimiter()
    password_reset = RecordingLimiter()
    limited = _limited(
        rate_limiter=shared, rate_limiters=IdentityRateLimiters(password_reset=password_reset)
    )
    user = await _sign_up_alice(limited.service)
    await _run_every_flow(limited.service, user.id)
    assert password_reset.checked == ["pwreset:a@b.co"]
    assert shared.checked == [
        "signin:a@b.co",
        f"verifyemail:{user.id}",
        f"unlock:{user.id}",
        "pwless:a@b.co",
        "otp:signin:a@b.co",
    ]


async def test_throttles_a_mail_flow_while_sign_in_stays_allowed() -> None:
    limited = _limited(
        rate_limiter=limiter(10), rate_limiters=IdentityRateLimiters(password_reset=limiter(1))
    )
    await _sign_up_alice(limited.service)
    await limited.service.request_password_reset("a@b.co")
    with pytest.raises(IdentityError) as caught:
        await limited.service.request_password_reset("a@b.co")
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED
    for _ in range(3):
        assert await limited.service.sign_in(identifier="a@b.co", password="hunter2hunter2")


async def test_runs_a_code_request_through_the_code_limiter_once_known_or_not() -> None:
    sign_in_code = RecordingLimiter()
    limited = _limited(rate_limiters=IdentityRateLimiters(sign_in_code=sign_in_code))
    await _sign_up_alice(limited.service)
    await limited.service.request_sign_in_code("a@b.co")
    await limited.service.request_sign_in_code("nobody@b.co")
    assert sign_in_code.checked == ["otp:signin:a@b.co", "otp:signin:nobody@b.co"]
    assert len(limited.codes) == 1


def test_offers_no_limiter_or_protection_mode_on_the_otp_option() -> None:
    with pytest.raises(TypeError):
        IdentityOtpOptions(store=MemoryOtpStore(), rate_limiter=RecordingLimiter())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        IdentityOtpOptions(store=MemoryOtpStore(), protection_mode="log-only")  # type: ignore[call-arg]


async def test_applies_a_per_flow_limiter_with_no_shared_limiter() -> None:
    password_reset = RecordingLimiter()
    limited = _limited(rate_limiters=IdentityRateLimiters(password_reset=password_reset))
    user = await _sign_up_alice(limited.service)
    await _run_every_flow(limited.service, user.id)
    assert password_reset.checked == ["pwreset:a@b.co"]


async def test_resets_the_sign_in_window_on_the_sign_in_limiter() -> None:
    shared = RecordingLimiter()
    sign_in = RecordingLimiter()
    limited = _limited(rate_limiter=shared, rate_limiters=IdentityRateLimiters(sign_in=sign_in))
    await _sign_up_alice(limited.service)
    assert await limited.service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    await limited.service.reset_sign_in_throttle("a@b.co")
    assert sign_in.cleared == ["signin:a@b.co", "signin:a@b.co"]
    assert shared.cleared == []


async def test_resets_the_code_window_on_the_code_limiter() -> None:
    shared = RecordingLimiter()
    sign_in_code = RecordingLimiter()
    limited = _limited(
        rate_limiter=shared, rate_limiters=IdentityRateLimiters(sign_in_code=sign_in_code)
    )
    user = await _sign_up_alice(limited.service)
    await limited.service.request_sign_in_code("a@b.co")
    code = limited.codes[0].code.expose()
    assert await limited.service.verify_sign_in_code(email="a@b.co", code=code) == (
        SignInCodeVerified(user.id)
    )
    assert sign_in_code.cleared == ["otp:signin:a@b.co"]
    assert shared.cleared == []


async def test_blocks_a_flow_its_own_limiter_denies_when_the_shared_one_allows() -> None:
    shared = RecordingLimiter()
    sign_in_link = RecordingLimiter(allowed=False)
    limited = _limited(
        rate_limiter=shared, rate_limiters=IdentityRateLimiters(sign_in_link=sign_in_link)
    )
    await _sign_up_alice(limited.service)
    with pytest.raises(IdentityError) as caught:
        await limited.service.request_sign_in_link("a@b.co")
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED
    assert caught.value.retry_after == timedelta(minutes=1)
    await limited.service.request_password_reset("a@b.co")


class _FalsyLimiter(RecordingLimiter):
    def __bool__(self) -> bool:
        return False


async def test_uses_a_configured_limiter_even_when_it_is_falsy() -> None:
    password_reset = _FalsyLimiter(allowed=False)
    limited = _limited(rate_limiters=IdentityRateLimiters(password_reset=password_reset))
    await _sign_up_alice(limited.service)
    with pytest.raises(IdentityError):
        await limited.service.request_password_reset("a@b.co")
    assert password_reset.checked == ["pwreset:a@b.co"]

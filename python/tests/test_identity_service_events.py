"""IdentityService reports what happens through on_event."""

from __future__ import annotations

import logging
from datetime import timedelta

import pytest

from udibo.oauth2.identity import (
    EmailVerified,
    IdentityError,
    IdentityEvent,
    IdentityTtl,
    VerifyEmailRefusal,
)
from udibo.oauth2.identity.events import (
    AccountUnlockRateLimitedEvent,
    EmailVerificationCompletedEvent,
    EmailVerificationFailedEvent,
    EmailVerificationRateLimitedEvent,
    EmailVerificationRequestedEvent,
    PasswordResetCompletedEvent,
    PasswordResetFailedEvent,
    PasswordResetRateLimitedEvent,
    PasswordResetRequestedEvent,
    SignInFailedEvent,
    SignInRateLimitedEvent,
    SignInSucceededEvent,
    SignUpEvent,
)

from ._identity_service import (
    MemoryUserStore,
    events_of,
    last_event,
    limiter,
    make_event_service,
    service_without_floor,
)


async def test_emits_sign_up_and_sign_in_succeeded() -> None:
    h = make_event_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert last_event(h.events, SignUpEvent) == SignUpEvent(user_id=user.id)
    assert last_event(h.events, SignInSucceededEvent) == SignInSucceededEvent(
        user_id=user.id, identifier="a@b.co"
    )


async def test_emits_sign_in_failed_with_the_reason() -> None:
    h = make_event_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.sign_in(identifier="ghost@b.co", password="x")
    await h.service.sign_in(identifier="a@b.co", password="wrong")
    assert events_of(h.events, SignInFailedEvent) == [
        SignInFailedEvent(identifier="ghost@b.co", reason="unknown_identifier"),
        SignInFailedEvent(identifier="a@b.co", reason="wrong_password", user_id=user.id),
    ]


async def test_emits_sign_in_rate_limited_before_raising() -> None:
    h = make_event_service(rate_limiter=limiter(1))
    await h.service.sign_in(identifier="ghost@b.co", password="x")
    with pytest.raises(IdentityError):
        await h.service.sign_in(identifier="ghost@b.co", password="x")
    limited = last_event(h.events, SignInRateLimitedEvent)
    assert limited.identifier == "ghost@b.co"
    assert isinstance(limited.retry_after, timedelta)
    assert limited.enforced is True


async def test_emits_a_rate_limited_event_for_each_mail_flow_before_raising() -> None:
    h = make_event_service(rate_limiter=limiter(1))
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    with pytest.raises(IdentityError):
        await h.service.request_password_reset("a@b.co")
    reset_limited = last_event(h.events, PasswordResetRateLimitedEvent)
    assert reset_limited.email == "a@b.co"
    assert reset_limited.enforced is True
    assert isinstance(reset_limited.retry_after, timedelta)

    await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    with pytest.raises(IdentityError):
        await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    verify_limited = last_event(h.events, EmailVerificationRateLimitedEvent)
    assert verify_limited.user_id == user.id
    assert verify_limited.enforced is True

    await h.service.request_account_unlock(user_id=user.id, email="a@b.co")
    with pytest.raises(IdentityError):
        await h.service.request_account_unlock(user_id=user.id, email="a@b.co")
    unlock_limited = last_event(h.events, AccountUnlockRateLimitedEvent)
    assert unlock_limited.user_id == user.id
    assert unlock_limited.enforced is True
    assert isinstance(unlock_limited.retry_after, timedelta)


async def test_emits_password_reset_requested_with_user_id_only_for_a_known_email() -> None:
    h = make_event_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    await h.service.request_password_reset("ghost@b.co")
    assert events_of(h.events, PasswordResetRequestedEvent) == [
        PasswordResetRequestedEvent(email="a@b.co", user_id=user.id),
        PasswordResetRequestedEvent(email="ghost@b.co"),
    ]


async def test_emits_password_reset_completed_and_failed_on_a_bad_token() -> None:
    h = make_event_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    await h.service.reset_password(token="garbage", password="newpass123")
    assert await h.service.reset_password(token=h.minted.password_reset[0], password="newpass123")
    assert last_event(h.events, PasswordResetFailedEvent) == PasswordResetFailedEvent(
        reason="invalid_token"
    )
    assert last_event(h.events, PasswordResetCompletedEvent) == PasswordResetCompletedEvent(
        user_id=user.id, sessions_revoked=1
    )


async def test_collapses_an_expired_reset_token_to_invalid_token() -> None:
    h = make_event_service()
    await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    h.clock.advance(timedelta(hours=1, seconds=1))
    result = await h.service.reset_password(token=h.minted.password_reset[0], password="newpass123")
    assert result is None
    assert last_event(h.events, PasswordResetFailedEvent) == PasswordResetFailedEvent(
        reason="invalid_token"
    )


async def test_emits_email_verification_requested_completed_and_failed() -> None:
    h = make_event_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    await h.service.verify_email("garbage", session_user_id=user.id)
    await h.service.verify_email(h.minted.email_verification[0], session_user_id=user.id)
    assert last_event(h.events, EmailVerificationRequestedEvent) == (
        EmailVerificationRequestedEvent(user_id=user.id, email="a@b.co")
    )
    assert last_event(h.events, EmailVerificationFailedEvent) == EmailVerificationFailedEvent(
        reason="invalid"
    )
    assert last_event(h.events, EmailVerificationCompletedEvent) == (
        EmailVerificationCompletedEvent(user_id=user.id, email="a@b.co")
    )


async def test_emits_email_verification_failed_with_reason_expired() -> None:
    h = make_event_service(ttl=IdentityTtl(email_verification=timedelta(seconds=1)))
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    h.clock.advance(timedelta(seconds=2))
    result = await h.service.verify_email(h.minted.email_verification[0], session_user_id=user.id)
    assert result is VerifyEmailRefusal.EXPIRED
    assert last_event(h.events, EmailVerificationFailedEvent) == EmailVerificationFailedEvent(
        reason="expired"
    )


async def test_a_raising_hook_is_logged_and_never_breaks_the_flow(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def broken(event: IdentityEvent) -> None:
        raise RuntimeError("audit store down")

    h = make_event_service(on_event=broken)
    with caplog.at_level(logging.ERROR):
        user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
        assert user.id
        assert await h.service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert len([r for r in caplog.records if r.levelno >= logging.ERROR]) == 2


async def test_flows_behave_identically_with_no_hook() -> None:
    service = service_without_floor(users=MemoryUserStore())
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None
    assert user.email == "a@b.co"
    assert not isinstance(user, EmailVerified)

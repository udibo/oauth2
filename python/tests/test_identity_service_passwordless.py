"""IdentityService passwordless sign-in: mailed links and emailed codes."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2.identity import (
    SIGN_IN_LINK_BINDING_PARAM,
    CodeDeliveryMessage,
    DeliveryHooks,
    DeliveryMessage,
    IdentityError,
    IdentityErrorCode,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityService,
    IdentityTtl,
    MemoryOtpStore,
    MemoryTokenFlowStore,
    OtpRecord,
    ProtectionMode,
    SignInCodeVerified,
    SignInLinkConsumed,
    SignInLinkRefusal,
    TokenFlowRecord,
    TokenFlowService,
    TokenPurpose,
    create_sign_in_link_binding,
    verify_sign_in_link_binding,
)
from udibo.oauth2.identity.events import (
    CredentialMintFailedEvent,
    DeliveryFailedEvent,
    SignInCodeFailedEvent,
    SignInCodeRateLimitedEvent,
    SignInCodeRequestedEvent,
    SignInCodeVerifiedEvent,
    SignInLinkFailedEvent,
    SignInLinkRateLimitedEvent,
    SignInLinkRequestedEvent,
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

_LINK_TTL = timedelta(minutes=15)


@dataclass
class Passwordless:
    service: IdentityService[TestUser]
    tokens: TokenFlowService
    clock: ManualClock
    events: list[IdentityEvent] = field(default_factory=list[IdentityEvent])
    links: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])
    codes: list[CodeDeliveryMessage] = field(default_factory=list[CodeDeliveryMessage])

    async def sign_up(self) -> TestUser:
        return await self.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})

    def link(self, index: int = 0) -> str:
        return self.links[index].token.expose()

    def code(self, index: int = 0) -> str:
        return self.codes[index].code.expose()


def _passwordless(
    *,
    limit: int | None = None,
    protection_mode: ProtectionMode = ProtectionMode.ENFORCE,
    ttl: IdentityTtl | None = None,
    digits: int | None = None,
    code_ttl: timedelta | None = None,
    max_attempts: int | None = None,
) -> Passwordless:
    clock = ManualClock(NOW)
    tokens = tokens_for(clock)
    events: list[IdentityEvent] = []
    links: list[DeliveryMessage] = []
    codes: list[CodeDeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=tokens,
        ttl=ttl,
        otp=IdentityOtpOptions(
            store=MemoryOtpStore(),
            digits=digits,
            ttl=code_ttl,
            max_attempts=max_attempts,
        ),
        delivery=DeliveryHooks(send_sign_in_link=links.append, send_sign_in_code=codes.append),
        base_url="https://app.example",
        rate_limiter=None if limit is None else limiter(limit, clock),
        protection_mode=protection_mode,
        on_event=events.append,
        clock=clock,
    )
    return Passwordless(service, tokens, clock, events, links, codes)


def _params(url: str | None) -> URLSearchParams:
    assert url is not None
    return URLSearchParams(URL(url).search)


async def test_request_sign_in_link_delivers_a_single_use_link() -> None:
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    assert len(p.links) == 1
    assert p.links[0].to == "a@b.co"
    assert p.links[0].subject == user.id
    assert p.links[0].url == f"https://app.example/signin-link?token={p.link()}"
    assert await p.service.consume_sign_in_link(p.link()) == SignInLinkConsumed(user.id, "a@b.co")
    assert await p.service.consume_sign_in_link(p.link()) is SignInLinkRefusal.INVALID


async def test_consume_sign_in_link_returns_the_address_the_link_was_sent_to() -> None:
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_link("  a@b.co ")
    assert await p.service.consume_sign_in_link(p.link()) == SignInLinkConsumed(user.id, "a@b.co")


async def test_consume_sign_in_link_returns_no_address_for_a_link_minted_without_one() -> None:
    p = _passwordless()
    user = await p.sign_up()
    created = await p.tokens.create(
        purpose=TokenPurpose.SIGN_IN, subject=user.id, ttl=timedelta(minutes=1)
    )
    assert await p.service.consume_sign_in_link(created.token.expose()) == SignInLinkConsumed(
        user.id
    )


async def test_request_sign_in_link_puts_the_binding_on_the_link_and_in_the_message() -> None:
    p = _passwordless()
    await p.sign_up()
    pair = create_sign_in_link_binding()
    await p.service.request_sign_in_link("a@b.co", binding=pair.binding)
    params = _params(p.links[0].url)
    assert params.get(SIGN_IN_LINK_BINDING_PARAM) == pair.binding
    assert params.get("token") == p.link()
    assert p.links[0].binding == pair.binding
    assert verify_sign_in_link_binding(pair.nonce, params.get("binding")) is True


async def test_consume_sign_in_link_redeems_a_bound_link_with_its_nonce() -> None:
    p = _passwordless()
    user = await p.sign_up()
    pair = create_sign_in_link_binding()
    await p.service.request_sign_in_link("a@b.co", binding=pair.binding)
    result = await p.service.consume_sign_in_link(p.link(), nonce=pair.nonce.expose())
    assert result == SignInLinkConsumed(user.id, "a@b.co")


async def test_consume_sign_in_link_refuses_a_bound_link_to_any_other_nonce() -> None:
    p = _passwordless()
    user = await p.sign_up()
    pair = create_sign_in_link_binding()
    await p.service.request_sign_in_link("a@b.co", binding=pair.binding)
    holder = create_sign_in_link_binding()
    others: list[Any] = [holder.nonce, None, "", pair.binding, 42]
    for other in others:
        result = await p.service.consume_sign_in_link(p.link(), nonce=other)
        assert result is SignInLinkRefusal.OTHER_BROWSER
    assert await p.service.consume_sign_in_link(p.link()) is SignInLinkRefusal.OTHER_BROWSER
    assert (
        events_of(p.events, SignInLinkFailedEvent)
        == [SignInLinkFailedEvent(reason="other_browser")] * 6
    )
    result = await p.service.consume_sign_in_link(p.link(), nonce=pair.nonce.expose())
    assert result == SignInLinkConsumed(user.id, "a@b.co")


async def test_consume_sign_in_link_checks_the_minted_binding_not_a_supplied_one() -> None:
    p = _passwordless()
    await p.sign_up()
    pair = create_sign_in_link_binding()
    await p.service.request_sign_in_link("a@b.co", binding=pair.binding)
    holder = create_sign_in_link_binding()
    result = await p.service.consume_sign_in_link(p.link(), nonce=holder.nonce.expose())
    assert result is SignInLinkRefusal.OTHER_BROWSER


async def test_consume_sign_in_link_reports_an_expired_or_spent_bound_link_as_such() -> None:
    p = _passwordless()
    await p.sign_up()
    pair = create_sign_in_link_binding()
    other = create_sign_in_link_binding().nonce
    await p.service.request_sign_in_link("a@b.co", binding=pair.binding)
    result = await p.service.consume_sign_in_link(p.link(), nonce=pair.nonce.expose())
    assert isinstance(result, SignInLinkConsumed)
    result = await p.service.consume_sign_in_link(p.link(), nonce=other.expose())
    assert result is SignInLinkRefusal.INVALID
    await p.service.request_sign_in_link("a@b.co", binding=pair.binding)
    p.clock.advance(_LINK_TTL + timedelta(milliseconds=1))
    result = await p.service.consume_sign_in_link(p.link(1), nonce=other.expose())
    assert result is SignInLinkRefusal.EXPIRED


async def test_consume_sign_in_link_redeems_an_unbound_link_unless_a_binding_is_required() -> None:
    p = _passwordless()
    user = await p.sign_up()
    nonce = create_sign_in_link_binding().nonce.expose()
    await p.service.request_sign_in_link("a@b.co")
    result = await p.service.consume_sign_in_link(p.link(), nonce=nonce, require_binding=True)
    assert result is SignInLinkRefusal.OTHER_BROWSER
    result = await p.service.consume_sign_in_link(p.link(), nonce=nonce)
    assert result == SignInLinkConsumed(user.id, "a@b.co")


async def test_request_sign_in_link_without_a_binding_sends_an_unbound_link() -> None:
    p = _passwordless()
    await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    assert not _params(p.links[0].url).has("binding")
    assert p.links[0].binding is None


async def test_request_sign_in_link_for_an_unknown_email_answers_the_same_but_sends_nothing() -> (
    None
):
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_link("ghost@b.co")
    await p.service.request_sign_in_link("a@b.co")
    assert len(p.links) == 1
    assert events_of(p.events, SignInLinkRequestedEvent) == [
        SignInLinkRequestedEvent(email="ghost@b.co"),
        SignInLinkRequestedEvent(email="a@b.co", user_id=user.id),
    ]


async def test_consume_sign_in_link_distinguishes_expired_from_invalid() -> None:
    p = _passwordless()
    await p.sign_up()
    assert await p.service.consume_sign_in_link("garbage") is SignInLinkRefusal.INVALID
    await p.service.request_sign_in_link("a@b.co")
    p.clock.advance(_LINK_TTL + timedelta(milliseconds=1))
    assert await p.service.consume_sign_in_link(p.link()) is SignInLinkRefusal.EXPIRED
    assert events_of(p.events, SignInLinkFailedEvent) == [
        SignInLinkFailedEvent(reason="invalid"),
        SignInLinkFailedEvent(reason="expired"),
    ]


async def test_request_sign_in_link_honors_a_custom_ttl() -> None:
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_link("a@b.co", ttl=timedelta(minutes=1))
    assert p.links[0].expires_at == NOW + timedelta(minutes=1)
    p.clock.advance(timedelta(seconds=59.999))
    assert await p.service.consume_sign_in_link(p.link()) == SignInLinkConsumed(user.id, "a@b.co")


async def test_request_sign_in_link_refuses_a_ttl_that_is_not_positive() -> None:
    p = _passwordless()
    await p.sign_up()
    for ttl in [timedelta(0), timedelta(seconds=-1), 60]:
        with pytest.raises(ValueError, match="ttl"):
            await p.service.request_sign_in_link("a@b.co", ttl=ttl)  # type: ignore[arg-type]
    assert p.links == []


async def test_takes_the_link_lifetime_from_ttl_and_a_per_call_ttl_wins() -> None:
    p = _passwordless(ttl=IdentityTtl(sign_in_link=timedelta(minutes=1)))
    await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    assert p.links[0].expires_at == NOW + timedelta(minutes=1)
    await p.service.request_sign_in_link("a@b.co", ttl=timedelta(seconds=5))
    assert p.links[1].expires_at == NOW + timedelta(seconds=5)
    p.clock.advance(timedelta(seconds=5.001))
    assert await p.service.consume_sign_in_link(p.link(1)) is SignInLinkRefusal.EXPIRED


async def test_re_requesting_a_sign_in_link_invalidates_the_outstanding_one() -> None:
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    await p.service.request_sign_in_link("a@b.co")
    assert await p.service.consume_sign_in_link(p.link(0)) is SignInLinkRefusal.INVALID
    assert await p.service.consume_sign_in_link(p.link(1)) == SignInLinkConsumed(user.id, "a@b.co")


async def _rate_limited(call: Any) -> IdentityError:
    with pytest.raises(IdentityError) as caught:
        await call
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED
    return caught.value


async def test_throttles_sign_in_link_requests_per_email_unknown_ones_identically() -> None:
    p = _passwordless(limit=2)
    await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    await p.service.request_sign_in_link("a@b.co")
    error = await _rate_limited(p.service.request_sign_in_link("a@b.co"))
    assert isinstance(error.retry_after, timedelta)
    assert len(p.links) == 2
    last_event(p.events, SignInLinkRateLimitedEvent)
    await p.service.request_sign_in_link("ghost@b.co")
    await p.service.request_sign_in_link("ghost@b.co")
    await _rate_limited(p.service.request_sign_in_link("ghost@b.co"))


async def test_case_folds_the_link_throttle() -> None:
    p = _passwordless(limit=2)
    await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    await p.service.request_sign_in_link("A@B.co")
    await _rate_limited(p.service.request_sign_in_link("a@B.CO"))


async def test_log_only_mode_emits_signin_link_rate_limited_without_blocking() -> None:
    p = _passwordless(limit=1, protection_mode=ProtectionMode.LOG_ONLY)
    await p.sign_up()
    await p.service.request_sign_in_link("a@b.co")
    await p.service.request_sign_in_link("a@b.co")
    assert len(p.links) == 2
    limited = last_event(p.events, SignInLinkRateLimitedEvent)
    assert limited.email == "a@b.co"
    assert limited.enforced is False


async def test_holds_request_answers_for_unknown_emails_to_the_floor() -> None:
    slept: list[timedelta] = []

    async def sleep(duration: timedelta) -> None:
        slept.append(duration)

    service = IdentityService[TestUser](
        users=MemoryUserStore(),
        tokens=tokens_for(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_link=lambda m: None, send_sign_in_code=lambda m: None),
        base_url="https://app.example",
        failed_sign_in_floor=timedelta(milliseconds=40),
        sleep=sleep,
    )
    for request in (
        service.request_password_reset,
        service.request_sign_in_link,
        service.request_sign_in_code,
    ):
        slept.clear()
        await request("nobody@b.co")
        assert len(slept) == 1
        assert timedelta(milliseconds=30) < slept[0] <= timedelta(milliseconds=40)


async def test_refuses_the_11th_code_check_in_the_window_without_a_limiter() -> None:
    p = _passwordless()
    await p.sign_up()
    for index in range(10):
        if index in {0, 5}:
            await p.service.request_sign_in_code("a@b.co")
        else:
            await p.service.verify_sign_in_code(email="a@b.co", code="000000")
    await _rate_limited(p.service.verify_sign_in_code(email="a@b.co", code="000000"))


async def test_request_sign_in_code_delivers_a_code_redeemed_once() -> None:
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_code("a@b.co")
    assert len(p.codes) == 1
    assert p.codes[0].to == "a@b.co"
    assert p.codes[0].subject == user.id
    assert await p.service.verify_sign_in_code(email="a@b.co", code=p.code()) == (
        SignInCodeVerified(user.id)
    )
    assert await p.service.verify_sign_in_code(email="a@b.co", code=p.code()) is None
    assert last_event(p.events, SignInCodeRequestedEvent) == SignInCodeRequestedEvent(
        email="a@b.co", user_id=user.id
    )
    assert last_event(p.events, SignInCodeVerifiedEvent) == SignInCodeVerifiedEvent(user_id=user.id)
    assert last_event(p.events, SignInCodeFailedEvent) == SignInCodeFailedEvent(
        email="a@b.co", reason="invalid"
    )


async def test_invalidates_the_minted_code_and_stays_uniform_when_delivery_raises() -> None:
    events: list[IdentityEvent] = []
    captured: list[str] = []

    def send(msg: CodeDeliveryMessage) -> None:
        captured.append(msg.code.expose())
        raise RuntimeError("mailer down")

    service = service_without_floor(
        users=MemoryUserStore(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_code=send),
        on_event=events.append,
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_code("a@b.co")
    assert captured
    assert await service.verify_sign_in_code(email="a@b.co", code=captured[0]) is None
    assert last_event(events, DeliveryFailedEvent) == DeliveryFailedEvent(
        hook="send_sign_in_code", invalidated=True, error="mailer down"
    )
    assert last_event(events, SignInCodeRequestedEvent) == SignInCodeRequestedEvent(
        email="a@b.co", user_id=user.id
    )


async def test_answers_the_same_for_known_and_unknown_emails_when_the_mailer_raises() -> None:
    def send(msg: CodeDeliveryMessage) -> None:
        raise RuntimeError("mailer down")

    service = service_without_floor(
        users=MemoryUserStore(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_code=send),
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_code("a@b.co")
    await service.request_sign_in_code("ghost@b.co")


async def test_a_slow_failing_send_does_not_invalidate_a_resends_delivered_code() -> None:
    gate = asyncio.Event()
    entered = asyncio.Event()
    delivered: list[str] = []
    sends = [0]

    async def send(msg: CodeDeliveryMessage) -> None:
        sends[0] += 1
        if sends[0] == 1:
            entered.set()
            await gate.wait()
            raise RuntimeError("mailer timed out")
        delivered.append(msg.code.expose())

    service = service_without_floor(
        users=MemoryUserStore(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_code=send),
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    stalled = asyncio.create_task(service.request_sign_in_code("a@b.co"))
    await entered.wait()
    await service.request_sign_in_code("a@b.co")
    gate.set()
    await stalled
    assert len(delivered) == 1
    assert await service.verify_sign_in_code(email="a@b.co", code=delivered[0]) == (
        SignInCodeVerified(user.id)
    )


class _BrokenInvalidateById(MemoryOtpStore):
    async def invalidate_by_id(self, code_id: str, /) -> None:
        raise RuntimeError("store down")


async def test_reports_invalidated_false_and_leaves_the_code_live_when_cleanup_fails() -> None:
    events: list[IdentityEvent] = []
    captured: list[str] = []

    def send(msg: CodeDeliveryMessage) -> None:
        captured.append(msg.code.expose())
        raise RuntimeError("mailer down")

    service = service_without_floor(
        users=MemoryUserStore(),
        otp=IdentityOtpOptions(store=_BrokenInvalidateById()),
        delivery=DeliveryHooks(send_sign_in_code=send),
        on_event=events.append,
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_code("a@b.co")
    assert last_event(events, DeliveryFailedEvent) == DeliveryFailedEvent(
        hook="send_sign_in_code", invalidated=False, error="mailer down"
    )
    assert await service.verify_sign_in_code(email="a@b.co", code=captured[0]) == (
        SignInCodeVerified(user.id)
    ), "invalidated=False means exactly this: an undelivered code stays live"


class _Mailer:
    def __init__(self) -> None:
        self.sent: list[str] = []
        self._outbox = "outbox"

    def send_sign_in_code(self, message: CodeDeliveryMessage) -> None:
        self.sent.append(f"{self._outbox}:{message.code.expose()}")


async def test_calls_a_bound_method_hook_with_its_instance() -> None:
    mailer = _Mailer()
    service = service_without_floor(
        users=MemoryUserStore(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_code=mailer.send_sign_in_code),
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_code("a@b.co")
    assert len(mailer.sent) == 1
    code = mailer.sent[0].removeprefix("outbox:")
    assert await service.verify_sign_in_code(email="a@b.co", code=code) == SignInCodeVerified(
        user.id
    )


async def test_request_sign_in_code_for_an_unknown_email_answers_the_same_but_sends_nothing() -> (
    None
):
    p = _passwordless()
    await p.sign_up()
    await p.service.request_sign_in_code("ghost@b.co")
    assert p.codes == []
    assert last_event(p.events, SignInCodeRequestedEvent) == SignInCodeRequestedEvent(
        email="ghost@b.co"
    )


async def test_verify_sign_in_code_for_an_unknown_email_answers_plain_invalid() -> None:
    p = _passwordless()
    await p.sign_up()
    assert await p.service.verify_sign_in_code(email="ghost@b.co", code="123456") is None
    assert last_event(p.events, SignInCodeFailedEvent) == SignInCodeFailedEvent(
        email="ghost@b.co", reason="unknown_email"
    )


async def test_locks_the_code_after_the_wrong_attempt_budget_and_reports_expiry() -> None:
    p = _passwordless(max_attempts=2, code_ttl=timedelta(minutes=1))
    await p.sign_up()
    await p.service.request_sign_in_code("a@b.co")
    assert await p.service.verify_sign_in_code(email="a@b.co", code="000000") is None
    assert await p.service.verify_sign_in_code(email="a@b.co", code="000000") is None
    assert last_event(p.events, SignInCodeFailedEvent) == SignInCodeFailedEvent(
        email="a@b.co", reason="locked"
    )
    assert await p.service.verify_sign_in_code(email="a@b.co", code=p.code(0)) is None
    await p.service.request_sign_in_code("a@b.co")
    p.clock.advance(timedelta(seconds=60.001))
    assert await p.service.verify_sign_in_code(email="a@b.co", code=p.code(1)) is None
    assert last_event(p.events, SignInCodeFailedEvent) == SignInCodeFailedEvent(
        email="a@b.co", reason="expired"
    )


async def test_re_requesting_a_code_invalidates_the_outstanding_one() -> None:
    p = _passwordless()
    user = await p.sign_up()
    await p.service.request_sign_in_code("a@b.co")
    await p.service.request_sign_in_code("a@b.co")
    assert await p.service.verify_sign_in_code(email="a@b.co", code=p.code(0)) is None
    assert await p.service.verify_sign_in_code(email="a@b.co", code=p.code(1)) == (
        SignInCodeVerified(user.id)
    )


async def test_request_and_verify_share_the_code_window_and_success_resets_it() -> None:
    p = _passwordless(limit=3)
    await p.sign_up()
    await p.service.request_sign_in_code("a@b.co")
    await p.service.verify_sign_in_code(email="a@b.co", code="000000")
    await p.service.verify_sign_in_code(email="a@b.co", code="000000")
    await _rate_limited(p.service.verify_sign_in_code(email="a@b.co", code="000000"))
    last_event(p.events, SignInCodeRateLimitedEvent)

    other = _passwordless(limit=3)
    other_user = await other.sign_up()
    await other.service.request_sign_in_code("a@b.co")
    await other.service.verify_sign_in_code(email="a@b.co", code="000000")
    assert await other.service.verify_sign_in_code(email="a@b.co", code=other.code()) == (
        SignInCodeVerified(other_user.id)
    )
    await other.service.request_sign_in_code("a@b.co")
    await other.service.request_sign_in_code("a@b.co")
    assert len(other.codes) == 3


async def test_log_only_mode_emits_signin_code_rate_limited_without_blocking() -> None:
    p = _passwordless(limit=1, protection_mode=ProtectionMode.LOG_ONLY)
    await p.sign_up()
    await p.service.request_sign_in_code("a@b.co")
    await p.service.request_sign_in_code("a@b.co")
    assert len(p.codes) == 2
    limited = last_event(p.events, SignInCodeRateLimitedEvent)
    assert limited.email == "a@b.co"
    assert limited.enforced is False


async def test_rate_limits_a_code_request_identically_for_known_and_unknown_emails() -> None:
    known = _passwordless(limit=1)
    await known.sign_up()
    unknown = _passwordless(limit=1)
    for p in (known, unknown):
        await p.service.request_sign_in_code("a@b.co")
        await _rate_limited(p.service.request_sign_in_code("a@b.co"))
    assert len(known.codes) == 1
    assert unknown.codes == []


class _DownTokenStore(MemoryTokenFlowStore):
    down = False

    async def save(self, record: TokenFlowRecord, /) -> None:
        if self.down:
            raise RuntimeError("token store down")
        await super().save(record)

    async def replace_pending(self, record: TokenFlowRecord, /) -> None:
        if self.down:
            raise RuntimeError("token store down")
        await super().replace_pending(record)


class _DownOtpStore(MemoryOtpStore):
    down = False

    async def create(self, record: OtpRecord, /) -> None:
        if self.down:
            raise RuntimeError("otp store down")
        await super().create(record)


@pytest.mark.parametrize(
    ("method", "flow"),
    [
        ("request_password_reset", "password_reset"),
        ("request_sign_in_link", "signin_link"),
        ("request_sign_in_code", "signin_code"),
    ],
)
async def test_a_request_answers_for_a_known_email_when_its_store_raises(
    method: str, flow: str, caplog: pytest.LogCaptureFixture
) -> None:
    token_store = _DownTokenStore()
    otp_store = _DownOtpStore()
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=TokenFlowService(store=token_store),
        otp=IdentityOtpOptions(store=otp_store),
        delivery=DeliveryHooks(
            send_password_reset=lambda m: None,
            send_sign_in_link=lambda m: None,
            send_sign_in_code=lambda m: None,
        ),
        on_event=events.append,
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    token_store.down = otp_store.down = True
    request = getattr(service, method)
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await request("ghost@b.co") is None
        assert await request("a@b.co") is None
    failed = events_of(events, CredentialMintFailedEvent)
    assert len(failed) == 1
    assert failed[0].flow == flow
    assert len([r for r in caplog.records if r.levelno >= logging.ERROR]) == 1


async def test_requires_the_tokens_and_otp_options_for_the_flows_that_need_them() -> None:
    service = service_without_floor(users=MemoryUserStore())
    with pytest.raises(RuntimeError, match="requires a `tokens` option"):
        await service.request_sign_in_link("a@b.co")
    with pytest.raises(RuntimeError, match="requires an `otp` option"):
        await service.request_sign_in_code("a@b.co")
    with pytest.raises(RuntimeError, match="requires an `otp` option"):
        await service.verify_sign_in_code(email="a@b.co", code="1")

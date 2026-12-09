"""IdentityService edges the ported suites leave: defaults, missing hooks and store races."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

import pytest

from udibo.oauth2.identity import (
    AccountUnlocked,
    CodeDeliveryMessage,
    DeliveryHooks,
    DeliveryMessage,
    IdentityError,
    IdentityErrorCode,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityService,
    MemoryOtpStore,
    MemoryTokenFlowStore,
    SignInLinkRefusal,
    TokenFlowRecord,
    TokenFlowService,
)
from udibo.oauth2.identity.events import PasswordUpgradedEvent, SignInFailedEvent
from udibo.oauth2.identity.migration import PasswordNotCheckedError

from ._identity_service import (
    FAST_HASHER,
    MemoryUserStore,
    TestUser,
    last_event,
    service_without_floor,
)


async def test_waits_out_the_floor_with_asyncio_sleep_by_default() -> None:
    service = IdentityService[TestUser](
        users=MemoryUserStore(),
        passwords=FAST_HASHER,
        failed_sign_in_floor=timedelta(milliseconds=20),
    )
    assert await service.sign_in(identifier="ghost@b.co", password="x") is None


class _Unchecked:
    @property
    def id(self) -> str:
        return "remote"

    def can_verify(self, phc: str, /) -> bool:
        return True

    async def verify(self, password: str, phc: str, /) -> bool:
        raise PasswordNotCheckedError


async def test_refuses_an_unchecked_attempt_without_a_lockout() -> None:
    store = MemoryUserStore()
    user_id = store.import_user("a@b.co", "remote$x")
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store, legacy_verifiers=[_Unchecked()], on_event=events.append
    )
    assert await service.sign_in(identifier="a@b.co", password="x") is None
    assert last_event(events, SignInFailedEvent) == SignInFailedEvent(
        identifier="a@b.co", reason="not_checked", user_id=user_id
    )


async def test_passes_the_otp_options_to_the_code_service() -> None:
    codes: list[CodeDeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        otp=IdentityOtpOptions(
            store=MemoryOtpStore(), digits=8, ttl=timedelta(minutes=2), max_attempts=1
        ),
        delivery=DeliveryHooks(send_sign_in_code=codes.append),
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_code("a@b.co")
    assert len(codes[0].code.expose()) == 8
    assert codes[0].expires_at - datetime.now(codes[0].expires_at.tzinfo) <= timedelta(minutes=2)
    assert await service.verify_sign_in_code(email="a@b.co", code="00000000") is None
    assert await service.verify_sign_in_code(email="a@b.co", code=codes[0].code.expose()) is None


async def test_sends_no_code_when_no_code_hook_is_configured() -> None:
    service = service_without_floor(
        users=MemoryUserStore(), otp=IdentityOtpOptions(store=MemoryOtpStore())
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_code("a@b.co")


async def test_unlocks_without_a_lockout_configured() -> None:
    sent: list[DeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=TokenFlowService(store=MemoryTokenFlowStore()),
        delivery=DeliveryHooks(send_account_unlock=sent.append),
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_account_unlock(user_id=user.id, email="a@b.co")
    assert await service.unlock_account(sent[0].token.expose()) == AccountUnlocked(user.id)


class _Verifier:
    @property
    def id(self) -> str:
        return "plain"

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith("plain$")

    async def verify(self, password: str, phc: str, /) -> bool:
        return phc == f"plain${password}"


class _ClearFails(MemoryUserStore):
    async def clear_legacy_credential(self, user_id: str, /) -> None:
        raise RuntimeError("clear failed")


async def test_reports_the_upgrade_when_clearing_the_imported_hash_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store = _ClearFails()
    user_id = store.import_user("a@b.co", "plain$pw-12345")
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store, legacy_verifiers=[_Verifier()], on_event=events.append
    )
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await service.sign_in(identifier="a@b.co", password="pw-12345") is not None
    assert user_id in store.creds
    assert last_event(events, PasswordUpgradedEvent).verifier_id == "plain"
    assert any("clear failed" in r.getMessage() for r in caplog.records)


class _RefusingSave(MemoryTokenFlowStore):
    async def replace_pending(self, record: TokenFlowRecord, /) -> None:
        raise IdentityError(IdentityErrorCode.RATE_LIMITED)

    async def save(self, record: TokenFlowRecord, /) -> None:
        raise IdentityError(IdentityErrorCode.RATE_LIMITED)


async def test_lets_an_identity_error_from_minting_through() -> None:
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=TokenFlowService(store=_RefusingSave()),
        delivery=DeliveryHooks(send_sign_in_link=lambda m: None),
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    with pytest.raises(IdentityError) as caught:
        await service.request_sign_in_link("a@b.co")
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED


class _LosesTheRace(MemoryTokenFlowStore):
    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        return False


async def test_answers_invalid_when_another_request_spends_the_link_first() -> None:
    sent: list[DeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=TokenFlowService(store=_LosesTheRace()),
        delivery=DeliveryHooks(send_sign_in_link=sent.append),
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_sign_in_link("a@b.co")
    result = await service.consume_sign_in_link(sent[0].token.expose())
    assert result is SignInLinkRefusal.INVALID

"""IdentityService mailed links: a reset voids the rest, and links bind to their address."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

import pytest

from udibo.oauth2.identity import (
    AccountUnlocked,
    CodeDeliveryMessage,
    DefaultAccountLockout,
    DeliveryHooks,
    DeliveryMessage,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityService,
    MemoryLockoutStore,
    MemoryOtpStore,
    MemoryTokenFlowStore,
    ResolvedToken,
    SignInLinkConsumed,
    SignInLinkRefusal,
    TokenFlowService,
    TokenPurpose,
    UnlockAccountRefusal,
)
from udibo.oauth2.identity.events import (
    AccountUnlockCompletedEvent,
    AccountUnlockFailedEvent,
    PasswordResetCompletedEvent,
    PasswordResetFailedEvent,
    SignInLinkConsumedEvent,
    SignInLinkFailedEvent,
)
from udibo.oauth2.secret import Secret

from ._identity_service import (
    MemoryUserStore,
    TestUser,
    events_of,
    last_event,
    service_without_floor,
)

# A reset voids other credentials


@dataclass
class _Reset:
    service: IdentityService[TestUser]
    resets: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])
    links: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])
    codes: list[CodeDeliveryMessage] = field(default_factory=list[CodeDeliveryMessage])

    async def sign_up(self) -> TestUser:
        return await self.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})

    async def reset(self, password: str) -> str | None:
        await self.service.request_password_reset("a@b.co")
        return await self.service.reset_password(
            token=self.resets[-1].token.expose(), password=password
        )


def _reset_service(token_store: MemoryTokenFlowStore | None = None) -> _Reset:
    resets: list[DeliveryMessage] = []
    links: list[DeliveryMessage] = []
    codes: list[CodeDeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=TokenFlowService(store=token_store or MemoryTokenFlowStore()),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(
            send_password_reset=resets.append,
            send_sign_in_link=links.append,
            send_sign_in_code=codes.append,
        ),
    )
    return _Reset(service, resets, links, codes)


async def test_refuses_a_sign_in_link_issued_before_the_reset() -> None:
    r = _reset_service()
    await r.sign_up()
    await r.service.request_sign_in_link("a@b.co")
    assert await r.reset("newpassword1") is not None
    result = await r.service.consume_sign_in_link(r.links[0].token.expose())
    assert result is SignInLinkRefusal.INVALID


async def test_refuses_a_sign_in_code_issued_before_the_reset() -> None:
    r = _reset_service()
    await r.sign_up()
    await r.service.request_sign_in_code("a@b.co")
    assert await r.reset("newpassword1") is not None
    code = r.codes[0].code.expose()
    assert await r.service.verify_sign_in_code(email="a@b.co", code=code) is None


class _OfflineSignInDeletes(MemoryTokenFlowStore):
    async def delete_by_subject(self, purpose: str, subject: str, /) -> None:
        if purpose == TokenPurpose.SIGN_IN:
            raise RuntimeError("store offline")
        await super().delete_by_subject(purpose, subject)


async def test_still_resets_when_the_token_store_raises_deleting_by_subject(
    caplog: pytest.LogCaptureFixture,
) -> None:
    r = _reset_service(_OfflineSignInDeletes())
    user = await r.sign_up()
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await r.reset("newpassword1") == user.id
    assert await r.service.sign_in(identifier="a@b.co", password="newpassword1") is not None
    assert len([rec for rec in caplog.records if rec.levelno >= logging.ERROR]) == 1


# Mailed links bind to the address they were sent to


@dataclass
class _Mailed:
    service: IdentityService[TestUser]
    store: MemoryUserStore
    tokens: TokenFlowService
    lockout: DefaultAccountLockout
    events: list[IdentityEvent]
    reset: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])
    sign_in: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])
    unlock: list[DeliveryMessage] = field(default_factory=list[DeliveryMessage])

    async def sign_up(self, email: str = "a@b.co") -> TestUser:
        return await self.service.sign_up(password="hunter2hunter2", profile={"email": email})


def _mailed(store: MemoryUserStore | None = None) -> _Mailed:
    store = MemoryUserStore() if store is None else store
    tokens = TokenFlowService(store=MemoryTokenFlowStore())
    events: list[IdentityEvent] = []
    lockout = DefaultAccountLockout(
        max_attempts=3, lock_duration=timedelta(minutes=1), store=MemoryLockoutStore()
    )
    reset: list[DeliveryMessage] = []
    sign_in: list[DeliveryMessage] = []
    unlock: list[DeliveryMessage] = []
    service = service_without_floor(
        users=store,
        tokens=tokens,
        lockout=lockout,
        delivery=DeliveryHooks(
            send_password_reset=reset.append,
            send_sign_in_link=sign_in.append,
            send_account_unlock=unlock.append,
        ),
        on_event=events.append,
    )
    return _Mailed(service, store, tokens, lockout, events, reset, sign_in, unlock)


async def test_stamps_the_delivered_address_on_every_mailed_token() -> None:
    m = _mailed()
    user = await m.sign_up()
    await m.service.request_password_reset(" a@b.co ")
    await m.service.request_sign_in_link(" a@b.co ")
    await m.service.request_account_unlock(user_id=user.id, email="a@b.co")
    for purpose, message in [
        (TokenPurpose.PASSWORD_RESET, m.reset[0]),
        (TokenPurpose.SIGN_IN, m.sign_in[0]),
        (TokenPurpose.ACCOUNT_UNLOCK, m.unlock[0]),
    ]:
        assert await m.tokens.inspect(purpose, message.token.expose()) == ResolvedToken(
            user.id, {"email": "a@b.co"}
        )


async def test_refuses_a_reset_link_after_the_email_moved() -> None:
    m = _mailed()
    user = await m.sign_up()
    await m.service.request_password_reset("a@b.co")
    m.store.change_email(user.id, "new@b.co")
    token = m.reset[0].token.expose()
    assert await m.service.reset_password(token=token, password="attackerpassword1") is None
    assert last_event(m.events, PasswordResetFailedEvent) == PasswordResetFailedEvent(
        reason="invalid_token"
    )
    assert events_of(m.events, PasswordResetCompletedEvent) == []
    assert await m.service.sign_in(identifier="new@b.co", password="attackerpassword1") is None
    assert await m.service.sign_in(identifier="new@b.co", password="hunter2hunter2") is not None


async def test_refuses_a_sign_in_link_after_the_email_moved() -> None:
    m = _mailed()
    user = await m.sign_up()
    await m.service.request_sign_in_link("a@b.co")
    m.store.change_email(user.id, "new@b.co")
    result = await m.service.consume_sign_in_link(m.sign_in[0].token.expose())
    assert result is SignInLinkRefusal.INVALID
    assert last_event(m.events, SignInLinkFailedEvent) == SignInLinkFailedEvent(reason="invalid")
    assert events_of(m.events, SignInLinkConsumedEvent) == []


async def test_refuses_an_unlock_link_after_the_email_moved_leaving_the_lock() -> None:
    m = _mailed()
    user = await m.sign_up()
    for _ in range(3):
        await m.service.sign_in(identifier="a@b.co", password="wrong")
    await m.service.request_account_unlock(user_id=user.id, email="a@b.co")
    m.store.change_email(user.id, "new@b.co")
    result = await m.service.unlock_account(m.unlock[0].token.expose())
    assert result is UnlockAccountRefusal.INVALID
    assert last_event(m.events, AccountUnlockFailedEvent) == AccountUnlockFailedEvent(
        reason="invalid"
    )
    assert events_of(m.events, AccountUnlockCompletedEvent) == []
    assert (await m.lockout.status(user.id)).locked is True


async def test_refuses_a_link_whose_address_now_belongs_to_another_account() -> None:
    m = _mailed()
    first = await m.sign_up()
    await m.service.request_sign_in_link("a@b.co")
    await m.service.request_password_reset("a@b.co")
    await m.service.request_account_unlock(user_id=first.id, email="a@b.co")
    m.store.change_email(first.id, "new@b.co")
    await m.sign_up("a@b.co")
    result = await m.service.consume_sign_in_link(m.sign_in[0].token.expose())
    assert result is SignInLinkRefusal.INVALID
    token = m.reset[0].token.expose()
    assert await m.service.reset_password(token=token, password="attackerpassword1") is None
    unlocked = await m.service.unlock_account(m.unlock[0].token.expose())
    assert unlocked is UnlockAccountRefusal.INVALID


async def test_leaves_a_refused_link_unspent_until_the_account_holds_its_address() -> None:
    m = _mailed()
    user = await m.sign_up()
    await m.service.request_sign_in_link("a@b.co")
    m.store.change_email(user.id, "new@b.co")
    token = m.sign_in[0].token.expose()
    assert await m.service.consume_sign_in_link(token) is SignInLinkRefusal.INVALID
    m.store.change_email(user.id, "a@b.co")
    assert await m.service.consume_sign_in_link(token) == SignInLinkConsumed(user.id, "a@b.co")


class _CaseFoldingStore(MemoryUserStore):
    async def find_by_email(self, email: str, /) -> TestUser | None:
        return await super().find_by_email(email.lower())


async def test_matches_the_stamped_address_through_the_stores_own_lookup() -> None:
    m = _mailed(_CaseFoldingStore())
    user = await m.sign_up()
    await m.service.request_sign_in_link("A@B.CO")
    await m.service.request_password_reset("A@B.Co")
    await m.service.request_account_unlock(user_id=user.id, email="A@b.co")
    assert await m.service.consume_sign_in_link(m.sign_in[0].token.expose()) == (
        SignInLinkConsumed(user.id, "a@b.co")
    )
    token = m.reset[0].token.expose()
    assert await m.service.reset_password(token=token, password="newpassword1") == user.id
    assert await m.service.unlock_account(m.unlock[0].token.expose()) == AccountUnlocked(user.id)


class _FlakyLookup(MemoryUserStore):
    fails = False

    async def find_by_email(self, email: str, /) -> TestUser | None:
        if self.fails:
            raise RuntimeError("store offline")
        return await super().find_by_email(email)


async def test_leaves_the_link_unspent_when_the_store_raises_during_the_address_check() -> None:
    store = _FlakyLookup()
    m = _mailed(store)
    user = await m.sign_up()
    await m.service.request_sign_in_link("a@b.co")
    store.fails = True
    token = m.sign_in[0].token.expose()
    with pytest.raises(RuntimeError, match="store offline"):
        await m.service.consume_sign_in_link(token)
    store.fails = False
    assert await m.service.consume_sign_in_link(token) == SignInLinkConsumed(user.id, "a@b.co")


async def test_still_redeems_a_token_minted_without_an_address() -> None:
    m = _mailed()
    user = await m.sign_up()

    async def mint(purpose: TokenPurpose) -> str:
        created = await m.tokens.create(purpose=purpose, subject=user.id, ttl=timedelta(minutes=1))
        return created.token.expose()

    sign_in_token = await mint(TokenPurpose.SIGN_IN)
    reset_token = await mint(TokenPurpose.PASSWORD_RESET)
    unlock_token = await mint(TokenPurpose.ACCOUNT_UNLOCK)
    m.store.change_email(user.id, "new@b.co")
    assert await m.service.consume_sign_in_link(sign_in_token) == SignInLinkConsumed(user.id)
    assert await m.service.reset_password(token=reset_token, password="newpassword1") == user.id
    assert await m.service.unlock_account(unlock_token) == AccountUnlocked(user.id)


def test_delivery_message_repr_leaves_out_the_token_link_and_binding() -> None:
    message = DeliveryMessage(
        to="ada@example.com",
        token=Secret("secret-token"),
        subject="user-1",
        expires_at=datetime(2026, 1, 1, tzinfo=UTC),
        url="https://app.example/reset?token=secret-token",
        binding="secret-binding",
    )
    shown = repr(message)
    assert "secret" not in shown
    assert "user-1" in shown
    assert message.url == "https://app.example/reset?token=secret-token"

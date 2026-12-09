"""IdentityService mails the stored address, and waits out floors through its sleeper."""

from __future__ import annotations

import logging
import unicodedata
from datetime import datetime, timedelta

import pytest

from udibo.oauth2.identity import (
    DeliveryHooks,
    EmailOtpService,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityService,
    MemoryOtpStore,
    Pbkdf2PasswordHasher,
    SignInCodeVerified,
    SignInLinkConsumed,
    TokenPurpose,
)
from udibo.oauth2.identity.events import CredentialMintFailedEvent
from udibo.oauth2.secret import Secret

from ._identity_service import (
    MemoryUserStore,
    TestUser,
    events_of,
    service_without_floor,
    tokens_for,
)


class _FoldingStore(MemoryUserStore):
    async def find_by_email(self, email: str, /) -> TestUser | None:
        return await super().find_by_email(email.lower())


class _NfkcFoldingStore(MemoryUserStore):
    async def find_by_email(self, email: str, /) -> TestUser | None:
        return await super().find_by_email(unicodedata.normalize("NFKC", email).lower())


class _NoAddressStore(MemoryUserStore):
    async def email_of(self, user: TestUser, /) -> str | None:
        return None


class _BrokenEmailOf(MemoryUserStore):
    async def email_of(self, user: TestUser, /) -> str | None:
        raise RuntimeError("db down")


async def _sign_up_mike(service: IdentityService[TestUser]) -> TestUser:
    return await service.sign_up(password="hunter2hunter2", profile={"email": "mike@example.com"})


async def test_mails_and_stamps_the_stored_address_not_the_typed_one() -> None:
    sent: list[tuple[str, str, str]] = []
    service = service_without_floor(
        users=_FoldingStore(),
        tokens=tokens_for(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(
            send_password_reset=lambda m: sent.append(("reset", m.to, m.token.expose())),
            send_sign_in_link=lambda m: sent.append(("link", m.to, m.token.expose())),
            send_sign_in_code=lambda m: sent.append(("code", m.to, m.code.expose())),
        ),
        base_url="https://app.example",
    )
    user = await _sign_up_mike(service)
    await service.request_password_reset("MIKE@example.com")
    await service.request_sign_in_link("Mike@Example.com")
    await service.request_sign_in_code("miKe@example.com")
    assert [(hook, to) for hook, to, _ in sent] == [
        ("reset", "mike@example.com"),
        ("link", "mike@example.com"),
        ("code", "mike@example.com"),
    ]
    assert await service.consume_sign_in_link(sent[1][2]) == SignInLinkConsumed(
        user.id, "mike@example.com"
    )
    assert await service.verify_sign_in_code(email="MIKE@EXAMPLE.COM", code=sent[2][2]) == (
        SignInCodeVerified(user.id)
    )


async def test_mails_nothing_when_the_store_holds_no_address() -> None:
    sent: list[str] = []
    service = service_without_floor(
        users=_NoAddressStore(),
        tokens=tokens_for(),
        delivery=DeliveryHooks(send_password_reset=lambda m: sent.append(m.to)),
        base_url="https://app.example",
    )
    await _sign_up_mike(service)
    await service.request_password_reset("mike@example.com")
    assert sent == []


async def test_mints_and_checks_a_code_under_the_stored_address_when_the_store_folds_more() -> None:
    codes: list[tuple[str, str]] = []
    service = service_without_floor(
        users=_NfkcFoldingStore(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(send_sign_in_code=lambda m: codes.append((m.to, m.code.expose()))),
    )
    user = await _sign_up_mike(service)
    await service.request_sign_in_code("\N{FULLWIDTH LATIN SMALL LETTER M}ike@example.com")
    assert [to for to, _ in codes] == ["mike@example.com"]
    result = await service.verify_sign_in_code(
        email="mi\N{FULLWIDTH LATIN SMALL LETTER K}e@example.com", code=codes[0][1]
    )
    assert result == SignInCodeVerified(user.id)


async def test_sends_nothing_and_answers_like_an_unknown_address_when_email_of_raises(
    caplog: pytest.LogCaptureFixture,
) -> None:
    events: list[IdentityEvent] = []
    sent: list[str] = []
    service = service_without_floor(
        users=_BrokenEmailOf(),
        tokens=tokens_for(),
        otp=IdentityOtpOptions(store=MemoryOtpStore()),
        delivery=DeliveryHooks(
            send_password_reset=lambda m: sent.append(m.to),
            send_sign_in_link=lambda m: sent.append(m.to),
            send_sign_in_code=lambda m: sent.append(m.to),
        ),
        base_url="https://app.example",
        on_event=events.append,
    )
    await _sign_up_mike(service)
    with caplog.at_level(logging.CRITICAL):
        for email in ["mike@example.com", "ghost@example.com"]:
            await service.request_password_reset(email)
            await service.request_sign_in_link(email)
            await service.request_sign_in_code(email)
            assert await service.verify_sign_in_code(email=email, code="000000") is None
    assert sent == []
    assert [e.flow for e in events_of(events, CredentialMintFailedEvent)] == [
        "password_reset",
        "signin_link",
        "signin_code",
    ]


async def test_mails_no_link_or_code_to_an_account_without_an_address_and_accepts_none() -> None:
    sent: list[str] = []
    otp_store = MemoryOtpStore()
    service = service_without_floor(
        users=_NoAddressStore(),
        tokens=tokens_for(),
        otp=IdentityOtpOptions(store=otp_store),
        delivery=DeliveryHooks(
            send_sign_in_link=lambda m: sent.append(m.to),
            send_sign_in_code=lambda m: sent.append(m.to),
        ),
        base_url="https://app.example",
    )
    await _sign_up_mike(service)
    minted: list[str] = []

    def keep(code: Secret, expires_at: datetime, code_id: str) -> None:
        minted.append(code.expose())

    await EmailOtpService(store=otp_store).request(
        email="mike@example.com", purpose=TokenPurpose.SIGN_IN, on_deliver=keep
    )
    await service.request_sign_in_link("mike@example.com")
    await service.request_sign_in_code("mike@example.com")
    assert sent == []
    assert await service.verify_sign_in_code(email="mike@example.com", code=minted[0]) is None


async def test_waits_out_a_refusals_floor_through_the_sleeper_and_never_a_successs() -> None:
    waits: list[timedelta] = []

    async def sleep(duration: timedelta) -> None:
        waits.append(duration)

    service = IdentityService[TestUser](
        users=MemoryUserStore(),
        passwords=Pbkdf2PasswordHasher(iterations=1),
        failed_sign_in_floor=timedelta(minutes=1),
        sleep=sleep,
    )
    await service.sign_up(password="correct horse battery", profile={"email": "a@b.co"})
    assert await service.sign_in(identifier="a@b.co", password="wrong password!") is None
    assert await service.sign_in(identifier="nobody@b.co", password="wrong password!") is None
    assert len(waits) == 2
    for wait in waits:
        assert timedelta(seconds=59) < wait <= timedelta(minutes=1)
    assert await service.sign_in(identifier="a@b.co", password="correct horse battery")
    assert len(waits) == 2

"""IdentityService: sign-up, sign-in, password reset, email verification and mail limits."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable
from datetime import timedelta
from typing import Any, cast

import pytest

from udibo.oauth2.identity import (
    DeliveryHooks,
    DeliveryMessage,
    EmailVerified,
    IdentityError,
    IdentityErrorCode,
    IdentityEvent,
    IdentityService,
    MemoryTokenFlowStore,
    PasswordCredential,
    PasswordPolicy,
    Pbkdf2PasswordHasher,
    ProtectionMode,
    ResolvedToken,
    TokenFlowService,
    VerifyEmailRefusal,
)
from udibo.oauth2.identity.events import (
    DeliveryFailedEvent,
    PasswordResetCompletedEvent,
    PasswordResetFailedEvent,
    PasswordResetRateLimitedEvent,
    SignInFailedEvent,
    SignInSucceededEvent,
)
from udibo.oauth2.secret import Secret

from ._identity_service import (
    MemoryUserStore,
    Sessions,
    TestUser,
    events_of,
    last_event,
    limiter,
    make_event_service,
    make_service,
    service_without_floor,
    tokens_for,
)

_DAY = timedelta(hours=24)


async def test_sign_up_rejects_a_non_string_password_with_no_policy() -> None:
    h = make_service()
    for password in [{}, {"a": 1}, 12345678901234, ["x"], True, None]:
        with pytest.raises(IdentityError) as caught:
            await h.service.sign_up(password=cast("str", password), profile={"email": "a@b.co"})
        assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD


async def test_reset_password_rejects_a_non_string_password_without_burning_the_token() -> None:
    h = make_service()
    await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    token = h.sent[0].msg.token.expose()
    with pytest.raises(IdentityError) as caught:
        await h.service.reset_password(token=token, password=cast("str", {}))
    assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
    assert await h.service.reset_password(token=token, password="goodpass1") is not None
    assert await h.service.sign_in(identifier="a@b.co", password="goodpass1") is not None


async def test_sign_up_applies_the_default_password_policy() -> None:
    h = make_service()
    for password in ["short", "a" * 257]:
        with pytest.raises(IdentityError) as caught:
            await h.service.sign_up(password=password, profile={"email": "a@b.co"})
        assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
    assert await h.service.sign_up(password="a" * 256, profile={"email": "a@b.co"})


async def test_reset_password_applies_the_default_policy_without_burning_the_token() -> None:
    h = make_service()
    await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    token = h.sent[0].msg.token.expose()
    for password in ["short", "a" * 257]:
        with pytest.raises(IdentityError) as caught:
            await h.service.reset_password(token=token, password=password)
        assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
    assert await h.service.reset_password(token=token, password="goodpass1") is not None
    assert await h.service.sign_in(identifier="a@b.co", password="goodpass1") is not None


async def test_sign_up_creates_a_user_and_sign_in_checks_the_password() -> None:
    h = make_service()
    user = await h.service.sign_up(
        password="hunter2hunter2", profile={"email": "a@b.co", "username": "alice"}
    )
    assert user.id
    found = await h.service.sign_in(identifier="a@b.co", password="hunter2hunter2")
    assert found is not None
    assert found.id == user.id
    found = await h.service.sign_in(identifier="alice", password="hunter2hunter2")
    assert found is not None
    assert found.id == user.id
    assert await h.service.sign_in(identifier="a@b.co", password="nope") is None
    assert await h.service.sign_in(identifier="ghost", password="hunter2hunter2") is None


async def test_sign_in_never_looks_up_or_resolves_an_empty_identifier() -> None:
    store = MemoryUserStore()
    looked: list[str] = []
    find = store.find_by_identifier

    async def recording_find(identifier: str, /) -> TestUser | None:
        looked.append(identifier)
        return await find(identifier)

    store.find_by_identifier = recording_find  # type: ignore[method-assign]
    resolved: list[str] = []

    async def resolve(identifier: str, password: str) -> None:
        resolved.append(identifier)

    identity = service_without_floor(users=store, resolve_unknown_identifier=resolve)
    await identity.sign_up(
        password="correct horse battery", profile={"username": "", "email": "e@example.com"}
    )
    store.username_to_id[""] = "u1"
    for identifier in ["", " \t\n"]:
        assert (
            await identity.sign_in(identifier=identifier, password="correct horse battery") is None
        )
    assert looked == []
    assert resolved == []


class _NoCredentialStore(MemoryUserStore):
    async def find_by_identifier(self, identifier: str, /) -> TestUser | None:
        return TestUser("u1", "sso@b.co") if identifier == "sso@b.co" else None

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        return None


class _CountingHasher(Pbkdf2PasswordHasher):
    def __init__(self) -> None:
        super().__init__(iterations=1_000)
        self.hashed = 0
        self.verified = 0

    async def hash(self, password: str, /) -> PasswordCredential:
        self.hashed += 1
        return await super().hash(password)

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        self.verified += 1
        return await super().verify(password, credential)


async def test_sign_in_spends_a_hash_when_the_user_has_no_stored_credential() -> None:
    passwords = _CountingHasher()
    service = service_without_floor(users=_NoCredentialStore(), passwords=passwords)
    assert await service.sign_in(identifier="sso@b.co", password="whatever12") is None
    assert passwords.hashed == 1


async def test_password_reset_is_enumeration_safe_and_rotates_credential_and_sessions() -> None:
    h = make_service()
    await h.service.sign_up(
        password="oldpassword1", profile={"email": "a@b.co", "username": "alice"}
    )
    await h.service.request_password_reset("nobody@b.co")
    assert h.sent == []
    await h.service.request_password_reset("a@b.co")
    assert len(h.sent) == 1
    assert h.sent[0].hook == "reset"
    token, url = h.sent[0].msg.token, h.sent[0].msg.url
    assert url == f"https://app.example/reset-password?token={token.expose()}"

    user_id = await h.service.reset_password(token=token.expose(), password="newpassword1")
    assert user_id is not None
    assert len(h.revoked) == 1
    assert await h.service.sign_in(identifier="a@b.co", password="oldpassword1") is None
    found = await h.service.sign_in(identifier="a@b.co", password="newpassword1")
    assert found is not None
    assert found.id == user_id
    assert await h.service.reset_password(token=token.expose(), password="again12345") is None


async def test_email_verification_delivers_a_link_and_marks_verified_on_consume() -> None:
    h = make_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    assert len(h.sent) == 1
    assert h.sent[0].hook == "verify"
    token, url = h.sent[0].msg.token, h.sent[0].msg.url
    assert url == f"https://app.example/verify-email?token={token.expose()}"

    result = await h.service.verify_email(token.expose(), session_user_id=user.id)
    assert result == EmailVerified(user.id, "a@b.co")
    assert user.id in h.verified
    again = await h.service.verify_email(token.expose(), session_user_id=user.id)
    assert again is VerifyEmailRefusal.INVALID
    garbage = await h.service.verify_email("garbage", session_user_id=user.id)
    assert garbage is VerifyEmailRefusal.INVALID


async def test_verify_email_passes_the_issued_address_so_a_swapped_address_stays_unverified() -> (
    None
):
    h = make_service()
    user = await h.service.sign_up(
        password="hunter2hunter2", profile={"email": "attacker@evil.example"}
    )
    await h.service.request_email_verification(user_id=user.id, email="attacker@evil.example")
    token = h.sent[0].msg.token
    h.store.change_email(user.id, "victim@corp.example")
    result = await h.service.verify_email(token.expose(), session_user_id=user.id)
    assert isinstance(result, EmailVerified)
    assert user.id not in h.verified


async def test_verify_email_reports_an_expired_token_distinctly() -> None:
    h = make_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    token = h.sent[0].msg.token
    h.clock.advance(_DAY + timedelta(seconds=1))
    result = await h.service.verify_email(token.expose(), session_user_id=user.id)
    assert result is VerifyEmailRefusal.EXPIRED


async def test_verify_email_asks_a_request_without_a_session_to_sign_in() -> None:
    h = make_service()
    owner = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_email_verification(user_id=owner.id, email="a@b.co")
    token = h.sent[0].msg.token
    for session_user_id in [None, ""]:
        result = await h.service.verify_email(token.expose(), session_user_id=session_user_id)
        assert result is VerifyEmailRefusal.SIGN_IN_REQUIRED
    assert h.verified == set(), "a click with no session must not vouch"
    result = await h.service.verify_email(token.expose(), session_user_id=owner.id)
    assert result == EmailVerified(owner.id, "a@b.co")
    assert owner.id in h.verified


async def test_verify_email_refuses_another_accounts_session_and_keeps_the_link() -> None:
    h = make_service()
    owner = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    other = await h.service.sign_up(password="hunter2hunter2", profile={"email": "other@b.co"})
    await h.service.request_email_verification(user_id=owner.id, email="a@b.co")
    token = h.sent[0].msg.token
    result = await h.service.verify_email(token.expose(), session_user_id=other.id)
    assert result is VerifyEmailRefusal.WRONG_ACCOUNT
    assert h.verified == set()
    result = await h.service.verify_email(token.expose(), session_user_id=owner.id)
    assert isinstance(result, EmailVerified)
    assert h.verified == {owner.id}


async def test_verify_email_reports_expired_spent_or_unknown_whatever_the_session() -> None:
    h = make_service()
    owner = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_email_verification(user_id=owner.id, email="a@b.co")
    spent = h.sent[0].msg.token.expose()
    assert isinstance(await h.service.verify_email(spent, session_user_id=owner.id), EmailVerified)
    await h.service.request_email_verification(user_id=owner.id, email="a@b.co")
    expiring = h.sent[1].msg.token.expose()
    for session_user_id in [None, "someone-else", owner.id]:
        refusal = await h.service.verify_email(spent, session_user_id=session_user_id)
        assert refusal is VerifyEmailRefusal.INVALID
        refusal = await h.service.verify_email("garbage", session_user_id=session_user_id)
        assert refusal is VerifyEmailRefusal.INVALID
    h.clock.advance(_DAY + timedelta(seconds=1))
    for session_user_id in [None, "someone-else"]:
        refusal = await h.service.verify_email(expiring, session_user_id=session_user_id)
        assert refusal is VerifyEmailRefusal.EXPIRED


async def test_invalidates_the_minted_token_and_stays_uniform_when_delivery_raises() -> None:
    store = MemoryUserStore()
    captured: list[str] = []

    def send(msg: DeliveryMessage) -> None:
        captured.append(msg.token.expose())
        raise RuntimeError("mailer down")

    service = service_without_floor(
        users=store, tokens=tokens_for(), delivery=DeliveryHooks(send_password_reset=send)
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_password_reset("a@b.co")
    assert captured
    assert await service.reset_password(token=captured[0], password="newpassword1") is None


class _FailFirstConsume(TokenFlowService):
    failed = False

    async def consume(self, purpose: str, token: str | Secret) -> ResolvedToken | None:
        if not self.failed:
            self.failed = True
            raise RuntimeError("store down")
        return await super().consume(purpose, token)


async def test_reports_invalidated_false_and_leaves_the_token_live_when_cleanup_fails() -> None:
    store = MemoryUserStore()
    tokens = _FailFirstConsume(store=MemoryTokenFlowStore())
    events: list[IdentityEvent] = []
    captured: list[str] = []

    def send(msg: DeliveryMessage) -> None:
        captured.append(msg.token.expose())
        raise RuntimeError("mailer down")

    service = service_without_floor(
        users=store,
        tokens=tokens,
        delivery=DeliveryHooks(send_password_reset=send),
        on_event=events.append,
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_password_reset("a@b.co")
    assert last_event(events, DeliveryFailedEvent) == DeliveryFailedEvent(
        hook="sendPasswordReset", invalidated=False, error="mailer down"
    )
    assert await service.reset_password(token=captured[0], password="newpassword1") is not None, (
        "invalidated=False means exactly this: an undelivered token stays live"
    )


async def test_verify_email_leaves_the_link_usable_when_mark_email_verified_raises() -> None:
    store = MemoryUserStore()
    fail_next = [True]
    marked: list[str] = []

    async def mark(user_id: str, email: str | None = None, /) -> None:
        if fail_next[0]:
            fail_next[0] = False
            raise RuntimeError("db write failed")
        marked.append(user_id)

    store.mark_email_verified = mark  # type: ignore[method-assign]
    captured: list[str] = []
    service = service_without_floor(
        users=store,
        tokens=tokens_for(),
        delivery=DeliveryHooks(
            send_email_verification=lambda msg: captured.append(msg.token.expose())
        ),
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_email_verification(user_id=user.id, email="a@b.co")
    with pytest.raises(RuntimeError, match="db write failed"):
        await service.verify_email(captured[0], session_user_id=user.id)
    result = await service.verify_email(captured[0], session_user_id=user.id)
    assert isinstance(result, EmailVerified)
    assert marked == [user.id]


class _FailingSessions(Sessions):
    async def revoke_all_by_user(self, user_id: str, /) -> int:
        raise RuntimeError("session store down")


async def test_reset_password_reports_failed_and_reraises_when_session_revocation_fails() -> None:
    h = make_event_service(sessions=_FailingSessions())
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await h.service.request_password_reset("a@b.co")
    with pytest.raises(RuntimeError, match="session store down"):
        await h.service.reset_password(token=h.minted.password_reset[0], password="newpassword1")
    assert events_of(h.events, PasswordResetCompletedEvent) == []
    assert last_event(h.events, PasswordResetFailedEvent).reason == "session_revocation_failed"
    found = await h.service.sign_in(identifier="a@b.co", password="newpassword1")
    assert found is not None
    assert found.id == user.id


async def test_reset_password_lets_one_of_two_concurrent_submissions_set_the_password() -> None:
    store = MemoryUserStore()
    writes = [0]
    reset_credential = store.reset_credential

    async def slow_reset(user_id: str, credential: PasswordCredential, /) -> int:
        writes[0] += 1
        if writes[0] == 1:
            await asyncio.sleep(0.05)
        return await reset_credential(user_id, credential)

    store.reset_credential = slow_reset  # type: ignore[method-assign]
    events: list[IdentityEvent] = []
    captured: list[str] = []
    service = service_without_floor(
        users=store,
        tokens=tokens_for(),
        delivery=DeliveryHooks(send_password_reset=lambda msg: captured.append(msg.token.expose())),
        on_event=events.append,
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_password_reset("a@b.co")
    passwords = ["firstpassword1", "secondpassword2"]
    results = await asyncio.gather(
        *(service.reset_password(token=captured[0], password=p) for p in passwords)
    )
    winners = [i for i, result in enumerate(results) if result is not None]
    assert len(winners) == 1
    winner = winners[0]
    assert results[winner] == user.id
    assert writes[0] == 1
    found = await service.sign_in(identifier="a@b.co", password=passwords[winner])
    assert found is not None
    assert found.id == user.id
    assert await service.sign_in(identifier="a@b.co", password=passwords[1 - winner]) is None
    assert len(events_of(events, PasswordResetCompletedEvent)) == 1


async def test_enforces_the_password_policy_on_sign_up_and_reset() -> None:
    captured: list[str] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=tokens_for(),
        password_policy=PasswordPolicy(min_length=10),
        delivery=DeliveryHooks(send_password_reset=lambda msg: captured.append(msg.token.expose())),
    )
    with pytest.raises(IdentityError) as caught:
        await service.sign_up(password="short", profile={"email": "a@b.co"})
    assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
    user = await service.sign_up(password="longenough1", profile={"email": "a@b.co"})
    assert user.id
    await service.request_password_reset("a@b.co")
    with pytest.raises(IdentityError) as caught:
        await service.reset_password(token=captured[0], password="short")
    assert caught.value.code is IdentityErrorCode.WEAK_PASSWORD
    assert await service.reset_password(token=captured[0], password="newlongpass1") is not None


async def test_bounds_the_mail_flows_per_address_without_alimiter() -> None:
    h = make_service()
    await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    for _ in range(10):
        await h.service.request_password_reset("a@b.co")
    with pytest.raises(IdentityError) as caught:
        await h.service.request_password_reset("A@B.co")
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED
    assert len([m for m in h.sent if m.hook == "reset"]) == 10
    await h.service.request_password_reset("other@b.co")


async def _rate_limited(call: Awaitable[object]) -> IdentityError:
    with pytest.raises(IdentityError) as caught:
        await call
    assert caught.value.code is IdentityErrorCode.RATE_LIMITED
    return caught.value


async def test_bounds_email_verification_per_user_without_alimiter() -> None:
    h = make_service()
    user = await h.service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    for _ in range(10):
        await h.service.request_email_verification(user_id=user.id, email="a@b.co")
    await _rate_limited(h.service.request_email_verification(user_id=user.id, email="a@b.co"))
    assert len([m for m in h.sent if m.hook == "verify"]) == 10


async def test_throttles_sign_in_per_identifier_with_retry_after() -> None:
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=limiter(3))
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    for _ in range(3):
        assert await service.sign_in(identifier="a@b.co", password="wrong") is None
    error = await _rate_limited(service.sign_in(identifier="a@b.co", password="wrong"))
    assert isinstance(error.retry_after, timedelta)
    assert await service.sign_in(identifier="other@b.co", password="x") is None


async def test_shares_one_sign_in_window_across_letter_casings() -> None:
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=limiter(3))
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    for identifier in ["a@b.co", "A@b.co", "a@B.CO"]:
        assert await service.sign_in(identifier=identifier, password="wrong") is None
    await _rate_limited(service.sign_in(identifier=" A@B.CO ", password="wrong"))
    await service.reset_sign_in_throttle("A@B.co")
    assert await service.sign_in(identifier="a@b.co", password="wrong") is None


def _digits(identifier: str) -> str:
    return re.sub(r"[^\d+]", "", identifier)


def _same(identifier: str) -> str:
    return identifier


def _lower_emails(identifier: str) -> str:
    return identifier.lower() if "@" in identifier else identifier


async def test_throttles_and_resets_on_the_normalized_identifier() -> None:
    service = service_without_floor(
        users=MemoryUserStore(),
        normalize_identifier=_digits,
        rate_limiter=limiter(3),
    )
    for identifier in ["+1 555 010 0000", "+1-555-010-0000", "+15550100000"]:
        assert await service.sign_in(identifier=identifier, password="wrong") is None
    await _rate_limited(service.sign_in(identifier="+1 (555) 010-0000", password="x"))
    await service.reset_sign_in_throttle("+1 (555) 010 0000")
    assert await service.sign_in(identifier="+15550100000", password="wrong") is None


async def test_keeps_a_case_preserving_normalizers_identifiers_in_separate_windows() -> None:
    service = service_without_floor(
        users=MemoryUserStore(),
        normalize_identifier=_same,
        rate_limiter=limiter(3),
    )
    await service.sign_up(password="attacker-pass", profile={"username": "Bob"})
    await service.sign_up(password="victim-pass-1", profile={"username": "bob"})
    for _ in range(2):
        assert await service.sign_in(identifier="bob", password="guess") is None
    assert await service.sign_in(identifier="Bob", password="attacker-pass") is not None
    assert await service.sign_in(identifier="bob", password="guess") is None
    await _rate_limited(service.sign_in(identifier="bob", password="guess"))


async def test_looks_up_reports_and_signs_in_on_the_normalized_identifier() -> None:
    store = MemoryUserStore()
    looked: list[str] = []
    find = store.find_by_identifier

    async def recording_find(identifier: str, /) -> TestUser | None:
        looked.append(identifier)
        return await find(identifier)

    store.find_by_identifier = recording_find  # type: ignore[method-assign]
    events: list[IdentityEvent] = []
    service = service_without_floor(
        users=store,
        normalize_identifier=_lower_emails,
        rate_limiter=limiter(2),
        on_event=events.append,
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    assert await service.sign_in(identifier=" A@B.CO ", password="wrong") is None
    assert looked == ["a@b.co"]
    assert last_event(events, SignInFailedEvent).identifier == "a@b.co"
    assert await service.sign_in(identifier="A@b.Co", password="hunter2hunter2") is not None
    assert last_event(events, SignInSucceededEvent).identifier == "a@b.co"


async def test_throttles_an_unknown_identifier_identically() -> None:
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=limiter(2))
    for _ in range(2):
        assert await service.sign_in(identifier="ghost@b.co", password="x") is None
    await _rate_limited(service.sign_in(identifier="ghost@b.co", password="x"))


async def test_resets_the_sign_in_throttle_on_success() -> None:
    service = service_without_floor(users=MemoryUserStore(), rate_limiter=limiter(2))
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    assert await service.sign_in(identifier="a@b.co", password="wrong") is None
    assert await service.sign_in(identifier="a@b.co", password="hunter2hunter2") is not None
    assert await service.sign_in(identifier="a@b.co", password="wrong") is None
    assert await service.sign_in(identifier="a@b.co", password="wrong") is None


def _mail_service(
    limit: int, hook: str, **options: Any
) -> tuple[IdentityService[TestUser], list[DeliveryMessage]]:
    sent: list[DeliveryMessage] = []
    service = service_without_floor(
        users=MemoryUserStore(),
        tokens=tokens_for(),
        delivery=DeliveryHooks(**{hook: cast("Any", sent.append)}),
        rate_limiter=limiter(limit),
        **options,
    )
    return service, sent


async def test_throttles_request_password_reset_per_email_known_and_unknown() -> None:
    service, sent = _mail_service(2, "send_password_reset")
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_password_reset("a@b.co")
    await service.request_password_reset("a@b.co")
    assert len(sent) == 2
    error = await _rate_limited(service.request_password_reset("a@b.co"))
    assert isinstance(error.retry_after, timedelta)
    assert len(sent) == 2
    await service.request_password_reset("ghost@b.co")
    await service.request_password_reset("ghost@b.co")
    await _rate_limited(service.request_password_reset("ghost@b.co"))
    assert len(sent) == 2


async def test_throttles_request_email_verification_per_user() -> None:
    service, sent = _mail_service(1, "send_email_verification")
    alice = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    bob = await service.sign_up(password="hunter2hunter2", profile={"email": "b@b.co"})
    await service.request_email_verification(user_id=alice.id, email="a@b.co")
    await _rate_limited(service.request_email_verification(user_id=alice.id, email="a@b.co"))
    assert len(sent) == 1
    await service.request_email_verification(user_id=bob.id, email="b@b.co")
    assert len(sent) == 2


async def test_case_folds_the_password_reset_throttle_key() -> None:
    service, sent = _mail_service(2, "send_password_reset")
    await service.request_password_reset("ghost@b.co")
    await service.request_password_reset("Ghost@B.Co")
    await _rate_limited(service.request_password_reset("GHOST@B.CO"))
    assert sent == []


async def test_throttles_request_account_unlock_per_user() -> None:
    service, sent = _mail_service(1, "send_account_unlock")
    alice = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_account_unlock(user_id=alice.id, email="a@b.co")
    await _rate_limited(service.request_account_unlock(user_id=alice.id, email="a@b.co"))
    assert len(sent) == 1


async def test_log_only_mode_sends_the_email_and_never_raises_on_the_mail_throttle() -> None:
    events: list[IdentityEvent] = []
    service, sent = _mail_service(
        1,
        "send_password_reset",
        protection_mode=ProtectionMode.LOG_ONLY,
        on_event=events.append,
    )
    await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    await service.request_password_reset("a@b.co")
    await service.request_password_reset("a@b.co")
    assert len(sent) == 2
    limited = last_event(events, PasswordResetRateLimitedEvent)
    assert limited.email == "a@b.co"
    assert limited.enforced is False


@pytest.mark.parametrize(
    ("attribute", "hook"),
    [
        ("send_password_reset", "sendPasswordReset"),
        ("send_email_verification", "sendEmailVerification"),
        ("send_account_unlock", "sendAccountUnlock"),
        ("send_sign_in_link", "sendSignInLink"),
    ],
)
async def test_a_failed_link_delivery_names_the_typescript_hook(attribute: str, hook: str) -> None:
    store = MemoryUserStore()
    events: list[IdentityEvent] = []

    def send(_msg: DeliveryMessage) -> None:
        raise RuntimeError("mailer down")

    service = service_without_floor(
        users=store,
        tokens=tokens_for(),
        delivery=DeliveryHooks(**cast("dict[str, Any]", {attribute: send})),
        on_event=events.append,
    )
    user = await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})
    requests = {
        "send_password_reset": lambda: service.request_password_reset("a@b.co"),
        "send_email_verification": lambda: service.request_email_verification(
            user_id=user.id, email="a@b.co"
        ),
        "send_account_unlock": lambda: service.request_account_unlock(
            user_id=user.id, email="a@b.co"
        ),
        "send_sign_in_link": lambda: service.request_sign_in_link("a@b.co"),
    }
    await requests[attribute]()
    assert last_event(events, DeliveryFailedEvent) == DeliveryFailedEvent(
        hook=cast("Any", hook), invalidated=True, error="mailer down"
    )

"""IdentityService when one step of a flow fails: what committed, what was reported."""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta

import pytest

from udibo.oauth2.identity import (
    CodeDeliveryMessage,
    DefaultAccountLockout,
    DefaultRateLimiter,
    DeliveryHooks,
    DeliveryMessage,
    EmailVerified,
    IdentityEvent,
    IdentityOtpOptions,
    IdentityRateLimiters,
    IdentityService,
    LockoutFailureResult,
    LockoutStatus,
    MemoryLockoutStore,
    MemoryOtpStore,
    MemoryRateLimitStore,
    MemoryTokenFlowStore,
    PasswordCredential,
    Pbkdf2PasswordHasher,
    RateLimitResult,
    ReplaceCredentialBinding,
    SignInCodeVerified,
    SignInLinkConsumed,
    SignInLinkRefusal,
    TokenFlowService,
    TokenPurpose,
)
from udibo.oauth2.identity.events import (
    EmailVerificationCompletedEvent,
    PasswordResetCompletedEvent,
    PasswordResetFailedEvent,
)

EMAIL = "a@b.co"
OLD_PASSWORD = "hunter2hunter2"
NEW_PASSWORD = "newpassword1"


@dataclass
class User:
    id: str
    email: str


class Faults:
    def __init__(self) -> None:
        self.active: set[str] = set()

    def check(self, fault: str) -> None:
        if fault in self.active:
            raise RuntimeError(f"{fault} failed")


class _Store:
    def __init__(self, faults: Faults, sessions: dict[str, str], calls: list[str]) -> None:
        self.faults = faults
        self.sessions = sessions
        self.calls = calls
        self.users: dict[str, User] = {}
        self.credentials: dict[str, PasswordCredential] = {}
        self.legacy: dict[str, str] = {}
        self.verified: set[str] = set()

    def revoke_all(self, user_id: str) -> int:
        owned = [sid for sid, owner in self.sessions.items() if owner == user_id]
        for sid in owned:
            del self.sessions[sid]
        return len(owned)

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> User:
        user = User(f"u{len(self.users) + 1}", str(profile["email"]))
        self.users[user.id] = user
        self.credentials[user.id] = credential
        return user

    async def find_by_identifier(self, identifier: str, /) -> User | None:
        return await self.find_by_email(identifier)

    async def find_by_email(self, email: str, /) -> User | None:
        return next((u for u in self.users.values() if u.email == email), None)

    async def email_of(self, user: User, /) -> str | None:
        return user.email

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        return self.credentials.get(user_id)

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        return False

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        self.calls.append("set_credential")
        self.faults.check("set_credential")
        self.credentials[user_id] = credential

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        self.faults.check("mark_email_verified")
        self.verified.add(user_id)

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        return self.legacy.get(user_id)

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        self.calls.append("clear_legacy_credential")
        self.faults.check("clear_legacy_credential")
        self.legacy.pop(user_id, None)

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        self.calls.append("reset_credential")
        self.faults.check("reset_credential")
        self.credentials[user_id] = credential
        self.legacy.pop(user_id, None)
        return self.revoke_all(user_id)


class _Tokens(MemoryTokenFlowStore):
    def __init__(self, faults: Faults) -> None:
        super().__init__()
        self.faults = faults

    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        record = await self.get(token_hash)
        if record is not None and record.purpose == TokenPurpose.EMAIL_VERIFICATION:
            self.faults.check("consume_verification")
        return await super().mark_consumed(token_hash, consumed_at)

    async def delete_by_subject(self, purpose: str, subject: str, /) -> None:
        if purpose == TokenPurpose.SIGN_IN:
            self.faults.check("void_sign_in_links")
        await super().delete_by_subject(purpose, subject)


class _Otp(MemoryOtpStore):
    def __init__(self, faults: Faults) -> None:
        super().__init__()
        self.faults = faults

    async def invalidate(self, email: str, purpose: str, /) -> None:
        self.faults.check("void_sign_in_code")
        await super().invalidate(email, purpose)


class _Hasher(Pbkdf2PasswordHasher):
    def __init__(self, faults: Faults) -> None:
        super().__init__(iterations=1_000)
        self.faults = faults

    async def hash(self, password: str, /) -> PasswordCredential:
        self.faults.check("hash")
        return await super().hash(password)


class _Sessions:
    def __init__(self, store: _Store) -> None:
        self.store = store

    async def revoke_all_by_user(self, user_id: str, /) -> int:
        self.store.calls.append("revoke_all_by_user")
        self.store.faults.check("revoke_all_by_user")
        return self.store.revoke_all(user_id)

    async def revoke_others(self, user_id: str, keep_session_id: str, /) -> int:
        return 0


class _Lockout:
    def __init__(self, faults: Faults) -> None:
        self.faults = faults
        self.inner = DefaultAccountLockout(store=MemoryLockoutStore())

    async def status(self, user_id: str, /) -> LockoutStatus:
        return await self.inner.status(user_id)

    async def reserve_attempt(self, user_id: str, /) -> LockoutFailureResult:
        return await self.inner.reserve_attempt(user_id)

    async def release_attempt(self, user_id: str, /) -> bool:
        return await self.inner.release_attempt(user_id)

    async def reset(self, user_id: str, /) -> None:
        self.faults.check("lockout_reset")
        await self.inner.reset(user_id)


class _CodeLimiter:
    def __init__(self, faults: Faults) -> None:
        self.faults = faults
        self.inner = DefaultRateLimiter(
            limit=50, window=timedelta(minutes=1), store=MemoryRateLimitStore()
        )

    async def check(self, key: str, /) -> RateLimitResult:
        return await self.inner.check(key)

    async def reset(self, key: str, /) -> None:
        self.faults.check("sign_in_code_throttle_reset")
        await self.inner.reset(key)


class Harness:
    def __init__(self, *, without_sessions: bool = False) -> None:
        self.faults = Faults()
        self.sessions: dict[str, str] = {}
        self.calls: list[str] = []
        self.store = _Store(self.faults, self.sessions, self.calls)
        self.events: list[IdentityEvent] = []
        self.resets: list[DeliveryMessage] = []
        self.verifications: list[DeliveryMessage] = []
        self.links: list[DeliveryMessage] = []
        self.codes: list[CodeDeliveryMessage] = []
        self.service = IdentityService[User](
            failed_sign_in_floor=timedelta(0),
            users=self.store,
            tokens=TokenFlowService(store=_Tokens(self.faults)),
            otp=IdentityOtpOptions(store=_Otp(self.faults)),
            passwords=_Hasher(self.faults),
            sessions=None if without_sessions else _Sessions(self.store),
            lockout=_Lockout(self.faults),
            rate_limiters=IdentityRateLimiters(sign_in_code=_CodeLimiter(self.faults)),
            delivery=DeliveryHooks(
                send_password_reset=self.resets.append,
                send_email_verification=self.verifications.append,
                send_sign_in_link=self.links.append,
                send_sign_in_code=self.codes.append,
            ),
            on_event=self.events.append,
        )

    async def sign_up(self) -> User:
        user = await self.service.sign_up(password=OLD_PASSWORD, profile={"email": EMAIL})
        self.store.legacy[user.id] = "$imported$hash"
        self.sessions.update({"s1": user.id, "s2": user.id, "other": "someone-else"})
        return user

    async def reset_link(self) -> str:
        await self.service.request_password_reset(EMAIL)
        return self.resets[-1].token.expose()

    async def signs_in_with(self, password: str) -> bool:
        return await self.service.sign_in(identifier=EMAIL, password=password) is not None

    def sessions_of(self, user_id: str) -> list[str]:
        return [sid for sid, owner in self.sessions.items() if owner == user_id]

    def failed(self) -> list[PasswordResetFailedEvent]:
        return [e for e in self.events if isinstance(e, PasswordResetFailedEvent)]

    def completed(self) -> list[PasswordResetCompletedEvent]:
        return [e for e in self.events if isinstance(e, PasswordResetCompletedEvent)]


def _errors(caplog: pytest.LogCaptureFixture) -> int:
    return len([r for r in caplog.records if r.levelno >= logging.ERROR])


# Password reset partial failures


async def test_still_voids_the_pending_code_when_voiding_links_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_sign_in_link(EMAIL)
    await h.service.request_sign_in_code(EMAIL)
    token = await h.reset_link()
    h.faults.active.add("void_sign_in_links")
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await h.service.reset_password(token=token, password=NEW_PASSWORD) == user.id
    code = h.codes[0].code.expose()
    assert await h.service.verify_sign_in_code(email=EMAIL, code=code) is None
    assert await h.service.consume_sign_in_link(h.links[0].token.expose()) == (
        SignInLinkConsumed(user.id, EMAIL)
    ), "the link outlives the reset until it expires"
    assert h.sessions_of(user.id) == []
    assert _errors(caplog) == 1


async def test_still_voids_pending_links_when_voiding_the_code_fails(
    caplog: pytest.LogCaptureFixture,
) -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_sign_in_link(EMAIL)
    await h.service.request_sign_in_code(EMAIL)
    token = await h.reset_link()
    h.faults.active.add("void_sign_in_code")
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await h.service.reset_password(token=token, password=NEW_PASSWORD) == user.id
    link = await h.service.consume_sign_in_link(h.links[0].token.expose())
    assert link is SignInLinkRefusal.INVALID
    code = h.codes[0].code.expose()
    assert await h.service.verify_sign_in_code(email=EMAIL, code=code) == (
        SignInCodeVerified(user.id)
    ), "the code outlives the reset until it expires"
    assert _errors(caplog) == 1


# Password reset with an atomic reset_credential store


async def test_resets_in_the_store_call_then_asks_the_sessions_service_too() -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_sign_in_link(EMAIL)
    token = await h.reset_link()
    assert await h.service.reset_password(token=token, password=NEW_PASSWORD) == user.id
    assert h.calls == ["reset_credential", "revoke_all_by_user"]
    assert h.sessions_of(user.id) == []
    assert h.sessions_of("someone-else") == ["other"]
    assert user.id not in h.store.legacy
    assert h.completed() == [PasswordResetCompletedEvent(user_id=user.id, sessions_revoked=2)]
    assert await h.signs_in_with(NEW_PASSWORD)
    link = await h.service.consume_sign_in_link(h.links[0].token.expose())
    assert link is SignInLinkRefusal.INVALID, "the atomic path still voids pending links"


async def test_still_reports_a_lockout_reset_failure_after_the_store_call() -> None:
    h = Harness()
    user = await h.sign_up()
    token = await h.reset_link()
    h.faults.active.add("lockout_reset")
    with pytest.raises(RuntimeError, match="lockout_reset failed"):
        await h.service.reset_password(token=token, password=NEW_PASSWORD)
    assert h.failed() == [PasswordResetFailedEvent(reason="lockout_reset_failed", user_id=user.id)]
    assert h.sessions_of(user.id) == []


async def test_leaves_everything_untouched_when_the_store_call_fails() -> None:
    h = Harness()
    user = await h.sign_up()
    token = await h.reset_link()
    h.faults.active.add("reset_credential")
    with pytest.raises(RuntimeError, match="reset_credential failed"):
        await h.service.reset_password(token=token, password=NEW_PASSWORD)
    assert h.calls == ["reset_credential"]
    assert h.failed() == [
        PasswordResetFailedEvent(reason="credential_write_failed", user_id=user.id)
    ]
    assert h.completed() == []
    assert h.sessions_of(user.id) == ["s1", "s2"]
    assert h.store.legacy[user.id] == "$imported$hash"
    assert await h.signs_in_with(OLD_PASSWORD)


async def test_reports_a_hash_failure_before_the_store_call_as_credential_write_failed() -> None:
    h = Harness()
    user = await h.sign_up()
    token = await h.reset_link()
    h.faults.active.add("hash")
    with pytest.raises(RuntimeError, match="hash failed"):
        await h.service.reset_password(token=token, password=NEW_PASSWORD)
    assert h.calls == []
    assert [e.reason for e in h.failed()] == ["credential_write_failed"]
    assert h.sessions_of(user.id) == ["s1", "s2"]


async def test_reports_session_revocation_failed_after_the_store_committed() -> None:
    h = Harness()
    user = await h.sign_up()
    token = await h.reset_link()
    h.faults.active.add("revoke_all_by_user")
    with pytest.raises(RuntimeError, match="revoke_all_by_user failed"):
        await h.service.reset_password(token=token, password=NEW_PASSWORD)
    assert h.calls == ["reset_credential", "revoke_all_by_user"]
    assert h.failed() == [
        PasswordResetFailedEvent(reason="session_revocation_failed", user_id=user.id)
    ]
    assert h.completed() == []
    assert h.sessions_of(user.id) == [], "the store's own revocation committed"
    assert await h.signs_in_with(NEW_PASSWORD)


async def test_revokes_through_the_store_alone_without_a_sessions_service() -> None:
    h = Harness(without_sessions=True)
    user = await h.sign_up()
    token = await h.reset_link()
    assert await h.service.reset_password(token=token, password=NEW_PASSWORD) == user.id
    assert h.calls == ["reset_credential"]
    assert h.sessions_of(user.id) == []
    assert h.completed() == [PasswordResetCompletedEvent(user_id=user.id, sessions_revoked=2)]


# Email verification partial failures


async def test_leaves_the_link_unspent_when_marking_verified_fails() -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_email_verification(user_id=user.id, email=EMAIL)
    token = h.verifications[0].token.expose()
    h.faults.active.add("mark_email_verified")
    with pytest.raises(RuntimeError, match="mark_email_verified failed"):
        await h.service.verify_email(token, session_user_id=user.id)
    h.faults.active.discard("mark_email_verified")
    assert user.id not in h.store.verified
    assert isinstance(await h.service.verify_email(token, session_user_id=user.id), EmailVerified)


async def test_keeps_the_email_verified_and_the_link_redeemable_when_consuming_fails() -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_email_verification(user_id=user.id, email=EMAIL)
    token = h.verifications[0].token.expose()
    h.faults.active.add("consume_verification")
    with pytest.raises(RuntimeError, match="consume_verification failed"):
        await h.service.verify_email(token, session_user_id=user.id)
    h.faults.active.discard("consume_verification")
    assert user.id in h.store.verified
    assert not any(isinstance(e, EmailVerificationCompletedEvent) for e in h.events)
    assert await h.service.verify_email(token, session_user_id=user.id) == EmailVerified(
        user.id, EMAIL
    )


# Passwordless sign-in partial failures


async def test_signs_the_user_in_when_the_throttle_reset_fails_after_the_code_is_spent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_sign_in_code(EMAIL)
    h.faults.active.add("sign_in_code_throttle_reset")
    code = h.codes[0].code.expose()
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await h.service.verify_sign_in_code(email=EMAIL, code=code) == (
            SignInCodeVerified(user.id)
        )
    assert _errors(caplog) == 1


async def test_leaves_a_spent_link_spent_when_the_app_fails_to_start_the_session() -> None:
    h = Harness()
    user = await h.sign_up()
    await h.service.request_sign_in_link(EMAIL)
    consumed = await h.service.consume_sign_in_link(h.links[0].token.expose())
    assert isinstance(consumed, SignInLinkConsumed)
    assert consumed.user_id == user.id
    again = await h.service.consume_sign_in_link(h.links[0].token.expose())
    assert again is SignInLinkRefusal.INVALID, "a failure after success needs a fresh link"
    await h.service.request_sign_in_link(EMAIL)
    assert await h.service.consume_sign_in_link(h.links[1].token.expose()) == (
        SignInLinkConsumed(user.id, EMAIL)
    )

"""Shared fixtures for the IdentityService tests: a memory user store and service builders."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from udibo.oauth2.identity import (
    DefaultRateLimiter,
    DeliveryHooks,
    DeliveryMessage,
    IdentityEvent,
    IdentityService,
    IdentityTtl,
    LockoutFailureResult,
    LockoutStatus,
    MemoryRateLimitStore,
    MemoryTokenFlowStore,
    PasswordCredential,
    Pbkdf2PasswordHasher,
    ReplaceCredentialBinding,
    RevocableSessionService,
    TokenFlowService,
)
from udibo.oauth2.testing import ManualClock

NOW = datetime(2026, 1, 1, tzinfo=UTC)

FAST_HASHER = Pbkdf2PasswordHasher(iterations=1_000)
"""A cheap hasher, so the tests do not spend 600,000 iterations a password."""

E = TypeVar("E")


@dataclass
class TestUser:
    """A user record the memory store keeps."""

    __test__ = False

    id: str
    email: str | None = None
    username: str | None = None


class MemoryUserStore:
    """An IdentityUserStore over dictionaries, like the TypeScript tests' ``makeStore``."""

    def __init__(self) -> None:
        self.by_id: dict[str, TestUser] = {}
        self.email_to_id: dict[str, str] = {}
        self.username_to_id: dict[str, str] = {}
        self.creds: dict[str, PasswordCredential] = {}
        self.legacy: dict[str, str] = {}
        self.verified: set[str] = set()
        self._seq = 0

    async def create(
        self, profile: Mapping[str, object], credential: PasswordCredential, /
    ) -> TestUser:
        self._seq += 1
        user_id = f"u{self._seq}"
        email = profile.get("email")
        username = profile.get("username")
        user = TestUser(
            user_id,
            email if isinstance(email, str) else None,
            username if isinstance(username, str) else None,
        )
        self.by_id[user_id] = user
        if user.email:
            self.email_to_id[user.email] = user_id
        if user.username:
            self.username_to_id[user.username] = user_id
        self.creds[user_id] = credential
        return user

    async def find_by_identifier(self, identifier: str, /) -> TestUser | None:
        user_id = self.email_to_id.get(identifier) or self.username_to_id.get(identifier)
        return None if user_id is None else self.by_id.get(user_id)

    async def find_by_email(self, email: str, /) -> TestUser | None:
        user_id = self.email_to_id.get(email)
        return None if user_id is None else self.by_id.get(user_id)

    async def email_of(self, user: TestUser, /) -> str | None:
        stored = self.by_id.get(user.id)
        return None if stored is None else stored.email

    async def get_credential(self, user_id: str, /) -> PasswordCredential | None:
        return self.creds.get(user_id)

    async def set_credential(self, user_id: str, credential: PasswordCredential, /) -> None:
        self.creds[user_id] = credential

    async def reset_credential(self, user_id: str, credential: PasswordCredential, /) -> int:
        self.creds[user_id] = credential
        self.legacy.pop(user_id, None)
        return 0

    async def replace_credential(
        self,
        user_id: str,
        expected: PasswordCredential | None,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding | None = None,
        /,
    ) -> bool:
        if self.creds.get(user_id) is not expected:
            return False
        if (
            binding is not None
            and binding.legacy_credential is not None
            and self.legacy.get(user_id) != binding.legacy_credential
        ):
            return False
        self.creds[user_id] = credential
        return True

    async def mark_email_verified(self, user_id: str, email: str | None = None, /) -> None:
        user = self.by_id.get(user_id)
        if user is None:
            return
        if email is not None and user.email != email:
            return
        self.verified.add(user_id)

    async def get_legacy_credential(self, user_id: str, /) -> str | None:
        return self.legacy.get(user_id)

    async def clear_legacy_credential(self, user_id: str, /) -> None:
        self.legacy.pop(user_id, None)

    def import_user(self, email: str, phc: str) -> str:
        """Add a user with only an imported password hash; return its id."""
        self._seq += 1
        user_id = f"u{self._seq}"
        self.by_id[user_id] = TestUser(user_id, email)
        self.email_to_id[email] = user_id
        self.legacy[user_id] = phc
        return user_id

    def change_email(self, user_id: str, email: str) -> None:
        user = self.by_id[user_id]
        if user.email:
            self.email_to_id.pop(user.email, None)
        user.email = email
        self.email_to_id[email] = user_id


class Sessions:
    """A RevocableSessionService that records whose sessions were revoked."""

    def __init__(self, revoked: int = 1) -> None:
        self.revoked: list[str] = []
        self._count = revoked

    async def revoke_all_by_user(self, user_id: str, /) -> int:
        self.revoked.append(user_id)
        return self._count

    async def revoke_others(self, user_id: str, keep_session_id: str, /) -> int:
        return 0


def service_without_floor(**options: Any) -> IdentityService[TestUser]:
    """An IdentityService with no failed sign-in floor and the fast hasher by default."""
    options.setdefault("failed_sign_in_floor", timedelta(0))
    options.setdefault("passwords", FAST_HASHER)
    return IdentityService[TestUser](**options)


def tokens_for(clock: ManualClock | None = None) -> TokenFlowService:
    """A TokenFlowService over a memory store."""
    if clock is None:
        return TokenFlowService(store=MemoryTokenFlowStore())
    return TokenFlowService(store=MemoryTokenFlowStore(), clock=clock)


def events_of(events: list[IdentityEvent], kind: type[E]) -> list[E]:
    """The events of one class, in order."""
    return [event for event in events if isinstance(event, kind)]


def last_event(events: list[IdentityEvent], kind: type[E]) -> E:
    """The last event of one class; fails the test when there is none."""
    found = events_of(events, kind)
    assert found, f"expected a {kind.__name__}"
    return found[-1]


@dataclass
class Sent:
    """One mailed message and the hook that sent it."""

    hook: str
    msg: DeliveryMessage


@dataclass
class Harness:
    """What :func:`make_service` builds."""

    service: IdentityService[TestUser]
    store: MemoryUserStore
    sessions: Sessions
    clock: ManualClock
    sent: list[Sent] = field(default_factory=list[Sent])

    @property
    def verified(self) -> set[str]:
        return self.store.verified

    @property
    def revoked(self) -> list[str]:
        return self.sessions.revoked


def _recorder(sent: list[Sent], hook: str) -> Callable[[DeliveryMessage], None]:
    def record(msg: DeliveryMessage) -> None:
        sent.append(Sent(hook, msg))

    return record


def make_service(clock: ManualClock | None = None, **options: Any) -> Harness:
    """Mirror of the TypeScript ``makeService``: reset and verification mail, a base URL."""
    clock = ManualClock(NOW) if clock is None else clock
    store = MemoryUserStore()
    sessions = Sessions()
    sent: list[Sent] = []
    service = service_without_floor(
        users=store,
        tokens=tokens_for(clock),
        sessions=sessions,
        delivery=DeliveryHooks(
            send_password_reset=_recorder(sent, "reset"),
            send_email_verification=_recorder(sent, "verify"),
        ),
        base_url="https://app.example",
        clock=clock,
        **options,
    )
    return Harness(service, store, sessions, clock, sent)


@dataclass
class Minted:
    """Tokens the event harness's delivery hooks received."""

    password_reset: list[str] = field(default_factory=list[str])
    email_verification: list[str] = field(default_factory=list[str])
    account_unlock: list[str] = field(default_factory=list[str])
    sign_in_link: list[str] = field(default_factory=list[str])


@dataclass
class EventHarness:
    """What :func:`make_event_service` builds."""

    service: IdentityService[TestUser]
    store: MemoryUserStore
    events: list[IdentityEvent]
    minted: Minted
    clock: ManualClock

    @property
    def verified(self) -> set[str]:
        return self.store.verified


def make_event_service(
    *,
    on_event: Callable[[IdentityEvent], Awaitable[None] | None] | None = None,
    ttl: IdentityTtl | None = None,
    sessions: RevocableSessionService | None = None,
    clock: ManualClock | None = None,
    **options: Any,
) -> EventHarness:
    """Mirror of the TypeScript ``makeEventService``: every link hook records its token."""
    clock = ManualClock(NOW) if clock is None else clock
    store = MemoryUserStore()
    events: list[IdentityEvent] = []
    minted = Minted()

    def keep(target: list[str]) -> Callable[[DeliveryMessage], None]:
        def record(msg: DeliveryMessage) -> None:
            target.append(msg.token.expose())

        return record

    service = service_without_floor(
        users=store,
        tokens=tokens_for(clock),
        sessions=Sessions() if sessions is None else sessions,
        ttl=ttl,
        delivery=DeliveryHooks(
            send_password_reset=keep(minted.password_reset),
            send_email_verification=keep(minted.email_verification),
            send_account_unlock=keep(minted.account_unlock),
            send_sign_in_link=keep(minted.sign_in_link),
        ),
        on_event=events.append if on_event is None else on_event,
        clock=clock,
        **options,
    )
    return EventHarness(service, store, events, minted, clock)


def limiter(limit: int, clock: ManualClock | None = None) -> DefaultRateLimiter:
    """A memory limiter of ``limit`` requests a minute."""
    return DefaultRateLimiter(
        limit=limit,
        window=timedelta(minutes=1),
        store=MemoryRateLimitStore(),
        clock=ManualClock(NOW) if clock is None else clock,
    )


async def wait_until(predicate: Callable[[], bool], *, turns: int = 10_000) -> None:
    """Yield to the event loop until ``predicate`` holds; fail the test if it never does."""
    for _ in range(turns):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition never held")


class CountingLockout:
    """Counts reserved attempts per user; release and reset uncount one."""

    def __init__(self) -> None:
        self.failures: list[str] = []

    def _uncount(self, user_id: str) -> bool:
        for index in range(len(self.failures) - 1, -1, -1):
            if self.failures[index] == user_id:
                del self.failures[index]
                return True
        return False

    async def status(self, user_id: str, /) -> LockoutStatus:
        return LockoutStatus(locked=False, failures=0)

    async def reserve_attempt(self, user_id: str, /) -> LockoutFailureResult:
        self.failures.append(user_id)
        return LockoutFailureResult(failures=1, locked=False, just_locked=False)

    async def release_attempt(self, user_id: str, /) -> bool:
        return self._uncount(user_id)

    async def reset(self, user_id: str, /) -> None:
        self._uncount(user_id)


async def sign_up_alice(service: IdentityService[TestUser]) -> TestUser:
    return await service.sign_up(password="hunter2hunter2", profile={"email": "a@b.co"})

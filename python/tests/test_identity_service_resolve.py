"""IdentityService resolve_unknown_identifier: just-in-time accounts, bound to the identifier."""

from __future__ import annotations

import logging
import types
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2.identity import (
    IdentityError,
    IdentityEvent,
    IdentityService,
    PasswordHasher,
    ProtectionMode,
)
from udibo.oauth2.identity import service as service_module
from udibo.oauth2.identity.events import (
    SignInFailedEvent,
    SignInLockedEvent,
    SignInSucceededEvent,
)

from ._identity_service import (
    FAST_HASHER,
    MemoryUserStore,
    TestUser,
    events_of,
    limiter,
    service_without_floor,
)
from ._identity_timing import CostedHasher, LockoutHolding, VirtualTime

RESOLVER = timedelta(milliseconds=40)
FLOOR = timedelta(milliseconds=150)
NATIVE_KDF = timedelta(milliseconds=6)


@pytest.fixture
def virtual(monkeypatch: pytest.MonkeyPatch) -> VirtualTime:
    clock = VirtualTime()
    monkeypatch.setattr(service_module, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    return clock


class Resolver:
    """Records its calls and answers with ``answer``, or raises it."""

    def __init__(self, answer: Any = None) -> None:
        self.calls: list[tuple[str, str]] = []
        self.answer = answer

    async def __call__(self, identifier: str, password: str) -> Any:
        self.calls.append((identifier, password))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


def _resolver_service(
    resolve: Any, store: MemoryUserStore | None = None, **options: Any
) -> tuple[IdentityService[TestUser], MemoryUserStore, list[IdentityEvent]]:
    store = MemoryUserStore() if store is None else store
    events: list[IdentityEvent] = []
    options.setdefault("on_event", events.append)
    service = service_without_floor(users=store, resolve_unknown_identifier=resolve, **options)
    return service, store, events


def _provision(
    store: MemoryUserStore,
    hasher: PasswordHasher = FAST_HASHER,
    on_create: Any = None,
) -> Any:
    async def resolve(identifier: str, password: str) -> TestUser:
        user = await store.create({"email": identifier}, await hasher.hash(password))
        if on_create is not None:
            on_create(user)
        return user

    return resolve


async def test_is_not_consulted_when_the_identifier_finds_an_account() -> None:
    resolve = Resolver()
    service, store, _ = _resolver_service(resolve)
    await store.create({"email": "known@b.co"}, await FAST_HASHER.hash("right-password"))
    assert await service.sign_in(identifier="known@b.co", password="wrong-password") is None
    assert resolve.calls == []


async def test_is_consulted_after_the_throttle() -> None:
    resolve = Resolver()
    service, _, _ = _resolver_service(resolve, rate_limiter=limiter(1))
    await service.sign_in(identifier="ghost@b.co", password="pw")
    with pytest.raises(IdentityError):
        await service.sign_in(identifier="ghost@b.co", password="pw")
    assert len(resolve.calls) == 1


async def test_receives_the_trimmed_identifier_and_the_password_as_submitted() -> None:
    resolve = Resolver()
    service, _, _ = _resolver_service(resolve)
    await service.sign_in(identifier="  ghost@b.co ", password=" pw with spaces ")
    assert resolve.calls == [("ghost@b.co", " pw with spaces ")]


async def test_signs_in_the_user_it_returns() -> None:
    created: list[TestUser] = []
    store = MemoryUserStore()
    service, _, events = _resolver_service(_provision(store, on_create=created.append), store=store)
    user = await service.sign_in(identifier="new@b.co", password="pw-remote")
    assert created
    assert user is created[0]
    assert events == [SignInSucceededEvent(user_id=created[0].id, identifier="new@b.co")]


async def test_returns_the_stored_account_not_the_resolvers_object() -> None:
    store = MemoryUserStore()
    created: list[TestUser] = []

    async def resolve(identifier: str, password: str) -> TestUser:
        user = await store.create({"email": identifier}, await FAST_HASHER.hash("pw-remote"))
        created.append(user)
        return TestUser(user.id, "other@b.co")

    service, _, _ = _resolver_service(resolve, store=store)
    user = await service.sign_in(identifier="new@b.co", password="pw-remote")
    assert user is created[0]


class _RecordingResets(LockoutHolding):
    def __init__(self) -> None:
        super().__init__()
        self.resets: list[str] = []

    async def reset(self, user_id: str, /) -> None:
        self.resets.append(user_id)


async def test_resets_the_throttle_and_lockout_count_when_its_user_signs_in() -> None:
    store = MemoryUserStore()
    provisioner = _provision(store)
    accept = [False]

    async def resolve(identifier: str, password: str) -> TestUser | None:
        return await provisioner(identifier, password) if accept[0] else None

    lockout = _RecordingResets()
    service, _, _ = _resolver_service(
        resolve, store=store, rate_limiter=limiter(2), lockout=lockout
    )
    await service.sign_in(identifier="new@b.co", password="pw")
    accept[0] = True
    user = await service.sign_in(identifier="new@b.co", password="pw")
    assert user is not None
    assert lockout.resets == [user.id]
    await service.sign_in(identifier="new@b.co", password="wrong")
    assert await service.sign_in(identifier="new@b.co", password="wrong") is None, (
        "a third failure inside a limit of 2 raises unless the success reset the window"
    )


async def test_refuses_an_existing_account_the_submitted_identifier_does_not_find(
    caplog: pytest.LogCaptureFixture,
) -> None:
    resolve = Resolver()
    service, store, events = _resolver_service(resolve)
    resolve.answer = await store.create(
        {"email": "victim@b.co"}, await FAST_HASHER.hash("old-leaked-pw")
    )
    with caplog.at_level(logging.ERROR, logger="udibo.oauth2.identity"):
        assert await service.sign_in(identifier="Victim@b.co", password="old-leaked-pw") is None
    assert events == [SignInFailedEvent(identifier="Victim@b.co", reason="unknown_identifier")]
    assert len([r for r in caplog.records if r.levelno >= logging.ERROR]) == 1


async def test_refuses_a_different_account_than_the_identifier_now_finds() -> None:
    store = MemoryUserStore()
    other: list[TestUser] = []

    async def resolve(identifier: str, password: str) -> TestUser | None:
        await store.create({"email": identifier}, await FAST_HASHER.hash(password))
        return other[0] if other else None

    service, _, events = _resolver_service(resolve, store=store)
    other.append(await store.create({"email": "other@b.co"}, await FAST_HASHER.hash("shared-pw")))
    assert await service.sign_in(identifier="new@b.co", password="shared-pw") is None
    assert events_of(events, SignInSucceededEvent) == []


async def test_refuses_an_account_whose_credential_rejects_the_password() -> None:
    store = MemoryUserStore()

    async def resolve(identifier: str, password: str) -> TestUser:
        return await store.create(
            {"email": identifier}, await FAST_HASHER.hash("a-different-password")
        )

    service, _, events = _resolver_service(resolve, store=store)
    assert await service.sign_in(identifier="new@b.co", password="pw-remote") is None
    assert events_of(events, SignInSucceededEvent) == []
    assert events_of(events, SignInFailedEvent) == [
        SignInFailedEvent(identifier="new@b.co", reason="unknown_identifier")
    ]


async def test_refuses_an_account_without_a_stored_credential() -> None:
    store = MemoryUserStore()

    async def resolve(identifier: str, password: str) -> TestUser:
        user = await store.create({"email": identifier}, await FAST_HASHER.hash("pw"))
        del store.creds[user.id]
        return user

    service, _, _ = _resolver_service(resolve, store=store)
    assert await service.sign_in(identifier="new@b.co", password="pw") is None


async def test_refuses_a_non_user_answer() -> None:
    for answer in ["u1", 42, {"id": "u1"}]:
        store = MemoryUserStore()
        await store.create({"email": "new@b.co"}, await FAST_HASHER.hash("pw"))
        store.email_to_id.clear()
        service, _, events = _resolver_service(Resolver(answer), store=store)
        assert await service.sign_in(identifier="new@b.co", password="pw") is None
        assert events_of(events, SignInSucceededEvent) == []


async def test_refuses_a_locked_returned_account_held_to_the_floor(virtual: VirtualTime) -> None:
    locked = LockoutHolding()
    hasher = CostedHasher(virtual, NATIVE_KDF)
    store = MemoryUserStore()
    events: list[IdentityEvent] = []

    def lock(user: TestUser) -> None:
        locked.user_id = user.id

    service = IdentityService[TestUser](
        users=store,
        passwords=hasher,
        failed_sign_in_floor=FLOOR,
        sleep=virtual.sleep,
        lockout=locked,
        on_event=events.append,
        resolve_unknown_identifier=_provision(store, hasher, lock),
    )
    results: list[object] = []

    async def run() -> None:
        results.append(await service.sign_in(identifier="new@b.co", password="pw"))

    took = await virtual.elapsed(run())
    assert results == [None]
    assert took == FLOOR
    assert events_of(events, SignInSucceededEvent) == []
    assert events_of(events, SignInLockedEvent) == [
        SignInLockedEvent(user_id=locked.user_id, identifier="new@b.co", enforced=True)
    ]


async def test_signs_in_a_locked_returned_account_under_log_only() -> None:
    locked = LockoutHolding()
    store = MemoryUserStore()

    def lock(user: TestUser) -> None:
        locked.user_id = user.id

    service, _, events = _resolver_service(
        _provision(store, on_create=lock),
        store=store,
        protection_mode=ProtectionMode.LOG_ONLY,
        lockout=locked,
    )
    user = await service.sign_in(identifier="new@b.co", password="pw")
    assert user is not None
    assert events == [
        SignInLockedEvent(user_id=user.id, identifier="new@b.co", enforced=False),
        SignInSucceededEvent(user_id=user.id, identifier="new@b.co"),
    ]


async def _failed_sign_in_events(resolve: Any) -> list[IdentityEvent]:
    service, _, events = _resolver_service(resolve)
    assert await service.sign_in(identifier="ghost@b.co", password="pw-ghost") is None
    return events


async def test_emits_the_same_unknown_identifier_failure_as_no_resolver() -> None:
    without = await _failed_sign_in_events(None)
    assert without == [SignInFailedEvent(identifier="ghost@b.co", reason="unknown_identifier")]
    assert await _failed_sign_in_events(Resolver()) == without
    assert await _failed_sign_in_events(Resolver(RuntimeError("remote unavailable"))) == without


async def test_fails_closed_on_a_raise_without_logging_its_message_or_the_password(
    caplog: pytest.LogCaptureFixture,
) -> None:
    service, _, _ = _resolver_service(Resolver(RuntimeError("upstream echoed pw-sentinel-7c1")))
    with caplog.at_level(logging.DEBUG):
        assert await service.sign_in(identifier="ghost@b.co", password="pw-sentinel-7c1") is None
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1
    assert "pw-sentinel-7c1" not in caplog.text
    assert all(r.exc_info is None for r in caplog.records)


async def test_holds_a_refusal_and_a_raise_to_the_floor(virtual: VirtualTime) -> None:
    async def refuses(identifier: str, password: str) -> None:
        await virtual.sleep(RESOLVER)

    async def raises(identifier: str, password: str) -> None:
        await virtual.sleep(RESOLVER)
        raise RuntimeError("remote unavailable")

    timings: dict[str, timedelta] = {}
    for outcome, resolve in {"refuses": refuses, "raises": raises}.items():
        service, _, _ = _resolver_service(
            resolve,
            passwords=CostedHasher(virtual, NATIVE_KDF),
            failed_sign_in_floor=FLOOR,
            sleep=virtual.sleep,
        )
        timings[outcome] = await virtual.elapsed(
            service.sign_in(identifier="ghost@b.co", password="pw")
        )
    assert timings == {"refuses": FLOOR, "raises": FLOOR}


async def test_still_spends_the_equalizing_hash_after_a_refusal(virtual: VirtualTime) -> None:
    async def refuses(identifier: str, password: str) -> None:
        await virtual.sleep(RESOLVER)

    service, _, _ = _resolver_service(
        refuses, passwords=CostedHasher(virtual, NATIVE_KDF), sleep=virtual.sleep
    )
    took = await virtual.elapsed(service.sign_in(identifier="ghost@b.co", password="pw"))
    assert took == RESOLVER + NATIVE_KDF

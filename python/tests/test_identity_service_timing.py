"""IdentityService holds every refused sign-in to the same floor, on virtual time."""

from __future__ import annotations

import types
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2.identity import (
    DEFAULT_FAILED_SIGN_IN_FLOOR,
    IdentityService,
    PasswordCredential,
)
from udibo.oauth2.identity import service as service_module
from udibo.oauth2.identity.migration import PasswordNotCheckedError

from ._identity_service import MemoryUserStore, TestUser
from ._identity_timing import CostedHasher, LockoutHolding, VirtualTime

FLOOR = timedelta(milliseconds=150)
NATIVE_KDF = timedelta(milliseconds=6)
LEGACY_KDF = timedelta(milliseconds=120)
RATIO_BRANCHES = ["unknown identifier", "wrong native password", "wrong imported password"]
LOCK = timedelta(minutes=1)


@pytest.fixture
def virtual(monkeypatch: pytest.MonkeyPatch) -> VirtualTime:
    clock = VirtualTime()
    monkeypatch.setattr(service_module, "time", types.SimpleNamespace(monotonic=clock.monotonic))
    return clock


class CostedVerifier:
    def __init__(self, clock: VirtualTime, cost: timedelta) -> None:
        self._clock = clock
        self._cost = cost

    @property
    def id(self) -> str:
        return "costed-legacy"

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith("costed-legacy$")

    async def verify(self, password: str, phc: str, /) -> bool:
        await self._clock.sleep(self._cost)
        return phc == f"costed-legacy${password}"


class UncheckedVerifier:
    @property
    def id(self) -> str:
        return "unchecked"

    def can_verify(self, phc: str, /) -> bool:
        return phc.startswith("unchecked$")

    async def verify(self, password: str, phc: str, /) -> bool:
        raise PasswordNotCheckedError


_RIGHT = PasswordCredential(hash="costed:right-password", salt="salt")


def _timing_service(
    clock: VirtualTime, **options: Any
) -> tuple[IdentityService[TestUser], MemoryUserStore, LockoutHolding]:
    store = MemoryUserStore()
    locked = LockoutHolding()
    settings: dict[str, Any] = {
        "users": store,
        "passwords": CostedHasher(clock, NATIVE_KDF),
        "legacy_verifiers": [CostedVerifier(clock, LEGACY_KDF), UncheckedVerifier()],
        "failed_sign_in_floor": FLOOR,
        "lockout": locked,
        "sleep": clock.sleep,
    }
    settings.update(options)
    return IdentityService[TestUser](**settings), store, locked


async def _seed_branches(
    clock: VirtualTime, **options: Any
) -> tuple[IdentityService[TestUser], dict[str, str]]:
    service, store, locked = _timing_service(clock, **options)
    await store.create({"email": "native@b.co"}, _RIGHT)
    store.import_user("imported@b.co", "costed-legacy$right-password")
    store.import_user("unreadable@b.co", "no-verifier-claims-this")
    store.import_user("unchecked@b.co", "unchecked$right-password")
    passwordless = await store.create(
        {"email": "none@b.co"}, PasswordCredential(hash="x", salt="x")
    )
    del store.creds[passwordless.id]
    locked.user_id = (await store.create({"email": "locked@b.co"}, _RIGHT)).id
    locked.over_budget_user_id = (await store.create({"email": "over-budget@b.co"}, _RIGHT)).id
    return service, {
        "unknown identifier": "ghost@b.co",
        "wrong native password": "native@b.co",
        "wrong imported password": "imported@b.co",
        "imported hash no verifier claims": "unreadable@b.co",
        "imported password not checked": "unchecked@b.co",
        "account with no password at all": "none@b.co",
        "locked account": "locked@b.co",
        "attempt refused by its reservation": "over-budget@b.co",
    }


async def test_holds_every_refused_branch_to_the_floor(virtual: VirtualTime) -> None:
    service, branches = await _seed_branches(virtual)
    for branch, identifier in branches.items():
        results: list[object] = []

        async def run(identifier: str = identifier, results: list[object] = results) -> None:
            results.append(await service.sign_in(identifier=identifier, password="wrong-password"))

        took = await virtual.elapsed(run())
        assert results == [None]
        assert took == FLOOR, f"{branch} returned off the floor"


async def test_costs_the_same_for_unknown_native_and_imported_accounts(
    virtual: VirtualTime,
) -> None:
    service, branches = await _seed_branches(virtual)
    timings = {
        branch: await virtual.elapsed(
            service.sign_in(identifier=branches[branch], password="wrong-password")
        )
        for branch in RATIO_BRANCHES
    }
    assert timings == dict.fromkeys(RATIO_BRANCHES, FLOOR)


async def test_spends_a_hash_on_an_attempt_its_reservation_refuses(virtual: VirtualTime) -> None:
    service, branches = await _seed_branches(virtual, failed_sign_in_floor=timedelta(0))
    timings = {
        branch: await virtual.elapsed(
            service.sign_in(identifier=branches[branch], password="wrong-password")
        )
        for branch in ["wrong native password", "attempt refused by its reservation"]
    }
    assert timings == {
        "wrong native password": NATIVE_KDF,
        "attempt refused by its reservation": NATIVE_KDF,
    }, "with no floor, a refusal that skipped the hash would return visibly sooner"


async def test_spends_a_hash_when_the_password_was_not_checked(virtual: VirtualTime) -> None:
    service, branches = await _seed_branches(virtual, failed_sign_in_floor=timedelta(0))
    timings = {
        branch: await virtual.elapsed(
            service.sign_in(identifier=branches[branch], password="wrong-password")
        )
        for branch in ["imported hash no verifier claims", "imported password not checked"]
    }
    assert timings == {
        "imported hash no verifier claims": NATIVE_KDF,
        "imported password not checked": NATIVE_KDF,
    }


async def test_floors_a_refusal_at_250ms_by_default(virtual: VirtualTime) -> None:
    service = IdentityService[TestUser](
        users=MemoryUserStore(), passwords=CostedHasher(virtual, NATIVE_KDF), sleep=virtual.sleep
    )
    took = await virtual.elapsed(service.sign_in(identifier="ghost@b.co", password="wrong"))
    assert took == DEFAULT_FAILED_SIGN_IN_FLOOR == timedelta(milliseconds=250)


def test_refuses_a_negative_floor() -> None:
    with pytest.raises(ValueError, match="failed_sign_in_floor"):
        IdentityService[TestUser](
            users=MemoryUserStore(), failed_sign_in_floor=timedelta(milliseconds=-1)
        )
    with pytest.raises(ValueError, match="failed_sign_in_floor"):
        IdentityService[TestUser](users=MemoryUserStore(), failed_sign_in_floor=0.25)  # type: ignore[arg-type]


async def test_does_not_delay_a_successful_sign_in(virtual: VirtualTime) -> None:
    service, store, _ = _timing_service(virtual, failed_sign_in_floor=timedelta(seconds=5))
    await store.create({"email": "native@b.co"}, _RIGHT)
    signed_in: list[object] = []

    async def run() -> None:
        signed_in.append(await service.sign_in(identifier="native@b.co", password="right-password"))

    took = await virtual.elapsed(run())
    assert signed_in != [None]
    assert took < timedelta(seconds=5)


async def test_returns_as_soon_as_the_work_is_done_without_a_floor(virtual: VirtualTime) -> None:
    service, store, _ = _timing_service(virtual, failed_sign_in_floor=timedelta(0))
    await store.create({"email": "native@b.co"}, _RIGHT)
    took = await virtual.elapsed(
        service.sign_in(identifier="native@b.co", password="wrong-password")
    )
    assert took == NATIVE_KDF

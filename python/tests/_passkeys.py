"""Fixtures for the PasskeyService tests, after the TypeScript suite's helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from udibo.oauth2.identity.events import IdentityEvent
from udibo.oauth2.identity.passkeys import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyRegistered,
    PasskeyRelyingParty,
    PasskeyService,
    PasskeyUser,
    PasskeyVerification,
)
from udibo.oauth2.testing import ManualClock, TestPasskeyAuthenticator

ORIGIN = "https://login.example.com"
RP = PasskeyRelyingParty(id="login.example.com", name="Example", origins=(ORIGIN,))
OTHER_RP = PasskeyRelyingParty(
    id="other.example.com", name="Other", origins=("https://other.example.com",)
)
ADA = PasskeyUser(id="user-ada", name="ada@example.com", display_name="Ada")
BOB = PasskeyUser(id="user-bob", name="bob@example.com", display_name="Bob")
START = datetime(2026, 11, 1, tzinfo=UTC)


@dataclass
class Setup:
    """A service over memory stores, recording its events."""

    passkeys: PasskeyService
    store: MemoryPasskeyStore
    clock: ManualClock
    events: list[IdentityEvent] = field(default_factory=list[IdentityEvent])


def setup(**options: Any) -> Setup:
    """A PasskeyService over memory stores on a manual clock; ``options`` override."""
    clock = options.pop("clock", None) or ManualClock(START)
    store = options.pop("store", None) or MemoryPasskeyStore()
    events: list[IdentityEvent] = []
    passkeys = PasskeyService(
        store=store,
        challenges=options.pop("challenges", None) or MemoryPasskeyChallengeStore(clock=clock),
        on_event=events.append,
        clock=clock,
        **options,
    )
    return Setup(passkeys, store, clock, events)


def authenticator(**options: Any) -> TestPasskeyAuthenticator:
    """A test authenticator at the relying party's origin."""
    options.setdefault("origin", ORIGIN)
    return TestPasskeyAuthenticator(**options)


async def register(
    passkeys: PasskeyService,
    device: TestPasskeyAuthenticator,
    user: PasskeyUser = ADA,
    relying_party: PasskeyRelyingParty = RP,
) -> Passkey:
    """Register a passkey named Laptop and return it."""
    ceremony = await passkeys.start_registration(relying_party=relying_party, user=user)
    result = await passkeys.finish_registration(
        relying_party=relying_party,
        ceremony_id=ceremony.ceremony_id,
        user_id=user.id,
        response=device.register(ceremony.options),
        name="Laptop",
    )
    assert isinstance(result, PasskeyRegistered), result
    return result.passkey


async def sign_in(
    passkeys: PasskeyService,
    device: TestPasskeyAuthenticator,
    user_id: str | None = None,
    **overrides: Any,
) -> PasskeyVerification:
    """Start and finish a sign-in, with authenticator ``overrides``."""
    ceremony = await passkeys.start_authentication(relying_party=RP, user_id=user_id)
    return await passkeys.finish_authentication(
        relying_party=RP,
        ceremony_id=ceremony.ceremony_id,
        response=device.authenticate(ceremony.options, **overrides),
    )

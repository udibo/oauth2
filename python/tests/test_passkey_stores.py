"""The in-memory passkey stores order passkeys and drop expired challenges."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import cast

from udibo.oauth2.identity import (
    MemoryPasskeyChallengeStore,
    MemoryPasskeyStore,
    Passkey,
    PasskeyCeremonyKind,
    PasskeyChallenge,
)
from udibo.oauth2.testing import ManualClock

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _passkey(credential_id: str, created_at: datetime) -> Passkey:
    return Passkey(
        credential_id=credential_id,
        user_id="user",
        rp_id="login.example.com",
        public_key=b"\x01",
        sign_count=0,
        transports=(),
        aaguid="00000000-0000-0000-0000-000000000000",
        multi_device=False,
        backed_up=False,
        name="Key",
        created_at=created_at,
    )


async def test_lists_by_creation_time_not_insertion() -> None:
    store = MemoryPasskeyStore()
    await store.add_passkey(_passkey("newer", _NOW + timedelta(days=1)), 25)
    await store.add_passkey(_passkey("older", _NOW), 25)
    assert [p.credential_id for p in await store.list_passkeys("user")] == ["older", "newer"]


async def test_put_drops_expired_challenges() -> None:
    clock = ManualClock(_NOW)
    store = MemoryPasskeyChallengeStore(clock=clock)

    def challenge(expires_in: timedelta) -> PasskeyChallenge:
        return PasskeyChallenge("c", PasskeyCeremonyKind.REGISTRATION, "rp", _NOW + expires_in)

    await store.put("expired", challenge(timedelta(seconds=-1)))
    await store.put("live", challenge(timedelta(minutes=1)))
    assert await store.take("expired") is None
    assert await store.take("live") is not None


def test_copies_a_mutable_key_and_transports() -> None:
    key = bytearray(b"\x01\x02")
    transports = ["usb"]
    passkey = Passkey(
        credential_id="c",
        user_id="u",
        rp_id="rp",
        public_key=cast("bytes", key),
        sign_count=0,
        transports=cast("tuple[str, ...]", transports),
        aaguid="a",
        multi_device=False,
        backed_up=False,
        name="n",
        created_at=_NOW,
    )
    key[0] = 9
    transports.append("nfc")
    assert passkey.public_key == b"\x01\x02"
    assert passkey.transports == ("usb",)

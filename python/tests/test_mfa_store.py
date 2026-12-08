"""MemoryMfaStore keeps secrets as secrets and hashes apart from the caller's lists."""

from __future__ import annotations

import pytest

from udibo.oauth2.identity import MemoryMfaStore, MfaTotpRecord
from udibo.oauth2.secret import Secret


async def test_accepts_a_secret_and_keeps_it_redacted() -> None:
    store = MemoryMfaStore()
    await store.set_pending_totp("user", Secret("AAAA"))
    record = await store.get_totp("user")
    assert record is not None
    assert "AAAA" not in repr(record)
    assert await store.activate_totp("user", Secret("AAAA"), 1) is True


async def test_activate_refuses_a_different_secret() -> None:
    store = MemoryMfaStore()
    await store.set_pending_totp("user", Secret("AAAA"))
    assert await store.activate_totp("user", Secret("AAAB"), 1) is False


def test_records_refuse_equality_on_their_secrets() -> None:
    with pytest.raises(TypeError):
        _ = MfaTotpRecord(Secret("A")).secret_base32 == Secret("A")
    record = MfaTotpRecord()
    assert record != MfaTotpRecord(), "records compare by identity"


async def test_the_first_step_may_be_zero() -> None:
    store = MemoryMfaStore()
    await store.set_pending_totp("user", Secret("AAAA"))
    await store.activate_totp("user", Secret("AAAA"), 0)
    assert await store.advance_last_step("user", 0) is False
    assert await store.advance_last_step("user", 1) is True


async def test_recovery_hashes_do_not_follow_the_callers_list() -> None:
    store = MemoryMfaStore()
    hashes = ["h1"]
    await store.set_recovery_hashes("user", hashes)
    hashes.append("h2")
    read = await store.get_recovery_hashes("user")
    read.append("h3")
    assert await store.get_recovery_hashes("user") == ["h1"]

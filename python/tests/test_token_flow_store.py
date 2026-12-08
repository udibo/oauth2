"""MemoryTokenFlowStore keeps its records apart from the caller's objects."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from udibo.oauth2.identity import MemoryTokenFlowStore, TokenFlowRecord, TokenPurpose

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _record(data: dict[str, object]) -> TokenFlowRecord:
    return TokenFlowRecord(
        token_hash="hash",
        purpose=TokenPurpose.PASSWORD_RESET,
        subject="user",
        expires_at=_NOW + timedelta(minutes=1),
        created_at=_NOW,
        data=data,
    )


async def test_a_saved_record_does_not_follow_the_callers_data() -> None:
    store = MemoryTokenFlowStore()
    data: dict[str, object] = {"email": "user@example.com"}
    await store.save(_record(data))
    data["email"] = "attacker@example.com"
    fetched = await store.get("hash")
    assert fetched is not None
    assert fetched.data == {"email": "user@example.com"}


async def test_a_read_record_does_not_change_the_store() -> None:
    store = MemoryTokenFlowStore()
    await store.replace_pending(_record({"list": [1]}))
    fetched = await store.get("hash")
    assert fetched is not None
    assert isinstance(fetched.data, dict)
    fetched.data["list"] = [2]
    again = await store.get("hash")
    assert again is not None
    assert again.data == {"list": [1]}


def test_purposes_compare_equal_to_their_strings() -> None:
    assert isinstance(TokenPurpose.SIGN_IN, str)
    assert TokenPurpose.SIGN_IN.value == "signin"
    assert TokenPurpose("account-unlock") is TokenPurpose.ACCOUNT_UNLOCK


def test_repr_leaves_out_the_hash_and_data() -> None:
    text = repr(_record({"email": "user@example.com"}))
    assert "hash" not in text.replace("token_hash", "")
    assert "user@example.com" not in text

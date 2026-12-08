"""MemoryOtpStore orders equal-time codes by creation and keeps hashes out of repr."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from udibo.oauth2.identity import MemoryOtpStore, OtpRecord

_NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _record(code_id: str) -> OtpRecord:
    return OtpRecord(
        id=code_id,
        email="user@example.com",
        purpose="signin",
        code_hash="secret-hash",
        expires_at=_NOW + timedelta(minutes=10),
        attempts=0,
        max_attempts=5,
        created_at=_NOW,
    )


async def test_ties_go_to_the_code_created_last() -> None:
    store = MemoryOtpStore()
    for index in range(20):
        await store.create(_record(f"code-{index}"))
    found = await store.find_active("user@example.com", "signin")
    assert found is not None
    assert found.id == "code-19"


def test_repr_leaves_out_the_code_hash() -> None:
    assert "secret-hash" not in repr(_record("code"))

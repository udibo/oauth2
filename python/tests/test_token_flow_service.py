"""TokenFlowService issues single-use tokens and stores only their hash."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.identity import (
    CreatedToken,
    MemoryTokenFlowStore,
    ResolvedToken,
    TokenFlowRecord,
    TokenFlowService,
    TokenPurpose,
    TokenRefusal,
)
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret
from udibo.oauth2.testing import ManualClock

_HOUR = timedelta(hours=1)
_NOW = datetime(2026, 1, 1, tzinfo=UTC)


class _Recording(MemoryTokenFlowStore):
    def __init__(self) -> None:
        super().__init__()
        self.calls: list[str] = []

    async def save(self, record: TokenFlowRecord, /) -> None:
        self.calls.append("save")
        await super().save(record)

    async def get(self, token_hash: str, /) -> TokenFlowRecord | None:
        self.calls.append("get")
        return await super().get(token_hash)

    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        self.calls.append("mark_consumed")
        return await super().mark_consumed(token_hash, consumed_at)

    async def delete_by_subject(self, purpose: str, subject: str, /) -> None:
        self.calls.append("delete_by_subject")
        await super().delete_by_subject(purpose, subject)

    async def replace_pending(self, record: TokenFlowRecord, /) -> None:
        self.calls.append("replace_pending")
        await super().replace_pending(record)


def _setup(clock: ManualClock | None = None) -> tuple[_Recording, TokenFlowService]:
    store = _Recording()
    return store, TokenFlowService(store=store, clock=clock or ManualClock(_NOW))


async def test_treats_the_placeholder_as_unknown_without_reading_the_store() -> None:
    store, tokens = _setup()
    purpose = TokenPurpose.PASSWORD_RESET
    assert await tokens.validate(purpose, SECRET_PLACEHOLDER) is None
    assert await tokens.consume(purpose, SECRET_PLACEHOLDER) is None
    assert await tokens.inspect(purpose, SECRET_PLACEHOLDER) is TokenRefusal.INVALID
    assert store.calls == []


async def test_treats_a_non_string_token_as_unknown() -> None:
    store, tokens = _setup()
    token: Any = 42
    assert await tokens.consume(TokenPurpose.PASSWORD_RESET, token) is None
    assert await tokens.inspect(TokenPurpose.PASSWORD_RESET, token) is TokenRefusal.INVALID
    assert store.calls == []


async def test_accepts_the_token_as_the_secret_create_returned() -> None:
    _, tokens = _setup()
    purpose = TokenPurpose.PASSWORD_RESET
    created = await tokens.create(purpose=purpose, subject="u1", ttl=_HOUR)
    assert isinstance(created, CreatedToken)
    assert isinstance(created.token, Secret)
    assert created.expires_at == _NOW + _HOUR
    assert await tokens.inspect(purpose, created.token) == ResolvedToken(subject="u1")
    assert await tokens.consume(purpose, created.token) == ResolvedToken(subject="u1")


async def test_stores_only_the_token_hash() -> None:
    store, tokens = _setup()
    created = await tokens.create(purpose=TokenPurpose.PASSWORD_RESET, subject="u1", ttl=_HOUR)
    assert await store.get(created.token.expose()) is None


async def test_validates_idempotently_then_consumes_once() -> None:
    _, tokens = _setup()
    purpose = TokenPurpose.PASSWORD_RESET
    created = await tokens.create(
        purpose=purpose, subject="u1", ttl=_HOUR, data={"email": "a@b.co"}
    )
    text = created.token.expose()
    first = await tokens.validate(purpose, text)
    assert first is not None
    assert first.subject == "u1"
    assert (await tokens.validate(purpose, text)) == first
    consumed = await tokens.consume(purpose, text)
    assert consumed is not None
    assert consumed.subject == "u1"
    assert consumed.data == {"email": "a@b.co"}
    assert "a@b.co" not in repr(consumed)
    assert await tokens.consume(purpose, text) is None
    assert await tokens.validate(purpose, text) is None


async def test_hands_the_token_to_exactly_one_of_two_racing_consumers() -> None:
    _, tokens = _setup()
    created = await tokens.create(purpose=TokenPurpose.PASSWORD_RESET, subject="u1", ttl=_HOUR)
    results = await asyncio.gather(
        tokens.consume(TokenPurpose.PASSWORD_RESET, created.token.expose()),
        tokens.consume(TokenPurpose.PASSWORD_RESET, created.token.expose()),
    )
    assert sum(result is not None for result in results) == 1


async def test_rejects_unknown_wrong_purpose_and_expired_tokens() -> None:
    clock = ManualClock(_NOW)
    _, tokens = _setup(clock)
    assert await tokens.consume(TokenPurpose.PASSWORD_RESET, "nope") is None
    created = await tokens.create(purpose=TokenPurpose.EMAIL_VERIFICATION, subject="u2", ttl=_HOUR)
    text = created.token.expose()
    assert await tokens.consume(TokenPurpose.PASSWORD_RESET, text) is None
    assert await tokens.validate(TokenPurpose.EMAIL_VERIFICATION, text) == ResolvedToken(
        subject="u2"
    )
    clock.advance(_HOUR)
    assert await tokens.consume(TokenPurpose.EMAIL_VERIFICATION, text) is None


async def test_inspect_tells_valid_invalid_expired_and_consumed_apart() -> None:
    clock = ManualClock(_NOW)
    _, tokens = _setup(clock)
    purpose = TokenPurpose.EMAIL_VERIFICATION
    created = await tokens.create(
        purpose=purpose, subject="u1", ttl=_HOUR, data={"email": "a@b.co"}
    )
    text = created.token.expose()
    status = await tokens.inspect(purpose, text)
    assert status == ResolvedToken(subject="u1", data={"email": "a@b.co"})
    assert await tokens.inspect(purpose, "nope") is TokenRefusal.INVALID
    assert await tokens.inspect(TokenPurpose.PASSWORD_RESET, text) is TokenRefusal.INVALID
    expiring = await tokens.create(purpose=purpose, subject="u2", ttl=timedelta(seconds=1))
    clock.advance(timedelta(seconds=1))
    assert await tokens.inspect(purpose, expiring.token) is TokenRefusal.EXPIRED
    await tokens.consume(purpose, text)
    assert await tokens.inspect(purpose, text) is TokenRefusal.CONSUMED
    assert await tokens.inspect(TokenPurpose.PASSWORD_RESET, text) is TokenRefusal.INVALID
    clock.advance(_HOUR)
    # Consumed is reported before expired.
    assert await tokens.inspect(purpose, text) is TokenRefusal.CONSUMED


async def test_issues_distinct_tokens_and_can_invalidate_prior_ones() -> None:
    _, tokens = _setup()
    purpose = TokenPurpose.PASSWORD_RESET
    a = await tokens.create(purpose=purpose, subject="u1", ttl=_HOUR)
    b = await tokens.create(purpose=purpose, subject="u1", ttl=_HOUR, invalidate_existing=True)
    assert a.token.expose() != b.token.expose()
    assert await tokens.consume(purpose, a.token) is None
    assert await tokens.consume(purpose, b.token) == ResolvedToken(subject="u1")


async def test_leaves_one_live_link_when_invalidating_creates_race() -> None:
    _, tokens = _setup()
    purpose = TokenPurpose.PASSWORD_RESET
    created = await asyncio.gather(
        *(
            tokens.create(purpose=purpose, subject="u1", ttl=_HOUR, invalidate_existing=True)
            for _ in range(4)
        )
    )
    live = [c for c in created if await tokens.validate(purpose, c.token) is not None]
    # Each create invalidates the others, so only one link may still work.
    assert len(live) == 1


async def test_replaces_pending_tokens_in_one_replace_pending_call() -> None:
    store, tokens = _setup()
    created = await tokens.create(
        purpose=TokenPurpose.PASSWORD_RESET, subject="u1", ttl=_HOUR, invalidate_existing=True
    )
    # A separate delete reopens the delete-then-insert race.
    assert store.calls == ["replace_pending"]
    assert await tokens.validate(TokenPurpose.PASSWORD_RESET, created.token) == ResolvedToken(
        subject="u1"
    )


async def test_invalidate_drops_the_subjects_pending_tokens_for_that_purpose_only() -> None:
    _, tokens = _setup()
    reset = await tokens.create(purpose=TokenPurpose.PASSWORD_RESET, subject="u1", ttl=_HOUR)
    link = await tokens.create(purpose=TokenPurpose.SIGN_IN, subject="u1", ttl=_HOUR)
    other = await tokens.create(purpose=TokenPurpose.SIGN_IN, subject="u2", ttl=_HOUR)
    await tokens.invalidate(TokenPurpose.SIGN_IN, "u1")
    assert await tokens.consume(TokenPurpose.SIGN_IN, link.token) is None
    assert await tokens.consume(TokenPurpose.SIGN_IN, other.token) == ResolvedToken(subject="u2")
    assert await tokens.consume(TokenPurpose.PASSWORD_RESET, reset.token) == ResolvedToken(
        subject="u1"
    )


class _TruthyClaim(MemoryTokenFlowStore):
    async def mark_consumed(self, token_hash: str, consumed_at: datetime, /) -> bool:
        await super().mark_consumed(token_hash, consumed_at)
        return cast("bool", 1)


async def test_only_a_claim_of_true_redeems() -> None:
    tokens = TokenFlowService(store=_TruthyClaim())
    created = await tokens.create(purpose=TokenPurpose.SIGN_IN, subject="u1", ttl=_HOUR)
    assert await tokens.consume(TokenPurpose.SIGN_IN, created.token) is None


async def test_stamps_the_consume_time_from_the_clock() -> None:
    clock = ManualClock(_NOW)
    store, tokens = _setup(clock)
    created = await tokens.create(purpose=TokenPurpose.SIGN_IN, subject="u1", ttl=_HOUR)
    clock.advance(timedelta(minutes=5))
    await tokens.consume(TokenPurpose.SIGN_IN, created.token)
    record = await store.get(sha256_hash(created.token.expose()))
    assert record is not None
    assert record.consumed_at == _NOW + timedelta(minutes=5)


def test_requires_a_store_naming_the_choices() -> None:
    none: Any = None
    with pytest.raises(TypeError, match="TokenFlowService requires store"):
        TokenFlowService(store=none)


@pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1), 3600])
async def test_refuses_a_ttl_that_is_not_positive(ttl: Any) -> None:
    store, tokens = _setup()
    with pytest.raises(ValueError, match="ttl"):
        await tokens.create(purpose=TokenPurpose.SIGN_IN, subject="u1", ttl=ttl)
    assert store.calls == []

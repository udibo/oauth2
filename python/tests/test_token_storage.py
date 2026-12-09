"""Token storage: the memory stores and the durable form of a token bundle."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from typing import Any, cast

import pytest

from udibo.oauth2 import Secret
from udibo.oauth2.client import (
    MemoryRefreshTokenStorage,
    MemoryTokenStorage,
    StoredTokenBundle,
    TokenBundle,
    restore_token_bundle,
    stored_token_bundle,
)

EXPIRES = datetime(2026, 1, 1, 1, tzinfo=UTC)


async def test_memory_token_storage() -> None:
    storage = MemoryTokenStorage()
    assert await storage.get() is None
    bundle = TokenBundle(access_token=Secret("a"))
    await storage.set(bundle)
    assert await storage.get() is bundle
    await storage.clear()
    assert await storage.get() is None


async def test_memory_refresh_token_storage() -> None:
    storage = MemoryRefreshTokenStorage()
    assert await storage.get() is None
    token = Secret("r")
    await storage.set(token)
    assert await storage.get() is token
    await storage.clear()
    assert await storage.get() is None


def test_bundle_defaults_and_redaction() -> None:
    bundle = TokenBundle(access_token=Secret("a"), id_token=Secret("i"))
    assert bundle.token_type == "Bearer"
    assert bundle.access_token_expires_at is None
    assert "a'" not in repr(bundle)
    assert "[REDACTED]" in repr(bundle)
    with pytest.raises(ValueError, match="timezone-aware"):
        TokenBundle(access_token=Secret("a"), access_token_expires_at=datetime(2026, 1, 1))


def test_round_trips_a_full_bundle() -> None:
    bundle = TokenBundle(
        access_token=Secret("a"),
        token_type="DPoP",
        access_token_expires_at=EXPIRES.astimezone(timezone(timedelta(hours=2))),
        scope="read write",
        id_token=Secret("i"),
    )
    stored = stored_token_bundle(bundle)
    assert stored == {
        "access_token": "a",
        "token_type": "DPoP",
        "access_token_expires_at": "2026-01-01T03:00:00+02:00",
        "scope": "read write",
        "id_token": "i",
    }
    restored = restore_token_bundle(stored)
    assert restored.access_token.expose() == "a"
    assert restored.id_token is not None
    assert restored.id_token.expose() == "i"
    assert restored.access_token_expires_at == EXPIRES
    assert restored.token_type == "DPoP"
    assert restored.scope == "read write"


def test_round_trips_a_minimal_bundle() -> None:
    stored = stored_token_bundle(TokenBundle(access_token=Secret("a")))
    assert stored == {"access_token": "a", "token_type": "Bearer"}
    restored = restore_token_bundle(stored)
    assert restored.id_token is None
    assert restored.scope is None
    assert restored.access_token_expires_at is None


@pytest.mark.parametrize(
    ("stored", "match"),
    [
        ([], "not an object"),
        ({"token_type": "Bearer"}, "needs access_token"),
        ({"access_token": 1, "token_type": "Bearer"}, "access_token is not a string"),
        ({"access_token": "a"}, "token_type"),
        ({"access_token": "a", "token_type": "bearer"}, "token_type"),
        (
            {"access_token": "a", "token_type": "Bearer", "access_token_expires_at": "soon"},
            "not ISO 8601",
        ),
        (
            {
                "access_token": "a",
                "token_type": "Bearer",
                "access_token_expires_at": "2026-01-01T00:00:00",
            },
            "no UTC offset",
        ),
        ({"access_token": "a", "token_type": "Bearer", "scope": 1}, "scope is not a string"),
        ({"access_token": "[REDACTED]", "token_type": "Bearer"}, "placeholder"),
        (
            {"access_token": "a", "token_type": "Bearer", "id_token": "[REDACTED]"},
            "placeholder",
        ),
    ],
)
def test_refuses_a_corrupted_row(stored: Any, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        restore_token_bundle(cast("StoredTokenBundle", stored))

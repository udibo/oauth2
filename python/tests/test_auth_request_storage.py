"""AuthRequestRecord serialization and MemoryAuthRequestStorage pruning."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, cast

import pytest

from udibo.oauth2 import ABSENT, Secret
from udibo.oauth2.client import (
    DEFAULT_AUTH_REQUEST_TTL,
    DEFAULT_MAX_AUTH_REQUESTS,
    AuthRequestRecord,
    MemoryAuthRequestStorage,
    StoredAuthRequestRecord,
    restore_auth_request_record,
    stored_auth_request_record,
)
from udibo.oauth2.testing import ManualClock

_NOW = datetime(2026, 1, 2, 3, 4, 5, 678_901, tzinfo=UTC)


def test_defaults() -> None:
    assert timedelta(minutes=10) == DEFAULT_AUTH_REQUEST_TTL
    assert DEFAULT_MAX_AUTH_REQUESTS == 1000


def test_stores_a_full_record_and_restores_it() -> None:
    record = AuthRequestRecord(
        code_verifier=Secret("verifier"),
        created_at=_NOW,
        return_to="/next",
        scope="openid",
        max_age=0,
        scope_forwarded=True,
        replaces_session=Secret("session"),
    )
    stored = stored_auth_request_record(record)
    assert stored == {
        "code_verifier": "verifier",
        "created_at": "2026-01-02T03:04:05.678901+00:00",
        "return_to": "/next",
        "scope": "openid",
        "max_age": 0,
        "scope_forwarded": True,
        "replaces_session": "session",
    }
    restored = restore_auth_request_record(stored)
    assert restored.code_verifier.expose() == "verifier"
    assert restored.replaces_session is not None
    assert restored.replaces_session.expose() == "session"
    assert (restored.created_at, restored.max_age, restored.return_to) == (_NOW, 0, "/next")


def test_keeps_absent_and_none_max_age_apart() -> None:
    absent = AuthRequestRecord(code_verifier=Secret("v"), created_at=_NOW)
    stored = stored_auth_request_record(absent)
    assert "max_age" not in stored
    assert restore_auth_request_record(stored).max_age is ABSENT
    none = stored_auth_request_record(
        AuthRequestRecord(code_verifier=Secret("v"), created_at=_NOW, max_age=None)
    )
    assert none.get("max_age", ABSENT) is None
    assert restore_auth_request_record(none).max_age is None


@pytest.mark.parametrize(
    "stored",
    [
        [],
        {"created_at": "2026-01-02T03:04:05+00:00", "scope_forwarded": False},
        {"code_verifier": "v", "scope_forwarded": False},
        {"code_verifier": 1, "created_at": "2026-01-02T03:04:05+00:00"},
        {"code_verifier": "v", "created_at": "2026-01-02T03:04:05"},
        {"code_verifier": "v", "created_at": "2026-01-02T03:04:05+00:00", "max_age": "300"},
        {"code_verifier": "v", "created_at": "2026-01-02T03:04:05+00:00", "max_age": True},
        {"code_verifier": "v", "created_at": "2026-01-02T03:04:05+00:00", "scope_forwarded": 1},
        {"code_verifier": "v", "created_at": "2026-01-02T03:04:05+00:00", "scope": ["openid"]},
        {"code_verifier": "v", "created_at": "2026-01-02T03:04:05+00:00", "replaces_session": 7},
    ],
)
def test_refuses_a_corrupted_row(stored: Any) -> None:
    with pytest.raises(ValueError, match="stored auth request record"):
        restore_auth_request_record(cast("StoredAuthRequestRecord", stored))


@pytest.mark.parametrize(("ttl", "max_entries"), [(timedelta(0), 1), (None, 0), (None, False)])
def test_refuses_invalid_options(ttl: timedelta | None, max_entries: int | None) -> None:
    with pytest.raises(ValueError, match="must"):
        MemoryAuthRequestStorage(ttl=ttl, max_entries=max_entries)


async def test_a_write_prunes_expired_records() -> None:
    clock = ManualClock(_NOW)
    store = MemoryAuthRequestStorage(ttl=timedelta(minutes=10), clock=clock)
    await store.set("old", AuthRequestRecord(code_verifier=Secret("v"), created_at=clock.now()))
    clock.advance(timedelta(minutes=10))
    await store.set("edge", AuthRequestRecord(code_verifier=Secret("v"), created_at=clock.now()))
    assert await store.get("old") is not None, "a record exactly ttl old is kept"
    clock.advance(timedelta(microseconds=1))
    await store.set("new", AuthRequestRecord(code_verifier=Secret("v"), created_at=clock.now()))
    assert await store.get("old") is None
    assert await store.get("edge") is not None


async def test_drops_the_oldest_beyond_max_entries() -> None:
    store = MemoryAuthRequestStorage(max_entries=2, ttl=None)
    for state in ("a", "b", "a", "c"):
        await store.set(state, AuthRequestRecord(code_verifier=Secret(state), created_at=_NOW))
    assert await store.get("b") is None, "rewriting a moves it to the newest place"
    assert await store.get("a") is not None
    assert await store.get("c") is not None


async def test_unbounded_and_never_pruned() -> None:
    clock = ManualClock(_NOW)
    store = MemoryAuthRequestStorage(ttl=None, max_entries=None, clock=clock)
    for index in range(1500):
        await store.set(str(index), AuthRequestRecord(code_verifier=Secret("v"), created_at=_NOW))
    clock.advance(timedelta(days=365))
    await store.set("late", AuthRequestRecord(code_verifier=Secret("v"), created_at=clock.now()))
    assert await store.get("0") is not None


def test_a_missing_scope_forwarded_reads_as_true() -> None:
    assert AuthRequestRecord(code_verifier=Secret("v"), created_at=_NOW).scope_forwarded is True
    restored = restore_auth_request_record(
        cast("StoredAuthRequestRecord", {"code_verifier": "v", "created_at": _NOW.isoformat()})
    )
    assert restored.scope_forwarded is True, "only an explicit False lifts the callback's checks"


def test_refuses_a_naive_created_at() -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        AuthRequestRecord(code_verifier=Secret("v"), created_at=datetime(2026, 1, 1))


@pytest.mark.parametrize(
    "stored",
    [
        {"code_verifier": "[REDACTED]", "created_at": "2026-01-02T03:04:05+00:00"},
        {
            "code_verifier": "v",
            "created_at": "2026-01-02T03:04:05+00:00",
            "replaces_session": "[REDACTED]",
        },
        {"code_verifier": "v", "created_at": "yesterday"},
    ],
)
def test_refuses_placeholders_and_bad_dates_as_corruption(stored: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="stored auth request record"):
        restore_auth_request_record(cast("StoredAuthRequestRecord", stored))


def test_restores_from_any_mapping() -> None:
    row = MappingProxyType({"code_verifier": "v", "created_at": _NOW.isoformat()})
    assert restore_auth_request_record(cast("StoredAuthRequestRecord", row)).created_at == _NOW

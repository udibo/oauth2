"""Ported from ``typescript/src/adapters/hono/bff/session-store.test.ts``.

Replays ``conformance/vectors/bff-session-cookie.json``. Python derives the
keys when the store is built, so a short secret is refused at construction
rather than on first use, and the lazy-derivation case has no counterpart.
The lease tests move a :class:`ManualClock` where TypeScript fakes time, and
use real timers for the waits.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from udibo.oauth2 import InvalidGrantError, Secret
from udibo.oauth2.bff import (
    DEFAULT_SESSION_MAX_AGE,
    BackchannelLogoutStore,
    BoundedSessionStore,
    EncryptedCookieSessionStore,
    MemorySessionStore,
    RefreshLease,
    RefreshLockStore,
    SessionData,
    matches_logout,
    restore_session_data,
    session_store_max_age,
    stored_session_data,
    supports_backchannel_logout,
    supports_refresh_lock,
)
from udibo.oauth2.bff._cookie_keys import (
    AUTH_REQUEST_COOKIE_KEY_INFO,
    SESSION_COOKIE_KEY_INFO,
    derive_cookie_key,
)
from udibo.oauth2.bff._wire import session_from_json, session_to_json
from udibo.oauth2.client import TokenBundle
from udibo.oauth2.crypto import base64url_encode, derive_seal_key, seal_json
from udibo.oauth2.testing import ManualClock

from ._shared import vector

SESSION_COOKIE = vector("bff-session-cookie.json")
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
START = datetime(2023, 11, 14, 22, 13, 20, tzinfo=UTC)


def make_session_data(**overrides: Any) -> SessionData:
    now = datetime.now(UTC).replace(microsecond=0)
    fields: dict[str, Any] = {
        "tokens": TokenBundle(access_token=Secret("abc"), scope="read"),
        "refresh_token": Secret("r1"),
        "user": {"sub": "u1"},
        "created_at": now,
        "updated_at": now,
    }
    fields.update(overrides)
    return SessionData(**fields)


def same(a: SessionData | None, b: SessionData | None) -> bool:
    if a is None or b is None:
        return a is b
    return session_to_json(a) == session_to_json(b)


def test_held_sid_is_redacted_even_when_also_in_user_claims() -> None:
    sid = Secret("private-session-id")
    data = make_session_data(sid=sid, user={"sid": sid.expose()})
    assert sid.expose() not in repr(data)
    saved = session_to_json(data)
    assert saved["sid"] == sid.expose()
    assert same(data, session_from_json(saved))
    saved["sid"] = "[REDACTED]"
    assert session_from_json(saved) is None
    with pytest.raises(TypeError, match=r"SessionData\.sid"):
        make_session_data(sid=sid.expose())


def random_secret() -> bytes:
    return os.urandom(32)


def ms(moment: datetime) -> int:
    return (moment - EPOCH) // timedelta(milliseconds=1)


class TestSecretRotation:
    async def test_seals_under_the_current_secret_and_reads_back(self) -> None:
        store = EncryptedCookieSessionStore(secret=random_secret())
        data = make_session_data()
        assert same(await store.read(await store.create(data)), data)

    async def test_reads_a_cookie_sealed_under_any_secret_in_the_list(self) -> None:
        current, previous = random_secret(), random_secret()
        data = make_session_data()
        cookie = await EncryptedCookieSessionStore(secret=previous).create(data)
        rotated = EncryptedCookieSessionStore(secret=[current, previous])
        assert same(await rotated.read(cookie), data)

    async def test_seals_new_cookies_under_the_first_secret(self) -> None:
        current, previous = random_secret(), random_secret()
        data = make_session_data()
        fresh = await EncryptedCookieSessionStore(secret=[current, previous]).create(data)
        assert same(await EncryptedCookieSessionStore(secret=current).read(fresh), data)
        assert await EncryptedCookieSessionStore(secret=previous).read(fresh) is None

    async def test_drops_an_old_cookie_once_its_secret_leaves_the_list(self) -> None:
        current, previous = random_secret(), random_secret()
        data = make_session_data()
        old = await EncryptedCookieSessionStore(secret=previous).create(data)
        assert same(await EncryptedCookieSessionStore(secret=(current, previous)).read(old), data)
        assert await EncryptedCookieSessionStore(secret=current).read(old) is None

    async def test_returns_none_for_an_unknown_secret(self) -> None:
        cookie = await EncryptedCookieSessionStore(secret=random_secret()).create(
            make_session_data()
        )
        assert await EncryptedCookieSessionStore(secret=random_secret()).read(cookie) is None

    @pytest.mark.parametrize("value", ["not-a-real-cookie", "", "%E0%A4%A", "A" * 40])
    async def test_returns_none_for_tampered_or_malformed_cookies(self, value: str) -> None:
        store = EncryptedCookieSessionStore(secret=bytes(32))
        assert await store.read(value) is None

    async def test_returns_none_for_a_flipped_bit(self) -> None:
        store = EncryptedCookieSessionStore(secret=random_secret())
        cookie = await store.create(make_session_data())
        flipped = cookie[:-2] + ("A" if cookie[-2] != "A" else "B") + cookie[-1]
        assert await store.read(flipped) is None

    def test_refuses_a_secret_shorter_than_16_bytes(self) -> None:
        with pytest.raises(ValueError, match="at least 16 bytes"):
            EncryptedCookieSessionStore(secret=bytes(15))
        with pytest.raises(ValueError, match="at least 16 bytes"):
            EncryptedCookieSessionStore(secret=[random_secret(), "x" * 15])

    async def test_accepts_a_secret_of_exactly_16_bytes(self) -> None:
        store = EncryptedCookieSessionStore(secret="x" * 16)
        data = make_session_data()
        assert same(await store.read(await store.create(data)), data)

    def test_refuses_an_empty_secret_list(self) -> None:
        with pytest.raises(ValueError, match=r"secret must not be an empty list\."):
            EncryptedCookieSessionStore(secret=[])

    def test_refuses_a_secret_of_another_type(self) -> None:
        with pytest.raises(TypeError):
            EncryptedCookieSessionStore(secret=[random_secret(), 42])  # type: ignore[list-item]  # pyright: ignore[reportArgumentType]

    def test_hides_its_keys_from_repr(self) -> None:
        assert "x" * 16 not in repr(EncryptedCookieSessionStore(secret="x" * 16))


class TestBoundedLifetime:
    async def test_returns_none_once_a_cookie_is_older_than_the_max_age(self) -> None:
        clock = ManualClock(START)
        store = EncryptedCookieSessionStore(
            secret=random_secret(), max_age=timedelta(minutes=1), clock=clock
        )
        cookie = await store.create(make_session_data())
        clock.advance(timedelta(seconds=59.999))
        found = await store.read(cookie)
        assert found is not None
        assert found.tokens.access_token.expose() == "abc"
        clock.advance(timedelta(milliseconds=2))
        assert await store.read(cookie) is None

    async def test_bounds_a_store_built_without_max_age_by_the_14_day_default(self) -> None:
        clock = ManualClock(START)
        store = EncryptedCookieSessionStore(secret=random_secret(), clock=clock)
        assert store.max_age == DEFAULT_SESSION_MAX_AGE == timedelta(days=14)
        cookie = await store.create(make_session_data())
        clock.advance(DEFAULT_SESSION_MAX_AGE - timedelta(milliseconds=1))
        assert await store.read(cookie) is not None
        clock.advance(timedelta(milliseconds=2))
        assert await store.read(cookie) is None

    @pytest.mark.parametrize("max_age", [timedelta(0), timedelta(seconds=-1)])
    def test_refuses_a_non_positive_max_age(self, max_age: timedelta) -> None:
        with pytest.raises(ValueError, match="max_age must be positive"):
            EncryptedCookieSessionStore(secret=random_secret(), max_age=max_age)

    def test_refuses_a_max_age_that_is_not_a_timedelta(self) -> None:
        with pytest.raises(TypeError):
            EncryptedCookieSessionStore(secret=random_secret(), max_age=60_000)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    def test_reports_its_bound(self) -> None:
        store = EncryptedCookieSessionStore(secret=random_secret(), max_age=timedelta(minutes=1))
        assert session_store_max_age(store) == timedelta(minutes=1)
        assert isinstance(store, BoundedSessionStore)
        assert session_store_max_age(MemorySessionStore()) is None


class TestCookieShape:
    async def test_refuses_an_authentic_payload_without_the_seal_time_envelope(self) -> None:
        secret = random_secret()
        key = derive_cookie_key(secret, SESSION_COOKIE_KEY_INFO)
        store = EncryptedCookieSessionStore(secret=secret)
        data = session_to_json(make_session_data())
        now = ms(datetime.now(UTC))
        payloads: list[object] = [
            data,
            {"issuedAt": str(now), "data": data},
            {"issuedAt": now + 0.5, "data": data},
            {"issuedAt": True, "data": data},
            {"issuedAt": now, "data": None},
            {"issuedAt": now, "data": [data]},
            {"issuedAt": now},
            [{"issuedAt": now, "data": data}],
            "session",
            42,
            None,
        ]
        for payload in payloads:
            assert await store.read(seal_json(key, payload)) is None, payload

    @pytest.mark.parametrize(
        "change",
        [
            {"tokens": None},
            {"tokens": {"accessToken": "a"}},
            {"tokens": {"accessToken": "a", "tokenType": "bearer"}},
            {"tokens": {"accessToken": 1, "tokenType": "Bearer"}},
            {"tokens": {"accessToken": "[REDACTED]", "tokenType": "Bearer"}},
            {"tokens": {"accessToken": "a", "tokenType": "Bearer", "scope": 1}},
            {"tokens": {"accessToken": "a", "tokenType": "Bearer", "accessTokenExpiresAt": "1"}},
            {"tokens": {"accessToken": "a", "tokenType": "Bearer", "idToken": ["x"]}},
            {"refreshToken": 7},
            {"refreshToken": "[REDACTED]"},
            {"user": "u1"},
            {"user": ["u1"]},
            {"sid": 1},
            {"createdAt": "now"},
            {"createdAt": None},
            {"updatedAt": 1.5},
            {"updatedAt": 1e16},
        ],
    )
    async def test_refuses_a_session_member_of_the_wrong_type(
        self, change: dict[str, object]
    ) -> None:
        secret = random_secret()
        store = EncryptedCookieSessionStore(secret=secret)
        data = session_to_json(make_session_data())
        data.update(change)
        sealed = seal_json(
            derive_cookie_key(secret, SESSION_COOKIE_KEY_INFO),
            {"issuedAt": ms(datetime.now(UTC)), "data": data},
        )
        assert await store.read(sealed) is None

    async def test_reads_nothing_sealed_under_the_pending_sign_in_key(self) -> None:
        secret = random_secret()
        store = EncryptedCookieSessionStore(secret=secret)
        sealed = seal_json(
            derive_cookie_key(secret, AUTH_REQUEST_COOKIE_KEY_INFO),
            {"issuedAt": ms(datetime.now(UTC)), "data": session_to_json(make_session_data())},
        )
        assert await store.read(sealed) is None

    async def test_reads_nothing_sealed_under_the_secrets_bare_sha256(self) -> None:
        secret = random_secret()
        store = EncryptedCookieSessionStore(secret=secret)
        aead = AESGCM(hashlib.sha256(secret).digest())
        iv = secrets.token_bytes(12)
        envelope = {
            "issuedAt": ms(datetime.now(UTC)),
            "data": {
                "tokens": {"accessToken": "a", "tokenType": "Bearer"},
                "createdAt": 0,
                "updatedAt": 0,
            },
        }
        plaintext = json.dumps(envelope).encode()
        sealed = base64url_encode(iv + aead.encrypt(iv, plaintext, None))
        assert await store.read(sealed) is None


FIXTURE_SECRET = "fixture-secret-at-least-32-bytes-long!!"
FIXTURE_SEALED_AT = EPOCH + timedelta(milliseconds=1_800_000_000_000)
COOKIE_SEALED_BEFORE_KEY_CONTEXT_EXISTED = (
    "O0V_O7MYoonVzBY7hpGg1P10ltEP_ZB1-ExHo5SDIiIfaHxtJ7qSLdaMAolWrQJdyNsuimfJAD9lTtjGX6EtFvm-"
    "qT4Oa8yAFRGAq6XY0DSQvplGZNThj68MPNsmZ61oHN_6sl6p6Owgh38Xw0r1lDQ9wIilTlXgsnluaoABkXWQxZOno5"
    "06ejxLWk38kV94_rf7yq6o1kZhTlB1t4V9O0pCF0PGZW4h5h6VAI9zQ99yduw0n-tTFtWOv6FJFKArxIQITx_nzExb"
    "cIWzo4bB1aZmyvBUsJH0fNWKxGEQ"
)


def _with_id_token(length: int) -> SessionData:
    return make_session_data(
        tokens=TokenBundle(access_token=Secret("abc"), scope="read", id_token=Secret("i" * length)),
        user={"sub": "u1"},
        sub="u1",
        iss="https://op.example",
    )


class TestIdTokenInTheCookie:
    async def test_keeps_an_id_token_that_fits(self) -> None:
        store = EncryptedCookieSessionStore(secret=random_secret())
        data = _with_id_token(900)
        assert same(await store.read(await store.update("previous", data)), data)

    async def test_keeps_the_claims_but_not_an_id_token_that_would_not_fit(self) -> None:
        store = EncryptedCookieSessionStore(secret=random_secret())
        sealed = await store.create(_with_id_token(4000))
        assert len(sealed) < 1000
        opened = await store.read(sealed)
        assert opened is not None
        assert opened.tokens.id_token is None
        assert (opened.sub, opened.iss, opened.user) == ("u1", "https://op.example", {"sub": "u1"})

    async def test_keeps_the_id_token_up_to_a_3800_character_cookie(self) -> None:
        store = EncryptedCookieSessionStore(secret=random_secret())
        kept: str | None = None
        for length in range(2400, 3000):
            sealed = await store.create(_with_id_token(length))
            opened = await store.read(sealed)
            assert opened is not None
            if opened.tokens.id_token is None:
                assert kept is not None, "dropped the ID token at the first length tried"
                assert 3790 < len(kept) <= 3800
                return
            kept = sealed
        pytest.fail("never dropped the ID token")


class TestKeyContext:
    async def test_opens_a_cookie_sealed_before_key_context_existed(self) -> None:
        clock = ManualClock(FIXTURE_SEALED_AT + timedelta(seconds=1))
        store = EncryptedCookieSessionStore(secret=FIXTURE_SECRET, clock=clock)
        expected = SessionData(
            tokens=TokenBundle(access_token=Secret("abc"), scope="read"),
            refresh_token=Secret("r1"),
            user={"sub": "u1"},
            created_at=FIXTURE_SEALED_AT,
            updated_at=FIXTURE_SEALED_AT,
        )
        assert same(await store.read(COOKIE_SEALED_BEFORE_KEY_CONTEXT_EXISTED), expected)

    async def test_seals_with_no_key_context_under_the_bare_label(self) -> None:
        secret = random_secret()
        store = EncryptedCookieSessionStore(secret=secret)
        data = make_session_data()
        sealed = seal_json(
            derive_seal_key(secret, "udibo:oauth2:bff:session-cookie:v1"),
            {"issuedAt": ms(datetime.now(UTC)), "data": session_to_json(data)},
        )
        assert same(await store.read(sealed), data)

    async def test_round_trips_under_a_key_context(self) -> None:
        store = EncryptedCookieSessionStore(
            secret=random_secret(), key_context="https://app-a.example"
        )
        data = make_session_data()
        assert same(await store.read(await store.create(data)), data)

    async def test_opens_nothing_sealed_under_another_key_context(self) -> None:
        secret = random_secret()
        app_a = EncryptedCookieSessionStore(secret=secret, key_context="https://app-a.example")
        app_b = EncryptedCookieSessionStore(secret=secret, key_context="https://app-b.example")
        data = make_session_data()
        assert await app_b.read(await app_a.create(data)) is None
        assert await app_a.read(await app_b.create(data)) is None

    async def test_keeps_a_bound_and_an_unbound_store_apart(self) -> None:
        secret = random_secret()
        bound = EncryptedCookieSessionStore(secret=secret, key_context="client-a")
        unbound = EncryptedCookieSessionStore(secret=secret)
        data = make_session_data()
        assert await unbound.read(await bound.create(data)) is None
        assert await bound.read(await unbound.create(data)) is None

    async def test_binds_every_secret_in_a_rotation_list(self) -> None:
        current, previous = random_secret(), random_secret()
        data = make_session_data()
        under_previous = await EncryptedCookieSessionStore(
            secret=previous, key_context="client-a"
        ).create(data)
        rotated = EncryptedCookieSessionStore(secret=[current, previous], key_context="client-a")
        elsewhere = EncryptedCookieSessionStore(secret=[current, previous], key_context="client-b")
        unbound = EncryptedCookieSessionStore(secret=[current, previous])
        assert same(await rotated.read(under_previous), data)
        assert await elsewhere.read(under_previous) is None
        assert await unbound.read(under_previous) is None
        current_only = EncryptedCookieSessionStore(secret=current, key_context="client-a")
        assert same(await current_only.read(await rotated.create(data)), data)

    async def test_refuses_a_key_context_too_long_for_the_key_derivation(self) -> None:
        secret = random_secret()
        longest = "a" * (1024 - len(f"{SESSION_COOKIE_KEY_INFO}:context:"))
        store = EncryptedCookieSessionStore(secret=secret, key_context=longest)
        data = make_session_data()
        assert same(await store.read(await store.create(data)), data)
        for too_long in (f"{longest}a", f"{longest[1:]}é"):
            with pytest.raises(ValueError, match="key_context is too long"):
                EncryptedCookieSessionStore(secret=secret, key_context=too_long)

    def test_refuses_a_key_context_holding_a_lone_surrogate(self) -> None:
        with pytest.raises(ValueError, match="key_context must be well-formed Unicode"):
            EncryptedCookieSessionStore(secret=random_secret(), key_context="app-\ud800")

    def test_refuses_an_empty_key_context(self) -> None:
        with pytest.raises(ValueError, match="key_context must not be empty"):
            EncryptedCookieSessionStore(secret=random_secret(), key_context="")

    def test_refuses_a_key_context_that_is_not_a_string(self) -> None:
        with pytest.raises(TypeError):
            EncryptedCookieSessionStore(secret=random_secret(), key_context=b"app")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


def _vector_session(stored: dict[str, Any]) -> SessionData:
    tokens = stored["tokens"]
    expires = tokens.get("accessTokenExpiresAt")
    return SessionData(
        tokens=TokenBundle(
            access_token=Secret(tokens["accessToken"]),
            token_type=tokens["tokenType"],
            access_token_expires_at=None
            if expires is None
            else EPOCH + timedelta(milliseconds=expires),
            scope=tokens.get("scope"),
            id_token=Secret(tokens["idToken"]) if "idToken" in tokens else None,
        ),
        refresh_token=Secret(stored["refreshToken"]) if "refreshToken" in stored else None,
        user=stored.get("user"),
        sid=None if stored.get("sid") is None else Secret(stored["sid"]),
        created_at=EPOCH + timedelta(milliseconds=stored["createdAt"]),
        updated_at=EPOCH + timedelta(milliseconds=stored["updatedAt"]),
    )


class TestSessionCookieVector:
    def store(self, **kwargs: Any) -> EncryptedCookieSessionStore:
        clock = ManualClock(EPOCH + timedelta(milliseconds=SESSION_COOKIE["now_ms"]))
        return EncryptedCookieSessionStore(secret=SESSION_COOKIE["secret"], clock=clock, **kwargs)

    @pytest.mark.parametrize("source", sorted(SESSION_COOKIE["sealed"]))
    async def test_opens_every_sealed_session(self, source: str) -> None:
        store = self.store(key_context=SESSION_COOKIE["key_context"])
        found = await store.read(SESSION_COOKIE["sealed"][source])
        assert found is not None
        assert session_to_json(found) == SESSION_COOKIE["session"]

    @pytest.mark.parametrize("source", sorted(SESSION_COOKIE["sealed_upgrade"]))
    async def test_renews_a_released_session(self, source: str) -> None:
        store = self.store(key_context=SESSION_COOKIE["key_context"])
        cookie = SESSION_COOKIE["sealed_upgrade"][source]
        found = await store.read(cookie)
        assert found is not None
        reopened = await store.read(await store.update(cookie, found))
        assert reopened is not None
        assert session_to_json(reopened) == SESSION_COOKIE["upgrade"]

    @pytest.mark.parametrize("source", sorted(SESSION_COOKIE["sealed_minimal"]))
    async def test_opens_every_sealed_minimal_session(self, source: str) -> None:
        store = self.store(key_context=SESSION_COOKIE["key_context"])
        found = await store.read(SESSION_COOKIE["sealed_minimal"][source])
        assert found is not None
        assert same(found, _vector_session(SESSION_COOKIE["minimal"]))
        assert found.refresh_token is None
        assert found.user is None
        assert found.sid is None

    async def test_opens_nothing_without_the_key_context(self) -> None:
        store = self.store()
        for sealed in SESSION_COOKIE["sealed"].values():
            assert await store.read(sealed) is None

    async def test_writes_what_the_vector_reads(self) -> None:
        store = self.store(key_context=SESSION_COOKIE["key_context"])
        data = _vector_session(SESSION_COOKIE["session"])
        found = await store.read(await store.create(data))
        assert found is not None
        assert session_to_json(found) == SESSION_COOKIE["session"]


class TestStoredSessionData:
    def test_round_trips_with_secrets_exposed(self) -> None:
        data = make_session_data(
            sid=Secret("op-1"),
            tokens=TokenBundle(
                access_token=Secret("a"),
                token_type="DPoP",
                access_token_expires_at=START,
                id_token=Secret("id"),
            ),
        )
        stored = stored_session_data(data)
        assert stored.get("refresh_token") == "r1"
        assert stored["tokens"]["access_token"] == "a"
        assert stored["created_at"] == data.created_at.isoformat()
        assert same(restore_session_data(stored), data)

    def test_reads_a_null_member_as_absent(self) -> None:
        stored: dict[str, object] = dict(stored_session_data(make_session_data()))
        stored.update(refresh_token=None, sid=None, user=None)
        restored = restore_session_data(stored)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
        assert (restored.refresh_token, restored.sid, restored.user) == (None, None, None)

    def test_leaves_out_what_the_session_lacks(self) -> None:
        data = make_session_data(refresh_token=None, user=None)
        stored = stored_session_data(data)
        assert "refresh_token" not in stored
        assert "user" not in stored
        assert "sid" not in stored
        assert same(restore_session_data(stored), data)

    @pytest.mark.parametrize(
        "change",
        [
            {"refresh_token": "[REDACTED]"},
            {"sid": ["s"]},
            {"refresh_token": 1},
            {"user": "u1"},
            {"sid": 1},
            {"created_at": "yesterday"},
            {"created_at": "2026-01-01T00:00:00"},
            {"updated_at": None},
            {"tokens": None},
            {"tokens": {"access_token": "[REDACTED]", "token_type": "Bearer"}},
        ],
    )
    def test_refuses_a_corrupted_row(self, change: dict[str, object]) -> None:
        stored: dict[str, object] = dict(stored_session_data(make_session_data()))
        stored.update(change)
        with pytest.raises(ValueError, match="stored"):
            restore_session_data(stored)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    def test_refuses_a_row_that_is_not_an_object(self) -> None:
        with pytest.raises(ValueError, match="not an object"):
            restore_session_data([])  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    def test_session_data_refuses_naive_times(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            make_session_data(created_at=datetime(2026, 1, 1))


class TestMemorySessionStore:
    async def test_separates_sessions_by_cookie_value(self) -> None:
        store = MemorySessionStore()
        a = await store.create(make_session_data(tokens=TokenBundle(access_token=Secret("a"))))
        b = await store.create(make_session_data(tokens=TokenBundle(access_token=Secret("b"))))
        assert a != b
        found_a, found_b = await store.read(a), await store.read(b)
        assert found_a is not None
        assert found_a.tokens.access_token.expose() == "a"
        assert found_b is not None
        assert found_b.tokens.access_token.expose() == "b"
        await store.destroy(a)
        assert await store.read(a) is None
        assert await store.read(b) is not None

    async def test_update_refuses_a_session_that_does_not_exist(self) -> None:
        store = MemorySessionStore()
        with pytest.raises(InvalidGrantError):
            await store.update("missing", make_session_data())
        value = await store.create(make_session_data())
        await store.destroy(value)
        with pytest.raises(InvalidGrantError):
            await store.update(value, make_session_data())
        assert await store.read(value) is None

    async def test_destroys_sessions_by_sid_or_else_by_subject(self) -> None:
        store = MemorySessionStore()
        one = await store.create(make_session_data(sid=Secret("s1"), user={"sub": "u1"}))
        two = await store.create(make_session_data(sid=Secret("s2"), user={"sub": "u1"}))
        other = await store.create(make_session_data(sid=Secret("s3"), user={"sub": "u2"}))
        anonymous = await store.create(make_session_data(user=None))
        assert await store.destroy_by_logout(sid="s1", sub="u2") == 1
        assert await store.read(one) is None
        assert await store.read(other) is not None
        assert await store.destroy_by_logout(sub="u1") == 1
        assert await store.read(two) is None
        assert await store.destroy_by_logout() == 0
        assert await store.read(anonymous) is not None

    async def test_destroys_sessions_by_the_op_subject_not_the_resolved_user(self) -> None:
        store = MemorySessionStore()
        resolved = await store.create(make_session_data(sub="op-1", user={"sub": "app-7"}))
        other = await store.create(make_session_data(sub="op-2", user={"sub": "op-1"}))
        no_sid = await store.create(make_session_data(sub="op-3", user={"sub": "app-8"}))
        other_sid = await store.create(make_session_data(sub="op-3", sid=Secret("S2"), user=None))
        legacy = await store.create(make_session_data(user={"sub": "op-4"}))
        assert await store.destroy_by_logout(sub="op-1") == 1
        assert await store.read(resolved) is None
        assert await store.read(other) is not None
        assert await store.destroy_by_logout(sub="op-3", sid="S1") == 1
        assert await store.read(no_sid) is None
        assert await store.read(other_sid) is not None
        assert await store.destroy_by_logout(sid="S1") == 0
        assert await store.destroy_by_logout(sub="op-4") == 1
        assert await store.read(legacy) is None

    @pytest.mark.parametrize("sid", ["", "[REDACTED]"])
    async def test_invalid_logout_sid_never_falls_back_to_the_subject(self, sid: str) -> None:
        store = MemorySessionStore()
        missing = await store.create(make_session_data(sub="op-1"))
        empty = await store.create(make_session_data(sub="op-1", sid=Secret("")))
        assert await store.destroy_by_logout(sub="op-1", sid=sid) == 0
        assert await store.read(missing) is not None
        assert await store.read(empty) is not None

    def test_matches_logout_ignores_a_non_string_user_sub(self) -> None:
        assert not matches_logout(make_session_data(user={"sub": 7}), sub="7")
        assert not matches_logout(make_session_data(user=None), sub="u1")
        assert matches_logout(make_session_data(sub="op-1", sid=Secret("S1")), sid="S1")

    def test_carries_the_op_subject_through_json_and_storage(self) -> None:
        data = make_session_data(sub="op-1", sid=Secret("S1"), user={"sub": "app-7"})
        wired = session_to_json(data)
        assert wired["sub"] == "op-1"
        restored = session_from_json(wired)
        assert restored is not None
        assert restored.sub == "op-1"
        assert "sub" not in session_to_json(make_session_data())
        stored = stored_session_data(data)
        assert stored.get("sub") == "op-1"
        assert restore_session_data(stored).sub == "op-1"

    def test_advertises_its_capabilities(self) -> None:
        memory = MemorySessionStore()
        cookie = EncryptedCookieSessionStore(secret=random_secret())
        assert supports_backchannel_logout(memory)
        assert supports_refresh_lock(memory)
        assert isinstance(memory, BackchannelLogoutStore)
        assert isinstance(memory, RefreshLockStore)
        assert not supports_backchannel_logout(cookie)
        assert not supports_refresh_lock(cookie)


LEASE = timedelta(seconds=60)


class TestMemorySessionStoreRefreshLease:
    @pytest.mark.parametrize(
        "bad", [timedelta(0), timedelta(seconds=-1), timedelta(milliseconds=2**31), timedelta.max]
    )
    def test_refuses_a_duration_a_timer_cannot_hold(self, bad: timedelta) -> None:
        with pytest.raises(ValueError, match="refresh_lease"):
            MemorySessionStore(refresh_lease=bad)
        with pytest.raises(ValueError, match="refresh_lock_wait"):
            MemorySessionStore(refresh_lock_wait=bad)

    def test_refuses_a_duration_that_is_not_a_timedelta(self) -> None:
        with pytest.raises(TypeError):
            MemorySessionStore(refresh_lease=300)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    async def test_loses_a_lease_that_lapsed(self) -> None:
        clock = ManualClock(START)
        store = MemorySessionStore(refresh_lease=LEASE, clock=clock)
        value = await store.create(make_session_data(refresh_token=Secret("r1")))
        stalled = asyncio.Event()
        holding = asyncio.Event()

        async def lapsed_refresh(lease: RefreshLease) -> tuple[object, bool]:
            holding.set()
            await stalled.wait()
            try:
                await lease.update(make_session_data(refresh_token=Secret("lapsed")))
            except InvalidGrantError as error:
                write: object = error
            else:
                write = None
            return write, await lease.destroy(Secret("r2"))

        lapsed = asyncio.ensure_future(store.with_refresh_lock(value, lapsed_refresh))
        await holding.wait()
        clock.advance(3 * LEASE)

        async def takeover_refresh(lease: RefreshLease) -> str:
            return await lease.update(make_session_data(refresh_token=Secret("r2")))

        assert await store.with_refresh_lock(value, takeover_refresh) == value
        stalled.set()
        write, destroyed = await lapsed
        assert isinstance(write, InvalidGrantError), "a lapsed holder overwrote the refresh"
        assert destroyed is False, "a lapsed holder ended the session the next holder refreshed"
        found = await store.read(value)
        assert found is not None
        assert found.refresh_token is not None
        assert found.refresh_token.expose() == "r2"

    async def test_renews_a_running_refresh_so_a_waiter_gives_up(self) -> None:
        lease = timedelta(milliseconds=500)
        store = MemorySessionStore(refresh_lease=lease, refresh_lock_wait=2 * lease)
        value = await store.create(make_session_data(refresh_token=Secret("r1")))
        exchange = asyncio.Event()
        holding = asyncio.Event()

        async def holder_refresh(given: RefreshLease) -> str:
            holding.set()
            await exchange.wait()
            return await given.update(make_session_data(refresh_token=Secret("r2")))

        holder = asyncio.ensure_future(store.with_refresh_lock(value, holder_refresh))
        await holding.wait()

        async def waiter_refresh(given: RefreshLease) -> str:
            del given
            return "the waiter took the lock"

        with pytest.raises(TimeoutError):
            await store.with_refresh_lock(value, waiter_refresh)
        await asyncio.sleep(3 * lease.total_seconds())
        exchange.set()
        assert await holder == value
        found = await store.read(value)
        assert found is not None
        assert found.refresh_token is not None
        assert found.refresh_token.expose() == "r2"

    async def test_hands_the_lock_to_a_waiter_as_soon_as_the_holder_releases_it(self) -> None:
        store = MemorySessionStore(refresh_lease=LEASE)
        value = await store.create(make_session_data())
        release = asyncio.Event()
        order: list[str] = []

        async def holder_refresh(given: RefreshLease) -> None:
            del given
            await release.wait()
            order.append("holder")

        async def waiter_refresh(given: RefreshLease) -> None:
            del given
            order.append("waiter")

        holder = asyncio.ensure_future(store.with_refresh_lock(value, holder_refresh))
        await asyncio.sleep(0)
        waiter = asyncio.ensure_future(store.with_refresh_lock(value, waiter_refresh))
        await asyncio.sleep(0.01)
        assert order == []
        release.set()
        await asyncio.wait_for(asyncio.gather(holder, waiter), 1)
        assert order == ["holder", "waiter"]

    async def test_a_cancelled_holder_releases_the_lock(self) -> None:
        store = MemorySessionStore(refresh_lease=LEASE)
        value = await store.create(make_session_data())
        holding = asyncio.Event()

        async def stuck(given: RefreshLease) -> None:
            del given
            holding.set()
            await asyncio.Event().wait()

        async def after(given: RefreshLease) -> str:
            return await given.update(make_session_data())

        holder = asyncio.ensure_future(store.with_refresh_lock(value, stuck))
        await holding.wait()
        waiter = asyncio.ensure_future(store.with_refresh_lock(value, after))
        await asyncio.sleep(0)
        holder.cancel()
        with pytest.raises(asyncio.CancelledError):
            await holder
        assert await asyncio.wait_for(waiter, 1) == value

    async def test_a_cancelled_waiter_leaves_the_lock_to_the_next_call(self) -> None:
        store = MemorySessionStore()
        value = await store.create(make_session_data())
        release = asyncio.Event()

        async def hold(given: RefreshLease) -> None:
            del given
            await release.wait()

        async def quick(given: RefreshLease) -> str:
            del given
            return "done"

        holder = asyncio.ensure_future(store.with_refresh_lock(value, hold))
        await asyncio.sleep(0)
        waiter = asyncio.ensure_future(store.with_refresh_lock(value, quick))
        await asyncio.sleep(0)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        release.set()
        await holder
        assert await asyncio.wait_for(store.with_refresh_lock(value, quick), 1) == "done"

    async def test_a_lease_destroys_only_while_it_holds_and_the_refresh_token_matches(
        self,
    ) -> None:
        store = MemorySessionStore()
        value = await store.create(make_session_data(refresh_token=Secret("r1")))

        async def wrong(given: RefreshLease) -> bool:
            return await given.destroy(Secret("other"))

        async def right(given: RefreshLease) -> bool:
            return await given.destroy(Secret("r1"))

        assert await store.with_refresh_lock(value, wrong) is False
        assert await store.read(value) is not None
        assert await store.with_refresh_lock(value, right) is True
        assert await store.read(value) is None
        assert await store.with_refresh_lock(value, right) is False

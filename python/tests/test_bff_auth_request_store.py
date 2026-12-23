"""Ported from ``typescript/src/adapters/hono/bff/auth-request-store.test.ts``.

Each request is a fresh :class:`CookieJar` over the cookie the last response
set, where TypeScript drives a Hono app. Replays
``conformance/vectors/bff-auth-request-cookie.json``. The cases that run a
whole BFF move to the BFF's own tests. Python refuses a short secret, a
non-positive ``ttl`` and a ``max_pending`` that is not a positive integer
when the storage is built; the lazy-derivation case has no counterpart.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from udibo.oauth2 import ABSENT, Secret
from udibo.oauth2.bff import (
    DEFAULT_MAX_PENDING,
    CookieJar,
    CookieOptions,
    EncryptedCookieAuthRequestStorage,
    MemoryAuthRequestStorageFactory,
    SameSite,
)
from udibo.oauth2.bff._cookie_keys import (
    AUTH_REQUEST_COOKIE_KEY_INFO,
    SESSION_COOKIE_KEY_INFO,
    derive_cookie_key,
)
from udibo.oauth2.bff._wire import record_to_json
from udibo.oauth2.client import (
    DEFAULT_AUTH_REQUEST_TTL,
    AuthRequestRecord,
    MemoryAuthRequestStorage,
)
from udibo.oauth2.crypto import seal_json
from udibo.oauth2.testing import ManualClock

from ._shared import vector

PENDING_COOKIE = vector("bff-auth-request-cookie.json")
SECRET = "test-secret-at-least-32-bytes-long!!"
OTHER_SECRET = "another-secret-at-least-32-bytes-long"
COOKIE_NAME = "oauth2_auth_request"
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
NOW = datetime(2026, 6, 1, 12, tzinfo=UTC)


def record(**overrides: Any) -> AuthRequestRecord:
    fields: dict[str, Any] = {
        "code_verifier": Secret("verifier"),
        "return_to": "/home",
        "created_at": NOW,
    }
    fields.update(overrides)
    return AuthRequestRecord(**fields)


def as_json(found: AuthRequestRecord | None) -> dict[str, object] | None:
    return None if found is None else record_to_json(found)


class Browser:
    """Carries the storage cookie from one response to the next request."""

    def __init__(self, storage: EncryptedCookieAuthRequestStorage) -> None:
        self.storage = storage
        self.cookie: str | None = None
        self.last: tuple[str, ...] = ()

    def jar(self) -> CookieJar:
        return CookieJar([f"{self.storage.cookie_name}={self.cookie}"] if self.cookie else [])

    def _keep(self, jar: CookieJar) -> None:
        self.last = jar.set_cookie_headers
        for header in jar.set_cookie_headers:
            pair = header.split(";", 1)[0]
            name, _, value = pair.partition("=")
            if name == self.storage.cookie_name:
                self.cookie = value or None

    async def set(self, state: str, value: AuthRequestRecord) -> None:
        jar = self.jar()
        await self.storage.for_request(jar).set(state, value)
        self._keep(jar)

    async def get(self, state: str) -> AuthRequestRecord | None:
        jar = self.jar()
        found = await self.storage.for_request(jar).get(state)
        assert jar.set_cookie_headers == ()
        return found

    async def take(self, state: str) -> AuthRequestRecord | None:
        jar = self.jar()
        found = await self.storage.for_request(jar).take(state)
        self._keep(jar)
        return found

    async def delete(self, state: str) -> None:
        jar = self.jar()
        await self.storage.for_request(jar).delete(state)
        self._keep(jar)

    async def clear(self) -> None:
        jar = self.jar()
        await self.storage.for_request(jar).clear()
        self._keep(jar)


def browser(clock: ManualClock | None = None, **options: Any) -> Browser:
    options.setdefault("secret", SECRET)
    options.setdefault("cookie", CookieOptions(secure=False))
    return Browser(EncryptedCookieAuthRequestStorage(clock=clock or ManualClock(NOW), **options))


async def sealed(entries: list[tuple[str, AuthRequestRecord]], **options: Any) -> Browser:
    b = browser(**options)
    for state, value in entries:
        await b.set(state, value)
    return b


class TestEncryptedCookieAuthRequestStorage:
    async def test_round_trips_a_record_through_the_cookie(self) -> None:
        b = await sealed([("state-1", record())])
        assert as_json(await b.get("state-1")) == as_json(record())

    async def test_takes_a_record_once_leaving_the_other_pending_sign_ins(self) -> None:
        value, other = record(), record(return_to="/other")
        b = await sealed([("state-1", value), ("state-2", other)])
        before = b.cookie
        assert as_json(await b.take("state-1")) == as_json(value)
        assert await b.get("state-1") is None
        assert as_json(await b.get("state-2")) == as_json(other)
        assert await b.take("state-1") is None
        assert b.cookie != before

    async def test_round_trips_max_age_and_scope_source_null_included(self) -> None:
        pinned = record(max_age=300, scope_forwarded=True, scope="openid")
        unpinned = record(max_age=None, scope_forwarded=False)
        absent = record(replaces_session=Secret("session-1"))
        b = await sealed([("state-1", pinned), ("state-2", unpinned), ("state-3", absent)])
        found = [await b.get(state) for state in ("state-1", "state-2", "state-3")]
        assert [as_json(f) for f in found] == [as_json(pinned), as_json(unpinned), as_json(absent)]
        assert found[0] is not None
        assert found[0].max_age == 300
        assert found[1] is not None
        assert found[1].max_age is None
        assert found[1].scope_forwarded is False
        assert found[2] is not None
        assert found[2].max_age is ABSENT
        assert found[2].replaces_session is not None
        assert found[2].replaces_session.expose() == "session-1"

    async def test_marks_the_cookie_http_only_and_same_site_lax(self) -> None:
        b = await sealed([("state-1", record())])
        (header,) = b.last
        assert "; HttpOnly" in header
        assert "; SameSite=Lax" in header
        assert f"; Max-Age={int(DEFAULT_AUTH_REQUEST_TTL.total_seconds())};" in header

    async def test_rounds_the_max_age_up_to_whole_seconds(self) -> None:
        b = await sealed([("state-1", record())], ttl=timedelta(seconds=1.5))
        assert "; Max-Age=2;" in b.last[0]

    async def test_reads_nothing_from_a_cookie_sealed_with_a_different_secret(self) -> None:
        b = await sealed([("state-1", record())])
        other = browser(secret=OTHER_SECRET)
        other.cookie = b.cookie
        assert await other.get("state-1") is None

    async def test_opens_a_cookie_sealed_before_key_context_existed(self) -> None:
        fixture = (
            "fY5oCRKT_zrn4R8qV-JBziRa63cQgxzV6_TnnhDkaXYRqIOMAQXTacYjKeph5EknAmYqXLfJ4kwklEXWFi8"
            "NHEY7SrLen4JxukXhXw5afNNJATebFOz-ymezkgs8CFPFi5a4Ml_2ee2ezNEjFKlfLw"
        )
        clock = ManualClock(EPOCH + timedelta(milliseconds=1_800_000_001_000))
        b = browser(clock, secret="fixture-secret-at-least-32-bytes-long!!", cookie=CookieOptions())
        assert b.storage.cookie_name == "__Host-oauth2_auth_request"
        b.cookie = fixture
        found = await b.get("state-1")
        assert as_json(found) == as_json(
            record(created_at=EPOCH + timedelta(milliseconds=1_800_000_000_000))
        )

    async def test_round_trips_under_a_key_context(self) -> None:
        b = await sealed([("state-1", record())], key_context="client-a")
        assert as_json(await b.get("state-1")) == as_json(record())

    async def test_opens_nothing_sealed_under_another_key_context(self) -> None:
        a = await sealed([("state-1", record())], key_context="client-a")
        b = await sealed([("state-1", record())], key_context="client-b")
        a.cookie, b.cookie = b.cookie, a.cookie
        assert await a.get("state-1") is None
        assert await b.get("state-1") is None

    async def test_keeps_a_bound_and_an_unbound_storage_apart(self) -> None:
        bound = await sealed([("state-1", record())], key_context="client-a")
        unbound = await sealed([("state-1", record())])
        bound.cookie, unbound.cookie = unbound.cookie, bound.cookie
        assert await bound.get("state-1") is None
        assert await unbound.get("state-1") is None

    async def test_refuses_a_key_context_too_long_for_the_key_derivation(self) -> None:
        longest = "a" * (1024 - len(f"{AUTH_REQUEST_COOKIE_KEY_INFO}:context:"))
        b = await sealed([("state-1", record())], key_context=longest)
        assert as_json(await b.get("state-1")) == as_json(record())
        with pytest.raises(ValueError, match="key_context is too long"):
            EncryptedCookieAuthRequestStorage(secret=SECRET, key_context=f"{longest}a")

    def test_refuses_a_key_context_holding_a_lone_surrogate(self) -> None:
        with pytest.raises(ValueError, match="key_context must be well-formed Unicode"):
            EncryptedCookieAuthRequestStorage(secret=SECRET, key_context="app-\ud800")

    def test_refuses_an_empty_key_context(self) -> None:
        with pytest.raises(ValueError, match="key_context must not be empty"):
            EncryptedCookieAuthRequestStorage(secret=SECRET, key_context="")

    async def test_reads_no_pending_sign_in_from_an_authentic_cookie_of_another_shape(
        self,
    ) -> None:
        key = derive_cookie_key(SECRET, AUTH_REQUEST_COOKIE_KEY_INFO)
        good = record_to_json(record())
        payloads: list[object] = [
            {"state-1": None},
            {"state-1": "record"},
            {"state-1": {"codeVerifier": "verifier", "returnTo": "/home"}},
            {"state-1": {**good, "createdAt": str(good["createdAt"])}},
            {"state-1": {**good, "createdAt": 1.5}},
            {"state-1": {**good, "codeVerifier": 1}},
            {"state-1": {**good, "codeVerifier": "[REDACTED]"}},
            {"state-1": {**good, "returnTo": ["/home"]}},
            {"state-1": {**good, "maxAge": -1}},
            {"state-1": {**good, "maxAge": 1.5}},
            {"state-1": {**good, "maxAge": "300"}},
            {"state-1": {**good, "maxAge": True}},
            {"state-1": {**good, "scopeForwarded": "false"}},
            {"state-1": {**good, "replacesSession": 1}},
            [good],
            "state-1",
            42,
            None,
        ]
        b = browser()
        for payload in payloads:
            b.cookie = seal_json(key, payload)
            assert await b.get("state-1") is None, payload

    async def test_keeps_the_well_formed_records_beside_a_bad_one(self) -> None:
        key = derive_cookie_key(SECRET, AUTH_REQUEST_COOKIE_KEY_INFO)
        b = browser()
        b.cookie = seal_json(key, {"bad": {"codeVerifier": 1}, "good": record_to_json(record())})
        assert await b.get("bad") is None
        assert as_json(await b.get("good")) == as_json(record())

    @pytest.mark.parametrize(
        "value", ["not-a-real-cookie", "%E0%A4%A", "!!!", "AAAAAAAAAAAAAAAAAA", "x" * 4000]
    )
    async def test_reads_no_pending_sign_in_from_a_malformed_cookie(self, value: str) -> None:
        b = browser()
        b.cookie = value
        assert await b.get("state-1") is None

    async def test_reads_no_pending_sign_in_under_an_inherited_name(self) -> None:
        b = await sealed([("state-1", record())])
        for state in ("constructor", "__proto__", "toString", "__class__", "get", "items"):
            assert await b.get(state) is None, state
        found = await b.get("state-1")
        assert found is not None
        assert found.return_to == "/home"

    def test_refuses_a_secret_shorter_than_16_bytes(self) -> None:
        with pytest.raises(ValueError, match="at least 16 bytes"):
            EncryptedCookieAuthRequestStorage(secret="x" * 15)

    def test_refuses_a_secret_of_another_type(self) -> None:
        with pytest.raises(TypeError):
            EncryptedCookieAuthRequestStorage(secret=["x" * 32])  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    async def test_drops_records_older_than_the_ttl(self) -> None:
        b = await sealed([("state-1", record(created_at=NOW - timedelta(minutes=11)))])
        assert await b.get("state-1") is None

    async def test_drops_a_record_exactly_at_the_ttl(self) -> None:
        clock = ManualClock(NOW)
        b = browser(clock)
        await b.set("state-1", record())
        clock.advance(DEFAULT_AUTH_REQUEST_TTL - timedelta(milliseconds=1))
        assert await b.get("state-1") is not None
        clock.advance(timedelta(milliseconds=1))
        assert await b.get("state-1") is None

    async def test_keeps_concurrent_sign_ins_up_to_max_pending_evicting_the_oldest(self) -> None:
        assert DEFAULT_MAX_PENDING == 3
        b = await sealed(
            [
                ("oldest", record(created_at=NOW - timedelta(seconds=3))),
                ("older", record(created_at=NOW - timedelta(seconds=2))),
                ("newer", record(created_at=NOW - timedelta(seconds=1))),
                ("newest", record(created_at=NOW)),
            ]
        )
        assert await b.get("oldest") is None
        older = await b.get("older")
        assert older is not None
        assert older.created_at == NOW - timedelta(seconds=2)
        newest = await b.get("newest")
        assert newest is not None
        assert newest.created_at == NOW

    async def test_drops_the_oldest_rather_than_pass_the_browsers_4096_byte_limit(self) -> None:
        long_return_to = "/" + "a" * 2047
        b = await sealed(
            [
                ("oldest", record(return_to=long_return_to, created_at=NOW - timedelta(seconds=2))),
                ("older", record(return_to=long_return_to, created_at=NOW - timedelta(seconds=1))),
                ("newest", record(return_to=long_return_to, created_at=NOW)),
            ]
        )
        assert b.cookie is not None
        assert len(COOKIE_NAME) + 1 + len(b.cookie) <= 3900
        assert await b.get("oldest") is None
        newest = await b.get("newest")
        assert newest is not None
        assert newest.return_to == long_return_to

    async def test_never_drops_the_record_being_written(self) -> None:
        long_return_to = "/" + "a" * 2047
        b = await sealed(
            [
                ("skewed", record(return_to=long_return_to, created_at=NOW + timedelta(minutes=1))),
                ("current", record(return_to=long_return_to, created_at=NOW)),
            ]
        )
        current = await b.get("current")
        assert current is not None
        assert current.return_to == long_return_to
        assert await b.get("skewed") is None

        single = await sealed(
            [
                ("skewed", record(created_at=NOW + timedelta(minutes=1))),
                ("current", record(created_at=NOW)),
            ],
            max_pending=1,
        )
        found = await single.get("current")
        assert found is not None
        assert found.created_at == NOW

    @pytest.mark.parametrize("max_pending", [0, -1, 1.5, True, "3"])
    def test_refuses_a_max_pending_that_is_not_a_positive_integer(self, max_pending: Any) -> None:
        with pytest.raises(ValueError, match="max_pending"):
            EncryptedCookieAuthRequestStorage(secret=SECRET, max_pending=max_pending)

    @pytest.mark.parametrize("ttl", [timedelta(0), timedelta(seconds=-1)])
    def test_refuses_a_ttl_that_is_not_positive(self, ttl: timedelta) -> None:
        with pytest.raises(ValueError, match="ttl must be positive"):
            EncryptedCookieAuthRequestStorage(secret=SECRET, ttl=ttl)

    async def test_forgets_a_record_after_delete(self) -> None:
        b = await sealed([("state-1", record())])
        await b.delete("state-1")
        assert b.last[0].startswith(f"{COOKIE_NAME}=; Max-Age=0;")
        assert await b.get("state-1") is None

    async def test_clears_every_pending_record_at_once(self) -> None:
        b = await sealed([("state-1", record()), ("state-2", record())])
        await b.clear()
        assert b.last == (f"{COOKIE_NAME}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax",)
        assert await b.get("state-1") is None
        assert await b.get("state-2") is None

    async def test_writes_nothing_when_take_finds_nothing(self) -> None:
        b = browser()
        assert await b.take("state-1") is None
        assert b.last == ()

    def test_hides_its_key_from_repr(self) -> None:
        assert SECRET not in repr(EncryptedCookieAuthRequestStorage(secret=SECRET))


class TestCookieName:
    async def header(self, **options: Any) -> str:
        b = Browser(EncryptedCookieAuthRequestStorage(secret=SECRET, **options))
        await b.set("state-1", record())
        (header,) = b.last
        return header

    async def test_defaults_to_host_prefix_secure_root_path_no_domain(self) -> None:
        header = await self.header()
        assert header.startswith("__Host-oauth2_auth_request=")
        assert "; Secure" in header
        assert "; Path=/;" in header
        assert "Domain=" not in header

    async def test_drops_the_host_prefix_when_secure_is_off(self) -> None:
        header = await self.header(cookie=CookieOptions(secure=False))
        assert header.startswith("oauth2_auth_request=")
        assert "Secure" not in header

    async def test_drops_the_host_prefix_when_a_domain_is_set(self) -> None:
        header = await self.header(cookie=CookieOptions(domain="example.com"))
        assert header.startswith("oauth2_auth_request=")
        assert "; Domain=example.com" in header

    async def test_drops_the_host_prefix_when_the_path_is_not_root(self) -> None:
        header = await self.header(cookie=CookieOptions(path="/auth"))
        assert header.startswith("oauth2_auth_request=")
        assert "; Path=/auth;" in header

    async def test_round_trips_under_the_prefixed_default_name(self) -> None:
        b = Browser(EncryptedCookieAuthRequestStorage(secret=SECRET, clock=ManualClock(NOW)))
        await b.set("state-1", record())
        assert b.storage.cookie_name == "__Host-oauth2_auth_request"
        assert as_json(await b.get("state-1")) == as_json(record())

    async def test_honors_an_explicit_unprefixed_name_alongside_a_domain(self) -> None:
        header = await self.header(cookie=CookieOptions(name="pending", domain="example.com"))
        assert header.startswith("pending=")

    async def test_honors_a_same_site_override(self) -> None:
        header = await self.header(cookie=CookieOptions(same_site=SameSite.STRICT))
        assert header.endswith("; SameSite=Strict")

    @pytest.mark.parametrize(
        ("cookie", "message"),
        [
            (CookieOptions(name="__Host-pending", secure=False), "cookie secure is False"),
            (CookieOptions(name="__Host-pending", domain="example.com"), "cookie domain is"),
            (CookieOptions(name="__Host-pending", path="/auth"), "cookie path is '/auth'"),
            (CookieOptions(name="__Secure-pending", secure=False), '"__Secure-" prefix'),
            (CookieOptions(name="__host-pending", domain="example.com"), '"__Host-" prefix'),
            (CookieOptions(name="__Host-pending", secure=False), "unknown state parameter"),
            (CookieOptions(secure=False, same_site=SameSite.NONE), "requires Secure"),
        ],
    )
    def test_refuses_a_cookie_no_browser_would_accept(
        self, cookie: CookieOptions, message: str
    ) -> None:
        with pytest.raises(ValueError, match=message):
            EncryptedCookieAuthRequestStorage(secret=SECRET, cookie=cookie)


class TestAuthRequestCookieVector:
    @pytest.mark.parametrize("source", sorted(PENDING_COOKIE["sealed"]))
    async def test_opens_every_sealed_value(self, source: str) -> None:
        clock = ManualClock(EPOCH + timedelta(milliseconds=PENDING_COOKIE["now_ms"]))
        b = browser(
            clock, secret=PENDING_COOKIE["secret"], key_context=PENDING_COOKIE["key_context"]
        )
        b.cookie = PENDING_COOKIE["sealed"][source]
        for state, expected in PENDING_COOKIE["pending"].items():
            found = await b.get(state)
            assert found is not None
            written = record_to_json(found)
            expected_with_default = {"scopeForwarded": True, **expected}
            assert written == expected_with_default, state

    async def test_opens_nothing_without_the_key_context(self) -> None:
        clock = ManualClock(EPOCH + timedelta(milliseconds=PENDING_COOKIE["now_ms"]))
        b = browser(clock, secret=PENDING_COOKIE["secret"])
        b.cookie = PENDING_COOKIE["sealed"]["typescript"]
        assert await b.get("state-1") is None


class TestSessionKeySeparation:
    async def test_opens_no_pending_sign_in_sealed_under_the_session_key(self) -> None:
        b = browser()
        b.cookie = seal_json(
            derive_cookie_key(SECRET, SESSION_COOKIE_KEY_INFO),
            {"state-1": record_to_json(record())},
        )
        assert await b.get("state-1") is None


class TestSharedSecretAndKeyContext:
    async def test_keeps_the_two_stores_apart_under_one_secret_and_key_context(self) -> None:
        from udibo.oauth2.bff import EncryptedCookieSessionStore, SessionData  # noqa: PLC0415
        from udibo.oauth2.client import TokenBundle  # noqa: PLC0415

        clock = ManualClock(NOW)
        sessions = EncryptedCookieSessionStore(secret=SECRET, key_context="client-a", clock=clock)
        b = browser(clock, key_context="client-a")
        await b.set("state-1", record())
        assert b.cookie is not None
        assert await sessions.read(b.cookie) is None
        session_cookie = await sessions.create(
            SessionData(
                tokens=TokenBundle(access_token=Secret("a")), created_at=NOW, updated_at=NOW
            )
        )
        b.cookie = session_cookie
        assert await b.get("state-1") is None


class TestMemoryAuthRequestStorageFactory:
    async def test_shares_one_storage_across_requests(self) -> None:
        factory = MemoryAuthRequestStorageFactory()
        first = factory.for_request(CookieJar())
        second = factory.for_request(CookieJar(["other=1"]))
        assert first is second
        assert isinstance(first, MemoryAuthRequestStorage)
        await first.set("state-1", record())
        assert await second.take("state-1") is not None

    async def test_passes_its_settings_to_the_storage(self) -> None:
        clock = ManualClock(NOW)
        factory = MemoryAuthRequestStorageFactory(max_entries=1, clock=clock)
        storage = factory.for_request(CookieJar())
        await storage.set("a", record())
        await storage.set("b", replace(record(), return_to="/b"))
        assert await storage.get("a") is None
        with pytest.raises(ValueError, match="max_entries"):
            MemoryAuthRequestStorageFactory(max_entries=0)

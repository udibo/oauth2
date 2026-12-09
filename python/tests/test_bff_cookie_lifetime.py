"""Ported from the ``cookie defaults (IETF BCP)`` and ``session lifetime``
cases of ``typescript/src/adapters/hono/bff/bff.test.ts``.

"""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from udibo.oauth2 import Secret
from udibo.oauth2.bff import (
    Bff,
    BffCookieOptions,
    BffCsrfOptions,
    EncryptedCookieSessionStore,
    MemorySessionStore,
    SameSite,
    SessionData,
    SessionMode,
)
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request

from ._bff import (
    TEST_USER,
    App,
    Echo,
    Fixture,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    seed_session,
    set_cookies,
)

DAY = timedelta(days=1)
DEFAULT_SECONDS = 14 * 86_400


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def secure_bff(fixture: Fixture, **extra: Any) -> Bff:
    extra.setdefault("cookie", None)
    extra.setdefault("default_return_to", "/")
    extra.setdefault("csrf", BffCsrfOptions(enabled=False))
    return fixture.make_bff(**extra)


async def set_cookie_after_login(fixture: Fixture, bff: Bff) -> str:
    response = await complete_login(fixture, App(bff))
    return "\n".join(set_cookies(response))


async def session_set_cookie(fixture: Fixture, bff: Bff) -> str:
    response = await complete_login(fixture, App(bff))
    return next(
        cookie for cookie in set_cookies(response) if cookie.startswith(f"{bff.cookie_name}=")
    )


class TestCookieDefaults:
    async def test_defaults_to_host_prefix_lax_secure_and_root_path(self, fixture: Fixture) -> None:
        set_cookie = await set_cookie_after_login(fixture, secure_bff(fixture))
        assert "__Host-oauth2_session=" in set_cookie
        for attribute in ("SameSite=Lax", "Secure", "Path=/", "HttpOnly"):
            assert attribute in set_cookie

    async def test_drops_the_host_prefix_when_secure_is_off(self, fixture: Fixture) -> None:
        set_cookie = await set_cookie_after_login(fixture, fixture.make_bff())
        assert "__Host-" not in set_cookie
        assert re.search(r"(^|[^-])oauth2_session=", set_cookie)

    async def test_honors_an_explicit_name_and_same_site(self, fixture: Fixture) -> None:
        bff = secure_bff(fixture, cookie=BffCookieOptions(name="sess", same_site=SameSite.LAX))
        set_cookie = await set_cookie_after_login(fixture, bff)
        assert "sess=" in set_cookie
        assert "SameSite=Lax" in set_cookie

    async def test_drops_the_host_prefix_for_a_domain_without_a_name(
        self, fixture: Fixture
    ) -> None:
        bff = secure_bff(fixture, cookie=BffCookieOptions(domain="example.com"))
        assert bff.cookie_name == "oauth2_session"
        assert bff.login_state_cookie_name == "oauth2_login_state"

    async def test_drops_the_host_prefix_for_a_path_without_a_name(self, fixture: Fixture) -> None:
        bff = secure_bff(fixture, cookie=BffCookieOptions(path="/app"))
        assert bff.cookie_name == "oauth2_session"

    async def test_emits_a_domain_scoped_cookie_with_no_prefix(self, fixture: Fixture) -> None:
        bff = secure_bff(fixture, cookie=BffCookieOptions(domain="example.com"))
        set_cookie = await set_cookie_after_login(fixture, bff)
        assert "__Host-" not in set_cookie
        assert "__Secure-" not in set_cookie
        assert "Domain=example.com" in set_cookie
        assert "Secure" in set_cookie

    async def test_keeps_the_host_prefix_when_only_same_site_and_max_age_change(
        self, fixture: Fixture
    ) -> None:
        bff = secure_bff(
            fixture,
            session_max_age=timedelta(hours=1),
            cookie=BffCookieOptions(same_site=SameSite.LAX, max_age=timedelta(hours=1)),
        )
        assert bff.cookie_name == "__Host-oauth2_session"
        assert bff.login_state_cookie_name == "__Host-oauth2_login_state"

    @pytest.mark.parametrize(
        ("cookie", "message"),
        [
            (
                BffCookieOptions(name="__Host-sess", domain="example.com"),
                "domain is 'example.com'",
            ),
            (BffCookieOptions(name="__Host-sess", path="/app"), "path is '/app'"),
            (BffCookieOptions(name="__Host-sess", secure=False), "secure is False"),
            (BffCookieOptions(name="__Secure-sess", secure=False), '"__Secure-" prefix'),
            (BffCookieOptions(name="__host-sess", domain="example.com"), '"__Host-" prefix'),
        ],
    )
    async def test_refuses_a_prefixed_name_its_attributes_break(
        self, fixture: Fixture, cookie: BffCookieOptions, message: str
    ) -> None:
        with pytest.raises(ValueError, match=re.escape(message)):
            secure_bff(fixture, cookie=cookie)

    async def test_accepts_an_explicit_host_name_whose_attributes_satisfy_it(
        self, fixture: Fixture
    ) -> None:
        bff = secure_bff(fixture, cookie=BffCookieOptions(name="__Host-sess", path="/"))
        assert bff.cookie_name == "__Host-sess"

    async def test_accepts_an_unprefixed_name_alongside_a_domain(self, fixture: Fixture) -> None:
        bff = secure_bff(fixture, cookie=BffCookieOptions(name="sess", domain="example.com"))
        assert bff.cookie_name == "sess"

    async def test_refuses_same_site_none_without_secure(self, fixture: Fixture) -> None:
        with pytest.raises(ValueError, match='same_site is "None", which requires Secure'):
            fixture.make_bff(cookie=BffCookieOptions(secure=False, same_site=SameSite.NONE))

    async def test_writes_a_non_http_only_session_cookie_when_asked(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(cookie=BffCookieOptions(secure=False, http_only=False))
        response = await complete_login(fixture, App(bff))
        session, login_state = (
            next(c for c in set_cookies(response) if c.startswith(f"{name}="))
            for name in ("oauth2_session", "oauth2_login_state")
        )
        assert "HttpOnly" not in session
        assert "HttpOnly" in login_state


class TestSessionLifetime:
    async def test_gives_an_unconfigured_bff_a_max_age(self, fixture: Fixture) -> None:
        assert f"Max-Age={DEFAULT_SECONDS}" in await session_set_cookie(fixture, fixture.make_bff())

    async def test_matches_the_max_age_to_the_stateless_stores_default_bound(
        self, fixture: Fixture
    ) -> None:
        store = EncryptedCookieSessionStore(secret=os.urandom(32), clock=fixture.clock)
        set_cookie = await session_set_cookie(fixture, fixture.make_bff(session_store=store))
        assert f"Max-Age={int(store.max_age.total_seconds())}" in set_cookie

    async def test_derives_the_max_age_from_session_max_age(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(session_max_age=3 * DAY)
        assert f"Max-Age={3 * 86_400}" in await session_set_cookie(fixture, bff)

    async def test_refuses_a_cookie_max_age_shorter_than_the_session(
        self, fixture: Fixture
    ) -> None:
        with pytest.raises(
            ValueError,
            match="the browser drops the cookie while the session stays active and listed",
        ):
            fixture.make_bff(cookie=BffCookieOptions(secure=False, max_age=timedelta(hours=1)))

    async def test_refuses_a_store_that_outlives_the_cookie(self, fixture: Fixture) -> None:
        store = EncryptedCookieSessionStore(
            secret=os.urandom(32), max_age=30 * DAY, clock=fixture.clock
        )
        with pytest.raises(
            ValueError, match=re.escape("shorter than the session lifetime (2592000s)")
        ) as caught:
            fixture.make_bff(session_store=store)
        assert "taken from session_max_age" in str(caught.value)
        assert "Set session_max_age to 2592000s" in str(caught.value)

    async def test_accepts_a_cookie_that_outlives_the_session(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            session_max_age=DAY, cookie=BffCookieOptions(secure=False, max_age=2 * DAY)
        )
        assert f"Max-Age={2 * 86_400}" in await session_set_cookie(fixture, bff)

    @pytest.mark.parametrize("option", ["session_max_age", "login_state_ttl"])
    async def test_refuses_a_lifetime_past_the_400_day_cookie_cap(
        self, fixture: Fixture, option: str
    ) -> None:
        with pytest.raises(ValueError, match="must not exceed 400 days"):
            fixture.make_bff(**{option: 401 * DAY})

    @pytest.mark.parametrize("option", ["session_max_age", "login_state_ttl"])
    async def test_refuses_a_lifetime_that_is_not_positive(
        self, fixture: Fixture, option: str
    ) -> None:
        with pytest.raises(ValueError, match="must be positive"):
            fixture.make_bff(**{option: timedelta(0)})

    async def test_refuses_a_negative_refresh_skew(self, fixture: Fixture) -> None:
        with pytest.raises(ValueError, match="refresh_skew"):
            fixture.make_bff(refresh_skew=timedelta(seconds=-1))

    async def test_bounds_the_server_side_session_for_a_browser_session_cookie(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_max_age=DAY, cookie=BffCookieOptions(secure=False, max_age="session")
        )
        assert "Max-Age" not in await session_set_cookie(fixture, bff)
        cookie = await seed_session(
            bff,
            user={"sub": TEST_USER.id},
            created_at=fixture.clock.now() - DAY - timedelta(milliseconds=1),
        )
        response = await App(bff).request("/auth/session", cookies=[cookie])
        assert body_json(response)["isAuthenticated"] is False

    async def test_destroys_a_session_older_than_session_max_age_and_clears_its_cookie(
        self, fixture: Fixture
    ) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = fixture.make_bff(
            session_store=store,
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(secure=False, max_age="session"),
        )
        cookie = await seed_session(
            bff, user={"sub": TEST_USER.id}, created_at=fixture.clock.now() - timedelta(seconds=61)
        )
        response = await App(bff).request("/auth/session", cookies=[cookie])
        assert body_json(response)["isAuthenticated"] is False
        assert "Max-Age=0" in "\n".join(set_cookies(response))
        assert await store.read(cookie.split("=", 1)[1]) is None

    async def test_read_session_ages_out_the_same_way(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(secure=False, max_age="session"),
        )
        cookie = await seed_session(bff, created_at=fixture.clock.now() - timedelta(seconds=61))
        read = await bff.read_session(
            Request(method="GET", url="http://localhost/", headers=(("cookie", cookie),))
        )
        assert read.state.is_authenticated is False
        assert any("Max-Age=0" in header for header in read.set_cookie_headers)

    async def test_keeps_a_session_younger_than_session_max_age(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(secure=False, max_age="session"),
        )
        cookie = await seed_session(bff, created_at=fixture.clock.now() - timedelta(seconds=59))
        response = await App(bff).request("/auth/session", cookies=[cookie])
        assert body_json(response)["isAuthenticated"] is True

    async def test_leaves_the_sessions_age_to_the_app_in_shared_mode(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_mode=SessionMode.SHARED,
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        cookie = await seed_session(bff, created_at=fixture.clock.now() - timedelta(hours=1))
        response = await App(bff).request("/auth/session", cookies=[cookie])
        assert body_json(response)["isAuthenticated"] is True

    async def test_does_not_age_out_a_session_whose_created_at_was_lost(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(secure=False, max_age="session"),
        )
        cookie = await seed_session(bff, created_at=datetime(1970, 1, 1, tzinfo=UTC))
        response = await App(bff).request("/auth/session", cookies=[cookie])
        assert body_json(response)["isAuthenticated"] is True

    async def test_never_re_stamps_the_apps_session_cookie_in_shared_mode(
        self, fixture: Fixture
    ) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        now = fixture.clock.now()
        app_session = await store.create(
            SessionData(tokens=TokenBundle(access_token=Secret("")), created_at=now, updated_at=now)
        )
        bff = fixture.make_bff(
            session_store=store,
            session_mode=SessionMode.SHARED,
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        response = await complete_login(fixture, App(bff), cookies=[f"session_id={app_session}"])
        assert response.status == 302
        assert cookie_value(response, "session_id") is None
        stored = await store.read(app_session)
        assert stored is not None
        assert stored.tokens.access_token.expose() != ""

    async def test_never_re_stamps_the_apps_cookie_on_a_refresh_in_shared_mode(
        self, fixture: Fixture
    ) -> None:
        fixture.short_lived_access_tokens()
        store = MemorySessionStore(clock=fixture.clock)
        now = fixture.clock.now()
        app_session = await store.create(
            SessionData(tokens=TokenBundle(access_token=Secret("")), created_at=now, updated_at=now)
        )
        bff = fixture.make_csrf_bff(
            session_store=store,
            session_mode=SessionMode.SHARED,
            session_max_age=timedelta(minutes=1),
            refresh_skew=timedelta(seconds=60),
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        app = App(
            bff, bff.asgi(bff.attach_token(fixture.resource_server().asgi_middleware(Echo())))
        )
        await complete_login(fixture, app, cookies=[f"session_id={app_session}"])
        before = await store.read(app_session)
        refreshed = await app.request(
            "/api/me", headers={"x-csrf": "1"}, cookies=[f"session_id={app_session}"]
        )
        assert refreshed.status == 200
        assert set_cookies(refreshed) == []
        after = await store.read(app_session)
        assert before is not None
        assert after is not None
        assert not after.tokens.access_token.equals(before.tokens.access_token)

    async def test_re_stamps_the_max_age_when_a_refresh_rotates_the_cookie(
        self, fixture: Fixture
    ) -> None:
        fixture.short_lived_access_tokens()
        bff = fixture.make_csrf_bff(
            refresh_skew=timedelta(seconds=60),
            session_store=EncryptedCookieSessionStore(secret=os.urandom(32), clock=fixture.clock),
        )
        app = App(
            bff, bff.asgi(bff.attach_token(fixture.resource_server().asgi_middleware(Echo())))
        )
        session = cookie_value(await complete_login(fixture, app), "oauth2_session")
        response = await app.request(
            "/api/me", headers={"x-csrf": "1"}, cookies=[f"oauth2_session={session}"]
        )
        assert response.status == 200
        rotated = next(
            cookie for cookie in set_cookies(response) if cookie.startswith("oauth2_session=")
        )
        assert not rotated.startswith(f"oauth2_session={session};")
        assert f"Max-Age={DEFAULT_SECONDS}" in rotated

    async def test_mints_an_ephemeral_cookie_in_shared_mode(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            session_mode=SessionMode.SHARED,
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        response = await complete_login(fixture, App(bff))
        assert response.status == 302
        session_cookie = next(
            c
            for c in set_cookies(response)
            if c.startswith("session_id=") and not c.startswith("session_id=;")
        )
        assert "max-age" not in session_cookie.lower()

    async def test_uses_an_explicit_max_age_for_the_cookie_it_mints_in_shared_mode(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_mode=SessionMode.SHARED,
            cookie=BffCookieOptions(name="session_id", secure=False, max_age=timedelta(seconds=60)),
        )
        response = await complete_login(fixture, App(bff))
        assert cookie_value(response, "session_id") is not None
        assert re.search(r"Max-Age=60\b", "\n".join(set_cookies(response)))

"""Ported from the BFF cases of
``typescript/src/adapters/hono/bff/auth-request-store.test.ts``: sign-in
across instances, one secret given to both encrypted-cookie stores, and the
routes given a malformed encrypted cookie. The store-level cases are in
``test_bff_auth_request_store.py``.
"""

from __future__ import annotations

import pytest
from ada_url import URL

from udibo.oauth2 import Secret
from udibo.oauth2.bff import (
    CookieOptions,
    EncryptedCookieAuthRequestStorage,
    EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory,
    SessionData,
)
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Response

from ._bff import (
    TEST_USER,
    App,
    Fixture,
    body_json,
    build_fixture,
    cookie_value,
    header,
    jar,
    set_cookies,
)

SECRET = "test-secret-at-least-32-bytes-long!!"
COOKIE_NAME = "oauth2_auth_request"
MALFORMED = ("not-a-real-cookie", "%E0%A4%A", "!!!", "AAAAAAAAAAAAAAAAAA", "x" * 4000)


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def isolate(fixture: Fixture, *, stateless_auth_requests: bool) -> App:
    """One instance as a separate process builds it: its own client and stores."""
    return App(
        fixture.make_bff(
            client=fixture.direct_client(),
            session_store=EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock),
            auth_request_storage=EncryptedCookieAuthRequestStorage(
                secret=SECRET, cookie=CookieOptions(secure=False), clock=fixture.clock
            )
            if stateless_auth_requests
            else MemoryAuthRequestStorageFactory(clock=fixture.clock),
        )
    )


def browser_cookies(response: Response) -> list[str]:
    return [pair for pair in jar(response) if not pair.endswith("=")]


def callback_path(url: str) -> str:
    parsed = URL(url)
    return parsed.pathname + parsed.search


async def sign_in(fixture: Fixture, *, stateless: bool) -> Response:
    login = await isolate(fixture, stateless_auth_requests=stateless).request("/auth/login")
    assert login.status == 302
    callback = await fixture.authorize(header(login, "location") or "")
    return await isolate(fixture, stateless_auth_requests=stateless).request(
        callback_path(callback), cookies=browser_cookies(login)
    )


async def test_completes_when_the_pending_request_rides_in_a_cookie(fixture: Fixture) -> None:
    response = await sign_in(fixture, stateless=True)
    assert response.status == 302
    assert header(response, "location") == "/home"


async def test_fails_when_the_pending_request_lives_in_another_instances_memory(
    fixture: Fixture,
) -> None:
    response = await sign_in(fixture, stateless=False)
    assert response.status == 400
    assert body_json(response)["error"] == "invalid_grant"


async def session_cookie(fixture: Fixture) -> str:
    now = fixture.clock.now()
    return await EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock).create(
        SessionData(
            tokens=TokenBundle(access_token=Secret("access")),
            refresh_token=Secret("refresh"),
            user={"sub": TEST_USER.id},
            created_at=now,
            updated_at=now,
        )
    )


async def pending_sign_in_cookie(fixture: Fixture) -> str:
    login = await isolate(fixture, stateless_auth_requests=True).request("/auth/login")
    value = cookie_value(login, COOKIE_NAME)
    assert value is not None
    return value


class TestOneSecretGivenToBothEncryptedCookieStores:
    async def test_opens_no_session_from_a_pending_sign_in_cookie(self, fixture: Fixture) -> None:
        sessions = EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock)
        assert await sessions.read(await pending_sign_in_cookie(fixture)) is None

    async def test_answers_the_probe_signed_out_for_a_pending_sign_in_cookie(
        self, fixture: Fixture
    ) -> None:
        response = await isolate(fixture, stateless_auth_requests=True).request(
            "/auth/session", cookies=[f"oauth2_session={await pending_sign_in_cookie(fixture)}"]
        )
        assert response.status == 200
        assert body_json(response) == {"isAuthenticated": False, "user": None}

    async def test_refuses_a_callback_whose_pending_sign_in_cookie_carries_a_session(
        self, fixture: Fixture
    ) -> None:
        app = isolate(fixture, stateless_auth_requests=True)
        login = await app.request("/auth/login")
        callback = await fixture.authorize(header(login, "location") or "")
        session = await session_cookie(fixture)
        cookies = [
            f"{COOKIE_NAME}={session}" if pair.startswith(f"{COOKIE_NAME}=") else pair
            for pair in browser_cookies(login)
        ]
        assert f"{COOKIE_NAME}={session}" in cookies
        response = await app.request(callback_path(callback), cookies=cookies)
        assert response.status == 400
        assert body_json(response)["error"] == "invalid_grant"


class TestRoutesGivenAMalformedEncryptedCookie:
    @pytest.mark.parametrize("value", MALFORMED)
    async def test_answers_the_session_probe_signed_out(self, fixture: Fixture, value: str) -> None:
        response = await isolate(fixture, stateless_auth_requests=True).request(
            "/auth/session", cookies=[f"oauth2_session={value}"]
        )
        assert response.status == 200
        assert body_json(response) == {"isAuthenticated": False, "user": None}

    @pytest.mark.parametrize("value", MALFORMED)
    async def test_signs_out_and_clears_the_session_cookie(
        self, fixture: Fixture, value: str
    ) -> None:
        response = await isolate(fixture, stateless_auth_requests=True).request(
            "/auth/logout", cookies=[f"oauth2_session={value}"]
        )
        assert response.status == 302
        assert cookie_value(response, "oauth2_session") is None
        assert any(c.startswith("oauth2_session=;") for c in set_cookies(response))

    @pytest.mark.parametrize("value", MALFORMED)
    async def test_refuses_the_callback_with_invalid_grant(
        self, fixture: Fixture, value: str
    ) -> None:
        app = isolate(fixture, stateless_auth_requests=True)
        login = await app.request("/auth/login")
        callback = await fixture.authorize(header(login, "location") or "")
        cookies = [
            f"{COOKIE_NAME}={value}" if pair.startswith(f"{COOKIE_NAME}=") else pair
            for pair in browser_cookies(login)
        ]
        response = await app.request(callback_path(callback), cookies=cookies)
        assert response.status == 400
        assert body_json(response)["error"] == "invalid_grant"

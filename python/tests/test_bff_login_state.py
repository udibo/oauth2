"""Ported from the ``login-state binding`` and ``cache headers`` cases of
``typescript/src/adapters/hono/bff/bff.test.ts``.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from udibo.oauth2 import Secret
from udibo.oauth2.bff import BffCookieOptions, MemorySessionStore, SessionData, SessionMode
from udibo.oauth2.client.storage import TokenBundle

from ._bff import (
    ISSUER,
    App,
    Fixture,
    begin_login,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    header,
    jar,
    login_cookie,
    set_cookies,
)


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


async def test_binds_the_state_with_an_http_only_lax_cookie_with_a_max_age(
    fixture: Fixture,
) -> None:
    bff = fixture.make_bff()
    response = await App(bff).request("/auth/login")
    cookie = next(
        c for c in set_cookies(response) if c.startswith(f"{bff.login_state_cookie_name}=")
    )
    for attribute in ("HttpOnly", "SameSite=Lax", "Max-Age=600", "Path=/"):
        assert attribute in cookie


async def test_names_the_login_state_cookie_host_prefixed_by_default(fixture: Fixture) -> None:
    bff = fixture.make_bff(cookie=None)
    assert bff.login_state_cookie_name == "__Host-oauth2_login_state"


async def test_honors_login_state_ttl_as_the_cookies_max_age(fixture: Fixture) -> None:
    bff = fixture.make_bff(login_state_ttl=timedelta(seconds=90))
    response = await App(bff).request("/auth/login")
    assert "Max-Age=90" in "\n".join(set_cookies(response))


async def test_rejects_a_callback_without_the_login_state_cookie(fixture: Fixture) -> None:
    app = App(fixture.make_bff())
    begun = await begin_login(fixture, app)
    response = await app.request(begun.callback_path)
    assert response.status == 400
    assert body_json(response) == {
        "error": "invalid_request",
        "error_description": "state was not started in this browser",
    }
    assert cookie_value(response, "oauth2_session") is None


async def test_rejects_a_callback_whose_login_state_is_another_browsers(
    fixture: Fixture,
) -> None:
    app = App(fixture.make_bff())
    attacker = await begin_login(fixture, app)
    victim = await begin_login(fixture, app)
    response = await app.request(attacker.callback_path, cookies=victim.cookies)
    assert response.status == 400
    assert body_json(response)["error"] == "invalid_request"
    assert cookie_value(response, "oauth2_session") is None


async def test_attaches_nothing_to_a_shared_session_when_the_state_is_unvouched(
    fixture: Fixture,
) -> None:
    store = MemorySessionStore(clock=fixture.clock)
    now = fixture.clock.now()
    app_session = await store.create(
        SessionData(tokens=TokenBundle(access_token=Secret("")), created_at=now, updated_at=now)
    )
    app = App(
        fixture.make_bff(
            session_store=store,
            session_mode=SessionMode.SHARED,
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
    )
    attacker = await begin_login(fixture, app)
    response = await app.request(attacker.callback_path, cookies=[f"session_id={app_session}"])
    assert response.status == 400
    stored = await store.read(app_session)
    assert stored is not None
    assert stored.tokens.access_token.expose() == ""


async def test_clears_the_login_state_cookie_once_the_callback_completes(
    fixture: Fixture,
) -> None:
    bff = fixture.make_bff()
    response = await complete_login(fixture, App(bff))
    assert response.status == 302
    cleared = next(
        c for c in set_cookies(response) if c.startswith(f"{bff.login_state_cookie_name}=")
    )
    assert "Max-Age=0" in cleared


async def test_refuses_to_replay_a_consumed_state(fixture: Fixture) -> None:
    app = App(fixture.make_bff())
    begun = await begin_login(fixture, app)
    first = await app.request(begun.callback_path, cookies=begun.cookies)
    assert first.status == 302
    replay = await app.request(begun.callback_path, cookies=jar(first))
    assert replay.status == 400
    assert body_json(replay)["error"] == "invalid_request"


async def test_keeps_sign_ins_started_in_several_tabs_completable(fixture: Fixture) -> None:
    app = App(fixture.make_bff())
    first_tab = await begin_login(fixture, app, "/auth/login?return_to=/first")
    second_tab = await app.request("/auth/login?return_to=/second", cookies=first_tab.cookies)
    second_callback = await fixture.authorize(header(second_tab, "location") or "")
    second = await app.request(second_callback.removeprefix(ISSUER), cookies=jar(second_tab))
    assert header(second, "location") == "/second"
    first = await app.request(first_tab.callback_path, cookies=jar(second))
    assert header(first, "location") == "/first"


async def test_keeps_at_most_three_pending_sign_ins(fixture: Fixture) -> None:
    app = App(fixture.make_bff())
    cookies: list[str] = []
    begun: list[str] = []
    for _ in range(4):
        login = await app.request("/auth/login", cookies=cookies)
        cookies = jar(login)
        begun.append(await fixture.authorize(header(login, "location") or ""))
    assert len(cookies[0].split("=", 1)[1].split(".")) == 3
    oldest = await app.request(begun[0].removeprefix(ISSUER), cookies=cookies)
    assert oldest.status == 400
    newest = await app.request(begun[3].removeprefix(ISSUER), cookies=cookies)
    assert newest.status == 302


async def test_marks_every_auth_route_no_store_and_vary_cookie(fixture: Fixture) -> None:
    app = App(fixture.make_bff())
    cookie = await login_cookie(fixture, app)
    responses = {
        "login": await app.request("/auth/login"),
        "callback": await app.request("/auth/callback"),
        "session": await app.request("/auth/session", cookies=[cookie]),
        "logout": await app.request(
            "/auth/logout", headers={"sec-fetch-site": "same-origin"}, cookies=[cookie]
        ),
    }
    for route, response in responses.items():
        assert header(response, "cache-control") == "no-store", route
        assert header(response, "vary") == "Cookie", route

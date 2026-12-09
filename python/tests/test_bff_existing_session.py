"""Ported from the ``a sign-in in a browser that already holds a session`` and
``session-sharing mode`` cases of ``typescript/src/adapters/hono/bff/bff.test.ts``.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import replace
from datetime import timedelta
from typing import Any

import pytest
from ada_url import URL

from udibo.oauth2 import AuthenticationContext, Secret, User
from udibo.oauth2.bff import (
    BffCookieOptions,
    EncryptedCookieSessionStore,
    MemorySessionStore,
    SameSite,
    SessionData,
    SessionMode,
)
from udibo.oauth2.client import AuthRequestRecord
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import AuthenticatedUser, LocalAuthServerTransport
from udibo.oauth2.transport import HttpLimits

from ._bff import (
    ISSUER,
    TEST_CLIENT,
    TEST_USER,
    TOKEN_URL,
    App,
    Echo,
    Fixture,
    begin_login,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    header,
    jar,
    seed_session,
    set_cookies,
)

HEX_HASH = r"[0-9a-f]{64}"


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


class LiveSessionStore(MemorySessionStore):
    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.live: list[str] = []
        self.fail_create = False
        self.fail_destroy = False
        self.fail_read = False
        self.reads: list[str] = []
        self.destroyed: list[str] = []

    async def create(self, data: SessionData) -> str:
        if self.fail_create:
            raise RuntimeError("store unavailable")
        value = await super().create(data)
        self.live.append(value)
        return value

    async def read(self, cookie_value: str) -> SessionData | None:
        self.reads.append(cookie_value)
        if self.fail_read:
            raise RuntimeError("store unavailable")
        return await super().read(cookie_value)

    async def destroy(self, cookie_value: str) -> None:
        self.destroyed.append(cookie_value)
        if self.fail_destroy:
            raise RuntimeError("store unavailable")
        await super().destroy(cookie_value)
        if cookie_value in self.live:
            self.live.remove(cookie_value)


def live_store(fixture: Fixture) -> LiveSessionStore:
    return LiveSessionStore(clock=fixture.clock)


async def opened(fixture: Fixture, app: App) -> str:
    value = cookie_value(await complete_login(fixture, app), "oauth2_session")
    assert value is not None
    return value


async def sign_in_again(
    fixture: Fixture, app: App, earlier: str, login_path: str = "/auth/login"
) -> Response:
    return await complete_login(fixture, app, login_path, cookies=[f"oauth2_session={earlier}"])


async def probe(app: App, value: str) -> bool:
    response = await app.request("/auth/session", cookies=[f"oauth2_session={value}"])
    return bool(body_json(response)["isAuthenticated"])


async def sign_in_again_without_callback_cookie(
    fixture: Fixture, app: App, earlier: str, callback_cookie: str | None = None
) -> Response:
    login = await app.request("/auth/login", cookies=[f"oauth2_session={earlier}"])
    callback = await fixture.authorize(header(login, "location") or "")
    extra = [f"oauth2_session={callback_cookie}"] if callback_cookie else []
    return await app.request(callback.removeprefix(ISSUER), cookies=[*jar(login), *extra])


class RecordingStorage:
    def __init__(self) -> None:
        self.by_state: dict[str, AuthRequestRecord] = {}
        self.records: list[AuthRequestRecord] = []

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        return self.by_state.get(state)

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        self.by_state[state] = record
        self.records.append(record)

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        return self.by_state.pop(state, None)

    async def delete(self, state: str, /) -> None:
        self.by_state.pop(state, None)

    async def clear(self) -> None:
        self.by_state.clear()

    def for_request(self, cookies: object) -> RecordingStorage:
        return self


def failing_resolve_user(flag: dict[str, bool]) -> Any:
    def resolve(_tokens: TokenBundle, user: Any) -> Any:
        if flag["down"]:
            raise RuntimeError("directory unavailable")
        return user

    return resolve


class TestASignInInABrowserThatHoldsASession:
    async def test_destroys_the_session_it_replaces(self, fixture: Fixture) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        response = await sign_in_again(fixture, app, earlier)
        assert response.status == 302
        current = cookie_value(response, "oauth2_session")
        assert current is not None
        assert current != earlier
        assert await store.read(earlier) is None
        assert not await probe(app, earlier)
        assert await probe(app, current)
        assert store.live == [current]

    async def test_destroys_the_session_held_at_login_when_the_callback_lacks_its_cookie(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        response = await sign_in_again_without_callback_cookie(fixture, app, earlier)
        assert response.status == 302
        current = cookie_value(response, "oauth2_session")
        assert current is not None
        assert not await probe(app, earlier)
        assert await probe(app, current)
        assert store.live == [current]

    async def test_destroys_both_the_session_held_at_login_and_the_callbacks(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        at_login = await opened(fixture, app)
        at_callback = await opened(fixture, app)
        response = await sign_in_again_without_callback_cookie(fixture, app, at_login, at_callback)
        current = cookie_value(response, "oauth2_session")
        assert not await probe(app, at_login)
        assert not await probe(app, at_callback)
        assert store.live == [current]

    async def test_records_only_a_live_session_of_a_stateful_store_in_own_mode(
        self, fixture: Fixture
    ) -> None:
        storage = RecordingStorage()
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store, auth_request_storage=storage))
        live = await opened(fixture, app)
        for value in (live, "not-a-session", "x" * 600):
            await app.request("/auth/login", cookies=[f"oauth2_session={value}"])
        replaced = [record.replaces_session for record in storage.records[1:]]
        assert [None if r is None else r.expose() for r in replaced] == [live, None, None]

    @pytest.mark.parametrize("mode", ["stateless", "shared"])
    async def test_records_no_session_for_a_stateless_store_or_in_shared_mode(
        self, fixture: Fixture, mode: str
    ) -> None:
        storage = RecordingStorage()
        options: dict[str, Any] = (
            {
                "session_store": EncryptedCookieSessionStore(
                    secret=os.urandom(32), clock=fixture.clock
                )
            }
            if mode == "stateless"
            else {"session_mode": SessionMode.SHARED}
        )
        bff = fixture.make_bff(auth_request_storage=storage, **options)
        cookie = await seed_session(bff, user={"sub": TEST_USER.id})
        await App(bff).request("/auth/login", cookies=[cookie])
        assert storage.records[-1].replaces_session is None

    async def test_leaves_no_session_once_the_replacing_session_signs_out(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        current = cookie_value(
            await sign_in_again(fixture, app, earlier, "/auth/login?return_to=/switched"),
            "oauth2_session",
        )
        assert current is not None
        out = await app.request(
            "/auth/logout",
            cookies=[f"oauth2_session={current}"],
            headers={"sec-fetch-site": "none"},
        )
        assert out.status == 302
        assert store.live == []
        assert not await probe(app, earlier)
        assert not await probe(app, current)

    async def test_does_not_revoke_the_replaced_sessions_refresh_token(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        data = await store.read(earlier)
        assert data is not None
        assert data.refresh_token is not None
        await sign_in_again(fixture, app, earlier)
        token_service = fixture.services.token_service
        assert await token_service.get_refresh_token(data.refresh_token.expose()) is not None

    async def test_keeps_the_session_when_the_server_returns_an_error(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        begun = await begin_login(fixture, app)
        response = await app.request(
            f"/auth/callback?error=invalid_request&state={begun.state}",
            cookies=[f"oauth2_session={earlier}", *begun.cookies],
        )
        assert response.status == 400
        assert await probe(app, earlier)
        assert store.live == [earlier]

    async def test_keeps_the_session_when_the_code_exchange_fails(self, fixture: Fixture) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        begun = await begin_login(fixture, app)
        response = await app.request(
            f"/auth/callback?code=nope&state={begun.state}",
            cookies=[f"oauth2_session={earlier}", *begun.cookies],
        )
        assert response.status == 400
        assert await probe(app, earlier)
        assert store.live == [earlier]

    async def test_keeps_the_session_when_the_state_was_not_started_here(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        begun = await begin_login(fixture, app)
        response = await app.request(begun.callback_path, cookies=[f"oauth2_session={earlier}"])
        assert response.status == 400
        assert await probe(app, earlier)
        assert store.live == [earlier]

    @pytest.mark.parametrize("cookie_less", [False, True])
    async def test_keeps_the_session_when_resolve_user_fails(
        self, fixture: Fixture, cookie_less: bool
    ) -> None:
        store = live_store(fixture)
        flag = {"down": False}
        app = App(fixture.make_bff(session_store=store, resolve_user=failing_resolve_user(flag)))
        earlier = await opened(fixture, app)
        flag["down"] = True
        response = (
            await sign_in_again_without_callback_cookie(fixture, app, earlier)
            if cookie_less
            else await sign_in_again(fixture, app, earlier)
        )
        assert response.status == 400
        assert await probe(app, earlier)
        assert store.live == [earlier]

    @pytest.mark.parametrize("cookie_less", [False, True])
    async def test_keeps_only_the_earlier_session_when_destroying_it_fails(
        self, fixture: Fixture, cookie_less: bool
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        store.fail_destroy = True
        response = (
            await sign_in_again_without_callback_cookie(fixture, app, earlier)
            if cookie_less
            else await sign_in_again(fixture, app, earlier)
        )
        assert response.status == 400
        assert store.live == [earlier]

    async def test_keeps_the_session_held_at_login_when_max_age_refuses_the_callback(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        now = int(fixture.clock.now().timestamp())

        def segment(value: object) -> str:
            return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

        stale = (
            f"{segment({'alg': 'ES256'})}."
            + segment(
                {
                    "iss": ISSUER,
                    "sub": TEST_USER.id,
                    "aud": TEST_CLIENT.id,
                    "exp": now + 3600,
                    "auth_time": now - 3600,
                }
            )
            + ".sig"
        )
        inner = LocalAuthServerTransport(fixture.server)

        class StaleIdToken:
            async def send(self, request: Request, limits: HttpLimits, /) -> Response:
                response = await inner.send(request, limits)
                if request.url != TOKEN_URL or response.status != 200:
                    return response
                body = {**json.loads(response.body), "id_token": stale}
                return replace(response, body=json.dumps(body).encode())

        refusing = App(
            fixture.make_bff(
                session_store=store,
                extra_params={"max_age": "300"},
                client=fixture.direct_client(transport=StaleIdToken()),
            )
        )
        login = await refusing.request("/auth/login", cookies=[f"oauth2_session={earlier}"])

        async def sign_in(_request: Request, _authentication: Any) -> AuthenticatedUser[User]:
            return AuthenticatedUser(
                user=TEST_USER,
                authentication_context=AuthenticationContext(auth_time=now),
                reauthenticated=True,
            )

        authorized = await fixture.server.handle_authorize_request(
            Request(method="GET", url=header(login, "location") or ""), sign_in
        )
        callback = header(authorized, "location") or ""
        assert "code=" in URL(callback).search
        response = await refusing.request(callback.removeprefix(ISSUER), cookies=jar(login))
        assert response.status == 400
        body = body_json(response)
        assert body["error"] == "login_required"
        assert "older than the max_age" in body["error_description"]
        assert await probe(app, earlier)
        assert store.live == [earlier]

    async def test_does_not_read_or_record_a_cookie_longer_than_a_session_id(
        self, fixture: Fixture
    ) -> None:
        storage = RecordingStorage()
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store, auth_request_storage=storage))
        await app.request("/auth/login", cookies=["oauth2_session=" + "x" * 600])
        assert store.reads == []
        assert storage.records[-1].replaces_session is None

    async def test_records_the_session_it_could_not_read(self, fixture: Fixture) -> None:
        storage = RecordingStorage()
        store = live_store(fixture)
        store.fail_read = True
        app = App(fixture.make_bff(session_store=store, auth_request_storage=storage))
        response = await app.request("/auth/login", cookies=["oauth2_session=session-id"])
        assert response.status == 302
        replaced = storage.records[-1].replaces_session
        assert replaced is not None
        assert replaced.expose() == "session-id"

    async def test_leaves_the_browser_signed_out_when_creating_the_replacement_fails(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        store.fail_create = True
        response = await sign_in_again(fixture, app, earlier)
        assert response.status == 400
        assert not await probe(app, earlier)
        assert store.live == []

    async def test_signs_in_when_the_cookie_names_no_session(self, fixture: Fixture) -> None:
        store = live_store(fixture)
        app = App(fixture.make_bff(session_store=store))
        response = await sign_in_again(fixture, app, "not-a-session")
        assert response.status == 302
        current = cookie_value(response, "oauth2_session")
        assert current is not None
        assert await probe(app, current)
        assert store.live == [current]

    async def test_signs_in_over_a_stateless_session(self, fixture: Fixture) -> None:
        store = EncryptedCookieSessionStore(secret=os.urandom(32), clock=fixture.clock)
        app = App(fixture.make_bff(session_store=store))
        earlier = await opened(fixture, app)
        response = await sign_in_again(fixture, app, earlier)
        assert response.status == 302
        current = cookie_value(response, "oauth2_session")
        assert current is not None
        assert current != earlier
        assert await probe(app, current)


class StrictCookieBrowser:
    """A browser that keeps cookies and leaves the SameSite=Strict session off a callback."""

    def __init__(self) -> None:
        self.jar: dict[str, str] = {}

    def keep(self, response: Response) -> None:
        for line in set_cookies(response):
            pair, *attributes = line.split(";")
            name, _, value = pair.partition("=")
            if any(attribute.strip().lower() == "max-age=0" for attribute in attributes):
                self.jar.pop(name.strip(), None)
            else:
                self.jar[name.strip()] = value

    def cookie(self, name: str) -> str | None:
        return self.jar.get(name)

    def cookies(self, with_session: bool) -> list[str]:
        return [
            f"{name}={value}"
            for name, value in self.jar.items()
            if with_session or name != "oauth2_session"
        ]


class StrictSignIns:
    """Helpers for sign-ins in a browser that leaves the SameSite=Strict session off callbacks."""

    def strict_app(self, fixture: Fixture, **extra: Any) -> App:
        extra.setdefault("cookie", BffCookieOptions(secure=False, same_site=SameSite.STRICT))
        return App(fixture.make_bff(**extra))

    async def start(
        self, fixture: Fixture, app: App, browser: StrictCookieBrowser, with_session: bool
    ) -> str:
        login = await app.request("/auth/login", cookies=browser.cookies(with_session))
        browser.keep(login)
        return (await fixture.authorize(header(login, "location") or "")).removeprefix(ISSUER)

    async def finish(self, app: App, browser: StrictCookieBrowser, path: str) -> Response:
        response = await app.request(path, cookies=browser.cookies(False))
        browser.keep(response)
        return response


class TestParallelSignInsWithoutTheSessionCookie(StrictSignIns):
    async def test_destroys_the_session_an_earlier_callback_opened(self, fixture: Fixture) -> None:
        store = live_store(fixture)
        app = self.strict_app(fixture, session_store=store)
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        second = await self.start(fixture, app, browser, False)
        assert (await self.finish(app, browser, first)).status == 302
        earlier = browser.cookie("oauth2_session")
        assert (await self.finish(app, browser, second)).status == 302
        current = browser.cookie("oauth2_session")
        assert earlier is not None
        assert current != earlier
        assert await store.read(earlier) is None
        assert store.live == [current]

    async def test_destroys_the_held_session_and_the_one_an_earlier_callback_opened(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = self.strict_app(fixture, session_store=store)
        browser = StrictCookieBrowser()
        browser.keep(await complete_login(fixture, app))
        held = browser.cookie("oauth2_session")
        first = await self.start(fixture, app, browser, True)
        second = await self.start(fixture, app, browser, True)
        await self.finish(app, browser, first)
        earlier = browser.cookie("oauth2_session")
        await self.finish(app, browser, second)
        assert held is not None
        assert earlier is not None
        assert not await probe(app, held)
        assert not await probe(app, earlier)
        assert store.live == [browser.cookie("oauth2_session")]

    async def test_tracks_the_newest_session_across_a_sign_in_started_elsewhere(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        app = self.strict_app(fixture, session_store=store)
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        second = await self.start(fixture, app, browser, False)
        await self.finish(app, browser, first)
        third = await self.start(fixture, app, browser, False)
        await self.finish(app, browser, second)
        await self.finish(app, browser, third)
        assert store.live == [browser.cookie("oauth2_session")]
        assert browser.cookie("oauth2_login_state") is None

    async def test_keeps_the_earlier_session_when_the_later_callback_fails(
        self, fixture: Fixture
    ) -> None:
        store = live_store(fixture)
        flag = {"down": False}
        app = self.strict_app(fixture, session_store=store, resolve_user=failing_resolve_user(flag))
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        second = await self.start(fixture, app, browser, False)
        third = await self.start(fixture, app, browser, False)
        await self.finish(app, browser, first)
        earlier = browser.cookie("oauth2_session")
        assert earlier is not None
        flag["down"] = True
        assert (await self.finish(app, browser, second)).status == 400
        assert await probe(app, earlier)
        assert store.live == [earlier]
        flag["down"] = False
        await self.finish(app, browser, third)
        assert store.live == [browser.cookie("oauth2_session")]

    @pytest.mark.parametrize(
        "record",
        [
            "s",
            "s%%%",
            "s_w",
            "s" + "A" * 4096,
            "s" + base64.b64encode(b"x" * 513).decode().replace("=", ""),
            "s" + base64.urlsafe_b64encode(b"\xff\xfe").decode().rstrip("="),
            "s!!",
        ],
    )
    async def test_ignores_a_recorded_session_it_cannot_read(
        self, fixture: Fixture, record: str
    ) -> None:
        store = live_store(fixture)
        app = self.strict_app(fixture, session_store=store)
        browser = StrictCookieBrowser()
        pending = await self.start(fixture, app, browser, False)
        browser.jar["oauth2_login_state"] += f".{record}"
        assert (await self.finish(app, browser, pending)).status == 302
        assert store.destroyed == []
        assert store.live == [browser.cookie("oauth2_session")]

    async def test_destroys_no_recorded_session_in_shared_mode(self, fixture: Fixture) -> None:
        store = live_store(fixture)
        app = self.strict_app(fixture, session_store=store, session_mode=SessionMode.SHARED)
        planted = await opened(fixture, app)
        browser = StrictCookieBrowser()
        pending = await self.start(fixture, app, browser, False)
        encoded = base64.urlsafe_b64encode(planted.encode()).decode().rstrip("=")
        browser.jar["oauth2_login_state"] += f".s{encoded}"
        assert (await self.finish(app, browser, pending)).status == 302
        assert await probe(app, planted)

    @pytest.mark.parametrize("variant", ["stateless", "browser-session cookie", "lax", "shared"])
    async def test_never_writes_the_session_id_into_the_login_state_cookie(
        self, fixture: Fixture, variant: str
    ) -> None:
        variants: dict[str, dict[str, Any]] = {
            "stateless": {
                "session_store": EncryptedCookieSessionStore(
                    secret="0123456789abcdef0123456789abcdef", clock=fixture.clock
                )
            },
            "browser-session cookie": {
                "session_store": live_store(fixture),
                "cookie": BffCookieOptions(
                    secure=False, same_site=SameSite.STRICT, max_age="session"
                ),
            },
            "lax": {
                "session_store": live_store(fixture),
                "cookie": BffCookieOptions(secure=False, same_site=SameSite.LAX),
            },
            "shared": {"session_mode": SessionMode.SHARED},
        }
        options = variants[variant]
        app = self.strict_app(fixture, **options)
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        await self.start(fixture, app, browser, False)
        await self.finish(app, browser, first)
        assert browser.cookie("oauth2_session") is not None
        assert re.fullmatch(HEX_HASH, browser.cookie("oauth2_login_state") or "")

    async def test_records_the_new_session_in_the_login_state_cookie(
        self, fixture: Fixture
    ) -> None:
        app = self.strict_app(fixture, session_store=live_store(fixture))
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        await self.start(fixture, app, browser, False)
        await self.finish(app, browser, first)
        state = browser.cookie("oauth2_login_state") or ""
        hashes, recorded = state.split(".")
        session = browser.cookie("oauth2_session") or ""
        expected = base64.urlsafe_b64encode(session.encode()).decode().rstrip("=")
        assert recorded == f"s{expected}"
        assert len(hashes) == 64


class TestARefreshRotatingTheRecordedSession(StrictSignIns):
    """The parallel sign-in cases where a refresh rotates the session first."""

    def api_app(self, fixture: Fixture, store: MemorySessionStore) -> App:
        fixture.short_lived_access_tokens()
        bff = fixture.make_bff(
            session_store=store,
            refresh_skew=timedelta(seconds=60),
            cookie=BffCookieOptions(secure=False, same_site=SameSite.STRICT),
        )
        guarded = fixture.resource_server().asgi_middleware(Echo())
        return App(bff, bff.asgi(bff.attach_token(guarded)))

    async def test_follows_the_session_to_the_value_a_refresh_rotates_it_to(
        self, fixture: Fixture
    ) -> None:
        class RotatingStore(LiveSessionStore):
            async def update(self, cookie_value: str, data: SessionData) -> str:
                await super().update(cookie_value, data)
                rotated = await self.create(data)
                await self.destroy(cookie_value)
                return rotated

        store = RotatingStore(clock=fixture.clock)
        app = self.api_app(fixture, store)
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        second = await self.start(fixture, app, browser, False)
        await self.finish(app, browser, first)
        opened_value = browser.cookie("oauth2_session")
        response = await app.request("/api/me", cookies=browser.cookies(True))
        assert response.status == 200
        browser.keep(response)
        rotated = browser.cookie("oauth2_session")
        assert rotated is not None
        assert rotated != opened_value
        await self.finish(app, browser, second)
        assert not await probe(app, rotated)
        assert store.live == [browser.cookie("oauth2_session")]

    async def test_drops_the_recorded_session_rotated_to_a_value_too_long_to_record(
        self, fixture: Fixture
    ) -> None:
        class LongRotatingStore(LiveSessionStore):
            async def update(self, cookie_value: str, data: SessionData) -> str:
                await super().update(cookie_value, data)
                return f"{cookie_value}{'x' * 600}"

        app = self.api_app(fixture, LongRotatingStore(clock=fixture.clock))
        browser = StrictCookieBrowser()
        first = await self.start(fixture, app, browser, False)
        await self.start(fixture, app, browser, False)
        await self.finish(app, browser, first)
        response = await app.request("/api/me", cookies=browser.cookies(True))
        assert response.status == 200
        browser.keep(response)
        assert re.fullmatch(r"[0-9a-f]{64}", browser.cookie("oauth2_login_state") or "")


class TestSessionSharingMode:
    async def test_attaches_tokens_to_the_apps_existing_session(self, fixture: Fixture) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        now = fixture.clock.now()
        app_session = await store.create(
            SessionData(tokens=TokenBundle(access_token=Secret("")), created_at=now, updated_at=now)
        )
        bff = fixture.make_bff(
            session_store=store,
            session_mode=SessionMode.SHARED,
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        response = await complete_login(
            fixture,
            App(bff),
            "/auth/login?return_to=/welcome",
            cookies=[f"session_id={app_session}"],
        )
        assert response.status == 302
        assert cookie_value(response, "session_id") is None
        stored = await store.read(app_session)
        assert stored is not None
        assert stored.tokens.access_token.expose() != ""

    async def test_creates_a_session_when_no_cookie_reaches_the_callback(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            session_mode=SessionMode.SHARED,
            session_max_age=timedelta(minutes=1),
            cookie=BffCookieOptions(name="session_id", secure=False),
        )
        response = await complete_login(fixture, App(bff))
        assert response.status == 302
        assert cookie_value(response, "session_id")

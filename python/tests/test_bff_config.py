"""Ported from ``typescript/src/adapters/hono/bff/bff.test.ts``: store
configuration, session cookie size, the auth-request factories and
``loginContinuation``.

The TypeScript cases for a missing ``sessionStore`` or ``authRequestStorage``
are Python's required keyword arguments: leaving one out is a ``TypeError``
from the call itself.
"""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

import pytest

from udibo.oauth2 import Secret
from udibo.oauth2.bff import (
    Bff,
    BffCallbackError,
    BffCookieOptions,
    BffPaths,
    CookieOptions,
    EncryptedCookieAuthRequestStorage,
    EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
    SessionCookieTooLargeError,
    SessionData,
    SessionMode,
)
from udibo.oauth2.bff.testing import create_test_session, read_test_session
from udibo.oauth2.client import DirectClient, ExchangeResult, MemoryAuthRequestStorage
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request, Response

from ._bff import (
    ES256,
    ML_DSA_44,
    TEST_USER,
    App,
    Echo,
    Fixture,
    SizedTokens,
    begin_login,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    header,
    jar,
    set_cookies,
    sized_tokens,
)

SHARED_SECRET = "a-secret-every-instance-shares-32-bytes!"
SECRET = "a-session-secret-of-at-least-32-bytes!!"


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def _id_only(_tokens: TokenBundle, _claims: object) -> dict[str, object]:
    return {"id": TEST_USER.id}


class TestStoreConfiguration:
    def instance(self, fixture: Fixture) -> App:
        """One BFF as a separate process would build it, sharing only configuration."""
        return App(
            fixture.make_bff(
                client=fixture.direct_client(),
                resolve_user=_id_only,
                session_store=EncryptedCookieSessionStore(
                    secret=SHARED_SECRET, clock=fixture.clock
                ),
                auth_request_storage=EncryptedCookieAuthRequestStorage(
                    secret=SHARED_SECRET,
                    cookie=CookieOptions(secure=False),
                    clock=fixture.clock,
                ),
            )
        )

    async def test_completes_a_sign_in_started_on_one_instance_on_another(
        self, fixture: Fixture
    ) -> None:
        first, second, third = (self.instance(fixture) for _ in range(3))
        login = await first.request("/auth/login?return_to=/dashboard")
        assert login.status == 302
        location = header(login, "location")
        assert location is not None
        callback = await fixture.authorize(location)

        callback_response = await second.request(
            callback.removeprefix("http://localhost"), cookies=jar(login)
        )
        assert callback_response.status == 302
        assert header(callback_response, "location") == "/dashboard"
        session = cookie_value(callback_response, "oauth2_session")
        assert session, "the callback opened no session"

        session_response = await third.request(
            "/auth/session", cookies=[f"oauth2_session={session}"]
        )
        body = body_json(session_response)
        assert body["isAuthenticated"] is True
        assert body["user"] == {"id": TEST_USER.id}

    async def test_refuses_a_client_built_with_dpop(self, fixture: Fixture) -> None:
        with pytest.raises(TypeError, match="Bff needs a client without DPoP"):
            fixture.make_bff(client=fixture.direct_client(dpop=True))

    async def test_refuses_a_client_that_is_not_a_direct_client(self, fixture: Fixture) -> None:
        with pytest.raises(TypeError, match="Bff needs a DirectClient"):
            fixture.make_bff(client=object())

    async def test_refuses_a_bare_auth_request_storage_where_a_factory_is_expected(
        self, fixture: Fixture
    ) -> None:
        with pytest.raises(TypeError, match=r"for_request\(cookies\)"):
            fixture.make_bff(auth_request_storage=MemoryAuthRequestStorage())

    async def test_refuses_a_session_store_without_the_session_methods(
        self, fixture: Fixture
    ) -> None:
        with pytest.raises(TypeError, match=r"session_store must implement create\(\)"):
            fixture.make_bff(session_store=object())


@pytest.fixture
def issue_on_sign_in(monkeypatch: pytest.MonkeyPatch) -> Callable[[SizedTokens], None]:
    """Swap the tokens a sign-in's code exchange returns for ``tokens``."""

    def patch(tokens: SizedTokens) -> None:
        original = DirectClient.exchange_authorization_code

        async def exchange(self: DirectClient, *args: Any, **kwargs: Any) -> ExchangeResult:
            result = await original(self, *args, **kwargs)
            return replace(
                result,
                tokens=replace(
                    result.tokens,
                    access_token=Secret(tokens.access_token),
                    id_token=Secret(tokens.id_token),
                ),
            )

        monkeypatch.setattr(DirectClient, "exchange_authorization_code", exchange)

    return patch


class TestSessionCookieSize:
    def encrypted_cookie_bff(self, fixture: Fixture, **extra: Any) -> App:
        extra.setdefault(
            "session_store", EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock)
        )
        return App(fixture.make_bff(**extra))

    async def test_refuses_a_sign_in_whose_ml_dsa_44_tokens_would_not_fit(
        self, fixture: Fixture, issue_on_sign_in: Callable[[SizedTokens], None]
    ) -> None:
        issue_on_sign_in(sized_tokens(ML_DSA_44))
        response = await complete_login(fixture, self.encrypted_cookie_bff(fixture))
        assert response.status == 400
        assert body_json(response) == {
            "error": "server_error",
            "error_description": "the session is too large to store in a cookie",
        }
        assert cookie_value(response, "oauth2_session") is None

    async def test_passes_on_callback_error_a_cause_naming_the_size_limit_and_fix(
        self, fixture: Fixture, issue_on_sign_in: Callable[[SizedTokens], None]
    ) -> None:
        issue_on_sign_in(sized_tokens(ML_DSA_44))
        errors: list[BffCallbackError] = []

        def on_error(_request: Request, error: BffCallbackError) -> Response:
            errors.append(error)
            return Response(status=400, body=b"sign-in failed")

        await complete_login(
            fixture, self.encrypted_cookie_bff(fixture, on_callback_error=on_error)
        )
        assert len(errors) == 1
        assert errors[0].error == "server_error"
        cause = errors[0].cause
        assert isinstance(cause, SessionCookieTooLargeError)
        assert cause.limit == 3900
        assert cause.size > 3900
        assert f"{cause.size} bytes" in str(cause)
        assert "stateful SessionStore" in str(cause)

    async def test_signs_in_with_es256_tokens_in_the_session_cookie(
        self, fixture: Fixture, issue_on_sign_in: Callable[[SizedTokens], None]
    ) -> None:
        tokens = sized_tokens(ES256)
        issue_on_sign_in(tokens)
        app = self.encrypted_cookie_bff(fixture)
        response = await complete_login(fixture, app)
        assert response.status == 302
        pair = next(cookie for cookie in jar(response) if cookie.startswith("oauth2_session="))
        assert len(pair) <= 3900
        session = await app.bff.session_store.read(pair.split("=", 1)[1])
        assert session is not None
        assert session.tokens.id_token is not None
        assert session.tokens.id_token.expose() == tokens.id_token

    async def test_signs_in_with_ml_dsa_44_tokens_when_a_stateful_store_keeps_them(
        self, fixture: Fixture, issue_on_sign_in: Callable[[SizedTokens], None]
    ) -> None:
        tokens = sized_tokens(ML_DSA_44)
        issue_on_sign_in(tokens)
        app = App(fixture.make_bff())
        response = await complete_login(fixture, app)
        assert response.status == 302
        value = cookie_value(response, "oauth2_session")
        assert value is not None
        session = await app.bff.session_store.read(value)
        assert session is not None
        assert session.tokens.id_token is not None
        assert session.tokens.id_token.expose() == tokens.id_token

    async def test_destroys_a_stored_session_whose_cookie_value_would_not_fit(
        self, fixture: Fixture
    ) -> None:
        oversized = "s" * 4000
        destroyed: list[str] = []

        class Store(MemorySessionStore):
            async def create(self, data: SessionData) -> str:
                return oversized

            async def destroy(self, cookie_value: str) -> None:
                destroyed.append(cookie_value)

        response = await complete_login(
            fixture, App(fixture.make_bff(session_store=Store(clock=fixture.clock)))
        )
        assert response.status == 400
        assert oversized in destroyed
        assert cookie_value(response, "oauth2_session") is None

    async def test_keeps_the_apps_session_when_its_update_would_not_fit_in_shared_mode(
        self, fixture: Fixture, issue_on_sign_in: Callable[[SizedTokens], None]
    ) -> None:
        destroyed: list[str] = []

        class Store(EncryptedCookieSessionStore):
            async def destroy(self, cookie_value: str) -> None:
                destroyed.append(cookie_value)

        store = Store(secret=SECRET, clock=fixture.clock)
        issue_on_sign_in(sized_tokens(ML_DSA_44))
        app = App(fixture.make_bff(session_store=store, session_mode=SessionMode.SHARED))
        now = fixture.clock.now()
        seeded = await store.create(
            SessionData(
                tokens=TokenBundle(access_token=Secret("at")),
                user={"sub": TEST_USER.id},
                created_at=now,
                updated_at=now,
            )
        )
        response = await complete_login(fixture, app, cookies=[f"oauth2_session={seeded}"])
        assert response.status == 400
        assert destroyed == []
        assert cookie_value(response, "oauth2_session") is None

    class TestAtThe3900ByteLimitForNameAndValue:
        NAME = "app_session_cookie_with_a_long_name"

        async def sign_in_with_cookie_value(self, fixture: Fixture, value: str) -> Response:
            class Store(MemorySessionStore):
                async def create(self, data: SessionData) -> str:
                    return value

            app = App(
                fixture.make_bff(
                    session_store=Store(clock=fixture.clock),
                    cookie=BffCookieOptions(name=self.NAME, secure=False),
                )
            )
            return await complete_login(fixture, app)

        async def test_sends_a_cookie_of_exactly_3900_bytes(self, fixture: Fixture) -> None:
            value = "v" * (3900 - len(self.NAME) - 1)
            response = await self.sign_in_with_cookie_value(fixture, value)
            assert response.status == 302
            assert cookie_value(response, self.NAME) == value

        async def test_refuses_a_cookie_of_3901_bytes(self, fixture: Fixture) -> None:
            response = await self.sign_in_with_cookie_value(
                fixture, "v" * (3901 - len(self.NAME) - 1)
            )
            assert response.status == 400
            assert cookie_value(response, self.NAME) is None

        async def test_counts_the_value_as_it_is_percent_encoded(self, fixture: Fixture) -> None:
            response = await self.sign_in_with_cookie_value(
                fixture, "v" * (3900 - len(self.NAME) - 2) + ","
            )
            assert response.status == 400
            assert cookie_value(response, self.NAME) is None


@pytest.mark.parametrize("guard", ["attach_token", "protect"])
async def test_fails_a_refresh_whose_ml_dsa_44_tokens_would_not_fit_and_clears_the_cookie(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch, guard: str
) -> None:
    bff = fixture.make_bff(
        session_store=EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock),
        resource_server=fixture.resource_server(),
    )
    small = sized_tokens(ES256)
    cookie = await create_test_session(
        bff,
        access_token=small.access_token,
        id_token=small.id_token,
        access_token_expires_at=datetime(1970, 1, 1, tzinfo=UTC),
        refresh_token="refresh-1",
    )
    large = sized_tokens(ML_DSA_44)

    async def exchange(
        _client: DirectClient, _token: object, /, *, origin: str | None = None, **_: Any
    ) -> ExchangeResult:
        return ExchangeResult(
            tokens=TokenBundle(
                access_token=Secret(large.access_token), id_token=Secret(large.id_token)
            ),
            refresh_token=Secret("refresh-2"),
            raw={"access_token": large.access_token, "token_type": "Bearer"},
        )

    monkeypatch.setattr(DirectClient, "exchange_refresh_token", exchange)
    wrap = bff.protect if guard == "protect" else bff.attach_token
    sent: list[Response] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        if message["type"] == "http.response.start":
            sent.append(
                Response(
                    status=message["status"],
                    headers=tuple(
                        (bytes(name).decode(), bytes(value).decode())
                        for name, value in message["headers"]
                    ),
                )
            )

    with pytest.raises(SessionCookieTooLargeError):
        await wrap(Echo())(
            {
                "type": "http",
                "method": "GET",
                "scheme": "http",
                "path": "/api/me",
                "raw_path": b"/api/me",
                "query_string": b"",
                "headers": [(b"host", b"localhost"), (b"cookie", cookie.encode())],
            },
            receive,
            send,
        )
    assert [response.status for response in sent] == [500]
    session_cookies = [
        value for value in set_cookies(sent[0]) if value.startswith("oauth2_session=")
    ]
    assert len(session_cookies) == 1
    assert session_cookies[0].startswith("oauth2_session=;")
    assert "Max-Age=0" in session_cookies[0]


async def _refresh_through_the_proxy(
    bff: Bff, cookie: str, refreshed_id_token: str, monkeypatch: pytest.MonkeyPatch
) -> list[Response]:
    access_token = sized_tokens(ES256).access_token

    async def exchange(
        _client: DirectClient, _token: object, /, *, origin: str | None = None, **_: Any
    ) -> ExchangeResult:
        return ExchangeResult(
            tokens=TokenBundle(
                access_token=Secret(access_token), id_token=Secret(refreshed_id_token)
            ),
            refresh_token=Secret("refresh-2"),
            raw={"access_token": access_token, "token_type": "Bearer"},
        )

    monkeypatch.setattr(DirectClient, "exchange_refresh_token", exchange)
    sent: list[Response] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        if message["type"] == "http.response.start":
            sent.append(
                Response(
                    status=message["status"],
                    headers=tuple(
                        (bytes(name).decode(), bytes(value).decode())
                        for name, value in message["headers"]
                    ),
                )
            )

    await bff.attach_token(Echo())(
        {
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": "/api/me",
            "raw_path": b"/api/me",
            "query_string": b"",
            "headers": [(b"host", b"localhost"), (b"cookie", cookie.encode())],
        },
        receive,
        send,
    )
    return sent


async def _expired_cookie_session(
    fixture: Fixture, *, id_token: str | None, user: dict[str, Any]
) -> tuple[Bff, str]:
    bff = fixture.make_bff(
        session_store=EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock),
        resource_server=fixture.resource_server(),
    )
    cookie = await create_test_session(
        bff,
        access_token=sized_tokens(ES256).access_token,
        id_token=id_token,
        access_token_expires_at=datetime(1970, 1, 1, tzinfo=UTC),
        refresh_token="refresh-1",
        user=user,
    )
    return bff, cookie


async def test_keeps_the_iss_and_sub_of_a_held_id_token_when_a_refresh_drops_it_from_the_cookie(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    bff, cookie = await _expired_cookie_session(
        fixture, id_token=sized_tokens(ES256).id_token, user={"name": "Alex Rivera"}
    )
    sent = await _refresh_through_the_proxy(
        bff, cookie, sized_tokens(ML_DSA_44).id_token, monkeypatch
    )
    assert [response.status for response in sent] == [200]
    pair = next(value for value in jar(sent[0]) if value.startswith("oauth2_session="))
    session = await read_test_session(bff, pair)
    assert session is not None
    assert session.tokens.id_token is None
    assert (session.sub, session.iss) == (
        "9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79",
        "https://auth.example.com",
    )


async def test_a_held_id_token_that_cannot_be_decoded_leaves_iss_and_sub_unset(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    bff, cookie = await _expired_cookie_session(
        fixture, id_token="not-a-jwt", user={"name": "Alex Rivera"}
    )
    sent = await _refresh_through_the_proxy(
        bff, cookie, sized_tokens(ML_DSA_44).id_token, monkeypatch
    )
    assert [response.status for response in sent] == [200]
    pair = next(value for value in jar(sent[0]) if value.startswith("oauth2_session="))
    session = await read_test_session(bff, pair)
    assert session is not None
    assert (session.sub, session.iss) == (None, None)


class TestARefreshOfASessionHoldingNoIdToken:
    async def test_accepts_an_id_token_for_the_user_the_session_names(
        self, fixture: Fixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bff, cookie = await _expired_cookie_session(
            fixture, id_token=None, user={"sub": "9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79"}
        )
        sent = await _refresh_through_the_proxy(
            bff, cookie, sized_tokens(ML_DSA_44).id_token, monkeypatch
        )
        assert [response.status for response in sent] == [200]

    async def test_refuses_an_id_token_for_another_user(
        self, fixture: Fixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bff, cookie = await _expired_cookie_session(
            fixture, id_token=None, user={"sub": "another-user"}
        )
        sent = await _refresh_through_the_proxy(
            bff, cookie, sized_tokens(ML_DSA_44).id_token, monkeypatch
        )
        assert [response.status for response in sent] == [502]

    async def test_accepts_any_id_token_when_the_session_names_no_user(
        self, fixture: Fixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        bff, cookie = await _expired_cookie_session(
            fixture, id_token=None, user={"name": "Alex Rivera"}
        )
        sent = await _refresh_through_the_proxy(
            bff, cookie, sized_tokens(ML_DSA_44).id_token, monkeypatch
        )
        assert [response.status for response in sent] == [200]


class TestAFactoryThatReturnsNoStorage:
    async def test_refuses_the_sign_in_rather_than_use_the_clients_own_storage(
        self, fixture: Fixture
    ) -> None:
        class NoStorage:
            def for_request(self, cookies: object) -> None:
                return None

        app = App(fixture.make_bff(auth_request_storage=NoStorage()))
        with pytest.raises(
            TypeError, match=r"^Bff auth_request_storage.for_request\(cookies\) returned no storage"
        ):
            await app.request("/auth/login?return_to=/dashboard")


class TestMemoryAuthRequestStorageFactory:
    async def test_completes_a_sign_in_on_the_instance_that_started_it(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff())
        response = await complete_login(fixture, app, "/auth/login?return_to=/dashboard")
        assert response.status == 302
        assert header(response, "location") == "/dashboard"
        assert cookie_value(response, "oauth2_session")

    async def test_holds_at_most_max_entries_pending_sign_ins(self, fixture: Fixture) -> None:
        app = App(
            fixture.make_bff(
                auth_request_storage=MemoryAuthRequestStorageFactory(
                    max_entries=1, clock=fixture.clock
                )
            )
        )
        evicted = await begin_login(fixture, app)
        kept = await begin_login(fixture, app)
        evicted_response = await app.request(
            evicted.callback_path, cookies=[*evicted.cookies, *kept.cookies]
        )
        assert evicted_response.status == 400
        kept_response = await app.request(kept.callback_path, cookies=kept.cookies)
        assert kept_response.status == 302


class TestLoginContinuation:
    async def test_resumes_an_in_flight_authorize_url_unchanged(self, fixture: Fixture) -> None:
        url = "/authorize?response_type=code&client_id=bff-client&state=abc"
        assert fixture.make_bff().login_continuation(url) == url

    async def test_starts_a_fresh_login_for_a_normal_path(self, fixture: Fixture) -> None:
        assert (
            fixture.make_bff().login_continuation("/dashboard")
            == "/auth/login?return_to=%2Fdashboard"
        )

    async def test_falls_back_to_default_return_to_when_return_to_is_missing(
        self, fixture: Fixture
    ) -> None:
        assert fixture.make_bff().login_continuation(None) == "/auth/login?return_to=%2Fhome"

    @pytest.mark.parametrize("evil", ["https://evil.example/x", "//evil.example", "/\\e"])
    async def test_guards_against_open_redirects(self, fixture: Fixture, evil: str) -> None:
        assert fixture.make_bff().login_continuation(evil) == "/auth/login?return_to=%2Fhome"

    async def test_matches_the_authorize_path_exactly(self, fixture: Fixture) -> None:
        assert (
            fixture.make_bff().login_continuation("/authorized-devices")
            == "/auth/login?return_to=%2Fauthorized-devices"
        )

    async def test_falls_back_for_a_return_to_past_max_return_to_length(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(max_return_to_length=5)
        assert bff.login_continuation("/dashboard") == "/auth/login?return_to=%2Fhome"

    async def test_honors_a_custom_login_path(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(paths=BffPaths(login="/auth/signin"))
        assert bff.login_continuation("/x") == "/auth/signin?return_to=%2Fx"

    @pytest.mark.parametrize("length", [0, -1, 1.5, True])
    async def test_refuses_a_max_return_to_length_that_is_not_a_positive_integer(
        self, fixture: Fixture, length: object
    ) -> None:
        with pytest.raises(ValueError, match="max_return_to_length"):
            fixture.make_bff(max_return_to_length=length)

    async def test_accepts_an_unlimited_max_return_to_length(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(max_return_to_length=math.inf)
        assert bff.login_continuation("/x" * 3000).startswith("/auth/login?return_to=")


async def test_authenticate_raises_an_oversized_refresh_with_the_clearing_cookie(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    bff = fixture.make_bff(
        session_store=EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock),
        resource_server=fixture.resource_server(),
    )
    small, large = sized_tokens(ES256), sized_tokens(ML_DSA_44)
    cookie = await create_test_session(
        bff,
        access_token=small.access_token,
        access_token_expires_at=datetime(1970, 1, 1, tzinfo=UTC),
        refresh_token="refresh-1",
    )

    async def exchange(
        _client: DirectClient, _token: object, /, *, origin: str | None = None, **_: Any
    ) -> ExchangeResult:
        return ExchangeResult(
            tokens=TokenBundle(
                access_token=Secret(large.access_token), id_token=Secret(large.id_token)
            ),
            refresh_token=Secret("refresh-2"),
            raw={},
        )

    monkeypatch.setattr(DirectClient, "exchange_refresh_token", exchange)
    with pytest.raises(SessionCookieTooLargeError) as raised:
        await bff.authenticate(
            Request(method="GET", url="http://localhost/api/me", headers=(("cookie", cookie),))
        )
    assert len(raised.value.set_cookie_headers) == 1
    assert raised.value.set_cookie_headers[0].startswith("oauth2_session=;")

    sent: list[Any] = []

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    async def send(message: Any) -> None:
        sent.append(message)

    with pytest.raises(SessionCookieTooLargeError):
        await bff.protect(Echo())(
            {
                "type": "websocket",
                "scheme": "ws",
                "path": "/ws",
                "raw_path": b"/ws",
                "query_string": b"",
                "headers": [(b"host", b"localhost"), (b"cookie", cookie.encode())],
            },
            receive,
            send,
        )
    assert sent == [{"type": "websocket.close", "code": 1011}]

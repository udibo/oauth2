"""``Bff.attach_token``, ``Bff.protect``, ``Bff.require_scope`` and ``Bff.authenticate``.

Ported from the ``attachToken middleware`` and ``protect convenience``
describes of ``typescript/src/adapters/hono/bff/bff.test.ts``. Hono-only
cases (immutable request headers, the abort signal) have no ASGI
counterpart. The absolute-form cases send the target as the ASGI
``raw_path``, as a server passes it on.
"""

from __future__ import annotations

import json
import pickle
from dataclasses import replace
from datetime import timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import Scope, Secret, Token, User
from udibo.oauth2.asgi import ASGIApp
from udibo.oauth2.bff import (
    BackchannelLogoutOptions,
    BackchannelLogoutSubject,
    BffAuthentication,
    BffCsrfOptions,
    EncryptedCookieSessionStore,
    MemorySessionStore,
    SessionCookieTooLargeError,
    SessionData,
)
from udibo.oauth2.bff.testing import create_test_session, force_token_expiry, read_test_session
from udibo.oauth2.client import DirectClient
from udibo.oauth2.client.direct_client import ExchangeResult
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    ASGI_CONTEXT_KEY,
    ResourceServer,
    ResourceServerContext,
    ResourceServerServices,
)
from udibo.oauth2.testing import MemoryClientService, MemoryTokenStore, MemoryUserService

from ._bff import (
    ISSUER,
    TEST_CLIENT,
    TEST_USER,
    App,
    Echo,
    Fixture,
    body_json,
    build_fixture,
    call_asgi,
    complete_login,
    cookie_value,
    header,
)


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def _api(fixture: Fixture, bff: Any, echo: Echo | None = None) -> App:
    """``bff`` in front of ``attach_token`` and the resource server's own guard."""
    guarded = fixture.resource_server().asgi_middleware(echo or Echo())
    return App(bff, bff.asgi(bff.attach_token(guarded)))


async def _session_cookie(fixture: Fixture, app: App) -> str:
    response = await complete_login(fixture, app)
    value = cookie_value(response, "oauth2_session")
    assert value is not None
    return value


class TestAttachToken:
    async def test_attaches_a_bearer_token_for_in_process_api_calls(self, fixture: Fixture) -> None:
        bff = fixture.make_bff()
        app = _api(fixture, bff)
        cookie = await fixture.protected_session(bff)
        response = await app.request("/api/me", cookies=[cookie])
        assert response.status == 200
        assert body_json(response)["user"] == TEST_USER.id

    @pytest.mark.parametrize(
        ("method", "body"),
        [("POST", json.dumps({"name": "kept"})), ("PATCH", "a" * 200_000), ("GET", "")],
    )
    async def test_keeps_the_method_url_and_body(
        self, fixture: Fixture, method: str, body: str
    ) -> None:
        bff = fixture.make_bff()
        app = _api(fixture, bff)
        cookie = await fixture.protected_session(bff)
        response = await app.request(
            "/api/echo?q=1",
            method=method,
            headers={"content-type": "application/json"},
            cookies=[cookie],
            body=body.encode(),
        )
        assert response.status == 200, response.body
        assert body_json(response) | {"authorization": None} == {
            "user": TEST_USER.id,
            "authorization": None,
            "method": method,
            "url": f"{ISSUER}/api/echo?q=1",
            "body": body,
        }

    async def test_passes_a_request_with_its_own_bearer_token_untouched(
        self, fixture: Fixture
    ) -> None:
        echo = Echo()
        bff = fixture.make_bff()
        app = App(bff, bff.attach_token(echo))
        cookie = await fixture.protected_session(bff)
        response = await app.request(
            "/api/me", headers={"authorization": "Bearer inbound"}, cookies=[cookie]
        )
        assert body_json(response)["authorization"] == "Bearer inbound"

    async def test_passes_a_request_without_a_session_without_the_header(
        self, fixture: Fixture
    ) -> None:
        echo = Echo()
        bff = fixture.make_bff()
        app = App(bff, bff.attach_token(echo))
        response = await app.request("/api/me", cookies=["oauth2_session=unknown"])
        assert response.status == 200
        assert body_json(response)["authorization"] is None

    async def test_replaces_another_authorization_scheme(self, fixture: Fixture) -> None:
        echo = Echo()
        bff = fixture.make_bff()
        app = App(bff, bff.attach_token(echo))
        cookie = await fixture.protected_session(bff)
        response = await app.request(
            "/api/me", headers={"authorization": "Basic Zm9vOmJhcg=="}, cookies=[cookie]
        )
        assert body_json(response)["authorization"].startswith("Bearer ")
        assert len(echo.seen[0].header_values("authorization")) == 1

    async def test_refuses_a_session_without_the_csrf_header(self, fixture: Fixture) -> None:
        echo = Echo()
        bff = fixture.make_csrf_bff()
        app = App(bff, bff.attach_token(echo))
        cookie = await fixture.protected_session(bff)
        response = await app.request("/api/me", cookies=[cookie])
        assert response.status == 403
        assert body_json(response)["error"] == "csrf_validation_failed"
        assert echo.seen == []

    async def test_answers_400_to_a_malformed_request(self, fixture: Fixture) -> None:
        echo = Echo()
        bff = fixture.make_bff()
        response = await _absolute_form(bff.attach_token(echo), {})
        assert response.status == 400
        assert body_json(response)["error"] == "invalid_request"
        assert echo.seen == []

    async def test_passes_lifespan_and_websocket_scopes_through(self, fixture: Fixture) -> None:
        seen: list[str] = []

        async def downstream(scope: Any, _receive: Any, _send: Any) -> None:
            seen.append(scope["type"])

        bff = fixture.make_bff()
        app = bff.attach_token(downstream)

        async def receive() -> dict[str, Any]:
            return {}

        async def send(_message: Any) -> None:
            return None

        await app({"type": "lifespan"}, receive, send)
        await app({"type": "websocket"}, receive, send)
        assert seen == ["lifespan", "websocket"]

    async def test_refreshes_a_token_near_expiry_and_keeps_a_stateful_cookie(
        self, fixture: Fixture
    ) -> None:
        fixture.short_lived_access_tokens()
        bff = fixture.make_csrf_bff(refresh_skew=timedelta(seconds=60))
        app = _api(fixture, bff)
        session = await _session_cookie(fixture, app)
        before = await bff.session_store.read(session)
        response = await app.request(
            "/api/me", headers={"x-csrf": "1"}, cookies=[f"oauth2_session={session}"]
        )
        assert response.status == 200, response.body
        assert header(response, "set-cookie") is None
        refreshed = await bff.session_store.read(session)
        assert before is not None
        assert refreshed is not None
        assert not refreshed.tokens.access_token.equals(before.tokens.access_token)

    async def test_resets_the_cookie_when_a_stateless_store_rotates_it(
        self, fixture: Fixture
    ) -> None:
        fixture.short_lived_access_tokens()
        bff = fixture.make_csrf_bff(
            refresh_skew=timedelta(seconds=60),
            session_store=EncryptedCookieSessionStore(
                secret="0123456789abcdef0123456789abcdef", clock=fixture.clock
            ),
        )
        app = _api(fixture, bff)
        session = await _session_cookie(fixture, app)
        response = await app.request(
            "/api/me", headers={"x-csrf": "1"}, cookies=[f"oauth2_session={session}"]
        )
        assert response.status == 200
        rotated = cookie_value(response, "oauth2_session")
        assert rotated is not None
        assert rotated != session

    async def _refreshing(self, fixture: Fixture, **extra: Any) -> tuple[App, MemorySessionStore]:
        fixture.short_lived_access_tokens()
        store = MemorySessionStore(clock=fixture.clock)
        bff = fixture.make_bff(refresh_skew=timedelta(seconds=60), session_store=store, **extra)
        return _api(fixture, bff), store

    async def test_keeps_the_id_token_when_the_refresh_carries_none(self, fixture: Fixture) -> None:
        app, store = await self._refreshing(fixture)
        session = await _session_cookie(fixture, app)
        seeded = await store.read(session)
        assert seeded is not None
        await store.update(
            session,
            replace(seeded, tokens=replace(seeded.tokens, id_token=Secret("earlier-id-token"))),
        )
        response = await app.request("/api/me", cookies=[f"oauth2_session={session}"])
        assert response.status == 200
        after = await store.read(session)
        assert after is not None
        assert not after.tokens.access_token.equals(seeded.tokens.access_token)
        assert after.tokens.id_token is not None
        assert after.tokens.id_token.expose() == "earlier-id-token"

    async def test_replaces_the_id_token_with_the_refreshed_one(
        self, fixture: Fixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        app, store = await self._refreshing(fixture)
        session = await _session_cookie(fixture, app)
        seeded = await store.read(session)
        assert seeded is not None
        await store.update(
            session,
            replace(seeded, tokens=replace(seeded.tokens, id_token=Secret("earlier-id-token"))),
        )
        exchange = DirectClient.exchange_refresh_token
        held: list[object] = []

        async def with_id_token(
            client: DirectClient,
            refresh_token: str | Secret,
            /,
            *,
            origin: str | None = None,
            **_: Any,
        ) -> ExchangeResult:
            held.append(_.get("id_token"))
            result = await exchange(client, refresh_token, origin=origin)
            return replace(result, tokens=replace(result.tokens, id_token=Secret("fresh-id-token")))

        monkeypatch.setattr(DirectClient, "exchange_refresh_token", with_id_token)
        response = await app.request("/api/me", cookies=[f"oauth2_session={session}"])
        assert response.status == 200
        after = await store.read(session)
        assert after is not None
        assert after.tokens.id_token is not None
        assert after.tokens.id_token.expose() == "fresh-id-token"
        assert [str(Secret.of(cast("str", token)).expose()) for token in held] == [
            "earlier-id-token"
        ]

    async def test_refreshes_at_the_origin_resolve_origin_gives(
        self, fixture: Fixture, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixture.short_lived_access_tokens()
        store = MemorySessionStore(clock=fixture.clock)
        signing_in = fixture.make_bff(session_store=store)
        session = await _session_cookie(fixture, App(signing_in))
        preview = fixture.make_bff(
            session_store=store,
            refresh_skew=timedelta(seconds=60),
            resolve_origin=_preview_origin,
        )
        origins: list[str | None] = []
        exchange = DirectClient.exchange_refresh_token

        async def recording(
            client: DirectClient,
            refresh_token: str | Secret,
            /,
            *,
            origin: str | None = None,
            **_: Any,
        ) -> ExchangeResult:
            origins.append(origin)
            return await exchange(client, refresh_token, origin=origin)

        monkeypatch.setattr(DirectClient, "exchange_refresh_token", recording)
        app = _api(fixture, preview)
        response = await app.request("/api/me", cookies=[f"oauth2_session={session}"])
        assert response.status == 200
        assert origins == ["https://preview.example"]

    async def test_keeps_the_sid_so_back_channel_logout_still_matches(
        self, fixture: Fixture
    ) -> None:
        app, store = await self._refreshing(
            fixture, backchannel_logout=BackchannelLogoutOptions(verify_logout_token=_sid_s1)
        )
        session = await _session_cookie(fixture, app)
        seeded = await store.read(session)
        assert seeded is not None
        await store.update(session, replace(seeded, sid="S1"))
        response = await app.request("/api/me", cookies=[f"oauth2_session={session}"])
        assert response.status == 200
        after = await store.read(session)
        assert after is not None
        assert not after.tokens.access_token.equals(seeded.tokens.access_token)
        assert after.sid == "S1"
        logout = await app.request(
            "/auth/backchannel",
            method="POST",
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=b"logout_token=tok",
        )
        assert logout.status == 200
        assert await store.read(session) is None


def _preview_origin(_request: Request) -> str:
    return "https://preview.example"


def _sid_s1(_token: str) -> BackchannelLogoutSubject:
    return BackchannelLogoutSubject(sid="S1")


async def _absolute_form(app: ASGIApp, headers: dict[str, str]) -> Response:
    """Send ``GET http://evil.example/api/me`` with no Host header, as HTTP/1.0 allows."""
    status = 0
    body = bytearray()

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: Any) -> None:
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
        elif message["type"] == "http.response.body":
            body.extend(message.get("body", b""))

    await app(
        {
            "type": "http",
            "http_version": "1.0",
            "method": "GET",
            "scheme": "http",
            "path": "/api/me",
            "raw_path": b"http://evil.example/api/me",
            "query_string": b"",
            "headers": [(name.encode(), value.encode()) for name, value in headers.items()],
            "server": ("127.0.0.1", 8000),
        },
        receive,
        send,
    )
    return Response(status=status, body=bytes(body))


class TestProtect:
    def _app(
        self, fixture: Fixture, resource_server: ResourceServer[Any, Any] | None = None
    ) -> App:
        server = resource_server or fixture.resource_server()
        bff = fixture.make_bff(resource_server=server)
        return App(bff, bff.asgi(bff.protect(Echo())))

    async def test_authenticates_the_session_against_the_resource_server(
        self, fixture: Fixture
    ) -> None:
        app = self._app(fixture)
        cookie = await fixture.protected_session(app.bff)
        response = await app.request("/api/me", cookies=[cookie])
        assert response.status == 200
        assert body_json(response)["user"] == TEST_USER.id

    async def test_composes_against_an_own_issuer(self, fixture: Fixture) -> None:
        app = self._app(fixture, fixture.server.resource_server)
        cookie = await fixture.protected_session(app.bff)
        response = await app.request("/api/whoami", cookies=[cookie])
        assert response.status == 200
        assert body_json(response)["user"] == TEST_USER.id

    async def test_resolves_services_by_the_real_host(self, fixture: Fixture) -> None:
        users: MemoryUserService[Any] = MemoryUserService()
        clients: MemoryClientService[Any, Any] = MemoryClientService(user_service=users)
        empty: MemoryTokenStore[Any, Any] = MemoryTokenStore(
            client_service=clients, user_service=users
        )

        def resolve(request: Request) -> ResourceServerContext[Any, Any]:
            ok = request.url.startswith("http://tenant-ok.local/")
            return ResourceServerContext(
                services=ResourceServerServices(
                    token_service=fixture.services.token_service if ok else empty
                )
            )

        app = self._app(fixture, ResourceServer(resolve=resolve, clock=fixture.clock))
        cookie = await fixture.protected_session(app.bff)
        ok = await app.request("http://tenant-ok.local/api/me", cookies=[cookie])
        assert ok.status == 200
        assert body_json(ok)["user"] == TEST_USER.id
        bad = await app.request("http://tenant-bad.local/api/me", cookies=[cookie])
        assert bad.status == 401

    async def test_leaves_the_body_for_the_app(self, fixture: Fixture) -> None:
        app = self._app(fixture)
        cookie = await fixture.protected_session(app.bff)
        response = await app.request(
            "/api/echo",
            method="POST",
            headers={"content-type": "application/json"},
            cookies=[cookie],
            body=b'{"hello":"world"}',
        )
        assert response.status == 200
        assert body_json(response)["body"] == '{"hello":"world"}'
        assert body_json(response)["authorization"] is None

    async def test_answers_401_without_a_session(self, fixture: Fixture) -> None:
        response = await self._app(fixture).request("/api/me")
        assert response.status == 401
        assert header(response, "www-authenticate") is not None

    async def test_ignores_an_access_token_in_a_form_body_without_a_session(
        self, fixture: Fixture
    ) -> None:
        app = self._app(fixture)
        cookie = await fixture.protected_session(app.bff)
        data = await read_test_session(app.bff, cookie)
        assert data is not None
        response = await app.request(
            "/api/me",
            method="POST",
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=f"access_token={data.tokens.access_token.expose()}".encode(),
        )
        assert response.status == 401

    async def test_accepts_a_direct_bearer_token_without_a_session(self, fixture: Fixture) -> None:
        app = self._app(fixture)
        cookie = await fixture.protected_session(app.bff)
        data = await read_test_session(app.bff, cookie)
        assert data is not None
        response = await app.request(
            "/api/me", headers={"authorization": f"Bearer {data.tokens.access_token.expose()}"}
        )
        assert response.status == 200
        assert body_json(response)["user"] == TEST_USER.id

    async def test_checks_a_bearer_token_rather_than_the_session(self, fixture: Fixture) -> None:
        app = self._app(fixture)
        cookie = await fixture.protected_session(app.bff)
        response = await app.request(
            "/api/me", headers={"authorization": "Bearer not-a-real-token"}, cookies=[cookie]
        )
        assert response.status == 401

    async def test_refuses_an_invalid_bearer_token(self, fixture: Fixture) -> None:
        response = await self._app(fixture).request(
            "/api/me", headers={"authorization": "Bearer not-a-real-token"}
        )
        assert response.status == 401

    async def test_refuses_a_session_without_the_csrf_header(self, fixture: Fixture) -> None:
        bff = fixture.make_csrf_bff(resource_server=fixture.resource_server())
        app = App(bff, bff.protect(Echo()))
        cookie = await fixture.protected_session(bff)
        refused = await app.request("/api/me", cookies=[cookie])
        assert refused.status == 403
        assert body_json(refused)["error"] == "csrf_validation_failed"
        allowed = await app.request("/api/me", headers={"x-csrf": "1"}, cookies=[cookie])
        assert allowed.status == 200

    async def test_requires_the_scope_it_names(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        app = App(bff, bff.protect(Echo(), scope="write"))
        reader = await fixture.protected_session(bff, scope=Scope("read"))
        writer = await fixture.protected_session(bff, scope=Scope("write"))
        refused = await app.request("/api/me", cookies=[reader])
        assert refused.status == 403
        assert 'error="insufficient_scope"' in (header(refused, "www-authenticate") or "")
        assert (await app.request("/api/me", cookies=[writer])).status == 200

    @pytest.mark.parametrize(
        "headers", [{"authorization": "Bearer token"}, {"cookie": "oauth2_session=x"}]
    )
    async def test_refuses_an_absolute_form_target_before_resolving(
        self, fixture: Fixture, headers: dict[str, str]
    ) -> None:
        resolved: list[str] = []

        def resolve(request: Request) -> ResourceServerContext[Any, Any]:
            resolved.append(request.url)
            return ResourceServerContext(
                services=ResourceServerServices(token_service=fixture.services.token_service)
            )

        bff = fixture.make_bff(resource_server=ResourceServer(resolve=resolve))
        response = await _absolute_form(bff.protect(Echo()), headers)
        assert response.status == 400
        assert json.loads(response.body)["error"] == "invalid_request"
        assert resolved == []

    async def test_raises_without_a_resource_server(self, fixture: Fixture) -> None:
        bff = fixture.make_bff()
        with pytest.raises(ValueError, match="resource_server"):
            bff.protect(Echo())
        with pytest.raises(ValueError, match="resource_server"):
            bff.require_scope(Echo(), "read")
        with pytest.raises(ValueError, match="resource_server"):
            await bff.authenticate(Request(method="GET", url=f"{ISSUER}/api"))

    async def test_refuses_a_resource_server_of_the_wrong_type(self, fixture: Fixture) -> None:
        with pytest.raises(TypeError, match="ResourceServer"):
            fixture.make_bff(resource_server=fixture.server)

    async def test_refuses_a_scope_of_the_wrong_type(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        with pytest.raises(TypeError, match="scope"):
            bff.protect(Echo(), scope=1)  # type: ignore[arg-type]


class TestRequireScope:
    async def test_answers_insufficient_scope_inside_protect(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        app = App(bff, bff.protect(bff.require_scope(Echo(), "write")))
        reader = await fixture.protected_session(bff, scope=Scope("read"))
        writer = await fixture.protected_session(bff, scope=Scope("read write"))
        refused = await app.request("/api/items", cookies=[reader])
        assert refused.status == 403
        assert 'error="insufficient_scope"' in (header(refused, "www-authenticate") or "")
        assert (await app.request("/api/items", cookies=[writer])).status == 200

    async def test_raises_when_no_protect_ran(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        with pytest.raises(RuntimeError, match="protect"):
            await call_asgi(
                bff.require_scope(Echo(), "read"), Request(method="GET", url=f"{ISSUER}/api")
            )


class TestAuthenticate:
    async def test_answers_the_context_and_the_cookies_a_refresh_set(
        self, fixture: Fixture
    ) -> None:
        fixture.short_lived_access_tokens()
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(),
            refresh_skew=timedelta(seconds=60),
            session_store=EncryptedCookieSessionStore(
                secret="0123456789abcdef0123456789abcdef", clock=fixture.clock
            ),
        )
        session = await _session_cookie(fixture, App(bff))
        outcome = await bff.authenticate(
            Request(
                method="GET",
                url=f"{ISSUER}/api/me",
                headers=(("cookie", f"oauth2_session={session}"),),
            )
        )
        assert outcome.refusal is None
        assert outcome.context is not None
        assert outcome.context.user == TEST_USER
        assert len(outcome.set_cookie_headers) == 1
        assert outcome.set_cookie_headers[0].startswith("oauth2_session=")

    async def test_answers_a_refusal(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(), csrf=BffCsrfOptions(enabled=False)
        )
        outcome = await bff.authenticate(
            Request(method="GET", url=f"{ISSUER}/api/me"), scope="read"
        )
        assert outcome.context is None
        assert outcome.refusal is not None
        assert outcome.refusal.status == 401
        assert outcome.set_cookie_headers == ()


class TestCsrf:
    """The CSRF cases of ``attachToken`` and ``protect`` from the ``CSRF protection`` describe."""

    async def test_protect_lets_an_inbound_bearer_past_the_header_and_authenticates_it(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_csrf_bff(resource_server=fixture.resource_server())
        app = App(bff, bff.protect(Echo()))
        cookie = await fixture.protected_session(bff)
        machine = User(id="user-2", username="machine")
        await fixture.services.user_service.add(machine, "password")
        await fixture.services.token_service.save(
            Token(
                access_token=Secret("inbound-token"),
                access_token_expires_at=fixture.clock.now() + timedelta(minutes=1),
                client=TEST_CLIENT,
                user=machine,
            )
        )
        response = await app.request(
            "/api/me", headers={"authorization": "Bearer inbound-token"}, cookies=[cookie]
        )
        assert response.status == 200
        assert body_json(response)["user"] == machine.id

    async def test_attach_token_refuses_the_cookie_path_without_the_header(
        self, fixture: Fixture
    ) -> None:
        echo = Echo()
        bff = fixture.make_csrf_bff()
        app = App(bff, bff.attach_token(echo))
        cookie = await create_test_session(bff, access_token="session-token")
        denied = await app.request("/api/echo", cookies=[cookie])
        assert denied.status == 403
        assert echo.seen == []
        allowed = await app.request("/api/echo", headers={"x-csrf": "1"}, cookies=[cookie])
        assert allowed.status == 200
        assert [request.header("authorization") for request in echo.seen] == [
            "Bearer session-token"
        ]

    async def test_attach_token_leaves_an_inbound_bearer_in_place(self, fixture: Fixture) -> None:
        echo = Echo()
        bff = fixture.make_csrf_bff()
        app = App(bff, bff.attach_token(echo))
        cookie = await create_test_session(bff, access_token="session-token")
        response = await app.request(
            "/api/echo", headers={"authorization": "Bearer inbound-token"}, cookies=[cookie]
        )
        assert response.status == 200
        assert [request.header("authorization") for request in echo.seen] == [
            "Bearer inbound-token"
        ]

    async def test_attach_token_does_not_refresh_a_session_without_an_expiry(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_csrf_bff()
        app = App(bff, bff.attach_token(Echo()))
        now = fixture.clock.now()
        value = await bff.session_store.create(
            SessionData(
                tokens=TokenBundle(access_token=Secret("session-token")),
                refresh_token=Secret("unknown-refresh-token"),
                created_at=now,
                updated_at=now,
            )
        )
        cookie = f"{bff.cookie_name}={value}"
        before = await read_test_session(bff, cookie)
        response = await app.request("/api/echo", headers={"x-csrf": "1"}, cookies=[cookie])
        assert response.status == 200
        assert header(response, "set-cookie") is None
        assert await read_test_session(bff, cookie) is before

    async def test_attach_token_does_not_refresh_for_a_request_carrying_a_bearer(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_csrf_bff()
        app = App(bff, bff.attach_token(Echo()))
        cookie = await force_token_expiry(
            bff,
            await create_test_session(
                bff, access_token="session-token", refresh_token="unknown-refresh-token"
            ),
        )
        before = await read_test_session(bff, cookie)
        response = await app.request(
            "/api/echo", headers={"authorization": "Bearer inbound-token"}, cookies=[cookie]
        )
        assert response.status == 200
        assert header(response, "set-cookie") is None
        assert await read_test_session(bff, cookie) is before


class _Socket:
    """Drives one ASGI WebSocket handshake and records what the app sent."""

    def __init__(self, headers: dict[str, str], *, http_response: bool = False) -> None:
        self.sent: list[dict[str, Any]] = []
        self.scope: dict[str, Any] = {
            "type": "websocket",
            "scheme": "ws",
            "path": "/ws",
            "raw_path": b"/ws",
            "query_string": b"",
            "headers": [(b"host", b"localhost")]
            + [(name.encode(), value.encode()) for name, value in headers.items()],
            "extensions": {"websocket.http.response": {}} if http_response else {},
        }
        self._messages = [{"type": "websocket.connect"}]

    async def receive(self) -> dict[str, Any]:
        return self._messages.pop(0) if self._messages else {"type": "websocket.disconnect"}

    async def send(self, message: Any) -> None:
        self.sent.append(message)

    async def run(self, app: ASGIApp) -> list[dict[str, Any]]:
        await app(self.scope, self.receive, self.send)
        return self.sent


async def _accepting(scope: Any, receive: Any, send: Any) -> None:
    assert (await receive())["type"] == "websocket.connect"
    user = scope[ASGI_CONTEXT_KEY].user.id
    await send({"type": "websocket.accept", "headers": [(b"x-user", user.encode())]})


class TestWebSockets:
    async def test_protect_accepts_a_handshake_with_a_session(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        cookie = await fixture.protected_session(bff)
        sent = await _Socket({"cookie": cookie}).run(bff.protect(_accepting))
        assert sent == [{"type": "websocket.accept", "headers": [(b"x-user", b"user-1")]}]

    async def test_protect_adds_the_refreshed_cookie_to_the_accept(self, fixture: Fixture) -> None:
        fixture.short_lived_access_tokens()
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(),
            refresh_skew=timedelta(seconds=60),
            session_store=EncryptedCookieSessionStore(
                secret="0123456789abcdef0123456789abcdef", clock=fixture.clock
            ),
        )
        session = await _session_cookie(fixture, App(bff))
        sent = await _Socket({"cookie": f"oauth2_session={session}"}).run(bff.protect(_accepting))
        assert sent[0]["type"] == "websocket.accept"
        names = [name for name, _ in sent[0]["headers"]]
        assert names == [b"x-user", b"set-cookie"]

    async def test_protect_closes_a_refused_handshake(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        sent = await _Socket({}).run(bff.protect(_accepting))
        assert sent == [{"type": "websocket.close", "code": 1008}]

    async def test_protect_answers_a_refused_handshake_with_http_where_supported(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        sent = await _Socket({}, http_response=True).run(bff.protect(_accepting))
        assert [message["type"] for message in sent] == [
            "websocket.http.response.start",
            "websocket.http.response.body",
        ]
        assert sent[0]["status"] == 401

    async def test_protect_refuses_a_malformed_handshake(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        socket = _Socket({}, http_response=True)
        socket.scope["raw_path"] = b"ws://evil.example/ws"
        sent = await socket.run(bff.protect(_accepting))
        assert sent[0]["status"] == 400

    async def test_protect_ignores_a_handshake_that_never_connects(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        socket = _Socket({})
        socket._messages = [{"type": "websocket.disconnect"}]  # pyright: ignore[reportPrivateUsage]
        assert await socket.run(bff.protect(_accepting)) == []

    async def test_require_scope_closes_a_handshake_without_the_scope(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        cookie = await fixture.protected_session(bff, scope=Scope("read"))
        app = bff.protect(bff.require_scope(_accepting, "write"))
        sent = await _Socket({"cookie": cookie}).run(app)
        assert sent == [{"type": "websocket.close", "code": 1008}]

    async def test_lifespan_passes_through(self, fixture: Fixture) -> None:
        seen: list[str] = []

        async def downstream(scope: Any, _receive: Any, _send: Any) -> None:
            seen.append(scope["type"])

        bff = fixture.make_bff(resource_server=fixture.resource_server())

        async def receive() -> dict[str, Any]:
            return {}

        async def send(_message: Any) -> None:
            return None

        await bff.protect(downstream)({"type": "lifespan"}, receive, send)
        await bff.require_scope(downstream, "read")({"type": "lifespan"}, receive, send)
        assert seen == ["lifespan", "lifespan"]

    async def test_require_scope_refuses_an_empty_scope(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        with pytest.raises(TypeError, match="scope"):
            bff.require_scope(Echo(), None)  # type: ignore[arg-type]


class TestReviewEdges:
    async def test_csrf_on_a_websocket_requires_the_apps_origin(self, fixture: Fixture) -> None:
        bff = fixture.make_csrf_bff(resource_server=fixture.resource_server())
        cookie = await fixture.protected_session(bff)
        app = bff.protect(_accepting)
        for headers in ({"cookie": cookie}, {"cookie": cookie, "origin": "http://evil.example"}):
            sent = await _Socket(headers, http_response=True).run(app)
            assert sent[0]["status"] == 403, headers
        same = await _Socket({"cookie": cookie, "origin": "http://localhost"}).run(app)
        assert same[0]["type"] == "websocket.accept"
        fetched = await _Socket({"cookie": cookie, "sec-fetch-site": "same-origin"}).run(app)
        assert fetched[0]["type"] == "websocket.accept"

    @pytest.mark.parametrize(
        ("authorization", "bearer"),
        [
            ("Bearer", False),
            ("Bearerx", False),
            ("Bearer ", False),
            ("bearer\tx", True),
            ("Bearer\xa0x", True),
            ("BEARER x", True),
        ],
    )
    async def test_detects_a_bearer_token_as_typescript_does(
        self, fixture: Fixture, authorization: str, *, bearer: bool
    ) -> None:
        echo = Echo()
        bff = fixture.make_csrf_bff()
        app = App(bff, bff.attach_token(echo))
        cookie = await create_test_session(bff, access_token="session-token")
        response = await app.request(
            "/api/me", headers={"authorization": authorization}, cookies=[cookie]
        )
        if bearer:
            assert response.status == 200
            assert echo.seen[0].header("authorization") == authorization
        else:
            assert response.status == 403
            allowed = await app.request(
                "/api/me",
                headers={"authorization": authorization, "x-csrf": "1"},
                cookies=[cookie],
            )
            assert allowed.status == 200
            assert echo.seen[0].header_values("authorization") == ("Bearer session-token",)

    async def test_an_empty_session_cookie_still_needs_the_csrf_header(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_csrf_bff()
        response = await App(bff, bff.attach_token(Echo())).request(
            "/api/me", cookies=["oauth2_session="]
        )
        assert response.status == 403

    async def test_refuses_a_wrong_csrf_header_value(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(csrf=BffCsrfOptions(header_value="expected"))
        app = App(bff, bff.attach_token(Echo()))
        cookie = await create_test_session(bff)
        for value in ("wrong", ""):
            response = await app.request("/api/me", headers={"x-csrf": value}, cookies=[cookie])
            assert response.status == 403
        assert (
            await app.request("/api/me", headers={"x-csrf": "expected"}, cookies=[cookie])
        ).status == 200

    async def test_protect_clears_a_session_past_its_max_age(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        cookie = await fixture.protected_session(bff)
        fixture.clock.advance(timedelta(days=15))
        response = await App(bff, bff.protect(Echo())).request("/api/me", cookies=[cookie])
        assert response.status == 401
        assert any(
            value.startswith("oauth2_session=;") and "Max-Age=0" in value
            for value in response.header_values("set-cookie")
        )

    async def test_authenticate_answers_the_deletion_of_a_revoked_session(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(), refresh_skew=timedelta(seconds=60)
        )
        cookie = await create_test_session(
            bff,
            refresh_token="never-issued",
            access_token_expires_at=fixture.clock.now() + timedelta(seconds=5),
        )
        outcome = await bff.authenticate(
            Request(method="GET", url=f"{ISSUER}/api/me", headers=(("cookie", cookie),))
        )
        assert outcome.refusal is not None
        assert outcome.refusal.status == 401
        assert len(outcome.set_cookie_headers) == 1
        assert outcome.set_cookie_headers[0].startswith("oauth2_session=;")

    async def test_require_scope_answers_a_websocket_over_http_where_supported(
        self, fixture: Fixture
    ) -> None:
        bff = fixture.make_bff(resource_server=fixture.resource_server())
        cookie = await fixture.protected_session(bff, scope=Scope("read"))
        app = bff.protect(bff.require_scope(_accepting, "write"))
        sent = await _Socket({"cookie": cookie}, http_response=True).run(app)
        assert sent[0]["status"] == 403

    def test_bff_authentication_holds_exactly_one_outcome(self) -> None:
        with pytest.raises(ValueError, match="exactly one"):
            BffAuthentication()
        with pytest.raises(ValueError, match="exactly one"):
            BffAuthentication(context=cast("Any", object()), refusal=Response(status=401))

    def test_session_cookie_too_large_pickles_with_its_headers(self) -> None:
        error = SessionCookieTooLargeError(4000, 3900, set_cookie_headers=("a=; Max-Age=0",))
        restored = pickle.loads(pickle.dumps(error))
        assert (restored.size, restored.limit, restored.set_cookie_headers) == (
            4000,
            3900,
            ("a=; Max-Age=0",),
        )

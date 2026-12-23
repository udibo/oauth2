"""The Django adapter: views and decorators under ASGI (``AsyncClient``) and WSGI (``Client``).

Async tests drive Django's ASGI handler, so the core runs on the test's loop.
Sync tests drive the WSGI handler with no loop running, so the core runs on
the shared :class:`~udibo.oauth2.sync.LoopRunner`, and their fixtures are
built there too.
"""

from __future__ import annotations

import base64
import copy
import io
import json
import pickle
from datetime import timedelta
from http.cookies import Morsel
from typing import Any, cast

import pytest
from django.core.handlers.asgi import ASGIRequest
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.test import AsyncClient, Client, RequestFactory
from django.test.utils import override_settings
from django.urls import path, re_path

from tests import _django
from tests._bff import ISSUER, TEST_CLIENT, App, Fixture, build_fixture
from tests.test_bff_protect import _session_cookie as session_cookie  # pyright: ignore[reportPrivateUsage]
from tests.test_resource_server import NOW, Tokens, server, token
from udibo.oauth2 import Client as OAuthClient
from udibo.oauth2 import RequireConditions, Scope, User
from udibo.oauth2._adapter import authenticate_bff, proxy_answer
from udibo.oauth2.asgi import RequestBodyTooLargeError
from udibo.oauth2.bff import (
    BackchannelLogoutOptions,
    EncryptedCookieSessionStore,
    SessionCookieTooLargeError,
)
from udibo.oauth2.bff.testing import create_test_session
from udibo.oauth2.django import (
    authorization_server_urls,
    bff_protect,
    bff_proxy,
    bff_urls,
    endpoint_view,
    from_django_request,
    get_context,
    identity_urls,
    protect,
    require,
    to_django_response,
)
from udibo.oauth2.endpoints import Endpoint
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthenticatedContext,
    AuthorizeAuthenticationRequest,
    ResourceServer,
    ResourceServerServices,
)
from udibo.oauth2.sync import LoopRunner, default_runner
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import HttpLimits

from ._server_fixtures import create_test_server

AS_CLIENT = OAuthClient(id="client-1", grants=("client_credentials",), redirect_uris=())
BASIC = "Basic " + base64.b64encode(b"client-1:secret").decode()
FORM = "application/x-www-form-urlencoded"


async def no_user(_request: Request, _authentication: AuthorizeAuthenticationRequest[Any]) -> None:
    return None


async def _as_patterns(**options: Any) -> list[Any]:
    test = create_test_server(**options)
    await test.services.user_service.add(User(id="user-1", username="user"), "password")
    await test.services.client_service.add(AS_CLIENT, "secret", "user-1")
    return authorization_server_urls(test.server, authenticate_user=no_user)


# The authorization server ----------------------------------------------------


async def test_serves_the_endpoints_through_the_csrf_middleware() -> None:
    with _django.urls(await _as_patterns()):
        client = AsyncClient()
        metadata = await client.get("/.well-known/oauth-authorization-server")
        assert metadata.status_code == 200
        assert json.loads(metadata.content)["token_endpoint"].endswith("/token")
        head = await client.head("/.well-known/oauth-authorization-server")
        assert head.status_code == 200
        assert head.content == b""
        wrong = await client.put("/token")
        assert wrong.status_code == 405
        assert wrong["allow"] == "POST"
        issued = await client.post(
            "/token",
            "grant_type=client_credentials",
            content_type=FORM,
            headers={"authorization": BASIC},
        )
        assert issued.status_code == 200, issued.content
        assert json.loads(issued.content)["token_type"] == "Bearer"
        assert issued["cache-control"] == "no-store"


async def test_refuses_a_body_past_the_limit_before_reading_it() -> None:
    with _django.urls(await _as_patterns(max_body_bytes=16)):
        response = await AsyncClient().post(
            "/token", "grant_type=client_credentials&x=" + "a" * 64, content_type=FORM
        )
    assert response.status_code == 413
    assert json.loads(response.content)["error"] == "invalid_request"


async def test_refuses_a_host_outside_allowed_hosts() -> None:
    with _django.urls(await _as_patterns()):
        response = await AsyncClient(raise_request_exception=False).get(
            "/.well-known/oauth-authorization-server", headers={"host": "evil.example"}
        )
    assert response.status_code == 400


def test_serves_the_token_endpoint_under_wsgi() -> None:
    patterns = default_runner().run(_as_patterns())
    with _django.urls(patterns):
        issued = Client().post(
            "/token",
            "grant_type=client_credentials",
            content_type=FORM,
            headers={"authorization": BASIC},
        )
    assert issued.status_code == 200, issued.content
    assert json.loads(issued.content)["token_type"] == "Bearer"


async def test_refuses_a_server_that_raises_its_errors() -> None:
    test = create_test_server(throw_on_error=True)
    with pytest.raises(ValueError, match="throw_on_error"):
        authorization_server_urls(test.server, authenticate_user=no_user)
    with pytest.raises(TypeError, match="LoopRunner"):
        authorization_server_urls(
            create_test_server().server,
            authenticate_user=no_user,
            runner=object(),  # type: ignore[arg-type]
        )


# The resource server -----------------------------------------------------------


def _rs() -> Any:
    return server(
        token(claims={"roles": ["editor"]}),
        token("reader", scope=Scope("read")),
        clock=ManualClock(NOW),
    )


def _who(request: HttpRequest) -> HttpResponse:
    context: AuthenticatedContext[Any, Any] = get_context(request)
    return JsonResponse({"client": context.client.id, "scope": str(context.scope)})


def _rs_patterns(rs: Any) -> list[Any]:
    async def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    def me_sync(request: HttpRequest) -> HttpResponse:
        return _who(request)

    async def form(request: HttpRequest) -> HttpResponse:
        get_context(request)
        return HttpResponse(request.POST.get("note", ""))

    editor = RequireConditions(role=("editor",))
    return [
        path("me", protect(rs)(me)),
        path("me-sync", protect(rs)(me_sync)),
        path("write", protect(rs, "write")(me)),
        path("edit", require(rs, editor)(me)),
        path("edit-sync", require(rs, editor)(me_sync)),
        path("nested", protect(rs, "read")(require(rs, editor)(me))),
        path("form", protect(rs)(form)),
    ]


@pytest.mark.parametrize("route", ["/me", "/me-sync"])
async def test_protect_answers_with_the_resource_servers_response(route: str) -> None:
    with _django.urls(_rs_patterns(_rs())):
        client = AsyncClient()
        missing = await client.get(route)
        assert missing.status_code == 401
        assert missing["www-authenticate"].startswith("Bearer")
        ok = await client.get(route, headers={"authorization": "Bearer token-1"})
        assert ok.status_code == 200
        assert json.loads(ok.content) == {"client": "client-1", "scope": "read write"}
        bad = await client.get(route, headers={"authorization": "Bearer nope"})
        assert bad.status_code == 401
        assert 'error="invalid_token"' in bad["www-authenticate"]


async def test_protect_requires_the_scope_and_require_its_conditions() -> None:
    with _django.urls(_rs_patterns(_rs())):
        client = AsyncClient()
        short = await client.get("/write", headers={"authorization": "Bearer reader"})
        assert short.status_code == 403
        assert 'error="insufficient_scope"' in short["www-authenticate"]
        assert (
            await client.get("/edit", headers={"authorization": "Bearer token-1"})
        ).status_code == 200
        assert (
            await client.get("/edit", headers={"authorization": "Bearer reader"})
        ).status_code == 403
        sync = await client.get("/edit-sync", headers={"authorization": "Bearer reader"})
        assert sync.status_code == 403


async def test_an_inner_guard_reuses_the_outer_guards_context() -> None:
    store = Tokens({"token-1": token(claims={"roles": ["editor"]})})
    rs = ResourceServer(
        services=ResourceServerServices(token_service=store), clock=ManualClock(NOW)
    )
    with _django.urls(_rs_patterns(rs)):
        response = await AsyncClient().get("/nested", headers={"authorization": "Bearer token-1"})
    assert response.status_code == 200
    assert store.seen == ["token-1"]
    with _django.urls(_rs_patterns(_rs())):
        short = await AsyncClient().get("/nested", headers={"authorization": "Bearer reader"})
    assert short.status_code == 403


async def test_a_form_token_leaves_the_body_readable() -> None:
    with _django.urls(_rs_patterns(_rs())):
        response = await AsyncClient().post(
            "/form", "access_token=token-1&note=hello", content_type=FORM
        )
    assert response.status_code == 200
    assert response.content == b"hello"


async def test_a_form_token_past_the_limit_is_not_read() -> None:
    rs = server(token(), clock=ManualClock(NOW), max_token_body_bytes=16)
    with _django.urls(_rs_patterns(rs)):
        response = await AsyncClient().post(
            "/form", "access_token=token-1&note=" + "a" * 64, content_type=FORM
        )
    assert response.status_code == 401


def test_protect_under_wsgi() -> None:
    with _django.urls(_rs_patterns(_rs())):
        client = Client()
        assert client.get("/me").status_code == 401
        for route in ("/me", "/me-sync"):
            ok = client.get(route, headers={"authorization": "Bearer token-1"})
            assert ok.status_code == 200
            assert json.loads(ok.content)["client"] == "client-1"
        assert client.get("/write", headers={"authorization": "Bearer reader"}).status_code == 403


def test_get_context_needs_a_guard() -> None:
    with pytest.raises(LookupError):
        get_context(HttpRequest())


def test_guards_check_their_arguments() -> None:
    rs = _rs()
    with pytest.raises(TypeError, match="RequireConditions"):
        require(rs, {"role": "editor"})  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="LoopRunner"):
        protect(rs, runner=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="Scope"):
        protect(rs, 3)  # type: ignore[arg-type]


async def test_a_context_of_another_server_is_not_reused() -> None:
    first, second = _rs(), server(clock=ManualClock(NOW))

    async def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    with _django.urls([path("both", protect(second)(protect(first)(me)))]):
        response = await AsyncClient().get("/both", headers={"authorization": "Bearer token-1"})
    assert response.status_code == 401


# Conversion --------------------------------------------------------------------


def test_sends_each_set_cookie_as_built() -> None:
    response = to_django_response(
        Response(
            status=302,
            headers=(
                ("location", "/home"),
                ("set-cookie", "a=1; Path=/; HttpOnly; SameSite=Lax"),
                ("set-cookie", "a=; Path=/old; Max-Age=0"),
                ("set-cookie", "__Host-b=2; Path=/; Secure; Partitioned"),
                ("vary", "cookie"),
                ("vary", "origin"),
                ("content-length", "99"),
            ),
        )
    )
    assert response.status_code == 302
    assert [morsel.OutputString() for morsel in response.cookies.values()] == [
        "a=1; Path=/; HttpOnly; SameSite=Lax",
        "a=; Path=/old; Max-Age=0",
        "__Host-b=2; Path=/; Secure; Partitioned",
    ]
    assert response.cookies["a"].value == "1"
    assert response["vary"] == "cookie, origin"
    assert "content-type" not in response
    assert "content-length" not in response


def test_converts_the_request_as_sent() -> None:
    scope = {
        "type": "http",
        "method": "POST",
        "scheme": "https",
        "path": "/raw/a/b",
        "raw_path": b"/raw/a%2Fb",
        "query_string": b"x=%20",
        "root_path": "",
        "headers": [(b"host", b"api.example.com"), (b"content-type", b"text/plain")],
        "server": ("api.example.com", 443),
    }
    request = ASGIRequest(scope, io.BytesIO(b"body"))
    converted = from_django_request(request, max_body_bytes=100)
    assert converted.url == "https://api.example.com/raw/a%2Fb?x=%20"
    assert converted.body == b"body"
    assert converted.header("content-type") == "text/plain"
    assert converted.extensions["django.request"] is request
    assert converted.extensions["asgi.scope"] is scope
    assert from_django_request(request).body == b""
    with pytest.raises(RequestBodyTooLargeError):
        from_django_request(ASGIRequest(scope, io.BytesIO(b"body")), max_body_bytes=3)


# The backend-for-frontend --------------------------------------------------------


class _LocalClient(AsyncClient):
    """An ``AsyncClient`` whose requests name ``localhost``, the fixture's origin."""

    async def request(self, **request: Any) -> Any:
        request["headers"] = [
            (b"host", b"localhost") if name == b"host" else (name, value)
            for name, value in request["headers"]
        ]
        return await super().request(**request)


def _local(cookie: str | None = None) -> AsyncClient:
    client = _LocalClient()
    if cookie is not None:
        client.cookies.load(cookie)
    return client


async def _bff_fixture() -> tuple[Fixture, Any]:
    fixture = await build_fixture()
    bff = fixture.make_bff(resource_server=fixture.resource_server())
    return fixture, bff


async def test_serves_the_bff_routes() -> None:
    _, bff = await _bff_fixture()
    with _django.urls(bff_urls(bff)):
        client = _local()
        login = await client.get("/auth/login?return_to=/dashboard")
        assert login.status_code == 302
        assert login["location"].startswith(f"{ISSUER}/authorize?")
        assert any(morsel.value for morsel in login.cookies.values())
        session = await client.get("/auth/session")
        assert session.status_code == 200
        assert json.loads(session.content) == {"isAuthenticated": False, "user": None}
        assert (await client.put("/auth/session")).status_code == 404


async def test_bff_protect_guards_a_view_by_the_session() -> None:
    fixture, bff = await _bff_fixture()
    cookie = await fixture.protected_session(bff)

    async def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    with _django.urls([path("me", bff_protect(bff)(me)), path("w", bff_protect(bff, "nope")(me))]):
        refused = await _local().get("/me")
        assert refused.status_code == 401
        ok = await _local(cookie).get("/me")
        assert ok.status_code == 200
        assert json.loads(ok.content)["client"] == TEST_CLIENT.id
        short = await _local(cookie).get("/w")
        assert short.status_code == 403


def test_bff_protect_and_routes_under_wsgi() -> None:
    async def build() -> tuple[Any, str]:
        fixture, bff = await _bff_fixture()
        return bff, await fixture.protected_session(bff)

    bff, cookie = default_runner().run(build())

    def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    with _django.urls([*bff_urls(bff), path("me", bff_protect(bff)(me))]):
        client = Client(headers={"host": "localhost"})
        assert client.get("/auth/login").status_code == 302
        assert client.get("/me").status_code == 401
        client.cookies.load(cookie)
        ok = client.get("/me")
        assert ok.status_code == 200
        assert json.loads(ok.content)["client"] == TEST_CLIENT.id


async def test_bff_proxy_forwards_with_the_sessions_token() -> None:
    fixture, bff = await _bff_fixture()
    cookie = await fixture.protected_session(bff)
    calls: list[Request] = []

    class Upstream:
        async def send(self, request: Request, limits: HttpLimits, /) -> Response:
            del limits
            calls.append(request)
            return Response(status=200, headers=(("content-type", "application/json"),), body=b"[]")

    proxy = bff.proxy(
        "http://upstream.example/v1",
        strip_prefix="/api",
        transport=Upstream(),
        max_request_bytes=16,
    )
    with _django.urls([re_path(r"^api/", bff_proxy(proxy))]):
        client = _local(cookie)
        response = await client.get("/api/notes?x=1")
        assert response.status_code == 200, response.content
        assert response.content == b"[]"
        assert calls[0].url == "http://upstream.example/v1/notes?x=1"
        assert (calls[0].header("authorization") or "").startswith("Bearer ")
        big = await client.post(
            "/api/notes",
            b"x" * 64,
            content_type="text/plain",
        )
        assert big.status_code == 413
        assert len(calls) == 1


async def test_the_bff_helpers_check_their_runner() -> None:
    _, bff = await _bff_fixture()
    with pytest.raises(TypeError, match="LoopRunner"):
        bff_urls(bff, runner=object())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="LoopRunner"):
        bff_protect(bff, runner=object())  # type: ignore[arg-type]
    assert isinstance(default_runner(), LoopRunner)


async def test_bff_protect_adds_the_cookies_a_refresh_set() -> None:
    fixture = await build_fixture()
    fixture.short_lived_access_tokens()
    bff = fixture.make_bff(
        resource_server=fixture.resource_server(),
        refresh_skew=timedelta(seconds=60),
        session_store=EncryptedCookieSessionStore(
            secret="0123456789abcdef0123456789abcdef", clock=fixture.clock
        ),
    )
    session = await session_cookie(fixture, App(bff))

    async def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    with _django.urls([path("me", bff_protect(bff)(me))]):
        response = await _local(f"oauth2_session={session}").get("/me")
    assert response.status_code == 200
    assert response.cookies["oauth2_session"].value
    assert response.cookies["oauth2_session"].value != session


async def test_bff_protect_answers_a_refusal_with_its_cookies() -> None:
    fixture = await build_fixture()
    bff = fixture.make_bff(
        resource_server=fixture.resource_server(), refresh_skew=timedelta(seconds=60)
    )
    cookie = await create_test_session(
        bff,
        refresh_token="never-issued",
        access_token_expires_at=fixture.clock.now() + timedelta(seconds=5),
    )

    async def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    with _django.urls([path("me", bff_protect(bff)(me))]):
        response = await _local(cookie).get("/me")
    assert response.status_code == 401
    assert response.cookies["oauth2_session"].OutputString().startswith("oauth2_session=;")


class _TooLarge:
    """Stands in for a BFF or proxy whose refresh made a cookie no browser keeps."""

    error = SessionCookieTooLargeError(
        5000, 4096, set_cookie_headers=("oauth2_session=; Max-Age=0",)
    )

    async def authenticate(self, request: Request, *, scope: Scope | None = None) -> Any:
        del request, scope
        raise self.error

    async def handle(self, request: Request) -> Response:
        del request
        raise self.error


async def test_a_session_cookie_too_large_is_logged_and_answered_500(
    caplog: pytest.LogCaptureFixture,
) -> None:
    request = Request(method="GET", url="http://localhost/me")
    context, refusal, cookies = await authenticate_bff(cast("Any", _TooLarge()), request, None)
    assert context is None
    assert cookies == ()
    assert refusal is not None
    assert refusal.status == 500
    assert refusal.header_values("set-cookie") == ("oauth2_session=; Max-Age=0",)
    answered = await proxy_answer(cast("Any", _TooLarge()), request)
    assert answered.status == 500
    assert answered.header_values("set-cookie") == ("oauth2_session=; Max-Age=0",)
    assert "too large" in caplog.text


def _asgi_request(raw_path: bytes = b"*", body: bytes = b"", **headers: str) -> ASGIRequest:
    scope = {
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": "/x",
        "raw_path": raw_path,
        "query_string": b"",
        "root_path": "",
        "headers": [(b"host", b"localhost")]
        + [(name.encode(), value.encode()) for name, value in headers.items()],
        "server": ("localhost", 80),
    }
    return ASGIRequest(scope, io.BytesIO(body))


async def test_every_view_refuses_a_request_it_cannot_read() -> None:
    patterns = await _as_patterns()
    endpoint = patterns[0].callback
    assert (await endpoint(_asgi_request())).status_code == 400
    odd = _asgi_request(b"/token")
    odd.method = "BAD METHOD"
    assert (await endpoint(odd)).status_code == 400
    _, bff = await _bff_fixture()
    route = bff_urls(bff)[0].callback
    assert (await route(_asgi_request())).status_code == 400
    too_big = _asgi_request(b"/auth/login", b"x" * 10, **{"content-length": str(10**8)})
    assert (await route(too_big)).status_code == 413
    proxied = bff_proxy(bff.proxy("http://upstream.example/v1", strip_prefix="/api"))
    assert (await proxied(_asgi_request())).status_code == 400

    async def me(request: HttpRequest) -> HttpResponse:
        return _who(request)

    guarded = bff_protect(bff)(me)
    assert (await guarded(_asgi_request())).status_code == 400
    protected = protect(_rs())(me)
    refused = await protected(_asgi_request())
    assert refused.status_code == 400
    assert b"invalid_request" in refused.content


async def test_serves_the_back_channel_route_when_configured() -> None:
    fixture = await build_fixture()

    async def verify(_token: str) -> None:
        return None

    bff = fixture.make_bff(backchannel_logout=BackchannelLogoutOptions(verify_logout_token=verify))
    patterns = bff_urls(bff)
    assert [p.pattern.describe() for p in patterns][
        -1
    ] == f"'{bff.paths.backchannel.removeprefix('/')}'"
    with _django.urls(patterns):
        response = await _local().post(bff.paths.backchannel, "logout_token=x", content_type=FORM)
    assert response.status_code == 400


def test_reads_the_body_within_the_limit_and_leaves_it_readable() -> None:
    request = RequestFactory().post("/", b"x" * 200, content_type="text/plain")
    with pytest.raises(RequestBodyTooLargeError):
        from_django_request(request, max_body_bytes=100)
    assert not request._read_started  # type: ignore[attr-defined]  # refused by its length
    fits = RequestFactory().post("/", b"a=1&b=2", content_type=FORM)
    assert from_django_request(fits, max_body_bytes=100).body == b"a=1&b=2"
    assert fits.POST["b"] == "2"
    assert fits.body == b"a=1&b=2"
    read = RequestFactory().post("/", b"seen", content_type="text/plain")
    assert read.body == b"seen"
    assert from_django_request(read, max_body_bytes=100).body == b"seen"


async def test_builds_the_url_from_the_host_and_scheme_django_trusts() -> None:
    seen: list[Request] = []

    async def view(request: HttpRequest) -> HttpResponse:
        seen.append(from_django_request(request))
        return HttpResponse()

    with (
        _django.urls([path("x", view)]),
        override_settings(
            USE_X_FORWARDED_HOST=True,
            SECURE_PROXY_SSL_HEADER=("HTTP_X_FORWARDED_PROTO", "https"),
        ),
    ):
        await AsyncClient().get(
            "/x?q=1",
            headers={"x-forwarded-host": "api.example.com", "x-forwarded-proto": "https"},
        )
        refused = await AsyncClient(raise_request_exception=False).get(
            "/x", headers={"x-forwarded-host": "evil.example"}
        )
    assert seen[0].url == "https://api.example.com/x?q=1"
    assert refused.status_code == 400
    assert len(seen) == 1


async def test_guarded_views_skip_djangos_csrf_check() -> None:
    rs = _rs()
    fixture, bff = await _bff_fixture()
    cookie = await fixture.protected_session(bff)

    async def note(request: HttpRequest) -> HttpResponse:
        get_context(request)
        return HttpResponse("ok")

    def note_sync(request: HttpRequest) -> HttpResponse:
        get_context(request)
        return HttpResponse("ok")

    patterns = [
        path("rs", protect(rs)(note)),
        path("rs-sync", protect(rs)(note_sync)),
        path("bff", bff_protect(bff)(note)),
        path("plain", note),
        *(await _as_patterns()),
    ]
    with _django.urls(patterns):
        strict = AsyncClient(enforce_csrf_checks=True)
        bearer = {"authorization": "Bearer token-1"}
        assert (await strict.post("/rs", headers=bearer)).status_code == 200
        assert (await strict.post("/rs-sync", headers=bearer)).status_code == 200
        issued = await strict.post(
            "/token",
            "grant_type=client_credentials",
            content_type=FORM,
            headers={"authorization": BASIC},
        )
        assert issued.status_code == 200
        local = _LocalClient(enforce_csrf_checks=True)
        local.cookies.load(cookie)
        assert (await local.post("/bff")).status_code == 200
        assert (await strict.post("/plain")).status_code == 403


def test_the_cookie_morsel_survives_copies_pickles_and_resets() -> None:
    response = to_django_response(
        Response(status=200, headers=(("set-cookie", "s=1; Path=/; Partitioned; Secure"),))
    )
    morsel: Morsel[str] = response.cookies["s"]
    assert copy.copy(morsel).OutputString() == "s=1; Path=/; Partitioned; Secure"
    assert morsel.copy().OutputString()  # pyright: ignore[reportUnknownMemberType, reportAttributeAccessIssue] == "s=1; Path=/; Partitioned; Secure"
    restored = pickle.loads(pickle.dumps(response))
    assert restored.cookies["s"].OutputString() == "s=1; Path=/; Partitioned; Secure"
    response.delete_cookie("s")
    cleared = response.cookies["s"].OutputString()
    assert cleared.startswith('s=""')
    assert "Max-Age=0" in cleared


def test_a_sync_view_reads_a_form_token_under_wsgi() -> None:
    with _django.urls(_rs_patterns(_rs())):
        client = Client()
        response = client.post("/form", "access_token=token-1&note=hi", content_type=FORM)
    assert response.status_code == 200
    assert response.content == b"hi"


async def test_serves_one_endpoint_at_a_path_of_its_own() -> None:
    test = create_test_server()
    await test.services.user_service.add(User(id="user-1", username="user"), "password")
    await test.services.client_service.add(AS_CLIENT, "secret", "user-1")
    view = endpoint_view(test.server, Endpoint.TOKEN)
    with _django.urls([path("oauth/token", view)]):
        issued = await AsyncClient().post(
            "/oauth/token",
            "grant_type=client_credentials",
            content_type=FORM,
            headers={"authorization": BASIC},
        )
    assert issued.status_code == 200
    authorize = endpoint_view(test.server, Endpoint.AUTHORIZATION, authenticate_user=no_user)
    assert callable(authorize)
    with pytest.raises(TypeError, match="authenticate_user"):
        endpoint_view(test.server, Endpoint.AUTHORIZATION)
    with pytest.raises(TypeError, match="Endpoint"):
        endpoint_view(test.server, "token")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="throw_on_error"):
        endpoint_view(create_test_server(throw_on_error=True).server, Endpoint.TOKEN)


# Identity routes ------------------------------------------------------------------


def _identity_routes(**options: Any) -> Any:
    from tests._identity_service import (  # noqa: PLC0415 - only these tests need it
        MemoryUserStore,
        service_without_floor,
        tokens_for,
    )
    from udibo.oauth2.identity.routes import IdentityRoutes  # noqa: PLC0415

    seen: list[object] = []

    async def signed_in(request: Request, user: Any, action: Any) -> Response:
        seen.append(request.extensions["django.request"])
        return Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps({"user": user.id, "action": action}).encode(),
        )

    service = service_without_floor(users=MemoryUserStore(), tokens=tokens_for())
    options.setdefault("prefix", "/auth")
    return IdentityRoutes(service, on_authenticated=signed_in, **options), seen


SIGN_UP = json.dumps({"password": "hunter2hunter2", "email": "a@b.co"})


async def test_serves_the_identity_routes() -> None:
    routes, seen = _identity_routes()
    with _django.urls(identity_urls(routes)):
        client = AsyncClient()
        signed = await client.post("/auth/signup", SIGN_UP, content_type="application/json")
        assert signed.status_code == 200
        assert json.loads(signed.content) == {"user": "u1", "action": "signUp"}
        assert isinstance(seen[0], HttpRequest)
        cross = await client.post(
            "/auth/signin",
            SIGN_UP,
            content_type="application/json",
            headers={"sec-fetch-site": "cross-site", "origin": "https://evil.example"},
        )
        assert (cross.status_code, json.loads(cross.content)) == (
            403,
            {"error": "forbidden_origin"},
        )
        assert (await client.get("/auth/signup")).status_code == 404
        assert (
            await client.post("/auth/email/verify", "{}", content_type="application/json")
        ).status_code == 404


def test_serves_the_identity_routes_under_wsgi() -> None:
    routes, _ = _identity_routes(max_body_bytes=64)
    with _django.urls(identity_urls(routes)):
        client = Client()
        signed = client.post("/auth/signup", SIGN_UP, content_type="application/json")
        assert signed.status_code == 200
        big = client.post(
            "/auth/signin", json.dumps({"pad": "a" * 100}), content_type="application/json"
        )
        assert (big.status_code, json.loads(big.content)) == (413, {"error": "invalid_request"})
        bad_host = client.post(
            "/auth/signin", SIGN_UP, content_type="application/json", HTTP_HOST="a b"
        )
        assert bad_host.status_code == 400
    with pytest.raises(TypeError, match="LoopRunner"):
        identity_urls(routes, runner=object())  # type: ignore[arg-type]


def test_the_identity_views_skip_djangos_csrf_middleware() -> None:
    routes, _ = _identity_routes()
    with _django.urls(identity_urls(routes)):
        client = Client(enforce_csrf_checks=True)
        signed = client.post("/auth/signup", SIGN_UP, content_type="application/json")
        assert signed.status_code == 200
        cross = client.post(
            "/auth/signin",
            SIGN_UP,
            content_type="application/json",
            headers={"origin": "https://evil.example"},
        )
        assert cross.status_code == 403

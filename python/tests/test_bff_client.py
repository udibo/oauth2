"""Ported from ``typescript/src/client/bff-client.test.ts``, plus a sign-in against a real BFF.

TypeScript's ``BffClient`` runs in a browser, which keeps the cookies; the
Python client keeps one user's cookies itself, so the end-to-end cases
check that the session cookie the BFF sets comes back on later requests.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2.client import (
    SIGNED_OUT,
    BffClient,
    BffCsrfHeader,
    BffEndpoints,
    ErrorEvent,
    LoggedOutEvent,
    OAuth2ClientEvent,
    SessionState,
)
from udibo.oauth2.errors import OAuth2Error
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import HttpLimits, TransportError

from ._bff import ISSUER, build_fixture, call_asgi

BASE_URL = "https://bff.example"

Handler = Callable[[Request], Response]


@dataclass
class Stub:
    """An HttpTransport answering every request with ``handler``, recording them."""

    handler: Handler
    requests: list[Request] = field(default_factory=lambda: [])
    limits: list[HttpLimits] = field(default_factory=lambda: [])

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.requests.append(request)
        self.limits.append(limits)
        return self.handler(request)


def json_answer(body: object, status: int = 200, *headers: tuple[str, str]) -> Handler:
    def handler(_request: Request) -> Response:
        return Response(
            status=status,
            headers=(("content-type", "application/json"), *headers),
            body=json.dumps(body).encode(),
        )

    return handler


def client_for(
    handler: Handler, *, base_url: str = BASE_URL, **options: Any
) -> tuple[BffClient, Stub, list[OAuth2ClientEvent]]:
    stub = Stub(handler)
    client = BffClient(endpoints=BffEndpoints(base_url=base_url), transport=stub, **options)
    events: list[OAuth2ClientEvent] = []
    client.subscribe(events.append)
    return client, stub, events


def html_page(_request: Request) -> Response:
    return Response(status=200, headers=(("content-type", "text/html"),), body=b"<html></html>")


def oversized(_request: Request) -> Response:
    return Response(status=200, body=b"x" * (64 * 1024 + 1))


def never(_request: Request) -> Response:
    raise AssertionError("no request expected")


class TestUrls:
    async def test_builds_the_login_url_with_return_to(self) -> None:
        client, stub, _ = client_for(never)
        url = URL((await client.login(return_to="/dashboard")).url)
        assert url.origin == BASE_URL
        assert url.pathname == "/auth/login"
        assert URLSearchParams(url.search).get("return_to") == "/dashboard"
        assert stub.requests == []

    async def test_leaves_return_to_off_when_not_given(self) -> None:
        client, _, _ = client_for(never)
        assert (await client.login()).url == f"{BASE_URL}/auth/login"
        assert (await client.login(return_to="")).url == f"{BASE_URL}/auth/login"

    async def test_uses_a_base_path_and_custom_routes(self) -> None:
        client = BffClient(
            endpoints=BffEndpoints(base_url=f"{BASE_URL}/bff/", login="/session/start"),
            transport=Stub(never),
        )
        assert (await client.login()).url == f"{BASE_URL}/bff/session/start"

    async def test_logs_out_with_a_post_and_returns_the_redirect(self) -> None:
        client, stub, events = client_for(
            json_answer(None, 303, ("location", "/bye"), ("set-cookie", "s=; Path=/; Max-Age=0"))
        )
        redirect = await client.logout(return_to="/bye")
        assert redirect.url == f"{BASE_URL}/bye"
        sent = stub.requests[0]
        assert (sent.method, sent.url) == ("POST", f"{BASE_URL}/auth/logout?return_to=%2Fbye")
        assert sent.header("x-csrf") == "1"
        assert sent.header("origin") == BASE_URL
        assert events == [LoggedOutEvent(reason="user")]

    async def test_returns_the_end_session_url_the_bff_redirects_to(self) -> None:
        end_session = "https://idp.example/logout?client_id=app"
        client, _, _ = client_for(json_answer(None, 303, ("location", end_session)))
        assert (await client.logout()).url == end_session

    @pytest.mark.parametrize(
        "handler",
        [
            json_answer({}, 200),
            json_answer({"error": "csrf_validation_failed"}, 403),
            json_answer(None, 303),
        ],
    )
    async def test_raises_when_logout_is_not_redirected(self, handler: Handler) -> None:
        client, _, events = client_for(handler)
        with pytest.raises(OAuth2Error) as caught:
            await client.logout()
        assert caught.value.code == "server_error"
        assert events == []

    async def test_raises_when_the_bff_cannot_be_reached_for_logout(self) -> None:
        def unreachable(_request: Request) -> Response:
            raise TransportError("connection refused")

        client, _, events = client_for(unreachable)
        with pytest.raises(OAuth2Error) as caught:
            await client.logout()
        assert caught.value.code == "temporarily_unavailable"
        assert events == []

    def test_resumes_an_authorize_url_or_starts_a_fresh_login(self) -> None:
        client, _, _ = client_for(never, authorize_path="/api/oauth2/authorize")
        authorize = "/api/oauth2/authorize?client_id=a&state=s"
        assert client.login_continuation(authorize) == authorize
        assert client.login_continuation("/dashboard") == (
            f"{BASE_URL}/auth/login?return_to=%2Fdashboard"
        )
        assert client.login_continuation(None) == f"{BASE_URL}/auth/login?return_to=%2F"

    def test_starts_a_fresh_login_for_an_authorize_url_without_authorize_path(self) -> None:
        client, _, _ = client_for(never)
        continuation = client.login_continuation("/api/oauth2/authorize?client_id=a")
        assert continuation.startswith(f"{BASE_URL}/auth/login?return_to=")


class TestOptions:
    @pytest.mark.parametrize(
        "base_url",
        [
            "",
            "/relative",
            "http://bff.example",
            "http://localhost.bff.example",
            "http://127.1",
            "http://0x7f000001",
            "http://[0:0:0:0:0:0:0:1]",
            "https://user@bff.example",
            "https://bff.example?x=1",
            "https://bff.example#frag",
            "ftp://bff.example",
        ],
    )
    def test_refuses_an_untrusted_base_url(self, base_url: str) -> None:
        with pytest.raises(ValueError, match="base_url"):
            BffEndpoints(base_url=base_url)

    @pytest.mark.parametrize(
        "base_url", ["http://localhost:3000", "http://127.0.0.1:3000", "http://[::1]:3000"]
    )
    def test_allows_loopback_http(self, base_url: str) -> None:
        assert BffEndpoints(base_url=base_url).base_url == base_url

    @pytest.mark.parametrize(
        "path",
        [
            "auth/login",
            "//evil.example/login",
            "",
            "/auth/login?x=1",
            "/auth/login#x",
            "/auth/log in",
            "/auth/login\n",
            "/auth\\login",
        ],
    )
    def test_refuses_a_route_that_is_not_a_path(self, path: str) -> None:
        with pytest.raises(ValueError, match="login"):
            BffEndpoints(base_url=BASE_URL, login=path)

    def test_refuses_a_csrf_header_that_is_not_options(self) -> None:
        with pytest.raises(TypeError, match="BffCsrfHeader"):
            BffClient(
                endpoints=BffEndpoints(base_url=BASE_URL),
                csrf_header=False,  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError, match="enabled"):
            BffCsrfHeader(enabled="no")  # type: ignore[arg-type]

    @pytest.mark.parametrize(("name", "value"), [("x csrf", "1"), ("x-csrf", "a\nb")])
    def test_refuses_a_csrf_header_that_cannot_be_sent(self, name: str, value: str) -> None:
        with pytest.raises(ValueError):  # noqa: PT011 - the Request check's message
            BffCsrfHeader(name=name, value=value)

    def test_refuses_endpoints_that_are_not_bff_endpoints(self) -> None:
        with pytest.raises(TypeError, match="BffEndpoints"):
            BffClient(endpoints={"base_url": BASE_URL})  # type: ignore[arg-type]

    @pytest.mark.parametrize("timeout", [timedelta(0), timedelta(seconds=-1)])
    def test_refuses_a_timeout_that_is_not_positive(self, timeout: timedelta) -> None:
        with pytest.raises(ValueError, match="timeout"):
            BffClient(endpoints=BffEndpoints(base_url=BASE_URL), timeout=timeout)

    @pytest.mark.parametrize("timeout", [3, 3.0, True, "3"])
    def test_refuses_a_timeout_that_is_not_a_timedelta(self, timeout: object) -> None:
        with pytest.raises(TypeError, match="timeout"):
            BffClient(endpoints=BffEndpoints(base_url=BASE_URL), timeout=timeout)  # type: ignore[arg-type]

    def test_refuses_an_authorize_path_that_is_not_text(self) -> None:
        with pytest.raises(TypeError, match="authorize_path"):
            BffClient(endpoints=BffEndpoints(base_url=BASE_URL), authorize_path=1)  # type: ignore[arg-type]

    async def test_closes_only_a_transport_it_created(self) -> None:
        async with BffClient(endpoints=BffEndpoints(base_url=BASE_URL)) as client:
            assert client is not None
        given = Stub(never)
        async with BffClient(endpoints=BffEndpoints(base_url=BASE_URL), transport=given):
            pass


class TestSession:
    async def test_returns_the_enriched_probe(self) -> None:
        client, stub, events = client_for(
            json_answer(
                {
                    "isAuthenticated": True,
                    "user": {"sub": "u1"},
                    "sessionExpiresIn": 300,
                    "logoutUrl": "/auth/logout",
                }
            )
        )
        assert await client.get_session() == SessionState(
            is_authenticated=True,
            user={"sub": "u1"},
            session_expires_in=300,
            logout_url="/auth/logout",
        )
        assert events == []
        sent = stub.requests[0]
        assert (sent.method, sent.url) == ("GET", f"{BASE_URL}/auth/session")
        assert sent.header("accept") == "application/json"
        assert sent.header("x-csrf") == "1"

    @pytest.mark.parametrize(
        "body",
        [
            {"isAuthenticated": False, "user": {"sub": "u1"}, "sessionExpiresIn": 5},
            {"isAuthenticated": False, "logoutUrl": "/auth/logout"},
            {},
        ],
    )
    async def test_drops_every_field_from_an_anonymous_payload(self, body: object) -> None:
        client, _, events = client_for(json_answer(body))
        assert await client.get_session() is SIGNED_OUT
        assert events == []

    @pytest.mark.parametrize(
        "logout_url", ["/auth/logout?return_to=%2F", f"{BASE_URL}/auth/logout"]
    )
    async def test_accepts_a_logout_url_on_the_bff_origin(self, logout_url: str) -> None:
        client, _, events = client_for(
            json_answer({"isAuthenticated": True, "logoutUrl": logout_url})
        )
        assert (await client.get_session()).logout_url == logout_url
        assert events == []

    async def test_reads_a_401_as_signed_out_without_an_error(self) -> None:
        client, _, events = client_for(json_answer({}, 401))
        assert await client.get_session() is SIGNED_OUT
        assert events == []

    @pytest.mark.parametrize(
        "handler",
        [
            json_answer({}, 503),
            json_answer({}, 302, ("location", "https://evil.example/")),
            html_page,
            json_answer(["not", "an", "object"]),
            json_answer({"isAuthenticated": "yes"}),
            json_answer({"isAuthenticated": 1}),
            json_answer({"isAuthenticated": True, "user": "u1"}),
            json_answer({"isAuthenticated": True, "sessionExpiresIn": "300"}),
            json_answer({"isAuthenticated": True, "sessionExpiresIn": 1.5}),
            json_answer({"isAuthenticated": True, "sessionExpiresIn": True}),
            json_answer({"isAuthenticated": True, "logoutUrl": 7}),
            json_answer({"isAuthenticated": True, "logoutUrl": "https://evil.example/logout"}),
            json_answer({"isAuthenticated": True, "logoutUrl": "//evil.example/logout"}),
            json_answer({"isAuthenticated": True, "logoutUrl": "javascript:alert(1)"}),
            json_answer({"isAuthenticated": True, "logoutUrl": "/auth/logout#x"}),
            oversized,
        ],
        ids=[
            "503",
            "redirect",
            "html",
            "array",
            "string-flag",
            "number-flag",
            "string-user",
            "string-expiry",
            "fraction-expiry",
            "bool-expiry",
            "number-logout-url",
            "off-origin-logout-url",
            "protocol-relative-logout-url",
            "script-logout-url",
            "fragment-logout-url",
            "oversized",
        ],
    )
    async def test_reads_a_failed_probe_as_signed_out_and_reports_it(
        self, handler: Handler
    ) -> None:
        client, _, events = client_for(handler)
        assert await client.get_session() is SIGNED_OUT
        assert len(events) == 1
        event = events[0]
        assert isinstance(event, ErrorEvent)
        assert isinstance(event.error, OAuth2Error)

    async def test_reads_an_unreachable_bff_as_signed_out_and_reports_it(self) -> None:
        def unreachable(_request: Request) -> Response:
            raise TransportError("connection refused")

        client, _, events = client_for(unreachable)
        assert await client.get_session() is SIGNED_OUT
        assert [event.type for event in events] == ["error"]

    async def test_renew_session_emits_no_error(self) -> None:
        client, stub, events = client_for(json_answer({}, 503))
        assert await client.renew_session() is SIGNED_OUT
        assert events == []
        assert len(stub.requests) == 1

    async def test_renew_session_reprobes(self) -> None:
        client, stub, _ = client_for(json_answer({"isAuthenticated": True}))
        assert (await client.renew_session()).is_authenticated is True
        assert (await client.renew_session()).is_authenticated is True
        assert len(stub.requests) == 2

    async def test_get_user_reads_the_probe(self) -> None:
        client, _, _ = client_for(json_answer({"isAuthenticated": True, "user": {"sub": "u1"}}))
        assert await client.get_user() == {"sub": "u1"}
        anonymous, _, _ = client_for(json_answer({"isAuthenticated": False}))
        assert await anonymous.get_user() is None

    async def test_honors_a_custom_csrf_header(self) -> None:
        client, stub, _ = client_for(
            json_answer({}, 401), csrf_header=BffCsrfHeader(name="X-Requested-With", value="spa")
        )
        await client.get_session()
        assert stub.requests[0].header("x-requested-with") == "spa"
        assert stub.requests[0].header("x-csrf") is None

    async def test_sends_no_csrf_header_when_disabled(self) -> None:
        client, stub, _ = client_for(json_answer({}, 401), csrf_header=BffCsrfHeader(enabled=False))
        await client.get_session()
        assert stub.requests[0].header("x-csrf") is None

    async def test_bounds_the_probe(self) -> None:
        client, stub, _ = client_for(json_answer({}, 401), timeout=timedelta(seconds=3))
        await client.get_session()
        assert stub.limits[0] == HttpLimits(
            timeout=timedelta(seconds=3), max_response_bytes=64 * 1024
        )


class TestFetch:
    async def test_sends_the_csrf_header_and_origin_on_an_unsafe_method(self) -> None:
        client, stub, _ = client_for(json_answer({"ok": True}))
        response = await client.fetch(
            Request(method="POST", url=f"{BASE_URL}/api/items", body=b"{}")
        )
        assert response.status == 200
        sent = stub.requests[0]
        assert sent.header("x-csrf") == "1"
        assert sent.header("origin") == BASE_URL
        assert sent.body == b"{}"

    async def test_sends_no_origin_on_a_safe_method(self) -> None:
        client, stub, _ = client_for(json_answer({}))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"))
        assert stub.requests[0].header("origin") is None
        assert stub.requests[0].header("x-csrf") == "1"

    async def test_leaves_caller_set_headers_alone(self) -> None:
        client, stub, _ = client_for(json_answer({}))
        await client.fetch(
            Request(
                method="POST",
                url=f"{BASE_URL}/api/items",
                headers=(("x-csrf", "mine"), ("origin", BASE_URL), ("content-type", "text/plain")),
            )
        )
        sent = stub.requests[0]
        assert sent.header_values("x-csrf") == ("mine",)
        assert sent.header_values("origin") == (BASE_URL,)
        assert sent.header("content-type") == "text/plain"

    async def test_emits_logged_out_on_a_401_and_returns_it(self) -> None:
        client, _, events = client_for(json_answer({"error": "x"}, 401))
        response = await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"))
        assert response.status == 401
        assert events == [LoggedOutEvent(reason="session_expired")]

    async def test_returns_other_responses_untouched(self) -> None:
        client, _, events = client_for(json_answer({}, 302, ("location", "/elsewhere")))
        response = await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"))
        assert (response.status, response.header("location")) == (302, "/elsewhere")
        assert events == []

    async def test_sends_with_the_given_limits(self) -> None:
        client, stub, _ = client_for(json_answer({}), timeout=timedelta(seconds=4))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"))
        limits = HttpLimits(timeout=timedelta(seconds=2), max_response_bytes=10 * 1024 * 1024)
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"), limits=limits)
        assert stub.limits == [
            HttpLimits(timeout=timedelta(seconds=4), max_response_bytes=64 * 1024),
            limits,
        ]

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example/api",
            "http://bff.example/api",
            "https://bff.example:8443/api",
            "https://user@bff.example/api",
            "https://bff.example/api#frag",
        ],
    )
    async def test_refuses_a_request_outside_the_bff_origin(self, url: str) -> None:
        client, stub, _ = client_for(never)
        with pytest.raises(ValueError, match="origin"):
            await client.fetch(Request(method="GET", url=url))
        assert stub.requests == []

    @pytest.mark.parametrize(
        "name", ["host", "content-length", "transfer-encoding", "connection", "te"]
    )
    async def test_refuses_a_header_it_sets_itself(self, name: str) -> None:
        client, stub, _ = client_for(never)
        with pytest.raises(ValueError, match=name):
            await client.fetch(
                Request(method="GET", url=f"{BASE_URL}/api", headers=((name, "evil.example"),))
            )
        assert stub.requests == []

    @pytest.mark.parametrize("method", ["post", "Get", "TRACE", "CONNECT", "PROPFIND"])
    async def test_refuses_a_method_that_is_not_an_upper_case_fetch_method(
        self, method: str
    ) -> None:
        client, stub, _ = client_for(never)
        with pytest.raises(ValueError, match="upper case"):
            await client.fetch(Request(method=method, url=f"{BASE_URL}/api"))
        assert stub.requests == []

    async def test_sends_the_url_as_parsed(self) -> None:
        client, stub, _ = client_for(json_answer({}))
        await client.fetch(Request(method="GET", url="https://BFF.example/a/../api\\items"))
        assert stub.requests[0].url == f"{BASE_URL}/api/items"

    async def test_raises_when_the_bff_cannot_be_reached(self) -> None:
        def unreachable(_request: Request) -> Response:
            raise TransportError("connection refused")

        client, _, _ = client_for(unreachable)
        with pytest.raises(OAuth2Error) as caught:
            await client.fetch(Request(method="GET", url=f"{BASE_URL}/api"))
        assert caught.value.code == "temporarily_unavailable"


class TestCookies:
    async def test_keeps_the_session_cookie_for_later_requests(self) -> None:
        answers = iter(
            [
                Response(
                    status=302,
                    headers=(
                        ("set-cookie", "__Host-s=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
                        ("set-cookie", "other=1; Path=/api; Secure"),
                        ("set-cookie", "unknown=1; Priority=High; Secure; Path=/"),
                    ),
                ),
                Response(status=200),
                Response(status=200),
            ]
        )
        client, stub, _ = client_for(lambda _r: next(answers))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/auth/callback"))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"))
        await client.fetch(
            Request(method="GET", url=f"{BASE_URL}/x", headers=(("cookie", "mine=1"),))
        )
        assert stub.requests[0].header("cookie") is None
        cookie = stub.requests[1].header("cookie") or ""
        assert sorted(cookie.split("; ")) == ["__Host-s=abc", "other=1", "unknown=1"]
        assert stub.requests[2].header("cookie") == "mine=1"

    async def test_ignores_an_unknown_attribute(self) -> None:
        # A cookie parser that took Priority=High for a second cookie would
        # send it, and drop Path from the first.
        answers = iter(
            [
                Response(status=200, headers=(("set-cookie", "s=abc; Priority=High; Path=/api"),)),
                Response(status=200),
                Response(status=200),
            ]
        )
        client, stub, _ = client_for(lambda _r: next(answers))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/login"))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/api/items"))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/other"))
        assert stub.requests[1].header("cookie") == "s=abc"
        assert stub.requests[2].header("cookie") is None

    async def test_refuses_a_cookie_for_another_host(self) -> None:
        answers = iter(
            [
                Response(
                    status=200,
                    headers=(
                        ("set-cookie", "a=1; Domain=evil.example; Path=/"),
                        ("set-cookie", "b=1; Domain=other.bff.example; Path=/"),
                    ),
                ),
                Response(status=200),
            ]
        )
        client, stub, _ = client_for(lambda _r: next(answers))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/auth/callback"))
        await client.fetch(Request(method="GET", url=f"{BASE_URL}/auth/session"))
        assert stub.requests[1].header("cookie") is None

    async def test_sends_a_secure_cookie_back_to_a_loopback_http_bff(self) -> None:
        base = "http://127.0.0.1:3000"
        answers = iter(
            [
                Response(status=302, headers=(("set-cookie", "__Host-s=abc; Path=/; Secure"),)),
                Response(status=200),
            ]
        )
        client, stub, _ = client_for(lambda _r: next(answers), base_url=base)
        await client.fetch(Request(method="GET", url=f"{base}/auth/callback"))
        await client.fetch(Request(method="GET", url=f"{base}/auth/session"))
        assert stub.requests[1].header("cookie") == "__Host-s=abc"

    async def test_drops_an_expired_cookie(self) -> None:
        answers = iter(
            [
                Response(
                    status=200,
                    headers=(("set-cookie", "s=abc; Path=/"), ("set-cookie", "t=1; Path=/")),
                ),
                Response(
                    status=200,
                    headers=(
                        ("set-cookie", "s=; Path=/; Max-Age=0"),
                        ("set-cookie", "t=; Path=/; Expires=Mon, 01 Jan 1990 00:00:00 GMT"),
                    ),
                ),
                Response(status=200),
            ]
        )
        client, stub, _ = client_for(lambda _r: next(answers))
        for _ in range(3):
            await client.fetch(Request(method="GET", url=f"{BASE_URL}/auth/session"))
        assert sorted((stub.requests[1].header("cookie") or "").split("; ")) == ["s=abc", "t=1"]
        assert stub.requests[2].header("cookie") is None


@dataclass
class AsgiTransport:
    """Sends each request through an ASGI app, as a BFF server would answer it."""

    app: Any

    async def send(self, request: Request, _limits: HttpLimits, /) -> Response:
        return await call_asgi(self.app, request)


class TestAgainstABff:
    async def test_signs_in_reads_the_session_and_signs_out(self) -> None:
        fixture = await build_fixture()
        bff = fixture.make_csrf_bff()
        client = BffClient(
            endpoints=BffEndpoints(base_url=ISSUER), transport=AsgiTransport(bff.asgi())
        )
        events: list[OAuth2ClientEvent] = []
        client.subscribe(events.append)
        assert await client.get_session() is SIGNED_OUT

        login = await client.fetch(
            Request(method="GET", url=(await client.login(return_to="/dashboard")).url)
        )
        assert login.status == 302
        authorize = login.header("location")
        assert authorize is not None
        callback = await fixture.authorize(authorize)
        finished = await client.fetch(Request(method="GET", url=callback))
        assert (finished.status, finished.header("location")) == (302, "/dashboard")

        session = await client.get_session()
        assert session.is_authenticated is True
        assert session.session_expires_in is not None
        assert await client.renew_session() == session

        # A GET from this client has no Sec-Fetch-Site, so the BFF refuses it.
        refused = await client.fetch(Request(method="GET", url=f"{ISSUER}/auth/logout"))
        assert refused.status == 403
        assert (await client.get_session()).is_authenticated is True

        logout = await client.logout(return_to="/bye")
        assert logout.url == f"{ISSUER}/bye"
        assert await client.get_session() is SIGNED_OUT
        assert events == [LoggedOutEvent(reason="user")]

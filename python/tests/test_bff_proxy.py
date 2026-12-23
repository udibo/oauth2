"""The full-proxy BFF: ``Bff.proxy``.

Ported from ``typescript/src/adapters/hono/bff/proxy.test.ts`` and the proxy
CSRF cases of ``bff.test.ts``. TypeScript streams bodies through ``fetch``;
Python buffers them through an :class:`~udibo.oauth2.transport.HttpTransport`,
so the streaming cases check the buffered body and the transport's limits
instead, and ``Content-Encoding`` passes because nothing decodes the body.
The URL mapping replays ``conformance/vectors/bff-proxy-url.json``.
"""

from __future__ import annotations

import asyncio
import json
import pickle
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs

import pytest
from ada_url import URL

from tests._fake_auth_server import ID_TOKEN_JWKS
from udibo.oauth2 import Secret
from udibo.oauth2.asgi import Message
from udibo.oauth2.bff import (
    DEFAULT_PROXY_FORWARD_HEADERS,
    DEFAULT_PROXY_LIMITS,
    Bff,
    BffCookieOptions,
    BffCsrfOptions,
    BffProxy,
    EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
    SessionCookieTooLargeError,
    SessionData,
    SessionStore,
)
from udibo.oauth2.bff._proxy import ProxyPathError, resolve_proxy_url
from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
from udibo.oauth2.client.storage import TokenBundle
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import (
    AiohttpTransport,
    HttpLimits,
    RequestRefusedError,
    ResponseTooLargeError,
    TransportError,
    TransportTimeoutError,
)

from ._bff import call_asgi
from ._shared import vector

ISSUER = "http://localhost"
UPSTREAM = "https://api.example.test/v1"
COOKIE_NAME = "oauth2_session"
CSRF = (("x-csrf", "1"),)
SECRET = "0123456789abcdef0123456789abcdef"
PROXY_URL = vector("bff-proxy-url.json")

Respond = Callable[[int, Request], Response | Exception]


@dataclass
class Upstream:
    """Records every proxied call and answers with ``respond(attempt, request)``."""

    respond: Respond
    calls: list[Request] = field(default_factory=list[Request])
    limits: list[HttpLimits] = field(default_factory=list[HttpLimits])

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.calls.append(request)
        self.limits.append(limits)
        result = self.respond(len(self.calls), request)
        if isinstance(result, Exception):
            raise result
        return result


def answer(
    body: bytes | str = b"[]", *, status: int = 200, headers: tuple[tuple[str, str], ...] = ()
) -> Respond:
    raw = body.encode() if isinstance(body, str) else body

    def respond(_attempt: int, _request: Request) -> Response:
        return Response(status=status, headers=headers, body=raw)

    return respond


INVALID_TOKEN = Response(
    status=401, headers=(("www-authenticate", 'Bearer error="invalid_token"'),)
)


@dataclass
class Idp:
    """The authorization server's token endpoint.

    ``fails`` refuses the grant (``invalid_grant``); ``unavailable`` fails to
    answer, as a blip or an overloaded server does.
    """

    fails: bool = False
    unavailable: str | None = None
    refresh_tokens_seen: list[str] = field(default_factory=list[str])
    issued: int = 1

    async def send(self, request: Request, _limits: HttpLimits, /) -> Response:
        form = parse_qs(request.body.decode())
        self.refresh_tokens_seen.append(form.get("refresh_token", [""])[0])
        if self.unavailable == "transport":
            raise TransportError("connection reset")
        if self.unavailable == "server":
            return Response(status=503, body=b"upstream is having a moment")
        if self.fails:
            return _json(400, {"error": "invalid_grant"})
        self.issued += 1
        return _json(
            200,
            {
                "access_token": f"access-{self.issued}",
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": f"refresh-{self.issued}",
            },
        )


def _json(status: int, body: object) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/json"),),
        body=json.dumps(body).encode(),
    )


def make_bff(idp: Any, **overrides: Any) -> Bff:
    settings: dict[str, Any] = {
        "client": DirectClient(
            client_id="bff-client",
            client_secret="shh",
            redirect_uri=f"{ISSUER}/auth/callback",
            endpoints=AuthorizationServerEndpoints(
                authorization=f"{ISSUER}/authorize",
                token=f"{ISSUER}/token",
                revocation=f"{ISSUER}/revoke",
            ),
            expected_issuer=ISSUER,
            id_token_keys=ID_TOKEN_JWKS,
            transport=idp,
        ),
        "session_store": MemorySessionStore(),
        "auth_request_storage": MemoryAuthRequestStorageFactory(),
        "cookie": BffCookieOptions(secure=False),
    }
    settings.update(overrides)
    return Bff(**settings)


def session(*, expires_in: timedelta = timedelta(hours=1), **overrides: Any) -> SessionData:
    now = datetime.now(UTC)
    settings: dict[str, Any] = {
        "tokens": TokenBundle(
            access_token=Secret("access-1"), access_token_expires_at=now + expires_in
        ),
        "refresh_token": Secret("refresh-1"),
        "user": {"sub": "user-1"},
        "created_at": now,
        "updated_at": now,
    }
    settings.update(overrides)
    return SessionData(**settings)


async def seed(store: SessionStore, **overrides: Any) -> str:
    return await store.create(session(**overrides))


def cookie(value: str) -> tuple[tuple[str, str], ...]:
    return (("cookie", f"{COOKIE_NAME}={value}"),)


def request(
    path: str,
    *headers: tuple[tuple[str, str], ...],
    method: str = "GET",
    body: bytes = b"",
) -> Request:
    flat = tuple(pair for group in headers for pair in group)
    return Request(method=method, url=f"{ISSUER}{path}", headers=flat, body=body)


def mount(bff: Bff, upstream: Upstream, target: str = UPSTREAM, **options: Any) -> BffProxy:
    options.setdefault("strip_prefix", "/api")
    return bff.proxy(target, transport=upstream, **options)


def authorization(call: Request) -> str | None:
    return call.header("authorization")


def body_json(response: Response) -> Any:
    return json.loads(response.body)


def set_cookie_headers(response: Response) -> list[str]:
    return [value for name, value in response.headers if name == "set-cookie"]


class TestRequestPassthrough:
    async def test_maps_method_path_and_query_onto_the_target(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request(
                "/api/things?page=2&q=a%20b",
                cookie(await seed(bff.session_store)),
                CSRF,
                method="DELETE",
            )
        )

        assert res.status == 200
        assert len(upstream.calls) == 1
        assert upstream.calls[0].url == "https://api.example.test/v1/things?page=2&q=a%20b"
        assert upstream.calls[0].method == "DELETE"

    async def test_appends_the_whole_path_when_no_prefix_is_stripped(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream, strip_prefix=None)

        await proxy.handle(request("/api/things", cookie(await seed(bff.session_store)), CSRF))

        assert upstream.calls[0].url == "https://api.example.test/v1/api/things"

    async def test_normalizes_a_target_with_a_trailing_slash(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream, f"{UPSTREAM}/")

        await proxy.handle(request("/api/things", cookie(await seed(bff.session_store)), CSRF))

        assert upstream.calls[0].url == "https://api.example.test/v1/things"

    async def test_maps_a_bare_mount_prefix_onto_the_target_root(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        await proxy.handle(request("/api", cookie(await seed(bff.session_store)), CSRF))

        assert upstream.calls[0].url == "https://api.example.test/v1/"

    async def test_forwards_the_request_body(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer("created", status=201))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (("content-type", "application/json"),),
                method="POST",
                body=b'{"name":"widget"}',
            )
        )

        assert res.status == 201
        assert json.loads(upstream.calls[0].body) == {"name": "widget"}
        assert upstream.calls[0].header("content-type") == "application/json"

    async def test_refuses_encoded_dot_segments(self) -> None:
        # Hono resolves %2e%2e before the handler sees the URL; ASGI hands over
        # the raw path, so the vectors' refusal applies.
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things/%2e%2e/secret", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 400
        assert body_json(res) == {
            "error": "invalid_request",
            "error_description": "invalid proxy path",
        }
        assert upstream.calls == []

    async def test_target_query_wins_over_an_inbound_parameter(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream, f"{UPSTREAM}?tenant=acme")
        session_cookie = cookie(await seed(bff.session_store))

        await proxy.handle(request("/api/things?page=2", session_cookie, CSRF))
        assert upstream.calls[0].url == "https://api.example.test/v1/things?page=2&tenant=acme"

        await proxy.handle(request("/api/things?tenant=evil", session_cookie, CSRF))
        assert URL(upstream.calls[1].url).search == "?tenant=acme"

    @pytest.mark.parametrize("path", ["/api/files/a%2Fb", "/api/repos/octo%2Fcat"])
    async def test_forwards_an_encoded_separator_inside_an_id(self, path: str) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(request(path, cookie(await seed(bff.session_store)), CSRF))

        assert res.status == 200
        assert upstream.calls[0].url == f"https://api.example.test/v1{path.removeprefix('/api')}"

    @pytest.mark.parametrize(
        "path", ["/api/things/%C0%AF%C0%AE%C0%AE", "/api/%2e%2e%2f%2e%2e%2fadmin"]
    )
    async def test_refuses_a_segment_that_hides_a_separator_or_a_bad_escape(
        self, path: str
    ) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(request(path, cookie(await seed(bff.session_store)), CSRF))

        assert res.status == 400
        assert body_json(res)["error"] == "invalid_request"
        assert upstream.calls == []

    async def test_a_bad_path_is_refused_before_the_session_is_read(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(bff.session_store, expires_in=timedelta(seconds=5))

        res = await proxy.handle(request("/api/a/../b", cookie(value), CSRF))

        assert res.status == 400
        assert idp.refresh_tokens_seen == []


class TestRequestHeaderHygiene:
    async def test_attaches_the_sessions_access_token(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        await proxy.handle(request("/api/things", cookie(await seed(bff.session_store)), CSRF))

        assert authorization(upstream.calls[0]) == "Bearer access-1"

    async def test_never_forwards_the_cookie_the_csrf_header_or_an_inbound_authorization(
        self,
    ) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (("authorization", "Bearer attacker-supplied"),),
            )
        )

        call = upstream.calls[0]
        assert call.header("cookie") is None
        assert call.header("x-csrf") is None
        assert call.header_values("authorization") == ("Bearer access-1",)

    async def test_an_inbound_bearer_does_not_stand_in_for_a_session(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", (("authorization", "Bearer attacker-supplied"),))
        )

        assert res.status == 401
        assert upstream.calls == []

    async def test_strips_hop_by_hop_headers_and_forwards_the_allowlisted_ones(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (
                    ("accept", "application/json"),
                    ("accept-language", "en-US"),
                    ("if-none-match", '"abc"'),
                    ("te", "trailers"),
                    ("proxy-authorization", "Basic abc"),
                    ("x-internal-note", "secret"),
                    ("host", "evil.example"),
                    ("content-length", "0"),
                    ("accept-encoding", "gzip"),
                ),
            )
        )

        call = upstream.calls[0]
        assert call.header("accept") == "application/json"
        assert call.header("accept-language") == "en-US"
        assert call.header("if-none-match") == '"abc"'
        for name in (
            "te",
            "proxy-authorization",
            "x-internal-note",
            "host",
            "content-length",
            "accept-encoding",
        ):
            assert call.header(name) is None, name

    async def test_forwards_extra_headers_named_but_never_the_denied_ones(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(
            bff,
            upstream,
            forward_headers=[*DEFAULT_PROXY_FORWARD_HEADERS, "X-Tenant", "cookie", "x-csrf"],
        )

        await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (("x-tenant", "acme"),),
            )
        )

        call = upstream.calls[0]
        assert call.header("x-tenant") == "acme"
        assert call.header("cookie") is None
        assert call.header("x-csrf") is None

    async def test_an_empty_forward_list_sends_only_the_bearer(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream, forward_headers=())

        await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (("accept", "application/json"),),
            )
        )

        assert upstream.calls[0].headers == (("authorization", "Bearer access-1"),)

    async def test_joins_a_repeated_request_header(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (("accept", "a/b"), ("Accept", "c/d"), ("tracestate", "x=1")),
            )
        )

        assert upstream.calls[0].header_values("accept") == ("a/b, c/d",)
        assert upstream.calls[0].header("tracestate") == "x=1"

    @pytest.mark.parametrize("method", ["TRACE", "TRACK", "CONNECT", "trace"])
    async def test_never_sends_a_method_that_echoes_the_token(self, method: str) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(bff.session_store, **_expiring())

        res = await proxy.handle(request("/api/things", cookie(value), CSRF, method=method))

        assert res.status == 405
        assert body_json(res)["error"] == "invalid_request"
        assert upstream.calls == []
        assert idp.refresh_tokens_seen == []

    async def test_returns_upstream_redirects_rather_than_following_them(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(b"", status=302, headers=(("location", "https://elsewhere.test/"),))
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 302
        assert res.header("location") == "https://elsewhere.test/"
        assert len(upstream.calls) == 1


class TestResponseHeaderHygiene:
    async def test_drops_set_cookie_and_hop_by_hop_but_keeps_the_content_coding(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(
                b"\x1f\x8b-gzipped",
                headers=(
                    ("content-type", "application/json"),
                    ("x-total-count", "17"),
                    ("set-cookie", "upstream=1; Path=/"),
                    ("connection", "keep-alive"),
                    ("transfer-encoding", "chunked"),
                    ("content-encoding", "gzip"),
                    ("content-length", "11"),
                ),
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("content-type") == "application/json"
        assert res.header("x-total-count") == "17"
        assert set_cookie_headers(res) == []
        assert res.header("connection") is None
        assert res.header("transfer-encoding") is None
        assert res.header("content-length") is None
        # Nothing decoded the body, so the coding still describes it.
        assert res.header("content-encoding") == "gzip"
        assert res.body == b"\x1f\x8b-gzipped"

    async def test_drops_headers_the_upstream_connection_field_names(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(
                headers=(
                    ("connection", "x-internal-hop, close"),
                    ("x-internal-hop", "leaked"),
                    ("x-kept", "yes"),
                )
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("x-internal-hop") is None
        assert res.header("connection") is None
        assert res.header("x-kept") == "yes"

    async def test_rewrites_an_upstream_location_into_the_mount(self) -> None:
        def respond(attempt: int, _request: Request) -> Response:
            location = "https://api.example.test/v1/things/42" if attempt == 1 else "/v1/things/43"
            return Response(
                status=201,
                headers=(
                    ("location", location),
                    ("content-location", "https://api.example.test/v1/things/42?full=1"),
                ),
            )

        bff = make_bff(Idp())
        upstream = Upstream(respond)
        proxy = mount(bff, upstream)
        session_cookie = cookie(await seed(bff.session_store))

        absolute = await proxy.handle(request("/api/things", session_cookie, CSRF, method="POST"))
        assert absolute.header("location") == "/api/things/42"
        assert absolute.header("content-location") == "/api/things/42?full=1"

        relative = await proxy.handle(request("/api/things", session_cookie, CSRF, method="POST"))
        assert relative.header("location") == "/api/things/43"

    @pytest.mark.parametrize(
        "location",
        [
            "https://cdn.example.com/blob/1",
            "https://api.example.test/v2/things",
            "https://api.example.test/v10/things",
            "http://api.example.test/v1/things",
        ],
    )
    async def test_leaves_a_location_outside_the_base_alone(self, location: str) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer(b"", status=302, headers=(("location", location),)))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("location") == location

    async def test_marks_the_response_private_cookie_varying_and_nosniff(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(
                headers=(
                    ("cache-control", "public, max-age=60"),
                    ("vary", "Accept-Encoding"),
                    ("x-content-type-options", "sniff-away"),
                )
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        # TypeScript answers "private, public, max-age=60": Python drops the
        # "public" a shared cache would act on.
        assert res.header("cache-control") == "private, max-age=60"
        assert res.header("vary") == "Accept-Encoding, Cookie"
        assert res.header_values("x-content-type-options") == ("nosniff",)

    @pytest.mark.parametrize(
        ("cache_control", "vary", "expected_vary"),
        [
            ("no-store", None, "Cookie"),
            ("no-store", "Accept, cookie", "Accept, cookie"),
            ("private", "*", "*"),
        ],
    )
    async def test_does_not_double_up_an_upstream_that_is_already_private(
        self, cache_control: str, vary: str | None, expected_vary: str
    ) -> None:
        headers: tuple[tuple[str, str], ...] = (("cache-control", cache_control),)
        if vary is not None:
            headers = (*headers, ("vary", vary))
        bff = make_bff(Idp())
        upstream = Upstream(answer(headers=headers))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("cache-control") == cache_control
        assert res.header("vary") == expected_vary

    @pytest.mark.parametrize(
        ("cache_control", "expected"),
        [
            ('private="x-a"', 'private, private="x-a"'),
            ("public, s-maxage=600, max-age=60", "private, max-age=60"),
            ("PUBLIC", "private"),
        ],
    )
    async def test_a_qualified_private_or_a_shared_directive_is_made_private(
        self, cache_control: str, expected: str
    ) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer(headers=(("cache-control", cache_control),)))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("cache-control") == expected

    async def test_drops_upstream_cors_headers(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(
                headers=(
                    ("access-control-allow-origin", "https://evil.example"),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("x-kept", "yes"),
                )
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("access-control-allow-origin") is None
        assert res.header("access-control-allow-credentials") is None
        assert res.header("x-kept") == "yes"

    @pytest.mark.parametrize(
        "location",
        [
            "https://api.example.test/v1//evil.example/",
            "/v1//evil.example/",
            "/v1/\\evil.example/",
        ],
    )
    async def test_never_rewrites_a_location_into_a_protocol_relative_url(
        self, location: str
    ) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer(b"", status=301, headers=(("location", location),)))
        proxy = mount(bff, upstream, strip_prefix=None)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        rewritten = res.header("location")
        assert rewritten == location
        assert rewritten is not None
        assert not rewritten.startswith(("//", "/\\"))

    @pytest.mark.parametrize("status", [204, 304])
    async def test_keeps_content_length_on_a_body_less_status(self, status: int) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer(b"", status=status, headers=(("content-length", "42"),)))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.header("content-length") == "42"

    async def test_a_head_answer_has_no_body(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer(b"unexpected", headers=(("content-length", "10"),)))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF, method="HEAD")
        )

        assert res.body == b""
        assert res.header("content-length") == "10"

    async def test_keeps_content_length_on_a_head_response(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(b"", headers=(("content-length", "42"), ("content-type", "text/plain")))
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF, method="HEAD")
        )

        assert res.status == 200
        assert res.header("content-length") == "42"
        assert res.header("content-type") == "text/plain"
        assert res.body == b""

    async def test_returns_the_whole_response_body(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer("one|two|three"))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/stream", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.body == b"one|two|three"

    async def test_passes_an_upstream_5xx_problem_body_through_verbatim(self) -> None:
        problem = {
            "type": "https://api.example.test/errors/overloaded",
            "title": "Service Unavailable",
            "status": 503,
        }
        bff = make_bff(Idp())
        upstream = Upstream(
            answer(
                json.dumps(problem),
                status=503,
                headers=(
                    ("content-type", "application/problem+json"),
                    ("retry-after", "30"),
                ),
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 503
        assert res.header("content-type") == "application/problem+json"
        assert res.header("retry-after") == "30"
        assert body_json(res) == problem

    @pytest.mark.parametrize(
        "error",
        [
            TransportError("connection refused"),
            TransportTimeoutError("request timed out"),
            ResponseTooLargeError(10),
            RequestRefusedError("10.0.0.1 is not a public address"),
        ],
    )
    async def test_answers_502_when_the_upstream_cannot_answer(self, error: TransportError) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(lambda _attempt, _request: error)
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 502
        assert body_json(res) == {
            "error": "temporarily_unavailable",
            "error_description": "upstream request failed",
        }

    async def test_a_programming_error_in_the_transport_propagates(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(lambda _attempt, _request: RuntimeError("bug"))
        proxy = mount(bff, upstream)

        with pytest.raises(RuntimeError, match="bug"):
            await proxy.handle(request("/api/things", cookie(await seed(bff.session_store)), CSRF))

    async def test_sends_with_the_limits_given(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        limits = HttpLimits(timeout=2.0, max_response_bytes=100)

        default = mount(bff, upstream)
        tight = mount(bff, upstream, limits=limits)
        session_cookie = cookie(await seed(bff.session_store))
        await default.handle(request("/api/things", session_cookie, CSRF))
        await tight.handle(request("/api/things", session_cookie, CSRF))

        assert upstream.limits == [DEFAULT_PROXY_LIMITS, limits]


def _expiring(seconds: int = 5) -> dict[str, Any]:
    return {"expires_in": timedelta(seconds=seconds)}


class TestSessionAndRefresh:
    async def test_answers_401_without_calling_upstream_when_there_is_no_session(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(request("/api/things", CSRF))

        assert res.status == 401
        assert res.header("www-authenticate") == 'Bearer error="invalid_token"'
        assert body_json(res) == {
            "error": "invalid_token",
            "error_description": "no active session",
        }
        assert upstream.calls == []

    async def test_an_unknown_session_cookie_is_401(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(request("/api/things", cookie("not-a-session"), CSRF))

        assert res.status == 401
        assert upstream.calls == []

    async def test_refreshes_proactively_when_the_token_is_near_expiry(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(bff.session_store, **_expiring())

        await proxy.handle(request("/api/things", cookie(value), CSRF))

        assert idp.refresh_tokens_seen == ["refresh-1"]
        assert authorization(upstream.calls[0]) == "Bearer access-2"

    @pytest.mark.parametrize("unavailable", ["transport", "server"])
    async def test_answers_502_when_a_proactive_refresh_cannot_reach_the_idp(
        self, unavailable: str
    ) -> None:
        store = MemorySessionStore()
        bff = make_bff(Idp(unavailable=unavailable), session_store=store)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(store, **_expiring())

        res = await proxy.handle(request("/api/things", cookie(value), CSRF))

        assert res.status == 502
        assert body_json(res)["error"] == "temporarily_unavailable"
        assert upstream.calls == []
        live = await store.read(value)
        assert live is not None
        assert live.tokens.access_token.expose() == "access-1"
        assert set_cookie_headers(res) == []

    async def test_answers_401_and_clears_the_session_when_a_proactive_refresh_is_refused(
        self,
    ) -> None:
        store = MemorySessionStore()
        bff = make_bff(Idp(fails=True), session_store=store)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(store, **_expiring())

        res = await proxy.handle(request("/api/things", cookie(value), CSRF))

        assert res.status == 401
        assert body_json(res)["error"] == "invalid_token"
        assert upstream.calls == []
        assert await store.read(value) is None
        assert any(c.startswith(f"{COOKIE_NAME}=;") for c in set_cookie_headers(res))

    async def test_retries_once_with_a_refreshed_token_after_an_invalid_token_401(
        self,
    ) -> None:
        idp = Idp()
        bff = make_bff(idp)

        def respond(attempt: int, _request: Request) -> Response:
            if attempt == 1:
                return replace(
                    INVALID_TOKEN,
                    headers=(*INVALID_TOKEN.headers, ("content-type", "application/json")),
                    body=b'{"error":"invalid_token"}',
                )
            return _json(200, {"ok": True})

        upstream = Upstream(respond)
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 200
        assert body_json(res) == {"ok": True}
        assert len(upstream.calls) == 2
        assert authorization(upstream.calls[0]) == "Bearer access-1"
        assert authorization(upstream.calls[1]) == "Bearer access-2"
        assert upstream.calls[1].body == b""
        assert idp.refresh_tokens_seen == ["refresh-1"]

    @pytest.mark.parametrize(
        "challenge",
        [
            'Bearer error="invalid_token"',
            'Bearer realm="api", error=invalid_token, error_description="expired"',
            'bearer ERROR = "invalid_token"',
            'Basic realm="api", Bearer realm="api", error=invalid_token',
        ],
    )
    async def test_reads_the_challenge_as_typescript_does(self, challenge: str) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(
            lambda attempt, _request: (
                Response(status=401, headers=(("www-authenticate", challenge),))
                if attempt == 1
                else Response(status=200)
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 200
        assert len(upstream.calls) == 2

    async def test_retries_at_most_once(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(lambda _attempt, _request: INVALID_TOKEN)
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 401
        assert len(upstream.calls) == 2
        assert len(idp.refresh_tokens_seen) == 1

    async def test_clears_the_session_and_answers_401_when_the_refresh_fails(self) -> None:
        store = MemorySessionStore()
        bff = make_bff(Idp(fails=True), session_store=store)
        upstream = Upstream(lambda _attempt, _request: INVALID_TOKEN)
        proxy = mount(bff, upstream)
        value = await seed(store)

        res = await proxy.handle(request("/api/things", cookie(value), CSRF))

        assert res.status == 401
        assert res.header("www-authenticate") == 'Bearer error="invalid_token"'
        assert body_json(res) == {
            "error": "invalid_token",
            "error_description": "session refresh failed",
        }
        assert len(upstream.calls) == 1
        assert await store.read(value) is None
        assert any(c.startswith(f"{COOKIE_NAME}=") for c in set_cookie_headers(res))

    async def test_a_second_upstream_failure_after_a_refresh_is_502(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(
            lambda attempt, _request: (
                INVALID_TOKEN if attempt == 1 else TransportError("connection reset")
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 502
        assert body_json(res)["error_description"] == "upstream request failed"

    async def test_shares_one_refresh_across_concurrent_requests(self) -> None:
        idp = Idp()
        store = MemorySessionStore()
        bff = make_bff(idp, session_store=store)
        seen: set[str] = set()

        def respond(_attempt: int, call: Request) -> Response:
            token = call.header("authorization")
            if token == "Bearer access-1":
                return INVALID_TOKEN
            seen.add(token or "")
            return _json(200, {"ok": True})

        upstream = Upstream(respond)
        proxy = mount(bff, upstream)
        value = await seed(store)

        responses = await asyncio.gather(
            *(proxy.handle(request("/api/things", cookie(value), CSRF)) for _ in range(3))
        )

        for res in responses:
            assert res.status == 200
            assert body_json(res) == {"ok": True}
        assert idp.refresh_tokens_seen == ["refresh-1"]
        assert seen == {"Bearer access-2"}
        live = await store.read(value)
        assert live is not None
        assert live.tokens.access_token.expose() == "access-2"

    @pytest.mark.parametrize("unavailable", ["transport", "server"])
    async def test_keeps_the_session_when_the_idp_cannot_answer_the_refresh(
        self, unavailable: str
    ) -> None:
        store = MemorySessionStore()
        bff = make_bff(Idp(unavailable=unavailable), session_store=store)
        upstream = Upstream(lambda _attempt, _request: INVALID_TOKEN)
        proxy = mount(bff, upstream)
        value = await seed(store)

        res = await proxy.handle(request("/api/things", cookie(value), CSRF))

        assert res.status == 502
        assert body_json(res)["error"] == "temporarily_unavailable"
        live = await store.read(value)
        assert live is not None
        assert live.tokens.access_token.expose() == "access-1"
        assert set_cookie_headers(res) == []

    async def test_adopts_the_current_session_when_another_request_rotated_it(self) -> None:
        store = MemorySessionStore()
        holder: list[str] = []

        class RotatingIdp:
            refresh_tokens_seen: list[str] = []  # noqa: RUF012 - one instance per test

            async def send(self, request: Request, _limits: HttpLimits, /) -> Response:
                form = parse_qs(request.body.decode())
                self.refresh_tokens_seen.append(form["refresh_token"][0])
                live = await store.read(holder[0])
                assert live is not None
                await store.update(
                    holder[0],
                    replace(
                        live,
                        tokens=replace(live.tokens, access_token=Secret("access-9")),
                        refresh_token=Secret("refresh-9"),
                    ),
                )
                return _json(400, {"error": "invalid_grant"})

        bff = make_bff(RotatingIdp(), session_store=store)
        upstream = Upstream(
            lambda attempt, _request: INVALID_TOKEN if attempt == 1 else Response(status=200)
        )
        proxy = mount(bff, upstream)
        holder.append(await seed(store))

        res = await proxy.handle(request("/api/things", cookie(holder[0]), CSRF))

        assert res.status == 200
        assert authorization(upstream.calls[1]) == "Bearer access-9"
        live = await store.read(holder[0])
        assert live is not None
        assert live.refresh_token is not None
        assert live.refresh_token.expose() == "refresh-9"

    async def test_passes_a_401_that_is_not_an_invalid_token_challenge_through(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(
            answer(
                '{"error":"nope"}',
                status=401,
                headers=(("content-type", "application/json"),),
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 401
        assert body_json(res) == {"error": "nope"}
        assert len(upstream.calls) == 1
        assert idp.refresh_tokens_seen == []

    @pytest.mark.parametrize(
        "challenge", ['Bearer error="insufficient_scope"', 'Basic realm="api"']
    )
    async def test_another_challenge_is_not_retried(self, challenge: str) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(answer(b"", status=401, headers=(("www-authenticate", challenge),)))
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 401
        assert idp.refresh_tokens_seen == []

    async def test_a_403_invalid_token_challenge_is_not_retried(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(
            answer(
                b"",
                status=403,
                headers=(("www-authenticate", 'Bearer error="invalid_token"'),),
            )
        )
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 403
        assert idp.refresh_tokens_seen == []

    async def test_does_not_retry_a_request_that_carried_a_body(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(lambda _attempt, _request: INVALID_TOKEN)
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                (("content-type", "application/json"),),
                method="POST",
                body=b"{}",
            )
        )

        assert res.status == 401
        assert len(upstream.calls) == 1
        assert idp.refresh_tokens_seen == []

    async def test_skips_the_retry_when_retry_on_401_is_false(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(lambda _attempt, _request: INVALID_TOKEN)
        proxy = mount(bff, upstream, retry_on_401=False)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 401
        assert len(upstream.calls) == 1
        assert idp.refresh_tokens_seen == []

    async def test_does_not_retry_a_session_without_a_refresh_token(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(lambda _attempt, _request: INVALID_TOKEN)
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store, refresh_token=None)), CSRF)
        )

        assert res.status == 401
        assert len(upstream.calls) == 1
        assert idp.refresh_tokens_seen == []

    async def test_rotates_the_session_cookie_onto_the_proxied_response(self) -> None:
        store = EncryptedCookieSessionStore(secret=SECRET)
        bff = make_bff(Idp(), session_store=store)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(store, **_expiring())

        res = await proxy.handle(request("/api/things", cookie(value), CSRF))

        cookies = set_cookie_headers(res)
        assert len(cookies) == 1
        assert cookies[0].startswith(f"{COOKIE_NAME}=")
        rotated = cookies[0].split(";", 1)[0].split("=", 1)[1]
        assert rotated != value
        live = await store.read(rotated)
        assert live is not None
        assert live.tokens.access_token.expose() == "access-2"

    async def test_keeps_the_op_session_id_across_a_refresh(self) -> None:
        store = MemorySessionStore()
        bff = make_bff(Idp(), session_store=store)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(store, sid="op-session-1", **_expiring())

        await proxy.handle(request("/api/things", cookie(value), CSRF))

        assert await store.destroy_by_logout(sid="op-session-1") == 1
        assert await store.read(value) is None


class TestCsrfParity:
    async def test_refuses_a_credentialed_request_without_the_csrf_header(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(request("/api/things", cookie(await seed(bff.session_store))))

        assert res.status == 403
        assert body_json(res)["error"] == "csrf_validation_failed"
        assert upstream.calls == []

    async def test_an_inbound_bearer_does_not_bypass_the_check(self) -> None:
        # bff.test.ts: "proxy() refuses a bearer token on the cookie path".
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(
            request(
                "/api/me",
                cookie(await seed(bff.session_store)),
                (("authorization", "Bearer inbound-token"),),
            )
        )

        assert res.status == 403
        assert body_json(res)["error"] == "csrf_validation_failed"
        assert upstream.calls == []

    async def test_refuses_before_any_refresh(self) -> None:
        idp = Idp()
        bff = make_bff(idp)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(bff.session_store, **_expiring())

        res = await proxy.handle(request("/api/things", cookie(value)))

        assert res.status == 403
        assert idp.refresh_tokens_seen == []

    async def test_honors_a_custom_csrf_header_name(self) -> None:
        bff = make_bff(Idp(), csrf=BffCsrfOptions(header_name="x-handler"))
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        session_cookie = cookie(await seed(bff.session_store))

        rejected = await proxy.handle(request("/api/things", session_cookie))
        assert rejected.status == 403

        accepted = await proxy.handle(request("/api/things", session_cookie, (("X-Handler", "1"),)))
        assert accepted.status == 200
        assert upstream.calls[0].header("x-handler") is None

    async def test_requires_the_exact_value_when_one_is_set(self) -> None:
        bff = make_bff(Idp(), csrf=BffCsrfOptions(header_value="expected"))
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        session_cookie = cookie(await seed(bff.session_store))

        wrong = await proxy.handle(request("/api/things", session_cookie, CSRF))
        right = await proxy.handle(
            request("/api/things", session_cookie, (("x-csrf", "expected"),))
        )

        assert (wrong.status, right.status) == (403, 200)

    async def test_forwards_without_a_csrf_header_when_csrf_is_disabled(self) -> None:
        bff = make_bff(Idp(), csrf=BffCsrfOptions(enabled=False))
        upstream = Upstream(answer())
        proxy = mount(bff, upstream, forward_headers=[*DEFAULT_PROXY_FORWARD_HEADERS, "x-csrf"])

        res = await proxy.handle(
            request("/api/things", cookie(await seed(bff.session_store)), CSRF)
        )

        assert res.status == 200
        assert len(upstream.calls) == 1
        # With CSRF off the header is the application's own, and listed.
        assert upstream.calls[0].header("x-csrf") == "1"

    async def test_a_request_without_a_session_cookie_skips_the_check(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)

        res = await proxy.handle(request("/api/things"))

        assert res.status == 401


class TestAsgi:
    async def test_serves_the_proxy_as_an_asgi_app(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer("[1]", headers=(("content-type", "application/json"),)))
        proxy = mount(bff, upstream)

        res = await call_asgi(
            proxy,
            request(
                "/api/things?x=1",
                cookie(await seed(bff.session_store)),
                CSRF,
                method="PUT",
                body=b"payload",
            ),
        )

        assert res.status == 200
        assert res.body == b"[1]"
        assert upstream.calls[0].url == "https://api.example.test/v1/things?x=1"
        assert upstream.calls[0].body == b"payload"

    async def test_refuses_a_body_past_max_request_bytes(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream, max_request_bytes=4)

        res = await call_asgi(
            proxy,
            request(
                "/api/things",
                cookie(await seed(bff.session_store)),
                CSRF,
                method="POST",
                body=b"12345",
            ),
        )

        assert res.status == 413
        assert upstream.calls == []

    async def test_a_too_large_refresh_cookie_is_500_with_the_cookie_cleared(self) -> None:
        class HugeIdp(Idp):
            async def send(self, request: Request, limits: HttpLimits, /) -> Response:
                await super().send(request, limits)
                return _json(
                    200,
                    {
                        "access_token": "a" * 8000,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": "refresh-2",
                    },
                )

        store = EncryptedCookieSessionStore(secret=SECRET)
        bff = make_bff(HugeIdp(), session_store=store)
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        value = await seed(store, **_expiring())
        sent = request("/api/things", cookie(value), CSRF)

        with pytest.raises(SessionCookieTooLargeError) as raised:
            await proxy.handle(sent)
        assert any(c.startswith(f"{COOKIE_NAME}=;") for c in raised.value.set_cookie_headers)

        statuses: list[int] = []
        cleared: list[bool] = []

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: Message) -> None:
            if message["type"] == "http.response.start":
                statuses.append(message["status"])
                cleared.append(
                    any(
                        name == b"set-cookie" and value.startswith(f"{COOKIE_NAME}=;".encode())
                        for name, value in message["headers"]
                    )
                )

        scope = {
            "type": "http",
            "method": "GET",
            "scheme": "http",
            "path": "/api/things",
            "raw_path": b"/api/things",
            "query_string": b"",
            "headers": [
                (b"host", b"localhost"),
                *((n.encode(), v.encode()) for n, v in sent.headers),
            ],
        }
        with pytest.raises(SessionCookieTooLargeError):
            await proxy(scope, receive, send)
        assert statuses == [500]
        assert cleared == [True]
        assert upstream.calls == []
        assert pickle.loads(pickle.dumps(raised.value)).size == raised.value.size

    async def test_closes_a_websocket_handshake(self) -> None:
        bff = make_bff(Idp())
        upstream = Upstream(answer())
        proxy = mount(bff, upstream)
        sent: list[Message] = []

        async def receive() -> dict[str, Any]:
            return {"type": "websocket.connect"}

        async def send(message: Message) -> None:
            sent.append(message)

        await proxy({"type": "websocket", "path": "/api/ws", "headers": []}, receive, send)

        assert sent == [{"type": "websocket.close", "code": 1008}]
        assert upstream.calls == []

    async def test_answers_lifespan_events(self) -> None:
        bff = make_bff(Idp())
        proxy = mount(bff, Upstream(answer()))
        messages = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
        sent: list[str] = []

        async def receive() -> dict[str, Any]:
            return next(messages)

        async def send(message: Message) -> None:
            sent.append(message["type"])

        await proxy({"type": "lifespan"}, receive, send)

        assert sent == ["lifespan.startup.complete", "lifespan.shutdown.complete"]


class TestOptions:
    @pytest.mark.parametrize(
        "target", ["/relative", "not a url", "ftp://api.example.test/", "javascript:alert(1)"]
    )
    def test_refuses_a_target_that_is_not_an_absolute_http_url(self, target: str) -> None:
        bff = make_bff(Idp())
        with pytest.raises(ValueError, match="absolute http or https URL"):
            bff.proxy(target, transport=Upstream(answer()))

    def test_refuses_a_non_string_target(self) -> None:
        bff = make_bff(Idp())
        with pytest.raises(ValueError, match="absolute http or https URL"):
            bff.proxy(b"https://api.example.test", transport=Upstream(answer()))  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

    @pytest.mark.parametrize(
        ("options", "error"),
        [
            ({"forward_headers": "accept"}, TypeError),
            ({"forward_headers": [b"accept"]}, TypeError),
            ({"strip_prefix": b"/api"}, TypeError),
            ({"retry_on_401": 1}, TypeError),
            ({"retry_on_401": None}, TypeError),
            ({"limits": {"timeout": 1}}, TypeError),
            ({"limits": None}, TypeError),
            ({"transport": "nope"}, TypeError),
            ({"transport": object()}, TypeError),
            ({"max_request_bytes": 0}, ValueError),
            ({"max_request_bytes": True}, ValueError),
            ({"max_request_bytes": 1.5}, ValueError),
        ],
    )
    def test_refuses_options_of_the_wrong_type(
        self, options: dict[str, Any], error: type[Exception]
    ) -> None:
        bff = make_bff(Idp())
        options.setdefault("transport", Upstream(answer()))
        with pytest.raises(error):
            bff.proxy(UPSTREAM, **options)

    async def test_owns_and_closes_the_transport_it_makes(self) -> None:
        bff = make_bff(Idp())
        async with bff.proxy(UPSTREAM) as proxy:
            assert isinstance(proxy, BffProxy)
            owned = proxy._owned_transport  # pyright: ignore[reportPrivateUsage]
            assert isinstance(owned, AiohttpTransport)

    async def test_leaves_a_transport_passed_in_open(self) -> None:
        closed: list[bool] = []

        class Closable(Upstream):
            async def aclose(self) -> None:
                closed.append(True)

        bff = make_bff(Idp())
        async with bff.proxy(UPSTREAM, transport=Closable(answer())):
            pass

        assert closed == []

    async def test_the_default_transport_refuses_a_private_upstream(self) -> None:
        bff = make_bff(Idp())
        async with bff.proxy("http://127.0.0.1:9/v1", strip_prefix="/api") as proxy:
            res = await proxy.handle(
                request("/api/things", cookie(await seed(bff.session_store)), CSRF)
            )

        assert res.status == 502


class TestProxyUrlVectors:
    def test_refuses_an_inbound_url_that_does_not_parse(self) -> None:
        with pytest.raises(ProxyPathError, match="invalid inbound URL"):
            resolve_proxy_url(URL(UPSTREAM), "http://exa mple/api/x", "/api")

    @pytest.mark.parametrize("case", PROXY_URL["cases"], ids=lambda case: case["name"])
    def test_maps_the_vector(self, case: dict[str, Any]) -> None:
        base = URL(case["base"])
        if "error" in case:
            with pytest.raises(ProxyPathError) as raised:
                resolve_proxy_url(base, case["request_url"], case.get("strip_prefix"))
            assert str(raised.value) == case["error"]
            return
        url = resolve_proxy_url(base, case["request_url"], case.get("strip_prefix"))
        assert url.href == case["url"]

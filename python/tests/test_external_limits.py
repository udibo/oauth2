"""Ported from ``typescript/src/identity/external/response-limit.test.ts`` and ``read-deadline.test.ts``.

Every case runs over a real loopback socket through
:class:`~udibo.oauth2.transport.AiohttpTransport`. The deadline is shortened
by patching ``PROVIDER_REQUEST_TIMEOUT``, where TypeScript fakes its timers.
A profile error status whose body stalls is reported as unreachable (timed
out): a Python transport returns whole bodies, so the status is never seen
without the body.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextlib import AsyncExitStack
from dataclasses import dataclass
from typing import Literal

import pytest
from aiohttp import web
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from udibo.oauth2.defaults import DEFAULT_MAX_KEY_SET_BYTES
from udibo.oauth2.identity.external import (
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalProfile,
    ExternalProfileInput,
    ExternalProvider,
    OAuth2ProfileMapping,
    OAuth2TokenResult,
    _shared,
    apple_provider,
    github_provider,
    oauth2_provider,
    oidc_provider,
)
from udibo.oauth2.transport import AiohttpTransport

from ._external import RewriteTransport, now_seconds, segment, serve, sign_test_id_token, test_jwks

LIMIT = 64 * 1024
DEADLINE = 0.3
CALLBACK = ExternalProfileInput(code="code", redirect_uri="https://app.example/cb")

Transfer = Literal["length", "chunked", "endless", "silent", "stall"]


@dataclass(frozen=True)
class Reply:
    body: str = ""
    transfer: Transfer = "length"
    status: int = 200
    content_type: str = "application/json"


TOKEN_RESPONSE = Reply(json.dumps({"access_token": "at", "token_type": "Bearer"}))


def json_of_size(size: int, fields: dict[str, object]) -> str:
    base = json.dumps({**fields, "pad": ""}, separators=(",", ":"))
    padding = size - len(base.encode())
    assert padding >= 0
    return json.dumps({**fields, "pad": "x" * padding}, separators=(",", ":"))


@dataclass
class ReplyServer:
    origin: str
    transport: RewriteTransport
    abandoned: asyncio.Event


@pytest.fixture
def short_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_shared, "PROVIDER_REQUEST_TIMEOUT", DEADLINE)


Start = Callable[[dict[str, Reply]], Awaitable[ReplyServer]]


@pytest.fixture
async def routes_server() -> AsyncGenerator[Start]:
    release = asyncio.Event()
    stack = AsyncExitStack()

    async def start(routes: dict[str, Reply]) -> ReplyServer:
        abandoned = asyncio.Event()

        async def handle(request: web.Request) -> web.StreamResponse:
            reply = routes.get(request.path, Reply("{}", status=404))
            if reply.transfer == "silent":
                try:
                    await release.wait()
                finally:
                    abandoned.set()
                return web.Response(status=204)
            response = web.StreamResponse(
                status=reply.status, headers={"content-type": reply.content_type}
            )
            data = reply.body.encode()
            if reply.transfer == "length":
                response.content_length = len(data)
            else:
                response.enable_chunked_encoding()
            await response.prepare(request)
            try:
                if reply.transfer == "chunked":
                    for start_at in range(0, len(data), 8192):
                        await response.write(data[start_at : start_at + 8192])
                else:
                    if data:
                        await response.write(data)
                if reply.transfer == "endless":
                    while not release.is_set():
                        await response.write(b"x" * 8192)
                        await asyncio.sleep(0)
                elif reply.transfer == "stall":
                    await release.wait()
                await response.write_eof()
            except (ConnectionResetError, asyncio.CancelledError):
                abandoned.set()
                raise
            finally:
                if reply.transfer in ("endless", "stall"):
                    abandoned.set()
            return response

        origin = await stack.enter_async_context(serve(handle))
        inner = AiohttpTransport(allow_private_network=True)
        stack.push_async_callback(inner.aclose)
        transport = RewriteTransport(origin, inner)
        return ReplyServer(origin=origin, transport=transport, abandoned=abandoned)

    async with stack:
        try:
            yield start
        finally:
            release.set()


def generic_provider(server: ReplyServer) -> ExternalProvider:
    def mapper(profile: Mapping[str, object], _tokens: OAuth2TokenResult) -> OAuth2ProfileMapping:
        return OAuth2ProfileMapping(subject=str(profile.get("id")))

    return oauth2_provider(
        id="acme",
        display_name="Acme",
        authorization_endpoint=f"{server.origin}/authorize",
        token_endpoint=f"{server.origin}/token",
        user_info_endpoint=f"{server.origin}/userinfo",
        client_id="client",
        client_secret="secret",
        default_scopes=("identify",),
        map_profile=mapper,
        transport=server.transport,
    )


def p8() -> str:
    return (
        ec.generate_private_key(ec.SECP256R1())
        .private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        .decode()
    )


def apple(server: ReplyServer) -> ExternalProvider:
    return apple_provider(
        client_id="com.example.web",
        team_id="ABCDE12345",
        key_id="KEY1234567",
        private_key=p8(),
        transport=server.transport,
    )


APPLE_TOKEN = Reply(
    json.dumps({"id_token": f"{segment({'alg': 'RS256', 'kid': 'k'})}.{segment({})}.sig"})
)
ISSUER = "https://sso.example"


def oidc_routes(userinfo: Reply) -> dict[str, Reply]:
    id_token = sign_test_id_token(
        {
            "iss": ISSUER,
            "aud": "client",
            "sub": "sso-1",
            "email": "id-token@example.com",
            "exp": now_seconds() + 3600,
            "iat": now_seconds(),
        }
    )
    return {
        "/.well-known/openid-configuration": Reply(
            json.dumps(
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/authorize",
                    "token_endpoint": f"{ISSUER}/token",
                    "userinfo_endpoint": f"{ISSUER}/userinfo",
                    "jwks_uri": f"{ISSUER}/jwks",
                }
            )
        ),
        "/jwks": Reply(json.dumps(test_jwks())),
        "/token": Reply(
            json.dumps({"access_token": "at", "token_type": "Bearer", "id_token": id_token})
        ),
        "/userinfo": userinfo,
    }


def oidc(server: ReplyServer) -> ExternalProvider:
    return oidc_provider(
        issuer=ISSUER, client_id="client", client_secret="secret", transport=server.transport
    )


async def refused(provider: ExternalProvider, text: str) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        await provider.fetch_profile(CALLBACK)
    assert caught.value.code is ExternalAuthErrorCode.PROVIDER_ERROR
    assert text in str(caught.value)
    return caught.value


async def start_server(start: Start, routes: dict[str, Reply]) -> ReplyServer:
    return await start(routes)


class TestResponseSizeLimit:
    async def test_reads_a_profile_response_of_exactly_64_kib(self, routes_server: Start) -> None:
        server = await start_server(
            routes_server,
            {
                "/token": TOKEN_RESPONSE,
                "/userinfo": Reply(json_of_size(LIMIT, {"id": 7}), "chunked"),
            },
        )
        profile: ExternalProfile = await generic_provider(server).fetch_profile(CALLBACK)
        assert profile.subject == "7"

    @pytest.mark.parametrize("transfer", ["length", "chunked"])
    async def test_refuses_a_profile_response_one_byte_over(
        self, routes_server: Start, transfer: Transfer
    ) -> None:
        server = await start_server(
            routes_server,
            {
                "/token": TOKEN_RESPONSE,
                "/userinfo": Reply(json_of_size(LIMIT + 1, {"id": 7}), transfer),
            },
        )
        await refused(
            generic_provider(server), f"Acme profile endpoint response exceeded {LIMIT} bytes"
        )

    async def test_stops_reading_an_endless_profile_response_at_the_cap(
        self, routes_server: Start
    ) -> None:
        server = await start_server(
            routes_server, {"/token": TOKEN_RESPONSE, "/userinfo": Reply('{"id":7', "endless")}
        )
        await refused(
            generic_provider(server), f"Acme profile endpoint response exceeded {LIMIT} bytes"
        )
        await asyncio.wait_for(server.abandoned.wait(), 5)

    async def test_refuses_an_endless_error_body_at_the_cap(self, routes_server: Start) -> None:
        server = await start_server(
            routes_server,
            {
                "/token": TOKEN_RESPONSE,
                "/userinfo": Reply("denied", "endless", 401, "text/plain"),
            },
        )
        await refused(generic_provider(server), "exceeded")
        await asyncio.wait_for(server.abandoned.wait(), 5)

    async def test_refuses_a_github_user_response_over_64_kib(self, routes_server: Start) -> None:
        server = await start_server(
            routes_server,
            {
                "/login/oauth/access_token": TOKEN_RESPONSE,
                "/user": Reply(json_of_size(LIMIT + 1, {"id": 7}), "chunked"),
                "/user/emails": Reply("[]"),
            },
        )
        provider = github_provider(
            client_id="client", client_secret="secret", transport=server.transport
        )
        await refused(provider, f"https://api.github.com/user response exceeded {LIMIT} bytes")

    async def test_discards_an_oidc_userinfo_response_over_64_kib(
        self, routes_server: Start
    ) -> None:
        server = await start_server(
            routes_server,
            oidc_routes(
                Reply(
                    json_of_size(LIMIT + 1, {"sub": "sso-1", "email": "userinfo@example.com"}),
                    "chunked",
                )
            ),
        )
        profile = await oidc(server).fetch_profile(CALLBACK)
        assert profile.email == "id-token@example.com"

    async def test_refuses_an_apple_jwks_over_the_key_set_limit(self, routes_server: Start) -> None:
        server = await start_server(
            routes_server,
            {
                "/auth/token": APPLE_TOKEN,
                "/auth/keys": Reply(
                    json_of_size(DEFAULT_MAX_KEY_SET_BYTES + 1, {"keys": []}), "chunked"
                ),
            },
        )
        await refused(
            apple(server),
            f"Apple's JWKS endpoint response exceeded {DEFAULT_MAX_KEY_SET_BYTES} bytes",
        )


STALL_POINTS = ["before the response headers", "before the first body byte", "after a partial body"]


def stalled(point: str, status: int = 200) -> Reply:
    if point == "before the response headers":
        return Reply(transfer="silent")
    return Reply(
        '{"sub":"sso-1","id":7' if point == "after a partial body" else "", "stall", status
    )


@pytest.mark.usefixtures("short_deadline")
@pytest.mark.parametrize("point", STALL_POINTS)
class TestReadDeadline:
    async def test_the_generic_profile_read_is_refused_at_the_deadline(
        self, routes_server: Start, point: str
    ) -> None:
        server = await start_server(
            routes_server, {"/token": TOKEN_RESPONSE, "/userinfo": stalled(point)}
        )
        error = await refused(generic_provider(server), "Acme profile endpoint")
        assert "timed out" in str(error)

    @pytest.mark.parametrize("path", ["/user", "/user/emails"])
    async def test_githubs_reads_are_refused_at_the_deadline(
        self, routes_server: Start, point: str, path: str
    ) -> None:
        routes = {
            "/login/oauth/access_token": TOKEN_RESPONSE,
            "/user": Reply(json.dumps({"id": 7})),
            "/user/emails": Reply("[]"),
            path: stalled(point),
        }
        server = await start_server(routes_server, routes)
        provider = github_provider(
            client_id="client", client_secret="secret", transport=server.transport
        )
        await refused(provider, f"https://api.github.com{path}")

    async def test_apples_jwks_read_is_refused_at_the_deadline(
        self, routes_server: Start, point: str
    ) -> None:
        server = await start_server(
            routes_server, {"/auth/token": APPLE_TOKEN, "/auth/keys": stalled(point)}
        )
        await refused(apple(server), "JWKS")

    async def test_oidc_gives_up_on_userinfo_and_keeps_the_id_token_claims(
        self, routes_server: Start, point: str
    ) -> None:
        server = await start_server(routes_server, oidc_routes(stalled(point)))
        profile = await oidc(server).fetch_profile(CALLBACK)
        assert profile.subject == "sso-1"
        assert profile.email == "id-token@example.com"

    async def test_reports_a_profile_error_status_whose_body_stalls(
        self, routes_server: Start, point: str
    ) -> None:
        server = await start_server(
            routes_server, {"/token": TOKEN_RESPONSE, "/userinfo": stalled(point, 401)}
        )
        error = await refused(generic_provider(server), "Acme profile endpoint")
        assert "sso-1" not in str(error)

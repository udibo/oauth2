"""The outbound transport: private-address refusal, redirects, size caps, timeouts."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import AsyncIterator
from typing import Any

import pytest
from aiohttp import web
from aiohttp.abc import AbstractResolver, ResolveResult

from tests._shared import vector
from udibo.oauth2._url import parse_url
from udibo.oauth2.http import Request
from udibo.oauth2.transport import (
    AiohttpTransport,
    HttpLimits,
    HttpTransport,
    RequestRefusedError,
    ResponseTooLargeError,
    TransportError,
    TransportTimeoutError,
    _PublicAddressResolver,  # pyright: ignore[reportPrivateUsage]
    is_public_address,
)

PRIVATE = vector("private-address.json")


def ids(cases: list[dict[str, Any]]) -> list[str]:
    return [case["name"] for case in cases]


@pytest.mark.parametrize("case", PRIVATE["cases"], ids=ids(PRIVATE["cases"]))
def test_private_address_vectors(case: dict[str, Any]) -> None:
    url = parse_url(case["url"])
    assert url is not None
    address = ipaddress.ip_address(url.hostname.strip("[]"))
    assert address == ipaddress.ip_address(case["address"])
    assert is_public_address(address) is case["public"]


@pytest.mark.parametrize(
    "case",
    [c for c in PRIVATE["cases"] if not c["public"]],
    ids=ids([c for c in PRIVATE["cases"] if not c["public"]]),
)
async def test_refuses_a_private_literal_before_connecting(case: dict[str, Any]) -> None:
    async with AiohttpTransport() as transport:
        with pytest.raises(RequestRefusedError, match="not a public address"):
            await transport.send(Request(method="GET", url=case["url"]), HttpLimits())


def test_the_default_transport_satisfies_the_protocol() -> None:
    transport: HttpTransport = AiohttpTransport()
    assert transport is not None


@pytest.mark.parametrize("url", ["ftp://example.com/", "/relative", "not a url"])
async def test_refuses_a_url_that_is_not_absolute_http(url: str) -> None:
    async with AiohttpTransport() as transport:
        with pytest.raises(RequestRefusedError, match="absolute http"):
            await transport.send(Request(method="GET", url=url), HttpLimits())


class _FixedResolver(AbstractResolver):
    def __init__(self, *addresses: str) -> None:
        self.addresses = addresses
        self.closed = False

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        return [
            ResolveResult(hostname=host, host=address, port=port, family=family, proto=0, flags=0)
            for address in self.addresses
        ]

    async def close(self) -> None:
        self.closed = True


async def test_refuses_a_name_that_resolves_only_to_private_addresses() -> None:
    resolver = _FixedResolver("127.0.0.1", "10.0.0.1")
    async with AiohttpTransport(resolver=resolver) as transport:
        with pytest.raises(RequestRefusedError, match="no public address"):
            await transport.send(
                Request(method="GET", url="http://internal.example/"), HttpLimits()
            )


async def test_connects_a_name_only_through_its_public_addresses() -> None:

    inner = _FixedResolver("10.0.0.1", "8.8.8.8", "::1", "2606:4700:4700::1111")
    public = _PublicAddressResolver(inner)
    resolved = await public.resolve("mixed.example", 443)
    assert [result["host"] for result in resolved] == ["8.8.8.8", "2606:4700:4700::1111"]
    await public.close()
    assert not inner.closed, "a resolver the caller passed in is the caller's to close"
    owning = _PublicAddressResolver(inner, owns_inner=True)
    await owning.close()
    assert inner.closed


async def test_refuses_scoped_link_local_answers() -> None:
    public = _PublicAddressResolver(_FixedResolver("fe80::1%eth0", "169.254.1.1"))
    with pytest.raises(OSError, match="no public address"):
        await public.resolve("link.example")


@pytest.mark.parametrize(
    "name", ["Content-Length", "transfer-encoding", "Host", "connection", "te", "upgrade"]
)
async def test_refuses_framing_headers(name: str) -> None:
    async with AiohttpTransport() as transport:
        with pytest.raises(RequestRefusedError, match="sets"):
            await transport.send(
                Request(method="GET", url="https://example.com/", headers=((name, "0"),)),
                HttpLimits(),
            )


async def test_leaves_a_caller_resolver_open() -> None:
    resolver = _FixedResolver("8.8.8.8")
    transport = AiohttpTransport(resolver=resolver)
    transport._open()  # pyright: ignore[reportPrivateUsage]
    await transport.aclose()
    assert not resolver.closed


def test_refuses_a_session_from_another_event_loop() -> None:
    transport = AiohttpTransport(allow_private_network=True)

    async def open_session() -> None:
        transport._open()  # pyright: ignore[reportPrivateUsage]

    first = asyncio.new_event_loop()
    try:
        first.run_until_complete(open_session())
        second = asyncio.new_event_loop()
        try:
            with pytest.raises(TransportError, match="another event loop"):
                second.run_until_complete(open_session())
        finally:
            second.close()
        first.run_until_complete(transport.aclose())
    finally:
        first.close()


@pytest.fixture
async def server() -> AsyncIterator[str]:
    stop = asyncio.Event()

    async def ok(request: web.Request) -> web.Response:
        response = web.Response(body=await request.read() or b"hello", content_type="text/plain")
        response.headers.add("Set-Cookie", "a=1")
        response.headers.add("Set-Cookie", "b=2")
        response.headers["X-Method"] = request.method
        response.headers["X-Auth"] = request.headers.get("Authorization", "")
        return response

    async def redirect(_: web.Request) -> web.Response:
        return web.Response(status=302, headers={"Location": "/ok"})

    async def big(_: web.Request) -> web.Response:
        return web.Response(body=b"x" * 1000)

    async def chunked(_: web.Request) -> web.StreamResponse:
        response = web.StreamResponse()
        response.enable_chunked_encoding()
        await response.prepare(_)
        for _part in range(10):
            await response.write(b"y" * 100)
        await response.write_eof()
        return response

    async def gzip(_: web.Request) -> web.Response:
        import gzip as gz  # noqa: PLC0415

        return web.Response(body=gz.compress(b"z" * 100_000), headers={"Content-Encoding": "gzip"})

    async def trickle(request: web.Request) -> web.StreamResponse:
        response = web.StreamResponse()
        response.enable_chunked_encoding()
        await response.prepare(request)
        await response.write(b"a")
        await stop.wait()
        return response

    async def echo_headers(request: web.Request) -> web.Response:
        return web.Response(text=request.headers.get("Accept-Encoding", ""))

    async def cookie(request: web.Request) -> web.Response:
        return web.Response(text=request.headers.get("Cookie", "<none>"))

    async def slow(_: web.Request) -> web.Response:
        await stop.wait()
        return web.Response()

    app = web.Application()
    app.add_routes(
        [
            web.route("*", "/ok", ok),
            web.get("/redirect", redirect),
            web.get("/big", big),
            web.get("/chunked", chunked),
            web.get("/slow", slow),
            web.get("/gzip", gzip),
            web.get("/trickle", trickle),
            web.get("/headers", echo_headers),
            web.get("/cookie", cookie),
        ]
    )
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = runner.addresses[0][1]
    yield f"http://127.0.0.1:{port}"
    stop.set()
    await runner.cleanup()


async def test_sends_the_request_and_reads_the_response(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        response = await transport.send(
            Request(
                method="POST",
                url=f"{server}/ok",
                headers=(("authorization", "Bearer t"),),
                body=b"payload",
            ),
            HttpLimits(),
        )
    assert response.status == 200
    assert response.body == b"payload"
    assert response.header("x-method") == "POST"
    assert response.header("x-auth") == "Bearer t"
    assert response.header_values("set-cookie") == ("a=1", "b=2")


async def test_keeps_no_cookies_between_requests(server: str) -> None:
    # A shared transport must not carry one caller's Set-Cookie into another
    # caller's request, nor replace a Cookie header the caller set.
    # aiohttp's jar ignores cookies from IP addresses, so use a host name.
    server = server.replace("127.0.0.1", "localhost")
    async with AiohttpTransport(allow_private_network=True) as transport:
        first = await transport.send(Request(method="GET", url=f"{server}/ok"), HttpLimits())
        assert first.header_values("set-cookie") == ("a=1", "b=2")
        bare = await transport.send(Request(method="GET", url=f"{server}/cookie"), HttpLimits())
        own = await transport.send(
            Request(method="GET", url=f"{server}/cookie", headers=(("cookie", "a=mine"),)),
            HttpLimits(),
        )
    assert bare.body == b"<none>"
    assert own.body == b"a=mine"


async def test_the_private_literal_check_applies_to_the_local_server(server: str) -> None:
    async with AiohttpTransport() as transport:
        with pytest.raises(RequestRefusedError):
            await transport.send(Request(method="GET", url=f"{server}/ok"), HttpLimits())


async def test_returns_a_redirect_without_following_it(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        response = await transport.send(
            Request(method="GET", url=f"{server}/redirect"), HttpLimits()
        )
    assert response.status == 302
    assert response.header("location") == "/ok"


async def test_refuses_a_body_past_the_limit_by_its_length(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        with pytest.raises(ResponseTooLargeError) as raised:
            await transport.send(
                Request(method="GET", url=f"{server}/big"), HttpLimits(max_response_bytes=999)
            )
    assert raised.value.limit == 999


async def test_refuses_a_chunked_body_past_the_limit(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        with pytest.raises(ResponseTooLargeError):
            await transport.send(
                Request(method="GET", url=f"{server}/chunked"), HttpLimits(max_response_bytes=500)
            )
        response = await transport.send(
            Request(method="GET", url=f"{server}/chunked"), HttpLimits(max_response_bytes=1000)
        )
    assert len(response.body) == 1000


async def test_times_out(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        with pytest.raises(TransportTimeoutError):
            await transport.send(
                Request(method="GET", url=f"{server}/slow"), HttpLimits(timeout=0.2)
            )


async def test_cancellation_propagates(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        task = asyncio.ensure_future(
            transport.send(Request(method="GET", url=f"{server}/slow"), HttpLimits())
        )
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


async def test_a_connection_failure_is_a_transport_error() -> None:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    async with AiohttpTransport(allow_private_network=True) as transport:
        with pytest.raises(TransportError, match="request failed"):
            await transport.send(
                Request(method="GET", url=f"http://127.0.0.1:{port}/"), HttpLimits()
            )


async def test_reopens_after_close(server: str) -> None:
    transport = AiohttpTransport(allow_private_network=True)
    await transport.send(Request(method="GET", url=f"{server}/ok"), HttpLimits())
    await transport.aclose()
    response = await transport.send(Request(method="GET", url=f"{server}/ok"), HttpLimits())
    assert response.status == 200
    await transport.aclose()
    await transport.aclose()


@pytest.mark.parametrize(("timeout", "size"), [(0, 1), (-1, 1), (1, 0), (1, True)])
def test_refuses_limits_that_are_not_positive(timeout: float, size: int) -> None:
    with pytest.raises(ValueError, match="must be"):
        HttpLimits(timeout=timeout, max_response_bytes=size)


async def test_never_decompresses_so_headers_match_the_body(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        response = await transport.send(Request(method="GET", url=f"{server}/gzip"), HttpLimits())
    assert response.header("content-encoding") == "gzip"
    assert len(response.body) < 1000, "the compressed bytes, not 100,000 inflated ones"


async def test_asks_for_an_uncompressed_body(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        response = await transport.send(
            Request(method="GET", url=f"{server}/headers"), HttpLimits()
        )
        named = await transport.send(
            Request(method="GET", url=f"{server}/headers", headers=(("accept-encoding", "gzip"),)),
            HttpLimits(),
        )
    assert response.body == b"identity"
    assert named.body == b"gzip"


async def test_times_out_while_the_body_trickles(server: str) -> None:
    async with AiohttpTransport(allow_private_network=True) as transport:
        with pytest.raises(TransportTimeoutError):
            await transport.send(
                Request(method="GET", url=f"{server}/trickle"), HttpLimits(timeout=0.2)
            )

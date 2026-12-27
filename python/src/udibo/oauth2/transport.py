"""The outbound HTTP the package sends: JWKS and discovery fetches, introspection, client calls.

Everything that calls out takes an :class:`HttpTransport`, so an application
chooses the transport: :class:`AiohttpTransport` is the default, and any other
client (httpx, one with mTLS or retries, a test double) works by implementing
the protocol.

An implementation must:

- never follow a redirect: return the ``3xx`` response as it is, since the
  request may carry a credential that must not reach the host a ``Location``
  names;
- give up once :attr:`HttpLimits.timeout` has passed, counting the connect and
  the whole body, and raise :class:`TransportTimeoutError`;
- stop reading a body past :attr:`HttpLimits.max_response_bytes` and raise
  :class:`ResponseTooLargeError`, whether or not it has a ``Content-Length``;
- let cancellation propagate.

:func:`is_public_address` is the address check an implementation applies when
its caller refuses private networks.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from datetime import timedelta
from types import TracebackType
from typing import TYPE_CHECKING, Any, Final, Protocol, Self

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult

from udibo.oauth2._url import parse_url
from udibo.oauth2.defaults import DEFAULT_MAX_RESPONSE_BYTES
from udibo.oauth2.http import Request, Response

if TYPE_CHECKING:
    from collections.abc import Sequence

__all__ = [
    "DEFAULT_HTTP_TIMEOUT",
    "AiohttpTransport",
    "HttpLimits",
    "HttpTransport",
    "RequestRefusedError",
    "ResponseTooLargeError",
    "TransportError",
    "TransportTimeoutError",
    "is_public_address",
]

DEFAULT_HTTP_TIMEOUT: Final = timedelta(seconds=10)
"""Default outbound deadline as a timedelta, including connection and body reads."""

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@dataclass(frozen=True, slots=True)
class HttpLimits:
    """The deadline and response size one request is sent with."""

    timeout: timedelta = DEFAULT_HTTP_TIMEOUT
    """A timedelta covering connection, response headers and the whole body."""
    max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES
    """The largest response body to read."""

    def __post_init__(self) -> None:
        """Check the limits.

        Raises:
            TypeError: When timeout is not a timedelta.
            ValueError: When either limit is not positive.

        """
        if not isinstance(self.timeout, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("timeout must be a timedelta, e.g. timedelta(seconds=10)")
        if self.timeout <= timedelta(0):
            raise ValueError("timeout must be positive")
        if isinstance(self.max_response_bytes, bool) or self.max_response_bytes < 1:
            raise ValueError("max_response_bytes must be at least 1")


class TransportError(Exception):
    """The request could not be sent or its response could not be read."""


class TransportTimeoutError(TransportError):
    """The request did not complete within :attr:`HttpLimits.timeout`."""


class ResponseTooLargeError(TransportError):
    """The response body was larger than :attr:`HttpLimits.max_response_bytes`."""

    def __init__(self, limit: int) -> None:
        """Record the limit the body passed."""
        super().__init__(f"response exceeded {limit} bytes")
        self.limit = limit


class RequestRefusedError(TransportError):
    """The transport refused to send the request, such as to a private address."""


class HttpTransport(Protocol):
    """Sends HTTP requests for the package. See the module for what an implementation must do."""

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        """Send ``request`` within ``limits`` and return the response, whatever its status.

        Raises:
            TransportError: Or a subclass, when no response could be read in full.

        """
        ...


def is_public_address(address: IPAddress, /) -> bool:
    """Whether ``address`` is publicly routable (``conformance/vectors/private-address.json``).

    Loopback, private (RFC 1918), shared (RFC 6598), link-local, unique-local,
    multicast, unspecified, documentation, benchmarking, 6to4 and the other
    special-purpose ranges are not. An IPv4-mapped or NAT64
    (``64:ff9b::/96``) IPv6 address is judged by the IPv4 address it carries.
    """
    if isinstance(address, ipaddress.IPv4Address):
        return _is_public_v4(address)
    mapped = address.ipv4_mapped
    if mapped is not None:
        return _is_public_v4(mapped)
    packed = address.packed
    if packed[:12] == _NAT64_PREFIX:
        return _is_public_v4(ipaddress.IPv4Address(packed[12:]))
    s0 = int.from_bytes(packed[0:2])
    s1 = int.from_bytes(packed[2:4])
    global_unicast = s0 & 0xE000 == 0x2000
    return (
        global_unicast
        and s0 != 0x2002
        and not (s0 == 0x2001 and (s1 < 0x0200 or s1 == 0x0DB8))
        and not (s0 == 0x3FFF and s1 < 0x1000)
    )


_FRAMING_HEADERS: Final = frozenset(
    {
        "connection",
        "content-length",
        "host",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)

_NAT64_PREFIX: Final = bytes.fromhex("0064ff9b0000000000000000")


def _is_public_v4(address: ipaddress.IPv4Address) -> bool:
    a, b, c, _ = address.packed
    return not (
        a in {0, 10, 127}
        or (a == 100 and 64 <= b < 128)
        or (a == 169 and b == 254)
        or (a == 172 and 16 <= b < 32)
        or (a == 192 and b == 0 and c in {0, 2})
        or (a == 192 and b == 88 and c == 99)
        or (a == 192 and b == 168)
        or (a == 198 and b in {18, 19})
        or (a == 198 and b == 51 and c == 100)
        or (a == 203 and b == 0 and c == 113)
        or a >= 224
    )


def _literal_address(hostname: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(hostname.removeprefix("[").removesuffix("]"))
    except ValueError:
        return None


class _NoPublicAddressError(OSError):
    def __init__(self, host: str) -> None:
        super().__init__(f"{host} resolves to no public address")


class _PublicAddressResolver(AbstractResolver):
    """Resolves with ``inner`` and keeps only the public addresses."""

    def __init__(self, inner: AbstractResolver, *, owns_inner: bool = False) -> None:
        self._inner = inner
        self._owns_inner = owns_inner

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        resolved = await self._inner.resolve(host, port, family)
        public = [
            result
            for result in resolved
            if (address := _literal_address(result["host"])) is not None
            and is_public_address(address)
        ]
        if not public:
            raise _NoPublicAddressError(host)
        return public

    async def close(self) -> None:
        if self._owns_inner:
            await self._inner.close()


class AiohttpTransport:
    """The default transport, over an aiohttp session it owns.

    It follows no redirects, ignores proxy settings from the environment,
    asks for an uncompressed body (``Accept-Encoding: identity`` unless the
    request names one) and never decompresses, so the body it returns is the
    one its headers describe and the size cap counts what was sent. It refuses
    a request carrying framing headers (``Content-Length``, ``Host``,
    ``Transfer-Encoding`` and the hop-by-hop ones), which it sets itself. And,
    unless ``allow_private_network`` is set, refuses a private IP literal
    before connecting and connects to a name only through the public
    addresses it resolves to. Use it as an async context manager, or call
    :meth:`aclose` when done.
    """

    __slots__ = ("_allow_private_network", "_loop", "_owned_resolver", "_resolver", "_session")

    def __init__(
        self, *, allow_private_network: bool = False, resolver: AbstractResolver | None = None
    ) -> None:
        """Create a transport; its session opens on first use.

        Args:
            allow_private_network: Connect to loopback and private addresses,
                for development against a local server.
            resolver: The resolver names go through; aiohttp's default when ``None``.

        """
        self._allow_private_network = allow_private_network
        self._resolver = resolver
        self._session: aiohttp.ClientSession | None = None
        self._owned_resolver: AbstractResolver | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    async def __aenter__(self) -> Self:
        """Return the transport."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the session."""
        await self.aclose()

    async def aclose(self) -> None:
        """Close the session and the resolver it created; a later send opens new ones.

        A resolver passed to the constructor is the caller's to close.
        """
        session, self._session = self._session, None
        resolver, self._owned_resolver = self._owned_resolver, None
        self._loop = None
        if session is not None:
            await session.close()
        if resolver is not None:
            await resolver.close()

    def _open(self) -> aiohttp.ClientSession:
        loop = asyncio.get_running_loop()
        if self._session is not None and not self._session.closed:
            if self._loop is not loop:
                raise TransportError(
                    "the transport's session belongs to another event loop: use one transport"
                    " per loop, or close it before switching"
                )
            return self._session
        resolver = self._resolver
        if resolver is None:
            resolver = self._owned_resolver = aiohttp.DefaultResolver()
        if not self._allow_private_network:
            resolver = _PublicAddressResolver(resolver)
        connector = aiohttp.TCPConnector(resolver=resolver)
        self._session = aiohttp.ClientSession(
            connector=connector,
            # aiohttp's own jar would keep every Set-Cookie and send it on
            # later requests, across callers sharing this transport.
            cookie_jar=aiohttp.DummyCookieJar(),
            trust_env=False,
            auto_decompress=False,
            timeout=aiohttp.ClientTimeout(total=None),
        )
        self._loop = loop
        return self._session

    def _target(self, request: Request) -> str:
        url = parse_url(request.url)
        if url is None or url.protocol not in {"http:", "https:"}:
            raise RequestRefusedError("the request URL is not an absolute http or https URL")
        if not self._allow_private_network:
            address = _literal_address(url.hostname)
            if address is not None and not is_public_address(address):
                raise RequestRefusedError(f"{address} is not a public address")
        return url.href

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        """Send ``request`` within ``limits``."""
        target = self._target(request)
        framing = sorted({name for name, _ in request.headers} & _FRAMING_HEADERS)
        if framing:
            raise RequestRefusedError(
                f"the transport sets {', '.join(framing)} itself: a caller's value could desync"
                " a pooled connection"
            )
        try:
            async with asyncio.timeout(limits.timeout.total_seconds()):
                return await self._exchange(target, request, limits.max_response_bytes)
        except TimeoutError as error:
            raise TransportTimeoutError("request timed out") from error

    async def _exchange(self, target: str, request: Request, limit: int) -> Response:
        session = self._open()
        try:
            headers = list(request.headers)
            if not any(name == "accept-encoding" for name, _ in headers):
                headers.append(("accept-encoding", "identity"))
            async with session.request(
                request.method,
                target,
                headers=headers,
                data=request.body or None,
                allow_redirects=False,
            ) as answer:
                if answer.content_length is not None and answer.content_length > limit:
                    raise ResponseTooLargeError(limit)
                body = bytearray()
                async for chunk in answer.content.iter_chunked(16_384):
                    if len(body) + len(chunk) > limit:
                        raise ResponseTooLargeError(limit)
                    body.extend(chunk)
                try:
                    return Response(
                        status=answer.status,
                        headers=_decoded(answer.raw_headers),
                        body=bytes(body),
                    )
                except ValueError as error:
                    raise TransportError(f"malformed response: {error}") from error
        except aiohttp.ClientError as error:
            raise _classified(error) from error
        except (ValueError, UnicodeError) as error:
            raise TransportError(f"request failed: {error}") from error


def _decoded(raw: Sequence[tuple[bytes, bytes]]) -> tuple[tuple[str, str], ...]:
    return tuple((name.decode("latin-1").lower(), value.decode("latin-1")) for name, value in raw)


def _classified(error: BaseException) -> TransportError:
    cause: Any = error
    while cause is not None:
        if isinstance(cause, _NoPublicAddressError):
            return RequestRefusedError(str(cause))
        cause = getattr(cause, "os_error", None) or cause.__cause__
    return TransportError(f"request failed: {error}")

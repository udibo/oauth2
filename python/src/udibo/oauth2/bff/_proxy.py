"""Header hygiene and URL resolution for :meth:`Bff.proxy <udibo.oauth2.bff.Bff.proxy>`.

The proxy is the full BFF of the IETF "OAuth 2.0 for Browser-Based Apps" BCP
section 6.1.1: the browser calls the BFF, which forwards to a separate
resource server with the session's access token attached. This module holds
the parts that are pure functions of the request: which headers cross in
each direction, and which upstream URL an inbound path maps to.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Final

from ada_url import URL, URLSearchParams

from udibo.oauth2._challenge import reports_challenge_error
from udibo.oauth2._url import parse_url
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import HttpLimits, HttpTransport

__all__ = [
    "DEFAULT_PROXY_FORWARD_HEADERS",
    "ProxyPathError",
    "ProxyRoute",
    "build_downstream_headers",
    "build_upstream_headers",
    "is_invalid_token_challenge",
    "resolve_forward_headers",
    "resolve_proxy_url",
]

# RFC 9110 section 7.6.1: connection-specific, never proxied in either direction.
_HOP_BY_HOP_HEADERS: Final = (
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
)

DEFAULT_PROXY_FORWARD_HEADERS: Final = (
    "accept",
    "accept-language",
    "content-language",
    "content-type",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-unmodified-since",
    "range",
    "user-agent",
    "baggage",
    "traceparent",
    "tracestate",
    "x-request-id",
)
"""Request headers the proxy forwards upstream unless ``forward_headers`` replaces them.

Content negotiation, conditional requests, ranges and the common tracing
headers: what a resource server needs to answer, and nothing that identifies
the BFF's own session.
"""

# The session cookie is the BFF's credential; the BFF's bearer token must win.
_NEVER_FORWARDED_REQUEST_HEADERS: Final = (
    *_HOP_BY_HOP_HEADERS,
    "accept-encoding",
    "authorization",
    "content-length",
    "cookie",
    "cookie2",
    "host",
)

# An upstream Set-Cookie would plant cookies on the BFF's origin. The server
# sets the length of the body it sends.
_NEVER_RETURNED_RESPONSE_HEADERS: Final = (*_HOP_BY_HOP_HEADERS, "set-cookie", "content-length")
# The BFF's origin decides its own CORS policy: an upstream that reflects
# Access-Control-Allow-Origin must not open the cookie-authenticated proxy.
_CORS_RESPONSE_PREFIX: Final = "access-control-"
# A body-less answer (HEAD, 204, 304) keeps its Content-Length: it describes
# the body a GET would have had.

_URL_VALUED_RESPONSE_HEADERS: Final = frozenset({"location", "content-location"})
_HEX: Final = frozenset("0123456789abcdefABCDEF")
_SCHEME_AUTHORITY: Final = re.compile(r"[a-z][a-z\d+.-]*://[^/\\?#]", re.IGNORECASE)
_SCHEME_AND_AUTHORITY: Final = re.compile(r"^[a-z][a-z\d+.-]*:[/\\]*[^/\\?#]*", re.IGNORECASE)


class ProxyPathError(ValueError):
    """An inbound path the proxy refuses to map, answered ``400 invalid_request``."""


class ProxyRoute:
    """What one :meth:`Bff.proxy <udibo.oauth2.bff.Bff.proxy>` mount forwards, and where."""

    __slots__ = (
        "allowed_headers",
        "base",
        "limits",
        "mount_prefix",
        "retry_on_401",
        "strip_prefix",
        "transport",
    )

    def __init__(
        self,
        *,
        base: URL,
        strip_prefix: str | None,
        allowed_headers: frozenset[str],
        retry_on_401: bool,
        transport: HttpTransport,
        limits: HttpLimits,
    ) -> None:
        self.base = base
        self.strip_prefix = strip_prefix
        self.mount_prefix = (strip_prefix or "").removesuffix("/")
        self.allowed_headers = allowed_headers
        self.retry_on_401 = retry_on_401
        self.transport = transport
        self.limits = limits

    def upstream_request(self, request: Request, url: URL, access_token: str) -> Request:
        """The request sent upstream: same method and body, allowlisted headers, the bearer."""
        return Request(
            method=request.method,
            url=url.href,
            headers=build_upstream_headers(request.headers, self.allowed_headers, access_token),
            body=request.body,
        )

    def downstream_response(self, request: Request, upstream: Response, url: URL) -> Response:
        """The browser-facing response for ``upstream``."""
        keeps_length = request.method == "HEAD" or upstream.status in (204, 304)
        return Response(
            status=upstream.status,
            headers=build_downstream_headers(
                upstream,
                upstream_url=url,
                base=self.base,
                mount_prefix=self.mount_prefix,
                keep_content_length=keeps_length,
            ),
            body=b"" if request.method == "HEAD" else upstream.body,
        )


def _decode_uri_component(value: str) -> str | None:
    """Decode as JavaScript's ``decodeURIComponent``, or ``None`` where it throws."""
    out: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != "%":
            out.append(value[index])
            index += 1
            continue
        run = bytearray()
        while index < len(value) and value[index] == "%":
            pair = value[index + 1 : index + 3]
            if len(pair) != 2 or not set(pair) <= _HEX:
                return None
            run.append(int(pair, 16))
            index += 3
        try:
            out.append(run.decode("utf-8"))
        except UnicodeDecodeError:
            return None
    return "".join(out)


def resolve_forward_headers(
    forward_headers: Iterable[str] | None, csrf_header_name: str | None
) -> frozenset[str]:
    """The request headers forwarded: the list (or the default) less those never forwarded.

    The CSRF header is a signal to the BFF, so it never leaves either.
    """
    allowed = {
        name.lower()
        for name in (DEFAULT_PROXY_FORWARD_HEADERS if forward_headers is None else forward_headers)
    }
    denied: set[str] = set(_NEVER_FORWARDED_REQUEST_HEADERS)
    if csrf_header_name:
        denied.add(csrf_header_name.lower())
    return frozenset(allowed - denied)


def build_upstream_headers(
    inbound: Sequence[tuple[str, str]], allowed: frozenset[str], access_token: str
) -> tuple[tuple[str, str], ...]:
    """The allowlisted inbound headers plus the session's bearer token, and nothing else."""
    kept: dict[str, str] = {}
    for name, value in inbound:
        lowered = name.lower()
        if lowered in allowed:
            # Joined as fetch's Headers joins a repeated field.
            kept[lowered] = f"{kept[lowered]}, {value}" if lowered in kept else value
    return (*kept.items(), ("authorization", f"Bearer {access_token}"))


def _connection_named(headers: Sequence[tuple[str, str]]) -> set[str]:
    named: set[str] = set()
    for name, value in headers:
        if name.lower() == "connection":
            named.update(part.strip().lower() for part in value.split(",") if part.strip())
    return named


def _rewrite_upstream_url(value: str, upstream_url: URL, base: URL, mount_prefix: str) -> str:
    resolved = parse_url(value, upstream_url.href)
    if resolved is None or resolved.origin != base.origin:
        return value
    base_path = base.pathname.removesuffix("/")
    path = resolved.pathname
    if base_path and path != base_path and not path.startswith(f"{base_path}/"):
        return value
    suffix = path[len(base_path) :] or "/"
    rewritten = f"{mount_prefix}{suffix}"
    if rewritten.startswith(("//", "/\\")):
        # A browser reads "//host" as another site: keep the upstream's own URL.
        return value
    return f"{rewritten}{resolved.search}{resolved.hash}"


def _append_vary(headers: list[tuple[str, str]], name: str) -> None:
    values = [value for key, value in headers if key == "vary"]
    if not values:
        headers.append(("vary", name))
        return
    existing = ", ".join(values)
    if existing.strip() == "*":
        return
    if any(token.strip().lower() == name.lower() for token in existing.split(",")):
        return
    headers[:] = [pair for pair in headers if pair[0] != "vary"]
    headers.append(("vary", f"{existing}, {name}"))


# RFC 9111 section 3.5 covers the upstream Authorization, not the downstream cookie.
# Only a bare "private" or "no-store" keeps shared caches out: a field-qualified
# private="x" hides only those fields, so the response is still marked private,
# and "public" and "s-maxage", which a shared cache would read, are dropped.
def _force_private_cache(headers: list[tuple[str, str]]) -> None:
    values = [value for key, value in headers if key == "cache-control"]
    directives = [d.strip() for value in values for d in value.split(",") if d.strip()]
    if any(d.lower() in ("private", "no-store") for d in directives):
        return
    kept = [d for d in directives if d.lower() != "public" and not d.lower().startswith("s-maxage")]
    headers[:] = [pair for pair in headers if pair[0] != "cache-control"]
    headers.append(("cache-control", ", ".join(["private", *kept])))


def build_downstream_headers(
    upstream: Response,
    *,
    upstream_url: URL,
    base: URL,
    mount_prefix: str,
    keep_content_length: bool = False,
) -> tuple[tuple[str, str], ...]:
    """The browser-facing headers of an upstream response.

    Every header passes except the hop-by-hop ones (the fixed set and those
    ``Connection`` names), ``Set-Cookie``, the ``Access-Control-*`` headers
    and, unless ``keep_content_length`` (a body-less answer),
    ``Content-Length``. ``Content-Encoding`` passes: the transport never
    decodes, so the body is still the one it describes.
    ``Location`` and ``Content-Location`` are rewritten into the mount, and
    the response is marked ``private``, ``Vary: Cookie`` and ``nosniff``.
    """
    denied = set(_NEVER_RETURNED_RESPONSE_HEADERS) | _connection_named(upstream.headers)
    if keep_content_length:
        denied.discard("content-length")
    headers: list[tuple[str, str]] = []
    for name, value in upstream.headers:
        lowered = name.lower()
        if lowered in denied or lowered.startswith(_CORS_RESPONSE_PREFIX):
            continue
        if lowered in _URL_VALUED_RESPONSE_HEADERS:
            value = _rewrite_upstream_url(value, upstream_url, base, mount_prefix)  # noqa: PLW2901
        headers.append((lowered, value))
    _append_vary(headers, "Cookie")
    _force_private_cache(headers)
    headers[:] = [pair for pair in headers if pair[0] != "x-content-type-options"]
    headers.append(("x-content-type-options", "nosniff"))
    return tuple(headers)


def _climbs(decoded: str) -> bool:
    """Whether an upstream could read ``..`` around a separator or before a ``;`` parameter."""
    return any(part.split(";", 1)[0] == ".." for part in re.split(r"[/\\]", decoded))


def _check_safe_segment(segment: str) -> None:
    # A lenient upstream decoder can rebuild "/" from "%C0%AF": fail closed.
    decoded = _decode_uri_component(segment)
    if decoded is None:
        raise ProxyPathError("proxy path segment has a malformed escape sequence")
    if _climbs(decoded):
        raise ProxyPathError("proxy path segment hides a dot segment")
    again = _decode_uri_component(decoded)
    if again is not None and again != decoded and _climbs(again):
        raise ProxyPathError("proxy path segment hides a dot segment")


def _check_no_dot_segments(request_url: str) -> None:
    # A router that matched the raw path would forward a resolved one that
    # climbs out of its mount, so dot segments are refused before parsing.
    path = re.split(r"[?#]", _SCHEME_AND_AUTHORITY.sub("", request_url, count=1), maxsplit=1)[0]
    for segment in re.split(r"[/\\]", path):
        decoded = _decode_uri_component(segment)
        if decoded in (".", ".."):
            raise ProxyPathError("proxy path has a dot segment")


def resolve_proxy_url(base: URL, request_url: str, strip_prefix: str | None = None) -> URL:
    """Map an inbound request URL onto the upstream ``base``.

    Only the path and query travel. A ``.`` or ``..`` segment (encoded too)
    is refused rather than resolved, as is a segment that hides one from the
    URL parser or a second decode. The base's query parameters replace
    inbound ones of the same name. The vectors are
    ``conformance/vectors/bff-proxy-url.json``.

    Raises:
        ProxyPathError: For a URL the proxy refuses; the message says why.

    """
    # The URL parser strips tabs and newlines, which would join a segment
    # into ".." after the dot-segment check.
    if any(char < " " or char == "\x7f" for char in request_url):
        raise ProxyPathError("proxy path has a control character")
    if _SCHEME_AUTHORITY.match(request_url) is None:
        raise ProxyPathError("invalid inbound URL")
    _check_no_dot_segments(request_url)
    inbound = parse_url(request_url)
    if inbound is None:
        raise ProxyPathError("invalid inbound URL")
    path = inbound.pathname
    if strip_prefix:
        prefix = strip_prefix.removesuffix("/")
        if path == prefix:
            path = "/"
        elif path.startswith(f"{prefix}/"):
            path = path[len(prefix) :]
    for segment in path.split("/"):
        _check_safe_segment(segment)
    base_path = base.pathname.removesuffix("/")
    suffix = path if path.startswith("/") else f"/{path}"
    url = URL(base.href)
    url.pathname = f"{base_path}{suffix}"
    url.search = inbound.search
    pinned = URLSearchParams(base.search.removeprefix("?"))
    if pinned.size:
        # Like URLSearchParams in a browser, pinning reserializes the query.
        params = URLSearchParams(inbound.search.removeprefix("?"))
        for name in dict.fromkeys(pinned.keys()):
            params.delete(name)
        for name, value in pinned.items():
            params.append(name, value)
        url.search = str(params)
    url.hash = ""
    return url


def is_invalid_token_challenge(response: Response) -> bool:
    """Whether an upstream ``401`` is one a token refresh could fix (``invalid_token``)."""
    if response.status != 401:
        return False
    return reports_challenge_error(
        response.header_values("www-authenticate"), "Bearer", "invalid_token"
    )

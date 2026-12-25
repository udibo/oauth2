"""Shared fixtures for the external-provider tests.

Mirrors ``typescript/src/identity/external/_test_id_token.ts`` and the inline
fetch stubs the TypeScript tests use: :class:`RouteTransport` answers by URL
(query ignored) and records every request.
"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

from ada_url import URL
from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2.http import Request, Response
from udibo.oauth2.text import decode_form
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, HttpTransport

TEST_KID = "test-key-1"
"""The kid of the test provider's signing key."""

_KEY = ec.generate_private_key(ec.SECP256R1())


def generate_p8(curve: ec.EllipticCurve | None = None) -> tuple[str, ec.EllipticCurvePublicKey]:
    key = ec.generate_private_key(curve or ec.SECP256R1())
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    return pem, key.public_key()


Handler = Callable[[Request], "Response | Awaitable[Response]"]


def segment(value: object) -> str:
    """``value`` as a base64url JSON segment."""
    return encode_base64url(json.dumps(value, separators=(",", ":")).encode())


def _coordinate(value: int) -> str:
    return encode_base64url(value.to_bytes(32, "big"))


def test_jwks() -> dict[str, list[dict[str, str]]]:
    """The JWKS a test provider publishes for :func:`sign_test_id_token`."""
    numbers = _KEY.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "x": _coordinate(numbers.x),
                "y": _coordinate(numbers.y),
                "kid": TEST_KID,
                "alg": "ES256",
                "use": "sig",
            }
        ]
    }


test_jwks.__test__ = False  # type: ignore[attr-defined]


def sign_es256(key: ec.EllipticCurvePrivateKey, signing_input: str) -> str:
    """A raw ``r || s`` ES256 signature of ``signing_input``, base64url-encoded."""
    r, s = decode_dss_signature(key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
    return encode_base64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def sign_test_id_token(
    claims: Mapping[str, object], header: Mapping[str, object] | None = None
) -> str:
    """Sign ``claims`` as an ES256 ID token under :data:`TEST_KID`.

    A claim or header member whose value is ``None`` is left out.
    """
    merged_header = {"alg": "ES256", "typ": "JWT", "kid": TEST_KID, **(header or {})}
    signing_input = ".".join(
        segment({k: v for k, v in part.items() if v is not None})
        for part in (merged_header, claims)
    )
    return f"{signing_input}.{sign_es256(_KEY, signing_input)}"


def now_seconds() -> int:
    """The current Unix time in whole seconds."""
    return int(time.time())


def json_response(
    body: object, status: int = 200, headers: Mapping[str, str] | None = None
) -> Response:
    """A JSON response."""
    return Response(
        status=status,
        headers=(("content-type", "application/json"), *(headers or {}).items()),
        body=json.dumps(body).encode(),
    )


def text_response(
    body: str | bytes, status: int = 200, content_type: str = "text/plain"
) -> Response:
    """A response with ``body`` as ``content_type``."""
    return Response(
        status=status,
        headers=(("content-type", content_type),),
        body=body.encode() if isinstance(body, str) else body,
    )


def form_of(request: Request) -> dict[str, str]:
    """The request's form body as a dict (last value wins)."""
    return dict(decode_form(request.body.decode()))


def respond(response: Response) -> Handler:
    """A handler that always answers ``response``."""
    return lambda _request: response


def _strip_query(url: str) -> str:
    return url.split("#", 1)[0].split("?", 1)[0]


@dataclass
class RouteTransport:
    """An ``HttpTransport`` answering from ``routes`` keyed by URL without its query.

    A URL with no route goes to ``fallback``, or fails the test.
    """

    routes: dict[str, Handler] = field(default_factory=lambda: {})
    fallback: Handler | None = None
    requests: list[Request] = field(default_factory=lambda: [])
    limits: list[HttpLimits] = field(default_factory=lambda: [])

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.requests.append(request)
        self.limits.append(limits)
        handler = self.routes.get(_strip_query(request.url), self.fallback)
        if handler is None:
            raise AssertionError(f"unexpected request to {request.url}")
        result = handler(request)
        if isinstance(result, Response):
            return result
        return await result

    def to(self, url: str) -> list[Request]:
        """The requests sent to ``url`` (query ignored)."""
        return [request for request in self.requests if _strip_query(request.url) == url]

    def count(self, url: str) -> int:
        """How many requests went to ``url``."""
        return len(self.to(url))


def discovery_routes(issuer: str, **metadata: Any) -> dict[str, Handler]:
    """Routes serving an OIDC discovery document and the test JWKS for ``issuer``.

    ``metadata`` overrides members of the document; a ``None`` value removes one.
    """
    document: dict[str, Any] = {
        "issuer": issuer,
        "authorization_endpoint": f"{issuer}/authorize",
        "token_endpoint": f"{issuer}/token",
        "userinfo_endpoint": f"{issuer}/userinfo",
        "jwks_uri": f"{issuer}/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "code_challenge_methods_supported": ["S256"],
    }
    for key, value in metadata.items():
        if value is None:
            document.pop(key, None)
        else:
            document[key] = value
    return {
        f"{issuer}/.well-known/openid-configuration": respond(json_response(document)),
        f"{issuer}/jwks": respond(json_response(test_jwks())),
    }


SocketHandler = Callable[[web.Request], Awaitable[web.StreamResponse]]


@asynccontextmanager
async def serve(handler: SocketHandler) -> AsyncGenerator[str]:
    """Serve every path with ``handler`` on a loopback socket; yields the origin."""
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    async with TestServer(app, host="127.0.0.1") as server:
        yield str(server.make_url("")).rstrip("/")


def socket_json(body: object, status: int = 200) -> SocketHandler:
    """A socket handler answering ``body`` as JSON."""

    async def handle(_request: web.Request) -> web.StreamResponse:
        return web.Response(status=status, text=json.dumps(body), content_type="application/json")

    return handle


def socket_text(
    body: str | bytes = b"", status: int = 200, content_type: str = "text/plain"
) -> SocketHandler:
    """A socket handler answering ``body`` as ``content_type``."""

    async def handle(_request: web.Request) -> web.StreamResponse:
        data = body.encode() if isinstance(body, str) else body
        return web.Response(status=status, body=data, headers={"content-type": content_type})

    return handle


@dataclass
class RewriteTransport:
    """Sends every request to ``origin`` (keeping path and query) over a real socket."""

    origin: str
    inner: HttpTransport = field(
        default_factory=lambda: AiohttpTransport(allow_private_network=True)
    )

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        target = URL(request.url)
        rewritten = Request(
            method=request.method,
            url=f"{self.origin}{target.pathname}{target.search}",
            headers=request.headers,
            body=request.body,
        )
        return await self.inner.send(rewritten, limits)


@asynccontextmanager
async def rewrite_to(handler: SocketHandler) -> AsyncGenerator[RewriteTransport]:
    """Serve ``handler`` and yield a transport sending every request there."""
    async with serve(handler) as origin:
        transport = RewriteTransport(origin)
        try:
            yield transport
        finally:
            close = getattr(transport.inner, "aclose", None)
            if close is not None:
                await close()

"""Ported from ``typescript/src/server/request-body-limit.test.ts``.

A Python ``Request`` carries its whole body, so the server checks its
length; reading a streamed body up to the limit is the ASGI layer's job
(``request_from_asgi``, tested in ``test_asgi.py``). The cases that stream
a body therefore run through ``request_from_asgi`` with the server's limit.
"""

from __future__ import annotations

import math
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

import pytest

from udibo.oauth2 import Client, User
from udibo.oauth2.asgi import Message, RequestBodyTooLargeError, request_from_asgi
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    DeviceAuthorizationGrant,
    EndSessionResult,
)
from udibo.oauth2.testing import MemoryDeviceAuthorizationService

from ._server_fixtures import basic_auth_header, body_of, create_test_services, header

DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_LIMIT = 64 * 1024
CHUNK_BYTES = 16 * 1024
TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(
    id="client-1",
    grants=("client_credentials", DEVICE_GRANT_TYPE),
    redirect_uris=("https://example.com/callback",),
)


@dataclass
class Setup:
    server: AuthorizationServer[Client, User]
    calls: dict[str, int]


async def create_server(max_body_bytes: Any = None) -> Setup:
    test = create_test_services()
    devices: MemoryDeviceAuthorizationService[Client, User] = MemoryDeviceAuthorizationService(
        client_service=test.client_service, user_service=test.user_service, clock=test.clock
    )
    await test.user_service.add(TEST_USER, "password")
    await test.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
    calls = {"resolve": 0, "end_session": 0}

    def end_session(_context: object) -> EndSessionResult:
        calls["end_session"] += 1
        return EndSessionResult(fallback="/signed-out")

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        calls["resolve"] += 1
        return AuthorizationServerContext(
            services=test.services(device_authorization_service=devices),
            issuer="https://auth.example.com",
            verification_uri="https://auth.example.com/device",
        )

    options: dict[str, Any] = {} if max_body_bytes is None else {"max_body_bytes": max_body_bytes}
    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        clock=test.clock,
        grants=AuthorizationServerGrants(
            client_credentials=ClientCredentialsGrant(clock=test.clock),
            device_code=DeviceAuthorizationGrant(clock=test.clock),
        ),
        end_session=end_session,
        **options,
    )
    return Setup(server, calls)


Handle = Callable[[AuthorizationServer[Client, User], Request], Awaitable[Response]]


@dataclass(frozen=True)
class Endpoint:
    name: str
    path: str
    fields: str
    handle: Handle


ENDPOINTS = [
    Endpoint(
        "token",
        "/token",
        "grant_type=client_credentials",
        lambda server, request: server.handle_token_request(request),
    ),
    Endpoint(
        "revocation",
        "/revoke",
        "token=unknown-token",
        lambda server, request: server.handle_revocation_request(request),
    ),
    Endpoint(
        "introspection",
        "/introspect",
        "token=unknown-token",
        lambda server, request: server.handle_introspection_request(request),
    ),
    Endpoint(
        "device authorization",
        "/device_authorization",
        "",
        lambda server, request: server.handle_device_authorization_request(request),
    ),
]
END_SESSION = Endpoint(
    "end-session",
    "/end_session",
    "client_id=client-1",
    lambda server, request: server.handle_end_session_request(request),
)
ENDPOINT_PARAMS = [
    pytest.param(endpoint, id=endpoint.name) for endpoint in (*ENDPOINTS, END_SESSION)
]


def padded_form(fields: str, size: int) -> bytes:
    prefix = f"{fields}&pad=" if fields else "pad="
    return (prefix + "a" * (size - len(prefix))).encode()


def form_headers(**extra: str) -> tuple[tuple[str, str], ...]:
    return (
        ("content-type", "application/x-www-form-urlencoded"),
        *basic_auth_header("client-1", "secret").items(),
        *extra.items(),
    )


def post(endpoint: Endpoint, body: bytes) -> Request:
    return Request(
        method="POST", url=f"http://localhost{endpoint.path}", headers=form_headers(), body=body
    )


def assert_too_large(response: Response) -> None:
    assert response.status == 413
    assert body_of(response)["error"] == "invalid_request"


class Upload:
    """An ASGI ``receive`` that sends ``body`` in chunks, counting what was pulled."""

    def __init__(self, body: bytes) -> None:
        self._body = body
        self.pulled = 0

    async def __call__(self) -> Message:
        chunk = self._body[self.pulled : self.pulled + CHUNK_BYTES]
        self.pulled += len(chunk)
        return {"type": "http.request", "body": chunk, "more_body": self.pulled < len(self._body)}


def http_scope(endpoint: Endpoint, headers: tuple[tuple[str, str], ...]) -> dict[str, Any]:
    return {
        "type": "http",
        "method": "POST",
        "scheme": "http",
        "path": endpoint.path,
        "raw_path": endpoint.path.encode(),
        "query_string": b"",
        "headers": [(name.encode(), value.encode()) for name, value in headers],
    }


@pytest.mark.parametrize("endpoint", ENDPOINT_PARAMS)
class TestRequestBodyLimit:
    async def test_accepts_a_body_of_exactly_the_default_64_kib_limit(
        self, endpoint: Endpoint
    ) -> None:
        setup = await create_server()
        response = await endpoint.handle(
            setup.server, post(endpoint, padded_form(endpoint.fields, DEFAULT_LIMIT))
        )
        assert response.status < 400, response.body
        assert setup.calls["resolve"] == 1

    async def test_refuses_a_body_one_byte_over_the_limit_before_resolving_the_context(
        self, endpoint: Endpoint
    ) -> None:
        setup = await create_server()
        response = await endpoint.handle(
            setup.server, post(endpoint, padded_form(endpoint.fields, DEFAULT_LIMIT + 1))
        )
        assert_too_large(response)
        assert setup.calls["resolve"] == 0
        assert setup.calls["end_session"] == 0

    async def test_stops_reading_a_streamed_body_at_the_limit(self, endpoint: Endpoint) -> None:
        upload = Upload(padded_form(endpoint.fields, 4 * 1024 * 1024))
        with pytest.raises(RequestBodyTooLargeError):
            await request_from_asgi(
                http_scope(endpoint, form_headers(**{"content-length": "64"})),
                upload,
                max_body_bytes=DEFAULT_LIMIT,
            )
        assert upload.pulled <= DEFAULT_LIMIT + CHUNK_BYTES

    async def test_applies_a_configured_max_body_bytes(self, endpoint: Endpoint) -> None:
        setup = await create_server(512)
        at_limit = await endpoint.handle(
            setup.server, post(endpoint, padded_form(endpoint.fields, 512))
        )
        assert at_limit.status < 400, at_limit.body
        over_limit = await endpoint.handle(
            setup.server, post(endpoint, padded_form(endpoint.fields, 513))
        )
        assert_too_large(over_limit)


async def test_sends_the_no_store_cache_headers_with_a_refusal_from_a_client_authenticated_endpoint() -> (
    None
):
    setup = await create_server(128)
    response = await setup.server.handle_token_request(
        post(ENDPOINTS[0], padded_form("grant_type=client_credentials", 129))
    )
    assert_too_large(response)
    assert header(response, "cache-control") == "no-store"


@pytest.mark.parametrize("max_body_bytes", [0, -1, 1.5, math.nan, math.inf, True, 2**53])
async def test_rejects_a_max_body_bytes_that_is_not_a_positive_integer(
    max_body_bytes: object,
) -> None:
    with pytest.raises(ValueError, match="max_body_bytes"):
        await create_server(max_body_bytes)


async def test_leaves_a_get_end_session_request_which_has_no_body_unaffected() -> None:
    setup = await create_server(1)
    response = await setup.server.handle_end_session_request(
        Request(method="GET", url="http://localhost/end_session?client_id=client-1")
    )
    assert response.status == 302
    assert setup.calls["end_session"] == 1

"""check_permissions, ported from typescript/src/client/check.test.ts."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from udibo.oauth2 import Secret, ServerError, TemporarilyUnavailableError
from udibo.oauth2.client import CheckPermissionsResult, CheckResource, check_permissions
from udibo.oauth2.client._http import MAX_RESPONSE_BYTES, REQUEST_TIMEOUT
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import HttpLimits

ENDPOINT = "https://tenant.example.com/api/check"
ORG = CheckResource(type="organization", id="org-2")
RESULT: dict[str, Any] = {
    "subject": "user-1",
    "resource": {"type": "organization", "id": "org-2"},
    "results": {"posts:write": True, "posts:delete": False},
}
OWN_SCOPE_RESULT: dict[str, Any] = {**RESULT, "resource": None}


def json_response(body: object, status: int = 200) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/json"),),
        body=json.dumps(body).encode(),
    )


@dataclass
class Scripted:
    answer: Callable[[Request], Response]
    requests: list[Request] = field(default_factory=list[Request])
    limits: list[HttpLimits] = field(default_factory=list[HttpLimits])

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.requests.append(request)
        self.limits.append(limits)
        return self.answer(request)


def answering(body: object, status: int = 200) -> Scripted:
    return Scripted(lambda _r: json_response(body, status))


async def test_posts_the_question_with_the_bearer_token() -> None:
    transport = answering(RESULT)
    result = await check_permissions(
        ENDPOINT,
        Secret("token-1"),
        ["posts:write", "posts:delete"],
        resource=ORG,
        transport=transport,
    )
    assert result == CheckPermissionsResult(
        subject="user-1", resource=ORG, results={"posts:write": True, "posts:delete": False}
    )
    (request,) = transport.requests
    assert request.method == "POST"
    assert request.url == ENDPOINT
    assert request.header("authorization") == "Bearer token-1"
    assert request.header("content-type") == "application/json"
    assert json.loads(request.body) == {
        "permissions": ["posts:write", "posts:delete"],
        "resource": {"type": "organization", "id": "org-2"},
    }
    with pytest.raises(TypeError):
        result.results["posts:write"] = False  # type: ignore[index]


async def test_omits_resource_for_the_credentials_own_scope() -> None:
    transport = answering({"subject": "user-1", "resource": None, "results": {"posts:write": True}})
    result = await check_permissions(ENDPOINT, "token-1", "posts:write", transport=transport)
    assert json.loads(transport.requests[0].body) == {"permissions": "posts:write"}
    assert result.resource is None
    assert dict(result.results) == {"posts:write": True}


async def test_sends_the_request_with_a_deadline() -> None:
    transport = answering(OWN_SCOPE_RESULT)
    await check_permissions(ENDPOINT, "token-1", "posts:write", transport=transport)
    assert transport.limits[0].timeout.total_seconds() == REQUEST_TIMEOUT


async def test_unreachable_or_failing_endpoint_is_temporarily_unavailable() -> None:
    def fail(_request: Request) -> Response:
        raise OSError("dns failure")

    with pytest.raises(TemporarilyUnavailableError) as caught:
        await check_permissions(ENDPOINT, "token-1", "posts:write", transport=Scripted(fail))
    assert isinstance(caught.value.__cause__, OSError)
    with pytest.raises(TemporarilyUnavailableError, match="503"):
        await check_permissions(
            ENDPOINT, "t", "posts:write", transport=Scripted(lambda _r: Response(status=503))
        )


async def test_timed_out_request_is_temporarily_unavailable() -> None:
    def time_out(_request: Request) -> Response:
        raise TimeoutError

    with pytest.raises(TemporarilyUnavailableError):
        await check_permissions(ENDPOINT, "t", "posts:write", transport=Scripted(time_out))


async def test_refused_request_is_a_server_error() -> None:
    with pytest.raises(ServerError, match="refused: 401") as caught:
        await check_permissions(
            ENDPOINT, "t", "posts:write", transport=Scripted(lambda _r: Response(status=401))
        )
    assert caught.value.is_upstream


async def test_refuses_to_follow_a_redirect() -> None:
    transport = Scripted(
        lambda _r: Response(status=307, headers=(("location", "https://attacker.example/check"),))
    )
    with pytest.raises(ServerError, match="refuses to follow"):
        await check_permissions(ENDPOINT, "t", "posts:write", transport=transport)
    assert [r.url for r in transport.requests] == [ENDPOINT]


async def test_2xx_that_is_not_json_is_a_server_error() -> None:
    transport = Scripted(
        lambda _r: Response(status=200, headers=(("content-type", "text/html"),), body=b"<html>")
    )
    with pytest.raises(ServerError, match="not valid JSON"):
        await check_permissions(ENDPOINT, "t", "posts:write", transport=transport)


async def test_refuses_a_2xx_body_larger_than_the_cap() -> None:
    transport = answering({**RESULT, "padding": "x" * MAX_RESPONSE_BYTES})
    with pytest.raises(ServerError, match="exceeded"):
        await check_permissions(ENDPOINT, "t", "posts:write", resource=ORG, transport=transport)


@pytest.mark.parametrize(
    ("body", "problem"),
    [
        ({**RESULT, "subject": ""}, "has no subject"),
        ({**RESULT, "resource": None}, "different resource"),
        ({**RESULT, "results": None}, "has no results object"),
        ({**RESULT, "results": {"posts:write": True}}, "no true or false result"),
        ([RESULT], "JSON object"),
    ],
)
async def test_refuses_a_malformed_answer(body: object, problem: str) -> None:
    with pytest.raises(ServerError, match=problem) as caught:
        await check_permissions(
            ENDPOINT,
            "t",
            ["posts:write", "posts:delete"],
            resource=ORG,
            transport=answering(body),
        )
    assert caught.value.is_upstream


async def test_default_transport_refuses_a_private_address() -> None:
    async def check(_request: web.Request) -> web.Response:
        return web.json_response(OWN_SCOPE_RESULT)

    app = web.Application()
    app.router.add_post("/check", check)
    async with TestServer(app, host="127.0.0.1") as server:
        with pytest.raises(ServerError, match="was refused"):
            await check_permissions(str(server.make_url("/check")), "t", "posts:write")


@pytest.mark.parametrize(
    ("status", "code", "retry", "expected"),
    [
        (429, "rate_limited", "10", 10),
        (401, "invalid_token", None, None),
        (503, "temporarily_unavailable", "0", 0),
        (403, "invalid code", "-1", None),
        (429, None, "1234567890", None),
    ],
)
async def test_refusal_keeps_only_structured_metadata(
    status: int, code: str | None, retry: str | None, expected: int | None
) -> None:
    headers = [("content-type", "application/json")]
    if retry is not None:
        headers.append(("Retry-After", retry))
    reply = Response(
        status=status,
        headers=tuple(headers),
        body=json.dumps({"error": code, "error_description": "private detail"}).encode(),
    )
    kind = TemporarilyUnavailableError if status >= 500 else ServerError
    with pytest.raises(kind) as caught:
        await check_permissions(ENDPOINT, "token", "read", transport=Scripted(lambda _: reply))
    error = caught.value
    assert error.is_upstream
    assert error.upstream_status == status
    assert error.upstream_code == (None if code == "invalid code" else code)
    assert error.retry_after_seconds == expected
    assert "private detail" not in str(error)
    assert "upstream_status" not in error.to_dict()


@pytest.mark.parametrize("body", [b"not json", b"[]", b"x" * (MAX_RESPONSE_BYTES + 1)])
async def test_ambiguous_delay_and_invalid_body_keep_only_the_status(body: bytes) -> None:
    response = Response(status=429, headers=(("retry-after", "1"), ("Retry-After", "2")), body=body)
    with pytest.raises(ServerError) as caught:
        await check_permissions(ENDPOINT, "token", "read", transport=Scripted(lambda _: response))
    assert caught.value.upstream_status == 429
    assert caught.value.upstream_code is None
    assert caught.value.retry_after_seconds is None

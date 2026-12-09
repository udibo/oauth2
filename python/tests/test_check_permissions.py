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
    assert transport.limits[0].timeout == REQUEST_TIMEOUT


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
        ({**RESULT, "subject": 7}, "has no subject"),
        ({k: v for k, v in RESULT.items() if k != "subject"}, "has no subject"),
        ({**RESULT, "resource": None}, "different resource"),
        ({**RESULT, "resource": {"type": "organization", "id": "org-3"}}, "different resource"),
        ({**RESULT, "resource": {"type": "team", "id": "org-2"}}, "different resource"),
        ({**RESULT, "resource": "org-2"}, "different resource"),
        ({k: v for k, v in RESULT.items() if k != "resource"}, "different resource"),
        ({**RESULT, "results": []}, "has no results object"),
        ({**RESULT, "results": None}, "has no results object"),
        ({**RESULT, "results": {"posts:write": True}}, "no true or false result"),
        (
            {**RESULT, "results": {"posts:write": 1, "posts:delete": False}},
            "no true or false result",
        ),
        (
            {**RESULT, "results": {"posts:write": "true", "posts:delete": False}},
            "no true or false result",
        ),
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


async def test_own_scope_refuses_an_answer_about_a_resource() -> None:
    with pytest.raises(ServerError, match="different resource"):
        await check_permissions(ENDPOINT, "t", "posts:write", transport=answering(RESULT))


async def test_keeps_only_the_asked_permissions() -> None:
    result = await check_permissions(
        ENDPOINT, "t", "posts:write", resource=ORG, transport=answering(RESULT)
    )
    assert dict(result.results) == {"posts:write": True}


async def test_default_transport_refuses_a_private_address() -> None:
    async def check(_request: web.Request) -> web.Response:
        return web.json_response(OWN_SCOPE_RESULT)

    app = web.Application()
    app.router.add_post("/check", check)
    async with TestServer(app, host="127.0.0.1") as server:
        with pytest.raises(ServerError, match="was refused"):
            await check_permissions(str(server.make_url("/check")), "t", "posts:write")


async def test_own_scope_accepts_an_answer_without_a_resource_key() -> None:
    body = {"subject": "user-1", "results": {"posts:write": False}}
    result = await check_permissions(ENDPOINT, "t", "posts:write", transport=answering(body))
    assert result.resource is None
    assert dict(result.results) == {"posts:write": False}

"""IntrospectionTokenReader reuses an active answer only when asked, and only for its window."""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Any

import pytest

from tests.test_token_readers import ACTIVE, NOW, FakeTransport, introspection, json_response
from udibo.oauth2.models import Client, IntrospectionResponse, User
from udibo.oauth2.server import MAX_INTROSPECTION_CACHE_TTL, IntrospectionTokenReader
from udibo.oauth2.testing import ManualClock

MINUTE = timedelta(minutes=1)
INACTIVE: dict[str, object] = {"active": False}


class Endpoint:
    """An introspection endpoint whose answer the test changes."""

    def __init__(self, **answer: object) -> None:
        self.answer: dict[str, object] = {**ACTIVE, "exp": int(NOW.timestamp()) + 3600, **answer}
        self.clock = ManualClock(NOW)

    def reader(
        self, **options: Any
    ) -> tuple[IntrospectionTokenReader[Client, User], FakeTransport]:
        options = {"cache_ttl": MINUTE, "clock": self.clock, **options}
        return introspection(lambda _: json_response(self.answer), **options)


@pytest.fixture
def monotonic(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    return now


async def test_every_request_introspects_by_default() -> None:
    endpoint = Endpoint()
    reader, transport = introspection(ACTIVE)
    assert await reader.get_token("a")
    assert await reader.get_token("a")
    assert len(transport.requests) == 2
    reader, transport = endpoint.reader(cache_ttl=timedelta(0))
    assert await reader.get_token("a")
    endpoint.answer = INACTIVE
    assert await reader.get_token("a") is None


@pytest.mark.usefixtures("monotonic")
async def test_an_active_answer_is_reused_until_the_wall_clock_window_ends() -> None:
    endpoint = Endpoint()
    reader, transport = endpoint.reader()
    assert await reader.get_token("a")
    endpoint.answer = INACTIVE
    endpoint.clock.advance(MINUTE - timedelta(milliseconds=1))
    assert await reader.get_token("a")
    assert len(transport.requests) == 1
    assert await reader.get_token("b") is None
    endpoint.clock.advance(timedelta(milliseconds=1))
    assert await reader.get_token("a") is None
    assert await reader.get_token("a") is None
    assert len(transport.requests) == 4


async def test_the_window_ends_when_only_the_monotonic_clock_advances(
    monotonic: list[float],
) -> None:
    endpoint = Endpoint()
    reader, transport = endpoint.reader()
    assert await reader.get_token("a")
    monotonic[0] += 59.9
    assert await reader.get_token("a")
    assert len(transport.requests) == 1
    monotonic[0] += 0.1
    assert await reader.get_token("a")
    assert len(transport.requests) == 2


async def test_a_reused_answer_never_outlives_the_token() -> None:
    endpoint = Endpoint(exp=int(NOW.timestamp()) + 10)
    reader, transport = endpoint.reader()
    assert await reader.get_token("a")
    endpoint.clock.advance(timedelta(seconds=9))
    assert await reader.get_token("a")
    assert len(transport.requests) == 1
    endpoint.clock.advance(timedelta(seconds=1))
    await reader.get_token("a")
    await reader.get_token("a")
    assert len(transport.requests) == 3


@pytest.mark.parametrize("exp", ["soon", None, 1e300])
async def test_an_answer_with_an_unusable_exp_is_not_kept(exp: object) -> None:
    reader, transport = Endpoint(exp=exp).reader()
    assert await reader.get_token("a") is None
    assert await reader.get_token("a") is None
    assert len(transport.requests) == 2


async def test_an_answer_without_exp_is_reused_for_the_window() -> None:
    endpoint = Endpoint()
    del endpoint.answer["exp"]
    reader, transport = endpoint.reader()
    assert await reader.get_token("a")
    assert await reader.get_token("a")
    assert len(transport.requests) == 1


async def test_a_reused_answer_is_mapped_again_from_an_unchanged_copy() -> None:
    seen: list[object] = []

    def get_client(data: IntrospectionResponse) -> Client:
        seen.append(data.get("client_id"))
        data["client_id"] = "changed"
        return Client(id="client-1", grants=())

    reader, transport = Endpoint().reader(get_client=get_client)
    await reader.get_token("a")
    await reader.get_token("a")
    assert seen == ["client-1", "client-1"]
    assert len(transport.requests) == 1


async def test_the_oldest_answer_is_dropped_first() -> None:
    reader, transport = Endpoint().reader(cache_max_entries=2)
    for token in ("a", "b", "c", "b", "c"):
        assert await reader.get_token(token)
    assert len(transport.requests) == 3
    assert await reader.get_token("a")
    assert await reader.get_token("b")
    assert len(transport.requests) == 5


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"cache_ttl": timedelta(microseconds=-1)}, ValueError),
        ({"cache_ttl": MAX_INTROSPECTION_CACHE_TTL + timedelta(microseconds=1)}, ValueError),
        ({"cache_ttl": 60}, TypeError),
        ({"cache_max_entries": 0}, ValueError),
        ({"cache_max_entries": 1.5}, ValueError),
        ({"cache_max_entries": True}, ValueError),
    ],
)
def test_cache_limits_are_checked(options: dict[str, Any], error: type[Exception]) -> None:
    with pytest.raises(error, match="cache_"):
        introspection(ACTIVE, **options)


async def test_a_claim_beyond_the_i_json_integer_range_is_reused_unchanged() -> None:
    seen: list[object] = []

    def get_client(data: IntrospectionResponse) -> Client:
        seen.append((data.get("big"), data.get("nested")))
        return Client(id="client-1", grants=())

    nested = {"values": [-(2**60), 1.5, "é"]}
    reader, transport = Endpoint(big=2**53, nested=nested).reader(get_client=get_client)
    assert await reader.get_token("a")
    assert await reader.get_token("a")
    assert seen == [(2**53, nested)] * 2
    assert len(transport.requests) == 1

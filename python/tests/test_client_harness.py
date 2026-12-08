"""The conformance client harness's control API, without a fake authorization server."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

from aiohttp.test_utils import TestClient, TestServer

PATH = Path(__file__).parent.parent / "conformance" / "client_harness.py"


def load_harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location("client_harness", PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["client_harness"] = module
    spec.loader.exec_module(module)
    return module


async def call(client: TestClient[Any, Any], path: str, body: object = None) -> tuple[int, Any]:
    response = await client.post(path, json=body)
    return response.status, await response.json()


async def test_control_api() -> None:
    harness = load_harness()
    async with TestClient(TestServer(harness.ClientHarness().app)) as client:
        info = await client.get("/__conformance/info")
        assert await info.json() == {"language": "python", "role": "client"}
        assert (await client.get("/__conformance/client/refresh")).status == 405
        assert await call(client, "/__conformance/clock", {"advance": 10}) == (
            200,
            {"now": harness.DEFAULT_CLOCK_SECONDS + 10},
        )
        for bad in ({"advance": 0}, {"set": True}, {"set": 1, "advance": 1}, None):
            status, _ = await call(client, "/__conformance/clock", bad)
            assert status == 400
        assert await call(client, "/__conformance/clock", {"set": 5}) == (200, {"now": 5})
        status, body = await call(client, "/__conformance/client/refresh", {})
        assert (status, body["error"]) == (400, "client_error")
        status, body = await call(
            client,
            "/__conformance/client/configure",
            {
                "issuer": "https://as.example",
                "client_id": "rp",
                "token_endpoint_auth_method": "private_key_jwt",
            },
        )
        assert (status, body["error"]) == (400, "client_error")
        status, _ = await call(
            client,
            "/__conformance/client/configure",
            {"issuer": "https://as.example", "client_id": "rp", "timeout_ms": 500},
        )
        assert status == 200
        status, body = await call(client, "/__conformance/client/revoke", {})
        assert (status, body["error_description"]) == (400, "no access_token held")
        status, body = await call(client, "/__conformance/client/nope", {})
        assert (status, body["error_description"]) == (400, "no client command nope")
        assert await call(client, "/__conformance/client/reset") == (200, {})
        assert await call(client, "/__conformance/clock", {"advance": 1}) == (
            200,
            {"now": harness.DEFAULT_CLOCK_SECONDS + 1},
        )
        assert (await client.post("/__conformance/other")).status == 404

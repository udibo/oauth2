"""The conformance client harness's control API, without a fake authorization server."""

from __future__ import annotations

import asyncio
import importlib.util
import signal
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from udibo.oauth2 import TemporarilyUnavailableError

FIXED = {
    "authorization": "https://as.example/authorize",
    "token": "https://as.example/token",
    "jwks": "https://as.example/jwks",
}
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


async def test_configure_refuses_what_it_cannot_honour() -> None:
    harness = load_harness()
    base = {"issuer": "https://as.example", "client_id": "rp"}
    async with TestClient(TestServer(harness.ClientHarness().app)) as client:
        assert (await call(client, "/__conformance/client/configure", base))[0] == 200
        for bad in (
            {"client_id": "rp"},
            {"issuer": "https://as.example"},
            {**base, "timeout_ms": 0},
            {**base, "timeout_ms": -1},
            {**base, "timeout_ms": True},
            {**base, "timeout_ms": "5"},
            {**base, "dpop": "yes"},
            {**base, "allow_private_network": 0},
            {**base, "endpoints": "https://as.example"},
            {**base, "endpoints": {"authorization": "https://as.example/a"}},
            {**base, "endpoints": {**FIXED, "device_authorization": 1}},
            {**base, "endpoints": {**FIXED, "jwks": ""}},
        ):
            status, body = await call(client, "/__conformance/client/configure", bad)
            assert (status, body["error"]) == (400, "client_error"), bad
        # The session configured first is kept.
        status, body = await call(client, "/__conformance/client/revoke", {})
        assert body["error_description"] == "no access_token held"
        status, body = await call(client, "/__conformance/client/request", {})
        assert (status, body["error_description"]) == (400, "request needs a url")
        status, body = await call(client, "/__conformance/client/callback", {})
        assert (status, body["error_description"]) == (400, "callback needs a url")
        status, body = await call(client, "/__conformance/client/device_poll", {})
        assert (status, body["error_description"]) == (400, "device_poll needs a device_code")
        fixed = {**base, "endpoints": {**FIXED, "device_authorization": "https://as.example/d"}}
        assert (await call(client, "/__conformance/client/configure", fixed))[0] == 200
        response = await client.post("/__conformance/client/configure", data=b"{not json")
        assert response.status == 400


def test_a_timed_out_oauth2_error_maps_to_client_error() -> None:
    harness = load_harness()
    try:
        try:
            raise TimeoutError
        except TimeoutError as timeout:
            raise TemporarilyUnavailableError("could not reach") from timeout
    except TemporarilyUnavailableError as error:
        assert harness._timed_out(error)
    assert not harness._timed_out(TemporarilyUnavailableError("down"))


async def start_process() -> tuple[asyncio.subprocess.Process, str]:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        str(PATH),
        "--exit-with-stdin",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    assert process.stdout is not None
    line = (await asyncio.wait_for(process.stdout.readline(), 30)).decode()
    assert line.startswith("Listening on http://127.0.0.1:")
    return process, line.removeprefix("Listening on ").strip()


@pytest.mark.skipif(sys.platform == "win32", reason="the harness runs on POSIX signals")
async def test_process_exits_on_sigterm_with_stdin_open() -> None:
    process, _ = await start_process()
    process.send_signal(signal.SIGTERM)
    assert await asyncio.wait_for(process.wait(), 15) == 0


@pytest.mark.skipif(sys.platform == "win32", reason="the harness runs on POSIX signals")
async def test_process_exits_when_stdin_closes() -> None:
    process, _ = await start_process()
    assert process.stdin is not None
    process.stdin.close()
    assert await asyncio.wait_for(process.wait(), 15) == 0

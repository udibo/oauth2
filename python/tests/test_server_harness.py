"""The conformance server harness's control API and one protocol round trip."""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Generator
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest
from aiohttp.test_utils import TestClient, TestServer

from udibo.oauth2.server import export_signing_key_jwk, generate_signing_key

from ._server_fixtures import basic_auth_header

KEY = generate_signing_key()

PATH = Path(__file__).parent.parent / "conformance" / "server_harness.py"

SEED = {
    "scopes": ["read"],
    "signing_keys": [export_signing_key_jwk(KEY)],
    "clients": [
        {
            "id": "service",
            "secret": "service-secret",
            "grant_types": ["client_credentials"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
        {
            "id": "jwt-client",
            "secret": "s",
            "grant_types": ["client_credentials"],
            "access_token_format": "jwt",
        },
    ],
}


def load_harness() -> ModuleType:
    # The harness imports its sibling ``_frameworks``, as it does when run as a script.
    if str(PATH.parent) not in sys.path:
        sys.path.insert(0, str(PATH.parent))
    spec = importlib.util.spec_from_file_location("server_harness", PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["server_harness"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(params=["asgi", "django", "flask"])
def framework(request: pytest.FixtureRequest) -> Generator[str]:
    """Each framework the harness serves through; Django gets the harness's URLconf."""
    name = cast("str", request.param)
    if name != "django":
        yield name
        return
    from django.test.utils import override_settings  # noqa: PLC0415

    # Configures Django for the tests, as the adapter tests do.
    importlib.import_module(f"{__package__}._django")

    with override_settings(ROOT_URLCONF="udibo_conformance_urls", ALLOWED_HOSTS=["*"]):
        yield name


async def test_control_api_and_round_trip(framework: str) -> None:
    module = load_harness()
    harness = module.ServerHarness(module.Framework(framework))
    async with TestClient(TestServer(harness.app)) as client:
        harness.origin = str(client.make_url("")).rstrip("/")
        info = await client.get("/__conformance/info")
        assert (await info.json())["language"] == "python"
        unseeded = await client.post("/token")
        assert (unseeded.status, await unseeded.json()) == (503, {"error": "not_seeded"})
        assert (await client.get("/__conformance/reset")).status == 405
        assert (await client.post("/__conformance/clock", json={"advance": 1})).status == 400
        assert (await client.post("/__conformance/reset", data=b"{")).status == 400
        assert (await client.post("/__conformance/reset", json=[])).status == 400
        assert (await client.post("/__conformance/reset", json={"clients": [1]})).status == 400

        assert (await client.post("/__conformance/reset", json=SEED)).status == 204
        clock = await client.post("/__conformance/clock", json={"set": 100})
        assert await clock.json() == {"now": 100}
        assert (await client.post("/__conformance/nowhere", json={})).status == 404

        token = await client.post(
            "/token",
            data={"grant_type": "client_credentials", "scope": "read"},
            headers=basic_auth_header("service", "service-secret"),
        )
        assert token.status == 200
        access_token = (await token.json())["access_token"]
        resource = await client.get(
            "/__resource", headers={"authorization": f"Bearer {access_token}"}
        )
        body: dict[str, Any] = await resource.json()
        assert (resource.status, body["client_id"], body["sub"]) == (200, "service", None)

        signed = await client.post(
            "/token",
            data={"grant_type": "client_credentials"},
            headers=basic_auth_header("jwt-client", "s"),
        )
        assert signed.status == 200
        assert len((await signed.json())["access_token"].split(".")) == 3
        jwks = await client.get("/jwks")
        assert (await jwks.json())["keys"] == [dict(KEY.public_jwk)]

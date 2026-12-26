"""``LocalAuthServerTransport``: the ``localAuthServerFetch`` cases of
``typescript/src/client/direct-client.test.ts``, plus the transport limits.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta

import pytest

from udibo.oauth2.client import DirectClient
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import LocalAuthServerTransport
from udibo.oauth2.transport import HttpLimits, ResponseTooLargeError, TransportTimeoutError

from ._server_fixtures import (
    ISSUER,
    TEST_CLIENT,
    basic_auth_header,
    body_of,
    create_test_server,
    form_request,
    get_request,
)

METADATA_URL = f"{ISSUER}/.well-known/oauth-authorization-server"
LIMITS = HttpLimits()


async def transport() -> LocalAuthServerTransport:
    test = create_test_server()
    await test.services.add_test_data()
    return LocalAuthServerTransport(test.server)


async def test_dispatches_post_token_to_handle_token_request() -> None:
    local = await transport()
    response = await local.send(
        form_request(
            f"{ISSUER}/token",
            {"grant_type": "client_credentials"},
            basic_auth_header(TEST_CLIENT.id, "secret"),
        ),
        LIMITS,
    )
    assert response.status == 200, response.body
    assert body_of(response)["token_type"] == "Bearer"


async def test_serves_metadata_at_the_well_known_path() -> None:
    local = await transport()
    response = await local.send(get_request(METADATA_URL), LIMITS)
    assert response.status == 200
    assert body_of(response)["issuer"] == ISSUER


async def test_routes_the_oidc_endpoints_which_answer_not_found_until_enabled() -> None:
    local = await transport()
    for url in (f"{ISSUER}/jwks", f"{ISSUER}/.well-known/openid-configuration"):
        response = await local.send(get_request(url), LIMITS)
        assert response.status == 404
        assert body_of(response)["error"] == "not_found"


async def test_raises_on_unmapped_paths() -> None:
    local = await transport()
    with pytest.raises(ValueError, match="no handler for GET /unknown"):
        await local.send(get_request(f"{ISSUER}/unknown"), LIMITS)


async def test_raises_for_a_method_the_endpoint_does_not_answer() -> None:
    local = await transport()
    with pytest.raises(ValueError, match="no handler for GET /token"):
        await local.send(get_request(f"{ISSUER}/token"), LIMITS)


async def test_raises_for_an_origin_the_server_does_not_serve() -> None:
    local = await transport()
    with pytest.raises(ValueError, match=r"https://other\.example is not an origin"):
        await local.send(get_request("https://other.example/token"), LIMITS)


async def test_refuses_the_authorization_endpoint() -> None:
    local = await transport()
    with pytest.raises(ValueError, match="cannot dispatch the authorization endpoint"):
        await local.send(get_request(f"{ISSUER}/authorize?response_type=code"), LIMITS)


async def test_holds_the_response_to_max_response_bytes() -> None:
    local = await transport()
    with pytest.raises(ResponseTooLargeError):
        await local.send(get_request(METADATA_URL), HttpLimits(max_response_bytes=16))


async def test_holds_the_call_to_the_timeout() -> None:
    test = create_test_server()

    class Slow(LocalAuthServerTransport):
        __slots__ = ()

        async def _dispatch(self, request: Request) -> Response:
            await asyncio.sleep(10)
            raise AssertionError("not reached")

    with pytest.raises(TransportTimeoutError):
        await Slow(test.server).send(
            get_request(METADATA_URL), HttpLimits(timeout=timedelta(seconds=0.01))
        )


async def test_lets_a_direct_client_discover_and_get_a_token_in_process() -> None:
    local = await transport()
    client = DirectClient(
        issuer=ISSUER, client_id=TEST_CLIENT.id, client_secret="secret", transport=local
    )
    tokens = await client.get_client_credentials_token()
    assert tokens.access_token.expose()

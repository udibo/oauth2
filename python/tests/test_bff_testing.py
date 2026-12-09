"""The BFF test helpers, ported from ``typescript/src/adapters/hono/bff/testing.test.ts``.

The session-store contract cases of that file arrive with the contract suite.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from udibo.oauth2 import RefreshToken, Secret, Token
from udibo.oauth2.bff.testing import (
    create_authenticated_test_session,
    create_test_session,
    force_token_expiry,
    read_test_session,
)

from ._bff import TEST_CLIENT, TEST_USER, App, Echo, Fixture, body_json, build_fixture


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


async def test_create_test_session_drives_a_protected_route(fixture: Fixture) -> None:
    bff = fixture.make_csrf_bff(resource_server=fixture.resource_server())
    await fixture.services.token_service.save(
        Token(access_token=Secret("minted"), client=TEST_CLIENT, user=TEST_USER)
    )
    cookie = await create_test_session(bff, access_token="minted", user={"sub": "user-1"})
    response = await App(bff, bff.protect(Echo())).request(
        "/api/me", headers={bff.csrf_header_name or "": "1"}, cookies=[cookie]
    )
    assert response.status == 200
    assert body_json(response)["user"] == TEST_USER.id


async def test_read_test_session_returns_what_was_stored(fixture: Fixture) -> None:
    bff = fixture.make_bff()
    cookie = await create_test_session(
        bff, access_token=Secret("tok-1"), refresh_token="ref-1", user={"sub": "u9"}
    )
    data = await read_test_session(bff, cookie)
    assert data is not None
    assert data.tokens.access_token.expose() == "tok-1"
    assert data.refresh_token is not None
    assert data.refresh_token.expose() == "ref-1"
    assert data.user == {"sub": "u9"}
    assert await read_test_session(bff, cookie.split("=", 1)[1]) is data
    assert await read_test_session(bff, f"theme=dark; {cookie}") is data


async def test_read_test_session_refuses_a_header_without_the_cookie(fixture: Fixture) -> None:
    bff = fixture.make_bff()
    with pytest.raises(LookupError, match="oauth2_session"):
        await read_test_session(bff, "theme=dark; other")


async def test_create_authenticated_test_session_mints_the_token(fixture: Fixture) -> None:
    bff = fixture.make_csrf_bff(resource_server=fixture.resource_server())
    cookie = await create_authenticated_test_session(
        bff,
        token_service=fixture.services.token_service,
        client=TEST_CLIENT,
        user=TEST_USER,
        claims={"sub": "user-1", "name": "Alice"},
    )
    response = await App(bff, bff.protect(Echo())).request(
        "/api/me", headers={"x-csrf": "1"}, cookies=[cookie]
    )
    assert response.status == 200
    assert body_json(response)["user"] == TEST_USER.id


async def test_force_token_expiry_makes_attach_token_refresh(fixture: Fixture) -> None:
    bff = fixture.make_csrf_bff()
    now = fixture.clock.now()
    await fixture.services.token_service.save_refresh_token(
        RefreshToken(
            access_token=Secret("access-1"),
            access_token_expires_at=now + timedelta(minutes=1),
            refresh_token=Secret("refresh-1"),
            refresh_token_expires_at=now + timedelta(minutes=10),
            client=TEST_CLIENT,
            user=TEST_USER,
        )
    )
    cookie = await create_test_session(bff, access_token="access-1", refresh_token="refresh-1")
    aged = await force_token_expiry(bff, cookie)
    data = await read_test_session(bff, aged)
    assert data is not None
    assert data.tokens.access_token_expires_at is not None
    assert data.tokens.access_token_expires_at < fixture.clock.now()
    echo = Echo()
    response = await App(bff, bff.attach_token(echo)).request(
        "/api/probe", headers={"x-csrf": "1"}, cookies=[aged]
    )
    assert response.status == 200
    authorization = echo.seen[0].header("authorization") or ""
    assert authorization.startswith("Bearer ")
    assert authorization != "Bearer access-1"


async def test_force_token_expiry_refuses_an_unknown_session(fixture: Fixture) -> None:
    bff = fixture.make_bff()
    with pytest.raises(LookupError, match="no session"):
        await force_token_expiry(bff, "oauth2_session=unknown")

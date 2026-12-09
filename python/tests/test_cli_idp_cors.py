"""The ``idp dev`` server: the password grant and CORS."""

from __future__ import annotations

import dataclasses

import pytest

from tests._idp import (
    FORM,
    PASSWORD,
    REDIRECT_URI,
    USERNAME,
    Browser,
    Reply,
    admin,
    authorize_url,
    config_with,
    end_session_clients,
    fetch,
    path_of,
    post_form,
    query_of,
    running_idp,
    sign_in,
)
from udibo.oauth2.cli._idp._config import (
    DevIdpClientConfig,
    DevIdpGrantsConfig,
    default_dev_idp_config,
)
from udibo.oauth2.cli._idp._server import ADMIN_TOKEN_HEADER, DevIdentityProvider
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge

APP_ORIGIN = "http://localhost:3000"
BROWSER_ENDPOINTS = (
    ("/.well-known/openid-configuration", "GET"),
    ("/.well-known/oauth-authorization-server", "GET"),
    ("/jwks", "GET"),
    ("/userinfo", "GET"),
    ("/token", "POST"),
    ("/revoke", "POST"),
)
COOKIE_AND_SERVER_SIDE_PATHS = (
    "/",
    "/authorize",
    "/login",
    "/consent",
    "/logout",
    "/end_session",
    "/introspect",
)
CORS_RESPONSE_HEADERS = (
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-allow-credentials",
    "access-control-expose-headers",
    "access-control-max-age",
)


def cors_headers(reply: Reply) -> dict[str, str]:
    return {name: reply.headers[name] for name in CORS_RESPONSE_HEADERS if name in reply.headers}


async def cross_origin(idp: DevIdentityProvider, path: str, method: str, origin: str) -> Reply:
    if method == "POST":
        return await fetch(
            f"{idp.url}{path}",
            method="POST",
            headers={"origin": origin, "content-type": FORM},
            body="token=unknown&client_id=spa",
        )
    return await fetch(f"{idp.url}{path}", method=method, headers={"origin": origin})


async def preflight(
    idp: DevIdentityProvider, path: str, origin: str, method: str = "POST"
) -> Reply:
    return await fetch(
        f"{idp.url}{path}",
        method="OPTIONS",
        headers={
            "origin": origin,
            "access-control-request-method": method,
            "access-control-request-headers": "authorization,content-type",
        },
    )


def varies(reply: Reply) -> list[str]:
    return [
        name.strip().lower()
        for value in reply.headers.getall("vary", [])
        for name in value.split(",")
        if name.strip()
    ]


class TestPasswordGrant:
    @pytest.mark.parametrize("refresh_token", [True, False])
    async def test_issues_a_refresh_token_only_with_the_refresh_grant(
        self, *, refresh_token: bool
    ) -> None:
        config = default_dev_idp_config()
        async with running_idp(
            config=config_with(
                grants=DevIdpGrantsConfig(password=True, refresh_token=refresh_token),
                clients=tuple(
                    dataclasses.replace(client, grants=(*client.grants, "password"))
                    if client.id == "dev-client"
                    else client
                    for client in config.clients
                ),
            )
        ) as idp:
            reply = await post_form(
                f"{idp.url}/token",
                {
                    "grant_type": "password",
                    "username": USERNAME,
                    "password": PASSWORD,
                    "client_id": "dev-client",
                    "client_secret": "dev-secret",
                    "scope": "openid",
                },
            )
            assert reply.status == 200
            assert isinstance(reply.json().get("refresh_token"), str) is refresh_token


class TestCors:
    async def test_allows_a_redirect_uri_origin_on_each_browser_endpoint(self) -> None:
        async with running_idp() as idp:
            for path, method in BROWSER_ENDPOINTS:
                reply = await cross_origin(idp, path, method, APP_ORIGIN)
                assert cors_headers(reply) == {"access-control-allow-origin": APP_ORIGIN}, path
                assert "origin" in varies(reply)

    async def test_answers_the_preflight_for_an_allowed_origin(self) -> None:
        async with running_idp() as idp:
            for path, method in BROWSER_ENDPOINTS:
                reply = await preflight(idp, path, APP_ORIGIN, method)
                assert reply.status == 204, path
                assert cors_headers(reply) == {
                    "access-control-allow-origin": APP_ORIGIN,
                    "access-control-allow-methods": "GET, POST",
                    "access-control-allow-headers": "authorization, content-type",
                    "access-control-max-age": "600",
                }
                assert "origin" in varies(reply)

    async def test_sends_no_cors_header_to_an_origin_that_is_not_configured(self) -> None:
        async with running_idp() as idp:
            for origin in (
                "http://evil.example",
                "https://localhost:3000",
                "http://localhost:30000",
                "http://localhost:300",
                "http://localhost:3000.evil.example",
                "http://evil.example.localhost:3000",
                "http://sub.localhost:3000",
                "http://LOCALHOST:3000",
                "http://localhost:3000/",
                "http://localhost",
                "null",
                "*",
                idp.url,
            ):
                for path, method in BROWSER_ENDPOINTS:
                    reply = await cross_origin(idp, path, method, origin)
                    assert cors_headers(reply) == {}, (origin, path)
                    assert "origin" in varies(reply)
                    preflighted = await preflight(idp, path, origin, method)
                    assert cors_headers(preflighted) == {}, (origin, path)
                    assert preflighted.status == 403
                    assert "origin" in varies(preflighted)

    async def test_never_allows_the_null_origin(self) -> None:
        config = config_with(
            clients=(
                DevIdpClientConfig(
                    id="native",
                    redirect_uris=("com.example.app:/callback",),
                    post_logout_redirect_uris=("com.example.app:/signed-out",),
                    grants=("authorization_code",),
                ),
            ),
            cors_origins=("null", "*", "http://localhost:3000/app"),
        )
        async with running_idp(config=config) as idp:
            for origin in ("null", "*", "http://localhost:3000"):
                reply = await cross_origin(idp, "/.well-known/openid-configuration", "GET", origin)
                assert cors_headers(reply) == {}, origin

    async def test_allows_post_logout_redirect_uri_origins_and_cors_origins(self) -> None:
        config = config_with(clients=end_session_clients(), cors_origins=("http://localhost:5199",))
        async with running_idp(config=config) as idp:
            for origin in (
                "http://localhost:3000",
                "http://localhost:4100",
                "http://localhost:5199",
            ):
                reply = await cross_origin(idp, "/token", "POST", origin)
                assert cors_headers(reply) == {"access-control-allow-origin": origin}

    async def test_keeps_cors_off_the_cookie_authenticated_and_server_side_endpoints(
        self,
    ) -> None:
        async with running_idp() as idp:
            for path in COOKIE_AND_SERVER_SIDE_PATHS:
                assert cors_headers(await cross_origin(idp, path, "GET", APP_ORIGIN)) == {}, path
                assert cors_headers(await preflight(idp, path, APP_ORIGIN)) == {}, path

    async def test_refuses_every_admin_request_that_carries_an_origin(self) -> None:
        async with running_idp(config=config_with(cors_origins=(APP_ORIGIN,))) as idp:
            for path in (
                "/__admin/state",
                "/__admin/reset",
                "/__admin/session",
                "/__admin/tokens",
                "/__admin/unknown",
            ):
                for method, body in (("OPTIONS", None), ("GET", None), ("POST", "{}")):
                    reply = await fetch(
                        f"{idp.url}{path}",
                        method=method,
                        headers={
                            "origin": APP_ORIGIN,
                            "access-control-request-method": "POST",
                            "access-control-request-headers": f"{ADMIN_TOKEN_HEADER},content-type",
                            ADMIN_TOKEN_HEADER: idp.admin_token,
                            "content-type": "application/json",
                        },
                        body=body,
                    )
                    assert reply.status == 403, (path, method)
                    assert cors_headers(reply) == {}
            assert (await admin(idp, "/__admin/state")).json()["sessions"] == 0

    async def test_lets_a_browser_page_discover_exchange_a_code_and_revoke(self) -> None:
        async with running_idp() as idp:
            discovery = await cross_origin(
                idp, "/.well-known/openid-configuration", "GET", APP_ORIGIN
            )
            assert discovery.headers["access-control-allow-origin"] == APP_ORIGIN
            metadata = discovery.json()

            browser = Browser()
            verifier = generate_code_verifier()
            begin = authorize_url(idp, s256_challenge(verifier), client_id="dev-public-client")
            await sign_in(browser, idp, path_of(begin))
            authorized = await browser.fetch(begin)
            code = query_of(authorized.location)["code"]

            exchanged = await post_form(
                metadata["token_endpoint"],
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT_URI,
                    "client_id": "dev-public-client",
                    "code_verifier": verifier,
                },
                origin=APP_ORIGIN,
            )
            assert exchanged.status == 200
            assert exchanged.headers["access-control-allow-origin"] == APP_ORIGIN
            tokens = exchanged.json()

            userinfo = await fetch(
                metadata["userinfo_endpoint"],
                headers={"origin": APP_ORIGIN, "authorization": f"Bearer {tokens['access_token']}"},
            )
            assert userinfo.status == 200
            assert userinfo.headers["access-control-allow-origin"] == APP_ORIGIN

            revoked = await post_form(
                metadata["revocation_endpoint"],
                {"token": tokens["refresh_token"], "client_id": "dev-public-client"},
                origin=APP_ORIGIN,
            )
            assert revoked.status == 200
            assert revoked.headers["access-control-allow-origin"] == APP_ORIGIN

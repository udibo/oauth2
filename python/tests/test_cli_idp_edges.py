"""The ``idp dev`` server: refusals and edges the TypeScript suite reaches through other paths."""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any

import pytest
from aiohttp import web

from tests._idp import (
    USERNAME,
    Browser,
    admin,
    admin_headers,
    config_with,
    fetch,
    form_token_of,
    mint_tokens,
    post_form,
    raw_exchange,
    running_idp,
    sign_in,
)
from udibo.oauth2 import cli
from udibo.oauth2._crypto.jose import generate_signing_key
from udibo.oauth2.cli._idp import _server
from udibo.oauth2.cli._idp._config import (
    DevIdpClientConfig,
    DevIdpGrantsConfig,
    default_dev_idp_config,
    parse_dev_idp_config,
)


class TestAdminRefusals:
    @pytest.mark.parametrize(
        ("body", "message"),
        [
            ({}, 'no seeded user matched "userId" or "username"'),
            ({"username": "nobody"}, 'no seeded user matched "userId" or "username"'),
            ({"username": USERNAME}, '"clientId" is required'),
            ({"username": USERNAME, "clientId": 7}, '"clientId" is required'),
            ({"username": USERNAME, "clientId": "nobody"}, 'unknown client "nobody"'),
            (
                {"username": USERNAME, "clientId": "machine"},
                'client "machine" is not registered for the authorization_code grant',
            ),
            ({"username": USERNAME, "clientId": "no-redirect"}, 'client "no-redirect" has no'),
        ],
    )
    async def test_refuses_a_token_request_it_cannot_serve(
        self, body: dict[str, object], message: str
    ) -> None:
        clients = (
            *default_dev_idp_config().clients,
            DevIdpClientConfig(
                id="machine",
                secret="machine-secret",
                redirect_uris=(),
                grants=("client_credentials",),
            ),
            DevIdpClientConfig(id="no-redirect", redirect_uris=(), grants=("authorization_code",)),
        )
        async with running_idp(config=config_with(clients=clients)) as idp:
            reply = await admin(idp, "/__admin/tokens", body)
            assert reply.status == 400
            assert message in reply.json()["error"]

    async def test_refuses_a_redirect_uri_the_client_did_not_register(self) -> None:
        async with running_idp() as idp:
            reply = await admin(
                idp,
                "/__admin/tokens",
                {
                    "username": USERNAME,
                    "clientId": "dev-client",
                    "redirectUri": "https://evil.example/cb",
                },
            )
            assert reply.status == 400
            assert "access_token" not in reply.json()

    async def test_refuses_a_scope_the_provider_does_not_support(self) -> None:
        async with running_idp() as idp:
            reply = await admin(
                idp,
                "/__admin/tokens",
                {"username": USERNAME, "clientId": "dev-client", "scope": "openid admin:all"},
            )
            assert reply.status == 400
            assert "access_token" not in reply.json()

    async def test_mints_for_a_user_named_by_id_with_a_chosen_scope(self) -> None:
        async with running_idp() as idp:
            tokens = await mint_tokens(
                idp, userId="user-alice", clientId="dev-client", scope="openid"
            )
            assert tokens["scope"] == "openid"

    @pytest.mark.parametrize(
        ("body", "message"),
        [("[1]", "body must be a JSON object"), ("{", ""), ("", "no seeded user")],
    )
    async def test_refuses_a_body_that_is_not_a_json_object(self, body: str, message: str) -> None:
        async with running_idp() as idp:
            reply = await fetch(
                f"{idp.url}/__admin/session",
                method="POST",
                headers={**admin_headers(idp), "content-type": "application/json"},
                body=body,
            )
            assert reply.status == 400
            assert message in reply.json()["error"]

    async def test_answers_405_to_a_get_on_a_post_route_and_404_to_an_unknown_one(self) -> None:
        async with running_idp() as idp:
            assert (await admin(idp, "/__admin/reset")).status == 405
            assert (await admin(idp, "/__admin/unknown")).status == 404


class TestSignInAndConsentRefusals:
    async def test_refuses_one_click_sign_in_as_an_unknown_user(self) -> None:
        async with running_idp() as idp:
            reply = await sign_in(Browser(), idp, "/", {"as": "nobody@example.com"})
            assert reply.status == 401
            assert "No seeded user named" in reply.text
            assert reply.headers.getall("set-cookie", []) == []

    async def test_refuses_a_sign_in_without_a_password(self) -> None:
        async with running_idp() as idp:
            reply = await sign_in(Browser(), idp, "/", {"username": USERNAME})
            assert reply.status == 401
            assert reply.headers.getall("set-cookie", []) == []

    async def test_refuses_a_sign_in_post_that_is_not_a_form(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(
                f"{idp.url}/login",
                method="POST",
                headers={"content-type": "application/json"},
                body=json.dumps({"username": USERNAME}),
            )
            assert reply.status >= 400
            assert reply.headers.getall("set-cookie", []) == []

    async def test_refuses_a_consent_post_whose_return_to_is_not_an_authorization_request(
        self,
    ) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            await sign_in(browser, idp, "/")
            for return_to in ("/", "/login?x=1", "https://evil.example/authorize?client_id=x"):
                reply = await browser.post_form(
                    f"{idp.url}/consent",
                    {"return_to": return_to, "decision": "approve", "form_token": "x"},
                )
                assert reply.status == 400, return_to
                assert "Invalid consent request" in reply.text


class TestStartup:
    async def test_serves_no_disabled_grant(self) -> None:
        config = config_with(
            grants=DevIdpGrantsConfig(authorization_code=False, client_credentials=False)
        )
        async with running_idp(config=config) as idp:
            reply = await post_form(
                f"{idp.url}/token",
                {
                    "grant_type": "client_credentials",
                    "client_id": "dev-client",
                    "client_secret": "dev-secret",
                },
            )
            assert reply.status == 400
            assert reply.json()["error"] == "unsupported_grant_type"

    async def test_refuses_to_serve_when_the_bound_address_is_not_loopback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[str] = []

        def first_call_says_loopback(hostname: str) -> bool:
            calls.append(hostname)
            return len(calls) == 1

        monkeypatch.setattr(_server, "is_loopback_hostname", first_call_says_loopback)
        with pytest.raises(ValueError, match=r"refusing to serve on 127\.0\.0\.1"):
            await _server.start_dev_identity_provider(
                config=config_with(), signing_keys=[generate_signing_key()]
            )

    async def test_shuts_down_once(self) -> None:
        async with running_idp() as idp:
            await idp.shutdown()
            await idp.shutdown()
            await idp.wait_closed()

    def test_accepts_consent_auto_spelled_out(self) -> None:
        assert parse_dev_idp_config({"consent": "auto"}).consent == "auto"


class TestFormTokenStore:
    async def test_drops_expired_tokens_and_keeps_at_most_the_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_server, "_MAX_FORM_TOKENS", 3)
        async with running_idp() as idp:

            async def page_token() -> str:
                return form_token_of((await fetch(f"{idp.url}/login")).text)

            async def accepted(token: str) -> bool:
                reply = await post_form(
                    f"{idp.url}/login",
                    {"return_to": "/", "form_token": token, "as": USERNAME},
                )
                return reply.status == 303

            first, second = await page_token(), await page_token()
            for _ in range(3):
                await page_token()
            assert not await accepted(first)
            assert not await accepted(second)

            kept = await page_token()
            assert await accepted(kept)


class TestBinding:
    async def test_binds_one_socket_for_a_name_with_several_addresses(self) -> None:
        async with running_idp(config=config_with(hostname="localhost")) as idp:
            assert idp.hostname in {"127.0.0.1", "::1"}
            assert (await fetch(f"{idp.url}/jwks")).status == 200

    async def test_binds_a_bracketed_ipv6_loopback(self) -> None:
        if not socket.has_ipv6:
            pytest.skip("no IPv6")
        try:
            async with running_idp(config=config_with(hostname="[::1]")) as idp:
                assert idp.hostname == "::1"
                assert idp.url.startswith("http://[::1]:")
                assert (await fetch(f"{idp.url}/jwks")).status == 200
        except ValueError as error:
            if "could not listen" in str(error):
                pytest.skip("IPv6 loopback unavailable")
            raise

    async def test_reports_a_port_in_use_like_rust_and_cleans_up(self) -> None:
        async with running_idp() as idp:
            with pytest.raises(
                ValueError, match=rf"^could not listen on 127\.0\.0\.1:{idp.port} \("
            ):
                await _server.start_dev_identity_provider(
                    config=config_with(port=idp.port), signing_keys=[generate_signing_key()]
                )

    async def test_reports_a_name_that_does_not_resolve(self) -> None:
        async def no_address(*_args: object, **_kwargs: object) -> list[object]:
            return []

        loop = asyncio.get_running_loop()
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(loop, "getaddrinfo", no_address)
            with pytest.raises(ValueError, match="resolved to no address"):
                await _server.start_dev_identity_provider(
                    config=config_with(), signing_keys=[generate_signing_key()]
                )

    async def test_closes_the_socket_when_the_site_cannot_start(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def broken(_self: object) -> None:
            raise RuntimeError("site failed")

        monkeypatch.setattr(web.SockSite, "start", broken)
        with pytest.raises(RuntimeError, match="site failed"):
            await _server.start_dev_identity_provider(
                config=config_with(), signing_keys=[generate_signing_key()]
            )

    async def test_answers_421_before_reading_an_oversized_body_and_sends_nosniff(self) -> None:
        async with running_idp() as idp:
            raw = await raw_exchange(
                idp.hostname,
                idp.port,
                f"POST /token HTTP/1.1\r\nHost: evil.example:{idp.port}\r\n"
                f"Content-Length: {70 * 1024}\r\nConnection: close\r\n\r\n" + "x" * (70 * 1024),
            )
            assert raw.split("\r\n")[0] == "HTTP/1.1 421 Misdirected Request"
            assert "x-content-type-options: nosniff" in raw.lower()
            oversized = await fetch(
                f"{idp.url}/token",
                method="POST",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body="x" * (70 * 1024),
            )
            assert oversized.status == 413
            assert oversized.headers["x-content-type-options"] == "nosniff"

    async def test_shuts_down_once_when_called_concurrently(self) -> None:
        async with running_idp() as idp:
            await asyncio.gather(idp.shutdown(), idp.shutdown())
            await idp.wait_closed()


def test_main_returns_130_on_ctrl_c(monkeypatch: pytest.MonkeyPatch) -> None:
    def interrupted(coroutine: Any) -> int:
        coroutine.close()
        raise KeyboardInterrupt

    monkeypatch.setattr("udibo.oauth2.cli.asyncio.run", interrupted)
    assert cli.main(["idp", "dev"]) == 130

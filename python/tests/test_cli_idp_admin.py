"""The ``idp dev`` server: the admin surface, bind address, logout and consent."""

from __future__ import annotations

import json
import re
import uuid
from urllib.parse import quote

import pytest

from tests._idp import (
    REDIRECT_URI,
    USERNAME,
    Browser,
    admin,
    admin_headers,
    authorize_url,
    config_with,
    exchange_code,
    fetch,
    first_jwk,
    form_token_of,
    mint_tokens,
    path_of,
    query_of,
    resolve,
    running_idp,
    sign_in,
)
from udibo.oauth2._crypto.jose import generate_signing_key, verify_jwt
from udibo.oauth2.cli._idp._server import (
    ADMIN_TOKEN_HEADER,
    is_loopback_hostname,
    start_dev_identity_provider,
)
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge


async def userinfo_status(url: str, access_token: str) -> int:
    reply = await fetch(f"{url}/userinfo", headers={"authorization": f"Bearer {access_token}"})
    return reply.status


class TestAdminSurface:
    async def test_mints_tokens_that_validate_without_touching_the_sign_in_page(self) -> None:
        async with running_idp() as idp:
            tokens = await mint_tokens(idp, clientId="dev-client")
            claims = verify_jwt(tokens["id_token"], await first_jwk(idp))
            assert claims is not None
            assert claims["sub"] == "user-alice"
            assert claims["iss"] == idp.url
            userinfo = await fetch(
                f"{idp.url}/userinfo",
                headers={"authorization": f"Bearer {tokens['access_token']}"},
            )
            assert userinfo.status == 200
            assert userinfo.json()["sub"] == "user-alice"

    async def test_mints_tokens_for_a_public_client_with_no_secret(self) -> None:
        async with running_idp() as idp:
            assert (await mint_tokens(idp, clientId="dev-public-client"))["access_token"]

    async def test_reports_the_seeded_users_and_clients(self) -> None:
        async with running_idp() as idp:
            state = (await admin(idp, "/__admin/state")).json()
            assert state["users"] == [{"id": "user-alice", "username": USERNAME}]
            assert state["clients"][0]["id"] == "dev-client"
            assert state["clients"][0]["confidential"] is True
            assert state["clients"][1]["confidential"] is False
            assert state["sessions"] == 0

    async def test_signs_a_user_in_so_the_authorize_leg_skips_the_form(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            created = await browser.fetch(
                f"{idp.url}/__admin/session",
                method="POST",
                headers={**admin_headers(idp), "content-type": "application/json"},
                body=json.dumps({"username": USERNAME}),
            )
            assert created.status == 200
            assert created.json()["user"]["id"] == "user-alice"
            authorized = await browser.fetch(
                authorize_url(idp, s256_challenge(generate_code_verifier()))
            )
            assert authorized.status == 302
            assert query_of(authorized.location)["code"]

    async def test_rejects_a_session_request_for_an_unknown_user(self) -> None:
        async with running_idp() as idp:
            reply = await admin(idp, "/__admin/session", {"username": "nobody@example.com"})
            assert reply.status == 400
            assert "no seeded user" in reply.json()["error"]

    async def test_resets_every_session_and_token(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            tokens = await mint_tokens(idp, clientId="dev-client")
            await browser.fetch(
                f"{idp.url}/__admin/session",
                method="POST",
                headers={**admin_headers(idp), "content-type": "application/json"},
                body=json.dumps({"username": USERNAME}),
            )
            assert await userinfo_status(idp.url, tokens["access_token"]) == 200

            reset = await admin(idp, "/__admin/reset", {})
            assert reset.status == 200
            assert reset.json()["reset"] is True
            assert await userinfo_status(idp.url, tokens["access_token"]) == 401
            assert (await admin(idp, "/__admin/state")).json()["sessions"] == 0

            again = await browser.fetch(
                authorize_url(idp, s256_challenge(generate_code_verifier()))
            )
            assert again.status == 200
            assert 'id="sign-in-form"' in again.text


class TestAdminAuthentication:
    async def test_refuses_every_admin_route_without_the_token_header(self) -> None:
        async with running_idp() as idp:
            json_headers = {"content-type": "application/json"}
            for path, method, body in (
                ("/__admin/state", "GET", None),
                ("/__admin/reset", "POST", None),
                ("/__admin/session", "POST", json.dumps({"username": USERNAME})),
                (
                    "/__admin/tokens",
                    "POST",
                    json.dumps({"username": USERNAME, "clientId": "dev-client"}),
                ),
            ):
                reply = await fetch(
                    f"{idp.url}{path}",
                    method=method,
                    headers=json_headers if method == "POST" else {},
                    body=body,
                )
                assert reply.status == 401, path
                assert "x-admin-token" in reply.json()["error"]

    async def test_refuses_a_wrong_token(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(
                f"{idp.url}/__admin/state", headers={ADMIN_TOKEN_HEADER: str(uuid.uuid4())}
            )
            assert reply.status == 401

    async def test_leaves_state_untouched_when_an_unauthenticated_reset_is_attempted(
        self,
    ) -> None:
        async with running_idp() as idp:
            tokens = await mint_tokens(idp, clientId="dev-client")
            reset = await fetch(
                f"{idp.url}/__admin/reset",
                method="POST",
                headers={"content-type": "application/json"},
            )
            assert reset.status == 401
            assert await userinfo_status(idp.url, tokens["access_token"]) == 200

    async def test_rejects_the_cors_simple_content_types_a_drive_by_page_could_send(
        self,
    ) -> None:
        async with running_idp() as idp:
            for content_type in (
                "text/plain;charset=UTF-8",
                "application/x-www-form-urlencoded",
                "multipart/form-data",
            ):
                reply = await fetch(
                    f"{idp.url}/__admin/tokens",
                    method="POST",
                    headers={**admin_headers(idp), "content-type": content_type},
                    body=json.dumps({"username": USERNAME, "clientId": "dev-client"}),
                )
                assert reply.status == 415, content_type
                assert "application/json" in reply.json()["error"]

    async def test_rejects_an_admin_request_carrying_a_browser_origin(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(
                f"{idp.url}/__admin/tokens",
                method="POST",
                headers={
                    **admin_headers(idp),
                    "content-type": "application/json",
                    "origin": "http://evil.example",
                },
                body=json.dumps({"username": USERNAME, "clientId": "dev-client"}),
            )
            assert reply.status == 403
            assert "cross-origin" in reply.json()["error"]

    async def test_accepts_a_caller_supplied_admin_token(self) -> None:
        token = "ci-token-value-0123"
        async with running_idp(admin_token=token) as idp:
            assert idp.admin_token == token
            reply = await fetch(f"{idp.url}/__admin/state", headers={ADMIN_TOKEN_HEADER: token})
            assert reply.status == 200

    async def test_refuses_a_caller_chosen_admin_token_shorter_than_16_characters(self) -> None:
        with pytest.raises(ValueError, match=r"^the admin token must be at least 16 characters"):
            await start_dev_identity_provider(
                config=config_with(),
                signing_keys=[generate_signing_key()],
                admin_token="short",
            )


class TestBindAddress:
    async def test_refuses_a_non_loopback_bind_without_the_explicit_opt_in(self) -> None:
        with pytest.raises(ValueError, match=re.escape("refusing to bind 0.0.0.0")):
            await start_dev_identity_provider(
                config=config_with(hostname="0.0.0.0"),
                signing_keys=[generate_signing_key()],
            )

    async def test_binds_a_non_loopback_address_when_the_opt_in_is_given(self) -> None:
        async with running_idp(
            config=config_with(hostname="0.0.0.0"),
            allow_remote_access=True,
        ) as idp:
            assert not is_loopback_hostname(idp.hostname)
            assert idp.issuer == f"http://localhost:{idp.port}"

    def test_recognizes_loopback_bind_addresses(self) -> None:
        assert is_loopback_hostname("127.0.0.1")
        assert is_loopback_hostname("localhost")
        assert is_loopback_hostname("::1")
        assert not is_loopback_hostname("0.0.0.0")
        assert not is_loopback_hostname("192.168.1.10")
        assert is_loopback_hostname("127.0.0.2")

    def test_does_not_treat_a_dns_name_that_starts_with_127_as_loopback(self) -> None:
        assert not is_loopback_hostname("127.example.net")
        assert not is_loopback_hostname("127.0.0.1.attacker.example")


class TestLogout:
    async def test_redirects_only_to_a_registered_redirect_uri(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            await sign_in(browser, idp, "/")
            reply = await browser.fetch(
                f"{idp.url}/logout?client_id=dev-client&post_logout_redirect_uri="
                f"{quote(REDIRECT_URI, safe='')}"
            )
            assert reply.status == 303
            assert reply.location == REDIRECT_URI

    async def test_refuses_an_unregistered_post_logout_redirect_uri(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(
                f"{idp.url}/logout?post_logout_redirect_uri="
                f"{quote('https://evil.example/steal', safe='')}"
            )
            assert reply.status == 400
            assert "location" not in reply.headers
            assert "must exactly match a redirect URI" in reply.text


class TestConsent:
    async def test_issues_a_code_for_prompt_consent_without_a_consent_page(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            verifier = generate_code_verifier()
            begin = authorize_url(idp, s256_challenge(verifier), prompt="consent")
            signed_in = await sign_in(browser, idp, begin)
            authorized = await browser.fetch(resolve(idp, signed_in.location))
            assert authorized.status == 302
            code = query_of(authorized.location)["code"]
            assert (await exchange_code(idp, code, verifier))["id_token"]

    async def test_issues_a_code_once_the_user_approves(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            verifier = generate_code_verifier()
            begin = authorize_url(idp, s256_challenge(verifier))
            signed_in = await sign_in(browser, idp, begin)
            consent = await browser.fetch(resolve(idp, signed_in.location))
            assert consent.status == 200
            assert 'id="consent-form"' in consent.text
            assert "openid profile email" in consent.text

            decision = await browser.post_form(
                f"{idp.url}/consent",
                {
                    "return_to": path_of(begin),
                    "form_token": form_token_of(consent.text),
                    "decision": "approve",
                },
            )
            assert decision.status == 303
            authorized = await browser.fetch(resolve(idp, decision.location))
            assert authorized.status == 302
            code = query_of(authorized.location)["code"]
            assert (await exchange_code(idp, code, verifier))["id_token"]

    async def test_redirects_with_access_denied_when_the_user_denies(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            begin = authorize_url(idp, s256_challenge(generate_code_verifier()))
            signed_in = await sign_in(browser, idp, begin)
            consent = await browser.fetch(resolve(idp, signed_in.location))
            decision = await browser.post_form(
                f"{idp.url}/consent",
                {
                    "return_to": path_of(begin),
                    "form_token": form_token_of(consent.text),
                    "decision": "deny",
                },
            )
            denied = await browser.fetch(resolve(idp, decision.location))
            assert denied.status == 302
            assert query_of(denied.location)["error"] == "access_denied"

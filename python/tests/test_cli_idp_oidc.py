"""The ``idp dev`` server: OpenID Connect requests, authentication controls, the status page."""

from __future__ import annotations

import dataclasses
import json
import time
from html import escape
from typing import Any
from urllib.parse import urlsplit

import pytest

from tests._idp import (
    FORM,
    REDIRECT_URI,
    USERNAME,
    Browser,
    Reply,
    authorize_url,
    config_with,
    exchange_code,
    fetch,
    first_jwk,
    path_of,
    query_of,
    resolve,
    running_idp,
    sign_in,
)
from udibo.oauth2._crypto.jose import verify_jwt
from udibo.oauth2.cli._idp import _server
from udibo.oauth2.cli._idp._config import (
    DevIdpClientConfig,
    DevIdpUserConfig,
    default_dev_idp_config,
)
from udibo.oauth2.cli._idp._server import DevIdentityProvider
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge


def hidden_return_to(begin: str) -> str:
    return f'name="return_to" value="{path_of(begin).replace("&", "&amp;")}"'


async def post_authorize(browser: Browser, begin: str) -> Reply:
    parts = urlsplit(begin)
    return await browser.fetch(
        f"{parts.scheme}://{parts.netloc}/authorize",
        method="POST",
        headers={"content-type": FORM},
        body=parts.query,
    )


async def id_token_and_user_info(
    idp: DevIdentityProvider, scope: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    browser = Browser()
    verifier = generate_code_verifier()
    begin = authorize_url(idp, s256_challenge(verifier), scope=scope)
    signed_in = await sign_in(browser, idp, begin)
    authorized = await browser.fetch(resolve(idp, signed_in.location))
    tokens = await exchange_code(idp, query_of(authorized.location)["code"], verifier)
    id_token = verify_jwt(tokens["id_token"], await first_jwk(idp))
    assert id_token is not None
    user_info = await fetch(
        f"{idp.url}/userinfo", headers={"authorization": f"Bearer {tokens['access_token']}"}
    )
    assert user_info.status == 200
    return id_token, user_info.json()


class TestOpenIdConnectRequests:
    async def test_accepts_the_authorization_request_as_a_form_post(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            verifier = generate_code_verifier()
            begin = authorize_url(idp, s256_challenge(verifier))

            login_page = await post_authorize(browser, begin)
            assert login_page.status == 200
            assert hidden_return_to(begin) in login_page.text
            assert (await sign_in(browser, idp, begin)).status == 303

            authorized = await post_authorize(browser, begin)
            assert authorized.status == 302
            assert authorized.location.split("?")[0] == REDIRECT_URI
            params = query_of(authorized.location)
            assert params["state"] == "test-state"
            assert (await exchange_code(idp, params["code"], verifier))["id_token"]

    async def test_returns_the_consent_page_to_the_posted_requests_parameters(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            begin = authorize_url(idp, s256_challenge(generate_code_verifier()))
            await sign_in(browser, idp, begin)
            consent_page = await post_authorize(browser, begin)
            assert consent_page.status == 200
            assert 'id="consent-form"' in consent_page.text
            assert hidden_return_to(begin) in consent_page.text

    async def test_answers_an_authorization_post_that_is_not_a_form_with_400(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(
                f"{idp.url}/authorize",
                method="POST",
                headers={"content-type": "application/json"},
                body=json.dumps({"client_id": "dev-client"}),
            )
            assert reply.status == 400
            assert reply.json()["error"] == "invalid_request"

    async def test_refuses_a_request_object_with_request_not_supported(self) -> None:
        async with running_idp() as idp:
            begin = authorize_url(
                idp,
                s256_challenge(generate_code_verifier()),
                request="eyJhbGciOiJub25lIn0.e30.",
            )
            reply = await fetch(begin)
            assert reply.status == 302
            assert reply.location.split("?")[0] == REDIRECT_URI
            assert query_of(reply.location)["error"] == "request_not_supported"

    async def test_releases_no_profile_or_email_claim_for_scope_openid(self) -> None:
        async with running_idp() as idp:
            for claims in await id_token_and_user_info(idp, "openid"):
                assert claims["sub"] == "user-alice"
                for name in ("name", "preferred_username", "email", "email_verified"):
                    assert name not in claims

    async def test_releases_the_email_claims_and_no_name_for_scope_email(self) -> None:
        async with running_idp() as idp:
            for claims in await id_token_and_user_info(idp, "openid email"):
                assert claims["email"] == USERNAME
                assert claims["email_verified"] is True
                assert "name" not in claims
                assert "preferred_username" not in claims

    async def test_releases_the_profile_claims_and_no_email_for_scope_profile(self) -> None:
        async with running_idp() as idp:
            for claims in await id_token_and_user_info(idp, "openid profile"):
                assert claims["name"] == "Alice Example"
                assert claims["preferred_username"] == USERNAME
                assert "email" not in claims

    async def test_releases_a_non_standard_seeded_claim_whatever_the_scope(self) -> None:
        users = tuple(
            dataclasses.replace(user, claims={**user.claims, "roles": ["admin"]})
            for user in default_dev_idp_config().users
        )
        async with running_idp(config=config_with(users=users)) as idp:
            id_token, user_info = await id_token_and_user_info(idp, "openid")
            assert id_token["roles"] == ["admin"]
            assert user_info["roles"] == ["admin"]

    async def test_advertises_claims_supported_and_refuses_request_objects(self) -> None:
        async with running_idp() as idp:
            discovery = (await fetch(f"{idp.url}/.well-known/openid-configuration")).json()
            assert discovery["claims_supported"] == [
                "email",
                "email_verified",
                "name",
                "preferred_username",
                "sub",
            ]
            assert discovery["request_parameter_supported"] is False
            assert discovery["request_uri_parameter_supported"] is False


async def signed_in_browser(idp: DevIdentityProvider, begin: str) -> Browser:
    browser = Browser()
    assert (await sign_in(browser, idp, begin)).status == 303
    return browser


class TestAuthenticationControls:
    async def test_shows_the_sign_in_page_again_for_prompt_login(self) -> None:
        async with running_idp() as idp:
            challenge = s256_challenge(generate_code_verifier())
            browser = await signed_in_browser(idp, authorize_url(idp, challenge))
            verifier = generate_code_verifier()
            begin = authorize_url(
                idp, s256_challenge(verifier), prompt="login", state="login-state"
            )
            again = await browser.fetch(begin)
            assert again.status == 200
            assert 'id="sign-in-form"' in again.text

            signed_in = await sign_in(browser, idp, begin)
            authorized = await browser.fetch(resolve(idp, signed_in.location))
            assert authorized.status == 302
            tokens = await exchange_code(idp, query_of(authorized.location)["code"], verifier)
            claims = verify_jwt(tokens["id_token"], await first_jwk(idp))
            assert claims is not None
            auth_time = claims["auth_time"]
            assert isinstance(auth_time, int)
            assert abs(int(time.time()) - auth_time) < 5

    async def test_asks_again_when_a_prompt_login_url_is_revisited_after_ten_minutes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async with running_idp() as idp:
            challenge = s256_challenge(generate_code_verifier())
            browser = await signed_in_browser(idp, authorize_url(idp, challenge))
            begin = authorize_url(idp, challenge, prompt="login", state="fixed-state")
            await sign_in(browser, idp, begin)
            assert (await browser.fetch(begin)).status == 302

            later = int(time.time()) + 11 * 60
            monkeypatch.setattr(_server, "_now_seconds", lambda: later)
            revisit = await browser.fetch(begin)
            assert revisit.status == 200
            assert 'id="sign-in-form"' in revisit.text

    async def test_shows_the_sign_in_page_for_a_session_older_than_max_age(self) -> None:
        async with running_idp() as idp:
            challenge = s256_challenge(generate_code_verifier())
            browser = await signed_in_browser(idp, authorize_url(idp, challenge))
            reply = await browser.fetch(authorize_url(idp, challenge, max_age="0", state="other"))
            assert reply.status == 200
            assert 'id="sign-in-form"' in reply.text

    async def test_answers_prompt_none_for_a_signed_out_browser_with_login_required(
        self,
    ) -> None:
        async with running_idp() as idp:
            challenge = s256_challenge(generate_code_verifier())
            reply = await Browser().fetch(authorize_url(idp, challenge, prompt="none"))
            assert reply.status == 302
            assert reply.location.split("?")[0] == REDIRECT_URI
            assert query_of(reply.location)["error"] == "login_required"


class TestStatusPage:
    async def test_lists_the_seeded_users_and_clients_escaping_their_text(self) -> None:
        config = config_with(
            users=(DevIdpUserConfig(id="u-1", username="<b>dev</b>", password="p&w", claims={}),),
            clients=(
                DevIdpClientConfig(
                    id="web",
                    redirect_uris=("http://localhost:4000/cb",),
                    grants=("authorization_code",),
                ),
                DevIdpClientConfig(
                    id="api",
                    secret="shh",
                    redirect_uris=(),
                    grants=("client_credentials",),
                ),
            ),
        )
        async with running_idp(config=config) as idp:
            reply = await fetch(f"{idp.url}/")
            html = reply.text
            assert reply.status == 200
            assert "text/html" in reply.headers["content-type"]
            assert escape("<b>dev</b>") in html
            assert "p&amp;w" not in html
            assert "<b>dev</b>" not in html
            assert "public client" in html
            assert "confidential client" in html
            assert "shh" not in html
            assert "http://localhost:4000/cb" in html
            assert "(none)" in html

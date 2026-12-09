"""The ``idp dev`` server: RP-initiated logout and the request body limit."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import aiohttp
import pytest

from tests._idp import (
    FORM,
    OTHER_POST_LOGOUT_URI,
    PASSWORD,
    POST_LOGOUT_URI,
    REDIRECT_URI,
    USERNAME,
    Browser,
    admin,
    admin_headers,
    authorize_url,
    config_with,
    end_session_clients,
    fetch,
    form_token_of,
    path_of,
    post_form,
    query_of,
    running_idp,
    sign_in,
)
from udibo.oauth2.cli._idp._server import DevIdentityProvider
from udibo.oauth2.client import DirectClient
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge

LIMIT = 64 * 1024
PATHS = ("/end_session", "/logout")


async def sign_in_for_token(
    browser: Browser, idp: DevIdentityProvider, client_id: str, field: str = "id_token"
) -> str:
    verifier = generate_code_verifier()
    begin = authorize_url(idp, s256_challenge(verifier), client_id=client_id)
    await sign_in(browser, idp, path_of(begin))
    authorized = await browser.fetch(begin)
    reply = await post_form(
        f"{idp.url}/token",
        {
            "grant_type": "authorization_code",
            "code": query_of(authorized.location)["code"],
            "redirect_uri": REDIRECT_URI,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert reply.status == 200, reply.text
    return str(reply.json()[field])


async def shows_sign_in_page(browser: Browser, idp: DevIdentityProvider) -> bool:
    reply = await browser.fetch(
        authorize_url(idp, s256_challenge(generate_code_verifier()), client_id="spa")
    )
    return reply.status == 200 and 'id="sign-in-form"' in reply.text


def end_session_url(
    idp: DevIdentityProvider, params: dict[str, str], path: str = "/end_session"
) -> str:
    return f"{idp.url}{path}?{urlencode(params)}"


class TestRpInitiatedLogout:
    async def test_advertises_end_session_endpoint_in_both_discovery_documents(self) -> None:
        async with running_idp() as idp:
            for path in (
                "/.well-known/openid-configuration",
                "/.well-known/oauth-authorization-server",
            ):
                metadata = (await fetch(f"{idp.url}{path}")).json()
                assert metadata["end_session_endpoint"] == f"{idp.url}/end_session"

    async def test_lets_direct_client_resolve_the_end_session_endpoint(self) -> None:
        async with (
            running_idp() as idp,
            DirectClient(client_id="dev-public-client", issuer=idp.url) as client,
        ):
            await client.discover()
            assert client.end_session_endpoint == f"{idp.url}/end_session"

    @pytest.mark.parametrize("path", PATHS)
    async def test_ends_the_session_and_returns_state_to_a_registered_uri(self, path: str) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            browser = Browser()
            id_token = await sign_in_for_token(browser, idp, "spa")
            assert not await shows_sign_in_page(browser, idp)
            reply = await browser.fetch(
                end_session_url(
                    idp,
                    {
                        "id_token_hint": id_token,
                        "client_id": "spa",
                        "post_logout_redirect_uri": POST_LOGOUT_URI,
                        "state": "logout state&1",
                    },
                    path,
                )
            )
            assert reply.status == 303
            parts = urlsplit(reply.location)
            assert f"{parts.scheme}://{parts.netloc}{parts.path}" == POST_LOGOUT_URI
            assert parse_qsl(parts.query) == [("state", "logout state&1")]
            assert await shows_sign_in_page(browser, idp)

    async def test_identifies_the_client_from_id_token_hint_alone(self) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            browser = Browser()
            id_token = await sign_in_for_token(browser, idp, "spa")
            reply = await browser.fetch(
                end_session_url(
                    idp, {"id_token_hint": id_token, "post_logout_redirect_uri": POST_LOGOUT_URI}
                )
            )
            assert reply.status == 303
            assert reply.location == POST_LOGOUT_URI

    async def test_accepts_the_logout_parameters_in_a_post_form_body(self) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            browser = Browser()
            id_token = await sign_in_for_token(browser, idp, "spa")
            reply = await browser.post_form(
                f"{idp.url}/end_session",
                {
                    "id_token_hint": id_token,
                    "post_logout_redirect_uri": POST_LOGOUT_URI,
                    "state": "s1",
                },
            )
            assert reply.status == 303
            assert reply.location == f"{POST_LOGOUT_URI}?state=s1"
            assert await shows_sign_in_page(browser, idp)

    async def test_refuses_to_redirect_a_logout_that_names_no_client(self) -> None:
        clients = end_session_clients(spa_format="jwt")
        async with running_idp(config=config_with(clients=clients)) as idp:
            access_token = await sign_in_for_token(Browser(), idp, "spa", "access_token")
            async with running_idp(config=config_with(clients=clients)) as restarted:
                foreign_id_token = await sign_in_for_token(Browser(), restarted, "spa")
            for hint in (None, "not.a.token", access_token, foreign_id_token):
                browser = Browser()
                await sign_in(browser, idp, "/")
                params = {"post_logout_redirect_uri": OTHER_POST_LOGOUT_URI, "state": "abc"}
                if hint is not None:
                    params["id_token_hint"] = hint
                reply = await browser.fetch(end_session_url(idp, params))
                assert reply.status == 400, hint
                assert "location" not in reply.headers
                assert "post_logout_redirect_uri must exactly match" in reply.text
                assert await shows_sign_in_page(browser, idp)

    async def test_still_accepts_a_clients_redirect_uri_as_its_post_logout_uri(self) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            reply = await fetch(
                end_session_url(idp, {"client_id": "spa", "post_logout_redirect_uri": REDIRECT_URI})
            )
            assert reply.status == 303
            assert reply.location == REDIRECT_URI

    @pytest.mark.parametrize("path", PATHS)
    async def test_refuses_a_post_logout_redirect_uri_no_client_registered(self, path: str) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            for target in (
                "https://evil.example/steal",
                f"{POST_LOGOUT_URI}/",
                f"{POST_LOGOUT_URI}?next=https://evil.example",
                f"{POST_LOGOUT_URI}#fragment",
                POST_LOGOUT_URI.replace("localhost", "LOCALHOST"),
                "http://localhost:3000.evil.example/signed-out",
                "http://localhost:3000@evil.example/signed-out",
                "//evil.example/signed-out",
                "/signed-out",
            ):
                for identity in ({}, {"client_id": "spa"}):
                    browser = Browser()
                    await sign_in(browser, idp, "/")
                    reply = await browser.fetch(
                        end_session_url(
                            idp,
                            {**identity, "post_logout_redirect_uri": target, "state": "x"},
                            path,
                        )
                    )
                    assert reply.status == 400, (target, identity)
                    assert "location" not in reply.headers
                    assert "post_logout_redirect_uri must exactly match" in reply.text
                    assert await shows_sign_in_page(browser, idp)

    async def test_refuses_a_post_logout_uri_registered_by_another_client(self) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            id_token = await sign_in_for_token(Browser(), idp, "spa")
            for identity in ({"client_id": "spa"}, {"id_token_hint": id_token}):
                browser = Browser()
                await sign_in(browser, idp, "/")
                reply = await browser.fetch(
                    end_session_url(
                        idp, {**identity, "post_logout_redirect_uri": OTHER_POST_LOGOUT_URI}
                    )
                )
                assert reply.status == 400, identity
                assert "location" not in reply.headers
                assert "post_logout_redirect_uri must exactly match" in reply.text
                assert await shows_sign_in_page(browser, idp)

    @pytest.mark.parametrize("path", PATHS)
    async def test_answers_413_to_a_logout_form_over_64_kib_and_keeps_the_session(
        self, path: str
    ) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            browser = Browser()
            await sign_in(browser, idp, "/")
            prefix = (
                f"post_logout_redirect_uri={quote(POST_LOGOUT_URI, safe='')}&client_id=spa&pad="
            )
            reply = await browser.fetch(
                f"{idp.url}{path}",
                method="POST",
                headers={"content-type": FORM},
                body=prefix + "x" * (LIMIT + 1 - len(prefix)),
            )
            assert reply.status == 413
            assert "location" not in reply.headers
            assert not await shows_sign_in_page(browser, idp)

    async def test_refuses_a_client_id_that_contradicts_the_id_token_hint(self) -> None:
        async with running_idp(config=config_with(clients=end_session_clients())) as idp:
            browser = Browser()
            id_token = await sign_in_for_token(browser, idp, "spa")
            reply = await browser.fetch(
                end_session_url(
                    idp,
                    {
                        "id_token_hint": id_token,
                        "client_id": "other",
                        "post_logout_redirect_uri": OTHER_POST_LOGOUT_URI,
                    },
                )
            )
            assert reply.status == 400
            assert "location" not in reply.headers
            assert reply.json()["error"] == "invalid_request"
            assert not await shows_sign_in_page(browser, idp)

    async def test_ends_the_session_with_no_id_token_hint_and_no_redirect_target(self) -> None:
        async with running_idp() as idp:
            browser = Browser()
            await sign_in(browser, idp, "/")
            reply = await browser.fetch(f"{idp.url}/end_session")
            assert reply.status == 200
            assert "location" not in reply.headers
            assert "Signed out" in reply.text
            retry = await browser.fetch(
                authorize_url(idp, s256_challenge(generate_code_verifier()))
            )
            assert 'id="sign-in-form"' in retry.text

    async def test_keeps_ending_sessions_after_an_admin_reset(self) -> None:
        async with running_idp() as idp:
            await admin(idp, "/__admin/reset", {})
            browser = Browser()
            await sign_in(browser, idp, "/")
            await browser.fetch(f"{idp.url}/end_session")
            assert (await admin(idp, "/__admin/state")).json()["sessions"] == 0


def sized(prefix: str, size: int) -> str:
    return prefix + "x" * (size - len(prefix))


def chunked(text: str) -> Any:
    data = text.encode()

    async def chunks() -> Any:
        for offset in range(0, len(data), 1024):
            yield data[offset : offset + 1024]

    return chunks()


async def send(
    url: str, headers: dict[str, str], text: str, transfer: str
) -> tuple[int, dict[str, Any] | None]:

    body: Any = text if transfer == "length" else chunked(text)
    async with (
        aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session,
        session.post(url, headers=headers, data=body, allow_redirects=False) as response,
    ):
        raw = await response.read()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, None


async def session_cookie(idp: DevIdentityProvider) -> str:
    reply = await admin(idp, "/__admin/session", {"username": USERNAME})
    assert reply.status == 200
    return f"{reply.json()['cookie']}={reply.json()['sessionId']}"


class TestRequestBodyLimit:
    @pytest.mark.parametrize("transfer", ["length", "chunked"])
    async def test_answers_413_to_a_sign_in_form_over_64_kib(self, transfer: str) -> None:
        async with running_idp() as idp:
            status, body = await send(
                f"{idp.url}/login",
                {"content-type": FORM},
                sized(f"return_to=%2F&username={USERNAME}&password=", LIMIT + 1),
                transfer,
            )
            assert status == 413
            assert body == {"error": f"request body exceeds {LIMIT} bytes"}

    @pytest.mark.parametrize("transfer", ["length", "chunked"])
    async def test_answers_413_to_a_consent_form_over_64_kib(self, transfer: str) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            status, _ = await send(
                f"{idp.url}/consent",
                {"content-type": FORM, "cookie": await session_cookie(idp)},
                sized("decision=approve&return_to=%2Fauthorize&pad=", LIMIT + 1),
                transfer,
            )
            assert status == 413

    @pytest.mark.parametrize("transfer", ["length", "chunked"])
    async def test_answers_413_to_an_admin_json_body_over_64_kib(self, transfer: str) -> None:
        async with running_idp() as idp:
            status, _ = await send(
                f"{idp.url}/__admin/session",
                {**admin_headers(idp), "content-type": "application/json"},
                sized(f'{{"username":"{USERNAME}","pad":"', LIMIT - 1) + '"}',
                transfer,
            )
            assert status == 413

    async def test_signs_in_with_a_form_of_exactly_64_kib(self) -> None:
        async with running_idp() as idp:
            token = form_token_of((await fetch(f"{idp.url}/login")).text)
            reply = await fetch(
                f"{idp.url}/login",
                method="POST",
                headers={"content-type": FORM},
                body=sized(
                    f"return_to=%2F&form_token={token}&username={quote(USERNAME, safe='')}"
                    f"&password={PASSWORD}&pad=",
                    LIMIT,
                ),
            )
            assert reply.status == 303

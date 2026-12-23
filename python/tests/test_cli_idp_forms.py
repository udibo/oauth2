"""The ``idp dev`` server: form tokens, consent decisions and the Host check beyond loopback."""

from __future__ import annotations

import socket
import time

import pytest

from tests._idp import (
    FORM,
    PASSWORD,
    USERNAME,
    Browser,
    Reply,
    authorize_url,
    config_with,
    fetch,
    form_token_of,
    path_of,
    post_form,
    raw_exchange,
    resolve,
    running_idp,
    sign_in,
)
from udibo.oauth2.cli._idp import _server
from udibo.oauth2.cli._idp._server import DevIdentityProvider
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge


def later(monkeypatch: pytest.MonkeyPatch, seconds: int) -> None:
    shifted = int(time.time()) + seconds
    monkeypatch.setattr(_server, "_now_seconds", lambda: shifted)


async def consent_html(browser: Browser, idp: DevIdentityProvider, begin: str) -> str:
    signed_in = await sign_in(browser, idp, begin)
    return (await browser.fetch(resolve(idp, signed_in.location))).text


async def decide(browser: Browser, idp: DevIdentityProvider, **fields: str) -> Reply:
    return await browser.post_form(f"{idp.url}/consent", {"decision": "approve", **fields})


def new_begin(idp: DevIdentityProvider, **overrides: str) -> str:
    return authorize_url(idp, s256_challenge(generate_code_verifier()), **overrides)


class TestFormTokens:
    async def test_refuses_a_sign_in_post_without_a_form_token_the_server_issued(self) -> None:
        async with running_idp() as idp:
            for token in (None, "forged"):
                form = {"return_to": "/", "as": USERNAME}
                if token is not None:
                    form["form_token"] = token
                reply = await post_form(f"{idp.url}/login", form)
                assert reply.status == 403
                assert reply.headers.getall("set-cookie", []) == []
                assert "This sign-in form expired" in reply.text

    async def test_accepts_a_sign_in_form_token_once(self) -> None:
        async with running_idp() as idp:
            token = form_token_of((await fetch(f"{idp.url}/login")).text)
            form = {
                "return_to": "/",
                "form_token": token,
                "username": USERNAME,
                "password": PASSWORD,
            }
            assert (await post_form(f"{idp.url}/login", form)).status == 303
            assert (await post_form(f"{idp.url}/login", form)).status == 403

    async def test_expires_a_sign_in_form_token_after_ten_minutes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async with running_idp() as idp:
            token = form_token_of((await fetch(f"{idp.url}/login")).text)
            later(monkeypatch, 601)
            reply = await post_form(
                f"{idp.url}/login",
                {
                    "return_to": "/",
                    "form_token": token,
                    "username": USERNAME,
                    "password": PASSWORD,
                },
            )
            assert reply.status == 403

    async def test_turns_one_click_sign_in_off_when_bound_beyond_loopback(self) -> None:
        async with running_idp(
            config=config_with(hostname="0.0.0.0"),
            allow_remote_access=True,
        ) as idp:
            base = f"http://127.0.0.1:{idp.port}"
            page = (await fetch(f"{base}/login")).text
            assert 'name="as"' not in page
            reply = await post_form(
                f"{base}/login",
                {"return_to": "/", "form_token": form_token_of(page), "as": USERNAME},
            )
            assert reply.status == 401
            assert reply.headers.getall("set-cookie", []) == []
            assert "One-click sign-in is off" in reply.text

    async def test_refuses_a_consent_post_without_this_users_consent_token(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            begin = new_begin(idp)
            browser = Browser()
            await consent_html(browser, idp, begin)
            others_token = form_token_of(await consent_html(Browser(), idp, begin))
            for token in (None, "forged", others_token):
                fields = {"return_to": path_of(begin)}
                if token is not None:
                    fields["form_token"] = token
                reply = await decide(browser, idp, **fields)
                assert reply.status == 403, token
                assert reply.headers.getall("set-cookie", []) == []

    async def test_refuses_a_consent_token_presented_for_another_request(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            token = form_token_of(await consent_html(browser, idp, new_begin(idp)))
            other = new_begin(idp, scope="openid offline_access")
            reply = await decide(browser, idp, return_to=path_of(other), form_token=token)
            assert reply.status == 403

    async def test_applies_a_consent_decision_only_to_its_own_request(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            begin = new_begin(idp)
            token = form_token_of(await consent_html(browser, idp, begin))
            decision = await decide(browser, idp, return_to=path_of(begin), form_token=token)
            assert decision.status == 303
            shown = await browser.fetch(new_begin(idp, state="other-state"))
            assert shown.status == 200
            assert 'id="consent-form"' in shown.text

    async def test_expires_a_consent_decision_after_two_minutes(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            browser = Browser()
            begin = new_begin(idp)
            token = form_token_of(await consent_html(browser, idp, begin))
            await decide(browser, idp, return_to=path_of(begin), form_token=token)
            later(monkeypatch, 121)
            shown = await browser.fetch(begin)
            assert shown.status == 200
            assert 'id="consent-form"' in shown.text

    async def test_treats_a_malformed_session_cookie_as_no_session(self) -> None:
        async with running_idp() as idp:
            reply = await fetch(new_begin(idp), headers={"cookie": "dev_idp_session=%"})
            assert reply.status == 200
            assert 'id="sign-in-form"' in reply.text


def _lan_address() -> str | None:
    """The address the host would route from; a UDP connect sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            address = str(probe.getsockname()[0])
    except OSError:
        return None
    return None if address.startswith("127.") or address == "0.0.0.0" else address


LAN_ADDRESS = _lan_address()


class TestHostCheckBeyondLoopback:
    @pytest.mark.skipif(LAN_ADDRESS is None, reason="no non-loopback IPv4 address")
    async def test_answers_only_its_bound_address_and_issuer(self) -> None:
        assert LAN_ADDRESS is not None
        async with running_idp(
            config=config_with(hostname=LAN_ADDRESS, issuer="http://idp.test:9000"),
            allow_remote_access=True,
        ) as idp:
            for host, status in (
                (f"{LAN_ADDRESS}:{idp.port}", "200 OK"),
                ("idp.test:9000", "200 OK"),
                (f"evil.example:{idp.port}", "421 Misdirected Request"),
                (f"localhost:{idp.port}", "421 Misdirected Request"),
            ):
                raw = await raw_exchange(
                    LAN_ADDRESS,
                    idp.port,
                    f"GET /jwks HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n",
                )
                assert raw.split("\r\n")[0] == f"HTTP/1.1 {status}", host

    async def test_refuses_a_consent_post_without_a_session_cookie(self) -> None:
        async with running_idp(config=config_with(consent="prompt")) as idp:
            reply = await fetch(
                f"{idp.url}/consent",
                method="POST",
                headers={"content-type": FORM},
                body="return_to=%2Fauthorize%3Fclient_id%3Ddev-client&decision=approve&form_token=",
            )
            assert reply.status == 303
            assert reply.location == "/login"
            assert reply.headers.getall("set-cookie", []) == []

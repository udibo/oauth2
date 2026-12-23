"""Helpers for the ``idp dev`` server tests: a running provider and a cookie-keeping browser."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
from collections.abc import AsyncGenerator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

import aiohttp
from multidict import CIMultiDictProxy
from yarl import URL

from udibo.oauth2._crypto.jose import SigningKey, generate_signing_key
from udibo.oauth2.cli._idp._config import (
    AccessTokenFormat,
    DevIdpClientConfig,
    DevIdpConfig,
    default_dev_idp_config,
)
from udibo.oauth2.cli._idp._server import (
    ADMIN_TOKEN_HEADER,
    DevIdentityProvider,
    start_dev_identity_provider,
)

REDIRECT_URI = "http://localhost:3000/callback"
USERNAME = "alice@example.com"
PASSWORD = "password"
FORM = "application/x-www-form-urlencoded"


def config_with(**overrides: Any) -> DevIdpConfig:
    """The demo config bound to a free loopback port, with ``overrides`` applied."""
    return dataclasses.replace(
        default_dev_idp_config(), **{"hostname": "127.0.0.1", "port": 0, **overrides}
    )


@asynccontextmanager
async def running_idp(
    *,
    config: DevIdpConfig | None = None,
    signing_keys: Sequence[SigningKey] | None = None,
    allow_remote_access: bool = False,
    admin_token: str | None = None,
) -> AsyncGenerator[DevIdentityProvider]:
    idp = await start_dev_identity_provider(
        config=config or config_with(),
        signing_keys=signing_keys or [generate_signing_key()],
        allow_remote_access=allow_remote_access,
        admin_token=admin_token,
    )
    try:
        yield idp
    finally:
        await idp.shutdown()


@dataclass(frozen=True, slots=True)
class Reply:
    status: int
    headers: CIMultiDictProxy[str]
    body: bytes

    @property
    def text(self) -> str:
        return self.body.decode()

    def json(self) -> Any:
        return json.loads(self.body)

    @property
    def location(self) -> str:
        return self.headers["location"]


async def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: str | bytes | None = None,
) -> Reply:
    """Send one request without following redirects or keeping cookies."""
    async with (
        aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session,
        session.request(
            method,
            URL(url, encoded=True),
            headers=dict(headers or {}),
            data=body,
            allow_redirects=False,
            skip_auto_headers=("content-type",),
        ) as response,
    ):
        return Reply(response.status, response.headers, await response.read())


async def post_form(
    url: str, form: Mapping[str, str] | Sequence[tuple[str, str]], **headers: str
) -> Reply:
    return await fetch(
        url, method="POST", headers={"content-type": FORM, **headers}, body=urlencode(form)
    )


def admin_headers(idp: DevIdentityProvider) -> dict[str, str]:
    return {ADMIN_TOKEN_HEADER: idp.admin_token}


async def admin(idp: DevIdentityProvider, path: str, body: object | None = None) -> Reply:
    if body is None:
        return await fetch(f"{idp.url}{path}", headers=admin_headers(idp))
    return await fetch(
        f"{idp.url}{path}",
        method="POST",
        headers={**admin_headers(idp), "content-type": "application/json"},
        body=json.dumps(body),
    )


async def mint_tokens(idp: DevIdentityProvider, **body: object) -> dict[str, Any]:
    reply = await admin(idp, "/__admin/tokens", {"username": USERNAME, **body})
    assert reply.status == 200, reply.text
    return cast("dict[str, Any]", reply.json())


async def raw_exchange(host: str, port: int, request: str) -> str:
    reader, writer = await asyncio.open_connection(host, port)
    writer.write(request.encode())
    await writer.drain()
    data = await reader.read()
    writer.close()
    await writer.wait_closed()
    return data.decode()


@dataclass
class Browser:
    """Keeps cookies by name, as a browser would for one origin."""

    cookies: dict[str, str] = field(default_factory=lambda: {})

    async def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
    ) -> Reply:
        sent = dict(headers or {})
        if self.cookies:
            sent["cookie"] = "; ".join(f"{name}={value}" for name, value in self.cookies.items())
        reply = await fetch(url, method=method, headers=sent, body=body)
        for entry in reply.headers.getall("set-cookie", []):
            pair = entry.split(";", 1)[0]
            name, _, value = pair.partition("=")
            if value.strip():
                self.cookies[name.strip()] = value.strip()
            else:
                self.cookies.pop(name.strip(), None)
        return reply

    async def post_form(
        self, url: str, form: Mapping[str, str] | Sequence[tuple[str, str]], **headers: str
    ) -> Reply:
        return await self.fetch(
            url, method="POST", headers={"content-type": FORM, **headers}, body=urlencode(form)
        )


def authorize_url(idp: DevIdentityProvider, challenge: str, **overrides: str | None) -> str:
    params: dict[str, str | None] = {
        "response_type": "code",
        "client_id": "dev-client",
        "redirect_uri": REDIRECT_URI,
        "scope": "openid profile email",
        "state": "test-state",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        **overrides,
    }
    query = urlencode({name: value for name, value in params.items() if value is not None})
    return f"{idp.url}/authorize?{query}"


def path_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.path}?{parts.query}" if parts.query else parts.path


def resolve(idp: DevIdentityProvider, location: str) -> str:
    return urljoin(f"{idp.url}/", location)


def form_token_of(html: str) -> str:
    match = re.search(r'name="form_token" value="([^"]+)"', html)
    assert match, "the page has no form_token"
    return match.group(1)


async def sign_in(
    browser: Browser,
    idp: DevIdentityProvider,
    return_to: str,
    credentials: Mapping[str, str] | None = None,
) -> Reply:
    path = return_to if return_to.startswith("/") else path_of(return_to)
    page = await browser.fetch(f"{idp.url}/login?{urlencode({'return_to': path})}")
    return await browser.post_form(
        f"{idp.url}/login",
        {
            "return_to": path,
            "form_token": form_token_of(page.text),
            **(credentials or {"username": USERNAME, "password": PASSWORD}),
        },
    )


async def exchange_code(idp: DevIdentityProvider, code: str, verifier: str) -> dict[str, Any]:
    reply = await post_form(
        f"{idp.url}/token",
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": "dev-client",
            "client_secret": "dev-secret",
            "code_verifier": verifier,
        },
    )
    assert reply.status == 200, reply.text
    return cast("dict[str, Any]", reply.json())


async def first_jwk(idp: DevIdentityProvider) -> dict[str, Any]:
    reply = await fetch(f"{idp.url}/jwks")
    assert reply.status == 200
    return cast("dict[str, Any]", reply.json()["keys"][0])


def query_of(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))


POST_LOGOUT_URI = "http://localhost:3000/signed-out"
OTHER_POST_LOGOUT_URI = "http://localhost:4100/bye"


def end_session_clients(
    *, spa_format: AccessTokenFormat = "opaque"
) -> tuple[DevIdpClientConfig, ...]:
    return (
        DevIdpClientConfig(
            id="spa",
            redirect_uris=(REDIRECT_URI,),
            post_logout_redirect_uris=(POST_LOGOUT_URI,),
            grants=("authorization_code", "refresh_token"),
            access_token_format=spa_format,
        ),
        DevIdpClientConfig(
            id="other",
            redirect_uris=("http://localhost:4100/callback",),
            post_logout_redirect_uris=(OTHER_POST_LOGOUT_URI,),
            grants=("authorization_code",),
        ),
    )

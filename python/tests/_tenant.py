"""Helpers for the fake tenant tests: requests sent in process, and the sign-in flow."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.http import Request, Response
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.testing import FakeTenant, FakeTenantSignIn

APP_ID, APP_SECRET = "app", "app-secret"
REDIRECT = "http://app.localhost/auth/callback"
ORGANIZATIONS_READ = "identity:organizations:read"
ORGANIZATIONS_WRITE = "identity:organizations:write"


def json_of(response: Response) -> Any:
    return json.loads(response.body)


def jwt_claims(token: str) -> Any:
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def query_of(url: str) -> dict[str, str]:
    return dict(parse_qsl(urlsplit(url).query))


async def call(
    tenant: FakeTenant,
    method: str,
    path: str,
    *,
    token: str | None = None,
    basic: tuple[str, str] | None = None,
    form: dict[str, str] | None = None,
    body: object = None,
    raw: str | None = None,
    headers: tuple[tuple[str, str], ...] = (),
) -> Response:
    """Send one request to the tenant in process."""
    sent: list[tuple[str, str]] = list(headers)
    content = b""
    if token is not None:
        sent.append(("authorization", f"Bearer {token}"))
    if basic is not None:
        sent.append(("authorization", encode_basic_auth(*basic)))
    if form is not None:
        sent.append(("content-type", "application/x-www-form-urlencoded"))
        content = urlencode(form).encode()
    elif raw is not None:
        sent.append(("content-type", "application/json"))
        content = raw.encode()
    elif body is not None:
        sent.append(("content-type", "application/json"))
        content = json.dumps(body).encode()
    return await tenant.handle(
        Request(method=method, url=f"{tenant.issuer}{path}", headers=tuple(sent), body=content)
    )


def authorize_path(**params: str) -> str:
    query = {
        "response_type": "code",
        "client_id": APP_ID,
        "redirect_uri": REDIRECT,
        "state": "s",
        "code_challenge": s256_challenge(generate_code_verifier()),
        "code_challenge_method": "S256",
        **params,
    }
    return f"/api/oauth2/authorize?{urlencode(query)}"


@dataclass
class Browser:
    """One browser: it keeps the tenant's login session cookie between sign-ins."""

    tenant: FakeTenant
    client_id: str = APP_ID
    client_secret: str | None = APP_SECRET
    redirect_uri: str = REDIRECT
    cookie: str | None = None
    cookies_set: list[str] = field(default_factory=list[str])

    async def authorize(self, **params: str) -> Response:
        headers = (("cookie", self.cookie),) if self.cookie else ()
        response = await call(
            self.tenant,
            "GET",
            authorize_path(client_id=self.client_id, redirect_uri=self.redirect_uri, **params),
            headers=headers,
        )
        for set_cookie in response.header_values("set-cookie"):
            self.cookies_set.append(set_cookie)
            self.cookie = set_cookie.split(";", 1)[0]
        return response

    async def sign_in(
        self,
        user_id: str | None = None,
        organization_id: str | None = None,
        *,
        sign_in: FakeTenantSignIn | None = None,
        scope: str = "openid profile email offline_access",
    ) -> Any:
        if user_id is not None:
            self.tenant.sign_in_as(
                user_id, sign_in or FakeTenantSignIn(organization_id=organization_id)
            )
        verifier = generate_code_verifier()
        response = await self.authorize(
            scope=scope,
            state="state-1",
            code_challenge=s256_challenge(verifier),
        )
        code = query_of(response.header("location") or "").get("code")
        assert code, f"authorize answered {response.status} without a code"
        return await self.token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "code_verifier": verifier,
            }
        )

    async def token(self, form: dict[str, str]) -> Any:
        response = await self.token_response(form)
        assert response.status == 200, response.body
        return json_of(response)

    async def token_response(self, form: dict[str, str]) -> Response:
        if self.client_secret is None:
            return await call(
                self.tenant, "POST", "/api/oauth2/token", form={**form, "client_id": self.client_id}
            )
        return await call(
            self.tenant,
            "POST",
            "/api/oauth2/token",
            basic=(self.client_id, self.client_secret),
            form=form,
        )


async def introspect(tenant: FakeTenant, access_token: str) -> Any:
    response = await call(
        tenant,
        "POST",
        "/api/oauth2/introspect",
        basic=(APP_ID, APP_SECRET),
        form={"token": access_token},
    )
    return json_of(response)


async def machine_token(
    tenant: FakeTenant, scope: str, client: tuple[str, str] = ("reporter", "reporter-secret")
) -> Response:
    return await call(
        tenant,
        "POST",
        "/api/oauth2/token",
        basic=client,
        form={"grant_type": "client_credentials", "scope": scope},
    )

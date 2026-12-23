"""The ``idp dev`` server: JWT access tokens per client audience."""

from __future__ import annotations

import base64
import json
import re
from typing import Any, cast

from tests._idp import (
    REDIRECT_URI,
    Browser,
    authorize_url,
    config_with,
    fetch,
    mint_tokens,
    post_form,
    query_of,
    resolve,
    running_idp,
    sign_in,
)
from udibo.oauth2.cli._idp._config import DevIdpClientConfig, DevIdpConfig, default_dev_idp_config
from udibo.oauth2.cli._idp._server import DevIdentityProvider
from udibo.oauth2.models import Client, User
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.server import JwksTokenReader, JwtAccessTokenClaims
from udibo.oauth2.transport import AiohttpTransport

API_AUDIENCE = "https://api.example.com"
OTHER_AUDIENCE = "https://other-api.example.com"
LIFETIME = 120


def jwt_config(**overrides: Any) -> DevIdpConfig:
    return config_with(
        access_token_lifetime=LIFETIME,
        clients=(
            *default_dev_idp_config().clients,
            DevIdpClientConfig(
                id="api-client",
                secret="api-secret",
                redirect_uris=(REDIRECT_URI,),
                grants=("authorization_code", "refresh_token", "client_credentials"),
                access_token_format="jwt",
                audience=API_AUDIENCE,
            ),
            DevIdpClientConfig(
                id="other-api-client",
                secret="other-secret",
                redirect_uris=(),
                grants=("client_credentials",),
                access_token_format="jwt",
                audience=OTHER_AUDIENCE,
            ),
            DevIdpClientConfig(
                id="default-audience-client",
                secret="default-secret",
                redirect_uris=(),
                grants=("client_credentials",),
                access_token_format="jwt",
            ),
        ),
        **overrides,
    )


def _client_of(claims: JwtAccessTokenClaims) -> Client:
    return Client(id=str(claims.get("client_id")))


def _user_of(claims: JwtAccessTokenClaims) -> User | None:
    sub = claims.get("sub")
    return User(id=sub) if sub and sub != claims.get("client_id") else None


async def read(
    idp: DevIdentityProvider, audience: str, token: str, *, jwks_uri: str | None = None
) -> tuple[str, str | None] | None:
    """The (client id, user id) a reader for ``audience`` accepts ``token`` as, or None."""
    async with JwksTokenReader[Client, User](
        issuer=idp.issuer,
        audience=audience,
        get_client=_client_of,
        get_user=_user_of,
        jwks_uri=jwks_uri,
        # The provider listens on loopback, which the default transport refuses.
        transport=AiohttpTransport(allow_private_network=True),
    ) as reader:
        accepted = await reader.get_token(token)
    if accepted is None:
        return None
    return accepted.client.id, accepted.user.id if accepted.user else None


async def token_request(idp: DevIdentityProvider, form: dict[str, str]) -> dict[str, Any]:
    reply = await post_form(f"{idp.url}/token", form)
    assert reply.status == 200, reply.text
    return cast("dict[str, Any]", reply.json())


async def client_credentials(idp: DevIdentityProvider, client_id: str, secret: str) -> str:
    tokens = await token_request(
        idp,
        {"grant_type": "client_credentials", "client_id": client_id, "client_secret": secret},
    )
    return cast("str", tokens["access_token"])


async def authorization_code(idp: DevIdentityProvider) -> dict[str, Any]:
    browser = Browser()
    verifier = generate_code_verifier()
    begin = authorize_url(
        idp, s256_challenge(verifier), client_id="api-client", scope="openid offline_access"
    )
    signed_in = await sign_in(browser, idp, begin)
    assert signed_in.status == 303
    authorized = await browser.fetch(resolve(idp, signed_in.location))
    assert authorized.status == 302
    return await token_request(
        idp,
        {
            "grant_type": "authorization_code",
            "code": query_of(authorized.location)["code"],
            "redirect_uri": REDIRECT_URI,
            "client_id": "api-client",
            "client_secret": "api-secret",
            "code_verifier": verifier,
        },
    )


async def introspect(idp: DevIdentityProvider, token: str) -> dict[str, Any]:
    reply = await post_form(
        f"{idp.url}/introspect",
        {"token": token, "client_id": "api-client", "client_secret": "api-secret"},
    )
    assert reply.status == 200
    return cast("dict[str, Any]", reply.json())


def segment(token: str, index: int) -> dict[str, Any]:
    raw = token.split(".")[index]
    return cast("dict[str, Any]", json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))))


async def expect_jwt_for(
    idp: DevIdentityProvider, token: str, client_id: str, user_id: str | None = None
) -> None:
    assert await read(idp, API_AUDIENCE, token) == (client_id, user_id)
    assert await read(idp, OTHER_AUDIENCE, token) is None
    assert await read(idp, client_id, token) is None
    assert segment(token, 0)["typ"] == "at+jwt"
    claims = segment(token, 1)
    assert claims["iss"] == idp.issuer
    assert claims["aud"] == API_AUDIENCE
    assert claims["exp"] - claims["iat"] <= LIFETIME
    introspection = await introspect(idp, token)
    assert introspection["active"] is True
    assert introspection["client_id"] == client_id
    assert claims["exp"] <= introspection["exp"]


class TestJwtAccessTokens:
    async def test_issues_an_authorization_code_token_only_its_audience_accepts(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            tokens = await authorization_code(idp)
            await expect_jwt_for(idp, tokens["access_token"], "api-client", "user-alice")

    async def test_issues_a_refreshed_token_only_its_audience_accepts(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            first = await authorization_code(idp)
            refreshed = await token_request(
                idp,
                {
                    "grant_type": "refresh_token",
                    "refresh_token": first["refresh_token"],
                    "client_id": "api-client",
                    "client_secret": "api-secret",
                },
            )
            assert refreshed["access_token"] != first["access_token"]
            await expect_jwt_for(idp, refreshed["access_token"], "api-client", "user-alice")

    async def test_issues_a_client_credentials_token_only_its_audience_accepts(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            token = await client_credentials(idp, "api-client", "api-secret")
            await expect_jwt_for(idp, token, "api-client")
            assert segment(token, 1)["sub"] == "api-client"

    async def test_issues_an_admin_minted_token_only_its_audience_accepts(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            tokens = await mint_tokens(idp, clientId="api-client")
            await expect_jwt_for(idp, tokens["access_token"], "api-client", "user-alice")

    async def test_gives_each_client_its_own_audience(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            other = await client_credentials(idp, "other-api-client", "other-secret")
            assert await read(idp, API_AUDIENCE, other) is None
            assert await read(idp, OTHER_AUDIENCE, other) == ("other-api-client", None)

    async def test_defaults_the_audience_to_the_client_id(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            token = await client_credentials(idp, "default-audience-client", "default-secret")
            assert segment(token, 1)["aud"] == "default-audience-client"
            assert await read(idp, "default-audience-client", token) == (
                "default-audience-client",
                None,
            )

    async def test_refuses_a_token_signed_by_another_providers_key_at_the_same_issuer(
        self,
    ) -> None:
        issuer = "http://127.0.0.1:1"
        async with running_idp(config=jwt_config(issuer=issuer)) as other:
            forged = await client_credentials(other, "api-client", "api-secret")
        async with running_idp(config=jwt_config(issuer=issuer)) as idp:
            jwks_uri = f"{idp.url}/jwks"
            assert segment(forged, 1)["iss"] == issuer
            assert await read(idp, API_AUDIENCE, forged, jwks_uri=jwks_uri) is None
            genuine = await client_credentials(idp, "api-client", "api-secret")
            accepted = await read(idp, API_AUDIENCE, genuine, jwks_uri=jwks_uri)
            assert accepted is not None
            assert accepted[0] == "api-client"

    async def test_keeps_opaque_tokens_for_a_client_without_the_field(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            tokens = await mint_tokens(idp, clientId="dev-client")
            assert re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                tokens["access_token"],
            )
            assert await read(idp, "dev-client", tokens["access_token"]) is None
            introspection = await introspect(idp, tokens["access_token"])
            assert introspection["active"] is True
            assert introspection["client_id"] == "dev-client"
            machine = await client_credentials(idp, "dev-client", "dev-secret")
            assert len(machine.split(".")) == 1

    async def test_answers_userinfo_revocation_and_introspection_for_a_jwt(self) -> None:
        async with running_idp(config=jwt_config()) as idp:
            tokens = await mint_tokens(idp, clientId="api-client")
            userinfo = await fetch(
                f"{idp.url}/userinfo",
                headers={"authorization": f"Bearer {tokens['access_token']}"},
            )
            assert userinfo.status == 200
            assert userinfo.json()["sub"] == "user-alice"
            revoked = await post_form(
                f"{idp.url}/revoke",
                {
                    "token": tokens["access_token"],
                    "token_type_hint": "access_token",
                    "client_id": "api-client",
                    "client_secret": "api-secret",
                },
            )
            assert revoked.status == 200
            assert (await introspect(idp, tokens["access_token"]))["active"] is False

"""Ported from ``typescript/src/server/per-client-signing.test.ts``."""

from __future__ import annotations

import json
import re
import time
from typing import Any, cast

import pytest

from udibo.oauth2 import Client
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2.errors import ServerError
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.server import (
    DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    DEFAULT_MAX_ID_TOKEN_BYTES,
    StaticSigningKeyProvider,
    check_client_token_sizes,
    generate_signing_key,
    jwt_token_generator,
    sign_jwt,
    verify_jwt,
)
from udibo.oauth2.server.services import AccessTokenRequest

ISSUER = "https://auth.example.com"


def header_of(jwt: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(decode_base64url(jwt.split(".", maxsplit=1)[0])))


def es256_and_rs256() -> StaticSigningKeyProvider:
    return StaticSigningKeyProvider([generate_signing_key(), generate_signing_key("RS256")])


async def generate(provider: StaticSigningKeyProvider, client: Client) -> str:
    generator = jwt_token_generator(signing_keys=provider, issuer=ISSUER)
    return str(await generator.generate_access_token(AccessTokenRequest(client=client)))


class TestPerClientJwtAccessTokenAlgorithm:
    async def test_signs_with_the_client_algorithm_and_others_with_the_default(self) -> None:
        provider = es256_and_rs256()
        rs256 = await generate(
            provider, Client(id="rs256-client", access_token_signed_response_alg="RS256")
        )
        fallback = await generate(provider, Client(id="plain-client"))
        assert header_of(rs256)["alg"] == "RS256"
        assert header_of(rs256)["typ"] == "at+jwt"
        assert header_of(fallback)["alg"] == "ES256"
        assert header_of(fallback)["typ"] == "at+jwt"
        jwks = await provider.get_public_jwks()
        rsa_jwk = next(jwk for jwk in jwks["keys"] if jwk["kty"] == "RSA")
        claims = verify_jwt(rs256, rsa_jwk)
        assert claims is not None
        assert claims["client_id"] == "rs256-client"

    async def test_signs_ml_dsa_65_access_tokens_for_a_client_that_asks(self) -> None:
        provider = StaticSigningKeyProvider(
            [generate_signing_key(), generate_signing_key("ML-DSA-65")]
        )
        token = await generate(
            provider, Client(id="pq-api", access_token_signed_response_alg="ML-DSA-65")
        )
        assert header_of(token)["alg"] == "ML-DSA-65"

    async def test_refuses_to_sign_for_a_client_whose_algorithm_has_no_key(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        with pytest.raises(ServerError) as raised:
            await generate(
                provider, Client(id="rs256-client", access_token_signed_response_alg="RS256")
            )
        assert raised.value.message == (
            "client rs256-client requests RS256 access tokens, but no current RS256 "
            "signing key is configured"
        )

    async def test_refuses_a_provider_that_returns_a_key_of_another_algorithm(self) -> None:
        es256 = generate_signing_key()

        class Lying:
            signing_algorithms = ("ES256", "RS256")

            async def get_signing_key(self, alg: Any = None, /) -> Any:
                return es256

            async def get_public_jwks(self) -> Any:
                return {"keys": [es256.public_jwk]}

        generator = jwt_token_generator(signing_keys=Lying(), issuer=ISSUER)
        with pytest.raises(ServerError, match="returned a ES256 key for RS256"):
            await generator.generate_access_token(
                AccessTokenRequest(client=Client(id="c", access_token_signed_response_alg="RS256"))
            )


class TestPerClientAccessTokenFormat:
    async def test_issues_opaque_tokens_to_an_opaque_client_and_jwts_otherwise(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        opaque_client = Client(id="opaque-client", access_token_format=AccessTokenFormat.OPAQUE)
        opaque = await generate(provider, opaque_client)
        jwt = await generate(
            provider, Client(id="jwt-client", access_token_format=AccessTokenFormat.JWT)
        )
        unset = await generate(provider, Client(id="unset-client"))
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", opaque)
        assert len(jwt.split(".")) == 3
        assert len(unset.split(".")) == 3
        assert await generate(provider, opaque_client) != opaque


class TestCheckClientTokenSizes:
    async def test_reports_the_expected_size_of_each_token(self) -> None:
        provider = es256_and_rs256()
        client = Client(id="client-1", id_token_signed_response_alg="RS256")
        sizes = await check_client_token_sizes(
            client,
            signing_keys=provider,
            issuer=ISSUER,
            id_token_claims={"email": "user@example.com"},
        )
        scoped = await check_client_token_sizes(
            client,
            signing_keys=provider,
            issuer=ISSUER,
            id_token_claims={"email": "user@example.com"},
            scope="orders:read orders:write",
        )
        assert sizes.id_token is not None
        assert sizes.access_token is not None
        assert scoped.access_token is not None
        assert sizes.id_token.alg == "RS256"
        assert sizes.access_token.alg == "ES256"
        assert 400 < sizes.id_token.bytes < DEFAULT_MAX_ID_TOKEN_BYTES
        assert sizes.access_token.bytes < DEFAULT_MAX_ACCESS_TOKEN_BYTES
        assert scoped.access_token.bytes > sizes.access_token.bytes + len(
            "orders:read orders:write"
        )

    async def test_estimates_an_id_token_at_or_a_little_above_the_issued_size(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        claims = {"name": "Test User", "email": "user@example.com"}
        sizes = await check_client_token_sizes(
            Client(id="client-1"), signing_keys=provider, issuer=ISSUER, id_token_claims=claims
        )
        now = int(time.time())
        issued = sign_jwt(
            await provider.get_signing_key(),
            {
                **claims,
                "sub": "user-1",
                "iss": ISSUER,
                "aud": "client-1",
                "iat": now,
                "exp": now + 3600,
            },
        )
        assert sizes.id_token is not None
        assert sizes.id_token.bytes >= len(issued)
        assert sizes.id_token.bytes - len(issued) < 200

    async def test_accepts_a_token_at_its_budget_and_refuses_it_one_byte_under(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        client = Client(id="client-1")
        sizes = await check_client_token_sizes(client, signing_keys=provider, issuer=ISSUER)
        assert sizes.id_token is not None
        assert sizes.access_token is not None
        again = await check_client_token_sizes(
            client,
            signing_keys=provider,
            issuer=ISSUER,
            max_id_token_bytes=sizes.id_token.bytes,
            max_access_token_bytes=sizes.access_token.bytes,
        )
        assert again == sizes
        with pytest.raises(ValueError, match="ID token for client client-1") as raised:
            await check_client_token_sizes(
                client,
                signing_keys=provider,
                issuer=ISSUER,
                max_id_token_bytes=sizes.id_token.bytes - 1,
            )
        assert str(raised.value) == (
            f"the ES256 ID token for client client-1 would be about {sizes.id_token.bytes} "
            f"bytes, over the {sizes.id_token.bytes - 1}-byte max_id_token_bytes budget"
        )

    async def test_skips_the_id_token_for_a_client_that_never_receives_one(self) -> None:
        sizes = await check_client_token_sizes(
            Client(id="machine"),
            signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
            issuer=ISSUER,
            id_token=False,
            max_id_token_bytes=1,
        )
        assert sizes.id_token is None
        assert sizes.access_token is not None
        assert sizes.access_token.alg == "ES256"

    async def test_leaves_out_the_access_token_for_an_opaque_client(self) -> None:
        sizes = await check_client_token_sizes(
            Client(id="client-1", access_token_format=AccessTokenFormat.OPAQUE),
            signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
            issuer=ISSUER,
        )
        assert sizes.access_token is None

    async def test_refuses_id_token_claims_past_the_budget_naming_the_size(self) -> None:
        with pytest.raises(
            ValueError,
            match=r"^the ES256 ID token for client client-1 would be about \d+ bytes, over the "
            r"3900-byte max_id_token_bytes budget$",
        ):
            await check_client_token_sizes(
                Client(id="client-1"),
                signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
                issuer=ISSUER,
                id_token_claims={"profile": "x" * 3000},
            )

    async def test_refuses_an_access_token_over_a_smaller_budget(self) -> None:
        with pytest.raises(
            ValueError,
            match=r"^the ES256 access token for client client-1 would be about \d+ bytes, over "
            r"the 100-byte max_access_token_bytes budget$",
        ):
            await check_client_token_sizes(
                Client(id="client-1"),
                signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
                issuer=ISSUER,
                max_access_token_bytes=100,
            )

    async def test_refuses_ml_dsa_65_id_tokens_and_accepts_ml_dsa_44(self) -> None:
        provider = StaticSigningKeyProvider(
            [
                generate_signing_key(),
                generate_signing_key("ML-DSA-44"),
                generate_signing_key("ML-DSA-65"),
            ]
        )
        with pytest.raises(
            ValueError, match=r"^the ML-DSA-65 ID token for client pq-65 would be about \d+ bytes"
        ):
            await check_client_token_sizes(
                Client(id="pq-65", id_token_signed_response_alg="ML-DSA-65"),
                signing_keys=provider,
                issuer=ISSUER,
            )
        sizes = await check_client_token_sizes(
            Client(
                id="pq-44",
                id_token_signed_response_alg="ML-DSA-44",
                access_token_signed_response_alg="ML-DSA-65",
            ),
            signing_keys=provider,
            issuer=ISSUER,
        )
        assert sizes.id_token is not None
        assert sizes.access_token is not None
        assert sizes.id_token.alg == "ML-DSA-44"
        assert sizes.access_token.alg == "ML-DSA-65"

    async def test_refuses_a_client_whose_algorithm_has_no_current_key(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        with pytest.raises(
            ServerError, match="client client-1 requests RS256 ID tokens, but no current RS256"
        ):
            await check_client_token_sizes(
                Client(id="client-1", id_token_signed_response_alg="RS256"),
                signing_keys=provider,
                issuer=ISSUER,
            )
        with pytest.raises(
            ServerError, match="client client-1 requests RS256 access tokens, but no current RS256"
        ):
            await check_client_token_sizes(
                Client(id="client-1", access_token_signed_response_alg="RS256"),
                signing_keys=provider,
                issuer=ISSUER,
            )

    @pytest.mark.parametrize("option", ["max_id_token_bytes", "max_access_token_bytes"])
    async def test_refuses_a_budget_that_is_not_a_positive_number(self, option: str) -> None:
        with pytest.raises(ValueError, match=option):
            await check_client_token_sizes(
                Client(id="client-1"),
                signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
                issuer=ISSUER,
                **cast("Any", {option: 0}),
            )

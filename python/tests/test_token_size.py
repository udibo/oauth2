"""Ported from ``typescript/src/server/token-size.test.ts``: the JWT access token budget.

The ID token budget cases arrive with the authorization server's ID tokens.
"""

from __future__ import annotations

import math
from typing import Any

import pytest

from udibo.oauth2 import Client, Scope, User
from udibo.oauth2.errors import ServerError
from udibo.oauth2.server import (
    DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    DEFAULT_MAX_ID_TOKEN_BYTES,
    SigningKey,
    StaticSigningKeyProvider,
    generate_signing_key,
    jwt_token_generator,
)
from udibo.oauth2.server.services import AccessTokenRequest


def test_defaults_to_3900_bytes_for_id_tokens_and_7900_for_access_tokens() -> None:
    assert DEFAULT_MAX_ID_TOKEN_BYTES == 3900
    assert DEFAULT_MAX_ACCESS_TOKEN_BYTES == 7900


async def issue(key: SigningKey, *, claims: dict[str, object] | None = None, **options: Any) -> str:
    def user_claims(*_args: object) -> dict[str, object]:
        return claims or {}

    generator = jwt_token_generator(
        signing_keys=StaticSigningKeyProvider([key]),
        issuer="https://auth.example.com",
        audience="https://api.example.com",
        user_claims=user_claims,
        **options,
    )
    token = await generator.generate_access_token(
        AccessTokenRequest(
            client=Client(id="client-1"), user=User(id="user-1"), scope=Scope("read")
        )
    )
    return str(token)


class TestJwtAccessTokenSizeBudget:
    async def test_refuses_an_access_token_over_its_budget_and_issues_one_at_it(self) -> None:
        key = generate_signing_key()
        claims: dict[str, object] = {"tenant": "acme"}
        length = len(await issue(key, claims=claims))
        assert len(await issue(key, claims=claims, max_token_bytes=length)) == length
        with pytest.raises(ServerError) as raised:
            await issue(key, claims=claims, max_token_bytes=length - 1)
        assert raised.value.message == (
            f"the ES256 access token for client client-1 is {length} bytes, over the "
            f"{length - 1}-byte max_token_bytes budget: release fewer claims, sign with a "
            "smaller algorithm, or raise max_token_bytes if every resource server accepts "
            "larger headers"
        )

    async def test_an_infinite_budget_turns_the_check_off(self) -> None:
        token = await issue(
            generate_signing_key(), claims={"blob": "x" * 9000}, max_token_bytes=math.inf
        )
        assert len(token) > DEFAULT_MAX_ACCESS_TOKEN_BYTES

    async def test_issues_an_ml_dsa_87_access_token_under_the_default_budget(self) -> None:
        token = await issue(generate_signing_key("ML-DSA-87"))
        assert len(token) <= DEFAULT_MAX_ACCESS_TOKEN_BYTES

    def test_refuses_a_budget_that_is_not_a_positive_number(self) -> None:
        with pytest.raises(ValueError, match="max_token_bytes must be a positive number of bytes"):
            jwt_token_generator(
                signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
                issuer="https://auth.example.com",
                max_token_bytes=0,
            )

"""Ported from ``typescript/src/server/token-size.test.ts``: the ID token and JWT access token budgets."""

from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass
from typing import Any

import pytest

from udibo.oauth2 import Client, Scope, User
from udibo.oauth2.errors import ServerError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    DEFAULT_MAX_ID_TOKEN_BYTES,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    RefreshTokenGrant,
    SigningKey,
    StaticSigningKeyProvider,
    generate_signing_key,
    jwt_token_generator,
)
from udibo.oauth2.server.services import AccessTokenRequest

from ._server_fixtures import (
    ISSUER,
    basic_auth_header,
    body_of,
    create_test_services,
    returning,
    token_request,
)

TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(
    id="client-1",
    grants=("authorization_code", "refresh_token"),
    redirect_uris=("https://example.com/callback",),
)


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


@dataclass
class IdTokenServer:
    server: AuthorizationServer[Client, User]
    grant: AuthorizationCodeGrant[Client, User]
    services: Any
    claims: dict[str, object]

    async def exchange(self) -> Response:
        code = await self.grant.generate_authorization_code(
            self.services.services(),
            client=TEST_CLIENT,
            user=TEST_USER,
            scope=Scope("openid"),
            redirect_uri="https://example.com/callback",
        )
        return await self.server.handle_token_request(
            token_request(
                {
                    "grant_type": "authorization_code",
                    "code": code.code.expose(),
                    "redirect_uri": "https://example.com/callback",
                },
                basic_auth_header(TEST_CLIENT.id, "secret"),
            )
        )

    async def refresh(self, refresh_token: str) -> Response:
        return await self.server.handle_token_request(
            token_request(
                {"grant_type": "refresh_token", "refresh_token": refresh_token},
                basic_auth_header(TEST_CLIENT.id, "secret"),
            )
        )


async def create_id_token_server(
    key: SigningKey, claims: dict[str, object] | None = None, **options: Any
) -> IdTokenServer:
    services = create_test_services()
    await services.user_service.add(TEST_USER, "password")
    await services.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
    grant: AuthorizationCodeGrant[Client, User] = AuthorizationCodeGrant(
        allow_refresh_token=True, require_pkce=False, clock=services.clock
    )
    current: dict[str, object] = dict(claims or {})

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(
            authorization_code=grant, refresh_token=RefreshTokenGrant(clock=services.clock)
        ),
        signing_keys=StaticSigningKeyProvider([key]),
        user_claims=returning(current),
        clock=services.clock,
        **options,
    )
    return IdTokenServer(server=server, grant=grant, services=services, claims=current)


def set_claims(setup: IdTokenServer, claims: dict[str, object]) -> None:
    setup.claims.clear()
    setup.claims.update(claims)


class TestIdTokenSizeBudget:
    async def test_issues_an_id_token_exactly_at_the_budget_and_refuses_one_byte_over_it(
        self,
    ) -> None:
        key = generate_signing_key()
        unbounded = await create_id_token_server(key, max_id_token_bytes=math.inf)
        length = len(body_of(await unbounded.exchange())["id_token"])
        at_budget = await create_id_token_server(key, max_id_token_bytes=length)
        issued = await at_budget.exchange()
        assert issued.status == 200
        assert len(body_of(issued)["id_token"]) == length
        over_budget = await create_id_token_server(key, max_id_token_bytes=length - 1)
        refused = await over_budget.exchange()
        assert refused.status == 500
        assert body_of(refused) == {
            "error": "server_error",
            "error_description": "The server encountered an unexpected condition.",
        }
        surfaced = await create_id_token_server(
            key, max_id_token_bytes=length - 1, throw_on_error=True
        )
        message = (
            f"the ES256 ID token for client client-1 is {length} bytes, over the "
            f"{length - 1}-byte max_id_token_bytes budget: release fewer claims, sign with a "
            "smaller algorithm, or raise max_id_token_bytes for clients that keep ID tokens "
            "out of cookies"
        )
        with pytest.raises(ServerError, match=re.escape(message)):
            await surfaced.exchange()

    async def test_leaves_a_refreshed_id_token_over_the_budget_out_logging_it_and_rotating(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        key = generate_signing_key()
        grown: dict[str, object] = {"profile": "x" * 200}
        unbounded = await create_id_token_server(key, grown, max_id_token_bytes=math.inf)
        length = len(body_of(await unbounded.exchange())["id_token"])
        at_budget = await create_id_token_server(key, max_id_token_bytes=length)
        signed_in = body_of(await at_budget.exchange())
        set_claims(at_budget, grown)
        issued = body_of(await at_budget.refresh(signed_in["refresh_token"]))
        assert len(issued["id_token"]) == length
        over_budget = await create_id_token_server(key, max_id_token_bytes=length - 1)
        before = body_of(await over_budget.exchange())
        assert isinstance(before["id_token"], str)
        set_claims(over_budget, grown)
        with caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"):
            refreshed = await over_budget.refresh(before["refresh_token"])
        assert refreshed.status == 200
        body = body_of(refreshed)
        assert "id_token" not in body
        assert isinstance(body["access_token"], str)
        assert isinstance(body["refresh_token"], str)
        assert body["refresh_token"] != before["refresh_token"]
        assert [record.getMessage() for record in caplog.records] == [
            f"left the ES256 ID token for client client-1 out of a refresh response: it is "
            f"{length} bytes, over the {length - 1}-byte max_id_token_bytes budget"
        ]
        set_claims(over_budget, {})
        again = body_of(await over_budget.refresh(body["refresh_token"]))
        assert isinstance(again["id_token"], str)

    async def test_refuses_an_es256_id_token_whose_claims_push_it_past_the_default_budget(
        self,
    ) -> None:
        setup = await create_id_token_server(
            generate_signing_key(), {"profile_blob": "x" * 3000}, throw_on_error=True
        )
        with pytest.raises(
            ServerError,
            match=r"\bthe ES256 ID token for client client-1 is \d+ bytes, over the 3900-byte "
            "max_id_token_bytes budget",
        ):
            await setup.exchange()

    async def test_issues_an_ml_dsa_44_id_token_with_typical_claims_under_the_default_budget(
        self,
    ) -> None:
        setup = await create_id_token_server(
            generate_signing_key("ML-DSA-44"), {"name": "Test User", "email": "test@example.com"}
        )
        response = await setup.exchange()
        assert response.status == 200
        assert len(body_of(response)["id_token"]) <= 3900

    async def test_refuses_an_ml_dsa_65_id_token_under_the_default_budget(self) -> None:
        setup = await create_id_token_server(generate_signing_key("ML-DSA-65"), throw_on_error=True)
        with pytest.raises(
            ServerError,
            match=r"\bthe ML-DSA-65 ID token for client client-1 is \d+ bytes, over the 3900-byte",
        ):
            await setup.exchange()

    @pytest.mark.parametrize("budget", [0, -1, math.nan])
    def test_refuses_a_budget_that_is_not_a_positive_number(self, budget: float) -> None:
        def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
            raise AssertionError("unused")

        with pytest.raises(
            ValueError, match="max_id_token_bytes must be a positive number of bytes"
        ):
            AuthorizationServer(
                resolve=resolve, grants=AuthorizationServerGrants(), max_id_token_bytes=budget
            )

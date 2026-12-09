"""Ported from ``typescript/src/server/prepare-response.test.ts``."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any, Literal

import pytest

from udibo.oauth2 import Client, Scope, Secret, User
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2.http import Request
from udibo.oauth2.models import Token
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    StaticSigningKeyProvider,
    TokenRequest,
    TokenRequestBinding,
    generate_signing_key,
)

from ._server_fixtures import (
    ISSUER,
    basic_auth_header,
    body_of,
    create_test_services,
    token_request,
)

SIGN_IN = "urn:example:sign-in"
TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(id="client-1", grants=(SIGN_IN,))
Kind = Literal["never", "saved", "other_nonce", "narrowed_to", "twice"]


@dataclass
class SignIn:
    """A grant that calls ``prepare_response`` as ``kind`` says."""

    kind: Kind
    value: str = ""
    saved: list[Token[Client, User]] = field(default_factory=list[Token[Client, User]])
    grant_type: str = SIGN_IN
    issues_id_token: bool = True
    issued_token_type: str | None = None
    singleton_parameters: tuple[str, ...] = ()
    required_services: dict[str, tuple[str, ...]] = field(
        default_factory=dict[str, tuple[str, ...]]
    )

    async def authenticate_client(
        self, _token_request: TokenRequest, _services: object, /
    ) -> AuthenticatedClient[Client]:
        return AuthenticatedClient(client=TEST_CLIENT, method="client_secret_basic")

    async def token(
        self,
        token_request: TokenRequest,
        _services: object,
        _client: AuthenticatedClient[Client],
        _binding: TokenRequestBinding | None,
        /,
    ) -> Token[Client, User]:
        token: Token[Client, User] = Token(
            access_token=Secret("access-1"),
            access_token_expires_at=SERVICES_CLOCK_NOW + timedelta(minutes=10),
            client=TEST_CLIENT,
            user=TEST_USER,
            scope=Scope(str(token_request.body.get("scope"))),
            nonce="issued",
        )
        prepare = token_request.prepare_response
        assert prepare is not None
        if self.kind == "saved":
            await prepare(token)
        elif self.kind == "other_nonce":
            await prepare(replace(token, nonce=self.value))
        elif self.kind == "narrowed_to":
            await prepare(token)
            token = replace(token, scope=Scope(self.value))
        elif self.kind == "twice":
            await prepare(replace(token, nonce=self.value))
            await prepare(token)
        self.saved.append(token)
        return token


SERVICES_CLOCK_NOW = create_test_services().clock.now()


async def create_server(grant: SignIn, user_claims: Any) -> AuthorizationServer[Client, User]:
    services = create_test_services()
    await services.user_service.add(TEST_USER, "password")
    await services.client_service.add(TEST_CLIENT, "secret")

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

    return AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(extra=(grant,)),
        signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
        user_claims=user_claims,
        clock=services.clock,
    )


async def sign_in(
    server: AuthorizationServer[Client, User], scope: str
) -> tuple[int, dict[str, Any]]:
    response = await server.handle_token_request(
        token_request(
            {"grant_type": SIGN_IN, "scope": scope}, basic_auth_header("client-1", "secret")
        )
    )
    body: dict[str, Any] = body_of(response)
    return response.status, body


def id_token_claims(id_token: object) -> dict[str, Any]:
    assert isinstance(id_token, str)
    claims: dict[str, Any] = json.loads(decode_base64url(id_token.split(".")[1]))
    return claims


class RecordingClaims:
    def __init__(self) -> None:
        self.scopes: list[str | None] = []

    def __call__(self, _user: User, scope: Scope | None, _context: object) -> dict[str, object]:
        self.scopes.append(None if scope is None else str(scope))
        return {}


class TestPrepareResponse:
    async def test_answers_with_the_id_token_built_before_the_save(self) -> None:
        claims = RecordingClaims()
        status, body = await sign_in(await create_server(SignIn("saved"), claims), "openid")
        assert status == 200
        assert id_token_claims(body["id_token"])["nonce"] == "issued"
        assert claims.scopes == ["openid"]

    async def test_builds_the_id_token_after_the_save_for_a_grant_that_never_prepares(
        self,
    ) -> None:
        claims = RecordingClaims()
        status, body = await sign_in(await create_server(SignIn("never"), claims), "openid")
        assert status == 200
        assert id_token_claims(body["id_token"])["nonce"] == "issued"
        assert claims.scopes == ["openid"]

    async def test_rebuilds_the_id_token_when_the_grant_returns_another_token(self) -> None:
        claims = RecordingClaims()
        server = await create_server(SignIn("other_nonce", "prepared"), claims)
        _, body = await sign_in(server, "openid")
        assert id_token_claims(body["id_token"])["nonce"] == "issued"
        assert len(claims.scopes) == 2

    async def test_rebuilds_the_id_token_when_the_saved_token_has_another_scope(self) -> None:
        claims = RecordingClaims()
        server = await create_server(SignIn("narrowed_to", "openid"), claims)
        _, body = await sign_in(server, "openid profile")
        assert body["scope"] == "openid"
        assert id_token_claims(body["id_token"])["sub"] == "user-1"
        assert claims.scopes == ["openid profile", "openid"]

    async def test_answers_with_the_last_prepared_id_token(self) -> None:
        claims = RecordingClaims()
        server = await create_server(SignIn("twice", "first"), claims)
        _, body = await sign_in(server, "openid")
        assert id_token_claims(body["id_token"])["nonce"] == "issued"
        assert len(claims.scopes) == 2

    @pytest.mark.parametrize("failure", ["raises", "not_a_mapping"])
    async def test_saves_nothing_when_the_prepared_id_token_fails(self, failure: str) -> None:
        def user_claims(*_args: object) -> object:
            if failure == "raises":
                raise RuntimeError("hook-internal-marker")
            return "hook-internal-marker"

        grant = SignIn("saved")
        status, body = await sign_in(await create_server(grant, user_claims), "openid")
        assert status == 500
        assert body["error"] == "server_error"
        assert "hook-internal-marker" not in json.dumps(body)
        assert grant.saved == []

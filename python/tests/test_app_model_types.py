"""Application subclasses of Client and User type-check where the bases are accepted.

pyright and mypy check this file in CI; the tests also run it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from udibo.oauth2 import AuthorizationCode, Client, DeviceAuthorization, Secret, Token, User
from udibo.oauth2.server import (
    AccessTokenRequest,
    AuthorizationCodeServiceDefaults,
    CodeExchange,
    CodeExchanged,
    ResourcePolicy,
    TokenGenerator,
    TokenPolicy,
    TokenReader,
    authorization_code_service_defaults,
    default_token_policy,
    opaque_token_generator,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AppClient(Client):
    name: str


@dataclass(frozen=True, slots=True, kw_only=True)
class AppUser(User):
    email: str


CLIENT = AppClient(id="c1", name="App")
USER = AppUser(id="u1", username="user1", email="user1@example.com")
LATER = datetime(2030, 1, 1, tzinfo=UTC)


def _base_token(token: Token) -> str:
    return token.client.id


class _AppReader:
    async def get_token(self, access_token: str, /) -> Token[AppClient, AppUser] | None:
        return None


def test_models_of_app_types_are_models_of_the_bases() -> None:
    token = Token(access_token=Secret("t"), client=CLIENT, user=USER)
    assert _base_token(token) == "c1"
    code: AuthorizationCode = AuthorizationCode(
        code=Secret("c"), expires_at=LATER, client=CLIENT, user=USER
    )
    device: DeviceAuthorization = DeviceAuthorization(
        device_code=Secret("d"),
        user_code=Secret("u"),
        expires_at=LATER,
        client=CLIENT,
        interval=timedelta(seconds=5),
    )
    exchange: CodeExchange[Token] = CodeExchanged(token)
    assert code.user.id == "u1"
    assert device.client is CLIENT
    assert isinstance(exchange, CodeExchanged)


async def test_the_default_services_serve_app_types() -> None:
    generator: TokenGenerator[AppClient, AppUser] = opaque_token_generator()
    policy: TokenPolicy[AppClient, AppUser] = default_token_policy()
    defaults: AuthorizationCodeServiceDefaults[AppClient, AppUser] = (
        authorization_code_service_defaults()
    )
    reader: TokenReader[Client, User] = _AppReader()
    resource: ResourcePolicy[AppClient, AppUser] | None = None
    assert await generator.generate_access_token(AccessTokenRequest(client=CLIENT, user=USER))
    assert await policy.access_token_expires_at(CLIENT, USER, None) is not None
    assert await defaults.generate_code(CLIENT, USER, None)
    assert await reader.get_token("t") is None
    assert resource is None

"""Ported from ``typescript/src/server/grants/password.test.ts``."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import pytest

from udibo.oauth2 import Client, RefreshToken, User
from udibo.oauth2.errors import InvalidGrantError, InvalidRequestError
from udibo.oauth2.server import (
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    PasswordGrant,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.testing import MemoryClientService, MemoryTokenStore, MemoryUserService

from ._server_fixtures import ISSUER, basic_auth_header, body_of, exchange_token, token_request

TEST_USER = User(id="user-1", username="kyle")
TEST_CLIENT = Client(id="client-1", grants=("password",))


@dataclass
class GrantSetup:
    grant: PasswordGrant[Client, User]
    services: AuthorizationServerServices[Client, User]
    client_service: MemoryClientService[Client, User]
    token_service: MemoryTokenStore[Client, User]
    user_service: MemoryUserService[User]


async def create_test_grant(*, allow_refresh_token: bool = True) -> GrantSetup:
    users: MemoryUserService[User] = MemoryUserService()
    clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
    tokens: MemoryTokenStore[Client, User] = MemoryTokenStore(
        client_service=clients, user_service=users
    )
    await users.add(TEST_USER, "hunter2")
    await clients.add(TEST_CLIENT, "secret")
    services: AuthorizationServerServices[Client, User] = AuthorizationServerServices(
        client_service=clients,
        token_service=tokens,
        user_service=users,
        token_policy=default_token_policy(),
        token_generator=opaque_token_generator(),
    )
    grant: PasswordGrant[Client, User] = PasswordGrant(allow_refresh_token=allow_refresh_token)
    return GrantSetup(grant, services, clients, tokens, users)


async def exchange(setup: GrantSetup, fields: dict[str, str]) -> Any:
    return await exchange_token(setup.grant, setup.services, token_request(fields), TEST_CLIENT)


VALID = {"grant_type": "password", "username": "kyle", "password": "hunter2"}


async def test_grant_type_is_password() -> None:
    setup = await create_test_grant()
    assert setup.grant.grant_type == "password"


class TestToken:
    async def test_returns_an_access_token_for_valid_credentials(self) -> None:
        setup = await create_test_grant()
        token = await exchange(setup, VALID)
        assert token.client.id == TEST_CLIENT.id
        assert token.user.id == TEST_USER.id
        assert token.user.username == TEST_USER.username
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()

    async def test_includes_the_requested_scope(self) -> None:
        setup = await create_test_grant()
        token = await exchange(setup, {**VALID, "scope": "read write"})
        assert str(token.scope) == "read write"

    async def test_works_without_a_scope_parameter(self) -> None:
        setup = await create_test_grant()
        token = await exchange(setup, VALID)
        assert token.scope is None

    @pytest.mark.parametrize(
        ("fields", "message"),
        [
            ({"grant_type": "password", "password": "hunter2"}, "username parameter required"),
            ({**VALID, "username": ""}, "username parameter required"),
            ({"grant_type": "password", "username": "kyle"}, "password parameter required"),
            ({**VALID, "password": ""}, "password parameter required"),
        ],
    )
    async def test_refuses_a_missing_or_empty_credential(
        self, fields: dict[str, str], message: str
    ) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidRequestError, match=f": {message}$"):
            await exchange(setup, fields)

    @pytest.mark.parametrize(
        ("username", "password"), [("unknown", "hunter2"), ("kyle", "wrongpassword")]
    )
    async def test_refuses_an_unknown_user_or_wrong_password(
        self, username: str, password: str
    ) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidGrantError, match=r": user authentication failed$"):
            await exchange(
                setup, {"grant_type": "password", "username": username, "password": password}
            )

    async def test_includes_a_refresh_token_by_default(self) -> None:
        setup = await create_test_grant()
        token = await exchange(setup, VALID)
        assert isinstance(token, RefreshToken)
        assert isinstance(token.refresh_token.expose(), str)

    async def test_omits_the_refresh_token_when_not_allowed(self) -> None:
        setup = await create_test_grant(allow_refresh_token=False)
        token = await exchange(setup, VALID)
        assert not isinstance(token, RefreshToken)


def password_token_request() -> Any:
    return token_request(VALID, basic_auth_header("client-1", "secret"))


def create_token_server(setup: GrantSetup) -> AuthorizationServer[Client, User]:
    def resolve(_request: object) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=setup.services, issuer=ISSUER)

    return AuthorizationServer(
        resolve=resolve, grants=AuthorizationServerGrants(password=setup.grant)
    )


def fail_authentication(
    monkeypatch: pytest.MonkeyPatch, setup: GrantSetup, error: Exception
) -> None:
    async def get_authenticated(
        _self: MemoryUserService[User], _username: str, _password: str, /
    ) -> User | None:
        raise error

    monkeypatch.setattr(type(setup.user_service), "get_authenticated", get_authenticated)


class TestErrorsFromGetAuthenticated:
    async def test_propagates_the_error_unchanged(self, monkeypatch: pytest.MonkeyPatch) -> None:
        setup = await create_test_grant()
        thrown = InvalidGrantError("multi-factor authentication required")
        fail_authentication(monkeypatch, setup, thrown)
        with pytest.raises(
            InvalidGrantError, match=re.escape("multi-factor authentication required")
        ) as caught:
            await exchange_token(setup.grant, setup.services, password_token_request(), TEST_CLIENT)
        assert caught.value is thrown

    async def test_renders_an_oauth2_error_as_its_own_code(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        setup = await create_test_grant()
        fail_authentication(
            monkeypatch, setup, InvalidGrantError("multi-factor authentication required")
        )
        response = await create_token_server(setup).handle_token_request(password_token_request())
        assert response.status == 400
        body = body_of(response)
        assert body["error"] == "invalid_grant"
        assert body["error_description"] == "multi-factor authentication required"

    async def test_renders_another_error_as_server_error(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        setup = await create_test_grant()
        fail_authentication(monkeypatch, setup, RuntimeError("mfa store unreachable"))
        response = await create_token_server(setup).handle_token_request(password_token_request())
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

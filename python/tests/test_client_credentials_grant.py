"""Ported from ``typescript/src/server/grants/client-credentials.test.ts``."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from udibo.oauth2 import Client, RefreshToken, User, encode_basic_auth
from udibo.oauth2.http import Response
from udibo.oauth2.server import (
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    ClientCredentialsGrant,
    TokenTypeHint,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.testing import MemoryClientService, MemoryTokenStore, MemoryUserService

from ._server_fixtures import (
    PassThrough,
    basic_auth_header,
    body_of,
    create_test_services,
    exchange_token,
    header,
    token_request,
)

TEST_USER = User(id="user-1", username="service-account")
TEST_CLIENT = Client(id="client-1")


@dataclass
class GrantSetup:
    grant: ClientCredentialsGrant[Client, User]
    services: AuthorizationServerServices[Client, User]
    client_service: MemoryClientService[Client, User]
    token_service: MemoryTokenStore[Client, User]


async def create_test_grant() -> GrantSetup:
    test = create_test_services()
    await test.user_service.add(TEST_USER, "password")
    return GrantSetup(
        ClientCredentialsGrant(clock=test.clock),
        test.services(),
        test.client_service,
        test.token_service,
    )


async def exchange(setup: GrantSetup, fields: dict[str, str]) -> Any:
    return await exchange_token(setup.grant, setup.services, token_request(fields), TEST_CLIENT)


class TestToken:
    async def test_returns_an_access_token_for_a_valid_client(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
        token = await exchange(setup, {"grant_type": "client_credentials"})
        assert isinstance(token.access_token.expose(), str)
        assert token.client.id == TEST_CLIENT.id
        assert token.user is not None
        assert token.user.id == TEST_USER.id
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()

    async def test_includes_the_requested_scope(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
        token = await exchange(setup, {"grant_type": "client_credentials", "scope": "read write"})
        assert str(token.scope) == "read write"

    async def test_issues_a_token_with_no_user_when_the_client_resolves_none(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret")
        token = await exchange(setup, {"grant_type": "client_credentials"})
        assert token.client.id == TEST_CLIENT.id
        assert token.user is None
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()
        assert saved.user is None

    async def test_scopes_a_token_for_a_client_that_resolves_no_user(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret")
        token = await exchange(setup, {"grant_type": "client_credentials", "scope": "read write"})
        assert str(token.scope) == "read write"

    async def test_revokes_a_token_issued_to_a_client_with_no_user(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret")
        token = await exchange(setup, {"grant_type": "client_credentials"})
        value = token.access_token.expose()
        assert await setup.token_service.revoke(value, TokenTypeHint.ACCESS_TOKEN) is True
        assert await setup.token_service.get_token(value) is None

    async def test_does_not_include_a_refresh_token(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
        token = await exchange(setup, {"grant_type": "client_credentials"})
        assert not isinstance(token, RefreshToken)

    async def test_works_without_a_scope_parameter(self) -> None:
        setup = await create_test_grant()
        await setup.client_service.add(TEST_CLIENT, "secret", TEST_USER.id)
        token = await exchange(setup, {"grant_type": "client_credentials"})
        assert token.scope is None


MACHINE_CLIENT = Client(id="machine", grants=("client_credentials",))
PUBLIC_CLIENT = Client(id="public", grants=("client_credentials",))


async def create_auth_server(*, resolving: bool = False) -> AuthorizationServer[Client, User]:
    users: MemoryUserService[User] = MemoryUserService()
    memory_clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
    await memory_clients.add(MACHINE_CLIENT, "machine-secret")
    await memory_clients.add(PUBLIC_CLIENT)

    async def resolve_ignoring_secret(
        client_id: str, _secret: str | None = None, /
    ) -> Client | None:
        return await memory_clients.get(client_id)

    client_service: Any = (
        PassThrough(memory_clients, get_authenticated=resolve_ignoring_secret)
        if resolving
        else memory_clients
    )
    tokens: MemoryTokenStore[Client, User] = MemoryTokenStore(
        client_service=memory_clients, user_service=users
    )

    def resolve(_request: object) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(
            services=AuthorizationServerServices(
                client_service=client_service,
                token_service=tokens,
                token_policy=default_token_policy(),
                token_generator=opaque_token_generator(),
            )
        )

    return AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(client_credentials=ClientCredentialsGrant()),
    )


def assert_invalid_client(response: Response) -> None:
    body = body_of(response)
    assert response.status == 401, body
    assert body["error"] == "invalid_client"
    assert "access_token" not in body


class TestClientAuthentication:
    async def test_refuses_a_public_client_that_presents_only_its_client_id(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request({"grant_type": "client_credentials", "client_id": PUBLIC_CLIENT.id})
        )
        assert_invalid_client(response)

    async def test_refuses_a_public_client_that_presents_an_empty_client_secret(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request(
                {
                    "grant_type": "client_credentials",
                    "client_id": PUBLIC_CLIENT.id,
                    "client_secret": "",
                }
            )
        )
        assert_invalid_client(response)

    async def test_refuses_a_public_client_using_basic_with_an_empty_password(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials"},
                {"authorization": encode_basic_auth(PUBLIC_CLIENT.id, "")},
            )
        )
        assert_invalid_client(response)
        assert header(response, "www-authenticate") is not None

    async def test_refuses_an_empty_basic_password_beside_a_body_client_secret(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials", "client_secret": "junk"},
                {"authorization": encode_basic_auth(PUBLIC_CLIENT.id, "")},
            )
        )
        body = body_of(response)
        assert response.status == 400, body
        assert body["error"] == "invalid_request"
        assert body["error_description"] == "multiple client authentication methods"
        assert "access_token" not in body

    async def test_refuses_a_public_client_presenting_a_secret_it_was_never_issued(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request(
                {
                    "grant_type": "client_credentials",
                    "client_id": PUBLIC_CLIENT.id,
                    "client_secret": "invented",
                }
            )
        )
        assert_invalid_client(response)

    async def test_refuses_a_confidential_client_that_omits_its_secret(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request({"grant_type": "client_credentials", "client_id": MACHINE_CLIENT.id})
        )
        assert_invalid_client(response)

    async def test_refuses_no_secret_even_when_the_client_service_resolves_the_client(
        self,
    ) -> None:
        server = await create_auth_server(resolving=True)
        secretless: list[dict[str, str]] = [{}, {"client_secret": ""}]
        for fields in secretless:
            response = await server.handle_token_request(
                token_request(
                    {"grant_type": "client_credentials", "client_id": MACHINE_CLIENT.id, **fields}
                )
            )
            assert_invalid_client(response)

    async def test_issues_a_token_for_a_secret_in_the_body(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request(
                {
                    "grant_type": "client_credentials",
                    "client_id": MACHINE_CLIENT.id,
                    "client_secret": "machine-secret",
                }
            )
        )
        body = body_of(response)
        assert response.status == 200, body
        assert isinstance(body["access_token"], str)

    async def test_issues_a_token_for_a_secret_sent_with_basic(self) -> None:
        server = await create_auth_server()
        response = await server.handle_token_request(
            token_request(
                {"grant_type": "client_credentials"},
                basic_auth_header(MACHINE_CLIENT.id, "machine-secret"),
            )
        )
        body = body_of(response)
        assert response.status == 200, body
        assert isinstance(body["access_token"], str)

"""The ``client-service`` contract suite."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Generic

from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.secret import SECRET_PLACEHOLDER
from udibo.oauth2.server.services import ClientService, UserService
from udibo.oauth2.testing.contract._base import ModelFactory, contract_suite

__all__ = ["ClientServiceContract", "ClientServices"]


@dataclass(frozen=True, slots=True, kw_only=True)
class ClientServices(Generic[ClientT, UserT]):
    """A fresh user service and the client service that resolves users through it."""

    user_service: UserService[UserT]
    """The users."""
    client_service: ClientService[ClientT, UserT]
    """The client service under test."""


@contract_suite
class ClientServiceContract(ModelFactory[ClientT, UserT]):
    """The shared ``client-service`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    """

    async def make_services(self) -> ClientServices[ClientT, UserT]:
        """Return fresh, empty services."""
        raise NotImplementedError

    async def add_user(self, service: UserService[UserT], user: UserT, password: str) -> None:
        """Register ``user`` with ``password``."""
        raise NotImplementedError

    async def add_client(
        self,
        service: ClientService[ClientT, UserT],
        client: ClientT,
        secret: str | None = None,
        owner_user_id: str | None = None,
    ) -> None:
        """Register ``client``: confidential with ``secret``, owned by ``owner_user_id``."""
        raise NotImplementedError

    async def _added(
        self, seq: int, secret: str | None = None
    ) -> tuple[ClientService[ClientT, UserT], ClientT]:
        services = await self.make_services()
        client = self.make_client(seq)
        await self.add_client(services.client_service, client, secret)
        return services.client_service, client

    async def test_get_returns_none_for_unknown_id(self) -> None:
        """Get returns None for an unknown id [contract:client-service/get/returns-undefined-unknown-id]."""
        services = await self.make_services()
        assert await services.client_service.get("missing") is None

    async def test_get_returns_registered_client(self) -> None:
        """Get returns the registered client [contract:client-service/get/returns-registered-client]."""
        service, client = await self._added(1)
        fetched = await service.get(client.id)
        assert fetched is not None
        assert fetched.id == client.id

    async def test_public_client_authenticates_without_secret(self) -> None:
        """Returns the public client without a secret [contract:client-service/getauthenticated/returns-public-client-without-secret]."""
        service, client = await self._added(2)
        authenticated = await service.get_authenticated(client.id)
        assert authenticated is not None
        assert authenticated.id == client.id

    async def test_public_client_presenting_secret_is_refused(self) -> None:
        """Returns None for a public client that presents a secret [contract:client-service/getauthenticated/returns-undefined-public-client-presents]."""
        service, client = await self._added(9)
        assert await service.get_authenticated(client.id, "unissued") is None

    async def test_public_client_with_empty_secret_authenticates(self) -> None:
        """Returns the public client when the presented secret is empty [contract:client-service/getauthenticated/returns-public-client-presented-secret]."""
        service, client = await self._added(10)
        authenticated = await service.get_authenticated(client.id, "")
        assert authenticated is not None
        assert authenticated.id == client.id

    async def test_confidential_client_without_secret_is_refused(self) -> None:
        """Returns None for a confidential client when no secret is supplied [contract:client-service/getauthenticated/returns-undefined-confidential-client-no]."""
        service, client = await self._added(3, "secret")
        assert await service.get_authenticated(client.id) is None
        assert await service.get_authenticated(client.id, "") is None

    async def test_confidential_client_with_wrong_secret_is_refused(self) -> None:
        """Returns None for a confidential client with a wrong secret [contract:client-service/getauthenticated/returns-undefined-confidential-client-wrong]."""
        service, client = await self._added(4, "correct")
        assert await service.get_authenticated(client.id, "wrong") is None

    async def test_placeholder_secret_is_refused(self) -> None:
        """Returns None for a confidential client presented the placeholder a secret prints [contract:client-service/getauthenticated/returns-undefined-placeholder-secret]."""
        service, client = await self._added(15, "correct")
        assert await service.get_authenticated(client.id, SECRET_PLACEHOLDER) is None, (
            "a store that saved str(secret) instead of secret.expose() accepts the"
            " placeholder as every client's secret"
        )

    async def test_confidential_client_with_matching_secret_authenticates(self) -> None:
        """Returns the confidential client with a matching secret [contract:client-service/getauthenticated/returns-confidential-client-matching-secret]."""
        service, client = await self._added(5, "matching")
        authenticated = await service.get_authenticated(client.id, "matching")
        assert authenticated is not None
        assert authenticated.id == client.id

    async def test_get_user_is_none_without_owner(self) -> None:
        """Resolves nothing for a client registered without a user, rather than failing [contract:client-service/getuser/resolves-nothing-client-registered-without]."""
        service, client = await self._added(6)
        assert await service.get_user(client) is None

    async def test_get_user_returns_owner(self) -> None:
        """Returns the associated user when one was registered [contract:client-service/getuser/returns-associated-user-was-registered]."""
        services = await self.make_services()
        user = self.make_user(7)
        await self.add_user(services.user_service, user, "pw")
        client = self.make_client(7)
        await self.add_client(services.client_service, client, None, user.id)
        owner = await services.client_service.get_user(client)
        assert owner is not None
        assert owner.id == user.id

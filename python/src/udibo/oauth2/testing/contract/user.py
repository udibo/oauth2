"""The ``user-service`` contract suite."""

from __future__ import annotations

from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.server.services import UserService
from udibo.oauth2.testing.contract._base import ModelFactory, contract_suite

__all__ = ["UserServiceContract"]


@contract_suite
class UserServiceContract(ModelFactory[ClientT, UserT]):
    """The shared ``user-service`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_service` and :meth:`add_user`; override
    :meth:`make_user` when your user type needs more fields. Each test gets a
    fresh service.
    """

    async def make_service(self) -> UserService[UserT]:
        """Return a fresh, empty user service."""
        raise NotImplementedError

    async def add_user(self, service: UserService[UserT], user: UserT, password: str) -> None:
        """Register ``user`` with ``password`` in ``service``."""
        raise NotImplementedError

    async def test_get_returns_none_for_unknown_id(self) -> None:
        """Get returns None for an unknown id [contract:user-service/get/returns-undefined-unknown-id]."""
        service = await self.make_service()
        assert await service.get("does-not-exist") is None

    async def test_get_returns_user_for_known_id(self) -> None:
        """Get returns the user for a known id [contract:user-service/get/returns-user-known-id]."""
        service = await self.make_service()
        user = self.make_user(1)
        await self.add_user(service, user, "pw")
        fetched = await service.get(user.id)
        assert fetched is not None
        assert fetched.id == user.id
        assert fetched.username == user.username

    async def test_get_authenticated_returns_none_for_unknown_username(self) -> None:
        """Returns None for an unknown username [contract:user-service/getauthenticated/returns-undefined-unknown-username]."""
        service = await self.make_service()
        assert await service.get_authenticated("nobody", "pw") is None

    async def test_get_authenticated_returns_none_for_wrong_password(self) -> None:
        """Returns None for a wrong password [contract:user-service/getauthenticated/returns-undefined-wrong-password]."""
        service = await self.make_service()
        user = self.make_user(2)
        await self.add_user(service, user, "correct")
        assert user.username is not None
        assert await service.get_authenticated(user.username, "wrong") is None

    async def test_get_authenticated_returns_user_when_password_matches(self) -> None:
        """Returns the user when username and password match [contract:user-service/getauthenticated/returns-user-username-password-match]."""
        service = await self.make_service()
        user = self.make_user(3)
        await self.add_user(service, user, "secret")
        assert user.username is not None
        authenticated = await service.get_authenticated(user.username, "secret")
        assert authenticated is not None
        assert authenticated.id == user.id

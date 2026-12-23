"""The ``dpop-token-storage`` contract suite: a token store keeps a DPoP binding."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import ClassVar, Generic, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.models import Client, ClientT, RefreshToken, TokenConfirmation, UserT
from udibo.oauth2.secret import Secret
from udibo.oauth2.server.services import ClientService, TokenStore, UserService
from udibo.oauth2.testing.contract._base import ModelFactory, contract_suite

__all__ = ["DpopTokenStorageContract", "DpopTokenStorageServices"]

_JKT = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"


@dataclass(frozen=True, slots=True, kw_only=True)
class DpopTokenStorageServices(Generic[ClientT, UserT]):
    """Fresh user and client services and the token store that resolves through them."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    token_store: TokenStore[ClientT, UserT]
    """The token store under test."""


@dataclass(frozen=True, slots=True)
class _Fixture(Generic[ClientT, UserT]):
    tokens: TokenStore[ClientT, UserT]
    client: ClientT
    user: UserT


@contract_suite
class DpopTokenStorageContract(ModelFactory[ClientT, UserT]):
    """The shared ``dpop-token-storage`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    A store that drops ``confirmation`` turns a sender-constrained token into
    a bearer token.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_services(self) -> DpopTokenStorageServices[ClientT, UserT]:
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
        """Register ``client``; the suite registers a public client, without a secret."""
        raise NotImplementedError

    def make_client(self, seq: int) -> ClientT:
        """Return a new client."""
        return cast("ClientT", Client(id=f"dpop-client-{seq}"))

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        services = await self.make_services()
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "password")
        await self.add_client(services.client_service, client)
        return _Fixture(services.token_store, client, user)

    async def _save(
        self, fixture: _Fixture[ClientT, UserT], jkt: str | None = None
    ) -> RefreshToken[ClientT, UserT]:
        later = self.clock.now() + timedelta(hours=1)
        token = RefreshToken(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=later,
            refresh_token=Secret(str(uuid.uuid4())),
            refresh_token_expires_at=later,
            client=fixture.client,
            user=fixture.user,
            confirmation=None if jkt is None else TokenConfirmation(jkt=jkt),
        )
        await fixture.tokens.save_refresh_token(token)
        return token

    async def test_keeps_the_confirmation_through_every_read(self) -> None:
        """Keeps a bound token's confirmation through every read [contract:dpop-token-storage/keeps-bound-tokens-confirmation-through]."""
        fixture = await self._fixture()
        token = await self._save(fixture, _JKT)
        read = await fixture.tokens.get_token(token.access_token.expose())
        assert read is not None
        assert read.confirmation == TokenConfirmation(jkt=_JKT)
        refresh = await fixture.tokens.get_refresh_token(token.refresh_token.expose())
        assert refresh is not None
        assert refresh.confirmation == TokenConfirmation(jkt=_JKT)

    async def test_reads_an_unbound_token_without_a_confirmation(self) -> None:
        """Reads a token saved without a confirmation back without one [contract:dpop-token-storage/reads-token-saved-without-confirmation]."""
        fixture = await self._fixture()
        token = await self._save(fixture)
        read = await fixture.tokens.get_token(token.access_token.expose())
        assert read is not None
        assert read.confirmation is None

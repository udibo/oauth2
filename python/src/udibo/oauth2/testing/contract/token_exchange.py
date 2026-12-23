"""The ``token-exchange`` contract suite: how a token store keeps RFC 8693 exchanges."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import ClassVar, Generic, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.models import ActorClaim, Client, ClientT, Token, UserT
from udibo.oauth2.secret import Secret
from udibo.oauth2.server.services import ClientService, TokenStore, TokenTypeHint, UserService
from udibo.oauth2.testing.contract._base import ModelFactory, contract_suite

__all__ = ["TokenExchangeContract", "TokenExchangeServices"]


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenExchangeServices(Generic[ClientT, UserT]):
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
    user: UserT
    subject_client: ClientT
    agent_client: ClientT


@contract_suite
class TokenExchangeContract(ModelFactory[ClientT, UserT]):
    """The shared ``token-exchange`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    The store must persist ``actor`` and ``exchanged_from``, and revoking a
    token must end every token exchanged from it, however deep.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_services(self) -> TokenExchangeServices[ClientT, UserT]:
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
        """Register ``client`` as a confidential client with ``secret``."""
        raise NotImplementedError

    def make_client(self, seq: int) -> ClientT:
        """Return a new client; ``seq`` 1 is the subject's, 2 the acting agent's."""
        return cast("ClientT", Client(id=f"exchange-client-{seq}"))

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        services = await self.make_services()
        user = self.make_user(1)
        subject_client = self.make_client(1)
        agent_client = self.make_client(2)
        await self.add_user(services.user_service, user, "password")
        await self.add_client(services.client_service, subject_client, "subject-secret")
        await self.add_client(services.client_service, agent_client, "agent-secret")
        return _Fixture(services.token_store, user, subject_client, agent_client)

    async def _save(
        self,
        fixture: _Fixture[ClientT, UserT],
        client: ClientT,
        actor: ActorClaim | None = None,
        exchanged_from: str | None = None,
    ) -> str:
        access_token = str(uuid.uuid4())
        await fixture.tokens.save(
            Token(
                access_token=Secret(access_token),
                access_token_expires_at=self.clock.now() + timedelta(hours=1),
                client=client,
                user=fixture.user,
                actor=actor,
                exchanged_from=exchanged_from,
            )
        )
        return access_token

    async def _exchange_from(
        self, fixture: _Fixture[ClientT, UserT], subject: str, actor: ActorClaim
    ) -> str:
        return await self._save(fixture, fixture.agent_client, actor, sha256_hash(subject))

    def _agent(self, fixture: _Fixture[ClientT, UserT]) -> ActorClaim:
        return ActorClaim(sub=fixture.agent_client.id, client_id=fixture.agent_client.id)

    async def test_round_trips_a_nested_actor_chain(self) -> None:
        """Round-trips a nested actor chain and the exchange link [contract:token-exchange/round-trips-nested-actor-chain]."""
        fixture = await self._fixture()
        subject = await self._save(fixture, fixture.subject_client)
        actor = ActorClaim(
            sub=fixture.agent_client.id,
            client_id=fixture.agent_client.id,
            act=ActorClaim(sub="earlier", client_id="earlier-client"),
        )
        exchanged = await self._exchange_from(fixture, subject, actor)
        read = await fixture.tokens.get_token(exchanged)
        assert read is not None
        assert read.actor == actor
        assert read.exchanged_from == sha256_hash(subject)

    async def test_leaves_a_token_without_an_actor_without_one(self) -> None:
        """Leaves a token saved without an actor without one [contract:token-exchange/leaves-token-saved-without-actor]."""
        fixture = await self._fixture()
        subject = await self._save(fixture, fixture.subject_client)
        read = await fixture.tokens.get_token(subject)
        assert read is not None
        assert read.actor is None
        assert read.exchanged_from is None

    async def test_ends_exchanged_tokens_when_the_subject_is_revoked(self) -> None:
        """Ends exchanged tokens, recursively, when the subject is revoked [contract:token-exchange/ends-exchanged-tokens-recursively-subject]."""
        fixture = await self._fixture()
        actor = self._agent(fixture)
        subject = await self._save(fixture, fixture.subject_client)
        child = await self._exchange_from(fixture, subject, actor)
        grandchild = await self._exchange_from(fixture, child, actor)
        great_grandchild = await self._exchange_from(fixture, grandchild, actor)
        await fixture.tokens.revoke(subject, TokenTypeHint.ACCESS_TOKEN)
        assert await fixture.tokens.get_token(child) is None
        assert await fixture.tokens.get_token(grandchild) is None
        assert await fixture.tokens.get_token(great_grandchild) is None

    async def test_keeps_the_subject_when_an_exchanged_token_is_revoked(self) -> None:
        """Keeps the subject when an exchanged token is revoked [contract:token-exchange/keeps-subject-exchanged-token-revoked]."""
        fixture = await self._fixture()
        subject = await self._save(fixture, fixture.subject_client)
        child = await self._exchange_from(fixture, subject, self._agent(fixture))
        await fixture.tokens.revoke(child, TokenTypeHint.ACCESS_TOKEN)
        assert await fixture.tokens.get_token(child) is None
        read = await fixture.tokens.get_token(subject)
        assert read is not None
        assert read.access_token.expose() == subject

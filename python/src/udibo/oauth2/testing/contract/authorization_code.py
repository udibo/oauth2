"""The ``authorization-code-service`` contract suite."""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar, Generic, cast

import pytest

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.models import ActorClaim, AuthorizationCode, Client, ClientT, UserT
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret
from udibo.oauth2.server.services import AuthorizationCodeService, ClientService, UserService
from udibo.oauth2.testing.contract._base import RegistrationModelFactory, contract_suite, race

__all__ = ["AuthorizationCodeServiceContract", "AuthorizationCodeServices"]


@dataclass(frozen=True, slots=True, kw_only=True)
class AuthorizationCodeServices(Generic[ClientT, UserT]):
    """Fresh user, client and authorization code services over one store."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    authorization_code_service: AuthorizationCodeService[ClientT, UserT]
    """The store under test."""


@dataclass(frozen=True, slots=True)
class _Fixture(Generic[ClientT, UserT]):
    codes: AuthorizationCodeService[ClientT, UserT]
    client: ClientT
    user: UserT


@contract_suite
class AuthorizationCodeServiceContract(RegistrationModelFactory[ClientT, UserT]):
    """The shared ``authorization-code-service`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    Set :attr:`supported_resource` to a resource the store keeps, and
    :attr:`supports_actor` when it keeps the actor claim; the cases for a
    capability left unset are skipped.
    """

    supported_resource: ClassVar[str | None] = None
    """A resource the store keeps; ``None`` skips the resource cases."""
    supports_dpop_jkt: ClassVar[bool] = False
    """Whether the store preserves a DPoP key thumbprint."""
    supports_actor: ClassVar[bool] = False
    """Whether the store keeps the actor claim; ``False`` skips the actor cases."""
    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_services(self) -> AuthorizationCodeServices[ClientT, UserT]:
        """Return fresh, empty services."""
        raise NotImplementedError

    def make_client(self, seq: int) -> ClientT:
        """Return a new client allowed the authorization code grant."""
        return cast("ClientT", Client(id=f"client-{seq}", grants=(GrantType.AUTHORIZATION_CODE,)))

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        services = await self.make_services()
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "pw")
        await self.add_client(services.client_service, client)
        return _Fixture(services.authorization_code_service, client, user)

    async def _saved(self, fixture: _Fixture[ClientT, UserT]) -> Secret:
        codes, client, user = fixture.codes, fixture.client, fixture.user
        code = Secret.of(await codes.generate_code(client, user, None))
        await codes.save(
            AuthorizationCode(
                code=code,
                expires_at=await codes.expires_at(client, user, None),
                client=client,
                user=user,
            )
        )
        return code

    async def test_generate_code_returns_unique_values(self) -> None:
        """generate_code returns unique strings [contract:authorization-code-service/generatecode-returns-unique-strings]."""
        fixture = await self._fixture()
        first = Secret.of(await fixture.codes.generate_code(fixture.client, fixture.user, None))
        second = Secret.of(await fixture.codes.generate_code(fixture.client, fixture.user, None))
        assert not first.equals(second)

    async def test_expires_at_is_in_the_future(self) -> None:
        """expires_at returns a future date [contract:authorization-code-service/expiresat-returns-future-date]."""
        fixture = await self._fixture()
        assert await fixture.codes.expires_at(fixture.client, fixture.user, None) > self.clock.now()

    async def test_save_and_get_round_trip(self) -> None:
        """Save and get round-trip an authorization code [contract:authorization-code-service/save-get-round-trips-authorization]."""
        fixture = await self._fixture()
        codes, client, user = fixture.codes, fixture.client, fixture.user
        code = Secret.of(await codes.generate_code(client, user, None))
        await codes.save(
            AuthorizationCode(
                code=code,
                expires_at=await codes.expires_at(client, user, None),
                client=client,
                user=user,
                redirect_uri="http://app/cb",
                challenge="abc",
                challenge_method="S256",
                nonce="nonce-1",
            )
        )
        fetched = await codes.get(code.expose())
        assert fetched is not None
        assert fetched.code.equals(code)
        assert fetched.client.id == client.id
        assert fetched.redirect_uri == "http://app/cb"
        assert fetched.challenge == "abc"
        assert fetched.nonce == "nonce-1"

    async def test_preserves_resource(self) -> None:
        """Preserves the exact resource through save and get [contract:authorization-code-service/preserves-exact-resource-through-save]."""
        resource = self.supported_resource
        if resource is None:
            pytest.skip("set supported_resource to check resource binding")
        fixture = await self._fixture()
        codes, client, user = fixture.codes, fixture.client, fixture.user
        code = Secret.of(await codes.generate_code(client, user, None))
        saved = await codes.save(
            AuthorizationCode(
                code=code,
                expires_at=await codes.expires_at(client, user, None),
                client=client,
                user=user,
                resource=resource,
            )
        )
        assert saved.resource == resource
        fetched = await codes.get(code.expose())
        assert fetched is not None
        assert fetched.resource == resource, (
            "a store must retain the accepted resource, not just return its input from save"
        )

    async def test_preserves_dpop_jkt(self) -> None:
        """Preserves the key thumbprint [contract:authorization-code-service/preserves-dpop-jkt-through-save]."""
        if not self.supports_dpop_jkt:
            pytest.skip("set supports_dpop_jkt to check DPoP binding")
        jkt = "A" * 43
        fixture = await self._fixture()
        codes, client, user = fixture.codes, fixture.client, fixture.user
        code = Secret.of(await codes.generate_code(client, user, None))
        saved = await codes.save(
            AuthorizationCode(
                code=code,
                expires_at=await codes.expires_at(client, user, None),
                client=client,
                user=user,
                dpop_jkt=jkt,
            )
        )
        assert saved.dpop_jkt == jkt
        fetched = await codes.get(code.expose())
        assert fetched is not None
        assert fetched.dpop_jkt == jkt, (
            "a store must retain the key thumbprint, not just return its input from save"
        )

    async def test_preserves_actor(self) -> None:
        """Preserves the actor through save and get [contract:authorization-code-service/preserves-actor-through-save]."""
        if not self.supports_actor:
            pytest.skip("set supports_actor to check the actor claim")
        fixture = await self._fixture()
        codes, client, user = fixture.codes, fixture.client, fixture.user
        actor = ActorClaim(
            sub="support-7",
            client_id="support-console",
            act=ActorClaim(sub="agent", client_id="agent-client"),
        )
        code = Secret.of(await codes.generate_code(client, user, None))
        saved = await codes.save(
            AuthorizationCode(
                code=code,
                expires_at=await codes.expires_at(client, user, None),
                client=client,
                user=user,
                actor=actor,
            )
        )
        assert saved.actor == actor
        fetched = await codes.get(code.expose())
        assert fetched is not None
        assert fetched.actor == actor, (
            "a store must retain the actor, not just return its input from save"
        )

    async def test_get_returns_none_for_unknown_code(self) -> None:
        """Get returns None for an unknown code [contract:authorization-code-service/get-returns-undefined-unknown-code]."""
        fixture = await self._fixture()
        assert await fixture.codes.get("missing") is None

    async def test_get_finds_nothing_by_placeholder(self) -> None:
        """Get finds nothing for the placeholder a secret prints, with a code saved [contract:authorization-code-service/get-finds-nothing-by-placeholder-code]."""
        fixture = await self._fixture()
        await self._saved(fixture)
        assert await fixture.codes.get(SECRET_PLACEHOLDER) is None, (
            "a store that saved str(code) instead of code.expose() keys every code by the placeholder"
        )

    async def test_revoke_deletes_code(self) -> None:
        """Revoke deletes the code by its value [contract:authorization-code-service/revoke-deletes-code-string]."""
        fixture = await self._fixture()
        code = await self._saved(fixture)
        assert await fixture.codes.revoke(code.expose()) is True
        assert await fixture.codes.get(code.expose()) is None

    async def test_revoke_returns_false_for_unknown_code(self) -> None:
        """Revoke returns False for an unknown code [contract:authorization-code-service/revoke-returns-false-unknown-code]."""
        fixture = await self._fixture()
        assert await fixture.codes.revoke("missing") is False

    async def test_revoke_answers_false_when_already_revoked(self) -> None:
        """Revoke answers False for a code it already revoked [contract:authorization-code-service/revoke-answers-false-code-already]."""
        fixture = await self._fixture()
        code = await self._saved(fixture)
        saved = await fixture.codes.get(code.expose())
        assert saved is not None
        assert await fixture.codes.revoke(saved.code.expose()) is True
        assert await fixture.codes.revoke(saved.code.expose()) is False, (
            "a token request without exchange_code claims the code by revoking it;"
            " a second True lets a replay mint another token"
        )

    async def test_revoke_claims_for_exactly_one_concurrent_caller(self) -> None:
        """Revoke claims a saved code for exactly one of the concurrent callers [contract:authorization-code-service/revoke-claims-saved-code-exactly]."""
        fixture = await self._fixture()
        code = await self._saved(fixture)
        saved = await fixture.codes.get(code.expose())
        assert saved is not None
        claims = await race(lambda _: fixture.codes.revoke(saved.code.expose()))
        assert claims.count(True) == 1, (
            "overlapping exchanges of one code must not each be told they claimed it;"
            " a revoke that reads then deletes answers True to every caller"
        )
        assert await fixture.codes.get(code.expose()) is None

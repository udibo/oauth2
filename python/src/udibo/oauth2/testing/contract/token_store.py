"""The ``token-store`` contract suite."""

from __future__ import annotations

import asyncio
import secrets
import uuid
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import ClassVar, Generic, Protocol, cast

import pytest

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.models import Client, ClientT, RefreshToken, Token, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret
from udibo.oauth2.server.services import (
    AuthorizationCodeTokenStore,
    ClientService,
    RefreshTokenStore,
    TokenTypeHint,
    UserService,
)
from udibo.oauth2.testing.contract._base import ModelFactory, contract_suite, race, secret_text

__all__ = ["ContractTokenStore", "TokenStoreContract", "TokenStoreServices"]

_ACCESS = TokenTypeHint.ACCESS_TOKEN
_REFRESH = TokenTypeHint.REFRESH_TOKEN


class ContractTokenStore(
    AuthorizationCodeTokenStore[ClientT, UserT],
    RefreshTokenStore[ClientT, UserT],
    Protocol[ClientT, UserT],
):
    """A token store with code exchange and refresh rotation: what the suite exercises."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenStoreServices(Generic[ClientT, UserT]):
    """Fresh user and client services and the token store that resolves through them."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    token_store: ContractTokenStore[ClientT, UserT]
    """The token store under test."""


@dataclass(frozen=True, slots=True)
class _Fixture(Generic[ClientT, UserT]):
    services: TokenStoreServices[ClientT, UserT]
    tokens: ContractTokenStore[ClientT, UserT]
    client: ClientT
    user: UserT


def _verifier_hash() -> str:
    return secrets.token_hex(32)


@contract_suite
class TokenStoreContract(ModelFactory[ClientT, UserT]):
    """The shared ``token-store`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.

    Class variables describe the store:

    - :attr:`clock` is the clock the store stamps rotations with, and
      :meth:`advance` moves it on (it sleeps by default).
    - :attr:`supported_scope` is a scope the store keeps.
    - :attr:`supported_resource` and :attr:`supported_refresh_resource` are
      resources the store keeps on access and refresh tokens; the cases for
      one left ``None`` are skipped.
    - :attr:`revoke_code_checks_client` and :attr:`revoke_code_checks_verifier`
      say whether ``revoke_code`` checks the presenting client and verifier.
      Leaving them ``True`` is the only safe choice; a store that sets one
      ``False`` skips those cases, and the case naming the gap skips too, so
      the gap stays uncovered.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store stamps rotations with."""
    supported_scope: ClassVar[str] = "read"
    """A scope the store keeps."""
    supported_resource: ClassVar[str | None] = None
    """A resource the store keeps on access tokens; ``None`` skips those cases."""
    supported_refresh_resource: ClassVar[str | None] = None
    """A resource the store keeps on refresh tokens; ``None`` skips those cases."""
    revoke_code_checks_client: ClassVar[bool] = True
    """Whether ``revoke_code`` checks the presenting client; leave ``True``."""
    revoke_code_checks_verifier: ClassVar[bool] = True
    """Whether ``revoke_code`` checks the verifier; leave ``True``."""

    async def make_services(self) -> TokenStoreServices[ClientT, UserT]:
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
        """Register ``client``."""
        raise NotImplementedError

    async def advance(self, seconds: float) -> None:
        """Move :attr:`clock` on by ``seconds``. Override with a manual clock to skip the wait."""
        await asyncio.sleep(seconds)

    def make_family_id(self) -> str:
        """Return a new rotation family id."""
        return str(uuid.uuid4())

    def make_client(self, seq: int) -> ClientT:
        """Return a new client allowed the authorization code and refresh token grants."""
        return cast(
            "ClientT",
            Client(
                id=f"client-{seq}", grants=(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN)
            ),
        )

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        services = await self.make_services()
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "pw")
        await self.add_client(services.client_service, client)
        return _Fixture(services, services.token_store, client, user)

    def _after(self, seconds: float) -> datetime:
        return self.clock.now() + timedelta(seconds=seconds)

    def _member(
        self,
        fixture: _Fixture[ClientT, UserT],
        family_id: str | None,
        refresh_token_expires_at: datetime | None = None,
    ) -> RefreshToken[ClientT, UserT]:
        return RefreshToken(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=self._after(60),
            refresh_token=Secret(str(uuid.uuid4())),
            refresh_token_expires_at=refresh_token_expires_at or self._after(600),
            family_id=family_id,
            family_created_at=None if family_id is None else self._after(-60),
            client=fixture.client,
            user=fixture.user,
        )

    async def _saved_member(
        self,
        fixture: _Fixture[ClientT, UserT],
        family_id: str,
        refresh_token_expires_at: datetime | None = None,
    ) -> RefreshToken[ClientT, UserT]:
        token = self._member(fixture, family_id, refresh_token_expires_at)
        await fixture.tokens.save_refresh_token(token)
        return token

    async def _is_live(
        self, fixture: _Fixture[ClientT, UserT], token: RefreshToken[ClientT, UserT]
    ) -> bool:
        tokens = fixture.tokens
        return (
            await tokens.get_refresh_token(token.refresh_token.expose()) is not None
            or await tokens.get_token(token.access_token.expose()) is not None
        )

    async def _rotate(
        self,
        fixture: _Fixture[ClientT, UserT],
        current: RefreshToken[ClientT, UserT],
        successor: RefreshToken[ClientT, UserT],
    ) -> None:
        assert await fixture.tokens.rotate(current, successor) is not None, (
            "rotating a live refresh token must succeed"
        )

    async def _issue_from_code(
        self, fixture: _Fixture[ClientT, UserT], code: str, code_verifier_hash: str | None = None
    ) -> str:
        access_token = str(uuid.uuid4())
        await fixture.tokens.save(
            Token(
                access_token=Secret(access_token),
                code=Secret(code),
                code_verifier_hash=code_verifier_hash,
                client=fixture.client,
                user=fixture.user,
            )
        )
        return access_token

    def _require_client_check(self) -> None:
        if not self.revoke_code_checks_client:
            pytest.skip("revoke_code_checks_client is False")

    def _require_verifier_check(self) -> None:
        if not self.revoke_code_checks_verifier:
            pytest.skip("revoke_code_checks_verifier is False")

    # Resources

    async def _check_resource(self, *, with_user: bool) -> None:
        resource = self.supported_resource
        if resource is None:
            pytest.skip("supported_resource is not set")
        fixture = await self._fixture()
        token = Token(
            access_token=Secret(str(uuid.uuid4())),
            client=fixture.client,
            scope=Scope(self.supported_scope),
            resource=resource,
            user=fixture.user if with_user else None,
        )
        assert (await fixture.tokens.save(token)).resource == resource
        read = await fixture.tokens.get_token(token.access_token.expose())
        assert read is not None
        assert read.resource == resource, (
            "a store must retain the accepted target, not just return its input from save"
        )

    async def test_preserves_resource_without_user(self) -> None:
        """Preserves the exact resource through save and lookup without a user [contract:token-store/preserves-exact-resource-through-save]."""
        await self._check_resource(with_user=False)

    async def test_preserves_resource_with_user(self) -> None:
        """Preserves the exact resource through save and lookup with a user [contract:token-store/preserves-exact-resource-through-save]."""
        await self._check_resource(with_user=True)

    def _bound_member(
        self, fixture: _Fixture[ClientT, UserT], family_id: str, resource: str
    ) -> RefreshToken[ClientT, UserT]:
        return replace(
            self._member(fixture, family_id), scope=Scope(self.supported_scope), resource=resource
        )

    async def test_refresh_resource_survives_save_and_lookup(self) -> None:
        """Preserves the exact resource through save, get_token and get_refresh_token [contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save]."""
        resource = self.supported_refresh_resource
        if resource is None:
            pytest.skip("supported_refresh_resource is not set")
        fixture = await self._fixture()
        token = self._bound_member(fixture, self.make_family_id(), resource)
        assert (await fixture.tokens.save_refresh_token(token)).resource == resource
        refreshed = await fixture.tokens.get_refresh_token(token.refresh_token.expose())
        assert refreshed is not None
        assert refreshed.resource == resource, (
            "get_refresh_token must restore the binding, or refresh mints unbound tokens"
        )
        access = await fixture.tokens.get_token(token.access_token.expose())
        assert access is not None
        assert access.resource == resource

    async def test_refresh_resource_survives_rotation(self) -> None:
        """Preserves the exact resource on a rotation's successor and on the rotated-out record [contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor]."""
        resource = self.supported_refresh_resource
        if resource is None:
            pytest.skip("supported_refresh_resource is not set")
        fixture = await self._fixture()
        family = self.make_family_id()
        current = self._bound_member(fixture, family, resource)
        await fixture.tokens.save_refresh_token(current)
        successor = self._bound_member(fixture, family, resource)
        rotated = await fixture.tokens.rotate(current, successor)
        assert rotated is not None
        assert rotated.resource == resource
        refreshed = await fixture.tokens.get_refresh_token(successor.refresh_token.expose())
        assert refreshed is not None
        assert refreshed.resource == resource
        access = await fixture.tokens.get_token(successor.access_token.expose())
        assert access is not None
        assert access.resource == resource
        tombstone = await fixture.tokens.get_revoked_refresh_token(current.refresh_token.expose())
        assert tombstone is not None
        assert tombstone.resource == resource

    # save + get_token

    async def test_round_trips_access_only_token(self) -> None:
        """Round-trips an access-only token [contract:token-store/save-gettoken/round-trips-access-only-token]."""
        fixture = await self._fixture()
        access_token = str(uuid.uuid4())
        expires_at = self._after(60)
        await fixture.tokens.save(
            Token(
                access_token=Secret(access_token),
                access_token_expires_at=expires_at,
                client=fixture.client,
                user=fixture.user,
            )
        )
        fetched = await fixture.tokens.get_token(access_token)
        assert fetched is not None
        assert secret_text(fetched.access_token, "Token.access_token") == access_token
        assert fetched.client.id == fixture.client.id
        assert fetched.user is not None
        assert fetched.user.id == fixture.user.id
        assert fetched.access_token_expires_at == expires_at

    async def test_get_token_returns_none_for_unknown(self) -> None:
        """Returns None for an unknown access token [contract:token-store/save-gettoken/returns-undefined-unknown-access-token]."""
        fixture = await self._fixture()
        assert await fixture.tokens.get_token("nope") is None

    async def test_get_token_finds_nothing_by_placeholder(self) -> None:
        """Finds nothing for the placeholder a secret prints, with a token saved [contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token]."""
        fixture = await self._fixture()
        await fixture.tokens.save(
            Token(access_token=Secret(str(uuid.uuid4())), client=fixture.client, user=fixture.user)
        )
        assert await fixture.tokens.get_token(SECRET_PLACEHOLDER) is None, (
            "a store that saved str(token) instead of token.expose() keys every token by the"
            " placeholder"
        )

    # Tokens with no user

    async def test_round_trips_token_without_user(self) -> None:
        """Round-trips a token with no user [contract:token-store/tokens-no-user/round-trips-token-no-user]."""
        fixture = await self._fixture()
        access_token = str(uuid.uuid4())
        await fixture.tokens.save(Token(access_token=Secret(access_token), client=fixture.client))
        fetched = await fixture.tokens.get_token(access_token)
        assert fetched is not None
        assert fetched.client.id == fixture.client.id
        assert fetched.user is None

    async def test_revokes_token_without_user(self) -> None:
        """Revokes a token with no user [contract:token-store/tokens-no-user/revokes-token-no-user]."""
        fixture = await self._fixture()
        access_token = str(uuid.uuid4())
        await fixture.tokens.save(Token(access_token=Secret(access_token), client=fixture.client))
        assert await fixture.tokens.revoke(access_token, _ACCESS) is True
        assert await fixture.tokens.get_token(access_token) is None

    # save_refresh_token + get_refresh_token

    async def test_round_trips_refresh_token(self) -> None:
        """Round-trips a refresh token [contract:token-store/save-getrefreshtoken/round-trips-refresh-token]."""
        fixture = await self._fixture()
        token = self._member(fixture, None)
        await fixture.tokens.save_refresh_token(token)
        fetched = await fixture.tokens.get_refresh_token(token.refresh_token.expose())
        assert fetched is not None
        assert isinstance(fetched.access_token, Secret), (
            "RefreshToken.access_token must be a Secret"
        )
        assert (
            secret_text(fetched.refresh_token, "RefreshToken.refresh_token")
            == token.refresh_token.expose()
        )
        assert fetched.client.id == fixture.client.id

    async def test_get_refresh_token_returns_none_for_unknown(self) -> None:
        """Returns None for an unknown refresh token [contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token]."""
        fixture = await self._fixture()
        assert await fixture.tokens.get_refresh_token("nope") is None

    async def test_get_refresh_token_finds_nothing_by_placeholder(self) -> None:
        """Finds nothing for the placeholder a secret prints, with a refresh token saved [contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token]."""
        fixture = await self._fixture()
        await fixture.tokens.save_refresh_token(self._member(fixture, None))
        assert await fixture.tokens.get_refresh_token(SECRET_PLACEHOLDER) is None, (
            "a store that saved str(token) instead of token.expose() keys every token by the"
            " placeholder"
        )

    # revoke

    async def test_revokes_by_access_token(self) -> None:
        """Revokes by access token string [contract:token-store/revoke/revokes-access-token-string]."""
        fixture = await self._fixture()
        access_token = str(uuid.uuid4())
        await fixture.tokens.save(
            Token(access_token=Secret(access_token), client=fixture.client, user=fixture.user)
        )
        assert await fixture.tokens.revoke(access_token, _ACCESS) is True
        assert await fixture.tokens.get_token(access_token) is None

    async def test_revokes_by_refresh_token(self) -> None:
        """Revokes by refresh token string when the hint is refresh_token [contract:token-store/revoke/revokes-refresh-token-string-hint]."""
        fixture = await self._fixture()
        token = replace(
            self._member(fixture, None), access_token_expires_at=None, refresh_token_expires_at=None
        )
        await fixture.tokens.save_refresh_token(token)
        assert await fixture.tokens.revoke(token.refresh_token.expose(), _REFRESH) is True
        assert await fixture.tokens.get_refresh_token(token.refresh_token.expose()) is None
        assert await fixture.tokens.get_token(token.access_token.expose()) is None

    async def test_revoke_returns_false_for_unknown(self) -> None:
        """Returns False for an unknown token string [contract:token-store/revoke/returns-false-unknown-token-string]."""
        fixture = await self._fixture()
        assert await fixture.tokens.revoke("missing", _ACCESS) is False

    async def test_revoke_answers_true_only_for_the_removing_call(self) -> None:
        """Answers True only for the call that removed a live token [contract:token-store/revoke/answers-true-only-call-removed]."""
        fixture = await self._fixture()
        token = Token(
            access_token=Secret(str(uuid.uuid4())), client=fixture.client, user=fixture.user
        )
        value = token.access_token.expose()
        assert await fixture.tokens.revoke(value, _ACCESS) is False, (
            "a token that was never saved was not revoked by this call; answering True makes a"
            " single-use check built on the result inert"
        )
        await fixture.tokens.save(token)
        assert await fixture.tokens.revoke(value, _ACCESS) is True
        assert await fixture.tokens.revoke(value, _ACCESS) is False

    async def test_revoke_claims_refresh_token_once_under_concurrency(self) -> None:
        """Claims a saved refresh token for exactly one of the concurrent callers [contract:token-store/revoke/claims-saved-refresh-token-exactly]."""
        fixture = await self._fixture()
        token = await self._saved_member(fixture, self.make_family_id())
        value = token.refresh_token.expose()

        async def revoke(_: int) -> bool:
            return await fixture.tokens.revoke(value, _REFRESH)

        claims = await race(revoke)
        assert sum(claims) == 1, (
            "revoke reports whether this call ended the token; one that reads then deletes"
            " answers True to every overlapping caller"
        )
        assert await fixture.tokens.get_refresh_token(value) is None

    # revoke_by_user

    async def test_revoke_by_user_ends_every_token_of_the_user(self) -> None:
        """Revokes every access and refresh token issued to the user and no one else's [contract:token-store/revokebyuser/revokes-every-access-refresh-token]."""
        fixture = await self._fixture()
        other = self.make_user(2)
        await self.add_user(fixture.services.user_service, other, "pw")
        first = await self._saved_member(fixture, self.make_family_id())
        second = await self._saved_member(fixture, self.make_family_id())
        access_only = Token(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=self._after(60),
            client=fixture.client,
            user=fixture.user,
        )
        await fixture.tokens.save(access_only)
        familyless = self._member(fixture, None)
        await fixture.tokens.save_refresh_token(familyless)
        others = replace(self._member(fixture, self.make_family_id()), user=other)
        await fixture.tokens.save_refresh_token(others)
        assert await fixture.tokens.revoke_by_user(fixture.user.id) is True
        for token in (first, second, familyless):
            assert not await self._is_live(fixture, token), (
                "revoke_by_user must end every refresh token and access token issued to the user"
            )
        assert await fixture.tokens.get_token(access_only.access_token.expose()) is None, (
            "revoke_by_user must end an access token issued without a refresh token"
        )
        assert await self._is_live(fixture, others), (
            "revoke_by_user must leave another user's tokens live"
        )
        assert await fixture.tokens.revoke_by_user(fixture.user.id) is False, (
            "revoke_by_user answers True only when it removed a live token"
        )

    async def test_revoke_by_user_keeps_families_revoked(self) -> None:
        """Keeps the user's families revoked after revoke_by_user [contract:token-store/revokebyuser/keeps-users-families-revoked-after]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        parent = await self._saved_member(fixture, family)
        successor = self._member(fixture, family)
        await fixture.tokens.revoke_by_user(fixture.user.id)
        assert await fixture.tokens.rotate(parent, successor) is None, (
            "a rotation after revoke_by_user must not succeed"
        )
        assert not await self._is_live(fixture, successor), (
            "a successor a rotation saves after revoke_by_user must be stored already revoked"
        )

    async def test_revoke_by_user_answers_false_without_tokens(self) -> None:
        """Answers False for a user with no tokens [contract:token-store/revokebyuser/answers-false-user-no-tokens]."""
        fixture = await self._fixture()
        assert await fixture.tokens.revoke_by_user("no-such-user") is False

    # revoke_code

    async def test_revoke_code_ends_every_token_of_the_code(self) -> None:
        """Revokes every token issued under a given authorization code [contract:token-store/revokecode/revokes-every-token-issued-under]."""
        fixture = await self._fixture()
        first = await self._issue_from_code(fixture, "shared-code")
        second = await self._issue_from_code(fixture, "shared-code")
        assert await fixture.tokens.revoke_code("shared-code") is True
        assert await fixture.tokens.get_token(first) is None
        assert await fixture.tokens.get_token(second) is None

    async def test_revoke_code_answers_false_for_an_unused_code(self) -> None:
        """Returns False when no tokens were issued for the code [contract:token-store/revokecode/returns-false-no-tokens-were]."""
        fixture = await self._fixture()
        assert await fixture.tokens.revoke_code("never-used") is False

    async def _other_client(self, fixture: _Fixture[ClientT, UserT]) -> ClientT:
        other = self.make_client(2)
        await self.add_client(fixture.services.client_service, other)
        return other

    async def test_revoke_code_refuses_another_client(self) -> None:
        """Revokes nothing for a client other than the one the code's tokens were issued to [contract:token-store/revokecode/revokes-nothing-client-other-than]."""
        self._require_client_check()
        fixture = await self._fixture()
        other = await self._other_client(fixture)
        access_token = await self._issue_from_code(fixture, "replayed-code")
        assert await fixture.tokens.revoke_code("replayed-code", other) is False, (
            "a client that could never have redeemed the code must not revoke what it issued"
        )
        assert await fixture.tokens.get_token(access_token) is not None

    async def test_revoke_code_revokes_for_the_issuing_client_after_a_refusal(self) -> None:
        """Revokes for the client the code's tokens were issued to, after another client was refused [contract:token-store/revokecode/revokes-client-codes-tokens-were]."""
        self._require_client_check()
        fixture = await self._fixture()
        other = await self._other_client(fixture)
        access_token = await self._issue_from_code(fixture, "replayed-code")
        await fixture.tokens.revoke_code("replayed-code", other)
        assert await fixture.tokens.revoke_code("replayed-code", fixture.client) is True
        assert await fixture.tokens.get_token(access_token) is None

    async def test_revoke_code_refuses_another_client_in_a_rotated_family(self) -> None:
        """Revokes nothing in a rotated family for another client [contract:token-store/revokecode/revokes-nothing-rotated-family-client]."""
        self._require_client_check()
        fixture = await self._fixture()
        other = await self._other_client(fixture)
        family = self.make_family_id()
        issued = replace(self._member(fixture, family), code=Secret("rotated-replayed-code"))
        await fixture.tokens.save_refresh_token(issued)
        rotated = self._member(fixture, family)
        await self._rotate(fixture, issued, rotated)
        assert await fixture.tokens.revoke_code("rotated-replayed-code", other) is False
        assert await self._is_live(fixture, rotated), (
            "the client check comes before any family is revoked"
        )

    async def test_revoke_code_ignores_the_presenting_client(self) -> None:
        """Names the gap of a store whose revoke_code ignores the presenting client; never passes [contract:token-store/revokecode/revokecode-ignores-presenting-client-any]."""
        if self.revoke_code_checks_client:
            pytest.skip("the store checks the presenting client, as it should")
        pytest.skip(
            "revoke_code ignores the presenting client: any client that presents a spent code"
            " revokes its tokens (revoke_code_checks_client is False)"
        )

    async def test_revoke_code_refuses_another_verifier(self) -> None:
        """Revokes nothing for a code_verifier_hash other than the one saved [contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than]."""
        self._require_verifier_check()
        fixture = await self._fixture()
        access_token = await self._issue_from_code(fixture, "bound-code", _verifier_hash())
        assert (
            await fixture.tokens.revoke_code("bound-code", fixture.client, _verifier_hash())
            is False
        ), "a replay without the verifier that redeemed the code must not revoke what it issued"
        assert await fixture.tokens.get_token(access_token) is not None

    async def test_revoke_code_revokes_for_the_saved_verifier_after_a_refusal(self) -> None:
        """Revokes for the code_verifier_hash saved, after another was refused [contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were]."""
        self._require_verifier_check()
        fixture = await self._fixture()
        verifier_hash = _verifier_hash()
        access_token = await self._issue_from_code(fixture, "bound-code", verifier_hash)
        await fixture.tokens.revoke_code("bound-code", fixture.client, _verifier_hash())
        assert await fixture.tokens.revoke_code("bound-code", fixture.client, verifier_hash) is True
        assert await fixture.tokens.get_token(access_token) is None

    async def test_revoke_code_refuses_another_client_with_the_saved_verifier(self) -> None:
        """Revokes nothing for another client that presents the saved code_verifier_hash [contract:token-store/revokecode/revokes-nothing-another-client-presents]."""
        self._require_verifier_check()
        self._require_client_check()
        fixture = await self._fixture()
        other = await self._other_client(fixture)
        verifier_hash = _verifier_hash()
        access_token = await self._issue_from_code(fixture, "bound-code", verifier_hash)
        assert await fixture.tokens.revoke_code("bound-code", other, verifier_hash) is False, (
            "a matching verifier does not lift the client check"
        )
        assert await fixture.tokens.get_token(access_token) is not None

    async def test_revoke_code_refuses_a_verifier_for_an_unbound_code(self) -> None:
        """Revokes nothing for a code_verifier_hash when none was saved [contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens]."""
        self._require_verifier_check()
        fixture = await self._fixture()
        access_token = await self._issue_from_code(fixture, "unbound-code")
        assert (
            await fixture.tokens.revoke_code("unbound-code", fixture.client, _verifier_hash())
            is False
        ), "a code redeemed without PKCE binds no verifier, so none can match it"
        assert await fixture.tokens.get_token(access_token) is not None

    async def test_revoke_code_revokes_a_bound_code_without_a_verifier(self) -> None:
        """Revokes a code saved with a code_verifier_hash when none is passed [contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none]."""
        self._require_verifier_check()
        fixture = await self._fixture()
        access_token = await self._issue_from_code(fixture, "bound-code", _verifier_hash())
        assert await fixture.tokens.revoke_code("bound-code", fixture.client) is True, (
            "the grant omits code_verifier_hash for a client that authenticated with its secret"
        )
        assert await fixture.tokens.get_token(access_token) is None

    async def test_revoke_code_refuses_another_verifier_in_a_rotated_family(self) -> None:
        """Revokes nothing in a rotated family for another code_verifier_hash [contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash]."""
        self._require_verifier_check()
        fixture = await self._fixture()
        family = self.make_family_id()
        issued = replace(
            self._member(fixture, family),
            code=Secret("rotated-bound-code"),
            code_verifier_hash=_verifier_hash(),
        )
        await fixture.tokens.save_refresh_token(issued)
        rotated = self._member(fixture, family)
        await self._rotate(fixture, issued, rotated)
        assert (
            await fixture.tokens.revoke_code("rotated-bound-code", fixture.client, _verifier_hash())
            is False
        )
        assert await self._is_live(fixture, rotated), (
            "the verifier check comes before any family is revoked"
        )

    async def test_revoke_code_ignores_the_presented_verifier(self) -> None:
        """Names the gap of a store whose revoke_code ignores the presented verifier; never passes [contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]."""
        if self.revoke_code_checks_verifier:
            pytest.skip("the store checks the presented verifier, as it should")
        pytest.skip(
            "revoke_code ignores the presented verifier: a replay that names a public client,"
            " with any verifier, revokes its spent code's tokens"
            " (revoke_code_checks_verifier is False)"
        )

    # Refresh-token rotation families

    async def test_keeps_a_revoked_refresh_token_findable(self) -> None:
        """Keeps a rotated-out refresh token findable, with its family [contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        token = await self._saved_member(fixture, family)
        await fixture.tokens.revoke(token.refresh_token.expose(), _REFRESH)
        assert await fixture.tokens.get_refresh_token(token.refresh_token.expose()) is None, (
            "a rotated-out token must no longer refresh"
        )
        revoked = await fixture.tokens.get_revoked_refresh_token(token.refresh_token.expose())
        assert revoked is not None, (
            "a revoked refresh token must stay findable; deleting the row turns a replay into an"
            " ordinary unknown token"
        )
        assert revoked.family_id == family

    async def test_does_not_report_a_live_token_as_revoked(self) -> None:
        """Does not report a live refresh token as revoked [contract:token-store/refresh-token-rotation/does-not-report-live-refresh]."""
        fixture = await self._fixture()
        token = await self._saved_member(fixture, self.make_family_id())
        assert (
            await fixture.tokens.get_revoked_refresh_token(token.refresh_token.expose()) is None
        ), "reporting a live token as revoked turns every legitimate refresh into a detected replay"

    async def test_revoked_lookup_returns_none_for_an_unknown_token(self) -> None:
        """Returns None for a refresh token that was never issued [contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was]."""
        fixture = await self._fixture()
        assert await fixture.tokens.get_revoked_refresh_token("never-issued") is None

    async def test_revoke_family_ends_every_live_member(self) -> None:
        """Revokes every live member of a replayed token's family [contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        first = await self._saved_member(fixture, family)
        second = await self._saved_member(fixture, family)
        assert await fixture.tokens.revoke_family(family) is True
        assert await fixture.tokens.get_refresh_token(first.refresh_token.expose()) is None
        assert await fixture.tokens.get_refresh_token(second.refresh_token.expose()) is None
        assert await fixture.tokens.get_token(second.access_token.expose()) is None, (
            "the family's access tokens die with it"
        )

    async def test_revoke_family_leaves_other_families(self) -> None:
        """Leaves other families untouched [contract:token-store/refresh-token-rotation/leaves-other-families-untouched]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        mine = await self._saved_member(fixture, family)
        theirs = await self._saved_member(fixture, self.make_family_id())
        await fixture.tokens.revoke_family(family)
        assert await fixture.tokens.get_refresh_token(mine.refresh_token.expose()) is None
        assert await fixture.tokens.get_refresh_token(theirs.refresh_token.expose()) is not None, (
            "one compromised family must not sign every other session out"
        )

    async def test_revoke_family_answers_false_without_live_tokens(self) -> None:
        """Returns False when the family has no live tokens [contract:token-store/refresh-token-rotation/returns-false-family-has-no]."""
        fixture = await self._fixture()
        assert await fixture.tokens.revoke_family(self.make_family_id()) is False

    async def test_rotate_spends_and_stamps_the_parent(self) -> None:
        """Rotates in one call: the parent is spent and stamped, the successor live [contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        parent = await self._saved_member(fixture, family)
        successor = self._member(fixture, family)
        before = self.clock.now()
        rotated = await fixture.tokens.rotate(parent, successor)
        assert rotated is not None
        assert rotated.refresh_token.expose() == successor.refresh_token.expose()
        refreshed = await fixture.tokens.get_refresh_token(successor.refresh_token.expose())
        assert refreshed is not None
        assert refreshed.family_id == family
        assert await fixture.tokens.get_token(successor.access_token.expose()) is not None
        assert await fixture.tokens.get_refresh_token(parent.refresh_token.expose()) is None
        assert await fixture.tokens.get_token(parent.access_token.expose()) is None, (
            "rotation ends the parent's access token"
        )
        tombstone = await fixture.tokens.get_revoked_refresh_token(parent.refresh_token.expose())
        assert tombstone is not None
        assert tombstone.family_id == family
        slack = timedelta(seconds=1)
        assert tombstone.rotated_at is not None, (
            "rotate must stamp rotated_at, or the replay grace and family revocation stop applying"
        )
        assert before - slack <= tombstone.rotated_at <= self.clock.now() + slack

    async def test_rotate_refuses_a_token_that_is_not_live(self) -> None:
        """Refuses to rotate a refresh token that is no longer live, persisting nothing [contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        parent = await self._saved_member(fixture, family)
        first = self._member(fixture, family)
        second = self._member(fixture, family)
        revoked_parent = await self._saved_member(fixture, family)
        third = self._member(fixture, family)
        await fixture.tokens.revoke(revoked_parent.refresh_token.expose(), _REFRESH)
        assert await fixture.tokens.rotate(parent, first) is not None
        assert await fixture.tokens.rotate(parent, second) is None, (
            "a refresh token is claimed once"
        )
        assert await fixture.tokens.rotate(revoked_parent, third) is None
        for refused in (second, third):
            refresh = refused.refresh_token.expose()
            assert await fixture.tokens.get_refresh_token(refresh) is None
            assert await fixture.tokens.get_token(refused.access_token.expose()) is None
            assert await fixture.tokens.get_revoked_refresh_token(refresh) is None

    async def test_finds_a_rotated_out_tokens_family(self) -> None:
        """Finds a rotated-out token's family, so revoking it ends the live successor [contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        rotated_out = await self._saved_member(fixture, family)
        successor = self._member(fixture, family)
        await self._rotate(fixture, rotated_out, successor)
        unrelated = await self._saved_member(fixture, self.make_family_id())
        tombstone = await fixture.tokens.get_revoked_refresh_token(
            rotated_out.refresh_token.expose()
        )
        assert tombstone is not None
        assert tombstone.family_id == family
        assert tombstone.rotated_at is not None, (
            "without family_id and rotated_at, a sign-out racing a refresh leaves the successor live"
        )
        assert tombstone.client.id == fixture.client.id, (
            "the endpoint revokes the family only for the client the token was issued to"
        )
        assert await fixture.tokens.revoke_family(family) is True
        assert await fixture.tokens.get_refresh_token(successor.refresh_token.expose()) is None
        assert await fixture.tokens.get_token(successor.access_token.expose()) is None
        assert await fixture.tokens.get_refresh_token(unrelated.refresh_token.expose()) is not None

    async def test_revoke_code_ends_rotated_successors(self) -> None:
        """Revokes the rotated successors of a replayed code's tokens, leaving other families live [contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        issued = replace(self._member(fixture, family), code=Secret("rotated-code"))
        await fixture.tokens.save_refresh_token(issued)
        rotated = self._member(fixture, family)
        await self._rotate(fixture, issued, rotated)
        latest = self._member(fixture, family)
        await self._rotate(fixture, rotated, latest)
        unrelated = await self._saved_member(fixture, self.make_family_id())
        assert await self._is_live(fixture, latest)
        assert await fixture.tokens.revoke_code("rotated-code", fixture.client) is True, (
            "the replay ended a live token, so the grant must report it"
        )
        assert await fixture.tokens.get_refresh_token(latest.refresh_token.expose()) is None, (
            "a rotated successor carries no code; revoke every live member of the code's families"
        )
        assert await fixture.tokens.get_token(latest.access_token.expose()) is None
        assert await fixture.tokens.has_live_refresh_token(family) is False
        assert (
            await fixture.tokens.get_refresh_token(unrelated.refresh_token.expose()) is not None
        ), "a replayed code must not end families it did not issue"

    async def test_revoke_leaves_rotated_at_unset(self) -> None:
        """Leaves rotated_at unset on a token revoked other than by rotation [contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked]."""
        fixture = await self._fixture()
        token = await self._saved_member(fixture, self.make_family_id())
        await fixture.tokens.revoke(token.refresh_token.expose(), _REFRESH)
        revoked = await fixture.tokens.get_revoked_refresh_token(token.refresh_token.expose())
        assert revoked is not None
        assert revoked.rotated_at is None, (
            "a revoked token that looks rotated gets the replay grace a signed-out session must"
            " never have"
        )

    async def test_reports_whether_a_family_is_live(self) -> None:
        """Reports whether a family still has a live refresh token [contract:token-store/refresh-token-rotation/reports-whether-family-still-has]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        other_family = self.make_family_id()
        token = await self._saved_member(fixture, family)
        await self._saved_member(fixture, other_family)
        assert await fixture.tokens.has_live_refresh_token(family) is True
        await fixture.tokens.revoke(token.refresh_token.expose(), _REFRESH)
        assert await fixture.tokens.has_live_refresh_token(family) is False, (
            "a family whose last token was revoked has no successor to protect"
        )
        assert await fixture.tokens.has_live_refresh_token(other_family) is True
        assert await fixture.tokens.has_live_refresh_token(self.make_family_id()) is False

    async def test_does_not_count_an_expired_token_as_live(self) -> None:
        """Does not count an expired refresh token as live [contract:token-store/refresh-token-rotation/does-not-count-expired-refresh]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        await self._saved_member(fixture, family, self._after(-1))
        assert await fixture.tokens.has_live_refresh_token(family) is False, (
            "an expired successor cannot be used, so a replay of its predecessor must not be"
            " excused as a straggler"
        )

    async def _rotate_out(
        self, fixture: _Fixture[ClientT, UserT], family: str
    ) -> tuple[RefreshToken[ClientT, UserT], RefreshToken[ClientT, UserT]]:
        parent = await self._saved_member(fixture, family)
        successor = self._member(fixture, family)
        await self._rotate(fixture, parent, successor)
        tombstone = await fixture.tokens.get_revoked_refresh_token(parent.refresh_token.expose())
        assert tombstone is not None
        assert tombstone.family_id == family
        assert tombstone.rotated_at is not None, (
            "a store that judges the replay grace must still return every rotated-out tombstone"
            " with its family and rotated_at"
        )
        return tombstone, successor

    async def test_returns_a_tombstone_inside_its_replay_grace(self) -> None:
        """Returns the tombstone of a token inside its replay grace, so revoking it ends the successor [contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay]."""
        fixture = await self._fixture()
        family = self.make_family_id()
        tombstone, successor = await self._rotate_out(fixture, family)
        assert await fixture.tokens.is_within_replay_grace(tombstone, 60) is True, (
            "a token rotated out a moment ago is inside a 60-second grace"
        )
        assert await fixture.tokens.revoke_family(family) is True
        assert await fixture.tokens.get_refresh_token(successor.refresh_token.expose()) is None

    async def test_judges_the_replay_grace_by_elapsed_time(self) -> None:
        """Judges a rotated-out token inside a one-second grace, then outside it once the second has passed [contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside]."""
        fixture = await self._fixture()
        tombstone, _ = await self._rotate_out(fixture, self.make_family_id())
        assert await fixture.tokens.is_within_replay_grace(tombstone, 1) is True, (
            "a token rotated out a moment ago is inside a one-second grace"
        )
        await self.advance(1.2)
        assert await fixture.tokens.is_within_replay_grace(tombstone, 1) is False, (
            "a grace that answers True regardless of elapsed time turns reuse detection off"
        )
        assert await fixture.tokens.is_within_replay_grace(tombstone, 3600) is True

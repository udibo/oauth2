"""The ``token-policy`` and ``token-generator`` contract suites."""

from __future__ import annotations

from typing import ClassVar

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.scope import Scope
from udibo.oauth2.server.services import (
    AccessTokenRequest,
    GrantScope,
    RefreshTokenRequest,
    RejectScope,
    TokenGenerator,
    TokenPolicy,
)
from udibo.oauth2.testing.contract._base import ModelFactory, contract_suite, text_of

__all__ = ["TokenGeneratorContract", "TokenPolicyContract"]


@contract_suite
class TokenPolicyContract(ModelFactory[ClientT, UserT]):
    """The shared ``token-policy`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_policy`. Set :attr:`supported_scope` to a scope the
    policy grants, and :attr:`clock` to the clock it dates expiries by.
    """

    supported_scope: ClassVar[str] = "read"
    """A scope the policy grants."""
    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_policy(self) -> TokenPolicy[ClientT, UserT]:
        """Return the policy under test."""
        raise NotImplementedError

    async def test_grants_supported_scope(self) -> None:
        """Grants a supported scope to a client and user [contract:token-policy/grants-supported-scope-client-user]."""
        policy = await self.make_policy()
        decision = await policy.accepted_scope(
            self.make_client(1), self.make_user(1), Scope(self.supported_scope)
        )
        assert not isinstance(decision, RejectScope)
        if isinstance(decision, GrantScope):
            assert str(decision.scope) == self.supported_scope

    async def test_accepts_scope_without_user(self) -> None:
        """Does not refuse a supported scope for a client with no user [contract:token-policy/accepts-scope-client-no-user]."""
        policy = await self.make_policy()
        decision = await policy.accepted_scope(
            self.make_client(1), None, Scope(self.supported_scope)
        )
        assert not isinstance(decision, RejectScope), (
            "scope must not be rejected for lack of a user"
        )

    async def test_dates_access_expiry_after_now(self) -> None:
        """Dates an access token's expiry after now, with and without a user [contract:token-policy/dates-access-expiry-after-now]."""
        policy = await self.make_policy()
        for user in (self.make_user(1), None):
            before = self.clock.now()
            expires_at = await policy.access_token_expires_at(
                self.make_client(1), user, Scope(self.supported_scope)
            )
            if expires_at is not None:
                assert expires_at > before

    async def test_dates_refresh_expiry_after_now(self) -> None:
        """Dates a refresh token's expiry after now [contract:token-policy/dates-refresh-expiry-after-now]."""
        policy = await self.make_policy()
        before = self.clock.now()
        expires_at = await policy.refresh_token_expires_at(
            self.make_client(1), self.make_user(1), Scope(self.supported_scope)
        )
        if expires_at is not None:
            assert expires_at > before

    async def test_ends_family_after_anchor(self) -> None:
        """Ends a family no earlier than its anchor [contract:token-policy/ends-family-after-anchor]."""
        policy = await self.make_policy()
        anchor = self.clock.now()
        expires_at = await policy.refresh_token_family_expires_at(
            self.make_client(1), self.make_user(1), anchor, Scope(self.supported_scope)
        )
        if expires_at is not None:
            assert expires_at > anchor


@contract_suite
class TokenGeneratorContract(ModelFactory[ClientT, UserT]):
    """The shared ``token-generator`` cases. Subclass it and implement :meth:`make_generator`."""

    async def make_generator(self) -> TokenGenerator[ClientT, UserT]:
        """Return the generator under test."""
        raise NotImplementedError

    async def test_unique_access_tokens(self) -> None:
        """Produces unique access tokens [contract:token-generator/produces-unique-access-tokens]."""
        generator = await self.make_generator()
        request = AccessTokenRequest(client=self.make_client(1), user=self.make_user(1))
        first = text_of(await generator.generate_access_token(request))
        second = text_of(await generator.generate_access_token(request))
        assert first
        assert first != second

    async def test_unique_refresh_tokens(self) -> None:
        """Produces unique refresh tokens [contract:token-generator/produces-unique-refresh-tokens]."""
        generator = await self.make_generator()
        request = RefreshTokenRequest(client=self.make_client(1), user=self.make_user(1))
        first = text_of(await generator.generate_refresh_token(request))
        second = text_of(await generator.generate_refresh_token(request))
        assert first
        assert first != second

    async def test_access_token_without_user(self) -> None:
        """Generates an access token for a client with no user [contract:token-generator/generates-access-token-client-no-user]."""
        generator = await self.make_generator()
        access_token = text_of(
            await generator.generate_access_token(AccessTokenRequest(client=self.make_client(1)))
        )
        assert access_token != ""

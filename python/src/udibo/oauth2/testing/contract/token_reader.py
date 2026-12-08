"""The ``token-reader`` contract suite: ``TokenReader.get_token``."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Generic

from udibo.oauth2.models import ClientT, UserT
from udibo.oauth2.secret import SECRET_PLACEHOLDER
from udibo.oauth2.server.services import TokenReader
from udibo.oauth2.testing.contract._base import contract_suite

__all__ = ["TokenReaderContract", "TokenReaderFixture"]


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenReaderFixture(Generic[ClientT, UserT]):
    """A reader with one token it must accept and some it must refuse.

    Attributes:
        reader: The reader under test.
        valid_access_token: A token the reader validates.
        client_id: The id of the client ``valid_access_token`` was issued to.
        user_id: The id of the user it was issued for; ``None`` for a machine token.
        scope: Its granted scope as a space-separated string, or ``None``.
        invalid_access_tokens: Tokens the reader must answer ``None`` for:
            expired, revoked or forged ones. The suite adds an unknown token
            and the secret placeholder.

    """

    reader: TokenReader[ClientT, UserT]
    valid_access_token: str
    client_id: str
    invalid_access_tokens: Sequence[str]
    user_id: str | None = None
    scope: str | None = None


@contract_suite
class TokenReaderContract(Generic[ClientT, UserT]):
    """The shared ``token-reader`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_fixture`, and :meth:`cleanup` when the fixture holds
    resources.
    """

    async def make_fixture(self) -> TokenReaderFixture[ClientT, UserT]:
        """Return a reader and the tokens to check it with."""
        raise NotImplementedError

    async def cleanup(self, fixture: TokenReaderFixture[ClientT, UserT]) -> None:
        """Release what :meth:`make_fixture` acquired."""

    async def test_echoes_the_access_token(self) -> None:
        """Echoes back the access token it was given [contract:token-reader/echoes-back-access-token-was]."""
        fixture = await self.make_fixture()
        try:
            token = await fixture.reader.get_token(fixture.valid_access_token)
        finally:
            await self.cleanup(fixture)
        assert token is not None
        assert token.access_token.expose() == fixture.valid_access_token

    async def test_projects_the_client(self) -> None:
        """Projects the client the token was issued to [contract:token-reader/projects-client-token-was-issued]."""
        fixture = await self.make_fixture()
        try:
            token = await fixture.reader.get_token(fixture.valid_access_token)
        finally:
            await self.cleanup(fixture)
        assert token is not None
        assert token.client.id == fixture.client_id

    async def test_projects_the_user(self) -> None:
        """Projects the user the token was issued for [contract:token-reader/projects-user-token-was-issued]."""
        fixture = await self.make_fixture()
        try:
            token = await fixture.reader.get_token(fixture.valid_access_token)
        finally:
            await self.cleanup(fixture)
        assert token is not None
        assert (None if token.user is None else token.user.id) == fixture.user_id

    async def test_exposes_the_granted_scope(self) -> None:
        """Exposes the granted scope [contract:token-reader/exposes-granted-scope]."""
        fixture = await self.make_fixture()
        try:
            token = await fixture.reader.get_token(fixture.valid_access_token)
        finally:
            await self.cleanup(fixture)
        assert token is not None
        assert (None if token.scope is None else str(token.scope)) == fixture.scope

    async def test_exposes_an_expiry_as_a_datetime(self) -> None:
        """Exposes an expiry as an aware datetime when the token carries one [contract:token-reader/exposes-expiry-date-token-carries]."""
        fixture = await self.make_fixture()
        try:
            token = await fixture.reader.get_token(fixture.valid_access_token)
        finally:
            await self.cleanup(fixture)
        assert token is not None
        expires_at = token.access_token_expires_at
        assert expires_at is None or (
            isinstance(expires_at, datetime) and expires_at.utcoffset() is not None
        ), "an expiry is a timezone-aware datetime"

    async def test_answers_none_for_tokens_it_cannot_validate(self) -> None:
        """Answers None for tokens it cannot validate [contract:token-reader/resolves-undefined-tokens-cannot-validate]."""
        fixture = await self.make_fixture()
        try:
            refused = [
                *fixture.invalid_access_tokens,
                f"unknown-{uuid.uuid4()}",
                SECRET_PLACEHOLDER,
            ]
            for access_token in refused:
                assert await fixture.reader.get_token(access_token) is None, (
                    f"expected {access_token!r} to be refused with None"
                )
        finally:
            await self.cleanup(fixture)

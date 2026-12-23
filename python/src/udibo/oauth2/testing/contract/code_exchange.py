"""The ``code-exchange`` contract suite: ``AuthorizationCodeTokenStore.exchange_code``."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import ClassVar, Generic, Protocol, TypeVar, cast

import pytest

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.errors import InvalidGrantError
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.http import Request
from udibo.oauth2.models import AuthorizationCode, Client, ClientT, Token, UserT
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.secret import Secret
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.authorization_services import AuthorizationServerServices
from udibo.oauth2.server.client_authentication import AuthenticatedClient
from udibo.oauth2.server.grants.authorization_code import AuthorizationCodeGrant
from udibo.oauth2.server.grants.grant import TokenRequest
from udibo.oauth2.server.services import (
    AuthorizationCodeService,
    AuthorizationCodeTokenStore,
    ClientService,
    CodeClaimed,
    CodeExchange,
    CodeExchanged,
    CodeRefused,
    UserService,
    default_token_policy,
    opaque_token_generator,
)
from udibo.oauth2.testing.contract._base import (
    CONCURRENT_CALLERS,
    ModelFactory,
    contract_suite,
    race,
)
from udibo.oauth2.testing.contract._hold import BarrierHold, settled_within, until_held

__all__ = ["CodeExchangeBarriers", "CodeExchangeContract", "CodeExchangeServices"]

_T = TypeVar("_T")


class CodeExchangeBarriers(Protocol):
    """Where the suite can pause a store's exchange."""

    async def after_claim(self) -> None:
        """Await this between the claim and the insert, inside the exchange's transaction.

        It returns at once unless a case is holding the exchange there, and it
        raises when the case forces the insert to fail.
        """
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class CodeExchangeServices(Generic[ClientT, UserT]):
    """The services one handle on the store provides."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    authorization_code_service: AuthorizationCodeService[ClientT, UserT]
    """The code store under test."""
    token_store: AuthorizationCodeTokenStore[ClientT, UserT]
    """The token store under test."""


class _Unpersistable:
    """An access token whose value cannot be read, so persisting it fails."""

    def expose(self) -> str:
        raise RuntimeError("forced persistence failure")


@dataclass(slots=True)
class _Fixture(Generic[ClientT, UserT]):
    services: CodeExchangeServices[ClientT, UserT]
    client: ClientT
    user: UserT
    hold: BarrierHold
    verifiers: dict[str, str]

    @property
    def codes(self) -> AuthorizationCodeService[ClientT, UserT]:
        return self.services.authorization_code_service

    @property
    def tokens(self) -> AuthorizationCodeTokenStore[ClientT, UserT]:
        return self.services.token_store


@contract_suite
class CodeExchangeContract(ModelFactory[ClientT, UserT]):
    """The shared ``code-exchange`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    ``make_services`` receives the :class:`CodeExchangeBarriers` the store's
    ``exchange_code`` awaits between its claim and its insert; the held cases
    pause it there. Only a store whose exchange never awaits between the two
    sets :attr:`exchange_awaits_barrier` to ``False``, which skips them.

    Implement :meth:`open_handle` (and :meth:`close_handle`) to run the
    independent-handle cases: each handle is a separate connection to the
    same store, as separate workers have.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    exchange_awaits_barrier: ClassVar[bool] = True
    """``True`` when the store awaits the barrier between claim and insert; only a store that never
    awaits there sets ``False``.
    """
    blocked_after: ClassVar[float] = 0.1
    """Seconds a held case waits for a racing call to block before it releases the hold."""
    revoke_code_checks_verifier: ClassVar[bool] = True
    """Whether ``revoke_code`` checks the verifier; leave ``True``, as ``False`` skips those cases.
    """
    supported_resource: ClassVar[str | None] = None
    """A resource the store keeps; ``None`` skips the resource cases."""

    async def make_services(
        self, barriers: CodeExchangeBarriers
    ) -> CodeExchangeServices[ClientT, UserT]:
        """Return fresh, empty services whose exchange awaits ``barriers.after_claim``."""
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
        """Register ``client``; the suite registers public clients, without a secret."""
        raise NotImplementedError

    async def open_handle(
        self, services: CodeExchangeServices[ClientT, UserT]
    ) -> CodeExchangeServices[ClientT, UserT]:
        """Open another handle on the store ``services`` uses."""
        raise NotImplementedError

    async def close_handle(self, services: CodeExchangeServices[ClientT, UserT]) -> None:
        """Close a handle :meth:`open_handle` returned."""

    def make_client(self, seq: int) -> ClientT:
        """Return a new client allowed the authorization code and refresh token grants."""
        return cast(
            "ClientT",
            Client(
                id=f"client-{seq}", grants=(GrantType.AUTHORIZATION_CODE, GrantType.REFRESH_TOKEN)
            ),
        )

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        hold = BarrierHold()
        services = await self.make_services(_Barriers(hold))
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "pw")
        await self.add_client(services.client_service, client)
        return _Fixture(services, client, user, hold, {})

    async def _saved_code(
        self,
        fixture: _Fixture[ClientT, UserT],
        codes: AuthorizationCodeService[ClientT, UserT] | None = None,
        *,
        pkce: bool = True,
    ) -> AuthorizationCode[ClientT, UserT]:
        codes = codes or fixture.codes
        client, user = fixture.client, fixture.user
        verifier = generate_code_verifier()
        authorization_code = AuthorizationCode(
            code=Secret.of(await codes.generate_code(client, user, None)),
            expires_at=await codes.expires_at(client, user, None),
            client=client,
            user=user,
            challenge=s256_challenge(verifier) if pkce else None,
            challenge_method="S256" if pkce else None,
        )
        if pkce:
            fixture.verifiers[authorization_code.code.expose()] = verifier
        await codes.save(authorization_code)
        return authorization_code

    def _token_for(
        self,
        fixture: _Fixture[ClientT, UserT],
        authorization_code: AuthorizationCode[ClientT, UserT],
    ) -> Token[ClientT, UserT]:
        verifier = fixture.verifiers.get(authorization_code.code.expose())
        return Token(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=self.clock.now() + timedelta(seconds=60),
            client=fixture.client,
            user=fixture.user,
            code=authorization_code.code,
            code_verifier_hash=None if verifier is None else sha256_hash(verifier),
        )

    async def _exchange(
        self,
        fixture: _Fixture[ClientT, UserT],
        authorization_code: AuthorizationCode[ClientT, UserT],
        token: Token[ClientT, UserT],
        tokens: AuthorizationCodeTokenStore[ClientT, UserT] | None = None,
    ) -> Token[ClientT, UserT] | None:
        exchange = await (tokens or fixture.tokens).exchange_code(
            authorization_code.code.expose(), authorization_code, token
        )
        assert not isinstance(exchange, CodeRefused), (
            f"exchange_code refused a token the suite expects it to save: {exchange.error}"
        )
        return exchange.token if isinstance(exchange, CodeExchanged) else None

    async def _live(
        self, fixture: _Fixture[ClientT, UserT], tokens: Sequence[Token[ClientT, UserT]]
    ) -> list[str]:
        found: list[str] = []
        for token in tokens:
            if await fixture.tokens.get_token(token.access_token.expose()) is not None:
                found.append(token.access_token.expose())
        return found

    async def _claimable(
        self,
        fixture: _Fixture[ClientT, UserT],
        authorization_code: AuthorizationCode[ClientT, UserT],
    ) -> bool:
        return await fixture.codes.get(authorization_code.code.expose()) is not None

    def _require_barrier(self) -> None:
        if not self.exchange_awaits_barrier:
            pytest.skip("exchange_code cannot be held (exchange_awaits_barrier is False)")

    async def test_claims_and_saves_in_one_call(self) -> None:
        """Claims the code and saves its token in one call, findable by the code [contract:code-exchange/claims-code-saves-token-call]."""
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        token = self._token_for(fixture, code)
        saved = await self._exchange(fixture, code, token)
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()
        assert not await self._claimable(fixture, code), "an exchanged code must be spent"
        assert await fixture.codes.revoke(code.code.expose()) is False
        assert await self._live(fixture, [token]) == [token.access_token.expose()]
        assert await fixture.tokens.revoke_code(code.code.expose(), fixture.client) is True, (
            "revoke_code must find the token exchange_code saved by its code"
        )
        assert await self._live(fixture, [token]) == []

    async def test_keeps_the_codes_resource(self) -> None:
        """Keeps the code's resource on the token it saves [contract:code-exchange/keeps-codes-resource-token-saves]."""
        resource = self.supported_resource
        if resource is None:
            pytest.skip("supported_resource is not set")
        fixture = await self._fixture()
        code = replace(await self._saved_code(fixture), resource=resource)
        token = replace(self._token_for(fixture, code), resource=resource)
        saved = await self._exchange(fixture, code, token)
        assert saved is not None
        assert saved.resource == resource
        read = await fixture.tokens.get_token(token.access_token.expose())
        assert read is not None
        assert read.resource == resource, (
            "a store must retain the binding, not just return its input"
        )

    async def test_revokes_for_the_saved_verifier(self) -> None:
        """Revokes the token it saved for the code_verifier_hash it was saved with [contract:code-exchange/revokes-token-saved-codeverifierhash-was]."""
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        token = self._token_for(fixture, code)
        await self._exchange(fixture, code, token)
        assert (
            await fixture.tokens.revoke_code(
                code.code.expose(), fixture.client, token.code_verifier_hash
            )
            is True
        ), "exchange_code must persist code_verifier_hash with the token"
        assert await self._live(fixture, [token]) == []

    async def test_keeps_the_verifier_so_revoke_code_checks_it(self) -> None:
        """Keeps the token's code_verifier_hash, so revoke_code refuses another verifier and revokes for its own [contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode]."""
        if not self.revoke_code_checks_verifier:
            pytest.skip("revoke_code_checks_verifier is False")
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        token = self._token_for(fixture, code)
        await self._exchange(fixture, code, token)
        other = sha256_hash(generate_code_verifier())
        assert (
            await fixture.tokens.revoke_code(code.code.expose(), fixture.client, other) is False
        ), "a replay that does not present the redeeming verifier must revoke nothing"
        assert await self._live(fixture, [token]) == [token.access_token.expose()]
        assert (
            await fixture.tokens.revoke_code(
                code.code.expose(), fixture.client, token.code_verifier_hash
            )
            is True
        )
        assert await self._live(fixture, [token]) == []

    async def test_revoke_code_ignores_the_presented_verifier(self) -> None:
        """Names the gap of a store whose revoke_code ignores the presented verifier; never passes [contract:code-exchange/revokecode-ignores-presented-verifier-replay]."""
        if self.revoke_code_checks_verifier:
            pytest.skip("the store checks the presented verifier, as it should")
        pytest.skip(
            "revoke_code ignores the presented verifier: a replay that names a public client,"
            " with any verifier, revokes the token exchange_code saved"
            " (revoke_code_checks_verifier is False)"
        )

    async def test_refuses_a_claimed_or_unknown_code(self) -> None:
        """Refuses a code that was already claimed or never stored, persisting nothing [contract:code-exchange/refuses-code-was-already-claimed]."""
        fixture = await self._fixture()
        claimed = await self._saved_code(fixture)
        await fixture.codes.revoke(claimed.code.expose())
        after_claim = self._token_for(fixture, claimed)
        unknown = replace(
            claimed,
            code=Secret.of(await fixture.codes.generate_code(fixture.client, fixture.user, None)),
        )
        for_unknown = self._token_for(fixture, unknown)
        first = await fixture.tokens.exchange_code(claimed.code.expose(), claimed, after_claim)
        second = await fixture.tokens.exchange_code(unknown.code.expose(), unknown, for_unknown)
        assert isinstance(first, CodeClaimed)
        assert isinstance(second, CodeClaimed)
        assert await self._live(fixture, [after_claim, for_unknown]) == []

    async def test_keys_on_the_presented_code(self) -> None:
        """Keys the claim and the saved token on the presented code, not the record's [contract:code-exchange/keys-claim-saved-token-presented]."""
        fixture = await self._fixture()
        presented = await self._saved_code(fixture)
        other = await self._saved_code(fixture)
        token = self._token_for(fixture, presented)
        exchange = await fixture.tokens.exchange_code(
            presented.code.expose(),
            replace(presented, code=other.code),
            replace(token, code=other.code),
        )
        assert isinstance(exchange, CodeExchanged)
        assert not await self._claimable(fixture, presented), "the presented code is spent"
        assert await self._claimable(fixture, other), (
            "a code the record names but nobody presented stays claimable"
        )
        assert await fixture.tokens.revoke_code(presented.code.expose(), fixture.client) is True, (
            "revoke_code must find the token by the presented code"
        )
        assert await fixture.tokens.get_token(token.access_token.expose()) is None

    async def test_concurrent_exchanges_give_one_token(self) -> None:
        """Gives concurrent exchanges of one code exactly one token [contract:code-exchange/gives-concurrent-exchanges-code-exactly]."""
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        tokens = [self._token_for(fixture, code) for _ in range(CONCURRENT_CALLERS)]

        async def exchange(caller: int) -> Token[ClientT, UserT] | None:
            return await self._exchange(fixture, code, tokens[caller])

        results = await race(exchange)
        assert sum(result is not None for result in results) == 1, (
            "exchange_code must claim its code once, however many callers race"
        )
        assert len(await self._live(fixture, tokens)) == 1

    async def test_refuses_a_second_exchange_while_the_first_is_held(self) -> None:
        """Refuses a second exchange that starts while the first is held after its claim [contract:code-exchange/refuses-second-exchange-starts-first]."""
        self._require_barrier()
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        first = self._token_for(fixture, code)
        second = self._token_for(fixture, code)
        fixture.hold.arm()
        held = asyncio.ensure_future(self._exchange(fixture, code, first))
        await until_held(fixture.hold, held, "exchange_code", "exchange_awaits_barrier")
        racing = asyncio.ensure_future(self._exchange(fixture, code, second))
        await settled_within(racing, self.blocked_after)
        fixture.hold.release()
        held_result = await held
        assert held_result is not None
        assert held_result.access_token.expose() == first.access_token.expose()
        assert await racing is None
        assert await self._live(fixture, [first, second]) == [first.access_token.expose()]

    def _code_grant(self, reuse_events: list[object]) -> AuthorizationCodeGrant[ClientT, UserT]:
        def on_code_reuse(event: object) -> None:
            reuse_events.append(event)

        return AuthorizationCodeGrant(
            require_pkce=False,
            require_client_authentication=False,
            on_code_reuse=on_code_reuse,
            clock=self.clock,
        )

    async def _redeem(
        self,
        fixture: _Fixture[ClientT, UserT],
        grant: AuthorizationCodeGrant[ClientT, UserT],
        authorization_code: AuthorizationCode[ClientT, UserT],
    ) -> Token[ClientT, UserT]:
        code = authorization_code.code.expose()
        body = Form(
            (
                ("grant_type", "authorization_code"),
                ("code", code),
                ("client_id", fixture.client.id),
                ("code_verifier", fixture.verifiers[code]),
            )
        )
        services = AuthorizationServerServices(
            client_service=fixture.services.client_service,
            token_service=fixture.tokens,
            authorization_code_service=fixture.codes,
            token_policy=default_token_policy(clock=self.clock),
            token_generator=opaque_token_generator(),
        )
        return await grant.token(
            TokenRequest(request=Request(method="POST", url="https://as.test/token"), body=body),
            services,
            AuthenticatedClient(client=fixture.client, method="none"),
            None,
        )

    async def test_revokes_the_exchanged_token_when_its_own_client_replays_the_code(self) -> None:
        """Revokes the exchanged token when the code's own client replays it through the grant [contract:code-exchange/revokes-exchanged-token-codes-own]."""
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        reuse_events: list[object] = []
        grant = self._code_grant(reuse_events)
        issued = await self._redeem(fixture, grant, code)
        with pytest.raises(InvalidGrantError):
            await self._redeem(fixture, grant, code)
        assert await self._live(fixture, [issued]) == [], (
            "a replayed code must revoke the token it was exchanged for"
        )
        assert len(reuse_events) == 1

    async def test_leaves_no_live_token_when_a_replay_lands_during_the_exchange(self) -> None:
        """Leaves no live token when the code is replayed through the grant while its exchange is in flight [contract:code-exchange/leaves-no-live-token-code]."""
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        reuse_events: list[object] = []
        grant = self._code_grant(reuse_events)
        if self.exchange_awaits_barrier:
            fixture.hold.arm()
            first = asyncio.ensure_future(self._redeem(fixture, grant, code))
            await until_held(fixture.hold, first, "exchange_code", "exchange_awaits_barrier")
            replay = asyncio.ensure_future(self._redeem(fixture, grant, code))
            await settled_within(replay, self.blocked_after)
            fixture.hold.release()
            outcomes = await asyncio.gather(first, replay, return_exceptions=True)
        else:
            outcomes = await asyncio.gather(
                self._redeem(fixture, grant, code),
                self._redeem(fixture, grant, code),
                return_exceptions=True,
            )
        for outcome in outcomes:
            if isinstance(outcome, BaseException) and not isinstance(outcome, InvalidGrantError):
                raise outcome
        issued = [outcome for outcome in outcomes if not isinstance(outcome, BaseException)]
        refused = [outcome for outcome in outcomes if isinstance(outcome, InvalidGrantError)]
        assert len(issued) == 1
        assert len(refused) == 1
        assert await self._live(fixture, issued) == [], (
            "a replay that lands while the exchange is between its claim and its insert must "
            "still leave no live token issued from the code: revoke_code has to see the token, "
            "or the replay has to wait for the exchange and lose the claim"
        )
        assert len(reuse_events) == 1

    async def test_does_not_hold_another_codes_exchange(self) -> None:
        """Does not hold an exchange of another code behind a held one [contract:code-exchange/does-not-hold-exchange-another]."""
        self._require_barrier()
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        token = self._token_for(fixture, code)
        other_code = await self._saved_code(fixture)
        other_token = self._token_for(fixture, other_code)
        fixture.hold.arm()
        exchange = asyncio.ensure_future(self._exchange(fixture, code, token))
        await until_held(fixture.hold, exchange, "exchange_code", "exchange_awaits_barrier")
        other = asyncio.ensure_future(self._exchange(fixture, other_code, other_token))
        settled = await settled_within(other, 5)
        fixture.hold.release()
        assert settled, (
            "the code lock must be keyed by code, so one login's exchange never waits on another's"
        )
        other_result = await other
        assert other_result is not None
        assert other_result.access_token.expose() == other_token.access_token.expose()
        result = await exchange
        assert result is not None
        assert result.access_token.expose() == token.access_token.expose()

    async def test_leaves_the_code_claimable_when_the_token_cannot_be_persisted(self) -> None:
        """Leaves the code claimable and persists nothing when the token cannot be persisted [contract:code-exchange/leaves-code-claimable-persists-nothing]."""
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        token = self._token_for(fixture, code)
        unpersistable = replace(token, access_token=cast("Secret", _Unpersistable()))
        try:
            result = await self._exchange(fixture, code, unpersistable)
        except Exception:  # noqa: BLE001 - a store may raise or answer; both must persist nothing
            result = None
        assert result is None
        assert await self._claimable(fixture, code), "a failed exchange must not spend its code"
        assert await fixture.tokens.get_token(token.access_token.expose()) is None
        retry = self._token_for(fixture, code)
        retried = await self._exchange(fixture, code, retry)
        assert retried is not None
        assert retried.access_token.expose() == retry.access_token.expose()

    async def test_rolls_the_claim_back_when_the_insert_fails(self) -> None:
        """Rolls the claim back when the insert fails after it [contract:code-exchange/rolls-claim-back-insert-fails]."""
        self._require_barrier()
        fixture = await self._fixture()
        code = await self._saved_code(fixture)
        token = self._token_for(fixture, code)
        fixture.hold.arm()
        exchange = asyncio.ensure_future(self._exchange(fixture, code, token))
        await until_held(fixture.hold, exchange, "exchange_code", "exchange_awaits_barrier")
        fixture.hold.fail(RuntimeError("forced insert failure"))
        try:
            result = await exchange
        except Exception:  # noqa: BLE001 - a store may raise or answer; both must roll back
            result = None
        assert result is None
        assert await self._claimable(fixture, code), (
            "the claim and the insert are one step: a failed insert must leave the code claimable"
        )
        assert await self._live(fixture, [token]) == []
        retry = self._token_for(fixture, code)
        retried = await self._exchange(fixture, code, retry)
        assert retried is not None, "a failed exchange must release the code"
        assert retried.access_token.expose() == retry.access_token.expose()

    # Independent handles

    def _runs_handles(self) -> bool:
        return type(self).open_handle is not CodeExchangeContract.open_handle

    def _require_handles(self) -> None:
        if not self._runs_handles():
            pytest.skip("open_handle is not implemented")

    async def _with_handles(
        self,
        fixture: _Fixture[ClientT, UserT],
        count: int,
        use: Callable[[list[CodeExchangeServices[ClientT, UserT]]], Awaitable[_T]],
    ) -> _T:
        handles: list[CodeExchangeServices[ClientT, UserT]] = []
        try:
            while len(handles) < count:
                handles.append(await self.open_handle(fixture.services))
            return await use(handles)
        finally:
            await asyncio.gather(*(self.close_handle(handle) for handle in handles))

    async def _saved_through_closed_handle(
        self, fixture: _Fixture[ClientT, UserT]
    ) -> AuthorizationCode[ClientT, UserT]:
        async def save(
            handles: list[CodeExchangeServices[ClientT, UserT]],
        ) -> AuthorizationCode[ClientT, UserT]:
            return await self._saved_code(
                fixture, handles[0].authorization_code_service, pkce=False
            )

        return await self._with_handles(fixture, 1, save)

    async def test_independent_handles_not_covered(self) -> None:
        """Not run across independent handles (open_handle is not implemented) [contract:code-exchange/independent-handles-not-covered]."""
        if self._runs_handles():
            pytest.skip("the independent-handle cases run")
        pytest.skip("a code's survival and single redemption across workers is not covered")

    async def test_exchanges_a_code_after_its_writer_closes(self) -> None:
        """Exchanges a code saved through one handle after that handle closes [contract:code-exchange/independent-handles/exchanges-code-after-writer-closes]."""
        self._require_handles()
        fixture = await self._fixture()
        code = await self._saved_through_closed_handle(fixture)
        token = self._token_for(fixture, code)

        async def exchange(
            handles: list[CodeExchangeServices[ClientT, UserT]],
        ) -> CodeExchange[Token[ClientT, UserT]]:
            return await handles[0].token_store.exchange_code(code.code.expose(), code, token)

        result = await self._with_handles(fixture, 1, exchange)
        assert isinstance(result, CodeExchanged), (
            "a code must outlive the worker connection that saved it"
        )
        assert await self._live(fixture, [token]) == [token.access_token.expose()]

    async def test_hands_a_code_to_one_of_several_handles(self) -> None:
        """Hands a code to exactly one of the independent handles exchanging it at once [contract:code-exchange/independent-handles/hands-code-exactly-n-handles]."""
        self._require_handles()
        fixture = await self._fixture()
        code = await self._saved_through_closed_handle(fixture)
        tokens = [self._token_for(fixture, code) for _ in range(CONCURRENT_CALLERS)]

        async def exchange_all(
            handles: list[CodeExchangeServices[ClientT, UserT]],
        ) -> list[CodeExchange[Token[ClientT, UserT]]]:
            return list(
                await asyncio.gather(
                    *(
                        handle.token_store.exchange_code(code.code.expose(), code, tokens[index])
                        for index, handle in enumerate(handles)
                    )
                )
            )

        exchanges = await self._with_handles(fixture, CONCURRENT_CALLERS, exchange_all)
        winners = [
            tokens[index].access_token.expose()
            for index, exchange in enumerate(exchanges)
            if isinstance(exchange, CodeExchanged)
        ]
        assert len(winners) == 1, (
            "workers with their own connections exchanging one code at once must not each"
            " receive a token"
        )
        assert sum(isinstance(exchange, CodeClaimed) for exchange in exchanges) == (
            CONCURRENT_CALLERS - 1
        )
        assert await self._live(fixture, tokens) == winners
        assert not await self._claimable(fixture, code)


@dataclass(frozen=True, slots=True)
class _Barriers:
    hold: BarrierHold

    async def after_claim(self) -> None:
        await self.hold.wait()

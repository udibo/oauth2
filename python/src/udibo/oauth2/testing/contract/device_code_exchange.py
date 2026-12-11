"""The ``device-code-exchange`` contract suite: ``DeviceCodeTokenStore.exchange_device_code``."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import ClassVar, Generic, Protocol, TypeVar, cast

import pytest

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.models import Client, ClientT, DeviceAuthorization, Token, UserT
from udibo.oauth2.secret import Secret
from udibo.oauth2.server.services import (
    ClientService,
    CodeClaimed,
    CodeExchange,
    CodeExchanged,
    CodeRefused,
    DeviceAuthorizationService,
    DeviceCodeTokenStore,
    UserService,
    device_authorization_key,
)
from udibo.oauth2.testing.contract._base import (
    CONCURRENT_CALLERS,
    ModelFactory,
    contract_suite,
    race,
)
from udibo.oauth2.testing.contract._hold import BarrierHold, settled_within, until_held

__all__ = [
    "DeviceCodeExchangeBarriers",
    "DeviceCodeExchangeContract",
    "DeviceCodeExchangeServices",
]

_T = TypeVar("_T")
_METHOD = "exchange_device_code"
_OPTION = "exchange_awaits_barrier"


class DeviceCodeExchangeBarriers(Protocol):
    """Where the suite can pause a store's device code exchange."""

    async def after_claim(self) -> None:
        """Await this between the claim and the insert, inside the exchange's transaction.

        It returns at once unless a case is holding the exchange there, and it
        raises when the case forces the insert to fail.
        """
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceCodeExchangeServices(Generic[ClientT, UserT]):
    """The services one handle on the store provides."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    device_authorization_service: DeviceAuthorizationService[ClientT, UserT]
    """The device authorization store under test."""
    token_store: DeviceCodeTokenStore[ClientT, UserT]
    """The token store under test."""


class _Unpersistable:
    def expose(self) -> str:
        raise RuntimeError("forced persistence failure")


@dataclass(frozen=True, slots=True)
class _Barriers:
    hold: BarrierHold

    async def after_claim(self) -> None:
        await self.hold.wait()


@dataclass(slots=True)
class _Fixture(Generic[ClientT, UserT]):
    services: DeviceCodeExchangeServices[ClientT, UserT]
    client: ClientT
    user: UserT
    hold: BarrierHold

    @property
    def devices(self) -> DeviceAuthorizationService[ClientT, UserT]:
        return self.services.device_authorization_service

    @property
    def tokens(self) -> DeviceCodeTokenStore[ClientT, UserT]:
        return self.services.token_store


@contract_suite
class DeviceCodeExchangeContract(ModelFactory[ClientT, UserT]):
    """The shared ``device-code-exchange`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    ``make_services`` receives the :class:`DeviceCodeExchangeBarriers` the
    store's exchange awaits between its claim and its insert. Only a store
    that never awaits between the two sets :attr:`exchange_awaits_barrier` to
    ``False``. Implement :meth:`open_handle` (and :meth:`close_handle`) to
    run the independent-handle cases.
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

    async def make_services(
        self, barriers: DeviceCodeExchangeBarriers
    ) -> DeviceCodeExchangeServices[ClientT, UserT]:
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
        self, services: DeviceCodeExchangeServices[ClientT, UserT]
    ) -> DeviceCodeExchangeServices[ClientT, UserT]:
        """Open another handle on the store ``services`` uses."""
        raise NotImplementedError

    async def close_handle(self, services: DeviceCodeExchangeServices[ClientT, UserT]) -> None:
        """Close a handle :meth:`open_handle` returned."""

    def make_client(self, seq: int) -> ClientT:
        """Return a new client allowed the device code grant."""
        return cast("ClientT", Client(id=f"client-{seq}", grants=(GrantType.DEVICE_CODE,)))

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        hold = BarrierHold()
        services = await self.make_services(_Barriers(hold))
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "pw")
        await self.add_client(services.client_service, client)
        return _Fixture(services, client, user, hold)

    async def _approved(
        self,
        fixture: _Fixture[ClientT, UserT],
        devices: DeviceAuthorizationService[ClientT, UserT] | None = None,
    ) -> DeviceAuthorization[ClientT, UserT]:
        devices = devices or fixture.devices
        client = fixture.client
        authorization: DeviceAuthorization[ClientT, UserT] = DeviceAuthorization(
            device_code=Secret.of(await devices.generate_device_code(client, None)),
            user_code=Secret.of(await devices.generate_user_code(client, None)),
            expires_at=await devices.expires_at(client, None),
            client=client,
            interval=devices.interval,
        )
        await devices.save(authorization)
        by_user_code = await devices.get_by_user_code(authorization.user_code.expose())
        assert by_user_code is not None, "get_by_user_code should resolve what was saved"
        await devices.approve(device_authorization_key(by_user_code), fixture.user)
        by_device_code = await devices.get_by_device_code(authorization.device_code.expose())
        assert by_device_code is not None, "get_by_device_code should resolve what was saved"
        return replace(by_device_code, user_code=authorization.user_code)

    def _token(self, fixture: _Fixture[ClientT, UserT]) -> Token[ClientT, UserT]:
        return Token(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=self.clock.now() + timedelta(seconds=60),
            client=fixture.client,
            user=fixture.user,
        )

    async def _exchange(
        self,
        fixture: _Fixture[ClientT, UserT],
        authorization: DeviceAuthorization[ClientT, UserT],
        token: Token[ClientT, UserT],
    ) -> Token[ClientT, UserT] | None:
        result = await fixture.tokens.exchange_device_code(
            authorization.device_code.expose(), authorization, token
        )
        assert not isinstance(result, CodeRefused), (
            f"exchange_device_code refused a token the suite expects it to save: {result.error}"
        )
        return result.token if isinstance(result, CodeExchanged) else None

    async def _live(
        self, fixture: _Fixture[ClientT, UserT], tokens: Sequence[Token[ClientT, UserT]]
    ) -> list[str]:
        found: list[str] = []
        for token in tokens:
            if await fixture.tokens.get_token(token.access_token.expose()) is not None:
                found.append(token.access_token.expose())
        return found

    async def _claimable(
        self, fixture: _Fixture[ClientT, UserT], authorization: DeviceAuthorization[ClientT, UserT]
    ) -> bool:
        found = await fixture.devices.get_by_device_code(authorization.device_code.expose())
        return found is not None

    def _require_barrier(self) -> None:
        if not self.exchange_awaits_barrier:
            pytest.skip("exchange_device_code cannot be held (exchange_awaits_barrier is False)")

    async def test_claims_by_both_codes_and_saves_in_one_call(self) -> None:
        """Claims the authorization by both codes and saves its token in one call [contract:device-code-exchange/claims-authorization-both-codes-saves]."""
        fixture = await self._fixture()
        authorization = await self._approved(fixture)
        token = self._token(fixture)
        saved = await self._exchange(fixture, authorization, token)
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()
        assert await self._live(fixture, [token]) == [token.access_token.expose()]
        assert not await self._claimable(fixture, authorization), (
            "an exchanged device code must be spent"
        )
        assert await fixture.devices.get_by_user_code(authorization.user_code.expose()) is None, (
            "an exchanged authorization must not resolve by its user code"
        )
        assert await fixture.devices.revoke(device_authorization_key(authorization)) is False

    async def test_refuses_a_claimed_authorization(self) -> None:
        """Refuses an authorization that was already claimed, persisting nothing [contract:device-code-exchange/refuses-authorization-was-already-claimed]."""
        fixture = await self._fixture()
        authorization = await self._approved(fixture)
        assert await fixture.devices.revoke(device_authorization_key(authorization)) is True
        token = self._token(fixture)
        result = await fixture.tokens.exchange_device_code(
            authorization.device_code.expose(), authorization, token
        )
        assert isinstance(result, CodeClaimed)
        assert await self._live(fixture, [token]) == []

    async def test_keys_on_the_presented_device_code(self) -> None:
        """Keys the claim on the presented device code, not the record's [contract:device-code-exchange/keys-claim-presented-device-code]."""
        fixture = await self._fixture()
        presented = await self._approved(fixture)
        other = await self._approved(fixture)
        result = await fixture.tokens.exchange_device_code(
            presented.device_code.expose(),
            replace(presented, device_code=other.device_code),
            self._token(fixture),
        )
        assert isinstance(result, CodeExchanged)
        assert not await self._claimable(fixture, presented), "the presented device code is spent"
        assert await self._claimable(fixture, other), (
            "a device code the record names but nobody presented stays claimable"
        )

    async def test_persists_one_token_for_concurrent_exchanges(self) -> None:
        """Persists exactly one token for concurrent exchanges of one device code [contract:device-code-exchange/persists-exactly-token-n-concurrent]."""
        fixture = await self._fixture()
        authorization = await self._approved(fixture)
        tokens = [self._token(fixture) for _ in range(CONCURRENT_CALLERS)]

        async def exchange(caller: int) -> Token[ClientT, UserT] | None:
            return await self._exchange(fixture, authorization, tokens[caller])

        results = await race(exchange)
        assert sum(result is not None for result in results) == 1, (
            "exchange_device_code must claim its authorization once"
        )
        assert len(await self._live(fixture, tokens)) == 1, "a losing exchange must persist nothing"

    async def test_refuses_a_second_exchange_while_the_first_is_held(self) -> None:
        """Refuses a second exchange that starts while the first is held after its claim [contract:device-code-exchange/refuses-second-exchange-starts-first]."""
        self._require_barrier()
        fixture = await self._fixture()
        authorization = await self._approved(fixture)
        first = self._token(fixture)
        second = self._token(fixture)
        fixture.hold.arm()
        held = asyncio.ensure_future(self._exchange(fixture, authorization, first))
        await until_held(fixture.hold, held, _METHOD, _OPTION)
        racing = asyncio.ensure_future(self._exchange(fixture, authorization, second))
        await settled_within(racing, self.blocked_after)
        fixture.hold.release()
        held_result = await held
        assert held_result is not None
        assert held_result.access_token.expose() == first.access_token.expose()
        assert await racing is None
        assert await self._live(fixture, [first, second]) == [first.access_token.expose()]

    async def test_leaves_the_authorization_claimable_when_the_token_cannot_be_persisted(
        self,
    ) -> None:
        """Leaves the authorization claimable and persists nothing when the token cannot be persisted [contract:device-code-exchange/leaves-authorization-claimable-persists-nothing]."""
        fixture = await self._fixture()
        authorization = await self._approved(fixture)
        token = self._token(fixture)
        unpersistable = replace(token, access_token=cast("Secret", _Unpersistable()))
        try:
            result = await self._exchange(fixture, authorization, unpersistable)
        except Exception:  # noqa: BLE001 - a store may raise or answer; both must persist nothing
            result = None
        assert result is None
        assert await self._claimable(fixture, authorization), (
            "a failed exchange must not spend the user's approval"
        )
        assert await fixture.tokens.get_token(token.access_token.expose()) is None
        retry = self._token(fixture)
        retried = await self._exchange(fixture, authorization, retry)
        assert retried is not None
        assert retried.access_token.expose() == retry.access_token.expose()

    async def test_rolls_the_claim_back_when_the_insert_fails(self) -> None:
        """Rolls the claim back when the insert fails after it [contract:device-code-exchange/rolls-claim-back-insert-fails]."""
        self._require_barrier()
        fixture = await self._fixture()
        authorization = await self._approved(fixture)
        token = self._token(fixture)
        fixture.hold.arm()
        call = asyncio.ensure_future(self._exchange(fixture, authorization, token))
        await until_held(fixture.hold, call, _METHOD, _OPTION)
        fixture.hold.fail(RuntimeError("forced insert failure"))
        try:
            result = await call
        except Exception:  # noqa: BLE001 - a store may raise or answer; both must roll back
            result = None
        assert result is None
        assert await self._claimable(fixture, authorization), (
            "the claim and the insert are one step: a failed insert must leave the authorization"
            " claimable"
        )
        assert await self._live(fixture, [token]) == []
        retry = self._token(fixture)
        retried = await self._exchange(fixture, authorization, retry)
        assert retried is not None
        assert retried.access_token.expose() == retry.access_token.expose()

    # Independent handles

    def _runs_handles(self) -> bool:
        return type(self).open_handle is not DeviceCodeExchangeContract.open_handle

    def _require_handles(self) -> None:
        if not self._runs_handles():
            pytest.skip("open_handle is not implemented")

    async def _with_handles(
        self,
        fixture: _Fixture[ClientT, UserT],
        count: int,
        use: Callable[[list[DeviceCodeExchangeServices[ClientT, UserT]]], Awaitable[_T]],
    ) -> _T:
        handles: list[DeviceCodeExchangeServices[ClientT, UserT]] = []
        try:
            while len(handles) < count:
                handles.append(await self.open_handle(fixture.services))
            return await use(handles)
        finally:
            await asyncio.gather(*(self.close_handle(handle) for handle in handles))

    async def _approved_through_closed_handle(
        self, fixture: _Fixture[ClientT, UserT]
    ) -> DeviceAuthorization[ClientT, UserT]:
        async def approve(
            handles: list[DeviceCodeExchangeServices[ClientT, UserT]],
        ) -> DeviceAuthorization[ClientT, UserT]:
            return await self._approved(fixture, handles[0].device_authorization_service)

        return await self._with_handles(fixture, 1, approve)

    async def test_independent_handles_not_covered(self) -> None:
        """Not run across independent handles (open_handle is not implemented) [contract:device-code-exchange/independent-handles-not-covered]."""
        if self._runs_handles():
            pytest.skip("the independent-handle cases run")
        pytest.skip(
            "an authorization's survival and single redemption across workers is not covered"
        )

    async def test_exchanges_after_the_approving_handle_closes(self) -> None:
        """Exchanges an authorization approved through one handle after that handle closes [contract:device-code-exchange/independent-handles/exchanges-authorization-after-writer-closes]."""
        self._require_handles()
        fixture = await self._fixture()
        authorization = await self._approved_through_closed_handle(fixture)
        token = self._token(fixture)

        async def exchange(
            handles: list[DeviceCodeExchangeServices[ClientT, UserT]],
        ) -> CodeExchange[Token[ClientT, UserT]]:
            return await handles[0].token_store.exchange_device_code(
                authorization.device_code.expose(), authorization, token
            )

        result = await self._with_handles(fixture, 1, exchange)
        assert isinstance(result, CodeExchanged), (
            "an approval must outlive the worker connection that saved it"
        )
        assert await self._live(fixture, [token]) == [token.access_token.expose()]

    async def test_hands_an_authorization_to_one_of_several_handles(self) -> None:
        """Hands an authorization to exactly one of the independent handles exchanging it at once [contract:device-code-exchange/independent-handles/hands-authorization-exactly-n-handles]."""
        self._require_handles()
        fixture = await self._fixture()
        authorization = await self._approved_through_closed_handle(fixture)
        tokens = [self._token(fixture) for _ in range(CONCURRENT_CALLERS)]

        async def exchange_all(
            handles: list[DeviceCodeExchangeServices[ClientT, UserT]],
        ) -> list[CodeExchange[Token[ClientT, UserT]]]:
            return list(
                await asyncio.gather(
                    *(
                        handle.token_store.exchange_device_code(
                            authorization.device_code.expose(), authorization, tokens[index]
                        )
                        for index, handle in enumerate(handles)
                    )
                )
            )

        results = await self._with_handles(fixture, CONCURRENT_CALLERS, exchange_all)
        winners = [
            tokens[index].access_token.expose()
            for index, result in enumerate(results)
            if isinstance(result, CodeExchanged)
        ]
        assert len(winners) == 1, (
            "workers with their own connections polling one device code at once must not each"
            " receive a token"
        )
        assert sum(isinstance(result, CodeClaimed) for result in results) == (
            CONCURRENT_CALLERS - 1
        )
        assert await self._live(fixture, tokens) == winners
        assert not await self._claimable(fixture, authorization)

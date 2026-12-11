"""The ``token-rotation`` contract suite: ``RefreshTokenStore.rotate`` under concurrency."""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import Any, ClassVar, Generic, Protocol, TypeVar, cast

import pytest

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.errors import InvalidGrantError
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.http import Request
from udibo.oauth2.models import Client, ClientT, RefreshToken, Token, UserT
from udibo.oauth2.secret import Secret
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.authorization_services import AuthorizationServerServices
from udibo.oauth2.server.client_authentication import AuthenticatedClient
from udibo.oauth2.server.grants.grant import TokenRequest
from udibo.oauth2.server.grants.refresh_token import RefreshTokenGrant
from udibo.oauth2.server.services import (
    ClientService,
    TokenTypeHint,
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
from udibo.oauth2.testing.contract.token_store import ContractTokenStore

__all__ = ["TokenRotationBarriers", "TokenRotationContract", "TokenRotationServices"]

_T = TypeVar("_T")


class TokenRotationBarriers(Protocol):
    """Where the suite can pause a store's rotation."""

    async def after_claim(self) -> None:
        """Await this between the claim and the insert, inside the rotation's transaction.

        It returns at once unless a case is holding the rotation there, and it
        raises when the case forces the insert to fail.
        """
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenRotationServices(Generic[ClientT, UserT]):
    """The services one handle on the store provides."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    token_store: ContractTokenStore[ClientT, UserT]
    """The token store under test."""


class _Unpersistable:
    """A refresh token whose value cannot be read, so persisting it fails."""

    def expose(self) -> str:
        raise RuntimeError("forced persistence failure")


@dataclass(slots=True)
class _Fixture(Generic[ClientT, UserT]):
    services: TokenRotationServices[ClientT, UserT]
    client: ClientT
    user: UserT
    hold: BarrierHold
    family: str
    other_family: str

    @property
    def tokens(self) -> ContractTokenStore[ClientT, UserT]:
        return self.services.token_store


@contract_suite
class TokenRotationContract(ModelFactory[ClientT, UserT]):
    """The shared ``token-rotation`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    ``make_services`` receives the :class:`TokenRotationBarriers` the store's
    ``rotate`` awaits between its claim and its insert; the held cases pause
    it there and race revocations and other rotations into the gap. Only a
    store whose rotation never awaits between the two sets
    :attr:`rotate_awaits_barrier` to ``False``: the held cases then skip and
    the revocation cases run the calls concurrently instead.

    Implement :meth:`open_handle` (and :meth:`close_handle`) to run the
    independent-handle cases: each handle is a separate connection to the
    same store, as separate workers have.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """
    rotate_awaits_barrier: ClassVar[bool] = True
    """``True`` when the store awaits the barrier inside a rotation; only a store that never awaits
    there sets ``False``.
    """
    blocked_after: ClassVar[float] = 0.1
    """Seconds a held case waits for a racing call to block before it releases the hold."""

    async def make_services(
        self, barriers: TokenRotationBarriers
    ) -> TokenRotationServices[ClientT, UserT]:
        """Return fresh, empty services whose rotation awaits ``barriers.after_claim``."""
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
        self, services: TokenRotationServices[ClientT, UserT]
    ) -> TokenRotationServices[ClientT, UserT]:
        """Open another handle on the store ``services`` uses."""
        raise NotImplementedError

    async def close_handle(self, services: TokenRotationServices[ClientT, UserT]) -> None:
        """Close a handle :meth:`open_handle` returned."""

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
        hold = BarrierHold()
        services = await self.make_services(_Barriers(hold))
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "pw")
        await self.add_client(services.client_service, client)
        return _Fixture(services, client, user, hold, self.make_family_id(), self.make_family_id())

    def _member(
        self, fixture: _Fixture[ClientT, UserT], family_id: str
    ) -> RefreshToken[ClientT, UserT]:
        now = self.clock.now()
        return RefreshToken(
            access_token=Secret(str(uuid.uuid4())),
            access_token_expires_at=now + timedelta(seconds=60),
            refresh_token=Secret(str(uuid.uuid4())),
            refresh_token_expires_at=now + timedelta(seconds=600),
            family_id=family_id,
            family_created_at=now - timedelta(seconds=60),
            client=fixture.client,
            user=fixture.user,
        )

    async def _saved_member(
        self, fixture: _Fixture[ClientT, UserT], family_id: str
    ) -> RefreshToken[ClientT, UserT]:
        token = self._member(fixture, family_id)
        await fixture.tokens.save_refresh_token(token)
        return token

    async def _rotate(
        self,
        fixture: _Fixture[ClientT, UserT],
        current: RefreshToken[ClientT, UserT],
        successor: RefreshToken[ClientT, UserT],
        tokens: ContractTokenStore[ClientT, UserT] | None = None,
    ) -> str | None:
        """Rotate, answering the saved successor's refresh token value, or ``None``."""
        rotated = await (tokens or fixture.tokens).rotate(current, successor)
        return None if rotated is None else rotated.refresh_token.expose()

    async def _live(
        self, fixture: _Fixture[ClientT, UserT], tokens: Sequence[RefreshToken[ClientT, UserT]]
    ) -> list[str]:
        """The refresh token values of ``tokens`` whose refresh or access token is still live."""
        found: list[str] = []
        for token in tokens:
            if (
                await fixture.tokens.get_refresh_token(token.refresh_token.expose()) is not None
                or await fixture.tokens.get_token(token.access_token.expose()) is not None
            ):
                found.append(token.refresh_token.expose())
        return found

    async def _live_of(self, fixture: _Fixture[ClientT, UserT], values: Sequence[str]) -> list[str]:
        return [
            value for value in values if await fixture.tokens.get_refresh_token(value) is not None
        ]

    def _require_barrier(self) -> None:
        if not self.rotate_awaits_barrier:
            pytest.skip("rotate cannot be held (rotate_awaits_barrier is False)")

    async def _until_held(
        self, fixture: _Fixture[ClientT, UserT], rotation: asyncio.Future[Any]
    ) -> None:
        await until_held(fixture.hold, rotation, "rotate", "rotate_awaits_barrier")

    async def _while_rotating(
        self,
        fixture: _Fixture[ClientT, UserT],
        current: RefreshToken[ClientT, UserT],
        successor: RefreshToken[ClientT, UserT],
        during: Callable[[], Awaitable[_T]],
    ) -> tuple[str | None, _T]:
        """Run ``during`` while a rotation is held after its claim, then let it finish."""
        if not self.rotate_awaits_barrier:
            rotated, concurrent = await asyncio.gather(
                self._rotate(fixture, current, successor), during()
            )
            return rotated, concurrent
        fixture.hold.arm()
        rotation = asyncio.ensure_future(self._rotate(fixture, current, successor))
        await self._until_held(fixture, rotation)
        held_other = asyncio.ensure_future(during())
        await settled_within(held_other, self.blocked_after)
        fixture.hold.release()
        rotated, revoked = await asyncio.gather(rotation, held_other)
        return rotated, revoked

    async def test_refuses_a_member_of_a_revoked_family(self) -> None:
        """Refuses to rotate a member of a family revoked before it began [contract:token-rotation/refuses-rotate-member-family-revoked]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        await fixture.tokens.revoke_family(fixture.family)
        assert await self._rotate(fixture, parent, successor) is None
        assert await self._live(fixture, [parent, successor]) == [], (
            "a rotation that starts after its family was revoked must not give the family a"
            " live member again"
        )

    async def test_family_revoked_during_a_rotation(self) -> None:
        """Leaves no live member when the family is revoked while a rotation is in flight [contract:token-rotation/leaves-no-live-member-family]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        rotated, _ = await self._while_rotating(
            fixture, parent, successor, lambda: fixture.tokens.revoke_family(fixture.family)
        )
        assert rotated in (None, successor.refresh_token.expose())
        assert await self._live(fixture, [parent, successor]) == [], (
            "revoke_family must wait for a rotation holding the family, or the successor that"
            " rotation commits afterwards stays live in a family the server revoked"
        )

    async def test_code_replayed_during_a_rotation(self) -> None:
        """Leaves no live member when the code that issued the family is replayed while a rotation is in flight [contract:token-rotation/leaves-no-live-member-code]."""
        fixture = await self._fixture()
        code = "replayed-while-rotating"
        parent = replace(self._member(fixture, fixture.family), code=Secret(code))
        await fixture.tokens.save_refresh_token(parent)
        successor = self._member(fixture, fixture.family)
        rotated, _ = await self._while_rotating(
            fixture, parent, successor, lambda: fixture.tokens.revoke_code(code, fixture.client)
        )
        assert rotated in (None, successor.refresh_token.expose())
        assert await self._live(fixture, [parent, successor]) == [], (
            "revoke_code must revoke the code's families as revoke_family does, waiting for a"
            " rotation holding one, or the successor that rotation commits afterwards stays"
            " live after the code's replay"
        )

    async def test_users_tokens_revoked_during_a_rotation(self) -> None:
        """Leaves no live member when the user's tokens are revoked while a rotation is in flight [contract:token-rotation/leaves-no-live-member-users]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        rotated, _ = await self._while_rotating(
            fixture, parent, successor, lambda: fixture.tokens.revoke_by_user(fixture.user.id)
        )
        assert rotated in (None, successor.refresh_token.expose())
        assert await self._live(fixture, [parent, successor]) == [], (
            "revoke_by_user must revoke each of the user's families as revoke_family does,"
            " waiting for a rotation holding one, or the successor that rotation commits"
            " afterwards stays live after the user's tokens were revoked"
        )

    async def test_rotated_out_token_revoked_during_a_rotation(self) -> None:
        """Leaves no live member when the rotated-out token is revoked while its rotation is in flight [contract:token-rotation/leaves-no-live-member-revoke]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        value = parent.refresh_token.expose()

        async def revoke_like_the_endpoint() -> None:
            if await fixture.tokens.revoke(value, TokenTypeHint.REFRESH_TOKEN):
                return
            tombstone = await fixture.tokens.get_revoked_refresh_token(value)
            if tombstone and tombstone.rotated_at and tombstone.family_id:
                await fixture.tokens.revoke_family(tombstone.family_id)

        rotated, _ = await self._while_rotating(
            fixture, parent, successor, revoke_like_the_endpoint
        )
        assert rotated in (None, successor.refresh_token.expose())
        assert await self._live(fixture, [parent, successor]) == [], (
            "revoke must either remove the token before a rotation claims it or answer False"
            " once the rotation's tombstone, with rotated_at and its family, is visible to"
            " get_revoked_refresh_token, or the revocation endpoint cannot reach the family"
            " and the successor stays live after the sign-out"
        )

    async def test_revokes_the_successor_of_an_earlier_rotation(self) -> None:
        """Revokes the successor of a rotation that committed before the family was revoked [contract:token-rotation/revokes-successor-rotation-committed-before]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        assert await self._rotate(fixture, parent, successor) == successor.refresh_token.expose()
        assert await fixture.tokens.revoke_family(fixture.family) is True
        assert await self._live(fixture, [parent, successor]) == []

    async def test_concurrent_rotations_give_one_successor(self) -> None:
        """Gives concurrent rotations of one refresh token exactly one successor [contract:token-rotation/gives-concurrent-rotations-refresh-token]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successors = [self._member(fixture, fixture.family) for _ in range(CONCURRENT_CALLERS)]

        async def rotate(caller: int) -> str | None:
            return await self._rotate(fixture, parent, successors[caller])

        results = await race(rotate)
        assert sum(result is not None for result in results) == 1, (
            "rotate must claim its parent once, however many callers race"
        )
        assert len(await self._live(fixture, [parent, *successors])) == 1

    async def test_refuses_a_second_rotation_while_the_first_is_held(self) -> None:
        """Refuses a second rotation that starts while the first is held after its claim [contract:token-rotation/refuses-second-rotation-starts-first]."""
        self._require_barrier()
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        first = self._member(fixture, fixture.family)
        second = self._member(fixture, fixture.family)
        held, racing = await self._while_rotating(
            fixture, parent, first, lambda: self._rotate(fixture, parent, second)
        )
        assert held == first.refresh_token.expose()
        assert racing is None
        assert await self._live(fixture, [parent, first, second]) == [first.refresh_token.expose()]

    def _observe(
        self,
        fixture: _Fixture[ClientT, UserT],
        before_rotate: Callable[[], Awaitable[None]] | None = None,
    ) -> tuple[AuthorizationServerServices[ClientT, UserT], list[str]]:
        """Grant services over the store that record issued refresh tokens and may pause rotate."""
        issued: list[str] = []
        opaque = opaque_token_generator()

        class Generator:
            async def generate_access_token(self, request: Any, /) -> str | Secret:
                return await opaque.generate_access_token(request)

            async def generate_refresh_token(self, request: Any, /) -> str | Secret:
                value = await opaque.generate_refresh_token(request)
                issued.append(Secret.of(value).expose())
                return value

        services = AuthorizationServerServices(
            client_service=fixture.services.client_service,
            token_service=cast(
                "Any", _Observed(fixture.tokens, before_rotate) if before_rotate else fixture.tokens
            ),
            token_policy=default_token_policy(clock=self.clock),
            token_generator=cast("Any", Generator()),
        )
        return services, issued

    def _refresh_grant(self, reuse_events: list[object]) -> RefreshTokenGrant[ClientT, UserT]:
        def on_token_reuse(event: object) -> None:
            reuse_events.append(event)

        return RefreshTokenGrant(on_token_reuse=on_token_reuse, clock=self.clock)

    async def _refresh(
        self,
        fixture: _Fixture[ClientT, UserT],
        grant: RefreshTokenGrant[ClientT, UserT],
        services: AuthorizationServerServices[ClientT, UserT],
        refresh_token: str,
    ) -> Token[ClientT, UserT]:
        body = Form((("grant_type", "refresh_token"), ("refresh_token", refresh_token)))
        return await grant.token(
            TokenRequest(request=Request(method="POST", url="https://as.test/token"), body=body),
            services,
            AuthenticatedClient(client=fixture.client, method="none"),
            None,
        )

    async def test_answers_a_refresh_that_loses_the_claim_with_invalid_grant(self) -> None:
        """Answers a refresh that loses the claim to a concurrent one with invalid_grant, keeping the winner's successor [contract:token-rotation/answers-refresh-loses-claim-concurrent]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        held: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        release = asyncio.Event()
        rotations = 0

        async def before_rotate() -> None:
            nonlocal rotations
            rotations += 1
            if rotations == 1:
                held.set_result(None)
                await release.wait()

        services, issued = self._observe(fixture, before_rotate)
        reuse_events: list[object] = []
        grant = self._refresh_grant(reuse_events)
        value = parent.refresh_token.expose()
        first = asyncio.ensure_future(self._refresh(fixture, grant, services, value))
        waiting: set[asyncio.Future[Any]] = {first, held}
        await asyncio.wait(waiting, return_when=asyncio.FIRST_COMPLETED)
        assert held.done(), "the refresh grant settled without calling rotate"
        second = await self._refresh(fixture, grant, services, value)
        release.set()
        with pytest.raises(InvalidGrantError):
            await first
        assert reuse_events == [], "losing the claim is a race, not a replay of a rotated-out token"
        assert isinstance(second, RefreshToken)
        assert await self._live_of(fixture, [value, *issued]) == [second.refresh_token.expose()]

    async def test_answers_a_replay_during_a_held_rotation_without_revoking_the_family(
        self,
    ) -> None:
        """Answers a replay that arrives while a rotation is held after its claim with invalid_grant, without revoking the family [contract:token-rotation/answers-replay-arrives-rotation-held]."""
        self._require_barrier()
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        services, issued = self._observe(fixture)
        reuse_events: list[object] = []
        grant = self._refresh_grant(reuse_events)
        value = parent.refresh_token.expose()
        fixture.hold.arm()
        first = asyncio.ensure_future(self._refresh(fixture, grant, services, value))
        await self._until_held(fixture, first)
        replay = asyncio.ensure_future(self._refresh(fixture, grant, services, value))
        await settled_within(replay, self.blocked_after)
        fixture.hold.release()
        first_outcome, replay_outcome = await asyncio.gather(first, replay, return_exceptions=True)
        if isinstance(first_outcome, BaseException):
            raise first_outcome
        assert isinstance(replay_outcome, InvalidGrantError), replay_outcome
        assert reuse_events == [], (
            "a replay inside the claim-to-insert gap found no live successor and was taken for theft"
        )
        assert isinstance(first_outcome, RefreshToken)
        assert await self._live_of(fixture, [value, *issued]) == [
            first_outcome.refresh_token.expose()
        ]

    async def test_does_not_hold_another_familys_rotation(self) -> None:
        """Does not hold a rotation in another family behind a held one [contract:token-rotation/does-not-hold-rotation-another]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        other_parent = await self._saved_member(fixture, fixture.other_family)
        other_successor = self._member(fixture, fixture.other_family)
        if not self.rotate_awaits_barrier:
            rotated, other_rotated = await asyncio.gather(
                self._rotate(fixture, parent, successor),
                self._rotate(fixture, other_parent, other_successor),
            )
            assert rotated == successor.refresh_token.expose()
            assert other_rotated == other_successor.refresh_token.expose()
            return
        fixture.hold.arm()
        rotation = asyncio.ensure_future(self._rotate(fixture, parent, successor))
        await self._until_held(fixture, rotation)
        other = asyncio.ensure_future(self._rotate(fixture, other_parent, other_successor))
        settled = await settled_within(other, 5)
        fixture.hold.release()
        assert settled, (
            "the family lock must be keyed by family, so one login's rotation never waits on"
            " another's"
        )
        assert await other == other_successor.refresh_token.expose()
        assert await rotation == successor.refresh_token.expose()

    async def test_leaves_the_parent_live_when_the_successor_cannot_be_persisted(self) -> None:
        """Leaves the parent live and persists nothing when the successor cannot be persisted [contract:token-rotation/leaves-parent-live-persists-nothing]."""
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        unpersistable = replace(successor, refresh_token=cast("Secret", _Unpersistable()))
        try:
            result = await fixture.tokens.rotate(parent, unpersistable)
        except Exception:  # noqa: BLE001 - a store may raise or answer; both must persist nothing
            result = None
        assert result is None
        assert await fixture.tokens.get_refresh_token(parent.refresh_token.expose()) is not None, (
            "a failed rotation must not spend its parent"
        )
        assert await fixture.tokens.get_token(successor.access_token.expose()) is None
        retry = self._member(fixture, fixture.family)
        assert await self._rotate(fixture, parent, retry) == retry.refresh_token.expose()

    async def test_rolls_the_claim_back_when_the_insert_fails(self) -> None:
        """Rolls the claim back when the insert fails after it [contract:token-rotation/rolls-claim-back-insert-fails]."""
        self._require_barrier()
        fixture = await self._fixture()
        parent = await self._saved_member(fixture, fixture.family)
        successor = self._member(fixture, fixture.family)
        fixture.hold.arm()
        rotation = asyncio.ensure_future(self._rotate(fixture, parent, successor))
        await self._until_held(fixture, rotation)
        fixture.hold.fail(RuntimeError("forced insert failure"))
        try:
            result = await rotation
        except Exception:  # noqa: BLE001 - a store may raise or answer; both must roll back
            result = None
        assert result is None
        assert await fixture.tokens.get_refresh_token(parent.refresh_token.expose()) is not None, (
            "the claim and the insert are one step: a failed insert must leave the parent live"
        )
        assert await self._live(fixture, [successor]) == []
        assert (
            await fixture.tokens.get_revoked_refresh_token(successor.refresh_token.expose()) is None
        )
        retry = self._member(fixture, fixture.family)
        assert await self._rotate(fixture, parent, retry) == retry.refresh_token.expose(), (
            "a failed rotation must release the family"
        )

    # Independent handles

    def _runs_handles(self) -> bool:
        return type(self).open_handle is not TokenRotationContract.open_handle

    def _require_handles(self) -> None:
        if not self._runs_handles():
            pytest.skip("open_handle is not implemented")

    async def _with_handles(
        self,
        fixture: _Fixture[ClientT, UserT],
        count: int,
        use: Callable[[list[TokenRotationServices[ClientT, UserT]]], Awaitable[_T]],
    ) -> _T:
        handles: list[TokenRotationServices[ClientT, UserT]] = []
        try:
            while len(handles) < count:
                handles.append(await self.open_handle(fixture.services))
            return await use(handles)
        finally:
            await asyncio.gather(*(self.close_handle(handle) for handle in handles))

    async def _saved_through_closed_handle(
        self, fixture: _Fixture[ClientT, UserT]
    ) -> RefreshToken[ClientT, UserT]:
        token = self._member(fixture, fixture.family)

        async def save(handles: list[TokenRotationServices[ClientT, UserT]]) -> None:
            await handles[0].token_store.save_refresh_token(token)

        await self._with_handles(fixture, 1, save)
        return token

    async def test_independent_handles_not_covered(self) -> None:
        """Not run across independent handles (open_handle is not implemented) [contract:token-rotation/independent-handles-not-covered]."""
        if self._runs_handles():
            pytest.skip("the independent-handle cases run")
        pytest.skip("a refresh token's survival and single rotation across workers is not covered")

    async def test_rotates_a_token_after_its_writer_closes(self) -> None:
        """Rotates a refresh token saved through one handle after that handle closes [contract:token-rotation/independent-handles/rotates-token-after-writer-closes]."""
        self._require_handles()
        fixture = await self._fixture()
        parent = await self._saved_through_closed_handle(fixture)
        successor = self._member(fixture, fixture.family)

        async def rotate(handles: list[TokenRotationServices[ClientT, UserT]]) -> str | None:
            return await self._rotate(fixture, parent, successor, handles[0].token_store)

        assert await self._with_handles(fixture, 1, rotate) == successor.refresh_token.expose(), (
            "a refresh token must outlive the worker connection that saved it"
        )
        assert await self._live_of(
            fixture, [parent.refresh_token.expose(), successor.refresh_token.expose()]
        ) == [successor.refresh_token.expose()]

    async def test_gives_one_successor_across_handles(self) -> None:
        """Gives a refresh token exactly one successor across independent handles rotating it at once [contract:token-rotation/independent-handles/one-successor-n-handles]."""
        self._require_handles()
        fixture = await self._fixture()
        parent = await self._saved_through_closed_handle(fixture)
        successors = [self._member(fixture, fixture.family) for _ in range(CONCURRENT_CALLERS)]

        async def rotate_all(
            handles: list[TokenRotationServices[ClientT, UserT]],
        ) -> list[str | None]:
            return list(
                await asyncio.gather(
                    *(
                        self._rotate(fixture, parent, successors[index], handle.token_store)
                        for index, handle in enumerate(handles)
                    )
                )
            )

        results = await self._with_handles(fixture, CONCURRENT_CALLERS, rotate_all)
        assert sum(result is not None for result in results) == 1, (
            "workers with their own connections rotating one refresh token at once must not each"
            " mint a successor"
        )
        assert len(await self._live(fixture, [parent, *successors])) == 1


class _Observed:
    """The store, with ``rotate`` awaiting a hook first."""

    def __init__(self, target: object, before_rotate: Callable[[], Awaitable[None]]) -> None:
        self._target = target
        self._before_rotate = before_rotate

    async def rotate(self, current: object, successor: object, /) -> object:
        await self._before_rotate()
        return await cast("Any", self._target).rotate(current, successor)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._target, name)


@dataclass(frozen=True, slots=True)
class _Barriers:
    hold: BarrierHold

    async def after_claim(self) -> None:
        await self.hold.wait()

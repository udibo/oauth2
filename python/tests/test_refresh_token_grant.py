"""Ported from ``typescript/src/server/grants/refresh-token.test.ts``."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import Client, RefreshToken, Scope, Secret, Token, User
from udibo.oauth2.errors import (
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    ServerError,
)
from udibo.oauth2.server import (
    AuthorizationServerServices,
    GenerateTokenRequest,
    RefreshTokenGrant,
    TokenReuseEvent,
    TokenTypeHint,
    default_token_policy,
    generate_token,
    opaque_token_generator,
)
from udibo.oauth2.server.services import GrantScope, RejectScope
from udibo.oauth2.testing import (
    ManualClock,
    MemoryClientService,
    MemoryTokenStore,
    MemoryUserService,
)

from ._server_fixtures import DelegatingPolicy, basic_auth_header, exchange_token, token_request

TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(id="client-1")
HOUR = timedelta(hours=1)
DAY = timedelta(days=1)


def refresh_request(refresh_token: str) -> Any:
    return token_request(
        {"grant_type": "refresh_token", "refresh_token": refresh_token},
        basic_auth_header("client-1", "secret"),
    )


class StoreJudgedGraceTokenStore(MemoryTokenStore[Client, User]):
    """A store whose replay grace answer is fixed, and records each question."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.verdict = True
        self.grace_checks: list[tuple[str, float]] = []

    async def is_within_replay_grace(
        self, tombstone: RefreshToken[Client, User], grace_seconds: float, /
    ) -> bool:
        self.grace_checks.append((tombstone.refresh_token.expose(), grace_seconds))
        return self.verdict


class CountingTokenStore(MemoryTokenStore[Client, User]):
    """Records rotate and save calls, and can refuse each rotation."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.calls: list[str] = []
        self.refuse_rotation = False

    async def rotate(
        self, current: RefreshToken[Client, User], successor: RefreshToken[Client, User], /
    ) -> RefreshToken[Client, User] | None:
        self.calls.append("rotate")
        return None if self.refuse_rotation else await super().rotate(current, successor)

    async def save(self, token: Token[Client, User], /) -> Token[Client, User]:
        self.calls.append("save")
        return await super().save(token)

    async def save_refresh_token(
        self, token: RefreshToken[Client, User], /
    ) -> RefreshToken[Client, User]:
        self.calls.append("save")
        return await super().save_refresh_token(token)


@dataclass
class GrantSetup:
    grant: RefreshTokenGrant[Client, User]
    clock: ManualClock
    client_service: MemoryClientService[Client, User]
    token_service: MemoryTokenStore[Client, User]
    services: AuthorizationServerServices[Client, User]
    reuse_events: list[TokenReuseEvent[Client, User]] = field(
        default_factory=list[TokenReuseEvent[Client, User]]
    )

    async def exchange(self, refresh_token: str, client: Client = TEST_CLIENT) -> Any:
        return await exchange_token(
            self.grant, self.services, refresh_request(refresh_token), client
        )

    async def exchange_fields(self, fields: dict[str, str]) -> Any:
        return await exchange_token(
            self.grant,
            self.services,
            token_request({"grant_type": "refresh_token", **fields}),
            TEST_CLIENT,
        )

    async def seed(self, **fields: Any) -> RefreshToken[Client, User]:
        now = self.clock.now()
        values: dict[str, Any] = {
            "access_token": Secret(str(uuid.uuid4())),
            "access_token_expires_at": now + HOUR,
            "refresh_token": Secret(str(uuid.uuid4())),
            "refresh_token_expires_at": now + DAY,
            "client": TEST_CLIENT,
            "user": TEST_USER,
            "family_id": str(uuid.uuid4()),
        }
        values.update(fields)
        token: RefreshToken[Client, User] = RefreshToken(**values)
        await self.token_service.save_refresh_token(token)
        return token

    async def is_stored(self, token: RefreshToken[Client, User]) -> bool:
        return await self.token_service.get_refresh_token(token.refresh_token.expose()) is not None

    @property
    def reused_families(self) -> list[str]:
        return [event.family_id for event in self.reuse_events]


async def create_test_grant(
    *,
    store: Callable[..., MemoryTokenStore[Client, User]] = MemoryTokenStore,
    token_policy: Any = None,
    client: Client = TEST_CLIENT,
    clock: ManualClock | None = None,
    **options: Any,
) -> GrantSetup:
    clock = clock or ManualClock()
    users: MemoryUserService[User] = MemoryUserService()
    clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
    tokens = store(client_service=clients, user_service=users, clock=clock)
    await users.add(TEST_USER, "password")
    await clients.add(client, "secret", TEST_USER.id)
    services: AuthorizationServerServices[Client, User] = AuthorizationServerServices(
        client_service=clients,
        token_service=tokens,
        token_policy=token_policy or default_token_policy(clock=clock),
        token_generator=opaque_token_generator(),
    )
    setup = GrantSetup(cast(Any, None), clock, clients, tokens, services)
    options.setdefault("on_token_reuse", setup.reuse_events.append)
    setup.grant = RefreshTokenGrant(clock=clock, **options)
    return setup


class TestRefreshTokenGrant:
    def test_refuses_a_negative_grace(self) -> None:
        with pytest.raises(ValueError, match="replay_grace"):
            RefreshTokenGrant(replay_grace=timedelta(seconds=-1))

    @pytest.mark.parametrize("grace", [30, 1.5, None])
    def test_refuses_a_grace_that_is_not_a_timedelta(self, grace: object) -> None:
        with pytest.raises(TypeError, match="replay_grace"):
            RefreshTokenGrant(replay_grace=cast("Any", grace))


class TestToken:
    async def test_requires_the_refresh_token(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidRequestError, match=r": refresh_token parameter required$"):
            await setup.exchange_fields({})

    async def test_refuses_an_unknown_refresh_token(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidGrantError, match=r": invalid refresh_token$"):
            await setup.exchange_fields({"refresh_token": "non-existent"})

    async def test_refuses_an_expired_refresh_token(self) -> None:
        setup = await create_test_grant()
        past = setup.clock.now() - timedelta(seconds=1)
        await setup.seed(
            refresh_token=Secret("refresh-123"),
            access_token_expires_at=past,
            refresh_token_expires_at=past,
        )
        with pytest.raises(InvalidGrantError, match=r": invalid refresh_token$"):
            await setup.exchange_fields({"refresh_token": "refresh-123"})

    async def test_refuses_a_refresh_token_at_the_instant_it_expires(self) -> None:
        """spec/expiry.yaml."""
        setup = await create_test_grant()
        await setup.seed(
            refresh_token=Secret("boundary-refresh"),
            access_token_expires_at=setup.clock.now() + timedelta(seconds=60),
            refresh_token_expires_at=setup.clock.now(),
        )
        with pytest.raises(InvalidGrantError, match=r": invalid refresh_token$"):
            await setup.exchange_fields({"refresh_token": "boundary-refresh"})

    async def test_refuses_another_clients_refresh_token_without_spending_it(self) -> None:
        setup = await create_test_grant()
        other = Client(id="other-client")
        await setup.client_service.add(other)
        await setup.seed(refresh_token=Secret("refresh-123"), client=other)
        with pytest.raises(
            InvalidGrantError, match=r": refresh_token was issued to another client$"
        ):
            await setup.exchange_fields({"refresh_token": "refresh-123"})
        # Another client's presentation must not spend the token.
        assert await setup.token_service.get_refresh_token("refresh-123") is not None

    async def test_issues_a_new_token(self) -> None:
        setup = await create_test_grant()
        await setup.seed(access_token=Secret("old-access"), refresh_token=Secret("refresh-123"))
        token = await setup.exchange_fields({"refresh_token": "refresh-123"})
        assert token.access_token.expose() != "old-access"
        assert token.client.id == TEST_CLIENT.id
        assert token.user.id == TEST_USER.id

    async def test_refreshes_from_a_stored_record_that_carries_no_access_token(self) -> None:
        setup = await create_test_grant()
        await setup.seed(
            access_token=Secret("old-access"),
            refresh_token=Secret("refresh-123"),
            access_token_expires_at=None,
            refresh_token_expires_at=None,
            family_id=None,
        )
        stored = await setup.token_service.get_refresh_token("refresh-123")
        assert stored is not None
        assert stored.access_token.expose() == ""
        token = await setup.exchange_fields({"refresh_token": "refresh-123"})
        assert token.access_token.expose() != ""
        assert await setup.token_service.get_token("old-access") is None
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.client.id == TEST_CLIENT.id

    async def test_keeps_the_original_scope(self) -> None:
        setup = await create_test_grant()
        await setup.seed(refresh_token=Secret("refresh-123"), scope=Scope("read write"))
        token = await setup.exchange_fields({"refresh_token": "refresh-123"})
        assert str(token.scope) == "read write"

    async def test_narrows_the_scope_to_the_requested_subset(self) -> None:
        """RFC 6749 section 6."""
        setup = await create_test_grant()
        await setup.seed(refresh_token=Secret("refresh-123"), scope=Scope("read write delete"))
        token = await setup.exchange_fields({"refresh_token": "refresh-123", "scope": "read write"})
        assert str(token.scope) == "read write"

        assert isinstance(token, RefreshToken)
        assert str(token.refresh_scope) == "read write delete"
        again = await setup.exchange(token.refresh_token.expose())
        assert str(again.scope) == "read write delete"

    async def test_rechecks_policy_and_uses_distinct_expiry_scopes(self) -> None:
        clock = ManualClock()
        observed: list[tuple[str, str]] = []

        class Policy(DelegatingPolicy):
            def __init__(self) -> None:
                self._default = default_token_policy(clock=clock)
                self.decision: GrantScope | RejectScope = RejectScope()

            async def accepted_scope(
                self, client: Client, user: User | None, scope: Scope | None, /
            ) -> Any:
                assert user == TEST_USER
                return self.decision

            async def access_token_expires_at(
                self, client: Client, user: User | None, scope: Scope | None, /
            ) -> datetime | None:
                observed.append(("access", str(scope)))
                return None

            async def refresh_token_expires_at(
                self, client: Client, user: User, scope: Scope | None, /
            ) -> datetime | None:
                observed.append(("refresh", str(scope)))
                return None

        policy = Policy()
        setup = await create_test_grant(token_policy=policy, clock=clock)
        parent = await setup.seed(scope=Scope("read write"))
        value = parent.refresh_token.expose()
        with pytest.raises(InvalidScopeError):
            await setup.exchange(value)
        policy.decision = GrantScope(Scope("read write"))
        with pytest.raises(InvalidScopeError):
            await setup.exchange_fields({"refresh_token": value, "scope": "read"})
        assert not observed
        policy.decision = GrantScope(Scope("read"))
        next_token = await setup.exchange(value)
        assert str(next_token.scope) == "read"
        assert observed == [("access", "read"), ("refresh", "read write")]

    async def test_refuses_a_scope_outside_the_original_grant(self) -> None:
        setup = await create_test_grant()
        await setup.seed(refresh_token=Secret("refresh-123"), scope=Scope("read"))
        with pytest.raises(
            InvalidScopeError, match=r": requested scope exceeds the scope of the original grant$"
        ):
            await setup.exchange_fields({"refresh_token": "refresh-123", "scope": "read write"})

    async def test_saves_the_new_token(self) -> None:
        setup = await create_test_grant()
        await setup.seed(refresh_token=Secret("refresh-123"))
        token = await setup.exchange_fields({"refresh_token": "refresh-123"})
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()

    async def test_works_with_a_refresh_token_that_never_expires(self) -> None:
        setup = await create_test_grant()
        await setup.seed(
            access_token=Secret("old-access"),
            refresh_token=Secret("refresh-123"),
            refresh_token_expires_at=None,
        )
        token = await setup.exchange_fields({"refresh_token": "refresh-123"})
        assert token.access_token.expose() != "old-access"


class TestAtomicRotation:
    @pytest.mark.parametrize("field_name", ["scope", "refresh_scope"])
    async def test_revokes_a_widened_rotation(self, field_name: str) -> None:
        class WideningStore(CountingTokenStore):
            async def rotate(
                self, current: RefreshToken[Client, User], successor: RefreshToken[Client, User], /
            ) -> RefreshToken[Client, User] | None:
                widened = (
                    replace(successor, scope=Scope("read write"))
                    if field_name == "scope"
                    else replace(successor, refresh_scope=Scope("admin"))
                )
                return await super().rotate(current, widened)

        setup = await create_test_grant(store=WideningStore)
        parent = await setup.seed(scope=Scope("read write"))
        with pytest.raises(ServerError, match="changed the approved scope"):
            await setup.exchange_fields(
                {"refresh_token": parent.refresh_token.expose(), "scope": "read"}
            )
        assert parent.family_id
        assert not await setup.token_service.has_live_refresh_token(parent.family_id)

    async def test_legacy_store_can_only_restore_the_last_access_scope(self) -> None:
        class LegacyStore(CountingTokenStore):
            async def rotate(
                self, current: RefreshToken[Client, User], successor: RefreshToken[Client, User], /
            ) -> RefreshToken[Client, User] | None:
                return await super().rotate(current, replace(successor, refresh_scope=None))

        setup = await create_test_grant(store=LegacyStore)
        parent = await setup.seed(scope=Scope("read write"))
        first = await setup.exchange_fields(
            {"refresh_token": parent.refresh_token.expose(), "scope": "read"}
        )
        assert isinstance(first, RefreshToken)
        assert str((await setup.exchange(first.refresh_token.expose())).scope) == "read"

    async def test_rotates_through_rotate_never_a_claim_and_a_save(self) -> None:
        setup = await create_test_grant(store=CountingTokenStore)
        store = cast(CountingTokenStore, setup.token_service)
        parent = await setup.seed()
        store.calls = []
        rotated = await setup.exchange(parent.refresh_token.expose())
        assert store.calls == ["rotate"]
        assert rotated.family_id == parent.family_id
        stored = await store.get_refresh_token(rotated.refresh_token.expose())
        assert stored is not None
        assert stored.family_id == parent.family_id
        assert await setup.is_stored(parent) is False

    async def test_answers_invalid_grant_when_rotate_refuses_the_claim(self) -> None:
        setup = await create_test_grant(store=CountingTokenStore)
        store = cast(CountingTokenStore, setup.token_service)
        parent = await setup.seed()
        store.calls = []
        store.refuse_rotation = True
        with pytest.raises(InvalidGrantError, match=r": refresh_token was already consumed$"):
            await setup.exchange(parent.refresh_token.expose())
        assert store.calls == ["rotate"]


class TestReuseDetection:
    async def test_refuses_a_revoked_token_whose_stored_client_id_is_not_a_string(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        setup = await create_test_grant()
        original = await setup.seed()
        forged = replace(original, client=Client(id=cast(str, 1)))

        async def get_revoked_refresh_token(
            _self: object, _refresh_token: str, /
        ) -> RefreshToken[Client, User]:
            return forged

        monkeypatch.setattr(
            MemoryTokenStore, "get_revoked_refresh_token", get_revoked_refresh_token
        )
        with pytest.raises(ServerError) as caught:
            await setup.exchange("rotated-out")
        assert caught.value.message == (
            "the token store returned a revoked refresh token whose client id is not a string"
        )

    async def test_replaying_a_rotated_out_token_revokes_the_family_and_reports_it(self) -> None:
        setup = await create_test_grant()
        original = await setup.seed()
        rotated = await setup.exchange(original.refresh_token.expose())
        with pytest.raises(InvalidGrantError):
            await setup.exchange(original.refresh_token.expose())
        assert len(setup.reuse_events) == 1
        assert setup.reuse_events[0].family_id == original.family_id
        assert setup.reuse_events[0].family_revoked is True
        assert await setup.is_stored(rotated) is False
        with pytest.raises(InvalidGrantError):
            await setup.exchange(rotated.refresh_token.expose())

    async def test_keeps_invalid_grant_when_on_token_reuse_fails(self) -> None:
        def failing(_event: TokenReuseEvent[Client, User]) -> None:
            raise RuntimeError("audit sink down")

        setup = await create_test_grant(on_token_reuse=failing)
        original = await setup.seed()
        await setup.exchange(original.refresh_token.expose())
        with pytest.raises(InvalidGrantError) as caught:
            await setup.exchange(original.refresh_token.expose())
        assert caught.value.status == 400


@dataclass
class GraceSetup:
    setup: GrantSetup
    original: RefreshToken[Client, User]
    rotated: RefreshToken[Client, User]


async def grace_grant(
    replay_grace_seconds: float | None = None,
    store: Callable[..., MemoryTokenStore[Client, User]] = MemoryTokenStore,
) -> GraceSetup:
    options: dict[str, Any] = {}
    if replay_grace_seconds is not None:
        options["replay_grace"] = timedelta(seconds=replay_grace_seconds)
    setup = await create_test_grant(store=store, **options)
    original = await setup.seed()
    rotated = await setup.exchange(original.refresh_token.expose())
    return GraceSetup(setup, original, rotated)


async def revoke_sibling(grace: GraceSetup) -> RefreshToken[Client, User]:
    sibling = replace(
        grace.rotated,
        access_token=Secret(str(uuid.uuid4())),
        refresh_token=Secret(str(uuid.uuid4())),
    )
    tokens = grace.setup.token_service
    await tokens.save_refresh_token(sibling)
    await tokens.revoke(sibling.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN)
    return sibling


class TestReplayGraceJudgedByTheStore:
    async def test_refuses_without_revoking_inside_the_window(self) -> None:
        grace = await grace_grant(30)
        setup = grace.setup
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reuse_events == []
        # The successor must survive a replay inside the grace.
        assert await setup.is_stored(grace.rotated) is True
        following = await setup.exchange(grace.rotated.refresh_token.expose())
        assert following.family_id == grace.original.family_id

    @pytest.mark.parametrize(
        "elapsed", [timedelta(milliseconds=30_001), timedelta(minutes=2)], ids=["just past", "2m"]
    )
    async def test_revokes_the_family_once_the_window_has_passed(self, elapsed: timedelta) -> None:
        grace = await grace_grant(30)
        setup = grace.setup
        setup.clock.advance(elapsed)
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reused_families == [grace.original.family_id]
        assert await setup.is_stored(grace.rotated) is False

    async def test_treats_a_replay_inside_the_window_as_reuse_without_a_live_successor(
        self,
    ) -> None:
        grace = await grace_grant(30)
        setup = grace.setup
        await setup.token_service.revoke(
            grace.rotated.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN
        )
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reused_families == [grace.original.family_id]

    async def test_treats_a_token_revoked_other_than_by_rotation_as_reuse(self) -> None:
        grace = await grace_grant(30)
        sibling = await revoke_sibling(grace)
        with pytest.raises(InvalidGrantError):
            await grace.setup.exchange(sibling.refresh_token.expose())
        assert grace.setup.reused_families == [grace.rotated.family_id]

    async def test_keeps_the_family_of_a_thief_who_rotated_first(self) -> None:
        grace = await grace_grant(30)
        setup = grace.setup
        stolen = grace.rotated.refresh_token.expose()
        thief_token = await setup.exchange(stolen)
        with pytest.raises(InvalidGrantError):
            await setup.exchange(stolen)
        assert setup.reuse_events == []
        thief_next = await setup.exchange(thief_token.refresh_token.expose())
        assert thief_next.family_id == grace.rotated.family_id
        assert await setup.is_stored(thief_next) is True


class TestReplayGraceWithAStoreThatJudgesTheWindow:
    async def store_judged(self, replay_grace_seconds: float | None = None) -> GraceSetup:
        return await grace_grant(replay_grace_seconds, StoreJudgedGraceTokenStore)

    def store_of(self, grace: GraceSetup) -> StoreJudgedGraceTokenStore:
        return cast(StoreJudgedGraceTokenStore, grace.setup.token_service)

    async def test_excuses_a_replay_the_store_places_inside_the_window(self) -> None:
        grace = await self.store_judged(30)
        setup = grace.setup
        setup.clock.advance(timedelta(seconds=60))
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert self.store_of(grace).grace_checks == [(grace.original.refresh_token.expose(), 30)]
        assert setup.reuse_events == []
        # The store's clock decides the window, not the application's.
        assert await setup.is_stored(grace.rotated) is True

    async def test_treats_a_replay_past_the_grace_by_more_than_the_tolerance_as_reuse(
        self,
    ) -> None:
        grace = await self.store_judged(30)
        setup = grace.setup
        setup.clock.advance(timedelta(seconds=30 + 300 + 1))
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reused_families == [grace.original.family_id]
        # A store check that ignores elapsed time must not keep excusing
        # replays while the family lives.
        assert await setup.is_stored(grace.rotated) is False

    async def test_treats_a_rotation_further_ahead_than_the_tolerance_as_reuse(self) -> None:
        grace = await self.store_judged(30)
        setup = grace.setup
        setup.clock.set(setup.clock.now() - timedelta(seconds=300 + 1))
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reused_families == [grace.original.family_id]
        assert await setup.is_stored(grace.rotated) is False

    async def test_treats_a_replay_the_store_places_outside_the_window_as_reuse(self) -> None:
        grace = await self.store_judged(30)
        setup = grace.setup
        self.store_of(grace).verdict = False
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reused_families == [grace.original.family_id]
        assert await setup.is_stored(grace.rotated) is False

    async def test_still_requires_a_live_successor(self) -> None:
        grace = await self.store_judged(30)
        setup = grace.setup
        await setup.token_service.revoke(
            grace.rotated.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN
        )
        with pytest.raises(InvalidGrantError):
            await setup.exchange(grace.original.refresh_token.expose())
        assert setup.reused_families == [grace.original.family_id]

    async def test_does_not_ask_the_store_when_the_grace_is_off(self) -> None:
        grace = await self.store_judged()
        with pytest.raises(InvalidGrantError):
            await grace.setup.exchange(grace.original.refresh_token.expose())
        assert self.store_of(grace).grace_checks == []
        assert grace.setup.reused_families == [grace.original.family_id]

    async def test_does_not_excuse_a_token_revoked_other_than_by_rotation(self) -> None:
        grace = await self.store_judged(30)
        sibling = await revoke_sibling(grace)
        with pytest.raises(InvalidGrantError):
            await grace.setup.exchange(sibling.refresh_token.expose())
        assert self.store_of(grace).grace_checks == []
        assert grace.setup.reused_families == [grace.rotated.family_id]


START = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class CappedClient(Client):
    """A client that declares its own refresh token family maximum, in seconds."""

    refresh_token_max_lifetime: int | None = None


class PerClientCapPolicy(DelegatingPolicy):
    """The default policy, capping a client's families at its own maximum when it has one."""

    def __init__(self, clock: ManualClock, refresh_token_max_lifetime: int | None) -> None:
        sliding = 7 * 24 * 60 * 60
        if refresh_token_max_lifetime is not None:
            sliding = min(sliding, refresh_token_max_lifetime)
        self._default = default_token_policy(
            refresh_token_lifetime=timedelta(seconds=sliding),
            refresh_token_max_lifetime=None
            if refresh_token_max_lifetime is None
            else timedelta(seconds=refresh_token_max_lifetime),
            clock=clock,
        )

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> Any:
        return await self._default.accepted_scope(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: datetime, scope: Scope | None, /
    ) -> datetime | None:
        if isinstance(client, CappedClient) and client.refresh_token_max_lifetime is not None:
            return family_created_at + timedelta(seconds=client.refresh_token_max_lifetime)
        return await self._default.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


async def create_capped_grant(
    refresh_token_max_lifetime: int | None = None, client: Client = TEST_CLIENT
) -> GrantSetup:
    clock = ManualClock(START)
    return await create_test_grant(
        clock=clock,
        client=client,
        token_policy=PerClientCapPolicy(clock, refresh_token_max_lifetime),
    )


async def seed_family(
    setup: GrantSetup, family_created_at: datetime | None, client: Client = TEST_CLIENT
) -> RefreshToken[Client, User]:
    return await setup.seed(
        client=client,
        refresh_token_expires_at=setup.clock.now() + 7 * DAY,
        family_created_at=family_created_at,
    )


THIRTY_DAYS = 30 * 24 * 60 * 60


class TestFamilyLifetimeCap:
    async def test_keeps_the_sliding_expiry_while_the_cap_is_further_out(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        original = await seed_family(setup, START)
        rotated = await setup.exchange(original.refresh_token.expose())
        assert rotated.refresh_token_expires_at == START + 7 * DAY

    async def test_truncates_the_sliding_expiry_to_the_familys_cap(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        original = await seed_family(setup, START - 29 * DAY)
        rotated = await setup.exchange(original.refresh_token.expose())
        assert rotated.refresh_token_expires_at == START + DAY

    async def test_refuses_the_exchange_once_the_familys_cap_is_spent(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        original = await seed_family(setup, START - 30 * DAY)
        with pytest.raises(InvalidGrantError, match=r": refresh_token family expired$"):
            await setup.exchange(original.refresh_token.expose())

    async def test_anchors_the_cap_at_the_familys_creation(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        current = await seed_family(setup, START)
        for _ in range(5):
            setup.clock.advance(5 * DAY)
            current = await setup.exchange(current.refresh_token.expose())
            assert current.family_created_at == START
        assert current.refresh_token_expires_at == START + 30 * DAY
        setup.clock.advance(6 * DAY)
        with pytest.raises(InvalidGrantError, match=r": invalid refresh_token$"):
            await setup.exchange(current.refresh_token.expose())

    async def test_renews_the_full_sliding_lifetime_without_a_cap(self) -> None:
        setup = await create_capped_grant()
        original = await seed_family(setup, START - 60 * DAY)
        rotated = await setup.exchange(original.refresh_token.expose())
        assert rotated.refresh_token_expires_at == START + 7 * DAY

    async def test_leaves_a_record_without_a_family_anchor_uncapped(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        original = await seed_family(setup, None)
        rotated = await setup.exchange(original.refresh_token.expose())
        assert rotated.refresh_token_expires_at == START + 7 * DAY

    async def test_clamps_the_rotated_access_token_to_the_family_ceiling(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        family_created_at = START - 30 * DAY + timedelta(minutes=10)
        original = await seed_family(setup, family_created_at)
        rotated = await setup.exchange(original.refresh_token.expose())
        # An access token minted just under the ceiling must not outlive it.
        assert rotated.access_token_expires_at == family_created_at + 30 * DAY

    async def test_clamps_a_new_familys_access_token_to_a_short_cap(self) -> None:
        setup = await create_capped_grant(600)
        issued = await generate_token(
            allow_refresh_token=setup.grant.allow_refresh_token,
            clock=setup.clock,
            token_policy=cast(Any, setup.services.token_policy),
            token_generator=cast(Any, setup.services.token_generator),
            request=GenerateTokenRequest(client=TEST_CLIENT, user=TEST_USER),
        )
        assert isinstance(issued, RefreshToken)
        assert issued.access_token_expires_at == START + timedelta(seconds=600)
        assert issued.refresh_token_expires_at == START + timedelta(seconds=600)

    async def test_anchors_an_anchorless_records_rotation(self) -> None:
        setup = await create_capped_grant(THIRTY_DAYS)
        original = await seed_family(setup, None)
        rotated = await setup.exchange(original.refresh_token.expose())
        assert rotated.family_created_at == START
        stored = await setup.token_service.get_refresh_token(rotated.refresh_token.expose())
        assert stored is not None
        assert stored.family_created_at == START
        setup.clock.advance(31 * DAY)
        with pytest.raises(InvalidGrantError):
            await setup.exchange(rotated.refresh_token.expose())

    async def test_caps_per_client_when_the_client_declares_its_own_maximum(self) -> None:
        client = CappedClient(id="client-1", refresh_token_max_lifetime=10 * 24 * 60 * 60)
        setup = await create_capped_grant(THIRTY_DAYS, client)
        original = await seed_family(setup, START - 5 * DAY, client)
        rotated = await setup.exchange(original.refresh_token.expose(), client)
        assert rotated.refresh_token_expires_at == START + 5 * DAY

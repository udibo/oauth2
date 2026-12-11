"""How the BFF refreshes a session's tokens.

Ported from ``typescript/src/adapters/hono/bff/bff.test.ts``: the
``transient refresh failures``, ``auth errors keep the session cookie a
refresh set``, ``a refused refresh whose fenced destroy loses a race``,
``refresh across instances sharing a session store`` and ``a request carrying
the cookie from before a refresh`` describes. Barriers are asyncio events;
where TypeScript stalls a lease with fake time, the lease runs on the
fixture's manual clock and the test moves it.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any, TypeVar
from urllib.parse import parse_qs

import pytest

from udibo.oauth2 import Client, Secret, User
from udibo.oauth2.asgi import ASGIApp, Receive, Scope, Send
from udibo.oauth2.bff import (
    BackchannelLogoutOptions,
    BackchannelLogoutSubject,
    Bff,
    BffCookieOptions,
    BffCsrfOptions,
    EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory,
    MemorySessionStore,
    RefreshLease,
    RotatedCookieGrace,
    SessionData,
    SessionStore,
)
from udibo.oauth2.bff.testing import create_test_session
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import LocalAuthServerTransport, TokenReuseEvent, TokenTypeHint
from udibo.oauth2.transport import HttpLimits, TransportError

from ._bff import (
    TEST_USER,
    App,
    Echo,
    Fixture,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    header,
    login_cookie,
    set_cookies,
)

_T = TypeVar("_T")
SECRET = "0123456789abcdef0123456789abcdef"


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def _cleared(response: Response) -> bool:
    return any(
        cookie.startswith("oauth2_session=;") and "Max-Age=0" in cookie
        for cookie in set_cookies(response)
    )


def _value(cookie: str) -> str:
    return cookie.split("=", 1)[1]


class _Unreachable:
    async def send(self, _request: Request, _limits: HttpLimits, /) -> Response:
        raise TransportError("connection reset")


Hook = Callable[[], Awaitable[None]]


async def _nothing() -> None:
    return None


@dataclass
class _RefreshTransport:
    """The local authorization server, with hooks around each refresh-token exchange."""

    inner: LocalAuthServerTransport
    counter: list[int]
    before: Hook = _nothing
    after: Hook = _nothing
    answered: Callable[[Response], Awaitable[None]] | None = None

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        form = parse_qs(request.body.decode())
        if form.get("grant_type") != ["refresh_token"]:
            return await self.inner.send(request, limits)
        self.counter[0] += 1
        await self.before()
        response = await self.inner.send(request, limits)
        await self.after()
        if self.answered is not None:
            await self.answered(response)
        return response


class _Barrier:
    """A point a request stops at until the test opens it."""

    def __init__(self) -> None:
        self.reached = asyncio.Event()
        self._opened = asyncio.Event()

    def open(self) -> None:
        self._opened.set()

    async def hold(self) -> None:
        self.reached.set()
        await self._opened.wait()


def _routes(bff: Bff, guarded: ASGIApp) -> ASGIApp:
    """``/raw/*`` behind ``attach_token`` alone; everything else also behind the guard."""
    raw = bff.attach_token(Echo())
    api = bff.attach_token(guarded)

    async def route(scope: Scope, receive: Receive, send: Send) -> None:
        app = raw if str(scope.get("path", "")).startswith("/raw/") else api
        await app(scope, receive, send)

    return bff.asgi(route)


class TestTransientRefreshFailures:
    def _bff(self, fixture: Fixture, store: MemorySessionStore, **extra: Any) -> Bff:
        return fixture.make_bff(
            client=fixture.direct_client(transport=_Unreachable()),
            session_store=store,
            refresh_skew=timedelta(seconds=60),
            **extra,
        )

    async def _expiring(self, bff: Bff, fixture: Fixture) -> str:
        return await create_test_session(
            bff,
            refresh_token="refresh-1",
            access_token_expires_at=fixture.clock.now() + timedelta(seconds=5),
        )

    async def test_attach_token_answers_502_and_keeps_the_session(self, fixture: Fixture) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = self._bff(fixture, store)
        cookie = await self._expiring(bff, fixture)
        response = await App(bff, bff.attach_token(Echo())).request("/api/me", cookies=[cookie])
        assert response.status == 502
        assert body_json(response)["error"] == "temporarily_unavailable"
        assert header(response, "set-cookie") is None
        assert await store.read(_value(cookie)) is not None

    async def test_protect_answers_502_and_keeps_the_session(self, fixture: Fixture) -> None:
        store = MemorySessionStore(clock=fixture.clock)
        bff = self._bff(fixture, store, resource_server=fixture.resource_server())
        cookie = await self._expiring(bff, fixture)
        response = await App(bff, bff.protect(Echo())).request("/api/me", cookies=[cookie])
        assert response.status == 502
        assert body_json(response)["error"] == "temporarily_unavailable"
        assert await store.read(_value(cookie)) is not None


class TestAuthErrorsKeepTheCookieARefreshSet:
    def _bff(self, fixture: Fixture) -> Bff:
        return fixture.make_bff(
            resource_server=fixture.resource_server(), refresh_skew=timedelta(seconds=60)
        )

    async def _dead(self, bff: Bff, fixture: Fixture) -> str:
        return await create_test_session(
            bff,
            refresh_token="refresh-the-server-never-issued",
            access_token_expires_at=fixture.clock.now() + timedelta(seconds=5),
        )

    async def test_protect_clears_the_cookie_on_its_401(self, fixture: Fixture) -> None:
        bff = self._bff(fixture)
        cookie = await self._dead(bff, fixture)
        response = await App(bff, bff.protect(Echo())).request("/api/me", cookies=[cookie])
        assert response.status == 401
        assert _cleared(response)
        assert (header(response, "www-authenticate") or "").startswith("Bearer")
        assert "json" in (header(response, "content-type") or "")

    async def test_attach_token_clears_the_cookie_on_the_guards_401(self, fixture: Fixture) -> None:
        bff = self._bff(fixture)
        cookie = await self._dead(bff, fixture)
        guarded = fixture.resource_server().asgi_middleware(Echo())
        response = await App(bff, bff.attach_token(guarded)).request("/api/me", cookies=[cookie])
        assert response.status == 401
        assert _cleared(response)

    async def test_keeps_a_refreshed_cookie_on_a_scope_checks_403(self, fixture: Fixture) -> None:
        fixture.short_lived_access_tokens()
        bff = fixture.make_bff(
            resource_server=fixture.resource_server(),
            refresh_skew=timedelta(seconds=60),
            session_store=EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock),
        )
        app = App(bff, bff.asgi(bff.protect(bff.require_scope(Echo(), "admin"))))
        cookie = await login_cookie(fixture, app)
        response = await app.request("/api/admin", cookies=[cookie])
        assert response.status == 403
        rotated = cookie_value(response, "oauth2_session")
        assert rotated is not None
        assert f"oauth2_session={rotated}" != cookie


class _RacedLeaseStore(MemorySessionStore):
    """A store whose lease refuses every destroy after ``race`` changed the session."""

    __slots__ = ("race",)

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.race: Callable[[str], Awaitable[None]] = self._no_race

    @staticmethod
    async def _no_race(_cookie_value: str) -> None:
        return None

    async def with_refresh_lock(
        self, cookie_value: str, refresh: Callable[[RefreshLease], Awaitable[_T]], /
    ) -> _T:
        store = self

        class Raced:
            async def update(self, data: SessionData, /) -> str:
                return await inner.update(data)

            async def destroy(self, _refresh_token: Secret, /) -> bool:
                await store.race(cookie_value)
                return False

        inner: RefreshLease

        async def run(lease: RefreshLease) -> _T:
            nonlocal inner
            inner = lease
            return await refresh(Raced())

        return await super().with_refresh_lock(cookie_value, run)


class TestARefusedRefreshWhoseFencedDestroyLosesARace:
    async def _setup(self, fixture: Fixture) -> tuple[_RacedLeaseStore, App, str]:
        store = _RacedLeaseStore(clock=fixture.clock)
        bff = fixture.make_bff(session_store=store, refresh_skew=timedelta(seconds=60))
        cookie = await create_test_session(
            bff,
            refresh_token="refresh-the-server-never-issued",
            access_token_expires_at=fixture.clock.now() + timedelta(seconds=5),
        )
        return store, App(bff, bff.attach_token(Echo())), cookie

    async def test_signs_out_when_the_session_ended_before_the_destroy(
        self, fixture: Fixture
    ) -> None:
        store, app, cookie = await self._setup(fixture)
        store.race = store.destroy
        response = await app.request("/api/token", cookies=[cookie])
        assert response.status == 200
        assert body_json(response)["authorization"] is None
        assert _cleared(response)

    async def test_uses_the_tokens_a_peer_stored_before_the_destroy(self, fixture: Fixture) -> None:
        store, app, cookie = await self._setup(fixture)

        async def peer(value: str) -> None:
            session = await store.read(value)
            assert session is not None
            await store.update(
                value,
                replace(
                    session,
                    tokens=replace(
                        session.tokens,
                        access_token=Secret("peer-access-token"),
                        access_token_expires_at=fixture.clock.now() + timedelta(hours=1),
                    ),
                    refresh_token=Secret("peer-refresh-token"),
                ),
            )

        store.race = peer
        response = await app.request("/api/token", cookies=[cookie])
        assert response.status == 200
        assert body_json(response)["authorization"] == "Bearer peer-access-token"
        assert not _cleared(response)
        stored = await store.read(_value(cookie))
        assert stored is not None
        assert stored.refresh_token is not None
        assert stored.refresh_token.expose() == "peer-refresh-token"


class TestSessionStoreSwap:
    async def test_an_encrypted_cookie_store_is_a_drop_in(self, fixture: Fixture) -> None:
        bff = fixture.make_bff(
            session_store=EncryptedCookieSessionStore(secret=SECRET, clock=fixture.clock)
        )
        app = App(bff)
        probe = await app.request("/auth/session", cookies=[await login_cookie(fixture, app)])
        assert body_json(probe)["isAuthenticated"] is True


@dataclass
class _Instances:
    """BFF instances, as separate processes would build them, over one authorization server."""

    fixture: Fixture
    reuse: list[TokenReuseEvent[Client, User]]
    exchanges: list[int] = field(default_factory=lambda: [0])

    def instance(
        self,
        store: SessionStore,
        *,
        before: Hook = _nothing,
        after: Hook = _nothing,
        answered: Callable[[Response], Awaitable[None]] | None = None,
        **extra: Any,
    ) -> App:
        transport = _RefreshTransport(
            LocalAuthServerTransport(self.fixture.server), self.exchanges, before, after, answered
        )
        settings: dict[str, Any] = {
            "client": self.fixture.direct_client(transport=transport),
            "session_store": store,
            "auth_request_storage": MemoryAuthRequestStorageFactory(clock=self.fixture.clock),
            "default_return_to": "/home",
            "cookie": BffCookieOptions(secure=False),
            "csrf": BffCsrfOptions(enabled=False),
            "refresh_skew": timedelta(seconds=60),
            "clock": self.fixture.clock,
        }
        settings.update(extra)
        bff = Bff(**settings)
        guarded = self.fixture.resource_server().asgi_middleware(Echo())
        return App(bff, _routes(bff, guarded))

    async def signed_in(self, response: Response) -> None:
        assert response.status == 200, response.body
        assert body_json(response)["user"] == TEST_USER.id

    async def family_alive(self, shared: SessionStore, cookie: str) -> None:
        session = await shared.read(_value(cookie))
        assert session is not None, "the session must survive the race"
        assert session.refresh_token is not None
        token_service = self.fixture.services.token_service
        assert await token_service.get_refresh_token(session.refresh_token.expose()) is not None


async def _instances(replay_grace: timedelta = timedelta(0), lifetime: int = 1) -> _Instances:
    reuse: list[TokenReuseEvent[Client, User]] = []

    def record(event: TokenReuseEvent[Client, User]) -> None:
        reuse.append(event)

    fixture = await build_fixture(on_token_reuse=record, replay_grace=replay_grace)
    fixture.short_lived_access_tokens(lifetime)
    return _Instances(fixture, reuse)


class _InstanceStore:
    """One instance's handle on the store every instance shares."""

    def __init__(self, shared: MemorySessionStore) -> None:
        self.first_read = asyncio.Event()
        self.hold_first_read: asyncio.Event | None = None
        self._shared = shared
        self._reads = 0

    async def create(self, data: SessionData, /) -> str:
        return await self._shared.create(data)

    async def read(self, cookie_value: str, /) -> SessionData | None:
        data = await self._shared.read(cookie_value)
        self._reads += 1
        if self._reads == 1:
            self.first_read.set()
            if self.hold_first_read is not None:
                await self.hold_first_read.wait()
        return data

    async def update(self, cookie_value: str, data: SessionData, /) -> str:
        return await self._shared.update(cookie_value, data)

    async def destroy(self, cookie_value: str, /) -> None:
        await self._shared.destroy(cookie_value)

    async def with_refresh_lock(
        self, cookie_value: str, refresh: Callable[[RefreshLease], Awaitable[_T]], /
    ) -> _T:
        return await self._shared.with_refresh_lock(cookie_value, refresh)


class TestRefreshAcrossInstances:
    async def test_spends_the_refresh_token_once_when_two_refresh_at_once(self) -> None:
        world = await _instances()
        shared = MemorySessionStore(clock=world.fixture.clock)
        store_a, store_b = _InstanceStore(shared), _InstanceStore(shared)
        a = world.instance(store_a, before=store_b.first_read.wait)  # type: ignore[arg-type]
        b = world.instance(store_b, before=store_a.first_read.wait)  # type: ignore[arg-type]
        cookie = await login_cookie(world.fixture, a)
        response_a, response_b = await asyncio.gather(
            a.request("/api/me", cookies=[cookie]), b.request("/api/me", cookies=[cookie])
        )
        await world.signed_in(response_a)
        await world.signed_in(response_b)
        assert header(response_a, "set-cookie") is None
        assert header(response_b, "set-cookie") is None
        assert world.exchanges == [1]
        assert world.reuse == []
        await world.family_alive(shared, cookie)

    async def test_uses_a_peers_rotation_read_just_before_it(self) -> None:
        world = await _instances()
        shared = MemorySessionStore(clock=world.fixture.clock)
        store_b = _InstanceStore(shared)
        peer_done = asyncio.Event()
        store_b.hold_first_read = peer_done
        a = world.instance(_InstanceStore(shared))
        b = world.instance(store_b)
        cookie = await login_cookie(world.fixture, a)
        pending_b = asyncio.ensure_future(b.request("/api/me", cookies=[cookie]))
        await store_b.first_read.wait()
        await world.signed_in(await a.request("/api/me", cookies=[cookie]))
        peer_done.set()
        await world.signed_in(await pending_b)
        assert world.exchanges == [1]
        assert world.reuse == []
        await world.family_alive(shared, cookie)

    async def test_signs_out_without_spending_when_the_session_ended_meanwhile(self) -> None:
        world = await _instances()
        shared = MemorySessionStore(clock=world.fixture.clock)
        store_b = _InstanceStore(shared)
        logged_out = asyncio.Event()
        store_b.hold_first_read = logged_out
        a = world.instance(_InstanceStore(shared))
        b = world.instance(store_b)
        cookie = await login_cookie(world.fixture, a)
        pending_b = asyncio.ensure_future(b.request("/api/me", cookies=[cookie]))
        await store_b.first_read.wait()
        await a.request("/auth/logout", method="POST", cookies=[cookie])
        logged_out.set()
        response_b = await pending_b
        assert response_b.status == 401
        assert world.exchanges == [0]

    async def test_answers_502_and_keeps_the_session_when_the_lock_fails(self) -> None:
        world = await _instances()
        shared = MemorySessionStore(clock=world.fixture.clock)

        class Unlockable(_InstanceStore):
            async def with_refresh_lock(
                self, cookie_value: str, refresh: Callable[[RefreshLease], Awaitable[_T]], /
            ) -> _T:
                raise TimeoutError("lock_timeout")

        app = world.instance(Unlockable(shared))
        cookie = await login_cookie(world.fixture, app)
        response = await app.request("/api/me", cookies=[cookie])
        assert response.status == 502
        assert body_json(response)["error"] == "temporarily_unavailable"
        assert header(response, "set-cookie") is None
        assert world.exchanges == [0]
        assert await shared.read(_value(cookie)) is not None


_LEASE = timedelta(seconds=60)


class TestWhenAHolderLosesItsRefreshLease:
    """The lease runs on the fixture's manual clock; ``_stall`` moves it past the lease."""

    async def _world(self) -> tuple[_Instances, MemorySessionStore]:
        world = await _instances(replay_grace=timedelta(seconds=300), lifetime=30)
        return world, MemorySessionStore(refresh_lease=_LEASE, clock=world.fixture.clock)

    @staticmethod
    def _stall(world: _Instances) -> None:
        world.fixture.clock.advance(3 * _LEASE)

    @staticmethod
    async def _stored_refresh_token(shared: MemorySessionStore, cookie: str) -> str | None:
        session = await shared.read(_value(cookie))
        return (
            None
            if session is None or session.refresh_token is None
            else (session.refresh_token.expose())
        )

    async def test_the_new_holder_refreshes_and_the_former_uses_its_tokens(self) -> None:
        world, shared = await self._world()
        stalled = _Barrier()
        a = world.instance(shared, before=stalled.hold)
        b = world.instance(shared)
        cookie = await login_cookie(world.fixture, a)
        pending_a = asyncio.ensure_future(a.request("/api/me", cookies=[cookie]))
        await stalled.reached.wait()
        self._stall(world)
        response_b = await b.request("/api/me", cookies=[cookie])
        stalled.open()
        response_a = await pending_a
        await world.signed_in(response_b)
        await world.signed_in(response_a)
        assert world.reuse == []
        await world.family_alive(shared, cookie)

    async def test_keeps_the_new_holders_session_when_the_former_is_refused(self) -> None:
        world, shared = await self._world()
        stalled, new_holder_exchanged = _Barrier(), _Barrier()
        a = world.instance(shared, before=stalled.hold)
        b = world.instance(shared, after=new_holder_exchanged.hold)
        cookie = await login_cookie(world.fixture, a)
        original = await self._stored_refresh_token(shared, cookie)
        pending_a = asyncio.ensure_future(a.request("/api/me", cookies=[cookie]))
        await stalled.reached.wait()
        self._stall(world)
        pending_b = asyncio.ensure_future(b.request("/api/me", cookies=[cookie]))
        await new_holder_exchanged.reached.wait()
        stalled.open()
        response_a = await pending_a
        after_former_holder = await self._stored_refresh_token(shared, cookie)
        new_holder_exchanged.open()
        response_b = await pending_b
        assert after_former_holder == original
        assert response_a.status == 502
        assert not _cleared(response_a)
        await world.signed_in(response_b)
        assert world.exchanges == [2]
        assert world.reuse == []
        await world.family_alive(shared, cookie)

    async def test_refuses_the_write_of_a_holder_that_stalled_and_exchanged_first(self) -> None:
        world, shared = await self._world()
        stalled, new_holder_held = _Barrier(), _Barrier()
        a = world.instance(shared, before=stalled.hold)
        b = world.instance(shared, before=new_holder_held.hold)
        cookie = await login_cookie(world.fixture, a)
        original = await self._stored_refresh_token(shared, cookie)
        pending_a = asyncio.ensure_future(a.request("/api/me", cookies=[cookie]))
        await stalled.reached.wait()
        self._stall(world)
        pending_b = asyncio.ensure_future(b.request("/api/me", cookies=[cookie]))
        await new_holder_held.reached.wait()
        stalled.open()
        response_a = await pending_a
        after_former_holder = await self._stored_refresh_token(shared, cookie)
        new_holder_held.open()
        response_b = await pending_b
        assert after_former_holder == original
        assert response_a.status == 502
        assert not _cleared(response_a)
        assert response_b.status == 401
        assert _cleared(response_b)
        assert await shared.read(_value(cookie)) is None
        assert world.reuse == []

    async def test_ends_the_session_when_the_holder_stopped_after_exchanging(self) -> None:
        world, shared = await self._world()
        exchanged = _Barrier()
        a = world.instance(shared, after=exchanged.hold)
        b = world.instance(shared)
        cookie = await login_cookie(world.fixture, a)
        pending_a = asyncio.ensure_future(a.request("/api/me", cookies=[cookie]))
        await exchanged.reached.wait()
        self._stall(world)
        response_b = await b.request("/api/me", cookies=[cookie])
        exchanged.open()
        response_a = await pending_a
        assert response_b.status == 401
        assert _cleared(response_b)
        assert response_a.status == 401
        assert await shared.read(_value(cookie)) is None
        assert world.reuse == []

    async def test_renews_a_running_refreshs_lease_so_a_waiter_answers_502(self) -> None:
        # Renewal runs on asyncio's timer, so this case uses real-time leases:
        # short enough that the holder must renew several times, long enough
        # that a slow runner's timer slipping by a few hundred milliseconds
        # (renewal runs every third of the lease) does not lose the lease.
        world = await _instances(replay_grace=timedelta(seconds=300), lifetime=30)
        shared = MemorySessionStore(
            refresh_lease=timedelta(milliseconds=600),
            refresh_lock_wait=timedelta(milliseconds=1200),
        )
        exchange = _Barrier()
        a = world.instance(shared, before=exchange.hold)
        b = world.instance(shared)
        cookie = await login_cookie(world.fixture, a)
        pending_a = asyncio.ensure_future(a.request("/api/me", cookies=[cookie]))
        await exchange.reached.wait()
        response_b = await b.request("/api/me", cookies=[cookie])
        await asyncio.sleep(0.8)
        exchange.open()
        response_a = await pending_a
        assert world.exchanges == [1]
        assert response_b.status == 502
        assert body_json(response_b)["error"] == "temporarily_unavailable"
        assert header(response_b, "set-cookie") is None
        await world.signed_in(response_a)
        assert world.reuse == []
        await world.family_alive(shared, cookie)


class TestACookieFromBeforeARefresh:
    def _app(self, world: _Instances, **extra: Any) -> App:
        extra.setdefault(
            "session_store", EncryptedCookieSessionStore(secret=SECRET, clock=world.fixture.clock)
        )
        return world.instance(extra.pop("session_store"), **extra)

    async def _refreshed_once(self, world: _Instances, app: App) -> tuple[str, str]:
        stale = await login_cookie(world.fixture, app)
        first = await app.request("/api/me", cookies=[stale])
        assert first.status == 200
        rotated = cookie_value(first, "oauth2_session")
        assert rotated is not None, "the refresh must rotate the cookie"
        return stale, f"oauth2_session={rotated}"

    async def _signed_out_without(self, app: App, cookie: str, ended: str) -> None:
        response = await app.request("/raw/me", cookies=[cookie])
        assert body_json(response)["authorization"] is None
        assert _value(ended) not in "\n".join(set_cookies(response))

    async def test_answers_with_the_session_the_refresh_produced(self) -> None:
        world = await _instances()
        app = self._app(world)
        stale, fresh = await self._refreshed_once(world, app)
        straggler = await app.request("/api/me", cookies=[stale])
        await world.signed_in(straggler)
        assert f"oauth2_session={cookie_value(straggler, 'oauth2_session')}" == fresh
        assert world.exchanges == [1]
        assert world.reuse == []
        assert (await app.request("/api/me", cookies=[fresh])).status == 200

    async def test_replays_the_old_refresh_token_once_the_grace_passed(self) -> None:
        world = await _instances()
        app = self._app(world, rotated_cookie_grace=RotatedCookieGrace(ttl=timedelta(seconds=1)))
        stale, _ = await self._refreshed_once(world, app)
        world.fixture.clock.advance(timedelta(seconds=2))
        straggler = await app.request("/api/me", cookies=[stale])
        assert straggler.status == 401
        assert len(world.reuse) == 1

    async def test_replays_the_old_refresh_token_when_the_grace_is_off(self) -> None:
        world = await _instances()
        app = self._app(world, rotated_cookie_grace=None)
        stale, _ = await self._refreshed_once(world, app)
        straggler = await app.request("/api/me", cookies=[stale])
        assert straggler.status == 401
        assert len(world.reuse) == 1

    async def test_remembers_at_most_max_entries(self) -> None:
        world = await _instances()
        app = self._app(world, rotated_cookie_grace=RotatedCookieGrace(max_entries=1))
        older_stale, _ = await self._refreshed_once(world, app)
        newer_stale, _ = await self._refreshed_once(world, app)
        assert (await app.request("/api/me", cookies=[newer_stale])).status == 200
        assert world.reuse == []
        assert (await app.request("/api/me", cookies=[older_stale])).status == 401
        assert len(world.reuse) == 1

    async def test_does_not_hand_back_a_session_that_signed_out(self) -> None:
        world = await _instances()
        app = self._app(world)
        stale, fresh = await self._refreshed_once(world, app)
        await app.request("/auth/logout", method="POST", cookies=[fresh])
        await self._signed_out_without(app, stale, fresh)

    async def test_ends_the_grace_when_sign_out_carries_the_old_cookie(self) -> None:
        world = await _instances()
        app = self._app(world)
        stale, fresh = await self._refreshed_once(world, app)
        await app.request("/auth/logout", method="POST", cookies=[stale])
        await self._signed_out_without(app, stale, fresh)

    async def test_does_not_hand_back_a_session_signed_out_during_its_refresh(self) -> None:
        world = await _instances()
        holding = _Barrier()
        hold: list[Hook] = []

        async def maybe_hold() -> None:
            if hold:
                await hold[0]()

        app = self._app(world, after=maybe_hold)
        stale = await login_cookie(world.fixture, app)
        hold.append(holding.hold)
        in_flight = asyncio.ensure_future(app.request("/raw/me", cookies=[stale]))
        await holding.reached.wait()
        await app.request("/auth/logout", method="POST", cookies=[stale])
        holding.open()
        first = await in_flight
        fresh = f"oauth2_session={cookie_value(first, 'oauth2_session')}"
        hold.clear()
        await self._signed_out_without(app, stale, fresh)

    @pytest.mark.parametrize("stateless", [True, False])
    async def test_ends_the_successor_when_sign_out_runs_during_a_refresh(
        self, *, stateless: bool
    ) -> None:
        world = await _instances()
        holding = _Barrier()
        hold: list[Hook] = []
        successor: dict[str, str] = {}

        async def answered(response: Response) -> None:
            if hold:
                successor.update(json.loads(response.body))
                await hold[0]()

        store: SessionStore = (
            EncryptedCookieSessionStore(secret=SECRET, clock=world.fixture.clock)
            if stateless
            else MemorySessionStore(clock=world.fixture.clock)
        )
        app = self._app(world, session_store=store, answered=answered)
        stale = await login_cookie(world.fixture, app)
        hold.append(holding.hold)
        in_flight = asyncio.ensure_future(app.request("/raw/me", cookies=[stale]))
        await holding.reached.wait()
        await app.request("/auth/logout", method="POST", cookies=[stale])
        holding.open()
        first = await in_flight
        hold.clear()
        token_service = world.fixture.services.token_service
        assert successor["refresh_token"]
        assert await token_service.get_refresh_token(successor["refresh_token"]) is None
        assert await token_service.get_token(successor["access_token"]) is None
        replacement = cookie_value(first, "oauth2_session")
        if not stateless:
            assert replacement is None
            return
        assert replacement is not None
        revived = await app.request("/api/me", cookies=[f"oauth2_session={replacement}"])
        assert revived.status == 401
        assert len(world.reuse) == 1

    async def test_does_not_hand_back_the_previous_session_after_a_sign_in(self) -> None:
        world = await _instances()
        app = self._app(world)
        stale, fresh = await self._refreshed_once(world, app)
        sign_in = await complete_login(world.fixture, app, cookies=[fresh])
        assert cookie_value(sign_in, "oauth2_session") is not None
        await self._signed_out_without(app, stale, fresh)

    async def test_does_not_hand_back_a_session_the_server_refused(self) -> None:
        world = await _instances()
        app = self._app(world)
        stale, fresh = await self._refreshed_once(world, app)
        successor = await EncryptedCookieSessionStore(
            secret=SECRET, clock=world.fixture.clock
        ).read(_value(fresh))
        assert successor is not None
        assert successor.refresh_token is not None
        await world.fixture.services.token_service.revoke(
            successor.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN
        )
        refused = await app.request("/raw/me", cookies=[fresh])
        assert body_json(refused)["authorization"] is None
        await self._signed_out_without(app, stale, fresh)

    @pytest.mark.parametrize(
        "grace",
        [
            RotatedCookieGrace(ttl=timedelta(0)),
            RotatedCookieGrace(ttl=timedelta(seconds=-1)),
            RotatedCookieGrace(max_entries=0),
            RotatedCookieGrace(max_entries=1.5),  # type: ignore[arg-type]
            RotatedCookieGrace(max_entries=-1),
        ],
    )
    async def test_refuses_a_grace_that_is_not_positive(self, grace: RotatedCookieGrace) -> None:
        world = await _instances()
        with pytest.raises(ValueError, match="rotated_cookie_grace"):
            self._app(world, rotated_cookie_grace=grace)


class TestOneInstance:
    async def test_shares_one_refresh_between_concurrent_requests(self) -> None:
        world = await _instances()
        gate = _Barrier()
        app = world.instance(
            EncryptedCookieSessionStore(secret=SECRET, clock=world.fixture.clock),
            before=gate.hold,
        )
        cookie = await login_cookie(world.fixture, app)
        first = asyncio.ensure_future(app.request("/api/me", cookies=[cookie]))
        await gate.reached.wait()
        second = asyncio.ensure_future(app.request("/api/me", cookies=[cookie]))
        await asyncio.sleep(0)
        gate.open()
        responses = await asyncio.gather(first, second)
        for response in responses:
            await world.signed_in(response)
        assert world.exchanges == [1]
        assert cookie_value(responses[0], "oauth2_session") == cookie_value(
            responses[1], "oauth2_session"
        )

    async def test_answers_502_when_the_successors_store_read_fails(self) -> None:
        world = await _instances()
        unreadable: set[str] = set()

        class Flaky(EncryptedCookieSessionStore):
            async def read(self, cookie_value: str, /) -> SessionData | None:
                if cookie_value in unreadable:
                    raise RuntimeError("store unavailable")
                return await super().read(cookie_value)

        app = world.instance(Flaky(secret=SECRET, clock=world.fixture.clock))
        stale = await login_cookie(world.fixture, app)
        fresh = cookie_value(await app.request("/api/me", cookies=[stale]), "oauth2_session")
        assert fresh is not None
        unreadable.add(fresh)
        response = await app.request("/raw/me", cookies=[stale])
        assert response.status == 502
        assert body_json(response)["error"] == "temporarily_unavailable"

    async def test_signs_out_when_the_successor_is_gone(self) -> None:
        world = await _instances()

        class Rotating(MemorySessionStore):
            async def update(self, cookie_value: str, data: SessionData, /) -> str:
                await super().update(cookie_value, data)
                return await self.create(data)

        store = Rotating(clock=world.fixture.clock)
        app = world.instance(store)
        stale = await login_cookie(world.fixture, app)
        first = await app.request("/api/me", cookies=[stale])
        fresh = cookie_value(first, "oauth2_session")
        assert fresh is not None
        await store.destroy(fresh)
        response = await app.request("/raw/me", cookies=[stale])
        assert body_json(response)["authorization"] is None
        assert _cleared(response)

    async def test_follows_at_most_four_replacements(self) -> None:
        world = await _instances()
        app = world.instance(EncryptedCookieSessionStore(secret=SECRET, clock=world.fixture.clock))
        cookies = [await login_cookie(world.fixture, app)]
        for _ in range(5):
            response = await app.request("/api/me", cookies=[cookies[-1]])
            assert response.status == 200
            rotated = cookie_value(response, "oauth2_session")
            assert rotated is not None
            cookies.append(f"oauth2_session={rotated}")
        straggler = await app.request("/raw/me", cookies=[cookies[0]])
        assert straggler.status == 200
        assert cookie_value(straggler, "oauth2_session") == _value(cookies[4])

    async def test_a_cancelled_waiter_leaves_the_refresh_running_for_the_rest(self) -> None:
        world = await _instances()
        gate = _Barrier()
        store = EncryptedCookieSessionStore(secret=SECRET, clock=world.fixture.clock)
        app = world.instance(store, before=gate.hold)
        cookie = await login_cookie(world.fixture, app)
        first = asyncio.ensure_future(app.request("/api/me", cookies=[cookie]))
        await gate.reached.wait()
        second = asyncio.ensure_future(app.request("/api/me", cookies=[cookie]))
        await asyncio.sleep(0)
        first.cancel()
        gate.open()
        await world.signed_in(await second)
        assert world.exchanges == [1]
        assert app.bff._refreshes == {}  # pyright: ignore[reportPrivateUsage]


class TestBackchannelLogoutDuringARefresh:
    """Ported from ``release: backchannel logout wins against an in-flight BFF refresh``."""

    async def test_ends_the_session_and_the_refresh_does_not_restore_it(self) -> None:
        world = await _instances()
        holding = _Barrier()
        hold: list[Hook] = []

        async def maybe_hold() -> None:
            if hold:
                await hold[0]()

        def verify(_token: str) -> BackchannelLogoutSubject:
            return BackchannelLogoutSubject(sub=TEST_USER.id)

        store = MemorySessionStore(clock=world.fixture.clock)
        app = world.instance(
            store,
            before=maybe_hold,
            backchannel_logout=BackchannelLogoutOptions(verify_logout_token=verify),
        )
        cookie = await login_cookie(world.fixture, app)
        signed_in = await store.read(_value(cookie))
        assert signed_in is not None
        # The fixture signs in without an ID token; name the subject a logout token would.
        await store.update(_value(cookie), replace(signed_in, sub=TEST_USER.id))
        hold.append(holding.hold)
        in_flight = asyncio.ensure_future(app.request("/raw/me", cookies=[cookie]))
        await holding.reached.wait()
        try:
            logout = await app.request(
                "/auth/backchannel",
                method="POST",
                headers={"content-type": "application/x-www-form-urlencoded"},
                body=b"logout_token=verified",
            )
            assert logout.status == 200
            assert await store.read(_value(cookie)) is None
        finally:
            holding.open()
        response = await in_flight
        assert body_json(response)["authorization"] is None
        assert await store.read(_value(cookie)) is None
        assert world.exchanges == [1]

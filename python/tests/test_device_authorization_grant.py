"""Ported from ``typescript/src/server/grants/device-authorization.test.ts``."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import Client, DeviceAuthorization, RefreshToken, Scope, Secret, Token, User
from udibo.oauth2.errors import (
    AccessDeniedError,
    AuthorizationPendingError,
    ExpiredTokenError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    OAuth2Error,
    ServerError,
    SlowDownError,
)
from udibo.oauth2.models import TokenConfirmation
from udibo.oauth2.server import (
    AuthenticatedClient,
    AuthorizationServerServices,
    DeviceAuthorizationGrant,
    DeviceCodeKey,
    TokenRequest,
    TokenRequestBinding,
    default_token_policy,
    device_authorization_key,
    opaque_token_generator,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.services import (
    AccessTokenRequest,
    CodeClaimed,
    CodeRefused,
    DeviceAuthorizationKey,
    GrantScope,
    RefreshTokenRequest,
    RejectScope,
    ScopeDecision,
)
from udibo.oauth2.testing import (
    ManualClock,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)

from ._server_fixtures import DEVICE_GRANT_TYPE, PassThrough, exchange_token, token_request

TEST_USER = User(id="user-1", username="testuser")
TEST_CLIENT = Client(id="client-1")
LIVE = timedelta(seconds=300)

Devices = MemoryDeviceAuthorizationService[Client, User]


class RecordingPolicy:
    """The default policy, recording each scope question; ``decide`` may answer instead."""

    def __init__(self, clock: ManualClock) -> None:
        self._default = default_token_policy(clock=clock)
        self.calls: list[tuple[Client, User | None, Scope | None]] = []
        self.decide: Callable[[], Awaitable[ScopeDecision]] | None = None

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> ScopeDecision:
        self.calls.append((client, user, scope))
        decide, self.decide = self.decide, None
        if decide is not None:
            return await decide()
        return await self._default.accepted_scope(client, user, scope)

    async def access_token_expires_at(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: Client, user: User, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: datetime, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


class RecordingGenerator:
    """The opaque generator, counting access tokens; ``fail`` raises once."""

    def __init__(self) -> None:
        self._inner = opaque_token_generator()
        self.access_tokens = 0
        self.fail: Exception | None = None

    async def generate_access_token(
        self, request: AccessTokenRequest[Client, User], /
    ) -> str | Secret:
        self.access_tokens += 1
        failure, self.fail = self.fail, None
        if failure is not None:
            raise failure
        return await self._inner.generate_access_token(request)

    async def generate_refresh_token(
        self, request: RefreshTokenRequest[Client, User], /
    ) -> str | Secret:
        return await self._inner.generate_refresh_token(request)


class RacingDevices(MemoryDeviceAuthorizationService[Client, User]):
    """Holds poll writes and revokes until two reads have happened."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.both_read = asyncio.Event()
        self.reads = 0
        self.claimed: set[str] = set()

    async def get_by_device_code(
        self, device_code: str, /
    ) -> DeviceAuthorization[Client, User] | None:
        found = await super().get_by_device_code(device_code)
        self.reads += 1
        if self.reads >= 2:
            self.both_read.set()
        return found

    async def update_last_polled(
        self, key: DeviceAuthorizationKey, interval: int, /
    ) -> DeviceAuthorization[Client, User]:
        await self.both_read.wait()
        return await super().update_last_polled(key, interval)

    async def revoke(self, key: DeviceAuthorizationKey, /) -> bool:
        await self.both_read.wait()
        code = key.device_code if isinstance(key, DeviceCodeKey) else key.user_code
        if code in self.claimed:
            return False
        self.claimed.add(code)
        return await super().revoke(key)


class FailingPollWrite(MemoryDeviceAuthorizationService[Client, User]):
    """Every poll write fails, after a concurrent poll consumes the code when set."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.consumed_by_concurrent_poll = False
        self.failure = RuntimeError("poll-time write failed")

    async def update_last_polled(
        self, key: DeviceAuthorizationKey, interval: int, /
    ) -> DeviceAuthorization[Client, User]:
        if self.consumed_by_concurrent_poll:
            await super().revoke(key)
        raise self.failure


class UnreachableStore(MemoryDeviceAuthorizationService[Client, User]):
    """Every poll write fails, and every read after the first."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.write_failure = RuntimeError("poll-time write failed")
        self.read_failure = RuntimeError("recheck read failed")
        self.reads = 0

    async def update_last_polled(
        self, key: DeviceAuthorizationKey, interval: int, /
    ) -> DeviceAuthorization[Client, User]:
        raise self.write_failure

    async def get_by_device_code(
        self, device_code: str, /
    ) -> DeviceAuthorization[Client, User] | None:
        self.reads += 1
        if self.reads == 1:
            return await super().get_by_device_code(device_code)
        raise self.read_failure


class PollWriteCounting(MemoryDeviceAuthorizationService[Client, User]):
    """Counts poll writes."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.poll_writes = 0

    async def update_last_polled(
        self, key: DeviceAuthorizationKey, interval: int, /
    ) -> DeviceAuthorization[Client, User]:
        self.poll_writes += 1
        return await super().update_last_polled(key, interval)


@dataclass
class GrantSetup:
    grant: DeviceAuthorizationGrant[Client, User]
    clock: ManualClock
    client_service: MemoryClientService[Client, User]
    devices: Devices
    token_service: MemoryTokenStore[Client, User]
    policy: RecordingPolicy
    generator: RecordingGenerator
    token_service_override: Any = None
    devices_override: Any = None

    @property
    def services(self) -> AuthorizationServerServices[Client, User]:
        return AuthorizationServerServices(
            client_service=self.client_service,
            token_service=self.token_service_override or self.token_service,
            device_authorization_service=self.devices_override or self.devices,
            token_policy=self.policy,
            token_generator=self.generator,
        )

    async def save(self, device_code: str, client: Client = TEST_CLIENT, **fields: Any) -> None:
        fields.setdefault("expires_at", self.clock.now() + LIVE)
        fields.setdefault("interval", 5)
        fields.setdefault("user_code", Secret("ABCD-1234"))
        await self.devices.save(
            DeviceAuthorization(device_code=Secret(device_code), client=client, **fields)
        )

    async def poll(self, device_code: str) -> Any:
        request = token_request({"grant_type": DEVICE_GRANT_TYPE, "device_code": device_code})
        return await exchange_token(self.grant, self.services, request, TEST_CLIENT)

    async def stored(self, device_code: str) -> DeviceAuthorization[Client, User] | None:
        return await self.devices.get_by_device_code(device_code)

    def answer_exchange(self, answer: Callable[[], Awaitable[Any]]) -> None:
        tokens = self.token_service
        answered = False

        async def exchange_device_code(*args: Any) -> Any:
            nonlocal answered
            if answered:
                return await tokens.exchange_device_code(*args)
            answered = True
            return await answer()

        self.token_service_override = PassThrough(tokens, exchange_device_code=exchange_device_code)


async def create_test_grant(
    devices: Callable[..., Devices] = MemoryDeviceAuthorizationService,
    *,
    add_client: bool = True,
    **options: Any,
) -> GrantSetup:
    clock = ManualClock()
    users: MemoryUserService[User] = MemoryUserService()
    clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
    device_service = devices(client_service=clients, user_service=users, clock=clock)
    tokens: MemoryTokenStore[Client, User] = MemoryTokenStore(
        client_service=clients,
        user_service=users,
        device_authorization_service=device_service,
        clock=clock,
    )
    await users.add(TEST_USER, "password")
    if add_client:
        await clients.add(TEST_CLIENT, "secret", TEST_USER.id)
    grant: DeviceAuthorizationGrant[Client, User] = DeviceAuthorizationGrant(clock=clock, **options)
    return GrantSetup(
        grant, clock, clients, device_service, tokens, RecordingPolicy(clock), RecordingGenerator()
    )


async def create_approved_grant(
    *, scope: str | None = "read admin", interval: int = 0
) -> GrantSetup:
    setup = await create_test_grant()
    await setup.save(
        "scoped-code",
        user_code=Secret("SCOP-1234"),
        interval=interval,
        authorized=True,
        user=TEST_USER,
        scope=Scope(scope) if scope else None,
    )
    return setup


async def create_exchanging_grant() -> GrantSetup:
    setup = await create_test_grant()
    await setup.save(
        "exchanged-code",
        user_code=Secret("EXCH-1234"),
        interval=0,
        authorized=True,
        user=TEST_USER,
    )
    return setup


def failing(error: Exception) -> Callable[[], Awaitable[Any]]:
    async def answer() -> Any:
        raise error

    return answer


def answering(value: object) -> Callable[[], Awaitable[Any]]:
    async def answer() -> Any:
        return value

    return answer


def counting_saves(setup: GrantSetup) -> list[object]:
    saves: list[object] = []
    tokens = setup.token_service

    async def save(token: object) -> object:
        saves.append(token)
        return await tokens.save(cast(Token[Client, User], token))

    async def save_refresh_token(token: object) -> object:
        saves.append(token)
        return await tokens.save_refresh_token(cast(RefreshToken[Client, User], token))

    async def exchange_device_code(
        device_code: str, authorization: object, token: object
    ) -> object:
        saves.append(token)
        return await tokens.exchange_device_code(
            device_code, cast(Any, authorization), cast(Any, token)
        )

    setup.token_service_override = PassThrough(
        tokens,
        save=save,
        save_refresh_token=save_refresh_token,
        exchange_device_code=exchange_device_code,
    )
    return saves


class TestScopePolicy:
    async def test_binds_the_token_to_the_requests_dpop_key(self) -> None:
        setup = await create_approved_grant()
        request = token_request({"grant_type": DEVICE_GRANT_TYPE, "device_code": "scoped-code"})
        token = await setup.grant.token(
            TokenRequest(request=request, body=Form.decode(request.body.decode())),
            setup.services,
            AuthenticatedClient(client=TEST_CLIENT, method="none"),
            TokenRequestBinding(confirmation=TokenConfirmation(jkt="proof-key")),
        )
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.confirmation == TokenConfirmation(jkt="proof-key")

    async def test_asks_about_the_stored_scope_for_the_approving_user(self) -> None:
        setup = await create_approved_grant()
        await setup.poll("scoped-code")
        assert len(setup.policy.calls) == 1
        client, user, scope = setup.policy.calls[0]
        assert client.id == TEST_CLIENT.id
        assert user is not None
        assert user.id == TEST_USER.id
        assert str(scope) == "read admin"

    async def test_refuses_issues_nothing_and_spends_the_approval_when_the_policy_refuses(
        self,
    ) -> None:
        setup = await create_approved_grant()
        setup.policy.decide = answering(RejectScope())
        saves = counting_saves(setup)
        with pytest.raises(InvalidScopeError, match=r": invalid scope$"):
            await setup.poll("scoped-code")
        assert setup.generator.access_tokens == 0
        assert saves == []
        assert await setup.stored("scoped-code") is None

    async def test_issues_the_narrowed_scope(self) -> None:
        setup = await create_approved_grant()
        setup.policy.decide = answering(GrantScope(Scope("read")))
        token = await setup.poll("scoped-code")
        assert str(token.scope) == "read"
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert str(saved.scope) == "read"

    async def test_refuses_and_spends_the_approval_when_the_policy_widens_the_scope(self) -> None:
        setup = await create_approved_grant()
        setup.policy.decide = answering(GrantScope(Scope("read admin delete")))
        saves = counting_saves(setup)
        with pytest.raises(
            InvalidScopeError, match=r": accepted scope exceeds the approved scope$"
        ):
            await setup.poll("scoped-code")
        assert setup.generator.access_tokens == 0
        assert saves == []
        assert await setup.stored("scoped-code") is None

    async def test_refuses_a_scope_the_approval_never_named(self) -> None:
        setup = await create_approved_grant(scope=None)
        setup.policy.decide = answering(GrantScope(Scope("read")))
        saves = counting_saves(setup)
        with pytest.raises(
            InvalidScopeError, match=r": accepted scope exceeds the approved scope$"
        ):
            await setup.poll("scoped-code")
        assert saves == []
        assert await setup.stored("scoped-code") is None

    async def test_issues_the_approved_scope_when_the_policy_returns_an_equal_one(self) -> None:
        setup = await create_approved_grant()
        setup.policy.decide = answering(GrantScope(Scope("admin read")))
        token = await setup.poll("scoped-code")
        assert str(token.scope) == "admin read"

    async def test_records_the_poll_when_the_policy_fails(self) -> None:
        setup = await create_approved_grant(interval=5)
        setup.policy.decide = failing(RuntimeError("scope policy unavailable"))
        with pytest.raises(RuntimeError, match="scope policy unavailable"):
            await setup.poll("scoped-code")
        with pytest.raises(SlowDownError, match=r": polling too frequently$"):
            await setup.poll("scoped-code")
        assert len(setup.policy.calls) == 1

    async def test_records_the_poll_when_the_stores_exchange_fails(self) -> None:
        setup = await create_approved_grant(interval=5)
        calls: list[object] = []

        async def fail() -> Any:
            calls.append(None)
            raise RuntimeError("store connection lost")

        setup.answer_exchange(fail)
        with pytest.raises(RuntimeError, match="store connection lost"):
            await setup.poll("scoped-code")
        with pytest.raises(SlowDownError, match=r": polling too frequently$"):
            await setup.poll("scoped-code")
        assert len(calls) == 1

    async def test_keeps_the_approval_claimable_when_the_policy_fails(self) -> None:
        setup = await create_approved_grant()
        failure = RuntimeError("scope policy unavailable")
        setup.policy.decide = failing(failure)
        with pytest.raises(RuntimeError) as caught:
            await setup.poll("scoped-code")
        assert caught.value is failure
        stored = await setup.stored("scoped-code")
        assert stored is not None
        assert stored.authorized is True
        assert str((await setup.poll("scoped-code")).scope) == "read admin"


class TestInitiateDeviceAuthorization:
    async def test_grant_type_is_the_rfc_8628_uri(self) -> None:
        setup = await create_test_grant()
        assert setup.grant.grant_type == "urn:ietf:params:oauth:grant-type:device_code"

    async def test_creates_an_authorization_with_both_codes(self) -> None:
        setup = await create_test_grant()
        authorization = await setup.grant.initiate_device_authorization(TEST_CLIENT, setup.services)
        assert isinstance(authorization.device_code.expose(), str)
        assert isinstance(authorization.user_code.expose(), str)
        assert authorization.client.id == TEST_CLIENT.id
        assert authorization.expires_at > setup.clock.now()
        assert authorization.interval == 5

    async def test_includes_the_scope(self) -> None:
        setup = await create_test_grant()
        authorization = await setup.grant.initiate_device_authorization(
            TEST_CLIENT, setup.services, Scope("read write")
        )
        assert str(authorization.scope) == "read write"

    async def test_omits_the_scope_when_none_is_given(self) -> None:
        setup = await create_test_grant()
        authorization = await setup.grant.initiate_device_authorization(TEST_CLIENT, setup.services)
        assert authorization.scope is None

    async def test_saves_the_authorization(self) -> None:
        setup = await create_test_grant()
        authorization = await setup.grant.initiate_device_authorization(TEST_CLIENT, setup.services)
        saved = await setup.stored(authorization.device_code.expose())
        assert saved is not None
        assert saved.device_code.expose() == authorization.device_code.expose()


class TestPolling:
    async def test_requires_the_device_code(self) -> None:
        setup = await create_test_grant()
        request = token_request({"grant_type": DEVICE_GRANT_TYPE})
        with pytest.raises(InvalidRequestError, match=r": device_code parameter required$"):
            await exchange_token(setup.grant, setup.services, request, TEST_CLIENT)

    async def test_refuses_an_unknown_device_code(self) -> None:
        setup = await create_test_grant()
        with pytest.raises(InvalidGrantError, match=r": invalid device_code$"):
            await setup.poll("non-existent")

    async def test_answers_expired_token_for_an_expired_device_code_and_revokes_it(self) -> None:
        setup = await create_test_grant()
        await setup.save("expired-code", expires_at=setup.clock.now() - timedelta(seconds=1))
        with pytest.raises(ExpiredTokenError, match=r": device_code has expired$"):
            await setup.poll("expired-code")
        assert await setup.stored("expired-code") is None

    async def test_refuses_a_device_code_at_the_instant_it_expires(self) -> None:
        """spec/expiry.yaml."""
        setup = await create_test_grant()
        await setup.save(
            "boundary-code", user_code=Secret("ABCD-5678"), expires_at=setup.clock.now()
        )
        with pytest.raises(ExpiredTokenError, match=r": device_code has expired$"):
            await setup.poll("boundary-code")

    async def test_refuses_another_clients_device_code(self) -> None:
        setup = await create_test_grant()
        other = Client(id="other-client")
        await setup.client_service.add(other)
        await setup.save("test-code", other)
        with pytest.raises(InvalidGrantError, match=r": device_code was issued to another client$"):
            await setup.poll("test-code")

    async def test_answers_pending_until_the_user_decides(self) -> None:
        setup = await create_test_grant()
        await setup.save("pending-code", authorized=False)
        with pytest.raises(
            AuthorizationPendingError, match=r": authorization request is pending user approval$"
        ):
            await setup.poll("pending-code")

    async def test_records_each_poll(self) -> None:
        setup = await create_test_grant()
        await setup.save("poll-track", authorized=False)
        before = setup.clock.now()
        with pytest.raises(AuthorizationPendingError):
            await setup.poll("poll-track")
        updated = await setup.stored("poll-track")
        assert updated is not None
        assert updated.last_polled is not None
        assert updated.last_polled >= before

    async def test_answers_access_denied_and_revokes_a_denied_authorization(self) -> None:
        setup = await create_test_grant()
        await setup.save("denied-code", denied=True)
        with pytest.raises(AccessDeniedError, match=r": authorization request was denied$"):
            await setup.poll("denied-code")
        assert await setup.stored("denied-code") is None

    async def test_answers_slow_down_and_adds_five_seconds_to_the_interval(self) -> None:
        """RFC 8628 section 3.5."""
        setup = await create_test_grant()
        await setup.save("fast-poll-code", last_polled=setup.clock.now())
        with pytest.raises(SlowDownError, match=r": polling too frequently$"):
            await setup.poll("fast-poll-code")
        updated = await setup.stored("fast-poll-code")
        assert updated is not None
        assert updated.interval == 10

    async def test_issues_a_token_to_only_one_of_two_concurrent_polls(self) -> None:
        setup = await create_test_grant(RacingDevices)
        await setup.save("raced-code", authorized=True, user=TEST_USER)
        results = await asyncio.gather(
            setup.poll("raced-code"), setup.poll("raced-code"), return_exceptions=True
        )
        refused = [result for result in results if isinstance(result, BaseException)]
        assert len(refused) == 1
        assert isinstance(refused[0], InvalidGrantError)

    @pytest.mark.parametrize("throttled", [False, True], ids=["pending", "throttled"])
    async def test_refuses_with_invalid_grant_when_a_concurrent_poll_consumes_the_code(
        self, throttled: bool
    ) -> None:
        setup = await create_test_grant(FailingPollWrite)
        cast(FailingPollWrite, setup.devices).consumed_by_concurrent_poll = True
        await setup.save("consumed-mid-poll", last_polled=setup.clock.now() if throttled else None)
        with pytest.raises(InvalidGrantError, match=r": device_code already used$"):
            await setup.poll("consumed-mid-poll")

    async def test_reraises_a_poll_write_failure_while_the_code_is_stored(self) -> None:
        setup = await create_test_grant(FailingPollWrite)
        await setup.save("store-broken")
        with pytest.raises(RuntimeError) as caught:
            await setup.poll("store-broken")
        assert caught.value is cast(FailingPollWrite, setup.devices).failure

    async def test_surfaces_the_write_failure_not_the_rechecks(self) -> None:
        setup = await create_test_grant(UnreachableStore)
        await setup.save("store-down")
        with pytest.raises(RuntimeError) as caught:
            await setup.poll("store-down")
        # The recheck classifies the failure; it must never replace it.
        assert caught.value is cast(UnreachableStore, setup.devices).write_failure

    async def test_issues_one_token_however_many_polls_race(self) -> None:
        setup = await create_test_grant()
        await setup.save("five-way-race", authorized=True, user=TEST_USER)
        results = await asyncio.gather(
            *(setup.poll("five-way-race") for _ in range(5)), return_exceptions=True
        )
        refused = [result for result in results if isinstance(result, BaseException)]
        # The compare-and-delete claim admits exactly one poll at any width.
        assert len(results) - len(refused) == 1
        assert all(isinstance(result, InvalidGrantError) for result in refused)

    async def test_records_no_poll_on_the_approved_authorization_it_claims(self) -> None:
        setup = await create_test_grant(PollWriteCounting)
        await setup.save("claimed-code", authorized=True, user=TEST_USER)
        await setup.poll("claimed-code")
        assert cast(PollWriteCounting, setup.devices).poll_writes == 0

    async def test_records_no_poll_on_a_denied_authorization_it_revokes(self) -> None:
        setup = await create_test_grant(PollWriteCounting)
        await setup.save("denied-poll-write", denied=True)
        with pytest.raises(AccessDeniedError):
            await setup.poll("denied-poll-write")
        assert cast(PollWriteCounting, setup.devices).poll_writes == 0


class TestPollingAnotherClientsDeviceCode:
    async def foreign(self, expires_in: timedelta) -> GrantSetup:
        setup = await create_test_grant()
        other = Client(id="other-client")
        await setup.client_service.add(other)
        await setup.save(
            "foreign-code",
            other,
            user_code=Secret("WXYZ-9876"),
            expires_at=setup.clock.now() + expires_in,
        )
        return setup

    async def refusal_for(self, setup: GrantSetup, device_code: str) -> tuple[str, str]:
        with pytest.raises(OAuth2Error) as caught:
            await setup.poll(device_code)
        return caught.value.code, caught.value.message

    async def test_answers_invalid_grant_for_a_code_never_issued(self) -> None:
        setup = await self.foreign(LIVE)
        assert await self.refusal_for(setup, "never-issued") == (
            "invalid_grant",
            "invalid device_code",
        )

    async def test_answers_invalid_grant_for_a_live_code_owned_by_another_client(self) -> None:
        setup = await self.foreign(LIVE)
        assert await self.refusal_for(setup, "foreign-code") == (
            "invalid_grant",
            "device_code was issued to another client",
        )

    async def test_answers_invalid_grant_not_expired_token_for_an_expired_foreign_code(
        self,
    ) -> None:
        setup = await self.foreign(-timedelta(seconds=1))
        assert await self.refusal_for(setup, "foreign-code") == (
            "invalid_grant",
            "device_code was issued to another client",
        )

    async def test_leaves_an_expired_foreign_code_stored(self) -> None:
        setup = await self.foreign(-timedelta(seconds=1))
        await self.refusal_for(setup, "foreign-code")
        # An unauthenticated poll must not destroy another client's record.
        assert await setup.stored("foreign-code") is not None


class TestExchange:
    async def test_keeps_an_approved_code_claimable_when_its_token_cannot_be_saved(self) -> None:
        setup = await create_exchanging_grant()
        setup.answer_exchange(failing(TypeError("unpersistable token")))
        with pytest.raises(TypeError):
            await setup.poll("exchanged-code")
        stored = await setup.stored("exchanged-code")
        # A failed token write must not spend the device's approval.
        assert stored is not None
        assert stored.authorized is True
        token = await setup.poll("exchanged-code")
        assert token.user.id == TEST_USER.id
        assert await setup.stored("exchanged-code") is None

    async def test_does_not_restore_an_authorization_cancelled_mid_exchange(self) -> None:
        setup = await create_exchanging_grant()
        by_user_code = await setup.devices.get_by_user_code("EXCH-1234")
        assert by_user_code is not None, "the approved authorization is stored"
        reached = asyncio.Event()
        release = asyncio.Event()
        tokens = setup.token_service
        held = False

        async def exchange_device_code(*args: Any) -> Any:
            nonlocal held
            if held:
                return await tokens.exchange_device_code(*args)
            held = True
            await tokens.exchange_device_code(*args)
            reached.set()
            await release.wait()
            raise RuntimeError("token insert failed")

        setup.token_service_override = PassThrough(
            tokens, exchange_device_code=exchange_device_code
        )
        first = asyncio.ensure_future(setup.poll("exchanged-code"))
        await reached.wait()
        assert await setup.devices.revoke(device_authorization_key(by_user_code)) is False
        release.set()
        with pytest.raises(RuntimeError):
            await first
        # A claim the verification page saw as gone must stay gone.
        with pytest.raises(InvalidGrantError):
            await setup.poll("exchanged-code")

    async def test_spends_the_approval_when_no_token_can_be_issued(self) -> None:
        setup = await create_exchanging_grant()
        failure = RuntimeError("access token could not be minted")
        setup.generator.fail = failure
        with pytest.raises(RuntimeError) as caught:
            await setup.poll("exchanged-code")
        assert caught.value is failure
        assert await setup.stored("exchanged-code") is None

    async def test_spends_the_approval_and_answers_the_stores_refusal(self) -> None:
        setup = await create_exchanging_grant()
        setup.answer_exchange(answering(CodeRefused(InvalidScopeError("scope no longer allowed"))))
        with pytest.raises(InvalidScopeError, match="scope no longer allowed"):
            await setup.poll("exchanged-code")
        assert await setup.stored("exchanged-code") is None

    async def test_still_answers_the_refusal_when_spending_the_approval_fails(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        setup = await create_exchanging_grant()
        setup.answer_exchange(answering(CodeRefused(InvalidScopeError("scope no longer allowed"))))

        async def revoke(_key: DeviceAuthorizationKey, /) -> bool:
            raise RuntimeError("store down")

        setup.devices_override = PassThrough(setup.devices, revoke=revoke)
        with (
            caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"),
            pytest.raises(InvalidScopeError, match="scope no longer allowed"),
        ):
            await setup.poll("exchanged-code")
        assert [record.message for record in caplog.records] == [
            "could not consume the device code of a refused exchange"
        ]

    async def test_spends_the_approval_when_the_store_raises_an_oauth2_client_error(self) -> None:
        setup = await create_exchanging_grant()
        setup.answer_exchange(failing(InvalidGrantError("refused by policy")))
        with pytest.raises(InvalidGrantError, match="refused by policy"):
            await setup.poll("exchanged-code")
        assert await setup.stored("exchanged-code") is None

    async def test_keeps_the_approval_claimable_when_the_store_raises_a_server_error(self) -> None:
        setup = await create_exchanging_grant()
        setup.answer_exchange(failing(ServerError("database unavailable")))
        with pytest.raises(ServerError, match="database unavailable"):
            await setup.poll("exchanged-code")
        stored = await setup.stored("exchanged-code")
        assert stored is not None
        assert stored.authorized is True

    async def test_answers_invalid_grant_without_spending_when_the_store_reports_claimed(
        self,
    ) -> None:
        setup = await create_exchanging_grant()
        setup.answer_exchange(answering(CodeClaimed()))
        with pytest.raises(InvalidGrantError, match=r": device_code already used$"):
            await setup.poll("exchanged-code")
        stored = await setup.stored("exchanged-code")
        assert stored is not None
        assert stored.authorized is True

    async def test_issues_one_token_however_many_polls_race_an_atomic_exchange(self) -> None:
        setup = await create_exchanging_grant()
        results = await asyncio.gather(
            *(setup.poll("exchanged-code") for _ in range(4)), return_exceptions=True
        )
        issued = [result for result in results if not isinstance(result, BaseException)]
        assert len(issued) == 1
        assert all(
            isinstance(result, InvalidGrantError)
            for result in results
            if isinstance(result, BaseException)
        )
        access_token = issued[0].access_token.expose()
        saved = await setup.token_service.get_token(access_token)
        assert saved is not None
        assert saved.access_token.expose() == access_token

    async def test_returns_a_token_once_the_user_authorized(self) -> None:
        setup = await create_test_grant()
        await setup.save(
            "approved-code", authorized=True, user=TEST_USER, scope=Scope("read write")
        )
        token = await setup.poll("approved-code")
        assert token.client.id == TEST_CLIENT.id
        assert token.user.id == TEST_USER.id
        assert str(token.scope) == "read write"

    async def test_returns_a_token_without_scope_when_the_authorization_has_none(self) -> None:
        setup = await create_test_grant()
        await setup.save("no-scope-code", authorized=True, user=TEST_USER)
        token = await setup.poll("no-scope-code")
        assert token.scope is None

    async def test_includes_a_refresh_token_by_default(self) -> None:
        setup = await create_test_grant()
        await setup.save("refresh-default-code", authorized=True, user=TEST_USER)
        assert isinstance(await setup.poll("refresh-default-code"), RefreshToken)

    async def test_omits_the_refresh_token_when_not_allowed(self) -> None:
        setup = await create_test_grant(allow_refresh_token=False)
        await setup.save("no-refresh-code", authorized=True, user=TEST_USER)
        assert not isinstance(await setup.poll("no-refresh-code"), RefreshToken)

    async def test_revokes_the_authorization_after_issuing(self) -> None:
        setup = await create_test_grant()
        await setup.save("revoke-after-use", authorized=True, user=TEST_USER)
        await setup.poll("revoke-after-use")
        assert await setup.stored("revoke-after-use") is None

    async def test_saves_the_token(self) -> None:
        setup = await create_test_grant()
        await setup.save("save-token-code", authorized=True, user=TEST_USER)
        token = await setup.poll("save-token-code")
        saved = await setup.token_service.get_token(token.access_token.expose())
        assert saved is not None
        assert saved.access_token.expose() == token.access_token.expose()

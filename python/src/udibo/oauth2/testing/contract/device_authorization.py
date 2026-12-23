"""The ``device-authorization-service`` contract suite."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import timedelta
from typing import ClassVar, Generic, cast

from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.models import Client, ClientT, DeviceAuthorization, UserT
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret
from udibo.oauth2.server.services import (
    ClientService,
    DeviceAuthorizationService,
    UserService,
    device_authorization_key,
)
from udibo.oauth2.testing.contract._base import (
    CONCURRENT_CALLERS,
    ModelFactory,
    contract_suite,
    race,
    secret_text,
)

__all__ = ["DeviceAuthorizationServiceContract", "DeviceAuthorizationServices"]


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceAuthorizationServices(Generic[ClientT, UserT]):
    """Fresh user, client and device authorization services over one store."""

    user_service: UserService[UserT]
    """The users the store resolves through."""
    client_service: ClientService[ClientT, UserT]
    """The clients the store resolves through."""
    device_authorization_service: DeviceAuthorizationService[ClientT, UserT]
    """The service under test."""


@dataclass(frozen=True, slots=True)
class _Fixture(Generic[ClientT, UserT]):
    services: DeviceAuthorizationServices[ClientT, UserT]
    devices: DeviceAuthorizationService[ClientT, UserT]
    client: ClientT
    user: UserT


@dataclass(frozen=True, slots=True)
class _Saved(Generic[ClientT, UserT]):
    auth: DeviceAuthorization[ClientT, UserT]
    by_device_code: DeviceAuthorization[ClientT, UserT]
    by_user_code: DeviceAuthorization[ClientT, UserT]


_SHAPES = (
    "every caller holds the get_by_device_code record",
    "every caller holds the get_by_user_code record",
    "callers alternate the two records",
)


def _pick(
    shape: int, saved: _Saved[ClientT, UserT], caller: int
) -> DeviceAuthorization[ClientT, UserT]:
    if shape == 0 or (shape == 2 and caller % 2 == 0):
        return saved.by_device_code
    return saved.by_user_code


async def _refused(decision: Awaitable[object]) -> bool:
    try:
        await decision
    except Exception:  # noqa: BLE001 - any refusal counts; the store chooses the exception
        return True
    return False


@contract_suite
class DeviceAuthorizationServiceContract(ModelFactory[ClientT, UserT]):
    """The shared ``device-authorization-service`` cases. Subclass it as a pytest test class.

    Implement :meth:`make_services`, :meth:`add_user` and :meth:`add_client`.
    Set :attr:`clock` to the clock the service dates expiry by.
    """

    clock: ClassVar[Clock] = SYSTEM_CLOCK
    """The clock the store dates records by; a test clock lets the suite move time without sleeping.
    """

    async def make_services(self) -> DeviceAuthorizationServices[ClientT, UserT]:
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

    def make_client(self, seq: int) -> ClientT:
        """Return a new client allowed the device code grant."""
        return cast("ClientT", Client(id=f"client-{seq}", grants=(GrantType.DEVICE_CODE,)))

    async def _fixture(self) -> _Fixture[ClientT, UserT]:
        services = await self.make_services()
        user = self.make_user(1)
        client = self.make_client(1)
        await self.add_user(services.user_service, user, "pw")
        await self.add_client(services.client_service, client)
        return _Fixture(services, services.device_authorization_service, client, user)

    async def _new(self, fixture: _Fixture[ClientT, UserT]) -> DeviceAuthorization[ClientT, UserT]:
        devices, client = fixture.devices, fixture.client
        return DeviceAuthorization(
            device_code=Secret.of(await devices.generate_device_code(client, None)),
            user_code=Secret.of(await devices.generate_user_code(client, None)),
            expires_at=await devices.expires_at(client, None),
            client=client,
            interval=devices.interval,
        )

    async def _save(
        self,
        fixture: _Fixture[ClientT, UserT],
        auth: DeviceAuthorization[ClientT, UserT] | None = None,
    ) -> _Saved[ClientT, UserT]:
        auth = auth if auth is not None else await self._new(fixture)
        await fixture.devices.save(auth)
        by_device_code = await fixture.devices.get_by_device_code(auth.device_code.expose())
        by_user_code = await fixture.devices.get_by_user_code(auth.user_code.expose())
        assert by_device_code is not None, "get_by_device_code should resolve what was saved"
        assert by_user_code is not None, "get_by_user_code should resolve what was saved"
        return _Saved(auth, by_device_code, by_user_code)

    async def _assert_unreachable(
        self, fixture: _Fixture[ClientT, UserT], auth: DeviceAuthorization[ClientT, UserT], why: str
    ) -> None:
        assert await fixture.devices.get_by_device_code(auth.device_code.expose()) is None, (
            f"{why}: it must not resolve by its device code"
        )
        assert await fixture.devices.get_by_user_code(auth.user_code.expose()) is None, (
            f"{why}: it must not resolve by its user code"
        )

    async def test_generated_codes_are_unique(self) -> None:
        """generate_device_code and generate_user_code produce unique values [contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]."""
        fixture = await self._fixture()
        devices, client = fixture.devices, fixture.client
        first = Secret.of(await devices.generate_device_code(client, None))
        assert not first.equals(Secret.of(await devices.generate_device_code(client, None)))
        user_code = Secret.of(await devices.generate_user_code(client, None))
        assert not user_code.equals(Secret.of(await devices.generate_user_code(client, None)))

    async def test_save_and_lookup_by_device_code(self) -> None:
        """save, then look up by device code [contract:device-authorization-service/save-lookup-device-code]."""
        fixture = await self._fixture()
        auth = await self._new(fixture)
        await fixture.devices.save(auth)
        fetched = await fixture.devices.get_by_device_code(auth.device_code.expose())
        assert fetched is not None
        assert secret_text(fetched.device_code, "DeviceAuthorization.device_code") == (
            auth.device_code.expose()
        )
        assert fetched.client.id == fixture.client.id

    async def test_save_and_lookup_by_user_code(self) -> None:
        """save, then look up by user code [contract:device-authorization-service/save-lookup-user-code]."""
        fixture = await self._fixture()
        auth = await self._new(fixture)
        await fixture.devices.save(auth)
        fetched = await fixture.devices.get_by_user_code(auth.user_code.expose())
        assert fetched is not None
        assert secret_text(fetched.user_code, "DeviceAuthorization.user_code") == (
            auth.user_code.expose()
        )

    async def test_unknown_codes_find_nothing(self) -> None:
        """get_by_device_code and get_by_user_code return None for unknown codes [contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]."""
        fixture = await self._fixture()
        assert await fixture.devices.get_by_device_code("missing") is None
        assert await fixture.devices.get_by_user_code("missing") is None

    async def test_placeholder_finds_nothing(self) -> None:
        """Lookups find nothing for the placeholder a secret prints, with an authorization saved [contract:device-authorization-service/getbydevicecode-getbyusercode-find-nothing-by-placeholder]."""
        fixture = await self._fixture()
        await fixture.devices.save(await self._new(fixture))
        why = "a store that saved str(code) instead of code.expose() keys every authorization by the placeholder"
        assert await fixture.devices.get_by_device_code(SECRET_PLACEHOLDER) is None, why
        assert await fixture.devices.get_by_user_code(SECRET_PLACEHOLDER) is None, why

    async def test_approve_records_user(self) -> None:
        """Approve marks the authorization with the approving user [contract:device-authorization-service/approve-marks-authorization-approving-user]."""
        fixture = await self._fixture()
        auth = await self._new(fixture)
        await fixture.devices.save(auth)
        approved = await fixture.devices.approve(device_authorization_key(auth), fixture.user)
        assert approved.authorized is True
        assert approved.user is not None
        assert approved.user.id == fixture.user.id
        refetched = await fixture.devices.get_by_device_code(auth.device_code.expose())
        assert refetched is not None
        assert refetched.authorized is True

    async def test_deny_records_denial(self) -> None:
        """Deny marks the authorization as denied [contract:device-authorization-service/deny-marks-authorization-denied]."""
        fixture = await self._fixture()
        auth = await self._new(fixture)
        await fixture.devices.save(auth)
        denied = await fixture.devices.deny(device_authorization_key(auth))
        assert denied.denied is True
        refetched = await fixture.devices.get_by_device_code(auth.device_code.expose())
        assert refetched is not None
        assert refetched.denied is True

    async def test_update_last_polled_records_time(self) -> None:
        """update_last_polled records a poll time [contract:device-authorization-service/updatelastpolled-records-poll-time]."""
        fixture = await self._fixture()
        auth = await self._new(fixture)
        await fixture.devices.save(auth)
        updated = await fixture.devices.update_last_polled(
            device_authorization_key(auth), auth.interval
        )
        assert updated.last_polled is not None
        refetched = await fixture.devices.get_by_device_code(auth.device_code.expose())
        assert refetched is not None
        assert refetched.last_polled is not None

    async def test_revoke_true_only_once(self) -> None:
        """Revoke answers True only for the call that removed a live authorization [contract:device-authorization-service/revoke-answers-true-only-call]."""
        fixture = await self._fixture()
        auth = await self._new(fixture)
        await fixture.devices.save(auth)
        assert await fixture.devices.revoke(device_authorization_key(auth)) is True
        assert await fixture.devices.revoke(device_authorization_key(auth)) is False

    async def test_revoke_by_device_code_clears_both(self) -> None:
        """Revoke by device code clears both lookups [contract:device-authorization-service/revoke-device-code-clears-both]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        assert await fixture.devices.revoke(device_authorization_key(saved.by_device_code)) is True
        await self._assert_unreachable(fixture, saved.auth, "a revoked authorization")

    async def test_revoke_by_user_code_clears_both(self) -> None:
        """Revoke by user code clears both lookups [contract:device-authorization-service/revoke-user-code-clears-both]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        assert await fixture.devices.revoke(device_authorization_key(saved.by_user_code)) is True
        await self._assert_unreachable(fixture, saved.auth, "a revoked authorization")

    async def test_revoke_true_once_across_keys(self) -> None:
        """Revoke answers True once across the two keys of one authorization [contract:device-authorization-service/revoke-answers-true-once-across]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        assert await fixture.devices.revoke(device_authorization_key(saved.by_device_code)) is True
        assert await fixture.devices.revoke(device_authorization_key(saved.by_user_code)) is False

    async def test_revoke_true_for_exactly_one_concurrent_claim(self) -> None:
        """Revoke answers True to exactly one of the concurrent claims [contract:device-authorization-service/revoke-answers-true-exactly-n]."""
        fixture = await self._fixture()
        for index, shape in enumerate(_SHAPES):
            saved = await self._save(fixture)

            async def claim(
                caller: int, saved: _Saved[ClientT, UserT] = saved, index: int = index
            ) -> bool:
                return await fixture.devices.revoke(
                    device_authorization_key(_pick(index, saved, caller))
                )

            claims = await race(claim)
            assert claims.count(True) == 1, (
                f"{shape}: without exchange_device_code, every caller told it claimed the"
                " device code mints its own tokens"
            )
            await self._assert_unreachable(fixture, saved.auth, shape)

    async def test_revoke_by_user_code_consumes_approved_device_code(self) -> None:
        """Revoke by user code consumes the device code of an approved authorization [contract:device-authorization-service/revoke-user-code-consumes-device-code]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        await fixture.devices.approve(device_authorization_key(saved.by_user_code), fixture.user)
        await fixture.devices.revoke(device_authorization_key(saved.by_user_code))
        assert await fixture.devices.get_by_device_code(saved.auth.device_code.expose()) is None, (
            "a cancelled authorization must not stay redeemable by its device code"
        )

    async def test_approve_by_user_code(self) -> None:
        """Approve by user code [contract:device-authorization-service/approve-by-user-code]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        approved = await fixture.devices.approve(
            device_authorization_key(saved.by_user_code), fixture.user
        )
        assert approved.authorized is True
        refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
        assert refetched is not None
        assert refetched.authorized is True
        assert refetched.user is not None
        assert refetched.user.id == fixture.user.id

    async def test_approve_by_device_code(self) -> None:
        """Approve by device code [contract:device-authorization-service/approve-by-device-code]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        await fixture.devices.approve(device_authorization_key(saved.by_device_code), fixture.user)
        refetched = await fixture.devices.get_by_user_code(saved.auth.user_code.expose())
        assert refetched is not None
        assert refetched.authorized is True

    async def test_deny_by_user_code(self) -> None:
        """Deny by user code [contract:device-authorization-service/deny-by-user-code]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        denied = await fixture.devices.deny(device_authorization_key(saved.by_user_code))
        assert denied.denied is True
        refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
        assert refetched is not None
        assert refetched.denied is True

    async def test_approve_refuses_claimed(self) -> None:
        """Approve refuses an authorization that was already claimed, without restoring it [contract:device-authorization-service/approve-refuses-authorization-was-already]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        assert await fixture.devices.revoke(device_authorization_key(saved.auth)) is True
        assert await _refused(
            fixture.devices.approve(device_authorization_key(saved.by_user_code), fixture.user)
        ), "approving a claimed or cancelled authorization must raise"
        await self._assert_unreachable(fixture, saved.auth, "a claimed authorization")

    async def test_deny_refuses_claimed(self) -> None:
        """Deny refuses an authorization that was already claimed, without restoring it [contract:device-authorization-service/deny-refuses-authorization-was-already]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        assert await fixture.devices.revoke(device_authorization_key(saved.auth)) is True
        assert await _refused(fixture.devices.deny(device_authorization_key(saved.by_user_code))), (
            "denying a claimed or cancelled authorization must raise"
        )
        await self._assert_unreachable(fixture, saved.auth, "a claimed authorization")

    async def test_approve_refuses_second_approval(self) -> None:
        """Approve refuses an authorization the user already approved, keeping the first approval [contract:device-authorization-service/approve-refuses-authorization-user-already]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        other = self.make_user(2)
        await self.add_user(fixture.services.user_service, other, "pw")
        await fixture.devices.approve(device_authorization_key(saved.by_user_code), fixture.user)
        assert await _refused(
            fixture.devices.approve(device_authorization_key(saved.by_user_code), other)
        ), "a second approval must not re-bind the device to another user"
        refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
        assert refetched is not None
        assert refetched.user is not None
        assert refetched.user.id == fixture.user.id

    async def test_approve_refuses_denied(self) -> None:
        """Approve refuses a denied authorization, which stays denied [contract:device-authorization-service/approve-refuses-denied-authorization-which]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        await fixture.devices.deny(device_authorization_key(saved.by_user_code))
        assert await _refused(
            fixture.devices.approve(device_authorization_key(saved.by_user_code), fixture.user)
        ), "a decision is final: approve after deny must raise"
        refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
        assert refetched is not None
        assert refetched.denied is True
        assert refetched.authorized is not True

    async def test_deny_refuses_approved(self) -> None:
        """Deny refuses an approved authorization, which stays approved [contract:device-authorization-service/deny-refuses-approved-authorization-which]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        await fixture.devices.approve(device_authorization_key(saved.by_user_code), fixture.user)
        assert await _refused(fixture.devices.deny(device_authorization_key(saved.by_user_code))), (
            "a decision is final: deny after approve must raise; cancel with revoke"
        )
        refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
        assert refetched is not None
        assert refetched.authorized is True
        assert refetched.denied is not True

    async def _expired(
        self, fixture: _Fixture[ClientT, UserT]
    ) -> tuple[DeviceAuthorization[ClientT, UserT], DeviceAuthorization[ClientT, UserT]]:
        # Only the user code lookup must resolve an expired record, as a
        # verification page needs it to show "expired".
        auth = replace(await self._new(fixture), expires_at=self.clock.now() - timedelta(seconds=1))
        await fixture.devices.save(auth)
        by_user_code = await fixture.devices.get_by_user_code(auth.user_code.expose())
        assert by_user_code is not None, "get_by_user_code should resolve what was saved"
        return auth, by_user_code

    async def test_approve_refuses_expired(self) -> None:
        """Approve refuses an expired authorization [contract:device-authorization-service/approve-refuses-expired-authorization]."""
        fixture = await self._fixture()
        auth, by_user_code = await self._expired(fixture)
        assert await _refused(
            fixture.devices.approve(device_authorization_key(by_user_code), fixture.user)
        ), "an expired authorization must not be approved"
        refetched = await fixture.devices.get_by_device_code(auth.device_code.expose())
        assert refetched is None or refetched.authorized is not True

    async def test_deny_refuses_expired(self) -> None:
        """Deny refuses an expired authorization [contract:device-authorization-service/deny-refuses-expired-authorization]."""
        fixture = await self._fixture()
        auth, by_user_code = await self._expired(fixture)
        assert await _refused(fixture.devices.deny(device_authorization_key(by_user_code))), (
            "an expired authorization must not be denied"
        )
        refetched = await fixture.devices.get_by_device_code(auth.device_code.expose())
        assert refetched is None or refetched.denied is not True

    async def test_approve_takes_effect_once_under_concurrency(self) -> None:
        """Approve takes effect for exactly one of the concurrent approvals [contract:device-authorization-service/approve-takes-effect-exactly-n]."""
        fixture = await self._fixture()
        other = self.make_user(2)
        await self.add_user(fixture.services.user_service, other, "pw")
        for index, shape in enumerate(_SHAPES):
            saved = await self._save(fixture)

            async def approve(
                caller: int,
                saved: _Saved[ClientT, UserT] = saved,
                index: int = index,
            ) -> DeviceAuthorization[ClientT, UserT] | None:
                try:
                    return await fixture.devices.approve(
                        device_authorization_key(_pick(index, saved, caller)),
                        fixture.user if caller % 4 < 2 else other,
                    )
                except Exception:  # noqa: BLE001 - a refused approval is the expected loss
                    return None

            approved = [result for result in await race(approve) if result is not None]
            assert len(approved) == 1, (
                f"{shape}: approval must be one conditional write on a pending record"
            )
            winner = approved[0].user
            refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
            assert refetched is not None
            assert refetched.user is not None
            assert winner is not None
            assert refetched.user.id == winner.id, (
                f"{shape}: the stored approval must be the one approve reported"
            )

    async def test_approve_racing_claim_never_restores(self) -> None:
        """Approve racing a claim never restores the claimed authorization [contract:device-authorization-service/approve-racing-claim-never-restores]."""
        fixture = await self._fixture()
        approvals = CONCURRENT_CALLERS // 2

        async def next_turn() -> None:
            await asyncio.sleep(0)

        rounds: list[tuple[str, Callable[[], Awaitable[None]] | None]] = [
            ("claims sent at once", None),
            ("claims sent on the next turn of the event loop", next_turn),
            ("claims sent 1 ms after the approvals", lambda: asyncio.sleep(0.001)),
            ("claims sent 3 ms after the approvals", lambda: asyncio.sleep(0.003)),
        ]
        for name, lag in rounds:
            saved = await self._save(fixture)

            async def call(
                caller: int,
                saved: _Saved[ClientT, UserT] = saved,
                lag: Callable[[], Awaitable[None]] | None = lag,
            ) -> bool:
                if caller < approvals:
                    # Losing to the claim is allowed; restoring the record is not.
                    with contextlib.suppress(Exception):
                        await fixture.devices.approve(
                            device_authorization_key(saved.by_user_code), fixture.user
                        )
                    return False
                if lag is not None:
                    await lag()
                return await fixture.devices.revoke(device_authorization_key(saved.by_device_code))

            claims = await race(call)
            assert claims.count(True) == 1, f"{name}: exactly one revoke claims the authorization"
            await self._assert_unreachable(
                fixture, saved.auth, f"{name}: an approval that overlaps the claim"
            )

    async def test_update_last_polled_stores_interval(self) -> None:
        """update_last_polled by device code stores the interval it is given [contract:device-authorization-service/updatelastpolled-by-device-code]."""
        fixture = await self._fixture()
        saved = await self._save(fixture)
        slower = saved.by_device_code.interval + 5
        updated = await fixture.devices.update_last_polled(
            device_authorization_key(saved.by_device_code), slower
        )
        assert updated.last_polled is not None
        assert updated.interval == slower
        refetched = await fixture.devices.get_by_device_code(saved.auth.device_code.expose())
        assert refetched is not None
        assert refetched.last_polled is not None, "the poll time must be visible to the next read"
        assert refetched.interval == slower, (
            "a slow_down raises the interval the next poll is held to"
        )

"""The contract kit fails a broken store, not only passes a correct one.

Each case wires a deliberately broken implementation into a suite in a fresh
pytest run and checks that the case guarding that bug fails.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

pytest_plugins = ["pytester"]

PYTHON = Path(__file__).resolve().parents[1]

_PRELUDE = """
import asyncio
from typing import ClassVar

from udibo.oauth2 import Client, Secret, User
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.server import TokenGenerator, opaque_token_generator
from udibo.oauth2.testing import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryUserService,
)
from udibo.oauth2.testing.contract import (
    AuthorizationCodeServiceContract,
    AuthorizationCodeServices,
    ClientServiceContract,
    ClientServices,
    DeviceAuthorizationServiceContract,
    DeviceAuthorizationServices,
    TokenGeneratorContract,
    UserServiceContract,
)
from tests.test_contract_memory import _MemoryRegistration, _services
"""


def _run_broken(
    pytester: pytest.Pytester,
    body: str,
    failing: list[str],
    prelude: str = "",
    *,
    exact: bool = True,
    messages: tuple[str, ...] = (),
) -> None:
    pytester.syspathinsert(PYTHON)
    pytester.makeini("[pytest]\nasyncio_default_fixture_loop_scope = function\n")
    pytester.makepyfile(test_broken=_PRELUDE + prelude + textwrap.dedent(body))
    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-q", "-rf")
    result.stdout.fnmatch_lines([f"FAILED *::{name}*" for name in failing], consecutive=False)
    result.stdout.no_fnmatch_line("*not natively supported*")
    for message in messages:
        result.stdout.fnmatch_lines([f"*{message}*"], consecutive=False)
    assert result.ret == pytest.ExitCode.TESTS_FAILED
    assert not exact or result.parseoutcomes().get("failed") == len(failing), (
        "the broken store must fail exactly the listed cases"
    )


def test_fails_a_user_service_that_ignores_the_password(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class AnyPassword(MemoryUserService[User]):
            async def get_authenticated(self, username, password, /):
                return await self.find_by_username(username)

        class TestBroken(_MemoryRegistration, UserServiceContract[Client, User]):
            async def make_service(self):
                return AnyPassword()
        """,
        ["test_get_authenticated_returns_none_for_wrong_password"],
    )


def test_fails_a_client_service_that_skips_the_secret(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class NoSecret(MemoryClientService[Client, User]):
            async def get_authenticated(self, client_id, secret=None, /):
                return await self.get(client_id)

        class TestBroken(_MemoryRegistration, ClientServiceContract[Client, User]):
            async def make_services(self):
                users = MemoryUserService[User]()
                return ClientServices(
                    user_service=users, client_service=NoSecret(user_service=users)
                )
        """,
        [
            "test_public_client_presenting_secret_is_refused",
            "test_confidential_client_without_secret_is_refused",
            "test_confidential_client_with_wrong_secret_is_refused",
            "test_placeholder_secret_is_refused",
        ],
    )


def test_fails_a_token_generator_that_repeats(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Fixed:
            async def generate_access_token(self, request, /):
                return "same"

            async def generate_refresh_token(self, request, /):
                return "same"

        class TestBroken(TokenGeneratorContract[Client, User]):
            async def make_generator(self):
                return Fixed()
        """,
        ["test_*unique_access*", "test_*unique_refresh*"],
    )


def test_fails_a_code_revoke_that_is_not_atomic(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class CheckThenDelete(MemoryAuthorizationCodeService[Client, User]):
            async def revoke(self, code, /):
                code_hash = sha256_hash(code)
                if code_hash not in self._codes:
                    return False
                await asyncio.sleep(0)
                self._codes.pop(code_hash, None)
                return True

        class TestBroken(_MemoryRegistration, AuthorizationCodeServiceContract[Client, User]):
            async def make_services(self):
                users, clients = _services()
                return AuthorizationCodeServices(
                    user_service=users,
                    client_service=clients,
                    authorization_code_service=CheckThenDelete(
                        client_service=clients, user_service=users
                    ),
                )
        """,
        ["test_revoke_claims_for_exactly_one_concurrent_caller"],
    )


def test_fails_a_device_approve_that_is_not_atomic(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class CheckThenApprove(MemoryDeviceAuthorizationService[Client, User]):
            async def approve(self, key, user, scope=None, /):
                stored = self._find_pending(key, "approve")
                await asyncio.sleep(0)
                stored.authorized = True
                stored.user_id = user.id
                return await self._hydrate_for(stored, key)

        class TestBroken(_MemoryRegistration, DeviceAuthorizationServiceContract[Client, User]):
            async def make_services(self):
                users, clients = _services()
                return DeviceAuthorizationServices(
                    user_service=users,
                    client_service=clients,
                    device_authorization_service=CheckThenApprove(
                        client_service=clients, user_service=users
                    ),
                )
        """,
        ["test_approve_takes_effect_once_under_concurrency"],
    )


_DEVICE_SUITE = """
        class TestBroken(_MemoryRegistration, DeviceAuthorizationServiceContract[Client, User]):
            async def make_services(self):
                users, clients = _services()
                return DeviceAuthorizationServices(
                    user_service=users,
                    client_service=clients,
                    device_authorization_service=Broken(client_service=clients, user_service=users),
                )
"""


def test_fails_a_device_revoke_that_is_not_atomic(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Broken(MemoryDeviceAuthorizationService[Client, User]):
            async def revoke(self, key, /):
                stored = self._find(key)
                if stored is None:
                    return False
                await asyncio.sleep(0)
                self._by_device.pop(stored.device_code_hash, None)
                self._by_user.pop(stored.user_code_hash, None)
                return True
        """
        + _DEVICE_SUITE,
        [
            "test_revoke_true_for_exactly_one_concurrent_claim",
            "test_approve_racing_claim_never_restores",
        ],
    )


def test_fails_a_device_approve_that_restores_a_claimed_record(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Broken(MemoryDeviceAuthorizationService[Client, User]):
            async def approve(self, key, user, scope=None, /):
                stored = self._find_pending(key, "approve")
                await asyncio.sleep(0)
                stored.authorized = True
                stored.user_id = user.id
                self._by_device[stored.device_code_hash] = stored
                self._by_user[stored.user_code_hash] = stored
                return await self._hydrate_for(stored, key)
        """
        + _DEVICE_SUITE,
        [
            "test_approve_takes_effect_once_under_concurrency",
            "test_approve_racing_claim_never_restores",
        ],
    )


def test_fails_a_device_store_that_lets_a_decision_change(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Broken(MemoryDeviceAuthorizationService[Client, User]):
            def _find_pending(self, key, method):
                stored = self._find(key)
                if stored is None:
                    raise LookupError(method)
                return stored
        """
        + _DEVICE_SUITE,
        [
            "test_approve_refuses_second_approval",
            "test_approve_refuses_denied",
            "test_deny_refuses_approved",
            "test_approve_refuses_expired",
            "test_deny_refuses_expired",
            "test_approve_takes_effect_once_under_concurrency",
        ],
    )


def test_fails_a_code_store_that_saves_the_placeholder(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Broken(MemoryAuthorizationCodeService[Client, User]):
            async def save(self, authorization_code, /):
                await super().save(authorization_code)
                code_hash = sha256_hash(authorization_code.code.expose())
                self._codes[sha256_hash(str(authorization_code.code))] = self._codes.pop(code_hash)
                return authorization_code

        class TestBroken(_MemoryRegistration, AuthorizationCodeServiceContract[Client, User]):
            async def make_services(self):
                users, clients = _services()
                return AuthorizationCodeServices(
                    user_service=users,
                    client_service=clients,
                    authorization_code_service=Broken(client_service=clients, user_service=users),
                )
        """,
        [
            "test_save_and_get_round_trip",
            "test_get_finds_nothing_by_placeholder",
            "test_revoke_deletes_code",
            "test_revoke_answers_false_when_already_revoked",
            "test_revoke_claims_for_exactly_one_concurrent_caller",
        ],
    )


def test_fails_a_token_generator_that_returns_bytes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        import uuid

        class Bytes:
            async def generate_access_token(self, request, /):
                return uuid.uuid4().bytes

            async def generate_refresh_token(self, request, /):
                return uuid.uuid4().bytes

        class TestBroken(TokenGeneratorContract[Client, User]):
            async def make_generator(self):
                return Bytes()
        """,
        ["test_*unique_access*", "test_*unique_refresh*", "test_access_token_without_user"],
    )


_CODE_EXCHANGE_PRELUDE = """
from dataclasses import replace

from udibo.oauth2.server import CodeClaimed, CodeExchanged
from udibo.oauth2.testing.contract import CodeExchangeContract, CodeExchangeServices
from tests._locking_stores import (
    CodeLocks,
    LockingAuthorizationCodeService,
    LockingCodeExchangeStore,
)


def services(store_class, barriers):
    users, clients = _services()
    codes = LockingAuthorizationCodeService(
        locks=CodeLocks(), client_service=clients, user_service=users
    )
    return CodeExchangeServices(
        user_service=users,
        client_service=clients,
        authorization_code_service=codes,
        token_store=store_class(
            codes=codes, barriers=barriers, client_service=clients, user_service=users
        ),
    )
"""


def test_fails_a_code_exchange_that_leaves_the_barrier_unwired(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Broken(LockingCodeExchangeStore):
            async def exchange_code(self, code, authorization_code, token, /):
                stored = self._prepare(replace(token, code=Secret(code)))
                if not self.held_codes.claim_held(code):
                    return CodeClaimed()
                await asyncio.sleep(0)
                self._store(stored)
                return CodeExchanged(token)

        class TestBroken(_MemoryRegistration, CodeExchangeContract[Client, User]):
            async def make_services(self, barriers):
                return services(Broken, barriers)
        """,
        [
            "test_refuses_a_second_exchange_while_the_first_is_held",
            "test_leaves_no_live_token_when_a_replay_lands_during_the_exchange",
            "test_does_not_hold_another_codes_exchange",
            "test_rolls_the_claim_back_when_the_insert_fails",
        ],
        _CODE_EXCHANGE_PRELUDE,
    )


def test_fails_a_code_exchange_whose_claim_survives_a_failed_insert(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class Broken(LockingCodeExchangeStore):
            async def exchange_code(self, code, authorization_code, token, /):
                stored = self._prepare(replace(token, code=Secret(code)))
                if not self.held_codes.claim_held(code):
                    return CodeClaimed()
                await self.barriers.after_claim()
                self._store(stored)
                return CodeExchanged(token)

        class TestBroken(_MemoryRegistration, CodeExchangeContract[Client, User]):
            async def make_services(self, barriers):
                return services(Broken, barriers)
        """,
        [
            "test_leaves_no_live_token_when_a_replay_lands_during_the_exchange",
            "test_rolls_the_claim_back_when_the_insert_fails",
        ],
        _CODE_EXCHANGE_PRELUDE,
    )


def test_fails_a_code_exchange_that_reads_then_claims(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Broken(LockingCodeExchangeStore):
            async def exchange_code(self, code, authorization_code, token, /):
                stored = self._prepare(replace(token, code=Secret(code)))
                if await self.held_codes.get(code) is None:
                    return CodeClaimed()
                await asyncio.sleep(0)
                self.held_codes.claim_held(code)
                self._store(stored)
                return CodeExchanged(token)

        class TestBroken(_MemoryRegistration, CodeExchangeContract[Client, User]):
            exchange_awaits_barrier = False

            async def make_services(self, barriers):
                return services(Broken, barriers)
        """,
        [
            "test_concurrent_exchanges_give_one_token",
            "test_leaves_no_live_token_when_a_replay_lands_during_the_exchange",
        ],
        _CODE_EXCHANGE_PRELUDE,
    )


def test_fails_a_device_code_exchange_whose_claim_survives_a_failed_insert(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.server import CodeClaimed, CodeExchanged
        from udibo.oauth2.testing.contract import (
            DeviceCodeExchangeContract,
            DeviceCodeExchangeServices,
        )
        from tests._locking_stores import (
            LockingDeviceAuthorizationService,
            LockingDeviceCodeExchangeStore,
        )

        class Broken(LockingDeviceCodeExchangeStore):
            async def exchange_device_code(self, device_code, authorization, token, /):
                stored = self._prepare(token)
                if not self.held_devices.claim_held(device_code):
                    return CodeClaimed()
                await self.barriers.after_claim()
                self._store(stored)
                return CodeExchanged(token)

        class TestBroken(_MemoryRegistration, DeviceCodeExchangeContract[Client, User]):
            async def make_services(self, barriers):
                users, clients = _services()
                devices = LockingDeviceAuthorizationService(client_service=clients, user_service=users)
                return DeviceCodeExchangeServices(
                    user_service=users,
                    client_service=clients,
                    device_authorization_service=devices,
                    token_store=Broken(
                        devices=devices, barriers=barriers, client_service=clients, user_service=users
                    ),
                )
        """,
        ["test_rolls_the_claim_back_when_the_insert_fails"],
    )


def test_fails_a_rotation_that_commits_into_a_family_revoked_while_held(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.testing import MemoryTokenStore
        from udibo.oauth2.testing.contract import TokenRotationContract, TokenRotationServices

        class Broken(MemoryTokenStore[Client, User]):
            def __init__(self, *, barriers, **kwargs):
                super().__init__(**kwargs)
                self.barriers = barriers

            async def rotate(self, current, successor, /):
                digest = sha256_hash(current.refresh_token.expose())
                prepared = self._prepare(successor)
                stored = self._by_refresh.pop(digest, None)
                if stored is None or stored.family_id in self._revoked_families:
                    return None
                self._by_access.pop(stored.access_token_hash, None)
                self._revoked[digest] = stored
                await self.barriers.after_claim()
                self._by_refresh[prepared.refresh_token_hash] = prepared
                self._by_access[prepared.access_token_hash] = prepared
                return successor

        class TestBroken(_MemoryRegistration, TokenRotationContract[Client, User]):
            async def make_services(self, barriers):
                users, clients = _services()
                return TokenRotationServices(
                    user_service=users,
                    client_service=clients,
                    token_store=Broken(
                        barriers=barriers, client_service=clients, user_service=users
                    ),
                )
        """,
        [
            "test_family_revoked_during_a_rotation",
            "test_code_replayed_during_a_rotation",
            "test_users_tokens_revoked_during_a_rotation",
            "test_rotated_out_token_revoked_during_a_rotation",
            "test_answers_a_replay_during_a_held_rotation_without_revoking_the_family",
            "test_rolls_the_claim_back_when_the_insert_fails",
        ],
    )


def test_fails_a_token_store_that_drops_exchange_and_dpop_bindings(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.testing import MemoryTokenStore
        from udibo.oauth2.testing.contract import (
            DpopTokenStorageContract,
            DpopTokenStorageServices,
            TokenExchangeContract,
            TokenExchangeServices,
        )

        class Forgetful(MemoryTokenStore[Client, User]):
            async def save(self, token, /):
                return await super().save(replace(token, actor=None, exchanged_from=None))

            async def save_refresh_token(self, token, /):
                return await super().save_refresh_token(replace(token, confirmation=None))

        class TestBrokenExchange(_MemoryRegistration, TokenExchangeContract[Client, User]):
            async def make_services(self):
                users, clients = _services()
                return TokenExchangeServices(
                    user_service=users,
                    client_service=clients,
                    token_store=Forgetful(client_service=clients, user_service=users),
                )

        class TestBrokenDpop(_MemoryRegistration, DpopTokenStorageContract[Client, User]):
            async def make_services(self):
                users, clients = _services()
                return DpopTokenStorageServices(
                    user_service=users,
                    client_service=clients,
                    token_store=Forgetful(client_service=clients, user_service=users),
                )
        """,
        [
            "test_round_trips_a_nested_actor_chain",
            "test_ends_exchanged_tokens_when_the_subject_is_revoked",
            "test_keeps_the_confirmation_through_every_read",
        ],
    )


def test_fails_stores_that_keep_their_records_in_each_handle(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.testing import MemoryTokenStore
        from udibo.oauth2.testing.contract import CodeExchangeContract, TokenRotationContract
        from tests.test_contract_memory import (
            TestMemoryCodeExchange as _Codes,
            TestMemoryDeviceCodeExchange as _Devices,
            TestMemoryTokenRotation as _Rotation,
        )

        class TestPerHandleDevices(_Devices):
            async def open_handle(self, services):
                devices = MemoryDeviceAuthorizationService(
                    client_service=services.client_service, user_service=services.user_service
                )
                return replace(
                    services,
                    device_authorization_service=devices,
                    token_store=MemoryTokenStore(
                        client_service=services.client_service,
                        user_service=services.user_service,
                        device_authorization_service=devices,
                    ),
                )

        class TestPerHandleCodes(_Codes):
            async def open_handle(self, services):
                codes = MemoryAuthorizationCodeService(
                    client_service=services.client_service, user_service=services.user_service
                )
                return replace(
                    services,
                    authorization_code_service=codes,
                    token_store=MemoryTokenStore(
                        client_service=services.client_service,
                        user_service=services.user_service,
                        authorization_code_service=codes,
                    ),
                )

        class TestPerHandleRotation(_Rotation):
            async def open_handle(self, services):
                return replace(
                    services,
                    token_store=MemoryTokenStore(
                        client_service=services.client_service,
                        user_service=services.user_service,
                    ),
                )
        """,
        [
            "TestPerHandleDevices::test_exchanges_after_the_approving_handle_closes",
            "TestPerHandleDevices::test_hands_an_authorization_to_one_of_several_handles",
            "TestPerHandleCodes::test_exchanges_a_code_after_its_writer_closes",
            "TestPerHandleCodes::test_hands_a_code_to_one_of_several_handles",
            "TestPerHandleRotation::test_rotates_a_token_after_its_writer_closes",
            "TestPerHandleRotation::test_gives_one_successor_across_handles",
        ],
    )


_TOKEN_STORE_PRELUDE = """
from udibo.oauth2.server import TokenTypeHint
from udibo.oauth2.testing import MemoryTokenStore
from udibo.oauth2.testing.contract import TokenStoreServices
from tests.test_contract_memory import _TOKEN_CLOCK, TestMemoryTokenStore


def services(store_class):
    users, clients = _services()
    return TokenStoreServices(
        user_service=users,
        client_service=clients,
        token_store=store_class(client_service=clients, user_service=users, clock=_TOKEN_CLOCK),
    )
"""


def test_fails_a_revoke_code_that_ignores_the_client_or_verifier(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class AnyClient(MemoryTokenStore):
            async def revoke_code(self, code, client=None, code_verifier_hash=None, /):
                return await super().revoke_code(code, None, code_verifier_hash)

        class AnyVerifier(MemoryTokenStore):
            async def revoke_code(self, code, client=None, code_verifier_hash=None, /):
                return await super().revoke_code(code, client, None)

        class TestAnyClient(TestMemoryTokenStore):
            async def make_services(self):
                return services(AnyClient)

        class TestAnyVerifier(TestMemoryTokenStore):
            async def make_services(self):
                return services(AnyVerifier)
        """,
        [
            "TestAnyClient::test_revoke_code_refuses_another_client",
            "TestAnyClient::test_revoke_code_revokes_for_the_issuing_client_after_a_refusal",
            "TestAnyClient::test_revoke_code_refuses_another_client_in_a_rotated_family",
            "TestAnyClient::test_revoke_code_refuses_another_client_with_the_saved_verifier",
            "TestAnyVerifier::test_revoke_code_refuses_another_verifier",
            "TestAnyVerifier::test_revoke_code_revokes_for_the_saved_verifier_after_a_refusal",
            "TestAnyVerifier::test_revoke_code_refuses_a_verifier_for_an_unbound_code",
            "TestAnyVerifier::test_revoke_code_refuses_another_verifier_in_a_rotated_family",
        ],
        _TOKEN_STORE_PRELUDE,
    )


def test_fails_a_revoke_that_reads_then_deletes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class ReadThenDelete(MemoryTokenStore):
            async def revoke(self, value, token_type, /):
                if token_type == TokenTypeHint.REFRESH_TOKEN:
                    found = await self.get_refresh_token(value) is not None
                else:
                    found = await self.get_token(value) is not None
                await asyncio.sleep(0)
                await super().revoke(value, token_type)
                return found

        class TestBroken(TestMemoryTokenStore):
            async def make_services(self):
                return services(ReadThenDelete)
        """,
        ["test_revoke_claims_refresh_token_once_under_concurrency"],
        _TOKEN_STORE_PRELUDE,
    )


def test_fails_a_code_exchange_that_drops_the_verifier(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.testing import MemoryTokenStore
        from udibo.oauth2.testing.contract import CodeExchangeServices
        from tests.test_contract_memory import TestMemoryCodeExchange

        class Unbound(MemoryTokenStore):
            async def exchange_code(self, code, authorization_code, token, /):
                return await super().exchange_code(
                    code, authorization_code, replace(token, code_verifier_hash=None)
                )

        class TestBroken(TestMemoryCodeExchange):
            async def make_services(self, barriers):
                users, clients = _services()
                codes = MemoryAuthorizationCodeService(client_service=clients, user_service=users)
                return CodeExchangeServices(
                    user_service=users,
                    client_service=clients,
                    authorization_code_service=codes,
                    token_store=Unbound(
                        client_service=clients, user_service=users, authorization_code_service=codes
                    ),
                )
        """,
        [
            "test_revokes_for_the_saved_verifier",
            "test_keeps_the_verifier_so_revoke_code_checks_it",
            "test_revokes_the_exchanged_token_when_its_own_client_replays_the_code",
            "test_leaves_no_live_token_when_a_replay_lands_during_the_exchange",
        ],
    )


_ROTATION_PRELUDE = """
from udibo.oauth2.testing.contract import TokenRotationServices
from tests._locking_stores import LockingRotationStore
from tests.test_contract_memory import TestLockingTokenRotation


def services(store_class, barriers):
    users, clients = _services()
    return TokenRotationServices(
        user_service=users,
        client_service=clients,
        token_store=store_class(barriers=barriers, client_service=clients, user_service=users),
    )
"""


def test_fails_a_rotation_that_checks_its_parent_without_a_family_lock(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class Unlocked(LockingRotationStore):
            async def rotate(self, current, successor, /):
                digest = sha256_hash(current.refresh_token.expose())
                prepared = self._prepare(successor)
                stored = self._by_refresh.get(digest)
                if stored is None:
                    return None
                await self.barriers.after_claim()
                self._by_refresh.pop(digest, None)
                self._by_access.pop(stored.access_token_hash, None)
                self._revoked[digest] = stored
                self._store(prepared)
                return successor

        class TestBroken(TestLockingTokenRotation):
            async def make_services(self, barriers):
                return services(Unlocked, barriers)
        """,
        [
            "test_rotated_out_token_revoked_during_a_rotation",
            "test_refuses_a_second_rotation_while_the_first_is_held",
            "test_answers_a_replay_during_a_held_rotation_without_revoking_the_family",
        ],
        _ROTATION_PRELUDE,
    )


def test_fails_a_rotation_that_writes_its_tombstone_after_the_claim(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class LateTombstone(LockingRotationStore):
            async def rotate(self, current, successor, /):
                digest = sha256_hash(current.refresh_token.expose())
                family = self._family_of(current.refresh_token.expose())
                async with self.families.hold_all({family, successor.family_id or ""}):
                    prepared = self._prepare(successor)
                    stored = self._by_refresh.pop(digest, None)
                    if stored is None:
                        return None
                    self._by_access.pop(stored.access_token_hash, None)
                    try:
                        await self.barriers.after_claim()
                    except BaseException:
                        self._by_refresh[digest] = stored
                        self._by_access[stored.access_token_hash] = stored
                        raise
                    stored.rotated_at = self._clock.now()
                    self._revoked[digest] = stored
                    self._store(prepared)
                    return successor

        class TestBroken(TestLockingTokenRotation):
            async def make_services(self, barriers):
                return services(LateTombstone, barriers)
        """,
        [
            "test_users_tokens_revoked_during_a_rotation",
            "test_rotated_out_token_revoked_during_a_rotation",
        ],
        _ROTATION_PRELUDE,
    )


def test_fails_a_rotation_that_leaves_the_barrier_unwired(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.testing import MemoryTokenStore

        class Unwired(LockingRotationStore):
            async def rotate(self, current, successor, /):
                await asyncio.sleep(0)
                return await MemoryTokenStore.rotate(self, current, successor)

        class TestBroken(TestLockingTokenRotation):
            async def make_services(self, barriers):
                return services(Unwired, barriers)
        """,
        [
            "test_family_revoked_during_a_rotation",
            "test_code_replayed_during_a_rotation",
            "test_users_tokens_revoked_during_a_rotation",
            "test_rotated_out_token_revoked_during_a_rotation",
            "test_refuses_a_second_rotation_while_the_first_is_held",
            "test_answers_a_replay_during_a_held_rotation_without_revoking_the_family",
            "test_does_not_hold_another_familys_rotation",
            "test_rolls_the_claim_back_when_the_insert_fails",
        ],
        _ROTATION_PRELUDE,
    )


def test_fails_sqlite_stores_that_split_the_claim_across_transactions(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        from tests import _sqlite_stores
        from tests._sqlite_stores import SqliteTokenStore
        from tests.test_contract_memory import TestSqliteCodeExchange, TestSqliteTokenRotation

        class Split(SqliteTokenStore):
            async def rotate(self, current, successor, /):
                if await self.get_refresh_token(current.refresh_token.expose()) is None:
                    return None
                await asyncio.sleep(0.01)
                await self.revoke(current.refresh_token.expose(), TokenTypeHint.REFRESH_TOKEN)
                return await self.save_refresh_token(successor)

            async def exchange_code(self, code, authorization_code, token, /):
                codes = _sqlite_stores.SqliteAuthorizationCodeService(
                    handle=self.handle, client_service=self._clients, user_service=self._users
                )
                if await codes.get(code) is None:
                    return CodeClaimed()
                await asyncio.sleep(0.01)
                await codes.revoke(code)
                await self.save(replace(token, code=Secret(code)))
                return CodeExchanged(token)

        def split(services):
            store = services.token_store
            return replace(
                services,
                token_store=Split(
                    handle=store.handle,
                    client_service=services.client_service,
                    user_service=services.user_service,
                ),
            )

        class TestSplitCodes(TestSqliteCodeExchange):
            async def open_handle(self, services):
                return split(await super().open_handle(services))

        class TestSplitRotation(TestSqliteTokenRotation):
            async def open_handle(self, services):
                return split(await super().open_handle(services))
        """,
        [
            "TestSplitCodes::test_hands_a_code_to_one_of_several_handles",
            "TestSplitRotation::test_gives_one_successor_across_handles",
        ],
        """
from dataclasses import replace
from udibo.oauth2.server import CodeClaimed, CodeExchanged, TokenTypeHint
""",
        # The closed-writer cases also fail here, depending on what ran before.
        exact=False,
    )


_DISCOVERY_PRELUDE = """
from udibo.oauth2.client import DiscoveryCacheEntry
from udibo.oauth2.testing.contract import DiscoveryCacheContract
"""


def test_fails_a_discovery_cache_that_loads_once_per_caller(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class EachLoads:
            def __init__(self):
                self.entries = {}

            async def resolve(self, issuer, load, /):
                if issuer not in self.entries:
                    self.entries[issuer] = DiscoveryCacheEntry(await load(), None)
                return self.entries[issuer]

        class TestBroken(DiscoveryCacheContract):
            async def make_cache(self):
                return EachLoads()
        """,
        [
            "test_gives_an_overlapping_caller_the_loads_metadata",
            "test_gives_an_overlapping_caller_the_loads_error",
            "test_keeps_the_shared_load_when_a_follower_is_cancelled",
        ],
        _DISCOVERY_PRELUDE,
    )


def test_fails_a_discovery_cache_whose_follower_cancels_the_load(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class Unshielded:
            def __init__(self):
                self.entries = {}
                self.flights = {}

            async def resolve(self, issuer, load, /):
                if issuer in self.entries:
                    return self.entries[issuer]
                if issuer not in self.flights:
                    self.flights[issuer] = asyncio.ensure_future(load())
                metadata = await self.flights[issuer]
                self.flights.pop(issuer, None)
                self.entries[issuer] = DiscoveryCacheEntry(metadata, None)
                return self.entries[issuer]

        class TestBroken(DiscoveryCacheContract):
            async def make_cache(self):
                return Unshielded()
        """,
        [
            "test_does_not_keep_a_failed_load",
            "test_gives_an_overlapping_caller_the_loads_error",
            "test_keeps_the_shared_load_when_a_follower_is_cancelled",
        ],
        _DISCOVERY_PRELUDE,
    )


def test_fails_a_discovery_cache_that_keeps_a_failure(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class KeepsFailure:
            def __init__(self):
                self.flights = {}

            async def resolve(self, issuer, load, /):
                if issuer not in self.flights:
                    self.flights[issuer] = asyncio.ensure_future(load())
                return DiscoveryCacheEntry(await asyncio.shield(self.flights[issuer]), None)

        class TestBroken(DiscoveryCacheContract):
            async def make_cache(self):
                return KeepsFailure()
        """,
        [
            "test_does_not_keep_a_failed_load",
            "test_gives_an_overlapping_caller_the_loads_error",
        ],
        _DISCOVERY_PRELUDE,
    )


def test_fails_a_token_reader_that_accepts_anything(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from tests.test_contract_memory import TestMemoryTokenReader

        class Forgiving:
            def __init__(self, reader, valid):
                self.reader, self.valid = reader, valid

            async def get_token(self, access_token, /):
                token = await self.reader.get_token(self.valid)
                return replace(token, access_token=Secret(access_token), scope=None)

        class TestBroken(TestMemoryTokenReader):
            async def make_fixture(self):
                fixture = await super().make_fixture()
                return replace(
                    fixture, reader=Forgiving(fixture.reader, fixture.valid_access_token)
                )
        """,
        [
            "test_exposes_the_granted_scope",
            "test_answers_none_for_tokens_it_cannot_validate",
        ],
    )


_AUTH_REQUEST_PRELUDE = """
from dataclasses import replace
from udibo.oauth2 import ABSENT
from udibo.oauth2.client import MemoryAuthRequestStorage
from tests import _sqlite_stores
from tests.test_contract_memory import TestMemoryAuthRequestStorage, TestSqliteAuthRequestStorage
"""


def test_fails_an_auth_request_store_that_keeps_only_some_fields(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class Forgetful(MemoryAuthRequestStorage):
            async def set(self, state, record, /):
                await super().set(state, replace(record, max_age=ABSENT, replaces_session=None))

        class TestBroken(TestMemoryAuthRequestStorage):
            async def make_store(self):
                return Forgetful()
        """,
        [
            "test_round_trips_every_field",
            "test_keeps_a_recorded_max_age_of_none",
            "test_take_returns_and_removes_the_record",
            "test_take_hands_a_record_to_one_caller",
        ],
        _AUTH_REQUEST_PRELUDE,
    )


def test_fails_an_auth_request_store_whose_take_reads_then_deletes(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class ReadThenDelete(MemoryAuthRequestStorage):
            async def take(self, state, /):
                record = await self.get(state)
                await asyncio.sleep(0)
                await self.delete(state)
                return record

        class TestBroken(TestMemoryAuthRequestStorage):
            async def make_store(self):
                return ReadThenDelete()
        """,
        ["test_take_hands_a_record_to_one_caller"],
        _AUTH_REQUEST_PRELUDE,
    )


def test_fails_shared_auth_request_stores_that_lose_records_or_wipe_them(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class WipesLive(_sqlite_stores.SqliteAuthRequestStorage):
            async def clear(self):
                await self.handle.run(lambda db: db.execute("DELETE FROM auth_requests"))

        class TestWipesLive(TestSqliteAuthRequestStorage):
            async def make_store(self):
                return WipesLive(_sqlite_stores.auth_request_storage().handle)

        class TestPerHandle(TestSqliteAuthRequestStorage):
            async def open_handle(self, store):
                return _sqlite_stores.auth_request_storage()

        class SplitTake(_sqlite_stores.SqliteAuthRequestStorage):
            async def take(self, state, /):
                record = await self.get(state)
                await asyncio.sleep(0.01)
                await self.delete(state)
                return record

        class TestSplitTake(TestSqliteAuthRequestStorage):
            async def open_handle(self, store):
                return SplitTake(_sqlite_stores.open_auth_request_handle(store).handle)
        """,
        [
            "TestWipesLive::test_scoped_clear_leaves_records_in_progress",
            "TestPerHandle::test_keeps_a_record_after_its_writer_closes",
            "TestPerHandle::test_hands_a_record_to_one_of_several_handles",
            "TestSplitTake::test_hands_a_record_to_one_of_several_handles",
        ],
        _AUTH_REQUEST_PRELUDE,
    )


def test_fails_a_dpop_replay_store_that_reads_then_writes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.testing.contract import DpopReplayStoreContract

        class ReadThenWrite:
            def __init__(self):
                self.spent = {}

            async def spend(self, key, expires_at, /):
                seen = key in self.spent
                await asyncio.sleep(0)
                self.spent[key] = expires_at
                return not seen

        class TestBroken(DpopReplayStoreContract):
            async def make_store(self):
                return ReadThenWrite()
        """,
        [
            "test_lets_one_concurrent_spend_succeed",
            "test_spends_a_key_again_once_its_record_expired",
        ],
    )


def test_fails_a_rate_limit_store_that_reads_then_writes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.identity import RateLimitWindow
        from udibo.oauth2.testing.contract import RateLimitStoreContract

        class ReadThenWrite:
            def __init__(self):
                self.buckets = {}

            async def increment(self, key, window, now, /):
                count, reset_at = self.buckets.get(key, (0, now + window))
                if reset_at <= now:
                    count, reset_at = 0, now + window
                await asyncio.sleep(0)
                self.buckets[key] = (count + 1, reset_at)
                return RateLimitWindow(count + 1, reset_at)

            async def reset(self, key, /):
                self.buckets.pop(key, None)

        class TestBroken(RateLimitStoreContract):
            async def make_store(self):
                return ReadThenWrite()
        """,
        ["test_gives_every_concurrent_hit_its_own_count"],
    )


def test_fails_a_lockout_store_that_reads_then_writes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.identity import LockoutRecord
        from udibo.oauth2.testing.contract import LockoutStoreContract

        class ReadThenWrite:
            def __init__(self):
                self.records = {}

            async def get(self, user_id, now, /):
                return self.records.get(user_id)

            async def increment(self, user_id, now, /):
                record = self.records.get(user_id)
                await asyncio.sleep(0)
                if record is None or (record.locked_until is not None and record.locked_until <= now):
                    following = LockoutRecord(1)
                else:
                    following = LockoutRecord(record.failures + 1, record.locked_until)
                self.records[user_id] = following
                return following

            async def set(self, user_id, record, /):
                self.records[user_id] = record

            async def lock(self, user_id, record, now, /):
                current = self.records.get(user_id)
                await asyncio.sleep(0)
                if current is None or current.failures < record.failures:
                    return None
                if current.locked_until is not None and current.locked_until > now:
                    return current.locked_until
                self.records[user_id] = LockoutRecord(current.failures, record.locked_until)
                return record.locked_until

            async def release(self, user_id, max_attempts, now, /):
                current = self.records.get(user_id)
                await asyncio.sleep(0)
                if current is None:
                    return
                if current.locked_until is not None and current.locked_until <= now:
                    return
                failures = current.failures - 1
                if failures <= 0:
                    self.records.pop(user_id, None)
                elif current.locked_until is not None and failures >= max_attempts:
                    self.records[user_id] = LockoutRecord(failures, current.locked_until)
                else:
                    self.records[user_id] = LockoutRecord(failures)

            async def clear(self, user_id, /):
                self.records.pop(user_id, None)

        class TestBroken(LockoutStoreContract):
            async def make_store(self):
                return ReadThenWrite()
        """,
        [
            "test_increment_gives_concurrent_failures_their_own_count",
            "test_increment_gives_concurrent_attempts_on_a_lock_their_own_count",
            "test_lock_gives_concurrent_locks_one_end",
            "test_release_takes_back_one_per_release_among_attempts",
            "test_release_takes_back_one_per_concurrent_release",
        ],
    )


def test_fails_a_token_flow_store_that_reads_then_writes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.testing.contract import TokenFlowStoreContract

        class ReadThenWrite:
            def __init__(self):
                self.records = {}

            async def save(self, record, /):
                self.records[record.token_hash] = record

            async def get(self, token_hash, /):
                return self.records.get(token_hash)

            async def mark_consumed(self, token_hash, consumed_at, /):
                record = self.records.get(token_hash)
                await asyncio.sleep(0)
                if record is None or record.consumed_at is not None:
                    return False
                self.records[token_hash] = replace(record, consumed_at=consumed_at)
                return True

            async def delete_by_subject(self, purpose, subject, /):
                for key, record in list(self.records.items()):
                    if record.purpose == purpose and record.subject == subject and record.consumed_at is None:
                        del self.records[key]

            async def replace_pending(self, record, /):
                await self.delete_by_subject(record.purpose, record.subject)
                await asyncio.sleep(0)
                self.records[record.token_hash] = record

        class TestBroken(TokenFlowStoreContract):
            async def make_store(self):
                return ReadThenWrite()
        """,
        [
            "test_mark_consumed_claims_once_among_racers",
            "test_replace_pending_leaves_one_pending_among_racers",
        ],
    )


def test_fails_an_mfa_store_that_reads_then_writes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.identity import MemoryMfaStore, MfaTotpRecord

        from udibo.oauth2.testing.contract import MfaStoreContract

        class ReadThenWrite(MemoryMfaStore):
            async def activate_totp(self, user_id, secret_base32, last_step, /):
                record = await self.get_totp(user_id)
                await asyncio.sleep(0)
                pending = None if record is None else record.pending_secret_base32
                if pending is None or not pending.equals(secret_base32):
                    return False
                self._totp[user_id] = MfaTotpRecord(secret_base32=pending, last_step=last_step)
                return True

            async def advance_last_step(self, user_id, step, /):
                record = await self.get_totp(user_id)
                await asyncio.sleep(0)
                if record is None or step <= (record.last_step or -1):
                    return False
                self._totp[user_id] = replace(record, last_step=step)
                return True

            async def consume_recovery_hash(self, user_id, hash_, /):
                hashes = await self.get_recovery_hashes(user_id)
                await asyncio.sleep(0)
                if hash_ not in hashes:
                    return False
                hashes.remove(hash_)
                await self.set_recovery_hashes(user_id, hashes)
                return True

        class TestBroken(MfaStoreContract):
            async def make_store(self):
                return ReadThenWrite()
        """,
        [
            "test_activate_admits_one_of_concurrent_confirmations",
            "test_advance_admits_one_of_concurrent_claims",
            "test_advance_never_regresses",
            "test_recovery_burns_once_among_racers",
            "test_recovery_burns_two_different_codes",
        ],
    )


def test_fails_a_one_code_otp_store_run_as_many(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from tests._otp_stores import OneCodeOtpStore
        from udibo.oauth2.testing.contract import OtpStoreContract

        class TestBroken(OtpStoreContract):
            async def make_store(self):
                return OneCodeOtpStore()
        """,
        [
            "test_finds_the_greatest_created_at_not_the_last_inserted",
            "test_consume_leaves_a_newer_code_active",
            "test_consume_retires_nothing_when_the_claim_fails",
            "test_invalidate_by_id_deactivates_only_that_code",
        ],
    )


def test_fails_a_many_code_otp_store_run_as_one(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from udibo.oauth2.identity import MemoryOtpStore
        from udibo.oauth2.testing.contract import OtpStoreContract

        class TestBroken(OtpStoreContract):
            one_active_code = True

            async def make_store(self):
                return MemoryOtpStore()
        """,
        [
            "test_one_code_replaces_the_pairs_code",
            "test_one_code_finds_the_code_created_last",
            "test_one_code_consume_claims_only_the_current_code",
            "test_one_code_invalidate_by_id_leaves_no_code",
        ],
    )


def test_fails_an_otp_store_that_reads_then_writes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.identity import MemoryOtpStore
        from udibo.oauth2.testing.contract import OtpStoreContract

        class ReadThenWrite(MemoryOtpStore):
            async def record_attempt(self, code_id, /):
                record = self._records.get(code_id)
                await asyncio.sleep(0)
                if record is None:
                    return 0
                self._records[code_id] = replace(record, attempts=record.attempts + 1)
                return record.attempts + 1

            async def consume(self, code_id, subject, /):
                active = code_id in self._active
                await asyncio.sleep(0)
                if not active:
                    return False
                await self.invalidate_by_id(code_id)
                return True

        class TestBroken(OtpStoreContract):
            async def make_store(self):
                return ReadThenWrite()
        """,
        [
            "test_consume_claims_once_among_racers",
            "test_consume_retires_every_older_code",
            "test_record_attempt_gives_concurrent_guesses_their_own_count",
            "test_email_otp_service_leaves_no_older_code_redeemable",
        ],
    )


def test_fails_passkey_stores_that_read_then_write(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.identity import (
            MemoryPasskeyChallengeStore,
            MemoryPasskeyStore,
            PasskeyAddResult,
        )
        from udibo.oauth2.testing.contract import (
            PasskeyChallengeStoreContract,
            PasskeyStoreContract,
        )

        class ReadThenWrite(MemoryPasskeyStore):
            async def add_passkey(self, passkey, limit, /):
                held = await self.list_passkeys(passkey.user_id)
                exists = await self.find_passkey(passkey.credential_id)
                await asyncio.sleep(0)
                if exists is not None:
                    return PasskeyAddResult.DUPLICATE
                if len(held) >= limit:
                    return PasskeyAddResult.LIMIT_REACHED
                self._passkeys[passkey.credential_id] = passkey
                return PasskeyAddResult.ADDED

            async def record_use(self, credential_id, use, /):
                passkey = await self.find_passkey(credential_id)
                await asyncio.sleep(0)
                if passkey is None or passkey.sign_count != use.previous_sign_count:
                    return False
                self._passkeys[credential_id] = replace(passkey, sign_count=use.sign_count)
                return True

        class ReadThenDelete(MemoryPasskeyChallengeStore):
            async def take(self, ceremony_id, /):
                challenge = self._challenges.get(ceremony_id)
                await asyncio.sleep(0)
                self._challenges.pop(ceremony_id, None)
                return challenge

        class TestBroken(PasskeyStoreContract):
            async def make_store(self):
                return ReadThenWrite()

        class TestBrokenChallenges(PasskeyChallengeStoreContract):
            async def make_store(self):
                return ReadThenDelete()
        """,
        [
            "TestBroken::test_holds_the_limit_under_concurrent_registration",
            "TestBroken::test_adds_once_when_a_credential_races_itself",
            "TestBroken::test_records_a_use_only_at_the_matching_count",
            "TestBroken::test_lets_one_concurrent_use_at_a_count_win",
            "TestBrokenChallenges::test_hands_a_challenge_to_one_concurrent_taker",
        ],
    )


def test_fails_an_mfa_store_that_saves_the_placeholder(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from dataclasses import replace
        from udibo.oauth2.identity import MemoryMfaStore, MfaTotpRecord
        from udibo.oauth2.testing.contract import MfaStoreContract

        class Placeholder(MemoryMfaStore):
            async def set_pending_totp(self, user_id, secret_base32, /):
                record = self._totp.get(user_id, MfaTotpRecord())
                self._totp[user_id] = replace(record, pending_secret_base32=str(secret_base32))

            async def activate_totp(self, user_id, secret_base32, last_step, /):
                record = self._totp.get(user_id)
                if record is None or record.pending_secret_base32 != str(secret_base32):
                    return False
                self._totp[user_id] = MfaTotpRecord(
                    secret_base32=record.pending_secret_base32, last_step=last_step
                )
                return True

        class TestBroken(MfaStoreContract):
            async def make_store(self):
                return Placeholder()
        """,
        [
            "test_set_pending_does_not_activate",
            "test_set_pending_replaces_the_previous_pending_secret",
            "test_set_pending_keeps_an_active_credential",
            "test_activate_promotes_the_matching_pending_secret",
            "test_activate_refuses_a_replaced_secret",
            "test_activate_admits_one_of_concurrent_confirmations",
            "test_activate_admits_one_of_two_concurrent_enrollments",
        ],
    )


_RESET_STEPS = [
    "test_failed_reset_changes_nothing?credential?",
    "test_failed_reset_changes_nothing?legacy?",
    "test_failed_reset_changes_nothing?sessions?",
]
_REPLACE = "test_replace_credential_compares_every_value"
_IMPORTED = "test_upgrades_an_imported_credential_only_while_it_stands"
_LISTS = "test_lists_the_owners_live_sessions_most_recent_first"
_REVOKE_ALL = "test_revoke_all_ends_every_session_of_the_user_once"
_REVOKE_OTHERS = "test_revoke_others_keeps_only_the_current_session"
_CONCURRENT = "test_concurrent_revocations_count_each_session_once"

# fault -> (the cases it must fail, a message the failure must show)
_USER_STORE_FAULTS = {
    "cas-stale": (
        [_REPLACE],
        "read after a lost compare-and-set must see the committed credential",
    ),
    "cas-params": ([_REPLACE], "assert True is False"),
    "cas-identity": (
        [_REPLACE, "test_one_concurrent_replacement_wins"],
        "assert False is True",
    ),
    "cas-race": (
        ["test_upgrades_an_absent_credential_once", "test_one_concurrent_replacement_wins"],
        "exactly one concurrent replacement may win",
    ),
    "cas-legacy": ([_IMPORTED], "an imported upgrade must not outlive its imported hash"),
    "email-guard": (
        ["test_verifies_only_the_issued_for_email"],
        "a token for an old email must not verify the new email",
    ),
    "legacy-clear": (
        [_IMPORTED, "test_clears_the_selected_imported_credential"],
        "clears the selected imported credential",
    ),
    "reset-sessions": (
        ["test_reset_revokes_every_session_of_the_user"],
        "reset_credential revokes every session of the user",
    ),
    "reset-not-atomic": (_RESET_STEPS, "a failed reset must leave the credential unchanged"),
    "reset-sessions-early": (_RESET_STEPS, "a failed reset must leave the sessions live"),
    "reset-legacy-early": (
        _RESET_STEPS,
        "a failed reset must leave the imported hash in place",
    ),
    "reset-count-bool": (
        ["test_reset_revokes_every_session_of_the_user"],
        "a count must be an int",
    ),
}

_SESSION_FAULTS = {
    "revoke-owner": (
        [_REVOKE_ALL, _REVOKE_OTHERS, _CONCURRENT],
        "assert 4 == 3",
    ),
    "revoke-advisory": (
        [_REVOKE_ALL, _REVOKE_OTHERS, "test_foreign_kept_session_exempts_nothing", _CONCURRENT],
        "revokes all of the selected user's sessions immediately",
    ),
    "list-ended": (
        [_LISTS, "test_revoked_sessions_leave_the_list_at_once"],
        "lists must exclude foreign and ended sessions",
    ),
    "list-order": ([_LISTS], "lists must exclude foreign and ended sessions"),
    "list-secret": (
        [_LISTS],
        "session summaries must not expose secret/hash or token material",
    ),
}


@pytest.mark.parametrize(("fault", "expected"), _USER_STORE_FAULTS.items())
def test_fails_a_broken_identity_user_store(
    pytester: pytest.Pytester, fault: str, expected: tuple[list[str], str]
) -> None:
    failing, message = expected
    _run_broken(
        pytester,
        f"""
        from tests._identity_contract_fixtures import ContractUserStoreSuite

        class TestBroken(ContractUserStoreSuite):
            legacy_credentials = True
            fault = {fault!r}
        """,
        failing,
        messages=(message,),
    )


@pytest.mark.parametrize(("fault", "expected"), _SESSION_FAULTS.items())
def test_fails_a_broken_session_service(
    pytester: pytest.Pytester, fault: str, expected: tuple[list[str], str]
) -> None:
    failing, message = expected
    suite = "ContractListableSuite" if fault.startswith("list-") else "ContractRevocableSuite"
    _run_broken(
        pytester,
        f"""
        from tests._identity_contract_fixtures import {suite}

        class TestBroken({suite}):
            fault = {fault!r}
        """,
        failing,
        messages=(message,),
    )


def test_skips_the_imported_hash_cases_without_imported_hashes(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        from tests._identity_contract_fixtures import ContractUserStoreSuite

        class TestBroken(ContractUserStoreSuite):
            fault = "legacy-clear"

        class TestReset(ContractUserStoreSuite):
            fault = "reset-not-atomic"
        """,
        [
            "TestReset::test_failed_reset_changes_nothing?credential?",
            "TestReset::test_failed_reset_changes_nothing?sessions?",
        ],
    )


_SESSION_STORE_PRELUDE = """
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from udibo.oauth2.bff import MemorySessionStore
from udibo.oauth2.testing.contract import SessionStoreContract
"""


def test_fails_a_session_store_whose_lock_passes_no_lease(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Leaseless(MemorySessionStore):
            async def with_refresh_lock(self, cookie_value, refresh, /):
                async def without_lease(_lease):
                    return await refresh(None)

                return await super().with_refresh_lock(cookie_value, without_lease)

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Leaseless(refresh_lease=timedelta(seconds=1))
        """,
        [
            "TestBroken::test_lease_writes_while_the_lock_is_held",
            "TestBroken::test_lease_refuses_once_its_call_settled",
            "TestBroken::test_lease_cannot_act_while_a_later_call_holds_the_lock",
            "TestBroken::test_lease_destroys_only_while_it_stores_the_refresh_token",
            "TestBroken::test_lease_never_restores_a_destroyed_session",
        ],
        _SESSION_STORE_PRELUDE,
        messages=("with_refresh_lock passed the refresh no lease",),
    )


def test_fails_a_session_store_that_advertises_an_unproven_max_age(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class Advertising(MemorySessionStore):
            max_age = timedelta(hours=1)

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Advertising()
        """,
        ["TestBroken::test_never_advertises_a_max_age_it_does_not_prove"],
        _SESSION_STORE_PRELUDE,
        messages=("Implement make_bounded_store",),
    )


def test_fails_a_session_store_that_drops_created_at(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Forgetful(MemorySessionStore):
            async def create(self, data, /):
                return await super().create(
                    replace(data, created_at=datetime(1970, 1, 1, tzinfo=UTC))
                )

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Forgetful()
        """,
        ["TestBroken::test_preserves_created_at"],
        _SESSION_STORE_PRELUDE,
    )


def test_fails_a_session_store_whose_lock_lets_refreshes_overlap(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        class Unlocked(MemorySessionStore):
            async def with_refresh_lock(self, cookie_value, refresh, /):
                return await refresh(None)

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Unlocked()
        """,
        ["TestBroken::test_lock_runs_one_refresh_of_a_session_at_a_time"],
        _SESSION_STORE_PRELUDE,
        exact=False,
    )


def test_fails_a_bounded_session_store_that_never_ages_out(pytester: pytest.Pytester) -> None:
    _run_broken(
        pytester,
        """
        class Ageless(MemorySessionStore):
            max_age = timedelta(seconds=1)

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Ageless()

            async def make_bounded_store(self, max_age):
                return Ageless()

            async def wait(self, duration):
                return None
        """,
        ["TestBroken::test_stops_reading_a_session_older_than_its_max_age"],
        _SESSION_STORE_PRELUDE,
    )


def test_fails_a_session_store_with_one_lock_for_every_session(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        import asyncio

        class OneLock(MemorySessionStore):
            def __init__(self):
                super().__init__()
                self._one = asyncio.Lock()

            async def with_refresh_lock(self, cookie_value, refresh, /):
                await asyncio.sleep(0.01)  # a lock taken over the network
                async with self._one:
                    return await super().with_refresh_lock(cookie_value, refresh)

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return OneLock()
        """,
        ["TestBroken::test_lock_does_not_hold_up_another_session"],
        _SESSION_STORE_PRELUDE,
    )


def test_fails_a_session_store_whose_waiters_share_the_holders_outcome(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        import asyncio

        class Sharing(MemorySessionStore):
            def __init__(self):
                super().__init__()
                self._running = {}

            async def with_refresh_lock(self, cookie_value, refresh, /):
                await asyncio.sleep(0.01)
                running = self._running.get(cookie_value)
                if running is not None:
                    return await asyncio.shield(running)
                task = asyncio.ensure_future(super().with_refresh_lock(cookie_value, refresh))
                self._running[cookie_value] = task
                try:
                    return await task
                finally:
                    del self._running[cookie_value]

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Sharing()
        """,
        [
            "TestBroken::test_lock_runs_one_refresh_of_a_session_at_a_time",
            "TestBroken::test_lock_runs_a_waiting_refresh_after_the_holder_raised",
        ],
        _SESSION_STORE_PRELUDE,
        exact=False,
    )


def test_fails_a_session_store_that_keeps_the_lock_after_a_raise(
    pytester: pytest.Pytester,
) -> None:
    _run_broken(
        pytester,
        """
        import asyncio

        class Sticky(MemorySessionStore):
            def __init__(self):
                super().__init__()
                self._locks = {}

            async def with_refresh_lock(self, cookie_value, refresh, /):
                lock = self._locks.setdefault(cookie_value, asyncio.Lock())
                await lock.acquire()
                result = await super().with_refresh_lock(cookie_value, refresh)
                lock.release()  # skipped when refresh raises
                return result

        class TestBroken(SessionStoreContract):
            async def make_store(self):
                return Sticky()
        """,
        [
            "TestBroken::test_lock_runs_a_waiting_refresh_after_the_holder_raised",
            "TestBroken::test_lock_is_released_when_the_refresh_raises",
        ],
        _SESSION_STORE_PRELUDE,
    )

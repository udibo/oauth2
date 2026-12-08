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


def _run_broken(pytester: pytest.Pytester, body: str, failing: list[str]) -> None:
    pytester.syspathinsert(PYTHON)
    pytester.makeini("[pytest]\nasyncio_default_fixture_loop_scope = function\n")
    pytester.makepyfile(test_broken=_PRELUDE + textwrap.dedent(body))
    result = pytester.runpytest_inprocess("-p", "no:cacheprovider", "-q", "-rf")
    result.stdout.fnmatch_lines([f"FAILED *::{name}*" for name in failing], consecutive=False)
    assert result.ret == pytest.ExitCode.TESTS_FAILED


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

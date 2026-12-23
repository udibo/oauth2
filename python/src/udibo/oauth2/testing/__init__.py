"""Helpers for testing applications that use ``udibo.oauth2``.

The in-memory services here back tests and examples; nothing they hold
outlives the process. The pytest contract suites for stores are in
:mod:`udibo.oauth2.testing.contract`, which needs the ``testing`` extra.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from udibo.oauth2.testing._memory import (
    MemoryAuthorizationCodeService,
    MemoryClientService,
    MemoryDeviceAuthorizationService,
    MemoryTokenStore,
    MemoryUserService,
)
from udibo.oauth2.testing._passkeys import (
    TestPasskeyAttestation,
    TestPasskeyAuthenticator,
    TestPasskeyCredential,
)
from udibo.oauth2.testing._server import (
    MemoryAuthorizationServerClientSeed,
    MemoryAuthorizationServerEndpoints,
    MemoryAuthorizationServerGrants,
    MemoryAuthorizationServerHarness,
    MemoryAuthorizationServerServices,
    MemoryAuthorizationServerUserSeed,
    create_memory_authorization_server,
)
from udibo.oauth2.testing._tenant import FakeTenant, create_fake_tenant
from udibo.oauth2.testing._tenant_models import (
    FakeTenantClient,
    FakeTenantGrant,
    FakeTenantLinkedAccount,
    FakeTenantMachinePermission,
    FakeTenantMembership,
    FakeTenantOrganization,
    FakeTenantOrganizationRole,
    FakeTenantResource,
    FakeTenantSignIn,
    FakeTenantSubject,
    FakeTenantTokenRequest,
    FakeTenantUser,
)

__all__ = [
    "FakeTenant",
    "FakeTenantClient",
    "FakeTenantGrant",
    "FakeTenantLinkedAccount",
    "FakeTenantMachinePermission",
    "FakeTenantMembership",
    "FakeTenantOrganization",
    "FakeTenantOrganizationRole",
    "FakeTenantResource",
    "FakeTenantSignIn",
    "FakeTenantSubject",
    "FakeTenantTokenRequest",
    "FakeTenantUser",
    "ManualClock",
    "MemoryAuthorizationCodeService",
    "MemoryAuthorizationServerClientSeed",
    "MemoryAuthorizationServerEndpoints",
    "MemoryAuthorizationServerGrants",
    "MemoryAuthorizationServerHarness",
    "MemoryAuthorizationServerServices",
    "MemoryAuthorizationServerUserSeed",
    "MemoryClientService",
    "MemoryDeviceAuthorizationService",
    "MemoryTokenStore",
    "MemoryUserService",
    "TestPasskeyAttestation",
    "TestPasskeyAuthenticator",
    "TestPasskeyCredential",
    "create_fake_tenant",
    "create_memory_authorization_server",
]


class ManualClock:
    """A clock that stands still until the test moves it.

    >>> from datetime import timedelta
    >>> clock = ManualClock(datetime(2026, 1, 1, tzinfo=UTC))
    >>> clock.advance(timedelta(seconds=90))
    >>> clock.now().isoformat()
    '2026-01-01T00:01:30+00:00'
    """

    __slots__ = ("_now",)

    def __init__(self, start: datetime | None = None) -> None:
        start = start if start is not None else datetime(2026, 1, 1, tzinfo=UTC)
        if start.tzinfo is None:
            raise ValueError("ManualClock needs a timezone-aware start time")
        self._now = start

    def now(self) -> datetime:
        """Return the clock's current time."""
        return self._now

    def advance(self, delta: timedelta) -> None:
        """Move the clock forward by ``delta`` (backward when it is negative)."""
        self._now += delta

    def set(self, moment: datetime) -> None:
        """Set the clock to ``moment``."""
        if moment.tzinfo is None:
            raise ValueError("ManualClock needs a timezone-aware time")
        self._now = moment

    def __repr__(self) -> str:
        return f"ManualClock({self._now.isoformat()})"

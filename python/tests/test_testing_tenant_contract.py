"""The fake tenant passes the tenant contract suite, as TypeScript's ``createFakeTenant`` does."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Literal

from tests._tenant import Browser
from udibo.oauth2.grant_types import GrantType
from udibo.oauth2.testing import (
    FakeTenant,
    FakeTenantClient,
    FakeTenantGrant,
    FakeTenantLinkedAccount,
    FakeTenantMembership,
    FakeTenantOrganization,
    FakeTenantOrganizationRole,
    FakeTenantResource,
    FakeTenantSignIn,
    FakeTenantSubject,
    FakeTenantUser,
    create_fake_tenant,
)
from udibo.oauth2.testing.contract import (
    TenantContract,
    TenantContractClient,
    TenantContractFixture,
    TenantContractMachinePermission,
    TenantContractTokens,
)
from udibo.oauth2.transport import HttpTransport

_CLIENT = TenantContractClient(id="contract-app", secret="contract-secret")
_REDIRECT = "http://app.localhost/callback"


class _FakeTenantFixture(TenantContractFixture):
    """Seeds a :class:`FakeTenant` as the contract asks, signing in through its authorize endpoint."""

    def __init__(self, tenant: FakeTenant) -> None:
        self.tenant = tenant
        self.issuer = tenant.issuer
        self.client = _CLIENT
        self.transport: HttpTransport | None = tenant.transport
        self._signed_in: str | None = None
        self._browser: Browser | None = None

    async def add_user(
        self,
        permissions: Sequence[str],
        *,
        email: str | None = None,
        email_verified: bool = True,
        password: bool = True,
    ) -> str:
        user_id = str(uuid.uuid4())
        await self.tenant.add_user(
            FakeTenantUser(
                id=user_id,
                username=user_id,
                permissions=tuple(permissions),
                email=email,
                email_verified=email_verified,
                has_password=password,
            )
        )
        return user_id

    async def link_account(self, user_id: str, *, provider: str, email: str | None) -> str:
        return self.tenant.link_account(
            user_id, FakeTenantLinkedAccount(provider=provider, email=email)
        )

    async def add_organization(self) -> str:
        organization_id = str(uuid.uuid4())
        self.tenant.add_organization(
            FakeTenantOrganization(id=organization_id, slug=f"org-{organization_id}")
        )
        return organization_id

    async def add_member(
        self, organization_id: str, user_id: str, permissions: Sequence[str]
    ) -> None:
        self.tenant.add_member(
            organization_id,
            user_id,
            FakeTenantMembership(roles=("member",), permissions=tuple(permissions)),
        )

    async def remove_member(self, organization_id: str, user_id: str) -> None:
        self.tenant.remove_member(organization_id, user_id)

    async def add_role(self, permissions: Sequence[str]) -> str:
        return self.tenant.define_organization_role(
            FakeTenantOrganizationRole(
                slug=f"contract-{uuid.uuid4()}", permissions=tuple(permissions)
            )
        )

    async def deregister_permission(self, key: str) -> None:
        self.tenant.deregister_permission(key)

    async def grant(
        self,
        *,
        resource_type: str,
        resource_id: str,
        subject_type: Literal["user", "organization"],
        subject_id: str,
        permissions: Sequence[str],
    ) -> None:
        self.tenant.register_resource_type(resource_type)
        self.tenant.grant(
            FakeTenantGrant(
                resource=FakeTenantResource(type=resource_type, id=resource_id),
                subject=FakeTenantSubject(type=subject_type, id=subject_id),
                permissions=tuple(permissions),
            )
        )

    async def sign_in(
        self, user_id: str, organization_id: str | None = None, *, same_browser: bool = False
    ) -> TenantContractTokens:
        if not same_browser:
            self._signed_in = user_id
            self._browser = Browser(
                self.tenant,
                client_id=_CLIENT.id,
                client_secret=_CLIENT.secret,
                redirect_uri=_REDIRECT,
            )
            self.tenant.sign_in_as(user_id, FakeTenantSignIn(organization_id=organization_id))
        elif self._signed_in != user_id or self._browser is None:
            raise AssertionError("same_browser continues only the latest sign-in")
        tokens = await self._browser.sign_in(scope="openid offline_access")
        return TenantContractTokens(
            access_token=tokens["access_token"], refresh_token=tokens["refresh_token"]
        )

    async def add_machine_client(
        self,
        *,
        scopes: Sequence[str],
        permissions: Sequence[TenantContractMachinePermission],
        confidential: bool = True,
    ) -> TenantContractClient:
        client_id = f"contract-machine-{str(uuid.uuid4())[:8]}"
        secret = str(uuid.uuid4()) if confidential else None
        await self.tenant.add_client(
            FakeTenantClient(
                id=client_id,
                secret=secret,
                grants=(GrantType.CLIENT_CREDENTIALS,),
                scopes=tuple(scopes),
                machine_permissions=tuple(permissions),
            )
        )
        return TenantContractClient(id=client_id, secret=secret)


async def _new_tenant() -> FakeTenant:
    tenant = await create_fake_tenant(issuer="http://tenant.test")
    await tenant.add_client(
        FakeTenantClient(id=_CLIENT.id, secret=_CLIENT.secret, redirect_uris=(_REDIRECT,))
    )
    return tenant


class TestFakeTenantContract(TenantContract):
    async def make_fixture(self) -> TenantContractFixture:
        return _FakeTenantFixture(await _new_tenant())


_shared: list[_FakeTenantFixture] = []


class TestOneFakeTenantForEveryCase(TenantContract):
    """One long-lived tenant serves every case, as a real tenant would."""

    async def make_fixture(self) -> TenantContractFixture:
        if not _shared:
            _shared.append(_FakeTenantFixture(await _new_tenant()))
        return _shared[0]

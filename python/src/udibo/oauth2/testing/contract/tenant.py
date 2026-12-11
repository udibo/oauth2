"""The tenant contract suite: what a Udibo Identity tenant answers an application.

It covers what the tenant answers about its signed-in people: what
introspection reports, what ``GET /api/memberships`` lists, what
``POST /api/check`` and ``POST /api/check/batch`` answer, the organization API
under ``/api/organizations`` and the account API under ``/api/account``. It
also covers what the tenant answers the application itself: the
``client_credentials`` grant, and ``GET /api/resource-grants`` under the
application's own machine token.

The suite runs against :func:`udibo.oauth2.testing.create_fake_tenant`, and
against the real identity service, so the fake an app tests with answers the
way the tenant it ships against does. Subclass :class:`TenantContract` as a
``Test...`` class and implement :meth:`TenantContract.make_fixture` to hold
another stand-in to the same answers::

    from udibo.oauth2.testing.contract import TenantContract, TenantContractFixture

    class TestMyTenant(TenantContract):
        async def make_fixture(self) -> TenantContractFixture:
            return await start_seeded_tenant()

Each case seeds what it needs through the fixture, so cases are independent
and need no shared state. The permissions and resource type the suite seeds
are namespaced ``contract``, and the resource ids carry a suffix of their own
in each case, so one long-lived tenant can serve every case, and other suites,
as long as nothing else uses that namespace. Every case adds people, and the
organization cases add organizations, invitations and up to five permission
keys; run the suite against a tenant you can discard, since nothing is
removed afterwards.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final, Literal, Protocol, TypeAlias, cast
from urllib.parse import quote, urlencode

import pytest

from udibo.oauth2._url import parse_url
from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.http import Request, Response
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, HttpTransport

__all__ = [
    "TenantContract",
    "TenantContractClient",
    "TenantContractFixture",
    "TenantContractMachinePermission",
    "TenantContractTokens",
]

TenantContractMachinePermission: TypeAlias = Literal["resource_grants.read"]
"""A management permission a tenant administrator assigns a machine application.

The suite assigns ``resource_grants.read``, which ``GET /api/resource-grants``
requires.
"""


@dataclass(frozen=True, slots=True, kw_only=True)
class TenantContractTokens:
    """A token response from a completed sign-in."""

    access_token: str = field(repr=False)
    """The access token the sign-in issued."""
    refresh_token: str = field(repr=False)
    """The refresh token the sign-in issued."""


@dataclass(frozen=True, slots=True, kw_only=True)
class TenantContractClient:
    """An application's credentials at the token endpoint."""

    id: str
    """The client id."""
    secret: str | None = field(default=None, repr=False)
    """The client secret, which a public application is never issued."""


class TenantContractFixture(Protocol):
    """A tenant under test, and how the suite seeds it.

    Implement it structurally or subclass it: a subclass inherits the
    defaults of :attr:`transport`, :meth:`deregister_permission` and
    :meth:`aclose`.
    """

    issuer: str
    """The tenant's origin; its RFC 8414 metadata is served beneath it."""
    client: TenantContractClient
    """A confidential first-party client the suite signs in, introspects,
    refreshes and revokes with. It must have a secret and be allowed the
    ``refresh_token`` grant."""
    transport: HttpTransport | None = None
    """How the suite reaches the tenant. ``None`` (the default) sends through
    an :class:`~udibo.oauth2.transport.AiohttpTransport` that may reach a
    private address, which the suite closes; supply one when the tenant runs
    in process or answers only through a proxy."""

    async def add_user(
        self,
        permissions: Sequence[str],
        *,
        email: str | None = None,
        email_verified: bool = True,
        password: bool = True,
    ) -> str:
        """Add a person holding ``permissions`` tenant-wide and return their id.

        With ``email`` omitted the fixture may give the person any address or
        none. ``email_verified`` says whether the address is verified. With
        ``password=False`` the person has no password, and the fixture must
        still sign them in, as a tenant signs such a person in through a
        linked account.
        """
        ...

    async def link_account(self, user_id: str, *, provider: str, email: str | None) -> str:
        """Link an external sign-in account to a person and return the linked account's id."""
        ...

    async def add_organization(self) -> str:
        """Add an organization and return its id."""
        ...

    async def add_member(
        self, organization_id: str, user_id: str, permissions: Sequence[str]
    ) -> None:
        """Make a person a ``member`` of an organization, holding ``permissions`` inside it."""
        ...

    async def remove_member(self, organization_id: str, user_id: str) -> None:
        """End a membership."""
        ...

    async def add_role(self, permissions: Sequence[str]) -> str:
        """Define a tenant-wide role carrying ``permissions`` and return its id.

        An organization's manager may grant the role to a member through
        ``POST /api/organizations/{organization_id}/members/{user_id}/roles``.
        """
        ...

    async def deregister_permission(self, key: str) -> None:
        """Remove a permission key from the tenant's registry.

        This is what an administrator deleting the key does: every role keeps
        carrying the key, but no role confers it or is listed for it any more.
        The suite deregisters only keys it named for this purpose.

        Raises:
            NotImplementedError: When the tenant cannot; the cases that need
                it are skipped. This is the default.

        """
        raise NotImplementedError

    async def grant(
        self,
        *,
        resource_type: str,
        resource_id: str,
        subject_type: Literal["user", "organization"],
        subject_id: str,
        permissions: Sequence[str],
    ) -> None:
        """Grant ``permissions`` on one resource instance to a person or an organization.

        A grant to an organization reaches every member. The fixture registers
        the resource type if it is new.
        """
        ...

    async def sign_in(
        self, user_id: str, organization_id: str | None = None, *, same_browser: bool = False
    ) -> TenantContractTokens:
        """Sign the person in through the authorization-code flow and return the tokens.

        With an organization named, the credential is issued in it; with
        none, the sign-in picks nothing and leaves the tenant to decide. Each
        sign-in comes from a new browser and so starts a login session of its
        own. With ``same_browser=True`` it comes from the browser this
        person's previous sign-in used, so the tenant continues that login
        session; the suite asks for it only straight after that sign-in.
        """
        ...

    async def add_machine_client(
        self,
        *,
        scopes: Sequence[str],
        permissions: Sequence[TenantContractMachinePermission],
        confidential: bool = True,
    ) -> TenantContractClient:
        """Register an application allowed the ``client_credentials`` grant and no other.

        Its tokens may carry ``scopes`` and nothing else, and a tenant
        administrator has assigned it ``permissions``. With
        ``confidential=False`` it is public and issued no secret, and the
        suite expects the token endpoint to refuse it the grant as
        ``invalid_client``. A tenant that refuses to register a public
        application allowed the grant may leave the grant off, since that
        refusal belongs to client authentication and comes before the grant
        is considered. Returns the credentials it signs in with.
        """
        ...

    async def aclose(self) -> None:
        """Release what the fixture allocated. Does nothing by default."""
        return


_CONTRACT_TENANT: Final = "contract:tenant"
_ORGANIZATIONS_READ: Final = "identity:organizations:read"
_APP_PERMISSION: Final = "contract:app"


@dataclass(frozen=True, slots=True)
class _Reply:
    status: int
    response: Response
    body: Any

    def header(self, name: str) -> str:
        return self.response.header(name) or ""

    def detail(self) -> object:
        body: object = self.body
        return cast("dict[str, object]", body).get("detail") if isinstance(body, dict) else None


@dataclass(frozen=True, slots=True)
class _Person:
    id: str
    email: str
    token: str = field(repr=False)


@dataclass(slots=True)
class _People:
    member: str = ""
    outsider: str = ""
    leaver: str = ""
    solo: str = ""


@dataclass(slots=True)
class _Organizations:
    home: str = ""
    other: str = ""
    unjoined: str = ""


@dataclass(slots=True)
class _Seats:
    owner: _Person
    admin: _Person
    member: _Person
    outsider: _Person
    rival: _Person
    rival_member: _Person
    organization: dict[str, Any]
    rival_organization: dict[str, Any]
    rival_invitation_id: str


def _new_email() -> str:
    return f"contract-{uuid.uuid4()}@example.com"


def _new_slug() -> str:
    return f"contract-{str(uuid.uuid4())[:13]}"


def _sorted(values: object) -> list[Any]:
    """A claim's list, sorted; an absent claim is empty, and any other value fails."""
    if values is None:
        return []
    assert isinstance(values, list), f"expected a list, got {values!r}"
    listed: list[Any] = values  # pyright: ignore[reportUnknownVariableType]
    return sorted(listed)


def _ids(rows: Sequence[Mapping[str, Any]]) -> list[Any]:
    return [row["id"] for row in rows]


class _Run:
    """One case's connection to the tenant: requests, and the seeding steps cases share."""

    def __init__(self, tenant: TenantContractFixture, transport: HttpTransport) -> None:
        self.tenant = tenant
        self.transport = transport
        issuer = parse_url(tenant.issuer)
        assert issuer is not None, "the fixture's issuer is not a URL"
        self.origin = issuer.origin
        self.metadata: dict[str, Any] = {}
        self.tag = uuid.uuid4().hex[:12]
        """Suffixes the resource ids this case grants on, so a tenant shared between cases is safe."""
        self.direct = f"direct-{self.tag}"
        self.shared = f"shared-{self.tag}"
        self.ranked = f"ranked-{self.tag}"
        self.people = _People()
        self.organizations = _Organizations()

    # Requests.

    def _url(self, path: str) -> str:
        return path if "://" in path else f"{self.origin}{path}"

    async def send(
        self,
        method: str,
        path: str,
        *,
        headers: Sequence[tuple[str, str]] = (),
        body: bytes = b"",
    ) -> Response:
        request = Request(method=method, url=self._url(path), headers=tuple(headers), body=body)
        return await self.transport.send(request, HttpLimits())

    @staticmethod
    def _reply(response: Response) -> _Reply:
        # A refusal from a proxy or framework may not be JSON; its status is what the case reads.
        try:
            body = json.loads(response.body) if response.body else None
        except ValueError:
            body = None
        return _Reply(response.status, response, body)

    def client_auth(self, client: TenantContractClient | None = None) -> tuple[str, str]:
        client = client or self.tenant.client
        assert client.secret, "the fixture's client must have a secret"
        return ("authorization", encode_basic_auth(client.id, client.secret))

    async def form(
        self, url: str, form: Mapping[str, str], client: TenantContractClient | None = None
    ) -> _Reply:
        response = await self.send(
            "POST",
            url,
            headers=(
                self.client_auth(client),
                ("content-type", "application/x-www-form-urlencoded"),
            ),
            body=urlencode(form).encode(),
        )
        return self._reply(response)

    async def call(
        self, access_token: str | None, method: str, path: str, body: object = None
    ) -> _Reply:
        headers: list[tuple[str, str]] = []
        if access_token:
            headers.append(("authorization", f"Bearer {access_token}"))
        content = b""
        if body is not None:
            headers.append(("content-type", "application/json"))
            content = json.dumps(body).encode()
        return self._reply(await self.send(method, path, headers=headers, body=content))

    async def ask(self, access_token: str, path: str, body: object) -> _Reply:
        reply = await self.call(access_token, "POST", path, body)
        return _Reply(reply.status, reply.response, reply.body if reply.body is not None else {})

    async def introspect(
        self, access_token: str, client: TenantContractClient | None = None
    ) -> dict[str, Any]:
        reply = await self.form(
            self.metadata["introspection_endpoint"], {"token": access_token}, client
        )
        assert reply.status == 200, reply.body
        return cast("dict[str, Any]", reply.body)

    async def refresh(self, refresh_token: str) -> _Reply:
        return await self.form(
            self.metadata["token_endpoint"],
            {"grant_type": "refresh_token", "refresh_token": refresh_token},
        )

    # Seeding.

    async def seed_base(self) -> None:
        """The people, organizations and grants the introspection and check cases read."""
        tenant, people, organizations = self.tenant, self.people, self.organizations
        people.member = await tenant.add_user([_CONTRACT_TENANT])
        people.outsider = await tenant.add_user([])
        people.leaver = await tenant.add_user([])
        people.solo = await tenant.add_user([])
        organizations.home = await tenant.add_organization()
        organizations.other = await tenant.add_organization()
        organizations.unjoined = await tenant.add_organization()
        await tenant.add_member(organizations.home, people.member, ["contract:home"])
        await tenant.add_member(organizations.other, people.member, ["contract:other"])
        await tenant.add_member(organizations.home, people.outsider, [])
        await tenant.add_member(organizations.home, people.leaver, ["contract:home"])
        await tenant.add_member(organizations.other, people.solo, ["contract:other"])
        await tenant.grant(
            resource_type="contract_document",
            resource_id=self.direct,
            subject_type="user",
            subject_id=people.outsider,
            permissions=["contract:read"],
        )
        await tenant.grant(
            resource_type="contract_document",
            resource_id=self.shared,
            subject_type="organization",
            subject_id=organizations.home,
            permissions=["contract:write"],
        )

    async def person(self, *, email: str | None = None, email_verified: bool = True) -> _Person:
        address = email or _new_email()
        person_id = await self.tenant.add_user([], email=address, email_verified=email_verified)
        tokens = await self.tenant.sign_in(person_id)
        return _Person(person_id, address, tokens.access_token)

    async def memberships_of(self, access_token: str) -> list[dict[str, Any]]:
        reply = await self.call(access_token, "GET", "/api/memberships")
        assert reply.status == 200, reply.body
        return cast("list[dict[str, Any]]", reply.body["memberships"])

    async def create_organization(self, access_token: str) -> dict[str, Any]:
        slug = _new_slug()
        reply = await self.call(
            access_token, "POST", "/api/organizations", {"name": f"Contract {slug}", "slug": slug}
        )
        assert reply.status == 201, reply.body
        return cast("dict[str, Any]", reply.body)

    async def invite(
        self, access_token: str, organization_id: str, email: str, role: str
    ) -> _Reply:
        return await self.call(
            access_token,
            "POST",
            f"/api/organizations/{organization_id}/invitations",
            {"email": email, "role": role},
        )

    async def accept(self, access_token: str, offer_id: str) -> dict[str, Any]:
        reply = await self.call(
            access_token, "POST", f"/api/organizations/offers/{offer_id}/accept"
        )
        assert reply.status == 200, reply.body
        return cast("dict[str, Any]", reply.body)

    async def seat(
        self, manager_token: str, organization_id: str, invitee: _Person, role: str
    ) -> None:
        offered = await self.invite(manager_token, organization_id, invitee.email, role)
        assert offered.status == 201, offered.body
        assert offered.body["status"] == "membership", offered.body["status"]
        accepted = await self.accept(invitee.token, offered.body["membership"]["id"])
        assert accepted["status"] == "accepted"

    async def members_of(self, access_token: str, organization_id: str) -> _Reply:
        return await self.call(access_token, "GET", f"/api/organizations/{organization_id}/members")

    async def invitation_ids_of(self, access_token: str, organization_id: str) -> list[str]:
        listed = await self.call(
            access_token, "GET", f"/api/organizations/{organization_id}/invitations"
        )
        assert listed.status == 200, listed.body
        return _ids(listed.body["data"])

    async def offers_of(self, access_token: str) -> list[str]:
        reply = await self.call(access_token, "GET", "/api/organizations/offers")
        assert reply.status == 200, reply.body
        return sorted(offer["id"] for offer in reply.body["offers"])

    async def seat_organization(self) -> _Seats:
        """The organization API's cast: an organization, a rival, and an invitation to the rival."""
        owner, admin, member = await self.person(), await self.person(), await self.person()
        outsider, rival, rival_member = (
            await self.person(),
            await self.person(),
            await self.person(),
        )
        organization = await self.create_organization(owner.token)
        await self.seat(owner.token, organization["id"], admin, "admin")
        await self.seat(owner.token, organization["id"], member, "member")
        rival_organization = await self.create_organization(rival.token)
        await self.seat(rival.token, rival_organization["id"], rival_member, "member")
        rival_offer = await self.invite(
            rival.token, rival_organization["id"], _new_email(), "member"
        )
        assert rival_offer.body["status"] == "invitation", rival_offer.body["status"]
        return _Seats(
            owner=owner,
            admin=admin,
            member=member,
            outsider=outsider,
            rival=rival,
            rival_member=rival_member,
            organization=organization,
            rival_organization=rival_organization,
            rival_invitation_id=rival_offer.body["invitation"]["id"],
        )

    async def sessions_of(self, access_token: str) -> list[dict[str, Any]]:
        reply = await self.call(access_token, "GET", "/api/account/sessions")
        assert reply.status == 200, reply.body
        return cast("list[dict[str, Any]]", reply.body["sessions"])

    async def linked_of(self, access_token: str) -> dict[str, Any]:
        reply = await self.call(access_token, "GET", "/api/account/linked-accounts")
        assert reply.status == 200, reply.body
        return cast("dict[str, Any]", reply.body)

    async def machine_token(self, client: TenantContractClient, scope: str | None = None) -> _Reply:
        form = {"grant_type": "client_credentials"}
        headers: list[tuple[str, str]] = [("content-type", "application/x-www-form-urlencoded")]
        if client.secret is None:
            form["client_id"] = client.id
        else:
            headers.append(self.client_auth(client))
        if scope is not None:
            form["scope"] = scope
        response = await self.send(
            "POST",
            self.metadata["token_endpoint"],
            headers=headers,
            body=urlencode(form).encode(),
        )
        return self._reply(response)

    async def issued_to(self, client: TenantContractClient, scope: str | None = None) -> str:
        issued = await self.machine_token(client, scope)
        assert issued.status == 200, issued.body
        assert issued.body["access_token"]
        return str(issued.body["access_token"])


def _current_of(sessions: Sequence[Mapping[str, Any]]) -> list[str]:
    return [session["id"] for session in sessions if session["current"]]


def _refused_fields(reply: _Reply) -> list[str]:
    assert reply.status == 400, reply.body
    fields: object = cast("dict[str, object]", reply.body or {}).get("fieldErrors") or {}
    return list(cast("dict[str, object]", fields))


class TenantContract:
    """The tenant contract cases. Subclass it as a pytest test class.

    Implement :meth:`make_fixture`. Each case builds its own fixture, seeds
    what it reads, and closes the fixture when it ends.
    """

    pytestmark: ClassVar = [pytest.mark.asyncio]
    """Runs every case under pytest-asyncio."""

    async def make_fixture(self) -> TenantContractFixture:
        """Return the tenant under test."""
        raise NotImplementedError

    @asynccontextmanager
    async def _run(self) -> AsyncGenerator[_Run]:
        tenant = await self.make_fixture()
        given: HttpTransport | None = getattr(tenant, "transport", None)
        owned = AiohttpTransport(allow_private_network=True) if given is None else None
        transport = given or owned
        assert transport is not None
        try:
            run = _Run(tenant, transport)
            response = await run.send("GET", "/.well-known/oauth-authorization-server")
            assert response.status == 200, "the tenant serves no RFC 8414 metadata"
            run.metadata = json.loads(response.body)
            yield run
        finally:
            try:
                if owned is not None:
                    await owned.aclose()
            finally:
                close = getattr(tenant, "aclose", None)
                if close is not None:
                    await close()

    # Introspection.

    async def test_introspection_reports_tenant_permissions_without_an_organization(self) -> None:
        """Reports tenant-wide permissions and no organization for a sign-in that picked none."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member)
            claims = await run.introspect(tokens.access_token)
            assert claims.get("active") is True
            assert claims.get("sub") == run.people.member
            assert _sorted(claims.get("permissions")) == [_CONTRACT_TENANT]
            assert not claims.get("org_id"), "a sign-in with no organization names none"

    async def test_introspection_picks_the_only_organization(self) -> None:
        """Picks a person's only organization when the sign-in names none."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.solo)
            claims = await run.introspect(tokens.access_token)
            assert claims.get("org_id") == run.organizations.other
            assert _sorted(claims.get("permissions")) == ["contract:other"]

    async def test_introspection_adds_the_picked_organization_only(self) -> None:
        """Adds the picked organization and its permissions, and no other's."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member, run.organizations.home)
            claims = await run.introspect(tokens.access_token)
            assert claims.get("org_id") == run.organizations.home
            assert _sorted(claims.get("permissions")) == ["contract:home", _CONTRACT_TENANT]

    async def test_introspection_keeps_a_refreshed_credential_in_its_organization(self) -> None:
        """Keeps a refreshed credential in the organization it was issued for."""
        async with self._run() as run:
            await run.seed_base()
            issued = await run.tenant.sign_in(run.people.member, run.organizations.other)
            await run.tenant.sign_in(run.people.member, run.organizations.home)
            refreshed = await run.refresh(issued.refresh_token)
            assert refreshed.status == 200, refreshed.body
            claims = await run.introspect(refreshed.body["access_token"])
            assert claims.get("org_id") == run.organizations.other

    async def test_introspection_drops_an_organization_once_the_membership_ends(self) -> None:
        """Stops answering for an organization once the membership ends."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.leaver, run.organizations.home)
            await run.tenant.remove_member(run.organizations.home, run.people.leaver)
            claims = await run.introspect(tokens.access_token)
            assert not claims.get("org_id")
            assert _sorted(claims.get("permissions")) == []

    # GET /api/memberships.

    async def test_memberships_lists_the_callers_organizations(self) -> None:
        """Lists the organizations the caller belongs to, and no others."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member)
            reply = await run.call(tokens.access_token, "GET", "/api/memberships")
            assert reply.status == 200, reply.body
            memberships = reply.body["memberships"]
            assert sorted(entry["org_id"] for entry in memberships) == sorted(
                [run.organizations.home, run.organizations.other]
            )
            for membership in memberships:
                assert membership["roles"] == ["member"]
                assert membership["org_slug"], "every membership names its slug"
                assert membership["name"], "every membership names its organization"
            assert reply.body["cursor"] is None

    async def test_memberships_refuses_no_bearer_token(self) -> None:
        """Refuses a caller with no bearer token."""
        async with self._run() as run:
            reply = await run.call(None, "GET", "/api/memberships")
            assert reply.status == 401

    # POST /api/check.

    async def test_check_answers_the_credentials_organization(self) -> None:
        """Answers the credential's own organization when no resource is named."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member, run.organizations.home)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {"permissions": ["contract:home", "contract:other", _CONTRACT_TENANT]},
            )
            assert answer.status == 200, answer.body
            assert answer.body == {
                "subject": run.people.member,
                "resource": {"type": "organization", "id": run.organizations.home},
                "results": {"contract:home": True, "contract:other": False, _CONTRACT_TENANT: True},
            }

    async def test_check_answers_tenant_scope_without_an_organization(self) -> None:
        """Answers tenant scope alone, naming no resource, for a credential with no organization."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {"permissions": ["contract:home", _CONTRACT_TENANT]},
            )
            assert answer.body == {
                "subject": run.people.member,
                "resource": None,
                "results": {"contract:home": False, _CONTRACT_TENANT: True},
            }

    async def test_check_answers_another_organization_the_caller_belongs_to(self) -> None:
        """Answers another organization the caller belongs to when it is named."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member, run.organizations.home)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": ["contract:other"],
                    "resource": {"type": "organization", "id": run.organizations.other},
                },
            )
            assert answer.status == 200, answer.body
            assert answer.body["results"] == {"contract:other": True}

    async def test_check_answers_an_unjoined_organization_from_tenant_permissions(self) -> None:
        """Answers an organization the caller does not belong to from tenant-wide permissions alone."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": ["contract:other", _CONTRACT_TENANT],
                    "resource": {"type": "organization", "id": run.organizations.unjoined},
                },
            )
            assert answer.status == 200, answer.body
            assert answer.body["results"] == {"contract:other": False, _CONTRACT_TENANT: True}

    async def test_check_answers_an_unknown_organization_as_not_found(self) -> None:
        """Answers an organization that does not exist as not found."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": [_CONTRACT_TENANT],
                    "resource": {"type": "organization", "id": str(uuid.uuid4())},
                },
            )
            assert answer.status == 404

    async def test_check_answers_a_resource_from_person_and_organization_grants(self) -> None:
        """Answers a resource from a grant to the person and from one to their organization."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.outsider)
            direct = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": ["contract:read", "contract:write"],
                    "resource": {"type": "contract_document", "id": run.direct},
                },
            )
            assert direct.status == 200, direct.body
            assert direct.body["results"] == {"contract:read": True, "contract:write": False}
            shared = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": ["contract:write"],
                    "resource": {"type": "contract_document", "id": run.shared},
                },
            )
            assert shared.body["results"] == {"contract:write": True}

    async def test_check_leaves_organization_permissions_out_of_a_resource(self) -> None:
        """Leaves organization permissions out of a resource answer."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member, run.organizations.home)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": ["contract:home", _CONTRACT_TENANT],
                    "resource": {"type": "contract_document", "id": run.direct},
                },
            )
            assert answer.body["results"] == {"contract:home": False, _CONTRACT_TENANT: True}

    async def test_check_refuses_an_unregistered_resource_type(self) -> None:
        """Refuses a resource type the tenant has not registered."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.member)
            answer = await run.ask(
                tokens.access_token,
                "/api/check",
                {
                    "permissions": ["contract:read"],
                    "resource": {"type": "contract_unregistered", "id": "x"},
                },
            )
            assert answer.status == 400

    async def test_check_refuses_no_bearer_token(self) -> None:
        """Refuses a caller with no bearer token."""
        async with self._run() as run:
            reply = await run.call(None, "POST", "/api/check", {"permissions": [_CONTRACT_TENANT]})
            assert reply.status == 401

    # POST /api/check/batch.

    async def test_check_batch_answers_each_candidate(self) -> None:
        """Answers each candidate id as /api/check would."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.outsider)
            answer = await run.ask(
                tokens.access_token,
                "/api/check/batch",
                {
                    "permissions": ["contract:read"],
                    "resource": {"type": "contract_document", "ids": [run.direct, "unseen"]},
                },
            )
            assert answer.status == 200, answer.body
            assert answer.body == {
                "subject": run.people.outsider,
                "resource": {"type": "contract_document"},
                "results": {
                    run.direct: {"contract:read": True},
                    "unseen": {"contract:read": False},
                },
            }

    async def test_check_batch_refuses_more_than_a_hundred_candidates(self) -> None:
        """Refuses more than a hundred candidates."""
        async with self._run() as run:
            await run.seed_base()
            tokens = await run.tenant.sign_in(run.people.outsider)
            answer = await run.ask(
                tokens.access_token,
                "/api/check/batch",
                {
                    "permissions": ["contract:read"],
                    "resource": {
                        "type": "contract_document",
                        "ids": [f"id-{index}" for index in range(101)],
                    },
                },
            )
            assert answer.status == 400, f"answered {answer.status}"

    # The organization API.

    async def test_organizations_creates_one_its_creator_owns(self) -> None:
        """Creates an organization its creator owns."""
        async with self._run() as run:
            creator = await run.person()
            slug = _new_slug()
            created = await run.call(
                creator.token,
                "POST",
                "/api/organizations",
                {"name": "Contract Created", "slug": slug},
            )
            assert created.status == 201, created.body
            assert created.body["slug"] == slug
            assert created.body["name"] == "Contract Created"
            listed = await run.call(creator.token, "GET", "/api/organizations")
            assert listed.status == 200, listed.body
            assert _ids(listed.body["data"]) == [created.body["id"]]
            assert await run.memberships_of(creator.token) == [
                {
                    "org_id": created.body["id"],
                    "org_slug": slug,
                    "name": "Contract Created",
                    "roles": ["owner"],
                }
            ]

    async def test_organizations_refuse_a_taken_slug(self) -> None:
        """Refuses a slug another organization holds."""
        async with self._run() as run:
            seats = await run.seat_organization()
            reply = await run.call(
                seats.outsider.token,
                "POST",
                "/api/organizations",
                {"name": "Contract Taken", "slug": seats.organization["slug"]},
            )
            assert reply.status == 409

    async def test_organizations_refuse_a_malformed_slug(self) -> None:
        """Refuses a slug that is not lowercase letters, numbers and single hyphens."""
        async with self._run() as run:
            caller = await run.person()
            reply = await run.call(
                caller.token,
                "POST",
                "/api/organizations",
                {"name": "Contract Shouting", "slug": "Contract--Shouting"},
            )
            assert reply.status == 400

    async def test_organizations_let_any_member_read_uncached(self) -> None:
        """Lets a member of any tier read the organization and its members, and no cache keep them."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization = await run.create_organization(seats.owner.token)
            await run.seat(seats.owner.token, organization["id"], seats.admin, "admin")
            await run.seat(seats.owner.token, organization["id"], seats.member, "member")
            read = await run.call(
                seats.member.token, "GET", f"/api/organizations/{organization['id']}"
            )
            assert read.status == 200, read.body
            assert read.body["id"] == organization["id"]
            assert read.body["slug"] == organization["slug"]
            assert "no-store" in read.header("cache-control")
            members = await run.members_of(seats.member.token, organization["id"])
            assert members.status == 200, members.body
            assert "no-store" in members.header("cache-control")
            rows = members.body["data"]
            assert sorted(f"{row['userId']}:{row['role']}" for row in rows) == sorted(
                [
                    f"{seats.admin.id}:admin",
                    f"{seats.member.id}:member",
                    f"{seats.owner.id}:owner",
                ]
            )
            assert not members.body["hasMore"]
            for row in rows:
                assert row["id"], "every member row names its grant"
                assert row["name"], "every member row names its person"
                assert row["acceptedAt"], "a member row is an accepted grant"
            emails = [row["email"] for row in rows if row["userId"] == seats.member.id]
            assert emails == [seats.member.email]

    async def test_organizations_answer_strangers_and_unknown_ids_alike(self) -> None:
        """Answers a non-member, an unknown id and a malformed id with the same 404."""
        async with self._run() as run:
            seats = await run.seat_organization()
            outsider = await run.call(
                seats.outsider.token, "GET", f"/api/organizations/{seats.organization['id']}"
            )
            unknown = await run.call(seats.owner.token, "GET", f"/api/organizations/{uuid.uuid4()}")
            malformed = await run.call(
                seats.owner.token, "GET", "/api/organizations/not-an-organization"
            )
            assert [outsider.status, unknown.status, malformed.status] == [404, 404, 404]
            assert outsider.detail() == unknown.detail() == malformed.detail()
            members = await run.members_of(seats.outsider.token, seats.organization["id"])
            assert members.status == 404

    async def test_organizations_let_managers_rename(self) -> None:
        """Lets an owner or admin rename the organization and a plain member not."""
        async with self._run() as run:
            seats = await run.seat_organization()
            path = f"/api/organizations/{seats.organization['id']}"
            renamed = await run.call(seats.admin.token, "PATCH", path, {"name": "Contract Renamed"})
            assert renamed.status == 200, renamed.body
            assert renamed.body["name"] == "Contract Renamed"
            assert renamed.body["slug"] == seats.organization["slug"]
            for caller in (seats.member, seats.outsider):
                refused = await run.call(caller.token, "PATCH", path, {"name": "Contract Hijacked"})
                assert refused.status == 404

    async def test_organizations_list_member_tiers_to_managers(self) -> None:
        """Lists the membership tiers an invitation may offer, to a manager only."""
        async with self._run() as run:
            seats = await run.seat_organization()
            path = f"/api/organizations/{seats.organization['id']}/member-roles"
            roles = await run.call(seats.admin.token, "GET", path)
            assert roles.status == 200, roles.body
            assert roles.body[:3] == [
                {"slug": "owner", "name": "Owner"},
                {"slug": "admin", "name": "Admin"},
                {"slug": "member", "name": "Member"},
            ]
            refused = await run.call(seats.member.token, "GET", path)
            assert refused.status == 404

    async def test_organizations_offer_a_pending_membership(self) -> None:
        """Offers an existing person a pending membership that confers nothing until they accept it."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            invitee = await run.person()
            offered = await run.invite(seats.admin.token, organization_id, invitee.email, "member")
            assert offered.status == 201, offered.body
            assert offered.body["status"] == "membership", offered.body["status"]
            membership = offered.body["membership"]
            assert membership["role"] == "member"
            assert membership["acceptedAt"] is None
            assert await run.memberships_of(invitee.token) == []
            before = await run.members_of(seats.admin.token, organization_id)
            assert not any(row["userId"] == invitee.id for row in before.body["data"]), (
                "a pending grant is not a member"
            )
            waiting = await run.call(invitee.token, "GET", "/api/organizations/offers")
            assert waiting.status == 200, waiting.body
            current = await run.call(
                seats.owner.token, "GET", f"/api/organizations/{organization_id}"
            )
            assert waiting.body == {
                "offers": [
                    {
                        "id": membership["id"],
                        "organizationName": current.body["name"],
                        "roleName": "Member",
                    }
                ],
                "unverifiedEmail": None,
            }
            accepted = await run.accept(invitee.token, membership["id"])
            assert accepted["status"] == "accepted"
            assert accepted["membership"]["organizationId"] == organization_id
            assert accepted["membership"]["role"] == "member"
            assert [entry["roles"] for entry in await run.memberships_of(invitee.token)] == [
                ["member"]
            ]
            after = await run.members_of(seats.admin.token, organization_id)
            assert any(row["userId"] == invitee.id for row in after.body["data"])

    async def test_organizations_answer_an_unacceptable_offer_as_invalid(self) -> None:
        """Answers an offer the caller cannot accept as invalid, and leaves it unspent."""
        async with self._run() as run:
            seats = await run.seat_organization()
            invitee = await run.person()
            offered = await run.invite(
                seats.owner.token, seats.organization["id"], invitee.email, "member"
            )
            assert offered.body["status"] == "membership", offered.body["status"]
            offer_id = offered.body["membership"]["id"]
            assert (await run.accept(seats.outsider.token, offer_id))["status"] == "invalid"
            assert (await run.accept(seats.outsider.token, "not-an-offer"))["status"] == "invalid"
            assert (await run.accept(invitee.token, offer_id))["status"] == "accepted"

    async def test_organizations_refuse_a_second_offer(self) -> None:
        """Refuses a second offer of a role an address already holds or was offered."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            stranger = _new_email()
            first = await run.invite(seats.admin.token, organization_id, stranger, "member")
            assert first.status == 201, first.body
            again = await run.invite(seats.admin.token, organization_id, stranger, "member")
            assert again.status == 409
            held = await run.invite(
                seats.admin.token, organization_id, seats.member.email, "member"
            )
            assert held.status == 409

    async def test_organizations_keep_the_owner_tier_to_owners(self) -> None:
        """Keeps the owner tier to owners."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            offered = await run.invite(seats.admin.token, organization_id, _new_email(), "owner")
            assert offered.status == 403
            revoked = await run.call(
                seats.admin.token,
                "DELETE",
                f"/api/organizations/{organization_id}/members/{seats.owner.id}/owner",
            )
            assert revoked.status == 403

    async def test_organizations_refuse_a_plain_member_as_a_stranger(self) -> None:
        """Refuses a plain member every manager action with the 404 a stranger gets, and changes nothing."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            pending = await run.invite(seats.admin.token, organization_id, _new_email(), "member")
            assert pending.body["status"] == "invitation", pending.body["status"]
            pending_id = pending.body["invitation"]["id"]
            base = f"/api/organizations/{organization_id}"
            for method, path in (
                ("DELETE", f"{base}/members/{seats.admin.id}/admin"),
                ("DELETE", f"{base}/invitations/{pending_id}"),
                ("GET", f"{base}/invitations"),
            ):
                by_member = await run.call(seats.member.token, method, path)
                by_stranger = await run.call(seats.outsider.token, method, path)
                assert [by_member.status, by_stranger.status] == [404, 404], f"{method} {path}"
                assert by_member.detail() == by_stranger.detail()
            members = await run.members_of(seats.owner.token, organization_id)
            assert any(
                row["userId"] == seats.admin.id and row["role"] == "admin"
                for row in members.body["data"]
            ), "a plain member revoked a manager's tier"
            assert pending_id in await run.invitation_ids_of(seats.admin.token, organization_id), (
                "a plain member withdrew an invitation"
            )

    async def test_organizations_keep_manager_actions_to_the_named_organization(self) -> None:
        """Keeps a manager's actions to the organization the path names."""
        async with self._run() as run:
            seats = await run.seat_organization()
            base = f"/api/organizations/{seats.organization['id']}"
            rival_id = seats.rival_organization["id"]
            invitation_id = seats.rival_invitation_id
            withdrawn = await run.call(
                seats.owner.token, "DELETE", f"{base}/invitations/{invitation_id}"
            )
            assert withdrawn.status == 404
            revoked = await run.call(
                seats.owner.token, "DELETE", f"{base}/members/{seats.rival_member.id}/member"
            )
            assert revoked.status == 404
            assert invitation_id not in await run.invitation_ids_of(
                seats.owner.token, seats.organization["id"]
            ), "one organization's invitations listed another's"
            rival_base = f"/api/organizations/{rival_id}"
            for method, path in (
                ("DELETE", f"{rival_base}/invitations/{invitation_id}"),
                ("DELETE", f"{rival_base}/members/{seats.rival_member.id}/member"),
                ("GET", f"{rival_base}/invitations"),
            ):
                refused = await run.call(seats.owner.token, method, path)
                assert refused.status == 404, f"{method} {path}"
            assert invitation_id in await run.invitation_ids_of(seats.rival.token, rival_id), (
                "another organization's manager withdrew this invitation"
            )
            rival_members = await run.members_of(seats.rival.token, rival_id)
            assert any(
                row["userId"] == seats.rival_member.id for row in rival_members.body["data"]
            ), "another organization's manager revoked this member"

    async def test_organizations_refuse_an_invitation_from_a_plain_member(self) -> None:
        """Refuses an invitation from a plain member as it refuses a stranger."""
        async with self._run() as run:
            seats = await run.seat_organization()
            offered = await run.invite(
                seats.member.token, seats.organization["id"], _new_email(), "member"
            )
            assert offered.status == 404

    async def test_organizations_refuse_an_undefined_role(self) -> None:
        """Refuses a role the tenant has not defined."""
        async with self._run() as run:
            seats = await run.seat_organization()
            offered = await run.invite(
                seats.admin.token,
                seats.organization["id"],
                _new_email(),
                "contract-undefined-role",
            )
            assert offered.status == 400

    async def test_organizations_refuse_an_unregistered_return_to(self) -> None:
        """Refuses a return_to on an origin with no registered redirect URI."""
        async with self._run() as run:
            seats = await run.seat_organization()
            reply = await run.call(
                seats.admin.token,
                "POST",
                f"/api/organizations/{seats.organization['id']}/invitations",
                {
                    "email": _new_email(),
                    "role": "member",
                    "return_to": "https://unregistered.example/welcome",
                },
            )
            assert reply.status == 400

    async def test_organizations_invite_an_address_without_an_account(self) -> None:
        """Invites an address with no account, lowercased, for its verified holder to accept later."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            address = _new_email()
            offered = await run.invite(
                seats.admin.token, organization_id, address.upper(), "member"
            )
            assert offered.status == 201, offered.body
            assert offered.body["status"] == "invitation", offered.body["status"]
            assert offered.body["invitation"]["email"] == address
            invitation_id = offered.body["invitation"]["id"]
            listed = await run.call(
                seats.admin.token,
                "GET",
                f"/api/organizations/{organization_id}/invitations?status=outstanding",
            )
            assert listed.status == 200, listed.body
            assert invitation_id in _ids(listed.body["data"])
            holder = await run.person(email=address)
            waiting = await run.call(holder.token, "GET", "/api/organizations/offers")
            assert _ids(waiting.body["offers"]) == [invitation_id]
            accepted = await run.accept(holder.token, invitation_id)
            assert accepted["status"] == "accepted"
            assert accepted["membership"]["organizationId"] == organization_id
            assert [entry["org_id"] for entry in await run.memberships_of(holder.token)] == [
                organization_id
            ]

    async def test_organizations_hide_an_invitation_from_an_unverified_holder(self) -> None:
        """Hides an invitation from its address's unverified holder and names the address instead."""
        async with self._run() as run:
            seats = await run.seat_organization()
            address = _new_email()
            offered = await run.invite(
                seats.admin.token, seats.organization["id"], address, "member"
            )
            assert offered.body["status"] == "invitation", offered.body["status"]
            holder = await run.person(email=address, email_verified=False)
            waiting = await run.call(holder.token, "GET", "/api/organizations/offers")
            assert waiting.body == {"offers": [], "unverifiedEmail": address}
            accepted = await run.accept(holder.token, offered.body["invitation"]["id"])
            assert accepted["status"] == "wrong-account"

    async def test_organizations_convert_an_invitation_only_for_its_address(self) -> None:
        """Converts an invitation only for the address it names."""
        async with self._run() as run:
            seats = await run.seat_organization()
            offered = await run.invite(
                seats.admin.token, seats.organization["id"], _new_email(), "member"
            )
            assert offered.body["status"] == "invitation", offered.body["status"]
            other = await run.person()
            accepted = await run.accept(other.token, offered.body["invitation"]["id"])
            assert accepted["status"] == "wrong-account"

    async def test_organizations_withdraw_an_invitation(self) -> None:
        """Withdraws an invitation so that it can no longer be accepted."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            address = _new_email()
            offered = await run.invite(seats.admin.token, organization_id, address, "member")
            assert offered.body["status"] == "invitation", offered.body["status"]
            invitation_id = offered.body["invitation"]["id"]
            withdrawn = await run.call(
                seats.admin.token,
                "DELETE",
                f"/api/organizations/{organization_id}/invitations/{invitation_id}",
            )
            assert withdrawn.status == 204
            assert invitation_id not in await run.invitation_ids_of(
                seats.admin.token, organization_id
            )
            holder = await run.person(email=address)
            assert (await run.accept(holder.token, invitation_id))["status"] == "invalid"

    async def test_organizations_end_access_when_a_tier_is_revoked(self) -> None:
        """Ends a member's access when a manager revokes their tier."""
        async with self._run() as run:
            seats = await run.seat_organization()
            organization_id = seats.organization["id"]
            leaver = await run.person()
            await run.seat(seats.admin.token, organization_id, leaver, "member")
            path = f"/api/organizations/{organization_id}/members/{leaver.id}/member"
            revoked = await run.call(seats.admin.token, "DELETE", path)
            assert revoked.status == 204
            assert await run.memberships_of(leaver.token) == []
            read = await run.call(leaver.token, "GET", f"/api/organizations/{organization_id}")
            assert read.status == 404
            again = await run.call(seats.admin.token, "DELETE", path)
            assert again.status == 404

    async def test_organizations_never_lose_their_last_owner(self) -> None:
        """Never leaves an organization without an owner."""
        async with self._run() as run:
            seats = await run.seat_organization()
            reply = await run.call(
                seats.owner.token,
                "DELETE",
                f"/api/organizations/{seats.organization['id']}/members/{seats.owner.id}/owner",
            )
            assert reply.status == 409

    async def test_organizations_delete_for_the_owner_alone(self) -> None:
        """Deletes an organization for its owner alone, and not while it holds a grant."""
        async with self._run() as run:
            seats = await run.seat_organization()
            doomed = await run.create_organization(seats.owner.token)
            await run.seat(seats.owner.token, doomed["id"], seats.admin, "admin")
            await run.seat(seats.owner.token, doomed["id"], seats.member, "member")
            doomed_path = f"/api/organizations/{doomed['id']}"
            assert (await run.call(seats.admin.token, "DELETE", doomed_path)).status == 403
            assert (await run.call(seats.member.token, "DELETE", doomed_path)).status == 404
            holding = await run.create_organization(seats.owner.token)
            await run.tenant.grant(
                resource_type="contract_document",
                resource_id=f"held-{holding['id']}",
                subject_type="organization",
                subject_id=holding["id"],
                permissions=["contract:read"],
            )
            blocked = await run.call(
                seats.owner.token, "DELETE", f"/api/organizations/{holding['id']}"
            )
            assert blocked.status == 409
            assert (await run.call(seats.owner.token, "DELETE", doomed_path)).status == 204
            assert (await run.call(seats.member.token, "GET", doomed_path)).status == 404
            assert all(
                entry["org_id"] != doomed["id"]
                for entry in await run.memberships_of(seats.member.token)
            )

    async def test_organizations_refuse_no_bearer_token(self) -> None:
        """Refuses a caller with no bearer token."""
        async with self._run() as run:
            reply = await run.call(None, "GET", "/api/organizations")
            assert reply.status == 401

    # member-roles narrowed to a product's permission keys.

    async def _member_roles(
        self, run: _Run
    ) -> tuple[_Seats, dict[str, str], dict[str, str], Callable[..., Any]]:
        seats = await run.seat_organization()
        tag = str(uuid.uuid4())[:8]
        keys = {
            "projects_read": f"contract-projects-{tag}:read",
            "projects_write": f"contract-projects-{tag}:write",
            "reports_edit": f"contract-reports-{tag}:edit",
            "archive_read": f"contract-archive-{tag}:read",
            "archive_write": f"contract-archive-{tag}:write",
        }
        roles = {
            "project_lead": await run.tenant.add_role(
                [keys["projects_read"], keys["projects_write"]]
            ),
            "report_editor": await run.tenant.add_role([keys["reports_edit"]]),
            "portal_owner": await run.tenant.add_role(
                [keys["projects_read"], keys["reports_edit"]]
            ),
            "archivist": await run.tenant.add_role([keys["archive_read"], keys["archive_write"]]),
        }

        async def member_roles(query: str, access_token: str | None = None) -> _Reply:
            return await run.call(
                access_token or seats.admin.token,
                "GET",
                f"/api/organizations/{seats.organization['id']}/member-roles{query}",
            )

        return seats, keys, roles, member_roles

    @staticmethod
    def _naming(keys: Sequence[str]) -> str:
        return "?" + urlencode([("permission", key) for key in keys])

    @staticmethod
    async def _offered(
        member_roles: Callable[..., Any], roles: Mapping[str, str], query: str
    ) -> list[str]:
        reply: _Reply = await member_roles(query)
        assert reply.status == 200, reply.body
        for slug in ("owner", "admin", "member"):
            tier = next((entry for entry in reply.body if entry["slug"] == slug), None)
            assert tier is not None, f"the built-in {slug} tier is listed for {query}"
            assert "id" not in tier
        ours = set(roles.values())
        return sorted(entry["id"] for entry in reply.body if entry.get("id") in ours)

    @staticmethod
    def _refusal(reply: _Reply) -> object:
        assert reply.status == 400, reply.body
        return cast("dict[str, object]", reply.body or {}).get("fieldErrors") or {}

    async def test_member_roles_list_every_role_unfiltered(self) -> None:
        """Lists every tenant-wide role when no permission key is named."""
        async with self._run() as run:
            _, _, roles, member_roles = await self._member_roles(run)
            assert await self._offered(member_roles, roles, "") == sorted(roles.values())

    async def test_member_roles_narrow_to_a_products_keys(self) -> None:
        """Offers each product on a shared tenant only the roles conferring one of its keys, and a mixed role to both."""
        async with self._run() as run:
            _, keys, roles, member_roles = await self._member_roles(run)
            offered = self._offered
            assert await offered(
                member_roles,
                roles,
                self._naming([keys["projects_read"], keys["projects_write"]]),
            ) == sorted([roles["project_lead"], roles["portal_owner"]])
            assert await offered(member_roles, roles, self._naming([keys["projects_write"]])) == [
                roles["project_lead"]
            ]
            assert await offered(
                member_roles, roles, self._naming([keys["reports_edit"]])
            ) == sorted([roles["report_editor"], roles["portal_owner"]])

    async def test_member_roles_match_nothing_for_unknown_or_joined_keys(self) -> None:
        """Matches nothing for a key nobody registered or a comma-joined value, without refusing the read."""
        async with self._run() as run:
            _, keys, roles, member_roles = await self._member_roles(run)
            unknown = f"contract-unknown-{uuid.uuid4().hex[:8]}:read"
            assert await self._offered(member_roles, roles, self._naming([unknown])) == []
            joined = f"{keys['projects_read']},{keys['reports_edit']}"
            assert await self._offered(member_roles, roles, self._naming([joined])) == []

    async def test_member_roles_stop_matching_a_deregistered_key(self) -> None:
        """Stops matching a role on a key the tenant deregistered, while its live keys still match it."""
        async with self._run() as run:
            _, keys, roles, member_roles = await self._member_roles(run)
            archive_read = self._naming([keys["archive_read"]])
            assert await self._offered(member_roles, roles, archive_read) == [roles["archivist"]]
            deregister = getattr(run.tenant, "deregister_permission", None)
            if deregister is None:
                pytest.skip("the fixture cannot deregister a permission key")
            try:
                await deregister(keys["archive_read"])
            except NotImplementedError:
                pytest.skip("the fixture cannot deregister a permission key")
            assert await self._offered(member_roles, roles, archive_read) == []
            assert await self._offered(
                member_roles, roles, self._naming([keys["archive_write"]])
            ) == [roles["archivist"]]
            assert roles["archivist"] in await self._offered(member_roles, roles, ""), (
                "the unfiltered list still names the role"
            )

    async def test_member_roles_refuse_an_empty_key(self) -> None:
        """Refuses an empty key, bare or beside a named one, rather than reading it as no filter."""
        async with self._run() as run:
            _, keys, _, member_roles = await self._member_roles(run)
            for query in (
                "?permission=",
                "?permission",
                f"?permission={quote(keys['projects_read'], safe='')}&permission=",
            ):
                assert self._refusal(await member_roles(query)) == {
                    "permission": "Name a permission key in every permission parameter"
                }, query

    async def test_member_roles_bound_the_key_count(self) -> None:
        """Refuses more keys than a tenant may register, and accepts exactly that many."""
        async with self._run() as run:
            _, _, roles, member_roles = await self._member_roles(run)
            too_many = {
                "permission": "Name at most 500 permission keys, as many as a tenant may register"
            }
            keys = [f"k{index}" for index in range(501)]
            assert self._refusal(await member_roles(self._naming(keys))) == too_many
            assert self._refusal(await member_roles(self._naming(["", *keys[1:]]))) == too_many, (
                "the key count is checked before an empty key"
            )
            assert await self._offered(member_roles, roles, self._naming(keys[:500])) == []

    async def test_member_roles_refuse_a_plain_member_before_the_keys(self) -> None:
        """Refuses a plain member with the same 404 before looking at the keys."""
        async with self._run() as run:
            seats, keys, _, member_roles = await self._member_roles(run)
            unfiltered: _Reply = await member_roles("", seats.member.token)
            assert unfiltered.status == 404
            too_many = [f"k{index}" for index in range(501)]
            for query in (
                self._naming([keys["projects_read"]]),
                "?permission=",
                self._naming(too_many),
            ):
                refused: _Reply = await member_roles(query, seats.member.token)
                assert refused.status == 404, query
                assert refused.body == unfiltered.body, query

    # Application roles a manager grants a member.

    async def _app_roles(self, run: _Run) -> _AppRoles:
        seats = await run.seat_organization()
        role_id = await run.tenant.add_role([_APP_PERMISSION])
        listed = await run.call(
            seats.admin.token,
            "GET",
            f"/api/organizations/{seats.organization['id']}/member-roles",
        )
        assert listed.status == 200, listed.body
        option = next((entry for entry in listed.body if entry.get("id") == role_id), None)
        assert option is not None, "member-roles does not list the role by its id"
        return _AppRoles(run, seats, role_id, option)

    async def test_app_roles_are_listed_by_id(self) -> None:
        """Names a tenant-wide role in member-roles by the id a grant takes, and no built-in tier by any."""
        async with self._run() as run:
            app = await self._app_roles(run)
            assert app.option["id"] == app.role_id
            assert app.option["slug"], "the role is listed by its slug"
            assert app.option["name"], "the role is listed by its name"
            listed = await run.call(
                app.seats.owner.token,
                "GET",
                f"/api/organizations/{app.organization_id}/member-roles",
            )
            for slug in ("owner", "admin", "member"):
                tier = next((entry for entry in listed.body if entry["slug"] == slug), None)
                assert tier is not None, f"the built-in {slug} tier is listed"
                assert "id" not in tier, f"the built-in {slug} tier has an id"

    async def test_app_roles_count_inside_the_organization_only(self) -> None:
        """Grants an accepted member a role that counts inside the organization only."""
        async with self._run() as run:
            app = await self._app_roles(run)
            seats = app.seats
            rival_id = seats.rival_organization["id"]
            member = await app.seated()
            await run.seat(seats.rival.token, rival_id, member, "member")
            assert not await app.holds(member.token, app.organization_id)
            granted = await app.grant_role(seats.admin.token, member.id)
            assert granted.status == 201, granted.body
            assert granted.body["subjectId"] == member.id
            assert granted.body["roleId"] == app.role_id
            assert granted.body["builtInRole"] is None
            assert granted.body["scopeType"] == "organization"
            assert granted.body["scopeId"] == app.organization_id
            assert granted.body["created"] is True
            assert await app.holds(member.token, app.organization_id)
            assert not await app.holds(member.token), (
                "a role held in an organization answered at tenant scope"
            )
            assert not await app.holds(member.token, rival_id), (
                "a role held in one organization answered for another it belongs to"
            )
            assert await app.held_by(member.id) == [
                {
                    "id": app.role_id,
                    "builtInRole": None,
                    "organizationId": None,
                    "slug": app.option["slug"],
                    "name": app.option["name"],
                    "permissions": [_APP_PERMISSION],
                }
            ]
            again = await app.grant_role(seats.owner.token, member.id)
            assert again.status == 201, again.body
            assert again.body["id"] == granted.body["id"]
            assert again.body["created"] is False
            assert len(await app.held_by(member.id)) == 1

    async def test_app_roles_revoke(self) -> None:
        """Revokes a role, after which the permission stops answering and the role is not found."""
        async with self._run() as run:
            app = await self._app_roles(run)
            member = await app.seated()
            assert (await app.grant_role(app.seats.admin.token, member.id)).status == 201
            path = f"{app.roles_path(member.id)}/{app.role_id}"
            assert (await run.call(app.seats.admin.token, "DELETE", path)).status == 204
            assert not await app.holds(member.token, app.organization_id)
            assert await app.held_by(member.id) == []
            assert (await run.call(app.seats.admin.token, "DELETE", path)).status == 404

    async def test_app_roles_refuse_members_and_strangers_as_unknown(self) -> None:
        """Refuses a plain member and a stranger every verb with the 404 an unknown organization gets, and changes nothing."""
        async with self._run() as run:
            app = await self._app_roles(run)
            seats = app.seats
            member = await app.seated()
            assert (await app.grant_role(seats.admin.token, member.id)).status == 201
            unknown = str(uuid.uuid4())
            verbs: list[tuple[str, Callable[[str], str], object]] = [
                ("GET", lambda org: app.roles_path(member.id, org), None),
                ("POST", lambda org: app.roles_path(member.id, org), {"roleId": app.role_id}),
                ("DELETE", lambda org: f"{app.roles_path(member.id, org)}/{app.role_id}", None),
            ]
            for method, path, body in verbs:
                on_unknown = await run.call(seats.owner.token, method, path(unknown), body)
                assert on_unknown.status == 404, f"{method} on an unknown id"
                for caller in (seats.member, seats.outsider):
                    refused = await run.call(caller.token, method, path(app.organization_id), body)
                    assert refused.status == 404, f"{method} below the manager tier"
                    assert refused.detail() == on_unknown.detail()
            assert await app.holds(member.token, app.organization_id), (
                "a refused revoke took the role away"
            )

    async def test_app_roles_answer_non_members_alike(self) -> None:
        """Answers a pending member, a non-member and an unknown user with one 404, granting nothing."""
        async with self._run() as run:
            app = await self._app_roles(run)
            seats = app.seats
            pending = await run.person()
            offered = await run.invite(
                seats.admin.token, app.organization_id, pending.email, "member"
            )
            assert offered.body["status"] == "membership", offered.body["status"]
            details: set[object] = set()
            for user_id in (pending.id, seats.outsider.id, str(uuid.uuid4())):
                read = await run.call(seats.admin.token, "GET", app.roles_path(user_id))
                granted = await app.grant_role(seats.admin.token, user_id)
                assert [read.status, granted.status] == [404, 404], user_id
                details.add(read.detail())
                details.add(granted.detail())
            assert len(details) == 1, details
            accepted = await run.accept(pending.token, offered.body["membership"]["id"])
            assert accepted["status"] == "accepted"
            assert await app.held_by(pending.id) == []
            assert not await app.holds(pending.token, app.organization_id)

    async def test_app_roles_refuse_unknown_and_unnamed_roles(self) -> None:
        """Refuses a role the tenant does not know with 404, and a grant that names no role with 400."""
        async with self._run() as run:
            app = await self._app_roles(run)
            member = await app.seated()
            unknown = await app.grant_role(app.seats.admin.token, member.id, str(uuid.uuid4()))
            assert unknown.status == 404
            unnamed = await run.call(app.seats.admin.token, "POST", app.roles_path(member.id), {})
            assert unnamed.status == 400
            assert await app.held_by(member.id) == []

    async def test_app_roles_refuse_revoking_an_unheld_built_in_role(self) -> None:
        """Refuses a manager revoking a built-in role they do not hold there, and answers any other name with 404."""
        async with self._run() as run:
            app = await self._app_roles(run)
            member = await app.seated()
            base = app.roles_path(member.id)
            as_admin = await run.call(app.seats.admin.token, "DELETE", f"{base}/owner")
            assert as_admin.status == 403
            as_owner = await run.call(app.seats.owner.token, "DELETE", f"{base}/member")
            assert as_owner.status == 403, "an owner membership is not a built-in role held there"
            unnamed = await run.call(app.seats.owner.token, "DELETE", f"{base}/not-a-role")
            assert unnamed.status == 404

    async def test_app_roles_end_with_the_last_membership(self) -> None:
        """Ends the roles and open offers a person's last membership carried, so rejoining restores nothing."""
        async with self._run() as run:
            app = await self._app_roles(run)
            seats, organization_id = app.seats, app.organization_id
            address = _new_email()
            invited = await run.invite(seats.owner.token, organization_id, address, "admin")
            assert invited.body["status"] == "invitation", invited.body["status"]
            invitation_id = invited.body["invitation"]["id"]
            leaver = await run.person(email=address)
            await run.seat(seats.owner.token, organization_id, leaver, "member")
            owner_offer = await run.invite(seats.owner.token, organization_id, address, "owner")
            assert owner_offer.body["status"] == "membership", owner_offer.body["status"]
            assert (await app.grant_role(seats.admin.token, leaver.id)).status == 201
            assert await run.offers_of(leaver.token) == sorted(
                [invitation_id, owner_offer.body["membership"]["id"]]
            )
            revoked = await run.call(
                seats.admin.token,
                "DELETE",
                f"/api/organizations/{organization_id}/members/{leaver.id}/member",
            )
            assert revoked.status == 204
            assert await run.offers_of(leaver.token) == []
            assert invitation_id not in await run.invitation_ids_of(
                seats.owner.token, organization_id
            ), "an invitation to the leaver's address outlived their membership"
            read = await run.call(seats.admin.token, "GET", app.roles_path(leaver.id))
            assert read.status == 404
            await run.seat(seats.owner.token, organization_id, leaver, "member")
            assert await app.held_by(leaver.id) == []
            assert not await app.holds(leaver.token, organization_id), (
                "rejoining restored a role the last membership carried"
            )

    async def test_app_roles_keep_revokes_to_the_named_person_and_organization(self) -> None:
        """Keeps a role revoke and a membership's end to the person and organization they name."""
        async with self._run() as run:
            app = await self._app_roles(run)
            seats, organization_id = app.seats, app.organization_id
            rival_id = seats.rival_organization["id"]
            address = _new_email()
            elsewhere = await run.invite(seats.rival.token, rival_id, address, "member")
            assert elsewhere.body["status"] == "invitation", elsewhere.body["status"]
            leaver = await run.person(email=address)
            await run.seat(seats.owner.token, organization_id, leaver, "member")
            bystander = await app.seated()
            await run.seat(seats.rival.token, rival_id, bystander, "member")
            for user_id in (leaver.id, bystander.id):
                assert (await app.grant_role(seats.admin.token, user_id)).status == 201
            in_rival = await app.grant_role(seats.rival.token, bystander.id, app.role_id, rival_id)
            assert in_rival.status == 201, in_rival.body
            revoked = await run.call(
                seats.admin.token,
                "DELETE",
                f"/api/organizations/{organization_id}/members/{leaver.id}/member",
            )
            assert revoked.status == 204
            assert _ids(await app.held_by(bystander.id)) == [app.role_id], (
                "one person's membership ending took another's role"
            )
            assert elsewhere.body["invitation"]["id"] in await run.invitation_ids_of(
                seats.rival.token, rival_id
            ), "a membership ending here withdrew an invitation elsewhere"
            for status in (204, 404):
                taken = await run.call(
                    seats.admin.token,
                    "DELETE",
                    f"{app.roles_path(bystander.id)}/{app.role_id}",
                )
                assert taken.status == status
            assert _ids(await app.held_by(bystander.id, seats.rival.token, rival_id)) == [
                app.role_id
            ], "a revoke here took the role held in another organization"

    async def test_app_roles_withdraw_only_the_named_offer(self) -> None:
        """Withdraws only the offer named from someone who is not a member."""
        async with self._run() as run:
            app = await self._app_roles(run)
            invitee = await run.person()
            offers: list[str] = []
            for role in ("member", "admin"):
                offered = await run.invite(
                    app.seats.owner.token, app.organization_id, invitee.email, role
                )
                assert offered.body["status"] == "membership", offered.body["status"]
                offers.append(offered.body["membership"]["id"])
            withdrawn = await run.call(
                app.seats.owner.token,
                "DELETE",
                f"/api/organizations/{app.organization_id}/members/{invitee.id}/member",
            )
            assert withdrawn.status == 204
            assert await run.offers_of(invitee.token) == [offers[1]]

    async def test_app_roles_end_nothing_while_another_role_remains(self) -> None:
        """Ends nothing while the person keeps another accepted role there."""
        async with self._run() as run:
            app = await self._app_roles(run)
            seats, organization_id = app.seats, app.organization_id
            stayer = await app.seated()
            await run.seat(seats.owner.token, organization_id, stayer, "admin")
            owner_offer = await run.invite(
                seats.owner.token, organization_id, stayer.email, "owner"
            )
            assert owner_offer.body["status"] == "membership", owner_offer.body["status"]
            assert (await app.grant_role(seats.owner.token, stayer.id)).status == 201
            base = f"/api/organizations/{organization_id}/members/{stayer.id}"
            assert (await run.call(seats.owner.token, "DELETE", f"{base}/member")).status == 204
            assert _ids(await app.held_by(stayer.id)) == [app.role_id]
            assert await app.holds(stayer.token, organization_id)
            assert await run.offers_of(stayer.token) == [owner_offer.body["membership"]["id"]]
            assert (await run.call(seats.owner.token, "DELETE", f"{base}/owner")).status == 204
            assert await run.offers_of(stayer.token) == []
            assert await app.holds(stayer.token, organization_id), (
                "withdrawing a pending offer ended a role"
            )

    # The account API.

    async def test_account_answers_an_empty_uncached_bucket(self) -> None:
        """Answers a new person's own metadata bucket, empty, and no cache keeps it."""
        async with self._run() as run:
            caller = await run.person()
            reply = await run.call(caller.token, "GET", "/api/account")
            assert reply.status == 200, reply.body
            assert reply.body == {"userMetadata": {}}
            assert "no-store" in reply.header("cache-control")

    async def test_account_merges_a_patch_shallowly(self) -> None:
        """Merges a patch shallowly, deleting keys set to null and keeping keys it does not name."""
        async with self._run() as run:
            caller = await run.person()
            first = await run.call(
                caller.token,
                "PATCH",
                "/api/account",
                {"userMetadata": {"theme": "dark", "locale": "en", "nested": {"a": 1}}},
            )
            assert first.status == 200, first.body
            assert first.body == {
                "userMetadata": {"theme": "dark", "locale": "en", "nested": {"a": 1}}
            }
            second = await run.call(
                caller.token,
                "PATCH",
                "/api/account",
                {"userMetadata": {"locale": None, "nested": {"b": 2}}},
            )
            assert second.body == {"userMetadata": {"theme": "dark", "nested": {"b": 2}}}
            read = await run.call(caller.token, "GET", "/api/account")
            assert read.body == second.body

    async def test_account_refuses_anything_but_user_metadata(self) -> None:
        """Refuses anything but a userMetadata object."""
        async with self._run() as run:
            caller = await run.person()
            for body in (
                {},
                {"userMetadata": ["dark"]},
                {"userMetadata": {}, "metadata": {"role": "admin"}},
            ):
                reply = await run.call(caller.token, "PATCH", "/api/account", body)
                assert reply.status == 400, body

    async def test_account_bounds_nesting_to_eight_levels(self) -> None:
        """Keeps the bucket to eight levels of nesting."""

        def nested(levels: int) -> dict[str, object]:
            return {"leaf": True} if levels <= 1 else {"next": nested(levels - 1)}

        async with self._run() as run:
            caller = await run.person()
            deepest = await run.call(
                caller.token, "PATCH", "/api/account", {"userMetadata": nested(8)}
            )
            assert deepest.status == 200, deepest.body
            too_deep = await run.call(
                caller.token, "PATCH", "/api/account", {"userMetadata": nested(9)}
            )
            assert too_deep.status == 400

    async def test_account_measures_the_limit_in_utf8_bytes(self) -> None:
        """Measures the metadata limit in UTF-8 bytes and preserves the bucket on refusal."""
        async with self._run() as run:
            caller = await run.person()
            notes = "界" * (6 * 1024)
            reply = await run.call(
                caller.token, "PATCH", "/api/account", {"userMetadata": {"notes": notes}}
            )
            assert reply.status == 400
            read = await run.call(caller.token, "GET", "/api/account")
            assert read.body == {"userMetadata": {}}

    async def test_account_bounds_the_merged_bucket(self) -> None:
        """Keeps the merged bucket to sixteen kilobytes, however small each patch is."""
        async with self._run() as run:
            caller = await run.person()
            half = "x" * (9 * 1024)
            first = await run.call(
                caller.token, "PATCH", "/api/account", {"userMetadata": {"first": half}}
            )
            assert first.status == 200, first.body
            second = await run.call(
                caller.token, "PATCH", "/api/account", {"userMetadata": {"second": half}}
            )
            assert second.status == 400
            read = await run.call(caller.token, "GET", "/api/account")
            assert read.body == {"userMetadata": {"first": half}}

    async def test_account_refuses_no_bearer_token(self) -> None:
        """Refuses a caller with no bearer token."""
        async with self._run() as run:
            assert (await run.call(None, "GET", "/api/account")).status == 401

    # The account sessions API.

    async def _new_user(self, run: _Run) -> str:
        return await run.tenant.add_user([], email=_new_email())

    async def test_sessions_list_every_sign_in(self) -> None:
        """Lists every sign-in as a session, the credential's own first."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            first = await run.tenant.sign_in(user_id)
            second = await run.tenant.sign_in(user_id)
            listed = await run.sessions_of(second.access_token)
            assert len(listed) == 2
            assert _current_of(listed) == [listed[0]["id"]]
            assert sorted(listed[0]) == [
                "createdAt",
                "current",
                "id",
                "ipAddress",
                "lastActiveAt",
                "userAgent",
            ]
            from_first = await run.sessions_of(first.access_token)
            assert sorted(_ids(from_first)) == sorted(_ids(listed))
            assert _current_of(from_first) == [listed[1]["id"]]

    async def test_sessions_leave_another_browsers_credential_live(self) -> None:
        """Leaves an earlier sign-in's credential live when another browser signs in."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            first = await run.tenant.sign_in(user_id)
            second = await run.tenant.sign_in(user_id)
            assert (await run.introspect(first.access_token)).get("active") is True
            assert (await run.introspect(second.access_token)).get("active") is True
            from_first = await run.sessions_of(first.access_token)
            from_second = await run.sessions_of(second.access_token)
            assert len(from_first) == 2
            assert len(_current_of(from_first)) == 1
            assert _current_of(from_first)[0] != _current_of(from_second)[0], (
                "two browsers' sign-ins shared one login session"
            )

    async def test_sessions_keep_a_refreshed_credential_on_its_session(self) -> None:
        """Keeps a refreshed credential on the session it was issued from."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            first = await run.tenant.sign_in(user_id)
            await run.tenant.sign_in(user_id)
            issued_from = _current_of(await run.sessions_of(first.access_token))
            refreshed = await run.refresh(first.refresh_token)
            assert refreshed.status == 200, refreshed.body
            assert _current_of(await run.sessions_of(refreshed.body["access_token"])) == issued_from

    async def test_sessions_refuse_ending_the_callers_own(self) -> None:
        """Refuses to end the caller's own session."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            tokens = await run.tenant.sign_in(user_id)
            [own] = _current_of(await run.sessions_of(tokens.access_token))
            reply = await run.call(tokens.access_token, "DELETE", f"/api/account/sessions/{own}")
            assert reply.status == 409
            assert reply.body.get("reason") == "current_session"

    async def test_sessions_end_another_and_its_tokens(self) -> None:
        """Ends another of the caller's sessions and every token issued from it."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            other = await run.tenant.sign_in(user_id)
            current = await run.tenant.sign_in(user_id)
            [other_session] = _current_of(await run.sessions_of(other.access_token))
            ended = await run.call(
                current.access_token, "DELETE", f"/api/account/sessions/{other_session}"
            )
            assert ended.status == 204
            assert (await run.introspect(other.access_token)).get("active") is False
            assert (await run.refresh(other.refresh_token)).status == 400
            remaining = await run.sessions_of(current.access_token)
            assert [session["current"] for session in remaining] == [True]

    async def test_sessions_answer_foreign_and_unknown_ids_alike(self) -> None:
        """Answers another person's session, an unknown id and a malformed id with 404."""
        async with self._run() as run:
            caller = await run.person()
            stranger = await run.person()
            [theirs] = _current_of(await run.sessions_of(stranger.token))
            for session_id in (theirs, str(uuid.uuid4()), "not-a-session"):
                reply = await run.call(
                    caller.token, "DELETE", f"/api/account/sessions/{session_id}"
                )
                assert reply.status == 404, session_id
            assert len(await run.sessions_of(stranger.token)) == 1

    async def test_sessions_end_every_other(self) -> None:
        """Ends every other session and keeps the caller's."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            first = await run.tenant.sign_in(user_id)
            await run.tenant.sign_in(user_id)
            kept = await run.tenant.sign_in(user_id)
            reply = await run.call(kept.access_token, "POST", "/api/account/sessions/revoke-others")
            assert reply.status == 200, reply.body
            assert reply.body == {"revoked": 2}
            remaining = await run.sessions_of(kept.access_token)
            assert [session["current"] for session in remaining] == [True]
            assert (await run.introspect(first.access_token)).get("active") is False

    async def test_sessions_end_when_a_token_from_them_is_revoked(self) -> None:
        """Ends a login session when a token issued from it is revoked."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            revoked = await run.tenant.sign_in(user_id)
            kept = await run.tenant.sign_in(user_id)
            endpoint = run.metadata.get("revocation_endpoint")
            assert endpoint, "the tenant advertises no revocation endpoint"
            reply = await run.form(
                endpoint,
                {"token": revoked.refresh_token, "token_type_hint": "refresh_token"},
            )
            assert reply.status == 200
            assert (await run.introspect(revoked.access_token)).get("active") is False
            remaining = await run.sessions_of(kept.access_token)
            assert [session["current"] for session in remaining] == [True]

    async def test_sessions_revoke_the_earlier_credential_of_the_same_browser(self) -> None:
        """Revokes a login session's earlier credential when the same browser signs in again."""
        async with self._run() as run:
            user_id = await self._new_user(run)
            first = await run.tenant.sign_in(user_id)
            again = await run.tenant.sign_in(user_id, same_browser=True)
            assert (await run.introspect(first.access_token)).get("active") is False
            assert (await run.refresh(first.refresh_token)).status == 400
            assert (await run.introspect(again.access_token)).get("active") is True
            listed = await run.sessions_of(again.access_token)
            assert [session["current"] for session in listed] == [True]

    async def test_sessions_refuse_a_body_that_names_anything(self) -> None:
        """Refuses a body that names anything."""
        async with self._run() as run:
            caller = await run.person()
            reply = await run.call(
                caller.token,
                "POST",
                "/api/account/sessions/revoke-others",
                {"userId": caller.id},
            )
            assert reply.status == 400

    # The linked accounts API.

    async def test_linked_accounts_are_listed(self) -> None:
        """Lists a person's linked accounts and whether they have a password."""
        async with self._run() as run:
            caller = await run.person()
            email = _new_email()
            linked = await run.tenant.link_account(caller.id, provider="github", email=email)
            body = await run.linked_of(caller.token)
            assert body["hasPassword"] is True
            assert isinstance(body["connectable"], list)
            assert len(body["identities"]) == 1
            [identity] = body["identities"]
            assert identity["id"] == linked
            assert identity["provider"] == "github"
            assert identity["email"] == email
            assert identity["displayName"], "a linked account names its provider"
            assert identity["createdAt"], "a linked account says when it was linked"

    async def test_linked_accounts_disconnect_while_a_password_remains(self) -> None:
        """Disconnects a linked account while a password remains."""
        async with self._run() as run:
            caller = await run.person()
            linked = await run.tenant.link_account(caller.id, provider="github", email=None)
            reply = await run.call(caller.token, "DELETE", f"/api/account/linked-accounts/{linked}")
            assert reply.status == 204
            assert (await run.linked_of(caller.token))["identities"] == []

    async def test_linked_accounts_keep_the_last_way_in(self) -> None:
        """Refuses to disconnect a person's last way to sign in."""
        async with self._run() as run:
            user_id = await run.tenant.add_user([], email=_new_email(), password=False)
            linked = await run.tenant.link_account(user_id, provider="github", email=None)
            tokens = await run.tenant.sign_in(user_id)
            assert (await run.linked_of(tokens.access_token))["hasPassword"] is False
            reply = await run.call(
                tokens.access_token, "DELETE", f"/api/account/linked-accounts/{linked}"
            )
            assert reply.status == 409
            assert reply.body.get("reason") == "last_method"
            assert _ids((await run.linked_of(tokens.access_token))["identities"]) == [linked]

    async def test_linked_accounts_answer_foreign_and_unknown_ids_alike(self) -> None:
        """Answers another person's linked account, an unknown id and a malformed id with 404."""
        async with self._run() as run:
            caller = await run.person()
            stranger = await run.person()
            theirs = await run.tenant.link_account(stranger.id, provider="github", email=None)
            for identity_id in (theirs, str(uuid.uuid4()), "not-an-id"):
                reply = await run.call(
                    caller.token, "DELETE", f"/api/account/linked-accounts/{identity_id}"
                )
                assert reply.status == 404, identity_id
            assert _ids((await run.linked_of(stranger.token))["identities"]) == [theirs]

    # Client credentials and the resource-grants API.

    async def _machines(self, run: _Run) -> _Machines:
        await run.seed_base()
        response = await run.send("GET", "/.well-known/openid-configuration")
        assert response.status == 200, "the tenant serves no OpenID configuration"
        userinfo_endpoint = json.loads(response.body)["userinfo_endpoint"]

        async def confidential(
            permissions: Sequence[TenantContractMachinePermission],
        ) -> TenantContractClient:
            client = await run.tenant.add_machine_client(
                scopes=[_ORGANIZATIONS_READ], permissions=permissions
            )
            assert client.secret, "a confidential application is issued a secret"
            return client

        reader = await confidential(["resource_grants.read"])
        unassigned = await confidential([])
        reader_token = await run.issued_to(reader, _ORGANIZATIONS_READ)
        people, organizations = run.people, run.organizations
        ranked: list[tuple[str, Literal["user", "organization"], str]] = [
            ("contract:review", "user", people.member),
            ("contract:share", "user", people.outsider),
            ("contract:approve", "user", people.leaver),
            ("contract:comment", "user", people.solo),
            ("contract:audit", "organization", organizations.home),
        ]
        for permission, subject_type, subject_id in ranked:
            await run.tenant.grant(
                resource_type="contract_document",
                resource_id=run.ranked,
                subject_type=subject_type,
                subject_id=subject_id,
                permissions=[permission],
            )
        return _Machines(reader, unassigned, reader_token, userinfo_endpoint)

    async def test_machine_token_names_nobody(self) -> None:
        """Issues a machine token with no refresh token, naming no person and no organization."""
        async with self._run() as run:
            machines = await self._machines(run)
            issued = await run.machine_token(machines.reader, _ORGANIZATIONS_READ)
            assert issued.status == 200, issued.body
            assert issued.body["token_type"] == "Bearer"
            assert issued.body["access_token"]
            assert "refresh_token" not in issued.body, "a machine token has no refresh token"
            claims = await run.introspect(issued.body["access_token"], machines.reader)
            assert claims.get("active") is True
            assert claims.get("client_id") == machines.reader.id
            assert claims.get("scope") == _ORGANIZATIONS_READ
            assert not claims.get("sub"), "a machine token names no person"
            assert not claims.get("username"), "a machine token names no person"
            assert not claims.get("org_id"), "a machine token belongs to no organization"
            assert _sorted(claims.get("permissions")) == []

    async def test_machine_token_is_inactive_to_another_application(self) -> None:
        """Answers another application introspecting a machine token that it is inactive."""
        async with self._run() as run:
            machines = await self._machines(run)
            claims = await run.introspect(machines.reader_token, machines.unassigned)
            assert claims == {"active": False}

    async def test_machine_token_is_refused_to_a_public_application(self) -> None:
        """Refuses the grant to a public application, which has no secret to authenticate with."""
        async with self._run() as run:
            await self._machines(run)
            public = await run.tenant.add_machine_client(
                scopes=[_ORGANIZATIONS_READ], permissions=[], confidential=False
            )
            assert not public.secret, "a public application is issued no secret"
            refused = await run.machine_token(public, _ORGANIZATIONS_READ)
            assert refused.status == 401, refused.body
            assert refused.body["error"] == "invalid_client"
            assert not refused.body.get("access_token")

    async def test_machine_token_is_refused_beyond_its_registration(self) -> None:
        """Refuses the grant to an application not registered for it, and refuses a machine token an OIDC scope or one outside its allowlist."""
        async with self._run() as run:
            machines = await self._machines(run)
            interactive = await run.machine_token(run.tenant.client, _ORGANIZATIONS_READ)
            assert interactive.status == 400, interactive.body
            assert interactive.body["error"] == "unauthorized_client"
            for scope in ("openid", f"{_ORGANIZATIONS_READ} identity:organizations:write"):
                refused = await run.machine_token(machines.reader, scope)
                assert refused.status == 400, scope
                assert refused.body["error"] == "invalid_scope", scope

    async def test_organization_id_is_accepted_on_refresh_alone(self) -> None:
        """Accepts organization_id on the refresh_token grant alone."""
        async with self._run() as run:
            machines = await self._machines(run)
            reply = await run.form(
                run.metadata["token_endpoint"],
                {
                    "grant_type": "client_credentials",
                    "scope": _ORGANIZATIONS_READ,
                    "organization_id": run.organizations.home,
                },
                machines.reader,
            )
            assert reply.status == 400, reply.body
            assert reply.body["error"] == "invalid_request"

    async def test_machine_token_is_refused_where_the_tenant_answers_for_a_person(self) -> None:
        """Refuses a machine token wherever the tenant answers for a person."""
        async with self._run() as run:
            machines = await self._machines(run)
            token = machines.reader_token
            checked = await run.ask(token, "/api/check", {"permissions": [_CONTRACT_TENANT]})
            assert checked.status == 403
            assert checked.body.get("reason") == "machine_token"
            batch = await run.ask(
                token,
                "/api/check/batch",
                {
                    "permissions": ["contract:read"],
                    "resource": {"type": "contract_document", "ids": [run.direct]},
                },
            )
            assert batch.status == 403
            assert batch.body.get("reason") == "machine_token"
            for path in ("/api/memberships", "/api/account"):
                reply = await run.call(token, "GET", path)
                assert reply.status == 403, path
                assert reply.body.get("reason") == "machine_token", path
            assert (await run.call(token, "GET", "/api/organizations")).status == 403
            userinfo = await run.send(
                "GET",
                machines.userinfo_endpoint,
                headers=(("authorization", f"Bearer {token}"),),
            )
            assert userinfo.status == 401

    async def test_resource_grants_list_holders(self) -> None:
        """Lists who holds a grant on a resource, roles named, and an empty list where nobody does."""
        async with self._run() as run:
            machines = await self._machines(run)
            direct = await machines.grants_on(run, f"type=contract_document&id={run.direct}")
            assert direct.status == 200, direct.body
            assert "no-store" in direct.header("cache-control")
            assert direct.body["resource"] == {"type": "contract_document", "id": run.direct}
            assert len(direct.body["grants"]) == 1
            [held] = direct.body["grants"]
            assert sorted(held) == [
                "builtInRole",
                "id",
                "roleId",
                "roleName",
                "roleSlug",
                "subjectActive",
                "subjectId",
                "subjectName",
                "subjectRole",
                "subjectType",
            ]
            assert held["subjectType"] == "user"
            assert held["subjectId"] == run.people.outsider
            assert held["subjectRole"] is None
            assert held["subjectActive"] is True
            assert held["subjectName"], "a grant names its holder"
            assert held["id"], "a grant has an id"
            assert held["roleId"], "a grant names its role"
            assert held["roleSlug"], "a grant names its role's slug"
            assert held["roleName"], "a grant names its role's name"
            assert held["builtInRole"] is None
            shared = await machines.grants_on(run, f"type=contract_document&id={run.shared}")
            assert shared.status == 200, shared.body
            assert [
                [grant["subjectType"], grant["subjectId"]] for grant in shared.body["grants"]
            ] == [["organization", run.organizations.home]]
            nobody = await machines.grants_on(
                run, f"type=contract_document&id=nobody-{uuid.uuid4()}"
            )
            assert nobody.status == 200, nobody.body
            assert nobody.body["grants"] == []

    async def test_resource_grants_are_in_role_name_order(self) -> None:
        """Lists the grants on one resource in role-name order."""
        async with self._run() as run:
            machines = await self._machines(run)
            ranked = await machines.grants_on(run, f"type=contract_document&id={run.ranked}")
            assert ranked.status == 200, ranked.body
            people, organizations = run.people, run.organizations
            assert sorted(grant["subjectId"] for grant in ranked.body["grants"]) == sorted(
                [people.member, people.outsider, people.leaver, people.solo, organizations.home]
            )
            names = [grant["roleName"] for grant in ranked.body["grants"]]
            assert len(set(names)) == len(names), "each grant confers a role of its own"
            assert names == sorted(names, key=lambda name: (name.casefold(), name))

    async def test_resource_grants_are_hidden_without_permission_or_scope(self) -> None:
        """Hides the listing from a machine token without the permission or the scope, and refuses a person's token and no token."""
        async with self._run() as run:
            machines = await self._machines(run)
            without_permission = await run.issued_to(machines.unassigned, _ORGANIZATIONS_READ)
            assert (
                await machines.grants_on(
                    run, f"type=contract_document&id={run.direct}", without_permission
                )
            ).status == 404
            without_scope = await run.issued_to(machines.reader)
            assert (
                await machines.grants_on(
                    run, f"type=contract_document&id={run.direct}", without_scope
                )
            ).status == 404
            tokens = await run.tenant.sign_in(run.people.member)
            person = await run.call(
                tokens.access_token,
                "GET",
                f"/api/resource-grants?type=contract_document&id={run.direct}",
            )
            assert person.status == 403
            assert person.body.get("reason") == "user_token"
            assert (
                await run.call(
                    None, "GET", f"/api/resource-grants?type=contract_document&id={run.direct}"
                )
            ).status == 401

    async def test_resource_grants_refuse_bad_resources(self) -> None:
        """Refuses a resource type the tenant has not registered, and a resource missing its id."""
        async with self._run() as run:
            machines = await self._machines(run)
            unregistered = await machines.grants_on(run, "type=contract_unregistered&id=direct")
            assert _refused_fields(unregistered) == ["type"]
            missing = await machines.grants_on(run, "type=contract_document")
            assert _refused_fields(missing) == ["resource"]

    async def test_resource_grants_bound_the_type_and_id(self) -> None:
        """Bounds the type to 64 characters and the id to 255, refusing ASCII control characters and no other."""
        async with self._run() as run:
            machines = await self._machines(run)

            def query(resource_id: str) -> str:
                return f"type=contract_document&id={quote(resource_id, safe='')}"

            long = await machines.grants_on(run, f"type={'t' * 65}&id=direct")
            assert _refused_fields(long) == ["resource"]
            longest = await machines.grants_on(run, f"type={'t' * 64}&id=direct")
            assert _refused_fields(longest) == ["type"]
            wide = await machines.grants_on(run, query("i" * 256))
            assert _refused_fields(wide) == ["resource"]
            widest = await machines.grants_on(run, query("i" * 255))
            assert widest.status == 200, widest.body
            assert widest.body["grants"] == []
            control = await machines.grants_on(run, query("tab\there"))
            assert _refused_fields(control) == ["resource"]
            unicode = await machines.grants_on(run, query("next\u0085line"))
            assert unicode.status == 200, unicode.body
            assert unicode.body["grants"] == []


@dataclass(slots=True)
class _AppRoles:
    run: _Run
    seats: _Seats
    role_id: str
    option: dict[str, Any]

    @property
    def organization_id(self) -> str:
        return str(self.seats.organization["id"])

    def roles_path(self, user_id: str, organization_id: str | None = None) -> str:
        return (
            f"/api/organizations/{organization_id or self.organization_id}/members/{user_id}/roles"
        )

    async def seated(self) -> _Person:
        person = await self.run.person()
        await self.run.seat(self.seats.owner.token, self.organization_id, person, "member")
        return person

    async def grant_role(
        self,
        manager_token: str,
        user_id: str,
        role_id: str | None = None,
        organization_id: str | None = None,
    ) -> _Reply:
        return await self.run.call(
            manager_token,
            "POST",
            self.roles_path(user_id, organization_id),
            {"roleId": role_id or self.role_id},
        )

    async def held_by(
        self,
        user_id: str,
        manager_token: str | None = None,
        organization_id: str | None = None,
    ) -> list[dict[str, Any]]:
        reply = await self.run.call(
            manager_token or self.seats.admin.token,
            "GET",
            self.roles_path(user_id, organization_id),
        )
        assert reply.status == 200, reply.body
        return cast("list[dict[str, Any]]", reply.body)

    async def holds(self, access_token: str, organization_id: str | None = None) -> bool:
        body: dict[str, object] = {"permissions": [_APP_PERMISSION]}
        if organization_id:
            body["resource"] = {"type": "organization", "id": organization_id}
        reply = await self.run.ask(access_token, "/api/check", body)
        assert reply.status == 200, reply.body
        return bool(reply.body["results"][_APP_PERMISSION])


@dataclass(frozen=True, slots=True)
class _Machines:
    reader: TenantContractClient
    unassigned: TenantContractClient
    reader_token: str = field(repr=False)
    userinfo_endpoint: str

    async def grants_on(self, run: _Run, query: str, access_token: str | None = None) -> _Reply:
        return await run.call(
            access_token or self.reader_token, "GET", f"/api/resource-grants?{query}"
        )

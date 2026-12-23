"""The fake tenant's organization and account APIs and its login sessions.

The cases of ``typescript/src/testing/tenant.test.ts`` under "organization and account APIs".
"""

from __future__ import annotations

import uuid
from dataclasses import replace
from datetime import timedelta
from typing import Any
from urllib.parse import quote

import pytest

from tests._tenant import (
    APP_ID,
    APP_SECRET,
    REDIRECT,
    Browser,
    authorize_path,
    call,
    json_of,
)
from udibo.oauth2.http import Request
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
    FakeTenantTokenRequest,
    FakeTenantUser,
    ManualClock,
    create_fake_tenant,
)

ISSUER = "http://tenant.test"
PARTNER = ("partner", "partner-secret")


@pytest.fixture
def clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
async def tenant(clock: ManualClock) -> FakeTenant:
    tenant = await create_fake_tenant(issuer=ISSUER, clock=clock)
    await tenant.add_client(
        FakeTenantClient(id=APP_ID, secret=APP_SECRET, redirect_uris=(REDIRECT,))
    )
    await tenant.add_client(
        FakeTenantClient(
            id=PARTNER[0], secret=PARTNER[1], redirect_uris=(REDIRECT,), type="third-party"
        )
    )
    return tenant


def new_id() -> str:
    return str(uuid.uuid4())


async def add_person(tenant: FakeTenant, **fields: Any) -> str:
    person_id = new_id()
    base = FakeTenantUser(id=person_id, username=person_id, email=f"{person_id}@example.com")
    await tenant.add_user(replace(base, **fields))
    return person_id


async def mint(tenant: FakeTenant, user_id: str, organization_id: str | None = None) -> str:
    return await tenant.issue_access_token(
        FakeTenantTokenRequest(client_id=APP_ID, user_id=user_id, organization_id=organization_id)
    )


def browser(tenant: FakeTenant, client: tuple[str, str] = (APP_ID, APP_SECRET)) -> Browser:
    return Browser(tenant, client_id=client[0], client_secret=client[1])


async def authorize_tokens(
    tenant: FakeTenant, client: tuple[str, str] = (APP_ID, APP_SECRET), using: Browser | None = None
) -> Any:
    """Sign in, in ``using`` when given (keeping its cookie) or in a fresh browser."""
    if using is None:
        using = browser(tenant, client)
    else:
        using.client_id, using.client_secret = client
    return await using.sign_in(scope="openid offline_access")


async def authorize(
    tenant: FakeTenant, client: tuple[str, str] = (APP_ID, APP_SECRET), using: Browser | None = None
) -> str:
    return str((await authorize_tokens(tenant, client, using))["access_token"])


async def api(
    tenant: FakeTenant, access_token: str, method: str, path: str, body: object = None
) -> tuple[int, Any]:
    response = await call(tenant, method, path, token=access_token, body=body)
    return response.status, (json_of(response) if response.body else None)


async def create_organization(tenant: FakeTenant, access_token: str, name: str) -> str:
    status, body = await api(
        tenant,
        access_token,
        "POST",
        "/api/organizations",
        {"name": name, "slug": f"{name.lower()}-{new_id()}"},
    )
    assert status == 201, body
    return str(body["id"])


async def sessions_of(tenant: FakeTenant, access_token: str) -> Any:
    status, body = await api(tenant, access_token, "GET", "/api/account/sessions")
    assert status == 200, body
    return body["sessions"]


def current_of(sessions: list[dict[str, Any]]) -> str | None:
    return next((session["id"] for session in sessions if session["current"]), None)


async def revoke(
    tenant: FakeTenant, token: str, client: tuple[str, str] = (APP_ID, APP_SECRET)
) -> None:
    response = await call(tenant, "POST", "/api/oauth2/revoke", basic=client, form={"token": token})
    assert response.status == 200


async def permitted(tenant: FakeTenant, access_token: str, permission: str) -> bool:
    status, body = await api(
        tenant, access_token, "POST", "/api/check", {"permissions": [permission]}
    )
    assert status == 200, body
    return bool(body["results"][permission])


async def grant_app_role(
    tenant: FakeTenant, manager_token: str, organization_id: str, user_id: str, role_id: str
) -> None:
    status, body = await api(
        tenant,
        manager_token,
        "POST",
        f"/api/organizations/{organization_id}/members/{user_id}/roles",
        {"roleId": role_id},
    )
    assert status == 201, body


async def test_gives_a_membership_seeded_without_roles_the_member_tier(tenant: FakeTenant) -> None:
    person = await add_person(tenant)
    organization_id = new_id()
    tenant.add_organization(FakeTenantOrganization(id=organization_id, slug=f"o-{person}"))
    token = await mint(tenant, person)
    for membership in (None, FakeTenantMembership(roles=())):
        tenant.add_member(organization_id, person, membership)
        _, body = await api(tenant, token, "GET", "/api/memberships")
        assert [entry["roles"] for entry in body["memberships"]] == [["member"]]


async def test_starts_a_login_session_for_every_sign_in(tenant: FakeTenant) -> None:
    person = await add_person(tenant)
    tenant.sign_in_as(person)
    tokens = [await authorize(tenant) for _ in range(3)]
    assert len(await sessions_of(tenant, tokens[2])) == 3
    for token in tokens:
        status, _ = await api(tenant, token, "GET", "/api/account")
        assert status == 200, "a sign-in in another browser revoked this one's credential"
    currents = {current_of(await sessions_of(tenant, token)) for token in tokens}
    assert len(currents) == 3


async def test_continues_the_login_session_of_a_browser_that_sends_its_cookie_back(
    tenant: FakeTenant,
) -> None:
    ada, bob = await add_person(tenant), await add_person(tenant)
    same = browser(tenant)
    tenant.sign_in_as(ada)
    ada_first = await authorize(tenant, using=same)
    assert same.cookie, "a sign-in set no login-session cookie"
    ada_again = await authorize(tenant, using=same)
    ada_sessions = await sessions_of(tenant, ada_again)
    assert len(ada_sessions) == 1
    status, _ = await api(tenant, ada_first, "GET", "/api/account")
    assert status == 401, "the same browser signed in again and left its earlier credential live"

    tenant.sign_in_as(bob)
    as_bob = await authorize(tenant, using=same)
    assert len(await sessions_of(tenant, as_bob)) == 1
    assert [s["id"] for s in await sessions_of(tenant, ada_again)] == [
        s["id"] for s in ada_sessions
    ], "another person's sign-in in this browser ended or joined ada's session"

    tenant.sign_in_as(ada)
    returned = await sessions_of(tenant, await authorize(tenant, using=same))
    assert len(returned) == 2
    assert current_of(returned) != ada_sessions[0]["id"], (
        "a cookie naming bob's session continued ada's"
    )


async def test_starts_a_new_login_session_when_the_browsers_session_has_ended(
    tenant: FakeTenant,
) -> None:
    person = await add_person(tenant)
    same = browser(tenant)
    tenant.sign_in_as(person)
    ended = await authorize(tenant, using=same)
    (ended_session,) = await sessions_of(tenant, ended)
    elsewhere = await authorize(tenant)
    status, _ = await api(
        tenant, elsewhere, "DELETE", f"/api/account/sessions/{ended_session['id']}"
    )
    assert status == 204
    listed = await sessions_of(tenant, await authorize(tenant, using=same))
    assert len(listed) == 2
    assert all(session["id"] != ended_session["id"] for session in listed)


async def test_names_a_cookie_secure_only_on_an_https_issuer(tenant: FakeTenant) -> None:
    secure = await create_fake_tenant(issuer="https://tenant.test")
    await secure.add_client(
        FakeTenantClient(id=APP_ID, secret=APP_SECRET, redirect_uris=(REDIRECT,))
    )
    await secure.add_user(FakeTenantUser(id="ada", username="ada"))
    secure.sign_in_as("ada")
    path = authorize_path(scope="openid")
    on_https = await secure.handle(Request(method="GET", url=f"https://tenant.test{path}"))
    tenant.sign_in_as(await add_person(tenant))
    on_http = await call(tenant, "GET", path)
    (https_cookie,) = on_https.header_values("set-cookie")
    (http_cookie,) = on_http.header_values("set-cookie")
    assert https_cookie.split("; ")[1:] == ["Path=/", "HttpOnly", "SameSite=Lax", "Secure"]
    assert http_cookie.split("; ")[1:] == ["Path=/", "HttpOnly", "SameSite=Lax"]


async def test_reports_each_browsers_device_and_revokes_its_earlier_credential(
    tenant: FakeTenant, clock: ManualClock
) -> None:
    person = await add_person(tenant)
    phone = browser(tenant)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Phone Browser", ip_address="192.0.2.10"))
    on_phone = await authorize(tenant, using=phone)
    again_on_phone = await authorize(tenant, using=phone)
    clock.advance(timedelta(seconds=1))
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Laptop Browser"))
    on_laptop = await authorize(tenant)

    listed = await sessions_of(tenant, on_laptop)
    assert [s["userAgent"] for s in listed] == ["Laptop Browser", "Phone Browser"]
    assert [s["ipAddress"] for s in listed] == [None, "192.0.2.10"]
    assert current_of(await sessions_of(tenant, again_on_phone)) == listed[1]["id"]
    status, _ = await api(tenant, on_phone, "GET", "/api/account/sessions")
    assert status == 401, "a second sign-in in the same browser left the first credential live"


async def test_keeps_a_third_party_apps_credentials_apart_from_their_login_session(
    tenant: FakeTenant,
) -> None:
    person = await add_person(tenant)
    phone_browser = browser(tenant)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Phone Browser"))
    first_party = await authorize(tenant, using=phone_browser)
    third_party = await authorize(tenant, PARTNER, using=phone_browser)
    (phone,) = await sessions_of(tenant, first_party)
    assert current_of(await sessions_of(tenant, third_party)) == phone["id"]
    first_party_again = await authorize(tenant, (APP_ID, APP_SECRET), using=phone_browser)
    assert (await api(tenant, first_party, "GET", "/api/account"))[0] == 401
    assert (await api(tenant, third_party, "GET", "/api/account"))[0] == 200, (
        "a first-party sign-in revoked a third-party credential"
    )

    await revoke(tenant, third_party, PARTNER)
    assert [s["id"] for s in await sessions_of(tenant, first_party_again)] == [phone["id"]], (
        "revoking a third-party credential ended the login session"
    )

    partner_again = await authorize(tenant, PARTNER, using=phone_browser)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Laptop Browser"))
    on_laptop = await authorize(tenant)
    status, _ = await api(tenant, on_laptop, "DELETE", f"/api/account/sessions/{phone['id']}")
    assert status == 204
    assert (await api(tenant, first_party_again, "GET", "/api/account"))[0] == 401
    assert (await api(tenant, partner_again, "GET", "/api/account"))[0] == 200, (
        "ending the login session revoked a third-party credential"
    )


async def test_leaves_a_login_session_alone_when_another_app_presents_its_token(
    tenant: FakeTenant,
) -> None:
    person = await add_person(tenant)
    tenant.sign_in_as(person)
    issued = await authorize_tokens(tenant)
    await revoke(tenant, issued["refresh_token"], PARTNER)
    refreshed = await call(
        tenant,
        "POST",
        "/api/oauth2/token",
        basic=PARTNER,
        form={"grant_type": "refresh_token", "refresh_token": issued["refresh_token"]},
    )
    assert not refreshed.ok, "another app refreshed this app's token"
    assert len(await sessions_of(tenant, issued["access_token"])) == 1


async def test_ends_the_login_session_when_a_replayed_refresh_token_revokes_its_family(
    tenant: FakeTenant, clock: ManualClock
) -> None:
    person = await add_person(tenant)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Phone Browser"))
    issued = await authorize_tokens(tenant)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Laptop Browser"))
    on_laptop = await authorize(tenant)
    refresh = {"grant_type": "refresh_token", "refresh_token": issued["refresh_token"]}
    rotated = await call(
        tenant, "POST", "/api/oauth2/token", basic=(APP_ID, APP_SECRET), form=refresh
    )
    assert rotated.status == 200
    successor = json_of(rotated)
    assert len(await sessions_of(tenant, on_laptop)) == 2

    clock.advance(timedelta(minutes=5))
    replayed = await call(
        tenant, "POST", "/api/oauth2/token", basic=(APP_ID, APP_SECRET), form=refresh
    )
    assert replayed.status == 400
    assert (await api(tenant, successor["access_token"], "GET", "/api/account"))[0] == 401
    assert [s["userAgent"] for s in await sessions_of(tenant, on_laptop)] == ["Laptop Browser"], (
        "a revoked family left its login session listed"
    )


async def test_signs_the_person_in_again_when_their_login_was_ended_elsewhere(
    tenant: FakeTenant,
) -> None:
    person = await add_person(tenant)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Phone Browser"))
    on_phone = await authorize(tenant)
    (phone_session,) = await sessions_of(tenant, on_phone)
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Laptop Browser"))
    on_laptop = await authorize(tenant)
    status, _ = await api(
        tenant, on_laptop, "DELETE", f"/api/account/sessions/{phone_session['id']}"
    )
    assert status == 204
    tenant.sign_in_as(person, FakeTenantSignIn(user_agent="Phone Browser"))
    listed = await sessions_of(tenant, await authorize(tenant))
    assert len(listed) == 2
    assert all(session["id"] != phone_session["id"] for session in listed)


async def test_gives_a_minted_access_token_no_login_session(tenant: FakeTenant) -> None:
    person = await add_person(tenant)
    tenant.sign_in_as(person)
    await authorize(tenant)
    minted = await mint(tenant, person)
    assert [s["current"] for s in await sessions_of(tenant, minted)] == [False]
    status, body = await api(tenant, minted, "POST", "/api/account/sessions/revoke-others")
    assert status == 409
    assert body["reason"] == "current_session_required"


async def test_refuses_to_revoke_the_current_session_or_with_a_body(tenant: FakeTenant) -> None:
    person = await add_person(tenant)
    tenant.sign_in_as(person)
    token = await authorize(tenant)
    (session,) = await sessions_of(tenant, token)
    status, body = await api(tenant, token, "DELETE", f"/api/account/sessions/{session['id']}")
    assert (status, body["reason"]) == (409, "current_session")
    status, _ = await api(
        tenant, token, "DELETE", f"/api/account/sessions/{session['id']}", {"x": 1}
    )
    assert status == 400
    status, _ = await api(tenant, token, "DELETE", f"/api/account/sessions/{new_id()}")
    assert status == 404
    status, body = await api(tenant, token, "POST", "/api/account/sessions/revoke-others")
    assert (status, body) == (200, {"revoked": 0})


async def test_answers_the_metadata_bucket_a_person_was_seeded_with(tenant: FakeTenant) -> None:
    person = await add_person(tenant, user_metadata={"plan": "trial"})
    _, body = await api(tenant, await mint(tenant, person), "GET", "/api/account")
    assert body == {"userMetadata": {"plan": "trial"}}


async def test_merges_metadata_and_removes_a_key_set_to_null(tenant: FakeTenant) -> None:
    person = await add_person(tenant, user_metadata={"plan": "trial", "seat": 1})
    token = await mint(tenant, person)
    status, body = await api(
        tenant, token, "PATCH", "/api/account", {"userMetadata": {"plan": None, "theme": "dark"}}
    )
    assert (status, body) == (200, {"userMetadata": {"seat": 1, "theme": "dark"}})
    status, _ = await api(tenant, token, "PATCH", "/api/account", {"name": "x"})
    assert status == 400


async def test_refuses_a_metadata_bucket_larger_than_sixteen_kilobytes(tenant: FakeTenant) -> None:
    person = await add_person(tenant)
    status, _ = await api(
        tenant,
        await mint(tenant, person),
        "PATCH",
        "/api/account",
        {"userMetadata": {"notes": "x" * (16 * 1024)}},
    )
    assert status == 400


async def test_offers_an_organization_role_the_tenant_defined(tenant: FakeTenant) -> None:
    tenant.define_organization_role(FakeTenantOrganizationRole(slug="reviewer", name="Reviewer"))
    owner, invitee = await add_person(tenant), await add_person(tenant)
    owner_token = await mint(tenant, owner)
    organization_id = await create_organization(tenant, owner_token, "Reviewed")
    _, roles = await api(
        tenant, owner_token, "GET", f"/api/organizations/{organization_id}/member-roles"
    )
    assert any(role["slug"] == "reviewer" and role["name"] == "Reviewer" for role in roles)
    status, _ = await api(
        tenant,
        owner_token,
        "POST",
        f"/api/organizations/{organization_id}/invitations",
        {"email": f"{invitee}@example.com", "role": "reviewer"},
    )
    assert status == 201
    _, waiting = await api(tenant, await mint(tenant, invitee), "GET", "/api/organizations/offers")
    assert [offer["roleName"] for offer in waiting["offers"]] == ["Reviewer"]


async def test_refuses_to_define_a_role_that_shadows_a_built_in_tier(tenant: FakeTenant) -> None:
    with pytest.raises(ValueError, match="built-in"):
        tenant.define_organization_role(FakeTenantOrganizationRole(slug="owner"))


async def test_pages_the_members_listing_twenty_at_a_time_by_default(tenant: FakeTenant) -> None:
    organization_id = new_id()
    tenant.add_organization(
        FakeTenantOrganization(id=organization_id, slug=f"big-{organization_id}")
    )
    people = [await add_person(tenant) for _ in range(25)]
    for person in people:
        tenant.add_member(organization_id, person)
    token = await mint(tenant, people[0], organization_id)

    async def page_at(cursor: str | None = None) -> Any:
        suffix = f"?cursor={quote(cursor, safe='')}" if cursor else ""
        _, body = await api(
            tenant, token, "GET", f"/api/organizations/{organization_id}/members{suffix}"
        )
        return body

    first = await page_at()
    assert len(first["data"]) == 20
    assert first["hasMore"] is True
    assert first["cursors"]["prev"] is None
    second = await page_at(first["cursors"]["next"])
    assert len(second["data"]) == 5
    assert second["hasMore"] is False
    assert sorted(row["userId"] for row in first["data"] + second["data"]) == sorted(people)
    back = await page_at(second["cursors"]["prev"])
    assert back["data"] == first["data"]


async def test_withdraws_its_offers_when_an_organization_is_deleted(tenant: FakeTenant) -> None:
    owner, invitee = await add_person(tenant), await add_person(tenant)
    owner_token = await mint(tenant, owner)
    organization_id = await create_organization(tenant, owner_token, "Doomed")
    _, offered = await api(
        tenant,
        owner_token,
        "POST",
        f"/api/organizations/{organization_id}/invitations",
        {"email": f"{invitee}@example.com", "role": "member"},
    )
    status, _ = await api(tenant, owner_token, "DELETE", f"/api/organizations/{organization_id}")
    assert status == 204
    invitee_token = await mint(tenant, invitee)
    _, waiting = await api(tenant, invitee_token, "GET", "/api/organizations/offers")
    assert waiting["offers"] == []
    _, accepted = await api(
        tenant,
        invitee_token,
        "POST",
        f"/api/organizations/offers/{offered['membership']['id']}/accept",
    )
    assert accepted["status"] == "invalid"


async def test_stores_a_return_to_on_a_registered_origin_or_the_tenants_host(
    tenant: FakeTenant,
) -> None:
    owner_token = await mint(tenant, await add_person(tenant))
    organization_id = await create_organization(tenant, owner_token, "Returning")
    for return_to in ("http://app.localhost/welcome", "/organization-invite"):
        status, offered = await api(
            tenant,
            owner_token,
            "POST",
            f"/api/organizations/{organization_id}/invitations",
            {"email": f"{new_id()}@example.com", "role": "member", "return_to": return_to},
        )
        assert status == 201
        assert offered["invitation"]["returnTo"] == return_to
    for refused in ("https://evil.test/welcome", "//evil.test/x", "javascript:alert(1)"):
        status, body = await api(
            tenant,
            owner_token,
            "POST",
            f"/api/organizations/{organization_id}/invitations",
            {"email": f"{new_id()}@example.com", "role": "member", "return_to": refused},
        )
        assert status == 400, refused
        assert "return_to" in body["fieldErrors"]


async def test_refuses_an_invitation_listing_filtered_by_an_unknown_status(
    tenant: FakeTenant,
) -> None:
    owner_token = await mint(tenant, await add_person(tenant))
    organization_id = await create_organization(tenant, owner_token, "Filtered")
    status, _ = await api(
        tenant,
        owner_token,
        "GET",
        f"/api/organizations/{organization_id}/invitations?status=accepted",
    )
    assert status == 400


async def test_answers_an_invitation_older_than_seven_days_as_expired(
    tenant: FakeTenant, clock: ManualClock
) -> None:
    address = f"{new_id()}@example.com"
    owner_token = await mint(tenant, await add_person(tenant))
    organization_id = await create_organization(tenant, owner_token, "Expiring")
    _, offered = await api(
        tenant,
        owner_token,
        "POST",
        f"/api/organizations/{organization_id}/invitations",
        {"email": address, "role": "member"},
    )
    holder = await add_person(tenant, email=address)
    clock.advance(timedelta(days=8))
    holder_token = await mint(tenant, holder)
    _, waiting = await api(tenant, holder_token, "GET", "/api/organizations/offers")
    assert waiting["offers"] == [], "an expired invitation was offered"
    _, accepted = await api(
        tenant,
        holder_token,
        "POST",
        f"/api/organizations/offers/{offered['invitation']['id']}/accept",
    )
    assert accepted["status"] == "expired"


async def test_refuses_to_link_an_account_to_a_person_it_does_not_know(tenant: FakeTenant) -> None:
    with pytest.raises(LookupError):
        tenant.link_account("nobody", FakeTenantLinkedAccount(provider="github"))


async def test_refuses_to_unlink_the_last_way_in(tenant: FakeTenant) -> None:
    person = await add_person(tenant, has_password=False)
    linked = tenant.link_account(person, FakeTenantLinkedAccount(provider="github"))
    token = await mint(tenant, person)
    _, listed = await api(tenant, token, "GET", "/api/account/linked-accounts")
    assert listed["hasPassword"] is False
    assert [entry["displayName"] for entry in listed["identities"]] == ["github"]
    status, body = await api(tenant, token, "DELETE", f"/api/account/linked-accounts/{linked}")
    assert (status, body["reason"]) == (409, "last_method")
    other = tenant.link_account(person, FakeTenantLinkedAccount(provider="google"))
    status, _ = await api(tenant, token, "DELETE", f"/api/account/linked-accounts/{other}")
    assert status == 204


async def test_keeps_a_defined_roles_id_across_redefinition(tenant: FakeTenant) -> None:
    slug, permission = f"auditor-{new_id()}", f"audits:read-{new_id()}"
    role_id = tenant.define_organization_role(FakeTenantOrganizationRole(slug=slug, name="Auditor"))
    owner, member = await add_person(tenant), await add_person(tenant)
    organization_id = await create_organization(tenant, await mint(tenant, owner), "Audited")
    tenant.add_member(organization_id, member)
    await grant_app_role(tenant, await mint(tenant, owner), organization_id, member, role_id)
    member_token = await mint(tenant, member, organization_id)
    assert not await permitted(tenant, member_token, permission)

    redefined = FakeTenantOrganizationRole(slug=slug, permissions=(permission,))
    assert tenant.define_organization_role(redefined) == role_id
    assert await permitted(tenant, member_token, permission), (
        "a holder kept the role's earlier permissions"
    )
    _, roles = await api(
        tenant,
        await mint(tenant, owner),
        "GET",
        f"/api/organizations/{organization_id}/member-roles",
    )
    assert [role for role in roles if role["slug"] == slug] == [
        {"id": role_id, "slug": slug, "name": slug}
    ]


async def test_defines_a_role_under_a_given_id_and_refuses_a_conflicting_one(
    tenant: FakeTenant,
) -> None:
    role_id = new_id()
    given = FakeTenantOrganizationRole(slug=f"given-{role_id}", id=role_id)
    assert tenant.define_organization_role(given) == role_id
    with pytest.raises(ValueError, match=role_id):
        tenant.define_organization_role(replace(given, id=new_id()))
    with pytest.raises(ValueError, match=role_id):
        tenant.define_organization_role(
            FakeTenantOrganizationRole(slug=f"taken-{role_id}", id=role_id)
        )


async def test_answers_a_granted_roles_permissions_only_in_that_organization(
    tenant: FakeTenant,
) -> None:
    permission = f"ledgers:close-{new_id()}"
    role_id = tenant.define_organization_role(
        FakeTenantOrganizationRole(slug=f"closer-{new_id()}", permissions=(permission,))
    )
    owner, member = await add_person(tenant), await add_person(tenant)
    owner_token = await mint(tenant, owner)
    here = await create_organization(tenant, owner_token, "Here")
    there = await create_organization(tenant, owner_token, "There")
    tenant.add_member(here, member)
    tenant.add_member(there, member)
    await grant_app_role(tenant, owner_token, here, member, role_id)
    assert await permitted(tenant, await mint(tenant, member, here), permission)
    assert not await permitted(tenant, await mint(tenant, member, there), permission)
    assert not await permitted(tenant, await mint(tenant, member), permission)


async def test_stops_conferring_a_deregistered_key_from_every_source(tenant: FakeTenant) -> None:
    gone, kept, vault = f"vaults:open-{new_id()}", f"vaults:list-{new_id()}", new_id()
    tenant.register_resource_type("vault")
    role_id = tenant.define_organization_role(
        FakeTenantOrganizationRole(slug=f"keyholder-{new_id()}", permissions=(gone, kept))
    )
    owner = await add_person(tenant)
    member = await add_person(tenant, permissions=(gone,))
    owner_token = await mint(tenant, owner)
    organization_id = await create_organization(tenant, owner_token, "Vaulted")
    tenant.add_member(organization_id, member, FakeTenantMembership(permissions=(gone,)))
    await grant_app_role(tenant, owner_token, organization_id, member, role_id)
    tenant.grant(
        FakeTenantGrant(
            resource=FakeTenantResource(type="vault", id=vault),
            subject=FakeTenantSubject(type="user", id=member),
            permissions=(gone,),
        )
    )

    async def on_vault(access_token: str) -> bool:
        status, body = await api(
            tenant,
            access_token,
            "POST",
            "/api/check",
            {"permissions": [gone], "resource": {"type": "vault", "id": vault}},
        )
        assert status == 200
        return bool(body["results"][gone])

    assert await permitted(tenant, await mint(tenant, member), gone)
    assert await on_vault(await mint(tenant, member))

    tenant.deregister_permission(gone)

    member_token = await mint(tenant, member, organization_id)
    assert not await permitted(tenant, member_token, gone)
    assert not await permitted(tenant, await mint(tenant, member), gone)
    assert not await on_vault(await mint(tenant, member))
    assert await permitted(tenant, member_token, kept), "the role's live key lapsed"
    _, held = await api(
        tenant,
        owner_token,
        "GET",
        f"/api/organizations/{organization_id}/members/{member}/roles",
    )
    assert [{"id": r["id"], "permissions": r["permissions"]} for r in held] == [
        {"id": role_id, "permissions": [kept]}
    ]
    with pytest.raises(ValueError, match=gone):
        tenant.define_organization_role(
            FakeTenantOrganizationRole(slug=f"relock-{new_id()}", permissions=(kept, gone))
        )


async def test_ends_the_application_roles_a_membership_held_on_remove_member(
    tenant: FakeTenant,
) -> None:
    permission = f"boards:pin-{new_id()}"
    role_id = tenant.define_organization_role(
        FakeTenantOrganizationRole(slug=f"pinner-{new_id()}", permissions=(permission,))
    )
    owner, member = await add_person(tenant), await add_person(tenant)
    owner_token = await mint(tenant, owner)
    organization_id = await create_organization(tenant, owner_token, "Pinned")
    tenant.add_member(organization_id, member)
    await grant_app_role(tenant, owner_token, organization_id, member, role_id)
    tenant.remove_member(organization_id, member)
    tenant.add_member(organization_id, member)
    assert not await permitted(tenant, await mint(tenant, member, organization_id), permission), (
        "a role outlived the membership remove_member ended"
    )
    _, held = await api(
        tenant, owner_token, "GET", f"/api/organizations/{organization_id}/members/{member}/roles"
    )
    assert held == []


async def test_ends_seeded_permissions_when_a_manager_revokes_the_last_membership(
    tenant: FakeTenant,
) -> None:
    permission = f"rotas:edit-{new_id()}"
    owner, member = await add_person(tenant), await add_person(tenant)
    owner_token = await mint(tenant, owner)
    organization_id = await create_organization(tenant, owner_token, "Rota")
    tenant.add_member(organization_id, member, FakeTenantMembership(permissions=(permission,)))
    assert await permitted(tenant, await mint(tenant, member, organization_id), permission)
    status, _ = await api(
        tenant,
        owner_token,
        "DELETE",
        f"/api/organizations/{organization_id}/members/{member}/member",
    )
    assert status == 204
    status, offered = await api(
        tenant,
        owner_token,
        "POST",
        f"/api/organizations/{organization_id}/invitations",
        {"email": f"{member}@example.com", "role": "member"},
    )
    assert status == 201
    _, accepted = await api(
        tenant,
        await mint(tenant, member),
        "POST",
        f"/api/organizations/offers/{offered['membership']['id']}/accept",
    )
    assert accepted["status"] == "accepted"
    assert not await permitted(tenant, await mint(tenant, member, organization_id), permission), (
        "rejoining restored what the ended membership was seeded with"
    )


async def test_forgets_an_organizations_application_roles_when_it_is_deleted(
    tenant: FakeTenant,
) -> None:
    permission = f"archives:seal-{new_id()}"
    role_id = tenant.define_organization_role(
        FakeTenantOrganizationRole(slug=f"sealer-{new_id()}", permissions=(permission,))
    )
    owner = await add_person(tenant)
    owner_token = await mint(tenant, owner)
    organization_id = await create_organization(tenant, owner_token, "Sealed")
    await grant_app_role(tenant, owner_token, organization_id, owner, role_id)
    status, _ = await api(tenant, owner_token, "DELETE", f"/api/organizations/{organization_id}")
    assert status == 204
    tenant.add_organization(FakeTenantOrganization(id=organization_id, slug=f"sealed-{owner}"))
    tenant.add_member(organization_id, owner)
    assert not await permitted(tenant, await mint(tenant, owner, organization_id), permission), (
        "a deleted organization's role came back with an organization of its id"
    )

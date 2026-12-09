"""The fake tenant's protocol surface: the cases of ``typescript/src/testing/tenant.test.ts``."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from tests._tenant import (
    APP_ID,
    APP_SECRET,
    ORGANIZATIONS_READ,
    ORGANIZATIONS_WRITE,
    REDIRECT,
    Browser,
    authorize_path,
    call,
    introspect,
    json_of,
    jwt_claims,
    machine_token,
    query_of,
)
from udibo.oauth2 import Client
from udibo.oauth2.models import AccessTokenFormat
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.server import JwksTokenReader, JwtAccessTokenClaims
from udibo.oauth2.testing import (
    FakeTenant,
    FakeTenantClient,
    FakeTenantGrant,
    FakeTenantMembership,
    FakeTenantOrganization,
    FakeTenantOrganizationRole,
    FakeTenantResource,
    FakeTenantSignIn,
    FakeTenantSubject,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)

ISSUER = "http://tenant.test"
MCP = "http://127.0.0.1:1/mcp"
REPORTER = ("reporter", "reporter-secret")
JWT_REPORTER = ("jwt-reporter", "jwt-reporter-secret")


def document_grant(
    resource_id: str,
    subject: FakeTenantSubject,
    permissions: tuple[str, ...],
    role: str | None = None,
) -> FakeTenantGrant:
    return FakeTenantGrant(
        resource=FakeTenantResource(type="document", id=resource_id),
        subject=subject,
        permissions=permissions,
        role=role,
    )


def user(user_id: str) -> FakeTenantSubject:
    return FakeTenantSubject(type="user", id=user_id)


@pytest.fixture
async def tenant() -> FakeTenant:
    tenant = await create_fake_tenant(issuer=ISSUER)
    await tenant.add_client(
        FakeTenantClient(id=APP_ID, secret=APP_SECRET, redirect_uris=(REDIRECT,))
    )
    await tenant.add_client(
        FakeTenantClient(
            id="mcp-client",
            redirect_uris=("http://127.0.0.1/callback",),
            access_token_format=AccessTokenFormat.JWT,
            audience=MCP,
        )
    )
    await tenant.add_client(
        FakeTenantClient(
            id=REPORTER[0],
            secret=REPORTER[1],
            grants=("client_credentials",),
            scopes=(ORGANIZATIONS_READ, ORGANIZATIONS_WRITE, "identity:users:read"),
            machine_permissions=("resource_grants.read",),
        )
    )
    await tenant.add_client(
        FakeTenantClient(
            id=JWT_REPORTER[0],
            secret=JWT_REPORTER[1],
            grants=("client_credentials",),
            scopes=(ORGANIZATIONS_READ,),
            access_token_format=AccessTokenFormat.JWT,
            audience=MCP,
        )
    )
    await tenant.add_user(
        FakeTenantUser(
            id="ada",
            username="ada",
            name="Ada Lovelace",
            email="ada@example.com",
            permissions=("documents:read",),
        )
    )
    await tenant.add_user(FakeTenantUser(id="bob", username="bob"))
    tenant.add_organization(FakeTenantOrganization(id="org-acme", slug="acme"))
    tenant.add_organization(FakeTenantOrganization(id="org-globex", slug="globex"))
    tenant.add_member(
        "org-acme", "ada", FakeTenantMembership(roles=("editor",), permissions=("notes:write",))
    )
    tenant.add_member("org-globex", "ada", FakeTenantMembership(permissions=("notes:delete",)))
    tenant.add_member("org-acme", "bob")
    tenant.register_resource_type("document")
    tenant.grant(document_grant("doc-1", user("bob"), ("documents:read",)))
    tenant.grant(
        document_grant(
            "doc-2", FakeTenantSubject(type="organization", id="org-acme"), ("documents:write",)
        )
    )
    return tenant


async def grants_on(tenant: FakeTenant, resource_id: str) -> Any:
    issued = json_of(await machine_token(tenant, ORGANIZATIONS_READ))
    response = await call(
        tenant,
        "GET",
        f"/api/resource-grants?type=document&id={resource_id}",
        token=issued["access_token"],
    )
    assert response.status == 200, response.body
    return json_of(response)["grants"]


def reader(tenant: FakeTenant) -> JwksTokenReader[Client, Any]:
    def get_client(claims: JwtAccessTokenClaims) -> Client:
        return Client(id=str(claims.get("client_id")))

    return JwksTokenReader(
        issuer=tenant.issuer, audience=MCP, get_client=get_client, transport=tenant.transport
    )


async def test_refuses_a_machine_client_that_states_no_scope_allowlist(tenant: FakeTenant) -> None:
    with pytest.raises(ValueError, match="scopes"):
        await tenant.add_client(
            FakeTenantClient(
                id="unbounded", secret="unbounded-secret", grants=("client_credentials",)
            )
        )


async def test_issues_a_machine_token_only_the_allowlisted_scopes_its_vocabulary_has(
    tenant: FakeTenant,
) -> None:
    both = await machine_token(tenant, f"{ORGANIZATIONS_READ} {ORGANIZATIONS_WRITE}")
    assert both.status == 200, both.body
    assert json_of(both)["scope"] == f"{ORGANIZATIONS_READ} {ORGANIZATIONS_WRITE}"
    outside = await machine_token(tenant, "identity:users:read")
    assert outside.status == 400
    assert json_of(outside)["error"] == "invalid_scope"


async def test_mints_a_jwt_naming_the_client_for_a_machine_client_that_opted_in(
    tenant: FakeTenant,
) -> None:
    issued = await machine_token(tenant, ORGANIZATIONS_READ, JWT_REPORTER)
    assert issued.status == 200, issued.body
    access_token = json_of(issued)["access_token"]
    async with reader(tenant) as verifying:
        assert await verifying.get_token(access_token) is not None
    claims = jwt_claims(access_token)
    assert claims["sub"] == JWT_REPORTER[0]
    assert claims["client_id"] == JWT_REPORTER[0]
    assert claims["scope"] == ORGANIZATIONS_READ
    assert "permissions" not in claims, "a machine token holds no permissions"
    assert "username" not in claims, "a machine token names no person"


async def test_refuses_a_machine_token_an_oidc_scope_even_when_allowlisted(
    tenant: FakeTenant,
) -> None:
    await tenant.add_client(
        FakeTenantClient(
            id="oidc-listed",
            secret="oidc-listed-secret",
            grants=("client_credentials",),
            scopes=(ORGANIZATIONS_READ, "openid"),
        )
    )
    refused = await machine_token(tenant, "openid", ("oidc-listed", "oidc-listed-secret"))
    assert refused.status == 400, refused.body
    assert json_of(refused)["error"] == "invalid_scope"


async def test_refuses_client_credentials_to_a_public_client_as_failed_authentication(
    tenant: FakeTenant,
) -> None:
    await tenant.add_client(
        FakeTenantClient(
            id="public-interactive", redirect_uris=("http://public.localhost/callback",)
        )
    )
    response = await call(
        tenant,
        "POST",
        "/api/oauth2/token",
        form={
            "grant_type": "client_credentials",
            "client_id": "public-interactive",
            "scope": ORGANIZATIONS_READ,
        },
    )
    assert response.status == 401, response.body
    assert json_of(response)["error"] == "invalid_client"


async def test_refuses_a_public_client_introspecting_even_its_own_token(
    tenant: FakeTenant,
) -> None:
    await tenant.add_client(
        FakeTenantClient(id="public-app", redirect_uris=("http://public.localhost/callback",))
    )
    access_token = await tenant.issue_access_token(
        FakeTenantTokenRequest(client_id="public-app", user_id="ada")
    )
    response = await call(
        tenant,
        "POST",
        "/api/oauth2/introspect",
        form={"client_id": "public-app", "token": access_token},
    )
    assert response.status == 401
    assert json_of(response)["error"] == "invalid_client"


async def test_lists_the_grants_on_one_resource_in_role_name_order(tenant: FakeTenant) -> None:
    tenant.define_organization_role(FakeTenantOrganizationRole(slug="zeta-reviewer", name="Zeta"))
    tenant.define_organization_role(FakeTenantOrganizationRole(slug="alpha-reader", name="alpha"))
    tenant.grant(
        document_grant("doc-ordered", user("ada"), ("documents:comment",), "zeta-reviewer")
    )
    tenant.grant(document_grant("doc-ordered", user("bob"), ("documents:read",), "alpha-reader"))
    listed = await grants_on(tenant, "doc-ordered")
    assert [grant["roleName"] for grant in listed] == ["alpha", "Zeta"]


async def test_lists_a_grant_of_a_built_in_tier_as_one_with_no_role_id(tenant: FakeTenant) -> None:
    tenant.grant(document_grant("doc-5", user("bob"), ("documents:read",), "member"))
    (held,) = await grants_on(tenant, "doc-5")
    assert held["builtInRole"] == "member"
    assert held["roleId"] is None
    assert held["roleSlug"] == "member"
    assert held["roleName"] == "Member"


async def test_lists_a_grant_under_its_role_or_a_slug_of_its_permissions(
    tenant: FakeTenant,
) -> None:
    tenant.define_organization_role(FakeTenantOrganizationRole(slug="reviewer", name="Reviewer"))
    for resource_id in ("doc-3", "doc-4"):
        tenant.grant(
            document_grant(
                resource_id, user("bob"), ("documents:read", "documents:comment"), "reviewer"
            )
        )
    (derived,) = await grants_on(tenant, "doc-1")
    assert derived["roleSlug"] == "documents-read"
    assert derived["roleName"] == "documents-read"
    (named,) = await grants_on(tenant, "doc-3")
    assert named["roleSlug"] == "reviewer"
    assert named["roleName"] == "Reviewer"
    (same_role,) = await grants_on(tenant, "doc-4")
    assert same_role["roleId"] == named["roleId"]
    assert derived["roleId"] != named["roleId"], "each role has an id of its own"


async def test_lists_a_grant_of_a_defined_role_under_that_roles_id(tenant: FakeTenant) -> None:
    role_id = tenant.define_organization_role(
        FakeTenantOrganizationRole(slug="document-reviewer", name="Document reviewer")
    )
    tenant.grant(
        document_grant("doc-reviewed", user("bob"), ("documents:read",), "document-reviewer")
    )
    (listed,) = await grants_on(tenant, "doc-reviewed")
    assert listed["roleId"] == role_id
    assert listed["roleName"] == "Document reviewer"


async def test_advertises_its_endpoints_on_the_issuer_it_was_given(tenant: FakeTenant) -> None:
    metadata = json_of(await call(tenant, "GET", "/.well-known/oauth-authorization-server"))
    assert metadata["issuer"] == tenant.issuer
    assert metadata["introspection_endpoint"] == f"{ISSUER}/api/oauth2/introspect"
    assert metadata["jwks_uri"] == f"{ISSUER}/api/oauth2/jwks"


async def test_adds_the_organization_picked_at_sign_in_and_only_that_one(
    tenant: FakeTenant,
) -> None:
    issued = await Browser(tenant).sign_in("ada", "org-acme")
    claims = await introspect(tenant, issued["access_token"])
    assert claims["org_id"] == "org-acme"
    assert claims["org_slug"] == "acme"
    assert claims["org_roles"] == ["editor"]
    assert sorted(claims["permissions"]) == ["documents:read", "notes:write"]


async def test_refuses_an_organization_parameter_the_person_has_not_joined(
    tenant: FakeTenant,
) -> None:
    tenant.sign_in_as("bob")
    response = await Browser(tenant).authorize(organization="globex")
    callback = query_of(response.header("location") or "")
    assert callback["error"] == "invalid_request"
    assert "code" not in callback


async def test_issues_no_code_when_nobody_is_signed_in(tenant: FakeTenant) -> None:
    tenant.sign_in_as(None)
    response = await call(tenant, "GET", authorize_path())
    location = response.header("location")
    assert not (location and "code" in query_of(location)), f"{response.status} {location}"


async def test_serves_userinfo_for_the_signed_in_person(tenant: FakeTenant) -> None:
    issued = await Browser(tenant).sign_in("ada")
    claims = json_of(
        await call(tenant, "GET", "/api/oauth2/userinfo", token=issued["access_token"])
    )
    assert claims["sub"] == "ada"
    assert claims["name"] == "Ada Lovelace"
    assert claims["email"] == "ada@example.com"
    assert claims["email_verified"] is True


async def test_refuses_userinfo_to_a_machine_token(tenant: FakeTenant) -> None:
    issued = json_of(await machine_token(tenant, ORGANIZATIONS_READ))
    response = await call(tenant, "GET", "/api/oauth2/userinfo", token=issued["access_token"])
    assert response.status == 401
    assert json_of(response)["error"] == "access_denied"


async def test_mints_jwt_access_tokens_a_resource_server_verifies(tenant: FakeTenant) -> None:
    access_token = await tenant.issue_access_token(
        FakeTenantTokenRequest(client_id="mcp-client", user_id="ada", organization_id="org-acme")
    )
    async with reader(tenant) as verifying:
        assert await verifying.get_token(access_token) is not None
    claims = jwt_claims(access_token)
    assert claims["aud"] == MCP
    assert claims["org_id"] == "org-acme"
    assert sorted(claims["permissions"]) == ["documents:read", "notes:write"]


async def test_concurrent_exchanges_keep_each_browsers_session_binding() -> None:
    tenant = await create_fake_tenant(issuer="https://identity.example.com")
    await tenant.add_client(
        FakeTenantClient(id=APP_ID, secret=APP_SECRET, redirect_uris=(REDIRECT,))
    )
    await tenant.add_user(FakeTenantUser(id="person", username="person"))
    tenant.add_organization(FakeTenantOrganization(id="org", slug="org"))
    tenant.add_member("org", "person")

    async def code_for(device: str) -> dict[str, str]:
        tenant.sign_in_as("person", FakeTenantSignIn(organization_id="org", user_agent=device))
        verifier = generate_code_verifier()
        response = await call(
            tenant,
            "GET",
            authorize_path(
                scope="openid offline_access",
                state=device,
                code_challenge=s256_challenge(verifier),
            ),
        )
        code = query_of(response.header("location") or "")["code"]
        return {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "code_verifier": verifier,
        }

    async def exchange(form: dict[str, str]) -> str:
        response = await call(
            tenant, "POST", "/api/oauth2/token", basic=(APP_ID, APP_SECRET), form=form
        )
        assert response.status == 200
        return str(json_of(response)["access_token"])

    async def active(token: str) -> bool:
        return bool((await introspect(tenant, token))["active"])

    async def current_session(token: str) -> Any:
        response = await call(tenant, "GET", "/api/account/sessions", token=token)
        (current,) = [s for s in json_of(response)["sessions"] if s["current"]]
        return current

    phone_code, laptop_code = await code_for("phone"), await code_for("laptop")
    phone, laptop = await asyncio.gather(exchange(phone_code), exchange(laptop_code))
    assert await active(phone), "the phone credential must remain active"
    assert await active(laptop), "the laptop credential must remain active"
    phone_session, laptop_session = await current_session(phone), await current_session(laptop)
    assert phone_session["userAgent"] == "phone"
    assert laptop_session["userAgent"] == "laptop"
    assert phone_session["id"] != laptop_session["id"]
    revoked = await call(
        tenant, "DELETE", f"/api/account/sessions/{phone_session['id']}", token=laptop
    )
    assert revoked.status == 204
    assert not await active(phone)
    assert await active(laptop)

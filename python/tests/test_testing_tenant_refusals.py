"""What the fake tenant refuses beyond the tenant contract: request validation and its own models."""

from __future__ import annotations

import base64
import json
from typing import Any

import pytest

from tests._tenant import APP_ID, APP_SECRET, REDIRECT, Browser, call, json_of
from udibo.oauth2.http import Request
from udibo.oauth2.testing import (
    FakeTenant,
    FakeTenantClient,
    FakeTenantMembership,
    FakeTenantOrganization,
    FakeTenantSubject,
    FakeTenantTokenRequest,
    FakeTenantUser,
    create_fake_tenant,
)
from udibo.oauth2.transport import HttpLimits, RequestRefusedError

ISSUER = "http://tenant.test"


@pytest.fixture
async def tenant() -> FakeTenant:
    tenant = await create_fake_tenant(issuer=ISSUER)
    await tenant.add_client(
        FakeTenantClient(id=APP_ID, secret=APP_SECRET, redirect_uris=(REDIRECT,))
    )
    await tenant.add_user(FakeTenantUser(id="u1", username="u1", email="u1@example.com"))
    tenant.add_organization(FakeTenantOrganization(id="org-1", slug="org-one"))
    tenant.add_member("org-1", "u1", FakeTenantMembership())
    tenant.register_resource_type("document")
    return tenant


async def token_of(tenant: FakeTenant) -> str:
    return await tenant.issue_access_token(FakeTenantTokenRequest(client_id=APP_ID, user_id="u1"))


async def ask(tenant: FakeTenant, path: str, body: object) -> tuple[int, Any]:
    response = await call(tenant, "POST", path, token=await token_of(tenant), body=body)
    return response.status, json_of(response) if response.body else None


@pytest.mark.parametrize(
    "permissions",
    [[], [""], [1], "", None, {"a": 1}, [f"p{index}" for index in range(51)]],
)
async def test_check_refuses_invalid_permissions(tenant: FakeTenant, permissions: object) -> None:
    status, _ = await ask(tenant, "/api/check", {"permissions": permissions})
    assert status == 400


async def test_check_accepts_a_single_permission_string_and_fifty(tenant: FakeTenant) -> None:
    status, body = await ask(tenant, "/api/check", {"permissions": "p"})
    assert (status, body["results"]) == (200, {"p": False})
    status, _ = await ask(tenant, "/api/check", {"permissions": [f"p{i}" for i in range(50)]})
    assert status == 200


@pytest.mark.parametrize(
    "resource",
    [None, "document", {"type": "document"}, {"type": 1, "id": "x"}, {"id": "x"}],
)
async def test_check_refuses_an_invalid_resource(tenant: FakeTenant, resource: object) -> None:
    status, _ = await ask(tenant, "/api/check", {"permissions": ["p"], "resource": resource})
    assert status == 400


async def test_check_refuses_a_body_that_is_not_json(tenant: FakeTenant) -> None:
    response = await call(tenant, "POST", "/api/check", token=await token_of(tenant), raw="{")
    assert response.status == 400


@pytest.mark.parametrize("ids", [[], [""], [1], "a", None, [f"id-{index}" for index in range(101)]])
async def test_check_batch_refuses_invalid_ids(tenant: FakeTenant, ids: object) -> None:
    status, _ = await ask(
        tenant,
        "/api/check/batch",
        {"permissions": ["p"], "resource": {"type": "document", "ids": ids}},
    )
    assert status == 400


async def test_check_batch_refuses_an_unregistered_type_and_bad_permissions(
    tenant: FakeTenant,
) -> None:
    unregistered = {"permissions": ["p"], "resource": {"type": "nope", "ids": ["a"]}}
    assert (await ask(tenant, "/api/check/batch", unregistered))[0] == 400
    unasked: dict[str, object] = {"permissions": [], "resource": {"type": "document", "ids": ["a"]}}
    assert (await ask(tenant, "/api/check/batch", unasked))[0] == 400
    exactly = {"permissions": ["p"], "resource": {"type": "document", "ids": ["a"] * 100}}
    assert (await ask(tenant, "/api/check/batch", exactly))[0] == 200


async def test_token_refuses_organization_id_on_the_code_grant(tenant: FakeTenant) -> None:
    browser = Browser(tenant)
    tenant.sign_in_as("u1")
    response = await browser.authorize(scope="openid offline_access")
    location = response.header("location") or ""
    code = location.split("code=", 1)[1].split("&", 1)[0]
    refused = await browser.token_response(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT,
            "code_verifier": "v" * 43,
            "organization_id": "org-1",
        }
    )
    assert refused.status == 400
    assert json_of(refused)["error"] == "invalid_request"


def cursor_of(value: object) -> str:
    return base64.b64encode(json.dumps(value).encode()).decode()


@pytest.mark.parametrize(
    "cursor",
    [
        "!!!",
        base64.b64encode(b"not json").decode(),
        cursor_of([1]),
        cursor_of({"id": 1, "direction": "next"}),
        cursor_of({"id": "zzz", "direction": "sideways"}),
    ],
)
async def test_paging_reads_a_malformed_cursor_as_the_first_page(
    tenant: FakeTenant, cursor: str
) -> None:
    response = await call(
        tenant,
        "GET",
        f"/api/organizations?cursor={cursor.replace('+', '%2B')}",
        token=await token_of(tenant),
    )
    assert response.status == 200
    assert [row["id"] for row in json_of(response)["data"]] == ["org-1"]


@pytest.mark.parametrize(
    ("limit", "expected"),
    [
        ("abc", 20),
        ("0x", 20),
        ("0x1_0", 20),
        ("0x-5", 20),
        ("Infinity", 20),
        ("", 1),
        ("0", 1),
        ("-5", 1),
        ("0x2", 2),
        ("0b11", 3),
        ("0o4", 4),
        (" 5 ", 5),
        ("2.9", 2),
        ("1e1", 10),
        ("1000", 100),
    ],
)
async def test_paging_reads_limit_as_javascript_number_does(
    tenant: FakeTenant, limit: str, expected: int
) -> None:
    caller = await token_of(tenant)
    for index in range(120):
        created = await call(
            tenant,
            "POST",
            "/api/organizations",
            token=caller,
            body={"name": f"Org {index}", "slug": f"org-{index}"},
        )
        assert created.status == 201
    response = await call(
        tenant, "GET", f"/api/organizations?limit={limit.replace(' ', '%20')}", token=caller
    )
    assert response.status == 200
    assert len(json_of(response)["data"]) == expected


async def test_paging_follows_cursors_both_ways(tenant: FakeTenant) -> None:
    caller = await token_of(tenant)
    for index in range(4):
        await call(
            tenant,
            "POST",
            "/api/organizations",
            token=caller,
            body={"name": f"Org {index}", "slug": f"org-{index}"},
        )
    first = json_of(await call(tenant, "GET", "/api/organizations?limit=2", token=caller))
    assert first["hasMore"] is True
    second = json_of(
        await call(
            tenant,
            "GET",
            f"/api/organizations?limit=2&cursor={first['cursors']['next']}",
            token=caller,
        )
    )
    back = json_of(
        await call(
            tenant,
            "GET",
            f"/api/organizations?limit=2&cursor={second['cursors']['prev']}",
            token=caller,
        )
    )
    assert [row["id"] for row in back["data"]] == [row["id"] for row in first["data"]]
    assert not {row["id"] for row in first["data"]} & {row["id"] for row in second["data"]}


@pytest.mark.parametrize("segment", ["%", "%zz", "%E0%A4", "%FF"])
async def test_routes_answer_a_malformed_path_segment_not_found(
    tenant: FakeTenant, segment: str
) -> None:
    response = await call(
        tenant, "GET", f"/api/organizations/{segment}", token=await token_of(tenant)
    )
    assert response.status == 404


async def test_transport_refuses_another_origin(tenant: FakeTenant) -> None:
    with pytest.raises(RequestRefusedError):
        await tenant.transport.send(
            Request(method="GET", url="http://elsewhere.test/api/memberships"), HttpLimits()
        )


def test_models_refuse_unknown_kinds() -> None:
    with pytest.raises(ValueError, match="user or organization"):
        FakeTenantSubject(type="users", id="x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="unknown permission"):
        FakeTenantClient(id="c", machine_permissions=("resource_grants.write",))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="first-party or third-party"):
        FakeTenantClient(id="c", type="internal")  # type: ignore[arg-type]


def test_user_metadata_is_read_only_and_the_user_hashable() -> None:
    user = FakeTenantUser(id="u", username="u", user_metadata={"theme": "dark"})
    assert hash(user) == hash(FakeTenantUser(id="u", username="u", user_metadata={"a": 1}))
    with pytest.raises(TypeError):
        user.user_metadata["theme"] = "light"  # type: ignore[index]


async def test_an_empty_email_claims_no_verification(tenant: FakeTenant) -> None:
    await tenant.add_user(FakeTenantUser(id="u2", username="u2", email=""))
    token = await tenant.issue_access_token(FakeTenantTokenRequest(client_id=APP_ID, user_id="u2"))
    response = await call(tenant, "GET", "/api/oauth2/userinfo", token=token)
    assert response.status == 200, response.body
    assert "email_verified" not in json_of(response)

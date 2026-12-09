"""Ported from the ``CSRF protection`` cases of
``typescript/src/adapters/hono/bff/bff.test.ts``.

The ``protect()``, ``attachToken()`` and ``proxy()`` cases move with those
guards.
"""

from __future__ import annotations

from typing import Any

import pytest

from udibo.oauth2.bff import Bff, BffCsrfOptions

from ._bff import (
    TEST_USER,
    App,
    Fixture,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    read_session,
    seed_session,
)

CSRF = {"x-csrf": "1"}


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


def csrf_app(fixture: Fixture, **extra: Any) -> tuple[Bff, App]:
    bff = fixture.make_csrf_bff(**extra)
    return bff, App(bff)


async def seed(bff: Bff) -> str:
    return await seed_session(bff, user={"sub": TEST_USER.id})


async def test_completes_the_callback_without_the_csrf_header(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    callback = await complete_login(fixture, app)
    assert callback.status == 302
    cookie = f"oauth2_session={cookie_value(callback, 'oauth2_session')}"
    assert await read_session(bff, cookie) is not None
    response = await app.request("/auth/session", headers=CSRF, cookies=[cookie])
    assert body_json(response)["isAuthenticated"] is True


async def test_allows_an_anonymous_session_probe(fixture: Fixture) -> None:
    _, app = csrf_app(fixture)
    response = await app.request("/auth/session")
    assert response.status == 200
    assert body_json(response) == {"isAuthenticated": False, "user": None}


async def test_rejects_a_credentialed_session_probe_without_the_header(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    response = await app.request("/auth/session", cookies=[await seed(bff)])
    assert response.status == 403
    assert body_json(response) == {
        "error": "csrf_validation_failed",
        "error_description": "Missing or invalid CSRF header on a credentialed request.",
    }


async def test_accepts_a_credentialed_session_probe_with_the_header(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    response = await app.request("/auth/session", headers=CSRF, cookies=[await seed(bff)])
    assert response.status == 200
    assert body_json(response)["isAuthenticated"] is True


async def test_enriches_the_authenticated_payload_without_tokens(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    response = await app.request("/auth/session", headers=CSRF, cookies=[await seed(bff)])
    body = body_json(response)
    assert body["isAuthenticated"] is True
    assert body["logoutUrl"] == "/auth/logout"
    assert body["sessionExpiresIn"] == 3600
    assert "tokens" not in body
    assert "accessToken" not in body


async def test_reports_no_session_expiry_when_none_is_stored(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed_session(bff, expires_at=None)
    body = body_json(await app.request("/auth/session", headers=CSRF, cookies=[cookie]))
    assert body["isAuthenticated"] is True
    assert body["sessionExpiresIn"] is None


async def test_rejects_post_logout_without_the_header_and_keeps_the_session(
    fixture: Fixture,
) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request("/auth/logout", method="POST", cookies=[cookie])
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


async def test_accepts_post_logout_with_the_header(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request("/auth/logout", method="POST", headers=CSRF, cookies=[cookie])
    assert response.status == 303
    assert await read_session(bff, cookie) is None


async def test_rejects_a_cross_origin_get_logout(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request(
        "/auth/logout", headers={"origin": "https://evil.example"}, cookies=[cookie]
    )
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


async def test_allows_a_same_origin_get_logout_via_the_origin_fallback(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    response = await app.request(
        "/auth/logout", headers={"origin": "http://localhost"}, cookies=[await seed(bff)]
    )
    assert response.status == 302


async def test_accepts_the_redirect_uris_https_origin_behind_a_tls_proxy(
    fixture: Fixture,
) -> None:
    bff, app = csrf_app(fixture, client=fixture.proxied_client())
    response = await app.request(
        "http://app.example/auth/logout",
        headers={"origin": "https://app.example"},
        cookies=[await seed(bff)],
    )
    assert response.status == 302


async def test_still_rejects_a_foreign_origin_behind_a_tls_proxy(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture, client=fixture.proxied_client())
    cookie = await seed(bff)
    response = await app.request(
        "http://app.example/auth/logout",
        headers={"origin": "https://evil.example"},
        cookies=[cookie],
    )
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


async def test_accepts_the_redirect_uris_https_origin_as_a_referer_behind_a_tls_proxy(
    fixture: Fixture,
) -> None:
    bff, app = csrf_app(fixture, client=fixture.proxied_client())
    cookie = await seed(bff)
    response = await app.request(
        "http://app.example/auth/logout",
        headers={"referer": "https://app.example/dashboard"},
        cookies=[cookie],
    )
    assert response.status == 302
    assert await read_session(bff, cookie) is None


@pytest.mark.parametrize(
    "headers",
    [
        {"origin": "https://app.example.evil.example"},
        {"origin": "http://app.example.evil.example"},
        {"origin": "https://app.example:8443"},
        {"referer": "https://app.example.evil.example/dashboard"},
        {"referer": "http://app.example@evil.example/dashboard"},
    ],
)
async def test_rejects_an_origin_or_referer_that_only_begins_with_an_allowed_origin(
    fixture: Fixture, headers: dict[str, str]
) -> None:
    bff, app = csrf_app(fixture, client=fixture.proxied_client())
    cookie = await seed(bff)
    response = await app.request(
        "http://app.example/auth/logout", headers=headers, cookies=[cookie]
    )
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


async def test_allows_a_same_origin_get_logout_via_the_referer_fallback(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    response = await app.request(
        "/auth/logout", headers={"referer": "http://localhost/dashboard"}, cookies=[await seed(bff)]
    )
    assert response.status == 302


async def test_rejects_a_get_logout_with_no_fetch_site_origin_or_referer(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request("/auth/logout", cookies=[cookie])
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


@pytest.mark.parametrize("site", ["same-origin", "none"])
async def test_allows_get_logout_with_an_allowed_sec_fetch_site(
    fixture: Fixture, site: str
) -> None:
    bff, app = csrf_app(fixture)
    response = await app.request(
        "/auth/logout", headers={"sec-fetch-site": site}, cookies=[await seed(bff)]
    )
    assert response.status == 302


@pytest.mark.parametrize("site", ["cross-site", "same-site", "Same-Origin"])
async def test_rejects_get_logout_with_another_sec_fetch_site(fixture: Fixture, site: str) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request("/auth/logout", headers={"sec-fetch-site": site}, cookies=[cookie])
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


async def test_lets_sec_fetch_site_override_a_matching_origin(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request(
        "/auth/logout",
        headers={"origin": "http://localhost", "sec-fetch-site": "cross-site"},
        cookies=[cookie],
    )
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


async def test_leaves_an_anonymous_get_logout_unguarded(fixture: Fixture) -> None:
    _, app = csrf_app(fixture)
    assert (await app.request("/auth/logout")).status == 302


async def test_supports_a_custom_header_name_and_value(fixture: Fixture) -> None:
    bff, app = csrf_app(
        fixture, csrf=BffCsrfOptions(header_name="X-Token-Handler", header_value="v1")
    )
    assert bff.csrf_header_name == "x-token-handler"
    cookie = await seed(bff)
    bad = await app.request("/auth/session", headers={"x-token-handler": "no"}, cookies=[cookie])
    assert bad.status == 403
    ok = await app.request("/auth/session", headers={"x-token-handler": "v1"}, cookies=[cookie])
    assert ok.status == 200


@pytest.mark.parametrize("option", ["csrf", "rotated_cookie_grace", "cookie", "paths"])
async def test_refuses_a_bare_false_for_an_options_object(fixture: Fixture, option: str) -> None:
    with pytest.raises(TypeError, match=option):
        fixture.make_bff(**{option: False})


async def test_disabling_csrf_turns_the_check_off(fixture: Fixture) -> None:
    bff = fixture.make_bff()
    assert bff.csrf_header_name is None
    response = await App(bff).request("/auth/session", cookies=[await seed(bff)])
    assert response.status == 200


async def test_rejects_a_get_logout_from_an_opaque_origin(fixture: Fixture) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request("/auth/logout", headers={"origin": "null"}, cookies=[cookie])
    assert response.status == 403
    assert await read_session(bff, cookie) is not None


@pytest.mark.parametrize(("path", "method"), [("/auth/session", "GET"), ("/auth/logout", "POST")])
async def test_rejects_an_empty_csrf_header(fixture: Fixture, path: str, method: str) -> None:
    bff, app = csrf_app(fixture)
    cookie = await seed(bff)
    response = await app.request(path, method=method, headers={"x-csrf": ""}, cookies=[cookie])
    assert response.status == 403
    assert await read_session(bff, cookie) is not None

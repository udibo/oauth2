"""Signs a browser in through the app's own pages and checks each route."""

from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import timedelta
from urllib.parse import parse_qs, quote, urlsplit

import httpx
import pytest
from app_with_own_auth import App, create_app

from udibo.oauth2.secret import Secret

ORIGIN = "https://app.example"
CSRF = {"x-csrf": "1"}


@pytest.fixture
async def app() -> App:
    return await create_app(
        ORIGIN, web_app_secret=Secret("web-secret"), worker_secret=Secret("worker-secret")
    )


@pytest.fixture
async def browser(app: App) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app.asgi), base_url=ORIGIN
    ) as client:
        yield client


def _location(response: httpx.Response) -> str:
    assert response.status_code in (302, 303), (response.status_code, response.text)
    return response.headers["location"]


async def _sign_in(
    browser: httpx.AsyncClient, username: str, password: str = "password"
) -> httpx.Response:
    """Follow the BFF sign-in up to the login form, and post it."""
    authorize = _location(await browser.get("/auth/login"))
    assert authorize.startswith(f"{ORIGIN}/oauth2/authorize?")
    login = _location(await browser.get(authorize))
    assert login.startswith("/login?return_to=")
    form = await browser.get(login)
    assert form.status_code == 200
    target = parse_qs(urlsplit(login).query)["return_to"][0]
    return await browser.post(
        "/login",
        data={"username": username, "password": password, "return_to": target},
        headers={"origin": ORIGIN},
    )


async def _finish_sign_in(browser: httpx.AsyncClient, posted: httpx.Response) -> None:
    callback = _location(await browser.get(_location(posted)))
    assert callback.startswith(f"{ORIGIN}/auth/callback?")
    assert _location(await browser.get(callback)) == "/"


async def test_a_user_holds_no_admin_scope(browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))

    me = await browser.get("/api/me", headers=CSRF)
    assert me.status_code == 200
    assert me.json()["user"] == "user"
    assert "admin" not in me.json()["scope"].split()
    assert (await browser.get("/api/write", headers=CSRF)).status_code == 200
    assert (await browser.get("/api/admin", headers=CSRF)).status_code == 403


async def test_an_admin_reaches_the_admin_route(browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "admin"))
    admin = await browser.get("/api/admin", headers=CSRF)
    assert admin.status_code == 200
    assert admin.json()["user"] == "admin"


async def test_the_api_needs_the_csrf_header_with_a_session(browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))
    assert (await browser.get("/api/me")).status_code in (401, 403)


async def test_sign_in_refusals(browser: httpx.AsyncClient) -> None:
    wrong = await _sign_in(browser, "user", "not-the-password")
    assert wrong.status_code == 401
    assert "Wrong username or password." in wrong.text

    target = "/oauth2/authorize?client_id=web-app"
    fields = {"username": "user", "password": "password", "return_to": target}
    cross_site = await browser.post(
        "/login", data=fields, headers={"origin": "https://evil.example"}
    )
    assert cross_site.status_code == 403
    assert (await browser.post("/login", data=fields)).status_code == 403
    elsewhere = {**fields, "return_to": "https://evil.example/oauth2/authorize"}
    assert (
        await browser.post("/login", data=elsewhere, headers={"origin": ORIGIN})
    ).status_code == 400
    for page in ("/login", "/login?return_to=//evil.example/oauth2/authorize"):
        assert _location(await browser.get(page)) == "/auth/login"


async def test_sign_in_is_rate_limited(browser: httpx.AsyncClient) -> None:
    statuses = [(await _sign_in(browser, "user", "wrong")).status_code for _ in range(11)]
    assert statuses[-1] == 429


async def test_sign_out_ends_both_sessions(app: App, browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))
    assert len(app.sessions.rows) == 1

    end_session = _location(await browser.post("/auth/logout", headers={**CSRF, "origin": ORIGIN}))
    assert end_session.startswith(f"{ORIGIN}/oauth2/end_session?")
    assert _location(await browser.get(end_session)) == f"{ORIGIN}/"
    assert app.sessions.rows == {}
    assert (await browser.get("/api/me", headers=CSRF)).status_code == 401


async def test_a_machine_client_calls_the_api(browser: httpx.AsyncClient) -> None:
    issued = await browser.post(
        "/oauth2/token",
        data={"grant_type": "client_credentials", "scope": "read"},
        auth=("worker", "worker-secret"),
    )
    assert issued.status_code == 200, issued.text
    bearer = {"authorization": f"Bearer {issued.json()['access_token']}"}
    me = await browser.get("/api/me", headers=bearer)
    assert me.status_code == 200
    assert me.json() == {"route": "/api/me", "client": "worker", "user": None, "scope": "read"}
    assert (await browser.get("/api/write", headers=bearer)).status_code == 403


async def test_discovery_names_the_mounted_endpoints(browser: httpx.AsyncClient) -> None:
    metadata = (await browser.get("/.well-known/openid-configuration")).json()
    assert metadata["issuer"] == ORIGIN
    assert metadata["token_endpoint"] == f"{ORIGIN}/oauth2/token"
    assert (await browser.get(metadata["jwks_uri"].removeprefix(ORIGIN))).status_code == 200


async def test_prompt_login_asks_for_a_fresh_sign_in(browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))

    # A later sign-in with prompt=login is sent back to the form, even though
    # the identity provider's session is live.
    authorize = _location(await browser.get("/auth/login")) + "&prompt=login"
    login = _location(await browser.get(authorize))
    assert login.startswith("/login?return_to=")

    # Signing in again for that URL counts as fresh, so the code is issued.
    target = parse_qs(urlsplit(login).query)["return_to"][0]
    posted = await browser.post(
        "/login",
        data={"username": "user", "password": "password", "return_to": target},
        headers={"origin": ORIGIN},
    )
    assert _location(await browser.get(_location(posted))).startswith(f"{ORIGIN}/auth/callback?")


async def test_no_machine_client_gets_admin(browser: httpx.AsyncClient) -> None:
    async def token_for(scope: str) -> httpx.Response:
        return await browser.post(
            "/oauth2/token",
            data={"grant_type": "client_credentials", "scope": scope},
            auth=("worker", "worker-secret"),
        )

    narrowed = await token_for("read admin")
    assert narrowed.status_code == 200
    assert narrowed.json()["scope"] == "read"
    alone = await token_for("admin")
    assert alone.status_code == 400
    assert alone.json()["error"] == "invalid_scope"


async def test_an_old_sign_in_is_not_fresh(app: App, browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))
    for session_id, session in list(app.sessions.rows.items()):
        app.sessions.rows[session_id] = replace(session, at=session.at - timedelta(minutes=2))

    # Made for this very URL, but over a minute ago.
    for extra in ("&prompt=login", "&max_age=0"):
        authorize = _location(await browser.get("/auth/login")) + extra
        assert _location(await browser.get(authorize)).startswith("/login?return_to=")


async def test_a_fresh_sign_in_counts_for_its_own_url_only(browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))
    authorize = _location(await browser.get("/auth/login")) + "&prompt=login"
    assert _location(await browser.get(authorize)).startswith("/login?return_to=")


async def test_a_deleted_user_is_signed_out(app: App, browser: httpx.AsyncClient) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))
    app.users._rows.pop("user-user")  # pyright: ignore[reportPrivateUsage]
    authorize = _location(await browser.get("/auth/login"))
    assert _location(await browser.get(authorize)).startswith("/login?return_to=")


async def test_the_idp_cookie_is_new_and_locked_down(browser: httpx.AsyncClient) -> None:
    browser.cookies.set("idp_session", "planted", domain="app.example")
    posted = await _sign_in(browser, "user")
    cookie = posted.headers["set-cookie"]
    assert cookie.startswith("idp_session=")
    assert "planted" not in cookie
    for flag in ("HttpOnly", "Secure", "SameSite=lax"):
        assert flag.lower() in cookie.lower()


async def test_a_bare_end_session_link_signs_nobody_out(
    app: App, browser: httpx.AsyncClient
) -> None:
    await _finish_sign_in(browser, await _sign_in(browser, "user"))
    response = await browser.get("/oauth2/end_session")
    assert "set-cookie" not in response.headers
    assert len(app.sessions.rows) == 1


async def test_return_to_stays_on_the_authorize_endpoint(browser: httpx.AsyncClient) -> None:
    for target in (
        "/\\evil.example/oauth2/authorize",
        f"{ORIGIN}/oauth2/authorize?client_id=web-app",
        "/oauth2/authorize/../x",
        "/oauth2/token",
    ):
        page = f"/login?return_to={quote(target, safe='')}"
        assert _location(await browser.get(page)) == "/auth/login", target

    hostile = '/oauth2/authorize?x="><script>alert(1)</script>'
    form = await browser.get(f"/login?return_to={quote(hostile, safe='')}")
    assert form.status_code == 200
    assert "<script>alert(1)</script>" not in form.text

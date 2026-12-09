"""Ported from the ``callback handler`` and ``ID token auth_time against a
pinned max_age`` cases of ``typescript/src/adapters/hono/bff/bff.test.ts``.

A store that "does not return the recorded controls as written" rewrites the
record's fields with :func:`dataclasses.replace`; a record "written before
the max_age was recorded" is one built without them, which leaves
``max_age`` absent and ``scope_forwarded`` at its fail-closed default.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from dataclasses import replace
from typing import Any

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2 import AuthenticationContext, User
from udibo.oauth2.bff import (
    Bff,
    BffCallbackError,
    CookieOptions,
    EncryptedCookieAuthRequestStorage,
    MemoryAuthRequestStorageFactory,
)
from udibo.oauth2.client import AuthRequestRecord, MemoryAuthRequestStorage
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import AuthenticatedUser, LocalAuthServerTransport
from udibo.oauth2.transport import HttpLimits

from ._bff import (
    ISSUER,
    TEST_CLIENT,
    TEST_USER,
    TOKEN_URL,
    App,
    Fixture,
    begin_login,
    body_json,
    build_fixture,
    complete_login,
    cookie_value,
    header,
    jar,
)

AUTHORIZATION_RESPONSE_ERRORS = (
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "unsupported_response_type",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
    "invalid_target",
    "interaction_required",
    "login_required",
    "account_selection_required",
    "consent_required",
    "invalid_request_uri",
    "invalid_request_object",
    "request_not_supported",
    "request_uri_not_supported",
    "registration_not_supported",
)


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


class Factory:
    def __init__(self, storage: Any) -> None:
        self.storage = storage

    def for_request(self, cookies: object) -> Any:
        return self.storage


class TestCallbackHandler:
    async def test_exchanges_the_code_sets_a_cookie_and_redirects(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff())
        response = await complete_login(fixture, app, "/auth/login?return_to=/welcome")
        assert response.status == 302
        assert header(response, "location") == "/welcome"
        assert cookie_value(response, "oauth2_session")
        assert header(response, "cache-control") == "no-store"

    async def test_falls_back_to_default_return_to(self, fixture: Fixture) -> None:
        response = await complete_login(fixture, App(fixture.make_bff()))
        assert header(response, "location") == "/home"

    async def test_answers_a_json_error_for_an_error_callback(self, fixture: Fixture) -> None:
        response = await App(fixture.make_bff()).request(
            "/auth/callback?error=access_denied&error_description=nope&state=x"
        )
        assert response.status == 400
        assert body_json(response)["error"] == "access_denied"

    async def test_never_echoes_the_authorization_servers_text(self, fixture: Fixture) -> None:
        seen: list[BffCallbackError] = []

        def on_error(_request: Request, error: BffCallbackError) -> Response:
            seen.append(error)
            return Response(
                status=400,
                body=json.dumps(
                    {"error": error.error, "error_description": error.error_description}
                ).encode(),
            )

        for bff in (fixture.make_bff(on_callback_error=on_error), fixture.make_bff()):
            response = await App(bff).request(
                "/auth/callback?error=access_denied"
                "&error_description=%3Cb%3Ecall%20555%3C%2Fb%3E"
                "&error_uri=https%3A%2F%2Fevil.example&state=x"
            )
            assert response.status == 400
            assert body_json(response) == {
                "error": "access_denied",
                "error_description": "the authorization server refused the sign-in",
            }
            assert b"555" not in response.body
            assert b"evil.example" not in response.body
        assert [error.error for error in seen] == ["access_denied"]

    async def test_answers_an_unknown_error_code_as_invalid_request(self, fixture: Fixture) -> None:
        response = await App(fixture.make_bff()).request(
            "/auth/callback?error=call_555_now&state=x"
        )
        assert response.status == 400
        assert body_json(response) == {
            "error": "invalid_request",
            "error_description": "the authorization server refused the sign-in",
        }

    @pytest.mark.parametrize("code", AUTHORIZATION_RESPONSE_ERRORS)
    async def test_passes_on_an_authorization_response_error(
        self, fixture: Fixture, code: str
    ) -> None:
        response = await App(fixture.make_bff()).request(f"/auth/callback?error={code}&state=x")
        assert body_json(response)["error"] == code

    async def test_answers_a_failed_exchange_400_invalid_grant(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff())
        begun = await begin_login(fixture, app)
        response = await app.request(
            f"/auth/callback?code=nope&state={begun.state}", cookies=begun.cookies
        )
        assert response.status == 400
        assert body_json(response)["error"] == "invalid_grant"

    async def test_routes_failures_through_on_callback_error(self, fixture: Fixture) -> None:
        seen: list[str] = []

        async def on_error(_request: Request, error: BffCallbackError) -> Response:
            seen.append(error.error)
            return Response(status=302, headers=(("location", f"/sign-in?error={error.error}"),))

        app = App(fixture.make_bff(on_callback_error=on_error))
        begun = await begin_login(fixture, app)
        grant = await app.request(
            f"/auth/callback?code=nope&state={begun.state}", cookies=begun.cookies
        )
        assert grant.status == 302
        assert header(grant, "location") == "/sign-in?error=invalid_grant"
        refused = await app.request("/auth/callback?error=access_denied&state=x")
        assert header(refused, "location") == "/sign-in?error=access_denied"
        missing = await app.request("/auth/callback")
        assert header(missing, "location") == "/sign-in?error=invalid_request"
        assert seen == ["invalid_grant", "access_denied", "invalid_request"]

    async def test_asgi_answers_an_upstream_cause_a_hook_re_raises_as_server_error(
        self, fixture: Fixture
    ) -> None:
        def on_error(_request: Request, error: BffCallbackError) -> Response:
            assert error.cause is not None
            raise error.cause

        bff = fixture.make_bff(on_callback_error=on_error)
        app = App(bff, bff.asgi())
        begun = await begin_login(fixture, app)
        response = await app.request(
            f"/auth/callback?code=nope&state={begun.state}", cookies=begun.cookies
        )
        assert response.status == 500
        assert header(response, "content-type") == "application/problem+json"
        assert body_json(response)["error"] == "server_error"

    async def test_ignores_an_external_return_to(self, fixture: Fixture) -> None:
        response = await complete_login(
            fixture, App(fixture.make_bff()), "/auth/login?return_to=https%3A%2F%2Fevil.example%2Fx"
        )
        assert header(response, "location") == "/home"

    @pytest.mark.parametrize("return_to", ["https://evil.example/x", "/dashboard/x"])
    async def test_re_checks_the_stored_return_to(self, fixture: Fixture, return_to: str) -> None:
        storage = MemoryAuthRequestStorage(clock=fixture.clock)
        app = App(fixture.make_bff(auth_request_storage=Factory(storage), max_return_to_length=10))
        begun = await begin_login(fixture, app)
        record = await storage.get(begun.state)
        assert record is not None
        await storage.set(begun.state, replace(record, return_to=return_to))
        response = await app.request(begun.callback_path, cookies=begun.cookies)
        assert response.status == 302
        assert header(response, "location") == "/home"

    async def test_fails_a_callback_whose_pending_sign_in_was_evicted(
        self, fixture: Fixture
    ) -> None:
        storage = MemoryAuthRequestStorage(max_entries=3, clock=fixture.clock)
        app = App(fixture.make_bff(auth_request_storage=Factory(storage)))
        begun = await begin_login(fixture, app)
        for _ in range(3):
            await app.request("/auth/login")
        assert await storage.get(begun.state) is None
        response = await app.request(begun.callback_path, cookies=begun.cookies)
        assert response.status == 400
        assert body_json(response)["error"] == "invalid_grant"
        assert cookie_value(response, "oauth2_session") is None


def _segment(value: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def _max_age_as_text(record: AuthRequestRecord) -> AuthRequestRecord:
    return replace(record, max_age=str(record.max_age))  # type: ignore[arg-type]


def _scope_source_as_text(record: AuthRequestRecord) -> AuthRequestRecord:
    return replace(record, scope_forwarded="false")  # type: ignore[arg-type]


def _without_controls(record: AuthRequestRecord) -> AuthRequestRecord:
    return AuthRequestRecord(
        code_verifier=record.code_verifier,
        return_to=record.return_to,
        scope=record.scope,
        created_at=record.created_at,
    )


class IdTokenTransport:
    """Adds ``id_token`` to every successful token response."""

    def __init__(self, inner: LocalAuthServerTransport, id_token: str | None) -> None:
        self.inner = inner
        self.id_token = id_token

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        response = await self.inner.send(request, limits)
        if request.url != TOKEN_URL or response.status != 200 or self.id_token is None:
            return response
        body = {**json.loads(response.body), "id_token": self.id_token}
        return replace(response, body=json.dumps(body).encode())


class AuthTimeHelpers:
    def now(self, fixture: Fixture) -> int:
        return int(fixture.clock.now().timestamp())

    def id_token_with(self, fixture: Fixture, **claims: object) -> str:
        payload = {
            "iss": ISSUER,
            "sub": TEST_USER.id,
            "aud": TEST_CLIENT.id,
            "exp": self.now(fixture) + 3600,
            **claims,
        }
        return f"{_segment({'alg': 'ES256'})}.{_segment(payload)}.sig"

    def id_token_bff(self, fixture: Fixture, id_token: str | None, **extra: Any) -> Bff:
        transport = IdTokenTransport(LocalAuthServerTransport(fixture.server), id_token)
        return fixture.make_bff(client=fixture.direct_client(transport=transport), **extra)

    async def authorize(
        self, fixture: Fixture, location: str, auth_time: int, *, keep_max_age: bool = True
    ) -> str:
        url = URL(location)
        if not keep_max_age:
            params = URLSearchParams(url.search)
            params.delete("max_age")
            url.search = str(params)

        async def sign_in(_request: Request, _authentication: Any) -> AuthenticatedUser[User]:
            return AuthenticatedUser(
                user=TEST_USER,
                authentication_context=AuthenticationContext(auth_time=auth_time),
                reauthenticated=True,
            )

        response = await fixture.server.handle_authorize_request(
            Request(method="GET", url=url.href), sign_in
        )
        assert response.status == 302, response.body
        callback = header(response, "location") or ""
        assert URLSearchParams(URL(callback).search).has("code")
        return callback.removeprefix(ISSUER)

    async def finish_sign_in(self, fixture: Fixture, bff: Bff) -> Response:
        app = App(bff)
        login = await app.request("/auth/login")
        callback = await self.authorize(fixture, header(login, "location") or "", self.now(fixture))
        return await app.request(callback, cookies=jar(login))

    @staticmethod
    def assert_refused(response: Response, description: str) -> None:
        assert response.status == 400, response.body
        body = body_json(response)
        assert body["error"] == "login_required"
        assert description in body["error_description"]
        assert cookie_value(response, "oauth2_session") is None

    @staticmethod
    def assert_signed_in(response: Response) -> None:
        assert response.status == 302, response.body
        assert cookie_value(response, "oauth2_session")


class TestAuthTimeAgainstAPinnedMaxAge(AuthTimeHelpers):
    @pytest.mark.parametrize("age", [100, 350, -50])
    async def test_opens_a_session_within_max_age_and_its_leeway(
        self, fixture: Fixture, age: int
    ) -> None:
        token = self.id_token_with(fixture, auth_time=self.now(fixture) - age)
        bff = self.id_token_bff(fixture, token, extra_params={"max_age": "300"})
        self.assert_signed_in(await self.finish_sign_in(fixture, bff))

    async def test_refuses_an_auth_time_older_than_max_age_and_leeway(
        self, fixture: Fixture
    ) -> None:
        token = self.id_token_with(fixture, auth_time=self.now(fixture) - 365)
        bff = self.id_token_bff(fixture, token, extra_params={"max_age": "300"})
        self.assert_refused(await self.finish_sign_in(fixture, bff), "older than the max_age")

    @pytest.mark.parametrize("auth_time", ["missing", "text", True])
    async def test_refuses_an_absent_or_non_numeric_auth_time(
        self, fixture: Fixture, auth_time: object
    ) -> None:
        claims: dict[str, object] = {}
        if auth_time == "text":
            claims["auth_time"] = str(self.now(fixture))
        elif auth_time != "missing":
            claims["auth_time"] = auth_time
        token = self.id_token_with(fixture, **claims)
        bff = self.id_token_bff(fixture, token, extra_params={"max_age": "300"})
        response = await self.finish_sign_in(fixture, bff)
        assert response.status == 400
        assert cookie_value(response, "oauth2_session") is None

    async def test_refuses_an_auth_time_more_than_a_minute_ahead(self, fixture: Fixture) -> None:
        token = self.id_token_with(fixture, auth_time=self.now(fixture) * 1000)
        bff = self.id_token_bff(fixture, token, extra_params={"max_age": "300"})
        self.assert_refused(await self.finish_sign_in(fixture, bff), "in the future")

    async def test_refuses_an_id_token_it_cannot_decode(self, fixture: Fixture) -> None:
        bff = self.id_token_bff(fixture, "not-a-jwt", extra_params={"max_age": "300"})
        response = await self.finish_sign_in(fixture, bff)
        assert response.status == 400
        assert body_json(response)["error"] == "invalid_grant"
        assert cookie_value(response, "oauth2_session") is None

    async def test_reads_a_max_age_pinned_under_another_case(self, fixture: Fixture) -> None:
        token = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        bff = self.id_token_bff(fixture, token, extra_params={"MAX_AGE": "300"})
        self.assert_refused(await self.finish_sign_in(fixture, bff), "older than the max_age")

    async def test_treats_max_age_zero_as_within_the_pending_requests_lifetime(
        self, fixture: Fixture
    ) -> None:
        recent = self.id_token_with(fixture, auth_time=self.now(fixture) - 300)
        self.assert_signed_in(
            await self.finish_sign_in(
                fixture, self.id_token_bff(fixture, recent, extra_params={"max_age": "0"})
            )
        )
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_refused(
            await self.finish_sign_in(
                fixture, self.id_token_bff(fixture, old, extra_params={"max_age": "0"})
            ),
            "older than the max_age",
        )
        self.assert_refused(
            await self.finish_sign_in(
                fixture,
                self.id_token_bff(
                    fixture, self.id_token_with(fixture), extra_params={"max_age": "0"}
                ),
            ),
            "auth_time",
        )

    async def test_hands_the_refusal_to_on_callback_error_once(self, fixture: Fixture) -> None:
        seen: list[BffCallbackError] = []

        def on_error(_request: Request, error: BffCallbackError) -> Response:
            seen.append(error)
            return Response(status=401, body=b"refused")

        token = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        bff = self.id_token_bff(
            fixture, token, extra_params={"max_age": "300"}, on_callback_error=on_error
        )
        response = await self.finish_sign_in(fixture, bff)
        assert response.status == 401
        assert [error.error for error in seen] == ["login_required"]

    async def test_does_not_check_auth_time_without_a_pinned_max_age(
        self, fixture: Fixture
    ) -> None:
        token = self.id_token_with(fixture, auth_time=self.now(fixture) - 86_400)
        self.assert_signed_in(await self.finish_sign_in(fixture, self.id_token_bff(fixture, token)))

    async def test_opens_a_session_when_no_id_token_comes_back(self, fixture: Fixture) -> None:
        bff = self.id_token_bff(fixture, None, extra_params={"max_age": "300"})
        self.assert_signed_in(await self.finish_sign_in(fixture, bff))

    async def test_refuses_a_missing_id_token_when_the_browser_chooses_the_scope(
        self, fixture: Fixture
    ) -> None:
        app = App(
            fixture.make_bff(
                scope="openid", forwarded_params=["scope"], extra_params={"max_age": "300"}
            )
        )
        login = await app.request("/auth/login?scope=profile")
        callback = await self.authorize(
            fixture,
            header(login, "location") or "",
            self.now(fixture) - 86_400,
            keep_max_age=False,
        )
        self.assert_refused(await app.request(callback, cookies=jar(login)), "auth_time")

    async def test_checks_the_strictest_of_two_pinned_spellings(self, fixture: Fixture) -> None:
        token = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        bff = self.id_token_bff(fixture, token, extra_params={"MAX_AGE": "86400", "max_age": "300"})
        self.assert_refused(await self.finish_sign_in(fixture, bff), "older than the max_age")

    @pytest.mark.parametrize("value", ["-1", "1.5", "five", " 30", "1e3"])
    async def test_refuses_a_pinned_max_age_that_is_not_whole_seconds(
        self, fixture: Fixture, value: str
    ) -> None:
        with pytest.raises(ValueError, match="max_age") as caught:
            fixture.make_bff(extra_params={"max_age": value})
        assert json.dumps(value) in str(caught.value)


class TestAuthTimeAcrossInstances(AuthTimeHelpers):
    """Against the max_age recorded at login, whichever instance serves the callback."""

    SECRET = "test-secret-at-least-32-bytes-long!!"

    def shared_storage(self, fixture: Fixture, kind: str) -> Any:
        if kind == "memory":
            return MemoryAuthRequestStorageFactory(clock=fixture.clock)
        return EncryptedCookieAuthRequestStorage(
            secret=self.SECRET, cookie=CookieOptions(secure=False), clock=fixture.clock
        )

    async def sign_in_across(
        self,
        fixture: Fixture,
        login: Bff,
        callback: Bff,
        *,
        query: str = "",
        server_auth_time: int | None = None,
    ) -> Response:
        login_response = await App(login).request(f"/auth/login{query}")
        path = await self.authorize(
            fixture,
            header(login_response, "location") or "",
            self.now(fixture) if server_auth_time is None else server_auth_time,
            keep_max_age=False,
        )
        return await App(callback).request(path, cookies=jar(login_response))

    @pytest.mark.parametrize("kind", ["memory", "cookie"])
    async def test_checks_a_max_age_pinned_only_on_the_login_instance(
        self, fixture: Fixture, kind: str
    ) -> None:
        storage = self.shared_storage(fixture, kind)
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture, None, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
                self.id_token_bff(fixture, old, auth_request_storage=storage),
            ),
            "older than the max_age",
        )

    @pytest.mark.parametrize("kind", ["memory", "cookie"])
    async def test_skips_a_sign_in_that_carried_no_max_age(
        self, fixture: Fixture, kind: str
    ) -> None:
        storage = self.shared_storage(fixture, kind)
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_signed_in(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(fixture, None, auth_request_storage=storage),
                self.id_token_bff(
                    fixture, old, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
            )
        )

    async def test_checks_the_logins_max_age_not_a_stricter_callback_one(
        self, fixture: Fixture
    ) -> None:
        storage = self.shared_storage(fixture, "memory")
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_signed_in(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture, None, extra_params={"max_age": "86400"}, auth_request_storage=storage
                ),
                self.id_token_bff(
                    fixture, old, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
            )
        )

    async def test_refuses_a_missing_id_token_when_the_login_let_the_browser_choose_scope(
        self, fixture: Fixture
    ) -> None:
        storage = self.shared_storage(fixture, "memory")
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture,
                    None,
                    scope="openid",
                    forwarded_params=["scope"],
                    extra_params={"max_age": "300"},
                    auth_request_storage=storage,
                ),
                self.id_token_bff(fixture, None, auth_request_storage=storage),
                query="?scope=profile",
                server_auth_time=self.now(fixture) - 86_400,
            ),
            "auth_time",
        )

    async def test_opens_a_session_without_id_token_when_the_login_chose_the_scope(
        self, fixture: Fixture
    ) -> None:
        storage = self.shared_storage(fixture, "memory")
        self.assert_signed_in(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture,
                    None,
                    scope="profile",
                    extra_params={"max_age": "300"},
                    auth_request_storage=storage,
                ),
                self.id_token_bff(
                    fixture,
                    None,
                    scope="openid",
                    forwarded_params=["scope"],
                    extra_params={"max_age": "300"},
                    auth_request_storage=storage,
                ),
            )
        )

    def rewriting(
        self, fixture: Fixture, rewrite: Callable[[AuthRequestRecord], AuthRequestRecord]
    ) -> Factory:
        inner = MemoryAuthRequestStorage(clock=fixture.clock)

        class Rewriting:
            async def get(self, state: str, /) -> AuthRequestRecord | None:
                return await inner.get(state)

            async def set(self, state: str, record: AuthRequestRecord, /) -> None:
                await inner.set(state, rewrite(record))

            async def take(self, state: str, /) -> AuthRequestRecord | None:
                return await inner.take(state)

            async def delete(self, state: str, /) -> None:
                await inner.delete(state)

            async def clear(self) -> None:
                await inner.clear()

        return Factory(Rewriting())

    async def test_refuses_a_recorded_max_age_that_comes_back_as_text(
        self, fixture: Fixture
    ) -> None:
        storage = self.rewriting(fixture, _max_age_as_text)
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture, None, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
                self.id_token_bff(
                    fixture, old, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
            ),
            "max_age",
        )

    async def test_refuses_a_missing_id_token_when_the_scope_source_is_not_false(
        self, fixture: Fixture
    ) -> None:
        storage = self.rewriting(fixture, _scope_source_as_text)
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture,
                    None,
                    scope="profile",
                    extra_params={"max_age": "300"},
                    auth_request_storage=storage,
                ),
                self.id_token_bff(fixture, None, auth_request_storage=storage),
                server_auth_time=self.now(fixture) - 86_400,
            ),
            "auth_time",
        )

    @pytest.mark.parametrize("value", [None, 0, ""])
    async def test_refuses_a_missing_id_token_when_the_scope_source_is_not_a_bool(
        self, fixture: Fixture, value: object
    ) -> None:
        def rewrite(record: AuthRequestRecord) -> AuthRequestRecord:
            return replace(record, scope_forwarded=value)  # type: ignore[arg-type]

        storage = self.rewriting(fixture, rewrite)
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture,
                    None,
                    scope="profile",
                    extra_params={"max_age": "300"},
                    auth_request_storage=storage,
                ),
                self.id_token_bff(fixture, None, auth_request_storage=storage),
                server_auth_time=self.now(fixture) - 86_400,
            ),
            "auth_time",
        )

    def without_controls(self, fixture: Fixture) -> Factory:
        return self.rewriting(
            fixture,
            _without_controls,
        )

    async def test_falls_back_to_the_callback_instances_pinned_max_age(
        self, fixture: Fixture
    ) -> None:
        storage = self.without_controls(fixture)
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(fixture, None, auth_request_storage=storage),
                self.id_token_bff(
                    fixture, old, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
            ),
            "older than the max_age",
        )

    async def test_falls_back_to_the_callback_instances_forwarded_scope(
        self, fixture: Fixture
    ) -> None:
        storage = self.without_controls(fixture)
        self.assert_refused(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(fixture, None, scope="profile", auth_request_storage=storage),
                self.id_token_bff(
                    fixture,
                    None,
                    scope="openid",
                    forwarded_params=["scope"],
                    extra_params={"max_age": "300"},
                    auth_request_storage=storage,
                ),
            ),
            "auth_time",
        )

    async def test_checks_nothing_when_the_callback_instance_pins_no_max_age(
        self, fixture: Fixture
    ) -> None:
        storage = self.without_controls(fixture)
        old = self.id_token_with(fixture, auth_time=self.now(fixture) - 3600)
        self.assert_signed_in(
            await self.sign_in_across(
                fixture,
                self.id_token_bff(
                    fixture, None, extra_params={"max_age": "300"}, auth_request_storage=storage
                ),
                self.id_token_bff(fixture, old, auth_request_storage=storage),
            )
        )

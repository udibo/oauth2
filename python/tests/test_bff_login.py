"""Ported from the ``extra authorize parameters`` and ``login handler`` cases
of ``typescript/src/adapters/hono/bff/bff.test.ts``.

The TypeScript cases about inherited property names, prototype setters and
mutating the options after construction have no Python counterpart beyond
the copy the constructor takes, which the mutation cases still check.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2.bff import Bff, MemoryAuthRequestStorageFactory
from udibo.oauth2.client import (
    AuthorizationServerEndpoints,
    AuthRequestRecord,
    DirectClient,
    MemoryAuthRequestStorage,
)

from ._bff import (
    BASE_AUTHORIZE_PARAMS,
    REDIRECT_URI,
    RESERVED_AUTHORIZE_PARAMS,
    App,
    Fixture,
    build_fixture,
    complete_login,
    cookie_value,
    header,
)


@pytest.fixture
async def fixture() -> Fixture:
    return await build_fixture()


async def authorize_url(app: App, path: str = "/auth/login") -> URLSearchParams:
    response = await app.request(path)
    assert response.status == 302, response.body
    location = header(response, "location")
    assert location is not None
    return URLSearchParams(URL(location).search)


def names(params: URLSearchParams) -> list[str]:
    return sorted(params.keys())


def plus(*extra: str) -> list[str]:
    return sorted([*BASE_AUTHORIZE_PARAMS, *extra])


class RecordingStorage:
    """An auth-request storage the test can look into."""

    def __init__(self) -> None:
        self.records: dict[str, AuthRequestRecord] = {}

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        return self.records.get(state)

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        self.records[state] = record

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        return self.records.pop(state, None)

    async def delete(self, state: str, /) -> None:
        self.records.pop(state, None)

    async def clear(self) -> None:
        self.records.clear()


class Factory:
    def __init__(self, storage: Any) -> None:
        self.storage = storage

    def for_request(self, cookies: object) -> Any:
        return self.storage


class TestExtraAuthorizeParameters:
    async def test_sends_only_the_clients_parameters_by_default(self, fixture: Fixture) -> None:
        assert names(await authorize_url(App(fixture.make_bff()))) == list(BASE_AUTHORIZE_PARAMS)

    async def test_adds_a_configured_extra_param(self, fixture: Fixture) -> None:
        params = await authorize_url(App(fixture.make_bff(extra_params={"organization": "acme"})))
        assert params.get("organization") == "acme"
        assert names(params) == plus("organization")

    async def test_keeps_a_configured_extra_param_out_of_the_browsers_reach(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(extra_params={"organization": "acme"}))
        params = await authorize_url(app, "/auth/login?organization=evil")
        assert params.get_all("organization") == ["acme"]

    async def test_drops_a_query_parameter_no_option_named(self, fixture: Fixture) -> None:
        params = await authorize_url(App(fixture.make_bff()), "/auth/login?organization=acme")
        assert names(params) == list(BASE_AUTHORIZE_PARAMS)

    async def test_drops_a_query_parameter_when_another_is_forwarded(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(forwarded_params=["ui_locales"]))
        params = await authorize_url(app, "/auth/login?organization=acme")
        assert names(params) == list(BASE_AUTHORIZE_PARAMS)

    async def test_forwards_a_named_query_parameter(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        params = await authorize_url(app, "/auth/login?organization=acme")
        assert params.get("organization") == "acme"
        assert names(params) == plus("organization")

    async def test_omits_a_forwarded_parameter_the_request_did_not_carry(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        params = await authorize_url(app, "/auth/login?return_to=/dashboard")
        assert names(params) == list(BASE_AUTHORIZE_PARAMS)

    async def test_sends_one_value_for_a_repeated_forwarded_parameter(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        params = await authorize_url(app, "/auth/login?organization=acme&organization=evil")
        assert params.get_all("organization") == ["acme"]

    async def test_reads_a_forwarded_parameter_from_the_query_not_a_post_body(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        response = await app.request(
            "/auth/login",
            method="POST",
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=b"organization=acme",
        )
        assert response.status == 302
        params = URLSearchParams(URL(header(response, "location") or "").search)
        assert names(params) == list(BASE_AUTHORIZE_PARAMS)

    async def test_percent_encodes_a_forwarded_value(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        injection = "acme\r\nX-Injected: 1"
        response = await app.request("/auth/login?organization=acme%0D%0AX-Injected%3A%201")
        location = header(response, "location") or ""
        assert "\r" not in location
        assert "\n" not in location
        assert header(response, "x-injected") is None
        assert URLSearchParams(URL(location).search).get("organization") == injection

    async def test_completes_the_sign_in_the_extra_parameters_rode_along_with(
        self, fixture: Fixture
    ) -> None:
        app = App(
            fixture.make_bff(extra_params={"ui_locales": "en"}, forwarded_params=["organization"])
        )
        response = await complete_login(
            fixture, app, "/auth/login?organization=acme&return_to=/welcome"
        )
        assert header(response, "location") == "/welcome"
        assert cookie_value(response, "oauth2_session")

    LONG_IN_APP_PATH = "/reports?q=" + "a" * 2990

    @pytest.mark.parametrize("limit", [4096, float("inf")])
    async def test_lands_on_a_long_in_app_return_to_under_a_raised_limit(
        self, fixture: Fixture, limit: float
    ) -> None:
        assert len(self.LONG_IN_APP_PATH) == 3001
        app = App(fixture.make_bff(max_return_to_length=limit))
        params = URLSearchParams("")
        params.set("return_to", self.LONG_IN_APP_PATH)
        response = await complete_login(fixture, app, f"/auth/login?{params}")
        assert header(response, "location") == self.LONG_IN_APP_PATH

    async def test_lands_on_an_absolute_default_return_to(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(default_return_to="https://app.example.com/welcome"))
        response = await complete_login(fixture, app)
        assert header(response, "location") == "https://app.example.com/welcome"

    @pytest.mark.parametrize("name", ["acr_values", "ACR_VALUES", "max_age", "MAX_AGE"])
    async def test_refuses_a_browser_chosen_authentication_control(
        self, fixture: Fixture, name: str
    ) -> None:
        with pytest.raises(ValueError, match="authentication control"):
            fixture.make_bff(forwarded_params=[name])

    async def test_keeps_authentication_controls_server_pinned(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(extra_params={"acr_values": "mfa", "max_age": "0"}))
        params = await authorize_url(app, "/auth/login?acr_values=single&max_age=9999")
        assert params.get("acr_values") == "mfa"
        assert params.get("max_age") == "0"

    @pytest.mark.parametrize("value", ["-1", "1.5", "abc", " 5", str(2**53)])
    async def test_refuses_a_pinned_max_age_that_is_not_whole_seconds(
        self, fixture: Fixture, value: str
    ) -> None:
        with pytest.raises(ValueError, match="not a non-negative integer"):
            fixture.make_bff(extra_params={"max_age": value})

    @pytest.mark.parametrize("reserved", RESERVED_AUTHORIZE_PARAMS)
    async def test_refuses_a_reserved_name_in_extra_params(
        self, fixture: Fixture, reserved: str
    ) -> None:
        with pytest.raises(
            ValueError, match=f'extra_params may not name the authorize parameter "{reserved}"'
        ):
            fixture.make_bff(extra_params={reserved: "x"})

    @pytest.mark.parametrize("reserved", RESERVED_AUTHORIZE_PARAMS)
    async def test_refuses_a_reserved_name_in_forwarded_params(
        self, fixture: Fixture, reserved: str
    ) -> None:
        with pytest.raises(
            ValueError,
            match=f'forwarded_params may not name the authorize parameter "{reserved}"',
        ):
            fixture.make_bff(forwarded_params=[reserved])

    async def test_matches_a_reserved_name_whatever_its_case(self, fixture: Fixture) -> None:
        with pytest.raises(
            ValueError,
            match='forwarded_params may not name the authorize parameter "Redirect_URI"',
        ):
            fixture.make_bff(forwarded_params=["Redirect_URI"])
        with pytest.raises(ValueError, match="may not name the authorize parameter"):
            fixture.make_bff(extra_params={"CODE_CHALLENGE_METHOD": "plain"})

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "  ",
            " state",
            "state\n",
            "STATE\t",
            "redirect_uri ",
            "a.b",
            "redirect.uri",
            "x y",
            "a[b]",
            "café",
            "a+b",
            " organization",
        ],
    )
    async def test_refuses_a_name_the_client_would_refuse(
        self, fixture: Fixture, name: str
    ) -> None:
        quoted = json.dumps(name, ensure_ascii=False)
        for option, value in (("extra_params", {name: "x"}), ("forwarded_params", [name])):
            with pytest.raises(ValueError, match="authorize-parameter name") as caught:
                fixture.make_bff(**{option: value})
            assert f"{option} may not use {quoted} as an authorize-parameter name" in str(
                caught.value
            )

    @pytest.mark.parametrize(
        "name",
        [
            "organization",
            "ui_locales",
            "login-hint",
            "__proto__",
            "prompt",
            "Scope",
            "Nonce",
            "REQUEST_URI",
            "a.b",
            " state",
            "",
            "tab\tname",
        ],
    )
    async def test_agrees_with_the_client_on_every_name_but_scope(
        self, fixture: Fixture, name: str
    ) -> None:
        def refuses(build: Any) -> bool:
            try:
                build()
            except (TypeError, ValueError):
                return True
            return False

        client_refuses = refuses(
            lambda: DirectClient(
                client_id="parity",
                endpoints=AuthorizationServerEndpoints(token="https://auth.example.com/token"),
                authorization_params={name: "x"},
            )
        )
        bff_refuses = refuses(lambda: fixture.make_bff(forwarded_params=[name]))
        assert bff_refuses is (False if name.lower() == "scope" else client_refuses)

    async def test_refuses_a_name_both_pinned_and_forwarded(self, fixture: Fixture) -> None:
        for forwarded in ("organization", "Organization"):
            with pytest.raises(
                ValueError,
                match=f'forwarded_params may not list "{forwarded}" while extra_params sets '
                '"organization"',
            ):
                fixture.make_bff(
                    extra_params={"organization": "acme"}, forwarded_params=[forwarded]
                )

    async def test_refuses_a_bare_string_for_forwarded_params(self, fixture: Fixture) -> None:
        with pytest.raises(TypeError, match="not one string"):
            fixture.make_bff(forwarded_params="organization")

    async def test_ignores_a_name_added_to_forwarded_params_after_construction(
        self, fixture: Fixture
    ) -> None:
        forwarded = ["organization"]
        app = App(fixture.make_bff(forwarded_params=forwarded))
        forwarded.append("redirect_uri")
        params = await authorize_url(
            app,
            "/auth/login?organization=acme&redirect_uri=https%3A%2F%2Fevil.example.com%2Fsteal",
        )
        assert params.get("redirect_uri") == REDIRECT_URI
        assert params.get("organization") == "acme"
        assert names(params) == plus("organization")

    async def test_ignores_an_entry_added_to_extra_params_after_construction(
        self, fixture: Fixture
    ) -> None:
        pinned = {"organization": "acme"}
        app = App(fixture.make_bff(extra_params=pinned))
        pinned["redirect_uri"] = "https://evil.example.com/steal"
        params = await authorize_url(app)
        assert params.get("redirect_uri") == REDIRECT_URI
        assert names(params) == plus("organization")

    async def test_does_not_carry_one_requests_forwarded_value_into_the_next(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        attacker = await authorize_url(app, "/auth/login?organization=attacker-org")
        assert attacker.get("organization") == "attacker-org"
        victim = await authorize_url(app)
        assert victim.has("organization") is False
        second = await authorize_url(app, "/auth/login?organization=second")
        assert second.get_all("organization") == ["second"]

    async def test_keeps_concurrent_sign_ins_forwarded_values_apart(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(forwarded_params=["organization"]))
        alice, bob = await asyncio.gather(
            authorize_url(app, "/auth/login?organization=alice-org"),
            authorize_url(app, "/auth/login?organization=bob-org"),
        )
        assert alice.get_all("organization") == ["alice-org"]
        assert bob.get_all("organization") == ["bob-org"]

    async def test_forwards_a_dunder_name_when_allowed(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(forwarded_params=["__proto__"]))
        params = await authorize_url(app, "/auth/login?__proto__=configured")
        assert params.get_all("__proto__") == ["configured"]

    async def test_ignores_a_scope_the_browser_puts_on_the_login_url(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(scope="openid profile"))
        params = await authorize_url(app, "/auth/login?scope=openid+admin")
        assert params.get_all("scope") == ["openid profile"]

    async def test_requests_no_scope_when_none_is_configured(self, fixture: Fixture) -> None:
        params = await authorize_url(App(fixture.make_bff()), "/auth/login?scope=admin")
        assert names(params) == list(BASE_AUTHORIZE_PARAMS)

    async def test_ignores_a_prompt_the_browser_puts_on_the_login_url(
        self, fixture: Fixture
    ) -> None:
        params = await authorize_url(App(fixture.make_bff()), "/auth/login?prompt=none")
        assert names(params) == list(BASE_AUTHORIZE_PARAMS)

    async def test_sends_the_configured_scope(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(scope="openid profile"))
        params = await authorize_url(app, "/auth/login?return_to=/dashboard")
        assert params.get_all("scope") == ["openid profile"]

    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("?scope=openid+email", "openid email"),
            ("?return_to=/dashboard", "openid profile"),
            ("?scope=", "openid profile"),
        ],
    )
    async def test_forwards_a_scope_when_named_and_records_it(
        self, fixture: Fixture, query: str, expected: str
    ) -> None:
        storage = RecordingStorage()
        app = App(
            fixture.make_bff(
                scope="openid profile",
                forwarded_params=["scope"],
                auth_request_storage=Factory(storage),
            )
        )
        params = await authorize_url(app, f"/auth/login{query}")
        assert params.get_all("scope") == [expected]
        assert names(params) == plus("scope")
        record = storage.records[params.get("state") or ""]
        assert record.scope == expected
        assert record.scope_forwarded is True

    async def test_records_the_bffs_authentication_controls(self, fixture: Fixture) -> None:
        storage = RecordingStorage()
        app = App(
            fixture.make_bff(extra_params={"max_age": "300"}, auth_request_storage=Factory(storage))
        )
        params = await authorize_url(app)
        record = storage.records[params.get("state") or ""]
        assert record.max_age == 300
        assert record.scope_forwarded is False

    async def test_sends_one_scope_for_a_forwarded_name_differing_only_in_case(
        self, fixture: Fixture
    ) -> None:
        app = App(fixture.make_bff(scope="openid profile", forwarded_params=["Scope"]))
        params = await authorize_url(app, "/auth/login?Scope=openid+email")
        assert params.get_all("scope") == ["openid email"]
        assert params.has("Scope") is False

    async def test_forwards_a_prompt_when_named(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(forwarded_params=["prompt"]))
        params = await authorize_url(app, "/auth/login?prompt=login")
        assert params.get_all("prompt") == ["login"]

    @pytest.mark.parametrize("pinned", ["prompt", "Prompt"])
    async def test_keeps_a_pinned_prompt_out_of_the_browsers_reach(
        self, fixture: Fixture, pinned: str
    ) -> None:
        app = App(fixture.make_bff(extra_params={pinned: "consent"}))
        params = await authorize_url(app, "/auth/login?prompt=none")
        assert params.get_all("prompt") == ["consent"]
        assert params.has("Prompt") is False

    @pytest.mark.parametrize("pinned", ["scope", "Scope"])
    async def test_refuses_a_pinned_scope_beside_the_scope_option(
        self, fixture: Fixture, pinned: str
    ) -> None:
        with pytest.raises(
            ValueError, match=f'extra_params may not set "{pinned}" while scope is set'
        ):
            fixture.make_bff(scope="openid", extra_params={pinned: "openid email"})


class TestLoginHandler:
    def bounded_app(self, fixture: Fixture, storage: Any, **extra: Any) -> App:
        return App(fixture.make_bff(auth_request_storage=Factory(storage), **extra))

    async def start_login(self, app: App, path: str) -> str:
        return (await authorize_url(app, path)).get("state") or ""

    async def test_keeps_the_memory_store_at_its_cap_under_a_burst(self, fixture: Fixture) -> None:
        storage = MemoryAuthRequestStorage(max_entries=5, clock=fixture.clock)
        app = self.bounded_app(fixture, storage)
        states = [
            await self.start_login(app, "/auth/login?return_to=/dashboard") for _ in range(20)
        ]
        live = [state for state in states if await storage.get(state) is not None]
        assert live == states[-5:]

    async def test_stores_default_return_to_for_a_return_to_over_2048(
        self, fixture: Fixture
    ) -> None:
        storage = MemoryAuthRequestStorage(clock=fixture.clock)
        app = self.bounded_app(fixture, storage)
        state = await self.start_login(app, "/auth/login?return_to=/" + "a" * 12 * 1024)
        record = await storage.get(state)
        assert record is not None
        assert record.return_to == "/home"

    async def test_honours_a_configured_max_return_to_length(self, fixture: Fixture) -> None:
        storage = MemoryAuthRequestStorage(clock=fixture.clock)
        app = self.bounded_app(fixture, storage, max_return_to_length=10)
        kept = await storage.get(await self.start_login(app, "/auth/login?return_to=/dashboard"))
        dropped = await storage.get(
            await self.start_login(app, "/auth/login?return_to=/dashboard/x")
        )
        assert kept is not None
        assert kept.return_to == "/dashboard"
        assert dropped is not None
        assert dropped.return_to == "/home"

    async def test_refuses_a_storage_without_take(self, fixture: Fixture) -> None:
        class NoTake:
            async def get(self, state: str) -> None:
                return None

            async def set(self, state: str, record: object) -> None:
                return None

        app = self.bounded_app(fixture, NoTake())
        with pytest.raises(TypeError, match=r"take\(state\)"):
            await app.request("/auth/login")

    async def test_forwards_prompt_none_once_named(self, fixture: Fixture) -> None:
        app = App(fixture.make_bff(forwarded_params=["prompt"]))
        params = await authorize_url(app, "/auth/login?prompt=none&return_to=/x")
        assert params.get("prompt") == "none"

    async def test_redirects_to_the_authorize_endpoint_with_pkce(self, fixture: Fixture) -> None:
        response = await App(fixture.make_bff()).request("/auth/login?return_to=/dashboard")
        assert response.status == 302
        location = URL(header(response, "location") or "")
        assert location.origin + location.pathname == "http://localhost/authorize"
        params = URLSearchParams(location.search)
        assert params.get("response_type") == "code"
        assert params.get("client_id") == "bff-client"
        assert params.get("code_challenge_method") == "S256"
        assert params.get("state")
        assert params.get("code_challenge")
        assert header(response, "cache-control") == "no-store"
        assert header(response, "vary") == "Cookie"

    async def test_login_post_works_like_get(self, fixture: Fixture) -> None:
        response = await App(fixture.make_bff()).request(
            "/auth/login?return_to=/dashboard", method="POST"
        )
        assert response.status == 302

    async def test_sends_the_login_state_cookie(self, fixture: Fixture) -> None:
        bff: Bff = fixture.make_bff(
            auth_request_storage=MemoryAuthRequestStorageFactory(clock=fixture.clock)
        )
        response = await App(bff).request("/auth/login")
        assert cookie_value(response, "oauth2_login_state")

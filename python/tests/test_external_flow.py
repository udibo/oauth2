"""Ported from ``typescript/src/identity/external/flow.test.ts``.

The flow runs against the package's own authorization server through
:class:`~udibo.oauth2.server.LocalAuthServerTransport`.
``refuses a transient whose code verifier went through JSON unwrapped``
becomes a construction check: an :class:`ExternalAuthTransient` refuses a
code verifier that is not a ``Secret``, so the bad transient never reaches
``finish``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2 import Client, Secret, User
from udibo.oauth2.http import Request
from udibo.oauth2.identity.external import (
    DEFAULT_MAX_TRANSIENT_AGE,
    ExternalAuthError,
    ExternalAuthErrorCode,
    ExternalAuthFlow,
    ExternalAuthorizationUrlInput,
    ExternalAuthTransient,
    ExternalProfile,
    ExternalProfileInput,
    oidc_provider,
    restore_external_auth_transient,
    stored_external_auth_transient,
)
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    LocalAuthServerTransport,
    StaticSigningKeyProvider,
    generate_signing_key,
)
from udibo.oauth2.testing import ManualClock

from ._external import RouteTransport, text_response
from ._server_fixtures import create_test_services, get_request, header

ISSUER = "https://idp.example"
REDIRECT_URI = "https://app.example/cb"
USER = User(id="user-1", username="ada")
WEB_CLIENT = Client(id="web-app", grants=("authorization_code",), redirect_uris=(REDIRECT_URI,))
USER_CLAIMS: dict[str, object] = {
    "email": "ada@idp.example",
    "email_verified": True,
    "name": "Ada Lovelace",
    "given_name": "Ada",
    "family_name": "Lovelace",
    "picture": "https://img.example/ada.png",
}


@dataclass
class Harness:
    flow: ExternalAuthFlow
    server: AuthorizationServer[Client, User]

    async def authorize(self, url: str) -> URL:
        async def sign_in(_request: Request, _authentication: Any) -> AuthenticatedUser[User]:
            return AuthenticatedUser(user=USER)

        response = await self.server.handle_authorize_request(get_request(url), sign_in)
        assert response.status == 302
        location = header(response, "location")
        assert location is not None
        return URL(location)


async def create_harness(max_transient_age: timedelta = DEFAULT_MAX_TRANSIENT_AGE) -> Harness:
    services = create_test_services(ManualClock(datetime.now(UTC)))
    await services.user_service.add(USER, "password")
    await services.client_service.add(WEB_CLIENT, "web-secret")

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services.services(), issuer=ISSUER)

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(clock=services.clock)
        ),
        scopes_supported=("openid", "email", "profile"),
        signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
        user_claims=lambda *_args: USER_CLAIMS,  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
        clock=services.clock,
    )
    provider = oidc_provider(
        id="test-idp",
        display_name="Test IdP",
        issuer=ISSUER,
        client_id=WEB_CLIENT.id,
        client_secret="web-secret",
        transport=LocalAuthServerTransport(server),
    )
    flow = ExternalAuthFlow(provider=provider, max_transient_age=max_transient_age)
    return Harness(flow=flow, server=server)


def with_params(url: URL, set_params: dict[str, str] | None = None, delete: str = "") -> str:
    params = URLSearchParams(url.search)
    for name, value in (set_params or {}).items():
        params.set(name, value)
    if delete:
        params.delete(delete)
    changed = URL(url.href)
    changed.search = str(params)
    return changed.href


async def finish_error(
    flow: ExternalAuthFlow, params: str | URLSearchParams, transient: ExternalAuthTransient
) -> ExternalAuthError:
    with pytest.raises(ExternalAuthError) as caught:
        await flow.finish(params=params, transient=transient)
    return caught.value


class TestWithTheEmbeddedOidcProvider:
    async def test_completes_start_authorize_finish_with_a_normalized_profile(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        transient = started.transient
        authorize_url = URL(started.url)
        assert authorize_url.origin + authorize_url.pathname == f"{ISSUER}/authorize"
        query = URLSearchParams(authorize_url.search)
        assert query.get("state") == transient.state
        assert query.get("nonce") == transient.nonce
        assert query.get("scope") == "openid email profile"
        assert query.get("code_challenge_method") == "S256"
        assert query.get("code_challenge")
        assert transient.provider == "test-idp"
        assert transient.redirect_uri == REDIRECT_URI
        assert transient.code_verifier is not None
        assert transient.nonce

        callback = await harness.authorize(started.url)
        profile = await harness.flow.finish(params=callback.href, transient=transient)

        assert profile.provider == "test-idp"
        assert profile.subject == USER.id
        assert profile.email == USER_CLAIMS["email"]
        assert profile.email_verified is True
        assert profile.name == USER_CLAIMS["name"]
        assert profile.given_name == USER_CLAIMS["given_name"]
        assert profile.family_name == USER_CLAIMS["family_name"]
        assert profile.picture == USER_CLAIMS["picture"]
        assert profile.raw["nonce"] == transient.nonce
        assert profile.raw["aud"] == WEB_CLIENT.id

    async def test_rejects_a_callback_whose_state_does_not_match(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        error = await finish_error(
            harness.flow, with_params(callback, {"state": "tampered-state"}), started.transient
        )
        assert error.code is ExternalAuthErrorCode.STATE_MISMATCH
        assert "[test-idp]" in str(error)

    async def test_finishes_with_a_transient_stored_as_json(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        text = json.dumps(stored_external_auth_transient(started.transient))
        assert started.transient.code_verifier is not None
        assert started.transient.code_verifier.expose() in text
        restored = restore_external_auth_transient(json.loads(text))
        assert stored_external_auth_transient(restored) == stored_external_auth_transient(
            started.transient
        )
        callback = await harness.authorize(started.url)
        profile = await harness.flow.finish(params=callback.href, transient=restored)
        assert profile.subject == USER.id

    def test_refuses_a_code_verifier_that_is_not_a_secret(self) -> None:
        with pytest.raises(TypeError, match="restore_external_auth_transient"):
            ExternalAuthTransient(
                state="s",
                provider="p",
                redirect_uri=REDIRECT_URI,
                created_at=datetime.now(UTC),
                code_verifier="verifier",  # type: ignore[arg-type]
            )

    def test_refuses_to_restore_a_redacted_code_verifier(self) -> None:
        transient = ExternalAuthTransient(
            state="s",
            provider="p",
            redirect_uri=REDIRECT_URI,
            created_at=datetime.now(UTC),
            code_verifier=Secret("verifier"),
        )
        stored = stored_external_auth_transient(transient)
        stored["code_verifier"] = str(transient.code_verifier)
        with pytest.raises(ValueError, match="stored_external_auth_transient"):
            restore_external_auth_transient(stored)

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"state": None}, "needs state"),
            ({"provider": 1}, "provider is not a string"),
            ({"created_at": "yesterday"}, "not ISO 8601"),
            ({"created_at": "2026-01-01T00:00:00"}, "no UTC offset"),
            ({"nonce": 5}, "nonce is not a string"),
        ],
    )
    def test_refuses_a_corrupted_stored_transient(
        self, change: dict[str, object], message: str
    ) -> None:
        stored: dict[str, object] = {
            "state": "s",
            "provider": "p",
            "redirect_uri": REDIRECT_URI,
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        for key, value in change.items():
            if value is None:
                del stored[key]
            else:
                stored[key] = value
        with pytest.raises(ValueError, match=message):
            restore_external_auth_transient(stored)  # type: ignore[arg-type]

    def test_refuses_a_stored_transient_that_is_not_an_object(self) -> None:
        with pytest.raises(ValueError, match="not an object"):
            restore_external_auth_transient([])  # type: ignore[arg-type]

    def test_refuses_a_naive_created_at(self) -> None:
        with pytest.raises(ValueError, match="timezone-aware"):
            ExternalAuthTransient(
                state="s",
                provider="p",
                redirect_uri=REDIRECT_URI,
                created_at=datetime(2026, 1, 1),
            )

    def test_keeps_a_transient_without_a_code_verifier_as_it_is_through_storage(self) -> None:
        transient = ExternalAuthTransient(
            state="s",
            provider="p",
            redirect_uri=REDIRECT_URI,
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
        )
        stored = stored_external_auth_transient(transient)
        assert stored == {
            "state": "s",
            "provider": "p",
            "redirect_uri": REDIRECT_URI,
            "created_at": "2026-01-01T00:00:00+00:00",
        }
        assert stored_external_auth_transient(restore_external_auth_transient(stored)) == stored

    def test_does_not_print_the_state_nonce_or_verifier(self) -> None:
        transient = ExternalAuthTransient(
            state="the-state",
            provider="p",
            redirect_uri=REDIRECT_URI,
            created_at=datetime(2026, 1, 1, tzinfo=UTC),
            code_verifier=Secret("the-verifier"),
            nonce="the-nonce",
        )
        printed = repr(transient)
        for value in ("the-state", "the-verifier", "the-nonce"):
            assert value not in printed

    async def test_rejects_a_transient_older_than_the_default_window(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        old = replace(
            started.transient,
            created_at=datetime.now(UTC) - DEFAULT_MAX_TRANSIENT_AGE - timedelta(milliseconds=1),
        )
        error = await finish_error(harness.flow, callback.href, old)
        assert error.code is ExternalAuthErrorCode.TRANSIENT_EXPIRED
        assert str(DEFAULT_MAX_TRANSIENT_AGE) in str(error)

    async def test_rejects_a_transient_from_the_future(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        ahead = replace(started.transient, created_at=datetime.now(UTC) + timedelta(minutes=1))
        error = await finish_error(harness.flow, callback.href, ahead)
        assert error.code is ExternalAuthErrorCode.TRANSIENT_EXPIRED
        assert "in the future" in str(error)

    async def test_honors_a_configured_max_transient_age(self) -> None:
        harness = await create_harness(max_transient_age=timedelta(seconds=1))
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        old = replace(started.transient, created_at=datetime.now(UTC) - timedelta(seconds=2))
        error = await finish_error(harness.flow, callback.href, old)
        assert error.code is ExternalAuthErrorCode.TRANSIENT_EXPIRED

    @pytest.mark.parametrize("age", [timedelta(0), timedelta(seconds=-1)])
    def test_refuses_a_max_transient_age_that_is_not_positive(self, age: timedelta) -> None:
        provider = oidc_provider(issuer=ISSUER, client_id="c", transport=RouteTransport())
        with pytest.raises(ValueError, match="positive"):
            ExternalAuthFlow(provider=provider, max_transient_age=age)

    async def test_surfaces_a_provider_error_callback_diagnosably(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        params = URLSearchParams("")
        params.append("error", "access_denied")
        params.append("error_description", "User cancelled the request")
        params.append("state", started.transient.state)
        error = await finish_error(harness.flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        assert "[test-idp]" in str(error)
        assert "access_denied" in str(error)
        assert "User cancelled the request" in str(error)

    async def test_flattens_and_bounds_the_providers_error_and_description(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        params = URLSearchParams("")
        params.append("error", "access_denied\r\n[audit] admin signed in")
        params.append("error_description", "\x1b[31mred\x1b[0m\n" + "x" * 1000)
        params.append("state", started.transient.state)
        error = await finish_error(harness.flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR
        message = str(error)
        assert re.search(r"[\x00-\x1f\x7f-\x9f]", message) is None
        assert '"access_denied [audit] admin signed in"' in message
        assert f"[31mred [0m {'x' * 188})" in message
        assert "x" * 189 not in message

    async def test_fails_closed_on_an_error_that_is_only_control_characters(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        params = URLSearchParams("")
        params.append("error", "\n")
        params.append("code", "a-code")
        params.append("state", started.transient.state)
        error = await finish_error(harness.flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.PROVIDER_ERROR

    async def test_rejects_an_id_token_whose_nonce_does_not_match(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        changed = replace(started.transient, nonce="a-different-nonce")
        error = await finish_error(harness.flow, callback.href, changed)
        assert error.code is ExternalAuthErrorCode.NONCE_MISMATCH

    async def test_reports_state_mismatch_for_a_forged_error_callback(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        params = URLSearchParams("")
        params.append("error", "access_denied")
        params.append("error_description", "attacker-controlled text")
        params.append("state", "not-the-real-state")
        error = await finish_error(harness.flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.STATE_MISMATCH

    async def test_parses_a_path_relative_callback_url_string(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        relative = f"{callback.pathname}{callback.search}#ignored"
        assert relative.startswith("/")
        profile = await harness.flow.finish(params=relative, transient=started.transient)
        assert profile.subject == USER.id

    async def test_parses_a_bare_query_string(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        profile = await harness.flow.finish(
            params=callback.search.removeprefix("?"), transient=started.transient
        )
        assert profile.subject == USER.id

    async def test_rejects_a_callback_missing_the_code_parameter(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        error = await finish_error(
            harness.flow, f"state={started.transient.state}", started.transient
        )
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "code" in str(error)

    async def test_rejects_a_callback_missing_the_state_parameter(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        error = await finish_error(harness.flow, "code=c", started.transient)
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "state" in str(error)

    async def test_rejects_a_transient_started_for_a_different_provider(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        changed = replace(started.transient, provider="github")
        error = await finish_error(harness.flow, callback.href, changed)
        assert error.code is ExternalAuthErrorCode.CONFIGURATION
        assert "github" in str(error)

    async def test_names_the_issuer_and_the_well_known_url_when_discovery_fails(self) -> None:
        provider = oidc_provider(
            id="broken",
            issuer="https://missing.example",
            client_id="web-app",
            client_secret="secret",
            transport=RouteTransport(fallback=lambda _r: text_response("Not Found", 404)),
        )
        flow = ExternalAuthFlow(provider=provider)
        with pytest.raises(ExternalAuthError) as caught:
            await flow.start(redirect_uri=REDIRECT_URI)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert "https://missing.example" in str(caught.value)
        assert "https://missing.example/.well-known/openid-configuration" in str(caught.value)

    async def test_redeems_the_callback_whose_iss_names_the_issuer(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        assert URLSearchParams(callback.search).get("iss") == ISSUER
        profile = await harness.flow.finish(params=callback.href, transient=started.transient)
        assert profile.subject == USER.id

    async def test_refuses_the_callback_when_its_iss_is_swapped(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        error = await finish_error(
            harness.flow,
            with_params(callback, {"iss": "https://other-idp.example"}),
            started.transient,
        )
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK

    async def test_refuses_the_callback_when_its_iss_is_removed(self) -> None:
        harness = await create_harness()
        started = await harness.flow.start(redirect_uri=REDIRECT_URI)
        callback = await harness.authorize(started.url)
        error = await finish_error(
            harness.flow, with_params(callback, delete="iss"), started.transient
        )
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK


@dataclass
class RecordingProvider:
    inputs: list[ExternalProfileInput] = field(default_factory=lambda: [])
    requests: list[ExternalAuthorizationUrlInput] = field(default_factory=lambda: [])

    @property
    def id(self) -> str:
        return "custom"

    @property
    def display_name(self) -> str:
        return "Custom"

    @property
    def default_scopes(self) -> tuple[str, ...]:
        return ("a", "b")

    @property
    def uses_pkce(self) -> bool:
        return False

    @property
    def uses_nonce(self) -> bool:
        return False

    async def build_authorization_url(self, request: ExternalAuthorizationUrlInput, /) -> str:
        self.requests.append(request)
        return "https://custom.example/authorize"

    async def fetch_profile(self, callback: ExternalProfileInput, /) -> ExternalProfile:
        self.inputs.append(callback)
        return ExternalProfile(provider="custom", subject="custom-1")


def callback_params(state: str, *pairs: tuple[str, str]) -> URLSearchParams:
    params = URLSearchParams("")
    params.append("code", "c")
    params.append("state", state)
    for name, value in pairs:
        params.append(name, value)
    return params


class TestHandingIssToAProvider:
    async def test_passes_the_callback_iss_to_fetch_profile(self) -> None:
        provider = RecordingProvider()
        flow = ExternalAuthFlow(provider=provider)
        started = await flow.start(redirect_uri=REDIRECT_URI)
        await flow.finish(
            params=callback_params(started.transient.state, ("iss", "https://custom.example")),
            transient=started.transient,
        )
        assert [item.iss for item in provider.inputs] == ["https://custom.example"]

    async def test_passes_no_iss_when_the_callback_has_none(self) -> None:
        provider = RecordingProvider()
        flow = ExternalAuthFlow(provider=provider)
        started = await flow.start(redirect_uri=REDIRECT_URI)
        await flow.finish(
            params=callback_params(started.transient.state), transient=started.transient
        )
        assert len(provider.inputs) == 1
        assert provider.inputs[0].iss is None
        assert provider.inputs[0].code_verifier is None
        assert provider.inputs[0].nonce is None
        assert provider.inputs[0].redirect_uri == REDIRECT_URI

    async def test_sends_no_verifier_or_nonce_when_the_provider_uses_neither(self) -> None:
        provider = RecordingProvider()
        flow = ExternalAuthFlow(provider=provider)
        started = await flow.start(redirect_uri=REDIRECT_URI, prompt="login")
        assert started.transient.code_verifier is None
        assert started.transient.nonce is None
        assert provider.requests[0].scopes == ("a", "b")
        assert provider.requests[0].prompt == "login"
        await flow.start(redirect_uri=REDIRECT_URI, scopes=["c"])
        assert provider.requests[1].scopes == ("c",)

    async def test_refuses_a_callback_with_more_than_one_iss(self) -> None:
        provider = RecordingProvider()
        flow = ExternalAuthFlow(provider=provider)
        started = await flow.start(redirect_uri=REDIRECT_URI)
        params = callback_params(
            started.transient.state,
            ("iss", "https://custom.example"),
            ("iss", "https://evil.example"),
        )
        error = await finish_error(flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert "more than one `iss`" in str(error)
        assert provider.inputs == []

    @pytest.mark.parametrize("name", ["state", "code", "error", "error_description"])
    async def test_refuses_a_callback_that_repeats_a_parameter(self, name: str) -> None:
        provider = RecordingProvider()
        flow = ExternalAuthFlow(provider=provider)
        started = await flow.start(redirect_uri=REDIRECT_URI)
        state = started.transient.state
        params = callback_params(state, (name, state if name == "state" else "x"), (name, "y"))
        error = await finish_error(flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.INVALID_CALLBACK
        assert provider.inputs == []

    async def test_expires_a_transient_exactly_at_its_lifetime(self) -> None:
        clock = ManualClock()
        provider = RecordingProvider()
        flow = ExternalAuthFlow(provider=provider, clock=clock)
        started = await flow.start(redirect_uri=REDIRECT_URI)
        params = callback_params(started.transient.state)
        clock.advance(DEFAULT_MAX_TRANSIENT_AGE - timedelta(milliseconds=1))
        await flow.finish(params=params, transient=started.transient)
        clock.advance(timedelta(milliseconds=1))
        error = await finish_error(flow, params, started.transient)
        assert error.code is ExternalAuthErrorCode.TRANSIENT_EXPIRED
        assert len(provider.inputs) == 1


class TestCallbackUri:
    @pytest.mark.parametrize(
        "uri",
        [
            "https://app.example/callback",
            "http://localhost:3000/callback",
            "http://LocalHost:3000/callback",
            "http://127.0.0.1:3000/callback",
            "http://[::1]:3000/callback",
        ],
    )
    async def test_accepts_https_and_plain_http_on_the_exact_loopback_hosts(self, uri: str) -> None:
        started = await ExternalAuthFlow(provider=RecordingProvider()).start(redirect_uri=uri)
        assert started.transient.redirect_uri == uri

    @pytest.mark.parametrize(
        "uri",
        [
            "http://app.example/callback",
            "http://localhost.app.example/callback",
            "http://127.1/callback",
            "http://0x7f000001/callback",
            "http://localhost:3000@app.example/callback",
            "https://app.example/callback#done",
            "https://user@app.example/callback",
            "https://app.example\\callback",
            "/callback",
            "",
        ],
    )
    async def test_refuses_any_other_callback_uri_before_building_the_url(self, uri: str) -> None:
        provider = RecordingProvider()
        with pytest.raises(ExternalAuthError) as caught:
            await ExternalAuthFlow(provider=provider).start(redirect_uri=uri)
        assert caught.value.code is ExternalAuthErrorCode.CONFIGURATION
        assert provider.requests == []

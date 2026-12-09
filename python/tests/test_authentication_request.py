"""Ported from ``typescript/src/server/authentication-request.test.ts``.

The Hono adapter cases move with the adapters.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from udibo.oauth2 import Client, Scope, User
from udibo.oauth2.errors import InteractionRequiredError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import AuthenticationContext, AuthenticationRequest
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthenticationOutcome,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizeAuthenticationRequest,
    ConsentDecision,
    SigningKey,
    StaticSigningKeyProvider,
    generate_signing_key,
    satisfies_authentication_request,
    verify_jwt,
)
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import (
    TestServices,
    basic_auth_header,
    body_of,
    create_test_services,
    get_request,
    header,
    returning,
    token_request,
)

ISSUER = "https://auth.example"
CALLBACK = "https://app.example/callback"
USER = User(id="user-1", username="person")
CLIENT = Client(id="app", grants=("authorization_code",), redirect_uris=(CALLBACK,))
START = datetime(2030, 1, 1, tzinfo=UTC)


class Setup:
    def __init__(
        self, test: TestServices, server: AuthorizationServer[Client, User], key: SigningKey
    ) -> None:
        self.test = test
        self.server = server
        self.key = key

    async def id_token_claims(self, response: Response) -> dict[str, object]:
        code = redirect_params(response)["code"][0]
        exchange = await self.server.handle_token_request(
            token_request(
                {"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK},
                basic_auth_header(CLIENT.id, "secret"),
            )
        )
        assert exchange.status == 200
        claims = verify_jwt(
            body_of(exchange)["id_token"], self.key.public_jwk, clock=self.test.clock
        )
        assert claims is not None
        return claims

    def now_seconds(self) -> int:
        return math.floor(self.test.clock.now().timestamp())

    async def authorize(
        self,
        extra: Mapping[str, str] | None = None,
        authenticate_user: Any = None,
        handle_consent: Any = None,
        *,
        omit: tuple[str, ...] = (),
        repeat: tuple[tuple[str, str], ...] = (),
    ) -> Response:
        params = {
            "client_id": CLIENT.id,
            "response_type": "code",
            "redirect_uri": CALLBACK,
            "scope": "openid",
            "state": "xyz",
            **(extra or {}),
        }
        pairs = [(name, value) for name, value in params.items() if name not in omit]
        query = urlencode([*pairs, *repeat])
        return await self.server.handle_authorize_request(
            get_request(f"{ISSUER}/authorize?{query}"),
            authenticate_user or signed_in(),
            handle_consent,
        )


async def create_server(**options: Any) -> Setup:
    test = create_test_services(ManualClock(START))
    await test.user_service.add(USER, "password")
    await test.client_service.add(CLIENT, "secret", USER.id)

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=test.services(), issuer=ISSUER)

    options.setdefault(
        "grants",
        AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(require_pkce=False, clock=test.clock)
        ),
    )
    key = generate_signing_key()
    options.setdefault("signing_keys", StaticSigningKeyProvider([key]))
    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve, clock=test.clock, **options
    )
    return Setup(test, server, key)


class Recorder:
    """An ``authenticate_user`` that signs the user in and records what it was told."""

    def __init__(
        self,
        authentication_context: AuthenticationContext | None = None,
        *,
        reauthenticated: bool = False,
        answer: Callable[[AuthorizeAuthenticationRequest[Any]], Response | None] | None = None,
    ) -> None:
        self.calls: list[AuthorizeAuthenticationRequest[Any]] = []
        self._context = authentication_context
        self._reauthenticated = reauthenticated
        self._answer = answer

    async def __call__(
        self, _request: Request, authentication: AuthorizeAuthenticationRequest[Any]
    ) -> AuthenticatedUser[User] | Response:
        self.calls.append(authentication)
        if self._answer is not None:
            page = self._answer(authentication)
            if page is not None:
                return page
        return AuthenticatedUser(
            user=USER,
            authorized_scope=Scope("openid"),
            authentication_context=self._context,
            reauthenticated=self._reauthenticated,
        )


def signed_in(
    authentication_context: AuthenticationContext | None = None, *, reauthenticated: bool = False
) -> Recorder:
    return Recorder(authentication_context, reauthenticated=reauthenticated)


def login_page() -> Response:
    return Response(
        status=200, headers=(("content-type", "text/html"),), body=b"<form>sign in</form>"
    )


async def show_login(_request: Request, _authentication: object) -> Response:
    return login_page()


class ConsentRecorder:
    def __init__(self, answer: Callable[[], object]) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self._answer = answer

    async def __call__(self, *args: Any) -> Any:
        self.calls.append(args)
        return self._answer()


def redirect_params(response: Response) -> dict[str, list[str]]:
    assert response.status == 302
    location = header(response, "location")
    assert location is not None
    target = urlsplit(location)
    assert f"{target.scheme}://{target.netloc}{target.path}" == CALLBACK
    return parse_qs(target.query)


def expect_error(response: Response, error: str) -> dict[str, list[str]]:
    params = redirect_params(response)
    assert params["error"] == [error]
    assert params["state"] == ["xyz"]
    assert params["iss"] == [ISSUER]
    assert "code" not in params
    return params


def validated(
    *, prompt: tuple[str, ...] = (), max_age: int | None = None
) -> AuthorizeAuthenticationRequest[Client]:
    return AuthorizeAuthenticationRequest(
        prompt=prompt,
        max_age=max_age,
        acr_values=(),
        client=CLIENT,
        requested_scope=Scope("openid"),
        redirect_uri=CALLBACK,
    )


def same_request(
    actual: AuthorizeAuthenticationRequest[Any], expected: AuthorizeAuthenticationRequest[Any]
) -> bool:
    return (
        actual.prompt == expected.prompt
        and actual.max_age == expected.max_age
        and actual.acr_values == expected.acr_values
        and actual.client is CLIENT
        and str(actual.requested_scope) == str(expected.requested_scope)
        and actual.redirect_uri == expected.redirect_uri
    )


class TestPromptNone:
    async def test_answers_login_required_instead_of_the_login_page(self) -> None:
        setup = await create_server()
        response = await setup.authorize({"prompt": "none"}, show_login)
        assert header(response, "content-type") is None
        expect_error(response, "login_required")

    async def test_answers_consent_required_instead_of_the_consent_page(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"prompt": "none", "scope": "openid profile"},
            signed_in(),
            ConsentRecorder(login_page),
        )
        expect_error(response, "consent_required")

    async def test_answers_login_required_for_a_session_older_than_max_age(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"prompt": "none", "max_age": "60"},
            signed_in(AuthenticationContext(auth_time=setup.now_seconds() - 3600)),
        )
        expect_error(response, "login_required")

    async def test_issues_a_code_silently_for_a_consented_signed_in_user(self) -> None:
        setup = await create_server()
        authenticate = signed_in()
        consent = ConsentRecorder(lambda: None)
        response = await setup.authorize({"prompt": "none"}, authenticate, consent)
        params = redirect_params(response)
        assert "code" in params
        assert params["iss"] == [ISSUER]
        assert consent.calls == []
        assert same_request(authenticate.calls[0], validated(prompt=("none",)))

    @pytest.mark.parametrize("other", ["login", "consent"])
    async def test_refuses_none_combined_with_another_value_before_authenticating(
        self, other: str
    ) -> None:
        setup = await create_server()
        authenticate = signed_in()
        response = await setup.authorize({"prompt": f"none {other}"}, authenticate)
        expect_error(response, "invalid_request")
        assert authenticate.calls == []

    async def test_lets_the_application_answer_interaction_required(self) -> None:
        setup = await create_server()

        async def refuse(_request: Request, _authentication: object) -> AuthenticatedUser[User]:
            raise InteractionRequiredError("accept the terms")

        response = await setup.authorize({"prompt": "none"}, refuse)
        params = expect_error(response, "interaction_required")
        assert params["error_description"] == ["accept the terms"]


ISS_CASES: list[tuple[str, dict[str, str], str, str]] = [
    ("prompt=none with a login page", {"prompt": "none"}, "login_required", "login"),
    (
        "prompt=none with a consent page",
        {"prompt": "none", "scope": "openid profile"},
        "consent_required",
        "consent page",
    ),
    ("prompt=login without a re-authentication", {"prompt": "login"}, "login_required", "now"),
    ("a session older than max_age", {"max_age": "60"}, "login_required", "hour old"),
    ("prompt=consent without a handler", {"prompt": "consent"}, "consent_required", "signed in"),
    ("prompt=none combined with login", {"prompt": "none login"}, "invalid_request", "signed in"),
    ("a malformed max_age", {"max_age": "soon"}, "invalid_request", "signed in"),
]


class TestIssOnAuthenticationControlErrors:
    """RFC 9207."""

    @pytest.mark.parametrize(
        ("extra", "error", "session"),
        [case[1:] for case in ISS_CASES],
        ids=[case[0] for case in ISS_CASES],
    )
    async def test_names_the_issuer_on_the_error_redirect(
        self, extra: dict[str, str], error: str, session: str
    ) -> None:
        setup = await create_server()
        now = setup.now_seconds()
        authenticate: Any = {
            "login": show_login,
            "consent page": signed_in(),
            "now": signed_in(AuthenticationContext(auth_time=now)),
            "hour old": signed_in(AuthenticationContext(auth_time=now - 3600)),
            "signed in": signed_in(),
        }[session]
        consent = ConsentRecorder(login_page) if session == "consent page" else None
        response = await setup.authorize(extra, authenticate, consent)
        assert expect_error(response, error)["iss"] == [ISSUER]


class TestPromptLogin:
    async def test_answers_login_required_without_a_re_authentication(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"prompt": "login"}, signed_in(AuthenticationContext(auth_time=setup.now_seconds()))
        )
        expect_error(response, "login_required")

    async def test_issues_a_code_once_the_user_re_authenticated(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"prompt": "login"},
            signed_in(AuthenticationContext(auth_time=setup.now_seconds()), reauthenticated=True),
        )
        assert "code" in redirect_params(response)

    async def test_returns_the_login_page_for_a_re_authentication(self) -> None:
        setup = await create_server()
        page = login_page()
        authenticate = Recorder(
            AuthenticationContext(auth_time=setup.now_seconds()),
            answer=lambda authentication: page if "login" in authentication.prompt else None,
        )
        response = await setup.authorize({"prompt": "login"}, authenticate)
        assert response is page


class TestMaxAge:
    async def test_sends_a_stale_session_through_the_applications_login(self) -> None:
        setup = await create_server()
        session = AuthenticationOutcome(
            authentication_context=AuthenticationContext(auth_time=1000)
        )
        page = login_page()
        now = setup.test.clock.now()
        authenticate = Recorder(
            AuthenticationContext(auth_time=1000),
            answer=lambda authentication: (
                None if satisfies_authentication_request(authentication, session, now) else page
            ),
        )
        response = await setup.authorize({"max_age": "300"}, authenticate)
        assert response is page

    async def test_refuses_a_stale_session_returned_anyway(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"max_age": "300"},
            signed_in(AuthenticationContext(auth_time=setup.now_seconds() - 301)),
        )
        params = expect_error(response, "login_required")
        assert params["error_description"] == [
            "the user's last authentication is older than max_age"
        ]

    async def test_refuses_an_auth_time_recorded_in_milliseconds(self) -> None:
        setup = await create_server()
        millis = math.floor(setup.test.clock.now().timestamp() * 1000) - 3_600_000
        response = await setup.authorize(
            {"max_age": "300"}, signed_in(AuthenticationContext(auth_time=millis))
        )
        params = expect_error(response, "login_required")
        assert params["error_description"] == ["the user's authentication time is in the future"]

    def test_accepts_an_auth_time_up_to_a_minute_ahead(self) -> None:
        now = datetime.fromtimestamp(1_700_000_000, UTC)
        request = AuthenticationRequest(max_age=300)

        def at(auth_time: int) -> AuthenticationOutcome:
            return AuthenticationOutcome(
                authentication_context=AuthenticationContext(auth_time=auth_time)
            )

        assert satisfies_authentication_request(request, at(1_700_000_060), now) is True
        assert satisfies_authentication_request(request, at(1_700_000_061), now) is False

    async def test_issues_a_code_within_max_age_and_puts_its_auth_time_in_the_id_token(
        self,
    ) -> None:
        setup = await create_server()
        auth_time = setup.now_seconds() - 120
        response = await setup.authorize(
            {"max_age": "300"}, signed_in(AuthenticationContext(auth_time=auth_time))
        )
        assert (await setup.id_token_claims(response))["auth_time"] == auth_time

    async def test_refuses_an_unknown_authentication_time_even_after_re_authentication(
        self,
    ) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"max_age": "300"},
            signed_in(AuthenticationContext(acr="urn:example:pwd"), reauthenticated=True),
        )
        params = expect_error(response, "login_required")
        assert params["error_description"] == ["max_age requires the time the user authenticated"]

    async def test_treats_max_age_zero_like_prompt_login(self) -> None:
        setup = await create_server()
        auth_time = setup.now_seconds() + 1
        stale = await setup.authorize(
            {"max_age": "0"}, signed_in(AuthenticationContext(auth_time=auth_time))
        )
        expect_error(stale, "login_required")
        fresh = await setup.authorize(
            {"max_age": "0"},
            signed_in(AuthenticationContext(auth_time=auth_time), reauthenticated=True),
        )
        assert "code" in redirect_params(fresh)

    async def test_accepts_max_age_zero_after_a_recent_re_authentication(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"max_age": "0"},
            signed_in(
                AuthenticationContext(auth_time=setup.now_seconds() - 5), reauthenticated=True
            ),
        )
        assert "code" in redirect_params(response)

    async def test_refuses_a_re_authentication_older_than_max_age(self) -> None:
        setup = await create_server()
        response = await setup.authorize(
            {"max_age": "60"},
            signed_in(
                AuthenticationContext(auth_time=setup.now_seconds() - 3600), reauthenticated=True
            ),
        )
        params = expect_error(response, "login_required")
        assert params["error_description"] == [
            "the user's last authentication is older than max_age"
        ]

    @pytest.mark.parametrize("value", ["-1", "1.5", "abc", "1e3", " 60", "9007199254740993"])
    async def test_refuses_a_malformed_max_age(self, value: str) -> None:
        setup = await create_server()
        authenticate = signed_in(AuthenticationContext(auth_time=setup.now_seconds()))
        response = await setup.authorize({"max_age": value}, authenticate)
        expect_error(response, "invalid_request")
        assert authenticate.calls == []

    async def test_passes_max_age_as_a_number(self) -> None:
        setup = await create_server()
        authenticate = signed_in(AuthenticationContext(auth_time=setup.now_seconds()))
        await setup.authorize({"max_age": "0600"}, authenticate)
        assert same_request(authenticate.calls[0], validated(max_age=600))


class TestPromptConsent:
    async def test_asks_for_consent_again_for_an_authorized_scope(self) -> None:
        setup = await create_server()
        consent = ConsentRecorder(login_page)
        response = await setup.authorize({"prompt": "consent"}, signed_in(), consent)
        assert response.body == b"<form>sign in</form>"
        assert consent.calls[0][3].prompt == ("consent",)

    async def test_asks_for_consent_when_no_scope_was_requested(self) -> None:
        setup = await create_server()
        consent = ConsentRecorder(lambda: ConsentDecision(approved=True))
        response = await setup.authorize(
            {"prompt": "consent"}, signed_in(), consent, omit=("scope",)
        )
        assert "code" in redirect_params(response)
        assert len(consent.calls) == 1

    async def test_answers_consent_required_without_a_consent_handler(self) -> None:
        setup = await create_server()
        response = await setup.authorize({"prompt": "consent"}, signed_in())
        expect_error(response, "consent_required")


class TestPromptValues:
    @pytest.mark.parametrize("prompt", ["select_account", "create", "Login"])
    async def test_refuses_a_prompt_the_server_does_not_support(self, prompt: str) -> None:
        setup = await create_server()
        authenticate = signed_in()
        response = await setup.authorize({"prompt": prompt}, authenticate)
        expect_error(response, "invalid_request")
        assert authenticate.calls == []

    async def test_passes_a_supported_value_through(self) -> None:
        setup = await create_server(
            prompt_values_supported=("none", "login", "consent", "select_account")
        )
        authenticate = signed_in()
        response = await setup.authorize({"prompt": "select_account"}, authenticate)
        assert "code" in redirect_params(response)
        assert authenticate.calls[0].prompt == ("select_account",)

    async def test_still_refuses_select_account_combined_with_none(self) -> None:
        setup = await create_server(prompt_values_supported=("none", "select_account"))
        response = await setup.authorize({"prompt": "select_account none"}, signed_in())
        expect_error(response, "invalid_request")

    @pytest.mark.parametrize(
        ("name", "values"),
        [("prompt", ("login", "none")), ("max_age", ("60", "60")), ("acr_values", ("a", "a"))],
    )
    async def test_refuses_a_repeated_parameter(self, name: str, values: tuple[str, str]) -> None:
        setup = await create_server()
        authenticate = signed_in()
        response = await setup.authorize(
            None, authenticate, repeat=((name, values[0]), (name, values[1]))
        )
        expect_error(response, "invalid_request")
        assert authenticate.calls == []

    async def test_treats_empty_parameters_as_omitted(self) -> None:
        setup = await create_server()
        authenticate = signed_in()
        response = await setup.authorize(
            {"prompt": "", "max_age": "", "acr_values": ""}, authenticate
        )
        assert "code" in redirect_params(response)
        assert same_request(authenticate.calls[0], validated())

    @pytest.mark.parametrize("entry", ["", "select account", "café"])
    async def test_refuses_a_malformed_supported_prompt_value(self, entry: str) -> None:
        with pytest.raises(TypeError):
            await create_server(prompt_values_supported=(entry,))


class TestAcrValues:
    async def test_passes_acr_values_in_preference_order(self) -> None:
        setup = await create_server()
        authenticate = signed_in()
        await setup.authorize({"acr_values": "urn:example:mfa urn:example:pwd"}, authenticate)
        assert authenticate.calls[0].acr_values == ("urn:example:mfa", "urn:example:pwd")

    async def test_puts_the_acr_the_login_achieved_in_the_id_token_not_the_requested_one(
        self,
    ) -> None:
        setup = await create_server(
            user_claims=returning({"acr": "urn:example:mfa", "auth_time": 1})
        )
        auth_time = setup.now_seconds()
        response = await setup.authorize(
            {"acr_values": "urn:example:mfa"},
            signed_in(AuthenticationContext(auth_time=auth_time, acr="urn:example:pwd")),
        )
        claims = await setup.id_token_claims(response)
        assert claims["acr"] == "urn:example:pwd"
        assert claims["auth_time"] == auth_time

    async def test_leaves_acr_and_auth_time_out_when_the_login_reported_neither(self) -> None:
        setup = await create_server(
            user_claims=returning({"acr": "urn:example:mfa", "auth_time": 1})
        )
        response = await setup.authorize({"acr_values": "urn:example:mfa"}, signed_in())
        claims = await setup.id_token_claims(response)
        assert "acr" not in claims
        assert "auth_time" not in claims


OIDC_CONFIGURATION = "/.well-known/openid-configuration"


class TestDiscovery:
    async def metadata(self, setup: Setup, path: str = OIDC_CONFIGURATION) -> Any:
        request = get_request(f"{ISSUER}{path}")
        if path == OIDC_CONFIGURATION:
            response = await setup.server.handle_oidc_metadata_request(request)
        else:
            response = await setup.server.handle_metadata_request(request)
        assert response.status == 200
        return body_of(response)

    @pytest.mark.parametrize(
        "path", [OIDC_CONFIGURATION, "/.well-known/oauth-authorization-server"]
    )
    async def test_advertises_the_enforced_prompt_values_and_no_acr_values(self, path: str) -> None:
        document = await self.metadata(await create_server(), path)
        assert document["prompt_values_supported"] == ["none", "login", "consent"]
        assert "acr_values_supported" not in document
        assert document["authorization_response_iss_parameter_supported"] is True

    async def test_advertises_configured_prompt_and_acr_values(self) -> None:
        setup = await create_server(
            prompt_values_supported=("none", "login", "consent", "create"),
            acr_values_supported=("urn:example:pwd", "urn:example:mfa"),
        )
        document = await self.metadata(setup)
        assert document["prompt_values_supported"] == ["none", "login", "consent", "create"]
        assert document["acr_values_supported"] == ["urn:example:pwd", "urn:example:mfa"]

    async def test_advertises_no_prompt_values_without_an_authorization_endpoint(self) -> None:
        setup = await create_server(
            grants=AuthorizationServerGrants(), acr_values_supported=("urn:example:pwd",)
        )
        document = await self.metadata(setup)
        assert "prompt_values_supported" not in document
        assert "acr_values_supported" not in document

    @pytest.mark.parametrize("entry", ["", "two words", "café"])
    async def test_refuses_a_malformed_acr_value(self, entry: str) -> None:
        with pytest.raises(TypeError):
            await create_server(acr_values_supported=(entry,))


NOW = datetime.fromtimestamp(1_700_000_000, UTC)


def at(seconds_ago: float) -> AuthenticationOutcome:
    return AuthenticationOutcome(
        authentication_context=AuthenticationContext(auth_time=1_700_000_000 - seconds_ago)  # type: ignore[arg-type]
    )


class TestSatisfiesAuthenticationRequest:
    def test_accepts_any_authentication_without_a_control(self) -> None:
        assert satisfies_authentication_request(
            AuthenticationRequest(), AuthenticationOutcome(), NOW
        )

    def test_ignores_acr_values_which_are_preferences(self) -> None:
        outcome = AuthenticationOutcome(
            authentication_context=AuthenticationContext(acr="urn:example:pwd")
        )
        assert satisfies_authentication_request(
            AuthenticationRequest(acr_values=("urn:example:mfa",)), outcome, NOW
        )

    def test_accepts_exactly_max_age_old_and_refuses_a_second_older(self) -> None:
        request = AuthenticationRequest(max_age=60)
        assert satisfies_authentication_request(request, at(60), NOW) is True
        assert satisfies_authentication_request(request, at(61), NOW) is False

    def test_refuses_a_non_numeric_auth_time_under_max_age(self) -> None:
        outcome = AuthenticationOutcome(
            authentication_context=AuthenticationContext(auth_time=math.nan),  # type: ignore[arg-type]
            reauthenticated=True,
        )
        assert (
            satisfies_authentication_request(AuthenticationRequest(max_age=60), outcome, NOW)
            is False
        )

    def test_requires_reauthenticated_to_be_exactly_true_for_prompt_login(self) -> None:
        outcome = AuthenticationOutcome(
            authentication_context=AuthenticationContext(auth_time=1_700_000_000),
            reauthenticated="yes",  # type: ignore[arg-type]
        )
        assert (
            satisfies_authentication_request(AuthenticationRequest(prompt=("login",)), outcome, NOW)
            is False
        )

    def test_refuses_max_age_without_an_authentication_context(self) -> None:
        assert (
            satisfies_authentication_request(
                AuthenticationRequest(max_age=5), AuthenticationOutcome(), NOW
            )
            is False
        )

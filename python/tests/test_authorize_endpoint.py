"""The authorization endpoint (RFC 6749 section 4.1.1, RFC 9207, OpenID Connect form POST).

Ported from the ``parseAuthorizeParameters``, ``handleAuthorizeRequest`` and
issuer tests in ``typescript/src/server/authorization-server.test.ts``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

import pytest
from ada_url import URL, URLSearchParams

from tests._server_fixtures import (
    TEST_USER,
    TestServer,
    basic_auth_header,
    body_of,
    create_test_server,
    get_request,
    header,
    token_request,
)
from udibo.oauth2 import Client, Scope, ServerError
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizeAuthenticationRequest,
    ConsentDecision,
)

AUTHORIZE = "http://localhost/authorize"


def location(response: Response) -> URL:
    value = header(response, "location")
    assert value is not None
    return URL(value)


def params_of(response: Response) -> URLSearchParams:
    return URLSearchParams(location(response).search)


@dataclass
class SignIn:
    """Records what ``authenticate_user`` is called with."""

    result: Any = field(
        default_factory=lambda: AuthenticatedUser(
            user=TEST_USER, authorized_scope=Scope("read write")
        )
    )
    calls: list[tuple[Request, AuthorizeAuthenticationRequest[Any]]] = field(
        default_factory=lambda: []
    )

    async def __call__(
        self, request: Request, authentication: AuthorizeAuthenticationRequest[Any]
    ) -> Any:
        self.calls.append((request, authentication))
        if isinstance(self.result, BaseException):
            raise self.result
        return self.result


@dataclass
class Consent:
    """Records what ``handle_consent`` is called with."""

    result: ConsentDecision | Response
    calls: list[tuple[Any, Scope | None, Any, Any]] = field(default_factory=lambda: [])

    async def __call__(
        self, client: Any, scope: Scope | None, user: Any, authentication: Any
    ) -> ConsentDecision | Response:
        self.calls.append((client, scope, user, authentication))
        return self.result


def form_post(
    body: str, *, url: str = AUTHORIZE, content_type: str = "application/x-www-form-urlencoded"
) -> Request:
    return Request(
        method="POST",
        url=url,
        headers=(("content-type", content_type), ("cookie", "session=abc")),
        body=body.encode(),
    )


@pytest.fixture
async def setup() -> TestServer:
    setup = create_test_server()
    await setup.services.add_test_data()
    return setup


class TestParseAuthorizeParameters:
    def test_parses_every_parameter(self) -> None:
        server = create_test_server().server
        params = server.parse_authorize_parameters(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1"
                "&redirect_uri=https://example.com/callback&state=xyz&scope=read%20write"
                "&code_challenge=challenge&code_challenge_method=S256"
            )
        )
        assert params.response_type == "code"
        assert params.client_id == "client-1"
        assert params.redirect_uri == "https://example.com/callback"
        assert params.state == "xyz"
        assert params.scope == "read write"
        assert params.challenge == "challenge"
        assert params.challenge_method == "S256"

    def test_answers_none_for_missing_parameters(self) -> None:
        params = create_test_server().server.parse_authorize_parameters(get_request(AUTHORIZE))
        assert params.response_type is None
        assert params.client_id is None


TRUSTED = Client(
    id="trusted",
    grants=("authorization_code",),
    redirect_uris=("https://trusted.example.com/callback",),
)
OTHER = Client(
    id="other",
    grants=("authorization_code",),
    redirect_uris=("https://other.example.com/callback", "https://other.example.com/second"),
)


class TestHandleAuthorizeRequest:
    async def test_forbids_storing_the_redirect_that_carries_the_code(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"), SignIn()
        )
        assert response.status == 302
        assert params_of(response).has("code")
        assert header(response, "cache-control") == "no-store"

    async def test_forbids_storing_the_redirect_that_carries_an_error(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=token&client_id=client-1&state=xyz"), SignIn()
        )
        assert response.status == 302
        assert params_of(response).get("error") == "unsupported_response_type"
        assert header(response, "cache-control") == "no-store"

    async def test_requires_client_id(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code"), SignIn()
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "client_id parameter required"

    async def test_requires_a_registered_redirect_uri(self, setup: TestServer) -> None:
        await setup.services.client_service.add(
            Client(id="no-redirect", grants=("authorization_code",))
        )
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=no-redirect&state=xyz"),
            SignIn(),
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "no authorized redirect_uri"

    async def test_refuses_an_unregistered_redirect_uri(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1"
                "&redirect_uri=https://evil.com/callback&state=xyz"
            ),
            SignIn(),
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "redirect_uri not authorized"

    async def test_authorizes_a_redirect_uri_a_wildcard_registration_covers(
        self, setup: TestServer
    ) -> None:
        await setup.services.client_service.add(
            Client(
                id="preview-client",
                grants=("authorization_code",),
                redirect_uris=("https://myapp-*.myorg.deno.net/auth/callback",),
            )
        )
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=preview-client"
                "&redirect_uri=https://myapp-a1b2.myorg.deno.net/auth/callback&state=xyz"
            ),
            SignIn(),
        )
        assert response.status == 302
        url = location(response)
        assert url.origin == "https://myapp-a1b2.myorg.deno.net"
        assert url.pathname == "/auth/callback"
        assert params_of(response).has("code")

    async def test_refuses_a_wildcard_registration_without_a_public_suffix_list(self) -> None:
        listless = create_test_server(is_public_suffix=None)
        await listless.services.add_test_data()
        await listless.services.client_service.add(
            Client(
                id="preview-client-listless",
                grants=("authorization_code",),
                redirect_uris=("https://myapp-*.myorg.deno.net/auth/callback",),
            )
        )
        response = await listless.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=preview-client-listless"
                "&redirect_uri=https://myapp-a1b2.myorg.deno.net/auth/callback&state=xyz"
            ),
            SignIn(),
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "redirect_uri not authorized"

    @pytest.mark.parametrize(
        "redirect_uri",
        [
            "https://myapp-a1.evil.myorg.deno.net/auth/callback",
            "http://myapp-a1.myorg.deno.net/auth/callback",
            "https://myapp-a1.myorg.deno.net/auth/callback?next=x",
        ],
    )
    async def test_refuses_a_host_a_wildcard_registration_cannot_reach(
        self, setup: TestServer, redirect_uri: str
    ) -> None:
        await setup.services.client_service.add(
            Client(
                id="preview-client-2",
                grants=("authorization_code",),
                redirect_uris=("https://myapp-*.myorg.deno.net/auth/callback",),
            )
        )
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=preview-client-2"
                f"&redirect_uri={quote(redirect_uri, safe='')}&state=xyz"
            ),
            SignIn(),
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "redirect_uri not authorized"

    async def test_never_redirects_to_a_wildcard_pattern_by_default(
        self, setup: TestServer
    ) -> None:
        await setup.services.client_service.add(
            Client(
                id="preview-client-3",
                grants=("authorization_code",),
                redirect_uris=("https://myapp-*.myorg.deno.net/auth/callback",),
            )
        )
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=preview-client-3&state=xyz"),
            SignIn(),
        )
        assert response.status == 400
        assert (
            body_of(response)["error_description"]
            == "redirect_uri required when every registered redirect_uri is a pattern"
        )

    @pytest.mark.parametrize(
        ("client_id", "redirect_uris"),
        [
            (
                "preview-client-4",
                (
                    "https://myapp-*.myorg.deno.net/auth/callback",
                    "https://myapp.myorg.deno.net/auth/callback",
                ),
            ),
            (
                "two-literal-client",
                ("https://app.example.com/callback", "https://admin.example.com/callback"),
            ),
        ],
    )
    async def test_requires_redirect_uri_when_a_client_registers_more_than_one(
        self, setup: TestServer, client_id: str, redirect_uris: tuple[str, ...]
    ) -> None:
        await setup.services.client_service.add(
            Client(id=client_id, grants=("authorization_code",), redirect_uris=redirect_uris)
        )
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id={client_id}&state=xyz"),
            SignIn(),
        )
        assert response.status == 400
        assert (
            body_of(response)["error_description"]
            == "redirect_uri required when more than one redirect_uri is registered"
        )

    async def test_defaults_to_the_only_registered_redirect_uri(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"), SignIn()
        )
        assert response.status == 302
        url = location(response)
        assert f"{url.origin}{url.pathname}" == "https://example.com/callback"

    async def test_requires_state(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1"), SignIn()
        )
        assert response.status == 302
        assert params_of(response).get("error") == "invalid_request"

    async def test_requires_response_type(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?client_id=client-1&state=xyz"), SignIn()
        )
        assert response.status == 302
        params = params_of(response)
        assert params.get("error") == "invalid_request"
        assert params.get("state") == "xyz"

    async def test_refuses_a_response_type_other_than_code(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=token&client_id=client-1&state=xyz"), SignIn()
        )
        params = params_of(response)
        assert params.get("error") == "unsupported_response_type"
        assert params.get("error_description") == "response_type not supported"

    async def test_requires_authentication(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=None),
        )
        assert response.status == 302
        assert params_of(response).get("error") == "access_denied"

    async def test_issues_a_code(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"), SignIn()
        )
        params = params_of(response)
        assert params.has("code")
        assert params.get("state") == "xyz"
        assert location(response).origin == "https://example.com"

    async def test_uses_the_given_redirect_uri(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1"
                "&redirect_uri=https://example.com/callback&state=xyz"
            ),
            SignIn(),
        )
        assert (header(response, "location") or "").startswith("https://example.com/callback")

    async def test_refuses_an_unsupported_challenge_method(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"
                "&code_challenge=challenge&code_challenge_method=plain"
            ),
            SignIn(),
        )
        assert params_of(response).get("error_description") == "unsupported code_challenge_method"

    async def test_requires_code_challenge_with_a_challenge_method(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"
                "&code_challenge_method=S256"
            ),
            SignIn(),
        )
        assert "code_challenge required" in (params_of(response).get("error_description") or "")

    async def test_refuses_a_missing_challenge_before_sign_in_when_pkce_is_required(self) -> None:
        setup = create_test_server(require_pkce=True)
        await setup.services.add_test_data()
        sign_in = SignIn()
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"), sign_in
        )
        assert sign_in.calls == []
        params = params_of(response)
        assert params.get("error") == "invalid_request"
        assert "PKCE is required" in (params.get("error_description") or "")
        assert not params.has("code")

    async def test_does_not_leak_an_internal_server_error_message(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=ServerError("db dsn=postgres://secret@host")),
        )
        assert response.status == 302
        params = params_of(response)
        assert params.get("error") == "server_error"
        assert "secret" not in (params.get("error_description") or "")

    async def test_does_not_leak_an_unexpected_exception(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=RuntimeError("db dsn=postgres://secret@host")),
        )
        # As in TypeScript, an error that is not an OAuth error is answered
        # here rather than sent to the client's redirect URI.
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"
        assert b"secret" not in response.body

    async def test_asks_for_consent(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=read%20write"
            ),
            SignIn(result=AuthenticatedUser(user=TEST_USER, authorized_scope=Scope("read"))),
            Consent(ConsentDecision(approved=True, scope=Scope("read write"))),
        )
        assert params_of(response).has("code")

    async def test_an_empty_consented_scope_grants_no_scope(self, setup: TestServer) -> None:
        # An empty Scope is falsy in Python; it must still narrow the grant.
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=read%20write"
            ),
            SignIn(result=AuthenticatedUser(user=TEST_USER, authorized_scope=Scope("read"))),
            Consent(ConsentDecision(approved=True, scope=Scope(""))),
        )
        issued = await setup.services.authorization_code_service.get(
            params_of(response).get("code") or ""
        )
        assert issued is not None
        assert issued.scope is not None
        assert not issued.scope

    async def test_refuses_when_the_user_denies_consent(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=write"),
            SignIn(result=AuthenticatedUser(user=TEST_USER, authorized_scope=Scope("read"))),
            Consent(ConsentDecision(approved=False)),
        )
        assert params_of(response).get("error") == "access_denied"

    async def test_answers_the_response_authenticate_user_returns(self, setup: TestServer) -> None:
        login = Response(status=302, headers=(("location", "/login?return_to=%2Fauthorize"),))
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=login),
        )
        assert response is login

    async def test_answers_the_response_handle_consent_returns(self, setup: TestServer) -> None:
        page = Response(
            status=200, headers=(("content-type", "text/html"),), body=b"<html>consent</html>"
        )
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=write"),
            SignIn(result=AuthenticatedUser(user=TEST_USER, authorized_scope=Scope(""))),
            Consent(page),
        )
        assert response is page

    async def test_asks_for_consent_without_scope_when_nothing_is_authorized(
        self, setup: TestServer
    ) -> None:
        consent = Consent(Response(status=200, body=b"<html>consent</html>"))
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=AuthenticatedUser(user=TEST_USER)),
            consent,
        )
        assert len(consent.calls) == 1
        assert response.status == 200
        assert response.body == b"<html>consent</html>"

    async def test_issues_a_code_once_the_user_approves_a_request_without_scope(
        self, setup: TestServer
    ) -> None:
        consent = Consent(ConsentDecision(approved=True))
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=AuthenticatedUser(user=TEST_USER)),
            consent,
        )
        assert len(consent.calls) == 1
        assert consent.calls[0][1] is None
        assert params_of(response).has("code")

    async def test_answers_consent_required_without_scope_under_prompt_none(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&prompt=none"),
            SignIn(result=AuthenticatedUser(user=TEST_USER)),
            Consent(Response(status=200)),
        )
        params = params_of(response)
        assert params.get("error") == "consent_required"
        assert not params.has("code")

    async def test_skips_consent_without_scope_when_the_user_already_authorized(
        self, setup: TestServer
    ) -> None:
        consent = Consent(ConsentDecision(approved=False))
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz"),
            SignIn(result=AuthenticatedUser(user=TEST_USER, authorized_scope=Scope("read"))),
            consent,
        )
        assert consent.calls == []
        assert params_of(response).has("code")

    async def test_assumes_consent_without_a_consent_handler(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=write"),
            SignIn(result=AuthenticatedUser(user=TEST_USER, authorized_scope=Scope("read"))),
        )
        params = params_of(response)
        code = params.get("code")
        assert code
        assert not params.has("error")
        saved = await setup.services.authorization_code_service.get(code)
        assert saved is not None
        assert str(saved.scope) == "write"

    async def test_refuses_a_client_not_authorized_for_the_code_grant(
        self, setup: TestServer
    ) -> None:
        await setup.services.client_service.add(
            Client(
                id="no-auth-code",
                grants=("client_credentials",),
                redirect_uris=("https://example.com/callback",),
            )
        )
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=no-auth-code&state=xyz"),
            SignIn(),
        )
        assert response.status == 400
        assert body_of(response) == {
            "error": "unauthorized_client",
            "error_description": "client is not authorized to use the authorization_code grant type",
        }

    async def test_refuses_a_scope_outside_the_vocabulary(self) -> None:
        setup = create_test_server(scopes_supported=["read"])
        await setup.services.add_test_data()
        response = await setup.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=admin"),
            SignIn(),
        )
        assert params_of(response).get("error") == "invalid_scope"


class TestWhatAuthenticateUserIsTold:
    @pytest.fixture
    async def with_clients(self, setup: TestServer) -> TestServer:
        await setup.services.client_service.add(TRUSTED)
        await setup.services.client_service.add(OTHER)
        return setup

    async def test_passes_the_validated_client_requested_scope_and_redirect_uri(
        self, with_clients: TestServer
    ) -> None:
        sign_in = SignIn()
        response = await with_clients.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=other&state=xyz&scope=write%20read"
                "&redirect_uri=https%3A%2F%2Fother.example.com%2Fsecond"
            ),
            sign_in,
        )
        assert response.status == 302
        authentication = sign_in.calls[0][1]
        assert authentication.client == OTHER
        assert str(authentication.requested_scope) == "write read"
        assert authentication.redirect_uri == "https://other.example.com/second"

    async def test_names_the_registered_redirect_uri_and_no_scope_when_omitted(
        self, with_clients: TestServer
    ) -> None:
        sign_in = SignIn()
        await with_clients.server.handle_authorize_request(
            get_request(f"{AUTHORIZE}?response_type=code&client_id=trusted&state=xyz"), sign_in
        )
        authentication = sign_in.calls[0][1]
        assert authentication.redirect_uri == "https://trusted.example.com/callback"
        assert authentication.requested_scope is None

    async def test_reads_the_real_parameters_past_bracketed_look_alikes(
        self, with_clients: TestServer
    ) -> None:
        filler = "&".join(f"f{index}=x" for index in range(998))
        sign_in = SignIn()
        response = await with_clients.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?client_id%5B%5D=trusted&scope%5B%5D=read&{filler}"
                "&response_type=code&client_id=other"
                "&redirect_uri=https%3A%2F%2Fother.example.com%2Fcallback"
                "&scope=read%20write&state=xyz"
            ),
            sign_in,
        )
        authentication = sign_in.calls[0][1]
        assert authentication.client.id == "other"
        assert str(authentication.requested_scope) == "read write"
        issued = await with_clients.services.authorization_code_service.get(
            params_of(response).get("code") or ""
        )
        assert issued is not None
        assert issued.client.id == "other"
        assert str(issued.scope) == "read write"
        assert issued.redirect_uri == authentication.redirect_uri

    @pytest.mark.parametrize(
        ("name", "repeat"),
        [
            ("response_type", "response_type=code"),
            ("client_id", "client_id=trusted"),
            ("redirect_uri", "redirect_uri=https%3A%2F%2Ftrusted.example.com%2Fcallback"),
            ("state", "state=other"),
            ("scope", "scope=write"),
            ("code_challenge", f"code_challenge={'b' * 43}"),
            ("code_challenge_method", "code_challenge_method=S256"),
            ("nonce", "nonce=other"),
        ],
    )
    async def test_refuses_a_repeated_parameter_before_anyone_signs_in(
        self, with_clients: TestServer, name: str, repeat: str
    ) -> None:
        sign_in = SignIn()
        response = await with_clients.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&state=xyz&client_id=other&scope=read"
                "&redirect_uri=https%3A%2F%2Fother.example.com%2Fsecond"
                f"&code_challenge={'a' * 43}&code_challenge_method=S256&nonce=n&{repeat}"
            ),
            sign_in,
        )
        assert response.status == 400
        assert header(response, "location") is None
        assert body_of(response) == {
            "error": "invalid_request",
            "error_description": f"{name} parameter must not be repeated",
        }
        assert sign_in.calls == []

    async def test_refuses_a_repeat_spelled_with_a_percent_encoded_name(
        self, with_clients: TestServer
    ) -> None:
        sign_in = SignIn()
        response = await with_clients.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&state=xyz&client%5Fid=other"
                "&client_id=trusted&scope=read"
            ),
            sign_in,
        )
        assert response.status == 400
        assert body_of(response)["error_description"] == "client_id parameter must not be repeated"
        assert sign_in.calls == []


class TestFormPost:
    async def test_issues_a_code_that_redeems_at_the_token_endpoint(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_authorize_request(
            form_post(
                "response_type=code&client_id=client-1"
                "&redirect_uri=https%3A%2F%2Fexample.com%2Fcallback&state=xyz&scope=read"
            ),
            SignIn(),
        )
        assert response.status == 302
        url = location(response)
        assert f"{url.origin}{url.pathname}" == "https://example.com/callback"
        params = params_of(response)
        assert params.get("state") == "xyz"
        code = params.get("code") or ""
        issued = await setup.services.authorization_code_service.get(code)
        assert issued is not None
        assert issued.client.id == "client-1"
        assert str(issued.scope) == "read"
        token = await setup.server.handle_token_request(
            token_request(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": "https://example.com/callback",
                },
                basic_auth_header("client-1", "secret"),
            )
        )
        assert token.status == 200
        assert body_of(token)["scope"] == "read"

    async def test_gives_authenticate_user_the_get_form(self, setup: TestServer) -> None:
        sign_in = SignIn()
        await setup.server.handle_authorize_request(
            form_post(
                "response_type=code&client_id=client-1&state=xyz",
                url=f"{AUTHORIZE}?ui_locales=fr",
            ),
            sign_in,
        )
        seen = sign_in.calls[0][0]
        assert seen.method == "GET"
        assert seen.url == (
            f"{AUTHORIZE}?ui_locales=fr&response_type=code&client_id=client-1&state=xyz"
        )
        assert seen.header("cookie") == "session=abc"
        assert seen.header("content-type") is None
        assert seen.body == b""

    async def test_drops_the_bodys_framing_headers_from_the_get_form(
        self, setup: TestServer
    ) -> None:
        body = "response_type=code&client_id=client-1&state=xyz"
        sign_in = SignIn()
        await setup.server.handle_authorize_request(
            Request(
                method="POST",
                url=AUTHORIZE,
                headers=(
                    ("content-type", "application/x-www-form-urlencoded"),
                    ("content-length", str(len(body))),
                    ("content-encoding", "identity"),
                    ("x-forwarded-for", "203.0.113.7"),
                ),
                body=body.encode(),
            ),
            sign_in,
        )
        seen = sign_in.calls[0][0]
        for name in ("content-type", "content-length", "transfer-encoding", "content-encoding"):
            assert seen.header(name) is None, name
        assert seen.header("x-forwarded-for") == "203.0.113.7"

    async def test_refuses_a_parameter_in_both_query_and_body(self, setup: TestServer) -> None:
        sign_in = SignIn()
        response = await setup.server.handle_authorize_request(
            form_post(
                "response_type=code&client_id=client-1&state=xyz", url=f"{AUTHORIZE}?state=other"
            ),
            sign_in,
        )
        assert response.status == 400
        assert body_of(response) == {
            "error": "invalid_request",
            "error_description": "state parameter must not be repeated",
        }
        assert sign_in.calls == []

    async def test_serves_a_post_naming_client_id_in_its_query_from_the_query(
        self, setup: TestServer
    ) -> None:
        original = form_post(
            "consent=approve&scope=read&state=form",
            url=f"{AUTHORIZE}?response_type=code&client_id=client-1&state=xyz&scope=read%20write",
        )
        sign_in = SignIn()
        response = await setup.server.handle_authorize_request(original, sign_in)
        assert sign_in.calls[0][0] is original
        assert response.status == 302
        params = params_of(response)
        assert params.get("state") == "xyz"
        issued = await setup.services.authorization_code_service.get(params.get("code") or "")
        assert issued is not None
        assert str(issued.scope) == "read write"

    @pytest.mark.parametrize(
        ("content_type", "body"),
        [
            ("multipart/form-data; boundary=x", "--x--"),
            ("application/json", '{"client_id":"client-1"}'),
            ("text/plain;a=application/x-www-form-urlencoded", "client_id=client-1"),
        ],
    )
    async def test_refuses_another_body_before_anyone_signs_in(
        self, setup: TestServer, content_type: str, body: str
    ) -> None:
        sign_in = SignIn()
        response = await setup.server.handle_authorize_request(
            form_post(body, content_type=content_type), sign_in
        )
        assert response.status == 400
        assert body_of(response) == {
            "error": "invalid_request",
            "error_description": "content-type header must be application/x-www-form-urlencoded",
        }
        assert sign_in.calls == []

    async def test_accepts_the_form_content_type_with_a_charset_in_any_case(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_authorize_request(
            form_post(
                "response_type=code&client_id=client-1&state=xyz",
                content_type="Application/X-WWW-Form-Urlencoded; charset=UTF-8",
            ),
            SignIn(),
        )
        assert response.status == 302
        assert params_of(response).has("code")

    async def test_refuses_a_body_past_max_body_bytes_with_413(self) -> None:
        limited = create_test_server(max_body_bytes=64)
        await limited.services.add_test_data()
        sign_in = SignIn()
        response = await limited.server.handle_authorize_request(
            form_post(f"response_type=code&client_id=client-1&state={'x' * 64}"), sign_in
        )
        assert response.status == 413
        assert body_of(response)["error"] == "invalid_request"
        assert sign_in.calls == []


UNSIGNED_OBJECT = "eyJhbGciOiJub25lIn0.eyJzdGF0ZSI6Inh5eiIsIm5vbmNlIjoibiJ9."


class TestRequestObjects:
    @pytest.mark.parametrize(
        ("name", "error", "value"),
        [
            ("request", "request_not_supported", UNSIGNED_OBJECT),
            (
                "request_uri",
                "request_uri_not_supported",
                "https%3A%2F%2Fclient.example%2Frequest.jwt",
            ),
        ],
    )
    async def test_refuses_it_at_the_redirect_uri_before_anyone_signs_in(
        self, setup: TestServer, name: str, error: str, value: str
    ) -> None:
        sign_in = SignIn()
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1&scope=openid"
                f"&state=outer&{name}={value}"
            ),
            sign_in,
        )
        assert response.status == 302
        url = location(response)
        assert f"{url.origin}{url.pathname}" == "https://example.com/callback"
        params = params_of(response)
        assert params.get("error") == error
        assert params.get("state") == "outer"
        assert not params.has("code")
        assert sign_in.calls == []

    async def test_refuses_a_request_object_whose_state_is_only_inside_it(
        self, setup: TestServer
    ) -> None:
        response = await setup.server.handle_authorize_request(
            get_request(
                f"{AUTHORIZE}?response_type=code&client_id=client-1&scope=openid"
                f"&request={UNSIGNED_OBJECT}"
            ),
            SignIn(),
        )
        params = params_of(response)
        assert params.get("error") == "request_not_supported"
        assert not params.has("state")

    async def test_refuses_a_request_object_in_a_form_post(self, setup: TestServer) -> None:
        response = await setup.server.handle_authorize_request(
            form_post(f"response_type=code&client_id=client-1&state=xyz&request={UNSIGNED_OBJECT}"),
            SignIn(),
        )
        assert params_of(response).get("error") == "request_not_supported"

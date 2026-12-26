"""RFC 8707 resource indicators on the authorization code and refresh grants.

Ported from ``typescript/src/server/resource-indicators-code.test.ts``. The
machine (client credentials) cases are in ``test_resource_indicators.py``.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlencode

import pytest
from ada_url import URL, URLSearchParams

from udibo.oauth2 import Client, RefreshToken, Scope, ServerError, Token, User
from udibo.oauth2.http import Request, Response
from udibo.oauth2.pkce import generate_code_verifier, s256_challenge
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizeAuthenticationRequest,
    ConsentDecision,
    DpopOptions,
    JwksTokenReader,
    JwtAccessTokenClaims,
    MemoryDpopReplayStore,
    RefreshTokenGrant,
    SigningKey,
    StaticSigningKeyProvider,
    generate_signing_key,
    jwt_token_generator,
    verify_jwt,
)
from udibo.oauth2.server.services import AccessTokenRequest, ResourcePolicyContext
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import (
    JwksTransport,
    basic_auth_header,
    body_of,
    create_test_services,
    header,
)

ISSUER = "https://auth.example.com"
RESOURCE = "https://mcp.example.com/mcp"
OTHER = "https://mcp.example.com/other"
REDIRECT = "https://client.example.com/callback"
SECRET = "synthetic-secret"
CLIENT = Client(
    id="mcp-client",
    grants=("authorization_code", "refresh_token"),
    redirect_uris=(REDIRECT,),
)
ALICE = User(id="alice", username="alice")

SPELLING_VARIANTS: list[tuple[str, str]] = [
    ("a trailing slash", f"{RESOURCE}/"),
    ("an upper-case host", "https://MCP.example.com/mcp"),
    ("an upper-case scheme", "HTTPS://mcp.example.com/mcp"),
    ("a percent-encoded path", "https://mcp.example.com/%6Dcp"),
    ("an explicit default port", "https://mcp.example.com:443/mcp"),
    ("a different resource", OTHER),
]

MALFORMED: list[tuple[str, list[str]]] = [
    ("empty", [""]),
    ("relative", ["/mcp"]),
    ("fragment", [f"{RESOURCE}#tools"]),
    ("the same value twice", [RESOURCE, RESOURCE]),
    ("two values", [RESOURCE, OTHER]),
]

Accept = Callable[
    [Client, User | None, str | None, Scope | None, ResourcePolicyContext], Awaitable[object]
]


async def default_accept(
    client: Client,
    user: User | None,
    resource: str | None,
    _scope: Scope | None,
    _context: ResourcePolicyContext,
) -> bool:
    return (
        client.id == CLIENT.id
        and user is not None
        and user.id == ALICE.id
        and resource in (None, RESOURCE)
    )


class RecordingPolicy:
    """The resource policy, recording each call."""

    def __init__(self, accept: Accept) -> None:
        self.accept = accept
        self.calls: list[
            tuple[Client, User | None, str | None, Scope | None, ResourcePolicyContext]
        ] = []

    async def accepted_resource(
        self,
        client: Client,
        user: User | None,
        resource: str | None,
        scope: Scope | None,
        context: ResourcePolicyContext,
        /,
    ) -> bool:
        self.calls.append((client, user, resource, scope, context))
        return await self.accept(client, user, resource, scope, context)  # type: ignore[return-value]


class Spy:
    """Delegates to ``target``; an attribute set in ``hooks`` replaces the target's."""

    def __init__(self, target: Any) -> None:
        self.target: Any = target
        self.hooks: dict[str, Any] = {}

    def __getattr__(self, name: str) -> Any:
        hooks: dict[str, Any] = self.__dict__.get("hooks", {})
        if name in hooks:
            return hooks[name]
        return getattr(self.__dict__["target"], name)


class TokenStoreSpy(Spy):
    """Records the tokens a code exchange saves and the rotations a refresh makes."""

    def __init__(self, target: Any) -> None:
        super().__init__(target)
        self.saved: list[Token[Client, User]] = []
        self.rotations: list[tuple[RefreshToken[Client, User], RefreshToken[Client, User]]] = []
        self.revoked_families: list[str] = []
        self.transform_exchanged: Callable[[Token[Client, User]], Token[Client, User]] | None = None
        self.transform_rotated: (
            Callable[[RefreshToken[Client, User]], RefreshToken[Client, User]] | None
        ) = None

    async def exchange_code(
        self, code: str, authorization_code: Any, token: Token[Client, User], /
    ) -> Any:
        self.saved.append(token)
        result = await self.target.exchange_code(code, authorization_code, token)
        if self.transform_exchanged is not None and hasattr(result, "token"):
            return replace(result, token=self.transform_exchanged(result.token))
        return result

    async def rotate(
        self, current: RefreshToken[Client, User], successor: RefreshToken[Client, User], /
    ) -> RefreshToken[Client, User] | None:
        self.rotations.append((current, successor))
        if self.transform_rotated is not None:
            successor = self.transform_rotated(successor)
        rotated: RefreshToken[Client, User] | None = await self.target.rotate(current, successor)
        return rotated

    async def revoke_family(self, family_id: str, /) -> bool:
        self.revoked_families.append(family_id)
        revoked: bool = await self.target.revoke_family(family_id)
        return revoked


class CodeServiceSpy(Spy):
    """Records the codes saved and revoked."""

    def __init__(self, target: Any) -> None:
        super().__init__(target)
        self.saved: list[Any] = []
        self.revoked: list[str] = []

    async def save(self, code: Any, /) -> Any:
        self.saved.append(code)
        if "save" in self.hooks:
            return await self.hooks["save"](code)
        return await self.target.save(code)

    async def revoke(self, code: str, /) -> bool:
        self.revoked.append(code)
        revoked: bool = await self.target.revoke(code)
        return revoked


class RecordingGenerator:
    """Wraps a token generator, recording each access token request."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.requests: list[AccessTokenRequest[Client, User]] = []

    async def generate_access_token(self, request: AccessTokenRequest[Client, User], /) -> Any:
        self.requests.append(request)
        return await self.inner.generate_access_token(request)

    async def generate_refresh_token(self, request: Any, /) -> Any:
        return await self.inner.generate_refresh_token(request)


@dataclass
class SignIn:
    """``authenticate_user``, recording its calls."""

    result: AuthenticatedUser[User] = field(
        default_factory=lambda: AuthenticatedUser(
            user=ALICE, authorized_scope=Scope("openid read write")
        )
    )
    calls: list[AuthorizeAuthenticationRequest[Client]] = field(
        default_factory=list[AuthorizeAuthenticationRequest[Client]]
    )

    async def __call__(
        self, _request: Request, authentication: AuthorizeAuthenticationRequest[Client], /
    ) -> AuthenticatedUser[User]:
        self.calls.append(authentication)
        return self.result


@dataclass
class Consent:
    """``handle_consent``, approving and recording its calls."""

    calls: list[AuthorizeAuthenticationRequest[Client]] = field(
        default_factory=list[AuthorizeAuthenticationRequest[Client]]
    )

    async def __call__(
        self, _client: Any, _scope: Scope | None, _user: Any, authentication: Any, /
    ) -> ConsentDecision:
        self.calls.append(authentication)
        return ConsentDecision(approved=True)


@dataclass
class Fixture:
    server: AuthorizationServer[Client, User]
    code_grant: AuthorizationCodeGrant[Client, User]
    tokens: TokenStoreSpy
    codes: CodeServiceSpy
    policy: RecordingPolicy
    generator: RecordingGenerator
    sign_in: SignIn
    signing_key: SigningKey
    clock: ManualClock
    verifier: str = field(default_factory=generate_code_verifier)

    @property
    def token_store(self) -> Any:
        """The unwrapped store, for reads no hook changes."""
        return self.tokens.target

    async def authorize(
        self,
        resources: Sequence[str],
        extra: Mapping[str, str] | None = None,
        handle_consent: Consent | None = None,
    ) -> Response:
        params = {
            "response_type": "code",
            "client_id": CLIENT.id,
            "redirect_uri": REDIRECT,
            "state": "synthetic-state",
            "scope": "read",
            "code_challenge": s256_challenge(self.verifier),
            "code_challenge_method": "S256",
            **(extra or {}),
        }
        pairs = list(params.items()) + [("resource", resource) for resource in resources]
        request = Request(method="GET", url=f"{ISSUER}/authorize?{urlencode(pairs)}")
        return await self.server.handle_authorize_request(request, self.sign_in, handle_consent)

    async def issue_code(
        self, resources: Sequence[str] = (RESOURCE,), extra: Mapping[str, str] | None = None
    ) -> str:
        response = await self.authorize(resources, extra)
        assert response.status == 302, response.body
        params = query_of(response)
        assert param(params, "error") is None, location_of(response).href
        code = param(params, "code")
        assert code
        return code

    async def token(
        self, fields: Mapping[str, str], resources: Sequence[str] = (), query: str = ""
    ) -> Response:
        pairs = list(fields.items()) + [("resource", resource) for resource in resources]
        headers = {"content-type": "application/x-www-form-urlencoded"}
        headers.update(basic_auth_header(CLIENT.id, SECRET))
        return await self.server.handle_token_request(
            Request(
                method="POST",
                url=f"{ISSUER}/token{query}",
                headers=tuple(headers.items()),
                body=urlencode(pairs).encode(),
            )
        )

    async def exchange(
        self,
        code: str,
        resources: Sequence[str] = (),
        verifier: str | None = None,
        query: str = "",
    ) -> Response:
        return await self.token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT,
                "code_verifier": verifier or self.verifier,
            },
            resources,
            query,
        )

    async def refresh(
        self,
        refresh_token: str,
        resources: Sequence[str] = (),
        extra: Mapping[str, str] | None = None,
        query: str = "",
    ) -> Response:
        return await self.token(
            {"grant_type": "refresh_token", "refresh_token": refresh_token, **(extra or {})},
            resources,
            query,
        )

    async def introspect(self, value: str) -> dict[str, Any]:
        headers = {"content-type": "application/x-www-form-urlencoded"}
        headers.update(basic_auth_header(CLIENT.id, SECRET))
        response = await self.server.handle_introspection_request(
            Request(
                method="POST",
                url=f"{ISSUER}/introspect",
                headers=tuple(headers.items()),
                body=urlencode({"token": value}).encode(),
            )
        )
        result: dict[str, Any] = body_of(response)
        return result


async def fixture(
    *,
    dpop: bool = False,
    code: bool = True,
    refresh: bool | None = None,
    accept: Accept | None = None,
    audience: str | None = None,
    code_grant_type: type[AuthorizationCodeGrant[Client, User]] = AuthorizationCodeGrant,
) -> Fixture:
    test = create_test_services()
    await test.user_service.add(ALICE, "unused")
    await test.client_service.add(CLIENT, SECRET)
    policy = RecordingPolicy(accept or default_accept)
    signing_key = generate_signing_key()
    inner_generator = (
        test.token_generator
        if audience is None
        else jwt_token_generator(
            signing_keys=StaticSigningKeyProvider([signing_key]),
            issuer=ISSUER,
            audience=audience,
            clock=test.clock,
        )
    )
    generator = RecordingGenerator(inner_generator)
    tokens = TokenStoreSpy(test.token_service)
    codes = CodeServiceSpy(test.authorization_code_service)
    services = test.services(
        token_service=tokens, authorization_code_service=codes, token_generator=generator
    )
    code_grant: AuthorizationCodeGrant[Client, User] = code_grant_type(
        resource_indicators=policy if code else None, clock=test.clock
    )
    refresh_grant: RefreshTokenGrant[Client, User] = RefreshTokenGrant(
        resource_indicators=code if refresh is None else refresh, clock=test.clock
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services, issuer=ISSUER)

    def introspection_claims(_token: object) -> dict[str, object]:
        return {"aud": OTHER}

    def user_claims(_user: User, *_rest: object) -> dict[str, object]:
        return {}

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        dpop=DpopOptions(replay_store=MemoryDpopReplayStore(clock=test.clock)) if dpop else None,
        grants=AuthorizationServerGrants(
            authorization_code=code_grant, refresh_token=refresh_grant
        ),
        signing_keys=StaticSigningKeyProvider([signing_key]),
        user_claims=user_claims,
        introspection_claims=introspection_claims,
        clock=test.clock,
    )
    return Fixture(
        server=server,
        code_grant=code_grant,
        tokens=tokens,
        codes=codes,
        policy=policy,
        generator=generator,
        sign_in=SignIn(),
        signing_key=signing_key,
        clock=test.clock,
    )


def location_of(response: Response) -> URL:
    value = header(response, "location")
    assert value is not None
    return URL(value)


def query_of(response: Response) -> URLSearchParams:
    return URLSearchParams(location_of(response).search)


def param(params: URLSearchParams, name: str) -> str | None:
    """The value of ``name``, or ``None`` when absent (ada answers ``""``)."""
    return params.get(name) if params.has(name) else None


async def issue_tokens(f: Fixture, resources: Sequence[str] = (RESOURCE,)) -> dict[str, Any]:
    response = await f.exchange(await f.issue_code(resources))
    body: dict[str, Any] = body_of(response)
    assert response.status == 200, body
    return body


def expect_invalid_target(response: Response) -> None:
    body = body_of(response)
    assert response.status == 400, body
    assert body["error"] == "invalid_target"
    assert "access_token" not in body
    assert "mcp.example.com" not in response.body.decode()


def expect_redirect_error(response: Response, error: str) -> URL:
    assert response.status == 302, response.body
    location = location_of(response)
    assert location.origin + location.pathname == REDIRECT
    params = URLSearchParams(location.search)
    assert param(params, "error") == error
    assert param(params, "code") is None
    assert param(params, "state") == "synthetic-state"
    assert param(params, "iss") == ISSUER
    return location


async def accept_resource(*targets: str | None) -> Accept:
    async def accept(
        _client: Client,
        _user: User | None,
        resource: str | None,
        _scope: Scope | None,
        _context: ResourcePolicyContext,
    ) -> bool:
        return resource in targets

    return accept


def dropping_resource(token: Any) -> Any:
    return replace(token, resource=None) if token is not None else None


class TestWithoutResourceIndicators:
    async def test_ignores_resource_at_authorization_and_exchange(self) -> None:
        f = await fixture(code=False, refresh=False)
        code = await f.issue_code([RESOURCE, f"{OTHER}#fragment"])
        assert f.policy.calls == []
        stored = await f.codes.target.get(code)
        assert stored is not None
        assert stored.resource is None
        response = await f.exchange(code, ["not a uri", OTHER])
        body = body_of(response)
        assert response.status == 200, body
        token = await f.token_store.get_token(body["access_token"])
        assert token is not None
        assert token.resource is None
        assert f.generator.requests[0].resource is None
        assert f.policy.calls == []

    async def test_ignores_resource_on_the_refresh_of_an_unbound_token(self) -> None:
        f = await fixture(code=False, refresh=False)
        issued = await issue_tokens(f, [])
        response = await f.refresh(issued["refresh_token"], [OTHER, OTHER])
        body = body_of(response)
        assert response.status == 200, body
        successor = await f.token_store.get_refresh_token(body["refresh_token"])
        assert successor is not None
        assert successor.resource is None

    async def test_still_refuses_a_resource_bound_refresh_token_without_spending_it(self) -> None:
        f = await fixture(code=True, refresh=False)
        issued = await issue_tokens(f)
        response = await f.refresh(issued["refresh_token"])
        assert body_of(response)["error"] == "invalid_target"
        assert f.tokens.rotations == []
        assert await f.token_store.get_refresh_token(issued["refresh_token"]) is not None

    async def test_refuses_to_bind_a_code_to_a_resource_the_grant_was_not_opted_into(
        self,
    ) -> None:
        f = await fixture(code=False)
        context = await f.server.authorization_context(Request(method="GET", url=ISSUER))
        with pytest.raises(ServerError):
            await f.code_grant.generate_authorization_code(
                context.services, client=CLIENT, user=ALICE, resource=RESOURCE
            )
        assert f.codes.saved == []


class TestAuthorizationRequest:
    async def test_stores_the_accepted_resource_exactly_with_the_code_after_asking_the_policy(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code([RESOURCE])
        stored = await f.codes.target.get(code)
        assert stored is not None
        assert stored.resource == RESOURCE
        assert len(f.policy.calls) == 1
        client, user, resource, scope, context = f.policy.calls[0]
        assert (client, user, resource) == (CLIENT, ALICE, RESOURCE)
        assert str(scope) == "read"
        assert context == ResourcePolicyContext(grant_type="authorization_code")

    async def test_asks_the_policy_about_a_request_without_a_resource_and_stores_none(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code([])
        assert len(f.policy.calls) == 1
        assert f.policy.calls[0][2] is None
        stored = await f.codes.target.get(code)
        assert stored is not None
        assert stored.resource is None

    async def test_lets_the_policy_require_a_resource(self) -> None:
        f = await fixture(accept=await accept_resource(RESOURCE))
        expect_redirect_error(await f.authorize([]), "invalid_target")
        assert f.codes.saved == []

    async def test_asks_the_policy_with_the_consented_scope(self) -> None:
        f = await fixture()
        f.sign_in.result = AuthenticatedUser(user=ALICE, authorized_scope=Scope("read"))
        consent = Consent()

        async def narrow(*args: Any) -> ConsentDecision:
            await consent(*args)
            return ConsentDecision(approved=True, scope=Scope("read"))

        await f.authorize([RESOURCE], {"scope": "read write"}, narrow)  # type: ignore[arg-type]
        assert str(f.policy.calls[0][3]) == "read"

    @pytest.mark.parametrize(("name", "resources"), MALFORMED)
    async def test_redirects_invalid_target_before_signing_in_or_asking_the_policy(
        self, name: str, resources: list[str]
    ) -> None:
        f = await fixture()
        location = expect_redirect_error(await f.authorize(resources), "invalid_target")
        assert "mcp.example.com" not in location.search, name
        assert f.sign_in.calls == []
        assert f.policy.calls == []
        assert f.codes.saved == []

    @pytest.mark.parametrize("answer", [False, None, "true", 1])
    async def test_redirects_invalid_target_unless_the_policy_answers_true(
        self, answer: object
    ) -> None:
        async def accept(*_args: object) -> object:
            return answer

        f = await fixture(accept=accept)
        expect_redirect_error(await f.authorize([OTHER]), "invalid_target")
        assert f.codes.saved == []

    async def test_issues_no_code_when_the_policy_raises(self) -> None:
        async def accept(*_args: object) -> object:
            raise RuntimeError("synthetic policy failure")

        f = await fixture(accept=accept)
        response = await f.authorize([RESOURCE])
        assert "code=" not in (header(response, "location") or "")
        assert f.codes.saved == []

    async def test_answers_without_redirecting_when_the_redirect_uri_is_not_registered(
        self,
    ) -> None:
        f = await fixture()
        response = await f.authorize(
            [f"{RESOURCE}#tools"], {"redirect_uri": "https://attacker.example.com/callback"}
        )
        assert response.status == 400
        assert header(response, "location") is None
        assert body_of(response)["error"] == "unauthorized_client"

    async def test_answers_without_redirecting_when_the_client_is_unknown(self) -> None:
        f = await fixture()
        response = await f.authorize([f"{RESOURCE}#tools"], {"client_id": "unknown-client"})
        assert header(response, "location") is None
        assert body_of(response)["error"] == "invalid_client"

    async def test_refuses_a_code_store_whose_save_result_drops_the_dpop_key(self) -> None:
        f = await fixture(dpop=True)

        async def save(code: Any) -> Any:
            await f.codes.target.save(code)
            return replace(code, dpop_jkt=None)

        f.codes.hooks["save"] = save
        expect_redirect_error(await f.authorize([], {"dpop_jkt": "A" * 43}), "server_error")
        assert len(f.codes.revoked) == 1
        stored = f.codes.saved[0]
        assert await f.codes.target.get(stored.code.expose()) is None

    async def test_refuses_a_code_store_that_loses_the_dpop_key_on_get(self) -> None:
        f = await fixture(dpop=True)
        real_get = f.codes.target.get

        async def get(code: str) -> Any:
            return replace(await real_get(code), dpop_jkt=None)

        f.codes.hooks["get"] = get
        expect_redirect_error(await f.authorize([], {"dpop_jkt": "A" * 43}), "server_error")
        stored = f.codes.saved[0]
        assert await real_get(stored.code.expose()) is None

    async def test_refuses_a_code_store_whose_save_result_drops_the_resource(self) -> None:
        f = await fixture()

        async def save(code: Any) -> Any:
            await f.codes.target.save(code)
            return replace(code, resource=None)

        f.codes.hooks["save"] = save
        expect_redirect_error(await f.authorize([RESOURCE]), "server_error")
        assert len(f.codes.revoked) == 1
        stored = f.codes.saved[0]
        assert await f.codes.target.get(stored.code.expose()) is None

    async def test_refuses_a_code_store_that_loses_the_resource_on_get(self) -> None:
        f = await fixture()
        real_get = f.codes.target.get

        async def get(code: str) -> Any:
            return dropping_resource(await real_get(code))

        f.codes.hooks["get"] = get
        expect_redirect_error(await f.authorize([RESOURCE]), "server_error")
        stored = f.codes.saved[0]
        assert await real_get(stored.code.expose()) is None


class TestCodeExchange:
    @pytest.mark.parametrize("resources", [[], [RESOURCE]], ids=["omits", "repeats"])
    async def test_binds_the_access_and_refresh_tokens_to_the_codes_resource(
        self, resources: list[str]
    ) -> None:
        f = await fixture()
        response = await f.exchange(await f.issue_code(), resources)
        body = body_of(response)
        assert response.status == 200, body
        assert (await f.token_store.get_token(body["access_token"])).resource == RESOURCE
        assert (await f.token_store.get_refresh_token(body["refresh_token"])).resource == RESOURCE
        assert f.generator.requests[0].resource == RESOURCE
        assert len(f.policy.calls) == 1

    @pytest.mark.parametrize(("name", "value"), SPELLING_VARIANTS)
    async def test_refuses_another_spelling_and_consumes_the_code(
        self, name: str, value: str
    ) -> None:
        f = await fixture()
        code = await f.issue_code()
        expect_invalid_target(await f.exchange(code, [value]))
        assert f.generator.requests == [], name
        assert f.tokens.saved == []
        retry = await f.exchange(code, [RESOURCE])
        assert body_of(retry)["error"] == "invalid_grant"
        assert f.tokens.saved == []

    @pytest.mark.parametrize(("name", "resources"), MALFORMED)
    async def test_refuses_a_malformed_resource_and_consumes_the_code(
        self, name: str, resources: list[str]
    ) -> None:
        f = await fixture()
        code = await f.issue_code()
        expect_invalid_target(await f.exchange(code, resources))
        assert f.tokens.saved == [], name
        assert body_of(await f.exchange(code))["error"] == "invalid_grant"

    async def test_issues_unbound_tokens_from_a_code_issued_without_a_resource(self) -> None:
        f = await fixture()
        body = await issue_tokens(f, [])
        assert (await f.token_store.get_token(body["access_token"])).resource is None
        assert (await f.token_store.get_refresh_token(body["refresh_token"])).resource is None
        assert f.generator.requests[0].resource is None

    async def test_refuses_to_add_a_resource_to_a_code_issued_without_one(self) -> None:
        f = await fixture()
        code = await f.issue_code([])
        expect_invalid_target(await f.exchange(code, [RESOURCE]))
        assert f.tokens.saved == []
        assert body_of(await f.exchange(code))["error"] == "invalid_grant"

    async def test_keeps_pkce_ahead_of_the_resource_check(self) -> None:
        f = await fixture()
        code = await f.issue_code()
        response = await f.exchange(code, [RESOURCE], generate_code_verifier())
        assert body_of(response)["error"] == "invalid_grant"
        assert f.tokens.saved == []

    async def test_refuses_a_token_store_that_drops_the_binding_and_revokes_what_it_saved(
        self,
    ) -> None:
        f = await fixture()
        real_get = f.token_store.get_token

        async def get_token(value: str) -> Any:
            return dropping_resource(await real_get(value))

        f.tokens.hooks["get_token"] = get_token
        response = await f.exchange(await f.issue_code())
        assert response.status == 500
        assert "access_token" not in body_of(response)
        saved = f.tokens.saved[0]
        assert await real_get(saved.access_token.expose()) is None

    async def test_refuses_a_token_store_that_drops_the_binding_from_refresh_token_reads(
        self,
    ) -> None:
        f = await fixture()
        real_get = f.token_store.get_refresh_token

        async def get_refresh_token(value: str) -> Any:
            return dropping_resource(await real_get(value))

        f.tokens.hooks["get_refresh_token"] = get_refresh_token
        response = await f.exchange(await f.issue_code())
        assert response.status == 500
        assert "refresh_token" not in body_of(response)

    async def test_refuses_a_token_store_whose_exchange_result_drops_the_binding(self) -> None:
        f = await fixture()
        f.tokens.transform_exchanged = dropping_resource
        response = await f.exchange(await f.issue_code())
        assert response.status == 500
        assert "access_token" not in body_of(response)
        saved = f.tokens.saved[0]
        assert await f.token_store.get_token(saved.access_token.expose()) is None

    @pytest.mark.parametrize("read", ["get_token", "get_refresh_token"])
    async def test_answers_invalid_grant_when_the_read_back_finds_the_saved_token_gone(
        self, read: str
    ) -> None:
        f = await fixture()
        code = await f.issue_code()

        async def gone(_value: str) -> None:
            return None

        f.tokens.hooks[read] = gone
        response = await f.exchange(code)
        body = body_of(response)
        assert response.status == 400, body
        assert body["error"] == "invalid_grant"
        assert "access_token" not in body
        assert "refresh_token" not in body
        saved = f.tokens.saved[0]
        assert isinstance(saved, RefreshToken)
        assert await f.token_store.get_token(saved.access_token.expose()) is None
        assert await f.token_store.get_refresh_token(saved.refresh_token.expose()) is None

    async def test_answers_invalid_grant_when_a_replay_revoked_the_token_before_the_read_back(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code()
        real_get = f.token_store.get_token
        replay: list[asyncio.Task[Response]] = []

        async def get_token(value: str) -> Any:
            if not replay:
                replay.append(asyncio.ensure_future(f.exchange(code, [OTHER])))
            await replay[0]
            return await real_get(value)

        f.tokens.hooks["get_token"] = get_token
        matching = await f.exchange(code, [RESOURCE])
        replayed = await replay[0]
        assert replayed.status == 400
        assert body_of(replayed)["error"] == "invalid_grant"
        body = body_of(matching)
        assert matching.status == 400, body
        assert body["error"] == "invalid_grant"
        assert "access_token" not in body
        assert len(f.tokens.saved) == 1
        saved = f.tokens.saved[0]
        assert saved.resource == RESOURCE
        assert await real_get(saved.access_token.expose()) is None

    async def test_revokes_the_issued_token_when_its_code_is_replayed_after_the_read_back(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code()
        matching = await f.exchange(code, [RESOURCE])
        body = body_of(matching)
        assert matching.status == 200, body
        assert (await f.token_store.get_token(body["access_token"])).resource == RESOURCE
        replayed = await f.exchange(code, [OTHER])
        assert replayed.status == 400
        assert body_of(replayed)["error"] == "invalid_grant"
        assert await f.token_store.get_token(body["access_token"]) is None
        assert len(f.tokens.saved) == 1


class TestOidc:
    async def test_issues_the_id_token_for_the_client_while_the_access_token_targets_the_resource(
        self,
    ) -> None:
        f = await fixture(audience=OTHER)
        code = await f.issue_code([RESOURCE], {"scope": "openid read", "nonce": "synthetic-nonce"})
        body = body_of(await f.exchange(code))
        id_token = verify_jwt(body["id_token"], f.signing_key.public_jwk, clock=f.clock)
        assert id_token is not None
        assert id_token["aud"] == CLIENT.id
        assert id_token["nonce"] == "synthetic-nonce"
        access = verify_jwt(body["access_token"], f.signing_key.public_jwk, clock=f.clock)
        assert access is not None
        assert access["aud"] == RESOURCE


class TestRefresh:
    async def test_keeps_the_binding_on_the_successors_across_rotations(self) -> None:
        f = await fixture()
        current = (await issue_tokens(f))["refresh_token"]
        for resources in ([], [RESOURCE], []):
            response = await f.refresh(current, resources)
            body = body_of(response)
            assert response.status == 200, body
            assert (await f.token_store.get_token(body["access_token"])).resource == RESOURCE
            successor = await f.token_store.get_refresh_token(body["refresh_token"])
            assert successor is not None
            assert successor.resource == RESOURCE
            assert f.generator.requests[-1].resource == RESOURCE
            assert await f.token_store.get_refresh_token(current) is None
            current = body["refresh_token"]
        assert len(f.policy.calls) == 1

    async def test_narrows_scope_without_losing_the_binding(self) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        response = await f.refresh(issued["refresh_token"], [], {"scope": "read"})
        body = body_of(response)
        assert response.status == 200, body
        assert body["scope"] == "read"
        assert (await f.token_store.get_token(body["access_token"])).resource == RESOURCE
        widened = await f.refresh(body["refresh_token"], [], {"scope": "write"})
        assert widened.status == 400

    @pytest.mark.parametrize(
        ("name", "resources"),
        [(name, [value]) for name, value in SPELLING_VARIANTS] + MALFORMED,
    )
    async def test_refuses_a_bound_token_without_rotating_spending_or_revoking_it(
        self, name: str, resources: list[str]
    ) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        f.generator.requests.clear()
        f.tokens.saved.clear()
        expect_invalid_target(await f.refresh(issued["refresh_token"], resources))
        assert f.generator.requests == [], name
        assert f.tokens.rotations == []
        assert f.tokens.saved == []
        assert f.tokens.revoked_families == []
        current = await f.token_store.get_refresh_token(issued["refresh_token"])
        assert current is not None
        assert current.resource == RESOURCE
        assert (await f.token_store.get_token(issued["access_token"])).resource == RESOURCE
        assert (await f.refresh(issued["refresh_token"])).status == 200

    async def test_refuses_to_add_a_binding_to_an_unbound_token_and_leaves_it_usable(
        self,
    ) -> None:
        f = await fixture()
        issued = await issue_tokens(f, [])
        expect_invalid_target(await f.refresh(issued["refresh_token"], [RESOURCE]))
        assert f.tokens.rotations == []
        response = await f.refresh(issued["refresh_token"])
        body = body_of(response)
        assert response.status == 200, body
        assert (await f.token_store.get_refresh_token(body["refresh_token"])).resource is None
        assert f.generator.requests[-1].resource is None

    async def test_refuses_a_successor_whose_store_dropped_the_binding(self) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        f.tokens.transform_rotated = dropping_resource
        response = await f.refresh(issued["refresh_token"])
        assert response.status == 500
        successor = f.tokens.rotations[0][1]
        assert await f.token_store.get_refresh_token(successor.refresh_token.expose()) is None


class TestAudience:
    async def test_puts_the_bound_resource_in_the_jwt_aud_through_refresh(self) -> None:
        f = await fixture(audience=OTHER)
        issued = await issue_tokens(f)
        refreshed = body_of(await f.refresh(issued["refresh_token"]))
        for value in (issued["access_token"], refreshed["access_token"]):
            claims = verify_jwt(value, f.signing_key.public_jwk, clock=f.clock)
            assert claims is not None
            assert claims["aud"] == RESOURCE
        jwks = {"keys": [dict(f.signing_key.public_jwk)]}

        def client_of(claims: JwtAccessTokenClaims) -> Client:
            return Client(id=str(claims.get("client_id")))

        def reader(audience: str) -> JwksTokenReader[Client, User]:
            return JwksTokenReader(
                issuer=ISSUER,
                audience=audience,
                jwks_uri=f"{ISSUER}/jwks",
                get_client=client_of,
                transport=JwksTransport(jwks),
                clock=f.clock,
            )

        assert await reader(RESOURCE).get_token(refreshed["access_token"]) is not None
        assert await reader(OTHER).get_token(refreshed["access_token"]) is None

    async def test_keeps_the_configured_audience_for_an_unbound_code(self) -> None:
        f = await fixture(audience=OTHER)
        issued = await issue_tokens(f, [])
        claims = verify_jwt(issued["access_token"], f.signing_key.public_jwk, clock=f.clock)
        assert claims is not None
        assert claims["aud"] == OTHER

    async def test_introspects_bound_tokens_with_the_resource_as_aud_ahead_of_extensions(
        self,
    ) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        refreshed = body_of(await f.refresh(issued["refresh_token"]))
        for value in (refreshed["access_token"], refreshed["refresh_token"]):
            body = await f.introspect(value)
            assert body["active"] is True
            assert body["aud"] == RESOURCE
        unbound = await issue_tokens(f, [])
        assert (await f.introspect(unbound["access_token"]))["aud"] == OTHER


class TestPolicyContextAndConsent:
    async def test_lets_a_policy_separate_machine_from_user_issuance_by_grant_type(
        self,
    ) -> None:
        async def accept(
            _client: Client,
            _user: User | None,
            resource: str | None,
            _scope: Scope | None,
            context: ResourcePolicyContext,
        ) -> bool:
            return context.grant_type == "authorization_code" and resource == RESOURCE

        f = await fixture(accept=accept)
        await f.issue_code([RESOURCE])

    async def test_passes_the_exact_resource_to_consent_and_to_authenticate_user(self) -> None:
        spelled = "https://mcp.example.com/mcp?tenant=%41"

        async def accept(*_args: object) -> bool:
            return True

        f = await fixture(accept=accept)
        f.sign_in.result = AuthenticatedUser(user=ALICE, authorized_scope=None)
        consent = Consent()
        response = await f.authorize([spelled], {}, consent)
        code = param(query_of(response), "code")
        assert code
        assert len(consent.calls) == 1
        assert consent.calls[0].resource == spelled
        assert f.sign_in.calls[0].resource == spelled
        stored = await f.codes.target.get(code)
        assert stored is not None
        assert stored.resource == spelled

    @pytest.mark.parametrize("code", [False, True])
    async def test_gives_the_consent_handler_no_resource_when_none_applies(
        self, code: bool
    ) -> None:
        f = await fixture(code=code)
        f.sign_in.result = AuthenticatedUser(user=ALICE, authorized_scope=None)
        consent = Consent()
        await f.authorize([] if code else [RESOURCE], {}, consent)
        assert len(consent.calls) == 1
        assert consent.calls[0].resource is None

    async def test_refuses_and_saves_no_code_when_consent_is_approved_but_the_policy_refuses(
        self,
    ) -> None:
        async def accept(*_args: object) -> bool:
            return False

        f = await fixture(accept=accept)
        f.sign_in.result = AuthenticatedUser(user=ALICE, authorized_scope=None)
        consent = Consent()
        expect_redirect_error(await f.authorize([RESOURCE], {}, consent), "invalid_target")
        assert len(consent.calls) == 1
        assert consent.calls[0].resource == RESOURCE
        assert len(f.policy.calls) == 1
        assert f.codes.saved == []

    async def test_still_asks_the_policy_under_prompt_none_with_remembered_consent(self) -> None:
        f = await fixture(accept=await accept_resource(RESOURCE))
        consent = Consent()
        expect_redirect_error(
            await f.authorize([OTHER], {"prompt": "none"}, consent), "invalid_target"
        )
        assert consent.calls == []
        assert len(f.policy.calls) == 1
        assert f.codes.saved == []
        response = await f.authorize([RESOURCE], {"prompt": "none"}, consent)
        assert param(query_of(response), "code")
        assert consent.calls == []

    async def test_refuses_a_code_an_override_returned_without_the_dpop_key(
        self,
    ) -> None:
        class WithoutKey(AuthorizationCodeGrant[Client, User]):
            async def generate_authorization_code(  # type: ignore[override]  # pyright: ignore[reportIncompatibleMethodOverride]
                self, services: Any, /, **options: Any
            ) -> Any:
                options.pop("dpop_jkt", None)
                return await super().generate_authorization_code(services, **options)

        f = await fixture(dpop=True, code_grant_type=WithoutKey)
        expect_redirect_error(await f.authorize([RESOURCE], {"dpop_jkt": "A" * 43}), "server_error")

    async def test_refuses_a_code_an_override_returned_without_the_accepted_resource(
        self,
    ) -> None:
        class WithoutResource(AuthorizationCodeGrant[Client, User]):
            async def generate_authorization_code(  # type: ignore[override]  # pyright: ignore[reportIncompatibleMethodOverride]
                self, services: Any, /, **options: Any
            ) -> Any:
                options["resource"] = None
                return await super().generate_authorization_code(services, **options)

        f = await fixture(code_grant_type=WithoutResource)
        expect_redirect_error(await f.authorize([RESOURCE]), "server_error")


class TestAdditionalBindingCases:
    async def test_refuses_a_token_store_that_invents_a_binding_on_an_unbound_issuance(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code([])
        f.tokens.transform_exchanged = lambda token: replace(token, resource=OTHER)
        response = await f.exchange(code)
        assert response.status == 500
        assert "access_token" not in body_of(response)

    async def test_never_issues_an_unbound_or_mismatched_token_from_concurrent_exchanges(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code()
        matching, mismatching = await asyncio.gather(
            f.exchange(code, [RESOURCE]), f.exchange(code, [OTHER])
        )
        assert mismatching.status == 400
        assert body_of(mismatching)["error"] in ("invalid_target", "invalid_grant")
        body = body_of(matching)
        assert matching.status in (200, 400), body
        if matching.status == 400:
            assert body["error"] == "invalid_grant"
        live = [
            token
            for saved in f.tokens.saved
            if (token := await f.token_store.get_token(saved.access_token.expose())) is not None
        ]
        assert [token.resource for token in live] == [RESOURCE] * len(live)
        assert [saved.resource for saved in f.tokens.saved] == [RESOURCE] * len(f.tokens.saved)
        assert len(f.tokens.saved) <= 1

    async def test_never_issues_a_mismatched_successor_from_concurrent_refreshes(self) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        matching, mismatching = await asyncio.gather(
            f.refresh(issued["refresh_token"]), f.refresh(issued["refresh_token"], [OTHER])
        )
        assert mismatching.status == 400
        assert body_of(mismatching)["error"] in ("invalid_target", "invalid_grant")
        body = body_of(matching)
        assert matching.status in (200, 400), body
        if matching.status == 400:
            assert body["error"] == "invalid_grant"
        live = [
            token
            for _, successor in f.tokens.rotations
            if (token := await f.token_store.get_refresh_token(successor.refresh_token.expose()))
            is not None
        ]
        assert [token.resource for token in live] == [RESOURCE] * len(live)
        assert [successor.resource for _, successor in f.tokens.rotations] == [RESOURCE] * len(
            f.tokens.rotations
        )

    async def test_answers_invalid_grant_when_a_replay_revoked_the_successor_before_the_read_back(
        self,
    ) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        real_get = f.token_store.get_token
        replay: list[asyncio.Task[Response]] = []

        async def get_token(value: str) -> Any:
            if not replay:
                replay.append(asyncio.ensure_future(f.refresh(issued["refresh_token"], [OTHER])))
            await replay[0]
            return await real_get(value)

        f.tokens.hooks["get_token"] = get_token
        matching = await f.refresh(issued["refresh_token"])
        replayed = await replay[0]
        assert replayed.status == 400
        assert body_of(replayed)["error"] == "invalid_grant"
        body = body_of(matching)
        assert matching.status == 400, body
        assert body["error"] == "invalid_grant"
        assert "access_token" not in body
        assert len(f.tokens.rotations) == 1
        successor = f.tokens.rotations[0][1]
        assert successor.resource == RESOURCE
        assert await f.token_store.get_refresh_token(successor.refresh_token.expose()) is None

    @pytest.mark.parametrize("read", ["get_token", "get_refresh_token"])
    async def test_answers_invalid_grant_when_the_read_back_finds_the_successor_gone(
        self, read: str
    ) -> None:
        f = await fixture()
        issued = await issue_tokens(f)
        real_refresh = f.token_store.get_refresh_token

        async def only_the_parent(value: str) -> Any:
            return await real_refresh(value) if value == issued["refresh_token"] else None

        f.tokens.hooks[read] = only_the_parent
        response = await f.refresh(issued["refresh_token"])
        body = body_of(response)
        assert response.status == 400, body
        assert body["error"] == "invalid_grant"
        assert "access_token" not in body
        assert "refresh_token" not in body
        successor = f.tokens.rotations[0][1]
        assert await f.token_store.get_token(successor.access_token.expose()) is None
        assert await real_refresh(successor.refresh_token.expose()) is None

    async def test_keeps_a_bound_code_bound_after_the_code_grants_option_is_turned_off(
        self,
    ) -> None:
        f = await fixture()
        code = await f.issue_code()
        object.__setattr__(f.code_grant, "resource_policy", None)
        response = await f.exchange(code, [OTHER])
        body = body_of(response)
        assert response.status == 200, body
        assert (await f.token_store.get_token(body["access_token"])).resource == RESOURCE
        assert (await f.token_store.get_refresh_token(body["refresh_token"])).resource == RESOURCE

    async def test_ignores_resource_in_the_token_endpoints_query_string(self) -> None:
        f = await fixture()
        code = await f.issue_code([])
        query = "?" + urlencode({"resource": RESOURCE})
        response = await f.exchange(code, [], None, query)
        body = body_of(response)
        assert response.status == 200, body
        assert (await f.token_store.get_token(body["access_token"])).resource is None
        refreshed = await f.refresh(body["refresh_token"], [], None, query)
        successor = body_of(refreshed)
        assert refreshed.status == 200, successor
        assert (await f.token_store.get_refresh_token(successor["refresh_token"])).resource is None

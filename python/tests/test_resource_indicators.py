"""Ported from ``typescript/src/server/resource-indicators.test.ts``.

The Hono runs arrive with the framework adapters.
The TypeScript ``File`` case has no analogue: a Python ``Form`` holds strings.
"""

from __future__ import annotations

import asyncio
import json
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Any

import pytest

from udibo.oauth2 import Client, RefreshToken, Scope, Secret, Token, User
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    ClientCredentialsGrant,
    JwksTokenReader,
    JwtAccessTokenClaims,
    RefreshTokenGrant,
    StaticSigningKeyProvider,
    TokenGenerator,
    generate_signing_key,
    jwt_token_generator,
    opaque_token_generator,
    verify_jwt,
)
from udibo.oauth2.server.services import (
    AccessTokenRequest,
    GrantScope,
    RefreshTokenRequest,
    RejectScope,
    ResourcePolicyContext,
    ScopeDecision,
    TokenTypeHint,
)
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import HttpLimits

from ._server_fixtures import (
    PassThrough,
    basic_auth_header,
    body_of,
    create_test_services,
    form_request,
    header,
    returning,
)

ISSUER = "https://auth.example.com"
RESOURCE = "https://api.example.com/workspaces/one"
OTHER = "https://api.example.com/workspaces/two"
CLIENT = Client(id="inventory-worker", grants=("client_credentials", "refresh_token"))
BOT = User(id="inventory-bot", username="inventory-bot")

Accept = Callable[[Client, User | None, str | None, Scope | None], Awaitable[object]]


async def default_accept(
    client: Client, _user: User | None, resource: str | None, scope: Scope | None
) -> bool:
    return (
        client.id == CLIENT.id
        and resource == RESOURCE
        and scope is not None
        and scope.issuperset(Scope("read"))
    )


def accepting(*targets: str | None) -> Accept:
    async def accept(
        _client: Client, _user: User | None, resource: str | None, _scope: Scope | None
    ) -> bool:
        return resource in targets

    return accept


class RecordingPolicy:
    """A resource policy recording each call."""

    def __init__(self, accept: Accept) -> None:
        self._accept = accept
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
        return await self._accept(client, user, resource, scope)  # type: ignore[return-value]


class RecordingGenerator:
    """The opaque generator, recording each access token request."""

    def __init__(self) -> None:
        self.inner: TokenGenerator[Client, User] = opaque_token_generator()
        self.requests: list[AccessTokenRequest[Client, User]] = []
        self.pause = False

    async def generate_access_token(
        self, request: AccessTokenRequest[Client, User], /
    ) -> str | Secret:
        self.requests.append(request)
        if self.pause:
            await asyncio.sleep(0)
            return secrets.token_urlsafe(16)
        return await self.inner.generate_access_token(request)

    async def generate_refresh_token(
        self, request: RefreshTokenRequest[Client, User], /
    ) -> str | Secret:
        return await self.inner.generate_refresh_token(request)


class ScopePolicy:
    """The test token policy, with an optional fixed scope decision."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.decision: ScopeDecision | None = None

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> ScopeDecision:
        if self.decision is not None:
            return self.decision
        decision: ScopeDecision = await self._inner.accepted_scope(client, user, scope)
        return decision

    async def access_token_expires_at(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> Any:
        return await self._inner.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: Client, user: User, scope: Scope | None, /
    ) -> Any:
        return await self._inner.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: Any, scope: Scope | None, /
    ) -> Any:
        return await self._inner.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


@dataclass
class Fixture:
    server: AuthorizationServer[Client, User]
    token_service: Any
    client_service: Any
    policy: RecordingPolicy
    token_policy: ScopePolicy
    generator: RecordingGenerator
    saved: list[Token[Client, User]] = field(default_factory=list[Token[Client, User]])
    rotations: list[object] = field(default_factory=list[object])
    drop_saved_resource: bool = False
    disabled_client: bool = False

    async def send(
        self, resources: list[str], secret: str = "synthetic-secret", *, multipart: bool = False
    ) -> Response:
        fields = [("grant_type", "client_credentials"), ("scope", "read write")]
        fields += [("resource", resource) for resource in resources]
        headers = basic_auth_header(CLIENT.id, secret)
        if multipart:
            headers["content-type"] = "multipart/form-data; boundary=x"
        return await self.server.handle_token_request(
            form_request(f"{ISSUER}/token", fields, headers)
        )

    async def introspect(self, token: str) -> dict[str, Any]:
        response = await self.server.handle_introspection_request(
            form_request(
                f"{ISSUER}/introspect",
                {"token": token},
                basic_auth_header(CLIENT.id, "synthetic-secret"),
            )
        )
        result: dict[str, Any] = body_of(response)
        return result


async def fixture(
    *, accept: Accept | None = None, policy_off: bool = False, bot: bool = False
) -> Fixture:
    test = create_test_services()
    if bot:
        await test.user_service.add(BOT, "unused")
    await test.client_service.add(CLIENT, "synthetic-secret", BOT.id if bot else None)
    policy = RecordingPolicy(accept or default_accept)
    token_policy = ScopePolicy(test.token_policy)
    generator = RecordingGenerator()
    store = test.token_service
    clients = test.client_service
    holder: list[Fixture] = []

    async def save(token: Token[Client, User], /) -> Token[Client, User]:
        holder[0].saved.append(token)
        result = await store.save(token)
        return replace(result, resource=None) if holder[0].drop_saved_resource else result

    async def rotate(*args: Any) -> Any:
        holder[0].rotations.append(args)
        return await store.rotate(*args)

    async def get_authenticated(client_id: str, secret: str | None, /) -> Client | None:
        if holder[0].disabled_client:
            return None
        return await clients.get_authenticated(client_id, secret)

    services = test.services(
        token_service=PassThrough(store, save=save, rotate=rotate),
        client_service=PassThrough(clients, get_authenticated=get_authenticated),
        token_policy=token_policy,
        token_generator=generator,
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services, issuer=ISSUER)

    def introspection_claims(_token: object) -> dict[str, object]:
        return {"aud": OTHER, "active": False}

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        clock=test.clock,
        grants=AuthorizationServerGrants(
            client_credentials=ClientCredentialsGrant(
                clock=test.clock, resource_indicators=None if policy_off else policy
            ),
            refresh_token=RefreshTokenGrant(clock=test.clock),
        ),
        introspection_claims=introspection_claims,
    )
    result = Fixture(
        server=server,
        token_service=store,
        client_service=clients,
        policy=policy,
        token_policy=token_policy,
        generator=generator,
    )
    holder.append(result)
    return result


REFUSED_TARGETS: list[tuple[str, list[str]]] = [
    ("missing", []),
    ("empty", [""]),
    ("relative", ["/workspaces/one"]),
    ("fragment", [f"{RESOURCE}#private"]),
    ("empty fragment", [f"{RESOURCE}#"]),
    ("leading space", [f" {RESOURCE}"]),
    ("embedded newline", [f"{RESOURCE}\nother"]),
    ("trailing newline", [f"{RESOURCE}\n"]),
    ("trailing Unicode separator", [f"{RESOURCE}\u2028"]),
    ("malformed percent escape", [f"{RESOURCE}/%ZZ"]),
    ("Unicode IRI", [f"{RESOURCE}/é"]),
    ("raw brackets in path", [f"{RESOURCE}/[private]"]),
    ("invalid IPv6", ["https://[invalid]/inventory"]),
    ("tab in IPv6 literal", ["https://[::\t1]/inventory"]),
    ("line feed in IPv6 literal", ["https://[::\n1]/inventory"]),
    ("carriage return in IPv6 literal", ["https://[::\r1]/inventory"]),
    ("unclosed IP literal", ["https://[2001:db8::1/inventory"]),
    ("non-numeric IP literal port", ["https://[2001:db8::1]:https/inventory"]),
    ("trailing IP literal text", ["https://[2001:db8::1]suffix/inventory"]),
    ("malformed userinfo escape", ["https://user%ZZ@api.example.com/inventory"]),
    ("raw userinfo bracket", ["https://user[one]@api.example.com/inventory"]),
    ("malformed host escape", ["https://api%ZZ.example.com:8443/inventory"]),
    ("non-numeric named-host port", ["https://api.example.com:https/inventory"]),
    ("malformed query escape", [f"{RESOURCE}?filter=%ZZ"]),
    ("repeated userinfo separator", ["https://one@two@api.example.com/inventory"]),
    ("wrong tenant", [OTHER]),
    ("same target twice", [RESOURCE, RESOURCE]),
    ("different targets", [RESOURCE, OTHER]),
]

PRESERVED_TARGETS = [
    "https://api.example.com/a%2Fb?version=1&filter=a/b?c",
    "https://[2001:db8::1]:8443/inventory",
    "https://[v1.fe80:inventory]:8443/inventory",
    "https://api.example.com",
    "https://api.example.com?version=1",
    "https://api.example.com:8443/inventory",
    "https://api.example.com:/inventory",
    "https://user:pass@api.example.com/inventory",
    "https://user%40example.com@api.example.com/inventory",
    "https://api.example.com/%C3%A9",
    "urn:example:inventory?version=1",
]


class TestSingleResourceMachineIssuance:
    @pytest.mark.parametrize("bot", [False, True], ids=["user-less", "bot"])
    async def test_persists_the_exact_target_and_forwards_it_to_generation(self, bot: bool) -> None:
        f = await fixture(bot=bot)
        response = await f.send([RESOURCE])
        assert response.status == 200, response.body
        body = body_of(response)
        token = await f.token_service.get_token(body["access_token"])
        assert token.resource == RESOURCE
        assert (token.user.id if token.user else None) == (BOT.id if bot else None)
        assert "refresh_token" not in body
        assert "id_token" not in body
        assert f.generator.requests[0].resource == RESOURCE
        assert len(f.policy.calls) == 1
        client, user, resource, scope, context = f.policy.calls[0]
        assert (client, user, resource) == (CLIENT, BOT if bot else None, RESOURCE)
        assert isinstance(scope, Scope)
        assert context == ResourcePolicyContext(grant_type="client_credentials")

    @pytest.mark.parametrize(
        ("name", "resources"), REFUSED_TARGETS, ids=[name for name, _ in REFUSED_TARGETS]
    )
    async def test_refuses_before_generating_or_saving(
        self, name: str, resources: list[str]
    ) -> None:
        f = await fixture()
        response = await f.send(resources)
        body = body_of(response)
        assert response.status == 400, body
        assert body["error"] == "invalid_target"
        assert "access_token" not in body
        assert f.generator.requests == []
        assert f.saved == []
        if name not in {"missing", "wrong tenant"}:
            assert f.policy.calls == []
        assert header(response, "cache-control") == "no-store"
        assert header(response, "pragma") == "no-cache"
        text = json.dumps(body)
        assert RESOURCE not in text
        assert OTHER not in text

    async def test_keeps_the_http_form_only_boundary(self) -> None:
        f = await fixture()
        response = await f.send([RESOURCE], multipart=True)
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_request"
        assert f.policy.calls == []

    async def test_keeps_unknown_repeated_resource_fields_unchanged_when_the_policy_is_absent(
        self,
    ) -> None:
        f = await fixture(policy_off=True)
        response = await f.send(["first", "second"])
        assert response.status == 200, response.body
        token = await f.token_service.get_token(body_of(response)["access_token"])
        assert token.resource is None
        assert f.policy.calls == []
        assert f.generator.requests[0].resource is None


class TestResourcePolicyAndPersistedAuthority:
    async def test_allows_a_policy_to_admit_no_target_without_inventing_a_binding(self) -> None:
        f = await fixture(accept=accepting(None))
        response = await f.send([])
        assert response.status == 200, response.body
        token = await f.token_service.get_token(body_of(response)["access_token"])
        assert token.resource is None
        assert [(c, u, r) for c, u, r, _, _ in f.policy.calls] == [(CLIENT, None, None)]

    async def test_accepts_a_policy_approved_absolute_urn_without_fetching_it(self) -> None:
        target = "urn:example:inventory"
        f = await fixture(accept=accepting(target))
        response = await f.send([target])
        assert response.status == 200, response.body
        token = await f.token_service.get_token(body_of(response)["access_token"])
        assert token.resource == target

    @pytest.mark.parametrize("target", PRESERVED_TARGETS)
    async def test_preserves_a_policy_approved_uri_exactly(self, target: str) -> None:
        f = await fixture(accept=accepting(target))
        response = await f.send([target])
        assert response.status == 200, response.body
        token = await f.token_service.get_token(body_of(response)["access_token"])
        assert token.resource == target
        assert [(c, u, r) for c, u, r, _, _ in f.policy.calls] == [(CLIENT, None, target)]
        assert f.generator.requests[0].resource == target
        assert f.saved[0].resource == target

    async def test_checks_the_final_narrowed_scope_rather_than_the_requested_scope(self) -> None:
        f = await fixture()
        f.token_policy.decision = GrantScope(Scope("read"))
        response = await f.send([RESOURCE])
        assert response.status == 200, response.body
        assert str(f.policy.calls[0][3]) == "read"
        assert body_of(response)["scope"] == "read"

    async def test_authenticates_the_client_before_invoking_target_policy(self) -> None:
        f = await fixture()
        assert (await f.send([RESOURCE], "wrong-secret")).status == 401
        assert f.policy.calls == []
        assert f.generator.requests == []

    async def test_refuses_a_target_when_the_authenticated_client_is_no_longer_enabled(
        self,
    ) -> None:
        f = await fixture()
        f.disabled_client = True
        assert (await f.send([RESOURCE])).status == 401
        assert f.policy.calls == []
        assert f.saved == []

    async def test_does_not_generate_a_token_when_scope_acceptance_fails(self) -> None:
        f = await fixture()
        f.token_policy.decision = RejectScope()
        response = await f.send([RESOURCE])
        assert body_of(response)["error"] == "invalid_scope"
        assert f.policy.calls == []
        assert f.generator.requests == []

    async def test_requires_true_policy_acceptance_and_fails_closed_when_the_policy_raises(
        self,
    ) -> None:
        async def answers_none(*_args: object) -> object:
            return None

        async def answers_truthy(*_args: object) -> object:
            return 1

        async def raises(*_args: object) -> object:
            raise RuntimeError("synthetic policy failure")

        for accept in (answers_none, answers_truthy, raises):
            f = await fixture(accept=accept)
            response = await f.send([RESOURCE])
            assert response.status >= 400
            assert f.generator.requests == []
            assert f.saved == []

    async def test_refuses_a_store_that_drops_the_binding_from_its_saved_result(self) -> None:
        f = await fixture()
        f.drop_saved_resource = True
        response = await f.send([RESOURCE])
        assert response.status == 500
        assert "access_token" not in body_of(response)

    async def test_keeps_concurrent_targets_separate_through_generation_and_storage(self) -> None:
        f = await fixture(accept=accepting(RESOURCE, OTHER))
        f.generator.pause = True
        responses = await asyncio.gather(f.send([RESOURCE]), f.send([OTHER]))
        for response, target in zip(responses, (RESOURCE, OTHER), strict=True):
            assert response.status == 200, response.body
            token = await f.token_service.get_token(body_of(response)["access_token"])
            assert token.resource == target
        assert sorted(str(request.resource) for request in f.generator.requests) == sorted(
            [RESOURCE, OTHER]
        )

    async def test_emits_authoritative_target_aud_for_opaque_introspection_ahead_of_extensions(
        self,
    ) -> None:
        f = await fixture()
        issued = body_of(await f.send([RESOURCE]))
        body = await f.introspect(issued["access_token"])
        assert body["active"] is True
        assert body["aud"] == RESOURCE
        assert body["iss"] == ISSUER

    async def test_refuses_resource_bound_refresh_before_generating_rotating_or_spending_the_parent(
        self,
    ) -> None:
        f = await fixture(bot=True)
        parent: RefreshToken[Client, User] = RefreshToken(
            access_token=Secret("parent-access"),
            refresh_token=Secret("parent-refresh"),
            client=CLIENT,
            user=BOT,
            scope=Scope("read"),
            resource=RESOURCE,
        )
        await f.token_service.save_refresh_token(parent)
        stored = await f.token_service.get_refresh_token("parent-refresh")
        assert stored is not None
        assert stored.resource == RESOURCE
        response = await f.server.handle_token_request(
            form_request(
                f"{ISSUER}/token",
                {"grant_type": "refresh_token", "refresh_token": "parent-refresh"},
                basic_auth_header(CLIENT.id, "synthetic-secret"),
            )
        )
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_target"
        assert f.generator.requests == []
        assert f.rotations == []
        assert f.saved == []
        assert await f.token_service.get_refresh_token("parent-refresh") is not None


class _JwksTransport:
    def __init__(self, jwks: object) -> None:
        self.jwks = jwks

    async def send(self, _request: Request, _limits: HttpLimits, /) -> Response:
        return Response(
            status=200,
            headers=(("content-type", "application/json"),),
            body=json.dumps(self.jwks).encode(),
        )


class TestResourceBoundJwtAudience:
    async def test_keeps_signed_issuance_stored_metadata_and_introspection_on_one_target(
        self,
    ) -> None:
        key = generate_signing_key()
        f = await fixture()
        f.generator.inner = jwt_token_generator(
            signing_keys=StaticSigningKeyProvider([key]), issuer=ISSUER, audience=OTHER
        )
        issued = body_of(await f.send([RESOURCE]))
        stored = await f.token_service.get_token(issued["access_token"])
        assert stored is not None
        assert stored.resource == RESOURCE
        claims = verify_jwt(issued["access_token"], key.public_jwk, clock=ManualClock())
        assert claims is not None
        assert claims["aud"] == stored.resource
        assert (await f.introspect(issued["access_token"]))["aud"] == claims["aud"]
        await f.token_service.revoke(issued["access_token"], TokenTypeHint.ACCESS_TOKEN)
        assert await f.introspect(issued["access_token"]) == {"active": False}

    async def test_overrides_the_configured_audience_with_the_accepted_target(self) -> None:
        key = generate_signing_key()
        provider = StaticSigningKeyProvider([key])
        generator = jwt_token_generator(
            signing_keys=provider,
            issuer=ISSUER,
            audience=OTHER,
            user_claims=returning({"aud": OTHER, "iss": "https://wrong.example.com"}),
        )
        now = ManualClock().now()
        jwt = str(
            await generator.generate_access_token(
                AccessTokenRequest(
                    client=CLIENT,
                    scope=Scope("read"),
                    expires_at=now + timedelta(minutes=1),
                    resource=RESOURCE,
                )
            )
        )
        claims = verify_jwt(jwt, key.public_jwk, clock=ManualClock())
        assert claims is not None
        assert claims["aud"] == RESOURCE
        assert "exp" in claims
        jwks = await provider.get_public_jwks()

        def client_of(found: JwtAccessTokenClaims) -> Client:
            return Client(id=str(found.get("client_id")))

        def reader(issuer: str, audience: str) -> JwksTokenReader[Client, User]:
            return JwksTokenReader(
                issuer=issuer,
                audience=audience,
                jwks_uri=f"{ISSUER}/jwks",
                get_client=client_of,
                transport=_JwksTransport(jwks),
                clock=ManualClock(),
            )

        found = await reader(ISSUER, RESOURCE).get_token(jwt)
        assert found is not None
        assert found.claims is not None
        assert found.claims.get("aud") == RESOURCE
        assert await reader(ISSUER, OTHER).get_token(jwt) is None
        assert await reader("https://wrong.example.com", RESOURCE).get_token(jwt) is None
        legacy = str(
            await generator.generate_access_token(
                AccessTokenRequest(client=CLIENT, scope=Scope("read"))
            )
        )
        legacy_claims = verify_jwt(legacy, key.public_jwk, clock=ManualClock())
        assert legacy_claims is not None
        assert legacy_claims["aud"] == OTHER
        user_token = str(
            await generator.generate_access_token(
                AccessTokenRequest(client=CLIENT, user=BOT, scope=Scope("read"), resource=RESOURCE)
            )
        )
        user_claims = verify_jwt(user_token, key.public_jwk, clock=ManualClock())
        assert user_claims is not None
        assert user_claims["aud"] == RESOURCE

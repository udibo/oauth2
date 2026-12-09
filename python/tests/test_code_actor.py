"""Ported from ``typescript/src/server/code-actor.test.ts``."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from typing import Any, cast
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from udibo.oauth2 import Client, Scope, Secret, User, pkce
from udibo.oauth2.http import Request, Response
from udibo.oauth2.models import ActorClaim, AuthorizationCode, Token
from udibo.oauth2.server import (
    AuthenticatedUser,
    AuthorizationCodeGrant,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizeAuthenticationRequest,
    ConsentDecision,
    RefreshTokenGrant,
    StaticSigningKeyProvider,
    generate_signing_key,
    opaque_token_generator,
    verify_jwt,
)
from udibo.oauth2.server.services import AccessTokenRequest, RefreshTokenRequest
from udibo.oauth2.testing import ManualClock

from ._server_fixtures import (
    PassThrough,
    basic_auth_header,
    body_of,
    create_test_services,
    form_request,
    get_request,
    header,
    returning,
)

ISSUER = "https://auth.example.com"
REDIRECT = "https://client.example.com/callback"
SECRET = "synthetic-secret"
CLIENT = Client(id="app", grants=("authorization_code", "refresh_token"), redirect_uris=(REDIRECT,))
ALICE = User(id="alice", username="alice")
SUPPORT = ActorClaim(sub="support-7", client_id="support-console")
KEY = generate_signing_key()
CHAINED = ActorClaim(
    sub="support-7",
    client_id="support-console",
    act=ActorClaim(sub="agent", client_id="agent-app"),
)


@dataclass(frozen=True, slots=True, kw_only=True)
class RoleActor(ActorClaim):
    """An actor claim carrying a member the server must not keep."""

    role: str


class RecordingGenerator:
    """The opaque generator, recording each access token request."""

    def __init__(self) -> None:
        self._inner = opaque_token_generator()
        self.requests: list[AccessTokenRequest[Client, User]] = []

    async def generate_access_token(
        self, request: AccessTokenRequest[Client, User], /
    ) -> str | Secret:
        self.requests.append(request)
        return await self._inner.generate_access_token(request)

    async def generate_refresh_token(
        self, request: RefreshTokenRequest[Client, User], /
    ) -> str | Secret:
        return await self._inner.generate_refresh_token(request)


@dataclass
class Fixture:
    server: AuthorizationServer[Client, User]
    generator: RecordingGenerator
    token_service: Any
    writes: list[str]
    verifier: str
    actor: object
    scope: str
    authorized_scope: str
    consent: Callable[[AuthorizeAuthenticationRequest[Any]], None] | None

    async def authorize(self) -> Response:
        query = urlencode(
            {
                "response_type": "code",
                "client_id": CLIENT.id,
                "redirect_uri": REDIRECT,
                "state": "synthetic-state",
                "scope": self.scope,
                "code_challenge": pkce.s256_challenge(self.verifier),
                "code_challenge_method": "S256",
            }
        )

        async def authenticate(
            _request: Request, _authentication: AuthorizeAuthenticationRequest[Any]
        ) -> AuthenticatedUser[User]:
            return AuthenticatedUser(
                user=ALICE,
                authorized_scope=Scope(self.authorized_scope),
                actor=cast("ActorClaim | None", self.actor),
            )

        async def consent(
            _client: object,
            _scope: object,
            _user: object,
            authentication: AuthorizeAuthenticationRequest[Any],
        ) -> ConsentDecision:
            if self.consent is not None:
                self.consent(authentication)
            return ConsentDecision(approved=True)

        return await self.server.handle_authorize_request(
            get_request(f"{ISSUER}/authorize?{query}"), authenticate, consent
        )

    async def exchange(self, code: str) -> Response:
        return await self.server.handle_token_request(
            form_request(
                f"{ISSUER}/token",
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": REDIRECT,
                    "code_verifier": self.verifier,
                },
                basic_auth_header(CLIENT.id, SECRET),
            )
        )

    async def userinfo(self, token: str) -> dict[str, Any]:
        response = await self.server.handle_userinfo_request(
            get_request(f"{ISSUER}/userinfo", {"authorization": f"Bearer {token}"})
        )
        assert response.status == 200
        return cast("dict[str, Any]", body_of(response))

    async def introspect(self, token: str) -> dict[str, Any]:
        response = await self.server.handle_introspection_request(
            form_request(
                f"{ISSUER}/introspect", {"token": token}, basic_auth_header(CLIENT.id, SECRET)
            )
        )
        return cast("dict[str, Any]", body_of(response))


def _recording(target: object, label: str, writes: list[str]) -> PassThrough:
    overrides: dict[str, object] = {}
    for method in ("save", "save_refresh_token", "revoke", "exchange_code"):
        found: object = getattr(target, method, None)
        if not callable(found):
            continue
        original = cast("Callable[..., Awaitable[Any]]", found)

        def wrap(
            original: Callable[..., Awaitable[Any]] = original, name: str = f"{label}.{method}"
        ) -> Callable[..., Awaitable[Any]]:
            async def recorded(*args: Any, **kwargs: Any) -> Any:
                writes.append(name)
                return await original(*args, **kwargs)

            return recorded

        overrides[method] = wrap()
    return PassThrough(target, **overrides)


async def fixture(
    actor: object,
    *,
    drop_actor: str | None = None,
    scope: str = "read",
    authorized_scope: str = "read",
    consent: Callable[[AuthorizeAuthenticationRequest[Any]], None] | None = None,
    user_claims: dict[str, object] | None = None,
) -> Fixture:
    test = create_test_services()
    await test.user_service.add(ALICE, "unused")
    await test.client_service.add(CLIENT, SECRET)
    codes: Any = test.authorization_code_service
    tokens: Any = test.token_service
    raw_tokens = tokens
    if drop_actor == "code":
        inner_codes = codes

        async def get(code: str, /) -> AuthorizationCode[Client, User] | None:
            found = await inner_codes.get(code)
            return None if found is None else replace(found, actor=None)

        codes = PassThrough(codes, get=get)
    if drop_actor == "token":
        inner_tokens = tokens

        async def get_token(access_token: str, /) -> Token[Client, User] | None:
            found = await inner_tokens.get_token(access_token)
            return None if found is None else replace(found, actor=None)

        tokens = PassThrough(tokens, get_token=get_token)
    writes: list[str] = []
    codes = _recording(codes, "codes", writes)
    tokens = _recording(tokens, "tokens", writes)
    generator = RecordingGenerator()
    services = test.services(
        authorization_code_service=codes, token_service=tokens, token_generator=generator
    )

    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=services, issuer=ISSUER)

    server: AuthorizationServer[Client, User] = AuthorizationServer(
        resolve=resolve,
        clock=test.clock,
        grants=AuthorizationServerGrants(
            authorization_code=AuthorizationCodeGrant(clock=test.clock),
            refresh_token=RefreshTokenGrant(clock=test.clock),
        ),
        signing_keys=StaticSigningKeyProvider([KEY]),
        user_claims=returning({"name": "Alice", **(user_claims or {})}),
    )
    return Fixture(
        server=server,
        generator=generator,
        token_service=raw_tokens,
        writes=writes,
        verifier=pkce.generate_code_verifier(),
        actor=actor,
        scope=scope,
        authorized_scope=authorized_scope,
        consent=consent,
    )


def location_params(response: Response) -> dict[str, list[str]]:
    assert response.status == 302
    location = header(response, "location")
    assert location is not None
    return parse_qs(urlsplit(location).query)


def code_of(response: Response) -> str:
    params = location_params(response)
    assert "code" in params, params
    return params["code"][0]


def actor_json(actor: ActorClaim) -> dict[str, Any]:
    claim: dict[str, Any] = {"sub": actor.sub, "client_id": actor.client_id}
    if actor.act is not None:
        claim["act"] = actor_json(actor.act)
    return claim


class TestActorReturnedByAuthenticateUser:
    async def test_names_the_actor_in_the_access_token_and_issues_no_refresh_token(self) -> None:
        setup = await fixture(CHAINED)
        response = await setup.exchange(code_of(await setup.authorize()))
        assert response.status == 200
        body = body_of(response)
        assert "refresh_token" not in body
        assert [r.extensions.actor if r.extensions else None for r in setup.generator.requests] == [
            CHAINED
        ]
        stored = await setup.token_service.get_token(body["access_token"])
        assert stored is not None
        assert stored.actor == CHAINED
        introspected = await setup.introspect(body["access_token"])
        assert introspected["active"] is True
        assert introspected["sub"] == ALICE.id
        assert introspected["act"] == actor_json(CHAINED)

    async def test_keeps_the_refresh_token_for_a_code_without_an_actor(self) -> None:
        setup = await fixture(None)
        body = body_of(await setup.exchange(code_of(await setup.authorize())))
        assert isinstance(body["refresh_token"], str)

    async def test_refuses_a_malformed_actor_before_issuing_a_code(self) -> None:
        for actor in (
            {"sub": "support-7"},
            {"sub": "support-7", "client_id": "support-console"},
            ActorClaim(sub="", client_id="support-console"),
            ActorClaim(sub="support-7", client_id=""),
            ActorClaim(
                sub="support-7", client_id="support-console", act=ActorClaim(sub="x", client_id="")
            ),
        ):
            setup = await fixture(actor)
            params = location_params(await setup.authorize())
            assert params["error"] == ["server_error"], actor
            assert "code" not in params

    async def test_keeps_only_sub_client_id_and_act_from_the_actor(self) -> None:
        setup = await fixture(
            RoleActor(sub=SUPPORT.sub, client_id=SUPPORT.client_id, role="support")
        )
        body = body_of(await setup.exchange(code_of(await setup.authorize())))
        stored = await setup.token_service.get_token(body["access_token"])
        assert stored is not None
        assert type(stored.actor) is ActorClaim
        assert stored.actor == SUPPORT

    async def test_refuses_to_issue_a_code_whose_store_dropped_the_actor(self) -> None:
        setup = await fixture(SUPPORT, drop_actor="code")
        params = location_params(await setup.authorize())
        assert params["error"] == ["server_error"]
        assert "code" not in params

    async def test_revokes_and_refuses_a_token_whose_store_dropped_the_actor(self) -> None:
        setup = await fixture(SUPPORT, drop_actor="token")
        response = await setup.exchange(code_of(await setup.authorize()))
        assert response.status == 500
        assert body_of(response)["error"] == "server_error"

    async def test_drops_offline_access_from_the_code_and_issues_no_refresh_token(self) -> None:
        setup = await fixture(
            SUPPORT, scope="read offline_access", authorized_scope="read offline_access"
        )
        body = body_of(await setup.exchange(code_of(await setup.authorize())))
        assert "refresh_token" not in body
        assert body["scope"] == "read"
        assert (await setup.introspect(body["access_token"]))["scope"] == "read"

    async def test_tells_the_consent_handler_about_the_actor(self) -> None:
        seen: list[AuthorizeAuthenticationRequest[Any]] = []
        for actor in (SUPPORT, None):
            setup = await fixture(actor, scope="read write", consent=seen.append)
            code_of(await setup.authorize())
        assert seen[0].actor == SUPPORT
        assert seen[1].actor is None

    async def test_writes_only_the_authorization_code_at_the_authorization_endpoint(self) -> None:
        setup = await fixture(SUPPORT, scope="read write")
        code_of(await setup.authorize())
        assert setup.writes == ["codes.save"]

    async def test_refuses_a_malformed_actor_before_the_consent_handler_runs(self) -> None:
        seen: list[AuthorizeAuthenticationRequest[Any]] = []
        setup = await fixture({"sub": "support-7"}, scope="read write", consent=seen.append)
        params = location_params(await setup.authorize())
        assert params["error"] == ["server_error"]
        assert seen == []


class TestActorInIdTokenAndUserInfo:
    async def test_names_the_actor_in_the_id_token_and_at_userinfo(self) -> None:
        setup = await fixture(CHAINED, scope="openid read", authorized_scope="openid read")
        body = body_of(await setup.exchange(code_of(await setup.authorize())))
        id_token = verify_jwt(body["id_token"], KEY.public_jwk, clock=ManualClock())
        assert id_token is not None
        assert id_token["sub"] == ALICE.id
        assert id_token["act"] == actor_json(CHAINED)
        assert await setup.userinfo(body["access_token"]) == {
            "name": "Alice",
            "sub": ALICE.id,
            "act": actor_json(CHAINED),
        }

    @pytest.mark.parametrize("actor", [None, SUPPORT])
    async def test_never_lets_user_claims_set_act(self, actor: ActorClaim | None) -> None:
        setup = await fixture(
            actor,
            scope="openid read",
            authorized_scope="openid read",
            user_claims={"act": {"sub": "forged", "client_id": "forged"}},
        )
        body = body_of(await setup.exchange(code_of(await setup.authorize())))
        id_token = verify_jwt(body["id_token"], KEY.public_jwk, clock=ManualClock())
        assert id_token is not None
        expected = None if actor is None else actor_json(actor)
        assert id_token.get("act") == expected
        assert (await setup.userinfo(body["access_token"])).get("act") == expected

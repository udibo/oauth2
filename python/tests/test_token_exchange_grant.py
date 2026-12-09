"""Ported from ``typescript/src/server/grants/token-exchange.test.ts``.

The signed subject token tests sign with the JOSE helpers directly.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any, cast

import pytest

from udibo.oauth2 import ActorClaim, Client, RefreshToken, Scope, Secret, Token, User
from udibo.oauth2._crypto.jose import SigningKey, generate_signing_key, sign_jwt
from udibo.oauth2.crypto import sha256_hash
from udibo.oauth2.errors import (
    InvalidClientError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    InvalidTargetError,
    ServerError,
)
from udibo.oauth2.http import Request
from udibo.oauth2.secret import SECRET_PLACEHOLDER
from udibo.oauth2.server import (
    ACCESS_TOKEN_TYPE,
    TOKEN_EXCHANGE_GRANT_TYPE,
    AccessTokenExtensions,
    AuthorizationServer,
    AuthorizationServerContext,
    AuthorizationServerGrants,
    AuthorizationServerServices,
    ResourceServer,
    ResourceServerContext,
    ResourceServerServices,
    StaticSigningKeyProvider,
    TokenExchangeContext,
    TokenExchangeEvent,
    TokenExchangeGrant,
    TokenRequest,
    TokenTypeHint,
    default_token_policy,
    jwt_token_generator,
    opaque_token_generator,
    verify_jwt,
)
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.services import (
    AccessTokenRequest,
    GrantScope,
    ResourcePolicyContext,
    ScopeDecision,
)
from udibo.oauth2.testing import MemoryClientService, MemoryTokenStore, MemoryUserService

from ._server_fixtures import (
    basic_auth_header,
    body_of,
    exchange_token,
    form_request,
    returning,
    token_request,
)

USER = User(id="user-1", username="ada")
SUPPORT = User(id="support-1", username="grace")
APP = Client(id="app")
AGENT = Client(id="agent", grants=(TOKEN_EXCHANGE_GRANT_TYPE,))
OTHER = Client(id="other")
API = "https://api.example.com/"


class HookedTokenStore(MemoryTokenStore[Client, User]):
    """A memory store with claims per token and hooks on reads, saves and revokes."""

    def __init__(self, **options: Any) -> None:
        super().__init__(**options)
        self.claims_by_token: dict[str, Mapping[str, object]] = {}
        self.on_get: (
            Callable[[str, Token[Client, User] | None], Token[Client, User] | None] | None
        ) = None
        self.on_save: (
            Callable[[Token[Client, User], Token[Client, User]], Token[Client, User]] | None
        ) = None
        self.get_calls: list[str] = []
        self.revoked: list[str] = []
        self.revoke_error: Exception | None = None

    async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
        self.get_calls.append(access_token)
        token = await super().get_token(access_token)
        claims = self.claims_by_token.get(access_token)
        if token is not None and claims is not None:
            token = replace(token, claims=claims)
        return token if self.on_get is None else self.on_get(access_token, token)

    async def save(self, token: Token[Client, User], /) -> Token[Client, User]:
        saved = await super().save(token)
        return saved if self.on_save is None else self.on_save(token, saved)

    async def revoke(self, value: str, token_type: TokenTypeHint, /) -> bool:
        self.revoked.append(value)
        if self.revoke_error is not None:
            raise self.revoke_error
        return await super().revoke(value, token_type)


class Policy:
    """The default policy, with an optional scope answer."""

    def __init__(self, decide: Callable[[], ScopeDecision] | None = None) -> None:
        self._default = default_token_policy()
        self._decide = decide

    async def accepted_scope(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> ScopeDecision:
        if self._decide is not None:
            return self._decide()
        return await self._default.accepted_scope(client, user, scope)

    async def access_token_expires_at(
        self, client: Client, user: User | None, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.access_token_expires_at(client, user, scope)

    async def refresh_token_expires_at(
        self, client: Client, user: User, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_expires_at(client, user, scope)

    async def refresh_token_family_expires_at(
        self, client: Client, user: User | None, family_created_at: datetime, scope: Scope | None, /
    ) -> datetime | None:
        return await self._default.refresh_token_family_expires_at(
            client, user, family_created_at, scope
        )


class ResourcePolicyOf:
    """A resource policy answering with ``accept``."""

    def __init__(self, accept: Callable[[str | None, ResourcePolicyContext], object]) -> None:
        self._accept = accept

    async def accepted_resource(
        self,
        client: Client,
        user: User | None,
        resource: str | None,
        scope: Scope | None,
        context: ResourcePolicyContext,
        /,
    ) -> bool:
        return cast(bool, self._accept(resource, context))


@dataclass
class Setup:
    grant: TokenExchangeGrant[Client, User]
    client_service: MemoryClientService[Client, User]
    token_service: HookedTokenStore
    services: AuthorizationServerServices[Client, User]

    async def issue(
        self,
        client: Client,
        user: User | None = None,
        *,
        claims: Mapping[str, object] | None = None,
        **fields: Any,
    ) -> str:
        access_token = str(uuid.uuid4())
        if claims is not None:
            self.token_service.claims_by_token[access_token] = claims
        fields.setdefault(
            "access_token_expires_at", datetime.now().astimezone() + timedelta(hours=1)
        )
        await MemoryTokenStore.save(
            self.token_service,
            Token(access_token=Secret(access_token), client=client, user=user, **fields),
        )
        return access_token

    async def exchange(
        self, fields: Mapping[str, str], client: Client = AGENT
    ) -> Token[Client, User]:
        request = token_request(
            {
                "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                **fields,
            }
        )
        return cast(
            Token[Client, User], await exchange_token(self.grant, self.services, request, client)
        )

    async def exchange_pairs(self, pairs: Sequence[tuple[str, str]]) -> object:
        request = token_request(list(pairs))
        return await exchange_token(self.grant, self.services, request, AGENT)


async def create_setup(
    *,
    accepted_scope: Callable[[], ScopeDecision] | None = None,
    accepted_resource: Callable[[str | None, ResourcePolicyContext], object] | None = None,
    token_generator: Any = None,
    **options: Any,
) -> Setup:
    users: MemoryUserService[User] = MemoryUserService()
    clients: MemoryClientService[Client, User] = MemoryClientService(user_service=users)
    tokens = HookedTokenStore(client_service=clients, user_service=users)
    await users.add(USER, "password")
    await users.add(SUPPORT, "password")
    await clients.add(APP, "app-secret")
    await clients.add(AGENT, "agent-secret")
    await clients.add(OTHER, "other-secret")
    services: AuthorizationServerServices[Client, User] = AuthorizationServerServices(
        client_service=clients,
        token_service=tokens,
        token_policy=Policy(accepted_scope),
        token_generator=token_generator or opaque_token_generator(),
    )
    if accepted_resource is not None:
        options["resource_indicators"] = ResourcePolicyOf(accepted_resource)
    grant: TokenExchangeGrant[Client, User] = TokenExchangeGrant(**options)
    return Setup(grant, clients, tokens, services)


def actor(sub: str, act: ActorClaim | None = None) -> ActorClaim:
    return ActorClaim(sub=sub, client_id=sub, act=act)


def always(_context: TokenExchangeContext[Client, User]) -> bool:
    return True


def never(_context: TokenExchangeContext[Client, User]) -> bool:
    return False


def not_a_bool(_context: TokenExchangeContext[Client, User]) -> bool:
    return cast(bool, None)


def admit(_client: Client) -> bool:
    return True


def forged_act(_token: Token[Client, User]) -> dict[str, object]:
    return {"act": {"sub": "forged", "client_id": "x"}}


class TestGrant:
    async def test_handles_rfc_8693_and_never_issues_a_refresh_or_id_token(self) -> None:
        setup = await create_setup()
        assert setup.grant.grant_type == "urn:ietf:params:oauth:grant-type:token-exchange"
        assert setup.grant.allow_refresh_token is False
        assert setup.grant.issues_id_token is False
        assert setup.grant.issued_token_type == "urn:ietf:params:oauth:token-type:access_token"
        assert setup.grant.max_actor_depth == 4

    @pytest.mark.parametrize("depth", [0, 9, 1.5])
    def test_refuses_max_actor_depth(self, depth: float) -> None:
        with pytest.raises(ValueError, match="max_actor_depth"):
            TokenExchangeGrant(max_actor_depth=cast(int, depth))

    def test_takes_no_subject_of_option(self) -> None:
        options: dict[str, Any] = {"subject_of": str}
        with pytest.raises(TypeError, match="subject_of"):
            TokenExchangeGrant(**options)


class TestDelegation:
    async def test_names_the_authenticated_client_as_the_actor(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, scope=Scope("read write"))
        token = await setup.exchange({"subject_token": subject_token})
        assert token.client.id == "agent"
        assert token.user is not None
        assert token.user.id == "user-1"
        assert token.actor == actor("agent")
        assert str(token.scope) == "read write"
        assert token.exchanged_from == sha256_hash(subject_token)
        assert not isinstance(token, RefreshToken)
        stored = await setup.token_service.get_token(token.access_token.expose())
        assert stored is not None
        assert stored.actor == actor("agent")

    async def test_names_the_actor_tokens_subject(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        actor_token = await setup.issue(AGENT, SUPPORT)
        token = await setup.exchange(
            {
                "subject_token": subject_token,
                "actor_token": actor_token,
                "actor_token_type": ACCESS_TOKEN_TYPE,
            }
        )
        assert token.actor == ActorClaim(sub="support-1", client_id="agent")

    async def test_refuses_an_actor_token_issued_by_token_exchange(self) -> None:
        setup = await create_setup()
        victim = await setup.issue(APP, USER, claims={"may_act": {"sub": "support-1"}})
        seen = await setup.issue(APP, SUPPORT)
        laundered = await setup.exchange({"subject_token": seen})
        with pytest.raises(InvalidGrantError, match="actor_token was issued by token exchange"):
            await setup.exchange(
                {
                    "subject_token": victim,
                    "actor_token": laundered.access_token.expose(),
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )

    async def test_refuses_an_actor_token_with_an_act_claim(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        actor_token = await setup.issue(AGENT, SUPPORT, actor=actor("someone"))
        with pytest.raises(InvalidGrantError, match="actor_token was issued by token exchange"):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": actor_token,
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )

    async def test_refuses_an_impersonated_result_as_an_actor_token(self) -> None:
        setup = await create_setup(impersonation=always)
        subject_token = await setup.issue(APP, USER)
        impersonated = await setup.exchange({"subject_token": await setup.issue(APP, SUPPORT)})
        with pytest.raises(InvalidGrantError):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": impersonated.access_token.expose(),
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )

    async def test_refuses_a_subject_token_with_no_user(self) -> None:
        setup = await create_setup()
        machine_token = await setup.issue(OTHER, scope=Scope("admin"))
        with pytest.raises(InvalidGrantError, match="subject_token has no user"):
            await setup.exchange({"subject_token": machine_token})

    async def test_names_a_machine_actor_token_by_its_client_id(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        actor_token = await setup.issue(AGENT)
        token = await setup.exchange(
            {
                "subject_token": subject_token,
                "actor_token": actor_token,
                "actor_token_type": ACCESS_TOKEN_TYPE,
            }
        )
        assert token.actor == actor("agent")

    async def test_refuses_an_actor_token_issued_to_another_client(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        actor_token = await setup.issue(OTHER, SUPPORT)
        with pytest.raises(InvalidGrantError):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": actor_token,
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )

    async def test_nests_the_act_chain_with_the_latest_actor_outermost(self) -> None:
        setup = await create_setup()
        second, third = Client(id="second"), Client(id="third")
        await setup.client_service.add(second, "s")
        await setup.client_service.add(third, "t")
        first = await setup.exchange({"subject_token": await setup.issue(APP, USER)})
        middle = await setup.exchange({"subject_token": first.access_token.expose()}, second)
        last = await setup.exchange({"subject_token": middle.access_token.expose()}, third)
        assert last.user is not None
        assert last.user.id == "user-1"
        assert last.actor == actor("third", actor("second", actor("agent")))

    async def test_accepts_a_stored_nested_actor_in_any_member_order(self) -> None:
        # Python compares actors as dataclasses, so member order cannot matter;
        # a store that rebuilds the chain is the closest analogue.
        setup = await create_setup()

        def rebuilt(chain: ActorClaim | None) -> ActorClaim | None:
            if chain is None:
                return None
            return ActorClaim(act=rebuilt(chain.act), client_id=chain.client_id, sub=chain.sub)

        def rebuild_get(
            _value: str, token: Token[Client, User] | None
        ) -> Token[Client, User] | None:
            return None if token is None else replace(token, actor=rebuilt(token.actor))

        setup.token_service.on_get = rebuild_get
        setup.token_service.on_save = lambda _token, saved: replace(
            saved, actor=rebuilt(saved.actor)
        )
        subject_token = await setup.issue(APP, USER, actor=actor("a"))
        delegated = await setup.exchange({"subject_token": subject_token})
        assert delegated.actor == actor("agent", actor("a"))

    async def test_refuses_an_exchange_beyond_max_actor_depth(self) -> None:
        setup = await create_setup(max_actor_depth=2)
        subject_token = await setup.issue(APP, USER, actor=actor("b", actor("a")))
        with pytest.raises(InvalidGrantError, match="delegation chain too deep"):
            await setup.exchange({"subject_token": subject_token})

    async def test_refuses_an_actor_may_act_does_not_name(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, claims={"may_act": {"sub": "someone-else"}})
        with pytest.raises(InvalidGrantError):
            await setup.exchange({"subject_token": subject_token})

    async def test_accepts_an_actor_matching_may_act_and_its_issuer(self) -> None:
        setup = await create_setup(issuer="https://issuer.example")
        subject_token = await setup.issue(
            APP,
            USER,
            claims={
                "may_act": {"sub": "agent", "client_id": "agent", "iss": "https://issuer.example"}
            },
        )
        token = await setup.exchange({"subject_token": subject_token})
        assert token.actor is not None
        assert token.actor.sub == "agent"

    async def test_refuses_a_may_act_issuer_without_an_issuer_to_compare(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(
            APP, USER, claims={"may_act": {"sub": "agent", "iss": "https://issuer.example"}}
        )
        with pytest.raises(InvalidGrantError):
            await setup.exchange({"subject_token": subject_token})

    async def test_refuses_when_the_may_act_hook_does_not_return_true(self) -> None:
        seen: list[ActorClaim] = []

        def may_act(context: TokenExchangeContext[Client, User]) -> bool:
            seen.append(context.actor)
            return False

        setup = await create_setup(may_act=may_act)
        with pytest.raises(InvalidGrantError):
            await setup.exchange({"subject_token": await setup.issue(APP, USER)})
        assert seen == [actor("agent")]

    async def test_refuses_when_the_may_act_hook_returns_anything_but_true(self) -> None:
        setup = await create_setup(may_act=not_a_bool)
        with pytest.raises(InvalidGrantError):
            await setup.exchange({"subject_token": await setup.issue(APP, USER)})

    async def test_issues_without_a_new_act_only_when_impersonation_allows(self) -> None:
        setup = await create_setup(impersonation=always)
        token = await setup.exchange({"subject_token": await setup.issue(APP, USER)})
        assert token.actor is None
        assert token.user is not None
        assert token.user.id == "user-1"

    async def test_delegates_when_impersonation_returns_false(self) -> None:
        setup = await create_setup(impersonation=never)
        token = await setup.exchange({"subject_token": await setup.issue(APP, USER)})
        assert token.actor == actor("agent")

    async def test_keeps_an_earlier_act_chain_when_impersonating(self) -> None:
        setup = await create_setup(impersonation=always)
        prior = actor("a")
        token = await setup.exchange({"subject_token": await setup.issue(APP, USER, actor=prior)})
        assert token.actor == prior


class TestTokenTypes:
    @pytest.mark.parametrize(
        "token_type",
        [
            "urn:ietf:params:oauth:token-type:refresh_token",
            "urn:ietf:params:oauth:token-type:id_token",
            "urn:ietf:params:oauth:token-type:jwt",
            "urn:ietf:params:oauth:token-type:saml2",
        ],
    )
    async def test_refuses_subject_token_type(self, token_type: str) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        with pytest.raises(InvalidRequestError, match="unsupported subject_token_type"):
            await setup.exchange({"subject_token": subject_token, "subject_token_type": token_type})

    async def test_refuses_an_unsupported_actor_or_requested_token_type(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        with pytest.raises(InvalidRequestError, match="unsupported actor_token_type"):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": subject_token,
                    "actor_token_type": "urn:ietf:params:oauth:token-type:id_token",
                }
            )
        with pytest.raises(InvalidRequestError, match="unsupported requested_token_type"):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "requested_token_type": "urn:ietf:params:oauth:token-type:jwt",
                }
            )

    async def test_requires_the_subject_token_and_the_actor_token_with_its_type(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        for fields in (
            {},
            {"subject_token": subject_token, "actor_token": subject_token},
            {"subject_token": subject_token, "actor_token_type": ACCESS_TOKEN_TYPE},
        ):
            with pytest.raises(InvalidRequestError):
                await setup.exchange(fields)

    async def test_refuses_an_unknown_expired_or_revoked_subject_token(self) -> None:
        setup = await create_setup()
        expired = await setup.issue(
            APP, USER, access_token_expires_at=datetime.now().astimezone() - timedelta(seconds=1)
        )
        revoked = await setup.issue(APP, USER)
        await setup.token_service.revoke(revoked, TokenTypeHint.ACCESS_TOKEN)
        for subject_token in ("unknown", expired, revoked):
            with pytest.raises(InvalidGrantError, match="subject_token is not active"):
                await setup.exchange({"subject_token": subject_token})


class TestAttenuation:
    async def test_issues_a_requested_scope_the_subject_holds(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, scope=Scope("read write"))
        token = await setup.exchange({"subject_token": subject_token, "scope": "read"})
        assert str(token.scope) == "read"

    async def test_refuses_a_scope_the_subject_lacks_rather_than_dropping_it(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, scope=Scope("read"))
        with pytest.raises(InvalidScopeError):
            await setup.exchange({"subject_token": subject_token, "scope": "read admin"})

    async def test_refuses_a_scope_the_actor_token_lacks(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, scope=Scope("read write"))
        actor_token = await setup.issue(AGENT, scope=Scope("read"))
        with pytest.raises(InvalidScopeError):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": actor_token,
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                    "scope": "write",
                }
            )

    async def test_refuses_a_policy_that_widens_the_scope(self) -> None:
        setup = await create_setup(accepted_scope=lambda: GrantScope(Scope("read admin")))
        subject_token = await setup.issue(APP, USER, scope=Scope("read"))
        with pytest.raises(InvalidScopeError):
            await setup.exchange({"subject_token": subject_token})

    async def test_keeps_the_issued_scope_within_the_subjects_across_generated_requests(
        self,
    ) -> None:
        universe = ["a", "b", "c", "d", "e"]
        seed = 7

        def following() -> int:
            nonlocal seed
            seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648
            return seed

        def pick() -> list[str]:
            return [value for value in universe if following() % 2 == 0]

        setup = await create_setup()
        for _ in range(60):
            held = pick()
            requested = pick()
            subject_token = await setup.issue(
                APP, USER, scope=Scope(" ".join(held)) if held else None
            )
            fields = {"subject_token": subject_token}
            if requested:
                fields["scope"] = " ".join(requested)
            try:
                token = await setup.exchange(fields)
            except InvalidScopeError:
                assert any(value not in held for value in requested)
            else:
                assert all(value in held for value in (token.scope or ()))

    async def test_expires_no_later_than_the_subject_or_actor_token(self) -> None:
        setup = await create_setup()
        now = datetime.now().astimezone().replace(microsecond=0)
        subject_expiry = now + timedelta(seconds=60)
        actor_expiry = now + timedelta(seconds=30)
        subject_token = await setup.issue(APP, USER, access_token_expires_at=subject_expiry)
        actor_token = await setup.issue(AGENT, access_token_expires_at=actor_expiry)
        unbound = await setup.exchange({"subject_token": subject_token})
        with_actor = await setup.exchange(
            {
                "subject_token": subject_token,
                "actor_token": actor_token,
                "actor_token_type": ACCESS_TOKEN_TYPE,
            }
        )
        assert unbound.access_token_expires_at == subject_expiry
        assert with_actor.access_token_expires_at == actor_expiry

    async def test_revokes_exchanged_tokens_recursively_with_the_subject(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        child = await setup.exchange({"subject_token": subject_token})
        grandchild = await setup.exchange({"subject_token": child.access_token.expose()})
        await setup.token_service.revoke(subject_token, TokenTypeHint.ACCESS_TOKEN)
        assert await setup.token_service.get_token(child.access_token.expose()) is None
        assert await setup.token_service.get_token(grandchild.access_token.expose()) is None


class TestTarget:
    async def test_refuses_a_resource_without_a_resource_policy(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        with pytest.raises(InvalidTargetError):
            await setup.exchange({"subject_token": subject_token, "resource": API})

    async def test_binds_an_accepted_resource_or_audience_and_names_the_grant(self) -> None:
        contexts: list[ResourcePolicyContext] = []

        def accept(resource: str | None, context: ResourcePolicyContext) -> bool:
            contexts.append(context)
            return resource == API

        setup = await create_setup(accepted_resource=accept)
        subject_token = await setup.issue(APP, USER)
        by_resource = await setup.exchange({"subject_token": subject_token, "resource": API})
        by_audience = await setup.exchange({"subject_token": subject_token, "audience": API})
        assert by_resource.resource == API
        assert by_audience.resource == API
        assert contexts[0] == ResourcePolicyContext(grant_type=TOKEN_EXCHANGE_GRANT_TYPE)

    async def test_refuses_a_resource_the_policy_does_not_accept(self) -> None:
        setup = await create_setup(accepted_resource=lambda _resource, _context: False)
        subject_token = await setup.issue(APP, USER)
        with pytest.raises(InvalidTargetError):
            await setup.exchange({"subject_token": subject_token, "resource": API})

    async def test_refuses_disagreeing_repeated_or_malformed_targets(self) -> None:
        setup = await create_setup(accepted_resource=lambda _resource, _context: True)
        subject_token = await setup.issue(APP, USER)
        base = [
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ]
        for extra in (
            [("resource", API), ("audience", "https://other.example/")],
            [("audience", API), ("audience", API)],
            [("audience", "not a uri")],
            [("resource", "https://api.example.com/#fragment")],
        ):
            with pytest.raises(InvalidTargetError):
                await setup.exchange_pairs([*base, *extra])

    async def test_keeps_the_subjects_resource_through_a_policy_when_none_is_requested(
        self,
    ) -> None:
        seen: list[str | None] = []

        def accept(resource: str | None, _context: ResourcePolicyContext) -> bool:
            seen.append(resource)
            return True

        setup = await create_setup(accepted_resource=accept)
        subject_token = await setup.issue(APP, USER, resource=API)
        token = await setup.exchange({"subject_token": subject_token})
        assert seen == [API]
        assert token.resource == API

    async def test_refuses_a_resource_policy_that_does_not_return_exactly_true(self) -> None:
        setup = await create_setup(accepted_resource=lambda _resource, _context: 1)
        subject_token = await setup.issue(APP, USER)
        with pytest.raises(InvalidTargetError):
            await setup.exchange({"subject_token": subject_token})

    async def test_inherits_the_subjects_resource_when_none_is_requested(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, resource=API)
        token = await setup.exchange({"subject_token": subject_token})
        assert token.resource == API


class StaticKeys:
    """A signing key provider over fixed keys."""

    def __init__(self, keys: Sequence[SigningKey]) -> None:
        self._keys = list(keys)

    async def get_signing_key(self, alg: str | None = None) -> SigningKey:
        return self._keys[0]

    async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, str]]]:
        return {"keys": [key.public_jwk for key in self._keys]}


class TestSignedSubjectTokens:
    async def test_enforces_may_act_from_a_signed_subject_token_stored_without_claims(
        self,
    ) -> None:
        key = generate_signing_key()
        setup = await create_setup(signing_keys=StaticKeys([key]))
        subject_token = await self._store_signed(setup, key)
        with pytest.raises(InvalidGrantError, match="actor may not act for the subject"):
            await setup.exchange({"subject_token": subject_token})

    async def test_refuses_a_signed_subject_token_without_signing_keys(self) -> None:
        setup = await create_setup()
        subject_token = await self._store_signed(setup, generate_signing_key())
        with pytest.raises(ServerError):
            await setup.exchange({"subject_token": subject_token})

    async def test_refuses_a_signed_subject_token_no_configured_key_verifies(self) -> None:
        setup = await create_setup(signing_keys=StaticKeys([generate_signing_key()]))
        subject_token = await self._store_signed(setup, generate_signing_key())
        with pytest.raises(InvalidGrantError, match="subject_token is not active"):
            await setup.exchange({"subject_token": subject_token})

    async def _store_signed(self, setup: Setup, key: SigningKey) -> str:
        subject_token = sign_jwt(
            key,
            {
                "iss": "https://issuer.example",
                "sub": USER.id,
                "client_id": APP.id,
                "exp": int(time.time()) + 3600,
                "may_act": {"sub": "someone-else"},
            },
        )
        await MemoryTokenStore.save(
            setup.token_service,
            Token(
                access_token=Secret(subject_token),
                access_token_expires_at=datetime.now().astimezone() + timedelta(hours=1),
                client=APP,
                user=USER,
            ),
        )
        return subject_token


class TestAudit:
    async def test_reports_issued_and_refused_exchanges(self) -> None:
        events: list[TokenExchangeEvent[Client, User]] = []
        setup = await create_setup(on_exchange=events.append)
        subject_token = await setup.issue(APP, USER, scope=Scope("read"))
        token = await setup.exchange({"subject_token": subject_token})
        with pytest.raises(InvalidScopeError):
            await setup.exchange({"subject_token": subject_token, "scope": "admin"})
        issued, refused = events
        assert issued.outcome == "issued"
        assert issued.expires_at == token.access_token_expires_at
        assert issued.exchanged_from == sha256_hash(subject_token)
        assert issued.subject_client_id == "app"
        rendered = repr(events)
        assert subject_token not in rendered
        assert token.access_token.expose() not in rendered
        assert issued.actor == actor("agent")
        assert issued.user is not None
        assert issued.user.id == "user-1"
        assert str(issued.scope) == "read"
        assert refused.outcome == "refused"
        assert isinstance(refused.error, InvalidScopeError)
        assert refused.client.id == "agent"

    async def test_reports_an_impersonation_with_the_actor_the_token_carries(self) -> None:
        events: list[TokenExchangeEvent[Client, User]] = []
        setup = await create_setup(impersonation=always, on_exchange=events.append)
        await setup.exchange({"subject_token": await setup.issue(APP, USER)})
        assert events[0].outcome == "issued"
        assert events[0].actor is None

    async def test_logs_a_failing_audit_hook_without_changing_the_outcome(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        async def audit(_event: TokenExchangeEvent[Client, User]) -> None:
            raise RuntimeError("audit down")

        setup = await create_setup(on_exchange=audit)
        subject_token = await setup.issue(APP, USER)
        with caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"):
            token = await setup.exchange({"subject_token": subject_token})
        assert token.actor is not None
        assert token.actor.sub == "agent"
        assert [record.message for record in caplog.records] == ["token exchange audit hook failed"]


class TestStorage:
    async def test_refuses_and_revokes_a_token_whose_store_drops_the_actor(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)

        def drop_actor(value: str, token: Token[Client, User] | None) -> Token[Client, User] | None:
            return token if token is None or value == subject_token else replace(token, actor=None)

        setup.token_service.on_get = drop_actor
        with pytest.raises(ServerError):
            await setup.exchange({"subject_token": subject_token})
        assert len(setup.token_service.revoked) == 1

    @pytest.mark.parametrize("member", ["actor", "exchanged_from", "resource"])
    @pytest.mark.parametrize("where", ["save", "read"])
    async def test_refuses_and_revokes_a_token_whose_store_drops_a_member(
        self, member: str, where: str
    ) -> None:
        setup = await create_setup(accepted_resource=lambda _resource, _context: True)
        subject_token = await setup.issue(APP, USER)
        dropped: dict[str, Any] = {member: None}
        if where == "save":
            setup.token_service.on_save = lambda token, saved: (
                replace(saved, **dropped) if token.exchanged_from else saved
            )
        else:
            setup.token_service.on_get = lambda _value, token: (
                replace(token, **dropped) if token is not None and token.exchanged_from else token
            )
        with pytest.raises(ServerError):
            await setup.exchange({"subject_token": subject_token, "resource": API})
        assert len(setup.token_service.revoked) == 1


class TestEdgeCases:
    async def test_refuses_an_empty_subject_token(self) -> None:
        setup = await create_setup()
        with pytest.raises(InvalidRequestError, match="subject_token"):
            await setup.exchange({"subject_token": ""})

    async def test_refuses_the_placeholder_without_asking_the_store(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        calls = setup.token_service.get_calls
        with pytest.raises(InvalidGrantError, match="subject_token is not active"):
            await setup.exchange({"subject_token": SECRET_PLACEHOLDER})
        assert calls == []
        with pytest.raises(InvalidGrantError, match="actor_token is not active"):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": SECRET_PLACEHOLDER,
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )
        assert calls == [subject_token]

    async def test_refuses_an_expired_actor_token(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        actor_token = await setup.issue(
            AGENT,
            SUPPORT,
            access_token_expires_at=datetime.now().astimezone() - timedelta(seconds=1),
        )
        with pytest.raises(InvalidGrantError, match="actor_token is not active"):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": actor_token,
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )

    async def test_refuses_an_actor_whose_user_has_no_id(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        actor_token = await setup.issue(AGENT, SUPPORT)
        nameless = User(id=cast(str, None), username="nameless")
        setup.token_service.on_get = lambda value, token: (
            replace(token, user=nameless) if token is not None and value == actor_token else token
        )
        with pytest.raises(ServerError):
            await setup.exchange(
                {
                    "subject_token": subject_token,
                    "actor_token": actor_token,
                    "actor_token_type": ACCESS_TOKEN_TYPE,
                }
            )

    @pytest.mark.parametrize(
        "may_act", ["agent", {"sub": "agent", "aud": "x"}], ids=["non-object", "unknown member"]
    )
    async def test_refuses_a_malformed_may_act(self, may_act: object) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, claims={"may_act": may_act})
        with pytest.raises(InvalidGrantError, match="actor may not act for the subject"):
            await setup.exchange({"subject_token": subject_token})

    async def test_answers_invalid_grant_when_the_token_is_revoked_before_its_read_back(
        self,
    ) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        setup.token_service.on_get = lambda value, token: token if value == subject_token else None
        with pytest.raises(InvalidGrantError, match="grant was revoked"):
            await setup.exchange({"subject_token": subject_token})

    async def test_logs_a_revocation_failure_at_the_read_back_and_still_refuses(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER)
        setup.token_service.on_get = lambda _value, token: (
            replace(token, actor=None) if token is not None and token.exchanged_from else token
        )
        setup.token_service.revoke_error = RuntimeError("store down")
        with (
            caplog.at_level(logging.ERROR, logger="udibo.oauth2.server"),
            pytest.raises(ServerError),
        ):
            await setup.exchange({"subject_token": subject_token})
        assert [record.message for record in caplog.records] == [
            "could not revoke a token refused at its exchange read-back"
        ]


class TestClients:
    async def test_refuses_a_public_client_unless_allow_public_client_admits_it(self) -> None:
        public_agent = Client(id="public-agent", grants=(TOKEN_EXCHANGE_GRANT_TYPE,))

        def request() -> TokenRequest:
            sent = token_request(
                {"grant_type": TOKEN_EXCHANGE_GRANT_TYPE, "client_id": public_agent.id}
            )
            return TokenRequest(request=sent, body=Form.decode(sent.body.decode()))

        refusing = await create_setup()
        await refusing.client_service.add(public_agent)
        with pytest.raises(InvalidClientError):
            await refusing.grant.authenticate_client(request(), refusing.services)
        admitting = await create_setup(allow_public_client=admit)
        await admitting.client_service.add(public_agent)
        authenticated = await admitting.grant.authenticate_client(request(), admitting.services)
        assert authenticated.client.id == "public-agent"
        assert authenticated.method == "none"


def token_server(setup: Setup, **options: Any) -> AuthorizationServer[Client, User]:
    def resolve(_request: Request) -> AuthorizationServerContext[Client, User]:
        return AuthorizationServerContext(services=setup.services)

    return AuthorizationServer(
        resolve=resolve, grants=AuthorizationServerGrants(token_exchange=setup.grant), **options
    )


class TestTokenEndpoint:
    async def test_states_issued_token_type_and_returns_no_refresh_or_id_token(self) -> None:
        setup = await create_setup()
        subject_token = await setup.issue(APP, USER, scope=Scope("openid read"))
        response = await token_server(setup).handle_token_request(
            token_request(
                {
                    "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
                    "subject_token": subject_token,
                    "subject_token_type": ACCESS_TOKEN_TYPE,
                },
                basic_auth_header("agent", "agent-secret"),
            )
        )
        body = body_of(response)
        assert response.status == 200, body
        assert body["issued_token_type"] == ACCESS_TOKEN_TYPE
        assert body["token_type"] == "Bearer"
        assert "refresh_token" not in body
        assert "id_token" not in body

    async def test_refuses_a_repeated_subject_token_as_invalid_request(self) -> None:
        setup = await create_setup()
        response = await token_server(setup).handle_token_request(
            token_request(
                [
                    ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                    ("subject_token", "a"),
                    ("subject_token", "b"),
                    ("subject_token_type", ACCESS_TOKEN_TYPE),
                ],
                basic_auth_header("agent", "agent-secret"),
            )
        )
        assert response.status == 400
        assert body_of(response)["error"] == "invalid_request"


class TestReaders:
    async def test_reports_act_at_introspection_and_drops_a_forged_one(self) -> None:
        setup = await create_setup()
        server = token_server(
            setup,
            introspection_claims=forged_act,
        )
        subject_token = await setup.issue(APP, USER)
        exchanged = await setup.exchange({"subject_token": subject_token})

        async def introspect(token: str) -> Any:
            response = await server.handle_introspection_request(
                form_request(
                    "http://localhost/introspect",
                    {"token": token},
                    basic_auth_header("agent", "agent-secret"),
                )
            )
            return body_of(response)

        assert (await introspect(exchanged.access_token.expose()))["act"] == {
            "sub": "agent",
            "client_id": "agent",
        }
        assert "act" not in await introspect(subject_token)

    async def test_exposes_the_actor_on_the_resource_servers_context(self) -> None:
        setup = await create_setup()

        def resolve(_request: Request) -> ResourceServerContext[Client, User]:
            return ResourceServerContext(
                services=ResourceServerServices(token_service=setup.token_service)
            )

        resource_server: ResourceServer[Client, User] = ResourceServer(resolve=resolve)
        subject_token = await setup.issue(APP, USER)
        exchanged = await setup.exchange({"subject_token": subject_token})

        async def authenticate(token: str) -> Any:
            return await resource_server.authenticate(
                Request(
                    method="GET",
                    url="https://api.example/",
                    headers=(("authorization", f"Bearer {token}"),),
                )
            )

        assert (await authenticate(exchanged.access_token.expose())).actor == actor("agent")
        assert (await authenticate(subject_token)).actor is None


async def test_signed_tokens_emit_act_as_a_protocol_claim_user_claims_cannot_override() -> None:
    key = generate_signing_key()
    generator = jwt_token_generator(
        signing_keys=StaticSigningKeyProvider([key]),
        issuer="https://issuer.example",
        user_claims=returning({"act": {"sub": "forged"}}),
    )
    actor = ActorClaim(sub="agent", client_id="agent")
    delegated = await generator.generate_access_token(
        AccessTokenRequest(
            client=Client(id="agent"), user=USER, extensions=AccessTokenExtensions(actor=actor)
        )
    )
    plain = await generator.generate_access_token(
        AccessTokenRequest(client=Client(id="app"), user=USER)
    )
    delegated_claims = verify_jwt(str(delegated), key.public_jwk)
    plain_claims = verify_jwt(str(plain), key.public_jwk)
    assert delegated_claims is not None
    assert plain_claims is not None
    assert delegated_claims["act"] == {"sub": "agent", "client_id": "agent"}
    assert "act" not in plain_claims

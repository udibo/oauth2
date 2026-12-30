"""The resource server: tokens, challenges, error bodies, scope and conditions, ASGI."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from tests.test_dpop_proof import ath, create_proof, generate_proof_key
from udibo.oauth2 import (
    AccessDeniedError,
    ActorClaim,
    Authorization,
    Client,
    InsufficientPermissionsError,
    InsufficientScopeError,
    InvalidDpopProofError,
    InvalidRequestError,
    InvalidTokenError,
    OrganizationContext,
    OrganizationMatch,
    OrganizationRequirement,
    RequireConditions,
    Scope,
    Secret,
    ServerError,
    TemporarilyUnavailableError,
    Token,
    TokenConfirmation,
    UseDpopNonceError,
    User,
    authorization_from_claims,
)
from udibo.oauth2.asgi import Message
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    ASGI_CONTEXT_KEY,
    BEARER_TOKEN,
    DPOP_TOKEN,
    AuthenticatedContext,
    DpopNonceOptions,
    DpopOptions,
    MemoryDpopReplayStore,
    ResourceServer,
    ResourceServerContext,
    ResourceServerServices,
)
from udibo.oauth2.testing import ManualClock

NOW = datetime(2026, 1, 1, tzinfo=UTC)
CLIENT = Client(id="client-1")
USER = User(id="user-1")
URL = "https://api.example.com/notes"


@dataclass
class Tokens:
    tokens: dict[str, Token[Client, User]] = field(default_factory=lambda: {})
    seen: list[str] = field(default_factory=lambda: [])

    async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
        self.seen.append(access_token)
        return self.tokens.get(access_token)


def token(value: str = "token-1", **fields: Any) -> Token[Client, User]:
    settings: dict[str, Any] = {
        "access_token": Secret(value),
        "client": CLIENT,
        "user": USER,
        "scope": Scope("read write"),
        "access_token_expires_at": NOW + timedelta(hours=1),
    }
    settings.update(fields)
    return Token(**settings)


def server(*tokens: Token[Client, User], **options: Any) -> ResourceServer[Client, User]:
    store = Tokens({t.access_token.expose(): t for t in tokens})
    settings: dict[str, Any] = {
        "services": ResourceServerServices(token_service=store),
        "clock": ManualClock(NOW),
    }
    settings.update(options)
    return ResourceServer(**settings)


def request(
    authorization: str | None = "Bearer token-1",
    *,
    method: str = "GET",
    headers: tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    url: str = URL,
) -> Request:
    pairs = headers if authorization is None else (("authorization", authorization), *headers)
    return Request(method=method, url=url, headers=pairs, body=body)


def form(body: bytes, authorization: str | None = None) -> Request:
    return request(
        authorization,
        method="POST",
        headers=(("content-type", "application/x-www-form-urlencoded"),),
        body=body,
    )


# Bearer token syntax


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Bearer abc123", "abc123"),
        ("bearer abc123", "abc123"),
        ("BEARER abc123", "abc123"),
        ("  Bearer abc123", "abc123"),
        ("Bearer abc123  ", "abc123"),
        ("Bearer a-b.c_d~e+f/g==", "a-b.c_d~e+f/g=="),
        ("Basic abc123", None),
        ("Bearer ", None),
        ("Bearer a b", None),
        ("Bearer\tabc", None),
        ("Bearer abé", None),
    ],
)
def test_bearer_token_syntax(value: str, expected: str | None) -> None:
    match = BEARER_TOKEN.fullmatch(value)
    assert (match[1] if match else None) == expected
    for scheme in ("Bearer", "bearer", "BEARER"):
        value = value.replace(scheme, "DPoP")
    dpop = DPOP_TOKEN.fullmatch(value)
    assert (dpop[1] if dpop else None) == expected


# Options


def test_options() -> None:
    services = ResourceServerServices(token_service=Tokens())
    with pytest.raises(ValueError, match="not both"):
        ResourceServer(
            services=services, resolve=lambda _: ResourceServerContext(services=services)
        )
    with pytest.raises(ValueError, match="give services or resolve"):
        ResourceServer[Client, User]()
    with pytest.raises(TypeError, match="resolve must be a function"):
        ResourceServer[Client, User](resolve="x")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(ValueError, match="return origin from resolve"):
        ResourceServer(
            resolve=lambda _: ResourceServerContext(services=services), origin="https://a"
        )
    with pytest.raises(TypeError, match="scope_satisfies"):
        ResourceServer(services=services, scope_satisfies="x")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(ValueError, match="error_format"):
        ResourceServer(services=services, error_format="xml")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(ValueError, match="max_token_body_bytes"):
        ResourceServer(services=services, max_token_body_bytes=0)
    assert ResourceServer(services=services, origin="https://api.example.com")


def test_realm_and_clock_skew() -> None:
    rs = server()
    assert rs.realm == "Service"
    assert rs.clock_skew == timedelta(0)
    assert server(realm="Acme").realm == "Acme"
    with pytest.raises(ValueError, match="printable ASCII"):
        rs.realm = "Łódź"
    assert rs.realm == "Service"
    rs.realm = "Other API"
    assert rs.realm == "Other API"
    rs.clock_skew = timedelta(seconds=1.5)
    assert rs.clock_skew == timedelta(seconds=1.5)
    with pytest.raises(ValueError, match="clock_skew"):
        rs.clock_skew = timedelta(seconds=-1)
    with pytest.raises(ValueError, match="printable ASCII"):
        server(realm="a\nb")


# Error responses


def body(response: Response) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(response.body)
    return parsed


def test_creates_an_oauth2_error_response() -> None:
    response = server().create_error_response(AccessDeniedError("test error"))
    assert response.status == 401
    assert response.header("content-type") == "application/json;charset=UTF-8"
    assert body(response) == {"error": "access_denied", "error_description": "test error"}


def test_wraps_other_exceptions_as_server_error_in_both_formats() -> None:
    for error_format in ("oauth2", "problem-details"):
        response = server(error_format=error_format).create_error_response(ValueError("secret"))
        assert response.status == 500
        assert body(response)["error"] == "server_error"
        assert b"secret" not in response.body


def test_copies_only_allowed_headers_in_both_formats() -> None:
    error = AccessDeniedError(
        "access denied",
        headers={"www-authenticate": 'Bearer realm="Service"', "x-custom": "value"},
    )
    for error_format in ("oauth2", "problem-details"):
        response = server(error_format=error_format).create_error_response(error)
        assert response.header("www-authenticate") == 'Bearer realm="Service"'
        assert response.header("x-custom") is None


def test_error_uri_and_type() -> None:
    typed = server().create_error_response(
        AccessDeniedError("denied", type="https://errors.example/access-denied")
    )
    assert body(typed)["error_uri"] == "https://errors.example/access-denied"
    with_uri = AccessDeniedError("denied", error_uri="https://errors.example/ad")
    problem = server(error_format="problem-details").create_error_response(with_uri)
    assert problem.header("content-type") == "application/problem+json"
    assert body(problem)["type"] == "https://errors.example/ad"
    assert body(problem)["error"] == "access_denied"


def test_throw_on_error() -> None:
    rs = server(throw_on_error=True)
    with pytest.raises(AccessDeniedError):
        rs.handle_error(AccessDeniedError("denied"))
    with pytest.raises(InvalidTokenError) as raised:
        rs.handle_auth_error(InvalidTokenError("bad"))
    assert dict(raised.value.headers)["www-authenticate"].startswith("Bearer")
    with pytest.raises(ServerError):
        rs.handle_error(ValueError("x"))
    assert server().handle_error(AccessDeniedError("denied")).status == 401


# Challenges


def test_challenges() -> None:
    rs = server()
    assert rs.build_www_authenticate() == 'Bearer realm="Service"'
    assert rs.build_www_authenticate(InvalidTokenError("The token expired")) == (
        'Bearer realm="Service", error="invalid_token", error_description="The token expired"'
    )
    assert rs.build_www_authenticate(None, "read write") == (
        'Bearer realm="Service", scope="read write"'
    )
    scope_error = InsufficientScopeError("insufficient", extensions={"requiredScope": "admin"})
    assert rs.build_www_authenticate(scope_error) == (
        'Bearer realm="Service", error="insufficient_scope", '
        'error_description="insufficient", scope="admin"'
    )
    assert rs.build_www_authenticate(scope_error, "other") == (
        'Bearer realm="Service", error="insufficient_scope", '
        'error_description="insufficient", scope="other"'
    )
    # No credentials and codes RFC 6750 does not register carry no error code.
    assert rs.build_www_authenticate(AccessDeniedError("x")) == 'Bearer realm="Service"'
    assert rs.build_www_authenticate(InsufficientPermissionsError("x"), "read") == (
        'Bearer realm="Service", scope="read"'
    )


@pytest.mark.parametrize(
    ("message", "description"),
    [
        ('key "kid-1" from Łódź\\keys expired 🔑', "key 'kid-1' from ??d??keys expired ?"),
        ("line one\r\nline two\t\x00\x7f", "line oneline two"),
        ("bad \ud800 token", "bad ? token"),
    ],
)
def test_challenge_descriptions(message: str, description: str) -> None:
    assert server().build_www_authenticate(InvalidTokenError(message)) == (
        f'Bearer realm="Service", error="invalid_token", error_description="{description}"'
    )


def test_challenge_realm_and_scope_spelling() -> None:
    assert server(realm='Acme "Prod" \\ API').build_www_authenticate() == (
        'Bearer realm="Acme \\"Prod\\" \\\\ API"'
    )
    rs = server()
    assert rs.build_www_authenticate(None, "read  write") == (
        'Bearer realm="Service", scope="read write"'
    )
    for scope in ["files:wrïte files:read", 'read "admin"', "read a\\b", "écrire 書く"]:
        assert rs.build_www_authenticate(None, scope) == 'Bearer realm="Service"'
        error = InsufficientScopeError("insufficient", extensions={"requiredScope": scope})
        assert rs.build_www_authenticate(error) == (
            'Bearer realm="Service", error="insufficient_scope", error_description="insufficient"'
        )


def test_challenges_keep_unexposed_messages_out() -> None:
    secret = "acme-secret"
    dpop = server(dpop=DpopOptions(replay_store=MemoryDpopReplayStore()))
    for rs in (server(), server(error_format="problem-details"), dpop):
        response = rs.handle_auth_error(InvalidTokenError(secret, expose=False))
        assert response.status == 401
        assert secret.encode() not in response.body
        challenge = response.header("www-authenticate") or ""
        assert secret not in challenge
        assert 'error="invalid_token"' in challenge
    detailed = server().handle_auth_error(InvalidTokenError(secret, detail="token rejected"))
    assert detailed.header("www-authenticate") == (
        'Bearer realm="Service", error="invalid_token", error_description="token rejected"'
    )
    assert body(detailed)["error_description"] == "token rejected"


def test_dpop_challenge() -> None:
    rs = server(dpop=DpopOptions(replay_store=MemoryDpopReplayStore()))
    assert rs.build_www_authenticate() == (
        'Bearer realm="Service", DPoP realm="Service", algs="ES256"'
    )
    proof_error = InvalidDpopProofError("bad proof", status=401)
    assert rs.build_www_authenticate(proof_error, "read") == (
        'Bearer realm="Service", scope="read", DPoP realm="Service", algs="ES256", '
        'error="invalid_dpop_proof", error_description="bad proof", scope="read"'
    )


def test_handle_auth_error_challenges_only_401_and_403() -> None:
    rs = server()
    assert rs.handle_auth_error(InvalidTokenError("x")).header("www-authenticate")
    assert rs.handle_auth_error(InsufficientPermissionsError("x")).header("www-authenticate") == (
        'Bearer realm="Service"'
    )
    assert rs.handle_auth_error(TemporarilyUnavailableError("x")).header("www-authenticate") is None
    replaced = rs.handle_auth_error(InvalidTokenError("x", headers={"www-authenticate": "Basic"}))
    assert replaced.header("www-authenticate") != "Basic"


# Presented tokens


async def test_presented_tokens() -> None:
    rs = server()
    assert await rs.get_access_token(request("Bearer abc")) == "abc"
    assert await rs.get_access_token(request("bearer abc")) == "abc"
    assert await rs.get_access_token(form(b"access_token=from-body&x=1")) == "from-body"
    assert await rs.get_access_token(form(b"access_token=body", "Bearer header")) == "header"
    assert await rs.get_access_token(request(None)) is None
    assert await rs.get_access_token(request("Basic abc")) is None
    assert await rs.get_access_token(request("DPoP abc")) is None
    get = request(
        None,
        headers=(("content-type", "application/x-www-form-urlencoded"),),
        body=b"access_token=x",
    )
    assert await rs.get_access_token(get) is None
    json_post = request(
        None, method="POST", headers=(("content-type", "application/json"),), body=b"{}"
    )
    assert await rs.get_access_token(json_post) is None
    big = form(b"access_token=x&pad=" + b"a" * 20_000)
    assert await rs.get_access_token(big) is None
    allowed = server(max_token_body_bytes=30_000)
    assert await allowed.get_access_token(big) == "x"


# get_token and expiry


async def test_get_token_and_expiry() -> None:
    clock = ManualClock(NOW)
    live = token()
    rs = server(live, token("expired", access_token_expires_at=NOW), clock=clock)
    services = ResourceServerServices(token_service=Tokens({"token-1": live}))
    assert await rs.get_token("token-1", services) is live
    with pytest.raises(InvalidTokenError, match="invalid access token"):
        await rs.get_token("missing", services)
    context = await rs.authenticate(request())
    assert context.token is live
    with pytest.raises(InvalidTokenError, match="expired"):
        await rs.authenticate(request("Bearer expired"))
    forever = token("forever", access_token_expires_at=None)
    assert await server(forever).authenticate(request("Bearer forever"))


@pytest.mark.parametrize(
    ("skew", "offset", "accepted"),
    [
        (0, 0, False),
        (0, -0.001, True),
        (30, 29, True),
        (30, 30, False),
        (0.5, 0.4, True),
        (0.5, 0.5, False),
    ],
)
async def test_expiry_with_clock_skew(skew: float, offset: float, accepted: bool) -> None:
    clock = ManualClock(NOW + timedelta(seconds=offset))
    rs = server(token(access_token_expires_at=NOW), clock=clock, clock_skew=timedelta(seconds=skew))
    if accepted:
        assert await rs.authenticate(request())
    else:
        with pytest.raises(InvalidTokenError):
            await rs.authenticate(request())


async def test_refuses_a_naive_expiry() -> None:
    rs = server(token(access_token_expires_at=datetime(2030, 1, 1)))
    with pytest.raises(InvalidTokenError):
        await rs.authenticate(request())


# authenticate


async def test_authenticate_returns_the_context() -> None:
    actor = ActorClaim(sub="agent", client_id="c2")
    claims = {"roles": ["admin"], "permissions": ["notes:read"], "org_id": "o1"}
    found = token(actor=actor, claims=claims)
    context = await server(found).authenticate(request())
    assert context == AuthenticatedContext(
        token=found,
        client=CLIENT,
        user=USER,
        scope=Scope("read write"),
        authorization=authorization_from_claims(claims, Scope("read write")),
        actor=actor,
    )
    assert context.authorization.has_role("admin")


async def test_authenticate_refusals() -> None:
    rs = server(token(), token("noscope", scope=None))
    with pytest.raises(AccessDeniedError, match="authentication required"):
        await rs.authenticate(request(None))
    assert await rs.authenticate(request(), Scope("read"))
    with pytest.raises(InsufficientScopeError) as raised:
        await rs.authenticate(request(), Scope("admin"))
    assert raised.value.status == 403
    assert raised.value.extensions["requiredScope"] == "admin"
    with pytest.raises(InsufficientScopeError):
        await rs.authenticate(request("Bearer noscope"), Scope("read"))
    assert await rs.authenticate(request("Bearer noscope"))
    with pytest.raises(TypeError, match="Scope"):
        await rs.authenticate(request(), "read")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


async def test_authenticate_uses_the_resolved_services() -> None:
    first, second = Tokens({"a": token("a")}), Tokens({"b": token("b")})

    async def resolve(req: Request) -> ResourceServerContext[Client, User]:
        chosen = first if req.header("x-tenant") == "1" else second
        return ResourceServerContext(services=ResourceServerServices(token_service=chosen))

    rs = ResourceServer(resolve=resolve, clock=ManualClock(NOW))
    assert await rs.authenticate(request("Bearer a", headers=(("x-tenant", "1"),)))
    with pytest.raises(InvalidTokenError):
        await rs.authenticate(request("Bearer a", headers=(("x-tenant", "2"),)))
    assert first.seen == ["a"]
    assert second.seen == ["a"]


async def test_propagates_cancellation() -> None:
    gate = asyncio.Event()

    class Slow:
        async def get_token(self, access_token: str, /) -> Token[Client, User] | None:
            await gate.wait()
            return None

    rs = ResourceServer[Client, User](services=ResourceServerServices(token_service=Slow()))
    task = asyncio.ensure_future(rs.authenticate(request()))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# Scope predicate


async def test_scope_satisfies_predicate() -> None:
    asked: list[tuple[str, str]] = []

    def hierarchy(granted: Scope, required: Scope) -> bool:
        asked.append((str(granted), str(required)))
        return "admin" in granted or granted >= required

    rs = server(
        token(scope=Scope("admin")), token("none", scope=None), token("empty", scope=Scope())
    )
    rs_h = server(
        token(scope=Scope("admin")),
        token("none", scope=None),
        token("empty", scope=Scope()),
        scope_satisfies=hierarchy,
    )
    assert await rs_h.authenticate(request(), Scope("notes:read"))
    with pytest.raises(InsufficientScopeError):
        await rs.authenticate(request(), Scope("notes:read"))
    for value in ("none", "empty"):
        with pytest.raises(InsufficientScopeError):
            await rs_h.authenticate(request(f"Bearer {value}"), Scope("notes:read"))
        assert await rs_h.authenticate(request(f"Bearer {value}"), Scope())
    assert asked == [("admin", "notes:read")]

    def truthy_answer(_granted: Scope, _required: Scope) -> Any:
        return 1

    truthy = server(token(), scope_satisfies=truthy_answer)
    assert not truthy.scope_satisfies(Scope("read"), Scope("x"))
    context = await rs_h.authenticate(request())
    assert rs_h.has_scope(context, Scope("anything"))
    assert not context.authorization.has_scope("anything")
    rs_h.assert_authorized(context, RequireConditions(scope=Scope("anything")))
    with pytest.raises(TypeError):
        rs.scope_satisfies(Scope("a"), "a")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError):
        rs.scope_satisfies("a", Scope("a"))  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


# Conditions


def authorized(**claims: object) -> AuthenticatedContext[Client, User]:
    found = token(claims=claims)
    return AuthenticatedContext(
        token=found,
        client=CLIENT,
        user=USER,
        scope=found.scope,
        authorization=authorization_from_claims(claims, found.scope),
    )


@pytest.mark.parametrize(
    ("claims", "conditions", "message"),
    [
        ({}, RequireConditions(role=("admin",)), "requires role: admin"),
        ({"roles": ["admin"]}, RequireConditions(role=("admin",)), None),
        ({"roles": "admin"}, RequireConditions(role=("admin",)), "requires role: admin"),
        ({}, RequireConditions(permission=("a", "b")), "requires permission: a"),
        ({"permissions": ["a"]}, RequireConditions(permission=("a", "b")), "permission: b"),
        ({}, RequireConditions(organization=OrganizationRequirement()), "an active organization"),
        ({"org_id": "o1"}, RequireConditions(organization=OrganizationRequirement()), None),
        (
            {"org_id": "o1"},
            RequireConditions(
                organization=OrganizationRequirement(organization=OrganizationMatch(id="o2"))
            ),
            "requires organization: o2",
        ),
        (
            {"org_id": "o1", "org_slug": "acme"},
            RequireConditions(
                organization=OrganizationRequirement(organization=OrganizationMatch(slug="acme"))
            ),
            None,
        ),
        (
            {"org_id": "o1"},
            RequireConditions(
                organization=OrganizationRequirement(organization=OrganizationMatch(slug="acme"))
            ),
            "requires organization: slug acme",
        ),
        ({"org_id": "o1"}, RequireConditions(org_role=("owner",)), "organization role: owner"),
        (
            {"org_id": "o1", "org_roles": ["owner", 5]},
            RequireConditions(org_role=("owner",)),
            None,
        ),
        ({"org_roles": ["owner"]}, RequireConditions(org_role=("owner",)), "organization role"),
    ],
)
def test_assert_authorized(
    claims: dict[str, object], conditions: RequireConditions, message: str | None
) -> None:
    rs = server()
    if message is None:
        rs.assert_authorized(authorized(**claims), conditions)
        return
    with pytest.raises(InsufficientPermissionsError, match=message) as raised:
        rs.assert_authorized(authorized(**claims), conditions)
    assert raised.value.status == 403


def test_assert_authorized_checks_scope_first() -> None:
    rs = server()
    with pytest.raises(InsufficientScopeError):
        rs.assert_authorized(authorized(), RequireConditions(scope=Scope("admin"), role=("admin",)))
    with pytest.raises(TypeError):
        rs.assert_authorized(authorized(), {"role": ["admin"]})  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


def test_require_conditions_validation() -> None:
    with pytest.raises(TypeError, match="scope must be a Scope"):
        RequireConditions(scope="read")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    for bad in ("admin", ("",), (1,), None):
        with pytest.raises(TypeError, match="non-empty strings"):
            RequireConditions(role=bad)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="OrganizationRequirement"):
        RequireConditions(organization="o1")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="OrganizationMatch"):
        OrganizationRequirement(organization="o1")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    for match in ({}, {"id": "a", "slug": "b"}, {"id": 5}):
        with pytest.raises(TypeError, match="exactly one"):
            OrganizationMatch(**match)  # pyright: ignore[reportArgumentType]
    assert RequireConditions(role=["a", "b"]).role == ("a", "b")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


def test_authorization() -> None:
    auth = Authorization(
        scope=Scope("read"),
        roles={"admin"},  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
        permissions=["p"],  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
        organization=OrganizationContext(id="o1", slug="acme", roles=["owner"]),  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    )
    assert auth.has_scope("read")
    assert not auth.has_scope("write")
    assert auth.can("p")
    assert auth.has_role("admin")
    assert auth.has_org_role("owner")
    assert auth.in_organization()
    assert auth.in_organization(OrganizationMatch(id="o1"))
    assert auth.in_organization(OrganizationMatch(slug="acme"))
    assert not auth.in_organization(OrganizationMatch(slug="other"))
    empty = Authorization()
    assert not empty.has_scope("read")
    assert not empty.has_org_role("owner")
    assert not empty.in_organization()
    assert authorization_from_claims(None) == Authorization()
    assert authorization_from_claims({"org_id": 5, "org_slug": "x"}).organization is None
    assert authorization_from_claims({"org_id": "o", "org_slug": 5}).organization == (
        OrganizationContext(id="o")
    )


# DPoP at the resource server


def dpop_server(
    *tokens: Token[Client, User], origin: str | None = "https://api.example.com", **options: Any
) -> ResourceServer[Client, User]:
    settings: dict[str, Any] = {
        "dpop": DpopOptions(replay_store=MemoryDpopReplayStore(clock=ManualClock(NOW))),
        "origin": origin,
    }
    settings.update(options)
    return server(*tokens, **settings)


async def test_dpop_bound_token() -> None:
    key = generate_proof_key()
    bound = token("bound", confirmation=TokenConfirmation(jkt=key.jkt))
    rs = dpop_server(bound, token())
    proof = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")})
    context = await rs.authenticate(request("DPoP bound", headers=(("dpop", proof),)))
    assert context.token is bound
    with pytest.raises(InvalidDpopProofError, match="already used"):
        await rs.authenticate(request("DPoP bound", headers=(("dpop", proof),)))
    with pytest.raises(InvalidTokenError, match="presented as bearer"):
        await rs.authenticate(request("Bearer bound"))
    assert await rs.authenticate(request())
    with pytest.raises(InvalidTokenError, match="not DPoP-bound"):
        await rs.authenticate(request("DPoP token-1"))
    with pytest.raises(InvalidDpopProofError, match="proof required") as missing:
        await rs.authenticate(request("DPoP bound"))
    assert missing.value.status == 401
    other = create_proof(generate_proof_key(), {"htm": "GET", "htu": URL, "ath": ath("bound")})
    with pytest.raises(InvalidDpopProofError, match="does not match the token"):
        await rs.authenticate(request("DPoP bound", headers=(("dpop", other),)))


async def test_dpop_refusals_are_401_with_a_dpop_challenge() -> None:
    key = generate_proof_key()
    bound = token("bound", confirmation=TokenConfirmation(jkt=key.jkt))
    rs = dpop_server(bound)
    wrong = create_proof(key, {"htm": "POST", "htu": URL, "ath": ath("bound")})
    try:
        await rs.authenticate(request("DPoP bound", headers=(("dpop", wrong),)))
    except InvalidDpopProofError as error:
        assert error.status == 401
        response = rs.handle_auth_error(error)
    else:
        raise AssertionError
    assert response.status == 401
    challenge = response.header("www-authenticate") or ""
    assert 'DPoP realm="Service", algs="ES256", error="invalid_dpop_proof"' in challenge
    assert 'Bearer realm="Service", DPoP' in challenge


async def test_dpop_without_options_ignores_the_dpop_scheme() -> None:
    with pytest.raises(AccessDeniedError):
        await server(token()).authenticate(request("DPoP token-1"))


async def test_a_bound_token_as_bearer_is_refused_without_the_dpop_option() -> None:
    bound = token("bound", confirmation=TokenConfirmation(jkt=generate_proof_key().jkt))
    rs = server(bound, token())
    with pytest.raises(InvalidTokenError, match="presented as bearer"):
        await rs.authenticate(request("Bearer bound"))
    assert await rs.authenticate(request())


async def test_accept_bound_tokens_as_bearer_opts_out_without_the_dpop_option() -> None:
    bound = token("bound", confirmation=TokenConfirmation(jkt=generate_proof_key().jkt))
    context = await server(bound, accept_bound_tokens_as_bearer=True).authenticate(
        request("Bearer bound")
    )
    assert context.token is bound
    with_dpop = dpop_server(bound, accept_bound_tokens_as_bearer=True)
    with pytest.raises(InvalidTokenError, match="presented as bearer"):
        await with_dpop.authenticate(request("Bearer bound"))
    with pytest.raises(TypeError, match="must be a bool"):
        server(accept_bound_tokens_as_bearer=1)


async def test_dpop_needs_the_origin() -> None:
    key = generate_proof_key()
    rs = dpop_server(token("bound", confirmation=TokenConfirmation(jkt=key.jkt)), origin=None)
    proof = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")})
    with pytest.raises(ServerError, match="origin"):
        await rs.authenticate(request("DPoP bound", headers=(("dpop", proof),)))


async def test_dpop_url_option_and_nonce() -> None:
    key = generate_proof_key()
    bound = token("bound", confirmation=TokenConfirmation(jkt=key.jkt))
    nonce = DpopNonceOptions(issue=lambda: "n2", check=lambda value: value == "n1")
    rs = dpop_server(
        bound,
        origin=None,
        dpop=DpopOptions(replay_store=MemoryDpopReplayStore(), nonce=nonce, clock=ManualClock(NOW)),
        dpop_url=lambda _req, _ctx: "https://public.example/x",  # pyright: ignore[reportUnknownLambdaType]
    )
    stale = create_proof(
        key, {"htm": "GET", "htu": "https://public.example/x", "ath": ath("bound")}
    )
    with pytest.raises(UseDpopNonceError) as raised:
        await rs.authenticate(request("DPoP bound", headers=(("dpop", stale),)))
    assert raised.value.status == 401
    response = rs.handle_auth_error(raised.value)
    assert response.header("dpop-nonce") == "n2"
    assert 'error="use_dpop_nonce"' in (response.header("www-authenticate") or "")
    fresh = create_proof(
        key,
        {"htm": "GET", "htu": "https://public.example/x", "ath": ath("bound"), "nonce": "n1"},
    )
    assert await rs.authenticate(request("DPoP bound", headers=(("dpop", fresh),)))
    optional = DpopNonceOptions(issue=lambda: "n2", check=lambda _: False, required=lambda _: False)
    relaxed = dpop_server(
        bound,
        dpop=DpopOptions(
            replay_store=MemoryDpopReplayStore(), nonce=optional, clock=ManualClock(NOW)
        ),
    )
    plain = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")})
    assert await relaxed.authenticate(request("DPoP bound", headers=(("dpop", plain),)))


async def test_an_error_from_the_nonce_required_hook_is_not_reported_as_a_bad_proof() -> None:
    def required(_client: object) -> bool:
        raise InvalidRequestError("tenant header missing")

    key = generate_proof_key()
    nonce = DpopNonceOptions(issue=lambda: "n2", check=lambda _: True, required=required)
    rs = dpop_server(
        token("bound", confirmation=TokenConfirmation(jkt=key.jkt)),
        dpop=DpopOptions(replay_store=MemoryDpopReplayStore(), nonce=nonce, clock=ManualClock(NOW)),
    )
    proof = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")})
    with pytest.raises(InvalidRequestError, match="tenant header missing"):
        await rs.authenticate(request("DPoP bound", headers=(("dpop", proof),)))


async def test_dpop_proofs_are_judged_on_the_server_clock() -> None:
    key = generate_proof_key()
    bound = token(
        "bound",
        confirmation=TokenConfirmation(jkt=key.jkt),
        access_token_expires_at=None,
    )
    later = ManualClock(NOW + timedelta(hours=1))
    rs = dpop_server(bound, clock=later, dpop=DpopOptions(replay_store=MemoryDpopReplayStore()))
    proof = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")})
    with pytest.raises(InvalidDpopProofError, match="window"):
        await rs.authenticate(request("DPoP bound", headers=(("dpop", proof),)))


# ASGI middleware


async def call_asgi(
    app: Any,
    *,
    method: str = "GET",
    path: str = "/notes",
    headers: list[tuple[bytes, bytes]] | None = None,
    chunks: list[bytes] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    messages = [
        {"type": "http.request", "body": chunk, "more_body": index < len(chunks or [b""]) - 1}
        for index, chunk in enumerate(chunks or [b""])
    ]
    sent: list[Message] = []

    async def receive() -> Message:
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "method": method,
        "scheme": "https",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(b"host", b"api.example.com"), *(headers or [])],
        "server": ("api.example.com", 443),
    }
    await app(scope, receive, send)
    start = sent[0]
    response_headers = {
        bytes(name).decode(): bytes(value).decode() for name, value in start["headers"]
    }
    return start["status"], response_headers, b"".join(m.get("body", b"") for m in sent[1:])


def echo_app(seen: list[Any]) -> Any:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        received = b""
        while True:
            message = await receive()
            received += message.get("body", b"")
            if not message.get("more_body"):
                break
        seen.append((scope.get(ASGI_CONTEXT_KEY), received))
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    return app


async def test_asgi_middleware() -> None:
    seen: list[Any] = []
    rs = server(token())
    app = rs.asgi_middleware(echo_app(seen), scope=Scope("read"))
    status, headers, _ = await call_asgi(app)
    assert status == 401
    assert headers["www-authenticate"] == 'Bearer realm="Service"'
    status, headers, _ = await call_asgi(app, headers=[(b"authorization", b"Bearer nope")])
    assert status == 401
    assert 'error="invalid_token"' in headers["www-authenticate"]
    status, _, answer = await call_asgi(app, headers=[(b"authorization", b"Bearer token-1")])
    assert (status, answer) == (200, b"ok")
    assert isinstance(seen[0][0], AuthenticatedContext)
    admin = rs.asgi_middleware(echo_app(seen), scope=Scope("admin"))
    status, headers, _ = await call_asgi(admin, headers=[(b"authorization", b"Bearer token-1")])
    assert status == 403
    assert 'scope="admin"' in headers["www-authenticate"]


async def test_asgi_middleware_reads_and_replays_a_form_body() -> None:
    seen: list[Any] = []
    app = server(token()).asgi_middleware(echo_app(seen))
    form_type = [(b"content-type", b"application/x-www-form-urlencoded")]
    status, _, _ = await call_asgi(
        app, method="POST", headers=form_type, chunks=[b"access_token=tok", b"en-1&x=1"]
    )
    assert status == 200
    assert seen[-1][1] == b"access_token=token-1&x=1"
    big = [b"access_token=token-1&pad=", b"a" * 20_000, b"tail"]
    status, _, _ = await call_asgi(app, method="POST", headers=form_type, chunks=big)
    assert status == 401
    status, _, _ = await call_asgi(
        app,
        method="POST",
        headers=[*form_type, (b"authorization", b"Bearer token-1")],
        chunks=big,
    )
    assert status == 200
    assert seen[-1][1] == b"".join(big)
    status, _, _ = await call_asgi(
        app,
        method="POST",
        headers=[(b"content-type", b"application/json"), (b"authorization", b"Bearer token-1")],
        chunks=[b"{", b"}"],
    )
    assert status == 200
    assert seen[-1][1] == b"{}"


async def test_asgi_middleware_passes_other_scopes_and_refuses_malformed_requests() -> None:
    passed: list[str] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        passed.append(scope["type"])

    app = server(token()).asgi_middleware(inner)
    await app({"type": "lifespan"}, None, None)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    assert passed == ["lifespan"]
    status, _, answer = await call_asgi(
        app, headers=[(b"host", b"a"), (b"authorization", b"Bearer token-1")]
    )
    assert status == 400
    assert json.loads(answer) == {
        "error": "invalid_request",
        "error_description": "malformed request",
    }


async def test_asgi_middleware_stops_on_disconnect() -> None:
    sent: list[Message] = []

    async def receive() -> Message:
        return {"type": "http.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    app = server(token()).asgi_middleware(echo_app([]))
    scope = {
        "type": "http",
        "method": "POST",
        "scheme": "https",
        "path": "/",
        "query_string": b"",
        "headers": [(b"content-type", b"application/x-www-form-urlencoded")],
        "server": ("api.example.com", 443),
    }
    await app(scope, receive, send)
    assert sent == []


async def test_asgi_middleware_answers_in_problem_details() -> None:
    app = server(token(), error_format="problem-details").asgi_middleware(echo_app([]))
    status, headers, answer = await call_asgi(app, headers=[(b"authorization", b"Bearer x")])
    assert status == 401
    assert headers["content-type"] == "application/problem+json"
    assert json.loads(answer)["error"] == "invalid_token"


async def test_asgi_middleware_reads_a_form_body_exactly_at_the_cap() -> None:
    seen: list[Any] = []
    form_type = [(b"content-type", b"application/x-www-form-urlencoded")]
    prefix = b"access_token=token-1&pad="
    exact = prefix + b"a" * (100 - len(prefix))
    app = server(token(), max_token_body_bytes=100).asgi_middleware(echo_app(seen))
    status, _, _ = await call_asgi(app, method="POST", headers=form_type, chunks=[exact])
    assert status == 200
    assert seen[-1][1] == exact
    status, _, _ = await call_asgi(app, method="POST", headers=form_type, chunks=[exact + b"a"])
    assert status == 401


async def test_asgi_middleware_refuses_a_replayed_dpop_proof_and_asks_for_a_nonce() -> None:
    key = generate_proof_key()
    bound = token("bound", confirmation=TokenConfirmation(jkt=key.jkt))
    rs = dpop_server(bound)
    app = rs.asgi_middleware(echo_app([]))
    proof = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")}).encode()
    headers = [(b"authorization", b"DPoP bound"), (b"dpop", proof)]
    assert (await call_asgi(app, headers=headers))[0] == 200
    status, answer_headers, _ = await call_asgi(app, headers=headers)
    assert status == 401
    assert 'error="invalid_dpop_proof"' in answer_headers["www-authenticate"]
    nonce = DpopNonceOptions(issue=lambda: "n2", check=lambda _: False)
    noncing = dpop_server(
        bound,
        dpop=DpopOptions(replay_store=MemoryDpopReplayStore(), nonce=nonce, clock=ManualClock(NOW)),
    ).asgi_middleware(echo_app([]))
    fresh = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")}).encode()
    status, answer_headers, _ = await call_asgi(
        noncing, headers=[(b"authorization", b"DPoP bound"), (b"dpop", fresh)]
    )
    assert status == 401
    assert answer_headers["dpop-nonce"] == "n2"


async def websocket_call(
    app: Any, headers: list[tuple[bytes, bytes]], *, extension: bool
) -> list[Message]:
    sent: list[Message] = []
    incoming: list[Message] = [{"type": "websocket.connect"}]

    async def receive() -> Message:
        return incoming.pop(0) if incoming else {"type": "websocket.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    scope: dict[str, Any] = {
        "type": "websocket",
        "scheme": "wss",
        "path": "/ws",
        "raw_path": b"/ws",
        "query_string": b"",
        "headers": [(b"host", b"api.example.com"), *headers],
        "server": ("api.example.com", 443),
        "extensions": {"websocket.http.response": {}} if extension else {},
    }
    await app(scope, receive, send)
    return sent


def websocket_app(seen: list[Any]) -> Any:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        message = await receive()
        seen.append((message["type"], scope.get(ASGI_CONTEXT_KEY)))
        await send({"type": "websocket.accept"})

    return app


async def test_asgi_middleware_authenticates_websocket_handshakes() -> None:
    seen: list[Any] = []
    app = server(token()).asgi_middleware(websocket_app(seen))
    sent = await websocket_call(app, [], extension=True)
    assert sent[0]["type"] == "websocket.http.response.start"
    assert sent[0]["status"] == 401
    assert (b"www-authenticate", b'Bearer realm="Service"') in sent[0]["headers"]
    assert sent[1]["type"] == "websocket.http.response.body"
    sent = await websocket_call(app, [(b"authorization", b"Bearer nope")], extension=False)
    assert sent == [{"type": "websocket.close", "code": 1008}]
    assert seen == []
    sent = await websocket_call(app, [(b"authorization", b"Bearer token-1")], extension=False)
    assert sent == [{"type": "websocket.accept"}]
    assert seen[0][0] == "websocket.connect"
    assert isinstance(seen[0][1], AuthenticatedContext)


async def test_asgi_middleware_ignores_a_websocket_that_disconnects_first() -> None:
    sent: list[Message] = []

    async def receive() -> Message:
        return {"type": "websocket.disconnect"}

    async def send(message: Message) -> None:
        sent.append(message)

    app = server(token()).asgi_middleware(websocket_app([]))
    await app({"type": "websocket", "headers": []}, receive, send)
    assert sent == []


async def test_refuses_coroutine_scope_satisfies_and_dpop_url() -> None:
    async def predicate(_granted: Scope, _required: Scope) -> bool:
        return True

    rs = server(token(), scope_satisfies=predicate)  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="plain function"):
        rs.scope_satisfies(Scope("a"), Scope("b"))
    key = generate_proof_key()

    async def url(_req: Request, _ctx: Any) -> str:
        return URL

    dpop = dpop_server(
        token("bound", confirmation=TokenConfirmation(jkt=key.jkt)),
        origin=None,
        dpop_url=url,
    )
    proof = create_proof(key, {"htm": "GET", "htu": URL, "ath": ath("bound")})
    with pytest.raises(TypeError, match="plain function"):
        await dpop.authenticate(request("DPoP bound", headers=(("dpop", proof),)))


async def test_accepts_a_plain_resolve() -> None:
    services = ResourceServerServices(token_service=Tokens({"token-1": token()}))
    rs = ResourceServer(
        resolve=lambda _: ResourceServerContext(services=services), clock=ManualClock(NOW)
    )
    assert await rs.authenticate(request())


def test_authorization_refuses_a_single_string() -> None:
    with pytest.raises(TypeError, match="not one string"):
        Authorization(roles="admin")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="not one string"):
        Authorization(permissions="p")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="not one string"):
        OrganizationContext(id="o", roles="owner")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]

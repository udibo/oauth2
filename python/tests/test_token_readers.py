"""The resource server's token readers: JWKS, introspection and combined."""

from __future__ import annotations

import asyncio
import base64
import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, cast

import pytest

from tests._shared import vector
from udibo.oauth2 import (
    ActorClaim,
    Client,
    IntrospectionResponse,
    Scope,
    Secret,
    ServerError,
    TemporarilyUnavailableError,
    TokenConfirmation,
    User,
)
from udibo.oauth2._crypto import jose
from udibo.oauth2.http import Request, Response
from udibo.oauth2.server import (
    DEFAULT_JWKS_MAX_STALE,
    CombinedTokenReader,
    IntrospectionTokenReader,
    JwksTokenReader,
    JwtAccessTokenClaims,
    normalize_type,
)
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.transport import (
    HttpLimits,
    ResponseTooLargeError,
    TransportError,
    TransportTimeoutError,
)

JWS: Any = vector("jws.json")
ISSUER = "https://auth.example.com"
AUDIENCE = "https://api.example.com"
JWKS_URI = f"{ISSUER}/jwks"
NOW = datetime(2026, 1, 1, tzinfo=UTC)
CLIENT = Client(id="client-1", grants=("client_credentials",))
USER = User(id="user-1")

Handler = Callable[[Request], Response | Awaitable[Response]]


@dataclass
class FakeTransport:
    """Answers requests from a table of handlers, recording each request."""

    routes: dict[str, Handler] = field(default_factory=lambda: {})
    requests: list[Request] = field(default_factory=lambda: [])
    limits: list[HttpLimits] = field(default_factory=lambda: [])

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        self.requests.append(request)
        self.limits.append(limits)
        handler = self.routes.get(request.url)
        if handler is None:
            return Response(status=404)
        result = handler(request)
        if isinstance(result, Response):
            return result
        return await result

    def count(self, url: str) -> int:
        return sum(1 for request in self.requests if request.url == url)


def json_response(value: object, status: int = 200) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/json"),),
        body=json.dumps(value).encode(),
    )


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def public(jwk: Mapping[str, Any]) -> dict[str, Any]:
    private = {"d", "p", "q", "dp", "dq", "qi", "priv"}
    return {name: value for name, value in jwk.items() if name not in private}


def claims(**overrides: object) -> dict[str, object]:
    now = int(NOW.timestamp())
    base: dict[str, object] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-1",
        "client_id": "client-1",
        "iat": now - 60,
        "exp": now + 3600,
        "jti": "token-1",
        "scope": "read write",
    }
    base.update(overrides)
    return {name: value for name, value in base.items() if value is not _DROP}


_DROP = object()

ES_A = jose.generate_signing_key("ES256")
ES_B = jose.generate_signing_key("ES256")
RS = jose.import_signing_key_jwk(JWS["keys"]["rs256-a"])


def sign(key: jose.SigningKey, payload: Mapping[str, object], **header: object) -> str:
    return jose.sign_jwt(key, payload, {"typ": "at+jwt", **header})


def keys_response(*keys: Mapping[str, object]) -> Response:
    return json_response({"keys": [dict(key) for key in keys]})


class Raising:
    def __init__(self, error: BaseException) -> None:
        self.error = error

    async def send(self, request: Request, limits: HttpLimits, /) -> Response:
        raise self.error


def reader(
    transport: FakeTransport | Raising,
    clock: ManualClock | None = None,
    **options: Any,
) -> JwksTokenReader[Client, User]:
    def get_client(_: JwtAccessTokenClaims) -> Client:
        return CLIENT

    def get_user(found: JwtAccessTokenClaims) -> User | None:
        return USER if found.get("sub") == "user-1" else None

    settings: dict[str, Any] = {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "jwks_uri": JWKS_URI,
        "get_client": get_client,
        "get_user": get_user,
        "clock": clock or ManualClock(NOW),
        "transport": transport,
    }
    settings.update(options)
    return JwksTokenReader(**settings)


def published(*keys: jose.SigningKey) -> FakeTransport:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(*(key.public_jwk for key in keys))
    return transport


# The shared jws.json vectors


@pytest.mark.parametrize("case", JWS["verify"], ids=[case["name"] for case in JWS["verify"]])
async def test_jws_vectors_accepted(case: dict[str, Any]) -> None:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(public(JWS["keys"][case["key"]]))
    clock = ManualClock(datetime.fromtimestamp(JWS["now"], UTC))
    token = await reader(
        transport,
        clock,
        issuer=JWS["issuer"],
        audience=JWS["audience"],
        clock_skew=timedelta(0),
    ).get_token(case["token"])
    assert (token is not None) == case["accepted"]


# Accepting


async def test_accepts_an_es256_token_signed_by_a_published_key() -> None:
    jwt = sign(ES_A, claims())
    token = await reader(published(ES_A)).get_token(jwt)
    assert token is not None
    assert token.access_token.expose() == jwt
    assert token.client is CLIENT
    assert token.user is USER
    assert token.scope == Scope("read write")
    assert token.access_token_expires_at == NOW + timedelta(hours=1)
    assert token.claims is not None
    assert token.claims["jti"] == "token-1"
    assert token.actor is None
    assert token.confirmation is None


async def test_treats_the_placeholder_as_no_token_without_fetching_keys() -> None:
    transport = published(ES_A)
    assert await reader(transport).get_token("[REDACTED]") is None
    assert transport.requests == []


async def test_reads_the_actor_chain_and_the_confirmation() -> None:
    act = {"sub": "agent", "client_id": "c2", "act": {"sub": "root", "client_id": "c3"}}
    jwt = sign(ES_A, claims(act=act, cnf={"jkt": "thumb"}))
    token = await reader(published(ES_A)).get_token(jwt)
    assert token is not None
    assert token.actor == ActorClaim(
        sub="agent", client_id="c2", act=ActorClaim(sub="root", client_id="c3")
    )
    assert token.confirmation == TokenConfirmation(jkt="thumb")


@pytest.mark.parametrize(
    "extra",
    [
        {"act": {"sub": "agent"}},
        {"act": None},
        {"act": {"sub": "a", "client_id": "b", "act": "x"}},
        {"cnf": {"jkt": ""}},
        {"cnf": "x"},
        {"cnf": None},
        {"cnf": {}},
    ],
)
async def test_refuses_a_malformed_actor_or_confirmation(extra: dict[str, object]) -> None:
    assert await reader(published(ES_A)).get_token(sign(ES_A, claims(**extra))) is None


async def test_refuses_an_actor_chain_deeper_than_eight() -> None:
    act: dict[str, object] = {"sub": "s", "client_id": "c"}
    for _ in range(8):
        act = {"sub": "s", "client_id": "c", "act": act}
    assert await reader(published(ES_A)).get_token(sign(ES_A, claims(act=act))) is None


async def test_accepts_rs256_and_an_rsa_key_published_without_an_alg() -> None:
    assert await reader(published(RS)).get_token(sign(RS, claims())) is not None
    no_alg = {name: value for name, value in RS.public_jwk.items() if name != "alg"}
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(no_alg)
    assert await reader(transport).get_token(sign(RS, claims())) is not None


async def test_accepts_a_token_without_a_kid_by_trying_every_compatible_key() -> None:
    payload = claims()
    jwt = sign(ES_B, payload, kid=None)
    header = json.loads(base64.urlsafe_b64decode(jwt.split(".")[0] + "=="))
    assert header["kid"] is None
    # A null kid is no kid: the reader tries every key.
    token = await reader(published(ES_A, ES_B)).get_token(jwt)
    assert token is not None


@pytest.mark.parametrize(
    ("aud", "configured"),
    [
        ([AUDIENCE, "other"], AUDIENCE),
        ("https://b.example", ["https://a.example", "https://b.example"]),
    ],
)
async def test_accepts_matching_audiences(aud: object, configured: object) -> None:
    jwt = sign(ES_A, claims(aud=aud))
    assert await reader(published(ES_A), audience=configured).get_token(jwt) is not None


@pytest.mark.parametrize(
    ("typ", "types", "accepted"),
    [
        ("application/at+jwt", ("at+jwt",), True),
        ("AT+JWT", ("at+jwt",), True),
        ("JWT", ("at+jwt",), False),
        ("JWT", ("jwt",), True),
        ("anything", (), True),
        (None, ("at+jwt",), False),
    ],
)
async def test_checks_the_typ_header(typ: object, types: tuple[str, ...], accepted: bool) -> None:
    jwt = sign(ES_A, claims(), typ=typ)
    token = await reader(published(ES_A), types=types).get_token(jwt)
    assert (token is not None) == accepted


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ({"scope": _DROP, "scp": ["read", "write"]}, Scope("read write")),
        ({"scope": _DROP, "scp": "read"}, Scope("read")),
        ({"scope": _DROP}, None),
        ({"scope": "", "scp": ["admin"]}, Scope()),
        ({"scope": _DROP, "scp": []}, Scope()),
        ({"scope": _DROP, "scp": ""}, Scope()),
    ],
)
async def test_reads_the_scope(extra: dict[str, object], expected: Scope | None) -> None:
    token = await reader(published(ES_A)).get_token(sign(ES_A, claims(**extra)))
    assert token is not None
    assert token.scope == expected


@pytest.mark.parametrize("extra", [{"scope": "a  b"}, {"scope": _DROP, "scp": ["a", 1]}])
async def test_refuses_a_malformed_scope(extra: dict[str, object]) -> None:
    assert await reader(published(ES_A)).get_token(sign(ES_A, claims(**extra))) is None


async def test_awaits_async_mappers_and_omits_the_user_without_get_user() -> None:
    async def get_client(_: JwtAccessTokenClaims) -> Client:
        await asyncio.sleep(0)
        return CLIENT

    token = await reader(published(ES_A), get_client=get_client, get_user=None).get_token(
        sign(ES_A, claims())
    )
    assert token is not None
    assert token.client is CLIENT
    assert token.user is None


async def test_reads_vendor_client_and_token_id_claims() -> None:
    jwt = sign(ES_A, claims(client_id=_DROP, jti=_DROP, azp="client-1", uti="u"))
    assert await reader(published(ES_A)).get_token(jwt) is None
    accepted = reader(published(ES_A), client_id_claim="azp", token_id_claim="uti")
    assert await accepted.get_token(jwt) is not None


# Refusing


@pytest.mark.parametrize(
    "extra",
    [
        {"iss": "https://evil.example"},
        {"iss": _DROP},
        {"iss": [ISSUER]},
        {"aud": "https://other.example"},
        {"aud": _DROP},
        {"aud": [1, None]},
        {"exp": int(NOW.timestamp()) - 31},
        {"exp": _DROP},
        {"exp": "9999999999"},
        {"exp": None},
        {"nbf": int(NOW.timestamp()) + 31},
        {"nbf": "0"},
        {"nbf": None},
        {"sub": _DROP},
        {"sub": ""},
        {"client_id": _DROP},
        {"jti": _DROP},
        {"jti": 7},
        {"iat": _DROP},
        {"iat": "1"},
        {"nonce": "n"},
        {"at_hash": "h"},
        {"c_hash": None},
        {"s_hash": "h"},
        {"exp": 1e300},
    ],
    ids=repr,
)
async def test_refuses_invalid_claims(extra: dict[str, object]) -> None:
    assert await reader(published(ES_A)).get_token(sign(ES_A, claims(**extra))) is None


async def test_accepts_auth_time_acr_and_amr() -> None:
    jwt = sign(ES_A, claims(auth_time=1, acr="1", amr=["pwd"]))
    assert await reader(published(ES_A)).get_token(jwt) is not None


@pytest.mark.parametrize(
    ("skew", "exp_offset", "nbf_offset", "accepted"),
    [
        (30, -29, None, True),
        (30, -30, None, False),
        (30, None, 30, True),
        (30, None, 31, False),
        (0, 0, None, False),
        (0, 1, None, True),
        (0.5, 0, None, True),
        (0, None, 0, True),
        (0, None, 1, False),
        (10**9, -(10**8), None, True),
    ],
)
async def test_clock_skew_boundaries(
    skew: float, exp_offset: int | None, nbf_offset: int | None, accepted: bool
) -> None:
    now = int(NOW.timestamp())
    extra: dict[str, object] = {}
    if exp_offset is not None:
        extra["exp"] = now + exp_offset
    if nbf_offset is not None:
        extra["nbf"] = now + nbf_offset
    token = await reader(published(ES_A), clock_skew=timedelta(seconds=skew)).get_token(
        sign(ES_A, claims(**extra))
    )
    assert (token is not None) == accepted


def forge(header: dict[str, object], payload: dict[str, object], signature: bytes = b"") -> str:
    return ".".join(
        [b64(json.dumps(header).encode()), b64(json.dumps(payload).encode()), b64(signature)]
    )


async def test_rejects_malformed_tokens_without_touching_the_network() -> None:
    transport = published(ES_A)
    for value in ["", "a.b", "a.b.c", "x" * 10, "a.b.c.d", sign(ES_A, claims()) + "="]:
        assert await reader(transport).get_token(value) is None
    assert transport.requests == []


async def test_rejects_unsigned_hs256_crit_and_disallowed_algorithms() -> None:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(
        {"kty": "oct", "k": b64(b"secret"), "alg": "HS256"}, ES_A.public_jwk
    )
    r = reader(transport)
    assert await r.get_token(forge({"alg": "none", "typ": "at+jwt"}, claims())) is None
    assert await r.get_token(forge({"alg": "HS256", "typ": "at+jwt"}, claims(), b"x" * 32)) is None
    assert await r.get_token(sign(ES_A, claims(), crit=["exp"])) is None
    only_rs = reader(published(ES_A), algorithms=["RS256"])
    assert await only_rs.get_token(sign(ES_A, claims())) is None


async def test_rejects_a_header_alg_the_published_key_does_not_carry() -> None:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response({**ES_A.public_jwk, "alg": "ES384"})
    assert await reader(transport).get_token(sign(ES_A, claims())) is None


def _answer_keys(jwk: Mapping[str, object], _: Request) -> Response:
    return keys_response(jwk)


async def test_ignores_keys_for_encryption_or_without_verify() -> None:
    extras: list[dict[str, object]] = [
        {"use": "enc"},
        {"key_ops": ["encrypt"]},
        {"key_ops": "verify"},
        {"use": None},
    ]
    for extra in extras:
        jwk = {**ES_A.public_jwk, **extra}
        transport = FakeTransport()
        transport.routes[JWKS_URI] = partial(_answer_keys, jwk)
        assert await reader(transport).get_token(sign(ES_A, claims())) is None


async def test_skips_unusable_keys_and_uses_the_rest() -> None:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(
        {"kty": "OKP", "crv": "Ed25519", "x": "AA", "kid": ES_A.kid},
        {**ES_A.public_jwk, "x": "not-a-point"},
        {"kty": "EC", "crv": "P-256", "kid": ES_A.kid},
        ES_A.public_jwk,
    )
    assert await reader(transport).get_token(sign(ES_A, claims())) is not None


async def test_drops_keys_whose_members_have_the_wrong_types() -> None:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: json_response(
        {"keys": cast("list[object]", [1, "x", None, [], {**dict(ES_A.public_jwk), "kid": 7}])}
    )
    # A kid that is not a string is no kid: the key does not match a token's kid.
    assert await reader(transport).get_token(sign(ES_A, claims())) is None
    assert await reader(transport).get_token(sign(ES_A, claims(), kid=None)) is not None


async def test_rejects_a_token_signed_by_an_unpublished_key_without_refetching() -> None:
    transport = published(ES_A)
    forged = sign(ES_B, claims(), kid=ES_A.kid)
    r = reader(transport)
    assert await r.get_token(forged) is None
    assert transport.count(JWKS_URI) == 1


async def test_refuses_akp_keys_without_alg_and_mismatched_levels() -> None:
    mldsa44 = jose.generate_signing_key("ML-DSA-44")
    mldsa65 = jose.generate_signing_key("ML-DSA-65")
    no_alg = {k: v for k, v in mldsa44.public_jwk.items() if k != "alg"}
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(no_alg)
    assert await reader(transport).get_token(sign(mldsa44, claims())) is None
    assert await reader(published(mldsa44)).get_token(sign(mldsa44, claims())) is not None
    only44 = reader(published(mldsa44), algorithms=["ML-DSA-44"])
    assert await only44.get_token(sign(mldsa44, claims())) is not None
    without = reader(published(mldsa44), algorithms=["ES256"])
    assert await without.get_token(sign(mldsa44, claims())) is None
    relabelled = sign(mldsa65, claims(), kid=mldsa44.kid, alg="ML-DSA-44")
    assert await reader(published(mldsa44)).get_token(relabelled) is None
    es_as_mldsa = sign(ES_A, claims(), alg="ML-DSA-44")
    assert await reader(published(ES_A)).get_token(es_as_mldsa) is None


# Caching and refreshing


async def test_fetches_the_jwks_once_and_serves_later_tokens_from_cache() -> None:
    transport = published(ES_A)
    r = reader(transport)
    for _ in range(3):
        assert await r.get_token(sign(ES_A, claims())) is not None
    assert transport.count(JWKS_URI) == 1


async def test_refreshes_a_stale_key_set_within_the_request() -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    r = reader(transport, clock)
    assert await r.get_token(sign(ES_A, claims())) is not None
    clock.advance(timedelta(minutes=11))
    assert await r.get_token(sign(ES_A, claims())) is not None
    assert transport.count(JWKS_URI) == 2


async def test_refetches_on_every_read_when_the_cache_age_is_zero() -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    r = reader(transport, clock, cache_max_age=timedelta(0), min_fetch_interval=timedelta(0))
    for _ in range(3):
        clock.advance(timedelta(milliseconds=1))
        assert await r.get_token(sign(ES_A, claims())) is not None
    assert transport.count(JWKS_URI) == 3


async def test_refetches_once_when_a_token_names_an_unknown_kid() -> None:
    clock = ManualClock(NOW)
    keys = [ES_A]
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: keys_response(*(key.public_jwk for key in keys))
    r = reader(transport, clock)
    assert await r.get_token(sign(ES_A, claims())) is not None
    keys.append(ES_B)
    clock.advance(timedelta(seconds=31))
    assert await r.get_token(sign(ES_B, claims())) is not None
    assert transport.count(JWKS_URI) == 2


async def test_does_not_refetch_for_unknown_kids_within_the_minimum_interval() -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    r = reader(transport, clock)
    assert await r.get_token(sign(ES_A, claims())) is not None
    for _ in range(3):
        assert await r.get_token(sign(ES_B, claims())) is None
    assert transport.count(JWKS_URI) == 1
    clock.advance(timedelta(seconds=31))
    assert await r.get_token(sign(ES_B, claims())) is None
    assert transport.count(JWKS_URI) == 2


async def test_refetches_and_throttles_for_a_kid_less_token() -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    r = reader(transport, clock)
    assert await r.get_token(sign(ES_A, claims())) is not None
    clock.advance(timedelta(seconds=31))
    assert await r.get_token(sign(ES_B, claims(), kid=None)) is None
    assert transport.count(JWKS_URI) == 2
    assert await r.get_token(sign(ES_B, claims(), kid=None)) is None
    assert transport.count(JWKS_URI) == 2


def gated_transport(*keys: jose.SigningKey) -> tuple[FakeTransport, asyncio.Event]:
    gate = asyncio.Event()

    async def slow(_: Request) -> Response:
        await gate.wait()
        return keys_response(*(key.public_jwk for key in keys))

    transport = FakeTransport()
    transport.routes[JWKS_URI] = slow
    return transport, gate


async def test_dedupes_concurrent_fetches() -> None:
    transport, gate = gated_transport(ES_A, ES_B)
    r = reader(transport)
    calls = [asyncio.ensure_future(r.get_token(sign(ES_A, claims()))) for _ in range(5)]
    await asyncio.sleep(0.01)
    gate.set()
    assert all(token is not None for token in await asyncio.gather(*calls))
    assert transport.count(JWKS_URI) == 1


@pytest.mark.parametrize("cancelled", [False, True])
async def test_serves_cached_keys_while_one_caller_refreshes_them(cancelled: bool) -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    r = reader(transport, clock)
    valid = sign(ES_A, claims())
    assert await r.get_token(valid) is not None
    clock.advance(timedelta(minutes=11))
    held, gate = gated_transport(ES_B)
    transport.routes = held.routes

    refresher = asyncio.ensure_future(r.get_token(valid))
    await asyncio.sleep(0.01)
    if cancelled:
        refresher.cancel()
    for _ in range(5):
        assert await asyncio.wait_for(r.get_token(valid), 1) is not None
    rotated = asyncio.ensure_future(r.get_token(sign(ES_B, claims())))
    await asyncio.sleep(0.01)
    assert not rotated.done()
    gate.set()
    # An unknown kid waits for the refresh in flight, and a withdrawn key stops with it.
    assert await rotated is not None
    if not cancelled:
        assert await refresher is None
    assert await r.get_token(valid) is None
    assert transport.count(JWKS_URI) == 2


async def test_does_not_serve_keys_that_pass_max_stale_during_anothers_refresh() -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    r = reader(transport, clock)
    late = sign(ES_A, claims(exp=int(NOW.timestamp()) + 200_000))
    assert await r.get_token(late) is not None
    clock.advance(DEFAULT_JWKS_MAX_STALE)
    gate = asyncio.Event()

    async def down(_: Request) -> Response:
        await gate.wait()
        return Response(status=503)

    transport.routes[JWKS_URI] = down
    refresher = asyncio.ensure_future(r.get_token(late))
    await asyncio.sleep(0.01)
    assert await asyncio.wait_for(r.get_token(late), 1) is not None
    clock.advance(timedelta(seconds=1))
    waiter = asyncio.ensure_future(r.get_token(late))
    await asyncio.sleep(0.01)
    assert not waiter.done()
    gate.set()
    for refused in (refresher, waiter):
        with pytest.raises(TemporarilyUnavailableError):
            await refused
    assert transport.count(JWKS_URI) == 2


async def test_a_cancelled_caller_does_not_cancel_the_shared_fetch() -> None:
    transport, gate = gated_transport(ES_A)
    r = reader(transport)
    first = asyncio.ensure_future(r.get_token(sign(ES_A, claims())))
    second = asyncio.ensure_future(r.get_token(sign(ES_A, claims())))
    await asyncio.sleep(0.01)
    first.cancel()
    await asyncio.sleep(0)
    gate.set()
    assert await second is not None
    assert first.cancelled()
    assert transport.count(JWKS_URI) == 1


async def test_a_caller_arriving_after_another_is_cancelled_shares_the_fetch() -> None:
    transport, gate = gated_transport(ES_A)
    r = reader(transport)
    first = asyncio.ensure_future(r.get_token(sign(ES_A, claims())))
    await asyncio.sleep(0.01)
    first.cancel()
    second = asyncio.ensure_future(r.get_token(sign(ES_A, claims())))
    await asyncio.sleep(0)
    gate.set()
    assert await second is not None
    assert first.cancelled()
    assert transport.count(JWKS_URI) == 1


async def test_a_disconnecting_caller_does_not_lock_out_a_cold_reader() -> None:
    transport, gate = gated_transport(ES_A)
    r = reader(transport)
    first = asyncio.ensure_future(r.get_token(sign(ES_A, claims())))
    await asyncio.sleep(0.01)
    first.cancel()
    await asyncio.sleep(0.01)
    gate.set()
    await asyncio.sleep(0.01)
    # The fetch ran to completion although nobody waited for it.
    assert await r.get_token(sign(ES_A, claims())) is not None
    assert transport.count(JWKS_URI) == 1


async def test_keeps_serving_cached_keys_when_a_refresh_fails() -> None:
    clock = ManualClock(NOW)
    up = [True]
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: (
        keys_response(ES_A.public_jwk) if up[0] else Response(status=503)
    )
    r = reader(transport, clock)
    assert await r.get_token(sign(ES_A, claims())) is not None
    up[0] = False
    clock.advance(timedelta(minutes=11))
    assert await r.get_token(sign(ES_A, claims())) is not None
    assert transport.count(JWKS_URI) == 2


async def test_drops_cached_keys_once_refreshes_have_failed_for_max_stale() -> None:
    clock = ManualClock(NOW)
    up = [True]
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: (
        keys_response(ES_A.public_jwk) if up[0] else Response(status=503)
    )
    r = reader(transport, clock)
    late = claims(exp=int(NOW.timestamp()) + 200_000)
    assert await r.get_token(sign(ES_A, late)) is not None
    up[0] = False
    clock.advance(DEFAULT_JWKS_MAX_STALE)
    assert await r.get_token(sign(ES_A, late)) is not None
    clock.advance(timedelta(seconds=1))
    with pytest.raises(TemporarilyUnavailableError):
        await r.get_token(sign(ES_A, late))
    up[0] = True
    clock.advance(timedelta(seconds=31))
    assert await r.get_token(sign(ES_A, late)) is not None


async def test_refuses_keys_that_pass_max_stale_during_a_failed_refresh() -> None:
    clock = ManualClock(NOW)
    up = [True]

    def jwks(_: object) -> Response:
        if up[0]:
            return keys_response(ES_A.public_jwk)
        clock.advance(timedelta(seconds=5))
        return Response(status=503)

    transport = FakeTransport()
    transport.routes[JWKS_URI] = jwks
    r = reader(transport, clock)
    late = claims(exp=int(NOW.timestamp()) + 200_000)
    assert await r.get_token(sign(ES_A, late)) is not None
    up[0] = False
    clock.advance(DEFAULT_JWKS_MAX_STALE - timedelta(seconds=1))
    with pytest.raises(TemporarilyUnavailableError):
        await r.get_token(sign(ES_A, late))


async def test_keeps_serving_cached_keys_with_an_unbounded_max_stale() -> None:
    clock = ManualClock(NOW)
    up = [True]
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: (
        keys_response(ES_A.public_jwk) if up[0] else Response(status=503)
    )
    r = reader(transport, clock, max_stale=timedelta.max)
    late = claims(exp=int(NOW.timestamp()) + 3_000_000)
    assert await r.get_token(sign(ES_A, late)) is not None
    up[0] = False
    clock.advance(timedelta(days=30))
    assert await r.get_token(sign(ES_A, late)) is not None


def test_refuses_a_negative_max_stale() -> None:
    with pytest.raises(ValueError, match="max_stale must not be negative"):
        reader(FakeTransport(), max_stale=timedelta(seconds=-1))


def test_refuses_a_max_stale_shorter_than_the_minimum_fetch_interval() -> None:
    with pytest.raises(ValueError, match="max_stale must be at least min_fetch_interval"):
        reader(FakeTransport(), max_stale=timedelta(seconds=29))
    reader(FakeTransport(), max_stale=timedelta(seconds=30))


async def test_does_not_retry_a_failed_fetch_within_the_minimum_interval() -> None:
    clock = ManualClock(NOW)
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: Response(status=503)
    r = reader(transport, clock)
    with pytest.raises(TemporarilyUnavailableError):
        await r.get_token(sign(ES_A, claims()))
    with pytest.raises(TemporarilyUnavailableError, match="jwks is unavailable"):
        await r.get_token(sign(ES_A, claims()))
    assert transport.count(JWKS_URI) == 1
    clock.advance(timedelta(seconds=31))
    transport.routes[JWKS_URI] = lambda _: keys_response(ES_A.public_jwk)
    assert await r.get_token(sign(ES_A, claims())) is not None


# Fetch failures


@pytest.mark.parametrize(
    "error",
    [TransportError("down"), TransportTimeoutError("slow"), OSError("x"), RuntimeError("x")],
)
async def test_an_unreachable_endpoint_is_temporarily_unavailable(error: Exception) -> None:
    r = reader(Raising(error))
    with pytest.raises(TemporarilyUnavailableError) as raised:
        await r.get_token(sign(ES_A, claims()))
    assert raised.value.__cause__ is error


@pytest.mark.parametrize(
    ("response", "error", "message"),
    [
        (Response(status=503), TemporarilyUnavailableError, "HTTP 503"),
        (Response(status=404), ServerError, "HTTP 404"),
        (Response(status=302, headers=(("location", "https://x"),)), ServerError, "HTTP 302"),
        (json_response(None), ServerError, "no `keys` array"),
        (json_response({"keys": {}}), ServerError, "no `keys` array"),
        (json_response([]), ServerError, "no `keys` array"),
        (Response(status=200, body=b"<html>"), ServerError, "not JSON"),
        (Response(status=200, body=b"x" * 300_000), ServerError, "exceeded 262144"),
    ],
)
async def test_jwks_failures(response: Response, error: type[Exception], message: str) -> None:
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: response
    with pytest.raises(error, match=message):
        await reader(transport).get_token(sign(ES_A, claims()))


async def test_a_transport_refusing_a_large_body_is_a_server_error() -> None:
    r = reader(Raising(ResponseTooLargeError(5)))
    with pytest.raises(ServerError, match="exceeded"):
        await r.get_token(sign(ES_A, claims()))


async def test_sends_the_limits_and_applies_the_deadline_around_any_transport() -> None:
    async def hang(_: Request) -> Response:
        await asyncio.sleep(10)
        raise AssertionError

    transport = FakeTransport()
    transport.routes[JWKS_URI] = hang
    r = reader(transport, fetch_timeout=timedelta(milliseconds=20), max_response_bytes=1000)
    with pytest.raises(TemporarilyUnavailableError):
        await r.get_token(sign(ES_A, claims()))
    assert transport.limits == [
        HttpLimits(timeout=timedelta(seconds=0.02), max_response_bytes=1000)
    ]
    assert transport.requests[0].header("accept") == "application/json"
    assert transport.requests[0].method == "GET"


async def test_accepts_a_key_set_over_the_default_cap_when_allowed() -> None:
    padding = [{"kty": "oct", "k": "A" * 1000, "kid": str(i)} for i in range(300)]
    transport = FakeTransport()
    transport.routes[JWKS_URI] = lambda _: json_response(
        {"keys": [*padding, dict(ES_A.public_jwk)]}
    )
    with pytest.raises(ServerError):
        await reader(transport).get_token(sign(ES_A, claims()))
    big = reader(transport, max_response_bytes=1_000_000)
    assert await big.get_token(sign(ES_A, claims())) is not None


# Discovery


def discovery(transport: FakeTransport, url: str, document: object, status: int = 200) -> None:
    transport.routes[url] = lambda _: json_response(document, status)


async def test_discovers_the_jwks_uri_and_reuses_it() -> None:
    clock = ManualClock(NOW)
    transport = published(ES_A)
    discovery(
        transport,
        f"{ISSUER}/.well-known/oauth-authorization-server",
        {"issuer": ISSUER, "jwks_uri": JWKS_URI},
    )
    r = reader(transport, clock, jwks_uri=None)
    assert await r.get_token(sign(ES_A, claims())) is not None
    clock.advance(timedelta(minutes=11))
    assert await r.get_token(sign(ES_A, claims())) is not None
    assert transport.count(f"{ISSUER}/.well-known/oauth-authorization-server") == 1
    assert transport.count(JWKS_URI) == 2


async def test_falls_back_to_openid_configuration() -> None:
    transport = published(ES_A)
    discovery(
        transport,
        f"{ISSUER}/.well-known/openid-configuration",
        {"issuer": ISSUER, "jwks_uri": JWKS_URI},
    )
    assert await reader(transport, jwks_uri=None).get_token(sign(ES_A, claims())) is not None
    assert [request.url for request in transport.requests] == [
        f"{ISSUER}/.well-known/oauth-authorization-server",
        f"{ISSUER}/.well-known/openid-configuration",
        JWKS_URI,
    ]


async def test_discovery_urls_for_an_issuer_with_a_path() -> None:
    issuer = "https://auth.example.com/tenant/"
    transport = FakeTransport()
    r = reader(transport, issuer=issuer, jwks_uri=None)
    with pytest.raises(ServerError):
        await r.get_token(sign(ES_A, claims(iss=issuer)))
    assert [request.url for request in transport.requests] == [
        "https://auth.example.com/.well-known/oauth-authorization-server/tenant",
        "https://auth.example.com/.well-known/openid-configuration/tenant",
        "https://auth.example.com/tenant/.well-known/openid-configuration",
    ]


@pytest.mark.parametrize(
    ("document", "message"),
    [
        ({"issuer": "https://evil.example", "jwks_uri": JWKS_URI}, "configured issuer"),
        ({"issuer": ISSUER}, "no `jwks_uri`"),
        ({"issuer": ISSUER, "jwks_uri": 5}, "no `jwks_uri`"),
        ({"issuer": ISSUER, "jwks_uri": "not a url"}, "not https"),
        ({"issuer": ISSUER, "jwks_uri": "http://auth.example.com/jwks"}, "not https"),
        ([], "configured issuer"),
    ],
)
async def test_refuses_bad_discovery_metadata(document: object, message: str) -> None:
    transport = published(ES_A)
    discovery(transport, f"{ISSUER}/.well-known/oauth-authorization-server", document)
    with pytest.raises(ServerError, match=message):
        await reader(transport, jwks_uri=None).get_token(sign(ES_A, claims()))


async def test_allows_an_http_jwks_uri_for_an_http_issuer() -> None:
    issuer = "http://localhost:8080"
    transport = FakeTransport()
    transport.routes["http://localhost:8080/jwks"] = lambda _: keys_response(ES_A.public_jwk)
    discovery(
        transport,
        f"{issuer}/.well-known/oauth-authorization-server",
        {"issuer": issuer, "jwks_uri": "http://localhost:8080/jwks"},
    )
    r = reader(transport, issuer=issuer, jwks_uri=None)
    assert await r.get_token(sign(ES_A, claims(iss=issuer))) is not None


async def test_reports_the_issuer_mismatch_over_another_urls_404() -> None:
    transport = FakeTransport()
    discovery(
        transport,
        f"{ISSUER}/.well-known/openid-configuration",
        {"issuer": "https://evil.example", "jwks_uri": JWKS_URI},
    )
    with pytest.raises(ServerError, match="configured issuer"):
        await reader(transport, jwks_uri=None).get_token(sign(ES_A, claims()))


async def test_reports_a_transient_discovery_failure_over_a_permanent_one() -> None:
    transport = FakeTransport()
    transport.routes[f"{ISSUER}/.well-known/oauth-authorization-server"] = lambda _: Response(
        status=503
    )
    with pytest.raises(TemporarilyUnavailableError):
        await reader(transport, jwks_uri=None).get_token(sign(ES_A, claims()))


# Options


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"issuer": "not a url"}, "absolute URL"),
        ({"audience": []}, "at least one"),
        ({"algorithms": ["HS256"]}, "unsupported algorithm"),
        ({"clock_skew": timedelta(seconds=-1)}, "clock_skew"),
        ({"fetch_timeout": timedelta(0)}, "fetch_timeout"),
        ({"max_response_bytes": 0}, "max_response_bytes"),
        ({"max_response_bytes": 1.5}, "max_response_bytes"),
        ({"max_response_bytes": True}, "max_response_bytes"),
        ({"cache_max_age": timedelta(seconds=-1)}, "cache_max_age"),
        ({"min_fetch_interval": timedelta(seconds=-1)}, "min_fetch_interval"),
    ],
)
def test_refuses_bad_options(options: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        reader(FakeTransport(), **options)


def test_refuses_a_types_string() -> None:
    with pytest.raises(TypeError):
        reader(FakeTransport(), types="at+jwt")


def test_normalize_type() -> None:
    assert normalize_type("Application/AT+JWT") == "at+jwt"
    assert normalize_type("at+jwt") == "at+jwt"
    assert normalize_type("application/") == ""


async def test_owns_and_closes_a_default_transport_only() -> None:
    given = published(ES_A)
    async with reader(given) as r:
        assert await r.get_token(sign(ES_A, claims())) is not None
    default = JwksTokenReader[Client, User](
        issuer=ISSUER, audience=AUDIENCE, jwks_uri=JWKS_URI, get_client=lambda _: CLIENT
    )
    owned = getattr(default, "_transport")  # noqa: B009 - the owned default
    assert owned.get() is owned.get()
    await default.aclose()
    await default.aclose()
    with pytest.raises(RuntimeError, match="closed"):
        owned.get()


# Introspection

ENDPOINT = f"{ISSUER}/introspect"


def introspection(
    answer: object | Callable[[Request], Response],
    **options: Any,
) -> tuple[IntrospectionTokenReader[Client, User], FakeTransport]:
    transport = FakeTransport()
    transport.routes[ENDPOINT] = (
        cast("Handler", answer) if callable(answer) else lambda _: json_response(answer)
    )

    def get_user(data: IntrospectionResponse) -> User | None:
        return USER if data.get("sub") == "user-1" else None

    settings: dict[str, Any] = {
        "introspection_endpoint": ENDPOINT,
        "client_id": "rs",
        "client_secret": "s3cret",
        "get_client": lambda _: CLIENT,  # pyright: ignore[reportUnknownLambdaType]
        "get_user": get_user,
        "transport": transport,
    }
    settings.update(options)
    return IntrospectionTokenReader(**settings), transport


ACTIVE: dict[str, object] = {
    "active": True,
    "token_type": "Bearer",
    "scope": "read",
    "client_id": "client-1",
    "sub": "user-1",
    "exp": int(NOW.timestamp()) + 60,
}


async def test_introspection_returns_the_token_for_an_active_answer() -> None:
    r, transport = introspection(ACTIVE)
    token = await r.get_token("opaque")
    assert token is not None
    assert token.access_token.expose() == "opaque"
    assert token.client is CLIENT
    assert token.user is USER
    assert token.scope == Scope("read")
    assert token.access_token_expires_at == NOW + timedelta(seconds=60)
    assert token.claims == ACTIVE
    request = transport.requests[0]
    assert request.method == "POST"
    assert request.body == b"token=opaque"
    assert request.header("content-type") == "application/x-www-form-urlencoded"
    assert request.header("authorization") == "Basic cnM6czNjcmV0"


async def test_introspection_encodes_a_reserved_or_non_ascii_secret() -> None:
    r, transport = introspection(ACTIVE, client_id="a:b", client_secret=Secret("p å&="))
    await r.get_token("t&=+")
    request = transport.requests[0]
    assert request.header("authorization") == "Basic YSUzQWI6cCslQzMlQTUlMjYlM0Q="
    assert request.body == b"token=t%26%3D%2B"


async def test_introspection_treats_the_placeholder_as_no_token() -> None:
    r, transport = introspection(ACTIVE)
    assert await r.get_token("[REDACTED]") is None
    assert transport.requests == []


@pytest.mark.parametrize(
    "answer",
    [
        {"active": False},
        {**ACTIVE, "active": "true"},
        {**ACTIVE, "active": 1},
        {k: v for k, v in ACTIVE.items() if k != "token_type"},
        {**ACTIVE, "token_type": "refresh_token"},
        {**ACTIVE, "token_type": 5},
        {**ACTIVE, "exp": "60"},
        {**ACTIVE, "exp": None},
        {**ACTIVE, "exp": 1e300},
        {**ACTIVE, "token_type": "DPoP"},
        {**ACTIVE, "token_type": "dpop", "cnf": {"jkt": ""}},
        {**ACTIVE, "cnf": None},
        {**ACTIVE, "act": {"sub": "x"}},
        {**ACTIVE, "scope": "a  b"},
        {**ACTIVE, "scope": 5},
    ],
    ids=repr,
)
async def test_introspection_refuses(answer: object) -> None:
    r, _ = introspection(answer)
    assert await r.get_token("opaque") is None


@pytest.mark.parametrize("answer", [None, [], "active", 1])
async def test_introspection_reports_an_answer_that_is_not_an_object(answer: object) -> None:
    r, _ = introspection(answer)
    with pytest.raises(ServerError, match="not a JSON object"):
        await r.get_token("opaque")


async def test_introspection_refuses_an_exp_that_parses_as_infinity() -> None:
    # The package's JSON parser refuses a number too large for a double, so
    # the answer is malformed rather than inactive; either way no token.
    body = json.dumps({**ACTIVE, "exp": 0}).replace('"exp": 0', '"exp": 1e400').encode()
    r, _ = introspection(lambda _: Response(status=200, body=body))
    with pytest.raises(ServerError, match="not JSON"):
        await r.get_token("opaque")


async def test_introspection_reads_dpop_actor_and_optional_fields() -> None:
    r, _ = introspection(
        {
            "active": True,
            "token_type": "dpop",
            "cnf": {"jkt": "thumb"},
            "act": {"sub": "a", "client_id": "c"},
            "exp": 0,
        },
        get_user=None,
    )
    token = await r.get_token("opaque")
    assert token is not None
    assert token.confirmation == TokenConfirmation(jkt="thumb")
    assert token.actor == ActorClaim(sub="a", client_id="c")
    assert token.access_token_expires_at == datetime(1970, 1, 1, tzinfo=UTC)
    assert token.scope is None
    assert token.user is None


async def test_introspection_keeps_an_empty_scope() -> None:
    r, _ = introspection({**ACTIVE, "scope": ""})
    token = await r.get_token("opaque")
    assert token is not None
    assert token.scope == Scope()


async def test_introspection_without_exp_or_scope() -> None:
    r, _ = introspection({"active": True, "token_type": "bearer"})
    token = await r.get_token("opaque")
    assert token is not None
    assert token.access_token_expires_at is None
    assert token.scope is None
    assert token.user is None


async def test_introspection_awaits_async_mappers() -> None:
    async def get_client(data: IntrospectionResponse) -> Client:
        await asyncio.sleep(0)
        return Client(id=str(data.get("client_id")))

    async def get_user(_: IntrospectionResponse) -> User:
        return USER

    r, _ = introspection(ACTIVE, get_client=get_client, get_user=get_user)
    token = await r.get_token("opaque")
    assert token is not None
    assert token.client.id == "client-1"
    assert token.user is USER


@pytest.mark.parametrize(
    ("response", "error"),
    [
        (Response(status=503), TemporarilyUnavailableError),
        (Response(status=401), ServerError),
        (Response(status=302, headers=(("location", "https://evil.example"),)), ServerError),
        (Response(status=200, body=b"nope"), ServerError),
        (Response(status=200, body=b"{}" + b" " * 70_000), ServerError),
    ],
)
async def test_introspection_failures(response: Response, error: type[Exception]) -> None:
    r, _ = introspection(lambda _: response)
    with pytest.raises(error):
        await r.get_token("opaque")


async def test_introspection_unreachable_and_timeout() -> None:
    r, _ = introspection(ACTIVE, transport=Raising(TransportError("down")))
    with pytest.raises(TemporarilyUnavailableError):
        await r.get_token("opaque")

    async def hang(_: Request) -> Response:
        await asyncio.sleep(10)
        raise AssertionError

    slow, transport = introspection(hang, fetch_timeout=timedelta(milliseconds=20))
    with pytest.raises(TemporarilyUnavailableError):
        await slow.get_token("opaque")
    assert transport.limits[0].timeout == timedelta(seconds=0.02)


@pytest.mark.parametrize(
    "options",
    [{"fetch_timeout": timedelta(0)}, {"max_response_bytes": 0}],
)
def test_introspection_refuses_bad_options(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - the option names are in the messages
        introspection(ACTIVE, **options)


# Combined


@dataclass
class Recording:
    seen: list[str] = field(default_factory=lambda: [])

    async def get_token(self, access_token: str, /) -> None:
        self.seen.append(access_token)


async def test_combined_routes_by_token_shape() -> None:
    jwt, opaque = Recording(), Recording()
    combined = CombinedTokenReader[Client, User](jwt=jwt, introspection=opaque)
    at = sign(ES_A, claims())
    id_token = sign(ES_A, claims(), typ="JWT")
    no_typ = forge({"alg": "ES256"}, {})
    for value in [at, id_token, "opaque", "a.b.c", no_typ, "!!.x.y", forge({"typ": 1}, {})]:
        await combined.get_token(value)
    assert jwt.seen == [at]
    assert opaque.seen == [id_token, "opaque", "a.b.c", no_typ, "!!.x.y", forge({"typ": 1}, {})]


async def test_combined_routes_the_types_it_is_given() -> None:
    jwt, opaque = Recording(), Recording()
    combined = CombinedTokenReader[Client, User](
        jwt=jwt, introspection=opaque, jwt_types=["application/JWT"]
    )
    plain = sign(ES_A, claims(), typ="jwt")
    at = sign(ES_A, claims())
    await combined.get_token(plain)
    await combined.get_token(at)
    assert jwt.seen == [plain]
    assert opaque.seen == [at]


def test_combined_refuses_empty_jwt_types() -> None:
    with pytest.raises(ValueError, match="at least one"):
        CombinedTokenReader[Client, User](jwt=Recording(), introspection=Recording(), jwt_types=[])
    with pytest.raises(TypeError):
        CombinedTokenReader[Client, User](
            jwt=Recording(), introspection=Recording(), jwt_types="at+jwt"
        )


async def test_combined_refuses_a_relabelled_jwt_without_asking_introspection() -> None:
    jwks = reader(published(ES_A))
    opaque = Recording()
    combined = CombinedTokenReader[Client, User](jwt=jwks, introspection=opaque)
    forged = sign(ES_A, claims(), alg="ES384")
    assert await combined.get_token(forged) is None
    assert opaque.seen == []
    assert await combined.get_token(sign(ES_A, claims())) is not None

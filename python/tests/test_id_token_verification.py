"""DirectClient verifies ID tokens and back-channel logout tokens against the issuer's keys."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa

from tests._fake_auth_server import (
    AUTHORIZE_URL,
    ID_TOKEN_JWKS,
    ISSUER,
    JWKS_URL,
    NOW,
    REDIRECT_URI,
    TOKEN_URL,
    FakeAuthServer,
    id_token,
    json_response,
    signed_jwt,
    unsigned_jwt,
)
from udibo.oauth2 import ServerError
from udibo.oauth2._crypto import jose
from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2._crypto.jose import (
    SigningAlgorithm,
    SigningKey,
    generate_signing_key,
    ml_dsa_supported,
    sign_jwt,
)
from udibo.oauth2._id_token_keys import MAX_JWKS_KEYS, static_keys
from udibo.oauth2.client import (
    AuthorizationServerEndpoints,
    DirectClient,
    LogoutTokenSubject,
    MemoryAuthRequestStorage,
    MemoryRefreshTokenStorage,
)
from udibo.oauth2.defaults import DEFAULT_MAX_KEY_SET_BYTES
from udibo.oauth2.http import Request, Response
from udibo.oauth2.secret import Secret
from udibo.oauth2.testing import ManualClock

ID_TOKEN_REFUSED = "returned an id_token that did not verify"
LOGOUT_TOKEN_REFUSED = "the logout_token did not verify"
NOW_S = int(NOW.timestamp())
EVENT = "http://schemas.openid.net/event/backchannel-logout"


def client_for(server: FakeAuthServer, **options: Any) -> DirectClient:
    options.setdefault("issuer", ISSUER)
    options.setdefault("clock", ManualClock(NOW))
    return DirectClient(client_id="app", transport=server, **options)


def endpoints(**extra: str) -> AuthorizationServerEndpoints:
    return AuthorizationServerEndpoints(token=TOKEN_URL, **extra)


async def refused(awaitable: Any, detail: str, *, message: str = ID_TOKEN_REFUSED) -> ServerError:
    with pytest.raises(ServerError, match=message) as caught:
        await awaitable
    assert caught.value.is_upstream
    assert detail in str(caught.value.__cause__)
    return caught.value


# Settings ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("options", "error", "message"),
    [
        ({"issuer": ISSUER, "expected_issuer": ISSUER}, TypeError, "only with `endpoints`"),
        (
            {
                "endpoints": endpoints(jwks=JWKS_URL),
                "id_token_keys": ID_TOKEN_JWKS,
                "expected_issuer": ISSUER,
            },
            TypeError,
            "either `endpoints.jwks` or `id_token_keys`",
        ),
        (
            {"issuer": ISSUER, "id_token_algorithms": ["HS256"]},
            ValueError,
            '"HS256" is not supported',
        ),
        (
            {"issuer": ISSUER, "id_token_algorithms": ["none"]},
            ValueError,
            '"none" is not supported',
        ),
        ({"issuer": ISSUER, "id_token_algorithms": "RS256"}, TypeError, "not one string"),
        ({"issuer": ISSUER, "id_token_algorithms": []}, ValueError, "at least one"),
        ({"endpoints": endpoints(jwks=JWKS_URL)}, ValueError, "needs `expected_issuer`"),
        ({"id_token_keys": ID_TOKEN_JWKS, "endpoints": endpoints()}, ValueError, "needs"),
        (
            {"endpoints": endpoints(authorization=AUTHORIZE_URL), "expected_issuer": ISSUER},
            ValueError,
            "must be verified",
        ),
        (
            {"endpoints": AuthorizationServerEndpoints(device_authorization=TOKEN_URL)},
            ValueError,
            "must be verified",
        ),
        (
            {"endpoints": endpoints(authorization=AUTHORIZE_URL, jwks=JWKS_URL)},
            ValueError,
            "`expected_issuer`",
        ),
        (
            {
                "endpoints": endpoints(jwks="http://auth.example.com/jwks"),
                "expected_issuer": ISSUER,
            },
            ValueError,
            "endpoints.jwks .* must use https",
        ),
        ({"issuer": ISSUER, "id_token_keys": {"keys": "x"}}, TypeError, '"keys" array'),
        ({"issuer": ISSUER, "id_token_keys": []}, TypeError, '"keys" array'),
        (
            {
                "issuer": ISSUER,
                "id_token_keys": {"keys": [dict[str, Any]() for _ in range(MAX_JWKS_KEYS + 1)]},
            },
            ValueError,
            f"more than {MAX_JWKS_KEYS} keys",
        ),
    ],
)
def test_refuses_unverifiable_settings(
    options: dict[str, Any], error: type[Exception], message: str
) -> None:
    with pytest.raises(error, match=message):
        DirectClient(client_id="app", **options)


def test_accepts_explicit_endpoints_with_a_key_source_and_issuer() -> None:
    DirectClient(
        client_id="app",
        endpoints=endpoints(authorization=AUTHORIZE_URL, jwks=JWKS_URL),
        expected_issuer=ISSUER,
    )
    DirectClient(
        client_id="app",
        endpoints=endpoints(authorization=AUTHORIZE_URL),
        id_token_keys=ID_TOKEN_JWKS,
        expected_issuer=ISSUER,
    )
    DirectClient(client_id="app", endpoints=endpoints())


def test_static_keys_skips_entries_that_are_not_objects() -> None:
    assert static_keys({"keys": [1, "x", {"kty": "EC"}]}) == [{"kty": "EC"}]


# Signatures -------------------------------------------------------------------


async def test_verifies_a_signed_id_token_with_the_discovered_jwks() -> None:
    server = FakeAuthServer()
    claims = await client_for(server).verify_id_token(id_token(sub="u"))
    assert claims["sub"] == "u"
    assert len(server.requests_to("/jwks")) == 1


async def test_verifies_with_static_keys_and_fetches_nothing() -> None:
    server = FakeAuthServer()
    client = client_for(
        server,
        issuer=None,
        endpoints=endpoints(),
        id_token_keys=ID_TOKEN_JWKS,
        expected_issuer=ISSUER,
    )
    assert (await client.verify_id_token(id_token(sub="u")))["sub"] == "u"
    assert server.requests == []


async def test_verifies_with_explicit_jwks_endpoint() -> None:
    server = FakeAuthServer()
    client = client_for(
        server, issuer=None, endpoints=endpoints(jwks=JWKS_URL), expected_issuer=ISSUER
    )
    assert (await client.verify_id_token(id_token(sub="u")))["sub"] == "u"
    assert [request.url for request in server.requests] == [JWKS_URL]


async def test_refuses_without_a_key_source() -> None:
    client = client_for(FakeAuthServer(), issuer=None, endpoints=endpoints())
    await refused(client.verify_id_token(id_token()), "no key source")


async def test_refuses_a_token_response_id_token_without_a_key_source() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u"})
    client = client_for(server, issuer=None, endpoints=endpoints())
    await refused(client.exchange_refresh_token(server.mint_refresh_token()), "no key source")


async def test_refuses_a_foreign_signature() -> None:
    other = generate_signing_key("ES256")
    token = sign_jwt(other, {"iss": ISSUER, "aud": "app", "exp": NOW_S + 60, "iat": NOW_S})
    await refused(client_for(FakeAuthServer()).verify_id_token(token), "has no ES256 key")


async def test_refuses_a_foreign_signature_under_a_published_kid() -> None:
    other = generate_signing_key("ES256")
    kid = ID_TOKEN_JWKS["keys"][0]["kid"]
    forged = SigningKey(kid=kid, alg="ES256", private_key=other.private_key)
    token = sign_jwt(forged, {"iss": ISSUER, "aud": "app", "exp": NOW_S + 60, "iat": NOW_S})
    await refused(client_for(FakeAuthServer()).verify_id_token(token), "did not verify against")


async def test_refuses_an_unsigned_token() -> None:
    header = encode_base64url(json.dumps({"alg": "none"}).encode())
    body = encode_base64url(json.dumps({"iss": ISSUER, "aud": "app"}).encode())
    await refused(
        client_for(FakeAuthServer()).verify_id_token(f"{header}.{body}."), "alg is not allowed"
    )


async def test_refuses_an_hmac_token() -> None:
    token = unsigned_jwt({"iss": ISSUER}).replace(
        unsigned_jwt({"iss": ISSUER}).split(".")[0],
        encode_base64url(json.dumps({"alg": "HS256"}).encode()),
    )
    await refused(client_for(FakeAuthServer()).verify_id_token(token), "alg is not allowed")


async def test_refuses_an_alg_the_discovery_document_does_not_list() -> None:
    server = FakeAuthServer(metadata={"id_token_signing_alg_values_supported": ["RS256"]})
    await refused(client_for(server).verify_id_token(id_token()), "alg is not allowed")


async def test_ignores_a_discovery_alg_list_that_is_not_a_list() -> None:
    server = FakeAuthServer(metadata={"id_token_signing_alg_values_supported": "RS256"})
    assert await client_for(server).verify_id_token(id_token(sub="u"))


async def test_refuses_an_alg_outside_the_configured_algorithms() -> None:
    client = client_for(FakeAuthServer(), id_token_algorithms=["RS256"])
    await refused(client.verify_id_token(id_token()), "alg is not allowed")


@pytest.mark.parametrize(
    ("header", "detail"),
    [
        ({"crit": ["exp"]}, '"crit" header'),
        ({"typ": "at+jwt"}, 'typ "at+jwt"'),
        ({"typ": "logout+jwt"}, 'typ "logout+jwt"'),
        ({"typ": 7}, "typ"),
        ({"kid": 7}, '"kid" that is not a string'),
    ],
)
async def test_refuses_header_members(header: dict[str, Any], detail: str) -> None:
    token = signed_jwt({"iss": ISSUER, "aud": "app", "exp": NOW_S + 60, "iat": NOW_S}, header)
    await refused(client_for(FakeAuthServer()).verify_id_token(token), detail)


async def test_accepts_typ_application_jwt_in_any_case() -> None:
    token = signed_jwt(
        {"iss": ISSUER, "aud": "app", "exp": NOW_S + 60, "iat": NOW_S},
        {"typ": "Application/JWT"},
    )
    assert await client_for(FakeAuthServer()).verify_id_token(token)


ES256_HEADER = "eyJhbGciOiJFUzI1NiJ9"


@pytest.mark.parametrize(
    ("token", "detail"),
    [
        (f"{ES256_HEADER}.b", "malformed id_token."),
        (f"{ES256_HEADER}.b.c.d", "malformed id_token."),
        ("!!.e30.c2ln", "alg is not allowed"),
        (f"{ES256_HEADER}.!!.c2ln", "malformed id_token payload"),
        ("W10.e30.c2ln", "alg is not allowed"),
        (f"{ES256_HEADER}.W10.c2ln", "malformed id_token payload"),
        (f"{ES256_HEADER}.e30.", "malformed signature"),
        (f"{ES256_HEADER}.e30.!!", "malformed signature"),
    ],
)
async def test_refuses_malformed_tokens(token: str, detail: str) -> None:
    await refused(client_for(FakeAuthServer()).verify_id_token(token), detail)


async def test_refuses_a_token_without_alg() -> None:
    await refused(client_for(FakeAuthServer()).verify_id_token("e30.e30.c2ln"), "alg")


# The key set --------------------------------------------------------------------


async def test_reuses_the_key_set_for_an_hour() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    client = client_for(server, clock=clock)
    await client.verify_id_token(id_token())
    clock.advance(timedelta(minutes=59))
    await client.verify_id_token(id_token(exp=NOW_S + 7200))
    assert len(server.requests_to("/jwks")) == 1
    clock.advance(timedelta(minutes=1))
    await client.verify_id_token(id_token(exp=NOW_S + 7200))
    assert len(server.requests_to("/jwks")) == 2


async def test_an_unknown_kid_refetches_at_most_every_30_seconds() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    client = client_for(server, clock=clock)
    rotated = generate_signing_key("ES256")
    token = sign_jwt(rotated, {"iss": ISSUER, "aud": "app", "exp": NOW_S + 600, "iat": NOW_S})
    await refused(client.verify_id_token(token), f'kid "{rotated.kid}"')
    assert len(server.requests_to("/jwks")) == 1
    clock.advance(timedelta(seconds=29))
    await refused(client.verify_id_token(token), "has no ES256 key")
    assert len(server.requests_to("/jwks")) == 1
    clock.advance(timedelta(seconds=1))
    server.override(
        "/jwks",
        json_response(200, {"keys": [*ID_TOKEN_JWKS["keys"], dict(rotated.public_jwk)]}),
    )
    assert await client.verify_id_token(token)
    assert len(server.requests_to("/jwks")) == 2


async def test_a_failed_fetch_is_not_retried_for_30_seconds() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    client = client_for(server, clock=clock)
    server.override("/jwks", json_response(503, {}))
    await refused(client.verify_id_token(id_token()), "responded with HTTP 503")
    del server.overrides["/jwks"]
    clock.advance(timedelta(seconds=29))
    await refused(client.verify_id_token(id_token()), "failed less than 30s ago")
    assert len(server.requests_to("/jwks")) == 1
    clock.advance(timedelta(seconds=1))
    assert await client.verify_id_token(id_token())


async def test_a_failed_refetch_keeps_the_cached_set() -> None:
    server = FakeAuthServer()
    clock = ManualClock(NOW)
    client = client_for(server, clock=clock)
    await client.verify_id_token(id_token())
    clock.advance(timedelta(seconds=31))
    server.override("/jwks", json_response(500, {}))
    rotated = generate_signing_key("ES256")
    token = sign_jwt(rotated, {"iss": ISSUER, "aud": "app", "exp": NOW_S + 600, "iat": NOW_S})
    await refused(client.verify_id_token(token), "has no ES256 key")
    assert await client.verify_id_token(id_token(exp=NOW_S + 600))


async def test_concurrent_verifications_share_one_fetch() -> None:
    server = FakeAuthServer()
    release = asyncio.Event()

    async def slow(_request: Request) -> Response:
        await release.wait()
        return json_response(200, ID_TOKEN_JWKS)

    server.override("/jwks", slow)
    client = client_for(server)
    tasks = [asyncio.ensure_future(client.verify_id_token(id_token())) for _ in range(3)]
    await asyncio.sleep(0)
    release.set()
    assert len(await asyncio.gather(*tasks)) == 3
    assert len(server.requests_to("/jwks")) == 1


@pytest.mark.parametrize(
    ("response", "detail"),
    [
        (Response(status=200, body=b"{"), "invalid JSON"),
        (json_response(200, {"keys": {}}), '"keys" array'),
        (json_response(200, []), '"keys" array'),
        (
            json_response(200, {"keys": [dict[str, Any]() for _ in range(MAX_JWKS_KEYS + 1)]}),
            "more than 128 keys",
        ),
        (Response(status=200, body=b" " * (DEFAULT_MAX_KEY_SET_BYTES + 1)), "exceeded 262144"),
    ],
)
async def test_refuses_an_unusable_key_set(response: Response, detail: str) -> None:
    server = FakeAuthServer()
    server.override("/jwks", response)
    await refused(client_for(server).verify_id_token(id_token()), detail)


async def test_reads_a_key_set_larger_than_a_token_response() -> None:
    server = FakeAuthServer()
    padding = [{"kty": "oct", "kid": f"pad-{index}", "k": "x" * 1000} for index in range(100)]
    server.override("/jwks", json_response(200, {"keys": [*padding, *ID_TOKEN_JWKS["keys"]]}))
    assert await client_for(server).verify_id_token(id_token())


async def test_refuses_when_the_jwks_cannot_be_reached() -> None:
    server = FakeAuthServer()

    def down(_request: Request) -> Response:
        raise ConnectionError("down")

    server.override("/jwks", down)
    await refused(client_for(server).verify_id_token(id_token()), "could not reach")


async def test_refuses_when_discovery_names_no_jwks_uri() -> None:
    server = FakeAuthServer()
    del server.metadata["jwks_uri"]
    await refused(client_for(server).verify_id_token(id_token()), "publishes no jwks_uri")


def _rsa_key(bits: int) -> SigningKey:
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    if bits >= 2048:
        return SigningKey(kid=f"rsa-{bits}", alg="RS256", private_key=private)
    strong = SigningKey(
        kid=f"rsa-{bits}",
        alg="RS256",
        private_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
    )
    object.__setattr__(strong, "private_key", private)
    return strong


async def test_verifies_rs256_with_a_2048_bit_key() -> None:
    key = _rsa_key(2048)
    server = FakeAuthServer()
    server.override("/jwks", json_response(200, {"keys": [dict(key.public_jwk)]}))
    token = sign_jwt(key, {"iss": ISSUER, "aud": "app", "exp": NOW_S + 60, "iat": NOW_S})
    assert await client_for(server).verify_id_token(token)


async def test_refuses_an_rsa_key_below_2048_bits() -> None:
    key = _rsa_key(1024)
    private = key.private_key
    assert isinstance(private, rsa.RSAPrivateKey)
    numbers = private.public_key().public_numbers()
    jwk = {
        "kty": "RSA",
        "kid": key.kid,
        "n": encode_base64url(numbers.n.to_bytes(128, "big")),
        "e": encode_base64url(numbers.e.to_bytes(3, "big")),
    }
    server = FakeAuthServer()
    server.override("/jwks", json_response(200, {"keys": [jwk]}))
    token = sign_jwt(key, {"iss": ISSUER, "aud": "app", "exp": NOW_S + 60, "iat": NOW_S})
    await refused(client_for(server).verify_id_token(token), "has no RS256 key")


ML_DSA_LEVELS: tuple[SigningAlgorithm, ...] = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def _ml_dsa_server(**member: Any) -> tuple[FakeAuthServer, str]:
    key = generate_signing_key("ML-DSA-44")
    jwk = {**key.public_jwk, **member}
    server = FakeAuthServer()
    server.override(
        "/jwks", json_response(200, {"keys": [{k: v for k, v in jwk.items() if v is not None}]})
    )
    claims = {"iss": ISSUER, "aud": "app", "sub": "u", "exp": NOW_S + 60, "iat": NOW_S}
    return server, sign_jwt(key, claims)


@pytest.mark.parametrize("alg", ML_DSA_LEVELS)
async def test_verifies_an_ml_dsa_token_when_its_level_is_named(alg: SigningAlgorithm) -> None:
    key = generate_signing_key(alg)
    server = FakeAuthServer()
    server.override("/jwks", json_response(200, {"keys": [dict(key.public_jwk)]}))
    claims = {"iss": ISSUER, "aud": "app", "sub": "u", "exp": NOW_S + 60, "iat": NOW_S}
    token = sign_jwt(key, claims)
    client = client_for(server, id_token_algorithms=[alg])
    assert (await client.verify_id_token(token))["sub"] == "u"
    header, _, signature = token.split(".")
    other = encode_base64url(json.dumps({**claims, "sub": "other"}).encode())
    await refused(client.verify_id_token(f"{header}.{other}.{signature}"), "did not verify")


async def test_refuses_an_ml_dsa_token_unless_its_level_is_named() -> None:
    server, token = _ml_dsa_server()
    await refused(client_for(server).verify_id_token(token), "alg is not allowed")


@pytest.mark.parametrize("alg", [None, "ML-DSA-65", "ES256"])
async def test_an_akp_key_must_name_the_tokens_ml_dsa_level(alg: str | None) -> None:
    server, token = _ml_dsa_server(alg=alg)
    client = client_for(server, id_token_algorithms=ML_DSA_LEVELS)
    await refused(client.verify_id_token(token), "has no ML-DSA-44 key")


def test_ml_dsa_without_backend_support_is_refused_at_construction(
    monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest
) -> None:
    def unsupported() -> object:
        raise UnsupportedAlgorithm("ML-DSA is not supported by this backend")

    monkeypatch.setattr(jose, "_MLDSA_GENERATE", {"ML-DSA-44": unsupported})
    ml_dsa_supported.cache_clear()
    request.addfinalizer(ml_dsa_supported.cache_clear)
    with pytest.raises(
        ValueError, match=r'"ML-DSA-44" needs a cryptography backend with ML-DSA support'
    ):
        client_for(FakeAuthServer(), id_token_algorithms=["ML-DSA-44"])


@pytest.mark.parametrize(
    "member",
    [{"use": "enc"}, {"alg": "RS256"}, {"key_ops": ["encrypt"]}, {"key_ops": "verify"}],
)
async def test_skips_keys_not_for_verifying_es256(member: dict[str, Any]) -> None:
    server = FakeAuthServer()
    server.override("/jwks", json_response(200, {"keys": [{**ID_TOKEN_JWKS["keys"][0], **member}]}))
    await refused(client_for(server).verify_id_token(id_token()), "has no ES256 key")


async def test_accepts_a_key_marked_for_verifying() -> None:
    server = FakeAuthServer()
    jwk = {**ID_TOKEN_JWKS["keys"][0], "use": "sig", "alg": "ES256", "key_ops": ["verify"]}
    server.override("/jwks", json_response(200, {"keys": [jwk]}))
    assert await client_for(server).verify_id_token(id_token())


async def test_a_key_whose_material_is_unusable_does_not_verify() -> None:
    server = FakeAuthServer()
    server.override(
        "/jwks", json_response(200, {"keys": [{**ID_TOKEN_JWKS["keys"][0], "x": "AAAA"}]})
    )
    await refused(client_for(server).verify_id_token(id_token()), "did not verify against")


# Claims and refresh ------------------------------------------------------------


async def test_refuses_without_a_known_issuer() -> None:
    client = client_for(
        FakeAuthServer(),
        issuer=None,
        endpoints=endpoints(),
        id_token_keys=ID_TOKEN_JWKS,
        expected_issuer=ISSUER,
    )
    object.__setattr__(client, "_expected_issuer", None)
    await refused(client.verify_id_token(id_token()), "no issuer is known")


async def test_accepts_the_issuer_at_the_sign_in_origin() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u", "iss": "https://tenant.example.com"})
    client = client_for(server)
    result = await client.exchange_refresh_token(
        server.mint_refresh_token(), origin="https://tenant.example.com"
    )
    assert result.tokens.id_token is not None


async def test_refresh_must_keep_the_held_subject() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "someone-else"})
    client = client_for(server)
    await refused(
        client.exchange_refresh_token(server.mint_refresh_token(), id_token=id_token(sub="u")),
        'keep the original "iss" and "sub"',
    )
    accepted = await client.exchange_refresh_token(
        server.mint_refresh_token(), id_token=id_token(sub="someone-else")
    )
    assert accepted.tokens.id_token is not None


async def test_refresh_against_an_unreadable_held_id_token_is_refused() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u"})
    await refused(
        client_for(server).exchange_refresh_token(server.mint_refresh_token(), id_token="junk"),
        'keep the original "iss" and "sub"',
    )


async def test_a_session_refresh_compares_with_the_stored_id_token() -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u"})
    client = client_for(
        server,
        redirect_uri=REDIRECT_URI,
        auth_request_storage=MemoryAuthRequestStorage(),
        refresh_token_storage=MemoryRefreshTokenStorage(),
    )
    redirect = await client.login()
    await client.handle_authorization_callback(server.authorize(redirect.url))
    server.id_token_claims = {"sub": "v"}
    await refused(client.refresh(), 'keep the original "iss" and "sub"')


# Back-channel logout tokens ------------------------------------------------------


def logout_token(header: dict[str, Any] | None = None, **claims: Any) -> str:
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "aud": "app",
        "iat": NOW_S,
        "exp": NOW_S + 120,
        "jti": "j-1",
        "events": {EVENT: {}},
        "sub": "u",
        **claims,
    }
    return signed_jwt(
        {name: value for name, value in payload.items() if value is not None},
        {
            name: value
            for name, value in {"typ": "logout+jwt", **(header or {})}.items()
            if value is not None
        },
    )


@pytest.mark.parametrize(
    ("claims", "subject"),
    [
        ({}, LogoutTokenSubject(sub="u")),
        ({"sub": None, "sid": "s-1"}, LogoutTokenSubject(sid=Secret("s-1"))),
        ({"sid": "s-1"}, LogoutTokenSubject(sub="u", sid=Secret("s-1"))),
        ({"aud": ["app", "other"]}, LogoutTokenSubject(sub="u")),
    ],
)
async def test_verifies_a_logout_token(claims: dict[str, Any], subject: LogoutTokenSubject) -> None:
    actual = await client_for(FakeAuthServer()).verify_logout_token(logout_token(**claims))
    assert actual.sub == subject.sub
    if subject.sid is None:
        assert actual.sid is None
    else:
        assert actual.sid is not None
        assert actual.sid.equals(subject.sid)
        assert subject.sid.expose() not in repr(actual)


@pytest.mark.parametrize("typ", ["JWT", "application/logout+jwt", None])
async def test_accepts_logout_token_types(typ: str | None) -> None:
    token = logout_token({"typ": typ})
    assert await client_for(FakeAuthServer()).verify_logout_token(token)


@pytest.mark.parametrize(
    ("header", "claims", "detail"),
    [
        ({"typ": "at+jwt"}, {}, 'typ "at+jwt"'),
        ({}, {"events": None}, "no back-channel logout member"),
        ({}, {"events": []}, "no back-channel logout member"),
        ({}, {"events": {"other": {}}}, "no back-channel logout member"),
        ({}, {"events": {EVENT: "x"}}, "not an object"),
        ({}, {"events": {EVENT: []}}, "not an object"),
        ({}, {"nonce": "n"}, "carries no nonce"),
        ({}, {"jti": None}, "no jti"),
        ({}, {"jti": ""}, "no jti"),
        ({}, {"sub": None}, "neither sub nor sid"),
        ({}, {"sub": ""}, "sub claim is not a non-empty string"),
        ({}, {"sid": 7}, "sid claim is not a non-empty string"),
        ({}, {"aud": "other"}, '"aud"'),
        ({}, {"iss": "https://other.example"}, '"iss"'),
        ({}, {"exp": NOW_S - 600}, "expired"),
        ({}, {"iat": None}, '"iat"'),
    ],
)
async def test_refuses_logout_tokens(
    header: dict[str, Any], claims: dict[str, Any], detail: str
) -> None:
    await refused(
        client_for(FakeAuthServer()).verify_logout_token(logout_token(header, **claims)),
        detail,
        message=LOGOUT_TOKEN_REFUSED,
    )


async def test_refuses_a_logout_token_with_a_foreign_signature() -> None:
    other = generate_signing_key("ES256")
    token = sign_jwt(other, {"iss": ISSUER, "aud": "app"}, {"typ": "logout+jwt"})
    await refused(
        client_for(FakeAuthServer()).verify_logout_token(token),
        "has no ES256 key",
        message=LOGOUT_TOKEN_REFUSED,
    )


async def test_refuses_a_logout_token_with_an_alg_not_allowed() -> None:
    header = encode_base64url(json.dumps({"alg": "HS256"}).encode())
    await refused(
        client_for(FakeAuthServer()).verify_logout_token(f"{header}.e30.c2ln"),
        "alg is not allowed",
        message=LOGOUT_TOKEN_REFUSED,
    )


async def test_refuses_a_logout_token_without_a_key_source() -> None:
    client = client_for(FakeAuthServer(), issuer=None, endpoints=endpoints())
    await refused(
        client.verify_logout_token(logout_token()), "no key source", message=LOGOUT_TOKEN_REFUSED
    )


async def test_refuses_a_logout_token_that_is_not_text() -> None:
    client = client_for(FakeAuthServer())
    await refused(client.verify_logout_token(7), "not a string", message=LOGOUT_TOKEN_REFUSED)  # type: ignore[arg-type]


async def test_refuses_a_logout_token_without_a_known_issuer() -> None:
    client = client_for(
        FakeAuthServer(),
        issuer=None,
        endpoints=endpoints(),
        id_token_keys=ID_TOKEN_JWKS,
        expected_issuer=ISSUER,
    )
    object.__setattr__(client, "_expected_issuer", None)
    await refused(
        client.verify_logout_token(logout_token()),
        "no issuer is known",
        message=LOGOUT_TOKEN_REFUSED,
    )


def test_refuses_an_empty_expected_issuer() -> None:
    with pytest.raises(ValueError, match="non-empty issuer"):
        DirectClient(client_id="app", endpoints=endpoints(jwks=JWKS_URL), expected_issuer="")


def test_reports_whether_it_verifies_id_tokens() -> None:
    assert DirectClient(client_id="app", issuer=ISSUER).verifies_id_tokens
    assert not DirectClient(client_id="app", endpoints=endpoints()).verifies_id_tokens


@pytest.mark.parametrize("value", [None, 7, ["a"]])
async def test_refuses_a_token_response_id_token_that_is_not_text(value: object) -> None:
    server = FakeAuthServer()
    server.override(
        "/token",
        json_response(200, {"access_token": "a", "token_type": "Bearer", "id_token": value}),
    )
    await refused(client_for(server).exchange_refresh_token("r"), "not a string")


@pytest.mark.parametrize(
    ("claims", "detail"),
    [
        ({"aud": ["app", "other"]}, '"azp"'),
        ({"aud": "app", "azp": "other"}, '"azp"'),
        ({"iat": NOW_S + 121}, '"iat"'),
        ({"nbf": NOW_S + 121}, '"nbf"'),
    ],
)
async def test_a_token_response_applies_every_claim_rule(
    claims: dict[str, Any], detail: str
) -> None:
    server = FakeAuthServer(id_token_claims={"sub": "u", **claims})
    await refused(client_for(server).exchange_refresh_token(server.mint_refresh_token()), detail)


async def test_a_token_response_without_iat_is_refused() -> None:
    server = FakeAuthServer()
    token = signed_jwt({"iss": ISSUER, "aud": "app", "exp": NOW_S + 60})
    server.override(
        "/token",
        json_response(200, {"access_token": "a", "token_type": "Bearer", "id_token": token}),
    )
    await refused(client_for(server).exchange_refresh_token("r"), 'no "iat"')


async def test_a_cancelled_waiter_leaves_the_fetch_to_finish_for_the_next() -> None:
    server = FakeAuthServer()
    release = asyncio.Event()

    async def slow(_request: Request) -> Response:
        await release.wait()
        return json_response(200, ID_TOKEN_JWKS)

    server.override("/jwks", slow)
    client = client_for(server)
    waiter = asyncio.ensure_future(client.verify_id_token(id_token()))
    await asyncio.sleep(0.01)
    waiter.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiter
    release.set()
    assert await client.verify_id_token(id_token())
    assert len(server.requests_to("/jwks")) == 1


async def test_aclose_waits_for_a_key_set_fetch() -> None:
    server = FakeAuthServer()
    release = asyncio.Event()

    async def slow(_request: Request) -> Response:
        await release.wait()
        return json_response(200, ID_TOKEN_JWKS)

    server.override("/jwks", slow)
    client = client_for(server)
    waiter = asyncio.ensure_future(client.verify_id_token(id_token()))
    await asyncio.sleep(0.01)
    closing = asyncio.ensure_future(client.aclose())
    await asyncio.sleep(0.01)
    assert not closing.done()
    release.set()
    await closing
    assert await waiter


async def test_refuses_a_logout_token_alg_the_discovery_document_does_not_list() -> None:
    server = FakeAuthServer(metadata={"id_token_signing_alg_values_supported": ["RS256"]})
    await refused(
        client_for(server).verify_logout_token(logout_token()),
        "alg is not allowed",
        message=LOGOUT_TOKEN_REFUSED,
    )


async def test_a_logout_key_set_failure_is_the_stable_refusal() -> None:
    client = client_for(
        FakeAuthServer(),
        issuer=None,
        endpoints=endpoints(jwks="https://10.0.0.1/jwks"),
        expected_issuer=ISSUER,
        allow_private_network=False,
    )
    await refused(
        client.verify_logout_token(logout_token()), "private network", message=LOGOUT_TOKEN_REFUSED
    )


async def test_the_oidc_connector_client_skips_only_its_own_check() -> None:
    from udibo.oauth2.client._id_token import id_tokens_verified_by_caller  # noqa: PLC0415

    claims = {"sub": "u", "aud": "other"}
    trusting_server, strict_server = (
        FakeAuthServer(id_token_claims=claims),
        FakeAuthServer(id_token_claims=claims),
    )
    with id_tokens_verified_by_caller():
        trusting = client_for(trusting_server)
    strict = client_for(strict_server)
    assert await trusting.exchange_refresh_token(trusting_server.mint_refresh_token())
    await refused(strict.exchange_refresh_token(strict_server.mint_refresh_token()), '"aud"')

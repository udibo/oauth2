"""Ported from ``typescript/src/server/signing-keys.test.ts``.

The ``subjectOf`` refusal has no Python counterpart: an unknown keyword
argument is already a ``TypeError``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Mapping, Sequence
from datetime import timedelta
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from udibo.oauth2 import Client, Scope, User
from udibo.oauth2._crypto.encoding import decode_base64url, encode_base64url
from udibo.oauth2._crypto.jose import Jwk
from udibo.oauth2.errors import ServerError
from udibo.oauth2.server import (
    JwkError,
    RotatingSigningKeyProvider,
    SigningKey,
    SigningKeyProvider,
    StaticSigningKeyProvider,
    export_signing_key_jwk,
    generate_signing_key,
    import_signing_key_jwk,
    jwt_token_generator,
    sign_jwt,
    signing_algorithms_of,
    verify_jwt,
)
from udibo.oauth2.server.services import AccessTokenRequest


def header_of(jwt: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(decode_base64url(jwt.split(".", maxsplit=1)[0])))


def kid_header_of(jwt: str) -> str:
    return str(header_of(jwt)["kid"])


def jwk_by_kid(jwks: Mapping[str, Sequence[Jwk]], kid: str) -> Jwk | None:
    return next((jwk for jwk in jwks["keys"] if jwk.get("kid") == kid), None)


class TestSigningKeys:
    def test_signs_a_jwt_that_verifies_against_the_published_public_jwk(self) -> None:
        key = generate_signing_key()
        jwt = sign_jwt(key, {"sub": "user-1", "iss": "https://issuer"})
        payload = verify_jwt(jwt, key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-1"
        assert payload["iss"] == "https://issuer"
        assert header_of(jwt)["alg"] == "ES256"
        assert header_of(jwt)["kid"] == key.kid

    def test_rejects_a_tampered_token_and_a_wrong_key(self) -> None:
        key = generate_signing_key()
        other = generate_signing_key()
        jwt = sign_jwt(key, {"sub": "user-1"})
        assert verify_jwt(jwt, other.public_jwk) is None
        h, p, s = jwt.split(".")
        tampered = p[:-2] + ("bb" if p.endswith("aa") else "aa")
        assert verify_jwt(f"{h}.{tampered}.{s}", key.public_jwk) is None
        assert verify_jwt("garbage", key.public_jwk) is None
        not_json = encode_base64url(b"not json")
        assert verify_jwt(f"{not_json}.{p}.{s}", key.public_jwk) is None

    def test_round_trips_non_ascii_claim_values(self) -> None:
        key = generate_signing_key()
        payload = verify_jwt(sign_jwt(key, {"name": "José García"}), key.public_jwk)
        assert payload is not None
        assert payload["name"] == "José García"

    def test_rejects_a_token_whose_exp_is_in_the_past(self) -> None:
        key = generate_signing_key()
        jwt = sign_jwt(key, {"sub": "user-1", "exp": int(time.time()) - 60})
        assert verify_jwt(jwt, key.public_jwk) is None

    def test_round_trips_a_key_through_export_and_import(self) -> None:
        key = generate_signing_key()
        exported = export_signing_key_jwk(key)
        assert "d" in exported
        imported = import_signing_key_jwk(exported)
        assert imported.kid == key.kid
        payload = verify_jwt(sign_jwt(imported, {"sub": "user-2"}), key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-2"

    def test_gives_a_kid_less_jwk_its_thumbprint_as_the_kid(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key())
        del jwk["kid"]
        canonical = f'{{"crv":"{jwk["crv"]}","kty":"EC","x":"{jwk["x"]}","y":"{jwk["y"]}"}}'
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        first = import_signing_key_jwk(jwk)
        second = import_signing_key_jwk(dict(jwk))
        assert first.kid == expected
        assert second.kid == expected
        assert first.public_jwk["kid"] == expected
        assert kid_header_of(sign_jwt(first, {"sub": "user-3"})) == expected

    def test_keeps_the_kid_a_jwk_already_sets(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key())
        imported = import_signing_key_jwk({**jwk, "kid": "2026-10-key"})
        assert imported.kid == "2026-10-key"
        assert imported.public_jwk["kid"] == "2026-10-key"

    async def test_publishes_only_public_material_in_the_jwks(self) -> None:
        key = generate_signing_key()
        jwks = await StaticSigningKeyProvider([key]).get_public_jwks()
        assert len(jwks["keys"]) == 1
        jwk = jwks["keys"][0]
        assert "d" not in jwk
        assert jwk["kid"] == key.kid
        assert jwk["x"]
        assert jwk["y"]


class TestRs256SigningKeys:
    def test_signs_an_rs256_jwt_that_verifies_against_its_rsa_jwk(self) -> None:
        key = generate_signing_key("RS256")
        jwt = sign_jwt(key, {"sub": "user-1"})
        assert key.alg == "RS256"
        assert header_of(jwt) == {"alg": "RS256", "typ": "JWT", "kid": key.kid}
        payload = verify_jwt(jwt, key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-1"

    def test_publishes_a_2048_bit_rsa_public_jwk_with_no_private_material(self) -> None:
        key = generate_signing_key("RS256")
        assert sorted(key.public_jwk) == ["alg", "e", "kid", "kty", "n", "use"]
        assert key.public_jwk["kty"] == "RSA"
        assert key.public_jwk["e"] == "AQAB"
        assert key.public_jwk["alg"] == "RS256"
        assert key.public_jwk["use"] == "sig"
        assert len(decode_base64url(key.public_jwk["n"])) == 256

    def test_refuses_an_algorithm_it_cannot_sign_with(self) -> None:
        with pytest.raises(JwkError, match="unsupported signing key algorithm: 'PS256'"):
            generate_signing_key(cast("Any", "PS256"))

    def test_round_trips_an_rs256_key_through_export_and_import(self) -> None:
        key = generate_signing_key("RS256")
        exported = export_signing_key_jwk(key)
        imported = import_signing_key_jwk(exported)
        assert exported["alg"] == "RS256"
        assert imported.alg == "RS256"
        assert dict(imported.public_jwk) == dict(key.public_jwk)
        payload = verify_jwt(sign_jwt(imported, {"sub": "user-1"}), key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-1"

    def test_reads_an_rsa_jwk_with_no_alg_as_rs256_with_its_thumbprint_kid(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key("RS256"))
        del jwk["alg"], jwk["kid"]
        imported = import_signing_key_jwk(jwk)
        assert imported.alg == "RS256"
        canonical = json.dumps(
            {"e": jwk["e"], "kty": jwk["kty"], "n": jwk["n"]}, separators=(",", ":")
        )
        expected = (
            base64.urlsafe_b64encode(hashlib.sha256(canonical.encode()).digest())
            .rstrip(b"=")
            .decode()
        )
        assert imported.kid == expected

    def test_refuses_a_jwk_whose_alg_does_not_match_its_key_type(self) -> None:
        ec_jwk = export_signing_key_jwk(generate_signing_key())
        rsa_jwk = export_signing_key_jwk(generate_signing_key("RS256"))
        with pytest.raises(JwkError, match="a RS256 signing key must be a RSA JWK"):
            import_signing_key_jwk({**ec_jwk, "alg": "RS256"})
        with pytest.raises(JwkError, match="a ES256 signing key must be a EC JWK"):
            import_signing_key_jwk({**rsa_jwk, "alg": "ES256"})
        with pytest.raises(JwkError, match="unsupported signing key algorithm: 'RS512'"):
            import_signing_key_jwk({**rsa_jwk, "alg": "RS512"})

    def test_refuses_an_rsa_key_shorter_than_2048_bits(self) -> None:
        private = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        numbers = private.private_numbers()

        def b64(value: int) -> str:
            return encode_base64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

        jwk = {
            "kty": "RSA",
            "n": b64(numbers.public_numbers.n),
            "e": b64(numbers.public_numbers.e),
            "d": b64(numbers.d),
            "p": b64(numbers.p),
            "q": b64(numbers.q),
            "dp": b64(numbers.dmp1),
            "dq": b64(numbers.dmq1),
            "qi": b64(numbers.iqmp),
        }
        with pytest.raises(JwkError, match="modulus of at least 2048 bits"):
            import_signing_key_jwk(jwk)

    def test_refuses_a_token_whose_header_names_another_algorithm(self) -> None:
        key = generate_signing_key("RS256")
        relabelled = sign_jwt(key, {"sub": "user-1"}, {"alg": "ES256"})
        assert header_of(relabelled)["alg"] == "ES256"
        assert verify_jwt(relabelled, key.public_jwk) is None

    def test_does_not_verify_an_es256_token_against_an_rsa_key_or_the_reverse(self) -> None:
        ec_key = generate_signing_key()
        rsa_key = generate_signing_key("RS256")
        assert verify_jwt(sign_jwt(ec_key, {"sub": "a"}), rsa_key.public_jwk) is None
        assert verify_jwt(sign_jwt(rsa_key, {"sub": "a"}), ec_key.public_jwk) is None


class TestSigningKeysForMoreThanOneAlgorithm:
    async def test_signs_with_the_first_key_by_default_and_the_named_one(self) -> None:
        ec_key = generate_signing_key()
        rsa_key = generate_signing_key("RS256")
        provider = StaticSigningKeyProvider([ec_key, rsa_key])
        assert provider.signing_algorithms == ("ES256", "RS256")
        assert await provider.get_signing_key() is ec_key
        assert await provider.get_signing_key("ES256") is ec_key
        assert await provider.get_signing_key("RS256") is rsa_key
        assert await provider.get_public_jwks() == {"keys": [ec_key.public_jwk, rsa_key.public_jwk]}

    async def test_keeps_a_single_key_provider_es256_only(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        assert provider.signing_algorithms == ("ES256",)
        with pytest.raises(LookupError, match="no current RS256 signing key"):
            await provider.get_signing_key("RS256")

    def test_refuses_two_current_keys_for_one_algorithm_and_an_empty_list(self) -> None:
        first, second = generate_signing_key(), generate_signing_key()
        with pytest.raises(ValueError, match="more than one current ES256 signing key"):
            StaticSigningKeyProvider([first, second])
        with pytest.raises(ValueError, match="more than one current ES256 signing key"):
            RotatingSigningKeyProvider(current=[first, second])
        with pytest.raises(ValueError, match="at least one signing key is required"):
            StaticSigningKeyProvider([])

    def test_refuses_two_current_keys_sharing_a_kid(self) -> None:
        ec_key = generate_signing_key()
        rsa_key = generate_signing_key("RS256")
        twin = SigningKey(
            kid=ec_key.kid,
            alg=rsa_key.alg,
            private_key=rsa_key.private_key,
        )
        with pytest.raises(ValueError, match=f"share the kid {ec_key.kid}"):
            StaticSigningKeyProvider([ec_key, twin])

    def test_refuses_a_bare_key_or_a_non_key_instead_of_a_key_list(self) -> None:
        first = generate_signing_key()
        with pytest.raises(TypeError):
            StaticSigningKeyProvider(cast("Any", first))
        with pytest.raises(TypeError):
            RotatingSigningKeyProvider(current=cast("Any", first))
        with pytest.raises(TypeError, match="must be a SigningKey"):
            StaticSigningKeyProvider(cast("Any", [{"kid": "k"}]))
        with pytest.raises(TypeError, match="must be a SigningKey"):
            RotatingSigningKeyProvider(current=[first], previous=cast("Any", ["k"]))

    async def test_rotates_one_algorithm_while_another_stays_current(self) -> None:
        ec_key = generate_signing_key()
        old_rsa = generate_signing_key("RS256")
        new_rsa = generate_signing_key("RS256")
        provider = RotatingSigningKeyProvider(current=[ec_key, new_rsa], previous=[old_rsa])
        assert provider.signing_algorithms == ("ES256", "RS256")
        assert await provider.get_signing_key() is ec_key
        assert await provider.get_signing_key("RS256") is new_rsa
        assert await provider.get_public_jwks() == {
            "keys": [ec_key.public_jwk, new_rsa.public_jwk, old_rsa.public_jwk]
        }

    def test_treats_a_provider_that_lists_no_algorithms_as_es256(self) -> None:
        key = generate_signing_key()

        class Bare:
            async def get_signing_key(self, alg: Any = None, /) -> SigningKey:
                return key

            async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, str]]]:
                return {"keys": [key.public_jwk]}

        provider: SigningKeyProvider = Bare()
        assert signing_algorithms_of(provider) == ("ES256",)


class TestRotatingSigningKeyProvider:
    async def test_signs_with_the_current_key_only(self) -> None:
        current, previous = generate_signing_key(), generate_signing_key()
        provider = RotatingSigningKeyProvider(current=[current], previous=[previous])
        signing = await provider.get_signing_key()
        assert signing.kid == current.kid
        assert kid_header_of(sign_jwt(signing, {"sub": "user-1"})) == current.kid

    async def test_publishes_current_and_previous_during_the_grace_window(self) -> None:
        current, previous = generate_signing_key(), generate_signing_key()
        jwks = await RotatingSigningKeyProvider(
            current=[current], previous=[previous]
        ).get_public_jwks()
        assert len(jwks["keys"]) == 2
        assert jwks["keys"][0]["kid"] == current.kid
        assert jwk_by_kid(jwks, current.kid) is not None
        assert jwk_by_kid(jwks, previous.kid) is not None
        assert all("d" not in jwk for jwk in jwks["keys"])

    async def test_keeps_a_previous_key_token_verifying_while_published(self) -> None:
        previous, current = generate_signing_key(), generate_signing_key()
        old_token = sign_jwt(previous, {"sub": "grace"})
        jwks = await RotatingSigningKeyProvider(
            current=[current], previous=[previous]
        ).get_public_jwks()
        published = jwk_by_kid(jwks, kid_header_of(old_token))
        assert published is not None
        payload = verify_jwt(old_token, published)
        assert payload is not None
        assert payload["sub"] == "grace"

    async def test_stops_verifying_an_old_token_once_the_key_is_retired(self) -> None:
        previous, current = generate_signing_key(), generate_signing_key()
        old_token = sign_jwt(previous, {"sub": "grace"})
        jwks = await RotatingSigningKeyProvider(current=[current]).get_public_jwks()
        assert len(jwks["keys"]) == 1
        assert jwk_by_kid(jwks, kid_header_of(old_token)) is None
        assert all(verify_jwt(old_token, jwk) is None for jwk in jwks["keys"])

    async def test_matches_the_static_provider_when_previous_is_empty(self) -> None:
        key = generate_signing_key()
        rotating = RotatingSigningKeyProvider(current=[key])
        static = StaticSigningKeyProvider([key])
        assert (await rotating.get_signing_key()).kid == (await static.get_signing_key()).kid
        assert await rotating.get_public_jwks() == await static.get_public_jwks()

    async def test_de_duplicates_a_previous_key_that_shares_the_current_kid(self) -> None:
        current = generate_signing_key()
        alias = SigningKey(
            kid=current.kid,
            alg=current.alg,
            private_key=current.private_key,
        )
        jwks = await RotatingSigningKeyProvider(
            current=[current], previous=[alias]
        ).get_public_jwks()
        assert len(jwks["keys"]) == 1
        assert jwks["keys"][0]["kid"] == current.kid


CLIENT = Client(id="client-1")
USER = User(id="user-1")


async def generate_and_verify(
    user: User | None, scope: Scope | None = None, **options: Any
) -> dict[str, object]:
    key = generate_signing_key()
    generator = jwt_token_generator(
        signing_keys=StaticSigningKeyProvider([key]),
        issuer="https://auth.example.com",
        **options,
    )
    jwt = await generator.generate_access_token(
        AccessTokenRequest(client=CLIENT, user=user, scope=scope)
    )
    claims = verify_jwt(str(jwt), key.public_jwk)
    assert claims is not None
    return claims


class TestJwtTokenGeneratorUserClaims:
    def test_refuses_the_removed_subject_of_option(self) -> None:
        with pytest.raises(TypeError):
            jwt_token_generator(**cast("Any", {"subject_of": str}))

    async def test_states_the_user_id_as_sub_and_the_client_id_without_a_user(self) -> None:
        assert (await generate_and_verify(User(id="user-7")))["sub"] == "user-7"
        assert (await generate_and_verify(None))["sub"] == "client-1"

    @pytest.mark.parametrize("user_id", ["", None, 7])
    async def test_refuses_a_user_without_a_string_id(self, user_id: object) -> None:
        with pytest.raises(ServerError, match="the user has no id to state as its subject"):
            await generate_and_verify(User(id=cast("Any", user_id)))

    async def test_merges_user_claims_into_the_resource_owner_access_token(self) -> None:
        seen: list[object] = []

        def user_claims(
            for_user: User, for_scope: Scope | None, for_client: Client, _context: object
        ) -> dict[str, object]:
            seen.extend([for_user, str(for_scope), for_client.id])
            return {"permissions": ["posts:write"], "org_id": "org-1", "org_roles": ["admin"]}

        claims = await generate_and_verify(
            USER, Scope("openid posts:read"), user_claims=user_claims
        )
        assert claims["permissions"] == ["posts:write"]
        assert claims["org_id"] == "org-1"
        assert claims["org_roles"] == ["admin"]
        assert claims["scope"] == "openid posts:read"
        assert seen == [USER, "openid posts:read", "client-1"]

    async def test_never_lets_user_claims_shadow_a_protocol_claim(self) -> None:
        def user_claims(*_args: object) -> dict[str, object]:
            return {
                "iss": "https://evil.example.com",
                "sub": "someone-else",
                "aud": "another-api",
                "client_id": "another-client",
                "iat": 1,
                "exp": 9999999999999,
                "jti": "forged",
                "scope": "identity:users:write",
                "scp": ["identity:users:write"],
                "act": {"sub": "x", "client_id": "y"},
                "cnf": {"jkt": "forged"},
            }

        claims = await generate_and_verify(USER, user_claims=user_claims)
        assert claims["iss"] == "https://auth.example.com"
        assert claims["sub"] == "user-1"
        assert claims["aud"] == "client-1"
        assert claims["client_id"] == "client-1"
        assert cast("int", claims["iat"]) > 1
        assert cast("int", claims["exp"]) < 9999999999999
        assert claims["jti"] != "forged"
        for absent in ("scope", "scp", "act", "cnf"):
            assert absent not in claims

    async def test_never_invokes_user_claims_for_a_machine_token(self) -> None:
        invoked: list[bool] = []

        def user_claims(*_args: object) -> dict[str, object]:
            invoked.append(True)
            return {"permissions": ["posts:write"]}

        claims = await generate_and_verify(
            None, Scope("identity:users:read"), user_claims=user_claims
        )
        assert invoked == []
        assert "permissions" not in claims
        assert claims["sub"] == "client-1"
        assert claims["scope"] == "identity:users:read"

    async def test_awaits_an_async_user_claims_hook(self) -> None:
        async def user_claims(*_args: object) -> dict[str, object]:
            return {"roles": ["editor"]}

        claims = await generate_and_verify(USER, user_claims=user_claims)
        assert claims["roles"] == ["editor"]

    async def test_refuses_user_claims_that_are_not_a_mapping(self) -> None:
        def not_claims(*_args: object) -> list[str]:
            return ["not", "claims"]

        with pytest.raises(ServerError, match="user_claims must return a mapping"):
            await generate_and_verify(USER, user_claims=not_claims)

    @pytest.mark.parametrize("budget", [0, -1, float("nan"), True, "100"])
    def test_refuses_a_budget_that_is_not_a_positive_number(self, budget: object) -> None:
        with pytest.raises(ValueError, match="max_token_bytes"):
            jwt_token_generator(
                signing_keys=StaticSigningKeyProvider([generate_signing_key()]),
                issuer="https://auth.example.com",
                max_token_bytes=cast("Any", budget),
            )


class TestAHandBuiltSigningKey:
    """Python-only: a ``SigningKey`` built by hand must match its own ``alg``."""

    def test_refuses_an_ec_key_labelled_rs256(self) -> None:
        ec_key = generate_signing_key()
        with pytest.raises(JwkError, match="not a RS256 signing key"):
            SigningKey(kid="k", alg="RS256", private_key=ec_key.private_key)

    def test_refuses_an_rsa_key_labelled_es256_or_ml_dsa(self) -> None:
        rsa_key = generate_signing_key("RS256")
        with pytest.raises(JwkError, match="not a ES256 signing key"):
            SigningKey(kid="k", alg="ES256", private_key=rsa_key.private_key)
        with pytest.raises(JwkError, match="not a ML-DSA-44 signing key"):
            SigningKey(kid="k", alg="ML-DSA-44", private_key=rsa_key.private_key)

    def test_refuses_an_rsa_key_under_2048_bits(self) -> None:
        small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        with pytest.raises(JwkError, match="not a RS256 signing key"):
            SigningKey(kid="k", alg="RS256", private_key=small)

    def test_refuses_an_unknown_alg_or_an_empty_kid(self) -> None:
        key = generate_signing_key()
        with pytest.raises(JwkError, match="unsupported signing key algorithm"):
            SigningKey(kid="k", alg=cast("Any", "HS256"), private_key=key.private_key)
        with pytest.raises(JwkError, match="kid must be a non-empty string"):
            SigningKey(kid="", alg="ES256", private_key=key.private_key)

    def test_derives_a_public_jwk_with_no_private_member(self) -> None:
        key = generate_signing_key()
        built = SigningKey(kid="mine", alg="ES256", private_key=key.private_key)
        assert built.public_jwk["kid"] == "mine"
        assert "d" not in built.public_jwk
        with pytest.raises(TypeError):
            SigningKey(  # type: ignore[call-arg]
                kid="k",
                alg="ES256",
                private_key=key.private_key,
                public_jwk=export_signing_key_jwk(key),  # pyright: ignore[reportCallIssue]
            )
        with pytest.raises(TypeError):
            cast("Any", built.public_jwk)["d"] = "x"


class _ListingProvider:
    """A provider that lists ``signing_algorithms`` but may return another key."""

    def __init__(self, key: SigningKey, algorithms: object) -> None:
        self.key = key
        self.signing_algorithms = algorithms

    async def get_signing_key(self, alg: Any = None, /) -> SigningKey:
        return self.key

    async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, str]]]:
        return {"keys": [self.key.public_jwk]}


class TestPythonOnlyProviderChecks:
    """Fail-closed checks the TS library does not make (see ``PORTING.md``)."""

    @pytest.mark.parametrize(
        ("algorithms", "error"),
        [
            ("ES256", TypeError),
            (b"ES256", TypeError),
            (7, TypeError),
            ((), ValueError),
            (("HS256",), ValueError),
            (("ES256", "ES256"), ValueError),
        ],
    )
    def test_refuses_a_malformed_signing_algorithms_list(
        self, algorithms: object, error: type[Exception]
    ) -> None:
        provider = _ListingProvider(generate_signing_key(), algorithms)
        with pytest.raises(error):
            signing_algorithms_of(provider)

    async def test_refuses_a_default_key_of_another_algorithm(self) -> None:
        provider = _ListingProvider(generate_signing_key("RS256"), ("ES256",))
        generator = jwt_token_generator(signing_keys=provider, issuer="https://auth.example.com")
        with pytest.raises(ServerError, match="default key is RS256"):
            await generator.generate_access_token(AccessTokenRequest(client=CLIENT, user=None))

    def test_refuses_a_lifetime_under_one_second(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        with pytest.raises(ValueError, match="at least one second"):
            jwt_token_generator(
                signing_keys=provider,
                issuer="https://auth.example.com",
                lifetime=timedelta(milliseconds=500),
            )

    async def test_publishes_fresh_plain_dicts(self) -> None:
        key = generate_signing_key()
        for provider in (
            StaticSigningKeyProvider([key]),
            RotatingSigningKeyProvider(current=[key]),
        ):
            jwks = await provider.get_public_jwks()
            assert type(jwks["keys"][0]) is dict
            jwks["keys"][0]["kid"] = "changed"
            assert (await provider.get_public_jwks())["keys"][0]["kid"] == key.kid

    def test_signing_algorithms_is_read_only(self) -> None:
        provider = StaticSigningKeyProvider([generate_signing_key()])
        with pytest.raises(AttributeError):
            cast("Any", provider).signing_algorithms = ("RS256",)

    def test_refuses_a_previous_key_reusing_a_current_kid_for_other_material(self) -> None:
        current = generate_signing_key()
        other = generate_signing_key()
        impostor = SigningKey(kid=current.kid, alg="ES256", private_key=other.private_key)
        with pytest.raises(ValueError, match=f"reuses the kid {current.kid}"):
            RotatingSigningKeyProvider(current=[current], previous=[impostor])

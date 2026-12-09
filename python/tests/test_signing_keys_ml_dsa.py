"""Ported from ``typescript/src/server/signing-keys-ml-dsa.test.ts``.

pyca/cryptography always has ML-DSA, so the cases that name a Web Crypto
runtime requirement have no counterpart. ``tests/data/ml-dsa-44.jose.json``
is a copy of ``typescript/src/server/_test_ml-dsa-44.jose.json``.
``signing-keys-interop.test.ts`` checks the TypeScript keys against the
``jose`` package; here the shared JWS vectors in ``test_crypto.py`` pin the
wire format instead.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa

from udibo.oauth2._crypto.encoding import decode_base64url, encode_base64url
from udibo.oauth2.server import (
    SIGNING_ALGORITHMS,
    JwkError,
    RotatingSigningKeyProvider,
    SigningAlgorithm,
    StaticSigningKeyProvider,
    export_signing_key_jwk,
    generate_signing_key,
    import_signing_key_jwk,
    sign_jwt,
    verify_jwt,
)

ML_DSA: tuple[SigningAlgorithm, ...] = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
SIGNATURE_BYTES = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
VECTOR: dict[str, Any] = json.loads(
    (Path(__file__).parent / "data" / "ml-dsa-44.jose.json").read_text("utf-8")
)


def header_of(jwt: str) -> dict[str, Any]:
    return cast("dict[str, Any]", json.loads(decode_base64url(jwt.split(".", maxsplit=1)[0])))


def segment(value: object) -> str:
    return encode_base64url(json.dumps(value, separators=(",", ":")).encode())


def thumbprint(canonical: str) -> str:
    digest = hashlib.sha256(canonical.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def test_adds_the_three_ml_dsa_parameter_sets_after_es256_and_rs256() -> None:
    assert SIGNING_ALGORITHMS == ("ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


class TestMlDsaSigningKeys:
    @pytest.mark.parametrize("alg", ML_DSA)
    def test_signs_and_verifies_a_jwt(self, alg: SigningAlgorithm) -> None:
        key = generate_signing_key(alg)
        assert key.alg == alg
        assert sorted(key.public_jwk) == ["alg", "kid", "kty", "pub", "use"]
        assert key.public_jwk["kty"] == "AKP"
        assert key.public_jwk["alg"] == alg
        assert key.public_jwk["use"] == "sig"
        jwt = sign_jwt(key, {"sub": "user-1"})
        assert header_of(jwt) == {"alg": alg, "typ": "JWT", "kid": key.kid}
        assert len(decode_base64url(jwt.split(".")[2])) == SIGNATURE_BYTES[alg]
        payload = verify_jwt(jwt, key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-1"

    def test_round_trips_a_key_through_export_and_import_in_seed_form(self) -> None:
        key = generate_signing_key("ML-DSA-65")
        exported = export_signing_key_jwk(key)
        assert exported["kty"] == "AKP"
        assert exported["alg"] == "ML-DSA-65"
        assert len(decode_base64url(exported["priv"])) == 32
        imported = import_signing_key_jwk(exported)
        assert imported.alg == "ML-DSA-65"
        assert imported.kid == key.kid
        assert dict(imported.public_jwk) == dict(key.public_jwk)
        payload = verify_jwt(sign_jwt(imported, {"sub": "user-2"}), key.public_jwk)
        assert payload is not None
        assert payload["sub"] == "user-2"

    def test_gives_a_kid_less_akp_jwk_the_thumbprint_of_alg_kty_and_pub(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key("ML-DSA-44"))
        del jwk["kid"]
        expected = thumbprint(f'{{"alg":"ML-DSA-44","kty":"AKP","pub":"{jwk["pub"]}"}}')
        imported = import_signing_key_jwk(jwk)
        assert imported.kid == expected
        assert imported.public_jwk["kid"] == expected

    def test_refuses_a_token_signed_by_a_key_of_another_algorithm(self) -> None:
        es256 = generate_signing_key()
        ml_dsa = generate_signing_key("ML-DSA-44")
        assert verify_jwt(sign_jwt(es256, {"sub": "x"}), ml_dsa.public_jwk) is None
        assert verify_jwt(sign_jwt(ml_dsa, {"sub": "x"}), es256.public_jwk) is None

    def test_refuses_a_token_whose_header_names_another_ml_dsa_level(self) -> None:
        key = generate_signing_key("ML-DSA-44")
        signing_input = (
            f"{segment({'alg': 'ML-DSA-65', 'typ': 'JWT', 'kid': key.kid})}.{segment({'sub': 'x'})}"
        )
        private = cast("mldsa.MLDSA44PrivateKey", key.private_key)
        signature = private.sign(signing_input.encode())
        relabelled = f"{signing_input}.{encode_base64url(signature)}"
        assert verify_jwt(relabelled, key.public_jwk) is None

    def test_refuses_an_akp_jwk_without_an_alg_or_with_an_unknown_one(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key("ML-DSA-44"))
        with pytest.raises(JwkError, match="unsupported signing key algorithm: 'ML-DSA-99'"):
            import_signing_key_jwk({**jwk, "alg": "ML-DSA-99"})
        without_alg = {name: value for name, value in jwk.items() if name != "alg"}
        with pytest.raises(JwkError, match="a ES256 signing key must be a EC JWK"):
            import_signing_key_jwk(without_alg)

    async def test_offers_ml_dsa_next_to_es256_from_one_provider(self) -> None:
        es256 = generate_signing_key()
        ml_dsa = generate_signing_key("ML-DSA-65")
        provider = RotatingSigningKeyProvider(current=[es256, ml_dsa])
        assert provider.signing_algorithms == ("ES256", "ML-DSA-65")
        assert (await provider.get_signing_key()).kid == es256.kid
        assert (await provider.get_signing_key("ML-DSA-65")).kid == ml_dsa.kid
        keys = (await provider.get_public_jwks())["keys"]
        assert list(keys) == [es256.public_jwk, ml_dsa.public_jwk]
        assert all("priv" not in jwk and "d" not in jwk for jwk in keys)


class TestMlDsaInteroperability:
    def test_derives_the_published_example_thumbprint_kid(self) -> None:
        key = import_signing_key_jwk(VECTOR["privateJwk"])
        assert key.kid == VECTOR["kid"]
        assert key.public_jwk["pub"] == VECTOR["privateJwk"]["pub"]

    def test_publishes_a_public_jwk_that_verifies_the_published_example_jws(self) -> None:
        key = import_signing_key_jwk(VECTOR["privateJwk"])
        header, payload, signature = str(VECTOR["jws"]).split(".")
        public = mldsa.MLDSA44PublicKey.from_public_bytes(decode_base64url(key.public_jwk["pub"]))
        public.verify(decode_base64url(signature), f"{header}.{payload}".encode())


def test_current_keys_sharing_a_kid_are_refused() -> None:
    es256 = generate_signing_key()
    rs256 = generate_signing_key("RS256")
    clash = type(rs256)(kid=es256.kid, alg=rs256.alg, private_key=rs256.private_key)
    message = f"two current signing keys share the kid {es256.kid}: give each key its own kid"
    with pytest.raises(ValueError, match=message):
        RotatingSigningKeyProvider(current=[es256, clash])
    with pytest.raises(ValueError, match=message):
        StaticSigningKeyProvider([es256, clash])


class TestImportingAKeyWhosePublicHalfDoesNotMatch:
    def test_refuses_an_rs256_jwk_whose_public_exponent_was_changed(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key("RS256"))
        with pytest.raises(JwkError):
            import_signing_key_jwk({**jwk, "e": "AQAD"})

    def test_refuses_an_rs256_jwk_whose_modulus_belongs_to_another_key(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key("RS256"))
        other = export_signing_key_jwk(generate_signing_key("RS256"))
        with pytest.raises(JwkError):
            import_signing_key_jwk({**jwk, "n": other["n"]})

    def test_refuses_an_akp_jwk_whose_pub_belongs_to_another_key(self) -> None:
        jwk = export_signing_key_jwk(generate_signing_key("ML-DSA-44"))
        other = export_signing_key_jwk(generate_signing_key("ML-DSA-44"))
        with pytest.raises(JwkError, match="pub does not match its priv"):
            import_signing_key_jwk({**jwk, "pub": other["pub"]})

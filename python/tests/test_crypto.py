"""Crypto vectors and the negative cases around them."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import pickle
import re
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from tests._shared import vector
from udibo.oauth2 import _json, crypto
from udibo.oauth2._crypto import encoding, jose, password, recovery_codes, totp
from udibo.oauth2._crypto.seeded_random import SeededRandom
from udibo.oauth2.testing import ManualClock
from udibo.oauth2.text import utf8_decode

SEAL = vector("seal.json")
THUMBPRINT = vector("jwk-thumbprint.json")
PBKDF2 = vector("pbkdf2.json")
PHC = vector("phc.json")
TOTP = vector("totp.json")
RECOVERY = vector("recovery-codes.json")
LEGACY = vector("legacy-password-hashes.json")
# jws.json's `accepted` column is replayed by tests/test_token_readers.py.
JWS: Any = vector("jws.json")
PRIVATE_MEMBERS = {"d", "p", "q", "dp", "dq", "qi", "priv"}


def ids(cases: list[dict[str, Any]], key: str = "name") -> list[str]:
    return [str(case.get(key, index)) for index, case in enumerate(cases)]


def public(jwk: dict[str, Any]) -> dict[str, Any]:
    return {name: value for name, value in jwk.items() if name not in PRIVATE_MEMBERS}


# Sealing


@pytest.mark.parametrize("case", SEAL["open"], ids=ids(SEAL["open"]))
def test_seal_vectors(case: dict[str, Any]) -> None:
    key = crypto.derive_seal_key(SEAL["secret"], SEAL["info"])
    opened = crypto.unseal(key, case["sealed"])
    assert (None if opened is None else opened.decode("utf-8")) == case["plaintext"]


def test_seal_round_trip_and_wire_format() -> None:
    key = crypto.derive_seal_key(SEAL["secret"], SEAL["info"])
    sealed = crypto.seal(key, b"round trip")
    assert len(encoding.decode_base64url(sealed)) == 12 + 10 + 16
    assert crypto.unseal(key, sealed) == b"round trip"
    assert crypto.unseal(crypto.derive_seal_key(SEAL["secret"].encode(), "other"), sealed) is None
    value = {"sub": "user-1", "n": "ü\ud800", "list": [1, None, True]}
    assert crypto.unseal_json(key, crypto.seal_json(key, value)) == value
    assert crypto.unseal_json(key, crypto.seal(key, b"NaN")) is None
    assert crypto.unseal_json(key, crypto.seal(key, b"{")) is None
    assert crypto.unseal_json(key, "***") is None
    with pytest.raises(ValueError, match="does not allow nan"):
        crypto.seal_json(key, float("nan"))


def test_seal_key_does_not_leak() -> None:
    key = crypto.derive_seal_key("secret", "info")
    assert repr(key) == "SealKey([REDACTED])"
    with pytest.raises(TypeError):
        pickle.dumps(key)
    with pytest.raises(TypeError):
        copy.deepcopy(key)
    with pytest.raises(AttributeError):
        key._aead = None  # type: ignore[assignment]  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]


def test_crypto_helpers() -> None:
    # Fail closed: a lone surrogate is not equal to its replacement character.
    assert crypto.timing_safe_equal_string("a\ud800", "a\ufffd") is False
    assert crypto.timing_safe_equal_string("a\ud800", "a\ud800") is True
    assert crypto.timing_safe_equal_string("a", "ab") is False
    assert len(crypto.random_token()) == 43
    assert crypto.random_token() != crypto.random_token()
    assert crypto.base64url_decode(crypto.base64url_encode(b"\xff\x00")) == b"\xff\x00"
    assert crypto.base64url_decode("_w==") == b"\xff"
    with pytest.raises(ValueError, match="invalid length"):
        crypto.base64url_decode("a")
    with pytest.raises(ValueError, match="after padding"):
        crypto.base64url_decode("ab=c")
    assert crypto.sha256_hash("abc") == hashlib.sha256(b"abc").hexdigest()


# Encodings


@pytest.mark.parametrize(
    ("value", "canonical"),
    [
        ("", True),
        ("AA", True),
        ("AB", False),
        ("AAA", True),
        ("AAB", False),
        ("A", False),
        ("AA==", False),
        ("A+", False),
    ],
)
def test_canonical_base64url(value: str, canonical: bool) -> None:
    assert encoding.is_canonical_base64url(value) is canonical


def test_base32_and_base64() -> None:
    assert encoding.encode_base32(b"foobar") == "MZXW6YTBOI======"
    assert encoding.decode_base32("MZXW6YTBOI======") == b"foobar"
    for bad in ("MZXW6YT", "MZXW6YTB=I======", "MZXW6Y1BOI======"):
        with pytest.raises(ValueError, match=r"base32 length|invalid character"):
            encoding.decode_base32(bad)
    assert encoding.encode_base64(b"\xfb\xff") == "+/8="
    assert encoding.decode_base64("+/8") == b"\xfb\xff"


# JWK thumbprints


@pytest.mark.parametrize("case", THUMBPRINT["cases"], ids=ids(THUMBPRINT["cases"]))
def test_jwk_thumbprint_vectors(case: dict[str, Any]) -> None:
    if case.get("error"):
        with pytest.raises(jose.JwkError):
            jose.jwk_thumbprint(case["jwk"])
    else:
        assert jose.jwk_thumbprint(case["jwk"]) == case["thumbprint"]


# JWS


@pytest.mark.parametrize("case", JWS["sign"], ids=ids(JWS["sign"]))
def test_jws_sign_vectors(case: dict[str, Any]) -> None:
    key = jose.import_signing_key_jwk(JWS["keys"][case["key"]])
    header = {name: value for name, value in case["header"].items() if name not in ("alg", "kid")}
    token = jose.sign_jwt(key, case["payload"], header)
    assert token == case["token"]
    assert json.loads(encoding.decode_base64url(token.split(".")[0])) == case["header"]


@pytest.mark.parametrize("case", JWS["verify"], ids=ids(JWS["verify"]))
def test_jws_verify_signature_valid(case: dict[str, Any]) -> None:
    clock = ManualClock(datetime.fromtimestamp(JWS["now"], UTC))
    payload = jose.verify_jwt(case["token"], public(JWS["keys"][case["key"]]), clock=clock)
    assert (payload is not None) is case["signature_valid"]


@pytest.mark.parametrize("alg", jose.SIGNING_ALGORITHMS)
def test_every_signing_algorithm_round_trips(alg: jose.SigningAlgorithm) -> None:
    key = jose.generate_signing_key(alg)
    assert key.alg == alg
    assert key.public_jwk["use"] == "sig"
    assert "private_key" not in repr(key)
    exported = jose.export_signing_key_jwk(key)
    imported = jose.import_signing_key_jwk(exported)
    token = jose.sign_jwt(imported, {"sub": "x"})
    assert jose.verify_jwt(token, key.public_jwk) == {"sub": "x"}
    other = jose.generate_signing_key(alg)
    assert jose.verify_jwt(token, other.public_jwk) is None
    without_kid = {name: value for name, value in exported.items() if name != "kid"}
    assert jose.import_signing_key_jwk(without_kid).kid == jose.jwk_thumbprint(without_kid)


def test_verify_jwt_refuses_tampering_and_never_raises() -> None:
    key = jose.import_signing_key_jwk(JWS["keys"]["es256-a"])
    jwk = key.public_jwk
    token = jose.sign_jwt(key, {"sub": "x"})
    head, body, sig = token.split(".")
    header_none = encoding.encode_base64url(b'{"alg":"none"}')
    header_array = encoding.encode_base64url(b'["ES256"]')
    body_array = encoding.encode_base64url(b"[1]")
    body_nan = encoding.encode_base64url(b'{"exp":NaN}')
    for bad in [
        "",
        "a.b",
        "a.b.c.d",
        f"{head}.{body}.",
        f"{header_none}.{body}.{sig}",
        f"{header_array}.{body}.{sig}",
        f"{head}.{body_array}.{sig}",
        f"{head}.{body_nan}.{sig}",
        f"{head}.{body}.{sig[:-2]}",
        f"{head}.{body}.{encoding.encode_base64url(b'x' * 64)}",
        "\ud800.\ud800.\ud800",
    ]:
        assert jose.verify_jwt(bad, jwk) is None, bad
    assert jose.verify_jwt(token, jwk) == {"sub": "x"}
    # An exp too large for a float is Infinity in JavaScript: expired. Written
    # as a float literal that overflows, the payload does not parse at all.
    huge = _signed(key, b'{"sub":"x","exp":' + b"9" * 400 + b"}")
    assert jose.verify_jwt(huge, jwk) is None
    assert jose.verify_jwt(huge, jwk, ignore_expiration=True) is not None
    overflow = _signed(key, b'{"sub":"x","exp":1e400}')
    assert jose.verify_jwt(overflow, jwk, ignore_expiration=True) is None
    with pytest.raises(ValueError, match="I-JSON"):
        jose.sign_jwt(key, {"exp": 2**53})
    # A key the library would not sign with is refused outright.
    assert jose.verify_jwt(token, {**jwk, "alg": "ES384"}) is None
    assert jose.verify_jwt(token, {**jwk, "alg": "HS256"}) is None
    assert jose.verify_jwt(token, {"kty": "oct", "k": "AAAA"}) is None
    # As Web Crypto's importKey: the key must allow verifying and be public.
    for refused in (
        {"use": "enc"},
        {"key_ops": ["sign"]},
        {"key_ops": "verify"},
        {"key_ops": ["verify", "verify"]},
        {"key_ops": ["verify", 1]},
        {"d": JWS["keys"]["es256-a"]["d"]},
        {"priv": "AA"},
    ):
        assert jose.verify_jwt(token, {**jwk, **refused}) is None, refused
    assert jose.verify_jwt(token, {**jwk, "key_ops": ["verify"]}) is not None


def _signed(key: jose.SigningKey, payload: bytes) -> str:
    header = encoding.encode_base64url(b'{"alg":"ES256","typ":"JWT"}')
    signing_input = f"{header}.{encoding.encode_base64url(payload)}"
    private = key.private_key
    assert isinstance(private, ec.EllipticCurvePrivateKey)
    der = private.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return f"{signing_input}.{encoding.encode_base64url(signature)}"


def test_verify_jwt_checks_expiry_against_the_clock() -> None:
    key = jose.generate_signing_key()
    clock = ManualClock(datetime.fromtimestamp(1000, UTC))
    token = jose.sign_jwt(key, {"exp": 1001})
    assert jose.verify_jwt(token, key.public_jwk, clock=clock) is not None
    clock.advance(timedelta(seconds=1))
    assert jose.verify_jwt(token, key.public_jwk, clock=clock) is None
    assert jose.verify_jwt(jose.sign_jwt(key, {"exp": None}), key.public_jwk) is None
    assert jose.verify_jwt(jose.sign_jwt(key, {"exp": "9999999999"}), key.public_jwk) is None


@pytest.mark.parametrize(
    ("jwk", "message"),
    [
        ({"kty": "RSA", "alg": "RS512"}, "unsupported"),
        ({"kty": "EC", "alg": "RS256"}, "must be a RSA"),
        ({"kty": "RSA", "n": "AQAB", "e": "AQAB"}, "2048"),
        ({"kty": "RSA", "n": "***", "e": "AQAB"}, "2048"),
        ({"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA", "d": "AA"}, "P-256"),
        ({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "d": "AA"}, "wrong length"),
        ({**JWS["keys"]["es256-a"], "d": "AAAA" + JWS["keys"]["es256-a"]["d"]}, "wrong length"),
        ({**JWS["keys"]["es256-a"], "use": "enc"}, '"use"'),
        ({**JWS["keys"]["es256-a"], "key_ops": ["verify"]}, "key_ops"),
        ({**JWS["keys"]["es256-a"], "ext": False}, '"ext"'),
        ({"kty": "EC", "crv": "P-256"}, 'no "x"'),
        ({"kty": "AKP", "alg": "ML-DSA-44", "priv": "AA", "pub": "AA"}, "not a valid"),
    ],
)
def test_import_signing_key_refusals(jwk: dict[str, Any], message: str) -> None:
    with pytest.raises(jose.JwkError, match=message):
        jose.import_signing_key_jwk(jwk)


def test_import_refuses_mismatched_halves() -> None:
    a, b = JWS["keys"]["es256-a"], JWS["keys"]["es256-b"]
    with pytest.raises(jose.JwkError, match="not a valid"):
        jose.import_signing_key_jwk({**a, "x": b["x"], "y": b["y"]})
    ml = jose.export_signing_key_jwk(jose.generate_signing_key("ML-DSA-44"))
    other = jose.export_signing_key_jwk(jose.generate_signing_key("ML-DSA-44"))
    with pytest.raises(jose.JwkError, match="pub does not match"):
        jose.import_signing_key_jwk({**ml, "pub": other["pub"]})
    with pytest.raises(jose.JwkError, match="kid"):
        jose.import_signing_key_jwk({**a, "kid": 1})
    with pytest.raises(jose.JwkError):
        jose.generate_signing_key(cast("Any", "HS256"))


def test_verify_only_algorithms() -> None:
    data = b"header.payload"
    for alg, curve in (("ES384", ec.SECP384R1()), ("ES512", ec.SECP521R1())):
        private = ec.generate_private_key(curve)
        size = {"ES384": 48, "ES512": 66}[alg]
        numbers = private.public_key().public_numbers()
        jwk = {
            "kty": "EC",
            "crv": {"ES384": "P-384", "ES512": "P-521"}[alg],
            "x": encoding.encode_base64url(numbers.x.to_bytes(size, "big")),
            "y": encoding.encode_base64url(numbers.y.to_bytes(size, "big")),
        }
        digest = hashes.SHA384() if alg == "ES384" else hashes.SHA512()
        r, s = decode_dss_signature(private.sign(data, ec.ECDSA(digest)))
        signature = r.to_bytes(size, "big") + s.to_bytes(size, "big")
        key = jose.public_key_from_jwk(jwk, alg)
        assert jose.verify_signature(alg, key, data, signature) is True
        assert jose.verify_signature(alg, key, data + b"x", signature) is False
        assert jose.verify_signature(alg, key, data, signature[:-1]) is False
        assert jose.verify_signature("ES256", key, data, signature) is False
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = rsa_key.public_key().public_numbers().n
    rsa_jwk = {"kty": "RSA", "n": encoding.encode_base64url(n.to_bytes(256, "big")), "e": "AQAB"}
    rsa_cases: tuple[tuple[str, hashes.HashAlgorithm, bool], ...] = (
        ("PS256", hashes.SHA256(), True),
        ("RS384", hashes.SHA384(), False),
        ("PS512", hashes.SHA512(), True),
    )
    for alg, rsa_digest, pss in rsa_cases:
        scheme: padding.AsymmetricPadding = (
            padding.PSS(mgf=padding.MGF1(rsa_digest), salt_length=rsa_digest.digest_size)
            if pss
            else padding.PKCS1v15()
        )
        signature = rsa_key.sign(data, scheme, rsa_digest)
        key = jose.public_key_from_jwk(rsa_jwk, alg)
        assert jose.verify_signature(alg, key, data, signature) is True
        assert jose.verify_signature(alg, key, b"other", signature) is False
    assert jose.verify_signature("HS256", key, data, b"") is False
    assert (
        jose.verify_signature(
            "RS256",
            jose.public_key_from_jwk({"kty": "EC", **public(JWS["keys"]["es256-a"])}, "ES256"),
            data,
            b"",
        )
        is False
    )


@pytest.mark.parametrize(
    ("jwk", "alg", "message"),
    [
        ({"kty": "EC"}, "HS256", "unsupported"),
        ({"kty": "RSA"}, "ES256", "must be a EC"),
        ({"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"}, "ES256", "P-256"),
        ({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}, "ES256", "wrong length"),
        ({"kty": "EC", "crv": "P-256", "x": "A" * 43, "y": "A" * 43}, "ES256", "not a valid"),
        ({"kty": "EC", "crv": "P-256", "x": "***", "y": "A"}, "ES256", "not base64url"),
        ({"kty": "EC", "alg": "ES384"}, "ES256", "not ES256"),
        ({"kty": "EC", "use": "enc"}, "ES256", "use"),
        ({"kty": "EC", "key_ops": ["sign"]}, "ES256", "key_ops"),
        ({"kty": "EC", "key_ops": "verify"}, "ES256", "key_ops"),
        ({"kty": "AKP", "pub": "AA"}, "ML-DSA-44", "alg"),
        ({"kty": "AKP", "alg": "ML-DSA-44", "pub": "AA"}, "ML-DSA-44", "not a valid"),
    ],
)
def test_public_key_refusals(jwk: dict[str, Any], alg: str, message: str) -> None:
    with pytest.raises(jose.JwkError, match=message):
        jose.public_key_from_jwk(jwk, alg)


def test_mldsa_keys_verify_only_their_own_parameter_set() -> None:
    key = jose.generate_signing_key("ML-DSA-65")
    token = jose.sign_jwt(key, {})
    head, body, sig = token.split(".")
    public_key = jose.public_key_from_jwk(key.public_jwk, "ML-DSA-65")
    signature = encoding.decode_base64url(sig)
    assert (
        jose.verify_signature("ML-DSA-65", public_key, f"{head}.{body}".encode(), signature) is True
    )
    assert (
        jose.verify_signature("ML-DSA-44", public_key, f"{head}.{body}".encode(), signature)
        is False
    )


# Passwords and PHC strings


@pytest.mark.parametrize("case", PBKDF2["cases"], ids=ids(PBKDF2["cases"], "iterations"))
def test_pbkdf2_vectors(case: dict[str, Any]) -> None:
    assert (
        password.hash_password(case["password"], case["salt"], case["iterations"]) == case["hash"]
    )
    assert (
        password.verify_password(case["password"], case["salt"], case["hash"], case["iterations"])
        is True
    )
    assert (
        password.verify_password(
            case["password"] + "x", case["salt"], case["hash"], case["iterations"]
        )
        is False
    )
    assert (
        password.verify_password(
            case["password"], case["salt"], case["hash"][:-1], case["iterations"]
        )
        is False
    )


def test_generate_salt() -> None:
    assert re.fullmatch("[0-9a-f]{32}", password.generate_salt())


@pytest.mark.parametrize("case", PHC["cases"], ids=ids(PHC["cases"]))
def test_phc_vectors(case: dict[str, Any]) -> None:
    parsed = password.parse_phc(case["input"])
    expected = case["result"]
    if expected is None:
        assert parsed is None
        return
    assert parsed is not None
    assert parsed.id == expected["id"]
    assert parsed.params == expected["params"]
    assert parsed.version == expected.get("version")
    assert (None if parsed.salt is None else parsed.salt.hex()) == expected.get("salt_hex")
    assert (None if parsed.hash is None else parsed.hash.hex()) == expected.get("hash_hex")


def test_phc_edges_follow_typescript() -> None:
    odd = password.parse_phc("$x$v=abc")
    assert odd is not None
    assert odd.version != odd.version  # NaN, as Number("abc") is
    parsed = password.parse_phc("$x$v=0x13$a=1,b,c=2=3$$")
    assert parsed is not None
    assert parsed.version == 19
    assert parsed.params == {"a": "1", "c": "2=3"}
    assert parsed.salt is None
    assert password.parse_phc("") is None
    assert password.parse_phc("$") is None


@pytest.mark.parametrize(
    ("text", "number"),
    [
        (" 0x1F ", 31.0),
        ("1e3", 1000.0),
        ("", 0.0),
        ("-Infinity", float("-inf")),
        ("0X1f", 31.0),
        ("1.", 1.0),
        (".5", 0.5),
        ("+.5e-1", 0.05),
    ],
)
def test_js_number(text: str, number: float) -> None:
    assert password.js_number(text) == number


@pytest.mark.parametrize("text", ["abc", "-0x1", "0x", "0b2", "1e", "\u0661"])
def test_js_number_nan(text: str) -> None:
    assert password.js_number(text) != password.js_number(text)


def test_legacy_scrypt_and_parsing() -> None:
    for case in LEGACY["scrypt"]:
        parsed = password.parse_phc(case["hash"])
        assert parsed is not None
        assert parsed.id == "scrypt"
        assert parsed.salt is not None
        assert parsed.hash is not None
        n = 2 ** int(parsed.params["ln"])
        r, p = int(parsed.params["r"]), int(parsed.params["p"])
        derived = hashlib.scrypt(
            case["password"].encode(),
            salt=parsed.salt,
            n=n,
            r=r,
            p=p,
            maxmem=256 * n * r * p,
            dklen=len(parsed.hash),
        )
        assert hmac.compare_digest(derived, parsed.hash) is case["matches"], case["name"]
    for case in LEGACY["argon2"]:
        parsed = password.parse_phc(case["hash"])
        assert parsed is not None
        assert re.fullmatch("argon2(?:i|d|id)", parsed.id), case["name"]
    for case in LEGACY["bcrypt"]:
        assert re.fullmatch(r"\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}", case["hash"]), case["name"]


# TOTP


@pytest.mark.parametrize("case", TOTP["cases"], ids=ids(TOTP["cases"]))
def test_totp_vectors(case: dict[str, Any]) -> None:
    secret: str | bytes = (
        bytes.fromhex(case["secret_hex"]) if "secret_hex" in case else case["secret_base32"]
    )
    options: dict[str, Any] = {
        "digits": case["digits"],
        "period_seconds": case["period_seconds"],
        "algorithm": case["algorithm"],
        "timestamp_ms": case["time"] * 1000,
    }
    assert totp.generate_totp_code(secret, **options) == case["code"]
    step = case["time"] // case["period_seconds"]
    assert totp.verify_totp_code(secret, case["code"], windows=0, **options) == step


def test_totp_verification_window_and_refusals() -> None:
    generated = totp.generate_totp_secret()
    assert len(generated.secret) == 20
    assert totp.decode_totp_secret(generated.base32.expose()) == generated.secret
    secret = generated.secret
    now = 1_700_000_000_000
    previous = totp.generate_totp_code(secret, timestamp_ms=now - 30_000)
    assert totp.verify_totp_code(secret, previous, timestamp_ms=now) == now // 30_000 - 1
    assert totp.verify_totp_code(secret, previous, timestamp_ms=now, windows=0) is None
    code = totp.generate_totp_code(secret, timestamp_ms=now)
    assert totp.verify_totp_code(secret, f" {code[:3]} {code[3:]}　", timestamp_ms=now) is not None
    for bad in ["", code[:-1], code + "0", "\u0661" * 6, "abcdef", f"{code[:3]}-{code[3:]}"]:
        assert totp.verify_totp_code(secret, bad, timestamp_ms=now) is None, bad
    assert (
        totp.verify_totp_code(
            secret, totp.generate_totp_code(secret, timestamp_ms=0), timestamp_ms=0
        )
        == 0
    )
    lower = generated.base32.expose().lower()
    assert totp.generate_totp_code(f"{lower[:8]} {lower[8:]}==", timestamp_ms=now) == code
    with pytest.raises(ValueError, match="invalid character"):
        totp.generate_totp_code("not base32!", timestamp_ms=now)


@pytest.mark.parametrize(
    "options",
    [
        {"digits": 0},
        {"digits": True},
        {"period_seconds": -1},
        {"windows": -1},
        {"windows": False},
        {"digits": 6.0},
    ],
)
def test_totp_parameter_validation(options: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"^totp "):
        totp.validate_totp_params(**options)


# Recovery codes


@pytest.mark.parametrize("case", RECOVERY["cases"], ids=ids(RECOVERY["cases"], "input"))
def test_recovery_code_vectors(case: dict[str, Any]) -> None:
    assert recovery_codes.normalize_recovery_code(case["input"]) == case["normalized"]
    assert len(case["normalized"]) == RECOVERY["normalized_length"]
    assert recovery_codes.hash_recovery_code(case["input"]) == case["hash"]


def test_generated_recovery_codes() -> None:
    assert RECOVERY["alphabet"] == recovery_codes.RECOVERY_ALPHABET
    generated = recovery_codes.generate_recovery_codes(50)
    assert len(generated.codes) == len(generated.hashes) == 50
    for code in generated.codes:
        assert re.fullmatch(RECOVERY["format"], code.expose())
    second = generated.codes[1].expose()
    assert recovery_codes.verify_recovery_code(second.lower(), generated.hashes) == 1
    assert recovery_codes.verify_recovery_code("0000-0000", generated.hashes) is None


# The harness's deterministic random source


def test_seeded_random_is_hmac_over_a_counter() -> None:
    source = SeededRandom("seed")
    first = hmac.digest(b"seed", (0).to_bytes(8, "big"), hashlib.sha256)
    second = hmac.digest(b"seed", (1).to_bytes(8, "big"), hashlib.sha256)
    assert source.token_bytes(10) == first[:10]
    assert source.token_bytes(30) == first[10:] + second[:8]
    assert SeededRandom("seed").token_bytes(40) == (first + second)[:40]


# JSON and UTF-8 as the web platform reads them


def test_json_matches_json_parse_and_stringify() -> None:
    assert _json.dumps({"a": [1, "ü", None], "b": "\ud800"}) == '{"a":[1,"ü",null],"b":"\\ud800"}'
    assert _json.loads("[1, 12345678901234567890]") == [1, 12345678901234567890]
    for bad in ("NaN", "Infinity", "-Infinity", "[" * 100_000, "[" * 501 + "]" * 501):
        with pytest.raises(ValueError, match="JSON"):
            _json.loads(bad)
    nested = "[" * 500 + "]" * 500
    assert _json.dumps(_json.loads(nested)) == nested
    # Brackets inside strings, escaped quotes included, do not count.
    assert _json.loads(json.dumps(["[" * 600 + '\\"' + "{" * 600])) == [
        "[" * 600 + '\\"' + "{" * 600
    ]
    # CPython's message for a syntax error changes between versions.
    with pytest.raises(json.JSONDecodeError):
        _json.loads("[1,]")


def test_utf8_decode_matches_text_decoder() -> None:
    assert utf8_decode(b"\xef\xbb\xbfa") == "a"
    assert utf8_decode(b"\xef\xbb\xbf\xef\xbb\xbfa") == "﻿a"
    # One U+FFFD per maximal subpart, as TextDecoder writes them.
    assert utf8_decode(b"\xf0\x9f\x98") == "�"
    assert utf8_decode(b"\xe0\x80\x80") == "���"
    assert utf8_decode(b"a\xffb") == "a�b"


# Review follow-ups: refusals that each need a test of their own


def test_rsa_floor_counts_bits_not_bytes() -> None:
    short = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    numbers = short.public_key().public_numbers()
    padded = {
        "kty": "RSA",
        "n": encoding.encode_base64url(numbers.n.to_bytes(256, "big")),
        "e": "AQAB",
    }
    with pytest.raises(jose.JwkError, match="2048"):
        jose.algorithm_of_jwk(padded)
    token = jose.sign_jwt(jose.generate_signing_key("RS256"), {})
    assert jose.verify_jwt(token, padded) is None


def test_rsa_signature_variants_are_refused() -> None:
    key = jose.generate_signing_key("RS256")
    data = b"data"
    signature = jose._sign(key, data)  # pyright: ignore[reportPrivateUsage]
    public = jose.public_key_from_jwk(dict(key.public_jwk), "RS256")
    assert jose.verify_signature("RS256", public, data, signature) is True
    assert jose.verify_signature("PS256", public, data, signature) is False
    stripped = signature.lstrip(b"\x00")
    assert jose.verify_signature("RS256", public, data, b"\x00" + signature) is False
    if stripped != signature:  # pragma: no cover - only when the signature starts with zero
        assert jose.verify_signature("RS256", public, data, stripped) is False
    private = key.private_key
    assert isinstance(private, rsa.RSAPrivateKey)
    wrong_salt = private.sign(
        data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=0), hashes.SHA256()
    )
    assert jose.verify_signature("PS256", public, data, wrong_salt) is False


def test_unseal_refuses_short_and_tampered_values() -> None:
    key = crypto.derive_seal_key("s" * 32, "test")
    sealed = encoding.decode_base64url(crypto.seal(key, b"hello"))
    for size in (0, 1, 12, 13, 27, 28):
        assert crypto.unseal(key, encoding.encode_base64url(sealed[:size])) is None, size
    for index in (0, 11, 12, len(sealed) - 1):
        flipped = bytearray(sealed)
        flipped[index] ^= 1
        assert crypto.unseal(key, encoding.encode_base64url(bytes(flipped))) is None, index
    assert crypto.unseal(key, encoding.encode_base64(sealed)) in (None, b"hello")
    assert crypto.unseal(key, encoding.encode_base64url(sealed)) == b"hello"


def test_seal_refuses_values_that_are_not_bytes() -> None:
    with pytest.raises(TypeError, match="str or bytes"):
        crypto.derive_seal_key(0, "i")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="str or bytes"):
        crypto.derive_seal_key(bytearray(b"x" * 32), "i")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    key = crypto.derive_seal_key(b"x" * 32, "i")
    with pytest.raises(TypeError, match="takes bytes"):
        crypto.seal(key, 5)  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
    with pytest.raises(TypeError, match="derive_seal_key"):
        crypto.SealKey(object(), key._aead)  # pyright: ignore[reportPrivateUsage]


def test_json_writes_numbers_as_javascript_does() -> None:
    cases = {
        1.0: "1",
        -0.0: "0",
        0.5: "0.5",
        1e-7: "1e-7",
        1.5e-7: "1.5e-7",
        0.000001: "0.000001",
        1e16: "10000000000000000",
        1e21: "1e+21",
        1.25e22: "1.25e+22",
        123.456: "123.456",
        -2.5: "-2.5",
        5e-324: "5e-324",
        1.7976931348623157e308: "1.7976931348623157e+308",
    }
    for value, text in cases.items():
        assert _json.dumps(value) == text, value
    assert _json.dumps(2**53 - 1) == "9007199254740991"
    assert _json.dumps(-(2**53 - 1)) == "-9007199254740991"
    assert _json.dumps(("a", True, False)) == '["a",true,false]'
    assert _json.dumps('\x00\x1f\x7f"\\\b\f\n\r\t') == '"\\u0000\\u001f\x7f\\"\\\\\\b\\f\\n\\r\\t"'
    for bad in (2**53, -(2**53), float("inf"), float("nan"), {1: "a"}, {"a": b"x"}, object()):
        with pytest.raises(ValueError, match="JSON"):
            _json.dumps(bad)
    deep: list[object] = []
    for _ in range(2000):
        deep = [deep]
    with pytest.raises(ValueError, match="nested"):
        _json.dumps(deep)


def test_json_reads_as_json_parse_does() -> None:
    assert _json.loads('{"a":1,"a":2}') == {"a": 2}
    assert _json.loads("[1.5,-0.0]") == [1.5, -0.0]
    assert _json.loads("12345678901234567890") == 12345678901234567890
    with pytest.raises(ValueError, match="too large"):
        _json.loads("1e400")
    with pytest.raises(json.JSONDecodeError):
        _json.loads("﻿{}")


def test_strict_decoders_refuse_odd_input() -> None:
    for bad in ("ab cd", "ab+d", "ab/d", "a=bc", "ab\n"):
        with pytest.raises(ValueError, match="invalid"):
            crypto.base64url_decode(bad)
    for bad in (chr(0x131) * 16, chr(0x17F) * 16):
        with pytest.raises(ValueError, match="invalid character"):
            totp.decode_totp_secret(bad)
    with pytest.raises(ValueError, match="unsupported totp algorithm"):
        totp.generate_totp_code("A" * 16, timestamp_ms=0, algorithm="MD5")  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]


def test_signing_key_and_phc_values_are_read_only() -> None:
    key = jose.generate_signing_key()
    with pytest.raises(TypeError):
        key.public_jwk["kid"] = "x"  # type: ignore[index]  # pyright: ignore[reportIndexIssue]
    parsed = password.parse_phc("$scrypt$ln=1,r=8,p=1$c2FsdA$aGFzaA")
    assert parsed is not None
    with pytest.raises(TypeError):
        parsed.params["ln"] = "2"  # type: ignore[index]  # pyright: ignore[reportIndexIssue]


@pytest.mark.parametrize(
    ("value", "text"),
    [
        ({}, "{}"),
        ([], "[]"),
        ({"a": [], "b": {}}, '{\n  "a": [],\n  "b": {}\n}'),
        (
            [1.0, {"k": [True, None]}],
            '[\n  1,\n  {\n    "k": [\n      true,\n      null\n    ]\n  }\n]',
        ),
        ("\ud800", '"\\ud800"'),
    ],
)
def test_json_dumps_indents_as_json_stringify_does(value: object, text: str) -> None:
    assert _json.dumps(value, indent=2) == text

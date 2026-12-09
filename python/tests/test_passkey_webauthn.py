"""The WebAuthn verifier, ported from the Rust verifier's tests, and the shared vectors."""

from __future__ import annotations

import contextlib
import hashlib
import random
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa

from tests._shared import spec, vector
from udibo.oauth2.crypto import base64url_encode
from udibo.oauth2.identity._cbor import encode
from udibo.oauth2.identity.passkeys import PasskeyAlgorithm
from udibo.oauth2.identity.passkeys._webauthn import (
    AssertionInput,
    Expected,
    Invalid,
    RegistrationInput,
    VerifiedAssertion,
    VerifiedRegistration,
    _check_client_data,  # pyright: ignore[reportPrivateUsage]
    _format_aaguid,  # pyright: ignore[reportPrivateUsage]
    _verify,  # pyright: ignore[reportPrivateUsage]
    der_signature_to_raw,
    is_canonical_base64url,
    parse_authenticator_data,
    read_cose_key,
)

AUTHENTICATOR_DATA = vector("passkey-authenticator-data.json")
PASSKEYS_SPEC = spec("passkeys.yaml")
RP_ID = "example.org"
ORIGIN = "https://example.org"
CHALLENGE = "Y2hhbGxlbmdl"
UP, UV, BE, BS, AT, ED = 0x01, 0x04, 0x08, 0x10, 0x40, 0x80


def expected(*, top_origins: tuple[str, ...] = (), require_uv: bool = False) -> Expected:
    return Expected(CHALLENGE, (ORIGIN,), top_origins, RP_ID, require_uv)


def auth_data(flags: int, count: int, tail: bytes = b"", rp_id: str = RP_ID) -> bytes:
    return (
        hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big") + tail
    )


def attested_tail(credential_id: bytes, cose_key: bytes) -> bytes:
    return bytes(16) + len(credential_id).to_bytes(2, "big") + credential_id + cose_key


def ed25519_key() -> tuple[ed25519.Ed25519PrivateKey, bytes]:
    key = ed25519.Ed25519PrivateKey.generate()
    return key, encode({1: 1, 3: -8, -1: 6, -2: key.public_key().public_bytes_raw()})


def es256_entries() -> tuple[bytes, bytes]:
    numbers = ec.generate_private_key(ec.SECP256R1()).public_key().public_numbers()
    return numbers.x.to_bytes(32, "big"), numbers.y.to_bytes(32, "big")


# Authenticator data


def test_passes_the_shared_authenticator_data_vectors() -> None:
    vectors = AUTHENTICATOR_DATA
    assert vectors["cases"]
    for case in vectors["cases"]:
        # Python reads authenticator data as strictly as Rust: every CBOR item
        # must be minimally and correctly encoded.
        outcome = case["expected"]["rust"]
        data = bytes.fromhex(case["authenticator_data"])
        if outcome.get("refused"):
            with pytest.raises(Invalid):
                parse_authenticator_data(data)
        else:
            attested = parse_authenticator_data(data).attested
            assert attested is not None
            assert attested.public_key.hex() == outcome["credential_public_key"], case["name"]


def test_reads_the_header_and_the_attested_credential() -> None:
    _, key = ed25519_key()
    data = parse_authenticator_data(auth_data(UP | AT, 7, attested_tail(b"\x09" * 16, key)))
    assert data.sign_count == 7
    assert data.attested is not None
    assert data.attested.credential_id == b"\x09" * 16
    assert data.attested.public_key == key
    assert data.attested.aaguid == bytes(16)


def test_refuses_every_truncation() -> None:
    _, key = ed25519_key()
    whole = auth_data(
        UP | AT | ED, 0, attested_tail(b"\x01" * 32, key) + encode({"credProtect": 1})
    )
    parse_authenticator_data(whole)
    for length in range(len(whole)):
        with pytest.raises(Invalid):
            parse_authenticator_data(whole[:length])


def test_refuses_bytes_after_the_credential_key_or_the_extensions() -> None:
    _, key = ed25519_key()
    for data in (
        auth_data(UP | AT, 0, attested_tail(b"\x01" * 16, key) + b"\x00"),
        auth_data(UP, 0, b"\x00"),
        auth_data(UP | ED, 0, encode({}) + b"\xa0"),
    ):
        with pytest.raises(Invalid):
            parse_authenticator_data(data)


def test_refuses_a_credential_id_length_past_the_end() -> None:
    with pytest.raises(Invalid):
        parse_authenticator_data(auth_data(UP | AT, 0, bytes(16) + b"\xff\xff" + b"\x01" * 8))


def test_refuses_a_credential_key_that_is_not_minimally_encoded() -> None:
    _, key = ed25519_key()
    padded = bytes([0xB8, key[0] & 0x1F]) + key[1:]
    with pytest.raises(Invalid):
        parse_authenticator_data(auth_data(UP | AT, 0, attested_tail(b"\x01" * 16, padded)))


def test_refuses_extensions_that_are_not_a_map() -> None:
    with pytest.raises(Invalid):
        parse_authenticator_data(auth_data(UP | ED, 0, encode(1)))
    parse_authenticator_data(auth_data(UP | ED, 0, encode({})))


def test_refuses_backed_up_without_backup_eligible() -> None:
    with pytest.raises(Invalid):
        parse_authenticator_data(auth_data(UP | BS, 0)).backup()
    assert parse_authenticator_data(auth_data(UP | BE, 0)).backup() == (True, False)


def test_never_raises_anything_but_invalid_on_mutated_input() -> None:
    rng = random.Random(0x2545F4914F6CDD1D)
    numbers = es256_entries()
    key = encode({1: 2, 3: -7, -1: 1, -2: numbers[0], -3: numbers[1]})
    seed = auth_data(UP | AT, 0, attested_tail(b"\x01" * 16, key))
    for _ in range(5_000):
        data = bytearray(seed[: rng.randrange(len(seed) + 8)])
        for _ in range(rng.randrange(6)):
            if data:
                data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            parsed = parse_authenticator_data(bytes(data))
            parsed.backup()
            if parsed.attested is not None:
                read_cose_key(parsed.attested.public_key)
        except Invalid:
            pass
        with contextlib.suppress(Invalid):
            der_signature_to_raw(bytes(data))


# COSE keys


def _cose_and_signer(algorithm: str) -> tuple[bytes, Callable[[bytes], bytes]]:
    if algorithm == "ES256":
        key = ec.generate_private_key(ec.SECP256R1())
        n = key.public_key().public_numbers()
        cose = encode(
            {1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
        )

        def sign_es(data: bytes) -> bytes:
            return key.sign(data, ec.ECDSA(hashes.SHA256()))

        return cose, sign_es
    if algorithm == "EdDSA":
        ed, cose = ed25519_key()
        return cose, ed.sign
    if algorithm == "RS256":
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        p = rsa_key.public_key().public_numbers()
        cose = encode({1: 3, 3: -257, -1: p.n.to_bytes(256, "big"), -2: p.e.to_bytes(3, "big")})

        def sign_rs(data: bytes) -> bytes:
            return rsa_key.sign(data, padding.PKCS1v15(), hashes.SHA256())

        return cose, sign_rs
    generate: dict[
        str,
        Callable[[], mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey],
    ] = {
        "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
        "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate,
    }
    ml = generate[algorithm]()
    alg = PasskeyAlgorithm(algorithm).cose_id
    return encode({1: 7, 3: alg, -1: ml.public_key().public_bytes_raw()}), ml.sign


@pytest.mark.parametrize("algorithm", [a.value for a in PasskeyAlgorithm])
def test_reads_a_key_of_each_algorithm_and_verifies_its_signatures(algorithm: str) -> None:
    cose, sign = _cose_and_signer(algorithm)
    passkey_algorithm, key = read_cose_key(cose)
    assert passkey_algorithm == algorithm
    signature = sign(b"signed")
    if algorithm == "ES256":
        assert _verify(passkey_algorithm, key, b"signed", signature)
        with pytest.raises(Invalid):
            _verify(passkey_algorithm, key, b"signed", der_signature_to_raw(signature))
    assert _verify(passkey_algorithm, key, b"signed", signature)
    assert not _verify(passkey_algorithm, key, b"other", signature)


def test_refuses_an_ec2_key_with_the_wrong_type_curve_or_sizes() -> None:
    x, y = es256_entries()

    def key(kty: int, crv: int, x: bytes, y: bytes) -> bytes:
        return encode({1: kty, 3: -7, -1: crv, -2: x, -3: y})

    read_cose_key(key(2, 1, x, y))
    off_curve = y[:31] + bytes([y[31] ^ 1])
    for bad in (
        key(1, 1, x, y),
        key(2, 2, x, y),
        key(2, 1, x[1:], y),
        key(2, 1, x, y + b"\x00"),
        key(2, 1, x, off_curve),
        encode({1: 2, 3: -7, -1: 1, -2: x}),
        encode({1: 2, 3: -7, -1: True, -2: x, -3: y}),
    ):
        with pytest.raises(Invalid):
            read_cose_key(bad)


def test_refuses_an_okp_key_on_another_curve_or_of_another_size() -> None:
    raw = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes_raw()

    def key(crv: int, x: bytes, kty: int = 1) -> bytes:
        return encode({1: kty, 3: -8, -1: crv, -2: x})

    read_cose_key(key(6, raw))
    for bad in (key(7, raw), key(6, raw[:31]), key(6, raw, kty=2)):
        with pytest.raises(Invalid):
            read_cose_key(bad)


@pytest.mark.parametrize(
    "modulus",
    [
        b"\xc5" * 128,
        b"\x00" * 128 + b"\xc5" * 128,
        b"\x7f" + b"\xff" * 255,
        b"\xc5" * 1025,
    ],
)
def test_refuses_an_rsa_key_outside_2048_to_8192_bits(modulus: bytes) -> None:
    with pytest.raises(Invalid):
        read_cose_key(encode({1: 3, 3: -257, -1: modulus, -2: b"\x01\x00\x01"}))


def test_refuses_an_rsa_key_of_the_wrong_type_or_without_an_exponent() -> None:
    cose, _ = _cose_and_signer("RS256")
    for bad in (
        encode({1: 2, 3: -257, -1: b"\xc5" * 256, -2: b"\x01\x00\x01"}),
        encode({1: 3, 3: -257, -1: b"\xc5" * 256}),
        encode({1: 3, 3: -257, -1: b"\xc5" * 256, -2: b""}),
    ):
        with pytest.raises(Invalid):
            read_cose_key(bad)
    read_cose_key(cose)


def test_refuses_an_ml_dsa_key_of_another_variants_size() -> None:
    raw = mldsa.MLDSA44PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(Invalid):
        read_cose_key(encode({1: 7, 3: -49, -1: raw}))
    with pytest.raises(Invalid):
        read_cose_key(encode({1: 1, 3: -48, -1: raw}))
    read_cose_key(encode({1: 7, 3: -48, -1: raw}))


def test_refuses_unknown_algorithms_and_non_minimal_encodings() -> None:
    x, y = es256_entries()

    def entries(alg: object) -> dict[int, object]:
        return {1: 2, 3: alg, -1: 1, -2: x, -3: y}

    padded = bytes([0xB8, 5]) + encode(entries(-7))[1:]
    for bad in (
        encode(entries(-35)),
        encode(entries(-65535)),
        encode(entries("ES256")),
        padded,
        b"",
        encode([1, 2]),
        encode(entries(-7)) + b"\x00",
    ):
        with pytest.raises(Invalid):
            read_cose_key(bad)


# DER signatures


def der(r: bytes, s: bytes) -> bytes:
    body = bytes([0x02, len(r)]) + r + bytes([0x02, len(s)]) + s
    return bytes([0x30, len(body)]) + body


def test_left_pads_short_integers_and_strips_the_sign_byte() -> None:
    raw = der_signature_to_raw(der(b"\x00" + b"\x80" * 32, b"\x01"))
    assert raw[:32] == b"\x80" * 32
    assert raw[32:63] == bytes(31)
    assert raw[63] == 1
    assert der_signature_to_raw(der(b"\x00", b"\x01"))[:32] == bytes(32)


def test_refuses_signatures_that_are_not_strict_der() -> None:
    ok = b"\x11" * 32
    der_signature_to_raw(der(ok, ok))
    long_form = bytearray(der(ok, ok))
    long_form[1:2] = bytes([0x81, 68])
    wrong_tag = bytearray(der(ok, ok))
    wrong_tag[0] = 0x31
    short_length = bytearray(der(ok, ok))
    short_length[1] -= 1
    for bad in (
        der(b"\x80", ok),
        der(b"\x00\x01", ok),
        der(b"", ok),
        der(b"\x11" * 33, ok),
        der(b"\x00" + b"\x11" * 32 + b"\x11", ok),
        der(ok, ok) + b"\x00",
        bytes(long_form),
        bytes(wrong_tag),
        bytes(short_length),
        b"\x30",
        b"",
        bytes([0x30, 3, 0x02, 1, 1]),
        bytes([0x30, 2, 0x03, 0]),
    ):
        with pytest.raises(Invalid):
            der_signature_to_raw(bad)


# Client data


def check(data: bytes, ceremony: Any, top_origins: tuple[str, ...] = ()) -> bytes:
    return _check_client_data(base64url_encode(data), ceremony, expected(top_origins=top_origins))


def create(extra: str = "") -> bytes:
    return f'{{"type":"webauthn.create","challenge":"{CHALLENGE}","origin":"{ORIGIN}"{extra}}}'.encode()


def get(extra: str = "") -> bytes:
    return (
        f'{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":"{ORIGIN}"{extra}}}'.encode()
    )


def test_accepts_the_expected_type_challenge_and_origin() -> None:
    assert check(get(), "get") == get()
    check(get(',"crossOrigin":false'), "get")
    for bad, ceremony in (
        (get(), "create"),
        (create(), "get"),
        (get().replace(CHALLENGE.encode(), b"other"), "get"),
        (f'{{"type":"webauthn.get","challenge":7,"origin":"{ORIGIN}"}}'.encode(), "get"),
    ):
        with pytest.raises(Invalid):
            check(bad, ceremony)


def test_refuses_a_byte_order_mark_invalid_utf8_duplicate_members_and_constants() -> None:
    for bad in (
        b"\xef\xbb\xbf" + get(),
        get()[:1] + b"\xff" + get()[1:],
        get(',"origin":"https://evil.test"'),
        get(',"x":NaN'),
        get(',"x":Infinity'),
        b"[" * 5000 + b"]" * 5000,
    ):
        with pytest.raises(Invalid):
            check(bad, "get")
    with pytest.raises(Invalid):
        _check_client_data("A" * 70_000, "get", expected())
    with pytest.raises(Invalid):
        _check_client_data("not base64url!", "get", expected())


def test_refuses_client_data_that_is_not_an_object() -> None:
    for bad in (f'["webauthn.get","{CHALLENGE}","{ORIGIN}",null,null]'.encode(), b"null"):
        with pytest.raises(Invalid):
            check(bad, "get")


def test_refuses_another_origin_or_a_non_string_one() -> None:
    for bad in (
        f'{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":["{ORIGIN}"]}}'.encode(),
        f'{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":"{ORIGIN}/"}}'.encode(),
        f'{{"type":"webauthn.get","challenge":"{CHALLENGE}"}}'.encode(),
    ):
        with pytest.raises(Invalid):
            check(bad, "get")


@pytest.mark.parametrize("ceremony", ["create", "get"])
def test_refuses_a_cross_origin_ceremony_by_default(ceremony: str) -> None:
    build = create if ceremony == "create" else get
    for extra in (
        ',"crossOrigin":true',
        ',"crossOrigin":true,"topOrigin":"https://a.test"',
        ',"crossOrigin":1',
        ',"topOrigin":"https://a.test"',
        ',"crossOrigin":false,"topOrigin":"https://a.test"',
        ',"topOrigin":{}',
        ',"crossOrigin":[]',
    ):
        with pytest.raises(Invalid):
            check(build(extra), ceremony)
    for extra in (
        ',"crossOrigin":false',
        ',"crossOrigin":null',
        ',"crossOrigin":0',
        ',"crossOrigin":""',
        ',"topOrigin":""',
        ',"topOrigin":null',
        ',"topOrigin":0',
    ):
        check(build(extra), ceremony)


@pytest.mark.parametrize("ceremony", ["create", "get"])
def test_accepts_a_cross_origin_ceremony_only_under_an_allowed_top_origin(ceremony: str) -> None:
    build = create if ceremony == "create" else get
    allowed = ("https://portal.test",)
    check(build(',"crossOrigin":true,"topOrigin":"https://portal.test"'), ceremony, allowed)
    check(build(), ceremony, allowed)
    for extra in (
        ',"crossOrigin":true,"topOrigin":"https://evil.test"',
        ',"crossOrigin":true',
        ',"crossOrigin":true,"topOrigin":["https://portal.test"]',
        ',"crossOrigin":false,"topOrigin":"https://portal.test"',
    ):
        with pytest.raises(Invalid):
            check(build(extra), ceremony, allowed)


def test_checks_the_token_binding_status_each_ceremony_accepts() -> None:
    def binding(status: str) -> str:
        return f',"tokenBinding":{{"status":"{status}"}}'

    check(create(binding("not-supported")), "create")
    check(get(binding("notSupported")), "get")
    check(get(binding("present")), "get")
    check(get(',"tokenBinding":false'), "get")
    for bad, ceremony in (
        (create(binding("notSupported")), "create"),
        (get(binding("not-supported")), "get"),
        (get(binding("bogus")), "get"),
        (get(',"tokenBinding":"present"'), "get"),
        (get(',"tokenBinding":{"status":1}'), "get"),
    ):
        with pytest.raises(Invalid):
            check(bad, ceremony)


def test_accepts_only_canonical_unpadded_base64url() -> None:
    assert is_canonical_base64url("AQID")
    assert is_canonical_base64url("AQ")
    for bad in ("AR", "AQ==", "A+/=", "A"):
        assert not is_canonical_base64url(bad)


def test_formats_the_aaguid_as_a_uuid() -> None:
    assert _format_aaguid(bytes(range(16))) == "00010203-0405-0607-0809-0a0b0c0d0e0f"


# Ceremonies


def client_data(kind: str) -> bytes:
    return f'{{"type":"{kind}","challenge":"{CHALLENGE}","origin":"{ORIGIN}"}}'.encode()


def register(
    data: bytes, credential_id: bytes, *, require_uv: bool = False
) -> VerifiedRegistration:
    attestation = encode({"fmt": "none", "attStmt": {}, "authData": data})
    id_ = base64url_encode(credential_id)
    return _register_input(
        RegistrationInput(
            id=id_,
            raw_id=id_,
            type="public-key",
            client_data_json=base64url_encode(client_data("webauthn.create")),
            attestation_object=base64url_encode(attestation),
            transports=["usb", "", "x" * 33, *[f"t{i}" for i in range(10)]],
        ),
        require_uv=require_uv,
    )


def _register_input(
    response: RegistrationInput, *, require_uv: bool = False
) -> VerifiedRegistration:
    from udibo.oauth2.identity.passkeys._webauthn import verify_registration  # noqa: PLC0415

    return verify_registration(response, expected(require_uv=require_uv), [PasskeyAlgorithm.EDDSA])


def test_registers_only_for_this_rp_id_with_user_presence() -> None:
    _, cose = ed25519_key()
    id_ = b"\x07" * 16
    tail = attested_tail(id_, cose)
    verified = register(auth_data(UP | AT, 0, tail), id_)
    assert verified.transports == ("usb", "t0", "t1", "t2", "t3", "t4", "t5", "t6")
    assert verified.user_verified is False
    for data in (
        auth_data(UP | AT, 0, tail, rp_id="example.com"),
        auth_data(AT, 0, tail),
        auth_data(UP, 0),
    ):
        with pytest.raises(Invalid):
            register(data, id_)
    with pytest.raises(Invalid):
        register(auth_data(UP | AT, 0, tail), id_, require_uv=True)
    assert register(auth_data(UP | UV | AT, 0, tail), id_, require_uv=True).user_verified


@pytest.mark.parametrize(("length", "ok"), [(1, True), (1023, True), (1024, False), (0, False)])
def test_registers_credential_ids_of_1_to_1023_bytes(length: int, ok: bool) -> None:
    _, cose = ed25519_key()
    id_ = b"\x03" * length
    data = auth_data(UP | AT, 0, attested_tail(id_, cose))
    if ok:
        register(data, id_)
    else:
        with pytest.raises(Invalid):
            register(data, id_)


def test_refuses_a_registration_whose_id_is_not_the_attested_credential() -> None:
    _, cose = ed25519_key()
    data = auth_data(UP | AT, 0, attested_tail(b"\x07" * 16, cose))
    with pytest.raises(Invalid):
        register(data, b"\x08" * 16)


@pytest.mark.parametrize(
    "attestation",
    [
        {"fmt": 1, "attStmt": {}, "authData": b""},
        {"fmt": "none", "attStmt": [], "authData": b""},
        {"fmt": "none", "attStmt": {}, "authData": "text"},
        ["none"],
    ],
)
def test_refuses_an_attestation_object_that_is_not_well_formed(attestation: object) -> None:
    id_ = base64url_encode(b"\x07" * 16)
    with pytest.raises(Invalid):
        _register_input(
            RegistrationInput(
                id=id_,
                raw_id=id_,
                type="public-key",
                client_data_json=base64url_encode(client_data("webauthn.create")),
                attestation_object=base64url_encode(encode(attestation)),
                transports=[],
            )
        )
    with pytest.raises(Invalid):
        _register_input(
            RegistrationInput(id_, id_, "public-key", "", base64url_encode(b"\x1c"), [])
        )


def assert_with(
    key: ed25519.Ed25519PrivateKey, cose: bytes, data: bytes, *, require_uv: bool = False
) -> VerifiedAssertion:
    from udibo.oauth2.identity.passkeys._webauthn import verify_assertion  # noqa: PLC0415

    client = client_data("webauthn.get")
    signature = key.sign(data + hashlib.sha256(client).digest())
    return verify_assertion(
        AssertionInput(
            id="AQID",
            raw_id="AQID",
            type="public-key",
            client_data_json=base64url_encode(client),
            authenticator_data=base64url_encode(data),
            signature=base64url_encode(signature),
        ),
        expected(require_uv=require_uv),
        cose,
    )


def test_verifies_assertions_only_for_this_rp_id_with_user_presence() -> None:
    key, cose = ed25519_key()
    verified = assert_with(key, cose, auth_data(UP | UV, 4))
    assert (verified.sign_count, verified.user_verified) == (4, True)
    for data in (auth_data(UP, 4, rp_id="example.com"), auth_data(0, 4)):
        with pytest.raises(Invalid):
            assert_with(key, cose, data)
    with pytest.raises(Invalid):
        assert_with(key, cose, auth_data(UP, 4), require_uv=True)
    with pytest.raises(Invalid):
        assert_with(key, cose, auth_data(UP | BS, 4))


@pytest.mark.parametrize(
    ("id_", "raw_id", "kind"),
    [("", "", "public-key"), ("AQID", "AQIE", "public-key"), ("AQID", "AQID", "password")],
)
def test_refuses_a_credential_of_another_type_or_mismatched_ids(
    id_: str, raw_id: str, kind: str
) -> None:
    from udibo.oauth2.identity.passkeys._webauthn import verify_assertion  # noqa: PLC0415

    _, cose = ed25519_key()
    with pytest.raises(Invalid):
        verify_assertion(
            AssertionInput(
                id_, raw_id, kind, base64url_encode(client_data("webauthn.get")), "", ""
            ),
            expected(),
            cose,
        )


# spec/passkeys.yaml


def test_replays_the_shared_passkey_spec() -> None:

    from udibo.oauth2.identity.passkeys import (  # noqa: PLC0415
        DEFAULT_PASSKEY_ALGORITHMS,
        DEFAULT_PASSKEY_CHALLENGE_TTL,
        DEFAULT_PASSKEY_LIMIT,
        service,
    )

    spec = PASSKEYS_SPEC
    assert list(DEFAULT_PASSKEY_ALGORITHMS) == spec["algorithms"]["default"]
    assert spec["algorithms"]["opt_in"] == ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
    assert {a.value for a in PasskeyAlgorithm} == {
        *spec["algorithms"]["default"],
        *spec["algorithms"]["opt_in"],
    }
    defaults = {item["name"]: item["value"] for item in spec["defaults"]}
    assert defaults == {
        "challenge_ttl": DEFAULT_PASSKEY_CHALLENGE_TTL.total_seconds(),
        "max_passkeys_per_user": DEFAULT_PASSKEY_LIMIT,
        "max_user_handle_bytes": service._MAX_USER_HANDLE_BYTES,  # pyright: ignore[reportPrivateUsage]
        "max_name_length": service._MAX_NAME_LENGTH,  # pyright: ignore[reportPrivateUsage]
        "resident_key": "required",
        "registration_user_verification": "preferred",
        "authentication_user_verification": "preferred",
        "attestation": "none",
    }
    assert {rule["id"] for rule in spec["rules"] if "vectors" not in rule} == {
        "backup-eligibility-unchanged",
        "unrequested-attestation-ignored",
        "rsa-key-size",
        "relying-party-origins",
        "cross-origin-refused",
        "user-verification-required",
    }
    assert {rule["id"] for rule in spec["rules"] if "vectors" in rule} == {
        "well-formed-attestation-object",
        "credential-key-as-sent",
        "strict-client-data",
        "es256-strict-der",
    }


@pytest.mark.parametrize(
    "repeated",
    [
        ',"origin":"https://evil.test","origin":"https://example.org"',
        ',"crossOrigin":true,"crossOrigin":false',
        ',"type":"webauthn.create","type":"webauthn.get"',
        ',"tokenBinding":{"status":"present","status":"supported"}',
    ],
)
def test_refuses_a_repeated_member_even_when_the_allowed_value_comes_last(repeated: str) -> None:
    # Without the repeat the last value of each member passes.
    with pytest.raises(Invalid):
        check(get(repeated), "get")


def test_refuses_a_lone_surrogate_escape() -> None:
    with pytest.raises(Invalid):
        check(get(r',"x":"\ud800"'), "get")
    check(get(r',"x":"😀"'), "get")

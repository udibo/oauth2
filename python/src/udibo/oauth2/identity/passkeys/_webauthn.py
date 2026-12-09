"""The WebAuthn checks a passkey ceremony runs, on pyca/cryptography.

It mirrors the Rust port's verifier (``udibo-oauth2-identity``'s
``passkeys/webauthn.rs``) and ``spec/passkeys.yaml``: no attestation is read,
authenticator data must be minimally encoded CBOR, and every refusal is the
same :class:`Invalid`, which the service reports as ``invalid``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal, cast

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519

from udibo.oauth2._crypto.encoding import decode_base64url, encode_base64url
from udibo.oauth2._crypto.jose import (
    JwkError,
    PublicKey,
    public_key_from_jwk,
    verify_signature,
)
from udibo.oauth2.identity._cbor import CborError, CborValue, Encoding, decode, decode_first
from udibo.oauth2.identity.passkeys._algorithms import PasskeyAlgorithm

__all__ = [
    "MAX_CREDENTIAL_ID_BYTES",
    "MAX_FIELD_CHARS",
    "MAX_TRANSPORTS",
    "AssertionInput",
    "AttestedCredential",
    "AuthenticatorData",
    "Expected",
    "Invalid",
    "RegistrationInput",
    "VerifiedAssertion",
    "VerifiedRegistration",
    "der_signature_to_raw",
    "is_canonical_base64url",
    "parse_authenticator_data",
    "read_cose_key",
    "rsa_modulus_bits_allowed",
    "verify_assertion",
    "verify_registration",
]

MAX_FIELD_CHARS: Final = 64 * 1024
MAX_CREDENTIAL_ID_BYTES: Final = 1023
MAX_TRANSPORTS: Final = 8
_MAX_TRANSPORT_BYTES: Final = 32
_RSA_MIN_BITS: Final = 2048
_RSA_MAX_BITS: Final = 8192

_FLAG_UP: Final = 1 << 0
_FLAG_UV: Final = 1 << 2
_FLAG_BE: Final = 1 << 3
_FLAG_BS: Final = 1 << 4
_FLAG_AT: Final = 1 << 6
_FLAG_ED: Final = 1 << 7

_ML_DSA_PUBLIC_KEY_BYTES: Final = {
    PasskeyAlgorithm.ML_DSA_44: 1312,
    PasskeyAlgorithm.ML_DSA_65: 1952,
    PasskeyAlgorithm.ML_DSA_87: 2592,
}


class Invalid(Exception):  # noqa: N818 - mirrors the Rust verifier's single refusal
    """The response failed a check; the service answers ``invalid``."""


@dataclass(frozen=True, slots=True)
class Expected:
    """What the response must match."""

    challenge: str
    origins: Sequence[str]
    top_origins: Sequence[str]
    rp_id: str
    require_user_verification: bool


@dataclass(frozen=True, slots=True)
class AttestedCredential:
    """The attested credential data in registration authenticator data."""

    aaguid: bytes
    credential_id: bytes
    public_key: bytes


@dataclass(frozen=True, slots=True)
class AuthenticatorData:
    """Parsed authenticator data."""

    rp_id_hash: bytes
    flags: int
    sign_count: int
    attested: AttestedCredential | None

    def has(self, flag: int) -> bool:
        """Whether ``flag`` is set."""
        return self.flags & flag != 0

    def backup(self) -> tuple[bool, bool]:
        """``(eligible, backed_up)``; backed up without being eligible is invalid."""
        eligible, backed_up = self.has(_FLAG_BE), self.has(_FLAG_BS)
        if backed_up and not eligible:
            raise Invalid
        return eligible, backed_up


@dataclass(frozen=True, slots=True)
class VerifiedRegistration:
    """What a verified registration response holds."""

    credential_id: str
    public_key: bytes
    sign_count: int
    transports: tuple[str, ...]
    aaguid: str
    multi_device: bool
    backed_up: bool
    user_verified: bool


@dataclass(frozen=True, slots=True)
class VerifiedAssertion:
    """What a verified assertion holds."""

    sign_count: int
    multi_device: bool
    backed_up: bool
    user_verified: bool


@dataclass(frozen=True, slots=True)
class RegistrationInput:
    """The registration response's fields, already checked to be strings."""

    id: str
    raw_id: str
    type: str
    client_data_json: str
    attestation_object: str
    transports: Sequence[str]


@dataclass(frozen=True, slots=True)
class AssertionInput:
    """The assertion response's fields, already checked to be strings."""

    id: str
    raw_id: str
    type: str
    client_data_json: str
    authenticator_data: str
    signature: str


def parse_authenticator_data(data: bytes) -> AuthenticatorData:
    """Parse authenticator data, refusing trailing bytes and non-minimal CBOR.

    Raises:
        Invalid: When it is malformed.

    """
    if len(data) < 37:
        raise Invalid
    rp_id_hash, flags, counter = data[:32], data[32], int.from_bytes(data[33:37], "big")
    rest = data[37:]
    attested = None
    try:
        if flags & _FLAG_AT:
            if len(rest) < 18:
                raise Invalid
            aaguid, length = rest[:16], int.from_bytes(rest[16:18], "big")
            credential_id = rest[18 : 18 + length]
            if len(credential_id) != length:
                raise Invalid
            after_id = rest[18 + length :]
            _, after_key = decode_first(after_id, Encoding.MINIMAL)
            public_key = after_id[: len(after_id) - len(after_key)]
            attested = AttestedCredential(aaguid, credential_id, public_key)
            rest = after_key
        if flags & _FLAG_ED:
            extensions, rest = decode_first(rest, Encoding.MINIMAL)
            if not isinstance(extensions, dict):
                raise Invalid
    except CborError:
        raise Invalid from None
    if rest:
        raise Invalid
    return AuthenticatorData(rp_id_hash, flags, counter, attested)


def _decode_field(value: str) -> bytes:
    if len(value) > MAX_FIELD_CHARS:
        raise Invalid
    try:
        return decode_base64url(value)
    except ValueError:
        raise Invalid from None


def is_canonical_base64url(value: str) -> bool:
    """Whether ``value`` is unpadded base64url that re-encodes to itself."""
    try:
        return encode_base64url(decode_base64url(value)) == value
    except ValueError:
        return False


def _truthy(value: object) -> bool:
    """JavaScript truthiness for a parsed JSON value."""
    if value is None or value is False:
        return False
    if isinstance(value, int | float) and not isinstance(value, bool):
        return value == value and value != 0  # noqa: PLR0124 - NaN is falsy
    if isinstance(value, str):
        return value != ""
    return True


def _reject_constant(name: str) -> object:
    raise ValueError(name)


def _unique_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Refuse a repeated member, as Rust's serde reader does.

    ``json.loads`` keeps the last of a repeated key, so a client data object
    could show one origin to a proxy and another to this check.
    """
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("repeated member")
    return members


def _check_client_data(
    encoded: str, ceremony: Literal["create", "get"], expected: Expected
) -> bytes:
    raw = _decode_field(encoded)
    if raw.startswith(b"\xef\xbb\xbf"):
        raise Invalid
    try:
        data: object = json.loads(
            raw.decode("utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_members,
        )
        # A lone surrogate escape (``"\\ud800"``) is not Unicode text.
        json.dumps(data, ensure_ascii=False).encode("utf-8")
    except (UnicodeError, ValueError, RecursionError):
        raise Invalid from None
    if not isinstance(data, dict):
        raise Invalid
    client = cast("dict[str, object]", data)
    kind, statuses = (
        ("webauthn.create", ("present", "supported", "not-supported"))
        if ceremony == "create"
        else ("webauthn.get", ("present", "supported", "notSupported"))
    )
    if client.get("type") != kind or client.get("challenge") != expected.challenge:
        raise Invalid
    cross_origin, top_origin = _truthy(client.get("crossOrigin")), client.get("topOrigin")
    if (cross_origin or _truthy(top_origin)) and not (
        cross_origin and isinstance(top_origin, str) and top_origin in expected.top_origins
    ):
        raise Invalid
    origin = client.get("origin")
    if not isinstance(origin, str) or origin not in expected.origins:
        raise Invalid
    binding = client.get("tokenBinding")
    if _truthy(binding):
        if not isinstance(binding, dict):
            raise Invalid
        status = cast("dict[str, object]", binding).get("status")
        if not isinstance(status, str) or status not in statuses:
            raise Invalid
    return raw


def _check_rp_id_hash(data: AuthenticatorData, rp_id: str) -> None:
    expected = hashlib.sha256(rp_id.encode("utf-8")).digest()
    if not _equal(data.rp_id_hash, expected):
        raise Invalid


def _equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


def _check_flags(data: AuthenticatorData, expected: Expected) -> None:
    if not data.has(_FLAG_UP):
        raise Invalid
    if expected.require_user_verification and not data.has(_FLAG_UV):
        raise Invalid


def _format_aaguid(raw: bytes) -> str:
    text = raw.hex()
    return "-".join((text[0:8], text[8:12], text[12:16], text[16:20], text[20:32]))


def _check_credential(id_: str, raw_id: str, kind: str) -> None:
    if not id_ or id_ != raw_id or kind != "public-key":
        raise Invalid


def verify_registration(
    response: RegistrationInput, expected: Expected, allowed: Sequence[PasskeyAlgorithm]
) -> VerifiedRegistration:
    """Verify a registration response, ignoring any attestation statement.

    Raises:
        Invalid: When any check fails.

    """
    try:
        attestation = decode(_decode_field(response.attestation_object), Encoding.LENIENT)
    except CborError:
        raise Invalid from None
    if not isinstance(attestation, dict):
        raise Invalid
    auth_data = attestation.get("authData")
    if (
        not isinstance(attestation.get("fmt"), str)
        or not isinstance(attestation.get("attStmt"), dict)
        or not isinstance(auth_data, bytes)
    ):
        raise Invalid
    _check_credential(response.id, response.raw_id, response.type)
    _check_client_data(response.client_data_json, "create", expected)
    data = parse_authenticator_data(auth_data)
    _check_rp_id_hash(data, expected.rp_id)
    _check_flags(data, expected)
    attested = data.attested
    if attested is None or not 0 < len(attested.credential_id) <= MAX_CREDENTIAL_ID_BYTES:
        raise Invalid
    credential_id = encode_base64url(attested.credential_id)
    if response.id != credential_id:
        raise Invalid
    algorithm, _ = read_cose_key(attested.public_key)
    if algorithm not in allowed:
        raise Invalid
    multi_device, backed_up = data.backup()
    return VerifiedRegistration(
        credential_id=credential_id,
        public_key=attested.public_key,
        sign_count=data.sign_count,
        transports=tuple(
            transport
            for transport in response.transports
            if 0 < len(transport.encode("utf-8")) <= _MAX_TRANSPORT_BYTES
        )[:MAX_TRANSPORTS],
        aaguid=_format_aaguid(attested.aaguid),
        multi_device=multi_device,
        backed_up=backed_up,
        user_verified=data.has(_FLAG_UV),
    )


def verify_assertion(
    response: AssertionInput, expected: Expected, stored_public_key: bytes
) -> VerifiedAssertion:
    """Verify an assertion against a stored COSE key.

    Raises:
        Invalid: When any check fails.

    """
    _check_credential(response.id, response.raw_id, response.type)
    client_data = _check_client_data(response.client_data_json, "get", expected)
    auth_data = _decode_field(response.authenticator_data)
    signature = _decode_field(response.signature)
    data = parse_authenticator_data(auth_data)
    _check_rp_id_hash(data, expected.rp_id)
    _check_flags(data, expected)
    algorithm, key = read_cose_key(stored_public_key)
    multi_device, backed_up = data.backup()
    signed = auth_data + hashlib.sha256(client_data).digest()
    if not _verify(algorithm, key, signed, signature):
        raise Invalid
    return VerifiedAssertion(
        sign_count=data.sign_count,
        multi_device=multi_device,
        backed_up=backed_up,
        user_verified=data.has(_FLAG_UV),
    )


def _verify(
    algorithm: PasskeyAlgorithm,
    key: PublicKey | ed25519.Ed25519PublicKey,
    signed: bytes,
    signature: bytes,
) -> bool:
    if isinstance(key, ed25519.Ed25519PublicKey):
        try:
            key.verify(signature, signed)
        except InvalidSignature:
            return False
        return True
    if algorithm is PasskeyAlgorithm.ES256:
        signature = der_signature_to_raw(signature)
    return verify_signature(algorithm.value, key, signed, signature)


def _int(value: CborValue | None) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _exact_bytes(value: CborValue | None, length: int) -> bytes:
    if not isinstance(value, bytes) or len(value) != length:
        raise Invalid
    return value


def _any_bytes(value: CborValue | None) -> bytes:
    if not isinstance(value, bytes) or not value:
        raise Invalid
    return value


def rsa_modulus_bits_allowed(modulus: bytes) -> bool:
    """Whether an RSA modulus is 2048 to 8192 bits, leading zero bytes not counted."""
    return _RSA_MIN_BITS <= int.from_bytes(modulus, "big").bit_length() <= _RSA_MAX_BITS


def read_cose_key(  # noqa: PLR0912 - one branch per key type and check
    data: bytes,
) -> tuple[PasskeyAlgorithm, PublicKey | ed25519.Ed25519PublicKey]:
    """Read a minimally encoded COSE key whose parameters match its algorithm.

    Raises:
        Invalid: When the key is malformed, of an unknown algorithm, or
            outside the algorithm's bounds.

    """
    try:
        key = decode(data, Encoding.MINIMAL)
    except CborError:
        raise Invalid from None
    if not isinstance(key, dict):
        raise Invalid
    algorithm = PasskeyAlgorithm.from_cose(_int(key.get(3)))
    if algorithm is None:
        raise Invalid
    kty, curve_or_public = _int(key.get(1)), key.get(-1)
    jwk: Mapping[str, object]
    if algorithm is PasskeyAlgorithm.ES256:
        if kty != 2 or _int(curve_or_public) != 1:
            raise Invalid
        jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": encode_base64url(_exact_bytes(key.get(-2), 32)),
            "y": encode_base64url(_exact_bytes(key.get(-3), 32)),
        }
    elif algorithm is PasskeyAlgorithm.EDDSA:
        if kty != 1 or _int(curve_or_public) != 6:
            raise Invalid
        try:
            return algorithm, ed25519.Ed25519PublicKey.from_public_bytes(
                _exact_bytes(key.get(-2), 32)
            )
        except ValueError:
            raise Invalid from None
    elif algorithm is PasskeyAlgorithm.RS256:
        if kty != 3:
            raise Invalid
        modulus = _any_bytes(curve_or_public)
        if not rsa_modulus_bits_allowed(modulus):
            raise Invalid
        jwk = {
            "kty": "RSA",
            "n": encode_base64url(modulus),
            "e": encode_base64url(_any_bytes(key.get(-2))),
        }
    else:
        if kty != 7:
            raise Invalid
        public = _exact_bytes(curve_or_public, _ML_DSA_PUBLIC_KEY_BYTES[algorithm])
        jwk = {"kty": "AKP", "alg": algorithm.value, "pub": encode_base64url(public)}
    try:
        return algorithm, public_key_from_jwk(dict(jwk), algorithm.value)
    except JwkError:
        raise Invalid from None


def der_signature_to_raw(der: bytes) -> bytes:
    """Convert a strict DER ECDSA P-256 signature to ``r || s``.

    Raises:
        Invalid: When it is not minimal DER of two positive integers of at most 32 bytes.

    """
    if len(der) < 2 or der[0] != 0x30 or der[1] >= 0x80 or der[1] != len(der) - 2:
        raise Invalid
    r, rest = _der_integer(der[2:])
    s, rest = _der_integer(rest)
    if rest:
        raise Invalid
    return r.rjust(32, b"\x00") + s.rjust(32, b"\x00")


def _der_integer(data: bytes) -> tuple[bytes, bytes]:
    if len(data) < 2 or data[0] != 0x02:
        raise Invalid
    length = data[1]
    if length == 0 or length > 33:
        raise Invalid
    value, rest = data[2 : 2 + length], data[2 + length :]
    if len(value) != length or value[0] & 0x80:
        raise Invalid
    if value[0] == 0:
        value = value[1:]
        if value and not value[0] & 0x80:
            raise Invalid
    if len(value) > 32:
        raise Invalid
    return value, rest

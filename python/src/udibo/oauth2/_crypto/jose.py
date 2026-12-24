"""JWS, JWK and JWT, ported from the TypeScript ``signing-keys.ts`` and ``jwks-token-reader.ts``.

Algorithms come from two shared allow-lists (PORTING rule 23), never from a
token header alone:

- :data:`SIGNING_ALGORITHMS` are the ones this library signs with and the
  only ones :func:`verify_jwt` accepts.
- :data:`VERIFY_ALGORITHMS` adds the ones a resource server may verify from
  another issuer. Symmetric ``HS*`` and ``none`` are in neither.

Everything here runs on pyca/cryptography. Verification answers ``False`` or
``None`` for any input it refuses and never raises on token input.
"""

from __future__ import annotations

import functools
import hashlib
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Literal, NamedTuple, TypeGuard, cast

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import (
    decode_base64url,
    decode_canonical_base64url,
    encode_base64url,
    is_canonical_compact_jws,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, is_jwt_expired
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.text import utf8_decode, utf8_encode

__all__ = [
    "SIGNING_ALGORITHMS",
    "VERIFY_ALGORITHMS",
    "JwkError",
    "PublicKey",
    "SigningKey",
    "algorithm_of_jwk",
    "export_signing_key_jwk",
    "generate_signing_key",
    "import_signing_key_jwk",
    "jwk_thumbprint",
    "public_key_from_jwk",
    "sign_jwt",
    "verify_jwt",
    "verify_signature",
]

PrivateKey = (
    ec.EllipticCurvePrivateKey
    | rsa.RSAPrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)
PublicKey = (
    ec.EllipticCurvePublicKey
    | rsa.RSAPublicKey
    | mldsa.MLDSA44PublicKey
    | mldsa.MLDSA65PublicKey
    | mldsa.MLDSA87PublicKey
)
Jwk = Mapping[str, object]


class JwkError(ValueError):
    """A JWK cannot be used: wrong key type, missing or malformed member, or a weak key."""


class _Algorithm(NamedTuple):
    kty: str
    crv: str | None
    hash: hashes.HashAlgorithm | None
    pss: bool


_CURVES: Final[Mapping[str, tuple[ec.EllipticCurve, int]]] = {
    "P-256": (ec.SECP256R1(), 32),
    "P-384": (ec.SECP384R1(), 48),
    "P-521": (ec.SECP521R1(), 66),
}

_MLDSAPrivateKey = mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey

_MLDSA_PUBLIC: Final[Mapping[str, Callable[[bytes], PublicKey]]] = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey.from_public_bytes,
    "ML-DSA-65": mldsa.MLDSA65PublicKey.from_public_bytes,
    "ML-DSA-87": mldsa.MLDSA87PublicKey.from_public_bytes,
}
_MLDSA_PUBLIC_TYPES: Final[Mapping[str, type]] = {
    "ML-DSA-44": mldsa.MLDSA44PublicKey,
    "ML-DSA-65": mldsa.MLDSA65PublicKey,
    "ML-DSA-87": mldsa.MLDSA87PublicKey,
}
_MLDSA_PRIVATE: Final[Mapping[str, Callable[[bytes], _MLDSAPrivateKey]]] = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey.from_seed_bytes,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey.from_seed_bytes,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey.from_seed_bytes,
}
_MLDSA_PRIVATE_TYPES: Final[Mapping[str, type]] = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey,
}
_MLDSA_GENERATE: Final[Mapping[str, Callable[[], PrivateKey]]] = {
    "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
    "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
    "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate,
}

VERIFY_ALGORITHMS: Final[Mapping[str, _Algorithm]] = {
    "ES256": _Algorithm("EC", "P-256", hashes.SHA256(), pss=False),
    "ES384": _Algorithm("EC", "P-384", hashes.SHA384(), pss=False),
    "ES512": _Algorithm("EC", "P-521", hashes.SHA512(), pss=False),
    "RS256": _Algorithm("RSA", None, hashes.SHA256(), pss=False),
    "RS384": _Algorithm("RSA", None, hashes.SHA384(), pss=False),
    "RS512": _Algorithm("RSA", None, hashes.SHA512(), pss=False),
    "PS256": _Algorithm("RSA", None, hashes.SHA256(), pss=True),
    "PS384": _Algorithm("RSA", None, hashes.SHA384(), pss=True),
    "PS512": _Algorithm("RSA", None, hashes.SHA512(), pss=True),
    "ML-DSA-44": _Algorithm("AKP", None, None, pss=False),
    "ML-DSA-65": _Algorithm("AKP", None, None, pss=False),
    "ML-DSA-87": _Algorithm("AKP", None, None, pss=False),
}
"""Every algorithm a JWS may be verified with, and the key each needs."""

SigningAlgorithm = Literal["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
"""An algorithm this library signs with."""

SIGNING_ALGORITHMS: Final[tuple[SigningAlgorithm, ...]] = (
    "ES256",
    "RS256",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
)
"""The algorithms this library signs with, in TypeScript's order."""


def _is_signing_algorithm(value: object) -> TypeGuard[SigningAlgorithm]:
    return isinstance(value, str) and value in SIGNING_ALGORITHMS


_MINIMUM_RSA_MODULUS_BYTES: Final = 256
_THUMBPRINT_MEMBERS: Final[Mapping[str, tuple[str, ...]]] = {
    "AKP": ("alg", "kty", "pub"),
    "EC": ("crv", "kty", "x", "y"),
    "OKP": ("crv", "kty", "x"),
    "RSA": ("e", "kty", "n"),
}


def _member(jwk: Jwk, name: str) -> bytes:
    value = jwk.get(name)
    if not isinstance(value, str):
        raise JwkError(f'the JWK has no "{name}" member')
    try:
        return decode_base64url(value)
    except ValueError:
        raise JwkError(f'the JWK\'s "{name}" member is not base64url') from None


def _integer(jwk: Jwk, name: str) -> int:
    return int.from_bytes(_member(jwk, name), "big")


def jwk_thumbprint(jwk: Jwk) -> str:
    """Return the RFC 7638 SHA-256 thumbprint of ``jwk``, unpadded base64url.

    Only the key type's required public members are hashed.

    Raises:
        JwkError: For an unknown key type or a missing member.

    """
    kty = jwk.get("kty")
    members = _THUMBPRINT_MEMBERS.get(kty) if isinstance(kty, str) else None
    if members is None:
        raise JwkError(f"cannot compute a JWK thumbprint for key type {kty!r}")
    canonical: dict[str, str] = {}
    for name in members:
        value = jwk.get(name)
        if not isinstance(value, str):
            raise JwkError(f'cannot compute a JWK thumbprint without the "{name}" member')
        canonical[name] = value
    return encode_base64url(hashlib.sha256(utf8_encode(_json.dumps(canonical))).digest())


def algorithm_of_jwk(jwk: Jwk) -> SigningAlgorithm:
    """Return the signing algorithm a JWK is for: its ``alg``, or RS256 or ES256 by key type.

    Raises:
        JwkError: For an algorithm outside :data:`SIGNING_ALGORITHMS`, a key
            type that does not match it, or an RSA modulus under 2048 bits.

    """
    alg = jwk.get("alg", ABSENT)
    if alg is ABSENT:
        alg = "RS256" if jwk.get("kty") == "RSA" else "ES256"
    if not _is_signing_algorithm(alg):
        raise JwkError(f"unsupported signing key algorithm: {alg!r}")
    kty = VERIFY_ALGORITHMS[alg].kty
    if jwk.get("kty") != kty:
        raise JwkError(f"a {alg} signing key must be a {kty} JWK")
    if alg == "RS256":
        n = jwk.get("n", "")
        try:
            modulus = decode_base64url(n) if isinstance(n, str) else b""
        except ValueError:
            modulus = b""
        # Count bits, not bytes: leading zero bytes must not pad a short modulus.
        if int.from_bytes(modulus, "big").bit_length() < _MINIMUM_RSA_MODULUS_BYTES * 8:
            raise JwkError("an RS256 signing key needs a modulus of at least 2048 bits")
    return alg


def _check_use(jwk: Jwk, operation: str) -> None:
    use = jwk.get("use", ABSENT)
    if use is not ABSENT and use != "sig":
        raise JwkError('the JWK\'s "use" is not "sig"')
    key_ops = jwk.get("key_ops", ABSENT)
    if key_ops is ABSENT:
        return
    ops = cast("list[object]", key_ops) if isinstance(key_ops, list) else None
    # Web Crypto refuses a key_ops that is not a list of distinct strings.
    if (
        ops is None
        or operation not in ops
        or not all(isinstance(op, str) for op in ops)
        or len(set(cast("list[str]", ops))) != len(ops)
    ):
        raise JwkError(f'the JWK\'s "key_ops" does not allow {operation}')


@functools.cache
def ml_dsa_supported(alg: str) -> bool:
    """Whether the OpenSSL that ``cryptography`` uses implements this ML-DSA level."""
    try:
        _MLDSA_GENERATE[alg]()
    except UnsupportedAlgorithm:
        return False
    return True


def public_key_from_jwk(jwk: Jwk, alg: str) -> PublicKey:
    """Import the public half of ``jwk`` for verifying ``alg``.

    Raises:
        JwkError: When ``alg`` is not in :data:`VERIFY_ALGORITHMS`, or the
            JWK is not a valid public key for it.

    """
    spec = VERIFY_ALGORITHMS.get(alg)
    if spec is None:
        raise JwkError(f"unsupported verification algorithm: {alg!r}")
    if jwk.get("kty") != spec.kty:
        raise JwkError(f"a {alg} key must be a {spec.kty} JWK")
    _check_use(jwk, "verify")
    jwk_alg = jwk.get("alg", ABSENT)
    if spec.kty == "AKP":
        if jwk_alg != alg:
            raise JwkError(f'an AKP key must name its "alg" as {alg}')
    elif jwk_alg is not ABSENT and jwk_alg != alg:
        raise JwkError(f"the JWK is for {jwk_alg!r}, not {alg}")
    try:
        if spec.kty == "EC":
            curve, size = _CURVES[cast("str", spec.crv)]
            if jwk.get("crv") != spec.crv:
                raise JwkError(f"a {alg} key must be on {spec.crv}")
            x, y = _member(jwk, "x"), _member(jwk, "y")
            if len(x) != size or len(y) != size:
                raise JwkError("the EC coordinates have the wrong length")
            return ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), curve
            ).public_key()
        if spec.kty == "RSA":
            return rsa.RSAPublicNumbers(_integer(jwk, "e"), _integer(jwk, "n")).public_key()
        return _MLDSA_PUBLIC[alg](_member(jwk, "pub"))
    except (ValueError, UnsupportedAlgorithm) as error:
        if isinstance(error, JwkError):
            raise
        raise JwkError(f"the JWK is not a valid {alg} public key") from None


def verify_signature(  # noqa: PLR0911 - one return per refusal
    alg: str, key: PublicKey, signing_input: bytes, signature: bytes
) -> bool:
    """Whether ``signature`` over ``signing_input`` verifies under ``key`` with ``alg``."""
    spec = VERIFY_ALGORITHMS.get(alg)
    if spec is None:
        return False
    try:
        if spec.kty == "EC" and isinstance(key, ec.EllipticCurvePublicKey):
            size = _CURVES[cast("str", spec.crv)][1]
            if (
                len(signature) != 2 * size
                or key.curve.name != _CURVES[cast("str", spec.crv)][0].name
            ):
                return False
            der = encode_dss_signature(
                int.from_bytes(signature[:size], "big"), int.from_bytes(signature[size:], "big")
            )
            key.verify(der, signing_input, ec.ECDSA(cast("hashes.HashAlgorithm", spec.hash)))
            return True
        if spec.kty == "RSA" and isinstance(key, rsa.RSAPublicKey):
            digest = cast("hashes.HashAlgorithm", spec.hash)
            scheme: padding.AsymmetricPadding = (
                padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
                if spec.pss
                else padding.PKCS1v15()
            )
            key.verify(signature, signing_input, scheme, digest)
            return True
        if spec.kty == "AKP" and isinstance(key, _MLDSA_PUBLIC_TYPES[alg]):
            cast("mldsa.MLDSA44PublicKey", key).verify(signature, signing_input)
            return True
    except (InvalidSignature, ValueError):
        return False
    return False


@dataclass(frozen=True, slots=True)
class SigningKey:
    """A private key the library signs with, and the public JWK it publishes."""

    kid: str
    """Key id, stamped into JWS headers and the JWKS entry."""
    alg: SigningAlgorithm
    """JWS algorithm the key signs with."""
    private_key: PrivateKey = field(repr=False)
    """The private key used to sign."""
    public_jwk: Mapping[str, str] = field(init=False, compare=False)
    """The public JWK, derived from ``private_key``, ``kid`` and ``alg``."""

    def __post_init__(self) -> None:
        """Check the key matches ``alg`` and derive its public JWK.

        Raises:
            JwkError: When ``alg`` is not a signing algorithm, the private key
                is not one for it.

        """
        if not isinstance(self.kid, str) or not self.kid:  # pyright: ignore[reportUnnecessaryIsInstance]
            raise JwkError("a signing key's kid must be a non-empty string")
        if not _is_signing_algorithm(self.alg):
            raise JwkError(f"unsupported signing key algorithm: {self.alg!r}")
        key = self.private_key
        if self.alg == "ES256":
            matches = isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(
                key.curve, ec.SECP256R1
            )
        elif self.alg == "RS256":
            matches = isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048
        else:
            matches = isinstance(key, _MLDSA_PRIVATE_TYPES[self.alg])
        if not matches:
            raise JwkError(f"the private key is not a {self.alg} signing key")
        public_jwk = MappingProxyType(_public_jwk_of(key, self.kid, self.alg))
        object.__setattr__(self, "public_jwk", public_jwk)


def _public_jwk_of(key: PrivateKey, kid: str, alg: str) -> dict[str, str]:
    public = key.public_key()
    if isinstance(public, ec.EllipticCurvePublicKey):
        numbers = public.public_numbers()
        size = _CURVES["P-256"][1]
        material = {
            "kty": "EC",
            "crv": "P-256",
            "x": encode_base64url(numbers.x.to_bytes(size, "big")),
            "y": encode_base64url(numbers.y.to_bytes(size, "big")),
        }
    elif isinstance(public, rsa.RSAPublicKey):
        rsa_numbers = public.public_numbers()
        material = {
            "kty": "RSA",
            "n": encode_base64url(
                rsa_numbers.n.to_bytes((rsa_numbers.n.bit_length() + 7) // 8, "big")
            ),
            "e": encode_base64url(
                rsa_numbers.e.to_bytes((rsa_numbers.e.bit_length() + 7) // 8, "big")
            ),
        }
    else:
        material = {"kty": "AKP", "pub": encode_base64url(public.public_bytes_raw())}
    return {**material, "kid": kid, "alg": alg, "use": "sig"}


def _sign(key: SigningKey, data: bytes) -> bytes:
    private = key.private_key
    if isinstance(private, ec.EllipticCurvePrivateKey):
        r, s = decode_dss_signature(private.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    if isinstance(private, rsa.RSAPrivateKey):
        return private.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return private.sign(data)


def sign_jwt(
    key: SigningKey, payload: Mapping[str, object], header: Mapping[str, object] | None = None
) -> str:
    """Sign ``payload`` as a compact JWS with header ``{alg, typ: "JWT", kid, **header}``."""
    merged: dict[str, object] = {"alg": key.alg, "typ": "JWT", "kid": key.kid}
    merged.update(header or {})
    encoded_header = encode_base64url(utf8_encode(_json.dumps(merged)))
    encoded_payload = encode_base64url(utf8_encode(_json.dumps(dict(payload))))
    signing_input = f"{encoded_header}.{encoded_payload}"
    return f"{signing_input}.{encode_base64url(_sign(key, signing_input.encode('ascii')))}"


def verify_jwt(  # noqa: PLR0911 - one return per refusal
    jwt: str,
    public_jwk: Jwk,
    *,
    ignore_expiration: bool = False,
    clock: Clock = SYSTEM_CLOCK,
) -> dict[str, object] | None:
    """Verify a JWT this library signed, returning its payload, or ``None``.

    The algorithm is the key's (:func:`algorithm_of_jwk`), and the header's
    ``alg`` must equal it. Every segment must be canonical unpadded
    base64url, the payload a JSON object, and a numeric ``exp`` after now
    unless ``ignore_expiration``.
    """
    if not is_canonical_compact_jws(jwt):
        return None
    header_part, payload_part, signature_part = jwt.split(".")
    try:
        alg = algorithm_of_jwk(public_jwk)
        # As Web Crypto's importKey for "verify": the key must allow verifying
        # and must be a public key, not a private one.
        _check_use(public_jwk, "verify")
        if "d" in public_jwk or "priv" in public_jwk:
            return None
        header = _json.loads(utf8_decode(decode_canonical_base64url(header_part)))
        if not isinstance(header, dict) or cast("dict[str, object]", header).get("alg") != alg:
            return None
        key = public_key_from_jwk(
            {
                name: value
                for name, value in public_jwk.items()
                if name in ("kty", "crv", "x", "y", "n", "e", "pub", "alg")
            },
            alg,
        )
        signature = decode_canonical_base64url(signature_part)
        if not verify_signature(
            alg, key, f"{header_part}.{payload_part}".encode("ascii"), signature
        ):
            return None
        payload = _json.loads(utf8_decode(decode_canonical_base64url(payload_part)))
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    claims = cast("dict[str, object]", payload)
    if not ignore_expiration and is_jwt_expired(
        claims.get("exp", ABSENT), clock.now(), required=False
    ):
        return None
    return claims


def import_signing_key_jwk(jwk: Jwk) -> SigningKey:
    """Import a private JWK as a :class:`SigningKey`.

    The kid is the JWK's ``kid``, or its thumbprint. The key must sign a
    token its own public half verifies.

    Raises:
        JwkError: When the JWK is not a usable private key for a signing algorithm.

    """
    alg = algorithm_of_jwk(jwk)
    # The checks Web Crypto's importKey makes for an extractable "sign" key.
    _check_use(jwk, "sign")
    if jwk.get("ext", ABSENT) is False:
        raise JwkError('the JWK\'s "ext" is false, so it cannot be exported again')
    private: PrivateKey
    try:
        if alg == "ES256":
            if jwk.get("crv") != "P-256":
                raise JwkError("an ES256 key must be on P-256")
            x, y, d = _member(jwk, "x"), _member(jwk, "y"), _member(jwk, "d")
            if len(x) != 32 or len(y) != 32 or len(d) != 32:
                raise JwkError("the EC key members have the wrong length")
            public = ec.EllipticCurvePublicNumbers(
                int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()
            )
            private = ec.EllipticCurvePrivateNumbers(int.from_bytes(d, "big"), public).private_key()
        elif alg == "RS256":
            rsa_public = rsa.RSAPublicNumbers(_integer(jwk, "e"), _integer(jwk, "n"))
            private = rsa.RSAPrivateNumbers(
                p=_integer(jwk, "p"),
                q=_integer(jwk, "q"),
                d=_integer(jwk, "d"),
                dmp1=_integer(jwk, "dp"),
                dmq1=_integer(jwk, "dq"),
                iqmp=_integer(jwk, "qi"),
                public_numbers=rsa_public,
            ).private_key()
        else:
            mldsa_private = _MLDSA_PRIVATE[alg](_member(jwk, "priv"))
            private = mldsa_private
            if encode_base64url(mldsa_private.public_key().public_bytes_raw()) != jwk.get("pub"):
                raise JwkError(f"the {alg} key's pub does not match its priv")
    except (ValueError, UnsupportedAlgorithm) as error:
        if isinstance(error, JwkError):
            raise
        raise JwkError(f"the JWK is not a valid {alg} private key") from None
    kid = jwk.get("kid")
    if kid is None:
        kid = jwk_thumbprint(jwk)
    if not isinstance(kid, str):
        raise JwkError('the JWK\'s "kid" must be a string')
    key = SigningKey(kid=kid, alg=alg, private_key=private)
    if (
        verify_jwt(sign_jwt(key, {}), key.public_jwk) is None
    ):  # pragma: no cover - cryptography checks the halves first
        raise JwkError(f"the {alg} signing key's public half does not verify its own signature")
    return key


def generate_signing_key(alg: SigningAlgorithm = "ES256") -> SigningKey:
    """Generate a signing key with a random UUID kid.

    Raises:
        JwkError: For an algorithm outside :data:`SIGNING_ALGORITHMS`.

    """
    if not _is_signing_algorithm(alg):
        raise JwkError(f"unsupported signing key algorithm: {alg!r}")
    private: PrivateKey
    if alg == "ES256":
        private = ec.generate_private_key(ec.SECP256R1())
    elif alg == "RS256":
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    else:
        private = _MLDSA_GENERATE[alg]()
    kid = str(uuid.uuid4())
    return SigningKey(kid=kid, alg=alg, private_key=private)


def export_signing_key_jwk(key: SigningKey) -> dict[str, str]:
    """Export ``key`` as a private JWK that :func:`import_signing_key_jwk` reads back."""
    private = key.private_key
    jwk = dict(key.public_jwk)
    del jwk["use"]
    if isinstance(private, ec.EllipticCurvePrivateKey):
        jwk["d"] = encode_base64url(private.private_numbers().private_value.to_bytes(32, "big"))
    elif isinstance(private, rsa.RSAPrivateKey):
        numbers = private.private_numbers()

        def b64(value: int) -> str:
            return encode_base64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

        jwk.update(
            d=b64(numbers.d),
            p=b64(numbers.p),
            q=b64(numbers.q),
            dp=b64(numbers.dmp1),
            dq=b64(numbers.dmq1),
            qi=b64(numbers.iqmp),
        )
    else:
        jwk["priv"] = encode_base64url(private.private_bytes_raw())
    return jwk

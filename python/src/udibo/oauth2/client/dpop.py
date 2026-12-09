"""DPoP (RFC 9449) proofs a client signs to bind its tokens to a key it holds."""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2._url import parse_url
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_seconds
from udibo.oauth2.text import utf8_encode

__all__ = ["DpopKey", "DpopProofClaims", "create_dpop_proof", "generate_dpop_key"]

_P256_BYTES = 32


@dataclass(frozen=True, slots=True, eq=False)
class DpopKey:
    """A P-256 key pair a client proves possession of.

    Build one with :func:`generate_dpop_key`, or from a P-256 private key the
    application keeps: ``DpopKey(private_key)``.

    Attributes:
        private_key: The private key proofs are signed with.
        public_jwk: The public key as a JWK (``kty``, ``crv``, ``x``, ``y``),
            derived from ``private_key`` and sent in each proof's header.

    """

    private_key: ec.EllipticCurvePrivateKey = field(repr=False)
    public_jwk: Mapping[str, str] = field(init=False)

    def __post_init__(self) -> None:
        """Refuse a key that is not P-256 and derive the public JWK.

        Raises:
            TypeError: When ``private_key`` is not a P-256 private key.

        """
        key = self.private_key
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(  # pyright: ignore[reportUnnecessaryIsInstance]
            key.curve, ec.SECP256R1
        ):
            raise TypeError("a DPoP key must be a P-256 (ES256) private key")
        numbers = key.public_key().public_numbers()
        jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": encode_base64url(numbers.x.to_bytes(_P256_BYTES, "big")),
            "y": encode_base64url(numbers.y.to_bytes(_P256_BYTES, "big")),
        }
        object.__setattr__(self, "public_jwk", MappingProxyType(jwk))


def generate_dpop_key() -> DpopKey:
    """Generate a fresh P-256 key pair for DPoP."""
    return DpopKey(ec.generate_private_key(ec.SECP256R1()))


@dataclass(frozen=True, slots=True, kw_only=True, eq=False)
class DpopProofClaims:
    """What one proof is for.

    Attributes:
        method: The request's HTTP method.
        url: The request's absolute URL; the proof's ``htu`` drops its query
            and fragment.
        access_token: The access token sent with the request, bound by ``ath``.
        nonce: The server's latest ``DPoP-Nonce`` for this origin.

    """

    method: str
    url: str
    access_token: str | None = field(default=None, repr=False)
    nonce: str | None = None


def create_dpop_proof(key: DpopKey, claims: DpopProofClaims, *, clock: Clock = SYSTEM_CLOCK) -> str:
    """Sign a DPoP proof JWT for one request.

    Raises:
        ValueError: When ``claims.url`` is not an absolute URL.

    """
    url = parse_url(claims.url)
    if url is None:
        raise ValueError("a DPoP proof needs the request's absolute URL")
    payload: dict[str, object] = {
        "jti": str(uuid.uuid4()),
        "htm": claims.method.upper(),
        "htu": f"{url.origin}{url.pathname}",
        "iat": epoch_seconds(clock.now()),
    }
    if claims.access_token is not None:
        payload["ath"] = encode_base64url(hashlib.sha256(utf8_encode(claims.access_token)).digest())
    if claims.nonce is not None:
        payload["nonce"] = claims.nonce
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": dict(key.public_jwk)}
    signing_input = f"{_segment(header)}.{_segment(payload)}"
    r, s = decode_dss_signature(
        key.private_key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    )
    signature = r.to_bytes(_P256_BYTES, "big") + s.to_bytes(_P256_BYTES, "big")
    return f"{signing_input}.{encode_base64url(signature)}"


def _segment(value: object) -> str:
    return encode_base64url(utf8_encode(_json.dumps(value)))

"""A software passkey authenticator that answers ceremonies with real signatures."""

from __future__ import annotations

import hashlib
import json
import secrets
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar, Final, TypeAlias, cast

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, padding, rsa

from udibo.oauth2._crypto.encoding import encode_base64url
from udibo.oauth2.identity._cbor import encode as encode_cbor
from udibo.oauth2.identity.passkeys._algorithms import PasskeyAlgorithm

__all__ = [
    "TestPasskeyAttestation",
    "TestPasskeyAuthenticator",
    "TestPasskeyCredential",
]

_COSE_ALGORITHMS: Final[dict[str, int]] = {
    "ES256": -7,
    "EdDSA": -8,
    "RS256": -257,
    "ML-DSA-44": -48,
    "ML-DSA-65": -49,
    "ML-DSA-87": -50,
}

_PrivateKey: TypeAlias = (
    ec.EllipticCurvePrivateKey
    | ed25519.Ed25519PrivateKey
    | rsa.RSAPrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)


@dataclass(frozen=True, slots=True)
class TestPasskeyCredential:
    """A passkey the authenticator holds, without its private key."""

    __test__: ClassVar[bool] = False

    credential_id: str
    """The credential id, base64url."""
    rp_id: str
    """The RP ID it was created for."""
    user_handle: str
    """The user handle, base64url."""
    sign_count: int
    """The current signature counter."""
    algorithm: PasskeyAlgorithm
    """The algorithm the credential signs with."""


@dataclass(frozen=True, slots=True)
class TestPasskeyAttestation:
    """An attestation statement to send although none was requested.

    ``statement`` is encoded as given, so a test can send one that is not a map.
    """

    __test__: ClassVar[bool] = False

    format: str
    """The attestation format, such as ``packed``."""
    statement: object = field(default_factory=dict[object, object])
    """The attestation statement, CBOR-encoded as given."""


@dataclass(slots=True)
class _Held:
    credential_id: str
    rp_id: str
    user_handle: str
    sign_count: int
    algorithm: PasskeyAlgorithm
    private_key: _PrivateKey = field(repr=False)


def _create_key(algorithm: PasskeyAlgorithm, declared: int | None) -> tuple[_PrivateKey, bytes]:
    alg = _COSE_ALGORITHMS[algorithm] if declared is None else declared
    if algorithm == "ES256":
        private = ec.generate_private_key(ec.SECP256R1())
        numbers = private.public_key().public_numbers()
        cose: dict[int, object] = {
            1: 2,
            3: alg,
            -1: 1,
            -2: numbers.x.to_bytes(32, "big"),
            -3: numbers.y.to_bytes(32, "big"),
        }
        return private, encode_cbor(cose)
    if algorithm == "EdDSA":
        ed = ed25519.Ed25519PrivateKey.generate()
        return ed, encode_cbor({1: 1, 3: alg, -1: 6, -2: ed.public_key().public_bytes_raw()})
    if algorithm == "RS256":
        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        public = rsa_key.public_key().public_numbers()
        return rsa_key, encode_cbor(
            {1: 3, 3: alg, -1: public.n.to_bytes(256, "big"), -2: public.e.to_bytes(3, "big")}
        )
    generate: dict[
        str,
        Callable[[], mldsa.MLDSA44PrivateKey | mldsa.MLDSA65PrivateKey | mldsa.MLDSA87PrivateKey],
    ] = {
        "ML-DSA-44": mldsa.MLDSA44PrivateKey.generate,
        "ML-DSA-65": mldsa.MLDSA65PrivateKey.generate,
        "ML-DSA-87": mldsa.MLDSA87PrivateKey.generate,
    }
    ml = generate[algorithm]()
    return ml, encode_cbor({1: 7, 3: alg, -1: ml.public_key().public_bytes_raw()})


def _sign(key: _PrivateKey, data: bytes) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    if isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return key.sign(data)


def _client_data(
    kind: str, challenge: str, origin: str, top_origin: str | None, cross_origin: bool | None
) -> bytes:
    data: dict[str, object] = {
        "type": kind,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": top_origin is not None if cross_origin is None else cross_origin,
    }
    if top_origin is not None:
        data["topOrigin"] = top_origin
    return json.dumps(data, separators=(",", ":")).encode("utf-8")


class TestPasskeyAuthenticator:
    """Answers passkey ceremonies as a browser and authenticator would.

    It creates real keys and signs real assertions, so tests exercise the
    whole verifier. Options default to an ES256 key, a verified user and a
    synced (backup-eligible, backed-up) passkey that does not count
    signatures, as most platform passkeys behave.

    >>> authenticator = TestPasskeyAuthenticator(origin="https://login.example.com")
    >>> authenticator.credentials
    []
    """

    __test__: ClassVar[bool] = False
    __slots__ = ("_algorithms", "_count_signatures", "_credentials", "_origin", "_synced", "_uv")

    def __init__(
        self,
        *,
        origin: str,
        algorithms: Sequence[PasskeyAlgorithm] = (PasskeyAlgorithm.ES256,),
        user_verified: bool = True,
        synced: bool = True,
        count_signatures: bool = False,
    ) -> None:
        """Create an authenticator that answers as the browser at ``origin``.

        ``algorithms`` lists what it can create, matched against the
        options' ``pubKeyCredParams`` in their order.
        """
        self._origin = origin
        self._algorithms = tuple(PasskeyAlgorithm(a) for a in algorithms)
        self._uv = user_verified
        self._synced = synced
        self._count_signatures = count_signatures
        self._credentials: list[_Held] = []

    @property
    def credentials(self) -> list[TestPasskeyCredential]:
        """The passkeys created so far."""
        return [
            TestPasskeyCredential(
                held.credential_id, held.rp_id, held.user_handle, held.sign_count, held.algorithm
            )
            for held in self._credentials
        ]

    def register(
        self,
        options: Mapping[str, Any],
        *,
        origin: str | None = None,
        algorithm: PasskeyAlgorithm | None = None,
        cose_algorithm: int | None = None,
        attestation: TestPasskeyAttestation | None = None,
        top_origin: str | None = None,
        cross_origin: bool | None = None,
    ) -> dict[str, Any]:
        """Create a passkey for registration ``options`` and answer as the browser would.

        ``cose_algorithm`` declares a different algorithm in the key than the
        one it is, and ``attestation`` sends a statement although none was
        requested.

        Raises:
            ValueError: When the options carry no ``rp.id`` or ask only for
                algorithms the authenticator lacks.

        """
        rp_id = cast("Mapping[str, Any]", options.get("rp") or {}).get("id")
        if not isinstance(rp_id, str) or not rp_id:
            raise ValueError("registration options carry no rp.id")
        chosen = self._choose(options) if algorithm is None else algorithm
        private, cose_key = _create_key(chosen, cose_algorithm)
        raw_id = secrets.token_bytes(16)
        credential_id = encode_base64url(raw_id)
        sign_count = 1 if self._count_signatures else 0
        auth_data = (
            self._header(rp_id, sign_count, self._uv, self._synced, attested=True)
            + bytes(16)
            + len(raw_id).to_bytes(2, "big")
            + raw_id
            + cose_key
        )
        client_data = _client_data(
            "webauthn.create",
            str(options.get("challenge")),
            self._origin if origin is None else origin,
            top_origin,
            cross_origin,
        )
        attestation_object = encode_cbor(
            {
                "fmt": "none" if attestation is None else attestation.format,
                "attStmt": {} if attestation is None else attestation.statement,
                "authData": auth_data,
            }
        )
        user = cast("Mapping[str, Any]", options.get("user") or {})
        self._credentials.append(
            _Held(credential_id, rp_id, str(user.get("id")), sign_count, chosen, private)
        )
        return {
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": encode_base64url(client_data),
                "attestationObject": encode_base64url(attestation_object),
                "transports": ["internal", "hybrid"],
            },
        }

    def authenticate(
        self,
        options: Mapping[str, Any],
        *,
        credential_id: str | None = None,
        origin: str | None = None,
        user_verified: bool | None = None,
        top_origin: str | None = None,
        cross_origin: bool | None = None,
        sign_count: int | None = None,
        synced: bool | None = None,
    ) -> dict[str, Any]:
        """Sign an assertion for authentication ``options`` with a held passkey.

        It uses ``credential_id``, or else the first held passkey for the
        relying party that the options allow.

        Raises:
            LookupError: When no held passkey matches.

        """
        allowed = {
            str(item.get("id"))
            for item in cast("list[Mapping[str, Any]]", options.get("allowCredentials") or [])
        }
        held = next(
            (
                candidate
                for candidate in self._credentials
                if candidate.rp_id == options.get("rpId")
                and (
                    (not allowed or candidate.credential_id in allowed)
                    if credential_id is None
                    else candidate.credential_id == credential_id
                )
            ),
            None,
        )
        if held is None:
            raise LookupError("no matching test passkey")
        if self._count_signatures:
            held.sign_count += 1
        auth_data = self._header(
            held.rp_id,
            held.sign_count if sign_count is None else sign_count,
            self._uv if user_verified is None else user_verified,
            self._synced if synced is None else synced,
            attested=False,
        )
        client_data = _client_data(
            "webauthn.get",
            str(options.get("challenge")),
            self._origin if origin is None else origin,
            top_origin,
            cross_origin,
        )
        signature = _sign(held.private_key, auth_data + hashlib.sha256(client_data).digest())
        return {
            "id": held.credential_id,
            "rawId": held.credential_id,
            "type": "public-key",
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": encode_base64url(client_data),
                "authenticatorData": encode_base64url(auth_data),
                "signature": encode_base64url(signature),
                "userHandle": held.user_handle,
            },
        }

    def _choose(self, options: Mapping[str, Any]) -> PasskeyAlgorithm:
        for param in cast("list[Mapping[str, Any]]", options.get("pubKeyCredParams") or []):
            for algorithm in self._algorithms:
                if _COSE_ALGORITHMS[algorithm] == param.get("alg"):
                    return algorithm
        raise ValueError("the test authenticator supports none of the requested algorithms")

    @staticmethod
    def _header(
        rp_id: str, sign_count: int, user_verified: bool, synced: bool, *, attested: bool
    ) -> bytes:
        flags = (
            0x01
            | (0x04 if user_verified else 0)
            | (0x08 | 0x10 if synced else 0)
            | (0x40 if attested else 0)
        )
        return (
            hashlib.sha256(rp_id.encode("utf-8")).digest()
            + bytes([flags])
            + sign_count.to_bytes(4, "big")
        )

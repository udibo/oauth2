"""Crypto helpers: base64url, constant-time comparison, random tokens and sealing.

Sealing protects small values an application stores with someone else, such
as an encrypted cookie: AES-256-GCM under a key derived with HKDF-SHA-256
(empty salt, ``info`` as UTF-8) from a secret. A sealed value is unpadded
base64url of a 12-byte IV followed by the ciphertext and its 16-byte tag, the
same wire format as every other implementation, so a value sealed by one
opens in another.

>>> from udibo.oauth2 import crypto
>>> key = crypto.derive_seal_key("a long random secret", "myapp:session:v1")
>>> crypto.unseal(key, crypto.seal(key, b"hello"))
b'hello'
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Final, NoReturn, final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_base64url, encode_base64url, encode_hex
from udibo.oauth2.text import utf8_decode, utf8_encode

__all__ = [
    "SealKey",
    "base64url_decode",
    "base64url_encode",
    "derive_seal_key",
    "random_token",
    "seal",
    "seal_json",
    "sha256_hash",
    "timing_safe_equal_string",
    "unseal",
    "unseal_json",
]

_IV_BYTES: Final = 12
_CONSTRUCT: Final = object()


def timing_safe_equal_string(a: str, b: str) -> bool:
    """Compare two strings' UTF-8 bytes in constant time for equal lengths.

    A lone surrogate is encoded as itself rather than replaced, so two
    different strings never compare equal.
    """
    return hmac.compare_digest(
        a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass")
    )


def base64url_encode(data: bytes) -> str:
    """Encode as unpadded base64url."""
    return encode_base64url(data)


def base64url_decode(value: str) -> bytes:
    """Decode base64url, padded or not.

    Raises:
        ValueError: For a character outside the alphabet or an impossible length.

    """
    return decode_base64url(value)


def random_token(nbytes: int = 32) -> str:
    """Return ``nbytes`` random bytes as unpadded base64url (43 characters by default)."""
    return encode_base64url(secrets.token_bytes(nbytes))


def sha256_hash(value: str) -> str:
    """Return the lowercase hex SHA-256 of ``value``'s UTF-8 bytes."""
    return encode_hex(hashlib.sha256(utf8_encode(value)).digest())


@final
class SealKey:
    """A key for :func:`seal` and :func:`unseal`, made by :func:`derive_seal_key`.

    The key bytes are not exposed: ``repr`` hides them and the key cannot be
    pickled or copied into another process.
    """

    __slots__ = ("_aead",)

    _aead: AESGCM

    def __init__(self, token: object, aead: AESGCM) -> None:
        if token is not _CONSTRUCT:
            raise TypeError("create a SealKey with derive_seal_key()")
        object.__setattr__(self, "_aead", aead)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("SealKey is immutable")

    def __repr__(self) -> str:
        return "SealKey([REDACTED])"

    def __reduce__(self) -> NoReturn:
        raise TypeError("a SealKey cannot be pickled; derive it again from its secret")


def derive_seal_key(secret: str | bytes, info: str) -> SealKey:
    """Derive an AES-256-GCM key from ``secret`` with HKDF-SHA-256 and the label ``info``.

    Use a different ``info`` for each purpose, so a value sealed for one
    purpose does not open for another.
    """
    if isinstance(secret, str):
        material = utf8_encode(secret)
    elif isinstance(secret, bytes):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        material = secret
    else:
        raise TypeError("a seal key secret must be str or bytes")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"", info=utf8_encode(info)).derive(
        material
    )
    return SealKey(_CONSTRUCT, AESGCM(key))


def seal(key: SealKey, plaintext: bytes) -> str:
    """Encrypt and authenticate ``plaintext`` under a fresh random IV."""
    if not isinstance(plaintext, bytes):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        raise TypeError("seal() takes bytes; use seal_json() for other values")
    iv = secrets.token_bytes(_IV_BYTES)
    return encode_base64url(iv + key._aead.encrypt(iv, plaintext, None))  # pyright: ignore[reportPrivateUsage]


def unseal(key: SealKey, sealed: str) -> bytes | None:
    """Open a sealed value.

    Returns ``None`` when it is malformed, tampered with or sealed under another key.
    """
    try:
        data = decode_base64url(sealed)
    except ValueError:
        return None
    if len(data) < _IV_BYTES + 1:
        return None
    try:
        return key._aead.decrypt(data[:_IV_BYTES], data[_IV_BYTES:], None)  # pyright: ignore[reportPrivateUsage]
    except InvalidTag:
        return None


def seal_json(key: SealKey, value: object) -> str:
    """Seal ``value`` as JSON.

    Raises:
        ValueError: For a value JSON (as ``JSON.stringify`` writes it) cannot
            represent, such as a non-finite float or an integer outside the
            I-JSON range.

    """
    return seal(key, utf8_encode(_json.dumps(value)))


def unseal_json(key: SealKey, sealed: str) -> object | None:
    """Open a value sealed by :func:`seal_json`, or return ``None``."""
    data = unseal(key, sealed)
    if data is None:
        return None
    try:
        return _json.loads(utf8_decode(data))
    except ValueError:
        return None

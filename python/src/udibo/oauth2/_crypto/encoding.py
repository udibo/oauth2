"""Binary-to-text encodings, ported rule for rule from the TypeScript ``_encoding.ts``.

The lenient decoders accept what the TypeScript ones accept (up to two ``=``
of padding for base64, non-zero trailing bits); the canonical ones are for
JWS, where RFC 7515 requires unpadded base64url with zero trailing bits.
Every decoder raises :class:`ValueError` on input it refuses. Validate the
alphabet and length before using the standard library's permissive decoder.
"""

from __future__ import annotations

import base64
import re
from typing import Final

_BASE64: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BASE64URL: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_BASE32: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_BASE64_LOOKUP: Final = {char: index for index, char in enumerate(_BASE64)}
_BASE64URL_LOOKUP: Final = {char: index for index, char in enumerate(_BASE64URL)}
_BASE32_LOOKUP: Final = {char: index for index, char in enumerate(_BASE32)}
_BASE64URL_ALPHABET: Final = re.compile(r"[A-Za-z0-9_-]*")


def encode_hex(data: bytes) -> str:
    """Lowercase hex."""
    return data.hex()


def _encode_bits(data: bytes, alphabet: str, bits_per_char: int) -> str:
    out: list[str] = []
    buffer = 0
    bits = 0
    mask = (1 << bits_per_char) - 1
    for byte in data:
        buffer = (buffer << 8) | byte
        bits += 8
        while bits >= bits_per_char:
            bits -= bits_per_char
            out.append(alphabet[(buffer >> bits) & mask])
        buffer &= (1 << bits) - 1
    if bits > 0:
        out.append(alphabet[(buffer << (bits_per_char - bits)) & mask])
    return "".join(out)


def _pad(encoded: str, multiple: int) -> str:
    return encoded + "=" * ((multiple - len(encoded) % multiple) % multiple)


def _decode_bits(
    text: str,
    table: dict[str, int],
    *,
    bits_per_char: int,
    modulus: int,
    padding_window: int,
    invalid_remainders: tuple[int, ...],
) -> bytes:
    for x in range(max(0, len(text) - padding_window), len(text)):
        if text[x] == "=":
            if any(char != "=" for char in text[x + 1 :]):
                raise ValueError("invalid character after padding")
            text = text[:x]
            break
    if len(text) % modulus in invalid_remainders:
        raise ValueError("invalid length")
    out = bytearray()
    buffer = 0
    bits = 0
    for char in text:
        value = table.get(char)
        if value is None:
            raise ValueError("invalid character")
        buffer = (buffer << bits_per_char) | value
        bits += bits_per_char
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)
            buffer &= (1 << bits) - 1
    return bytes(out)


def encode_base64(data: bytes) -> str:
    """Standard base64 with padding."""
    return _pad(_encode_bits(data, _BASE64, 6), 4)


def decode_base64(text: str) -> bytes:
    """Standard base64; padding optional, trailing bits ignored."""
    return _decode_bits(
        text, _BASE64_LOOKUP, bits_per_char=6, modulus=4, padding_window=2, invalid_remainders=(1,)
    )


def encode_base64url(data: bytes) -> str:
    """Unpadded base64url."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_base64url(text: str) -> bytes:
    """Base64url; padding optional, trailing bits ignored (TypeScript ``decodeBase64Url``)."""
    # Keep the original padding rules and error messages for other inputs.
    if len(text) % 4 != 1 and _BASE64URL_ALPHABET.fullmatch(text):
        return base64.urlsafe_b64decode(_pad(text, 4))
    return _decode_bits(
        text,
        _BASE64URL_LOOKUP,
        bits_per_char=6,
        modulus=4,
        padding_window=2,
        invalid_remainders=(1,),
    )


def encode_base32(data: bytes) -> str:
    """RFC 4648 base32 with padding."""
    return _pad(_encode_bits(data, _BASE32, 5), 8)


def decode_base32(text: str) -> bytes:
    """RFC 4648 base32; the length must be a multiple of 8, padding included."""
    if len(text) % 8 != 0:
        raise ValueError("base32 length must be a multiple of 8")
    return _decode_bits(
        text,
        _BASE32_LOOKUP,
        bits_per_char=5,
        modulus=8,
        padding_window=6,
        invalid_remainders=(1, 3, 6),
    )


def is_canonical_base64url(value: str) -> bool:
    """Whether ``value`` is unpadded base64url with zero trailing bits (RFC 7515 section 2)."""
    if not _BASE64URL_ALPHABET.fullmatch(value):
        return False
    remainder = len(value) % 4
    if remainder == 0:
        return True
    if remainder == 1:
        return False
    last = _BASE64URL_LOOKUP[value[-1]]
    return last & (0b1111 if remainder == 2 else 0b11) == 0


def decode_canonical_base64url(value: str) -> bytes:
    """Decode canonical unpadded base64url, or raise :class:`ValueError`."""
    if not is_canonical_base64url(value):
        raise ValueError("not canonical unpadded base64url")
    return base64.urlsafe_b64decode(_pad(value, 4))


def is_canonical_compact_jws(value: str) -> bool:
    """Whether ``value`` is three canonical base64url segments joined by dots."""
    parts = value.split(".")
    return len(parts) == 3 and all(is_canonical_base64url(part) for part in parts)

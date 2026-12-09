"""Text and number rules from ``spec/text.yaml``.

Each function implements a named rule rather than calling a standard library
function that happens to differ from it: ``str.strip()`` removes a different
whitespace set, ``urllib.parse.parse_qsl`` decodes forms differently, and
``base64.b64decode`` is lenient in other ways (root ``PORTING.md`` rule 15).
"""

from __future__ import annotations

import enum
import re
from typing import Final

__all__ = [
    "MAX_SAFE_INTEGER",
    "IdentifierKind",
    "classify_identifier",
    "decode_form",
    "fold_email",
    "forgiving_base64_decode",
    "form_url_decode_strict",
    "form_url_encode",
    "parse_non_negative_integer",
    "trim_text",
    "utf8_decode",
    "utf8_encode",
    "utf16_length",
]

MAX_SAFE_INTEGER: Final = 2**53 - 1
"""The largest integer every implementation exchanges exactly."""

TEXT_WHITESPACE: Final = frozenset(
    "\t\n\x0b\x0c\r \u00a0\u1680"
    + "".join(chr(c) for c in range(0x2000, 0x200B))
    + "\u2028\u2029\u202f\u205f\u3000\ufeff"
)
"""The text-whitespace set. U+0085, U+180E and U+200B are not in it."""

_PHONE: Final = re.compile(
    "\\+?[0-9\\-().\t\n\x0b\x0c\r \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000\ufeff]*"
)
_ASCII_DIGIT: Final = re.compile("[0-9]")
_NON_NEGATIVE_INTEGER: Final = re.compile("[0-9]+")
_HEX: Final = frozenset(b"0123456789abcdefABCDEF")
_BASE64_ALPHABET: Final = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BASE64_VALUES: Final = {char: index for index, char in enumerate(_BASE64_ALPHABET)}
_ASCII_WHITESPACE: Final = frozenset("\t\n\x0c\r ")
_SURROGATE: Final = re.compile("[\ud800-\udfff]")
_ASTRAL: Final = re.compile("[\U00010000-\U0010ffff]")


def utf8_decode(data: bytes) -> str:
    """Decode as the web platform's ``TextDecoder`` does by default.

    One leading byte order mark is dropped and each invalid sequence becomes
    U+FFFD, so this never raises.
    """
    return data.removeprefix(b"\xef\xbb\xbf").decode("utf-8", "replace")


def utf8_encode(value: str) -> bytes:
    """Encode as the web platform's ``TextEncoder`` does: a lone surrogate becomes U+FFFD."""
    return _SURROGATE.sub("\ufffd", value).encode("utf-8")


def utf16_length(value: str) -> int:
    """Count UTF-16 code units, as JavaScript's ``String.length`` does (rule ``length-units``).

    A code point past U+FFFF counts two; a lone surrogate counts one.
    """
    return len(value) + len(_ASTRAL.findall(value))


def trim_text(value: str) -> str:
    """Remove text-whitespace code points from both ends, keeping inner ones."""
    start, end = 0, len(value)
    while start < end and value[start] in TEXT_WHITESPACE:
        start += 1
    while end > start and value[end - 1] in TEXT_WHITESPACE:
        end -= 1
    return value[start:end]


class IdentifierKind(enum.StrEnum):
    """What a sign-in identifier names."""

    EMAIL = "email"
    PHONE = "phone"
    USERNAME = "username"


def classify_identifier(value: str) -> tuple[IdentifierKind, str]:
    """Trim a sign-in identifier and classify it (rule ``identifier-kind``).

    Returns the kind and the trimmed value, which the lookup receives unchanged.
    """
    trimmed = trim_text(value)
    if "@" in trimmed:
        return IdentifierKind.EMAIL, trimmed
    if _PHONE.fullmatch(trimmed) and len(_ASCII_DIGIT.findall(trimmed)) >= 7:
        return IdentifierKind.PHONE, trimmed
    return IdentifierKind.USERNAME, trimmed


def fold_email(value: str) -> str:
    """Fold an email address to its lookup key (rule ``email-fold``).

    Trims text whitespace, then applies Unicode default full lowercasing,
    which ``str.lower`` implements, Final_Sigma included. No normalization
    or locale rule is applied.
    """
    return trim_text(value).lower()


def _percent_decode(value: str) -> bytes:
    """Percent-decode bytes, keeping a ``%`` not followed by two hex digits."""
    data = value.encode("utf-8", "surrogatepass")
    out = bytearray()
    index = 0
    while index < len(data):
        byte = data[index]
        if byte == 0x25 and index + 2 < len(data) and {data[index + 1], data[index + 2]} <= _HEX:
            out.append(int(data[index + 1 : index + 3], 16))
            index += 3
        else:
            out.append(byte)
            index += 1
    return bytes(out)


def decode_form(body: str) -> list[tuple[str, str]]:
    """Decode an ``application/x-www-form-urlencoded`` body (rule ``form-decode``).

    Follows the WHATWG URL standard: pairs keep their order and repeats, ``+``
    is a space, an invalid percent sequence is kept as written, and invalid
    UTF-8 becomes U+FFFD per maximal subpart. ``;`` is an ordinary character.
    """
    pairs: list[tuple[str, str]] = []
    # The body is a USVString in TypeScript: each lone surrogate is one U+FFFD.
    for piece in _SURROGATE.sub("\ufffd", body).split("&"):
        if not piece:
            continue
        name, _, value = piece.partition("=")
        pairs.append(
            (
                _percent_decode(name.replace("+", " ")).decode("utf-8", "replace"),
                _percent_decode(value.replace("+", " ")).decode("utf-8", "replace"),
            )
        )
    return pairs


def parse_non_negative_integer(value: str) -> int | None:
    """Parse a parameter such as ``max_age`` (rule ``non-negative-integer``).

    One or more ASCII digits, leading zeros allowed, at most 2**53 - 1.
    Returns ``None`` for anything else.
    """
    if not _NON_NEGATIVE_INTEGER.fullmatch(value):
        return None
    significant = value.lstrip("0")
    if len(significant) > 16:
        return None
    number = int(significant, 10) if significant else 0
    return number if number <= MAX_SAFE_INTEGER else None


def forgiving_base64_decode(value: str) -> bytes | None:
    """Decode base64 as the web platform's forgiving-base64 does, or return ``None``.

    ASCII whitespace is removed, padding is optional, leftover bits are
    ignored, too much padding is refused, and only the standard alphabet is
    accepted.
    """
    data = "".join(char for char in value if char not in _ASCII_WHITESPACE)
    if len(data) % 4 == 0:
        if data.endswith("=="):
            data = data[:-2]
        elif data.endswith("="):
            data = data[:-1]
    if len(data) % 4 == 1:
        return None
    out = bytearray()
    buffer = 0
    bits = 0
    for char in data:
        digit = _BASE64_VALUES.get(char)
        if digit is None:
            return None
        buffer = (buffer << 6) | digit
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)
    return bytes(out)


def form_url_decode_strict(value: str) -> str:
    """Form-url-decode one value, or return it unchanged if any escape is invalid.

    ``+`` is a space and percent sequences are UTF-8; a value with an invalid
    percent sequence or invalid UTF-8 is kept exactly as received, as
    JavaScript's ``decodeURIComponent`` fails on it.
    """
    spaced = value.replace("+", " ")
    out: list[str] = []
    index = 0
    while index < len(spaced):
        if spaced[index] != "%":
            out.append(spaced[index])
            index += 1
            continue
        run = bytearray()
        while index < len(spaced) and spaced[index] == "%":
            pair = spaced[index + 1 : index + 3]
            if len(pair) != 2 or not all(char in "0123456789abcdefABCDEF" for char in pair):
                return value
            run.append(int(pair, 16))
            index += 3
        try:
            out.append(run.decode("utf-8"))
        except UnicodeDecodeError:
            return value
    return "".join(out)


def form_url_encode(value: str) -> str:
    """Form-url-encode one value as RFC 6749 appendix B and JavaScript do.

    Unreserved characters stay, a space becomes ``+``, and everything else,
    ``!'()~`` included, is percent-encoded as UTF-8.
    """
    out: list[str] = []
    for byte in value.encode("utf-8"):
        char = chr(byte)
        if char.isascii() and (char.isalnum() or char in "-_.*"):
            out.append(char)
        elif char == " ":
            out.append("+")
        else:
            out.append(f"%{byte:02X}")
    return "".join(out)

"""A small CBOR (RFC 8949) decoder and encoder for WebAuthn.

It reads what passkeys carry: attestation objects, COSE keys and
authenticator-data extensions. It mirrors the Rust port's decoder: no tags,
no indefinite lengths, map keys only integers or text and never repeated, at
most 64 elements per array or map and 16 levels of nesting. ``Encoding.MINIMAL``
also refuses a non-minimal head, an argument above 2^53 - 1, a float and
non-ASCII text, which is how authenticator data must be encoded; the
attestation object around it is read with ``Encoding.LENIENT``.

Decoded values are Python values: ``int``, ``bytes``, ``str``, ``list``,
``dict`` (keys ``int`` or ``str``), ``bool``, ``None``, :data:`UNDEFINED` and
:class:`CborFloat`.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import Final, TypeAlias, Union

__all__ = [
    "MAX_DEPTH",
    "MAX_ELEMENTS",
    "UNDEFINED",
    "CborError",
    "CborFloat",
    "CborValue",
    "Encoding",
    "decode",
    "decode_first",
    "encode",
]

MAX_DEPTH: Final = 16
MAX_ELEMENTS: Final = 64
_MAX_SAFE_INTEGER: Final = (1 << 53) - 1


class _Undefined(enum.Enum):
    UNDEFINED = "undefined"


UNDEFINED: Final = _Undefined.UNDEFINED
"""CBOR's ``undefined`` simple value."""


@dataclass(frozen=True, slots=True)
class CborFloat:
    """A float, kept as its raw bits: nothing WebAuthn reads is a float."""

    bits: int


CborValue: TypeAlias = Union[  # noqa: UP007 - a recursive alias needs Union on Python 3.11
    int,
    bytes,
    str,
    list["CborValue"],
    dict[int | str, "CborValue"],
    bool,
    None,
    _Undefined,
    CborFloat,
]


class Encoding(enum.Enum):
    """How strictly to read."""

    LENIENT = "lenient"
    MINIMAL = "minimal"


class CborError(ValueError):
    """The input is not CBOR this decoder accepts."""

    def __init__(self, reason: str) -> None:
        """Name what was wrong."""
        super().__init__(f"malformed CBOR: {reason}")


def decode_first(data: bytes, encoding: Encoding) -> tuple[CborValue, bytes]:
    """Read one item from the front of ``data``; return it and the bytes after it.

    Raises:
        CborError: When the item is malformed or refused.

    """
    reader = _Reader(data, encoding)
    item = reader.item(0)
    return item, data[reader.position :]


def decode(data: bytes, encoding: Encoding) -> CborValue:
    """Read exactly one item.

    Raises:
        CborError: When the item is malformed or refused, or bytes follow it.

    """
    item, rest = decode_first(data, encoding)
    if rest:
        raise CborError("trailing bytes")
    return item


class _Reader:
    __slots__ = ("data", "encoding", "position")

    def __init__(self, data: bytes, encoding: Encoding) -> None:
        self.data = data
        self.encoding = encoding
        self.position = 0

    def take(self, length: int) -> bytes:
        end = self.position + length
        if end > len(self.data):
            raise CborError("truncated")
        chunk = self.data[self.position : end]
        self.position = end
        return chunk

    def remaining(self) -> int:
        return len(self.data) - self.position

    def argument(self, info: int) -> int:
        if info < 24:
            return info
        sizes = {24: (1, 24), 25: (2, 0x100), 26: (4, 0x1_0000), 27: (8, 0x1_0000_0000)}
        if info == 31:
            raise CborError("indefinite length")
        if info not in sizes:
            raise CborError("reserved additional information")
        size, minimum = sizes[info]
        value = int.from_bytes(self.take(size), "big")
        if self.encoding is Encoding.MINIMAL and value < minimum:
            raise CborError("non-minimal head")
        if self.encoding is Encoding.MINIMAL and value > _MAX_SAFE_INTEGER:
            raise CborError("argument above 2^53 - 1")
        return value

    def count(self, count: int, per_element: int) -> int:
        if count > MAX_ELEMENTS or count * per_element > self.remaining():
            raise CborError("too many elements")
        return count

    def item(self, depth: int) -> CborValue:  # noqa: PLR0911 - one return per major type
        if depth > MAX_DEPTH:
            raise CborError("nested too deeply")
        initial = self.take(1)[0]
        major, info = initial >> 5, initial & 0x1F
        if major == 0:
            return self.argument(info)
        if major == 1:
            return -1 - self.argument(info)
        if major == 2:
            return self.take(self.argument(info))
        if major == 3:
            raw = self.take(self.argument(info))
            if self.encoding is Encoding.MINIMAL and not raw.isascii():
                raise CborError("non-ASCII text")
            try:
                return raw.decode("utf-8")
            except UnicodeDecodeError:
                raise CborError("invalid UTF-8") from None
        if major == 4:
            return [self.item(depth + 1) for _ in range(self.count(self.argument(info), 1))]
        if major == 5:
            return self.map(depth, self.count(self.argument(info), 2))
        if major == 6:
            raise CborError("tags are not accepted")
        return self.simple(info)

    def map(self, depth: int, count: int) -> dict[int | str, CborValue]:
        entries: dict[int | str, CborValue] = {}
        for _ in range(count):
            key = self.item(depth + 1)
            if isinstance(key, bool) or not isinstance(key, int | str):
                raise CborError("map key is not an integer or text")
            if key in entries:
                raise CborError("duplicate map key")
            entries[key] = self.item(depth + 1)
        return entries

    def simple(self, info: int) -> CborValue:
        fixed: dict[int, CborValue] = {20: False, 21: True, 22: None, 23: UNDEFINED}
        if info in fixed:
            return fixed[info]
        if info in (25, 26, 27):
            if self.encoding is Encoding.MINIMAL:
                raise CborError("float")
            return CborFloat(int.from_bytes(self.take(1 << (info - 24)), "big"))
        if info == 31:
            raise CborError("unexpected break")
        raise CborError("unassigned simple value")


def _head(major: int, length: int) -> bytes:
    kind = major << 5
    if length < 24:
        return bytes([kind | length])
    for info, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if length < 1 << (8 * size):
            return bytes([kind | info]) + length.to_bytes(size, "big")
    raise ValueError("CBOR length too large")


def encode(value: object) -> bytes:  # noqa: PLR0911 - one return per type
    """Encode ints, text, bytes, lists, dicts, bools and ``None`` with minimal heads.

    Map keys keep the dict's order: this is not CTAP2 canonical encoding,
    which the test authenticator and the tests do not need.

    Raises:
        TypeError: For any other value.

    """
    if isinstance(value, bool):
        return bytes([0xF5 if value else 0xF4])
    if value is None:
        return bytes([0xF6])
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, bytes | bytearray | memoryview):
        raw = bytes(value)  # pyright: ignore[reportUnknownArgumentType]
        return _head(2, len(raw)) + raw
    if isinstance(value, list | tuple):
        items: list[object] = list(value)  # pyright: ignore[reportUnknownArgumentType]
        return _head(4, len(items)) + b"".join(encode(item) for item in items)
    if isinstance(value, dict):
        pairs: list[tuple[object, object]] = list(value.items())  # pyright: ignore[reportUnknownArgumentType, reportUnknownMemberType]
        return _head(5, len(pairs)) + b"".join(encode(k) + encode(v) for k, v in pairs)
    raise TypeError(f"cannot encode {type(value).__name__} as CBOR")

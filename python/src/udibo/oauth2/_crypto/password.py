"""PBKDF2 password hashes and PHC strings, ported from the TypeScript identity module."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Final, Protocol

from udibo.oauth2._crypto.encoding import decode_base64, encode_hex
from udibo.oauth2.text import TEXT_WHITESPACE, utf8_encode

DEFAULT_PBKDF2_ITERATIONS: Final = 600_000
LEGACY_PBKDF2_ITERATIONS: Final = 100_000
PBKDF2_SHA256: Final = "pbkdf2-sha256"
_PBKDF2_EQUALIZATION_SALT: Final = "00000000000000000000000000000000"


def generate_salt(length: int = 16) -> str:
    """Return ``length`` random bytes as lowercase hex."""
    return encode_hex(secrets.token_bytes(length))


def hash_password(password: str, salt: str, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> str:
    """PBKDF2-HMAC-SHA-256 of ``password`` with ``salt``'s UTF-8 bytes, as 32 bytes of hex."""
    return encode_hex(
        hashlib.pbkdf2_hmac("sha256", utf8_encode(password), utf8_encode(salt), iterations, 32)
    )


def verify_password(
    password: str, salt: str, expected: str, iterations: int = DEFAULT_PBKDF2_ITERATIONS
) -> bool:
    """Whether ``password`` hashes to ``expected``, compared in constant time."""
    computed = hash_password(password, salt, iterations)
    return hmac.compare_digest(utf8_encode(computed), utf8_encode(expected))


def _verify_with_current_work_budget(
    password: str, credential: PasswordCredential, current_iterations: int
) -> bool:
    params = credential.params
    if params is not None and params.algorithm != PBKDF2_SHA256:
        verified = False
        completed_iterations = 0
    else:
        completed_iterations = (
            params.iterations if params is not None else LEGACY_PBKDF2_ITERATIONS
        )
        verified = verify_password(
            password, credential.salt, credential.hash, completed_iterations
        )
    remaining_iterations = (
        current_iterations
        if completed_iterations <= 0
        else max(0, current_iterations - completed_iterations + 1)
    )
    if remaining_iterations:
        hash_password(password, _PBKDF2_EQUALIZATION_SALT, remaining_iterations)
    return verified


def _hash_with_current_work_budget(
    password: str, salt: str, current_iterations: int
) -> str:
    digest = hash_password(password, salt, current_iterations)
    hash_password(password, _PBKDF2_EQUALIZATION_SALT, 1)
    return digest


@dataclass(frozen=True, slots=True)
class PhcHash:
    """A parsed PHC string: ``$id[$v=version][$params][$salt[$hash]]``."""

    id: str
    """Algorithm identifier, e.g. ``"argon2id"``, ``"scrypt"``, ``"pbkdf2-sha256"``."""
    params: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    """The comma-separated ``k=v`` parameter field, e.g. argon2's ``{ m, t, p }``."""
    version: float | None = None
    """The ``v=`` version field, if present (e.g. argon2's ``19``)."""
    salt: bytes | None = None
    """Decoded salt bytes, if a salt segment was present."""
    hash: bytes | None = None
    """Decoded hash/checksum bytes, if a hash segment was present."""


_JS_DECIMAL: Final = re.compile(
    r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)"
)
_JS_RADIX: Final = {
    "0x": (16, frozenset("0123456789abcdefABCDEF")),
    "0o": (8, frozenset("01234567")),
    "0b": (2, frozenset("01")),
}


def js_number(text: str) -> float:
    """Convert a string to a number as JavaScript's ``Number(text)`` does, else ``NaN``."""
    start, end = 0, len(text)
    while start < end and text[start] in TEXT_WHITESPACE:
        start += 1
    while end > start and text[end - 1] in TEXT_WHITESPACE:
        end -= 1
    trimmed = text[start:end]
    if not trimmed:
        return 0.0
    prefix = _JS_RADIX.get(trimmed[:2].lower())
    if prefix is not None:
        radix, allowed = prefix
        digits = trimmed[2:]
        if digits and all(char in allowed for char in digits):
            return float(int(digits, radix))
        return math.nan
    if not _JS_DECIMAL.fullmatch(trimmed):
        return math.nan
    return float(trimmed.replace("Infinity", "inf"))


def _decode_segment(segment: str) -> bytes:
    return decode_base64(segment + "=" * ((4 - len(segment) % 4) % 4))


def parse_phc(phc: str) -> PhcHash | None:
    """Parse a PHC string as the TypeScript ``parsePhc`` does, or return ``None``."""
    if not phc.startswith("$"):
        return None
    fields = phc.split("$")[1:]
    if not fields[0]:
        return None
    rest = fields[1:]
    index = 0
    version: float | None = None
    params: dict[str, str] = {}
    if index < len(rest) and rest[index].startswith("v="):
        version = js_number(rest[index][2:])
        index += 1
    if index < len(rest) and rest[index] and "=" in rest[index]:
        for pair in rest[index].split(","):
            name, eq, value = pair.partition("=")
            if eq:
                params[name] = value
        index += 1
    salt_segment = rest[index] if index < len(rest) else ""
    hash_segment = rest[index + 1] if index + 1 < len(rest) else ""
    try:
        salt = _decode_segment(salt_segment) if salt_segment else None
        digest = _decode_segment(hash_segment) if hash_segment else None
    except ValueError:
        return None
    return PhcHash(
        id=fields[0], params=MappingProxyType(params), version=version, salt=salt, hash=digest
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordHashParams:
    """How a password hash was made: its algorithm and work factor."""

    algorithm: str
    """Algorithm identifier; ``IdentityService`` only mints ``PBKDF2_SHA256``."""
    iterations: int
    """Iteration count the hash was derived with."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordCredential:
    """A stored password hash. A credential without ``params`` is a legacy PBKDF2 hash."""

    hash: str = field(repr=False)
    """Hex-encoded PBKDF2-SHA-256 digest."""
    salt: str = field(repr=False)
    """Hex-encoded random salt."""
    params: PasswordHashParams | None = None
    """Algorithm and work factor used; absent means the legacy default."""


class PasswordHasher(Protocol):
    """Hashes and verifies passwords."""

    async def hash(self, password: str, /) -> PasswordCredential:
        """Hash ``password`` with a fresh salt and the verification work budget."""
        ...

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        """Whether ``password`` matches ``credential``, compared in constant time."""
        ...

    def needs_rehash(self, credential: PasswordCredential, /) -> bool:
        """Whether ``credential`` was made with weaker settings than this hasher's."""
        ...


class Pbkdf2PasswordHasher:
    """PBKDF2-HMAC-SHA-256 password hashing, run off the event loop."""

    __slots__ = ("_iterations",)

    def __init__(self, *, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> None:
        if type(iterations) is not int or iterations < 1:
            raise ValueError("iterations must be a positive integer")
        self._iterations = iterations

    @property
    def iterations(self) -> int:
        """The PBKDF2 iteration count new hashes use."""
        return self._iterations

    async def hash(self, password: str, /) -> PasswordCredential:
        """Hash ``password`` with a fresh salt."""
        salt = generate_salt()
        digest = await asyncio.to_thread(
            _hash_with_current_work_budget, password, salt, self._iterations
        )
        return PasswordCredential(
            hash=digest,
            salt=salt,
            params=PasswordHashParams(algorithm=PBKDF2_SHA256, iterations=self._iterations),
        )

    async def verify(self, password: str, credential: PasswordCredential, /) -> bool:
        """Verify at the stored cost, then fill to the current two-derivation budget."""
        return await asyncio.to_thread(
            _verify_with_current_work_budget, password, credential, self._iterations
        )

    def needs_rehash(self, credential: PasswordCredential, /) -> bool:
        """Whether ``credential`` uses another algorithm or fewer iterations."""
        params = credential.params
        if params is None:
            return self._iterations > LEGACY_PBKDF2_ITERATIONS
        return params.algorithm != PBKDF2_SHA256 or params.iterations < self._iterations

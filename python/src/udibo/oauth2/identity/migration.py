"""Verify imported password hashes so accounts can move to this library's hasher.

An account imported from another system carries that system's password hash.
At sign-in, :func:`verify_legacy_password` finds the verifier that reads the
hash and checks the password against it; the identity service then rehashes
the password with its own hasher, so the foreign hash is used once.

Built-in verifiers:

- :class:`Pbkdf2Verifier`: Django (``pbkdf2_sha256$...``), passlib
  (``$pbkdf2-sha256$...``) and PHC (``$pbkdf2-sha256$i=...``) PBKDF2 hashes.
- :class:`ScryptVerifier`: PHC scrypt (``$scrypt$ln=,r=,p=``), through
  :func:`hashlib.scrypt`.
- :class:`Argon2Verifier`: PHC argon2i, argon2d and argon2id, through
  ``argon2-cffi`` (install ``udibo-oauth2[identity]``).

bcrypt has no verifier here: implement :class:`LegacyPasswordVerifier` with
your own bcrypt library. Every verifier bounds the work a stored hash can ask
for, so an imported row cannot make one sign-in cost seconds of CPU or
gigabytes of memory, and answers ``False`` (never raises) for a hash it
cannot read.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import math
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol, runtime_checkable

from udibo.oauth2._crypto.encoding import decode_base64
from udibo.oauth2._crypto.password import PhcHash, js_number, parse_phc
from udibo.oauth2.text import utf8_encode, utf16_length

if TYPE_CHECKING:
    from argon2.low_level import Type as Argon2Type

__all__ = [
    "Argon2Verifier",
    "LegacyPasswordVerifier",
    "PasswordNotCheckedError",
    "Pbkdf2Verifier",
    "PhcHash",
    "ScryptVerifier",
    "find_legacy_verifier",
    "parse_phc",
    "verify_legacy_password",
]

_MIN_HASH_BYTES: Final = 16
_MAX_HASH_BYTES: Final = 64
_MAX_SALT_BYTES: Final = 1024
_MAX_ENCODED_LENGTH: Final = 2048
_MAX_PBKDF2_COST: Final = 2_000_000
_DEFAULT_MAX_CONCURRENT: Final = 4
_MAX_U32: Final = 2**32 - 1
_ARGON2_MIN_SALT_BYTES: Final = 8
_ARGON2_MAX_MEMORY_KIB: Final = 262_144
_ARGON2_MAX_ITERATIONS: Final = 10
_ARGON2_MAX_PARALLELISM: Final = 16
_SCRYPT_MAX_MEMORY_BYTES: Final = 256 * 1024 * 1024
_SCRYPT_MAX_PARALLELISM: Final = 4
_SCRYPT_MAXMEM_CEILING: Final = 2**31 - 1  # hashlib.scrypt refuses a larger maxmem
_SCRYPT_MAX_MEMORY_LIMIT: Final = _SCRYPT_MAXMEM_CEILING - (1 << 21)

_PBKDF2_DIGEST: Final = {"sha1": "sha1", "sha256": "sha256", "sha512": "sha512"}
_PBKDF2_DIGEST_BYTES: Final = {"sha1": 20, "sha256": 32, "sha512": 64}
_PBKDF2_ITERATION_COST: Final = {"sha1": 1, "sha256": 1, "sha512": 2}
_PASSLIB_PBKDF2: Final = re.compile(
    r"\$pbkdf2(?:-(sha1|sha256|sha512))?\$([1-9][0-9]{0,9})\$([./A-Za-z0-9]+)\$([./A-Za-z0-9]+)"
)
_DECIMAL: Final = re.compile(r"0|[1-9][0-9]{0,9}")


class PasswordNotCheckedError(Exception):
    """A verifier could not check the password, which is not the same as a wrong one.

    Raised when a verifier is at its concurrency limit: the identity service
    answers a temporary failure instead of counting a failed sign-in. The
    message never carries the password.
    """

    def __init__(self, message: str = "password not checked") -> None:
        """Create the error with ``message``."""
        super().__init__(message)


@runtime_checkable
class LegacyPasswordVerifier(Protocol):
    """Checks a password against one foreign hash format."""

    @property
    def id(self) -> str:
        """A stable name for the format, such as ``"bcrypt"`` or ``"argon2"``."""
        ...

    def can_verify(self, phc: str, /) -> bool:
        """Whether this verifier reads ``phc``. Must not raise."""
        ...

    async def verify(self, password: str, phc: str, /) -> bool:
        """Whether ``password`` matches ``phc``.

        Raises:
            PasswordNotCheckedError: When the password could not be checked.

        """
        ...


def find_legacy_verifier(
    verifiers: Sequence[LegacyPasswordVerifier], phc: str
) -> LegacyPasswordVerifier | None:
    """Return the first verifier that reads ``phc``, skipping one whose ``can_verify`` raises."""
    for verifier in verifiers:
        try:
            if verifier.can_verify(phc):
                return verifier
        except Exception:  # noqa: BLE001, S112 - a broken verifier reads nothing
            continue
    return None


async def verify_legacy_password(
    verifiers: Sequence[LegacyPasswordVerifier], password: str, phc: str
) -> bool:
    """Check ``password`` against ``phc`` with the verifier that reads it.

    Answers ``False`` when no verifier reads the hash or the chosen one raises
    anything but :class:`PasswordNotCheckedError`; only ``True`` from the
    verifier counts as a match.

    Raises:
        PasswordNotCheckedError: When the verifier could not check the password.

    """
    verifier = find_legacy_verifier(verifiers, phc)
    if verifier is None:
        return False
    try:
        return await verifier.verify(password, phc) is True
    except PasswordNotCheckedError:
        raise
    except Exception:  # noqa: BLE001 - a failed check is a failed sign-in
        return False


class _VerifySlots:
    """Caps the checks one verifier runs at once; each costs memory and a thread.

    A slot is held until the worker thread finishes, not until the awaiting
    task does: cancelling a check cannot stop the thread, so its slot stays
    taken while the derivation runs. The counter is guarded by a lock, so a
    verifier may be shared across event loops in different threads.
    """

    __slots__ = ("_limit", "_lock", "_taken")

    def __init__(self, limit: int) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("max_concurrent must be an int")
        if limit < 1:
            raise ValueError("max_concurrent must be at least 1")
        self._limit = limit
        self._taken = 0
        self._lock = threading.Lock()

    def _release(self) -> None:
        with self._lock:
            self._taken -= 1

    async def run(self, verifier_id: str, work: Callable[[], bytes]) -> bytes:
        """Run ``work`` in a worker thread under a slot.

        The slot is free again once ``run`` returns or raises, and stays
        taken while the worker thread runs on after a cancelled caller.

        Raises:
            PasswordNotCheckedError: When every slot is taken.

        """
        with self._lock:
            if self._taken >= self._limit:
                raise PasswordNotCheckedError(
                    f"{verifier_id} verifier is at its limit of {self._limit} concurrent checks"
                )
            self._taken += 1
        released = False

        def release(_future: object = None) -> None:
            nonlocal released
            if not released:
                released = True
                self._release()

        try:
            future = asyncio.get_running_loop().run_in_executor(None, work)
        except BaseException:
            release()
            raise
        future.add_done_callback(release)
        try:
            return await asyncio.shield(future)
        finally:
            # The done callback runs on a later loop turn; release now when
            # the work has finished, so a check right after this one has a slot.
            if future.done():
                release()


def _check_id(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("id must be a str")
    if not value:
        raise ValueError("id must not be empty")
    return value


def _check_limit(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int")
    if value < 1:
        raise ValueError(f"{name} must be at least 1")
    return value


def _decimal(raw: str) -> int | None:
    # A PHC decimal parameter: no sign, no leading zero, at most 2**32 - 1.
    if not _DECIMAL.fullmatch(raw):
        return None
    value = int(raw)
    return value if value <= _MAX_U32 else None


def _is_strict_phc(phc: str, keys: Sequence[str]) -> bool:
    """Whether ``phc`` is exactly ``$id[$v=N]$k=v,...$salt$hash`` with ``keys`` once each."""
    fields = phc.split("$")
    if len(fields) == 6:
        if not fields[2].startswith("v=") or _decimal(fields[2][2:]) is None:
            return False
        del fields[2]
    if len(fields) != 5:
        return False
    prefix, _id, params, salt, digest = fields
    if prefix or "=" in salt or "=" in digest:
        return False
    seen: list[str] = []
    for pair in params.split(","):
        key, eq, value = pair.partition("=")
        if not eq or key not in keys or key in seen or _decimal(value) is None:
            return False
        seen.append(key)
    return len(seen) == len(keys)


def _strict_phc(phc: str, keys: Sequence[str]) -> PhcHash | None:
    if utf16_length(phc) > _MAX_ENCODED_LENGTH or not _is_strict_phc(phc, keys):
        return None
    return parse_phc(phc)


def _hash_fits(salt: bytes, expected: bytes, *, min_salt: int = 0) -> bool:
    return (
        min_salt <= len(salt) <= _MAX_SALT_BYTES
        and _MIN_HASH_BYTES <= len(expected) <= _MAX_HASH_BYTES
    )


# PBKDF2


@dataclass(frozen=True, slots=True)
class _Pbkdf2Parsed:
    digest: str
    iterations: int
    salt: bytes
    expected: bytes


def _iterations(raw: str) -> int | None:
    count = js_number(raw)
    if math.isnan(count) or math.isinf(count) or count != math.floor(count) or count < 1:
        return None
    return int(count)


def _decode_padded(segment: str) -> bytes:
    return decode_base64(segment + "=" * ((4 - len(segment) % 4) % 4))


def _parse_django(phc: str) -> _Pbkdf2Parsed | None:
    parts = phc.split("$")
    if len(parts) != 4:
        return None
    algorithm, raw_iterations, salt, checksum = parts
    digest = _PBKDF2_DIGEST.get(algorithm.removeprefix("pbkdf2_"))
    iterations = _iterations(raw_iterations)
    if digest is None or iterations is None:
        return None
    try:
        return _Pbkdf2Parsed(digest, iterations, utf8_encode(salt), decode_base64(checksum))
    except ValueError:
        return None


def _parse_phc_pbkdf2(phc: str) -> _Pbkdf2Parsed | None:
    parsed = parse_phc(phc)
    if parsed is None or parsed.salt is None or parsed.hash is None:
        return None
    digest = _PBKDF2_DIGEST.get(parsed.id.removeprefix("pbkdf2-"))
    raw = parsed.params.get("i", parsed.params.get("rounds"))
    iterations = None if raw is None else _iterations(raw)
    if digest is None or iterations is None:
        return None
    return _Pbkdf2Parsed(digest, iterations, parsed.salt, parsed.hash)


def _parse_passlib(match: re.Match[str]) -> _Pbkdf2Parsed | None:
    digest_name, rounds, salt, checksum = match.groups()
    try:
        return _Pbkdf2Parsed(
            _PBKDF2_DIGEST[digest_name or "sha1"],
            int(rounds),
            _decode_padded(salt.replace(".", "+")),
            _decode_padded(checksum.replace(".", "+")),
        )
    except ValueError:
        return None


def _parse_pbkdf2(phc: str) -> _Pbkdf2Parsed | None:
    if utf16_length(phc) > _MAX_ENCODED_LENGTH:
        return None
    passlib = _PASSLIB_PBKDF2.fullmatch(phc)
    if phc.startswith("pbkdf2_"):
        parsed = _parse_django(phc)
    elif passlib is not None:
        parsed = _parse_passlib(passlib)
    elif phc.startswith("$pbkdf2-"):
        parsed = _parse_phc_pbkdf2(phc)
    else:
        parsed = None
    if parsed is None or not _hash_fits(parsed.salt, parsed.expected):
        return None
    blocks = -(-len(parsed.expected) // _PBKDF2_DIGEST_BYTES[parsed.digest])
    cost = parsed.iterations * blocks * _PBKDF2_ITERATION_COST[parsed.digest]
    return parsed if cost <= _MAX_PBKDF2_COST else None


class Pbkdf2Verifier:
    """Verifies Django, passlib and PHC PBKDF2 hashes (SHA-1, SHA-256, SHA-512).

    A hash whose iterations times output blocks (a SHA-512 iteration counting
    two) exceed 2,000,000, whose checksum is under 16 or over 64 bytes, or
    whose salt is over 1 KiB is declined, as is a stored string over 2,048
    UTF-16 code units. Checks run in the default executor with no cap of their
    own, as in TypeScript and Rust; the bound on each one is the iteration cap.
    """

    __slots__ = ("_id",)

    def __init__(self, *, id: str = "pbkdf2") -> None:  # noqa: A002 - mirrors the protocol
        """Create the verifier, naming it ``id``.

        Raises:
            TypeError: When ``id`` is not a ``str``.
            ValueError: When ``id`` is empty.

        """
        self._id = _check_id(id)

    @property
    def id(self) -> str:
        """The verifier's name."""
        return self._id

    def can_verify(self, phc: str, /) -> bool:
        """Whether ``phc`` is a PBKDF2 hash within the bounds."""
        return _parse_pbkdf2(phc) is not None

    async def verify(self, password: str, phc: str, /) -> bool:
        """Whether ``password`` matches ``phc``; ``False`` for a hash it cannot read."""
        parsed = _parse_pbkdf2(phc)
        if parsed is None:
            return False
        derived = await asyncio.to_thread(
            hashlib.pbkdf2_hmac,
            parsed.digest,
            utf8_encode(password),
            parsed.salt,
            parsed.iterations,
            len(parsed.expected),
        )
        return hmac.compare_digest(derived, parsed.expected)


# scrypt


@dataclass(frozen=True, slots=True)
class _ScryptParsed:
    n: int
    r: int
    p: int
    memory: int
    salt: bytes
    expected: bytes


class ScryptVerifier:
    """Verifies PHC scrypt hashes (``$scrypt$ln=N,r=R,p=P$salt$hash``) with :func:`hashlib.scrypt`.

    ``ln`` is 1 to 63 and under ``16 * r`` (RFC 7914); a hash needing more than ``max_memory_bytes``
    (``128 * r * (2**ln + p + 1)``) or a parallelism over ``max_parallelism``
    is declined. At most ``max_concurrent`` checks run at once; one more
    raises :class:`PasswordNotCheckedError`.
    """

    __slots__ = ("_id", "_max_memory_bytes", "_max_parallelism", "_slots")

    def __init__(
        self,
        *,
        id: str = "scrypt",  # noqa: A002 - mirrors the protocol
        max_memory_bytes: int = _SCRYPT_MAX_MEMORY_BYTES,
        max_parallelism: int = _SCRYPT_MAX_PARALLELISM,
        max_concurrent: int = _DEFAULT_MAX_CONCURRENT,
    ) -> None:
        """Create the verifier.

        Raises:
            TypeError: When an option is of the wrong type.
            ValueError: When ``id`` is empty, a limit is under 1, or
                ``max_memory_bytes`` is more than ``hashlib.scrypt`` can use
                (just under 2 GiB).

        """
        self._id = _check_id(id)
        self._max_memory_bytes = _check_limit("max_memory_bytes", max_memory_bytes)
        if self._max_memory_bytes > _SCRYPT_MAX_MEMORY_LIMIT:
            raise ValueError(
                f"max_memory_bytes must be at most {_SCRYPT_MAX_MEMORY_LIMIT}: hashlib.scrypt "
                "cannot use more"
            )
        self._max_parallelism = _check_limit("max_parallelism", max_parallelism)
        self._slots = _VerifySlots(max_concurrent)

    @property
    def id(self) -> str:
        """The verifier's name."""
        return self._id

    def _parse(self, phc: str) -> _ScryptParsed | None:
        parsed = _strict_phc(phc, ("ln", "r", "p"))
        if parsed is None or parsed.id != "scrypt" or parsed.version is not None:
            return None
        log_n = int(parsed.params["ln"])
        r = int(parsed.params["r"])
        p = int(parsed.params["p"])
        if (
            not 1 <= log_n < 64
            or r == 0
            or log_n >= 16 * r  # RFC 7914: N < 2^(128 * r / 8)
            or not 1 <= p <= self._max_parallelism
            or r * p >= 1 << 30
        ):
            return None
        n = 1 << log_n
        memory = 128 * r * (n + p + 1)
        if memory > self._max_memory_bytes or parsed.salt is None or parsed.hash is None:
            return None
        if not _hash_fits(parsed.salt, parsed.hash):
            return None
        return _ScryptParsed(n, r, p, memory, parsed.salt, parsed.hash)

    def can_verify(self, phc: str, /) -> bool:
        """Whether ``phc`` is a PHC scrypt hash within the bounds."""
        return self._parse(phc) is not None

    async def verify(self, password: str, phc: str, /) -> bool:
        """Whether ``password`` matches ``phc``; ``False`` for a hash it cannot read.

        Raises:
            PasswordNotCheckedError: When ``max_concurrent`` checks are running.

        """
        parsed = self._parse(phc)
        if parsed is None:
            return False
        secret = utf8_encode(password)
        work = functools.partial(
            hashlib.scrypt,
            secret,
            salt=parsed.salt,
            n=parsed.n,
            r=parsed.r,
            p=parsed.p,
            maxmem=min(
                _SCRYPT_MAXMEM_CEILING, parsed.memory + 128 * parsed.r * parsed.p + (1 << 20)
            ),
            dklen=len(parsed.expected),
        )
        try:
            derived = await self._slots.run(self._id, work)
        except (ValueError, MemoryError):
            return False
        return hmac.compare_digest(derived, parsed.expected)


# Argon2


@dataclass(frozen=True, slots=True)
class _Argon2Parsed:
    type: Argon2Type
    version: int
    memory: int
    iterations: int
    parallelism: int
    salt: bytes
    expected: bytes


def _argon2() -> tuple[Callable[..., bytes], type[Argon2Type]]:
    try:
        from argon2.low_level import Type, hash_secret_raw  # noqa: PLC0415 - optional extra
    except ImportError as error:  # pragma: no cover - the test environment has the extra
        raise ImportError(
            "Argon2Verifier needs argon2-cffi: install udibo-oauth2[identity]"
        ) from error
    return hash_secret_raw, Type


class Argon2Verifier:
    """Verifies PHC argon2i, argon2d and argon2id hashes (versions 16 and 19) with ``argon2-cffi``.

    A hash asking for more than ``max_memory_kib`` of memory,
    ``max_iterations`` passes or ``max_parallelism`` lanes is declined, as is a
    salt under 8 bytes. At most ``max_concurrent`` checks run at once; one more
    raises :class:`PasswordNotCheckedError`.
    """

    __slots__ = (
        "_hash",
        "_id",
        "_max_iterations",
        "_max_memory_kib",
        "_max_parallelism",
        "_slots",
        "_types",
    )

    def __init__(
        self,
        *,
        id: str = "argon2",  # noqa: A002 - mirrors the protocol
        max_memory_kib: int = _ARGON2_MAX_MEMORY_KIB,
        max_iterations: int = _ARGON2_MAX_ITERATIONS,
        max_parallelism: int = _ARGON2_MAX_PARALLELISM,
        max_concurrent: int = _DEFAULT_MAX_CONCURRENT,
    ) -> None:
        """Create the verifier.

        Raises:
            ImportError: When ``argon2-cffi`` is not installed.
            TypeError: When an option is of the wrong type.
            ValueError: When ``id`` is empty or a limit is under 1.

        """
        self._id = _check_id(id)
        self._max_memory_kib = _check_limit("max_memory_kib", max_memory_kib)
        self._max_iterations = _check_limit("max_iterations", max_iterations)
        self._max_parallelism = _check_limit("max_parallelism", max_parallelism)
        self._slots = _VerifySlots(max_concurrent)
        self._hash, argon2_type = _argon2()
        self._types = {
            "argon2id": argon2_type.ID,
            "argon2i": argon2_type.I,
            "argon2d": argon2_type.D,
        }

    @property
    def id(self) -> str:
        """The verifier's name."""
        return self._id

    def _parse(self, phc: str) -> _Argon2Parsed | None:
        parsed = _strict_phc(phc, ("m", "t", "p"))
        if parsed is None or parsed.id not in self._types:
            return None
        if parsed.version not in (None, 16, 19):
            return None
        memory = int(parsed.params["m"])
        iterations = int(parsed.params["t"])
        parallelism = int(parsed.params["p"])
        if (
            memory > self._max_memory_kib
            or iterations > self._max_iterations
            or parallelism > self._max_parallelism
            or iterations < 1
            or parallelism < 1
            or memory < 8 * parallelism
        ):
            return None
        if parsed.salt is None or parsed.hash is None:
            return None
        if not _hash_fits(parsed.salt, parsed.hash, min_salt=_ARGON2_MIN_SALT_BYTES):
            return None
        return _Argon2Parsed(
            self._types[parsed.id],
            0x13 if parsed.version == 19 else 0x10,
            memory,
            iterations,
            parallelism,
            parsed.salt,
            parsed.hash,
        )

    def can_verify(self, phc: str, /) -> bool:
        """Whether ``phc`` is a PHC argon2 hash within the bounds."""
        return self._parse(phc) is not None

    async def verify(self, password: str, phc: str, /) -> bool:
        """Whether ``password`` matches ``phc``; ``False`` for a hash it cannot read.

        Raises:
            PasswordNotCheckedError: When ``max_concurrent`` checks are running.

        """
        parsed = self._parse(phc)
        if parsed is None:
            return False
        work = functools.partial(
            self._hash,
            secret=utf8_encode(password),
            salt=parsed.salt,
            time_cost=parsed.iterations,
            memory_cost=parsed.memory,
            parallelism=parsed.parallelism,
            hash_len=len(parsed.expected),
            type=parsed.type,
            version=parsed.version,
        )
        try:
            derived = await self._slots.run(self._id, work)
        except PasswordNotCheckedError:
            raise
        except Exception:  # noqa: BLE001 - a hash the library refuses never matches
            return False
        return hmac.compare_digest(derived, parsed.expected)

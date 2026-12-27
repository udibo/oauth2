"""Signature verification for ID tokens against an issuer's JWKS. Not public API.

:class:`DirectClient <udibo.oauth2.client.DirectClient>`, the BFF and the
external sign-in connectors share it, each building its own errors through
``fail``.
"""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, NoReturn, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import (
    decode_canonical_base64url,
    encode_base64url,
    is_canonical_base64url,
)
from udibo.oauth2._crypto.jose import (
    JwkError,
    ml_dsa_supported,
    public_key_from_jwk,
    verify_signature,
)
from udibo.oauth2.clock import Clock
from udibo.oauth2.defaults import DEFAULT_MAX_KEY_SET_BYTES
from udibo.oauth2.http import Request
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.text import utf8_decode, utf8_encode
from udibo.oauth2.transport import HttpLimits, HttpTransport, ResponseTooLargeError

ID_TOKEN_JWKS_TTL: Final = timedelta(hours=1)
"""How long a fetched JWKS is reused before it is fetched again."""

UNKNOWN_KID_REFETCH_INTERVAL: Final = timedelta(seconds=30)
"""The shortest time between two JWKS fetches, and how long a failed fetch is not retried."""

MAX_JWKS_KEYS: Final = 128
"""The most keys a JWKS may hold."""

DEFAULT_ID_TOKEN_ALGORITHMS: Final = ("ES256", "RS256")
"""The ID token algorithms verified unless told otherwise."""

ID_TOKEN_TYPES: Final = ("jwt", "application/jwt")
"""The ``typ`` values an ID token may carry, lowercased."""

_MIN_RSA_BITS: Final = 2048

_KEY_TYPES: Final = {
    "ES256": ("EC", "P-256"),
    "RS256": ("RSA", None),
    "ML-DSA-44": ("AKP", None),
    "ML-DSA-65": ("AKP", None),
    "ML-DSA-87": ("AKP", None),
}

_KEY_MEMBERS: Final = {"EC": ("crv", "x", "y"), "RSA": ("n", "e"), "AKP": ("alg", "pub")}

SUPPORTED_ID_TOKEN_ALGORITHMS: Final = tuple(_KEY_TYPES)
"""The ID token algorithms this package can verify; ML-DSA requires backend support."""

Fail = Callable[[str, BaseException | None], Exception]
"""Builds the error a refusal raises from its message and cause."""


def id_token_algorithms_problem(algorithms: Sequence[str]) -> str | None:
    """Why ``algorithms`` cannot all be verified here, or ``None`` when they can."""
    for alg in algorithms:
        if alg not in _KEY_TYPES:
            return f'"{alg}" is not supported; use {" or ".join(SUPPORTED_ID_TOKEN_ALGORITHMS)}'
        if _KEY_TYPES[alg][0] == "AKP" and not ml_dsa_supported(alg):
            return f'"{alg}" needs a cryptography backend with ML-DSA support'
    return None


def quote_value(value: object) -> str:
    """Render a value from a token or key set for a message: text as is, anything else as JSON."""
    # Imported here: the client package imports this module.
    from udibo.oauth2.client._http import sanitize_provider_text  # noqa: PLC0415

    if isinstance(value, str):
        return sanitize_provider_text(value)
    if value is ABSENT:
        return "undefined"
    try:
        return sanitize_provider_text(_json.dumps(value))
    except (TypeError, ValueError):
        return sanitize_provider_text(repr(value))


def access_token_hash(access_token: str) -> str:
    """The ``at_hash`` of an access token: the left half of its SHA-256, base64url."""
    digest = hashlib.sha256(utf8_encode(access_token)).digest()
    return encode_base64url(digest[: len(digest) // 2])


@dataclass(frozen=True, slots=True)
class VerifiedIdToken:
    """A verified token's claims, algorithm and the key that verified its signature."""

    claims: dict[str, object]
    alg: str
    key: Jwk


@dataclass(frozen=True, slots=True, kw_only=True)
class JwksUri:
    """Fetch the key set from the URL ``resolve`` returns, through ``transport``."""

    resolve: Callable[[], Awaitable[str]]
    transport: Callable[[], HttpTransport]
    timeout: Callable[[], float]
    """Seconds the request may take, read when it is sent."""


Jwk = Mapping[str, object]


def _rsa_modulus_bits(n: object) -> int:
    if not isinstance(n, str) or not is_canonical_base64url(n):
        return 0
    return int.from_bytes(decode_canonical_base64url(n), "big").bit_length()


def static_keys(document: object, *, what: str = "the configured ID token key set") -> list[Jwk]:
    """The keys of a JWKS document an application supplies, checked at construction.

    Raises:
        TypeError: When it is not an object with a ``keys`` list.
        ValueError: When it holds more than :data:`MAX_JWKS_KEYS` keys.

    """
    keys = (
        cast("Mapping[str, object]", document).get("keys")
        if isinstance(document, Mapping)
        else None
    )
    if not isinstance(keys, (list, tuple)):
        raise TypeError(f'{what} has no "keys" array.')
    return _published(cast("Sequence[object]", keys), what, ValueError)


def _published(keys: Sequence[object], what: str, fail: Callable[[str], Exception]) -> list[Jwk]:
    if len(keys) > MAX_JWKS_KEYS:
        raise fail(f"{what} has more than {MAX_JWKS_KEYS} keys.")
    return [cast("Jwk", key) for key in keys if isinstance(key, Mapping)]


@dataclass(slots=True)
class _Attempt:
    at: datetime
    failed: bool


class IdTokenKeySet:
    """Verifies compact ID tokens against one issuer's keys.

    A fetched JWKS is reused for :data:`ID_TOKEN_JWKS_TTL`. A token whose
    ``kid`` the cached set lacks causes one more fetch, at most once every
    :data:`UNKNOWN_KID_REFETCH_INTERVAL`; a set that still lacks the key
    refuses the token. Concurrent callers share one fetch. A failed fetch
    refuses the token, leaves the cached set as it was, and is not retried
    for :data:`UNKNOWN_KID_REFETCH_INTERVAL`.
    """

    __slots__ = (
        "_algorithms",
        "_attempt",
        "_cache",
        "_clock",
        "_fail",
        "_in_flight",
        "_label",
        "_require_kid",
        "_source",
        "_static",
    )

    def __init__(
        self,
        *,
        label: str,
        source: JwksUri | Sequence[Jwk],
        clock: Clock,
        fail: Fail,
        algorithms: Sequence[str] = DEFAULT_ID_TOKEN_ALGORITHMS,
        require_kid: bool = False,
    ) -> None:
        """Create a key set.

        ``source`` is where the keys come from: a :class:`JwksUri`, or keys
        already checked with :func:`static_keys`. ``fail`` builds the error
        every refusal raises.

        Raises:
            ValueError: For an algorithm this package cannot verify.

        """
        problem = id_token_algorithms_problem(algorithms)
        if problem is not None:
            raise ValueError(f"ID token algorithm {problem}.")
        self._label = label
        self._source = source
        self._static = None if isinstance(source, JwksUri) else list(source)
        self._clock = clock
        self._fail = fail
        self._algorithms = tuple(algorithms)
        self._require_kid = require_kid
        self._cache: tuple[list[Jwk], datetime] | None = None
        self._attempt: _Attempt | None = None
        self._in_flight: asyncio.Future[list[Jwk]] | None = None

    @property
    def fetching(self) -> asyncio.Future[list[Jwk]] | None:
        """The key set fetch in flight, if any, for an owner that waits for it on close."""
        return self._in_flight

    def _refuse(self, message: str, cause: BaseException | None = None) -> Exception:
        return self._fail(message, cause)

    def _raise(self, message: str, cause: BaseException) -> NoReturn:
        # Keep the cause ``fail`` chose rather than chaining ``cause`` over it.
        error = self._refuse(message, cause)
        raise error from error.__cause__

    async def _download(self, source: JwksUri) -> list[Jwk]:
        url = await source.resolve()
        timeout = source.timeout()
        what = f"{self._label}'s JWKS endpoint"
        limits = HttpLimits(
            timeout=timedelta(seconds=timeout), max_response_bytes=DEFAULT_MAX_KEY_SET_BYTES
        )
        request = Request(method="GET", url=url, headers=(("accept", "application/json"),))
        try:
            async with asyncio.timeout(timeout):
                response = await source.transport().send(request, limits)
        except ResponseTooLargeError:
            raise self._too_large(what) from None
        except Exception as error:  # noqa: BLE001 - every other failure means unreachable
            detail = "timed out" if isinstance(error, TimeoutError) else str(error)
            self._raise(
                f"could not reach {what} ({quote_value(detail or type(error).__name__)}).", error
            )
        if not response.ok:
            raise self._refuse(f"{what} responded with HTTP {response.status}.")
        if len(response.body) > DEFAULT_MAX_KEY_SET_BYTES:
            raise self._too_large(what)
        try:
            document = _json.loads(utf8_decode(response.body))
        except (ValueError, RecursionError) as error:
            self._raise(f"{what} returned invalid JSON.", error)
        keys = (
            cast("dict[str, object]", document).get("keys") if isinstance(document, dict) else None
        )
        if not isinstance(keys, list):
            raise self._refuse(f'{what} has no "keys" array.')
        return _published(
            cast("list[object]", keys), what, lambda message: self._refuse(message, None)
        )

    def _too_large(self, what: str) -> Exception:
        return self._refuse(
            f"{what} response exceeded {DEFAULT_MAX_KEY_SET_BYTES} bytes — refusing to parse a "
            "response this large."
        )

    async def _fetch_once(self, source: JwksUri) -> list[Jwk]:
        started = self._clock.now()
        try:
            published = await self._download(source)
        except BaseException:
            self._attempt = _Attempt(started, failed=True)
            raise
        self._cache = (published, started)
        self._attempt = _Attempt(started, failed=False)
        return published

    async def _fetch_keys(self, source: JwksUri) -> list[Jwk]:
        flight = self._in_flight
        if flight is None:
            flight = asyncio.ensure_future(self._fetch_once(source))
            self._in_flight = flight

            def settle(done: asyncio.Future[list[Jwk]]) -> None:
                if self._in_flight is done:
                    self._in_flight = None
                if not done.cancelled():
                    done.exception()

            flight.add_done_callback(settle)
        return await asyncio.shield(flight)

    def _attempted_recently(self) -> bool:
        attempt = self._attempt
        return attempt is not None and self._clock.now() - attempt.at < UNKNOWN_KID_REFETCH_INTERVAL

    async def _keys(self) -> list[Jwk]:
        if self._static is not None:
            return self._static
        assert isinstance(self._source, JwksUri)
        cache = self._cache
        if cache is not None and self._clock.now() - cache[1] < ID_TOKEN_JWKS_TTL:
            return cache[0]
        if self._attempt is not None and self._attempt.failed and self._attempted_recently():
            seconds = int(UNKNOWN_KID_REFETCH_INTERVAL.total_seconds())
            raise self._refuse(
                f"{self._label}'s JWKS endpoint failed less than {seconds}s ago; not asking "
                "again yet."
            )
        return await self._fetch_keys(self._source)

    @staticmethod
    def _candidates(keys: list[Jwk], alg: str, kid: str | None) -> list[Jwk]:
        kty, crv = _KEY_TYPES[alg]

        def fits(jwk: Jwk) -> bool:
            key_ops = jwk.get("key_ops", ABSENT)
            return (
                (kid is None or jwk.get("kid", ABSENT) == kid)
                and jwk.get("kty") == kty
                and (kty != "RSA" or _rsa_modulus_bits(jwk.get("n")) >= _MIN_RSA_BITS)
                and (crv is None or jwk.get("crv") == crv)
                and (jwk.get("alg") == alg or (kty != "AKP" and "alg" not in jwk))
                and jwk.get("use", ABSENT) in (ABSENT, "sig")
                and (
                    key_ops is ABSENT
                    or (isinstance(key_ops, list) and "verify" in cast("list[object]", key_ops))
                )
            )

        return [jwk for jwk in keys if fits(jwk)]

    @staticmethod
    def _verifies(jwk: Jwk, alg: str, signing_input: bytes, signature: bytes) -> bool:
        # Import only the public members, as Web Crypto is handed them.
        members = _KEY_MEMBERS[_KEY_TYPES[alg][0]]
        public = {"kty": jwk.get("kty"), **{name: jwk.get(name, ABSENT) for name in members}}
        public = {name: value for name, value in public.items() if value is not ABSENT}
        try:
            key = public_key_from_jwk(public, alg)
        except JwkError:
            return False
        return verify_signature(alg, key, signing_input, signature)

    def _segment(self, segment: str, name: str) -> dict[str, object]:
        malformed = f"{self._label} returned a malformed id_token {name}."
        if not segment or not is_canonical_base64url(segment):
            raise self._refuse(malformed)
        try:
            text = decode_canonical_base64url(segment).decode("utf-8")
            value: object = _json.loads(text)
        except (ValueError, RecursionError) as error:
            self._raise(malformed, error)
        if not isinstance(value, dict):
            raise self._refuse(malformed)
        return cast("dict[str, object]", value)

    async def verify(self, token: str, *, types: Sequence[str] = ID_TOKEN_TYPES) -> VerifiedIdToken:
        """Check the token's signature and return its claims and ``alg``.

        ``types`` are the lowercased ``typ`` values the header may carry.

        Raises:
            Exception: What ``fail`` builds when the token is malformed, uses
                an algorithm that is not allowed, names no published key,
                does not verify, or the keys cannot be fetched.

        """
        label = self._label
        parts = token.split(".")
        if len(parts) != 3:
            raise self._refuse(f"{label} returned a malformed id_token.")
        header_part, payload_part, signature_part = parts
        header = self._segment(header_part, "header")
        claims = self._segment(payload_part, "payload")
        if not signature_part or not is_canonical_base64url(signature_part):
            raise self._refuse(f"{label} returned an id_token with a malformed signature.")
        alg = header.get("alg", ABSENT)
        if not isinstance(alg, str) or alg not in self._algorithms:
            raise self._refuse(
                f'{label}\'s id_token is signed with "{quote_value(alg)}", which is not one of '
                f"{', '.join(self._algorithms)}."
            )
        if "crit" in header:
            raise self._refuse(f'{label}\'s id_token has a "crit" header, which is refused.')
        typ = header.get("typ", ABSENT)
        if typ is not ABSENT and not (isinstance(typ, str) and _lower(typ) in types):
            raise self._refuse(
                f"{label}'s id_token has typ \"{quote_value(typ)}\"; an ID token's typ, when "
                "present, is JWT."
            )
        kid_value = header.get("kid", ABSENT)
        if kid_value is not ABSENT and not isinstance(kid_value, str):
            raise self._refuse(f'{label}\'s id_token has a "kid" that is not a string.')
        kid = kid_value if isinstance(kid_value, str) else None
        if self._require_kid and not kid:
            raise self._refuse(
                f'{label}\'s id_token header has no "kid" — refusing to bind it to an '
                "arbitrary JWKS key."
            )
        signing_input = utf8_encode(f"{header_part}.{payload_part}")
        signature = decode_canonical_base64url(signature_part)
        candidates = self._candidates(await self._keys(), alg, kid)
        if (
            not candidates
            and kid is not None
            and isinstance(self._source, JwksUri)
            and not self._attempted_recently()
        ):
            try:
                refetched = await self._fetch_keys(self._source)
            except Exception:  # noqa: BLE001 - a failed refetch leaves the set without the key
                refetched = []
            candidates = self._candidates(refetched, alg, kid)
        if not candidates:
            named = "" if kid is None else f' with kid "{quote_value(kid)}"'
            raise self._refuse(
                f"{label}'s JWKS has no {alg} key{named} — the id_token was signed by a key "
                f"{label} does not publish."
            )
        for jwk in candidates:
            if self._verifies(jwk, alg, signing_input, signature):
                return VerifiedIdToken(claims, alg, jwk)
        raise self._refuse(f"{label}'s id_token signature did not verify against its JWKS.")


def _lower(value: str) -> str:
    # JavaScript's toLowerCase on the ASCII letters that matter here; a
    # non-ASCII typ never matches the allowed values either way.
    return value.lower() if value.isascii() else value

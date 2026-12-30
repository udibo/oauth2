"""DPoP (RFC 9449) on the server: proofs, nonces, and where spent proofs are remembered."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import (
    decode_canonical_base64url,
    encode_base64url,
    is_canonical_compact_jws,
)
from udibo.oauth2._crypto.jose import (
    JwkError,
    jwk_thumbprint,
    public_key_from_jwk,
    verify_signature,
)
from udibo.oauth2._url import parse_url
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_milliseconds
from udibo.oauth2.errors import InvalidDpopProofError, UseDpopNonceError
from udibo.oauth2.http import HeadersInput, normalize_headers
from udibo.oauth2.server._claims import is_number, resolve
from udibo.oauth2.text import utf8_decode, utf8_encode

__all__ = [
    "DPOP_SIGNING_ALGORITHMS",
    "DpopNonceOptions",
    "DpopOptions",
    "DpopProof",
    "DpopProofTarget",
    "DpopReplayStore",
    "MemoryDpopReplayStore",
    "verify_dpop_proof",
]

DPOP_SIGNING_ALGORITHMS: Final = ("ES256",)
"""The proof algorithms a DPoP proof may use (``dpop_signing_alg_values_supported``)."""

_PRUNE_INTERVAL: Final = timedelta(seconds=1)

_MAX_WINDOW: Final = timedelta(days=1)
_MAX_PROOF_BYTES: Final = 8 * 1024
_MAX_JTI_LENGTH: Final = 256
_REPLAY_RECORD_SLACK: Final = 60
_PRIVATE_JWK_MEMBERS: Final = ("d", "p", "q", "dp", "dq", "qi", "k")
_COMPACT_JWS: Final = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


class DpopReplayStore(Protocol):
    """Where each DPoP proof's ``jti`` is spent, so a proof is accepted once.

    ``spend`` must insert-if-absent atomically: of concurrent calls for one
    key, exactly one answers ``True``. A shared store is needed behind a load
    balancer, or a proof replayed to another instance is accepted there.
    """

    async def spend(self, key: str, expires_at: datetime, /) -> bool:
        """Record ``key`` as spent until ``expires_at``; ``False`` when it already was."""
        ...


class MemoryDpopReplayStore:
    """Spent proofs in memory, for one process.

    Each instance keeps its own record, so a multi-instance deployment needs a
    shared :class:`DpopReplayStore`.

    The record grows with the rate of accepted proofs over their lifetime.
    ``max_entries`` caps it: when that many unexpired keys are held, ``spend``
    answers ``False`` for every new key until some expire, so a full store
    refuses all DPoP proofs, valid ones included, and reports them as reused.
    It never forgets a key early to make room. Without ``max_entries`` the
    record is unbounded, as in the other languages.
    """

    __slots__ = ("_clock", "_max_entries", "_next_prune", "_spent")

    def __init__(self, *, clock: Clock = SYSTEM_CLOCK, max_entries: int | None = None) -> None:
        """Create an empty store.

        Args:
            clock: Decides when spent keys expire.
            max_entries: How many unexpired keys the store holds before it
                refuses every new proof; unbounded when omitted.

        Raises:
            ValueError: When ``max_entries`` is not a positive integer.

        """
        if max_entries is not None and (type(max_entries) is not int or max_entries < 1):
            raise ValueError(f"max_entries must be a positive integer, got {max_entries!r}")
        self._clock = clock
        self._max_entries = max_entries
        self._spent: dict[str, datetime] = {}
        self._next_prune: datetime | None = None

    async def spend(self, key: str, expires_at: datetime, /) -> bool:
        """Record ``key`` as spent until ``expires_at``.

        Returns:
            ``False`` when ``key`` already was spent, or when the store is full.

        """
        now = self._clock.now()
        pruned = self._next_prune is None or now >= self._next_prune
        if pruned:
            self._next_prune = now + _PRUNE_INTERVAL
            self._prune(now)
        until = self._spent.get(key)
        if until is not None and until > now:
            return False
        if (
            until is None
            and self._max_entries is not None
            and len(self._spent) >= self._max_entries
        ):
            # A full store prunes at most once per interval, so a flood that
            # keeps it full cannot make every refusal walk the whole record.
            if pruned:
                return False
            self._next_prune = now + _PRUNE_INTERVAL
            self._prune(now)
            if len(self._spent) >= self._max_entries:
                return False
        self._spent[key] = expires_at
        return True

    def _prune(self, now: datetime, /) -> None:
        for spent, spent_until in list(self._spent.items()):
            if spent_until <= now:
                del self._spent[spent]


@dataclass(frozen=True, slots=True, kw_only=True)
class DpopNonceOptions:
    """Server-issued DPoP nonces (RFC 9449 section 8).

    Each hook may be a plain function or a coroutine function.

    Attributes:
        issue: Returns a fresh nonce, sent in the ``DPoP-Nonce`` header.
        check: Whether a nonce from a proof is current.
        required: Whether a request for ``client`` (``None`` at the resource
            server) must carry a nonce; every request does when omitted.

    """

    issue: Callable[[], str | Awaitable[str]]
    check: Callable[[str], bool | Awaitable[bool]]
    required: Callable[[object | None], bool | Awaitable[bool]] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class DpopOptions:
    """How DPoP proofs are checked.

    Attributes:
        replay_store: Where each proof is spent; shared across instances
            behind a load balancer.
        max_age: How old a proof's ``iat`` may be.
        max_future: How far ahead of the clock a proof's ``iat`` may be.
        nonce: Server nonces; none are asked for when omitted.
        clock: The clock ``iat`` is judged on; a server passes its own clock
            when this is ``None``, and :func:`verify_dpop_proof` uses the
            system clock.

    """

    replay_store: DpopReplayStore
    max_age: timedelta = timedelta(seconds=60)
    max_future: timedelta = timedelta(seconds=5)
    nonce: DpopNonceOptions | None = None
    clock: Clock | None = None

    def __post_init__(self) -> None:
        """Check the window.

        Raises:
            ValueError: When ``max_age`` or ``max_future`` is negative or
                longer than a day.

        """
        for window in (self.max_age, self.max_future):
            if not timedelta(0) <= window <= _MAX_WINDOW:
                raise ValueError("max_age and max_future must be between zero and one day")


@dataclass(frozen=True, slots=True, kw_only=True)
class DpopProofTarget:
    """The request a proof must be for.

    Attributes:
        method: The HTTP method, compared exactly with ``htm``.
        url: The request URL; ``htu`` must name the same origin and path.
        access_token: The presented access token, whose hash ``ath`` must carry.
        nonce_required: Whether a current server nonce is required.

    """

    method: str
    url: str
    access_token: str | None = field(default=None, repr=False)
    nonce_required: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class DpopProof:
    """A verified proof's key.

    Attributes:
        jkt: The RFC 7638 thumbprint of the proof key.
        jwk: The public key, as its ``kty``, ``crv``, ``x`` and ``y`` members.

    """

    jkt: str
    jwk: Mapping[str, str]


async def requires_nonce(options: DpopOptions, client: object | None) -> bool:
    """Whether a request for ``client`` (``None`` at the resource server) must carry a nonce."""
    if options.nonce is None:
        return False
    if options.nonce.required is None:
        return True
    return await resolve(options.nonce.required(client)) is not False


async def verify_dpop_proof(
    headers: HeadersInput, target: DpopProofTarget, options: DpopOptions
) -> DpopProof | None:
    """Verify the request's ``DPoP`` header, returning ``None`` when it carries none.

    The proof must be one compact ES256 JWS of ``typ`` ``dpop+jwt`` with a
    public P-256 ``jwk``, signed by that key, for ``target``'s method and
    URL, with an ``iat`` inside the window, the access token's hash when one
    is presented, and a current nonce when one is required. It is spent in
    the replay store last, so a proof that fails another check stays unspent.

    Raises:
        InvalidDpopProofError: When the proof fails any check or was used before.
        UseDpopNonceError: When a nonce is required and the proof has no
            current one; it carries a fresh ``DPoP-Nonce`` header.

    """
    values = [value for name, value in normalize_headers(headers) if name == "dpop"]
    if not values:
        return None
    value = ", ".join(values)
    if (
        len(value) > _MAX_PROOF_BYTES
        or _COMPACT_JWS.fullmatch(value) is None
        or not is_canonical_compact_jws(value)
    ):
        raise InvalidDpopProofError("DPoP proof must be a single compact JWS")
    header_part, payload_part, signature_part = value.split(".")
    header = _decode_json(header_part)
    payload = _decode_json(payload_part)
    if header.get("typ") != "dpop+jwt":
        raise InvalidDpopProofError("DPoP proof typ must be dpop+jwt")
    if header.get("alg") != "ES256":
        raise InvalidDpopProofError("DPoP proof alg must be ES256")
    jwk = _public_p256_jwk(header.get("jwk"))
    _assert_signed(jwk, f"{header_part}.{payload_part}", signature_part)
    _assert_claims(payload, target, options)
    if target.access_token is not None:
        ath = encode_base64url(hashlib.sha256(utf8_encode(target.access_token)).digest())
        if payload.get("ath") != ath:
            raise InvalidDpopProofError("DPoP proof ath does not match")
    if target.nonce_required and options.nonce is not None:
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or await resolve(options.nonce.check(nonce)) is not True:
            fresh = cast("str", await resolve(options.nonce.issue()))
            raise UseDpopNonceError(
                "DPoP proof needs the server nonce", headers={"dpop-nonce": fresh}
            )
    jkt = jwk_thumbprint(jwk)
    expires_at = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(
        seconds=cast("float", payload["iat"])
        + options.max_age.total_seconds()
        + _REPLAY_RECORD_SLACK
    )
    if not await options.replay_store.spend(f"{jkt}:{payload['jti']}", expires_at):
        raise InvalidDpopProofError("DPoP proof was already used")
    return DpopProof(jkt=jkt, jwk=jwk)


def _normalized_uri(value: str) -> str | None:
    url = parse_url(value)
    if url is None or url.protocol not in ("https:", "http:"):
        return None
    return f"{url.origin}{url.pathname}"


def _same_dpop_uri(a: str, b: str) -> bool:
    left = _normalized_uri(a)
    return left is not None and left == _normalized_uri(b)


def _decode_json(segment: str) -> dict[str, object]:
    try:
        value = _json.loads(utf8_decode(decode_canonical_base64url(segment)))
    except ValueError:
        value = None
    if isinstance(value, dict):
        return cast("dict[str, object]", value)
    raise InvalidDpopProofError("DPoP proof is not a JSON JWS")


def _public_p256_jwk(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        raise InvalidDpopProofError("DPoP proof jwk is missing")
    jwk = cast("dict[str, object]", value)
    if any(member in jwk for member in _PRIVATE_JWK_MEMBERS):
        raise InvalidDpopProofError("DPoP proof jwk must be a public key")
    x, y = jwk.get("x"), jwk.get("y")
    if (
        jwk.get("kty") != "EC"
        or jwk.get("crv") != "P-256"
        or not isinstance(x, str)
        or not isinstance(y, str)
    ):
        raise InvalidDpopProofError("DPoP proof jwk must be a P-256 EC key")
    return {"kty": "EC", "crv": "P-256", "x": x, "y": y}


def _assert_signed(jwk: dict[str, str], signing_input: str, signature_part: str) -> None:
    try:
        key = public_key_from_jwk(jwk, "ES256")
        valid = verify_signature(
            "ES256",
            key,
            signing_input.encode("ascii"),
            decode_canonical_base64url(signature_part),
        )
    except (JwkError, ValueError):
        valid = False
    if not valid:
        raise InvalidDpopProofError("DPoP proof signature is invalid")


def _assert_claims(
    payload: Mapping[str, object], target: DpopProofTarget, options: DpopOptions
) -> None:
    jti, htm, htu, iat = (payload.get(name) for name in ("jti", "htm", "htu", "iat"))
    # Count UTF-16 code units, as the reference's string length does.
    if (
        not isinstance(jti, str)
        or not jti
        or len(jti.encode("utf-16-le", "surrogatepass")) // 2 > _MAX_JTI_LENGTH
    ):
        raise InvalidDpopProofError("DPoP proof jti is invalid")
    if htm != target.method or not isinstance(htm, str):
        raise InvalidDpopProofError("DPoP proof htm does not match")
    if not isinstance(htu, str) or not _same_dpop_uri(htu, target.url):
        raise InvalidDpopProofError("DPoP proof htu does not match")
    if not is_number(iat):
        raise InvalidDpopProofError("DPoP proof iat is invalid")
    now = epoch_milliseconds((options.clock or SYSTEM_CLOCK).now()) / 1000
    issued = float(cast("float", iat))
    if (
        issued < now - options.max_age.total_seconds()
        or issued > now + options.max_future.total_seconds()
    ):
        raise InvalidDpopProofError("DPoP proof iat is outside the window")

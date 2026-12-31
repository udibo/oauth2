"""Verifying RFC 9068 JWT access tokens against an issuer's published keys."""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Final, Generic, NotRequired, Required, TypedDict, cast

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_canonical_base64url, is_canonical_compact_jws
from udibo.oauth2._crypto.jose import (
    VERIFY_ALGORITHMS,
    JwkError,
    PublicKey,
    public_key_from_jwk,
    verify_signature,
)
from udibo.oauth2._duration import check_timeout
from udibo.oauth2._url import parse_url
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_milliseconds, is_jwt_expired
from udibo.oauth2.defaults import (
    DEFAULT_JWKS_TOKEN_READER_CLOCK_SKEW,
    DEFAULT_MAX_KEY_SET_BYTES,
)
from udibo.oauth2.errors import ServerError, TemporarilyUnavailableError
from udibo.oauth2.http import Request
from udibo.oauth2.models import ActorClaim, ClientT, Token, TokenConfirmation, UserT
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.scope import Scope, ScopeSyntaxError
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.server._claims import (
    MALFORMED,
    actor_from_claims,
    check_clock_skew,
    confirmation_from_claims,
    expiry_of,
    is_number,
    resolve,
)
from udibo.oauth2.server._fetch import (
    ClosingReader,
    OwnedTransport,
    check_max_bytes,
    fetch_json,
)
from udibo.oauth2.text import utf8_decode

if TYPE_CHECKING:
    from udibo.oauth2.transport import HttpTransport

__all__ = [
    "DEFAULT_JWKS_CACHE_MAX_AGE",
    "DEFAULT_JWKS_FETCH_TIMEOUT",
    "DEFAULT_JWKS_MAX_STALE",
    "DEFAULT_JWKS_MIN_FETCH_INTERVAL",
    "JwksTokenReader",
    "JwtAccessTokenClaims",
    "normalize_type",
]


DEFAULT_JWKS_CACHE_MAX_AGE: Final = timedelta(minutes=10)
"""How long :class:`JwksTokenReader` serves a fetched key set before refreshing it."""

DEFAULT_JWKS_MAX_STALE: Final = timedelta(hours=24)
"""How long after the last successful fetch cached keys keep serving while refreshes fail."""

DEFAULT_JWKS_MIN_FETCH_INTERVAL: Final = timedelta(seconds=30)
"""The least time between two key set fetches, however many unknown keys arrive."""

DEFAULT_JWKS_FETCH_TIMEOUT: Final = timedelta(seconds=5)
"""The deadline for one discovery or key set request, body included."""

_MEDIA_TYPE_PREFIX: Final = "application/"
_ID_TOKEN_ONLY_CLAIMS: Final = ("nonce", "at_hash", "c_hash", "s_hash")
_VERIFIABLE_KEY_TYPES: Final = frozenset({"EC", "RSA", "AKP"})


class JwtAccessTokenClaims(TypedDict, total=False):
    """The claims of an RFC 9068 JWT access token the reader has verified.

    The reader has checked ``iss``, ``sub``, ``aud``, ``exp`` and ``iat``,
    and the client and token id claims it was configured with. Other claims
    are passed through as the token carried them; read them by key.
    """

    iss: Required[str]
    """Issuer that signed the token. Verified against the configured issuer."""
    sub: Required[str]
    """Subject — the end user, or the client itself for client-credentials tokens. Required."""
    aud: Required[str | list[str]]
    """Audience(s) the token is intended for. Verified against the configured audience."""
    exp: Required[float]
    """Expiration time, seconds since the epoch."""
    iat: Required[float]
    """Issued-at time, seconds since the epoch. Required."""
    nbf: NotRequired[float]
    """Not-before time, seconds since the epoch."""
    jti: NotRequired[str]
    """Unique token identifier. Required unless the ``token_id_claim`` argument of
    ``JwksTokenReader`` names another claim.
    """
    client_id: NotRequired[str]
    """Client the token was issued to. Required unless the ``client_id_claim`` argument of
    ``JwksTokenReader`` names another claim.
    """
    scope: NotRequired[str]
    """Space-delimited granted scopes."""
    scp: NotRequired[str | list[str]]
    """Granted scopes as an array or string — the variant some issuers emit instead of ``scope``."""


def normalize_type(value: str) -> str:
    """Lowercase a JWT ``typ`` and drop an ``application/`` prefix (RFC 7515 section 4.1.9)."""
    lowered = value.lower()
    return lowered.removeprefix(_MEDIA_TYPE_PREFIX)


@dataclass(slots=True, eq=False)
class _Entry:
    jwk: Mapping[str, object]
    kid: str | None
    alg: str | None
    imported: dict[str, PublicKey | None] = field(default_factory=lambda: {})


@dataclass(frozen=True, slots=True)
class _Jws:
    header: Mapping[str, object]
    payload: dict[str, object]
    signing_input: bytes
    signature: bytes


def _parse_jws(jwt: str) -> _Jws | None:
    if not is_canonical_compact_jws(jwt):
        return None
    header_part, payload_part, signature_part = jwt.split(".")
    try:
        header = _json.loads(utf8_decode(decode_canonical_base64url(header_part)))
        payload = _json.loads(utf8_decode(decode_canonical_base64url(payload_part)))
        signature = decode_canonical_base64url(signature_part)
    except ValueError:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return _Jws(
        cast("dict[str, object]", header),
        cast("dict[str, object]", payload),
        f"{header_part}.{payload_part}".encode("ascii"),
        signature,
    )


def _verify_jwk_of(jwk: Mapping[str, object]) -> dict[str, object]:
    # Only the key material: use, key_ops and alg were judged when the key set loaded.
    if jwk.get("kty") == "EC":
        return {"kty": "EC", "crv": jwk.get("crv"), "x": jwk.get("x"), "y": jwk.get("y")}
    if jwk.get("kty") == "AKP":
        return {"kty": "AKP", "alg": jwk.get("alg"), "pub": jwk.get("pub")}
    return {"kty": jwk.get("kty"), "n": jwk.get("n"), "e": jwk.get("e")}


def _usable_for_verification(jwk: Mapping[str, object]) -> bool:
    kty = jwk.get("kty")
    if not isinstance(kty, str) or kty not in _VERIFIABLE_KEY_TYPES:
        return False
    alg = jwk.get("alg", ABSENT)
    if kty == "AKP" and alg is ABSENT:
        return False
    use = jwk.get("use", ABSENT)
    if use is not ABSENT and use != "sig":
        return False
    key_ops = jwk.get("key_ops", ABSENT)
    if key_ops is not ABSENT and (
        not isinstance(key_ops, list) or "verify" not in cast("list[object]", key_ops)
    ):
        return False
    return alg is ABSENT or (isinstance(alg, str) and alg in VERIFY_ALGORITHMS)


def _metadata_urls_for(issuer: str) -> tuple[str, ...]:
    url = parse_url(issuer)
    if url is None:
        raise ValueError("issuer must be an absolute URL")
    path = url.pathname.removesuffix("/")
    urls = (
        f"{url.origin}/.well-known/oauth-authorization-server{path}",
        f"{url.origin}/.well-known/openid-configuration{path}",
        f"{url.origin}{path}/.well-known/openid-configuration",
    )
    return tuple(dict.fromkeys(urls))


def _scope_text_of(claims: Mapping[str, object]) -> str | None:
    scope, scp = claims.get("scope"), claims.get("scp")
    if isinstance(scope, str):
        return scope
    if isinstance(scp, list):
        items = cast("list[object]", scp)
        if not all(isinstance(item, str) for item in items):
            raise ScopeSyntaxError
        return " ".join(cast("list[str]", items))
    if isinstance(scp, str):
        return scp
    return None


class JwksTokenReader(ClosingReader, Generic[ClientT, UserT]):
    """A :class:`~udibo.oauth2.server.TokenReader` for RFC 9068 JWT access tokens.

    It verifies the signature against the issuer's JWKS, then the ``typ``,
    ``iss``, ``aud``, ``exp``, ``nbf`` and ``iat`` claims and the presence of
    ``sub``, the client id and the token id. ID tokens and tokens carrying
    ID-token-only claims are refused. The algorithm comes from the
    configured allow-list, never from the token alone.

    The key set is fetched when first needed and cached. A token naming an
    unknown ``kid`` triggers one refetch, at most once per
    ``min_fetch_interval``; concurrent callers share one fetch. A stale key
    set is refreshed within the request that finds it stale (the package
    starts no background tasks), and other requests go on with the cached
    keys meanwhile; if that refresh fails, the cached keys keep
    serving until ``max_stale`` has passed since the last successful fetch.
    A shared fetch runs to completion within ``fetch_timeout`` even
    when every caller waiting for it is cancelled.

    Close the reader with :meth:`aclose` (or ``async with``) when it created
    its own HTTP transport.
    """

    __slots__ = (
        "_algorithms",
        "_audience",
        "_cache_max_age",
        "_client_id_claim",
        "_clock",
        "_clock_skew",
        "_entries",
        "_fetch_timeout",
        "_fetched_at",
        "_get_client",
        "_get_user",
        "_in_flight",
        "_issuer",
        "_jwks_uri",
        "_last_attempt_at",
        "_max_response_bytes",
        "_max_stale",
        "_metadata_urls",
        "_min_fetch_interval",
        "_token_id_claim",
        "_transport",
        "_types",
    )

    def __init__(
        self,
        *,
        issuer: str,
        audience: str | Sequence[str],
        get_client: Callable[[JwtAccessTokenClaims], ClientT | Awaitable[ClientT]],
        get_user: Callable[[JwtAccessTokenClaims], UserT | None | Awaitable[UserT | None]]
        | None = None,
        jwks_uri: str | None = None,
        algorithms: Sequence[str] | None = None,
        types: Sequence[str] = ("at+jwt",),
        client_id_claim: str = "client_id",
        token_id_claim: str = "jti",  # noqa: S107 - a claim name
        clock_skew: timedelta = DEFAULT_JWKS_TOKEN_READER_CLOCK_SKEW,
        clock: Clock = SYSTEM_CLOCK,
        cache_max_age: timedelta = DEFAULT_JWKS_CACHE_MAX_AGE,
        max_stale: timedelta = DEFAULT_JWKS_MAX_STALE,
        min_fetch_interval: timedelta = DEFAULT_JWKS_MIN_FETCH_INTERVAL,
        fetch_timeout: timedelta = DEFAULT_JWKS_FETCH_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_KEY_SET_BYTES,
        transport: HttpTransport | None = None,
    ) -> None:
        """Create a reader.

        Args:
            issuer: The exact ``iss`` the tokens must carry; also where the
                key set is discovered when ``jwks_uri`` is not given.
            audience: The ``aud`` value, or values, a token must name one of.
            get_client: Maps verified claims to the application's client.
            get_user: Maps verified claims to the user, or ``None`` for a
                machine token. Without it every token has no user.
            jwks_uri: The key set URL; discovered from ``issuer`` when omitted.
            algorithms: The allow-list; every algorithm the package verifies
                when omitted.
            types: The accepted ``typ`` values (``application/`` optional,
                case-insensitive); empty skips the check.
            client_id_claim: The claim holding the client id.
            token_id_claim: The claim holding the token id.
            clock_skew: Leeway for ``exp`` and ``nbf``.
            clock: The clock tokens and the cache are judged on.
            cache_max_age: How long a key set is served before a refresh.
            max_stale: How long after the last successful fetch the cached
                keys keep serving while refreshes fail. Past it they are
                dropped and reads raise
                :class:`~udibo.oauth2.errors.TemporarilyUnavailableError`
                until a fetch succeeds (or
                :class:`~udibo.oauth2.errors.ServerError` when the key set
                answers with an error status or a malformed body), so a key
                the issuer has withdrawn stops verifying even when the key
                set is unreachable. It must be at least
                ``min_fetch_interval``. ``timedelta.max`` keeps serving them
                for as long as refreshes fail.
            min_fetch_interval: The least time between two fetches.
            fetch_timeout: The deadline of one request, body included.
            max_response_bytes: The largest discovery document or key set read.
            transport: Sends the requests; a default
                :class:`~udibo.oauth2.transport.AiohttpTransport` this reader
                owns when omitted.

        Raises:
            ValueError: For an issuer that is not an absolute URL, an empty
                audience, an algorithm the package cannot verify, or a
                duration or size out of range.

        """
        self._issuer = issuer
        self._metadata_urls = _metadata_urls_for(issuer)
        self._audience = (audience,) if isinstance(audience, str) else tuple(audience)
        if not self._audience:
            raise ValueError("audience must name at least one value")
        self._algorithms = tuple(VERIFY_ALGORITHMS) if algorithms is None else tuple(algorithms)
        for algorithm in self._algorithms:
            if algorithm not in VERIFY_ALGORITHMS:
                raise ValueError(f"unsupported algorithm: {algorithm}")
        if isinstance(types, str):
            raise TypeError("types must be a sequence of typ values, not one string")
        self._types = tuple(normalize_type(value) for value in types)
        self._client_id_claim = client_id_claim
        self._token_id_claim = token_id_claim
        self._clock_skew = check_clock_skew(clock_skew)
        self._clock = clock
        self._cache_max_age = cache_max_age
        if cache_max_age < timedelta(0):
            raise ValueError("cache_max_age must not be negative")
        self._max_stale = max_stale
        if max_stale < timedelta(0):
            raise ValueError("max_stale must not be negative")
        self._min_fetch_interval = min_fetch_interval
        if min_fetch_interval < timedelta(0):
            raise ValueError("min_fetch_interval must not be negative")
        if max_stale < min_fetch_interval:
            raise ValueError("max_stale must be at least min_fetch_interval")
        self._fetch_timeout = check_timeout(fetch_timeout, "fetch_timeout")
        self._max_response_bytes = check_max_bytes(max_response_bytes, "max_response_bytes")
        self._get_client = get_client
        self._get_user = get_user
        self._transport = OwnedTransport(transport)
        self._jwks_uri = jwks_uri
        self._entries: list[_Entry] = []
        self._fetched_at: datetime | None = None
        self._last_attempt_at: datetime | None = None
        self._in_flight: asyncio.Future[None] | None = None

    async def get_token(self, access_token: str, /) -> Token[ClientT, UserT] | None:  # noqa: PLR0911
        """Verify ``access_token`` and return its token, or ``None`` when it is not valid here.

        Raises:
            TemporarilyUnavailableError: When the key set cannot be fetched
                and none is cached.
            ServerError: When discovery or the key set is misconfigured.

        """
        if is_secret_placeholder(access_token):
            return None
        parsed = _parse_jws(access_token)
        if parsed is None:
            return None
        header = parsed.header
        alg, kid = header.get("alg"), header.get("kid")
        if "crit" in header:
            return None
        if not isinstance(alg, str) or alg not in self._algorithms:
            return None
        if not self._accepts_type(header.get("typ", ABSENT)):
            return None
        if not await self._verified(parsed, alg, kid if isinstance(kid, str) else None):
            return None
        return await self._token(access_token, parsed.payload)

    async def _token(
        self, access_token: str, claims: dict[str, object]
    ) -> Token[ClientT, UserT] | None:
        if not self._valid_claims(claims):
            return None
        actor = actor_from_claims(claims)
        confirmation = confirmation_from_claims(claims)
        if actor is MALFORMED or confirmation is MALFORMED:
            return None
        expires_at = expiry_of(cast("float", claims["exp"]))
        if expires_at is None:
            return None
        try:
            scope_text = _scope_text_of(claims)
            scope = None if scope_text is None else Scope(scope_text)
        except ScopeSyntaxError:
            return None
        typed = cast("JwtAccessTokenClaims", claims)
        client = cast("ClientT", await resolve(self._get_client(typed)))
        user = (
            None
            if self._get_user is None
            else cast("UserT | None", await resolve(self._get_user(typed)))
        )
        return Token(
            access_token=Secret(access_token),
            access_token_expires_at=expires_at,
            client=client,
            user=user,
            scope=scope,
            claims=claims,
            actor=None if actor is None else cast("ActorClaim", actor),
            confirmation=None if confirmation is None else cast("TokenConfirmation", confirmation),
        )

    def _accepts_type(self, typ: object) -> bool:
        if not self._types:
            return True
        return isinstance(typ, str) and normalize_type(typ) in self._types

    def _valid_claims(self, claims: Mapping[str, object]) -> bool:  # noqa: PLR0911 - one return per refusal
        if claims.get("iss") != self._issuer or not isinstance(claims.get("iss"), str):
            return False
        for claim in (self._client_id_claim, self._token_id_claim, "sub"):
            value = claims.get(claim)
            if not isinstance(value, str) or not value:
                return False
        if not is_number(claims.get("iat")):
            return False
        if any(claim in claims for claim in _ID_TOKEN_ONLY_CLAIMS):
            return False
        aud = claims.get("aud")
        audience: list[object] = (
            cast("list[object]", aud)
            if isinstance(aud, list)
            else [aud]
            if isinstance(aud, str)
            else []
        )
        if not any(isinstance(value, str) and value in self._audience for value in audience):
            return False
        now = self._clock.now()
        if is_jwt_expired(claims.get("exp", ABSENT), now, skew_seconds=self._clock_skew):
            return False
        if "nbf" in claims:
            nbf = claims["nbf"]
            if not is_number(nbf):
                return False
            if float(cast("float", nbf)) - self._clock_skew > epoch_milliseconds(now) // 1000:
                return False
        return True

    def _import(self, entry: _Entry, alg: str) -> PublicKey | None:
        if alg not in entry.imported:
            try:
                entry.imported[alg] = public_key_from_jwk(_verify_jwk_of(entry.jwk), alg)
            except JwkError:
                entry.imported[alg] = None
        return entry.imported[alg]

    def _verify_signature(self, candidates: list[_Entry], alg: str, parsed: _Jws) -> bool:
        for entry in candidates:
            key = self._import(entry, alg)
            if key is not None and verify_signature(
                alg, key, parsed.signing_input, parsed.signature
            ):
                return True
        return False

    def _match(self, kid: str | None, alg: str) -> list[_Entry]:
        spec = VERIFY_ALGORITHMS[alg]
        return [
            entry
            for entry in self._entries
            if (kid is None or entry.kid == kid)
            and (entry.alg is None or entry.alg == alg)
            and entry.jwk.get("kty") == spec.kty
            and (spec.crv is None or entry.jwk.get("crv") == spec.crv)
        ]

    async def _verified(self, parsed: _Jws, alg: str, kid: str | None) -> bool:
        await self._ensure_keys()
        candidates = self._match(kid, alg)
        if self._verify_signature(candidates, alg, parsed):
            return True
        if kid is not None and candidates:
            return False
        await self._refresh_quietly()
        return self._verify_signature(self._match(kid, alg), alg, parsed)

    async def _ensure_keys(self) -> None:
        self._drop_expired_keys()
        if not self._entries:
            await self._refresh()
            return
        if (
            self._in_flight is None
            and self._fetched_at is not None
            and self._clock.now() - self._fetched_at > self._cache_max_age
        ):
            await self._refresh_quietly()
            self._drop_expired_keys()
            if not self._entries:
                raise TemporarilyUnavailableError("jwks is unavailable")

    def _drop_expired_keys(self) -> None:
        if self._fetched_at is not None and (
            self._clock.now() - self._fetched_at > self._max_stale
        ):
            self._entries = []

    async def _refresh_quietly(self) -> None:
        with contextlib.suppress(ServerError, TemporarilyUnavailableError):
            await self._refresh()

    async def _refresh(self) -> None:
        flight = self._in_flight
        if flight is None:
            if self._last_attempt_at is not None and (
                self._clock.now() - self._last_attempt_at < self._min_fetch_interval
            ):
                if not self._entries:
                    raise TemporarilyUnavailableError("jwks is unavailable")
                return
            flight = self._start()
        # The load is shared and is never cancelled by a waiter leaving (rule
        # 18): fetch_timeout bounds it, so a client that disconnects cannot
        # cancel it and so lock the reader out for min_fetch_interval.
        await asyncio.shield(flight)

    def _start(self) -> asyncio.Future[None]:
        flight = asyncio.ensure_future(self._load())
        self._in_flight = flight

        def settle(task: asyncio.Future[None]) -> None:
            if self._in_flight is flight:
                self._in_flight = None
            self._last_attempt_at = self._clock.now()
            if not task.cancelled():
                task.exception()  # retrieved: a load nobody awaits any more must not log

        flight.add_done_callback(settle)
        return flight

    async def _load(self) -> None:
        jwks_uri = self._jwks_uri if self._jwks_uri is not None else await self._discover_jwks_uri()
        body = await self._fetch_json(jwks_uri, "jwks")
        keys = cast("Mapping[str, object]", body).get("keys") if isinstance(body, dict) else None
        if not isinstance(keys, list):
            raise ServerError("jwks response has no `keys` array")
        entries: list[_Entry] = []
        for jwk in cast("list[object]", keys):
            if not isinstance(jwk, dict):
                continue
            published = cast("dict[str, object]", jwk)
            if not _usable_for_verification(published):
                continue
            kid, alg = published.get("kid"), published.get("alg")
            entries.append(
                _Entry(
                    published,
                    kid if isinstance(kid, str) else None,
                    alg if isinstance(alg, str) else None,
                )
            )
        self._entries = entries
        self._fetched_at = self._clock.now()

    async def _discover_jwks_uri(self) -> str:
        transient: Exception | None = None
        document: Exception | None = None
        last: Exception | None = None
        for url in self._metadata_urls:
            fetched = False
            try:
                metadata = await self._fetch_json(url, "discovery")
                fetched = True
                jwks_uri = self._jwks_uri_of(metadata)
            except (ServerError, TemporarilyUnavailableError) as error:
                if isinstance(error, TemporarilyUnavailableError) and transient is None:
                    transient = error
                if fetched and document is None:
                    document = error
                last = error
                continue
            self._jwks_uri = jwks_uri
            return jwks_uri
        raise transient or document or last or ServerError("discovery failed")

    def _jwks_uri_of(self, metadata: object) -> str:
        if (
            not isinstance(metadata, dict)
            or cast("dict[str, object]", metadata).get("issuer") != self._issuer
        ):
            raise ServerError("discovery metadata does not name the configured issuer")
        jwks_uri = cast("dict[str, object]", metadata).get("jwks_uri")
        if not isinstance(jwks_uri, str):
            raise ServerError("discovery metadata has no `jwks_uri`")
        if not self._accepts_jwks_uri(jwks_uri):
            raise ServerError("discovery metadata names a `jwks_uri` that is not https")
        return jwks_uri

    def _accepts_jwks_uri(self, jwks_uri: str) -> bool:
        url = parse_url(jwks_uri)
        if url is None:
            return False
        issuer = parse_url(self._issuer)
        return url.protocol == "https:" or (
            url.protocol == "http:" and issuer is not None and issuer.protocol == "http:"
        )

    async def _fetch_json(self, url: str, label: str) -> object:
        return await fetch_json(
            self._transport.get(),
            Request(method="GET", url=url, headers=(("accept", "application/json"),)),
            label=label,
            timeout=self._fetch_timeout,
            max_response_bytes=self._max_response_bytes,
        )

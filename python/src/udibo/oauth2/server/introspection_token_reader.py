"""Resolving access tokens through RFC 7662 token introspection."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Final, Generic, cast
from urllib.parse import urlencode

from udibo.oauth2._duration import check_timeout
from udibo.oauth2.basic_auth import encode_basic_auth
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock
from udibo.oauth2.defaults import DEFAULT_MAX_RESPONSE_BYTES
from udibo.oauth2.errors import ServerError
from udibo.oauth2.http import Request
from udibo.oauth2.models import (
    ActorClaim,
    ClientT,
    IntrospectionResponse,
    Token,
    TokenConfirmation,
    UserT,
)
from udibo.oauth2.scope import Scope, ScopeSyntaxError
from udibo.oauth2.secret import Secret, is_secret_placeholder
from udibo.oauth2.server._claims import (
    MALFORMED,
    actor_from_claims,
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
from udibo.oauth2.text import utf8_encode

if TYPE_CHECKING:
    from udibo.oauth2.transport import HttpTransport

__all__ = [
    "DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES",
    "DEFAULT_INTROSPECTION_TIMEOUT",
    "MAX_INTROSPECTION_CACHE_TTL",
    "IntrospectionTokenReader",
]


DEFAULT_INTROSPECTION_TIMEOUT: Final = timedelta(seconds=5)
"""The deadline for one introspection request, body included."""

MAX_INTROSPECTION_CACHE_TTL: Final = timedelta(minutes=5)
"""The longest an active introspection answer may be reused."""

DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES: Final = 10_000
"""How many active answers a caching reader keeps."""

_ACCESS_TOKEN_TYPES: Final = frozenset({"bearer", "dpop"})


@dataclass(frozen=True, slots=True)
class _CachedAnswer:
    text: str
    started: float
    wall: datetime
    expires_at: datetime | None


class _AnswerCache:
    __slots__ = ("_clock", "_entries", "_lock", "_max_entries", "_ttl")

    def __init__(self, ttl: timedelta, max_entries: int, clock: Clock) -> None:
        self._ttl = ttl
        self._max_entries = max_entries
        self._clock = clock
        self._entries: dict[bytes, _CachedAnswer] = {}
        self._lock = threading.Lock()

    def _live(self, entry: _CachedAnswer, started: float, wall: datetime) -> bool:
        return (
            started - entry.started < self._ttl.total_seconds()
            and wall - entry.wall < self._ttl
            and (entry.expires_at is None or entry.expires_at > wall)
        )

    async def answer(
        self, access_token: str, introspect: Callable[[str], Awaitable[object]]
    ) -> object:
        key = hashlib.sha256(utf8_encode(access_token)).digest()
        started, wall = time.monotonic(), self._clock.now()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and not self._live(entry, started, wall):
                del self._entries[key]
                entry = None
        if entry is not None:
            return json.loads(entry.text)
        answer = await introspect(access_token)
        self._keep(key, answer, started, wall)
        return answer

    def _keep(self, key: bytes, answer: object, started: float, wall: datetime) -> None:
        data = cast("dict[str, object]", answer) if isinstance(answer, dict) else {}
        if data.get("active") is not True:
            return
        expires_at: datetime | None = None
        if "exp" in data:
            exp = data["exp"]
            expires_at = expiry_of(cast("float", exp)) if is_number(exp) else None
            if expires_at is None or expires_at <= self._clock.now():
                return
        entry = _CachedAnswer(json.dumps(data), started, wall, expires_at)
        with self._lock:
            self._entries.pop(key, None)
            self._entries[key] = entry
            while len(self._entries) > self._max_entries:
                del self._entries[next(iter(self._entries))]


def _check_cache_ttl(value: timedelta) -> timedelta:
    if not isinstance(value, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError("cache_ttl must be a timedelta")
    if not timedelta(0) <= value <= MAX_INTROSPECTION_CACHE_TTL:
        raise ValueError("cache_ttl must be from zero to five minutes")
    return value


def _check_max_entries(value: int) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"cache_max_entries must be a positive integer, got {value!r}")
    return value


class IntrospectionTokenReader(ClosingReader, Generic[ClientT, UserT]):
    """A :class:`~udibo.oauth2.server.TokenReader` that asks the authorization server.

    Each call POSTs the token to the introspection endpoint, authenticated
    with HTTP Basic as the resource server's own client. Only an answer whose
    ``active`` is the boolean ``true`` and whose ``token_type`` is
    ``Bearer`` or ``DPoP`` (any case) yields a token; a DPoP token must carry
    a ``cnf.jkt``. Redirects are never followed, so the token is never sent
    elsewhere.

    Close the reader with :meth:`aclose` (or ``async with``) when it created
    its own HTTP transport.
    """

    __slots__ = (
        "_cache",
        "_client_id",
        "_client_secret",
        "_endpoint",
        "_get_client",
        "_get_user",
        "_max_response_bytes",
        "_timeout",
        "_transport",
    )

    def __init__(
        self,
        *,
        introspection_endpoint: str,
        client_id: str,
        client_secret: str | Secret,
        get_client: Callable[[IntrospectionResponse], ClientT | Awaitable[ClientT]],
        get_user: Callable[[IntrospectionResponse], UserT | None | Awaitable[UserT | None]]
        | None = None,
        fetch_timeout: timedelta = DEFAULT_INTROSPECTION_TIMEOUT,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        transport: HttpTransport | None = None,
        cache_ttl: timedelta = timedelta(0),
        cache_max_entries: int = DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Create a reader.

        Args:
            introspection_endpoint: The authorization server's introspection URL.
            client_id: The resource server's client id there.
            client_secret: Its client secret.
            get_client: Maps the introspection answer to the application's client.
            get_user: Maps it to the user, or ``None`` for a machine token.
                Without it every token has no user.
            fetch_timeout: The deadline of one request, body included.
            max_response_bytes: The largest answer read.
            transport: Sends the requests; a default
                :class:`~udibo.oauth2.transport.AiohttpTransport` this reader
                owns when omitted.
            cache_ttl: How long to reuse an active answer for the same token
                instead of asking again, at most
                :data:`MAX_INTROSPECTION_CACHE_TTL`. Zero, the default,
                introspects every request. A reused answer is checked again
                and passed to ``get_client`` and ``get_user`` afresh, and
                never outlives the token's ``exp``. The cache is keyed by a
                SHA-256 digest, never the token. For up to this long, a token
                the authorization server revoked, or whose user lost a
                permission, still authenticates here, so keep it short where
                that matters.
            cache_max_entries: The most answers kept; the oldest is dropped
                first.
            clock: The wall clock the cache is judged on. Its window also
                ends by :func:`time.monotonic`.

        Raises:
            ValueError: For a timeout, size or cache limit out of range.

        """
        self._endpoint = introspection_endpoint
        self._client_id = client_id
        self._client_secret = Secret.of(client_secret)
        self._get_client = get_client
        self._get_user = get_user
        self._timeout = check_timeout(fetch_timeout, "fetch_timeout")
        self._max_response_bytes = check_max_bytes(max_response_bytes, "max_response_bytes")
        self._transport = OwnedTransport(transport)
        max_entries = _check_max_entries(cache_max_entries)
        self._cache = (
            _AnswerCache(cache_ttl, max_entries, clock) if _check_cache_ttl(cache_ttl) else None
        )

    async def get_token(self, access_token: str, /) -> Token[ClientT, UserT] | None:  # noqa: PLR0911 - one return per refusal
        """Introspect ``access_token`` and return its token, or ``None`` when it is not active.

        Raises:
            TemporarilyUnavailableError: When the endpoint is unreachable,
                times out or answers 5xx.
            ServerError: When it answers 4xx, or something that is not a JSON object.

        """
        if is_secret_placeholder(access_token):
            return None
        answer = await (
            self._introspect(access_token)
            if self._cache is None
            else self._cache.answer(access_token, self._introspect)
        )
        if not isinstance(answer, dict):
            raise ServerError("token introspection response is not a JSON object")
        data = cast("dict[str, object]", answer)
        if data.get("active") is not True:
            return None
        token_type = data.get("token_type")
        if not isinstance(token_type, str) or token_type.lower() not in _ACCESS_TOKEN_TYPES:
            return None
        expires_at: datetime | None = None
        if "exp" in data:
            if not is_number(data["exp"]):
                return None
            expires_at = expiry_of(cast("float", data["exp"]))
            if expires_at is None:
                return None
        actor = actor_from_claims(data)
        confirmation = confirmation_from_claims(data)
        if actor is MALFORMED or confirmation is MALFORMED:
            return None
        if token_type.lower() == "dpop" and confirmation is None:
            return None
        scope_text = data.get("scope")
        try:
            scope = Scope(scope_text) if isinstance(scope_text, str) and scope_text else None
        except ScopeSyntaxError:
            return None
        if "scope" in data and scope_text is not None and not isinstance(scope_text, str):
            return None
        typed = cast("IntrospectionResponse", data)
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
            claims=cast("Mapping[str, object]", data),
            actor=None if actor is None else cast("ActorClaim", actor),
            confirmation=None if confirmation is None else cast("TokenConfirmation", confirmation),
        )

    async def _introspect(self, access_token: str) -> object:
        request = Request(
            method="POST",
            url=self._endpoint,
            headers=(
                ("content-type", "application/x-www-form-urlencoded"),
                (
                    "authorization",
                    encode_basic_auth(self._client_id, self._client_secret.expose()),
                ),
                ("accept", "application/json"),
            ),
            body=urlencode({"token": access_token}).encode("ascii"),
        )
        return await fetch_json(
            self._transport.get(),
            request,
            label="token introspection",
            timeout=self._timeout,
            max_response_bytes=self._max_response_bytes,
        )

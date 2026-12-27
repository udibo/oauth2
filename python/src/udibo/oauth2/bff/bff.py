"""The backend-for-frontend: browser sign-in with the tokens kept on the server."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import inspect
import json
import logging
import math
import re
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal, TypeAlias, cast, overload

from ada_url import URL, URLSearchParams

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_base64url
from udibo.oauth2._url import parse_url
from udibo.oauth2.asgi import ASGIApp, AsgiApp, AsgiMiddleware
from udibo.oauth2.bff._cookie_names import (
    delete_cookie,
    resolve_attributes,
    resolve_cookie_name,
    set_cookie,
)
from udibo.oauth2.bff._middleware import (
    AttachTokenMiddleware,
    ProtectMiddleware,
    RequireScopeMiddleware,
)
from udibo.oauth2.bff._proxy import (
    ProxyPathError,
    ProxyRoute,
    is_invalid_token_challenge,
    resolve_forward_headers,
    resolve_proxy_url,
)
from udibo.oauth2.bff._rotated import RotatedCookies
from udibo.oauth2.bff.auth_request_store import AuthRequestStorageFactory
from udibo.oauth2.bff.cookies import CookieJar, SameSite
from udibo.oauth2.bff.options import (
    DEFAULT_LOGIN_STATE_TTL,
    DEFAULT_REFRESH_SKEW,
    BackchannelLogoutOptions,
    BackchannelLogoutSubject,
    BffAuthentication,
    BffCallbackError,
    BffCookieOptions,
    BffCsrfOptions,
    BffPaths,
    RotatedCookieGrace,
    SessionCookieTooLargeError,
    SessionMode,
    SessionRead,
)
from udibo.oauth2.bff.proxy import DEFAULT_PROXY_LIMITS, DEFAULT_PROXY_MAX_REQUEST_BYTES, BffProxy
from udibo.oauth2.bff.session_store import (
    DEFAULT_SESSION_MAX_AGE,
    EncryptedCookieSessionStore,
    RefreshLease,
    SessionData,
    SessionStore,
    session_store_max_age,
    supports_backchannel_logout,
    supports_refresh_lock,
)
from udibo.oauth2.client._checks import (
    CLIENT_OWNED_AUTHORIZE_PARAMS,
    authorize_param_name_refusal,
    is_issuer_refusal,
)
from udibo.oauth2.client.base import SessionState, UserInfoClaims
from udibo.oauth2.client.direct_client import DirectClient, ExchangeResult
from udibo.oauth2.client.storage import AuthRequestRecord, AuthRequestStorage, TokenBundle
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_milliseconds
from udibo.oauth2.crypto import (
    base64url_decode,
    base64url_encode,
    sha256_hash,
    timing_safe_equal_string,
)
from udibo.oauth2.defaults import DEFAULT_ID_TOKEN_CLOCK_TOLERANCE, DEFAULT_MAX_REQUEST_BODY_BYTES
from udibo.oauth2.errors import (
    ErrorCode,
    InvalidRequestError,
    OAuth2Error,
    ServerError,
    to_oauth2_error,
)
from udibo.oauth2.http import Request, Response
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.scope import Scope
from udibo.oauth2.secret import Secret, is_secret_placeholder, same_secret
from udibo.oauth2.server._form import Form
from udibo.oauth2.server.dpop import DpopReplayStore
from udibo.oauth2.server.resource_server import ResourceServer
from udibo.oauth2.text import utf16_length
from udibo.oauth2.transport import AiohttpTransport, HttpLimits, HttpTransport, TransportError
from udibo.oauth2.url import DEFAULT_MAX_RETURN_TO_LENGTH, login_continuation, safe_return_to

__all__ = ["Bff", "OnCallbackError", "ResolveOrigin", "ResolveUser"]

_LOGGER: Final = logging.getLogger("udibo.oauth2.bff")

_SESSION_BASE_NAME: Final = "oauth2_session"
_LOGIN_STATE_BASE_NAME: Final = "oauth2_login_state"
_MAX_PENDING_LOGIN_STATES: Final = 3
_LOGIN_STATE_SEPARATOR: Final = "."
_LOGIN_STATE_SESSION_PREFIX: Final = "s"
_MAX_RECORDED_SESSION_ID_LENGTH: Final = 512
_MAX_SESSION_COOKIE_NAME_VALUE_BYTES: Final = 3900
_MAX_COOKIE_AGE: Final = timedelta(days=400)
_AUTH_TIME_LEEWAY_SECONDS: Final = 60
_MAX_AGE_ZERO_WINDOW_SECONDS: Final = 600
_BFF_RESERVED_AUTHORIZE_PARAMS: Final = ("response_mode",)
_RESERVED_AUTHORIZE_PARAMS: Final = (
    *(name for name in CLIENT_OWNED_AUTHORIZE_PARAMS if name != "scope"),
    *_BFF_RESERVED_AUTHORIZE_PARAMS,
)
_AUTHORIZATION_RESPONSE_ERRORS: Final = frozenset(
    {
        "invalid_request",
        "unauthorized_client",
        "access_denied",
        "unsupported_response_type",
        "invalid_scope",
        "server_error",
        "temporarily_unavailable",
        "invalid_target",
        "interaction_required",
        "login_required",
        "account_selection_required",
        "consent_required",
        "invalid_request_uri",
        "invalid_request_object",
        "request_not_supported",
        "request_uri_not_supported",
        "registration_not_supported",
    }
)
_AUTHORIZATION_REFUSED: Final = "the authorization server refused the sign-in"
_SESSION_CONSEQUENCE: Final = "the session would silently never persist"
_LOGIN_STATE_CONSEQUENCE: Final = "every sign-in would fail at the callback"
_DIGITS: Final = re.compile(r"[0-9]+")
_UNRESERVED: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()"
)
_EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
_MAX_ROTATED_COOKIE_HOPS: Final = 4
# JavaScript's \s within Latin-1, as TypeScript's /^bearer\s+\S/i reads it. Header values
# arrive Latin-1 decoded; a wider space this misses only sends the value to the
# resource server, which refuses it.
_BEARER_PREFIX: Final = re.compile(
    r"bearer[\t\n\x0b\x0c\r \xa0]+[^\t\n\x0b\x0c\r \xa0]", re.IGNORECASE
)

ResolveUser = Callable[
    [TokenBundle, "UserInfoClaims | None"],
    "Awaitable[UserInfoClaims | None] | UserInfoClaims | None",
]
OnCallbackError = Callable[[Request, BffCallbackError], "Awaitable[Response] | Response"]
ResolveOrigin = Callable[[Request], "str | None"]


def _encoded_length(value: str) -> int:
    return sum(1 if char in _UNRESERVED else 3 * len(char.encode("utf-8")) for char in value)


def _is_positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _seconds(value: timedelta) -> int:
    return math.ceil(value / timedelta(seconds=1))


def _bounded(value: timedelta, name: str) -> timedelta:
    if not isinstance(value, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        raise TypeError(f"{name} must be a timedelta")
    if value <= timedelta(0):
        raise ValueError(f"{name} must be positive, got {value}.")
    if value > _MAX_COOKIE_AGE:
        raise ValueError(
            f"{name} must not exceed 400 days, got {value}. Browsers cap cookie lifetimes "
            "there, so a larger value would fail when the cookie is written, not here."
        )
    return value


def _query(request: Request) -> Form:
    parsed = parse_url(request.url)
    search = parsed.search if parsed is not None else ""
    return Form.decode(search[1:] if search.startswith("?") else search)


def _origin_of(url: str) -> str | None:
    parsed = parse_url(url)
    if parsed is None or parsed.origin == "null":
        return None
    return parsed.origin


def _json_response(status: int, body: object) -> Response:
    return Response(
        status=status,
        headers=(("content-type", "application/json"),),
        body=_json.dumps(body).encode("utf-8"),
    )


_NOT_FOUND: Final = Response(
    status=404,
    headers=(("content-type", "application/json"),),
    body=b'{"error":"not_found"}',
)


def _redirect(location: str, status: int = 302) -> Response:
    return Response(status=status, headers=(("location", location),))


def _refused(error: str, description: str) -> Response:
    return _json_response(400, {"error": error, "error_description": description})


@dataclass(frozen=True, slots=True)
class _ResolvedParams:
    fixed: tuple[tuple[str, str], ...]
    forwarded: tuple[str, ...]
    max_age: int | None
    scope_forwarded: bool


@dataclass(frozen=True, slots=True)
class _RequestedParams:
    scope: str | None
    prompt: str | None
    extra: dict[str, str] | None


@dataclass(slots=True)
class _LoginState:
    hashes: list[str]
    session: Secret | None = None


@dataclass(frozen=True, slots=True)
class _Entry:
    cookie_value: Secret
    data: SessionData


_RefreshOutcome: TypeAlias = "_Entry | Literal['revoked', 'unavailable']"
_Resolution: TypeAlias = "_Entry | Literal['anonymous', 'unavailable']"


def _refreshed_since(seen: SessionData, current: SessionData) -> bool:
    return not same_secret(current.refresh_token, seen.refresh_token) or not same_secret(
        current.tokens.access_token, seen.tokens.access_token
    )


def _is_revoked_grant(error: BaseException) -> bool:
    return isinstance(error, OAuth2Error) and error.code in (
        ErrorCode.INVALID_GRANT,
        ErrorCode.INVALID_TOKEN,
    )


def _has_bearer(request: Request) -> bool:
    return _BEARER_PREFIX.match(request.header("authorization") or "") is not None


def _with_bearer(request: Request, access_token: str) -> tuple[tuple[str, str], ...]:
    kept = tuple(pair for pair in request.headers if pair[0] != "authorization")
    return (*kept, ("authorization", f"Bearer {access_token}"))


def _with_set_cookies(response: Response, set_cookie_headers: tuple[str, ...]) -> Response:
    if not set_cookie_headers:
        return response
    extra = tuple(("set-cookie", value) for value in set_cookie_headers)
    return replace(response, headers=(*response.headers, *extra))


def _token_error(status: int, code: str, description: str) -> Response:
    headers: list[tuple[str, str]] = [("content-type", "application/json")]
    if status == 401:
        headers.append(("www-authenticate", f'Bearer error="{code}"'))
    return Response(
        status=status,
        headers=tuple(headers),
        body=_json.dumps({"error": code, "error_description": description}).encode(),
    )


_MALFORMED: Final = _token_error(400, "invalid_request", "malformed request")
# fetch refuses these, so TypeScript answers 502. An upstream that echoes TRACE
# would hand the session's access token back to the browser.
_UNPROXIED_METHODS: Final = frozenset({"CONNECT", "TRACE", "TRACK"})
_METHOD_NOT_PROXIED: Final = Response(
    status=405,
    headers=(("content-type", "application/json"),),
    body=b'{"error":"invalid_request","error_description":"method not proxied"}',
)
_UPSTREAM_FAILED: Final = _token_error(502, "temporarily_unavailable", "upstream request failed")
_TEMPORARILY_UNAVAILABLE: Final = _token_error(
    502, "temporarily_unavailable", "token refresh temporarily unavailable"
)


def _logout_token_replay_key(token: str) -> tuple[str, datetime] | None:
    """The verified logout replay key and deadline including clock tolerance."""
    parts = token.split(".")
    try:
        claims = (
            _json.loads(decode_base64url(parts[1]).decode("utf-8")) if len(parts) == 3 else None
        )
    except (ValueError, UnicodeDecodeError):
        claims = None
    if not isinstance(claims, dict):
        return None
    members = cast("dict[str, object]", claims)
    jti = members.get("jti")
    exp = members.get("exp")
    if (
        not isinstance(jti, str)
        or not jti
        or isinstance(exp, bool)
        or not isinstance(exp, int | float)
        or not math.isfinite(exp)
    ):
        return None
    try:
        expires_at = _EPOCH + timedelta(seconds=math.ceil(exp)) + DEFAULT_ID_TOKEN_CLOCK_TOLERANCE
    except OverflowError:
        return None
    return f"logout-token:{jti}", expires_at


async def _spend_logout_token(replay_store: DpopReplayStore, token: str) -> str | None:
    """Spend the token's ``jti``; why it is refused, or ``None`` when it was not spent before."""
    spent = _logout_token_replay_key(token)
    if spent is None:
        return "invalid logout_token"
    if await replay_store.spend(*spent) is not True:
        return "logout_token already used"
    return None


def _check_backchannel(
    options: BackchannelLogoutOptions | None, session_store: SessionStore
) -> BackchannelLogoutOptions | None:
    if options is None:
        return None
    max_body = options.max_body_bytes
    if not _is_positive_int(max_body):
        raise ValueError(
            f"backchannel_logout.max_body_bytes must be a positive integer, got {max_body!r}"
        )
    replay_store = options.replay_store
    if replay_store is not None and not callable(getattr(replay_store, "spend", None)):
        raise TypeError("backchannel_logout.replay_store must be a DpopReplayStore")
    if not supports_backchannel_logout(session_store):
        raise ValueError(
            "backchannel_logout requires a SessionStore that implements "
            "destroy_by_logout() (a stateful store). The stateless "
            "EncryptedCookieSessionStore cannot enumerate sessions."
        )
    return options


def _check_resource_server(
    resource_server: ResourceServer[Any, Any] | None,
) -> ResourceServer[Any, Any] | None:
    if resource_server is not None and not isinstance(resource_server, ResourceServer):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        raise TypeError(
            "Bff resource_server must be a ResourceServer; for an own issuer pass "
            "AuthorizationServer.resource_server"
        )
    return resource_server


def _scope_of(scope: Scope | str | None) -> Scope | None:
    if scope is None or isinstance(scope, Scope):
        return scope
    if isinstance(scope, str):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        return Scope(scope)
    raise TypeError(f"a required scope must be a Scope or a string, got {scope!r}")


class _CallbackRefusalError(Exception):
    def __init__(self, refusal: BffCallbackError) -> None:
        super().__init__(refusal.error_description)
        self.refusal = refusal


def _callback_failure(cause: Exception) -> BffCallbackError:
    if isinstance(cause, _CallbackRefusalError):
        return cause.refusal
    if isinstance(cause, SessionCookieTooLargeError):
        return BffCallbackError(
            error="server_error",
            error_description="the session is too large to store in a cookie",
            cause=cause,
        )
    return BffCallbackError(
        error="invalid_grant", error_description="code exchange failed", cause=cause
    )


def _check_client(client: object) -> None:
    if not isinstance(client, DirectClient):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        raise TypeError("Bff needs a DirectClient")
    if client.uses_dpop:
        raise TypeError(
            "Bff needs a client without DPoP: the browser never holds the BFF's tokens, so "
            "the session cookie already constrains who can use them, and the BFF sends its "
            "tokens as bearer tokens."
        )
    if not client.verifies_id_tokens:
        raise TypeError(
            "Bff signs users in with ID tokens, which must be verified: build its client with "
            "`issuer`, or with `endpoints.jwks` or `id_token_keys` and `expected_issuer`."
        )


def _check_option_types(**options: tuple[object, type]) -> None:
    for option, (value, expected) in options.items():
        if value is not None and not isinstance(value, expected):
            raise TypeError(f"Bff {option} must be a {expected.__name__} or None, got {value!r}")


def _quoted(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _check_param_name(name: str, option: str) -> None:
    refusal = authorize_param_name_refusal(name)
    if refusal == "malformed":
        raise ValueError(
            f"{option} may not use {_quoted(name)} as an authorize-parameter name: a name is "
            "letters, digits, `_` and `-` only, the names the client accepts at sign-in. A "
            "blank name addresses nothing at the authorization server, and a server may fold "
            'a dot, a space or a bracket onto "_" or trim padding, so " state" would slip past '
            "the reserved list while reading as a name on it. Splitting a list out of an "
            "environment variable without trimming is the usual source."
        )
    folded = name.lower()
    reserved = (
        refusal == "owned" and folded != "scope"
    ) or folded in _BFF_RESERVED_AUTHORIZE_PARAMS
    if reserved:
        raise ValueError(
            f'{option} may not name the authorize parameter "{name}". The login flow '
            f"reserves {', '.join(_RESERVED_AUTHORIZE_PARAMS)}, and must be the only source "
            "of their values. None of them has a supported override."
        )


def _pinned_max_age(fixed: Sequence[tuple[str, str]]) -> int | None:
    strictest: int | None = None
    for name, value in fixed:
        if name.lower() != "max_age" or value == "":
            continue
        if _DIGITS.fullmatch(value) is None or int(value) > 2**53 - 1:
            raise ValueError(
                f"extra_params pins {_quoted(name)} to {_quoted(value)}, which is not a "
                "non-negative integer "
                "number of seconds. The authorization server refuses such a max_age, and the "
                "callback could not check the ID token's auth_time against it."
            )
        seconds = int(value)
        strictest = seconds if strictest is None else min(strictest, seconds)
    return strictest


def _resolve_params(
    scope: str | None, extra_params: Mapping[str, str] | None, forwarded_params: Sequence[str]
) -> _ResolvedParams:
    if isinstance(forwarded_params, str):
        raise TypeError("forwarded_params must be a sequence of names, not one string")
    fixed = tuple((extra_params or {}).items())
    forwarded = tuple(forwarded_params)
    pinned: dict[str, str] = {}
    for name, value in fixed:
        if not isinstance(name, str) or not isinstance(value, str):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("extra_params names and values must be strings")
        _check_param_name(name, "extra_params")
        if name.lower() == "scope" and scope is not None:
            raise ValueError(
                f'extra_params may not set "{name}" while scope is set: both fix the scope '
                "every authorize request carries, so which one a sign-in should send would be "
                "ambiguous. Keep scope, which is also the value the login flow records."
            )
        pinned[name.lower()] = name
    for name in forwarded:
        if not isinstance(name, str):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("forwarded_params must hold strings")
        _check_param_name(name, "forwarded_params")
        if name.lower() in ("acr_values", "max_age"):
            raise ValueError(
                f'forwarded_params may not name the authentication control "{name}"; pin it in '
                "extra_params so the server chooses the assurance and freshness requirements."
            )
        if name.lower() in pinned:
            raise ValueError(
                f'forwarded_params may not list "{name}" while extra_params sets '
                f'"{pinned[name.lower()]}": one pins the value every authorize request carries '
                "and the other lets the browser choose it. Names are compared "
                "case-insensitively."
            )
    return _ResolvedParams(
        fixed=fixed,
        forwarded=forwarded,
        max_age=_pinned_max_age(fixed),
        scope_forwarded=any(name.lower() == "scope" for name in forwarded),
    )


def _requested_params(resolved: _ResolvedParams, query: Form) -> _RequestedParams:
    entries = list(resolved.fixed)
    for name in resolved.forwarded:
        value = query.get(name)
        if value is not None:
            entries.append((name, value))
    scope: str | None = None
    prompt: str | None = None
    extra: dict[str, str] = {}
    for name, value in entries:
        folded = name.lower()
        if folded == "scope":
            scope = value or None
        elif folded == "prompt":
            prompt = value
        else:
            extra[name] = value
    return _RequestedParams(scope, prompt, extra or None)


def _auth_time_shortfall(claims: object, max_age: int, now: datetime) -> str | None:
    auth_time = (
        cast("dict[str, object]", claims).get("auth_time") if isinstance(claims, dict) else None
    )
    if (
        isinstance(auth_time, bool)
        or not isinstance(auth_time, int | float)
        or not math.isfinite(auth_time)
    ):
        return "the ID token has no auth_time, which the max_age this sign-in requested requires"
    age = epoch_milliseconds(now) // 1000 - auth_time
    if age < -_AUTH_TIME_LEEWAY_SECONDS:
        return "the ID token's auth_time is in the future"
    limit = _MAX_AGE_ZERO_WINDOW_SECONDS if max_age == 0 else max_age
    if age > limit + _AUTH_TIME_LEEWAY_SECONDS:
        return "the ID token's auth_time is older than the max_age this sign-in requested"
    return None


def _recorded_controls(exchanged: ExchangeResult) -> tuple[int | None, bool]:
    max_age = exchanged.max_age
    if max_age is None:
        return None, exchanged.scope_forwarded is not False
    if isinstance(max_age, int) and not isinstance(max_age, bool) and 0 <= max_age <= 2**53 - 1:
        return max_age, exchanged.scope_forwarded is not False
    raise _CallbackRefusalError(
        BffCallbackError(
            error="login_required",
            error_description=(
                "the pending authorization request recorded a max_age that is not a "
                "non-negative integer, so the ID token's auth_time could not be checked"
            ),
        )
    )


def _timing_safe_match_index(candidates: Sequence[str], target: str) -> int | None:
    index: int | None = None
    for position, candidate in enumerate(candidates):
        if timing_safe_equal_string(candidate, target):
            index = position
    return index


def _encode_recorded_session(cookie_value: str) -> str:
    return _LOGIN_STATE_SESSION_PREFIX + base64url_encode(cookie_value.encode("utf-8"))


def _decode_recorded_session(part: str) -> str | None:
    try:
        value = base64url_decode(part[len(_LOGIN_STATE_SESSION_PREFIX) :]).decode("utf-8")
    except ValueError:
        return None
    return value if 0 < utf16_length(value) <= _MAX_RECORDED_SESSION_ID_LENGTH else None


class _RecordingStorage:
    """Stamps the BFF's authentication controls onto each record the client sets."""

    __slots__ = ("_controls", "_storage")

    def __init__(self, storage: AuthRequestStorage, controls: dict[str, object]) -> None:
        if not callable(getattr(storage, "take", None)):
            raise TypeError(
                "auth_request_storage must implement take(state), which returns the record "
                "and removes it in one atomic step"
            )
        self._storage = storage
        self._controls = controls

    async def get(self, state: str, /) -> AuthRequestRecord | None:
        return await self._storage.get(state)

    async def set(self, state: str, record: AuthRequestRecord, /) -> None:
        await self._storage.set(state, replace(record, **self._controls))  # type: ignore[arg-type]

    async def take(self, state: str, /) -> AuthRequestRecord | None:
        return await self._storage.take(state)

    async def delete(self, state: str, /) -> None:
        await self._storage.delete(state)

    async def clear(self) -> None:
        await self._storage.clear()


class Bff:
    """A backend-for-frontend over a :class:`~udibo.oauth2.client.DirectClient`.

    The browser signs in through the BFF's routes and holds only an
    ``HttpOnly`` session cookie; the tokens stay in the session store. Serve
    it with :meth:`handle`, which answers the BFF's routes and returns
    ``None`` for any other request, or as ASGI with :meth:`asgi`.

    Routes, at the :class:`BffPaths` defaults:

    - ``GET``/``POST /auth/login``: starts a sign-in; ``return_to`` names where
      the callback lands.
    - ``GET /auth/callback``: finishes it and sets the session cookie.
    - ``GET``/``POST /auth/logout``: revokes the refresh token, ends the
      session and, with ``rp_initiated_logout``, the identity provider's.
    - ``GET /auth/session``: ``{isAuthenticated, user, sessionExpiresIn,
      logoutUrl}`` for the browser, never a token.
    - ``POST /auth/backchannel``: the OpenID Connect Back-Channel Logout
      receiver, when ``backchannel_logout`` is set.

    Example:
        >>> import asyncio, json
        >>> from udibo.oauth2.bff import Bff, MemoryAuthRequestStorageFactory, MemorySessionStore
        >>> from udibo.oauth2.client import AuthorizationServerEndpoints, DirectClient
        >>> from udibo.oauth2.http import Request
        >>> from udibo.oauth2.server import generate_signing_key
        >>> async def main() -> object:
        ...     client = DirectClient(
        ...         client_id="web-app",
        ...         client_secret="secret",
        ...         redirect_uri="https://app.example.com/auth/callback",
        ...         endpoints=AuthorizationServerEndpoints(
        ...             authorization="https://auth.example.com/authorize",
        ...             token="https://auth.example.com/token",
        ...         ),
        ...         expected_issuer="https://auth.example.com",
        ...         id_token_keys={"keys": [dict(generate_signing_key().public_jwk)]},
        ...     )
        ...     async with client:
        ...         bff = Bff(
        ...             client=client,
        ...             session_store=MemorySessionStore(),
        ...             auth_request_storage=MemoryAuthRequestStorageFactory(),
        ...         )
        ...         response = await bff.handle(
        ...             Request(method="GET", url="https://app.example.com/auth/session")
        ...         )
        ...     assert response is not None
        ...     return json.loads(response.body)["isAuthenticated"]
        >>> asyncio.run(main())
        False

    """

    __slots__ = (
        "_auth_request_storage",
        "_backchannel",
        "_callback_error",
        "_client",
        "_clock",
        "_cookie",
        "_cookie_attributes",
        "_cookie_max_age",
        "_cookie_name",
        "_csrf",
        "_default_return_to",
        "_derive_redirect_uri",
        "_extra",
        "_login_state_attributes",
        "_login_state_cookie_name",
        "_login_state_ttl",
        "_max_return_to_length",
        "_paths",
        "_refresh_skew",
        "_refreshes",
        "_resolve_origin",
        "_resolve_user",
        "_resource_server",
        "_rotated",
        "_rp_initiated_logout",
        "_scope",
        "_session_max_age",
        "_session_mode",
        "_store",
        "_warned_logout_is_local_only",
    )

    def __init__(
        self,
        *,
        client: DirectClient,
        session_store: SessionStore,
        auth_request_storage: AuthRequestStorageFactory,
        session_max_age: timedelta = DEFAULT_SESSION_MAX_AGE,
        login_state_ttl: timedelta = DEFAULT_LOGIN_STATE_TTL,
        session_mode: SessionMode = SessionMode.OWN,
        cookie: BffCookieOptions | None = None,
        csrf: BffCsrfOptions | None = None,
        rp_initiated_logout: bool = False,
        backchannel_logout: BackchannelLogoutOptions | None = None,
        paths: BffPaths | None = None,
        scope: str | None = None,
        extra_params: Mapping[str, str] | None = None,
        forwarded_params: Sequence[str] = (),
        default_return_to: str = "/",
        max_return_to_length: float = DEFAULT_MAX_RETURN_TO_LENGTH,
        resolve_user: ResolveUser | None = None,
        on_callback_error: OnCallbackError | None = None,
        refresh_skew: timedelta = DEFAULT_REFRESH_SKEW,
        rotated_cookie_grace: RotatedCookieGrace | None = RotatedCookieGrace(),  # noqa: B008 - frozen
        resolve_origin: ResolveOrigin | None = None,
        derive_redirect_uri: bool = False,
        resource_server: ResourceServer[Any, Any] | None = None,
        clock: Clock = SYSTEM_CLOCK,
    ) -> None:
        """Build the BFF and check its configuration.

        Args:
            client: The client that signs in, exchanges and refreshes. It must
                not use DPoP: the browser never holds the tokens, so the session
                cookie already constrains who can use them.
            session_store: Where sessions live.
            auth_request_storage: Where a sign-in waits between the login
                redirect and the callback.
            session_max_age: How long a session lasts from sign-in, refreshes
                included (``session_mode`` ``OWN`` only), and the session
                cookie's default ``Max-Age``. At most 400 days.
            login_state_ttl: How long the cookie binding a sign-in to its
                browser lives. At most 400 days.
            session_mode: Whether the BFF owns its sessions or shares the
                session cookie with the application.
            cookie: Session cookie attributes.
            csrf: The CSRF header settings; required by default.
            rp_initiated_logout: Whether logout also ends the identity
                provider's session at its ``end_session_endpoint``.
            backchannel_logout: Turns on the back-channel logout receiver.
                The session store must implement ``destroy_by_logout``.
            paths: Where the routes are served.
            scope: The scope every sign-in requests, in place of the client's.
            extra_params: Authorize parameters every sign-in sends.
            forwarded_params: Authorize parameters copied from the login
                request's query.
            default_return_to: Where sign-in and logout land when the request
                names no safe ``return_to``. Trusted configuration.
            max_return_to_length: The longest ``return_to`` honored, in UTF-16
                code units; ``math.inf`` for any.
            resolve_user: Replaces the ID token's claims as the session's user.
            on_callback_error: Answers a refused callback in place of the
                ``400`` JSON error.
            refresh_skew: How long before the access token expires it is refreshed.
            rotated_cookie_grace: How long a replaced session cookie still
                leads to its successor; ``None`` turns it off.
            resolve_origin: The application's public origin for a request,
                when it is served at more than one.
            derive_redirect_uri: Derive the redirect URI from the request's
                origin and the callback path, in place of the client's.
            resource_server: What :meth:`authenticate` and :meth:`protect`
                check access tokens against: a resource server reading the
                issuer's tokens, or an own issuer's
                ``AuthorizationServer.resource_server``.
            clock: The clock session ages and expiry are measured on.

        Raises:
            TypeError: For an option of the wrong type, a DPoP client, or an
                ``auth_request_storage`` without ``for_request``.
            ValueError: For a setting the BFF cannot honor; the message says why.

        """
        _check_client(client)
        if not callable(getattr(auth_request_storage, "for_request", None)):
            raise TypeError(
                "Bff auth_request_storage must be an AuthRequestStorageFactory, an object whose "
                "for_request(cookies) returns the storage for that request. Pass "
                "EncryptedCookieAuthRequestStorage, MemoryAuthRequestStorageFactory, or a "
                "factory over storage every instance shares."
            )
        for name, method in (
            ("create", "create"),
            ("read", "read"),
            ("update", "update"),
            ("destroy", "destroy"),
        ):
            if not callable(getattr(session_store, method, None)):
                raise TypeError(f"Bff session_store must implement {name}()")
        _check_option_types(
            cookie=(cookie, BffCookieOptions),
            csrf=(csrf, BffCsrfOptions),
            paths=(paths, BffPaths),
            backchannel_logout=(backchannel_logout, BackchannelLogoutOptions),
            rotated_cookie_grace=(rotated_cookie_grace, RotatedCookieGrace),
        )
        self._client = client
        self._store = session_store
        self._auth_request_storage = auth_request_storage
        if not isinstance(session_mode, SessionMode):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError(f"Bff session_mode must be a SessionMode, got {session_mode!r}")
        self._session_mode = session_mode
        self._paths = self._resolve_paths(paths or BffPaths(), backchannel_logout is not None)
        cookie = cookie if cookie is not None else BffCookieOptions()
        self._cookie = cookie
        self._cookie_attributes = replace(
            resolve_attributes(cookie, SameSite.LAX), http_only=cookie.http_only is not False
        )
        self._cookie_name = resolve_cookie_name(
            cookie, self._cookie_attributes, _SESSION_BASE_NAME, _SESSION_CONSEQUENCE
        )
        self._login_state_cookie_name = resolve_cookie_name(
            replace(cookie, name=None),
            self._cookie_attributes,
            _LOGIN_STATE_BASE_NAME,
            _LOGIN_STATE_CONSEQUENCE,
        )
        self._login_state_attributes = replace(
            self._cookie_attributes, same_site=SameSite.LAX, http_only=True
        )
        self._login_state_ttl = _bounded(login_state_ttl, "login_state_ttl")
        csrf = csrf if csrf is not None else BffCsrfOptions()
        self._csrf = (
            None if csrf.enabled is False else replace(csrf, header_name=csrf.header_name.lower())
        )
        self._scope = scope
        self._extra = _resolve_params(scope, extra_params, forwarded_params)
        if max_return_to_length != math.inf and (
            isinstance(max_return_to_length, bool)
            or not isinstance(max_return_to_length, int)
            or max_return_to_length <= 0
        ):
            raise ValueError(
                f"Bff max_return_to_length must be a positive integer or math.inf, got "
                f"{max_return_to_length!r}."
            )
        self._max_return_to_length = max_return_to_length
        self._default_return_to = default_return_to
        self._session_max_age = _bounded(session_max_age, "session_max_age")
        self._cookie_max_age = self._resolve_cookie_max_age(cookie)
        if not isinstance(refresh_skew, timedelta) or refresh_skew < timedelta(0):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise ValueError("refresh_skew must be a timedelta that is not negative")
        self._refresh_skew = refresh_skew
        self._clock = clock
        self._rotated = self._resolve_rotated(rotated_cookie_grace, clock)
        self._backchannel = _check_backchannel(backchannel_logout, session_store)
        self._rp_initiated_logout = rp_initiated_logout
        self._resolve_user = resolve_user
        self._callback_error = on_callback_error
        self._resolve_origin = resolve_origin
        self._derive_redirect_uri = derive_redirect_uri
        self._resource_server = _check_resource_server(resource_server)
        self._refreshes: dict[str, asyncio.Future[_RefreshOutcome]] = {}
        self._warned_logout_is_local_only = False

    @staticmethod
    def _resolve_paths(paths: BffPaths, backchannel_mounted: bool) -> BffPaths:
        base = paths.base_path.rstrip("/")
        resolved = replace(paths, base_path=base)
        if base == "":
            return resolved
        keys = ["login", "callback", "logout", "session"] + (
            ["backchannel"] if backchannel_mounted else []
        )
        stray = [
            f'{key} ("{getattr(resolved, key)}")'
            for key in keys
            if not getattr(resolved, key).startswith(f"{base}/")
        ]
        if stray:
            raise ValueError(
                f'Bff paths must sit under paths.base_path "{base}", but {", ".join(stray)} '
                f'{"does" if len(stray) == 1 else "do"} not. Move it under "{base}/", or set '
                'paths.base_path to "" to serve every path where it is.'
            )
        return resolved

    def _resolve_cookie_max_age(self, cookie: BffCookieOptions) -> timedelta | None:
        configured = cookie.max_age
        if configured == "session":
            return None
        if self._session_mode is SessionMode.SHARED:
            return None if configured is None else _bounded(configured, "cookie.max_age")
        max_age = _bounded(
            configured
            if configured is not None
            else timedelta(seconds=_seconds(self._session_max_age)),
            "cookie.max_age",
        )
        store_max_age = session_store_max_age(self._store)
        session_seconds = _seconds(max(self._session_max_age, store_max_age or timedelta(0)))
        cookie_seconds = _seconds(max_age)
        if cookie_seconds < session_seconds:
            source = (
                f"cookie.max_age ({cookie_seconds}s)"
                if configured is not None
                else f"the session cookie's Max-Age ({cookie_seconds}s, taken from session_max_age)"
            )
            if (store_max_age or timedelta(0)) > self._session_max_age:
                remedy = (
                    f"Set session_max_age to {session_seconds}s so it matches the session store's "
                    "max_age, or lower that max_age to match the lifetime you want."
                )
            else:
                remedy = (
                    "Raise cookie.max_age, lower session_max_age (and the store's max_age) to "
                    'match, or pass cookie max_age="session" for a deliberately ephemeral cookie.'
                )
            raise ValueError(
                f"{source} is shorter than the session lifetime ({session_seconds}s): the browser "
                "drops the cookie while the session stays active and listed, so the user is "
                f"signed out with no way to reach the session they still have. {remedy}"
            )
        return max_age

    @staticmethod
    def _resolve_rotated(grace: RotatedCookieGrace | None, clock: Clock) -> RotatedCookies | None:
        if grace is None:
            return None
        if not isinstance(grace.ttl, timedelta) or grace.ttl <= timedelta(0):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise ValueError(f"rotated_cookie_grace.ttl must be positive, got {grace.ttl!r}")
        if not _is_positive_int(grace.max_entries):
            raise ValueError(
                "rotated_cookie_grace.max_entries must be a positive integer, got "
                f"{grace.max_entries!r}"
            )
        return RotatedCookies(grace.ttl, grace.max_entries, clock)

    @property
    def cookie_name(self) -> str:
        """The session cookie's name."""
        return self._cookie_name

    @property
    def login_state_cookie_name(self) -> str:
        """The name of the cookie binding a sign-in to the browser that started it."""
        return self._login_state_cookie_name

    @property
    def csrf_header_name(self) -> str | None:
        """The CSRF header required on credentialed requests, or ``None`` when it is off."""
        return None if self._csrf is None else self._csrf.header_name

    @property
    def session_store(self) -> SessionStore:
        """The session store."""
        return self._store

    @property
    def clock(self) -> Clock:
        """The clock session ages and expiry are measured on."""
        return self._clock

    @property
    def paths(self) -> BffPaths:
        """Where the routes are served."""
        return self._paths

    def login_continuation(self, return_to: str | None) -> str:
        """The URL that starts or resumes sign-in toward ``return_to``.

        See :func:`udibo.oauth2.url.login_continuation`.
        """
        return login_continuation(
            return_to,
            authorize_endpoint=self._client.authorization_endpoint,
            login_path=self._paths.login,
            default_return_to=self._default_return_to,
            max_return_to_length=self._max_return_to_length,
        )

    @property
    def max_body_bytes(self) -> int:
        """The largest request body the routes read.

        The larger of :data:`~udibo.oauth2.defaults.DEFAULT_MAX_REQUEST_BODY_BYTES`
        and one past the back-channel cap, so an over-cap logout token still
        reaches the route that refuses it.
        """
        limit = DEFAULT_MAX_REQUEST_BODY_BYTES
        if self._backchannel is not None:
            limit = max(limit, self._backchannel.max_body_bytes + 1)
        return limit

    def owns_path(self, path: str, /) -> bool:
        """Whether ``path`` is one of the BFF's routes."""
        routes = {self._paths.login, self._paths.callback, self._paths.logout, self._paths.session}
        if self._backchannel is not None:
            routes.add(self._paths.backchannel)
        return path in routes

    @overload
    def asgi(self, /) -> AsgiApp: ...

    @overload
    def asgi(self, app: ASGIApp, /) -> AsgiMiddleware: ...

    def asgi(self, app: ASGIApp | None = None, /) -> AsgiMiddleware | AsgiApp:
        """Serve the BFF as ASGI.

        With ``app``, the BFF answers its routes and every other request
        reaches ``app``. Without, every other request is answered ``404``.
        An :class:`~udibo.oauth2.OAuth2Error` a route raises, such as the
        ``server_error`` of a failed discovery at sign-in, is logged and
        answered as its problem-details JSON; an upstream error a hook
        re-raises is answered as ``server_error``.
        Request bodies are read up to the larger of
        :data:`~udibo.oauth2.defaults.DEFAULT_MAX_REQUEST_BODY_BYTES` and the
        back-channel cap; a larger one is answered ``413``.
        """
        limit = self.max_body_bytes

        async def route(request: Request) -> Response | None:
            return await answer_route(self, request)

        if app is not None:
            return AsgiMiddleware(app, route, claims=self.owns_path, max_body_bytes=limit)

        async def answer(request: Request) -> Response:
            response = await route(request)
            return _NOT_FOUND if response is None else response

        return AsgiApp(answer, max_body_bytes=limit)

    async def handle(self, request: Request, /) -> Response | None:
        """Answer a request to one of the BFF's routes, or return ``None`` for any other.

        Every answer carries ``Cache-Control: no-store`` and ``Vary: Cookie``,
        replacing any an ``on_callback_error`` response set. ``HEAD`` is not
        routed, and the back-channel route reads only an
        ``application/x-www-form-urlencoded`` body, as the specification sends.
        """
        parsed = parse_url(request.url)
        if parsed is None:
            return None
        path = parsed.pathname
        method = request.method
        paths = self._paths
        jar = CookieJar.from_request(request)
        if path == paths.login and method in ("GET", "POST"):
            response = await self._login(request, jar)
        elif path == paths.callback and method == "GET":
            response = await self._callback(request, jar)
        elif path == paths.logout and method in ("GET", "POST"):
            response = await self._logout(request, jar)
        elif path == paths.session and method == "GET":
            response = await self._session(request, jar)
        elif path == paths.backchannel and method == "POST" and self._backchannel is not None:
            return await self._backchannel_logout(request, self._backchannel)
        else:
            return None
        return self._finish(response, jar)

    @staticmethod
    def _finish(response: Response, jar: CookieJar) -> Response:
        added = {"cache-control": "no-store", "vary": "Cookie"}
        headers = [(name, value) for name, value in response.headers if name not in added]
        headers.extend(added.items())
        headers.extend(("set-cookie", value) for value in jar.set_cookie_headers)
        return replace(response, headers=tuple(headers))

    async def read_session(self, request: Request, /) -> SessionRead:
        """Return the session state of ``request``, as the session route answers it."""
        jar = CookieJar.from_request(request)
        cookie_value = jar.get(self._cookie_name)
        data = await self._read_live_session(jar, cookie_value) if cookie_value else None
        state = (
            SessionState(is_authenticated=False) if data is None else self._signed_in_state(data)
        )
        return SessionRead(state=state, set_cookie_headers=jar.set_cookie_headers)

    async def authenticate(
        self, request: Request, /, *, scope: Scope | str | None = None
    ) -> BffAuthentication:
        """Authenticate ``request`` by its session cookie or its own bearer token.

        One check for an API both the BFF's browser frontend and other clients
        call. A request carrying ``Authorization: Bearer`` is checked by that
        token, as the resource server checks it, and its session is not read.
        Otherwise the session's access token is checked, refreshed first when
        it expires within ``refresh_skew``. A request with neither is refused
        with the resource server's challenge.

        A request with a session cookie must pass the CSRF check. Copy the
        answer's ``set_cookie_headers`` onto the response.

        Raises:
            ValueError: When the BFF was built without a ``resource_server``,
                as for any other option it cannot honor.
            SessionCookieTooLargeError: When a refresh produced a session
                cookie no browser keeps; send its ``set_cookie_headers`` with
                the error response.

        """
        return await self._authenticate(request, scope, websocket=False)

    async def _authenticate(
        self, request: Request, required_scope: Scope | str | None, *, websocket: bool
    ) -> BffAuthentication:
        server = self._require_resource_server("authenticate")
        scope = _scope_of(required_scope)
        jar = CookieJar.from_request(request)
        refusal: Response | None = None
        context = None
        try:
            outcome = await self._session_request(request, jar, websocket=websocket)
            if isinstance(outcome, Response):
                refusal = outcome
            else:
                context = await server.authenticate(outcome, scope)
        except SessionCookieTooLargeError:
            raise
        except Exception as error:  # noqa: BLE001 - every refusal is answered
            refusal = server.handle_auth_error(error)
        return BffAuthentication(
            context=context, refusal=refusal, set_cookie_headers=jar.set_cookie_headers
        )

    def protect(self, app: ASGIApp, /, *, scope: Scope | str | None = None) -> ASGIApp:
        """Wrap an ASGI app so every request must pass :meth:`authenticate` first.

        A refused request is answered here and never reaches ``app``. An
        accepted one reaches it with its
        :class:`~udibo.oauth2.server.AuthenticatedContext` in the ASGI scope
        under :data:`~udibo.oauth2.server.ASGI_CONTEXT_KEY`, its body
        untouched. The ``Set-Cookie`` headers a refresh leaves are added to
        ``app``'s response.

        A WebSocket handshake is checked the same way, except that one with a
        session cookie must come from the application's origin (``Origin`` or
        ``Sec-Fetch-Site``) in place of the CSRF header a browser cannot send
        on it. A refused handshake is answered over the
        ``websocket.http.response`` extension where the server has it, and
        closed (code 1008) otherwise. Lifespan events pass through.

        When a refresh produces a session cookie no browser keeps, the request
        is answered ``500`` with the cookie cleared (a WebSocket is closed with
        code 1011) and :class:`SessionCookieTooLargeError` then propagates, so
        the server logs it; an error handler must not answer again.

        Raises:
            ValueError: When the BFF was built without a ``resource_server``.

        """
        server = self._require_resource_server("protect")
        required = _scope_of(scope)

        async def check(request: Request, websocket: bool) -> BffAuthentication:
            return await self._authenticate(request, required, websocket=websocket)

        malformed = server.handle_auth_error(InvalidRequestError("malformed request"))
        return ProtectMiddleware(app, check, server, malformed)

    def require_scope(self, app: ASGIApp, scope: Scope | str, /) -> ASGIApp:
        """Wrap an ASGI app, inside :meth:`protect`, so its requests need ``scope``.

        The per-route companion to :meth:`protect` for routes that need
        different scopes: it reads the context ``protect`` left without checking
        the token again, and answers the resource server's
        ``insufficient_scope`` challenge when the token lacks ``scope``.

        Raises:
            ValueError: When the BFF was built without a ``resource_server``.
            RuntimeError: Per request, when no ``protect`` ran first.

        """
        server = self._require_resource_server("require_scope")
        required = _scope_of(scope)
        if required is None:
            raise TypeError("Bff.require_scope() needs a scope")
        return RequireScopeMiddleware(app, server, required)

    def attach_token(self, app: ASGIApp, /) -> ASGIApp:
        """Wrap an ASGI app so a request with a session reaches it with ``Authorization: Bearer``.

        For composing with a guard that reads the token from the header, such
        as :meth:`ResourceServer.asgi_middleware
        <udibo.oauth2.server.ResourceServer.asgi_middleware>`; prefer
        :meth:`protect`. The session's access token is refreshed first when it
        expires within ``refresh_skew``. A request that already carries
        ``Authorization: Bearer`` passes untouched and its session is not read.
        One with no live session passes without the header, for the guard to
        refuse. A request with a session cookie must pass the CSRF check
        (``403``), and one whose tokens cannot be refreshed is answered
        ``502``. The ``Set-Cookie`` headers a refresh leaves are added to
        ``app``'s response. WebSocket and lifespan scopes pass through
        untouched: a WebSocket gets no token, so its guard refuses it.

        A refresh whose session cookie no browser keeps is answered ``500``
        with the cookie cleared before :class:`SessionCookieTooLargeError`
        propagates.
        """

        async def attach(request: Request) -> tuple[Request | Response, tuple[str, ...]]:
            jar = CookieJar.from_request(request)
            outcome = await self._attach(request, jar)
            return outcome, jar.set_cookie_headers

        return AttachTokenMiddleware(app, attach, _MALFORMED)

    def proxy(
        self,
        target: str,
        /,
        *,
        strip_prefix: str | None = None,
        forward_headers: Iterable[str] | None = None,
        retry_on_401: bool = True,
        transport: HttpTransport | None = None,
        limits: HttpLimits = DEFAULT_PROXY_LIMITS,
        max_request_bytes: int = DEFAULT_PROXY_MAX_REQUEST_BYTES,
    ) -> BffProxy:
        """Forward requests to a separate resource server with the session's access token.

        The full-proxy BFF of the IETF "OAuth 2.0 for Browser-Based Apps" BCP
        section 6.1.1: tokens stay on the server and the browser only talks to
        its own origin. When the resource server runs in this process,
        :meth:`protect` is simpler and makes no outbound call. Mount the
        answer as an ASGI app on the prefix it strips, and close it at
        shutdown::

            api = bff.proxy("https://api.example.com/v1", strip_prefix="/api")
            app.mount("/api", api)  # and `await api.aclose()` in the app's lifespan

        - **Session only.** The access token comes from the session cookie,
          refreshed first when it expires within ``refresh_skew``. An inbound
          ``Authorization`` header is neither honored nor forwarded. No
          session is ``401 invalid_token``.
        - **CSRF.** A request with a session cookie must pass the same CSRF
          check as the rest of the BFF (``403``).
        - **Retry.** An upstream ``401`` with ``error="invalid_token"`` is
          retried once after a refresh, when the session has a refresh token
          and the request has no body. A refresh the authorization server
          refuses clears the session and answers ``401``; one that cannot
          complete leaves the session and answers ``502
          temporarily_unavailable``. Turn it off with ``retry_on_401=False``.
        - **Headers.** Only :data:`DEFAULT_PROXY_FORWARD_HEADERS` (or
          ``forward_headers``) go upstream; the cookie, ``Authorization``,
          ``Host``, the CSRF header and hop-by-hop headers never do. Coming
          back, ``Set-Cookie`` and hop-by-hop headers are dropped,
          ``Location`` and ``Content-Location`` are rewritten into the mount,
          and the answer is marked ``Cache-Control: private``,
          ``Vary: Cookie`` and ``X-Content-Type-Options: nosniff``.
        - **Bodies are buffered**, up to ``max_request_bytes`` inbound and
          ``limits.max_response_bytes`` back. Upstream redirects are returned,
          never followed.

        An unreachable, slow or oversized upstream is ``502
        temporarily_unavailable``; a path segment with a malformed escape or a
        hidden ``..`` is ``400 invalid_request``. ``TRACE``, ``TRACK`` and
        ``CONNECT`` are answered ``405`` and never sent, so an upstream that
        echoes a request cannot hand the token back.

        Args:
            target: The upstream base URL. It is fixed here and never derived
                from the request; query parameters on it replace inbound ones
                of the same name.
            strip_prefix: The mount prefix removed from the request path
                before it is appended to ``target``.
            forward_headers: The request headers forwarded, replacing
                :data:`DEFAULT_PROXY_FORWARD_HEADERS`; matched without case.
            retry_on_401: Retry once after an ``invalid_token`` challenge.
            transport: Sends the upstream request. By default the proxy makes
                an :class:`~udibo.oauth2.transport.AiohttpTransport`, which
                refuses private addresses: pass one built with
                ``allow_private_network=True`` for an internal API.
            limits: The upstream deadline and response size.
            max_request_bytes: The largest request body the ASGI app reads.

        Raises:
            ValueError: When ``target`` is not an absolute http or https URL,
                or a size is not positive.
            TypeError: When an option has the wrong type.

        """
        base = (
            parse_url(target)
            if isinstance(target, str)  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            else None
        )
        if base is None or base.protocol not in ("http:", "https:"):
            raise ValueError("Bff.proxy() target must be an absolute http or https URL")
        if isinstance(forward_headers, str):
            raise TypeError("Bff.proxy() forward_headers must be a list of names, not one str")
        names = None if forward_headers is None else tuple(forward_headers)
        if names is not None and not all(
            isinstance(name, str)  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            for name in names
        ):
            raise TypeError("Bff.proxy() forward_headers must hold str names")
        _check_option_types(strip_prefix=(strip_prefix, str))
        if not isinstance(retry_on_401, bool):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("Bff.proxy() retry_on_401 must be a bool")
        if not isinstance(limits, HttpLimits):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("Bff.proxy() limits must be an HttpLimits")
        if transport is not None and not callable(getattr(transport, "send", None)):
            raise TypeError("Bff.proxy() transport must be an HttpTransport")
        if not _is_positive_int(max_request_bytes):
            raise ValueError("Bff.proxy() max_request_bytes must be a positive int")
        owned = AiohttpTransport() if transport is None else None
        route = ProxyRoute(
            base=base,
            strip_prefix=strip_prefix,
            allowed_headers=resolve_forward_headers(
                names, None if self._csrf is None else self._csrf.header_name
            ),
            retry_on_401=retry_on_401,
            transport=owned or cast("HttpTransport", transport),
            limits=limits,
        )

        async def handle(request: Request) -> Response:
            jar = CookieJar.from_request(request)
            response = await self._proxy(route, request, jar)
            return _with_set_cookies(response, jar.set_cookie_headers)

        return BffProxy(handle, owned_transport=owned, max_request_bytes=max_request_bytes)

    async def _proxy(self, route: ProxyRoute, request: Request, jar: CookieJar) -> Response:
        refusal = self._proxy_refusal(request, jar)
        if refusal is not None:
            return refusal
        try:
            url = resolve_proxy_url(route.base, request.url, route.strip_prefix)
        except ProxyPathError:
            return _token_error(400, "invalid_request", "invalid proxy path")
        resolution = await self._proxy_session(request, jar)
        if isinstance(resolution, Response):
            return resolution
        upstream = await self._send_upstream(route, request, url, resolution)
        if upstream is None:
            return _UPSTREAM_FAILED
        can_retry = (
            route.retry_on_401 and not request.body and resolution.data.refresh_token is not None
        )
        if can_retry and is_invalid_token_challenge(upstream):
            return await self._retry_upstream(route, request, jar, url, resolution)
        return route.downstream_response(request, upstream, url)

    def _proxy_refusal(self, request: Request, jar: CookieJar) -> Response | None:
        if request.method.upper() in _UNPROXIED_METHODS:
            return _METHOD_NOT_PROXIED
        if self._csrf_refused(request, jar):
            return self._csrf_reject()
        return None

    async def _proxy_session(self, request: Request, jar: CookieJar) -> _Entry | Response:
        resolution = await self._resolve_session_entry(request, jar)
        if resolution == "unavailable":
            return _TEMPORARILY_UNAVAILABLE
        if resolution == "anonymous":
            return _token_error(401, "invalid_token", "no active session")
        return resolution

    async def _retry_upstream(
        self, route: ProxyRoute, request: Request, jar: CookieJar, url: URL, entry: _Entry
    ) -> Response:
        outcome = await self._refresh_session_entry(request, jar, entry)
        if outcome == "revoked":
            return _token_error(401, "invalid_token", "session refresh failed")
        if outcome == "unavailable":
            return _TEMPORARILY_UNAVAILABLE
        upstream = await self._send_upstream(route, request, url, outcome)
        if upstream is None:
            return _UPSTREAM_FAILED
        return route.downstream_response(request, upstream, url)

    @staticmethod
    async def _send_upstream(
        route: ProxyRoute, request: Request, url: URL, entry: _Entry
    ) -> Response | None:
        outbound = route.upstream_request(request, url, entry.data.tokens.access_token.expose())
        try:
            return await route.transport.send(outbound, route.limits)
        except TransportError as error:
            _LOGGER.warning("Bff.proxy upstream request failed: %s", type(error).__name__)
            return None

    def _require_resource_server(self, method: str) -> ResourceServer[Any, Any]:
        if self._resource_server is None:
            raise ValueError(
                f"Bff.{method}() requires a resource_server option. Either pass one to the "
                "constructor or compose the ASGI middleware manually: "
                "bff.attach_token(resource_server.asgi_middleware(app))."
            )
        return self._resource_server

    async def _session_request(
        self, request: Request, jar: CookieJar, *, websocket: bool = False
    ) -> Request | Response:
        """The request to authenticate, or a refusal.

        It is ``request`` itself when it carries a bearer token, otherwise one
        carrying the session's access token. A browser cannot add a header to a
        WebSocket handshake, so a handshake with a session cookie must come from
        the application's origin instead of carrying the CSRF header.
        """
        if _has_bearer(request):
            return request
        if websocket:
            if self._handshake_refused(request, jar):
                return self._csrf_reject(needs_header=False)
        elif self._csrf_refused(request, jar):
            return self._csrf_reject()
        resolution = await self._resolve_session_entry(request, jar)
        if resolution == "unavailable":
            return _TEMPORARILY_UNAVAILABLE
        if resolution == "anonymous":
            return Request(method="GET", url=request.url, extensions=request.extensions)
        access_token = resolution.data.tokens.access_token.expose()
        return Request(
            method="GET",
            url=request.url,
            headers=_with_bearer(request, access_token),
            extensions=request.extensions,
        )

    async def _attach(self, request: Request, jar: CookieJar) -> Request | Response:
        """``request`` with the session's bearer token, untouched, or a refusal."""
        if _has_bearer(request):
            return request
        if self._csrf_refused(request, jar):
            return self._csrf_reject()
        resolution = await self._resolve_session_entry(request, jar)
        if resolution == "unavailable":
            return _TEMPORARILY_UNAVAILABLE
        if resolution == "anonymous":
            return request
        access_token = resolution.data.tokens.access_token.expose()
        return replace(request, headers=_with_bearer(request, access_token))

    def _handshake_refused(self, request: Request, jar: CookieJar) -> bool:
        return (
            self._csrf is not None
            and jar.get(self._cookie_name) is not None
            and not self._same_origin_ok(request)
        )

    def _csrf_refused(self, request: Request, jar: CookieJar) -> bool:
        return (
            self._csrf is not None
            and jar.get(self._cookie_name) is not None
            and not self._csrf_header_ok(request)
        )

    # -- refresh ---------------------------------------------------------------------

    async def _resolve_session_entry(self, request: Request, jar: CookieJar) -> _Resolution:
        cookie_value = jar.get(self._cookie_name)
        if not cookie_value:
            return "anonymous"
        data = await self._read_live_session(jar, cookie_value)
        if data is None:
            return "anonymous"
        expires_at = data.tokens.access_token_expires_at
        needs_refresh = expires_at is not None and expires_at - self._refresh_skew < (
            self._clock.now()
        )
        entry = _Entry(Secret(cookie_value), data)
        if not needs_refresh or data.refresh_token is None:
            return entry
        outcome = await self._refresh_session_entry(request, jar, entry)
        if isinstance(outcome, _Entry):
            return outcome
        return "unavailable" if outcome == "unavailable" else "anonymous"

    async def _refresh_session_entry(
        self, request: Request, jar: CookieJar, entry: _Entry
    ) -> _RefreshOutcome:
        outcome = await self._shared_refresh(entry, self._origin(request))
        if isinstance(outcome, _Entry):
            if not outcome.cookie_value.equals(entry.cookie_value):
                too_large = self._session_cookie_too_large(outcome.cookie_value.expose())
                if too_large is not None:
                    self._delete_session_cookie(jar)
                    raise SessionCookieTooLargeError(
                        too_large.size, too_large.limit, set_cookie_headers=jar.set_cookie_headers
                    )
                self._set_session_cookie(jar, outcome.cookie_value.expose())
                self._follow_recorded_session(
                    jar, entry.cookie_value.expose(), outcome.cookie_value.expose()
                )
        elif outcome == "revoked":
            self._delete_session_cookie(jar)
        return outcome

    async def _shared_refresh(self, entry: _Entry, origin: str | None) -> _RefreshOutcome:
        key = entry.cookie_value.expose()
        in_flight = self._refreshes.get(key)
        if in_flight is None:
            # A fresh context: the refresh serves every waiting request, not
            # only the one whose context variables started it.
            in_flight = asyncio.get_running_loop().create_task(
                self._refresh_unless_replaced(entry, origin), context=contextvars.Context()
            )
            self._refreshes[key] = in_flight

            def settled(done: asyncio.Future[_RefreshOutcome]) -> None:
                if self._refreshes.get(key) is done:
                    del self._refreshes[key]
                if not done.cancelled():
                    done.exception()  # retrieved, for when every waiter went away

            in_flight.add_done_callback(settled)
        # Shielded: a caller that goes away leaves the refresh running for the rest.
        return await asyncio.shield(in_flight)

    async def _refresh_unless_replaced(self, entry: _Entry, origin: str | None) -> _RefreshOutcome:
        memo = self._rotated
        if memo is None:
            return await self._locked_refresh(entry, origin)
        latest = entry.cookie_value.expose()
        for _ in range(_MAX_ROTATED_COOKIE_HOPS):
            successor = memo.successor(latest)
            if successor is None:
                break
            latest = successor
        if not entry.cookie_value.equals(latest):
            try:
                data = await self._store.read(latest)
            except Exception:  # noqa: BLE001 - an unreadable store keeps the session
                return "unavailable"
            return "revoked" if data is None else _Entry(Secret(latest), data)
        pending = memo.start(entry.cookie_value.expose())
        replaced_by: str | None = None
        try:
            outcome = await self._locked_refresh(entry, origin)
            if isinstance(outcome, _Entry) and not outcome.cookie_value.equals(entry.cookie_value):
                replaced_by = outcome.cookie_value.expose()
            return outcome
        finally:
            memo.finish(pending, replaced_by)

    async def _locked_refresh(self, entry: _Entry, origin: str | None) -> _RefreshOutcome:
        store = self._store
        locker = store
        if not supports_refresh_lock(locker):
            return await self._exchange_refresh(entry, origin, None)
        cookie_value = entry.cookie_value.expose()

        async def refresh(lease: RefreshLease) -> _RefreshOutcome:
            current = await store.read(cookie_value)
            if current is None:
                return "revoked"
            if _refreshed_since(entry.data, current):
                return _Entry(Secret(cookie_value), current)
            return await self._exchange_refresh(
                _Entry(Secret(cookie_value), current), origin, lease
            )

        try:
            return await locker.with_refresh_lock(cookie_value, refresh)
        except Exception:  # noqa: BLE001 - a lock that fails keeps the session
            return "unavailable"

    async def _exchange_refresh(
        self, entry: _Entry, origin: str | None, lease: RefreshLease | None
    ) -> _RefreshOutcome:
        cookie_value, data = entry.cookie_value.expose(), entry.data
        refresh_token = data.refresh_token
        if refresh_token is None:
            return "unavailable"
        try:
            result = await self._client.exchange_refresh_token(
                refresh_token, origin=origin, id_token=data.tokens.id_token
            )
            tokens = result.tokens
            if data.tokens.id_token is None and tokens.id_token is not None:
                self._check_refreshed_principal(data, tokens.id_token)
            held = self._held_id_token_claims(data)
            if tokens.id_token is None and data.tokens.id_token is not None:
                tokens = replace(tokens, id_token=data.tokens.id_token)
            refreshed = SessionData(
                tokens=tokens,
                refresh_token=result.refresh_token or refresh_token,
                user=data.user,
                sid=data.sid,
                sub=data.sub if data.sub is not None else _text_claim(held, "sub"),
                iss=data.iss if data.iss is not None else _text_claim(held, "iss"),
                created_at=data.created_at,
                updated_at=self._clock.now(),
            )
            if lease is not None:
                new_cookie_value = await lease.update(refreshed)
            else:
                new_cookie_value = await self._store.update(cookie_value, refreshed)
        except Exception as error:  # noqa: BLE001 - classified below
            return await self._after_refused_refresh(error, cookie_value, refresh_token, lease)
        return _Entry(Secret(new_cookie_value), refreshed)

    def _held_id_token_claims(self, data: SessionData) -> UserInfoClaims | None:
        if data.tokens.id_token is None or (data.sub is not None and data.iss is not None):
            return None
        try:
            return self._client.decode_id_token(data.tokens.id_token.expose())
        except ValueError:
            return None

    def _check_refreshed_principal(self, data: SessionData, id_token: Secret) -> None:
        sub = data.sub if data.sub is not None else (data.user or {}).get("sub")
        if sub is None:
            return
        claims = self._client.decode_id_token(id_token.expose())
        if claims.get("sub") != sub or (data.iss is not None and claims.get("iss") != data.iss):
            raise ServerError(
                "the refreshed id_token names another issuer or subject than the session's"
            )

    async def _after_refused_refresh(
        self,
        error: Exception,
        cookie_value: str,
        refresh_token: Secret,
        lease: RefreshLease | None,
    ) -> _RefreshOutcome:
        if not _is_revoked_grant(error):
            return "unavailable"
        current = await self._store.read(cookie_value)
        if current is not None and not same_secret(current.refresh_token, refresh_token):
            return _Entry(Secret(cookie_value), current)
        if lease is None:
            await self._destroy_session(cookie_value)
            return "revoked"
        if current is not None and not await lease.destroy(refresh_token):
            return await self._after_refused_destroy(cookie_value, refresh_token)
        if self._rotated is not None:
            self._rotated.forget(cookie_value)
        return "revoked"

    async def _after_refused_destroy(
        self, cookie_value: str, refresh_token: Secret
    ) -> _RefreshOutcome:
        current = await self._store.read(cookie_value)
        if current is None:
            return "revoked"
        if not same_secret(current.refresh_token, refresh_token):
            return _Entry(Secret(cookie_value), current)
        return "unavailable"

    def _follow_recorded_session(self, jar: CookieJar, previous: str, successor: str) -> None:
        login_state = self._login_state(jar)
        if login_state.session is None or not login_state.session.equals(previous):
            return
        login_state.session = (
            Secret(successor) if self._records_session_for_pending_sign_ins(successor) else None
        )
        self._write_login_state(jar, login_state)

    # -- shared helpers --------------------------------------------------------------

    def _safe_return_to(self, value: str | None) -> str:
        return safe_return_to(value, self._default_return_to, max_length=self._max_return_to_length)

    def _origin(self, request: Request) -> str | None:
        return None if self._resolve_origin is None else self._resolve_origin(request)

    def _app_origin(self, request: Request) -> str:
        resolved = self._origin(request)
        if resolved is not None:
            return resolved
        configured = None if self._derive_redirect_uri else self._client.redirect_uri
        origin = _origin_of(configured or request.url)
        if origin is None:
            raise ValueError("the BFF cannot tell the application's origin")
        return origin

    def _derived_redirect_uri(self, request: Request, origin: str | None) -> str | None:
        if not self._derive_redirect_uri:
            return None
        base = origin or _origin_of(request.url)
        resolved = parse_url(self._paths.callback, base) if base else None
        if resolved is None:
            raise ValueError("the BFF cannot derive the redirect URI")
        return resolved.href

    def _csrf_header_ok(self, request: Request) -> bool:
        if self._csrf is None:
            return True
        value = request.header(self._csrf.header_name)
        if self._csrf.header_value is not None:
            return value is not None and timing_safe_equal_string(value, self._csrf.header_value)
        return bool(value)

    def _same_origin_ok(self, request: Request) -> bool:
        fetch_site = request.header("sec-fetch-site")
        if fetch_site:
            return fetch_site in ("same-origin", "none")
        targets = {_origin_of(request.url), self._app_origin(request)} - {None}
        for header in ("origin", "referer"):
            value = request.header(header)
            if value:
                return _origin_of(value) in targets
        return False

    def _csrf_reject(self, *, needs_header: bool = True) -> Response:
        return _json_response(
            403,
            {
                "error": "csrf_validation_failed",
                "error_description": (
                    f"Send the {self.csrf_header_name} header. See "
                    "https://www.udibo.com/docs/oauth2/python/guides/add-sign-in"
                    if needs_header
                    else "Missing or invalid CSRF header on a credentialed request."
                ),
            },
        )

    def _auth_requests(self, jar: CookieJar) -> AuthRequestStorage:
        storage = self._auth_request_storage.for_request(jar)
        if storage is None:  # pyright: ignore[reportUnnecessaryComparison] - checked at runtime
            raise TypeError("Bff auth_request_storage.for_request(cookies) returned no storage.")
        return storage

    def _is_beyond_session_max_age(self, data: SessionData) -> bool:
        if self._session_mode is not SessionMode.OWN or data.created_at <= _EPOCH:
            return False
        return self._clock.now() - data.created_at > self._session_max_age

    async def _read_live_session(self, jar: CookieJar, cookie_value: str) -> SessionData | None:
        data = await self._store.read(cookie_value)
        if data is None:
            return None
        if not self._is_beyond_session_max_age(data):
            return data
        await self._destroy_session(cookie_value)
        self._delete_session_cookie(jar)
        return None

    async def _destroy_session(self, cookie_value: str) -> None:
        if self._rotated is not None:
            self._rotated.forget(cookie_value)
        await self._store.destroy(cookie_value)

    def _set_session_cookie(self, jar: CookieJar, value: str) -> None:
        set_cookie(jar, self._cookie_name, value, self._cookie_attributes, self._cookie_max_age)

    def _delete_session_cookie(self, jar: CookieJar) -> None:
        delete_cookie(jar, self._cookie_name, self._cookie_attributes)

    def _session_cookie_too_large(self, cookie_value: str) -> SessionCookieTooLargeError | None:
        size = len(self._cookie_name) + 1 + _encoded_length(cookie_value)
        if size > _MAX_SESSION_COOKIE_NAME_VALUE_BYTES:
            return SessionCookieTooLargeError(size, _MAX_SESSION_COOKIE_NAME_VALUE_BYTES)
        return None

    def _login_state(self, jar: CookieJar) -> _LoginState:
        state = _LoginState(hashes=[])
        value = jar.get(self._login_state_cookie_name)
        if not value:
            return state
        for part in value.split(_LOGIN_STATE_SEPARATOR):
            if part.startswith(_LOGIN_STATE_SESSION_PREFIX):
                session = _decode_recorded_session(part)
                if session is not None and not is_secret_placeholder(session):
                    state.session = Secret(session)
            elif part:
                state.hashes.append(part)
        return state

    def _write_login_state(self, jar: CookieJar, state: _LoginState) -> None:
        if not state.hashes:
            delete_cookie(jar, self._login_state_cookie_name, self._login_state_attributes)
            return
        parts = state.hashes[-_MAX_PENDING_LOGIN_STATES:]
        if state.session is not None:
            parts.append(_encode_recorded_session(state.session.expose()))
        set_cookie(
            jar,
            self._login_state_cookie_name,
            _LOGIN_STATE_SEPARATOR.join(parts),
            self._login_state_attributes,
            timedelta(seconds=_seconds(self._login_state_ttl)),
        )

    def _records_session_for_pending_sign_ins(self, cookie_value: str) -> bool:
        return (
            self._session_mode is SessionMode.OWN
            and not isinstance(self._store, EncryptedCookieSessionStore)
            and self._cookie_attributes.same_site is SameSite.STRICT
            and self._cookie_max_age is not None
            and utf16_length(cookie_value) <= _MAX_RECORDED_SESSION_ID_LENGTH
        )

    async def _session_to_replace(self, jar: CookieJar) -> Secret | None:
        if self._session_mode is not SessionMode.OWN or isinstance(
            self._store, EncryptedCookieSessionStore
        ):
            return None
        inbound = jar.get(self._cookie_name)
        if not inbound or utf16_length(inbound) > _MAX_RECORDED_SESSION_ID_LENGTH:
            return None
        try:
            found = await self._store.read(inbound)
        except Exception:  # noqa: BLE001 - an unreadable session is still replaced
            return Secret(inbound)
        return Secret(inbound) if found is not None else None

    def _signed_in_state(self, data: SessionData) -> SessionState:
        expires_at = data.tokens.access_token_expires_at
        expires_in: int | None = None
        if expires_at is not None:
            seconds = (expires_at - self._clock.now()) / timedelta(seconds=1)
            expires_in = max(0, math.floor(seconds + 0.5))
        return SessionState(
            is_authenticated=True,
            user=data.user,
            session_expires_in=expires_in,
            logout_url=self._paths.logout,
        )

    # -- routes ----------------------------------------------------------------------

    async def _login(self, request: Request, jar: CookieJar) -> Response:
        query = _query(request)
        return_to = self._safe_return_to(query.get("return_to"))
        origin = self._origin(request)
        requested = _requested_params(self._extra, query)
        controls: dict[str, object] = {
            "max_age": self._extra.max_age,
            "scope_forwarded": self._extra.scope_forwarded,
        }
        replaces = await self._session_to_replace(jar)
        if replaces is not None:
            controls["replaces_session"] = replaces
        storage = _RecordingStorage(self._auth_requests(jar), controls)
        redirect_uri = self._derived_redirect_uri(request, origin)
        try:
            redirect = await self._client.login(
                return_to=return_to,
                scope=requested.scope if requested.scope is not None else self._scope,
                origin=origin,
                prompt=requested.prompt,
                extra_params=requested.extra,
                redirect_uri=redirect_uri,
                auth_request_storage=storage,
            )
        except Exception as error:
            # An error the authorization server caused reaches the browser as a
            # server_error carrying it as the cause, never its status or text.
            raise to_oauth2_error(error) from error
        state = self._login_state(jar)
        state.hashes.append(sha256_hash(redirect.state))
        self._write_login_state(jar, state)
        return _redirect(redirect.url)

    async def _fail(self, request: Request, error: BffCallbackError) -> Response:
        if self._callback_error is None:
            return _refused(error.error, error.error_description)
        answer = self._callback_error(request, error)
        return await answer if inspect.isawaitable(answer) else answer

    async def _issuer_refusal(self, request: Request, query: Form) -> BffCallbackError | None:
        try:
            await self._client.verify_authorization_response_issuer(
                list(query.pairs), origin=self._origin(request)
            )
        except Exception as cause:  # noqa: BLE001 - every failure refuses the callback
            if isinstance(cause, OAuth2Error) and is_issuer_refusal(cause):
                return BffCallbackError(
                    error="invalid_request",
                    error_description=cause.message,
                    cause=cause,
                )
            unreachable = isinstance(cause, OAuth2Error) and cause.code == "temporarily_unavailable"
            return BffCallbackError(
                error="temporarily_unavailable" if unreachable else "server_error",
                error_description="the authorization response issuer could not be checked",
                cause=cause,
            )
        return None

    async def _callback(self, request: Request, jar: CookieJar) -> Response:
        query = _query(request)
        refusal = await self._issuer_refusal(request, query)
        if refusal is None:
            refusal = self._callback_query_refusal(query)
        if refusal is not None:
            return await self._fail(request, refusal)
        code, state = query.get("code") or "", query.get("state") or ""
        login_state = self._login_state(jar)
        matched = _timing_safe_match_index(login_state.hashes, sha256_hash(state))
        if matched is None:
            return await self._fail(
                request,
                BffCallbackError(
                    error="invalid_request",
                    error_description="state was not started in this browser",
                ),
            )
        outcome = _LoginState(
            [h for index, h in enumerate(login_state.hashes) if index != matched],
            login_state.session,
        )
        try:
            return_to = await self._sign_in(
                request, jar, code=code, state=state, login_state=login_state, outcome=outcome
            )
        except Exception as cause:  # noqa: BLE001 - every failure refuses the callback
            self._write_login_state(jar, outcome)
            return await self._fail(request, _callback_failure(cause))
        self._write_login_state(jar, outcome)
        return _redirect(self._safe_return_to(return_to))

    @staticmethod
    def _callback_query_refusal(query: Form) -> BffCallbackError | None:
        refused = query.get("error")
        if refused:
            return BffCallbackError(
                error=refused if refused in _AUTHORIZATION_RESPONSE_ERRORS else "invalid_request",
                error_description=_AUTHORIZATION_REFUSED,
            )
        if not query.get("code") or not query.get("state"):
            return BffCallbackError(error="invalid_request", error_description="missing code/state")
        return None

    async def _sign_in(
        self,
        request: Request,
        jar: CookieJar,
        *,
        code: str,
        state: str,
        login_state: _LoginState,
        outcome: _LoginState,
    ) -> str | None:
        """Exchange the code and store the session; returns the recorded ``return_to``.

        ``outcome.session`` tracks the session the login-state cookie records,
        so a failure part way writes what is still true.
        """
        origin = self._origin(request)
        exchanged = await self._client.exchange_authorization_code(
            code,
            state,
            origin=origin,
            redirect_uri=self._derived_redirect_uri(request, origin),
            auth_request_storage=self._auth_requests(jar),
        )
        id_token_value = exchanged.raw.get("id_token")
        id_token = id_token_value if isinstance(id_token_value, str) and id_token_value else None
        claims: UserInfoClaims | None = None
        if id_token is not None:
            with contextlib.suppress(ValueError):
                claims = self._client.decode_id_token(id_token)
        self._check_auth_time(exchanged, id_token is not None, claims)
        sid_claim = claims.get("sid") if claims is not None else None
        sub_claim = claims.get("sub") if claims is not None else None
        iss_claim = claims.get("iss") if claims is not None else None
        user = claims
        if self._resolve_user is not None:
            resolved = self._resolve_user(exchanged.tokens, user)
            user = await resolved if inspect.isawaitable(resolved) else resolved
        now = self._clock.now()
        data = SessionData(
            tokens=exchanged.tokens,
            refresh_token=exchanged.refresh_token,
            user=user,
            sid=Secret(sid_claim) if isinstance(sid_claim, str) else None,
            sub=sub_claim if isinstance(sub_claim, str) else None,
            iss=iss_claim if isinstance(iss_claim, str) else None,
            created_at=now,
            updated_at=now,
        )
        inbound = jar.get(self._cookie_name)
        existing = inbound if self._session_mode is SessionMode.SHARED else None
        if not existing:
            replaced = dict.fromkeys(
                [
                    inbound,
                    None
                    if exchanged.replaces_session is None
                    else exchanged.replaces_session.expose(),
                    login_state.session.expose()
                    if self._session_mode is SessionMode.OWN and login_state.session is not None
                    else None,
                ]
            )
            for value in replaced:
                if value:
                    await self._destroy_session(value)
            outcome.session = None
        cookie_value = (
            await self._store.update(existing, data) if existing else await self._store.create(data)
        )
        if cookie_value != existing:
            too_large = self._session_cookie_too_large(cookie_value)
            if too_large is not None:
                if not existing:
                    await self._destroy_session(cookie_value)
                raise too_large
            self._set_session_cookie(jar, cookie_value)
        if not existing and self._records_session_for_pending_sign_ins(cookie_value):
            outcome.session = Secret(cookie_value)
        return exchanged.return_to

    def _check_auth_time(
        self, exchanged: ExchangeResult, has_id_token: bool, claims: UserInfoClaims | None
    ) -> None:
        if exchanged.max_age is ABSENT:
            max_age, scope_forwarded = self._extra.max_age, self._extra.scope_forwarded
        else:
            max_age, scope_forwarded = _recorded_controls(exchanged)
        if max_age is None or not (has_id_token or scope_forwarded):
            return
        shortfall = _auth_time_shortfall(claims, max_age, self._clock.now())
        if shortfall is not None:
            raise _CallbackRefusalError(
                BffCallbackError(error="login_required", error_description=shortfall)
            )

    async def _logout(self, request: Request, jar: CookieJar) -> Response:
        cookie_value = jar.get(self._cookie_name)
        if cookie_value and self._csrf is not None:
            ok = (
                self._same_origin_ok(request)
                if request.method == "GET"
                else self._csrf_header_ok(request)
            )
            if not ok:
                return self._csrf_reject(needs_header=request.method != "GET")
        id_token: Secret | None = None
        if cookie_value:
            data = await self._store.read(cookie_value)
            if data is not None:
                id_token = data.tokens.id_token
                if data.refresh_token is not None:
                    # The local sign-out happens whether or not the server revokes.
                    with contextlib.suppress(Exception):
                        await self._client.revoke(
                            data.refresh_token,
                            token_type_hint="refresh_token",  # noqa: S106 - a hint, not a secret
                        )
            await self._destroy_session(cookie_value)
            self._delete_session_cookie(jar)
        return_to = self._safe_return_to(_query(request).get("return_to"))
        status = 302 if request.method == "GET" else 303
        if self._rp_initiated_logout:
            end_session = self._client.end_session_endpoint
            if end_session:
                origin = self._app_origin(request)
                url = parse_url(end_session, origin)
                post_logout = parse_url(return_to, origin)
                if url is None or post_logout is None:
                    raise ValueError("the end_session_endpoint is not a URL")
                params = URLSearchParams(
                    url.search[1:] if url.search.startswith("?") else url.search
                )
                if id_token is not None:
                    params.set("id_token_hint", id_token.expose())
                params.set("client_id", self._client.client_id)
                params.set("post_logout_redirect_uri", post_logout.href)
                url.search = str(params)
                return _redirect(url.href, status)
            self._warn_logout_is_local_only()
        return _redirect(return_to, status)

    def _warn_logout_is_local_only(self) -> None:
        if self._warned_logout_is_local_only:
            return
        self._warned_logout_is_local_only = True
        _LOGGER.warning(
            "rp_initiated_logout is enabled but no end_session endpoint is known, so logout only "
            "clears this app's session: the identity provider's stays alive and the next sign-in "
            "will be silent. Give the client an issuer so discovery can find the endpoint, or "
            "set endpoints.end_session explicitly."
        )

    async def _session(self, request: Request, jar: CookieJar) -> Response:
        cookie_value = jar.get(self._cookie_name)
        if not cookie_value:
            return _json_response(200, {"isAuthenticated": False, "user": None})
        if self._csrf is not None and not self._csrf_header_ok(request):
            return self._csrf_reject()
        data = await self._read_live_session(jar, cookie_value)
        if data is None:
            return _json_response(200, {"isAuthenticated": False, "user": None})
        state = self._signed_in_state(data)
        return _json_response(
            200,
            {
                "isAuthenticated": True,
                "user": state.user,
                "sessionExpiresIn": state.session_expires_in,
                "logoutUrl": state.logout_url,
            },
        )

    async def _backchannel_logout(
        self, request: Request, options: BackchannelLogoutOptions
    ) -> Response:
        no_store = (("cache-control", "no-store"),)
        if len(request.body) > options.max_body_bytes:
            response = _refused("invalid_request", "request body is too large")
            return replace(response, headers=response.headers + no_store)
        logout_token: str | None = None
        media_type = (request.header("content-type") or "").split(";", 1)[0].strip(" \t").lower()
        if media_type == "application/x-www-form-urlencoded":
            logout_token = Form.decode(request.body.decode("utf-8", "replace")).get("logout_token")
        if not logout_token:
            response = _refused("invalid_request", "missing logout_token")
            return replace(response, headers=response.headers + no_store)
        subject: BackchannelLogoutSubject | None
        try:
            verify = options.verify_logout_token
            if verify is None:
                subject = await self._client.verify_logout_token(logout_token)
            else:
                answer = verify(logout_token)
                subject = await answer if inspect.isawaitable(answer) else answer
        except Exception:  # noqa: BLE001 - any failure refuses the token
            subject = None
        if (
            not isinstance(subject, BackchannelLogoutSubject)
            or (subject.sub is None and subject.sid is None)
            or (subject.sid is not None and subject.sid.is_empty)
        ):
            response = _refused("invalid_request", "invalid logout_token")
            return replace(response, headers=response.headers + no_store)
        store = self._store
        if not supports_backchannel_logout(store):
            response = _refused("not_supported", "the session store cannot end sessions by logout")
            return replace(response, headers=response.headers + no_store)
        refused = (
            None
            if options.replay_store is None
            else await _spend_logout_token(options.replay_store, logout_token)
        )
        if refused is not None:
            response = _refused("invalid_request", refused)
            return replace(response, headers=response.headers + no_store)
        await store.destroy_by_logout(
            sub=subject.sub, sid=None if subject.sid is None else subject.sid.expose()
        )
        return Response(status=200, headers=no_store)

    def __repr__(self) -> str:
        return f"Bff(cookie_name={self._cookie_name!r}, paths={self._paths!r})"


async def answer_route(bff: Bff, request: Request, /) -> Response | None:
    """Answer ``request`` on the BFF's routes, an :class:`OAuth2Error` as problem JSON.

    For adapters: as Hono answers an HTTPException a route throws, except that
    an upstream error (one a callback hook re-raised) becomes ``server_error``
    and headers are kept as ``spec/errors.yaml`` allows. The error is logged.
    """
    try:
        return await bff.handle(request)
    except OAuth2Error as raised:
        _LOGGER.warning("BFF route failed: %s", type(raised).__name__, exc_info=raised)
        error = to_oauth2_error(raised)
        return Response(status=error.status, headers=error.headers, body=error.to_bytes())


def _text_claim(claims: UserInfoClaims | None, name: str) -> str | None:
    value = None if claims is None else claims.get(name)
    return value if isinstance(value, str) else None

"""Signing keys, the providers that hold them, JWT signing and the JWT access token generator.

Ported from ``typescript/src/server/signing-keys.ts``. The JWS primitives are
synchronous (see ``PORTING.md``); the providers, the token generator and the
size check are asynchronous like the services they plug into.
"""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Final, Protocol

from udibo.oauth2._crypto.jose import (
    SIGNING_ALGORITHMS,
    JwkError,
    SigningAlgorithm,
    SigningKey,
    export_signing_key_jwk,
    generate_signing_key,
    import_signing_key_jwk,
    sign_jwt,
    verify_jwt,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_seconds
from udibo.oauth2.crypto import random_token
from udibo.oauth2.errors import ServerError
from udibo.oauth2.models import AccessTokenFormat, AuthenticationContext, Client, User
from udibo.oauth2.scope import Scope
from udibo.oauth2.server._claims import actor_json, resolve
from udibo.oauth2.server._signing import (
    DEFAULT_SIGNING_ALGORITHMS,
    client_signing_key,
    signing_algorithms_of,
)
from udibo.oauth2.server._token_budget import (
    assert_token_within_budget,
    check_token_budget,
    format_bytes,
)
from udibo.oauth2.server.grants.grant import subject_of
from udibo.oauth2.server.services import AccessTokenRequest, RefreshTokenRequest, TokenGenerator

__all__ = [
    "DEFAULT_MAX_ACCESS_TOKEN_BYTES",
    "DEFAULT_MAX_ID_TOKEN_BYTES",
    "DEFAULT_SIGNING_ALGORITHMS",
    "SIGNING_ALGORITHMS",
    "ClientTokenSizes",
    "JwkError",
    "RotatingSigningKeyProvider",
    "SigningAlgorithm",
    "SigningKey",
    "SigningKeyProvider",
    "StaticSigningKeyProvider",
    "TokenSize",
    "UserClaims",
    "check_client_token_sizes",
    "export_signing_key_jwk",
    "generate_signing_key",
    "import_signing_key_jwk",
    "jwt_token_generator",
    "sign_jwt",
    "signing_algorithms_of",
    "verify_jwt",
]

DEFAULT_MAX_ID_TOKEN_BYTES: Final = 3900
"""The default ID token budget: it must fit a URL fragment or a cookie with room to spare."""

DEFAULT_MAX_ACCESS_TOKEN_BYTES: Final = 7900
"""The default JWT access token budget: it must fit an 8 KB request header line."""

_PLACEHOLDER_ID: Final = "00000000-0000-0000-0000-000000000000"
_PLACEHOLDER_43: Final = "x" * 43


class SigningKeyProvider(Protocol):
    """Supplies the key to sign with and the public keys to publish.

    A provider may also have a ``signing_algorithms`` attribute: the
    algorithms it holds a current key for. Without one it signs with ES256.
    """

    async def get_signing_key(self, alg: SigningAlgorithm | None = None, /) -> SigningKey:
        """The current key for ``alg``, or for the provider's first algorithm."""
        ...

    async def get_public_jwks(self) -> Mapping[str, Sequence[Mapping[str, object]]]:
        """The JWK Set to publish: ``{"keys": [...]}``, previous keys included."""
        ...


def _current_keys_by_algorithm(keys: Iterable[SigningKey]) -> dict[SigningAlgorithm, SigningKey]:
    listed = list(keys)
    if not listed:
        raise ValueError("at least one signing key is required")
    by_algorithm: dict[SigningAlgorithm, SigningKey] = {}
    kids: set[str] = set()
    for key in listed:
        if not isinstance(key, SigningKey):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError(f"a signing key must be a SigningKey, got {type(key).__name__}")
        if key.kid in kids:
            raise ValueError(
                f"two current signing keys share the kid {key.kid}: give each key its own kid"
            )
        kids.add(key.kid)
        if key.alg in by_algorithm:
            raise ValueError(
                f"more than one current {key.alg} signing key: keep one current key "
                "per algorithm and publish retired ones as previous keys"
            )
        by_algorithm[key.alg] = key
    return by_algorithm


def _select_signing_key(
    keys: Mapping[SigningAlgorithm, SigningKey], alg: SigningAlgorithm | None
) -> SigningKey:
    key = next(iter(keys.values())) if alg is None else keys.get(alg)
    if key is None:
        raise LookupError(f"no current {alg} signing key")
    return key


class StaticSigningKeyProvider:
    """Signs with fixed keys, one current key per algorithm, and publishes them.

    The first key's algorithm is the default.
    """

    __slots__ = ("_keys",)

    def __init__(self, keys: Iterable[SigningKey]) -> None:
        """Hold ``keys``.

        Raises:
            ValueError: For no keys, a repeated kid, or two keys of one algorithm.
            TypeError: For an item that is not a ``SigningKey``.

        """
        self._keys = _current_keys_by_algorithm(keys)

    @property
    def signing_algorithms(self) -> tuple[SigningAlgorithm, ...]:
        """The algorithms a current key is held for, the default first."""
        return tuple(self._keys)

    async def get_signing_key(self, alg: SigningAlgorithm | None = None, /) -> SigningKey:
        """The key for ``alg``, or the first key.

        Raises:
            LookupError: When no key is held for ``alg``.

        """
        return _select_signing_key(self._keys, alg)

    async def get_public_jwks(self) -> dict[str, list[dict[str, str]]]:
        """``{"keys": [...]}`` with each key's public JWK, as fresh plain dicts."""
        return {"keys": [dict(key.public_jwk) for key in self._keys.values()]}


class RotatingSigningKeyProvider:
    """Signs with the current keys and also publishes previous ones.

    Publishing a retired key keeps tokens it signed verifiable until they
    expire; a key published before it signs lets relying parties cache it
    ahead of the switch.
    """

    __slots__ = ("_current", "_public")

    def __init__(
        self, *, current: Iterable[SigningKey], previous: Iterable[SigningKey] = ()
    ) -> None:
        """Hold ``current`` (one per algorithm, the default first) and ``previous``.

        Raises:
            ValueError: For no current key, a repeated current kid, two
                current keys of one algorithm, or a previous key that reuses
                a published kid for other key material.
            TypeError: For an item that is not a ``SigningKey``.

        """
        self._current = _current_keys_by_algorithm(current)
        published: dict[str, Mapping[str, str]] = {}
        for key in (*self._current.values(), *previous):
            if not isinstance(key, SigningKey):  # pyright: ignore[reportUnnecessaryIsInstance]
                raise TypeError(f"a signing key must be a SigningKey, got {type(key).__name__}")
            listed = published.get(key.kid)
            if listed is None:
                published[key.kid] = key.public_jwk
            elif dict(listed) != dict(key.public_jwk):
                raise ValueError(
                    f"a previous signing key reuses the kid {key.kid} for another key: "
                    "give each key its own kid"
                )
        self._public: tuple[Mapping[str, str], ...] = tuple(published.values())

    @property
    def signing_algorithms(self) -> tuple[SigningAlgorithm, ...]:
        """The algorithms a current key is held for, the default first."""
        return tuple(self._current)

    async def get_signing_key(self, alg: SigningAlgorithm | None = None, /) -> SigningKey:
        """The current key for ``alg``, or the first current key.

        Raises:
            LookupError: When no current key is held for ``alg``.

        """
        return _select_signing_key(self._current, alg)

    async def get_public_jwks(self) -> dict[str, list[dict[str, str]]]:
        """``{"keys": [...]}``: the current keys, then the previous ones not already listed."""
        return {"keys": [dict(jwk) for jwk in self._public]}


class UserClaims(Protocol):
    """Extra claims for a user's JWT access token: plain or coroutine function."""

    def __call__(
        self,
        user: Any,
        scope: Scope | None,
        client: Any,
        authentication_context: AuthenticationContext | None,
        /,
    ) -> Mapping[str, object] | Awaitable[Mapping[str, object]]:
        """Claims to add; the registered claims always win."""
        ...


def _audience_of(resource: str | None, audience: str | None, client_id: str) -> str:
    if resource is not None:
        return resource
    if audience is not None:
        return audience
    return client_id


class _JwtTokenGenerator:
    __slots__ = (
        "_audience",
        "_clock",
        "_issuer",
        "_lifetime",
        "_max_token_bytes",
        "_signing_keys",
        "_user_claims",
    )

    def __init__(
        self,
        *,
        signing_keys: SigningKeyProvider,
        issuer: str,
        audience: str | None,
        lifetime: timedelta,
        max_token_bytes: float,
        clock: Clock,
        user_claims: UserClaims | None,
    ) -> None:
        self._signing_keys = signing_keys
        self._issuer = issuer
        self._audience = audience
        self._lifetime = lifetime
        self._max_token_bytes = max_token_bytes
        self._clock = clock
        self._user_claims = user_claims

    async def generate_access_token(self, request: AccessTokenRequest[Client, User], /) -> str:
        client, user = request.client, request.user
        if client.access_token_format == AccessTokenFormat.OPAQUE:
            return random_token()
        key = await client_signing_key(
            self._signing_keys,
            client,
            client.access_token_signed_response_alg,
            kind="access tokens",
        )
        now = epoch_seconds(self._clock.now())
        extra: Mapping[str, object] = {}
        if user is not None and self._user_claims is not None:
            answer = await resolve(
                self._user_claims(user, request.scope, client, request.authentication_context)
            )
            if not isinstance(answer, Mapping):
                raise ServerError("user_claims must return a mapping of claims")
            extra = {str(name): value for name, value in answer.items()}  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
        lifetime = int(self._lifetime.total_seconds())
        stored_exp = (
            epoch_seconds(request.expires_at) if request.expires_at is not None else now + lifetime
        )
        payload: dict[str, object] = {
            **extra,
            "iss": self._issuer,
            "sub": subject_of(user) if user is not None else client.id,
            "client_id": client.id,
            "aud": _audience_of(request.resource, self._audience, client.id),
            "iat": now,
            "exp": min(now + lifetime, stored_exp),
            "jti": str(uuid.uuid4()),
        }
        for reserved in ("scp", "scope", "act", "cnf"):
            payload.pop(reserved, None)
        if request.scope:
            payload["scope"] = str(request.scope)
        extensions = request.extensions
        if extensions is not None and extensions.actor is not None:
            payload["act"] = actor_json(extensions.actor)
        if extensions is not None and extensions.confirmation is not None:
            payload["cnf"] = {"jkt": extensions.confirmation.jkt}
        token = sign_jwt(key, payload, {"typ": "at+jwt"})
        assert_token_within_budget(
            token,
            self._max_token_bytes,
            kind="access token",
            alg=key.alg,
            client_id=client.id,
            option="max_token_bytes",
            advice="raise max_token_bytes if every resource server accepts larger headers",
        )
        return token

    async def generate_refresh_token(self, request: RefreshTokenRequest[Client, User], /) -> str:
        return random_token()


def jwt_token_generator(
    *,
    signing_keys: SigningKeyProvider,
    issuer: str,
    audience: str | None = None,
    lifetime: timedelta = timedelta(hours=1),
    max_token_bytes: float = DEFAULT_MAX_ACCESS_TOKEN_BYTES,
    clock: Clock = SYSTEM_CLOCK,
    user_claims: UserClaims | None = None,
) -> TokenGenerator[Client, User]:
    """A generator of RFC 9068 JWT access tokens (``typ: at+jwt``) and opaque refresh tokens.

    A client whose ``access_token_format`` is ``opaque`` gets random opaque
    access tokens instead. ``sub`` is the user's id (the client's id for a
    user-less token), ``aud`` the bound resource, ``audience`` or the client
    id, and ``exp`` never past the stored expiry. ``user_claims`` adds claims
    for a user's token; the registered ones (``iss``, ``sub``, ``aud``, ...)
    and ``scope``, ``act`` and ``cnf`` always come from the token.

    Raises:
        ValueError: When ``max_token_bytes`` is not a positive number, or
            ``lifetime`` is under one second (it would sign tokens that
            are already expired).

    """
    check_token_budget(max_token_bytes, "max_token_bytes")
    if not isinstance(lifetime, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
        raise TypeError(f"lifetime must be a timedelta, got {lifetime!r}")
    if lifetime < timedelta(seconds=1):
        raise ValueError(f"lifetime must be at least one second, got {lifetime!r}")
    return _JwtTokenGenerator(
        signing_keys=signing_keys,
        issuer=issuer,
        audience=audience,
        lifetime=lifetime,
        max_token_bytes=max_token_bytes,
        clock=clock,
        user_claims=user_claims,
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenSize:
    """How large one kind of token signs to."""

    alg: SigningAlgorithm
    """The algorithm the token is signed with."""
    bytes: int
    """The token's expected length in bytes."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ClientTokenSizes:
    """The expected sizes of a client's ID token and JWT access token."""

    id_token: TokenSize | None = None
    """The client's ID token; absent when ``id_token: false`` skipped it."""
    access_token: TokenSize | None = None
    """The client's JWT access token; absent when it gets opaque tokens."""


def _assert_expected_size(
    client: Client, kind: str, size: TokenSize, budget: float, option: str
) -> None:
    if size.bytes <= budget:
        return
    raise ValueError(
        f"the {size.alg} {kind} for client {client.id} would be about {size.bytes} bytes, "
        f"over the {format_bytes(budget)}-byte {option} budget"
    )


async def check_client_token_sizes(
    client: Client,
    *,
    signing_keys: SigningKeyProvider,
    issuer: str,
    clock: Clock = SYSTEM_CLOCK,
    id_token: bool = True,
    id_token_claims: Mapping[str, object] | None = None,
    access_token_claims: Mapping[str, object] | None = None,
    subject: str | None = None,
    audience: str | None = None,
    scope: str | None = None,
    max_id_token_bytes: float = DEFAULT_MAX_ID_TOKEN_BYTES,
    max_access_token_bytes: float = DEFAULT_MAX_ACCESS_TOKEN_BYTES,
) -> ClientTokenSizes:
    """Sign sample tokens for ``client`` and check them against the budgets.

    Run it when a client is registered or its signing algorithms change, so
    a token too large for a fragment, cookie or header is refused up front
    rather than at issuance.

    Raises:
        ValueError: When a token would pass its budget, or a budget is not
            a positive number (``math.inf`` turns the check off).
        ServerError: When the provider has no key for the client's algorithm.

    """
    check_token_budget(max_id_token_bytes, "max_id_token_bytes")
    check_token_budget(max_access_token_bytes, "max_access_token_bytes")
    sub = subject if subject is not None else _PLACEHOLDER_ID
    now = epoch_seconds(clock.now())
    id_size: TokenSize | None = None
    if id_token:
        id_key = await client_signing_key(
            signing_keys, client, client.id_token_signed_response_alg, kind="ID tokens"
        )
        sample = sign_jwt(
            id_key,
            {
                "sub": sub,
                **(id_token_claims or {}),
                "iss": issuer,
                "aud": client.id,
                "iat": now,
                "exp": now + 3600,
                "nonce": _PLACEHOLDER_43,
                "auth_time": now,
            },
        )
        id_size = TokenSize(alg=id_key.alg, bytes=len(sample))
        _assert_expected_size(client, "ID token", id_size, max_id_token_bytes, "max_id_token_bytes")
    if client.access_token_format == AccessTokenFormat.OPAQUE:
        return ClientTokenSizes(id_token=id_size)
    access_key = await client_signing_key(
        signing_keys, client, client.access_token_signed_response_alg, kind="access tokens"
    )
    payload: dict[str, object] = {
        **(access_token_claims or {}),
        "iss": issuer,
        "sub": sub,
        "client_id": client.id,
        "aud": audience if audience is not None else client.id,
        "iat": now,
        "exp": now + 3600,
        "jti": _PLACEHOLDER_ID,
        "cnf": {"jkt": _PLACEHOLDER_43},
    }
    if scope:
        payload["scope"] = scope
    access_size = TokenSize(
        alg=access_key.alg, bytes=len(sign_jwt(access_key, payload, {"typ": "at+jwt"}))
    )
    _assert_expected_size(
        client, "access token", access_size, max_access_token_bytes, "max_access_token_bytes"
    )
    return ClientTokenSizes(id_token=id_size, access_token=access_size)

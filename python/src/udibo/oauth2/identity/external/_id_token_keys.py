"""The connectors' view of the shared ID token key set. Not public API.

Every refusal is an :class:`ExternalAuthError` ``PROVIDER_ERROR``; an
algorithm this package cannot verify is a ``CONFIGURATION`` error.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Sequence

from udibo.oauth2._id_token_keys import (
    DEFAULT_ID_TOKEN_ALGORITHMS,
    ID_TOKEN_JWKS_TTL,
    MAX_JWKS_KEYS,
    UNKNOWN_KID_REFETCH_INTERVAL,
    IdTokenKeySet,
    JwksUri,
    VerifiedIdToken,
    access_token_hash,
    id_token_algorithms_problem,
)
from udibo.oauth2.clock import Clock
from udibo.oauth2.crypto import timing_safe_equal_string
from udibo.oauth2.identity.external import _shared
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.presence import ABSENT
from udibo.oauth2.transport import HttpTransport

__all__ = [
    "DEFAULT_ID_TOKEN_ALGORITHMS",
    "ID_TOKEN_JWKS_TTL",
    "MAX_JWKS_KEYS",
    "UNKNOWN_KID_REFETCH_INTERVAL",
    "ProviderKeySet",
    "VerifiedIdToken",
    "access_token_hash",
    "assert_access_token_hash",
]


def ProviderKeySet(  # noqa: N802 - reads as the class it builds
    *,
    provider: str,
    label: str,
    jwks_uri: Callable[[], Awaitable[str]],
    transport: Callable[[], HttpTransport],
    clock: Clock,
    algorithms: Sequence[str] = DEFAULT_ID_TOKEN_ALGORITHMS,
    require_kid: bool = False,
) -> IdTokenKeySet:
    """A provider's JWKS through the shared key set.

    Raises:
        ExternalAuthError: ``CONFIGURATION`` for an algorithm this package
            cannot verify.

    """
    problem = id_token_algorithms_problem(algorithms)
    if problem is not None:
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.CONFIGURATION,
            f"ID token algorithm {problem}.",
        )

    def fail(message: str, cause: BaseException | None) -> Exception:
        error = ExternalAuthError(provider, ExternalAuthErrorCode.PROVIDER_ERROR, message)
        error.__cause__ = cause
        return error

    return IdTokenKeySet(
        label=label,
        source=JwksUri(
            resolve=jwks_uri,
            transport=transport,
            timeout=lambda: _shared.PROVIDER_REQUEST_TIMEOUT,
        ),
        clock=clock,
        fail=fail,
        algorithms=algorithms,
        require_kid=require_kid,
    )


def assert_access_token_hash(
    provider: str, claims: dict[str, object], response: dict[str, object]
) -> None:
    """Check an optional ID token hash against the companion access token."""
    at_hash = claims.get("at_hash", ABSENT)
    access_token = response.get("access_token")
    if at_hash is not ABSENT and not (
        isinstance(at_hash, str)
        and isinstance(access_token, str)
        and timing_safe_equal_string(at_hash, access_token_hash(access_token))
    ):
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.PROVIDER_ERROR,
            'id_token "at_hash" does not match the access token it came with (OpenID Connect '
            "Core §3.1.3.8).",
        )

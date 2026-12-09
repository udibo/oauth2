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
    SUPPORTED_ID_TOKEN_ALGORITHMS,
    UNKNOWN_KID_REFETCH_INTERVAL,
    IdTokenKeySet,
    JwksUri,
    VerifiedIdToken,
    access_token_hash,
    unsupported_id_token_algorithms,
)
from udibo.oauth2.clock import Clock
from udibo.oauth2.identity.external import _shared
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.transport import HttpTransport

__all__ = [
    "DEFAULT_ID_TOKEN_ALGORITHMS",
    "ID_TOKEN_JWKS_TTL",
    "MAX_JWKS_KEYS",
    "UNKNOWN_KID_REFETCH_INTERVAL",
    "ProviderKeySet",
    "VerifiedIdToken",
    "access_token_hash",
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
    unsupported = unsupported_id_token_algorithms(algorithms)
    if unsupported:
        raise ExternalAuthError(
            provider,
            ExternalAuthErrorCode.CONFIGURATION,
            f'ID token algorithm "{unsupported[0]}" is not supported; use '
            f"{' or '.join(SUPPORTED_ID_TOKEN_ALGORITHMS)}.",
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

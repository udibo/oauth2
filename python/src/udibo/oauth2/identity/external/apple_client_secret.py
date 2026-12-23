"""The Sign in with Apple client secret: an ES256 JWT signed with the team's ``.p8`` key."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Final

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from udibo.oauth2 import _json
from udibo.oauth2._crypto.encoding import decode_base64, encode_base64url
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, epoch_seconds
from udibo.oauth2.identity.external.errors import ExternalAuthError, ExternalAuthErrorCode
from udibo.oauth2.secret import Secret
from udibo.oauth2.text import TEXT_WHITESPACE, trim_text, utf8_encode

__all__ = [
    "APPLE_AUDIENCE",
    "APPLE_CLIENT_SECRET_MAX_TTL",
    "DEFAULT_APPLE_CLIENT_SECRET_TTL",
    "AppleClientSecretFactory",
    "create_apple_client_secret_factory",
    "generate_apple_client_secret",
]

APPLE_AUDIENCE: Final = "https://appleid.apple.com"
"""The audience of the client-secret JWT."""

APPLE_CLIENT_SECRET_MAX_TTL: Final = timedelta(seconds=15777000)
"""Apple's cap on a client secret's lifetime: six months."""

DEFAULT_APPLE_CLIENT_SECRET_TTL: Final = timedelta(seconds=15552000)
"""The default client-secret lifetime, about 180 days, under Apple's cap."""

AppleClientSecretFactory = Callable[[], Awaitable[str]]
"""Return the client-secret JWT for one token exchange; called once per exchange."""

_PEM_ARMOR: Final = re.compile(r"-----(?:BEGIN|END) [^-]+-----")
_WHITESPACE: Final = re.compile("[" + re.escape("".join(sorted(TEXT_WHITESPACE))) + "]+")


def _configuration(provider_id: str, message: str) -> ExternalAuthError:
    return ExternalAuthError(provider_id, ExternalAuthErrorCode.CONFIGURATION, message)


def _non_empty(provider_id: str, value: str, field: str) -> str:
    trimmed = trim_text(value) if isinstance(value, str) else ""  # pyright: ignore[reportUnnecessaryIsInstance]
    if not trimmed:
        raise _configuration(
            provider_id, f"Apple {field} is empty — set it from the Apple Developer console."
        )
    return trimmed


def _private_key(provider_id: str, pem: str) -> ec.EllipticCurvePrivateKey:
    body = _WHITESPACE.sub("", _PEM_ARMOR.sub("", pem))
    if not body:
        raise _configuration(
            provider_id,
            "the Apple private key (.p8) is empty. Paste the PKCS#8 PEM contents of the "
            "AuthKey_*.p8 file Apple lets you download once.",
        )
    try:
        der = decode_base64(body)
    except ValueError as error:
        raise _configuration(
            provider_id, f"the Apple private key (.p8) is not valid base64/PEM ({error})."
        ) from error
    try:
        key = serialization.load_der_private_key(der, password=None)
    except (ValueError, TypeError) as error:
        key = None
        reason = str(error) or type(error).__name__
    else:
        reason = "not an elliptic-curve key on P-256"
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise _configuration(
            provider_id,
            f"the Apple private key (.p8) could not be imported as a P-256 (ES256) key "
            f'({reason}). Confirm you downloaded a "Sign in with Apple" key and pasted it '
            "unmodified.",
        )
    return key


def _segment(value: dict[str, object]) -> str:
    return encode_base64url(utf8_encode(_json.dumps(value)))


def _check_ttl(provider_id: str, ttl: timedelta) -> int:
    seconds = ttl.total_seconds()
    if ttl <= timedelta(0) or ttl > APPLE_CLIENT_SECRET_MAX_TTL or ttl.microseconds:
        raise _configuration(
            provider_id,
            "Apple client secret TTL must be a whole number of seconds between 1 and "
            f"{int(APPLE_CLIENT_SECRET_MAX_TTL.total_seconds())} seconds (6 months); got "
            f"{seconds}.",
        )
    return int(seconds)


def generate_apple_client_secret(
    *,
    team_id: str,
    key_id: str,
    client_id: str,
    private_key: str | Secret,
    expires_in: timedelta = DEFAULT_APPLE_CLIENT_SECRET_TTL,
    provider_id: str = "apple",
    clock: Clock = SYSTEM_CLOCK,
) -> str:
    """Sign one Sign in with Apple client secret.

    An ES256 JWT with ``iss`` the team id, ``sub`` the client id (Services ID),
    ``aud`` Apple and an ``exp`` within Apple's six-month cap. In a long-lived
    process prefer :func:`create_apple_client_secret_factory`, which caches
    and renews the secret.

    Args:
        team_id: The 10-character Apple Team ID, not the App ID.
        key_id: The Key ID of the ``.p8`` signing key.
        client_id: The Services ID configured for Sign in with Apple on the
            web, not the app's bundle id.
        private_key: The PKCS#8 PEM of the ``.p8`` key; the whole
            ``-----BEGIN PRIVATE KEY-----`` block or its base64 body.
        expires_in: The secret's lifetime, a whole number of seconds up to
            :data:`APPLE_CLIENT_SECRET_MAX_TTL`.
        provider_id: The provider id in error messages.
        clock: The time source for ``iat`` and ``exp``.

    Raises:
        ExternalAuthError: ``CONFIGURATION`` naming the input when an id is
            empty, the key is not a P-256 key, or ``expires_in`` is out of range.

    """
    team = _non_empty(provider_id, team_id, "team id")
    kid = _non_empty(provider_id, key_id, "key id")
    client = _non_empty(provider_id, client_id, "client id (Services ID)")
    ttl = _check_ttl(provider_id, expires_in)
    key = _private_key(
        provider_id, private_key.expose() if isinstance(private_key, Secret) else private_key
    )
    now = epoch_seconds(clock.now())
    claims: dict[str, object] = {
        "iss": team,
        "iat": now,
        "exp": now + ttl,
        "aud": APPLE_AUDIENCE,
        "sub": client,
    }
    signing_input = f"{_segment({'alg': 'ES256', 'kid': kid})}.{_segment(claims)}"
    r, s = decode_dss_signature(key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    return f"{signing_input}.{encode_base64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def create_apple_client_secret_factory(
    *,
    team_id: str,
    key_id: str,
    client_id: str,
    private_key: str | Secret,
    expires_in: timedelta = DEFAULT_APPLE_CLIENT_SECRET_TTL,
    renew_before: timedelta = timedelta(hours=1),
    provider_id: str = "apple",
    clock: Clock = SYSTEM_CLOCK,
) -> AppleClientSecretFactory:
    """Return a client-secret source that signs once, caches, and renews before expiry.

    The secret is re-signed once the cached one is within ``renew_before``
    of expiring, so a long-lived connector never presents an expired secret.
    The key material is checked on the first call, which raises
    ``ExternalAuthError`` ``CONFIGURATION`` for a misconfiguration and caches
    nothing.
    """
    ttl_seconds = expires_in.total_seconds()
    renew_seconds = renew_before.total_seconds()
    cached: list[tuple[str, float]] = []

    async def factory() -> str:
        now = epoch_seconds(clock.now())
        if cached and now < cached[0][1] - renew_seconds:
            return cached[0][0]
        secret = generate_apple_client_secret(
            team_id=team_id,
            key_id=key_id,
            client_id=client_id,
            private_key=private_key,
            expires_in=expires_in,
            provider_id=provider_id,
            clock=clock,
        )
        cached[:] = [(secret, now + ttl_seconds)]
        return secret

    return factory

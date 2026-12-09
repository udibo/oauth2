"""The AES-256-GCM keys the BFF's encrypted-cookie stores seal under."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from udibo.oauth2.crypto import SealKey, derive_seal_key

SESSION_COOKIE_KEY_INFO: Final = "udibo:oauth2:bff:session-cookie:v1"
"""HKDF ``info`` label for ``EncryptedCookieSessionStore``'s key."""

AUTH_REQUEST_COOKIE_KEY_INFO: Final = "udibo:oauth2:bff:auth-request-cookie:v1"
"""HKDF ``info`` label for ``EncryptedCookieAuthRequestStorage``'s key."""

_MIN_SECRET_BYTES: Final = 16
_MAX_HKDF_INFO_BYTES: Final = 1024


def _info(info: str, key_context: str | None) -> str:
    return info if key_context is None else f"{info}:context:{key_context}"


def check_key_context(key_context: str | None, info: str) -> None:
    """Validate a cookie store's ``key_context`` against its ``info`` label.

    Raises:
        TypeError: When it is not a string.
        ValueError: When it is empty, not well-formed Unicode (it holds a lone
            surrogate), or too long for the HKDF ``info`` the key is derived under.

    """
    if key_context is None:
        return
    if not isinstance(key_context, str):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
        raise TypeError("key_context must be a string")
    if key_context == "":
        raise ValueError(
            "key_context must not be empty: an empty context binds the key to "
            "nothing. Pass a value unique to this app or deployment, such as "
            "its client id or origin, or leave key_context unset."
        )
    try:
        size = len(key_context.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError(
            "key_context must be well-formed Unicode: it contains a lone "
            "surrogate, and contexts that differ only in one derive the same key."
        ) from None
    max_bytes = _MAX_HKDF_INFO_BYTES - len(_info(info, "").encode("utf-8"))
    if size > max_bytes:
        raise ValueError(
            f"key_context is too long: {size} bytes as UTF-8, and at most "
            f"{max_bytes} fit the key derivation. Pass a short identifier such "
            "as the app's client id or origin."
        )


def secret_list(secret: str | bytes | Sequence[str | bytes]) -> tuple[str | bytes, ...]:
    """Return one secret or an ordered rotation list as a tuple, current first.

    Raises:
        TypeError: When a secret is neither str nor bytes.
        ValueError: When the list is empty.

    """
    secrets: tuple[object, ...] = (
        (secret,) if isinstance(secret, str | bytes) else tuple(secret)  # pyright: ignore[reportUnknownArgumentType]
    )
    if not secrets:
        raise ValueError("secret must not be an empty list.")
    for entry in secrets:
        if not isinstance(entry, str | bytes):  # pyright: ignore[reportUnnecessaryIsInstance] - checked at runtime
            raise TypeError("each secret must be str or bytes")
    return secrets  # type: ignore[return-value]  # pyright: ignore[reportReturnType]


def derive_cookie_key(secret: str | bytes, info: str, key_context: str | None = None) -> SealKey:
    """Derive a cookie store's key with HKDF-SHA-256 under its ``info`` label.

    One secret given to two stores yields independent keys, and so does one
    secret and store under two key contexts.

    Raises:
        ValueError: When the secret is shorter than 16 bytes.

    """
    material = secret.encode("utf-8") if isinstance(secret, str) else secret
    if len(material) < _MIN_SECRET_BYTES:
        raise ValueError("secret must be at least 16 bytes; 32+ bytes of entropy is recommended.")
    return derive_seal_key(material, _info(info, key_context))

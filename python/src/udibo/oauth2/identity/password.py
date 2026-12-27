"""Password hashing: PBKDF2-HMAC-SHA-256 with a per-password salt, run off the event loop.

:class:`Pbkdf2PasswordHasher` is the default :class:`PasswordHasher`. A
credential stored without ``params`` is a legacy hash made with
:data:`LEGACY_PBKDF2_ITERATIONS`; ``needs_rehash`` reports it, and the
identity service rehashes at the next sign-in. Hashes imported from other
systems go through :mod:`udibo.oauth2.identity.migration`.
"""

from udibo.oauth2._crypto.password import (
    DEFAULT_PBKDF2_ITERATIONS,
    LEGACY_PBKDF2_ITERATIONS,
    PBKDF2_SHA256,
    Argon2idPasswordHasher,
    MixedPasswordHasher,
    PasswordCredential,
    PasswordHasher,
    PasswordHashParams,
    Pbkdf2PasswordHasher,
    generate_salt,
    hash_password,
    verify_password,
)

__all__ = [
    "DEFAULT_PBKDF2_ITERATIONS",
    "LEGACY_PBKDF2_ITERATIONS",
    "PBKDF2_SHA256",
    "Argon2idPasswordHasher",
    "MixedPasswordHasher",
    "PasswordCredential",
    "PasswordHashParams",
    "PasswordHasher",
    "Pbkdf2PasswordHasher",
    "generate_salt",
    "hash_password",
    "verify_password",
]

"""A backend-for-frontend: browser sign-in with the tokens kept on the server.

This package holds the pieces the BFF is built from: the request's
:class:`CookieJar`, the session stores (:class:`MemorySessionStore` and the
stateless :class:`EncryptedCookieSessionStore`) and the storages a pending
sign-in waits in between the login redirect and the callback.
"""

from udibo.oauth2.bff.auth_request_store import (
    DEFAULT_MAX_PENDING,
    AuthRequestStorageFactory,
    EncryptedCookieAuthRequestStorage,
    MemoryAuthRequestStorageFactory,
)
from udibo.oauth2.bff.cookies import MAX_COOKIE_AGE, CookieJar, CookieOptions, SameSite
from udibo.oauth2.bff.session_store import (
    DEFAULT_SESSION_MAX_AGE,
    BackchannelLogoutStore,
    BoundedSessionStore,
    EncryptedCookieSessionStore,
    MemorySessionStore,
    RefreshLease,
    RefreshLockStore,
    SessionData,
    SessionStore,
    StoredSessionData,
    restore_session_data,
    session_store_max_age,
    stored_session_data,
    supports_backchannel_logout,
    supports_refresh_lock,
)

__all__ = [
    "DEFAULT_MAX_PENDING",
    "DEFAULT_SESSION_MAX_AGE",
    "MAX_COOKIE_AGE",
    "AuthRequestStorageFactory",
    "BackchannelLogoutStore",
    "BoundedSessionStore",
    "CookieJar",
    "CookieOptions",
    "EncryptedCookieAuthRequestStorage",
    "EncryptedCookieSessionStore",
    "MemoryAuthRequestStorageFactory",
    "MemorySessionStore",
    "RefreshLease",
    "RefreshLockStore",
    "SameSite",
    "SessionData",
    "SessionStore",
    "StoredSessionData",
    "restore_session_data",
    "session_store_max_age",
    "stored_session_data",
    "supports_backchannel_logout",
    "supports_refresh_lock",
]

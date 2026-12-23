"""A backend-for-frontend: browser sign-in with the tokens kept on the server.

:class:`Bff` serves the sign-in, callback, logout, session and back-channel
logout routes. This package also holds the pieces it is built from: the request's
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
from udibo.oauth2.bff.bff import Bff, OnCallbackError, ResolveOrigin, ResolveUser
from udibo.oauth2.bff.cookies import MAX_COOKIE_AGE, CookieJar, CookieOptions, SameSite
from udibo.oauth2.bff.options import (
    DEFAULT_BACKCHANNEL_MAX_BODY_BYTES,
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
    VerifyLogoutToken,
)
from udibo.oauth2.bff.proxy import (
    DEFAULT_PROXY_FORWARD_HEADERS,
    DEFAULT_PROXY_LIMITS,
    DEFAULT_PROXY_MAX_REQUEST_BYTES,
    BffProxy,
)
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
    matches_logout,
    restore_session_data,
    session_store_max_age,
    stored_session_data,
    supports_backchannel_logout,
    supports_refresh_lock,
)

__all__ = [
    "DEFAULT_BACKCHANNEL_MAX_BODY_BYTES",
    "DEFAULT_LOGIN_STATE_TTL",
    "DEFAULT_MAX_PENDING",
    "DEFAULT_PROXY_FORWARD_HEADERS",
    "DEFAULT_PROXY_LIMITS",
    "DEFAULT_PROXY_MAX_REQUEST_BYTES",
    "DEFAULT_REFRESH_SKEW",
    "DEFAULT_SESSION_MAX_AGE",
    "MAX_COOKIE_AGE",
    "AuthRequestStorageFactory",
    "BackchannelLogoutOptions",
    "BackchannelLogoutStore",
    "BackchannelLogoutSubject",
    "Bff",
    "BffAuthentication",
    "BffCallbackError",
    "BffCookieOptions",
    "BffCsrfOptions",
    "BffPaths",
    "BffProxy",
    "BoundedSessionStore",
    "CookieJar",
    "CookieOptions",
    "EncryptedCookieAuthRequestStorage",
    "EncryptedCookieSessionStore",
    "MemoryAuthRequestStorageFactory",
    "MemorySessionStore",
    "OnCallbackError",
    "RefreshLease",
    "RefreshLockStore",
    "ResolveOrigin",
    "ResolveUser",
    "RotatedCookieGrace",
    "SameSite",
    "SessionCookieTooLargeError",
    "SessionData",
    "SessionMode",
    "SessionRead",
    "SessionStore",
    "StoredSessionData",
    "VerifyLogoutToken",
    "matches_logout",
    "restore_session_data",
    "session_store_max_age",
    "stored_session_data",
    "supports_backchannel_logout",
    "supports_refresh_lock",
]

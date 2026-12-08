"""OAuth 2.0 and OpenID Connect for Python.

This is the Python port of ``@udibo/oauth2``. It is being built in milestones
tracked in https://github.com/udibo/oauth2/issues/692; each release lists what
it contains. Every implementation passes the shared spec and conformance suite
in the repository, so the protocol behavior matches TypeScript, Rust and Go.

Import the package under its namespace, so its ``Client`` and ``User`` never
collide with an application's own:

>>> from udibo import oauth2
>>> oauth2.Scope("read write") >= oauth2.Scope("read")
True
"""

from udibo.oauth2.basic_auth import (
    BasicAuth,
    encode_basic_auth,
    parse_basic_auth,
    try_parse_basic_auth,
)
from udibo.oauth2.clock import SYSTEM_CLOCK, Clock, SystemClock
from udibo.oauth2.errors import (
    OAUTH2_JSON,
    AccessDeniedError,
    AccountSelectionRequiredError,
    AuthorizationPendingError,
    ConsentRequiredError,
    ErrorCode,
    ExpiredTokenError,
    InsufficientPermissionsError,
    InsufficientScopeError,
    InteractionRequiredError,
    InvalidClientError,
    InvalidDpopProofError,
    InvalidGrantError,
    InvalidRequestError,
    InvalidScopeError,
    InvalidTargetError,
    InvalidTokenError,
    LoginRequiredError,
    OAuth2Error,
    RequestNotSupportedError,
    RequestUriNotSupportedError,
    ServerError,
    SlowDownError,
    TemporarilyUnavailableError,
    UnauthorizedClientError,
    UnsupportedGrantTypeError,
    UnsupportedResponseTypeError,
    UnsupportedTokenTypeError,
    UseDpopNonceError,
    is_local_oauth2_error,
    is_upstream_error,
    to_oauth2_error,
)
from udibo.oauth2.grant_types import BUILT_IN_GRANT_TYPES, GrantType, is_grant_type
from udibo.oauth2.presence import ABSENT, Absent, RecordedMaxAge
from udibo.oauth2.scope import Scope, ScopePredicate, ScopeSyntaxError, scope_satisfies
from udibo.oauth2.secret import SECRET_PLACEHOLDER, Secret, is_secret_placeholder, same_secret

__all__ = [
    "ABSENT",
    "BUILT_IN_GRANT_TYPES",
    "OAUTH2_JSON",
    "SECRET_PLACEHOLDER",
    "SYSTEM_CLOCK",
    "Absent",
    "AccessDeniedError",
    "AccountSelectionRequiredError",
    "AuthorizationPendingError",
    "BasicAuth",
    "Clock",
    "ConsentRequiredError",
    "ErrorCode",
    "ExpiredTokenError",
    "GrantType",
    "InsufficientPermissionsError",
    "InsufficientScopeError",
    "InteractionRequiredError",
    "InvalidClientError",
    "InvalidDpopProofError",
    "InvalidGrantError",
    "InvalidRequestError",
    "InvalidScopeError",
    "InvalidTargetError",
    "InvalidTokenError",
    "LoginRequiredError",
    "OAuth2Error",
    "RecordedMaxAge",
    "RequestNotSupportedError",
    "RequestUriNotSupportedError",
    "Scope",
    "ScopePredicate",
    "ScopeSyntaxError",
    "Secret",
    "ServerError",
    "SlowDownError",
    "SystemClock",
    "TemporarilyUnavailableError",
    "UnauthorizedClientError",
    "UnsupportedGrantTypeError",
    "UnsupportedResponseTypeError",
    "UnsupportedTokenTypeError",
    "UseDpopNonceError",
    "encode_basic_auth",
    "is_grant_type",
    "is_local_oauth2_error",
    "is_secret_placeholder",
    "is_upstream_error",
    "parse_basic_auth",
    "same_secret",
    "scope_satisfies",
    "to_oauth2_error",
    "try_parse_basic_auth",
]

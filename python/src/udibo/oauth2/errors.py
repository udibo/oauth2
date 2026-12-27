"""OAuth 2.0 errors: one exception type that carries the error code as data.

Every endpoint renders an :class:`OAuth2Error` in one place, through
``udibo.http_error``, so the output is the same in every language (root
``PORTING.md`` rules 7 to 9). The codes, statuses, titles and the headers an
error may carry come from ``spec/errors.yaml``.

>>> from udibo import oauth2
>>> error = oauth2.InvalidGrantError("code expired")
>>> error.code, error.status
(<ErrorCode.INVALID_GRANT: 'invalid_grant'>, 400)
>>> error.to_oauth2_dict()
{'error': 'invalid_grant', 'error_description': 'code expired'}

Constructing the base class with a code that has its own class gives an
instance of that class, so ``isinstance`` and the code always agree:

>>> type(oauth2.OAuth2Error("no", code="access_denied")).__name__
'AccessDeniedError'
"""

from __future__ import annotations

import enum
from collections.abc import Mapping
from typing import Any, ClassVar, Final, NamedTuple

from udibo.http_error import HeadersInput, HttpError

__all__ = [
    "OAUTH2_JSON",
    "AccessDeniedError",
    "AccountSelectionRequiredError",
    "AuthorizationPendingError",
    "ConsentRequiredError",
    "ErrorCode",
    "ExpiredTokenError",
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
    "RequestNotSupportedError",
    "RequestUriNotSupportedError",
    "ServerError",
    "SlowDownError",
    "TemporarilyUnavailableError",
    "UnauthorizedClientError",
    "UnsupportedGrantTypeError",
    "UnsupportedResponseTypeError",
    "UnsupportedTokenTypeError",
    "UseDpopNonceError",
    "is_local_oauth2_error",
    "is_upstream_error",
    "to_oauth2_error",
]

OAUTH2_JSON: Final = "application/json;charset=UTF-8"
"""The content type of an RFC 6749 section 5.2 error response."""


class ErrorCode(enum.StrEnum):
    """Every OAuth error code the library emits (``spec/errors.yaml``).

    A code read from the wire that is not listed stays a plain ``str``: use
    :meth:`parse`, which never keeps a known code as a plain string.
    """

    INVALID_REQUEST = "invalid_request"
    INVALID_CLIENT = "invalid_client"
    INVALID_GRANT = "invalid_grant"
    UNAUTHORIZED_CLIENT = "unauthorized_client"
    UNSUPPORTED_GRANT_TYPE = "unsupported_grant_type"
    INVALID_SCOPE = "invalid_scope"
    ACCESS_DENIED = "access_denied"
    UNSUPPORTED_RESPONSE_TYPE = "unsupported_response_type"
    SERVER_ERROR = "server_error"
    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"
    UNSUPPORTED_TOKEN_TYPE = "unsupported_token_type"
    INVALID_TOKEN = "invalid_token"
    INSUFFICIENT_SCOPE = "insufficient_scope"
    INSUFFICIENT_PERMISSIONS = "insufficient_permissions"
    INVALID_TARGET = "invalid_target"
    INVALID_DPOP_PROOF = "invalid_dpop_proof"
    USE_DPOP_NONCE = "use_dpop_nonce"
    AUTHORIZATION_PENDING = "authorization_pending"
    SLOW_DOWN = "slow_down"
    EXPIRED_TOKEN = "expired_token"
    LOGIN_REQUIRED = "login_required"
    CONSENT_REQUIRED = "consent_required"
    INTERACTION_REQUIRED = "interaction_required"
    ACCOUNT_SELECTION_REQUIRED = "account_selection_required"
    REQUEST_NOT_SUPPORTED = "request_not_supported"
    REQUEST_URI_NOT_SUPPORTED = "request_uri_not_supported"
    NOT_FOUND = "not_found"

    @classmethod
    def parse(cls, value: str) -> ErrorCode | str:
        """Return the named code for ``value``, or ``value`` itself when unknown.

        Comparison is exact: no trimming or case folding.
        """
        try:
            return cls(value)
        except ValueError:
            return value


class _ErrorSpec(NamedTuple):
    status: int
    title: str
    bearer_challenge: bool
    dpop_challenge: bool
    headers: tuple[str, ...]


_SPEC: Final[Mapping[ErrorCode, _ErrorSpec]] = {
    ErrorCode.INVALID_REQUEST: _ErrorSpec(400, "Invalid Request", True, True, ()),
    ErrorCode.INVALID_CLIENT: _ErrorSpec(401, "Invalid Client", False, False, ()),
    ErrorCode.INVALID_GRANT: _ErrorSpec(400, "Invalid Grant", False, False, ()),
    ErrorCode.UNAUTHORIZED_CLIENT: _ErrorSpec(400, "Unauthorized Client", False, False, ()),
    ErrorCode.UNSUPPORTED_GRANT_TYPE: _ErrorSpec(400, "Unsupported Grant Type", False, False, ()),
    ErrorCode.INVALID_SCOPE: _ErrorSpec(400, "Invalid Scope", False, False, ()),
    ErrorCode.ACCESS_DENIED: _ErrorSpec(401, "Access Denied", False, False, ()),
    ErrorCode.UNSUPPORTED_RESPONSE_TYPE: _ErrorSpec(
        400, "Unsupported Response Type", False, False, ()
    ),
    ErrorCode.SERVER_ERROR: _ErrorSpec(500, "Server Error", False, False, ()),
    ErrorCode.TEMPORARILY_UNAVAILABLE: _ErrorSpec(
        503, "Temporarily Unavailable", False, False, ("retry-after",)
    ),
    ErrorCode.UNSUPPORTED_TOKEN_TYPE: _ErrorSpec(400, "Unsupported Token Type", False, False, ()),
    ErrorCode.INVALID_TOKEN: _ErrorSpec(401, "Invalid Token", True, True, ()),
    ErrorCode.INSUFFICIENT_SCOPE: _ErrorSpec(403, "Insufficient Scope", True, True, ()),
    ErrorCode.INSUFFICIENT_PERMISSIONS: _ErrorSpec(
        403, "Insufficient Permissions", False, False, ()
    ),
    ErrorCode.INVALID_TARGET: _ErrorSpec(400, "Invalid Target", False, False, ()),
    ErrorCode.INVALID_DPOP_PROOF: _ErrorSpec(400, "Invalid DPoP Proof", False, True, ()),
    ErrorCode.USE_DPOP_NONCE: _ErrorSpec(400, "Use DPoP Nonce", False, True, ("dpop-nonce",)),
    ErrorCode.AUTHORIZATION_PENDING: _ErrorSpec(400, "Authorization Pending", False, False, ()),
    ErrorCode.SLOW_DOWN: _ErrorSpec(400, "Slow Down", False, False, ()),
    ErrorCode.EXPIRED_TOKEN: _ErrorSpec(400, "Expired Token", False, False, ()),
    ErrorCode.LOGIN_REQUIRED: _ErrorSpec(400, "Login Required", False, False, ()),
    ErrorCode.CONSENT_REQUIRED: _ErrorSpec(400, "Consent Required", False, False, ()),
    ErrorCode.INTERACTION_REQUIRED: _ErrorSpec(400, "Interaction Required", False, False, ()),
    ErrorCode.ACCOUNT_SELECTION_REQUIRED: _ErrorSpec(
        400, "Account Selection Required", False, False, ()
    ),
    ErrorCode.REQUEST_NOT_SUPPORTED: _ErrorSpec(400, "Request Not Supported", False, False, ()),
    ErrorCode.REQUEST_URI_NOT_SUPPORTED: _ErrorSpec(
        400, "Request URI Not Supported", False, False, ()
    ),
    ErrorCode.NOT_FOUND: _ErrorSpec(404, "Not Found", False, False, ()),
}

RESPONSE_ERROR_HEADERS: Final = frozenset({"cache-control", "pragma", "www-authenticate"})
"""Headers any endpoint's error response may carry (``responses`` in ``spec/errors.yaml``)."""

_RESERVED_EXTENSIONS: Final = frozenset({"error", "error_description", "error_uri"})
_UPSTREAM: Final = "_udibo_oauth2_upstream"
_SUBCLASSES: dict[ErrorCode, type[OAuth2Error]] = {}


class OAuth2Error(HttpError):
    """An OAuth 2.0 error: an :class:`~udibo.http_error.HttpError` with an error code.

    ``code`` defaults to ``server_error``; ``status`` and ``title`` default
    to the code's values in ``spec/errors.yaml``. A 5xx error never exposes
    its message: its description is the status's default. ``error_uri``
    also becomes the Problem Details ``type`` unless ``type`` is given.

    The error renders in two forms: :meth:`to_oauth2_dict` is the RFC 6749
    body the token, revocation, introspection and device endpoints send,
    and :meth:`to_dict` the RFC 9457 Problem Details body the resource
    server and UserInfo may send.

    Application code raises it, or any other exception, from a store or
    hook; :func:`to_oauth2_error` decides at the endpoint what is answered.
    """

    __slots__ = ("_code", "_error_uri")
    _fixed_code: ClassVar[ErrorCode | None] = None

    _upstream_status: int | None = None
    _upstream_code: str | None = None
    _retry_after_seconds: int | None = None
    _code: ErrorCode | str
    _error_uri: str | None

    def __new__(
        cls, message: str | None = None, *, code: ErrorCode | str | None = None, **_: Any
    ) -> OAuth2Error:
        """Pick the per-code class for ``code`` when the base class is called."""
        target: type[OAuth2Error] = cls
        if cls is OAuth2Error:
            parsed = ErrorCode.SERVER_ERROR if code is None else ErrorCode.parse(code)
            if isinstance(parsed, ErrorCode):
                target = _SUBCLASSES.get(parsed, cls)
        return HttpError.__new__(target)

    def __init__(  # pyright: ignore[reportInconsistentConstructor] - __new__ only reads code
        self,
        message: str | None = None,
        *,
        code: ErrorCode | str | None = None,
        status: int | None = None,
        title: str | None = None,
        detail: str | None = None,
        error_uri: str | None = None,
        type: str | None = None,  # noqa: A002 - the Problem Details member name
        instance: str | None = None,
        extensions: Mapping[str, object] | None = None,
        headers: HeadersInput | None = None,
        expose: bool | None = None,
        cause: BaseException | None = None,
    ) -> None:
        """Create an error.

        Args:
            message: The internal message. For a 4xx error it is also the
                ``error_description`` sent to the client unless ``expose`` is
                false; a 5xx error never sends it.
            code: The OAuth error code. A per-code class fixes it.
            status: The HTTP status; defaults to the code's status.
            title: The Problem Details title; defaults to the code's title.
            detail: A public description sent instead of the message.
            error_uri: A URI with more about the error.
            type: The Problem Details type; defaults to ``error_uri``.
            instance: The Problem Details instance.
            extensions: Extra Problem Details members. ``error``,
                ``error_description`` and ``error_uri`` are reserved.
            headers: Response headers. Before answering, an endpoint keeps
                only those ``spec/errors.yaml`` allows for the code.
            expose: Whether a 4xx error's message is public; defaults to true.
                It has no effect from status 500. Give ``detail`` to send a
                public description of a 5xx error.
            cause: The exception that caused this one.

        Raises:
            ValueError: A code conflicts with the class's code, an
                extension name is reserved, or an option is invalid.

        """
        fixed = self._fixed_code
        if code is None:
            resolved: ErrorCode | str = fixed or ErrorCode.SERVER_ERROR
        else:
            resolved = ErrorCode.parse(code)
            if fixed is not None and resolved != fixed:
                raise ValueError(f"{self.__class__.__name__} has code {fixed}, not {code!r}")
        if not resolved:
            raise ValueError("an error code cannot be empty")
        spec = _SPEC.get(resolved) if isinstance(resolved, ErrorCode) else None
        given = dict(extensions) if extensions is not None else {}
        if reserved := _RESERVED_EXTENSIONS.intersection(given):
            raise ValueError(f"reserved extension names: {sorted(reserved)}")
        members: dict[str, object] = {"error": str(resolved)}
        if error_uri:
            members["error_uri"] = error_uri
        members.update(given)
        answered = status if status is not None else (spec.status if spec else 500)
        super().__init__(
            status=answered,
            message=message,
            title=title or (spec.title if spec else "OAuth2 Error"),
            detail=detail,
            type=type or error_uri,
            instance=instance,
            extensions=members,
            headers=headers,
            expose=expose if answered < 500 else False,
            cause=cause,
        )
        self._code = resolved
        self._error_uri = error_uri or None

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        fixed = cls.__dict__.get("_fixed_code")
        if isinstance(fixed, ErrorCode) and cls.__module__ == __name__:
            _SUBCLASSES[fixed] = cls

    @property
    def code(self) -> ErrorCode | str:
        """The error code: an :class:`ErrorCode`, or the string as given when unknown."""
        return self._code

    @property
    def error_uri(self) -> str | None:
        """A URI with more about the error, if set."""
        return self._error_uri

    @property
    def description(self) -> str:
        """The ``error_description`` sent to the client: the public detail."""
        return self.detail

    def _record_refusal(self, status: int, code: str | None, delay: int | None) -> None:
        self._upstream_status = status
        self._upstream_code = code
        self._retry_after_seconds = delay

    @property
    def upstream_status(self) -> int | None:
        """HTTP status of a 4xx or 5xx permission check refusal, when available."""
        return self._upstream_status

    @property
    def upstream_code(self) -> str | None:
        """The check endpoint's short error identifier, if supplied."""
        return self._upstream_code

    @property
    def retry_after_seconds(self) -> int | None:
        """Check refusal delay in seconds, or None without a single delay of one to nine digits."""
        return self._retry_after_seconds

    @property
    def is_upstream(self) -> bool:
        """Whether the library's own client raised this about an upstream exchange.

        An upstream error is never relayed: an endpoint answers ``server_error``.
        """
        return is_upstream_error(self)

    def to_oauth2_dict(self) -> dict[str, str]:
        """Return the RFC 6749 section 5.2 error body."""
        body = {"error": str(self._code)}
        if self.detail:
            body["error_description"] = self.detail
        if self._error_uri or self.type:
            body["error_uri"] = self._error_uri or self.type or ""
        return body

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(code={str(self._code)!r}, status={self.status!r})"


class InvalidRequestError(OAuth2Error):
    """``invalid_request``: Invalid Request."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_REQUEST


class InvalidClientError(OAuth2Error):
    """``invalid_client``: Invalid Client."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_CLIENT


class InvalidGrantError(OAuth2Error):
    """``invalid_grant``: Invalid Grant."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_GRANT


class UnauthorizedClientError(OAuth2Error):
    """``unauthorized_client``: Unauthorized Client."""

    __slots__ = ()
    _fixed_code = ErrorCode.UNAUTHORIZED_CLIENT


class UnsupportedGrantTypeError(OAuth2Error):
    """``unsupported_grant_type``: Unsupported Grant Type."""

    __slots__ = ()
    _fixed_code = ErrorCode.UNSUPPORTED_GRANT_TYPE


class InvalidScopeError(OAuth2Error):
    """``invalid_scope``: Invalid Scope."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_SCOPE


class AccessDeniedError(OAuth2Error):
    """``access_denied``: Access Denied."""

    __slots__ = ()
    _fixed_code = ErrorCode.ACCESS_DENIED


class UnsupportedResponseTypeError(OAuth2Error):
    """``unsupported_response_type``: Unsupported Response Type."""

    __slots__ = ()
    _fixed_code = ErrorCode.UNSUPPORTED_RESPONSE_TYPE


class ServerError(OAuth2Error):
    """``server_error``: Server Error."""

    __slots__ = ()
    _fixed_code = ErrorCode.SERVER_ERROR


class TemporarilyUnavailableError(OAuth2Error):
    """``temporarily_unavailable``: Temporarily Unavailable."""

    __slots__ = ()
    _fixed_code = ErrorCode.TEMPORARILY_UNAVAILABLE


class UnsupportedTokenTypeError(OAuth2Error):
    """``unsupported_token_type``: Unsupported Token Type."""

    __slots__ = ()
    _fixed_code = ErrorCode.UNSUPPORTED_TOKEN_TYPE


class InvalidTokenError(OAuth2Error):
    """``invalid_token``: Invalid Token."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_TOKEN


class InsufficientScopeError(OAuth2Error):
    """``insufficient_scope``: Insufficient Scope."""

    __slots__ = ()
    _fixed_code = ErrorCode.INSUFFICIENT_SCOPE


class InsufficientPermissionsError(OAuth2Error):
    """``insufficient_permissions``: Insufficient Permissions."""

    __slots__ = ()
    _fixed_code = ErrorCode.INSUFFICIENT_PERMISSIONS


class InvalidTargetError(OAuth2Error):
    """``invalid_target``: Invalid Target."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_TARGET


class InvalidDpopProofError(OAuth2Error):
    """``invalid_dpop_proof``: Invalid DPoP Proof."""

    __slots__ = ()
    _fixed_code = ErrorCode.INVALID_DPOP_PROOF


class UseDpopNonceError(OAuth2Error):
    """``use_dpop_nonce``: Use DPoP Nonce."""

    __slots__ = ()
    _fixed_code = ErrorCode.USE_DPOP_NONCE


class AuthorizationPendingError(OAuth2Error):
    """``authorization_pending``: Authorization Pending."""

    __slots__ = ()
    _fixed_code = ErrorCode.AUTHORIZATION_PENDING


class SlowDownError(OAuth2Error):
    """``slow_down``: Slow Down."""

    __slots__ = ()
    _fixed_code = ErrorCode.SLOW_DOWN


class ExpiredTokenError(OAuth2Error):
    """``expired_token``: Expired Token."""

    __slots__ = ()
    _fixed_code = ErrorCode.EXPIRED_TOKEN


class LoginRequiredError(OAuth2Error):
    """``login_required``: Login Required."""

    __slots__ = ()
    _fixed_code = ErrorCode.LOGIN_REQUIRED


class ConsentRequiredError(OAuth2Error):
    """``consent_required``: Consent Required."""

    __slots__ = ()
    _fixed_code = ErrorCode.CONSENT_REQUIRED


class InteractionRequiredError(OAuth2Error):
    """``interaction_required``: Interaction Required."""

    __slots__ = ()
    _fixed_code = ErrorCode.INTERACTION_REQUIRED


class AccountSelectionRequiredError(OAuth2Error):
    """``account_selection_required``: Account Selection Required."""

    __slots__ = ()
    _fixed_code = ErrorCode.ACCOUNT_SELECTION_REQUIRED


class RequestNotSupportedError(OAuth2Error):
    """``request_not_supported``: Request Not Supported."""

    __slots__ = ()
    _fixed_code = ErrorCode.REQUEST_NOT_SUPPORTED


class RequestUriNotSupportedError(OAuth2Error):
    """``request_uri_not_supported``: Request URI Not Supported."""

    __slots__ = ()
    _fixed_code = ErrorCode.REQUEST_URI_NOT_SUPPORTED


def is_upstream_error(error: BaseException) -> bool:
    """Whether the library's own client marked ``error`` as upstream."""
    return error.__dict__.get(_UPSTREAM) is True


def _mark_upstream(error: BaseException) -> BaseException:  # pyright: ignore[reportUnusedFunction]
    """Mark ``error`` as describing an upstream exchange. For the client module only."""
    error.__dict__[_UPSTREAM] = True
    return error


def is_local_oauth2_error(error: BaseException) -> bool:
    """Whether ``error`` is an OAuth error built for this response, not an upstream one."""
    return isinstance(error, OAuth2Error) and not is_upstream_error(error)


def allowed_error_headers(code: ErrorCode | str) -> frozenset[str]:
    """Return the header names an error with ``code`` may carry, lowercased."""
    spec = _SPEC.get(code) if isinstance(code, ErrorCode) else None
    return RESPONSE_ERROR_HEADERS | {"content-type"} | set(spec.headers if spec else ())


def to_oauth2_error(error: BaseException) -> OAuth2Error:
    """Convert anything an endpoint caught into the error it answers.

    Only ``error`` itself is inspected, never its ``__cause__`` or
    ``__context__`` (root ``PORTING.md`` rule 8):

    - A local :class:`OAuth2Error` is answered as itself, keeping only the
      headers ``spec/errors.yaml`` allows for its code.
    - An upstream error (one the library's client raised) and anything
      else, including an ``HttpError`` without an OAuth code, become
      ``server_error`` with ``error`` as the unexposed cause.

    ``asyncio.CancelledError`` is a ``BaseException``, not an ``Exception``:
    endpoints let it propagate and never pass it here.
    """
    if not is_local_oauth2_error(error):
        message = "upstream error" if is_upstream_error(error) else "unexpected error"
        return ServerError(message, cause=error)
    assert isinstance(error, OAuth2Error)
    allowed = allowed_error_headers(error.code)
    kept = tuple((name, value) for name, value in error.headers if name in allowed)
    if kept == error.headers:
        return error
    return with_headers(error, kept)


def with_headers(error: OAuth2Error, headers: tuple[tuple[str, str], ...]) -> OAuth2Error:
    """Return a copy of ``error`` with ``headers`` (lowercase pairs) in place of its own."""
    copy = error.__class__.__new__(error.__class__)
    for klass in type(error).__mro__:
        for name in klass.__dict__.get("__slots__", ()):
            if hasattr(error, name):
                object.__setattr__(copy, name, getattr(error, name))
    object.__setattr__(copy, "_headers", headers)
    copy.__dict__.update(error.__dict__)
    BaseException.__init__(copy, *error.args)
    copy.__cause__ = error.__cause__
    return copy

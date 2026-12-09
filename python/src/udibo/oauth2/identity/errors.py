"""Errors the identity service raises, with the HTTP status each code conventionally maps to."""

from __future__ import annotations

import enum
from datetime import timedelta
from typing import Final

__all__ = ["IdentityError", "IdentityErrorCode", "identity_error_status"]


class IdentityErrorCode(enum.StrEnum):
    """Why an identity operation was refused."""

    INVALID_CREDENTIALS = "invalid_credentials"
    INVALID_TOKEN = "invalid_token"
    RATE_LIMITED = "rate_limited"
    WEAK_PASSWORD = "weak_password"
    IDENTIFIER_TAKEN = "identifier_taken"
    EMAIL_NOT_VERIFIED = "email_not_verified"
    MFA_NOT_ENROLLED = "mfa_not_enrolled"
    MFA_ALREADY_ENROLLED = "mfa_already_enrolled"
    PASSKEY_LIMIT_REACHED = "passkey_limit_reached"
    PASSKEY_NOT_REGISTERED = "passkey_not_registered"
    CAPTCHA_FAILED = "captcha_failed"
    FORBIDDEN_ORIGIN = "forbidden_origin"


_STATUS: Final = {
    IdentityErrorCode.INVALID_CREDENTIALS: 401,
    IdentityErrorCode.INVALID_TOKEN: 400,
    IdentityErrorCode.RATE_LIMITED: 429,
    IdentityErrorCode.WEAK_PASSWORD: 422,
    IdentityErrorCode.IDENTIFIER_TAKEN: 409,
    IdentityErrorCode.EMAIL_NOT_VERIFIED: 403,
    IdentityErrorCode.MFA_NOT_ENROLLED: 409,
    IdentityErrorCode.MFA_ALREADY_ENROLLED: 409,
    IdentityErrorCode.PASSKEY_LIMIT_REACHED: 409,
    IdentityErrorCode.PASSKEY_NOT_REGISTERED: 409,
    IdentityErrorCode.CAPTCHA_FAILED: 403,
    IdentityErrorCode.FORBIDDEN_ORIGIN: 403,
}


def identity_error_status(code: IdentityErrorCode | str) -> int:
    """Return the HTTP status ``code`` conventionally maps to; 400 for an unknown code."""
    try:
        return _STATUS[IdentityErrorCode(code)]
    except ValueError:
        return 400


class IdentityError(Exception):
    """An identity operation was refused.

    Attributes:
        code: Why, as an :class:`IdentityErrorCode`.
        message: Text safe to show the user; the code when none was given.
        retry_after: For ``rate_limited``, how long until a retry may succeed.

    """

    code: IdentityErrorCode
    message: str
    retry_after: timedelta | None

    def __init__(
        self,
        code: IdentityErrorCode | str,
        message: str | None = None,
        *,
        retry_after: timedelta | None = None,
    ) -> None:
        """Create the error.

        Raises:
            ValueError: When ``code`` is not an :class:`IdentityErrorCode`.
            TypeError: When ``retry_after`` is not a ``timedelta``.

        """
        self.code = IdentityErrorCode(code)
        if retry_after is not None and not isinstance(retry_after, timedelta):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise TypeError("retry_after must be a timedelta")
        self.message = self.code.value if message is None else message
        self.retry_after = retry_after
        super().__init__(self.message)

    @property
    def status(self) -> int:
        """The HTTP status :func:`identity_error_status` maps the code to."""
        return identity_error_status(self.code)

    def __repr__(self) -> str:
        """Show the code and message."""
        return f"IdentityError({self.code.value!r}, {self.message!r})"

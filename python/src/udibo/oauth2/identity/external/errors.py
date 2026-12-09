"""The error external-provider sign-in raises.

Every failure a connector detects is an :class:`ExternalAuthError` whose
message names the provider, what failed and the likely fix, so a
misconfiguration can be diagnosed from the message alone. Its
:class:`ExternalAuthErrorCode` says how to respond: ``CONFIGURATION`` is a
deployment bug to fix, and every other code is a failed attempt to show the
user (usually "sign in again").
"""

from __future__ import annotations

import enum

__all__ = ["ExternalAuthError", "ExternalAuthErrorCode"]


class ExternalAuthErrorCode(enum.StrEnum):
    """Why an external sign-in failed.

    - ``CONFIGURATION``: the connector is miswired (a bad issuer, failed
      discovery, a missing endpoint, a transient from another provider). Fix
      the deployment; a retry will not help.
    - ``PROVIDER_ERROR``: the provider refused the request (a callback
      ``error``, a token endpoint error, a profile endpoint failure, a
      malformed response). The message quotes the provider's error.
    - ``INVALID_CALLBACK``: the callback lacks ``code`` or ``state``, or its
      ``iss`` (RFC 9207) is not the provider's issuer: repeated, naming
      another issuer, or missing from a provider that advertises it.
    - ``STATE_MISMATCH``: the callback ``state`` is not the transient's
      (possible CSRF, or a stale or mixed-up attempt).
    - ``TRANSIENT_EXPIRED``: the attempt outlived the flow's maximum
      transient age; the user should start again.
    - ``NONCE_MISMATCH``: the id_token ``nonce`` is not the transient's
      (possible token replay); the user should start again.
    """

    CONFIGURATION = "configuration"
    PROVIDER_ERROR = "provider_error"
    INVALID_CALLBACK = "invalid_callback"
    STATE_MISMATCH = "state_mismatch"
    TRANSIENT_EXPIRED = "transient_expired"
    NONCE_MISMATCH = "nonce_mismatch"


class ExternalAuthError(Exception):
    """A diagnosable failure of an external-provider sign-in.

    The message always starts with the provider id in brackets
    (``[google] ...``). Check :attr:`code` to decide whether to alert an
    operator (``CONFIGURATION``) or ask the user to sign in again.

    Attributes:
        code: Why, as an :class:`ExternalAuthErrorCode`.
        provider: The id of the provider the failure belongs to.
        message: The whole message, provider prefix included.

    """

    code: ExternalAuthErrorCode
    provider: str
    message: str

    def __init__(self, provider: str, code: ExternalAuthErrorCode | str, message: str) -> None:
        """Create the error; ``message`` is prefixed with ``[provider]``.

        Raises:
            ValueError: When ``code`` is not an :class:`ExternalAuthErrorCode`.

        """
        self.code = ExternalAuthErrorCode(code)
        self.provider = provider
        self.message = f"[{provider}] {message}"
        self._detail = message
        super().__init__(self.message)

    def __reduce__(self) -> tuple[type[ExternalAuthError], tuple[str, str, str]]:
        """Pickle by the constructor's arguments, so the error crosses processes."""
        return (type(self), (self.provider, str(self.code), self._detail))

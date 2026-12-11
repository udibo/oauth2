"""What the identity service reports to an ``on_event`` hook.

Each event is a frozen dataclass whose ``type`` names it as the TypeScript
event does (``"sign_in.failed"``), so a hook can match on the class or log the
``type``. Events carry user ids, identifiers and email addresses but never a
password, token or code. A hook that raises is logged and does not change the
outcome of the operation that reported the event.
"""

from __future__ import annotations

import enum
import inspect
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal, TypeAlias

__all__ = [
    "AccountUnlockCompletedEvent",
    "AccountUnlockFailedEvent",
    "AccountUnlockRateLimitedEvent",
    "AccountUnlockRequestedEvent",
    "CredentialMintFailedEvent",
    "DeliveryFailedEvent",
    "DeliveryHookName",
    "EmailVerificationCompletedEvent",
    "EmailVerificationFailedEvent",
    "EmailVerificationRateLimitedEvent",
    "EmailVerificationRequestedEvent",
    "IdentityEvent",
    "IdentityEventHook",
    "LockoutEvent",
    "MfaDisabledEvent",
    "MfaEnrollmentConfirmedEvent",
    "MfaRecoveryCodesRegeneratedEvent",
    "MfaVerifyFailedEvent",
    "MfaVerifyRateLimitedEvent",
    "MfaVerifySucceededEvent",
    "PasskeyRegisteredEvent",
    "PasskeyRegistrationFailedEvent",
    "PasskeyRegistrationFailureReason",
    "PasskeyRemovedEvent",
    "PasskeyRenamedEvent",
    "PasskeyVerifyFailedEvent",
    "PasskeyVerifyFailureReason",
    "PasskeyVerifyRateLimitedEvent",
    "PasskeyVerifySucceededEvent",
    "PasswordPolicyCheckUnavailableEvent",
    "PasswordResetCompletedEvent",
    "PasswordResetFailedEvent",
    "PasswordResetFailureReason",
    "PasswordResetRateLimitedEvent",
    "PasswordResetRequestedEvent",
    "PasswordUpgradedEvent",
    "RateLimitedEvent",
    "SignInCodeFailedEvent",
    "SignInCodeFailureReason",
    "SignInCodeRateLimitedEvent",
    "SignInCodeRequestedEvent",
    "SignInCodeVerifiedEvent",
    "SignInFailedEvent",
    "SignInFailureReason",
    "SignInLinkConsumedEvent",
    "SignInLinkFailedEvent",
    "SignInLinkRateLimitedEvent",
    "SignInLinkRequestedEvent",
    "SignInLockedEvent",
    "SignInRateLimitedEvent",
    "SignInSucceededEvent",
    "SignUpEvent",
]

_LOGGER = logging.getLogger("udibo.oauth2.identity")

SignInFailureReason: TypeAlias = Literal[
    "unknown_identifier", "no_password", "wrong_password", "not_checked"
]
"""Why a password sign-in failed: ``not_checked`` means the password could not be checked."""

SignInCodeFailureReason: TypeAlias = Literal["invalid", "expired", "locked", "unknown_email"]
"""Why a sign-in code was refused."""

PasswordResetFailureReason: TypeAlias = Literal[
    "invalid_token",
    "credential_write_failed",
    "session_revocation_failed",
    "lockout_reset_failed",
]
"""Why a password reset failed."""


class PasskeyVerifyFailureReason(enum.StrEnum):
    """Why a passkey assertion was refused.

    ``SIGN_COUNT`` is a signature counter that did not grow, the sign of a
    cloned authenticator; ``REPLAYED`` is a use another sign-in recorded first.
    """

    EXPIRED_CHALLENGE = "expired_challenge"
    UNKNOWN_PASSKEY = "unknown_passkey"
    INVALID = "invalid"
    SIGN_COUNT = "sign_count"
    REPLAYED = "replayed"


class PasskeyRegistrationFailureReason(enum.StrEnum):
    """Why a passkey registration was refused."""

    EXPIRED_CHALLENGE = "expired_challenge"
    INVALID = "invalid"
    DUPLICATE = "duplicate"
    LIMIT_REACHED = "limit_reached"


DeliveryHookName: TypeAlias = Literal[
    "sendEmailVerification",
    "sendPasswordReset",
    "sendAccountUnlock",
    "sendSignInLink",
    "sendSignInCode",
]
"""The delivery hook that failed, by its TypeScript name, as Rust and Go events carry it.

``sendPasswordReset`` is :attr:`~udibo.oauth2.identity.delivery.DeliveryHooks.send_password_reset`,
and so on, so logs and dashboards read the same whichever language emitted
the event.
"""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInSucceededEvent:
    """A password sign-in succeeded.

    Attributes:
        user_id: The user's id.
        identifier: The identifier the user typed, trimmed.

    """

    user_id: str
    identifier: str
    type: Literal["sign_in.succeeded"] = "sign_in.succeeded"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInFailedEvent:
    """A password sign-in failed.

    Attributes:
        identifier: The identifier the user typed, trimmed.
        reason: Why.
        user_id: The user's id.

    """

    identifier: str
    reason: SignInFailureReason
    user_id: str | None = None
    type: Literal["sign_in.failed"] = "sign_in.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInRateLimitedEvent:
    """A sign-in hit its rate limit.

    Attributes:
        identifier: The identifier the user typed, trimmed.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    identifier: str
    retry_after: timedelta
    enforced: bool
    type: Literal["sign_in.rate_limited"] = "sign_in.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInLockedEvent:
    """A sign-in reached a locked account.

    Attributes:
        user_id: The user's id.
        identifier: The identifier the user typed, trimmed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    user_id: str
    identifier: str
    enforced: bool
    type: Literal["sign_in.locked"] = "sign_in.locked"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LockoutEvent:
    """Failed sign-ins locked an account.

    Attributes:
        user_id: The user's id.
        identifier: The identifier the user typed, trimmed.
        failures: Consecutive failures counted.
        locked_until: When the lock ends; ``None`` for a lock without an end.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    user_id: str
    identifier: str
    failures: int
    locked_until: datetime | None
    enforced: bool
    type: Literal["lockout"] = "lockout"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountUnlockRequestedEvent:
    """An account unlock link was sent.

    Attributes:
        user_id: The user's id.
        email: The email address.

    """

    user_id: str
    email: str
    type: Literal["account_unlock.requested"] = "account_unlock.requested"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountUnlockRateLimitedEvent:
    """An unlock request hit its rate limit.

    Attributes:
        user_id: The user's id.
        email: The email address.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    user_id: str
    email: str
    retry_after: timedelta
    enforced: bool
    type: Literal["account_unlock.rate_limited"] = "account_unlock.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountUnlockCompletedEvent:
    """An account was unlocked by its link.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["account_unlock.completed"] = "account_unlock.completed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class AccountUnlockFailedEvent:
    """An unlock link was refused.

    Attributes:
        reason: Why.

    """

    reason: Literal["expired", "invalid"]
    type: Literal["account_unlock.failed"] = "account_unlock.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignUpEvent:
    """A user signed up.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["sign_up"] = "sign_up"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordUpgradedEvent:
    """A legacy password hash was replaced with the current hasher's.

    Attributes:
        user_id: The user's id.
        verifier_id: The legacy verifier that read the old hash.

    """

    user_id: str
    verifier_id: str
    type: Literal["password.upgraded"] = "password.upgraded"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordPolicyCheckUnavailableEvent:
    """A password policy validator could not run.

    Attributes:
        validator: The validator that could not run.
        failed_open: Whether the password was accepted anyway.
        error: The error's message.

    """

    validator: str
    failed_open: bool
    error: str
    type: Literal["password_policy.check_unavailable"] = "password_policy.check_unavailable"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordResetRequestedEvent:
    """A password reset was asked for.

    Attributes:
        email: The email address.
        user_id: The user's id.

    """

    email: str
    user_id: str | None = None
    type: Literal["password_reset.requested"] = "password_reset.requested"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordResetRateLimitedEvent:
    """A password reset request hit its rate limit.

    Attributes:
        email: The email address.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    email: str
    retry_after: timedelta
    enforced: bool
    type: Literal["password_reset.rate_limited"] = "password_reset.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordResetCompletedEvent:
    """A password was reset.

    Attributes:
        user_id: The user's id.
        sessions_revoked: How many sessions the reset ended.

    """

    user_id: str
    sessions_revoked: int
    type: Literal["password_reset.completed"] = "password_reset.completed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasswordResetFailedEvent:
    """A password reset failed.

    Attributes:
        reason: Why.
        user_id: The user's id.

    """

    reason: PasswordResetFailureReason
    user_id: str | None = None
    type: Literal["password_reset.failed"] = "password_reset.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CredentialMintFailedEvent:
    """A reset, sign-in link or sign-in code could not be created.

    Attributes:
        flow: Which credential.
        error: The error's message.

    """

    flow: Literal["password_reset", "signin_link", "signin_code"]
    error: str
    type: Literal["credential_mint.failed"] = "credential_mint.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EmailVerificationRequestedEvent:
    """An email verification link was sent.

    Attributes:
        user_id: The user's id.
        email: The email address.

    """

    user_id: str
    email: str
    type: Literal["email_verification.requested"] = "email_verification.requested"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EmailVerificationRateLimitedEvent:
    """An email verification request hit its rate limit.

    Attributes:
        user_id: The user's id.
        email: The email address.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    user_id: str
    email: str
    retry_after: timedelta
    enforced: bool
    type: Literal["email_verification.rate_limited"] = "email_verification.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EmailVerificationCompletedEvent:
    """An email address was verified.

    Attributes:
        user_id: The user's id.
        email: The email address.

    """

    user_id: str
    email: str | None = None
    type: Literal["email_verification.completed"] = "email_verification.completed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class EmailVerificationFailedEvent:
    """An email verification link was refused.

    Attributes:
        reason: Why.

    """

    reason: Literal["expired", "invalid"]
    type: Literal["email_verification.failed"] = "email_verification.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInLinkRequestedEvent:
    """A sign-in link was asked for.

    Attributes:
        email: The email address.
        user_id: The user's id.

    """

    email: str
    user_id: str | None = None
    type: Literal["signin_link.requested"] = "signin_link.requested"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInLinkConsumedEvent:
    """A sign-in link signed a user in.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["signin_link.consumed"] = "signin_link.consumed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInLinkFailedEvent:
    """A sign-in link was refused.

    Attributes:
        reason: Why.

    """

    reason: Literal["expired", "invalid", "other_browser"]
    type: Literal["signin_link.failed"] = "signin_link.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInLinkRateLimitedEvent:
    """A sign-in link request hit its rate limit.

    Attributes:
        email: The email address.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    email: str
    retry_after: timedelta | None
    enforced: bool
    type: Literal["signin_link.rate_limited"] = "signin_link.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInCodeRequestedEvent:
    """A sign-in code was asked for.

    Attributes:
        email: The email address.
        user_id: The user's id.

    """

    email: str
    user_id: str | None = None
    type: Literal["signin_code.requested"] = "signin_code.requested"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInCodeVerifiedEvent:
    """A sign-in code signed a user in.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["signin_code.verified"] = "signin_code.verified"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInCodeFailedEvent:
    """A sign-in code was refused.

    Attributes:
        email: The email address.
        reason: Why.

    """

    email: str
    reason: SignInCodeFailureReason
    type: Literal["signin_code.failed"] = "signin_code.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInCodeRateLimitedEvent:
    """A sign-in code request hit its rate limit.

    Attributes:
        email: The email address.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    email: str
    retry_after: timedelta | None
    enforced: bool
    type: Literal["signin_code.rate_limited"] = "signin_code.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DeliveryFailedEvent:
    """A delivery hook raised.

    Attributes:
        hook: The hook that raised.
        invalidated: Whether the undelivered credential was revoked.
        error: The error's message.

    """

    hook: DeliveryHookName
    invalidated: bool
    error: str
    type: Literal["delivery.failed"] = "delivery.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaEnrollmentConfirmedEvent:
    """A user confirmed TOTP enrollment.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["mfa.enrollment.confirmed"] = "mfa.enrollment.confirmed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaVerifySucceededEvent:
    """A second factor was accepted.

    Attributes:
        user_id: The user's id.
        method: The factor used.
        remaining_recovery_codes: Recovery codes left, after a recovery code was used.

    """

    user_id: str
    method: Literal["totp", "recovery"]
    remaining_recovery_codes: int | None = None
    type: Literal["mfa.verify.succeeded"] = "mfa.verify.succeeded"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaVerifyFailedEvent:
    """A second factor was refused.

    Attributes:
        user_id: The user's id.
        reason: Why.

    """

    user_id: str
    reason: Literal["invalid", "replayed"]
    type: Literal["mfa.verify.failed"] = "mfa.verify.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaVerifyRateLimitedEvent:
    """Second-factor attempts hit their rate limit.

    Attributes:
        user_id: The user's id.
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).

    """

    user_id: str
    retry_after: timedelta
    enforced: bool
    type: Literal["mfa.verify.rate_limited"] = "mfa.verify.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaRecoveryCodesRegeneratedEvent:
    """A user's recovery codes were replaced.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["mfa.recovery_codes.regenerated"] = "mfa.recovery_codes.regenerated"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class MfaDisabledEvent:
    """A user's second factor was removed.

    Attributes:
        user_id: The user's id.

    """

    user_id: str
    type: Literal["mfa.disabled"] = "mfa.disabled"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyRegisteredEvent:
    """A passkey was registered.

    Attributes:
        user_id: The user's id.
        credential_id: The passkey's credential id.
        multi_device: Whether the passkey syncs across devices.

    """

    user_id: str
    credential_id: str
    multi_device: bool
    type: Literal["passkey.registered"] = "passkey.registered"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyRegistrationFailedEvent:
    """A passkey registration was refused.

    Attributes:
        user_id: The user's id.
        reason: Why.

    """

    user_id: str
    reason: PasskeyRegistrationFailureReason
    type: Literal["passkey.registration.failed"] = "passkey.registration.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyVerifySucceededEvent:
    """A passkey assertion was accepted.

    Attributes:
        user_id: The user's id.
        credential_id: The passkey's credential id.
        user_verified: Whether the authenticator verified the user.

    """

    user_id: str
    credential_id: str
    user_verified: bool
    type: Literal["passkey.verify.succeeded"] = "passkey.verify.succeeded"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyVerifyFailedEvent:
    """A passkey assertion was refused.

    Attributes:
        reason: Why.
        user_id: The user's id.
        credential_id: The passkey's credential id.

    """

    reason: PasskeyVerifyFailureReason
    user_id: str | None = None
    credential_id: str | None = None
    type: Literal["passkey.verify.failed"] = "passkey.verify.failed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyVerifyRateLimitedEvent:
    """Passkey assertions hit their rate limit.

    Attributes:
        retry_after: How long until a retry may succeed.
        enforced: Whether the limit refused the request (``False`` when it only reports).
        user_id: The user's id.
        credential_id: The passkey's credential id.

    """

    retry_after: timedelta
    enforced: bool
    user_id: str | None = None
    credential_id: str | None = None
    type: Literal["passkey.verify.rate_limited"] = "passkey.verify.rate_limited"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyRenamedEvent:
    """A passkey was renamed.

    Attributes:
        user_id: The user's id.
        credential_id: The passkey's credential id.

    """

    user_id: str
    credential_id: str
    type: Literal["passkey.renamed"] = "passkey.renamed"
    """Discriminant tag for this event variant."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PasskeyRemovedEvent:
    """A passkey was removed.

    Attributes:
        user_id: The user's id.
        credential_id: The passkey's credential id.

    """

    user_id: str
    credential_id: str
    type: Literal["passkey.removed"] = "passkey.removed"
    """Discriminant tag for this event variant."""


IdentityEvent: TypeAlias = (
    SignInSucceededEvent
    | SignInFailedEvent
    | SignInRateLimitedEvent
    | SignInLockedEvent
    | LockoutEvent
    | AccountUnlockRequestedEvent
    | AccountUnlockRateLimitedEvent
    | AccountUnlockCompletedEvent
    | AccountUnlockFailedEvent
    | SignUpEvent
    | PasswordUpgradedEvent
    | PasswordPolicyCheckUnavailableEvent
    | PasswordResetRequestedEvent
    | PasswordResetRateLimitedEvent
    | PasswordResetCompletedEvent
    | PasswordResetFailedEvent
    | CredentialMintFailedEvent
    | EmailVerificationRequestedEvent
    | EmailVerificationRateLimitedEvent
    | EmailVerificationCompletedEvent
    | EmailVerificationFailedEvent
    | SignInLinkRequestedEvent
    | SignInLinkConsumedEvent
    | SignInLinkFailedEvent
    | SignInLinkRateLimitedEvent
    | SignInCodeRequestedEvent
    | SignInCodeVerifiedEvent
    | SignInCodeFailedEvent
    | SignInCodeRateLimitedEvent
    | DeliveryFailedEvent
    | MfaEnrollmentConfirmedEvent
    | MfaVerifySucceededEvent
    | MfaVerifyFailedEvent
    | MfaVerifyRateLimitedEvent
    | MfaRecoveryCodesRegeneratedEvent
    | MfaDisabledEvent
    | PasskeyRegisteredEvent
    | PasskeyRegistrationFailedEvent
    | PasskeyVerifySucceededEvent
    | PasskeyVerifyFailedEvent
    | PasskeyVerifyRateLimitedEvent
    | PasskeyRenamedEvent
    | PasskeyRemovedEvent
)
"""Every event the identity service reports."""

RateLimitedEvent: TypeAlias = (
    SignInRateLimitedEvent
    | AccountUnlockRateLimitedEvent
    | PasswordResetRateLimitedEvent
    | EmailVerificationRateLimitedEvent
    | SignInLinkRateLimitedEvent
    | SignInCodeRateLimitedEvent
    | MfaVerifyRateLimitedEvent
    | PasskeyVerifyRateLimitedEvent
)
"""The events a rate limit reports."""

IdentityEventHook: TypeAlias = Callable[[IdentityEvent], Awaitable[None] | None]
"""Receives identity events: a plain or coroutine function."""


async def dispatch_identity_event(
    hook: IdentityEventHook | None, label: str, event: IdentityEvent
) -> None:
    """Call ``hook`` with ``event``, logging and swallowing whatever it raises."""
    if hook is None:
        return
    try:
        result = hook(event)
        if inspect.isawaitable(result):
            await result
    except Exception:
        _LOGGER.exception("%s on_event hook failed", label)

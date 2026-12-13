<?php

declare(strict_types=1);

namespace Udibo\OAuth2\Identity;

/** Identity lifecycle notifications. */
enum IdentityEventType: string
{
    /** Account created. */
    case SignUp = 'sign_up';
    /** Identifier budget exhausted. */
    case SignInRateLimited = 'sign_in.rate_limited';
    /** Credentials accepted. */
    case SignInSucceeded = 'sign_in.succeeded';
    /** Account already locked. */
    case SignInLocked = 'sign_in.locked';
    /** Password sign-in rejected. */
    case SignInFailed = 'sign_in.failed';
    /** Failure budget exhausted. */
    case Lockout = 'lockout';
    /** Password reset requested. */
    case PasswordResetRequested = 'password_reset.requested';
    /** Password reset completed. */
    case PasswordResetCompleted = 'password_reset.completed';
    /** Password reset failed. */
    case PasswordResetFailed = 'password_reset.failed';
    /** Password reset rate limited. */
    case PasswordResetRateLimited = 'password_reset.rate_limited';
    /** Account unlock requested. */
    case AccountUnlockRequested = 'account_unlock.requested';
    /** Account unlock completed. */
    case AccountUnlockCompleted = 'account_unlock.completed';
    /** Account unlock failed. */
    case AccountUnlockFailed = 'account_unlock.failed';
    /** Account unlock rate limited. */
    case AccountUnlockRateLimited = 'account_unlock.rate_limited';
    /** Email verification requested. */
    case EmailVerificationRequested = 'email_verification.requested';
    /** Email verification completed. */
    case EmailVerificationCompleted = 'email_verification.completed';
    /** Email verification failed. */
    case EmailVerificationFailed = 'email_verification.failed';
    /** Email verification rate limited. */
    case EmailVerificationRateLimited = 'email_verification.rate_limited';
    /** The store could not issue a credential. */
    case CredentialMintFailed = 'credential_mint.failed';
    /** The application delivery hook failed. */
    case DeliveryFailed = 'delivery.failed';
    /** Sign-in link requested. */
    case SignInLinkRequested = 'signin_link.requested';
    /** Sign-in link rate limited. */
    case SignInLinkRateLimited = 'signin_link.rate_limited';
    /** Sign-in link failed. */
    case SignInLinkFailed = 'signin_link.failed';
    /** Sign-in link consumed. */
    case SignInLinkConsumed = 'signin_link.consumed';
    /** Sign-in code requested. */
    case SignInCodeRequested = 'signin_code.requested';
    /** Sign-in code rate limited. */
    case SignInCodeRateLimited = 'signin_code.rate_limited';
    /** Sign-in code failed. */
    case SignInCodeFailed = 'signin_code.failed';
    /** Sign-in code verified. */
    case SignInCodeVerified = 'signin_code.verified';
    /** Native password replaced the imported credential. */
    case PasswordUpgraded = 'password.upgraded';
    /** MFA enrollment confirmed. */
    case MfaEnrollmentConfirmed = 'mfa.enrollment.confirmed';
    /** MFA verify succeeded. */
    case MfaVerifySucceeded = 'mfa.verify.succeeded';
    /** MFA verify failed. */
    case MfaVerifyFailed = 'mfa.verify.failed';
    /** MFA verify rate limited. */
    case MfaVerifyRateLimited = 'mfa.verify.rate_limited';
    /** MFA recovery codes regenerated. */
    case MfaRecoveryCodesRegenerated = 'mfa.recovery_codes.regenerated';
    /** MFA disabled. */
    case MfaDisabled = 'mfa.disabled';
    /** A remote password policy check was unavailable. */
    case PasswordPolicyCheckUnavailable = "password_policy.check_unavailable";
    /** passkey registered. */
    case PasskeyRegistered = 'passkey.registered';
    /** passkey registration failed. */
    case PasskeyRegistrationFailed = 'passkey.registration.failed';
    /** passkey verify succeeded. */
    case PasskeyVerifySucceeded = 'passkey.verify.succeeded';
    /** passkey verify failed. */
    case PasskeyVerifyFailed = 'passkey.verify.failed';
    /** passkey verify rate limited. */
    case PasskeyVerifyRateLimited = 'passkey.verify.rate_limited';
    /** passkey renamed. */
    case PasskeyRenamed = 'passkey.renamed';
    /** passkey removed. */
    case PasskeyRemoved = 'passkey.removed';
}

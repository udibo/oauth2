//! Identity flow events, the observability seam for audit capture.
//!
//! The identity service emits an [`IdentityEvent`] after each significant
//! outcome; wire an [`IdentityEventHook`] to persist them. Some outcomes are
//! visible only here, because the flow that produced them answers uniformly
//! by design: `delivery.failed` and `credential_mint.failed` are the only
//! signals that a message never went out or a credential was never minted.
//!
//! Events say whether an identifier resolved to an account, so keep them
//! server-side; shown to the user, they become an enumeration oracle.
//!
//! Events serialize as TypeScript's do: `{"type": "sign_in.failed", ...}`
//! with camelCase fields, durations in milliseconds and times in epoch
//! milliseconds.

use std::fmt;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde::{Serialize, Serializer};

use crate::error::IdentityError;

/// Why a sign-in failed. Internal detail, never shown to the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignInFailureReason {
    /// No account has the identifier.
    UnknownIdentifier,
    /// The account has no password.
    NoPassword,
    /// The password did not match.
    WrongPassword,
    /// The password could not be checked, such as an imported hash whose
    /// verifier failed.
    NotChecked,
}

/// Why a sign-in code failed. Internal detail: the service answers every one
/// of these as `invalid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignInCodeFailureReason {
    /// Wrong code, or no active code.
    Invalid,
    /// The code is past its lifetime.
    Expired,
    /// The attempt budget is spent.
    Locked,
    /// No account has the email.
    UnknownEmail,
}

/// Why a link-based flow (verification, unlock) failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum LinkFailureReason {
    /// The link is past its lifetime.
    Expired,
    /// The link is unknown, spent or for another purpose.
    Invalid,
}

/// Why a sign-in link failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignInLinkFailureReason {
    /// The link is past its lifetime.
    Expired,
    /// The link is unknown, spent or for another purpose.
    Invalid,
    /// The link was opened in a browser other than the one that asked for it.
    OtherBrowser,
}

/// Why a password reset failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PasswordResetFailureReason {
    /// The reset link did not redeem.
    InvalidToken,
    /// The new credential could not be written.
    CredentialWriteFailed,
    /// Sessions could not be revoked after the credential changed.
    SessionRevocationFailed,
    /// The lockout counter could not be cleared.
    LockoutResetFailed,
}

/// The flow whose credential could not be minted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CredentialMintFlow {
    /// A password-reset link.
    PasswordReset,
    /// A sign-in link.
    SigninLink,
    /// A sign-in code.
    SigninCode,
}

impl CredentialMintFlow {
    /// `password_reset`, `signin_link` or `signin_code`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PasswordReset => "password_reset",
            Self::SigninLink => "signin_link",
            Self::SigninCode => "signin_code",
        }
    }
}

/// The delivery hook that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[non_exhaustive]
pub enum DeliveryHookName {
    /// `sendEmailVerification`.
    #[serde(rename = "sendEmailVerification")]
    SendEmailVerification,
    /// `sendPasswordReset`.
    #[serde(rename = "sendPasswordReset")]
    SendPasswordReset,
    /// `sendAccountUnlock`.
    #[serde(rename = "sendAccountUnlock")]
    SendAccountUnlock,
    /// `sendSignInLink`.
    #[serde(rename = "sendSignInLink")]
    SendSignInLink,
    /// `sendSignInCode`.
    #[serde(rename = "sendSignInCode")]
    SendSignInCode,
}

impl DeliveryHookName {
    /// The TypeScript hook name, such as `sendPasswordReset`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SendEmailVerification => "sendEmailVerification",
            Self::SendPasswordReset => "sendPasswordReset",
            Self::SendAccountUnlock => "sendAccountUnlock",
            Self::SendSignInLink => "sendSignInLink",
            Self::SendSignInCode => "sendSignInCode",
        }
    }
}

/// The second factor a verification used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MfaMethod {
    /// A TOTP code.
    Totp,
    /// A recovery code.
    Recovery,
}

/// Why an MFA verification failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MfaFailureReason {
    /// The code did not match.
    Invalid,
    /// The code's time step was already spent.
    Replayed,
}

/// Why a passkey registration failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PasskeyRegistrationFailureReason {
    /// The challenge expired or was already used.
    ExpiredChallenge,
    /// The response did not verify.
    Invalid,
    /// The credential is already registered.
    Duplicate,
    /// The user holds as many passkeys as allowed.
    LimitReached,
}

/// Why a passkey sign-in failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PasskeyVerifyFailureReason {
    /// The challenge expired or was already used.
    ExpiredChallenge,
    /// No passkey has the credential id.
    UnknownPasskey,
    /// The assertion did not verify.
    Invalid,
    /// The signature counter went backwards.
    SignCount,
    /// The assertion was already used.
    Replayed,
}

fn millis<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
}

fn optional_millis<S: Serializer>(
    duration: &Option<Duration>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match duration {
        Some(duration) => millis(duration, serializer),
        None => serializer.serialize_none(),
    }
}

fn optional_epoch_millis<S: Serializer>(
    time: &Option<SystemTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match time {
        Some(time) => millis(
            &time
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default(),
            serializer,
        ),
        None => serializer.serialize_none(),
    }
}

/// One identity outcome. Variant names follow TypeScript's `type` strings,
/// which [`IdentityEvent::kind`] answers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all_fields = "camelCase")]
#[non_exhaustive]
pub enum IdentityEvent {
    /// `sign_in.succeeded`.
    #[serde(rename = "sign_in.succeeded")]
    SignInSucceeded {
        /// The user signed in.
        user_id: String,
        /// The identifier as typed.
        identifier: String,
    },
    /// `sign_in.failed`.
    #[serde(rename = "sign_in.failed")]
    SignInFailed {
        /// The identifier as typed.
        identifier: String,
        /// Why.
        reason: SignInFailureReason,
        /// The account the identifier reached, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
    /// `sign_in.rate_limited`.
    #[serde(rename = "sign_in.rate_limited")]
    SignInRateLimited {
        /// The identifier as typed.
        identifier: String,
        /// How long until a retry is allowed.
        #[serde(rename = "retryAfterMs", serialize_with = "millis")]
        retry_after: Duration,
        /// Whether the attempt was refused (`false` in log-only mode).
        enforced: bool,
    },
    /// `sign_in.locked`: a sign-in refused because the account is locked.
    #[serde(rename = "sign_in.locked")]
    SignInLocked {
        /// The locked account.
        user_id: String,
        /// The identifier as typed.
        identifier: String,
        /// Whether the attempt was refused.
        enforced: bool,
    },
    /// `lockout`: a failure that locked the account.
    #[serde(rename = "lockout")]
    Lockout {
        /// The locked account.
        user_id: String,
        /// The identifier as typed.
        identifier: String,
        /// Failures counted in the window.
        failures: u32,
        /// When the lock ends, if it is timed.
        #[serde(
            serialize_with = "optional_epoch_millis",
            skip_serializing_if = "Option::is_none"
        )]
        locked_until: Option<SystemTime>,
        /// Whether the lock is enforced.
        enforced: bool,
    },
    /// `account_unlock.requested`.
    #[serde(rename = "account_unlock.requested")]
    AccountUnlockRequested {
        /// The locked account.
        user_id: String,
        /// Where the unlock link went.
        email: String,
    },
    /// `account_unlock.rate_limited`.
    #[serde(rename = "account_unlock.rate_limited")]
    AccountUnlockRateLimited {
        /// The locked account.
        user_id: String,
        /// Where the unlock link would have gone.
        email: String,
        /// How long until a retry is allowed.
        #[serde(rename = "retryAfterMs", serialize_with = "millis")]
        retry_after: Duration,
        /// Whether the request was refused.
        enforced: bool,
    },
    /// `account_unlock.completed`.
    #[serde(rename = "account_unlock.completed")]
    AccountUnlockCompleted {
        /// The unlocked account.
        user_id: String,
    },
    /// `account_unlock.failed`.
    #[serde(rename = "account_unlock.failed")]
    AccountUnlockFailed {
        /// Why.
        reason: LinkFailureReason,
    },
    /// `sign_up`.
    #[serde(rename = "sign_up")]
    SignUp {
        /// The new account.
        user_id: String,
    },
    /// `password.upgraded`: an imported hash replaced by a native credential.
    #[serde(rename = "password.upgraded")]
    PasswordUpgraded {
        /// The account.
        user_id: String,
        /// The legacy verifier that accepted the password.
        verifier_id: String,
    },
    /// `password_policy.check_unavailable`.
    #[serde(rename = "password_policy.check_unavailable")]
    PasswordPolicyCheckUnavailable {
        /// The validator that could not complete.
        validator: String,
        /// Whether the password was accepted anyway.
        failed_open: bool,
        /// The failure, for logs.
        error: String,
    },
    /// `password_reset.requested`.
    #[serde(rename = "password_reset.requested")]
    PasswordResetRequested {
        /// The address typed.
        email: String,
        /// The account it reached, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
    /// `password_reset.rate_limited`.
    #[serde(rename = "password_reset.rate_limited")]
    PasswordResetRateLimited {
        /// The address typed.
        email: String,
        /// How long until a retry is allowed.
        #[serde(rename = "retryAfterMs", serialize_with = "millis")]
        retry_after: Duration,
        /// Whether the request was refused.
        enforced: bool,
    },
    /// `password_reset.completed`.
    #[serde(rename = "password_reset.completed")]
    PasswordResetCompleted {
        /// The account.
        user_id: String,
        /// Sessions revoked with the reset.
        sessions_revoked: u64,
    },
    /// `password_reset.failed`.
    #[serde(rename = "password_reset.failed")]
    PasswordResetFailed {
        /// Why.
        reason: PasswordResetFailureReason,
        /// The account, when the link resolved one.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
    /// `credential_mint.failed`: a token or code store failed while minting.
    #[serde(rename = "credential_mint.failed")]
    CredentialMintFailed {
        /// The flow.
        flow: CredentialMintFlow,
        /// The failure, for logs.
        error: String,
    },
    /// `email_verification.requested`.
    #[serde(rename = "email_verification.requested")]
    EmailVerificationRequested {
        /// The account.
        user_id: String,
        /// The address being verified.
        email: String,
    },
    /// `email_verification.rate_limited`.
    #[serde(rename = "email_verification.rate_limited")]
    EmailVerificationRateLimited {
        /// The account.
        user_id: String,
        /// The address being verified.
        email: String,
        /// How long until a retry is allowed.
        #[serde(rename = "retryAfterMs", serialize_with = "millis")]
        retry_after: Duration,
        /// Whether the request was refused.
        enforced: bool,
    },
    /// `email_verification.completed`.
    #[serde(rename = "email_verification.completed")]
    EmailVerificationCompleted {
        /// The account.
        user_id: String,
        /// The address verified, when the link carried one.
        #[serde(skip_serializing_if = "Option::is_none")]
        email: Option<String>,
    },
    /// `email_verification.failed`.
    #[serde(rename = "email_verification.failed")]
    EmailVerificationFailed {
        /// Why.
        reason: LinkFailureReason,
    },
    /// `signin_link.requested`.
    #[serde(rename = "signin_link.requested")]
    SigninLinkRequested {
        /// The address typed.
        email: String,
        /// The account it reached, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
    /// `signin_link.consumed`.
    #[serde(rename = "signin_link.consumed")]
    SigninLinkConsumed {
        /// The account signed in.
        user_id: String,
    },
    /// `signin_link.failed`.
    #[serde(rename = "signin_link.failed")]
    SigninLinkFailed {
        /// Why.
        reason: SignInLinkFailureReason,
    },
    /// `signin_link.rate_limited`.
    #[serde(rename = "signin_link.rate_limited")]
    SigninLinkRateLimited {
        /// The address typed.
        email: String,
        /// How long until a retry is allowed, if known.
        #[serde(
            rename = "retryAfterMs",
            serialize_with = "optional_millis",
            skip_serializing_if = "Option::is_none"
        )]
        retry_after: Option<Duration>,
        /// Whether the request was refused.
        enforced: bool,
    },
    /// `signin_code.requested`.
    #[serde(rename = "signin_code.requested")]
    SigninCodeRequested {
        /// The address typed.
        email: String,
        /// The account it reached, if any.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
    },
    /// `signin_code.verified`.
    #[serde(rename = "signin_code.verified")]
    SigninCodeVerified {
        /// The account signed in.
        user_id: String,
    },
    /// `signin_code.failed`.
    #[serde(rename = "signin_code.failed")]
    SigninCodeFailed {
        /// The address typed.
        email: String,
        /// Why.
        reason: SignInCodeFailureReason,
    },
    /// `signin_code.rate_limited`.
    #[serde(rename = "signin_code.rate_limited")]
    SigninCodeRateLimited {
        /// The address typed.
        email: String,
        /// How long until a retry is allowed, if known.
        #[serde(
            rename = "retryAfterMs",
            serialize_with = "optional_millis",
            skip_serializing_if = "Option::is_none"
        )]
        retry_after: Option<Duration>,
        /// Whether the request was refused.
        enforced: bool,
    },
    /// `delivery.failed`: a delivery hook failed. With `invalidated: false`
    /// the cleanup failed too and an unsent credential is live until it
    /// expires.
    #[serde(rename = "delivery.failed")]
    DeliveryFailed {
        /// The hook.
        hook: DeliveryHookName,
        /// Whether the unsent credential was invalidated.
        invalidated: bool,
        /// The failure, for logs.
        error: String,
    },
    /// `mfa.enrollment.confirmed`.
    #[serde(rename = "mfa.enrollment.confirmed")]
    MfaEnrollmentConfirmed {
        /// The account.
        user_id: String,
    },
    /// `mfa.verify.succeeded`.
    #[serde(rename = "mfa.verify.succeeded")]
    MfaVerifySucceeded {
        /// The account.
        user_id: String,
        /// The factor used.
        method: MfaMethod,
        /// Recovery codes left, after a recovery code.
        #[serde(skip_serializing_if = "Option::is_none")]
        remaining_recovery_codes: Option<u32>,
    },
    /// `mfa.verify.failed`.
    #[serde(rename = "mfa.verify.failed")]
    MfaVerifyFailed {
        /// The account.
        user_id: String,
        /// Why.
        reason: MfaFailureReason,
    },
    /// `mfa.verify.rate_limited`.
    #[serde(rename = "mfa.verify.rate_limited")]
    MfaVerifyRateLimited {
        /// The account.
        user_id: String,
        /// How long until a retry is allowed.
        #[serde(rename = "retryAfterMs", serialize_with = "millis")]
        retry_after: Duration,
        /// Whether the attempt was refused.
        enforced: bool,
    },
    /// `mfa.recovery_codes.regenerated`.
    #[serde(rename = "mfa.recovery_codes.regenerated")]
    MfaRecoveryCodesRegenerated {
        /// The account.
        user_id: String,
    },
    /// `mfa.disabled`.
    #[serde(rename = "mfa.disabled")]
    MfaDisabled {
        /// The account.
        user_id: String,
    },
    /// `passkey.registered`.
    #[serde(rename = "passkey.registered")]
    PasskeyRegistered {
        /// The account.
        user_id: String,
        /// The new credential.
        credential_id: String,
        /// Whether the credential is backup-eligible (synced).
        multi_device: bool,
    },
    /// `passkey.registration.failed`.
    #[serde(rename = "passkey.registration.failed")]
    PasskeyRegistrationFailed {
        /// The account.
        user_id: String,
        /// Why.
        reason: PasskeyRegistrationFailureReason,
    },
    /// `passkey.verify.succeeded`.
    #[serde(rename = "passkey.verify.succeeded")]
    PasskeyVerifySucceeded {
        /// The account.
        user_id: String,
        /// The credential used.
        credential_id: String,
        /// Whether the authenticator verified the user.
        user_verified: bool,
    },
    /// `passkey.verify.failed`.
    #[serde(rename = "passkey.verify.failed")]
    PasskeyVerifyFailed {
        /// Why.
        reason: PasskeyVerifyFailureReason,
        /// The account, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        /// The credential, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
    },
    /// `passkey.verify.rate_limited`.
    #[serde(rename = "passkey.verify.rate_limited")]
    PasskeyVerifyRateLimited {
        /// The account, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        user_id: Option<String>,
        /// The credential, when known.
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        /// How long until a retry is allowed.
        #[serde(rename = "retryAfterMs", serialize_with = "millis")]
        retry_after: Duration,
        /// Whether the attempt was refused.
        enforced: bool,
    },
    /// `passkey.renamed`.
    #[serde(rename = "passkey.renamed")]
    PasskeyRenamed {
        /// The account.
        user_id: String,
        /// The credential.
        credential_id: String,
    },
    /// `passkey.removed`.
    #[serde(rename = "passkey.removed")]
    PasskeyRemoved {
        /// The account.
        user_id: String,
        /// The credential.
        credential_id: String,
    },
}

impl IdentityEvent {
    /// The TypeScript `type` string, such as `sign_in.failed`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SignInSucceeded { .. } => "sign_in.succeeded",
            Self::SignInFailed { .. } => "sign_in.failed",
            Self::SignInRateLimited { .. } => "sign_in.rate_limited",
            Self::SignInLocked { .. } => "sign_in.locked",
            Self::Lockout { .. } => "lockout",
            Self::AccountUnlockRequested { .. } => "account_unlock.requested",
            Self::AccountUnlockRateLimited { .. } => "account_unlock.rate_limited",
            Self::AccountUnlockCompleted { .. } => "account_unlock.completed",
            Self::AccountUnlockFailed { .. } => "account_unlock.failed",
            Self::SignUp { .. } => "sign_up",
            Self::PasswordUpgraded { .. } => "password.upgraded",
            Self::PasswordPolicyCheckUnavailable { .. } => "password_policy.check_unavailable",
            Self::PasswordResetRequested { .. } => "password_reset.requested",
            Self::PasswordResetRateLimited { .. } => "password_reset.rate_limited",
            Self::PasswordResetCompleted { .. } => "password_reset.completed",
            Self::PasswordResetFailed { .. } => "password_reset.failed",
            Self::CredentialMintFailed { .. } => "credential_mint.failed",
            Self::EmailVerificationRequested { .. } => "email_verification.requested",
            Self::EmailVerificationRateLimited { .. } => "email_verification.rate_limited",
            Self::EmailVerificationCompleted { .. } => "email_verification.completed",
            Self::EmailVerificationFailed { .. } => "email_verification.failed",
            Self::SigninLinkRequested { .. } => "signin_link.requested",
            Self::SigninLinkConsumed { .. } => "signin_link.consumed",
            Self::SigninLinkFailed { .. } => "signin_link.failed",
            Self::SigninLinkRateLimited { .. } => "signin_link.rate_limited",
            Self::SigninCodeRequested { .. } => "signin_code.requested",
            Self::SigninCodeVerified { .. } => "signin_code.verified",
            Self::SigninCodeFailed { .. } => "signin_code.failed",
            Self::SigninCodeRateLimited { .. } => "signin_code.rate_limited",
            Self::DeliveryFailed { .. } => "delivery.failed",
            Self::MfaEnrollmentConfirmed { .. } => "mfa.enrollment.confirmed",
            Self::MfaVerifySucceeded { .. } => "mfa.verify.succeeded",
            Self::MfaVerifyFailed { .. } => "mfa.verify.failed",
            Self::MfaVerifyRateLimited { .. } => "mfa.verify.rate_limited",
            Self::MfaRecoveryCodesRegenerated { .. } => "mfa.recovery_codes.regenerated",
            Self::MfaDisabled { .. } => "mfa.disabled",
            Self::PasskeyRegistered { .. } => "passkey.registered",
            Self::PasskeyRegistrationFailed { .. } => "passkey.registration.failed",
            Self::PasskeyVerifySucceeded { .. } => "passkey.verify.succeeded",
            Self::PasskeyVerifyFailed { .. } => "passkey.verify.failed",
            Self::PasskeyVerifyRateLimited { .. } => "passkey.verify.rate_limited",
            Self::PasskeyRenamed { .. } => "passkey.renamed",
            Self::PasskeyRemoved { .. } => "passkey.removed",
        }
    }
}

impl fmt::Display for IdentityEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind())
    }
}

/// Receives identity events. A closure `Fn(&IdentityEvent)` is a hook.
#[async_trait]
pub trait IdentityEventHook: Send + Sync {
    /// Handles `event`.
    ///
    /// # Errors
    ///
    /// A failure is logged through `tracing` and never fails the flow.
    async fn on_event(&self, event: &IdentityEvent) -> Result<(), IdentityError>;
}

#[async_trait]
impl<F> IdentityEventHook for F
where
    F: Fn(&IdentityEvent) + Send + Sync,
{
    async fn on_event(&self, event: &IdentityEvent) -> Result<(), IdentityError> {
        self(event);
        Ok(())
    }
}

/// Calls `hook` with `event`, logging rather than returning its failure, so a
/// broken audit sink never breaks sign-in.
pub(crate) async fn dispatch_identity_event(
    hook: Option<&dyn IdentityEventHook>,
    label: &str,
    event: &IdentityEvent,
) {
    let Some(hook) = hook else {
        return;
    };
    if let Err(error) = hook.on_event(event).await {
        tracing::error!(%error, event = event.kind(), "{label} onEvent hook failed");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use futures_executor::block_on;
    use serde_json::json;

    use super::*;

    #[test]
    fn serializes_as_typescript_does() {
        let event = IdentityEvent::SignInRateLimited {
            identifier: "a@b.co".into(),
            retry_after: Duration::from_millis(4_242),
            enforced: true,
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"type": "sign_in.rate_limited", "identifier": "a@b.co", "retryAfterMs": 4242, "enforced": true})
        );
        let event = IdentityEvent::SignInFailed {
            identifier: "x".into(),
            reason: SignInFailureReason::UnknownIdentifier,
            user_id: None,
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"type": "sign_in.failed", "identifier": "x", "reason": "unknown_identifier"})
        );
        let event = IdentityEvent::DeliveryFailed {
            hook: DeliveryHookName::SendSignInCode,
            invalidated: false,
            error: "smtp".into(),
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"type": "delivery.failed", "hook": "sendSignInCode", "invalidated": false, "error": "smtp"})
        );
        let event = IdentityEvent::Lockout {
            user_id: "u1".into(),
            identifier: "x".into(),
            failures: 5,
            locked_until: Some(SystemTime::UNIX_EPOCH + Duration::from_millis(1_000)),
            enforced: true,
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            json!({"type": "lockout", "userId": "u1", "identifier": "x", "failures": 5, "lockedUntil": 1000, "enforced": true})
        );
    }

    #[test]
    fn names_each_event_by_its_serialized_type() {
        let events = [
            IdentityEvent::SignUp {
                user_id: "u".into(),
            },
            IdentityEvent::MfaDisabled {
                user_id: "u".into(),
            },
            IdentityEvent::SigninLinkFailed {
                reason: SignInLinkFailureReason::OtherBrowser,
            },
        ];
        for event in events {
            assert_eq!(serde_json::to_value(&event).unwrap()["type"], event.kind());
        }
    }

    struct Failing;

    #[async_trait]
    impl IdentityEventHook for Failing {
        async fn on_event(&self, _: &IdentityEvent) -> Result<(), IdentityError> {
            Err(IdentityError::unexpected("audit store down"))
        }
    }

    #[test]
    fn swallows_a_failing_hook() {
        let event = IdentityEvent::SignUp {
            user_id: "u".into(),
        };
        block_on(dispatch_identity_event(Some(&Failing), "test", &event));
        block_on(dispatch_identity_event(None, "test", &event));
        let seen = Mutex::new(Vec::new());
        let hook = |event: &IdentityEvent| seen.lock().unwrap().push(event.kind());
        block_on(dispatch_identity_event(Some(&hook), "test", &event));
        assert_eq!(*seen.lock().unwrap(), ["sign_up"]);
    }
}

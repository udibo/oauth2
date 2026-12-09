//! The identity error contract: a stable code a front end can switch on, and
//! the HTTP status each code is conventionally answered with.

use std::error::Error as StdError;
use std::fmt;
use std::time::Duration;

use udibo_oauth2::error::OAuth2Error;

/// A stable, machine-readable identity error code.
///
/// The crate raises `rate_limited`, `weak_password` and the `mfa_*` and
/// `passkey_*` codes, and the axum routes answer `forbidden_origin`,
/// `invalid_credentials` and `invalid_token`; the rest are for your stores and
/// routes (`identifier_taken` on a duplicate sign-up, `captcha_failed` after a
/// failed challenge). [`IdentityErrorCode::Unexpected`] is a failure with no
/// code: a store or hook that could not do its work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdentityErrorCode {
    /// `invalid_credentials`: a failed sign-in.
    InvalidCredentials,
    /// `invalid_token`: a token or code that does not redeem.
    InvalidToken,
    /// `rate_limited`: too many attempts.
    RateLimited,
    /// `weak_password`: the password policy refused the password.
    WeakPassword,
    /// `identifier_taken`: a sign-up for an identifier already in use.
    IdentifierTaken,
    /// `email_not_verified`: the flow needs a verified address.
    EmailNotVerified,
    /// `mfa_not_enrolled`: the user has no second factor to use.
    MfaNotEnrolled,
    /// `mfa_already_enrolled`: the user already has a second factor.
    MfaAlreadyEnrolled,
    /// `passkey_limit_reached`: the user holds as many passkeys as allowed.
    PasskeyLimitReached,
    /// `passkey_not_registered`: the passkey is not the user's.
    PasskeyNotRegistered,
    /// `captcha_failed`: the bot challenge did not pass.
    CaptchaFailed,
    /// `forbidden_origin`: the request did not come from the app's origin.
    ForbiddenOrigin,
    /// A store, hook or backend failed. TypeScript throws these as plain
    /// errors; they answer 500 and their message is never shown.
    Unexpected,
}

impl IdentityErrorCode {
    /// The code as it appears on the wire. [`IdentityErrorCode::Unexpected`]
    /// is `server_error`, the code adapters answer a failure with.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::InvalidToken => "invalid_token",
            Self::RateLimited => "rate_limited",
            Self::WeakPassword => "weak_password",
            Self::IdentifierTaken => "identifier_taken",
            Self::EmailNotVerified => "email_not_verified",
            Self::MfaNotEnrolled => "mfa_not_enrolled",
            Self::MfaAlreadyEnrolled => "mfa_already_enrolled",
            Self::PasskeyLimitReached => "passkey_limit_reached",
            Self::PasskeyNotRegistered => "passkey_not_registered",
            Self::CaptchaFailed => "captcha_failed",
            Self::ForbiddenOrigin => "forbidden_origin",
            Self::Unexpected => "server_error",
        }
    }

    /// The HTTP status conventionally paired with the code.
    pub fn status(self) -> u16 {
        match self {
            Self::InvalidCredentials => 401,
            Self::InvalidToken => 400,
            Self::RateLimited => 429,
            Self::WeakPassword => 422,
            Self::IdentifierTaken
            | Self::MfaNotEnrolled
            | Self::MfaAlreadyEnrolled
            | Self::PasskeyLimitReached
            | Self::PasskeyNotRegistered => 409,
            Self::EmailNotVerified | Self::CaptchaFailed | Self::ForbiddenOrigin => 403,
            Self::Unexpected => 500,
        }
    }
}

impl fmt::Display for IdentityErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An identity flow error. Return it from your stores (`identifier_taken` on
/// a duplicate) and validators; the axum routes answer `{ "error": code }`
/// with [`IdentityErrorCode::status`].
///
/// ```
/// use std::time::Duration;
/// use udibo_oauth2_identity::error::{IdentityError, IdentityErrorCode};
///
/// let error = IdentityError::new(IdentityErrorCode::RateLimited)
///     .with_message("slow down")
///     .with_retry_after(Duration::from_secs(5));
/// assert_eq!(error.code(), IdentityErrorCode::RateLimited);
/// assert_eq!(error.message(), "slow down");
/// assert_eq!(error.retry_after(), Some(Duration::from_secs(5)));
/// ```
pub struct IdentityError {
    code: IdentityErrorCode,
    message: Option<String>,
    retry_after: Option<Duration>,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl IdentityError {
    /// An error with `code`, whose message is the code until
    /// [`with_message`](Self::with_message) sets one.
    pub fn new(code: IdentityErrorCode) -> Self {
        Self {
            code,
            message: None,
            retry_after: None,
            source: None,
        }
    }

    /// A failure with no identity code, for a store or hook that could not do
    /// its work. `source` is kept for logs and never shown to a caller.
    pub fn unexpected(source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self::new(IdentityErrorCode::Unexpected).with_source(source)
    }

    /// Sets the human-readable message.
    #[must_use]
    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(message.into());
        self
    }

    /// Sets how long a `rate_limited` caller should wait before retrying.
    #[must_use]
    pub fn with_retry_after(mut self, retry_after: Duration) -> Self {
        self.retry_after = Some(retry_after);
        self
    }

    /// Sets the underlying error.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        self.source = Some(source.into());
        self
    }

    /// The stable code.
    pub fn code(&self) -> IdentityErrorCode {
        self.code
    }

    /// The message: the one set, or the code.
    pub fn message(&self) -> &str {
        self.message.as_deref().unwrap_or(self.code.as_str())
    }

    /// For `rate_limited`: how long until the caller may retry, if known.
    pub fn retry_after(&self) -> Option<Duration> {
        self.retry_after
    }

    /// The HTTP status conventionally paired with the code.
    pub fn status(&self) -> u16 {
        self.code.status()
    }
}

impl fmt::Debug for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityError")
            .field("code", &self.code)
            .field("message", &self.message())
            .field("retry_after", &self.retry_after)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl StdError for IdentityError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

impl From<OAuth2Error> for IdentityError {
    /// An [`OAuth2Error`] from a shared store or the authorization server is
    /// an unexpected failure of the identity flow.
    fn from(error: OAuth2Error) -> Self {
        Self::unexpected(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carries_a_code_and_an_optional_retry_after() {
        let error = IdentityError::new(IdentityErrorCode::RateLimited)
            .with_message("slow down")
            .with_retry_after(Duration::from_millis(5000));
        assert_eq!(error.code(), IdentityErrorCode::RateLimited);
        assert_eq!(error.retry_after(), Some(Duration::from_millis(5000)));
        assert_eq!(error.to_string(), "slow down");
    }

    #[test]
    fn maps_codes_to_conventional_statuses() {
        use IdentityErrorCode::*;
        let expected = [
            (InvalidCredentials, 401),
            (InvalidToken, 400),
            (RateLimited, 429),
            (WeakPassword, 422),
            (IdentifierTaken, 409),
            (EmailNotVerified, 403),
            (MfaNotEnrolled, 409),
            (MfaAlreadyEnrolled, 409),
            (PasskeyLimitReached, 409),
            (PasskeyNotRegistered, 409),
            (CaptchaFailed, 403),
            (ForbiddenOrigin, 403),
            (Unexpected, 500),
        ];
        for (code, status) in expected {
            assert_eq!(code.status(), status, "{code}");
        }
    }

    #[test]
    fn defaults_the_message_to_the_code() {
        let error = IdentityError::new(IdentityErrorCode::CaptchaFailed);
        assert_eq!(error.message(), "captcha_failed");
        assert_eq!(error.status(), 403);
        let error = IdentityError::new(IdentityErrorCode::ForbiddenOrigin);
        assert_eq!(error.message(), "forbidden_origin");
        assert_eq!(error.status(), 403);
    }

    #[test]
    fn keeps_an_unexpected_failures_source() {
        let error = IdentityError::unexpected("database down");
        assert_eq!(error.code(), IdentityErrorCode::Unexpected);
        assert_eq!(error.status(), 500);
        assert_eq!(
            StdError::source(&error).map(ToString::to_string).as_deref(),
            Some("database down")
        );
    }
}

#[cfg(test)]
mod spec_identity {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "tests fail by panicking"
    )]

    use super::IdentityErrorCode;

    /// Every code but `Unexpected`. The match fails to compile when a
    /// variant is added and not listed here.
    const CODES: [IdentityErrorCode; 12] = [
        IdentityErrorCode::InvalidCredentials,
        IdentityErrorCode::InvalidToken,
        IdentityErrorCode::RateLimited,
        IdentityErrorCode::WeakPassword,
        IdentityErrorCode::IdentifierTaken,
        IdentityErrorCode::EmailNotVerified,
        IdentityErrorCode::MfaNotEnrolled,
        IdentityErrorCode::MfaAlreadyEnrolled,
        IdentityErrorCode::PasskeyLimitReached,
        IdentityErrorCode::PasskeyNotRegistered,
        IdentityErrorCode::CaptchaFailed,
        IdentityErrorCode::ForbiddenOrigin,
    ];

    fn listed(code: IdentityErrorCode) -> bool {
        match code {
            IdentityErrorCode::Unexpected => false,
            IdentityErrorCode::InvalidCredentials
            | IdentityErrorCode::InvalidToken
            | IdentityErrorCode::RateLimited
            | IdentityErrorCode::WeakPassword
            | IdentityErrorCode::IdentifierTaken
            | IdentityErrorCode::EmailNotVerified
            | IdentityErrorCode::MfaNotEnrolled
            | IdentityErrorCode::MfaAlreadyEnrolled
            | IdentityErrorCode::PasskeyLimitReached
            | IdentityErrorCode::PasskeyNotRegistered
            | IdentityErrorCode::CaptchaFailed
            | IdentityErrorCode::ForbiddenOrigin => CODES.contains(&code),
        }
    }

    /// `(code, status)` for each entry of `spec/identity.yaml` `errors`. The
    /// file is flat YAML written by hand, so a line reader is enough.
    fn spec_errors() -> Vec<(String, u16)> {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../spec/identity.yaml"
        ))
        .unwrap();
        let mut out: Vec<(String, u16)> = Vec::new();
        for line in text.lines() {
            if let Some(code) = line.strip_prefix("  - code: ") {
                out.push((code.trim().to_owned(), 0));
            } else if let Some(status) = line.strip_prefix("    status: ") {
                out.last_mut().unwrap().1 = status.trim().parse().unwrap();
            }
        }
        out
    }

    #[test]
    fn rust_has_exactly_the_spec_identity_error_codes_and_statuses() {
        assert!(CODES.iter().all(|code| listed(*code)));
        let mut ours: Vec<(String, u16)> = CODES
            .iter()
            .map(|code| (code.as_str().to_owned(), code.status()))
            .collect();
        ours.sort();
        let mut spec = spec_errors();
        spec.sort();
        assert_eq!(ours, spec);
    }
}

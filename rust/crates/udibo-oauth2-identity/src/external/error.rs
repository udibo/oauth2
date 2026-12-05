//! The error contract for external-provider (social sign-in) flows.

use std::error::Error as StdError;
use std::fmt;

/// Why an external sign-in failed; switch on it to decide whether to alert
/// an operator ([`Configuration`](Self::Configuration)) or ask the user to
/// sign in again (everything else).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExternalAuthErrorCode {
    /// `configuration`: the connector is miswired (bad issuer, failed
    /// discovery, missing endpoint, provider and transient mismatch). Fix
    /// the deployment; retrying will not help.
    Configuration,
    /// `provider_error`: the provider refused the request or answered
    /// something unusable. The message quotes what it reported.
    ProviderError,
    /// `invalid_callback`: the callback has no `code` or `state`, or its
    /// `iss` (RFC 9207) is not the provider's issuer.
    InvalidCallback,
    /// `state_mismatch`: the callback `state` is not this attempt's.
    StateMismatch,
    /// `transient_expired`: the attempt outlived the flow's maximum age.
    TransientExpired,
    /// `nonce_mismatch`: the ID token `nonce` is not this attempt's.
    NonceMismatch,
}

impl ExternalAuthErrorCode {
    /// The wire name, such as `provider_error`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::ProviderError => "provider_error",
            Self::InvalidCallback => "invalid_callback",
            Self::StateMismatch => "state_mismatch",
            Self::TransientExpired => "transient_expired",
            Self::NonceMismatch => "nonce_mismatch",
        }
    }
}

impl fmt::Display for ExternalAuthErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A diagnosable failure of an external sign-in. Its message starts with
/// the provider id (`[google] ...`) and says what failed and the likely fix.
#[derive(Debug)]
pub struct ExternalAuthError {
    provider: String,
    code: ExternalAuthErrorCode,
    message: String,
    source: Option<Box<dyn StdError + Send + Sync>>,
}

impl ExternalAuthError {
    /// An error for `provider`; `message` is prefixed with `[provider] `.
    pub fn new(
        provider: impl Into<String>,
        code: ExternalAuthErrorCode,
        message: impl fmt::Display,
    ) -> Self {
        let provider = provider.into();
        Self {
            message: format!("[{provider}] {message}"),
            provider,
            code,
            source: None,
        }
    }

    /// Records the failure underneath.
    #[must_use]
    pub fn with_source(mut self, source: impl StdError + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// Why it failed.
    pub fn code(&self) -> ExternalAuthErrorCode {
        self.code
    }

    /// The id of the provider it belongs to.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The whole message, provider prefix included.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ExternalAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl StdError for ExternalAuthError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

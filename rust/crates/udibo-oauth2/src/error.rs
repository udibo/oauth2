//! OAuth 2.0 errors.
//!
//! This is the start of the error type; the full [`ErrorCode`] enum is
//! generated from `spec/errors.yaml` in a later change.

use std::borrow::Cow;
use std::fmt;

/// The kind of an [`OAuth2Error`], one per error code in RFC 6749 and its
/// extensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// `invalid_client`: client authentication failed.
    InvalidClient,
    /// `invalid_scope`: the requested scope is invalid, unknown or malformed.
    InvalidScope,
}

impl ErrorCode {
    /// The error code as it appears in an `error` response field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidClient => "invalid_client",
            Self::InvalidScope => "invalid_scope",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An OAuth 2.0 error: an [`ErrorCode`] and a human-readable description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuth2Error {
    code: ErrorCode,
    description: Cow<'static, str>,
}

impl OAuth2Error {
    /// Creates an error with `code` and `description`.
    pub fn new(code: ErrorCode, description: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            description: description.into(),
        }
    }

    /// The error code.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The human-readable description, sent as `error_description`.
    pub fn description(&self) -> &str {
        &self.description
    }
}

impl fmt::Display for OAuth2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.description)
    }
}

impl std::error::Error for OAuth2Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays_the_code_and_description() {
        let error = OAuth2Error::new(ErrorCode::InvalidScope, "invalid scope");
        assert_eq!(error.to_string(), "invalid_scope: invalid scope");
        assert_eq!(error.code().as_str(), "invalid_scope");
        assert_eq!(error.description(), "invalid scope");
    }
}

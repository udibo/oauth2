//! A small, configurable password policy: a length floor and ceiling (NIST's
//! "length over composition rules"), plus your own validators, such as a
//! breached-password check.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

use crate::encoding::js_length;
use crate::error::{IdentityError, IdentityErrorCode};

/// An extra password check. Answer `Some(issue)` to refuse the password with
/// that message, `None` to pass it.
///
/// A closure `Fn(&str) -> Option<String>` is a validator.
#[async_trait]
pub trait PasswordValidator: Send + Sync {
    /// Checks `password`.
    ///
    /// # Errors
    ///
    /// An error fails the check; [`assert_password_policy`] answers it as
    /// `weak_password` unless it carries a code of its own.
    async fn validate(&self, password: &str) -> Result<Option<String>, IdentityError>;
}

#[async_trait]
impl<F> PasswordValidator for F
where
    F: Fn(&str) -> Option<String> + Send + Sync,
{
    async fn validate(&self, password: &str) -> Result<Option<String>, IdentityError> {
        Ok(self(password))
    }
}

/// Password policy configuration. Lengths count UTF-16 code units, as the
/// TypeScript package does.
#[derive(Clone)]
pub struct PasswordPolicy {
    min_length: usize,
    max_length: usize,
    validators: Vec<Arc<dyn PasswordValidator>>,
}

impl fmt::Debug for PasswordPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordPolicy")
            .field("min_length", &self.min_length)
            .field("max_length", &self.max_length)
            .field("validators", &self.validators.len())
            .finish()
    }
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordPolicy {
    /// The default policy: 8 to 256 characters, no validators.
    pub fn new() -> Self {
        Self {
            min_length: 8,
            max_length: 256,
            validators: Vec::new(),
        }
    }

    /// Sets the minimum length.
    #[must_use]
    pub fn with_min_length(mut self, min_length: usize) -> Self {
        self.min_length = min_length;
        self
    }

    /// Sets the maximum length, a guard on the hash input's size.
    #[must_use]
    pub fn with_max_length(mut self, max_length: usize) -> Self {
        self.max_length = max_length;
        self
    }

    /// Adds a validator, run after the length checks.
    #[must_use]
    pub fn with_validator(mut self, validator: impl PasswordValidator + 'static) -> Self {
        self.validators.push(Arc::new(validator));
        self
    }

    /// The minimum length.
    pub fn min_length(&self) -> usize {
        self.min_length
    }

    /// The maximum length.
    pub fn max_length(&self) -> usize {
        self.max_length
    }
}

/// The result of [`check_password_policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PasswordPolicyResult {
    /// Whether the password satisfied every check.
    pub ok: bool,
    /// Human-readable issues; empty when `ok`.
    pub issues: Vec<String>,
}

/// Checks `password` against `policy`, collecting every issue.
///
/// # Errors
///
/// The first error a validator returns.
pub async fn check_password_policy(
    password: &str,
    policy: &PasswordPolicy,
) -> Result<PasswordPolicyResult, IdentityError> {
    let length = js_length(password);
    let mut issues = Vec::new();
    if length < policy.min_length {
        issues.push(format!(
            "Password must be at least {} characters.",
            policy.min_length
        ));
    }
    if length > policy.max_length {
        issues.push(format!(
            "Password must be at most {} characters.",
            policy.max_length
        ));
    }
    for validator in &policy.validators {
        if let Some(issue) = validator.validate(password).await?
            && !issue.is_empty()
        {
            issues.push(issue);
        }
    }
    Ok(PasswordPolicyResult {
        ok: issues.is_empty(),
        issues,
    })
}

/// Refuses `password` with `weak_password` when `policy` does, its issues
/// joined into the message.
///
/// # Errors
///
/// `weak_password` for a refused password, or when a validator fails with an
/// unexpected error ("Password could not be validated.", the failure as its
/// source); a validator's error that carries an identity code is returned as
/// it is.
pub async fn assert_password_policy(
    password: &str,
    policy: &PasswordPolicy,
) -> Result<(), IdentityError> {
    let result = match check_password_policy(password, policy).await {
        Ok(result) => result,
        Err(error) if error.code() == IdentityErrorCode::Unexpected => {
            return Err(IdentityError::new(IdentityErrorCode::WeakPassword)
                .with_message("Password could not be validated.")
                .with_source(error));
        }
        Err(error) => return Err(error),
    };
    if result.ok {
        Ok(())
    } else {
        Err(IdentityError::new(IdentityErrorCode::WeakPassword)
            .with_message(result.issues.join(" ")))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_executor::block_on;

    use super::*;

    fn check(password: &str, policy: &PasswordPolicy) -> PasswordPolicyResult {
        block_on(check_password_policy(password, policy)).unwrap()
    }

    #[test]
    fn enforces_the_default_length_floor() {
        assert!(!check("short", &PasswordPolicy::new()).ok);
        assert!(check("longenough", &PasswordPolicy::new()).ok);
    }

    #[test]
    fn enforces_min_and_max_and_runs_custom_validators_collecting_issues() {
        let policy = PasswordPolicy::new()
            .with_min_length(10)
            .with_validator(|p: &str| {
                (!p.bytes().any(|b| b.is_ascii_digit())).then(|| "Needs a digit.".to_owned())
            });
        let result = check("abc", &policy);
        assert!(!result.ok);
        assert_eq!(result.issues.len(), 2);
        assert!(!check("xxxxx", &PasswordPolicy::new().with_max_length(4)).ok);
    }

    struct Known;

    #[async_trait]
    impl PasswordValidator for Known {
        async fn validate(&self, password: &str) -> Result<Option<String>, IdentityError> {
            Ok((password == "longenough").then(|| "Known.".to_owned()))
        }
    }

    #[test]
    fn awaits_async_validators() {
        let result = check("longenough", &PasswordPolicy::new().with_validator(Known));
        assert!(!result.ok);
        assert_eq!(result.issues, ["Known."]);
    }

    #[test]
    fn counts_length_in_utf16_code_units() {
        let policy = PasswordPolicy::new().with_min_length(4).with_max_length(4);
        assert!(check("🔑🔑", &policy).ok);
        assert!(!check("ééé", &policy).ok);
    }

    #[test]
    fn passes_a_password_whose_validator_answers_an_empty_issue() {
        let policy = PasswordPolicy::new().with_validator(|_: &str| Some(String::new()));
        assert_eq!(
            check("longenough", &policy),
            PasswordPolicyResult {
                ok: true,
                issues: vec![]
            }
        );
    }

    #[test]
    fn runs_every_validator_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&calls);
        let policy = PasswordPolicy::new().with_validator(move |_: &str| {
            counter.fetch_add(1, Ordering::SeqCst);
            None
        });
        assert!(check("longenough", &policy).ok);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refuses_with_weak_password_and_passes_otherwise() {
        let error = block_on(assert_password_policy("x", &PasswordPolicy::new())).unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::WeakPassword);
        assert_eq!(error.message(), "Password must be at least 8 characters.");
        block_on(assert_password_policy(
            "longenough1",
            &PasswordPolicy::new(),
        ))
        .unwrap();
    }

    struct Failing(IdentityErrorCode);

    #[async_trait]
    impl PasswordValidator for Failing {
        async fn validate(&self, _: &str) -> Result<Option<String>, IdentityError> {
            Err(IdentityError::new(self.0).with_message("breach service exploded"))
        }
    }

    #[test]
    fn answers_a_failing_validator_as_weak_password() {
        let policy = PasswordPolicy::new().with_validator(Failing(IdentityErrorCode::Unexpected));
        let error = block_on(assert_password_policy("longenough1", &policy)).unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::WeakPassword);
        assert_eq!(error.message(), "Password could not be validated.");
    }

    #[test]
    fn keeps_an_identity_error_a_validator_returns() {
        let policy = PasswordPolicy::new().with_validator(Failing(IdentityErrorCode::RateLimited));
        let error = block_on(assert_password_policy("longenough1", &policy)).unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    }
}

//! Breached-password rejection through the Have I Been Pwned range API, by
//! k-anonymity: only the first five characters of the password's SHA-1 hash
//! leave the process.
//!
//! [`BreachedPasswordValidator`] is a [`PasswordValidator`] for a
//! [`PasswordPolicy`](crate::password_policy::PasswordPolicy), so a policy
//! rejects known-breached passwords at sign-up and password reset. It fails
//! open by default: when the range API cannot be reached the password is
//! allowed, since sign-up should not hinge on a third party. Give it the
//! identity event hook so those fail-opens reach the audit store as
//! `password_policy.check_unavailable` events; an egress rule blocking
//! `api.pwnedpasswords.com` disables the check silently otherwise.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use udibo_oauth2::crypto::{HashAlgorithm, digest};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

use crate::encoding::{hex, js_trim};
use crate::error::IdentityError;
use crate::events::{IdentityEvent, IdentityEventHook, dispatch_identity_event};
use crate::password_policy::PasswordValidator;

const DEFAULT_BASE_URL: &str = "https://api.pwnedpasswords.com/range/";
const VALIDATOR_NAME: &str = "breached_password";
const BREACHED_MESSAGE: &str =
    "This password has appeared in a data breach; choose a different one.";
const UNAVAILABLE_MESSAGE: &str =
    "The password couldn't be checked against known breaches; try again.";

/// Uppercase hex SHA-1 of `input`, the digest the range API keys on.
pub fn sha1_hex(input: &str) -> String {
    hex(&digest(HashAlgorithm::Sha1, input.as_bytes())).to_ascii_uppercase()
}

/// Rejects passwords found in the HIBP breach corpus. Sends one
/// `GET {base_url}{first five hash characters}` with `Add-Padding: true`
/// through the [`HttpClient`] it is given.
///
/// ```
/// use std::sync::Arc;
/// use udibo_oauth2::transport::HttpClient;
/// use udibo_oauth2_identity::hibp::BreachedPasswordValidator;
/// use udibo_oauth2_identity::password_policy::PasswordPolicy;
///
/// fn policy(http: Arc<dyn HttpClient>) -> PasswordPolicy {
///     PasswordPolicy::new().with_validator(BreachedPasswordValidator::new(http))
/// }
/// ```
pub struct BreachedPasswordValidator {
    http: Arc<dyn HttpClient>,
    threshold: u64,
    fail_open: bool,
    timeout: Duration,
    max_response_bytes: usize,
    base_url: String,
    on_event: Option<Arc<dyn IdentityEventHook>>,
}

impl std::fmt::Debug for BreachedPasswordValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachedPasswordValidator")
            .field("threshold", &self.threshold)
            .field("fail_open", &self.fail_open)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl BreachedPasswordValidator {
    /// A validator sending through `http`: rejects a password seen in at
    /// least one breach, fails open, gives up after 3 seconds and reads at
    /// most 1 MiB of range response.
    pub fn new(http: Arc<dyn HttpClient>) -> Self {
        Self {
            http,
            threshold: 1,
            fail_open: true,
            timeout: Duration::from_secs(3),
            max_response_bytes: 1024 * 1024,
            base_url: DEFAULT_BASE_URL.to_owned(),
            on_event: None,
        }
    }

    /// Rejects a password seen in at least `threshold` breaches.
    #[must_use]
    pub fn with_threshold(mut self, threshold: u64) -> Self {
        self.threshold = threshold;
        self
    }

    /// Whether to allow the password when the range API cannot be reached
    /// (the default); `false` rejects with a retry message instead.
    #[must_use]
    pub fn with_fail_open(mut self, fail_open: bool) -> Self {
        self.fail_open = fail_open;
        self
    }

    /// Sets the deadline for the range request.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the largest range response read; a larger one counts as the API
    /// being unavailable.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: NonZeroUsize) -> Self {
        self.max_response_bytes = max_response_bytes.get();
        self
    }

    /// Sets the range API base URL, ending in `/`.
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Sends a `password_policy.check_unavailable` event to `hook` on every
    /// failed lookup, in place of the `tracing` warning. Pass the hook the
    /// identity service has.
    #[must_use]
    pub fn with_event_hook(mut self, hook: Arc<dyn IdentityEventHook>) -> Self {
        self.on_event = Some(hook);
        self
    }

    async fn lookup(&self, password: &str) -> Result<Option<String>, String> {
        let hash = sha1_hex(password);
        let (prefix, suffix) = hash.split_at(5);
        let request = http::Request::get(format!("{}{prefix}", self.base_url))
            .header("Add-Padding", "true")
            .body(Bytes::new())
            .map_err(|error| error.to_string())?;
        let response = self
            .http
            .send(
                request,
                HttpLimits::new(self.timeout, self.max_response_bytes),
            )
            .await
            .map_err(|error| match error {
                HttpError::ResponseTooLarge { limit } => {
                    format!("range API response exceeded {limit} bytes")
                }
                other => other.to_string(),
            })?;
        if !response.status().is_success() {
            return Err(format!(
                "range API responded {}",
                response.status().as_u16()
            ));
        }
        if response.body().len() > self.max_response_bytes {
            return Err(format!(
                "range API response exceeded {} bytes",
                self.max_response_bytes
            ));
        }
        let body = String::from_utf8_lossy(response.body());
        let breached = body.split('\n').any(|line| {
            let mut fields = js_trim(line).split(':');
            fields.next() == Some(suffix)
                && breach_count(fields.next()).is_some_and(|count| count >= self.threshold as f64)
        });
        Ok(breached.then(|| BREACHED_MESSAGE.to_owned()))
    }
}

/// The count after a matching suffix, read as JavaScript's `Number` reads a
/// decimal: an empty field is zero and anything unparsable matches nothing.
fn breach_count(field: Option<&str>) -> Option<f64> {
    let field = js_trim(field?);
    if field.is_empty() {
        return Some(0.0);
    }
    match field.strip_prefix('+').unwrap_or(field) {
        "Infinity" => return Some(f64::INFINITY),
        "-Infinity" => return Some(f64::NEG_INFINITY),
        _ => {}
    }
    if field
        .chars()
        .any(|c| c.is_ascii_alphabetic() && !c.eq_ignore_ascii_case(&'e'))
    {
        return None;
    }
    field.parse::<f64>().ok()
}

#[async_trait]
impl PasswordValidator for BreachedPasswordValidator {
    async fn validate(&self, password: &str) -> Result<Option<String>, IdentityError> {
        match self.lookup(password).await {
            Ok(issue) => Ok(issue),
            Err(error) => {
                if let Some(hook) = &self.on_event {
                    dispatch_identity_event(
                        Some(hook.as_ref()),
                        "BreachedPasswordValidator",
                        &IdentityEvent::PasswordPolicyCheckUnavailable {
                            validator: VALIDATOR_NAME.to_owned(),
                            failed_open: self.fail_open,
                            error,
                        },
                    )
                    .await;
                } else {
                    tracing::warn!(%error, "breached-password check failed");
                }
                Ok((!self.fail_open).then(|| UNAVAILABLE_MESSAGE.to_owned()))
            }
        }
    }
}

#[cfg(test)]
mod tests;

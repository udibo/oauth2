//! [`SecretString`] for text credentials and [`SecretBytes`] for binary secrets.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::crypto;

/// What a secret prints in place of its value. It is never a valid secret:
/// a store that wrote a secret without exposing it holds this text, so the
/// library refuses it as a presented credential before any store lookup.
pub const SECRET_PLACEHOLDER: &str = "[REDACTED]";

/// Whether `value` is [`SECRET_PLACEHOLDER`].
///
/// # Example
///
/// ```
/// use udibo_oauth2::secret::is_secret_placeholder;
///
/// assert!(is_secret_placeholder("[REDACTED]"));
/// assert!(!is_secret_placeholder("2YotnFZFEjr1zCsicMWpAA"));
/// ```
#[must_use]
pub fn is_secret_placeholder(value: &str) -> bool {
    value == SECRET_PLACEHOLDER
}

/// A string that must not leak: an access or refresh token, an authorization
/// or device code, or a client secret.
///
/// `Debug` prints `SecretString([REDACTED])`, equality compares in constant
/// time, and the memory is zeroed on drop. Read the value with
/// [`expose_secret`](Self::expose_secret).
///
/// `Serialize` writes the value itself, because response bodies such as
/// [`TokenResponse`](crate::models::TokenResponse) must carry it; never
/// serialize a secret into a log.
///
/// # Example
///
/// ```
/// use udibo_oauth2::secret::SecretString;
///
/// let token = SecretString::from("2YotnFZFEjr1zCsicMWpAA");
/// assert_eq!(format!("{token:?}"), "SecretString([REDACTED])");
/// assert_eq!(token.expose_secret(), "2YotnFZFEjr1zCsicMWpAA");
/// ```
#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wraps `value`.
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    /// The secret value.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Whether the secret is the empty string.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        crypto::constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

/// Binary credentials with explicit access, redacted debug output and
/// zeroization on drop. Encode only at a wire or storage boundary.
#[derive(Clone)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Wrap secret bytes without changing their encoding.
    #[must_use]
    pub fn new(value: Vec<u8>) -> Self {
        Self(Zeroizing::new(value))
    }

    /// Borrow the original bytes for a credential operation.
    #[must_use]
    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hides_the_value_from_debug_output() {
        let secret = SecretString::from("s3cr3t");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(
            format!("{:?}", Some(&secret)),
            "Some(SecretString([REDACTED]))"
        );
    }

    #[test]
    fn compares_by_value() {
        assert_eq!(SecretString::from("a"), SecretString::from("a".to_owned()));
        assert_ne!(SecretString::from("a"), SecretString::from("b"));
        assert_ne!(SecretString::from("a"), SecretString::from("ab"));
        assert_eq!(SecretString::default(), SecretString::from(""));
        assert!(SecretString::default().is_empty());
    }

    #[test]
    fn serializes_as_a_plain_string() {
        let secret = SecretString::from("token");
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"token\"");
        let back: SecretString = serde_json::from_str("\"token\"").unwrap();
        assert_eq!(back, secret);
    }
}

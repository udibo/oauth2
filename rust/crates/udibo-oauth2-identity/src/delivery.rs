//! The delivery seam for identity messages: verification, reset, unlock and
//! sign-in links, and one-time sign-in codes.
//!
//! The crate owns the token lifecycle; your app owns transport (SMTP, SES,
//! Twilio). Delivery is a set of app-supplied hooks, and the URL builders here
//! put the token on the link.

use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use udibo_oauth2::secret::SecretString;
use url::Url;

use crate::error::IdentityError;

/// The default path of an email-verification link.
pub const VERIFY_EMAIL_PATH: &str = "/verify-email";
/// The default path of a password-reset link.
pub const RESET_PASSWORD_PATH: &str = "/reset-password";
/// The default path of a passwordless sign-in link.
pub const SIGN_IN_LINK_PATH: &str = "/signin-link";
/// The default path of an account-unlock link.
pub const UNLOCK_ACCOUNT_PATH: &str = "/unlock-account";

/// What a [`DeliveryHook`] receives for one message. `Debug` prints `url`
/// as `[redacted]`, since it carries the token.
#[derive(Clone)]
#[non_exhaustive]
pub struct DeliveryMessage {
    /// The recipient: an email address or phone number.
    pub to: String,
    /// The action link, already carrying the token. The identity service sets
    /// it only when configured with a base URL; otherwise build the link from
    /// `token` yourself.
    pub url: Option<String>,
    /// The raw token.
    pub token: SecretString,
    /// The subject the token acts on, typically a user id.
    pub subject: String,
    /// When the token expires.
    pub expires_at: SystemTime,
    /// The browser binding a sign-in link carries, when the app passed one.
    /// `url` already includes it; add it to a link you build yourself.
    pub binding: Option<String>,
}

impl fmt::Debug for DeliveryMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryMessage")
            .field("to", &self.to)
            .field("url", &self.url.as_ref().map(|_| "[redacted]"))
            .field("token", &self.token)
            .field("subject", &self.subject)
            .field("expires_at", &self.expires_at)
            .field("binding", &self.binding)
            .finish()
    }
}

impl DeliveryMessage {
    /// A message with no URL or binding.
    pub fn new(
        to: impl Into<String>,
        token: SecretString,
        subject: impl Into<String>,
        expires_at: SystemTime,
    ) -> Self {
        Self {
            to: to.into(),
            url: None,
            token,
            subject: subject.into(),
            expires_at,
            binding: None,
        }
    }
}

/// What a [`CodeDeliveryHook`] receives for one message. A code is typed in,
/// not clicked, so there is no URL.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CodeDeliveryMessage {
    /// The recipient: an email address or phone number.
    pub to: String,
    /// The one-time code, such as `482913`.
    pub code: SecretString,
    /// The subject the code signs in, typically a user id.
    pub subject: String,
    /// When the code expires.
    pub expires_at: SystemTime,
}

impl CodeDeliveryMessage {
    /// A code message.
    pub fn new(
        to: impl Into<String>,
        code: SecretString,
        subject: impl Into<String>,
        expires_at: SystemTime,
    ) -> Self {
        Self {
            to: to.into(),
            code,
            subject: subject.into(),
            expires_at,
        }
    }
}

/// A transport for link messages.
#[async_trait]
pub trait DeliveryHook: Send + Sync {
    /// Sends `message`.
    ///
    /// # Errors
    ///
    /// A failed send. The identity service invalidates the token it just
    /// minted, emits `delivery.failed`, and still answers its caller as if
    /// the message went out, so an outage reveals nothing about accounts.
    async fn deliver(&self, message: &DeliveryMessage) -> Result<(), IdentityError>;
}

/// A transport for one-time codes.
#[async_trait]
pub trait CodeDeliveryHook: Send + Sync {
    /// Sends `message`.
    ///
    /// # Errors
    ///
    /// A failed send, handled as for [`DeliveryHook::deliver`].
    async fn deliver(&self, message: &CodeDeliveryMessage) -> Result<(), IdentityError>;
}

#[async_trait]
impl<F> DeliveryHook for F
where
    F: Fn(&DeliveryMessage) -> Result<(), IdentityError> + Send + Sync,
{
    async fn deliver(&self, message: &DeliveryMessage) -> Result<(), IdentityError> {
        self(message)
    }
}

#[async_trait]
impl<F> CodeDeliveryHook for F
where
    F: Fn(&CodeDeliveryMessage) -> Result<(), IdentityError> + Send + Sync,
{
    async fn deliver(&self, message: &CodeDeliveryMessage) -> Result<(), IdentityError> {
        self(message)
    }
}

/// App-supplied delivery transports. A hook left unset never sends its
/// message; the flow still mints and stores the token or code.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct DeliveryHooks {
    /// Sends an email-verification link.
    pub send_email_verification: Option<Arc<dyn DeliveryHook>>,
    /// Sends a password-reset link.
    pub send_password_reset: Option<Arc<dyn DeliveryHook>>,
    /// Sends an account-unlock link after a lockout.
    pub send_account_unlock: Option<Arc<dyn DeliveryHook>>,
    /// Sends a passwordless sign-in link.
    pub send_sign_in_link: Option<Arc<dyn DeliveryHook>>,
    /// Sends a one-time sign-in code.
    pub send_sign_in_code: Option<Arc<dyn CodeDeliveryHook>>,
}

impl fmt::Debug for DeliveryHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeliveryHooks")
            .field(
                "send_email_verification",
                &self.send_email_verification.is_some(),
            )
            .field("send_password_reset", &self.send_password_reset.is_some())
            .field("send_account_unlock", &self.send_account_unlock.is_some())
            .field("send_sign_in_link", &self.send_sign_in_link.is_some())
            .field("send_sign_in_code", &self.send_sign_in_code.is_some())
            .finish()
    }
}

/// An absolute link to `path`, resolved against `base` as `new URL(path,
/// base)` does, with `token` in the query parameter `param` (replacing any
/// already there).
///
/// ```
/// use udibo_oauth2_identity::delivery::build_token_url;
///
/// assert_eq!(
///     build_token_url("https://app.example/app/", "verify", "t", "code").unwrap(),
///     "https://app.example/app/verify?code=t"
/// );
/// ```
///
/// # Errors
///
/// When `base` is not an absolute URL or `path` does not resolve against it.
pub fn build_token_url(
    base: &str,
    path: &str,
    token: &str,
    param: &str,
) -> Result<String, url::ParseError> {
    let base = Url::parse(base)?;
    let mut url = if base.is_special() || !starts_with_backslash(path) {
        base.join(path)?
    } else {
        base.join(&format!("./{path}"))?
    };
    set_query_param(&mut url, param, token);
    Ok(url.into())
}

/// Sets `name` to `value` as `URLSearchParams.set` does: the first pair of
/// that name keeps its place, later ones are dropped, and a missing name is
/// appended.
pub(crate) fn set_query_param(url: &mut Url, name: &str, value: &str) {
    let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    match pairs.iter().position(|(key, _)| key == name) {
        Some(first) => {
            let mut index = 0;
            pairs.retain(|(key, _)| {
                let keep = key != name || index == first;
                index += 1;
                keep
            });
            if let Some(pair) = pairs.iter_mut().find(|(key, _)| key == name) {
                pair.1 = value.to_owned();
            }
        }
        None => pairs.push((name.to_owned(), value.to_owned())),
    }
    url.query_pairs_mut().clear().extend_pairs(pairs);
}

fn starts_with_backslash(path: &str) -> bool {
    path.trim_start_matches(|c: char| c <= ' ')
        .chars()
        .find(|c| !matches!(c, '\t' | '\n' | '\r'))
        == Some('\\')
}

/// An email-verification link at [`VERIFY_EMAIL_PATH`].
///
/// # Errors
///
/// As for [`build_token_url`].
pub fn build_verification_url(base: &str, token: &str) -> Result<String, url::ParseError> {
    build_token_url(base, VERIFY_EMAIL_PATH, token, "token")
}

/// A password-reset link at [`RESET_PASSWORD_PATH`].
///
/// # Errors
///
/// As for [`build_token_url`].
pub fn build_reset_url(base: &str, token: &str) -> Result<String, url::ParseError> {
    build_token_url(base, RESET_PASSWORD_PATH, token, "token")
}

/// A passwordless sign-in link at [`SIGN_IN_LINK_PATH`].
///
/// # Errors
///
/// As for [`build_token_url`].
pub fn build_sign_in_url(base: &str, token: &str) -> Result<String, url::ParseError> {
    build_token_url(base, SIGN_IN_LINK_PATH, token, "token")
}

/// An account-unlock link at [`UNLOCK_ACCOUNT_PATH`].
///
/// # Errors
///
/// As for [`build_token_url`].
pub fn build_unlock_url(base: &str, token: &str) -> Result<String, url::ParseError> {
    build_token_url(base, UNLOCK_ACCOUNT_PATH, token, "token")
}

#[cfg(test)]
mod tests {
    #[test]
    fn delivery_message_debug_redacts_the_url_and_token() {
        let mut message = super::DeliveryMessage::new(
            "a@b.co",
            super::SecretString::new("TOKEN123".to_owned()),
            "u1",
            std::time::SystemTime::UNIX_EPOCH,
        );
        message.url = Some("https://app.example/reset-password?token=TOKEN123".to_owned());
        let printed = format!("{message:?}");
        assert!(!printed.contains("TOKEN123"), "{printed}");
        assert!(printed.contains("a@b.co"), "{printed}");
    }

    use super::*;

    #[test]
    fn embeds_the_token_as_a_query_param_on_the_given_path() {
        assert_eq!(
            build_token_url("https://app.example", "/reset-password", "tok123", "token").unwrap(),
            "https://app.example/reset-password?token=tok123"
        );
    }

    #[test]
    fn supports_a_custom_param_name_and_a_base_with_a_prefix() {
        assert_eq!(
            build_token_url("https://app.example/app/", "verify", "t", "code").unwrap(),
            "https://app.example/app/verify?code=t"
        );
    }

    #[test]
    fn url_encodes_a_token_with_special_characters() {
        let url = Url::parse(&build_reset_url("https://app.example", "a/b+c=d").unwrap()).unwrap();
        let token = url
            .query_pairs()
            .find(|(name, _)| name == "token")
            .map(|(_, value)| value.into_owned());
        assert_eq!(token.as_deref(), Some("a/b+c=d"));
    }

    #[test]
    fn uses_the_default_paths() {
        assert_eq!(
            build_sign_in_url("https://app.example", "t").unwrap(),
            "https://app.example/signin-link?token=t"
        );
        assert_eq!(
            build_verification_url("https://app.example", "t").unwrap(),
            "https://app.example/verify-email?token=t"
        );
        assert_eq!(
            build_reset_url("https://app.example", "t").unwrap(),
            "https://app.example/reset-password?token=t"
        );
        assert_eq!(
            build_unlock_url("https://app.example", "t").unwrap(),
            "https://app.example/unlock-account?token=t"
        );
    }

    #[test]
    fn replaces_a_token_already_in_the_path_as_url_search_params_set_does() {
        assert_eq!(
            build_token_url(
                "https://app.example",
                "/v?token=a&x=1&token=b",
                "t",
                "token"
            )
            .unwrap(),
            "https://app.example/v?token=t&x=1"
        );
        assert_eq!(
            build_token_url("https://app.example", "/v?a=b%20c", "t", "token").unwrap(),
            "https://app.example/v?a=b+c&token=t"
        );
    }

    #[test]
    fn keeps_a_backslash_path_relative_under_a_non_special_scheme() {
        assert_eq!(
            build_token_url("myapp://host/cb/", "\\verify", "t", "token").unwrap(),
            "myapp://host/cb/\\verify?token=t"
        );
        assert_eq!(
            build_token_url("foo://h/a/b", "\t\\x", "t", "token").unwrap(),
            "foo://h/a/\\x?token=t"
        );
        assert_eq!(
            build_token_url("https://h/a/b", "\\x", "t", "token").unwrap(),
            "https://h/x?token=t"
        );
    }

    #[test]
    fn refuses_a_relative_base() {
        assert!(build_token_url("/relative", "/v", "t", "token").is_err());
    }
}

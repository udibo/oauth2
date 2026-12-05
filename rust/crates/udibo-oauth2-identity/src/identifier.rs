//! Sign-in identifier classification and resolution, so a form can accept
//! "email or username (or phone)" without a hand-written branch.

use async_trait::async_trait;

use crate::encoding::{is_js_whitespace, js_trim};
use crate::error::IdentityError;

/// How a sign-in identifier was classified.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentifierKind {
    /// Contains an `@`.
    Email,
    /// Anything that is neither an email nor a phone number.
    Username,
    /// Only phone characters, with at least seven digits.
    Phone,
}

impl IdentifierKind {
    /// `email`, `username` or `phone`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Username => "username",
            Self::Phone => "phone",
        }
    }
}

/// Classifies a sign-in identifier, after trimming it as JavaScript trims.
///
/// An `@` makes it an email; a value made only of phone characters (an
/// optional leading `+`, then ASCII digits, whitespace, `-`, `(`, `)` and `.`)
/// with at least seven digits is a phone number; anything else is a username.
///
/// ```
/// use udibo_oauth2_identity::identifier::{IdentifierKind, classify_identifier};
///
/// assert_eq!(classify_identifier(" a@b.co "), IdentifierKind::Email);
/// assert_eq!(classify_identifier("+1 (555) 123-4567"), IdentifierKind::Phone);
/// assert_eq!(classify_identifier("12345"), IdentifierKind::Username);
/// ```
pub fn classify_identifier(identifier: &str) -> IdentifierKind {
    let value = js_trim(identifier);
    if value.contains('@') {
        return IdentifierKind::Email;
    }
    let digits = value.bytes().filter(u8::is_ascii_digit).count();
    let body = value.strip_prefix('+').unwrap_or(value);
    let phone_chars = !body.is_empty()
        && body.chars().all(|c| {
            c.is_ascii_digit() || is_js_whitespace(c) || matches!(c, '-' | '(' | ')' | '.')
        });
    if digits >= 7 && phone_chars {
        IdentifierKind::Phone
    } else {
        IdentifierKind::Username
    }
}

/// Per-kind user lookups supplied by the app. A kind left to its default
/// finds no one, which disallows signing in with it.
#[async_trait]
pub trait IdentifierLookups: Send + Sync {
    /// The user type the lookups find.
    type User: Send;

    /// Finds a user by email.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn email(&self, _email: &str) -> Result<Option<Self::User>, IdentityError> {
        Ok(None)
    }

    /// Finds a user by username.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn username(&self, _username: &str) -> Result<Option<Self::User>, IdentityError> {
        Ok(None)
    }

    /// Finds a user by phone number.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn phone(&self, _phone: &str) -> Result<Option<Self::User>, IdentityError> {
        Ok(None)
    }
}

/// Resolves sign-in identifiers through [`IdentifierLookups`]; build one with
/// [`create_identifier_resolver`].
#[derive(Clone, Debug)]
pub struct IdentifierResolver<L> {
    lookups: L,
}

/// A resolver that classifies an identifier with [`classify_identifier`] and
/// passes the trimmed value to the matching lookup.
pub fn create_identifier_resolver<L: IdentifierLookups>(lookups: L) -> IdentifierResolver<L> {
    IdentifierResolver { lookups }
}

impl<L: IdentifierLookups> IdentifierResolver<L> {
    /// The user `identifier` names, or `None` when its kind has no lookup or
    /// no user matches. Treat both as invalid credentials without saying which.
    ///
    /// # Errors
    ///
    /// The lookup's error.
    pub async fn resolve(&self, identifier: &str) -> Result<Option<L::User>, IdentityError> {
        let value = js_trim(identifier);
        match classify_identifier(value) {
            IdentifierKind::Email => self.lookups.email(value).await,
            IdentifierKind::Username => self.lookups.username(value).await,
            IdentifierKind::Phone => self.lookups.phone(value).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_executor::block_on;

    use super::*;

    #[test]
    fn classifies_emails() {
        assert_eq!(
            classify_identifier("alice@example.com"),
            IdentifierKind::Email
        );
        assert_eq!(classify_identifier("  a@b.co  "), IdentifierKind::Email);
    }

    #[test]
    fn classifies_phone_numbers() {
        assert_eq!(
            classify_identifier("+1 (555) 123-4567"),
            IdentifierKind::Phone
        );
        assert_eq!(classify_identifier("5551234567"), IdentifierKind::Phone);
        assert_eq!(classify_identifier("555.123.4567"), IdentifierKind::Phone);
        assert_eq!(
            classify_identifier("555\u{3000}1234567"),
            IdentifierKind::Phone
        );
    }

    #[test]
    fn classifies_everything_else_as_a_username() {
        assert_eq!(classify_identifier("alice"), IdentifierKind::Username);
        assert_eq!(classify_identifier("  bob_99 "), IdentifierKind::Username);
        assert_eq!(classify_identifier("12345"), IdentifierKind::Username);
        assert_eq!(
            classify_identifier("++5551234567"),
            IdentifierKind::Username
        );
        assert_eq!(classify_identifier("555123456٧"), IdentifierKind::Username);
        assert_eq!(
            classify_identifier("555\u{85}1234567"),
            IdentifierKind::Username
        );
    }

    struct Users;

    #[async_trait]
    impl IdentifierLookups for Users {
        type User = &'static str;

        async fn email(&self, email: &str) -> Result<Option<Self::User>, IdentityError> {
            Ok((email == "alice@example.com").then_some("u-email"))
        }

        async fn username(&self, username: &str) -> Result<Option<Self::User>, IdentityError> {
            Ok((username == "alice").then_some("u-name"))
        }

        async fn phone(&self, phone: &str) -> Result<Option<Self::User>, IdentityError> {
            Ok((phone == "5551234567").then_some("u-phone"))
        }
    }

    struct EmailOnly;

    #[async_trait]
    impl IdentifierLookups for EmailOnly {
        type User = &'static str;

        async fn email(&self, _: &str) -> Result<Option<Self::User>, IdentityError> {
            Ok(Some("x"))
        }
    }

    #[test]
    fn dispatches_to_the_matching_lookup() {
        let resolve = create_identifier_resolver(Users);
        assert_eq!(
            block_on(resolve.resolve("alice@example.com")).unwrap(),
            Some("u-email")
        );
        assert_eq!(block_on(resolve.resolve("alice")).unwrap(), Some("u-name"));
        assert_eq!(
            block_on(resolve.resolve("5551234567")).unwrap(),
            Some("u-phone")
        );
    }

    #[test]
    fn trims_before_dispatching() {
        let resolve = create_identifier_resolver(Users);
        assert_eq!(
            block_on(resolve.resolve("  alice@example.com ")).unwrap(),
            Some("u-email")
        );
    }

    #[test]
    fn finds_no_one_when_the_kind_has_no_lookup() {
        let resolve = create_identifier_resolver(EmailOnly);
        assert_eq!(block_on(resolve.resolve("alice")).unwrap(), None);
    }

    #[test]
    fn finds_no_one_when_the_user_is_not_found() {
        let resolve = create_identifier_resolver(Users);
        assert_eq!(
            block_on(resolve.resolve("nobody@example.com")).unwrap(),
            None
        );
    }
}

//! The identity flows an application that owns its login composes: sign-up,
//! sign-in, password reset, email verification and passwordless sign-in,
//! over an application-owned [`IdentityUserStore`].

use async_trait::async_trait;

use crate::error::IdentityError;
use crate::password::PasswordCredential;

/// Extra state a [`IdentityUserStore::replace_credential`] write must still
/// find, compared in the same database operation as the credential.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplaceCredentialBinding {
    /// The imported foreign hash an upgrade-on-login verified, present only
    /// when `expected` is `None`: the write must fail unless
    /// [`get_legacy_credential`](IdentityUserStore::get_legacy_credential)
    /// would still answer exactly this value.
    pub legacy_credential: Option<String>,
}

impl ReplaceCredentialBinding {
    /// No binding: the write compares the credential alone.
    pub fn none() -> Self {
        Self::default()
    }

    /// Binds an imported-password upgrade to the hash it verified.
    pub fn legacy(legacy_credential: impl Into<String>) -> Self {
        Self {
            legacy_credential: Some(legacy_credential.into()),
        }
    }
}

/// Application-owned user storage the identity flows orchestrate, over your
/// own database. The flows address users by their opaque
/// [`id`](udibo_oauth2::models::User::id). Check an implementation with the
/// `identity-user-store` contract suite in `udibo-oauth2-testing`.
#[async_trait]
pub trait IdentityUserStore: Send + Sync {
    /// The application's user; the authorization server's user trait, so one
    /// type serves both.
    type User: udibo_oauth2::models::User + Clone + Send + Sync;
    /// The application's sign-up fields.
    type Profile: Send;

    /// Creates a user from a sign-up `profile` (validate it) and the hashed
    /// password credential.
    ///
    /// # Errors
    ///
    /// A validation failure (`identifier_taken`, `invalid_profile`) or a
    /// store failure.
    async fn create(
        &self,
        profile: Self::Profile,
        credential: PasswordCredential,
    ) -> Result<Self::User, IdentityError>;

    /// Finds a user by a sign-in identifier (email, username or phone).
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn find_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<Self::User>, IdentityError>;

    /// Finds a user by email. Also called when a mailed reset, sign-in or
    /// unlock link is redeemed: the link works only while this still finds
    /// the same user for the address it was sent to. Normalize as at write
    /// time.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn find_by_email(&self, email: &str) -> Result<Option<Self::User>, IdentityError>;

    /// The address stored for `user`, the one
    /// [`find_by_email`](Self::find_by_email) matched. Mail and the
    /// credentials it carries are bound to this address, never the string
    /// the requester typed. `None` when the user has none; nothing is mailed
    /// then.
    ///
    /// # Errors
    ///
    /// A store failure, treated like a failed mint: nothing is sent.
    async fn email_of(&self, user: &Self::User) -> Result<Option<String>, IdentityError>;

    /// The user's password credential. Must reflect every write committed
    /// before a [`replace_credential`](Self::replace_credential) answered
    /// `false`: read the primary, never a cache or lagging replica, since
    /// sign-in re-reads through this to decide a lost compare-and-set.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError>;

    /// Replaces the user's password credential.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError>;

    /// Completes a password reset in one transaction: replaces the
    /// credential, drops any imported hash and revokes every session of the
    /// user, answering how many sessions it revoked.
    ///
    /// # Errors
    ///
    /// A store failure, after which none of the three may have happened.
    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError>;

    /// Replaces the credential only if it still equals `expected` (`None`
    /// expects no native credential, for an imported-password upgrade, which
    /// `binding` ties to the imported hash it verified). Compare every stored
    /// field in the same operation as the write, never read then write, and
    /// answer `false` without writing if anything changed.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError>;

    /// Marks the user's email verified, only while their current email still
    /// equals `email`, the address the link was issued for, when given
    /// (`WHERE id = $user_id AND email = $email`). Must be idempotent: it
    /// runs before the single-use link is spent.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError>;

    /// The user's imported foreign password hash, or `None` once migrated
    /// or never imported. Consulted only while the user has no native
    /// credential and legacy verifiers are configured. The default answers
    /// `None`, for a store that never imported passwords.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get_legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        let _ = user_id;
        Ok(None)
    }

    /// Drops the user's imported hash once superseded (after an upgrade or a
    /// reset). The default does nothing.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn clear_legacy_credential(&self, user_id: &str) -> Result<(), IdentityError> {
        let _ = user_id;
        Ok(())
    }
}

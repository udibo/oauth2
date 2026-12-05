#[cfg(feature = "authorization")]
use std::time::Duration;

use async_trait::async_trait;

use crate::OAuth2Types;
use crate::error::OAuth2Error;
use crate::models::Token;
#[cfg(feature = "authorization")]
use crate::models::{AuthorizationCode, DeviceAuthorization, RefreshToken};

/// Resolves an access token to the token record it stands for: what the
/// resource server reads bearer tokens through.
#[async_trait]
pub trait TokenReader<T: OAuth2Types>: Send + Sync {
    /// The live token `access_token` stands for, or `None` when it is
    /// unknown, revoked or was exchanged from a token since revoked.
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, OAuth2Error>;
}

/// Which kind of token a value is: the `token_type_hint` of RFC 7009.
#[cfg(feature = "authorization")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenTypeHint {
    /// An access token.
    AccessToken,
    /// A refresh token.
    RefreshToken,
}

#[cfg(feature = "authorization")]
impl TokenTypeHint {
    /// The hint as RFC 7009 spells it: `access_token` or `refresh_token`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessToken => "access_token",
            Self::RefreshToken => "refresh_token",
        }
    }
}

/// Stores issued tokens. It holds no policy: lifetimes and scope decisions
/// belong to a [`TokenPolicy`](super::TokenPolicy), and token values come
/// from a [`TokenGenerator`](super::TokenGenerator).
///
/// Keep token values as digests, the way a database-backed store should.
/// A record from [`get_refresh_token`](Self::get_refresh_token) or
/// [`get_revoked_refresh_token`](Self::get_revoked_refresh_token) may then
/// carry an empty access token. Persist and restore every field of
/// [`Token`] except `nonce`.
///
/// The grants that need more take a store implementing a capability trait
/// too: [`AuthorizationCodeTokenStore`], [`DeviceCodeTokenStore`] and
/// [`RefreshTokenStore`].
#[cfg(feature = "authorization")]
#[async_trait]
pub trait TokenStore<T: OAuth2Types>: TokenReader<T> {
    /// The live refresh token record for `refresh_token`, or `None`.
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, OAuth2Error>;

    /// Persists an access token, returning it. A token carrying a
    /// [`code`](Token::code) is indexed by that code for
    /// [`AuthorizationCodeTokenStore::revoke_code`].
    async fn save(&self, token: Token<T>) -> Result<Token<T>, OAuth2Error>;

    /// Persists an access token with its refresh token, returning it. A
    /// refresh token whose family was revoked is stored already revoked.
    async fn save_refresh_token(
        &self,
        token: RefreshToken<T>,
    ) -> Result<RefreshToken<T>, OAuth2Error>;

    /// Revokes the token `value` names, as `token_type` says which kind it
    /// is, answering `true` only for the call that removed a live token. A
    /// revoked refresh token is kept as a tombstone for
    /// [`get_revoked_refresh_token`](Self::get_revoked_refresh_token).
    ///
    /// **Compare and delete atomically**, as for
    /// [`AuthorizationCodeService::revoke`](super::AuthorizationCodeService::revoke).
    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, OAuth2Error>;

    /// A revoked or rotated-out refresh token, kept so the refresh grant can
    /// detect replay (RFC 9700 section 4.14.2), or `None`.
    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, OAuth2Error>;

    /// Revokes every live token of a rotation family and keeps the family
    /// revoked, so a successor that a concurrent rotation saves afterwards
    /// is stored already revoked. Answers `true` when a live token was
    /// removed.
    async fn revoke_family(&self, family_id: &str) -> Result<bool, OAuth2Error>;

    /// Revokes every token issued for `user_id` and keeps each of the user's
    /// rotation families revoked, as [`revoke_family`](Self::revoke_family)
    /// does. Answers `true` when a live token was removed.
    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, OAuth2Error>;
}

/// A [`TokenStore`] the authorization code grant can redeem codes through.
#[cfg(feature = "authorization")]
#[async_trait]
pub trait AuthorizationCodeTokenStore<T: OAuth2Types>: TokenStore<T> {
    /// Claims `authorization_code` and saves `token`, issued from it, as one
    /// step, or does neither. Answers `None` when the code was already
    /// claimed, so two concurrent exchanges never both get a token. The
    /// saved token is indexed by the code, as [`TokenStore::save`] does.
    ///
    /// When the save fails after the claim, put the claim back: the code
    /// stays redeemable and nothing is stored.
    async fn exchange_code(
        &self,
        authorization_code: &AuthorizationCode<T>,
        token: Token<T>,
    ) -> Result<Option<Token<T>>, OAuth2Error>;

    /// Revokes every token issued from `code`, and their rotation families as
    /// [`TokenStore::revoke_family`] does, when a spent code is presented
    /// again (RFC 6749 section 4.1.2). Answers `true` when tokens were
    /// issued from it.
    ///
    /// Revokes nothing and answers `false` when `client` is given and is not
    /// the client the tokens were issued to, or when `code_verifier_hash` is
    /// given and is not the one they were saved with: a party holding only
    /// a leaked code must not end the session it started.
    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&T::Client>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, OAuth2Error>;
}

/// A [`TokenStore`] the device authorization grant can redeem device codes
/// through.
#[cfg(feature = "authorization")]
#[async_trait]
pub trait DeviceCodeTokenStore<T: OAuth2Types>: TokenStore<T> {
    /// Claims `authorization` under both of its codes and saves `token`,
    /// issued from it, as one step, or does neither. Answers `None` when the
    /// authorization was already claimed (RFC 8628 section 3.5).
    ///
    /// When the save fails after the claim, put the claim back.
    async fn exchange_device_code(
        &self,
        authorization: &DeviceAuthorization<T>,
        token: Token<T>,
    ) -> Result<Option<Token<T>>, OAuth2Error>;
}

/// A [`TokenStore`] the refresh token grant can rotate through.
#[cfg(feature = "authorization")]
#[async_trait]
pub trait RefreshTokenStore<T: OAuth2Types>: TokenStore<T> {
    /// Claims `current` and saves `next` as one step, stamping the
    /// rotated-out tombstone with its rotation time. Answers `None`, saving
    /// nothing, when `current` is no longer live or either token's family
    /// was revoked.
    ///
    /// When the save fails after the claim, put the claim back.
    async fn rotate(
        &self,
        current: &RefreshToken<T>,
        next: RefreshToken<T>,
    ) -> Result<Option<RefreshToken<T>>, OAuth2Error>;

    /// Whether the family has a live refresh token that has not expired.
    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, OAuth2Error>;

    /// Whether `tombstone` was rotated out no more than `grace` ago, judged
    /// from the rotation time the store recorded, not the one on the record
    /// passed in. `false` for a token with no rotated-out tombstone.
    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<T>,
        grace: Duration,
    ) -> Result<bool, OAuth2Error>;
}

#[cfg(feature = "authorization")]
use std::time::Duration;

use async_trait::async_trait;

use crate::OAuth2Types;
#[cfg(feature = "authorization")]
use crate::authorization::IssuedToken;
#[cfg(feature = "authorization")]
use crate::error::OAuth2Error;
use crate::error::ServiceError;
use crate::models::Token;
#[cfg(feature = "authorization")]
use crate::models::{AuthorizationCode, DeviceAuthorization, RefreshToken};

/// Resolves an access token to the token record it stands for: what the
/// resource server reads bearer tokens through.
#[async_trait]
pub trait TokenReader<T: OAuth2Types>: Send + Sync {
    /// The live token `access_token` stands for, or `None` when it is
    /// unknown, revoked or was exchanged from a token since revoked.
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, ServiceError>;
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
    ) -> Result<Option<RefreshToken<T>>, ServiceError>;

    /// Persists an access token, returning it. A token carrying a
    /// [`code`](Token::code) is indexed by that code for
    /// [`AuthorizationCodeTokenStore::revoke_code`].
    async fn save(&self, token: Token<T>) -> Result<Token<T>, ServiceError>;

    /// Persists an access token with its refresh token, returning it. A
    /// refresh token whose family was revoked is stored already revoked.
    async fn save_refresh_token(
        &self,
        token: RefreshToken<T>,
    ) -> Result<RefreshToken<T>, ServiceError>;

    /// Revokes the token `value` names, as `token_type` says which kind it
    /// is, answering `true` only for the call that removed a live token. A
    /// revoked refresh token is kept as a tombstone for
    /// [`get_revoked_refresh_token`](Self::get_revoked_refresh_token).
    ///
    /// **Compare and delete atomically**, as for
    /// [`AuthorizationCodeService::revoke`](super::AuthorizationCodeService::revoke).
    ///
    /// A revoke racing a rotation of the same refresh token must either
    /// remove it before the rotation claims it, or answer `false` only once
    /// the rotated-out tombstone is visible through
    /// [`get_revoked_refresh_token`](Self::get_revoked_refresh_token): the
    /// revocation endpoint then revokes the family, which it cannot find
    /// otherwise.
    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError>;

    /// A revoked or rotated-out refresh token, kept so the refresh grant can
    /// detect replay (RFC 9700 section 4.14.2), or `None`.
    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, ServiceError>;

    /// Revokes every live token of a rotation family and keeps the family
    /// revoked, so a successor that a concurrent rotation saves afterwards
    /// is stored already revoked. Answers `true` when a live token was
    /// removed.
    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError>;

    /// Revokes every token issued for `user_id` and keeps each of the user's
    /// rotation families revoked, as [`revoke_family`](Self::revoke_family)
    /// does. Answers `true` when a live token was removed.
    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError>;
}

/// What [`AuthorizationCodeTokenStore::exchange_code`] and
/// [`DeviceCodeTokenStore::exchange_device_code`] answer. A store failure,
/// which must leave the code claimable, is an `Err` instead.
///
/// `spec/exchange.yaml` states what the grants do with each outcome.
#[cfg(feature = "authorization")]
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "answered once per exchange and matched at once; a box would only add an allocation"
)]
pub enum CodeExchange<T: OAuth2Types> {
    /// The store claimed the code and saved this token.
    Exchanged(IssuedToken<T>),
    /// The code was already claimed, or never stored; nothing was saved.
    /// The grant answers `invalid_grant`, and the authorization code grant
    /// checks the presentation for replay.
    Claimed,
    /// The store will not issue a token for this code, for example because
    /// the token conflicts with what the code allows; nothing was saved. The
    /// grant spends the code and answers with this error, which must have a
    /// status below 500: one of 500 or more is read as a failure.
    Refused(OAuth2Error),
}

/// A [`TokenStore`] the authorization code grant can redeem codes through.
#[cfg(feature = "authorization")]
#[async_trait]
pub trait AuthorizationCodeTokenStore<T: OAuth2Types>: TokenStore<T> {
    /// Claims the presented `code` and saves `token`, issued from it, with its
    /// refresh token when it has one, as one step, or does neither. Key the
    /// claim and the saved token on `code`,
    /// never on `authorization_code.code`: `authorization_code` is the
    /// record the grant read for it, passed so the store can check the token
    /// against it. Concurrent calls for one code save exactly one token.
    /// `token.code` is already set to `code`.
    ///
    /// Answers [`CodeExchange::Exchanged`] with the saved token,
    /// [`Claimed`](CodeExchange::Claimed) when the code was already claimed
    /// or never stored, or [`Refused`](CodeExchange::Refused) when the store
    /// will not issue this token. Return `Err` only when the store fails, and
    /// leave the code claimable then. An `Err` with a status below 500 is
    /// read as a refusal, so the code is still spent; a refusal with a status
    /// of 500 or more is read as a failure.
    ///
    /// After an exchange, the code service's `get` must answer `None` for
    /// the code, and [`revoke_code`](Self::revoke_code) must find the token
    /// by it, with its `code_verifier_hash`; make the two linearizable, as
    /// committing the claim and the insert in one transaction does.
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<T>,
        token: IssuedToken<T>,
    ) -> Result<CodeExchange<T>, ServiceError>;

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
    ) -> Result<bool, ServiceError>;
}

/// A [`TokenStore`] the device authorization grant can redeem device codes
/// through.
#[cfg(feature = "authorization")]
#[async_trait]
pub trait DeviceCodeTokenStore<T: OAuth2Types>: TokenStore<T> {
    /// Claims the authorization for the presented `device_code`, removing it
    /// by both of its codes, and saves `token`, issued from it, as one step,
    /// or does neither. Key the claim on `device_code`, never on
    /// `authorization.device_code`. Concurrent calls for one device code
    /// save exactly one token (RFC 8628 section 3.5).
    ///
    /// Answers as [`AuthorizationCodeTokenStore::exchange_code`] does. Return
    /// `Err` only when the store fails, and leave the authorization claimable
    /// then, so the device's next poll can still redeem it.
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<T>,
        token: IssuedToken<T>,
    ) -> Result<CodeExchange<T>, ServiceError>;
}

/// A [`TokenStore`] the refresh token grant can rotate through.
#[cfg(feature = "authorization")]
#[async_trait]
pub trait RefreshTokenStore<T: OAuth2Types>: TokenStore<T> {
    /// Claims `current` and saves `next` as one step, stamping the
    /// rotated-out tombstone with its rotation time and making it visible no
    /// later than the claim. Answers `None`, saving
    /// nothing, when `current` is no longer live or either token's family
    /// was revoked.
    ///
    /// When the save fails after the claim, put the claim back.
    async fn rotate(
        &self,
        current: &RefreshToken<T>,
        next: RefreshToken<T>,
    ) -> Result<Option<RefreshToken<T>>, ServiceError>;

    /// Whether the family has a live refresh token that has not expired.
    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError>;

    /// Whether `tombstone` was rotated out no more than `grace` ago, judged
    /// from the rotation time the store recorded, not the one on the record
    /// passed in. `false` for a token with no rotated-out tombstone.
    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<T>,
        grace: Duration,
    ) -> Result<bool, ServiceError>;
}

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use super::authorization_code::random_uuid;
use crate::OAuth2Types;
use crate::clock::{Clock, SystemClock};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::{ActorClaim, AuthenticationContext, GrantType, TokenConfirmation};
use crate::secret::SecretString;

/// [`DefaultTokenPolicy`]'s access token lifetime unless set: 1 hour.
pub const DEFAULT_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

/// [`DefaultTokenPolicy`]'s refresh token lifetime unless set: 14 days.
pub const DEFAULT_REFRESH_TOKEN_LIFETIME: Duration = Duration::from_secs(1_209_600);

/// What a [`TokenPolicy`] decides about a requested scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopeDecision<S> {
    /// Issue the requested scope unchanged.
    Accept,
    /// Issue this scope in place of the requested one (RFC 6749 section
    /// 3.3).
    Grant(S),
    /// Refuse the request with `invalid_scope`.
    Reject,
}

/// Claims added to an access token beyond its subject and scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AccessTokenExtensions {
    /// The party acting for the subject (RFC 8693 section 4.1), on a token
    /// issued by token exchange.
    pub actor: Option<ActorClaim>,
    /// The key the token is bound to (RFC 9449 section 6).
    pub confirmation: Option<TokenConfirmation>,
}

/// What a grant asks a [`TokenGenerator`] to mint an access token for.
#[derive(Debug)]
#[non_exhaustive]
pub struct AccessTokenRequest<'a, T: OAuth2Types> {
    /// The client the token is issued to.
    pub client: &'a T::Client,
    /// The user the token is issued for; `None` for a machine token.
    pub user: Option<&'a T::User>,
    /// The scope being issued.
    pub scope: Option<&'a T::Scope>,
    /// The authentication event the token inherits.
    pub authentication_context: Option<&'a AuthenticationContext>,
    /// When the token expires, already capped at the refresh family's end.
    pub expires_at: Option<SystemTime>,
    /// The resource URI (RFC 8707) the token is bound to.
    pub resource: Option<&'a str>,
    /// The actor and confirmation claims to carry.
    pub extensions: AccessTokenExtensions,
}

impl<'a, T: OAuth2Types> AccessTokenRequest<'a, T> {
    /// A request for a token issued to `client` with every other field empty.
    pub fn new(client: &'a T::Client) -> Self {
        Self {
            client,
            user: None,
            scope: None,
            authentication_context: None,
            expires_at: None,
            resource: None,
            extensions: AccessTokenExtensions::default(),
        }
    }
}

/// What a grant asks a [`TokenGenerator`] to mint a refresh token for.
#[derive(Debug)]
#[non_exhaustive]
pub struct RefreshTokenRequest<'a, T: OAuth2Types> {
    /// The client the token is issued to.
    pub client: &'a T::Client,
    /// The user the token is issued for.
    pub user: &'a T::User,
    /// The scope being issued.
    pub scope: Option<&'a T::Scope>,
}

impl<'a, T: OAuth2Types> RefreshTokenRequest<'a, T> {
    /// A request for a refresh token issued to `client` for `user`.
    pub fn new(client: &'a T::Client, user: &'a T::User) -> Self {
        Self {
            client,
            user,
            scope: None,
        }
    }
}

/// Mints token values. [`OpaqueTokenGenerator`] issues random strings;
/// `authorization::signing_keys::JwtTokenGenerator` signs JWT access tokens.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait TokenGenerator<T: OAuth2Types>: Send + Sync {
    /// A new access token for `request`.
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError>;

    /// A new refresh token for `request`. Whether one is issued at all is
    /// the grant's setting, not the generator's.
    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError>;
}

/// The [`TokenGenerator`] that issues random version 4 UUIDs for both kinds
/// of token.
#[derive(Clone, Copy, Debug, Default)]
pub struct OpaqueTokenGenerator;

#[async_trait]
impl<T: OAuth2Types> TokenGenerator<T> for OpaqueTokenGenerator {
    async fn generate_access_token(
        &self,
        _request: &AccessTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError> {
        Ok(random_uuid().into())
    }

    async fn generate_refresh_token(
        &self,
        _request: &RefreshTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError> {
        Ok(random_uuid().into())
    }
}

/// Decides what a token request gets: its scope and the token expiries.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait TokenPolicy<T: OAuth2Types>: Send + Sync {
    /// Accepts, narrows or rejects the scope `client` requested for `user`
    /// (`None` for a machine token).
    async fn accepted_scope(
        &self,
        client: &T::Client,
        user: Option<&T::User>,
        scope: Option<&T::Scope>,
    ) -> Result<ScopeDecision<T::Scope>, ServiceError>;

    /// When a new access token expires; `None` for one that never does.
    async fn access_token_expires_at(
        &self,
        client: &T::Client,
        user: Option<&T::User>,
        scope: Option<&T::Scope>,
    ) -> Result<Option<SystemTime>, ServiceError>;

    /// When a new refresh token expires; `None` for one that never does.
    async fn refresh_token_expires_at(
        &self,
        client: &T::Client,
        user: &T::User,
        scope: Option<&T::Scope>,
    ) -> Result<Option<SystemTime>, ServiceError>;

    /// When the rotation family first issued at `family_created_at` ends,
    /// however often it rotates; `None` for no absolute cap. The grant caps
    /// every member's expiry at it.
    async fn refresh_token_family_expires_at(
        &self,
        client: &T::Client,
        user: Option<&T::User>,
        family_created_at: SystemTime,
        scope: Option<&T::Scope>,
    ) -> Result<Option<SystemTime>, ServiceError>;
}

/// The [`TokenPolicy`] that accepts every requested scope and dates tokens
/// from fixed lifetimes: [`DEFAULT_ACCESS_TOKEN_LIFETIME`] and
/// [`DEFAULT_REFRESH_TOKEN_LIFETIME`] unless set, and no family cap unless
/// [`with_refresh_token_lifetimes`](Self::with_refresh_token_lifetimes) sets
/// one.
#[derive(Clone)]
pub struct DefaultTokenPolicy {
    access_token_lifetime: Duration,
    refresh_token_lifetime: Duration,
    refresh_token_max_lifetime: Option<Duration>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for DefaultTokenPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DefaultTokenPolicy")
            .field("access_token_lifetime", &self.access_token_lifetime)
            .field("refresh_token_lifetime", &self.refresh_token_lifetime)
            .field(
                "refresh_token_max_lifetime",
                &self.refresh_token_max_lifetime,
            )
            .finish_non_exhaustive()
    }
}

impl Default for DefaultTokenPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultTokenPolicy {
    /// The policy with the default lifetimes on the system clock.
    pub fn new() -> Self {
        Self {
            access_token_lifetime: DEFAULT_ACCESS_TOKEN_LIFETIME,
            refresh_token_lifetime: DEFAULT_REFRESH_TOKEN_LIFETIME,
            refresh_token_max_lifetime: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets how long access tokens live.
    #[must_use]
    pub fn with_access_token_lifetime(mut self, lifetime: Duration) -> Self {
        self.access_token_lifetime = lifetime;
        self
    }

    /// Sets how long each refresh token lives and, with `max_lifetime`, how
    /// long a rotation family lives from its first issuance however often it
    /// rotates.
    ///
    /// # Errors
    ///
    /// When `lifetime` exceeds `max_lifetime`.
    pub fn with_refresh_token_lifetimes(
        mut self,
        lifetime: Duration,
        max_lifetime: Option<Duration>,
    ) -> Result<Self, OAuth2Error> {
        if max_lifetime.is_some_and(|max| lifetime > max) {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "the refresh token lifetime must not exceed the refresh token max lifetime",
            ));
        }
        self.refresh_token_lifetime = lifetime;
        self.refresh_token_max_lifetime = max_lifetime;
        Ok(self)
    }

    /// Sets the time source tokens are dated from.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    fn after(from: SystemTime, lifetime: Duration) -> Result<SystemTime, OAuth2Error> {
        from.checked_add(lifetime).ok_or_else(|| {
            OAuth2Error::new(ErrorCode::Server, "the token lifetime overflows the clock")
        })
    }
}

#[async_trait]
impl<T: OAuth2Types> TokenPolicy<T> for DefaultTokenPolicy {
    async fn accepted_scope(
        &self,
        _client: &T::Client,
        _user: Option<&T::User>,
        _scope: Option<&T::Scope>,
    ) -> Result<ScopeDecision<T::Scope>, ServiceError> {
        Ok(ScopeDecision::Accept)
    }

    async fn access_token_expires_at(
        &self,
        _client: &T::Client,
        _user: Option<&T::User>,
        _scope: Option<&T::Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        Ok(Self::after(self.clock.now(), self.access_token_lifetime).map(Some)?)
    }

    async fn refresh_token_expires_at(
        &self,
        _client: &T::Client,
        _user: &T::User,
        _scope: Option<&T::Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        Ok(Self::after(self.clock.now(), self.refresh_token_lifetime).map(Some)?)
    }

    async fn refresh_token_family_expires_at(
        &self,
        _client: &T::Client,
        _user: Option<&T::User>,
        family_created_at: SystemTime,
        _scope: Option<&T::Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        Ok(self
            .refresh_token_max_lifetime
            .map(|max| Self::after(family_created_at, max))
            .transpose()?)
    }
}

/// What a [`ResourcePolicy`] is told about the request it judges.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourcePolicyContext {
    /// The grant type of the token request.
    pub grant_type: GrantType,
}

impl ResourcePolicyContext {
    /// The context of a request for `grant_type`.
    pub fn new(grant_type: GrantType) -> Self {
        Self { grant_type }
    }
}

/// Decides which resource (RFC 8707) a token may be bound to. A grant that
/// accepts the `resource` parameter takes one when it is built, so a grant
/// cannot accept resources without a policy.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait ResourcePolicy<T: OAuth2Types>: Send + Sync {
    /// Whether `client` may have a token for `user` bound to `resource`
    /// (`None` when the request named none). A `false` answers
    /// `invalid_target`.
    async fn accepted_resource(
        &self,
        client: &T::Client,
        user: Option<&T::User>,
        resource: Option<&str>,
        scope: Option<&T::Scope>,
        context: &ResourcePolicyContext,
    ) -> Result<bool, ServiceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_a_refresh_lifetime_past_the_family_cap() {
        let minute = Duration::from_secs(60);
        assert!(
            DefaultTokenPolicy::new()
                .with_refresh_token_lifetimes(minute + Duration::from_secs(1), Some(minute))
                .is_err()
        );
        assert!(
            DefaultTokenPolicy::new()
                .with_refresh_token_lifetimes(minute, Some(minute))
                .is_ok()
        );
        assert!(
            DefaultTokenPolicy::new()
                .with_refresh_token_lifetimes(minute, None)
                .is_ok()
        );
    }
}

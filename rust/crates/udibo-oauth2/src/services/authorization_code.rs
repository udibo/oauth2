use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::OAuth2Types;
use crate::clock::{Clock, SystemClock};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::AuthorizationCode;
use crate::scope::Scope;

/// [`AuthorizationCodeService::lifetime`]'s default: 10 minutes.
pub const DEFAULT_AUTHORIZATION_CODE_LIFETIME: Duration = Duration::from_secs(600);

/// Issues and stores authorization codes.
///
/// [`generate_code`](Self::generate_code) and
/// [`expires_at`](Self::expires_at) have defaults (a random UUID, and now
/// plus [`lifetime`](Self::lifetime) on [`clock`](Self::clock)), so a store
/// implements only [`get`](Self::get), [`save`](Self::save) and
/// [`revoke`](Self::revoke).
#[async_trait]
pub trait AuthorizationCodeService<T: OAuth2Types>: Send + Sync {
    /// A new authorization code string. Defaults to a random version 4 UUID.
    async fn generate_code(
        &self,
        client: &T::Client,
        user: &T::User,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        let _ = (client, user, scope);
        Ok(random_uuid())
    }

    /// When a new code would expire. Defaults to now plus
    /// [`lifetime`](Self::lifetime).
    async fn expires_at(
        &self,
        client: &T::Client,
        user: &T::User,
        scope: Option<&Scope>,
    ) -> Result<SystemTime, ServiceError> {
        let _ = (client, user, scope);
        self.clock()
            .now()
            .checked_add(self.lifetime())
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::Server, "the code lifetime overflows the clock").into()
            })
    }

    /// How long the default [`expires_at`](Self::expires_at) keeps a code
    /// valid. Defaults to [`DEFAULT_AUTHORIZATION_CODE_LIFETIME`].
    fn lifetime(&self) -> Duration {
        DEFAULT_AUTHORIZATION_CODE_LIFETIME
    }

    /// The time source the default [`expires_at`](Self::expires_at) reads.
    /// Defaults to [`SystemClock`].
    fn clock(&self) -> &dyn Clock {
        &SystemClock
    }

    /// The stored code, or `None`.
    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<T>>, ServiceError>;

    /// Stores a code, keeping its `authentication_context` and `resource`
    /// exactly: the authorization code grant reads the code back after
    /// saving it and refuses one that lost its resource.
    async fn save(
        &self,
        authorization_code: AuthorizationCode<T>,
    ) -> Result<AuthorizationCode<T>, ServiceError>;

    /// Deletes a code, answering `true` only for the call that removed a live
    /// code and `false` for every other: a code already revoked or never
    /// stored.
    ///
    /// **Compare and delete atomically.** A store that reads then deletes in
    /// two steps, or answers `true` unconditionally, lets two concurrent
    /// exchanges both claim one code. In SQL this is a
    /// `DELETE ... WHERE code = $1` whose affected-row count is the answer.
    async fn revoke(&self, code: &str) -> Result<bool, ServiceError>;
}

pub(crate) use crate::crypto::random_uuid;

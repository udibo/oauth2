use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::OAuth2Types;
use crate::error::ServiceError;
use crate::models::DeviceAuthorization;
use crate::scope::Scope;

/// Which stored device authorization an operation acts on: by its device
/// code, as the polling device knows it, or by its user code, as a
/// verification page knows it.
///
/// A store that keeps only hashes of both codes cannot fill in the other code
/// on a record it found by one, so every operation takes the code the caller
/// actually holds. [`of`](Self::of) picks it from a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAuthorizationKey<'a> {
    /// The device code.
    DeviceCode(&'a str),
    /// The user code.
    UserCode(&'a str),
}

impl<'a> DeviceAuthorizationKey<'a> {
    /// The key for `authorization`: its device code when it carries one, as a
    /// record from
    /// [`get_by_device_code`](DeviceAuthorizationService::get_by_device_code)
    /// does, otherwise its user code.
    pub fn of<T: OAuth2Types>(authorization: &'a DeviceAuthorization<T>) -> Self {
        if authorization.device_code.is_empty() {
            Self::UserCode(authorization.user_code.expose_secret())
        } else {
            Self::DeviceCode(authorization.device_code.expose_secret())
        }
    }
}

/// Issues and stores device authorizations (RFC 8628).
///
/// Store only hashes of both codes. A record from
/// [`get_by_device_code`](Self::get_by_device_code) may carry an empty
/// `user_code`, and one from [`get_by_user_code`](Self::get_by_user_code) an
/// empty `device_code`; the operations that change a stored authorization take
/// a [`DeviceAuthorizationKey`] naming the code the caller holds. The grant
/// polls and claims by device code; a verification page approves, denies and
/// cancels by user code.
#[async_trait]
pub trait DeviceAuthorizationService<T: OAuth2Types>: Send + Sync {
    /// How long a new authorization stays valid (`expires_in`).
    fn lifetime(&self) -> Duration;

    /// The minimum polling interval a client is told to wait.
    fn interval(&self) -> Duration;

    /// A new device code: high entropy, since the device presents it as a
    /// bearer credential.
    async fn generate_device_code(
        &self,
        client: &T::Client,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError>;

    /// A new user code: short and easy to type, such as `BCDF-GHJK`.
    async fn generate_user_code(
        &self,
        client: &T::Client,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError>;

    /// When a new authorization would expire.
    async fn expires_at(
        &self,
        client: &T::Client,
        scope: Option<&Scope>,
    ) -> Result<SystemTime, ServiceError>;

    /// Stores a new authorization under both of its codes.
    async fn save(
        &self,
        authorization: DeviceAuthorization<T>,
    ) -> Result<DeviceAuthorization<T>, ServiceError>;

    /// The authorization with `device_code`, or `None`.
    async fn get_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, ServiceError>;

    /// The authorization with `user_code`, or `None`.
    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, ServiceError>;

    /// Approves a pending authorization for `user`, replacing its scope when
    /// `scope` is `Some`, and returns the stored record.
    ///
    /// **Approve only a pending authorization, in one conditional write.** The
    /// record must still be stored, unexpired, and neither approved nor
    /// denied; otherwise fail and change nothing. In SQL this is an
    /// `UPDATE ... WHERE device_code_hash = $1 AND NOT authorized AND NOT
    /// denied AND expires_at > now()` whose affected-row count decides. Never
    /// re-create a record that is gone: the grant claims an authorization by
    /// revoking it, so an upsert here after the claim makes the spent device
    /// code redeemable for a second token. A second approval must not re-bind
    /// the device to another user. To withdraw an approval before the device
    /// claims it, call [`revoke`](Self::revoke).
    ///
    /// # Errors
    ///
    /// When the authorization is gone, expired, or already approved or
    /// denied.
    async fn approve(
        &self,
        key: DeviceAuthorizationKey<'_>,
        user: T::User,
        scope: Option<Scope>,
    ) -> Result<DeviceAuthorization<T>, ServiceError>;

    /// Denies a pending authorization and returns the stored record, under
    /// the same one-conditional-write rule as [`approve`](Self::approve).
    ///
    /// # Errors
    ///
    /// As for [`approve`](Self::approve).
    async fn deny(
        &self,
        key: DeviceAuthorizationKey<'_>,
    ) -> Result<DeviceAuthorization<T>, ServiceError>;

    /// Records a poll now and the polling `interval` now in force (raised by
    /// `slow_down`), and returns the stored record.
    ///
    /// **A failure here is re-classified by re-reading the device code.** When
    /// this fails, the grant asks
    /// [`get_by_device_code`](Self::get_by_device_code) whether the record is
    /// still stored: gone means a concurrent poll claimed it and the caller
    /// gets `invalid_grant`; still there means the store failed and the error
    /// propagates. That read must be at least as fresh as the failed write —
    /// serve it from the primary, never a lagging replica — or a transient
    /// failure tells a live device its code was used, which RFC 8628 section
    /// 3.5 makes terminal.
    ///
    /// # Errors
    ///
    /// When the authorization is not stored.
    async fn update_last_polled(
        &self,
        key: DeviceAuthorizationKey<'_>,
        interval: Duration,
    ) -> Result<DeviceAuthorization<T>, ServiceError>;

    /// Deletes an authorization under both of its codes, answering `true`
    /// only for the call that removed it and `false` for every other: one
    /// already revoked or never stored. The grant issues a token only to the
    /// caller whose revoke answered `true`, so this is the single-use
    /// guarantee (RFC 8628 section 3.5). Compare and delete atomically, as for
    /// [`AuthorizationCodeService::revoke`](super::AuthorizationCodeService::revoke).
    async fn revoke(&self, key: DeviceAuthorizationKey<'_>) -> Result<bool, ServiceError>;
}

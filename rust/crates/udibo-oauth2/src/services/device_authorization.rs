use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::OAuth2Types;
use crate::error::OAuth2Error;
use crate::models::DeviceAuthorization;

/// A device authorization record, or only its device code: what
/// [`DeviceAuthorizationService::revoke`] accepts.
#[derive(Debug)]
pub enum DeviceAuthorizationRef<'a, T: OAuth2Types> {
    /// A record the caller already holds, from either lookup.
    Record(&'a DeviceAuthorization<T>),
    /// The raw device code.
    DeviceCode(&'a str),
}

impl<T: OAuth2Types> Clone for DeviceAuthorizationRef<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: OAuth2Types> Copy for DeviceAuthorizationRef<'_, T> {}

/// Issues and stores device authorizations (RFC 8628).
///
/// A record from [`get_by_device_code`](Self::get_by_device_code) carries an
/// empty `user_code`, and one from [`get_by_user_code`](Self::get_by_user_code)
/// an empty `device_code`: store only hashes of both codes. Every method that
/// takes a record must find it by whichever code it carries.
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
        scope: Option<&T::Scope>,
    ) -> Result<String, OAuth2Error>;

    /// A new user code: short and easy to type, such as `BCDF-GHJK`.
    async fn generate_user_code(
        &self,
        client: &T::Client,
        scope: Option<&T::Scope>,
    ) -> Result<String, OAuth2Error>;

    /// When a new authorization would expire.
    async fn expires_at(
        &self,
        client: &T::Client,
        scope: Option<&T::Scope>,
    ) -> Result<SystemTime, OAuth2Error>;

    /// Stores a new authorization under both of its codes.
    async fn save(
        &self,
        authorization: DeviceAuthorization<T>,
    ) -> Result<DeviceAuthorization<T>, OAuth2Error>;

    /// The authorization with `device_code`, or `None`.
    async fn get_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, OAuth2Error>;

    /// The authorization with `user_code`, or `None`.
    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, OAuth2Error>;

    /// Approves a pending authorization for `user`, replacing its scope when
    /// `scope` is `Some`.
    ///
    /// # Errors
    ///
    /// When the authorization is gone, expired or already approved or
    /// denied. The decision is one conditional write on a pending record, so
    /// only one of several concurrent decisions takes effect, and approving a
    /// record another caller revoked never brings it back.
    async fn approve(
        &self,
        authorization: &DeviceAuthorization<T>,
        user: T::User,
        scope: Option<T::Scope>,
    ) -> Result<DeviceAuthorization<T>, OAuth2Error>;

    /// Denies a pending authorization.
    ///
    /// # Errors
    ///
    /// As for [`approve`](Self::approve).
    async fn deny(
        &self,
        authorization: &DeviceAuthorization<T>,
    ) -> Result<DeviceAuthorization<T>, OAuth2Error>;

    /// Records a poll now, and the authorization's current `interval`.
    ///
    /// # Errors
    ///
    /// When the authorization is not stored.
    async fn update_last_polled(
        &self,
        authorization: &DeviceAuthorization<T>,
    ) -> Result<DeviceAuthorization<T>, OAuth2Error>;

    /// Deletes an authorization under both of its codes, answering `true`
    /// only for the call that removed a live one. Compare and delete
    /// atomically, as for
    /// [`AuthorizationCodeService::revoke`](super::AuthorizationCodeService::revoke).
    async fn revoke(
        &self,
        authorization: DeviceAuthorizationRef<'_, T>,
    ) -> Result<bool, OAuth2Error>;
}

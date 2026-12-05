use std::time::{Duration, SystemTime};

use crate::OAuth2Types;
use crate::scope::Scope;
use crate::secret::SecretString;

/// A device authorization request (RFC 8628) as the device authorization
/// service stores it until the user approves or denies it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct DeviceAuthorization<T: OAuth2Types> {
    /// The device code the client polls with.
    pub device_code: SecretString,
    /// The code the user types on the verification page.
    pub user_code: SecretString,
    /// When both codes expire.
    pub expires_at: SystemTime,
    /// The client that started the request.
    pub client: T::Client,
    /// The requested scope.
    pub scope: Option<Scope>,
    /// The minimum polling interval.
    pub interval: Duration,
    /// Whether the user approved the request.
    pub authorized: bool,
    /// The user who approved it, once approved.
    pub user: Option<T::User>,
    /// Whether the user denied the request.
    pub denied: bool,
    /// When the client last polled.
    pub last_polled: Option<SystemTime>,
}

impl<T: OAuth2Types> DeviceAuthorization<T> {
    /// A pending request from `client`, neither approved nor denied.
    pub fn new(
        device_code: impl Into<SecretString>,
        user_code: impl Into<SecretString>,
        expires_at: SystemTime,
        client: T::Client,
        interval: Duration,
    ) -> Self {
        Self {
            device_code: device_code.into(),
            user_code: user_code.into(),
            expires_at,
            client,
            scope: None,
            interval,
            authorized: false,
            user: None,
            denied: false,
            last_polled: None,
        }
    }
}

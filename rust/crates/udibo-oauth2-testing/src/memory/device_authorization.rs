use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::{base64url_decode, random_token, sha256_hash};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::User as _;
use udibo_oauth2::models::{Client as _, DeviceAuthorization};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{
    ClientService, DeviceAuthorizationKey, DeviceAuthorizationService, UserService, async_trait,
};

use udibo_oauth2::error::ErrorCode;

use super::{MemoryUserShape, lock, refused};

/// [`MemoryDeviceAuthorizationService`]'s default lifetime: 30 minutes.
pub const DEFAULT_DEVICE_LIFETIME: Duration = Duration::from_secs(1800);
/// [`MemoryDeviceAuthorizationService`]'s default polling interval: 5 seconds.
pub const DEFAULT_DEVICE_INTERVAL: Duration = Duration::from_secs(5);

const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXYZ23456789";

#[derive(Clone)]
struct Stored<S> {
    user_code_hash: String,
    expires_at: SystemTime,
    client_id: String,
    scope: Option<S>,
    interval: Duration,
    authorized: bool,
    user_id: Option<String>,
    denied: bool,
    last_polled: Option<SystemTime>,
}

struct Records<S> {
    by_device_code: HashMap<String, Stored<S>>,
    device_code_by_user_code: HashMap<String, String>,
}

impl<S> Records<S> {
    /// The device-code hash of the stored authorization `key` names.
    fn find_key(&self, key: DeviceAuthorizationKey<'_>) -> Option<String> {
        match key {
            DeviceAuthorizationKey::DeviceCode(code) => {
                let hash = sha256_hash(code);
                self.by_device_code.contains_key(&hash).then_some(hash)
            }
            DeviceAuthorizationKey::UserCode(code) => self
                .device_code_by_user_code
                .get(&sha256_hash(code))
                .cloned(),
        }
    }

    fn remove(&mut self, device_code_hash: &str) -> bool {
        match self.by_device_code.remove(device_code_hash) {
            Some(stored) => {
                self.device_code_by_user_code.remove(&stored.user_code_hash);
                true
            }
            None => false,
        }
    }
}

/// An in-memory [`DeviceAuthorizationService`]. Both codes are kept by their
/// SHA-256, and every decision and revocation is one step under one lock.
pub struct MemoryDeviceAuthorizationService<T: OAuth2Types> {
    records: Mutex<Records<Scope>>,
    client_service: Arc<dyn ClientService<T>>,
    user_service: Arc<dyn UserService<T>>,
    lifetime: Duration,
    interval: Duration,
    clock: Arc<dyn Clock>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryDeviceAuthorizationService<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryDeviceAuthorizationService")
            .field("lifetime", &self.lifetime)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryDeviceAuthorizationService<T> {
    /// An empty store that resolves clients and users through the given
    /// services, with [`DEFAULT_DEVICE_LIFETIME`] and
    /// [`DEFAULT_DEVICE_INTERVAL`] on the system clock.
    pub fn new(
        client_service: Arc<dyn ClientService<T>>,
        user_service: Arc<dyn UserService<T>>,
    ) -> Self {
        Self {
            records: Mutex::new(Records {
                by_device_code: HashMap::new(),
                device_code_by_user_code: HashMap::new(),
            }),
            client_service,
            user_service,
            lifetime: DEFAULT_DEVICE_LIFETIME,
            interval: DEFAULT_DEVICE_INTERVAL,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets how long new authorizations stay valid.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Sets the polling interval clients are told to wait.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Sets the time source for expiry and poll times.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    async fn hydrate(
        &self,
        hash: &str,
        device_code: &str,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, OAuth2Error> {
        let Some(stored) = lock(&self.records).by_device_code.get(hash).cloned() else {
            return Ok(None);
        };
        let Some(client) = self.client_service.get(&stored.client_id).await? else {
            return Ok(None);
        };
        let user = match &stored.user_id {
            Some(user_id) => match self.user_service.get(user_id).await? {
                Some(user) => Some(user),
                None => return Ok(None),
            },
            None => None,
        };
        let mut record = DeviceAuthorization::new(
            device_code,
            user_code,
            stored.expires_at,
            client,
            stored.interval,
        );
        record.scope = stored.scope;
        record.authorized = stored.authorized;
        record.user = user;
        record.denied = stored.denied;
        record.last_polled = stored.last_polled;
        Ok(Some(record))
    }

    /// Applies a decision to the pending authorization `key` names, in one
    /// step under the lock, and returns its device-code hash.
    fn decide(
        &self,
        key: DeviceAuthorizationKey<'_>,
        method: Decision,
        apply: impl FnOnce(&mut Stored<Scope>),
    ) -> Result<String, OAuth2Error> {
        let mut records = lock(&self.records);
        let hash = records
            .find_key(key)
            .ok_or_else(|| refused(method.not_found()))?;
        let now = self.clock.now();
        let stored = records
            .by_device_code
            .get_mut(&hash)
            .ok_or_else(|| refused(method.not_found()))?;
        if stored.authorized || stored.denied {
            return Err(refused(method.decided()));
        }
        if stored.expires_at <= now {
            return Err(refused(method.expired()));
        }
        apply(stored);
        Ok(hash)
    }

    /// The stored record, carrying the code `key` names.
    async fn reread(
        &self,
        hash: &str,
        key: DeviceAuthorizationKey<'_>,
    ) -> Result<DeviceAuthorization<T>, OAuth2Error> {
        let (device_code, user_code) = match key {
            DeviceAuthorizationKey::DeviceCode(code) => (code, ""),
            DeviceAuthorizationKey::UserCode(code) => ("", code),
        };
        self.hydrate(hash, device_code, user_code)
            .await?
            .ok_or_else(|| refused("device authorization not found"))
    }
}

#[derive(Clone, Copy)]
enum Decision {
    Approve,
    Deny,
}

impl Decision {
    fn not_found(self) -> &'static str {
        match self {
            Self::Approve => "approve: device authorization not found",
            Self::Deny => "deny: device authorization not found",
        }
    }

    fn decided(self) -> &'static str {
        match self {
            Self::Approve => "approve: device authorization already decided",
            Self::Deny => "deny: device authorization already decided",
        }
    }

    fn expired(self) -> &'static str {
        match self {
            Self::Approve => "approve: device authorization expired",
            Self::Deny => "deny: device authorization expired",
        }
    }
}

impl<T: OAuth2Types> MemoryDeviceAuthorizationService<T> {
    /// Removes the authorization stored under `device_code_hash` and its
    /// user code, answering whether it was there: the claim
    /// [`MemoryTokenStore::exchange_device_code`](crate::MemoryTokenStore) makes.
    pub(crate) fn claim(&self, device_code_hash: &str) -> bool {
        lock(&self.records).remove(device_code_hash)
    }
}

#[async_trait]
impl<T: OAuth2Types> DeviceAuthorizationService<T> for MemoryDeviceAuthorizationService<T>
where
    T::User: MemoryUserShape,
{
    fn lifetime(&self) -> Duration {
        self.lifetime
    }

    fn interval(&self) -> Duration {
        self.interval
    }

    async fn generate_device_code(
        &self,
        _client: &T::Client,
        _scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        Ok(random_token(32))
    }

    async fn generate_user_code(
        &self,
        _client: &T::Client,
        _scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        let bytes = base64url_decode(&random_token(8)).unwrap_or_default();
        let mut code = String::with_capacity(9);
        for (index, byte) in bytes.iter().enumerate() {
            let position = usize::from(*byte) % USER_CODE_ALPHABET.len();
            code.extend(USER_CODE_ALPHABET.get(position).map(|c| char::from(*c)));
            if index == 3 {
                code.push('-');
            }
        }
        Ok(code)
    }

    async fn expires_at(
        &self,
        _client: &T::Client,
        _scope: Option<&Scope>,
    ) -> Result<SystemTime, ServiceError> {
        self.clock.now().checked_add(self.lifetime).ok_or_else(|| {
            OAuth2Error::new(ErrorCode::Server, "the device lifetime overflows the clock").into()
        })
    }

    async fn save(
        &self,
        authorization: DeviceAuthorization<T>,
    ) -> Result<DeviceAuthorization<T>, ServiceError> {
        let device_code_hash = sha256_hash(authorization.device_code.expose_secret());
        let user_code_hash = sha256_hash(authorization.user_code.expose_secret());
        let stored = Stored {
            user_code_hash: user_code_hash.clone(),
            expires_at: authorization.expires_at,
            client_id: authorization.client.id().to_owned(),
            scope: authorization.scope.clone(),
            interval: authorization.interval,
            authorized: authorization.authorized,
            user_id: authorization
                .user
                .as_ref()
                .map(|user| user.id().into_owned()),
            denied: authorization.denied,
            last_polled: authorization.last_polled,
        };
        let mut records = lock(&self.records);
        records
            .device_code_by_user_code
            .insert(user_code_hash, device_code_hash.clone());
        records.by_device_code.insert(device_code_hash, stored);
        Ok(authorization)
    }

    async fn get_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, ServiceError> {
        Ok(self
            .hydrate(&sha256_hash(device_code), device_code, "")
            .await?)
    }

    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization<T>>, ServiceError> {
        let Some(hash) = lock(&self.records)
            .device_code_by_user_code
            .get(&sha256_hash(user_code))
            .cloned()
        else {
            return Ok(None);
        };
        Ok(self.hydrate(&hash, "", user_code).await?)
    }

    async fn approve(
        &self,
        key: DeviceAuthorizationKey<'_>,
        user: T::User,
        scope: Option<Scope>,
    ) -> Result<DeviceAuthorization<T>, ServiceError> {
        let hash = self.decide(key, Decision::Approve, |stored| {
            stored.authorized = true;
            stored.user_id = Some(user.id().into_owned());
            if scope.is_some() {
                stored.scope = scope;
            }
        })?;
        Ok(self.reread(&hash, key).await?)
    }

    async fn deny(
        &self,
        key: DeviceAuthorizationKey<'_>,
    ) -> Result<DeviceAuthorization<T>, ServiceError> {
        let hash = self.decide(key, Decision::Deny, |stored| stored.denied = true)?;
        Ok(self.reread(&hash, key).await?)
    }

    async fn update_last_polled(
        &self,
        key: DeviceAuthorizationKey<'_>,
        interval: Duration,
    ) -> Result<DeviceAuthorization<T>, ServiceError> {
        let now = self.clock.now();
        let hash = {
            let mut records = lock(&self.records);
            let hash = records
                .find_key(key)
                .ok_or_else(|| refused("updateLastPolled: device authorization not found"))?;
            if let Some(stored) = records.by_device_code.get_mut(&hash) {
                stored.last_polled = Some(now);
                stored.interval = interval;
            }
            hash
        };
        Ok(self.reread(&hash, key).await?)
    }

    async fn revoke(&self, key: DeviceAuthorizationKey<'_>) -> Result<bool, ServiceError> {
        let mut records = lock(&self.records);
        Ok(records
            .find_key(key)
            .is_some_and(|hash| records.remove(&hash)))
    }
}

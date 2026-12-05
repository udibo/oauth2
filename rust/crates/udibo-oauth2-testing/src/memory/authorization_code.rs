use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::sha256_hash;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::User as _;
use udibo_oauth2::models::{AuthorizationCode, Client as _};
use udibo_oauth2::services::{
    AuthorizationCodeService, ClientService, DEFAULT_AUTHORIZATION_CODE_LIFETIME, UserService,
    async_trait,
};

use super::{MemoryUserShape, lock};

struct Stored<T: OAuth2Types> {
    record: AuthorizationCode<T>,
    client_id: String,
    user_id: String,
}

/// An in-memory [`AuthorizationCodeService`]. Codes are kept by their
/// SHA-256, and [`get`](AuthorizationCodeService::get) resolves the client
/// and user again from their services.
pub struct MemoryAuthorizationCodeService<T: OAuth2Types> {
    codes: Mutex<HashMap<String, Stored<T>>>,
    client_service: Arc<dyn ClientService<T>>,
    user_service: Arc<dyn UserService<T>>,
    lifetime: Duration,
    clock: Arc<dyn Clock>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryAuthorizationCodeService<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryAuthorizationCodeService")
            .field("lifetime", &self.lifetime)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryAuthorizationCodeService<T> {
    /// An empty store that resolves clients and users through the given
    /// services, with a 10-minute lifetime on the system clock.
    pub fn new(
        client_service: Arc<dyn ClientService<T>>,
        user_service: Arc<dyn UserService<T>>,
    ) -> Self {
        Self {
            codes: Mutex::new(HashMap::new()),
            client_service,
            user_service,
            lifetime: DEFAULT_AUTHORIZATION_CODE_LIFETIME,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets how long new codes stay valid.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Sets the time source for code expiry.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl<T: OAuth2Types> MemoryAuthorizationCodeService<T> {
    /// Removes the code stored under `code_hash`, answering whether it was
    /// there: the claim
    /// [`MemoryTokenStore::exchange_code`](crate::MemoryTokenStore) makes.
    pub(crate) fn claim(&self, code_hash: &str) -> bool {
        lock(&self.codes).remove(code_hash).is_some()
    }
}

#[async_trait]
impl<T: OAuth2Types> AuthorizationCodeService<T> for MemoryAuthorizationCodeService<T>
where
    T::User: MemoryUserShape,
{
    fn lifetime(&self) -> Duration {
        self.lifetime
    }

    fn clock(&self) -> &dyn Clock {
        &*self.clock
    }

    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<T>>, ServiceError> {
        let Some((record, client_id, user_id)) =
            lock(&self.codes).get(&sha256_hash(code)).map(|stored| {
                (
                    stored.record.clone(),
                    stored.client_id.clone(),
                    stored.user_id.clone(),
                )
            })
        else {
            return Ok(None);
        };
        let Some(client) = self.client_service.get(&client_id).await? else {
            return Ok(None);
        };
        let Some(user) = self.user_service.get(&user_id).await? else {
            return Ok(None);
        };
        let mut record = record;
        record.code = code.into();
        record.client = client;
        record.user = user;
        Ok(Some(record))
    }

    async fn save(
        &self,
        authorization_code: AuthorizationCode<T>,
    ) -> Result<AuthorizationCode<T>, ServiceError> {
        let stored = Stored {
            record: authorization_code.clone(),
            client_id: authorization_code.client.id().to_owned(),
            user_id: authorization_code.user.id().into_owned(),
        };
        lock(&self.codes).insert(sha256_hash(authorization_code.code.expose_secret()), stored);
        Ok(authorization_code)
    }

    async fn revoke(&self, code: &str) -> Result<bool, ServiceError> {
        Ok(lock(&self.codes).remove(&sha256_hash(code)).is_some())
    }
}

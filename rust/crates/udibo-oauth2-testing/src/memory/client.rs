use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::crypto::{sha256_hash, timing_safe_equal_string};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::Client as _;
use udibo_oauth2::services::{ClientService, UserService, async_trait};

use super::{lock, refused};

struct Entry<C> {
    client: C,
    secret_hash: Option<String>,
    owner_user_id: Option<String>,
}

/// An in-memory [`ClientService`].
///
/// A client added with a secret is confidential and one added without is
/// public: [`get_authenticated`](ClientService::get_authenticated) requires
/// the secret of a confidential client and refuses one from a public client.
pub struct MemoryClientService<T: OAuth2Types> {
    clients: Mutex<HashMap<String, Entry<T::Client>>>,
    user_service: Arc<dyn UserService<T>>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryClientService<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryClientService")
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryClientService<T> {
    /// An empty store whose [`get_user`](ClientService::get_user) resolves
    /// owners through `user_service`.
    pub fn new(user_service: Arc<dyn UserService<T>>) -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            user_service,
        }
    }

    /// Adds `client`: confidential with a non-empty `secret`, public without.
    /// `owner_user_id` is the user [`get_user`](ClientService::get_user)
    /// resolves; leave it `None` for a machine client.
    ///
    /// # Errors
    ///
    /// When a client with the same id exists.
    pub fn add(
        &self,
        client: T::Client,
        secret: Option<&str>,
        owner_user_id: Option<&str>,
    ) -> Result<(), OAuth2Error> {
        let mut clients = lock(&self.clients);
        if clients.contains_key(client.id()) {
            return Err(refused("a client with this id already exists"));
        }
        clients.insert(
            client.id().to_owned(),
            Entry {
                secret_hash: secret.filter(|secret| !secret.is_empty()).map(sha256_hash),
                owner_user_id: owner_user_id.filter(|id| !id.is_empty()).map(str::to_owned),
                client,
            },
        );
        Ok(())
    }
}

#[async_trait]
impl<T: OAuth2Types> ClientService<T> for MemoryClientService<T> {
    async fn get(&self, id: &str) -> Result<Option<T::Client>, ServiceError> {
        Ok(lock(&self.clients)
            .get(id)
            .map(|entry| entry.client.clone()))
    }

    async fn get_authenticated(
        &self,
        id: &str,
        secret: Option<&str>,
    ) -> Result<Option<T::Client>, ServiceError> {
        let clients = lock(&self.clients);
        let Some(entry) = clients.get(id) else {
            return Ok(None);
        };
        let secret = secret.filter(|secret| !secret.is_empty());
        let authenticated = match (&entry.secret_hash, secret) {
            (None, None) => true,
            (Some(stored), Some(secret)) => timing_safe_equal_string(&sha256_hash(secret), stored),
            _ => false,
        };
        Ok(authenticated.then(|| entry.client.clone()))
    }

    async fn get_user(&self, client: &T::Client) -> Result<Option<T::User>, ServiceError> {
        let owner = lock(&self.clients)
            .get(client.id())
            .and_then(|entry| entry.owner_user_id.clone());
        match owner {
            Some(user_id) => self.user_service.get(&user_id).await,
            None => Ok(None),
        }
    }
}

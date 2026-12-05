use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::sha256_hash;
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::User as _;
use udibo_oauth2::models::{
    ActorClaim, AuthenticationContext, AuthorizationCode, Client as _, DeviceAuthorization,
    RefreshToken, Token, TokenConfirmation,
};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{
    AuthorizationCodeTokenStore, ClientService, CodeExchange, DeviceCodeTokenStore,
    RefreshTokenStore, TokenReader, TokenStore, TokenTypeHint, UserService, async_trait,
};

use super::{
    MemoryAuthorizationCodeService, MemoryDeviceAuthorizationService, MemoryUserShape, lock,
    refused,
};

#[derive(Clone)]
struct Stored<S> {
    access_token_hash: String,
    access_token_expires_at: Option<SystemTime>,
    client_id: String,
    user_id: Option<String>,
    scope: Option<S>,
    resource: Option<String>,
    actor: Option<ActorClaim>,
    exchanged_from: Option<String>,
    confirmation: Option<TokenConfirmation>,
    authentication_context: Option<AuthenticationContext>,
    code_hash: Option<String>,
    code_verifier_hash: Option<String>,
    refresh: Option<StoredRefresh>,
}

#[derive(Clone)]
struct StoredRefresh {
    hash: String,
    expires_at: Option<SystemTime>,
    family_id: Option<String>,
    family_created_at: Option<SystemTime>,
    rotated_at: Option<SystemTime>,
}

impl<S> Stored<S> {
    fn family_id(&self) -> Option<&str> {
        self.refresh
            .as_ref()
            .and_then(|refresh| refresh.family_id.as_deref())
    }
}

struct CodeBucket {
    client_id: String,
    code_verifier_hash: Option<String>,
    access_token_hashes: HashSet<String>,
    family_ids: HashSet<String>,
}

struct State<S> {
    by_access: HashMap<String, Stored<S>>,
    by_refresh: HashMap<String, Stored<S>>,
    by_code: HashMap<String, CodeBucket>,
    revoked_by_refresh: HashMap<String, Stored<S>>,
    revoked_families: HashSet<String>,
}

impl<S: Clone> State<S> {
    fn store(&mut self, stored: Stored<S>) {
        if let Some(code_hash) = &stored.code_hash {
            let bucket = self
                .by_code
                .entry(code_hash.clone())
                .or_insert_with(|| CodeBucket {
                    client_id: stored.client_id.clone(),
                    code_verifier_hash: stored.code_verifier_hash.clone(),
                    access_token_hashes: HashSet::new(),
                    family_ids: HashSet::new(),
                });
            bucket
                .access_token_hashes
                .insert(stored.access_token_hash.clone());
            if let Some(family_id) = stored.family_id() {
                bucket.family_ids.insert(family_id.to_owned());
            }
        }
        if let Some(refresh) = &stored.refresh {
            if stored
                .family_id()
                .is_some_and(|family_id| self.revoked_families.contains(family_id))
            {
                self.revoked_by_refresh.insert(refresh.hash.clone(), stored);
                return;
            }
            self.by_refresh.insert(refresh.hash.clone(), stored.clone());
        }
        self.by_access
            .insert(stored.access_token_hash.clone(), stored);
    }

    fn exchanged_from_live(&self, stored: &Stored<S>) -> bool {
        let mut parent = stored.exchanged_from.as_deref();
        while let Some(hash) = parent {
            match self.by_access.get(hash) {
                Some(next) => parent = next.exchanged_from.as_deref(),
                None => return false,
            }
        }
        true
    }

    fn tombstone_refresh(&mut self, stored: &Stored<S>) {
        if let Some(refresh) = &stored.refresh {
            self.by_refresh.remove(&refresh.hash);
            self.revoked_by_refresh
                .insert(refresh.hash.clone(), stored.clone());
        }
    }

    fn revoke_family(&mut self, family_id: &str) -> bool {
        self.revoked_families.insert(family_id.to_owned());
        let members: Vec<Stored<S>> = self
            .by_refresh
            .values()
            .filter(|stored| stored.family_id() == Some(family_id))
            .cloned()
            .collect();
        let mut revoked = !members.is_empty();
        for stored in &members {
            self.tombstone_refresh(stored);
            self.by_access.remove(&stored.access_token_hash);
        }
        let before = self.by_access.len();
        self.by_access
            .retain(|_, stored| stored.family_id() != Some(family_id));
        revoked |= self.by_access.len() != before;
        revoked
    }
}

/// An in-memory [`TokenStore`] with every capability the grants call. Token
/// values are kept by their SHA-256, as a database-backed store should keep
/// them, so a record read by refresh token carries an empty access token.
///
/// [`exchange_code`](AuthorizationCodeTokenStore::exchange_code) claims from
/// the [`MemoryAuthorizationCodeService`] given to
/// [`with_authorization_code_service`](Self::with_authorization_code_service),
/// and [`exchange_device_code`](DeviceCodeTokenStore::exchange_device_code)
/// from the [`MemoryDeviceAuthorizationService`] given to
/// [`with_device_authorization_service`](Self::with_device_authorization_service).
pub struct MemoryTokenStore<T: OAuth2Types> {
    state: Mutex<State<Scope>>,
    client_service: Arc<dyn ClientService<T>>,
    user_service: Arc<dyn UserService<T>>,
    codes: Option<Arc<MemoryAuthorizationCodeService<T>>>,
    devices: Option<Arc<MemoryDeviceAuthorizationService<T>>>,
    clock: Arc<dyn Clock>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryTokenStore<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryTokenStore").finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryTokenStore<T> {
    /// An empty store that resolves clients and users through the given
    /// services when it reads tokens back, on the system clock.
    pub fn new(
        client_service: Arc<dyn ClientService<T>>,
        user_service: Arc<dyn UserService<T>>,
    ) -> Self {
        Self {
            state: Mutex::new(State {
                by_access: HashMap::new(),
                by_refresh: HashMap::new(),
                by_code: HashMap::new(),
                revoked_by_refresh: HashMap::new(),
                revoked_families: HashSet::new(),
            }),
            client_service,
            user_service,
            codes: None,
            devices: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets the code store that
    /// [`exchange_code`](AuthorizationCodeTokenStore::exchange_code) claims
    /// codes from; the authorization code grant needs it.
    #[must_use]
    pub fn with_authorization_code_service(
        mut self,
        codes: Arc<MemoryAuthorizationCodeService<T>>,
    ) -> Self {
        self.codes = Some(codes);
        self
    }

    /// Sets the device authorization store that
    /// [`exchange_device_code`](DeviceCodeTokenStore::exchange_device_code)
    /// claims from; the device authorization grant needs it.
    #[must_use]
    pub fn with_device_authorization_service(
        mut self,
        devices: Arc<MemoryDeviceAuthorizationService<T>>,
    ) -> Self {
        self.devices = Some(devices);
        self
    }

    /// Sets the time source for rotation times, refresh expiry checks and
    /// the replay grace.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl<T: OAuth2Types> MemoryTokenStore<T>
where
    T::User: MemoryUserShape,
{
    fn prepare(token: &Token<T>, refresh: Option<&RefreshToken<T>>) -> Stored<Scope> {
        Stored {
            access_token_hash: sha256_hash(token.access_token.expose_secret()),
            access_token_expires_at: token.access_token_expires_at,
            client_id: token.client.id().to_owned(),
            user_id: token.user.as_ref().map(|user| user.id().into_owned()),
            scope: token.scope.clone(),
            resource: token.resource.clone(),
            actor: token.actor.clone(),
            exchanged_from: token.exchanged_from.clone(),
            confirmation: token.confirmation.clone(),
            authentication_context: token.authentication_context.clone(),
            code_hash: token
                .code
                .as_ref()
                .map(|code| sha256_hash(code.expose_secret())),
            code_verifier_hash: token.code_verifier_hash.clone(),
            refresh: refresh.map(|refresh| StoredRefresh {
                hash: sha256_hash(refresh.refresh_token.expose_secret()),
                expires_at: refresh.refresh_token_expires_at,
                family_id: refresh.family_id.clone(),
                family_created_at: refresh.family_created_at,
                rotated_at: None,
            }),
        }
    }

    async fn hydrate(
        &self,
        stored: Stored<Scope>,
        access_token: &str,
    ) -> Result<Option<Token<T>>, OAuth2Error> {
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
        let mut token = Token::new(access_token, client);
        token.access_token_expires_at = stored.access_token_expires_at;
        token.user = user;
        token.scope = stored.scope;
        token.resource = stored.resource;
        token.actor = stored.actor;
        token.exchanged_from = stored.exchanged_from;
        token.confirmation = stored.confirmation;
        token.authentication_context = stored.authentication_context;
        Ok(Some(token))
    }

    async fn hydrate_refresh(
        &self,
        stored: Stored<Scope>,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, OAuth2Error> {
        let refresh = stored.refresh.clone();
        let Some(token) = self.hydrate(stored, "").await? else {
            return Ok(None);
        };
        let mut record = RefreshToken::new(token, refresh_token);
        if let Some(refresh) = refresh {
            record.refresh_token_expires_at = refresh.expires_at;
            record.family_id = refresh.family_id;
            record.family_created_at = refresh.family_created_at;
            record.rotated_at = refresh.rotated_at;
        }
        Ok(Some(record))
    }
}

#[async_trait]
impl<T: OAuth2Types> TokenReader<T> for MemoryTokenStore<T>
where
    T::User: MemoryUserShape,
{
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, ServiceError> {
        let hash = sha256_hash(access_token);
        let stored = {
            let mut state = lock(&self.state);
            let Some(stored) = state.by_access.get(&hash).cloned() else {
                return Ok(None);
            };
            if !state.exchanged_from_live(&stored) {
                state.by_access.remove(&hash);
                return Ok(None);
            }
            stored
        };
        Ok(self.hydrate(stored, access_token).await?)
    }
}

#[async_trait]
impl<T: OAuth2Types> TokenStore<T> for MemoryTokenStore<T>
where
    T::User: MemoryUserShape,
{
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, ServiceError> {
        let stored = lock(&self.state)
            .by_refresh
            .get(&sha256_hash(refresh_token))
            .cloned();
        match stored {
            Some(stored) => Ok(self.hydrate_refresh(stored, refresh_token).await?),
            None => Ok(None),
        }
    }

    async fn save(&self, token: Token<T>) -> Result<Token<T>, ServiceError> {
        lock(&self.state).store(Self::prepare(&token, None));
        Ok(token)
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<T>,
    ) -> Result<RefreshToken<T>, ServiceError> {
        lock(&self.state).store(Self::prepare(&token.token, Some(&token)));
        Ok(token)
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        let hash = sha256_hash(value);
        let mut state = lock(&self.state);
        let stored = match token_type {
            TokenTypeHint::RefreshToken => state.by_refresh.get(&hash),
            TokenTypeHint::AccessToken => state.by_access.get(&hash),
        }
        .cloned();
        let Some(stored) = stored else {
            return Ok(false);
        };
        state.by_access.remove(&stored.access_token_hash);
        state.tombstone_refresh(&stored);
        Ok(true)
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, ServiceError> {
        let stored = lock(&self.state)
            .revoked_by_refresh
            .get(&sha256_hash(refresh_token))
            .cloned();
        match stored {
            Some(stored) => Ok(self.hydrate_refresh(stored, refresh_token).await?),
            None => Ok(None),
        }
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError> {
        Ok(lock(&self.state).revoke_family(family_id))
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError> {
        let mut state = lock(&self.state);
        let families: HashSet<String> = state
            .by_refresh
            .values()
            .chain(state.by_access.values())
            .chain(state.revoked_by_refresh.values())
            .filter(|stored| stored.user_id.as_deref() == Some(user_id))
            .filter_map(|stored| stored.family_id().map(str::to_owned))
            .collect();
        let mut revoked = false;
        for family_id in &families {
            revoked |= state.revoke_family(family_id);
        }
        let owned: Vec<Stored<Scope>> = state
            .by_refresh
            .values()
            .filter(|stored| stored.user_id.as_deref() == Some(user_id))
            .cloned()
            .collect();
        for stored in &owned {
            state.tombstone_refresh(stored);
            revoked = true;
        }
        let before = state.by_access.len();
        state
            .by_access
            .retain(|_, stored| stored.user_id.as_deref() != Some(user_id));
        revoked |= state.by_access.len() != before;
        Ok(revoked)
    }
}

#[async_trait]
impl<T: OAuth2Types> AuthorizationCodeTokenStore<T> for MemoryTokenStore<T>
where
    T::User: MemoryUserShape,
{
    async fn exchange_code(
        &self,
        code: &str,
        _authorization_code: &AuthorizationCode<T>,
        mut token: IssuedToken<T>,
    ) -> Result<CodeExchange<T>, ServiceError> {
        let codes = self.codes.as_ref().ok_or_else(|| {
            refused("MemoryTokenStore needs an authorization code service to exchange codes")
        })?;
        token.token_mut().code = Some(code.to_owned().into());
        let stored = Self::prepare(token.token(), token.refresh_token());
        let mut state = lock(&self.state);
        if !codes.claim(&sha256_hash(code)) {
            return Ok(CodeExchange::Claimed);
        }
        state.store(stored);
        Ok(CodeExchange::Exchanged(token))
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&T::Client>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        let code_hash = sha256_hash(code);
        let mut state = lock(&self.state);
        let Some(bucket) = state.by_code.get(&code_hash) else {
            return Ok(false);
        };
        if bucket.access_token_hashes.is_empty()
            || client.is_some_and(|client| client.id() != bucket.client_id)
            || code_verifier_hash
                .is_some_and(|hash| bucket.code_verifier_hash.as_deref() != Some(hash))
        {
            return Ok(false);
        }
        let Some(bucket) = state.by_code.remove(&code_hash) else {
            return Ok(false);
        };
        for family_id in &bucket.family_ids {
            state.revoke_family(family_id);
        }
        for access_token_hash in &bucket.access_token_hashes {
            let removed = state.by_access.remove(access_token_hash);
            if let Some(refresh) = removed.and_then(|stored| stored.refresh) {
                state.by_refresh.remove(&refresh.hash);
            }
        }
        Ok(true)
    }
}

#[async_trait]
impl<T: OAuth2Types> DeviceCodeTokenStore<T> for MemoryTokenStore<T>
where
    T::User: MemoryUserShape,
{
    async fn exchange_device_code(
        &self,
        device_code: &str,
        _authorization: &DeviceAuthorization<T>,
        token: IssuedToken<T>,
    ) -> Result<CodeExchange<T>, ServiceError> {
        let devices = self.devices.as_ref().ok_or_else(|| {
            refused(
                "MemoryTokenStore needs a device authorization service to exchange device codes",
            )
        })?;
        let stored = Self::prepare(token.token(), token.refresh_token());
        let mut state = lock(&self.state);
        if !devices.claim(&sha256_hash(device_code)) {
            return Ok(CodeExchange::Claimed);
        }
        state.store(stored);
        Ok(CodeExchange::Exchanged(token))
    }
}

#[async_trait]
impl<T: OAuth2Types> RefreshTokenStore<T> for MemoryTokenStore<T>
where
    T::User: MemoryUserShape,
{
    async fn rotate(
        &self,
        current: &RefreshToken<T>,
        next: RefreshToken<T>,
    ) -> Result<Option<RefreshToken<T>>, ServiceError> {
        let current_hash = sha256_hash(current.refresh_token.expose_secret());
        let successor = Self::prepare(&next.token, Some(&next));
        let now = self.clock.now();
        let mut state = lock(&self.state);
        let Some(mut stored) = state.by_refresh.get(&current_hash).cloned() else {
            return Ok(None);
        };
        if [stored.family_id(), successor.family_id()]
            .into_iter()
            .flatten()
            .any(|family_id| state.revoked_families.contains(family_id))
        {
            return Ok(None);
        }
        if let Some(refresh) = &mut stored.refresh {
            refresh.rotated_at = Some(now);
        }
        state.by_access.remove(&stored.access_token_hash);
        state.tombstone_refresh(&stored);
        state.store(successor);
        Ok(Some(next))
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        let now = self.clock.now();
        Ok(lock(&self.state).by_refresh.values().any(|stored| {
            stored.refresh.as_ref().is_some_and(|refresh| {
                refresh.family_id.as_deref() == Some(family_id)
                    && refresh.expires_at.is_none_or(|expires_at| expires_at > now)
            })
        }))
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<T>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        let rotated_at = lock(&self.state)
            .revoked_by_refresh
            .get(&sha256_hash(tombstone.refresh_token.expose_secret()))
            .and_then(|stored| stored.refresh.as_ref())
            .and_then(|refresh| refresh.rotated_at);
        Ok(rotated_at.is_some_and(|rotated_at| {
            self.clock
                .now()
                .duration_since(rotated_at)
                .unwrap_or(Duration::ZERO)
                <= grace
        }))
    }
}

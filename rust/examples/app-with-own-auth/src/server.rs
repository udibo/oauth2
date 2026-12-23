//! The OAuth2 pieces: an authorization server over in-memory stores, the
//! client the BFF uses (talking to that server in-process), and the
//! resource server, which reads the same token store so a browser's API
//! call costs one inbound request and no outbound one.
//!
//! Two seeded users carry different scope caps, so the demo can show one
//! reaching an endpoint the other cannot.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use udibo_oauth2::authorization::{
    AuthorizationCodeContext, DeviceAuthorizationContext, Endpoints, ServerContext,
};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthorizationCode, Client, DeviceAuthorization, GrantType, User};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{
    AuthorizationCodeService, ClientService, DefaultTokenPolicy, DeviceAuthorizationKey,
    DeviceAuthorizationService, ResourceContext, ScopeDecision, TokenGenerator, TokenPolicy,
};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2::{OAuth2Types, Request};
use udibo_oauth2_testing::{
    MemoryAuthorizationCodeService, MemoryClientService, MemoryDeviceAuthorizationService,
};

use crate::seams::{Point, SeamTokenStore, Seams};
use crate::sessions::IdpSessions;

/// A user of the example.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemoUser {
    /// The user's id.
    pub id: String,
    /// The sign-in name.
    pub username: String,
    /// The display name.
    pub name: String,
    /// The scope tokens this user may grant at consent, space-delimited.
    /// Consent narrows the requested scope to it, so an `admin`-only API
    /// refuses a token issued for the regular user.
    pub max_scope: String,
    /// The recovery and verification address the identity flows use.
    pub email: Option<String>,
}

impl User for DemoUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
}

/// A registered client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DemoClient {
    /// The client id.
    pub id: String,
    /// The grant types it may use.
    pub grants: Vec<GrantType>,
    /// Its registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// The name the consent page shows.
    pub name: String,
}

impl Client for DemoClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }
}

/// The example's types.
#[derive(Clone, Debug)]
pub struct Demo;

impl OAuth2Types for Demo {
    type Client = DemoClient;
    type User = DemoUser;
}

/// The seeded administrator: `admin` / `password`.
pub fn admin_user() -> DemoUser {
    DemoUser {
        id: "user-admin".to_owned(),
        username: "admin".to_owned(),
        name: "Admin User".to_owned(),
        max_scope: "read write admin".to_owned(),
        email: Some("admin@example.com".to_owned()),
    }
}

/// The seeded regular user: `user` / `password`.
pub fn standard_user() -> DemoUser {
    DemoUser {
        id: "user-1".to_owned(),
        username: "user".to_owned(),
        name: "Demo User".to_owned(),
        max_scope: "read write".to_owned(),
        email: Some("user@example.com".to_owned()),
    }
}

/// The page's client id.
pub const DEMO_CLIENT_ID: &str = "spa";
/// The page's client secret, which the BFF holds.
pub const DEMO_CLIENT_SECRET: &str = "spa-secret";

/// The client the BFF signs in as, with the redirect URIs of this app and
/// its two companion examples.
pub fn demo_client(
    issuer: &str,
    api_service_origin: &str,
    external_app_origin: &str,
) -> DemoClient {
    DemoClient {
        id: DEMO_CLIENT_ID.to_owned(),
        grants: vec![
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
            GrantType::ClientCredentials,
            GrantType::DeviceCode,
        ],
        redirect_uris: vec![
            format!("{issuer}/auth/callback"),
            format!("{api_service_origin}/dev/callback"),
            format!("{external_app_origin}/auth/callback"),
        ],
        name: "Example SPA".to_owned(),
    }
}

tokio::task_local! {
    /// The IDP session the current request runs under. The app enters it
    /// for `/oauth2/authorize` and `/device`, so each code and device
    /// approval records the session that granted it.
    pub static ISSUER_SESSION: Option<String>;
}

fn issuer_session() -> Option<String> {
    ISSUER_SESSION.try_with(Clone::clone).ok().flatten()
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug)]
struct PendingCode {
    expires_at: SystemTime,
    issuer_session: Option<String>,
}

/// A code store that indexes each user's unexchanged codes, so a password
/// reset can end a code minted before it, and that lets a code exchange
/// only while the IDP session that granted it is live, so a code an
/// authorize request saves after the reset ended that session is refused
/// too. A database keeps the user and IDP session ids on the code row
/// instead.
pub struct SessionBoundCodes {
    codes: Arc<MemoryAuthorizationCodeService<Demo>>,
    sessions: Arc<IdpSessions>,
    seams: Arc<Seams>,
    pending_by_user: Mutex<HashMap<String, HashMap<String, PendingCode>>>,
}

impl SessionBoundCodes {
    /// Wraps `codes`, checking sessions in `sessions`.
    pub fn new(
        codes: Arc<MemoryAuthorizationCodeService<Demo>>,
        sessions: Arc<IdpSessions>,
        seams: Arc<Seams>,
    ) -> Self {
        Self {
            codes,
            sessions,
            seams,
            pending_by_user: Mutex::new(HashMap::new()),
        }
    }

    /// Revokes every code issued to `user_id` that is not exchanged yet.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn revoke_all_by_user(&self, user_id: &str) -> Result<(), OAuth2Error> {
        self.seams.reach(Point::RevokingCodes).await;
        let pending = lock(&self.pending_by_user)
            .remove(user_id)
            .unwrap_or_default();
        for code in pending.keys() {
            self.codes.revoke(code).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl AuthorizationCodeService<Demo> for SessionBoundCodes {
    async fn generate_code(
        &self,
        client: &DemoClient,
        user: &DemoUser,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        self.codes.generate_code(client, user, scope).await
    }

    async fn expires_at(
        &self,
        client: &DemoClient,
        user: &DemoUser,
        scope: Option<&Scope>,
    ) -> Result<SystemTime, ServiceError> {
        self.codes.expires_at(client, user, scope).await
    }

    fn lifetime(&self) -> Duration {
        self.codes.lifetime()
    }

    fn clock(&self) -> &dyn Clock {
        self.codes.clock()
    }

    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<Demo>>, ServiceError> {
        let Some(authorization_code) = self.codes.get(code).await? else {
            return Ok(None);
        };
        let issuer_session = lock(&self.pending_by_user)
            .get(&authorization_code.user.id)
            .and_then(|pending| pending.get(code))
            .and_then(|pending| pending.issuer_session.clone());
        Ok(match issuer_session {
            Some(id) if self.sessions.is_live(&id) => Some(authorization_code),
            _ => None,
        })
    }

    async fn save(
        &self,
        authorization_code: AuthorizationCode<Demo>,
    ) -> Result<AuthorizationCode<Demo>, ServiceError> {
        self.seams.reach(Point::SavingCode).await;
        let saved = self.codes.save(authorization_code).await?;
        let now = SystemTime::now();
        let mut by_user = lock(&self.pending_by_user);
        let pending = by_user.entry(saved.user.id.clone()).or_default();
        pending.retain(|_, entry| entry.expires_at > now);
        pending.insert(
            saved.code.expose_secret().to_owned(),
            PendingCode {
                expires_at: saved.expires_at,
                issuer_session: issuer_session(),
            },
        );
        Ok(saved)
    }

    async fn revoke(&self, code: &str) -> Result<bool, ServiceError> {
        self.codes.revoke(code).await
    }
}

#[derive(Clone, Debug)]
struct IssuedDeviceCode {
    device_code: String,
    user_code: String,
    expires_at: SystemTime,
    issuer_session: Option<String>,
}

#[derive(Default)]
struct DeviceIndex {
    approved_by_user: HashMap<String, HashMap<String, DeviceAuthorization<Demo>>>,
    issued_by_device_code: HashMap<String, IssuedDeviceCode>,
    user_code_to_device_code: HashMap<String, String>,
}

/// A device store that indexes each user's approvals no device has
/// exchanged yet, so a password reset can end an approval given before it,
/// and that shows a device its approval only while the IDP session that
/// gave it is live.
pub struct SessionBoundDevices {
    devices: Arc<MemoryDeviceAuthorizationService<Demo>>,
    sessions: Arc<IdpSessions>,
    seams: Arc<Seams>,
    index: Mutex<DeviceIndex>,
}

impl SessionBoundDevices {
    /// Wraps `devices`, checking sessions in `sessions`.
    pub fn new(
        devices: Arc<MemoryDeviceAuthorizationService<Demo>>,
        sessions: Arc<IdpSessions>,
        seams: Arc<Seams>,
    ) -> Self {
        Self {
            devices,
            sessions,
            seams,
            index: Mutex::new(DeviceIndex::default()),
        }
    }

    /// Revokes every approval `user_id` gave that no device has exchanged.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn revoke_all_by_user(&self, user_id: &str) -> Result<(), OAuth2Error> {
        self.seams.reach(Point::RevokingDevices).await;
        let approved = lock(&self.index)
            .approved_by_user
            .remove(user_id)
            .unwrap_or_default();
        for authorization in approved.values() {
            self.devices
                .revoke(DeviceAuthorizationKey::of(authorization))
                .await?;
        }
        Ok(())
    }
}

#[async_trait]
impl DeviceAuthorizationService<Demo> for SessionBoundDevices {
    fn lifetime(&self) -> Duration {
        self.devices.lifetime()
    }

    fn interval(&self) -> Duration {
        self.devices.interval()
    }

    async fn generate_device_code(
        &self,
        client: &DemoClient,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        self.devices.generate_device_code(client, scope).await
    }

    async fn generate_user_code(
        &self,
        client: &DemoClient,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        self.devices.generate_user_code(client, scope).await
    }

    async fn expires_at(
        &self,
        client: &DemoClient,
        scope: Option<&Scope>,
    ) -> Result<SystemTime, ServiceError> {
        self.devices.expires_at(client, scope).await
    }

    async fn save(
        &self,
        authorization: DeviceAuthorization<Demo>,
    ) -> Result<DeviceAuthorization<Demo>, ServiceError> {
        let saved = self.devices.save(authorization).await?;
        let now = SystemTime::now();
        let mut index = lock(&self.index);
        let expired: Vec<IssuedDeviceCode> = index
            .issued_by_device_code
            .values()
            .filter(|issued| issued.expires_at <= now)
            .cloned()
            .collect();
        for issued in expired {
            index.issued_by_device_code.remove(&issued.device_code);
            index.user_code_to_device_code.remove(&issued.user_code);
        }
        let device_code = saved.device_code.expose_secret().to_owned();
        let user_code = saved.user_code.expose_secret().to_owned();
        if !device_code.is_empty() && !user_code.is_empty() {
            index
                .user_code_to_device_code
                .insert(user_code.clone(), device_code.clone());
            index.issued_by_device_code.insert(
                device_code.clone(),
                IssuedDeviceCode {
                    device_code,
                    user_code,
                    expires_at: saved.expires_at,
                    issuer_session: None,
                },
            );
        }
        Ok(saved)
    }

    async fn get_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<DeviceAuthorization<Demo>>, ServiceError> {
        let Some(mut authorization) = self.devices.get_by_device_code(device_code).await? else {
            return Ok(None);
        };
        if !authorization.authorized {
            return Ok(Some(authorization));
        }
        let issuer_session = lock(&self.index)
            .issued_by_device_code
            .get(device_code)
            .and_then(|issued| issued.issuer_session.clone());
        match issuer_session {
            None => {
                authorization.authorized = false;
                authorization.user = None;
                Ok(Some(authorization))
            }
            Some(id) if self.sessions.is_live(&id) => Ok(Some(authorization)),
            Some(_) => Ok(None),
        }
    }

    async fn get_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<DeviceAuthorization<Demo>>, ServiceError> {
        self.devices.get_by_user_code(user_code).await
    }

    async fn approve(
        &self,
        key: DeviceAuthorizationKey<'_>,
        user: DemoUser,
        scope: Option<Scope>,
    ) -> Result<DeviceAuthorization<Demo>, ServiceError> {
        let approving_session = issuer_session();
        self.seams
            .reach(Point::ApprovingDevice(approving_session.clone()))
            .await;
        let user_id = user.id.clone();
        let approved = self.devices.approve(key, user, scope).await?;
        self.seams.reach(Point::ApprovedDevice).await;
        let mut index = lock(&self.index);
        let device_code = match key {
            DeviceAuthorizationKey::DeviceCode(code) => Some(code.to_owned()),
            DeviceAuthorizationKey::UserCode(code) => {
                index.user_code_to_device_code.get(code).cloned()
            }
        };
        if let Some(issued) =
            device_code.and_then(|code| index.issued_by_device_code.get_mut(&code))
        {
            issued.issuer_session = approving_session;
        }
        let now = SystemTime::now();
        let pending = index.approved_by_user.entry(user_id).or_default();
        pending.retain(|_, entry| entry.expires_at > now);
        let key = if approved.user_code.expose_secret().is_empty() {
            approved.device_code.expose_secret().to_owned()
        } else {
            approved.user_code.expose_secret().to_owned()
        };
        pending.insert(key, approved.clone());
        Ok(approved)
    }

    async fn deny(
        &self,
        key: DeviceAuthorizationKey<'_>,
    ) -> Result<DeviceAuthorization<Demo>, ServiceError> {
        self.devices.deny(key).await
    }

    async fn update_last_polled(
        &self,
        key: DeviceAuthorizationKey<'_>,
        interval: Duration,
    ) -> Result<DeviceAuthorization<Demo>, ServiceError> {
        self.devices.update_last_polled(key, interval).await
    }

    async fn revoke(&self, key: DeviceAuthorizationKey<'_>) -> Result<bool, ServiceError> {
        self.devices.revoke(key).await
    }
}

/// The token policy: [`DefaultTokenPolicy`]'s lifetimes, every user token
/// capped at the scope its user may grant, whichever grant issues it, and
/// every client-credentials token capped at `read write`.
#[derive(Debug, Default)]
pub struct DemoTokenPolicy(DefaultTokenPolicy);

/// The most a client-credentials token may carry.
const MACHINE_MAX_SCOPE: &str = "read write";

#[async_trait]
impl TokenPolicy<Demo> for DemoTokenPolicy {
    async fn accepted_scope(
        &self,
        client: &DemoClient,
        user: Option<&DemoUser>,
        scope: Option<&Scope>,
    ) -> Result<ScopeDecision<Scope>, ServiceError> {
        let Some(scope) = scope else {
            return TokenPolicy::<Demo>::accepted_scope(&self.0, client, user, scope).await;
        };
        // A machine client acting for itself never gets `admin`.
        let max_scope: Scope = user
            .map_or(MACHINE_MAX_SCOPE, |user| &user.max_scope)
            .parse()?;
        let granted = Scope::intersection(scope, &max_scope);
        Ok(if granted.to_string().is_empty() {
            ScopeDecision::Reject
        } else if granted == *scope {
            ScopeDecision::Accept
        } else {
            ScopeDecision::Grant(granted)
        })
    }

    async fn access_token_expires_at(
        &self,
        client: &DemoClient,
        user: Option<&DemoUser>,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<Demo>::access_token_expires_at(&self.0, client, user, scope).await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &DemoClient,
        user: &DemoUser,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<Demo>::refresh_token_expires_at(&self.0, client, user, scope).await
    }

    async fn refresh_token_family_expires_at(
        &self,
        client: &DemoClient,
        user: Option<&DemoUser>,
        family_created_at: SystemTime,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<Demo>::refresh_token_family_expires_at(
            &self.0,
            client,
            user,
            family_created_at,
            scope,
        )
        .await
    }
}

/// What the authorization and resource servers resolve for every request.
#[derive(Clone)]
pub struct DemoContext {
    /// The issuer, this app's public origin.
    pub issuer: String,
    /// The advertised endpoint URLs.
    pub endpoints: Endpoints,
    /// The registered clients.
    pub clients: Arc<MemoryClientService<Demo>>,
    /// Issued tokens; it claims codes and device approvals from the plain
    /// stores, so the claim and the token save happen in one step.
    pub tokens: Arc<SeamTokenStore>,
    /// The token lifetimes.
    pub policy: Arc<dyn TokenPolicy<Demo>>,
    /// Mints opaque access and refresh tokens.
    pub generator: Arc<dyn TokenGenerator<Demo>>,
    /// Codes, bound to the IDP session that granted each.
    pub codes: Arc<SessionBoundCodes>,
    /// Device approvals, bound to the IDP session that gave each.
    pub devices: Arc<SessionBoundDevices>,
    /// The device verification page.
    pub verification_uri: String,
    /// The scopes metadata advertises.
    pub scopes_supported: Vec<String>,
}

impl ResourceContext<Demo> for DemoContext {
    type TokenReader = SeamTokenStore;

    fn token_reader(&self) -> &Self::TokenReader {
        &self.tokens
    }
}

impl ServerContext<Demo> for DemoContext {
    type TokenStore = SeamTokenStore;

    fn issuer(&self) -> Option<&str> {
        Some(&self.issuer)
    }

    fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    fn client_service(&self) -> &dyn ClientService<Demo> {
        &*self.clients
    }

    fn token_store(&self) -> &Self::TokenStore {
        &self.tokens
    }

    fn token_policy(&self) -> &dyn TokenPolicy<Demo> {
        &*self.policy
    }

    fn token_generator(&self) -> &dyn TokenGenerator<Demo> {
        &*self.generator
    }

    fn scopes_supported(&self) -> Option<&[String]> {
        Some(&self.scopes_supported)
    }
}

impl AuthorizationCodeContext<Demo> for DemoContext {
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<Demo> {
        &*self.codes
    }
}

impl DeviceAuthorizationContext<Demo> for DemoContext {
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<Demo> {
        &*self.devices
    }

    fn verification_uri(&self) -> Option<&str> {
        Some(&self.verification_uri)
    }
}

type Handle = Arc<
    dyn Fn(
            Request,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = udibo_oauth2::Response> + Send>>
        + Send
        + Sync,
>;

/// An [`HttpClient`] that answers the token, revocation and introspection
/// endpoints by calling the authorization server in-process, so the BFF's
/// code exchanges and refreshes open no socket.
pub struct LocalHttpClient {
    handlers: Vec<(String, Handle)>,
}

impl LocalHttpClient {
    /// A client answering each `(path, handler)` pair; any other path
    /// answers 404.
    pub fn new(handlers: Vec<(String, Handle)>) -> Self {
        Self { handlers }
    }
}

#[async_trait]
impl HttpClient for LocalHttpClient {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let path = request.uri().path().to_owned();
        match self.handlers.iter().find(|(handled, _)| *handled == path) {
            Some((_, handler)) => Ok(handler(request).await),
            None => {
                let mut response = http::Response::new(Bytes::new());
                *response.status_mut() = http::StatusCode::NOT_FOUND;
                Ok(response)
            }
        }
    }
}

/// A handler for [`LocalHttpClient`].
pub fn handle<F, Fut>(handler: F) -> Handle
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = udibo_oauth2::Response> + Send + 'static,
{
    Arc::new(move |request| Box::pin(handler(request)))
}

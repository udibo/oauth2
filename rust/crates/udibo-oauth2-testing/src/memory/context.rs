use std::fmt;
use std::sync::Arc;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::{
    AuthorizationCodeContext, DeviceAuthorizationContext, Endpoints, PasswordContext, ServerContext,
};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::services::{
    AuthorizationCodeService, ClientService, DefaultTokenPolicy, DeviceAuthorizationService,
    OpaqueTokenGenerator, ResourceContext, TokenGenerator, TokenPolicy, UserService,
};

use super::{
    MemoryAuthorizationCodeService, MemoryClientService, MemoryDeviceAuthorizationService,
    MemoryTokenStore, MemoryUserService, MemoryUserShape,
};

/// A resolved authorization server context over the in-memory stores, for
/// tests and examples. Serve it to every request with
/// [`StaticResolver`](udibo_oauth2::services::StaticResolver).
///
/// ```
/// # use udibo_oauth2::OAuth2Types;
/// # use udibo_oauth2::authorization::AuthorizationServer;
/// # use udibo_oauth2::services::StaticResolver;
/// # use udibo_oauth2_testing::{MemoryContext, MemoryUserShape};
/// # fn build<T: OAuth2Types>() where T::User: MemoryUserShape {
/// let context = MemoryContext::<T>::new(Some("https://auth.example.com"));
/// let server = AuthorizationServer::builder(StaticResolver::new(context)).build();
/// # }
/// ```
#[non_exhaustive]
pub struct MemoryContext<T: OAuth2Types> {
    /// The issuer identifier.
    pub issuer: Option<String>,
    /// Endpoint URLs set explicitly.
    pub endpoints: Endpoints,
    /// The users.
    pub users: Arc<MemoryUserService<T>>,
    /// The clients.
    pub clients: Arc<MemoryClientService<T>>,
    /// The authorization codes.
    pub codes: Arc<MemoryAuthorizationCodeService<T>>,
    /// The device authorizations.
    pub devices: Arc<MemoryDeviceAuthorizationService<T>>,
    /// The tokens, redeeming codes and device codes from the stores above.
    pub tokens: Arc<MemoryTokenStore<T>>,
    /// The token policy; a [`DefaultTokenPolicy`] on the context's clock
    /// unless replaced.
    pub policy: Arc<dyn TokenPolicy<T>>,
    /// The token generator; an [`OpaqueTokenGenerator`] unless replaced.
    pub generator: Arc<dyn TokenGenerator<T>>,
    /// The scopes metadata advertises, overriding the server's.
    pub scopes_supported: Option<Vec<String>>,
    /// The claims metadata advertises, overriding the server's.
    pub claims_supported: Option<Vec<String>>,
    /// The page where users enter device user codes; the device
    /// authorization endpoint answers `server_error` while it is `None`.
    pub verification_uri: Option<String>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryContext<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryContext")
            .field("issuer", &self.issuer)
            .field("endpoints", &self.endpoints)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryContext<T>
where
    T::User: MemoryUserShape,
{
    /// Empty stores for `issuer`, on the system clock.
    pub fn new(issuer: Option<&str>) -> Self {
        Self::with_clock(issuer, Arc::new(SystemClock))
    }

    /// Empty stores for `issuer`, on `clock`.
    pub fn with_clock(issuer: Option<&str>, clock: Arc<dyn Clock>) -> Self {
        let users = Arc::new(MemoryUserService::new());
        let clients = Arc::new(MemoryClientService::new(users.clone()));
        let codes = Arc::new(
            MemoryAuthorizationCodeService::new(clients.clone(), users.clone())
                .with_clock(clock.clone()),
        );
        let devices = Arc::new(
            MemoryDeviceAuthorizationService::new(clients.clone(), users.clone())
                .with_clock(clock.clone()),
        );
        let tokens = Arc::new(
            MemoryTokenStore::new(clients.clone(), users.clone())
                .with_authorization_code_service(codes.clone())
                .with_device_authorization_service(devices.clone())
                .with_clock(clock.clone()),
        );
        Self {
            issuer: issuer.map(str::to_owned),
            endpoints: Endpoints::default(),
            users,
            clients,
            codes,
            devices,
            tokens,
            policy: Arc::new(DefaultTokenPolicy::new().with_clock(clock)),
            generator: Arc::new(OpaqueTokenGenerator),
            scopes_supported: None,
            claims_supported: None,
            verification_uri: None,
        }
    }
}

impl<T: OAuth2Types> ResourceContext<T> for MemoryContext<T>
where
    T::User: MemoryUserShape,
{
    type TokenReader = MemoryTokenStore<T>;

    fn token_reader(&self) -> &Self::TokenReader {
        &self.tokens
    }
}

impl<T: OAuth2Types> ServerContext<T> for MemoryContext<T>
where
    T::User: MemoryUserShape,
{
    type TokenStore = MemoryTokenStore<T>;

    fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    fn endpoints(&self) -> &Endpoints {
        &self.endpoints
    }

    fn client_service(&self) -> &dyn ClientService<T> {
        &*self.clients
    }

    fn token_store(&self) -> &Self::TokenStore {
        &self.tokens
    }

    fn token_policy(&self) -> &dyn TokenPolicy<T> {
        &*self.policy
    }

    fn token_generator(&self) -> &dyn TokenGenerator<T> {
        &*self.generator
    }

    fn scopes_supported(&self) -> Option<&[String]> {
        self.scopes_supported.as_deref()
    }

    fn claims_supported(&self) -> Option<&[String]> {
        self.claims_supported.as_deref()
    }
}

impl<T: OAuth2Types> AuthorizationCodeContext<T> for MemoryContext<T>
where
    T::User: MemoryUserShape,
{
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<T> {
        &*self.codes
    }
}

impl<T: OAuth2Types> PasswordContext<T> for MemoryContext<T>
where
    T::User: MemoryUserShape,
{
    fn user_service(&self) -> &dyn UserService<T> {
        &*self.users
    }
}

impl<T: OAuth2Types> DeviceAuthorizationContext<T> for MemoryContext<T>
where
    T::User: MemoryUserShape,
{
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<T> {
        &*self.devices
    }

    fn verification_uri(&self) -> Option<&str> {
        self.verification_uri.as_deref()
    }
}

//! [`MemoryAuthorizationServer`]: a real authorization server over the
//! in-memory stores, built in one call, that a client under test reaches
//! in-process.
//!
//! Tests run the same protocol code as production: responses come from a
//! real [`AuthorizationServer`], dispatched through
//! [`HttpClient`] instead of a socket. Hand the server to the client under
//! test as its HTTP client rather than mocking the client's transport
//! globally.
//!
//! ```
//! use std::borrow::Cow;
//! use std::sync::Arc;
//! use std::time::Duration;
//!
//! use bytes::Bytes;
//! use futures_executor::block_on;
//! use udibo_oauth2::OAuth2Types;
//! use udibo_oauth2::basic_auth::encode_basic_auth;
//! use udibo_oauth2::models::{Client, GrantType, User};
//! use udibo_oauth2::transport::{HttpClient, HttpLimits};
//! use udibo_oauth2_testing::server::MemoryAuthorizationServer;
//!
//! #[derive(Clone, Debug)]
//! struct App;
//! #[derive(Clone, Debug)]
//! struct M2m;
//! #[derive(Clone, Debug)]
//! struct Person;
//!
//! impl Client for M2m {
//!     fn id(&self) -> &str { "m2m" }
//!     fn grants(&self) -> &[GrantType] { &[GrantType::ClientCredentials] }
//! }
//! impl User for Person {
//!     fn id(&self) -> Cow<'_, str> { Cow::Borrowed("person") }
//!     fn username(&self) -> Option<Cow<'_, str>> { Some(Cow::Borrowed("person")) }
//! }
//! impl OAuth2Types for App {
//!     type Client = M2m;
//!     type User = Person;
//! }
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let oauth = Arc::new(
//!     MemoryAuthorizationServer::<App>::builder()
//!         .client(M2m, Some("s"), None)
//!         .build()?,
//! );
//! // Pass `oauth.clone()` wherever the code under test takes an `HttpClient`.
//! let request = http::Request::post("http://localhost/token")
//!     .header("content-type", "application/x-www-form-urlencoded")
//!     .header("authorization", encode_basic_auth("m2m", "s"))
//!     .body(Bytes::from_static(b"grant_type=client_credentials"))?;
//! let limits = HttpLimits::new(Duration::from_secs(5), 1 << 20);
//! let response = block_on(oauth.send(request, limits))?;
//! assert_eq!(response.status(), 200);
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http::StatusCode;
use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, DeviceAuthorizationGrant, PasswordGrant,
    RefreshTokenGrant,
};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizationServer,
    AuthorizationServerBuilder, AuthorizeAuthentication, Endpoint, Endpoints, HandleConsent,
    endpoint_url,
};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::services::{StaticResolver, TokenGenerator, TokenPolicy, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2::{OAuth2Types, Request, Response};

use crate::{MemoryContext, MemoryUserShape};

/// The resolver a [`MemoryAuthorizationServer`] serves every request with.
pub type MemoryResolver<T> = StaticResolver<MemoryContext<T>>;

/// The context a [`MemoryAuthorizationServer`]'s hooks receive.
pub type MemoryServerContext<T> = Arc<MemoryContext<T>>;

type Configure<T> = Box<
    dyn FnOnce(
            AuthorizationServerBuilder<T, MemoryResolver<T>>,
        ) -> AuthorizationServerBuilder<T, MemoryResolver<T>>
        + Send,
>;

/// The issuer a [`MemoryAuthorizationServer`] uses unless its builder sets
/// another.
pub const DEFAULT_ISSUER: &str = "http://localhost";

/// The grants a [`MemoryAuthorizationServer`] enables unless its builder
/// sets others: the authorization code (PKCE required), client credentials,
/// refresh token and device authorization grants. The password grant is off.
pub const DEFAULT_GRANTS: &[GrantType] = &[
    GrantType::AuthorizationCode,
    GrantType::ClientCredentials,
    GrantType::RefreshToken,
    GrantType::DeviceCode,
];

/// A real [`AuthorizationServer`] over a [`MemoryContext`], seeded with
/// users and clients. Build one with [`MemoryAuthorizationServer::builder`].
///
/// It is an [`HttpClient`] that answers each request from the server's
/// token, revocation, introspection, device authorization, JWKS, UserInfo
/// and discovery endpoints, matched by method and by the endpoint's whole
/// URL (scheme, host, port and path; discovery documents at the issuer's
/// origin). Any other request, including one to another host, is
/// `404 Not Found`, so a client that calls the wrong server fails the test.
/// [`HttpLimits`] are ignored: nothing crosses a network.
///
/// The browser-facing authorization endpoint needs a signed-in user, so it
/// also answers `404` here; drive it with [`authorize`](Self::authorize).
pub struct MemoryAuthorizationServer<T: OAuth2Types>
where
    T::User: MemoryUserShape,
{
    server: AuthorizationServer<T, MemoryResolver<T>>,
    default_user: Mutex<Option<T::User>>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryAuthorizationServer<T>
where
    T::User: MemoryUserShape,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryAuthorizationServer")
            .field("server", &self.server)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryAuthorizationServer<T>
where
    T::User: MemoryUserShape,
{
    /// A builder with the [`DEFAULT_ISSUER`], the [`DEFAULT_GRANTS`], the
    /// system clock, and no users or clients.
    pub fn builder() -> MemoryAuthorizationServerBuilder<T> {
        MemoryAuthorizationServerBuilder {
            issuer: DEFAULT_ISSUER.to_owned(),
            clock: Arc::new(SystemClock),
            endpoints: Endpoints::default(),
            verification_uri: None,
            scopes_supported: None,
            realm: None,
            grants: DEFAULT_GRANTS.to_vec(),
            users: Vec::new(),
            clients: Vec::new(),
            token_policy: None,
            token_generator: None,
            configure: None,
        }
    }

    /// The authorization server, for calling its handlers directly.
    pub fn server(&self) -> &AuthorizationServer<T, MemoryResolver<T>> {
        &self.server
    }

    /// The context every request is served with: the in-memory stores, to
    /// seed or inspect mid-test.
    pub fn context(&self) -> &MemoryServerContext<T> {
        self.server.resolver().context()
    }

    /// Adds a user. The first user added, here or through the builder, is
    /// the one [`authorize`](Self::authorize) signs in as.
    ///
    /// # Errors
    ///
    /// `server_error` when the store refuses the user, as
    /// [`MemoryUserService::add`](crate::MemoryUserService::add) does.
    pub fn add_user(&self, user: T::User, password: &str) -> Result<(), OAuth2Error> {
        self.context().users.add(user.clone(), password)?;
        self.default_user
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(user);
        Ok(())
    }

    /// Registers a client: confidential with a `secret`, public without.
    /// `owner_user_id` names the user its client credentials tokens act for.
    ///
    /// # Errors
    ///
    /// `server_error` when the store refuses the client, as
    /// [`MemoryClientService::add`](crate::MemoryClientService::add) does.
    pub fn add_client(
        &self,
        client: T::Client,
        secret: Option<&str>,
        owner_user_id: Option<&str>,
    ) -> Result<(), OAuth2Error> {
        self.context().clients.add(client, secret, owner_user_id)
    }

    /// Answers the authorization request at `url` signed in as the first
    /// user added, and returns the response: on success a redirect whose
    /// `Location` carries the code.
    ///
    /// # Errors
    ///
    /// `server_error` when no user was added, and `invalid_request` when
    /// `url` is not a URL.
    pub async fn authorize(&self, url: &str) -> Result<Response, OAuth2Error> {
        let user = self
            .default_user
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                OAuth2Error::new(
                    ErrorCode::Server,
                    "authorize has no user to sign in as: add a user, or call authorize_as",
                )
            })?;
        self.authorize_as(url, user).await
    }

    /// Answers the authorization request at `url` signed in as `user`.
    ///
    /// # Errors
    ///
    /// `invalid_request` when `url` is not a URL.
    pub async fn authorize_as(&self, url: &str, user: T::User) -> Result<Response, OAuth2Error> {
        self.authorize_with(url, &SignedIn(user), None).await
    }

    /// Answers the authorization request at `url` with the application hooks
    /// a test supplies, for prompts, consent and refusals.
    ///
    /// # Errors
    ///
    /// `invalid_request` when `url` is not a URL.
    pub async fn authorize_with(
        &self,
        url: &str,
        authenticate_user: &dyn AuthenticateUser<T, MemoryServerContext<T>>,
        handle_consent: Option<&dyn HandleConsent<T, MemoryServerContext<T>>>,
    ) -> Result<Response, OAuth2Error> {
        let request = http::Request::get(url)
            .body(Bytes::new())
            .map_err(|_| OAuth2Error::new(ErrorCode::InvalidRequest, "authorize takes a URL"))?;
        Ok(self
            .server
            .handle_authorize_request(&request, authenticate_user, handle_consent)
            .await)
    }

    async fn dispatch(&self, request: &Request) -> Response {
        let context = self.context();
        let method = request.method();
        let issuer = context.issuer.as_deref().unwrap_or_default();
        let server = &self.server;
        for endpoint in [
            Endpoint::Token,
            Endpoint::Revocation,
            Endpoint::Introspection,
            Endpoint::DeviceAuthorization,
            Endpoint::Jwks,
            Endpoint::Userinfo,
            Endpoint::Metadata,
            Endpoint::OidcMetadata,
        ] {
            if !endpoint.methods().contains(method) {
                continue;
            }
            let served_at = match endpoint {
                Endpoint::Metadata | Endpoint::OidcMetadata => {
                    origin_of(issuer).map(|origin| format!("{origin}{}", endpoint.path()))
                }
                _ => endpoint_url::<T>(&**context, endpoint),
            };
            if !served_at.is_some_and(|url| is_request_for(request, &url)) {
                continue;
            }
            return match endpoint {
                Endpoint::Token => server.handle_token_request(request).await,
                Endpoint::Revocation => server.handle_revocation_request(request).await,
                Endpoint::Introspection => server.handle_introspection_request(request).await,
                Endpoint::DeviceAuthorization => {
                    server.handle_device_authorization_request(request).await
                }
                Endpoint::Jwks => server.handle_jwks_request(request).await,
                Endpoint::Userinfo => server.handle_userinfo_request(request).await,
                Endpoint::Metadata => server.handle_metadata_request(request).await,
                _ => server.handle_oidc_metadata_request(request).await,
            };
        }
        let mut response = http::Response::new(Bytes::new());
        *response.status_mut() = StatusCode::NOT_FOUND;
        response
    }
}

#[async_trait]
impl<T: OAuth2Types> HttpClient for MemoryAuthorizationServer<T>
where
    T::User: MemoryUserShape,
{
    async fn send(
        &self,
        request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        Ok(self.dispatch(&request).await)
    }
}

fn origin_of(url: &str) -> Option<String> {
    let uri = url.parse::<http::Uri>().ok()?;
    Some(format!("{}://{}", uri.scheme_str()?, uri.authority()?))
}

fn is_request_for(request: &Request, url: &str) -> bool {
    let (Ok(target), uri) = (url.parse::<http::Uri>(), request.uri()) else {
        return false;
    };
    let same = |a: Option<&str>, b: Option<&str>| match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    same(target.scheme_str(), uri.scheme_str())
        && same(
            target.authority().map(|a| a.as_str()),
            uri.authority().map(|a| a.as_str()),
        )
        && target.path() == uri.path()
}

struct SignedIn<U>(U);

#[async_trait]
impl<T: OAuth2Types> AuthenticateUser<T, MemoryServerContext<T>> for SignedIn<T::User>
where
    T::User: MemoryUserShape,
{
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &MemoryServerContext<T>,
        _authentication: &AuthorizeAuthentication<'_, T>,
    ) -> Result<Authentication<T>, ServiceError> {
        Ok(Authentication::Authenticated(Authenticated::new(
            self.0.clone(),
        )))
    }
}

/// Builds a [`MemoryAuthorizationServer`]. Start from
/// [`MemoryAuthorizationServer::builder`].
pub struct MemoryAuthorizationServerBuilder<T: OAuth2Types>
where
    T::User: MemoryUserShape,
{
    issuer: String,
    clock: Arc<dyn Clock>,
    endpoints: Endpoints,
    verification_uri: Option<String>,
    scopes_supported: Option<Vec<String>>,
    realm: Option<String>,
    grants: Vec<GrantType>,
    users: Vec<(T::User, String)>,
    clients: Vec<(T::Client, Option<String>, Option<String>)>,
    token_policy: Option<Arc<dyn TokenPolicy<T>>>,
    token_generator: Option<Arc<dyn TokenGenerator<T>>>,
    configure: Option<Configure<T>>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryAuthorizationServerBuilder<T>
where
    T::User: MemoryUserShape,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryAuthorizationServerBuilder")
            .field("issuer", &self.issuer)
            .field("endpoints", &self.endpoints)
            .field("grants", &self.grants)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> MemoryAuthorizationServerBuilder<T>
where
    T::User: MemoryUserShape,
{
    /// The issuer identifier; endpoints default to it plus their
    /// [`path`](Endpoint::path).
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = issuer.into();
        self
    }

    /// The clock every store, grant and the server read, such as a
    /// [`ManualClock`](crate::clock::ManualClock) to cross expiries.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Endpoint URLs to set instead of the issuer-relative defaults. An
    /// empty URL removes the endpoint from metadata and from dispatch.
    pub fn endpoints(mut self, endpoints: Endpoints) -> Self {
        self.endpoints = endpoints;
        self
    }

    /// The page where users enter device user codes. Defaults to the issuer
    /// plus `/device`.
    pub fn verification_uri(mut self, uri: impl Into<String>) -> Self {
        self.verification_uri = Some(uri.into());
        self
    }

    /// The scopes metadata advertises.
    pub fn scopes_supported(mut self, scopes: Vec<String>) -> Self {
        self.scopes_supported = Some(scopes);
        self
    }

    /// The realm on `WWW-Authenticate` headers.
    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = Some(realm.into());
        self
    }

    /// The grants to enable, replacing the [`DEFAULT_GRANTS`]; a repeated
    /// grant counts once. The authorization code grant always requires
    /// PKCE. Refresh tokens are issued by the code, device and password
    /// grants only while the refresh token grant is enabled.
    pub fn grants(mut self, grants: impl IntoIterator<Item = GrantType>) -> Self {
        self.grants.clear();
        for grant in grants {
            if !self.grants.contains(&grant) {
                self.grants.push(grant);
            }
        }
        self
    }

    /// Adds a user with `password`. The first user is the one
    /// [`authorize`](MemoryAuthorizationServer::authorize) signs in as.
    pub fn user(mut self, user: T::User, password: &str) -> Self {
        self.users.push((user, password.to_owned()));
        self
    }

    /// Registers a client: confidential with a `secret`, public without.
    /// `owner_user_id` names the user its client credentials tokens act for.
    pub fn client(
        mut self,
        client: T::Client,
        secret: Option<&str>,
        owner_user_id: Option<&str>,
    ) -> Self {
        self.clients.push((
            client,
            secret.map(str::to_owned),
            owner_user_id.map(str::to_owned),
        ));
        self
    }

    /// The token policy every grant uses, replacing the
    /// [`DefaultTokenPolicy`](udibo_oauth2::services::DefaultTokenPolicy) on
    /// the builder's clock.
    pub fn token_policy(mut self, policy: Arc<dyn TokenPolicy<T>>) -> Self {
        self.token_policy = Some(policy);
        self
    }

    /// The token generator every grant uses, replacing the
    /// [`OpaqueTokenGenerator`](udibo_oauth2::services::OpaqueTokenGenerator).
    pub fn token_generator(mut self, generator: Arc<dyn TokenGenerator<T>>) -> Self {
        self.token_generator = Some(generator);
        self
    }

    /// Adjusts the [`AuthorizationServerBuilder`] after this builder has set
    /// it up, for options it does not cover, such as signing keys for
    /// OpenID Connect or DPoP.
    pub fn configure(
        mut self,
        configure: impl FnOnce(
            AuthorizationServerBuilder<T, MemoryResolver<T>>,
        ) -> AuthorizationServerBuilder<T, MemoryResolver<T>>
        + Send
        + 'static,
    ) -> Self {
        self.configure = Some(Box::new(configure));
        self
    }

    /// Builds the server and seeds its users and clients.
    ///
    /// # Errors
    ///
    /// `server_error` for a grant the memory server cannot enable (token
    /// exchange or an extension grant), for a user or client the stores
    /// refuse, and for an option the [`AuthorizationServerBuilder`] refuses.
    pub fn build(self) -> Result<MemoryAuthorizationServer<T>, OAuth2Error> {
        let clock = self.clock;
        let mut context = MemoryContext::<T>::with_clock(Some(&self.issuer), clock.clone());
        context.endpoints = self.endpoints;
        context.verification_uri = Some(
            self.verification_uri
                .unwrap_or_else(|| format!("{}/device", self.issuer)),
        );
        if let Some(policy) = self.token_policy {
            context.policy = policy;
        }
        if let Some(generator) = self.token_generator {
            context.generator = generator;
        }
        let mut default_user = None;
        for (user, password) in self.users {
            context.users.add(user.clone(), &password)?;
            default_user.get_or_insert(user);
        }
        for (client, secret, owner) in self.clients {
            context
                .clients
                .add(client, secret.as_deref(), owner.as_deref())?;
        }

        let refresh = self.grants.contains(&GrantType::RefreshToken);
        let mut builder =
            AuthorizationServer::builder(StaticResolver::new(context)).clock(clock.clone());
        for grant in self.grants {
            builder = match grant {
                GrantType::AuthorizationCode => builder.authorization_code(
                    AuthorizationCodeGrant::new()
                        .with_refresh_token(refresh)
                        .with_clock(clock.clone()),
                ),
                GrantType::ClientCredentials => {
                    builder.client_credentials(ClientCredentialsGrant::new())
                }
                GrantType::RefreshToken => {
                    builder.refresh_token(RefreshTokenGrant::new().with_clock(clock.clone()))
                }
                GrantType::Password => builder.password(
                    PasswordGrant::new()
                        .with_refresh_token(refresh)
                        .with_clock(clock.clone()),
                ),
                GrantType::DeviceCode => builder.device_code(
                    DeviceAuthorizationGrant::new()
                        .with_refresh_token(refresh)
                        .with_clock(clock.clone()),
                ),
                _ => {
                    return Err(OAuth2Error::new(
                        ErrorCode::Server,
                        format!("the memory authorization server cannot enable the {grant} grant"),
                    ));
                }
            };
        }
        if let Some(scopes) = self.scopes_supported {
            builder = builder.scopes_supported(scopes);
        }
        if let Some(realm) = self.realm {
            builder = builder.realm(realm);
        }
        if let Some(configure) = self.configure {
            builder = configure(builder);
        }
        Ok(MemoryAuthorizationServer {
            server: builder.build()?,
            default_user: Mutex::new(default_user),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Debug)]
    struct App;

    #[derive(Clone, Debug)]
    struct Person;

    #[derive(Clone, Debug)]
    struct Machine;

    impl udibo_oauth2::models::User for Person {
        fn id(&self) -> std::borrow::Cow<'_, str> {
            "person".into()
        }
    }

    impl udibo_oauth2::models::Client for Machine {
        fn id(&self) -> &str {
            "machine"
        }
    }

    impl OAuth2Types for App {
        type Client = Machine;
        type User = Person;
    }

    fn assert_send<V: Send>() {}
    fn assert_send_sync<V: Send + Sync>() {}

    #[test]
    fn the_builder_is_send_and_the_server_is_send_and_sync() {
        assert_send::<MemoryAuthorizationServerBuilder<App>>();
        assert_send_sync::<MemoryAuthorizationServer<App>>();
    }
}

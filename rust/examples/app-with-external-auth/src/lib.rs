//! A backend-for-frontend and resource server that sign users in with an
//! identity provider running somewhere else: the Rust port of the
//! TypeScript `examples/hono/app-with-external-auth`.
//!
//! Its shape matches `app-with-own-auth`, with three differences:
//!
//! - The BFF's [`DirectClient`] reaches the identity provider's endpoints
//!   over real HTTP instead of calling an in-process authorization server.
//! - The resource server checks tokens by introspection (RFC 7662) at the
//!   identity provider, through [`IntrospectionTokenReader`].
//! - The sign-in, consent and device pages live at the identity provider,
//!   so this app has no `/oauth2` routes of its own.
//!
//! Routes:
//!
//! - `/`: a page that signs in and calls the API, showing how scope governs
//!   access.
//! - `/auth`: the BFF's browser-facing routes. `/auth/login` sends the
//!   browser to the identity provider; `/auth/callback` exchanges the code.
//! - `/api/me`, `/api/write`, `/api/admin`: protected endpoints. The BFF
//!   turns the session cookie into the session's access token, and the
//!   resource server introspects it.
//! - `/remote-api/*`: the other topology. The API is a separate service
//!   (the `api-service` example by default), so the BFF forwards the call
//!   with the session's access token attached and streams the answer back.

pub mod config;

use std::borrow::Cow;
use std::sync::Arc;

use axum::Json;
use axum::middleware;
use axum::response::Html;
use axum::routing::get;
use serde_json::{Value, json};
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::bff::{
    Bff, BffCookieOptions, MemoryAuthRequestStorageFactory, MemorySessionStore, ProxyOptions,
    ResolveUser,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle, UserInfoClaims,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{Client, IntrospectionResponse, User};
use udibo_oauth2::resource::{IntrospectionMapper, IntrospectionTokenReader, ResourceServer};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_axum::bff::{BffRoutes, ProxyClient, ReqwestProxyClient, tokio_spawn};
use udibo_oauth2_axum::resource::Protected;
use url::Url;

pub use crate::config::Config;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The client a token was issued to, as the identity provider names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalClient {
    /// The client id.
    pub id: String,
}

impl Client for ExternalClient {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The user a token was issued for. A real app would load its own record
/// for the user, keyed on `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalUser {
    /// The user's id, the token's `sub`.
    pub id: String,
    /// The user's login name, when the identity provider states it.
    pub username: Option<String>,
}

impl User for ExternalUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        self.username.as_deref().map(Cow::Borrowed)
    }
}

/// The example's types.
#[derive(Clone, Debug)]
pub struct External;

impl OAuth2Types for External {
    type Client = ExternalClient;
    type User = ExternalUser;
}

/// Projects introspection responses into [`ExternalClient`] and
/// [`ExternalUser`].
#[derive(Clone, Copy, Debug, Default)]
pub struct ExternalMapper;

#[async_trait]
impl IntrospectionMapper<External> for ExternalMapper {
    async fn client(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<ExternalClient, ServiceError> {
        Ok(ExternalClient {
            id: response.client_id.clone().unwrap_or_default(),
        })
    }

    async fn user(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<Option<ExternalUser>, ServiceError> {
        Ok(response.sub.clone().map(|id| ExternalUser {
            id,
            username: response.username.clone(),
        }))
    }
}

/// Where the resource server reads tokens from.
pub struct ExternalContext {
    tokens: Arc<dyn TokenReader<External>>,
}

impl ResourceContext<External> for ExternalContext {
    type TokenReader = dyn TokenReader<External>;

    fn token_reader(&self) -> &Self::TokenReader {
        &*self.tokens
    }
}

/// The resource server.
pub type Resource = ResourceServer<External, StaticResolver<ExternalContext>>;

/// Fills the BFF session's user by asking the token reader about the
/// session's access token, so the page can show who is signed in.
struct IntrospectedUser(Arc<dyn TokenReader<External>>);

#[async_trait]
impl ResolveUser for IntrospectedUser {
    async fn resolve_user(
        &self,
        tokens: &TokenBundle,
        _claims: Option<UserInfoClaims>,
    ) -> Result<Option<UserInfoClaims>, ServiceError> {
        let Some(user) = self
            .0
            .get_token(tokens.access_token.expose_secret())
            .await?
            .and_then(|token| token.user)
        else {
            return Ok(None);
        };
        let mut claims = UserInfoClaims::new();
        claims.insert("sub".to_owned(), user.id.into());
        if let Some(username) = user.username {
            claims.insert("username".to_owned(), username.into());
        }
        Ok(Some(claims))
    }
}

/// Everything the routes share.
pub struct App {
    /// The settings.
    pub config: Config,
    /// The resource server.
    pub resource: Arc<Resource>,
    /// The BFF and its axum routes.
    pub bff: BffRoutes,
    proxy_client: Arc<dyn ProxyClient>,
}

impl App {
    /// Builds the app for `config`: introspection, the code exchange and
    /// the `/remote-api` proxy all go over the network. The default
    /// identity provider runs on a loopback address, so private networks
    /// are allowed; a deployment whose provider is public can use
    /// [`ReqwestHttpClient::new`].
    ///
    /// # Errors
    ///
    /// When a part cannot be built.
    pub fn new(config: Config) -> Result<Arc<Self>, BoxError> {
        let http = ReqwestHttpClient::builder()
            .allow_private_network(true)
            .build()?;
        let introspection = Url::parse(&format!("{}/oauth2/introspect", config.idp_base_url))?;
        let tokens = Arc::new(IntrospectionTokenReader::new(
            introspection,
            config.idp_client_id.clone(),
            config.idp_client_secret.clone(),
            ExternalMapper,
            http.clone(),
        ));
        Self::with_parts(
            config,
            Arc::new(http),
            tokens,
            Arc::new(ReqwestProxyClient::new()?),
        )
    }

    /// Builds the app over the given parts: `http` for the code exchange,
    /// `tokens` for token checks, and `proxy_client` for `/remote-api`.
    /// Tests pass stubs here.
    ///
    /// # Errors
    ///
    /// When a part cannot be built.
    pub fn with_parts(
        config: Config,
        http: Arc<dyn udibo_oauth2::transport::HttpClient>,
        tokens: Arc<dyn TokenReader<External>>,
        proxy_client: Arc<dyn ProxyClient>,
    ) -> Result<Arc<Self>, BoxError> {
        let idp = &config.idp_base_url;
        let client = Arc::new(DirectClient::new(
            DirectClientOptions::new(config.idp_client_id.clone(), http)
                .with_client_secret(config.idp_client_secret.clone())
                .with_redirect_uri(format!("{}/auth/callback", config.public_url))
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_authorization(format!("{idp}/oauth2/authorize"))
                        .with_token(format!("{idp}/oauth2/token"))
                        .with_revocation(format!("{idp}/oauth2/revoke"))
                        .with_jwks(format!("{idp}/oauth2/jwks")),
                )
                .with_expected_issuer(idp.clone()),
        )?);
        let resource = Arc::new(
            ResourceServer::new(StaticResolver::new(ExternalContext {
                tokens: tokens.clone(),
            }))
            .with_realm("App with External Auth")?,
        );
        let mut cookie = BffCookieOptions::default();
        cookie.cookie.secure = Some(false);
        let bff = Bff::builder(
            client,
            Arc::new(MemorySessionStore::new()),
            Arc::new(MemoryAuthRequestStorageFactory::new()),
        )
        .spawn(tokio_spawn())
        .default_return_to("/")
        .scope("read write admin")
        .resolve_user(Arc::new(IntrospectedUser(tokens)))
        .cookie(cookie)
        .build()?;
        Ok(Arc::new(Self {
            config,
            resource,
            bff: BffRoutes::new(bff),
            proxy_client,
        }))
    }

    /// The app's routes.
    ///
    /// # Errors
    ///
    /// When a route cannot be mounted.
    pub fn router(self: &Arc<Self>) -> Result<axum::Router, BoxError> {
        let protect = |scope: Option<&str>| -> Result<_, BoxError> {
            let scope = scope.map(str::parse::<Scope>).transpose()?;
            Ok(middleware::from_fn(
                self.bff.protect(self.resource.clone(), scope),
            ))
        };
        let remote = self.bff.proxy(
            &self.config.api_service_url,
            ProxyOptions::new().strip_prefix("/remote-api"),
            self.proxy_client.clone(),
        )?;
        let router = axum::Router::new()
            .route("/", get(|| async { Html(include_str!("home.html")) }))
            .route(
                "/api/me",
                get(|Protected(token): Protected<External>| async move {
                    Json(json!({
                        "message": "Any valid token.",
                        "sub": token.user().map(|user| user.id.clone()),
                        "client": token.client().id,
                        "scope": token.scope().map(ToString::to_string),
                    }))
                })
                .layer(protect(None)?),
            )
            .route(
                "/api/write",
                get(|token: Protected<External>| described(token, "Required scope: write."))
                    .layer(protect(Some("write"))?),
            )
            .route(
                "/api/admin",
                get(|token: Protected<External>| described(token, "Required scope: admin."))
                    .layer(protect(Some("admin"))?),
            )
            .route("/remote-api/{*rest}", remote);
        Ok(self.bff.mount(router))
    }
}

async fn described(Protected(token): Protected<External>, message: &'static str) -> Json<Value> {
    Json(json!({
        "message": message,
        "sub": token.user().map(|user| user.id.clone()),
        "scope": token.scope().map(ToString::to_string),
    }))
}

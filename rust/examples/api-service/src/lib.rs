//! A standalone API whose routes are gated by access tokens an external
//! authorization server issues, the Rust port of the TypeScript
//! `examples/hono/api-service`. Tokens are checked by introspection
//! (RFC 7662) through [`IntrospectionTokenReader`], and each route shows a
//! different scope requirement:
//!
//! - `GET /api/public`: no token required.
//! - `GET /api/private`: any valid token.
//! - `GET /api/write`: the token must carry `write`.
//! - `GET /api/admin`: the token must carry `admin`.

use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

use axum::routing::get;
use axum::{Json, Router};
use serde_json::{Value, json};
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::{Client, IntrospectionResponse, User};
use udibo_oauth2::resource::{IntrospectionMapper, IntrospectionTokenReader, ResourceServer};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader, async_trait};
use udibo_oauth2::transport::ReqwestHttpClient;
use udibo_oauth2_axum::resource::{Protect, Protected};
use url::Url;

/// The client a token was issued to, as the authorization server names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExampleClient {
    /// The client id.
    pub id: String,
}

impl Client for ExampleClient {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The user a token was issued for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExampleUser {
    /// The user's id, the token's `sub`.
    pub id: String,
    /// The user's login name, when the authorization server states it.
    pub username: Option<String>,
}

impl User for ExampleUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        self.username.as_deref().map(Cow::Borrowed)
    }
}

/// The example's types.
#[derive(Clone, Debug)]
pub struct Example;

impl OAuth2Types for Example {
    type Client = ExampleClient;
    type User = ExampleUser;
    type Scope = BasicScope;
}

/// Where tokens are read from. Tests build it over a stub reader.
pub struct ApiContext {
    tokens: Arc<dyn TokenReader<Example>>,
}

impl ApiContext {
    /// A context reading tokens through `tokens`.
    pub fn new(tokens: Arc<dyn TokenReader<Example>>) -> Self {
        Self { tokens }
    }
}

impl ResourceContext<Example> for ApiContext {
    type TokenReader = dyn TokenReader<Example>;

    fn token_reader(&self) -> &Self::TokenReader {
        &*self.tokens
    }
}

/// The example's resource server.
pub type Server = ResourceServer<Example, StaticResolver<ApiContext>>;

/// Projects introspection responses into [`ExampleClient`] and
/// [`ExampleUser`]. Claim extension fields an authorization server adds,
/// such as email or roles, here.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExampleMapper;

#[async_trait]
impl IntrospectionMapper<Example> for ExampleMapper {
    async fn client(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<ExampleClient, ServiceError> {
        Ok(ExampleClient {
            id: response.client_id.clone().unwrap_or_default(),
        })
    }

    async fn user(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<Option<ExampleUser>, ServiceError> {
        Ok(response.sub.clone().map(|id| ExampleUser {
            id,
            username: response.username.clone(),
        }))
    }
}

/// The service's configuration, read from the environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `PORT`: the port to listen on; `0` picks a free one. Default `8002`.
    pub port: u16,
    /// `HOST`: the interface to bind. Default `127.0.0.1`.
    pub host: IpAddr,
    /// `AUTH_SERVER_URL`: the identity provider's origin. Default
    /// `http://localhost:8001`, the TypeScript `app-with-own-auth` example.
    pub auth_server_url: Url,
    /// `CLIENT_ID`: the client this service introspects as. Default `spa`.
    pub client_id: String,
    /// `CLIENT_SECRET`: that client's secret. Default `spa-secret`.
    pub client_secret: String,
}

impl Config {
    /// Reads the configuration through `lookup`, such as
    /// `|name| std::env::var(name).ok()`.
    ///
    /// # Errors
    ///
    /// Every invalid variable, each with why.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        let read = |name: &str, default: &str| lookup(name).unwrap_or_else(|| default.into());
        let port = read("PORT", "8002");
        let host = read("HOST", "127.0.0.1");
        let auth_server_url = read("AUTH_SERVER_URL", "http://localhost:8001");
        let client_id = read("CLIENT_ID", "spa");
        let client_secret = read("CLIENT_SECRET", "spa-secret");
        let port = port
            .parse()
            .map_err(|_| problems.push(format!("PORT must be a port number, not {port:?}")))
            .unwrap_or_default();
        let host = host
            .parse()
            .map_err(|_| problems.push(format!("HOST must be an IP address, not {host:?}")))
            .unwrap_or(IpAddr::from([127, 0, 0, 1]));
        let auth_server_url = match Url::parse(&auth_server_url) {
            Ok(url) if matches!(url.scheme(), "http" | "https") => Some(url),
            _ => {
                problems.push(format!(
                    "AUTH_SERVER_URL must be an http or https URL, not {auth_server_url:?}"
                ));
                None
            }
        };
        if client_id.is_empty() {
            problems.push("CLIENT_ID must not be empty".to_owned());
        }
        match auth_server_url {
            Some(auth_server_url) if problems.is_empty() => Ok(Self {
                port,
                host,
                auth_server_url,
                client_id,
                client_secret,
            }),
            _ => Err(problems),
        }
    }

    /// The authorization server's introspection endpoint.
    pub fn introspection_endpoint(&self) -> Url {
        let mut endpoint = self.auth_server_url.clone();
        endpoint.set_path("/oauth2/introspect");
        endpoint
    }
}

/// The resource server checking tokens by introspection at the configured
/// authorization server. The local identity provider runs on a loopback
/// address, so private networks are allowed; a deployment whose
/// authorization server is public can use [`ReqwestHttpClient::new`].
///
/// # Errors
///
/// When the HTTP client cannot start.
pub fn introspecting_server(config: &Config) -> Result<Server, Box<dyn std::error::Error>> {
    let http = ReqwestHttpClient::builder()
        .allow_private_network(true)
        .build()?;
    let reader = IntrospectionTokenReader::new(
        config.introspection_endpoint(),
        config.client_id.clone(),
        config.client_secret.clone(),
        ExampleMapper,
        http,
    );
    Ok(server(Arc::new(reader))?)
}

/// The resource server over `tokens`. Challenges name the realm
/// `Example API`.
///
/// # Errors
///
/// None in practice: the realm is printable ASCII.
pub fn server(tokens: Arc<dyn TokenReader<Example>>) -> Result<Server, OAuth2Error> {
    ResourceServer::new(StaticResolver::new(ApiContext::new(tokens))).with_realm("Example API")
}

/// The API routes, mounted at `/api`.
///
/// # Errors
///
/// None in practice: the route scopes parse.
pub fn app(server: Arc<Server>) -> Result<Router, OAuth2Error> {
    let protected = |scope: Option<&str>| -> Result<_, OAuth2Error> {
        let protect = Protect::new(server.clone());
        Ok(match scope {
            Some(scope) => protect.with_scope(scope.parse::<BasicScope>()?),
            None => protect,
        })
    };
    let api = Router::new()
        .route("/public", get(public))
        .route(
            "/private",
            get(|token| described(token, "Protected endpoint: any valid token."))
                .layer(protected(None)?),
        )
        .route(
            "/write",
            get(|token| described(token, "Write endpoint: required scope: write."))
                .layer(protected(Some("write"))?),
        )
        .route(
            "/admin",
            get(|token| described(token, "Admin endpoint: required scope: admin."))
                .layer(protected(Some("admin"))?),
        );
    Ok(Router::new().nest("/api", api))
}

async fn public() -> Json<Value> {
    Json(json!({ "message": "Public endpoint: no token required." }))
}

async fn described(Protected(token): Protected<Example>, message: &'static str) -> Json<Value> {
    Json(json!({
        "message": message,
        "client": token.client().id,
        "user": token.user().map(|user| user.id.clone()),
        "scope": token.scope().map(ToString::to_string),
    }))
}

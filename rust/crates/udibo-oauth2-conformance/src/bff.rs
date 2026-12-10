//! The BFF harness: [`Bff`] over a [`DirectClient`] and the axum
//! [`BffRoutes`], behind the BFF control API `conformance/HARNESS.md`
//! defines.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use tower::ServiceExt as _;
use udibo_oauth2::bff::{
    AuthRequestStorageFactory, BackchannelLogout, Bff, BffCookieOptions, CsrfOptions,
    EncryptedCookieAuthRequestStorage, EncryptedCookieSessionStore,
    MemoryAuthRequestStorageFactory, MemorySessionStore, ProxyOptions, ResolveUser, SameSite,
    SessionStore,
};
use udibo_oauth2::client::{
    DirectClient, DirectClientOptions, MemoryAuthRequestStorage, TokenBundle, UserInfoClaims,
};
use udibo_oauth2::dpop::MemoryDpopReplayStore;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits, ReqwestHttpClient};
use udibo_oauth2_axum::bff::{BffRoutes, ReqwestProxyClient, tokio_spawn};

use crate::clock::HarnessClock;

const MAX_CONTROL_BODY_BYTES: usize = 1 << 20;
const COOKIE_SECRET: &[u8] = b"conformance-bff-cookie-secret-0123456789abcdef";

/// The body of `POST /__conformance/bff/configure`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    issuer: String,
    client_id: String,
    client_secret: Option<String>,
    scope: Option<String>,
    origin: Option<String>,
    api_prefix: Option<String>,
    api_upstream: Option<String>,
    default_return_to: Option<String>,
    refresh_skew_seconds: Option<u64>,
    cookie: Option<CookieConfiguration>,
    csrf: Option<CsrfConfiguration>,
    session_store: Option<String>,
    rp_initiated_logout: Option<bool>,
    backchannel_logout: Option<BackchannelConfiguration>,
    resolve_user: Option<ResolveUserConfiguration>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveUserConfiguration {
    sub: String,
}

/// Answers `{ "sub": <configured> }` for every sign-in, as an application
/// that keys sessions by its own user id does.
struct FixedUser(String);

#[async_trait]
impl ResolveUser for FixedUser {
    async fn resolve_user(
        &self,
        _tokens: &TokenBundle,
        _id_token_claims: Option<UserInfoClaims>,
    ) -> Result<Option<UserInfoClaims>, ServiceError> {
        let mut user = UserInfoClaims::new();
        user.insert("sub".to_owned(), Value::String(self.0.clone()));
        Ok(Some(user))
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackchannelConfiguration {
    max_body_bytes: Option<usize>,
    replay: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CookieConfiguration {
    same_site: Option<String>,
    secure: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CsrfConfiguration {
    enabled: Option<bool>,
}

/// Lets the BFF reach the configured issuer and upstream origins on
/// loopback, and holds every other request to the client's default
/// private-network refusal.
struct AllowListed {
    origins: Vec<String>,
    open: ReqwestHttpClient,
    guarded: ReqwestHttpClient,
}

#[async_trait]
impl HttpClient for AllowListed {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let allowed = origin_of(&request.uri().to_string())
            .is_some_and(|origin| self.origins.contains(&origin));
        if allowed {
            self.open.send(request, limits).await
        } else {
            self.guarded.send(request, limits).await
        }
    }
}

fn origin_of(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    Some(parsed.origin().ascii_serialization())
}

struct Harness {
    origin: String,
    clock: Mutex<HarnessClock>,
    app: Mutex<Option<Router>>,
}

impl Harness {
    fn clock(&self) -> HarnessClock {
        self.clock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn app(&self) -> Option<Router> {
        self.app
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_app(&self, app: Option<Router>) {
        *self.app.lock().unwrap_or_else(PoisonError::into_inner) = app;
    }
}

/// The BFF harness served at `origin`. Its clock starts at
/// [`DEFAULT_CLOCK_SECONDS`](crate::clock::DEFAULT_CLOCK_SECONDS) and it
/// answers `503 not_seeded` until the first `configure`.
pub fn router(origin: String) -> Router {
    let harness = Arc::new(Harness {
        origin,
        clock: Mutex::new(HarnessClock::default()),
        app: Mutex::new(None),
    });
    Router::new().fallback(dispatch).with_state(harness)
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(http::header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn invalid(description: &str) -> Response {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "invalid_request", "error_description": description }),
    )
}

async fn dispatch(State(harness): State<Arc<Harness>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    if path == "/__conformance/info" {
        return json_response(
            StatusCode::OK,
            &json!({ "language": "rust", "role": "bff" }),
        );
    }
    if !path.starts_with("/__conformance/") {
        let Some(app) = harness.app() else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({ "error": "not_seeded" }),
            );
        };
        return match app.oneshot(request).await {
            Ok(response) => response,
            Err(infallible) => match infallible {},
        };
    }
    if request.method() != Method::POST {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": "invalid_request", "error_description": "control requests are POST" }),
        );
    }
    let body = match to_bytes(request.into_body(), MAX_CONTROL_BODY_BYTES).await {
        Ok(bytes) if bytes.is_empty() => Value::Null,
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    };
    match path.as_str() {
        "/__conformance/clock" => {
            let clock = harness.clock();
            match clock.apply(&body) {
                Ok(()) => json_response(StatusCode::OK, &json!({ "now": clock.seconds() })),
                Err(problem) => invalid(problem),
            }
        }
        "/__conformance/bff/reset" => {
            *harness.clock.lock().unwrap_or_else(PoisonError::into_inner) = HarnessClock::default();
            harness.set_app(None);
            StatusCode::NO_CONTENT.into_response()
        }
        "/__conformance/bff/configure" => {
            let configuration: Configuration = match serde_json::from_value(body) {
                Ok(configuration) => configuration,
                Err(error) => return invalid(&format!("configure: {error}")),
            };
            match build(configuration, &harness.origin, harness.clock()) {
                Ok(app) => {
                    harness.set_app(Some(app));
                    StatusCode::NO_CONTENT.into_response()
                }
                Err(problem) => invalid(&problem),
            }
        }
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

fn build(
    configuration: Configuration,
    listening: &str,
    clock: HarnessClock,
) -> Result<Router, String> {
    let origin = match &configuration.origin {
        Some(origin) => origin_of(origin).ok_or_else(|| format!("origin {origin} is not a URL"))?,
        None => listening.to_owned(),
    };
    let mut origins = vec![
        origin_of(&configuration.issuer)
            .ok_or_else(|| format!("issuer {} is not a URL", configuration.issuer))?,
    ];
    if let Some(upstream) = &configuration.api_upstream {
        origins.push(
            origin_of(upstream).ok_or_else(|| format!("api_upstream {upstream} is not a URL"))?,
        );
    }
    let http: Arc<dyn HttpClient> = Arc::new(AllowListed {
        origins,
        open: ReqwestHttpClient::builder()
            .allow_private_network(true)
            .build()
            .map_err(|error| format!("could not start the HTTP client: {error}"))?,
        guarded: ReqwestHttpClient::builder()
            .build()
            .map_err(|error| format!("could not start the HTTP client: {error}"))?,
    });
    let mut options = DirectClientOptions::new(configuration.client_id, Arc::clone(&http))
        .with_issuer(configuration.issuer)
        .with_redirect_uri(format!("{origin}/auth/callback"))
        .with_allow_insecure_endpoints(true)
        .with_clock(Arc::new(clock.clone()));
    if let Some(secret) = configuration
        .client_secret
        .filter(|secret| !secret.is_empty())
    {
        options = options.with_client_secret(secret);
    }
    let client = Arc::new(DirectClient::new(options).map_err(|error| error.to_string())?);

    let mut cookie = BffCookieOptions::default();
    if let Some(cookie_configuration) = configuration.cookie {
        if let Some(secure) = cookie_configuration.secure {
            cookie.cookie.secure = Some(secure);
        }
        if let Some(same_site) = cookie_configuration.same_site {
            cookie.cookie.same_site = Some(match same_site.as_str() {
                "Strict" => SameSite::Strict,
                "Lax" => SameSite::Lax,
                "None" => SameSite::None,
                other => {
                    return Err(format!(
                        "cookie.same_site {other} is not Strict, Lax or None"
                    ));
                }
            });
        }
    }
    let (sessions, auth_requests): (Arc<dyn SessionStore>, Arc<dyn AuthRequestStorageFactory>) =
        match configuration.session_store.as_deref().unwrap_or("memory") {
            "memory" => (
                Arc::new(MemorySessionStore::new().with_clock(Arc::new(clock.clone()))),
                Arc::new(MemoryAuthRequestStorageFactory::with_storage(
                    MemoryAuthRequestStorage::new().with_clock(clock.clone()),
                )),
            ),
            "cookie" => (
                Arc::new(
                    EncryptedCookieSessionStore::builder(COOKIE_SECRET)
                        .key_context(origin.clone())
                        .clock(Arc::new(clock.clone()))
                        .build()
                        .map_err(|error| error.to_string())?,
                ),
                Arc::new(
                    EncryptedCookieAuthRequestStorage::builder(COOKIE_SECRET)
                        .key_context(origin.clone())
                        .clock(Arc::new(clock.clone()))
                        .build()
                        .map_err(|error| error.to_string())?,
                ),
            ),
            other => return Err(format!("session_store {other} is not memory or cookie")),
        };
    let mut builder = Bff::builder(Arc::clone(&client), sessions, auth_requests)
        .spawn(tokio_spawn())
        .clock(Arc::new(clock.clone()))
        .cookie(cookie);
    if let Some(resolve) = configuration.resolve_user {
        if resolve.sub.is_empty() {
            return Err("resolve_user.sub must not be empty".to_owned());
        }
        builder = builder.resolve_user(Arc::new(FixedUser(resolve.sub)));
    }
    if let Some(backchannel) = configuration.backchannel_logout {
        let mut logout = BackchannelLogout::default();
        if let Some(max_body_bytes) = backchannel.max_body_bytes {
            logout.max_body_bytes = max_body_bytes;
        }
        if backchannel.replay == Some(true) {
            logout.replay_store = Some(Arc::new(
                MemoryDpopReplayStore::new().with_clock(clock.clone()),
            ));
        }
        builder = builder.backchannel_logout(logout);
    }
    if let Some(enabled) = configuration.csrf.and_then(|csrf| csrf.enabled) {
        builder = builder.csrf(if enabled {
            CsrfOptions::default()
        } else {
            CsrfOptions::disabled()
        });
    }
    if let Some(enabled) = configuration.rp_initiated_logout {
        builder = builder.rp_initiated_logout(enabled);
    }
    if let Some(scope) = configuration.scope {
        builder = builder.scope(scope);
    }
    if let Some(return_to) = configuration.default_return_to {
        builder = builder.default_return_to(return_to);
    }
    if let Some(skew) = configuration.refresh_skew_seconds {
        builder = builder.refresh_skew(Duration::from_secs(skew));
    }
    let routes = BffRoutes::new(builder.build().map_err(|error| error.to_string())?);
    let mut app = routes.mount(Router::new());
    if let Some(upstream) = configuration.api_upstream {
        let prefix = configuration
            .api_prefix
            .unwrap_or_else(|| "/api".to_owned())
            .trim_end_matches('/')
            .to_owned();
        let proxy_client = ReqwestProxyClient::new()
            .map_err(|error| format!("could not start the proxy client: {error}"))?;
        let proxy = routes
            .proxy(
                &upstream,
                ProxyOptions::new().strip_prefix(prefix.clone()),
                Arc::new(proxy_client),
            )
            .map_err(|error| error.to_string())?;
        app = app.route(&format!("{prefix}/{{*rest}}"), proxy);
    }
    Ok(app)
}

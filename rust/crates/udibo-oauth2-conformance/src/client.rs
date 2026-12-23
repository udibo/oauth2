//! The client harness: [`DirectClient`] over [`ReqwestHttpClient`] behind
//! the client control API `conformance/HARNESS.md` defines.

use std::error::Error as StdError;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use udibo_oauth2::client::dpop::DpopKey;
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, LoginOptions,
    MemoryAuthRequestStorage, MemoryRefreshTokenStorage, MemoryTokenStorage,
    PollDeviceTokenOptions, RefreshTokenStorage as _, TokenEndpointAuthMethod, TokenStorage as _,
    VerifyIssuerOptions,
};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::TokenType;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits, ReqwestHttpClient};

use crate::clock::HarnessClock;

const MAX_CONTROL_BODY_BYTES: usize = 1 << 20;

fn request_limits() -> HttpLimits {
    HttpLimits::new(Duration::from_secs(30), 1 << 20)
}

/// The body of `POST /__conformance/client/configure`.
#[derive(Debug, Deserialize)]
struct Configuration {
    issuer: String,
    client_id: String,
    client_secret: Option<String>,
    token_endpoint_auth_method: Option<String>,
    redirect_uri: Option<String>,
    #[serde(default)]
    dpop: bool,
    timeout_ms: Option<u64>,
    allow_private_network: Option<bool>,
    endpoints: Option<FixedEndpoints>,
}

/// `endpoints` in `configure`: fixed endpoints in place of discovery.
#[derive(Debug, Deserialize)]
struct FixedEndpoints {
    authorization: String,
    token: String,
    jwks: String,
    device_authorization: Option<String>,
}

struct Session {
    client: DirectClient,
    tokens: Arc<MemoryTokenStorage>,
    refresh_tokens: Arc<MemoryRefreshTokenStorage>,
}

struct Harness {
    clock: Mutex<HarnessClock>,
    session: Mutex<Option<Arc<Session>>>,
}

impl Harness {
    fn clock(&self) -> HarnessClock {
        self.clock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn session(&self) -> Option<Arc<Session>> {
        self.session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_session(&self, session: Option<Session>) {
        *self.session.lock().unwrap_or_else(PoisonError::into_inner) = session.map(Arc::new);
    }

    fn reset(&self) {
        *self.clock.lock().unwrap_or_else(PoisonError::into_inner) = HarnessClock::default();
        self.set_session(None);
    }
}

/// Sends through reqwest, holding every request to the configured timeout
/// when it is shorter than the client's own.
struct Transport {
    inner: ReqwestHttpClient,
    timeout: Option<Duration>,
}

#[async_trait]
impl HttpClient for Transport {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        mut limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        if let Some(timeout) = self.timeout {
            limits.timeout = limits.timeout.min(timeout);
        }
        self.inner.send(request, limits).await
    }
}

/// A command the harness refuses or a client error, answered as `400`.
enum Failure {
    Local(String),
    Client(OAuth2Error),
}

impl From<OAuth2Error> for Failure {
    fn from(error: OAuth2Error) -> Self {
        Self::Client(error)
    }
}

impl From<ServiceError> for Failure {
    fn from(error: ServiceError) -> Self {
        Self::Client(error.into())
    }
}

/// The client harness. Its clock starts at
/// [`DEFAULT_CLOCK_SECONDS`](crate::clock::DEFAULT_CLOCK_SECONDS) and it
/// holds no client until the first `configure`.
pub fn router(_origin: String) -> Router {
    let harness = Arc::new(Harness {
        clock: Mutex::new(HarnessClock::default()),
        session: Mutex::new(None),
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

fn failure_response(failure: &Failure) -> Response {
    let (code, description) = match failure {
        Failure::Local(message) => ("client_error".to_owned(), message.clone()),
        Failure::Client(error) => (error_code(error), error.to_string()),
    };
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({ "error": code, "error_description": description }),
    )
}

/// The client's OAuth 2.0 error code, or `client_error` for a request the
/// transport refused or gave up on, which never reached a server.
fn error_code(error: &OAuth2Error) -> String {
    let mut source: Option<&(dyn StdError + 'static)> = error.source();
    while let Some(cause) = source {
        if let Some(HttpError::Refused { .. } | HttpError::Timeout) = cause.downcast_ref() {
            return "client_error".to_owned();
        }
        source = cause.source();
    }
    error.code().as_str().to_owned()
}

async fn dispatch(State(harness): State<Arc<Harness>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    if path == "/__conformance/info" {
        return json_response(
            StatusCode::OK,
            &json!({ "language": "rust", "role": "client" }),
        );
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
    if path == "/__conformance/clock" {
        let clock = harness.clock();
        return match clock.apply(&body) {
            Ok(()) => json_response(StatusCode::OK, &json!({ "now": clock.seconds() })),
            Err(problem) => json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": "invalid_request", "error_description": problem }),
            ),
        };
    }
    let Some(command) = path.strip_prefix("/__conformance/client/") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match run(&harness, command, &body).await {
        Ok(result) => json_response(StatusCode::OK, &result),
        Err(failure) => failure_response(&failure),
    }
}

async fn run(harness: &Harness, command: &str, body: &Value) -> Result<Value, Failure> {
    match command {
        "reset" => {
            harness.reset();
            return Ok(json!({}));
        }
        "configure" => {
            let configuration: Configuration = serde_json::from_value(body.clone())
                .map_err(|error| Failure::Local(format!("configure: {error}")))?;
            let session = configure(configuration, harness.clock())?;
            harness.set_session(Some(session));
            return Ok(json!({}));
        }
        _ => {}
    }
    let session = harness
        .session()
        .ok_or_else(|| Failure::Local("configure first".to_owned()))?;
    match command {
        "authorize" => authorize(&session, body).await,
        "callback" => {
            let url = body
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| Failure::Local("callback needs a url".to_owned()))?;
            let query = url::Url::parse(url)
                .map_err(|error| Failure::Local(format!("callback url: {error}")))?
                .query()
                .unwrap_or_default()
                .to_owned();
            session
                .client
                .handle_authorization_callback(&query, &VerifyIssuerOptions::new())
                .await?;
            token_response(&session).await
        }
        "refresh" => {
            session.client.refresh().await?;
            token_response(&session).await
        }
        "device_authorize" => {
            let scope = body.get("scope").and_then(Value::as_str);
            let grant = session.client.start_device_authorization(scope).await?;
            let mut result = Map::new();
            result.insert(
                "device_code".into(),
                grant.device_code.expose_secret().into(),
            );
            result.insert("user_code".into(), grant.user_code.expose_secret().into());
            result.insert("verification_uri".into(), grant.verification_uri.into());
            result.insert("expires_in".into(), grant.expires_in.into());
            if let Some(complete) = grant.verification_uri_complete {
                result.insert("verification_uri_complete".into(), complete.into());
            }
            if let Some(interval) = grant.interval {
                result.insert("interval".into(), interval.into());
            }
            Ok(Value::Object(result))
        }
        "device_poll" => {
            let code = body
                .get("device_code")
                .and_then(Value::as_str)
                .ok_or_else(|| Failure::Local("device_poll needs a device_code".to_owned()))?;
            let mut options = PollDeviceTokenOptions::new(tokio::time::sleep);
            if let Some(interval) = body.get("interval").and_then(Value::as_u64) {
                options = options.with_interval(interval);
            }
            session.client.poll_device_token(code, &options).await?;
            token_response(&session).await
        }
        "revoke" => revoke(&session, body).await,
        "request" => resource_request(&session, body).await,
        other => Err(Failure::Local(format!("no client command {other}"))),
    }
}

fn configure(configuration: Configuration, clock: HarnessClock) -> Result<Session, Failure> {
    match configuration.token_endpoint_auth_method.as_deref() {
        None | Some("client_secret_basic" | "client_secret_post" | "none") => {}
        Some(method) => {
            return Err(Failure::Local(format!(
                "token_endpoint_auth_method {method} is not supported by DirectClient"
            )));
        }
    }
    let http = ReqwestHttpClient::builder()
        .allow_private_network(configuration.allow_private_network.unwrap_or(true))
        .build()
        .map_err(|error| Failure::Local(format!("could not start the HTTP client: {error}")))?;
    let transport = Transport {
        inner: http,
        timeout: configuration.timeout_ms.map(Duration::from_millis),
    };
    let tokens = Arc::new(MemoryTokenStorage::new());
    let refresh_tokens = Arc::new(MemoryRefreshTokenStorage::new());
    let mut options = DirectClientOptions::new(configuration.client_id, Arc::new(transport));
    options = match configuration.endpoints {
        Some(fixed) => {
            let mut endpoints = AuthorizationServerEndpoints::new()
                .with_authorization(fixed.authorization)
                .with_token(fixed.token)
                .with_jwks(fixed.jwks);
            if let Some(device) = fixed.device_authorization {
                endpoints = endpoints.with_device_authorization(device);
            }
            options
                .with_endpoints(endpoints)
                .with_expected_issuer(configuration.issuer)
        }
        None => options.with_issuer(configuration.issuer),
    };
    options = options
        .with_allow_insecure_endpoints(true)
        .with_clock(Arc::new(clock.clone()))
        .with_token_storage(tokens.clone())
        .with_refresh_token_storage(refresh_tokens.clone())
        .with_auth_request_storage(Arc::new(MemoryAuthRequestStorage::new().with_clock(clock)));
    if let Some(secret) = configuration
        .client_secret
        .filter(|secret| !secret.is_empty())
    {
        options = options.with_client_secret(secret);
        if configuration.token_endpoint_auth_method.as_deref() == Some("client_secret_post") {
            options =
                options.with_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretPost);
        }
    }
    if let Some(redirect_uri) = configuration.redirect_uri {
        options = options.with_redirect_uri(redirect_uri);
    }
    if configuration.dpop {
        options = options.with_dpop(Some(DpopKey::generate()?));
    }
    Ok(Session {
        client: DirectClient::new(options)?,
        tokens,
        refresh_tokens,
    })
}

async fn authorize(session: &Session, body: &Value) -> Result<Value, Failure> {
    let mut options = LoginOptions::new();
    if let Some(scope) = body.get("scope").and_then(Value::as_str) {
        options = options.with_scope(scope);
    }
    if let Some(Value::Object(extra)) = body.get("extra") {
        for (name, value) in extra {
            let value = match value {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            options = options.with_extra_param(name.clone(), value);
        }
    }
    let redirect = session.client.login(options).await?;
    Ok(json!({ "url": redirect.url }))
}

async fn token_response(session: &Session) -> Result<Value, Failure> {
    let mut result = Map::new();
    if let Some(bundle) = session.tokens.get().await? {
        result.insert(
            "access_token".into(),
            bundle.access_token.expose_secret().into(),
        );
        let token_type = match bundle.token_type {
            TokenType::DPoP => "DPoP",
            _ => "Bearer",
        };
        result.insert("token_type".into(), token_type.into());
        if let Some(scope) = bundle.scope {
            result.insert("scope".into(), scope.into());
        }
        if let Some(id_token) = bundle.id_token {
            result.insert("id_token".into(), id_token.expose_secret().into());
        }
        if let Some(expires_at) = bundle.access_token_expires_at {
            let seconds = expires_at
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            result.insert("expires_at".into(), seconds.into());
        }
    }
    if let Some(refresh_token) = session.refresh_tokens.get().await? {
        result.insert("refresh_token".into(), refresh_token.expose_secret().into());
    }
    Ok(Value::Object(result))
}

async fn revoke(session: &Session, body: &Value) -> Result<Value, Failure> {
    let refresh = body.get("token_type_hint").and_then(Value::as_str) == Some("refresh_token");
    let (hint, token) = if refresh {
        let token = session.refresh_tokens.get().await?;
        (
            "refresh_token",
            token.map(|token| token.expose_secret().to_owned()),
        )
    } else {
        let bundle = session.tokens.get().await?;
        (
            "access_token",
            bundle.map(|bundle| bundle.access_token.expose_secret().to_owned()),
        )
    };
    let token = token.ok_or_else(|| Failure::Local(format!("no {hint} held")))?;
    session.client.revoke(&token, Some(hint)).await?;
    Ok(json!({}))
}

async fn resource_request(session: &Session, body: &Value) -> Result<Value, Failure> {
    let method = body.get("method").and_then(Value::as_str).unwrap_or("GET");
    let url = body
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::Local("request needs a url".to_owned()))?;
    let mut request = http::Request::builder().method(method).uri(url);
    let payload = match body.get("body") {
        None => Bytes::new(),
        Some(payload) => {
            request = request.header(http::header::CONTENT_TYPE, "application/json");
            Bytes::from(payload.to_string())
        }
    };
    let request = request
        .body(payload)
        .map_err(|error| Failure::Local(format!("request: {error}")))?;
    let response = session.client.fetch(request, request_limits()).await?;
    let text = String::from_utf8_lossy(response.body()).into_owned();
    let parsed = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or(Value::String(text))
    };
    Ok(json!({
        "status": response.status().as_u16(),
        "headers": header_object(response.headers()),
        "body": parsed,
    }))
}

/// The headers as `fetch`'s `Headers` lists them: lowercase names, a
/// repeated field joined with `, `.
fn header_object(headers: &HeaderMap) -> Value {
    let mut object = Map::new();
    for name in headers.keys() {
        let joined = headers
            .get_all(name)
            .iter()
            .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        object.insert(name.as_str().to_owned(), joined.into());
    }
    Value::Object(object)
}

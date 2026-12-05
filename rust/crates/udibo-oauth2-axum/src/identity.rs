//! axum routes for the password flows of an [`IdentityService`].
//!
//! [`IdentityRoutes`] mounts five `POST` routes by calling the service:
//! `/signup`, `/signin`, `/password/reset-request`, `/password/reset` and
//! `/email/verify`. The service methods stay the real API; use them from
//! your own handlers for anything these routes do not fit.
//!
//! Only the password flows are mounted. MFA, passwordless sign-in and
//! external providers carry policy only the application can choose (where a
//! pending challenge lives, whether a rate limit is shown, how an external
//! account is linked), so call their service methods from your own routes.
//!
//! Sessions stay in your application: the sign-up and sign-in routes hand the
//! user to your [`on_authenticated`](IdentityRoutes::on_authenticated) hook,
//! which starts the session and answers. Without the hook those two routes
//! are not mounted. `/email/verify` reads the signed-in user through
//! [`session_user_id`](IdentityRoutes::session_user_id) and is mounted only
//! with it.
//!
//! Bodies are JSON or `application/x-www-form-urlencoded`; answers are
//! `{"ok":true}` or `{"error": code}`. A form post is what a cross-site page
//! can forge, so the routes refuse requests a browser reports as cross-site
//! (see [`IdentityRoutes::allowed_origins`]).
//!
//! ```
//! use std::sync::Arc;
//!
//! use axum::response::{IntoResponse, Response};
//! use udibo_oauth2_axum::identity::IdentityRoutes;
//! use udibo_oauth2_identity::service::{IdentityService, IdentityUserStore};
//!
//! fn app<S>(service: Arc<IdentityService<S>>) -> axum::Router
//! where
//!     S: IdentityUserStore + 'static,
//!     S::Profile: serde::de::DeserializeOwned,
//! {
//!     let routes = IdentityRoutes::new(service)
//!         .on_authenticated(|_parts, _user, _action| async move {
//!             // Start your session here.
//!             Ok("signed in".into_response())
//!         })
//!         .session_user_id(|parts| async move {
//!             Ok(parts
//!                 .headers
//!                 .get("x-user")
//!                 .and_then(|value| value.to_str().ok())
//!                 .map(str::to_owned))
//!         })
//!         .router()
//!         .expect("valid paths");
//!     axum::Router::new().nest("/auth", routes)
//! }
//! ```
//!
//! [`IdentityService`] holds failed sign-ins to a floor with a
//! `Sleep`; under Tokio pass
//! [`tokio_sleep`].

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::routing::post;
use http::request::Parts;
use http::{HeaderValue, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use udibo_oauth2_identity::error::{IdentityError, IdentityErrorCode};
use udibo_oauth2_identity::service::{
    IdentityService, IdentityUserStore, Sleep, VerifyEmailResult,
};
use url::Url;

use crate::body::{declares_more_than, read_capped, restore_target};

/// The body limit used unless [`IdentityRoutes::max_body_bytes`] sets
/// another: 64 KiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 64 * 1024;

/// A [`Sleep`] over [`tokio::time::sleep`], for
/// [`IdentityService::builder`].
pub fn tokio_sleep() -> Sleep {
    Arc::new(|duration| Box::pin(tokio::time::sleep(duration)))
}

/// Which route authenticated the user handed to
/// [`IdentityRoutes::on_authenticated`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticatedAction {
    /// A new account from the sign-up route.
    SignUp,
    /// A password sign-in.
    SignIn,
}

impl AuthenticatedAction {
    /// `signUp` or `signIn`, as TypeScript names the action.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SignUp => "signUp",
            Self::SignIn => "signIn",
        }
    }
}

/// The paths [`IdentityRoutes`] mounts, relative to where its router is
/// nested.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdentityPaths {
    /// Sign-up. Default `/signup`.
    pub sign_up: String,
    /// Sign-in. Default `/signin`.
    pub sign_in: String,
    /// The enumeration-safe password-reset request. Default
    /// `/password/reset-request`.
    pub request_password_reset: String,
    /// Redeeming a password-reset token. Default `/password/reset`.
    pub reset_password: String,
    /// Redeeming an email-verification token. Default `/email/verify`.
    pub verify_email: String,
}

impl Default for IdentityPaths {
    fn default() -> Self {
        Self {
            sign_up: "/signup".to_owned(),
            sign_in: "/signin".to_owned(),
            request_password_reset: "/password/reset-request".to_owned(),
            reset_password: "/password/reset".to_owned(),
            verify_email: "/email/verify".to_owned(),
        }
    }
}

/// Why [`IdentityRoutes::router`] refused its paths.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityRoutesError {
    /// A mounted path is empty, does not start with `/`, or holds a
    /// character axum reads as a parameter (`{`, `}`, `*` or `:`).
    InvalidPath(String),
    /// Two mounted routes share a path.
    DuplicatePath(String),
}

impl fmt::Display for IdentityRoutesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(
                f,
                "identity route path {path:?} must start with '/' and hold no '{{', '}}', '*' or ':'"
            ),
            Self::DuplicatePath(path) => {
                write!(f, "two identity routes share the path {path:?}")
            }
        }
    }
}

impl std::error::Error for IdentityRoutesError {}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type OnAuthenticated<U> = Arc<
    dyn Fn(
            Parts,
            U,
            AuthenticatedAction,
        ) -> BoxFuture<Result<axum::response::Response, IdentityError>>
        + Send
        + Sync,
>;
type ParseProfile<P> = fn(Map<String, Value>) -> Result<P, serde_json::Error>;
type SessionUserId =
    Arc<dyn Fn(Parts) -> BoxFuture<Result<Option<String>, IdentityError>> + Send + Sync>;
type OnError = Arc<dyn Fn(&IdentityError) + Send + Sync>;

struct SignUpIn<S: IdentityUserStore> {
    on_authenticated: OnAuthenticated<S::User>,
    parse_profile: ParseProfile<S::Profile>,
}

impl<S: IdentityUserStore> Clone for SignUpIn<S> {
    fn clone(&self) -> Self {
        Self {
            on_authenticated: Arc::clone(&self.on_authenticated),
            parse_profile: self.parse_profile,
        }
    }
}

/// The password-flow routes over an [`IdentityService`]. Build it, set the
/// hooks, then take its [`router`](Self::router) and nest it where you
/// like.
///
/// Every mounted route reads at most
/// [`max_body_bytes`](Self::max_body_bytes) of its body and answers a larger
/// one with 413 `{"error":"invalid_request"}`, and sits behind the
/// cross-site guard unless [`without_csrf`](Self::without_csrf) is called.
/// A JSON body keeps each field's type except `password`, `identifier`,
/// `email` and `token`, which are turned into strings as JavaScript's
/// `String()` does; a form body is all strings.
///
/// An [`IdentityError`] answers `{"error": code}` with its
/// [status](IdentityError::status) and, when it carries one, a
/// `Retry-After` in whole seconds rounded up. A failure with no code
/// ([`IdentityErrorCode::Unexpected`]) goes to
/// [`on_error`](Self::on_error) (or `tracing::error!`) and answers 500
/// `{"error":"server_error"}`, never its message.
pub struct IdentityRoutes<S: IdentityUserStore> {
    service: Arc<IdentityService<S>>,
    paths: IdentityPaths,
    csrf: Option<HashSet<String>>,
    max_body_bytes: usize,
    https: bool,
    sign_up_in: Option<SignUpIn<S>>,
    session_user_id: Option<SessionUserId>,
    on_error: Option<OnError>,
}

impl<S: IdentityUserStore> Clone for IdentityRoutes<S> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
            paths: self.paths.clone(),
            csrf: self.csrf.clone(),
            max_body_bytes: self.max_body_bytes,
            https: self.https,
            sign_up_in: self.sign_up_in.clone(),
            session_user_id: self.session_user_id.clone(),
            on_error: self.on_error.clone(),
        }
    }
}

impl<S: IdentityUserStore> fmt::Debug for IdentityRoutes<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityRoutes")
            .field("paths", &self.paths)
            .field("csrf", &self.csrf)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("https", &self.https)
            .field("on_authenticated", &self.sign_up_in.is_some())
            .field("session_user_id", &self.session_user_id.is_some())
            .field("on_error", &self.on_error.is_some())
            .finish_non_exhaustive()
    }
}

impl<S: IdentityUserStore + 'static> IdentityRoutes<S> {
    /// Routes over `service`, with the default paths, the cross-site guard
    /// on and a 64 KiB body limit. Only the two password-reset routes are
    /// mounted until the hooks are set.
    pub fn new(service: Arc<IdentityService<S>>) -> Self {
        Self {
            service,
            paths: IdentityPaths::default(),
            csrf: Some(HashSet::new()),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            https: false,
            sign_up_in: None,
            session_user_id: None,
            on_error: None,
        }
    }

    /// Mounts sign-up and sign-in, calling `hook` with the request head and
    /// the user once either authenticates. Start your session there and
    /// answer (a redirect, or JSON); an [`IdentityError`] it returns is
    /// answered like the service's.
    ///
    /// Sign-up reads every body field but `password` into the store's
    /// profile, so the profile must deserialize from a JSON object; a body
    /// it does not fit answers 400 `{"error":"invalid_request"}`.
    #[must_use]
    pub fn on_authenticated<F, Fut>(mut self, hook: F) -> Self
    where
        S::Profile: DeserializeOwned,
        F: Fn(Parts, S::User, AuthenticatedAction) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<axum::response::Response, IdentityError>> + Send + 'static,
    {
        self.sign_up_in = Some(SignUpIn {
            on_authenticated: Arc::new(move |parts, user, action| {
                Box::pin(hook(parts, user, action))
            }),
            parse_profile: |fields| serde_json::from_value(Value::Object(fields)),
        });
        self
    }

    /// Mounts `/email/verify`, calling `hook` with the request head for the
    /// id of the user signed in on it, or `None` without a session.
    ///
    /// A link verifies only for the account it was issued to: a live link
    /// posted with no session answers 401 `{"error":"sign_in_required"}`,
    /// and with another account's session 403
    /// `{"error":"wrong_account"}`. Both leave the link unspent, so send the
    /// person to sign in and post the same token again.
    #[must_use]
    pub fn session_user_id<F, Fut>(mut self, hook: F) -> Self
    where
        F: Fn(Parts) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<String>, IdentityError>> + Send + 'static,
    {
        self.session_user_id = Some(Arc::new(move |parts| Box::pin(hook(parts))));
        self
    }

    /// Replaces the mounted paths.
    #[must_use]
    pub fn paths(mut self, paths: IdentityPaths) -> Self {
        self.paths = paths;
        self
    }

    /// Adds origins, as exact `scheme://host[:port]` strings, allowed to
    /// post from another site, for a sign-in page served from another
    /// origin than these routes. The routes' own origin is always allowed.
    ///
    /// The guard reads what the browser says about the request. A
    /// `Sec-Fetch-Site` of `same-origin` or `none` passes; any other value is
    /// refused unless `Origin` is allowed here. Without `Sec-Fetch-Site`, an
    /// `Origin` must be allowed here or name the routes' own host, where an
    /// `https` page in front of routes that see `http` (TLS ended at a
    /// proxy) passes and an `http` page in front of `https` routes does
    /// not. A target that carries no scheme (every HTTP/1.1 request axum
    /// serves) counts as `http`: call [`https`](Self::https) when the server
    /// ends TLS itself. A request with neither header (curl, a server, a native app)
    /// passes, since forging one needs a browser. A refusal answers 403
    /// `{"error":"forbidden_origin"}` before the body is read.
    #[must_use]
    pub fn allowed_origins<I>(mut self, origins: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<String>,
    {
        if let Some(allowed) = &mut self.csrf {
            allowed.extend(origins.into_iter().map(Into::into));
        }
        self
    }

    /// Says the routes are served over `https` though their requests carry
    /// no scheme, as when axum ends TLS itself, so the cross-site guard's
    /// `Origin` fallback refuses an `http` page. Leave it off when TLS ends
    /// at a proxy in front of an `http` server.
    #[must_use]
    pub fn https(mut self) -> Self {
        self.https = true;
        self
    }

    /// Turns the cross-site guard off, only for when something in front of
    /// these routes already refuses cross-site requests.
    #[must_use]
    pub fn without_csrf(mut self) -> Self {
        self.csrf = None;
        self
    }

    /// The most body bytes a route reads. Every route reads its body before
    /// anyone is authenticated, so this bounds what an anonymous request
    /// makes the server hold. Bytes are counted as they arrive, and a
    /// declared `Content-Length` over the limit is refused before any is
    /// read.
    #[must_use]
    pub fn max_body_bytes(mut self, max_body_bytes: NonZeroUsize) -> Self {
        self.max_body_bytes = max_body_bytes.get();
        self
    }

    /// Reports each failure with no identity code, such as a store error,
    /// in place of `tracing::error!`.
    #[must_use]
    pub fn on_error(mut self, hook: impl Fn(&IdentityError) + Send + Sync + 'static) -> Self {
        self.on_error = Some(Arc::new(hook));
        self
    }

    /// The router serving the mounted routes, to
    /// [`nest`](axum::Router::nest) or merge into your app.
    ///
    /// # Errors
    ///
    /// [`IdentityRoutesError`] when a mounted path is not one axum can
    /// route, or two share a path.
    pub fn router<St>(self) -> Result<Router<St>, IdentityRoutesError>
    where
        St: Clone + Send + Sync + 'static,
    {
        let routes = Arc::new(self);
        let mut mounted: Vec<(&str, Route)> = Vec::new();
        if routes.sign_up_in.is_some() {
            mounted.push((&routes.paths.sign_up, Route::SignUp));
            mounted.push((&routes.paths.sign_in, Route::SignIn));
        }
        mounted.push((
            &routes.paths.request_password_reset,
            Route::RequestPasswordReset,
        ));
        mounted.push((&routes.paths.reset_password, Route::ResetPassword));
        if routes.session_user_id.is_some() {
            mounted.push((&routes.paths.verify_email, Route::VerifyEmail));
        }
        check_paths(&mounted)?;
        let mut router = Router::new();
        for (path, route) in mounted {
            let routes = Arc::clone(&routes);
            router = router.route(
                path,
                post(move |request: axum::extract::Request| async move {
                    routes.handle(route, request).await
                }),
            );
        }
        Ok(router)
    }

    async fn handle(
        &self,
        route: Route,
        request: axum::extract::Request,
    ) -> axum::response::Response {
        let (mut parts, body) = request.into_parts();
        if let Err(response) = restore_target(&mut parts) {
            return *response;
        }
        if let Some(allowed) = &self.csrf
            && !is_trusted_origin(&parts, allowed, self.https)
        {
            let code = IdentityErrorCode::ForbiddenOrigin;
            return json_error(status(code.status()), code.as_str());
        }
        if declares_more_than(&parts, self.max_body_bytes) {
            return too_large();
        }
        let bytes = read_capped(body, self.max_body_bytes.saturating_add(1))
            .await
            .unwrap_or_default();
        if bytes.len() > self.max_body_bytes {
            return too_large();
        }
        let Some(fields) = read_fields(&parts, &bytes) else {
            return json_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
        };
        match self.answer(route, parts, fields).await {
            Ok(response) => response,
            Err(error) => self.failed(&error),
        }
    }

    async fn answer(
        &self,
        route: Route,
        parts: Parts,
        mut fields: Map<String, Value>,
    ) -> Result<axum::response::Response, IdentityError> {
        match route {
            Route::SignUp => {
                let Some(sign_up_in) = &self.sign_up_in else {
                    return Ok(not_found());
                };
                let password = match fields.remove("password") {
                    Some(Value::String(password)) if !password.is_empty() => password,
                    _ => return Ok(json_error(StatusCode::BAD_REQUEST, "invalid_request")),
                };
                let Ok(profile) = (sign_up_in.parse_profile)(fields) else {
                    return Ok(json_error(StatusCode::BAD_REQUEST, "invalid_request"));
                };
                let user = self.service.sign_up(&password, profile).await?;
                (sign_up_in.on_authenticated)(parts, user, AuthenticatedAction::SignUp).await
            }
            Route::SignIn => {
                let Some(sign_up_in) = &self.sign_up_in else {
                    return Ok(not_found());
                };
                let user = self
                    .service
                    .sign_in(&text(&fields, "identifier"), &text(&fields, "password"))
                    .await?;
                match user {
                    Some(user) => {
                        (sign_up_in.on_authenticated)(parts, user, AuthenticatedAction::SignIn)
                            .await
                    }
                    None => Ok(json_error(StatusCode::UNAUTHORIZED, "invalid_credentials")),
                }
            }
            Route::RequestPasswordReset => {
                self.service
                    .request_password_reset(&text(&fields, "email"))
                    .await?;
                Ok(json(StatusCode::OK, &serde_json::json!({ "ok": true })))
            }
            Route::ResetPassword => {
                let reset = self
                    .service
                    .reset_password(&text(&fields, "token"), &text(&fields, "password"))
                    .await?;
                Ok(match reset {
                    Some(_) => json(StatusCode::OK, &serde_json::json!({ "ok": true })),
                    None => json_error(StatusCode::BAD_REQUEST, "invalid_token"),
                })
            }
            Route::VerifyEmail => {
                let Some(session_user_id) = &self.session_user_id else {
                    return Ok(not_found());
                };
                let session = session_user_id(parts).await?;
                let result = self
                    .service
                    .verify_email(&text(&fields, "token"), session.as_deref())
                    .await?;
                Ok(match result {
                    VerifyEmailResult::Success { user_id, .. } => json(
                        StatusCode::OK,
                        &serde_json::json!({ "ok": true, "userId": user_id }),
                    ),
                    VerifyEmailResult::SignInRequired => {
                        json_error(StatusCode::UNAUTHORIZED, "sign_in_required")
                    }
                    VerifyEmailResult::WrongAccount => {
                        json_error(StatusCode::FORBIDDEN, "wrong_account")
                    }
                    VerifyEmailResult::Expired => {
                        json_error(StatusCode::BAD_REQUEST, "token_expired")
                    }
                    _ => json_error(StatusCode::BAD_REQUEST, "token_invalid"),
                })
            }
        }
    }

    fn failed(&self, error: &IdentityError) -> axum::response::Response {
        let code = error.code();
        if code == IdentityErrorCode::Unexpected {
            match &self.on_error {
                Some(hook) => hook(error),
                None => {
                    tracing::error!(error = %error, source = ?std::error::Error::source(error), "[@udibo/oauth2] identity request failed")
                }
            }
        }
        let mut response = json_error(status(code.status()), code.as_str());
        if let Some(retry_after) = error.retry_after() {
            let seconds = retry_after.as_nanos().div_ceil(1_000_000_000);
            response
                .headers_mut()
                .insert(http::header::RETRY_AFTER, HeaderValue::from(seconds as u64));
        }
        response
    }
}

#[derive(Clone, Copy, Debug)]
enum Route {
    SignUp,
    SignIn,
    RequestPasswordReset,
    ResetPassword,
    VerifyEmail,
}

fn check_paths(mounted: &[(&str, Route)]) -> Result<(), IdentityRoutesError> {
    let mut seen = HashSet::new();
    for (path, _) in mounted {
        if !path.starts_with('/') || path.contains(['{', '}', '*', ':']) {
            return Err(IdentityRoutesError::InvalidPath((*path).to_owned()));
        }
        if !seen.insert(*path) {
            return Err(IdentityRoutesError::DuplicatePath((*path).to_owned()));
        }
    }
    Ok(())
}

fn status(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn json(status: StatusCode, value: &Value) -> axum::response::Response {
    let mut response = axum::response::Response::new(Body::from(value.to_string()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn json_error(status: StatusCode, code: &str) -> axum::response::Response {
    json(status, &serde_json::json!({ "error": code }))
}

fn too_large() -> axum::response::Response {
    json_error(StatusCode::PAYLOAD_TOO_LARGE, "invalid_request")
}

fn not_found() -> axum::response::Response {
    let mut response = axum::response::Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_FOUND;
    response
}

const STRING_FIELDS: [&str; 4] = ["password", "identifier", "email", "token"];

/// The body's fields: a JSON object with the credential fields turned into
/// strings, or a form; anything else (including a JSON body that is not an
/// object, or one that does not parse) has none. `None` for a multipart
/// body, which these routes do not read.
fn read_fields(parts: &Parts, bytes: &[u8]) -> Option<Map<String, Value>> {
    let content_type = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if content_type.contains("application/json") {
        let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let text = String::from_utf8_lossy(bytes);
        let Ok(Value::Object(mut fields)) = serde_json::from_str::<Value>(&text) else {
            return Some(Map::new());
        };
        for key in STRING_FIELDS {
            if let Some(value) = fields.get_mut(key)
                && !value.is_null()
                && !value.is_string()
            {
                *value = Value::String(js_string(value));
            }
        }
        return Some(fields);
    }
    if content_type.contains("application/x-www-form-urlencoded") {
        return Some(
            url::form_urlencoded::parse(bytes)
                .map(|(key, value)| (key.into_owned(), Value::String(value.into_owned())))
                .collect(),
        );
    }
    if content_type.contains("multipart/form-data") {
        return None;
    }
    Some(Map::new())
}

/// `String(body[key] ?? "")`.
fn text(fields: &Map<String, Value>, key: &str) -> String {
    match fields.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(value)) => value.clone(),
        Some(value) => js_string(value),
    }
}

/// JavaScript's `String(value)` for a parsed JSON value.
fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(number) => js_number(number),
        Value::String(value) => value.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                item => js_string(item),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_owned(),
    }
}

/// JavaScript's `Number.prototype.toString()`: the shortest digits that
/// read back as the same double, in decimal from 1e-7 up to 1e21 and in
/// exponent form outside it.
fn js_number(number: &serde_json::Number) -> String {
    let Some(value) = number.as_f64() else {
        return number.to_string();
    };
    if value == 0.0 {
        return "0".to_owned();
    }
    let sign = if value < 0.0 { "-" } else { "" };
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let Ok(exponent) = exponent.parse::<i64>() else {
        return number.to_string();
    };
    let k = i64::try_from(digits.len()).unwrap_or(i64::MAX);
    let n = exponent.saturating_add(1);
    let body = if k <= n && n <= 21 {
        format!(
            "{digits}{}",
            "0".repeat(usize::try_from(n - k).unwrap_or(0))
        )
    } else if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(usize::try_from(n).unwrap_or(0).min(digits.len()));
        format!("{whole}.{fraction}")
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat(usize::try_from(-n).unwrap_or(0)))
    } else {
        let exponent = n - 1;
        let exponent_sign = if exponent < 0 { '-' } else { '+' };
        let (first, rest) = digits.split_at(1.min(digits.len()));
        if rest.is_empty() {
            format!("{first}e{exponent_sign}{}", exponent.unsigned_abs())
        } else {
            format!("{first}.{rest}e{exponent_sign}{}", exponent.unsigned_abs())
        }
    };
    format!("{sign}{body}")
}

fn is_trusted_origin(parts: &Parts, allowed: &HashSet<String>, https: bool) -> bool {
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    let origin = header("origin");
    if let Some(site) = header("sec-fetch-site") {
        return site == "same-origin"
            || site == "none"
            || origin.is_some_and(|origin| allowed.contains(origin));
    }
    match origin {
        None => true,
        Some(origin) => allowed.contains(origin) || is_own_origin(origin, parts, https),
    }
}

/// Whether `origin` names the host the request was sent to, over the same
/// scheme or over `https` in front of routes that see `http`.
fn is_own_origin(origin: &str, parts: &Parts, https: bool) -> bool {
    let (Ok(origin), Some(request)) = (Url::parse(origin), request_url(parts, https)) else {
        return false;
    };
    if origin.host_str() != request.host_str() || origin.port() != request.port() {
        return false;
    }
    origin.scheme() == request.scheme()
        || (origin.scheme() == "https" && request.scheme() == "http")
}

/// The URL the request was sent to: its target when absolute, else the
/// routes' scheme and the `Host` header.
fn request_url(parts: &Parts, https: bool) -> Option<Url> {
    if parts.uri.scheme().is_some() {
        return Url::parse(&parts.uri.to_string()).ok();
    }
    let host = parts
        .headers
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())?;
    let scheme = if https { "https" } else { "http" };
    Url::parse(&format!("{scheme}://{host}/")).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turns_json_values_into_strings_as_javascript_does() {
        let cases = [
            (serde_json::json!(12345), "12345"),
            (serde_json::json!(1.5), "1.5"),
            (serde_json::json!(2.0), "2"),
            (serde_json::json!(-0.0), "0"),
            (serde_json::json!(0.000001), "0.000001"),
            (serde_json::json!(0.0000001), "1e-7"),
            (serde_json::json!(-1.5), "-1.5"),
            (
                serde_json::json!(12_345_678_901_234_567_890_u64),
                "12345678901234567000",
            ),
            (serde_json::json!(1e21), "1e+21"),
            (serde_json::json!(1.5e300), "1.5e+300"),
            (serde_json::json!(123_456_789.123), "123456789.123"),
            (serde_json::json!(true), "true"),
            (serde_json::json!(["a", null, 1]), "a,,1"),
            (serde_json::json!({ "length": 12 }), "[object Object]"),
        ];
        for (value, expected) in cases {
            assert_eq!(js_string(&value), expected, "{value}");
        }
        let parsed: Value = serde_json::from_str("123456789012345678901234").unwrap();
        assert_eq!(js_string(&parsed), "1.2345678901234569e+23");
    }
}

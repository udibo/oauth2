//! OAuth 2.0 errors: the error codes of RFC 6749 and its extensions, from
//! `spec/errors.yaml`, and the [`OAuth2Error`] every fallible function returns.

use std::borrow::Cow;
use std::error::Error as StdError;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, StatusCode};
use serde_json::{Map, Value};
use udibo_http_error::{HttpError, PROBLEM_JSON, ProblemDetails};

use crate::Response;
use crate::models::ErrorResponse;

mod service;

pub use service::ServiceError;

/// The kind of an [`OAuth2Error`]: one variant per error code in
/// `spec/errors.yaml`, with the HTTP status, title and default description the
/// spec gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorCode {
    /// `invalid_request`: The request is missing a required parameter, repeats one, or is otherwise malformed (RFC 6749 section 5.2).
    InvalidRequest,
    /// `invalid_client`: Client authentication failed (RFC 6749 section 5.2).
    InvalidClient,
    /// `invalid_grant`: The authorization grant or refresh token is invalid, expired, revoked, or was issued to another client (RFC 6749 section 5.2).
    InvalidGrant,
    /// `unauthorized_client`: The client may not use this grant type. Answers 400: RFC 6749 section 5.2 reserves 401 for `invalid_client`.
    UnauthorizedClient,
    /// `unsupported_grant_type`: The authorization server does not support the grant type (RFC 6749 section 5.2).
    UnsupportedGrantType,
    /// `invalid_scope`: The requested scope is invalid, unknown or malformed (RFC 6749 section 5.2).
    InvalidScope,
    /// `access_denied`: The resource owner or authorization server denied the request (RFC 6749 section 4.1.2.1).
    AccessDenied,
    /// `unsupported_response_type`: The authorization server does not support this response type (RFC 6749 section 4.1.2.1).
    UnsupportedResponseType,
    /// `server_error`: The authorization server met an unexpected condition (RFC 6749 section 4.1.2.1).
    Server,
    /// `temporarily_unavailable`: The server is overloaded or down for maintenance (RFC 6749 section 4.1.2.1).
    TemporarilyUnavailable,
    /// `unsupported_token_type`: The server cannot revoke the presented token type (RFC 7009 section 2.2.1).
    UnsupportedTokenType,
    /// `invalid_token`: The access token is expired, revoked, malformed or invalid (RFC 6750 section 3.1).
    InvalidToken,
    /// `insufficient_scope`: The request needs more scope than the access token carries (RFC 6750 section 3.1).
    InsufficientScope,
    /// `insufficient_permissions`: The subject lacks a permission, role or organization the request needs. RFC 6750 registers no challenge code for it, so the challenge is a bare `realm`.
    InsufficientPermissions,
    /// `invalid_target`: The requested resource is missing, malformed or not allowed (RFC 8707 section 2).
    InvalidTarget,
    /// `invalid_dpop_proof`: The DPoP proof is missing where required, malformed, or fails validation (RFC 9449 section 5).
    InvalidDpopProof,
    /// `use_dpop_nonce`: The DPoP proof must carry the nonce sent in the `DPoP-Nonce` header (RFC 9449 section 8).
    UseDpopNonce,
    /// `authorization_pending`: The user has not yet approved the device authorization (RFC 8628 section 3.5).
    AuthorizationPending,
    /// `slow_down`: The device client is polling too often and adds 5 seconds to its interval (RFC 8628 section 3.5).
    SlowDown,
    /// `expired_token`: The device code expired before the user approved it (RFC 8628 section 3.5).
    ExpiredToken,
    /// `login_required`: The user must authenticate and the server cannot show a login page (OpenID Connect Core section 3.1.2.6).
    LoginRequired,
    /// `consent_required`: The user must consent and the server cannot ask (OpenID Connect Core section 3.1.2.6).
    ConsentRequired,
    /// `interaction_required`: The request needs user interaction other than login or consent, and `prompt=none` forbids it (OpenID Connect Core section 3.1.2.6).
    InteractionRequired,
    /// `account_selection_required`: The user must choose an account and the server cannot ask (OpenID Connect Core section 3.1.2.6).
    AccountSelectionRequired,
    /// `request_not_supported`: The request carried a `request` object, which this server does not support (RFC 9101 section 6.3).
    RequestNotSupported,
    /// `request_uri_not_supported`: The request carried a `request_uri`, which this server does not support (RFC 9101 section 6.3).
    RequestUriNotSupported,
    /// `not_found`: The requested resource does not exist. It has no TypeScript error class and is raised ad hoc.
    NotFound,
}

impl ErrorCode {
    /// Every error code, in the order of `spec/errors.yaml`.
    pub const ALL: &'static [Self] = &[
        Self::InvalidRequest,
        Self::InvalidClient,
        Self::InvalidGrant,
        Self::UnauthorizedClient,
        Self::UnsupportedGrantType,
        Self::InvalidScope,
        Self::AccessDenied,
        Self::UnsupportedResponseType,
        Self::Server,
        Self::TemporarilyUnavailable,
        Self::UnsupportedTokenType,
        Self::InvalidToken,
        Self::InsufficientScope,
        Self::InsufficientPermissions,
        Self::InvalidTarget,
        Self::InvalidDpopProof,
        Self::UseDpopNonce,
        Self::AuthorizationPending,
        Self::SlowDown,
        Self::ExpiredToken,
        Self::LoginRequired,
        Self::ConsentRequired,
        Self::InteractionRequired,
        Self::AccountSelectionRequired,
        Self::RequestNotSupported,
        Self::RequestUriNotSupported,
        Self::NotFound,
    ];

    /// The error code as it appears in an `error` response field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::UnauthorizedClient => "unauthorized_client",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::InvalidScope => "invalid_scope",
            Self::AccessDenied => "access_denied",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::Server => "server_error",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
            Self::UnsupportedTokenType => "unsupported_token_type",
            Self::InvalidToken => "invalid_token",
            Self::InsufficientScope => "insufficient_scope",
            Self::InsufficientPermissions => "insufficient_permissions",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidDpopProof => "invalid_dpop_proof",
            Self::UseDpopNonce => "use_dpop_nonce",
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::ExpiredToken => "expired_token",
            Self::LoginRequired => "login_required",
            Self::ConsentRequired => "consent_required",
            Self::InteractionRequired => "interaction_required",
            Self::AccountSelectionRequired => "account_selection_required",
            Self::RequestNotSupported => "request_not_supported",
            Self::RequestUriNotSupported => "request_uri_not_supported",
            Self::NotFound => "not_found",
        }
    }

    /// The HTTP status an error with this code answers with by default.
    pub fn status(self) -> StatusCode {
        let status = match self {
            Self::InvalidRequest => 400,
            Self::InvalidClient => 401,
            Self::InvalidGrant => 400,
            Self::UnauthorizedClient => 400,
            Self::UnsupportedGrantType => 400,
            Self::InvalidScope => 400,
            Self::AccessDenied => 401,
            Self::UnsupportedResponseType => 400,
            Self::Server => 500,
            Self::TemporarilyUnavailable => 503,
            Self::UnsupportedTokenType => 400,
            Self::InvalidToken => 401,
            Self::InsufficientScope => 403,
            Self::InsufficientPermissions => 403,
            Self::InvalidTarget => 400,
            Self::InvalidDpopProof => 400,
            Self::UseDpopNonce => 400,
            Self::AuthorizationPending => 400,
            Self::SlowDown => 400,
            Self::ExpiredToken => 400,
            Self::LoginRequired => 400,
            Self::ConsentRequired => 400,
            Self::InteractionRequired => 400,
            Self::AccountSelectionRequired => 400,
            Self::RequestNotSupported => 400,
            Self::RequestUriNotSupported => 400,
            Self::NotFound => 404,
        };
        StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// The problem-details `title` for this code.
    pub fn title(self) -> &'static str {
        match self {
            Self::InvalidRequest => "Invalid Request",
            Self::InvalidClient => "Invalid Client",
            Self::InvalidGrant => "Invalid Grant",
            Self::UnauthorizedClient => "Unauthorized Client",
            Self::UnsupportedGrantType => "Unsupported Grant Type",
            Self::InvalidScope => "Invalid Scope",
            Self::AccessDenied => "Access Denied",
            Self::UnsupportedResponseType => "Unsupported Response Type",
            Self::Server => "Server Error",
            Self::TemporarilyUnavailable => "Temporarily Unavailable",
            Self::UnsupportedTokenType => "Unsupported Token Type",
            Self::InvalidToken => "Invalid Token",
            Self::InsufficientScope => "Insufficient Scope",
            Self::InsufficientPermissions => "Insufficient Permissions",
            Self::InvalidTarget => "Invalid Target",
            Self::InvalidDpopProof => "Invalid DPoP Proof",
            Self::UseDpopNonce => "Use DPoP Nonce",
            Self::AuthorizationPending => "Authorization Pending",
            Self::SlowDown => "Slow Down",
            Self::ExpiredToken => "Expired Token",
            Self::LoginRequired => "Login Required",
            Self::ConsentRequired => "Consent Required",
            Self::InteractionRequired => "Interaction Required",
            Self::AccountSelectionRequired => "Account Selection Required",
            Self::RequestNotSupported => "Request Not Supported",
            Self::RequestUriNotSupported => "Request URI Not Supported",
            Self::NotFound => "Not Found",
        }
    }

    /// The `error_description` sent when an error with this code and its
    /// default status exposes no description of its own.
    pub fn default_description(self) -> &'static str {
        default_exposed_description(self.status())
    }

    /// Whether a resource server names this code in a `Bearer`
    /// `WWW-Authenticate` challenge. Any other code gets a bare `realm`
    /// challenge (RFC 6750 section 3.1).
    pub fn bearer_challenge(self) -> bool {
        matches!(
            self,
            Self::InvalidRequest | Self::InvalidToken | Self::InsufficientScope
        )
    }

    /// Whether a resource server names this code in a `DPoP`
    /// `WWW-Authenticate` challenge (RFC 9449 section 7.1).
    pub fn dpop_challenge(self) -> bool {
        matches!(
            self,
            Self::InvalidRequest
                | Self::InvalidToken
                | Self::InsufficientScope
                | Self::InvalidDpopProof
                | Self::UseDpopNonce
        )
    }

    /// Headers an error of this code may carry by itself, beyond the
    /// `responses` headers of `spec/errors.yaml`.
    pub(crate) fn own_headers(self) -> &'static [&'static str] {
        match self {
            Self::TemporarilyUnavailable => &["retry-after"],
            Self::UseDpopNonce => &["dpop-nonce"],
            _ => &[],
        }
    }
}

/// The `responses` headers of `spec/errors.yaml`, which an endpoint sets on
/// its own error responses.
pub(crate) const RESPONSE_ERROR_HEADERS: &[&str] = &["cache-control", "pragma", "www-authenticate"];

/// Whether `spec/errors.yaml` lets an error response of `code` carry `name`.
fn allowed_error_header(code: ErrorCode, name: &HeaderName) -> bool {
    RESPONSE_ERROR_HEADERS.contains(&name.as_str()) || code.own_headers().contains(&name.as_str())
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error [`ErrorCode::from_str`] returns for a code `spec/errors.yaml` does
/// not list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownErrorCode;

impl fmt::Display for UnknownErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown OAuth 2.0 error code")
    }
}

impl StdError for UnknownErrorCode {}

impl FromStr for ErrorCode {
    type Err = UnknownErrorCode;

    fn from_str(code: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.as_str() == code)
            .ok_or(UnknownErrorCode)
    }
}

/// The description an error response carries for `status` when the error
/// exposes none of its own: the `@udibo/http-error` default for the status,
/// or a generic client or server message for a status it does not list.
pub fn default_exposed_description(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 => "The server cannot process the request due to a client error.",
        401 => "Authentication is required to access this resource.",
        402 => "Payment is required to access this resource.",
        403 => "You do not have permission to access this resource.",
        404 => "The requested resource could not be found.",
        405 => "The request method is not supported for this resource.",
        406 => "The server cannot produce a response matching the acceptable values.",
        407 => "Proxy authentication is required.",
        408 => "The server timed out waiting for the request.",
        409 => "The request conflicts with the current state of the resource.",
        410 => "The requested resource is no longer available.",
        411 => "The request requires a Content-Length header.",
        412 => "A precondition in the request headers was not met.",
        413 => "The request body is larger than the server is willing to process.",
        414 => "The request URI is longer than the server is willing to process.",
        415 => "The request uses a media type that is not supported.",
        416 => "The requested range cannot be satisfied.",
        417 => "The expectation in the Expect header cannot be met.",
        418 => "The server refuses to brew coffee because it is a teapot.",
        421 => "The request was directed at a server unable to produce a response.",
        422 => "The request was well-formed but contained semantic errors.",
        423 => "The requested resource is locked.",
        424 => "The request failed due to a previous request failure.",
        425 => "The server is unwilling to process a request that might be replayed.",
        426 => "The client must upgrade to a different protocol.",
        428 => "The request must be conditional.",
        429 => "Too many requests have been sent in a given amount of time.",
        431 => "The request headers are too large.",
        451 => "The resource is unavailable for legal reasons.",
        500 => "The server encountered an unexpected condition.",
        501 => "The server does not support the functionality required.",
        502 => "The server received an invalid response from an upstream server.",
        503 => "The server is currently unavailable.",
        504 => "The server did not receive a timely response from an upstream server.",
        505 => "The HTTP version used in the request is not supported.",
        506 => "The server has an internal configuration error.",
        507 => "The server has insufficient storage to complete the request.",
        508 => "The server detected an infinite loop while processing the request.",
        510 => "Further extensions to the request are required.",
        511 => "Network authentication is required to access this resource.",
        status if status < 500 => "A client error occurred.",
        _ => "A server error occurred.",
    }
}

/// An OAuth 2.0 error: an [`ErrorCode`], the HTTP status to answer with, and
/// optionally a description, an error URI and the error that caused it.
///
/// The description is exposed to the client only when the error's status is
/// below 500, unless [`with_expose`](Self::with_expose) says otherwise, so an
/// internal message on a `server_error` never reaches the response; an error
/// that exposes nothing sends the [default for its
/// status](default_exposed_description).
///
/// # Example
///
/// ```
/// use http::StatusCode;
/// use udibo_oauth2::error::{ErrorCode, OAuth2Error};
///
/// let error = OAuth2Error::new(ErrorCode::InvalidGrant, "invalid code");
/// assert_eq!(error.status(), StatusCode::BAD_REQUEST);
/// assert_eq!(error.to_response_body().error, "invalid_grant");
/// assert_eq!(error.exposed_description(), "invalid code");
///
/// let internal = OAuth2Error::new(ErrorCode::Server, "pool exhausted");
/// assert_eq!(internal.description(), Some("pool exhausted"));
/// assert_eq!(internal.exposed_description(), "The server encountered an unexpected condition.");
/// ```
#[derive(Clone, Debug)]
pub struct OAuth2Error {
    code: ErrorCode,
    status: StatusCode,
    description: Option<Cow<'static, str>>,
    expose: Option<bool>,
    exposed_description: Option<Cow<'static, str>>,
    uri: Option<Cow<'static, str>>,
    extensions: Option<Box<Map<String, Value>>>,
    headers: Option<Box<HeaderMap>>,
    source: Option<Arc<dyn StdError + Send + Sync>>,
    upstream: bool,
}

fn non_empty(text: Cow<'static, str>) -> Option<Cow<'static, str>> {
    (!text.is_empty()).then_some(text)
}

impl OAuth2Error {
    /// Creates an error with `code`, its default status and `description`. An
    /// empty description counts as none.
    pub fn new(code: ErrorCode, description: impl Into<Cow<'static, str>>) -> Self {
        Self {
            description: non_empty(description.into()),
            ..Self::from(code)
        }
    }

    /// Wraps an unexpected error as a `server_error` with the internal
    /// description "unexpected error", keeping it as the
    /// [`source`](StdError::source).
    pub fn unexpected(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::new(ErrorCode::Server, "unexpected error").with_source(source)
    }

    fn unexpected_boxed(source: Arc<dyn StdError + Send + Sync>) -> Self {
        Self {
            source: Some(source),
            ..Self::new(ErrorCode::Server, "unexpected error")
        }
    }

    /// Answers with `status` instead of the code's default.
    #[must_use]
    pub fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }

    /// Whether the description is sent to the client. Defaults to whether the
    /// status is below 500.
    #[must_use]
    pub fn with_expose(mut self, expose: bool) -> Self {
        self.expose = Some(expose);
        self
    }

    /// Sends `description` to the client in place of the error's own, whatever
    /// the status. An empty description counts as none.
    #[must_use]
    pub fn with_exposed_description(mut self, description: impl Into<Cow<'static, str>>) -> Self {
        self.exposed_description = non_empty(description.into());
        self
    }

    /// Sets the `error_uri`: a page with more about the error.
    #[must_use]
    pub fn with_uri(mut self, uri: impl Into<Cow<'static, str>>) -> Self {
        self.uri = non_empty(uri.into());
        self
    }

    /// Adds the RFC 9457 extension member `name`, which only the
    /// [problem details](Self::problem_details) format sends. `error` always
    /// carries the code and `error_uri` the [`uri`](Self::with_uri), so
    /// extensions with those names are not sent.
    #[must_use]
    pub fn with_extension(mut self, name: impl Into<String>, value: impl Into<Value>) -> Self {
        self.extensions_mut().insert(name.into(), value.into());
        self
    }

    /// The extension members set with
    /// [`with_extension`](Self::with_extension).
    pub fn extensions(&self) -> &Map<String, Value> {
        static NONE: LazyLock<Map<String, Value>> = LazyLock::new(Map::new);
        self.extensions.as_deref().unwrap_or(&NONE)
    }

    /// The extension members, to add to or change.
    pub fn extensions_mut(&mut self) -> &mut Map<String, Value> {
        self.extensions.get_or_insert_with(Box::default)
    }

    /// Sends the header `name` with the error response, replacing any value
    /// already set for it, as `Headers.set` does. `Content-Type` belongs to
    /// [`error_response`] and is never copied from here.
    #[must_use]
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers_mut().insert(name, value);
        self
    }

    /// The headers sent with the error response.
    pub fn headers(&self) -> &HeaderMap {
        static NONE: LazyLock<HeaderMap> = LazyLock::new(HeaderMap::new);
        self.headers.as_deref().unwrap_or(&NONE)
    }

    /// The headers sent with the error response, to add to or change.
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        self.headers.get_or_insert_with(Box::default)
    }

    /// Records the error that caused this one. It is never sent to the client.
    #[must_use]
    pub fn with_source(mut self, source: impl StdError + Send + Sync + 'static) -> Self {
        self.source = Some(Arc::new(source));
        self
    }

    /// Whether this error is about an upstream server: the library's OAuth
    /// client raised it, either from an error the upstream reported (an
    /// error response, or an authorization callback's `error`) or about its
    /// own exchange with the upstream (a malformed response, an issuer or
    /// state mismatch, a refused address, a timeout). Its code, description
    /// and headers describe that exchange, not our caller's request, so the
    /// library never relays it: returned through a [`ServiceError`] it is
    /// answered as `server_error`, kept only as the unexposed source (root
    /// `PORTING.md` rule 8). That source can hold text the upstream chose,
    /// so log sinks should treat it as untrusted. An application handler
    /// that returns one unwrapped answers with it as written; that is the
    /// application's choice.
    ///
    /// The mark survives `Clone` and every builder, and shows in `Debug`.
    pub fn is_upstream(&self) -> bool {
        self.upstream
    }

    #[cfg(any(feature = "client", test))]
    #[must_use]
    pub(crate) fn into_upstream(mut self) -> Self {
        self.upstream = true;
        self
    }

    /// The error code.
    pub fn code(&self) -> ErrorCode {
        self.code
    }

    /// The HTTP status to answer with.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The description the error was created with, which may be internal.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Whether the description is sent to the client.
    pub fn expose(&self) -> bool {
        self.expose.unwrap_or(self.status.as_u16() < 500)
    }

    /// The `error_description` the client receives: the one set with
    /// [`with_exposed_description`](Self::with_exposed_description), else the
    /// error's description when it is [exposed](Self::expose), else the
    /// [default for the status](default_exposed_description).
    pub fn exposed_description(&self) -> &str {
        self.exposed_description
            .as_deref()
            .or_else(|| self.description().filter(|_| self.expose()))
            .unwrap_or_else(|| default_exposed_description(self.status))
    }

    /// The `error_uri`, when set.
    pub fn uri(&self) -> Option<&str> {
        self.uri.as_deref()
    }

    /// The RFC 6749 section 5.2 error response body.
    pub fn to_response_body(&self) -> ErrorResponse {
        ErrorResponse {
            error: self.code.as_str().to_owned(),
            error_description: Some(self.exposed_description().to_owned()),
            error_uri: self.uri.as_deref().map(str::to_owned),
        }
    }

    /// The error as an [`HttpError`] from `udibo-http-error`: the same
    /// status, headers and exposure, the code's
    /// [title](ErrorCode::title), the [exposed
    /// description](Self::exposed_description) as `detail`, the
    /// [`uri`](Self::uri) as `type`, and the extensions with `error` (and
    /// `error_uri` when set). This error is its
    /// [`source`](StdError::source). A status outside 400 to 599 becomes a
    /// `500` that exposes nothing.
    pub fn to_http_error(&self) -> HttpError {
        let mut extensions = self.extensions().clone();
        extensions.insert("error".to_owned(), Value::from(self.code.as_str()));
        match self.uri() {
            Some(uri) => extensions.insert("error_uri".to_owned(), Value::from(uri)),
            None => extensions.remove("error_uri"),
        };
        let mut headers = self.headers().clone();
        headers.remove(CONTENT_TYPE);
        let mut builder = HttpError::builder()
            .status(self.status)
            .message(self.description().unwrap_or_default())
            .title(self.code.title())
            .detail(self.exposed_description())
            .expose(self.expose())
            .extensions(extensions)
            .headers(headers)
            .source(self.clone());
        if let Some(uri) = self.uri() {
            builder = builder.problem_type(uri);
        }
        builder
            .build()
            .unwrap_or_else(|_| HttpError::from_error(self.clone()))
    }

    /// The RFC 9457 problem details body: see
    /// [`to_http_error`](Self::to_http_error).
    pub fn problem_details(&self) -> ProblemDetails {
        self.to_http_error().problem_details()
    }
}

impl From<OAuth2Error> for HttpError {
    fn from(error: OAuth2Error) -> Self {
        error.to_http_error()
    }
}

impl Default for OAuth2Error {
    /// A `server_error`, the TypeScript `OAuth2Error` class's default.
    fn default() -> Self {
        Self::from(ErrorCode::Server)
    }
}

impl From<ErrorCode> for OAuth2Error {
    fn from(code: ErrorCode) -> Self {
        Self {
            code,
            status: code.status(),
            description: None,
            expose: None,
            exposed_description: None,
            uri: None,
            extensions: None,
            headers: None,
            source: None,
            upstream: false,
        }
    }
}

/// Two errors are equal when everything but the source is.
impl PartialEq for OAuth2Error {
    fn eq(&self, other: &Self) -> bool {
        self.code == other.code
            && self.status == other.status
            && self.description == other.description
            && self.expose == other.expose
            && self.exposed_description == other.exposed_description
            && self.uri == other.uri
            && self.extensions() == other.extensions()
            && self.headers() == other.headers()
    }
}

impl Eq for OAuth2Error {}

impl fmt::Display for OAuth2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.description() {
            Some(description) => write!(f, "{}: {description}", self.code),
            None => write!(f, "{}", self.code),
        }
    }
}

impl StdError for OAuth2Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

/// The `Content-Type` of an [`error_response`].
pub const ERROR_RESPONSE_CONTENT_TYPE: &str = "application/json;charset=UTF-8";

/// Renders `error` as the RFC 6749 section 5.2 error response: its status,
/// the [body](OAuth2Error::to_response_body) as
/// `application/json;charset=UTF-8`, and the error's
/// [headers](OAuth2Error::with_header) except `Content-Type`.
///
/// # Example
///
/// ```
/// use http::header::{CACHE_CONTROL, HeaderValue};
/// use udibo_oauth2::error::{error_response, ErrorCode, OAuth2Error};
///
/// let error = OAuth2Error::new(ErrorCode::InvalidGrant, "invalid code")
///     .with_header(CACHE_CONTROL, HeaderValue::from_static("no-store"));
/// let response = error_response(&error);
/// assert_eq!(response.status(), 400);
/// assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
/// assert_eq!(
///     response.body().as_ref(),
///     br#"{"error":"invalid_grant","error_description":"invalid code"}"#,
/// );
/// ```
pub fn error_response(error: &OAuth2Error) -> Response {
    let body = serde_json::to_vec(&error.to_response_body()).unwrap_or_default();
    let mut response = Response::new(Bytes::from(body));
    *response.status_mut() = error.status();
    let headers = response.headers_mut();
    for (name, value) in error.headers() {
        if allowed_error_header(error.code(), name) {
            headers.append(name, value.clone());
        }
    }
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static(ERROR_RESPONSE_CONTENT_TYPE),
    );
    response
}

/// Renders `error` as RFC 9457 problem details: its status, the
/// [body](OAuth2Error::problem_details) as `application/problem+json`, and the
/// error's headers that [`error_response`] would send.
///
/// # Example
///
/// ```
/// use udibo_oauth2::error::{problem_details_response, ErrorCode, OAuth2Error};
///
/// let error = OAuth2Error::new(ErrorCode::InsufficientScope, "needs write")
///     .with_extension("requiredScope", "write");
/// let response = problem_details_response(&error);
/// assert_eq!(response.status(), 403);
/// assert_eq!(response.headers()["content-type"], "application/problem+json");
/// let body: serde_json::Value = serde_json::from_slice(response.body()).unwrap();
/// assert_eq!(body["error"], "insufficient_scope");
/// assert_eq!(body["detail"], "needs write");
/// assert_eq!(body["requiredScope"], "write");
/// ```
pub fn problem_details_response(error: &OAuth2Error) -> Response {
    let http_error = error.to_http_error();
    let body = serde_json::to_vec(&http_error.problem_details()).unwrap_or_default();
    let mut response = Response::new(Bytes::from(body));
    *response.status_mut() = http_error.status();
    let headers = response.headers_mut();
    for (name, value) in http_error.headers() {
        if allowed_error_header(error.code(), name) {
            headers.append(name, value.clone());
        }
    }
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
    response
}

/// The body format of error responses from a protected resource.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorFormat {
    /// `{ error, error_description, error_uri }` as JSON (RFC 6749 section
    /// 5.2), from [`error_response`].
    #[default]
    OAuth2,
    /// RFC 9457 problem details with the OAuth 2.0 members as extensions,
    /// from [`problem_details_response`].
    ProblemDetails,
}

impl ErrorFormat {
    /// Renders `error` in this format.
    pub fn response(self, error: &OAuth2Error) -> Response {
        match self {
            Self::OAuth2 => error_response(error),
            Self::ProblemDetails => problem_details_response(error),
        }
    }
}

#[cfg(test)]
mod tests;

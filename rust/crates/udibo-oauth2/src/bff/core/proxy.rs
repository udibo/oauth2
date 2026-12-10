//! The full-proxy BFF (OAuth 2.0 for Browser-Based Apps §6.1.1): the
//! browser calls the BFF, which forwards to a separate resource server with
//! the session's access token attached. The steps here are pure functions
//! of the request and the upstream response head; the adapter sends the
//! request and moves both bodies, so nothing is buffered.

use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONNECTION, HeaderMap, HeaderName, HeaderValue, SET_COOKIE, VARY,
};
use http::request::Parts;
use http::{Method, StatusCode};
use url::Url;

use super::{
    Bff, BffConfigError, CookieJar, RefreshOutcome, Resolution, SessionEntry, csrf_reject,
    error_json, finish, temporarily_unavailable,
};
use crate::Response;
use crate::error::{ErrorCode, OAuth2Error};

/// Request headers forwarded upstream unless
/// [`ProxyOptions::forward_headers`] replaces the list: content
/// negotiation, conditional requests, ranges and the common tracing
/// headers.
pub const DEFAULT_PROXY_FORWARD_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "content-language",
    "content-type",
    "if-match",
    "if-modified-since",
    "if-none-match",
    "if-unmodified-since",
    "range",
    "user-agent",
    "baggage",
    "traceparent",
    "tracestate",
    "x-request-id",
];

// RFC 9110 §7.6.1: connection-specific, never proxied in either direction.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

const NEVER_FORWARDED_REQUEST_HEADERS: &[&str] = &[
    "accept-encoding",
    "authorization",
    "content-length",
    "cookie",
    "cookie2",
    "host",
];

const DECODED_BODY_RESPONSE_HEADERS: &[&str] = &["content-encoding", "content-length"];

const URL_VALUED_RESPONSE_HEADERS: &[&str] = &["location", "content-location"];

/// Options for [`Bff::proxy`].
#[derive(Clone, Debug)]
pub struct ProxyOptions {
    strip_prefix: Option<String>,
    forward_headers: Option<Vec<String>>,
    retry_on_401: bool,
}

impl Default for ProxyOptions {
    fn default() -> Self {
        Self {
            strip_prefix: None,
            forward_headers: None,
            retry_on_401: true,
        }
    }
}

impl ProxyOptions {
    /// The defaults: no prefix stripped, [`DEFAULT_PROXY_FORWARD_HEADERS`],
    /// and one retry after an `invalid_token` 401.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The mount prefix removed from the request path before it is
    /// appended to the target: mounted at `/api/*` against
    /// `https://api.example.com/v1` with `"/api"`, `GET /api/things?page=2`
    /// goes to `https://api.example.com/v1/things?page=2`.
    #[must_use]
    pub fn strip_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.strip_prefix = Some(prefix.into());
        self
    }

    /// The request headers forwarded upstream, replacing
    /// [`DEFAULT_PROXY_FORWARD_HEADERS`]; matched case-insensitively.
    /// `Cookie`, `Authorization`, `Host`, the CSRF header and hop-by-hop
    /// headers are dropped even when listed.
    #[must_use]
    pub fn forward_headers<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.forward_headers = Some(names.into_iter().map(Into::into).collect());
        self
    }

    /// Whether an upstream 401 with an `error="invalid_token"` challenge
    /// is retried once with a refreshed token; on by default. A request
    /// that carried a body is never retried, since the adapter already
    /// streamed it.
    #[must_use]
    pub fn retry_on_401(mut self, retry: bool) -> Self {
        self.retry_on_401 = retry;
        self
    }
}

/// A request path the proxy refuses, so a lenient upstream decoder cannot
/// rebuild a separator or a `..` from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyPathError {
    /// The request URL does not parse.
    InvalidUrl,
    /// A segment holds a malformed or non-UTF-8 percent-escape.
    MalformedEscape,
    /// A segment decodes to a separator next to `..`.
    HiddenDotSegment,
    /// A segment is `.` or `..` (percent-encoded too).
    DotSegment,
    /// The request URL holds a C0 control character or DEL, which a URL
    /// parser could strip to join a segment into `..`.
    ControlCharacter,
}

impl fmt::Display for ProxyPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidUrl => "invalid inbound URL",
            Self::MalformedEscape => "proxy path segment has a malformed escape sequence",
            Self::HiddenDotSegment => "proxy path segment hides a dot segment",
            Self::DotSegment => "proxy path has a dot segment",
            Self::ControlCharacter => "proxy path has a control character",
        })
    }
}

impl std::error::Error for ProxyPathError {}

fn header_set(names: &[&str]) -> HashSet<String> {
    names.iter().map(|name| name.to_ascii_lowercase()).collect()
}

/// The request headers the proxy forwards: `forward_headers` (or
/// [`DEFAULT_PROXY_FORWARD_HEADERS`]) minus what must never leave the BFF,
/// the CSRF header included.
///
/// # Errors
///
/// [`BffConfigError::ProxyHeader`] for an entry that is not a header name.
pub fn resolve_forward_headers(
    forward_headers: Option<&[String]>,
    csrf_header_name: Option<&str>,
) -> Result<HashSet<HeaderName>, BffConfigError> {
    let mut denied = header_set(HOP_BY_HOP_HEADERS);
    denied.extend(header_set(NEVER_FORWARDED_REQUEST_HEADERS));
    if let Some(csrf) = csrf_header_name {
        denied.insert(csrf.to_ascii_lowercase());
    }
    let names: Vec<String> = match forward_headers {
        Some(names) => names.to_vec(),
        None => DEFAULT_PROXY_FORWARD_HEADERS
            .iter()
            .map(|&name| name.to_owned())
            .collect(),
    };
    let mut allowed = HashSet::new();
    for name in names {
        let lower = name.to_ascii_lowercase();
        if denied.contains(&lower) {
            continue;
        }
        let header = HeaderName::from_bytes(lower.as_bytes())
            .map_err(|_| BffConfigError::ProxyHeader { name: name.clone() })?;
        allowed.insert(header);
    }
    Ok(allowed)
}

/// The upstream request headers: the `allowed` inbound headers plus the
/// session's bearer token. The session cookie, any inbound `Authorization`
/// and hop-by-hop headers are left behind by construction.
///
/// # Errors
///
/// When `access_token` cannot be a header value.
pub fn build_upstream_headers(
    inbound: &HeaderMap,
    allowed: &HashSet<HeaderName>,
    access_token: &str,
) -> Result<HeaderMap, OAuth2Error> {
    let mut headers = HeaderMap::new();
    for name in inbound.keys() {
        if !allowed.contains(name) {
            continue;
        }
        let values: Vec<&[u8]> = inbound
            .get_all(name)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        if let Ok(value) = HeaderValue::from_bytes(&values.join(&b", "[..])) {
            headers.insert(name.clone(), value);
        }
    }
    let mut bearer = HeaderValue::from_str(&format!("Bearer {access_token}"))
        .map_err(OAuth2Error::unexpected)?;
    bearer.set_sensitive(true);
    headers.insert(AUTHORIZATION, bearer);
    Ok(headers)
}

fn joined(headers: &HeaderMap, name: &HeaderName) -> Option<String> {
    let values: Vec<&str> = headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

// RFC 9110 §7.6.1: headers named in `Connection` are hop-by-hop too.
fn connection_named_headers(headers: &HeaderMap) -> Vec<String> {
    joined(headers, &CONNECTION)
        .unwrap_or_default()
        .split(',')
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect()
}

fn rewrite_upstream_url(value: &str, upstream_url: &Url, base: &Url, mount_prefix: &str) -> String {
    let Ok(resolved) = upstream_url.join(value) else {
        return value.to_owned();
    };
    if resolved.origin().ascii_serialization() != base.origin().ascii_serialization() {
        return value.to_owned();
    }
    let base_path = base.path().strip_suffix('/').unwrap_or(base.path());
    let path = resolved.path();
    let under_base = base_path.is_empty()
        || path == base_path
        || path
            .strip_prefix(base_path)
            .is_some_and(|rest| rest.starts_with('/'));
    if !under_base {
        return value.to_owned();
    }
    let suffix = path.get(base_path.len()..).unwrap_or_default();
    let suffix = if suffix.is_empty() { "/" } else { suffix };
    let rewritten = format!("{mount_prefix}{suffix}");
    // A browser reads "//host" (or "/\\host") as another site: keep the
    // upstream's own URL rather than turn it into an open redirect.
    if rewritten.starts_with("//") || rewritten.starts_with("/\\") {
        return value.to_owned();
    }
    let search = resolved
        .query()
        .filter(|query| !query.is_empty())
        .map(|query| format!("?{query}"))
        .unwrap_or_default();
    let hash = resolved
        .fragment()
        .filter(|fragment| !fragment.is_empty())
        .map(|fragment| format!("#{fragment}"))
        .unwrap_or_default();
    format!("{rewritten}{search}{hash}")
}

fn append_vary(headers: &mut HeaderMap, name: &str) {
    let Some(existing) = joined(headers, &VARY) else {
        headers.insert(VARY, HeaderValue::from_static("Cookie"));
        return;
    };
    if existing.trim() == "*" {
        return;
    }
    let present = existing
        .split(',')
        .any(|token| token.trim().eq_ignore_ascii_case(name));
    if !present && let Ok(value) = HeaderValue::from_str(&format!("{existing}, {name}")) {
        headers.insert(VARY, value);
    }
}

// RFC 9111 §3.5 covers the upstream Authorization, not the downstream cookie.
// Only a bare `private` or `no-store` keeps shared caches out: a
// field-qualified `private="x"` hides only those fields, so the response is
// still marked private, and `public` and `s-maxage`, which a shared cache
// would read, are dropped.
fn force_private_cache(headers: &mut HeaderMap) {
    let Some(existing) = joined(headers, &CACHE_CONTROL) else {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("private"));
        return;
    };
    let directives: Vec<&str> = existing
        .split(',')
        .map(str::trim)
        .filter(|directive| !directive.is_empty())
        .collect();
    if directives.iter().any(|directive| {
        directive.eq_ignore_ascii_case("private") || directive.eq_ignore_ascii_case("no-store")
    }) {
        return;
    }
    let kept = directives.into_iter().filter(|directive| {
        let lowered = directive.to_ascii_lowercase();
        lowered != "public" && !lowered.starts_with("s-maxage")
    });
    let value = std::iter::once("private")
        .chain(kept)
        .collect::<Vec<_>>()
        .join(", ");
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(CACHE_CONTROL, value);
    }
}

/// The browser-facing response headers: every upstream header except
/// hop-by-hop ones (the fixed set and what `Connection` names), upstream
/// `Set-Cookie`, the `Access-Control-*` headers, and, when `has_body`, the content coding and length the
/// adapter's HTTP client already resolved. `Location` and
/// `Content-Location` under `base` are rewritten into `mount_prefix` (unless
/// the result would read as another site, `//host`), and
/// the result is marked `Cache-Control: private`, `Vary: Cookie` and
/// `X-Content-Type-Options: nosniff`.
pub fn build_downstream_headers(
    upstream: &HeaderMap,
    has_body: bool,
    upstream_url: &Url,
    base: &Url,
    mount_prefix: &str,
) -> HeaderMap {
    let mut denied = header_set(HOP_BY_HOP_HEADERS);
    denied.insert(SET_COOKIE.as_str().to_owned());
    denied.extend(connection_named_headers(upstream));
    if has_body {
        denied.extend(header_set(DECODED_BODY_RESPONSE_HEADERS));
    }
    let url_valued = header_set(URL_VALUED_RESPONSE_HEADERS);
    let mut headers = HeaderMap::new();
    for (name, value) in upstream {
        // The BFF's origin decides its own CORS policy: an upstream that
        // reflects Access-Control-Allow-Origin must not open the
        // cookie-authenticated proxy.
        if denied.contains(name.as_str()) || name.as_str().starts_with("access-control-") {
            continue;
        }
        let value = match value.to_str() {
            Ok(text) if url_valued.contains(name.as_str()) => HeaderValue::from_str(
                &rewrite_upstream_url(text, upstream_url, base, mount_prefix),
            )
            .unwrap_or_else(|_| value.clone()),
            _ => value.clone(),
        };
        headers.append(name.clone(), value);
    }
    append_vary(&mut headers, "Cookie");
    force_private_cache(&mut headers);
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_segment(segment: &str) -> Result<String, ProxyPathError> {
    let bytes = segment.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let high = bytes.get(index + 1).copied().and_then(hex);
            let low = bytes.get(index + 2).copied().and_then(hex);
            let (Some(high), Some(low)) = (high, low) else {
                return Err(ProxyPathError::MalformedEscape);
            };
            decoded.push(high * 16 + low);
            index += 3;
        } else {
            decoded.push(byte);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| ProxyPathError::MalformedEscape)
}

// A lenient upstream decoder can rebuild `/` from `%2F`: fail closed.
fn assert_safe_segment(segment: &str) -> Result<(), ProxyPathError> {
    let decoded = decode_segment(segment)?;
    if climbs(&decoded) {
        return Err(ProxyPathError::HiddenDotSegment);
    }
    if let Ok(again) = decode_segment(&decoded)
        && again != decoded
        && climbs(&again)
    {
        return Err(ProxyPathError::HiddenDotSegment);
    }
    Ok(())
}

// An upstream could read `..` around a decoded separator or before a `;`
// path parameter.
fn climbs(decoded: &str) -> bool {
    decoded
        .split(['/', '\\'])
        .any(|part| part.split(';').next() == Some(".."))
}

// An absolute request URL's scheme must be followed by `//` and an
// authority; an origin-form target starts with a single `/`.
fn has_authority(request_url: &str) -> bool {
    if let Some(rest) = request_url.strip_prefix('/') {
        return !rest.starts_with(['/', '\\']);
    }
    let Some((scheme, rest)) = request_url.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && rest
            .chars()
            .next()
            .is_some_and(|c| !matches!(c, '/' | '\\' | '?' | '#'))
}

// A router that matched the raw path would forward a resolved one that climbs
// out of its mount, so dot segments are refused before the URL parser
// resolves them.
fn assert_no_dot_segments(request_url: &str) -> Result<(), ProxyPathError> {
    let after_scheme = request_url
        .find("://")
        .map_or(request_url, |index| &request_url[index + 3..]);
    let Some(path_start) = after_scheme.find(['/', '\\', '?', '#']) else {
        return Ok(());
    };
    let rest = &after_scheme[path_start..];
    let path = rest.split(['?', '#']).next().unwrap_or("");
    for segment in path.split(['/', '\\']) {
        let decoded = decode_segment(segment).unwrap_or_default();
        if decoded == "." || decoded == ".." {
            return Err(ProxyPathError::DotSegment);
        }
    }
    Ok(())
}

/// Maps an inbound request URL onto the proxy's upstream `base`. Only the
/// path and query travel, so the caller cannot steer the target; a `.` or
/// `..` segment (encoded too) is refused rather than resolved, and so is a
/// segment that would become `..` once an upstream decodes it again. The
/// base's query parameters replace inbound ones of the same name.
/// `conformance/vectors/bff-proxy-url.json` pins it.
///
/// # Errors
///
/// A [`ProxyPathError`] for an unparsable URL, a dot segment, a malformed
/// escape or a hidden dot segment.
pub fn resolve_proxy_url(
    base: &Url,
    request_url: &str,
    strip_prefix: Option<&str>,
) -> Result<Url, ProxyPathError> {
    // The URL parser strips tabs and newlines, which would join a segment
    // into `..` after the dot-segment check.
    if request_url.chars().any(|c| c.is_ascii_control()) {
        return Err(ProxyPathError::ControlCharacter);
    }
    if !has_authority(request_url) {
        return Err(ProxyPathError::InvalidUrl);
    }
    assert_no_dot_segments(request_url)?;
    let inbound = Url::parse(request_url).map_err(|_| ProxyPathError::InvalidUrl)?;
    let mut path = inbound.path();
    if let Some(prefix) = strip_prefix {
        let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
        if path == prefix {
            path = "/";
        } else if let Some(rest) = path.strip_prefix(prefix)
            && rest.starts_with('/')
        {
            path = rest;
        }
    }
    for segment in path.split('/') {
        assert_safe_segment(segment)?;
    }
    let base_path = base.path().strip_suffix('/').unwrap_or(base.path());
    let suffix = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let mut url = base.clone();
    url.set_path(&format!("{base_path}{suffix}"));
    url.set_fragment(None);
    let pinned: Vec<(String, String)> = base
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    let inbound_query = inbound.query().filter(|query| !query.is_empty());
    if pinned.is_empty() {
        url.set_query(inbound_query);
        return Ok(url);
    }
    let names: HashSet<&str> = pinned.iter().map(|(name, _)| name.as_str()).collect();
    let kept: Vec<(String, String)> =
        url::form_urlencoded::parse(inbound_query.unwrap_or("").as_bytes())
            .filter(|(name, _)| !names.contains(name.as_ref()))
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(kept.iter().chain(pinned.iter()))
        .finish();
    url.set_query((!query.is_empty()).then_some(query.as_str()));
    Ok(url)
}

/// Whether an upstream answer is a 401 a token refresh could fix: its Bearer
/// challenge carries `error=invalid_token` (quoted or not), the rule the
/// direct client applies, so a 401 meaning "wrong user", or another scheme's
/// `invalid_token`, passes straight through.
pub fn is_invalid_token_challenge(status: StatusCode, headers: &HeaderMap) -> bool {
    status == StatusCode::UNAUTHORIZED
        && crate::challenge::reports_challenge_error(headers, "Bearer", "invalid_token")
}

/// A proxy to one upstream base, from [`Bff::proxy`]. Per request: call
/// [`BffProxy::begin`], send what it forwards, hand the upstream answer's
/// status and headers to [`BffProxy::answered`], and either send again,
/// deliver the upstream response with [`BffProxy::downstream_headers`], or
/// answer the BFF's own response. When the upstream cannot be reached,
/// answer [`BffProxy::unreachable`].
#[derive(Clone)]
pub struct BffProxy {
    bff: Bff,
    base: Url,
    allowed: Arc<HashSet<HeaderName>>,
    strip_prefix: Option<String>,
    mount_prefix: String,
    retry_on_401: bool,
}

impl fmt::Debug for BffProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffProxy")
            .field("base", &self.base.as_str())
            .field("strip_prefix", &self.strip_prefix)
            .field("retry_on_401", &self.retry_on_401)
            .finish_non_exhaustive()
    }
}

/// What [`BffProxy::begin`] decided.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProxyStep {
    /// Send this request upstream with the inbound body.
    Forward(ProxyRequest),
    /// Answer the browser with this response: a CSRF refusal, a refused
    /// path, no session, or a refresh that could not finish.
    Respond(Response),
}

/// What [`BffProxy::answered`] decided about an upstream answer.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProxyAnswer {
    /// Deliver the upstream response, with
    /// [`BffProxy::downstream_headers`].
    Deliver(ProxyRequest),
    /// Send this request again, with no body: the token was refreshed.
    Retry(ProxyRequest),
    /// Answer the browser with this response: the refresh was refused (the
    /// session is cleared) or could not finish.
    Respond(Response),
}

/// One upstream request: where it goes, how, and with which headers.
pub struct ProxyRequest {
    method: Method,
    url: Url,
    headers: HeaderMap,
    entry: Box<SessionEntry>,
    jar: Arc<CookieJar>,
    origin: Option<String>,
    can_retry: bool,
}

impl fmt::Debug for ProxyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyRequest")
            .field("method", &self.method)
            .field("url", &self.url.as_str())
            .finish_non_exhaustive()
    }
}

impl ProxyRequest {
    /// The inbound method.
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The upstream URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The upstream headers, `Authorization` included; redacted from
    /// `Debug`.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The upstream request with `body`. Send it without following
    /// redirects, so the token is never replayed to a `Location` the BFF
    /// did not vet.
    ///
    /// # Errors
    ///
    /// When the URL cannot be an `http` URI.
    pub fn to_request<B>(&self, body: B) -> Result<http::Request<B>, OAuth2Error> {
        let mut request = http::Request::builder()
            .method(self.method.clone())
            .uri(self.url.as_str())
            .body(body)
            .map_err(OAuth2Error::unexpected)?;
        *request.headers_mut() = self.headers.clone();
        Ok(request)
    }
}

fn invalid_token(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidToken, description)
}

impl Bff {
    /// A proxy forwarding to `target`, which is fixed here and never
    /// derived from a request, so the proxy cannot be steered at another
    /// host. Query parameters pinned on `target` are merged into every
    /// proxied request and win over an inbound one of the same name.
    ///
    /// The proxy uses the session only: an inbound `Authorization` is
    /// neither honored nor forwarded, no session answers 401
    /// `invalid_token`, and the CSRF check of the rest of the BFF applies.
    ///
    /// # Errors
    ///
    /// [`BffConfigError::ProxyTarget`] for a target that is not an
    /// absolute URL, and [`BffConfigError::ProxyHeader`] for a
    /// `forward_headers` entry that is not a header name.
    pub fn proxy(&self, target: &str, options: ProxyOptions) -> Result<BffProxy, BffConfigError> {
        let base = Url::parse(target).map_err(|_| BffConfigError::ProxyTarget {
            target: target.to_owned(),
        })?;
        if base.cannot_be_a_base() {
            return Err(BffConfigError::ProxyTarget {
                target: target.to_owned(),
            });
        }
        let allowed =
            resolve_forward_headers(options.forward_headers.as_deref(), self.csrf_header_name())?;
        let mount_prefix = options
            .strip_prefix
            .as_deref()
            .map(|prefix| prefix.strip_suffix('/').unwrap_or(prefix).to_owned())
            .unwrap_or_default();
        Ok(BffProxy {
            bff: self.clone(),
            base,
            allowed: Arc::new(allowed),
            strip_prefix: options.strip_prefix,
            mount_prefix,
            retry_on_401: options.retry_on_401,
        })
    }
}

impl BffProxy {
    /// Checks CSRF, maps the path, and resolves the session (refreshing a
    /// token near expiry). `has_body` says whether the inbound request
    /// carries a body, which rules out a retry.
    ///
    /// # Errors
    ///
    /// The session store's error.
    pub async fn begin(&self, request: &Parts, has_body: bool) -> Result<ProxyStep, OAuth2Error> {
        let bff = &self.bff;
        let inner = &bff.inner;
        let jar = Arc::new(CookieJar::from_headers(&request.headers));
        if inner.csrf.is_some()
            && jar.get(&inner.cookie_name).is_some()
            && !inner.csrf_header_ok(request)
        {
            return Ok(ProxyStep::Respond(finish(&jar, csrf_reject())));
        }
        let Ok(url) = resolve_proxy_url(
            &self.base,
            &request.uri.to_string(),
            self.strip_prefix.as_deref(),
        )
        .or_else(|_| {
            let absolute = format!("http://localhost{}", request.uri);
            resolve_proxy_url(&self.base, &absolute, self.strip_prefix.as_deref())
        }) else {
            return Ok(ProxyStep::Respond(finish(
                &jar,
                error_json(&OAuth2Error::new(
                    ErrorCode::InvalidRequest,
                    "invalid proxy path",
                )),
            )));
        };
        let origin = inner.origin_override(request);
        let entry = match bff.resolve_session_entry(&jar, origin.clone()).await? {
            Err(too_large) => {
                return Ok(ProxyStep::Respond(finish(
                    &jar,
                    error_json(&OAuth2Error::new(ErrorCode::Server, too_large.to_string())),
                )));
            }
            Ok(Resolution::Unavailable) => {
                return Ok(ProxyStep::Respond(finish(&jar, temporarily_unavailable())));
            }
            Ok(Resolution::Anonymous) => {
                return Ok(ProxyStep::Respond(finish(
                    &jar,
                    error_json(&invalid_token("no active session")),
                )));
            }
            Ok(Resolution::Active(entry)) => entry,
        };
        let headers = build_upstream_headers(
            &request.headers,
            &self.allowed,
            entry.data.tokens.access_token.expose_secret(),
        )?;
        let can_retry = self.retry_on_401 && !has_body && entry.data.refresh_token.is_some();
        Ok(ProxyStep::Forward(ProxyRequest {
            method: request.method.clone(),
            url,
            headers,
            entry,
            jar,
            origin,
            can_retry,
        }))
    }

    /// Decides what to do with the upstream answer to `request`: retry
    /// once after an `invalid_token` 401 with a refreshed token, or
    /// deliver it.
    ///
    /// # Errors
    ///
    /// When the refreshed token cannot be a header value.
    pub async fn answered(
        &self,
        request: ProxyRequest,
        status: StatusCode,
        headers: &HeaderMap,
    ) -> Result<ProxyAnswer, OAuth2Error> {
        if !request.can_retry || !is_invalid_token_challenge(status, headers) {
            return Ok(ProxyAnswer::Deliver(request));
        }
        let ProxyRequest {
            method,
            url,
            headers: upstream_headers,
            entry,
            jar,
            origin,
            ..
        } = request;
        let outcome = match self
            .bff
            .refresh_session_entry(&jar, *entry, origin.clone())
            .await
        {
            Ok(outcome) => outcome,
            Err(too_large) => {
                return Ok(ProxyAnswer::Respond(finish(
                    &jar,
                    error_json(&OAuth2Error::new(ErrorCode::Server, too_large.to_string())),
                )));
            }
        };
        let entry = match outcome {
            RefreshOutcome::Refreshed(entry) => entry,
            RefreshOutcome::Revoked => {
                return Ok(ProxyAnswer::Respond(finish(
                    &jar,
                    error_json(&invalid_token("session refresh failed")),
                )));
            }
            RefreshOutcome::Unavailable => {
                return Ok(ProxyAnswer::Respond(finish(
                    &jar,
                    temporarily_unavailable(),
                )));
            }
        };
        let mut headers = upstream_headers;
        let bearer = format!("Bearer {}", entry.data.tokens.access_token.expose_secret());
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&bearer).map_err(OAuth2Error::unexpected)?,
        );
        Ok(ProxyAnswer::Retry(ProxyRequest {
            method,
            url,
            headers,
            entry,
            jar,
            origin,
            can_retry: false,
        }))
    }

    /// The headers to deliver the upstream response with (see
    /// [`build_downstream_headers`]), plus any session cookie the BFF set,
    /// such as one a refresh rotated. `has_body` says whether the adapter
    /// streams a body back.
    pub fn downstream_headers(
        &self,
        request: &ProxyRequest,
        upstream: &HeaderMap,
        has_body: bool,
    ) -> HeaderMap {
        let mut headers = build_downstream_headers(
            upstream,
            has_body,
            &request.url,
            &self.base,
            &self.mount_prefix,
        );
        for cookie in request.jar.set_cookie_headers() {
            headers.append(SET_COOKIE, cookie);
        }
        headers
    }

    /// The 502 `temporarily_unavailable` to answer when the upstream
    /// cannot be reached, keeping the session.
    pub fn unreachable(&self, request: &ProxyRequest) -> Response {
        finish(
            &request.jar,
            error_json(
                &OAuth2Error::new(ErrorCode::TemporarilyUnavailable, "upstream request failed")
                    .with_status(StatusCode::BAD_GATEWAY),
            ),
        )
    }

    /// The upstream base.
    pub fn base(&self) -> &Url {
        &self.base
    }
}

#[cfg(test)]
mod tests;
